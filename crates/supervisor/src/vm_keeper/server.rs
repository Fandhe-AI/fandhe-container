//! VM 保持役の受付ループと終了手順（MAC-4・CORE-1・PLUG-12・REPAIR-5）。
//!
//! `vm_keeper::run_main`（bin）と結合試験が [`run`] を呼ぶ。起動手順は 配置ディレクトリの検証 → ロック取得 → 所属記録の
//! 読み込み → VM の起動 → UDS bind → 受付ループ。UDS は `fandhe-container-plugin` の `UdsListener` で、配置ディレクトリの検証・stale socket の検証つき削除・
//! accept ごとの peer UID 照合（不一致は切断して監査イベントを observer へ）を担う。1 接続 1 要求で、要求ごとに期限
//! （[`REQUEST_IO_TIMEOUT`]）を持つ。peer 拒否が続くときは `UdsListener::accept_with_backoff` が上限つきの指数バックオフを
//! 入れ、連続回数と待ちを監査行に載せる（busy loop の防止。`grpc::UdsIncoming` と同じ状態機械。#4684）。
//! ロックの取得後に VM の世代 ID を作って所属記録（`members`）を読み、読めなければ起動しない（fail-closed）。
//! 続けて VM を起動し（`VmLifecycle::start`）、受付の周回ごとに死活を確かめる。登録・解除は
//! 所属記録へ書けたときだけ登録簿へ反映する。

use std::path::Path;
use std::time::{Duration, Instant};

use fandhe_container_core::traits::{ErrorCode, TraitError};
use fandhe_container_plugin::peer_backoff::{ACCEPT_ERROR_BACKOFF, PeerRejectBackoff};
use fandhe_container_plugin::{
    Frame, JsonLinesPeerAuthObserver, RpcTimeout, RuntimeDir, UdsListener, UdsStream,
};

use super::lock::KeeperLock;
use super::members::{self, Generation};
use super::protocol::{Reason, Relay, Request, Response, encode_relay_reply, relay_kind};
use super::registry::{Membership, Registry, Reject};
use super::{
    KeeperConfig, KeeperExit, REQUEST_IO_TIMEOUT, VM_STOP_DEADLINE, VmLifecycle, VmStopOutcome,
    from_plugin,
};

/// socket 名（VM 名は今回は固定の `default`）。
pub(crate) const SOCKET_NAME: &str = "vm-keeper-default.sock";

/// accept 1 回の待ちの上限。`UdsListener::accept` は期限後に観測した接続を閉じて `Timeout` を返す（期限直前のポーリング中に
/// 届いた接続を取りこぼす窓が最大 5ms ある）ため、周回を減らして窓の頻度を下げる。参照数が 1 以上の間は猶予の判定が
/// 要らないので、この長さで待つ。起動役は取りこぼしを `Unavailable` として 1 回だけやり直す（`client`）。
const ACCEPT_SLICE: Duration = Duration::from_secs(30);
/// accept 1 回の待ちの下限（0 にしない）。
const ACCEPT_MIN: Duration = Duration::from_millis(1);
/// peer 拒否以外の accept の失敗がこの回数続いたら保持役を落とす（fail-closed。ロックはプロセス終了で外れる）。
const MAX_CONSECUTIVE_ACCEPT_ERRORS: u32 = 32;

/// 構造化ログ 1 行を stderr の sink へ出す（英語の固定文言のみ。パス・UID は含めない。待たない出力経路）。
fn log(level: &'static str, message: &'static str) {
    let line =
        format!("{{\"level\":\"{level}\",\"event\":\"vm_keeper\",\"message\":\"{message}\"}}\n");
    let _ = crate::stderr_sink::stderr().emit(line.into_bytes());
}

/// 要求種別ごとの結果分類別カウント（REPAIR-4）。保持役のプロセス内だけで持ち、1 要求ごとの構造化ログに現在値を載せる。
#[derive(Debug, Default)]
struct OpStats {
    /// `[種別][結果分類]` の件数。種別は `op_of` の 0〜4、結果分類は `result_of` の 0〜7（中継は 0 = ok・1 = error）。
    counts: [[u64; 8]; 5],
}

impl OpStats {
    fn record(&mut self, op: usize, result: usize) -> u64 {
        let cell = self.counts.get_mut(op).and_then(|row| row.get_mut(result));
        match cell {
            Some(c) => {
                *c = c.saturating_add(1);
                *c
            }
            None => 0,
        }
    }
}

fn reason_index(reason: Reason) -> usize {
    match reason {
        Reason::Ok => 0,
        Reason::AlreadyRegistered => 1,
        Reason::NotRegistered => 2,
        Reason::CapacityExceeded => 3,
        Reason::ShuttingDown => 4,
        Reason::VmLost => 5,
    }
}

/// `apply_and_record` の失敗。分類はエラーコードではなくこの区別で決める（#5236）。
#[derive(Debug)]
enum Failure {
    /// 所属記録の永続を確かめられなくなった後の登録・解除の拒否。
    Sealed,
    /// 所属記録の書き込みの失敗。
    RecordFailed(TraitError),
}

impl Failure {
    fn into_error(self) -> TraitError {
        match self {
            Self::Sealed => TraitError::new(
                ErrorCode::Unavailable,
                "the vm keeper membership record is not durable",
            ),
            Self::RecordFailed(e) => e,
        }
    }
}

/// 処理結果の分類（添字・ログ名）。応答の `Reason` に加え、sealed の拒否と所属記録の書き込み失敗を数える。
fn result_of(result: &Result<Response, Failure>) -> (usize, &'static str) {
    match result {
        Ok(r) => (reason_index(r.reason), reason_name(r.reason)),
        Err(Failure::Sealed) => (6, "sealed"),
        Err(Failure::RecordFailed(_)) => (7, "record_failed"),
    }
}

fn reason_name(reason: Reason) -> &'static str {
    match reason {
        Reason::Ok => "ok",
        Reason::AlreadyRegistered => "already_registered",
        Reason::NotRegistered => "not_registered",
        Reason::CapacityExceeded => "capacity_exceeded",
        Reason::ShuttingDown => "shutting_down",
        Reason::VmLost => "vm_lost",
    }
}

fn op_of(request: &Request) -> (usize, &'static str) {
    match request {
        Request::Register(_) => (0, "register"),
        Request::Unregister(_) => (1, "unregister"),
        Request::Status => (2, "status"),
        Request::State(_) => (3, "state"),
        Request::Relay(_) => (4, "relay"),
    }
}

/// 1 要求の結果を構造化ログ 1 行で出す（英語の固定語彙のみ。ID・パスは含めない）。
fn log_op(op: &'static str, result: &'static str, count: u64, refcount: u16, elapsed: Duration) {
    let elapsed_us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
    let line = format!(
        "{{\"level\":\"info\",\"event\":\"vm_keeper_op\",\"op\":\"{op}\",\"result\":\"{result}\",\"count\":{count},\"refcount\":{refcount},\"elapsed_us\":{elapsed_us}}}\n"
    );
    let _ = crate::stderr_sink::stderr().emit(line.into_bytes());
}

/// 中継 1 件の結果の行（固定語彙の種別・結果・失敗のコードだけ。要求・応答の本体と ID は写さない）。
fn relay_line(
    kind: &str,
    code: Option<ErrorCode>,
    count: u64,
    refcount: u16,
    elapsed: Duration,
) -> String {
    let elapsed_us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
    let outcome = match code {
        None => String::from("\"result\":\"ok\""),
        Some(c) => format!("\"result\":\"error\",\"code\":\"{}\"", c.as_str()),
    };
    format!(
        "{{\"level\":\"info\",\"event\":\"vm_keeper_op\",\"op\":\"relay\",\"kind\":\"{kind}\",{outcome},\"count\":{count},\"refcount\":{refcount},\"elapsed_us\":{elapsed_us}}}\n"
    )
}

fn drain_observer(observer: &mut JsonLinesPeerAuthObserver) {
    for mut line in observer.drain_lines() {
        line.push('\n');
        let _ = crate::stderr_sink::stderr().emit(line.into_bytes());
    }
}

fn reason_of(reject: Reject) -> Reason {
    match reject {
        Reject::AlreadyRegistered => Reason::AlreadyRegistered,
        Reject::NotRegistered => Reason::NotRegistered,
        Reject::CapacityExceeded => Reason::CapacityExceeded,
        Reject::ShuttingDown => Reason::ShuttingDown,
    }
}

/// 要求を登録簿へ適用して応答を作る。
fn apply(registry: &mut Registry, request: &Request, now: Instant, pid: u32) -> Response {
    let reason = match request {
        Request::Register(id) => registry
            .register(id.clone())
            .map_or_else(reason_of, |()| Reason::Ok),
        Request::Unregister(id) => registry
            .unregister(id, now)
            .map_or_else(reason_of, |()| Reason::Ok),
        Request::Status => Reason::Ok,
        Request::State(id) => match registry.lookup(id) {
            Membership::Live => Reason::Ok,
            Membership::Lost => Reason::VmLost,
            Membership::Unknown => Reason::NotRegistered,
        },
        // 中継は登録簿を変えない（`serve_one` が先に `serve_relay` へ分けるため、ここへは来ない）。
        Request::Relay(_) => Reason::Ok,
    };
    Response {
        reason,
        refcount: u16::try_from(registry.refcount()).unwrap_or(u16::MAX),
        keeper_pid: pid,
    }
}

/// 要求を適用し、登録簿が変わったら所属記録へ書いてから反映する。
///
/// - 記録の置き換えの前に失敗したら登録簿を変えずにエラーを返す。
/// - 置き換えた後にディレクトリの `fsync` だけ失敗したら、登録簿を記録に合わせたうえで `sealed` を立てて
///   エラーを返す。永続を確かめられないため、以後の登録・解除は適用せずエラーで接続を切る（起動役では
///   `UNAVAILABLE`。照会は答える）。参照数は
///   その時点の値から動かない。その時点で 0 なら猶予の後に止まり、0 でなければ外から止めるまで残る。
fn apply_and_record(
    registry: &mut Registry,
    request: &Request,
    now: Instant,
    pid: u32,
    record: &Path,
    generation: Generation,
    sealed: &mut bool,
) -> Result<Response, Failure> {
    let mutating = matches!(request, Request::Register(_) | Request::Unregister(_));
    if mutating && *sealed {
        return Err(Failure::Sealed);
    }
    let mut next = registry.clone();
    let response = apply(&mut next, request, now, pid);
    if mutating && response.reason == Reason::Ok {
        match members::store(record, next.entries(generation)) {
            Ok(()) => *registry = next,
            Err(e @ members::StoreError::NotReplaced) => {
                return Err(Failure::RecordFailed(e.into_trait_error()));
            }
            Err(e @ members::StoreError::Unsynced) => {
                *registry = next;
                *sealed = true;
                log("error", "vm keeper stopped accepting membership changes");
                return Err(Failure::RecordFailed(e.into_trait_error()));
            }
        }
    }
    Ok(response)
}

/// 中継 1 件を VM へ渡して応答を書く。VM の失敗は Error の応答で返し、成功に変えない。
///
/// 登録簿・sealed は見ない（登録と中継の順序・失われた VM のコンテナの扱いは起動役 #2281 ③-3 が持つ）。
fn serve_relay(
    stream: &mut UdsStream,
    vm: &mut dyn VmLifecycle,
    stats: &mut OpStats,
    refcount: u16,
    relay: Relay,
    timeout: RpcTimeout,
) -> Result<(), TraitError> {
    let kind = relay_kind(&relay.request);
    let started = Instant::now();
    let mut result = vm.relay(relay.request);
    // 応答を符号化できなければ（上限超えなど）`Internal` の失敗を返し、ログも失敗にする。
    let body = match encode_relay_reply(relay.id, &result) {
        Ok(body) => body,
        Err(e) => {
            result = Err(e);
            encode_relay_reply(relay.id, &result)?
        }
    };
    let code = result.as_ref().err().map(TraitError::code);
    let count = stats.record(4, usize::from(code.is_some()));
    let line = relay_line(kind, code, count, refcount, started.elapsed());
    let _ = crate::stderr_sink::stderr().emit(line.into_bytes());
    let out = Frame::new(body).map_err(from_plugin)?;
    stream.write_frame(&out, timeout).map_err(from_plugin)
}

/// 1 要求の処理が触る受付ループの状態（[`serve_one`] の引数をまとめる）。
struct ServeCtx<'a> {
    registry: &'a mut Registry,
    vm: &'a mut dyn VmLifecycle,
    stats: &'a mut OpStats,
    /// 保持役の pid（応答に載せる）。
    pid: u32,
    /// 所属記録のディレクトリ。
    record: &'a Path,
    generation: Generation,
    /// 所属記録の永続を確かめられなくなったら立つ（[`apply_and_record`]）。
    sealed: &'a mut bool,
}

/// 1 接続の 1 要求を処理する。失敗は呼び出し側が接続を捨てる（受付ループは継続する）。
fn serve_one(stream: &mut UdsStream, ctx: ServeCtx<'_>) -> Result<(), TraitError> {
    let ServeCtx {
        registry,
        vm,
        stats,
        pid,
        record,
        generation,
        sealed,
    } = ctx;
    let timeout = RpcTimeout::new(REQUEST_IO_TIMEOUT).map_err(from_plugin)?;
    let frame = stream.read_frame(timeout).map_err(from_plugin)?;
    let request = match Request::decode(frame.payload())? {
        Request::Relay(relay) => {
            let refcount = u16::try_from(registry.refcount()).unwrap_or(u16::MAX);
            return serve_relay(stream, vm, stats, refcount, relay, timeout);
        }
        other => other,
    };
    let (op, op_name) = op_of(&request);
    let started = Instant::now();
    let result = apply_and_record(registry, &request, started, pid, record, generation, sealed);
    let (index, name) = result_of(&result);
    let count = stats.record(op, index);
    let refcount = u16::try_from(registry.refcount()).unwrap_or(u16::MAX);
    log_op(op_name, name, count, refcount, started.elapsed());
    let response = result.map_err(Failure::into_error)?;
    let out = Frame::new(response.encode()).map_err(from_plugin)?;
    stream.write_frame(&out, timeout).map_err(from_plugin)
}

/// VM を期限つきで止める。失敗はログに残して返す（呼び出し側は終了の手順を続けてから返す）。
fn stop_vm(vm: &mut dyn VmLifecycle) -> Result<VmStopOutcome, TraitError> {
    let stopped = vm.stop(VM_STOP_DEADLINE);
    if stopped.is_err() {
        log("error", "vm keeper failed to stop the vm");
    }
    stopped
}

/// まだスレッドを作っていないか（stderr の sink の専用スレッドが無く、Linux では `Threads:` が 1）。
fn no_threads_yet() -> bool {
    #[cfg(target_os = "linux")]
    let single = crate::thread_settle::is_single_threaded();
    // macOS には `Threads:` の観測が無いため sink の有無だけで決める。
    #[cfg(not(target_os = "linux"))]
    let single = true;
    threads_absent(crate::stderr_sink::stderr_started(), single)
}

/// [`no_threads_yet`] の判定。どちらか一方でも満たさなければ偽（sink だけの回帰も見逃さない）。
fn threads_absent(sink_started: bool, single_threaded: bool) -> bool {
    !sink_started && single_threaded
}

/// 保持役を実行する。猶予後に終了すると [`KeeperExit`] を返す。
///
/// - 前提: `base` は配置ディレクトリの基底（絶対パス・自 UID 所有・存在すること）
/// - エラー: ロックを取れなければ `FAILED_PRECONDITION` で VM を起動せず返る。呼ぶ前にスレッドを作っていても
///   `FAILED_PRECONDITION` で起動せず返る。VM の起動の失敗はそのエラーで、bind 前に返る。VM の喪失は `UNAVAILABLE`
///   （`backend vm lost`）、猶予後の VM の停止の失敗はそのエラーで、どちらも停止の手順を通してから返る（喪失が優先）
pub fn run(
    config: &KeeperConfig,
    base: &Path,
    vm: &mut dyn VmLifecycle,
) -> Result<KeeperExit, TraitError> {
    let dir = RuntimeDir::ensure_under(base).map_err(from_plugin)?;
    let lock = KeeperLock::try_acquire(dir.path())?;
    let socket = dir.socket_path(SOCKET_NAME).map_err(from_plugin)?;
    let generation = Generation::random()?;
    let lost = members::load(dir.path(), generation)?;
    // 起動は fork し、core は他のスレッドが居る fork を拒む。最初のログ（sink のスレッドを作る）より前に起動し、
    // 順が崩れていれば起動しない。
    if !no_threads_yet() {
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "vm keeper must start the vm before creating threads",
        ));
    }
    if let Err(e) = vm.start() {
        log("error", "vm keeper failed to start the backend vm");
        return Err(e);
    }
    if !lost.is_empty() {
        log("warn", "vm keeper found containers of a lost vm");
    }
    let listener = match UdsListener::bind(&socket) {
        Ok(l) => l,
        Err(e) => {
            let _ = stop_vm(vm);
            return Err(from_plugin(e));
        }
    };
    log("info", "vm keeper started");

    let pid = std::process::id();
    let mut registry = Registry::with_lost(config.idle_grace(), Instant::now(), lost);
    let mut observer = JsonLinesPeerAuthObserver::new();
    // peer 拒否の連続回数と待ち。解除は合格した接続の受理だけ（待ち切れでは解除しない。#2438 と同じ）。
    let mut peer_reject = PeerRejectBackoff::default();
    let mut other_errors: u32 = 0;
    let mut stats = OpStats::default();
    // 所属記録の永続を確かめられなくなったら立つ（以後の登録・解除を断る。`apply_and_record`）。
    let mut sealed = false;
    // 受付ループの致命的な失敗（accept の連続失敗・VM の喪失）。停止順（VM stop → listener drop → lock 解放）を飛ばさないため、
    // ここへ退避して後段の停止手順を必ず通してから返す。
    let mut fatal: Option<TraitError> = None;

    loop {
        let now = Instant::now();
        if registry.should_exit(now) {
            break;
        }
        let wait = registry
            .remaining_grace(now)
            .map_or(ACCEPT_SLICE, |r| r.clamp(ACCEPT_MIN, ACCEPT_SLICE));
        let accepted = listener.accept_with_backoff(wait, &mut peer_reject, &mut observer);
        // 目覚めるたびに VM の死活を確かめ、受けた要求は生きている VM にだけ答える（喪失は接続を閉じて終了）。
        if vm.check().is_err() {
            log("error", "vm keeper lost the backend vm");
            fatal = Some(TraitError::new(ErrorCode::Unavailable, "backend vm lost"));
            break;
        }
        match accepted {
            Ok(mut stream) => {
                other_errors = 0;
                let ctx = ServeCtx {
                    registry: &mut registry,
                    vm,
                    stats: &mut stats,
                    pid,
                    record: dir.path(),
                    generation,
                    sealed: &mut sealed,
                };
                let served = serve_one(&mut stream, ctx);
                if served.is_err() {
                    log("warn", "vm keeper request failed");
                }
            }
            Err(e) if e.code() == fandhe_container_plugin::PluginErrorCode::Timeout => {
                // 正常な待ち切れは健全な周回。accept の失敗の「連続」の数え直しに含める。
                other_errors = 0;
            }
            // peer 拒否（UID 不一致）。待ちは `accept_with_backoff` の中で済んでいる。peer UID の取得不能
            // （`Internal`）も中で数えて待ったうえで、下の腕で失敗の連続にも数える（従来どおり）。
            Err(e) if e.code() == fandhe_container_plugin::PluginErrorCode::PermissionDenied => {}
            Err(e) => {
                other_errors += 1;
                if other_errors > MAX_CONSECUTIVE_ACCEPT_ERRORS {
                    fatal = Some(from_plugin(e));
                    break;
                }
                std::thread::sleep(ACCEPT_ERROR_BACKOFF);
            }
        }
        drain_observer(&mut observer);
    }

    // 終了の順序: VM の停止 → socket の削除（listener の drop）→ ロックの解放。
    log(
        "info",
        if fatal.is_some() {
            "vm keeper stopping after a fatal failure"
        } else {
            "vm keeper idle grace elapsed"
        },
    );
    let vm_stop = stop_vm(vm);
    drain_observer(&mut observer);
    drop(listener);
    drop(lock);
    match (fatal, vm_stop) {
        (Some(e), _) | (None, Err(e)) => Err(e),
        (None, Ok(vm_stop)) => Ok(KeeperExit { vm_stop }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use fandhe_container_core::traits::ContainerId;

    /// fork 前の検査は sink の起動とスレッド数の両方を見る。片方だけの回帰でも偽になる（MAC-4・REPAIR-12）。
    #[test]
    fn mac4_threads_absent_requires_both_conditions() {
        assert!(threads_absent(false, true));
        assert!(!threads_absent(true, true));
        assert!(!threads_absent(false, false));
        assert!(!threads_absent(true, false));
    }

    fn id(s: &str) -> ContainerId {
        ContainerId::new(s).expect("valid id")
    }

    #[test]
    fn mac4_op_stats_count_per_op_and_result() {
        let mut s = OpStats::default();
        assert_eq!(s.record(0, reason_index(Reason::Ok)), 1);
        assert_eq!(s.record(0, reason_index(Reason::Ok)), 2);
        assert_eq!(s.record(0, reason_index(Reason::AlreadyRegistered)), 1);
        assert_eq!(s.record(1, reason_index(Reason::NotRegistered)), 1);
        assert_eq!(s.record(9, reason_index(Reason::Ok)), 0);
        assert_eq!(
            op_of(&Request::Relay(super::super::protocol::Relay {
                id: fandhe_container_plugin::MessageId::new(1),
                request: fandhe_container_plugin::RuntimeRequest::Ping,
            })),
            (4, "relay")
        );
        assert_eq!(s.record(4, 1), 1);
        assert_eq!(s.record(4, 0), 1);
        assert_eq!(s.record(4, 1), 2);
    }

    /// 中継の行は種別・結果・失敗のコードと数値だけを持つ（MAC-4・REPAIR-4）。
    #[test]
    fn mac4_2281_relay_line_is_fixed_vocabulary() {
        let ms = Duration::from_millis(3);
        assert_eq!(
            relay_line("ping", None, 2, 1, ms),
            "{\"level\":\"info\",\"event\":\"vm_keeper_op\",\"op\":\"relay\",\"kind\":\"ping\",\"result\":\"ok\",\"count\":2,\"refcount\":1,\"elapsed_us\":3000}\n"
        );
        assert_eq!(
            relay_line("create", Some(ErrorCode::Timeout), 1, 0, ms),
            "{\"level\":\"info\",\"event\":\"vm_keeper_op\",\"op\":\"relay\",\"kind\":\"create\",\"result\":\"error\",\"code\":\"TIMEOUT\",\"count\":1,\"refcount\":0,\"elapsed_us\":3000}\n"
        );
    }

    #[test]
    fn mac4_apply_maps_registry_results_to_reasons() {
        let t0 = Instant::now();
        let mut r = Registry::new(Duration::from_secs(30), t0);
        let reg = apply(&mut r, &Request::Register(id("a")), t0, 7);
        assert_eq!(
            (reg.reason, reg.refcount, reg.keeper_pid),
            (Reason::Ok, 1, 7)
        );
        let dup = apply(&mut r, &Request::Register(id("a")), t0, 7);
        assert_eq!((dup.reason, dup.refcount), (Reason::AlreadyRegistered, 1));
        let unknown = apply(&mut r, &Request::Unregister(id("b")), t0, 7);
        assert_eq!(
            (unknown.reason, unknown.refcount),
            (Reason::NotRegistered, 1)
        );
        let status = apply(&mut r, &Request::Status, t0, 7);
        assert_eq!((status.reason, status.refcount), (Reason::Ok, 1));
        let un = apply(&mut r, &Request::Unregister(id("a")), t0, 7);
        assert_eq!((un.reason, un.refcount), (Reason::Ok, 0));
    }

    /// 書き込みの失敗は、エラーコードが `UNAVAILABLE` でも sealed と数えない（#5236・REPAIR-4）。
    #[test]
    fn repair4_5236_record_failure_with_unavailable_code_is_not_sealed() {
        let e = Err(Failure::RecordFailed(TraitError::new(
            ErrorCode::Unavailable,
            "x",
        )));
        assert_eq!(result_of(&e), (7, "record_failed"));
        assert_eq!(result_of(&Err(Failure::Sealed)), (6, "sealed"));
    }

    #[test]
    fn mac4_2279_record_failure_leaves_registry_unchanged() {
        let t0 = Instant::now();
        let g = Generation::random().expect("generation");
        let mut r = Registry::new(Duration::from_secs(30), t0);
        let missing = Path::new("/nonexistent-fandhe-vm-keeper-2279");
        let mut sealed = false;
        let e = apply_and_record(
            &mut r,
            &Request::Register(id("a")),
            t0,
            7,
            missing,
            g,
            &mut sealed,
        );
        assert_eq!(result_of(&e), (7, "record_failed"));
        let e = e.expect_err("store fails").into_error();
        assert!(!sealed);
        assert_eq!(e.code(), ErrorCode::Internal);
        assert_eq!(r.lookup(&id("a")), Membership::Unknown);
        // 変更の無い要求は記録へ書かない。
        let st = apply_and_record(
            &mut r,
            &Request::State(id("a")),
            t0,
            7,
            missing,
            g,
            &mut sealed,
        )
        .expect("state");
        assert_eq!(st.reason, Reason::NotRegistered);
    }

    /// 置き換え後に `fsync` だけ失敗したら登録簿を記録に合わせ、以後の登録・解除を `UNAVAILABLE` で断る。
    /// 照会は答え、再起動後の読み戻しは置き換え後の記録と一致する。ディレクトリを 0300 にして `fsync` 用の open を
    /// 失敗させる（root では権限が効かないため飛ばす）。
    #[test]
    fn mac4_2279_unsynced_record_updates_registry_and_seals_changes() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = crate::test_root::test_root("fandhe-vm-keeper-server-2279", "unsynced");
        let d = root.to_path_buf();
        let chmod =
            |m| std::fs::set_permissions(&d, std::fs::Permissions::from_mode(m)).expect("chmod");
        chmod(0o300);
        if std::fs::read_dir(&d).is_ok() {
            chmod(0o700);
            return;
        }
        let t0 = Instant::now();
        let g = Generation::random().expect("generation");
        let mut r = Registry::new(Duration::from_secs(30), t0);
        let mut sealed = false;
        let call = |r: &mut Registry, req: Request, sealed: &mut bool| {
            apply_and_record(r, &req, t0, 7, &d, g, sealed)
        };
        let e = call(&mut r, Request::Register(id("a")), &mut sealed);
        assert_eq!(result_of(&e), (7, "record_failed"));
        let e = e.expect_err("unsynced").into_error();
        assert_eq!(e.code(), ErrorCode::Internal);
        assert!(sealed);
        assert_eq!(r.lookup(&id("a")), Membership::Live);
        for req in [Request::Register(id("b")), Request::Unregister(id("a"))] {
            let e = call(&mut r, req, &mut sealed);
            assert_eq!(result_of(&e), (6, "sealed"));
            let e = e.expect_err("sealed").into_error();
            assert_eq!(e.code(), ErrorCode::Unavailable);
            assert_eq!(
                e.message(),
                "the vm keeper membership record is not durable"
            );
        }
        assert_eq!(r.lookup(&id("a")), Membership::Live);
        assert_eq!(r.lookup(&id("b")), Membership::Unknown);
        let st = call(&mut r, Request::State(id("a")), &mut sealed);
        assert_eq!(result_of(&st), (0, "ok"));
        let st = st.expect("state");
        assert_eq!((st.reason, st.refcount), (Reason::Ok, 1));
        chmod(0o700);
        let reloaded = members::load(&d, Generation::random().expect("generation")).expect("load");
        assert_eq!(reloaded.keys().collect::<Vec<_>>(), vec![&id("a")]);
    }

    #[test]
    fn mac4_2279_state_reports_live_lost_and_unknown() {
        let t0 = Instant::now();
        let g = Generation::random().expect("generation");
        let lost = [(id("old"), g)].into_iter().collect();
        let mut r = Registry::with_lost(Duration::from_secs(30), t0, lost);
        apply(&mut r, &Request::Register(id("a")), t0, 7);
        let of = |r: &mut Registry, n| apply(r, &Request::State(id(n)), t0, 7).reason;
        assert_eq!(of(&mut r, "a"), Reason::Ok);
        assert_eq!(of(&mut r, "old"), Reason::VmLost);
        assert_eq!(of(&mut r, "x"), Reason::NotRegistered);
    }

    // plugin の分類が構造化エラーの分類へ写ること（DataLoss は Internal へ倒す）。
    #[test]
    fn mac4_from_plugin_keeps_code_class() {
        let e = from_plugin(fandhe_container_plugin::PluginError::new(
            fandhe_container_plugin::PluginErrorCode::DataLoss,
            "x",
        ));
        assert_eq!(e.code(), ErrorCode::Internal);
    }
}

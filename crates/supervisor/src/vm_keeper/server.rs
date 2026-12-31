//! VM 保持役の受付ループと終了手順（MAC-4・CORE-1・PLUG-12・REPAIR-5）。
//!
//! `vm_keeper::run_main`（bin）と結合試験が [`run`] を呼ぶ。起動手順は 配置ディレクトリの検証 → ロック取得 → 所属記録の
//! 読み込み → VM の起動 → UDS bind → 受付ループ。UDS は `fandhe-container-plugin` の `UdsListener` で、配置ディレクトリの検証・stale socket の検証つき削除・
//! accept ごとの peer UID 照合（不一致は切断して監査イベントを observer へ）を担う。1 接続 1 要求で、要求ごとに期限
//! （[`REQUEST_IO_TIMEOUT`]）を持つ。peer 拒否が続くときは `UdsListener::accept_with_backoff` が上限つきの指数バックオフを
//! 入れ、連続回数と待ちを監査行に載せる（busy loop の防止。`grpc::UdsIncoming` と同じ状態機械。#4684）。
//! ロックの取得後に VM の世代 ID を作って所属記録（`members`）を読み、読めなければ起動しない（fail-closed）。
//! 続けて VM を起動し（`VmLifecycle::start`）、受付の周回ごとに死活を確かめる。登録・解除は
//! 所属記録へ書けたときだけ登録簿へ反映する。中継は専用スレッド 1 本が順に実行する（[`relay_worker`]）。create の中継だけは、
//! ID がこの世代に登録済みのときに限り待ち行列へ入れる（[`create_unregistered`]）。

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Mutex, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use fandhe_container_core::traits::{ContainerId, ErrorCode, TraitError};
use fandhe_container_plugin::peer_backoff::{ACCEPT_ERROR_BACKOFF, PeerRejectBackoff};
use fandhe_container_plugin::{
    Frame, JsonLinesPeerAuthObserver, MessageId, RpcTimeout, RuntimeDir, RuntimeRequest,
    RuntimeResponse, SweepFailure, UdsListener, UdsStream,
};

use super::lock::KeeperLock;
use super::members::{self, Generation};
use super::protocol::{
    NotRelayed, Reason, Relay, Request, Response, encode_relay_reply, relay_kind,
};
use super::registry::{Membership, Registry, Reject};
use super::{
    KeeperConfig, KeeperExit, RELAY_QUEUE_CAP, REQUEST_IO_TIMEOUT, VM_STOP_DEADLINE, VmLifecycle,
    VmStopOutcome, from_plugin,
};

/// socket 名（VM 名は今回は固定の `default`）。
pub(crate) const SOCKET_NAME: &str = "vm-keeper-default.sock";

/// accept 1 回の待ちの上限。参照数が 1 以上の間は猶予の判定が要らないので、この長さで待つ。`UdsListener::accept` は
/// 期限後に接続を取り出さず、期限際に届いた接続は backlog に残って次の周回で受けるため、周回の切れ目で取りこぼさない。
const ACCEPT_SLICE: Duration = Duration::from_secs(30);
/// accept 1 回の待ちの下限（0 にしない）。
const ACCEPT_MIN: Duration = Duration::from_millis(1);
/// peer 拒否以外の accept の失敗がこの回数続いたら保持役を落とす（fail-closed。ロックはプロセス終了で外れる）。
const MAX_CONSECUTIVE_ACCEPT_ERRORS: u32 = 32;
/// 中継の実行の直前に起動役の切断を確かめる読みの期限（[`peer_waiting`]）。
const PEER_PROBE: Duration = Duration::from_millis(1);

/// 構造化ログ 1 行を stderr の sink へ出す（英語の固定文言のみ。パス・UID は含めない。待たない出力経路）。
fn log(level: &'static str, message: &'static str) {
    let line =
        format!("{{\"level\":\"{level}\",\"event\":\"vm_keeper\",\"message\":\"{message}\"}}\n");
    let _ = crate::stderr_sink::stderr().emit(line.into_bytes());
}

/// 要求種別ごとの結果分類別カウント（REPAIR-4）。保持役のプロセス内だけで持ち、1 要求ごとの構造化ログに現在値を載せる。
#[derive(Debug, Default)]
struct OpStats {
    /// `[種別][結果分類]` の件数。種別は `op_of` の 0〜3、結果分類は `result_of` の 0〜7（中継は [`RelayStats`]）。
    counts: [[u64; 8]; 4],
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

/// 中継 1 件の結果（ログの語彙と計数の添字）。`Ok`・`Error` 以外は VM へ渡していない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayOutcome {
    /// VM が応答した。
    Ok,
    /// VM・保持役の失敗を Error の応答で返した。
    Error(ErrorCode),
    /// 実行の直前に起動役が切断していた（応答も書かない）。
    Abandoned,
    /// 終了の手順に入っていた（`UNAVAILABLE` を返した）。
    Stopping,
    /// 待ち行列が満杯だった（`RESOURCE_EXHAUSTED` を返した）。
    QueueFull,
    /// create の ID がこの世代に登録されていなかった（`FAILED_PRECONDITION` を返した）。
    NotRegistered,
}

impl RelayOutcome {
    fn index(self) -> usize {
        match self {
            Self::Ok => 0,
            Self::Error(_) => 1,
            Self::Abandoned => 2,
            Self::Stopping => 3,
            Self::QueueFull => 4,
            Self::NotRegistered => 5,
        }
    }
}

/// 中継の結果別の件数（受付と中継の 2 スレッドが数える）。
#[derive(Debug, Default)]
struct RelayStats {
    counts: [AtomicU64; 6],
}

impl RelayStats {
    /// 1 件数えて結果の行を出す。
    fn log(&self, kind: &str, outcome: RelayOutcome, refcount: u16, started: Instant) {
        let count = self
            .counts
            .get(outcome.index())
            .map_or(0, |c| c.fetch_add(1, Ordering::Relaxed).saturating_add(1));
        let line = relay_line(kind, outcome, count, refcount, started.elapsed());
        let _ = crate::stderr_sink::stderr().emit(line.into_bytes());
    }
}

/// 中継 1 件の結果の行（固定語彙の種別・結果・失敗のコードだけ。要求・応答の本体と ID は写さない）。
fn relay_line(
    kind: &str,
    outcome: RelayOutcome,
    count: u64,
    refcount: u16,
    elapsed: Duration,
) -> String {
    let elapsed_us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
    let outcome = match outcome {
        RelayOutcome::Ok => String::from("\"result\":\"ok\""),
        RelayOutcome::Error(c) => format!("\"result\":\"error\",\"code\":\"{}\"", c.as_str()),
        RelayOutcome::Abandoned => String::from("\"result\":\"abandoned\""),
        RelayOutcome::Stopping => String::from("\"result\":\"stopping\""),
        RelayOutcome::QueueFull => String::from("\"result\":\"queue_full\""),
        RelayOutcome::NotRegistered => String::from("\"result\":\"not_registered\""),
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
        // 中継は登録簿を変えない（`serve_one` が先に中継のスレッドの待ち行列へ渡すため、ここへは来ない）。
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

/// 受付から中継のスレッドへ渡す 1 件（要求を読み終えた接続ごと）。
struct RelayJob {
    stream: UdsStream,
    relay: Relay,
    /// 受けた時点の参照数（ログに載せる）。
    refcount: u16,
}

/// 中継の応答を符号化する。符号化できなければ（上限超えなど）`Internal` の失敗に置き換える。
///
/// - 戻り値: 応答の本体と、Error の応答ならそのコード（成功に変えない）
fn encode_relay(
    id: MessageId,
    result: Result<RuntimeResponse, TraitError>,
) -> Result<(Vec<u8>, Option<ErrorCode>), TraitError> {
    match encode_relay_reply(id, &result) {
        Ok(body) => Ok((body, result.err().map(|e| e.code()))),
        Err(e) => {
            let code = e.code();
            Ok((encode_relay_reply(id, &Err(e))?, Some(code)))
        }
    }
}

fn write_reply(stream: &mut UdsStream, body: Vec<u8>) -> Result<(), TraitError> {
    let timeout = RpcTimeout::new(REQUEST_IO_TIMEOUT).map_err(from_plugin)?;
    let out = Frame::new(body).map_err(from_plugin)?;
    stream.write_frame(&out, timeout).map_err(from_plugin)
}

/// 中継を実行せずに失敗の応答を返す（待ち行列の満杯・終了の手順）。
fn reject_relay(
    job: RelayJob,
    stats: &RelayStats,
    outcome: RelayOutcome,
    reason: NotRelayed,
) -> Result<(), TraitError> {
    let RelayJob {
        mut stream,
        relay,
        refcount,
    } = job;
    let started = Instant::now();
    let (body, _) = encode_relay(relay.id, Err(reason.error()))?;
    stats.log(relay_kind(&relay.request), outcome, refcount, started);
    write_reply(&mut stream, body)
}

/// 中継のスレッドが終わった（panic を含む）ときの致命的な失敗。ログを残し `INTERNAL` を返す（VM の喪失と数えない）。
fn relay_thread_ended() -> TraitError {
    log("error", "vm keeper relay thread ended");
    TraitError::new(ErrorCode::Internal, "vm keeper relay thread ended")
}

/// 受付が目覚めるたびの VM の確かめ。中継の実行中（ロック中）は確かめない（その中継の失敗が VM の異常を返す）。
///
/// - 戻り値: VM の喪失は `UNAVAILABLE`（`backend vm lost`）。ロックの poison は中継のスレッドがロックを持ったまま
///   panic した印で、[`relay_thread_ended`] の `INTERNAL`。どちらでもなければ `None`
fn vm_failure(vm: &Mutex<&mut dyn VmLifecycle>) -> Option<TraitError> {
    let lost = match vm.try_lock() {
        Ok(mut vm) => vm.check().is_err(),
        Err(TryLockError::WouldBlock) => false,
        Err(TryLockError::Poisoned(_)) => return Some(relay_thread_ended()),
    };
    lost.then(|| {
        log("error", "vm keeper lost the backend vm");
        TraitError::new(ErrorCode::Unavailable, "backend vm lost")
    })
}

/// 起動役がまだ応答を待っているか。期限 [`PEER_PROBE`] の間に何も届かなければ待っている。
///
/// 切断（EOF）・余分なバイト・読めない接続は待っていないとみなす（実行しない側へ倒す）。半閉じは EOF と見分けられない
/// ため、起動役は応答を受け取るまで半閉じしない（プロトコルの規則。`protocol` のモジュール doc）。
fn peer_waiting(stream: &mut UdsStream) -> bool {
    let mut byte = [0u8; 1];
    matches!(
        stream.read_within(&mut byte, PEER_PROBE),
        Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
    )
}

/// 中継 1 件を VM へ渡して応答を書く。VM の失敗は Error の応答で返し、成功に変えない。
///
/// - 終了の手順に入っていれば実行せず `UNAVAILABLE` を返す（VM のロックを取った後にも確かめ直す）。
/// - VM のロックを取った後、実行の直前に起動役の切断を確かめ、切れていれば実行も応答もしない（`abandoned`。期限で
///   去った起動役の要求を後から実行しない）。確かめた後に去った場合は実行する（起動役では `Unknown`。設計文書）。
/// - 登録簿・sealed は見ない（create の登録の照合は受付が待ち行列へ入れる前に行う。[`create_unregistered`]）。
fn run_relay(
    job: RelayJob,
    vm: &Mutex<&mut dyn VmLifecycle>,
    stopping: &AtomicBool,
    stats: &RelayStats,
) -> Result<(), TraitError> {
    if stopping.load(Ordering::Acquire) {
        return reject_relay(
            job,
            stats,
            RelayOutcome::Stopping,
            NotRelayed::KeeperStopping,
        );
    }
    let RelayJob {
        mut stream,
        relay,
        refcount,
    } = job;
    let kind = relay_kind(&relay.request);
    let started = Instant::now();
    // 受付の死活確認（最大 10 秒）を待った後でも、去った起動役・終了の手順を見落とさないよう、取った後に確かめる。
    let guard = vm.lock();
    if stopping.load(Ordering::Acquire) {
        drop(guard);
        let job = RelayJob {
            stream,
            relay,
            refcount,
        };
        return reject_relay(
            job,
            stats,
            RelayOutcome::Stopping,
            NotRelayed::KeeperStopping,
        );
    }
    if !peer_waiting(&mut stream) {
        stats.log(kind, RelayOutcome::Abandoned, refcount, started);
        return Ok(());
    }
    let result = match guard {
        Ok(mut vm) => vm.relay(relay.request),
        Err(_) => Err(NotRelayed::VmStatePoisoned.error()),
    };
    let (body, code) = encode_relay(relay.id, result)?;
    stats.log(
        kind,
        code.map_or(RelayOutcome::Ok, RelayOutcome::Error),
        refcount,
        started,
    );
    write_reply(&mut stream, body)
}

/// 中継のスレッドの本体。送り手が閉じるまで 1 件ずつ実行する（VM への操作は受付の死活確認と排他）。
fn relay_worker(
    jobs: Receiver<RelayJob>,
    vm: &Mutex<&mut dyn VmLifecycle>,
    stopping: &AtomicBool,
    stats: &RelayStats,
) {
    while let Ok(job) = jobs.recv() {
        if run_relay(job, vm, stopping, stats).is_err() {
            log("warn", "vm keeper request failed");
        }
    }
}

/// 1 要求の処理が触る受付ループの状態（[`serve_one`] の引数をまとめる）。
struct ServeCtx<'a> {
    registry: &'a mut Registry,
    /// 中継のスレッドへの待ち行列。
    relays: &'a SyncSender<RelayJob>,
    relay_stats: &'a RelayStats,
    stats: &'a mut OpStats,
    /// 保持役の pid（応答に載せる）。
    pid: u32,
    /// 所属記録のディレクトリ。
    record: &'a Path,
    generation: Generation,
    /// 所属記録の永続を確かめられなくなったら立つ（[`apply_and_record`]）。
    sealed: &'a mut bool,
    /// 待ち行列の受け手が無い（中継のスレッドが終わった）と分かったら立つ。受付ループは停止の手順へ移る。
    relay_gone: &'a mut bool,
}

/// create の中継で、ID がこの世代に登録されていない（`Live` でない）か。
///
/// 登録の後に保持役が入れ替わると、旧世代の所属は `Lost` で読まれ参照数に入らない。そのまま作ると猶予の後に VM が
/// 止まるので、作らせない。照合は待ち行列へ入れる時点で、実行までの間の解除は見ない（解除は起動役の後始末か delete）。
fn create_unregistered(registry: &Registry, relay: &Relay) -> bool {
    match &relay.request {
        RuntimeRequest::Create(body) => !ContainerId::new(body.id.as_str())
            .is_ok_and(|id| registry.lookup(&id) == Membership::Live),
        _ => false,
    }
}

/// 1 接続の 1 要求を処理する。失敗は呼び出し側が接続を捨てる（受付ループは継続する）。
fn serve_one(mut stream: UdsStream, ctx: ServeCtx<'_>) -> Result<(), TraitError> {
    let ServeCtx {
        registry,
        relays,
        relay_stats,
        stats,
        pid,
        record,
        generation,
        sealed,
        relay_gone,
    } = ctx;
    let timeout = RpcTimeout::new(REQUEST_IO_TIMEOUT).map_err(from_plugin)?;
    let frame = stream.read_frame(timeout).map_err(from_plugin)?;
    let request = match Request::decode(frame.payload())? {
        Request::Relay(relay) => {
            let refcount = u16::try_from(registry.refcount()).unwrap_or(u16::MAX);
            let unregistered = create_unregistered(registry, &relay);
            let job = RelayJob {
                stream,
                relay,
                refcount,
            };
            if unregistered {
                return reject_relay(
                    job,
                    relay_stats,
                    RelayOutcome::NotRegistered,
                    NotRelayed::CreateNotRegistered,
                );
            }
            return match relays.try_send(job) {
                Ok(()) => Ok(()),
                Err(TrySendError::Full(job)) => reject_relay(
                    job,
                    relay_stats,
                    RelayOutcome::QueueFull,
                    NotRelayed::QueueFull,
                ),
                Err(TrySendError::Disconnected(job)) => {
                    *relay_gone = true;
                    reject_relay(
                        job,
                        relay_stats,
                        RelayOutcome::Stopping,
                        NotRelayed::KeeperStopping,
                    )
                }
            };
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

/// 残骸の掃除の失敗の知らせ。drop で stderr の sink へ 1 行出す（REPAIR-4）。
///
/// 出すと専用スレッドができるので、VM の起動（fork する）が済むまで持つ。途中で戻る道でも drop が出す。
pub(super) struct SweepNotice(Option<SweepFailure>);

impl Drop for SweepNotice {
    fn drop(&mut self) {
        if let Some(failure) = self.0.take() {
            let line = failure.to_json_line() + "\n";
            let _ = crate::stderr_sink::stderr().emit(line.into_bytes());
        }
    }
}

/// 配置ディレクトリを用意する。スレッドを作らず、掃除の失敗は [`SweepNotice`] で返す。
pub(super) fn prepare_dir(base: &Path) -> Result<(RuntimeDir, SweepNotice), TraitError> {
    let mut swept = SweepNotice(None);
    let dir = RuntimeDir::ensure_under_with_notice(base, &mut |failure| swept.0 = Some(failure))
        .map_err(from_plugin)?;
    Ok((dir, swept))
}

/// 保持役を実行する。猶予後に終了すると [`KeeperExit`] を返す。
///
/// - 前提: `base` は配置ディレクトリの基底（絶対パス・自 UID 所有・存在すること）
/// - エラー: ロックを取れなければ `FAILED_PRECONDITION` で VM を起動せず返る。呼ぶ前にスレッドを作っていても
///   `FAILED_PRECONDITION` で起動せず返る。VM の起動の失敗はそのエラーで、bind 前に返る。VM の喪失は `UNAVAILABLE`
///   （`backend vm lost`）、中継のスレッドを作れない・途中で終わったら（panic を含む）`INTERNAL`、猶予後の VM の停止の失敗はそのエラーで、
///   いずれも停止の手順を通してから返る（先に起きた方が優先）
pub fn run(
    config: &KeeperConfig,
    base: &Path,
    vm: &mut dyn VmLifecycle,
) -> Result<KeeperExit, TraitError> {
    let (dir, swept) = prepare_dir(base)?;
    run_in(config, &dir, swept, vm)
}

/// [`run`] の本体。`dir` と `swept` は [`prepare_dir`] の戻り値。
pub(super) fn run_in(
    config: &KeeperConfig,
    dir: &RuntimeDir,
    swept: SweepNotice,
    vm: &mut dyn VmLifecycle,
) -> Result<KeeperExit, TraitError> {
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
    drop(swept);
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
    let mut registry = Registry::with_lost(config.idle_grace(), Instant::now(), lost)
        .with_capacity(config.capacity());
    let mut observer = JsonLinesPeerAuthObserver::new();
    // peer 拒否の連続回数と待ち。解除は合格した接続の受理だけ（待ち切れでは解除しない。#2438 と同じ）。
    let mut peer_reject = PeerRejectBackoff::default();
    let mut other_errors: u32 = 0;
    let mut stats = OpStats::default();
    let relay_stats = RelayStats::default();
    // 所属記録の永続を確かめられなくなったら立つ（以後の登録・解除を断る。`apply_and_record`）。
    let mut sealed = false;
    let mut relay_gone = false;
    // VM への操作（死活確認・中継・停止）を直列にする。受付は `try_lock` だけで、中継の間も待たない。
    let vm = Mutex::new(vm);
    let stopping = AtomicBool::new(false);
    let (relay_tx, relay_rx) = mpsc::sync_channel::<RelayJob>(RELAY_QUEUE_CAP);

    // 受付ループの致命的な失敗（accept の連続失敗・VM の喪失・中継のスレッドの異常）。停止順
    // （中継のスレッドの join → VM stop → listener drop → lock 解放）を飛ばさないため、退避して後段を必ず通す。
    let fatal = std::thread::scope(|s| {
        let worker = std::thread::Builder::new()
            .name(String::from("vm-keeper-relay"))
            .spawn_scoped(s, || relay_worker(relay_rx, &vm, &stopping, &relay_stats));
        let (worker, mut fatal) = match worker {
            Ok(w) => (Some(w), None),
            Err(_) => {
                log("error", "vm keeper failed to start the relay thread");
                let e = TraitError::new(ErrorCode::Internal, "vm keeper relay thread failed");
                (None, Some(e))
            }
        };
        while let Some(w) = &worker {
            let now = Instant::now();
            if registry.should_exit(now) {
                break;
            }
            let wait = registry
                .remaining_grace(now)
                .map_or(ACCEPT_SLICE, |r| r.clamp(ACCEPT_MIN, ACCEPT_SLICE));
            let accepted = listener.accept_with_backoff(wait, &mut peer_reject, &mut observer);
            if w.is_finished() {
                fatal = Some(relay_thread_ended());
                break;
            }
            // 受けた要求は生きている VM にだけ答える（失敗なら接続を閉じて終了）。
            if let Some(e) = vm_failure(&vm) {
                fatal = Some(e);
                break;
            }
            match accepted {
                Ok(stream) => {
                    other_errors = 0;
                    let ctx = ServeCtx {
                        registry: &mut registry,
                        relays: &relay_tx,
                        relay_stats: &relay_stats,
                        stats: &mut stats,
                        pid,
                        record: dir.path(),
                        generation,
                        sealed: &mut sealed,
                        relay_gone: &mut relay_gone,
                    };
                    if serve_one(stream, ctx).is_err() {
                        log("warn", "vm keeper request failed");
                    }
                    if relay_gone {
                        fatal = Some(relay_thread_ended());
                        break;
                    }
                }
                Err(e) if e.code() == fandhe_container_plugin::PluginErrorCode::Timeout => {
                    // 正常な待ち切れは健全な周回。accept の失敗の「連続」の数え直しに含める。
                    other_errors = 0;
                }
                // peer 拒否（UID 不一致）。待ちは `accept_with_backoff` の中で済んでいる。peer UID の取得不能
                // （`Internal`）も中で数えて待ったうえで、下の腕で失敗の連続にも数える（従来どおり）。
                Err(e)
                    if e.code() == fandhe_container_plugin::PluginErrorCode::PermissionDenied => {}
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
        // 終了の順序: 中継のスレッドの join → VM の停止 → socket の削除（listener の drop）→ ロックの解放。
        // 停止の始まりは実行中の中継（最大で中継の期限）を待つ前に出す。
        log(
            "info",
            if fatal.is_some() {
                "vm keeper stopping after a fatal failure"
            } else {
                "vm keeper idle grace elapsed"
            },
        );
        // 待ち行列に残った中継は実行せず `UNAVAILABLE` を返させ、実行中の 1 件の終わりを待つ。
        stopping.store(true, Ordering::Release);
        drop(relay_tx);
        if worker.is_some_and(|w| w.join().is_err()) && fatal.is_none() {
            fatal = Some(relay_thread_ended());
        }
        fatal
    });

    let vm_stop = stop_vm(vm.into_inner().unwrap_or_else(PoisonError::into_inner));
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
        // 中継は `RelayStats` が数える（受付と中継の 2 スレッドから）。
        assert_eq!(s.record(4, 0), 0);
    }

    /// 中継の件数は結果ごとに数え、2 スレッドから数えても失われない（MAC-4・REPAIR-4）。
    #[test]
    fn mac4_2281_relay_stats_count_per_outcome() {
        let s = RelayStats::default();
        let t = Instant::now();
        std::thread::scope(|sc| {
            for _ in 0..2 {
                sc.spawn(|| {
                    for _ in 0..100 {
                        s.log("ping", RelayOutcome::Abandoned, 0, t);
                    }
                });
            }
        });
        s.log("ping", RelayOutcome::Error(ErrorCode::Internal), 0, t);
        let counts: Vec<u64> = s.counts.iter().map(|c| c.load(Ordering::Relaxed)).collect();
        assert_eq!(counts, vec![0, 1, 200, 0, 0, 0]);
    }

    /// `check` だけを答える偽の VM。
    struct CheckVm(Result<(), ErrorCode>);

    impl VmLifecycle for CheckVm {
        fn start(&mut self) -> Result<(), TraitError> {
            Ok(())
        }
        fn check(&mut self) -> Result<(), TraitError> {
            self.0.map_err(|c| TraitError::new(c, "x"))
        }
        fn stop(&mut self, _: Duration) -> Result<super::super::VmStopOutcome, TraitError> {
            Ok(super::super::VmStopOutcome::Stopped)
        }
        fn relay(
            &mut self,
            _: fandhe_container_plugin::RuntimeRequest,
        ) -> Result<RuntimeResponse, TraitError> {
            Err(TraitError::new(ErrorCode::Internal, "x"))
        }
    }

    /// 中継のスレッドが VM のロックを持ったまま panic したら、VM の喪失ではなく `INTERNAL` の終了にする（MAC-4・REPAIR-12）。
    #[test]
    fn mac4_2281_poisoned_vm_lock_is_relay_thread_end_not_vm_loss() {
        let mut gone = CheckVm(Err(ErrorCode::Unavailable));
        let lost = vm_failure(&Mutex::new(&mut gone as &mut dyn VmLifecycle)).expect("lost");
        assert_eq!(
            (lost.code(), lost.message()),
            (ErrorCode::Unavailable, "backend vm lost")
        );
        let mut live = CheckVm(Ok(()));
        let vm: Mutex<&mut dyn VmLifecycle> = Mutex::new(&mut live);
        assert!(vm_failure(&vm).is_none());
        std::thread::scope(|s| {
            let held = s.spawn(|| {
                let _guard = vm.lock();
                panic!("relay panicked while holding the vm lock");
            });
            assert!(held.join().is_err());
        });
        let e = vm_failure(&vm).expect("poisoned");
        assert_eq!(
            (e.code(), e.message()),
            (ErrorCode::Internal, "vm keeper relay thread ended")
        );
    }

    /// 待ち行列の受け手が無ければ中継を `UNAVAILABLE` で断り、受付ループへ停止を知らせる（MAC-4・REPAIR-12）。
    #[test]
    fn mac4_2281_disconnected_relay_queue_signals_relay_gone() {
        use super::super::protocol::decode_relay_reply;
        use fandhe_container_plugin::RuntimeRequest;
        let root = crate::test_root::test_root_at(std::path::PathBuf::from(format!(
            "/tmp/vmk-{}-gone",
            std::process::id()
        )));
        let sock = root.join("s");
        let listener = UdsListener::bind(&sock).expect("bind");
        let peer = std::thread::spawn(move || {
            let mut observer = JsonLinesPeerAuthObserver::new();
            let mut c =
                UdsStream::connect(&sock, Duration::from_secs(10), &mut observer).expect("connect");
            let t = RpcTimeout::new(Duration::from_secs(10)).expect("timeout");
            let req = Request::Relay(Relay {
                id: MessageId::new(9),
                request: RuntimeRequest::Ping,
            });
            let frame = Frame::new(req.encode().expect("encode")).expect("frame");
            c.write_frame(&frame, t).expect("write");
            let reply = c.read_frame(t).expect("reply");
            decode_relay_reply(reply.payload(), MessageId::new(9)).expect("decode")
        });
        let mut observer = JsonLinesPeerAuthObserver::new();
        let stream = listener
            .accept(Duration::from_secs(10), &mut observer)
            .expect("accept");
        let (tx, rx) = mpsc::sync_channel::<RelayJob>(1);
        drop(rx);
        let mut registry = Registry::new(Duration::from_secs(30), Instant::now());
        let relay_stats = RelayStats::default();
        let mut stats = OpStats::default();
        let (mut sealed, mut relay_gone) = (false, false);
        let ctx = ServeCtx {
            registry: &mut registry,
            relays: &tx,
            relay_stats: &relay_stats,
            stats: &mut stats,
            pid: 7,
            record: Path::new("/nonexistent-fandhe-vm-keeper-2281"),
            generation: Generation::random().expect("generation"),
            sealed: &mut sealed,
            relay_gone: &mut relay_gone,
        };
        serve_one(stream, ctx).expect("serve");
        assert!(relay_gone);
        let e = peer.join().expect("peer").expect_err("rejected");
        assert_eq!(
            (e.code(), e.message()),
            (ErrorCode::Unavailable, "the vm keeper is stopping")
        );
    }

    /// 偽の起動役から中継を 1 件送って `serve_one` に通す。戻り値は 待ち行列に入った件数と、起動役が受けた応答
    /// （待ち行列に入った要求は応答せず閉じるので `None`）。
    fn serve_relay(
        tag: &str,
        registry: &mut Registry,
        request: RuntimeRequest,
    ) -> (usize, Option<Result<RuntimeResponse, TraitError>>) {
        use super::super::protocol::decode_relay_reply;
        let root = crate::test_root::test_root_at(std::path::PathBuf::from(format!(
            "/tmp/vmk-{}-{tag}",
            std::process::id()
        )));
        let sock = root.join("s");
        let listener = UdsListener::bind(&sock).expect("bind");
        let peer = std::thread::spawn(move || {
            let mut observer = JsonLinesPeerAuthObserver::new();
            let mut c =
                UdsStream::connect(&sock, Duration::from_secs(10), &mut observer).expect("connect");
            let t = RpcTimeout::new(Duration::from_secs(10)).expect("timeout");
            let req = Request::Relay(Relay {
                id: MessageId::new(9),
                request,
            });
            let frame = Frame::new(req.encode().expect("encode")).expect("frame");
            c.write_frame(&frame, t).expect("write");
            let reply = c.read_frame(t).ok()?;
            Some(decode_relay_reply(reply.payload(), MessageId::new(9)).expect("decode"))
        });
        let mut observer = JsonLinesPeerAuthObserver::new();
        let stream = listener
            .accept(Duration::from_secs(10), &mut observer)
            .expect("accept");
        let (tx, rx) = mpsc::sync_channel::<RelayJob>(1);
        let relay_stats = RelayStats::default();
        let mut stats = OpStats::default();
        let (mut sealed, mut relay_gone) = (false, false);
        let ctx = ServeCtx {
            registry,
            relays: &tx,
            relay_stats: &relay_stats,
            stats: &mut stats,
            pid: 7,
            record: Path::new("/nonexistent-fandhe-vm-keeper-2281"),
            generation: Generation::random().expect("generation"),
            sealed: &mut sealed,
            relay_gone: &mut relay_gone,
        };
        serve_one(stream, ctx).expect("serve");
        assert!(!relay_gone);
        // 入った要求は応答せずに閉じ、起動役の読みを終わらせる。
        let queued = rx.try_iter().count();
        (queued, peer.join().expect("peer"))
    }

    /// create の中継は、ID がこの世代に `Live` で登録されているときだけ待ち行列へ入れる。未登録・失われた世代の所属は
    /// plugin へ渡さず `FAILED_PRECONDITION` の固定文言で断る。create 以外は登録簿を見ない（MAC-4・REPAIR-12）。
    #[test]
    fn mac4_2281_create_relay_requires_live_registration() {
        use super::super::protocol::MSG_CREATE_NOT_REGISTERED;
        use fandhe_container_plugin::runtime_rpc::{
            CreateBody, RuntimeAnnotations, RuntimeBundle, RuntimeId,
        };
        let create = |s: &str| {
            RuntimeRequest::Create(CreateBody {
                id: RuntimeId::new(s).expect("id"),
                bundle: RuntimeBundle::new("/b").expect("bundle"),
                annotations: RuntimeAnnotations::new([]).expect("annotations"),
                instance: None,
            })
        };
        let now = Instant::now();
        let lost = std::collections::HashMap::from([(
            id("old"),
            Generation::random().expect("generation"),
        )]);
        let mut registry = Registry::with_lost(Duration::from_secs(30), now, lost);
        registry.register(id("live")).expect("register");
        let refused = Some(Err((
            ErrorCode::FailedPrecondition,
            MSG_CREATE_NOT_REGISTERED.to_string(),
        )));
        let view = |(n, r): (usize, Option<Result<RuntimeResponse, TraitError>>)| {
            (
                n,
                r.map(|r| r.map_err(|e| (e.code(), e.message().to_string()))),
            )
        };
        assert_eq!(
            view(serve_relay("cu", &mut registry, create("unknown"))),
            (0, refused.clone())
        );
        assert_eq!(
            view(serve_relay("cl", &mut registry, create("old"))),
            (0, refused)
        );
        assert_eq!(
            view(serve_relay("cv", &mut registry, create("live"))),
            (1, None)
        );
        assert_eq!(
            view(serve_relay("pu", &mut registry, RuntimeRequest::Ping)),
            (1, None)
        );
        assert_eq!(registry.lookup(&id("old")), Membership::Lost);
    }

    /// 中継の行は種別・結果・失敗のコードと数値だけを持つ（MAC-4・REPAIR-4）。
    #[test]
    fn mac4_2281_relay_line_is_fixed_vocabulary() {
        let ms = Duration::from_millis(3);
        assert_eq!(
            relay_line("ping", RelayOutcome::Ok, 2, 1, ms),
            "{\"level\":\"info\",\"event\":\"vm_keeper_op\",\"op\":\"relay\",\"kind\":\"ping\",\"result\":\"ok\",\"count\":2,\"refcount\":1,\"elapsed_us\":3000}\n"
        );
        assert_eq!(
            relay_line("create", RelayOutcome::Error(ErrorCode::Timeout), 1, 0, ms),
            "{\"level\":\"info\",\"event\":\"vm_keeper_op\",\"op\":\"relay\",\"kind\":\"create\",\"result\":\"error\",\"code\":\"TIMEOUT\",\"count\":1,\"refcount\":0,\"elapsed_us\":3000}\n"
        );
        for (outcome, name) in [
            (RelayOutcome::Abandoned, "abandoned"),
            (RelayOutcome::Stopping, "stopping"),
            (RelayOutcome::QueueFull, "queue_full"),
            (RelayOutcome::NotRegistered, "not_registered"),
        ] {
            assert_eq!(
                relay_line("kill", outcome, 1, 0, ms),
                format!(
                    "{{\"level\":\"info\",\"event\":\"vm_keeper_op\",\"op\":\"relay\",\"kind\":\"kill\",\"result\":\"{name}\",\"count\":1,\"refcount\":0,\"elapsed_us\":3000}}\n"
                )
            );
        }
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

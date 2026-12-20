//! VM 保持役の起動役側（CLI・plugin-macos アダプタが使う予定の窓口。MAC-4・PLUG-12・REPAIR-5）。
//!
//! 呼び出し元は #2281（plugin-macos アダプタ）と W8 #4705 の CLI で、現時点では結合試験だけが使う（未配線。REPAIR-3）。
//! 1 要求ごとに接続する（保持役は 1 接続 1 要求）。接続時に保持役の peer UID が自 UID であることを `UdsStream::connect` が
//! 照合する。peer 拒否の監査イベントは起動役では出力せず、`PermissionDenied` のエラーとして返す。
//!
//! [`KeeperClient::ensure_running`] は「照会 → 失敗なら保持役を起動 → 期限まで照会をポーリング」で、ロックの競合は
//! 保持役同士が flock で決める（負けた保持役は `FAILED_PRECONDITION` で終わり、起動役は勝った側へつながる）。
//! 起動した子がそれ以外の理由で応答前に終わったら、待たずにその失敗を返す（成功・期限切れと取り違えない）。

use std::io;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use fandhe_container_core::oci_runtime::{OCI_EXIT_FAILED_PRECONDITION, exit_code_for};
use fandhe_container_core::traits::{ContainerId, ErrorCode, TraitError};
use fandhe_container_plugin::{
    Frame, JsonLinesPeerAuthObserver, MessageId, RESIDENT_START_TIMEOUT_DEFAULT, RpcTimeout,
    RuntimeDir, RuntimeRequest, RuntimeResponse, UDS_RPC_TIMEOUT_MAX, UdsStream,
};

use super::members::CaseVariant;
use super::protocol::{Relay, Request, Response, decode_relay_reply};
use super::server::SOCKET_NAME;
use super::{REQUEST_IO_TIMEOUT, from_plugin};

/// 保持役が起動していない場合の待ちの既定（plugin 側の常駐 plugin の起動予算と同じ 10 秒）。
pub const ENSURE_RUNNING_TIMEOUT_DEFAULT: Duration = RESIDENT_START_TIMEOUT_DEFAULT;

/// 接続 1 回の待ち。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// 起動直後の存在確認の接続の待ち（居なければすぐ起動に進む）。
const PROBE_CONNECT_TIMEOUT: Duration = Duration::from_millis(200);
/// `ensure_running` の `deadline` の上限（これを超える値は `InvalidArgument`）。
pub const ENSURE_RUNNING_TIMEOUT_MAX: Duration = Duration::from_secs(60);
/// 単発の要求（status / register / unregister）の総予算。
const CALL_BUDGET: Duration = Duration::from_secs(5);
/// 残り時間が尽きかけでも 0 の待ちを作らないための下限。
const MIN_STEP: Duration = Duration::from_millis(1);
/// 書き込み後に総期限を過ぎた場合でも応答の読み取りに与える下限（応答を捨てない。有界）。
const READ_GRACE: Duration = Duration::from_millis(50);
/// 中継の総予算（接続 2 秒 + 書き込み 2 秒 + 応答待ち 10 秒に余裕を足した値）。
pub const RELAY_BUDGET: Duration = Duration::from_secs(15);
/// 中継の応答待ちの上限（保持役の plugin 往復の期限と同じ 10 秒）。
const RELAY_READ_MAX: Duration = UDS_RPC_TIMEOUT_MAX;
/// 中継の照合用 ID（1 接続 1 要求のため固定）。
const RELAY_ID: u64 = 1;
/// 起動後のポーリング間隔。
const POLL_INTERVAL: Duration = Duration::from_millis(20);

/// 保持役への窓口。
#[derive(Debug, Clone)]
pub struct KeeperClient {
    socket: PathBuf,
    share: PathBuf,
    dir: PathBuf,
}

impl KeeperClient {
    /// 基底ディレクトリ（保持役の `--base` と同じ）から窓口を作る。配置ディレクトリを検証して作成する（PLUG-12）。
    pub fn new(base: &Path) -> Result<Self, TraitError> {
        let dir = RuntimeDir::ensure_under(base).map_err(from_plugin)?;
        let socket = dir.socket_path(SOCKET_NAME).map_err(from_plugin)?;
        let share = dir.path().join(super::backend::SHARE_DIR_NAME);
        Ok(Self {
            socket,
            share,
            dir: dir.path().to_path_buf(),
        })
    }

    /// 所属記録にある `id` の行を読む（[`super::members::recorded`]。保持役を起動せず、止まっていても読める）。
    pub fn recorded(&self, id: &ContainerId) -> Result<super::members::Membership, TraitError> {
        super::members::recorded(&self.dir, id)
    }

    /// 所属記録にある、`id` と大文字小文字だけが違う ID の行を探す（[`super::members::recorded_case_variant`]）。
    pub fn recorded_case_variant(&self, id: &ContainerId) -> Result<CaseVariant, TraitError> {
        super::members::recorded_case_variant(&self.dir, id)
    }

    /// plugin-macos へ渡す共有ルート（保持役が起動時に 0700 で作る。中身の検証は使う側が行う）。
    pub fn share_root(&self) -> &Path {
        &self.share
    }

    /// 保持役の socket のパス（`base` 直下。保持役の bind 先と同じ）。
    pub fn socket_path(&self) -> &Path {
        &self.socket
    }

    /// 1 要求を送る。接続・送受信・やり直しのすべてを `deadline` までに収める（REPAIR-5）。
    ///
    /// やり直しは `Unavailable` のときに新しい接続で 1 回だけで、二重には実行しない（MAC-4 の参照管理）:
    /// - 書き始めた後の `Unavailable` は、全量を送る前の切断だけ。保持役は全量を読めないと実行しないので再送してよい
    /// - 全量を書いた後の `write_frame` の失敗は `Timeout` か `Internal` で、再送しない（`UdsStream::write_frame` の契約）
    /// - 書き終えた後（応答の読み取り）の失敗は適用済みかもしれず、読むだけの `Status`・`State` だけ再送する
    fn call(
        &self,
        request: &Request,
        connect_timeout: Duration,
        deadline: Instant,
    ) -> Result<Response, TraitError> {
        let mut sent = Sent::No;
        match self.call_once(request, connect_timeout, deadline, &mut sent) {
            Err(e)
                if e.code() == ErrorCode::Unavailable
                    && (sent != Sent::Written
                        || matches!(request, Request::Status | Request::State(_))) =>
            {
                self.call_once(request, connect_timeout, deadline, &mut sent)
            }
            other => other,
        }
    }

    fn call_once(
        &self,
        request: &Request,
        connect_timeout: Duration,
        deadline: Instant,
        sent: &mut Sent,
    ) -> Result<Response, TraitError> {
        let reply = self.exchange_once(
            request.encode()?,
            connect_timeout,
            REQUEST_IO_TIMEOUT,
            deadline,
            sent,
        )?;
        // 期限直後に届いた成功応答も捨てない（読み取り自体は期限つきで有界。捨てると準備済みの保持役を
        // 起動役が SIGKILL しうる）。
        Response::decode(reply.payload())
    }

    /// 1 接続で payload を送り、応答のフレームを受ける。書き始める直前に `sent` を `Started`、書き終えたら
    /// `Written` にする。`Started` の失敗は code で読み分ける（`Unavailable` なら全量は送れていない。ほかは全量を
    /// 書いた後かもしれない）。中継は読み分けず、書き始めた後を一律に送った扱いにする（[`relay_error`]）。
    ///
    /// 読み取りの待ちは `read_max` と総期限の残り（下限 `READ_GRACE`）の短い方。書き終えても応答を受け取るまで
    /// 半閉じしない（保持役は EOF を去った印と見る。`protocol` のモジュール doc）。
    fn exchange_once(
        &self,
        payload: Vec<u8>,
        connect_timeout: Duration,
        read_max: Duration,
        deadline: Instant,
        sent: &mut Sent,
    ) -> Result<Frame, TraitError> {
        let remaining = remaining_until(deadline)?;
        // 起動役側の peer 拒否はエラーとして返すため、観測用の受け手は捨てる。
        let mut observer = JsonLinesPeerAuthObserver::new();
        let mut stream = UdsStream::connect(
            &self.socket,
            connect_timeout.min(remaining).max(MIN_STEP),
            &mut observer,
        )
        .map_err(from_plugin)?;
        let io_timeout = REQUEST_IO_TIMEOUT
            .min(remaining_until(deadline)?)
            .max(MIN_STEP);
        let timeout = RpcTimeout::new(io_timeout).map_err(from_plugin)?;
        let frame = Frame::new(payload).map_err(from_plugin)?;
        #[cfg(test)]
        tests::before_write(&mut stream);
        *sent = Sent::Started;
        stream.write_frame(&frame, timeout).map_err(from_plugin)?;
        // 以後の失敗は、サーバーが要求を適用した後かもしれない。
        *sent = Sent::Written;
        // 書き込み後に総期限を過ぎていても、届いている応答を捨てないよう読み取りを短い下限つきで試みる
        // （読み取りは有界。期限切れ後の上乗せは `READ_GRACE` まで）。
        let read_budget = remaining_until(deadline).unwrap_or(Duration::ZERO);
        let timeout = RpcTimeout::new(read_max.min(read_budget.max(READ_GRACE)).max(MIN_STEP))
            .map_err(from_plugin)?;
        stream.read_frame(timeout).map_err(from_plugin)
    }

    /// 単発の要求の総予算つきで送る。
    fn call_budgeted(&self, request: &Request) -> Result<Response, TraitError> {
        let deadline = Instant::now()
            .checked_add(CALL_BUDGET)
            .ok_or_else(deadline_error)?;
        self.call(request, CONNECT_TIMEOUT, deadline)
    }

    /// 参照数と保持役の pid を照会する。
    pub fn status(&self) -> Result<Response, TraitError> {
        self.call_budgeted(&Request::Status)
    }

    /// コンテナ 1 件を登録する。
    pub fn register(&self, id: &ContainerId) -> Result<Response, TraitError> {
        self.call_budgeted(&Request::Register(id.clone()))
    }

    /// コンテナ 1 件の登録を外す。
    pub fn unregister(&self, id: &ContainerId) -> Result<Response, TraitError> {
        self.call_budgeted(&Request::Unregister(id.clone()))
    }

    /// コンテナ 1 件の所属を照会する（失われた VM のものなら `Reason::VmLost`）。
    pub fn state(&self, id: &ContainerId) -> Result<Response, TraitError> {
        self.call_budgeted(&Request::State(id.clone()))
    }

    /// 要求 1 件を保持役経由で常駐の plugin-macos へ中継し、応答を返す（MAC-4）。
    ///
    /// - エラー: 実行の有無で [`RelayError`] に分ける。失敗を成功に変えない。応答の種別が要求に合わない
    ///   （ping に pong、delete に deleted、ほかに status でない）なら `Unknown`（`Internal`）
    /// - やり直し: 書き始める前（接続まで）の `Unavailable` だけ 1 回。書き始めた後は、書き込みの途中や
    ///   書き終えた直後の期限確認・期限の復元の失敗も含めて再送しない（二重に実行しない）
    /// - 期限: 総予算 [`RELAY_BUDGET`]。期限切れは `Timeout`（書き始める前なら `NotSent`、後なら `Unknown`）
    pub fn relay(&self, request: &RuntimeRequest) -> Result<RuntimeResponse, RelayError> {
        let deadline = Instant::now()
            .checked_add(RELAY_BUDGET)
            .ok_or_else(|| RelayError::NotSent(relay_timeout()))?;
        let payload = Request::Relay(Relay {
            id: MessageId::new(RELAY_ID),
            request: request.clone(),
        })
        .encode()
        .map_err(RelayError::NotSent)?;
        let mut sent = Sent::No;
        let exchange = |payload, sent: &mut Sent| {
            self.exchange_once(payload, CONNECT_TIMEOUT, RELAY_READ_MAX, deadline, sent)
        };
        let reply = match exchange(payload.clone(), &mut sent) {
            Err(e) if e.code() == ErrorCode::Unavailable && sent == Sent::No => {
                exchange(payload, &mut sent)
            }
            other => other,
        };
        let reply = reply.map_err(|e| relay_error(sent, e))?;
        let response = decode_relay_reply(reply.payload(), MessageId::new(RELAY_ID))
            .map_err(RelayError::Unknown)?
            .map_err(RelayError::Replied)?;
        if !reply_kind_matches(request, &response) {
            return Err(RelayError::Unknown(TraitError::new(
                ErrorCode::Internal,
                "the vm keeper relay reply does not match the request",
            )));
        }
        Ok(response)
    }

    /// 保持役が応答する状態にして、その時点の照会結果を返す。
    ///
    /// - 戻り値: 照会に応答があったときだけ `Ok`。すでに居れば `spawn` を呼ばず `Child` は `None`
    /// - 待ち: 居なければ `spawn` で 1 回起動し、`deadline` まで照会をポーリングする。子が `FAILED_PRECONDITION`（ロック
    ///   競合の負け）で終わっても勝った側を待つ
    /// - エラー: 子がそれ以外で応答前に終わったら、待たずに終了コードの写すエラー（0・シグナルは `Internal`）。期限切れは
    ///   子が終わっていればその写すエラー、生きていれば `Timeout`。peer 拒否は `PermissionDenied`
    /// - 子は SIGKILL しない（応答を始めた子は他クライアントの登録を受け付ける共有の保持役でありうる。MAC-4）。
    ///   戻り値の `Child` は呼び出し側が、失敗時の子は回収簿が回収する
    pub fn ensure_running(
        &self,
        spawn: impl FnOnce() -> io::Result<Child>,
        deadline: Duration,
    ) -> Result<(Response, Option<Child>), TraitError> {
        if deadline.is_zero() || deadline > ENSURE_RUNNING_TIMEOUT_MAX {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "the vm keeper start deadline is out of range",
            ));
        }
        // 入口で総期限を確定し、以後の接続・送受信・再試行・sleep をすべてこの残り時間で制限する。
        let limit = Instant::now()
            .checked_add(deadline)
            .ok_or_else(deadline_error)?;
        match self.call(&Request::Status, PROBE_CONNECT_TIMEOUT, limit) {
            Ok(resp) => return Ok((resp, None)),
            Err(e) if e.code() == ErrorCode::PermissionDenied => return Err(e),
            Err(_) => {}
        }
        if Instant::now() >= limit {
            return Err(deadline_error());
        }
        // 子を作る前に枠と回収担当を確保する。失敗・所有権移譲・回収完了で枠は解放される。
        let slot = REAP_LEDGER.reserve()?;
        let child = spawn().map_err(|_| {
            TraitError::new(ErrorCode::Internal, "the vm keeper could not be spawned")
        })?;
        let mut child = child;
        loop {
            // 照会より先に終了を見る（照会の失敗後に終わった子を「応答前の失敗」と取り違えない）。
            let exited = child.try_wait().ok().flatten();
            match self.call(&Request::Status, PROBE_CONNECT_TIMEOUT, limit) {
                // 期限直後でも応答済みの保持役は採用する（kill しない）。
                Ok(resp) => return Ok((resp, Some(child))), // slot は drop で解放（呼び出し側が回収）
                Err(e) if e.code() == ErrorCode::PermissionDenied => {
                    return Err(release_child(slot, child, e));
                }
                Err(_) => {}
            }
            // ロック競合の負け（FAILED_PRECONDITION）以外の終了は、勝った保持役が居ないので待たずに返す。
            if let Some(status) = exited
                && status.code() != Some(i32::from(OCI_EXIT_FAILED_PRECONDITION.get()))
            {
                return Err(release_child(slot, child, exit_error(status)));
            }
            let now = Instant::now();
            if now >= limit {
                let e = match child.try_wait().ok().flatten() {
                    Some(status) => exit_error(status),
                    None => deadline_error(),
                };
                return Err(release_child(slot, child, e));
            }
            std::thread::sleep(POLL_INTERVAL.min(limit - now));
        }
    }
}

/// 期限までの残り。0 なら `Timeout`。
fn remaining_until(deadline: Instant) -> Result<Duration, TraitError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(deadline_error());
    }
    Ok(deadline - now)
}

fn relay_timeout() -> TraitError {
    TraitError::new(ErrorCode::Timeout, "the vm keeper relay timed out")
}

/// 応答の種別が要求の種別に合うか（ping は pong、delete は deleted、ほかは status）。
fn reply_kind_matches(request: &RuntimeRequest, response: &RuntimeResponse) -> bool {
    match request {
        RuntimeRequest::Ping => matches!(response, RuntimeResponse::Pong),
        RuntimeRequest::Delete(_) => matches!(response, RuntimeResponse::Deleted(_)),
        _ => matches!(response, RuntimeResponse::Status(_)),
    }
}

/// 交換の失敗を [`RelayError`] へ分ける。書き始めていなければ `NotSent`、書き始めた後は（全量を書いた後の
/// 期限確認・期限の復元の失敗を含め）`Unknown`。期限切れは中継の固定文言の `Timeout` にする。
fn relay_error(sent: Sent, e: TraitError) -> RelayError {
    let e = if e.code() == ErrorCode::Timeout {
        relay_timeout()
    } else {
        e
    };
    match sent {
        Sent::No => RelayError::NotSent(e),
        Sent::Started | Sent::Written => RelayError::Unknown(e),
    }
}

/// 1 接続での送信の進み具合（やり直しと [`RelayError`] の分類に使う）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sent {
    /// 書き始めていない（接続まで）。
    No,
    /// 書き始めたが書き終えたとは確かめられていない（途中まで、または全量が届いた後の失敗）。
    Started,
    /// 書き終えた。
    Written,
}

/// 中継の失敗。実行の有無で分ける（呼び出し元が再送と `ensure_running` のやり直しを決めるため）。
#[derive(Debug)]
pub enum RelayError {
    /// 要求を書き始める前（接続まで）の失敗。保持役は要求を受けていない（未実行）。
    NotSent(TraitError),
    /// 書き始めた後の失敗（書き込みの途中・書き終えた後の期限確認や期限の復元・切断・期限切れ・壊れた応答）。
    /// 実行の有無は分からない。
    Unknown(TraitError),
    /// 保持役・plugin が返した失敗。plugin が実行した後の失敗を含みうる（未実行とは限らない）。
    Replied(TraitError),
}

impl RelayError {
    /// 中身のエラー（code と文言）。
    pub fn error(&self) -> &TraitError {
        match self {
            Self::NotSent(e) | Self::Unknown(e) | Self::Replied(e) => e,
        }
    }
}

fn deadline_error() -> TraitError {
    TraitError::new(
        ErrorCode::Timeout,
        "the vm keeper did not become ready in time",
    )
}

/// 応答前に終わった保持役の終了状態を、終了コードが表す構造化エラーへ戻す（`run_main` の写像の逆）。
///
/// 0・シグナル・表に無いコードは `Internal`。文言は終了コードかシグナル番号だけを含む（REPAIR-4）。
fn exit_error(status: ExitStatus) -> TraitError {
    let code = status
        .code()
        .and_then(|n| {
            ErrorCode::ALL
                .into_iter()
                .find(|c| i32::from(exit_code_for(*c).get()) == n)
        })
        .unwrap_or(ErrorCode::Internal);
    let how = match (status.code(), status.signal()) {
        (Some(n), _) => format!("exit={n}"),
        (None, Some(sig)) => format!("signal={sig}"),
        (None, None) => "unknown".to_owned(),
    };
    TraitError::new(
        code,
        format!("the vm keeper exited before becoming ready ({how})"),
    )
}

/// 起動した子を kill せずに回収担当へ渡し、`primary` を返す（REPAIR-5）。
///
/// 子は応答の開始後は他クライアントの登録を受け付けるため、起動元の待機失敗だけで SIGKILL すると共有の保持役と登録簿を失う
/// （MAC-4）。公開前の子はロック競合で自ら終了し、公開後の子は無登録の猶予後に自ら終了する。生きている子の `Child` を
/// そのまま drop すると親が回収しない限りゾンビとして残るため、共有の回収簿へ渡して終了まで回収する。
fn release_child(slot: SpawnSlot, child: Child, primary: TraitError) -> TraitError {
    slot.hand_over(child);
    primary
}

/// 回収簿に載せる子の上限（起動中の枠と回収待ちの子の合計）。超えると新規の起動を受け付けない
/// （子は drop せず、終了まで必ず回収する）。
const REAP_MAX_CHILDREN: usize = 16;
/// 回収スレッドの走査間隔。
const REAP_INTERVAL: Duration = Duration::from_millis(200);

/// 回収簿の状態。`in_flight` は予約済みでまだ回収簿へ渡っていない枠（起動中の子）。
struct LedgerState {
    in_flight: usize,
    children: Vec<Child>,
    reaper_started: bool,
}

/// 起動中の枠と回収待ちの子を合わせて上限を守り、常駐の回収担当が `try_wait` で終了まで回収する台帳（REPAIR-5）。
///
/// 回収担当は最初の予約の時点で確保し（`Child` を作る前）、確保できなければ起動を拒否する。以後は追加の API 呼び出しに
/// 頼らず担当が走査を続ける。
struct ReapLedger {
    state: std::sync::Mutex<LedgerState>,
    wake: std::sync::Condvar,
}

/// 起動前に予約した 1 枠。drop で解放し、`hand_over` で子の回収責任を台帳へ移す。
struct SpawnSlot {
    ledger: &'static ReapLedger,
    live: bool,
}

static REAP_LEDGER: ReapLedger = ReapLedger::new();

impl ReapLedger {
    const fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(LedgerState {
                in_flight: 0,
                children: Vec::new(),
                reaper_started: false,
            }),
            wake: std::sync::Condvar::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LedgerState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// 終了済みの子を回収し、起動中と回収待ちの合計枠数を返す（待たない）。
    fn sweep(g: &mut LedgerState) -> usize {
        g.children.retain_mut(|c| matches!(c.try_wait(), Ok(None)));
        g.children.len() + g.in_flight
    }

    /// 枠を 1 つ予約する。満杯、または回収担当を確保できなければ `Unavailable`（子はまだ作られない）。
    fn reserve(&'static self) -> Result<SpawnSlot, TraitError> {
        let mut g = self.lock();
        if Self::sweep(&mut g) >= REAP_MAX_CHILDREN {
            return Err(TraitError::new(
                ErrorCode::Unavailable,
                "too many vm keeper children are awaiting reaping",
            ));
        }
        if !g.reaper_started {
            std::thread::Builder::new()
                .name("vm-keeper-reaper".to_owned())
                .spawn(move || self.reaper_loop())
                .map_err(|_| {
                    TraitError::new(
                        ErrorCode::Unavailable,
                        "the vm keeper reaper could not be started",
                    )
                })?;
            g.reaper_started = true;
        }
        g.in_flight += 1;
        Ok(SpawnSlot {
            ledger: self,
            live: true,
        })
    }

    /// 常駐の回収担当。回収待ちがあれば一定間隔で走査し、無ければ通知まで眠る（プロセスの存続中動き続ける）。
    fn reaper_loop(&'static self) {
        let mut g = self.lock();
        loop {
            Self::sweep(&mut g);
            g = if g.children.is_empty() {
                self.wake
                    .wait(g)
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            } else {
                self.wake
                    .wait_timeout(g, REAP_INTERVAL)
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .0
            };
        }
    }
}

impl SpawnSlot {
    /// 子の回収責任を台帳へ移す（枠は回収完了まで保たれる）。
    fn hand_over(mut self, child: Child) {
        let mut g = self.ledger.lock();
        g.children.push(child);
        g.in_flight = g.in_flight.saturating_sub(1);
        self.live = false;
        drop(g);
        self.ledger.wake.notify_all();
    }
}

impl Drop for SpawnSlot {
    fn drop(&mut self) {
        if self.live {
            let mut g = self.ledger.lock();
            g.in_flight = g.in_flight.saturating_sub(1);
        }
    }
}

/// 回収簿の終了済みの子を回収し、残りの件数（回収待ち）を返す（待たない）。
#[cfg(test)]
fn sweep_ledger() -> usize {
    let mut g = REAP_LEDGER.lock();
    ReapLedger::sweep(&mut g);
    g.children.len()
}

/// 保持役のログファイル名（配置ディレクトリ直下。保持役の stderr の出力先。REPAIR-4）。
pub const KEEPER_LOG_NAME: &str = "vm-keeper.log";
/// ログファイルの大きさの上限。超えていれば起動時に切り詰める（無制限の増加を避ける）。
const KEEPER_LOG_MAX_BYTES: u64 = 1 << 20;

/// 保持役の stderr の出力先を開く。検証済みの配置ディレクトリ直下の通常ファイルに限り、symlink は追従せず、
/// 所有者がディレクトリと同じで group / other の権限が無いことを確かめる（満たさなければ起動しない）。
fn open_keeper_log(base: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let denied = |m: &'static str| io::Error::new(io::ErrorKind::PermissionDenied, m);
    let dir = RuntimeDir::ensure_under(base)
        .map_err(|_| denied("the vm keeper runtime directory is not usable"))?;
    let dir_uid = std::fs::metadata(dir.path())?.uid();
    let file = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(crate::logs::rotating::LOG_READ_FLAGS)
        .open(dir.path().join(KEEPER_LOG_NAME))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != dir_uid || meta.mode() & 0o077 != 0 {
        return Err(denied(
            "the vm keeper log file has an unexpected type, owner or mode",
        ));
    }
    if meta.len() > KEEPER_LOG_MAX_BYTES {
        file.set_len(0)?;
    }
    Ok(file)
}

/// 保持役の実行ファイル `exe` を `--base <base>`（`capacity` があれば `--capacity <n>` も）で、CLI の終了に巻き込まれない
/// よう別プロセスグループで起動する（stdin / stdout は null。stderr は配置ディレクトリ直下の検証済みログ [`KEEPER_LOG_NAME`]
/// へ追記し、操作別カウント・レイテンシ・起動失敗理由を CLI の終了後も残す。REPAIR-4。`PATH` 探索・シェルは使わない）。
///
/// - `exe` は絶対パスに限る。相対パス・単なる実行ファイル名は `PATH` 探索で意図しないバイナリを起動しうるため、
///   起動前に `InvalidInput` で拒否する
/// - `capacity` の範囲（1〜64）は保持役の引数の解析が確かめる（範囲外なら保持役が起動に失敗する）
pub fn spawn_keeper(exe: &Path, base: &Path, capacity: Option<usize>) -> io::Result<Child> {
    use std::os::unix::process::CommandExt;
    if !exe.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the vm keeper executable path must be absolute",
        ));
    }
    let log = open_keeper_log(base)?;
    let mut cmd = Command::new(exe);
    cmd.arg("--base").arg(base);
    if let Some(n) = capacity {
        cmd.arg("--capacity").arg(n.to_string());
    }
    cmd.process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(log))
        .spawn()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// socket を置く試験用の短い配置ベース（MAC-4・REPAIR-12）。
    /// macOS の `$TMPDIR` は長く、配下の socket が sun_path の上限（104 バイト）を超えるため、
    /// `/tmp` 直下の短い名前で排他作成する（Drop で消える）。
    fn short_root(tag: &str) -> crate::test_root::TestRoot {
        crate::test_root::test_root_at(std::path::PathBuf::from(format!(
            "/tmp/vmk-{}-{tag}",
            std::process::id()
        )))
    }

    /// 相対パス・単なる名前は spawn 前に `InvalidInput` で拒否される（PATH 探索をしない契約）。
    #[test]
    fn spawn_keeper_rejects_non_absolute_exe() {
        for exe in ["fandhe-container-vm-keeper", "./keeper", "bin/keeper"] {
            let e = spawn_keeper(Path::new(exe), Path::new("/tmp"), None)
                .expect_err("non-absolute exe must be rejected");
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{exe}");
        }
    }

    /// 期限切れでも、起動した子（公開済みの保持役でありうる）を kill しない（MAC-4）。
    #[test]
    fn ensure_running_timeout_does_not_kill_spawned_child() {
        let dir = short_root("nokill");
        let client = KeeperClient::new(&dir).expect("client");
        let mut pid = 0u32;
        let r = client.ensure_running(
            || {
                let c = Command::new("sleep").arg("30").spawn()?;
                pid = c.id();
                Ok(c)
            },
            Duration::from_millis(200),
        );
        let e = r.expect_err("must time out");
        assert_eq!(e.code(), ErrorCode::Timeout);
        let alive = Command::new("kill")
            .arg("-0")
            .arg(pid.to_string())
            .status()
            .expect("kill -0")
            .success();
        let _ = Command::new("kill").arg(pid.to_string()).status();
        assert!(
            alive,
            "spawned child {pid} must stay alive after the timeout"
        );
    }

    /// 応答前に終わった子は成功・`Timeout` にせず、終了コードの写すエラーを返す（MAC-4・REPAIR-4）。
    /// `FAILED_PRECONDITION`（ロック競合の負け）だけは勝った側を期限まで待ち、期限で同じコードを返す。
    #[test]
    fn ensure_running_reports_child_exit_before_ready() {
        let dir = short_root("exit");
        let client = KeeperClient::new(&dir).expect("client");
        let deadline = Duration::from_millis(1500);
        // (シェルの終了の仕方, 期待するコード, 期限まで待つか)
        let cases = [
            ("exit 9", ErrorCode::Unavailable, false),
            ("exit 0", ErrorCode::Internal, false),
            ("kill -9 $$", ErrorCode::Internal, false),
            ("exit 77", ErrorCode::Internal, false),
            ("exit 5", ErrorCode::FailedPrecondition, true),
        ];
        for (script, want, waits) in cases {
            let start = Instant::now();
            let e = client
                .ensure_running(
                    || Command::new("sh").arg("-c").arg(script).spawn(),
                    deadline,
                )
                .expect_err(script);
            let elapsed = start.elapsed();
            assert_eq!(e.code(), want, "{script}: {}", e.message());
            assert!(
                e.message()
                    .starts_with("the vm keeper exited before becoming ready ("),
                "{script}: {}",
                e.message()
            );
            if waits {
                assert!(elapsed >= deadline, "{script} must wait: {elapsed:?}");
            } else {
                assert!(elapsed < deadline, "{script} must not wait: {elapsed:?}");
            }
        }
    }

    /// 終了済みの子は回収簿から `try_wait` で回収され、無期限の `wait` を使わない（REPAIR-5）。
    #[test]
    fn released_child_is_reaped_without_blocking_wait() {
        let slot = REAP_LEDGER.reserve().expect("reserve");
        let child = Command::new("true").spawn().expect("spawn true");
        let e = release_child(slot, child, deadline_error());
        assert_eq!(e.code(), ErrorCode::Timeout);
        let end = Instant::now() + Duration::from_secs(10);
        while sweep_ledger() > 0 {
            assert!(Instant::now() < end, "ledger must drain after child exit");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// 要求を読んだ後に応答なしで切れた場合、`Register` / `Unregister` と中継は再送せず（適用済みの可能性）、
    /// `Status` と `State` は新しい接続で 1 回やり直す（MAC-4）。
    #[test]
    fn mutating_requests_are_not_resent_after_request_was_written() {
        use std::io::Read as _;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir = short_root("noresend");
        let client = KeeperClient::new(&dir).expect("client");
        let _ = std::fs::remove_file(&client.socket);
        let listener = std::os::unix::net::UnixListener::bind(&client.socket).expect("bind");
        let conns = std::sync::Arc::new(AtomicUsize::new(0));
        let seen = std::sync::Arc::clone(&conns);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                seen.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 256];
                let _ = s.read(&mut buf);
                // 応答せずに閉じる。
            }
        });
        let id = ContainerId::new("c1").expect("id");
        for (name, r) in [
            ("register", client.register(&id)),
            ("unregister", client.unregister(&id)),
        ] {
            let e = r.expect_err(name);
            assert_eq!(e.code(), ErrorCode::Unavailable, "{name}");
        }
        assert_eq!(conns.load(Ordering::SeqCst), 2, "one connection each");
        let e = client.status().expect_err("status");
        assert_eq!(e.code(), ErrorCode::Unavailable);
        assert_eq!(conns.load(Ordering::SeqCst), 4, "status retried once");
        let e = client.state(&id).expect_err("state");
        assert_eq!(e.code(), ErrorCode::Unavailable);
        assert_eq!(conns.load(Ordering::SeqCst), 6, "state retried once");
        // 中継は書き終えた後の切断を成功にも「未実行」にもせず、再送しない（#2281）。
        match client.relay(&RuntimeRequest::Ping) {
            Err(RelayError::Unknown(e)) => assert_eq!(e.code(), ErrorCode::Unavailable),
            other => panic!("relay after the write: {other:?}"),
        }
        assert_eq!(conns.load(Ordering::SeqCst), 7, "relay is not resent");
        // 書く前の失敗（socket が無い）だけを未実行として返す。
        std::fs::remove_file(&client.socket).expect("remove socket");
        match client.relay(&RuntimeRequest::Ping) {
            Err(RelayError::NotSent(e)) => assert_eq!(e.code(), ErrorCode::NotFound),
            other => panic!("relay without keeper: {other:?}"),
        }
        assert_eq!(conns.load(Ordering::SeqCst), 7, "nothing was sent");
    }

    thread_local! {
        /// このスレッドの次の 1 回の書き込みの直前に呼ぶ関数（1 回で外れる）。
        static BEFORE_WRITE: std::cell::Cell<Option<fn(&mut UdsStream)>> =
            const { std::cell::Cell::new(None) };
    }

    pub(super) fn before_write(stream: &mut UdsStream) {
        if let Some(f) = BEFORE_WRITE.take() {
            f(stream);
        }
    }

    /// 全量を送る前に切れた `Register` / `Unregister` は新しい接続で 1 回やり直し、保持役に届く要求は 1 件だけ（MAC-4）。
    ///
    /// 接続と書き込みの間の切断は、保持役の実プロセスを相手にする結合試験では時機を決められないため、ここで固める。
    #[test]
    fn mac4_5344_request_cut_before_full_write_is_resent_and_received_once() {
        let dir = short_root("cut");
        let client = KeeperClient::new(&dir).expect("client");
        let id = ContainerId::new("c1").expect("id");
        for request in [Request::Register(id.clone()), Request::Unregister(id)] {
            let listener =
                fandhe_container_plugin::UdsListener::bind(&client.socket).expect("bind");
            let peer = std::thread::spawn(move || {
                let accept = || {
                    let mut observer = JsonLinesPeerAuthObserver::new();
                    listener
                        .accept(Duration::from_secs(10), &mut observer)
                        .expect("accept")
                };
                // 1 本目は読まずに閉じる。
                drop(accept());
                let mut stream = accept();
                let timeout = RpcTimeout::new(Duration::from_secs(10)).expect("timeout");
                let frame = stream.read_frame(timeout).expect("request");
                let reply = Response {
                    reason: super::super::protocol::Reason::Ok,
                    refcount: 1,
                    keeper_pid: 7,
                };
                let frame_out = Frame::new(reply.encode()).expect("frame");
                stream.write_frame(&frame_out, timeout).expect("reply");
                Request::decode(frame.payload()).expect("decode")
            });
            // 相手の切断（EOF）が届いてから書き始める。
            BEFORE_WRITE.set(Some(|stream| {
                let n = stream.read_within(&mut [0u8; 1], Duration::from_secs(10));
                assert_eq!(n.expect("eof"), 0);
            }));
            let reply = client.call_budgeted(&request).expect("resent");
            assert_eq!((reply.refcount, reply.keeper_pid), (1, 7));
            assert_eq!(peer.join().expect("peer"), request);
        }
    }

    /// 書き始めた後の失敗は、全量を書いた後の期限確認・期限の復元の失敗（`Sent::Started` のまま）でも
    /// `Unknown` で、`NotSent`（未実行）は書き始める前だけ（MAC-4。中継は途中か全量かを読み分けない）。
    #[test]
    fn relay_failure_after_write_started_is_unknown() {
        let unavailable = || TraitError::new(ErrorCode::Unavailable, "x");
        for sent in [Sent::Started, Sent::Written] {
            match relay_error(sent, unavailable()) {
                RelayError::Unknown(e) => assert_eq!(e.code(), ErrorCode::Unavailable),
                other => panic!("{sent:?}: {other:?}"),
            }
            match relay_error(sent, TraitError::new(ErrorCode::Timeout, "x")) {
                RelayError::Unknown(e) => assert_eq!(e.message(), relay_timeout().message()),
                other => panic!("{sent:?}: {other:?}"),
            }
        }
        match relay_error(Sent::No, unavailable()) {
            RelayError::NotSent(e) => assert_eq!(e.code(), ErrorCode::Unavailable),
            other => panic!("not started: {other:?}"),
        }
    }

    /// 保持役が要求と違う種別（state に pong）で応答したら、成功にせず `Unknown`（`Internal`）で返す（MAC-4）。
    #[test]
    fn relay_rejects_reply_of_other_kind() {
        use super::super::protocol::encode_relay_reply;
        use fandhe_container_plugin::{IdBody, RuntimeId, UdsListener};
        let dir = short_root("kind");
        let client = KeeperClient::new(&dir).expect("client");
        let _ = std::fs::remove_file(&client.socket);
        let listener = UdsListener::bind(&client.socket).expect("bind");
        let server = std::thread::spawn(move || {
            let mut observer = JsonLinesPeerAuthObserver::new();
            let mut s = listener
                .accept(Duration::from_secs(10), &mut observer)
                .expect("accept");
            let t = RpcTimeout::new(Duration::from_secs(5)).expect("timeout");
            s.read_frame(t).expect("read request");
            let body = encode_relay_reply(MessageId::new(RELAY_ID), &Ok(RuntimeResponse::Pong))
                .expect("encode");
            s.write_frame(&Frame::new(body).expect("frame"), t)
                .expect("write reply");
        });
        let id = RuntimeId::new("c1").expect("id");
        match client.relay(&RuntimeRequest::State(IdBody { id })) {
            Err(RelayError::Unknown(e)) => assert_eq!(e.code(), ErrorCode::Internal),
            other => panic!("state answered with pong: {other:?}"),
        }
        server.join().expect("server");
    }

    /// 並行する予約が上限を超えず、解放・回収完了で枠が戻る（MAC-4・REPAIR-5）。
    #[test]
    fn reservations_never_exceed_cap_under_concurrency() {
        let ledger: &'static ReapLedger = Box::leak(Box::new(ReapLedger::new()));
        let granted = std::sync::atomic::AtomicUsize::new(0);
        let slots = std::sync::Mutex::new(Vec::new());
        std::thread::scope(|sc| {
            for _ in 0..(REAP_MAX_CHILDREN * 3) {
                sc.spawn(|| {
                    if let Ok(slot) = ledger.reserve() {
                        granted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        slots.lock().expect("slots").push(slot);
                    }
                });
            }
        });
        assert_eq!(
            granted.load(std::sync::atomic::Ordering::SeqCst),
            REAP_MAX_CHILDREN
        );
        let e = ledger.reserve().err().expect("full");
        assert_eq!(e.code(), ErrorCode::Unavailable);
        // 解放すると枠が戻る。
        slots.lock().expect("slots").pop();
        let again = ledger.reserve().expect("freed slot");
        // 回収待ちへ移った子も、終了して回収されるまで枠を占める。
        let child = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        again.hand_over(child);
        assert!(ledger.reserve().is_err());
        {
            let mut g = ledger.lock();
            for c in g.children.iter_mut() {
                let _ = c.kill();
            }
        }
        let end = Instant::now() + Duration::from_secs(10);
        while ledger.reserve().is_err() {
            assert!(Instant::now() < end, "reaper must free the slot");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// 保持役の stderr の出力先は配置ディレクトリ直下の 0600 の通常ファイルで、symlink は追従しない（REPAIR-4）。
    #[test]
    fn open_keeper_log_creates_private_file_and_rejects_symlink() {
        use std::os::unix::fs::MetadataExt as _;
        let base = crate::test_root::test_root("vmk-client", "log");
        let f = open_keeper_log(&base).expect("open log");
        assert_eq!(f.metadata().expect("meta").mode() & 0o777, 0o600);
        let dir = RuntimeDir::ensure_under(&base).expect("dir");
        let log = dir.path().join(KEEPER_LOG_NAME);
        std::fs::remove_file(&log).expect("rm");
        std::os::unix::fs::symlink(base.join("elsewhere"), &log).expect("symlink");
        assert!(open_keeper_log(&base).is_err());
    }
}

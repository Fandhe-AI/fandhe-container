//! 制御チャネルのクライアント入口（SUP-1・SUP-9・SEC-1・REPAIR-5）。
//!
//! CLI の `stop`（と `kill`）が、起動ハンドルを持つ supervisor へシグナル送信を依頼するための公開 API。core の
//! `ProcessSignaler`（`oci_runtime::kill` の送信境界）を実装する。CLI の `stop_delete::production_signaler` が
//! これを使う（`stop` は [`ControlSignaler::for_stop`]、`kill` は [`ControlSignaler::new`] で結線済み）。
//! `for_stop` は StopRequest（kind 4）を送り、supervisor に明示 stop の意図を記録させる（SUP-9）。意図を記録できない
//! supervisor（書き先なし・古い版）は、シグナルを送らずに構造化エラーを返す（fail-closed）。
//! `state.json` の pid へ生の `kill(2)` は送らない（pid 再利用で無関係なプロセスを止めない。SEC-1・CORE-1）。
//!
//! バックオフ中・再 launch 中（記録は `Stopped` で pid が無い）の stop は [`ControlRestartCanceller`] が
//! CancelRestartRequest（kind 5）を送り、保留中の再起動を取り消す（SUP-9・SUP-3）。シグナルは送らない。
//!
//! # 手順（Linux）
//!
//! 1. `<state_root>/<id>/` を symlink を辿らずに開き、所有者（実効 uid）・権限（0700 相当）を検証する
//!    （listen 側と同じ検証。`control::listener`）。
//! 2. 検証した fd 経由で `supervisor.sock` へ non-blocking で接続する。start の報告と bind の間の短い空白と、前回の異常終了で残った
//!    ソケットのため、`ENOENT`・`ECONNREFUSED` は 20ms 間隔で最大 500ms（または期限）まで再試行し、超えたら
//!    `Unavailable`（固定文言）を返す。
//! 3. 接続したソケットの `SO_PEERCRED`（listen 側の資格情報）が自分の実効 uid と一致することを確かめる。
//! 4. Hello を受けてから、期限から余裕（20ms）を引いた絶対期限を載せて要求を送り、応答を受ける。
//!
//! 接続は non-blocking の試行（listen backlog 満杯は `EAGAIN`）を絶対期限まで繰り返し、読み書きは残り時間を
//! タイムアウトにして呼び出しスレッドの上で行う（作業スレッドを切り離さない。REPAIR-5）。要求には余裕を引いた
//! 絶対期限（`CLOCK_MONOTONIC`）を載せ、サーバの受信が遅れても送信期限が延びないようにする。期限の残りが余裕
//! 以下なら接続せずに `Timeout` を返す（送らない）。
//!
//! 「接続できたが `Hello` を返さない相手」は期限で `Timeout`、「接続できない・存在しない相手」（ソケットが無い・
//! 残骸だけ・`Hello` 前に切断）は `Unavailable` とし、両者を揃えない。呼び出し側（CLI の `exec` ほか）が、
//! 期限切れ（REPAIR-5）と supervisor の不在（SUP-8。exec は縮退せず拒否する SUP-6）を `code` だけで区別できるようにするため。
//! 照合は `tests/control_exec_handover.rs` の `sup6_sup8_repair5_4704_*` と `sup6_sup8_sec4_2766_absent_supervisor_is_unavailable`。
//!
//! 非 Linux では同名の型が `Unimplemented` を返す（CLI に `cfg` を持ち込まないため）。

use std::num::NonZeroU32;
use std::path::PathBuf;
use std::time::Instant;

use fandhe_container_core::oci_runtime::ProcessSignaler;
use fandhe_container_core::traits::{ContainerId, Signal, TraitError};

use super::PendingRestartCanceller;
use super::protocol::RequestKind;

/// [`PendingRestartCanceller::cancel`] の結果（SUP-9・SUP-3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CancelOutcome {
    /// 保留中の再起動を取り消した（supervisor はもう再起動しない）。
    Cancelled,
    /// 取り消す時点で新しいプロセスが動いていた（通常の stop をやり直す対象）。
    ContainerRunning,
    /// 届く supervisor が無い（ソケットが無い・接続先が無い・取り消しを知らない古い版・ハンドル未保持）。
    NoSupervisor,
}

/// supervisor の制御チャネルへ「保留中の再起動の取り消し」を依頼する [`PendingRestartCanceller`]。
#[derive(Debug, Clone)]
pub struct ControlRestartCanceller {
    state_root: PathBuf,
}

impl ControlRestartCanceller {
    /// 状態ルートから作る。
    pub fn new(state_root: PathBuf) -> Self {
        Self { state_root }
    }
}

#[cfg(target_os = "linux")]
impl PendingRestartCanceller for ControlRestartCanceller {
    fn cancel(&self, id: &ContainerId, deadline: Instant) -> Result<CancelOutcome, TraitError> {
        linux::cancel_restart(&self.state_root, id, deadline)
    }
}

#[cfg(not(target_os = "linux"))]
impl PendingRestartCanceller for ControlRestartCanceller {
    fn cancel(&self, id: &ContainerId, deadline: Instant) -> Result<CancelOutcome, TraitError> {
        let _ = (&self.state_root, id, deadline);
        Err(TraitError::new(
            fandhe_container_core::traits::ErrorCode::Unimplemented,
            "the supervisor control channel requires Linux",
        ))
    }
}

/// supervisor の制御チャネルへコンテナの終了を購読する [`super::ExitNotifier`]（plugin-cri の `wait_exit` 用。
/// SUP-1・CRI-1・REPAIR-5）。非 Linux は常に `NoSupervisor`（制御チャネルが無いので照会へ退避させる）。
#[derive(Debug, Clone)]
pub struct ControlExitWatcher {
    state_root: PathBuf,
}

impl ControlExitWatcher {
    /// 状態ルート（`<state_root>/<id>/supervisor.sock` の `<state_root>`）から作る。
    pub fn new(state_root: PathBuf) -> Self {
        Self { state_root }
    }
}

impl super::ExitNotifier for ControlExitWatcher {
    fn watch(
        &self,
        id: &ContainerId,
        pid: NonZeroU32,
        until: Instant,
        cancel: &dyn Fn() -> bool,
    ) -> super::ExitWatchOutcome {
        #[cfg(target_os = "linux")]
        {
            linux::exit_watch(&self.state_root, id, pid, until, cancel)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (&self.state_root, id, pid, until, cancel);
            super::ExitWatchOutcome::NoSupervisor
        }
    }
}

/// 開き直しの要求の接続を外から閉じる手段（[`ControlReopenLog::reopen`] の `on_connect` が渡す。CRI-2・REPAIR-5）。
///
/// 要求元の RPC が取り消されたときに [`Self::shutdown`] を呼ぶと、処理スレッドが取り消しの旗を見るのを待たずに
/// supervisor へ切断が届く（supervisor は確定の直前に切断を確かめる）。非 Linux では作られない。
#[derive(Debug)]
pub struct ConnectionShutdown {
    #[cfg(unix)]
    stream: std::os::unix::net::UnixStream,
}

impl ConnectionShutdown {
    /// 接続の読み書きを両方向とも閉じる（失敗は無視する。既に閉じていても無害）。
    pub fn shutdown(&self) {
        #[cfg(unix)]
        {
            let _ = self.stream.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// supervisor の制御チャネルへ、稼働中コンテナの CRI ログファイルの開き直しを依頼する（plugin-cri の
/// `ReopenContainerLog` 用。CRI-2・SUP-7・REPAIR-5）。非 Linux は常に `Unimplemented`。
#[derive(Debug, Clone)]
pub struct ControlReopenLog {
    state_root: PathBuf,
}

impl ControlReopenLog {
    /// 状態ルート（`<state_root>/<id>/supervisor.sock` の `<state_root>`）から作る。
    pub fn new(state_root: PathBuf) -> Self {
        Self { state_root }
    }

    /// `id` のコンテナの supervisor に CRI ログを開き直させ、`deadline` までに結果を返す。
    ///
    /// エラー（`code`: 文言）: 稼働中でない（スロットが空・終了済み）は `FailedPrecondition`: `container is not running`
    /// （新しいファイルは作られない）、CRI ログのパスが無い構成は `FailedPrecondition`: `the container has no CRI log path`、
    /// supervisor 不在・古い supervisor（kind 10 を知らず拒否）は `Unavailable`: `the supervisor control channel is
    /// unavailable`、先行する開き直しが supervisor の枠を使用中（同時に 1 件。一時的な競合で、後で再試行できる）は
    /// `Unavailable`: `the supervisor control channel is busy`、開き直せない（親の検査・別の書き手など。既存の書き込み先は変わらない）は `FailedPrecondition`:
    /// `the cri log file cannot be reopened`、ログの FS が `O_TMPFILE` か `RENAME_NOREPLACE` に対応しない（#4924）場合は `FailedPrecondition`:
    /// `cri log reopen requires O_TMPFILE and RENAME_NOREPLACE support on the log filesystem`、それ以外の失敗は `Internal`: `the cri log reopen failed`、期限切れは
    /// `Timeout`、別 uid のソケットは `PermissionDenied`。
    ///
    /// `cancel` が立ったら（要求元の RPC が取り消された・期限切れで破棄された）、応答を待たずに接続を閉じて
    /// `Unavailable`: `the control channel request was cancelled` で戻る（supervisor 不在の文言と区別する）。
    /// supervisor は確定の直前に接続の切断を確かめ、切れていれば確定しない（確定点を通った後の取り消しは閉じられない。
    /// docs/design/cri-log-partial-lines.md「ReopenContainerLog との関係」）。
    ///
    /// `on_connect` は接続を開いた直後に 1 回呼ばれ、接続を閉じる手段（[`ConnectionShutdown`]）を受け取る。要求元は
    /// これを取り消しの後始末に登録し、取り消しの瞬間に閉じる（旗を見るまでの待ちの刻みの間に確定させない）。
    /// 旗を立ててから閉じる（逆順だと、切断を先に見て取り消しの文言にならないことがある）。
    pub fn reopen(
        &self,
        id: &ContainerId,
        deadline: Instant,
        cancel: &std::sync::atomic::AtomicBool,
        on_connect: &dyn Fn(ConnectionShutdown),
    ) -> Result<(), TraitError> {
        #[cfg(target_os = "linux")]
        {
            linux::reopen_log(&self.state_root, id, deadline, cancel, on_connect)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (&self.state_root, id, deadline, cancel, on_connect);
            Err(TraitError::new(
                fandhe_container_core::traits::ErrorCode::Unimplemented,
                "the supervisor control channel requires Linux",
            ))
        }
    }
}

/// supervisor の制御チャネルから、稼働中コンテナの起動時 pidfd の複製を受け取る [`super::ExecPidfdSource`]
/// （CLI の `exec` 用。SUP-6・SEC-1・CLI-1）。Linux のみ（pidfd と `SCM_RIGHTS` は Linux の機能）。
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct ControlExecHandover {
    state_root: PathBuf,
}

#[cfg(target_os = "linux")]
impl ControlExecHandover {
    /// 状態ルート（`<state_root>/<id>/supervisor.sock` の `<state_root>`）から作る。
    pub fn new(state_root: PathBuf) -> Self {
        Self { state_root }
    }
}

#[cfg(target_os = "linux")]
impl super::ExecPidfdSource for ControlExecHandover {
    fn obtain(
        &self,
        id: &ContainerId,
        pid: NonZeroU32,
        deadline: Instant,
    ) -> Result<super::ExecHandover, TraitError> {
        linux::exec_handover(&self.state_root, id, pid, deadline)
    }

    /// errno つき版。呼び出しの前後で同一スレッドの errno の受け渡し口を空にし、失敗に実際の errno だけを添える。
    fn obtain_with_errno(
        &self,
        id: &ContainerId,
        pid: NonZeroU32,
        deadline: Instant,
    ) -> Result<super::ExecHandover, super::ExecControlFailure> {
        super::os_errno::clear();
        let result = linux::exec_handover(&self.state_root, id, pid, deadline);
        let errno = super::os_errno::take();
        result.map_err(|e| super::ExecControlFailure::new(e, errno))
    }
}

/// supervisor の制御チャネルから、稼働中コンテナの Attach 用の入力 fd と出力の tap の端を受け取る
/// [`super::AttachIoSource`]（plugin-cri の Attach 用。SUP-4・SUP-7・REPAIR-2・SEC-1・CRI-6）。
/// Linux のみ（`SCM_RIGHTS` と pty は Linux の機能）。
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct ControlAttach {
    state_root: PathBuf,
}

#[cfg(target_os = "linux")]
impl ControlAttach {
    /// 状態ルート（`<state_root>/<id>/supervisor.sock` の `<state_root>`）から作る。
    pub fn new(state_root: PathBuf) -> Self {
        Self { state_root }
    }
}

#[cfg(target_os = "linux")]
impl super::AttachIoSource for ControlAttach {
    fn obtain(
        &self,
        id: &ContainerId,
        pid: NonZeroU32,
        request: super::AttachIoRequest,
        deadline: Instant,
    ) -> Result<super::AttachIo, TraitError> {
        linux::attach(&self.state_root, id, pid, request, deadline)
    }
}

/// Attach 1 往復の実際の期限: 呼び出し側の期限と `now` + [`super::protocol::ATTACH_ROUND_TRIP_BUDGET`] の早い方
/// （REPAIR-5）。接続・Hello・要求・応答のすべてをこの期限で打ち切る。時計を読まない純関数。
#[cfg(target_os = "linux")]
pub(crate) fn attach_round_trip_deadline(now: Instant, caller: Instant) -> Instant {
    caller.min(now + super::protocol::ATTACH_ROUND_TRIP_BUDGET)
}

/// supervisor の制御チャネルへシグナル送信を依頼する `ProcessSignaler`。
#[derive(Debug, Clone)]
pub struct ControlSignaler {
    state_root: PathBuf,
    kind: RequestKind,
}

impl ControlSignaler {
    /// 状態ルート（`<state_root>/<id>/supervisor.sock` の `<state_root>`）から作る。シグナルを送るだけで、
    /// stop の意図は記録させない（`kill` 用）。
    pub fn new(state_root: PathBuf) -> Self {
        Self {
            state_root,
            kind: RequestKind::Signal,
        }
    }

    /// 明示 stop 用に作る。送るシグナルの前に、supervisor に stop の意図を記録させる（SUP-9）。
    pub fn for_stop(state_root: PathBuf) -> Self {
        Self {
            state_root,
            kind: RequestKind::Stop,
        }
    }
}

#[cfg(target_os = "linux")]
impl ProcessSignaler for ControlSignaler {
    fn signal(
        &self,
        id: &ContainerId,
        pid: NonZeroU32,
        signal: Signal,
        deadline: Instant,
    ) -> Result<(), TraitError> {
        linux::signal(&self.state_root, self.kind, id, pid, signal, deadline)
    }
}

#[cfg(not(target_os = "linux"))]
impl ProcessSignaler for ControlSignaler {
    fn signal(
        &self,
        id: &ContainerId,
        pid: NonZeroU32,
        signal: Signal,
        deadline: Instant,
    ) -> Result<(), TraitError> {
        let _ = (&self.state_root, self.kind, id, pid, signal, deadline);
        Err(TraitError::new(
            fandhe_container_core::traits::ErrorCode::Unimplemented,
            "the supervisor control channel requires Linux",
        ))
    }
}

/// [`probe_listener`] の結果（SUP-8）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(target_os = "linux"),
    expect(dead_code, reason = "non-Linux probe always returns Unimplemented")
)]
pub(crate) enum ListenerProbe {
    /// 接続でき、相手が同じ実効 uid だった。
    Present,
    /// 再試行の窓を通して `ENOENT`・`ECONNREFUSED` だけが返った（ソケットが無い・残骸だけ）。
    Absent,
}

/// 制御ソケットに listen 側が居るかを確かめる（要求は送らずに閉じる。孤児の検知 `crate::init`。SUP-8）。
///
/// - 戻り値: 不在と言えるのは `ENOENT`・`ECONNREFUSED` が再試行の窓の終わりまで続いたときの `Absent` だけ
/// - エラー: 期限切れは `Timeout`、別 uid の相手は `PermissionDenied`。状態ディレクトリの検証・それ以外の OS エラー・
///   資格情報の取得の失敗も `Err`（不在と決めない。fail-closed）。非 Linux は `Unimplemented`
/// - 副作用: 相手の supervisor は要求の無い接続を `Malformed` の拒否としてログと失敗数に数える。呼び出し元（CLI の `stop`）は
///   制御チャネルに届かなかったときだけ呼ぶので、生きている相手に当たるのは競合の窓だけ
pub(crate) fn probe_listener(
    state_root: &std::path::Path,
    id: &ContainerId,
    deadline: Instant,
) -> Result<ListenerProbe, TraitError> {
    #[cfg(target_os = "linux")]
    {
        linux::probe_listener(state_root, id, deadline)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (state_root, id, deadline);
        Err(TraitError::new(
            fandhe_container_core::traits::ErrorCode::Unimplemented,
            "the supervisor control channel requires Linux",
        ))
    }
}

#[cfg(all(target_os = "linux", feature = "exec-test-support"))]
#[doc(hidden)]
pub use linux::{RawResponseForTest, recv_response_raw_for_test};

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{self, Write as _};
    use std::num::NonZeroU32;
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::os::unix::fs::FileTypeExt as _;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use fandhe_container_core::exec::ExecCgroupName;
    use fandhe_container_core::traits::{ContainerId, ErrorCode, Signal, TraitError};

    use super::CancelOutcome;
    use crate::control::ExitWatchOutcome;
    use crate::control::listener::{
        CONTROL_SOCKET_NAME, effective_uid, open_state_dir, path_via_fd,
    };
    use crate::control::protocol::{
        AttachMask, AttachRequestFrame, CancelRestartRequestFrame, ControlReason,
        ExecCgroupNotifyFrame, ExecHandoverRequestFrame, ExitWatchRequestFrame, FrameHeader,
        HEADER_LEN, HoldDeadline, MAX_EXEC_HOLD_SECS, MAX_EXIT_WATCH_HOLD, MAX_SIGNAL_BUDGET,
        RESPONSE_LEN, RESPONSE_PAYLOAD_LEN, ReopenLogRequestFrame, RequestKind, ResponseFrame,
        SignalDeadline, SignalRequestFrame,
    };
    use crate::control::server::{peer_allowed, read_exact_until};
    use crate::control::{
        AttachInput, AttachIo, AttachIoRequest, ExecCreatedNotifier, ExecHandover,
    };

    /// 1 回の交換で送る要求。
    #[derive(Clone, Copy)]
    enum Request {
        Signal {
            kind: RequestKind,
            pid: NonZeroU32,
            signal: Signal,
        },
        CancelRestart,
        /// CRI ログの開き直し（kind 10）。
        ReopenLog,
        /// exec 用 pidfd の受け渡し。応答に fd が添えられる。
        ExecHandover {
            pid: NonZeroU32,
        },
        /// Attach の fd の受け渡し。応答に fd が添えられる。
        Attach {
            pid: NonZeroU32,
            mask: AttachMask,
            tty: bool,
        },
    }

    /// connect の再試行の間隔と、`ENOENT`・`ECONNREFUSED` を再試行する窓。
    const CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(20);
    const CONNECT_RETRY_WINDOW: Duration = Duration::from_millis(500);
    /// backlog 満杯（`EAGAIN`）の再試行の間隔（期限までは待つ）。
    const CONNECT_BACKLOG_INTERVAL: Duration = Duration::from_millis(5);
    /// 期限からサーバの処理・応答の往復のために引いておく余裕。
    const DEADLINE_MARGIN: Duration = Duration::from_millis(20);

    fn unavailable() -> TraitError {
        TraitError::new(
            ErrorCode::Unavailable,
            "the supervisor control channel is unavailable",
        )
    }

    /// 接続・要求が呼び出し元の取り消しで止まったことを表す固定文言（`exit_watch` が `Cancelled` へ写す）。
    /// 「supervisor がいない」（[`unavailable`] の文言）と見分けられるようにする。
    const CANCELLED_MSG: &str = "the control channel request was cancelled";
    /// 接続の再試行が取り消しを確かめる刻み（購読の `read_exact_sliced` と同じ 10ms）。
    const CONNECT_CANCEL_SLICE: Duration = Duration::from_millis(10);

    fn cancelled_error() -> TraitError {
        TraitError::new(ErrorCode::Unavailable, CANCELLED_MSG)
    }

    fn timeout() -> TraitError {
        ControlReason::Timeout
            .to_error()
            .unwrap_or_else(unavailable)
    }

    /// 取り消しの期限切れの固定文言。signal 配送の文言（`ControlReason::Timeout`）と分け、
    /// 再 launch 中に制御チャネルが accept しないことによる期限切れを signal 配送の問題と見誤らないようにする
    /// （SUP-3・SUP-9・REPAIR-4）。CLI の `cancel_until` の文言と揃える。
    const CANCEL_RESTART_TIMEOUT_MESSAGE: &str =
        "the restart cancellation did not complete within the timeout";

    /// 取り消し専用の `Timeout`。`code` は signal 配送と同じ `Timeout` のまま、message だけ分ける。
    fn cancel_timeout() -> TraitError {
        TraitError::new(ErrorCode::Timeout, CANCEL_RESTART_TIMEOUT_MESSAGE)
    }

    /// 取り消し応答の理由コードを結果へ対応づける。サーバの `Timeout` 応答も取り消し専用の文言にする。
    fn cancel_outcome(reason: ControlReason) -> Result<CancelOutcome, TraitError> {
        match reason {
            ControlReason::Ok => Ok(CancelOutcome::Cancelled),
            ControlReason::ContainerRunning => Ok(CancelOutcome::ContainerRunning),
            ControlReason::NoHandle
            | ControlReason::Malformed
            | ControlReason::TooLarge
            | ControlReason::UnsupportedVersion => Ok(CancelOutcome::NoSupervisor),
            ControlReason::Timeout => Err(cancel_timeout()),
            other => Err(other.to_error().unwrap_or_else(unavailable)),
        }
    }

    /// 期限つきの呼び出し本体。
    ///
    /// 作業スレッドは使わない。接続は non-blocking の試行を絶対期限まで繰り返し、読み書きは残り時間を
    /// タイムアウトに設定し直すので、すべて呼び出しスレッドの上で期限に終わる（切り離されたスレッドも
    /// 残った fd も無い。REPAIR-5）。
    pub(super) fn signal(
        state_root: &Path,
        kind: RequestKind,
        id: &ContainerId,
        pid: NonZeroU32,
        signal: Signal,
        deadline: Instant,
    ) -> Result<(), TraitError> {
        let usable = deadline.saturating_duration_since(Instant::now());
        if usable <= DEADLINE_MARGIN {
            // 期限が迫っているときは接続せず、送らない（期限後にシグナルが届かない。REPAIR-5）。
            return Err(timeout());
        }
        let reason = exchange(
            state_root,
            Request::Signal { kind, pid, signal },
            id,
            deadline,
        )?;
        match reason.to_error() {
            None => Ok(()),
            Some(e) => Err(e),
        }
    }

    /// 保留中の再起動の取り消しを依頼する（SUP-9・SUP-3）。
    ///
    /// 接続できない（`Unavailable`）・取り消しを知らない古い supervisor（`Malformed` 等で拒否）・ハンドル未保持は
    /// `NoSupervisor`（呼び出し側が従来の stop の扱いへ倒す）。それ以外の拒否は固定文言の構造化エラー。
    /// 期限切れはどの経路でも（事前判定・接続と転送・サーバの `Timeout` 応答）取り消し専用の文言で、
    /// `code` は `Timeout` のまま。
    pub(super) fn cancel_restart(
        state_root: &Path,
        id: &ContainerId,
        deadline: Instant,
    ) -> Result<CancelOutcome, TraitError> {
        let usable = deadline.saturating_duration_since(Instant::now());
        if usable <= DEADLINE_MARGIN {
            return Err(cancel_timeout());
        }
        let reason = match exchange(state_root, Request::CancelRestart, id, deadline) {
            Ok(reason) => reason,
            Err(e) if e.code() == ErrorCode::Unavailable => return Ok(CancelOutcome::NoSupervisor),
            Err(e) if e.code() == ErrorCode::Timeout => return Err(cancel_timeout()),
            Err(e) => return Err(e),
        };
        cancel_outcome(reason)
    }

    /// CRI ログの開き直しを依頼する（CRI-2・SUP-7・#4652）。結果の写し方は [`super::ControlReopenLog::reopen`] の doc。
    /// 古い supervisor は kind 10 を `Malformed` で断る。それは「届かない」（`Unavailable`）として扱い、別の手段へは切り替えない。
    pub(super) fn reopen_log(
        state_root: &Path,
        id: &ContainerId,
        deadline: Instant,
        cancel: &std::sync::atomic::AtomicBool,
        on_connect: &dyn Fn(super::ConnectionShutdown),
    ) -> Result<(), TraitError> {
        let usable = deadline.saturating_duration_since(Instant::now());
        if usable <= DEADLINE_MARGIN {
            return Err(reopen_timeout());
        }
        let reason = match exchange_with_fds_notify(
            state_root,
            Request::ReopenLog,
            id,
            deadline,
            Some(cancel),
            Some(on_connect),
        ) {
            Ok((reason, _fds, _stream)) => reason,
            Err(e) if e.code() == ErrorCode::Timeout => return Err(reopen_timeout()),
            Err(e) => return Err(e),
        };
        reopen_log_result(reason)
    }

    /// 開き直しの期限切れの固定文言（signal 配送の文言と分け、ログを見た人が原因を取り違えないようにする。REPAIR-4）。
    /// cri の `ReopenContainerLog` が自分の期限切れで返す文言と揃える。
    const REOPEN_TIMEOUT_MESSAGE: &str =
        "the container log reopen did not complete within the deadline";

    /// 開き直し専用の `Timeout`（`code` は `Timeout` のまま、message だけ分ける）。
    fn reopen_timeout() -> TraitError {
        TraitError::new(ErrorCode::Timeout, REOPEN_TIMEOUT_MESSAGE)
    }

    /// 開き直しの応答の理由コードを結果へ写す（純関数。固定文言）。
    pub(super) fn reopen_log_result(reason: ControlReason) -> Result<(), TraitError> {
        match reason {
            ControlReason::Ok => Ok(()),
            ControlReason::NoHandle
            | ControlReason::ContainerExited
            | ControlReason::PidMismatch => Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "container is not running",
            )),
            ControlReason::Malformed
            | ControlReason::TooLarge
            | ControlReason::UnsupportedVersion => Err(unavailable()),
            ControlReason::Timeout => Err(reopen_timeout()),
            // 接続の複製・ワーカー生成の失敗。汎用の文言（signal 配送）ではなく開き直しの失敗として返す。
            ControlReason::Internal => Err(ControlReason::LogReopenFailed
                .to_error()
                .unwrap_or_else(unavailable)),
            other => Err(other.to_error().unwrap_or_else(unavailable)),
        }
    }

    /// [`super::probe_listener`] の本体。状態ディレクトリの検証は要求の送信と同じ。接続の再試行は不在と期限切れを
    /// 分けるため [`connect_with_retry_window`] を使わずに持つ（あちらは窓の終わりを期限より先に `Unavailable` にする）。
    pub(super) fn probe_listener(
        state_root: &Path,
        id: &ContainerId,
        deadline: Instant,
    ) -> Result<super::ListenerProbe, TraitError> {
        if Instant::now() >= deadline {
            return Err(timeout());
        }
        let euid = effective_uid()?;
        let dir = open_state_dir(state_root, id, euid)?;
        if Instant::now() >= deadline {
            return Err(timeout());
        }
        let path = path_via_fd(&dir, CONTROL_SOCKET_NAME);
        let retry_until = deadline.min(Instant::now() + CONNECT_RETRY_WINDOW);
        let stream = loop {
            let interval = match crate::sys::connect_unix_nonblocking(&path) {
                Ok(s) => break s,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(timeout());
                    }
                    if now >= retry_until {
                        return Ok(super::ListenerProbe::Absent);
                    }
                    CONNECT_RETRY_INTERVAL
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(timeout());
                    }
                    CONNECT_BACKLOG_INTERVAL
                }
                Err(e) => {
                    crate::control::os_errno::record(&e);
                    return Err(probe_failed());
                }
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(interval.min(remaining));
        };
        let cred = crate::sys::peer_credentials(stream.as_fd()).map_err(|e| {
            crate::control::os_errno::record(&e);
            probe_failed()
        })?;
        if !peer_allowed(cred.uid, euid) {
            return Err(TraitError::new(
                ErrorCode::PermissionDenied,
                "the supervisor control channel peer is not trusted",
            ));
        }
        Ok(super::ListenerProbe::Present)
    }

    /// 不在とも生存とも言えない接続の失敗（`Unavailable` と分けて、不在と取り違えられないようにする）。
    fn probe_failed() -> TraitError {
        TraitError::new(
            ErrorCode::Internal,
            "the supervisor control channel could not be probed",
        )
    }

    /// 期限と取り消しつきの接続。再試行窓は通常 [`CONNECT_RETRY_WINDOW`]。終了の購読は窓を 0 にする（状態が `Running` と分かっていて、
    /// 再試行の待ちがそのまま起床の遅れになるため）。
    fn connect_with_retry_window(
        path: &Path,
        deadline: Instant,
        retry_window: Duration,
        cancel: &dyn Fn() -> bool,
    ) -> Result<UnixStream, TraitError> {
        let retry_until = deadline.min(Instant::now() + retry_window);
        loop {
            if cancel() {
                return Err(cancelled_error());
            }
            let interval = match crate::sys::connect_unix_nonblocking(path) {
                Ok(s) => return Ok(s),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                    ) && Instant::now() < retry_until =>
                {
                    CONNECT_RETRY_INTERVAL
                }
                // 相手の listen backlog が満杯。期限まで待つ。
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(timeout());
                    }
                    CONNECT_BACKLOG_INTERVAL
                }
                Err(e) => {
                    crate::control::os_errno::record(&e);
                    return Err(unavailable());
                }
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(timeout());
            }
            std::thread::sleep(interval.min(remaining).min(CONNECT_CANCEL_SLICE));
        }
    }

    /// 応答の待ちを取り消せる [`read_exact_until`]（CRI-2・REPAIR-5）。読み取りの期限を
    /// [`CANCEL_POLL`] ごとに切って `cancel` を見て、立っていれば `Interrupted` で戻る（呼び出し元が接続を drop して閉じ、
    /// supervisor は切断を確定の直前に見る）。
    fn read_exact_until_cancelled(
        stream: &mut UnixStream,
        buf: &mut [u8],
        deadline: Instant,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> io::Result<()> {
        use std::io::Read as _;
        let mut filled = 0usize;
        while filled < buf.len() {
            if cancel.load(std::sync::atomic::Ordering::Acquire) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            stream.set_read_timeout(Some(remaining.min(CANCEL_POLL)))?;
            let Some(rest) = buf.get_mut(filled..) else {
                return Err(io::ErrorKind::InvalidInput.into());
            };
            match stream.read(rest) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => filled = filled.saturating_add(n),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// 取り消しの旗を見る間隔（応答の待ちを切る粒度）。
    const CANCEL_POLL: Duration = Duration::from_millis(50);

    fn io_error(e: &io::Error) -> TraitError {
        crate::control::os_errno::record(e);
        if e.kind() == io::ErrorKind::TimedOut {
            timeout()
        } else {
            unavailable()
        }
    }

    /// 1 要求を送って理由コードを受ける。接続・転送の失敗は `Err`（`Unavailable` は「届かない」を表す）。
    fn exchange(
        state_root: &Path,
        request: Request,
        id: &ContainerId,
        deadline: Instant,
    ) -> Result<ControlReason, TraitError> {
        exchange_with_fds(state_root, request, id, deadline, None)
            .map(|(reason, _fds, _stream)| reason)
    }

    /// [`exchange`] と同じだが、応答に添えられた fd と接続も受け取る（ExecHandoverRequest だけが fd つきの応答を受ける。
    /// 他の要求では `fds` は常に空で、通常の `read` 経路のまま）。受け取った fd は呼び出し側が検証し、想定外なら drop で閉じる。
    /// `cancel` があれば、接続・Hello の待ち・送信の直前・応答の待ちで旗を見て、立ったら要求を送らずに（送った後なら接続を
    /// 閉じて）取り消しの文言（`Unavailable`）で戻る。取り消し済みの要求を supervisor へ届けない（届くと、kubelet が失敗として
    /// 回転済みのログを戻した後に supervisor が切り替えを確定しうる。CRI-2）。
    fn exchange_with_fds(
        state_root: &Path,
        request: Request,
        id: &ContainerId,
        deadline: Instant,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<(ControlReason, Vec<OwnedFd>, UnixStream), TraitError> {
        exchange_with_fds_notify(state_root, request, id, deadline, cancel, None)
    }

    /// [`exchange_with_fds`] に、接続を開いた直後に閉じる手段を渡す `on_connect` を足した版（開き直しの取り消し用）。
    fn exchange_with_fds_notify(
        state_root: &Path,
        request: Request,
        id: &ContainerId,
        deadline: Instant,
        cancel: Option<&std::sync::atomic::AtomicBool>,
        on_connect: Option<&dyn Fn(super::ConnectionShutdown)>,
    ) -> Result<(ControlReason, Vec<OwnedFd>, UnixStream), TraitError> {
        let cancelled = || cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire));
        // 取り消し済みなら状態ディレクトリに触れない（FS が応答しないと、開始前に取り消した要求でも待ち続けるため）。
        // ディレクトリの検査の後にも期限と取り消しを確かめてから接続する（REPAIR-5）。
        if cancelled() {
            return Err(cancelled_error());
        }
        let euid = effective_uid()?;
        let dir = open_state_dir(state_root, id, euid)?;
        if cancelled() {
            return Err(cancelled_error());
        }
        if Instant::now() >= deadline {
            return Err(timeout());
        }
        let path = path_via_fd(&dir, CONTROL_SOCKET_NAME);
        let mut stream =
            connect_with_retry_window(&path, deadline, CONNECT_RETRY_WINDOW, &cancelled)?;
        if let Some(notify) = on_connect {
            // 取り消しの後始末用に接続の複製を渡す。複製できなければ（fd の枯渇など）RPC の破棄で接続を即座に閉じられず、
            // 旗の刻み（`CANCEL_POLL`）の間に supervisor が確定しうるため、要求を送らずに失敗させる（REPAIR-5）。
            let dup = stream.try_clone().map_err(|e| {
                crate::control::os_errno::record(&e);
                unavailable()
            })?;
            notify(super::ConnectionShutdown { stream: dup });
        }
        let result = settle_cancelled(
            exchange_on(&mut stream, request, euid, deadline, cancel, &cancelled),
            cancelled(),
        );
        if on_connect.is_some() && result.is_err() {
            // 呼び出し元が複製（`ConnectionShutdown`）を保持していると、この関数の `stream` の drop だけでは接続が
            // 閉じず、失敗を返した後も supervisor の `requester_gone` が接続中と見て確定しうる。取り消し・期限切れを含む
            // 失敗では共有のソケットを明示的に閉じる（CRI-2・REPAIR-5）。
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        result.map(|(reason, fds)| (reason, fds, stream))
    }

    /// 接続後に取り消されていたら、失敗と拒否の応答を取り消しの文言に置き換える（CRI-2・REPAIR-4）。
    /// 「supervisor がいない」・「要求の失敗」と取り違えないため。確定（`Ok`）は成功のまま返す。
    fn settle_cancelled<T>(
        result: Result<(ControlReason, T), TraitError>,
        cancelled: bool,
    ) -> Result<(ControlReason, T), TraitError> {
        match result {
            Ok((ControlReason::Ok, rest)) => Ok((ControlReason::Ok, rest)),
            _ if cancelled => Err(cancelled_error()),
            other => other,
        }
    }

    /// [`exchange_with_fds_notify`] の接続後の本体（資格情報の確認・Hello・送信・応答の受信）。
    fn exchange_on(
        stream: &mut UnixStream,
        request: Request,
        euid: u32,
        deadline: Instant,
        cancel: Option<&std::sync::atomic::AtomicBool>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(ControlReason, Vec<OwnedFd>), TraitError> {
        // listen 側の資格情報を確かめる（別 uid が同名のソケットを置いていても送らない）。
        let cred = crate::sys::peer_credentials(stream.as_fd()).map_err(|e| {
            crate::control::os_errno::record(&e);
            unavailable()
        })?;
        if !peer_allowed(cred.uid, euid) {
            return Err(TraitError::new(
                ErrorCode::PermissionDenied,
                "the supervisor control channel peer is not trusted",
            ));
        }
        let write_limit = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        stream
            .set_write_timeout(Some(write_limit))
            .map_err(|_| unavailable())?;

        // Hello（サーバが接続元の検証を通した合図）。届かずに期限が来たら `Timeout`、Hello 前の切断は `Unavailable`
        // （期限切れと不在を区別する。SUP-6・SUP-8・REPAIR-5。理由はモジュール doc）。
        let mut head = [0u8; HEADER_LEN];
        match cancel {
            Some(cancel) => read_exact_until_cancelled(stream, &mut head, deadline, cancel),
            None => read_exact_until(stream, &mut head, deadline),
        }
        .map_err(|e| io_error(&e))?;
        FrameHeader::decode(&head)
            .and_then(FrameHeader::expect_hello)
            .map_err(|r| r.to_error().unwrap_or_else(unavailable))?;

        // 余裕を引いた絶対期限（CLOCK_MONOTONIC）をサーバへ渡す。サーバの受信が遅れても期限は延びない。
        // 単調時計を `Instant` より先に読む。2 回の読み取りの間にスレッドが止まっても、載せる絶対期限は
        // 早まる側にずれ、クライアントが Timeout を返した後に送信されうる期限にならない（REPAIR-5）。
        let now_ns = crate::sys::monotonic_now_ns().map_err(|_| unavailable())?;
        let send_budget = deadline
            .saturating_duration_since(Instant::now())
            .saturating_sub(DEADLINE_MARGIN)
            .min(MAX_SIGNAL_BUDGET);
        if send_budget.is_zero() {
            return Err(timeout());
        }
        let abs_ns = u64::try_from(send_budget.as_nanos())
            .ok()
            .and_then(|n| now_ns.checked_add(n))
            .ok_or_else(unavailable)?;
        let deadline_frame = SignalDeadline::from_nanos(abs_ns).map_err(|_| unavailable())?;
        // 送信の直前にもう一度見る（Hello の後に取り消されていれば送らない）。
        if cancelled() {
            return Err(cancelled_error());
        }
        let sent = match request {
            Request::Signal { kind, pid, signal } => stream.write_all(
                &SignalRequestFrame {
                    kind,
                    pid,
                    signal,
                    deadline: deadline_frame,
                }
                .encode(),
            ),
            Request::CancelRestart => stream.write_all(
                &CancelRestartRequestFrame {
                    deadline: deadline_frame,
                }
                .encode(),
            ),
            Request::ReopenLog => stream.write_all(
                &ReopenLogRequestFrame {
                    deadline: deadline_frame,
                }
                .encode(),
            ),
            Request::ExecHandover { pid } => stream.write_all(
                &ExecHandoverRequestFrame {
                    pid,
                    deadline: deadline_frame,
                }
                .encode(),
            ),
            Request::Attach { pid, mask, tty } => {
                let frame =
                    AttachRequestFrame::new(pid, mask, tty, deadline_frame).map_err(|_| {
                        TraitError::new(ErrorCode::InvalidArgument, "invalid attach request")
                    })?;
                stream.write_all(&frame.encode())
            }
        };
        sent.map_err(|e| io_error(&e))?;

        if matches!(
            request,
            Request::ExecHandover { .. } | Request::Attach { .. }
        ) {
            // 接続は呼び出し側へ返す（exec の間保持して作成通知に使う。閉じることが supervisor への回収の合図）。
            return read_response_with_fds(stream, deadline);
        }
        match cancel {
            Some(cancel) => read_exact_until_cancelled(stream, &mut head, deadline, cancel),
            None => read_exact_until(stream, &mut head, deadline),
        }
        .map_err(|e| io_error(&e))?;
        FrameHeader::decode(&head)
            .and_then(FrameHeader::expect_response)
            .map_err(|r| r.to_error().unwrap_or_else(unavailable))?;
        let mut payload = [0u8; RESPONSE_PAYLOAD_LEN];
        match cancel {
            Some(cancel) => read_exact_until_cancelled(stream, &mut payload, deadline, cancel),
            None => read_exact_until(stream, &mut payload, deadline),
        }
        .map_err(|e| io_error(&e))?;
        Ok((ResponseFrame::decode_payload(&payload).reason, Vec::new()))
    }

    /// 応答（Response frame 9 バイト）を、添えられた fd とともに受ける。fd は応答の最初のバイトに付いて届くので、
    /// 最初の読み取りを `recvmsg` で行い、足りない残りだけを通常の読み取りで補う（通常の `read` は fd を捨てる）。
    /// 読み取りごとに残り時間を受信タイムアウトへ設定し直す（REPAIR-5）。
    fn read_response_with_fds(
        stream: &mut UnixStream,
        deadline: Instant,
    ) -> Result<(ControlReason, Vec<OwnedFd>), TraitError> {
        let mut frame = [0u8; RESPONSE_LEN];
        // `EINTR` は sys が返すので、再試行のたびに残り時間を受信タイムアウトへ設定し直す（割り込みが続いても
        // 絶対期限を超えない。REPAIR-5）。`EAGAIN`（受信タイムアウト）は期限切れ。
        let received = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(timeout());
            }
            stream
                .set_read_timeout(Some(remaining))
                .map_err(|_| unavailable())?;
            match crate::sys::recv_with_fds(stream.as_fd(), &mut frame) {
                Ok(r) => break r,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(timeout()),
                Err(e) => return Err(io_error(&e)),
            }
        };
        // 切り詰められた（想定外の本数）制御データは、受け切れなかった分をカーネルが閉じている。受け取った分は drop で閉じる。
        if received.truncated {
            return Err(unavailable());
        }
        if received.len == 0 {
            return Err(unavailable());
        }
        if let Some(rest) = frame.get_mut(received.len..)
            && !rest.is_empty()
        {
            read_exact_until(stream, rest, deadline).map_err(|e| io_error(&e))?;
        }
        let (head, payload) = frame
            .split_first_chunk::<HEADER_LEN>()
            .ok_or_else(unavailable)?;
        FrameHeader::decode(head)
            .and_then(FrameHeader::expect_response)
            .map_err(|r| r.to_error().unwrap_or_else(unavailable))?;
        let payload: [u8; RESPONSE_PAYLOAD_LEN] = payload.try_into().map_err(|_| unavailable())?;
        Ok((ResponseFrame::decode_payload(&payload).reason, received.fds))
    }

    /// 試験専用の生受信の結果（[`recv_response_raw_for_test`]）。判定はせず、受けたままを返す。
    #[cfg(feature = "exec-test-support")]
    #[doc(hidden)]
    pub struct RawResponseForTest {
        /// 1 回の `recvmsg` で受けたバイト列（応答 frame の先頭から。足りない残りは呼び出し側が補う）。
        pub bytes: Vec<u8>,
        /// 添えられた fd（`SCM_RIGHTS`）。drop で閉じる。
        pub fds: Vec<OwnedFd>,
        /// 制御データが切り詰められたか（`MSG_CTRUNC`）。
        pub truncated: bool,
    }

    /// 制御チャネルの応答の最初の `recvmsg` を、本数・切り詰めを判定せずに受ける試験専用の入口
    /// （SUP-4・SEC-1・REPAIR-12）。`tests/control_attach.rs` が、拒否応答に `SCM_RIGHTS` の fd が 0 本で
    /// `MSG_CTRUNC` も立たないこと（受信バッファは fd 4 本分で `ATTACH_MAX_FDS` 以上のため、0 本は実際に添えられて
    /// いないことを意味する）と、成功応答では mask の本数が届くことを具体値で照合するために使う。
    /// `exec-test-support` でのみ存在し、最適化ビルドでは有効化できない（`lib.rs` の `compile_error!`）。
    /// 受信は `sys::recv_with_fds` だけを使い（LP64 の x86_64 / aarch64 以外は `Unsupported`）、残り時間を
    /// 受信タイムアウトへ設定し直す（REPAIR-5）。
    #[cfg(feature = "exec-test-support")]
    #[doc(hidden)]
    pub fn recv_response_raw_for_test(
        stream: &UnixStream,
        deadline: Instant,
    ) -> io::Result<RawResponseForTest> {
        let mut buf = [0u8; RESPONSE_LEN];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            stream.set_read_timeout(Some(remaining))?;
            match crate::sys::recv_with_fds(stream.as_fd(), &mut buf) {
                Ok(r) => {
                    let bytes = buf.get(..r.len).unwrap_or_default().to_vec();
                    return Ok(RawResponseForTest {
                        bytes,
                        fds: r.fds,
                        truncated: r.truncated,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// 稼働中コンテナの起動時 pidfd の複製を supervisor から受け取る（SUP-6・SEC-1）。
    ///
    /// 成功は「`Response(Ok)` と fd がちょうど 1 本」のときだけ。拒否（理由コード）に fd が添えられていても、Ok に
    /// fd が無い・2 本以上でも、受け取った fd はすべて閉じて失敗にする（fail-closed。fd を漏らさない）。届いた fd が
    /// 本当に記録 pid の pidfd かは、呼び出し側が `identify_pid1_with_pidfd` で確かめる（この関数は fd を信用しない）。
    /// 接続は閉じずに [`ExecHandover`] へ持たせる（exec 子 cgroup の作成通知と、消滅の検出に使う）。
    pub(super) fn exec_handover(
        state_root: &Path,
        id: &ContainerId,
        pid: NonZeroU32,
        deadline: Instant,
    ) -> Result<ExecHandover, TraitError> {
        let usable = deadline.saturating_duration_since(Instant::now());
        if usable <= DEADLINE_MARGIN {
            return Err(timeout());
        }
        let (reason, fds, stream) = exchange_with_fds(
            state_root,
            Request::ExecHandover { pid },
            id,
            deadline,
            None,
        )?;
        if let Some(e) = reason.to_error() {
            return Err(e);
        }
        let mut fds = fds.into_iter();
        match (fds.next(), fds.next()) {
            (Some(fd), None) => Ok(ExecHandover::new(
                fd,
                Box::new(StreamNotifier {
                    stream: Mutex::new(stream),
                }),
            )),
            // fd が無い・2 本以上: 契約違反の応答。受け取った fd と接続は drop で閉じる。
            _ => Err(TraitError::new(
                ErrorCode::Internal,
                "the supervisor control channel returned an unexpected descriptor set",
            )),
        }
    }

    /// Attach の入力 fd と出力の tap の端を supervisor から受け取る（SUP-4・SUP-7・REPAIR-2・SEC-1）。
    ///
    /// 1 往復（接続・Hello・要求・応答）は `deadline` と 5 秒の早い方で打ち切る（REPAIR-5）。接続は応答の後に閉じる。
    /// 古い supervisor（kind 9 を知らない）が返す `Malformed`・`TooLarge`・`UnsupportedVersion` は「届かない」
    /// （`Unavailable`）として扱い、fd を受け取らず別の手段へも切り替えない（fail-closed）。成功は `Response(Ok)` と
    /// 要求に見合った本数・種別の fd のときだけで、拒否に fd が添えられていても、本数や種別が想定と違っても、
    /// 受け取った fd はすべて閉じて失敗にする（D9。この関数が plugin-cri の受け取る境界）。
    pub(super) fn attach(
        state_root: &Path,
        id: &ContainerId,
        pid: NonZeroU32,
        request: AttachIoRequest,
        deadline: Instant,
    ) -> Result<AttachIo, TraitError> {
        let invalid = || TraitError::new(ErrorCode::InvalidArgument, "invalid attach request");
        if request.tty && request.stderr {
            return Err(invalid());
        }
        let mask = AttachMask::new(request.stdin, request.stdout, request.stderr)
            .map_err(|_| invalid())?;
        let deadline = super::attach_round_trip_deadline(Instant::now(), deadline);
        if deadline.saturating_duration_since(Instant::now()) <= DEADLINE_MARGIN {
            return Err(timeout());
        }
        let (reason, fds, _stream) = exchange_with_fds(
            state_root,
            Request::Attach {
                pid,
                mask,
                tty: request.tty,
            },
            id,
            deadline,
            None,
        )?;
        match reason {
            ControlReason::Ok => {}
            // fd が添えられていても `fds` の drop で閉じる。
            ControlReason::Malformed
            | ControlReason::TooLarge
            | ControlReason::UnsupportedVersion => {
                return Err(TraitError::new(
                    ErrorCode::Unavailable,
                    "the supervisor does not support attach",
                ));
            }
            other => {
                return Err(other.to_error().unwrap_or_else(unavailable));
            }
        }
        classify_attach_fds(mask, request.tty, fds)
    }

    /// 受け取った fd の本数と種別を要求と照合して [`AttachIo`] に組む。1 つでも違えば全て drop して `Internal`。
    fn classify_attach_fds(
        mask: AttachMask,
        tty: bool,
        fds: Vec<OwnedFd>,
    ) -> Result<AttachIo, TraitError> {
        let unexpected = || {
            TraitError::new(
                ErrorCode::Internal,
                "the supervisor control channel returned an unexpected descriptor set",
            )
        };
        if fds.len() != mask.fd_count() {
            return Err(unexpected());
        }
        let mut fds = fds.into_iter();
        let input = if mask.stdin() {
            let fd = fds.next().ok_or_else(unexpected)?;
            if tty {
                let master = fandhe_container_core::exec::PtyMaster::from_received(fd)
                    .map_err(|_| unexpected())?;
                Some(AttachInput::Pty(master))
            } else {
                let fd = fd_of_kind(fd, |t| t.is_fifo() || t.is_socket()).ok_or_else(unexpected)?;
                Some(AttachInput::Pipe(fd))
            }
        } else {
            None
        };
        let mut tap = |wanted: bool| -> Result<Option<UnixStream>, TraitError> {
            if !wanted {
                return Ok(None);
            }
            let fd = fds.next().ok_or_else(unexpected)?;
            let fd = fd_of_kind(fd, |t| t.is_socket()).ok_or_else(unexpected)?;
            Ok(Some(UnixStream::from(fd)))
        };
        let stdout = tap(mask.stdout())?;
        let stderr = tap(mask.stderr())?;
        Ok(AttachIo {
            input,
            stdout,
            stderr,
        })
    }

    /// `fstat` で fd の種別を確かめ、`accept` を満たすときだけ fd を返す（ディレクトリなど想定外の種別は閉じて `None`。
    /// SEC-1。`ChildStdio::from_fds` と同じ理由）。
    fn fd_of_kind(fd: OwnedFd, accept: impl Fn(std::fs::FileType) -> bool) -> Option<OwnedFd> {
        let file = std::fs::File::from(fd);
        let ty = file.metadata().ok()?.file_type();
        accept(ty).then(|| OwnedFd::from(file))
    }

    /// 終了購読の取り消し・期限を見る読み取りの刻み（core の既定の `wait_exit` の `CANCEL_SLICE` と同じ粒度）。
    const WATCH_SLICE: Duration = Duration::from_millis(10);
    /// 終了購読のハンドシェイク（接続・Hello・要求・Ack）の上限。サーバの `read_deadline`（1 秒）に合わせる。
    const WATCH_HANDSHAKE_BUDGET: Duration = Duration::from_secs(1);

    /// 刻みつきの読み取りの失敗。
    enum SliceError {
        Cancelled,
        TimedOut,
        /// 相手が閉じた。
        Eof,
        Io,
    }

    /// `buf` を `deadline` まで読み切る。10ms 刻みで `cancel` と期限を確かめる（作業スレッドを使わない。REPAIR-5）。
    fn read_exact_sliced(
        stream: &mut UnixStream,
        buf: &mut [u8],
        deadline: Instant,
        cancel: &dyn Fn() -> bool,
    ) -> Result<(), SliceError> {
        use std::io::Read as _;
        let mut filled = 0usize;
        while filled < buf.len() {
            if cancel() {
                return Err(SliceError::Cancelled);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(SliceError::TimedOut);
            }
            stream
                .set_read_timeout(Some(remaining.min(WATCH_SLICE)))
                .map_err(|_| SliceError::Io)?;
            let Some(rest) = buf.get_mut(filled..) else {
                return Err(SliceError::Io);
            };
            match stream.read(rest) {
                Ok(0) => return Err(SliceError::Eof),
                Ok(n) => filled = filled.saturating_add(n),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => return Err(SliceError::Io),
            }
        }
        Ok(())
    }

    /// コンテナの終了を購読する（SUP-1・CRI-1・REPAIR-5）。結果の意味は [`ExitWatchOutcome`]。
    ///
    /// 手順: 状態ディレクトリの検証 → 再試行窓 0 の接続 → `SO_PEERCRED` の照合（合わない相手は信用せず `NoSupervisor`）→
    /// Hello → ExitWatchRequest（保持期限は `until` までの残りを 60 秒で頭打ち）→ Response。`Ok` の後は 1 バイト読めるか
    /// 切断されるまで（= 起床）、または `until` まで待つ。
    pub(super) fn exit_watch(
        state_root: &Path,
        id: &ContainerId,
        pid: NonZeroU32,
        until: Instant,
        cancel: &dyn Fn() -> bool,
    ) -> ExitWatchOutcome {
        use ExitWatchOutcome::{Cancelled, Expired, NoSupervisor, PidChanged, Transient, Woken};
        if cancel() {
            return Cancelled;
        }
        let now = Instant::now();
        let remaining = until.saturating_duration_since(now);
        if remaining.is_zero() {
            return Expired;
        }
        let handshake_deadline = until.min(now + WATCH_HANDSHAKE_BUDGET);
        let Ok(euid) = effective_uid() else {
            return NoSupervisor;
        };
        let Ok(dir) = open_state_dir(state_root, id, euid) else {
            return NoSupervisor;
        };
        let path = path_via_fd(&dir, CONTROL_SOCKET_NAME);
        let mut stream =
            match connect_with_retry_window(&path, handshake_deadline, Duration::ZERO, cancel) {
                Ok(s) => s,
                Err(e) if e.message() == CANCELLED_MSG => return Cancelled,
                Err(e) if e.code() == ErrorCode::Timeout => return Transient,
                Err(_) => return NoSupervisor,
            };
        match crate::sys::peer_credentials(stream.as_fd()) {
            Ok(cred) if peer_allowed(cred.uid, euid) => {}
            _ => return NoSupervisor,
        }
        let to_outcome = |e: SliceError| match e {
            SliceError::Cancelled => Cancelled,
            SliceError::TimedOut | SliceError::Eof | SliceError::Io => Transient,
        };

        let mut head = [0u8; HEADER_LEN];
        if let Err(e) = read_exact_sliced(&mut stream, &mut head, handshake_deadline, cancel) {
            return to_outcome(e);
        }
        if FrameHeader::decode(&head)
            .and_then(FrameHeader::expect_hello)
            .is_err()
        {
            return NoSupervisor;
        }

        let hold = remaining
            .min(MAX_EXIT_WATCH_HOLD)
            .max(Duration::from_millis(1));
        let Ok(frame) = ExitWatchRequestFrame::new(pid, hold) else {
            return Transient;
        };
        let write_limit = handshake_deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        if stream.set_write_timeout(Some(write_limit)).is_err()
            || stream.write_all(&frame.encode()).is_err()
        {
            return Transient;
        }

        if let Err(e) = read_exact_sliced(&mut stream, &mut head, handshake_deadline, cancel) {
            return to_outcome(e);
        }
        if FrameHeader::decode(&head)
            .and_then(FrameHeader::expect_response)
            .is_err()
        {
            return NoSupervisor;
        }
        let mut payload = [0u8; RESPONSE_PAYLOAD_LEN];
        if let Err(e) = read_exact_sliced(&mut stream, &mut payload, handshake_deadline, cancel) {
            return to_outcome(e);
        }
        match ResponseFrame::decode_payload(&payload).reason {
            ControlReason::Ok => {}
            ControlReason::ContainerExited => return Woken,
            ControlReason::PidMismatch => return PidChanged,
            ControlReason::NoHandle
            | ControlReason::Malformed
            | ControlReason::TooLarge
            | ControlReason::UnsupportedVersion => return NoSupervisor,
            _ => return Transient,
        }

        // 購読中: サーバは終了などで接続を閉じる。1 バイトでも切断でも起床（状態の読み直しの合図）。
        let mut byte = [0u8; 1];
        match read_exact_sliced(&mut stream, &mut byte, until, cancel) {
            Ok(()) | Err(SliceError::Eof | SliceError::Io) => Woken,
            Err(SliceError::TimedOut) => Expired,
            Err(SliceError::Cancelled) => Cancelled,
        }
    }

    /// ack を待つ上限（全体の期限の内側でさらに絞る。REPAIR-5）。
    const NOTIFY_ACK_BUDGET: Duration = Duration::from_secs(5);

    /// pidfd を受け取った接続で、exec 子 cgroup の作成を通知する本番の実装。
    struct StreamNotifier {
        stream: Mutex<UnixStream>,
    }

    impl ExecCreatedNotifier for StreamNotifier {
        fn notify_created(
            &self,
            name: &ExecCgroupName,
            hold_until: Instant,
        ) -> Result<(), TraitError> {
            let mut stream = self.stream.lock().map_err(|_| unavailable())?;
            // 単調時計を `Instant` より先に読む。間で止まっても、残り時間は後の `now` で短く測られ、
            // 先の `now_ns` へ足すため、載せる絶対期限は早まる側にだけずれる（`hold_until` を越えない）。
            let now_ns = crate::sys::monotonic_now_ns().map_err(|_| unavailable())?;
            let now = Instant::now();
            let hold = hold_until
                .saturating_duration_since(now)
                .min(Duration::from_secs(MAX_EXEC_HOLD_SECS));
            if hold.is_zero() {
                return Err(timeout());
            }
            let abs_ns = u64::try_from(hold.as_nanos())
                .ok()
                .and_then(|n| now_ns.checked_add(n))
                .ok_or_else(unavailable)?;
            let frame = ExecCgroupNotifyFrame {
                name: name.clone(),
                hold: HoldDeadline::from_nanos(abs_ns).map_err(|_| unavailable())?,
            };
            let bytes = frame.encode().map_err(|_| unavailable())?;
            let ack_deadline = now
                .checked_add(NOTIFY_ACK_BUDGET)
                .unwrap_or(now)
                .min(hold_until);
            let write_limit = ack_deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1));
            stream
                .set_write_timeout(Some(write_limit))
                .map_err(|_| unavailable())?;
            stream
                .write_all(bytes.as_slice())
                .map_err(|e| io_error(&e))?;
            let mut head = [0u8; HEADER_LEN];
            read_exact_until(&mut stream, &mut head, ack_deadline).map_err(|e| io_error(&e))?;
            FrameHeader::decode(&head)
                .and_then(FrameHeader::expect_response)
                .map_err(|r| r.to_error().unwrap_or_else(unavailable))?;
            let mut payload = [0u8; RESPONSE_PAYLOAD_LEN];
            read_exact_until(&mut stream, &mut payload, ack_deadline).map_err(|e| io_error(&e))?;
            match ResponseFrame::decode_payload(&payload).reason.to_error() {
                None => Ok(()),
                Some(e) => Err(e),
            }
        }

        /// errno つき版。書き込み・読み取りの OS エラーの errno だけを添える。
        fn notify_created_with_errno(
            &self,
            name: &ExecCgroupName,
            hold_until: Instant,
        ) -> Result<(), crate::control::ExecControlFailure> {
            crate::control::os_errno::clear();
            let result = self.notify_created(name, hold_until);
            let errno = crate::control::os_errno::take();
            result.map_err(|e| crate::control::ExecControlFailure::new(e, errno))
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::control::{ControlRestartCanceller, ControlSignaler, PendingRestartCanceller};
        use fandhe_container_core::oci_runtime::ProcessSignaler as _;
        use std::path::PathBuf;

        const SIGNAL_MSG: &str = "the signal delivery did not complete within the timeout";
        const CANCEL_MSG: &str = "the restart cancellation did not complete within the timeout";

        /// SUP-3・SUP-9・REPAIR-4・REPAIR-12: 取り消しと signal 配送の期限切れは message が違い、code は同じ。
        #[test]
        fn sup3_sup9_cancel_timeout_message_differs_from_signal_delivery() {
            let id = ContainerId::new("c").unwrap();
            let root = PathBuf::from("/nonexistent-fandhe-3973");
            let cancel = ControlRestartCanceller::new(root.clone())
                .cancel(&id, Instant::now())
                .unwrap_err();
            assert_eq!(cancel.code(), ErrorCode::Timeout);
            assert_eq!(cancel.message(), CANCEL_MSG);
            let pid = NonZeroU32::new(1).unwrap();
            for signaler in [
                ControlSignaler::new(root.clone()),
                ControlSignaler::for_stop(root.clone()),
            ] {
                let sig = signaler
                    .signal(&id, pid, Signal::SIGTERM, Instant::now())
                    .unwrap_err();
                assert_eq!(sig.code(), ErrorCode::Timeout);
                assert_eq!(sig.message(), SIGNAL_MSG);
                assert_ne!(sig.message(), cancel.message());
            }
        }

        /// 模擬サーバの accept（REPAIR-5）。`limit` までに接続が来ないか `stop` が真なら `None`。返す接続は blocking。
        fn accept_within(
            listener: &std::os::unix::net::UnixListener,
            limit: Duration,
            stop: &dyn Fn() -> bool,
        ) -> Option<std::os::unix::net::UnixStream> {
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + limit;
            loop {
                match listener.accept() {
                    Ok((s, _)) => {
                        s.set_nonblocking(false).unwrap();
                        return Some(s);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline || stop() {
                            return None;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("accept failed: {e}"),
                }
            }
        }

        /// 排他作成・symlink 非追従・自分が作ったものだけを消す共有部品 `test_root` で状態ルートを作り、
        /// その直下に 0700 の `c/`（コンテナ ID `c` の状態ディレクトリ）を排他作成する（REPAIR-12）。
        fn state_root(tag: &str) -> crate::test_root::TestRoot {
            use std::os::unix::fs::DirBuilderExt as _;
            let root = crate::test_root::test_root("fc-cancel", tag);
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(root.join("c"))
                .unwrap();
            root
        }

        /// SUP-3・SUP-9・REPAIR-4・REPAIR-5・REPAIR-12: 実 UDS で accept されない相手（listen backlog に
        /// 接続だけ載る。Hello が届かない）に対する期限切れは、取り消し専用の message の `Timeout` になる。
        #[test]
        fn sup3_sup9_3973_cancel_times_out_when_hello_never_arrives() {
            use std::os::unix::net::UnixListener;
            let root = state_root("nohello");
            let listener = UnixListener::bind(root.join("c").join("supervisor.sock")).unwrap();
            let id = ContainerId::new("c").unwrap();
            let started = Instant::now();
            let e = ControlRestartCanceller::new(root.to_path_buf())
                .cancel(&id, started + Duration::from_millis(300))
                .unwrap_err();
            assert_eq!(e.code(), ErrorCode::Timeout);
            assert_eq!(e.message(), CANCEL_MSG);
            assert!(started.elapsed() < Duration::from_secs(5));
            drop(listener);
        }

        /// SUP-3・SUP-9・REPAIR-4・REPAIR-5・REPAIR-12: Hello を送り要求を読んだ後に応答を保留する相手
        /// （再 launch 中に応答が止まるケース）に対する期限切れも、取り消し専用の message の `Timeout` になる。
        /// `exchange` の `Timeout` を `cancel_timeout` へ変換する分岐を通す。
        #[test]
        fn sup3_sup9_3973_cancel_times_out_when_response_is_withheld() {
            use crate::control::protocol::encode_hello;
            use std::io::Read as _;
            use std::os::unix::net::UnixListener;
            let root = state_root("withheld");
            let listener = UnixListener::bind(root.join("c").join("supervisor.sock")).unwrap();
            let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
            // 模擬サーバのすべての待ちに絶対期限を設ける（REPAIR-5）。accept は non-blocking の再試行で、
            // 期限切れか試験側の完了通知で「接続が来なかった」（`None`）を返して終わる。
            // 最悪でも accept 10 秒 + 書き込み 5 秒 + 読み取り 5 秒 + 保持 10 秒で必ず終わる。
            let server = std::thread::spawn(move || -> Option<usize> {
                let mut s = accept_within(&listener, Duration::from_secs(10), &|| {
                    done_rx.try_recv().is_ok()
                })?;
                s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                s.write_all(&encode_hello()).unwrap();
                let mut buf = [0u8; 64];
                let n = s.read(&mut buf).unwrap();
                // 応答は返さず、クライアントの期限切れが済むまで接続を保持する（期限つき）。
                let _ = done_rx.recv_timeout(Duration::from_secs(10));
                Some(n)
            });
            let id = ContainerId::new("c").unwrap();
            let started = Instant::now();
            let e = ControlRestartCanceller::new(root.to_path_buf())
                .cancel(&id, started + Duration::from_millis(500))
                .unwrap_err();
            let elapsed = started.elapsed();
            done_tx.send(()).unwrap();
            let requested = server.join().unwrap();
            assert!(
                requested.is_some_and(|n| n > 0),
                "the request must reach the server: {requested:?}"
            );
            assert_eq!(e.code(), ErrorCode::Timeout);
            assert_eq!(e.message(), CANCEL_MSG);
            assert!(elapsed >= Duration::from_millis(400), "{elapsed:?}");
            assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        }

        /// CRI-2・REPAIR-5: 取り消し済みの開き直しは supervisor へ送らない。接続前に取り消されていれば接続せず、
        /// Hello の待ちの間に取り消されたら、遅れて Hello が届いても要求を書かずに `Unavailable` で戻る（模擬サーバが受け取る
        /// バイト数が 0）。
        #[test]
        fn cri2_4652_cancelled_reopen_is_never_sent() {
            use crate::control::protocol::encode_hello;
            use std::io::Read as _;
            use std::os::unix::net::UnixListener;
            use std::sync::atomic::{AtomicBool, Ordering};
            let id = ContainerId::new("c").unwrap();

            // 接続前に取り消し済み。
            let root = state_root("reopen-precancel");
            let listener = UnixListener::bind(root.join("c").join("supervisor.sock")).unwrap();
            let e = reopen_log(
                &root,
                &id,
                Instant::now() + Duration::from_secs(2),
                &AtomicBool::new(true),
                &|_| panic!("no connection is made"),
            )
            .unwrap_err();
            assert_eq!(e.code(), ErrorCode::Unavailable);
            assert!(
                accept_within(&listener, Duration::ZERO, &|| false).is_none(),
                "no connection is made"
            );

            // 取り消し済みなら状態ディレクトリにも触れない。無い状態ルートでも、ディレクトリを開く失敗
            // （`the supervisor control channel is unavailable`）ではなく取り消しの文言で戻る。
            let e = reopen_log(
                Path::new("/nonexistent-fandhe-4652"),
                &id,
                Instant::now() + Duration::from_secs(2),
                &AtomicBool::new(true),
                &|_| panic!("no connection is made"),
            )
            .unwrap_err();
            assert_eq!(e.code(), ErrorCode::Unavailable);
            assert_eq!(e.message(), CANCELLED_MSG);

            // Hello の待ちの間に取り消す。模擬サーバの待ちはすべて期限つき（REPAIR-5）。
            let root = state_root("reopen-hellocancel");
            let listener = UnixListener::bind(root.join("c").join("supervisor.sock")).unwrap();
            let server = std::thread::spawn(move || -> Option<usize> {
                let mut s = accept_within(&listener, Duration::from_secs(10), &|| false)?;
                std::thread::sleep(Duration::from_millis(300));
                s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                // クライアントが先に閉じていれば書き込みは失敗しうる（受け取ったバイト数だけを見る）。
                let _ = s.write_all(&encode_hello());
                let mut buf = [0u8; 64];
                let mut total = 0usize;
                loop {
                    match s.read(&mut buf) {
                        Ok(0) => return Some(total),
                        Ok(n) => total += n,
                        Err(_) => return Some(total),
                    }
                }
            });
            // `reopen` の契約どおり、旗を立ててから接続の後始末（`shutdown`）を呼ぶ。
            let cancel = std::sync::Arc::new(AtomicBool::new(false));
            let conn = std::sync::Arc::new(std::sync::Mutex::new(
                None::<crate::control::ConnectionShutdown>,
            ));
            let (c, conn2) = (cancel.clone(), conn.clone());
            let setter = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                c.store(true, Ordering::Release);
                if let Some(conn) = conn2.lock().unwrap().take() {
                    conn.shutdown();
                }
            });
            let e = reopen_log(
                &root,
                &id,
                Instant::now() + Duration::from_secs(5),
                &cancel,
                &|s| *conn.lock().unwrap() = Some(s),
            )
            .unwrap_err();
            setter.join().unwrap();
            assert_eq!(e.code(), ErrorCode::Unavailable);
            assert_eq!(e.message(), CANCELLED_MSG);
            assert_eq!(
                server.join().unwrap(),
                Some(0),
                "the request must not be sent"
            );
        }

        /// CRI-2・REPAIR-4: 接続の後（Hello の待ち）に旗だけが立った取り消しは、supervisor 不在
        /// （`the supervisor control channel is unavailable`）ではなく取り消しの文言で戻る。
        #[test]
        fn cri2_4652_cancel_after_connect_is_reported_as_cancelled() {
            use std::io::Read as _;
            use std::os::unix::net::UnixListener;
            use std::sync::atomic::{AtomicBool, Ordering};
            let id = ContainerId::new("c").unwrap();
            let root = state_root("reopen-postconnect");
            let listener = UnixListener::bind(root.join("c").join("supervisor.sock")).unwrap();
            // 模擬サーバ: accept して Hello を返さず、切断（EOF）を期限つきで待つ（REPAIR-5）。
            let server = std::thread::spawn(move || {
                let mut s = accept_within(&listener, Duration::from_secs(10), &|| false)?;
                s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                let mut buf = [0u8; 64];
                s.read(&mut buf).ok()
            });
            let cancel = AtomicBool::new(false);
            let e = reopen_log(
                &root,
                &id,
                Instant::now() + Duration::from_secs(10),
                &cancel,
                &|_| cancel.store(true, Ordering::Release),
            )
            .unwrap_err();
            assert_eq!(e.code(), ErrorCode::Unavailable);
            assert_eq!(e.message(), CANCELLED_MSG);
            assert_eq!(server.join().unwrap(), Some(0), "the request is not sent");
        }

        /// CRI-2・REPAIR-5: 呼び出し元が接続の複製（`ConnectionShutdown`）を閉じずに保持したまま旗だけを
        /// 立てても、送信後の応答の待ちの取り消しで共有のソケットが閉じ、supervisor は切断を観測する。
        #[test]
        fn cri2_4652_cancel_closes_connection_even_if_duplicate_is_held() {
            use crate::control::protocol::encode_hello;
            use std::io::Read as _;
            use std::os::unix::net::UnixListener;
            use std::sync::atomic::{AtomicBool, Ordering};
            let id = ContainerId::new("c").unwrap();
            let root = state_root("reopen-dupheld");
            let listener = UnixListener::bind(root.join("c").join("supervisor.sock")).unwrap();
            // 模擬サーバ: Hello を返し、要求を受けた後は応答せずに切断を待つ。待ちはすべて期限つき（REPAIR-5）。
            // 戻り値は切断（EOF）までに受けたバイト数。期限までに切断が来なければ `None`。
            let server = std::thread::spawn(move || -> Option<usize> {
                let mut s = accept_within(&listener, Duration::from_secs(10), &|| false)?;
                s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                s.write_all(&encode_hello()).unwrap();
                let mut buf = [0u8; 64];
                let mut total = 0usize;
                loop {
                    match s.read(&mut buf) {
                        Ok(0) => return Some(total),
                        Ok(n) => total += n,
                        Err(_) => return None,
                    }
                }
            });
            let cancel = std::sync::Arc::new(AtomicBool::new(false));
            let held = std::sync::Mutex::new(None::<crate::control::ConnectionShutdown>);
            let c = cancel.clone();
            let setter = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                c.store(true, Ordering::Release);
            });
            let e = reopen_log(
                &root,
                &id,
                Instant::now() + Duration::from_secs(5),
                &cancel,
                &|s| *held.lock().unwrap() = Some(s),
            )
            .unwrap_err();
            setter.join().unwrap();
            assert_eq!(e.code(), ErrorCode::Unavailable);
            assert_eq!(e.message(), CANCELLED_MSG);
            // 複製を閉じないまま、supervisor 側が切断を観測することを確かめる。
            let received = server.join().unwrap();
            assert!(
                held.lock().unwrap().is_some(),
                "the duplicate is still held"
            );
            assert_eq!(
                received,
                Some(crate::control::protocol::REOPEN_LOG_REQUEST_LEN),
                "the request is sent and then the shared socket is closed"
            );
        }

        /// CRI-2・REPAIR-4（#5123）: 要求を送った後に取り消し、supervisor が拒否（`LogReopenRefused`）を返しても、
        /// 開き直しの失敗ではなく取り消しの文言で戻る。模擬サーバは応答のヘッダを書き、クライアントが payload の
        /// read（1 バイト）で寝たのを `/proc` で見てから旗を立てて payload を書く（旗を見た後に拒否が届く順序）。
        #[test]
        fn cri2_5123_refusal_after_cancel_is_reported_as_cancelled() {
            use crate::control::protocol::{REOPEN_LOG_REQUEST_LEN, ResponseFrame, encode_hello};
            use std::io::Read as _;
            use std::os::unix::net::UnixListener;
            use std::sync::atomic::{AtomicBool, Ordering};
            let id = ContainerId::new("c").unwrap();
            let root = state_root("reopen-refused-after-cancel");
            let listener = UnixListener::bind(root.join("c").join("supervisor.sock")).unwrap();
            let cancel = std::sync::Arc::new(AtomicBool::new(false));
            let c = cancel.clone();
            // 呼び出し元のスレッドの syscall の置き場所（`/proc/thread-self` は `<pid>/task/<tid>`）。
            let syscall = Path::new("/proc")
                .join(std::fs::read_link("/proc/thread-self").unwrap())
                .join("syscall");
            // 待ちはすべて期限つき（REPAIR-5）。
            let server = std::thread::spawn(move || -> Option<()> {
                let mut s = accept_within(&listener, Duration::from_secs(10), &|| false)?;
                s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                s.write_all(&encode_hello()).unwrap();
                let mut req = [0u8; REOPEN_LOG_REQUEST_LEN];
                s.read_exact(&mut req).ok()?;
                let refused = ResponseFrame {
                    reason: ControlReason::LogReopenRefused,
                }
                .encode();
                let (head, payload) = refused.split_at(HEADER_LEN);
                s.write_all(head).unwrap();
                // `/proc/<tid>/syscall` の 4 つ目の欄は read の長さ。1 なら payload の read で寝ている。
                let until = Instant::now() + Duration::from_secs(5);
                while !std::fs::read_to_string(&syscall)
                    .is_ok_and(|t| t.split_whitespace().nth(3) == Some("0x1"))
                {
                    if Instant::now() >= until {
                        return None;
                    }
                    std::thread::yield_now();
                }
                c.store(true, Ordering::Release);
                s.write_all(payload).unwrap();
                Some(())
            });
            let e = reopen_log(
                &root,
                &id,
                Instant::now() + Duration::from_secs(5),
                &cancel,
                &|_| {},
            )
            .unwrap_err();
            assert_eq!(
                server.join().unwrap(),
                Some(()),
                "the request reached the server"
            );
            assert_eq!(e.code(), ErrorCode::Unavailable);
            assert_eq!(e.message(), CANCELLED_MSG);
        }

        /// CRI-2・REPAIR-4（#5123）: 取り消しの後でも確定（`Ok`）は成功のまま。拒否・失敗だけを取り消しに置き換え、
        /// 取り消していなければ何も変えない。
        #[test]
        fn cri2_5123_settle_cancelled_keeps_ok_and_replaces_refusals() {
            let ok = settle_cancelled(Ok((ControlReason::Ok, ())), true).unwrap();
            assert_eq!(ok, (ControlReason::Ok, ()));
            let e = settle_cancelled(Ok((ControlReason::LogReopenRefused, ())), true).unwrap_err();
            assert_eq!(e.message(), CANCELLED_MSG);
            let e = settle_cancelled::<()>(Err(unavailable()), true).unwrap_err();
            assert_eq!(e.message(), CANCELLED_MSG);
            let refused =
                settle_cancelled(Ok((ControlReason::LogReopenRefused, ())), false).unwrap();
            assert_eq!(refused, (ControlReason::LogReopenRefused, ()));
            let e = settle_cancelled::<()>(Err(unavailable()), false).unwrap_err();
            assert_ne!(e.message(), CANCELLED_MSG);
        }

        /// CRI-2・REPAIR-4: 開き直しのサーバの `Timeout` は、signal 配送ではなく開き直し専用の文言になる。
        #[test]
        fn cri2_4652_reopen_log_result_maps_timeout_to_reopen_message() {
            let e = reopen_log_result(ControlReason::Timeout).unwrap_err();
            assert_eq!(e.code(), ErrorCode::Timeout);
            assert_eq!(
                e.message(),
                "the container log reopen did not complete within the deadline"
            );
            assert!(reopen_log_result(ControlReason::Ok).is_ok());
        }

        /// CRI-2・REPAIR-4: サーバー側の `Internal`（接続の複製・ワーカー生成の失敗）は signal 配送ではなく
        /// 開き直しの失敗の固定文言になる。
        #[test]
        fn cri2_4652_reopen_log_result_maps_internal_to_reopen_message() {
            let e = reopen_log_result(ControlReason::Internal).unwrap_err();
            assert_eq!(
                (e.code(), e.message()),
                (ErrorCode::Internal, "the cri log reopen failed")
            );
        }

        /// CRI-2・REPAIR-5: 先行する開き直しが枠を使用中（`Busy`）なら、一時的な `Unavailable` の固定文言になる。
        #[test]
        fn cri2_4652_reopen_log_result_maps_busy_to_unavailable() {
            let e = reopen_log_result(ControlReason::Busy).unwrap_err();
            assert_eq!(e.code(), ErrorCode::Unavailable);
            assert_eq!(e.message(), "the supervisor control channel is busy");
        }

        /// SUP-3・SUP-9: 応答の対応表。サーバの `Timeout` は取り消し専用の文言になる。
        #[test]
        fn sup3_sup9_cancel_outcome_maps_server_timeout_to_cancel_message() {
            let e = cancel_outcome(ControlReason::Timeout).unwrap_err();
            assert_eq!(e.code(), ErrorCode::Timeout);
            assert_eq!(e.message(), CANCEL_MSG);
            assert_eq!(
                cancel_outcome(ControlReason::Ok).unwrap(),
                CancelOutcome::Cancelled
            );
            assert_eq!(
                cancel_outcome(ControlReason::ContainerRunning).unwrap(),
                CancelOutcome::ContainerRunning
            );
            for r in [
                ControlReason::NoHandle,
                ControlReason::Malformed,
                ControlReason::TooLarge,
                ControlReason::UnsupportedVersion,
            ] {
                assert_eq!(cancel_outcome(r).unwrap(), CancelOutcome::NoSupervisor);
            }
            let e = cancel_outcome(ControlReason::StopIntentUnavailable).unwrap_err();
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(e.message(), "the supervisor cannot record the stop intent");
        }

        /// 渡した fd の相手側（閉じたかどうかを EOF で確かめる）。fd の総数は他の試験スレッドで揺れるため数えない。
        #[derive(Default)]
        struct Peers {
            pipes: Vec<std::io::PipeReader>,
            socks: Vec<UnixStream>,
        }

        impl Peers {
            /// 渡した fd がすべて閉じられていれば、相手側は EOF（読み取り 0）になる。
            fn assert_all_closed(&mut self) {
                use std::io::Read as _;
                let mut buf = [0u8; 1];
                for r in &mut self.pipes {
                    assert_eq!(
                        r.read(&mut buf).unwrap(),
                        0,
                        "pipe write end must be closed"
                    );
                }
                for s in &mut self.socks {
                    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    assert_eq!(s.read(&mut buf).unwrap(), 0, "socket must be closed");
                }
            }
        }

        fn mask(stdin: bool, stdout: bool, stderr: bool) -> AttachMask {
            AttachMask::new(stdin, stdout, stderr).unwrap()
        }

        fn pipe_writer_fd(peers: &mut Peers) -> OwnedFd {
            let (r, w) = std::io::pipe().unwrap();
            peers.pipes.push(r);
            OwnedFd::from(w)
        }

        fn socket_fd(peers: &mut Peers) -> OwnedFd {
            let (a, b) = UnixStream::pair().unwrap();
            peers.socks.push(b);
            OwnedFd::from(a)
        }

        /// SUP-4・REPAIR-5: 実際の期限は呼び出し側と 5 秒の早い方（具体値）。
        #[test]
        fn repair5_4075_attach_round_trip_deadline_is_min_of_caller_and_five_seconds() {
            let now = Instant::now();
            assert_eq!(
                crate::control::client::attach_round_trip_deadline(
                    now,
                    now + Duration::from_secs(60)
                ),
                now + Duration::from_secs(5)
            );
            assert_eq!(
                crate::control::client::attach_round_trip_deadline(
                    now,
                    now + Duration::from_secs(1)
                ),
                now + Duration::from_secs(1)
            );
        }

        /// SEC-1: 非 tty の正しい組（pipe + socket 2 本）は種別を確かめて受け取る。
        #[test]
        fn sec1_4075_classify_accepts_expected_descriptor_set() {
            let mut p = Peers::default();
            let fds = vec![pipe_writer_fd(&mut p), socket_fd(&mut p), socket_fd(&mut p)];
            let io = classify_attach_fds(mask(true, true, true), false, fds).unwrap();
            assert!(matches!(io.input, Some(AttachInput::Pipe(_))));
            assert!(io.stdout.is_some() && io.stderr.is_some());
            let fds = vec![socket_fd(&mut p)];
            let io = classify_attach_fds(mask(false, true, false), false, fds).unwrap();
            assert!(io.input.is_none() && io.stdout.is_some() && io.stderr.is_none());
        }

        /// SEC-1（D9）: 本数の過不足・種別違い（tap が pipe・入力がディレクトリ・tty で master でない fd）は
        /// `Internal` で、受け取った fd はすべて閉じる（fd の数が増えない）。
        #[test]
        fn sec1_4075_classify_rejects_unexpected_sets_and_closes_all() {
            let dir_fd = || OwnedFd::from(std::fs::File::open("/").unwrap());
            let mut p = Peers::default();
            let cases: Vec<(AttachMask, bool, Vec<OwnedFd>)> = vec![
                // 足りない・余分。
                (
                    mask(true, true, true),
                    false,
                    vec![pipe_writer_fd(&mut p), socket_fd(&mut p)],
                ),
                (
                    mask(true, false, false),
                    false,
                    vec![pipe_writer_fd(&mut p), socket_fd(&mut p)],
                ),
                (mask(true, false, false), false, vec![]),
                // tap が pipe。
                (
                    mask(false, true, false),
                    false,
                    vec![pipe_writer_fd(&mut p)],
                ),
                // 入力がディレクトリ。
                (mask(true, false, false), false, vec![dir_fd()]),
                // tty の入力が master ではない（socket）。
                (
                    mask(true, true, false),
                    true,
                    vec![socket_fd(&mut p), socket_fd(&mut p)],
                ),
            ];
            for (m, tty, fds) in cases {
                let e = classify_attach_fds(m, tty, fds).unwrap_err();
                assert_eq!(e.code(), ErrorCode::Internal);
                assert_eq!(
                    e.message(),
                    "the supervisor control channel returned an unexpected descriptor set"
                );
            }
            p.assert_all_closed();
        }
    }
}

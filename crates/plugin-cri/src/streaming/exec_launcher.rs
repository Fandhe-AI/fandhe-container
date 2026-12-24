//! plugin-cri の本番 `ExecStreamLauncher`（supervisor の `stream-exec` helper 経由。CRI-6・SEC-1・SUP-6・PLUG-1・REPAIR-5）。
//!
//! 呼び出し元: `streaming::production_stream_dispatcher` が `ExecStreamHandler` に包んで `with_exec` する。セッション（cri の
//! `exec::run_exec_session`）が `launch_timeout` を付けて [`SupervisorExecLauncher::launch`] を呼ぶ。実装を cri crate に置かないのは
//! PLUG-1（実行系の実装は plugin 側）のため。設計は `docs/design/cri-streaming-server.md`「本番 backend の設計」。
//!
//! 方式（`stream-exec` helper との socketpair のやり取りと順序検査）と後始末（REPAIR-5）は `SupervisorExecLauncher` の doc、
//! 未実装・簡易実装・残余（REPAIR-3）は `launch` の doc。

use std::fs::File;
use std::future::Future;
use std::io::Write as _;
use std::num::NonZeroU32;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak, mpsc};
use std::time::{Duration, Instant};

use fandhe_container_core::exec::{EXIT_SETUP_FAILED, PtyMaster, WindowSize};
use fandhe_container_core::traits::{
    ContainerId, ContainerInstance, ContainerState, ErrorCode, GetStateRequest, StateStore,
};
use fandhe_container_cri::adapter::instance_matches;
use fandhe_container_cri::error::CriError;
use fandhe_container_cri::streaming::exec::{
    ExecLaunch, ExecSession, ExecStreamLauncher, MSG_EXEC_INSTANCE_CHANGED, TerminalResizer,
};
use fandhe_container_cri::streaming::remotecommand::TerminalSize;
use fandhe_container_supervisor::control::protocol::MAX_EXEC_HOLD_SECS;
use fandhe_container_supervisor::exec::{command_output_pipe, command_stdin_pipe};
use fandhe_container_supervisor::stream_exec::channel::{
    ChannelError, HelperMessage, StdioSend, recv_from_helper, send_stdio_handover,
};
use fandhe_container_supervisor::stream_exec::helper::{StreamExecArgs, stream_exec_command};
use fandhe_container_supervisor::stream_exec::wire::{ChildStatus, StdioMask, StreamExecOutcome};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::unix::pipe;

use crate::pod_holder::{VerifiedSupervisorExe, open_supervisor_beside};
use crate::telemetry::LineSink;

pub mod diagnostics;
use diagnostics::{DiagTracker, LaunchStage};

/// 同時に走らせる exec セッションの上限（`StreamingConfig::max_connections` の既定と同じ。暫定値。見直す条件は `launch` の doc の残余を参照）。
pub const MAX_EXEC_SESSIONS: usize = 64;

/// kill 後に回収できず保持する helper の上限（暫定値。POD の PortForward の helper の保持と同じ値。見直す条件は同上）。
pub const MAX_STUCK_HELPERS: usize = 8;

/// 回収できない helper の保持が満杯のときの `RESOURCE_EXHAUSTED` の文。
const MSG_TOO_MANY_HELPERS: &str = "too many exec helpers";

/// 同時セッションが上限のときの `RESOURCE_EXHAUSTED` の文。
const MSG_TOO_MANY_SESSIONS: &str = "too many exec sessions";

/// stdio の fd を helper へ渡す期限。
pub(crate) const HANDOVER_BUDGET: Duration = Duration::from_secs(5);

/// `Started`（と tty の `PtyMaster`）を待つ上限。cri の `launch_timeout` の既定 30 秒より短くする。
/// 前の段の待ちと足すと 30 秒を超えうる（[`REAP_WAIT`] を参照）。
pub(crate) const STARTED_BUDGET: Duration = Duration::from_secs(25);

/// SIGKILL 後に回収スレッドが終了を待つ上限。超えた helper は保持一覧（`Shared::stuck`）へ移す（REPAIR-5）。
pub(crate) const REAP_BUDGET: Duration = Duration::from_secs(10);

/// 回収スレッドの `try_wait` の間隔。
pub(crate) const REAP_POLL: Duration = Duration::from_millis(50);

/// 回収中の helper で保持の上限に達しているとき、新しい exec が空きを待つ上限。
/// 正常な回収（`REAP_POLL` の 1〜2 回）より十分長い値。
///
/// 起動は `REAP_WAIT`・[`HANDOVER_BUDGET`]・[`STARTED_BUDGET`] を直列に待つ。全部が上限まで掛かると 2＋5＋25＝32 秒で、cri の
/// `launch_timeout`（ExecSync は `EXEC_SYNC_LAUNCH_TIMEOUT`）の既定 30 秒を超える。段ごとの期限は和を収めず、外側の期限が
/// 先に切る前提にする。そのときは `launch` の future の drop が取消（`LaunchCancel`）になって起動済みの helper を kill し、
/// 呼び出し元には段ごとの失敗でなく起動の期限切れとして返る（CRI-6・REPAIR-5・#5642）。
pub(crate) const REAP_WAIT: Duration = Duration::from_secs(2);

/// helper の期限（`--timeout-ms`）に足す、`Result` を待つ余裕。
pub(crate) const RESULT_GRACE: Duration = Duration::from_secs(30);

/// helper が 1 件の exec を保持してよい最長（supervisor の exec 全体の上限）。
pub(crate) const SESSION_TIMEOUT: Duration = Duration::from_secs(MAX_EXEC_HOLD_SECS);

/// 起動された helper。`channel` は helper の fd 0 に渡した socketpair の plugin 側。
pub struct SpawnedHelper {
    /// helper のプロセス。
    pub child: Child,
    /// plugin 側の channel の端。
    pub channel: StdUnixStream,
    /// helper の fd 2（診断の受け口）の plugin 側の端。`None` なら読み手を起動しない。
    pub diagnostics: Option<StdUnixStream>,
}

/// helper が対応する機能（本番の spawner は `tty = true`。試験の偽 spawner は false を宣言できる）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HelperCapabilities {
    /// helper が pty を割り当てて `PtyMaster` を返せるか。
    pub tty: bool,
}

/// helper プロセスの起動口（試験で偽の helper を差し込む）。
pub trait HelperSpawner: Send + Sync + 'static {
    /// 検証済みの引数で helper を起動する。ブロッキングしてよい。
    fn spawn(&self, args: &StreamExecArgs) -> Result<SpawnedHelper, CriError>;

    /// この spawner の helper の能力。
    fn capabilities(&self) -> HelperCapabilities;
}

/// 本番の spawner。plugin-cri の実体と同じディレクトリの固定名の supervisor を `stream-exec` で起動する。
pub struct ProductionHelperSpawner;

impl HelperSpawner for ProductionHelperSpawner {
    fn spawn(&self, args: &StreamExecArgs) -> Result<SpawnedHelper, CriError> {
        // 保持役・netns-dial と同じ共通口で解決・検査する（所有者・g/o 書き込み・祖先・通常ファイル・読み取り。PLUG-11）。
        let exe = open_supervisor_beside().map_err(|e| CriError::from(&e))?;
        spawn_verified(&exe, args)
    }

    fn capabilities(&self) -> HelperCapabilities {
        HelperCapabilities { tty: true }
    }
}

/// 検証済みの fd（`/proc/self/fd/N`）を exec して helper を起動する。`exe` は起動が終わるまで呼び出し側が保持する
/// （検査から exec までのパス再解決による差し替えの窓を作らない。`argv[0]` は `stream_exec_command` の固定値のまま）。
fn spawn_verified(
    exe: &VerifiedSupervisorExe,
    args: &StreamExecArgs,
) -> Result<SpawnedHelper, CriError> {
    try_spawn_verified(exe, args).map_err(HelperSpawnFailure::into_cri)
}

/// `spawn_verified` の元の `io::Error` を保つ版。試験が失敗の errno を確かめるための継ぎ目。
fn try_spawn_verified(
    exe: &VerifiedSupervisorExe,
    args: &StreamExecArgs,
) -> Result<SpawnedHelper, HelperSpawnFailure> {
    try_spawn_helper_command(stream_exec_command(&exe.exec_path(), args))
}

/// helper の起動の失敗。元の `io::Error` を保つ（試験で errno を見るため）。
///
/// 外へ出す `CriError` の文言は `into_cri` の固定文字列のままで、元のエラーを応答へ漏らさない（PLUG-11・CRI-6）。
// 元の `io::Error` は試験（`raw_os_error`）だけが読むため、試験でない構成では dead_code を許す。
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug)]
pub(crate) enum HelperSpawnFailure {
    /// channel / 診断の socketpair の作成に失敗した。
    ChannelSetup(std::io::Error),
    /// `Command::spawn`（fork・exec）に失敗した。
    Spawn(std::io::Error),
}

impl HelperSpawnFailure {
    /// 固定文言の `Unavailable` へ写す。
    pub(crate) fn into_cri(self) -> CriError {
        match self {
            Self::ChannelSetup(_) => CriError::unavailable("exec channel setup failed"),
            Self::Spawn(_) => CriError::unavailable("failed to start the exec helper"),
        }
    }

    /// 元の `io::Error` の errno（試験の診断用）。
    #[cfg(test)]
    pub(crate) fn raw_os_error(&self) -> Option<i32> {
        match self {
            Self::ChannelSetup(e) | Self::Spawn(e) => e.raw_os_error(),
        }
    }
}

/// helper の `Command` に fd 0（channel の socketpair）と fd 2（診断の socketpair）を結線して起動する。
///
/// 本番の spawner と結合試験（`tests/exec_helper_diag_real.rs`）が共有する。fd 2 は AF_UNIX の socketpair
/// （core の診断出力は socket にしか書かないため pipe にしない）で、親に残る helper 側の端は起動後に閉じる
/// （helper の終了で読み手が EOF を観測できるようにするため。CRI-6・SUP-6・REPAIR-5）。
pub fn spawn_helper_command(command: Command) -> Result<SpawnedHelper, CriError> {
    try_spawn_helper_command(command).map_err(HelperSpawnFailure::into_cri)
}

/// `spawn_helper_command` の本体。失敗の `io::Error` を保って返す。
pub(crate) fn try_spawn_helper_command(
    mut command: Command,
) -> Result<SpawnedHelper, HelperSpawnFailure> {
    let (plugin_end, helper_end) =
        StdUnixStream::pair().map_err(HelperSpawnFailure::ChannelSetup)?;
    let (diag_end, helper_err) = StdUnixStream::pair().map_err(HelperSpawnFailure::ChannelSetup)?;
    command
        .stdin(Stdio::from(OwnedFd::from(helper_end)))
        .stdout(Stdio::null())
        .stderr(Stdio::from(OwnedFd::from(helper_err)));
    let spawned = command.spawn();
    // 親に残る helper 側の端（`Command` が保持する fd）を閉じる。
    drop(command);
    let child = spawned.map_err(HelperSpawnFailure::Spawn)?;
    Ok(SpawnedHelper {
        child,
        channel: plugin_end,
        diagnostics: Some(diag_end),
    })
}

/// 追跡中の helper の一覧と停止状態。停止の印と登録を同じ lock で扱い、停止後の登録を漏らさない（REPAIR-5）。
#[derive(Default)]
struct Live {
    stopped: bool,
    guards: Vec<Weak<HelperGuard>>,
}

/// launcher 全体で共有する状態（同時数・回収中の helper・追跡中の helper）。
#[derive(Default)]
pub(crate) struct Shared {
    active: AtomicUsize,
    /// 専用スレッドが `wait` 中の kill 済み helper の数。正常に終わった exec の helper も、終了を確認するまで含む。
    /// 減らすのは [`Self::finish_reap`] だけ。
    reaping: AtomicUsize,
    /// `reaping` が減ったことの通知（`stuck` の lock と組）。
    reaped: Condvar,
    /// `acquire` が空きを待ち始めた回数（試験が待ちに入ったことを確かめる。`stuck` の lock の中で増やす）。
    #[cfg(test)]
    reap_waits: AtomicUsize,
    /// 回収スレッドを作れなかった kill 済み helper。Child を落とさず終了確認まで保持する。
    stuck: Mutex<Vec<Child>>,
    live: Mutex<Live>,
    /// fd 2 の読み手の追跡（終了時に上限つきで待つ）。
    pub(crate) diag: Arc<DiagTracker>,
}

/// 起動 future のキャンセル状態。future の drop で取消を立て、起動済みの helper を直ちに止める（REPAIR-5）。
/// `spawn_blocking` の処理は JoinHandle を落としても止まらないため、blocking 側は段ごとにこの印を確認する。
#[derive(Default)]
struct LaunchCancel {
    state: Mutex<CancelState>,
}

#[derive(Default)]
struct CancelState {
    cancelled: bool,
    /// 起動済みで、まだセッションへ渡っていない helper の持ち主。
    guard: Option<Arc<HelperGuard>>,
}

impl LaunchCancel {
    fn is_cancelled(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cancelled
    }

    /// 起動済みの helper を登録する。既に取消済みなら登録せず `false`（呼び出し側が止める）。
    fn register(&self, guard: &Arc<HelperGuard>) -> bool {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if st.cancelled {
            return false;
        }
        st.guard = Some(Arc::clone(guard));
        true
    }

    /// 取消を立て、登録済みの helper を kill する。
    fn cancel(&self) {
        let guard = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.cancelled = true;
            st.guard.take()
        };
        if let Some(g) = guard {
            g.kill();
        }
    }

    /// 起動が完了し、helper がセッションへ渡った。以後の drop で kill しない。
    fn disarm(&self) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .guard = None;
    }
}

/// future の drop で [`LaunchCancel::cancel`] を呼ぶ。
struct CancelOnDrop(Arc<LaunchCancel>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// 同時数の枠。drop で返す。
pub(crate) struct Slot(Arc<Shared>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Shared {
    /// 枠を取る。保持が満杯・同時数超過なら `RESOURCE_EXHAUSTED`。ブロッキング（最長 [`REAP_WAIT`]）。
    ///
    /// 回収できない helper を先に掃除する。満杯でも回収中の helper を含むなら、直前の exec の後片付けが済むだけで空くので
    /// `REAP_WAIT` まで待つ（待つ間は lock を持たない）。保持一覧だけで満杯なら待たずに断る。上限の数え方は変えない（REPAIR-5）。
    pub(crate) fn acquire(self: &Arc<Self>) -> Result<Slot, CriError> {
        let give_up = Instant::now() + REAP_WAIT;
        let mut stuck = self.stuck.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            stuck.retain_mut(|c| matches!(c.try_wait(), Ok(None)));
            if stuck.len() + self.reaping.load(Ordering::SeqCst) < MAX_STUCK_HELPERS {
                break;
            }
            let left = give_up.saturating_duration_since(Instant::now());
            if stuck.len() >= MAX_STUCK_HELPERS || left.is_zero() {
                return Err(CriError::resource_exhausted(MSG_TOO_MANY_HELPERS));
            }
            #[cfg(test)]
            self.reap_waits.fetch_add(1, Ordering::SeqCst);
            stuck = self
                .reaped
                .wait_timeout(stuck, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        drop(stuck);
        if self.active.fetch_add(1, Ordering::SeqCst) >= MAX_EXEC_SESSIONS {
            self.active.fetch_sub(1, Ordering::SeqCst);
            return Err(CriError::resource_exhausted(MSG_TOO_MANY_SESSIONS));
        }
        Ok(Slot(Arc::clone(self)))
    }

    /// 回収スレッドの 1 件を終える。回収できなかった `unreaped` は保持一覧へ移す。
    /// 移動と `reaping` の減算を同じ lock で行い、数え漏れと通知の取りこぼしを作らない。
    fn finish_reap(&self, unreaped: Option<Child>) {
        let mut stuck = self.stuck.lock().unwrap_or_else(PoisonError::into_inner);
        stuck.extend(unreaped);
        self.reaping.fetch_sub(1, Ordering::SeqCst);
        drop(stuck);
        self.reaped.notify_all();
    }
}

/// helper の持ち主。drop（または [`Self::kill`]）で SIGKILL して回収する。
pub(crate) struct HelperGuard {
    pub(crate) child: Mutex<Option<Child>>,
    pub(crate) shared: Arc<Shared>,
    /// fd 2 の読み手への停止の印。`kill` の先頭で立てる。
    pub(crate) diag_stop: Arc<AtomicBool>,
    pub(crate) _slot: Slot,
}

impl HelperGuard {
    /// SIGKILL を送って回収する。呼び出しスレッドをブロックしない（tokio の実行時の上で呼ばれうる）。
    /// 直ちに回収できなければ、専用スレッドが `wait` する（Child を落とさず zombie を作らない）。
    pub(crate) fn kill(&self) {
        // 読み手は EOF に頼らず止める（fork した worker が書き込み端を継承しうるため）。
        self.diag_stop.store(true, Ordering::SeqCst);
        let taken = self
            .child
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(mut child) = taken else { return };
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        let _ = child.kill();
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        let shared = Arc::clone(&self.shared);
        let child = Arc::new(Mutex::new(Some(child)));
        let child_for_thread = Arc::clone(&child);
        shared.reaping.fetch_add(1, Ordering::SeqCst);
        let shared_for_thread = Arc::clone(&shared);
        let spawned = std::thread::Builder::new()
            .name("exec-reap".to_string())
            .spawn(move || {
                let taken = child_for_thread
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                let mut unreaped = None;
                if let Some(mut c) = taken {
                    // 有限の期限まで `try_wait` を繰り返す。終了しない helper（中断不能な I/O 等）は保持一覧へ移し、
                    // スレッドは終える（REPAIR-5）。
                    let give_up = Instant::now() + REAP_BUDGET;
                    loop {
                        match c.try_wait() {
                            Ok(Some(_)) | Err(_) => break,
                            Ok(None) if Instant::now() >= give_up => {
                                unreaped = Some(c);
                                break;
                            }
                            Ok(None) => std::thread::sleep(REAP_POLL),
                        }
                    }
                }
                shared_for_thread.finish_reap(unreaped);
            });
        if spawned.is_err() {
            // スレッドを作れなければ保持して、次の `launch` の入口で掃除する（上限なし。Child は落とさない）。
            let taken = child.lock().unwrap_or_else(PoisonError::into_inner).take();
            shared.finish_reap(taken);
        }
    }
}

impl Drop for HelperGuard {
    fn drop(&mut self) {
        self.kill();
    }
}

/// `launch` の blocking 部が返す、tokio へ載せる前の部品。
struct Launched {
    guard: Arc<HelperGuard>,
    stdin: Option<OwnedFd>,
    stdout: Option<OwnedFd>,
    stderr: Option<OwnedFd>,
    exit: StdUnixStream,
    pty: Option<BridgedPty>,
}

/// 終了コードを tokio 側へ渡す固定長の値（タグ 1 バイト + 4 バイト）。
const EXIT_OK: u8 = 0;
const EXIT_ERR: u8 = 1;

/// `Result` frame の値を終了コードへ写す（SIGNAL は 128 + 番号。`NotStarted` は子の終了状態で、0 だけは 125）。
///
/// 子が準備の失敗を知らせずに 0 で終わっても、起動していないコマンドを成功に見せない（CRI-6・SUP-6。CLI の exec と同じ）。
/// 今の子は 125〜127 かシグナル死でしか終わらず、0 は想定外への備え。
///
/// `NotStarted` のときだけ、失敗した段の 1 行を `emit` へ渡す（REPAIR-4・SUP-6）。コマンド自身が 125〜127 を返しても
/// `Exited` なので渡さない。`emit` は待たずに戻ること（`Result` を待つスレッドの上で呼ぶ）。
pub fn map_outcome(outcome: StreamExecOutcome, emit: &dyn Fn(String)) -> Result<i32, CriError> {
    let status = |s: ChildStatus| match s {
        ChildStatus::Exited(0) => EXIT_SETUP_FAILED,
        ChildStatus::Exited(n) => i32::from(n),
        ChildStatus::Signaled(sig) => 128 + i32::from(sig.get()),
    };
    match outcome {
        StreamExecOutcome::Exited(n) => Ok(i32::from(n)),
        StreamExecOutcome::Signaled(sig) => Ok(128 + i32::from(sig.get())),
        StreamExecOutcome::NotStarted { exit, step, code } => {
            emit(diagnostics::not_started_line(step, code));
            Ok(status(exit))
        }
        StreamExecOutcome::Failed(code) => Err(cri_error(code)),
    }
}

/// helper の失敗分類を CRI のエラーへ写す。メッセージは固定の英文で、パス・argv・ID を含めない。
pub(crate) fn cri_error(code: ErrorCode) -> CriError {
    match code {
        ErrorCode::FailedPrecondition => {
            CriError::failed_precondition("exec target is not running")
        }
        ErrorCode::Unavailable => CriError::unavailable("exec helper is unavailable"),
        ErrorCode::InvalidArgument => CriError::invalid_argument("exec request was rejected"),
        ErrorCode::Timeout => CriError::timeout("exec timed out"),
        ErrorCode::ResourceExhausted => {
            CriError::resource_exhausted("exec resources are exhausted")
        }
        ErrorCode::NotFound => CriError::not_found("exec target was not found"),
        ErrorCode::Unimplemented => CriError::unimplemented("exec is not supported"),
        _ => CriError::internal("exec failed"),
    }
}

pub(crate) fn channel_error(e: &ChannelError) -> CriError {
    cri_error(e.code())
}

fn encode_exit(result: &Result<i32, CriError>, fallback: ErrorCode) -> [u8; 5] {
    match result {
        Ok(code) => {
            let b = code.to_be_bytes();
            [EXIT_OK, b[0], b[1], b[2], b[3]]
        }
        Err(_) => {
            let n = fandhe_container_supervisor::stream_exec::wire::error_code_to_u8(fallback)
                .unwrap_or(6);
            [EXIT_ERR, n, 0, 0, 0]
        }
    }
}

fn decode_exit(buf: [u8; 5]) -> Result<i32, CriError> {
    let [tag, a, b, c, d] = buf;
    if tag == EXIT_OK {
        return Ok(i32::from_be_bytes([a, b, c, d]));
    }
    let code = fandhe_container_supervisor::stream_exec::wire::error_code_from_u8(a)
        .unwrap_or(ErrorCode::Internal);
    Err(cri_error(code))
}

/// 終了を待つスレッドを、helper の起動より前に作る（CRI-6・CRI-5・REPAIR-5）。
///
/// コマンドが動いた後に作ると、スレッドを作れない失敗が「始められなかった」と見え、呼び出し元のやり直しで 2 回走りうる。
/// - 前提: 起動できたら戻り値で材料を 1 回渡す。渡さずに drop すれば、`body` を呼ばずにスレッドが終わる
/// - エラー: スレッドを作れなければ `UNAVAILABLE`。この時点でコマンドは動いていない
pub(crate) fn spawn_exec_watcher<T: Send + 'static>(
    body: impl FnOnce(T) + Send + 'static,
) -> Result<mpsc::Sender<T>, CriError> {
    spawn_waiting("exec-result", body).map_err(|_| watcher_unavailable())
}

/// 材料が届くまで待つスレッドを作る。渡す側が材料を渡さずに drop されれば、`body` を呼ばずに終わる。
fn spawn_waiting<T: Send + 'static>(
    name: &str,
    body: impl FnOnce(T) + Send + 'static,
) -> std::io::Result<mpsc::Sender<T>> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            if let Ok(material) = rx.recv() {
                body(material);
            }
        })?;
    Ok(tx)
}

/// 終了を待つスレッドを使えないときのエラー。
pub(crate) fn watcher_unavailable() -> CriError {
    CriError::unavailable("failed to start the exec watcher")
}

/// `Result` を待つ専用スレッドの本体。予期しない frame・受信失敗は helper を kill して内部エラーにする。
///
/// 要求元の異常終了（SUP-6・SEC-1・REPAIR-5）を helper が検知する前提の契約: 結果を受けるまで（exec を続けたい間は）channel の
/// 自分の側を閉じず、`shutdown` もせず、端を他のプロセスへ渡さない（子プロセスへ継承させない。渡すと plugin-cri が死んでも端が
/// 閉じず、検知できずに `hold_grace` の期限で終わる）。
fn watch_result(
    channel: StdUnixStream,
    guard: Weak<HelperGuard>,
    mut exit_w: StdUnixStream,
    deadline: Instant,
    diag_sink: &LineSink,
) {
    // `Spawned`（コマンドのホスト側 pid）は高々 1 回読み捨てて `Result` を待つ。CRI の Exec は pid を使わず、
    // `ExecSession` にも置き場が無い（pid が要るのは shim v2 の経路で、そちらは `task_exec` が記録する）。
    let mut spawned_seen = false;
    let (result, code) = loop {
        match recv_from_helper(&channel, deadline) {
            Ok(HelperMessage::Spawned { .. }) if !spawned_seen => spawned_seen = true,
            Ok(HelperMessage::Result(outcome)) => {
                let code = match outcome {
                    StreamExecOutcome::Failed(c) => c,
                    _ => ErrorCode::Internal,
                };
                let emit = |line| {
                    let _ = diag_sink.submit(line);
                };
                break (map_outcome(outcome, &emit), code);
            }
            // 2 回目の `Spawned`・この経路が送らない `Signal` への `SignalAck`・`PtyMaster` はプロトコル違反。
            Ok(_) => {
                kill_weak(&guard);
                break (Err(CriError::internal("exec failed")), ErrorCode::Internal);
            }
            Err(e) => {
                kill_weak(&guard);
                break (Err(channel_error(&e)), e.code());
            }
        }
    };
    // 受け側が先に消えていれば書き込みは失敗するが、害は無い。
    let _ = exit_w.write_all(&encode_exit(&result, code));
}

fn kill_weak(guard: &Weak<HelperGuard>) {
    if let Some(g) = guard.upgrade() {
        g.kill();
    }
}

/// 終了コードの future。drop で helper の持ち主も drop され、helper を kill する。
async fn read_exit(
    sock: tokio::net::UnixStream,
    _guard: Arc<HelperGuard>,
) -> Result<i32, CriError> {
    let mut buf = [0u8; 5];
    let mut filled = 0usize;
    while filled < buf.len() {
        sock.readable()
            .await
            .map_err(|_| CriError::internal("exec failed"))?;
        let Some(tail) = buf.get_mut(filled..) else {
            return Err(CriError::internal("exec failed"));
        };
        match sock.try_read(tail) {
            Ok(0) => return Err(CriError::unavailable("exec helper is unavailable")),
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return Err(CriError::internal("exec failed")),
        }
    }
    decode_exit(buf)
}

/// pty master への resize の転送（`TIOCSWINSZ`。slave 側へ SIGWINCH が届く）。
///
/// fd は橋渡しのスレッドと共有し、複製は resize の間だけ持つ。fd の上限で複製できなければ、その回の resize だけが失敗する。
struct PtyResizer(Arc<File>);

impl TerminalResizer for PtyResizer {
    fn resize(&mut self, size: TerminalSize) -> Result<(), CriError> {
        let failed = || CriError::internal("terminal resize failed");
        let fd = OwnedFd::from(self.0.try_clone().map_err(|_| failed())?);
        PtyMaster::from_received(fd)
            .and_then(|master| master.resize(WindowSize::new(size.height, size.width)))
            .map_err(|_| failed())
    }
}

/// 本番の `ExecStreamLauncher`。
///
/// 方式:
/// Exec ごとに supervisor の実行ファイル（plugin-cri の実体と同じディレクトリの固定名。`PATH` 探索なし）を `stream-exec` で起動して
/// 単一スレッドの helper にし、bin は保持役と同じ共通口（`pod_holder::open_supervisor_beside`）で検査し検証済み fd で exec する（PLUG-11）。
/// コマンドは helper が supervisor の既存の exec 入口（namespace・cgroup・rlimit・capability・NNP・Landlock・seccomp の段）を通して
/// 実行するため、本 crate は分離を広げない（SEC-1）。パスを持たない socketpair（helper の fd 0）で次をやり取りする。
/// 1. 要求された stdio の端（pipe の片側。コマンドが `/dev/stdout` をパスで開き直せる。SUP-6・#5876）を `SCM_RIGHTS` で渡す（`send_stdio_handover`。tty のときは送らない。mask 0 は契約）
/// 2. helper が `Started` を返す（exec の子 cgroup の通知後）。tty のときは続けて `PtyMaster`（ちょうど 1 回）、その後 `Spawned`（高々 1 回）、
///    最後に `Result`。順序違反（`Started` 前の `PtyMaster`・`Spawned`、tty で `Started` の次が `PtyMaster` でない、`Result` 待ちの間の
///    重複または非 tty の `PtyMaster`）は拒否し helper を kill する（SEC-1）
/// 3. 専用 std スレッドが `Result` を待ち、終了コードを std の `UnixStream::pair` 経由で tokio 側へ渡す（`log_attach` と同じ橋渡し）
///
/// 後始末（REPAIR-5）:
/// [`ExecSession`] の `exit` future を drop する（終了・切断・期限切れ）と、持ち主の `HelperGuard` が helper を SIGKILL する（呼び出しスレッドは
/// ブロックしない）。helper の channel が閉じると supervisor の `exec_guard` が通知済みの exec 子 cgroup を回収する。回収できない helper は専用スレッドが `REAP_BUDGET` まで `try_wait` し、期限後は Child を保持一覧へ移して（落とさない）、
/// 数が上限に達したら新しい exec を `RESOURCE_EXHAUSTED` にする（回収中の分は `REAP_WAIT` まで空きを待つ）。[`SupervisorExecLauncher::shutdown_all`] は停止時に追跡中の全 helper を kill し、
/// 停止後の `launch` は拒否し、登録の競合で漏れた helper も直ちに止める。要求元の異常終了（SUP-6・SEC-1）: plugin-cri が SIGKILL 等で死んでも、
/// helper は fd 0 の channel の切断（`POLLHUP`・`POLLRDHUP`。`supervisor` の `stream_exec::channel::requester_gone`）を見て、
/// コマンドを止めて回収してから 2 秒程度で終わる（要求元側の契約は `watch_result` の doc）。
/// インスタンスの照合（CRI-5・CORE-1）は `launch_blocking` の doc。
pub struct SupervisorExecLauncher {
    state_root: PathBuf,
    store: Arc<dyn StateStore>,
    spawner: Arc<dyn HelperSpawner>,
    shared: Arc<Shared>,
    /// helper の fd 2 の診断と、exec の失敗の行の送り先（既定は共有の stderr sink）。
    diag_sink: LineSink,
}

impl SupervisorExecLauncher {
    /// 状態ルート（絶対パス）・状態ストア・helper の起動口から作る。
    pub fn new(
        state_root: PathBuf,
        store: Arc<dyn StateStore>,
        spawner: Arc<dyn HelperSpawner>,
    ) -> Self {
        Self {
            state_root,
            store,
            spawner,
            shared: Arc::new(Shared::default()),
            diag_sink: crate::telemetry::stderr_sink().clone(),
        }
    }

    /// 診断の転送先を差し替える（試験用）。
    #[must_use]
    pub fn with_diagnostic_sink(mut self, sink: LineSink) -> Self {
        self.diag_sink = sink;
        self
    }

    /// fd 2 の読み手が全て終わるまで最大 `timeout` 待ち、残った数を返す（終了時に上限つきで呼ぶ。REPAIR-5）。
    pub fn wait_diagnostics_idle(&self, timeout: Duration) -> usize {
        self.shared.diag.wait_idle(timeout)
    }

    /// 本番の spawner で作る。
    pub fn production(state_root: PathBuf, store: Arc<dyn StateStore>) -> Self {
        Self::new(state_root, store, Arc::new(ProductionHelperSpawner))
    }

    /// 追跡中の helper の数（観測・試験用）。
    pub fn active_sessions(&self) -> usize {
        self.shared.active.load(Ordering::SeqCst)
    }

    /// 追跡中の全 helper を kill する（plugin-cri の停止時。REPAIR-5）。
    pub fn shutdown_all(&self) {
        // 停止の印を先に立て、以降の登録は拒否する。全 helper へ先に kill を送り、回収は各スレッドに任せる
        // （直列に待たない。共通の停止期限を食わない）。
        let guards: Vec<Arc<HelperGuard>> = {
            let mut live = self
                .shared
                .live
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            live.stopped = true;
            live.guards.iter().filter_map(Weak::upgrade).collect()
        };
        for g in guards {
            g.kill();
        }
    }

    /// [`Self::launch_steps`] を走らせ、失敗したら段と code の 1 行を診断の転送先へ出す（REPAIR-4）。ブロッキング。
    fn launch_blocking(
        &self,
        req: &ExecLaunch,
        cancel: &LaunchCancel,
    ) -> Result<Launched, CriError> {
        let mut stage = LaunchStage::Request;
        let launched = self.launch_steps(req, cancel, &mut stage);
        if let Err(e) = &launched {
            self.report_failure(stage, e);
        }
        launched
    }

    /// 起動の失敗を固定語彙の 1 行で出す（ID・パス・argv・エラー文は載せない。CRI-6・REPAIR-4・SEC-1）。
    fn report_failure(&self, stage: LaunchStage, e: &CriError) {
        let _ = self
            .diag_sink
            .submit(diagnostics::launch_failed_line(stage, e.code()));
    }

    /// 状態を照合して helper を起動し、`Started`（tty なら `PtyMaster` も）まで進める。ブロッキング。
    /// 失敗で返る前に、どの段で失敗したかを `stage` に残す。
    ///
    /// インスタンスの照合（CRI-5・SEC-1・CORE-1）: `store.get` の直後、Running・pid の確認より前に、`ExecLaunch::instance`
    /// （URL 発行時に実行層が報告した値）と record の識別子を `instance_matches` で比べる。不一致（値違い・片側だけ `None`）は
    /// helper を起動せず `FAILED_PRECONDITION`（`MSG_EXEC_INSTANCE_CHANGED`）で拒否する。pid も同じ record から取るため TOCTOU は無い。
    /// この拒否は cri 側で `ExecStreamOutcome::InstanceChanged`（`cri.exec.instance_changed`）として他の起動失敗と区別して計装される（REPAIR-4）。
    /// 保護されない残余: 両側とも `None`（識別子を報告しない実装・記録の無い旧い `state.json`）は判定できないので通す。
    fn launch_steps(
        &self,
        req: &ExecLaunch,
        cancel: &LaunchCancel,
        stage: &mut LaunchStage,
    ) -> Result<Launched, CriError> {
        let cancelled = || CriError::unavailable("exec launch was cancelled");
        if cancel.is_cancelled() {
            *stage = LaunchStage::Cancelled;
            return Err(cancelled());
        }
        let caps = self.spawner.capabilities();
        if req.tty && !caps.tty {
            return Err(CriError::invalid_argument("exec with tty is not supported"));
        }
        if req.tty && req.stderr {
            return Err(CriError::invalid_argument(
                "exec with tty cannot use stderr",
            ));
        }
        if self
            .shared
            .live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .stopped
        {
            *stage = LaunchStage::Stopped;
            return Err(CriError::unavailable("exec launcher is stopped"));
        }
        let slot = self.shared.acquire().inspect_err(|e| {
            *stage = if e.message() == MSG_TOO_MANY_HELPERS {
                LaunchStage::SlotsStuck
            } else {
                LaunchStage::SlotsActive
            };
        })?;

        *stage = LaunchStage::Request;
        let id = ContainerId::new(req.container_id.clone())
            .map_err(|_| CriError::invalid_argument("container id is invalid"))?;
        *stage = LaunchStage::StateRead;
        let record = self
            .store
            .get(&GetStateRequest::new(id.clone()))
            .map_err(|e| {
                // 状態ストアのロックの期限切れ（`STATE_LOCK_TIMEOUT`）を他の読み取り失敗と分ける。
                if e.code() == ErrorCode::Timeout {
                    *stage = LaunchStage::StateTimeout;
                }
                if e.code() == ErrorCode::NotFound {
                    CriError::not_found("container not found")
                } else {
                    CriError::unavailable("container state is unavailable")
                }
            })?;
        // 作り直されたコンテナでは同一性がもう成り立たないため、Running・pid の確認より先に照合する。pid も
        // 同じ record から取るので、照合と pid の間に TOCTOU は無い。helper の起動前に返す（CRI-5・SEC-1・CORE-1）。
        if !instance_matches(
            req.instance,
            record.instance().map(ContainerInstance::value),
        ) {
            *stage = LaunchStage::InstanceChanged;
            return Err(CriError::failed_precondition(MSG_EXEC_INSTANCE_CHANGED));
        }
        let status = record.status();
        let pid: NonZeroU32 = match (status.state(), status.pid()) {
            (ContainerState::Running, Some(pid)) => pid,
            _ => {
                *stage = LaunchStage::NotRunning;
                return Err(CriError::failed_precondition("container is not running"));
            }
        };
        // 状態ストアの読み取りの間に取消されていたら、helper を起動しない（REPAIR-5）。
        if cancel.is_cancelled() {
            *stage = LaunchStage::Cancelled;
            return Err(cancelled());
        }
        *stage = LaunchStage::Request;
        // tty のときは stdio の fd を送らない（mask 0。契約: コマンドの fd 0〜2 は pty の slave になり、
        // `with_tty()` と helper の引数解析が mask 0 を強制する。ホストの fd をコンテナへ渡さない。SEC-1）。
        let mask = if req.tty {
            StdioMask::from_presence(false, false, false)
        } else {
            StdioMask::from_presence(req.stdin, req.stdout, req.stderr)
        };
        let args = StreamExecArgs::new(
            self.state_root.clone(),
            id,
            pid,
            SESSION_TIMEOUT,
            mask,
            req.cmd.clone(),
        )
        // tty のときは `--tty` を付ける（mask 0 のときだけ成功する）。
        .and_then(|a| if req.tty { a.with_tty() } else { Ok(a) })
        .map_err(|_| CriError::invalid_argument("exec request was rejected"))?;

        // 要求された分だけ pipe を作る（parent = plugin-cri の端、child = helper へ渡す端）。
        *stage = LaunchStage::StdioSetup;
        let io_err = |_| CriError::unavailable("exec stdio setup failed");
        let make_pipe = |wanted: bool, make: fn() -> std::io::Result<(OwnedFd, OwnedFd)>| {
            (wanted && !req.tty).then(make).transpose().map_err(io_err)
        };
        let (child_stdin, parent_stdin) = make_pipe(req.stdin, command_stdin_pipe)?.unzip();
        let (parent_stdout, child_stdout) = make_pipe(req.stdout, command_output_pipe)?.unzip();
        let (parent_stderr, child_stderr) = make_pipe(req.stderr, command_output_pipe)?.unzip();

        // 橋渡しと終了を待つ経路は helper の起動より前にそろえる（`spawn_exec_watcher`）。
        *stage = LaunchStage::StdioBridge;
        let bridge = req.tty.then(PtyBridge::prepare).transpose()?;
        *stage = LaunchStage::Watcher;
        let (exit_w, exit_r) =
            StdUnixStream::pair().map_err(|_| CriError::unavailable("exec stdio setup failed"))?;
        let diag_sink = self.diag_sink.clone();
        let watcher = spawn_exec_watcher(move |(channel, guard, deadline)| {
            watch_result(channel, guard, exit_w, deadline, &diag_sink);
        })?;

        *stage = LaunchStage::Spawn;
        let SpawnedHelper {
            child,
            channel,
            diagnostics,
        } = self.spawner.spawn(&args)?;
        let diag_stop = Arc::new(AtomicBool::new(false));
        let guard = Arc::new(HelperGuard {
            child: Mutex::new(Some(child)),
            shared: Arc::clone(&self.shared),
            diag_stop: Arc::clone(&diag_stop),
            _slot: slot,
        });
        // 起動直後の失敗の診断も拾うため、登録より前に読み手を起動する。作れなくても exec は失敗にしない（観測は最善努力）。
        if let Some(sock) = diagnostics {
            let reader_deadline = Instant::now() + STARTED_BUDGET + SESSION_TIMEOUT + RESULT_GRACE;
            if diagnostics::spawn_reader(
                sock,
                diag_stop,
                reader_deadline,
                self.diag_sink.clone(),
                &self.shared.diag,
            )
            .is_err()
            {
                let _ = self
                    .diag_sink
                    .submit(diagnostics::reader_unavailable_line());
            }
        }
        if !cancel.register(&guard) {
            // spawn の間に取消された。`guard` の drop で helper を止める。
            *stage = LaunchStage::Cancelled;
            return Err(cancelled());
        }
        let stopped = {
            let mut live = self
                .shared
                .live
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if live.stopped {
                true
            } else {
                live.guards.retain(|w| w.strong_count() > 0);
                live.guards.push(Arc::downgrade(&guard));
                false
            }
        };
        if stopped {
            // 停止後に起動した helper は直ちに止める（`shutdown_all` の一覧から漏れるため）。
            guard.kill();
            *stage = LaunchStage::Stopped;
            return Err(CriError::unavailable("exec launcher is stopped"));
        }

        // helper は stdio を受け取るとコマンドを動かすので、失敗しうる複製はその前に済ませる。
        *stage = LaunchStage::Watcher;
        let watch_channel = channel
            .try_clone()
            .map_err(|_| CriError::unavailable("exec channel setup failed"))?;

        *stage = LaunchStage::Handover;
        send_stdio_handover(
            &channel,
            &StdioSend {
                stdin: child_stdin.as_ref().map(|s| s.as_fd()),
                stdout: child_stdout.as_ref().map(|s| s.as_fd()),
                stderr: child_stderr.as_ref().map(|s| s.as_fd()),
            },
            Instant::now() + HANDOVER_BUDGET,
        )
        .map_err(|e| channel_error(&e))?;
        // helper へ渡した端はここで閉じる（EOF を正しく観測するため）。
        drop((child_stdin, child_stdout, child_stderr));

        if cancel.is_cancelled() {
            *stage = LaunchStage::Cancelled;
            return Err(cancelled());
        }
        let started_deadline = Instant::now() + STARTED_BUDGET;
        // `Result` が先に来たら起動の失敗（`Started` 前）。
        match recv_from_helper(&channel, started_deadline) {
            Ok(HelperMessage::Started(_)) => {}
            Ok(HelperMessage::Result(outcome)) => {
                *stage = LaunchStage::StartedResult;
                let emit = |line| {
                    let _ = self.diag_sink.submit(line);
                };
                return Err(match map_outcome(outcome, &emit) {
                    Err(e) => e,
                    Ok(_) => CriError::internal("exec ended before it started"),
                });
            }
            // この経路は `Signal` を送らないので、`SignalAck` が来るのは想定外（想定外の frame として失敗にする）。
            // `Spawned` が `Started` より前に来るのも順序違反。
            Ok(
                HelperMessage::PtyMaster(_)
                | HelperMessage::SignalAck { .. }
                | HelperMessage::Spawned { .. },
            ) => {
                *stage = LaunchStage::StartedOrder;
                return Err(CriError::internal("exec failed"));
            }
            Err(e) => {
                *stage = LaunchStage::StartedRecv;
                return Err(channel_error(&e));
            }
        }
        let pty = if let Some(bridge) = bridge {
            *stage = LaunchStage::Pty;
            match recv_from_helper(&channel, started_deadline) {
                // 検証は受信側（`recv_from_helper`）が済ませる。受信の失敗で戻ると channel を drop し再利用しない。
                Ok(HelperMessage::PtyMaster(master)) => Some(bridge.connect(master)?),
                Err(ChannelError::NotPtyMaster) => {
                    return Err(CriError::internal("exec pty is invalid"));
                }
                Ok(_) => return Err(CriError::internal("exec failed")),
                Err(e) => return Err(channel_error(&e)),
            }
        } else {
            None
        };

        *stage = LaunchStage::Watcher;
        let deadline = Instant::now() + SESSION_TIMEOUT + RESULT_GRACE;
        watcher
            .send((watch_channel, Arc::downgrade(&guard), deadline))
            .map_err(|_| watcher_unavailable())?;
        // `channel` はここで閉じてよい（スレッドが複製を持つ）。
        drop(channel);

        Ok(Launched {
            guard,
            stdin: parent_stdin,
            stdout: parent_stdout,
            stderr: parent_stderr,
            exit: exit_r,
            pty,
        })
    }
}

/// std の socket を tokio へ載せる（非ブロッキングにして `from_std`）。
fn to_tokio(s: StdUnixStream) -> Result<tokio::net::UnixStream, CriError> {
    s.set_nonblocking(true)
        .map_err(|_| CriError::internal("exec stdio setup failed"))?;
    tokio::net::UnixStream::from_std(s).map_err(|_| CriError::internal("exec stdio setup failed"))
}

/// コマンドの stdin の書き端を tokio へ載せる。閉じた相手への書き込みは `EPIPE` になる。
///
/// - 前提: プロセスが `SIGPIPE` を無視している（Rust ランタイムの既定）。socket と違い、書き込みごとには抑止できない。
/// - EOF は drop で届く（今の tokio の `poll_shutdown` は何もしない）。
fn pipe_writer(fd: OwnedFd) -> Result<Box<dyn AsyncWrite + Send + Unpin>, CriError> {
    pipe::Sender::from_owned_fd(fd)
        .map(|p| Box::new(p) as _)
        .map_err(|_| CriError::internal("exec stdio setup failed"))
}

/// コマンドの stdout・stderr の読み端を tokio へ載せる。
fn pipe_reader(fd: OwnedFd) -> Result<Box<dyn AsyncRead + Send + Unpin>, CriError> {
    pipe::Receiver::from_owned_fd(fd)
        .map(|p| Box::new(p) as _)
        .map_err(|_| CriError::internal("exec stdio setup failed"))
}

/// pty master と tokio 側の stdio の橋渡し（master → `out`、`inp` → master）。master を待つ 2 本のスレッドを持つ。
///
/// [`Self::connect`] せずに drop すれば、スレッドは何もせずに終わる。
struct PtyBridge {
    out: StdUnixStream,
    inp: StdUnixStream,
    masters: [mpsc::Sender<Arc<File>>; 2],
}

/// master をつないだ橋渡し。`out` は出力の読み口、`inp` は入力の書き口。
struct BridgedPty {
    out: StdUnixStream,
    inp: StdUnixStream,
    master: Arc<File>,
}

impl PtyBridge {
    /// socketpair とスレッドを、helper の起動より前にそろえる（理由は [`spawn_exec_watcher`]。CRI-6・REPAIR-5）。
    fn prepare() -> Result<Self, CriError> {
        let setup = |_| CriError::internal("exec pty setup failed");
        let (out, out_thread) = StdUnixStream::pair().map_err(setup)?;
        let (inp, in_thread) = StdUnixStream::pair().map_err(setup)?;
        let to_out = spawn_waiting("exec-pty-out", move |master: Arc<File>| {
            pump(&*master, out_thread);
        })
        .map_err(|_| pty_bridge_unavailable())?;
        let to_in = spawn_waiting("exec-pty-in", move |master: Arc<File>| {
            pump(in_thread, &*master);
        })
        .map_err(|_| pty_bridge_unavailable())?;
        Ok(Self {
            out,
            inp,
            masters: [to_out, to_in],
        })
    }

    /// 受け取った master を両方のスレッドへ渡す。コマンドは動いているので、失敗しうる fd の複製はせずに共有する。
    fn connect(self, master: PtyMaster) -> Result<BridgedPty, CriError> {
        let master = Arc::new(File::from(master.into_owned_fd()));
        for to_thread in &self.masters {
            to_thread
                .send(Arc::clone(&master))
                .map_err(|_| pty_bridge_unavailable())?;
        }
        Ok(BridgedPty {
            out: self.out,
            inp: self.inp,
            master,
        })
    }
}

/// tty の橋渡しのスレッドを使えないときのエラー。
fn pty_bridge_unavailable() -> CriError {
    CriError::unavailable("failed to start the exec pty bridge")
}

/// `from` を `to` へ写す。master が閉じる（EIO）か相手が閉じれば終わる。
fn pump(mut from: impl std::io::Read, mut to: impl std::io::Write) {
    let mut buf = [0u8; 4096];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                let Some(chunk) = buf.get(..n) else { return };
                if to.write_all(chunk).is_err() {
                    return;
                }
            }
        }
    }
}

impl ExecStreamLauncher for SupervisorExecLauncher {
    /// 未実装・簡易実装・残余（REPAIR-3）:
    /// - tty は提供済み。本番の spawner は能力 `tty = true` で `--tty` を付けて起動し、`PtyMaster` の検証と resize の転送を受け側が担う
    ///   （`WindowSize` の 0 行・0 列はそのまま渡す。カーネルは受け付け、害が無い）。
    /// - helper の fd 1 は `/dev/null`。fd 2 は AF_UNIX の socketpair で受け、上限つきで固定語彙の構造化ログへ転送する（[`diagnostics`]。REPAIR-4）。
    /// - セッションは最長 `MAX_EXEC_HOLD_SECS`（1 時間）で helper が止める（kubelet の idle 4 時間より短い）。
    /// - 同時セッション 64・回収できない helper の保持 8 は暫定値。見直す条件は、実機の確認（#3730）か運用で `RESOURCE_EXHAUSTED` を観測したとき、
    ///   または `StreamingConfig::max_connections` の既定を変えるとき。
    /// - コマンドが動いた後に残る資源の失敗点: tty の `PtyMaster` の受信（fd を 1 本使う）と、stdio の tokio への登録。
    ///   失敗すれば動き始めたコマンドを kill してエラーを返す。スレッドと socketpair は起動より前にそろえる（`PtyBridge`）。
    /// - 異常終了の検知に残る窓: listener の受け渡し前・通知処理中の最大 5 秒の遅れ・channel の端の漏れ（helper の doc を参照）。
    fn launch(
        &self,
        req: ExecLaunch,
    ) -> Pin<Box<dyn Future<Output = Result<ExecSession, CriError>> + Send + '_>> {
        Box::pin(async move {
            let this = Self {
                state_root: self.state_root.clone(),
                store: Arc::clone(&self.store),
                spawner: Arc::clone(&self.spawner),
                shared: Arc::clone(&self.shared),
                diag_sink: self.diag_sink.clone(),
            };
            let req2 = req.clone();
            // future が drop（`launch_timeout` の期限切れ・切断）されたら、blocking 側へ取消を伝えて起動済みの helper を止める。
            let cancel = Arc::new(LaunchCancel::default());
            let _on_drop = CancelOnDrop(Arc::clone(&cancel));
            let cancel_for_task = Arc::clone(&cancel);
            let diag_sink = self.diag_sink.clone();
            let report = |stage: LaunchStage, e: &CriError| {
                let _ = diag_sink.submit(diagnostics::launch_failed_line(stage, e.code()));
            };
            // blocking 側の失敗は blocking 側が出す（期限切れで future が落ちた後も残すため）。
            let launched =
                tokio::task::spawn_blocking(move || this.launch_blocking(&req2, &cancel_for_task))
                    .await
                    .map_err(|_| CriError::internal("exec failed"))
                    .inspect_err(|e| report(LaunchStage::Join, e))??;
            // helper の持ち主は `launched` へ移った。以降の drop は `Launched` / `ExecSession` が担う。
            cancel.disarm();
            into_session(launched, &req).inspect_err(|e| report(LaunchStage::StdioBridge, e))
        })
    }
}

/// 起動済みの helper の stdio・pty・終了通知を tokio の型へ移して [`ExecSession`] にする。tokio の実行時の中で呼ぶ。
fn into_session(launched: Launched, req: &ExecLaunch) -> Result<ExecSession, CriError> {
    let Launched {
        guard,
        stdin,
        stdout,
        stderr,
        exit,
        pty,
    } = launched;

    let as_reader = |s: StdUnixStream| -> Result<Box<dyn AsyncRead + Send + Unpin>, CriError> {
        Ok(Box::new(to_tokio(s)?))
    };
    let as_writer = |s: StdUnixStream| -> Result<Box<dyn AsyncWrite + Send + Unpin>, CriError> {
        Ok(Box::new(to_tokio(s)?))
    };
    let (stdin, stdout, stderr, resize) = match pty {
        Some(BridgedPty { out, inp, master }) => {
            let resize: Option<Box<dyn TerminalResizer>> = Some(Box::new(PtyResizer(master)));
            (
                if req.stdin {
                    Some(as_writer(inp)?)
                } else {
                    None
                },
                if req.stdout {
                    Some(as_reader(out)?)
                } else {
                    None
                },
                None,
                resize,
            )
        }
        None => (
            stdin.map(pipe_writer).transpose()?,
            stdout.map(pipe_reader).transpose()?,
            stderr.map(pipe_reader).transpose()?,
            None,
        ),
    };
    let exit_sock = to_tokio(exit)?;
    Ok(ExecSession {
        stdin,
        stdout,
        stderr,
        exit: Box::pin(read_exit(exit_sock, guard)),
        resize,
    })
}

#[cfg(test)]
mod tests;

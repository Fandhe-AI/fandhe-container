//! 本番用の監査記録先 [`FileAuditSink`]（SEC-4・SUP-6・TASK-41・TASK-163 追補）。
//!
//! 主経路（ローカルファイルへの JSON Lines 追記。`AuditFileWriter`）と代替経路（カーネル監査。`KernelAuditFallback`）を `write_with_fallback`
//! で束ね、[`AuditSink`] を実装する全レイヤー共有の本番実体。core に置くのは、利用者が supervisor に限られない（CLI の plugin
//! 信頼検証など）ため（`StateStore` の前例。TASK-31・OCI-5）。ファイルの権限・限界・失敗通知は [`FileAuditSink`] の doc。
//!
//! - 既定パスは `<状態ルート>/@audit.log`（[`AUDIT_LOG_FILE_NAME`]。OCI-5 の状態ルート。root は `/run/fandhe-container`、rootless は
//!   `$XDG_RUNTIME_DIR/fandhe-container`）。`@` 始まりは `ContainerId` の許容文字に無く、コンテナ ID と衝突せず `list` 等からも読み飛ばされる
//! - 構築（本番）は [`FileAuditSink::in_state_store`] のみ。open 済みの `FileStateStore` を要求して順序を型で固定する（open より前に `@audit.log`
//!   を作ると、`FileStateStore::open` が既存ストアとみなして `@revision` を初期化せず永久に fail-closed になる）
//! - 主経路のファイル I/O は fork した使い捨ての子で行い、親は [`PRIMARY_WRITE_TIMEOUT`] だけ待つ（REPAIR-5）。`write_all`・`sync_data`
//!   には期限を付けられず、スレッド隔離は残ったスレッドが以後の fork（exec の worker は `Threads: 1` 必須）を妨げるため。
//!   時間切れの子は SIGKILL し、`isolation_timeout` を主経路の失敗として代替経路へ進む。fd・結果 pipe・シグナルは `run_isolated` の doc
//! - 呼び出しプロセスが複数スレッドなら主経路を試行せず `isolation_unavailable` で代替経路へ進む（期限を保証できない I/O
//!   を呼び出しスレッドで実行しない。fail-closed）。fork が `EAGAIN` で失敗したときだけ `isolation_fork_again`。supervisor の exec
//!   は単一スレッドのプロセスから呼ぶ契約。Windows は隔離を提供せず常に代替経路へ進む（CLI-1）
//! - 限界（REPAIR-3）: Linux 5.11 未満では主経路は常に使われない（`isolation_fds_not_closed`。代替経路が成功すると通知も出ず、
//!   ファイルは黙って使われない）。1 回の `record` の待ち時間の上限は [`RECORD_WAIT_LIMIT`]。supervisor の記録点は worker を回収した後の
//!   親プロセスで、sink が詰まっても worker・コマンドは残らない
//! - 未実装（REPAIR-3）: `/run` は tmpfs のため再起動を越える保持は保証しない。永続的な置き場所（`/var/log` 等）・ローテーション・
//!   常時の二重記録（tee）・主経路だけ失敗して代替経路に記録できた場合の運用通知
//! - 非 Linux（SEC-4。`docs/design/audit-non-linux.md`・#2430 の決定）: macOS は主経路が成功すれば `AuditDelivery::Recorded` になり、
//!   代替経路を持たない（N-0。本番の代替経路は常に `Unsupported`）ため主経路が失敗すれば `SinkFailed`。Windows ホストは
//!   `FileStateStore::open` が恒久拒否（`FailedPrecondition`。状態はゲスト内の Linux パスに置く）し、記録先を持たず構築入口も
//!   fail-closed になる（W-C。記録はゲスト内の Linux 経路が担う）
//! - `@audit.log` のサイズ上限は [`AUDIT_LOG_MAX_BYTES`]（16 MiB。SEC-4・CORE-7・REPAIR-5）。entrypoint 層の理由（`stdio_null_not_null_device` 等）
//!   はコンテナの中身で引き起こせるため、定期 exec（healthcheck。TASK-161）を配線するとコンテナ起点で tmpfs の `/run` が単調に増え得る。
//!   追記の直前に長さを見て、超えるなら書かずに `size_limit_exceeded` で代替経路へ回し、1 件ずつ失敗として通知する。
//!   同じ理由の連続の抑制とローテーションは未実装（REPAIR-3。helper が probe ごとの別プロセスで連続を判定できないため、上限を採った）

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

use crate::state_store::{FileStateStore, StateRoot};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::sys;
use crate::traits::{ErrorDetail, TraitError};

use super::{
    AuditFallback, AuditFileWriter, AuditRecord, AuditSink, AuditWriteError, AuditWriteErrorKind,
    AuditWriteFailure, KERNEL_AUDIT_ACK_TIMEOUT, KernelAuditFallback,
};

/// 状態ルート直下の監査ログのファイル名。
pub const AUDIT_LOG_FILE_NAME: &str = "@audit.log";

/// 主経路（ファイル書き込み）を隔離した子プロセスの待ち時間の上限（REPAIR-5）。
///
/// `flock` の待ち上限（5 秒）に open・write・`sync_data` の余裕を足した値。超過した子は SIGKILL する。
pub const PRIMARY_WRITE_TIMEOUT: Duration = Duration::from_secs(8);

/// 失敗通知（stderr 出力）を隔離した子プロセスの待ち時間の上限。超過した子は SIGKILL する。
pub const NOTIFY_WAIT: Duration = Duration::from_millis(200);

/// kill 後に子の回収を待つ上限。SIGKILL が効かない子（D 状態）は PID を [`pending`] に保持して諦める。
const KILL_REAP_WAIT: Duration = Duration::from_secs(1);
/// 子の終了を確認するポーリング間隔（pidfd が無い macOS。Linux は終了の知らせで待つ。[`wait_child`]）。
#[cfg(target_os = "macos")]
const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// 同時に未完了でいられる通知の出し直しスレッド数の上限（子で出せたと確認できなかったときの出し直し。
/// 条件は `notify_retry`。単一スレッドのプロセスでも使われる）。
const NOTIFY_QUEUE_CAP: usize = 8;

/// 出し直しのスレッドを join した後、スレッド数が元へ戻るのを待つ上限（REPAIR-5・SUP-6）。
///
/// join は終了の通知（`CLONE_CHILD_CLEARTID`）で戻り、スレッドの解放はその直後に行われるため、戻った直後の
/// `/proc/self/status` には短い間だけ残る。その間に次の exec が `fork_single_threaded` すると拒否されるので待つ。
const NOTIFY_THREAD_EXIT_WAIT: Duration = Duration::from_millis(50);

/// 1 回の `record` の待ち時間の上限（スケジューリングの遅れ・ポーリング間隔の端数を除く。REPAIR-5）。
///
/// 内訳は、主経路（`PRIMARY_WRITE_TIMEOUT` の 8 秒＋kill 後の回収待ち 1 秒）＋代替経路の ACK
/// （[`KERNEL_AUDIT_ACK_TIMEOUT`]）＋失敗通知（子の `NOTIFY_WAIT` の 200 ms＋kill 後の回収待ち 1 秒＋出し直し
/// スレッドの `NOTIFY_WAIT`＋スレッド数が戻るのを待つ 50 ms）で、合計 11.45 秒。定期 exec（healthcheck。TASK-161）では、`run_command` の
/// `timeout` とは別にこの値が積み上がる。
pub const RECORD_WAIT_LIMIT: Duration = PRIMARY_WRITE_TIMEOUT
    .saturating_add(KILL_REAP_WAIT)
    .saturating_add(KERNEL_AUDIT_ACK_TIMEOUT)
    .saturating_add(NOTIFY_WAIT)
    .saturating_add(KILL_REAP_WAIT)
    .saturating_add(NOTIFY_WAIT)
    .saturating_add(NOTIFY_THREAD_EXIT_WAIT);

type FallbackFactory = Arc<dyn Fn() -> Box<dyn AuditFallback> + Send + Sync>;
/// 失敗通知器。第 2 引数は絶対期限（`record_until` 経由のとき `Some`。通知の全段階がこれを超えない）。
type FailureNotifier = Arc<dyn Fn(&AuditWriteFailure, Option<Instant>) -> Notice + Send + Sync>;
/// 符号化済みの 1 行を隔離して出す関数。第 2 引数は [`FailureNotifier`] と同じ絶対期限。
type IsolatedLineEmitter = Arc<dyn Fn(Vec<u8>, Option<Instant>) -> Notice + Send + Sync>;
/// 主経路の 1 回分の書き込み（パスを開いて 1 件追記）。隔離した子の中で実行される。
type PrimaryStep = Arc<dyn Fn(&Path, &AuditRecord) -> Result<(), AuditWriteError> + Send + Sync>;
/// 通知の出力先の生成関数（隔離した子の中で呼ぶ）。返す writer は生存中ずっと出力先の排他を握る
/// （stderr はそのロック。[`thread_line_emitter`] の前提）。
type NotifyOut = Arc<dyn Fn() -> Box<dyn Write> + Send + Sync>;

/// 未回収の子（SIGKILL 後も回収できなかった D 状態等）を保持する上限。到達したら新規 fork を避ける。
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
const MAX_UNREAPED: usize = 4;

/// 隔離した子プロセスの結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
enum IsolatedOutcome {
    /// 子が終了コード付きで終了した。
    Exited(i32),
    /// 期限内に終わらず SIGKILL した。
    TimedOut,
    /// 呼び出しプロセスが複数スレッドで fork できない。
    MultiThreaded,
    /// fork が `EAGAIN`（多くは資源上限）で失敗した（#4702。`isolation_fork_again`）。
    ForkAgain,
    /// fork・待機に失敗した、子がシグナルで死んだ・結果を残さず自動回収された（非対応 OS を含む）。
    Failed,
    /// 子が継承した fd（3 以上）を閉じられず、`child` を実行せずに終わった（`close_range(2)` が無い Linux 5.11
    /// 未満等。[`CLOSE_FDS_FAILED_EXIT`]）。
    FdsNotClosed,
    /// 未回収の子が [`MAX_UNREAPED`] に達しているため fork しなかった（代替経路へ進む）。
    TooManyUnreaped,
}

/// 隔離した子の 1 回分の実行結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
struct Isolated {
    outcome: IsolatedOutcome,
    /// 子が結果 pipe へ「開始」の印（[`START_TAG`]）を書いた。通知の子は出力先へ書き込む直前に書くため、
    /// `false` なら子は出力先へ 1 バイトも書いていない（時間切れの子は SIGKILL 済みで以後も書かない）。
    started: bool,
}

impl Isolated {
    /// 子を作らなかった（fork しなかった・できなかった）結果。
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    fn not_run(outcome: IsolatedOutcome) -> Self {
        Self {
            outcome,
            started: false,
        }
    }
}

/// 結果 pipe の印: 子が「開始」を知らせた（通知の子では出力先へ書き込む直前。続く印は [`RESULT_TAG`]）。
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
const START_TAG: u8 = b'S';
/// 結果 pipe の印: 続く 1 バイトが子の終了コード（`_exit` の直前に 2 バイトを 1 回の write で書く）。
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
const RESULT_TAG: u8 = b'R';
/// 結果 pipe から読む上限（開始 1 バイト＋結果 2 バイト）。
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
const RESULT_PIPE_MAX: usize = 3;

/// 結果 pipe から読んだバイト列を解釈する。戻り値は `(開始の印があった, 終了コード)`。
///
/// 子の書く順は「[`START_TAG`]（任意）→ [`RESULT_TAG`]＋コード」。未知の値が現れたらそこで読むのをやめ、それ以降の
/// 結果は無いものとする（壊れた値から結果を作らない。終了 status へ退避する）。
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
fn decode_result_bytes(bytes: &[u8]) -> (bool, Option<i32>) {
    let mut started = false;
    let mut iter = bytes.iter();
    while let Some(&tag) = iter.next() {
        match tag {
            START_TAG => started = true,
            RESULT_TAG => return (started, iter.next().map(|&code| i32::from(code))),
            _ => break,
        }
    }
    (started, None)
}

/// 隔離した子が `child` の前に fd 3 以上（結果 pipe の書き込み側を除く）を閉じられなかったときの終了コード。
///
/// `close_range(2)`（Linux 5.11 以降。exec の子と同じ前提）が使えないカーネルでは、呼び出し側から継承した fd
/// （`BundleLock`・状態ストアの `@lock` の `flock`、pipe の書き込み端等）を持ったまま I/O しない（fail-closed）。
/// 0（成功）・2（panic）・10 以上（主経路の失敗種別）と重ならない。[`run_isolated`] が
/// [`IsolatedOutcome::FdsNotClosed`] へ写す。
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
const CLOSE_FDS_FAILED_EXIT: i32 = 3;

/// 回収できなかった子の追跡（Linux のみ）。後続の呼び出しで回収を再試行する。
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod pending {
    use super::{ChildHandle, MAX_UNREAPED, sys};
    use std::sync::Mutex;

    /// 未回収の子 1 件。`handle` は fork 直後に開いたもの（Linux は pidfd。開けなければ `None`。macOS は無し）。
    struct Unreaped {
        pid: u32,
        // macOS では空の型で読む箇所が無い。
        #[cfg_attr(target_os = "macos", allow(dead_code))]
        handle: ChildHandle,
    }

    static UNREAPED: Mutex<Vec<Unreaped>> = Mutex::new(Vec::new());

    /// 追跡中の子を回収し、まだ残っている件数を返す。
    ///
    /// poison 時は以後ずっと上限到達扱い（[`MAX_UNREAPED`]）になり、プロセスが終わるまで主経路・通知の子を
    /// fork しない（fail-closed。ロック中の処理は panic しないため実際には起きない想定）。
    pub(super) fn reap_and_count() -> usize {
        let Ok(mut list) = UNREAPED.lock() else {
            return MAX_UNREAPED;
        };
        list.retain(still_unreaped);
        list.len()
    }

    /// 子がまだ回収されていなければ `true`。
    ///
    /// Linux: pidfd があれば、それが読み取り可能（＝指すプロセスが終了済み）になるまで `waitpid` を呼ばない。終了前の
    /// 子は pid が再利用されないため、終了を確認してからの `waitpid` は自分の子だけを対象にする。`SIGCHLD` が
    /// `SIG_IGN` で自動回収されていれば `ECHILD` になり、回収済みとして外す。pidfd が無い（開けなかった）子は
    /// `waitpid(WNOHANG)` だけで判定する（`ECHILD` 等の失敗は回収済みとみなす）。macOS: pidfd が無く、`waitpid(WNOHANG)`
    /// だけで判定する（fork の前に SIGCHLD の自動回収と独自ハンドラを拒否済みのため、未回収の子は回収されるまで pid を保持する）。
    fn still_unreaped(u: &Unreaped) -> bool {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsFd;
            if let Some(fd) = &u.handle
                && matches!(sys::poll_readable(fd.as_fd(), 0), Ok(false))
            {
                return true;
            }
        }
        matches!(sys::wait_pid_nohang(u.pid), Ok(None))
    }

    /// 回収できなかった子を追跡に加える（poison 時は加えない。上の `reap_and_count` が上限到達扱いにする）。
    pub(super) fn track(pid: u32, handle: ChildHandle) {
        if let Ok(mut list) = UNREAPED.lock() {
            list.push(Unreaped { pid, handle });
        }
    }
}

/// fork した子を指す OS 固有の保持物（Linux は fork 直後に開いた pidfd。開けなければ `None`。macOS は pidfd が
/// 無いため空）。回収後に pid が再利用されても元の子を指し続ける用途で、`run_isolated_until` と [`pending`] が持つ。
#[cfg(target_os = "linux")]
pub(super) type ChildHandle = Option<std::os::fd::OwnedFd>;
/// macOS には pidfd が無い。pid の再利用は fork の前の `child_signal_auto_reaps` 検査で閉じる（`run_isolated_until`）。
#[cfg(target_os = "macos")]
pub(super) struct ChildHandle;

/// fork 直後（回収前）に子の保持物を開く。
#[cfg(target_os = "linux")]
fn open_child_handle(pid: u32) -> ChildHandle {
    sys::pidfd_open(pid).ok()
}

#[cfg(target_os = "macos")]
fn open_child_handle(_pid: u32) -> ChildHandle {
    ChildHandle
}

/// 保持物経由で子へ SIGKILL を送れたら `true`（Linux の pidfd。`pidfd_send_signal`）。送れない（保持物が無い・
/// macOS）なら `false` で、呼び出し側は未回収であることを `waitpid(WNOHANG)` で確かめてから `kill(2)` する。
#[cfg(target_os = "linux")]
fn kill_via_handle(handle: &ChildHandle) -> bool {
    use std::os::fd::AsFd;
    match handle {
        Some(fd) => {
            let _ = sys::pidfd_send_signal(fd.as_fd(), sys::Signal::Kill);
            true
        }
        None => false,
    }
}

#[cfg(target_os = "macos")]
fn kill_via_handle(_handle: &ChildHandle) -> bool {
    false
}

/// 子の終了か `deadline` まで待つ（REPAIR-5）。戻り値は `waitpid` の status で、期限なら `None`。
/// `None` は「未回収の自分の子だと直前に確かめた」ことも表す（kill の前提）。失敗は `waitpid` のもの。
///
/// 書き込みも中継の helper（[`super::ControlAuditRelay`]）の後始末も 1 ms かからず終わるので、一定間隔の見直しでなく
/// 終了の知らせ（pidfd）で起きる（CORE-10・#6010）。
#[cfg(target_os = "linux")]
pub(super) fn wait_child(
    pid: u32,
    handle: &ChildHandle,
    deadline: Instant,
) -> Result<Option<i32>, sys::SysError> {
    use std::os::fd::AsFd;
    crate::exec::wait_exit_until(handle.as_ref().map(AsFd::as_fd), deadline, || {
        sys::wait_pid_nohang(pid)
    })
}

/// macOS には pidfd が無いので [`POLL_INTERVAL`] ごとに確かめる（戻り値は Linux 版と同じ）。
#[cfg(target_os = "macos")]
pub(super) fn wait_child(
    pid: u32,
    _handle: &ChildHandle,
    deadline: Instant,
) -> Result<Option<i32>, sys::SysError> {
    loop {
        if let Some(status) = sys::wait_pid_nohang(pid)? {
            return Ok(Some(status));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        std::thread::sleep(POLL_INTERVAL.min(left));
    }
}

/// 子が結果（終了コード 1 バイト）を返す pipe を作る。戻り値は `(読み取り側, 書き込み側)`（両端とも
/// close-on-exec・3 以上の番号）。
///
/// 3 以上へ置く理由: 呼び出しプロセスの fd 0〜2 が閉じていると pipe がその番号を取り、子の
/// `close_range(3, ..)` で残る上に、通知の子が書く stderr（fd 2）と衝突する（`exec::exec_status_pipe` と同じ扱い）。
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn result_pipe() -> Option<(std::fs::File, std::fs::File)> {
    use std::os::fd::{AsFd, OwnedFd};
    let (reader, writer) = std::io::pipe().ok()?;
    let reader = sys::dup_fd_at_least(OwnedFd::from(reader).as_fd(), 3).ok()?;
    let writer = sys::dup_fd_at_least(OwnedFd::from(writer).as_fd(), 3).ok()?;
    Some((std::fs::File::from(reader), std::fs::File::from(writer)))
}

/// 結果 pipe が今すぐ読めるか（待たない）。シグナルによる中断（`EINTR`）は 1 回だけ再試行する（中断を
/// 「結果なし」と取り違えると、`SIGCHLD` を無視するプロセスで主経路の成功を失敗とみなし代替経路へ二重に
/// 記録するため。SEC-4）。
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn readable_now(rx: &std::fs::File) -> bool {
    use std::os::fd::AsFd;
    match sys::poll_readable(rx.as_fd(), 0) {
        Ok(ready) => ready,
        Err(sys::SysError::Os(e)) if e == sys::EINTR => {
            matches!(sys::poll_readable(rx.as_fd(), 0), Ok(true))
        }
        Err(_) => false,
    }
}

/// 結果 pipe に残っている印を読んで解釈する（[`decode_result_bytes`]）。待たない。
///
/// 読む前に毎回 [`readable_now`] を確かめるため、D 状態の子が書き込み側を持ったまま残っていても止まらない。
/// `read` の `EINTR` も 1 回だけ再試行する。
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_result(rx: &std::fs::File) -> (bool, Option<i32>) {
    use std::io::Read as _;
    let mut buf = [0u8; RESULT_PIPE_MAX];
    let mut len = 0;
    while len < buf.len() && readable_now(rx) {
        let Some(rest) = buf.get_mut(len..) else {
            break;
        };
        let mut reader = rx;
        let n = match reader.read(rest) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => reader.read(rest),
            other => other,
        };
        match n {
            Ok(n) if n > 0 => len += n,
            _ => break,
        }
    }
    decode_result_bytes(buf.get(..len).unwrap_or_default())
}

/// 子の結果を確定する。結果 pipe に子が残したコードがあれば最優先する（`child` の処理を終えた後にだけ書くため、
/// 例えば主経路の `sync_data` まで完了している）。無ければ `otherwise`（`waitpid` の status 等）を使う。
/// [`CLOSE_FDS_FAILED_EXIT`] は [`IsolatedOutcome::FdsNotClosed`] へ写す。
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn settle(rx: &std::fs::File, otherwise: IsolatedOutcome) -> Isolated {
    let (started, code) = read_result(rx);
    let outcome = match code.map_or(otherwise, IsolatedOutcome::Exited) {
        IsolatedOutcome::Exited(CLOSE_FDS_FAILED_EXIT) => IsolatedOutcome::FdsNotClosed,
        other => other,
    };
    Isolated { outcome, started }
}

/// `child` を fork した子プロセスで実行し、`timeout` まで終了を待つ（REPAIR-5）。`child` に渡す関数を呼ぶと
/// 結果 pipe へ「開始」の印を書く（通知の子が出力先へ書き込む直前に呼ぶ。主経路は呼ばない）。
///
/// 親にはスレッドも fd も残さない。子は `_exit` するため、終了コードは 0〜255。panic は 2。fork 前に親で stdio を flush
/// しない（出力先が詰まると期限前に停止するため。`sys::fork_single_threaded_no_flush`）。期限超過は SIGKILL して回収を [`KILL_REAP_WAIT`]
/// まで待ち、回収できなければ追跡して後続で回収する。未回収が [`MAX_UNREAPED`] 件に達していれば fork せず [`IsolatedOutcome::TooManyUnreaped`]。
///
/// - **継承 fd**: 子は `child` の前に fd 3 以上を結果 pipe の書き込み側だけ残して閉じる（`close_range`。D 状態の子が呼び出し側の `flock`・
///   pipe の書き込み端を持ち続けないため）。閉じられなければ `child` を実行せず [`CLOSE_FDS_FAILED_EXIT`] で終わる
/// - **結果の受け渡し**: 子は `child` の戻り値を結果 pipe へ印付きで書いてから `_exit` する。`SIGCHLD` が `SIG_IGN`・`SA_NOCLDWAIT`（macOS
///   は独自ハンドラも）のプロセスでは子が自動回収されて `waitpid` が `ECHILD` を返し status が失われるが、pipe
///   の値で結果を確定する（主経路の成功を失敗と取り違えて代替経路へ二重に記録しない）
/// - **シグナル**: fork 直後（回収前）に開いた pidfd があれば `pidfd_send_signal` で送る（pid が再利用されても別プロセスへ届かない）。
///   `pidfd_open` の後に `waitpid(WNOHANG)` が未回収（`Ok(None)`）を返した後だけ送る。pidfd が無ければ、直前の `waitpid(WNOHANG)` が `Ok(None)`
///   のときだけ `kill(2)` する。`ECHILD`（自動回収・他の回収者）・その他の失敗のときは pidfd の有無によらず送らず、
///   追跡して後続で回収する
/// - **残余のリスク（CORE-1）**: `SIGCHLD` を無視するプロセスでは、(1) pidfd が無いとき、確認から `kill` までの間に子が終了・
///   自動回収され pid が再利用される窓が残る。(2) fork から `pidfd_open` までの間に子が終了・自動回収され pid が再利用されると、pidfd
///   は別プロセスを指し得る。この pidfd へは送らない（`Ok(None)` を確かめた後だけ送る）が、想定外の失敗で追跡に載ると未回収の 1
///   件として数える（fail-closed）。いずれも pid の一巡が要る。根本対策は `clone3(CLONE_PIDFD)` で fork と同時に pidfd を得ること（未実装）
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_isolated(timeout: Duration, child: impl FnOnce(&dyn Fn()) -> i32) -> Isolated {
    run_isolated_until(timeout, None, child)
}

/// [`run_isolated`] に絶対期限 `hard`（あれば）を足した版（REPAIR-5・SEC-4。`record_until` 用）。
///
/// 待ちの期限は `timeout` と `hard` の早い方、kill 後の回収待ちも `hard` を超えない。`hard` までに回収できない
/// 子は待たずに [`pending`] へ追跡して戻る（未回収の 1 件として数え、後続の呼び出しで回収する。ゾンビは
/// [`MAX_UNREAPED`] で頭打ちのため無制限には増えない。fail-closed の向き）。
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_isolated_until(
    timeout: Duration,
    hard: Option<Instant>,
    child: impl FnOnce(&dyn Fn()) -> i32,
) -> Isolated {
    use std::io::Write as _;
    use std::os::fd::AsFd;
    if pending::reap_and_count() >= MAX_UNREAPED {
        return Isolated::not_run(IsolatedOutcome::TooManyUnreaped);
    }
    // macOS には pidfd が無い。SIGCHLD が自動回収（`SIG_IGN`・`SA_NOCLDWAIT`）か独自ハンドラ（`waitpid` で回収し得る）だと子が終了と同時に回収されて pid が
    // 再利用され得るため、fork の前に拒否して主経路を試さない（代替経路へ進む）。自動回収が無ければ子は回収されるまで
    // ゾンビとして pid を保持し、「`Ok(None)` を確かめてから `kill`」に窓が無い。検査から fork までに disposition を
    // 変えられるのは fork が通る（単一スレッドの）呼び出しスレッドだけ（CORE-1）。
    #[cfg(target_os = "macos")]
    if !matches!(sys::child_signal_auto_reaps(), Ok(false)) {
        return Isolated::not_run(IsolatedOutcome::Failed);
    }
    let Some((rx, tx)) = result_pipe() else {
        return Isolated::not_run(IsolatedOutcome::Failed);
    };
    let forked = sys::fork_single_threaded_no_flush(
        || {
            // 継承した fd を、結果 pipe の書き込み側を除いて閉じる（fd 0〜2 は残す。通知の子は fd 2 だけ使う）。
            let code = if sys::close_fds_from_except(3, tx.as_fd()).is_err() {
                CLOSE_FDS_FAILED_EXIT
            } else {
                // 印は合計 3 バイトで pipe は空から始まるため、どの write も待たされない（ヒープも使わない）。
                child(&|| {
                    let _ = (&tx).write_all(&[START_TAG]);
                })
            };
            // 失敗しても `_exit` の status が残る。
            let byte = u8::try_from(code).unwrap_or(u8::MAX);
            let _ = (&tx).write_all(&[RESULT_TAG, byte]);
            code
        },
        2,
    );
    // 書き込み側は子だけが持つ（子の終了で EOF になる）。
    drop(tx);
    let pid = match forked {
        Ok(pid) => pid,
        Err(sys::SysError::MultiThreaded) => {
            return Isolated::not_run(IsolatedOutcome::MultiThreaded);
        }
        Err(e) => return Isolated::not_run(fork_error_outcome(&e)),
    };
    // 回収前に開くので、以後 pid が回収・再利用されても元の子を指す。開けなければ `None`（kill(2) へ退避）。
    let handle = open_child_handle(pid);
    let clamp = |t: Instant| hard.map_or(t, |h| t.min(h));
    let deadline = clamp(Instant::now() + timeout);
    match wait_child(pid, &handle, deadline) {
        Ok(Some(status)) => return settle(&rx, decode_status(status)),
        Ok(None) => {}
        Err(sys::SysError::Os(e)) if e == sys::ECHILD => {
            // 自動回収（`SIGCHLD` の `SIG_IGN`・`SA_NOCLDWAIT`）か他の回収者。終了済みなので kill しない。
            return settle(&rx, IsolatedOutcome::Failed);
        }
        Err(_) => {
            // 想定外の失敗（`WNOHANG` では `EINTR` にならず、実際には到達しない）。`Ok(None)` を確かめる前は
            // pidfd が自分の子を指すとは限らない（fork から `pidfd_open` までに自動回収・pid 再利用が起き得る）
            // ため、pidfd へも生の pid へも送らず、追跡して後続の呼び出しで回収する。
            pending::track(pid, handle);
            return settle(&rx, IsolatedOutcome::Failed);
        }
    }
    // 期限超過。保持物（Linux の pidfd）経由で送る。送れなければ未回収の自分の子であることを確かめてから kill(2) する。
    if !kill_via_handle(&handle) {
        match sys::wait_pid_nohang(pid) {
            Ok(None) => {
                let _ = sys::kill_pid(pid, sys::Signal::Kill);
            }
            Ok(Some(status)) => return settle(&rx, decode_status(status)),
            Err(_) => return settle(&rx, IsolatedOutcome::TimedOut),
        }
    }
    let reap_deadline = clamp(Instant::now() + KILL_REAP_WAIT);
    if !matches!(wait_child(pid, &handle, reap_deadline), Ok(None)) {
        return settle(&rx, IsolatedOutcome::TimedOut);
    }
    // SIGKILL でも回収できない子（D 状態等）。追跡して後続の呼び出しで回収する。
    pending::track(pid, handle);
    settle(&rx, IsolatedOutcome::TimedOut)
}

/// fork の失敗を結果へ写す。`EAGAIN`（多くは資源上限）だけ [`IsolatedOutcome::ForkAgain`]、他は `Failed`
/// （#4702・SEC-4。どちらも代替経路へ進む）。
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn fork_error_outcome(e: &sys::SysError) -> IsolatedOutcome {
    match e {
        sys::SysError::Os(errno) if *errno == sys::EAGAIN => IsolatedOutcome::ForkAgain,
        _ => IsolatedOutcome::Failed,
    }
}

/// Windows では子プロセス隔離を提供しない（`crate::sys` は Linux・macOS 専用。CLI-1）。常に `Failed` を返し、
/// 呼び出し側は主経路を `IsolationUnavailable` として代替経路へ進む。
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn run_isolated(_timeout: Duration, _child: impl FnOnce(&dyn Fn()) -> i32) -> Isolated {
    Isolated::not_run(IsolatedOutcome::Failed)
}

/// Windows では [`run_isolated`] と同じく常に `Failed`。
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn run_isolated_until(
    _timeout: Duration,
    _hard: Option<Instant>,
    _child: impl FnOnce(&dyn Fn()) -> i32,
) -> Isolated {
    Isolated::not_run(IsolatedOutcome::Failed)
}

/// `waitpid` の status を解釈する。正常終了以外（シグナル死）は `Failed`。
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
fn decode_status(status: i32) -> IsolatedOutcome {
    if status & 0x7f == 0 {
        IsolatedOutcome::Exited((status >> 8) & 0xff)
    } else {
        IsolatedOutcome::Failed
    }
}

/// 子が終了コードで返せる主経路の失敗種別（コード = 添字 + [`KIND_EXIT_BASE`]）。範囲外は `Write` として扱う。
const PRIMARY_KINDS: [AuditWriteErrorKind; 12] = [
    AuditWriteErrorKind::RelativePath,
    AuditWriteErrorKind::Unsupported,
    AuditWriteErrorKind::NotRegularFile,
    AuditWriteErrorKind::InsecureFile,
    AuditWriteErrorKind::Open,
    AuditWriteErrorKind::Encode,
    AuditWriteErrorKind::LineTooLong,
    AuditWriteErrorKind::Write,
    AuditWriteErrorKind::Lock,
    AuditWriteErrorKind::LockFailed,
    AuditWriteErrorKind::Sync,
    AuditWriteErrorKind::SizeLimit,
];
/// 失敗種別の終了コードの起点（0 は成功、2 は子の panic に使うため 10 から）。
const KIND_EXIT_BASE: i32 = 10;
/// `PRIMARY_KINDS` 内の `Write` の添字（未知の種別の既定）。
const WRITE_INDEX: usize = 7;

fn kind_to_exit(kind: AuditWriteErrorKind) -> i32 {
    let idx = PRIMARY_KINDS
        .iter()
        .position(|k| *k == kind)
        .unwrap_or(WRITE_INDEX);
    KIND_EXIT_BASE + i32::try_from(idx).unwrap_or(0)
}

fn exit_to_kind(code: i32) -> AuditWriteErrorKind {
    usize::try_from(code - KIND_EXIT_BASE)
        .ok()
        .and_then(|i| PRIMARY_KINDS.get(i).copied())
        .unwrap_or(AuditWriteErrorKind::Write)
}

/// 主経路を隔離した子の結果を、主経路の成否と失敗種別へ写す。
fn primary_result(outcome: IsolatedOutcome) -> Result<(), AuditWriteError> {
    let kind = match outcome {
        IsolatedOutcome::Exited(0) => return Ok(()),
        IsolatedOutcome::Exited(code) => exit_to_kind(code),
        IsolatedOutcome::TimedOut => AuditWriteErrorKind::IsolationTimeout,
        IsolatedOutcome::FdsNotClosed => AuditWriteErrorKind::IsolationFdsNotClosed,
        IsolatedOutcome::ForkAgain => AuditWriteErrorKind::IsolationForkAgain,
        IsolatedOutcome::MultiThreaded
        | IsolatedOutcome::Failed
        | IsolatedOutcome::TooManyUnreaped => AuditWriteErrorKind::IsolationUnavailable,
    };
    Err(AuditWriteError::new(kind))
}

/// 主経路の既定の 1 回分: パスを検査付きで開いて 1 件追記する。
fn default_primary_step(path: &Path, record: &AuditRecord) -> Result<(), AuditWriteError> {
    AuditFileWriter::open(path)?.write_record(record)
}

/// 主経路をどこで実行するか。
#[derive(Clone, Copy)]
enum Isolation {
    /// fork した子プロセス。`timeout` で SIGKILL する（本番）。
    Process { timeout: Duration },
    /// 呼び出しスレッドで直接実行する（libtest のように複数スレッドで fork できないユニットテスト専用）。
    #[cfg(test)]
    InProcess,
}

/// 通知の子が出力先への書き込み・flush に失敗したときの終了コード（親は短命スレッドで出し直す）。
const NOTIFY_WRITE_FAILED_EXIT: i32 = 1;

/// 子での通知の結果を受けて、短命スレッドで出し直すかどうか（[`notify_retry`] の戻り値）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotifyRetry {
    /// 出し直さない。
    Skip,
    /// 1 行をそのまま出す（子は出力先へ何も書いていない）。
    Line,
    /// 改行を 1 つ付けてから 1 行を出す（子が途中まで書いた断片と連結しないため。REPAIR-4）。
    AfterNewline,
}

/// 子プロセスでの通知が 1 行を出せたと確認できなかったとき、短命スレッドで出し直すかどうか
/// （SEC-4・REPAIR-4・REPAIR-5）。
///
/// - 出し直す: fork できない（複数スレッド・fork 失敗・未回収の子が上限）、子がシグナルで死んだ・継承 fd を
///   閉じられなかった・書き込みに失敗した・panic した（`Exited(0)` 以外の終了）、書き込みに達する前に時間切れに
///   なった（「開始」の印が無い `TimedOut`。負荷で子の実行が遅れた等）。いずれも 1 行が出ていない（または出たか
///   分からない）ため、`AuditDelivery::SinkFailed` を受けた呼び出し側が出さない契約の下で通知が欠けないよう、
///   上限付きのスレッド経路で出す。子が書き込みを始めていた（「開始」の印がある）ときは先頭に改行を付ける
/// - 出し直さない: `Exited(0)`（出せた）と、書き込みを始めた後の `TimedOut`（出力先が [`NOTIFY_WAIT`] を超えて
///   詰まっている。スレッドで出し直しても同じ出力先で詰まってスレッドが残り、以後の exec の fork を妨げるだけ
///   なので出さない。部分的に書かれた行の二重出力も避ける）
fn notify_retry(run: Isolated) -> NotifyRetry {
    match run.outcome {
        IsolatedOutcome::Exited(0) => NotifyRetry::Skip,
        IsolatedOutcome::TimedOut if run.started => NotifyRetry::Skip,
        IsolatedOutcome::TimedOut => NotifyRetry::Line,
        IsolatedOutcome::Exited(_)
        | IsolatedOutcome::MultiThreaded
        | IsolatedOutcome::Failed
        | IsolatedOutcome::ForkAgain
        | IsolatedOutcome::FdsNotClosed
        | IsolatedOutcome::TooManyUnreaped => {
            if run.started {
                NotifyRetry::AfterNewline
            } else {
                NotifyRetry::Line
            }
        }
    }
}

/// 通知 1 行を出した結果（SEC-4・REPAIR-4）。
#[derive(Debug, Clone, PartialEq, Eq)]
enum Notice {
    /// 出せた。または書き始めた後に詰まり、出せたか分からない（出し直すと二重になり得るので任せない）。
    Settled,
    /// 出せていない。`after_fragment` は、出力先に改行で閉じていない断片が残っているか。
    Undelivered { line: Vec<u8>, after_fragment: bool },
}

/// [`UndeliveredNotices`] が保持する行数の上限。
const MAX_UNDELIVERED_LINES: usize = 64;
/// [`UndeliveredNotices`] が保持するバイト数の上限。
const MAX_UNDELIVERED_BYTES: usize = 64 * 1024;

/// [`FileAuditSink`] が stderr へ出せなかった失敗通知の置き場（SEC-4・REPAIR-4・REPAIR-5）。
///
/// - 使い方: [`FileAuditSink::with_undelivered_notices`] に渡し、記録の後に [`take`](Self::take) した行を
///   呼び出し側が出す。clone は同じ置き場を共有する
/// - 積む側はメモリへ足すだけで待たない。上限（64 行・64 KiB）を超えた行は捨てる
/// - 書き始めた後に詰まった行は、二重に出さないため入らない
#[derive(Debug, Clone, Default)]
pub struct UndeliveredNotices(Arc<Mutex<Undelivered>>);

#[derive(Debug, Default)]
struct Undelivered {
    bytes: Vec<u8>,
    lines: usize,
    after_fragment: bool,
}

impl UndeliveredNotices {
    /// 溜まった行（JSON Lines。各行は LF 終端）を取り出して空にする。無ければ空を返す。
    ///
    /// 出力先に途中までの断片が残っているときは先頭に LF を 1 つ付ける。呼び出し側は順序を変えずに続けて書く。
    pub fn take(&self) -> Vec<u8> {
        let kept = std::mem::take(&mut *self.lock());
        if kept.after_fragment && !kept.bytes.is_empty() {
            return separated(&kept.bytes);
        }
        kept.bytes
    }

    fn lock(&self) -> MutexGuard<'_, Undelivered> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, line: &[u8], after_fragment: bool) {
        let mut kept = self.lock();
        kept.after_fragment |= after_fragment;
        if kept.lines < MAX_UNDELIVERED_LINES
            && kept.bytes.len().saturating_add(line.len()) <= MAX_UNDELIVERED_BYTES
        {
            kept.bytes.extend_from_slice(line);
            kept.lines += 1;
        }
    }

    /// 出力先に断片が残っているか。残っている間は、次の行を直に出すと断片と連結する。
    fn after_fragment(&self) -> bool {
        self.lock().after_fragment
    }
}

/// 断片と連結しないよう、先頭に LF を付けた複製を返す（REPAIR-4）。
fn separated(line: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(line.len().saturating_add(1));
    out.push(b'\n');
    out.extend_from_slice(line);
    out
}

/// 通知を子プロセスで出す通知器を作る。子で出せたと確認できなければ短命スレッドで出し直す（[`notify_retry`]）。
///
/// 子での出力は、出力先の生成・書き込みをすべて子の中で行うため、出力先が詰まっても親にスレッドは残らない。
/// 子は出力先を作った後、書き込みの直前に「開始」の印を書く。
/// **限界（fail-closed）**: スレッドでの出し直しは、出力先が詰まっているとそのスレッドが残る（未完了
/// [`NOTIFY_QUEUE_CAP`] 件で頭打ち。超えた通知は捨てる）。単一スレッドだったプロセスはそれ以後 fork できず、
/// 以後の exec の worker 生成は拒否される（拒否の向きに倒れる）。
fn isolated_notifier(out: NotifyOut, wait: Duration) -> FailureNotifier {
    let emit = isolated_line_emitter(out, wait);
    Arc::new(move |failure, hard| {
        let mut line = Vec::new();
        if failure.write_json_line(&mut line).is_err() {
            return Notice::Settled;
        }
        emit(line, hard)
    })
}

/// [`isolated_notifier`] の、符号化済みの 1 行（LF 終端）を出す部分。
fn isolated_line_emitter(out: NotifyOut, wait: Duration) -> IsolatedLineEmitter {
    let threaded = {
        let out = Arc::clone(&out);
        thread_line_emitter(move || out(), NOTIFY_QUEUE_CAP, wait)
    };
    Arc::new(move |line, hard| {
        if hard.is_some_and(|h| Instant::now() >= h) {
            // 期限が尽きていれば開始しない（呼び出し側は Timeout を返す。REPAIR-5）。
            return Notice::Undelivered {
                line,
                after_fragment: false,
            };
        }
        let run = run_isolated_until(wait, hard, |mark_started| {
            let mut sink = out();
            mark_started();
            match sink.write_all(&line).and_then(|()| sink.flush()) {
                Ok(()) => 0,
                Err(_) => NOTIFY_WRITE_FAILED_EXIT,
            }
        });
        match notify_retry(run) {
            NotifyRetry::Skip => Notice::Settled,
            NotifyRetry::Line => threaded(line, false, hard),
            NotifyRetry::AfterNewline => threaded(line, true, hard),
        }
    })
}

/// [`emit_stderr_line_bounded`] が、書き始める時点で空きのあった stderr へ 1 行を書くのを待つ上限（子・スレッドの
/// それぞれに使う）。
///
/// 空きがあれば、遅れの原因は出力先の詰まりではなく書き手（子・スレッド）の実行の遅れなので、[`NOTIFY_WAIT`] で
/// 見切ると正常な stderr でも高負荷で行が落ちる（REPAIR-4）。通常は書けた時点で戻り、この値まで待つのは、
/// 見た直後に別の書き手が空きを埋めたときだけ。
#[cfg(feature = "plugin")]
const STDERR_LINE_WAIT: Duration = Duration::from_secs(5);

/// 固定の 1 行（改行を含めない）を、詰まった stderr でも有界の時間で出す（REPAIR-5・REPAIR-4）。
///
/// - 呼び出し元: `plugin_backend::peer_audit`（届かなかった拒否があった flush）。件数を受け取って出す先が
///   呼び出し側に無く、利用者に見える跡はこの行だけなので、正常な stderr では負荷が高くても落とさない
/// - 待ち時間: 詰まっていれば失敗通知と同じ（[`RECORD_WAIT_LIMIT`] の内訳の「失敗通知」の分。最大 1.45 秒。止めた子の
///   回収も最大 1 秒待ち、戻った後に子が書くのを防ぐ）。空きがあれば書けるまで（上限は [`STDERR_LINE_WAIT`]）。
///   空きの有無は待ちの長さを選ぶためだけに見て、書き込みは常に隔離して行う
/// - 期限の中で書き始められなかった行は捨てる。詰まった stderr では、待ち続けて呼び出し側を止めるより
///   行を失うほうを選ぶ。多スレッドで書き始めてから詰まった行は、書き手のスレッドごと残り、読み手が戻れば後から出る
/// - 未完了スレッドの上限は、呼び出しごとでなくプロセス全体で（空きの有無ごとに）数える
#[cfg(feature = "plugin")]
pub(crate) fn emit_stderr_line_bounded(line: &str) {
    use std::sync::LazyLock;
    static ROOM: LazyLock<IsolatedLineEmitter> =
        LazyLock::new(|| bounded_line_emitter(Arc::new(locked_stderr), true));
    static STUCK: LazyLock<IsolatedLineEmitter> =
        LazyLock::new(|| bounded_line_emitter(Arc::new(locked_stderr), false));
    let emit = if stderr_has_room() { &ROOM } else { &STUCK };
    let _ = emit(format!("{line}\n").into_bytes(), None);
}

/// [`emit_stderr_line_bounded`] の出し手。`has_room` は、書き始める時点で出力先に空きがあるか。
#[cfg(feature = "plugin")]
fn bounded_line_emitter(out: NotifyOut, has_room: bool) -> IsolatedLineEmitter {
    let wait = if has_room {
        STDERR_LINE_WAIT
    } else {
        NOTIFY_WAIT
    };
    isolated_line_emitter(out, wait)
}

/// stderr に今書けるか。調べられなければ `false`（短い待ちを選ぶ）。Windows は調べる口が無いため常に `true`。
#[cfg(feature = "plugin")]
fn stderr_has_room() -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::fd::AsFd as _;
        sys::poll_writable(std::io::stderr().as_fd()) == Ok(true)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        true
    }
}

/// 本番の通知の出力先。stderr のロックを writer の生存中ずっと握る（[`NotifyOut`] の契約）。
fn locked_stderr() -> Box<dyn Write> {
    Box::new(std::io::stderr().lock())
}

/// 符号化済みの通知（1 行分のバイト列）を出す関数。第 2 引数は、出力先に断片が残っているか（LF を先に書く）。
type LineEmitter = Arc<dyn Fn(Vec<u8>, bool, Option<Instant>) -> Notice + Send + Sync>;

/// 未完了スレッドの枠 1 つ。スレッドが panic しても、起動できなくても、drop で必ず返す。
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// 書けたバイト数を数える書き手。
struct Counted<W> {
    out: W,
    written: Arc<AtomicUsize>,
}

impl<W: Write> Write for Counted<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.out.write(buf)?;
        self.written.fetch_add(n, Ordering::AcqRel);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

/// `written` バイトで失敗した後、出力先に断片が残っているか。`led_by_newline` なら最初の 1 バイトは区切りの LF。
fn leaves_fragment(led_by_newline: bool, written: usize) -> bool {
    match (led_by_newline, written) {
        // 前からあった断片がそのまま残る。
        (true, 0) => true,
        // 区切りの LF だけ書けた。本体は出ておらず、断片は閉じた。
        (true, 1) | (false, 0) => false,
        _ => true,
    }
}

/// 呼び出しプロセスの現在のスレッド数（Linux は `/proc/self/status`、macOS は `proc_pidinfo`。Windows は数えない）。
fn current_threads() -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        sys::current_thread_count()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// join したスレッドが数から消えるのを、スレッド数が `baseline`（起動前の数）以下に戻るか
/// [`NOTIFY_THREAD_EXIT_WAIT`] が過ぎるまで待つ（REPAIR-5・SUP-6）。
///
/// 起動前の数を基準にするのは、複数スレッドのプロセス（libtest 等）では 1 に戻らないため。数えられなければ
/// 待たない。上限を超えても失敗にはしない（続く fork が `MultiThreaded` で拒否される fail-closed の向き）。
fn wait_thread_released(baseline: Option<u64>, hard: Option<Instant>) {
    let Some(baseline) = baseline else {
        return;
    };
    let mut deadline = Instant::now() + NOTIFY_THREAD_EXIT_WAIT;
    if let Some(h) = hard {
        deadline = deadline.min(h);
    }
    while current_threads().is_some_and(|n| n > baseline) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// 出力先を生成する関数から、非同期・有限待ちの短命スレッドで 1 行を出す関数を作る（子で出せたと確認できな
/// かった通知の出し直し。[`isolated_notifier`] が [`notify_retry`] の条件で呼ぶ。単一スレッドのプロセスでも使う）。
///
/// 生成時にはスレッドを起動しない（遅延起動）。未完了スレッドが `cap` 件に達していれば出さない。完了を
/// `wait` 以内に確認できたら join し、スレッド数が戻るのを待つ（[`wait_thread_released`]）。
/// - 時間切れ: スレッドを切り離す。書く権利（`claimed`）は、出力先の排他を握ったスレッドと待つ側の先着 1 者だけが
///   取るので、取り残した行が CLI の最終のエラー行（ERR-1）より後に出ることも、二重に出ることも無い
/// - 限界: 出力先が詰まり続けるとそのスレッドは残る（以後の fork は拒否される。fail-closed）
fn thread_line_emitter(
    make: impl Fn() -> Box<dyn Write> + Send + Sync + 'static,
    cap: usize,
    wait: Duration,
) -> LineEmitter {
    let make = Arc::new(make);
    let in_flight = Arc::new(AtomicUsize::new(0));
    Arc::new(move |line, after_fragment, hard| {
        // 満杯なら待たずに諦める。期限が尽きていれば開始しない（REPAIR-5）。
        let full = in_flight.fetch_add(1, Ordering::AcqRel) >= cap;
        let slot = Slot(Arc::clone(&in_flight));
        if full || hard.is_some_and(|h| Instant::now() >= h) {
            return Notice::Undelivered {
                line,
                after_fragment,
            };
        }
        let bytes = if after_fragment {
            separated(&line)
        } else {
            line.clone()
        };
        let (ack_tx, ack_rx) = mpsc::sync_channel::<bool>(1);
        let make = Arc::clone(&make);
        let claimed = Arc::new(AtomicBool::new(false));
        let written = Arc::new(AtomicUsize::new(0));
        let (claim, count) = (Arc::clone(&claimed), Arc::clone(&written));
        let baseline = current_threads();
        let spawned = std::thread::Builder::new()
            .name("audit-notify".into())
            .spawn(move || {
                let done = {
                    let _slot = slot;
                    let mut out = Counted {
                        out: make(),
                        written: count,
                    };
                    !claim.swap(true, Ordering::AcqRel)
                        && out.write_all(&bytes).and_then(|()| out.flush()).is_ok()
                };
                let _ = ack_tx.try_send(done);
            });
        if let Ok(handle) = spawned {
            let wait = hard.map_or(wait, |h| {
                wait.min(h.saturating_duration_since(Instant::now()))
            });
            let ack = ack_rx.recv_timeout(wait);
            if ack == Err(mpsc::RecvTimeoutError::Timeout) {
                // 先に取れれば、スレッドは以後も書かない。取れなければ書き込み中で、出せたか分からない。
                if claimed.swap(true, Ordering::AcqRel) {
                    return Notice::Settled;
                }
            } else {
                // 完了を確認できたら（panic を含む）join してスレッドを確実に消す。
                let _ = handle.join();
                wait_thread_released(baseline, hard);
                if ack == Ok(true) {
                    return Notice::Settled;
                }
            }
        }
        Notice::Undelivered {
            line,
            after_fragment: leaves_fragment(after_fragment, written.load(Ordering::Acquire)),
        }
    })
}

/// [`thread_line_emitter`] に符号化を足した通知器（ユニットテスト用。本番は [`isolated_notifier`] が使う）。
#[cfg(test)]
fn notifier_to(
    make: impl Fn() -> Box<dyn Write> + Send + Sync + 'static,
    cap: usize,
    wait: Duration,
) -> FailureNotifier {
    let emit = thread_line_emitter(make, cap, wait);
    Arc::new(move |failure, hard| {
        let mut line = Vec::new();
        failure.write_json_line(&mut line).unwrap();
        emit(line, false, hard)
    })
}

/// ファイル（主経路）＋カーネル監査（代替経路）の本番 [`AuditSink`]。
///
/// - ファイルは 0600・実効 uid 所有・ハードリンク数 1、親は 0700 の状態ルート。symlink・FIFO・他者所有・g/o 権限付きは
///   `AuditFileWriter::open` が拒否し、代替経路へ回る
/// - 限界（rootless。SEC-5）: ログの所有者は実効 uid（コンテナ内 root の写し先と同じホスト UID）で、`CAP_AUDIT_WRITE`
///   が無いため代替経路（カーネル監査）も使えない。同じホストユーザーの権限を得た主体はログを書き換え・
///   削除できる（改ざん耐性は無い。本質的な限界）
/// - 排他は `AuditFileWriter::write_record` の `flock`（open file description 単位）が担い、別プロセス・別スレッドとも直列化される。本 sink
///   はプロセス内 `Mutex` を持たない
/// - 書くたびに開き直す: `KernelAuditFallback` は `Send` 境界のない transport を持ち、保持すると `AuditSink: Send + Sync`
///   を満たせないため生成関数を持つ。fd を持たないので、sink 生成後に fork する exec の worker へホストの監査ファイルの fd
///   が継承されず、毎回の信頼検査で差し替え・ローテーションに追従できる
/// - 両経路失敗時は固定スキーマの 1 行（`AuditWriteFailure::write_json_line`）を **本 sink が 1 回だけ** stderr へ出し、`INTERNAL`
///   を返す（出し方は `isolated_notifier`・`notify_retry`）。`AuditDelivery::SinkFailed` はこの行を再構成できないため、
///   呼び出し側は二重に出さない。拒否の判定は覆らない（fail-closed）
/// - この行を出せなかったとき（`RLIMIT_NPROC` 到達・期限切れ等）は、[`Self::with_undelivered_notices`] の置き場が
///   あればそこへ積む。無ければ行は欠ける
pub struct FileAuditSink {
    path: PathBuf,
    primary: PrimaryStep,
    isolation: Isolation,
    fallback: FallbackFactory,
    notify: FailureNotifier,
    undelivered: Option<UndeliveredNotices>,
}

impl FileAuditSink {
    /// open 済みの状態ストアの正規化済みルート直下 `@audit.log` を主経路とする本番 sink を作る。
    ///
    /// 呼び出し元: supervisor の `exec::default_audit_sink`。ファイルはここでは開かない（`record` ごとに、
    /// fork した子プロセスで開く）。
    pub fn in_state_store(store: &FileStateStore) -> Self {
        Self {
            path: store.root().join(AUDIT_LOG_FILE_NAME),
            primary: Arc::new(default_primary_step),
            isolation: Isolation::Process {
                timeout: PRIMARY_WRITE_TIMEOUT,
            },
            fallback: production_fallback(),
            notify: isolated_notifier(Arc::new(locked_stderr), NOTIFY_WAIT),
            undelivered: None,
        }
    }

    /// 状態ルートを解決して状態ストアを開き、そのルート直下 `@audit.log` を主経路とする本番 sink を作る
    /// （SEC-4・PLUG-11）。
    ///
    /// 呼び出し元: supervisor の `exec::default_audit_sink`（委譲）と、CLI の plugin バックエンド（plugin 信頼検証の
    /// 拒否の記録先）。`root_override` が `None` なら [`StateRoot::resolve`] の既定規則に従う。ストアを開く順序は
    /// [`Self::in_state_store`] の型による固定と同じ。Windows ホストでは `FileStateStore::open` が設計上の拒否（`FailedPrecondition`）を
    /// 返す（作成の前に拒否するため副作用は無い）。macOS はストアを開け、主経路が成功すれば記録できる。
    /// macOS は代替経路を持たないため、主経路が失敗すると `SinkFailed` になる（N-0・#2430）。
    pub fn open_in_state_root(root_override: Option<PathBuf>) -> Result<Self, TraitError> {
        let root = StateRoot::resolve(root_override)?;
        let store = FileStateStore::open(root)?;
        Ok(Self::in_state_store(&store))
    }

    /// 結合試験専用: 主経路の 1 回分・待ち上限・代替経路・通知の出力先を差し込む。隔離は本番と同じ
    /// 子プロセス方式（`tests/audit_sink_isolation.rs`。REPAIR-5・SEC-4・TASK-163）。
    #[cfg(feature = "exec-test-support")]
    #[doc(hidden)]
    pub fn isolated_for_test(
        path: PathBuf,
        primary: PrimaryStep,
        primary_timeout: Duration,
        fallback: FallbackFactory,
        notify_out: NotifyOut,
        notify_wait: Duration,
    ) -> Self {
        Self {
            path,
            primary,
            isolation: Isolation::Process {
                timeout: primary_timeout,
            },
            fallback,
            notify: isolated_notifier(notify_out, notify_wait),
            undelivered: None,
        }
    }

    /// 結合試験専用: 入力を閉じるまで読み続けて待つ子を [`MAX_UNREAPED`] 件 fork し、未回収の子として追跡に
    /// 加える（未回収が上限に達した状態の再現。`tests/audit_sink_isolation.rs`。SEC-4・REPAIR-5・#1594）。
    ///
    /// 戻り値（子の入力 pipe の書き込み側）を drop すると子は EOF で終了し、後続の呼び出しで回収される。
    /// 作れなかった場合は `None`（作った分は追跡に残り、戻り値が無いため終了しない子は無い: 子は pipe を
    /// 閉じられなければ直ちに終了する）。
    #[cfg(all(
        any(target_os = "linux", target_os = "macos"),
        feature = "exec-test-support"
    ))]
    #[doc(hidden)]
    pub fn hold_unreaped_children_for_test() -> Option<std::fs::File> {
        use std::io::Read as _;
        use std::os::fd::AsFd;
        let (rx, tx) = result_pipe()?;
        for _ in 0..MAX_UNREAPED {
            let pid = sys::fork_single_threaded_no_flush(
                || {
                    if sys::close_fds_from_except(3, rx.as_fd()).is_err() {
                        return 1;
                    }
                    let mut byte = [0u8; 1];
                    let mut reader = &rx;
                    while matches!(reader.read(&mut byte), Ok(n) if n > 0) {}
                    0
                },
                2,
            )
            .ok()?;
            pending::track(pid, open_child_handle(pid));
        }
        Some(tx)
    }

    /// 結合試験専用: 追跡中の未回収の子を回収し、残っている件数を返す。
    #[cfg(all(
        any(target_os = "linux", target_os = "macos"),
        feature = "exec-test-support"
    ))]
    #[doc(hidden)]
    pub fn unreaped_children_for_test() -> usize {
        pending::reap_and_count()
    }

    /// 結合試験専用: 自プロセスの `SIGCHLD` を `ignored` なら `SIG_IGN`、そうでなければ `SIG_DFL` にする
    /// （子が自動回収されるプロセスでの照合用）。成功なら `true`。
    #[cfg(all(
        any(target_os = "linux", target_os = "macos"),
        feature = "exec-test-support"
    ))]
    #[doc(hidden)]
    pub fn set_child_signal_ignored_for_test(ignored: bool) -> bool {
        sys::set_child_signal_ignored_for_test(ignored).is_ok()
    }

    /// 結合試験専用: 自プロセスの `RLIMIT_NPROC` の soft だけを `soft` にし、前の soft を返す（実 fork の `EAGAIN` の
    /// 再現用。#4702・SEC-4）。hard は変えないため、前の値を渡して呼び直せば非特権でも戻せる。失敗の原因は errno か
    /// `Unsupported` の [`std::io::Error`] で返す（文字列に畳まない。REPAIR-2）。
    #[cfg(all(target_os = "linux", feature = "exec-test-support"))]
    #[doc(hidden)]
    pub fn set_process_soft_limit_for_test(soft: u64) -> std::io::Result<u64> {
        let kind = crate::rlimits::RlimitKind::Nproc;
        let (old, hard) = sys::get_rlimit_self(kind).map_err(sys_io_error)?;
        sys::set_rlimit_self(kind, soft, hard).map_err(sys_io_error)?;
        Ok(old)
    }

    /// 結合試験専用: 自プロセスのスレッド数（macOS の `tests/audit_sink_isolation.rs` が `/proc` の代わりに使う。
    /// `proc_pidinfo` の `pti_threadnum`）。数えられなければ `None`。
    #[cfg(all(target_os = "macos", feature = "exec-test-support"))]
    #[doc(hidden)]
    pub fn current_thread_count_for_test() -> Option<u64> {
        sys::current_thread_count()
    }

    /// テスト用: 主経路パス・代替経路・通知先を差し込む（呼び出しスレッドで直接実行）。
    #[cfg(test)]
    fn with_parts(path: PathBuf, fallback: FallbackFactory, notify: FailureNotifier) -> Self {
        Self {
            path,
            primary: Arc::new(default_primary_step),
            isolation: Isolation::InProcess,
            fallback,
            notify,
            undelivered: None,
        }
    }

    /// stderr へ出せなかった失敗通知を `notices` に積むようにする（SEC-4・REPAIR-4）。
    ///
    /// 渡した側が [`UndeliveredNotices::take`] で取り出して出す責任を持つ。`fork` した子の中の記録は、親の
    /// 置き場には届かない。
    #[must_use]
    pub fn with_undelivered_notices(mut self, notices: &UndeliveredNotices) -> Self {
        self.undelivered = Some(notices.clone());
        self
    }

    /// 両経路の失敗を 1 行で通知し、出せなければ置き場へ積む。
    fn notify_failure(&self, failure: &AuditWriteFailure, hard: Option<Instant>) {
        let Some(kept) = &self.undelivered else {
            (self.notify)(failure, hard);
            return;
        };
        if kept.after_fragment() {
            let mut line = Vec::new();
            if failure.write_json_line(&mut line).is_ok() {
                kept.push(&line, true);
            }
        } else if let Notice::Undelivered {
            line,
            after_fragment,
        } = (self.notify)(failure, hard)
        {
            kept.push(&line, after_fragment);
        }
    }

    /// 主経路の保存先へ、記録を 1 件も残さずに本番と同じ手順(open → 排他 flock → 書き込み → sync_data)で記録できるかを確かめる（起動前の記録経路の確認。SEC-4・REPAIR-5・#2027）。
    ///
    /// 隔離した子で [`AuditFileWriter::open`] と [`AuditFileWriter::probe_append`] を行い(別プロセスが flock を保持していれば拒否する)、時間切れは `PRIMARY_WRITE_TIMEOUT` で打ち切る。
    /// `@audit.log` がディレクトリ・symlink・権限不足などで開けなければ失敗を返す。代替経路（カーネル監査）は書かずに
    /// 確かめられないため対象外で、確かめられるのは主経路だけ（呼び出し元は失敗を起動拒否に使う）。
    /// 隔離の fork が `EAGAIN` なら、`Unavailable` に副原因 [`ErrorDetail::IsolationForkAgain`] を付ける（REPAIR-4）。
    pub fn probe_primary(&self) -> Result<(), TraitError> {
        let fail = |e: AuditWriteError| {
            with_primary_kind(
                crate::traits::ErrorCode::Unavailable,
                "the audit log cannot be opened for appending",
                Some(e.kind()),
            )
        };
        match self.isolation {
            #[cfg(test)]
            Isolation::InProcess => AuditFileWriter::open(&self.path)
                .and_then(|mut w| w.probe_append())
                .map_err(fail),
            Isolation::Process { timeout } => {
                let run = run_isolated(timeout, |_| {
                    match AuditFileWriter::open(&self.path).and_then(|mut w| w.probe_append()) {
                        Ok(()) => 0,
                        Err(e) => kind_to_exit(e.kind()),
                    }
                });
                primary_result(run.outcome).map_err(fail)
            }
        }
    }

    /// 主経路を 1 回試す。隔離した子の結果（終了コード・時間切れ・fork 不能）を主経路の失敗へ写す。
    fn write_primary(&self, record: &AuditRecord) -> Result<(), AuditWriteError> {
        self.write_primary_capped(record, None, None)
    }

    /// [`Self::write_primary`] の子の待ちを `cap`(あれば)へ絞り、kill 後の回収待ちも絶対期限 `hard`(あれば)を
    /// 超えないようにした版(REPAIR-5)。
    fn write_primary_capped(
        &self,
        record: &AuditRecord,
        cap: Option<Duration>,
        hard: Option<Instant>,
    ) -> Result<(), AuditWriteError> {
        match self.isolation {
            #[cfg(test)]
            Isolation::InProcess => (self.primary)(&self.path, record),
            Isolation::Process { timeout } => {
                let timeout = cap.map_or(timeout, |c| timeout.min(c));
                let run = run_isolated_until(timeout, hard, |_| {
                    match (self.primary)(&self.path, record) {
                        Ok(()) => 0,
                        Err(e) => kind_to_exit(e.kind()),
                    }
                });
                primary_result(run.outcome)
            }
        }
    }
}

impl fmt::Debug for FileAuditSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileAuditSink").finish_non_exhaustive()
    }
}

impl FileAuditSink {
    /// [`AuditSink::record`] と同じ処理で、両経路の失敗を構造化したまま返す（REPAIR-2・SEC-4・#4702）。
    /// 主経路・代替経路の失敗種別は `failure.primary().kind()`・`failure.fallback().kind()` で読める（文言を解析しない）。
    /// `AuditSink::record` はこれを集約コードの `TraitError` へ写すだけ。
    pub fn record_detailed(&self, record: &AuditRecord) -> Result<(), AuditWriteFailure> {
        let primary = match self.write_primary(record) {
            Ok(()) => return Ok(()),
            Err(primary) => primary,
        };
        // 主経路の失敗（open・時間切れ・隔離不能を含む）は代替経路へ回す。代替経路はストレージに触れない。
        let mut fallback = (self.fallback)();
        let failure = match fallback.record_fallback(record, &primary) {
            Ok(()) => return Ok(()),
            Err(fb) => AuditWriteFailure::new(primary, fb),
        };
        self.notify_failure(&failure, None);
        Err(failure)
    }
}

impl AuditSink for FileAuditSink {
    fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
        self.record_detailed(record)
            .map_err(|failure| both_failed_error(&failure))
    }

    /// 全段階(主経路の子の待ちと kill 後の回収待ち・代替経路の ACK 待ち・失敗通知)に同じ絶対期限を通す
    /// (REPAIR-5・SEC-4)。残り時間が無い段階は開始せず `Timeout` を返す。主経路の失敗で期限が尽きたときは
    /// 代替経路を試さず、置き場へ積む行の `fallback` を `kernel_audit_timeout`・`TIMEOUT` にする(入口で既に
    /// 期限切れなら主経路も試しておらず、行も積まない)。
    ///
    /// 回収待ちが期限を超える子は待たずに追跡へ回す(未回収として数え、後続の呼び出しで回収する)。
    /// 戻りは期限 + ポーリング間隔・スケジューリングの端数以内(代替経路の送信 `send` は非ブロッキング前提)。
    fn record_until(&self, record: &AuditRecord, deadline: Instant) -> Result<(), TraitError> {
        // 主経路の失敗が判明した後の期限切れでも、種別は `Timeout` の message に残す(SEC-4・REPAIR-4)。
        let timed_out = |primary: Option<AuditWriteErrorKind>| {
            with_primary_kind(
                crate::traits::ErrorCode::Timeout,
                "the audit record was not delivered within the deadline",
                primary,
            )
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timed_out(None));
        }
        let primary = match self.write_primary_capped(record, Some(remaining), Some(deadline)) {
            Ok(()) => return Ok(()),
            Err(primary) => primary,
        };
        if Instant::now() >= deadline {
            // 代替経路は試していない。行の `fallback` は期限切れ（`kernel_audit_timeout`）で表す。
            let untried = AuditWriteError::new(AuditWriteErrorKind::KernelAuditTimeout);
            let failure = AuditWriteFailure::new(primary, untried);
            self.notify_failure(&failure, Some(deadline));
            return Err(timed_out(Some(failure.primary().kind())));
        }
        let mut fallback = (self.fallback)();
        let failure = match fallback.record_fallback_until(record, &primary, deadline) {
            Ok(()) => return Ok(()),
            Err(fb) => AuditWriteFailure::new(primary, fb),
        };
        // 代替経路の待ちで期限が尽きていれば、通知は開始せず(置き場があれば積み)Timeout を返す。
        self.notify_failure(&failure, Some(deadline));
        if Instant::now() >= deadline {
            return Err(timed_out(Some(failure.primary().kind())));
        }
        Err(both_failed_error(&failure))
    }
}

/// 試験用の入口の `SysError` を型つきの [`std::io::Error`] へ写す（errno はそのまま、それ以外は `Unsupported`）。
#[cfg(all(target_os = "linux", feature = "exec-test-support"))]
fn sys_io_error(e: sys::SysError) -> std::io::Error {
    match e {
        sys::SysError::Os(errno) => std::io::Error::from_raw_os_error(errno),
        _ => std::io::Error::from(std::io::ErrorKind::Unsupported),
    }
}

/// 両経路失敗の戻り値。主経路が `isolation_fork_again` のときだけ、通知 1 行が出せない場合（`RLIMIT_NPROC` の到達で
/// 通知の子もスレッドも作れない等）でも種別が残るよう固定の語彙の種別名を文言に足す。それ以外の種別では文言を
/// 変えない（文言に依存する呼び出し元との互換。SEC-4・REPAIR-4）。機械で判別する呼び出し元は
/// [`FileAuditSink::record_detailed`] の構造化した値を使う。
fn both_failed_error(failure: &AuditWriteFailure) -> TraitError {
    with_primary_kind(
        failure.error_code(),
        failure.message(),
        Some(failure.primary().kind()),
    )
}

/// 主経路の失敗種別が `isolation_fork_again` のときだけ、副原因 [`ErrorDetail::IsolationForkAgain`] を付け、
/// `message` の末尾に `(primary: isolation_fork_again)` を足す（集約コードは変えない。SEC-4・REPAIR-2・REPAIR-4・
/// #4702）。期限切れの `Timeout` と、監査リレーの失敗応答（`control_relay`）も通る。
pub(crate) fn with_primary_kind(
    code: crate::traits::ErrorCode,
    message: &str,
    primary: Option<AuditWriteErrorKind>,
) -> TraitError {
    match primary {
        Some(kind @ AuditWriteErrorKind::IsolationForkAgain) => {
            TraitError::new(code, format!("{message} (primary: {})", kind.as_str()))
                .with_detail(ErrorDetail::IsolationForkAgain)
        }
        _ => TraitError::new(code, message),
    }
}
/// 本番の代替経路（Linux は NETLINK_AUDIT。非 Linux は持たず常に `Unsupported`。N-0・#2430）。
fn production_fallback() -> FallbackFactory {
    Arc::new(|| Box::new(KernelAuditFallback::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_log::{
        AuditDelivery, AuditEvent, AuditPid, AuditReason, AuditTimestamp, AuditWriteError,
        AuditWriteErrorKind, NoAuditFallback, record_mount_rejection,
    };
    use crate::traits::ErrorCode;
    use std::sync::Mutex;

    /// SEC-4・#2027: 保存先がディレクトリなら `probe_primary` は失敗し、通常ファイルなら記録を書かずに成功する。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec4_2027_probe_primary_fails_when_audit_log_is_a_directory() {
        // pid だけの名前を先に消さず、排他作成の `ScratchDir` の子を使う（#3434・REPAIR-12）。
        let (_scratch, dir) = crate::test_support::scratch_child("fc-probe", "d");
        std::fs::create_dir_all(dir.join("dirlog")).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            // 直接の親は group/other 書き込み不可でなければ拒否される（umask に依らず 0700 にする）。
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let noop: FailureNotifier = Arc::new(|_, _| Notice::Settled);
        let fb: FallbackFactory = Arc::new(|| Box::new(NoAuditFallback));
        let bad = FileAuditSink::with_parts(dir.join("dirlog"), Arc::clone(&fb), Arc::clone(&noop));
        assert_eq!(
            bad.probe_primary().unwrap_err().code(),
            ErrorCode::Unavailable
        );
        let ok = FileAuditSink::with_parts(dir.join("audit.log"), fb, noop);
        ok.probe_primary().unwrap();
        assert_eq!(std::fs::metadata(dir.join("audit.log")).unwrap().len(), 0);
    }

    fn sample() -> AuditRecord {
        AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 5)),
            AuditPid::new(4242).unwrap(),
            AuditEvent::ExecTarget {
                reason: AuditReason::new("exec_target_not_nested_pid1"),
            },
        )
    }

    struct Rec {
        calls: Arc<Mutex<Vec<AuditWriteErrorKind>>>,
        ok: bool,
    }

    impl AuditFallback for Rec {
        fn record_fallback(
            &mut self,
            _r: &AuditRecord,
            primary: &AuditWriteError,
        ) -> Result<(), AuditWriteError> {
            self.calls.lock().unwrap().push(primary.kind());
            if self.ok {
                Ok(())
            } else {
                Err(AuditWriteError::fallback_unavailable())
            }
        }
    }

    /// 存在しないパスを返すだけで FS には触れない（作成も削除もしない）ため、予測できる名前のままでよい
    /// （#3434・REPAIR-12）。
    fn missing_path() -> PathBuf {
        std::env::temp_dir()
            .join(format!("fandhe-auditsink-missing-{}", std::process::id()))
            .join("nodir")
            .join(AUDIT_LOG_FILE_NAME)
    }

    type Notes = Arc<Mutex<Vec<u8>>>;
    type Calls = Arc<Mutex<Vec<AuditWriteErrorKind>>>;

    fn sink_with(path: PathBuf, ok: bool) -> (FileAuditSink, Calls, Notes) {
        let calls: Calls = Arc::new(Mutex::new(Vec::new()));
        let notes: Notes = Arc::new(Mutex::new(Vec::new()));
        let c = calls.clone();
        let n = notes.clone();
        let sink = FileAuditSink::with_parts(
            path,
            Arc::new(move || {
                Box::new(Rec {
                    calls: c.clone(),
                    ok,
                })
            }),
            Arc::new(move |f, _| {
                let mut g = n.lock().unwrap();
                f.write_json_line(&mut *g).unwrap();
                Notice::Settled
            }),
        );
        (sink, calls, notes)
    }

    fn primary_kind() -> AuditWriteErrorKind {
        if cfg!(any(target_os = "linux", target_os = "macos")) {
            AuditWriteErrorKind::Open
        } else {
            AuditWriteErrorKind::Unsupported
        }
    }

    /// SEC-4・SUP-6・TASK-163: 主経路が失敗すると代替経路へ 1 回だけ回り、成功を返す。
    #[test]
    fn sec4_task163_primary_failure_goes_to_fallback() {
        let (sink, calls, notes) = sink_with(missing_path(), true);
        sink.record(&sample()).unwrap();
        assert_eq!(*calls.lock().unwrap(), vec![primary_kind()]);
        assert!(notes.lock().unwrap().is_empty());
    }

    /// SEC-4・SUP-6・TASK-163: 両経路失敗は固定スキーマ 1 行を通知し INTERNAL を返す。
    #[test]
    fn sec4_task163_both_fail_notifies_fixed_line_and_errors() {
        let (sink, _calls, notes) = sink_with(missing_path(), false);
        let e = sink.record(&sample()).unwrap_err();
        assert_eq!(e.code(), ErrorCode::Internal);
        let (p, pc) = if cfg!(any(target_os = "linux", target_os = "macos")) {
            ("open", "INTERNAL")
        } else {
            ("unsupported", "UNIMPLEMENTED")
        };
        // fork の EAGAIN 以外の種別では、文言へ種別を足さない。
        assert_eq!(
            e.message(),
            "audit record could not be persisted by primary or fallback path"
        );
        let expect = format!(
            "{{\"event\":\"audit_write_failure\",\"code\":\"INTERNAL\",\"primary\":\"{p}\",\"primary_code\":\"{pc}\",\"fallback\":\"fallback_unavailable\",\"fallback_code\":\"UNIMPLEMENTED\"}}\n"
        );
        assert_eq!(
            String::from_utf8(notes.lock().unwrap().clone()).unwrap(),
            expect
        );
    }

    /// SEC-4・#2430 の D2（N-0）: 非 Linux の本番の代替経路は持たず、主経路が失敗すれば記録できない（拒否は覆らない）。
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn sec4_4943_non_linux_production_fallback_is_absent() {
        let notes: Notes = Arc::new(Mutex::new(Vec::new()));
        let n = notes.clone();
        let sink = FileAuditSink::with_parts(
            missing_path(),
            production_fallback(),
            Arc::new(move |f, _| {
                f.write_json_line(&mut *n.lock().unwrap()).unwrap();
                Notice::Settled
            }),
        );
        let r = record_mount_rejection("denied", None, None, &sink);
        assert_eq!(r.error, "denied");
        assert!(matches!(
            r.delivery,
            AuditDelivery::SinkFailed(ref e) if e.code() == ErrorCode::Internal
        ));
        let note = String::from_utf8(notes.lock().unwrap().clone()).unwrap();
        assert!(
            note.contains("\"fallback\":\"unsupported\",\"fallback_code\":\"UNIMPLEMENTED\""),
            "{note}"
        );
    }

    /// SEC-4・SUP-6・TASK-163: 両経路失敗でも mount 拒否の判定は覆らない。
    #[test]
    fn sec4_task163_both_fail_keeps_rejection() {
        let f: FallbackFactory = Arc::new(|| Box::new(NoAuditFallback));
        let sink = FileAuditSink::with_parts(missing_path(), f, Arc::new(|_, _| Notice::Settled));
        let r = record_mount_rejection("denied", None, None, &sink);
        assert_eq!(r.error, "denied");
        assert!(matches!(
            r.delivery,
            AuditDelivery::SinkFailed(ref e) if e.code() == ErrorCode::Internal
        ));
    }

    #[cfg(target_os = "linux")]
    mod linux {
        use super::*;
        use crate::audit_log::encode_json_line;
        use crate::state_store::StateRoot;
        use std::os::unix::fs::symlink;

        fn fresh_dir(tag: &str) -> (crate::scratch_root::ScratchDir, PathBuf) {
            // pid だけの名前を先に消さず、排他作成の `ScratchDir` の子を使う（#3434・REPAIR-12）。
            crate::test_support::scratch_child(&format!("fandhe-auditsink-{tag}"), "d")
        }

        fn open_store(dir: &std::path::Path) -> FileStateStore {
            FileStateStore::open(StateRoot::from_override(dir.join("root")).unwrap()).unwrap()
        }

        /// SEC-4・SUP-6・TASK-163: 拒否 1 件がファイルへ 1 行記録される。
        #[test]
        fn sec4_task163_production_sink_writes_one_line() {
            let (_scratch, dir) = fresh_dir("one");
            let store = open_store(&dir);
            let (sink, _calls, _notes) = sink_with(store.root().join(AUDIT_LOG_FILE_NAME), false);
            sink.record(&sample()).unwrap();
            let text = std::fs::read_to_string(store.root().join(AUDIT_LOG_FILE_NAME)).unwrap();
            let expect = String::from_utf8(encode_json_line(&sample()).unwrap()).unwrap();
            assert_eq!(text, expect);
            assert_eq!(text.lines().count(), 1);
        }

        /// SEC-4・TASK-163: symlink の @audit.log は主経路で拒否され代替経路へ回る。
        #[test]
        fn sec4_task163_symlinked_log_goes_to_fallback() {
            let (_scratch, dir) = fresh_dir("sym");
            let store = open_store(&dir);
            let target = dir.join("target");
            std::fs::write(&target, b"").unwrap();
            symlink(&target, store.root().join(AUDIT_LOG_FILE_NAME)).unwrap();
            let (sink, calls, _n) = sink_with(store.root().join(AUDIT_LOG_FILE_NAME), true);
            sink.record(&sample()).unwrap();
            assert_eq!(*calls.lock().unwrap(), vec![AuditWriteErrorKind::Open]);
            assert_eq!(std::fs::read(&target).unwrap(), b"");
        }

        /// OCI-5: sink が @audit.log を作った後でも、ストアの再 open で @revision が保たれる。
        #[test]
        fn oci5_task163_audit_log_does_not_break_store_reopen() {
            let (_scratch, dir) = fresh_dir("reopen");
            let store = open_store(&dir);
            let (sink, _calls, _notes) = sink_with(store.root().join(AUDIT_LOG_FILE_NAME), false);
            sink.record(&sample()).unwrap();
            let rev = std::fs::read(store.root().join("@revision")).unwrap();
            let again = open_store(&dir);
            assert_eq!(std::fs::read(again.root().join("@revision")).unwrap(), rev);
        }
    }

    /// 書き込みが戻らない出力先（満杯パイプ相当）。
    struct Stuck(Arc<Mutex<mpsc::Receiver<()>>>);

    impl Write for Stuck {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            let _ = self.0.lock().map(|r| r.recv());
            Ok(0)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// REPAIR-5・SEC-4・TASK-163: 通知先が無期限に詰まっても `record` は上限時間内に拒否結果を返す。
    #[test]
    fn repair5_task163_stuck_notifier_does_not_block_record() {
        let (hold_tx, hold_rx) = mpsc::channel::<()>();
        let hold_rx = Arc::new(Mutex::new(hold_rx));
        let notify = notifier_to(
            move || Box::new(Stuck(Arc::clone(&hold_rx))),
            2,
            Duration::from_millis(50),
        );
        let f: FallbackFactory = Arc::new(|| Box::new(NoAuditFallback));
        let sink = FileAuditSink::with_parts(missing_path(), f, notify);
        let start = Instant::now();
        // キュー上限を超える回数を呼んでも、各呼び出しが有限時間で戻る。
        for _ in 0..6 {
            let e = sink.record(&sample()).unwrap_err();
            assert_eq!(e.code(), ErrorCode::Internal);
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        drop(hold_tx);
    }

    /// `record_until` の期限超過の許容差(macOS)。観測した超過は 372 ms(main の macOS run 42429536166)で、
    /// 結合試験 `audit_sink_isolation` の `UNTIL_SLACK`(macOS 1500 ms・超過 421 ms を観測)と値を揃える。
    #[cfg(target_os = "macos")]
    const STUCK_NOTIFY_SLACK: Duration = Duration::from_millis(1500);
    /// `record_until` の期限超過の許容差(Linux・Windows)。失敗の実績が無いため緩めない。
    #[cfg(not(target_os = "macos"))]
    const STUCK_NOTIFY_SLACK: Duration = Duration::from_millis(250);
    /// 試験の絶対期限。
    const STUCK_NOTIFY_BUDGET: Duration = Duration::from_millis(150);
    /// 通知の出し直しの待ち `wait`。期限へ絞られない退行ではこの値がそのまま超過になる。
    const STUCK_NOTIFY_RETRY_WAIT: Duration = Duration::from_secs(5);

    // 許容差が「期限へ絞られず wait を丸ごと待つ」退行より十分小さいことを固定する(検出力の保証)。
    const _: () = assert!(
        (STUCK_NOTIFY_BUDGET.as_millis() + STUCK_NOTIFY_SLACK.as_millis()) * 2
            < STUCK_NOTIFY_RETRY_WAIT.as_millis(),
        "slack must stay well below the unclamped retry wait"
    );

    /// REPAIR-5・SEC-4・REPAIR-12: 通知先が詰まり、代替経路も失敗しても、`record_until` は
    /// 渡された絶対期限 + 許容差以内に `Timeout` で戻る。
    ///
    /// 許容差の根拠: この経路で期限後に実装が持つ待ちは 0 である。主経路は存在しないパスで即失敗し、
    /// 代替経路は `NoAuditFallback` で即失敗し、通知は `recv_timeout` が期限の残りへ絞られ、ack が
    /// 来ないため join にも `wait_thread_released` にも進まない。超過は `recv_timeout` の起床遅れと
    /// 戻り後のスケジューリング遅れだけで、実装は上限を課せないため OS 別の値を置く
    /// (macOS 1500 ms、他 250 ms。観測は上の定数の doc)。検出したい退行は 5 秒の `wait` が期限へ
    /// 絞られないことで、上の const assert がこれを固定する。値の見直しは超過の分布(`overshoot_ms=` の行・#4548)で行う。
    #[test]
    fn repair5_sec4_record_until_returns_within_deadline_with_stuck_notifier() {
        let (hold_tx, hold_rx) = mpsc::channel::<()>();
        let hold_rx = Arc::new(Mutex::new(hold_rx));
        let notify = notifier_to(
            move || Box::new(Stuck(Arc::clone(&hold_rx))),
            2,
            STUCK_NOTIFY_RETRY_WAIT,
        );
        let f: FallbackFactory = Arc::new(|| Box::new(NoAuditFallback));
        let sink = FileAuditSink::with_parts(missing_path(), f, notify);
        let budget = STUCK_NOTIFY_BUDGET;
        let start = Instant::now();
        let e = sink.record_until(&sample(), start + budget).unwrap_err();
        let took = start.elapsed();
        // 失敗した回にも値が残るよう、照合の前に出す。
        eprintln!(
            "file_sink: record_until overshoot_ms={} slack_ms={}",
            took.saturating_sub(budget).as_millis(),
            STUCK_NOTIFY_SLACK.as_millis()
        );
        assert_eq!(e.code(), ErrorCode::Timeout);
        assert!(took >= budget, "{took:?}");
        assert!(
            took < budget + STUCK_NOTIFY_SLACK,
            "record_until overshoot too large: took={took:?} overshoot={:?} slack={STUCK_NOTIFY_SLACK:?}",
            took.saturating_sub(budget)
        );
        drop(hold_tx);
    }

    /// 書いた分を共有の出力へ足し、破棄のときに知らせる（通知のスレッドが書くか書かないかを決め終えた印）。
    struct Tail {
        out: Arc<Mutex<Vec<u8>>>,
        done: mpsc::Sender<()>,
    }

    impl Write for Tail {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.out.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Drop for Tail {
        fn drop(&mut self) {
            let _ = self.done.send(());
        }
    }

    /// ERR-1・REPAIR-5・#5225: 出力先の排他を取る段で止まったまま期限で切り離された通知のスレッドは、その後に
    /// 最終行が書かれてから排他を取れても書かない（通知が最終行より後に出ない）。
    #[test]
    fn err1_5225_abandoned_notice_is_not_written_after_the_final_line() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let (gate_tx, gate_rx) = mpsc::channel::<()>();
        let gate_rx = Mutex::new(gate_rx);
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let o = Arc::clone(&out);
        let emit = thread_line_emitter(
            move || {
                let _ = gate_rx.lock().unwrap().recv();
                Box::new(Tail {
                    out: Arc::clone(&o),
                    done: done_tx.clone(),
                })
            },
            1,
            Duration::from_millis(20),
        );
        // 門が閉じているので `wait` で必ず時間切れになって戻る。
        let notice = emit(b"notice\n".to_vec(), false, None);
        out.lock().unwrap().extend_from_slice(b"final\n");
        gate_tx.send(()).unwrap();
        done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the notify thread did not finish");
        assert_eq!(String::from_utf8_lossy(&out.lock().unwrap()), "final\n");
        assert_eq!(notice, missing(b"notice\n", false));
    }

    /// REPAIR-4・REPAIR-5・#6076: 空きのある出力先には、書き手が [`NOTIFY_WAIT`] を過ぎてから走り出しても 1 行を
    /// ちょうど 1 回出す。詰まった出力先では、書き始められない行を出せていない扱いで返す。
    #[cfg(feature = "plugin")]
    #[test]
    fn repair4_6076_late_writer_still_delivers_when_the_output_has_room() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let o = Arc::clone(&out);
        let late: NotifyOut = Arc::new(move || {
            // 実行の遅れの代わり。
            std::thread::sleep(NOTIFY_WAIT * 2);
            Box::new(Limited {
                out: Arc::clone(&o),
                limit: 9,
                flush_ok: true,
            })
        });
        let emit = bounded_line_emitter(late, true);
        assert_eq!(emit(b"ab\n".to_vec(), None), Notice::Settled);
        assert_eq!(String::from_utf8_lossy(&out.lock().unwrap()), "ab\n");

        // 門は `emit` が戻るまで開かないので、必ず期限切れになる。
        let (gate_tx, gate_rx) = mpsc::channel::<()>();
        let gate_rx = Mutex::new(gate_rx);
        let stuck: NotifyOut = Arc::new(move || {
            let _ = gate_rx.lock().unwrap().recv();
            Box::new(std::io::sink())
        });
        let emit = bounded_line_emitter(stuck, false);
        let started = Instant::now();
        assert_eq!(emit(b"ab\n".to_vec(), None), missing(b"ab\n", false));
        assert!(started.elapsed() < STDERR_LINE_WAIT);
        drop(gate_tx);
    }

    /// REPAIR-5・#6076: 空きのある fd は書ける、1 バイトも入らない fd は書けないと答える。
    #[cfg(all(feature = "plugin", any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn repair5_6076_poll_writable_tells_a_full_output_from_one_with_room() {
        use std::os::fd::AsFd as _;
        let (mut tx, _rx) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(sys::poll_writable(tx.as_fd()), Ok(true));
        tx.set_nonblocking(true).unwrap();
        for chunk in [&[b'x'; 4096][..], b"x"] {
            while tx.write(chunk).is_ok() {}
        }
        assert_eq!(sys::poll_writable(tx.as_fd()), Ok(false));
    }

    fn missing(line: &[u8], after_fragment: bool) -> Notice {
        Notice::Undelivered {
            line: line.to_vec(),
            after_fragment,
        }
    }

    /// `limit` バイトまで書いてから失敗する出力先。`flush_ok` が偽なら flush も失敗する。
    struct Limited {
        out: Arc<Mutex<Vec<u8>>>,
        limit: usize,
        flush_ok: bool,
    }

    impl Write for Limited {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.limit);
            if n == 0 {
                return Err(std::io::ErrorKind::StorageFull.into());
            }
            self.limit -= n;
            self.out.lock().unwrap().extend_from_slice(&buf[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            if self.flush_ok {
                return Ok(());
            }
            Err(std::io::ErrorKind::StorageFull.into())
        }
    }

    /// SEC-4・REPAIR-4・#4929: 書けた量ごとに、出せたか・断片が残ったかを返す。区切りの LF だけなら断片は残らず、
    /// flush の失敗は出せた扱いにしない。
    #[test]
    fn sec4_4929_emitter_reports_undelivered_lines_by_written_bytes() {
        // (断片の後か, 書ける量, flush の成否, 出力, 結果)
        let cases: [(bool, usize, bool, &str, Notice); 7] = [
            (false, 9, true, "ab\n", Notice::Settled),
            (true, 9, true, "\nab\n", Notice::Settled),
            (false, 0, true, "", missing(b"ab\n", false)),
            (false, 1, true, "a", missing(b"ab\n", true)),
            (true, 0, true, "", missing(b"ab\n", true)),
            (true, 1, true, "\n", missing(b"ab\n", false)),
            (false, 9, false, "ab\n", missing(b"ab\n", true)),
        ];
        for (after, limit, flush_ok, wrote, expect) in cases {
            let out = Arc::new(Mutex::new(Vec::new()));
            let o = Arc::clone(&out);
            let make = move || -> Box<dyn Write> {
                Box::new(Limited {
                    out: Arc::clone(&o),
                    limit,
                    flush_ok,
                })
            };
            let emit = thread_line_emitter(make, 1, Duration::from_secs(10));
            let got = emit(b"ab\n".to_vec(), after, None);
            let label = format!("after={after} limit={limit} flush_ok={flush_ok}");
            assert_eq!(got, expect, "{label}");
            assert_eq!(
                String::from_utf8_lossy(&out.lock().unwrap()),
                wrote,
                "{label}"
            );
        }
    }

    /// REPAIR-5・#4929: 出力先の生成が panic しても枠を返す。上限 1 で繰り返しても、次の行を出せる。
    #[test]
    fn repair5_4929_panicking_output_does_not_leak_the_slot() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        let make = move || -> Box<dyn Write> {
            if c.fetch_add(1, Ordering::SeqCst) < 3 {
                // panic フックを通さず標準エラーを汚さない。
                std::panic::resume_unwind(Box::new("no output"));
            }
            Box::new(std::io::sink())
        };
        let emit = thread_line_emitter(make, 1, Duration::from_secs(10));
        for _ in 0..3 {
            assert_eq!(emit(b"ab\n".to_vec(), false, None), missing(b"ab\n", false));
        }
        assert_eq!(emit(b"ab\n".to_vec(), false, None), Notice::Settled);
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    /// REPAIR-5・#4929: 書き始めた後に詰まった行は、二重に出さないため出せていない扱いにしない。枠が満杯・
    /// 期限切れの行は書き始めていないので返る。
    #[test]
    fn repair5_4929_stuck_line_is_settled_and_unstarted_lines_are_returned() {
        let (hold_tx, hold_rx) = mpsc::channel::<()>();
        let hold_rx = Arc::new(Mutex::new(hold_rx));
        let (started_tx, started_rx) = mpsc::channel::<()>();
        struct Started(mpsc::Sender<()>, Stuck);
        impl Write for Started {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let _ = self.0.send(());
                self.1.write(buf)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let make = move || -> Box<dyn Write> {
            Box::new(Started(started_tx.clone(), Stuck(Arc::clone(&hold_rx))))
        };
        let emit = thread_line_emitter(make, 1, Duration::from_secs(1));
        assert_eq!(emit(b"ab\n".to_vec(), false, None), Notice::Settled);
        started_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the line was not started");
        assert_eq!(emit(b"cd\n".to_vec(), true, None), missing(b"cd\n", true));
        drop(hold_tx);
        let emit = thread_line_emitter(|| Box::new(std::io::sink()), 1, Duration::from_secs(1));
        assert_eq!(
            emit(b"ef\n".to_vec(), false, Some(Instant::now())),
            missing(b"ef\n", false)
        );
    }

    /// REPAIR-4・REPAIR-5・#4929: 断片があれば先頭に LF を 1 つだけ付け、行数・バイト数の上限を超えた行は捨てる。
    #[test]
    fn repair4_4929_undelivered_notices_are_separated_and_bounded() {
        let kept = UndeliveredNotices::default();
        kept.push(b"a\n", false);
        kept.push(b"b\n", true);
        assert_eq!(kept.take(), b"\na\nb\n");
        assert!(!kept.after_fragment());
        assert_eq!(kept.take(), b"");

        for _ in 0..=MAX_UNDELIVERED_LINES {
            kept.push(b"a\n", false);
        }
        assert_eq!(kept.take(), b"a\n".repeat(64));
        kept.push(&vec![b'x'; MAX_UNDELIVERED_BYTES], false);
        kept.push(b"a\n", false);
        assert_eq!(kept.take().len(), 65_536);
    }

    /// SEC-4・REPAIR-4・#4929: 断片が残った後の失敗は直に出さずに積む（直に出すと断片と連結する）。
    #[test]
    fn sec4_4929_lines_after_a_fragment_are_kept_in_order() {
        let emitted = Arc::new(AtomicUsize::new(0));
        let e = Arc::clone(&emitted);
        let notify: FailureNotifier = Arc::new(move |_, _| {
            e.fetch_add(1, Ordering::SeqCst);
            missing(b"first\n", true)
        });
        let kept = UndeliveredNotices::default();
        let sink = FileAuditSink::with_parts(
            missing_path(),
            Arc::new(|| Box::new(NoAuditFallback)),
            notify,
        )
        .with_undelivered_notices(&kept);
        sink.record(&sample()).unwrap_err();
        sink.record(&sample()).unwrap_err();
        assert_eq!(emitted.load(Ordering::SeqCst), 1);
        let got = String::from_utf8(kept.take()).unwrap();
        let lines: Vec<&str> = got.lines().collect();
        assert_eq!(lines[..2], ["", "first"]);
        let second: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(second["event"], "audit_write_failure");
        assert_eq!(lines.len(), 3);
    }

    /// SEC-4・REPAIR-5・#4929: 主経路の失敗で期限が尽きたら代替経路を試さず、行の `fallback` を期限切れにして積む。
    #[test]
    fn sec4_4929_deadline_after_primary_keeps_a_line_without_trying_the_fallback() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        let kept = UndeliveredNotices::default();
        let mut sink = FileAuditSink::with_parts(
            missing_path(),
            Arc::new(move || {
                c.fetch_add(1, Ordering::SeqCst);
                Box::new(NoAuditFallback)
            }),
            isolated_notifier(Arc::new(|| Box::new(std::io::sink())), NOTIFY_WAIT),
        )
        .with_undelivered_notices(&kept);
        let deadline = Instant::now() + Duration::from_millis(200);
        sink.primary = Arc::new(move |_, _| {
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
            Err(AuditWriteError::new(
                AuditWriteErrorKind::IsolationForkAgain,
            ))
        });
        let e = sink.record_until(&sample(), deadline).unwrap_err();
        assert_eq!(e.code(), ErrorCode::Timeout);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let line: serde_json::Value = serde_json::from_slice(&kept.take()).unwrap();
        assert_eq!(
            line,
            serde_json::json!({
                "event": "audit_write_failure",
                "code": "INTERNAL",
                "primary": "isolation_fork_again",
                "primary_code": "UNAVAILABLE",
                "fallback": "kernel_audit_timeout",
                "fallback_code": "TIMEOUT",
            })
        );
    }

    /// SEC-4・REPAIR-4: 期限切れの `Timeout` も、主経路が fork の `EAGAIN` なら message に種別を残す。
    /// 主経路の失敗前(`None`)と他の種別は message に種別を足さない。
    #[test]
    fn sec4_4702_timeout_keeps_fork_again_kind() {
        let m = "the audit record was not delivered within the deadline";
        let got = |kind| {
            let e = with_primary_kind(ErrorCode::Timeout, m, kind);
            format!("{:?}:{}:{:?}", e.code(), e.message(), e.detail())
        };
        assert_eq!(
            got(Some(AuditWriteErrorKind::IsolationForkAgain)),
            format!("Timeout:{m} (primary: isolation_fork_again):Some(IsolationForkAgain)")
        );
        assert_eq!(
            got(Some(AuditWriteErrorKind::IsolationUnavailable)),
            format!("Timeout:{m}:None")
        );
        assert_eq!(got(None), format!("Timeout:{m}:None"));
    }

    /// 期限まで待ってから失敗する代替経路（`record_until` の入口からの期限切れの試験用）。呼ばれた回数を数える。
    struct SlowFallback(Arc<std::sync::atomic::AtomicUsize>);

    impl AuditFallback for SlowFallback {
        fn record_fallback(
            &mut self,
            _record: &AuditRecord,
            _primary: &AuditWriteError,
        ) -> Result<(), AuditWriteError> {
            Err(AuditWriteError::new(
                AuditWriteErrorKind::FallbackUnavailable,
            ))
        }

        fn record_fallback_until(
            &mut self,
            _record: &AuditRecord,
            _primary: &AuditWriteError,
            deadline: Instant,
        ) -> Result<(), AuditWriteError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
            Err(AuditWriteError::new(
                AuditWriteErrorKind::KernelAuditTimeout,
            ))
        }
    }

    /// SEC-4・REPAIR-4・REPAIR-12・#4702: `record_until` の入口から、主経路が fork の `EAGAIN` で失敗した後に代替経路の
    /// 待ちで期限が尽きると、`Timeout` のまま副原因 `IsolationForkAgain` と文言の種別が同じエラーに残る（通知は期限切れで
    /// 開始しない）。
    #[test]
    fn sec4_4702_record_until_timeout_after_fork_again_keeps_detail() {
        let notes: Notes = Arc::new(Mutex::new(Vec::new()));
        let n = notes.clone();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = calls.clone();
        let mut sink = FileAuditSink::with_parts(
            missing_path(),
            Arc::new(move || Box::new(SlowFallback(c.clone()))),
            Arc::new(move |f, hard| {
                if hard.is_some_and(|h| Instant::now() >= h) {
                    return Notice::Settled;
                }
                f.write_json_line(&mut *n.lock().unwrap()).unwrap();
                Notice::Settled
            }),
        );
        sink.primary = Arc::new(|_, _| {
            Err(AuditWriteError::new(
                AuditWriteErrorKind::IsolationForkAgain,
            ))
        });
        // 期限は主経路の直後に切れない長さにし、代替経路の待ちの中で切れたことを呼び出し回数で確かめる。
        let e = sink
            .record_until(&sample(), Instant::now() + Duration::from_secs(1))
            .unwrap_err();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            format!("{:?}:{}:{:?}", e.code(), e.message(), e.detail()),
            "Timeout:the audit record was not delivered within the deadline (primary: isolation_fork_again):Some(IsolationForkAgain)"
        );
        assert!(notes.lock().unwrap().is_empty());
    }

    /// 期限を見ずに待つ代替経路(既定の `record_fallback_until` は委譲のみ)を、期限切れ後は呼ばない。
    #[test]
    fn repair5_sec4_record_until_skips_fallback_and_notify_after_deadline() {
        let (sink, calls, notes) = sink_with(missing_path(), true);
        let e = sink
            .record_until(&sample(), Instant::now() - Duration::from_millis(1))
            .unwrap_err();
        assert_eq!(e.code(), ErrorCode::Timeout);
        assert!(calls.lock().unwrap().is_empty());
        assert!(notes.lock().unwrap().is_empty());
    }

    /// REPAIR-5・SEC-4・TASK-163: 隔離した子の終了コードと主経路の失敗種別が往復し、未知のコードは `Write`。
    #[test]
    fn repair5_task163_primary_kind_exit_code_roundtrip() {
        for kind in PRIMARY_KINDS {
            assert_eq!(exit_to_kind(kind_to_exit(kind)), kind);
        }
        assert_eq!(kind_to_exit(AuditWriteErrorKind::Open), 14);
        assert_eq!(exit_to_kind(255), AuditWriteErrorKind::Write);
        assert_eq!(exit_to_kind(2), AuditWriteErrorKind::Write);
        assert_eq!(
            kind_to_exit(AuditWriteErrorKind::IsolationTimeout),
            KIND_EXIT_BASE + 7
        );
    }

    /// SEC-4・REPAIR-4・REPAIR-5: 子で通知を出せたと確認できない結果はすべてスレッドで出し直し、
    /// 出せた（`Exited(0)`）・書き込みを始めた後に詰まった（開始の印がある `TimedOut`）ときだけ出し直さない。
    /// 子が書き込みを始めていれば改行を付けてから出す。
    #[test]
    fn sec4_1616_notify_retry_covers_every_undelivered_outcome() {
        use IsolatedOutcome as O;
        use NotifyRetry as R;
        let cases = [
            (O::Exited(0), true, R::Skip),
            (O::Exited(NOTIFY_WRITE_FAILED_EXIT), true, R::AfterNewline),
            (O::Exited(NOTIFY_WRITE_FAILED_EXIT), false, R::Line),
            (O::Exited(2), true, R::AfterNewline),
            (O::Exited(2), false, R::Line),
            (O::Exited(255), false, R::Line),
            (O::TimedOut, true, R::Skip),
            (O::TimedOut, false, R::Line),
            (O::MultiThreaded, false, R::Line),
            (O::Failed, false, R::Line),
            (O::Failed, true, R::AfterNewline),
            (O::ForkAgain, false, R::Line),
            (O::FdsNotClosed, false, R::Line),
            (O::TooManyUnreaped, false, R::Line),
        ];
        for (outcome, started, retry) in cases {
            let run = Isolated { outcome, started };
            assert_eq!(notify_retry(run), retry, "{run:?}");
        }
    }

    /// SEC-4・REPAIR-4・#1616: 結果 pipe の印（開始・結果）を解釈し、壊れた値から結果を作らない。
    #[test]
    fn sec4_1616_result_pipe_bytes_are_decoded_by_tag() {
        type Decoded = (bool, Option<i32>);
        let cases: [(&[u8], Decoded); 8] = [
            (b"", (false, None)),
            (b"S", (true, None)),
            (b"R\x00", (false, Some(0))),
            (b"SR\x01", (true, Some(1))),
            (&[RESULT_TAG, 3], (false, Some(3))),
            (b"R", (false, None)),
            (b"X R\x00", (false, None)),
            (b"SX", (true, None)),
        ];
        for (bytes, expect) in cases {
            assert_eq!(decode_result_bytes(bytes), expect, "{bytes:?}");
        }
    }

    /// SEC-4・REPAIR-3・REPAIR-5・#1616: 隔離した子の結果を主経路の失敗種別へ写す。fd を閉じられない子は
    /// fork 不能（`isolation_unavailable`）と別の `isolation_fds_not_closed`（`UNAVAILABLE`）になる。
    #[test]
    fn sec4_1616_primary_result_maps_each_outcome() {
        use IsolatedOutcome as O;
        assert_eq!(primary_result(O::Exited(0)), Ok(()));
        let kind = |o| primary_result(o).unwrap_err().kind();
        assert_eq!(kind(O::Exited(14)), AuditWriteErrorKind::Open);
        assert_eq!(kind(O::Exited(2)), AuditWriteErrorKind::Write);
        assert_eq!(kind(O::TimedOut), AuditWriteErrorKind::IsolationTimeout);
        assert_eq!(
            kind(O::MultiThreaded),
            AuditWriteErrorKind::IsolationUnavailable
        );
        assert_eq!(kind(O::Failed), AuditWriteErrorKind::IsolationUnavailable);
        assert_eq!(kind(O::ForkAgain), AuditWriteErrorKind::IsolationForkAgain);
        assert_eq!(
            kind(O::TooManyUnreaped),
            AuditWriteErrorKind::IsolationUnavailable
        );
        let fds = primary_result(O::FdsNotClosed).unwrap_err();
        assert_eq!(fds.kind(), AuditWriteErrorKind::IsolationFdsNotClosed);
        assert_eq!(fds.kind().as_str(), "isolation_fds_not_closed");
        assert_eq!(fds.error_code(), ErrorCode::Unavailable);
        assert_eq!(
            fds.message(),
            "isolated audit log writer could not close inherited file descriptors"
        );
    }

    /// SEC-4・REPAIR-12: fork の失敗は `EAGAIN` だけが `isolation_fork_again` になり、他の errno・非対応は
    /// `isolation_unavailable`（`UNAVAILABLE`）に写る。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sec4_4702_fork_error_outcome_splits_eagain() {
        use crate::sys::{EAGAIN, ECHILD, EINTR, SysError};
        let kind = |e: SysError| primary_result(fork_error_outcome(&e)).unwrap_err();
        let again = kind(SysError::Os(EAGAIN));
        assert_eq!(again.kind(), AuditWriteErrorKind::IsolationForkAgain);
        assert_eq!(again.kind().as_str(), "isolation_fork_again");
        assert_eq!(again.error_code(), ErrorCode::Unavailable);
        for other in [
            SysError::Os(ECHILD),
            SysError::Os(EINTR),
            SysError::Unsupported,
        ] {
            let err = kind(other);
            assert_eq!(err.kind().as_str(), "isolation_unavailable", "{err:?}");
            assert_eq!(err.error_code(), ErrorCode::Unavailable);
        }
    }

    /// REPAIR-5・#1616: 1 回の `record` の待ち時間の上限は、各経路の上限の合算（11.45 秒）。
    #[test]
    fn repair5_1616_record_wait_limit_is_the_sum_of_each_limit() {
        assert_eq!(RECORD_WAIT_LIMIT, Duration::from_millis(11_450));
    }

    /// REPAIR-5・TASK-163: `waitpid` の status は正常終了だけ終了コードに、シグナル死は `Failed`。
    #[test]
    fn repair5_task163_decode_status() {
        assert_eq!(decode_status(0), IsolatedOutcome::Exited(0));
        assert_eq!(decode_status(14 << 8), IsolatedOutcome::Exited(14));
        assert_eq!(decode_status(9), IsolatedOutcome::Failed);
    }

    /// REPAIR-5・SUP-6・TASK-163: 通知器は生成時にスレッドを起動せず（出力先も作らず）、通知のたびに短命スレッドを
    /// 起動して完了後に残さない（exec の fork 前単一スレッド要件の維持）。
    #[test]
    fn repair5_task163_notifier_spawns_lazily_and_leaves_no_thread() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let made = Arc::new(AtomicUsize::new(0));
        let m = made.clone();
        let notify = notifier_to(
            move || {
                m.fetch_add(1, Ordering::SeqCst);
                Box::new(std::io::sink())
            },
            2,
            Duration::from_secs(5),
        );
        assert_eq!(made.load(Ordering::SeqCst), 0);
        let f: FallbackFactory = Arc::new(|| Box::new(NoAuditFallback));
        let sink = FileAuditSink::with_parts(missing_path(), f, notify);
        for n in 1..=3 {
            sink.record(&sample()).unwrap_err();
            assert_eq!(made.load(Ordering::SeqCst), n);
        }
    }
}

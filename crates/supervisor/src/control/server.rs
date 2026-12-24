//! 制御チャネルのサーバ（Linux。SUP-1・SUP-9・SEC-1・REPAIR-2・REPAIR-5）。
//!
//! supervisor がコンテナの起動ハンドルを持っている間だけ、別スレッドで accept し、1 接続 1 要求を直列に処理する
//! （資源の使用量を固定に抑える）。要求は [`super::protocol`] の固定長 frame で、シグナルの送信は
//! [`super::target::SignalSlot`] を経て監視ループのスレッドが行う（ハンドルを持つスレッドだけが送る）。
//!
//! # 信頼境界と防御
//!
//! - accept の直後に `SO_PEERCRED` で接続元の uid を取り、実効 uid と違えば何も書かずに切断する
//!   （多層防御。ソケットは 0600・0700 の `<id>/` の中にあり、別 uid は通常 connect 自体ができない）。
//! - 要求（SignalRequest・StopRequest は 21 バイト、CancelRestartRequest は 16 バイト、ExecHandoverRequest は 20 バイトの固定長。
//!   ExecCgroupNotify〔kind 7〕は保持期限 8 バイト + 名前 1〜56 バイトの可変長で、ガードだけが読む）で、kind ごとの payload 長と
//!   一致しない・ヘッダの payload_len が上限（64）を超える場合は payload を読まずに拒否する。
//! - 読み取りは絶対期限（[`ServeConfig::read_deadline`]）、返信待ちは送信期限 + 猶予、書き込みは
//!   [`ServeConfig::write_timeout`] で打ち切る（REPAIR-5）。
//! - 拒否は固定語彙の構造化ログ（理由名のみ。入力値・uid・パス・errno は出さない）。応答は理由コードだけ。
//!   認証境界の拒否（別 uid・資格情報の取得失敗）は [`ControlObserver`] 経由で SEC-4 の `AuditSink` にも記録する。
//! - 各要求の成功・失敗とレイテンシは [`ControlObserver`] が集計して構造化ログに出す（REPAIR-4）。
//!
//! 1 接続 1 要求の例外:
//!
//! - ExitWatchRequest（kind 8。SUP-1・CRI-1・REPAIR-5）が成功した接続は、その複製を [`super::target::SignalSlot`] が預かり（スレッドを増やさない）、
//!   コンテナの終了・世代交代・保持期限で閉じる（= 購読者の起床）。
//!   期限切れと相手が閉じた購読は accept ループがその出来事で起きて整理する。
//! - ExecHandoverRequest が成功した接続は、`exec_guard` のガードスレッドが閉じずに預かり（accept ループは先へ進む）、
//!   2 つ目の要求（ExecCgroupNotify）と切断を監視する。ガードの数と待ちには上限がある（SUP-6・REPAIR-5）。
//! - AttachRequest（kind 9。SUP-4・SUP-7・REPAIR-2・SEC-1・CRI-6）は、入力の fd（stdin の書き込み端・tty では master の複製）と出力の tap の端を
//!   最大 3 本、`Response(Ok)` と同じ `sendmsg` に添えて返し、接続は閉じる（保持しない。`PausableServer::pause` の参加者もスレッドも増えない）。
//!   手順は 事前の照合（何も取り出さない）→ tap の購読 → 確定（ロックの下で再照合して取り出す。`stdin_once` は元の端を渡す）
//!   → 期限の確認 → 送信。送信に成功したら手元の fd を drop する（これが所有の移転）。
//!   `stdin_once` で送れなかったときは、同じ世代がまだ生きていれば端を戻す。
//!   残る問題: `sendmsg` が成功した直後にクライアントが期限切れで接続を閉じると、`stdin_once` の端は渡った後にカーネルが閉じる
//!   （コンテナは EOF を受ける）。絶対期限とクライアントの余裕で窓を小さくするが、なくせない。
//!
//! サーバスレッドは接続・停止の合図・預かった終了購読の出来事（終了・切断・期限）でだけ起きる。
//! 停止は、restart の再 launch の再構成でスレッドを止める必要が出たときの口である。

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use fandhe_container_core::audit_log::ControlPeerRejection;

use super::exec_guard::ExecGuardPool;
use super::log_control_event;
use super::observe::ControlObserver;
use super::protocol::{
    ATTACH_MAX_FDS, ATTACH_PAYLOAD_LEN, ATTACH_ROUND_TRIP_BUDGET, AttachRequestFrame,
    CANCEL_RESTART_PAYLOAD_LEN, CancelRestartRequestFrame, ControlReason,
    EXEC_HANDOVER_PAYLOAD_LEN, EXIT_WATCH_PAYLOAD_LEN, ExecHandoverRequestFrame,
    ExitWatchRequestFrame, FrameHeader, HEADER_LEN, MAX_SIGNAL_BUDGET, REOPEN_LOG_PAYLOAD_LEN,
    ReopenLogRequestFrame, RequestHeader, ResponseFrame, SIGNAL_REQUEST_PAYLOAD_LEN,
    SignalDeadline, SignalRequestFrame, encode_hello,
};
use super::target::{
    DEFAULT_MAX_EXIT_WATCHERS, ExitWatchHandle, SignalSlot, TakenInput, wait_reply,
};
use crate::logs::TapStreams;
use crate::sys::{POLL_GONE_MASK, POLL_IN, poll_revents};
use crate::wake::Waker;

/// 1 要求の種類（計測の操作名を分けるため。REPAIR-4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestOp {
    /// シグナル・stop・再起動の取り消し。kind を判別できない失敗（ヘッダの読み取り失敗など）も含む。
    Signal,
    /// exec 用 pidfd の受け渡し（kind 6。SUP-6）。kind 7 は別接続のガードが読むため数えない。
    Exec,
    /// 終了の購読（kind 8）。
    ExitWatch,
    /// Attach の fd の受け渡し（kind 9）。
    Attach,
    /// CRI ログの開き直し（kind 10）。
    ReopenLog,
}

/// 終了購読の接続を、整理（[`SignalSlot::prune_exit_watchers`]）が non-blocking の 1 バイト読み取りで調べられる形にする。
/// 購読者は Ack の後に何も送らない規約なので、読めたバイトは規約違反（落とす）、EOF は相手の切断、`WouldBlock` は生存。
struct WatchedConnection(Arc<UnixStream>);

impl ExitWatchHandle for WatchedConnection {
    fn is_dead(&mut self) -> bool {
        let mut byte = [0u8; 1];
        loop {
            return match (&*self.0).read(&mut byte) {
                Ok(_) => true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => true,
            };
        }
    }

    fn connection(&self) -> Option<Arc<UnixStream>> {
        Some(Arc::clone(&self.0))
    }
}

impl Drop for WatchedConnection {
    /// 待っている accept ループを起こし、持っている参照を手放させる（それで購読者に EOF が届く）。
    /// 書く側は閉じない（購読の `Response(Ok)` をまだ送っていないことがある）。
    fn drop(&mut self) {
        let _ = self.0.shutdown(Shutdown::Read);
    }
}

/// サーバの期限類。本番の既定は [`Default`]。試験は短い値へ差し替える。
#[derive(Debug, Clone, Copy)]
pub struct ServeConfig {
    /// 要求（ヘッダ + payload）を読み切る絶対期限（接続ごと）。
    pub read_deadline: Duration,
    /// 応答・Hello の書き込みの上限。
    pub write_timeout: Duration,
    /// 送信期限の後に、返信を待つ猶予。
    pub reply_grace: Duration,
    /// `accept` や待ちに失敗したときの再試行の間隔（接続・停止の合図・終了購読の出来事はこの間隔を待たない）。
    pub poll_interval: Duration,
}

impl Default for ServeConfig {
    fn default() -> Self {
        Self {
            read_deadline: Duration::from_secs(1),
            write_timeout: Duration::from_secs(1),
            reply_grace: Duration::from_millis(50),
            poll_interval: Duration::from_millis(100),
        }
    }
}

/// 接続相手の資格情報（`SO_PEERCRED`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    /// 相手のプロセス ID。
    pub pid: u32,
    /// 相手の uid。
    pub uid: u32,
    /// 相手の gid。
    pub gid: u32,
}

/// 接続元を受け入れてよいか（同じ uid だけ）。
pub fn peer_allowed(peer_uid: u32, expected_uid: u32) -> bool {
    peer_uid == expected_uid
}

/// 絶対期限までに `buf` を読み切る。読み取りごとに残り時間を `set_read_timeout` へ設定し直す。
pub(super) fn read_exact_until(
    stream: &mut UnixStream,
    buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(remaining))?;
        let Some(rest) = buf.get_mut(filled..) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        match stream.read(rest) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// 書き込みの失敗が相手の切断によるものか（`EPIPE`・`ECONNRESET`）。
fn peer_closed(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
    )
}

fn respond(stream: &mut UnixStream, reason: ControlReason) -> ControlReason {
    if reason != ControlReason::Ok {
        log_control_event("control_request_rejected", Some(reason.name()));
    }
    // 書き込めなくても（相手が閉じた・期限）処理は止めない。
    let _ = stream.write_all(&ResponseFrame { reason }.encode());
    reason
}

/// 1 接続を処理する（1 要求 1 応答で閉じる）。
///
/// 接続元の検証（`peer`）は呼び出し元（accept ループ）が `SO_PEERCRED` から作った値を渡す。別 uid 相当を
/// 試験から注入できるよう、資格情報は引数で受ける。別 uid は何も書かずに切断し、`observer` 経由で監査へ記録する。
/// 検証を通した接続は、結果とレイテンシを `observer` に集計する。
pub fn serve_connection(
    stream: UnixStream,
    peer: PeerCred,
    expected_uid: u32,
    slot: &SignalSlot,
    config: &ServeConfig,
    observer: &Arc<ControlObserver>,
) {
    serve_connection_with_guards(stream, peer, expected_uid, slot, config, observer, None);
}

/// [`serve_connection`] に、exec 子 cgroup の回収の見張り（`guards`）を足した版。`None` なら ExecHandoverRequest は
/// `ExecReclaimUnavailable` で断る（fail-closed。SUP-6）。
pub fn serve_connection_with_guards(
    stream: UnixStream,
    peer: PeerCred,
    expected_uid: u32,
    slot: &SignalSlot,
    config: &ServeConfig,
    observer: &Arc<ControlObserver>,
    guards: Option<&Arc<ExecGuardPool>>,
) {
    if !peer_allowed(peer.uid, expected_uid) {
        // 何も書かずに切断する（uid の値はログにも監査にも出さない）。
        observer.record_peer_rejection(ControlPeerRejection::PeerUidMismatch);
        return;
    }
    let started = Instant::now();
    // CRI ログの開き直しは専用スレッドが応答と計測まで行う（`None`。accept ループを止めない）。
    let Some((reason, op)) =
        handle_request(stream, peer.pid, slot, config, guards, observer, started)
    else {
        return;
    };
    let ok = reason == ControlReason::Ok;
    match op {
        RequestOp::ExitWatch => observer.record_exit_watch(ok, started.elapsed()),
        RequestOp::Attach => observer.record_attach(ok, started.elapsed()),
        RequestOp::ReopenLog => observer.record_reopen_log(ok, started.elapsed()),
        RequestOp::Exec => observer.record_exec(ok, started.elapsed()),
        RequestOp::Signal => observer.record_request(ok, started.elapsed()),
    }
}

/// 検証済みの接続の 1 要求を処理し、最終的な理由と要求の種類を返す
/// （`Ok` が成功。応答を書けなかった場合も処理結果を返す。種類は計測の操作名を分けるため）。
/// CRI ログの開き直し（kind 10）が受理されたときは専用スレッドへ接続ごと渡し、応答と計測はそのスレッドが行うので `None`。
/// 1 バイトも送らずに閉じた接続（probe）も計測しないので `None`。
fn handle_request(
    mut stream: UnixStream,
    peer_pid: u32,
    slot: &SignalSlot,
    config: &ServeConfig,
    guards: Option<&Arc<ExecGuardPool>>,
    observer: &Arc<ControlObserver>,
    started: Instant,
) -> Option<(ControlReason, RequestOp)> {
    if stream
        .set_write_timeout(Some(config.write_timeout))
        .is_err()
    {
        return Some((ControlReason::Internal, RequestOp::Signal));
    }
    // Hello の書き込みが相手の切断で失敗しても、先に 1 バイトも来ていないかを読んで確かめる（probe の判定）。
    let hello = stream.write_all(&encode_hello());
    if hello.as_ref().is_err_and(|e| !peer_closed(e)) {
        return Some((ControlReason::Internal, RequestOp::Signal));
    }
    let read_deadline = Instant::now() + config.read_deadline;

    let mut header = [0u8; HEADER_LEN];
    let (first, rest) = header.split_at_mut(1);
    match read_exact_until(&mut stream, first, read_deadline) {
        Ok(()) if hello.is_err() => return Some((ControlReason::Internal, RequestOp::Signal)),
        Ok(()) => {}
        // 1 バイトも送らずに閉じた接続は生存の確認（`client::probe_listener`。孤児の検知。SUP-8）。失敗に数えない。
        // Hello を読み残して閉じられると Linux の read は EOF でなく `ECONNRESET` を返すので、両方を probe とみなす。
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
            ) =>
        {
            log_control_event("control_probe", None);
            return None;
        }
        Err(_) => {
            return Some((
                respond(&mut stream, ControlReason::Malformed),
                RequestOp::Signal,
            ));
        }
    }
    if read_exact_until(&mut stream, rest, read_deadline).is_err() {
        return Some((
            respond(&mut stream, ControlReason::Malformed),
            RequestOp::Signal,
        ));
    }
    let kind = match FrameHeader::decode(&header).and_then(FrameHeader::expect_any_request) {
        Ok(RequestHeader::Signal(kind)) => kind,
        Ok(RequestHeader::CancelRestart) => {
            return Some((
                handle_cancel_restart(stream, slot, read_deadline),
                RequestOp::Signal,
            ));
        }
        Ok(RequestHeader::ExecHandover) => {
            return Some((
                handle_exec_handover(stream, peer_pid, slot, read_deadline, guards),
                RequestOp::Exec,
            ));
        }
        Ok(RequestHeader::ExitWatch) => {
            return Some((
                handle_exit_watch(stream, slot, read_deadline),
                RequestOp::ExitWatch,
            ));
        }
        Ok(RequestHeader::Attach) => {
            return Some((
                handle_attach(stream, slot, read_deadline),
                RequestOp::Attach,
            ));
        }
        Ok(RequestHeader::ReopenLog) => {
            return handle_reopen_log(stream, slot, read_deadline, observer, started)
                .map(|reason| (reason, RequestOp::ReopenLog));
        }
        Err(reason) => return Some((respond(&mut stream, reason), RequestOp::Signal)),
    };
    Some((
        handle_signal(stream, slot, config, read_deadline, kind),
        RequestOp::Signal,
    ))
}

/// SignalRequest・StopRequest の payload を読んで、監視スレッドへ送信を依頼し、結果を返す。
fn handle_signal(
    mut stream: UnixStream,
    slot: &SignalSlot,
    config: &ServeConfig,
    read_deadline: Instant,
    kind: super::protocol::RequestKind,
) -> ControlReason {
    let mut payload = [0u8; SIGNAL_REQUEST_PAYLOAD_LEN];
    if read_exact_until(&mut stream, &mut payload, read_deadline).is_err() {
        return respond(&mut stream, ControlReason::Malformed);
    }
    let request = match SignalRequestFrame::decode_payload(kind, &payload) {
        Ok(r) => r,
        Err(reason) => return respond(&mut stream, reason),
    };

    let deadline = match absolute_deadline(request.deadline) {
        Ok(d) => d,
        Err(reason) => return respond(&mut stream, reason),
    };
    let reason = match slot.submit(request.kind, request.pid, request.signal, deadline) {
        Ok(rx) => wait_reply(&rx, deadline, config.reply_grace),
        Err(reason) => reason,
    };
    respond(&mut stream, reason)
}

/// ExitWatchRequest（kind 8）の payload を読んで、接続の複製を `slot` に預けてから `Response(Ok)` を返す
/// （SUP-1・CRI-1・REPAIR-5）。
///
/// 預けるのを応答より先にする: 書き込みの前に終了が観測されても、預けた複製は `mark_exited` で閉じられ、購読者は
/// Ok の後に EOF を受けて起床する（取りこぼさない）。接続は non-blocking にする（複製と元は同じファイル記述を共有し、
/// 整理の 1 バイト読み取りが待たないため。9 バイトの応答は空の送信バッファへ書くので詰まらない）。
/// 拒否では複製を drop し、元の接続で理由コードだけを返す。ロックの下では I/O をしない（`watch_exit` は判定と保管だけ）。
fn handle_exit_watch(
    mut stream: UnixStream,
    slot: &SignalSlot,
    read_deadline: Instant,
) -> ControlReason {
    let mut payload = [0u8; EXIT_WATCH_PAYLOAD_LEN];
    if read_exact_until(&mut stream, &mut payload, read_deadline).is_err() {
        return respond(&mut stream, ControlReason::Malformed);
    }
    let request = match ExitWatchRequestFrame::decode_payload(&payload) {
        Ok(r) => r,
        Err(reason) => return respond(&mut stream, reason),
    };
    if stream.set_nonblocking(true).is_err() {
        return respond(&mut stream, ControlReason::Internal);
    }
    let Ok(held) = stream.try_clone() else {
        return respond(&mut stream, ControlReason::Internal);
    };
    let reason = slot.watch_exit(
        request.pid,
        Box::new(WatchedConnection(Arc::new(held))),
        request.hold(),
    );
    respond(&mut stream, reason)
}

/// CancelRestartRequest（kind 5）の payload を読んで、保留中の再起動の取り消しを `slot` に依頼する（SUP-9）。
/// 受け箱を経由せず、スロットの状態をその場で判定する（資源は固定。シグナルは送らない）。
fn handle_cancel_restart(
    mut stream: UnixStream,
    slot: &SignalSlot,
    read_deadline: Instant,
) -> ControlReason {
    let mut payload = [0u8; CANCEL_RESTART_PAYLOAD_LEN];
    if read_exact_until(&mut stream, &mut payload, read_deadline).is_err() {
        return respond(&mut stream, ControlReason::Malformed);
    }
    let request = match CancelRestartRequestFrame::decode_payload(&payload) {
        Ok(r) => r,
        Err(reason) => return respond(&mut stream, reason),
    };
    let deadline = match absolute_deadline(request.deadline) {
        Ok(d) => d,
        Err(reason) => return respond(&mut stream, reason),
    };
    let reason = slot.cancel_pending_restart(deadline);
    respond(&mut stream, reason)
}

/// ExecHandoverRequest（kind 6）の payload を読んで、起動時 pidfd の複製を `SCM_RIGHTS` で返す（SUP-6・SEC-1）。
///
/// uid の照合は `serve_connection` が済ませている。スロットの状態判定は [`SignalSlot::handover_pidfd`]（受け箱は経由せず、
/// シグナルも送らない）。成功は `Response(Ok)` と pidfd 1 本を 1 回の `sendmsg` で送り、拒否は fd なしの通常の応答。
/// 成功は `serve_connection_with_guards` の `record_exec`（`control_request` の `op=control_exec`）が構造化ログに 1 行
/// 出すので、監査は足さない（分離違反の試行ではない。SEC-4）。スロットの複製は close-on-exec で、`Active` の間だけ持つ。
/// `Active` の間に作る子は exec を経るか fd 3 以上を閉じる（複製を継承させない。SUP-6）。
fn handle_exec_handover(
    mut stream: UnixStream,
    peer_pid: u32,
    slot: &SignalSlot,
    read_deadline: Instant,
    guards: Option<&Arc<ExecGuardPool>>,
) -> ControlReason {
    let mut payload = [0u8; EXEC_HANDOVER_PAYLOAD_LEN];
    if read_exact_until(&mut stream, &mut payload, read_deadline).is_err() {
        return respond(&mut stream, ControlReason::Malformed);
    }
    let request = match ExecHandoverRequestFrame::decode_payload(&payload) {
        Ok(r) => r,
        Err(reason) => return respond(&mut stream, reason),
    };
    let deadline = match absolute_deadline(request.deadline) {
        Ok(d) => d,
        Err(reason) => return respond(&mut stream, reason),
    };
    // 回収役が結線されていない supervisor は pidfd を渡さない（子孫を回収できない exec を許さない。fail-closed）。
    let Some(guards) = guards else {
        return respond(&mut stream, ControlReason::ExecReclaimUnavailable);
    };
    let pidfd = match slot.handover_pidfd(request.pid) {
        Ok(fd) => fd,
        Err(reason) => return respond(&mut stream, reason),
    };
    // ガードの枠とスレッドは pidfd を渡す前に確保する（上限超過・生成失敗なら fd を渡さず断る）。
    let guard = match guards.reserve() {
        Ok(g) => g,
        Err(reason) => return respond(&mut stream, reason),
    };
    // 期限を過ぎていたら fd を渡さない（クライアントはもう Timeout を返している。REPAIR-5）。
    if Instant::now() >= deadline {
        return respond(&mut stream, ControlReason::Timeout);
    }
    let reason = respond_with_fd(&mut stream, pidfd.as_fd(), deadline);
    if reason == ControlReason::Ok {
        // 接続を閉じずにガードへ預ける。以後の通知・切断の監視は専用スレッドが行い、accept ループは先へ進む。
        guard.start(stream, peer_pid);
    }
    reason
}

/// ReopenLogRequest（kind 10）の payload を読んで、稼働中のコンテナの CRI ログを開き直させる（CRI-2・SUP-7・REPAIR-5・#4652）。
///
/// 稼働中でなければ（`NoHandle`・`ContainerExited`）sink に触れず断る。枠は同時に 1 件（使用中は `Busy`）。
/// 受理したら接続ごと専用スレッドへ渡して `None` を返す（accept ループはログのファイルシステムの停止に巻き込まれない。
/// スレッドは応答と計測まで行い、枠を空けて終わる。止まったファイルシステムの上の `open` は中断できないため、スレッドは
/// 復旧まで残りうるが、枠が 1 つなので増えない）。cri-api の契約は「稼働中でなければ、新しいファイルを作って nil を返すか、
/// エラーを返す（エラーを返すときだけ作ってはならない）」。ファイルを確定する時点（スロットのロックの下）で、期限と世代がまだ稼働中であることを
/// sink が再確認し（[`crate::logs::LogSink::reopen`]）、終了の後は確定の関門が拒否する（[`SignalSlot::begin_reopen`]）。
/// 期限を過ぎた要求は何も作らず何も差し替えない。sink の失敗は理由コードへ写し（文言は反射しない）、既存の書き込み先は変わらない。
fn handle_reopen_log(
    mut stream: UnixStream,
    slot: &SignalSlot,
    read_deadline: Instant,
    observer: &Arc<ControlObserver>,
    started: Instant,
) -> Option<ControlReason> {
    let mut payload = [0u8; REOPEN_LOG_PAYLOAD_LEN];
    if read_exact_until(&mut stream, &mut payload, read_deadline).is_err() {
        return Some(respond(&mut stream, ControlReason::Malformed));
    }
    let request = match ReopenLogRequestFrame::decode_payload(&payload) {
        Ok(r) => r,
        Err(reason) => return Some(respond(&mut stream, reason)),
    };
    let deadline = match absolute_deadline(request.deadline) {
        Ok(d) => d,
        Err(reason) => return Some(respond(&mut stream, reason)),
    };
    let permit = match slot.begin_reopen() {
        Ok(p) => p,
        Err(reason) => return Some(respond(&mut stream, reason)),
    };
    let Some(hub) = slot.output_capture() else {
        return Some(respond(&mut stream, ControlReason::NoCriLog));
    };
    if Instant::now() >= deadline {
        return Some(respond(&mut stream, ControlReason::Timeout));
    }
    let observer = Arc::clone(observer);
    // スレッドの生成に失敗するとクロージャごと stream が落ちるため、生成の前に複製を持ち、失敗はその複製で `Internal` と
    // 答える（期限まで待たせない）。複製が作れなければ開き直しを始めずに `Internal` と答える。
    let mut fallback = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => {
            log_control_event("control_reopen_log_clone_failed", None);
            return Some(respond(&mut stream, ControlReason::Internal));
        }
    };
    let spawned = std::thread::Builder::new()
        .name("control-reopen-log".to_owned())
        .spawn(move || {
            // 確定の直前（スロットのロックを取った後）に要求元の切断を見る（RPC の取り消しで要求元が接続を閉じていたら
            // 確定しない。待ちの無い poll 1 回で、関門の中で待たない）。ロックの前に見ると、見てから確定するまでの
            // 間の切断を取りこぼす。確定点を通った後の取り消しは閉じられない（docs の「ReopenContainerLog との関係」）。
            let result = hub.reopen_log(deadline, &|f| {
                permit.commit_unless(&|| requester_gone(&stream), f)
            });
            // 退役した旧 writer は応答の後に閉じる（close(2) を応答の経路に載せない）。
            let mut retired = None;
            let reason = match result {
                Ok(old) => {
                    retired = Some(old);
                    ControlReason::Ok
                }
                // 終了後に枠を持ったまま拒否されたときは、ファイルを残さず「稼働中でない」と答える
                // （確定の関門が拒否した世代は戻らない。確定した場合は上の `Ok`）。
                Err(_) if !permit.commit(&mut || {}) => ControlReason::ContainerExited,
                Err(e) => reopen_failure(&e),
            };
            respond(&mut stream, reason);
            observer.record_reopen_log(reason == ControlReason::Ok, started.elapsed());
            // 枠は旧 fd を閉じ終えてから外す（close(2) が止まっても止まるスレッドは 1 本に限られ、次の開き直しは `Busy`）。
            drop(retired);
            drop(permit);
        });
    match spawned {
        Ok(_) => None,
        Err(_) => {
            log_control_event("control_reopen_log_spawn_failed", None);
            Some(respond(&mut fallback, ControlReason::Internal))
        }
    }
}

/// 要求元が接続を閉じた（`POLLRDHUP` / `POLLHUP` / `POLLERR`）か。poll の失敗も切断として扱う（確定しない側へ倒す。
/// `poll_revents_now` の doc の「失敗したら取り消さない側」とは逆向きで、ここでは確定しないことが fail-closed）。
fn requester_gone(stream: &UnixStream) -> bool {
    use std::os::fd::AsFd as _;
    match crate::sys::poll_revents_now(stream.as_fd(), crate::sys::POLL_RDHUP) {
        Ok(rev) => rev & (crate::sys::POLL_RDHUP | crate::sys::POLL_GONE_MASK) != 0,
        Err(_) => true,
    }
}

/// sink の開き直しの失敗を理由コードへ写す。`Unimplemented` は CRI ログが無い構成（`LogSink::reopen` の既定）。
/// `O_TMPFILE` 非対応（#4924）は固定文言で見分け、一時的な拒否と分けて `LogReopenUnsupported` にする（REPAIR-4）。
fn reopen_failure(e: &fandhe_container_core::traits::TraitError) -> ControlReason {
    use fandhe_container_core::traits::ErrorCode;
    if e.code() == ErrorCode::FailedPrecondition
        && e.message() == crate::logs::cri::TMPFILE_UNSUPPORTED_MESSAGE
    {
        return ControlReason::LogReopenUnsupported;
    }
    match e.code() {
        ErrorCode::Unimplemented => ControlReason::NoCriLog,
        ErrorCode::Timeout => ControlReason::Timeout,
        ErrorCode::FailedPrecondition | ErrorCode::InvalidArgument => {
            ControlReason::LogReopenRefused
        }
        _ => ControlReason::LogReopenFailed,
    }
}

/// tap の購読の失敗を理由コードへ写す（理由の文言は反射しない）。
fn subscribe_failure(code: fandhe_container_core::traits::ErrorCode) -> ControlReason {
    use fandhe_container_core::traits::ErrorCode;
    match code {
        ErrorCode::FailedPrecondition => ControlReason::NoHandle,
        ErrorCode::ResourceExhausted => ControlReason::Busy,
        ErrorCode::InvalidArgument => ControlReason::Malformed,
        _ => ControlReason::Internal,
    }
}

/// AttachRequest（kind 9）の payload を読んで、入力の fd と出力の tap の端を `SCM_RIGHTS` で返す
/// （SUP-4・SUP-7・REPAIR-2・SEC-1・CRI-6）。手順の順序はモジュール doc のとおり（守ること）。
///
/// 拒否の応答に fd は添えない。成功は `Response(Ok)` と fd を 1 回の `sendmsg` で送り、手元の fd を drop する
/// （所有の移転）。fd の並びは「入力 → stdout の tap → stderr の tap」のうち mask で指定したものだけ。
fn handle_attach(
    mut stream: UnixStream,
    slot: &SignalSlot,
    read_deadline: Instant,
) -> ControlReason {
    let mut payload = [0u8; ATTACH_PAYLOAD_LEN];
    if read_exact_until(&mut stream, &mut payload, read_deadline).is_err() {
        return respond(&mut stream, ControlReason::Malformed);
    }
    let request = match AttachRequestFrame::decode_payload(&payload) {
        Ok(r) => r,
        Err(reason) => return respond(&mut stream, reason),
    };
    // 残りが 5 秒を超える期限は断る（無制限に長い期限を受けない。REPAIR-5）。
    let deadline = match absolute_deadline_within(request.deadline, ATTACH_ROUND_TRIP_BUDGET) {
        Ok(d) => d,
        Err(reason) => return respond(&mut stream, reason),
    };
    let (mask, tty) = (request.mask(), request.tty());

    // 2. 事前の照合（何も取り出さない）。
    if let Err(reason) = slot.check_attach(request.pid, tty, mask.stdin()) {
        return respond(&mut stream, reason);
    }
    // 3. tap の購読（スロットのロックの外）。後の段で失敗したら購読は drop で閉じる（tap が相手の切断として片付ける）。
    let subscription = if mask.stdout() || mask.stderr() {
        let Some(hub) = slot.output_capture() else {
            return respond(&mut stream, ControlReason::NoHandle);
        };
        match hub.subscribe_output(TapStreams {
            stdout: mask.stdout(),
            stderr: mask.stderr(),
        }) {
            Ok(sub) => Some(sub),
            Err(e) => return respond(&mut stream, subscribe_failure(e.code())),
        }
    } else {
        None
    };
    // 4. 確定（ロックの下で再照合して取り出す。間に世代が変わっていれば断る）。
    let taken = match slot.take_attach_input(request.pid, tty, mask.stdin()) {
        Ok(t) => t,
        Err(reason) => return respond(&mut stream, reason),
    };
    let generation = taken.generation;
    let input = taken.input;
    let (tap_out, tap_err) = subscription.map_or((None, None), |s| s.into_parts());

    // 5・6. 期限の確認と送信。fd の借用はこの区間の中だけ。
    let (reason, fds_delivered) = (|| {
        if Instant::now() >= deadline {
            return (respond(&mut stream, ControlReason::Timeout), false);
        }
        let mut fds: Vec<BorrowedFd<'_>> = Vec::with_capacity(ATTACH_MAX_FDS);
        if let Some(input) = &input {
            fds.push(input.as_fd());
        }
        if let Some(out) = &tap_out {
            fds.push(out.as_fd());
        }
        if let Some(err) = &tap_err {
            fds.push(err.as_fd());
        }
        if fds.len() != mask.fd_count() {
            return (respond(&mut stream, ControlReason::Internal), false);
        }
        respond_with_fds(&mut stream, &fds, deadline)
    })();
    // 送れなかった `stdin_once` の端は、同じ世代がまだ生きていれば戻す（失敗した attach がコンテナの stdin を
    // 閉じない）。fd が相手へ届いた後の失敗は、端が相手にあるので戻さない。
    if reason != ControlReason::Ok
        && !fds_delivered
        && let Some(TakenInput::Once(stdin)) = input
    {
        slot.restore_stdin_once(generation, stdin);
    }
    reason
}

/// `EINTR` のときだけ、期限内なら再試行して `send_with_fds` を呼ぶ。期限切れは `TimedOut`。
fn send_with_fds_until(
    stream: &UnixStream,
    frame: &[u8],
    fds: &[BorrowedFd<'_>],
    deadline: Instant,
) -> io::Result<usize> {
    loop {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match crate::sys::send_with_fds(stream.as_fd(), frame, fds) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

/// `Response(Ok)` に `fd` を 1 本添えて送る。送れなかったら（相手が閉じた・期限）`Internal` を返す
/// （fd は添付されていない、または相手が受け取り済みで、こちらに残る資源は無い）。
fn respond_with_fd(
    stream: &mut UnixStream,
    fd: BorrowedFd<'_>,
    deadline: Instant,
) -> ControlReason {
    respond_with_fds(stream, &[fd], deadline).0
}

/// `Response(Ok)` に `fds`（最大 [`ATTACH_MAX_FDS`] 本）を添えて 1 回の `sendmsg` で送る。戻り値の 2 つ目は、
/// fd がカーネルに受理され相手へ届く状態になったか（真なら失敗しても fd は相手のもので、呼び出し側は戻さない）。
fn respond_with_fds(
    stream: &mut UnixStream,
    fds: &[BorrowedFd<'_>],
    deadline: Instant,
) -> (ControlReason, bool) {
    let frame = ResponseFrame {
        reason: ControlReason::Ok,
    }
    .encode();
    // `EINTR` は sys が返すので、再試行のたびに絶対期限を確かめる（割り込みが続いても期限を超えない。REPAIR-5）。
    let sent = match send_with_fds_until(stream, &frame, fds, deadline) {
        Ok(n) => n,
        Err(_) => {
            log_control_event(
                "control_request_rejected",
                Some(ControlReason::Internal.name()),
            );
            return (ControlReason::Internal, false);
        }
    };
    // ストリームの短い書き込み: fd は最初のバイトに付いて届いているので、残りは通常の書き込みで送る。
    if let Some(rest) = frame.get(sent..)
        && !rest.is_empty()
        && stream.write_all(rest).is_err()
    {
        return (ControlReason::Internal, true);
    }
    (ControlReason::Ok, true)
}

/// 要求が載せた絶対期限（`CLOCK_MONOTONIC`）を、サーバ側の `Instant` に写す。
///
/// 受信までの遅れの分だけ残りが縮むので、サーバ側の遅延でクライアントの期限より後ろへずれない（REPAIR-5）。
/// `Instant` を先に取ってから単調時計を読む順序にして、2 回の読み取りの間にスレッドが止まっても期限が延びず
/// 早まる側にずれるようにする。
fn absolute_deadline(deadline: SignalDeadline) -> Result<Instant, ControlReason> {
    absolute_deadline_within(deadline, MAX_SIGNAL_BUDGET)
}

/// [`absolute_deadline`] の残りの上限を `max` に替えたもの（AttachRequest は 5 秒。REPAIR-5）。
fn absolute_deadline_within(
    deadline: SignalDeadline,
    max: Duration,
) -> Result<Instant, ControlReason> {
    let base = Instant::now();
    let now_ns = crate::sys::monotonic_now_ns().map_err(|_| ControlReason::Internal)?;
    let remaining = deadline.remaining_within(now_ns, max)?;
    Ok(base + remaining)
}

/// accept ループのスレッドとその停止の口。`Drop` で停止を要求して期限つきで join する。
pub struct ControlServer {
    stop: Arc<Waker>,
    done: std::sync::mpsc::Receiver<()>,
    handle: Option<JoinHandle<()>>,
}

/// 再 launch の `pause` が exec のガードの停止に確保する予算の上限（回収の待ち 2 秒 + 余裕。REPAIR-5）。
pub const GUARD_STOP_BUDGET: Duration = Duration::from_secs(3);

/// スレッドの停止を待つ上限（超えたら切り離す。REPAIR-5）。
const JOIN_TIMEOUT: Duration = Duration::from_secs(1);

impl ControlServer {
    /// accept ループのスレッドを起動する。`listener` は non-blocking であること。
    ///
    /// exec 子 cgroup の回収役を持たない構成で、ExecHandoverRequest は `ExecReclaimUnavailable` で断る（fail-closed。
    /// 子孫を回収できない exec に pidfd を渡さない）。回収役つきは [`Self::spawn_with_exec_guard`]。
    pub fn spawn(
        listener: UnixListener,
        slot: SignalSlot,
        expected_uid: u32,
        config: ServeConfig,
        observer: Arc<ControlObserver>,
    ) -> io::Result<Self> {
        Self::spawn_with_exec_guard(listener, slot, expected_uid, config, observer, None)
    }

    /// [`Self::spawn`] に、exec 子 cgroup の回収の見張り（`guards`）を足した版（SUP-6・REPAIR-5）。
    pub fn spawn_with_exec_guard(
        listener: UnixListener,
        slot: SignalSlot,
        expected_uid: u32,
        config: ServeConfig,
        observer: Arc<ControlObserver>,
        guards: Option<Arc<ExecGuardPool>>,
    ) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        let stop = Arc::new(Waker::new()?);
        let (done_tx, done) = channel();
        let thread_stop = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("control-channel".to_owned())
            .spawn(move || {
                accept_loop(
                    &listener,
                    &slot,
                    expected_uid,
                    &config,
                    &thread_stop,
                    &observer,
                    guards.as_ref(),
                );
                let _ = done_tx.send(());
            })?;
        Ok(Self {
            stop,
            done,
            handle: Some(handle),
        })
    }

    /// 停止を要求し、期限つきで終了を待つ。
    pub fn shutdown(&mut self) {
        self.stop.wake();
        let Some(handle) = self.handle.take() else {
            return;
        };
        match self.done.recv_timeout(JOIN_TIMEOUT) {
            // スレッドは done を送った直後に終わる。
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                let _ = handle.join();
            }
            // 期限内に止まらなければ切り離す（プロセス終了まで残り得る）。
            Err(RecvTimeoutError::Timeout) => {
                log_control_event("control_server_detached", None);
            }
        }
    }
}

impl ControlServer {
    /// 停止を要求し、`timeout` 内にスレッドが終わったことを確かめて join する（[`Self::shutdown`] と違い、
    /// 止まらなければ `false` を返して切り離さない。呼び出し側は再 launch をしない。REPAIR-5）。
    fn stop_confirmed(&mut self, timeout: Duration) -> bool {
        self.stop.wake();
        let Some(handle) = self.handle.take() else {
            return true;
        };
        match self.done.recv_timeout(timeout) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                let _ = handle.join();
                true
            }
            Err(RecvTimeoutError::Timeout) => {
                self.handle = Some(handle);
                false
            }
        }
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// 再 launch の間だけ accept ループを止められる制御チャネルのサーバ（SUP-3・CORE-1・SUP-1）。
///
/// restart の再 launch は core の本番 launcher が単一スレッド（`Threads: 1`）を要求するため、`control-channel` スレッドを
/// [`Self::pause`] で止めて launch し、[`Self::resume`] で作り直す。listener は pause の間も bind したまま保持し、
/// close・unlink・rebind をしない（パスの差し替えの窓を作らない）。pause の間に届いた接続は backlog に積まれ、resume の
/// 後に同じ検証（`SO_PEERCRED`・期限・固定長 frame）で処理される。pause 中に届いた CancelRestartRequest は resume の後に
/// 処理されるため、`Active` の状態で `ContainerRunning` になり得る（CLI は記録の読み直しとして扱う。`stop_delete` 参照）。
pub struct PausableServer {
    inner: std::sync::Mutex<PausableInner>,
}

struct PausableInner {
    server: Option<ControlServer>,
    listener: UnixListener,
    slot: SignalSlot,
    expected_uid: u32,
    config: ServeConfig,
    observer: Arc<ControlObserver>,
    guards: Option<Arc<ExecGuardPool>>,
}

impl PausableServer {
    /// accept ループのスレッドを起動する。`listener` は non-blocking にされる。回収役は持たない
    /// （ExecHandoverRequest は断る。回収役つきは [`Self::spawn_with_exec_guard`]）。
    pub fn spawn(
        listener: UnixListener,
        slot: SignalSlot,
        expected_uid: u32,
        config: ServeConfig,
        observer: Arc<ControlObserver>,
    ) -> io::Result<Self> {
        Self::spawn_with_exec_guard(listener, slot, expected_uid, config, observer, None)
    }

    /// [`Self::spawn`] に exec 子 cgroup の回収の見張りを足した版。ガードのプールは pause / resume をまたいで保持する
    /// （再 launch の間も、預かった接続の見張りは続く）。
    pub fn spawn_with_exec_guard(
        listener: UnixListener,
        slot: SignalSlot,
        expected_uid: u32,
        config: ServeConfig,
        observer: Arc<ControlObserver>,
        guards: Option<Arc<ExecGuardPool>>,
    ) -> io::Result<Self> {
        let keep = listener.try_clone()?;
        let server = ControlServer::spawn_with_exec_guard(
            listener,
            slot.clone(),
            expected_uid,
            config,
            Arc::clone(&observer),
            guards.clone(),
        )?;
        Ok(Self {
            inner: std::sync::Mutex::new(PausableInner {
                server: Some(server),
                listener: keep,
                slot,
                expected_uid,
                config,
                observer,
                guards,
            }),
        })
    }

    /// accept ループと exec のガードを止める（`timeout` 内に止まらなければ `Err`）。
    ///
    /// 予算は 2 つに分ける（片方が使い切っても他方に残す。SUP-3・REPAIR-5）: ガードの停止に
    /// `min(GUARD_STOP_BUDGET, timeout / 2)`（回収の待ち 2 秒 + 余裕）、accept の停止にその残り。accept が止まっていても
    /// （`server` が無くても）ガードの停止は必ず試みる。`Err` のとき、止まらなかったガードはプールに残り、次の `pause` が
    /// 再び join する。
    pub fn pause(
        &self,
        timeout: Duration,
    ) -> Result<(), fandhe_container_core::traits::TraitError> {
        use fandhe_container_core::traits::{ErrorCode, TraitError};
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let guard_budget = GUARD_STOP_BUDGET.min(timeout / 2);
        let accept_budget = timeout.saturating_sub(guard_budget);
        if let Some(server) = inner.server.as_mut() {
            if !server.stop_confirmed(accept_budget) {
                log_control_event("relaunch_pause_failed", Some("accept_timeout"));
                return Err(TraitError::new(
                    ErrorCode::Timeout,
                    "control channel thread did not stop in time",
                ));
            }
            inner.server = None;
        }
        // accept ループが止まった後に、預かっている exec のガードのスレッドも止める（単一スレッドの再 launch のため。
        // 通知済みの旧世代の exec 子 cgroup はここで回収される）。止まらなければ launch させない（fail-closed）。
        if let Some(guards) = &inner.guards
            && let Err(e) = guards.shutdown_all(guard_budget)
        {
            log_control_event("relaunch_pause_failed", Some("guard_timeout"));
            return Err(e);
        }
        Ok(())
    }

    /// [`Self::pause`] で止めた accept ループを、保持していた listener で作り直す。動いていれば何もしない。
    pub fn resume(&self) -> Result<(), fandhe_container_core::traits::TraitError> {
        use fandhe_container_core::traits::{ErrorCode, TraitError};
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.server.is_some() {
            return Ok(());
        }
        // 停止要求の後は、新しいガードを受けられるように戻す。
        if let Some(guards) = &inner.guards {
            guards.reopen();
        }
        let spawned = inner.listener.try_clone().and_then(|l| {
            ControlServer::spawn_with_exec_guard(
                l,
                inner.slot.clone(),
                inner.expected_uid,
                inner.config,
                Arc::clone(&inner.observer),
                inner.guards.clone(),
            )
        });
        match spawned {
            Ok(server) => {
                inner.server = Some(server);
                Ok(())
            }
            Err(_) => Err(TraitError::new(
                ErrorCode::Unavailable,
                "failed to resume the control channel server",
            )),
        }
    }

    /// accept ループを止めて取り除く（後始末用。以後は [`Self::resume`] で作り直せる）。止まらなければ切り離す。
    pub fn shutdown(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut server) = inner.server.take() {
            server.shutdown();
        }
    }
}

impl super::target::RelaunchPause for PausableServer {
    fn pause(&self, timeout: Duration) -> Result<(), fandhe_container_core::traits::TraitError> {
        PausableServer::pause(self, timeout)
    }

    fn resume(&self) -> Result<(), fandhe_container_core::traits::TraitError> {
        PausableServer::resume(self)
    }
}

/// 接続・停止の合図・終了購読の出来事のどれかまで待ち、`listener` の `revents` を返す。
/// 購読の出来事は次の周回の整理で必ず一覧から外れるので、立ったままにならない。
fn wait_for_event(listener: &UnixListener, slot: &SignalSlot, stop: &Waker) -> io::Result<i16> {
    let (watched, timeout) = slot.exit_watch_events();
    // 先頭が listener、続いて購読。残り（最低 1 つ）が停止の合図。
    let mut fds = [stop.as_fd(); DEFAULT_MAX_EXIT_WATCHERS + 2];
    let others = watched.iter().map(|connection| connection.as_fd());
    for (entry, fd) in fds
        .iter_mut()
        .zip([listener.as_fd()].into_iter().chain(others))
    {
        *entry = fd;
    }
    poll_revents(fds, POLL_IN, timeout).map(|[revents, ..]| revents)
}

fn accept_loop(
    listener: &UnixListener,
    slot: &SignalSlot,
    expected_uid: u32,
    config: &ServeConfig,
    stop: &Waker,
    observer: &Arc<ControlObserver>,
    guards: Option<&Arc<ExecGuardPool>>,
) {
    while !stop.is_woken() {
        // 接続が続く間も期限切れ・相手が閉じた終了購読の fd が残らないよう、毎周回で整理する（REPAIR-5）。
        slot.prune_exit_watchers(Instant::now());
        match listener.accept() {
            Ok((stream, _)) => {
                if stream.set_nonblocking(false).is_err() {
                    continue;
                }
                let Ok(cred) = crate::sys::peer_credentials(stream.as_fd()) else {
                    // 資格情報を確かめられない接続は受け付けない。
                    observer
                        .record_peer_rejection(ControlPeerRejection::PeerCredentialsUnavailable);
                    continue;
                };
                let peer = PeerCred {
                    pid: cred.pid,
                    uid: cred.uid,
                    gid: cred.gid,
                };
                serve_connection_with_guards(
                    stream,
                    peer,
                    expected_uid,
                    slot,
                    config,
                    observer,
                    guards,
                );
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                match wait_for_event(listener, slot, stop) {
                    Ok(revents) if revents & POLL_GONE_MASK == 0 => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    // listener の異常や待てないターゲットでは、立ったままの事象で全力ループしない。
                    _ => std::thread::sleep(config.poll_interval),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => {
                // 一時的な失敗（EMFILE 等）で全力ループしない。
                std::thread::sleep(config.poll_interval);
            }
        }
    }
}

#[cfg(test)]
mod reopen_failure_tests {
    use super::reopen_failure;
    use crate::control::protocol::ControlReason;
    use fandhe_container_core::traits::{ErrorCode, TraitError};

    /// CRI-2・REPAIR-4: `O_TMPFILE` 非対応の拒否だけが `LogReopenUnsupported` になり、ほかの
    /// `FailedPrecondition` は従来どおり `LogReopenRefused`。クライアントには非対応の固定文言が届く。
    #[test]
    fn cri2_4924_tmpfile_unsupported_maps_to_dedicated_reason() {
        let unsupported = TraitError::new(
            ErrorCode::FailedPrecondition,
            crate::logs::cri::TMPFILE_UNSUPPORTED_MESSAGE,
        );
        assert_eq!(
            reopen_failure(&unsupported),
            ControlReason::LogReopenUnsupported
        );
        let e = ControlReason::LogReopenUnsupported.to_error().unwrap();
        assert_eq!(
            (e.code(), e.message()),
            (
                ErrorCode::FailedPrecondition,
                "cri log reopen requires O_TMPFILE and RENAME_NOREPLACE support on the log filesystem"
            )
        );
        for (code, want) in [
            (
                ErrorCode::FailedPrecondition,
                ControlReason::LogReopenRefused,
            ),
            (ErrorCode::InvalidArgument, ControlReason::LogReopenRefused),
            (ErrorCode::Unimplemented, ControlReason::NoCriLog),
            (ErrorCode::Timeout, ControlReason::Timeout),
            (ErrorCode::Internal, ControlReason::LogReopenFailed),
        ] {
            let e = TraitError::new(code, "the parent directory is not trusted");
            assert_eq!(reopen_failure(&e), want, "{code:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SUP-1・REPAIR-5: 接続の参照を持って待っている間に購読のハンドルを破棄すると、期限を待たずに起きる。
    #[test]
    fn sup1_repair5_5088_dropping_watched_connection_wakes_waiter() {
        // 購読者の側は開いたままにする（起こすのがハンドルの破棄だけになる）。
        let (held, _subscriber) = UnixStream::pair().unwrap();
        let handle = WatchedConnection(Arc::new(held));
        let connection = handle.connection().unwrap();
        let (ready, waiting) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            // 破棄の前は何も起きていない。
            let idle = poll_revents([connection.as_fd()], POLL_IN, Duration::ZERO).unwrap();
            ready.send(idle).unwrap();
            poll_revents([connection.as_fd()], POLL_IN, Duration::from_secs(30)).unwrap()
        });
        assert_eq!(waiting.recv().unwrap(), [0]);
        drop(handle);
        let [revents] = waiter.join().unwrap();
        assert_eq!(revents & POLL_IN, POLL_IN);
    }
}

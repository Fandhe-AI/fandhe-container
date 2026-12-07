//! ゲスト内 CLI の中継（vsock の 1 接続を 1 回の CLI 実行へつなぐ。MAC-4・CLI-1・TASK-191・#2273）。
//!
//! 接続元の CID が [`HOST_CID`] でなければ 1 バイトも読まずに閉じる。受けた接続はフレーム（[`crate::frame`]）で
//! 引数配列・stdio・終了状態を運ぶ。CLI は固定の絶対パスをシェルを通さずに起動し、環境変数を引き継がない。
//! 起動（降格と cgroup への移動）は呼び出し元が渡す `spawn` が担う（本番は `cgroup::spawn_cli`）。
//! 子の回収は PID 1 の回収ループが [`ChildTable::reap`] 経由で行い、終了状態をここへ届ける（`reap` の契約）。
//! OS に依らない std だけで書き、試験は `UnixStream::pair` と `/bin/sh` で回す（本番は vsock の fd を包む）。

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::frame::{self, ExitStatus, Frame, MAX_PAYLOAD, ReadError, RejectReason};
use crate::reap::{ChildStatus, WaitResult};
use crate::report::{RelayReject, ReportLine};

/// 受ける接続元の CID（ホスト。`VMADDR_CID_HOST`）。
pub const HOST_CID: u32 = 2;
/// 待ち受けるポート。ホスト側（plugin-macos。#2281）と同じ値。
pub const RELAY_PORT: u32 = 1024;
/// ゲスト内 CLI の固定の絶対パス（initrd の梱包先。`scripts/build-guest-initrd.sh`）。
pub const CLI_PATH: &str = "/usr/libexec/fandhe-container/fandhe-container";
/// 同時に中継する接続の上限。超えた接続は読まずに閉じる。
pub const MAX_CONNECTIONS: usize = 8;
/// 1 回の中継の期限（接続の受け付けから最後のフレームまで。REPAIR-5）。
// ponytail: 固定の 300 秒。長い操作（大きなイメージの pull）が要るなら Args とは別に期限を渡す形にする。
pub const RELAY_DEADLINE: Duration = Duration::from_secs(300);
/// 1 回の書き込みが止まってよい長さ（ホストが読まないときにポンプと後始末を止め続けない）。
const WRITE_STALL: Duration = Duration::from_secs(10);
/// CLI の終了後に出力の EOF を待つ長さ（子孫が pipe を持ち続けても終了状態は返す）。
const EXIT_GRACE: Duration = Duration::from_secs(2);
/// stdout・stderr を読む断片の大きさ（[`MAX_PAYLOAD`] 以下）。
const CHUNK: usize = 16 * 1024;
const _: () = assert!(CHUNK <= MAX_PAYLOAD as usize);

/// 子の終了を受け取る先。回収ループのスレッドで lock の中から呼ばれるので、送るだけで戻ること。
pub type OnExit = Box<dyn FnOnce(ChildStatus) + Send>;

struct Entry {
    child: Child,
    on_exit: OnExit,
}

/// 中継が起動した子の表。起動・回収・kill を 1 つの lock で直列にし、回収済みの pid（再利用されうる）へ
/// kill を送らない。
pub struct ChildTable {
    inner: Mutex<Vec<Entry>>,
}

impl ChildTable {
    /// 空の表。
    pub const fn new() -> Self {
        Self {
            inner: Mutex::new(Vec::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Entry>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `spawn` で子を起動し、終了の届け先とともに登録する（lock の中で行い、登録前に回収されない）。
    /// - 戻り値: pid と stdio（いずれも piped で起動したもの）
    /// - エラー: 起動の失敗。stdio が欠けたら子を kill して登録したまま `InvalidInput`
    fn spawn(
        &self,
        spawn: impl FnOnce() -> io::Result<Child>,
        on_exit: OnExit,
    ) -> io::Result<(u32, Pipes)> {
        let mut table = self.lock();
        let mut child = spawn()?;
        let pid = child.id();
        let pipes = match (child.stdin.take(), child.stdout.take(), child.stderr.take()) {
            (Some(stdin), Some(stdout), Some(stderr)) => Some(Pipes {
                stdin,
                stdout,
                stderr,
            }),
            _ => {
                let _ = child.kill();
                None
            }
        };
        table.push(Entry { child, on_exit });
        pipes
            .map(|p| (pid, p))
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))
    }

    /// `wait`（`waitpid(-1, WNOHANG)`）を lock の中で呼び、回収した子が表にあれば取り除いて終了状態を届ける。
    /// `wait` は待たないこと（lock を持ったまま待つと起動が止まる）。結果はそのまま返す。
    pub fn reap(&self, wait: impl FnOnce() -> WaitResult) -> WaitResult {
        let mut table = self.lock();
        let r = wait();
        if let WaitResult::Reaped { pid, status } = r
            && !matches!(status, ChildStatus::Other(_))
            && let Some(i) = table
                .iter()
                .position(|e| i32::try_from(e.child.id()).ok() == Some(pid))
        {
            let e = table.swap_remove(i);
            (e.on_exit)(status);
        }
        r
    }

    /// 表にまだある（回収されていない）子だけに SIGKILL を送る。
    fn kill(&self, pid: u32) {
        if let Some(e) = self.lock().iter_mut().find(|e| e.child.id() == pid) {
            let _ = e.child.kill();
        }
    }

    /// 試験用の回収（`waitpid(-1)` の代わりに表の子だけを `try_wait` で見る）。
    #[cfg(test)]
    fn poll_exited(&self) {
        use std::os::unix::process::ExitStatusExt as _;
        let mut table = self.lock();
        let mut i = 0;
        while let Some(e) = table.get_mut(i) {
            if let Ok(Some(st)) = e.child.try_wait() {
                let e = table.swap_remove(i);
                (e.on_exit)(crate::reap::decode_wait_status(st.into_raw()));
            } else {
                i += 1;
            }
        }
    }
}

impl Default for ChildTable {
    fn default() -> Self {
        Self::new()
    }
}

struct Pipes {
    stdin: ChildStdin,
    stdout: std::process::ChildStdout,
    stderr: std::process::ChildStderr,
}

/// 中継の設定と状態。本番は `init` の static に 1 つだけ置く。
pub struct Relay {
    /// 中継が起動した子の表（回収ループが [`ChildTable::reap`] で使う）。
    pub table: ChildTable,
    program: &'static str,
    spawn: &'static (dyn Fn(Command) -> io::Result<Child> + Sync),
    log: &'static (dyn Fn(&ReportLine) + Sync),
    deadline: Duration,
    active: AtomicUsize,
}

impl Relay {
    /// `program` を `spawn` で起動する中継を作る。`log` は断った接続の診断行の出力先。
    pub const fn new(
        program: &'static str,
        spawn: &'static (dyn Fn(Command) -> io::Result<Child> + Sync),
        log: &'static (dyn Fn(&ReportLine) + Sync),
        deadline: Duration,
    ) -> Self {
        Self {
            table: ChildTable::new(),
            program,
            spawn,
            log,
            deadline,
            active: AtomicUsize::new(0),
        }
    }

    /// accept した接続 1 本を引き受ける。CID が [`HOST_CID`] でない・上限を超えたら読まずに閉じて記録し、
    /// それ以外は中継のスレッドへ渡して直ちに戻る。
    pub fn dispatch(&'static self, conn: UnixStream, cid: u32) {
        if cid != HOST_CID {
            (self.log)(&ReportLine::relay_reject(RelayReject::PeerCid));
            return;
        }
        let Some(slot) = Slot::take(&self.active) else {
            (self.log)(&ReportLine::relay_reject(RelayReject::Busy));
            return;
        };
        let spawned = std::thread::Builder::new()
            .name("relay".into())
            .spawn(move || {
                let _slot = slot;
                if let Outcome::Rejected(r) = self.serve(conn) {
                    (self.log)(&ReportLine::relay_reject(RelayReject::Frame(r)));
                }
            });
        if spawned.is_err() {
            (self.log)(&ReportLine::relay_reject(RelayReject::Busy));
        }
    }

    /// 1 接続を中継する（呼び出したスレッドで終わりまで）。
    fn serve(&self, conn: UnixStream) -> Outcome {
        let end = Instant::now().checked_add(self.deadline);
        if conn.set_read_timeout(Some(self.deadline)).is_err()
            || conn
                .set_write_timeout(Some(self.deadline.min(WRITE_STALL)))
                .is_err()
        {
            return Outcome::Io;
        }
        let args = match frame::read_frame(&mut &conn) {
            // 読み取りの期限は 1 回の read ごとなので、少しずつ送られた最初のフレームも全体の期限で切る。
            Ok(Frame::Args(_)) if end.is_none_or(|e| Instant::now() >= e) => {
                return reject(conn, RejectReason::Timeout);
            }
            Ok(Frame::Args(a)) => a,
            Ok(_) => return reject(conn, RejectReason::Unexpected),
            Err(ReadError::Invalid(r)) => return reject(conn, r),
            Err(ReadError::Closed) => return Outcome::Closed,
            Err(ReadError::Io(e)) if is_timeout(&e) => return reject(conn, RejectReason::Timeout),
            Err(ReadError::Io(_)) => return Outcome::Io,
        };
        let (Ok(feed_conn), Ok(out_conn)) = (conn.try_clone(), conn.try_clone()) else {
            return Outcome::Io;
        };
        let (tx, rx) = mpsc::channel::<Event>();
        let exit_tx = tx.clone();
        let mut cmd = Command::new(self.program);
        cmd.args(args.iter().map(|a| OsStr::from_bytes(a)))
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let spawned = self.table.spawn(
            || (self.spawn)(cmd),
            Box::new(move |st| {
                let _ = exit_tx.send(Event::Exit(st));
            }),
        );
        let (pid, pipes) = match spawned {
            Ok(v) => v,
            Err(_) => return reject(conn, RejectReason::Spawn),
        };
        let out = Arc::new(Mutex::new(Some(out_conn)));
        let started = start_threads(pipes, feed_conn, &out, &tx);
        drop(tx);
        if !started {
            self.table.kill(pid);
            return finish(&out, Frame::Reject(RejectReason::Spawn), conn);
        }
        let mut status = None;
        let mut grace_end = None;
        let mut outputs_done = 0;
        loop {
            if let (Some(st), 2) = (status, outputs_done) {
                return finish(&out, Frame::Exit(st), conn);
            }
            let until = grace_end.map_or(end, |g| end.map(|e| e.min(g)));
            let left = until.map_or(Duration::ZERO, |u| {
                u.saturating_duration_since(Instant::now())
            });
            let ev = match rx.recv_timeout(left) {
                Ok(ev) => ev,
                Err(RecvTimeoutError::Timeout) => match status {
                    Some(st) => return finish(&out, Frame::Exit(st), conn),
                    None => Event::Reject(RejectReason::Timeout),
                },
                // 送り手は子の終了の届け先と 3 本のスレッドで、全部が先に消えることは起きない。
                Err(RecvTimeoutError::Disconnected) => Event::Reject(RejectReason::Truncated),
            };
            match ev {
                Event::Exit(ChildStatus::Exited(c)) => {
                    status = Some(ExitStatus::Code(c));
                    grace_end = Instant::now().checked_add(EXIT_GRACE);
                }
                Event::Exit(ChildStatus::Signaled(s)) => {
                    status = Some(ExitStatus::Signal(s));
                    grace_end = Instant::now().checked_add(EXIT_GRACE);
                }
                Event::Exit(ChildStatus::Other(_)) => {}
                Event::OutputDone => outputs_done += 1,
                Event::Reject(r) => {
                    self.table.kill(pid);
                    return finish(&out, Frame::Reject(r), conn);
                }
            }
        }
    }
}

/// 同時接続の枠 1 つ。drop で返す。
struct Slot(&'static AtomicUsize);

impl Slot {
    fn take(active: &'static AtomicUsize) -> Option<Self> {
        active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_CONNECTIONS).then_some(n + 1)
            })
            .ok()
            .map(|_| Self(active))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// 1 接続の結末。
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// CLI の終了状態を返した。
    Exited(ExitStatus),
    /// 理由を返して断った。
    Rejected(RejectReason),
    /// 最初のフレームの前に相手が閉じた。
    Closed,
    /// 接続の読み書きに失敗した（返せない）。
    Io,
}

enum Event {
    Exit(ChildStatus),
    OutputDone,
    Reject(RejectReason),
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn reject(mut conn: UnixStream, r: RejectReason) -> Outcome {
    let _ = frame::write_frame(&mut conn, &Frame::Reject(r));
    let _ = conn.shutdown(Shutdown::Both);
    Outcome::Rejected(r)
}

/// 最後のフレームを書き、以後のポンプの書き込みを止めて接続を閉じる。
/// lock の待ちはポンプの 1 回の書き込み（[`WRITE_STALL`] で打ち切る）までで済む。
fn finish(out: &Mutex<Option<UnixStream>>, last: Frame, conn: UnixStream) -> Outcome {
    let taken = out.lock().unwrap_or_else(PoisonError::into_inner).take();
    let written = taken.is_some_and(|mut s| frame::write_frame(&mut s, &last).is_ok());
    // stdin を読むスレッドの待ちもここで戻る。
    let _ = conn.shutdown(Shutdown::Both);
    match (last, written) {
        (Frame::Exit(st), true) => Outcome::Exited(st),
        (Frame::Reject(r), _) => Outcome::Rejected(r),
        _ => Outcome::Io,
    }
}

/// stdin を送るスレッドと stdout・stderr を返すスレッドを立てる。1 本でも立たなければ偽。
// ponytail: CLI の子孫が出力の pipe を持ち続けると、終了状態を返した後もポンプのスレッドが読み待ちで残る
// （接続の枠は返る）。数が問題になるなら CLI の cgroup ごと止める。
fn start_threads(
    pipes: Pipes,
    feed_conn: UnixStream,
    out: &Arc<Mutex<Option<UnixStream>>>,
    tx: &Sender<Event>,
) -> bool {
    let Pipes {
        stdin,
        stdout,
        stderr,
    } = pipes;
    let (o1, o2, t1, t2, t3) = (
        Arc::clone(out),
        Arc::clone(out),
        tx.clone(),
        tx.clone(),
        tx.clone(),
    );
    let b = || std::thread::Builder::new().name("relay-io".into());
    b().spawn(move || pump(stdout, &o1, Frame::Stdout, &t1))
        .is_ok()
        && b()
            .spawn(move || pump(stderr, &o2, Frame::Stderr, &t2))
            .is_ok()
        && b().spawn(move || feed(feed_conn, stdin, &t3)).is_ok()
}

/// 子の出力を断片に分けてフレームで返す。書けなくなったら main へ知らせ（子を止めさせる）、以後は
/// 読み捨てる（子を pipe で止めない）。
fn pump(
    mut src: impl Read,
    out: &Mutex<Option<UnixStream>>,
    wrap: fn(Vec<u8>) -> Frame,
    done: &Sender<Event>,
) {
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let mut g = out.lock().unwrap_or_else(PoisonError::into_inner);
        if let (Some(s), Some(chunk)) = (g.as_mut(), buf.get(..n))
            && frame::write_frame(s, &wrap(chunk.to_vec())).is_err()
        {
            *g = None;
            let _ = done.send(Event::Reject(RejectReason::Truncated));
        }
    }
    let _ = done.send(Event::OutputDone);
}

/// ホストの stdin のフレームを子の stdin へ書く。`StdinEof` で子の stdin を閉じる。
/// `StdinEof` の前の切断と契約に合わないフレームは理由を送って止める（受け取った main が子を kill して断る）。
fn feed(mut conn: UnixStream, stdin: ChildStdin, ev: &Sender<Event>) {
    let mut stdin = Some(stdin);
    loop {
        match frame::read_frame(&mut conn) {
            Ok(Frame::Stdin(d)) => {
                // 子が stdin を閉じた後の入力は捨てる（EPIPE。中継は続ける）。
                if stdin.as_mut().is_some_and(|s| s.write_all(&d).is_err()) {
                    stdin = None;
                }
            }
            Ok(Frame::StdinEof) => return,
            Ok(_) => {
                let _ = ev.send(Event::Reject(RejectReason::Unexpected));
                return;
            }
            Err(ReadError::Invalid(r)) => {
                let _ = ev.send(Event::Reject(r));
                return;
            }
            Err(ReadError::Io(e)) if is_timeout(&e) => {
                let _ = ev.send(Event::Reject(RejectReason::Timeout));
                return;
            }
            Err(ReadError::Closed | ReadError::Io(_)) => {
                let _ = ev.send(Event::Reject(RejectReason::Truncated));
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    /// 試験の中継。`/bin/sh` を std の spawn で起動し、回収は別スレッドの `poll_exited`（`waitpid(-1)` を
    /// 使うと同じプロセスの他の試験の子を奪うため）。
    fn relay(deadline: Duration, log: &'static Mutex<Vec<String>>) -> &'static Relay {
        let log: &'static (dyn Fn(&ReportLine) + Sync) = Box::leak(Box::new(|l: &ReportLine| {
            log.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(l.as_str().to_string());
        }));
        let r: &'static Relay = Box::leak(Box::new(Relay::new(
            "/bin/sh",
            &|mut c: Command| c.spawn(),
            log,
            deadline,
        )));
        let stop: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                r.table.poll_exited();
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        r
    }

    /// 中継が起動した子が回収される（表が空になる）まで待つ。`sleep 60` の子なら kill されたことになる。
    fn wait_reaped(r: &Relay) {
        let until = Instant::now() + Duration::from_secs(10);
        while !r.table.lock().is_empty() {
            assert!(Instant::now() < until, "relayed child was not reaped");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// 記録が `n` 行になるまで待って返す（記録は接続を閉じた後に書かれる）。
    fn wait_log(log: &Mutex<Vec<String>>, n: usize) -> Vec<String> {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            let got = log.lock().unwrap_or_else(PoisonError::into_inner).clone();
            if got.len() >= n {
                return got;
            }
            assert!(Instant::now() < until, "log lines: {got:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn new_log() -> &'static Mutex<Vec<String>> {
        Box::leak(Box::new(Mutex::new(Vec::new())))
    }

    /// ホスト側: フレームを送り、Exit か Reject まで読んで (stdout, stderr, 最後のフレーム) を返す。
    fn host(client: &mut UnixStream, send: &[Frame]) -> (Vec<u8>, Vec<u8>, Frame) {
        client
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("timeout");
        for f in send {
            frame::write_frame(client, f).expect("write");
        }
        let (mut out, mut err) = (Vec::new(), Vec::new());
        loop {
            match frame::read_frame(client).expect("read") {
                Frame::Stdout(d) => out.extend(d),
                Frame::Stderr(d) => err.extend(d),
                last => return (out, err, last),
            }
        }
    }

    fn sh(script: &str, rest: &[&str]) -> Frame {
        let mut a = vec![b"-c".to_vec(), script.as_bytes().to_vec(), b"sh".to_vec()];
        a.extend(rest.iter().map(|s| s.as_bytes().to_vec()));
        Frame::Args(a)
    }

    /// MAC-4・CLI-1: 引数配列はシェルを経ずにそのまま届き（空白・メタ文字・空文字）、終了コードと stdio が返る。
    #[test]
    fn mac4_2273_args_stdio_and_exit_code_are_relayed() {
        let r = relay(Duration::from_secs(30), new_log());
        let (server, mut client) = UnixStream::pair().expect("pair");
        r.dispatch(server, HOST_CID);
        let script = r#"printf '[%s]\n' "$@"; cat; printf 'e' >&2; exit 7"#;
        let (out, err, last) = host(
            &mut client,
            &[
                sh(script, &["a b", "$HOME;`id`", ""]),
                Frame::Stdin(b"in\n".to_vec()),
                Frame::StdinEof,
            ],
        );
        assert_eq!(out, b"[a b]\n[$HOME;`id`]\n[]\nin\n");
        assert_eq!(err, b"e");
        assert_eq!(last, Frame::Exit(ExitStatus::Code(7)));
        let mut rest = Vec::new();
        assert_eq!(client.read_to_end(&mut rest).expect("eof"), 0);
    }

    /// 環境変数は引き継がない（`env_clear`）。シグナルでの終了は Signal で返る。
    #[test]
    fn mac4_2273_env_is_cleared_and_signal_is_relayed() {
        // シェルは PATH を既定値で補うので、補わない HOME で見る（試験の親には HOME がある）。
        let r = relay(Duration::from_secs(30), new_log());
        let (server, mut client) = UnixStream::pair().expect("pair");
        r.dispatch(server, HOST_CID);
        let (out, _, last) = host(
            &mut client,
            &[
                sh(r#"printf '%s' "${HOME-unset}"; kill -9 $$"#, &[]),
                Frame::StdinEof,
            ],
        );
        assert_eq!(out, b"unset");
        assert_eq!(last, Frame::Exit(ExitStatus::Signal(9)));
    }

    /// SEC-1: CID 2 以外は 1 バイトも返さずに閉じ、固定の行を記録する。
    #[test]
    fn mac4_2273_non_host_cid_is_closed_without_reply() {
        let log = new_log();
        let r = relay(Duration::from_secs(30), log);
        for cid in [0, 1, 3, u32::MAX] {
            let (server, mut client) = UnixStream::pair().expect("pair");
            frame::write_frame(&mut client, &sh("exit 0", &[])).expect("write");
            r.dispatch(server, cid);
            // 読まずに閉じた接続は、相手に EOF か ConnectionReset のどちらかで見える。どちらでも返事は来ない。
            let mut got = Vec::new();
            match client.read_to_end(&mut got) {
                Ok(0) => {}
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
                other => panic!("cid={cid}: want close without reply, got {other:?}"),
            }
            assert!(got.is_empty(), "cid={cid}: reply bytes {got:?}");
        }
        assert_eq!(
            *log.lock().expect("log"),
            vec!["fandhe-guest: relay reject reason=peer-cid"; 4]
        );
    }

    /// REPAIR-2: 不正なフレームは中継せずに理由を返し、固定の行を記録する。
    #[test]
    fn mac4_2273_invalid_frames_are_rejected() {
        let mut bad_crc = Vec::new();
        frame::write_frame(&mut bad_crc, &sh("exit 0", &[])).expect("enc");
        if let Some(b) = bad_crc.last_mut() {
            *b ^= 1;
        }
        let mut too_long = vec![frame::VERSION, 1];
        too_long.extend((MAX_PAYLOAD + 1).to_le_bytes());
        let mut stdin_first = Vec::new();
        frame::write_frame(&mut stdin_first, &Frame::Stdin(b"x".to_vec())).expect("enc");
        let cases = [
            (bad_crc, RejectReason::Checksum, "frame-checksum"),
            (too_long, RejectReason::TooLong, "frame-too-long"),
            (stdin_first, RejectReason::Unexpected, "frame-unexpected"),
        ];
        for (bytes, reason, word) in cases {
            let log = new_log();
            let r = relay(Duration::from_secs(30), log);
            let (server, mut client) = UnixStream::pair().expect("pair");
            client.write_all(&bytes).expect("write");
            r.dispatch(server, HOST_CID);
            assert_eq!(
                frame::read_frame(&mut client).expect("reply"),
                Frame::Reject(reason)
            );
            assert_eq!(
                wait_log(log, 1),
                vec![format!("fandhe-guest: relay reject reason={word}")]
            );
        }
    }

    /// 実行中の不正なフレームは子を止めて断る（出力の途中でも Reject が最後）。
    #[test]
    fn mac4_2273_invalid_frame_mid_run_kills_child() {
        let r = relay(Duration::from_secs(30), new_log());
        let (server, mut client) = UnixStream::pair().expect("pair");
        let handle = std::thread::spawn(move || r.serve(server));
        let (_, _, last) = host(&mut client, &[sh("exec sleep 60", &[]), sh("x", &[])]);
        assert_eq!(last, Frame::Reject(RejectReason::Unexpected));
        assert_eq!(
            handle.join().expect("join"),
            Outcome::Rejected(RejectReason::Unexpected)
        );
        wait_reaped(r);
    }

    /// REPAIR-5: 期限を過ぎた CLI は止めて Timeout を返す。
    #[test]
    fn mac4_2273_deadline_kills_child() {
        let r = relay(Duration::from_millis(300), new_log());
        let (server, mut client) = UnixStream::pair().expect("pair");
        let handle = std::thread::spawn(move || r.serve(server));
        let (_, _, last) = host(&mut client, &[sh("exec sleep 60", &[]), Frame::StdinEof]);
        assert_eq!(last, Frame::Reject(RejectReason::Timeout));
        assert_eq!(
            handle.join().expect("join"),
            Outcome::Rejected(RejectReason::Timeout)
        );
        wait_reaped(r);
    }

    /// ホストが `StdinEof` の前に切れたら CLI を止める。
    #[test]
    fn mac4_2273_host_disconnect_kills_child() {
        let r = relay(Duration::from_secs(30), new_log());
        let (server, mut client) = UnixStream::pair().expect("pair");
        let handle = std::thread::spawn(move || r.serve(server));
        frame::write_frame(&mut client, &sh("echo up; exec sleep 60", &[])).expect("write");
        assert_eq!(
            frame::read_frame(&mut client).expect("read"),
            Frame::Stdout(b"up\n".to_vec())
        );
        drop(client);
        assert_eq!(
            handle.join().expect("join"),
            Outcome::Rejected(RejectReason::Truncated)
        );
        wait_reaped(r);
    }

    /// REPAIR-5: ホストが出力を読まなくても、期限で CLI を止めて中継を終える（書き込みで止まり続けない）。
    #[test]
    fn mac4_2273_host_not_reading_ends_at_deadline() {
        let r = relay(Duration::from_millis(300), new_log());
        let (server, mut client) = UnixStream::pair().expect("pair");
        let handle = std::thread::spawn(move || r.serve(server));
        for f in [sh("exec yes", &[]), Frame::StdinEof] {
            frame::write_frame(&mut client, &f).expect("write");
        }
        assert_eq!(
            handle.join().expect("join"),
            Outcome::Rejected(RejectReason::Timeout)
        );
        wait_reaped(r);
        drop(client);
    }

    /// 子孫が出力の pipe を持ち続けても、CLI の終了状態は猶予の後に返す。
    #[test]
    fn mac4_2273_exit_is_returned_while_descendant_holds_pipe() {
        let r = relay(Duration::from_secs(30), new_log());
        let (server, mut client) = UnixStream::pair().expect("pair");
        r.dispatch(server, HOST_CID);
        let (out, _, last) = host(
            &mut client,
            &[sh("sleep 60 & echo $!; exit 5", &[]), Frame::StdinEof],
        );
        assert_eq!(last, Frame::Exit(ExitStatus::Code(5)));
        let pid = String::from_utf8(out).expect("utf8");
        let killed = Command::new("kill")
            .args(["-9", pid.trim()])
            .status()
            .expect("kill");
        assert!(killed.success(), "descendant pid {pid:?}");
    }

    /// 起動できないときは Spawn を返す。
    #[test]
    fn mac4_2273_spawn_failure_is_rejected() {
        let r: &'static Relay = Box::leak(Box::new(Relay::new(
            "/nonexistent/fandhe-container",
            &|mut c: Command| c.spawn(),
            &|_: &ReportLine| {},
            Duration::from_secs(30),
        )));
        let (server, mut client) = UnixStream::pair().expect("pair");
        frame::write_frame(&mut client, &Frame::Args(vec![])).expect("write");
        assert_eq!(r.serve(server), Outcome::Rejected(RejectReason::Spawn));
    }

    /// 同時接続は上限まで。超えた分は読まずに閉じて busy を記録し、枠は drop で返る。
    #[test]
    fn mac4_2273_connection_limit() {
        let log = new_log();
        let r = relay(Duration::from_secs(30), log);
        let slots: Vec<Slot> = (0..MAX_CONNECTIONS)
            .map(|_| Slot::take(&r.active).expect("slot"))
            .collect();
        let (server, mut client) = UnixStream::pair().expect("pair");
        r.dispatch(server, HOST_CID);
        let mut got = Vec::new();
        assert_eq!(client.read_to_end(&mut got).expect("eof"), 0);
        assert_eq!(
            *log.lock().expect("log"),
            vec!["fandhe-guest: relay reject reason=busy"]
        );
        drop(slots);
        assert_eq!(r.active.load(Ordering::Acquire), 0);
        assert!(Slot::take(&r.active).is_some());
    }

    /// 回収の届け先: 表にある pid だけを取り除いて届け、表に無い pid・停止の status はそのまま返す。
    #[test]
    fn mac4_2273_child_table_delivers_only_registered() {
        let table = ChildTable::new();
        let (tx, rx) = mpsc::channel();
        let (pid, _pipes) = table
            .spawn(
                || {
                    Command::new("/bin/sh")
                        .args(["-c", "exit 0"])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                },
                Box::new(move |st| {
                    let _ = tx.send(st);
                }),
            )
            .expect("spawn");
        let pid = i32::try_from(pid).expect("pid");
        let other = WaitResult::Reaped {
            pid: pid.wrapping_add(1),
            status: ChildStatus::Exited(1),
        };
        assert_eq!(table.reap(|| other), other);
        let stopped = WaitResult::Reaped {
            pid,
            status: ChildStatus::Other(0x137f),
        };
        assert_eq!(table.reap(|| stopped), stopped);
        assert!(rx.try_recv().is_err());
        let done = WaitResult::Reaped {
            pid,
            status: ChildStatus::Exited(3),
        };
        assert_eq!(table.reap(|| done), done);
        assert_eq!(rx.try_recv().expect("delivered"), ChildStatus::Exited(3));
        assert!(table.lock().is_empty());
        // 試験の子は std の wait で回収する（表からは外した）。
        table.kill(u32::try_from(pid).expect("pid"));
    }
}

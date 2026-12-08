//! ゲスト内 CLI の中継本体（1 接続 = CLI の 1 回の実行。MAC-4・CLI-1・TASK-191・#2273）。
//!
//! 受け口（vsock の accept・CID の判定・同時接続の上限）は呼び出し元（init）が持つ。約束は次の 4 点
//! （詳細は docs/design/macos-shared-vm.md の「中継の約束」）。
//!
//! 1. 期限は 1 つ: 接続を受けた時から最後のフレームまで。値は [`Frame::Args`] の `deadline_ms`（24 時間で
//!    打ち切る）。読み書きは毎回残り時間だけ待つ（`Args` を受けるまでは [`Relay::args_wait`]）。
//!    ホストが [`Relay::write_stall`] の間読まなければ止める
//! 2. 止め方: 終わりに CLI 側の 3 本を自分の側から閉じ、入出力スレッド 3 本の停止を [`STOP_CONFIRM`] 以内に
//!    確かめる。止まらなければ [`Outcome::stuck_threads`] に数える。子孫が出力口を持っていても止まる
//! 3. [`Frame::Exit`] を返すのは、CLI の終了を観測するまでに書かれた出力を全部送り切ったときだけ。観測の後に
//!    子孫が書いた出力は運ばない（出力の読み側を shutdown して溜まった分だけ読む。Linux の AF_UNIX の意味に依る）。
//!    CLI の終了から観測までの短い間に子孫が書いた分は運ぶことがある
//! 4. 断る理由を分ける: 期限切れ（書き込みの停滞を含む）は `Timeout`、途中切れは `Truncated`、形の誤りは
//!    `TooLong`・`Checksum`・`Malformed`・`Unexpected`、起動の失敗は `Spawn`

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::frame::{self, ExitStatus, Frame, MAX_DEADLINE_MS, ReadError, RejectReason};
use crate::reap::{ChildStatus, WaitResult};

/// `Args` を受けるまでの待ち（期限の値はまだ届いていない）。
pub const ARGS_WAIT: Duration = Duration::from_secs(10);
/// ホストが読まない間、書き込みを待つ上限（超えたら `Timeout`）。
pub const WRITE_STALL: Duration = Duration::from_secs(10);
/// 終わりに入出力スレッドの停止を確かめる上限。
pub const STOP_CONFIRM: Duration = Duration::from_secs(1);
/// 期限を過ぎた後に `Reject` を書く上限（`Timeout` を伝えるためだけに使う）。
const REJECT_WRITE: Duration = Duration::from_secs(1);
/// 1 回の読み書きの待ちの刻み（停止の印を見る間隔）。
const POLL: Duration = Duration::from_millis(200);
/// CLI の出力を読む単位（[`frame::MAX_PAYLOAD`] 以下）。
const CHUNK: usize = 16 * 1024;

type OnExit = Box<dyn FnOnce(ChildStatus) + Send>;
/// 入出力スレッドの本体（戻り値は断る理由）。
type Pump = Box<dyn FnOnce(&Ctx) -> Option<RejectReason> + Send>;

/// [`ChildTable::spawn`] が返す起動ごとの番号（使い回さない）。
#[derive(Debug, PartialEq, Eq)]
pub struct ChildId(u64);

type Entries = (u64, HashMap<u64, (Child, OnExit)>);

/// 中継が起動した CLI の表（番号 → 子と終了の受け手）。PID 1 は root なので、止める相手を誤ると他のコンテナや
/// supervisor を止めうる（SEC-1）。不変条件:
/// - 項目が表にある間、その子は未回収で、PID は使い回されない
/// - 回収（`waitpid`・`try_wait`）と表からの削除は同じ lock の中で行う
/// - 止める相手は番号で引き、番号は使い回さない（回収後に同じ PID の別の子が入っても届かない）
#[derive(Default)]
pub struct ChildTable {
    inner: Mutex<Entries>,
}

impl ChildTable {
    /// `spawner` で起動して表へ入れ、番号を返す。lock の中で起動するので、回収側が表に入る前の子を取りこぼさない。
    /// - 前提: 回収ループは `waitpid` を [`ChildTable::reap_with`] で呼ぶ（std の `spawn` は exec の失敗時に自分で
    ///   子を wait するため、その間に `waitpid(-1)` が回収すると std が panic する）
    pub fn spawn(
        &self,
        cmd: Command,
        spawner: impl FnOnce(Command) -> io::Result<Child>,
        on_exit: OnExit,
    ) -> io::Result<ChildId> {
        let mut t = self.lock();
        let child = spawner(cmd)?;
        let id = t.0;
        t.0 += 1;
        t.1.insert(id, (child, on_exit));
        Ok(ChildId(id))
    }

    /// 回収ループの `waitpid(-1)` 1 回（`wait`）を表の lock の中で呼び、回収した子が表にあれば消して終了を渡す。
    /// 表に無い pid（孤児など）と終了でない状態は無視する。`wait` の結果はそのまま返す。
    /// - 前提: `wait` は待たない（`WNOHANG`）。lock を持ったまま待つと `spawn`・中継の停止が止まる
    pub fn reap_with(&self, wait: impl FnOnce() -> WaitResult) -> WaitResult {
        let mut t = self.lock();
        let r = wait();
        let done = match r {
            WaitResult::Reaped { pid, status } if !matches!(status, ChildStatus::Other(_)) => {
                // ponytail: 走査（表は同時接続の上限で小さい）。
                let key = u32::try_from(pid)
                    .ok()
                    .and_then(|pid| t.1.iter().find(|(_, (c, _))| c.id() == pid))
                    .map(|(k, _)| *k);
                key.and_then(|k| t.1.remove(&k)).map(|(_, f)| (f, status))
            }
            _ => None,
        };
        drop(t);
        if let Some((f, s)) = done {
            f(s);
        }
        r
    }

    /// 表の子だけを `try_wait` で回収し、回収した数を返す（回収ループの無い構成・試験用）。回収と削除は
    /// [`ChildTable::reap_with`] と同じく 1 つの lock の中で行う。
    /// - 前提: 回収ループ（`waitpid(-1)`）と併用しない。先に回収されると `try_wait` が失敗し、終了を取りこぼす
    pub fn reap_own(&self) -> usize {
        let mut t = self.lock();
        let ready: Vec<(u64, ChildStatus)> =
            t.1.iter_mut()
                .filter_map(|(id, (c, _))| match c.try_wait() {
                    Ok(Some(s)) => Some((*id, from_std(s))),
                    _ => None,
                })
                .filter(|(_, s)| !matches!(s, ChildStatus::Other(_)))
                .collect();
        let done: Vec<_> = ready
            .into_iter()
            .filter_map(|(id, s)| t.1.remove(&id).map(|(_, f)| (f, s)))
            .collect();
        drop(t);
        let n = done.len();
        for (f, s) in done {
            f(s);
        }
        n
    }

    /// その番号の子がまだ表にある（回収されていない）ときだけ SIGKILL を送り、送ったかを返す。
    pub fn kill(&self, id: &ChildId) -> bool {
        match self.lock().1.get_mut(&id.0) {
            Some((c, _)) => c.kill().is_ok(),
            None => false,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Entries> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn from_std(s: std::process::ExitStatus) -> ChildStatus {
    match (s.code(), s.signal()) {
        (Some(c), _) => ChildStatus::Exited(u8::try_from(c & 0xff).unwrap_or(0)),
        (None, Some(sig)) => ChildStatus::Signaled(u8::try_from(sig & 0x7f).unwrap_or(0)),
        _ => ChildStatus::Other(s.into_raw()),
    }
}

/// 中継の設定。
pub struct Relay {
    /// CLI の実行ファイル（固定の絶対パス。相対パスは `Spawn` で断る）。
    pub cli: PathBuf,
    /// `Args` を受けるまでの待ち。
    pub args_wait: Duration,
    /// ホストが読まない間、書き込みを待つ上限。
    pub write_stall: Duration,
}

/// 1 接続の結果（呼び出し元が記録する）。
#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    /// CLI の終了状態か、断った理由。
    pub result: Result<ExitStatus, RejectReason>,
    /// 最後のフレーム（`Exit`・`Reject`）をホストへ書き切れたか。
    pub replied: bool,
    /// [`STOP_CONFIRM`] 以内に止まらなかった入出力スレッドの数。
    pub stuck_threads: usize,
}

enum Event {
    Exited(ChildStatus),
    /// 入出力スレッド（0: stdin・1: stdout・2: stderr）の終わり。`Some` は中継を断る理由。
    Done(usize, Option<RejectReason>),
}

impl Relay {
    /// 既定の待ち（[`ARGS_WAIT`]・[`WRITE_STALL`]）で作る。
    pub fn new(cli: PathBuf) -> Self {
        Self {
            cli,
            args_wait: ARGS_WAIT,
            write_stall: WRITE_STALL,
        }
    }

    /// 1 接続を中継する。`conn` は blocking のストリーム（本番は vsock の fd を `UnixStream` に包む。使う操作は
    /// read・write・タイムアウト・shutdown だけで family に依らない）。`accepted_at` は接続を受けた時刻。
    /// - 前提: 子の回収は `table` 経由だけ（[`ChildTable::spawn`] の前提を参照）
    pub fn serve(
        &self,
        conn: UnixStream,
        accepted_at: Instant,
        table: &ChildTable,
        spawner: impl FnOnce(Command) -> io::Result<Child>,
    ) -> Outcome {
        let never = AtomicBool::new(false);
        let first = frame::read_frame(&mut Timed::new(&conn, accepted_at + self.args_wait, &never));
        let (deadline_ms, argv) = match first {
            Ok(Frame::Args { deadline_ms, argv }) => (deadline_ms, argv),
            Ok(_) => return reject_early(&conn, RejectReason::Unexpected),
            Err(e) => {
                return reject_early(&conn, read_reason(e).unwrap_or(RejectReason::Truncated));
            }
        };
        let deadline =
            accepted_at + Duration::from_millis(u64::from(deadline_ms.min(MAX_DEADLINE_MS)));
        if Instant::now() >= deadline {
            return reject_early(&conn, RejectReason::Timeout);
        }
        match self.run(&conn, deadline, argv, table, spawner) {
            Ok(o) => o,
            Err(r) => reject_early(&conn, r),
        }
    }

    fn run(
        &self,
        conn: &UnixStream,
        deadline: Instant,
        argv: Vec<Vec<u8>>,
        table: &ChildTable,
        spawner: impl FnOnce(Command) -> io::Result<Child>,
    ) -> Result<Outcome, RejectReason> {
        let spawn_err = |_| RejectReason::Spawn;
        if !self.cli.is_absolute() {
            return Err(RejectReason::Spawn);
        }
        let (in_ours, in_cli) = UnixStream::pair().map_err(spawn_err)?;
        let (out_ours, out_cli) = UnixStream::pair().map_err(spawn_err)?;
        let (err_ours, err_cli) = UnixStream::pair().map_err(spawn_err)?;
        let mut cmd = Command::new(&self.cli);
        cmd.args(argv.iter().map(|a| OsStr::from_bytes(a)))
            .env_clear()
            .stdin(Stdio::from(OwnedFd::from(in_cli)))
            .stdout(Stdio::from(OwnedFd::from(out_cli)))
            .stderr(Stdio::from(OwnedFd::from(err_cli)));
        // 起動の後に失敗する手順を残さない（失敗すると子が表に残る）。
        let host_w = conn.try_clone().map_err(spawn_err)?;
        let host_r = conn.try_clone().map_err(spawn_err)?;
        let (tx, rx) = mpsc::channel();
        let on_exit = tx.clone();
        let on_exit: OnExit = Box::new(move |s| {
            let _ = on_exit.send(Event::Exited(s));
        });
        let id = table.spawn(cmd, spawner, on_exit).map_err(spawn_err)?;

        let ours = [in_ours, out_ours, err_ours].map(Arc::new);
        let stop = Arc::new(AtomicBool::new(false));
        let broken = Arc::new(AtomicBool::new(false));
        let ctx = Ctx {
            host: Arc::new(Mutex::new(host_w)),
            deadline,
            stall: self.write_stall,
            stop: stop.clone(),
            broken: broken.clone(),
        };
        let mut done = [false; 3];
        let mut result = start_threads(&ctx, host_r, &ours, &tx, &mut done);
        if result.is_ok() {
            result = wait_end(&rx, &ours, deadline, &mut done);
        }

        // 止める（約束 2）。
        if result.is_err() {
            table.kill(&id);
        }
        stop.store(true, Ordering::SeqCst);
        for s in &ours {
            let _ = s.shutdown(Shutdown::Both);
        }
        let stuck = confirm_stopped(&rx, &mut done);
        drop(ctx);

        let replied = stuck == 0 && !broken.load(Ordering::SeqCst) && {
            let fresh = AtomicBool::new(false);
            match result {
                Ok(s) => {
                    let mut w = Timed::new(conn, deadline, &fresh);
                    w.stall = self.write_stall;
                    let ok = frame::write_frame(&mut w, &Frame::Exit(s));
                    if let Err(e) = &ok {
                        result = Err(io_reason(e).unwrap_or(RejectReason::Truncated));
                    }
                    ok.is_ok()
                }
                Err(r) => reply(conn, r),
            }
        };
        Ok(Outcome {
            result,
            replied,
            stuck_threads: stuck,
        })
    }
}

/// 入出力スレッドが共有するもの。
struct Ctx {
    host: Arc<Mutex<UnixStream>>,
    deadline: Instant,
    stall: Duration,
    stop: Arc<AtomicBool>,
    /// ホストへの書き込みがフレームの途中で失敗した（以後、最後のフレームを書かない）。
    broken: Arc<AtomicBool>,
}

fn start_threads(
    ctx: &Ctx,
    host_r: UnixStream,
    ours: &[Arc<UnixStream>; 3],
    tx: &Sender<Event>,
    done: &mut [bool; 3],
) -> Result<ExitStatus, RejectReason> {
    let [stdin, out, err] = ours;
    let bodies: [Pump; 3] = [
        {
            let s = stdin.clone();
            Box::new(move |c| pump_stdin(c, &host_r, &s))
        },
        {
            let s = out.clone();
            Box::new(move |c| pump_output(c, &s, Frame::Stdout))
        },
        {
            let s = err.clone();
            Box::new(move |c| pump_output(c, &s, Frame::Stderr))
        },
    ];
    let mut failed = false;
    for (i, body) in bodies.into_iter().enumerate() {
        let c = ctx.share();
        let tx = tx.clone();
        let spawned = thread::Builder::new()
            .name(format!("relay-io{i}"))
            .spawn(move || {
                // 資源（ソケットの複製）を手放してから終わりを知らせる。
                let r = body(&c);
                drop(c);
                let _ = tx.send(Event::Done(i, r));
            });
        if spawned.is_err() {
            done[i] = true;
            failed = true;
        }
    }
    // 成功時の値は使われない（`wait_end` が置き換える）。
    if failed {
        Err(RejectReason::Spawn)
    } else {
        Ok(ExitStatus::Code(0))
    }
}

impl Ctx {
    fn share(&self) -> Self {
        Self {
            host: self.host.clone(),
            deadline: self.deadline,
            stall: self.stall,
            stop: self.stop.clone(),
            broken: self.broken.clone(),
        }
    }
}

/// CLI の終了と出力の送り切りを期限まで待つ（約束 1・3）。
fn wait_end(
    rx: &Receiver<Event>,
    ours: &[Arc<UnixStream>; 3],
    deadline: Instant,
    done: &mut [bool; 3],
) -> Result<ExitStatus, RejectReason> {
    let mut exited = None;
    loop {
        if let (Some(s), true, true) = (exited, done[1], done[2]) {
            return Ok(s);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(Event::Exited(s)) => {
                exited = Some(match s {
                    ChildStatus::Exited(c) => ExitStatus::Code(c),
                    ChildStatus::Signaled(n) => ExitStatus::Signal(n),
                    ChildStatus::Other(_) => continue,
                });
                // 終了を観測した時点までの出力だけを読む（以後の書き込みは EPIPE になる）。
                for s in &ours[1..] {
                    let _ = s.shutdown(Shutdown::Read);
                }
            }
            Ok(Event::Done(i, r)) => {
                if let Some(d) = done.get_mut(i) {
                    *d = true;
                }
                if let Some(r) = r {
                    return Err(r);
                }
            }
            Err(RecvTimeoutError::Timeout) => return Err(RejectReason::Timeout),
            Err(RecvTimeoutError::Disconnected) => return Err(RejectReason::Spawn),
        }
    }
}

/// 残りのスレッドの終わりを [`STOP_CONFIRM`] まで待ち、止まらなかった数を返す。
fn confirm_stopped(rx: &Receiver<Event>, done: &mut [bool; 3]) -> usize {
    let until = Instant::now() + STOP_CONFIRM;
    while done.contains(&false) {
        let left = until.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(Event::Done(i, _)) => {
                if let Some(d) = done.get_mut(i) {
                    *d = true;
                }
            }
            Ok(Event::Exited(_)) => {}
            Err(_) => break,
        }
    }
    done.iter().filter(|d| !**d).count()
}

/// ホストの `Stdin` を CLI の標準入力へ書く。`StdinEof` で書き側を閉じて終わる。
fn pump_stdin(c: &Ctx, host: &UnixStream, cli: &UnixStream) -> Option<RejectReason> {
    let mut cli_open = true;
    loop {
        match frame::read_frame(&mut Timed::new(host, c.deadline, &c.stop)) {
            Ok(Frame::Stdin(b)) if cli_open => {
                let mut w = Timed::new(cli, c.deadline, &c.stop);
                if let Err(e) = w.write_all(&b) {
                    // CLI が標準入力を先に閉じたら、以後の入力は捨てる（中継は続ける）。
                    match e.kind() {
                        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset => {
                            cli_open = false
                        }
                        _ => return io_reason(&e),
                    }
                }
            }
            Ok(Frame::Stdin(_)) => {}
            Ok(Frame::StdinEof) => {
                let _ = cli.shutdown(Shutdown::Write);
                return None;
            }
            Ok(_) => return Some(RejectReason::Unexpected),
            Err(e) => return read_reason(e),
        }
    }
}

/// CLI の出力を読み、フレームにしてホストへ書く。読み側の終わり（0）で終わる。
fn pump_output(c: &Ctx, cli: &UnixStream, make: fn(Vec<u8>) -> Frame) -> Option<RejectReason> {
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = match Timed::new(cli, c.deadline, &c.stop).read(&mut buf) {
            Ok(0) => return None,
            Ok(n) => n,
            Err(e) => return io_reason(&e),
        };
        let f = make(buf.get(..n).unwrap_or_default().to_vec());
        let host = c.host.lock().unwrap_or_else(PoisonError::into_inner);
        let mut w = Timed::new(&host, c.deadline, &c.stop);
        w.stall = c.stall;
        if let Err(e) = frame::write_frame(&mut w, &f) {
            c.broken.store(true, Ordering::SeqCst);
            return io_reason(&e);
        }
    }
}

/// `Args` の前に断る（スレッドは無い）。
fn reject_early(conn: &UnixStream, r: RejectReason) -> Outcome {
    Outcome {
        result: Err(r),
        replied: reply(conn, r),
        stuck_threads: 0,
    }
}

fn reply(conn: &UnixStream, r: RejectReason) -> bool {
    let never = AtomicBool::new(false);
    let mut w = Timed::new(conn, Instant::now() + REJECT_WRITE, &never);
    frame::write_frame(&mut w, &Frame::Reject(r)).is_ok()
}

/// 期限・停止の印・書き込みの停滞を毎回見る読み書き（約束 1）。
struct Timed<'a> {
    s: &'a UnixStream,
    deadline: Instant,
    stop: &'a AtomicBool,
    stall: Duration,
}

impl<'a> Timed<'a> {
    fn new(s: &'a UnixStream, deadline: Instant, stop: &'a AtomicBool) -> Self {
        Self {
            s,
            deadline,
            stop,
            stall: Duration::MAX,
        }
    }

    /// 次の 1 回の待ち（残り時間と [`POLL`] の小さい方）。停止の印は `ConnectionAborted`、期限切れは `TimedOut`。
    fn slice(&self, since: Instant) -> io::Result<Duration> {
        if self.stop.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || since.elapsed() >= self.stall {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(left.min(POLL).max(Duration::from_millis(1)))
    }
}

fn is_wait(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let since = Instant::now();
        loop {
            self.s.set_read_timeout(Some(self.slice(since)?))?;
            match (&*self.s).read(buf) {
                Err(e) if is_wait(&e) => {}
                r => return r,
            }
        }
    }
}

impl Write for Timed<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let since = Instant::now();
        loop {
            self.s.set_write_timeout(Some(self.slice(since)?))?;
            match (&*self.s).write(buf) {
                Err(e) if is_wait(&e) => {}
                r => return r,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// 入出力の失敗を断る理由へ。停止の印（こちらから止めた）は `None`。
fn io_reason(e: &io::Error) -> Option<RejectReason> {
    match e.kind() {
        io::ErrorKind::ConnectionAborted => None,
        io::ErrorKind::TimedOut => Some(RejectReason::Timeout),
        _ => Some(RejectReason::Truncated),
    }
}

/// フレームの読み取りの失敗を断る理由へ。フレームの境目で閉じられたのも途中切れ（`StdinEof` の前）。
fn read_reason(e: ReadError) -> Option<RejectReason> {
    match e {
        ReadError::Closed => Some(RejectReason::Truncated),
        ReadError::Invalid(r) => Some(r),
        ReadError::Io(e) => io_reason(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 起動して番号・pid・終了の受け口を返す。
    fn record(table: &ChildTable, script: &str) -> (ChildId, i32, Receiver<ChildStatus>) {
        let (tx, rx) = mpsc::channel();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script]);
        let on_exit: OnExit = Box::new(move |s| {
            let _ = tx.send(s);
        });
        let id = table.spawn(cmd, |mut c| c.spawn(), on_exit).unwrap();
        let pid = table.lock().1.get(&id.0).unwrap().0.id();
        (id, i32::try_from(pid).unwrap(), rx)
    }

    fn reap_until(table: &ChildTable, n: usize) {
        let until = Instant::now() + Duration::from_secs(10);
        let mut got = 0;
        while got < n && Instant::now() < until {
            got += table.reap_own();
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(got, n);
    }

    #[test]
    fn mac4_2273_reap_own_reports_own_children() {
        let t = ChildTable::default();
        let (_, _, a) = record(&t, "true");
        let (_, _, b) = record(&t, "exit 3");
        let (_, _, c) = record(&t, "kill -9 $$");
        reap_until(&t, 3);
        assert_eq!(a.try_recv(), Ok(ChildStatus::Exited(0)));
        assert_eq!(b.try_recv(), Ok(ChildStatus::Exited(3)));
        assert_eq!(c.try_recv(), Ok(ChildStatus::Signaled(9)));
        assert!(t.lock().1.is_empty());
    }

    #[test]
    fn mac4_2273_reap_with_ignores_unknown_and_non_exit() {
        let t = ChildTable::default();
        let (id, pid, rx) = record(&t, "sleep 30");
        let unknown = WaitResult::Reaped {
            pid: pid + 1_000_000,
            status: ChildStatus::Exited(0),
        };
        assert_eq!(t.reap_with(|| unknown), unknown);
        let stopped = WaitResult::Reaped {
            pid,
            status: ChildStatus::Other(0x7f),
        };
        assert_eq!(t.reap_with(|| stopped), stopped);
        assert!(rx.try_recv().is_err());
        assert!(t.kill(&id));
        reap_until(&t, 1);
        assert_eq!(rx.try_recv(), Ok(ChildStatus::Signaled(9)));
    }

    /// 回収（`wait`）は表の lock の中で走り、同時に来た kill は削除の後に動いて、回収済みの子へ送らない（SEC-1）。
    #[test]
    fn mac4_2273_reap_with_kill_skips_reaped_child() {
        let t = Arc::new(ChildTable::default());
        let (id, pid, rx) = record(&t, "exit 7");
        let mut killer = None;
        let r = t.reap_with(|| {
            // 回収の間は lock を持っている。
            assert!(t.inner.try_lock().is_err());
            let (t2, id2) = (t.clone(), ChildId(id.0));
            killer = Some(thread::spawn(move || t2.kill(&id2)));
            WaitResult::Reaped {
                pid,
                status: ChildStatus::Exited(7),
            }
        });
        assert_eq!(
            r,
            WaitResult::Reaped {
                pid,
                status: ChildStatus::Exited(7)
            }
        );
        assert_eq!(rx.try_recv(), Ok(ChildStatus::Exited(7)));
        assert!(
            !killer.unwrap().join().unwrap(),
            "kill was sent to a reaped child"
        );
        assert!(!t.kill(&id));
        assert!(t.lock().1.is_empty());
    }

    /// 止める相手は番号で引く: A を回収した後に起動した B へ、A の番号の kill は届かない（PID が使い回されても。
    /// SEC-1）。
    #[test]
    fn mac4_2273_kill_by_stale_id_skips_later_child() {
        let t = ChildTable::default();
        let (a, a_pid, a_rx) = record(&t, "exit 0");
        let _ = t.reap_with(|| WaitResult::Reaped {
            pid: a_pid,
            status: ChildStatus::Exited(0),
        });
        assert_eq!(a_rx.try_recv(), Ok(ChildStatus::Exited(0)));
        let (b, _, b_rx) = record(&t, "sleep 30");
        assert_ne!(a, b);
        assert!(
            !t.kill(&a),
            "kill by a reaped child's id reached another child"
        );
        assert!(b_rx.try_recv().is_err());
        assert!(t.kill(&b));
        reap_until(&t, 1);
        assert_eq!(b_rx.try_recv(), Ok(ChildStatus::Signaled(9)));
    }
}

//! ゲスト内 CLI の中継本体（1 接続 = CLI の 1 回の実行。MAC-4・CLI-1・TASK-191・#2273）。
//!
//! 受け口（接続元の CID の判定・同時接続の上限・停止中の拒否）は [`Gate`]、vsock の待ち受けは `init` が持つ。
//! 1 接続の約束は次の 4 点（詳細は docs/design/macos-shared-vm.md の「中継の約束」）。
//!
//! 1. 期限は 1 つ: 接続を受けた時から最後のフレームまで。値は [`Frame::Args`] の `deadline_ms`（24 時間で
//!    打ち切る）。読み書きは毎回残り時間だけ待つ（`Args` を受けるまでは [`Relay::args_wait`]）。
//!    ホストが [`Relay::write_stall`] の間読まなければ止める
//! 2. 止め方: 終わりに CLI 側の 3 本を自分の側から閉じ、入出力スレッド 3 本の停止を [`STOP_CONFIRM`] 以内に
//!    確かめる。止まらなければ [`Outcome::stuck_threads`] に数え、最後のフレームを送らない（`replied=false`）。
//!    子孫が出力口を持っていても止まる
//! 3. [`Frame::Exit`] を返すのは、CLI の終了を観測するまでに書かれた出力を全部送り切ったときだけ。`Exit` を
//!    1 バイトも書けなかったときは理由を `Reject` で返す。観測の後に
//!    子孫が書いた出力は運ばない（出力の読み側を shutdown して溜まった分だけ読む。Linux の AF_UNIX の意味に依る）。
//!    CLI の終了から観測までの短い間に子孫が書いた分は運ぶことがある
//! 4. 断る理由を分ける: 期限切れ（書き込みの停滞を含む）は `Timeout`、途中切れは `Truncated`、形の誤りは
//!    `TooLong`・`Checksum`・`Malformed`・`Unexpected`、起動の失敗は `Spawn`

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::child_table::{ChildTable, OnExit};
use crate::frame::{self, ExitStatus, Frame, MAX_DEADLINE_MS, ReadError, RejectReason};
use crate::reap::ChildStatus;
use crate::report::ReportLine;

/// `Args` を受けるまでの待ち（期限の値はまだ届いていない）。
pub const ARGS_WAIT: Duration = Duration::from_secs(10);
/// ホストが読まない間、書き込みを待つ上限（超えたら `Timeout`）。
pub const WRITE_STALL: Duration = Duration::from_secs(10);
/// 終わりに入出力スレッドの停止を確かめる上限。
pub const STOP_CONFIRM: Duration = Duration::from_secs(1);
/// 期限を過ぎた後に `Reject` を書く上限（`Timeout` を伝えるためだけに使う）。
const REJECT_WRITE: Duration = Duration::from_secs(1);
/// フレームを書きかけたまま停止・期限に当たったとき、書き終えるまで待つ上限（[`STOP_CONFIRM`] より短い）。
const FINISH_GRACE: Duration = Duration::from_millis(500);
/// 1 回の読み書きの待ちの刻み（停止の印を見る間隔）。
const POLL: Duration = Duration::from_millis(200);
/// CLI の出力を読む単位（[`frame::MAX_PAYLOAD`] 以下）。
const CHUNK: usize = 16 * 1024;

/// 入出力スレッドの本体（戻り値は断る理由）。
type Pump = Box<dyn FnOnce(&Ctx) -> Option<RejectReason> + Send>;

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
    /// - 前提: 本番の `spawner` は [`crate::cgroup::spawn_cli`]（`fandhe/cli` へ入れ、非特権へ降格してから exec）を
    ///   包んだものを渡す。中継は降格を確かめない（`Command::spawn` をそのまま渡すと root の CLI になる）
    /// - 戻り値: 結果と、どの経路でも作る計装行（`op=relay`。所要時間は `accepted_at` から。REPAIR-4）
    pub fn serve(
        &self,
        conn: UnixStream,
        accepted_at: Instant,
        table: &ChildTable,
        spawner: impl FnOnce(Command) -> io::Result<Child>,
    ) -> (Outcome, ReportLine) {
        let o = self.serve_inner(&conn, accepted_at, table, spawner);
        let line = ReportLine::relay_op(
            o.result.map(|_| ()),
            o.replied,
            o.stuck_threads,
            accepted_at.elapsed(),
        );
        (o, line)
    }

    fn serve_inner(
        &self,
        conn: &UnixStream,
        accepted_at: Instant,
        table: &ChildTable,
        spawner: impl FnOnce(Command) -> io::Result<Child>,
    ) -> Outcome {
        let never = AtomicBool::new(false);
        let first = frame::read_frame(&mut Timed::new(conn, accepted_at + self.args_wait, &never));
        let (deadline_ms, argv) = match first {
            Ok(Frame::Args { deadline_ms, argv }) => (deadline_ms, argv),
            Ok(_) => return reject_early(conn, RejectReason::Unexpected),
            Err(e) => {
                return reject_early(conn, read_reason(e).unwrap_or(RejectReason::Truncated));
            }
        };
        let deadline =
            accepted_at + Duration::from_millis(u64::from(deadline_ms.min(MAX_DEADLINE_MS)));
        if Instant::now() >= deadline {
            return reject_early(conn, RejectReason::Timeout);
        }
        match self.run(conn, deadline, argv, table, spawner) {
            Ok(o) => o,
            Err(r) => reject_early(conn, r),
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
        // 送れなかった（`Kill::Failed`）ときも中継は閉じる。CLI は非特権で、残りは回収ループが拾う。
        if result.is_err() {
            let _ = table.kill(&id);
        }
        stop.store(true, Ordering::SeqCst);
        for s in &ours {
            let _ = s.shutdown(Shutdown::Both);
        }
        let stuck = confirm_stopped(&rx, &mut done);
        drop(ctx);

        // 止まらないスレッドがある・境目が崩れたときは最後のフレームを書かない（約束 2）。
        let replied = stuck == 0
            && !broken.load(Ordering::SeqCst)
            && self.reply_last(conn, deadline, &mut result);
        Ok(Outcome {
            result,
            replied,
            stuck_threads: stuck,
        })
    }
}

impl Relay {
    /// 最後のフレームを書く（約束 3・4）。`Exit` を 1 バイトも書けずに失敗したら、`result` を理由に置き換えて
    /// `Reject` を書く（期限切れでも [`REJECT_WRITE`] の間は書く）。書きかけで失敗したら境目が崩れたので何も足さない。
    fn reply_last(
        &self,
        conn: &UnixStream,
        deadline: Instant,
        result: &mut Result<ExitStatus, RejectReason>,
    ) -> bool {
        if let Ok(s) = *result {
            let fresh = AtomicBool::new(false);
            let mut w = Timed::new(conn, deadline, &fresh);
            w.stall = self.write_stall;
            let Err(e) = frame::write_frame(&mut w, &Frame::Exit(s)) else {
                return true;
            };
            *result = Err(io_reason(&e).unwrap_or(RejectReason::Truncated));
            if w.written > 0 {
                return false;
            }
        }
        match *result {
            Err(r) => reply(conn, r),
            Ok(_) => false,
        }
    }
}

/// ホストの CID（`VMADDR_CID_HOST`。`linux/vm_sockets.h`）。受け口はこれ以外からの接続を断る。
pub const HOST_CID: u32 = 2;
/// 同時に中継する接続の上限（超えた接続は断る。子の表もこの数で小さく保つ）。
pub const MAX_ACTIVE: usize = 8;
/// accept の 1 回の待ち（停止の印を見る間隔。listener の `SO_RCVTIMEO`）。
pub const ACCEPT_SLICE: Duration = Duration::from_secs(1);

/// CLI の起動（本番は [`crate::cgroup::spawn_cli`]。起動の結果と計装行）。
pub type SpawnCli = fn(Command) -> (io::Result<Child>, ReportLine);
/// 計装行の書き手（本番は hvc0）。
pub type Log = Box<dyn Fn(&ReportLine) + Send + Sync>;

/// 受け口が接続を断った理由（記録の固定文言。ホストへはフレームを返さず閉じる）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refuse {
    /// 停止の手順に入った後（[`Gate::stop`]）。
    Stopping,
    /// 同時接続が [`MAX_ACTIVE`] に達している。
    Busy,
    /// 接続元が [`HOST_CID`] でない。
    PeerCid,
    /// 中継スレッドを起動できなかった。
    Thread,
}

impl Refuse {
    /// 記録に使う固定文言。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stopping => "stopping",
            Self::Busy => "busy",
            Self::PeerCid => "peer-cid",
            Self::Thread => "thread",
        }
    }
}

/// 中継の受け口。接続ごとにスレッドで [`Relay::serve`] を回し、計装行を子の表の lock の外で書く。
/// - 前提: 子の回収は `table` 経由だけ（回収ループは [`crate::child_table::TableWaiter`] で回す）
/// - 停止: [`Gate::stop`] の後は新しい接続を断り、受け付け済みの接続でも CLI を起動しない（`Spawn` で断る）
pub struct Gate {
    relay: Relay,
    table: Arc<ChildTable>,
    spawn: SpawnCli,
    log: Log,
    stopping: AtomicBool,
    active: AtomicUsize,
}

/// 中継スレッドの終わりで同時接続の数を戻す。
struct Slot(Arc<Gate>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Gate {
    /// 受け口を作る。
    pub fn new(relay: Relay, table: Arc<ChildTable>, spawn: SpawnCli, log: Log) -> Arc<Self> {
        Arc::new(Self {
            relay,
            table,
            spawn,
            log,
            stopping: AtomicBool::new(false),
            active: AtomicUsize::new(0),
        })
    }

    /// 停止の手順に入る（`shutdown` の `kill(-1)` の前に呼ぶ）。中継中の CLI は `kill(-1)` が止める。
    /// 印は子の表の lock の中で立てる。起動の判定から `spawner` の完了までも同じ lock の中なので、戻った後に
    /// 子は作られず、起動中の子は戻る前に表へ入っている（`kill(-1)` の対象になる）。
    pub fn stop(&self) {
        self.table
            .exclusive(|| self.stopping.store(true, Ordering::SeqCst));
    }

    /// 受けた 1 接続を判定し、受けるなら中継スレッドを起動する。断ったら接続を閉じて理由を返す（行は書かない）。
    pub fn admit(
        self: &Arc<Self>,
        conn: UnixStream,
        cid: u32,
        accepted_at: Instant,
    ) -> Result<(), Refuse> {
        if self.stopping.load(Ordering::SeqCst) {
            return Err(Refuse::Stopping);
        }
        if cid != HOST_CID {
            return Err(Refuse::PeerCid);
        }
        let taken = self
            .active
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < MAX_ACTIVE).then_some(n + 1)
            });
        if taken.is_err() {
            return Err(Refuse::Busy);
        }
        let slot = Slot(self.clone());
        thread::Builder::new()
            .name("relay".into())
            .spawn(move || slot.0.serve_one(conn, accepted_at))
            .map(drop)
            .map_err(|_| Refuse::Thread)
    }

    fn serve_one(&self, conn: UnixStream, accepted_at: Instant) {
        let mut spawned = None;
        let (_, line) = self.relay.serve(conn, accepted_at, &self.table, |cmd| {
            // 子の表の lock の中（`Gate::stop` と直列）。受け付けた後に停止へ入った接続でも起動しない。
            if self.stopping.load(Ordering::SeqCst) {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            let (r, l) = (self.spawn)(cmd);
            spawned = Some(l);
            r
        });
        // `spawner` は子の表の lock の中で呼ばれるので、起動の行は lock を外した後（中継の終わり）に書く。
        if let Some(l) = spawned {
            (self.log)(&l);
        }
        (self.log)(&line);
    }

    /// `listener` から受け続け、[`Gate::stop`] の後に戻る（listener を閉じる）。accept の待ちは
    /// [`ACCEPT_SLICE`] ごとに切る。`accept` は接続と接続元の CID を返す（本番は `sys::vsock::accept`）。
    /// - エラー: listener に待ちの上限を設定できなければ、受けずに返す
    pub fn accept_loop(
        self: &Arc<Self>,
        listener: OwnedFd,
        mut accept: impl FnMut(BorrowedFd<'_>) -> io::Result<(OwnedFd, u32)>,
    ) -> io::Result<()> {
        // `SO_RCVTIMEO` は family に依らず accept の待ちにも効く（`UnixStream` は設定の口として借りるだけ）。
        let s = UnixStream::from(listener);
        s.set_read_timeout(Some(ACCEPT_SLICE))?;
        let listener = OwnedFd::from(s);
        while !self.stopping.load(Ordering::SeqCst) {
            let start = Instant::now();
            match accept(listener.as_fd()) {
                Ok((fd, cid)) => {
                    // 期限は接続を受けた時から（accept の待ちを含めない）。
                    let accepted_at = Instant::now();
                    if let Err(r) = self.admit(UnixStream::from(fd), cid, accepted_at) {
                        (self.log)(&ReportLine::relay_refused(r, cid, accepted_at.elapsed()));
                    }
                }
                Err(e) if is_wait(&e) => {}
                Err(e) => {
                    let errno = crate::report::Errno::from_io(&e);
                    (self.log)(&ReportLine::init_op(
                        crate::report::InitOp::RelayAccept,
                        Err(errno),
                        start.elapsed(),
                    ));
                    // fd の枯渇などが続いても busy loop にしない。
                    thread::sleep(ACCEPT_SLICE);
                }
            }
        }
        Ok(())
    }
}

/// 入出力スレッドが共有するもの。
struct Ctx {
    host: Arc<Mutex<UnixStream>>,
    deadline: Instant,
    stall: Duration,
    stop: Arc<AtomicBool>,
    /// ホストへ 1 バイト以上書いた後にフレームの書き込みが失敗した（境目が崩れたので最後のフレームを書かない）。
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
            if w.written > 0 {
                c.broken.store(true, Ordering::SeqCst);
            }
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

/// 期限・停止の印・書き込みの停滞を毎回見る読み書き（約束 1）。1 フレームごとに作る。
struct Timed<'a> {
    s: &'a UnixStream,
    deadline: Instant,
    stop: &'a AtomicBool,
    stall: Duration,
    /// 書けたバイト数。
    written: usize,
    /// 書きかけで停止・期限に当たったときの書き終えの上限（[`FINISH_GRACE`]）。
    finish_by: Option<Instant>,
}

impl<'a> Timed<'a> {
    fn new(s: &'a UnixStream, deadline: Instant, stop: &'a AtomicBool) -> Self {
        Self {
            s,
            deadline,
            stop,
            stall: Duration::MAX,
            written: 0,
            finish_by: None,
        }
    }

    /// 次の 1 回の待ち（残り時間と [`POLL`] の小さい方）。停止の印は `ConnectionAborted`、期限切れ・停滞は
    /// `TimedOut`。書きかけ（`written > 0`）なら境目を保つため [`FINISH_GRACE`] まで書き続ける。
    fn slice(&mut self, since: Instant) -> io::Result<Duration> {
        let now = Instant::now();
        let kind = if self.stop.load(Ordering::SeqCst) {
            io::ErrorKind::ConnectionAborted
        } else if now >= self.deadline || now.saturating_duration_since(since) >= self.stall {
            io::ErrorKind::TimedOut
        } else {
            let left = self.deadline.saturating_duration_since(now);
            return Ok(left.min(POLL).max(Duration::from_millis(1)));
        };
        if self.written == 0 {
            return Err(kind.into());
        }
        let until = *self.finish_by.get_or_insert(now + FINISH_GRACE);
        match until.checked_duration_since(now) {
            Some(left) if !left.is_zero() => Ok(left.min(POLL)),
            _ => Err(kind.into()),
        }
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
                Ok(n) => {
                    self.written = self.written.saturating_add(n);
                    return Ok(n);
                }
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

    fn timed<'a>(s: &'a UnixStream, stop: &'a AtomicBool, deadline: Instant) -> Timed<'a> {
        Timed::new(s, deadline, stop)
    }

    /// MAC-4・REPAIR-5: 書く前なら停止・期限で即座に止め、理由を分ける。
    #[test]
    fn mac4_2273_slice_stops_before_writing() {
        let (a, _b) = UnixStream::pair().unwrap();
        let now = Instant::now();
        let stop = AtomicBool::new(true);
        let e = timed(&a, &stop, now + POLL * 10).slice(now).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);
        let go = AtomicBool::new(false);
        let e = timed(&a, &go, now).slice(now).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert_eq!(io_reason(&e), Some(RejectReason::Timeout));
        let mut t = timed(&a, &go, now + POLL * 10);
        t.stall = Duration::ZERO;
        assert_eq!(t.slice(now).unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    /// MAC-4・REPAIR-2: 書きかけなら [`FINISH_GRACE`] までは書き続け、過ぎたら止める（境目を崩さない）。
    #[test]
    fn mac4_2273_slice_finishes_frame_within_grace() {
        let (a, _b) = UnixStream::pair().unwrap();
        let stop = AtomicBool::new(true);
        let now = Instant::now();
        let mut t = timed(&a, &stop, now);
        t.written = 1;
        let w = t.slice(now).unwrap();
        assert!(w > Duration::ZERO && w <= POLL, "{w:?}");
        assert!(
            t.finish_by
                .is_some_and(|f| f <= Instant::now() + FINISH_GRACE)
        );
        t.finish_by = Some(now);
        assert_eq!(
            t.slice(now).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    }

    /// MAC-4・REPAIR-4: こちらから止めた（`ConnectionAborted`）は理由にしない。途中切れは `Truncated`。
    #[test]
    fn mac4_2273_reasons_map() {
        assert_eq!(io_reason(&io::ErrorKind::ConnectionAborted.into()), None);
        assert_eq!(
            io_reason(&io::ErrorKind::BrokenPipe.into()),
            Some(RejectReason::Truncated)
        );
        assert_eq!(
            read_reason(ReadError::Closed),
            Some(RejectReason::Truncated)
        );
        assert_eq!(
            read_reason(ReadError::Invalid(RejectReason::Checksum)),
            Some(RejectReason::Checksum)
        );
    }
}

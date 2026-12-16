//! 中継の受け口（`relay::Gate`）の照合（MAC-4・CLI-1・SEC-1・#2273・#5278）。
//!
//! どの試験も CLI を起動しない（spawner は失敗を返す）。受け口から実の子の回収までの通しは
//! `init` の単体試験（`waitpid(-1)` を使うので試験バイナリを再起動した子で回す）。
#![cfg(target_os = "linux")]

use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use fandhe_container_guest_init::child_table::ChildTable;
use fandhe_container_guest_init::frame::{self, Frame, RejectReason};
use fandhe_container_guest_init::reap::WaitResult;
use fandhe_container_guest_init::relay::{Gate, HOST_CID, Log, MAX_ACTIVE, Refuse, Relay};
use fandhe_container_guest_init::report::{InitOp, ReportLine};

/// 試験の待ちの上限（これを超えたら起きなかったとみなす）。
const LIMIT: Duration = Duration::from_secs(20);

type Lines = Arc<Mutex<Vec<String>>>;

fn spawn_line() -> ReportLine {
    ReportLine::init_op(InitOp::SpawnCli, Ok(()), Duration::from_micros(1))
}

fn logger() -> (Lines, Log) {
    let lines = Lines::default();
    let l = lines.clone();
    (
        lines,
        Box::new(move |r: &ReportLine| l.lock().unwrap().push(r.as_str().to_string())),
    )
}

fn args(script: &str) -> Frame {
    Frame::Args {
        deadline_ms: 10_000,
        argv: vec![b"-c".to_vec(), script.as_bytes().to_vec()],
    }
}

/// 最後のフレームまで読む。
fn last_frame(h: &mut UnixStream) -> Frame {
    loop {
        match frame::read_frame(h) {
            Ok(Frame::Stdout(_) | Frame::Stderr(_)) => {}
            Ok(f) => return f,
            Err(e) => panic!("no final frame: {e:?}"),
        }
    }
}

/// 要求（`Args` と `StdinEof`）を送る。ゲストは `Args` だけで断って閉じることがあるので、`StdinEof` は
/// 閉じた接続への書き込みの失敗を許す（ホストの `plugin-macos::relay_client::run` と同じ契約）。
fn send_request(h: &mut UnixStream, args: &Frame) {
    frame::write_frame(h, args).unwrap();
    if let Err(e) = frame::write_frame(h, &Frame::StdinEof) {
        assert!(
            matches!(
                e.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ),
            "{e:?}"
        );
    }
}

/// 中継が閉じた接続のホスト側は、フレームを受けずに EOF を読む。
fn assert_closed_without_frame(mut h: UnixStream) {
    h.set_read_timeout(Some(LIMIT)).unwrap();
    let mut b = [0u8; 1];
    assert_eq!(h.read(&mut b).unwrap(), 0);
}

/// 行が `n` 本になるまで待つ（上限 [`LIMIT`]）。
fn wait_lines(lines: &Lines, n: usize) -> Vec<String> {
    let t0 = Instant::now();
    loop {
        let v = lines.lock().unwrap().clone();
        if v.len() >= n || t0.elapsed() > LIMIT {
            return v;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

static STOP_SPAWNS: AtomicUsize = AtomicUsize::new(0);

fn counting_spawn(_c: Command) -> (io::Result<Child>, ReportLine) {
    STOP_SPAWNS.fetch_add(1, Ordering::SeqCst);
    (Err(io::Error::other("not used")), spawn_line())
}

fn gate(spawn: fandhe_container_guest_init::relay::SpawnCli) -> (Arc<Gate>, Lines) {
    let (lines, log) = logger();
    let g = Gate::new(
        Relay::new(PathBuf::from("/bin/sh")),
        Arc::new(ChildTable::default()),
        spawn,
        log,
    );
    (g, lines)
}

/// 停止の手順に入った後の接続は受けず、フレームを返さずに閉じる（#5278-2）。
#[test]
fn mac4_5278_admit_after_stop_is_refused() {
    let (g, lines) = gate(counting_spawn);
    g.stop();
    let (h, guest) = UnixStream::pair().unwrap();
    assert_eq!(
        g.admit(guest, HOST_CID, Instant::now()),
        Err(Refuse::Stopping)
    );
    assert_closed_without_frame(h);
    assert!(lines.lock().unwrap().is_empty());
}

/// 受け付けた後に停止へ入った接続は、CLI を起動せず `Reject(Spawn)` を返す（#5278-2）。
#[test]
fn mac4_5278_admitted_then_stop_does_not_spawn() {
    let (g, lines) = gate(counting_spawn);
    let before = STOP_SPAWNS.load(Ordering::SeqCst);
    let (mut h, guest) = UnixStream::pair().unwrap();
    h.set_read_timeout(Some(LIMIT)).unwrap();
    assert_eq!(g.admit(guest, HOST_CID, Instant::now()), Ok(()));
    g.stop();
    send_request(&mut h, &args("true"));
    assert_eq!(last_frame(&mut h), Frame::Reject(RejectReason::Spawn));
    let v = wait_lines(&lines, 1);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(
        v[0].starts_with("fandhe-guest: init op=relay result=error reason=spawn "),
        "{v:?}"
    );
    assert_eq!(STOP_SPAWNS.load(Ordering::SeqCst), before);
}

/// ホスト以外の CID は受けない（SEC-1）。
#[test]
fn mac4_2273_admit_rejects_non_host_cid() {
    let (g, _) = gate(counting_spawn);
    let (h, guest) = UnixStream::pair().unwrap();
    assert_eq!(g.admit(guest, 3, Instant::now()), Err(Refuse::PeerCid));
    assert_closed_without_frame(h);
}

/// 同時接続の上限を超えた接続は受けない。
#[test]
fn mac4_2273_admit_rejects_over_limit() {
    let (g, _) = gate(counting_spawn);
    let mut held = Vec::new();
    for _ in 0..MAX_ACTIVE {
        let (h, guest) = UnixStream::pair().unwrap();
        assert_eq!(g.admit(guest, HOST_CID, Instant::now()), Ok(()));
        held.push(h);
    }
    let (h, guest) = UnixStream::pair().unwrap();
    assert_eq!(g.admit(guest, HOST_CID, Instant::now()), Err(Refuse::Busy));
    assert_closed_without_frame(h);
    drop(held);
}

static LOCK_TABLE: Mutex<Option<Arc<ChildTable>>> = Mutex::new(None);

fn failing_spawn(_c: Command) -> (io::Result<Child>, ReportLine) {
    (Err(io::Error::other("spawn failed")), spawn_line())
}

/// 記録の行は子の表の lock の外で書く（#5278-1）。書き手の中から別スレッドで表の lock を取り、取れた
/// ことを記録する（lock の中で書いていれば取れずに上限で `locked` になる）。
#[test]
fn mac4_5278_lines_are_written_outside_table_lock() {
    let table = Arc::new(ChildTable::default());
    *LOCK_TABLE.lock().unwrap() = Some(table.clone());
    let lines = Lines::default();
    let l = lines.clone();
    let log: Log = Box::new(move |r: &ReportLine| {
        let t = LOCK_TABLE.lock().unwrap().clone().unwrap();
        let (tx, rx) = mpsc::sync_channel(1);
        thread::spawn(move || {
            t.reap_with(|| WaitResult::NothingReady);
            let _ = tx.send(());
        });
        let free = rx.recv_timeout(Duration::from_secs(5)).is_ok();
        l.lock()
            .unwrap()
            .push(format!("free={free} {}", r.as_str()));
    });
    let g = Gate::new(
        Relay::new(PathBuf::from("/bin/sh")),
        table,
        failing_spawn,
        log,
    );
    let (mut h, guest) = UnixStream::pair().unwrap();
    h.set_read_timeout(Some(LIMIT)).unwrap();
    assert_eq!(g.admit(guest, HOST_CID, Instant::now()), Ok(()));
    send_request(&mut h, &args("true"));
    assert_eq!(last_frame(&mut h), Frame::Reject(RejectReason::Spawn));
    let v = wait_lines(&lines, 2);
    assert_eq!(v.len(), 2, "{v:?}");
    assert_eq!(v[0], format!("free=true {}", spawn_line().as_str()));
    assert!(
        v[1].starts_with("free=true fandhe-guest: init op=relay result=error reason=spawn "),
        "{v:?}"
    );
}

static RACE_GATE: Mutex<Option<Arc<Gate>>> = Mutex::new(None);
static RACE_SEEN: Mutex<Option<&'static str>> = Mutex::new(None);
static RACE_STOPPER: Mutex<Option<thread::JoinHandle<()>>> = Mutex::new(None);

/// `/proc/<tid>/syscall` の先頭（実行中の syscall 番号）。走っている間は `None`。
fn current_syscall(tid: &str) -> Option<i64> {
    let s = std::fs::read_to_string(format!("/proc/self/task/{tid}/syscall")).ok()?;
    s.split_whitespace().next()?.parse().ok()
}

/// 起動の判定から spawner の完了までの間に別スレッドで `stop()` を呼び、`stop()` が先に戻ったか、
/// lock の待ち（futex）に入ったかを記録する。CLI は起動しない。
fn racing_spawn(_c: Command) -> (io::Result<Child>, ReportLine) {
    let g = RACE_GATE.lock().unwrap().clone().unwrap();
    let (tid_tx, tid_rx) = mpsc::sync_channel(1);
    let (done_tx, done_rx) = mpsc::sync_channel(1);
    let h = thread::spawn(move || {
        let me = std::fs::read_link("/proc/thread-self").unwrap();
        let tid = me.file_name().unwrap().to_string_lossy().into_owned();
        tid_tx.send(tid).unwrap();
        g.stop();
        let _ = done_tx.send(());
    });
    let tid = tid_rx.recv_timeout(LIMIT).unwrap();
    let t0 = Instant::now();
    let seen = loop {
        if done_rx.try_recv().is_ok() {
            break "stop-returned-before-spawn";
        }
        if current_syscall(&tid) == Some(libc::SYS_futex) {
            break "stop-blocked";
        }
        if t0.elapsed() > LIMIT {
            break "undetermined";
        }
        thread::yield_now();
    };
    *RACE_SEEN.lock().unwrap() = Some(seen);
    *RACE_STOPPER.lock().unwrap() = Some(h);
    (Err(io::Error::other("not used")), spawn_line())
}

/// 起動の判定から spawner の完了までの間に呼んだ `stop()` は、spawner が戻るまで戻らない（`kill(-1)` の後に
/// 子を作らない。MAC-4・SEC-1・#2273）。
#[test]
fn mac4_2273_stop_waits_for_inflight_spawn() {
    let (g, _) = gate(racing_spawn);
    *RACE_GATE.lock().unwrap() = Some(g.clone());
    let (mut h, guest) = UnixStream::pair().unwrap();
    h.set_read_timeout(Some(LIMIT)).unwrap();
    assert_eq!(g.admit(guest, HOST_CID, Instant::now()), Ok(()));
    send_request(&mut h, &args("true"));
    assert_eq!(last_frame(&mut h), Frame::Reject(RejectReason::Spawn));
    assert_eq!(*RACE_SEEN.lock().unwrap(), Some("stop-blocked"));
    let stopper = RACE_STOPPER.lock().unwrap().take().unwrap();
    stopper.join().unwrap();
    let (h2, guest2) = UnixStream::pair().unwrap();
    assert_eq!(
        g.admit(guest2, HOST_CID, Instant::now()),
        Err(Refuse::Stopping)
    );
    drop(h2);
}

/// 期限は接続を受けた時から数え、accept の待ちを含めない（MAC-4・REPAIR-5・#2273）。accept の待ちが
/// 期限（500ms）より長くても `Timeout` にならず起動まで進む（spawner の失敗で `Spawn`）。
#[test]
fn mac4_2273_deadline_starts_after_accept() {
    use std::os::fd::{BorrowedFd, OwnedFd};
    use std::os::unix::net::UnixListener;

    let (g, _) = gate(failing_spawn);
    let dir = std::env::temp_dir().join(format!("fandhe-relay-accept-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("s");
    let listener = OwnedFd::from(UnixListener::bind(&path).unwrap());
    let wait = Duration::from_millis(800);
    // accept の待ちを模す（接続が届いてから `wait` まで返さない）。
    let accept = move |fd: BorrowedFd<'_>| -> io::Result<(OwnedFd, u32)> {
        let entered = Instant::now();
        let l = UnixListener::from(fd.try_clone_to_owned()?);
        let (s, _) = l.accept()?;
        thread::sleep(wait.saturating_sub(entered.elapsed()));
        Ok((OwnedFd::from(s), HOST_CID))
    };
    let g2 = g.clone();
    let looper = thread::spawn(move || g2.accept_loop(listener, accept).is_ok());

    let mut h = UnixStream::connect(&path).unwrap();
    h.set_read_timeout(Some(LIMIT)).unwrap();
    let short = Frame::Args {
        deadline_ms: 500,
        argv: vec![b"-c".to_vec(), b"true".to_vec()],
    };
    send_request(&mut h, &short);
    assert_eq!(last_frame(&mut h), Frame::Reject(RejectReason::Spawn));
    g.stop();
    assert!(looper.join().unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

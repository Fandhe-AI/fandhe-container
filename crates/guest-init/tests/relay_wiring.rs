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
    frame::write_frame(&mut h, &args("true")).unwrap();
    frame::write_frame(&mut h, &Frame::StdinEof).unwrap();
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
    frame::write_frame(&mut h, &args("true")).unwrap();
    frame::write_frame(&mut h, &Frame::StdinEof).unwrap();
    assert_eq!(last_frame(&mut h), Frame::Reject(RejectReason::Spawn));
    let v = wait_lines(&lines, 2);
    assert_eq!(v.len(), 2, "{v:?}");
    assert_eq!(v[0], format!("free=true {}", spawn_line().as_str()));
    assert!(
        v[1].starts_with("free=true fandhe-guest: init op=relay result=error reason=spawn "),
        "{v:?}"
    );
}

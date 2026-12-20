//! 起動の後半の順序（待ち受け → mount 報告 → ready）の結合試験（MAC-4・CLI-1・#5315）。
//!
//! `listen_then_report` に実の受け口（`relay::Gate` と `accept_loop`）と報告処理を組み合わせる。vsock の
//! 代わりに Linux の抽象名前空間の UNIX ソケットで listen し（`accept_loop` は fd と CID を返す accept を
//! 差し替えられる）、報告の行を受け取った時点でホスト役が接続して 1 往復する。CLI は起動しない（spawner は
//! 失敗を返し、受け口は `Reject(Spawn)` を返す）。
#![cfg(target_os = "linux")]

use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fandhe_container_guest_init::READY_MARKER;
use fandhe_container_guest_init::child_table::ChildTable;
use fandhe_container_guest_init::directive::{Directive, MountPoint};
use fandhe_container_guest_init::frame::{self, Frame, RejectReason};
use fandhe_container_guest_init::process::{BootOps, GuestOps, listen_then_report};
use fandhe_container_guest_init::relay::{Gate, HOST_CID, Relay};
use fandhe_container_guest_init::report::{Errno, InitOp, ReportLine};

/// 試験の待ちの上限（これを超えたら起きなかったとみなす）。
const LIMIT: Duration = Duration::from_secs(20);

type Lines = Arc<Mutex<Vec<String>>>;

fn failing_spawn(_c: Command) -> (io::Result<Child>, ReportLine) {
    (
        Err(io::Error::other("not used")),
        ReportLine::init_op(InitOp::SpawnCli, Ok(()), Duration::from_micros(1)),
    )
}

/// `n` 行そろうまで期限つきで待つ（足りないまま期限が来たら戻り、件数の照合で落ちる）。
fn wait_lines(lines: &Lines, n: usize) {
    let t0 = Instant::now();
    while lines.lock().unwrap().len() < n && t0.elapsed() < LIMIT {
        thread::sleep(Duration::from_millis(5));
    }
}

/// 抽象名前空間の listener から 1 件受ける（CID はホストのものとして返す）。
fn accept_unix(fd: BorrowedFd<'_>) -> io::Result<(OwnedFd, u32)> {
    let (s, _) = UnixListener::from(fd.try_clone_to_owned()?).accept()?;
    Ok((OwnedFd::from(s), HOST_CID))
}

/// ホスト役: 中継へ接続して 1 往復し、最後のフレームを固定文言で返す（接続できなければ `connect-error`）。
fn probe_relay(addr: &SocketAddr) -> String {
    let Ok(mut h) = UnixStream::connect_addr(addr) else {
        return "connect-error".into();
    };
    h.set_read_timeout(Some(LIMIT)).unwrap();
    frame::write_frame(
        &mut h,
        &Frame::Args {
            deadline_ms: 10_000,
            argv: vec![b"-c".to_vec(), b"true".to_vec()],
        },
    )
    .unwrap();
    frame::write_frame(&mut h, &Frame::StdinEof).unwrap();
    loop {
        match frame::read_frame(&mut h) {
            Ok(Frame::Stdout(_) | Frame::Stderr(_)) => {}
            Ok(Frame::Reject(RejectReason::Spawn)) => return "reject-spawn".into(),
            Ok(f) => return format!("{f:?}"),
            Err(e) => return format!("read-error {e:?}"),
        }
    }
}

/// mount は偽、受け口は実物。報告の行を書くたびに中継へ接続してみる。
struct Boot {
    addr: SocketAddr,
    relay_lines: Lines,
    accept_thread: Option<JoinHandle<io::Result<()>>>,
    events: Vec<String>,
}

impl GuestOps for Boot {
    type MountTarget = ();
    fn ensure_mount_point(&mut self, _mp: &MountPoint) -> Result<(), Errno> {
        Ok(())
    }
    fn mount_virtiofs(&mut self, _t: (), _d: &Directive) -> Result<(), Errno> {
        Ok(())
    }
    fn write_line(&mut self, line: &ReportLine) {
        let relay = probe_relay(&self.addr);
        self.events.push(format!("{} relay={relay}", line.as_str()));
        // 受け口は最後のフレームを書いた後に別スレッドでログを足す。1 往復の 2 行がそろってから次へ進む
        // （最後にまとめて待つと、2 回の往復の行が交錯して順序の照合が揺れる。#5317・REPAIR-12）。
        wait_lines(&self.relay_lines, 2 * self.events.len());
    }
}

impl BootOps for Boot {
    type Relay = Arc<Gate>;
    fn start_power_button_watchers(&mut self) {}
    fn start_relay_listener(&mut self) -> Option<Arc<Gate>> {
        let listener = UnixListener::bind_addr(&self.addr).unwrap();
        let l = self.relay_lines.clone();
        let gate = Gate::new(
            Relay::new(PathBuf::from("/bin/sh")),
            Arc::new(ChildTable::default()),
            failing_spawn,
            Box::new(move |r: &ReportLine| l.lock().unwrap().push(r.as_str().to_string())),
        );
        let g = gate.clone();
        self.accept_thread = Some(thread::spawn(move || {
            g.accept_loop(OwnedFd::from(listener), accept_unix)
        }));
        Some(gate)
    }
}

/// MAC-4・CLI-1・#5315: mount 報告と ready を受け取った時点で、中継へ接続して 1 往復できる。
#[test]
fn mac4_cli1_5315_relay_accepts_when_mount_report_arrives() {
    let name = format!("fandhe-guest-init-boot-order-{}", std::process::id());
    let mut boot = Boot {
        addr: SocketAddr::from_abstract_name(name.as_bytes()).unwrap(),
        relay_lines: Lines::default(),
        accept_thread: None,
        events: Vec::new(),
    };
    let (out, gate) = listen_then_report("fandhe.virtiofs=a:/mnt/fandhe/a:ro", &mut boot);
    assert_eq!(out.mounted, 1);
    assert_eq!(
        boot.events,
        vec![
            "fandhe-guest: virtiofs-mount v1 tag=a result=ok relay=reject-spawn".to_string(),
            format!("{READY_MARKER} relay=reject-spawn"),
        ]
    );
    // 受け口を止め、accept の待ち（1 秒刻み）が戻るのを期限つきで待つ。
    gate.expect("relay listener").stop();
    let t = boot.accept_thread.take().unwrap();
    let t0 = Instant::now();
    while !t.is_finished() {
        assert!(t0.elapsed() < LIMIT, "accept loop did not stop");
        thread::sleep(Duration::from_millis(5));
    }
    t.join().unwrap().unwrap();
    // 2 回の往復とも受け口が受けて中継した（起動の行と中継の結果の行が 1 組ずつ。4 行は `write_line` が待ち済み）。
    let v = boot.relay_lines.lock().unwrap().clone();
    assert_eq!(v.len(), 4, "{v:?}");
    for pair in v.chunks(2) {
        assert!(
            pair[1].starts_with("fandhe-guest: init op=relay result=error reason=spawn "),
            "{v:?}"
        );
    }
}

//! DNS ヘルパーのプロセス起動・準備完了待ち・UDP 往復・回収の結合試験（非特権・3 OS。
//! NET-5・TASK-141.1・#321・MS-8）。
//!
//! 自身の実行ファイルをヘルパーとして再実行する（`--listen` つきで起動されたらヘルパー本体 `run_dns_helper_main`
//! として振る舞う）ため `harness = false`。ループバック `127.0.0.1:0` のみを使い root を要さない。
//! 待ちはすべて期限つき（REPAIR-5）。

use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

use fandhe_container_net::dns_helper::refcount::{
    DnsHelperRefCounts, JoinOutcome, LeaveOutcome, ProcessLauncher,
};
use fandhe_container_net::dns_helper::{
    DnsListenAddr, READY_TIMEOUT_DEFAULT, REAP_TIMEOUT_DEFAULT, run_dns_helper_main,
    spawn_dns_helper,
};
use fandhe_container_net::error::NetErrorCode;
use fandhe_container_net::network::{EndpointId, NetworkName};

#[cfg(target_os = "linux")]
#[path = "dns_helper_process/detached.rs"]
mod detached;
#[cfg(target_os = "linux")]
#[path = "../../core/tests/support/reap.rs"]
mod reap;

fn query(id: u16, flags: u16, qd: u16) -> Vec<u8> {
    let mut v = id.to_be_bytes().to_vec();
    v.extend_from_slice(&flags.to_be_bytes());
    v.extend_from_slice(&qd.to_be_bytes());
    v.extend_from_slice(&[0; 6]);
    v
}

/// ヘッダー + 質問 1 件（`example.com` A IN）の正常クエリ。
fn full_query(id: u16) -> Vec<u8> {
    let mut v = query(id, 0x0100, 1);
    v.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    v
}

/// 参照カウント経由の 0→1→0 往復（NET-7・TASK-144.1・#329）。起動中は応答し、最後の離脱後は応答しない。
fn refcount_roundtrip(exe: &std::path::Path) {
    let launcher = ProcessLauncher::new(
        exe.to_path_buf(),
        READY_TIMEOUT_DEFAULT,
        REAP_TIMEOUT_DEFAULT,
    )
    .expect("launcher");
    let rc = DnsHelperRefCounts::new(launcher);
    let net = NetworkName::new("refcnt").expect("net");
    let (e1, e2) = (
        EndpointId::new("c1").expect("e1"),
        EndpointId::new("c2").expect("e2"),
    );
    let listen = DnsListenAddr::new(Ipv4Addr::LOCALHOST, 0).expect("listen");
    assert_eq!(
        rc.join(&net, listen, &e1).expect("join"),
        JoinOutcome::Started
    );
    assert_eq!(
        rc.join(&net, listen, &e2).expect("join"),
        JoinOutcome::Joined { members: 2 }
    );
    let target = rc.bound_addr(&net).expect("bound");
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client");
    client
        .set_read_timeout(Some(Duration::from_millis(300)))
        .expect("timeout");
    let mut buf = [0u8; 600];
    let mut answered = false;
    for _ in 0..20 {
        client.send_to(&full_query(0x1234), target).expect("send");
        if client.recv_from(&mut buf).is_ok() {
            answered = true;
            break;
        }
    }
    assert!(answered, "helper did not answer while members remain");
    assert_eq!(
        rc.leave(&net, &e1).expect("leave"),
        LeaveOutcome::Remaining { members: 1 }
    );
    assert_eq!(rc.leave(&net, &e2).expect("leave"), LeaveOutcome::Stopped);
    assert!(!rc.is_running(&net));
    client.send_to(&full_query(0x1234), target).expect("send");
    assert!(client.recv_from(&mut buf).is_err(), "helper must be gone");
}

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    if args.get(1).is_some_and(|a| a == "--listen") {
        return run_dns_helper_main(args.into_iter().skip(1));
    }
    // 切り離し起動の段 1・段 2 としての再実行（NET-5・NET-7・#3070）。
    #[cfg(target_os = "linux")]
    if args.get(1).is_some_and(|a| detached::is_helper_arg(a)) {
        return run_dns_helper_main(args.into_iter().skip(1));
    }
    // 起動元としての再実行（`launcher_killed_after_spawn_line`。#3455）。
    #[cfg(target_os = "linux")]
    if args
        .get(1)
        .is_some_and(|a| a == detached::ARG_LAUNCHER_CHILD)
    {
        return detached::launcher_child(args);
    }
    // 回収の期限を短縮した子としての再実行（`recover_deadline_keeps_intent`。#3559）。
    #[cfg(target_os = "linux")]
    if args
        .get(1)
        .is_some_and(|a| a == detached::ARG_RECOVER_DEADLINE_CHILD)
    {
        return detached::recover_deadline_child(args);
    }
    // root と `setpriv` が要る別 uid の場面（PLUG-12・#3071）は `--ignored` のときだけ実行する。
    #[cfg(target_os = "linux")]
    if args
        .get(1)
        .is_some_and(|a| a == detached::ARG_FOREIGN_UID_CHILD)
    {
        return detached::foreign_uid_child(args);
    }
    // 別の systemd の scope からの起動元としての再実行（`--scope-real` の場面。#5837）。
    #[cfg(target_os = "linux")]
    if args
        .get(1)
        .is_some_and(|a| a == detached::scope::ARG_SCOPE_LAUNCHER_CHILD)
    {
        return detached::scope::launcher_child(&args);
    }
    #[cfg(target_os = "linux")]
    if args
        .get(1)
        .is_some_and(|a| a == detached::scope::ARG_SCOPE_RECOVER_CHILD)
    {
        return detached::scope::recover_child(&args);
    }
    #[cfg(target_os = "linux")]
    if args
        .get(1)
        .is_some_and(|a| a == detached::scope::ARG_SCOPE_CAPS_CHILD)
    {
        return detached::scope::caps_child(&args);
    }
    let exe = std::env::current_exe().expect("current_exe");
    // systemd の user manager が要る場面は `--scope-real` のときだけ実行する（NET-7・#5837）。
    #[cfg(target_os = "linux")]
    if args.iter().any(|a| a == "--scope-real") {
        detached::scope::real(&exe);
        return std::process::ExitCode::SUCCESS;
    }
    #[cfg(target_os = "linux")]
    if args.iter().any(|a| a == "--ignored") {
        detached::foreign_uid(&exe);
        return std::process::ExitCode::SUCCESS;
    }
    let listen = DnsListenAddr::new(Ipv4Addr::LOCALHOST, 0).expect("listen addr");

    // 起動 -> READY 受理 -> 不正は無応答・正常は応答 -> 回収。
    let helper = spawn_dns_helper(&exe, listen, READY_TIMEOUT_DEFAULT).expect("spawn helper");
    let target = helper.listen_addr();
    assert_ne!(target.port(), 0);
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client");
    client
        .set_read_timeout(Some(Duration::from_millis(300)))
        .expect("timeout");
    let mut buf = [0u8; 600];
    for bad in [
        vec![0u8; 5],
        query(1, 0x8100, 1),
        query(1, 0x0100, 0),
        query(1, 0x0100, 1), // 質問セクション無し
    ] {
        client.send_to(&bad, target).expect("send");
        assert!(client.recv_from(&mut buf).is_err(), "must not be answered");
    }
    let mut ok = false;
    for _ in 0..20 {
        client.send_to(&full_query(0xABCD), target).expect("send");
        if let Ok((n, _)) = client.recv_from(&mut buf) {
            // 登録経路が無い間は NOTIMP（QR|RD・RCODE=4・各カウント 0）の 12 バイト（NET-5・TASK-141.2）。
            let want = vec![0xAB, 0xCD, 0x81, 0x04, 0, 0, 0, 0, 0, 0, 0, 0];
            assert_eq!(buf.get(..n), Some(&want[..]));
            ok = true;
            break;
        }
    }
    assert!(ok, "helper did not answer a valid query");
    helper.stop(REAP_TIMEOUT_DEFAULT).expect("reap helper");

    // 存在しない絶対パスは spawn 失敗。
    let missing = std::env::temp_dir().join("fandhe-dns-helper-does-not-exist");
    let e = spawn_dns_helper(&missing, listen, READY_TIMEOUT_DEFAULT).expect_err("missing");
    assert_eq!(e.code(), NetErrorCode::NotFound);

    // bind できないアドレス（使用中 port）ではヘルパーが READY 前に終了し FailedPrecondition。
    let busy = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("busy socket");
    let port = busy.local_addr().expect("addr").port();
    let busy_listen = DnsListenAddr::new(Ipv4Addr::LOCALHOST, port).expect("busy addr");
    let e = spawn_dns_helper(&exe, busy_listen, READY_TIMEOUT_DEFAULT).expect_err("busy");
    assert_eq!(e.code(), NetErrorCode::FailedPrecondition);

    refcount_roundtrip(&exe);
    #[cfg(target_os = "linux")]
    detached::run(&exe);
    println!("dns_helper_process: ok");
    std::process::ExitCode::SUCCESS
}

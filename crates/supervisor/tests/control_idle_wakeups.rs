//! 制御チャネルの受付が、接続・停止の合図・終了購読の出来事でだけ起きることの結合試験（SUP-1・CORE-8・REPAIR-5・#5082）。
//!
//! 受付のスレッドの起床回数をプロセス全体から探して数えるため、このファイルには試験を 1 件だけ置く。
//! root・実コンテナは不要。

#![cfg(target_os = "linux")]

use std::io::{Read as _, Write as _};
use std::num::NonZeroU32;
use std::os::unix::fs::DirBuilderExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fandhe_container_core::oci_runtime::{LaunchedProcess, ProcessExit};
use fandhe_container_core::traits::{ContainerId, TraitError};
use fandhe_container_supervisor::control::listener::{
    CONTROL_SOCKET_NAME, ControlListener, effective_uid,
};
use fandhe_container_supervisor::control::observe::ControlObserver;
use fandhe_container_supervisor::control::protocol::{
    ExitWatchRequestFrame, HEADER_LEN, RESPONSE_LEN,
};
use fandhe_container_supervisor::control::server::{ControlServer, ServeConfig};
use fandhe_container_supervisor::control::target::{ControlledProcess, SignalSlot};

const CONNECTIONS: u64 = 30;
/// 接続の合間。
const GAP: Duration = Duration::from_millis(20);
/// 受付のスレッドが自発的に眠る回数の上限。定期的に起きると、接続の合間だけで 1 接続あたり 10 回近くになる。
const MAX_SWITCHES: u64 = CONNECTIONS * 5;

const PID: NonZeroU32 = NonZeroU32::new(4321).unwrap();

/// 終了購読の相手になるだけの、終わらないプロセス。
struct Running;

impl LaunchedProcess for Running {
    fn pid(&self) -> NonZeroU32 {
        PID
    }
    fn wait(&self, _timeout: Duration) -> Result<Option<ProcessExit>, TraitError> {
        Ok(None)
    }
    fn terminate(&self, _timeout: Duration) -> Result<(), TraitError> {
        Ok(())
    }
}

fn spawn(listener: &ControlListener, slot: &SignalSlot, poll_interval: Duration) -> ControlServer {
    ControlServer::spawn(
        listener.try_clone_listener().expect("clone listener"),
        slot.clone(),
        effective_uid().expect("uid"),
        ServeConfig {
            poll_interval,
            ..ServeConfig::default()
        },
        Arc::new(ControlObserver::new(None, None)),
    )
    .expect("spawn server")
}

/// 受付が待ちに戻る間を空けてから接続し、受付の挨拶を受け取る
/// （続けて繋ぐと、定期的に起きる実装でも眠る前に次の接続が届く）。
fn greet(socket: &Path) -> UnixStream {
    std::thread::sleep(GAP);
    let mut stream = UnixStream::connect(socket).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    stream
        .read_exact(&mut [0u8; HEADER_LEN])
        .expect("server greeting");
    stream
}

/// `CONNECTIONS` 回の接続の間に、受付のスレッドが自発的に眠った回数。
fn switches_while_greeting(socket: &Path) -> u64 {
    greet(socket);
    let before = accept_switches();
    for _ in 0..CONNECTIONS {
        greet(socket);
    }
    accept_switches() - before
}

/// 受付のスレッドが自発的に眠った回数（`voluntary_ctxt_switches`）。
fn accept_switches() -> u64 {
    for task in std::fs::read_dir("/proc/self/task").expect("read tasks") {
        let task = task.expect("task entry").path();
        // comm は 15 文字で切られる。
        if std::fs::read_to_string(task.join("comm")).expect("read comm") != "control-channel\n" {
            continue;
        }
        let status = std::fs::read_to_string(task.join("status")).expect("read status");
        return status
            .lines()
            .find_map(|line| line.strip_prefix("voluntary_ctxt_switches:"))
            .and_then(|value| value.trim().parse().ok())
            .expect("voluntary_ctxt_switches");
    }
    panic!("accept thread not found");
}

/// SUP-1・REPAIR-5・#5082: 接続と停止には `poll_interval` を待たずに応じ、起床の数は仕事の数で決まる。
#[test]
fn sup1_accept_loop_wakes_only_for_connections_and_stop() {
    let root = std::env::temp_dir().join(format!("fc-ctl-idle-{}", std::process::id()));
    let id = ContainerId::new("idle").expect("id");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(root.join(id.as_str()))
        .expect("state dir");
    let listener = ControlListener::bind(&root, &id).expect("bind");
    let socket = root.join(id.as_str()).join(CONTROL_SOCKET_NAME);

    // 定期的に起きる受付なら、1 分眠っている間の接続と停止に応じられない。
    let slot = SignalSlot::new();
    let mut server = spawn(&listener, &slot, Duration::from_secs(60));
    for _ in 0..3 {
        greet(&socket);
    }
    std::thread::sleep(GAP);
    let started = Instant::now();
    server.shutdown();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );

    let _process = ControlledProcess::new(Box::new(Running), slot.clone());
    let mut server = spawn(&listener, &slot, Duration::from_millis(1));
    let idle = switches_while_greeting(&socket);
    let mut watcher = greet(&socket);
    let request = ExitWatchRequestFrame::new(PID, Duration::from_secs(60)).expect("request");
    watcher.write_all(&request.encode()).expect("subscribe");
    watcher
        .read_exact(&mut [0u8; RESPONSE_LEN])
        .expect("response");
    assert_eq!(slot.exit_watcher_count(), 1);
    let watched = switches_while_greeting(&socket);
    server.shutdown();
    let _ = std::fs::remove_dir_all(&root);
    assert!(idle <= MAX_SWITCHES, "voluntary switches: {idle}");
    assert!(
        watched <= MAX_SWITCHES,
        "voluntary switches with a watcher: {watched}"
    );
}

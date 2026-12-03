//! コンテナの終了を待つ公開 API（`ContainerChild::wait_for_exit`）の結合試験（CORE-8・SUP-1・REPAIR-5・#5072）。
//!
//! supervisor の監視が使う待ちを実プロセスで通し、稼働中に余計に起きないことと、終了を期限内に回収することを
//! 具体値で照合する。root・実コンテナは不要。

#![cfg(target_os = "linux")]

use std::num::NonZeroU32;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use fandhe_container_core::exec::{ChildExit, ChildSubreaper, ContainerChild};

/// 1 秒待つ間の自発的な切り替えの上限。通知で待てば数回、10ms ごとのポーリングなら 100 回近くになる。
const MAX_SWITCHES: u64 = 20;

/// stdin が閉じるまで動き、閉じた 200ms 後に 7 で終わる子。試験が途中で落ちても stdin が閉じて終わる。
fn spawn_until_stdin_closes() -> Child {
    Command::new("/bin/sh")
        .args(["-c", "read -r _; sleep 0.2; exit 7"])
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn sh")
}

/// 呼び出しスレッドが自発的に眠った回数（`voluntary_ctxt_switches`）。
fn voluntary_switches() -> u64 {
    let status = std::fs::read_to_string("/proc/thread-self/status").expect("read thread status");
    status
        .lines()
        .find_map(|line| line.strip_prefix("voluntary_ctxt_switches:"))
        .and_then(|value| value.trim().parse().ok())
        .expect("voluntary_ctxt_switches")
}

/// CORE-8・SUP-1・REPAIR-5・#5072: 動いている子を 1 秒待つ間はほとんど起きず、終了したら期限を待たずに回収する。
#[test]
fn core8_wait_for_exit_stays_asleep_while_running_and_reaps_on_exit() {
    let proof = ChildSubreaper::enable().expect("enable child subreaper");
    let mut process = spawn_until_stdin_closes();
    let pid = NonZeroU32::new(process.id()).expect("pid");
    let child = ContainerChild::adopt_reparented(pid, &proof);
    assert_eq!(child.pidfd_unavailable(), None);

    let before = voluntary_switches();
    let running = child.wait_for_exit(Duration::from_secs(1)).expect("wait");
    let switches = voluntary_switches() - before;
    assert_eq!(running, None);
    assert!(switches <= MAX_SWITCHES, "voluntary switches: {switches}");

    drop(process.stdin.take());
    let start = Instant::now();
    let exit = child.wait_for_exit(Duration::from_secs(60)).expect("wait");
    let elapsed = start.elapsed();
    assert_eq!(exit, Some(ChildExit::Exited(7)));
    assert!(
        elapsed < Duration::from_secs(30),
        "reaped after {elapsed:?}"
    );
    // 回収済みなので、もう待てる子はいない。
    process.wait().expect_err("child already reaped");
}

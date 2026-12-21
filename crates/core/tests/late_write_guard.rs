//! 期限で切り離した書き手が、最終のエラー行より後に stderr へ書かないこと（`LateWriteGuard`。ERR-1・REPAIR-5・
//! #5671）。本物の stderr のロックで確かめるため、試験バイナリ自身を子として起動し、子の stderr を読む。

#[path = "support/reap.rs"]
mod reap;

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::mpsc;

use fandhe_container_core::logging::{GuardedWrite, LateWriteGuard};

/// 子として走る印（環境変数）。
const CHILD_ENV: &str = "FANDHE_CONTAINER_TEST_LATE_WRITE_CHILD";
const NAME: &str = "err1_5671_abandoned_writer_does_not_write_after_the_final_line";

/// 子の本体。切り離す前の 1 行は出し、切り離した後に stderr のロックを取った書き手は書かない。最終行は
/// CLI の `write_report` と同じく、ロックしていない `Stderr` へ書く。
fn child() {
    let guard = LateWriteGuard::new();
    assert!(matches!(
        guard.write_locked(std::io::stderr().lock(), b"early\n"),
        GuardedWrite::Written(Ok(()))
    ));
    let (gate_tx, gate_rx) = mpsc::channel::<()>();
    let seen = guard.clone();
    let writer = std::thread::spawn(move || {
        gate_rx.recv().unwrap();
        seen.write_locked(std::io::stderr().lock(), b"late\n")
    });
    guard.abandon();
    std::io::stderr().write_all(b"final\n").unwrap();
    gate_tx.send(()).unwrap();
    // 書いたかは親が stderr の中身で判定する。
    let _ = writer.join().unwrap();
}

/// ERR-1・REPAIR-5・#5671: 切り離した後の書き手は、最終行の後に書かない（stderr は `early`・`final` の 2 行だけ）。
#[test]
fn err1_5671_abandoned_writer_does_not_write_after_the_final_line() {
    if std::env::var_os(CHILD_ENV).is_some() {
        child();
        return;
    }
    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(exe);
    cmd.args([
        "--exact",
        NAME,
        "--nocapture",
        "--test-threads=1",
        "--quiet",
    ])
    .env(CHILD_ENV, "1")
    .stdin(Stdio::null());
    let out = reap::output_within(&mut cmd, reap::reap_within()).expect("child test run");
    assert!(
        out.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "early\nfinal\n");
}

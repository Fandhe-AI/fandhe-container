//! ホスト側の中継クライアントを本物のゲストの中継（guest-init の `Relay`）と通す（MAC-4・CLI-1・TASK-191・#2281）。
//!
//! CLI は `/bin/sh -c <script>`。回収は `ChildTable::reap_own` を回すスレッドで行う（guest-init の tests/relay.rs と同じ形）。
#![cfg(target_os = "linux")]

use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fandhe_container_guest_init::child_table::ChildTable;
use fandhe_container_guest_init::relay::{Outcome, Relay};
use fandhe_container_guest_init::report::ReportLine;
use fandhe_container_plugin_macos::relay_client::{
    self, ExitStatus, RejectReason, RelayError, RelayOutput,
};

fn guest(cli: &str) -> (UnixStream, JoinHandle<(Outcome, ReportLine)>) {
    let (host, g) = UnixStream::pair().unwrap();
    let relay = Relay::new(PathBuf::from(cli));
    let h = thread::spawn(move || {
        let table = Arc::new(ChildTable::default());
        let end = Arc::new(AtomicBool::new(false));
        let reaper = {
            let (t, end) = (table.clone(), end.clone());
            thread::spawn(move || {
                while !end.load(Ordering::SeqCst) {
                    t.reap_own();
                    thread::sleep(Duration::from_millis(5));
                }
            })
        };
        let o = relay.serve(g, Instant::now(), &table, |mut c| c.spawn());
        end.store(true, Ordering::SeqCst);
        reaper.join().unwrap();
        o
    });
    (host, h)
}

/// MAC-4・CLI-1: CLI の出力と終了コードがホストへそのまま届く。
#[test]
fn mac4_2281_real_relay_returns_exit_code_and_output() {
    let (host, h) = guest("/bin/sh");
    let got = relay_client::run(
        &host,
        Duration::from_secs(10),
        &[b"-c", b"printf out; printf err >&2; exit 3"],
    )
    .result;
    assert_eq!(
        got,
        Ok(RelayOutput {
            status: ExitStatus::Code(3),
            stdout: b"out".to_vec(),
            stderr: b"err".to_vec(),
        })
    );
    assert!(h.join().unwrap().0.replied);
}

/// MAC-4: ゲストが CLI を起動できないときは `Rejected(Spawn)`。
#[test]
fn mac4_2281_real_relay_spawn_failure_is_rejected() {
    let (host, h) = guest("bin/sh");
    let got = relay_client::run(&host, Duration::from_secs(10), &[b"-c", b"exit 0"]).result;
    assert_eq!(got, Err(RelayError::Rejected(RejectReason::Spawn)));
    h.join().unwrap();
}

/// MAC-4・REPAIR-5: ゲストの期限で CLI が止められ、ホストは期限 + 余裕の内に `Rejected(Timeout)` を受ける。
#[test]
fn mac4_2281_real_relay_deadline_is_enforced_by_guest() {
    let (host, h) = guest("/bin/sh");
    let t0 = Instant::now();
    let got = relay_client::run(
        &host,
        Duration::from_millis(300),
        &[b"-c", b"exec sleep 30"],
    )
    .result;
    assert_eq!(got, Err(RelayError::Rejected(RejectReason::Timeout)));
    let took = t0.elapsed();
    assert!(
        took < Duration::from_millis(300) + relay_client::REPLY_MARGIN,
        "{took:?}"
    );
    h.join().unwrap();
}

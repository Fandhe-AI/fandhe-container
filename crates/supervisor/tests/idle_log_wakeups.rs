//! 監視の `wait` の成功ログが、ログの専用スレッドを 1 行ごとに起こさないことの結合試験（SUP-1・REPAIR-4・#5082）。
//!
//! 既定の観測器へ稼働中と同じ通知を渡し、専用スレッドの起床回数と、全行が順に書かれることを具体値で照合する。
//! 共有の出口はプロセスに 1 つのため、このファイルには試験を 1 件だけ置く。root・実コンテナは不要。

#![cfg(target_os = "linux")]

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_container_supervisor::run::{
    MonitorEvent, MonitorObserver, MonitorOperation, StderrLogObserver,
};
use fandhe_container_supervisor::stderr_sink::{EmitOutcome, flush_stderr, install_stderr_writer};

const LINES: u64 = 30;
/// 専用スレッドが自発的に眠る回数の上限。まとめて渡せば数回、1 行ごとに起こすと `LINES` 回近くになる。
const MAX_SWITCHES: u64 = 15;

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn wait_ok(elapsed_us: u64) -> MonitorEvent {
    MonitorEvent {
        operation: MonitorOperation::Wait,
        error_code: None,
        elapsed: Duration::from_micros(elapsed_us),
    }
}

/// ログの専用スレッドが自発的に眠った回数（`voluntary_ctxt_switches`）。
fn writer_switches() -> u64 {
    for task in std::fs::read_dir("/proc/self/task").expect("read tasks") {
        let task = task.expect("task entry").path();
        // comm は 15 文字で切られる。
        if std::fs::read_to_string(task.join("comm")).expect("read comm") != "supervisor-stde\n" {
            continue;
        }
        let status = std::fs::read_to_string(task.join("status")).expect("read status");
        return status
            .lines()
            .find_map(|line| line.strip_prefix("voluntary_ctxt_switches:"))
            .and_then(|value| value.trim().parse().ok())
            .expect("voluntary_ctxt_switches");
    }
    panic!("stderr writer thread not found");
}

/// SUP-1・REPAIR-4・#5082: `wait` の成功行は全部残り、専用スレッドは行数より十分少ない回数しか起きない。
#[test]
fn sup1_wait_log_lines_do_not_wake_the_writer_one_by_one() {
    let buf = SharedBuf::default();
    install_stderr_writer(Box::new(buf.clone())).expect("install writer");
    StderrLogObserver.observe(&wait_ok(0));
    assert_eq!(flush_stderr(Duration::from_secs(5)), EmitOutcome::Written);

    let before = writer_switches();
    for n in 1..=LINES {
        StderrLogObserver.observe(&wait_ok(n));
        // 監視の周回の代わりに間を空ける（続けて渡すと、1 行ごとに起こす実装でもまとめて書けてしまう）。
        std::thread::sleep(Duration::from_millis(10));
    }
    let switches = writer_switches() - before;

    assert_eq!(flush_stderr(Duration::from_secs(5)), EmitOutcome::Written);
    let written = String::from_utf8(buf.0.lock().expect("lock").clone()).expect("utf-8");
    let expected: String = (0..=LINES)
        .map(|n| {
            format!(
                "{{\"component\":\"supervisor.monitor\",\"operation\":\"wait\",\"result\":\"ok\",\"code\":\"\",\"elapsed_us\":{n}}}\n"
            )
        })
        .collect();
    assert_eq!(written, expected);
    assert!(switches <= MAX_SWITCHES, "voluntary switches: {switches}");
}

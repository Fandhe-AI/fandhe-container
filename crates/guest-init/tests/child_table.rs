//! 子の表の公開の口の結合試験（MAC-4・SEC-1・REPAIR-12・#2273）。
//!
//! `/bin/sh` の実プロセスを表へ起動し、回収は表の [`ChildTable::reap_own`]（std の `try_wait`。
//! `waitpid(pid, WNOHANG)` で待たない）で行う。`waitpid(-1)` を渡す `reap_with` は、同じプロセスの他の子も
//! 回収するため src/child_table.rs の単体試験（試験バイナリを再起動した子）で確かめる。
#![cfg(target_os = "linux")]

use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use fandhe_container_guest_init::child_table::{ChildId, ChildTable, Kill, OnExit, OwnReap};
use fandhe_container_guest_init::reap::ChildStatus;

/// 回収の待ちの上限。
const LIMIT: Duration = Duration::from_secs(10);

/// `/bin/sh -c script` を表へ起動する。標準入力は表の `Child` が持つパイプで、試験が途中で失敗して表が
/// 捨てられると EOF になり、`read` で待つ子も自分で終わる。
fn spawn(table: &ChildTable, script: &str) -> (ChildId, Receiver<ChildStatus>) {
    let (tx, rx) = mpsc::channel();
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let on_exit: OnExit = Box::new(move |s| {
        let _ = tx.send(s);
    });
    let id = table.spawn(cmd, |mut c| c.spawn(), on_exit).unwrap();
    (id, rx)
}

/// 終了の通知・回収後の kill の `Absent`・受け手が 1 回だけ呼ばれることを照合する。
#[test]
fn mac4_2273_table_reports_exit_and_kill_after_reap_is_absent() {
    let t = ChildTable::default();
    let (a, a_rx) = spawn(&t, "exit 4");
    let (b, b_rx) = spawn(&t, "read x; exit 5");
    assert_ne!(a, b);
    let k = t.kill(&b);
    assert!(matches!(k, Kill::Sent), "{k:?}");

    let until = Instant::now() + LIMIT;
    let mut total = OwnReap::default();
    let (mut a_st, mut b_st) = (None, None);
    while a_st.is_none() || b_st.is_none() {
        assert!(Instant::now() < until, "children did not exit: {total:?}");
        let r = t.reap_own();
        total.reaped += r.reaped;
        total.wait_failed += r.wait_failed;
        a_st = a_st.or_else(|| a_rx.try_recv().ok());
        b_st = b_st.or_else(|| b_rx.try_recv().ok());
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        (a_st, b_st),
        (Some(ChildStatus::Exited(4)), Some(ChildStatus::Signaled(9)))
    );
    assert_eq!(
        total,
        OwnReap {
            reaped: 2,
            wait_failed: 0
        }
    );

    // 回収済みの番号の kill は何も送らない。
    for id in [&a, &b] {
        let k = t.kill(id);
        assert!(matches!(k, Kill::Absent), "{k:?}");
    }
    // 受け手は 1 回だけ呼ばれて捨てられ、表は空。
    assert_eq!(a_rx.try_recv(), Err(TryRecvError::Disconnected));
    assert_eq!(b_rx.try_recv(), Err(TryRecvError::Disconnected));
    assert_eq!(t.reap_own(), OwnReap::default());
}

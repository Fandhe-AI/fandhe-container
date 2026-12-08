//! ゲスト内 CLI の中継が起動した子の表（起動ごとの番号 → 子と終了の受け手。MAC-4・SEC-1・TASK-191・#2273）。
//!
//! 使う側は 2 つ: 中継（`relay`）が [`ChildTable::spawn`] で CLI を起動し、期限切れなどで
//! [`ChildTable::kill`] で止める。PID 1 の回収ループ（`init`）が `waitpid(-1)` を [`ChildTable::reap_with`] の
//! 中で呼び、表の子の終了を受け手へ渡す。
//!
//! PID 1 は root なので、止める相手を誤ると他のコンテナや supervisor を止めうる。そこで止める相手は PID ではなく
//! 起動ごとの番号（[`ChildId`]）で名指しし、PID を表の外へ出さない。不変条件:
//! - 項目が表にある間、その子は未回収で、PID は使い回されない
//! - 回収（`waitpid`・`try_wait`）と表からの削除は同じ lock の中で行う
//! - 番号は使い回さない（回収後に同じ PID の別のプロセスが生まれても、古い番号の kill は届かない）
//!
//! 前提: 表の子を回収するのは表の口（[`ChildTable::reap_with`]・[`ChildTable::reap_own`]）だけ。表を通さずに
//! 回収すると PID が使い回されうるまま項目が残る（`init` の回収ループは [`TableWaiter`] で表を通す）。
//!
//! 試験: 公開の口と実プロセスの `reap_own` の組み合わせは tests/child_table.rs、`waitpid(-1)` を渡す
//! `reap_with` は本モジュールの単体試験（試験バイナリを再起動した子で実行）で確かめる。

use std::collections::HashMap;
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command};
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::reap::{ChildStatus, ChildWaiter, Event, WaitResult, decode_wait_status};

/// 子の終了の受け手（回収した側が lock の外で 1 回だけ呼ぶ）。
pub type OnExit = Box<dyn FnOnce(ChildStatus) + Send>;

/// [`ChildTable::spawn`] が返す起動ごとの番号（使い回さない）。
#[derive(Debug, PartialEq, Eq)]
pub struct ChildId(u64);

/// [`ChildTable::kill`] の結果。
#[derive(Debug)]
pub enum Kill {
    /// 表にある（未回収の）子へ SIGKILL を送った。
    Sent,
    /// その番号の子は表に無い（回収済み）。何も送っていない。
    Absent,
    /// 表にあったが送れなかった（元のエラー）。
    Failed(io::Error),
}

impl From<io::Result<()>> for Kill {
    fn from(r: io::Result<()>) -> Self {
        match r {
            Ok(()) => Self::Sent,
            Err(e) => Self::Failed(e),
        }
    }
}

/// [`ChildTable::reap_own`] 1 回の結果。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct OwnReap {
    /// 回収して表から消し、受け手へ渡した子の数。
    pub reaped: usize,
    /// `try_wait` が失敗した子の数（表に残し、次の呼び出しで試し直す）。
    pub wait_failed: usize,
}

type Entries = (u64, HashMap<u64, (Child, OnExit)>);

/// 中継が起動した子の表。不変条件と前提はモジュールの doc。
#[derive(Default)]
pub struct ChildTable {
    inner: Mutex<Entries>,
}

impl ChildTable {
    /// `spawner`（本番は `cgroup::spawn_cli`）で起動して表へ入れ、番号を返す。lock の中で起動するので、回収側が
    /// 表に入る前の子を取りこぼさない。
    /// - 前提: 回収ループは `waitpid` を [`ChildTable::reap_with`] の中で呼ぶ（std の `spawn` は exec の失敗時に
    ///   自分で子を wait するため、その間に `waitpid(-1)` が回収すると std が panic する）
    pub fn spawn(
        &self,
        cmd: Command,
        spawner: impl FnOnce(Command) -> io::Result<Child>,
        on_exit: OnExit,
    ) -> io::Result<ChildId> {
        let mut t = self.lock();
        let child = spawner(cmd)?;
        let id = t.0;
        t.0 += 1;
        t.1.insert(id, (child, on_exit));
        Ok(ChildId(id))
    }

    /// 回収ループの `waitpid(-1)` 1 回（`wait`）を表の lock の中で呼び、回収した子が表にあれば消して終了を渡す。
    /// 表に無い pid（孤児など）と終了でない状態は無視する。`wait` の結果はそのまま返す。
    /// - 前提: `wait` は待たない（`WNOHANG`）。lock を持ったまま待つと `spawn`・`kill` が止まる
    pub fn reap_with(&self, wait: impl FnOnce() -> WaitResult) -> WaitResult {
        let mut t = self.lock();
        let r = wait();
        let done = match r {
            WaitResult::Reaped { pid, status } if !matches!(status, ChildStatus::Other(_)) => {
                // 線形走査（表は中継の同時接続の上限で小さく、索引を持つほどではない）。
                let key = u32::try_from(pid)
                    .ok()
                    .and_then(|pid| t.1.iter().find(|(_, (c, _))| c.id() == pid))
                    .map(|(k, _)| *k);
                key.and_then(|k| t.1.remove(&k)).map(|(_, f)| (f, status))
            }
            _ => None,
        };
        drop(t);
        if let Some((f, s)) = done {
            f(s);
        }
        r
    }

    /// 表の子だけを `try_wait` で回収し、受け手へ渡す（回収ループの無い構成・試験用）。回収と削除は
    /// [`ChildTable::reap_with`] と同じく 1 つの lock の中で行う。
    /// - 前提: 回収ループ（`waitpid(-1)`）と併用しない。先に回収されると `try_wait` が失敗し続け、終了を取りこぼす
    ///   （[`OwnReap::wait_failed`] に数える）
    pub fn reap_own(&self) -> OwnReap {
        let mut t = self.lock();
        let mut ready = Vec::new();
        let mut wait_failed = 0;
        for (id, (c, _)) in &mut t.1 {
            match c.try_wait() {
                Ok(Some(s)) => ready.push((*id, decode_wait_status(s.into_raw()))),
                Ok(None) => {}
                Err(_) => wait_failed += 1,
            }
        }
        let done: Vec<_> = ready
            .into_iter()
            .filter_map(|(id, s)| t.1.remove(&id).map(|(_, f)| (f, s)))
            .collect();
        drop(t);
        let reaped = done.len();
        for (f, s) in done {
            f(s);
        }
        OwnReap {
            reaped,
            wait_failed,
        }
    }

    /// その番号の子がまだ表にある（未回収の）ときだけ SIGKILL を送る。
    pub fn kill(&self, id: &ChildId) -> Kill {
        match self.lock().1.get_mut(&id.0) {
            Some((c, _)) => c.kill().into(),
            None => Kill::Absent,
        }
    }

    /// 表の lock の中で `f` を呼ぶ（[`ChildTable::spawn`] の `spawner` と直列にする）。
    /// - 前提: `f` は待たない・表を使わない（lock は再入できない）
    pub fn exclusive<R>(&self, f: impl FnOnce() -> R) -> R {
        let _t = self.lock();
        f()
    }

    fn lock(&self) -> MutexGuard<'_, Entries> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// 回収ループの `waitpid(-1)` を表の口（[`ChildTable::reap_with`]）へ通す [`ChildWaiter`]。
/// - 前提: 回収ループは `wait_any` を `nohang` で呼ぶ（`reap::step`・`reap::drain`）。待つ呼び出しも
///   待たずに回収する（lock を持ったまま待たない）
pub struct TableWaiter<'a, W> {
    /// 子の表。
    pub table: &'a ChildTable,
    /// 実際の `waitpid`（本番は `init` の `LinuxWaiter`）。
    pub inner: W,
}

impl<W: ChildWaiter> ChildWaiter for TableWaiter<'_, W> {
    fn wait_any(&mut self, _nohang: bool) -> WaitResult {
        let inner = &mut self.inner;
        self.table.reap_with(|| inner.wait_any(true))
    }

    fn wait_event(&mut self, timeout: std::time::Duration) -> Event {
        self.inner.wait_event(timeout)
    }

    fn pause(&mut self, d: std::time::Duration) {
        self.inner.pause(d);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{ChildStdin, Stdio};
    use std::sync::Arc;
    use std::sync::mpsc::{self, Receiver};
    use std::thread;
    use std::time::{Duration, Instant};

    use crate::report::Errno;
    use crate::sys;
    use crate::test_reap::{output_within, reap_within};

    /// 試験の待ちの上限。
    const LIMIT: Duration = Duration::from_secs(10);

    /// `/bin/sh -c script` を表へ起動し、番号・pid・終了の受け口を返す。
    fn record(table: &ChildTable, script: &str) -> (ChildId, i32, Receiver<ChildStatus>) {
        let (tx, rx) = mpsc::channel();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script]).stdin(Stdio::piped());
        let on_exit: OnExit = Box::new(move |s| {
            let _ = tx.send(s);
        });
        let id = table.spawn(cmd, |mut c| c.spawn(), on_exit).unwrap();
        let pid = table.lock().1.get(&id.0).unwrap().0.id();
        (id, i32::try_from(pid).unwrap(), rx)
    }

    /// 表の子の標準入力の書き口を取り出す。
    fn stdin_of(table: &ChildTable, id: &ChildId) -> ChildStdin {
        table
            .lock()
            .1
            .get_mut(&id.0)
            .unwrap()
            .0
            .stdin
            .take()
            .unwrap()
    }

    /// `reap_own` を回して、受け口に終了が届くまで待つ（上限 [`LIMIT`]）。
    fn reap_until_exit(table: &ChildTable, rx: &Receiver<ChildStatus>) -> ChildStatus {
        let until = Instant::now() + LIMIT;
        loop {
            assert_eq!(table.reap_own().wait_failed, 0);
            if let Ok(s) = rx.try_recv() {
                return s;
            }
            assert!(Instant::now() < until, "child did not exit");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn mac4_2273_reap_own_reports_own_children() {
        let t = ChildTable::default();
        let (_, _, a) = record(&t, "true");
        let (_, _, b) = record(&t, "exit 3");
        let (_, _, c) = record(&t, "kill -9 $$");
        let until = Instant::now() + LIMIT;
        let mut total = OwnReap::default();
        while total.reaped < 3 && Instant::now() < until {
            let r = t.reap_own();
            total.reaped += r.reaped;
            total.wait_failed += r.wait_failed;
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            total,
            OwnReap {
                reaped: 3,
                wait_failed: 0
            }
        );
        assert_eq!(a.try_recv(), Ok(ChildStatus::Exited(0)));
        assert_eq!(b.try_recv(), Ok(ChildStatus::Exited(3)));
        assert_eq!(c.try_recv(), Ok(ChildStatus::Signaled(9)));
        assert!(t.lock().1.is_empty());
        // 空の表では何もしない。
        assert_eq!(t.reap_own(), OwnReap::default());
    }

    #[test]
    fn mac4_2273_reap_with_ignores_unknown_and_non_exit() {
        let t = ChildTable::default();
        let (id, pid, rx) = record(&t, "read x; exit 5");
        let unknown = WaitResult::Reaped {
            pid: pid + 1_000_000,
            status: ChildStatus::Exited(0),
        };
        assert_eq!(t.reap_with(|| unknown), unknown);
        let stopped = WaitResult::Reaped {
            pid,
            status: ChildStatus::Other(0x7f),
        };
        assert_eq!(t.reap_with(|| stopped), stopped);
        // 項目は残り、受け手は呼ばれていない（同じ番号で引ける）。
        assert!(t.lock().1.contains_key(&id.0));
        assert!(rx.try_recv().is_err());
        stdin_of(&t, &id).write_all(b"\n").unwrap();
        assert_eq!(reap_until_exit(&t, &rx), ChildStatus::Exited(5));
    }

    const REEXEC_ENV: &str = "FANDHE_GUEST_INIT_CHILD_TABLE_REEXEC";
    const REEXEC_OK_LINE: &str = "guest-init child-table: ok status=Exited(7) kill=Absent echild";

    /// `reap_with` に本物の `waitpid(-1, WNOHANG)` を渡し、回収した子の終了が受け手へ届き、回収の間に起動した
    /// kill は削除の後に動いて `Absent` になる（SEC-1）。`waitpid(-1)` は同じプロセスの他の試験の子も回収するため、
    /// 共有の libtest プロセスではなく試験バイナリを再起動した子（`mac4_2273_reap_with_reexec_entry`）で実行する。
    #[test]
    fn mac4_2273_reap_with_real_wait_then_kill_is_absent() {
        let exe = std::env::current_exe().unwrap();
        let mut cmd = Command::new(exe);
        cmd.args([
            "--exact",
            "child_table::tests::mac4_2273_reap_with_reexec_entry",
            "--ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(REEXEC_ENV, "1")
        .stdin(Stdio::null());
        let out = output_within(&mut cmd, reap_within() * 2).unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{:?}\n{stdout}", out.status);
        assert!(stdout.contains(REEXEC_OK_LINE), "{stdout}");
        assert!(stdout.contains("1 passed"), "{stdout}");
    }

    /// 上の試験の再起動先。環境変数が無ければ何もしない（共有プロセスで `waitpid(-1)` を呼ばない）。
    #[test]
    #[ignore = "re-exec entry for mac4_2273_reap_with_real_wait_then_kill_is_absent"]
    fn mac4_2273_reap_with_reexec_entry() {
        if std::env::var_os(REEXEC_ENV).is_none() {
            return;
        }
        let t = Arc::new(ChildTable::default());
        let (id, pid, rx) = record(&t, "exit 7");
        // kill の結果は期限つきで受ける（join で無期限に待たない）。
        let (ktx, krx) = mpsc::channel();
        let mut ktx = Some(ktx);
        let until = Instant::now() + LIMIT;
        loop {
            let r = t.reap_with(|| {
                // 回収の間は lock を持っている。ここで起動した kill は、待ちに入る時機によらず削除の後に lock を取る。
                assert!(t.inner.try_lock().is_err());
                let r = match sys::wait_any_child(true) {
                    Ok(Some((pid, raw))) => WaitResult::Reaped {
                        pid,
                        status: decode_wait_status(raw),
                    },
                    Ok(None) => WaitResult::NothingReady,
                    Err(e) => WaitResult::Failed(Errno::from_io(&e)),
                };
                if matches!(r, WaitResult::Reaped { .. })
                    && let Some(ktx) = ktx.take()
                {
                    let (t2, id2) = (t.clone(), ChildId(id.0));
                    thread::spawn(move || {
                        let _ = ktx.send(t2.kill(&id2));
                    });
                }
                r
            });
            match r {
                WaitResult::Reaped { pid: got, status } => {
                    assert_eq!((got, status), (pid, ChildStatus::Exited(7)));
                    break;
                }
                WaitResult::NothingReady => {}
                other => panic!("{other:?}"),
            }
            assert!(Instant::now() < until, "child did not exit");
            thread::sleep(Duration::from_millis(5));
        }
        let status = rx.try_recv().unwrap();
        let k = krx.recv_timeout(LIMIT).unwrap();
        assert!(matches!(k, Kill::Absent), "{k:?}");
        assert!(t.lock().1.is_empty());
        // 子は本物の回収で消えており、ゾンビは残らない。
        let e = sys::wait_any_child(true).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(sys::ECHILD));
        println!("guest-init child-table: ok status={status:?} kill={k:?} echild");
    }

    /// 止める相手は番号で引く: 回収済みの A の番号の kill は `Absent` で何も送らず、後から起動した B は生きていて
    /// 自分で終わる（PID が使い回されても、番号は使い回さないので届かない。SEC-1）。
    #[test]
    fn mac4_2273_kill_by_stale_id_skips_later_child() {
        let t = ChildTable::default();
        let (a, _, a_rx) = record(&t, "exit 0");
        assert_eq!(reap_until_exit(&t, &a_rx), ChildStatus::Exited(0));
        let (b, _, b_rx) = record(&t, "read x; exit 5");
        assert_ne!(a, b);
        let k = t.kill(&a);
        assert!(matches!(k, Kill::Absent), "{k:?}");
        // B が SIGKILL を受けていれば Signaled(9) になる。入力を渡すと自分で 5 で終わる。
        stdin_of(&t, &b).write_all(b"\n").unwrap();
        assert_eq!(reap_until_exit(&t, &b_rx), ChildStatus::Exited(5));
        let k = t.kill(&b);
        assert!(matches!(k, Kill::Absent), "{k:?}");
    }

    #[test]
    fn mac4_2273_kill_sends_to_running_child() {
        let t = ChildTable::default();
        let (id, _, rx) = record(&t, "read x; exit 5");
        let k = t.kill(&id);
        assert!(matches!(k, Kill::Sent), "{k:?}");
        assert_eq!(reap_until_exit(&t, &rx), ChildStatus::Signaled(9));
    }

    /// 送信の失敗は元のエラーを持つ（`Child::kill` の失敗は表の前提が崩れたときだけで、実プロセスでは起こせない）。
    #[test]
    fn mac4_2273_kill_failure_keeps_error() {
        assert!(matches!(Kill::from(Ok(())), Kill::Sent));
        let k = Kill::from(Err(io::Error::from_raw_os_error(3)));
        match k {
            Kill::Failed(e) => assert_eq!(e.raw_os_error(), Some(3)),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn mac4_2273_spawn_failure_leaves_no_entry() {
        let t = ChildTable::default();
        let on_exit: OnExit = Box::new(|_| {});
        let e = t
            .spawn(
                Command::new("/nonexistent/fandhe"),
                |mut c| c.spawn(),
                on_exit,
            )
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert!(t.lock().1.is_empty());
        // 失敗した起動は番号を消費しないが、成功した番号は使い回さない。
        let (a, _, a_rx) = record(&t, "exit 0");
        assert_eq!(reap_until_exit(&t, &a_rx), ChildStatus::Exited(0));
        let (b, _, b_rx) = record(&t, "exit 0");
        assert_eq!((a.0, b.0), (0, 1));
        assert_eq!(reap_until_exit(&t, &b_rx), ChildStatus::Exited(0));
    }
}

//! 共有の所有者ロック（`wsl2::lock_owner`）の結合試験（WIN-1・REPAIR-4・REPAIR-5・REPAIR-12）。
//!
//! Windows: 公開 API だけを使い、試験バイナリ自身を子プロセスとして起動して別プロセスからロックを保持させる
//! （子の入口は `xproc::owner_lock_child_entry`。環境変数 `FC_OWNER_LOCK_TEST_ROLE` が無いときは何もしない）。
//! 置き場は子へ渡す `LOCALAPPDATA` で試験用ディレクトリへ向ける。子の応答・終了の待ちはすべて期限つき。
//! 他 OS: 公開入口が `UNIMPLEMENTED` を返し、1 件記録することだけを確かめる。

#[cfg(windows)]
#[path = "../../oci/tests/support/test_root.rs"]
mod test_root;

use std::sync::Mutex;

use fandhe_container_platform_windows::instrument::{WinOpRecorder, WinOpSample, WinWarning};

#[derive(Default)]
struct Collect(Mutex<Vec<WinOpSample>>);

impl WinOpRecorder for Collect {
    fn record_win_op(&self, s: &WinOpSample) {
        if let Ok(mut v) = self.0.lock() {
            v.push(*s);
        }
    }

    fn record_win_warning(&self, _w: &WinWarning) {}
}

/// WIN-1・REPAIR-4: Windows 以外の公開入口は `UNIMPLEMENTED` で、失敗として 1 件記録する。
#[cfg(not(windows))]
#[test]
fn win1_owner_lock_is_unimplemented_off_windows() {
    use fandhe_container_platform_windows::wsl2::{OwnerId, lock_owner, lock_owner_with_recorder};
    use std::time::Duration;
    let c = Collect::default();
    let owner = OwnerId::parse("c1").expect("owner id");
    let err = lock_owner_with_recorder(&owner, Duration::ZERO, &c).expect_err("unimplemented");
    assert_eq!(err.code().as_str(), "UNIMPLEMENTED");
    let samples = c.0.lock().expect("samples").clone();
    let [s] = samples.as_slice() else {
        panic!("want one sample, got {}", samples.len());
    };
    assert_eq!(s.kind().as_str(), "wsl2.owner_lock");
    assert_eq!(format!("{:?}", s.outcome()), "Failure");
    let err = lock_owner(&owner, Duration::ZERO).expect_err("unimplemented");
    assert_eq!(err.code().as_str(), "UNIMPLEMENTED");
}

#[cfg(windows)]
mod xproc {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::path::Path;
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use super::{Collect, test_root};
    use fandhe_container_platform_windows::wsl2::{
        MSG_OWNER_LOCK_BUSY, OwnerId, lock_owner, lock_owner_with_recorder,
    };

    const ROLE: &str = "FC_OWNER_LOCK_TEST_ROLE";
    const OWNER: &str = "FC_OWNER_LOCK_TEST_OWNER";
    const WAIT_MS: &str = "FC_OWNER_LOCK_TEST_WAIT_MS";
    const MARK: &str = "OWNER_LOCK ";
    const PROBE_WAIT: Duration = Duration::from_millis(200);
    /// 保持役の終了後に OS が外すのを待つ上限（Windows は終了時の解放の時機を保証しない）。
    const AFTER_EXIT_WAIT: Duration = Duration::from_secs(10);
    /// 子 1 つの応答・終了を待つ上限。子の内側の待ち（最長 `AFTER_EXIT_WAIT`）と起動の分を見込む。
    /// 超えたら kill して回収してから失敗にする。
    const CHILD_LIMIT: Duration = Duration::from_secs(30);
    const POLL: Duration = Duration::from_millis(10);

    fn emit(line: &str) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{MARK}{line}");
        let _ = out.flush();
    }

    /// 子の入口。`hold` は取って印を出し stdin の EOF まで持つ。`probe` は 1 回取りにいき結果と記録を 1 行出す。
    #[test]
    fn owner_lock_child_entry() {
        let Some(role) = std::env::var_os(ROLE) else {
            return;
        };
        let owner = OwnerId::parse(&std::env::var(OWNER).expect("owner")).expect("owner id");
        let ms = std::env::var(WAIT_MS).expect("wait").parse().expect("ms");
        let wait = Duration::from_millis(ms);
        match role.to_str() {
            Some("hold") => {
                let lock = lock_owner(&owner, wait).expect("hold");
                emit("held");
                let _ = std::io::stdin().read_to_end(&mut Vec::new());
                drop(lock);
            }
            Some("probe") => {
                let c = Collect::default();
                let result = match lock_owner_with_recorder(&owner, wait, &c) {
                    Ok(lock) => {
                        drop(lock);
                        "ok".to_owned()
                    }
                    Err(e) => format!("{} {}", e.code().as_str(), e.message()),
                };
                let samples = c.0.lock().expect("samples").clone();
                let [s] = samples.as_slice() else {
                    panic!("want one sample, got {}", samples.len());
                };
                emit(&format!(
                    "result={result} op={} outcome={:?} latency_ms={}",
                    s.kind().as_str(),
                    s.outcome(),
                    s.latency().as_millis()
                ));
            }
            other => panic!("unknown role {other:?}"),
        }
    }

    fn spawn(role: &str, base: Option<&Path>, owner: &str, wait: Duration) -> Child {
        let mut cmd = Command::new(std::env::current_exe().expect("current exe"));
        cmd.args([
            "--exact",
            "xproc::owner_lock_child_entry",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ROLE, role)
        .env(OWNER, owner)
        .env(WAIT_MS, wait.as_millis().to_string())
        .stdin(if role == "hold" {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped());
        match base {
            Some(b) => cmd.env("LOCALAPPDATA", b),
            None => cmd.env_remove("LOCALAPPDATA"),
        };
        cmd.spawn().expect("spawn child")
    }

    /// stdout の印つきの行を別スレッドで読み、channel へ送る（読みで試験のスレッドを止めない）。
    fn marked_lines(child: &mut Child) -> mpsc::Receiver<String> {
        let out = BufReader::new(child.stdout.take().expect("stdout"));
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in out.lines().map_while(Result::ok) {
                // libtest は `test <名前> ... ` の直後に子の出力を続けるため、印は行頭に限らない。
                if let Some((_, rest)) = line.split_once(MARK)
                    && tx.send(rest.trim_end().to_owned()).is_err()
                {
                    break;
                }
            }
        });
        rx
    }

    /// `deadline` まで終了を待つ。間に合わなければ kill し、回収してから `None`。
    fn wait_until(child: &mut Child, deadline: Instant) -> Option<ExitStatus> {
        loop {
            if let Ok(Some(st)) = child.try_wait() {
                return Some(st);
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            std::thread::sleep(POLL);
        }
    }

    /// probe の子を 1 回走らせ、(結果と記録の行から所要時間を除いたもの, 所要時間 ms) を返す。
    fn probe(base: Option<&Path>, owner: &str, wait: Duration) -> (String, u128) {
        let deadline = Instant::now() + CHILD_LIMIT;
        let mut child = spawn("probe", base, owner, wait);
        let lines = marked_lines(&mut child);
        let status = wait_until(&mut child, deadline);
        assert!(
            status.is_some(),
            "probe did not exit within {CHILD_LIMIT:?}"
        );
        assert!(
            status.is_some_and(|s| s.success()),
            "probe failed: {status:?}"
        );
        // 子は終わっているので、残りの読みは EOF までの短い待ち。
        let line = lines
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("probe line");
        let (head, ms) = line.rsplit_once(" latency_ms=").expect("latency");
        (head.to_owned(), ms.parse().expect("ms"))
    }

    /// 保持役の子。drop で強制終了して期限つきで回収する（失敗時に子を残さない）。
    struct Holder(Child);

    impl Holder {
        fn start(base: &Path, owner: &str) -> Self {
            let mut holder = Self(spawn("hold", Some(base), owner, AFTER_EXIT_WAIT));
            let lines = marked_lines(&mut holder.0);
            // 期限切れ・子の終了（送り手の drop）のどちらでも panic し、drop が子を kill して回収する。
            let got = lines
                .recv_timeout(CHILD_LIMIT)
                .expect("holder did not report held");
            assert_eq!(got, "held");
            holder
        }

        /// 強制終了（TerminateProcess）。drop も明示 unlock も走らない。
        fn kill(mut self) {
            self.0.kill().expect("kill");
            let st = wait_until(&mut self.0, Instant::now() + CHILD_LIMIT);
            assert!(st.is_some(), "holder was not reaped within {CHILD_LIMIT:?}");
        }
    }

    impl Drop for Holder {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = wait_until(&mut self.0, Instant::now() + CHILD_LIMIT);
        }
    }

    /// WIN-1・REPAIR-5: 別プロセスが持つ間、同じ所有者は期限切れの `TIMEOUT`（固定文言）、別の所有者は取れる。
    /// 保持役のプロセスが終わった後は同じ所有者を取り直せる。どの経路も `wsl2.owner_lock` を 1 件記録する（REPAIR-4）。
    #[test]
    fn win1_owner_lock_excludes_across_processes_until_holder_exits() {
        let root = test_root::test_root("fc-owner-lock-it", "xproc");
        let holder = Holder::start(&root, "c1");

        let (busy, busy_ms) = probe(Some(&root), "c1", PROBE_WAIT);
        assert_eq!(
            busy,
            format!("result=TIMEOUT {MSG_OWNER_LOCK_BUSY} op=wsl2.owner_lock outcome=Failure")
        );
        assert!(busy_ms >= PROBE_WAIT.as_millis(), "{busy_ms}");

        let (other, _) = probe(Some(&root), "c2", PROBE_WAIT);
        assert_eq!(other, "result=ok op=wsl2.owner_lock outcome=Success");

        holder.kill();
        let (again, _) = probe(Some(&root), "c1", AFTER_EXIT_WAIT);
        assert_eq!(again, "result=ok op=wsl2.owner_lock outcome=Success");
    }

    /// WIN-1・REPAIR-4: `LOCALAPPDATA` が無いと置き場の準備の失敗（`FAILED_PRECONDITION`・固定文言）で、
    /// 失敗として 1 件記録する。
    #[test]
    fn win1_owner_lock_without_local_app_data_is_failed_precondition() {
        let (r, _) = probe(None, "c1", Duration::ZERO);
        assert_eq!(
            r,
            "result=FAILED_PRECONDITION failed to prepare the container share lock \
             op=wsl2.owner_lock outcome=Failure"
        );
    }
}

//! 共有の所有者ロック（`wsl2::lock_owner`）の結合試験（WIN-1・REPAIR-4・REPAIR-5・REPAIR-12）。
//!
//! Windows: 公開 API だけを使い、試験バイナリ自身を子プロセスとして起動して別プロセスからロックを保持させる
//! （子の入口は `xproc::owner_lock_child_entry`。環境変数 `FC_OWNER_LOCK_TEST_ROLE` が無いときは何もしない）。
//! 置き場は子へ渡す `LOCALAPPDATA` で試験用ディレクトリへ向ける。子の結果・取れた印はファイルで受け、
//! 子の終了・回収の待ちは共有の `core/tests/support/reap.rs` で期限つき。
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
#[path = "../../core/tests/support/reap.rs"]
mod reap;

#[cfg(windows)]
mod xproc {
    use std::fs;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use super::{Collect, reap, test_root};
    use fandhe_container_platform_windows::wsl2::{
        MSG_OWNER_LOCK_BUSY, OwnerId, lock_owner, lock_owner_with_recorder,
    };

    const ROLE: &str = "FC_OWNER_LOCK_TEST_ROLE";
    const OWNER: &str = "FC_OWNER_LOCK_TEST_OWNER";
    const WAIT_MS: &str = "FC_OWNER_LOCK_TEST_WAIT_MS";
    /// 子が結果（probe）・取れた印（hold）を書くファイル。
    const OUT: &str = "FC_OWNER_LOCK_TEST_OUT";
    const PROBE_WAIT: Duration = Duration::from_millis(200);
    /// 保持役の終了後に OS が外すのを待つ上限（Windows は終了時の解放の時機を保証しない）。
    const AFTER_EXIT_WAIT: Duration = Duration::from_secs(10);
    /// 保持役が自分で終わるまで持つ長さ。親は先に強制終了する。
    const HOLD_FOR: Duration = Duration::from_secs(120);

    /// 子の入口。`hold` は取って印を書き `HOLD_FOR` だけ持つ。`probe` は 1 回取りにいき結果と記録を 1 行書く。
    #[test]
    fn owner_lock_child_entry() {
        let Some(role) = std::env::var_os(ROLE) else {
            return;
        };
        let owner = OwnerId::parse(&std::env::var(OWNER).expect("owner")).expect("owner id");
        let ms = std::env::var(WAIT_MS).expect("wait").parse().expect("ms");
        let wait = Duration::from_millis(ms);
        let out = std::env::var_os(OUT).expect("out");
        match role.to_str() {
            Some("hold") => {
                let lock = lock_owner(&owner, wait).expect("hold");
                fs::write(&out, "held").expect("mark");
                std::thread::sleep(HOLD_FOR);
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
                let line = format!(
                    "result={result} op={} outcome={:?} latency_ms={}",
                    s.kind().as_str(),
                    s.outcome(),
                    s.latency().as_millis()
                );
                fs::write(&out, line).expect("result");
            }
            other => panic!("unknown role {other:?}"),
        }
    }

    fn spawn(role: &str, base: Option<&Path>, owner: &str, wait: Duration, out: &Path) -> Child {
        let mut cmd = Command::new(std::env::current_exe().expect("current exe"));
        cmd.args([
            "--exact",
            "xproc::owner_lock_child_entry",
            "--test-threads=1",
        ])
        .env(ROLE, role)
        .env(OWNER, owner)
        .env(WAIT_MS, wait.as_millis().to_string())
        .env(OUT, out)
        .stdin(Stdio::null())
        .stdout(Stdio::null());
        match base {
            Some(b) => cmd.env("LOCALAPPDATA", b),
            None => cmd.env_remove("LOCALAPPDATA"),
        };
        cmd.spawn().expect("spawn child")
    }

    /// probe の子を 1 回走らせ、(結果と記録の行から所要時間を除いたもの, 所要時間 ms) を返す。
    /// 終了の待ちは期限つきで、超えたら kill して回収してから失敗にする。
    fn probe(dir: &Path, base: Option<&Path>, owner: &str, wait: Duration) -> (String, u128) {
        let out = dir.join(format!("probe-{owner}-{}.out", wait.as_millis()));
        let _ = fs::remove_file(&out);
        let mut child = spawn("probe", base, owner, wait, &out);
        let status = match reap::wait_within(&mut child, reap::reap_within()) {
            Ok(s) => s,
            Err(msg) => {
                reap::reap_or_report(&mut child, reap::reap_within());
                panic!("probe: {msg}");
            }
        };
        assert!(status.success(), "probe failed: {status:?}");
        let line = fs::read_to_string(&out).expect("probe line");
        let (head, ms) = line.rsplit_once(" latency_ms=").expect("latency");
        (head.to_owned(), ms.parse().expect("ms"))
    }

    /// 保持役の子。drop で強制終了して期限つきで回収する（失敗時に子を残さない）。
    struct Holder(Child);

    impl Holder {
        fn start(dir: &Path, base: &Path, owner: &str) -> Self {
            let mark = dir.join(format!("hold-{owner}.out"));
            let mut holder = Self(spawn("hold", Some(base), owner, AFTER_EXIT_WAIT, &mark));
            // 印が出るまで期限つきで待つ。panic しても drop が子を kill して回収する。
            let until = Instant::now() + reap::reap_within();
            while !mark.exists() {
                if let Ok(Some(st)) = holder.0.try_wait() {
                    panic!("holder exited before reporting held: {st:?}");
                }
                assert!(Instant::now() < until, "holder did not report held");
                std::thread::sleep(Duration::from_millis(10));
            }
            holder
        }

        /// 強制終了（TerminateProcess）。drop も明示 unlock も走らない。
        fn kill(mut self) {
            reap::reap(&mut self.0, reap::reap_within()).expect("reap holder");
        }
    }

    impl Drop for Holder {
        fn drop(&mut self) {
            reap::reap_on_drop(&mut self.0);
        }
    }

    /// WIN-1・REPAIR-5: 別プロセスが持つ間、同じ所有者は期限切れの `TIMEOUT`（固定文言）、別の所有者は取れる。
    /// 保持役のプロセスが終わった後は同じ所有者を取り直せる。どの経路も `wsl2.owner_lock` を 1 件記録する（REPAIR-4）。
    #[test]
    fn win1_owner_lock_excludes_across_processes_until_holder_exits() {
        let root = test_root::test_root("fc-owner-lock-it", "xproc");
        let holder = Holder::start(&root, &root, "c1");

        let (busy, busy_ms) = probe(&root, Some(&root), "c1", PROBE_WAIT);
        assert_eq!(
            busy,
            format!("result=TIMEOUT {MSG_OWNER_LOCK_BUSY} op=wsl2.owner_lock outcome=Failure")
        );
        assert!(busy_ms >= PROBE_WAIT.as_millis(), "{busy_ms}");

        let (other, _) = probe(&root, Some(&root), "c2", PROBE_WAIT);
        assert_eq!(other, "result=ok op=wsl2.owner_lock outcome=Success");

        holder.kill();
        let (again, _) = probe(&root, Some(&root), "c1", AFTER_EXIT_WAIT);
        assert_eq!(again, "result=ok op=wsl2.owner_lock outcome=Success");
    }

    /// WIN-1・REPAIR-4: `LOCALAPPDATA` が無いと置き場の準備の失敗（`FAILED_PRECONDITION`・固定文言）で、
    /// 失敗として 1 件記録する。
    #[test]
    fn win1_owner_lock_without_local_app_data_is_failed_precondition() {
        let root = test_root::test_root("fc-owner-lock-it", "nobase");
        let (r, _) = probe(&root, None, "c1", Duration::ZERO);
        assert_eq!(
            r,
            "result=FAILED_PRECONDITION failed to prepare the container share lock \
             op=wsl2.owner_lock outcome=Failure"
        );
    }
}

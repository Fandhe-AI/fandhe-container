//! 異常終了で残った都度起動の socket とロックファイルの掃除の結合試験
//! （#1310・PLUG-7・PLUG-12・REPAIR-5）。root・特権不要。待ちはすべて有限の期限付き。
//!
//! 異常終了役の子プロセスはテストバイナリ自身を `--exact unix::sweep_child_entry` で再実行して
//! 用意し、親が SIGKILL（`Child::kill`）で止めて残骸を作る。

// 残骸・PID 再利用と衝突しない排他作成の補助（REPAIR-12・#3435）。root や別 UID の `#[ignore]` の場面を
// 持つ試験ファイルがあるため、予測できる名前を消す補助は使わず排他作成で連番を進める。
#[cfg(unix)]
#[path = "../../net/tests/support/exclusive_dir.rs"]
mod exclusive_dir;

#[path = "../../core/tests/support/reap.rs"]
mod reap;

#[cfg(unix)]
#[path = "support/json_lines_contract.rs"]
mod json_lines_contract;

#[cfg(not(unix))]
#[test]
fn plug7_sweep_requires_unix_transport() {
    use fandhe_container_plugin::{PluginErrorCode, RuntimeDir};
    let err = RuntimeDir::ensure_under(&std::env::temp_dir()).unwrap_err();
    assert_eq!(err.code(), PluginErrorCode::Unimplemented);
}

#[cfg(unix)]
mod unix {
    use crate::json_lines_contract::{SHARED_MAX_LOG_LINE_BYTES, check_stream};
    use fandhe_container_plugin::{
        ONE_SHOT_SWEEP_MAX_ENTRIES, OneShotSweep, PluginErrorCode, RuntimeDir, SweepFailure,
        UdsListener,
    };
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// 子へ基底ディレクトリを渡すテスト専用の環境変数。
    const BASE_ENV: &str = "FCSW_BASE";
    /// 詰まった stderr の試験の子へ基底ディレクトリを渡す環境変数。
    const NOTICE_BASE_ENV: &str = "FCSW_NOTICE_BASE";
    /// その子が、初期化から戻ったことを知らせる行。
    const INITIALIZED: &str = "initialized";
    /// 子が bind 後に基底直下へ書く準備完了マーカー名。
    const READY: &str = "ready";
    /// 子の準備完了を待つ上限。
    const READY_WAIT: Duration = Duration::from_secs(15);

    /// 0700 の基底ディレクトリ（`RuntimeDir::ensure_under` が要求する group / other 書き込み不可）。
    struct Base(PathBuf);
    impl Base {
        fn new() -> Self {
            // macOS の sun_path 上限（104 バイト）に収めるため、長い `TMPDIR`（/var/folders/...）ではなく
            // 短い /tmp 直下に作る（/tmp は macOS で /private/tmp への symlink のため正規化する）。
            let tmp = std::fs::canonicalize("/tmp").unwrap_or_else(|_| std::env::temp_dir());
            // 残骸・PID 再利用との衝突を避ける排他作成（既存のパスは消さず連番を進める。REPAIR-12・#3435）。
            let p = crate::exclusive_dir::create_in(&tmp, "fcsw").unwrap();
            Self(p)
        }
    }
    impl Drop for Base {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// runtime directory 内の `oneshot-` で始まるエントリ数。
    fn oneshot_entries(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("oneshot-")
            })
            .count()
    }

    /// 子プロセスの入口。通常のテスト実行（`BASE_ENV` 未設定）では何もしない。
    /// 2 つの都度起動名で bind し、準備完了を知らせて待機する（親が SIGKILL で止める）。
    #[test]
    fn sweep_child_entry() {
        let Some(base) = std::env::var_os(BASE_ENV) else {
            return;
        };
        let base = PathBuf::from(base);
        let rd = RuntimeDir::ensure_under(&base).unwrap();
        let pid = std::process::id();
        let _l0 = UdsListener::bind(&rd.path().join(format!("oneshot-{pid}-0.sock"))).unwrap();
        let _l1 = UdsListener::bind(&rd.path().join(format!("oneshot-{pid}-1.sock"))).unwrap();
        std::fs::write(base.join(READY), b"ok").unwrap();
        std::thread::sleep(Duration::from_secs(60));
    }

    /// 子を起動して bind させ、SIGKILL で止めて残骸を作る。`rd` は子の起動前に解決しておく。
    fn leave_leftovers_by_sigkill(base: &Base) {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "unix::sweep_child_entry", "--test-threads=1"])
            .env(BASE_ENV, &base.0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + READY_WAIT;
        while !base.0.join(READY).exists() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                crate::reap::reap_or_report(&mut child, crate::reap::reap_within());
                panic!("child did not become ready within {READY_WAIT:?}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // unix の `kill` は SIGKILL。listener の後始末（drop）は走らない。
        child.kill().unwrap();
        crate::reap::reap(&mut child, crate::reap::reap_within()).unwrap_or_else(|e| panic!("{e}"));
    }

    /// 期限つきの待ちの期限切れが、具体的なメッセージの `Err` として表に出ること、続く `reap` で
    /// 子を回収できる（ゾンビを残さない）ことの照合（REPAIR-5・REPAIR-12・#3304）。待機中の子は
    /// 60 秒眠るため、200ms の期限では必ず切れる。
    #[test]
    fn repair5_wait_within_reports_expiry_and_reap_recovers() {
        let base = Base::new();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "unix::sweep_child_entry", "--test-threads=1"])
            .env(BASE_ENV, &base.0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        assert_eq!(
            crate::reap::wait_within(&mut child, Duration::from_millis(200)),
            Err(format!("child {pid} did not exit within 200ms"))
        );
        assert_eq!(
            crate::reap::reap(&mut child, Duration::from_secs(10)),
            Ok(())
        );
    }

    /// 詰まった stderr の試験の子の入口。初期化を 2 回終えたら stdout へ知らせ、stdin へ 1 バイト来たら、
    /// stdin が閉じるまで初期化を繰り返す。
    /// 単独で流しても何も確かめない（[`NOTICE_BASE_ENV`] が無ければすぐ戻る）。
    #[test]
    fn notice_child_entry() {
        let Some(base) = std::env::var_os(NOTICE_BASE_ENV) else {
            return;
        };
        let initialize = || RuntimeDir::ensure_under(Path::new(&base)).unwrap();
        initialize();
        initialize();
        println!("\n{INITIALIZED}");
        let mut byte = [0u8; 1];
        if !matches!(std::io::stdin().read(&mut byte), Ok(1)) {
            return;
        }
        std::thread::spawn(move || {
            let _ = std::io::stdin().read(&mut byte);
            std::process::exit(0);
        });
        loop {
            initialize();
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// REPAIR-4・REPAIR-5・PLUG-7: 掃除を始められない runtime directory の初期化は、stderr が満杯でも戻る。失敗の 1 行は、
    /// 読み手が空ければ届き、その間に捨てた件数は次に書けた行に載る（#6137）。どちらの行も 1 行 1 JSON（ERR-4）。
    #[test]
    fn repair5_6108_initialization_returns_while_stderr_is_full() {
        for full in [false, true] {
            let base = Base::new();
            let dir = RuntimeDir::ensure_under(&base.0).unwrap();
            // 走査位置ヒントの名前がディレクトリだと、排他を確かめられず掃除を始めない。
            std::fs::create_dir(dir.path().join("fcsweep-cursor")).unwrap();
            let (mut theirs, ours) = UnixStream::pair().unwrap();
            if full {
                theirs.set_nonblocking(true).unwrap();
                while theirs.write(&[b'\n'; 4096]).is_ok() {}
                while theirs.write(b"\n").is_ok() {}
                theirs.set_nonblocking(false).unwrap();
            }
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "unix::notice_child_entry", "--nocapture"])
                .env(NOTICE_BASE_ENV, &base.0)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(OwnedFd::from(theirs))
                .spawn()
                .unwrap();
            let stdout = BufReader::new(child.stdout.take().unwrap());
            let (tx, initialized) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let mut lines = stdout.lines().map_while(Result::ok);
                let _ = tx.send(lines.any(|l| l == INITIALIZED));
            });
            let returned = initialized.recv_timeout(READY_WAIT);
            ours.set_read_timeout(Some(READY_WAIT)).unwrap();
            let mut lines = BufReader::new(&ours).lines().map_while(Result::ok);
            let mut next = || lines.find(|l| !l.is_empty());
            let line = returned.is_ok().then(&mut next);
            let mut stdin = child.stdin.take().unwrap();
            let after = (full && stdin.write_all(b"\n").is_ok()).then(&mut next);
            drop(stdin);
            crate::reap::reap_or_report(&mut child, crate::reap::reap_within());
            assert_eq!(returned, Ok(true), "full={full}");
            let line = line.flatten();
            assert_eq!(
                line.as_deref(),
                Some(
                    "{\"event\":\"plugin_sweep_one_shot\",\"op\":\"plugin.sweep_one_shot\",\"success\":false,\
                     \"error_code\":\"FAILED_PRECONDITION\",\"incomplete\":false}"
                ),
                "full={full}"
            );
            if full {
                let (line, after) = (line.unwrap(), after.flatten().expect("a line after"));
                // 件数は 1 以上。前の行のスレッドが終わる前の初期化も捨てられるので、ちょうどの数は決まらない。
                let counted = format!("{},\"dropped_records\":", line.trim_end_matches('}'));
                assert!(after.starts_with(&counted), "{after}");
                let both = format!("{line}\n{after}\n");
                let facts = check_stream(both.as_bytes(), SHARED_MAX_LOG_LINE_BYTES).unwrap();
                let events: Vec<&str> = facts.iter().map(|f| f.event.as_str()).collect();
                assert_eq!(events, ["plugin_sweep_one_shot"; 2]);
            }
        }
    }

    /// REPAIR-4: `ensure_under_with_notice` は、掃除できたときは何も渡さず、失敗したときだけ理由を呼び出し元へ渡す。
    #[test]
    fn repair4_6108_sweep_failure_is_handed_to_the_caller() {
        let base = Base::new();
        let mut failures = Vec::new();
        let mut notice = |f: SweepFailure| failures.push((f.error_code, f.incomplete));
        let dir = RuntimeDir::ensure_under_with_notice(&base.0, &mut notice).unwrap();
        std::fs::create_dir(dir.path().join("fcsweep-cursor")).unwrap();
        RuntimeDir::ensure_under_with_notice(&base.0, &mut notice).unwrap();
        let code = PluginErrorCode::FailedPrecondition;
        assert_eq!(failures, [(Some(code), false)]);
    }

    /// 記録つきロックファイルを手で作る（実在しない同一性。socket とは一致しない）。
    fn write_foreign_record(path: &Path) {
        std::fs::write(path, "fcus2 1 2 3 4\n").unwrap();
    }

    /// AC1・PLUG-7: SIGKILL された子の socket とロックが、次の初期化（`ensure_under`）で消える。
    #[test]
    fn plug7_initialization_removes_leftovers_after_sigkill() {
        let base = Base::new();
        let rd = RuntimeDir::ensure_under(&base.0).unwrap();
        leave_leftovers_by_sigkill(&base);
        // socket 2 つ + ロックファイル 2 つ。
        assert_eq!(oneshot_entries(rd.path()), 4);
        let again = RuntimeDir::ensure_under(&base.0).unwrap();
        assert_eq!(oneshot_entries(again.path()), 0);
    }

    /// AC1・PLUG-7: 公開メソッドは削除件数（具体値）を返す。
    #[test]
    fn plug7_sweep_reports_removed_count_after_sigkill() {
        let base = Base::new();
        let rd = RuntimeDir::ensure_under(&base.0).unwrap();
        leave_leftovers_by_sigkill(&base);
        assert_eq!(oneshot_entries(rd.path()), 4);
        let r = rd.sweep_one_shot_leftovers().unwrap();
        assert_eq!(r.removed, 2);
        assert_eq!(r.in_use, 0);
        assert_eq!(r.skipped, 0);
        assert!(!r.truncated);
        assert_eq!(oneshot_entries(rd.path()), 0);
        // 掃除済みなら 2 回目は何も削除しない。
        assert_eq!(rd.sweep_one_shot_leftovers().unwrap().removed, 0);
    }

    /// AC2・PLUG-12: 記録の無い socket は、ロックファイルがあってもなくても削除しない。
    #[test]
    fn plug12_sweep_keeps_unmanaged_sockets() {
        let base = Base::new();
        let rd = RuntimeDir::ensure_under(&base.0).unwrap();
        let with_lock = rd.path().join("oneshot-9-0.sock");
        let without_lock = rd.path().join("oneshot-9-1.sock");
        drop(UnixListener::bind(&with_lock).unwrap());
        drop(UnixListener::bind(&without_lock).unwrap());
        std::fs::write(rd.path().join("oneshot-9-0.sock.lock"), b"").unwrap();
        let r = rd.sweep_one_shot_leftovers().unwrap();
        assert_eq!(r.removed, 0);
        assert!(with_lock.exists());
        assert!(without_lock.exists());
    }

    /// AC2・PLUG-12: symlink は、記録つきロックがあってもリンクもリンク先も触らない。
    #[test]
    fn plug12_sweep_keeps_symlink_and_target() {
        let base = Base::new();
        let rd = RuntimeDir::ensure_under(&base.0).unwrap();
        let victim = base.0.join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        let link = rd.path().join("oneshot-9-2.sock");
        symlink(&victim, &link).unwrap();
        write_foreign_record(&rd.path().join("oneshot-9-2.sock.lock"));
        let r = rd.sweep_one_shot_leftovers().unwrap();
        assert_eq!(r.removed, 0);
        assert_eq!(r.skipped, 1);
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    }

    /// AC2・PLUG-12: 別の同一性を記録したロックでは、socket を削除しない。
    #[test]
    fn plug12_sweep_keeps_socket_with_mismatched_record() {
        let base = Base::new();
        let rd = RuntimeDir::ensure_under(&base.0).unwrap();
        let sock = rd.path().join("oneshot-9-3.sock");
        drop(UnixListener::bind(&sock).unwrap());
        let lock = rd.path().join("oneshot-9-3.sock.lock");
        write_foreign_record(&lock);
        let r = rd.sweep_one_shot_leftovers().unwrap();
        assert_eq!(r.removed, 0);
        assert_eq!(r.skipped, 1);
        assert!(sock.exists());
    }

    /// AC3・PLUG-7: 使用中（生存中の listener がロックを保持）の socket は削除せず、接続も受けられる。
    #[test]
    fn plug7_sweep_keeps_socket_in_use() {
        let base = Base::new();
        let rd = RuntimeDir::ensure_under(&base.0).unwrap();
        let path = rd
            .path()
            .join(format!("oneshot-{}-7.sock", std::process::id()));
        let listener = UdsListener::bind(&path).unwrap();
        let r = rd.sweep_one_shot_leftovers().unwrap();
        assert_eq!(r.in_use, 1);
        assert_eq!(r.removed, 0);
        assert!(path.exists());
        // 掃除後も同じ listener へ接続できる。
        let _client = UnixStream::connect(&path).unwrap();
        drop(listener);
    }

    /// 対象外の名前（`resident-*`・その他）は、ロックファイルがあっても触らない。
    #[test]
    fn plug7_sweep_ignores_other_names() {
        let base = Base::new();
        let rd = RuntimeDir::ensure_under(&base.0).unwrap();
        for name in ["resident-1-0.sock", "s.sock"] {
            drop(UnixListener::bind(rd.path().join(name)).unwrap());
            write_foreign_record(&rd.path().join(format!("{name}.lock")));
        }
        let r = rd.sweep_one_shot_leftovers().unwrap();
        assert_eq!(r.removed, 0);
        assert_eq!(r.skipped, 0);
        for name in ["resident-1-0.sock", "s.sock"] {
            assert!(rd.path().join(name).exists(), "{name}");
            assert_eq!(
                std::fs::read(rd.path().join(format!("{name}.lock"))).unwrap(),
                b"fcus2 1 2 3 4\n"
            );
        }
    }

    /// REPAIR-5: 候補の件数は上限で打ち切り、対象外の名前は件数に数えない。
    #[test]
    fn repair5_sweep_stops_at_candidate_limit() {
        let base = Base::new();
        let rd = RuntimeDir::ensure_under(&base.0).unwrap();
        for i in 0..=ONE_SHOT_SWEEP_MAX_ENTRIES {
            std::fs::write(rd.path().join(format!("other-{i}")), b"").unwrap();
        }
        let r: OneShotSweep = rd.sweep_one_shot_leftovers().unwrap();
        assert_eq!(r.examined, 0);
        assert!(!r.truncated);
        for i in 0..=ONE_SHOT_SWEEP_MAX_ENTRIES {
            std::fs::write(rd.path().join(format!("oneshot-1-{i}.sock.lock")), b"").unwrap();
        }
        let r = rd.sweep_one_shot_leftovers().unwrap();
        assert_eq!(r.examined as usize, ONE_SHOT_SWEEP_MAX_ENTRIES);
        assert!(r.truncated);
        assert_eq!(r.removed, 0);
    }
}

//! CLI の実バイナリ `fandhe-container start` のやり直しで、別プロセスの supervisor が予約を回復し、cgroup の配置を記録し直して
//! 起動まで続ける通し試験（CORE-2・SEC-1・OCI-6・REPAIR-4・REPAIR-12。#4780）。流れは `scenario` の doc、成功行と失敗行の
//! 書式は `main` の doc を参照。同じ実行ファイルが 2 役（親と、コンテナ内のプローブ `--container-probe`）。
//!
//! 必要環境: Linux 6.12 以上（Landlock ABI 6 以上）・cgroup v2・非 root・非特権 user namespace・`systemd-run --user`。事前に
//! `cargo build -p fandhe-container-supervisor` を行う。CLI と supervisor は専用の `bin/` へ複製し、
//! `fandhe-container-launcher` は置かない（隣にあると rootful とみなされる）。前提が欠けたら skip ではなく失敗する。
//! `-- --ignored` 指定時のみ実行し（ci.md「実機前提テスト」）、未指定は案内を出して成功する。
//!
//! ```text
//! cargo build -p fandhe-container-supervisor
//! cargo test -p fandhe-container-cli --test start_recover_real --no-run
//! systemd-run --user --scope -p Delegate=yes <target/debug/deps/start_recover_real-XXXX> --ignored
//! ```

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("start_recover_real: skipped (linux only)");
}

#[cfg(all(
    target_os = "linux",
    not(all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
fn main() {
    println!("start_recover_real: x86_64/aarch64 only, not applicable on this architecture");
}

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
fn main() -> std::process::ExitCode {
    if std::env::args().any(|a| a == "--container-probe") {
        // コンテナ内のプローブ。1 行出して終わる（コンテナの起動を確かめるだけ）。
        println!("probe ran");
        std::process::exit(0);
    }
    linux::main()
}

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[path = "../../core/tests/support/scratch_root.rs"]
mod scratch_root;

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[path = "../../core/tests/support/minimal_rootfs.rs"]
mod minimal_rootfs;

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[path = "support/precondition.rs"]
mod precondition;

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
mod linux {
    use std::fs;
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitCode, Stdio};
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    use fandhe_container_core::cgroups::CgroupName;
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        CgroupScope, ContainerId, ContainerState, ContainerStatus, CreateStateRequest,
        GetStateRequest, StateStore, UpdateStateRequest,
    };

    /// CLI を待つ上限（CLI の start 自身の受信期限より長く取る。REPAIR-5）。
    const CHILD_TIMEOUT: Duration = Duration::from_secs(90);
    /// コンテナの終了（Stopped の記録）を待つ上限（REPAIR-5）。
    const STATE_TIMEOUT: Duration = Duration::from_secs(30);
    /// supervisor が回復の後に出す構造化ログの本体（`start_entry.rs` の `recovery_log_line`。REPAIR-4）。
    const RECOVERY_LOG: &str = "\"event\":\"interrupted_start_recovered\",\"outcome\":\"killed\"";
    /// kill 後の回収・出力収集の上限（REPAIR-5）。
    const REAP_TIMEOUT: Duration = Duration::from_secs(10);
    const POLL: Duration = Duration::from_millis(20);

    /// 入口。成功時の最終行は `start_recover_real: a second cli start recovered the interrupted reservation, re-recorded the cgroup
    /// placement and launched the container; delete then removed it`。委譲 cgroup の前提欠如は 1 行目が `start_recover_real: PRECONDITION FAILED (test environment, ...)`、
    /// それ以外の失敗は `start_recover_real: FAILED: ...`（分類元は core の `tests/support/precondition.rs`。
    /// cli は薄いアダプタ経由。CLI-1・REPAIR-12）。CI では platform-ci の ubuntu が委譲スコープの中で実行する。
    /// Agent は手元のホストでは cgroup を作るため実行しない。実機の OS・カーネル版での記録は #2062。
    pub fn main() -> ExitCode {
        super::precondition::self_check();
        if !std::env::args().skip(1).any(|a| a == "--ignored") {
            println!(
                "start_recover_real: skipped (real-host scenario; run with `-- --ignored` inside a delegated cgroup, e.g. `systemd-run --user --scope -p Delegate=yes`)"
            );
            return ExitCode::SUCCESS;
        }
        match scenario() {
            Ok(()) => {
                println!(
                    "start_recover_real: a second cli start recovered the interrupted reservation, re-recorded the cgroup placement and launched the container; delete then removed it"
                );
                ExitCode::SUCCESS
            }
            Err(super::precondition::Failure::Precondition(msg)) => {
                eprintln!("{msg}");
                ExitCode::FAILURE
            }
            Err(super::precondition::Failure::Other(e)) => {
                eprintln!("start_recover_real: FAILED: {e}");
                ExitCode::FAILURE
            }
        }
    }

    /// 子を kill し、`REAP_TIMEOUT` 内に `try_wait` で回収する（無期限の `wait` を避ける。REPAIR-5）。
    /// 期限内に回収できなければエラーを返す。
    fn kill_and_reap(c: &mut Child) -> Result<(), String> {
        let kill_err = c.kill().err();
        let deadline = Instant::now() + REAP_TIMEOUT;
        loop {
            match c.try_wait() {
                Ok(Some(_)) => return Ok(()),
                Ok(None) if Instant::now() >= deadline => {
                    return Err(format!(
                        "child was not reaped within {REAP_TIMEOUT:?} (kill: {kill_err:?})"
                    ));
                }
                Ok(None) => thread::sleep(POLL),
                Err(e) => return Err(format!("reap child: {e}")),
            }
        }
    }

    /// 後始末（孤児・cgroup・状態ルート）を Drop で保証する。
    struct Cleanup {
        sleeper: Option<Child>,
        dirs: Vec<PathBuf>,
        root: PathBuf,
        /// CLI と supervisor の複製を置いた作業ディレクトリ。
        work: PathBuf,
    }

    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Some(mut c) = self.sleeper.take()
                && let Err(e) = kill_and_reap(&mut c)
            {
                eprintln!("start_recover_real: cleanup failed: {e}");
            }
            for d in self.dirs.iter().rev() {
                let _ = fs::remove_dir(d);
            }
            let _ = fs::remove_dir_all(&self.root);
            let _ = fs::remove_dir_all(&self.work);
        }
    }

    /// 「1 回目の supervisor が報告の前に落ちた」状態（Running・pid なし・cgroup 配置あり・
    /// コンテナ cgroup に孤児の `sleep`）を、試験の側で決定的に用意する
    /// （生きた supervisor をちょうどよい瞬間に SIGKILL する方法は使わない）。
    /// 2 回目の `fandhe-container start`（終了コード 0）で、新しい supervisor が手順 3 で孤児を止めて Created へ戻し（ログの
    /// `outcome` は `killed`）、新しい systemd scope へ配置を記録し直して（旧い cgroup は消え、scope と instance が変わる）起動する。
    /// コンテナの終了（Stopped）を待ち、`fandhe-container delete`（終了コード 0）で新しい cgroup と `state.json` が消える。
    fn scenario() -> Result<(), super::precondition::Failure> {
        // 一時領域の親ディレクトリ（tmpfiles の掃除と flock 競合の回避）を終了時に消す。
        let _scratch_cleanup = super::scratch_root::ScratchRootCleanup;
        if effective_uid()? == 0 {
            return Err("must run as a non-root user: owner checks are skipped for root".into());
        }
        let cli_src = PathBuf::from(env!("CARGO_BIN_EXE_fandhe-container"));
        let sup_src = cli_src
            .parent()
            .map(|d| d.join("fandhe-container-supervisor"))
            .ok_or("cli has no parent directory")?;
        if !sup_src.is_file() {
            return Err(format!(
                "{} is missing; run `cargo build -p fandhe-container-supervisor` first",
                sup_src.display()
            )
            .into());
        }
        let delegated = super::precondition::delegated_cgroup()?;
        let base = PathBuf::from("/sys/fs/cgroup").join(delegated.path().trim_start_matches('/'));
        let scope_name = format!("rec-{}", std::process::id());
        let scope_dir = base.join(&scope_name);
        fs::create_dir(&scope_dir).map_err(|e| format!("mkdir scope: {e}"))?;
        let recorded = format!("{}/{}", delegated.path().trim_end_matches('/'), scope_name);

        let id =
            ContainerId::new(format!("sr{}", std::process::id())).map_err(|e| format!("{e:?}"))?;
        let root = super::scratch_root::scratch_root("fandhe-start-recover-scratch", CHILD_TIMEOUT)
            .join(format!("fandhe-start-recover-{}", id.as_str()));
        let _ = fs::remove_dir_all(&root);
        // CLI と supervisor を専用ディレクトリへ複製する。`target/debug` には全体ビルドの launcher が置かれ、
        // CLI の隣にあると rootful のインストールとみなされて start が別経路へ入るため、launcher は置かない。
        let work = super::scratch_root::scratch_root("fandhe-start-recover-scratch", CHILD_TIMEOUT)
            .join(format!("fandhe-start-recover-bin-{}", id.as_str()));
        let mut cleanup = Cleanup {
            sleeper: None,
            dirs: vec![scope_dir.clone()],
            root: root.clone(),
            work: work.clone(),
        };
        let _ = fs::remove_dir_all(&work);
        fs::create_dir(&work).map_err(|e| format!("mkdir work: {e}"))?;
        fs::set_permissions(&work, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod work: {e}"))?;
        let bin = work.join("bin");
        fs::create_dir(&bin).map_err(|e| format!("mkdir bin: {e}"))?;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod bin: {e}"))?;
        let cli = bin.join("fandhe-container");
        fs::copy(&cli_src, &cli).map_err(|e| format!("copy cli: {e}"))?;
        fs::set_permissions(&cli, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod cli: {e}"))?;
        let supervisor = bin.join("fandhe-container-supervisor");
        fs::copy(&sup_src, &supervisor).map_err(|e| format!("copy supervisor: {e}"))?;
        fs::set_permissions(&supervisor, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod supervisor: {e}"))?;
        if bin.join("fandhe-container-launcher").exists() {
            return Err("a privileged launcher must not sit next to the cli".into());
        }
        // 先にストアを開く。`open` は空のルートにだけ `@revision` を初期化するため、`bundle` を先に作ると
        // 新規ストアとみなされず、create が「revision high-water mark is missing」で失敗する。
        // 1 回目の supervisor が報告の前に落ちた状態を作る。
        let store = open_store(&root)?;
        make_bundle(&root.join("bundle"))?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod: {e}"))?;
        let req = CreateStateRequest::new(
            ContainerStatus::created(id.clone(), None),
            root.join("bundle"),
        )
        .map_err(|e| format!("req: {e:?}"))?
        .with_cgroup_scope(CgroupScope::new(&recorded).map_err(|e| format!("scope: {e:?}"))?);
        let record = store.create(&req).map_err(|e| format!("create: {e:?}"))?;
        let placement = record.cgroup().ok_or("record has no placement")?;
        let old_instance = placement.instance();
        let name =
            CgroupName::for_instance(&id, old_instance).map_err(|e| format!("name: {e:?}"))?;
        let cgroup = scope_dir.join(name.as_str());
        fs::create_dir(&cgroup).map_err(|e| format!("mkdir cgroup: {e}"))?;
        cleanup.dirs.push(cgroup.clone());
        let sleeper = Command::new("/bin/sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn sleep: {e}"))?;
        let spid = sleeper.id();
        cleanup.sleeper = Some(sleeper);
        fs::write(cgroup.join("cgroup.procs"), spid.to_string())
            .map_err(|e| format!("move sleep: {e}"))?;
        store
            .update(&UpdateStateRequest::new(
                ContainerStatus::running(id.clone(), None),
                record.revision(),
            ))
            .map_err(|e| format!("reserve: {e:?}"))?;
        drop(store);

        // 2 回目の start（別プロセスの新しい supervisor）。
        let root_s = root.to_string_lossy().into_owned();
        let out = run_cli(&cli, &["--root", &root_s, "start", id.as_str()])?;
        if out.code != Some(0) {
            return Err(format!(
                "start: want exit 0, got {:?} stdout={:?} stderr={:?}",
                out.code, out.stdout, out.stderr
            )
            .into());
        }
        wait_until(
            REAP_TIMEOUT,
            "the orphan sleep process to be stopped",
            || {
                !cleanup
                    .sleeper
                    .as_mut()
                    .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
            },
        )?;
        if cgroup.exists() {
            return Err(
                "the old container cgroup remains after the placement was re-recorded".into(),
            );
        }
        let log = root
            .join("@supervisor-logs")
            .join(format!("{}.log", id.as_str()));
        wait_until(
            STATE_TIMEOUT,
            "the supervisor log to record the recovery",
            || fs::read_to_string(&log).is_ok_and(|t| t.contains(RECOVERY_LOG)),
        )?;
        let mut last = None;
        wait_until(
            STATE_TIMEOUT,
            "the container to be recorded as Stopped",
            || {
                last = open_store(&root)
                    .and_then(|st| {
                        st.get(&GetStateRequest::new(id.clone()))
                            .map_err(|e| format!("get: {e:?}"))
                    })
                    .ok();
                last.as_ref()
                    .is_some_and(|r| r.status().state() == ContainerState::Stopped)
            },
        )?;
        let record = last.ok_or("no record after start")?;
        let new = record.cgroup().ok_or("record lost its placement")?;
        if new.scope().as_str() == recorded || new.instance() <= old_instance {
            return Err(format!(
                "placement was not re-recorded: scope={:?} instance={:?} (old scope={recorded:?} instance={old_instance:?})",
                new.scope().as_str(),
                new.instance()
            )
            .into());
        }
        let new_name =
            CgroupName::for_instance(&id, new.instance()).map_err(|e| format!("name: {e:?}"))?;
        let new_cgroup = PathBuf::from("/sys/fs/cgroup")
            .join(new.scope().as_str().trim_start_matches('/'))
            .join(new_name.as_str());
        cleanup.dirs.push(new_cgroup.clone());

        // 続く delete で新しい cgroup と状態記録が消える。
        let out = run_cli(&cli, &["--root", &root_s, "delete", id.as_str()])?;
        if out.code != Some(0) || !out.stdout.is_empty() {
            return Err(format!(
                "delete: want exit 0, got {:?} stdout={:?} stderr={:?}",
                out.code, out.stdout, out.stderr
            )
            .into());
        }
        if new_cgroup.exists() {
            return Err("container cgroup remains after delete".into());
        }
        if root.join(id.as_str()).join("state.json").exists() {
            return Err("state.json remains after delete".into());
        }
        Ok(())
    }

    /// `cond` が真になるまで `limit` の期限つきで待つ（REPAIR-5）。期限切れは `what` を添えたエラー。
    fn wait_until(
        limit: Duration,
        what: &str,
        mut cond: impl FnMut() -> bool,
    ) -> Result<(), String> {
        let deadline = Instant::now() + limit;
        while !cond() {
            if Instant::now() >= deadline {
                return Err(format!("timed out after {limit:?} waiting for {what}"));
            }
            thread::sleep(POLL);
        }
        Ok(())
    }

    /// bundle（`config.json` と最小 rootfs）を作る。`/probe` は本試験の実行ファイルのコピー。
    fn make_bundle(bundle: &Path) -> Result<(), String> {
        super::minimal_rootfs::mkdir(bundle)?;
        let ld = super::minimal_rootfs::install_binary_at(
            &bundle.join("rootfs"),
            "probe",
            &["proc", "dev", "tmp", "etc"],
        )?;
        // uidMappings / gidMappings と cgroupsPath は書かない（指定があれば start が拒否する）。
        let config = format!(
            r#"{{"ociVersion":"1.2.0","root":{{"path":"rootfs","readonly":false}},"hostname":"fandhe-srr",
"process":{{"user":{{"uid":0,"gid":0}},"args":["/probe","--container-probe"],
"env":["PATH=/","TERM=dumb","LD_LIBRARY_PATH={ld}"],"cwd":"/"}},
"linux":{{"namespaces":[{{"type":"pid"}},{{"type":"mount"}},{{"type":"uts"}},{{"type":"ipc"}},{{"type":"user"}}]}}}}"#
        );
        fs::write(bundle.join("config.json"), config).map_err(|e| format!("write config: {e}"))
    }

    fn open_store(root: &Path) -> Result<FileStateStore, String> {
        let root =
            StateRoot::from_override(root.to_path_buf()).map_err(|e| format!("root: {e:?}"))?;
        FileStateStore::open(root).map_err(|e| format!("open store: {e:?}"))
    }

    /// 実効 UID を `/proc/self/status` から読む（`unsafe` の syscall を使わないため）。
    fn effective_uid() -> Result<u32, String> {
        let text = fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
        text.lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|rest| rest.split_whitespace().nth(1))
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| "no effective uid in /proc/self/status".to_string())
    }

    struct RunOut {
        code: Option<i32>,
        stdout: String,
        stderr: String,
    }

    fn spawn_reader<R: Read + Send + 'static>(mut pipe: R) -> mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            let _ = tx.send(buf);
        });
        rx
    }

    /// 実バイナリを有限期限内で実行する（REPAIR-5）。
    fn run_cli(cli: &Path, args: &[&str]) -> Result<RunOut, String> {
        let mut child = Command::new(cli)
            .args(args)
            .env_remove("FANDHE_CONTAINER_PLUGIN_PATH_SEARCH")
            .env_remove("FANDHE_CONTAINER_OP_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn cli: {e}"))?;
        let out_rx = spawn_reader(child.stdout.take().ok_or("stdout not piped")?);
        let err_rx = spawn_reader(child.stderr.take().ok_or("stderr not piped")?);
        let deadline = Instant::now() + CHILD_TIMEOUT;
        let status = loop {
            match child.try_wait().map_err(|e| format!("poll cli: {e}"))? {
                Some(s) => break s,
                None if Instant::now() >= deadline => {
                    return Err(match kill_and_reap(&mut child) {
                        Ok(()) => format!("cli did not exit within {CHILD_TIMEOUT:?}"),
                        Err(e) => format!("cli did not exit within {CHILD_TIMEOUT:?}; {e}"),
                    });
                }
                None => thread::sleep(POLL),
            }
        };
        let collect = Instant::now() + REAP_TIMEOUT;
        let remaining = || collect.saturating_duration_since(Instant::now());
        let stdout = out_rx
            .recv_timeout(remaining())
            .map_err(|_| "stdout was not collected in time".to_string())?;
        let stderr = err_rx
            .recv_timeout(remaining())
            .map_err(|_| "stderr was not collected in time".to_string())?;
        Ok(RunOut {
            code: status.code(),
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }
}

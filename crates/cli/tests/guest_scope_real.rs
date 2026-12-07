//! ゲスト向けモード（`--guest-cgroup`）の CLI の start / delete を実 cgroup で通す試験（MAC-4・CORE-3・REPAIR-12。#4659）。
//!
//! guest-init の役を真似て、委譲スコープ S の下に `fandhe/cli`・`fandhe/containers` を作り、自分を `fandhe/cli` へ移して
//! S から `containers` までの controller を有効にする。CLI と supervisor には `FANDHE_CONTAINER_TEST_CGROUP_ROOT` だけを
//! 渡し、S をルートに見立てる（`/fandhe/...` が S の下を指す）。場面は `scenario` の doc。成功行は
//! `guest_scope_real: ok ...` の 4 行、失敗は `guest_scope_real: FAILED: ...` か `PRECONDITION FAILED` の 1 行目。
//!
//! 必要環境は `start_recover_real` と同じ。supervisor は feature つきで先にビルドする:
//!
//! ```text
//! cargo build -p fandhe-container-supervisor --bin fandhe-container-supervisor --features cgroup-root-test-support
//! cargo test -p fandhe-container-cli --test guest_scope_real --no-run
//! systemd-run --user --scope -p Delegate=yes <target/debug/deps/guest_scope_real-XXXX> --ignored
//! ```

#[cfg(not(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn main() {
    println!("guest_scope_real: not applicable (linux x86_64/aarch64 only)");
}

#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn main() -> std::process::ExitCode {
    if std::env::args().any(|a| a == "--container-probe") {
        println!("probe ran");
        std::process::exit(0);
    }
    precondition::self_check();
    if !std::env::args().skip(1).any(|a| a == "--ignored") {
        println!(
            "guest_scope_real: ignored (real-host scenario; run with `-- --ignored` in a delegated scope)"
        );
        return std::process::ExitCode::SUCCESS;
    }
    match linux::scenario() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(precondition::Failure::Precondition(msg)) => {
            eprintln!("{msg}");
            std::process::ExitCode::FAILURE
        }
        Err(precondition::Failure::Other(e)) => {
            eprintln!("guest_scope_real: FAILED: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[path = "../../core/tests/support/minimal_rootfs.rs"]
mod minimal_rootfs;

#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[path = "../../core/tests/support/scratch_root.rs"]
mod scratch_root;

#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[path = "support/precondition.rs"]
mod precondition;

#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux {
    use std::fs::{self, File};
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use fandhe_container_core::cgroups::CgroupName;
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        CgroupScope, ContainerId, ContainerState, ContainerStatus, CreateStateRequest,
        GetStateRequest, StateStore, UpdateStateRequest,
    };

    use super::precondition::Failure;

    const ROOT_ENV: &str = "FANDHE_CONTAINER_TEST_CGROUP_ROOT";
    /// CLI・状態の変化・回収を待つ上限（REPAIR-5）。
    const TIMEOUT: Duration = Duration::from_secs(90);
    const POLL: Duration = Duration::from_millis(20);
    /// supervisor の回復の構造化ログ（`start_entry.rs` の `recovery_log_line`）。
    const RECOVERY_LOG: &str = "\"event\":\"interrupted_start_recovered\",\"outcome\":\"killed\"";

    struct Env {
        /// 実 cgroupfs 上の S（CLI と supervisor のルート）。
        base: PathBuf,
        work: PathBuf,
        cli: PathBuf,
        root: PathBuf,
    }

    impl Drop for Env {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.work);
        }
    }

    /// - 1: 2 コンテナの同時 start で、それぞれのスコープ `fc-<id>` に配置が記録され、どちらも終了まで動く
    /// - 2: 非 root の delete がコンテナ cgroup・`fc-runtime`・スコープを消す
    /// - 3: 配置の記録前の起動失敗（`config.json` を消す）で、CLI がスコープを回収する
    /// - 4: スコープで pids を有効にした後に supervisor が落ちた状態（決定的に用意）から、次の start が回復して起動する
    pub fn scenario() -> Result<(), Failure> {
        let env = setup()?;
        let (a, b) = (id("ga")?, id("gb")?);
        create(&env, &a)?;
        create(&env, &b)?;
        let mut kids = vec![spawn_cli(&env, &["start", a.as_str()], "start-a")?];
        kids.push(spawn_cli(&env, &["start", b.as_str()], "start-b")?);
        for (c, tag) in kids.iter_mut().zip(["start-a", "start-b"]) {
            expect_exit(&env, c, tag, true)?;
        }
        for c in [&a, &b] {
            let scope = wait_stopped(&env, c)?;
            if scope != format!("/fandhe/containers/fc-{}", c.as_str()) {
                return Err(format!("{}: recorded scope {scope:?}", c.as_str()).into());
            }
        }
        println!("guest_scope_real: ok two concurrent starts ran in their own guest scopes");

        for c in [&a, &b] {
            run_cli(&env, &["delete", c.as_str()], "delete", true)?;
            gone(&scope_dir(&env, c))?;
        }
        println!("guest_scope_real: ok non-root delete removed the guest scopes");

        let f = id("gf")?;
        create(&env, &f)?;
        fs::remove_file(env.root.join("bundle-gf/config.json")).map_err(|e| e.to_string())?;
        let err = run_cli(&env, &["start", f.as_str()], "start-f", false)?;
        if err.contains("cleanup also failed") {
            return Err(format!("start-f: scope was kept: {err}").into());
        }
        gone(&scope_dir(&env, &f))?;
        println!("guest_scope_real: ok a failed start reclaimed the unrecorded guest scope");

        recover_after_controllers(&env)?;
        println!(
            "guest_scope_real: ok start recovered after controllers were enabled on the scope"
        );
        Ok(())
    }

    /// 場面 4。Running・pid なし・配置あり・コンテナ cgroup に孤児の `sleep` の予約を残し、スコープで pids を有効にする
    /// （スコープ直下へは移れない）。CLI の start は葉 `fc-runtime` へ入って回復し、delete でスコープが消える。
    fn recover_after_controllers(env: &Env) -> Result<(), Failure> {
        let r = id("gr")?;
        make_bundle(&env.root.join("bundle-gr"))?;
        let store = open_store(&env.root)?;
        let scope = CgroupScope::new(&format!("/fandhe/containers/fc-{}", r.as_str()))
            .map_err(|e| format!("{e:?}"))?;
        let req = CreateStateRequest::new(
            ContainerStatus::created(r.clone(), None),
            env.root.join("bundle-gr"),
        )
        .map_err(|e| format!("{e:?}"))?
        .with_cgroup_scope(scope);
        let record = store.create(&req).map_err(|e| format!("create: {e:?}"))?;
        let inst = record.cgroup().ok_or("no placement")?.instance();
        let dir = scope_dir(env, &r);
        let cg = dir.join(
            CgroupName::for_instance(&r, inst)
                .map_err(|e| format!("{e:?}"))?
                .as_str(),
        );
        for d in [dir.join("fc-runtime"), cg.clone()] {
            fs::create_dir_all(&d).map_err(|e| format!("mkdir {}: {e}", d.display()))?;
        }
        let mut sleeper = Command::new("/bin/sleep")
            .arg("120")
            .stdin(Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
        let moved = fs::write(cg.join("cgroup.procs"), sleeper.id().to_string())
            .and_then(|()| fs::write(dir.join("cgroup.subtree_control"), "+pids"));
        let result = moved
            .map_err(|e| format!("prepare scope: {e}").into())
            .and_then(|()| {
                store
                    .update(&UpdateStateRequest::new(
                        ContainerStatus::running(r.clone(), None),
                        record.revision(),
                    ))
                    .map_err(|e| format!("reserve: {e:?}"))?;
                run_cli(env, &["start", r.as_str()], "start-r", true)?;
                wait_until("the orphan sleep to be stopped", || {
                    matches!(sleeper.try_wait(), Ok(Some(_)))
                })?;
                let log = env
                    .root
                    .join(format!("@supervisor-logs/{}.log", r.as_str()));
                wait_until("the recovery log", || {
                    fs::read_to_string(&log).is_ok_and(|t| t.contains(RECOVERY_LOG))
                })?;
                wait_stopped(env, &r)?;
                run_cli(env, &["delete", r.as_str()], "delete-r", true)?;
                gone(&dir)
            });
        let _ = sleeper.kill();
        let _ = sleeper.wait();
        result
    }

    /// S の下に guest-init の構成を作り、自分を `fandhe/cli` へ移して controller を有効にする。
    fn setup() -> Result<Env, Failure> {
        let uid = fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
        if uid
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|r| r.split_whitespace().nth(1))
            == Some("0")
        {
            return Err("must run as a non-root user".into());
        }
        let s = super::precondition::delegated_cgroup()?.path();
        let base = PathBuf::from("/sys/fs/cgroup").join(s.trim_start_matches('/'));
        for d in ["fandhe/cli", "fandhe/containers"] {
            fs::create_dir_all(base.join(d)).map_err(|e| format!("mkdir {d}: {e}"))?;
        }
        fs::write(
            base.join("fandhe/cli/cgroup.procs"),
            std::process::id().to_string(),
        )
        .map_err(|e| format!("move self: {e}"))?;
        let avail =
            fs::read_to_string(base.join("cgroup.controllers")).map_err(|e| e.to_string())?;
        let enable: Vec<String> = avail.split_whitespace().map(|c| format!("+{c}")).collect();
        for d in ["", "fandhe", "fandhe/containers"] {
            fs::write(
                base.join(d).join("cgroup.subtree_control"),
                enable.join(" "),
            )
            .map_err(|e| format!("enable controllers on {d:?}: {e}"))?;
        }
        let cli_src = PathBuf::from(env!("CARGO_BIN_EXE_fandhe-container"));
        let sup_src = cli_src.with_file_name("fandhe-container-supervisor");
        let work = super::scratch_root::scratch_root("fandhe-guest-scope-scratch", TIMEOUT)
            .join(format!("fandhe-guest-scope-{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        let bin = work.join("bin");
        fs::create_dir_all(&bin).map_err(|e| e.to_string())?;
        fs::set_permissions(&work, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        for (src, name) in [
            (&cli_src, "fandhe-container"),
            (&sup_src, "fandhe-container-supervisor"),
        ] {
            fs::copy(src, bin.join(name)).map_err(|e| format!("copy {}: {e}", src.display()))?;
        }
        let root = work.join("state");
        let env = Env {
            base,
            cli: bin.join("fandhe-container"),
            root,
            work,
        };
        open_store(&env.root)?;
        fs::set_permissions(&env.root, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
        Ok(env)
    }

    fn id(prefix: &str) -> Result<ContainerId, Failure> {
        ContainerId::new(prefix).map_err(|e| format!("{e:?}").into())
    }

    fn scope_dir(env: &Env, c: &ContainerId) -> PathBuf {
        env.base
            .join(format!("fandhe/containers/fc-{}", c.as_str()))
    }

    fn create(env: &Env, c: &ContainerId) -> Result<(), Failure> {
        let bundle = env.root.join(format!("bundle-{}", c.as_str()));
        make_bundle(&bundle)?;
        let b = bundle.to_string_lossy().into_owned();
        run_cli(env, &["create", "--bundle", &b, c.as_str()], "create", true).map(drop)
    }

    fn spawn_cli(env: &Env, args: &[&str], tag: &str) -> Result<Child, Failure> {
        let out =
            |s: &str| File::create(env.work.join(format!("{tag}.{s}"))).map_err(|e| e.to_string());
        let root = env.root.to_string_lossy().into_owned();
        Command::new(&env.cli)
            .args(["--guest-cgroup", "--root", &root])
            .args(args)
            .env(ROOT_ENV, &env.base)
            .env_remove("FANDHE_CONTAINER_TEST_CGROUP_SELF")
            .stdin(Stdio::null())
            .stdout(out("out")?)
            .stderr(out("err")?)
            .spawn()
            .map_err(|e| format!("spawn {tag}: {e}").into())
    }

    /// 期限つきで待ち、終了コードの成否が `ok` と合えば stderr を返す。
    fn expect_exit(env: &Env, c: &mut Child, tag: &str, ok: bool) -> Result<String, Failure> {
        let mut status = None;
        wait_until(tag, || {
            status = c.try_wait().ok().flatten();
            status.is_some()
        })
        .inspect_err(|_| {
            let _ = c.kill();
            let _ = c.wait();
        })?;
        let read =
            |s: &str| fs::read_to_string(env.work.join(format!("{tag}.{s}"))).unwrap_or_default();
        let code = status.and_then(|s| s.code());
        if (code == Some(0)) != ok {
            return Err(format!(
                "{tag}: exit {code:?} stdout={:?} stderr={:?}",
                read("out"),
                read("err")
            )
            .into());
        }
        Ok(read("err"))
    }

    fn run_cli(env: &Env, args: &[&str], tag: &str, ok: bool) -> Result<String, Failure> {
        let mut c = spawn_cli(env, args, tag)?;
        expect_exit(env, &mut c, tag, ok)
    }

    /// Stopped になるまで待ち、記録の配置のスコープを返す。
    fn wait_stopped(env: &Env, c: &ContainerId) -> Result<String, Failure> {
        let mut last = None;
        wait_until("Stopped", || {
            last = open_store(&env.root)
                .ok()
                .and_then(|s| s.get(&GetStateRequest::new(c.clone())).ok());
            last.as_ref()
                .is_some_and(|r| r.status().state() == ContainerState::Stopped)
        })?;
        let rec = last.ok_or("no record")?;
        Ok(rec
            .cgroup()
            .ok_or("no placement")?
            .scope()
            .as_str()
            .to_owned())
    }

    fn gone(dir: &Path) -> Result<(), Failure> {
        if dir.exists() {
            return Err(format!("{} remains", dir.display()).into());
        }
        Ok(())
    }

    fn wait_until(what: &str, mut cond: impl FnMut() -> bool) -> Result<(), Failure> {
        let deadline = Instant::now() + TIMEOUT;
        while !cond() {
            if Instant::now() >= deadline {
                return Err(format!("timed out after {TIMEOUT:?} waiting for {what}").into());
            }
            thread::sleep(POLL);
        }
        Ok(())
    }

    /// `config.json` と最小 rootfs（`/probe` は本試験の実行ファイル）。
    fn make_bundle(bundle: &Path) -> Result<(), Failure> {
        super::minimal_rootfs::mkdir(bundle)?;
        let ld = super::minimal_rootfs::install_binary_at(
            &bundle.join("rootfs"),
            "probe",
            &["proc", "dev", "tmp", "etc"],
        )?;
        let config = format!(
            r#"{{"ociVersion":"1.2.0","root":{{"path":"rootfs","readonly":false}},"hostname":"fandhe-gs",
"process":{{"user":{{"uid":0,"gid":0}},"args":["/probe","--container-probe"],
"env":["PATH=/","TERM=dumb","LD_LIBRARY_PATH={ld}"],"cwd":"/"}},
"linux":{{"namespaces":[{{"type":"pid"}},{{"type":"mount"}},{{"type":"uts"}},{{"type":"ipc"}},{{"type":"user"}}]}}}}"#
        );
        fs::write(bundle.join("config.json"), config).map_err(|e| e.to_string().into())
    }

    fn open_store(root: &Path) -> Result<FileStateStore, Failure> {
        let root = StateRoot::from_override(root.to_path_buf()).map_err(|e| format!("{e:?}"))?;
        FileStateStore::open(root).map_err(|e| format!("open store: {e:?}").into())
    }
}

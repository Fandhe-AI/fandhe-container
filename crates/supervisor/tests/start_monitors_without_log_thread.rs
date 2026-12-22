//! 専用のログスレッドを作れない supervisor が、成功した start の後に監視へ入り、作れるようになってから溜めた行を
//! supervisor のログへ出すことの結合試験（SUP-1・SEC-4・REPAIR-5・#5739）。出力の捕捉を始められない場合に、
//! コンテナを回収して `Stopped` を記録することも確かめる（#5763）。
//!
//! 公開 API（`run_start_until_observing`・`run_supervised`・`supervisor_log::open`）を通す。bin の start の成功には
//! 本物の launcher と委譲 cgroup が要り、既定の CI の `tests/*.rs` では作れない。bin を通す試験は
//! `supervisor_bin_real` のシナリオ Q が持つ（#5749）。
//! 上限を下げるため子プロセスの役で行う。stderr 出口はプロセス単位のため、1 つの子で役を 1 回だけ動かす。

#![cfg(target_os = "linux")]

#[path = "../../core/tests/support/nproc_limit.rs"]
mod nproc_limit;
#[path = "../../core/tests/support/reap.rs"]
mod reap;
#[path = "../../core/tests/support/scratch_root.rs"]
mod scratch_root;

use std::num::NonZeroU32;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fandhe_container_core::legacy_tiocsti::LegacyTiocsti;
use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::oci_runtime::{
    ContainerOutput, LaunchMode, LaunchSpec, LaunchedProcess, NoProcessEvidence, ProcessExit,
    ProcessLauncher, StartTimeouts, create,
};
use fandhe_container_core::traits::{
    ContainerId, CreateRequest, GetStateRequest, StartRequest, StateRecord, StateRevision,
    StateStore, TraitError,
};

use fandhe_container_supervisor::pasta_attach::PastaLogBuffer;
use fandhe_container_supervisor::restart::RestartPolicy;
use fandhe_container_supervisor::run::StopToken;
use fandhe_container_supervisor::start_entry::{
    StartDeps, run_start_until_observing, run_supervised,
};
use fandhe_container_supervisor::state::open_default_store;
use fandhe_container_supervisor::stderr_sink::{flush_stderr, install_stderr_writer};
use fandhe_container_supervisor::supervisor_log;

/// 子の役を選ぶ環境変数。値が [`WITH_OUTPUT`] なら、コンテナに出力を持たせる（捕捉を始められず監視に入らない）。
const ROLE_ENV: &str = "FANDHE_TEST_5739_ROLE";
const WITH_OUTPUT: &str = "with-output";

/// supervisor のログファイル。
#[derive(Clone)]
struct Log(PathBuf);

impl Log {
    fn read(&self) -> String {
        std::fs::read_to_string(&self.0).expect("read the supervisor log")
    }
}

/// 実行ごとに変わる経過時間（`_us":` の後の数字）を除いた行。
fn without_elapsed(line: &str) -> String {
    let mut parts = line.split("_us\":");
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        out.push_str("_us\":");
        out.push_str(part.trim_start_matches(|c: char| c.is_ascii_digit()));
    }
    out
}

/// 上限を戻す子。上限を下げる前に起動し、標準入力を閉じると元の値へ戻す。
fn spawn_restorer() -> Child {
    let limits = std::fs::read_to_string("/proc/self/limits").expect("limits");
    let soft = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max processes"))
        .and_then(|l| l.split_whitespace().next())
        .expect("Max processes");
    Command::new("sh")
        .args(["-c", r#"read _; exec prlimit --pid "$0" "--nproc=$1:""#])
        .args([&std::process::id().to_string(), soft])
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn the restorer")
}

/// 最初の監視の待ちで上限を戻し、溜めた行がログへ出てから終了を返すコンテナ。
struct Proc {
    output: Mutex<Option<ContainerOutput>>,
    log: Log,
    restorer: Mutex<Option<Child>>,
    until: Instant,
}

impl LaunchedProcess for Proc {
    fn pid(&self) -> NonZeroU32 {
        NonZeroU32::new(4242).unwrap()
    }
    fn wait(&self, timeout: Duration) -> Result<Option<ProcessExit>, TraitError> {
        if let Some(mut child) = self.restorer.lock().unwrap().take() {
            nproc_limit::assert_no_new_thread();
            assert!(self.log.read().is_empty());
            println!("\nresult monitoring");
            drop(child.stdin.take());
            let status = reap::wait_within(&mut child, Duration::from_secs(10));
            if status.is_err() {
                reap::reap_or_report(&mut child, reap::reap_within());
            }
            assert!(status.expect("restorer").success());
        }
        if self.log.read().is_empty() && Instant::now() < self.until {
            std::thread::sleep(timeout.min(Duration::from_millis(10)));
            return Ok(None);
        }
        Ok(Some(ProcessExit::Exited(0)))
    }
    fn take_output(&self) -> Option<ContainerOutput> {
        self.output.lock().unwrap().take()
    }
    fn terminate(&self, _timeout: Duration) -> Result<(), TraitError> {
        nproc_limit::assert_no_new_thread();
        println!("\nresult terminate");
        Ok(())
    }
}

struct Launcher(Log);

impl ProcessLauncher for Launcher {
    fn launch_mode(&self) -> LaunchMode {
        LaunchMode::CallerBounded
    }
    fn launch(
        &self,
        _spec: &LaunchSpec,
        _timeout: Duration,
    ) -> Result<Box<dyn LaunchedProcess>, TraitError> {
        let with_output = std::env::var(ROLE_ENV).is_ok_and(|v| v == WITH_OUTPUT);
        let output = with_output.then(|| ContainerOutput {
            stdout: Some(Box::new(std::io::empty())),
            stderr: None,
        });
        // 捕捉を始められない役では、記録が終わるまで上限を戻さない。
        let restorer = output.is_none().then(spawn_restorer);
        // 中の `prlimit` の待ちは、親の `output_within` の期限で切る（`nproc_limit` の決まり）。
        nproc_limit::lower_own_nproc();
        Ok(Box::new(Proc {
            output: Mutex::new(output),
            log: self.0.clone(),
            restorer: Mutex::new(restorer),
            until: Instant::now() + Duration::from_secs(10),
        }))
    }
    fn confirm_no_process(&self, _id: &ContainerId, _timeout: Duration) -> Result<(), TraitError> {
        Ok(())
    }
}

struct Deps {
    log: Log,
    buffer: Arc<PastaLogBuffer>,
}

impl StartDeps for Deps {
    fn check_launcher_available(&self) -> Result<(), TraitError> {
        Ok(())
    }
    fn prepare_cgroup(
        &mut self,
        _store: &dyn StateStore,
        _observed: &StateRecord,
    ) -> Result<Option<StateRevision>, TraitError> {
        Ok(None)
    }
    fn build_audit_sink(&mut self) -> Result<(), TraitError> {
        Ok(())
    }
    fn build_launcher(&mut self) -> Result<Arc<dyn ProcessLauncher>, TraitError> {
        Ok(Arc::new(Launcher(self.log.clone())))
    }
    fn recover_interrupted(
        &mut self,
        _store: &dyn StateStore,
        _id: &ContainerId,
        _timeouts: &StartTimeouts,
    ) -> Result<NoProcessEvidence, TraitError> {
        Ok(NoProcessEvidence::Unreported)
    }
    fn release_cgroup(&mut self) -> Result<(), TraitError> {
        Ok(())
    }
    fn flush_deferred_logs(&self) {
        self.buffer.flush();
    }
}

/// 子の役。環境変数が無い通常の実行では何もしない。
#[test]
fn sup1_5739_monitor_without_a_log_thread_role() {
    use std::os::unix::fs::PermissionsExt as _;
    if std::env::var_os(ROLE_ENV).is_none() {
        return;
    }
    let scratch = scratch_root::ScratchDir::new("fandhe-sup-5739", Duration::from_secs(10));
    let private = std::fs::Permissions::from_mode(0o700);
    let (bundle, root) = (scratch.path().join("bundle"), scratch.path().join("state"));
    std::fs::create_dir_all(bundle.join("rootfs")).unwrap();
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, private).unwrap();
    std::fs::write(
        bundle.join("config.json"),
        br#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},
"process":{"user":{"uid":0,"gid":0},"args":["/bin/true"],"cwd":"/"},
"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#,
    )
    .unwrap();
    let store = open_default_store(Some(root.clone())).unwrap();
    let id = ContainerId::new("c-5739").unwrap();
    let req = CreateRequest::new(id.clone(), bundle).unwrap();
    create(store.as_ref(), &OpRecorder::new(), &req).unwrap();

    let writer = supervisor_log::open(&root, &id).expect("open the supervisor log");
    install_stderr_writer(Box::new(writer)).expect("install");
    let log = Log(supervisor_log::log_dir(&root).join("c-5739.log"));
    let buffer = Arc::new(PastaLogBuffer::new());
    for line in ["audit 1\n", "audit 2\n"] {
        buffer.push(line.to_owned());
    }
    let timeouts = StartTimeouts::new(
        Duration::from_millis(100),
        Duration::from_secs(5),
        Duration::from_millis(500),
    )
    .unwrap();
    let mut out = Vec::new();
    let running = run_start_until_observing(
        Box::new(Deps {
            log: log.clone(),
            buffer,
        }),
        &store,
        &Arc::new(OpRecorder::new()),
        &StartRequest::new(id.clone()),
        &timeouts,
        None,
        &mut out,
        || LegacyTiocsti::Disabled,
    )
    .unwrap_or_else(|_| panic!("start: {}", String::from_utf8_lossy(&out)));
    print!("\nresult report {}", String::from_utf8(out).unwrap());
    let code = run_supervised(
        Arc::clone(&store),
        id.clone(),
        running,
        RestartPolicy::No,
        &timeouts,
        &StopToken::new(),
    );
    let _ = flush_stderr(Duration::from_secs(5));
    println!("result exit {code}");
    let record = store.get(&GetStateRequest::new(id)).expect("get");
    let (state, pid) = (
        record.status().state(),
        record.supervision().supervisor_pid(),
    );
    println!("result state {state:?} supervisor_pid={pid:?}");
    // 監視に入る前に溜めたのは 3 行。続く監視の行は待ちの回数で数が変わる。
    for line in log.read().lines().take(3) {
        println!("result log {}", without_elapsed(line));
    }
}

/// 子の役を走らせ、`result ` で始まる行を `expected` と照合する。
fn assert_role(case: &str, role: &str, expected: &[&str]) {
    if nproc_limit::skip_if_exempt(case) {
        return;
    }
    nproc_limit::require_prlimit();
    let mut cmd = Command::new(std::env::current_exe().expect("current_exe"));
    cmd.args(["--exact", "--nocapture"])
        .arg("sup1_5739_monitor_without_a_log_thread_role")
        .env(ROLE_ENV, role);
    let out = reap::output_within(&mut cmd, Duration::from_secs(60)).expect("run the role");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let lines: Vec<&str> = stdout
        .lines()
        .filter(|l| l.starts_with("result "))
        .collect();
    assert_eq!(lines, expected, "{}: {stdout}{stderr}", out.status);
    assert!(out.status.success(), "{}: {stdout}{stderr}", out.status);
}

/// SUP-1・SEC-4・REPAIR-5・#5739: 専用のログスレッドを作れなくても、成功した start は `FCSUP1 OK` を返して監視へ入る。
/// 監視中に作れるようになったら、溜めた行を先頭に、元の順で supervisor のログへ出す。
#[test]
fn sup1_sec4_5739_start_monitors_without_a_log_thread_and_writes_later() {
    assert_role(
        "sup1_sec4_5739_start_monitors_without_a_log_thread_and_writes_later",
        "1",
        &[
            "result report FCSUP1 OK 4242",
            "result monitoring",
            "result exit 0",
            "result state Stopped supervisor_pid=None",
            "result log stderr audit 1",
            "result log stderr audit 2",
            concat!(
                r#"result log stderr {"component":"supervisor","event":"start_metrics","ops":["#,
                r#"{"op":"start","success":1,"failure":0,"p95_us":,"max_us":},"#,
                r#"{"op":"supervisor.start","success":1,"failure":0,"p95_us":,"max_us":}],"dropped_records":0}"#,
            ),
        ],
    );
}

/// SUP-1・SEC-4・CORE-1・REPAIR-5・#5763: `FCSUP1 OK` の後に、上限のせいで出力の捕捉を始められなければ、
/// スレッドを作らずにコンテナを 1 回で回収し、`Stopped` を記録して非 0 で終わる。
#[test]
fn sup1_core1_5763_start_reclaims_the_container_when_capture_cannot_start() {
    assert_role(
        "sup1_core1_5763_start_reclaims_the_container_when_capture_cannot_start",
        WITH_OUTPUT,
        &[
            "result report FCSUP1 OK 4242",
            "result terminate",
            "result exit 1",
            "result state Stopped supervisor_pid=None",
        ],
    );
}

//! 専用のログスレッドを作れない supervisor が、成功した start の後に監視へ入り、作れるようになってから溜めた行を
//! 出すことの試験（SUP-1・SEC-4・REPAIR-5・#5739）。上限を下げるため、子プロセスの役で行う。

use std::io::Write;
use std::num::NonZeroU32;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fandhe_container_core::legacy_tiocsti::LegacyTiocsti;
use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::oci_runtime::{
    LaunchMode, LaunchSpec, LaunchedProcess, NoProcessEvidence, ProcessExit, ProcessLauncher,
    StartTimeouts, create,
};
use fandhe_container_core::traits::{
    ContainerId, CreateRequest, ErrorCode, StartRequest, StateRecord, StateRevision, StateStore,
    TraitError,
};

use crate::pasta_attach::PastaLogBuffer;
use crate::restart::RestartPolicy;
use crate::run::StopToken;
use crate::start_entry::{StartDeps, run_start_until_observing, run_supervised};

const ROLE_ENV: &str = "FANDHE_TEST_5739_ROLE";

/// 書かれた内容。専用スレッド以外が書いたら、止まる書き手で監視に入れない形なので、役を失敗で終える。
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if std::thread::current().name() != Some("supervisor-stderr") {
            println!("\nresult the caller wrote the log directly");
            std::process::exit(3);
        }
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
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
            crate::nproc_limit::assert_no_new_thread();
            assert!(self.log.0.lock().unwrap().is_empty());
            println!("\nresult monitoring");
            drop(child.stdin.take());
            assert!(child.wait().expect("restorer").success());
        }
        if self.log.0.lock().unwrap().is_empty() && Instant::now() < self.until {
            std::thread::sleep(timeout.min(Duration::from_millis(10)));
            return Ok(None);
        }
        Ok(Some(ProcessExit::Exited(0)))
    }
    fn terminate(&self, _timeout: Duration) -> Result<(), TraitError> {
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
        let restorer = spawn_restorer();
        crate::nproc_limit::lower_own_nproc();
        Ok(Box::new(Proc {
            log: self.0.clone(),
            restorer: Mutex::new(Some(restorer)),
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
    let scratch = crate::scratch_root::ScratchDir::new("fandhe-sup-5739", Duration::from_secs(10));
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
    let store = crate::state::open_default_store(Some(root)).unwrap();
    let id = ContainerId::new("c-5739").unwrap();
    let req = CreateRequest::new(id.clone(), bundle).unwrap();
    create(store.as_ref(), &OpRecorder::new(), &req).unwrap();

    let log = Log::default();
    crate::stderr_sink::install_stderr_writer(Box::new(log.clone())).expect("install");
    let buffer = Arc::new(PastaLogBuffer::new());
    for line in ["audit 1\n", "audit 2\n"] {
        buffer.push_audit_failure(line.to_owned(), Some(ErrorCode::Internal), None);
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
    assert_eq!(out, b"FCSUP1 OK 4242\n");
    let code = run_supervised(
        store,
        id,
        running,
        RestartPolicy::No,
        &timeouts,
        &StopToken::new(),
    );
    let _ = crate::stderr_sink::flush_stderr(Duration::from_secs(5));
    let logged = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    println!("result exit {code}");
    for line in logged.lines().take(2) {
        println!("result log {line}");
    }
    println!("result more={}", logged.lines().count() > 2);
}

/// SUP-1・SEC-4・REPAIR-5・#5739: 専用のログスレッドを作れなくても、成功した start は呼び出し元でログを書かずに監視へ入る。
/// 監視中に作れるようになったら、溜めた監査の記録失敗の行を先頭に、元の順で出す。
#[test]
fn sup1_sec4_5739_start_monitors_without_a_log_thread_and_writes_later() {
    if crate::nproc_limit::skip_if_exempt(
        "sup1_sec4_5739_start_monitors_without_a_log_thread_and_writes_later",
    ) {
        return;
    }
    crate::nproc_limit::require_prlimit();
    let mut cmd = Command::new(std::env::current_exe().expect("current_exe"));
    cmd.args(["--exact", "--nocapture"])
        .arg("held_log_tests::sup1_5739_monitor_without_a_log_thread_role")
        .env(ROLE_ENV, "1");
    let out = crate::reap::output_within(&mut cmd, Duration::from_secs(60)).expect("run the role");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let lines: Vec<&str> = stdout
        .lines()
        .filter(|l| l.starts_with("result "))
        .collect();
    assert_eq!(
        lines,
        [
            "result monitoring",
            "result exit 0",
            "result log audit 1",
            "result log audit 2",
            "result more=true",
        ],
        "{}: {stdout}{stderr}",
        out.status
    );
    assert!(out.status.success(), "{}: {stdout}{stderr}", out.status);
}

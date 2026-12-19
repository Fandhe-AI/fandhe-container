//! launcher が launch の中で足した計測（CDI の hook の `pre_pivot_hook`）が、start と再 launch の構造化ログへ出る結線の
//! 結合試験（REPAIR-4・GPU-2・SUP-3・#5573）。
//!
//! 共有の stderr の出口はプロセス単位のグローバル状態のため、この試験バイナリには `#[test]` を 1 本だけ置く。
//! 本番の launcher と hook での照合は `supervisor_bin_real` のシナリオ M が受け持つ。
#![cfg(target_os = "linux")]

#[path = "../../core/tests/support/scratch_root.rs"]
mod scratch_root;

use std::io::Write;
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_container_core::observability::{OpName, OpOutcome, OpRecorder};
use fandhe_container_core::oci_runtime::{
    LaunchMode, LaunchSpec, LaunchedProcess, ProcessExit, ProcessLauncher, StartTimeouts, create,
};
use fandhe_container_core::traits::{
    ContainerId, CreateRequest, ErrorCode, StartRequest, StateRecord, StateRevision, StateStore,
    TraitError,
};
use fandhe_container_supervisor::start_entry::{StartDeps, run_start};
use fandhe_container_supervisor::state::open_default_store;
use fandhe_container_supervisor::stderr_sink::{flush_stderr, install_stderr_writer};

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct FakeProcess;

impl LaunchedProcess for FakeProcess {
    fn pid(&self) -> NonZeroU32 {
        NonZeroU32::new(4242).unwrap()
    }
    fn wait(&self, _timeout: Duration) -> Result<Option<ProcessExit>, TraitError> {
        Ok(None)
    }
    fn terminate(&self, _timeout: Duration) -> Result<(), TraitError> {
        Ok(())
    }
}

/// 次の launch の hook の結果。`None` は hook なし。失敗は launch も失敗させる。
type Hook = Arc<Mutex<Option<OpOutcome>>>;

struct FakeLauncher(Hook, Arc<OpRecorder>);

impl ProcessLauncher for FakeLauncher {
    fn launch_mode(&self) -> LaunchMode {
        LaunchMode::SelfBounded
    }
    fn launch(
        &self,
        _spec: &LaunchSpec,
        _timeout: Duration,
    ) -> Result<Box<dyn LaunchedProcess>, TraitError> {
        let hook = *self.0.lock().unwrap();
        if let Some(outcome) = hook {
            let op = OpName::new("pre_pivot_hook").unwrap();
            let latency = Duration::from_micros(5);
            self.1.record(&op, outcome, latency).unwrap();
        }
        if hook == Some(OpOutcome::Failure) {
            return Err(TraitError::new(ErrorCode::Internal, "the hook failed"));
        }
        Ok(Box::new(FakeProcess))
    }
    fn confirm_no_process(&self, _id: &ContainerId, _timeout: Duration) -> Result<(), TraitError> {
        Ok(())
    }
}

/// 入口が `use_recorder` で渡した記録器を launcher へ渡す。
struct FakeDeps(Hook, Option<Arc<OpRecorder>>);

impl StartDeps for FakeDeps {
    fn use_recorder(&mut self, recorder: &Arc<OpRecorder>) {
        self.1 = Some(Arc::clone(recorder));
    }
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
        let recorder = self.1.clone().expect("use_recorder comes first");
        Ok(Arc::new(FakeLauncher(Arc::clone(&self.0), recorder)))
    }
    fn release_cgroup(&mut self) -> Result<(), TraitError> {
        Ok(())
    }
}

/// REPAIR-4・GPU-2・SUP-3・#5573: start の分は `start_metrics` に、再 launch の分は launch の成否を問わず `restart_metrics` に
/// 累積で 1 行ずつ出る。計測を足さなかった再 launch では出ない。
#[test]
fn repair4_5573_launch_metrics_are_logged_for_start_and_relaunch() {
    let scratch = scratch_root::ScratchDir::new("fc-sup-remetrics", Duration::from_secs(10));
    let base = scratch.path();
    let (bundle, state) = (base.join("bundle"), base.join("state"));
    std::fs::create_dir_all(bundle.join("rootfs")).unwrap();
    std::fs::write(
        bundle.join("config.json"),
        br#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},
"process":{"user":{"uid":0,"gid":0},"args":["/bin/echo","it"],"cwd":"/"},
"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#,
    )
    .unwrap();
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = open_default_store(Some(state)).unwrap();
    let id = ContainerId::new("c1").unwrap();
    let req = CreateRequest::new(id.clone(), bundle).unwrap();
    create(store.as_ref(), &OpRecorder::new(), &req).unwrap();

    let buf = SharedBuf::default();
    install_stderr_writer(Box::new(buf.clone())).expect("install before first use");
    // 計測の行の event と、その中の hook の件数。
    let lines = || -> Vec<String> {
        let _ = flush_stderr(Duration::from_secs(5));
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let parse = |l: &str| {
            let (_, event) = l.split_once(r#""event":""#)?;
            let (event, ops) = event.split_once(r#"_metrics","ops":["#)?;
            let (_, hook) = ops.split_once(r#"{"op":"pre_pivot_hook","#)?;
            Some(format!("{event} {}", hook.split_once('}')?.0))
        };
        text.lines().filter_map(parse).collect()
    };

    let row = |event: &str, success: u32, failure: u32| {
        format!(r#"{event} "success":{success},"failure":{failure},"p95_us":5,"max_us":5"#)
    };

    let hook: Hook = Arc::new(Mutex::new(Some(OpOutcome::Success)));
    let second = Duration::from_secs(1);
    let mut out = Vec::new();
    let running = run_start(
        Box::new(FakeDeps(Arc::clone(&hook), None)),
        &store,
        &Arc::new(OpRecorder::new()),
        &StartRequest::new(id),
        &StartTimeouts::new(second, second, second).unwrap(),
        &mut out,
    )
    .unwrap_or_else(|code| panic!("start failed: {code} {}", String::from_utf8_lossy(&out)));
    assert_eq!(lines(), [row("start", 1, 0)]);

    let relaunch = |next: Option<OpOutcome>| {
        *hook.lock().unwrap() = next;
        running.relauncher.relaunch(second).map(|p| p.pid().get())
    };
    assert_eq!(relaunch(Some(OpOutcome::Success)).unwrap(), 4242);
    assert_eq!(lines(), [row("start", 1, 0), row("restart", 2, 0)]);
    assert_eq!(
        relaunch(Some(OpOutcome::Failure)).unwrap_err().code(),
        ErrorCode::Internal
    );
    let all = [
        row("start", 1, 0),
        row("restart", 2, 0),
        row("restart", 2, 1),
    ];
    assert_eq!(lines(), all);
    assert_eq!(relaunch(None).unwrap(), 4242);
    assert_eq!(lines(), all);
}

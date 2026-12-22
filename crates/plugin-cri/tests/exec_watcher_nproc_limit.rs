//! 終了を待つスレッドや tty の橋渡しのスレッドを作れない exec が、コマンドを動かさずに失敗することの結合試験
//! （CRI-6・CRI-5・REPAIR-5・#5743・#5752）。
//!
//! 公開 API（`SupervisorExecLauncher`・`ShimExecLauncher` の `launch`）を通す。bin を通す exec の成功には本物の
//! supervisor と委譲 cgroup が要り、既定の CI の `tests/*.rs` では作れない。
//! 上限を下げた後は fork できないので、helper の役は先に起動しておき、起動口がそれを渡す。helper の役は stdio を
//! 受け取ると、本物と同じくコマンドを動かしてから `Started`（tty なら `PtyMaster` も）を返す。コマンドは印のファイルを作る。

#![cfg(target_os = "linux")]

#[path = "../../core/tests/support/nproc_limit.rs"]
mod nproc_limit;
#[path = "../../core/tests/support/reap.rs"]
mod reap;
#[path = "../../core/tests/support/scratch_root.rs"]
mod scratch_root;

use std::fs::File;
use std::future::poll_fn;
use std::io::Read as _;
use std::num::NonZeroU32;
use std::os::fd::AsFd as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fandhe_container_core::exec::ExecCgroupName;
use fandhe_container_core::state_store::{FileStateStore, StateRoot};
use fandhe_container_core::traits::{
    ContainerId, ContainerStatus, CreateStateRequest, StateStore, UpdateStateRequest,
};
use fandhe_container_cri::error::CriError;
use fandhe_container_cri::shim_v2::exec::{PROCESS_TYPE_URL, parse_process_spec};
use fandhe_container_cri::shim_v2::{Any, ExecId, TaskExecLauncher as _};
use fandhe_container_cri::streaming::exec::{ExecLaunch, ExecSession, ExecStreamLauncher as _};
use fandhe_container_plugin_cri::streaming::exec_launcher::{
    HelperCapabilities, HelperSpawner, SpawnedHelper, SupervisorExecLauncher, spawn_helper_command,
};
use fandhe_container_plugin_cri::task_exec::{CgroupExtinctionProbe, ShimExecLauncher};
use fandhe_container_plugin_cri::telemetry::LineSink;
use fandhe_container_supervisor::stream_exec::channel::{
    recv_stdio_handover, send_pty_master, send_started,
};
use fandhe_container_supervisor::stream_exec::helper::StreamExecArgs;
use fandhe_container_supervisor::stream_exec::wire::StdioMask;
use tokio::io::{AsyncRead as _, AsyncWrite as _, ReadBuf};

/// 呼び出し元の役が通す経路（`streaming` / `tty` / `shim`）。helper の役は `tty` のときだけ見る。
const ROUTE_ENV: &str = "FANDHE_TEST_5743_ROUTE";
/// 呼び出し元の役が上限を下げる時点（`launch` = 起動の前、`spawn` = helper を渡す時。ほかは下げない）。
const LIMIT_ENV: &str = "FANDHE_TEST_5743_LIMIT";
/// helper の役のコマンドが作る印のパス。
const MARKER_ENV: &str = "FANDHE_TEST_5743_MARKER";

const WAIT: Duration = Duration::from_secs(20);

const WATCHER_ERROR: &str = "Unavailable: failed to start the exec watcher";

/// 先に起動した helper の役を 1 回だけ渡す起動口。
struct Prestarted(Mutex<Option<SpawnedHelper>>);

impl HelperSpawner for Prestarted {
    fn spawn(&self, _args: &StreamExecArgs) -> Result<SpawnedHelper, CriError> {
        limit_if_requested("spawn");
        Ok(self.0.lock().unwrap().take().expect("spawned once"))
    }
    fn capabilities(&self) -> HelperCapabilities {
        HelperCapabilities { tty: true }
    }
}

fn role(name: &str) -> Command {
    let mut cmd = Command::new(std::env::current_exe().expect("current_exe"));
    cmd.args(["--exact", "--nocapture", name]);
    cmd
}

/// helper の役。stdio を受け取らずに channel が閉じたら、コマンドを動かさずに終わる。
#[test]
fn cri6_5743_helper_role() {
    let Some(marker) = std::env::var_os(MARKER_ENV) else {
        return;
    };
    let fd = std::io::stdin().as_fd().try_clone_to_owned().unwrap();
    let mut channel = UnixStream::from(fd);
    let until = Instant::now() + WAIT;
    let mask = StdioMask::from_presence(false, false, false);
    if recv_stdio_handover(&channel, mask, until).is_err() {
        return;
    }
    let ran = reap::run_within(Command::new("touch").arg(marker), WAIT);
    assert!(ran.expect("run the command").success());
    let cgroup = ExecCgroupName::new("exec-4242-0").unwrap();
    send_started(&channel, &cgroup, until).expect("started");
    let master = (std::env::var(ROUTE_ENV).as_deref() == Ok("tty")).then(|| {
        let ptmx = File::options().read(true).write(true).open("/dev/ptmx");
        ptmx.expect("open /dev/ptmx")
    });
    if let Some(master) = &master {
        send_pty_master(&channel, master.as_fd(), until).expect("pty");
    }
    // 呼び出し元が channel を閉じるか、この役を kill するまで待つ。
    channel.set_read_timeout(Some(WAIT)).unwrap();
    let _ = channel.read(&mut [0u8; 1]);
}

fn running_container(dir: &Path) -> (PathBuf, Arc<dyn StateStore>, Option<u64>) {
    let (root, bundle) = (dir.join("state"), dir.join("bundle"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    std::fs::create_dir_all(bundle.join("rootfs")).unwrap();
    std::fs::write(bundle.join("config.json"), "{}").unwrap();
    let store = FileStateStore::open(StateRoot::from_override(root.clone()).unwrap()).unwrap();
    let id = ContainerId::new("c-5743").unwrap();
    let req = CreateStateRequest::new(ContainerStatus::created(id.clone(), None), bundle).unwrap();
    let created = store.create(&req).unwrap();
    let running = ContainerStatus::running(id, NonZeroU32::new(std::process::id()));
    store
        .update(&UpdateStateRequest::new(running, created.revision()))
        .unwrap();
    let instance = created.instance().map(|i| i.value());
    (root, Arc::new(store), instance)
}

fn limit_if_requested(point: &str) {
    if std::env::var(LIMIT_ENV).as_deref() == Ok(point) {
        nproc_limit::lower_own_nproc();
    }
}

/// 起動の結果を、CRI のクライアントが受け取る gRPC の code と文言で出す。
fn report<T>(result: Result<T, CriError>) {
    match result {
        Ok(_) => println!("\nresult launched"),
        Err(e) => {
            let status = tonic::Status::from(e);
            println!("\nresult {:?}: {}", status.code(), status.message());
        }
    }
}

/// 端末へ 1 行書き、端末のエコーを読み返す（橋渡しの両方向が動くことの確かめ）。
async fn echo_through(session: &mut ExecSession) -> String {
    let (stdin, stdout) = (&mut session.stdin, &mut session.stdout);
    let (stdin, stdout) = (stdin.as_mut().unwrap(), stdout.as_mut().unwrap());
    let sent = poll_fn(|cx| Pin::new(&mut *stdin).poll_write(cx, b"ping\n")).await;
    assert_eq!(sent.expect("write"), 5);
    let mut got = String::new();
    while !got.ends_with('\n') {
        let mut bytes = [0u8; 64];
        let mut buf = ReadBuf::new(&mut bytes);
        let read = poll_fn(|cx| Pin::new(&mut *stdout).poll_read(cx, &mut buf)).await;
        read.expect("read");
        assert!(!buf.filled().is_empty(), "the pty closed: {got:?}");
        got.push_str(std::str::from_utf8(buf.filled()).expect("utf-8"));
    }
    got
}

/// CRI の Exec・ExecSync の経路。
fn launch_streaming(
    tty: bool,
    root: PathBuf,
    store: Arc<dyn StateStore>,
    instance: Option<u64>,
    spawner: Arc<Prestarted>,
    log: &Path,
) {
    let sink = LineSink::spawn(Box::new(std::fs::File::create(log).unwrap()), 16);
    let launcher =
        SupervisorExecLauncher::new(root, store, spawner).with_diagnostic_sink(sink.clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // blocking 用のスレッドを先に 1 本作る（上限の下では `launch` の `spawn_blocking` がそれを使い回す）。
        tokio::task::spawn_blocking(|| limit_if_requested("launch"))
            .await
            .unwrap();
        let launch = launcher.launch(ExecLaunch {
            container_id: "c-5743".to_string(),
            cmd: vec!["/bin/true".to_string()],
            tty,
            stdin: tty,
            stdout: tty,
            stderr: false,
            instance,
        });
        let mut launched = tokio::time::timeout(WAIT, launch).await.expect("launch");
        if let (true, Ok(session)) = (tty, &mut launched) {
            let echo = tokio::time::timeout(WAIT, echo_through(session)).await;
            println!("\nresult echo {:?}", echo.expect("echo"));
        }
        report(launched);
    });
    sink.wait_idle(WAIT);
    for line in std::fs::read_to_string(log).unwrap().lines() {
        println!("result log {line}");
    }
}

/// shim v2 の Exec の経路。
fn launch_shim(
    root: PathBuf,
    store: Arc<dyn StateStore>,
    instance: Option<u64>,
    spawner: Arc<Prestarted>,
) {
    let launcher = ShimExecLauncher::new(root, store, spawner, Arc::new(CgroupExtinctionProbe));
    let spec = parse_process_spec(&Any {
        type_url: PROCESS_TYPE_URL.into(),
        value: br#"{"cwd":"/","args":["/bin/true"]}"#.to_vec(),
    })
    .unwrap();
    let (id, exec) = (
        ContainerId::new("c-5743").unwrap(),
        ExecId::new("e1").unwrap(),
    );
    limit_if_requested("launch");
    report(launcher.launch(&id, &exec, &spec, instance));
    launcher.shutdown_all();
}

/// 呼び出し元の役。環境変数が無い通常の実行では何もしない。
#[test]
fn cri6_5743_caller_role() {
    let Ok(route) = std::env::var(ROUTE_ENV) else {
        return;
    };
    let scratch = scratch_root::ScratchDir::new("fandhe-cri-5743", Duration::from_secs(10));
    let marker = scratch.path().join("command-ran");
    let (root, store, instance) = running_container(scratch.path());
    let mut helper = spawn_helper_command(role_helper(&route, &marker))
        .unwrap_or_else(|e| panic!("helper: {e:?}"));
    helper.diagnostics = None;
    let spawner = Arc::new(Prestarted(Mutex::new(Some(helper))));
    if route == "shim" {
        launch_shim(root, store, instance, Arc::clone(&spawner));
    } else {
        let log = scratch.path().join("log");
        launch_streaming(
            route == "tty",
            root,
            store,
            instance,
            Arc::clone(&spawner),
            &log,
        );
    }
    // 渡されなかった helper は channel を閉じて終わらせる。終わった後なら、印は後から増えない。
    let unused = spawner.0.lock().unwrap().take();
    println!("result helper_used={}", unused.is_none());
    if let Some(SpawnedHelper {
        mut child, channel, ..
    }) = unused
    {
        drop(channel);
        let ended = reap::wait_within(&mut child, WAIT);
        if ended.is_err() {
            reap::reap_or_report(&mut child, reap::reap_within());
        }
        assert!(ended.expect("helper").success());
    }
    println!("result command_ran={}", marker.exists());
}

fn role_helper(route: &str, marker: &Path) -> Command {
    let mut cmd = role("cri6_5743_helper_role");
    cmd.env(ROUTE_ENV, route).env(MARKER_ENV, marker);
    cmd
}

/// 呼び出し元の役を期限つきで動かし、`result ` の行を返す。
fn run_caller(route: &str, limit: &str) -> Vec<String> {
    let mut cmd = role("cri6_5743_caller_role");
    cmd.env(ROUTE_ENV, route).env(LIMIT_ENV, limit);
    let out = reap::output_within(&mut cmd, Duration::from_secs(60)).expect("run the role");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{}: {stdout}{stderr}", out.status);
    stdout
        .lines()
        .filter_map(|l| l.strip_prefix("result "))
        .map(str::to_owned)
        .collect()
}

/// CRI-6・CRI-5: 上限が無ければ、両方の経路でコマンドが動いて印が残る（下の 2 つの試験の印が効くことの対照）。
#[test]
fn cri6_cri5_5743_exec_runs_the_command_without_a_limit() {
    for route in ["streaming", "shim"] {
        assert_eq!(
            run_caller(route, "none"),
            ["launched", "helper_used=true", "command_ran=true"],
            "{route}"
        );
    }
}

/// 上限の下の exec が、helper を使わず、コマンドを動かさずに `error` を返すことを照合する。`logs` は経路が出すログ。
fn assert_fails_before_the_command(test: &str, route: &str, error: &str, logs: &[&str]) {
    if nproc_limit::skip_if_exempt(test) {
        return;
    }
    nproc_limit::require_prlimit();
    let mut want = vec![error];
    want.extend(logs);
    want.extend(["helper_used=false", "command_ran=false"]);
    assert_eq!(run_caller(route, "launch"), want);
}

/// CRI-6・REPAIR-5・#5743: 終了を待つスレッドを作れない CRI の Exec は、コマンドを動かさずに失敗する。
#[test]
fn cri6_5743_streaming_exec_fails_before_the_command_at_the_process_limit() {
    assert_fails_before_the_command(
        "cri6_5743_streaming_exec_fails_before_the_command_at_the_process_limit",
        "streaming",
        WATCHER_ERROR,
        &[r#"log {"event":"cri_exec_launch_failed","stage":"watcher","code":"UNAVAILABLE"}"#],
    );
}

/// CRI-5・REPAIR-5・#5743: 終了を待つスレッドを作れない shim v2 の Exec は、コマンドを動かさずに失敗する。
#[test]
fn cri5_5743_shim_exec_fails_before_the_command_at_the_process_limit() {
    assert_fails_before_the_command(
        "cri5_5743_shim_exec_fails_before_the_command_at_the_process_limit",
        "shim",
        WATCHER_ERROR,
        &[],
    );
}

/// CRI-6・REPAIR-5・#5752: tty の橋渡しのスレッドを作れない CRI の Exec は、コマンドを動かさずに失敗する。
#[test]
fn cri6_5752_tty_exec_fails_before_the_command_at_the_process_limit() {
    assert_fails_before_the_command(
        "cri6_5752_tty_exec_fails_before_the_command_at_the_process_limit",
        "tty",
        "Unavailable: failed to start the exec pty bridge",
        &[r#"log {"event":"cri_exec_launch_failed","stage":"stdio_bridge","code":"UNAVAILABLE"}"#],
    );
}

/// CRI-6・REPAIR-5・#5752: helper の起動の時点で上限に達しても、動き始めた tty の Exec は失敗せず、端末の入出力が通る。
#[test]
fn cri6_5752_tty_exec_needs_no_thread_after_the_helper_starts() {
    if nproc_limit::skip_if_exempt("cri6_5752_tty_exec_needs_no_thread_after_the_helper_starts") {
        return;
    }
    nproc_limit::require_prlimit();
    let want = [
        r#"echo "ping\r\n""#,
        "launched",
        "helper_used=true",
        "command_ran=true",
    ];
    assert_eq!(run_caller("tty", "spawn"), want);
}

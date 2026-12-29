//! `stop`・`kill` の本番 signaler（supervisor の制御チャネル経由）の結合試験（CLI-1・#1902・SEC-1・ERR-2・SUP-1・SUP-9・SUP-3・#2059・#2162・#2440）。
//!
//! stop の猶予（猶予内に止まる・SIGKILL で止まる・止まらない）もここで照合する（#1545）。
//! 本番入口 `commands::run_to` から、フェイクの supervisor（`ControlServer` と模擬の起動ハンドル）の UDS までを
//! 実際に通し、終了コードと stderr の JSON を具体値で照合する。root・実コンテナは不要で既定のテスト集合で動く。
//! 別 uid の接続元の拒否は第 2 の uid が要るため、supervisor 側の `sec1_peer_with_other_uid_is_disconnected_without_a_byte`
//! と `peer_allowed` の単体テストが担う。期限切れ（TIMEOUT）は 5 秒の既定期限を避け、cli の単体テスト
//! （`err2_stop_with_silent_supervisor_times_out`）が担う。状態ディレクトリが 0700 でない場合は core の `get` が
//! 先に拒否するため（PERMISSION_DENIED）、`ControlSignaler` 側の同検証は supervisor の `client` の試験が担う。

#![cfg(target_os = "linux")]

use std::ffi::OsString;
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// kill 後の回収を期限つきにする共有補助（#3303・REPAIR-5）。
#[path = "../../core/tests/support/reap.rs"]
mod reap;
// 本物の pull 経路でイメージを作る共有 fixture（使うのは config つきの入口だけ）。
#[allow(dead_code)]
#[path = "support/image_fixture.rs"]
mod image_fixture;

use fandhe_container_cli::commands::run_to;
use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::oci_runtime::{
    LaunchSpec, LaunchedProcess, ProcessExit, ProcessLauncher, StartTimeouts, StartedContainer,
    start,
};
use fandhe_container_core::state_store::{FileStateStore, StateRoot};
use fandhe_container_core::traits::{
    CgroupScope, ContainerId, ContainerState, ContainerStatus, ExplicitStop, GetStateRequest,
    Signal, StartRequest, StateStore, SupervisionState, TraitError, UpdateStateRequest,
};
use fandhe_container_oci::image_management::ImageStore;
use fandhe_container_supervisor::control::listener::{ControlListener, effective_uid};
use fandhe_container_supervisor::control::observe::ControlObserver;
use fandhe_container_supervisor::control::server::{ControlServer, ServeConfig};
use fandhe_container_supervisor::control::target::{ControlledProcess, SignalSlot};
use fandhe_container_supervisor::run::{ExplicitStopState, StopToken};

/// 送られたシグナル番号を記録する模擬の起動ハンドル（supervisor が保持する側）。
struct Fake {
    pid: u32,
    signals: Arc<Mutex<Vec<u8>>>,
    /// この番号を受けたら、本物の supervisor と同じく記録を明示 stop 済みの `Stopped` にする（`None` は止まらない）。
    dies_on: Option<u8>,
    root: PathBuf,
    id: ContainerId,
}

impl LaunchedProcess for Fake {
    fn pid(&self) -> NonZeroU32 {
        NonZeroU32::new(self.pid).unwrap()
    }
    fn wait(&self, timeout: Duration) -> Result<Option<ProcessExit>, TraitError> {
        std::thread::sleep(timeout.min(Duration::from_millis(5)));
        Ok(None)
    }
    fn terminate(&self, _t: Duration) -> Result<(), TraitError> {
        Ok(())
    }
    fn signal(&self, signal: Signal, _d: Instant) -> Result<(), TraitError> {
        self.signals.lock().unwrap().push(signal.as_u8());
        if self.dies_on == Some(signal.as_u8()) {
            let store =
                FileStateStore::open(StateRoot::from_override(self.root.clone()).unwrap()).unwrap();
            let rec = store.get(&GetStateRequest::new(self.id.clone())).unwrap();
            let stopped =
                ContainerStatus::stopped(self.id.clone(), Some(128 + i32::from(signal.as_u8())));
            let req = UpdateStateRequest::new(stopped, rec.revision())
                .with_explicit_stop(ExplicitStop::Recorded);
            store.update(&req).unwrap();
        }
        Ok(())
    }
}

/// 最初の `wait` で終了を返す模擬の起動ハンドル（スロットを `Exited` にする。バックオフ中の supervisor に相当）。
struct ExitedFake(u32);

impl LaunchedProcess for ExitedFake {
    fn pid(&self) -> NonZeroU32 {
        NonZeroU32::new(self.0).unwrap()
    }
    fn wait(&self, _timeout: Duration) -> Result<Option<ProcessExit>, TraitError> {
        Ok(Some(ProcessExit::Exited(1)))
    }
    fn terminate(&self, _t: Duration) -> Result<(), TraitError> {
        Ok(())
    }
}

/// core の start に pid を記録させるための起動役（CLI 側から見える pid）。
struct PidLauncher(u32);

struct PidProcess(u32);

impl LaunchedProcess for PidProcess {
    fn pid(&self) -> NonZeroU32 {
        NonZeroU32::new(self.0).unwrap()
    }
    fn wait(&self, _t: Duration) -> Result<Option<ProcessExit>, TraitError> {
        Ok(None)
    }
    fn terminate(&self, _t: Duration) -> Result<(), TraitError> {
        Ok(())
    }
}

impl ProcessLauncher for PidLauncher {
    fn launch(
        &self,
        _s: &LaunchSpec,
        _t: Duration,
    ) -> Result<Box<dyn LaunchedProcess>, TraitError> {
        Ok(Box::new(PidProcess(self.0)))
    }
}

// 一時領域の親を tmpfiles の flock 走査から守る共有部品（#3026・CORE-5・REPAIR-12）。
#[path = "../../core/tests/support/scratch_root.rs"]
mod scratch_root;

/// 第 2 フィールドは tmpfiles の flock 走査から守る親（最後のため `Drop` の削除の後に消える。#3026）。
struct Tmp(
    PathBuf,
    #[allow(dead_code)] scratch_root::ScratchDir, // 保持が目的（drop で親を消す）
);

impl Tmp {
    fn new(tag: &str) -> Self {
        let scratch =
            scratch_root::ScratchDir::new("fc-cli-stopctl", std::time::Duration::from_secs(10));
        // 制御用 UDS のパス長を抑えるため子の名前は短くする。
        let p = scratch.path().join(tag);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(p, scratch)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// フェイクの supervisor（制御チャネルのサーバと監視役）。Drop で止める。
struct FakeSupervisor {
    signals: Arc<Mutex<Vec<u8>>>,
    /// stop の意図の書き先（restart の判定に渡すトークンに当たる）。
    intent: StopToken,
    stop: Arc<AtomicBool>,
    monitor: Option<std::thread::JoinHandle<()>>,
    server: Option<ControlServer>,
    listener: Option<ControlListener>,
}

impl FakeSupervisor {
    fn start(root: &Path, id: &ContainerId, pid: u32, with_handle: bool) -> Self {
        Self::start_with(root, id, pid, with_handle, true, None)
    }

    /// `signal` を受けたらコンテナが止まる supervisor。
    fn start_dying_on(root: &Path, id: &ContainerId, pid: u32, signal: u8) -> Self {
        Self::start_with(root, id, pid, true, true, Some(signal))
    }

    /// `with_intent_sink` が false なら、stop の意図の書き先を持たない supervisor（古い版に相当）。
    fn start_with(
        root: &Path,
        id: &ContainerId,
        pid: u32,
        with_handle: bool,
        with_intent_sink: bool,
        dies_on: Option<u8>,
    ) -> Self {
        let listener = ControlListener::bind(root, id).unwrap();
        let intent = StopToken::new();
        let slot = if with_intent_sink {
            SignalSlot::with_stop_intent(intent.clone())
        } else {
            SignalSlot::new()
        };
        let signals = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let monitor = with_handle.then(|| {
            let p = ControlledProcess::new(
                Box::new(Fake {
                    pid,
                    signals: Arc::clone(&signals),
                    dies_on,
                    root: root.to_path_buf(),
                    id: id.clone(),
                }),
                slot.clone(),
            );
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let _ = p.wait(Duration::from_millis(100));
                }
            })
        });
        let server = ControlServer::spawn(
            listener.try_clone_listener().unwrap(),
            slot,
            effective_uid().unwrap(),
            ServeConfig::default(),
            Arc::new(ControlObserver::new(None, None)),
        )
        .unwrap();
        Self {
            signals,
            intent,
            stop,
            monitor,
            server: Some(server),
            listener: Some(listener),
        }
    }

    /// 起動ハンドルが既に終了している supervisor（バックオフ中・再 launch 中。スロットは `Exited`）。
    fn start_exited(root: &Path, id: &ContainerId, pid: u32) -> Self {
        let listener = ControlListener::bind(root, id).unwrap();
        let intent = StopToken::new();
        let slot = SignalSlot::with_stop_intent(intent.clone());
        let stop = Arc::new(AtomicBool::new(false));
        let p = ControlledProcess::new(Box::new(ExitedFake(pid)), slot.clone());
        let monitor = Some({
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let _ = p.wait(Duration::from_millis(100));
                    std::thread::sleep(Duration::from_millis(5));
                }
            })
        });
        let server = ControlServer::spawn(
            listener.try_clone_listener().unwrap(),
            slot,
            effective_uid().unwrap(),
            ServeConfig::default(),
            Arc::new(ControlObserver::new(None, None)),
        )
        .unwrap();
        Self {
            signals: Arc::new(Mutex::new(Vec::new())),
            intent,
            stop,
            monitor,
            server: Some(server),
            listener: Some(listener),
        }
    }

    fn recorded(&self) -> Vec<u8> {
        self.signals.lock().unwrap().clone()
    }
}

impl Drop for FakeSupervisor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(m) = self.monitor.take() {
            let _ = m.join();
        }
        drop(self.server.take());
        drop(self.listener.take());
    }
}

struct Env {
    _tmp: Tmp,
    root: PathBuf,
    id: ContainerId,
    _started: StartedContainer,
}

fn argv(root: &Path, rest: &[&str]) -> Vec<OsString> {
    let mut v: Vec<OsString> = vec!["--root".into(), root.into()];
    v.extend(rest.iter().map(OsString::from));
    v
}

/// create → core の start（pid を `pid` に記録）まで進める。
fn running_container(tag: &str, pid: u32) -> Env {
    running_container_from(Tmp::new(tag), tag, pid, &[])
}

/// config 節が `config_section` のイメージから作ったコンテナを [`running_container`] と同じところまで進める。
fn running_container_with_image(tag: &str, pid: u32, config_section: &str) -> Env {
    let tmp = Tmp::new(tag);
    let image = image_args(&tmp, config_section);
    let image: Vec<&str> = image.iter().map(String::as_str).collect();
    running_container_from(tmp, tag, pid, &image)
}

/// config 節が `config_section` のイメージを `tmp` のストアに置き、`create` の `--image-root`・`--image` の引数を返す。
fn image_args(tmp: &Tmp, config_section: &str) -> Vec<String> {
    let root = tmp.0.join("images");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = ImageStore::open(&root).unwrap();
    let image =
        image_fixture::seed_image_with_config(&store, "stop", &[], None, true, config_section);
    vec![
        "--image-root".into(),
        root.to_str().unwrap().into(),
        "--image".into(),
        image.manifest.as_str().into(),
    ]
}

/// `create` を本番入口から実行し、終了コードと stderr を返す。
fn create(root: &Path, bundle: &Path, id: &str, extra: &[&str]) -> (u8, String) {
    let mut args = vec!["create", "--bundle", bundle.to_str().unwrap()];
    args.extend(extra);
    args.push(id);
    let ex = run_to(argv(root, &args), &mut Vec::new());
    let mut err = Vec::new();
    ex.write_stderr(&mut err).unwrap();
    (ex.exit_code(), String::from_utf8(err).unwrap())
}

fn make_bundle(tmp: &Tmp) -> PathBuf {
    let bundle = tmp.0.join("bundle");
    std::fs::create_dir_all(bundle.join("rootfs")).unwrap();
    std::fs::write(
        bundle.join("config.json"),
        r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/echo","it"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#,
    )
    .unwrap();
    bundle
}

fn running_container_from(tmp: Tmp, tag: &str, pid: u32, extra: &[&str]) -> Env {
    let root = tmp.0.join("state");
    let bundle = make_bundle(&tmp);
    let (id, started) = create_started(&root, &bundle, tag, pid, extra);
    Env {
        root,
        id,
        _tmp: tmp,
        _started: started,
    }
}

/// `root` に `id` を create し、core の start（pid を `pid` に記録）まで進める。
fn create_started(
    root: &Path,
    bundle: &Path,
    id: &str,
    pid: u32,
    extra: &[&str],
) -> (ContainerId, StartedContainer) {
    let (code, err) = create(root, bundle, id, extra);
    // 失敗時の原因（TIMEOUT か ResourceExhausted か等）を見分けられるよう stderr を assert の文言へ含める（#2834）。
    assert_eq!(code, 0, "create failed: {err}");
    let id = ContainerId::new(id).unwrap();
    let store =
        FileStateStore::open(StateRoot::from_override(root.to_path_buf()).unwrap()).unwrap();
    let launcher: Arc<dyn ProcessLauncher> = Arc::new(PidLauncher(pid));
    let started = start(
        &store,
        &OpRecorder::new(),
        &launcher,
        &StartRequest::new(id.clone()),
        &StartTimeouts::default(),
    )
    .unwrap();
    (id, started)
}

fn open_store(env: &Env) -> FileStateStore {
    FileStateStore::open(StateRoot::from_override(env.root.clone()).unwrap()).unwrap()
}

/// 記録を `Stopped`（終了コード 1）にする（終了を検知した後のバックオフ中の記録に相当）。
fn mark_stopped(env: &Env) {
    let store = open_store(env);
    let rec = store.get(&GetStateRequest::new(env.id.clone())).unwrap();
    store
        .update(&UpdateStateRequest::new(
            ContainerStatus::stopped(env.id.clone(), Some(1)),
            rec.revision(),
        ))
        .unwrap();
}

fn stop(env: &Env) -> (u8, String, String) {
    let mut out = Vec::new();
    let ex = run_to(argv(&env.root, &["stop", env.id.as_str()]), &mut out);
    let mut err = Vec::new();
    ex.write_stderr(&mut err).unwrap();
    (
        ex.exit_code(),
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn stop_with_signal(env: &Env, signal: &str) -> (u8, String, String) {
    stop_with(env, &["--signal", signal])
}

fn stop_with(env: &Env, options: &[&str]) -> (u8, String, String) {
    let mut out = Vec::new();
    let args = [&["stop"], options, &[env.id.as_str()]].concat();
    let ex = run_to(argv(&env.root, &args), &mut out);
    let mut err = Vec::new();
    ex.write_stderr(&mut err).unwrap();
    (
        ex.exit_code(),
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn kill_cmd(env: &Env, extra: &[&str]) -> (u8, String, String) {
    let mut rest = vec!["kill", env.id.as_str()];
    rest.extend_from_slice(extra);
    let mut out = Vec::new();
    let ex = run_to(argv(&env.root, &rest), &mut out);
    let mut err = Vec::new();
    ex.write_stderr(&mut err).unwrap();
    (
        ex.exit_code(),
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn err_line(op: &str, code: &str, message: &str) -> String {
    format!(
        "{{\"level\":\"error\",\"event\":\"oci_runtime_error\",\"op\":\"{op}\",\"code\":\"{code}\",\"message\":\"{message}\"}}\n"
    )
}

/// CLI-1・SEC-1: pid が一致すれば SIGTERM（15）が supervisor の起動ハンドルへ届き、成功（0・出力なし）。
#[test]
fn cli1_sec1_stop_delivers_sigterm_via_supervisor() {
    let env = running_container("stopok", 4242);
    let sup = FakeSupervisor::start_dying_on(&env.root, &env.id, 4242, 15);
    let (code, out, err) = stop(&env);
    assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""));
    assert_eq!(sup.recorded(), vec![15]);
    // SUP-9: stop は意図を記録してから送る（監視の打ち切りではない）。
    assert_eq!(
        sup.intent.explicit_stop_state(),
        ExplicitStopState::Requested
    );
    assert!(!sup.intent.is_stop_requested());
}

fn state_of(env: &Env) -> (ContainerState, Option<i32>) {
    let rec = open_store(env)
        .get(&GetStateRequest::new(env.id.clone()))
        .unwrap();
    (rec.status().state(), rec.status().exit_code())
}

/// CLI-1・SUP-9・#1545: 猶予内に止まれば SIGKILL を送らず、`Stopped` を確かめて成功する（0・出力なし）。
/// 猶予は試験の上限より長い 24 時間にし、猶予を待ち切らずに返ることも確かめる。
#[test]
fn cli1_sup9_stop_succeeds_when_the_container_stops_within_the_grace() {
    let env = running_container("stopgrace", 4245);
    let sup = FakeSupervisor::start_dying_on(&env.root, &env.id, 4245, 15);
    let (code, out, err) = stop_with(&env, &["--timeout", "86280"]);
    assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""));
    assert_eq!(sup.recorded(), vec![15]);
    assert_eq!(state_of(&env), (ContainerState::Stopped, Some(143)));
}

/// CLI-1・SUP-9・#1545: 猶予を超えたら SIGKILL を送り、`Stopped` を確かめて成功する（0・出力なし）。意図は残る。
#[test]
fn cli1_sup9_stop_escalates_to_sigkill_after_the_grace() {
    let env = running_container("stopesc", 4246);
    let sup = FakeSupervisor::start_dying_on(&env.root, &env.id, 4246, 9);
    let (code, out, err) = stop_with(&env, &["--timeout", "0"]);
    assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""));
    assert_eq!(sup.recorded(), vec![15, 9]);
    assert_eq!(state_of(&env), (ContainerState::Stopped, Some(137)));
    assert_eq!(
        sup.intent.explicit_stop_state(),
        ExplicitStopState::Requested
    );
}

/// CLI-1・SUP-9・ERR-2・REPAIR-5・#1545: SIGKILL でも止まらなければ、成功にせず TIMEOUT（7）の構造化エラーで失敗する。
#[test]
fn cli1_sup9_err2_stop_fails_when_sigkill_does_not_stop_the_container() {
    let env = running_container("stopstuck", 4247);
    let sup = FakeSupervisor::start(&env.root, &env.id, 4247, true);
    let (code, out, err) = stop_with(&env, &["--timeout", "0"]);
    assert_eq!((code, out.as_str()), (7, ""));
    assert_eq!(
        err,
        err_line(
            "stop",
            "TIMEOUT",
            "container did not stop within the deadline"
        )
    );
    assert_eq!(sup.recorded(), vec![15, 9]);
    assert_eq!(state_of(&env), (ContainerState::Running, None));
}

/// CLI-1・SEC-1(#2775): `--signal SIGKILL` は番号 9 が supervisor の起動ハンドルへ 1 回だけ届く(意図の記録は SIGTERM と同じ)。
#[test]
fn cli1_stop_signal_delivers_the_requested_number_via_supervisor() {
    let env = running_container("stopsig", 4243);
    let sup = FakeSupervisor::start_dying_on(&env.root, &env.id, 4243, 9);
    let (code, out, err) = stop_with_signal(&env, "SIGKILL");
    assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""));
    assert_eq!(sup.recorded(), vec![9]);
}

/// SUP-9・CLI-1・OCI-1: `StopSignal` を持つイメージのコンテナは、`--signal` を省いた stop の最初のシグナルがその値になる。
#[test]
fn sup9_cli1_oci1_stop_sends_the_image_stop_signal_first() {
    let env = running_container_with_image("stopimg", 4250, r#"{"StopSignal":"SIGINT"}"#);
    let sup = FakeSupervisor::start_dying_on(&env.root, &env.id, 4250, 2);
    let (code, out, err) = stop(&env);
    assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""));
    assert_eq!(sup.recorded(), vec![2]);
    assert_eq!(state_of(&env), (ContainerState::Stopped, Some(130)));
}

/// SUP-9・CLI-1・OCI-1: `StopSignal` で止まらなければ、猶予の後に SIGKILL へ移る。
#[test]
fn sup9_cli1_oci1_image_stop_signal_escalates_to_sigkill() {
    let env = running_container_with_image("stopimgesc", 4251, r#"{"StopSignal":"SIGQUIT"}"#);
    let sup = FakeSupervisor::start_dying_on(&env.root, &env.id, 4251, 9);
    let (code, out, err) = stop_with(&env, &["--timeout", "0"]);
    assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""));
    assert_eq!(sup.recorded(), vec![3, 9]);
}

/// SUP-9・CLI-1・OCI-1: `--signal` はイメージの `StopSignal` より優先される。
#[test]
fn sup9_cli1_oci1_signal_option_overrides_the_image_stop_signal() {
    let env = running_container_with_image("stopimgsig", 4252, r#"{"StopSignal":"SIGINT"}"#);
    let sup = FakeSupervisor::start_dying_on(&env.root, &env.id, 4252, 10);
    let (code, out, err) = stop_with_signal(&env, "SIGUSR1");
    assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""));
    assert_eq!(sup.recorded(), vec![10]);
}

/// SUP-9・CLI-1・OCI-1: `StopSignal` の無いイメージのコンテナは SIGTERM で止める。
#[test]
fn sup9_cli1_oci1_stop_defaults_to_sigterm_without_an_image_stop_signal() {
    let env = running_container_with_image("stopimgnone", 4253, "{}");
    let sup = FakeSupervisor::start_dying_on(&env.root, &env.id, 4253, 15);
    let (code, out, err) = stop(&env);
    assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""));
    assert_eq!(sup.recorded(), vec![15]);
}

/// OCI-1・CLI-1・ERR-1: 解釈できない `StopSignal` のイメージの create は `INVALID_ARGUMENT`（2）で、状態を残さない。
#[test]
fn oci1_cli1_create_rejects_an_invalid_image_stop_signal() {
    let tmp = Tmp::new("stopimgbad");
    let root = tmp.0.join("state");
    let bundle = make_bundle(&tmp);
    let image = image_args(&tmp, r#"{"StopSignal":"SIGNOPE"}"#);
    let image: Vec<&str> = image.iter().map(String::as_str).collect();
    let (code, err) = create(&root, &bundle, "bad", &image);
    assert_eq!(code, 2);
    assert_eq!(
        err,
        err_line("create", "INVALID_ARGUMENT", "image stop signal is invalid")
    );
    assert!(!root.join("bad").exists());
}

/// SUP-9・CLI-1・ERR-2: 停止シグナルの記録が壊れていれば何も送らずに失敗し、`--signal` を付ければ止められる。
#[test]
fn sup9_err2_stop_rejects_a_broken_stop_signal_record() {
    let env = running_container_with_image("stopimgrec", 4254, r#"{"StopSignal":"SIGINT"}"#);
    let path = env.root.join(env.id.as_str()).join("state.json");
    let text = std::fs::read_to_string(&path).unwrap();
    let key = r#""io.fandhe.container.stop-signal":"#;
    let broken = text.replace(&format!(r#"{key}"2""#), &format!(r#"{key}"0""#));
    assert_ne!(broken, text);
    std::fs::write(&path, broken).unwrap();
    let sup = FakeSupervisor::start_dying_on(&env.root, &env.id, 4254, 15);
    let (code, out, err) = stop(&env);
    assert_eq!((code, out.as_str()), (5, ""));
    assert_eq!(
        err,
        err_line(
            "stop",
            "FAILED_PRECONDITION",
            "the recorded stop signal is invalid"
        )
    );
    assert_eq!(sup.recorded(), Vec::<u8>::new());
    let (code, _, err) = stop_with_signal(&env, "SIGTERM");
    assert_eq!((code, err.as_str()), (0, ""));
    assert_eq!(sup.recorded(), vec![15]);
}

/// SUP-9・CLI-1・OCI-1・#5889: 停止シグナルは `stop --signal` → `create --stop-signal` → イメージの `StopSignal` の順で決まる。
#[test]
fn sup9_cli1_5889_create_stop_signal_is_the_default_of_stop() {
    let env = running_container_from(Tmp::new("csig"), "csig", 4260, &["--stop-signal", "INT"]);
    let sup = FakeSupervisor::start_dying_on(&env.root, &env.id, 4260, 2);
    assert_eq!(stop(&env), (0, String::new(), String::new()));
    assert_eq!(sup.recorded(), vec![2]);

    for (tag, pid, opts, want) in [
        ("csigimg", 4261, &[][..], 10),
        ("csigarg", 4262, &["--signal", "SIGQUIT"][..], 3),
    ] {
        let tmp = Tmp::new(tag);
        let mut extra = image_args(&tmp, r#"{"StopSignal":"SIGINT"}"#);
        extra.extend(["--stop-signal".into(), "10".into()]);
        let extra: Vec<&str> = extra.iter().map(String::as_str).collect();
        let env = running_container_from(tmp, tag, pid, &extra);
        let sup = FakeSupervisor::start_dying_on(&env.root, &env.id, pid, want);
        assert_eq!(stop_with(&env, opts), (0, String::new(), String::new()));
        assert_eq!(sup.recorded(), vec![want], "{tag}");
    }
}

/// SUP-9・CLI-1・#5889: 猶予は `stop --timeout` → `create --stop-timeout` の順で決まる。
///
/// 記録の猶予 0 では既定の 10 秒を待たずに SIGKILL へ移り、長い猶予の記録は `--timeout 0` が上書きする
/// （上書きされなければ 24 時間近く待つ）。
#[test]
fn sup9_cli1_5889_create_stop_timeout_is_the_default_of_stop() {
    let created = |tag: &str, pid, secs| {
        running_container_from(Tmp::new(tag), tag, pid, &["--stop-timeout", secs])
    };
    let env = created("cgrace0", 4263, "0");
    let sup = FakeSupervisor::start_dying_on(&env.root, &env.id, 4263, 9);
    let started = Instant::now();
    assert_eq!(stop(&env), (0, String::new(), String::new()));
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(sup.recorded(), vec![15, 9]);

    let env = created("cgracemax", 4264, "86280");
    let sup = FakeSupervisor::start_dying_on(&env.root, &env.id, 4264, 9);
    let got = stop_with(&env, &["--timeout", "0"]);
    assert_eq!(got, (0, String::new(), String::new()));
    assert_eq!(sup.recorded(), vec![15, 9]);
}

/// SUP-9・CLI-1・ERR-1・#5889: 不正なシグナル・範囲外の秒数・予約キーの label の create は 2 で終わり、記録を作らない。
/// `--stop-signal` を付けても、イメージの不正な `StopSignal` は拒否する。
#[test]
fn sup9_cli1_err1_5889_create_rejects_invalid_stop_defaults_before_any_record() {
    let tmp = Tmp::new("cbad");
    let root = tmp.0.join("state");
    let bundle = make_bundle(&tmp);
    let invalid = |message| err_line("create", "INVALID_ARGUMENT", message);
    for signal in ["SIGNOPE", "0", "65", ""] {
        let got = create(&root, &bundle, "bad", &["--stop-signal", signal]);
        assert_eq!(got, (2, invalid("signal is invalid")), "{signal:?}");
    }
    for label in [
        "io.fandhe.container.stop-signal=9",
        "io.fandhe.container.stop-timeout=5",
    ] {
        let got = create(&root, &bundle, "bad", &["--label", label]);
        assert_eq!(got, (2, invalid("the label key is reserved")), "{label}");
    }
    for secs in ["86281", "-1", "10s"] {
        let (code, err) = create(&root, &bundle, "bad", &["--stop-timeout", secs]);
        assert_eq!(code, 2, "{secs}");
        assert!(err.contains(r#""code":"INVALID_ARGUMENT""#), "{err}");
    }
    assert!(!root.exists());

    let mut extra = image_args(&tmp, r#"{"StopSignal":"SIGNOPE"}"#);
    extra.extend(["--stop-signal".into(), "INT".into()]);
    let extra: Vec<&str> = extra.iter().map(String::as_str).collect();
    let got = create(&root, &bundle, "bad", &extra);
    assert_eq!(got, (2, invalid("image stop signal is invalid")));
    assert!(!root.join("bad").exists());
}

/// SUP-9・CLI-1・ERR-2・#5889: 猶予の記録が壊れていれば何も送らずに失敗し、`--timeout` を付ければ止められる。
#[test]
fn sup9_err2_5889_stop_rejects_a_broken_stop_timeout_record() {
    let env = running_container_from(Tmp::new("crec"), "crec", 4265, &["--stop-timeout", "7"]);
    let path = env.root.join(env.id.as_str()).join("state.json");
    let text = std::fs::read_to_string(&path).unwrap();
    let key = r#""io.fandhe.container.stop-timeout":"#;
    let broken = text.replace(&format!(r#"{key}"7""#), &format!(r#"{key}"86281""#));
    assert_ne!(broken, text);
    std::fs::write(&path, broken).unwrap();
    let sup = FakeSupervisor::start_dying_on(&env.root, &env.id, 4265, 15);
    let message = "the recorded stop timeout is invalid";
    let want = err_line("stop", "FAILED_PRECONDITION", message);
    assert_eq!(stop(&env), (5, String::new(), want));
    assert_eq!(sup.recorded(), Vec::<u8>::new());
    let got = stop_with(&env, &["--timeout", "30"]);
    assert_eq!(got, (0, String::new(), String::new()));
    assert_eq!(sup.recorded(), vec![15]);
}

/// MAC-4・SUP-9: `--guest-signal-only` の stop は意図つきでシグナルを 1 回だけ送り、動いたままでも成功（0・出力なし）で返る。
#[test]
fn mac4_sup9_guest_signal_only_stop_sends_once_without_waiting() {
    let env = running_container("stopguest", 4244);
    let sup = FakeSupervisor::start(&env.root, &env.id, 4244, true);
    let mut out = Vec::new();
    let ex = run_to(
        argv(
            &env.root,
            &["--guest-signal-only", "stop", "--signal", "15", "stopguest"],
        ),
        &mut out,
    );
    let mut err = Vec::new();
    ex.write_stderr(&mut err).unwrap();
    assert_eq!((ex.exit_code(), out, err), (0, vec![], vec![]));
    assert_eq!(sup.recorded(), vec![15]);
    assert_eq!(
        sup.intent.explicit_stop_state(),
        ExplicitStopState::Requested
    );
    let rec = open_store(&env)
        .get(&GetStateRequest::new(env.id.clone()))
        .unwrap();
    assert_eq!(rec.status().state(), ContainerState::Running);
}

/// CLI-1・ERR-1(#2775): 不正な `--signal` は INVALID_ARGUMENT(2)で、supervisor には何も届かない。
#[test]
fn cli1_stop_invalid_signal_is_rejected_before_any_delivery() {
    let env = running_container("stopbadsig", 4244);
    let sup = FakeSupervisor::start(&env.root, &env.id, 4244, true);
    for bad in ["BOGUS", "65", "32", ""] {
        let (code, out, err) = stop_with_signal(&env, bad);
        assert_eq!(code, 2, "{bad}");
        assert_eq!(out, "");
        assert_eq!(
            err,
            err_line("stop", "INVALID_ARGUMENT", "signal is invalid"),
            "{bad}"
        );
    }
    assert_eq!(sup.recorded(), Vec::<u8>::new());
}

/// CLI-1・SEC-1・#1902: `kill <id>` は SIGTERM（15）を 1 回送り、stop と違って明示 stop の意図は立てない（kind 2）。
#[test]
fn cli1_sec1_kill_delivers_sigterm_by_default_via_supervisor() {
    let env = running_container("killok", 4250);
    let sup = FakeSupervisor::start(&env.root, &env.id, 4250, true);
    let (code, out, err) = kill_cmd(&env, &[]);
    assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""));
    assert_eq!(sup.recorded(), vec![15]);
    assert_eq!(
        sup.intent.explicit_stop_state(),
        ExplicitStopState::NotRequested
    );
}

/// CLI-1・#1902: 指定した名前・番号がそのまま 1 回だけ届き、意図は立たない。
#[test]
fn cli1_kill_delivers_requested_signal_via_supervisor() {
    for (tag, sig, want) in [("killnine", "KILL", 9u8), ("killten", "10", 10)] {
        let env = running_container(tag, 4251);
        let sup = FakeSupervisor::start(&env.root, &env.id, 4251, true);
        let (code, out, err) = kill_cmd(&env, &[sig]);
        assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""), "{sig}");
        assert_eq!(sup.recorded(), vec![want], "{sig}");
        assert_eq!(
            sup.intent.explicit_stop_state(),
            ExplicitStopState::NotRequested
        );
    }
}

/// CLI-1・ERR-1・#1902: 不正なシグナルは INVALID_ARGUMENT（2）で、supervisor には何も届かない。
#[test]
fn cli1_kill_invalid_signal_is_rejected_before_any_delivery() {
    let env = running_container("killbadsig", 4252);
    let sup = FakeSupervisor::start(&env.root, &env.id, 4252, true);
    for bad in ["BOGUS", "term", "RTMIN+1", ""] {
        let (code, out, err) = kill_cmd(&env, &[bad]);
        assert_eq!(code, 2, "{bad}");
        assert_eq!(out, "");
        assert_eq!(
            err,
            err_line("kill", "INVALID_ARGUMENT", "signal is invalid"),
            "{bad}"
        );
    }
    // 範囲外の番号は core の `Signal::new` が固定文言で拒否する。
    let (code, _out, err) = kill_cmd(&env, &["65"]);
    assert_eq!(code, 2);
    assert_eq!(
        err,
        err_line(
            "kill",
            "INVALID_ARGUMENT",
            "signal number must be in 1..=64"
        )
    );
    assert_eq!(sup.recorded(), Vec::<u8>::new());
}

/// SEC-1・ERR-2・#1902: supervisor が無ければ UNAVAILABLE（9）で、pid へ kill(2) で縮退しない。
#[test]
fn sec1_err2_kill_without_supervisor_is_unavailable_and_does_not_kill() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let env = running_container("killnosup", child.id());
    let (code, _out, err) = kill_cmd(&env, &[]);
    let alive = child.try_wait().unwrap().is_none();
    if let Err(e) = reap::reap(&mut child, reap::reap_within()) {
        panic!("{e}");
    }
    assert_eq!(code, 9);
    assert_eq!(
        err,
        err_line(
            "kill",
            "UNAVAILABLE",
            "the supervisor control channel is unavailable"
        )
    );
    assert!(alive, "kill must not fall back to kill(2)");
}

/// SUP-9・ERR-2: 意図を記録できない supervisor には SIGTERM を送らず、FAILED_PRECONDITION（5）で失敗する。
#[test]
fn sup9_err2_stop_without_intent_sink_fails_closed_and_sends_nothing() {
    let env = running_container("stopnosink", 4242);
    let sup = FakeSupervisor::start_with(&env.root, &env.id, 4242, true, false, None);
    let (code, out, err) = stop(&env);
    assert_eq!(code, 5);
    assert_eq!(out, "");
    assert_eq!(
        err,
        err_line(
            "stop",
            "FAILED_PRECONDITION",
            "the supervisor cannot record the stop intent"
        )
    );
    assert!(sup.recorded().is_empty());
    assert_eq!(
        sup.intent.explicit_stop_state(),
        ExplicitStopState::NotRequested
    );
}

/// SEC-1・ERR-2: supervisor が無ければ UNAVAILABLE（9）で失敗し、pid へ kill(2) で縮退しない。
#[test]
fn sec1_err2_stop_without_supervisor_is_unavailable_and_does_not_kill() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let env = running_container("stopnosup", child.id());
    let (code, _out, err) = stop(&env);
    let alive = child.try_wait().unwrap().is_none();
    if let Err(e) = reap::reap(&mut child, reap::reap_within()) {
        panic!("{e}");
    }
    assert_eq!(code, 9);
    assert_eq!(
        err,
        err_line(
            "stop",
            "UNAVAILABLE",
            "the supervisor control channel is unavailable"
        )
    );
    assert!(alive, "stop must not fall back to kill(2)");
}

/// 記録に supervisor の pid（`supervisor_pid`。自 pid）と、あれば cgroup の scope を書き、制御ソケットの残骸を置く
/// （supervisor が SIGKILL された孤児に相当。SUP-8）。
fn orphan(env: &Env, scope: Option<&str>) {
    let store = open_store(env);
    let rec = store.get(&GetStateRequest::new(env.id.clone())).unwrap();
    let mut req = UpdateStateRequest::new(rec.status().clone(), rec.revision()).with_supervision(
        SupervisionState::new(NonZeroU32::new(std::process::id()), None, 0),
    );
    if let Some(scope) = scope {
        req = req.with_cgroup_scope(CgroupScope::new(scope).unwrap());
    }
    store.update(&req).unwrap();
    let sock = env.root.join(env.id.as_str()).join("supervisor.sock");
    drop(std::os::unix::net::UnixListener::bind(sock).unwrap());
}

/// SUP-8・SUP-9・CLI-1: 孤児の stop は記録済みの scope で終わらせて成功し、記録を明示 stop 済みの `Stopped`（監視者なし）
/// にする。scope が無いのはプロセスが居ないことの証跡（cgroup v2 は空でないと消せない）。
#[test]
fn sup8_514_stop_terminates_orphan_and_records_stopped() {
    let env = running_container("stoporphan", 4242);
    orphan(&env, Some("/fc-cli-it-absent.slice/none.scope"));
    let (code, out, err) = stop(&env);
    assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""));
    let rec = open_store(&env)
        .get(&GetStateRequest::new(env.id.clone()))
        .unwrap();
    assert_eq!(rec.status().state(), ContainerState::Stopped);
    assert_eq!(rec.status().exit_code(), None);
    assert_eq!(rec.supervisor_pid(), None);
    assert_eq!(rec.explicit_stop(), ExplicitStop::Recorded);
}

/// SUP-8・SUP-9: バックオフ中に supervisor が落ちた `Stopped` の孤児も、取り消しの相手が居ないので終わらせて成功し、
/// 終了コードを保ったまま明示 stop を記録する（`container is not running` で止まらない）。
#[test]
fn sup8_514_stop_terminates_stopped_orphan_in_backoff() {
    let env = running_container("stopbackofforphan", 4242);
    let store = open_store(&env);
    let rec = store.get(&GetStateRequest::new(env.id.clone())).unwrap();
    store
        .update(&UpdateStateRequest::new(
            ContainerStatus::stopped(env.id.clone(), Some(3)),
            rec.revision(),
        ))
        .unwrap();
    orphan(&env, Some("/fc-cli-it-absent.slice/none.scope"));
    let (code, out, err) = stop(&env);
    assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""));
    let rec = store.get(&GetStateRequest::new(env.id.clone())).unwrap();
    assert_eq!(rec.status().state(), ContainerState::Stopped);
    assert_eq!(rec.status().exit_code(), Some(3));
    assert_eq!(rec.supervisor_pid(), None);
    assert_eq!(rec.explicit_stop(), ExplicitStop::Recorded);
}

/// SUP-8・SEC-1・ERR-2: scope の記録が無い孤児は止めずに FAILED_PRECONDITION（5）。記録の pid へ kill(2) で縮退しない。
#[test]
fn sup8_sec1_514_stop_orphan_without_scope_fails_closed() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let env = running_container("stoporphannoscope", child.id());
    orphan(&env, None);
    let (code, _out, err) = stop(&env);
    let alive = child.try_wait().unwrap().is_none();
    if let Err(e) = reap::reap(&mut child, reap::reap_within()) {
        panic!("{e}");
    }
    assert_eq!(code, 5);
    assert_eq!(
        err,
        err_line(
            "stop",
            "FAILED_PRECONDITION",
            "the orphaned container has no recorded cgroup to stop"
        )
    );
    assert!(alive, "stop must not fall back to kill(2)");
    let rec = open_store(&env)
        .get(&GetStateRequest::new(env.id.clone()))
        .unwrap();
    assert_eq!(rec.status().state(), ContainerState::Running);
}

/// SEC-1・ERR-2: pid 不一致は FAILED_PRECONDITION（5）で、シグナルは送られない。
#[test]
fn sec1_err2_stop_pid_mismatch_is_failed_precondition() {
    let env = running_container("stopmis", 4242);
    let sup = FakeSupervisor::start(&env.root, &env.id, 4243, true);
    let (code, _out, err) = stop(&env);
    assert_eq!(code, 5);
    assert_eq!(
        err,
        err_line(
            "stop",
            "FAILED_PRECONDITION",
            "the process id does not match the launched process"
        )
    );
    assert!(sup.recorded().is_empty());
}

/// SUP-1・ERR-2: supervisor が起動ハンドルを保持していなければ FAILED_PRECONDITION（5）。
#[test]
fn sup1_err2_stop_without_handle_is_failed_precondition() {
    let env = running_container("stopnohd", 4242);
    let _sup = FakeSupervisor::start(&env.root, &env.id, 4242, false);
    let (code, _out, err) = stop(&env);
    assert_eq!(code, 5);
    assert_eq!(
        err,
        err_line(
            "stop",
            "FAILED_PRECONDITION",
            "the supervisor holds no launched process"
        )
    );
}
/// SUP-9・SUP-3・CLI-1・#2440: 記録が `Stopped`（バックオフ中）で supervisor のスロットが `Exited` なら、`stop` は
/// 保留中の再起動の取り消しを依頼して成功する（0・出力なし）。supervisor には明示 stop の意図が立ち、シグナルは送られない。
#[test]
fn sup9_sup3_stop_in_backoff_cancels_pending_restart() {
    let env = running_container("stopbackoff", 4242);
    mark_stopped(&env);
    let sup = FakeSupervisor::start_exited(&env.root, &env.id, 4242);
    let (code, out, err) = stop(&env);
    assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""));
    assert_eq!(
        sup.intent.explicit_stop_state(),
        ExplicitStopState::Requested
    );
    assert!(!sup.intent.is_stop_requested());
    assert!(sup.recorded().is_empty());
}

/// SUP-9・ERR-2・#2440: 記録が `Stopped` で届く supervisor が無ければ、従来どおり core の `kill` が
/// FAILED_PRECONDITION（5）`container is not running` で失敗する（取り消しの導入で挙動を変えない）。
#[test]
fn sup9_err2_stop_of_stopped_container_without_supervisor_keeps_not_running_error() {
    let env = running_container("stopstopped", 4242);
    mark_stopped(&env);
    let (code, out, err) = stop(&env);
    assert_eq!(code, 5);
    assert_eq!(out, "");
    assert_eq!(
        err,
        err_line("stop", "FAILED_PRECONDITION", "container is not running")
    );
}

/// SUP-9・SUP-3・#2440: 取り消しの時点で新しいプロセスが動いていた（スロットが `Active`）場合は、記録を読み直し、
/// `Running` になったら通常の stop（StopRequest）をやり直す。シグナル 15 が 1 回だけ届き、成功する。
#[test]
fn sup9_sup3_stop_retries_as_plain_stop_when_the_container_is_running_again() {
    let env = running_container("stoprerun", 4242);
    mark_stopped(&env);
    let sup = FakeSupervisor::start_dying_on(&env.root, &env.id, 4242, 15);
    let root = env.root.clone();
    let id = env.id.clone();
    let flip = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        let store = FileStateStore::open(StateRoot::from_override(root).unwrap()).unwrap();
        let rec = store.get(&GetStateRequest::new(id.clone())).unwrap();
        store
            .update(&UpdateStateRequest::new(
                ContainerStatus::running(id, NonZeroU32::new(4242)),
                rec.revision(),
            ))
            .unwrap();
    });
    let (code, out, err) = stop(&env);
    flip.join().unwrap();
    assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""));
    assert_eq!(sup.recorded(), vec![15]);
    assert_eq!(
        sup.intent.explicit_stop_state(),
        ExplicitStopState::Requested
    );
}

/// `web`（`db` に依存）と `db` の定義と、同じ状態ルートで起動済みの `<project>.web`（pid 4270）・`<project>.db`（pid 4271）。
struct Shop {
    /// プロジェクト名。start の進行中の印がコンテナ ID ごとなので、並行する試験と重ならない名前にする。
    project: &'static str,
    tmp: Tmp,
    root: PathBuf,
    web: ContainerId,
    db: ContainerId,
    _started: [StartedContainer; 2],
}

const SHOP_TOML: &str = "[services.web]\nimage = \"example/web:1\"\n[services.web.depends_on]\n\
                         db = \"started\"\n\n[services.db]\nimage = \"example/db:1\"\n";

impl Shop {
    /// `web_extra`・`db_extra` は各サービスの `create` の追加引数（`up` が写す `--stop-signal`・`--stop-timeout`）。
    fn new(project: &'static str, web_extra: &[&str], db_extra: &[&str]) -> Self {
        let tmp = Tmp::new(project);
        let root = tmp.0.join("state");
        let started = |service: &str, pid, extra| {
            let bundle = tmp.0.join(format!("b-{service}"));
            std::fs::rename(make_bundle(&tmp), &bundle).unwrap();
            create_started(&root, &bundle, &format!("{project}.{service}"), pid, extra)
        };
        let (web, web_started) = started("web", 4270, web_extra);
        let (db, db_started) = started("db", 4271, db_extra);
        Self {
            project,
            root,
            web,
            db,
            _started: [web_started, db_started],
            tmp,
        }
    }

    /// `toml` を定義にして `down` を実行し、終了コード・stdout・stderr を返す。
    ///
    /// `down` は自分の実体を `stop` の子にするので、試験バイナリの中の `run_to` でなく製品のバイナリを起動する。
    fn down(&self, toml: &str) -> (Option<i32>, String, String) {
        down_in(&self.tmp, &self.root, self.project, toml)
    }
}

fn down_in(tmp: &Tmp, root: &Path, project: &str, toml: &str) -> (Option<i32>, String, String) {
    let file = tmp.0.join("stack.toml");
    std::fs::write(&file, toml).unwrap();
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_fandhe-container"));
    cmd.arg("--root")
        .arg(root)
        .args(["down", "--project-name", project, "--file"])
        .arg(&file)
        .env("XDG_DATA_HOME", tmp.0.join("data"));
    let out = reap::output_within(&mut cmd, Duration::from_secs(60)).unwrap();
    (
        out.status.code(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

/// `down` 自身の構造化エラーの 1 行（ERR-1）。
fn down_err_line(code: &str, message: &str) -> String {
    format!(
        "{{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"{code}\",\"message\":\"{message}\"}}\n"
    )
}

/// STACK-8・SUP-9・CLI-1・#5901・#5908: `down` は依存元から順に止め、サービスごとの `create` の記録（停止シグナル・
/// 猶予）が効く。止めた後に記録を削除するので、2 回目は何も呼ばず `absent` で成功する。
#[test]
#[cfg_attr(
    all(target_env = "musl", target_arch = "x86_64"),
    ignore = "sys: Unsupported"
)]
fn stack8_sup9_cli1_5901_down_stops_each_service_with_its_recorded_defaults() {
    let shop = Shop::new(
        "dn",
        &["--stop-signal", "INT"],
        &["--stop-signal", "QUIT", "--stop-timeout", "0"],
    );
    let web = FakeSupervisor::start_dying_on(&shop.root, &shop.web, 4270, 2);
    let db = FakeSupervisor::start_dying_on(&shop.root, &shop.db, 4271, 9);
    let started = Instant::now();
    assert_eq!(
        shop.down(SHOP_TOML),
        (
            Some(0),
            "SERVICE\tCONTAINER\tRESULT\nweb\tdn.web\tremoved\ndb\tdn.db\tremoved\n".into(),
            String::new()
        )
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(web.recorded(), vec![2]);
    assert_eq!(db.recorded(), vec![3, 9]);

    drop((web, db));
    assert_eq!(
        shop.down(SHOP_TOML),
        (
            Some(0),
            "SERVICE\tCONTAINER\tRESULT\nweb\tdn.web\tabsent\ndb\tdn.db\tabsent\n".into(),
            String::new()
        )
    );
}

/// STACK-8・ERR-1・ERR-2・#5901・#5908: 1 件を止められなくても残りを止めて削除し、先頭の失敗の `code` と終了コードで
/// 終わる（stdout は空。stderr は子の行の後に `down` の 1 行）。止められなかったコンテナの記録は残す。
#[test]
#[cfg_attr(
    all(target_env = "musl", target_arch = "x86_64"),
    ignore = "sys: Unsupported"
)]
fn stack8_err1_err2_5901_down_keeps_stopping_and_reports_the_first_failure() {
    let shop = Shop::new("dnfail", &[], &[]);
    let _web = FakeSupervisor::start(&shop.root, &shop.web, 4270, false);
    let db = FakeSupervisor::start_dying_on(&shop.root, &shop.db, 4271, 15);
    let child = err_line(
        "stop",
        "FAILED_PRECONDITION",
        "the supervisor holds no launched process",
    );
    let own = down_err_line(
        "FAILED_PRECONDITION",
        "failed to stop 1 service(s): web; stopped 1 service(s)",
    );
    assert_eq!(
        shop.down(SHOP_TOML),
        (Some(5), String::new(), format!("{child}{own}"))
    );
    assert_eq!(db.recorded(), vec![15]);
    let store = FileStateStore::open(StateRoot::from_override(shop.root.clone()).unwrap()).unwrap();
    let exists = |id: &ContainerId| store.get(&GetStateRequest::new(id.clone())).is_ok();
    assert_eq!((exists(&shop.web), exists(&shop.db)), (true, false));
}

/// STACK-8・ERR-1・#5901: 止める順を決められない定義（循環）は `INVALID_ARGUMENT`（2）で断り、状態ルートに触れない。
#[test]
#[cfg_attr(
    all(target_env = "musl", target_arch = "x86_64"),
    ignore = "sys: Unsupported"
)]
fn stack8_err1_5901_down_rejects_an_unplannable_definition_without_side_effects() {
    let tmp = Tmp::new("dnplan");
    let root = tmp.0.join("state");
    let toml = "[services.a]\nimage = \"i\"\n[services.a.depends_on]\nb = \"started\"\n\n\
                [services.b]\nimage = \"i\"\n[services.b.depends_on]\na = \"started\"\n";
    assert_eq!(
        down_in(&tmp, &root, "dnplan", toml),
        (
            Some(2),
            String::new(),
            down_err_line(
                "INVALID_ARGUMENT",
                "depends_on contains a cycle: a -> b -> a"
            )
        )
    );
    assert!(!root.exists());
}

/// STACK-8・ERR-1・#5901: サービス数が上限（1024）を超える定義は、`up` と同じ `RESOURCE_EXHAUSTED` で断り、
/// 状態ルートに触れない。
#[test]
#[cfg_attr(
    all(target_env = "musl", target_arch = "x86_64"),
    ignore = "sys: Unsupported"
)]
fn stack8_err1_5901_down_rejects_too_many_services_without_side_effects() {
    let tmp = Tmp::new("dnmany");
    let root = tmp.0.join("state");
    let toml: String = (0..=1024)
        .map(|i| format!("[services.s{i}]\nimage = \"i\"\n"))
        .collect();
    assert_eq!(
        down_in(&tmp, &root, "dnmany", &toml),
        (
            Some(10),
            String::new(),
            down_err_line("RESOURCE_EXHAUSTED", "too many services in the project")
        )
    );
    assert!(!root.exists());
}

/// STACK-8・ERR-1・#5901: コンテナ ID にできないサービス名（長すぎる）を含む定義は、`up` と同じ `INVALID_ARGUMENT`
/// で断る。止める順が先のサービスにも何も送らず、プロジェクトの lock も取らない。
#[test]
#[cfg_attr(
    all(target_env = "musl", target_arch = "x86_64"),
    ignore = "sys: Unsupported"
)]
fn stack8_err1_5901_down_rejects_an_invalid_service_name_before_stopping_anything() {
    let shop = Shop::new("dnname", &[], &[]);
    let web = FakeSupervisor::start_dying_on(&shop.root, &shop.web, 4270, 15);
    let db = FakeSupervisor::start_dying_on(&shop.root, &shop.db, 4271, 15);
    let toml = format!(
        "{SHOP_TOML}\n[services.{}]\nimage = \"i\"\n",
        "a".repeat(192)
    );
    assert_eq!(
        shop.down(&toml),
        (
            Some(2),
            String::new(),
            down_err_line("INVALID_ARGUMENT", "service name is invalid")
        )
    );
    assert_eq!((web.recorded(), db.recorded()), (vec![], vec![]));
    assert!(!shop.root.join(".stack").exists());
}

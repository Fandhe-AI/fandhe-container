//! 眠っている監視ループが、出来事ごとにすぐ起きることの結合試験（SUP-1・SUP-4・REPAIR-5・#5082）。
//!
//! 周期を上限の 60 秒にし、健康確認の結果・`wait` のログ・シグナルの転送・終了・停止要求が [`LIMIT`] 以内に届くことを
//! 照合する。実 `FileStateStore` と実 UDS の制御チャネルを通す。root・実コンテナは不要。

#![cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

use std::fs;
use std::io::Write;
use std::num::NonZeroU32;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use fandhe_container_core::oci_runtime::{LaunchedProcess, ProcessExit, ProcessSignaler as _};
use fandhe_container_core::traits::{
    ContainerId, ContainerStatus, CreateStateRequest, ErrorCode, HealthStatus, Signal,
    SupervisionState, TraitError,
};
use fandhe_container_supervisor::control::{ControlSignaler, install};
use fandhe_container_supervisor::health::HealthProbe;
use fandhe_container_supervisor::healthcheck::{
    HealthProbeFactory, HealthWiring, HealthcheckDefinition, RawHealthcheck,
};
use fandhe_container_supervisor::restart::Relauncher;
use fandhe_container_supervisor::run::{
    MonitorConfig, MonitorEvent, MonitorObserver, MonitorOperation, MonitorOutcome,
    StderrLogObserver, StopToken, monitor_with_health, monitor_with_observer,
};
use fandhe_container_supervisor::start_entry::Running;
use fandhe_container_supervisor::state::{SupervisedState, open_default_store};
use fandhe_container_supervisor::stderr_sink::{EmitOutcome, flush_stderr, install_stderr_writer};

/// 監視の周期。出来事で起きなければ、ここまで何も届かない。
const INTERVAL: Duration = Duration::from_secs(60);
/// 試験側の待ちの期限。
const LIMIT: Duration = Duration::from_secs(10);
const PID: NonZeroU32 = NonZeroU32::new(100).unwrap();

/// 一時の状態ルート（0700。drop で削除）。
struct TmpRoot(PathBuf);

impl TmpRoot {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("fandhe-sup-wake-{tag}-{}", std::process::id()));
        fs::create_dir(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }

    /// `PID` で稼働中と記録したコンテナの状態。
    fn running_state(&self) -> (ContainerId, SupervisedState) {
        let id = ContainerId::new("c1").unwrap();
        let store = open_default_store(Some(self.0.clone())).unwrap();
        let created = ContainerStatus::created(id.clone(), None);
        store
            .create(&CreateStateRequest::new(created, self.0.join("bundle")).unwrap())
            .unwrap();
        let mut state = SupervisedState::attach(store, id.clone()).unwrap();
        let running = ContainerStatus::running(id.clone(), Some(PID));
        state
            .write(running, SupervisionState::new(None, None, 0))
            .unwrap();
        (id, state)
    }
}

impl Drop for TmpRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Seen {
    exited: bool,
    waits: Vec<Duration>,
    signals: Vec<u8>,
}

/// `ready` になるまで期限つきで待つ。
fn wait_for<'a>(
    (lock, changed): &'a (Mutex<Seen>, Condvar),
    ready: impl Fn(&Seen) -> bool,
) -> MutexGuard<'a, Seen> {
    let (seen, waited) = changed
        .wait_timeout_while(lock.lock().unwrap(), LIMIT, |s| !ready(s))
        .unwrap();
    assert!(!waited.timed_out(), "waits: {}", seen.waits.len());
    seen
}

/// 渡された時間だけ本当に眠る模擬のコンテナ。`exit` の相手端を閉じると終了 fd が読めるようになる。
struct Sleeper {
    seen: Arc<(Mutex<Seen>, Condvar)>,
    exit: UnixStream,
}

impl Sleeper {
    fn new() -> (Self, Arc<(Mutex<Seen>, Condvar)>, UnixStream) {
        let (exit, peer) = UnixStream::pair().unwrap();
        let seen = Arc::<(Mutex<Seen>, Condvar)>::default();
        let sleeper = Self {
            seen: Arc::clone(&seen),
            exit,
        };
        (sleeper, seen, peer)
    }
}

impl LaunchedProcess for Sleeper {
    fn pid(&self) -> NonZeroU32 {
        PID
    }
    fn wait(&self, timeout: Duration) -> Result<Option<ProcessExit>, TraitError> {
        let (seen, changed) = &*self.seen;
        let mut seen = seen.lock().unwrap();
        seen.waits.push(timeout);
        changed.notify_all();
        let (seen, _) = changed
            .wait_timeout_while(seen, timeout, |s| !s.exited)
            .unwrap();
        Ok(seen.exited.then_some(ProcessExit::Exited(7)))
    }
    fn terminate(&self, _timeout: Duration) -> Result<(), TraitError> {
        Ok(())
    }
    fn signal(&self, signal: Signal, _deadline: Instant) -> Result<(), TraitError> {
        self.seen.0.lock().unwrap().signals.push(signal.as_u8());
        Ok(())
    }
    fn wait_event_fds(&self) -> Vec<BorrowedFd<'_>> {
        vec![self.exit.as_fd()]
    }
}

struct NoRelaunch;

impl Relauncher for NoRelaunch {
    fn relaunch(&self, _timeout: Duration) -> Result<Box<dyn LaunchedProcess>, TraitError> {
        Err(TraitError::new(ErrorCode::Internal, "unused"))
    }
}

/// 試験が結果を送ったときだけ答える健康確認。
struct Probe(Mutex<Receiver<HealthStatus>>);

impl HealthProbe for Probe {
    fn probe(&self, timeout: Duration) -> Result<HealthStatus, TraitError> {
        let result = self.0.lock().unwrap().recv_timeout(timeout);
        Ok(result.unwrap_or(HealthStatus::Unhealthy))
    }
}

struct Factory(Arc<Probe>);

impl HealthProbeFactory for Factory {
    fn probe_for(
        &self,
        _process: &dyn LaunchedProcess,
    ) -> Result<Arc<dyn HealthProbe>, TraitError> {
        Ok(Arc::clone(&self.0) as _)
    }
}

/// `probe` の通知を試験へ送り、`wait` の行だけを本番の観測器に書かせる（ほかの行が溜めた行を押し出さないように）。
struct Observer(Sender<()>);

impl MonitorObserver for Observer {
    fn observe(&self, event: &MonitorEvent) {
        match event.operation {
            MonitorOperation::Wait => StderrLogObserver.observe(event),
            MonitorOperation::Probe => self.0.send(()).unwrap_or_default(),
            _ => {}
        }
    }
}

/// 書かれたバイト列を試験へ送る出口。
struct Lines(Sender<Vec<u8>>);

impl Write for Lines {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let _ = self.0.send(buf.to_vec());
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `part` を含む行が書かれるまで、1 回ごとの期限つきで読む。
fn wait_line(lines: &Receiver<Vec<u8>>, part: &str) {
    while !String::from_utf8(lines.recv_timeout(LIMIT).expect(part))
        .unwrap()
        .contains(part)
    {}
}

/// SUP-1・SUP-4・REPAIR-4・REPAIR-5・#5082: 健康確認の結果・`wait` のログ・シグナル・終了が、周期を待たずに届く。
#[test]
fn sup1_sleeping_monitor_wakes_on_each_event() {
    let (line_tx, lines) = channel();
    install_stderr_writer(Box::new(Lines(line_tx))).expect("install writer");
    let tmp = TmpRoot::new("events");
    let (id, mut state) = tmp.running_state();
    let (process, seen, exit) = Sleeper::new();
    let stop = StopToken::new();
    let running = Running {
        process: Box::new(process),
        relauncher: Arc::new(NoRelaunch),
        instance: None,
        logs: None,
        seccomp: None,
        kill_all_on_init_exit: false,
        placement: None,
        network: None,
    };
    let (running, control) = install(&tmp.0, &id, running, &stop, None);
    assert!(
        control.failure().is_none(),
        "control channel install failed"
    );

    let (health, results) = channel();
    let def = HealthcheckDefinition::parse(&RawHealthcheck {
        command: vec!["/bin/true".into()],
        interval: Some("50ms".into()),
        timeout: Some("60s".into()),
        ..Default::default()
    })
    .unwrap();
    let factory = Factory(Arc::new(Probe(Mutex::new(results))));
    let wiring = HealthWiring::new(&def, Arc::new(factory)).unwrap();
    let (probe_tx, probed) = channel();
    let (done_tx, done) = channel();
    std::thread::spawn(move || {
        let outcome = monitor_with_health(
            &mut state,
            &*running.process,
            &MonitorConfig::new(INTERVAL).unwrap(),
            &stop,
            &Observer(probe_tx),
            &wiring,
        );
        let _ = done_tx.send(outcome);
    });

    // 最初の周回の確認が済んでから始める。シグナルは、健康確認の合図に助けられないよう先に送る。
    drop(wait_for(&seen, |s| !s.waits.is_empty()));
    let usr1 = Signal::new(10).unwrap();
    ControlSignaler::new(tmp.0.clone())
        .signal(&id, PID, usr1, Instant::now() + LIMIT)
        .expect("signal");
    assert_eq!(seen.0.lock().unwrap().signals, [10]);

    // シグナルのログ（返答の後に出る）までの行を書き切り、この後の行だけを見る。
    wait_line(&lines, r#""op":"control_signal""#);
    assert_eq!(flush_stderr(LIMIT), EmitOutcome::Written);
    lines.try_iter().for_each(drop);
    health.send(HealthStatus::Healthy).unwrap();
    probed.recv_timeout(LIMIT).expect("probe event");

    // 起きた回の `wait` の行は、監視が次に眠る前に書き込みへ渡される。
    wait_line(&lines, r#""operation":"wait","result":"ok""#);

    // 終了 fd が閉じたのに回収できない間は、空回りせず周期の待ちに落ちる。
    drop(exit);
    let mut s = wait_for(&seen, |s| s.waits.contains(&INTERVAL));
    drop(health);
    s.exited = true;
    drop(s);
    seen.1.notify_all();
    match done.recv_timeout(LIMIT).expect("monitor result") {
        Ok(MonitorOutcome::Exited { exit, .. }) => assert_eq!(exit, ProcessExit::Exited(7)),
        other => panic!("unexpected outcome: {other:?}"),
    }
}

/// SUP-1・REPAIR-5・#5082: 停止要求は、監視が眠る直前でも眠った後でも、周期を待たずに効く。
#[test]
fn sup1_sleeping_monitor_wakes_on_stop_request() {
    let tmp = TmpRoot::new("stop");
    let (_id, mut state) = tmp.running_state();
    let (process, seen, _exit) = Sleeper::new();
    let stop = StopToken::new();
    let token = stop.clone();
    let (done_tx, done) = channel();
    std::thread::spawn(move || {
        struct Silent;
        impl MonitorObserver for Silent {
            fn observe(&self, _event: &MonitorEvent) {}
        }
        let config = MonitorConfig::new(INTERVAL).unwrap();
        let outcome = monitor_with_observer(&mut state, &process, &config, &stop, &Silent);
        let _ = done_tx.send(outcome);
    });

    // 周回の先頭の停止要求の確認が済んでから要求する。
    drop(wait_for(&seen, |s| !s.waits.is_empty()));
    token.request_stop();
    match done.recv_timeout(LIMIT).expect("monitor result") {
        Ok(MonitorOutcome::StopRequested { .. }) => {}
        other => panic!("unexpected outcome: {other:?}"),
    }
}

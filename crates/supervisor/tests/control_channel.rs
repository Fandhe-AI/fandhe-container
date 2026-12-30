//! 制御チャネル（supervisor の UDS）の結合試験（SUP-1・SEC-1・REPAIR-2・REPAIR-5・#2058）。
//!
//! 実際の UDS の上で、`ControlSignaler`（クライアント入口）→ `ControlServer` → `ControlledProcess`（監視役の
//! `wait`）→ 模擬の起動ハンドルまでを通す。root・実コンテナは不要で、既定のテスト集合で動く。
//! 模擬ハンドルは送られたシグナル番号を記録し、具体値で照合する。

#![cfg(target_os = "linux")]

use fandhe_container_core::audit_log::{AuditLayer, AuditRecord, AuditSink};
use fandhe_container_core::observability::OpName;
use std::io::{Read, Write};
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fandhe_container_core::oci_runtime::{LaunchedProcess, ProcessExit, ProcessSignaler};
use fandhe_container_core::traits::{ContainerId, ErrorCode, Signal, TraitError};
use fandhe_container_supervisor::control::listener::{
    CONTROL_SOCKET_NAME, ControlListener, effective_uid,
};
use fandhe_container_supervisor::control::observe::ControlObserver;
use fandhe_container_supervisor::control::protocol::{
    ControlReason, ExitWatchRequestFrame, HEADER_LEN, RESPONSE_LEN, ResponseFrame,
};
use fandhe_container_supervisor::control::server::{
    ControlServer, PeerCred, ServeConfig, peer_allowed, serve_connection,
};
use fandhe_container_supervisor::control::target::{ControlledProcess, SignalSlot};
use fandhe_container_supervisor::control::{ControlSignaler, install};
use fandhe_container_supervisor::restart::Relauncher;
use fandhe_container_supervisor::run::StopToken;
use fandhe_container_supervisor::start_entry::Running;

const PID: u32 = 4321;

/// 送られたシグナル番号を記録する模擬の起動ハンドル。
struct Fake {
    signals: Arc<Mutex<Vec<u8>>>,
    exited: Arc<AtomicBool>,
}

impl LaunchedProcess for Fake {
    fn pid(&self) -> NonZeroU32 {
        NonZeroU32::new(PID).unwrap()
    }
    fn wait(&self, timeout: Duration) -> Result<Option<ProcessExit>, TraitError> {
        if self.exited.load(Ordering::SeqCst) {
            return Ok(Some(ProcessExit::Exited(0)));
        }
        std::thread::sleep(timeout.min(Duration::from_millis(5)));
        Ok(None)
    }
    fn terminate(&self, _timeout: Duration) -> Result<(), TraitError> {
        self.exited.store(true, Ordering::SeqCst);
        Ok(())
    }
    fn signal(&self, signal: Signal, _deadline: Instant) -> Result<(), TraitError> {
        if self.exited.load(Ordering::SeqCst) {
            return Err(TraitError::new(ErrorCode::FailedPrecondition, "reaped"));
        }
        self.signals.lock().unwrap().push(signal.as_u8());
        Ok(())
    }
}

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = std::env::temp_dir().join(format!("fc-ctl-it-{tag}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 起動した制御チャネル一式（監視役のスレッドを含む）。
struct Rig {
    _root: TempRoot,
    root_path: PathBuf,
    id: ContainerId,
    slot: SignalSlot,
    signals: Arc<Mutex<Vec<u8>>>,
    exited: Arc<AtomicBool>,
    stop_monitor: Arc<AtomicBool>,
    monitor: Option<std::thread::JoinHandle<()>>,
    server: Option<ControlServer>,
    listener: Option<ControlListener>,
}

impl Rig {
    /// `with_process` が偽なら起動ハンドルを登録しない（スロットは空）。`run_monitor` が偽なら監視役を回さない。
    fn start(tag: &str, with_process: bool, run_monitor: bool, config: ServeConfig) -> Self {
        let root = TempRoot::new(tag);
        let dir = root.0.join(tag);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let id = ContainerId::new(tag).unwrap();
        let listener = ControlListener::bind(&root.0, &id).unwrap();
        let slot = SignalSlot::new();
        let signals = Arc::new(Mutex::new(Vec::new()));
        let exited = Arc::new(AtomicBool::new(false));
        let stop_monitor = Arc::new(AtomicBool::new(false));
        let process = with_process.then(|| {
            ControlledProcess::new(
                Box::new(Fake {
                    signals: Arc::clone(&signals),
                    exited: Arc::clone(&exited),
                }),
                slot.clone(),
            )
        });
        let monitor = process.map(|p| (p, run_monitor)).map(|(p, run)| {
            let stop = Arc::clone(&stop_monitor);
            if run {
                std::thread::spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        let _ = p.wait(Duration::from_millis(100));
                    }
                })
            } else {
                // 監視役が wait を呼ばない状態を作る（ハンドルは保持したまま止まっている）。
                std::thread::spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    // 停止後に 1 回だけ回す（期限切れの要求が送られないことの確認用）。
                    let _ = p.wait(Duration::from_millis(1));
                })
            }
        });
        let server = ControlServer::spawn(
            listener.try_clone_listener().unwrap(),
            slot.clone(),
            effective_uid().unwrap(),
            config,
            Arc::new(ControlObserver::new(None, None)),
        )
        .unwrap();
        Self {
            root_path: root.0.clone(),
            _root: root,
            id,
            slot,
            signals,
            exited,
            stop_monitor,
            monitor,
            server: Some(server),
            listener: Some(listener),
        }
    }

    fn signaler(&self) -> ControlSignaler {
        ControlSignaler::new(self.root_path.clone())
    }

    fn signal(&self, pid: u32, sig: u8, within: Duration) -> Result<(), TraitError> {
        self.signaler().signal(
            &self.id,
            NonZeroU32::new(pid).unwrap(),
            Signal::new(sig).unwrap(),
            Instant::now() + within,
        )
    }

    fn recorded(&self) -> Vec<u8> {
        self.signals.lock().unwrap().clone()
    }

    fn socket(&self) -> PathBuf {
        self.root_path
            .join(self.id.as_str())
            .join(CONTROL_SOCKET_NAME)
    }

    fn finish(&mut self) {
        self.stop_monitor.store(true, Ordering::SeqCst);
        if let Some(m) = self.monitor.take() {
            m.join().unwrap();
        }
        drop(self.server.take());
        drop(self.listener.take());
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.finish();
    }
}

/// SUP-1・SEC-1: 正常系。pid が一致すればシグナル 15 が起動ハンドルへ届く（番号は具体値で照合）。
#[test]
fn sup1_sec1_signal_is_delivered_to_the_launched_process() {
    let rig = Rig::start("normal", true, true, ServeConfig::default());
    rig.signal(PID, 15, Duration::from_secs(2)).unwrap();
    assert_eq!(rig.recorded(), vec![15]);
    rig.signal(PID, 9, Duration::from_secs(2)).unwrap();
    assert_eq!(rig.recorded(), vec![15, 9]);
}

/// SUP-1・SEC-1: pid 不一致は送らず、固定文言の FAILED_PRECONDITION を返す。
#[test]
fn sup1_sec1_pid_mismatch_is_rejected_without_signal() {
    let rig = Rig::start("pidmis", true, true, ServeConfig::default());
    let e = rig.signal(PID + 1, 15, Duration::from_secs(2)).unwrap_err();
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    assert_eq!(
        e.message(),
        "the process id does not match the launched process"
    );
    assert!(rig.recorded().is_empty());
}

/// SUP-1: ハンドルが無い（スロットが空）ときと、終了済みのときの構造化エラー。
#[test]
fn sup1_no_handle_and_exited_are_failed_precondition() {
    let rig = Rig::start("nohandle", false, false, ServeConfig::default());
    let e = rig.signal(PID, 15, Duration::from_secs(2)).unwrap_err();
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    assert_eq!(e.message(), "the supervisor holds no launched process");

    let rig = Rig::start("exited", true, true, ServeConfig::default());
    rig.exited.store(true, Ordering::SeqCst);
    // 監視役が終了を検知してスロットが Exited になるまで待つ。
    let deadline = Instant::now() + Duration::from_secs(3);
    let e = loop {
        let e = rig.signal(PID, 15, Duration::from_secs(1)).unwrap_err();
        if e.message() == "the container process has already exited" || Instant::now() > deadline {
            break e;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    assert_eq!(e.message(), "the container process has already exited");
    assert!(rig.recorded().is_empty());
}

/// SEC-1: 別 uid 相当の接続は、何も書かずに切断する（Hello も送らない）。
#[test]
fn sec1_peer_with_other_uid_is_disconnected_without_a_byte() {
    assert!(!peer_allowed(1000, 1001));
    assert!(peer_allowed(1000, 1000));

    let euid = effective_uid().unwrap();
    let slot = SignalSlot::new();
    let (mut client, server_side) = UnixStream::pair().unwrap();
    let handle = std::thread::spawn(move || {
        let peer = PeerCred {
            pid: 1,
            uid: euid.wrapping_add(1),
            gid: 0,
        };
        serve_connection(
            server_side,
            peer,
            euid,
            &slot,
            &ServeConfig::default(),
            &Arc::new(ControlObserver::new(None, None)),
        );
    });
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(client.read(&mut buf).unwrap(), 0, "expected EOF");
    handle.join().unwrap();
}

/// 受け取ったレコードを溜める監査 sink（試験用）。
struct CollectSink(Mutex<Vec<AuditRecord>>);

impl AuditSink for CollectSink {
    fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
        self.0.lock().unwrap().push(record.clone());
        Ok(())
    }
}

/// SEC-4・SEC-1: 別 uid の接続拒否は監査の記録先に 1 件記録される（layer = control_channel・理由トークンのみ）。
#[test]
fn sec4_peer_uid_mismatch_is_recorded_to_the_audit_sink() {
    let euid = effective_uid().unwrap();
    let sink = Arc::new(CollectSink(Mutex::new(Vec::new())));
    let observer = Arc::new(ControlObserver::new(
        Some(Arc::clone(&sink) as Arc<dyn AuditSink>),
        Some(ContainerId::new("audited").unwrap()),
    ));
    let (_client, server_side) = UnixStream::pair().unwrap();
    serve_connection(
        server_side,
        PeerCred {
            pid: 1,
            uid: euid.wrapping_add(1),
            gid: 0,
        },
        euid,
        &SignalSlot::new(),
        &ServeConfig::default(),
        &observer,
    );
    let recs = sink.0.lock().unwrap();
    assert_eq!(recs.len(), 1);
    let rec = recs.first().unwrap();
    assert_eq!(rec.layer(), AuditLayer::ControlChannel);
    assert_eq!(rec.reason().unwrap().as_str(), "control_peer_uid_mismatch");
    assert_eq!(rec.container_id().unwrap().as_str(), "audited");
}

/// 検証済みの同じ uid の相手として 1 接続を処理する。
fn serve_as_same_uid(server_side: UnixStream, observer: &Arc<ControlObserver>) {
    let euid = effective_uid().unwrap();
    serve_connection(
        server_side,
        PeerCred {
            pid: 1,
            uid: euid,
            gid: 0,
        },
        euid,
        &SignalSlot::new(),
        &ServeConfig::default(),
        observer,
    );
}

/// SUP-8・REPAIR-4: 1 バイトも送らずに閉じた接続（孤児の走査の probe）は失敗に数えない。Hello の書き込みが相手の切断で
/// 失敗する順（先に閉じる）・Hello を読み切って閉じる順・Hello を読み残して閉じる順（Linux の read は `ECONNRESET`）で照合する。
#[test]
fn sup8_5510_silent_close_is_a_probe_not_a_failure() {
    let observer = Arc::new(ControlObserver::new(None, None));
    let (client, server_side) = UnixStream::pair().unwrap();
    drop(client);
    serve_as_same_uid(server_side, &observer);

    let (mut client, server_side) = UnixStream::pair().unwrap();
    let serving = std::thread::spawn({
        let observer = Arc::clone(&observer);
        move || serve_as_same_uid(server_side, &observer)
    });
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut hello = [0u8; HEADER_LEN];
    client.read_exact(&mut hello).unwrap();
    drop(client);
    serving.join().unwrap();

    // 1 バイトだけ読めば Hello は書き込み済み。残りを受信キューに残したまま閉じる。
    let (mut client, server_side) = UnixStream::pair().unwrap();
    let serving = std::thread::spawn({
        let observer = Arc::clone(&observer);
        move || serve_as_same_uid(server_side, &observer)
    });
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut first = [0u8; 1];
    client.read_exact(&mut first).unwrap();
    drop(client);
    serving.join().unwrap();

    let name = OpName::new("control_signal").unwrap();
    let counted = observer.recorder().snapshot_op(&name);
    assert_eq!(counted.map(|s| (s.success(), s.failure())), None);
}

/// REPAIR-4: 要求の成功・失敗件数とレイテンシが `OpRecorder` に集計される。
#[test]
fn repair4_requests_are_counted_with_latency() {
    let euid = effective_uid().unwrap();
    let observer = Arc::new(ControlObserver::new(None, None));
    // 不正な要求（ヘッダの途中で EOF）は失敗として数える。
    let (mut client, server_side) = UnixStream::pair().unwrap();
    client.write_all(b"F").unwrap();
    drop(client);
    serve_connection(
        server_side,
        PeerCred {
            pid: 1,
            uid: euid,
            gid: 0,
        },
        euid,
        &SignalSlot::new(),
        &ServeConfig::default(),
        &observer,
    );
    let name = OpName::new("control_signal").unwrap();
    let stats = observer.recorder().snapshot_op(&name).expect("recorded");
    assert_eq!((stats.success(), stats.failure()), (0, 1));
    assert!(stats.latency().is_some());
}

/// REPAIR-2・SEC-1: 長すぎる要求（payload_len = 4096）は payload を読まずに TooLarge で拒否する。
#[test]
fn repair2_sec1_oversized_request_is_rejected_with_too_large() {
    let rig = Rig::start("toolarge", true, true, ServeConfig::default());
    let mut s = UnixStream::connect(rig.socket()).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut hello = [0u8; HEADER_LEN];
    s.read_exact(&mut hello).unwrap();
    assert_eq!(hello, [b'F', b'C', b'S', b'C', 1, 1, 0, 0]);
    // magic・version・kind(2) は正しく、payload_len だけ 4096。
    s.write_all(&[b'F', b'C', b'S', b'C', 1, 2, 0x10, 0x00])
        .unwrap();
    let mut resp = [0u8; RESPONSE_LEN];
    s.read_exact(&mut resp).unwrap();
    assert_eq!(resp, [b'F', b'C', b'S', b'C', 1, 3, 0, 1, 7]);
    let mut rest = [0u8; 1];
    assert_eq!(s.read(&mut rest).unwrap(), 0, "connection must be closed");
    assert!(rig.recorded().is_empty());
}

/// REPAIR-5: 期限切れ (a) 要求を送ってこないクライアントは、読み取り期限で切られる。
#[test]
fn repair5_silent_client_is_cut_off_at_the_read_deadline() {
    let config = ServeConfig {
        read_deadline: Duration::from_millis(50),
        ..ServeConfig::default()
    };
    let rig = Rig::start("silent", true, true, config);
    let mut s = UnixStream::connect(rig.socket()).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut hello = [0u8; HEADER_LEN];
    s.read_exact(&mut hello).unwrap();
    let started = Instant::now();
    let mut resp = [0u8; RESPONSE_LEN];
    s.read_exact(&mut resp).unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(
        ResponseFrame::decode_payload(&[resp[RESPONSE_LEN - 1]]).reason,
        ControlReason::Malformed
    );
    assert!(rig.recorded().is_empty());
}

/// REPAIR-5: 期限切れ (b) クライアントの期限がすでに過ぎていれば接続せず TIMEOUT。
#[test]
fn repair5_expired_deadline_returns_timeout_without_connecting() {
    let rig = Rig::start("expired", true, true, ServeConfig::default());
    let e = rig
        .signaler()
        .signal(
            &rig.id,
            NonZeroU32::new(PID).unwrap(),
            Signal::SIGTERM,
            Instant::now(),
        )
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::Timeout);
    assert!(rig.recorded().is_empty());
}

/// REPAIR-5・SEC-1: 期限切れ (c) 監視役が wait を呼ばないまま期限が過ぎたら TIMEOUT で、
/// その後に wait を回してもシグナルは届かない。
#[test]
fn repair5_sec1_signal_is_not_delivered_after_the_deadline() {
    let mut rig = Rig::start("late", true, false, ServeConfig::default());
    let e = rig.signal(PID, 15, Duration::from_millis(300)).unwrap_err();
    assert_eq!(e.code(), ErrorCode::Timeout);
    // 監視役を再開させる（停止要求後に 1 回だけ wait を回す）。
    rig.finish();
    assert!(rig.recorded().is_empty());
}

/// 起動のたびに失敗する relauncher（install の結線の試験用）。
struct NoRelaunch;

impl Relauncher for NoRelaunch {
    fn relaunch(&self, _timeout: Duration) -> Result<Box<dyn LaunchedProcess>, TraitError> {
        Err(TraitError::new(ErrorCode::Internal, "no relaunch"))
    }
}

fn running_with(fake: Fake) -> Running {
    Running {
        process: Box::new(fake),
        relauncher: Arc::new(NoRelaunch),
        instance: None,
        logs: None,
        seccomp: None,
        kill_all_on_init_exit: false,
        placement: None,
        network: None,
    }
}

/// SUP-1・SEC-1: `install` が起動ハンドルを包み、監視役の wait 経由でシグナル 15 が届く。
/// ハンドルを落とすとソケットが消え、停止は要求されない。
#[test]
fn sup1_sec1_install_wires_process_and_cleans_up() {
    let root = TempRoot::new("install");
    let dir = root.0.join("inst");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let id = ContainerId::new("inst").unwrap();
    let signals = Arc::new(Mutex::new(Vec::new()));
    let fake = Fake {
        signals: Arc::clone(&signals),
        exited: Arc::new(AtomicBool::new(false)),
    };
    let stop = StopToken::new();
    let (running, handle) = install(&root.0, &id, running_with(fake), &stop, None);
    assert!(!stop.is_stop_requested());
    let process = running.process;
    let done = Arc::new(AtomicBool::new(false));
    let monitor = {
        let done = Arc::clone(&done);
        std::thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                let _ = process.wait(Duration::from_millis(100));
            }
        })
    };
    ControlSignaler::new(root.0.clone())
        .signal(
            &id,
            NonZeroU32::new(PID).unwrap(),
            Signal::new(15).unwrap(),
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
    assert_eq!(*signals.lock().unwrap(), vec![15]);
    done.store(true, Ordering::SeqCst);
    monitor.join().unwrap();
    drop(handle);
    assert!(std::fs::symlink_metadata(dir.join(CONTROL_SOCKET_NAME)).is_err());
}

/// SEC-1・SUP-1: 作成に失敗（状態ディレクトリが緩い）したら、停止できないコンテナを残さず停止を要求する。
#[test]
fn sec1_install_failure_requests_stop_fail_closed() {
    let root = TempRoot::new("installfail");
    let dir = root.0.join("loose");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let id = ContainerId::new("loose").unwrap();
    let fake = Fake {
        signals: Arc::new(Mutex::new(Vec::new())),
        exited: Arc::new(AtomicBool::new(false)),
    };
    let stop = StopToken::new();
    let (_running, handle) = install(&root.0, &id, running_with(fake), &stop, None);
    assert!(stop.is_stop_requested());
    // SUP-1・REPAIR-4: 失敗は構造化エラーで返り、回収後の終了コード 0 を非 0 へ上書きする。
    let failure = handle.failure().expect("install must report the failure");
    assert_eq!(failure.code(), ErrorCode::PermissionDenied);
    assert_ne!(handle.exit_code(0), 0);
    assert_eq!(handle.exit_code(7), 7);
    assert!(std::fs::symlink_metadata(dir.join(CONTROL_SOCKET_NAME)).is_err());
}

/// SUP-1: ハンドル保持側が終わる（`ControlHandle` の drop 相当）とソケットが消える。
#[test]
fn sup1_socket_is_removed_when_the_channel_is_dropped() {
    let mut rig = Rig::start("cleanup", true, true, ServeConfig::default());
    assert!(std::fs::symlink_metadata(rig.socket()).is_ok());
    rig.finish();
    assert!(std::fs::symlink_metadata(rig.socket()).is_err());
}

/// SUP-1・SUP-3・CORE-1・#2043: 再 launch の間だけ accept スレッドを止められる。止めている間は listener（ソケットの
/// 実体）を保ったまま接続が backlog に積まれ、再開の後に同じ検証で処理される。
#[test]
fn sup3_2043_pause_keeps_the_socket_and_resume_serves_queued_requests() {
    use fandhe_container_supervisor::control::server::PausableServer;
    use std::os::unix::fs::MetadataExt as _;

    let root = TempRoot::new("pause");
    let dir = root.0.join("pause");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let id = ContainerId::new("pause").unwrap();
    let listener = ControlListener::bind(&root.0, &id).unwrap();
    let slot = SignalSlot::new();
    let signals = Arc::new(Mutex::new(Vec::new()));
    let exited = Arc::new(AtomicBool::new(false));
    let process = ControlledProcess::new(
        Box::new(Fake {
            signals: Arc::clone(&signals),
            exited: Arc::clone(&exited),
        }),
        slot.clone(),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let stop_monitor = Arc::clone(&stop);
    let monitor = std::thread::spawn(move || {
        while !stop_monitor.load(Ordering::SeqCst) {
            let _ = process.wait(Duration::from_millis(50));
        }
    });
    let server = PausableServer::spawn(
        listener.try_clone_listener().unwrap(),
        slot,
        effective_uid().unwrap(),
        ServeConfig::default(),
        Arc::new(ControlObserver::new(None, None)),
    )
    .unwrap();
    let socket = root.0.join(id.as_str()).join(CONTROL_SOCKET_NAME);
    let before = std::fs::metadata(&socket).unwrap().ino();
    let signaler = ControlSignaler::new(root.0.clone());

    server.pause(Duration::from_secs(2)).unwrap();
    // 止めたままでもソケットは同じ実体で残る(unlink も rebind もしない)。
    assert_eq!(std::fs::metadata(&socket).unwrap().ino(), before);
    let signal_id = id.clone();
    let client = std::thread::spawn(move || {
        signaler.signal(
            &signal_id,
            NonZeroU32::new(PID).unwrap(),
            Signal::new(15).unwrap(),
            Instant::now() + Duration::from_secs(5),
        )
    });
    // 止めている間は処理されない。
    std::thread::sleep(Duration::from_millis(300));
    assert!(signals.lock().unwrap().is_empty());
    server.resume().unwrap();
    client.join().unwrap().unwrap();
    assert_eq!(*signals.lock().unwrap(), vec![15]);
    assert_eq!(std::fs::metadata(&socket).unwrap().ino(), before);

    stop.store(true, Ordering::SeqCst);
    monitor.join().unwrap();
    server.shutdown();
    drop(listener);
}
// ---- 終了の購読（ExitWatchRequest。SUP-1・CRI-1・REPAIR-5・#3683） ----

use fandhe_container_supervisor::control::{ControlExitWatcher, ExitNotifier, ExitWatchOutcome};

fn never() -> bool {
    false
}

fn watcher(rig: &Rig) -> ControlExitWatcher {
    ControlExitWatcher::new(rig.root_path.clone())
}

fn nz(pid: u32) -> NonZeroU32 {
    NonZeroU32::new(pid).unwrap()
}

/// SUP-1・CRI-1・#3683: 購読中にコンテナが終了すると、通知で起きる。終了の合図から 500ms 未満で戻る（照会間隔 100ms の
/// 既定ではなく、サーバが接続を閉じて起こす経路を実 UDS で通す）。
#[test]
fn sup1_3683_exit_watch_wakes_on_exit() {
    let rig = Rig::start("xw-wake", true, true, ServeConfig::default());
    let w = watcher(&rig);
    let id = rig.id.clone();
    let handle = std::thread::spawn(move || {
        let outcome = w.watch(
            &id,
            nz(PID),
            Instant::now() + Duration::from_secs(30),
            &never,
        );
        (outcome, Instant::now())
    });
    std::thread::sleep(Duration::from_millis(200));
    let signaled = Instant::now();
    rig.exited.store(true, Ordering::SeqCst);
    let (outcome, woke) = handle.join().unwrap();
    assert_eq!(outcome, ExitWatchOutcome::Woken);
    let latency = woke.saturating_duration_since(signaled);
    assert!(latency < Duration::from_millis(500), "{latency:?}");
}

/// SUP-1・#3683: 既に終了したスロットへの購読は、待たずに `Woken`（ContainerExited の応答）。
#[test]
fn sup1_3683_exit_watch_on_exited_slot_returns_immediately() {
    let rig = Rig::start("xw-exited", true, true, ServeConfig::default());
    rig.exited.store(true, Ordering::SeqCst);
    let w = watcher(&rig);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let started = Instant::now();
        let outcome = w.watch(
            &rig.id,
            nz(PID),
            Instant::now() + Duration::from_secs(30),
            &never,
        );
        let took = started.elapsed();
        if outcome == ExitWatchOutcome::Woken && took < Duration::from_millis(300) {
            break;
        }
        assert!(Instant::now() < deadline, "{outcome:?} {took:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// SUP-1・SEC-1・#3683: pid 不一致は `PidChanged`、ハンドルが無ければ `NoSupervisor`。
#[test]
fn sup1_3683_exit_watch_pid_mismatch_and_no_handle() {
    let rig = Rig::start("xw-mis", true, true, ServeConfig::default());
    let until = Instant::now() + Duration::from_secs(5);
    assert_eq!(
        watcher(&rig).watch(&rig.id, nz(PID + 1), until, &never),
        ExitWatchOutcome::PidChanged
    );
    let empty = Rig::start("xw-empty", false, false, ServeConfig::default());
    assert_eq!(
        watcher(&empty).watch(&empty.id, nz(PID), until, &never),
        ExitWatchOutcome::NoSupervisor
    );
}

/// REPAIR-5・#3683: 終了しないまま `until` を迎えると `Expired`。経過は 300ms 以上 800ms 未満。
#[test]
fn repair5_3683_exit_watch_expires_at_until() {
    let rig = Rig::start("xw-exp", true, true, ServeConfig::default());
    let started = Instant::now();
    let outcome = watcher(&rig).watch(
        &rig.id,
        nz(PID),
        started + Duration::from_millis(300),
        &never,
    );
    let took = started.elapsed();
    assert_eq!(outcome, ExitWatchOutcome::Expired);
    assert!(took >= Duration::from_millis(300), "{took:?}");
    assert!(took < Duration::from_millis(800), "{took:?}");
}

/// REPAIR-5・#3683: 購読中の取り消しは、フラグを立ててから 150ms 以内に `Cancelled` で戻る。
#[test]
fn repair5_3683_exit_watch_is_cancellable() {
    let rig = Rig::start("xw-cancel", true, true, ServeConfig::default());
    let flag = Arc::new(AtomicBool::new(false));
    let w = watcher(&rig);
    let id = rig.id.clone();
    let f = Arc::clone(&flag);
    let handle = std::thread::spawn(move || {
        let outcome = w.watch(
            &id,
            nz(PID),
            Instant::now() + Duration::from_secs(30),
            &|| f.load(Ordering::SeqCst),
        );
        (outcome, Instant::now())
    });
    std::thread::sleep(Duration::from_millis(150));
    let raised = Instant::now();
    flag.store(true, Ordering::SeqCst);
    let (outcome, back) = handle.join().unwrap();
    assert_eq!(outcome, ExitWatchOutcome::Cancelled);
    let took = back.saturating_duration_since(raised);
    assert!(took < Duration::from_millis(150), "{took:?}");
}

/// REPAIR-5・#3683: 預かる購読は 8 件まで。9 件目は `Transient`（Busy）で、購読者が去ると整理されて枠が空く。
#[test]
fn repair5_3683_exit_watchers_are_bounded_and_reclaimed() {
    let rig = Rig::start("xw-bound", true, true, ServeConfig::default());
    let flag = Arc::new(AtomicBool::new(false));
    let mut threads = Vec::new();
    for _ in 0..8 {
        let w = watcher(&rig);
        let id = rig.id.clone();
        let f = Arc::clone(&flag);
        threads.push(std::thread::spawn(move || {
            w.watch(
                &id,
                nz(PID),
                Instant::now() + Duration::from_secs(30),
                &|| f.load(Ordering::SeqCst),
            )
        }));
    }
    std::thread::sleep(Duration::from_millis(500));
    let ninth = watcher(&rig).watch(
        &rig.id,
        nz(PID),
        Instant::now() + Duration::from_millis(200),
        &never,
    );
    assert_eq!(ninth, ExitWatchOutcome::Transient);
    flag.store(true, Ordering::SeqCst);
    for t in threads {
        assert_eq!(t.join().unwrap(), ExitWatchOutcome::Cancelled);
    }
    // 相手が閉じた購読は accept ループの整理で落ち、枠が空く。
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let outcome = watcher(&rig).watch(
            &rig.id,
            nz(PID),
            Instant::now() + Duration::from_millis(150),
            &never,
        );
        if outcome == ExitWatchOutcome::Expired {
            break;
        }
        assert!(Instant::now() < deadline, "{outcome:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// SUP-1・REPAIR-5・#5088: 購読の終了・期限・切断には、`poll_interval` を待たずに応じる。
#[test]
fn sup1_5088_exit_watch_events_do_not_wait_for_the_poll_interval() {
    let config = ServeConfig {
        poll_interval: Duration::from_secs(60),
        ..ServeConfig::default()
    };
    let rig = Rig::start("xw-event", true, true, config);
    let limit = Duration::from_secs(5);
    let subscribe = |hold: Duration| {
        let mut s = UnixStream::connect(rig.socket()).unwrap();
        s.set_read_timeout(Some(limit)).unwrap();
        s.read_exact(&mut [0u8; HEADER_LEN]).unwrap();
        let request = ExitWatchRequestFrame::new(nz(PID), hold).unwrap();
        s.write_all(&request.encode()).unwrap();
        let mut response = [0u8; RESPONSE_LEN];
        s.read_exact(&mut response).unwrap();
        assert_eq!(
            ResponseFrame::decode_payload(&[response[RESPONSE_LEN - 1]]).reason,
            ControlReason::Ok
        );
        s
    };

    let mut kept = subscribe(Duration::from_secs(30));
    let closed = subscribe(Duration::from_secs(30));
    assert_eq!(rig.slot.exit_watcher_count(), 2);
    drop(closed);
    let deadline = Instant::now() + limit;
    while rig.slot.exit_watcher_count() != 1 {
        assert!(Instant::now() < deadline, "closed watcher is still held");
        std::thread::sleep(Duration::from_millis(5));
    }

    let mut expiring = subscribe(Duration::from_millis(1));
    assert_eq!(expiring.read(&mut [0u8; 1]).expect("expiry"), 0);
    assert_eq!(rig.slot.exit_watcher_count(), 1);

    rig.exited.store(true, Ordering::SeqCst);
    assert_eq!(kept.read(&mut [0u8; 1]).expect("exit"), 0);
}

/// SUP-1・CRI-1・#3683: 起動ハンドルの解放（スロットの clear）でも購読は閉じられ、購読者は起きる。
#[test]
fn sup1_3683_exit_watch_wakes_when_the_handle_is_released() {
    let mut rig = Rig::start("xw-clear", true, true, ServeConfig::default());
    let w = watcher(&rig);
    let id = rig.id.clone();
    let handle = std::thread::spawn(move || {
        w.watch(
            &id,
            nz(PID),
            Instant::now() + Duration::from_secs(30),
            &never,
        )
    });
    std::thread::sleep(Duration::from_millis(200));
    rig.stop_monitor.store(true, Ordering::SeqCst);
    rig.monitor.take().unwrap().join().unwrap();
    assert_eq!(handle.join().unwrap(), ExitWatchOutcome::Woken);
}

/// SUP-1・#3683: 状態ディレクトリはあるが socket が無い構成は、500ms の再試行窓を使わず 100ms 未満で `NoSupervisor`。
#[test]
fn sup1_3683_exit_watch_without_socket_does_not_wait_for_retry_window() {
    let root = TempRoot::new("xw-nosock");
    let dir = root.0.join("c");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let id = ContainerId::new("c").unwrap();
    let started = Instant::now();
    let outcome = ControlExitWatcher::new(root.0.clone()).watch(
        &id,
        nz(PID),
        started + Duration::from_secs(5),
        &never,
    );
    assert_eq!(outcome, ExitWatchOutcome::NoSupervisor);
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "{:?}",
        started.elapsed()
    );
}

/// SUP-1・#3683: kind 8 を知らない古い supervisor（`Malformed` を返す）には `NoSupervisor`（照会へ退避させる）。
#[test]
fn sup1_3683_exit_watch_against_old_supervisor_is_no_supervisor() {
    use fandhe_container_supervisor::control::protocol::encode_hello;
    let root = TempRoot::new("xw-old");
    let dir = root.0.join("c");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(dir.join(CONTROL_SOCKET_NAME)).unwrap();
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&encode_hello()).unwrap();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).unwrap();
        s.write_all(
            &ResponseFrame {
                reason: ControlReason::Malformed,
            }
            .encode(),
        )
        .unwrap();
        n
    });
    let id = ContainerId::new("c").unwrap();
    let outcome = ControlExitWatcher::new(root.0.clone()).watch(
        &id,
        nz(PID),
        Instant::now() + Duration::from_secs(5),
        &never,
    );
    assert_eq!(outcome, ExitWatchOutcome::NoSupervisor);
    // 要求は 20 バイト（ヘッダ 8 + pid 4 + hold 8）。
    assert_eq!(server.join().unwrap(), 20);
}

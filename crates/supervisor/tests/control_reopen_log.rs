//! 制御チャネルの CRI ログの開き直し（ReopenLogRequest。kind 10）の結合試験
//! （CRI-2・SUP-7・REPAIR-4・REPAIR-5・REPAIR-12・#4652）。
//!
//! 実際の UDS の上で、`ControlReopenLog`（クライアント入口）→ `ControlServer` → `SignalSlot` → `CaptureHub` →
//! `TeeLogSink` → `CriFileSink` を通し、kubelet と同じ手順（rename → 開き直し）で新しいファイルへ追記が再開することを
//! 具体値で照合する。root・実コンテナは不要で既定のテスト集合で動く。

#![cfg(target_os = "linux")]

use std::io::{Read as _, Write as _};
use std::num::NonZeroU32;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use fandhe_container_core::oci_runtime::{ContainerOutput, LaunchedProcess, ProcessExit};
use fandhe_container_core::traits::{ContainerId, ContainerLogPath, ErrorCode, TraitError};
use fandhe_container_supervisor::control::ControlReopenLog;
use fandhe_container_supervisor::control::listener::{ControlListener, effective_uid};
use fandhe_container_supervisor::control::observe::ControlObserver;
use fandhe_container_supervisor::control::protocol::{
    CancelRestartRequestFrame, ControlReason, HEADER_LEN, REOPEN_LOG_REQUEST_LEN, RESPONSE_LEN,
    ReopenLogRequestFrame, ResponseFrame, SignalDeadline, encode_hello,
};
use fandhe_container_supervisor::control::server::{ControlServer, ServeConfig};
use fandhe_container_supervisor::control::target::{ControlledProcess, SignalSlot};
use fandhe_container_supervisor::log_pipeline::CaptureHub;
use fandhe_container_supervisor::logs::cri::{CRI_LOG_MAX_BYTES, CriFileSink, TeeLogSink};
use fandhe_container_supervisor::logs::{
    LinePart, LogSink, MAX_LINE_BYTES, MemoryLogSink, QueuedLogSink, ReopenGate, RetiredWriter,
    SinkOutcome, StreamKind,
};

/// 終了の旗を立てると `wait` が終了を返す偽のプロセス。
struct Fake(Arc<AtomicBool>);

impl LaunchedProcess for Fake {
    fn pid(&self) -> NonZeroU32 {
        NonZeroU32::new(4321).unwrap()
    }
    fn wait(&self, timeout: Duration) -> Result<Option<ProcessExit>, TraitError> {
        if self.0.load(Ordering::SeqCst) {
            return Ok(Some(ProcessExit::Exited(0)));
        }
        std::thread::sleep(timeout.min(Duration::from_millis(5)));
        Ok(None)
    }
    fn terminate(&self, _timeout: Duration) -> Result<(), TraitError> {
        Ok(())
    }
}

struct TempRoot(PathBuf);

impl TempRoot {
    /// 0750 で排他的に作る（CRI ログの親ディレクトリ検査を通すため group 書き込みなし）。
    fn new(tag: &str) -> Self {
        use std::os::unix::fs::DirBuilderExt as _;
        for attempt in 0..64u32 {
            let n = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let p = std::env::temp_dir().join(format!(
                "fc-rol-it-{tag}-{}-{n}-{attempt}",
                std::process::id()
            ));
            match std::fs::DirBuilder::new().mode(0o750).create(&p) {
                Ok(()) => return Self(std::fs::canonicalize(&p).unwrap()),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create temp root: {e}"),
            }
        }
        panic!("could not create a unique temp root");
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Rig {
    root: TempRoot,
    id: ContainerId,
    log: PathBuf,
    rotated: PathBuf,
    sink: Arc<dyn LogSink>,
    hub: Arc<CaptureHub>,
    process: Option<ControlledProcess>,
    exited: Arc<AtomicBool>,
    _server: ControlServer,
    _listener: ControlListener,
}

/// CRI ログのパスから sink を作る関数（`Rig::start_with` の注入口）。
type SinkFactory<'a> = &'a dyn Fn(&ContainerLogPath) -> Arc<dyn LogSink>;

impl Rig {
    /// `cri`: CRI ログ付き（Tee）か。`running`: 稼働中のハンドルを持たせるか。
    fn start(tag: &str, cri: bool, running: bool) -> Self {
        Self::start_with(tag, cri, running, None)
    }

    /// `custom`: 指定すると CRI ログのパスからこの関数で作った sink を使う（止まる sink・包んだ sink の注入用）。
    fn start_with(tag: &str, cri: bool, running: bool, custom: Option<SinkFactory<'_>>) -> Self {
        use std::os::unix::fs::DirBuilderExt as _;
        let root = TempRoot::new(tag);
        let state = root.0.join("state");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&state)
            .unwrap();
        let id = ContainerId::new(tag).unwrap();
        let dir = state.join(id.as_str());
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let listener = ControlListener::bind(&state, &id).unwrap();

        let logs = root.0.join("logs");
        std::fs::DirBuilder::new()
            .mode(0o750)
            .create(&logs)
            .unwrap();
        let log = logs.join("0.log");
        let rotated = logs.join("0.log.1");
        let path = ContainerLogPath::new(log.to_str().unwrap().to_owned()).unwrap();
        let sink: Arc<dyn LogSink> = if let Some(c) = custom {
            c(&path)
        } else if cri {
            Arc::new(TeeLogSink::new(
                Arc::new(MemoryLogSink::default()),
                Arc::new(CriFileSink::open(&path).unwrap()),
            ))
        } else {
            Arc::new(MemoryLogSink::default())
        };
        let hub = Arc::new(CaptureHub::new(Arc::clone(&sink)));
        let slot = SignalSlot::new().with_output_capture(Some(Arc::clone(&hub)));
        let exited = Arc::new(AtomicBool::new(false));
        let process = running
            .then(|| ControlledProcess::new(Box::new(Fake(Arc::clone(&exited))), slot.clone()));
        let server = ControlServer::spawn(
            listener.try_clone_listener().unwrap(),
            slot,
            effective_uid().unwrap(),
            ServeConfig::default(),
            Arc::new(ControlObserver::new(None, None)),
        )
        .unwrap();
        Self {
            root,
            id,
            log,
            rotated,
            sink,
            hub,
            process,
            exited,
            _server: server,
            _listener: listener,
        }
    }

    fn state(&self) -> PathBuf {
        self.root.0.join("state")
    }

    fn reopen(&self) -> Result<(), TraitError> {
        ControlReopenLog::new(self.state()).reopen(
            &self.id,
            Instant::now() + Duration::from_secs(5),
            &NOT_CANCELLED,
            &|_| {},
        )
    }
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap()
}

/// 行（`<ts> stdout F <text>`）の本文だけを並べる。
fn texts(p: &Path) -> Vec<String> {
    read(p)
        .lines()
        .map(|l| l.splitn(4, ' ').nth(3).unwrap().to_owned())
        .collect()
}

/// CRI-2・SUP-7・#4652: 稼働中のコンテナは rename の後の開き直しで新しいファイルへ追記が再開し、旧ファイルは変わらない。
#[test]
fn cri2_sup7_4652_running_reopen_resumes_on_new_file() {
    let rig = Rig::start("run", true, true);
    rig.sink.append(StreamKind::Stdout, b"before").unwrap();
    rig.sink.flush().unwrap();
    std::fs::rename(&rig.log, &rig.rotated).unwrap();
    assert!(!rig.log.exists());
    rig.reopen().unwrap();
    rig.sink.append(StreamKind::Stdout, b"after").unwrap();
    rig.sink.flush().unwrap();
    assert_eq!(texts(&rig.rotated), vec!["before"]);
    assert_eq!(texts(&rig.log), vec!["after"]);
}

/// CRI-2・#4652: 稼働中でない（ハンドル無し・終了後）は `FailedPrecondition`: `container is not running` で、
/// 新しいファイルを作らない。
#[test]
fn cri2_4652_not_running_is_refused_and_creates_no_file() {
    let rig = Rig::start("idle", true, false);
    std::fs::rename(&rig.log, &rig.rotated).unwrap();
    let e = rig.reopen().unwrap_err();
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    assert_eq!(e.message(), "container is not running");
    assert!(!rig.log.exists());

    // 稼働中だったハンドルを落とした後も同じ。
    let mut rig = Rig::start("gone", true, true);
    rig.process.take();
    std::fs::rename(&rig.log, &rig.rotated).unwrap();
    let e = rig.reopen().unwrap_err();
    assert_eq!(e.message(), "container is not running");
    assert!(!rig.log.exists());
}

/// CRI-2・#4652: CRI ログのパスが無い構成は `FailedPrecondition`: `the container has no CRI log path`。
#[test]
fn cri2_4652_no_cri_log_path_is_failed_precondition() {
    let rig = Rig::start("nocri", false, true);
    let e = rig.reopen().unwrap_err();
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    assert_eq!(e.message(), "the container has no CRI log path");
}

/// CRI-2・#4652: 開けない（親が消えた）ときは `FailedPrecondition`: `the cri log file cannot be reopened`。
/// 既存の書き込み先（rename 済みの旧ファイル）は変わらず追記でき、新しいファイルは作られない。
#[test]
fn cri2_4652_failed_reopen_keeps_old_writer_and_creates_nothing() {
    let rig = Rig::start("fail", true, true);
    let sink = &rig.sink;
    sink.append(StreamKind::Stdout, b"one").unwrap();
    sink.flush().unwrap();
    let logs = rig.log.parent().unwrap().to_owned();
    let moved = rig.root.0.join("logs-moved");
    std::fs::rename(&logs, &moved).unwrap();
    let e = rig.reopen().unwrap_err();
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    assert_eq!(e.message(), "the cri log file cannot be reopened");
    assert!(!logs.exists());
    sink.append(StreamKind::Stdout, b"two").unwrap();
    sink.flush().unwrap();
    assert_eq!(texts(&moved.join("0.log")), vec!["one", "two"]);
}

/// 実の sink の開き直しの確定の前後で止まる包み。`at_gate` を送って `resume` を待つ（その間に試験がコンテナを終了させる）。
/// - `exit_first`: 新しいファイルの公開後の最初の関門の前（確定より先に終了する）
/// - そうでなければ: 確定が済んで応答を返す前
struct GateHookSink {
    inner: Arc<dyn LogSink>,
    log: std::path::PathBuf,
    paused: AtomicBool,
    exit_first: bool,
    at_gate: std::sync::Mutex<std::sync::mpsc::Sender<()>>,
    resume: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl GateHookSink {
    fn pause(&self) {
        self.at_gate.lock().unwrap().send(()).unwrap();
        self.resume
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .expect("sync point not reached: resume after the container exit");
    }
}

impl LogSink for GateHookSink {
    fn append(&self, stream: StreamKind, line: &[u8]) -> Result<(), TraitError> {
        self.inner.append(stream, line)
    }
    fn flush(&self) -> Result<(), TraitError> {
        self.inner.flush()
    }
    fn reopen(&self, deadline: Instant, gate: ReopenGate<'_>) -> Result<RetiredWriter, TraitError> {
        let result = self.inner.reopen(deadline, &|f| {
            if self.exit_first && self.log.exists() && !self.paused.swap(true, Ordering::SeqCst) {
                self.pause();
            }
            gate(f)
        });
        if !self.exit_first {
            self.pause();
        }
        result
    }
}

/// 確定の関門で終了と競合させた開き直しの結果と、logs ディレクトリの中身（名前の昇順）。
fn reopen_racing_exit(tag: &str, exit_first: bool) -> (Result<(), TraitError>, Vec<String>, Rig) {
    let (at_gate_tx, at_gate_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    let hook = std::sync::Mutex::new(Some((at_gate_tx, resume_rx)));
    let rig = Rig::start_with(
        tag,
        true,
        true,
        Some(&|path| {
            let (at_gate, resume) = hook.lock().unwrap().take().unwrap();
            Arc::new(GateHookSink {
                inner: Arc::new(TeeLogSink::new(
                    Arc::new(MemoryLogSink::default()),
                    Arc::new(CriFileSink::open(path).unwrap()),
                )),
                log: std::path::PathBuf::from(path.as_str()),
                paused: AtomicBool::new(false),
                exit_first,
                at_gate: std::sync::Mutex::new(at_gate),
                resume: std::sync::Mutex::new(resume),
            })
        }),
    );
    rig.sink.append(StreamKind::Stdout, b"before").unwrap();
    rig.sink.flush().unwrap();
    std::fs::rename(&rig.log, &rig.rotated).unwrap();
    let (state, id) = (rig.state(), rig.id.clone());
    let client = std::thread::spawn(move || {
        ControlReopenLog::new(state).reopen(
            &id,
            Instant::now() + Duration::from_secs(5),
            &NOT_CANCELLED,
            &|_| {},
        )
    });
    at_gate_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    // init の回収と同じ経路で終了遷移させる（`wait` が終了を返すと `Exited` になる）。
    rig.exited.store(true, Ordering::SeqCst);
    let exit = rig.process.as_ref().unwrap().wait(Duration::ZERO).unwrap();
    assert_eq!(exit, Some(ProcessExit::Exited(0)));
    resume_tx.send(()).unwrap();
    let result = client.join().unwrap();
    let mut names: Vec<String> = std::fs::read_dir(rig.log.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    (result, names, rig)
}

/// CRI-2・SUP-7・REPAIR-5・#4652: コンテナの終了と開き直しの確定が競合したとき、終了が確定より先なら関門が拒否し、
/// `FailedPrecondition`: `container is not running` で新しいファイル（一時ファイルを含む）を残さず、旧ファイルへの
/// 追記を続ける。確定が先なら成功し、新しいファイルへ切り替わる（終了は確定を取り消さない）。
#[test]
fn cri2_sup7_4652_exit_racing_reopen_commit() {
    let (result, names, rig) = reopen_racing_exit("exitfirst", true);
    let e = result.unwrap_err();
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    assert_eq!(e.message(), "container is not running");
    assert_eq!(names, vec!["0.log.1"]);
    rig.sink.append(StreamKind::Stdout, b"after").unwrap();
    rig.sink.flush().unwrap();
    assert_eq!(texts(&rig.rotated), vec!["before", "after"]);

    let (result, names, rig) = reopen_racing_exit("commitfirst", false);
    result.unwrap();
    assert_eq!(names, vec!["0.log", "0.log.1"]);
    rig.sink.append(StreamKind::Stdout, b"after").unwrap();
    rig.sink.flush().unwrap();
    assert_eq!(texts(&rig.rotated), vec!["before"]);
    assert_eq!(texts(&rig.log), vec!["after"]);
}

/// REPAIR-5・SUP-7・#4652: 古い supervisor が kind 10 に返す `Malformed`（と `TooLarge`・`UnsupportedVersion`）を
/// クライアントは `Unavailable` として扱う。
#[test]
fn sup7_4652_old_supervisor_malformed_is_unavailable() {
    use std::os::unix::fs::DirBuilderExt as _;
    for (i, reason) in [
        ControlReason::Malformed,
        ControlReason::TooLarge,
        ControlReason::UnsupportedVersion,
    ]
    .into_iter()
    .enumerate()
    {
        let root = TempRoot::new(&format!("old{i}"));
        let tag = format!("old{i}");
        let state = root.0.join("state");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&state)
            .unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(state.join(&tag))
            .unwrap();
        let id = ContainerId::new(&tag).unwrap();
        let listener = ControlListener::bind(&state, &id).unwrap();
        let l = listener.try_clone_listener().unwrap();
        l.set_nonblocking(true).unwrap();
        // 模擬サーバの待ちはすべて期限つき（REPAIR-5）。要求を観測できなければ `None` を返し、試験を失敗させる。
        let handle = std::thread::spawn(move || -> Option<[u8; REOPEN_LOG_REQUEST_LEN]> {
            let _keep = listener;
            let accept_deadline = Instant::now() + Duration::from_secs(10);
            let mut s = loop {
                match l.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= accept_deadline {
                            return None;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("accept failed: {e}"),
                }
            };
            s.set_nonblocking(false).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            s.write_all(&encode_hello()).ok()?;
            let mut req = [0u8; REOPEN_LOG_REQUEST_LEN];
            s.read_exact(&mut req).ok()?;
            s.write_all(&ResponseFrame { reason }.encode()).ok()?;
            Some(req)
        });
        let e = ControlReopenLog::new(state)
            .reopen(
                &id,
                Instant::now() + Duration::from_secs(5),
                &NOT_CANCELLED,
                &|_| {},
            )
            .unwrap_err();
        assert_eq!(e.code(), ErrorCode::Unavailable, "{reason:?}");
        assert_eq!(e.message(), "the supervisor control channel is unavailable");
        let req = handle
            .join()
            .unwrap()
            .expect("the mock supervisor observes the request");
        // 要求は kind 10・payload 8 で届いている。
        assert_eq!(
            req.get(..HEADER_LEN),
            Some(&[b'F', b'C', b'S', b'C', 1, 10, 0, 8][..])
        );
    }
}

/// REPAIR-5・#4652: supervisor 不在（ソケット無し）は `Unavailable`。
#[test]
fn sup7_4652_no_supervisor_is_unavailable() {
    use std::os::unix::fs::DirBuilderExt as _;
    let root = TempRoot::new("nosup");
    let state = root.0.join("state");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(state.join("nosup"))
        .unwrap();
    let id = ContainerId::new("nosup").unwrap();
    let e = ControlReopenLog::new(state)
        .reopen(
            &id,
            Instant::now() + Duration::from_secs(2),
            &NOT_CANCELLED,
            &|_| {},
        )
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::Unavailable);
}

/// 生の接続で kind 10 を送り、理由コードを読む（期限切れ・応答の形の照合用）。
#[test]
fn repair5_4652_raw_request_reason_codes() {
    let rig = Rig::start("raw", true, true);
    let path = rig.state().join(rig.id.as_str()).join("supervisor.sock");
    let exchange = |frame: &[u8]| {
        let mut s = UnixStream::connect(&path).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut hello = [0u8; HEADER_LEN];
        s.read_exact(&mut hello).unwrap();
        s.write_all(frame).unwrap();
        let mut resp = [0u8; RESPONSE_LEN];
        s.read_exact(&mut resp).unwrap();
        ControlReason::from_u8(*resp.last().unwrap()).unwrap()
    };
    let ok = ReopenLogRequestFrame {
        deadline: SignalDeadline::from_now(Duration::from_secs(3)).unwrap(),
    }
    .encode();
    assert_eq!(exchange(&ok), ControlReason::Ok);
    // 残りが 10 秒を超える期限は断る。
    let far = ReopenLogRequestFrame {
        deadline: SignalDeadline::from_now(Duration::from_secs(30)).unwrap(),
    }
    .encode();
    assert_eq!(exchange(&far), ControlReason::Malformed);
}

/// 生の接続で 1 要求を送り、理由コードを読む（応答が来ること自体が「受け付けられた」ことの照合）。
fn exchange_raw(path: &Path, frame: &[u8]) -> ControlReason {
    let mut s = UnixStream::connect(path).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut hello = [0u8; HEADER_LEN];
    s.read_exact(&mut hello).unwrap();
    s.write_all(frame).unwrap();
    let mut resp = [0u8; RESPONSE_LEN];
    s.read_exact(&mut resp).unwrap();
    ControlReason::from_u8(*resp.last().unwrap()).unwrap()
}

/// 取り消さない呼び出しの旗。
static NOT_CANCELLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// 開き直しの途中で止まる sink（ログのファイルシステムが応答しない場面）。解放後に、sink が見る期限と許可を記録する。
struct StalledSink {
    entered: std::sync::Mutex<std::sync::mpsc::Sender<()>>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    /// 解放後の `(期限は過ぎている, 続行の許可)`。
    seen: Arc<std::sync::Mutex<Option<(bool, bool)>>>,
}

impl LogSink for StalledSink {
    fn append(&self, _: StreamKind, _: &[u8]) -> Result<(), TraitError> {
        Ok(())
    }
    fn reopen(&self, deadline: Instant, gate: ReopenGate<'_>) -> Result<RetiredWriter, TraitError> {
        self.entered.lock().unwrap().send(()).unwrap();
        self.release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .expect("sync point not reached: release signal for the stalled reopen");
        *self.seen.lock().unwrap() = Some((Instant::now() >= deadline, gate(&mut || {})));
        Ok(RetiredWriter::default())
    }
}

/// REPAIR-5・CRI-2・SUP-7・#4652（A・B）: ログの開き直しが止まっても accept ループは他の要求を有限時間で処理し
/// （別の開き直しは `Busy`、他の kind は通常どおり応答）、クライアントが期限切れで返った後に解放された sink は
/// 期限切れを見る（公開・差し替えをしない根拠。実ファイルの側の拒否は sink の単体試験）。
#[test]
fn repair5_4652_stalled_reopen_does_not_block_other_requests() {
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let seen = Arc::new(std::sync::Mutex::new(None));
    let stalled = Arc::new(StalledSink {
        entered: std::sync::Mutex::new(entered_tx),
        release: std::sync::Mutex::new(release_rx),
        seen: Arc::clone(&seen),
    });
    let rig = Rig::start_with(
        "stall",
        false,
        true,
        Some(&|_| stalled.clone() as Arc<dyn LogSink>),
    );
    let sock = rig.state().join(rig.id.as_str()).join("supervisor.sock");
    let state = rig.state();
    let id = rig.id.clone();
    let client = std::thread::spawn(move || {
        ControlReopenLog::new(state).reopen(
            &id,
            Instant::now() + Duration::from_millis(600),
            &NOT_CANCELLED,
            &|_| {},
        )
    });
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // 止まっている間も、別の開き直しは Busy で、他の kind の要求も有限時間で応答する。
    let started = Instant::now();
    let reopen = ReopenLogRequestFrame {
        deadline: SignalDeadline::from_now(Duration::from_secs(3)).unwrap(),
    }
    .encode();
    assert_eq!(exchange_raw(&sock, &reopen), ControlReason::Busy);
    let cancel = CancelRestartRequestFrame {
        deadline: SignalDeadline::from_now(Duration::from_secs(3)).unwrap(),
    }
    .encode();
    // 取り消す再起動は無いので理由は何でもよいが、応答が返ること自体が目的（Timeout・Internal は不可）。
    let reason = exchange_raw(&sock, &cancel);
    assert!(
        !matches!(reason, ControlReason::Timeout | ControlReason::Internal),
        "{reason:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(2));

    // クライアントは期限で返る（接続を閉じる）。その後に解放された sink は、期限切れを見て、関門も要求元の切断で拒否する。
    let e = client.join().unwrap().unwrap_err();
    assert_eq!(e.code(), ErrorCode::Timeout);
    assert_eq!(
        e.message(),
        "the container log reopen did not complete within the deadline"
    );
    release_tx.send(()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while seen.lock().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(*seen.lock().unwrap(), Some((true, false)));
}

/// CRI-2・REPAIR-5・#4652: 要求元が取り消しの旗を立てると、クライアントは期限を待たずに接続を閉じて戻り、解放された
/// sink の確定の関門は（期限内でも）要求元の切断を見て拒否する（RPC の取り消し後に切り替えを確定しない）。
#[test]
fn cri2_4652_cancelled_reopen_closes_and_gate_refuses() {
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let seen = Arc::new(std::sync::Mutex::new(None));
    let stalled = Arc::new(StalledSink {
        entered: std::sync::Mutex::new(entered_tx),
        release: std::sync::Mutex::new(release_rx),
        seen: Arc::clone(&seen),
    });
    let rig = Rig::start_with(
        "cancel",
        false,
        true,
        Some(&|_| stalled.clone() as Arc<dyn LogSink>),
    );
    let state = rig.state();
    let id = rig.id.clone();
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let c = Arc::clone(&cancel);
    let client = std::thread::spawn(move || {
        ControlReopenLog::new(state).reopen(
            &id,
            Instant::now() + Duration::from_secs(5),
            &c,
            &|_| {},
        )
    });
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let started = Instant::now();
    cancel.store(true, std::sync::atomic::Ordering::Release);
    let e = client.join().unwrap().unwrap_err();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(e.code(), ErrorCode::Unavailable);
    release_tx.send(()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while seen.lock().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(*seen.lock().unwrap(), Some((false, false)));
}

/// CRI-2・REPAIR-5・#4652: 取り消しの旗が立たなくても、`on_connect` で受け取った後始末（`shutdown`）を呼べば、
/// 解放された sink の確定の関門は要求元の切断を見て拒否する（plugin-cri は RPC の破棄の瞬間にこれを呼ぶ）。
#[test]
fn cri2_4652_connection_shutdown_alone_makes_gate_refuse() {
    use fandhe_container_supervisor::control::ConnectionShutdown;
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let seen = Arc::new(std::sync::Mutex::new(None));
    let stalled = Arc::new(StalledSink {
        entered: std::sync::Mutex::new(entered_tx),
        release: std::sync::Mutex::new(release_rx),
        seen: Arc::clone(&seen),
    });
    let rig = Rig::start_with(
        "shutdown",
        false,
        true,
        Some(&|_| stalled.clone() as Arc<dyn LogSink>),
    );
    let state = rig.state();
    let id = rig.id.clone();
    let conn = Arc::new(std::sync::Mutex::new(None::<ConnectionShutdown>));
    let c2 = Arc::clone(&conn);
    let client = std::thread::spawn(move || {
        ControlReopenLog::new(state).reopen(
            &id,
            Instant::now() + Duration::from_secs(5),
            &NOT_CANCELLED,
            &|s| *c2.lock().unwrap() = Some(s),
        )
    });
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    conn.lock()
        .unwrap()
        .take()
        .expect("on_connect was called")
        .shutdown();
    let e = client.join().unwrap().unwrap_err();
    assert_ne!(e.code(), ErrorCode::Timeout, "{e:?}");
    release_tx.send(()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while seen.lock().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(*seen.lock().unwrap(), Some((false, false)));
}

/// 常に失敗する主（@container-logs の故障の模擬）。
struct FailingSink;

impl LogSink for FailingSink {
    fn append(&self, _: StreamKind, _: &[u8]) -> Result<(), TraitError> {
        Err(TraitError::new(ErrorCode::Internal, "injected failure"))
    }
}

/// CRI ログへの委譲と、断片の受け渡しの回数（捕捉が行を処理し終えたことの同期点）。
struct CountingCri {
    inner: Arc<dyn LogSink>,
    parts: std::sync::atomic::AtomicU64,
}

impl LogSink for CountingCri {
    fn append(&self, stream: StreamKind, line: &[u8]) -> Result<(), TraitError> {
        self.inner.append(stream, line)
    }
    fn append_part_outcome(
        &self,
        stream: StreamKind,
        bytes: &[u8],
        part: LinePart<'_>,
    ) -> Result<SinkOutcome, TraitError> {
        let r = self.inner.append_part_outcome(stream, bytes, part);
        self.parts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        r
    }
    fn flush(&self) -> Result<(), TraitError> {
        self.inner.flush()
    }
    fn flush_outcome(&self) -> Result<SinkOutcome, TraitError> {
        self.inner.flush_outcome()
    }
    fn reopen(&self, deadline: Instant, gate: ReopenGate<'_>) -> Result<RetiredWriter, TraitError> {
        self.inner.reopen(deadline, gate)
    }
    fn owns_failure_state(&self) -> bool {
        self.inner.owns_failure_state()
    }
    fn failure_code(&self) -> Option<ErrorCode> {
        self.inner.failure_code()
    }
    fn writers(&self, visit: &mut dyn FnMut(&QueuedLogSink)) {
        self.inner.writers(visit);
    }
}

/// 送った塊をそのまま返すストリーム（送り手を落とすと EOF）。
struct ChannelReader {
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
    pos: usize,
}

impl std::io::Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos == self.pending.len() {
            match self.rx.recv() {
                Ok(v) => {
                    self.pending = v;
                    self.pos = 0;
                }
                Err(_) => return Ok(0),
            }
        }
        let rest = self.pending.get(self.pos..).unwrap_or_default();
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        self.pos += n;
        Ok(n)
    }
}

/// CRI-2・SUP-7・REPAIR-4・#4652: 主（@container-logs）と副（CRI ログ）がどちらも受理しない間も捕捉は止まらず、
/// 受理されなかった行は `discarded_lines` と `error_code` に載り、開き直しの後の行は新しい CRI ログへ届く。
/// 副の失敗は総量の上限（`CRI_LOG_MAX_BYTES`）で起こす（全部か無しかの書き込みのため、受理される行数は割り算で決まる）。
#[test]
fn cri2_4652_unaccepted_lines_are_counted_and_capture_resumes_after_reopen() {
    const LINE: usize = 8000;
    const DROPPED: u64 = 5;
    const AFTER: usize = 3;
    // `<ts 30> stdout F <本文>\n`
    let record = (30 + " stdout F ".len() + LINE + 1) as u64;
    let fits = CRI_LOG_MAX_BYTES / record;

    let cri: std::sync::OnceLock<Arc<CountingCri>> = std::sync::OnceLock::new();
    let rig = Rig::start_with(
        "unacc",
        true,
        true,
        Some(&|p| {
            let c = Arc::new(CountingCri {
                inner: Arc::new(CriFileSink::open(p).unwrap()),
                parts: std::sync::atomic::AtomicU64::new(0),
            });
            cri.set(Arc::clone(&c)).ok().unwrap();
            Arc::new(TeeLogSink::new(Arc::new(FailingSink), c))
        }),
    );
    let cri = cri.get().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    rig.hub
        .attach(ContainerOutput {
            stdout: Some(Box::new(ChannelReader {
                rx,
                pending: Vec::new(),
                pos: 0,
            })),
            stderr: None,
        })
        .unwrap();

    // 上限まで受理される行と、どの出力先も受理しない DROPPED 行。
    let mut line = vec![b'a'; LINE];
    line.push(b'\n');
    let before = fits + DROPPED;
    for _ in 0..before {
        tx.send(line.clone()).unwrap();
    }
    let wait = |n: u64| {
        let limit = Instant::now() + Duration::from_secs(60);
        while cri.parts.load(std::sync::atomic::Ordering::SeqCst) < n {
            assert!(Instant::now() < limit, "capture did not reach {n} parts");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    wait(before);
    assert_eq!(cri.failure_code(), Some(ErrorCode::ResourceExhausted));

    std::fs::rename(&rig.log, &rig.rotated).unwrap();
    rig.reopen().unwrap();
    for i in 0..AFTER {
        tx.send(format!("after-{i}\n").into_bytes()).unwrap();
    }
    drop(tx);
    let summary = rig.hub.finish(Duration::from_secs(30)).unwrap().unwrap();
    let stdout = summary.stdout().unwrap();
    assert_eq!(stdout.lines(), before + AFTER as u64);
    assert_eq!(stdout.discarded_lines(), DROPPED);
    assert_eq!(stdout.error_code(), Some(ErrorCode::ResourceExhausted));
    assert_eq!(texts(&rig.rotated).len() as u64, fits);
    assert_eq!(
        texts(&rig.log),
        (0..AFTER).map(|i| format!("after-{i}")).collect::<Vec<_>>()
    );
}

/// CRI-2・SUP-7・REPAIR-4・#4946: 列で包んだ CRI ログが失敗している間も `TeeLogSink` は CRI 側を呼び続け、
/// 失敗と開き直しをまたぐ行は列の `dropped_lines` にちょうど 1 回ずつ入り、開き直しの後の行は新しいファイルへ届く。
/// 既存サイズを上限の手前まで埋め、最初の断片（`MAX_LINE_BYTES`）で `ResourceExhausted` にする。
#[test]
fn cri2_sup7_4946_queued_cri_counts_spanning_lines_once_and_resumes_after_reopen() {
    const AFTER: usize = 3;
    let cri: std::sync::OnceLock<Arc<CountingCri>> = std::sync::OnceLock::new();
    let rig = Rig::start_with(
        "queued",
        true,
        true,
        Some(&|p| {
            let f = std::fs::File::create(p.as_str()).unwrap();
            f.set_len(CRI_LOG_MAX_BYTES - 64).unwrap();
            let q = QueuedLogSink::new(Arc::new(CriFileSink::open(p).unwrap()), "cri_log");
            let c = Arc::new(CountingCri {
                inner: Arc::new(q),
                parts: std::sync::atomic::AtomicU64::new(0),
            });
            cri.set(Arc::clone(&c)).ok().unwrap();
            Arc::new(TeeLogSink::new(Arc::new(MemoryLogSink::default()), c))
        }),
    );
    let cri = cri.get().unwrap();
    let (out, out_rx) = std::sync::mpsc::channel();
    let (err, err_rx) = std::sync::mpsc::channel();
    let reader = |rx| -> Box<dyn std::io::Read + Send> {
        Box::new(ChannelReader {
            rx,
            pending: Vec::new(),
            pos: 0,
        })
    };
    rig.hub
        .attach(ContainerOutput {
            stdout: Some(reader(out_rx)),
            stderr: Some(reader(err_rx)),
        })
        .unwrap();
    let wait = |what: &str, cond: &dyn Fn() -> bool| {
        let limit = Instant::now() + Duration::from_secs(30);
        while !cond() {
            assert!(Instant::now() < limit, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    };

    // 書き手が長い行の最初の断片で失敗する（行 1）。失敗中の stderr の行は列が受けずに数える（行 2）。
    out.send(vec![b'a'; MAX_LINE_BYTES + 8]).unwrap();
    wait("cri failure", &|| {
        cri.failure_code() == Some(ErrorCode::ResourceExhausted)
    });
    err.send(b"mid\n".to_vec()).unwrap();
    wait("mid line", &|| {
        cri.parts.load(std::sync::atomic::Ordering::SeqCst) >= 2
    });

    std::fs::rename(&rig.log, &rig.rotated).unwrap();
    rig.reopen().unwrap();
    assert_eq!(cri.failure_code(), None);
    // 行 1 の残りは開き直しの後も書かずに捨てる（2 回目は数えない）。
    out.send(b"tail\n".to_vec()).unwrap();
    for i in 0..AFTER {
        out.send(format!("after-{i}\n").into_bytes()).unwrap();
    }
    drop((out, err));
    rig.hub.finish(Duration::from_secs(30)).unwrap().unwrap();

    let mut reports = Vec::new();
    rig.sink
        .writers(&mut |w| reports.push(w.close(Instant::now())));
    let got: Vec<_> = reports
        .iter()
        .map(|r| (r.destination, r.settled, r.dropped_lines, r.failed))
        .collect();
    assert_eq!(got, vec![("cri_log", true, 2, None)]);
    assert_eq!(
        texts(&rig.log),
        (0..AFTER).map(|i| format!("after-{i}")).collect::<Vec<_>>()
    );
}

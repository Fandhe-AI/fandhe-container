//! `supervisor_attach` の試験（CRI-6・SEC-1・SUP-4・REPAIR-5・#4077）。root も実コンテナも使わず、偽の `AttachIoSource`・
//! `ExitNotifier` と実の `FileStateStore` で、fd の形の照合（不正の拒否と fd の閉鎖）・エラーの写像・事前確認・resize の具体値・
//! stdin の往復・tap の中継・`exited`・同時数を照合する。実コンテナでの通しは `tests/cri_attach_real.rs`（#4079）。

use std::future::poll_fn;
use std::os::unix::fs::DirBuilderExt as _;

use fandhe_container_core::state_store::{FileStateStore, StateRoot};
use fandhe_container_core::traits::{ContainerStatus, CreateStateRequest, UpdateStateRequest};
use fandhe_container_cri::error::CriErrorCode;

use super::*;
use crate::streaming::log_attach::test_support::TempDir;

const PID: u32 = 4242;
const WAIT: Duration = Duration::from_secs(5);

type SourceFn = Box<dyn FnMut(AttachIoRequest) -> Result<AttachIo, TraitError> + Send>;

struct FakeSource {
    calls: AtomicUsize,
    f: Mutex<SourceFn>,
}

impl FakeSource {
    fn new(f: SourceFn) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            f: Mutex::new(f),
        })
    }
}

impl AttachIoSource for FakeSource {
    fn obtain(
        &self,
        _id: &ContainerId,
        _pid: NonZeroU32,
        request: AttachIoRequest,
        _deadline: Instant,
    ) -> Result<AttachIo, TraitError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        (self.f.lock().expect("lock"))(request)
    }
}

type WatchFn = Box<dyn Fn(&dyn Fn() -> bool) -> ExitWatchOutcome + Send + Sync>;

struct FakeNotifier {
    f: WatchFn,
}

impl ExitNotifier for FakeNotifier {
    fn watch(
        &self,
        _id: &ContainerId,
        _pid: NonZeroU32,
        _until: Instant,
        cancel: &dyn Fn() -> bool,
    ) -> ExitWatchOutcome {
        (self.f)(cancel)
    }
}

/// 取り消しが立つまで待ち、立ったら `seen` を真にして `Cancelled` を返す購読。
fn idle_notifier(seen: Arc<AtomicBool>) -> Arc<FakeNotifier> {
    Arc::new(FakeNotifier {
        f: Box::new(move |cancel| {
            loop {
                if cancel() {
                    seen.store(true, Ordering::SeqCst);
                    return ExitWatchOutcome::Cancelled;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }),
    })
}

struct Fixture {
    _dir: TempDir,
    store: Arc<FileStateStore>,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = TempDir::new(tag);
        let root = dir.0.join("state");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .expect("root");
        let store = Arc::new(
            FileStateStore::open(StateRoot::from_override(root).expect("root")).expect("open"),
        );
        let bundle = dir.0.join("bundle");
        std::fs::create_dir_all(bundle.join("rootfs")).expect("rootfs");
        std::fs::write(bundle.join("config.json"), "{}").expect("config");
        for (name, pid) in [("run1", Some(PID)), ("created1", None)] {
            let id = ContainerId::new(name).expect("id");
            let created = store
                .create(
                    &CreateStateRequest::new(
                        ContainerStatus::created(id.clone(), None),
                        bundle.clone(),
                    )
                    .expect("req"),
                )
                .expect("create");
            if let Some(pid) = pid {
                store
                    .update(&UpdateStateRequest::new(
                        ContainerStatus::running(id, NonZeroU32::new(pid)),
                        created.revision(),
                    ))
                    .expect("running");
            }
        }
        Self { _dir: dir, store }
    }

    fn stop(&self, name: &str) {
        let id = ContainerId::new(name).expect("id");
        let rec = self
            .store
            .get(&GetStateRequest::new(id.clone()))
            .expect("get");
        self.store
            .update(&UpdateStateRequest::new(
                ContainerStatus::stopped(id, Some(0)),
                rec.revision(),
            ))
            .expect("stop");
    }

    fn backend(
        &self,
        source: Arc<FakeSource>,
        notifier: Arc<FakeNotifier>,
    ) -> SupervisorAttachBackend {
        SupervisorAttachBackend::new(
            Arc::clone(&self.store) as Arc<dyn StateStore>,
            source,
            notifier,
        )
    }
}

/// `streaming.rs` の結線の試験用。状態は読まれない。
pub(crate) fn backend_for_wiring() -> SupervisorAttachBackend {
    let fx = Fixture::new("wiring");
    let source = FakeSource::new(Box::new(|_| {
        Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
    }));
    fx.backend(source, idle_notifier(Arc::new(AtomicBool::new(false))))
}

fn target(stdin: bool, stdout: bool, stderr: bool, tty: bool) -> AttachTarget {
    AttachTarget {
        container_id: "run1".to_string(),
        stdin,
        stdout,
        stderr,
        tty,
    }
}

fn sock_pair() -> (StdUnixStream, StdUnixStream) {
    StdUnixStream::pair().expect("pair")
}

fn plain_source() -> Arc<FakeSource> {
    FakeSource::new(Box::new(|_| {
        Ok(AttachIo {
            input: None,
            stdout: Some(sock_pair().0),
            stderr: None,
        })
    }))
}

async fn read_some(r: &mut (dyn AsyncRead + Send + Unpin)) -> Vec<u8> {
    let mut buf = [0u8; 256];
    let n = poll_fn(|cx| {
        let mut rb = ReadBuf::new(&mut buf);
        match Pin::new(&mut *r).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => Poll::Ready(rb.filled().len()),
            Poll::Ready(Err(_)) => Poll::Ready(0),
            Poll::Pending => Poll::Pending,
        }
    })
    .await;
    buf[..n].to_vec()
}

async fn write_all(w: &mut (dyn AsyncWrite + Send + Unpin), data: &[u8]) {
    let mut off = 0;
    while off < data.len() {
        let n = poll_fn(|cx| Pin::new(&mut *w).poll_write(cx, &data[off..]))
            .await
            .expect("write");
        off += n;
    }
}

async fn within<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, f).await.expect("timed out")
}

fn wait_active_zero(b: &SupervisorAttachBackend) {
    let end = Instant::now() + WAIT;
    while b.active_sessions() != 0 {
        assert!(Instant::now() < end, "slots were not returned");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn open_ptmx() -> File {
    File::options()
        .read(true)
        .write(true)
        .open("/dev/ptmx")
        .expect("open /dev/ptmx")
}

fn fd_flags(f: &File) -> u32 {
    let text = std::fs::read_to_string(format!(
        "/proc/self/fdinfo/{}",
        std::os::fd::AsRawFd::as_raw_fd(f)
    ))
    .expect("fdinfo");
    let line = text
        .lines()
        .find(|l| l.starts_with("flags:"))
        .expect("flags line");
    u32::from_str_radix(line.trim_start_matches("flags:").trim(), 8).expect("octal")
}

fn assert_invalid_io(e: &CriError) {
    assert_eq!(e.code(), CriErrorCode::Internal);
    assert_eq!(e.message(), MSG_INVALID_IO);
}

fn rejected(t: &AttachTarget, io: AttachIo) -> CriError {
    match validate_attach_io(t, io) {
        Ok(_) => panic!("io was accepted"),
        Err(e) => e,
    }
}

// ---- 形の照合（不正な fd の拒否。SEC-1・D9） ----

#[test]
fn cri6_sec1_4077_tty_with_pipe_input_is_rejected_and_fd_is_closed() {
    let (mut r, w) = std::io::pipe().expect("pipe");
    let io = AttachIo {
        input: Some(AttachInput::Pipe(OwnedFd::from(w))),
        stdout: Some(sock_pair().0),
        stderr: None,
    };
    assert_invalid_io(&rejected(&target(true, true, false, true), io));
    let mut buf = [0u8; 1];
    assert_eq!(r.read(&mut buf).expect("eof"), 0);
}

#[test]
fn cri6_sec1_4077_non_tty_with_pty_input_is_rejected() {
    let master = PtyMaster::from_received(OwnedFd::from(open_ptmx())).expect("master");
    let io = AttachIo {
        input: Some(AttachInput::Pty(master)),
        stdout: Some(sock_pair().0),
        stderr: None,
    };
    assert_invalid_io(&rejected(&target(true, true, false, false), io));
}

#[test]
fn cri6_sec1_4077_missing_requested_input_is_rejected() {
    let io = AttachIo {
        input: None,
        stdout: Some(sock_pair().0),
        stderr: None,
    };
    assert_invalid_io(&rejected(&target(true, true, false, false), io));
}

#[test]
fn cri6_sec1_4077_unrequested_input_or_taps_are_rejected() {
    let (_r, w) = std::io::pipe().expect("pipe");
    let io = AttachIo {
        input: Some(AttachInput::Pipe(OwnedFd::from(w))),
        stdout: Some(sock_pair().0),
        stderr: None,
    };
    assert_invalid_io(&rejected(&target(false, true, false, false), io));
    let io = AttachIo {
        input: None,
        stdout: Some(sock_pair().0),
        stderr: None,
    };
    assert_invalid_io(&rejected(&target(false, false, true, false), io));
    let io = AttachIo {
        input: None,
        stdout: None,
        stderr: Some(sock_pair().0),
    };
    assert_invalid_io(&rejected(&target(false, false, false, true), io));
}

#[test]
fn cri6_sec1_4077_regular_file_directory_and_pipe_tap_are_rejected() {
    let dir = TempDir::new("badfd");
    let file_path = dir.0.join("f");
    std::fs::write(&file_path, b"x").expect("file");
    for fd in [
        OwnedFd::from(File::open(&file_path).expect("open file")),
        OwnedFd::from(File::open(&dir.0).expect("open dir")),
    ] {
        let io = AttachIo {
            input: Some(AttachInput::Pipe(fd)),
            stdout: Some(sock_pair().0),
            stderr: None,
        };
        assert_invalid_io(&rejected(&target(true, true, false, false), io));
    }
    let (r, _w) = std::io::pipe().expect("pipe");
    let io = AttachIo {
        input: None,
        stdout: Some(StdUnixStream::from(OwnedFd::from(r))),
        stderr: None,
    };
    assert_invalid_io(&rejected(&target(false, true, false, false), io));
}

#[tokio::test]
async fn cri6_sec1_4077_attach_rejects_invalid_io_end_to_end() {
    let fx = Fixture::new("badio");
    let source = FakeSource::new(Box::new(|_| {
        // tty の要求に Pipe を返す。
        let (_r, w) = std::io::pipe().expect("pipe");
        Ok(AttachIo {
            input: Some(AttachInput::Pipe(OwnedFd::from(w))),
            stdout: Some(sock_pair().0),
            stderr: None,
        })
    }));
    let b = fx.backend(source, idle_notifier(Arc::new(AtomicBool::new(false))));
    let e = within(b.attach(target(true, true, false, true)))
        .await
        .expect_err("rejected");
    assert_invalid_io(&e);
    wait_active_zero(&b);
}

// ---- エラーの写像・事前確認 ----

#[test]
fn cri6_4077_trait_errors_map_to_fixed_cri_errors() {
    let cases = [
        (
            ErrorCode::NotFound,
            CriErrorCode::NotFound,
            "container not found",
        ),
        (
            ErrorCode::FailedPrecondition,
            CriErrorCode::FailedPrecondition,
            "attach is not possible in the current container state",
        ),
        (
            ErrorCode::Unavailable,
            CriErrorCode::Unavailable,
            "attach is unavailable",
        ),
        (
            ErrorCode::Timeout,
            CriErrorCode::Timeout,
            "attach timed out",
        ),
        (
            ErrorCode::ResourceExhausted,
            CriErrorCode::ResourceExhausted,
            "attach resources are exhausted",
        ),
        (
            ErrorCode::InvalidArgument,
            CriErrorCode::InvalidArgument,
            "attach request was rejected",
        ),
        (
            ErrorCode::Unimplemented,
            CriErrorCode::Unimplemented,
            "attach is not supported",
        ),
        (ErrorCode::Internal, CriErrorCode::Internal, "attach failed"),
    ];
    for (code, want, msg) in cases {
        let e = map_trait_error(&TraitError::new(code, "secret-detail run1"));
        assert_eq!((e.code(), e.message()), (want, msg));
    }
}

#[tokio::test]
async fn cri6_4077_source_failure_is_mapped_through_attach() {
    let fx = Fixture::new("mapfail");
    let source = FakeSource::new(Box::new(|_| {
        Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "tty mismatch",
        ))
    }));
    let b = fx.backend(source, idle_notifier(Arc::new(AtomicBool::new(false))));
    let e = within(b.attach(target(true, true, false, false)))
        .await
        .expect_err("failed");
    assert_eq!(e.code(), CriErrorCode::FailedPrecondition);
    wait_active_zero(&b);
}

#[tokio::test]
async fn cri6_4077_state_checks_run_before_obtain() {
    let fx = Fixture::new("state");
    let source = FakeSource::new(Box::new(|_| {
        Err(TraitError::new(ErrorCode::Internal, "must not be called"))
    }));
    let b = fx.backend(
        Arc::clone(&source),
        idle_notifier(Arc::new(AtomicBool::new(false))),
    );
    let mut t = target(false, true, false, false);
    t.container_id = "created1".to_string();
    let e = within(b.attach(t.clone())).await.expect_err("rejected");
    assert_eq!(
        (e.code(), e.message()),
        (CriErrorCode::FailedPrecondition, "container is not running")
    );
    fx.stop("run1");
    let e = within(b.attach(target(false, true, false, false)))
        .await
        .expect_err("rejected");
    assert_eq!(e.code(), CriErrorCode::FailedPrecondition);
    t.container_id = "nosuch".to_string();
    let e = within(b.attach(t.clone())).await.expect_err("rejected");
    assert_eq!(
        (e.code(), e.message()),
        (CriErrorCode::NotFound, "container not found")
    );
    t.container_id = "../bad".to_string();
    let e = within(b.attach(t)).await.expect_err("rejected");
    assert_eq!(e.code(), CriErrorCode::InvalidArgument);
    assert_eq!(source.calls.load(Ordering::SeqCst), 0);
    wait_active_zero(&b);
}

#[tokio::test]
async fn cri6_4077_tty_with_stderr_is_invalid_argument() {
    let fx = Fixture::new("ttyerr");
    let source = plain_source();
    let b = fx.backend(
        Arc::clone(&source),
        idle_notifier(Arc::new(AtomicBool::new(false))),
    );
    let e = within(b.attach(target(true, true, true, true)))
        .await
        .expect_err("rejected");
    assert_eq!(e.code(), CriErrorCode::InvalidArgument);
    assert_eq!(source.calls.load(Ordering::SeqCst), 0);
}

// ---- resize の具体値 ----

#[tokio::test]
async fn cri6_4077_resize_reaches_the_pty_master() {
    let fx = Fixture::new("resize");
    let probe: Arc<Mutex<Option<File>>> = Arc::new(Mutex::new(None));
    let probe2 = Arc::clone(&probe);
    let source = FakeSource::new(Box::new(move |_| {
        let master = open_ptmx();
        *probe2.lock().expect("lock") = Some(master.try_clone().expect("clone"));
        Ok(AttachIo {
            input: Some(AttachInput::Pty(
                PtyMaster::from_received(OwnedFd::from(master)).expect("master"),
            )),
            stdout: Some(sock_pair().0),
            stderr: None,
        })
    }));
    let b = fx.backend(source, idle_notifier(Arc::new(AtomicBool::new(false))));
    let mut session = within(b.attach(target(true, true, false, true)))
        .await
        .expect("attach");
    assert!(session.stdin.is_some() && session.stdout.is_some() && session.stderr.is_none());
    let mut resize = session.resize.take().expect("resize");
    resize(TerminalSize {
        width: 132,
        height: 43,
    });
    let dup = probe.lock().expect("lock").take().expect("dup");
    let master = PtyMaster::from_received(OwnedFd::from(dup)).expect("master");
    let size = master.window_size().expect("size");
    assert_eq!((size.rows(), size.cols()), (43, 132));
}

#[tokio::test]
async fn cri6_4077_non_tty_has_no_resize() {
    let fx = Fixture::new("noresize");
    let b = fx.backend(
        plain_source(),
        idle_notifier(Arc::new(AtomicBool::new(false))),
    );
    let session = within(b.attach(target(false, true, false, false)))
        .await
        .expect("attach");
    assert!(session.resize.is_none());
}

// ---- stdin の往復・tap・exited ----

#[tokio::test]
async fn cri6_4077_stdin_roundtrip_and_shutdown_closes_the_pipe() {
    let fx = Fixture::new("stdin");
    let (mut r, w) = std::io::pipe().expect("pipe");
    let w = Mutex::new(Some(w));
    let flag_probe: Arc<Mutex<Option<File>>> = Arc::new(Mutex::new(None));
    let fp = Arc::clone(&flag_probe);
    let source = FakeSource::new(Box::new(move |_| {
        let w = w.lock().expect("lock").take().expect("once");
        *fp.lock().expect("lock") = Some(File::from(OwnedFd::from(w.try_clone().expect("dup"))));
        Ok(AttachIo {
            input: Some(AttachInput::Pipe(OwnedFd::from(w))),
            stdout: Some(sock_pair().0),
            stderr: None,
        })
    }));
    let b = fx.backend(source, idle_notifier(Arc::new(AtomicBool::new(false))));
    let mut session = within(b.attach(target(true, true, false, false)))
        .await
        .expect("attach");
    let mut stdin = session.stdin.take().expect("stdin");
    within(write_all(&mut *stdin, b"hello\n")).await;
    let got = tokio::task::spawn_blocking(move || {
        let mut buf = [0u8; 6];
        r.read_exact(&mut buf).expect("read");
        (buf, r)
    })
    .await
    .expect("join");
    assert_eq!(&got.0, b"hello\n");
    // O_NONBLOCK（04000）が元の記述に立っていない（supervisor 側の記述へ波及させない）。
    let dup = flag_probe.lock().expect("lock").take().expect("dup");
    assert_eq!(fd_flags(&dup) & 0o4000, 0);
    // shutdown と全部品の drop、probe の dup の drop で、読み端が EOF になる。
    within(poll_fn(|cx| Pin::new(&mut *stdin).poll_shutdown(cx)))
        .await
        .expect("shutdown");
    drop(stdin);
    drop(session);
    drop(dup);
    let mut r = got.1;
    let n = tokio::task::spawn_blocking(move || {
        let mut buf = [0u8; 1];
        r.read(&mut buf).expect("eof")
    })
    .await
    .expect("join");
    assert_eq!(n, 0);
    wait_active_zero(&b);
}

/// コンテナが stdin を読まず pipe が満杯でも、セッションの drop で入力スレッドが抜けて枠が返る（REPAIR-5）。
#[tokio::test]
async fn cri6_repair5_4077_stalled_stdin_write_is_reclaimed_on_drop() {
    let fx = Fixture::new("stall");
    let (r, w) = std::io::pipe().expect("pipe");
    let w = Mutex::new(Some(w));
    let source = FakeSource::new(Box::new(move |_| {
        let w = w.lock().expect("lock").take().expect("once");
        Ok(AttachIo {
            input: Some(AttachInput::Pipe(OwnedFd::from(w))),
            stdout: Some(sock_pair().0),
            stderr: None,
        })
    }));
    let b = fx.backend(source, idle_notifier(Arc::new(AtomicBool::new(false))));
    let mut session = within(b.attach(target(true, true, false, false)))
        .await
        .expect("attach");
    let mut stdin = session.stdin.take().expect("stdin");
    // 読まれない pipe（既定 64 KiB）と socketpair のバッファを十分に超える量を、書き込みが止まるまで送る。
    let chunk = vec![b'x'; 8192];
    for _ in 0..64 {
        let _ =
            tokio::time::timeout(Duration::from_millis(50), write_all(&mut *stdin, &chunk)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(stdin);
    drop(session);
    wait_active_zero(&b);
    drop(r);
}

/// stdout だけが閉じても `exited` は完了せず、残りの stderr も読める。両方閉じて初めて完了する（CRI-6・#4077）。
#[tokio::test]
async fn cri6_4077_one_sided_tap_eof_does_not_complete_exited() {
    let fx = Fixture::new("onesided");
    let (out_ours, out_theirs) = sock_pair();
    let (err_ours, mut err_theirs) = sock_pair();
    let taps = Mutex::new(Some((out_ours, err_ours)));
    let source = FakeSource::new(Box::new(move |_| {
        let (o, e) = taps.lock().expect("lock").take().expect("once");
        Ok(AttachIo {
            input: None,
            stdout: Some(o),
            stderr: Some(e),
        })
    }));
    let b = fx.backend(source, idle_notifier(Arc::new(AtomicBool::new(false))));
    let mut session = within(b.attach(target(false, true, true, false)))
        .await
        .expect("attach");
    let mut stdout = session.stdout.take().expect("stdout");
    let mut stderr = session.stderr.take().expect("stderr");
    drop(out_theirs);
    assert!(within(read_some(&mut *stdout)).await.is_empty());
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut session.exited)
            .await
            .is_err(),
        "exited completed on a one-sided EOF"
    );
    std::io::Write::write_all(&mut err_theirs, b"late-err").expect("write");
    assert_eq!(within(read_some(&mut *stderr)).await, b"late-err");
    drop(err_theirs);
    assert!(within(read_some(&mut *stderr)).await.is_empty());
    within(&mut session.exited).await;
}

/// 片方の tap が EOF を読まずに drop されても、残りの tap の EOF で `exited` が完了する（CRI-6・REPAIR-5・#4077）。
#[tokio::test]
async fn cri6_4077_dropped_tap_counts_as_ended_for_exited() {
    let fx = Fixture::new("droptap");
    let (out_ours, _out_theirs) = sock_pair();
    let (err_ours, err_theirs) = sock_pair();
    let taps = Mutex::new(Some((out_ours, err_ours)));
    let source = FakeSource::new(Box::new(move |_| {
        let (o, e) = taps.lock().expect("lock").take().expect("once");
        Ok(AttachIo {
            input: None,
            stdout: Some(o),
            stderr: Some(e),
        })
    }));
    let b = fx.backend(source, idle_notifier(Arc::new(AtomicBool::new(false))));
    let mut session = within(b.attach(target(false, true, true, false)))
        .await
        .expect("attach");
    let stdout = session.stdout.take().expect("stdout");
    let mut stderr = session.stderr.take().expect("stderr");
    drop(stdout);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut session.exited)
            .await
            .is_err(),
        "exited completed while stderr was still open"
    );
    drop(err_theirs);
    assert!(within(read_some(&mut *stderr)).await.is_empty());
    within(&mut session.exited).await;
}

/// 同じ pipe へ並行する複数セッションの書き込みが、調停の下でバイトを失わず完了する（REPAIR-5）。
#[tokio::test]
async fn cri6_repair5_4077_concurrent_writers_to_one_pipe_all_complete() {
    let fx = Fixture::new("arbiter");
    let (mut r, w) = std::io::pipe().expect("pipe");
    let w = Arc::new(Mutex::new(w));
    let source = FakeSource::new(Box::new(move |_| {
        let dup = w.lock().expect("lock").try_clone().expect("dup");
        Ok(AttachIo {
            input: Some(AttachInput::Pipe(OwnedFd::from(dup))),
            stdout: Some(sock_pair().0),
            stderr: None,
        })
    }));
    let b = fx.backend(source, idle_notifier(Arc::new(AtomicBool::new(false))));
    let mut sessions = Vec::new();
    for _ in 0..3 {
        sessions.push(
            within(b.attach(target(true, true, false, false)))
                .await
                .expect("attach"),
        );
    }
    let total = 3 * 20_000;
    let reader = tokio::task::spawn_blocking(move || {
        let mut got = 0usize;
        let mut buf = [0u8; 8192];
        while got < total {
            let n = r.read(&mut buf).expect("read");
            assert!(n > 0, "unexpected EOF");
            got += n;
        }
        got
    });
    let mut joins = Vec::new();
    for s in &mut sessions {
        let mut stdin = s.stdin.take().expect("stdin");
        joins.push(tokio::spawn(async move {
            let data = vec![b'y'; 20_000];
            write_all(&mut *stdin, &data).await;
            stdin
        }));
    }
    for j in joins {
        within(j).await.expect("join");
    }
    assert_eq!(within(reader).await.expect("join"), total);
}

#[tokio::test]
async fn cri6_4077_tap_is_relayed_and_eof_completes_exited() {
    let fx = Fixture::new("tap");
    let (tap_ours, mut tap_theirs) = sock_pair();
    let tap_ours = Mutex::new(Some(tap_ours));
    let source = FakeSource::new(Box::new(move |_| {
        Ok(AttachIo {
            input: None,
            stdout: Some(tap_ours.lock().expect("lock").take().expect("once")),
            stderr: None,
        })
    }));
    let b = fx.backend(source, idle_notifier(Arc::new(AtomicBool::new(false))));
    let mut session = within(b.attach(target(false, true, false, false)))
        .await
        .expect("attach");
    let mut stdout = session.stdout.take().expect("stdout");
    std::io::Write::write_all(&mut tap_theirs, b"out-bytes").expect("write");
    assert_eq!(within(read_some(&mut *stdout)).await, b"out-bytes");
    drop(tap_theirs);
    assert!(within(read_some(&mut *stdout)).await.is_empty());
    within(&mut session.exited).await;
}

#[tokio::test]
async fn cri6_4077_exit_notification_completes_exited_when_the_store_says_gone() {
    let fx = Fixture::new("woken");
    let notifier = Arc::new(FakeNotifier {
        f: Box::new(|_| ExitWatchOutcome::Woken),
    });
    let b = fx.backend(plain_source(), notifier);
    let mut session = within(b.attach(target(false, true, false, false)))
        .await
        .expect("attach");
    fx.stop("run1");
    within(&mut session.exited).await;
}

#[tokio::test]
async fn cri6_4077_spurious_wakeup_does_not_complete_exited_while_running() {
    let fx = Fixture::new("spurious");
    let notifier = Arc::new(FakeNotifier {
        f: Box::new(|_| ExitWatchOutcome::Woken),
    });
    let b = fx.backend(plain_source(), notifier);
    let mut session = within(b.attach(target(false, true, false, false)))
        .await
        .expect("attach");
    // 通知接続だけが切れた起床では、稼働中のコンテナの attach を終了扱いにしない。
    assert!(
        tokio::time::timeout(Duration::from_millis(1500), &mut session.exited)
            .await
            .is_err()
    );
    fx.stop("run1");
    within(&mut session.exited).await;
}

#[tokio::test]
async fn cri6_repair5_4077_dropping_the_session_cancels_the_watcher_and_returns_the_slot() {
    let fx = Fixture::new("dropcancel");
    let seen = Arc::new(AtomicBool::new(false));
    let entered = Arc::new(AtomicBool::new(false));
    let (seen2, entered2) = (Arc::clone(&seen), Arc::clone(&entered));
    let notifier = Arc::new(FakeNotifier {
        f: Box::new(move |cancel| {
            entered2.store(true, Ordering::SeqCst);
            loop {
                if cancel() {
                    seen2.store(true, Ordering::SeqCst);
                    return ExitWatchOutcome::Cancelled;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }),
    });
    let b = fx.backend(plain_source(), notifier);
    let session = within(b.attach(target(false, true, false, false)))
        .await
        .expect("attach");
    assert_eq!(b.active_sessions(), 1);
    // 監視スレッドが購読に入ってから drop する（入る前の取り消しは購読を呼ばずに抜ける）。
    let end = Instant::now() + WAIT;
    while !entered.load(Ordering::SeqCst) {
        assert!(Instant::now() < end, "watcher did not start");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(session);
    wait_active_zero(&b);
    assert!(seen.load(Ordering::SeqCst));
}

#[tokio::test]
async fn cri6_4077_transient_and_no_supervisor_fall_back_to_the_state_store() {
    for outcome in [ExitWatchOutcome::Transient, ExitWatchOutcome::NoSupervisor] {
        let fx = Fixture::new("fallback");
        let notifier = Arc::new(FakeNotifier {
            f: Box::new(move |_| outcome),
        });
        let b = fx.backend(plain_source(), notifier);
        let mut session = within(b.attach(target(false, true, false, false)))
            .await
            .expect("attach");
        fx.stop("run1");
        within(&mut session.exited).await;
    }
}

// ---- 同時数 ----

#[tokio::test]
async fn cri6_repair5_4077_concurrent_sessions_are_bounded() {
    let fx = Fixture::new("limit");
    let b = fx.backend(
        plain_source(),
        idle_notifier(Arc::new(AtomicBool::new(false))),
    );
    let mut held = Vec::new();
    for _ in 0..MAX_ATTACH_SESSIONS {
        held.push(
            within(b.attach(target(false, true, false, false)))
                .await
                .expect("attach"),
        );
    }
    let e = within(b.attach(target(false, true, false, false)))
        .await
        .expect_err("limit");
    assert_eq!(
        (e.code(), e.message()),
        (CriErrorCode::ResourceExhausted, "too many attach sessions")
    );
    held.pop();
    let end = Instant::now() + WAIT;
    loop {
        if within(b.attach(target(false, true, false, false)))
            .await
            .is_ok()
        {
            break;
        }
        assert!(Instant::now() < end, "slot was not returned");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for SharedBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// 非対応の警告はプロセスで 1 行だけ（REPAIR-4・CRI-6・#4135）。
#[test]
fn cri6_repair4_repair5_4135_unsupported_poll_warns_exactly_once() {
    let buf = SharedBuf::default();
    let sink = LineSink::spawn(Box::new(buf.clone()), 8);
    let warned = AtomicBool::new(false);
    assert!(warn_poll_unsupported_once(&warned, &sink));
    assert!(!warn_poll_unsupported_once(&warned, &sink));
    sink.wait_idle(WAIT);
    let out = String::from_utf8(buf.0.lock().unwrap_or_else(PoisonError::into_inner).clone())
        .expect("utf8");
    assert_eq!(out, format!("{POLL_UNSUPPORTED_LINE}\n"));
    assert_eq!(sink.dropped(), 0);
}

/// 警告行は固定語彙で、改行・非 ASCII を含まない。
#[test]
fn cri6_repair4_4135_warning_line_is_fixed_vocabulary() {
    assert!(!POLL_UNSUPPORTED_LINE.contains('\n'));
    assert!(POLL_UNSUPPORTED_LINE.is_ascii());
    assert!(POLL_UNSUPPORTED_LINE.contains("\"level\":\"warn\""));
    assert!(POLL_UNSUPPORTED_LINE.contains("\"code\":\"UNIMPLEMENTED\""));
}

/// `Unsupported` だけが警告の対象で、他の io エラーでは出さない。
#[test]
fn cri6_repair4_4135_only_unsupported_triggers_warning() {
    use std::io::{Error, ErrorKind};
    assert!(is_poll_unsupported(&Error::from(ErrorKind::Unsupported)));
    assert!(!is_poll_unsupported(&Error::from(ErrorKind::Other)));
    assert!(!is_poll_unsupported(&Error::from_raw_os_error(9)));
}

/// 排他の保持者が `write` で止まっても、別セッションの取得待ちは取り消しで有限時間に抜ける（CRI-6・REPAIR-5・#4134）。
#[test]
fn cri6_repair5_4134_arbiter_wait_is_cancelled_while_the_holder_is_stalled_in_write() {
    use std::io::Read as _;
    let arbiter = Mutex::new(());
    let cancel = AtomicBool::new(false);
    let (r_stall, mut w_stall) = std::io::pipe().expect("pipe");
    let (mut r, w) = std::io::pipe().expect("pipe");
    let mut wf = File::from(std::os::fd::OwnedFd::from(w));
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|sc| {
        let holder = sc.spawn(|| {
            let _g = arbiter.lock().unwrap();
            tx.send(()).unwrap();
            // 読まれない pipe が満杯になると排他を握ったまま write で止まる。
            w_stall.write_all(&vec![0u8; 1 << 20])
        });
        rx.recv().unwrap();
        let waiter = sc.spawn(|| {
            let ok = write_all_retry(
                &mut wf,
                b"abc",
                PIPE_SLICE,
                &cancel,
                &arbiter,
                WriteMode::PollFirst,
            );
            drop(wf);
            ok
        });
        std::thread::sleep(Duration::from_millis(100));
        assert!(!waiter.is_finished());
        let t0 = Instant::now();
        cancel.store(true, Ordering::SeqCst);
        let ok = waiter.join().unwrap();
        // 理論上は刻み 1 ms 前後。CI の揺れを見込んで 500 ms を上限にする。
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "elapsed {:?}",
            t0.elapsed()
        );
        assert!(!ok);
        drop(r_stall);
        assert!(holder.join().unwrap().is_err());
    });
    let mut v = Vec::new();
    assert_eq!(r.read_to_end(&mut v).unwrap(), 0);
    assert!(v.is_empty());
}

/// 保持者が離せば取得待ちは再開して書ける（陽性対照。CRI-6・REPAIR-5・#4134）。
#[test]
fn cri6_repair5_4134_arbiter_wait_resumes_after_the_holder_releases() {
    use std::io::Read as _;
    let arbiter = Mutex::new(());
    let cancel = AtomicBool::new(false);
    let (mut r, w) = std::io::pipe().expect("pipe");
    let mut wf = File::from(std::os::fd::OwnedFd::from(w));
    let guard = arbiter.lock().unwrap();
    let ok = std::thread::scope(|sc| {
        let waiter = sc.spawn(|| {
            let ok = write_all_retry(
                &mut wf,
                b"abc",
                PIPE_SLICE,
                &cancel,
                &arbiter,
                WriteMode::PollFirst,
            );
            drop(wf);
            ok
        });
        std::thread::sleep(Duration::from_millis(100));
        assert!(!waiter.is_finished());
        drop(guard);
        waiter.join().unwrap()
    });
    assert!(ok);
    let mut v = Vec::new();
    assert_eq!(r.read_to_end(&mut v).unwrap(), 3);
    assert_eq!(v, b"abc");
}

/// 毒になった排他でも従来どおり取って書ける（CRI-6・REPAIR-5・#4134）。
#[test]
fn cri6_repair5_4134_poisoned_arbiter_is_still_acquired() {
    use std::io::Read as _;
    let arbiter = Mutex::new(());
    std::thread::scope(|sc| {
        let r = sc.spawn(|| {
            let _g = arbiter.lock().unwrap();
            panic!("poison");
        });
        assert!(r.join().is_err());
    });
    let cancel = AtomicBool::new(false);
    let (mut r, w) = std::io::pipe().expect("pipe");
    let mut wf = File::from(std::os::fd::OwnedFd::from(w));
    assert!(write_all_retry(
        &mut wf,
        b"z",
        PIPE_SLICE,
        &cancel,
        &arbiter,
        WriteMode::PollFirst
    ));
    drop(wf);
    let mut v = Vec::new();
    assert_eq!(r.read_to_end(&mut v).unwrap(), 1);
    assert_eq!(v, b"z");
}
/// 同じ pipe の dup は同じキー・同じ排他になる（CRI-6・REPAIR-5・#4232）。
#[test]
fn cri6_repair5_4232_same_pipe_dup_shares_one_arbiter() {
    let (_r, w) = std::io::pipe().expect("pipe");
    let a = File::from(std::os::fd::OwnedFd::from(w));
    let b = a.try_clone().expect("dup");
    assert_eq!(arbiter_key(&a).unwrap(), arbiter_key(&b).unwrap());
    let t = ArbiterTable::new(4);
    let x = t.acquire(arbiter_key(&a).unwrap()).unwrap();
    let y = t.acquire(arbiter_key(&b).unwrap()).unwrap();
    assert!(Arc::ptr_eq(&x, &y));
}

/// 別の pipe は別のキー・別の排他になる（CRI-6・REPAIR-5・#4232）。
#[test]
fn cri6_repair5_4232_distinct_pipes_get_distinct_arbiters() {
    let (_r1, w1) = std::io::pipe().expect("pipe");
    let (_r2, w2) = std::io::pipe().expect("pipe");
    let a = File::from(std::os::fd::OwnedFd::from(w1));
    let b = File::from(std::os::fd::OwnedFd::from(w2));
    assert_ne!(arbiter_key(&a).unwrap(), arbiter_key(&b).unwrap());
    let t = ArbiterTable::new(4);
    let x = t.acquire(arbiter_key(&a).unwrap()).unwrap();
    let y = t.acquire(arbiter_key(&b).unwrap()).unwrap();
    assert!(!Arc::ptr_eq(&x, &y));
}

/// 最後の保持者が落ちた項目は次の取得で掃除される（CRI-6・REPAIR-5・#4232）。
#[test]
fn cri6_repair5_4232_entry_is_swept_after_the_last_holder_drops() {
    let t = ArbiterTable::new(4);
    let x = t.acquire((1, 1)).unwrap();
    assert_eq!(t.live_len(), 1);
    drop(x);
    let _y = t.acquire((1, 2)).unwrap();
    assert_eq!(t.live_len(), 1);
}

/// 表は上限を持ち、満杯なら共有へ縮退せず拒否する（CRI-6・REPAIR-5・#4232）。
#[test]
fn cri6_repair5_4232_table_is_bounded_and_fails_closed() {
    let t = ArbiterTable::new(2);
    let a = t.acquire((1, 1)).unwrap();
    let _b = t.acquire((1, 2)).unwrap();
    let e = t.acquire((1, 3)).unwrap_err();
    assert_eq!(e.code(), CriErrorCode::ResourceExhausted);
    drop(a);
    assert!(t.acquire((1, 3)).is_ok());
}

/// ある記述の保持者が `write` で止まっても、別の記述の書き込みは進む（CRI-6・REPAIR-5・#4232）。
#[test]
fn cri6_repair5_4232_other_descriptor_progresses_while_a_holder_is_stalled_in_write() {
    use std::io::Read as _;
    let t = ArbiterTable::new(4);
    let (r_a, mut w_a) = std::io::pipe().expect("pipe");
    let (mut r_b, w_b) = std::io::pipe().expect("pipe");
    let mut wf_b = File::from(std::os::fd::OwnedFd::from(w_b));
    let arb_a = t.acquire((9, 1)).unwrap();
    let arb_b = t.acquire((9, 2)).unwrap();
    let cancel = AtomicBool::new(false);
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|sc| {
        let holder = sc.spawn(|| {
            let _g = arb_a.lock().unwrap();
            tx.send(()).unwrap();
            w_a.write_all(&vec![0u8; 1 << 20])
        });
        rx.recv().unwrap();
        let t0 = Instant::now();
        assert!(write_all_retry(
            &mut wf_b,
            b"abc",
            PIPE_SLICE,
            &cancel,
            &arb_b,
            WriteMode::PollFirst
        ));
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "{:?}",
            t0.elapsed()
        );
        let mut buf = [0u8; 3];
        r_b.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"abc");
        drop(r_a);
        assert!(holder.join().unwrap().is_err());
    });
}

/// 陰性対照: 同じ記述の取得待ちは待ち続け、取り消しで抜ける（CRI-6・REPAIR-5・#4232）。
#[test]
fn cri6_repair5_4232_same_descriptor_waiter_still_waits_and_cancels() {
    let t = ArbiterTable::new(4);
    let (r_a, mut w_a) = std::io::pipe().expect("pipe");
    let (_r2, w2) = std::io::pipe().expect("pipe");
    let mut wf = File::from(std::os::fd::OwnedFd::from(w2));
    let arb1 = t.acquire((9, 1)).unwrap();
    let arb2 = t.acquire((9, 1)).unwrap();
    let cancel = AtomicBool::new(false);
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|sc| {
        let holder = sc.spawn(|| {
            let _g = arb1.lock().unwrap();
            tx.send(()).unwrap();
            w_a.write_all(&vec![0u8; 1 << 20])
        });
        rx.recv().unwrap();
        let waiter = sc.spawn(|| {
            write_all_retry(
                &mut wf,
                b"abc",
                PIPE_SLICE,
                &cancel,
                &arb2,
                WriteMode::PollFirst,
            )
        });
        std::thread::sleep(Duration::from_millis(100));
        assert!(!waiter.is_finished());
        let t0 = Instant::now();
        cancel.store(true, Ordering::SeqCst);
        assert!(!waiter.join().unwrap());
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "{:?}",
            t0.elapsed()
        );
        drop(r_a);
        assert!(holder.join().unwrap().is_err());
    });
}

/// 別々のコンテナ（別 pipe）の複数セッションが、互いに干渉せず完了する（CRI-6・REPAIR-5・#4232）。
#[tokio::test]
async fn cri6_repair5_4232_two_containers_pipes_complete_independently() {
    let fx = Fixture::new("arbiter2");
    let (r_a, w_a) = std::io::pipe().expect("pipe");
    let (r_b, w_b) = std::io::pipe().expect("pipe");
    let ws = Arc::new(Mutex::new((w_a, w_b)));
    let n = Arc::new(AtomicUsize::new(0));
    let source = FakeSource::new(Box::new(move |_| {
        let g = ws.lock().expect("lock");
        let dup = if n.fetch_add(1, Ordering::SeqCst).is_multiple_of(2) {
            g.0.try_clone()
        } else {
            g.1.try_clone()
        }
        .expect("dup");
        Ok(AttachIo {
            input: Some(AttachInput::Pipe(OwnedFd::from(dup))),
            stdout: Some(sock_pair().0),
            stderr: None,
        })
    }));
    let b = fx.backend(source, idle_notifier(Arc::new(AtomicBool::new(false))));
    let mut sessions = Vec::new();
    for _ in 0..6 {
        sessions.push(
            within(b.attach(target(true, true, false, false)))
                .await
                .expect("attach"),
        );
    }
    let total = 3 * 20_000;
    let drain = |mut r: std::io::PipeReader| {
        tokio::task::spawn_blocking(move || {
            let mut got = 0usize;
            let mut buf = [0u8; 8192];
            while got < total {
                let n = r.read(&mut buf).expect("read");
                assert!(n > 0, "unexpected EOF");
                got += n;
            }
            got
        })
    };
    let (ra, rb) = (drain(r_a), drain(r_b));
    let mut joins = Vec::new();
    for s in &mut sessions {
        let mut stdin = s.stdin.take().expect("stdin");
        joins.push(tokio::spawn(async move {
            write_all(&mut *stdin, &vec![b'y'; 20_000]).await;
            stdin
        }));
    }
    for j in joins {
        within(j).await.expect("join");
    }
    assert_eq!(within(ra).await.expect("join"), total);
    assert_eq!(within(rb).await.expect("join"), total);
}
/// 書き込み端を `O_NONBLOCK` の別記述で満杯にして、詰めた量を返す（元の記述には触れない。#4287 の試験補助）。
fn fill_pipe(w: &File) -> usize {
    let mut filler = reopen_pipe_nonblocking(w).expect("reopen filler");
    let mut total = 0usize;
    for size in [4096usize, 1] {
        loop {
            match filler.write(&vec![b'f'; size]) {
                Ok(n) => total += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("fill: {e}"),
            }
        }
    }
    total
}

/// 開き直しは別の記述（O_NONBLOCK あり）で、元の記述には立たず、同じ inode を指す（CRI-6・REPAIR-5・#4287）。
#[test]
fn cri6_repair5_4287_reopen_is_a_separate_nonblocking_description_of_the_same_pipe() {
    use std::os::unix::fs::MetadataExt as _;
    let (_r, w) = std::io::pipe().expect("pipe");
    let orig = File::from(std::os::fd::OwnedFd::from(w));
    let own = reopen_pipe_nonblocking(&orig).expect("reopen");
    assert!(own.metadata().expect("meta").file_type().is_fifo());
    assert_eq!(
        own.metadata().expect("meta").ino(),
        orig.metadata().expect("meta").ino()
    );
    assert_eq!(
        own.metadata().expect("meta").dev(),
        orig.metadata().expect("meta").dev()
    );
    assert_eq!(fd_flags(&own) & 0o4000, 0o4000);
    assert_eq!(fd_flags(&orig) & 0o4000, 0);
}

/// 本番のコンテナ本体の stdin の書き込み端を、所有者の uid で開き直して書ける（CRI-6・SUP-7・REPAIR-5・#5877）。
///
/// `None` でも attach は共有記述の経路で動いてしまうため、pipe の mode の変化をここで捕まえる。root は検査を素通りする。
#[test]
fn cri6_sup7_5877_reopen_accepts_the_init_stdin_pipe() {
    let (_stdio, w, _out, _err) =
        fandhe_container_core::exec::ChildStdio::pipes_with_stdin().expect("pipes");
    let orig = File::from(OwnedFd::from(w));
    let mut own = reopen_pipe_nonblocking(&orig).expect("reopen");
    assert_eq!(own.write(b"in\n").expect("write"), 3);
}

/// pty master と socket は開き直さない（pty は新しい pty が割り当てられるため。CRI-6・REPAIR-5・#4287）。
#[test]
fn cri6_repair5_4287_reopen_refuses_pty_master_and_socket() {
    assert!(reopen_pipe_nonblocking(&open_ptmx()).is_none());
    let (a, _b) = sock_pair();
    assert!(reopen_pipe_nonblocking(&File::from(OwnedFd::from(a))).is_none());
}

/// 満杯の pipe で保持者本人の write が取り消しで 500 ms 未満に戻り、排他が解放され、次の書き込みが通る（CRI-6・REPAIR-5・#4287）。
#[test]
fn cri6_repair5_4287_holder_write_on_full_pipe_is_cancellable_and_releases_the_arbiter() {
    use std::io::Read as _;
    let (mut r, w) = std::io::pipe().expect("pipe");
    let orig = File::from(std::os::fd::OwnedFd::from(w));
    let mut own = reopen_pipe_nonblocking(&orig).expect("reopen");
    let filled = fill_pipe(&orig);
    assert!(filled > 0);
    let arbiter = Mutex::new(());
    let cancel = AtomicBool::new(false);
    std::thread::scope(|sc| {
        let holder = sc.spawn(|| {
            write_all_retry(
                &mut own,
                b"abc",
                PIPE_SLICE,
                &cancel,
                &arbiter,
                WriteMode::OwnNonblocking,
            )
        });
        std::thread::sleep(Duration::from_millis(100));
        assert!(!holder.is_finished());
        // 待っている間は排他を持たない（取り消しと他セッションを妨げない）。
        assert!(arbiter.try_lock().is_ok());
        let t0 = Instant::now();
        cancel.store(true, Ordering::SeqCst);
        assert!(!holder.join().expect("join"));
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "elapsed {:?}",
            t0.elapsed()
        );
    });
    assert!(arbiter.try_lock().is_ok());
    let mut drained = vec![0u8; filled];
    r.read_exact(&mut drained).expect("drain");
    assert!(drained.iter().all(|b| *b == b'f'));
    let cancel = AtomicBool::new(false);
    assert!(write_all_retry(
        &mut own,
        b"abc",
        PIPE_SLICE,
        &cancel,
        &arbiter,
        WriteMode::OwnNonblocking
    ));
    let mut got = [0u8; 3];
    r.read_exact(&mut got).expect("read");
    assert_eq!(&got, b"abc");
}

/// 通し: 満杯の stdin へ書いたセッションを drop すると枠が戻り、同じ記述への次の attach が通ってバイト列が届く（CRI-6・REPAIR-5・#4287）。
#[tokio::test]
async fn cri6_repair5_4287_dropped_session_on_full_stdin_frees_the_slot_and_next_attach_works() {
    use std::io::Read as _;
    let fx = Fixture::new("own-nonblock");
    let (mut r, w) = std::io::pipe().expect("pipe");
    let w = File::from(std::os::fd::OwnedFd::from(w));
    let filled = fill_pipe(&w);
    let source = FakeSource::new(Box::new(move |_| {
        Ok(AttachIo {
            input: Some(AttachInput::Pipe(OwnedFd::from(
                w.try_clone().expect("dup"),
            ))),
            stdout: Some(sock_pair().0),
            stderr: None,
        })
    }));
    let b = fx.backend(source, idle_notifier(Arc::new(AtomicBool::new(false))));
    let mut session = within(b.attach(target(true, true, false, false)))
        .await
        .expect("attach");
    let mut stdin = session.stdin.take().expect("stdin");
    within(write_all(&mut *stdin, b"blocked")).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(stdin);
    drop(session);
    wait_active_zero(&b);
    let mut r = tokio::task::spawn_blocking(move || {
        let mut drained = vec![0u8; filled];
        r.read_exact(&mut drained).expect("drain");
        r
    })
    .await
    .expect("join");
    let mut session = within(b.attach(target(true, true, false, false)))
        .await
        .expect("second attach");
    let mut stdin = session.stdin.take().expect("stdin");
    within(write_all(&mut *stdin, b"next")).await;
    let got = tokio::task::spawn_blocking(move || {
        let mut buf = [0u8; 4];
        r.read_exact(&mut buf).expect("read");
        buf
    })
    .await
    .expect("join");
    assert_eq!(&got, b"next");
    drop(stdin);
    drop(session);
}

/// pty（共有記述のまま）でも、満杯での取り消しで保持者が戻り排他が解放され、項目が掃除される（CRI-6・REPAIR-5・#4287。
/// 保持者が `write` の中で止まる場面は残余で、ここでは扱わない）。
#[test]
fn cri6_repair5_4287_pty_holder_waiting_on_full_master_is_cancellable() {
    use crate::sys::{WritePoll, poll_writable};
    let mut master = open_ptmx();
    let mut n = 0usize;
    while matches!(poll_writable(master.as_fd(), 0), Ok(WritePoll::Ready)) {
        master.write_all(b"x\n").expect("fill");
        n += 1;
        assert!(n < 1 << 20, "pty never filled");
    }
    let table = ArbiterTable::new(4);
    let arbiter = table
        .acquire(arbiter_key(&master).expect("key"))
        .expect("acquire");
    // カーネルは溜めた入力を後から ldisc へ流すので、満杯でも空きが戻りうる。
    // pty の容量（約 70 KiB）より大きいデータを渡し、取り消すまで書き終わらないようにする。
    let data = b"x\n".repeat(1 << 19);
    let cancel = AtomicBool::new(false);
    std::thread::scope(|sc| {
        let holder = sc.spawn(|| {
            write_all_retry(
                &mut master,
                &data,
                1,
                &cancel,
                &arbiter,
                WriteMode::PollFirst,
            )
        });
        std::thread::sleep(Duration::from_millis(100));
        assert!(!holder.is_finished());
        let t0 = Instant::now();
        cancel.store(true, Ordering::SeqCst);
        assert!(!holder.join().expect("join"));
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "elapsed {:?}",
            t0.elapsed()
        );
    });
    assert!(arbiter.try_lock().is_ok());
    drop(arbiter);
    assert_eq!(table.live_len(), 0);
}

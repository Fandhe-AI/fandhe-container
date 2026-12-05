//! logs 捕捉の土台の受け入れ照合テスト（TASK-157.7・#241・SUP-1・REPAIR-3・REPAIR-12）。
//!
//! 文字列照合は構文解析ではない（tests/monitor_loop.rs と同じ手法）。

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use fandhe_container_core::traits::{ErrorCode, TraitError};
use fandhe_container_supervisor::logs::{
    LinePart, LogCapture, LogSink, MemoryLogSink, OutputStreams, ReaderBudget, SinkOutcome,
    StreamKind,
};

/// AC1: 別スレッドが書く stdout / stderr 相当のパイプの両方を捕捉できる。
#[test]
fn sup1_task157_7_captures_both_streams_from_pipes() {
    let (out_r, mut out_w) = std::io::pipe().unwrap();
    let (err_r, mut err_w) = std::io::pipe().unwrap();
    let sink = Arc::new(MemoryLogSink::default());
    let cap = LogCapture::start(
        OutputStreams::new(
            &ReaderBudget::with_max_limit(),
            Some(Box::new(out_r)),
            Some(Box::new(err_r)),
        ),
        sink.clone(),
    )
    .unwrap();
    let w = std::thread::spawn(move || {
        out_w.write_all(b"hello\nworld\n").unwrap();
        err_w.write_all(b"oops\n").unwrap();
    });
    w.join().unwrap();
    let sum = cap.drain(Duration::from_secs(10)).unwrap();
    assert_eq!(sum.stdout().unwrap().lines(), 2);
    assert_eq!(sum.stderr().unwrap().lines(), 1);
    let lines = sink.snapshot().unwrap();
    let of = |k: StreamKind| -> Vec<Vec<u8>> {
        lines
            .iter()
            .filter(|l| l.stream == k)
            .map(|l| l.bytes.clone())
            .collect()
    };
    assert_eq!(
        of(StreamKind::Stdout),
        vec![b"hello".to_vec(), b"world".to_vec()]
    );
    assert_eq!(of(StreamKind::Stderr), vec![b"oops".to_vec()]);
}

/// AC2: 永続化・ローテーションが未実装であることと将来仕様（SUP-7・TASK-164）が明記されている。
#[test]
fn sup1_task157_7_logs_rs_documents_unimplemented_future_spec() {
    const LOGS_RS: &str = include_str!("../src/logs.rs");
    for needle in ["SUP-7", "TASK-164", "未実装", "永続化", "ローテーション"] {
        assert!(LOGS_RS.contains(needle), "logs.rs must mention {needle}");
    }
}

/// logs.rs は unsafe・OS 分岐・グローバル状態を持たない。
#[test]
fn sup1_task157_7_logs_rs_has_no_unsafe_or_global_state() {
    const LOGS_RS: &str = include_str!("../src/logs.rs");
    let body = LOGS_RS.split("#[cfg(test)]").next().unwrap_or(LOGS_RS);
    let code: String = body
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    for banned in [
        "\nstatic ",
        "\npub static ",
        "thread_local",
        "OnceLock",
        "LazyLock",
        "unsafe",
        "cfg(target_os",
    ] {
        assert!(!code.contains(banned), "logs.rs must not contain {banned}");
    }
}

/// TASK-164.1（#505）・SUP-7: 実パイプで 1 行を複数回の write に分けて送っても、行が壊れず 2 行で捕捉される。
/// sleep は read の分断を起こしやすくする補助で、どの分断タイミングでも成り立つ照合にしている。
#[test]
fn sup7_task164_1_line_split_across_pipe_writes_is_captured_intact() {
    let (out_r, mut out_w) = std::io::pipe().unwrap();
    let sink = Arc::new(MemoryLogSink::default());
    let cap = LogCapture::start(
        OutputStreams::new(&ReaderBudget::with_max_limit(), Some(Box::new(out_r)), None),
        sink.clone(),
    )
    .unwrap();
    let w = std::thread::spawn(move || {
        for part in [&b"hel"[..], &b"lo\nwor"[..], &b"ld\n"[..]] {
            out_w.write_all(part).unwrap();
            out_w.flush().unwrap();
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    w.join().unwrap();
    let sum = cap.drain(Duration::from_secs(10)).unwrap();
    assert_eq!(sum.stdout().unwrap().lines(), 2);
    let got: Vec<Vec<u8>> = sink
        .snapshot()
        .unwrap()
        .into_iter()
        .map(|l| l.bytes)
        .collect();
    assert_eq!(got, vec![b"hello".to_vec(), b"world".to_vec()]);
}

/// 最初の `unaccept_appends` 回の断片を未受理で返し、以後は受理する sink（#4957）。`unaccept_flush` が立つと
/// flush を未受理で返す。受理した断片の中身を記録し、受理のたびに `delivered` へ知らせる。
struct RecoveringSink {
    unaccept_appends: usize,
    appends: AtomicUsize,
    unaccept_flush: AtomicBool,
    accepted: Mutex<Vec<Vec<u8>>>,
    delivered: Mutex<mpsc::Sender<()>>,
}

impl RecoveringSink {
    fn new(unaccept_appends: usize) -> (Arc<Self>, mpsc::Receiver<()>) {
        let (tx, rx) = mpsc::channel();
        let sink = Arc::new(Self {
            unaccept_appends,
            appends: AtomicUsize::new(0),
            unaccept_flush: AtomicBool::new(false),
            accepted: Mutex::new(Vec::new()),
            delivered: Mutex::new(tx),
        });
        (sink, rx)
    }
}

impl LogSink for RecoveringSink {
    fn append(&self, _: StreamKind, _: &[u8]) -> Result<(), TraitError> {
        Err(TraitError::new(
            ErrorCode::Internal,
            "append must not be called",
        ))
    }
    fn append_part_outcome(
        &self,
        _: StreamKind,
        bytes: &[u8],
        _: LinePart<'_>,
    ) -> Result<SinkOutcome, TraitError> {
        if self.appends.fetch_add(1, Ordering::SeqCst) < self.unaccept_appends {
            return Ok(SinkOutcome::Unaccepted(ErrorCode::Unavailable));
        }
        self.accepted.lock().unwrap().push(bytes.to_vec());
        let _ = self.delivered.lock().unwrap().send(());
        Ok(SinkOutcome::Accepted)
    }
    fn flush_outcome(&self) -> Result<SinkOutcome, TraitError> {
        if self.unaccept_flush.load(Ordering::SeqCst) {
            return Ok(SinkOutcome::Unaccepted(ErrorCode::ResourceExhausted));
        }
        Ok(SinkOutcome::Accepted)
    }
}

/// #4957・SUP-7・REPAIR-4: 実パイプの捕捉で、sink が未受理を返した行は `discarded_lines` に数え、
/// コードを `error_code` に残し、捕捉は止めずに復帰後の行を届ける。
#[test]
fn sup7_4957_capture_counts_unaccepted_lines_and_delivers_after_recovery() {
    let (out_r, mut out_w) = std::io::pipe().unwrap();
    let (sink, _rx) = RecoveringSink::new(2);
    let cap = LogCapture::start(
        OutputStreams::new(&ReaderBudget::with_max_limit(), Some(Box::new(out_r)), None),
        sink.clone(),
    )
    .unwrap();
    out_w.write_all(b"a\nb\ncc\nddd\n").unwrap();
    drop(out_w);
    let sum = cap.drain(Duration::from_secs(10)).unwrap();
    let out = sum.stdout().unwrap();
    assert_eq!(out.lines(), 4);
    assert_eq!(out.discarded_lines(), 2);
    assert_eq!(out.error_code(), Some(ErrorCode::Unavailable));
    assert_eq!(sink.appends.load(Ordering::SeqCst), 4);
    assert_eq!(
        *sink.accepted.lock().unwrap(),
        vec![b"cc".to_vec(), b"ddd".to_vec()]
    );
}

/// #4957・SUP-7・REPAIR-4: 取消し（`cancel`）の後の flush は捕捉を続けないため、未受理を同じコードの `Err` で返す。
#[test]
fn sup7_4957_cancel_reports_unaccepted_flush_as_err() {
    let (out_r, mut out_w) = std::io::pipe().unwrap();
    let (sink, rx) = RecoveringSink::new(0);
    let cap = LogCapture::start(
        OutputStreams::new(&ReaderBudget::with_max_limit(), Some(Box::new(out_r)), None),
        sink.clone(),
    )
    .unwrap();
    out_w.write_all(b"a\n").unwrap();
    // 行が sink に届いてから flush を未受理にする（書き手は開いたままで、リーダーは次の read で待つ）。
    rx.recv_timeout(Duration::from_secs(10)).unwrap();
    sink.unaccept_flush.store(true, Ordering::SeqCst);
    let err = cap.cancel().unwrap_err();
    assert_eq!(err.code(), ErrorCode::ResourceExhausted);
    assert_eq!(*sink.accepted.lock().unwrap(), vec![b"a".to_vec()]);
    drop(out_w);
}

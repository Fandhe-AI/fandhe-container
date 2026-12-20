//! 出力先ごとの列で満杯なら待たずに捨てる `QueuedLogSink` の結合試験（SUP-7・CRI-2・REPAIR-4・REPAIR-5・#4946）。
//!
//! 公開 API だけで `LogCapture` → `TeeLogSink` → `QueuedLogSink` 2 つを通し、捕捉が止まらないこと・
//! 両方の出力先が捨てた行だけを `discarded_lines` に 1 回ずつ数えることを具体値で見る。
//! `CaptureHub` の締め切り（`close_writers`・`resume_writers`）も公開 API で通す（SUP-3）。
//! 記録先は呼ばれたら事象を送って門で止まる。事象の受信で順序を決め、固定の sleep は使わない。

use std::io::Read;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fandhe_container_core::traits::{ErrorCode, TraitError};
use fandhe_container_supervisor::log_pipeline::CaptureHub;
use fandhe_container_supervisor::logs::cri::TeeLogSink;
use fandhe_container_supervisor::logs::{
    CaptureSummary, LinePart, LogCapture, LogSink, MAX_LINE_BYTES, MemoryLogSink, OutputStreams,
    PartEnd, QueuedLogSink, ReaderBudget, ReopenGate, RetiredWriter, SinkOutcome, StreamKind,
    WriterReport,
};

const K: usize = MAX_LINE_BYTES;
const WAIT: Duration = Duration::from_secs(10);

/// 送られたバイト列を順に返し、送り手が落ちたら EOF を返す読み取り側。
struct ChanReader {
    rx: Receiver<Vec<u8>>,
    buf: Vec<u8>,
    pos: usize,
}

impl Read for ChanReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.pos >= self.buf.len() {
            match self.rx.recv() {
                Ok(b) => (self.buf, self.pos) = (b, 0),
                Err(_) => return Ok(0),
            }
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// 記録先: 呼ばれたら `(index, end, 長さ)` を送り、門（送り手を落とせば素通し）を待つ。
struct Gated {
    events: Mutex<Sender<(u64, PartEnd, usize)>>,
    gate: Mutex<Receiver<()>>,
    fail: Option<ErrorCode>,
}

type Events = Receiver<(u64, PartEnd, usize)>;

fn gated(fail: Option<ErrorCode>) -> (Arc<Gated>, Events, Sender<()>) {
    let (etx, erx) = mpsc::channel();
    let (gtx, grx) = mpsc::channel();
    let g = Gated {
        events: Mutex::new(etx),
        gate: Mutex::new(grx),
        fail,
    };
    (Arc::new(g), erx, gtx)
}

impl LogSink for Gated {
    fn append(&self, _: StreamKind, _: &[u8]) -> Result<(), TraitError> {
        unreachable!("the writer calls append_part")
    }

    fn append_part(
        &self,
        _: StreamKind,
        bytes: &[u8],
        part: LinePart<'_>,
    ) -> Result<(), TraitError> {
        let _ = self
            .events
            .lock()
            .unwrap()
            .send((part.index, part.end, bytes.len()));
        let _ = self.gate.lock().unwrap().recv_timeout(WAIT);
        match self.fail {
            Some(code) => Err(TraitError::new(code, "injected")),
            None => Ok(()),
        }
    }

    fn flush(&self) -> Result<(), TraitError> {
        Ok(())
    }
}

fn start(sink: Arc<dyn LogSink>) -> (LogCapture, Sender<Vec<u8>>) {
    let (tx, rx) = mpsc::channel();
    let reader = ChanReader {
        rx,
        buf: Vec::new(),
        pos: 0,
    };
    let cap = LogCapture::start(
        OutputStreams::new(
            &ReaderBudget::with_max_limit(),
            Some(Box::new(reader)),
            None,
        ),
        sink,
    )
    .expect("start");
    (cap, tx)
}

fn line(len: usize) -> Vec<u8> {
    let mut v = vec![b'x'; len];
    v.push(b'\n');
    v
}

fn discarded(s: &CaptureSummary) -> u64 {
    s.stdout().expect("stdout summary").discarded_lines()
}

fn recv(rx: &Events) -> (u64, PartEnd, usize) {
    rx.recv_timeout(WAIT).expect("writer event")
}

/// SUP-7・CRI-2: 片方の出力先だけが満杯で捨てても捕捉は止まらず、`discarded_lines` は 0。もう片方は全行を書く。
#[test]
fn sup7_cri2_4946_one_destination_drops_without_stopping_capture() {
    let (a_inner, a_ev, a_gate) = gated(None);
    let (b_inner, b_ev, b_gate) = gated(None);
    drop(b_gate);
    let a = Arc::new(QueuedLogSink::new(a_inner, "a"));
    let b = Arc::new(QueuedLogSink::new(b_inner, "b"));
    let (cap, tx) = start(Arc::new(TeeLogSink::new(a.clone(), b.clone())));
    tx.send(line(K)).expect("send");
    assert_eq!(recv(&a_ev), (0, PartEnd::Lf, K));
    assert_eq!(recv(&b_ev), (0, PartEnd::Lf, K));
    // A は 0 行目を書いている最中。1〜3 行目は列へ（3 × (K + 64) <= 4K）、4・5 行目は満杯で捨てる。
    // B は 1 行ずつ書き終えるのを待って送り、列を空に保つ。
    for _ in 1..=5 {
        tx.send(line(K)).expect("send");
        assert_eq!(recv(&b_ev), (0, PartEnd::Lf, K));
    }
    drop(tx);
    let summary = cap.drain(WAIT).expect("drain");
    assert_eq!(discarded(&summary), 0);
    drop(a_gate);
    let ra = a.close(Instant::now() + WAIT);
    assert_eq!((ra.settled, ra.dropped_lines, ra.failed), (true, 2, None));
    assert_eq!(a_ev.try_iter().count(), 3);
    let rb = b.close(Instant::now() + WAIT);
    assert_eq!((rb.settled, rb.dropped_lines, rb.failed), (true, 0, None));
}

/// SUP-7・CRI-2: 両方の出力先が捨てた行だけを `discarded_lines` に 1 行 1 回数える。
#[test]
fn sup7_cri2_4946_both_destinations_drop_counts_discarded_once() {
    let (a_inner, a_ev, a_gate) = gated(None);
    let (b_inner, b_ev, b_gate) = gated(None);
    let a = Arc::new(QueuedLogSink::new(a_inner, "a"));
    let b = Arc::new(QueuedLogSink::new(b_inner, "b"));
    let (cap, tx) = start(Arc::new(TeeLogSink::new(a.clone(), b.clone())));
    tx.send(line(K)).expect("send");
    recv(&a_ev);
    recv(&b_ev);
    for _ in 1..=5 {
        tx.send(line(K)).expect("send");
    }
    drop(tx);
    // 両方の書き手が止まったままでも捕捉は待たずに終わる。
    let summary = cap.drain(WAIT).expect("drain");
    assert_eq!(discarded(&summary), 2);
    drop((a_gate, b_gate));
    for q in [&a, &b] {
        let r = q.close(Instant::now() + WAIT);
        assert_eq!((r.settled, r.dropped_lines, r.pending_parts), (true, 2, 0));
    }
    assert_eq!((a_ev.try_iter().count(), b_ev.try_iter().count()), (3, 3));
}

/// CRI-2・SUP-7: 長い行の途中で満杯になったら、内容なしの `Dropped` を 1 回だけ渡し、行の残りを渡さない。
#[test]
fn cri2_sup7_4946_long_line_drop_passes_one_dropped() {
    let (inner, ev, gate) = gated(None);
    let q = Arc::new(QueuedLogSink::new(inner, "q"));
    let (cap, tx) = start(q.clone());
    tx.send(line(K)).expect("send");
    assert_eq!(recv(&ev), (0, PartEnd::Lf, K));
    // 5K + 10 バイトの行: 断片 0〜2 は列へ、断片 3 で満杯になり捨てる（4・5 は行の残り）。
    tx.send(line(5 * K + 10)).expect("send");
    tx.send(b"ok\n".to_vec()).expect("send");
    drop(tx);
    let summary = cap.drain(WAIT).expect("drain");
    assert_eq!(discarded(&summary), 1);
    drop(gate);
    let r = q.close(Instant::now() + WAIT);
    assert_eq!((r.settled, r.dropped_lines, r.failed), (true, 1, None));
    let got: Vec<_> = ev.try_iter().collect();
    let want = vec![
        (0, PartEnd::Continued, K),
        (1, PartEnd::Continued, K),
        (2, PartEnd::Continued, K),
        (3, PartEnd::Dropped, 0),
        (0, PartEnd::Lf, 2),
    ];
    assert_eq!(got, want);
}

/// SUP-7・REPAIR-4: 記録先の失敗で出力先は失敗状態に固定され、以後の追記は同じコードの `Err`。締め切り後の追記は捨てた行に数える。
#[test]
fn sup7_4946_failure_is_fixed_and_close_cuts_off() {
    let (inner, ev, gate) = gated(Some(ErrorCode::Unavailable));
    let q = Arc::new(QueuedLogSink::new(inner, "q"));
    let (cap, tx) = start(q.clone());
    tx.send(b"a\nb\n".to_vec()).expect("send");
    drop(tx);
    // 門を閉じたまま捕捉を終え、"a" と "b" の両方を受理させてから記録先を失敗させる。
    cap.drain(WAIT).expect("drain");
    drop(gate);
    let r = q.close(Instant::now() + WAIT);
    assert_eq!((r.settled, r.failed), (true, Some(ErrorCode::Unavailable)));
    assert_eq!(r.dropped_lines, 2);
    assert_eq!(recv(&ev), (0, PartEnd::Lf, 1));
    assert_eq!(ev.try_iter().count(), 0);
    let err = q.append(StreamKind::Stdout, b"c").unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unavailable);

    let (inner, _ev, gate) = gated(None);
    drop(gate);
    let q = QueuedLogSink::new(inner, "q");
    assert_eq!(q.append(StreamKind::Stdout, b"a"), Ok(()));
    assert!(q.close(Instant::now() + WAIT).settled);
    assert_eq!(q.append(StreamKind::Stdout, b"b"), Ok(()));
    assert_eq!(q.close(Instant::now() + WAIT).dropped_lines, 1);
}

fn stdout_lines(sink: &MemoryLogSink) -> Vec<Vec<u8>> {
    let lines = sink.snapshot().expect("snapshot");
    lines.into_iter().map(|l| l.bytes).collect()
}

/// SUP-3・SUP-7・REPAIR-5: 再起動の締め切り中に届いた行で主（`@container-logs`）は恒久失敗にならず、
/// `resume_writers` の後の行は主にも届く。締め切り中の行は副だけが受け、主は捨てた行に数える。
#[test]
fn sup3_sup7_4946_closed_window_keeps_primary_alive() {
    let (inner, ev, gate) = gated(None);
    drop(gate);
    let primary = Arc::new(QueuedLogSink::new(inner, "primary"));
    let secondary = Arc::new(MemoryLogSink::default());
    let tee = Arc::new(TeeLogSink::new(primary.clone(), secondary.clone()));
    let hub = CaptureHub::new(tee.clone());

    let reports = hub.close_writers(Instant::now() + WAIT);
    let got: Vec<_> = reports.iter().map(|r| (r.destination, r.settled)).collect();
    assert_eq!(got, vec![("primary", true)]);
    assert_eq!(tee.append(StreamKind::Stdout, b"in-window"), Ok(()));
    hub.resume_writers();
    assert_eq!(tee.append(StreamKind::Stdout, b"after"), Ok(()));
    assert!(hub.finish(WAIT).is_none());

    assert_eq!(recv(&ev), (0, PartEnd::Lf, b"after".len()));
    assert_eq!(ev.try_iter().count(), 0);
    let r = primary.close(Instant::now() + WAIT);
    assert_eq!((r.settled, r.dropped_lines, r.failed), (true, 1, None));
    assert_eq!(
        stdout_lines(&secondary),
        vec![b"in-window".to_vec(), b"after".to_vec()]
    );
}

/// SUP-3・SUP-7・REPAIR-5: 1 つ目の出力先の記録先が止まっていても、2 つ目は同じ締め切りの内に列を書き切る。
#[test]
fn sup3_sup7_4946_slow_first_destination_does_not_starve_second() {
    let (slow, slow_ev, slow_gate) = gated(None);
    let (fast, fast_ev, fast_gate) = gated(None);
    drop(fast_gate);
    let tee = Arc::new(TeeLogSink::new(
        Arc::new(QueuedLogSink::new(slow, "slow")),
        Arc::new(QueuedLogSink::new(fast, "fast")),
    ));
    let hub = CaptureHub::new(tee.clone());
    for _ in 0..3 {
        assert_eq!(tee.append(StreamKind::Stdout, b"l"), Ok(()));
    }
    // 1 つ目は 1 行目の記録で止まっている。
    assert_eq!(recv(&slow_ev), (0, PartEnd::Lf, 1));

    let reports = hub.close_writers(Instant::now() + Duration::from_secs(3));
    let got: Vec<_> = reports
        .iter()
        .map(|r| (r.destination, r.settled, r.pending_parts))
        .collect();
    assert_eq!(got, vec![("slow", false, 3), ("fast", true, 0)]);
    let written: Vec<_> = fast_ev.try_iter().collect();
    assert_eq!(written, vec![(0, PartEnd::Lf, 1); 3]);
    drop(slow_gate);
    hub.resume_writers();
    assert!(hub.finish(WAIT).is_none());
}

/// 回復できる記録先: `!` で始まる断片で失敗状態に入り、開き直しまで `Err` を返す。書けた断片を残す。
#[derive(Default)]
struct Flaky {
    failed: Mutex<bool>,
    written: Mutex<Vec<(Vec<u8>, PartEnd)>>,
}

impl LogSink for Flaky {
    fn append(&self, _: StreamKind, _: &[u8]) -> Result<(), TraitError> {
        unreachable!("the writer calls append_part")
    }

    fn append_part(
        &self,
        _: StreamKind,
        bytes: &[u8],
        part: LinePart<'_>,
    ) -> Result<(), TraitError> {
        let mut failed = self.failed.lock().unwrap();
        *failed |= bytes.first() == Some(&b'!');
        if *failed {
            return Err(TraitError::new(ErrorCode::Internal, "injected"));
        }
        self.written
            .lock()
            .unwrap()
            .push((bytes.to_vec(), part.end));
        Ok(())
    }

    fn flush(&self) -> Result<(), TraitError> {
        Ok(())
    }

    fn reopen(&self, _: Instant, gate: ReopenGate<'_>) -> Result<RetiredWriter, TraitError> {
        gate(&mut || *self.failed.lock().unwrap() = false);
        Ok(RetiredWriter::default())
    }

    fn owns_failure_state(&self) -> bool {
        true
    }

    fn failure_code(&self) -> Option<ErrorCode> {
        self.failed.lock().unwrap().then_some(ErrorCode::Internal)
    }
}

/// 列へ委ね、列が返した後に断片を残す。`TeeLogSink` は主・副の順に呼ぶため、主の観測だけでは副の呼び出しを待てない。
struct Seen {
    q: Arc<QueuedLogSink>,
    parts: Mutex<Vec<Vec<u8>>>,
}

impl LogSink for Seen {
    fn append(&self, _: StreamKind, _: &[u8]) -> Result<(), TraitError> {
        unreachable!("the tee calls append_part_outcome")
    }

    fn append_part(&self, s: StreamKind, b: &[u8], p: LinePart<'_>) -> Result<(), TraitError> {
        self.append_part_outcome(s, b, p).map(|_| ())
    }

    fn append_part_outcome(
        &self,
        s: StreamKind,
        b: &[u8],
        p: LinePart<'_>,
    ) -> Result<SinkOutcome, TraitError> {
        let r = self.q.append_part_outcome(s, b, p);
        self.parts.lock().unwrap().push(b.to_vec());
        r
    }

    fn flush(&self) -> Result<(), TraitError> {
        self.q.flush()
    }

    fn flush_outcome(&self) -> Result<SinkOutcome, TraitError> {
        self.q.flush_outcome()
    }

    fn owns_failure_state(&self) -> bool {
        self.q.owns_failure_state()
    }

    fn failure_code(&self) -> Option<ErrorCode> {
        self.q.failure_code()
    }
}

fn poll(what: &str, cond: impl Fn() -> bool) {
    let limit = Instant::now() + WAIT;
    while !cond() {
        assert!(Instant::now() < limit, "timed out waiting for {what}");
        std::thread::yield_now();
    }
}

/// SUP-7・CRI-2・REPAIR-4: 回復できる記録先の失敗をまたぐ行は 1 回ずつ数え、`TeeLogSink` は失敗中も列を呼び続け、
/// 開き直しの後の行は記録先へ戻る。失敗の途中で始まった長い行の残り（`tail`）と、失敗中の行（`mid`）で 2 行。
#[test]
fn sup7_cri2_4946_recoverable_failure_counts_spanning_line_once_and_resumes() {
    let flaky = Arc::new(Flaky::default());
    let q = Arc::new(QueuedLogSink::new(flaky.clone(), "cri_log"));
    let primary = Arc::new(MemoryLogSink::default());
    let seen = Arc::new(Seen {
        q: q.clone(),
        parts: Mutex::default(),
    });
    let (cap, tx) = start(Arc::new(TeeLogSink::new(primary.clone(), seen.clone())));

    let mut head = vec![b'!'];
    head.extend(vec![b'x'; K]);
    tx.send(head).expect("send");
    poll("writer failure", || q.failure_code().is_some());
    tx.send(b"tail\nmid\n".to_vec()).expect("send");
    // 列が `mid` を受けてから開き直す（主に出ただけでは列の呼び出しがまだのことがある。#5228）。
    poll("mid line in queue", || {
        seen.parts.lock().unwrap().last().map(Vec::as_slice) == Some(b"mid")
    });
    q.reopen(Instant::now() + WAIT, &|f| {
        f();
        true
    })
    .expect("reopen");
    assert_eq!(q.failure_code(), None);
    tx.send(b"ok\n".to_vec()).expect("send");
    drop(tx);
    let summary = cap.drain(WAIT).expect("drain");

    assert_eq!(discarded(&summary), 0);
    let r = q.close(Instant::now() + WAIT);
    assert_eq!((r.settled, r.dropped_lines, r.failed), (true, 2, None));
    assert_eq!(
        *flaky.written.lock().unwrap(),
        vec![(b"ok".to_vec(), PartEnd::Lf)]
    );
}

/// 回復できる記録先: 内容なしの終端（`Dropped`）の書き込みで失敗状態に入る。門は [`Gated`] と同じ。
struct FailsOnDropped {
    events: Mutex<Sender<(u64, PartEnd, usize)>>,
    gate: Mutex<Receiver<()>>,
    failed: Mutex<bool>,
}

impl LogSink for FailsOnDropped {
    fn append(&self, _: StreamKind, _: &[u8]) -> Result<(), TraitError> {
        unreachable!("the writer calls append_part")
    }

    fn append_part(
        &self,
        _: StreamKind,
        bytes: &[u8],
        part: LinePart<'_>,
    ) -> Result<(), TraitError> {
        let _ = self
            .events
            .lock()
            .unwrap()
            .send((part.index, part.end, bytes.len()));
        let _ = self.gate.lock().unwrap().recv_timeout(WAIT);
        let mut failed = self.failed.lock().unwrap();
        *failed |= part.end == PartEnd::Dropped;
        if *failed {
            return Err(TraitError::new(ErrorCode::Internal, "injected"));
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), TraitError> {
        Ok(())
    }

    fn owns_failure_state(&self) -> bool {
        true
    }

    fn failure_code(&self) -> Option<ErrorCode> {
        self.failed.lock().unwrap().then_some(ErrorCode::Internal)
    }
}

/// 渡したバイト列を返し終えたら読み取りエラーを返す読み取り側（行の終端を届けずに捕捉を終える）。
struct ThenError(std::io::Cursor<Vec<u8>>);

impl Read for ThenError {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        match self.0.read(out)? {
            0 => Err(std::io::Error::other("injected")),
            n => Ok(n),
        }
    }
}

/// 1 本のストリームだけを捕捉し、読み終えるまで待つ。
fn capture_one(sink: Arc<dyn LogSink>, reader: Box<dyn Read + Send>, stdout: bool) {
    let (out, err) = if stdout {
        (Some(reader), None)
    } else {
        (None, Some(reader))
    };
    let budget = ReaderBudget::with_max_limit();
    let cap = LogCapture::start(OutputStreams::new(&budget, out, err), sink).expect("start");
    cap.drain(WAIT).expect("drain");
}

/// 読み取りエラーで終端の来ない stdout の行 "a" を書いている間に、次の捕捉の stderr の 3 行で列を埋め、
/// その次の捕捉の stdout の行頭を満杯で捨てて "a" を内容なしの終端で閉じる（再起動で捕捉を作り直す順。SUP-3）。
/// 門を開けて締め切り、報告を返す。
fn close_open_line_by_full_head(
    inner: Arc<dyn LogSink>,
    ev: &Events,
    gate: Sender<()>,
) -> WriterReport {
    let q = Arc::new(QueuedLogSink::new(inner, "q"));
    let a = ThenError(std::io::Cursor::new(vec![b'a'; K + 1]));
    capture_one(q.clone(), Box::new(a), true);
    assert_eq!(recv(ev), (0, PartEnd::Continued, K));
    capture_one(
        q.clone(),
        Box::new(std::io::Cursor::new(line(K).repeat(3))),
        false,
    );
    capture_one(q.clone(), Box::new(std::io::Cursor::new(line(K))), true);
    drop(gate);
    q.close(Instant::now() + WAIT)
}

/// SUP-7・REPAIR-4: 満杯の行頭が閉じた書きかけの行 "a" は、記録先の失敗でも捨てた行に 1 回数える（#5128）。
/// 回復しない失敗は "a" の書き込みで起き、列の stderr の 3 行・"a"・捨てた行頭の 5 行。回復しうる失敗は
/// "a" を閉じる終端の書き込みで起き、"a"・捨てた行頭の 2 行。
#[test]
fn sup7_5128_line_closed_by_full_head_is_counted_on_sink_failure() {
    let (inner, ev, gate) = gated(Some(ErrorCode::Unavailable));
    let r = close_open_line_by_full_head(inner, &ev, gate);
    let got = (r.settled, r.dropped_lines, r.failed);
    assert_eq!(got, (true, 5, Some(ErrorCode::Unavailable)));

    let (etx, ev) = mpsc::channel();
    let (gate, grx) = mpsc::channel();
    let inner = Arc::new(FailsOnDropped {
        events: Mutex::new(etx),
        gate: Mutex::new(grx),
        failed: Mutex::new(false),
    });
    let r = close_open_line_by_full_head(inner, &ev, gate);
    let got = (r.settled, r.dropped_lines, r.failed);
    assert_eq!(got, (true, 2, Some(ErrorCode::Internal)));
}

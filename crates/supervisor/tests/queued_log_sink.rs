//! 出力先ごとの列で満杯なら待たずに捨てる `QueuedLogSink` の結合試験（SUP-7・CRI-2・REPAIR-4・REPAIR-5・#4946）。
//!
//! 公開 API だけで `LogCapture` → `TeeLogSink` → `QueuedLogSink` 2 つを通し、捕捉が止まらないこと・
//! 両方の出力先が捨てた行だけを `discarded_lines` に 1 回ずつ数えることを具体値で見る。
//! 記録先は呼ばれたら事象を送って門で止まる。事象の受信で順序を決め、固定の sleep は使わない。

use std::io::Read;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fandhe_container_core::traits::{ErrorCode, TraitError};
use fandhe_container_supervisor::logs::cri::TeeLogSink;
use fandhe_container_supervisor::logs::{
    CaptureSummary, LinePart, LogCapture, LogSink, MAX_LINE_BYTES, OutputStreams, PartEnd,
    QueuedLogSink, ReaderBudget, StreamKind,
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

/// SUP-7・REPAIR-4: 記録先の失敗で出力先は失敗状態に固定され、以後の追記は同じコードの `Err`。締め切り後は `FailedPrecondition`。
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
    let err = q.append(StreamKind::Stdout, b"b").unwrap_err();
    assert_eq!(err.code(), ErrorCode::FailedPrecondition);
}

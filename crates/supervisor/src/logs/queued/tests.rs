//! [`QueuedLogSink`] の単体試験（SUP-7・CRI-2・REPAIR-4・REPAIR-5・#4946）。
//!
//! 記録先は呼ばれるたびに事象を送ってから門で止まる。事象の受信で「書き手が書いている最中」を知り、
//! 固定の sleep を使わずに列の中身を決める。

use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fandhe_container_core::traits::{ErrorCode, TraitError};

use fandhe_container_core::observability::OpName;

use super::{
    APPEND_OP_NAME, Entry, FLUSH_OP_NAME, ITEM_OVERHEAD_BYTES, Item, QueuedLogSink, WriterReport,
    lost_lines, stall_line,
};
use crate::logs::{
    LinePart, LogSink, MAX_LINE_BYTES, PartEnd, ReopenGate, RetiredWriter, SinkOutcome, StreamKind,
};

const K: usize = MAX_LINE_BYTES;
const WAIT: Duration = Duration::from_secs(10);

#[derive(Debug, PartialEq, Eq)]
enum Ev {
    Part {
        index: u64,
        end: PartEnd,
        bytes: Vec<u8>,
        head: Vec<u8>,
        at: SystemTime,
    },
    Flush,
    Reopen,
}

/// 呼ばれるたびに事象を送り、門（1 回の呼び出しに 1 件。送り手を落とせば素通し）を待つ記録先。
struct Gated {
    events: Mutex<Sender<Ev>>,
    gate: Mutex<Receiver<()>>,
    calls: Mutex<usize>,
    fail_part_at: Option<(usize, ErrorCode)>,
    fail_flush: Option<ErrorCode>,
}

impl Gated {
    fn new(
        fail_part_at: Option<(usize, ErrorCode)>,
        fail_flush: Option<ErrorCode>,
    ) -> (Arc<Self>, Receiver<Ev>, Sender<()>) {
        let (etx, erx) = mpsc::channel();
        let (gtx, grx) = mpsc::channel();
        let sink = Arc::new(Self {
            events: Mutex::new(etx),
            gate: Mutex::new(grx),
            calls: Mutex::new(0),
            fail_part_at,
            fail_flush,
        });
        (sink, erx, gtx)
    }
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
        let _ = self.events.lock().unwrap().send(Ev::Part {
            index: part.index,
            end: part.end,
            bytes: bytes.to_vec(),
            head: part.head.to_vec(),
            at: part.at,
        });
        let _ = self.gate.lock().unwrap().recv_timeout(WAIT);
        let mut calls = self.calls.lock().unwrap();
        let n = *calls;
        *calls += 1;
        match self.fail_part_at {
            Some((at, code)) if at == n => Err(TraitError::new(code, "injected")),
            _ => Ok(()),
        }
    }

    fn flush(&self) -> Result<(), TraitError> {
        let _ = self.events.lock().unwrap().send(Ev::Flush);
        match self.fail_flush {
            Some(code) => Err(TraitError::new(code, "injected")),
            None => Ok(()),
        }
    }

    /// 開き直しは事象を送って常に成功する（呼び出しの順序と失敗状態の解除の試験用）。
    fn reopen(&self, _: Instant, _: ReopenGate<'_>) -> Result<RetiredWriter, TraitError> {
        let _ = self.events.lock().unwrap().send(Ev::Reopen);
        Ok(RetiredWriter::default())
    }
}

fn t(n: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(n)
}

fn part(index: u64, end: PartEnd, at: SystemTime) -> LinePart<'static> {
    LinePart {
        index,
        end,
        head: &[],
        at,
    }
}

fn recv(rx: &Receiver<Ev>) -> Ev {
    rx.recv_timeout(WAIT).expect("writer event")
}

fn report(
    settled: bool,
    dropped_lines: u64,
    pending: usize,
    failed: Option<ErrorCode>,
) -> WriterReport {
    WriterReport {
        destination: "test",
        settled,
        dropped_lines,
        pending_parts: pending,
        failed,
    }
}

const FULL: Result<SinkOutcome, TraitError> =
    Ok(SinkOutcome::Unaccepted(ErrorCode::ResourceExhausted));

/// SUP-7・REPAIR-5: 満杯なら待たずに捨て、結果版は `Unaccepted`・従来版は `Ok`。flush は受理した行だけを書く。
#[test]
fn sup7_4946_full_queue_drops_without_waiting() {
    let (inner, ev, release) = Gated::new(None, None);
    let q = QueuedLogSink::new(inner, "test");
    let line = vec![b'x'; K];
    let ok = Ok(SinkOutcome::Accepted);
    assert_eq!(
        q.append_part_outcome(StreamKind::Stdout, &line, part(0, PartEnd::Lf, t(0))),
        ok
    );
    assert!(matches!(recv(&ev), Ev::Part { index: 0, .. }));
    // 列へ 3 行（3 × (K + 64) = 196800）。4 行目で 262400 > 262144。
    for i in 1..=3 {
        let r = q.append_part_outcome(StreamKind::Stdout, &line, part(0, PartEnd::Lf, t(i)));
        assert_eq!(r, ok, "line {i}");
    }
    let r = q.append_part_outcome(StreamKind::Stdout, &line, part(0, PartEnd::Lf, t(4)));
    assert_eq!(r, FULL);
    assert_eq!(q.append(StreamKind::Stdout, &line), Ok(()));
    assert_eq!(
        q.append_part(StreamKind::Stderr, &line, part(0, PartEnd::Lf, t(6))),
        Ok(())
    );
    {
        let st = q.shared.lock();
        assert_eq!(st.dropped_lines, 3);
        assert!(st.stall_reported);
        assert_eq!(st.queued_bytes, 3 * (K + ITEM_OVERHEAD_BYTES));
    }
    assert_eq!(q.flush(), Ok(()));
    drop(release);
    assert_eq!(q.close(Instant::now() + WAIT), report(true, 3, 0, None));
    let rest: Vec<Ev> = ev.try_iter().collect();
    let ats: Vec<SystemTime> = rest
        .iter()
        .filter_map(|e| match e {
            Ev::Part { at, .. } => Some(*at),
            Ev::Flush | Ev::Reopen => None,
        })
        .collect();
    assert_eq!(ats, vec![t(1), t(2), t(3)]);
    assert_eq!(rest.last(), Some(&Ev::Flush));
    assert_eq!(rest.len(), 4);
}

/// CRI-2・SUP-7: 行の途中で捨てたら内容なしの `Dropped` を 1 回だけ渡し、行の残りは渡さない。`at` は捕捉の値。
#[test]
fn cri2_sup7_4946_mid_line_drop_passes_one_empty_dropped() {
    let (inner, ev, release) = Gated::new(None, None);
    let q = QueuedLogSink::new(inner, "test");
    let k = vec![b'y'; K];
    let ok = Ok(SinkOutcome::Accepted);
    let cont = PartEnd::Continued;
    assert_eq!(
        q.append_part_outcome(StreamKind::Stdout, &k, part(0, cont, t(0))),
        ok
    );
    assert!(matches!(recv(&ev), Ev::Part { index: 0, .. }));
    for i in 1..=3 {
        assert_eq!(
            q.append_part_outcome(StreamKind::Stdout, &k, part(i, cont, t(i))),
            ok
        );
    }
    assert_eq!(
        q.append_part_outcome(StreamKind::Stdout, &k, part(4, cont, t(4))),
        FULL
    );
    assert_eq!(
        q.append_part(StreamKind::Stdout, &k, part(5, cont, t(5))),
        Ok(())
    );
    assert_eq!(
        q.append_part_outcome(StreamKind::Stdout, b"z", part(6, PartEnd::Lf, t(6))),
        FULL
    );
    assert_eq!(
        q.append_part_outcome(StreamKind::Stdout, b"ok", part(0, PartEnd::Lf, t(7))),
        ok
    );
    drop(release);
    assert_eq!(q.close(Instant::now() + WAIT), report(true, 1, 0, None));

    let mut want = VecDeque::new();
    for i in 1..=3 {
        want.push_back(Ev::Part {
            index: i,
            end: cont,
            bytes: k.clone(),
            head: k.clone(),
            at: t(i),
        });
    }
    want.push_back(Ev::Part {
        index: 4,
        end: PartEnd::Dropped,
        bytes: Vec::new(),
        head: k.clone(),
        at: t(4),
    });
    want.push_back(Ev::Part {
        index: 0,
        end: PartEnd::Lf,
        bytes: b"ok".to_vec(),
        head: Vec::new(),
        at: t(7),
    });
    want.push_back(Ev::Flush);
    assert_eq!(ev.try_iter().collect::<VecDeque<_>>(), want);
}

/// CRI-2・SUP-7: 終端の来なかった行の後の行頭を満杯で捨てたら、前の行を `Dropped` で閉じる（`P` だけの行を残さない）。
#[test]
fn cri2_sup7_4946_dropped_line_head_closes_unterminated_line() {
    let (inner, ev, release) = Gated::new(None, None);
    let q = QueuedLogSink::new(inner, "test");
    let ok = Ok(SinkOutcome::Accepted);
    let a = part(0, PartEnd::Continued, t(0));
    assert_eq!(q.append_part_outcome(StreamKind::Stdout, b"a", a), ok);
    assert!(matches!(recv(&ev), Ev::Part { index: 0, .. }));
    let k = vec![b'e'; K];
    for i in 1..=3 {
        let e = part(0, PartEnd::Lf, t(i));
        assert_eq!(q.append_part_outcome(StreamKind::Stderr, &k, e), ok);
    }
    // stdout の "a" の行は終端が来ないまま次の行頭が満杯で捨てられる。
    let b = part(0, PartEnd::Lf, t(4));
    assert_eq!(q.append_part_outcome(StreamKind::Stdout, &k, b), FULL);
    drop(release);
    assert_eq!(q.close(Instant::now() + WAIT), report(true, 1, 0, None));
    let rest: Vec<Ev> = ev.try_iter().collect();
    let closed = Ev::Part {
        index: 1,
        end: PartEnd::Dropped,
        bytes: Vec::new(),
        head: b"a".to_vec(),
        at: t(4),
    };
    assert_eq!(rest.get(3), Some(&closed));
    assert_eq!(rest.get(4), Some(&Ev::Flush));
    assert_eq!(rest.len(), 5);
}

/// REPAIR-4: 書き手の記録先の呼び出しを操作ごとに成功・失敗とレイテンシで数える。
#[test]
fn repair4_4946_writer_records_op_stats() {
    let stats = |q: &QueuedLogSink, name: &str| {
        let s = q.recorder().snapshot_op(&OpName::new(name).unwrap());
        s.map(|s| (s.success(), s.failure(), s.latency().is_some()))
    };
    let (inner, ev, release) = Gated::new(Some((1, ErrorCode::Unavailable)), None);
    let q = QueuedLogSink::new(inner, "test");
    assert_eq!(q.append(StreamKind::Stdout, b"a"), Ok(()));
    assert!(matches!(recv(&ev), Ev::Part { .. }));
    assert_eq!(q.append(StreamKind::Stdout, b"b"), Ok(()));
    drop(release);
    let r = q.close(Instant::now() + WAIT);
    assert_eq!(r, report(true, 1, 0, Some(ErrorCode::Unavailable)));
    assert_eq!(stats(&q, APPEND_OP_NAME), Some((1, 1, true)));
    assert_eq!(stats(&q, FLUSH_OP_NAME), None);

    let (inner, _ev, release) = Gated::new(None, None);
    drop(release);
    let q = QueuedLogSink::new(inner, "test");
    assert_eq!(q.append(StreamKind::Stdout, b"a"), Ok(()));
    assert_eq!(q.close(Instant::now() + WAIT), report(true, 0, 0, None));
    assert_eq!(stats(&q, APPEND_OP_NAME), Some((1, 0, true)));
    assert_eq!(stats(&q, FLUSH_OP_NAME), Some((1, 0, true)));
}

/// SUP-7・REPAIR-4: 記録先の最初の `Err` で失敗状態に固定し、列を捨てて失った行を重複なく数える。
#[test]
fn sup7_4946_inner_failure_is_fixed() {
    let (inner, ev, release) = Gated::new(Some((0, ErrorCode::Unavailable)), None);
    let q = QueuedLogSink::new(inner, "test");
    let ok = Ok(SinkOutcome::Accepted);
    assert_eq!(
        q.append_part_outcome(StreamKind::Stdout, b"a", part(0, PartEnd::Lf, t(0))),
        ok
    );
    assert!(matches!(recv(&ev), Ev::Part { index: 0, .. }));
    assert_eq!(
        q.append_part_outcome(StreamKind::Stdout, b"b", part(0, PartEnd::Lf, t(1))),
        ok
    );
    let c = part(0, PartEnd::Continued, t(2));
    assert_eq!(q.append_part_outcome(StreamKind::Stderr, b"c", c), ok);
    drop(release);
    // 書いていた "a"・列の "b"・行の途中の "c" の 3 行。
    let r = q.close(Instant::now() + WAIT);
    assert_eq!(r, report(true, 3, 0, Some(ErrorCode::Unavailable)));
    assert_eq!(ev.try_iter().count(), 0);
    let err = q
        .append_part_outcome(StreamKind::Stdout, b"d", part(0, PartEnd::Lf, t(3)))
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unavailable);
    assert_eq!(q.flush().unwrap_err().code(), ErrorCode::Unavailable);
}

/// SUP-7・REPAIR-4: flush の失敗は失敗状態にするが、書き終えた行を捨てた行に数えない。
#[test]
fn sup7_4946_flush_failure_does_not_count_written_lines() {
    let (inner, _ev, release) = Gated::new(None, Some(ErrorCode::PermissionDenied));
    drop(release);
    let q = QueuedLogSink::new(inner, "test");
    assert_eq!(q.append(StreamKind::Stdout, b"a"), Ok(()));
    let r = q.close(Instant::now() + WAIT);
    assert_eq!(r, report(true, 0, 0, Some(ErrorCode::PermissionDenied)));
}

/// SUP-7・REPAIR-5: close は受理を締め切り、行の途中を `Dropped` で閉じ、受理済みを書き切る。期限で抜けなければ未決着。
#[test]
fn sup7_4946_close_cuts_off_and_drains() {
    let (inner, ev, release) = Gated::new(None, None);
    let q = QueuedLogSink::new(inner, "test");
    let c = part(0, PartEnd::Continued, t(0));
    assert_eq!(
        q.append_part_outcome(StreamKind::Stdout, b"a", c),
        Ok(SinkOutcome::Accepted)
    );
    assert!(matches!(recv(&ev), Ev::Part { index: 0, .. }));
    // 書いている "a" と、締め切りで積んだ終端。
    assert_eq!(q.close(Instant::now()), report(false, 1, 2, None));
    assert_eq!(
        q.append_part_outcome(StreamKind::Stderr, b"z", part(0, PartEnd::Lf, t(1))),
        Ok(SinkOutcome::Unaccepted(ErrorCode::FailedPrecondition))
    );
    drop(release);
    assert_eq!(q.close(Instant::now() + WAIT), report(true, 2, 0, None));
    let rest: Vec<Ev> = ev.try_iter().collect();
    assert!(matches!(
        rest.first(),
        Some(Ev::Part { index: 1, end: PartEnd::Dropped, bytes, head, .. }) if bytes.is_empty() && head == b"a"
    ));
    assert_eq!(rest.get(1), Some(&Ev::Flush));
    assert_eq!(rest.len(), 2);
}

/// SUP-7・REPAIR-5: `Drop` は待たずに締め切り、書き手は受理済みの列を書き切って flush する。
#[test]
fn sup7_4946_drop_lets_writer_drain() {
    let (inner, ev, release) = Gated::new(None, None);
    let q = QueuedLogSink::new(inner, "test");
    assert_eq!(q.append(StreamKind::Stdout, b"a"), Ok(()));
    assert!(matches!(recv(&ev), Ev::Part { .. }));
    assert_eq!(q.append(StreamKind::Stdout, b"b"), Ok(()));
    drop(q);
    drop(release);
    assert!(matches!(recv(&ev), Ev::Part { bytes, .. } if bytes == b"b"));
    assert_eq!(recv(&ev), Ev::Flush);
}

/// SUP-7: 記録先と同じ入力の拒否は `Err` だが、出力先を失敗状態にしない。従来版の `append` は切り詰める。
#[test]
fn sup7_4946_rejects_invalid_part_without_failing() {
    let (inner, ev, release) = Gated::new(None, None);
    drop(release);
    let q = QueuedLogSink::new(inner, "test");
    let lf = q.append_part_outcome(StreamKind::Stdout, b"a\nb", part(0, PartEnd::Lf, t(0)));
    assert_eq!(lf.unwrap_err().code(), ErrorCode::InvalidArgument);
    let long = vec![b'l'; K + 1];
    let r = q.append_part_outcome(StreamKind::Stdout, &long, part(0, PartEnd::Lf, t(0)));
    assert_eq!(r.unwrap_err().code(), ErrorCode::InvalidArgument);
    assert_eq!(q.append(StreamKind::Stdout, &long), Ok(()));
    assert_eq!(q.close(Instant::now() + WAIT), report(true, 0, 0, None));
    assert!(matches!(recv(&ev), Ev::Part { bytes, .. } if bytes.len() == K));
}

fn item(stream: StreamKind, end: PartEnd, starts_line: bool) -> Entry {
    Entry::Part(Item {
        stream,
        bytes: Vec::new(),
        end,
        starts_line,
        at: t(0),
    })
}

/// SUP-7・REPAIR-4: 失敗で失う行は、終端・行頭で閉じた前の行・開いたままの行を 1 回ずつ数え、`Dropped` は数えない。
#[test]
fn sup7_4946_lost_lines_counts_each_line_once() {
    use PartEnd::{Continued, Dropped, Lf};
    use StreamKind::{Stderr, Stdout};
    let q: VecDeque<Entry> = [
        item(Stdout, Continued, false), // 書き手側で開いた行の続き
        item(Stdout, Dropped, false),   // 捨てたときに数え済み
        item(Stdout, Lf, true),         // 1
        item(Stderr, Continued, true),  // 次の行頭で閉じる: 1
        item(Stderr, Lf, true),         // 1
        item(Stdout, Continued, true),  // 開いたまま: 1
        Entry::Flush,
    ]
    .into_iter()
    .collect();
    assert_eq!(lost_lines(&q, [true, false], false), 4);
    assert_eq!(lost_lines(&VecDeque::new(), [true, true], true), 3);
}

/// SUP-7・REPAIR-4: `writer_stalled` の行は出力先の名前だけを持ち、行の内容を含めない。
#[test]
fn sup7_4946_stall_line_format() {
    assert_eq!(
        stall_line("cri_log"),
        "{\"component\":\"supervisor.logs\",\"operation\":\"queued_append\",\"result\":\"writer_stalled\",\"destination\":\"cri_log\"}\n"
    );
}

fn allow(f: &mut dyn FnMut()) -> bool {
    f();
    true
}

/// 書き手の記録先の呼び出しの本文（断片）だけを順に集める。
fn written(ev: &Receiver<Ev>) -> Vec<Vec<u8>> {
    ev.try_iter()
        .filter_map(|e| match e {
            Ev::Part { bytes, .. } => Some(bytes),
            Ev::Flush | Ev::Reopen => None,
        })
        .collect()
}

/// SUP-3・SUP-7: close の後の追記は捨てた行に数えて拒み、resume で受理と書き手が戻る。
#[test]
fn sup3_sup7_4946_resume_reopens_acceptance() {
    let (inner, ev, release) = Gated::new(None, None);
    drop(release);
    let q = QueuedLogSink::new(inner, "test");
    assert_eq!(q.append(StreamKind::Stdout, b"a"), Ok(()));
    assert_eq!(q.close(Instant::now() + WAIT), report(true, 0, 0, None));
    assert_eq!(q.append(StreamKind::Stdout, b"b"), Ok(()));
    q.resume();
    assert_eq!(
        q.append_part_outcome(StreamKind::Stdout, b"c", part(0, PartEnd::Lf, t(1))),
        Ok(SinkOutcome::Accepted)
    );
    assert_eq!(q.close(Instant::now() + WAIT), report(true, 1, 0, None));
    assert_eq!(written(&ev), vec![b"a".to_vec(), b"c".to_vec()]);
}

/// CRI-2・SUP-7: 開き直しの成功で失敗状態を解き、行の途中だったストリームは次の行頭まで捨てる。
#[test]
fn cri2_sup7_4946_reopen_clears_failure_and_skips_to_line_head() {
    let (inner, ev, release) = Gated::new(Some((0, ErrorCode::Unavailable)), None);
    drop(release);
    let q = QueuedLogSink::new(inner, "test");
    assert_eq!(q.append(StreamKind::Stdout, b"a"), Ok(()));
    let deadline = Instant::now() + WAIT;
    while q.failure_code().is_none() {
        assert!(Instant::now() < deadline, "the writer did not fail");
        std::thread::yield_now();
    }
    assert_eq!(q.failure_code(), Some(ErrorCode::Unavailable));
    assert!(matches!(recv(&ev), Ev::Part { index: 0, .. }));
    q.reopen(Instant::now() + WAIT, &allow).unwrap();
    assert_eq!(recv(&ev), Ev::Reopen);
    assert_eq!(q.failure_code(), None);
    let mid = q.append_part_outcome(StreamKind::Stdout, b"x", part(2, PartEnd::Continued, t(1)));
    assert_eq!(mid, FULL);
    let end = q.append_part_outcome(StreamKind::Stdout, b"y", part(3, PartEnd::Lf, t(1)));
    assert_eq!(end, FULL);
    assert_eq!(
        q.append_part_outcome(StreamKind::Stdout, b"n", part(0, PartEnd::Lf, t(2))),
        Ok(SinkOutcome::Accepted)
    );
    assert_eq!(q.close(Instant::now() + WAIT), report(true, 1, 0, None));
    assert_eq!(written(&ev), vec![b"n".to_vec()]);
}

/// CRI-2・SUP-7・REPAIR-5: 書き手が書いている最中の開き直しは、その書き込みと重ねずに期限で `Timeout` を返す。
/// 途中の断片の失敗は失敗状態に固定してその行を 1 回数え、開き直した後は行の残りを捨てて次の行頭から書く。
#[test]
fn cri2_sup7_4946_reopen_does_not_overlap_inflight_write() {
    let (inner, ev, release) = Gated::new(Some((0, ErrorCode::Unavailable)), None);
    let q = QueuedLogSink::new(inner, "test");
    let first = q.append_part_outcome(StreamKind::Stdout, b"a", part(0, PartEnd::Continued, t(1)));
    assert_eq!(first, Ok(SinkOutcome::Accepted));
    assert!(matches!(recv(&ev), Ev::Part { index: 0, .. }));
    let soon = Instant::now() + Duration::from_millis(200);
    let err = q.reopen(soon, &allow).map(|_| ()).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Timeout);
    assert!(
        ev.try_recv().is_err(),
        "the sink was reopened during a write"
    );
    drop(release);
    let deadline = Instant::now() + WAIT;
    while q.failure_code().is_none() {
        assert!(Instant::now() < deadline, "the writer did not fail");
        std::thread::yield_now();
    }
    assert_eq!(q.failure_code(), Some(ErrorCode::Unavailable));
    q.reopen(Instant::now() + WAIT, &allow).unwrap();
    assert_eq!(recv(&ev), Ev::Reopen);
    assert_eq!(q.failure_code(), None);
    let rest = q.append_part_outcome(StreamKind::Stdout, b"b", part(1, PartEnd::Lf, t(1)));
    assert_eq!(rest, FULL);
    let next = q.append_part_outcome(StreamKind::Stdout, b"n", part(0, PartEnd::Lf, t(2)));
    assert_eq!(next, Ok(SinkOutcome::Accepted));
    assert_eq!(q.close(Instant::now() + WAIT), report(true, 1, 0, None));
    assert_eq!(written(&ev), vec![b"n".to_vec()]);
}

/// CRI-2・SUP-7・REPAIR-5: 書き込みが途切れなくても、開き直しは今の呼び出しの後に割り込み、次の断片より先に記録先を開き直す。
#[test]
fn cri2_sup7_4946_reopen_is_not_starved_by_continuous_writes() {
    let (inner, ev, release) = Gated::new(None, None);
    let q = Arc::new(QueuedLogSink::new(inner, "test"));
    for (b, n) in [(b"a", 1), (b"b", 2)] {
        let r = q.append_part_outcome(StreamKind::Stdout, b, part(0, PartEnd::Lf, t(n)));
        assert_eq!(r, Ok(SinkOutcome::Accepted));
    }
    assert!(matches!(recv(&ev), Ev::Part { ref bytes, .. } if bytes == b"a"));
    let reopener = {
        let q = Arc::clone(&q);
        std::thread::spawn(move || q.reopen(Instant::now() + WAIT, &allow).map(|_| ()))
    };
    let deadline = Instant::now() + WAIT;
    while !q.shared.lock().reopening {
        assert!(Instant::now() < deadline, "reopen did not claim the writer");
        std::thread::yield_now();
    }
    release.send(()).unwrap();
    assert_eq!(recv(&ev), Ev::Reopen);
    assert_eq!(reopener.join().unwrap(), Ok(()));
    assert!(matches!(recv(&ev), Ev::Part { ref bytes, .. } if bytes == b"b"));
    drop(release);
    assert_eq!(q.close(Instant::now() + WAIT), report(true, 0, 0, None));
}

/// CRI-2: 失敗状態を自分で持つかは記録先の値を通す（`TeeLogSink` が副を呼び続けるため）。
#[test]
fn cri2_4946_owns_failure_state_passes_through() {
    struct Owns;
    impl LogSink for Owns {
        fn append(&self, _: StreamKind, _: &[u8]) -> Result<(), TraitError> {
            Ok(())
        }
        fn owns_failure_state(&self) -> bool {
            true
        }
    }
    let (inner, _ev, _release) = Gated::new(None, None);
    assert!(!QueuedLogSink::new(inner, "test").owns_failure_state());
    assert!(QueuedLogSink::new(Arc::new(Owns), "test").owns_failure_state());
}

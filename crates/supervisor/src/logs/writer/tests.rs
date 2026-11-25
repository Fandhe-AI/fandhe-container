//! [`QueuedLogSink`] の試験（#4946・SUP-7・CRI-2・SUP-4・REPAIR-5）。待ちはすべて期限つき。

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime};

use fandhe_container_core::traits::{ErrorCode, TraitError};

use super::*;
use crate::logs::cri::TeeLogSink;
use crate::logs::{LinePart, LogSink, MAX_LINE_BYTES, PartEnd, StreamKind};

/// 試験の待ちの上限（これを超えたら止まったとみなして失敗させる）。
const TEST_LIMIT: Duration = Duration::from_secs(10);

/// 記録先に届いた断片。
#[derive(Debug, Clone, PartialEq, Eq)]
struct Got {
    bytes: Vec<u8>,
    index: u64,
    end: PartEnd,
    head: Vec<u8>,
    at: SystemTime,
}

/// 門が開くまで `append_part` を止める記録先（ファイルシステムの中で止まった書き手の代役）。
struct GateSink {
    open: Mutex<bool>,
    cv: Condvar,
    got: Mutex<Vec<Got>>,
    fail_with: Option<ErrorCode>,
}

impl GateSink {
    fn new(open: bool) -> Arc<Self> {
        Arc::new(Self {
            open: Mutex::new(open),
            cv: Condvar::new(),
            got: Mutex::new(Vec::new()),
            fail_with: None,
        })
    }

    /// 門が開いた後に `code` で失敗する記録先（`open` が真なら最初から失敗する）。
    fn failing(code: ErrorCode, open: bool) -> Arc<Self> {
        Arc::new(Self {
            open: Mutex::new(open),
            cv: Condvar::new(),
            got: Mutex::new(Vec::new()),
            fail_with: Some(code),
        })
    }

    fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.cv.notify_all();
    }

    fn got(&self) -> Vec<Got> {
        self.got.lock().unwrap().clone()
    }

    /// 1 件目が届く（書き手がその中で止まる）まで待つ。
    fn wait_entered(&self, n: usize) {
        let until = Instant::now() + TEST_LIMIT;
        while self.got.lock().unwrap().len() < n {
            assert!(Instant::now() < until, "writer never reached the sink");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl LogSink for GateSink {
    fn append(&self, _: StreamKind, _: &[u8]) -> Result<(), TraitError> {
        unreachable!("the writer passes parts")
    }

    fn append_part(
        &self,
        _: StreamKind,
        bytes: &[u8],
        part: LinePart<'_>,
    ) -> Result<(), TraitError> {
        self.got.lock().unwrap().push(Got {
            bytes: bytes.to_vec(),
            index: part.index,
            end: part.end,
            head: part.head.to_vec(),
            at: part.at,
        });
        let until = Instant::now() + TEST_LIMIT;
        let mut open = self.open.lock().unwrap();
        while !*open {
            let left = until.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "gate never opened");
            open = self.cv.wait_timeout(open, left).unwrap().0;
        }
        match self.fail_with {
            Some(code) => Err(TraitError::new(code, "test failure")),
            None => Ok(()),
        }
    }
}

fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

fn part(index: u64, end: PartEnd) -> LinePart<'static> {
    LinePart {
        index,
        end,
        head: &[],
        at: at(7),
    }
}

fn deadline() -> Instant {
    Instant::now() + TEST_LIMIT
}

/// SUP-7・SUP-4・#4946: 止まった出力先（CRI ログの代役）があっても、捕捉側の追記は期限内に戻り、
/// もう一方の出力先（`@container-logs` の代役）には全行が届く。止まった側は捨てた行数を報告する。
#[test]
fn sup7_4946_stuck_destination_does_not_block_capture_or_other_destination() {
    let healthy = GateSink::new(true);
    let stuck = GateSink::new(false);
    let primary = Arc::new(QueuedLogSink::new(healthy.clone(), "container_logs"));
    let secondary = Arc::new(
        QueuedLogSink::new(stuck.clone(), "cri_log").with_stall(Duration::from_millis(100)),
    );
    let tee = TeeLogSink::new(primary.clone(), secondary.clone());
    let line = vec![b'x'; MAX_LINE_BYTES];
    let started = Instant::now();
    // 1 件目が止まった側の書き手に入ってから残りを渡す（列に積む件数を書き手の起動の速さに依らせない）。
    tee.append_part(StreamKind::Stdout, &line, part(0, PartEnd::Lf))
        .expect("append");
    stuck.wait_entered(1);
    for _ in 1..20 {
        tee.append_part(StreamKind::Stdout, &line, part(0, PartEnd::Lf))
            .expect("append");
    }
    // 停止の検知は 1 回だけ待つ（以後は待たずに捨てる）。
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    // 健全な側は十分な期限で、止まった側だけ短い期限で止める（負荷で健全な側の終了が遅れても揺れない）。
    let ok = primary.quiesce(deadline());
    let cri = secondary.quiesce(Instant::now() + Duration::from_millis(50));
    assert_eq!(healthy.got().len(), 20);
    assert_eq!(
        (ok.destination, ok.settled, ok.dropped_lines),
        ("container_logs", true, 0)
    );
    assert_eq!((cri.destination, cri.settled), ("cri_log", false));
    // 1 件は書き手の中、3 件は列（バイト上限）、残り 16 件を捨てた。書いている最中の 1 件も `pending_parts` に数える。
    assert_eq!((cri.pending_parts, cri.dropped_lines), (4, 16));
    stuck.open();
    let reports = tee.quiesce_writers(WriterStop::Pause, deadline());
    assert!(
        reports.iter().all(|r| r.settled && r.pending_parts == 0),
        "{reports:?}"
    );
    assert_eq!(stuck.got().len(), 4);
}

/// SUP-7・REPAIR-5・#4946: 上限はバイト数。空行は 256 件を超えても積め（件数で切らない）、最大長の断片は 3 件で満杯になる。
#[test]
fn sup7_4946_queue_limit_is_bytes_not_items() {
    let stuck = GateSink::new(false);
    let q = QueuedLogSink::new(stuck.clone(), "cri_log").with_stall(Duration::from_millis(50));
    q.append_part(StreamKind::Stdout, b"first", part(0, PartEnd::Lf))
        .unwrap();
    stuck.wait_entered(1);
    for _ in 0..1000 {
        q.append_part(StreamKind::Stdout, b"", part(0, PartEnd::Lf))
            .unwrap();
    }
    // 書いている最中の 1 件と列の 1000 件。
    let r = q.quiesce(Instant::now());
    assert_eq!((r.pending_parts, r.dropped_lines), (1001, 0));
    stuck.open();
    assert!(q.quiesce(deadline()).settled);
    q.resume();

    let stuck = GateSink::new(false);
    let q = QueuedLogSink::new(stuck.clone(), "cri_log").with_stall(Duration::from_millis(50));
    let big = vec![b'y'; MAX_LINE_BYTES];
    q.append_part(StreamKind::Stdout, &big, part(0, PartEnd::Lf))
        .unwrap();
    stuck.wait_entered(1);
    for _ in 0..5 {
        q.append_part(StreamKind::Stdout, &big, part(0, PartEnd::Lf))
            .unwrap();
    }
    let r = q.quiesce(Instant::now());
    assert_eq!((r.pending_parts, r.dropped_lines), (4, 2));
    stuck.open();
    assert!(q.quiesce(deadline()).settled);
}

/// 1 件ごとに少し止まる記録先（進んでいるが遅い）。
struct SlowSink(Mutex<Vec<Vec<u8>>>);

impl LogSink for SlowSink {
    fn append(&self, _: StreamKind, line: &[u8]) -> Result<(), TraitError> {
        std::thread::sleep(Duration::from_millis(100));
        self.0.lock().unwrap().push(line.to_vec());
        Ok(())
    }
}

/// SUP-7・#4946: 満杯でも、1 回の追記の期限までに書き手が空ければ待って受け、1 件も捨てない（待ちの合計が
/// 上限を超えても、追記ごとの待ちは 1 件の書き込みぶんで期限に収まる）。
#[test]
fn sup7_4946_waits_while_writer_makes_progress() {
    let slow = Arc::new(SlowSink(Mutex::new(Vec::new())));
    // 1 件 100 ms に対し上限 1 秒（10 倍の余裕）。列に入らない 12 件ぶん、待ちの合計は約 1.2 秒で上限を超えるが、
    // 1 回の追記は 1 件の書き込み（約 100 ms）を待つだけ。
    let stall = Duration::from_secs(1);
    let q = QueuedLogSink::new(slow.clone(), "container_logs").with_stall(stall);
    let big = vec![b'z'; MAX_LINE_BYTES];
    let started = Instant::now();
    for i in 0..16u8 {
        let mut line = big.clone();
        // 先頭の 1 バイトで順序を見る（LF は記録先と同じく拒否されるため避ける）。
        line[0] = b'A' + i;
        q.append_part(StreamKind::Stdout, &line, part(0, PartEnd::Lf))
            .unwrap();
    }
    // 追記の待ちの合計が上限を超えていること（全体で 1 つの期限なら捨てていたはずの長さ）。
    assert!(started.elapsed() > stall, "elapsed={:?}", started.elapsed());
    let r = q.quiesce(deadline());
    assert_eq!((r.settled, r.dropped_lines, r.pending_parts), (true, 0, 0));
    let firsts: Vec<u8> = slow.0.lock().unwrap().iter().map(|l| l[0]).collect();
    assert_eq!(firsts, (b'A'..b'A' + 16).collect::<Vec<u8>>());
}

/// SUP-7・CRI-2・#4946: 行の途中で捨てたら、その行に内容なしの終端（Lf）を書き、残りの断片と終端は捨てる。
/// 書き手は断片の通し番号と先頭断片を組み直す。行の頭から捨てた行は何も書かない。次の行は頭から書く。
#[test]
fn cri2_4946_dropped_mid_line_gets_terminator() {
    let stuck = GateSink::new(false);
    let q = QueuedLogSink::new(stuck.clone(), "cri_log").with_stall(Duration::from_millis(50));
    let big = vec![b'p'; MAX_LINE_BYTES];
    let k = StreamKind::Stderr;
    q.append_part(k, b"head", part(0, PartEnd::Continued))
        .unwrap();
    stuck.wait_entered(1);
    for i in 1..=3 {
        q.append_part(k, &big, part(i, PartEnd::Continued)).unwrap();
    }
    // 満杯: 捨てて終端を積む。以降の断片と行の終端は黙って捨てる。
    q.append_part(k, &big, part(4, PartEnd::Continued)).unwrap();
    q.append_part(k, b"rest", part(5, PartEnd::Lf)).unwrap();
    // 停止のまま: 入らない次の行は頭から捨てる（終端は積まない）。
    q.append_part(k, &big, part(0, PartEnd::Lf)).unwrap();
    stuck.open();
    let r = q.quiesce(deadline());
    assert_eq!((r.settled, r.dropped_lines, r.pending_parts), (true, 2, 0));
    q.resume();
    q.append_part(k, b"next", part(0, PartEnd::Lf)).unwrap();
    assert!(q.quiesce(deadline()).settled);
    let got = stuck.got();
    let shape: Vec<(u64, PartEnd, usize, usize)> = got
        .iter()
        .map(|g| (g.index, g.end, g.bytes.len(), g.head.len()))
        .collect();
    assert_eq!(
        shape,
        vec![
            (0, PartEnd::Continued, 4, 0),
            (1, PartEnd::Continued, MAX_LINE_BYTES, 4),
            (2, PartEnd::Continued, MAX_LINE_BYTES, 4),
            (3, PartEnd::Continued, MAX_LINE_BYTES, 4),
            (4, PartEnd::Dropped, 0, 4),
            (0, PartEnd::Lf, 4, 0),
        ]
    );
    assert_eq!(got.last().map(|g| g.bytes.as_slice()), Some(&b"next"[..]));
    // 終端の時刻は捨てた断片の捕捉時刻（D4）。
    assert_eq!(got.get(4).map(|g| g.at), Some(at(7)));
}

/// CRI-2・#4946: 捨てた行の終端は CRI ログで空の `F` になり、続きの `P` だけが残る行を作らない。
#[cfg(unix)]
#[test]
fn cri2_4946_terminator_is_empty_f_record_in_cri_log() {
    let mut out = Vec::new();
    crate::logs::cri::encode_part_records(
        StreamKind::Stdout,
        b"",
        PartEnd::Dropped,
        &crate::logs::cri::format_timestamp(Duration::ZERO),
        &mut out,
    );
    assert_eq!(out, b"1970-01-01T00:00:00.000000000Z stdout F \n".to_vec());
}

/// CRI-2・#4946: 記録先へ渡す時刻は捕捉側の `LinePart::at`（書き手の遅れを載せない）。`append` は受けた時刻。
#[test]
fn cri2_4946_timestamp_is_taken_at_capture() {
    let sink = GateSink::new(true);
    let q = QueuedLogSink::new(sink.clone(), "cri_log");
    q.append_part(StreamKind::Stdout, b"a", part(0, PartEnd::Lf))
        .unwrap();
    let before = SystemTime::now();
    q.append(StreamKind::Stdout, b"b").unwrap();
    assert!(q.quiesce(deadline()).settled);
    let got = sink.got();
    assert_eq!(got.first().map(|g| g.at), Some(at(7)));
    assert!(got.get(1).is_some_and(|g| g.at >= before), "{got:?}");
}

/// SUP-3・CORE-1・#4946: quiesce は列を書き切ってスレッドを止める。停止中の追記は積むだけでスレッドを作らず、
/// resume で書く。スレッドは最初の追記まで作らない。
#[test]
fn sup3_4946_quiesce_stops_thread_and_resume_restarts() {
    let sink = GateSink::new(true);
    let q = QueuedLogSink::new(sink.clone(), "container_logs");
    assert!(!q.shared.lock().alive);
    q.append_part(StreamKind::Stdout, b"1", part(0, PartEnd::Lf))
        .unwrap();
    let r = q.quiesce(deadline());
    assert_eq!((r.settled, r.pending_parts), (true, 0));
    assert!(!q.shared.lock().alive);
    assert!(q.shared.lock().handle.is_none());
    q.append_part(StreamKind::Stdout, b"2", part(0, PartEnd::Lf))
        .unwrap();
    assert!(!q.shared.lock().alive);
    assert_eq!(q.quiesce(deadline()).pending_parts, 1);
    q.resume();
    let r = q.quiesce(deadline());
    assert_eq!((r.settled, r.pending_parts), (true, 0));
    let bytes: Vec<Vec<u8>> = sink.got().into_iter().map(|g| g.bytes).collect();
    assert_eq!(bytes, vec![b"1".to_vec(), b"2".to_vec()]);
}

/// SUP-3・CRI-2・#4946: 行の途中で停止と再開をまたいでも、書き手は断片の通し番号と先頭断片の組み直しを続ける。
#[test]
fn sup3_4946_resume_keeps_line_reassembly() {
    let sink = GateSink::new(true);
    let q = QueuedLogSink::new(sink.clone(), "container_logs");
    q.append_part(StreamKind::Stdout, b"head", part(0, PartEnd::Continued))
        .unwrap();
    assert!(q.quiesce(deadline()).settled);
    q.resume();
    q.append_part(StreamKind::Stdout, b"tail", part(1, PartEnd::Lf))
        .unwrap();
    assert!(q.quiesce(deadline()).settled);
    let got: Vec<(u64, Vec<u8>)> = sink.got().into_iter().map(|g| (g.index, g.head)).collect();
    assert_eq!(got, vec![(0, Vec::new()), (1, b"head".to_vec())]);
}

/// SUP-7・SUP-3・#4946: `TeeLogSink` は両方の書き手へ先に停止を求めてから待つ。主出力が止まって期限を使い切っても、
/// 健全な副出力は同じ期限の中で止まる。
#[test]
fn sup7_4946_tee_pauses_both_before_waiting() {
    let stuck = GateSink::new(false);
    let healthy = GateSink::new(true);
    let tee = TeeLogSink::new(
        Arc::new(QueuedLogSink::new(stuck.clone(), "container_logs")),
        Arc::new(QueuedLogSink::new(healthy.clone(), "cri_log")),
    );
    tee.append_part(StreamKind::Stdout, b"x", part(0, PartEnd::Lf))
        .unwrap();
    stuck.wait_entered(1);
    healthy.wait_entered(1);
    let reports = tee.quiesce_writers(
        WriterStop::Pause,
        Instant::now() + Duration::from_millis(500),
    );
    let settled: Vec<(&str, bool)> = reports.iter().map(|r| (r.destination, r.settled)).collect();
    assert_eq!(settled, vec![("container_logs", false), ("cri_log", true)]);
    stuck.open();
    assert!(
        tee.quiesce_writers(WriterStop::Pause, deadline())
            .iter()
            .all(|r| r.settled)
    );
}

/// SUP-4・REPAIR-4・#4946: 記録先の最初の失敗で失敗状態に固定し、以後の追記と flush は同じコードの `Err`。
/// 報告には失敗のコードと、失敗した呼び出しで失った行が載る。
#[test]
fn sup4_4946_inner_failure_is_sticky_and_reported() {
    let sink = GateSink::failing(ErrorCode::ResourceExhausted, true);
    let q = QueuedLogSink::new(sink.clone(), "cri_log");
    q.append_part(StreamKind::Stdout, b"a", part(0, PartEnd::Lf))
        .unwrap();
    let r = q.quiesce(deadline());
    // 失敗した呼び出しの行（列にはもう無い）も失った行に数える（REPAIR-4）。
    assert_eq!(
        (r.settled, r.failed, r.dropped_lines),
        (true, Some(ErrorCode::ResourceExhausted), 1)
    );
    q.resume();
    let e = q
        .append_part(StreamKind::Stdout, b"b", part(0, PartEnd::Lf))
        .expect_err("failed state");
    assert_eq!(e.code(), ErrorCode::ResourceExhausted);
    assert_eq!(
        q.flush().map_err(|e| e.code()),
        Err(ErrorCode::ResourceExhausted)
    );
    assert_eq!(sink.got().len(), 1);
}

/// SUP-4・REPAIR-4・#4946: 満杯で捨てて数え済みの行の合成の終端が列に残ったまま記録先が失敗しても、その行を
/// 二重に数えない（書きかけの行は合成の終端が閉じる）。
#[test]
fn sup4_4946_synthetic_terminator_is_not_counted_twice_on_failure() {
    let sink = GateSink::failing(ErrorCode::ResourceExhausted, false);
    let q = QueuedLogSink::new(sink.clone(), "cri_log").with_stall(Duration::from_millis(50));
    let big = vec![b'q'; MAX_LINE_BYTES];
    let k = StreamKind::Stdout;
    q.append_part(k, b"head", part(0, PartEnd::Continued))
        .unwrap();
    sink.wait_entered(1);
    for i in 1..=3 {
        q.append_part(k, &big, part(i, PartEnd::Continued)).unwrap();
    }
    // 満杯: 捨てて数え（1 行）、合成の終端を積む。
    q.append_part(k, &big, part(4, PartEnd::Continued)).unwrap();
    sink.open();
    let r = q.quiesce(deadline());
    assert_eq!(
        (r.settled, r.failed, r.dropped_lines, r.pending_parts),
        (true, Some(ErrorCode::ResourceExhausted), 1, 0)
    );
    assert_eq!(lost_lines(&VecDeque::new(), [true, false], true), 2);
}

/// SUP-4・REPAIR-4・#4946: 行の途中で記録先が失敗した後の最終停止は、開いた行に終端を積まない（失敗が既に数えて
/// 列も捨てた。積むと二重に数え、書き手の居ない列に終端が残る）。
#[test]
fn sup4_4946_close_after_failure_does_not_terminate_open_line() {
    let sink = GateSink::failing(ErrorCode::ResourceExhausted, true);
    let q = QueuedLogSink::new(sink.clone(), "cri_log");
    q.append_part(StreamKind::Stdout, b"head", part(0, PartEnd::Continued))
        .unwrap();
    let r = q.quiesce(deadline());
    assert_eq!(
        (r.settled, r.failed, r.dropped_lines, r.pending_parts),
        (true, Some(ErrorCode::ResourceExhausted), 1, 0)
    );
    let r = q.close(deadline());
    assert_eq!(
        (r.settled, r.failed, r.dropped_lines, r.pending_parts),
        (true, Some(ErrorCode::ResourceExhausted), 1, 0)
    );
    assert_eq!(sink.got().len(), 1);
}

/// 呼び出しの順（断片と flush）を記録し、`allowed` 件目以降の断片は増えるまで止める記録先。
struct StepSink {
    allowed: Mutex<usize>,
    cv: Condvar,
    calls: Mutex<usize>,
    events: Mutex<Vec<String>>,
}

impl StepSink {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            allowed: Mutex::new(0),
            cv: Condvar::new(),
            calls: Mutex::new(0),
            events: Mutex::new(Vec::new()),
        })
    }

    fn allow(&self, n: usize) {
        *self.allowed.lock().unwrap() = n;
        self.cv.notify_all();
    }

    fn events(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }

    fn wait_calls(&self, n: usize) {
        let until = Instant::now() + TEST_LIMIT;
        while *self.calls.lock().unwrap() < n {
            assert!(Instant::now() < until, "writer never entered call {n}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn wait_event(&self, want: &str) {
        let until = Instant::now() + TEST_LIMIT;
        while !self.events().iter().any(|e| e == want) {
            assert!(
                Instant::now() < until,
                "{want} never happened: {:?}",
                self.events()
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl LogSink for StepSink {
    fn append(&self, _: StreamKind, _: &[u8]) -> Result<(), TraitError> {
        unreachable!("the writer passes parts")
    }

    fn append_part(&self, _: StreamKind, bytes: &[u8], _: LinePart<'_>) -> Result<(), TraitError> {
        let n = {
            let mut calls = self.calls.lock().unwrap();
            *calls += 1;
            *calls - 1
        };
        let until = Instant::now() + TEST_LIMIT;
        let mut allowed = self.allowed.lock().unwrap();
        while n >= *allowed {
            let left = until.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "step never allowed");
            allowed = self.cv.wait_timeout(allowed, left).unwrap().0;
        }
        drop(allowed);
        let text = String::from_utf8_lossy(bytes);
        self.events.lock().unwrap().push(format!("part:{text}"));
        Ok(())
    }

    fn flush(&self) -> Result<(), TraitError> {
        self.events.lock().unwrap().push("flush".to_string());
        Ok(())
    }
}

/// SUP-7・TASK-164.3・#4946: `flush` は列へ印を積み、書き手は印の位置で記録先を flush する。列が空になる前でも
/// （後ろに未終端の行の断片が続いても）、それまでに受理した完結行は記録先から出る。続けての `flush` は印を増やさない。
#[test]
fn sup7_4946_flush_marker_flushes_before_queue_drains() {
    let sink = StepSink::new();
    let q = QueuedLogSink::new(sink.clone(), "container_logs");
    let k = StreamKind::Stdout;
    q.append_part(k, b"a", part(0, PartEnd::Lf)).unwrap();
    sink.wait_calls(1);
    q.append_part(k, b"b", part(0, PartEnd::Lf)).unwrap();
    q.flush().unwrap();
    q.flush().unwrap();
    q.append_part(k, b"c", part(0, PartEnd::Continued)).unwrap();
    // 書き手は 1 件目の中で止まっている。列は b・印・c（印は 1 件だけ）。
    assert_eq!(q.shared.lock().queue.len(), 3);
    sink.allow(2);
    sink.wait_event("flush");
    // c の中で止まっている間に、a・b は flush 済み。
    assert_eq!(sink.events(), vec!["part:a", "part:b", "flush"]);
    sink.allow(usize::MAX);
    assert!(q.close(deadline()).settled);
}

/// SUP-7・REPAIR-4・#4946: 最終停止は新しい受理を締め切る。締め切り前に受理した断片は書き切り、締め切り後の追記は
/// `FailedPrecondition` の `Err`。行の途中なら終端を積んで捨てた行に数える。再開しない。
#[test]
fn sup7_4946_close_rejects_after_cutoff_and_drains_accepted() {
    let stuck = GateSink::new(false);
    let q = QueuedLogSink::new(stuck.clone(), "container_logs");
    let k = StreamKind::Stdout;
    q.append_part(k, b"a", part(0, PartEnd::Lf)).unwrap();
    stuck.wait_entered(1);
    q.append_part(k, b"b", part(0, PartEnd::Continued)).unwrap();
    q.request(WriterStop::Close);
    let e = q
        .append_part(k, b"c", part(1, PartEnd::Lf))
        .expect_err("closed");
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    stuck.open();
    let r = q.close(deadline());
    assert_eq!((r.settled, r.pending_parts, r.dropped_lines), (true, 0, 1));
    q.resume();
    assert_eq!(
        q.append_part(k, b"d", part(0, PartEnd::Lf))
            .map_err(|e| e.code()),
        Err(ErrorCode::FailedPrecondition)
    );
    let shape: Vec<(Vec<u8>, PartEnd)> =
        stuck.got().into_iter().map(|g| (g.bytes, g.end)).collect();
    assert_eq!(
        shape,
        vec![
            (b"a".to_vec(), PartEnd::Lf),
            (b"b".to_vec(), PartEnd::Continued),
            (Vec::new(), PartEnd::Dropped),
        ]
    );
}

/// SUP-7・REPAIR-5・#4946: 最後の参照を捨てると（早期の return で `finish` を通らない経路）、書き手は受理済みの列を
/// 書き切って抜ける（待ち続けて記録先を握ったままにならない）。
#[test]
fn sup7_4946_drop_lets_writer_drain_and_exit() {
    let sink = StepSink::new();
    let q = QueuedLogSink::new(sink.clone(), "container_logs");
    q.append_part(StreamKind::Stdout, b"a", part(0, PartEnd::Lf))
        .unwrap();
    q.append_part(StreamKind::Stdout, b"b", part(0, PartEnd::Lf))
        .unwrap();
    let shared = Arc::clone(&q.shared);
    drop(q);
    sink.allow(usize::MAX);
    let until = Instant::now() + TEST_LIMIT;
    while shared.lock().alive {
        assert!(Instant::now() < until, "writer never exited");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(sink.events(), vec!["part:a", "part:b", "flush"]);
}

/// SUP-7・REPAIR-5・#4946: 満杯で待つ追記は FIFO。先に待つ大きい断片を、後から来た他のストリームの小さい断片は
/// 入る大きさでも追い越さない（大きい断片が待ち続けない）。
#[test]
fn sup7_4946_full_queue_waiters_are_fifo() {
    let stuck = GateSink::new(false);
    let q = QueuedLogSink::new(stuck.clone(), "cri_log").with_stall(TEST_LIMIT);
    let big = vec![b'p'; MAX_LINE_BYTES];
    q.append_part(StreamKind::Stdout, b"a", part(0, PartEnd::Lf))
        .unwrap();
    stuck.wait_entered(1);
    for _ in 0..3 {
        q.append_part(StreamKind::Stdout, &big, part(0, PartEnd::Lf))
            .unwrap();
    }
    let wait_tickets = |n: u64| {
        let until = Instant::now() + TEST_LIMIT;
        while q.shared.lock().next_ticket < n {
            assert!(Instant::now() < until, "append never waited");
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    std::thread::scope(|s| {
        let a = s.spawn(|| q.append_part(StreamKind::Stdout, &big, part(0, PartEnd::Lf)));
        wait_tickets(1);
        let b = s.spawn(|| q.append_part(StreamKind::Stderr, b"s", part(0, PartEnd::Lf)));
        wait_tickets(2);
        // 小さい断片は入る大きさだが、先に待つ断片の後ろに並んでいる。
        assert_eq!(q.shared.lock().queue.len(), 3);
        stuck.open();
        assert!(a.join().unwrap().is_ok());
        assert!(b.join().unwrap().is_ok());
    });
    let r = q.close(deadline());
    assert_eq!((r.settled, r.dropped_lines), (true, 0));
    let lens: Vec<usize> = stuck.got().iter().map(|g| g.bytes.len()).collect();
    assert_eq!(
        lens,
        vec![
            1,
            MAX_LINE_BYTES,
            MAX_LINE_BYTES,
            MAX_LINE_BYTES,
            MAX_LINE_BYTES,
            1
        ]
    );
}

/// CRI-2・SUP-7・#4946: 最終停止の締め切りで、行の途中のストリームに終端を積んで 1 行と数える。書き手が抜けた後の
/// 行の残りは黙って捨て（二重に数えない）、次の行は捨てた行に数える（終端は積まない）。`P` だけで終わる行を残さない。
#[test]
fn cri2_4946_close_terminates_open_line_once() {
    let sink = GateSink::new(true);
    let q = QueuedLogSink::new(sink.clone(), "cri_log");
    let k = StreamKind::Stdout;
    q.append_part(k, b"b", part(0, PartEnd::Continued)).unwrap();
    let r = q.close(deadline());
    assert_eq!((r.settled, r.dropped_lines), (true, 1));
    for (bytes, p) in [
        (&b"c"[..], part(1, PartEnd::Lf)),
        (b"d", part(0, PartEnd::Lf)),
    ] {
        assert_eq!(
            q.append_part(k, bytes, p).map_err(|e| e.code()),
            Err(ErrorCode::FailedPrecondition)
        );
    }
    let r = q.close(deadline());
    assert_eq!((r.settled, r.dropped_lines, r.pending_parts), (true, 2, 0));
    let shape: Vec<(Vec<u8>, PartEnd)> = sink.got().into_iter().map(|g| (g.bytes, g.end)).collect();
    assert_eq!(
        shape,
        vec![
            (b"b".to_vec(), PartEnd::Continued),
            (Vec::new(), PartEnd::Dropped)
        ]
    );
}

/// SUP-7・SUP-3・#4946: 一時停止中に積まれた断片も、最後の参照の破棄（最終停止）で書き手を作って書き切る。
#[test]
fn sup7_4946_drop_drains_paused_queue() {
    let sink = StepSink::new();
    sink.allow(usize::MAX);
    let q = QueuedLogSink::new(sink.clone(), "container_logs");
    q.append_part(StreamKind::Stdout, b"a", part(0, PartEnd::Lf))
        .unwrap();
    assert!(q.quiesce(deadline()).settled);
    q.append_part(StreamKind::Stdout, b"b", part(0, PartEnd::Lf))
        .unwrap();
    let shared = Arc::clone(&q.shared);
    drop(q);
    sink.wait_event("part:b");
    let until = Instant::now() + TEST_LIMIT;
    while shared.lock().alive {
        assert!(Instant::now() < until, "writer never exited");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(sink.events(), vec!["part:a", "flush", "part:b", "flush"]);
}

/// SUP-7・REPAIR-4・#4946: 書いている最中の断片は、列が空でも `flush` の印と `pending_parts` の対象になる。
#[test]
fn sup7_4946_inflight_part_counts_for_flush_and_pending() {
    let sink = StepSink::new();
    let q = QueuedLogSink::new(sink.clone(), "container_logs");
    q.append_part(StreamKind::Stdout, b"a", part(0, PartEnd::Lf))
        .unwrap();
    sink.wait_calls(1);
    q.flush().unwrap();
    assert_eq!(q.shared.lock().queue.len(), 1);
    let r = q.quiesce(Instant::now() + Duration::from_millis(20));
    assert_eq!((r.settled, r.pending_parts), (false, 1));
    sink.allow(usize::MAX);
    assert!(q.close(deadline()).settled);
    assert_eq!(sink.events(), vec!["part:a", "flush"]);
}

/// 既定の `append_part` だけを持つ記録先（`RotatingFileSink` の代役）。`append` に届いた行を記録する。
#[derive(Default)]
struct LineSink(Mutex<Vec<Vec<u8>>>);

impl LogSink for LineSink {
    fn append(&self, _: StreamKind, line: &[u8]) -> Result<(), TraitError> {
        self.0.lock().unwrap().push(line.to_vec());
        Ok(())
    }
}

/// SUP-7・#4946: 書き手が積む捨てた行の終端（`PartEnd::Dropped`）は、既定の `append_part` の記録先
/// （`@container-logs`）に何も書かない。読み取りエラーで終端の来ない行の先頭を、締め切りで完結行として残さない。
/// 対照として、LF で終わった長い行は従来どおり先頭だけを 1 行として書く。
#[test]
fn sup7_4946_dropped_terminator_writes_nothing_to_line_sink() {
    let sink = Arc::new(LineSink::default());
    let q = QueuedLogSink::new(sink.clone(), "container_logs");
    let k = StreamKind::Stdout;
    q.append_part(k, b"long", part(0, PartEnd::Continued))
        .unwrap();
    q.append_part(k, b"rest", part(1, PartEnd::Lf)).unwrap();
    q.append_part(k, b"broken", part(0, PartEnd::Continued))
        .unwrap();
    let r = q.close(deadline());
    assert_eq!((r.settled, r.dropped_lines, r.pending_parts), (true, 1, 0));
    assert_eq!(*sink.0.lock().unwrap(), vec![b"long".to_vec()]);
}

/// 追記は受け、`flush` だけが失敗する記録先。
struct FlushFailSink;

impl LogSink for FlushFailSink {
    fn append(&self, _: StreamKind, _: &[u8]) -> Result<(), TraitError> {
        Ok(())
    }

    fn flush(&self) -> Result<(), TraitError> {
        Err(TraitError::new(ErrorCode::Internal, "flush failed"))
    }
}

/// SUP-4・#4946: 列が空になった後の自動 flush の失敗は、書き終えた行を喪失と数えず、失敗のコードを報告する
/// （列内の flush の印の失敗と同じ扱い。flush の失敗で失う行の数え方は #4953）。
#[test]
fn sup4_4946_auto_flush_failure_does_not_count_written_line() {
    let q = QueuedLogSink::new(Arc::new(FlushFailSink), "container_logs");
    q.append_part(StreamKind::Stdout, b"a", part(0, PartEnd::Lf))
        .unwrap();
    let r = q.close(deadline());
    assert_eq!(
        (r.settled, r.failed, r.dropped_lines, r.pending_parts),
        (true, Some(ErrorCode::Internal), 0, 0)
    );
}

/// CRI-2・SUP-3・#4946: 終端の来なかった行（読み取りエラー・restart の前の捕捉）の後に次の行の頭が来たら、先に
/// 前の行を内容なしの終端で閉じて捨てた行と数える。CRI ログで前の起動の `P` に次の起動のレコードが連結されない。
#[test]
fn cri2_4946_stale_open_line_is_terminated_before_next_line() {
    let sink = GateSink::new(true);
    let q = QueuedLogSink::new(sink.clone(), "cri_log");
    let k = StreamKind::Stdout;
    q.append_part(k, b"old", part(0, PartEnd::Continued))
        .unwrap();
    assert!(q.quiesce(deadline()).settled);
    q.resume();
    q.append_part(k, b"new", part(0, PartEnd::Lf)).unwrap();
    let r = q.close(deadline());
    assert_eq!((r.settled, r.dropped_lines, r.pending_parts), (true, 1, 0));
    let shape: Vec<(Vec<u8>, u64, PartEnd)> = sink
        .got()
        .into_iter()
        .map(|g| (g.bytes, g.index, g.end))
        .collect();
    assert_eq!(
        shape,
        vec![
            (b"old".to_vec(), 0, PartEnd::Continued),
            (Vec::new(), 1, PartEnd::Dropped),
            (b"new".to_vec(), 0, PartEnd::Lf),
        ]
    );
}

/// SUP-7・REPAIR-5・#4946: 満杯の待ちの期限は追記ごとに 1 回だけ決め、書き手が進んでも測り直さない。進むが
/// 1 回の期限では空かない追記は期限で捨て、待ちは期限で有界になる（`TeeLogSink` の他方と捕捉を長く止めない）。
#[test]
fn sup7_4946_wait_deadline_is_fixed_per_append_despite_progress() {
    let slow = Arc::new(SlowSink(Mutex::new(Vec::new())));
    // 1 件 100 ms に対し期限 200 ms。4 分の 1 の大きさの断片は 1 件空けば入る（約 100 ms で期限内）。
    // 最大の断片は 4 件ぶん空くまで入らない（約 400 ms。進みで測り直すなら待って受けていた）。
    let stall = Duration::from_millis(200);
    let q = QueuedLogSink::new(slow.clone(), "container_logs").with_stall(stall);
    let k = StreamKind::Stdout;
    let quarter = vec![b'q'; MAX_LINE_BYTES / 4];
    for _ in 0..16 {
        q.append_part(k, &quarter, part(0, PartEnd::Lf)).unwrap();
    }
    let big = vec![b'b'; MAX_LINE_BYTES];
    let started = Instant::now();
    q.append_part(k, &big, part(0, PartEnd::Lf)).unwrap();
    let waited = started.elapsed();
    // 期限（200 ms）まで待って捨てる（進みで測り直すなら約 400 ms 待って受け、捨てた行は 0 になる）。時間の上限は
    // 負荷で揺れるため、測り直しとの区別は捨てた行数で見る。
    assert!(waited >= stall, "waited={waited:?}");
    let r = q.quiesce(deadline());
    assert_eq!((r.settled, r.dropped_lines, r.pending_parts), (true, 1, 0));
    let lens: Vec<usize> = slow.0.lock().unwrap().iter().map(Vec::len).collect();
    assert_eq!(lens, vec![MAX_LINE_BYTES / 4; 16]);
}

/// SUP-7・ERR-1・#4946: LF を含む入力は列へ積まずに `InvalidArgument` で拒否し、出力先を失敗状態にしない（以後の行は
/// 書かれる）。`append` は切り詰め後の範囲だけを見る（捨てる部分の LF は拒否しない）。
#[test]
fn sup7_4946_lf_input_is_rejected_before_queue() {
    let sink = GateSink::new(true);
    let q = QueuedLogSink::new(sink.clone(), "cri_log");
    let err = q.append(StreamKind::Stdout, b"a\nb").unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    let err = q
        .append_part(StreamKind::Stdout, b"x\ny", part(0, PartEnd::Lf))
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    let mut long = vec![b'l'; MAX_LINE_BYTES];
    long.extend_from_slice(b"\ntail");
    q.append(StreamKind::Stdout, &long)
        .expect("lf beyond the limit");
    q.append_part(StreamKind::Stdout, b"ok", part(0, PartEnd::Lf))
        .expect("append after rejection");
    let r = q.close(deadline());
    assert_eq!((r.settled, r.dropped_lines, r.failed), (true, 0, None));
    let lens: Vec<usize> = sink.got().iter().map(|g| g.bytes.len()).collect();
    assert_eq!(lens, vec![MAX_LINE_BYTES, 2]);
}

/// SUP-7・SUP-3・REPAIR-4・#4946: 一時停止中の満杯の追記は待たずに捨て、その破棄も `writer_stalled` で出す
/// （期限での破棄と同じく、出力先で最初の破棄なら報告する）。
#[test]
fn sup7_4946_paused_full_queue_drop_reports_stall() {
    let stuck = GateSink::new(false);
    let q = QueuedLogSink::new(stuck.clone(), "cri_log").with_stall(TEST_LIMIT);
    let big = vec![b'p'; MAX_LINE_BYTES];
    q.append_part(StreamKind::Stdout, b"a", part(0, PartEnd::Lf))
        .unwrap();
    stuck.wait_entered(1);
    for _ in 0..3 {
        q.append_part(StreamKind::Stdout, &big, part(0, PartEnd::Lf))
            .unwrap();
    }
    q.request(WriterStop::Pause);
    let started = Instant::now();
    q.append_part(StreamKind::Stdout, &big, part(0, PartEnd::Lf))
        .expect("dropped while paused");
    assert!(
        started.elapsed() < TEST_LIMIT / 2,
        "{:?}",
        started.elapsed()
    );
    {
        let st = q.shared.lock();
        assert_eq!((st.dropped_lines, st.stall_reported), (1, true));
    }
    stuck.open();
    let r = q.close(deadline());
    assert_eq!((r.settled, r.dropped_lines), (true, 1));
    assert_eq!(stuck.got().len(), 4);
}

/// SUP-7・REPAIR-5・#4946: 先頭でない待ちが期限を過ぎたら、先頭が残っていても順番に関係なく捨てて戻る（整理券は取り消し、
/// 先頭が進んだときに飛ばす）。
#[test]
fn sup7_4946_expired_non_head_waiter_is_cancelled_out_of_order() {
    let stuck = GateSink::new(false);
    let q = QueuedLogSink::new(stuck.clone(), "cri_log").with_stall(Duration::from_millis(100));
    let big = vec![b'p'; MAX_LINE_BYTES];
    q.append_part(StreamKind::Stdout, b"a", part(0, PartEnd::Lf))
        .unwrap();
    stuck.wait_entered(1);
    for _ in 0..3 {
        q.append_part(StreamKind::Stdout, &big, part(0, PartEnd::Lf))
            .unwrap();
    }
    // 先頭の整理券 0 を、起きないまま居座る追記の代役が持つ。
    q.shared.lock().next_ticket = 1;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|s| {
        s.spawn(|| {
            let r = q.append_part(StreamKind::Stdout, &big, part(0, PartEnd::Lf));
            let _ = tx.send(r.is_ok());
        });
        assert_eq!(
            rx.recv_timeout(TEST_LIMIT),
            Ok(true),
            "non-head waiter never gave up"
        );
    });
    {
        let mut st = q.shared.lock();
        assert_eq!(
            (
                st.serving,
                st.abandoned.iter().copied().collect::<Vec<_>>(),
                st.dropped_lines
            ),
            (0, vec![1], 1)
        );
        // 代役の先頭が捨てられたとき、取り消し済みの整理券を飛ばして待ちの無い状態に戻る。
        advance_serving(&mut st);
        assert_eq!((st.serving, st.abandoned.len()), (2, 0));
        assert_eq!(st.next_ticket, 2);
    }
    stuck.open();
    q.append_part(StreamKind::Stdout, b"b", part(0, PartEnd::Lf))
        .expect("append after cancellation");
    let r = q.close(deadline());
    assert_eq!((r.settled, r.dropped_lines), (true, 1));
    assert_eq!(stuck.got().len(), 5);
}

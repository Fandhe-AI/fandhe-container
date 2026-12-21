//! 出力先ごとの列と書き手スレッドで記録先を呼ぶ [`QueuedLogSink`]（SUP-7・CRI-2・REPAIR-4・REPAIR-5・#4946）。
//!
//! 捕捉スレッドは断片を列へ積むだけにし、記録先（`RotatingFileSink`・`CriFileSink`）は出力先ごとに 1 本の書き手が呼ぶ。
//! 列が満杯なら待たずに捨てる。満杯・`Ok`・`Err` の意味の正は `AGENTS.md` の「列つきの `LogSink` の満杯」の行、
//! 判断の記録は `docs/design/container-log-queue-drop.md`。
//!
//! - 列の上限は断片の長さ + [`ITEM_OVERHEAD_BYTES`] の和で [`QUEUE_LIMIT_BYTES`]。列が空なら 1 件は必ず受ける
//! - 行の途中で捨てたら内容なしの終端（[`PartEnd::Dropped`]）を上限を無視して 1 件積み、行の残りは終端まで捨てる
//! - 回復しうる記録先（`owns_failure_state` が真）は失敗状態・`reopen` を記録先へ委ね、失った行は 1 回数える（設計文書 D5）
//! - 回復しない記録先は最初の `Err` で失敗状態に固定して列を捨て、以後は同じコードの `Err` を返す（失った行は重複なく数える）
//! - [`QueuedLogSink::close`] は受理を締め切り、受理済みの列を期限まで書き切る。[`QueuedLogSink::resume`] で受理を再開する。
//!   `Drop` は待たずに締め切りだけ求める
//! - 記録先は書き手から従来版（`append_part`・`flush`）で呼ぶ。受理の結果は列へ積んだ時点で返し済みのため
//!
//! 残る制約（REPAIR-3）: FS の中で止まった書き手は止められない（#4947）。

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Instant, SystemTime};

use fandhe_container_core::observability::{OpName, OpRecorder};
use fandhe_container_core::traits::{ErrorCode, TraitError};

use super::{
    LinePart, LogSink, MAX_LINE_BYTES, PartEnd, ReopenGate, RetiredWriter, SinkOutcome, StreamKind,
};

/// 出力先 1 つの列の上限（バイト。CORE-9・SUP-2 との照合は設計文書の D3）。
pub const QUEUE_LIMIT_BYTES: usize = 4 * MAX_LINE_BYTES;

/// 列の 1 件あたりに数える固定の量（バイト）。空行の連続でも件数を有界にする。
pub const ITEM_OVERHEAD_BYTES: usize = 64;

/// 書き手が記録先を呼ぶ操作の名前（[`QueuedLogSink::recorder`] の集計の鍵）。
pub const APPEND_OP_NAME: &str = "append_part";
/// 書き手が記録先を flush する操作の名前。
pub const FLUSH_OP_NAME: &str = "flush";

/// 書き手スレッドの名前（Linux の comm の 15 文字に収め、捕捉のスレッドと区別できる長さ）。
const WRITER_THREAD_NAME: &str = "supervisor-logw";

/// 書き手 1 つの停止の結果（REPAIR-4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct WriterReport {
    /// 出力先の安定名（例: `container_logs` / `cri_log`）。
    pub destination: &'static str,
    /// 書き手のスレッドが期限内に抜けたか（一度も作っていなければ真）。
    pub settled: bool,
    /// 捨てた行数（満杯・締め切り・記録先の失敗で失った行。行単位の累積）。
    /// 書き終えた後の flush の失敗で記録先のバッファから失われうる行は数えない（設計文書の D6）。
    pub dropped_lines: u64,
    /// 停止の時点で書き切れていなかった断片の数（書いている最中の 1 件を含む）。
    pub pending_parts: usize,
    /// 記録先の最初の失敗。
    pub failed: Option<ErrorCode>,
}

enum Entry {
    Part(Item),
    /// ここまでに受理した断片を書いたら記録先を flush する。
    Flush,
}

impl Entry {
    fn cost(&self) -> usize {
        match self {
            Self::Part(item) => item.bytes.len().saturating_add(ITEM_OVERHEAD_BYTES),
            Self::Flush => ITEM_OVERHEAD_BYTES,
        }
    }
}

struct Item {
    stream: StreamKind,
    bytes: Vec<u8>,
    end: PartEnd,
    /// 捕捉側の `index == 0`。書き手は断片の通し番号をここで 0 に戻す。
    starts_line: bool,
    /// `Dropped` の終端が閉じる行を、捨てたときに数え済みか（行頭を捨てて前の行を閉じる終端は偽）。
    counted: bool,
    at: SystemTime,
}

impl Item {
    /// この断片を失えば行を 1 つ失う（終端のうち、捨てたときに数え済みの `Dropped` を除く）。
    /// 行頭を捨てて前の行を閉じる `Dropped`（`counted` が偽）は、閉じる行を数える（#5128）。
    fn ends_uncounted_line(&self) -> bool {
        match self.end {
            PartEnd::Continued => false,
            PartEnd::Dropped => !self.counted,
            _ => true,
        }
    }
}

/// 捕捉側から見たストリームごとの状態。
#[derive(Default, Clone, Copy)]
struct StreamState {
    /// 今の行の断片を積んでおり、終端はまだ積んでいない。
    line_open: bool,
    /// 今の行を捨てている（終端まで積まない）。値は残りの断片へ返す `Unaccepted` のコード。
    skipping: Option<ErrorCode>,
}

struct State {
    queue: VecDeque<Entry>,
    queued_bytes: usize,
    streams: [StreamState; 2],
    failed: Option<ErrorCode>,
    dropped_lines: u64,
    /// `writer_stalled` を出した（出力先ごとに最初の 1 回）。
    stall_reported: bool,
    /// 受理を締め切った（[`QueuedLogSink::resume`] で解く）。
    closed: bool,
    /// 書き手が記録先へ書いてから、まだ flush していない。
    unflushed: bool,
    /// 書き手が列から取り出した断片を書いている最中。
    inflight: bool,
    /// 書き手のスレッドが生きている（作ってから抜ける直前まで）。
    alive: bool,
    handle: Option<JoinHandle<()>>,
}

struct Shared {
    state: Mutex<State>,
    /// 列に積んだ・締め切った（書き手を起こす）。
    work: Condvar,
    /// 書き手が抜けた（`close` の待ちを起こす）。
    progress: Condvar,
    /// 書き手の記録先の呼び出しの成功・失敗とレイテンシ（REPAIR-4）。
    recorder: OpRecorder,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn slot(stream: StreamKind) -> usize {
    match stream {
        StreamKind::Stdout => 0,
        StreamKind::Stderr => 1,
    }
}

/// 記録先を出力先ごとの列と書き手スレッドで呼ぶ [`LogSink`]（契約はモジュール doc）。
pub struct QueuedLogSink {
    inner: Arc<dyn LogSink>,
    /// 記録先が開き直しで回復しうる（`owns_failure_state`）。
    recoverable: bool,
    destination: &'static str,
    shared: Arc<Shared>,
}

impl QueuedLogSink {
    /// 記録先 `inner` を包む。`destination` は報告に使う安定名。スレッドは最初の受理で作る。
    pub fn new(inner: Arc<dyn LogSink>, destination: &'static str) -> Self {
        Self {
            recoverable: inner.owns_failure_state(),
            inner,
            destination,
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    queue: VecDeque::new(),
                    queued_bytes: 0,
                    streams: [StreamState::default(); 2],
                    failed: None,
                    dropped_lines: 0,
                    stall_reported: false,
                    closed: false,
                    unflushed: false,
                    inflight: false,
                    alive: false,
                    handle: None,
                }),
                work: Condvar::new(),
                progress: Condvar::new(),
                recorder: OpRecorder::new(),
            }),
        }
    }

    /// 報告に使う出力先の安定名。
    pub fn destination(&self) -> &'static str {
        self.destination
    }

    /// 書き手が記録先を呼んだ結果の集計（[`APPEND_OP_NAME`]・[`FLUSH_OP_NAME`]。REPAIR-4）。
    /// 構造化ログへの出力は呼び出し元が `export_json_lines` で行う。
    pub fn recorder(&self) -> &OpRecorder {
        &self.shared.recorder
    }

    /// 受理を締め切り、受理済みの断片を `deadline` まで書き切るのを待つ。
    /// - 行の途中のストリームには内容なしの終端を積み、その行を捨てた行として数える（失敗後は積まない）
    /// - 締め切り後・[`Self::resume`] の前の追記は捨てた行として数え、`Unaccepted(FailedPrecondition)`（従来版は `Ok`）
    /// - 戻り値: 期限で抜けなければ `settled: false`（書き手は残り、後で抜ける）
    pub fn close(&self, deadline: Instant) -> WriterReport {
        self.begin_close();
        self.wait_closed(deadline)
    }

    /// [`Self::close`] の締め切りだけを求めて待たない。複数の出力先を同じ期限で並行に止めるときに使う。
    pub fn begin_close(&self) {
        let mut st = self.shared.lock();
        self.request_close(&mut st);
    }

    /// [`Self::begin_close`] の後、書き手が抜けるのを `deadline` まで待つ（戻り値は [`Self::close`] と同じ）。
    pub fn wait_closed(&self, deadline: Instant) -> WriterReport {
        let mut st = self.shared.lock();
        while st.alive {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            st = self
                .shared
                .progress
                .wait_timeout(st, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        let settled = !st.alive;
        let handle = if settled { st.handle.take() } else { None };
        let report = WriterReport {
            destination: self.destination,
            settled,
            dropped_lines: st.dropped_lines,
            pending_parts: st
                .queue
                .iter()
                .filter(|e| matches!(e, Entry::Part(_)))
                .count()
                .saturating_add(usize::from(st.inflight)),
            failed: st.failed.or_else(|| self.inner_failure()),
        };
        drop(st);
        // `alive` は抜ける直前に偽になるため join はすぐ戻る。
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        report
    }

    /// [`Self::close`] の締め切りを解き、受理を再開する（再起動の launch の後。SUP-3）。
    /// 期限で抜けなかった書き手はそのまま待ちに戻り、抜けていれば列が残っているときだけ作り直す。
    pub fn resume(&self) {
        let mut st = self.shared.lock();
        if std::mem::take(&mut st.closed) {
            self.ensure_running(&mut st);
        }
    }

    /// 回復しうる記録先の今の失敗（`failure_code` は待たない契約）。
    fn inner_failure(&self) -> Option<ErrorCode> {
        if self.recoverable {
            self.inner.failure_code()
        } else {
            None
        }
    }

    /// 回復しうる記録先の失敗中のコード。書き手を作れなかった固定の失敗（`st.failed`）を含む。
    fn recoverable_failure(&self, st: &State) -> Option<ErrorCode> {
        if self.recoverable {
            st.failed.or_else(|| self.inner.failure_code())
        } else {
            None
        }
    }

    fn request_close(&self, st: &mut State) {
        if !st.closed {
            st.closed = true;
            // 失敗済みなら開いた行は `fail` が数え、列も捨てた。
            if st.failed.is_none() {
                close_open_lines(st);
            }
            self.ensure_running(st);
        }
        self.shared.work.notify_all();
    }

    /// 書き手が居らず、列が空でなく、失敗していなければ書き手を作る。作れなければ `Internal` で失敗状態にする。
    fn ensure_running(&self, st: &mut State) {
        if st.alive || st.queue.is_empty() || st.failed.is_some() {
            return;
        }
        let shared = Arc::clone(&self.shared);
        let inner = Arc::clone(&self.inner);
        let spawned = std::thread::Builder::new()
            .name(WRITER_THREAD_NAME.to_string())
            .spawn(move || run_writer(&shared, inner.as_ref()));
        match spawned {
            Ok(handle) => {
                st.alive = true;
                st.handle = Some(handle);
            }
            Err(_) => self.spawn_failed(st),
        }
    }

    /// 書き手を作れなかった。`Internal` で失敗状態に固定し、列を捨てる。
    fn spawn_failed(&self, st: &mut State) {
        fail(st, ErrorCode::Internal, [false; 2], false);
        if self.recoverable {
            // 以後も行ごとに数えて捨てる。列とともに数えた書きかけの行は行末まで飛ばす。
            for i in 0..2 {
                let mut s = st.streams.get(i).copied().unwrap_or_default();
                if std::mem::take(&mut s.line_open) {
                    s.skipping = Some(ErrorCode::Internal);
                }
                set_stream(st, i, s);
            }
        }
    }

    /// 断片を列へ積む。満杯なら待たずに捨てて `Unaccepted(ResourceExhausted)`、回復しうる記録先の失敗中は
    /// `Unaccepted(記録先のコード)`（契約はモジュール doc）。
    fn enqueue(
        &self,
        stream: StreamKind,
        bytes: &[u8],
        end: PartEnd,
        starts_line: bool,
        at: SystemTime,
    ) -> Result<SinkOutcome, TraitError> {
        let i = slot(stream);
        let mut st = self.shared.lock();
        if let Some(code) = st.failed
            && !self.recoverable
        {
            return Err(failed_error(code));
        }
        let mut s = st.streams.get(i).copied().unwrap_or_default();
        // 終端の来なかった前の行（`line_open`）は、行頭を受理すれば記録先が行頭で閉じ、捨てれば `drop_part` が閉じる。
        if starts_line {
            s.skipping = None;
        }
        let failing = self.recoverable_failure(&st);
        if st.closed {
            if s.skipping.is_none() {
                st.dropped_lines = st.dropped_lines.saturating_add(1);
            }
            s.skipping = (end == PartEnd::Continued).then_some(ErrorCode::FailedPrecondition);
            set_stream(&mut st, i, s);
            // 締め切りは resume で解ける。`Err` だと `TeeLogSink` が出力先を恒久失敗として以後呼ばない。
            return Ok(SinkOutcome::Unaccepted(ErrorCode::FailedPrecondition));
        }
        if let Some(code) = s.skipping {
            s.skipping = (end == PartEnd::Continued).then_some(code);
            set_stream(&mut st, i, s);
            return Ok(SinkOutcome::Unaccepted(code));
        }
        if let Some(code) = failing {
            // 満杯と同じ場所で数える。失敗は記録先が通知するため `writer_stalled` は出さない。
            drop_part(&mut st, i, s, (stream, end, starts_line, at), code);
            drop(st);
            self.shared.work.notify_one();
            return Ok(SinkOutcome::Unaccepted(code));
        }
        let cost = bytes.len().saturating_add(ITEM_OVERHEAD_BYTES);
        if !st.queue.is_empty() && st.queued_bytes.saturating_add(cost) > QUEUE_LIMIT_BYTES {
            let full = ErrorCode::ResourceExhausted;
            drop_part(&mut st, i, s, (stream, end, starts_line, at), full);
            let first = !std::mem::replace(&mut st.stall_reported, true);
            drop(st);
            self.shared.work.notify_one();
            if first {
                report_stall(self.destination);
            }
            return Ok(SinkOutcome::Unaccepted(ErrorCode::ResourceExhausted));
        }
        s.line_open = end == PartEnd::Continued;
        set_stream(&mut st, i, s);
        push(
            &mut st,
            Entry::Part(Item {
                stream,
                bytes: bytes.to_vec(),
                end,
                starts_line,
                counted: false,
                at,
            }),
        );
        self.ensure_running(&mut st);
        self.shared.work.notify_one();
        match st.failed {
            Some(code) if self.recoverable => Ok(SinkOutcome::Unaccepted(code)),
            Some(code) => Err(failed_error(code)),
            None => Ok(SinkOutcome::Accepted),
        }
    }
}

fn failed_error(code: ErrorCode) -> TraitError {
    TraitError::new(code, "log destination writer is in failed state")
}

fn set_stream(st: &mut State, i: usize, s: StreamState) {
    if let Some(slot) = st.streams.get_mut(i) {
        *slot = s;
    }
}

fn push(st: &mut State, entry: Entry) {
    st.queued_bytes = st.queued_bytes.saturating_add(entry.cost());
    st.queue.push_back(entry);
}

/// 断片を捨てて行を数える。行の途中なら終端を上限を無視して積み、行の残りを捨てる設定にする。
/// `starts_line` の断片を捨てたときの終端は前の行（数えていない）を閉じる。`code` は行の残りへ返すコード。
fn drop_part(
    st: &mut State,
    i: usize,
    mut s: StreamState,
    (stream, end, starts_line, at): (StreamKind, PartEnd, bool, SystemTime),
    code: ErrorCode,
) {
    st.dropped_lines = st.dropped_lines.saturating_add(1);
    if s.line_open {
        push(
            st,
            Entry::Part(Item {
                stream,
                bytes: Vec::new(),
                end: PartEnd::Dropped,
                starts_line: false,
                counted: !starts_line,
                at,
            }),
        );
        s.line_open = false;
    }
    s.skipping = (end == PartEnd::Continued).then_some(code);
    set_stream(st, i, s);
}

/// 締め切りで、行の途中のストリームに終端を積み、その行を捨てた行として数える。
fn close_open_lines(st: &mut State) {
    for stream in [StreamKind::Stdout, StreamKind::Stderr] {
        let i = slot(stream);
        let s = st.streams.get(i).copied().unwrap_or_default();
        if s.line_open {
            let part = (stream, PartEnd::Continued, false, SystemTime::now());
            drop_part(st, i, s, part, ErrorCode::FailedPrecondition);
        }
    }
}

/// 失敗で失う行の数（重複なし）。`open` は書き手側で書きかけの行があるストリーム、`inflight` は失敗した呼び出しで
/// 行を失ったか。数え済みの `Dropped` の終端は数えない（[`Item::ends_uncounted_line`]）。
fn lost_lines(queue: &VecDeque<Entry>, mut open: [bool; 2], inflight: bool) -> u64 {
    let mut lost = u64::from(inflight);
    for entry in queue {
        let Entry::Part(item) = entry else { continue };
        let Some(o) = open.get_mut(slot(item.stream)) else {
            continue;
        };
        if item.starts_line && *o {
            // 終端の来なかった前の行（読み取りエラー）。
            lost = lost.saturating_add(1);
            *o = false;
        }
        if item.ends_uncounted_line() {
            lost = lost.saturating_add(1);
        }
        *o = item.end == PartEnd::Continued;
    }
    lost.saturating_add(open.iter().map(|o| u64::from(*o)).sum::<u64>())
}

/// 失敗状態に固定し、列を捨てる。
fn fail(st: &mut State, code: ErrorCode, open: [bool; 2], inflight: bool) {
    if st.failed.is_some() {
        return;
    }
    st.failed = Some(code);
    let lost = lost_lines(&st.queue, open, inflight);
    st.dropped_lines = st.dropped_lines.saturating_add(lost);
    st.queue.clear();
    st.queued_bytes = 0;
}

/// 書き手スレッドの本体。flush の印・列が空になったとき・抜ける前に記録先を flush する。
/// 締め切り後に列が空になるか、失敗したら抜ける。
fn run_writer(shared: &Shared, inner: &dyn LogSink) {
    // ストリームごとの断片の通し番号と先頭断片（捨てた断片を飛ばしても記録先へ整った `LinePart` を渡す）。
    let mut lines: [(u64, Vec<u8>); 2] = Default::default();
    // 回復しうる記録先で、`Err`（append・flush）を受けて残りを終端まで捨てている行（ストリームごと）。
    let recoverable = inner.owns_failure_state();
    let mut broken = [false; 2];
    let ops = Ops::new(&shared.recorder);
    let mut st = shared.lock();
    loop {
        let entry = if let Some(entry) = st.queue.pop_front() {
            st.queued_bytes = st.queued_bytes.saturating_sub(entry.cost());
            entry
        } else if st.failed.is_some() {
            break;
        } else if !st.closed {
            st = shared.work.wait(st).unwrap_or_else(PoisonError::into_inner);
            continue;
        } else if st.unflushed {
            Entry::Flush
        } else {
            break;
        };
        let (item, flush) = match entry {
            Entry::Part(item)
                if recoverable && skip_broken(&mut st, &mut broken, &mut lines, &item) =>
            {
                continue;
            }
            Entry::Part(item) => {
                st.unflushed = true;
                st.inflight = true;
                (Some(item), false)
            }
            Entry::Flush => (None, std::mem::take(&mut st.unflushed)),
        };
        // 失敗したときに失う行があるか（数え済みの `Dropped` の終端は除く）。
        let mut lost_inflight = item.as_ref().is_some_and(Item::ends_uncounted_line);
        let written = item
            .as_ref()
            .map(|it| (slot(it.stream), it.end, it.ends_uncounted_line()));
        drop(st);
        let mut result = match item {
            Some(item) => ops.timed(ops.append.as_ref(), || write_item(inner, &mut lines, item)),
            None if flush => ops.timed(ops.flush.as_ref(), || inner.flush()),
            None => Ok(()),
        };
        st = shared.lock();
        st.inflight = false;
        // 断片の書き込みの失敗（後に続く flush の失敗は書き終えた行を失ったとは数えない。設計文書の D6）。
        let part_failed = written.filter(|_| result.is_err());
        if result.is_ok() && st.unflushed && st.queue.is_empty() {
            st.unflushed = false;
            // 追記は済んでいる。flush の失敗で書き終えた行を失ったとは数えない（設計文書の D6）。
            lost_inflight = false;
            drop(st);
            result = ops.timed(ops.flush.as_ref(), || inner.flush());
            st = shared.lock();
        }
        match result {
            // 失敗状態は記録先が持ち、開き直しで戻る。書き手は抜けない。
            Err(_) if recoverable => {
                if let Some((i, end, lost)) = part_failed {
                    break_line(&mut st, &mut lines, i, end, lost);
                }
                // append・flush のどちらの失敗でも、両ストリームの書きかけの行は失われうる。
                // 行末まで捨て、終端（`skip_broken`）で 1 回数える。
                for (b, line) in broken.iter_mut().zip(&lines) {
                    *b |= line.0 > 0;
                }
            }
            Err(e) => {
                let open = [lines[0].0 > 0, lines[1].0 > 0];
                fail(&mut st, e.code(), open, lost_inflight);
            }
            Ok(()) => {}
        }
    }
    st.alive = false;
    drop(st);
    shared.progress.notify_all();
}

/// 回復しうる記録先で書き込みが `Err` の断片の行を扱う。行の終端なら閉じ、`lost`
/// （[`Item::ends_uncounted_line`]）なら 1 回数える。途中（`Continued`）なら書きかけのまま残し、
/// 呼び出し元が行末まで捨てる状態へ移す。
fn break_line(st: &mut State, lines: &mut [(u64, Vec<u8>); 2], i: usize, end: PartEnd, lost: bool) {
    if end == PartEnd::Continued {
        return;
    }
    if lost {
        st.dropped_lines = st.dropped_lines.saturating_add(1);
    }
    if let Some(line) = lines.get_mut(i) {
        *line = Default::default();
    }
}

/// 終端まで捨てている行の断片を書かずに消費する（真なら消費した）。行は終端か次の行頭で 1 回数える。
/// 数え済みの `Dropped`（`drop_part` が数えた）では数えない。
fn skip_broken(
    st: &mut State,
    broken: &mut [bool; 2],
    lines: &mut [(u64, Vec<u8>); 2],
    item: &Item,
) -> bool {
    let i = slot(item.stream);
    if !broken.get(i).copied().unwrap_or(false) {
        return false;
    }
    if item.end == PartEnd::Continued && !item.starts_line {
        return true;
    }
    if item.ends_uncounted_line() || item.starts_line {
        st.dropped_lines = st.dropped_lines.saturating_add(1);
    }
    if let Some(b) = broken.get_mut(i) {
        *b = false;
    }
    if let Some(line) = lines.get_mut(i) {
        *line = Default::default();
    }
    // 行頭なら終端の来なかった壊れた行を閉じただけで、この断片は次の行として書く。
    !item.starts_line
}

/// 書き手の記録先の呼び出しを計る（名前は固定の文字列で、作れなければ計らずに呼ぶ）。
struct Ops<'a> {
    recorder: &'a OpRecorder,
    append: Option<OpName>,
    flush: Option<OpName>,
}

impl<'a> Ops<'a> {
    fn new(recorder: &'a OpRecorder) -> Self {
        Self {
            recorder,
            append: OpName::new(APPEND_OP_NAME).ok(),
            flush: OpName::new(FLUSH_OP_NAME).ok(),
        }
    }

    fn timed(
        &self,
        name: Option<&OpName>,
        f: impl FnOnce() -> Result<(), TraitError>,
    ) -> Result<(), TraitError> {
        match name {
            Some(name) => self.recorder.record_op(name, f),
            None => f(),
        }
    }
}

fn write_item(
    inner: &dyn LogSink,
    lines: &mut [(u64, Vec<u8>); 2],
    item: Item,
) -> Result<(), TraitError> {
    let Some((index, head)) = lines.get_mut(slot(item.stream)) else {
        return Ok(());
    };
    if item.starts_line {
        *index = 0;
        *head = Vec::new();
    }
    let part = LinePart {
        index: *index,
        end: item.end,
        head: if *index == 0 { &[] } else { head },
        at: item.at,
    };
    let result = inner.append_part(item.stream, &item.bytes, part);
    if item.end == PartEnd::Continued {
        if *index == 0 {
            *head = item.bytes;
        }
        *index = index.saturating_add(1);
    } else {
        *index = 0;
        *head = Vec::new();
    }
    result
}

/// 出力先で最初に捨てたことを構造化 1 行で stderr へ出す（待たない。REPAIR-4）。
fn report_stall(destination: &'static str) {
    let _ = crate::stderr_sink::stderr().emit(stall_line(destination).into_bytes());
}

/// `writer_stalled` の 1 行（行の内容・パスは含めない）。
fn stall_line(destination: &'static str) -> String {
    format!(
        "{{\"component\":\"supervisor.logs\",\"operation\":\"queued_append\",\"result\":\"writer_stalled\",\"destination\":\"{destination}\"}}\n"
    )
}

/// 記録先と同じ入力の拒否（書き手で拒否されて出力先ごと失敗状態にしない）。
fn check_part(bytes: &[u8]) -> Result<(), TraitError> {
    if bytes.len() > MAX_LINE_BYTES {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "log line part exceeds the maximum length",
        ));
    }
    if bytes.contains(&b'\n') {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "log line must not contain a line feed",
        ));
    }
    Ok(())
}

impl LogSink for QueuedLogSink {
    /// 1 行を積む（[`MAX_LINE_BYTES`] で切り詰める）。満杯で捨てても `Ok`。
    fn append(&self, stream: StreamKind, line: &[u8]) -> Result<(), TraitError> {
        let line = line.get(..MAX_LINE_BYTES).unwrap_or(line);
        check_part(line)?;
        self.enqueue(stream, line, PartEnd::Lf, true, SystemTime::now())
            .map(|_| ())
    }

    /// 満杯で捨てても `Ok`（`Err` は恒久失敗だけ）。
    fn append_part(
        &self,
        stream: StreamKind,
        bytes: &[u8],
        part: LinePart<'_>,
    ) -> Result<(), TraitError> {
        self.append_part_outcome(stream, bytes, part).map(|_| ())
    }

    fn append_part_outcome(
        &self,
        stream: StreamKind,
        bytes: &[u8],
        part: LinePart<'_>,
    ) -> Result<SinkOutcome, TraitError> {
        check_part(bytes)?;
        self.enqueue(stream, bytes, part.end, part.index == 0, part.at)
    }

    /// 書き手を待たず、flush の印を列へ積む（書きかけ・積んだ断片があり、直前が印でないときだけ）。
    /// 回復しうる記録先の固定の失敗は `Err` にしない（[`Self::flush_outcome`] が `Unaccepted` で返す）。
    fn flush(&self) -> Result<(), TraitError> {
        let mut st = self.shared.lock();
        if let Some(code) = st.failed {
            return if self.recoverable {
                Ok(())
            } else {
                Err(failed_error(code))
            };
        }
        if (st.inflight || st.queue.iter().any(|e| matches!(e, Entry::Part(_))))
            && !matches!(st.queue.back(), Some(Entry::Flush))
        {
            push(&mut st, Entry::Flush);
            self.ensure_running(&mut st);
            self.shared.work.notify_one();
        }
        match st.failed {
            Some(code) if !self.recoverable => Err(failed_error(code)),
            _ => Ok(()),
        }
    }

    /// 回復しうる記録先の失敗中は `Unaccepted`（記録先のコード）。
    fn flush_outcome(&self) -> Result<SinkOutcome, TraitError> {
        self.flush()?;
        Ok(match self.failure_code() {
            Some(code) => SinkOutcome::Unaccepted(code),
            None => SinkOutcome::Accepted,
        })
    }

    /// 記録先へそのまま委ねる（列を通さない）。書き込みとの直列化は記録先が持つ。
    fn reopen(&self, deadline: Instant, gate: ReopenGate<'_>) -> Result<RetiredWriter, TraitError> {
        self.inner.reopen(deadline, gate)
    }

    fn owns_failure_state(&self) -> bool {
        self.recoverable
    }

    fn failure_code(&self) -> Option<ErrorCode> {
        if !self.recoverable {
            return None;
        }
        let st = self.shared.lock();
        self.recoverable_failure(&st)
    }

    fn writers(&self, visit: &mut dyn FnMut(&QueuedLogSink)) {
        visit(self);
    }
}

impl Drop for QueuedLogSink {
    /// 締め切りだけ求めて待たない（書き手は受理済みの列を書き切って抜け、記録先を手放す）。
    fn drop(&mut self) {
        let mut st = self.shared.lock();
        self.request_close(&mut st);
    }
}

#[cfg(test)]
mod tests;

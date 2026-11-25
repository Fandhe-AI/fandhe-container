//! 出力先ごとの専用の書き手スレッドと、バイト数で上限を持つ列（#4946・SUP-7・CRI-2・SUP-4・REPAIR-5）。
//!
//! 捕捉リーダー（`LineSplitter`）は sink の `append_part` を自分のスレッドで呼ぶため、書き先のファイルシステムが
//! 止まると捕捉が止まり、パイプが詰まってコンテナの `write` も止まる。[`QueuedLogSink`] は記録先（`RotatingFileSink`・
//! `CriFileSink`）を包み、捕捉側は断片を列へ渡すだけにして、書き込みは出力先ごとに 1 本の書き手スレッドで行う。
//! `start_entry` の本番の `open_log_sink` が `@container-logs` と CRI ログのそれぞれを包む（片方が止まっても他方と
//! 捕捉は進む）。判断の記録は `docs/design/cri-log-writer-thread.md`。
//!
//! # 契約
//! - 列の上限はバイト数（断片の長さ + [`ITEM_OVERHEAD_BYTES`]）で [`QUEUE_LIMIT_BYTES`]。列が空なら上限を超える断片も
//!   1 件は受ける（[`super::MAX_LINE_BYTES`] 以下のため有界）。
//! - 満杯のとき、書き手が進んでいる（書き終えた件数が増える）間は待つ。[`STALL_TIMEOUT`] の間 1 件も進まなかったときだけ
//!   その断片を捨てる（追記の受理の契約〔`LogSink::append` の `Ok`〕を、即時の破棄で崩さない）。進まないまま続く追記は
//!   待たずに捨てる。停止を最初に検知したとき、構造化ログ 1 行を stderr へ出す（REPAIR-4）。
//! - 行の途中で捨てたら、その行に内容なしの終端（[`PartEnd::Lf`]。CRI ログでは空の `F`）を上限を無視して積み、
//!   行の残りの断片は終端まで捨てる。行の頭から捨てた行は何も書かない。捨てた行数は [`WriterReport::dropped_lines`]。
//! - 書き手は最初の追記でスレッドを作る（start の単一スレッドの区間より後。CORE-1）。[`QueuedLogSink::quiesce`] で
//!   列を書き切ってスレッドを止め、[`QueuedLogSink::resume`] で再開する（restart の再 launch の区間・終了前。SUP-3）。
//!   停止中の追記は列へ積むだけでスレッドを作らず、満杯なら待たずに捨てる。
//! - 記録先の最初の失敗で失敗状態に固定し、列を捨て、以後の追記は同じコードの `Err` を返す（`TeeLogSink` が
//!   出力先の失敗として扱い報告する）。`flush` は書き手を待たず、失敗状態だけを返す（書き手は列が空になるたびに
//!   記録先を flush する）。
//! - 記録先を呼ぶのは書き手スレッドだけ（同時に 1 本。生存中は作り直さない）。断片の `index`・`head` は書き手が
//!   出力先ごと・ストリームごとに組み直す（捨てた断片を飛ばしても記録先へは整った列が届く）。時刻は捕捉側の
//!   [`LinePart::at`] をそのまま渡す。
//!
//! # 残る制約（REPAIR-3）
//! - ファイルシステムの中で止まった書き手は止められない。restart は書き手の停止待ちで失敗する（従来の単一スレッドの
//!   確認での失敗と同じ帰結）。戻らない syscall の扱いは #4947。
//! - 遅いが進む出力先では待つため、捕捉ともう一方の出力先も、その速さに律速される（捨てずに受ける契約を優先する）。
//! - 常駐メモリは最大で [`QUEUE_LIMIT_BYTES`] × 出力先の数（コンテナごと）だけ増える（SUP-2・CORE-9）。
//! - 終了前に列に残った断片は、停止の期限で書かれずに失われうる（[`WriterReport::pending_parts`] で報告する）。

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use fandhe_container_core::traits::{ErrorCode, TraitError};

use super::{LinePart, LogSink, MAX_LINE_BYTES, PartEnd, StreamKind};

/// 出力先 1 つの列の上限（バイト。断片の長さ + 1 件あたり [`ITEM_OVERHEAD_BYTES`]）。
/// 1 件ごとの固定量があるため、最大長の断片は 3 件まで入る（書き手の手元の 1 件は数えない）。止まった出力先 1 つに
/// つき常駐メモリはこれだけ増えうる（SUP-2・CORE-9）。
pub const QUEUE_LIMIT_BYTES: usize = 4 * MAX_LINE_BYTES;

/// 列の 1 件あたりに数える固定の量（バイト）。空行の連続でも件数が無制限にならないようにする。
pub const ITEM_OVERHEAD_BYTES: usize = 64;

/// 満杯の列で、書き手が 1 件も進まないまま待つ上限。超えたら断片を捨てる（REPAIR-5）。
pub const STALL_TIMEOUT: Duration = Duration::from_secs(2);

/// 書き手 1 つの停止の結果（`CaptureHub::finish` が終了前の報告に使う。REPAIR-4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct WriterReport {
    /// 出力先の安定名（`container_logs` / `cri_log`）。
    pub destination: &'static str,
    /// 書き手のスレッドが期限内に止まったか。
    pub settled: bool,
    /// 書き手が止まって捨てた行数（停止で捨てた行・失敗で捨てた列の行を含む）。
    pub dropped_lines: u64,
    /// 停止の時点で列に残っていた断片の数（期限切れ・停止中の追記。終了ならこれも失われる）。
    pub pending_parts: usize,
    /// 記録先の最初の失敗。
    pub failed: Option<ErrorCode>,
}

/// 列の 1 件。
struct Item {
    stream: StreamKind,
    bytes: Vec<u8>,
    end: PartEnd,
    /// 捕捉側の `index == 0`（行の頭）。書き手は断片の通し番号をここで 0 に戻す（読み取りエラーで終端の来ない行の後）。
    starts_line: bool,
    at: SystemTime,
}

impl Item {
    fn cost(&self) -> usize {
        self.bytes.len().saturating_add(ITEM_OVERHEAD_BYTES)
    }
}

/// 捕捉側から見たストリームごとの状態。
#[derive(Default, Clone, Copy)]
struct StreamState {
    /// 今の行の断片を積んでおり、終端はまだ積んでいない。
    line_open: bool,
    /// 今の行を捨てている（終端が来るまで黙って捨てる）。
    skipping: bool,
}

struct State {
    queue: VecDeque<Item>,
    queued_bytes: usize,
    /// 書き手が記録先の呼び出しを終えた件数（進みの印）。
    done: u64,
    /// 停止を検知したときの `done`（同じ値のままなら待たずに捨てる）。
    stalled_at: Option<u64>,
    stall_reported: bool,
    failed: Option<ErrorCode>,
    dropped_lines: u64,
    streams: [StreamState; 2],
    /// 書き手側のストリームごとの断片の通し番号と先頭断片（書き手が生きている間は書き手が持つ。停止と再開をまたいで
    /// 行の途中でも組み直しを続けるため、抜けるときにここへ戻す）。
    lines: [(u64, Vec<u8>); 2],
    paused: bool,
    /// 書き手のスレッドが生きている（作ってから、抜ける直前まで）。
    alive: bool,
    handle: Option<JoinHandle<()>>,
}

struct Shared {
    state: Mutex<State>,
    /// 列に積んだ・停止を求めた（書き手を起こす）。
    work: Condvar,
    /// 書き手が 1 件終えた・抜けた（追記と停止の待ちを起こす）。
    progress: Condvar,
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

/// 列に積まれた断片のうち行の終端の数（失敗・停止で捨てた行数の計上に使う）。
fn terminal_count(queue: &VecDeque<Item>) -> u64 {
    let n = queue.iter().filter(|i| i.end != PartEnd::Continued).count();
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// 記録先を専用の書き手スレッドで呼ぶ [`LogSink`]（#4946。契約はモジュール doc）。
pub struct QueuedLogSink {
    inner: Arc<dyn LogSink>,
    destination: &'static str,
    shared: Arc<Shared>,
    /// 満杯で進みを待つ上限（本番は [`STALL_TIMEOUT`]。試験だけ短くする）。
    stall: Duration,
}

impl QueuedLogSink {
    /// 記録先 `inner` を包む。`destination` は報告に使う安定名。スレッドはまだ作らない（最初の追記で作る）。
    pub fn new(inner: Arc<dyn LogSink>, destination: &'static str) -> Self {
        Self {
            inner,
            destination,
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    queue: VecDeque::new(),
                    queued_bytes: 0,
                    done: 0,
                    stalled_at: None,
                    stall_reported: false,
                    failed: None,
                    dropped_lines: 0,
                    streams: [StreamState::default(); 2],
                    lines: [(0, Vec::new()), (0, Vec::new())],
                    paused: false,
                    alive: false,
                    handle: None,
                }),
                work: Condvar::new(),
                progress: Condvar::new(),
            }),
            stall: STALL_TIMEOUT,
        }
    }

    /// 進みを待つ上限を差し替える（試験用）。
    #[cfg(test)]
    fn with_stall(mut self, stall: Duration) -> Self {
        self.stall = stall;
        self
    }

    /// 列を書き切って書き手のスレッドを止める。`deadline` までに止まらなければ待ちをやめる（`settled: false`）。
    /// 以後の追記は [`Self::resume`] まで列へ積むだけになる。
    pub fn quiesce(&self, deadline: Instant) -> WriterReport {
        let mut st = self.shared.lock();
        st.paused = true;
        self.shared.work.notify_all();
        // 満杯で待つ追記も起こす（停止中は待たずに捨てる）。
        self.shared.progress.notify_all();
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
            pending_parts: st.queue.len(),
            failed: st.failed,
        };
        drop(st);
        // 抜ける直前の印は立っているので、join はすぐ戻る（スレッドを数え終えるまで待つ。thread_settle の確認のため）。
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        report
    }

    /// 書き手へ停止を求めるだけで待たない（複数の出力先を止めるとき、全部へ先に求めてから待つため）。
    pub fn pause(&self) {
        self.shared.lock().paused = true;
        self.shared.work.notify_all();
        self.shared.progress.notify_all();
    }

    /// [`Self::quiesce`] の後に再開する。列が空でなければここで書き手を作る。
    pub fn resume(&self) {
        let mut st = self.shared.lock();
        st.paused = false;
        self.ensure_running(&mut st);
    }

    /// 停止中でなく、書き手が居らず、列が空でなければ書き手を作る。作れなければ失敗状態にする。
    fn ensure_running(&self, st: &mut State) {
        if st.paused || st.alive || st.queue.is_empty() || st.failed.is_some() {
            return;
        }
        let shared = Arc::clone(&self.shared);
        let inner = Arc::clone(&self.inner);
        let spawned = std::thread::Builder::new()
            .name("supervisor-log-writer".to_string())
            .spawn(move || run_writer(&shared, inner.as_ref()));
        match spawned {
            Ok(handle) => {
                st.alive = true;
                // 前の書き手は抜け終えている（`alive` が偽）。取っ手は捨ててよい。
                st.handle = Some(handle);
            }
            Err(_) => fail(st, ErrorCode::Internal),
        }
    }

    /// 断片を列へ渡す（契約はモジュール doc）。
    fn enqueue(
        &self,
        stream: StreamKind,
        bytes: &[u8],
        end: PartEnd,
        starts_line: bool,
        at: SystemTime,
    ) -> Result<(), TraitError> {
        let i = slot(stream);
        let mut st = self.shared.lock();
        if let Some(code) = st.failed {
            return Err(failed_error(code));
        }
        let mut s = st.streams.get(i).copied().unwrap_or_default();
        if starts_line {
            // 終端の来なかった前の行（読み取りエラー）は従来どおり閉じない。新しい行は頭から扱う。
            s = StreamState::default();
        }
        if s.skipping {
            s.skipping = end == PartEnd::Continued;
            set_stream(&mut st, i, s);
            return Ok(());
        }
        let cost = bytes.len().saturating_add(ITEM_OVERHEAD_BYTES);
        let mut waited: Option<(u64, Instant)> = None;
        loop {
            if let Some(code) = st.failed {
                return Err(failed_error(code));
            }
            if st.queue.is_empty() || st.queued_bytes.saturating_add(cost) <= QUEUE_LIMIT_BYTES {
                s.line_open = end == PartEnd::Continued;
                set_stream(&mut st, i, s);
                push(
                    &mut st,
                    Item {
                        stream,
                        bytes: bytes.to_vec(),
                        end,
                        starts_line,
                        at,
                    },
                );
                self.ensure_running(&mut st);
                self.shared.work.notify_one();
                return match st.failed {
                    Some(code) => Err(failed_error(code)),
                    None => Ok(()),
                };
            }
            let now = Instant::now();
            let stalled = st.stalled_at == Some(st.done);
            let until = match waited {
                // 待つ間に 1 件でも進めば、期限を測り直す（進んでいる間は待つ）。
                Some((seen, until)) if seen == st.done => until,
                _ => now.checked_add(self.stall).unwrap_or(now),
            };
            if st.paused || stalled || now >= until {
                if !st.paused && !stalled {
                    st.stalled_at = Some(st.done);
                    if !st.stall_reported {
                        st.stall_reported = true;
                        report_stall(self.destination);
                    }
                }
                drop_part(&mut st, i, s, stream, end, at);
                self.shared.work.notify_one();
                return Ok(());
            }
            waited = Some((st.done, until));
            st = self
                .shared
                .progress
                .wait_timeout(st, until.saturating_duration_since(now))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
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

fn push(st: &mut State, item: Item) {
    st.queued_bytes = st.queued_bytes.saturating_add(item.cost());
    st.queue.push_back(item);
}

/// 満杯で断片を捨てる。行の途中なら内容なしの終端を上限を無視して積み、行の残りを捨てる設定にする。
fn drop_part(
    st: &mut State,
    i: usize,
    mut s: StreamState,
    stream: StreamKind,
    end: PartEnd,
    at: SystemTime,
) {
    st.dropped_lines = st.dropped_lines.saturating_add(1);
    if s.line_open {
        push(
            st,
            Item {
                stream,
                bytes: Vec::new(),
                end: PartEnd::Lf,
                starts_line: false,
                // 捨てた断片の捕捉時刻（D4。書き手の遅れを載せない）。
                at,
            },
        );
        s.line_open = false;
    }
    s.skipping = end == PartEnd::Continued;
    set_stream(st, i, s);
}

/// 失敗状態に固定し、列を捨てる（捨てた行を数える）。
fn fail(st: &mut State, code: ErrorCode) {
    st.failed.get_or_insert(code);
    st.dropped_lines = st.dropped_lines.saturating_add(terminal_count(&st.queue));
    st.queue.clear();
    st.queued_bytes = 0;
}

/// 書き手スレッドの本体。列が空になるたびに記録先を flush し、停止を求められて列が空なら抜ける。
fn run_writer(shared: &Shared, inner: &dyn LogSink) {
    let mut st = shared.lock();
    // ストリームごとの断片の通し番号と先頭断片（記録先へ整った `LinePart` を渡すため。抜けるときに戻す）。
    let mut lines = std::mem::take(&mut st.lines);
    loop {
        let Some(item) = st.queue.pop_front() else {
            if st.paused || st.failed.is_some() {
                break;
            }
            st = shared.work.wait(st).unwrap_or_else(PoisonError::into_inner);
            continue;
        };
        st.queued_bytes = st.queued_bytes.saturating_sub(item.cost());
        // 列に空きができた（満杯で待つ追記を起こす。進みの印 `done` は書き終えてから増やす）。
        shared.progress.notify_all();
        drop(st);
        let mut result = write_item(inner, &mut lines, item);
        st = shared.lock();
        if result.is_ok() && st.queue.is_empty() {
            drop(st);
            result = inner.flush();
            st = shared.lock();
        }
        st.done = st.done.wrapping_add(1);
        if let Err(e) = result {
            // 報告は TeeLogSink（次の追記）と終了前の報告（`WriterReport::failed`）が行う。
            fail(&mut st, e.code());
        }
        shared.progress.notify_all();
    }
    st.lines = lines;
    st.alive = false;
    shared.progress.notify_all();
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

/// 書き手の停止の検知（出力先ごとに最初の 1 回）を構造化 1 行で stderr へ出す（行の内容・パスは含めない。ERR-1・REPAIR-4）。
fn report_stall(destination: &'static str) {
    let line = format!(
        "{{\"component\":\"supervisor.logs\",\"operation\":\"queued_append\",\"result\":\"writer_stalled\",\"destination\":\"{destination}\"}}\n"
    );
    let _ = crate::stderr_sink::stderr().emit(line.into_bytes());
}

impl LogSink for QueuedLogSink {
    fn append(&self, stream: StreamKind, line: &[u8]) -> Result<(), TraitError> {
        // 直接呼び出しでも列の 1 件を有界にする（記録先の `append` と同じ切り詰め）。
        let line = line.get(..MAX_LINE_BYTES).unwrap_or(line);
        self.enqueue(stream, line, PartEnd::Lf, true, SystemTime::now())
    }

    fn append_part(
        &self,
        stream: StreamKind,
        bytes: &[u8],
        part: LinePart<'_>,
    ) -> Result<(), TraitError> {
        if bytes.len() > MAX_LINE_BYTES {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "log line part exceeds the maximum length",
            ));
        }
        self.enqueue(stream, bytes, part.end, part.index == 0, part.at)
    }

    /// 書き手を待たない（書き手は列が空になるたびに記録先を flush する）。失敗状態だけを返す。
    fn flush(&self) -> Result<(), TraitError> {
        match self.shared.lock().failed {
            Some(code) => Err(failed_error(code)),
            None => Ok(()),
        }
    }

    fn pause_writers(&self) {
        self.pause();
    }

    fn quiesce_writers(&self, deadline: Instant) -> Vec<WriterReport> {
        vec![self.quiesce(deadline)]
    }

    fn resume_writers(&self) {
        self.resume();
    }
}

#[cfg(test)]
mod tests;

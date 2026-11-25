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
//! - 満杯のとき、書き手が空けるのを待つ。期限は追記ごとに 1 回だけ決め（満杯で整理券を取った時点 + [`STALL_TIMEOUT`]）、
//!   書き手が進んでも測り直さない。期限までに入らなければその断片を捨てる（1 回の追記の待ちを有界にする。即時には捨てない）。
//!   捨てた時点から書き手が 1 件も進まないまま続く追記は待たずに捨てる。理由（期限・一時停止・停止の検知）によらず、
//!   出力先で最初の破棄なら構造化ログ 1 行を stderr へ出す（REPAIR-4）。満杯で待つ追記は整理券で FIFO に並べ、先に待つ
//!   追記が居る間は入る大きさの断片も後ろに並ぶ（大きい断片が他のストリームの小さい断片に追い越され続けない）。期限は
//!   受理の直前にも確かめ、先頭でない待ちも同じ期限で打ち切る（整理券を取り消し、先頭が届いたら飛ばす）。
//! - LF を含む入力（`append` は切り詰め後の範囲、`append_part` は断片全体）は列へ積まずに `InvalidArgument` で拒否する
//!   （記録先と同じ拒否。書き手で拒否されて出力先ごと失敗状態にしない）。
//! - 捨てた断片にも `Ok` を返し、捨てた行は [`WriterReport::dropped_lines`] と `writer_stalled` の行で出す。`Ok`・`Err` の
//!   意味の正は `AGENTS.md` の「列つきの `LogSink` の `Ok`」の行（SUP-7・TASK-164.3・MS-9）。
//! - 行の途中で捨てたら、その行に内容なしの終端（[`PartEnd::Dropped`]。CRI ログでは空の `F`、`@container-logs` には
//!   何も書かない）を上限を無視して積み、行の残りの断片は終端まで捨てる。行の頭から捨てた行は何も書かない。捨てた行数は [`WriterReport::dropped_lines`]。
//! - 書き手は最初の追記でスレッドを作る（start の単一スレッドの区間より後。CORE-1）。止め方は 2 つ（[`WriterStop`]）。
//!   - 一時停止（[`QueuedLogSink::quiesce`]。restart の再 launch の区間。SUP-3）: 列を書き切ってスレッドを止め、
//!     [`QueuedLogSink::resume`] で再開する。停止中の追記は列へ積むだけでスレッドを作らず、満杯なら待たずに捨てる。
//!   - 最終停止（[`QueuedLogSink::close`]。終了前の `CaptureHub::finish`）: 新しい受理を締め切り、締め切り前に受理した
//!     断片を書き切ってスレッドを止める。再開しない。締め切りと同じロックの中で、行の途中のストリームに終端を積み、
//!     その行を捨てた行として数える。締め切り後の追記は `FailedPrecondition` の `Err` を返し、捨てた行として数える
//!     （締め切りで閉じた行の残りは数えない）。書き手が抜けた後でも、積んだ終端は書き手を作り直して書く。期限で
//!     書き切れなかった断片（書いている最中の 1 件を含む）は [`WriterReport::pending_parts`]。
//!   - 最後の参照の破棄（`Drop`）でも最終停止を求める（`close` と同じ締め切り。待たない。一時停止中でも書き手を作る。
//!     早期の return で `finish` を通らない経路の後始末）。
//! - `flush` は書き手を待たず、列へ flush の印を 1 件積む（直前が印なら積まない。書いている最中の断片も対象）。書き手は印の位置で記録先を flush する
//!   ため、列が空になる前でも、それまでに受理した行は read ごとの flush（TASK-164.3・SUP-7）と同じ順で記録先から出る。
//!   書き手は列が空になったときと、止まる前にも flush する。
//! - 記録先の最初の失敗で失敗状態に固定し、列を捨て、以後の追記と `flush` は同じコードの `Err` を返す（`TeeLogSink` が
//!   出力先の失敗として扱い報告する）。失った行は重複なく数える（書きかけの行・列の行。満杯で捨てて数え済みの行の
//!   終端は数えない）。
//! - 記録先を呼ぶのは書き手スレッドだけ（同時に 1 本。生存中は作り直さない）。断片の `index`・`head` は書き手が
//!   出力先ごと・ストリームごとに組み直す（捨てた断片を飛ばしても記録先へは整った列が届く）。時刻は捕捉側の
//!   [`LinePart::at`] をそのまま渡す。
//!
//! # 残る制約（REPAIR-3）
//! - ファイルシステムの中で止まった書き手は止められない。restart は書き手の停止待ちで失敗する（従来の単一スレッドの
//!   確認での失敗と同じ帰結）。戻らない syscall の扱いは #4947。
//! - 遅いが進む出力先では、1 回の追記ごとに最大 [`STALL_TIMEOUT`] 待つ。持続的に遅い出力先には、捕捉ともう一方の
//!   出力先も追記のたびに律速される（断つのは #4958）。
//! - 常駐メモリは最大で [`QUEUE_LIMIT_BYTES`] × 出力先の数（コンテナごと）だけ増える（SUP-2・CORE-9）。
//! - 終了前に列に残った断片は、停止の期限で書かれずに失われうる（[`WriterReport::pending_parts`] で報告する）。

use std::collections::{BTreeSet, VecDeque};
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

/// 書き手スレッドの名前。Linux の comm（15 文字）で捕捉のスレッド（`supervisor-log-stdout` 等）と区別できる長さにする
/// （`supervisor_bin_real` が comm で数える）。
const WRITER_THREAD_NAME: &str = "supervisor-logw";

/// 書き手の止め方（モジュール doc「契約」）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriterStop {
    /// 一時停止（restart の再 launch の区間。後で再開する）。
    Pause,
    /// 最終停止（終了前。新しい受理を締め切り、再開しない）。
    Close,
}

/// 書き手 1 つの停止の結果（`CaptureHub::finish` が終了前の報告に使う。REPAIR-4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct WriterReport {
    /// 出力先の安定名（`container_logs` / `cri_log`）。
    pub destination: &'static str,
    /// 書き手のスレッドが期限内に止まったか。
    pub settled: bool,
    /// 書き手が止まって捨てた行数（停止・締め切りで捨てた行・失敗で失った行を含む。累積）。
    pub dropped_lines: u64,
    /// 停止の時点で列に残っていた断片の数（期限切れ・停止中の追記。終了ならこれも失われる）。
    pub pending_parts: usize,
    /// 記録先の最初の失敗。
    pub failed: Option<ErrorCode>,
}

/// 列の 1 件（断片か flush の印）。
enum Entry {
    Part(Item),
    /// ここまでに受理した断片を書いたら、記録先を flush する。
    Flush,
}

impl Entry {
    fn cost(&self) -> usize {
        match self {
            Self::Part(item) => item.cost(),
            Self::Flush => ITEM_OVERHEAD_BYTES,
        }
    }
}

/// 列の断片 1 件。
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
    queue: VecDeque<Entry>,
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
    /// 最終停止を求めた（新しい受理を締め切る。解かない）。
    closed: bool,
    /// 書き手が記録先へ書いてから、まだ flush していない。
    unflushed: bool,
    /// 書き手が列から取り出した断片を記録先へ書いている最中（列には無い。`flush` の印と `pending_parts` で数える）。
    inflight: bool,
    /// 満杯で待つ追記の整理券（FIFO。後から来た断片に追い越させない）。次に配る番号と、今積んでよい番号。
    next_ticket: u64,
    serving: u64,
    /// 期限で先頭になる前に取り消した整理券（`serving` が届いたら飛ばす。期限切れの待ちを順番に関係なく打ち切るため）。
    abandoned: BTreeSet<u64>,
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

/// 失敗で失う行の数（重複なし）。`open` は書き手側で書きかけの行があるストリーム、`inflight` は失敗した呼び出しで
/// 失った行があるか（数え済みの合成の終端は偽）。合成の終端は、満杯で捨てたときに数え済みの行を閉じるだけで数えない。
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
        if item.end == PartEnd::Dropped {
            // 満杯・締め切りで行を捨てたときに積んだ終端（行は捨てたときに数え済み）。
            *o = false;
        } else if item.end == PartEnd::Continued {
            *o = true;
        } else {
            lost = lost.saturating_add(1);
            *o = false;
        }
    }
    lost.saturating_add(open.iter().map(|o| u64::from(*o)).sum::<u64>())
}

/// 書き手側の組み直しの状態のうち、書きかけの行があるストリーム。
fn open_lines(lines: &[(u64, Vec<u8>); 2]) -> [bool; 2] {
    [lines[0].0 > 0, lines[1].0 > 0]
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
                    closed: false,
                    unflushed: false,
                    inflight: false,
                    next_ticket: 0,
                    serving: 0,
                    abandoned: BTreeSet::new(),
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

    /// 一時停止: 列を書き切って書き手のスレッドを止める。`deadline` までに止まらなければ待ちをやめる
    /// （`settled: false`）。以後の追記は [`Self::resume`] まで列へ積むだけになる。
    pub fn quiesce(&self, deadline: Instant) -> WriterReport {
        self.stop(WriterStop::Pause, deadline)
    }

    /// 最終停止: 新しい受理を締め切り、締め切り前に受理した断片を `deadline` まで書き切ってスレッドを止める。再開しない。
    pub fn close(&self, deadline: Instant) -> WriterReport {
        self.stop(WriterStop::Close, deadline)
    }

    /// 停止を求めて `deadline` まで待つ。
    pub fn stop(&self, stop: WriterStop, deadline: Instant) -> WriterReport {
        self.request(stop);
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
    pub fn request(&self, stop: WriterStop) {
        let mut st = self.shared.lock();
        match stop {
            WriterStop::Pause => st.paused = true,
            WriterStop::Close => {
                if !st.closed {
                    st.closed = true;
                    // 失敗済みなら開いた行は `fail` が数え、列も捨てた。終端を積むと二重に数え、書き手の居ない列に残る。
                    if st.failed.is_none() {
                        close_open_lines(&mut st);
                    }
                }
                // 一時停止中に積まれた断片も書き切る。
                self.ensure_running(&mut st);
            }
        }
        drop(st);
        self.shared.work.notify_all();
        // 満杯で待つ追記も起こす（停止中は待たずに捨て、締め切り後は `Err` を返す）。
        self.shared.progress.notify_all();
    }

    /// [`Self::quiesce`] の後に再開する。列が空でなければここで書き手を作る。
    pub fn resume(&self) {
        let mut st = self.shared.lock();
        st.paused = false;
        self.ensure_running(&mut st);
    }

    /// 一時停止中でなく（最終停止は書き切るため作る）、書き手が居らず、列が空でなければ書き手を作る。作れなければ
    /// 失敗状態にする。
    fn ensure_running(&self, st: &mut State) {
        if (st.paused && !st.closed) || st.alive || st.queue.is_empty() || st.failed.is_some() {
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
                // 前の書き手は抜け終えている（`alive` が偽）。取っ手は捨ててよい。
                st.handle = Some(handle);
            }
            Err(_) => {
                let open = open_lines(&st.lines);
                fail(st, ErrorCode::Internal, open, false);
            }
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
        if starts_line {
            close_stale_line(&mut st, i, stream, at);
        }
        if st.closed {
            let s = stream_state(&st, i, starts_line);
            return Err(self.reject_closed(&mut st, i, s, end, at, stream));
        }
        let mut s = stream_state(&st, i, starts_line);
        if s.skipping {
            s.skipping = end == PartEnd::Continued;
            set_stream(&mut st, i, s);
            return Ok(());
        }
        let cost = bytes.len().saturating_add(ITEM_OVERHEAD_BYTES);
        // 満杯で待つときだけ整理券を取る。先に待つ追記が居る間は、入る大きさでも後ろに並ぶ（FIFO。待つ断片は列が
        // 空くまでに必ず入る。他のストリームの小さい断片に追い越され続けない）。
        let mut ticket: Option<u64> = None;
        // 待ちの期限は整理券を取る時点で 1 回だけ決め、進みでは測り直さない（1 回の追記の待ちを [`STALL_TIMEOUT`] で
        // 有界にする。片方の出力先の待ちで `TeeLogSink` の他方と捕捉を長く止めない）。
        let mut until: Option<Instant> = None;
        loop {
            if let Some(code) = st.failed {
                return Err(failed_error(code));
            }
            if st.closed {
                // 待つ間の締め切りで行が閉じられていれば、その状態から捨てる（締め切りが数え済みの行を二重に数えない）。
                let s = stream_state(&st, i, starts_line);
                return Err(self.reject_closed(&mut st, i, s, end, at, stream));
            }
            let now = Instant::now();
            // 期限は受理の直前にも確かめる（起きた時点で期限を過ぎていれば、入る大きさでも捨てる）。
            let expired = until.is_some_and(|u| now >= u);
            let head = ticket.unwrap_or(st.next_ticket) == st.serving;
            let fits =
                st.queue.is_empty() || st.queued_bytes.saturating_add(cost) <= QUEUE_LIMIT_BYTES;
            if head && fits && !expired {
                if ticket.is_some() {
                    advance_serving(&mut st);
                    self.shared.progress.notify_all();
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
                        at,
                    }),
                );
                self.ensure_running(&mut st);
                self.shared.work.notify_one();
                return match st.failed {
                    Some(code) => Err(failed_error(code)),
                    None => Ok(()),
                };
            }
            if ticket.is_none() {
                ticket = Some(st.next_ticket);
                st.next_ticket = st.next_ticket.wrapping_add(1);
                until = Some(now.checked_add(self.stall).unwrap_or(now));
            }
            let stalled = st.stalled_at == Some(st.done);
            // 期限切れ・一時停止中・停止の検知済みなら、先頭でなくても待たずに捨てる（整理券は取り消して後ろを詰める）。
            if expired || st.paused || stalled {
                if !st.paused && !stalled {
                    st.stalled_at = Some(st.done);
                }
                // 破棄は理由（期限・一時停止・停止の検知）によらず `writer_stalled` でも出す（出力先ごとに最初の 1 回）。
                if !st.stall_reported {
                    st.stall_reported = true;
                    report_stall(self.destination);
                }
                if head {
                    advance_serving(&mut st);
                } else if let Some(t) = ticket {
                    st.abandoned.insert(t);
                }
                drop_part(&mut st, i, s, stream, end, at);
                self.ensure_running(&mut st);
                self.shared.work.notify_one();
                self.shared.progress.notify_all();
                return Ok(());
            }
            // 先頭なら書き手の進みで、先頭でなければ前の追記が入るか捨てられると `progress` で起こされる。
            let left = until.map_or(self.stall, |u| u.saturating_duration_since(now));
            st = self
                .shared
                .progress
                .wait_timeout(st, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// 締め切り後の追記を捨てる。行の頭なら捨てた行として数え、行の途中なら終端も積む（書き手が書き切る間なら閉じる）。
    fn reject_closed(
        &self,
        st: &mut State,
        i: usize,
        mut s: StreamState,
        end: PartEnd,
        at: SystemTime,
        stream: StreamKind,
    ) -> TraitError {
        if s.skipping {
            s.skipping = end == PartEnd::Continued;
            set_stream(st, i, s);
        } else {
            drop_part(st, i, s, stream, end, at);
            // 書き手が抜けた後でも、積んだ終端を書く（`P` だけで終わる行を残さない）。
            self.ensure_running(st);
            self.shared.work.notify_one();
        }
        TraitError::new(
            ErrorCode::FailedPrecondition,
            "log destination writer is closed",
        )
    }
}

fn failed_error(code: ErrorCode) -> TraitError {
    TraitError::new(code, "log destination writer is in failed state")
}

/// 先頭の整理券を進め、取り消し済みの整理券を飛ばす。
fn advance_serving(st: &mut State) {
    st.serving = st.serving.wrapping_add(1);
    while st.abandoned.remove(&st.serving) {
        st.serving = st.serving.wrapping_add(1);
    }
}

fn set_stream(st: &mut State, i: usize, s: StreamState) {
    if let Some(slot) = st.streams.get_mut(i) {
        *slot = s;
    }
}

/// 捕捉側のストリームの状態。行の頭なら前の行の状態を捨てる（終端の来なかった前の行は [`close_stale_line`] が閉じ済み。
/// 新しい行は頭から扱う）。
fn stream_state(st: &State, i: usize, starts_line: bool) -> StreamState {
    if starts_line {
        StreamState::default()
    } else {
        st.streams.get(i).copied().unwrap_or_default()
    }
}

/// 行の頭の断片を受ける前に、終端の来なかった前の行（読み取りエラー・drain の取り消し・restart の前の捕捉）へ
/// 内容なしの終端を積み、捨てた行として数える（CRI ログで前の行の `P` に新しい行のレコードを連結させない。CRI-2・#4946）。
fn close_stale_line(st: &mut State, i: usize, stream: StreamKind, at: SystemTime) {
    let s = st.streams.get(i).copied().unwrap_or_default();
    if s.line_open {
        // 新しい行は頭から受けるため、行の残りは読み捨てない（`Lf` を渡して読み捨ての設定を残さない）。
        drop_part(st, i, s, stream, PartEnd::Lf, at);
    }
}

/// 最終停止の締め切りで、行の途中のストリームに内容なしの終端を積み、その行を捨てた行として数える（行の残りの断片は
/// 終端まで黙って捨てる）。締め切りと同じロックの中で呼ぶ。
fn close_open_lines(st: &mut State) {
    for (i, stream) in [StreamKind::Stdout, StreamKind::Stderr]
        .into_iter()
        .enumerate()
    {
        let s = st.streams.get(i).copied().unwrap_or_default();
        if s.line_open {
            drop_part(st, i, s, stream, PartEnd::Continued, SystemTime::now());
        }
    }
}

fn push(st: &mut State, entry: Entry) {
    st.queued_bytes = st.queued_bytes.saturating_add(entry.cost());
    st.queue.push_back(entry);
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
            Entry::Part(Item {
                stream,
                bytes: Vec::new(),
                end: PartEnd::Dropped,
                starts_line: false,
                // 捨てた断片の捕捉時刻（D4。書き手の遅れを載せない）。
                at,
            }),
        );
        s.line_open = false;
    }
    s.skipping = end == PartEnd::Continued;
    set_stream(st, i, s);
}

/// 失敗状態に固定し、列を捨てる（失った行を [`lost_lines`] で数える）。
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

/// 書き手スレッドの本体。flush の印と列が空になったときに記録先を flush し、止めるよう求められて列が空なら、
/// 未 flush の分を flush してから抜ける。
fn run_writer(shared: &Shared, inner: &dyn LogSink) {
    let mut st = shared.lock();
    // ストリームごとの断片の通し番号と先頭断片（記録先へ整った `LinePart` を渡すため。抜けるときに戻す）。
    let mut lines = std::mem::take(&mut st.lines);
    loop {
        let entry = if let Some(entry) = st.queue.pop_front() {
            st.queued_bytes = st.queued_bytes.saturating_sub(entry.cost());
            entry
        } else if st.failed.is_some() {
            break;
        } else if !(st.paused || st.closed) {
            st = shared.work.wait(st).unwrap_or_else(PoisonError::into_inner);
            continue;
        } else if st.unflushed {
            Entry::Flush
        } else {
            break;
        };
        // 失敗したときに失う行があるストリーム（数え済みの合成の終端は除く）。
        let inflight = match &entry {
            Entry::Part(item) => {
                st.unflushed = true;
                st.inflight = true;
                !matches!(item.end, PartEnd::Continued | PartEnd::Dropped)
            }
            Entry::Flush => false,
        };
        let flush = match entry {
            Entry::Flush => std::mem::take(&mut st.unflushed),
            Entry::Part(_) => false,
        };
        // 列に空きができた（満杯で待つ追記を起こす。進みの印 `done` は書き終えてから増やす）。
        shared.progress.notify_all();
        drop(st);
        let mut result = match entry {
            Entry::Part(item) => write_item(inner, &mut lines, item),
            Entry::Flush if flush => inner.flush(),
            Entry::Flush => Ok(()),
        };
        st = shared.lock();
        st.inflight = false;
        let mut lost_inflight = inflight;
        if result.is_ok() && st.unflushed && st.queue.is_empty() {
            st.unflushed = false;
            // 追記は済んでいる。flush の失敗では書き終えた行を喪失と数えない（列内の flush の印と同じ。
            // flush の失敗で失う行の数え方は #4953）。
            lost_inflight = false;
            drop(st);
            result = inner.flush();
            st = shared.lock();
        }
        st.done = st.done.wrapping_add(1);
        if let Err(e) = result {
            // 報告は TeeLogSink（次の追記）と終了前の報告（`WriterReport::failed`）が行う。
            fail(&mut st, e.code(), open_lines(&lines), lost_inflight);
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
        // 記録先が拒否する入力は列へ積まずに拒否する（書き手で拒否されると出力先ごと失敗状態になる）。
        if line.contains(&b'\n') {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "log line must not contain a line feed",
            ));
        }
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
        if bytes.contains(&b'\n') {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "log line must not contain a line feed",
            ));
        }
        self.enqueue(stream, bytes, part.end, part.index == 0, part.at)
    }

    /// 書き手を待たず、flush の印を列へ積む（直前が印なら積まない。上限は無視し、印は断片 1 件ごとに高々 1 件）。
    /// 列に断片が無くても、書き手が書いている最中の断片があれば積む（その断片の後で flush する）。
    fn flush(&self) -> Result<(), TraitError> {
        let mut st = self.shared.lock();
        if let Some(code) = st.failed {
            return Err(failed_error(code));
        }
        if (st.inflight || st.queue.iter().any(|e| matches!(e, Entry::Part(_))))
            && !matches!(st.queue.back(), Some(Entry::Flush))
        {
            push(&mut st, Entry::Flush);
            self.ensure_running(&mut st);
            self.shared.work.notify_one();
        }
        match st.failed {
            Some(code) => Err(failed_error(code)),
            None => Ok(()),
        }
    }

    fn pause_writers(&self, stop: WriterStop) {
        self.request(stop);
    }

    fn quiesce_writers(&self, stop: WriterStop, deadline: Instant) -> Vec<WriterReport> {
        vec![self.stop(stop, deadline)]
    }

    fn resume_writers(&self) {
        self.resume();
    }
}

impl Drop for QueuedLogSink {
    /// 最後の参照の破棄で最終停止を求める（[`Self::close`] と同じ締め切り。待たない。一時停止中でも書き手を作り、
    /// 書き手は受理済みの列を書き切って抜け、記録先を手放す）。
    fn drop(&mut self) {
        self.request(WriterStop::Close);
    }
}

#[cfg(test)]
mod tests;

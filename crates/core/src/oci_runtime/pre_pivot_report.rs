//! pivot 前の hook（[`super::PrePivotHook`]）の成否・分類・所要時間を、init から起動元の [`OpRecorder`] へ返す pipe（REPAIR-4・GPU-2）。
//!
//! init の stderr はコンテナの出力の pipe で、計測の出口に使えない。
//!
//! - 流れ: launcher が spawn の直前に新しい pipe を作り、init の中の hook が [`PrePivotReport::record`] で 1 件 1 行を書き、
//!   launcher が spawn の戻り（成功・失敗・期限切れ）の直後に読む。pipe は launch ごとに別で、前の起動の行は混ざらない
//! - 行: `<OK か ErrorCode の名前> <所要マイクロ秒>\n`。起動元は init を信用せず、この形だけを受けて外れた行は数えて捨てる
//! - 待たない: 書く量は pipe の最小の容量（1 ページ）に収め、読む側は届いている分だけを読む（REPAIR-5）
//! - 記録の失敗は起動の成否を変えない。失った記録は [`PRE_PIVOT_REPORT_DROPPED_OP`] に残る
//! - fd: 両端とも close-on-exec で、hook の子とワークロードへ渡らない（SEC-1）

use std::io::{PipeReader, PipeWriter, Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::observability::{OpName, OpOutcome, OpRecorder};
use crate::sys;
use crate::traits::types::ErrorCode;

/// hook 1 件の成否と所要時間の op 名。失敗は内訳 `pre_pivot_hook.<ErrorCode の名前>` にも所要時間 0 で 1 件残す。
pub const PRE_PIVOT_HOOK_OP: &str = "pre_pivot_hook";
/// 読めなかった・捨てた記録の op 名（失敗として 1 件ずつ。上限超えは launch ごとに 1 件で、件数ではなく有無を示す）。
pub const PRE_PIVOT_REPORT_DROPPED_OP: &str = "pre_pivot_report_dropped";

/// 1 回の launch で受ける記録の数（gpu の hook の件数の上限 `CDI_APPLY_MAX_HOOKS` と同じ）。
const MAX_RUNS: usize = 64;
/// 1 回の launch で読むバイト数。書く側の最大（`MAX_RUNS + 1` 行）より大きく、pipe の最小の容量を超えない。
const MAX_BYTES: usize = 4096;

/// 起動元と init が共有する報告の口。hook の実装と `ProductionLauncherBuilder::pre_pivot_report` に同じものを渡す。
#[derive(Debug)]
pub struct PrePivotReport {
    recorder: Arc<OpRecorder>,
    pipe: Mutex<Option<Pipe>>,
}

#[derive(Debug)]
struct Pipe {
    reader: PipeReader,
    writer: PipeWriter,
    opened: Instant,
    written: usize,
}

impl PrePivotReport {
    /// `recorder`（起動元の記録器）へ写す報告の口を作る。pipe は launch のたびに launcher が作る。
    pub fn new(recorder: Arc<OpRecorder>) -> Self {
        let pipe = Mutex::new(None);
        Self { recorder, pipe }
    }

    /// hook 1 件の結果を起動元へ送る（成功は `error` が `None`）。
    ///
    /// [`super::PrePivotHook::run`] の中（init）から呼ぶ。launch の外で呼ぶと何もしない。待たず、失敗も返さない。
    pub fn record(&self, error: Option<ErrorCode>, latency: Duration) {
        let mut pipe = self.pipe.try_lock().ok();
        let pipe = pipe.as_mut().and_then(|p| p.as_mut());
        // 上限の次の 1 行までは書く。起動元はその行で、溢れたことを知る。
        if let Some(pipe) = pipe.filter(|p| p.written <= MAX_RUNS) {
            pipe.written += 1;
            let us = u64::try_from(latency.as_micros()).unwrap_or(u64::MAX);
            let _ = pipe.writer.write_all(encode(error, us).as_bytes());
        }
    }

    /// この launch の pipe を作る（fork の直前に launcher が呼ぶ）。前の launch の残りは閉じて捨てる。
    pub(super) fn begin(&self) {
        let ends = std::io::pipe().map_err(|_| self.dropped());
        let pipe = ends.ok().map(|(reader, writer)| Pipe {
            reader,
            writer,
            opened: Instant::now(),
            written: 0,
        });
        *self.pipe.lock().unwrap_or_else(PoisonError::into_inner) = pipe;
    }

    /// 届いている記録を記録器へ写し、pipe を閉じる（spawn の戻りの直後に launcher が呼ぶ。EOF は待たない）。
    pub(super) fn collect(&self) {
        let mut guard = self.pipe.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(mut pipe) = guard.take() else { return };
        let mut buf = [0u8; MAX_BYTES];
        // pipe の 1 回の read は、届いている分を buf の長さまで返す。
        let read = match sys::poll_readable(pipe.reader.as_fd(), 0) {
            Ok(true) => pipe.reader.read(&mut buf).ok(),
            ready => ready.ok().map(|_| 0),
        };
        let Some(bytes) = read.and_then(|n| buf.get(..n)) else {
            return self.dropped();
        };
        let elapsed = pipe.opened.elapsed();
        for (i, line) in bytes.split_inclusive(|b| *b == b'\n').enumerate() {
            match decode(line, elapsed) {
                Some((error, latency)) if i < MAX_RUNS => self.observed(error, latency),
                _ => self.dropped(),
            }
        }
    }

    fn observed(&self, error: Option<ErrorCode>, latency: Duration) {
        let Some(code) = error else {
            return self.add(PRE_PIVOT_HOOK_OP, OpOutcome::Success, latency);
        };
        self.add(PRE_PIVOT_HOOK_OP, OpOutcome::Failure, latency);
        let detail = format!("{PRE_PIVOT_HOOK_OP}.{}", code.as_str());
        self.add(&detail, OpOutcome::Failure, Duration::ZERO);
    }

    fn dropped(&self) {
        let (op, outcome) = (PRE_PIVOT_REPORT_DROPPED_OP, OpOutcome::Failure);
        self.add(op, outcome, Duration::ZERO);
    }

    /// 記録器が受けない分は、記録器の `dropped_records` に残る。
    fn add(&self, op: &str, outcome: OpOutcome, latency: Duration) {
        if let Ok(name) = OpName::new(op) {
            let _ = self.recorder.record(&name, outcome, latency);
        }
    }
}

fn encode(error: Option<ErrorCode>, us: u64) -> String {
    format!("{} {us}\n", error.as_ref().map_or("OK", ErrorCode::as_str))
}

/// 1 行を読む。[`encode`] が作る形と 1 バイトでも違う行と、launch の経過 `elapsed` より長い所要時間は受けない。
fn decode(line: &[u8], elapsed: Duration) -> Option<(Option<ErrorCode>, Duration)> {
    let line = std::str::from_utf8(line).ok()?;
    let (token, us) = line.strip_suffix('\n')?.split_once(' ')?;
    let error = match token {
        "OK" => None,
        name => Some(ErrorCode::from_name(name)?),
    };
    let us = us.parse().ok()?;
    let latency = Duration::from_micros(us);
    (encode(error, us) == line && latency <= elapsed).then_some((error, latency))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> (Arc<OpRecorder>, PrePivotReport) {
        let recorder = Arc::new(OpRecorder::new());
        (Arc::clone(&recorder), PrePivotReport::new(recorder))
    }

    /// 記録器の中身（op 名・成功・失敗）。名前の昇順。
    fn counts(recorder: &OpRecorder) -> Vec<(String, u64, u64)> {
        let ops = recorder.snapshot();
        ops.iter()
            .map(|s| (s.name().to_string(), s.success(), s.failure()))
            .collect()
    }

    /// REPAIR-4・#5573: 成功・失敗の分類・所要時間が届き、launch の外の記録と、前の launch の読み残しは混ざらない。
    #[test]
    fn repair4_5573_runs_reach_the_recorder_per_launch() {
        let (recorder, report) = report();
        report.record(None, Duration::ZERO);
        report.collect();
        report.begin();
        report.record(Some(ErrorCode::Internal), Duration::ZERO);
        report.begin();
        std::thread::sleep(Duration::from_millis(2));
        report.record(None, Duration::from_micros(1500));
        report.record(Some(ErrorCode::Timeout), Duration::from_micros(700));
        report.collect();
        report.collect();
        let timeout = ("pre_pivot_hook.TIMEOUT".into(), 0, 1);
        assert_eq!(
            counts(&recorder),
            [("pre_pivot_hook".into(), 1, 1), timeout]
        );
        let snapshot = recorder.snapshot();
        let latency = snapshot[0].latency().expect("latency");
        assert_eq!(latency.min(), Duration::from_micros(700));
        assert_eq!(latency.max(), Duration::from_micros(1500));
    }

    /// REPAIR-5・#5573: 上限を超えた記録は待たずに捨て、捨てたことが 1 件残る。最長の行でも pipe の最小の容量に収まる。
    #[test]
    fn repair5_5573_overflow_is_dropped_and_visible() {
        let (recorder, report) = report();
        report.begin();
        for _ in 0..MAX_RUNS * 100 {
            report.record(None, Duration::ZERO);
        }
        report.collect();
        let dropped = ("pre_pivot_report_dropped".into(), 0, 1);
        assert_eq!(
            counts(&recorder),
            [("pre_pivot_hook".into(), 64, 0), dropped]
        );
        let longest = ErrorCode::ALL.map(|c| encode(Some(c), u64::MAX).len());
        let longest = longest.into_iter().max().expect("codes");
        assert!(longest * (MAX_RUNS + 1) < MAX_BYTES, "{longest}");
    }

    /// SEC-4・#5573: init からの行は、固定の語彙と数値の形に完全一致するものだけを受け、ほかは 1 行ずつ数えて捨てる。
    #[test]
    fn sec4_5573_malformed_lines_are_counted_not_recorded() {
        // 末尾の 2 つは、launch の経過より長い所要時間と、改行の無い行。
        let malformed = "\n|OK\n|OK \n|OK +1\n|OK 01\n|OK -1\n|OK 1 \n|OK  1\n|ok 1\n|/secret/path 1\n|\
                         UNKNOWN_CODE 1\n|OK 18446744073709551616\n|OK 18446744073709551615\n|OK 1";
        for bad in malformed.split('|') {
            let (recorder, report) = report();
            report.begin();
            if let Some(pipe) = report.pipe.lock().expect("lock").as_mut() {
                write!(pipe.writer, "OK 0\n{bad}").expect("write");
            }
            report.collect();
            let dropped = ("pre_pivot_report_dropped".into(), 0, 1);
            let expected = [("pre_pivot_hook".into(), 1, 0), dropped];
            assert_eq!(counts(&recorder), expected, "{bad:?}");
        }
    }

    /// SEC-1・#5573: pipe の両端は close-on-exec（hook の子とワークロードへ渡らない）。
    #[test]
    fn sec1_5573_both_ends_are_close_on_exec() {
        use std::os::fd::AsRawFd as _;
        let (_recorder, report) = report();
        report.begin();
        let guard = report.pipe.lock().expect("lock");
        let pipe = guard.as_ref().expect("open pipe");
        for fd in [pipe.reader.as_raw_fd(), pipe.writer.as_raw_fd()] {
            let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).expect("fdinfo");
            let flags = info.lines().find(|l| l.starts_with("flags:"));
            // 8 進の `O_CLOEXEC` は 02000000。
            let digit = flags.and_then(|l| l.chars().rev().nth(6));
            assert!(digit.is_some_and(|d| "2367".contains(d)), "{fd}: {flags:?}");
        }
    }
}

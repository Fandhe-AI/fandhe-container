//! ExecSync の純部品（出力の上限つきの収集・timeout の正規化・期限の定数。CRI-2・CRI-6・SEC-1・REPAIR-5）。
//!
//! 実行の本体は [`run_exec_sync`]。RPC（`exec_sync`）の入口は `CriRuntimeService::with_exec_sync` で注入した起動役を使う。
//! 方式と値の根拠は `docs/design/cri-streaming-server.md` の「ExecSync（#4137）」。
//! argv の検査は Exec と共有の [`super::validate_exec_command`] を使う。

use std::future::poll_fn;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, ReadBuf};

use tonic::Code;

use super::exec::{ExecLaunch, ExecStreamLauncher};
use crate::error::{CriError, CriErrorCode};
use crate::instrument::{CriOpKind, CriOpRecorder, CriOpSample};

/// stdout・stderr それぞれの収集の上限（2 MiB − 4 KiB）。
///
/// 2 本の合計に protobuf の枠を足しても、応答の符号化の上限（4 MiB）に収まる値。
pub const MAX_EXEC_SYNC_OUTPUT_BYTES: usize = 2 * 1024 * 1024 - 4 * 1024;

/// コマンドの期限の上限。要求の 0 と 541 秒以上はこの値に置き換える。
///
/// 起動前の状態読み取り（1 秒）+ [`EXEC_SYNC_LAUNCH_TIMEOUT`] + 本値 + [`EXEC_SYNC_DRAIN_TIMEOUT`] が
/// plugin-cri の gRPC の要求の期限（600 秒）より短くなるように選ぶ。
pub const MAX_EXEC_SYNC_TIMEOUT: Duration = Duration::from_secs(540);

/// helper の起動（`Started` まで）の期限。Exec の `launch_timeout` の既定と同じ。
pub const EXEC_SYNC_LAUNCH_TIMEOUT: Duration = Duration::from_secs(30);

/// コマンドの終了後に残りの出力を読む期限。Exec の `drain_timeout` の既定と同じ。
pub const EXEC_SYNC_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// `ExecSyncRequest.timeout`（秒）をコマンドの期限に直す。
///
/// - 戻り値: 1〜540 はその秒数、0 と 541 以上は [`MAX_EXEC_SYNC_TIMEOUT`]（CRI の 0 = 無期限は採らない）
/// - エラー: 負は `INVALID_ARGUMENT`（固定文）
pub fn normalize_exec_sync_timeout(timeout_secs: i64) -> Result<Duration, CriError> {
    let secs = u64::try_from(timeout_secs)
        .map_err(|_| CriError::invalid_argument("timeout must not be negative"))?;
    if secs == 0 {
        return Ok(MAX_EXEC_SYNC_TIMEOUT);
    }
    Ok(Duration::from_secs(secs).min(MAX_EXEC_SYNC_TIMEOUT))
}

/// 1 本の出力（stdout か stderr）を [`MAX_EXEC_SYNC_OUTPUT_BYTES`] まで集める。
///
/// 上限を超えた分は捨て、エラーにしない。呼び出し側は EOF まで読み続ける
/// （読むのをやめるとコマンドが書き込みで止まるため）。2 本で上限を共有しない。
#[derive(Debug, Default)]
pub struct BoundedOutput {
    buf: Vec<u8>,
    truncated: bool,
}

impl BoundedOutput {
    /// 空の収集を作る。確保は書き込まれた分だけ行う。
    pub fn new() -> Self {
        Self::default()
    }

    /// 読んだ塊を足す。上限を超える部分は捨てて切り詰めの印を立てる。
    pub fn push(&mut self, chunk: &[u8]) {
        let room = MAX_EXEC_SYNC_OUTPUT_BYTES.saturating_sub(self.buf.len());
        let (kept, dropped) = chunk.split_at(chunk.len().min(room));
        self.buf.extend_from_slice(kept);
        if !dropped.is_empty() {
            self.truncated = true;
        }
    }

    /// 上限を超えて捨てた分があったか。
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// 集めた内容と切り詰めの有無を返す。
    pub fn into_parts(self) -> (Vec<u8>, bool) {
        (self.buf, self.truncated)
    }
}

/// 同時に走らせる ExecSync の上限（REPAIR-5）。1 件が helper とコマンドと最大 4 MiB の出力を持つため有界にし、
/// 超えた要求は待たずに `RESOURCE_EXHAUSTED` で断る。
pub const MAX_EXEC_SYNC_SESSIONS: usize = 16;

/// コマンドの期限切れの文（`DEADLINE_EXCEEDED`。argv・ID を含めない）。
pub const MSG_EXEC_SYNC_TIMED_OUT: &str = "exec sync timed out";

/// 起動（`Started` まで）の期限切れの文（`DEADLINE_EXCEEDED`。コマンドの期限切れと文で区別する）。
pub const MSG_EXEC_SYNC_LAUNCH_TIMED_OUT: &str = "exec sync launch timed out";

/// 起動役の返した stdio が要求（stdout・stderr だけ）と食い違ったときの文（`INTERNAL`）。
pub const MSG_EXEC_SYNC_STDIO_MISMATCH: &str = "exec sync stdio mismatch";

/// stdout・stderr の読み取りが失敗したときの文（`INTERNAL`）。
pub const MSG_EXEC_SYNC_OUTPUT_FAILED: &str = "exec sync output read failed";

/// 1 回の poll で 1 本から読む回数の上限。出し続けるコマンドでも期限と終了待ちへ戻る。
const READS_PER_POLL: usize = 16;

/// [`run_exec_sync`] の期限（REPAIR-5）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecSyncDeadlines {
    /// 起動（`Started` まで）の期限。
    pub launch: Duration,
    /// `Started` からコマンドの終了までの期限（[`normalize_exec_sync_timeout`] の値）。
    pub command: Duration,
    /// 終了の後に残りの出力を読む期限。
    pub drain: Duration,
}

impl ExecSyncDeadlines {
    /// コマンドの期限だけを指定し、起動と流し切りは既定の定数にする。
    pub fn new(command: Duration) -> Self {
        Self {
            launch: EXEC_SYNC_LAUNCH_TIMEOUT,
            command,
            drain: EXEC_SYNC_DRAIN_TIMEOUT,
        }
    }
}

/// [`run_exec_sync`] の結果（`ExecSyncResponse` の中身と計装用の印）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecSyncOutput {
    /// stdout（上限まで）。
    pub stdout: Vec<u8>,
    /// stderr（上限まで）。
    pub stderr: Vec<u8>,
    /// 終了コード（起動役の写し方のまま）。
    pub exit_code: i32,
    /// stdout・stderr のどちらかを切り詰めた。
    pub truncated: bool,
    /// 終了の後の流し切りが期限までに終わらなかった（集めた分を返す）。
    pub drain_timed_out: bool,
}

/// 1 本の出力を上限つきで集める（EOF で `reader` を `None` にする）。
struct Collect {
    reader: Option<Box<dyn AsyncRead + Send + Unpin>>,
    out: BoundedOutput,
}

impl Collect {
    fn new(reader: Box<dyn AsyncRead + Send + Unpin>) -> Self {
        Self {
            reader: Some(reader),
            out: BoundedOutput::new(),
        }
    }

    /// EOF まで読めたら `Ready(Ok)`、読み取りの失敗は `Ready(Err)`。
    fn poll_collect(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<Result<(), CriError>> {
        for _ in 0..READS_PER_POLL {
            let Some(reader) = self.reader.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            let mut rb = ReadBuf::new(buf);
            match Pin::new(reader).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(_)) => {
                    return Poll::Ready(Err(CriError::internal(MSG_EXEC_SYNC_OUTPUT_FAILED)));
                }
                Poll::Ready(Ok(())) if rb.filled().is_empty() => self.reader = None,
                Poll::Ready(Ok(())) => self.out.push(rb.filled()),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// 2 本を読み進める。両方 EOF なら `Ready(Ok)`。
///
/// `a` が Pending でも `b` は毎回 poll する（`Poll<Result>` への `?` は `Err` だけを返し、Pending は値として通す）。
/// 片方が静かなままもう片方へ大量に出ても、読まれずにコマンドが書き込みで止まることはない。
fn poll_both(
    cx: &mut Context<'_>,
    a: &mut Collect,
    b: &mut Collect,
    buf: &mut [u8],
) -> Poll<Result<(), CriError>> {
    let ra = a.poll_collect(cx, buf)?;
    let rb = b.poll_collect(cx, buf)?;
    if ra.is_ready() && rb.is_ready() {
        Poll::Ready(Ok(()))
    } else {
        Poll::Pending
    }
}

/// Exec の起動役で 1 つのコマンドを終わりまで動かし、出力と終了コードを集める（CRI-2・CRI-6・REPAIR-5）。
///
/// - 前提: 入力・インスタンスの照合は呼び出し元が済ませる
/// - 戻り値: 終了コードと上限つきの出力。流し切りの期限切れも `Ok`（[`ExecSyncOutput::drain_timed_out`]）
/// - エラー: 期限切れは `DEADLINE_EXCEEDED`（起動とコマンドで文が違う）。起動役・終了待ちのエラーはコードと文のまま。
///   stdio の食い違い（`launch` が stdout・stderr だけを求めない、または session がそれに合わない）・読み取りの
///   失敗は `INTERNAL`。前者の要求側は起動役を呼ぶ前に断る。文は固定で argv・ID・出力を含めない
/// - 期限切れ・取り消しでは [`super::exec::ExecSession`] を drop し、起動役の契約で helper とコマンドを止める
pub async fn run_exec_sync(
    launcher: &dyn ExecStreamLauncher,
    launch: ExecLaunch,
    deadlines: ExecSyncDeadlines,
) -> Result<ExecSyncOutput, CriError> {
    if launch.tty || launch.stdin || !launch.stdout || !launch.stderr {
        return Err(CriError::internal(MSG_EXEC_SYNC_STDIO_MISMATCH));
    }
    let session = tokio::time::timeout(deadlines.launch, launcher.launch(launch))
        .await
        .map_err(|_| CriError::timeout(MSG_EXEC_SYNC_LAUNCH_TIMED_OUT))??;
    let (Some(stdout), Some(stderr), None) = (session.stdout, session.stderr, session.stdin) else {
        return Err(CriError::internal(MSG_EXEC_SYNC_STDIO_MISMATCH));
    };
    let mut exit = session.exit;
    let mut out = Collect::new(stdout);
    let mut err = Collect::new(stderr);
    let mut buf = vec![0u8; 64 * 1024];
    // 読まないと helper との socketpair が詰まりコマンドが書き込みで止まるため、終了待ちと並行して読む。
    let exit_code = tokio::time::timeout(
        deadlines.command,
        poll_fn(|cx| {
            if let Poll::Ready(Err(e)) = poll_both(cx, &mut out, &mut err, &mut buf) {
                return Poll::Ready(Err(e));
            }
            exit.as_mut().poll(cx)
        }),
    )
    .await
    .map_err(|_| CriError::timeout(MSG_EXEC_SYNC_TIMED_OUT))??;
    let drain_timed_out = tokio::time::timeout(
        deadlines.drain,
        poll_fn(|cx| poll_both(cx, &mut out, &mut err, &mut buf)),
    )
    .await
    .map_or(Ok(true), |r| r.map(|()| false))?;
    let (stdout, out_truncated) = out.out.into_parts();
    let (stderr, err_truncated) = err.out.into_parts();
    Ok(ExecSyncOutput {
        stdout,
        stderr,
        exit_code,
        truncated: out_truncated || err_truncated,
        drain_timed_out,
    })
}

/// [`run_exec_sync`] の結果のうち別の行で数える事象を記録する（CRI-6・REPAIR-4）。
///
/// - コマンドの期限切れ（文 [`MSG_EXEC_SYNC_TIMED_OUT`]）: `cri.exec_sync.timeout` を `DEADLINE_EXCEEDED` で 1 件
/// - 切り詰め・流し切りの期限切れ: 応答は `OK` なので、それぞれの行を `OK` で 1 件
/// - 出力・argv・ID は渡さない。RPC 全体の成否（`cri.exec_sync`）は呼び出し元の `CriOpTimer` が記録する
pub fn record_exec_sync_events(
    recorder: &dyn CriOpRecorder,
    result: &Result<ExecSyncOutput, CriError>,
    latency: Duration,
) {
    let events = match result {
        Err(e) => [(
            e.code() == CriErrorCode::Timeout && e.message() == MSG_EXEC_SYNC_TIMED_OUT,
            CriOpKind::ExecSyncTimeout,
            Code::DeadlineExceeded,
        )]
        .to_vec(),
        Ok(out) => vec![
            (out.truncated, CriOpKind::ExecSyncOutputTruncated, Code::Ok),
            (
                out.drain_timed_out,
                CriOpKind::ExecSyncDrainTimeout,
                Code::Ok,
            ),
        ],
    };
    for (hit, kind, code) in events {
        if hit {
            recorder.record_cri_op(&CriOpSample::new(kind, code, latency));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::CriErrorCode;
    use crate::streaming::exec::{ExecSession, ExecStreamConfig};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const MAX: usize = MAX_EXEC_SYNC_OUTPUT_BYTES;

    /// CRI-6・SEC-1・#5360: 上限の値は 2 MiB − 4 KiB。
    #[test]
    fn cri6_5360_output_limit_value() {
        assert_eq!(MAX_EXEC_SYNC_OUTPUT_BYTES, 2_093_056);
    }

    /// CRI-6・SEC-1・#5360: 空の出力は空で、切り詰めなし。
    #[test]
    fn cri6_5360_empty_output() {
        let mut out = BoundedOutput::new();
        out.push(&[]);
        assert!(!out.truncated());
        assert_eq!(out.into_parts(), (Vec::new(), false));
    }

    /// CRI-6・SEC-1・#5360: 上限ちょうどは全部残り、切り詰めなし（塊の境目に依らない）。
    #[test]
    fn cri6_5360_exactly_at_limit_is_kept() {
        let mut out = BoundedOutput::new();
        out.push(&vec![b'a'; MAX - 1]);
        out.push(b"b");
        let (buf, truncated) = out.into_parts();
        assert!(!truncated);
        assert_eq!(buf.len(), MAX);
        assert_eq!(buf.last(), Some(&b'b'));
    }

    /// CRI-6・SEC-1・#5360: 1 バイト超は先頭の上限分を残して切り詰め、その後の塊も捨て続ける。
    #[test]
    fn cri6_5360_one_byte_over_is_truncated() {
        let mut out = BoundedOutput::new();
        out.push(&vec![b'a'; MAX - 2]);
        out.push(b"bcd");
        assert!(out.truncated());
        out.push(b"later");
        let (buf, truncated) = out.into_parts();
        assert!(truncated);
        assert_eq!(buf.len(), MAX);
        assert_eq!(&buf[MAX - 3..], b"abc");
    }

    /// CRI-6・SEC-1・#5360: 2 本は上限を共有せず、片方だけの超過はもう片方に影響しない。
    #[test]
    fn cri6_5360_streams_are_bounded_independently() {
        let mut stdout = BoundedOutput::new();
        let mut stderr = BoundedOutput::new();
        stdout.push(&vec![b'o'; MAX + 1]);
        stderr.push(b"err");
        let (o, o_trunc) = stdout.into_parts();
        let (e, e_trunc) = stderr.into_parts();
        assert_eq!((o.len(), o_trunc), (MAX, true));
        assert_eq!((e, e_trunc), (b"err".to_vec(), false));
    }

    /// CRI-6・REPAIR-5・#5360: timeout の正規化の境界。
    #[test]
    fn cri6_5360_timeout_normalization() {
        let e = normalize_exec_sync_timeout(-1).expect_err("negative");
        assert_eq!(e.code(), CriErrorCode::InvalidArgument);
        assert_eq!(e.message(), "timeout must not be negative");
        assert!(normalize_exec_sync_timeout(i64::MIN).is_err());
        let cases = [
            (0, 540),
            (1, 1),
            (540, 540),
            (541, 540),
            (i64::from(u32::MAX), 540),
            (i64::MAX, 540),
        ];
        for (input, want) in cases {
            assert_eq!(
                normalize_exec_sync_timeout(input).expect("ok"),
                Duration::from_secs(want),
                "input={input}"
            );
        }
    }

    /// CRI-6・REPAIR-5・#5360: 期限の定数の値と、Exec の既定との一致。
    #[test]
    fn cri6_5360_deadline_constants() {
        assert_eq!(MAX_EXEC_SYNC_TIMEOUT, Duration::from_secs(540));
        assert_eq!(EXEC_SYNC_LAUNCH_TIMEOUT, Duration::from_secs(30));
        assert_eq!(EXEC_SYNC_DRAIN_TIMEOUT, Duration::from_secs(5));
        let exec = ExecStreamConfig::default();
        assert_eq!(EXEC_SYNC_LAUNCH_TIMEOUT, exec.launch_timeout);
        assert_eq!(EXEC_SYNC_DRAIN_TIMEOUT, exec.limits.drain_timeout);
        assert_eq!(
            ExecSyncDeadlines::new(Duration::from_secs(7)),
            ExecSyncDeadlines {
                launch: Duration::from_secs(30),
                command: Duration::from_secs(7),
                drain: Duration::from_secs(5),
            }
        );
    }

    /// 試験用の読み手。`chunks` を順に返し、尽きたら `end` の動き。読んだ回数を数える。
    struct Script {
        chunks: std::collections::VecDeque<Vec<u8>>,
        end: Option<std::io::ErrorKind>,
        /// 尽きた後に Pending を返す（EOF にしない）。`release` が立てば EOF。
        pending_until: Option<Arc<AtomicBool>>,
        reads: Arc<AtomicUsize>,
    }

    impl Script {
        fn new(chunks: Vec<Vec<u8>>) -> Self {
            Self {
                chunks: chunks.into(),
                end: None,
                pending_until: None,
                reads: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl AsyncRead for Script {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if let Some(chunk) = self.chunks.pop_front() {
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            if let Some(kind) = self.end {
                return Poll::Ready(Err(std::io::Error::from(kind)));
            }
            match &self.pending_until {
                // waker は預けない（毎回 poll されることの照合）。
                Some(flag) if !flag.load(Ordering::SeqCst) => Poll::Pending,
                _ => Poll::Ready(Ok(())),
            }
        }
    }

    /// 起こされた回数を数える waker。
    struct CountWake(AtomicUsize);
    impl std::task::Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn counting_cx() -> (Arc<CountWake>, std::task::Waker) {
        let w = Arc::new(CountWake(AtomicUsize::new(0)));
        (w.clone(), std::task::Waker::from(w))
    }

    /// CRI-6・REPAIR-5・#5361: EOF で読み手を捨て、その後の poll は読まずに `Ready(Ok)`。
    #[test]
    fn cri6_5361_collect_eof_releases_reader() {
        let s = Script::new(vec![b"ab".to_vec(), b"c".to_vec()]);
        let reads = s.reads.clone();
        let mut c = Collect::new(Box::new(s));
        let (_, waker) = counting_cx();
        let mut cx = Context::from_waker(&waker);
        let mut buf = [0u8; 8];
        assert!(matches!(
            c.poll_collect(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert!(c.reader.is_none());
        assert_eq!(reads.load(Ordering::SeqCst), 3);
        assert!(matches!(
            c.poll_collect(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(reads.load(Ordering::SeqCst), 3);
        assert_eq!(c.out.into_parts(), (b"abc".to_vec(), false));
    }

    /// CRI-6・SEC-1・#5361: 読み取りの失敗は固定文の `INTERNAL`（読んだ内容を含めない）。
    #[test]
    fn sec1_5361_collect_read_error_is_internal() {
        let mut s = Script::new(vec![b"out-secret".to_vec()]);
        s.end = Some(std::io::ErrorKind::BrokenPipe);
        let mut c = Collect::new(Box::new(s));
        let (_, waker) = counting_cx();
        let mut cx = Context::from_waker(&waker);
        let mut buf = [0u8; 16];
        let Poll::Ready(Err(e)) = c.poll_collect(&mut cx, &mut buf) else {
            panic!("want Ready(Err)");
        };
        assert_eq!(e.code(), CriErrorCode::Internal);
        assert_eq!(e.message(), MSG_EXEC_SYNC_OUTPUT_FAILED);
    }

    /// REPAIR-5・#5361: 出し続ける読み手でも 1 回の poll は 16 回の読みで返り、自分を起こす。
    #[test]
    fn repair5_5361_collect_yields_after_reads_per_poll() {
        let s = Script::new(vec![b"x".to_vec(); 100]);
        let reads = s.reads.clone();
        let mut c = Collect::new(Box::new(s));
        let (wakes, waker) = counting_cx();
        let mut cx = Context::from_waker(&waker);
        let mut buf = [0u8; 8];
        assert!(c.poll_collect(&mut cx, &mut buf).is_pending());
        assert_eq!(reads.load(Ordering::SeqCst), READS_PER_POLL);
        assert_eq!(READS_PER_POLL, 16);
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
        assert_eq!(c.out.into_parts().0.len(), 16);
    }

    /// CRI-6・REPAIR-5・#5361: stdout が Pending のままでも stderr は毎回読まれ、上限を超えた分は切り詰める。
    #[test]
    fn cri6_5361_poll_both_reads_stderr_while_stdout_is_quiet() {
        let mut quiet = Script::new(vec![]);
        quiet.pending_until = Some(Arc::new(AtomicBool::new(false)));
        let quiet_reads = quiet.reads.clone();
        let loud = Script::new(vec![vec![b'e'; 64 * 1024]; 40]);
        let mut a = Collect::new(Box::new(quiet));
        let mut b = Collect::new(Box::new(loud));
        let (_, waker) = counting_cx();
        let mut cx = Context::from_waker(&waker);
        let mut buf = vec![0u8; 64 * 1024];
        let mut polls = 0;
        while b.reader.is_some() {
            assert!(poll_both(&mut cx, &mut a, &mut b, &mut buf).is_pending());
            polls += 1;
        }
        // 40 塊 + EOF = 41 回の読みを 16 回ずつ: 3 回の poll。
        assert_eq!(polls, 3);
        assert_eq!(quiet_reads.load(Ordering::SeqCst), 3);
        let (err, truncated) = b.out.into_parts();
        assert_eq!((err.len(), truncated), (MAX, true));
    }

    /// 終了が stderr の EOF を待ち、stdout は stderr の EOF の後に EOF になるコマンド。
    struct StderrFloodLauncher;
    impl ExecStreamLauncher for StderrFloodLauncher {
        fn launch(
            &self,
            _req: ExecLaunch,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<ExecSession, CriError>> + Send + '_>>
        {
            let done = Arc::new(AtomicBool::new(false));
            let mut stdout = Script::new(vec![]);
            stdout.pending_until = Some(done.clone());
            let stderr = Script::new(vec![vec![b'e'; 64 * 1024]; 40]);
            let stderr_reads = stderr.reads.clone();
            // 41 回目の読み（EOF）が済んだら終わる。
            let exit = std::future::poll_fn(move |cx| {
                if stderr_reads.load(Ordering::SeqCst) >= 41 {
                    done.store(true, Ordering::SeqCst);
                    Poll::Ready(Ok(0))
                } else {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            });
            Box::pin(async move {
                Ok(ExecSession {
                    stdin: None,
                    stdout: Some(Box::new(stdout)),
                    stderr: Some(Box::new(stderr)),
                    exit: Box::pin(exit),
                    resize: None,
                })
            })
        }
    }

    fn launch_req() -> ExecLaunch {
        ExecLaunch {
            container_id: "c".to_owned(),
            cmd: vec!["/bin/true".to_owned()],
            tty: false,
            stdin: false,
            stdout: true,
            stderr: true,
            instance: Some(1),
        }
    }

    /// CRI-6・REPAIR-5・#5361: stdout が静かなまま stderr に上限超えが出ても期限内に終わり、切り詰めを通知する。
    #[tokio::test]
    async fn cri6_5361_quiet_stdout_and_flooding_stderr_completes() {
        let out = run_exec_sync(
            &StderrFloodLauncher,
            launch_req(),
            ExecSyncDeadlines::new(Duration::from_secs(10)),
        )
        .await
        .expect("ok");
        assert_eq!(out.exit_code, 0);
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr.len(), MAX);
        assert!(out.truncated);
        assert!(!out.drain_timed_out);
    }

    /// 偽の起動役。stdout・stderr と exit を差し替える。
    struct OneShot(std::sync::Mutex<Option<ExecSession>>);
    impl ExecStreamLauncher for OneShot {
        fn launch(
            &self,
            _req: ExecLaunch,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<ExecSession, CriError>> + Send + '_>>
        {
            let s = self.0.lock().expect("lock").take().expect("once");
            Box::pin(async move { Ok(s) })
        }
    }

    fn one_shot(
        stdout: Script,
        exit: Pin<Box<dyn std::future::Future<Output = Result<i32, CriError>> + Send>>,
    ) -> OneShot {
        OneShot(std::sync::Mutex::new(Some(ExecSession {
            stdin: None,
            stdout: Some(Box::new(stdout)),
            stderr: Some(Box::new(Script::new(vec![]))),
            exit,
            resize: None,
        })))
    }

    /// CRI-6・#5361: 終了待ちのエラーはコードと文のまま返す。
    #[tokio::test]
    async fn cri6_5361_exit_error_passes_through() {
        let l = one_shot(
            Script::new(vec![]),
            Box::pin(async { Err(CriError::not_found("container not found")) }),
        );
        let e = run_exec_sync(
            &l,
            launch_req(),
            ExecSyncDeadlines::new(Duration::from_secs(5)),
        )
        .await
        .expect_err("err");
        assert_eq!(e.code(), CriErrorCode::NotFound);
        assert_eq!(e.message(), "container not found");
    }

    /// CRI-6・SEC-1・#5361: 終了の後の流し切りでの読み取りの失敗も固定文の `INTERNAL`。
    #[tokio::test]
    async fn sec1_5361_drain_read_error_is_internal() {
        // 終了で解放し、その後の読みは失敗にする。
        let released = Arc::new(AtomicBool::new(false));
        let mut failing = Script::new(vec![]);
        failing.end = Some(std::io::ErrorKind::ConnectionReset);
        let gate = released.clone();
        let l = OneShot(std::sync::Mutex::new(Some(ExecSession {
            stdin: None,
            stdout: Some(Box::new(DrainFail {
                gate,
                inner: failing,
            })),
            stderr: Some(Box::new(Script::new(vec![]))),
            exit: Box::pin(async move {
                released.store(true, Ordering::SeqCst);
                Ok(0)
            }),
            resize: None,
        })));
        let e = run_exec_sync(
            &l,
            launch_req(),
            ExecSyncDeadlines::new(Duration::from_secs(5)),
        )
        .await
        .expect_err("err");
        assert_eq!(e.code(), CriErrorCode::Internal);
        assert_eq!(e.message(), MSG_EXEC_SYNC_OUTPUT_FAILED);
    }

    /// 呼ばれた回数だけ数え、起動はしない起動役。
    struct CountingLauncher(AtomicUsize);
    impl ExecStreamLauncher for CountingLauncher {
        fn launch(
            &self,
            _req: ExecLaunch,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<ExecSession, CriError>> + Send + '_>>
        {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err(CriError::internal("launched")) })
        }
    }

    /// CRI-6・REPAIR-5・#5393: stdout・stderr だけを求めない要求は、起動役を呼ばずに固定文の `INTERNAL` で断る。
    #[tokio::test]
    async fn cri6_5393_stdio_mismatch_is_rejected_before_launch() {
        let cases: [fn(&mut ExecLaunch); 4] = [
            |l| l.tty = true,
            |l| l.stdin = true,
            |l| l.stdout = false,
            |l| l.stderr = false,
        ];
        for set in cases {
            let launcher = CountingLauncher(AtomicUsize::new(0));
            let mut req = launch_req();
            set(&mut req);
            let e = run_exec_sync(
                &launcher,
                req,
                ExecSyncDeadlines::new(Duration::from_secs(5)),
            )
            .await
            .expect_err("err");
            assert_eq!(e.code(), CriErrorCode::Internal);
            assert_eq!(e.message(), MSG_EXEC_SYNC_STDIO_MISMATCH);
            assert_eq!(launcher.0.load(Ordering::SeqCst), 0);
        }
        // 対照: 正しい要求なら起動役を 1 回呼ぶ。
        let launcher = CountingLauncher(AtomicUsize::new(0));
        let e = run_exec_sync(
            &launcher,
            launch_req(),
            ExecSyncDeadlines::new(Duration::from_secs(5)),
        )
        .await
        .expect_err("err");
        assert_eq!(e.message(), "launched");
        assert_eq!(launcher.0.load(Ordering::SeqCst), 1);
    }

    /// `gate` が立つまで Pending、立った後は `inner` に任せる読み手。
    struct DrainFail {
        gate: Arc<AtomicBool>,
        inner: Script,
    }
    impl AsyncRead for DrainFail {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if !self.gate.load(Ordering::SeqCst) {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    /// 偽の起動役で 1 回動かし、別の行で数えた事象を (操作名, コード) で返す。
    async fn recorded_events(
        launcher: &dyn ExecStreamLauncher,
        deadlines: ExecSyncDeadlines,
    ) -> Vec<(&'static str, Code)> {
        let rec = crate::instrument::testing::Collect::default();
        let result = run_exec_sync(launcher, launch_req(), deadlines).await;
        record_exec_sync_events(&rec, &result, Duration::from_millis(1));
        rec.outcomes()
            .into_iter()
            .map(|(kind, _, code)| (kind.as_str(), code))
            .collect()
    }

    fn short(command_ms: u64, drain_ms: u64) -> ExecSyncDeadlines {
        ExecSyncDeadlines {
            launch: Duration::from_secs(5),
            command: Duration::from_millis(command_ms),
            drain: Duration::from_millis(drain_ms),
        }
    }

    /// CRI-6・REPAIR-4・#5362: コマンドの期限切れ・切り詰め・流し切りの期限切れは、それぞれの行だけが 1 増える。
    #[tokio::test]
    async fn repair4_5362_exec_sync_events_are_separate_rows() {
        let hung = one_shot(Script::new(vec![]), Box::pin(std::future::pending()));
        assert_eq!(
            recorded_events(&hung, short(20, 1000)).await,
            vec![("cri.exec_sync.timeout", Code::DeadlineExceeded)]
        );
        assert_eq!(
            recorded_events(&StderrFloodLauncher, short(10_000, 1000)).await,
            vec![("cri.exec_sync.output_truncated", Code::Ok)]
        );
        let mut open = Script::new(vec![b"x".to_vec()]);
        open.pending_until = Some(Arc::new(AtomicBool::new(false)));
        let lingering = one_shot(open, Box::pin(async { Ok(0) }));
        assert_eq!(
            recorded_events(&lingering, short(10_000, 20)).await,
            vec![("cri.exec_sync.drain_timeout", Code::Ok)]
        );
        // 対照: 普通に終われば何も数えない。起動の期限切れ・他のエラーも timeout に数えない。
        let plain = one_shot(Script::new(vec![b"ok".to_vec()]), Box::pin(async { Ok(0) }));
        assert_eq!(recorded_events(&plain, short(10_000, 1000)).await, vec![]);
        let rec = crate::instrument::testing::Collect::default();
        for e in [
            CriError::timeout(MSG_EXEC_SYNC_LAUNCH_TIMED_OUT),
            CriError::internal(MSG_EXEC_SYNC_TIMED_OUT),
        ] {
            record_exec_sync_events(&rec, &Err(e), Duration::from_millis(1));
        }
        assert!(rec.outcomes().is_empty());
    }
}

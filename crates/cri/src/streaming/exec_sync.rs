//! ExecSync の純部品（出力の上限つきの収集・timeout の正規化・期限の定数。CRI-2・CRI-6・SEC-1・REPAIR-5）。
//!
//! 実行の本体は [`run_exec_sync`]。RPC（`exec_sync`）への結線は未実装で、現状は `UNIMPLEMENTED` を返す（REPAIR-3）。
//! 方式と値の根拠は `docs/design/cri-streaming-server.md` の「ExecSync（#4137）」。
//! argv の検査は Exec と共有の [`super::validate_exec_command`] を使う。

use std::future::poll_fn;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, ReadBuf};

use super::exec::{ExecLaunch, ExecStreamLauncher};
use crate::error::CriError;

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
/// - 前提: `launch` は stdout・stderr だけを求める（`tty`・`stdin` は偽）。入力・インスタンスの照合は呼び出し元が済ませる
/// - 戻り値: 終了コードと上限つきの出力。流し切りの期限切れも `Ok`（[`ExecSyncOutput::drain_timed_out`]）
/// - エラー: 期限切れは `DEADLINE_EXCEEDED`（起動とコマンドで文が違う）。起動役・終了待ちのエラーはコードと文のまま。
///   stdio の食い違い・読み取りの失敗は `INTERNAL`。文は固定で argv・ID・出力を含めない
/// - 期限切れ・取り消しでは [`super::exec::ExecSession`] を drop し、起動役の契約で helper とコマンドを止める
pub async fn run_exec_sync(
    launcher: &dyn ExecStreamLauncher,
    launch: ExecLaunch,
    deadlines: ExecSyncDeadlines,
) -> Result<ExecSyncOutput, CriError> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::CriErrorCode;
    use crate::streaming::exec::ExecStreamConfig;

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
    }
}

//! ExecSync の純部品の結合試験（CRI-6・SEC-1・REPAIR-5・#5360）。
//!
//! crate の公開 API（`streaming::exec_sync`）だけを使い、stdout・stderr の独立した上限、
//! 切り詰めの通知、`ExecSyncRequest.timeout` の正規化の境界と、偽の起動役での
//! [`run_exec_sync`] の期限・出力の収集・エラーの写し方を具体値で照合する。
//! RPC（`exec_sync`）への結線後の通し確認は含めない（#5361 の後続）。

use std::future::{Future, pending};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use fandhe_container_cri::error::{CriError, CriErrorCode};
use fandhe_container_cri::streaming::exec::{ExecLaunch, ExecSession, ExecStreamLauncher};
use fandhe_container_cri::streaming::exec_sync::{
    BoundedOutput, ExecSyncDeadlines, MAX_EXEC_SYNC_OUTPUT_BYTES, MAX_EXEC_SYNC_TIMEOUT,
    MSG_EXEC_SYNC_LAUNCH_TIMED_OUT, MSG_EXEC_SYNC_OUTPUT_FAILED, MSG_EXEC_SYNC_STDIO_MISMATCH,
    MSG_EXEC_SYNC_TIMED_OUT, normalize_exec_sync_timeout, run_exec_sync,
};
use tokio::io::{AsyncRead, ReadBuf};

const MAX: usize = MAX_EXEC_SYNC_OUTPUT_BYTES;

/// 読み取りの塊（64 KiB）に分けて足す。実際の読み取りと同じく塊の境目で上限をまたぐ。
fn push_in_chunks(out: &mut BoundedOutput, total: usize, byte: u8) {
    let chunk = vec![byte; 64 * 1024];
    let mut left = total;
    while left > 0 {
        let n = left.min(chunk.len());
        out.push(&chunk[..n]);
        left -= n;
    }
}

/// CRI-6・SEC-1・#5360: stdout だけが上限を超えたとき、stdout は先頭 2 MiB − 4 KiB で切られて
/// 通知が立ち、stderr は全部残り通知が立たない。
#[test]
fn cri6_5360_stdout_over_limit_does_not_affect_stderr() {
    let mut stdout = BoundedOutput::new();
    let mut stderr = BoundedOutput::new();
    push_in_chunks(&mut stdout, MAX + 10, b'o');
    stderr.push(b"warning: x\n");

    assert!(stdout.truncated());
    assert!(!stderr.truncated());
    let (o, o_trunc) = stdout.into_parts();
    let (e, e_trunc) = stderr.into_parts();
    assert_eq!((o.len(), o_trunc), (2_093_056, true));
    assert!(o.iter().all(|&b| b == b'o'));
    assert_eq!((e, e_trunc), (b"warning: x\n".to_vec(), false));
}

/// CRI-6・SEC-1・#5360: 2 本とも上限を超えたとき、それぞれが自分の上限まで残る（合計で共有しない）。
#[test]
fn cri6_5360_both_streams_truncated_independently() {
    let mut stdout = BoundedOutput::new();
    let mut stderr = BoundedOutput::new();
    push_in_chunks(&mut stdout, MAX + 1, b'o');
    push_in_chunks(&mut stderr, 3 * MAX, b'e');

    let (o, o_trunc) = stdout.into_parts();
    let (e, e_trunc) = stderr.into_parts();
    assert_eq!((o.len(), o_trunc), (2_093_056, true));
    assert_eq!((e.len(), e_trunc), (2_093_056, true));
    assert!(e.iter().all(|&b| b == b'e'));
}

/// CRI-6・SEC-1・#5360: 上限ちょうどは切り詰めの通知なし、1 バイト超で通知あり。
#[test]
fn cri6_5360_truncation_notice_boundary() {
    let mut at = BoundedOutput::new();
    push_in_chunks(&mut at, MAX, b'a');
    let (buf, truncated) = at.into_parts();
    assert_eq!((buf.len(), truncated), (2_093_056, false));

    let mut over = BoundedOutput::new();
    push_in_chunks(&mut over, MAX, b'a');
    over.push(b"z");
    let (buf, truncated) = over.into_parts();
    assert_eq!((buf.len(), truncated), (2_093_056, true));
    assert_eq!(buf.last(), Some(&b'a'));
}

/// CRI-6・REPAIR-5・#5360: timeout の境界（0・540・541 は 540 秒、1 は 1 秒、負は INVALID_ARGUMENT）。
#[test]
fn cri6_5360_timeout_boundaries() {
    assert_eq!(MAX_EXEC_SYNC_TIMEOUT, Duration::from_secs(540));
    for (input, want) in [(0, 540), (1, 1), (539, 539), (540, 540), (541, 540)] {
        assert_eq!(
            normalize_exec_sync_timeout(input).expect("non-negative is accepted"),
            Duration::from_secs(want),
            "input={input}"
        );
    }
    for input in [-1, i64::MIN] {
        let e = normalize_exec_sync_timeout(input).expect_err("negative is rejected");
        assert_eq!(e.code(), CriErrorCode::InvalidArgument, "input={input}");
        assert_eq!(e.message(), "timeout must not be negative", "input={input}");
    }
}

/// 偽の stdout・stderr。塊を順に返し、最後は EOF・永久に Pending・読み取り失敗のどれか。
struct FakeReader {
    chunks: Vec<Vec<u8>>,
    end: End,
    eof_flag: Option<Arc<AtomicBool>>,
}

#[derive(Clone, Copy)]
enum End {
    Eof,
    Pending,
    Error,
}

impl FakeReader {
    fn boxed(chunks: Vec<Vec<u8>>, end: End) -> Box<dyn AsyncRead + Send + Unpin> {
        Box::new(Self {
            chunks,
            end,
            eof_flag: None,
        })
    }
}

impl AsyncRead for FakeReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.chunks.is_empty() {
            let chunk = self.chunks.remove(0);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }
        match self.end {
            End::Eof => {
                if let Some(flag) = &self.eof_flag {
                    flag.store(true, Ordering::SeqCst);
                }
                Poll::Ready(Ok(()))
            }
            End::Pending => Poll::Pending,
            End::Error => Poll::Ready(Err(std::io::Error::other("boom"))),
        }
    }
}

/// drop されたら印を立てる（起動役の契約: exit の drop でプロセスを止める）。
struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

type MakeSession = Box<dyn Fn() -> Result<ExecSession, CriError> + Send + Sync>;

/// 偽の起動役。`hang` なら起動が終わらない。
struct FakeLauncher {
    make: MakeSession,
    hang: bool,
}

impl ExecStreamLauncher for FakeLauncher {
    fn launch(
        &self,
        _req: ExecLaunch,
    ) -> Pin<Box<dyn Future<Output = Result<ExecSession, CriError>> + Send + '_>> {
        if self.hang {
            return Box::pin(pending());
        }
        let result = (self.make)();
        Box::pin(async move { result })
    }
}

fn launcher(
    make: impl Fn() -> Result<ExecSession, CriError> + Send + Sync + 'static,
) -> FakeLauncher {
    FakeLauncher {
        make: Box::new(make),
        hang: false,
    }
}

fn session(
    stdout: Box<dyn AsyncRead + Send + Unpin>,
    stderr: Box<dyn AsyncRead + Send + Unpin>,
    exit: Pin<Box<dyn Future<Output = Result<i32, CriError>> + Send>>,
) -> ExecSession {
    ExecSession {
        stdin: None,
        stdout: Some(stdout),
        stderr: Some(stderr),
        exit,
        resize: None,
    }
}

const SECRET_ID: &str = "ctr-secret-5361";
const SECRET_ARG: &str = "argv-secret-5361";

fn launch_req() -> ExecLaunch {
    ExecLaunch {
        container_id: SECRET_ID.to_owned(),
        cmd: vec!["/bin/sh".to_owned(), SECRET_ARG.to_owned()],
        tty: false,
        stdin: false,
        stdout: true,
        stderr: true,
        instance: Some(1),
    }
}

fn deadlines(command_ms: u64, drain_ms: u64) -> ExecSyncDeadlines {
    ExecSyncDeadlines {
        launch: Duration::from_millis(200),
        command: Duration::from_millis(command_ms),
        drain: Duration::from_millis(drain_ms),
    }
}

/// エラー文が固定文と一致し、ID・argv・出力を含まない（SEC-1）。
fn assert_fixed(err: &CriError, code: CriErrorCode, msg: &str) {
    assert_eq!(err.code(), code);
    assert_eq!(err.message(), msg);
    for leaked in [SECRET_ID, SECRET_ARG, "out-secret"] {
        assert!(!err.message().contains(leaked), "leaked {leaked}");
    }
}

#[tokio::test]
async fn cri6_5361_normal_exit_returns_output_and_code() {
    let l = launcher(|| {
        Ok(session(
            FakeReader::boxed(vec![b"hello ".to_vec(), b"world".to_vec()], End::Eof),
            FakeReader::boxed(vec![b"warn".to_vec()], End::Eof),
            Box::pin(async { Ok(3) }),
        ))
    });
    let out = run_exec_sync(&l, launch_req(), deadlines(1_000, 1_000))
        .await
        .expect("ok");
    assert_eq!(out.stdout, b"hello world");
    assert_eq!(out.stderr, b"warn");
    assert_eq!(out.exit_code, 3);
    assert!(!out.truncated);
    assert!(!out.drain_timed_out);
}

/// 終了が stdout の EOF を待つ（読まないと終わらないコマンド）でも、並行して読むので終わる。
#[tokio::test]
async fn cri6_5361_output_is_read_while_waiting_for_exit() {
    let l = launcher(|| {
        let eof = Arc::new(AtomicBool::new(false));
        let stdout = FakeReader {
            chunks: vec![b"a".to_vec(); 100],
            end: End::Eof,
            eof_flag: Some(eof.clone()),
        };
        let exit = std::future::poll_fn(move |_| {
            if eof.load(Ordering::SeqCst) {
                Poll::Ready(Ok(0))
            } else {
                Poll::Pending
            }
        });
        Ok(session(
            Box::new(stdout),
            FakeReader::boxed(vec![], End::Eof),
            Box::pin(exit),
        ))
    });
    let out = run_exec_sync(&l, launch_req(), deadlines(5_000, 1_000))
        .await
        .expect("ok");
    assert_eq!(out.stdout, vec![b'a'; 100]);
    assert_eq!(out.exit_code, 0);
}

#[tokio::test]
async fn repair5_5361_launch_timeout_is_deadline_exceeded() {
    let l = FakeLauncher {
        make: Box::new(|| Err(CriError::internal("unused"))),
        hang: true,
    };
    let err = run_exec_sync(&l, launch_req(), deadlines(1_000, 1_000))
        .await
        .expect_err("timeout");
    assert_fixed(&err, CriErrorCode::Timeout, MSG_EXEC_SYNC_LAUNCH_TIMED_OUT);
}

/// コマンドの期限切れで exit future を drop する（起動役がプロセスを止める）。
#[tokio::test]
async fn repair5_5361_command_timeout_drops_session() {
    let dropped = Arc::new(AtomicBool::new(false));
    let flag = dropped.clone();
    let l = launcher(move || {
        let guard = DropFlag(flag.clone());
        Ok(session(
            FakeReader::boxed(vec![b"out-secret".to_vec()], End::Pending),
            FakeReader::boxed(vec![], End::Pending),
            Box::pin(async move {
                let _guard = guard;
                pending::<()>().await;
                Ok(0)
            }),
        ))
    });
    let err = run_exec_sync(&l, launch_req(), deadlines(50, 1_000))
        .await
        .expect_err("timeout");
    assert_fixed(&err, CriErrorCode::Timeout, MSG_EXEC_SYNC_TIMED_OUT);
    assert!(dropped.load(Ordering::SeqCst));
}

/// 終了の後に EOF が来なくても、流し切りの期限で集めた分を返す。
#[tokio::test]
async fn repair5_5361_drain_timeout_returns_collected_output() {
    let l = launcher(|| {
        Ok(session(
            FakeReader::boxed(vec![b"partial".to_vec()], End::Pending),
            FakeReader::boxed(vec![], End::Eof),
            Box::pin(async { Ok(0) }),
        ))
    });
    let out = run_exec_sync(&l, launch_req(), deadlines(1_000, 50))
        .await
        .expect("ok");
    assert_eq!(out.stdout, b"partial");
    assert!(out.stderr.is_empty());
    assert!(out.drain_timed_out);
}

#[tokio::test]
async fn cri6_5361_output_over_limit_is_truncated() {
    let l = launcher(|| {
        Ok(session(
            FakeReader::boxed(vec![vec![b'x'; 64 * 1024]; 48], End::Eof),
            FakeReader::boxed(vec![b"e".to_vec()], End::Eof),
            Box::pin(async { Ok(0) }),
        ))
    });
    let out = run_exec_sync(&l, launch_req(), deadlines(5_000, 5_000))
        .await
        .expect("ok");
    assert_eq!(out.stdout.len(), MAX);
    assert_eq!(out.stderr, b"e");
    assert!(out.truncated);
}

#[tokio::test]
async fn cri6_5361_launcher_error_passes_through() {
    let l = launcher(|| Err(CriError::not_found("container not found")));
    let err = run_exec_sync(&l, launch_req(), deadlines(1_000, 1_000))
        .await
        .expect_err("err");
    assert_fixed(&err, CriErrorCode::NotFound, "container not found");
}

#[tokio::test]
async fn sec1_5361_stdio_mismatch_is_internal() {
    let l = launcher(|| {
        let mut s = session(
            FakeReader::boxed(vec![], End::Eof),
            FakeReader::boxed(vec![], End::Eof),
            Box::pin(async { Ok(0) }),
        );
        s.stderr = None;
        Ok(s)
    });
    let err = run_exec_sync(&l, launch_req(), deadlines(1_000, 1_000))
        .await
        .expect_err("err");
    assert_fixed(&err, CriErrorCode::Internal, MSG_EXEC_SYNC_STDIO_MISMATCH);
}

#[tokio::test]
async fn sec1_5361_read_error_is_internal() {
    let l = launcher(|| {
        Ok(session(
            FakeReader::boxed(vec![b"out-secret".to_vec()], End::Error),
            FakeReader::boxed(vec![], End::Eof),
            Box::pin(pending()),
        ))
    });
    let err = run_exec_sync(&l, launch_req(), deadlines(1_000, 1_000))
        .await
        .expect_err("err");
    assert_fixed(&err, CriErrorCode::Internal, MSG_EXEC_SYNC_OUTPUT_FAILED);
}

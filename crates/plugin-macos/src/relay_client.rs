//! ゲスト内 CLI の中継のホスト側（1 接続 = CLI の 1 回の実行。MAC-4・CLI-1・TASK-191・#2281）。
//!
//! 相手は guest-init の `relay::Relay`。約束は docs/design/macos-shared-vm.md の「中継の約束」で、フレームは
//! `fandhe_container_guest_init::frame` を共有する（ゲスト側の約束は変えない）。
//! - 送るもの: `Args`（期限と引数）と `StdinEof` だけ。標準入力の中継は未実装（exec・attach の中継で足す。REPAIR-3）
//! - 待ち: 「ゲストへ渡す期限 + [`REPLY_MARGIN`]」を 1 つの期限にし、読み書きは毎回残り時間だけ待つ。
//!   1 バイトずつ送られても期限は延びない（REPAIR-5）
//! - 出力: stdout・stderr はそれぞれ [`MAX_OUTPUT`] まで。超えたら読むのをやめて `OutputTooLarge`
//!   （途中までは返さない。逐次に渡す口は logs・exec・attach を中継に足すときに入れる。#5305）
//! - 結果: `Exit` は [`RelayOutput`]、それ以外は [`RelayError`]（`code()` は記録用の固定語彙。REPAIR-4）
//! - 計装: 本モジュールは記録しない。[`run`] はすべての終了経路で結果と経過時間を持つ [`RelayRun`] を返し、
//!   記録は配線する呼び出し元（adapter の op sink など）が行う（REPAIR-4）
//! - 入力の上限: 引数の件数（`MAX_ARGS`）と符号化後の長さ（`MAX_PAYLOAD`）は借用のまま checked 演算で
//!   確かめ、通ってから複製する（無制限確保の防止）

use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use fandhe_container_guest_init::frame::{
    self, Frame, MAX_ARGS, MAX_DEADLINE_MS, MAX_PAYLOAD, ReadError,
};
pub use fandhe_container_guest_init::frame::{ExitStatus, RejectReason};

/// stdout・stderr それぞれの受け取りの上限（1 MiB。無制限確保の防止）。
pub const MAX_OUTPUT: usize = 1 << 20;
/// ゲストの期限の後に最後のフレームを待つ余裕。ゲストの書きかけの完了（0.5 秒）・入出力の停止の確認（1 秒）・
/// `Reject` の書き込み（1 秒）の和に 0.5 秒を足した値。
pub const REPLY_MARGIN: Duration = Duration::from_secs(3);

/// CLI が終わったときの結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayOutput {
    /// CLI の終了状態。
    pub status: ExitStatus,
    /// 標準出力（[`MAX_OUTPUT`] まで）。
    pub stdout: Vec<u8>,
    /// 標準エラー出力（[`MAX_OUTPUT`] まで）。
    pub stderr: Vec<u8>,
}

/// 中継の失敗。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelayError {
    /// 期限が 1 ミリ秒〜24 時間の外、または引数が契約外（件数・長さ・NUL）。何も送っていない。
    InvalidRequest,
    /// ゲストが中継を断った（ゲストの理由）。
    Rejected(RejectReason),
    /// ホスト側の期限内に最後のフレームが届かなかった。
    Timeout,
    /// 最後のフレームの前に接続が閉じた。
    Closed,
    /// ゲストのフレームが壊れている、またはゲストから届くはずのない種別だった。
    Protocol(RejectReason),
    /// stdout・stderr のどちらかが [`MAX_OUTPUT`] を超えた。
    OutputTooLarge,
    /// 読み書きの失敗（期限切れ以外）。
    Io(ErrorKind),
}

impl RelayError {
    /// 記録に使う固定の語彙（`Rejected`・`Protocol` の理由の詳細は中身の `RejectReason::as_str`）。
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid-request",
            Self::Rejected(RejectReason::Spawn) => "rejected-spawn",
            Self::Rejected(RejectReason::Timeout) => "rejected-timeout",
            Self::Rejected(_) => "rejected-frame",
            Self::Timeout => "timeout",
            Self::Closed => "closed",
            Self::Protocol(_) => "protocol",
            Self::OutputTooLarge => "output-too-large",
            Self::Io(_) => "io",
        }
    }
}

/// 1 回の中継の記録（REPAIR-4）。成功・失敗のどの経路でも [`run`] がこれを返す。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayRun {
    /// 中継の結果。記録には `RelayError::code` を使う。
    pub result: Result<RelayOutput, RelayError>,
    /// [`run`] の呼び出しから戻るまでの経過時間。
    pub elapsed: Duration,
    /// `StdinEof` を書けなかったときの種別。ゲストは `Args` だけで断って閉じることがあるため、
    /// 書けなくても返答を読みに行く。失敗そのものは `result` に載らないのでここに残す。
    pub stdin_eof_error: Option<ErrorKind>,
}

/// 1 回の中継を行う。`conn` は接続済みの blocking のストリーム（本番は vsock の fd を包んだもの）。
/// - `deadline`: ゲストへ渡す期限（1 ミリ秒〜24 時間）。ホストは `deadline` + [`REPLY_MARGIN`] まで待つ
/// - `argv`: CLI の引数（`argv[0]` を含めない）。シェルを経由しない
/// - 前提: 呼び出し後の `conn` は読み書きの途中で止まり得るため再利用しない（1 接続 = 1 回）
pub fn run(conn: &UnixStream, deadline: Duration, argv: &[&[u8]]) -> RelayRun {
    run_with_margin(conn, deadline, REPLY_MARGIN, argv)
}

fn run_with_margin(
    conn: &UnixStream,
    deadline: Duration,
    margin: Duration,
    argv: &[&[u8]],
) -> RelayRun {
    let t0 = Instant::now();
    let mut stdin_eof_error = None;
    let result = relay(conn, t0, deadline, margin, argv, &mut stdin_eof_error);
    RelayRun {
        result,
        elapsed: t0.elapsed(),
        stdin_eof_error,
    }
}

/// `Args` の契約（件数・符号化後の長さ・NUL）を借用のまま確かめる。符号化の形は `frame` の
/// `Args`（`deadline_ms: u32` の後に要素ごとに `len: u32 | バイト列`）。
fn check_argv(argv: &[&[u8]]) -> Result<(), RelayError> {
    if argv.len() > MAX_ARGS {
        return Err(RelayError::InvalidRequest);
    }
    let max = usize::try_from(MAX_PAYLOAD).map_err(|_| RelayError::InvalidRequest)?;
    let mut total = 4usize;
    for a in argv {
        total = total
            .checked_add(4)
            .and_then(|t| t.checked_add(a.len()))
            .filter(|t| *t <= max)
            .ok_or(RelayError::InvalidRequest)?;
        if a.contains(&0) {
            return Err(RelayError::InvalidRequest);
        }
    }
    Ok(())
}

fn relay(
    conn: &UnixStream,
    t0: Instant,
    deadline: Duration,
    margin: Duration,
    argv: &[&[u8]],
    stdin_eof_error: &mut Option<ErrorKind>,
) -> Result<RelayOutput, RelayError> {
    let deadline_ms = u32::try_from(deadline.as_millis())
        .ok()
        .filter(|ms| (1..=MAX_DEADLINE_MS).contains(ms))
        .ok_or(RelayError::InvalidRequest)?;
    let end = deadline
        .checked_add(margin)
        .and_then(|d| t0.checked_add(d))
        .ok_or(RelayError::InvalidRequest)?;
    check_argv(argv)?;
    let args = Frame::Args {
        deadline_ms,
        argv: argv.iter().map(|a| a.to_vec()).collect(),
    };
    let mut io = Bounded { conn, end };
    frame::write_frame(&mut io, &args).map_err(|e| match e.kind() {
        ErrorKind::InvalidInput => RelayError::InvalidRequest,
        k => io_error(k),
    })?;
    // ゲストは `Args` だけで断って閉じることがある（`Reject(Spawn)` など）。書けなくても返答を読みに行き、
    // 返答が無ければ読みの側で `Closed`・`Timeout` になる。失敗の種別は `RelayRun` に残す。
    if let Err(e) = frame::write_frame(&mut io, &Frame::StdinEof) {
        *stdin_eof_error = Some(e.kind());
    }
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    loop {
        match frame::read_frame(&mut io) {
            Ok(Frame::Stdout(b)) => append(&mut stdout, &b)?,
            Ok(Frame::Stderr(b)) => append(&mut stderr, &b)?,
            Ok(Frame::Exit(status)) => {
                return Ok(RelayOutput {
                    status,
                    stdout,
                    stderr,
                });
            }
            Ok(Frame::Reject(r)) => return Err(RelayError::Rejected(r)),
            Ok(Frame::Args { .. } | Frame::Stdin(_) | Frame::StdinEof) => {
                return Err(RelayError::Protocol(RejectReason::Unexpected));
            }
            Err(ReadError::Closed) => return Err(RelayError::Closed),
            Err(ReadError::Invalid(r)) => return Err(RelayError::Protocol(r)),
            Err(ReadError::Io(e)) => return Err(io_error(e.kind())),
        }
    }
}

fn io_error(kind: ErrorKind) -> RelayError {
    match kind {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => RelayError::Timeout,
        k => RelayError::Io(k),
    }
}

fn append(buf: &mut Vec<u8>, chunk: &[u8]) -> Result<(), RelayError> {
    if buf.len().saturating_add(chunk.len()) > MAX_OUTPUT {
        return Err(RelayError::OutputTooLarge);
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

/// 残り時間に足す切り上げ分。socket のタイムアウトは 1µs 未満を切り捨てるため、足さないと期限より前に
/// 切れ得る（REPAIR-5）。
const ROUND_UP: Duration = Duration::from_micros(1);

/// 読み書きのたびに残り時間をタイムアウトに設定するストリーム。
/// 期限を過ぎていれば読み書きせずに `TimedOut`。期限より前には期限切れを返さない。
struct Bounded<'a> {
    conn: &'a UnixStream,
    end: Instant,
}

impl Bounded<'_> {
    fn left(&self) -> io::Result<Duration> {
        self.end
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .map(|d| d.saturating_add(ROUND_UP))
            .ok_or_else(|| io::Error::from(ErrorKind::TimedOut))
    }
}

/// macOS は相手が閉じた socket への setsockopt を `EINVAL` で断る。そのときの読み書きは待たずに戻るため、
/// `InvalidInput` だけは無視して続ける。
fn set_timeout(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e) if e.kind() == ErrorKind::InvalidInput => Ok(()),
        r => r,
    }
}

impl Read for Bounded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        set_timeout(self.conn.set_read_timeout(Some(self.left()?)))?;
        (&mut &*self.conn).read(buf)
    }
}

impl Write for Bounded<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        set_timeout(self.conn.set_write_timeout(Some(self.left()?)))?;
        (&mut &*self.conn).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    const ECHO: &[&[u8]] = &[b"state", b"c1"];

    /// 偽のゲスト: `Args` と `StdinEof` を受けたことを確かめてから `reply` を書く。
    fn guest(
        reply: impl FnOnce(&mut UnixStream) + Send + 'static,
    ) -> (UnixStream, thread::JoinHandle<Frame>) {
        let (host, mut g) = UnixStream::pair().unwrap();
        let h = thread::spawn(move || {
            g.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let args = frame::read_frame(&mut g).unwrap();
            assert_eq!(frame::read_frame(&mut g).unwrap(), Frame::StdinEof);
            reply(&mut g);
            args
        });
        (host, h)
    }

    fn send(g: &mut UnixStream, f: Frame) {
        frame::write_frame(g, &f).unwrap();
    }

    /// MAC-4・CLI-1: 引数と期限を送り、出力を種別ごとに集めて終了コードを返す。
    #[test]
    fn mac4_2281_exit_collects_output_and_sends_args() {
        let (host, h) = guest(|g| {
            send(g, Frame::Stdout(b"run".to_vec()));
            send(g, Frame::Stderr(b"warn".to_vec()));
            send(g, Frame::Stdout(b"ning".to_vec()));
            send(g, Frame::Exit(ExitStatus::Code(3)));
        });
        let got = run(&host, Duration::from_millis(1500), ECHO)
            .result
            .unwrap();
        assert_eq!(
            got,
            RelayOutput {
                status: ExitStatus::Code(3),
                stdout: b"running".to_vec(),
                stderr: b"warn".to_vec(),
            }
        );
        assert_eq!(
            h.join().unwrap(),
            Frame::Args {
                deadline_ms: 1500,
                argv: vec![b"state".to_vec(), b"c1".to_vec()],
            }
        );
    }

    /// MAC-4: ゲストの `Reject` はその理由のまま返す。
    #[test]
    fn mac4_2281_reject_keeps_guest_reason() {
        let (host, h) = guest(|g| send(g, Frame::Reject(RejectReason::Spawn)));
        let e = run(&host, Duration::from_secs(1), ECHO).result.unwrap_err();
        assert_eq!(e, RelayError::Rejected(RejectReason::Spawn));
        assert_eq!(e.code(), "rejected-spawn");
        h.join().unwrap();
    }

    /// MAC-4: 最後のフレームの前の切断は `Closed`。
    #[test]
    fn mac4_2281_close_before_final_frame_is_closed() {
        let (host, h) = guest(|g| send(g, Frame::Stdout(b"x".to_vec())));
        assert_eq!(
            run(&host, Duration::from_secs(1), ECHO).result,
            Err(RelayError::Closed)
        );
        h.join().unwrap();
    }

    /// MAC-4・REPAIR-2: ゲストから届くはずのない種別・壊れたフレームは `Protocol`。
    #[test]
    fn mac4_2281_wrong_direction_and_corrupt_frames_are_protocol_errors() {
        let (host, h) = guest(|g| send(g, Frame::Stdin(b"x".to_vec())));
        assert_eq!(
            run(&host, Duration::from_secs(1), ECHO).result,
            Err(RelayError::Protocol(RejectReason::Unexpected))
        );
        h.join().unwrap();

        let (host, h) = guest(|g| {
            let mut buf = Vec::new();
            frame::write_frame(&mut buf, &Frame::Exit(ExitStatus::Code(0))).unwrap();
            if let Some(last) = buf.last_mut() {
                *last ^= 0xff;
            }
            g.write_all(&buf).unwrap();
        });
        assert_eq!(
            run(&host, Duration::from_secs(1), ECHO).result,
            Err(RelayError::Protocol(RejectReason::Checksum))
        );
        h.join().unwrap();
    }

    /// MAC-4: 出力が上限を超えたら読むのをやめて `OutputTooLarge`。
    #[test]
    fn mac4_2281_output_over_limit_is_rejected() {
        let n = MAX_OUTPUT / usize::try_from(MAX_PAYLOAD).unwrap() + 1;
        let (host, h) = guest(move |g| {
            for _ in 0..n {
                // ホストが読むのをやめて閉じた後の書き込み失敗は想定内。
                if frame::write_frame(g, &Frame::Stderr(vec![b'e'; MAX_PAYLOAD as usize])).is_err()
                {
                    return;
                }
            }
        });
        assert_eq!(
            run(&host, Duration::from_secs(5), ECHO).result,
            Err(RelayError::OutputTooLarge)
        );
        drop(host);
        h.join().unwrap();
    }

    /// MAC-4: 範囲外の期限・契約外の引数は何も送らずに断る。
    #[test]
    fn mac4_2281_invalid_request_sends_nothing() {
        let (host, mut g) = UnixStream::pair().unwrap();
        for (d, argv) in [
            (Duration::ZERO, ECHO),
            (Duration::from_micros(999), ECHO),
            (Duration::from_millis(u64::from(MAX_DEADLINE_MS) + 1), ECHO),
            (Duration::from_secs(1), &[b"a\0b".as_slice()][..]),
        ] {
            assert_eq!(
                run(&host, d, argv).result,
                Err(RelayError::InvalidRequest),
                "{d:?}"
            );
        }
        drop(host);
        let mut rest = Vec::new();
        g.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty(), "{} bytes sent", rest.len());
    }

    /// REPAIR-5: 1 バイトずつ送られても、黙っていても、期限 + 余裕で `Timeout` を返す。
    #[test]
    fn mac4_2281_slow_or_silent_guest_times_out_at_deadline() {
        let mut exit = Vec::new();
        frame::write_frame(&mut exit, &Frame::Exit(ExitStatus::Code(0))).unwrap();
        let (host, h) = guest(move |g| {
            for b in exit {
                if g.write_all(&[b]).is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
        });
        let t0 = Instant::now();
        let got = run_with_margin(
            &host,
            Duration::from_millis(100),
            Duration::from_millis(200),
            ECHO,
        );
        assert_eq!(got.result, Err(RelayError::Timeout));
        let took = t0.elapsed();
        assert!(
            got.elapsed >= Duration::from_millis(300) && got.elapsed <= took,
            "elapsed={:?} took={took:?}",
            got.elapsed
        );
        assert!(
            took >= Duration::from_millis(300) && took < Duration::from_secs(2),
            "{took:?}"
        );
        drop(host);
        h.join().unwrap();

        let (host, h) = guest(|g| {
            let _ = g.read(&mut [0u8; 1]);
        });
        let got = run_with_margin(
            &host,
            Duration::from_millis(100),
            Duration::from_millis(200),
            ECHO,
        );
        assert_eq!(got.result, Err(RelayError::Timeout));
        assert!(
            got.elapsed >= Duration::from_millis(300),
            "{:?}",
            got.elapsed
        );
        drop(host);
        h.join().unwrap();
    }

    /// REPAIR-5: 残りが 1ms 未満でも、期限より前に `TimedOut` を返さない。
    #[test]
    fn repair5_6083_short_remaining_never_times_out_before_end() {
        let (host, _g) = UnixStream::pair().unwrap();
        for micros in [1, 10, 500, 999] {
            let end = Instant::now() + Duration::from_micros(micros);
            let mut io = Bounded { conn: &host, end };
            let kind = io.read(&mut [0u8; 1]).unwrap_err().kind();
            let now = Instant::now();
            assert!(matches!(io_error(kind), RelayError::Timeout), "{kind:?}");
            assert!(now >= end, "{micros}us: {:?} early", end - now);
        }
    }

    /// REPAIR-5: 期限を過ぎたら、読めるデータがあっても読み書きせずに `TimedOut`。期限の前なら読む。
    #[test]
    fn repair5_2281_past_end_times_out_without_io() {
        let (host, mut g) = UnixStream::pair().unwrap();
        g.write_all(b"x").unwrap();
        let mut io = Bounded {
            conn: &host,
            end: Instant::now(),
        };
        let mut buf = [0u8; 1];
        assert_eq!(io.read(&mut buf).unwrap_err().kind(), ErrorKind::TimedOut);
        assert_eq!(io.write(b"y").unwrap_err().kind(), ErrorKind::TimedOut);
        io.end = Instant::now() + Duration::from_secs(10);
        assert_eq!(io.read(&mut buf).unwrap(), 1);
        assert_eq!(&buf, b"x");
    }

    /// MAC-4・資源の上限: 件数・符号化後の長さが上限を超える引数は、複製の前に断り何も送らない。
    /// 100 万件 × 64 KiB（複製すれば約 64 GiB）を渡しても即座に `InvalidRequest` で戻る。
    #[test]
    fn mac4_2281_oversized_argv_is_rejected_before_copy() {
        let big = vec![b'a'; usize::try_from(MAX_PAYLOAD).unwrap()];
        let many: Vec<&[u8]> = vec![big.as_slice(); 1_000_000];
        let long: Vec<&[u8]> = vec![big.as_slice(); MAX_ARGS];
        let just: Vec<&[u8]> = vec![b"".as_slice(); MAX_ARGS];
        assert_eq!(check_argv(&many), Err(RelayError::InvalidRequest));
        assert_eq!(check_argv(&long), Err(RelayError::InvalidRequest));
        assert_eq!(
            check_argv(&[big.as_slice()]),
            Err(RelayError::InvalidRequest)
        );
        assert_eq!(check_argv(&[&big[..big.len() - 8]]), Ok(()));
        assert_eq!(check_argv(&just), Ok(()));

        let (host, mut g) = UnixStream::pair().unwrap();
        for argv in [&many, &long] {
            assert_eq!(
                run(&host, Duration::from_secs(1), argv).result,
                Err(RelayError::InvalidRequest)
            );
        }
        drop(host);
        let mut rest = Vec::new();
        g.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty(), "{} bytes sent", rest.len());
    }

    /// REPAIR-4: 成功・失敗のどの終了経路でも、結果と経過時間を持つ `RelayRun` が返る。
    #[test]
    fn repair4_2281_every_exit_path_returns_result_and_elapsed() {
        type Reply = fn(&mut UnixStream);
        let cases: [(Reply, &str); 4] = [
            (|g| send(g, Frame::Exit(ExitStatus::Code(0))), "ok"),
            (
                |g| send(g, Frame::Reject(RejectReason::Spawn)),
                "rejected-spawn",
            ),
            (|_| {}, "closed"),
            (|g| send(g, Frame::StdinEof), "protocol"),
        ];
        for (reply, code) in cases {
            let (host, h) = guest(reply);
            let t0 = Instant::now();
            let r = run(&host, Duration::from_secs(5), ECHO);
            let took = t0.elapsed();
            assert_eq!(r.result.as_ref().err().map_or("ok", RelayError::code), code);
            assert!(r.elapsed > Duration::ZERO && r.elapsed <= took, "{code}");
            assert_eq!(r.stdin_eof_error, None, "{code}");
            h.join().unwrap();
        }
        let (host, _g) = UnixStream::pair().unwrap();
        let r = run(&host, Duration::ZERO, ECHO);
        assert_eq!(r.result, Err(RelayError::InvalidRequest));
        assert!(r.elapsed < Duration::from_secs(1));
    }
}

//! ゲスト内 CLI の中継のホスト側（1 接続 = CLI の 1 回の実行。MAC-4・CLI-1・TASK-191・#2281）。
//!
//! 相手は guest-init の `relay::Relay`。約束は docs/design/macos-shared-vm.md の「中継の約束」で、フレームは
//! `fandhe_container_guest_init::frame` を共有する（ゲスト側の約束は変えない）。
//! - 送るもの: `Args`（期限と引数）と `StdinEof` だけ。標準入力の中継は未実装（exec・attach の中継で足す。REPAIR-3）
//! - 待ち: 「ゲストへ渡す期限 + [`REPLY_MARGIN`]」を 1 つの期限にし、読み書きは毎回残り時間だけ待つ。
//!   1 バイトずつ送られても期限は延びない（REPAIR-5）
//! - 出力: stdout・stderr はそれぞれ [`MAX_OUTPUT`] まで。超えたら読むのをやめて `OutputTooLarge`
//! - 結果: `Exit` は [`RelayOutput`]、それ以外は [`RelayError`]（`code()` は記録用の固定語彙。REPAIR-4）

use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use fandhe_container_guest_init::frame::{self, Frame, MAX_DEADLINE_MS, ReadError};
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

/// 1 回の中継を行う。`conn` は接続済みの blocking のストリーム（本番は vsock の fd を包んだもの）。
/// - `deadline`: ゲストへ渡す期限（1 ミリ秒〜24 時間）。ホストは `deadline` + [`REPLY_MARGIN`] まで待つ
/// - `argv`: CLI の引数（`argv[0]` を含めない）。シェルを経由しない
/// - 前提: 呼び出し後の `conn` は読み書きの途中で止まり得るため再利用しない（1 接続 = 1 回）
pub fn run(
    conn: &UnixStream,
    deadline: Duration,
    argv: &[&[u8]],
) -> Result<RelayOutput, RelayError> {
    run_with_margin(conn, deadline, REPLY_MARGIN, argv)
}

fn run_with_margin(
    conn: &UnixStream,
    deadline: Duration,
    margin: Duration,
    argv: &[&[u8]],
) -> Result<RelayOutput, RelayError> {
    let deadline_ms = u32::try_from(deadline.as_millis())
        .ok()
        .filter(|ms| (1..=MAX_DEADLINE_MS).contains(ms))
        .ok_or(RelayError::InvalidRequest)?;
    let end = deadline
        .checked_add(margin)
        .and_then(|d| Instant::now().checked_add(d))
        .ok_or(RelayError::InvalidRequest)?;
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
    // 返答が無ければ読みの側で `Closed`・`Timeout` になる。
    let _ = frame::write_frame(&mut io, &Frame::StdinEof);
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

/// 読み書きのたびに残り時間をタイムアウトに設定するストリーム（期限を過ぎたら `TimedOut`）。
struct Bounded<'a> {
    conn: &'a UnixStream,
    end: Instant,
}

impl Bounded<'_> {
    fn left(&self) -> io::Result<Duration> {
        self.end
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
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
    use fandhe_container_guest_init::frame::MAX_PAYLOAD;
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
        let got = run(&host, Duration::from_millis(1500), ECHO).unwrap();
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
        let e = run(&host, Duration::from_secs(1), ECHO).unwrap_err();
        assert_eq!(e, RelayError::Rejected(RejectReason::Spawn));
        assert_eq!(e.code(), "rejected-spawn");
        h.join().unwrap();
    }

    /// MAC-4: 最後のフレームの前の切断は `Closed`。
    #[test]
    fn mac4_2281_close_before_final_frame_is_closed() {
        let (host, h) = guest(|g| send(g, Frame::Stdout(b"x".to_vec())));
        assert_eq!(
            run(&host, Duration::from_secs(1), ECHO),
            Err(RelayError::Closed)
        );
        h.join().unwrap();
    }

    /// MAC-4・REPAIR-2: ゲストから届くはずのない種別・壊れたフレームは `Protocol`。
    #[test]
    fn mac4_2281_wrong_direction_and_corrupt_frames_are_protocol_errors() {
        let (host, h) = guest(|g| send(g, Frame::Stdin(b"x".to_vec())));
        assert_eq!(
            run(&host, Duration::from_secs(1), ECHO),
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
            run(&host, Duration::from_secs(1), ECHO),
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
            run(&host, Duration::from_secs(5), ECHO),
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
                run(&host, d, argv),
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
        assert_eq!(got, Err(RelayError::Timeout));
        let took = t0.elapsed();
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
        assert_eq!(got, Err(RelayError::Timeout));
        drop(host);
        h.join().unwrap();
    }
}

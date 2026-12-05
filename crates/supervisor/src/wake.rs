//! 専用スレッドが「fd の準備」と「停止の合図」のどちらかでだけ起きるための待ち（SUP-1・CORE-8・REPAIR-5・#5082）。
//!
//! 制御チャネルの accept ループと seccomp の listener ループが [`Waker`] を、監視ループが [`Bell`] を使う。
//! 停止フラグを見るためだけに定期的に起きない。

use std::io::{self, Read as _, Write as _};
use std::net::Shutdown;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::sys::{POLL_IN, poll_revents};

/// 停止の合図。一度出すと立ったままで（レベルトリガ）、待ちに入る直前の合図も取りこぼさない。
pub(crate) struct Waker {
    woken: AtomicBool,
    end: UnixStream,
    /// 開いたまま持つ（閉じると、合図を出していないのに `end` が読める状態になる）。
    _peer: UnixStream,
}

impl Waker {
    pub(crate) fn new() -> io::Result<Self> {
        let (end, _peer) = UnixStream::pair()?;
        Ok(Self {
            woken: AtomicBool::new(false),
            end,
            _peer,
        })
    }

    /// 合図を出す。fork の子に端が複製されていても効く。
    pub(crate) fn wake(&self) {
        self.woken.store(true, Ordering::SeqCst);
        // 接続済みのソケットの組なので失敗しない（2 回目も同じ状態のまま）。
        let _ = self.end.shutdown(Shutdown::Both);
    }

    /// 合図が出たか。
    pub(crate) fn is_woken(&self) -> bool {
        self.woken.load(Ordering::SeqCst)
    }

    /// `fd` が読めるか、合図が出るか、`timeout` が過ぎるまで待ち、`fd` の `revents` を返す（合図と期限切れでは 0）。
    pub(crate) fn wait(&self, fd: BorrowedFd<'_>, timeout: Duration) -> io::Result<i16> {
        poll_revents([fd, self.end.as_fd()], POLL_IN, timeout).map(|[revents, _]| revents)
    }
}

/// 合図が出ると読める状態になる fd（ほかの fd と並べて待つ用）。
impl AsFd for Waker {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.end.as_fd()
    }
}

/// [`Bell::wait`] で合図と並べて待てる fd の数（コンテナの終了、pasta の終了と stderr、netns holder の終了）。
const MAX_FDS: usize = 4;

/// 何度でも出せる合図。待つ側が受け取るまで残り、待ちに入る直前の合図も取りこぼさない。
#[derive(Debug)]
pub(crate) struct Bell {
    tx: UnixStream,
    rx: UnixStream,
}

impl Bell {
    pub(crate) fn new() -> io::Result<Self> {
        let (tx, rx) = UnixStream::pair()?;
        tx.set_nonblocking(true)?;
        rx.set_nonblocking(true)?;
        Ok(Self { tx, rx })
    }

    /// 合図を出す。満杯で書けないときは、受け取られていない合図が既に残っている。
    pub(crate) fn ring(&self) {
        let _ = (&self.tx).write(&[1]);
    }

    /// `fds` のどれかの準備・合図・`timeout` のどれかまで待ち、合図を受け取って `fds` の `revents` を合わせて返す
    /// （合図と期限切れでは 0）。`fds` が [`MAX_FDS`] 本を超えたら待たずに失敗する。
    pub(crate) fn wait(&self, fds: &[BorrowedFd<'_>], timeout: Duration) -> io::Result<i16> {
        // 余りは合図の fd で埋める（末尾は必ず合図）。
        let mut polled = [self.rx.as_fd(); MAX_FDS + 1];
        polled[..MAX_FDS]
            .get_mut(..fds.len())
            .ok_or(io::ErrorKind::InvalidInput)?
            .copy_from_slice(fds);
        let revents = poll_revents(polled, POLL_IN, timeout)?;
        let rung = revents[MAX_FDS];
        // 読み切れなかった分は次の待ちをすぐ戻すだけ。受け取る合図が無いのに起きたら失敗として返す（空回りさせない）。
        if rung != 0 && (&self.rx).read(&mut [0; 64])? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(revents.iter().take(fds.len()).fold(0, |all, r| all | r))
    }
}

#[cfg(all(
    test,
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod tests {
    use super::*;
    use std::time::Instant;

    /// SUP-1・REPAIR-5・#5082: 期限・fd の準備・待ちの前に出た合図のそれぞれで戻り、`revents` は `fd` の分だけを返す。
    #[test]
    fn sup1_wait_returns_on_timeout_ready_fd_and_earlier_wake() {
        let waker = Waker::new().unwrap();
        let (mut tx, rx) = UnixStream::pair().unwrap();
        let started = Instant::now();
        // ミリ秒未満の端数は切り上げる（0 に丸めると呼び出し側が空回りする）。
        let timeout = Duration::from_micros(1_500);
        assert_eq!(waker.wait(rx.as_fd(), timeout).unwrap(), 0);
        assert!(started.elapsed() >= timeout, "{:?}", started.elapsed());

        // 合図でも期限切れでも 0 が返るので、期限より前に戻ったことも見る。
        let limit = Duration::from_secs(5);
        let started = Instant::now();
        tx.write_all(b"x").unwrap();
        assert_eq!(waker.wait(rx.as_fd(), limit).unwrap(), POLL_IN);

        let (_tx, quiet) = UnixStream::pair().unwrap();
        waker.wake();
        assert_eq!(waker.wait(quiet.as_fd(), limit).unwrap(), 0);
        assert_eq!(waker.wait(quiet.as_fd(), limit).unwrap(), 0);
        assert!(started.elapsed() < limit, "{:?}", started.elapsed());
    }

    /// SUP-1・REPAIR-5・#5082: 合図は待ちの前に何度出しても残り、受け取った後は次の合図か期限まで待つ。
    #[test]
    fn sup1_bell_keeps_earlier_rings_and_can_ring_again() {
        let bell = Bell::new().unwrap();
        let (_tx, quiet) = UnixStream::pair().unwrap();
        let limit = Duration::from_secs(5);
        for _ in 0..2 {
            bell.ring();
            bell.ring();
            let started = Instant::now();
            assert_eq!(bell.wait(&[quiet.as_fd()], limit).unwrap(), 0);
            assert!(started.elapsed() < limit, "{:?}", started.elapsed());
            // 受け取った合図は残らない。
            let started = Instant::now();
            let timeout = Duration::from_millis(5);
            assert_eq!(bell.wait(&[quiet.as_fd()], timeout).unwrap(), 0);
            assert!(started.elapsed() >= timeout, "{:?}", started.elapsed());
        }
    }
}

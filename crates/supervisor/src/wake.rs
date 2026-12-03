//! 専用スレッドが「fd の準備」と「停止の合図」のどちらかでだけ起きるための待ち（SUP-1・CORE-8・REPAIR-5・#5082）。
//!
//! 制御チャネルの accept ループと seccomp の listener ループが使う。停止フラグを見るためだけに定期的に起きない。

use std::io;
use std::net::Shutdown;
use std::os::fd::{AsFd as _, BorrowedFd};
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

#[cfg(all(
    test,
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod tests {
    use super::*;
    use std::io::Write as _;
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
}

//! SIGTERM / SIGINT の受信記録（`unsafe` 事前承認の範囲。CRI-1・CORE-1・REPAIR-3・REPAIR-5。coding-rust.md「unsafe・FFI・syscall」
//! 節・オーナー決定
//! 〔[#4](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-5856057084)・
//! [範囲限定](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-5856167174)〕）。
//!
//! # 呼び出し文脈
//! `main.rs` が受付の前に [`install_shutdown_signals`] を 1 回呼び、受信は [`received`] で見る（`shutdown` モジュールの待ち future と、
//! 起動段の境界での確認）。受け取ったら新しい接続と RPC を止め、実行中の RPC
//! を期限つきで待って終了する（停止の契約は `docs/design/cri-record-readoption.md`）。
//!
//! # 契約（シグナルの受け方・fork 継承の詳細は [`install_shutdown_signals`] の doc）
//! - `unsafe fn` は公開しない。公開するのは安全な [`install_shutdown_signals`] と [`received`] のみ。
//! - ハンドラは atomic への compare_exchange だけを行い（async-signal-safe）、最初に届いた 1 つだけを記録する。
//! - 登録するのは番号を確認済みの組（Linux の x86_64 / aarch64・macOS）だけ。Linux
//!   の他アーキテクチャは登録を試みず `UNIMPLEMENTED` を返す（呼び出し側は fail-closed で起動しない）。
//! - 上記以外の unix は何も登録せず `Ok` を返し、[`received`] は常に `None`（実装済みを装わない。REPAIR-3。
//!   SIGTERM は既定動作のまま届き、後始末を経ずに終了する）。SIGHUP は対象外。
//! - 登録したハンドラは exec しない `fork` の子へ引き継がれ、その子は停止シグナルでは死なない。exec した子は `SIG_DFL`
//!   に戻る。

use std::sync::atomic::{AtomicI32, Ordering};

use fandhe_container_plugin::PluginError;

/// 受け取った停止シグナル。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownSignal {
    /// SIGTERM。
    Term,
    /// SIGINT。
    Int,
}

impl ShutdownSignal {
    /// 固定語彙のシグナル名（stderr の 1 行に使う。REPAIR-4）。
    pub fn as_str(self) -> &'static str {
        match self {
            ShutdownSignal::Term => "SIGTERM",
            ShutdownSignal::Int => "SIGINT",
        }
    }
}

/// 最初に受け取ったシグナルの符号（0 = 未受信、1 = SIGTERM、2 = SIGINT）。立てるのはハンドラだけ。
///
/// ハンドラは `static AtomicI32` への compare_exchange だけを行う（async-signal-safe。確保・ロック・I/O・panic なし）。最初に届いた 1
/// つだけを記録し、2 回目以降のシグナルは何もしない（停止の途中で再度届いても全体の上限は変わらない）。
static RECEIVED: AtomicI32 = AtomicI32::new(0);
const CODE_TERM: i32 = 1;
const CODE_INT: i32 = 2;

/// 最初に受け取った停止シグナル。未受信（と、何も登録しない OS）では `None`。
pub fn received() -> Option<ShutdownSignal> {
    match RECEIVED.load(Ordering::SeqCst) {
        CODE_TERM => Some(ShutdownSignal::Term),
        CODE_INT => Some(ShutdownSignal::Int),
        _ => None,
    }
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
mod imp {
    use std::sync::atomic::Ordering;

    use super::{CODE_INT, CODE_TERM, RECEIVED};

    // 番号はどの組でも同じだが、アーキテクチャ差の流用を避けるため腕ごとに個別に定義する。
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(super) const SIGINT: i32 = 2;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(super) const SIGTERM: i32 = 15;
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    pub(super) const SIGINT: i32 = 2;
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    pub(super) const SIGTERM: i32 = 15;
    #[cfg(target_os = "macos")]
    pub(super) const SIGINT: i32 = 2;
    #[cfg(target_os = "macos")]
    pub(super) const SIGTERM: i32 = 15;

    /// `signal(3)` の失敗値 `SIG_ERR`（`(sighandler_t)-1`）。
    const SIG_ERR: usize = usize::MAX;

    unsafe extern "C" {
        // SAFETY（宣言そのものの妥当性）: POSIX の `sighandler_t signal(int, sighandler_t)`。
        // 前提は、本モジュールが有効になる組で `sighandler_t`（関数ポインタ）と `usize` が同じ幅で、
        // 整数レジスタで同じように受け渡されること。幅は直下の const assert がコンパイル時に確かめる。
        fn signal(signum: i32, handler: usize) -> usize;
    }

    // 上の宣言の前提（関数ポインタと `usize` が同幅）をコンパイル時に確かめる。
    const _: () = assert!(size_of::<extern "C" fn(i32)>() == size_of::<usize>());

    /// 停止シグナルのハンドラ。atomic の compare_exchange のみ（async-signal-safe）。最初の 1 つだけを記録する。
    pub(super) extern "C" fn on_signal(signum: i32) {
        let code = if signum == SIGTERM {
            CODE_TERM
        } else if signum == SIGINT {
            CODE_INT
        } else {
            return;
        };
        let _ = RECEIVED.compare_exchange(0, code, Ordering::SeqCst, Ordering::SeqCst);
    }

    /// SIGTERM と SIGINT のハンドラを登録する。両方成功なら `true`。
    pub(super) fn install() -> bool {
        let handler: extern "C" fn(i32) = on_signal;
        // SAFETY: ハンドラは `'static` な関数で、単一の `static AtomicI32` 以外に触れない。
        // シグナルはどのスレッドにも配送され得るが、atomic の操作のみのため安全。BSD セマンティクスで
        // ハンドラは解除されないため、再設定は要らない。
        let term = unsafe { signal(SIGTERM, handler as usize) };
        // SAFETY: 同上（番号だけが異なる）。
        let int = unsafe { signal(SIGINT, handler as usize) };
        term != SIG_ERR && int != SIG_ERR
    }

    /// `signal` と停止シグナルの番号を `libc` と照合する（MVM-4・REPAIR-12）。対象外: FFI でない `install`。
    #[cfg(test)]
    mod libc_abi {
        // 番号は宣言と同じ cfg の腕ごとに、同じ組の `libc` の値と比べる。
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        const _: () = assert!(super::SIGINT == libc::SIGINT && super::SIGTERM == libc::SIGTERM);
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        const _: () = assert!(super::SIGINT == libc::SIGINT && super::SIGTERM == libc::SIGTERM);
        #[cfg(target_os = "macos")]
        const _: () = assert!(super::SIGINT == libc::SIGINT && super::SIGTERM == libc::SIGTERM);

        // `sighandler_t` は `libc` で `size_t`。自前は `usize`。
        const _: () = assert!(super::SIG_ERR == libc::SIG_ERR);
        const _: () = assert!(size_of::<usize>() == size_of::<libc::sighandler_t>());

        const _: unsafe extern "C" fn(libc::c_int, libc::sighandler_t) -> libc::sighandler_t =
            super::signal;
        const _: unsafe extern "C" fn(libc::c_int, libc::sighandler_t) -> libc::sighandler_t =
            libc::signal;

        // `libc` に型付きのハンドラ型は無い（`sighandler_t` は整数）ため、引数型だけを確かめる。
        const _: extern "C" fn(libc::c_int) = super::on_signal;
    }
}

/// 停止シグナル（SIGTERM・SIGINT）の受信記録を登録する。受付の前に 1 回だけ呼ぶ。
///
/// 登録失敗は `INTERNAL`、Linux の未確認アーキテクチャは `UNIMPLEMENTED`（どちらも固定文言）。
/// 後始末を経ずに死ぬ状態で動かさないため、呼び出し側は fail-closed で起動しない。
/// 上記以外の非対応 unix では登録せず `Ok` を返す（モジュール doc「契約」。REPAIR-3）。
///
/// 最小限の `extern "C"` 宣言を自前で持つ（`crates/plugin-macos/src/sys.rs` と同じ流儀）。`signal(3)` は glibc・musl・macOS とも
/// BSD セマンティクスでハンドラが解除されず、`struct sigaction` のレイアウト差も踏まない。継承した `SIG_IGN`
/// も上書きする（SIGTERM が無視されると止める手段が SIGKILL だけになるため）。tokio の `signal` feature（依存 feature
/// の変更に承認が要る）・`signalfd` + `sigprocmask`（ブロックしたマスクが exec 後の子へ引き継がれる）・self-pipe + `AsyncFd`
/// は採らない（検知遅延が数百 ms 許されるので atomic のポーリングで足りる）。
///
/// 番号の出典は Linux `include/uapi/asm-generic/signal.h` と macOS `sys/signal.h`（SIGINT=2・SIGTERM=15）。宣言は各 `libc_abi`
/// で `libc` と照合し、waitid・poll・`O_NONBLOCK` の値は末尾の `abi_values` で具体値として固定する。
///
/// fork した子への継承: 登録したハンドラは exec しない `fork` の子へ引き継がれ、
/// そうした子は停止シグナルでは死なない（atomic を立てるだけ）。
/// - exec した子（supervisor・systemd-run・getent 等）は、`execve` で捕捉中のハンドラが `SIG_DFL` に戻る（`SIG_IGN` は引き継がれる）
///   ため問題にならない。
/// - exec しない fork の原始は core の `fork_single_threaded*` だけで、可否は **fork の瞬間の `Threads: 1`** で決まる。
///   窓は「ハンドラの登録から常駐スレッド（`LineSink`・forwarder・tokio の blocking pool）ができるまでの間に、
///   **メインスレッドが直接**呼ぶ処理」で、スレッドで包んだ呼び出しの最中は `Threads >= 2` になり `MultiThreaded`
///   で拒否される。起動段の構築処理は窓の中で fork に到達しない（静的な読解）。万一届いても親の待ちは各段の期限と
///   SIGKILL で回収される。image rootfs の userns の fork が常駐スレッドの後に `MultiThreaded` で拒否される点は別件（#2315）。
/// - 監査 relay の helper は fork の直後に自分で SIGTERM・SIGINT を `SIG_IGN` にする（`ControlAuditRelay::spawn_ignoring_stop_signals`。結合試験
///   `shutdown_audit_helper` が固定）。
pub fn install_shutdown_signals() -> Result<(), PluginError> {
    register()
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
fn register() -> Result<(), PluginError> {
    if imp::install() {
        Ok(())
    } else {
        Err(PluginError::new(
            fandhe_container_plugin::PluginErrorCode::Internal,
            "failed to install the shutdown signal handler",
        ))
    }
}

/// Linux の未確認アーキテクチャ: 番号を持たないため登録を試みず拒否する（fail-closed）。
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
fn register() -> Result<(), PluginError> {
    Err(PluginError::new(
        fandhe_container_plugin::PluginErrorCode::Unimplemented,
        "the shutdown signal handler is not supported on this architecture",
    ))
}

/// Linux・macOS 以外の unix: 何も登録しない（決して立たない。REPAIR-3）。
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn register() -> Result<(), PluginError> {
    Ok(())
}

/// [`poll_writable`] の結果（REPAIR-5・CRI-6）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WritePoll {
    /// 1 バイト以上書ける（パイプは `PIPE_BUF` まで、pty は空きがある）。
    Ready,
    /// 期限内に書けるようにならなかった（または `EINTR`）。
    NotReady,
    /// 相手が閉じた・エラー・無効な fd（`POLLERR`・`POLLHUP`・`POLLNVAL`）。
    Closed,
}

/// `fd` が書き込み可能になるまで最大 `timeout_ms` ミリ秒待つ（`poll(2)`。`fd` の記述のフラグは変えない）。
///
/// 呼び出し元は `supervisor_attach` の入力スレッド。blocking の `write` の前に呼び、
/// 取り消しを見ながら有限の刻みで待つことで、コンテナが stdin を読まなくても回収できるようにする（REPAIR-5）。
/// 失敗（`poll` の `EINTR` 以外のエラー）は `Err`。非対応の組では常に `Err(Unsupported)`（呼び出し側は書き込みを諦め、
/// 警告を一度だけ出す。REPAIR-4）。
///
/// `timeout_ms` は `u16`（最大 65535 ms）。`0` はすぐに返る。`poll` に負の値を渡すと無期限に待つため、
/// 負の期限は型で表現できない（REPAIR-5）。
pub fn poll_writable(
    fd: std::os::fd::BorrowedFd<'_>,
    timeout_ms: u16,
) -> std::io::Result<WritePoll> {
    poll_imp::poll_writable(fd, timeout_ms)
}

/// `open(2)` の `O_NONBLOCK`（CRI-6・REPAIR-5）。利用者は 2 つ: `/proc/self/fd/N` の開き直し（streaming の attach。`None` なら開き直さない）
/// と、pod_holder の保持役 bin の open（`None` なら固定文言の `FAILED_PRECONDITION` で拒否する。MVM-4・REPAIR-1）。値は Linux の
/// `include/uapi/asm-generic/fcntl.h`（x86_64・aarch64 とも 0o4000）。他の組は `None`（開き直さず共有記述の経路を使う）。
/// 値は `libc_abi` で `libc` と照合し、`abi_values` で具体値として固定する。
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub const O_NONBLOCK: Option<i32> = Some(0o4000);
/// 非対応の組。attach は開き直さず、pod_holder は bin の open を拒否する。
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub const O_NONBLOCK: Option<i32> = None;

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
mod poll_imp {
    use std::os::fd::{AsRawFd as _, BorrowedFd};

    use super::WritePoll;

    // 以下の項目は `sys` の中の具体値の固定試験（`abi_values`）が参照するため `pub(super)`。`sys` の外へは出さない。
    // 値は Linux の `include/uapi/asm-generic/poll.h`（x86_64・aarch64 とも同じ）と macOS の `sys/poll.h` で同じ。
    pub(super) const POLLOUT: i16 = 0x0004;
    pub(super) const POLLERR: i16 = 0x0008;
    pub(super) const POLLHUP: i16 = 0x0010;
    pub(super) const POLLNVAL: i16 = 0x0020;

    /// `struct pollfd`（`int fd; short events; short revents;`。Linux・macOS 共通のレイアウト）。
    #[repr(C)]
    pub(super) struct PollFd {
        pub(super) fd: i32,
        pub(super) events: i16,
        pub(super) revents: i16,
    }

    /// `nfds_t`: Linux は `unsigned long`、macOS は `unsigned int`。
    #[cfg(target_os = "linux")]
    pub(super) type NfdsT = std::ffi::c_ulong;
    #[cfg(target_os = "macos")]
    pub(super) type NfdsT = std::ffi::c_uint;

    unsafe extern "C" {
        // SAFETY（宣言そのものの妥当性）: POSIX の `int poll(struct pollfd *fds, nfds_t nfds, int timeout)`。
        // `PollFd` は上のとおり `struct pollfd` と同じレイアウト。
        fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: i32) -> i32;
    }

    pub(super) fn poll_writable(fd: BorrowedFd<'_>, timeout_ms: u16) -> std::io::Result<WritePoll> {
        let mut pfd = PollFd {
            fd: fd.as_raw_fd(),
            events: POLLOUT,
            revents: 0,
        };
        // SAFETY: `pfd` は 1 要素の有効な `struct pollfd` で、`nfds` は 1。呼び出しの間 `fd`（BorrowedFd）は開いたまま。
        // `poll` は `revents` だけを書き、保持しない。
        // 期限は `u16` から変換するので常に 0 以上で、無期限の待ち（負の値）は表現できない。
        let rc = unsafe { poll(&raw mut pfd, 1, i32::from(timeout_ms)) };
        if rc < 0 {
            let e = std::io::Error::last_os_error();
            return if e.kind() == std::io::ErrorKind::Interrupted {
                Ok(WritePoll::NotReady)
            } else {
                Err(e)
            };
        }
        if rc == 0 {
            return Ok(WritePoll::NotReady);
        }
        if pfd.revents & POLLOUT != 0 {
            Ok(WritePoll::Ready)
        } else if pfd.revents & (POLLERR | POLLHUP | POLLNVAL) != 0 {
            Ok(WritePoll::Closed)
        } else {
            Ok(WritePoll::NotReady)
        }
    }

    /// `poll` の宣言・`PollFd`・`POLL*` を `libc` と照合する（MVM-4・REPAIR-12）。
    #[cfg(test)]
    mod libc_abi {
        use std::mem::offset_of;

        use super::PollFd;

        const _: () = assert!(super::POLLOUT == libc::POLLOUT);
        const _: () = assert!(super::POLLERR == libc::POLLERR);
        const _: () = assert!(super::POLLHUP == libc::POLLHUP);
        const _: () = assert!(super::POLLNVAL == libc::POLLNVAL);

        const _: () = assert!(size_of::<PollFd>() == size_of::<libc::pollfd>());
        const _: () = assert!(align_of::<PollFd>() == align_of::<libc::pollfd>());
        const _: () = assert!(offset_of!(PollFd, fd) == offset_of!(libc::pollfd, fd));
        const _: () = assert!(offset_of!(PollFd, events) == offset_of!(libc::pollfd, events));
        const _: () = assert!(offset_of!(PollFd, revents) == offset_of!(libc::pollfd, revents));

        // `NfdsT` が `libc::nfds_t` と同じ型であることも、この代入で確かめる。
        const _: unsafe extern "C" fn(*mut PollFd, libc::nfds_t, libc::c_int) -> libc::c_int =
            super::poll;
        const _: unsafe extern "C" fn(*mut libc::pollfd, libc::nfds_t, libc::c_int) -> libc::c_int =
            libc::poll;
    }
}

#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
mod poll_imp {
    use std::os::fd::BorrowedFd;

    use super::WritePoll;

    pub(super) fn poll_writable(
        _fd: BorrowedFd<'_>,
        _timeout_ms: u16,
    ) -> std::io::Result<WritePoll> {
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }
}

/// `waitid` の定数と `siginfo_t` の受け皿。`child_exit_observed` が使い、`abi_values` が具体値を固定する。
/// 値は Linux の x86_64・aarch64 で共通（`include/uapi/linux/wait.h`・`include/uapi/asm-generic/siginfo.h`）。
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod waitid_abi {
    /// `idtype_t` の `P_PID`（`include/uapi/linux/wait.h`）。
    pub(super) const P_PID: i32 = 1;
    /// `WEXITED`（同上）。
    pub(super) const WEXITED: i32 = 4;
    /// `WNOHANG`（同上）。
    pub(super) const WNOHANG: i32 = 1;
    /// `WNOWAIT`（同上）。回収せず状態だけ見るために付ける。
    pub(super) const WNOWAIT: i32 = 0x0100_0000;
    /// `si_pid` の位置。64 ビットの `__ARCH_SI_PREAMBLE_SIZE = 4 * sizeof(int)` により 16 の `int`
    /// （`include/uapi/asm-generic/siginfo.h`）。
    pub(super) const SI_PID_OFFSET: usize = 16;

    /// `siginfo_t`（128 バイト）の受け皿。0 で初期化して渡す。
    #[repr(C, align(8))]
    pub(super) struct SigInfoBuf(pub(super) [u8; 128]);

    unsafe extern "C" {
        // SAFETY（宣言そのものの妥当性）: POSIX / Linux の `int waitid(idtype_t, id_t, siginfo_t *, int)`。
        // `idtype_t` と `id_t`（`id_t` は `u32`）は int 幅、`SigInfoBuf` は `siginfo_t` と同じ大きさと整列。
        pub(super) fn waitid(idtype: i32, id: u32, infop: *mut SigInfoBuf, options: i32) -> i32;
    }

    /// `waitid` の宣言と定数・`SigInfoBuf` を `libc` と照合する（MVM-4・REPAIR-12）。
    ///
    /// 対象外: `SI_PID_OFFSET`（`libc::siginfo_t` の `si_pid` は非公開の共用体の中で、`offset_of!` で取れない。
    /// 値は `abi_values` で固定する）。
    #[cfg(test)]
    mod libc_abi {
        use super::SigInfoBuf;

        // 自前の `idtype` は `i32`、`libc::idtype_t` は `c_uint`。負でないことを確かめてから同じ幅で比べる。
        const _: () = assert!(size_of::<i32>() == size_of::<libc::idtype_t>());
        const _: () = assert!(super::P_PID >= 0 && super::P_PID.cast_unsigned() == libc::P_PID);
        const _: () = assert!(super::WEXITED == libc::WEXITED);
        const _: () = assert!(super::WNOHANG == libc::WNOHANG);
        const _: () = assert!(super::WNOWAIT == libc::WNOWAIT);

        const _: () = assert!(size_of::<SigInfoBuf>() == size_of::<libc::siginfo_t>());
        const _: () = assert!(align_of::<SigInfoBuf>() == align_of::<libc::siginfo_t>());

        // `idtype` と `infop` の型は自前と `libc` で違うため、関数の型は別々に書く（幅と大きさは上で照合済み）。
        const _: unsafe extern "C" fn(
            libc::c_int,
            libc::id_t,
            *mut SigInfoBuf,
            libc::c_int,
        ) -> libc::c_int = super::waitid;
        const _: unsafe extern "C" fn(
            libc::idtype_t,
            libc::id_t,
            *mut libc::siginfo_t,
            libc::c_int,
        ) -> libc::c_int = libc::waitid;
    }
}

/// `O_NONBLOCK` を `libc` と照合する（MVM-4・REPAIR-12）。対象外: 値を持たない `None` の腕。
#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod libc_abi {
    const _: () = assert!(matches!(super::O_NONBLOCK, Some(f) if f == libc::O_NONBLOCK));
}

/// 自分の子が終了済みかを、回収せずに確かめる（Linux の x86_64・aarch64 のみ。H6・CRI-2・SEC-5・REPAIR-5）。
///
/// 呼び出し元は本番の保持役 provider（`crate::pod_holder`）。sandbox の記録が残る間は子を `wait` せず、pid を zombie
/// のまま保って再利用を防ぐ契約のため、`waitid(P_PID, pid, WEXITED | WNOHANG | WNOWAIT)` で終了だけを観測する。`Ok(true)`
/// は終了済み（未回収のまま）、`Ok(false)` は未終了。自分の子でない pid・回収済みの pid などは
/// `Err`（呼び出し側は判定不能として fail-closed に扱う）。
///
/// 番号とレイアウトの出典（`waitid_abi::libc_abi` で `libc` と照合し、値は `abi_values` で固定）:
/// `P_PID=1`・`WEXITED=4`・`WNOHANG=1`・`WNOWAIT=0x0100_0000` は Linux `include/uapi/linux/wait.h`。`siginfo_t` は 128 バイトで、`si_pid` は
/// `include/uapi/asm-generic/siginfo.h` の 64 ビット（`__ARCH_SI_PREAMBLE_SIZE = 4 * sizeof(int)`）でオフセット 16 の `int`（x86_64・aarch64
/// とも同じ）。
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn child_exit_observed(pid: std::num::NonZeroU32) -> std::io::Result<bool> {
    use waitid_abi::{P_PID, SI_PID_OFFSET, SigInfoBuf, WEXITED, WNOHANG, WNOWAIT, waitid};

    loop {
        let mut info = SigInfoBuf([0; 128]);
        // SAFETY: `info` は呼び出しの間有効な 128 バイト（`siginfo_t` 以上）の書き込み可能な領域で、`waitid` は
        // その範囲だけを書き保持しない。`WNOWAIT` を付けるため子の状態を消費せず（回収しない）、`WNOHANG` で待たない。
        // `pid` は `NonZeroU32` で、`P_PID` は指定の 1 プロセスだけを対象にする（`-1` のような全子プロセスの指定は作れない）。
        let rc = unsafe { waitid(P_PID, pid.get(), &raw mut info, WEXITED | WNOHANG | WNOWAIT) };
        if rc < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        let raw = info
            .0
            .get(SI_PID_OFFSET..SI_PID_OFFSET + 4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(i32::from_ne_bytes)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
        return match u32::try_from(raw) {
            Ok(0) => Ok(false),
            Ok(p) if p == pid.get() => Ok(true),
            _ => Err(std::io::Error::from(std::io::ErrorKind::InvalidData)),
        };
    }
}

/// 他アーキテクチャの Linux では `waitid` の `siginfo_t` のレイアウトを確認していないため、常に `Unsupported`
/// （保持役 provider は判定不能として fail-closed に扱う）。
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
pub fn child_exit_observed(_pid: std::num::NonZeroU32) -> std::io::Result<bool> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

/// 展開モードの blob の fd の `SCM_RIGHTS` の受け渡し（ファイルは `sys/fd_passing.rs`）。
#[cfg(target_os = "linux")]
pub(crate) mod fd_passing;

/// userns helper（`userns_helper`。SEC-5・REPAIR-5）が使う自プロセスの硬化 syscall の薄いラッパー。
///
/// 呼び出し元は `userns_helper::helper` だけ。`unsafe` はこのモジュールの中に閉じ、公開するのは安全な関数のみ
/// （coding-rust.md「事前承認の範囲」）。LP64 の x86_64・aarch64 の Linux だけ実装し、他の組は `Unsupported` を返す
/// （helper は fail-closed で終了する）。値は `libc_abi` で `libc` と照合し、`abi_values` で具体値として固定する。
#[cfg(target_os = "linux")]
pub(crate) mod hardening {
    #[cfg(all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    mod imp {
        pub(super) const PR_GET_DUMPABLE: i32 = 3;
        pub(super) const PR_SET_DUMPABLE: i32 = 4;
        /// `close_range(2)` の syscall 番号（x86_64・aarch64 とも 436）。
        pub(super) const SYS_CLOSE_RANGE: i64 = 436;

        unsafe extern "C" {
            // SAFETY（宣言の妥当性）: glibc・musl の `int prctl(int option, ...)` と `long syscall(long number, ...)`。
            // 可変長引数は `u64`（`unsigned long` 幅）だけを渡す。
            fn prctl(option: i32, ...) -> i32;
            fn syscall(number: i64, ...) -> i64;
        }

        pub(super) fn set_non_dumpable() -> std::io::Result<()> {
            // SAFETY: `PR_SET_DUMPABLE` は整数引数だけを読む自プロセスの属性変更で、ポインタを取らない。
            // 0 は dumpable の無効化で、メモリ安全性に影響しない。
            let rc = unsafe { prctl(PR_SET_DUMPABLE, 0u64, 0u64, 0u64, 0u64) };
            if rc == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        }

        pub(super) fn get_dumpable() -> std::io::Result<i32> {
            // SAFETY: `PR_GET_DUMPABLE` は引数を読まず、現在値を戻り値で返すだけ。
            let rc = unsafe { prctl(PR_GET_DUMPABLE, 0u64, 0u64, 0u64, 0u64) };
            if rc < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(rc)
            }
        }

        pub(super) fn close_inherited_fds() -> std::io::Result<()> {
            // SAFETY: `close_range(3, UINT_MAX, 0)` は fd 3 以上を閉じるだけで、ポインタを取らない。標準入出力（0〜2）は残る。
            // 呼び出し側（helper の手順 3）は、閉じる fd 番号を保持する Rust の所有型をまだ作っていない（作る前に呼ぶ）ため、
            // 二重 close は起きない。
            let rc = unsafe { syscall(SYS_CLOSE_RANGE, 3u64, u64::from(u32::MAX), 0u64) };
            if rc == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        }

        #[cfg(test)]
        mod abi_values {
            use super::{PR_GET_DUMPABLE, PR_SET_DUMPABLE, SYS_CLOSE_RANGE};

            const _: () = assert!(PR_GET_DUMPABLE == 3);
            const _: () = assert!(PR_SET_DUMPABLE == 4);
            const _: () = assert!(SYS_CLOSE_RANGE == 436);

            #[test]
            fn sec5_4795_hardening_values_are_fixed() {
                assert_eq!(PR_GET_DUMPABLE, 3);
                assert_eq!(PR_SET_DUMPABLE, 4);
                assert_eq!(SYS_CLOSE_RANGE, 436);
            }
        }

        /// `prctl`・`syscall` の宣言と定数を `libc` と照合する（MVM-4・REPAIR-12）。
        #[cfg(test)]
        mod libc_abi {
            const _: () = assert!(super::PR_GET_DUMPABLE == libc::PR_GET_DUMPABLE);
            const _: () = assert!(super::PR_SET_DUMPABLE == libc::PR_SET_DUMPABLE);
            const _: () = assert!(super::SYS_CLOSE_RANGE == libc::SYS_close_range);

            const _: unsafe extern "C" fn(libc::c_int, ...) -> libc::c_int = super::prctl;
            const _: unsafe extern "C" fn(libc::c_int, ...) -> libc::c_int = libc::prctl;
            const _: unsafe extern "C" fn(libc::c_long, ...) -> libc::c_long = super::syscall;
            const _: unsafe extern "C" fn(libc::c_long, ...) -> libc::c_long = libc::syscall;
        }
    }

    #[cfg(not(all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    mod imp {
        fn unsupported<T>() -> std::io::Result<T> {
            Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
        }
        pub(super) fn set_non_dumpable() -> std::io::Result<()> {
            unsupported()
        }
        pub(super) fn get_dumpable() -> std::io::Result<i32> {
            unsupported()
        }
        pub(super) fn close_inherited_fds() -> std::io::Result<()> {
            unsupported()
        }
    }

    /// 自プロセスを non-dumpable にする（`PR_SET_DUMPABLE` = 0）。
    pub(crate) fn set_non_dumpable() -> std::io::Result<()> {
        imp::set_non_dumpable()
    }

    /// 自プロセスの dumpable の値（`PR_GET_DUMPABLE`。0 = non-dumpable）。
    pub(crate) fn get_dumpable() -> std::io::Result<i32> {
        imp::get_dumpable()
    }

    /// fd 3 以上をすべて閉じる（`close_range(3, !0, 0)`。`ENOSYS` も失敗として返す）。
    pub(crate) fn close_inherited_fds() -> std::io::Result<()> {
        imp::close_inherited_fds()
    }

    #[cfg(all(
        test,
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    mod tests {
        use super::*;

        /// dumpable の読み取りは 0 か 1 を返す。設定（`set_non_dumpable`）は libtest のプロセス全体を non-dumpable にして他の試験
        /// （子の `/proc` の参照など）へ影響するため、ここでは呼ばず、実バイナリ越しの往復は `tests/userns_helper_process.rs` が担う。
        #[test]
        fn sec5_4795_get_dumpable_returns_a_flag() {
            assert!(matches!(get_dumpable(), Ok(0 | 1)));
        }
    }
}

#[cfg(all(
    test,
    any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )
))]
mod tests {
    use super::*;

    /// 静的状態を共有するため 1 件にまとめる（CRI-1・REPAIR-5）。ハンドラは直接呼ぶ（自プロセスへ raise しない）。
    /// `install_shutdown_signals()` は呼ばない: libtest のプロセスで SIGINT・SIGTERM が効かなくなり Ctrl-C で
    /// 止まらなくなるため。登録の成功は本番バイナリの試験（`container_grpc` の停止の段）と、別プロセスで
    /// 登録する結合試験 `shutdown_audit_helper` が担う。
    #[test]
    fn handler_records_only_the_first_signal() {
        assert_eq!(received(), None);
        imp::on_signal(imp::SIGINT);
        assert_eq!(received(), Some(ShutdownSignal::Int));
        imp::on_signal(imp::SIGTERM);
        assert_eq!(received(), Some(ShutdownSignal::Int));
        imp::on_signal(1234);
        assert_eq!(received(), Some(ShutdownSignal::Int));
        assert_eq!(ShutdownSignal::Int.as_str(), "SIGINT");
        assert_eq!(ShutdownSignal::Term.as_str(), "SIGTERM");
    }

    type Pair = (
        std::os::unix::net::UnixStream,
        std::os::unix::net::UnixStream,
    );

    /// 書き込み側を満杯にした socketpair（`WouldBlock` まで書く）。
    fn full_socket() -> Pair {
        use std::io::Write as _;
        let (mut a, b) = std::os::unix::net::UnixStream::pair().expect("pair");
        a.set_nonblocking(true).expect("nonblocking");
        let buf = [0u8; 4096];
        loop {
            match a.write(&buf) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("fill failed: {e}"),
            }
        }
        (a, b)
    }

    /// 期限の型は負にならず、`poll` へ渡す値は常に 0 以上（無期限の待ちにならない。REPAIR-5・CRI-6）。
    #[test]
    fn cri6_repair5_4135_timeout_converts_without_going_negative() {
        use std::os::fd::AsFd as _;
        assert_eq!(i32::from(u16::MIN), 0);
        assert_eq!(i32::from(u16::MAX), 65_535);
        let (a, _b) = full_socket();
        let t = std::time::Instant::now();
        assert_eq!(
            poll_writable(a.as_fd(), 0).expect("poll"),
            WritePoll::NotReady
        );
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
    }

    /// 有限の期限が効く（満杯の fd で 10 ms 待って `NotReady`）。
    #[test]
    fn cri6_repair5_4135_finite_timeout_expires() {
        use std::os::fd::AsFd as _;
        let (a, _b) = full_socket();
        let t = std::time::Instant::now();
        assert_eq!(
            poll_writable(a.as_fd(), 10).expect("poll"),
            WritePoll::NotReady
        );
        let e = t.elapsed();
        assert!(e >= std::time::Duration::from_millis(9), "{e:?}");
        assert!(e < std::time::Duration::from_secs(5), "{e:?}");
    }

    /// 子の終了の観測は回収しない（終了後も `/proc/<pid>` が残る）。生きている子は `false`、回収後は `Err`。
    /// （H6・CRI-2・REPAIR-5）
    #[cfg(target_os = "linux")]
    #[test]
    fn cri2_child_exit_observed_does_not_reap() {
        use std::process::{Command, Stdio};
        let mut done = Command::new("sh")
            .args(["-c", "exit 0"])
            .spawn()
            .expect("sh");
        let pid = std::num::NonZeroU32::new(done.id()).expect("pid");
        let mut seen = false;
        for _ in 0..500 {
            if child_exit_observed(pid).expect("waitid") {
                seen = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(seen, "exit was not observed");
        // 何度観測しても未回収のまま残る。
        assert!(child_exit_observed(pid).expect("waitid again"));
        assert!(std::path::Path::new(&format!("/proc/{}", pid.get())).exists());
        done.wait().expect("reap");
        assert!(child_exit_observed(pid).is_err());

        let mut alive = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .spawn()
            .expect("sleep");
        let apid = std::num::NonZeroU32::new(alive.id()).expect("pid");
        assert!(!child_exit_observed(apid).expect("alive"));
        alive.kill().expect("kill");
        alive.wait().expect("reap");
    }

    /// 陽性対照: 空きのある socket は `Ready`。
    #[test]
    fn cri6_repair5_4135_writable_socket_is_ready() {
        use std::os::fd::AsFd as _;
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        assert_eq!(poll_writable(a.as_fd(), 0).expect("poll"), WritePoll::Ready);
    }
}

/// waitid・poll・`O_NONBLOCK` の ABI 値の具体値の固定（MVM-4・REPAIR-12・CRI-2）。
///
/// `libc` との照合（各 `libc_abi`）とは別に、カーネル / libc の
/// ヘッダ由来の値を具体値で固定する。`const _` の assert は `cargo check --all-targets` でも評価されるので、
/// `cross-target-check` の aarch64-unknown-linux-gnu でも値が照合される。
#[cfg(test)]
mod abi_values {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    mod linux {
        use crate::sys::O_NONBLOCK;
        use crate::sys::waitid_abi::{P_PID, SI_PID_OFFSET, SigInfoBuf, WEXITED, WNOHANG, WNOWAIT};

        const _: () = assert!(P_PID == 1);
        const _: () = assert!(WEXITED == 4);
        const _: () = assert!(WNOHANG == 1);
        const _: () = assert!(WNOWAIT == 0x0100_0000);
        const _: () = assert!(SI_PID_OFFSET == 16);
        const _: () = assert!(size_of::<SigInfoBuf>() == 128);
        const _: () = assert!(align_of::<SigInfoBuf>() == 8);
        // 本体の `.get(SI_PID_OFFSET..SI_PID_OFFSET + 4)` が `None` にならないことを型検査の時点で保証する。
        const _: () = assert!(SI_PID_OFFSET + size_of::<i32>() <= size_of::<SigInfoBuf>());

        #[test]
        fn mvm4_repair12_4415_waitid_and_nonblock_values_are_fixed() {
            assert_eq!(P_PID, 1);
            assert_eq!(WEXITED, 4);
            assert_eq!(WNOHANG, 1);
            assert_eq!(WNOWAIT, 0x0100_0000);
            assert_eq!(SI_PID_OFFSET, 16);
            assert_eq!(size_of::<SigInfoBuf>(), 128);
            assert_eq!(align_of::<SigInfoBuf>(), 8);
            assert_eq!(O_NONBLOCK, Some(0o4000));
        }
    }

    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    mod poll {
        use crate::sys::poll_imp::{NfdsT, POLLERR, POLLHUP, POLLNVAL, POLLOUT, PollFd};

        const _: () = assert!(POLLOUT == 0x0004);
        const _: () = assert!(POLLERR == 0x0008);
        const _: () = assert!(POLLHUP == 0x0010);
        const _: () = assert!(POLLNVAL == 0x0020);
        const _: () = assert!(size_of::<PollFd>() == 8);
        const _: () = assert!(align_of::<PollFd>() == 4);
        const _: () = assert!(std::mem::offset_of!(PollFd, fd) == 0);
        const _: () = assert!(std::mem::offset_of!(PollFd, events) == 4);
        const _: () = assert!(std::mem::offset_of!(PollFd, revents) == 6);

        #[test]
        fn mvm4_repair12_4415_poll_values_are_fixed() {
            assert_eq!(POLLOUT, 0x0004);
            assert_eq!(POLLERR, 0x0008);
            assert_eq!(POLLHUP, 0x0010);
            assert_eq!(POLLNVAL, 0x0020);
            assert_eq!(size_of::<PollFd>(), 8);
            assert_eq!(align_of::<PollFd>(), 4);
            #[cfg(target_os = "linux")]
            assert_eq!(size_of::<NfdsT>(), 8);
            #[cfg(target_os = "macos")]
            assert_eq!(size_of::<NfdsT>(), 4);
        }
    }
}

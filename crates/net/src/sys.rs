//! `NETLINK_ROUTE` / `NETLINK_NETFILTER` ソケットと、netns の作成・pin（`unshare` / bind `mount` / `umount2`。
//! `crate::netns`。TASK-139.2.1・NET-1）に使う syscall・FFI の薄いラッパー（`crates/net` の `sys` モジュール。
//! `unsafe` 事前承認の範囲。coding-rust.md「unsafe・FFI・syscall」節・オーナー決定
//! [承認](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-5856057084)・
//! [範囲限定](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-5856167174)）。
//!
//! # 呼び出し文脈
//! - `crate::netlink_route::NetlinkRouteSocket`（NET-11・TASK-136.2.1。nf_tables のバッチ送信 TASK-137.3 では protocol だけ
//!   `NETLINK_NETFILTER` に差し替えて再利用する）の `open` / `send` / `recv` が `socket(2)`・`bind(2)`・`getsockname(2)`・
//!   `setsockopt(2)`・`sendto(2)`・`recvfrom(2)`・`poll(2)` を呼ぶために使う。メッセージの組み立て・解釈は `crate::netlink`
//!   のコーデックが担い、ここはバイト列を運ぶだけで中身を解釈しない。
//! - `crate::add_host_dns` の hosts ファイル追記（NET-12・TASK-185.2）は、管理ルートから 1 要素ずつ `openat(2)`
//!   （`O_NOFOLLOW`）で辿って開くために [`open_root_dir`]・[`open_dir_nofollow_at`]・[`open_path_nofollow_at`]・
//!   [`reopen_append`] を使う（パス再解決による TOCTOU を避ける。最終要素は `O_PATH` で種別を確かめてから開き直す）。
//!
//! # 契約（事前承認の条件を満たす設計）
//! - `unsafe fn` はこのモジュールの外へ公開しない。公開するのは安全な関数のみ
//! - すべての `unsafe` ブロック・`unsafe extern "C"` 宣言に `// SAFETY:` で理由と維持すべき不変条件を明記する
//! - 定数は `cfg(target_arch = ...)` ごとに個別に定義し、値が同じでも他アーキテクチャの定義を流用しない。対応外
//!   アーキテクチャでは各ラッパーが [`SysError::Unsupported`] を返す（fail-closed）
//! - 対応 arch は LP64 の x86_64・aarch64 だけで、各 `cfg` に `target_pointer_width = "64"` を含める。
//!   x32 ABI・aarch64 ILP32 は対応外（REPAIR-2）
//! - 戻り値が `-1` のときは直後に `std::io::Error::last_os_error()` で errno を確保する
//! - 送信・受信とも `MSG_DONTWAIT` で、待つのは期限つきの `poll(2)` だけ。残り時間は [`Deadline`]（単調時計の開始時刻＋
//!   全体 timeout）から毎回計算し直し、無期限に待つ経路を持たない（REPAIR-5）
//!
//! # `libc` / `nix` について
//! 本体は `libc` へ切り替えず、必要最小限の `extern "C"` 宣言を自前で持つ（`crates/core/src/sys.rs` と同じ流儀。
//! dependency-policy）。宣言の正しさは `libc`（dev-dependencies のみ）との `const` 評価の照合で守る（子 `libc_abi`。
//! 方式は `docs/design/ffi-libc-check.md`）。`nix` は使わない。
//!
//! # 実装メモ
//! 受信切り詰め検出は `recvfrom(2)` に `MSG_TRUNC` を渡し、戻り値（データグラムの実長）がバッファ長を超えたことで判定する
//! （`msghdr` のレイアウト〔glibc / musl 差〕に依存しない）。受信前の長さ確認（[`peek_datagram_len`]）も同じ仕組みで、
//! `MSG_PEEK | MSG_TRUNC` と長さ 0 のバッファにより、キューから取り除かずに先頭データグラムの実長だけを得る。

#![cfg(target_os = "linux")]

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::time::{Duration, Instant};

pub(crate) mod dial;
pub(crate) mod holder;
pub(crate) mod pasta;
pub(crate) mod process;
pub(crate) mod unix_socket;

/// syscall 失敗の分類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SysError {
    /// 対応外のアーキテクチャ（定数が未定義）。
    Unsupported,
    /// カーネルが返した errno。
    Os(i32),
    /// 受信した送信元アドレスが `sockaddr_nl` でない（長さ不足・`nl_family` 不一致）。
    /// カーネル応答の境界検査で検出し、アドレスの中身は読まない。
    BadSenderAddress,
    /// `getsockname(2)` が返した自ソケットのアドレスが `sockaddr_nl` でない（長さ不足・`nl_family` 不一致）。
    /// アドレスの中身は読まない。
    BadLocalAddress,
}

/// 送信（`sendto`）の EINTR 再試行の上限回数（シグナル嵐で無限ループにしない）。
/// 受信側は回数ではなく [`Deadline`] の残り時間で打ち切る。
const EINTR_RETRY_MAX: u32 = 16;

pub(crate) use consts::{
    EACCES, EAFNOSUPPORT, EAGAIN, EBUSY, EEXIST, EINTR, EINVAL, EISDIR, ELOOP, EMFILE, EMSGSIZE,
    ENFILE, ENOBUFS, ENODEV, ENOENT, ENOMEM, ENOTDIR, EOPNOTSUPP, EPERM, EPROTONOSUPPORT,
    O_DIRECTORY, O_NOCTTY, O_NOFOLLOW, O_NONBLOCK,
};

/// 受信待ち全体の期限（REPAIR-5）。単調時計（`Instant`）の開始時刻と全体 timeout を持ち、
/// 残り時間を毎回 `timeout - 経過時間` で計算し直す。
///
/// `Instant + timeout` を作らないため、`Duration::MAX` のような「期限を `Instant` で表せない」
/// timeout でも同じ式で扱える（EINTR・受信競合で早く戻っても、実際に経過した時間しか減らない）。
/// `NetlinkRouteSocket::recv` が 1 回の呼び出しにつき 1 つ作り、[`wait_readable`] と
/// 受信再試行の両方がこれを基準にする。
#[derive(Debug, Clone, Copy)]
pub(crate) struct Deadline {
    started: Instant,
    timeout: Duration,
}

impl Deadline {
    /// 現在時刻を起点に、全体で `timeout` 待つ期限を作る。
    pub(crate) fn after(timeout: Duration) -> Self {
        Self {
            started: Instant::now(),
            timeout,
        }
    }

    /// 残り時間（期限を過ぎていれば 0）。
    pub(crate) fn remaining(&self) -> Duration {
        remaining_after(self.timeout, self.started.elapsed())
    }
}

/// 全体 `timeout` から経過時間 `elapsed` を引いた残り時間（負にならず 0 で飽和）。
fn remaining_after(timeout: Duration, elapsed: Duration) -> Duration {
    timeout.saturating_sub(elapsed)
}

/// `poll(2)` に渡す待ち時間（ms）。端数は切り上げ（残り 1 ns を 0 ms 待ち＝ビジーループに
/// しない）、`i32::MAX` ms を超える分は飽和させる（呼び出し側が残り時間を再計算して再度待つ）。
fn poll_timeout_ms(remaining: Duration) -> i32 {
    let round_up = u128::from(!remaining.subsec_nanos().is_multiple_of(1_000_000));
    let ms = remaining.as_millis().saturating_add(round_up);
    i32::try_from(ms).unwrap_or(i32::MAX)
}

/// [`wait_readable`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Readiness {
    /// `POLLIN` が立った（データグラムが届いている。他スレッドが先に読む可能性は残る）。
    Readable,
    /// `POLLIN` なしで `POLLERR` / `POLLHUP` / `POLLNVAL` 等だけが立った。`recvfrom` で保留中の
    /// errno を取り出せる。取り出せなかった場合に再度待つと即座に戻り続けるため、呼び出し側は
    /// 待機を続けずエラーにする。
    Exceptional,
    /// 期限までに何も起きなかった。
    TimedOut,
}

// include/linux/socket.h・uapi/linux/netlink.h・uapi/asm-generic/socket.h・poll.h・errno.h の値。
// `SOCK_CLOEXEC` は `O_CLOEXEC` と同値。
#[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
mod consts {
    pub const SUPPORTED: bool = true;
    pub const AF_NETLINK: u16 = 16;
    pub const SOCK_RAW: i32 = 3;
    pub const SOCK_CLOEXEC: i32 = 0o2_000_000;
    pub const NETLINK_ROUTE: i32 = 0;
    pub const NETLINK_NETFILTER: i32 = 12;
    pub const SOL_NETLINK: i32 = 270;
    pub const NETLINK_CAP_ACK: i32 = 10;
    pub const SOL_SOCKET: i32 = 1;
    pub const SO_RCVBUF: i32 = 8;
    pub const NETLINK_EXT_ACK: i32 = 11;
    pub const MSG_PEEK: i32 = 0x02;
    pub const MSG_TRUNC: i32 = 0x20;
    pub const MSG_DONTWAIT: i32 = 0x40;
    pub const POLLIN: i16 = 0x0001;
    pub const EPERM: i32 = 1;
    pub const ENOENT: i32 = 2;
    pub const EINTR: i32 = 4;
    pub const ENOMEM: i32 = 12;
    pub const EAGAIN: i32 = 11;
    pub const EACCES: i32 = 13;
    pub const EBUSY: i32 = 16;
    pub const EEXIST: i32 = 17;
    pub const ENODEV: i32 = 19;
    pub const EINVAL: i32 = 22;
    pub const ENFILE: i32 = 23;
    pub const EMFILE: i32 = 24;
    pub const EPROTONOSUPPORT: i32 = 93;
    pub const EOPNOTSUPP: i32 = 95;
    pub const EAFNOSUPPORT: i32 = 97;
    pub const ENOBUFS: i32 = 105;
    pub const EMSGSIZE: i32 = 90;
    /// `unshare(2)` の network namespace フラグ（`linux/sched.h` の `CLONE_NEWNET`）。
    pub const CLONE_NEWNET: i32 = 0x4000_0000;
    /// `mount(2)` の bind マウント（`linux/mount.h` の `MS_BIND`）。
    pub const MS_BIND: core::ffi::c_ulong = 4096;
    /// `mount(2)` の伝播を private にするフラグ（`linux/mount.h` の `MS_PRIVATE`）。
    pub const MS_PRIVATE: core::ffi::c_ulong = 0x4_0000;
    /// `umount2(2)` の遅延アンマウント（`linux/fs.h` の `MNT_DETACH`）。
    pub const MNT_DETACH: i32 = 2;
    pub const ENOTDIR: i32 = 20;
    pub const EISDIR: i32 = 21;
    pub const ELOOP: i32 = 40;
    // open(2) フラグ（x86_64 は uapi/asm-generic/fcntl.h の既定値をそのまま使う）。
    pub const O_RDONLY: i32 = 0;
    pub const O_RDWR: i32 = 0o2;
    pub const O_NOCTTY: i32 = 0o400;
    pub const O_APPEND: i32 = 0o2000;
    pub const O_NONBLOCK: i32 = 0o4000;
    pub const O_DIRECTORY: i32 = 0o200_000;
    pub const O_NOFOLLOW: i32 = 0o400_000;
    pub const O_CLOEXEC: i32 = 0o2_000_000;
    /// `O_PATH`（asm-generic の 0o10000000。arm64 も上書きしない）。
    pub const O_PATH: i32 = 0o10_000_000;
    /// `openat(2)` のカレントディレクトリ基準（`linux/fcntl.h` の `AT_FDCWD`）。
    pub const AT_FDCWD: i32 = -100;
}

#[cfg(all(target_arch = "aarch64", target_pointer_width = "64"))]
mod consts {
    pub const SUPPORTED: bool = true;
    pub const AF_NETLINK: u16 = 16;
    pub const SOCK_RAW: i32 = 3;
    pub const SOCK_CLOEXEC: i32 = 0o2_000_000;
    pub const NETLINK_ROUTE: i32 = 0;
    pub const NETLINK_NETFILTER: i32 = 12;
    pub const SOL_NETLINK: i32 = 270;
    pub const NETLINK_CAP_ACK: i32 = 10;
    pub const SOL_SOCKET: i32 = 1;
    pub const SO_RCVBUF: i32 = 8;
    pub const NETLINK_EXT_ACK: i32 = 11;
    pub const MSG_PEEK: i32 = 0x02;
    pub const MSG_TRUNC: i32 = 0x20;
    pub const MSG_DONTWAIT: i32 = 0x40;
    pub const POLLIN: i16 = 0x0001;
    pub const EPERM: i32 = 1;
    pub const ENOENT: i32 = 2;
    pub const EINTR: i32 = 4;
    pub const ENOMEM: i32 = 12;
    pub const EAGAIN: i32 = 11;
    pub const EACCES: i32 = 13;
    pub const EBUSY: i32 = 16;
    pub const EEXIST: i32 = 17;
    pub const ENODEV: i32 = 19;
    pub const EINVAL: i32 = 22;
    pub const ENFILE: i32 = 23;
    pub const EMFILE: i32 = 24;
    pub const EPROTONOSUPPORT: i32 = 93;
    pub const EOPNOTSUPP: i32 = 95;
    pub const EAFNOSUPPORT: i32 = 97;
    pub const ENOBUFS: i32 = 105;
    pub const EMSGSIZE: i32 = 90;
    /// `unshare(2)` の network namespace フラグ（`linux/sched.h` の `CLONE_NEWNET`）。
    pub const CLONE_NEWNET: i32 = 0x4000_0000;
    /// `mount(2)` の bind マウント（`linux/mount.h` の `MS_BIND`）。
    pub const MS_BIND: core::ffi::c_ulong = 4096;
    /// `mount(2)` の伝播を private にするフラグ（`linux/mount.h` の `MS_PRIVATE`）。
    pub const MS_PRIVATE: core::ffi::c_ulong = 0x4_0000;
    /// `umount2(2)` の遅延アンマウント（`linux/fs.h` の `MNT_DETACH`）。
    pub const MNT_DETACH: i32 = 2;
    pub const ENOTDIR: i32 = 20;
    pub const EISDIR: i32 = 21;
    pub const ELOOP: i32 = 40;
    // open(2) フラグ。arm64 は uapi/asm/fcntl.h で O_DIRECTORY / O_NOFOLLOW / O_DIRECT / O_LARGEFILE を
    // 上書きする（0o40000 / 0o100000）。x86_64 の値（0o200000 / 0o400000）は aarch64 では O_DIRECT /
    // O_LARGEFILE になり symlink を辿ってしまうため流用しない。その他は asm-generic の既定値。
    pub const O_RDONLY: i32 = 0;
    pub const O_RDWR: i32 = 0o2;
    pub const O_NOCTTY: i32 = 0o400;
    pub const O_APPEND: i32 = 0o2000;
    pub const O_NONBLOCK: i32 = 0o4000;
    pub const O_DIRECTORY: i32 = 0o40_000;
    pub const O_NOFOLLOW: i32 = 0o100_000;
    pub const O_CLOEXEC: i32 = 0o2_000_000;
    /// `O_PATH`（asm-generic の 0o10000000。arm64 も上書きしない）。
    pub const O_PATH: i32 = 0o10_000_000;
    /// `openat(2)` のカレントディレクトリ基準（`linux/fcntl.h` の `AT_FDCWD`）。
    pub const AT_FDCWD: i32 = -100;
}

/// 対応外アーキテクチャ: 値を確認していないためラッパーは `Unsupported` を返し、カーネルへ渡さない。
///
/// errno は実在しない負値を 1 つずつ割り当てる（カーネルの errno は正なので何にも一致せず、
/// 上位の `match` で互いに重複もしない）。それ以外は使われないプレースホルダの 0。
#[cfg(not(all(
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
#[allow(dead_code)]
mod consts {
    pub const SUPPORTED: bool = false;
    pub const AF_NETLINK: u16 = 0;
    pub const SOCK_RAW: i32 = 0;
    pub const SOCK_CLOEXEC: i32 = 0;
    pub const NETLINK_ROUTE: i32 = 0;
    pub const NETLINK_NETFILTER: i32 = 0;
    pub const SOL_NETLINK: i32 = 0;
    pub const NETLINK_CAP_ACK: i32 = 0;
    pub const SOL_SOCKET: i32 = 0;
    pub const SO_RCVBUF: i32 = 0;
    pub const NETLINK_EXT_ACK: i32 = 0;
    pub const MSG_PEEK: i32 = 0;
    pub const MSG_TRUNC: i32 = 0;
    pub const MSG_DONTWAIT: i32 = 0;
    pub const POLLIN: i16 = 0;
    pub const EPERM: i32 = -1;
    pub const ENOENT: i32 = -11;
    pub const EINTR: i32 = -2;
    pub const ENOMEM: i32 = -3;
    pub const EAGAIN: i32 = -4;
    pub const EACCES: i32 = -5;
    pub const EBUSY: i32 = -12;
    pub const EEXIST: i32 = -13;
    pub const ENODEV: i32 = -14;
    pub const EINVAL: i32 = -15;
    pub const ENFILE: i32 = -6;
    pub const EMFILE: i32 = -7;
    pub const EPROTONOSUPPORT: i32 = -8;
    pub const EOPNOTSUPP: i32 = -16;
    pub const EAFNOSUPPORT: i32 = -9;
    pub const ENOBUFS: i32 = -10;
    pub const EMSGSIZE: i32 = -17;
    pub const CLONE_NEWNET: i32 = 0;
    pub const MS_BIND: core::ffi::c_ulong = 0;
    pub const MS_PRIVATE: core::ffi::c_ulong = 0;
    pub const MNT_DETACH: i32 = 0;
    pub const ENOTDIR: i32 = -18;
    pub const EISDIR: i32 = -19;
    pub const ELOOP: i32 = -20;
    pub const O_RDONLY: i32 = 0;
    pub const O_RDWR: i32 = 0;
    pub const O_NOCTTY: i32 = 0;
    pub const O_APPEND: i32 = 0;
    pub const O_NONBLOCK: i32 = 0;
    pub const O_DIRECTORY: i32 = 0;
    pub const O_NOFOLLOW: i32 = 0;
    pub const O_CLOEXEC: i32 = 0;
    pub const O_PATH: i32 = 0;
    pub const AT_FDCWD: i32 = 0;
}

// SAFETY: 以下は Linux の libc（glibc / musl 共通）が公開する C 関数の宣言で、引数・戻り値の型を
// C の原型（各項目のコメントに記載）と一致させている。`ssize_t` / `size_t` はポインタ幅なので
// `isize` / `usize`、`nfds_t` は `unsigned long` なので `c_ulong`、`socklen_t` は u32、
// ポインタ引数は `#[repr(C)]` でサイズを const assert した `SockaddrNl`（12 バイト）・
// `PollFd`（8 バイト）を指す。呼び出し側の不変条件は各 `unsafe` ブロックの SAFETY に記す。
unsafe extern "C" {
    // 原型: `int socket(int domain, int type, int protocol)`。
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    // 原型: `int bind(int fd, const struct sockaddr *addr, socklen_t addrlen)`
    // （`socklen_t` は u32）。
    fn bind(fd: i32, addr: *const SockaddrNl, addrlen: u32) -> i32;
    // 原型: `int getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen)`。
    // `addrlen` は入力で `addr` の確保サイズ、出力でカーネルが返したアドレスの実長。
    fn getsockname(fd: i32, addr: *mut SockaddrNl, addrlen: *mut u32) -> i32;
    // 原型: `ssize_t sendto(int fd, const void *buf, size_t len, int flags,
    // const struct sockaddr *addr, socklen_t addrlen)`（LP64 で `ssize_t` は i64）。
    fn sendto(
        fd: i32,
        buf: *const core::ffi::c_void,
        len: usize,
        flags: i32,
        addr: *const SockaddrNl,
        addrlen: u32,
    ) -> isize;
    // 原型: `ssize_t recvfrom(int fd, void *buf, size_t len, int flags,
    // struct sockaddr *addr, socklen_t *addrlen)`。
    fn recvfrom(
        fd: i32,
        buf: *mut core::ffi::c_void,
        len: usize,
        flags: i32,
        addr: *mut SockaddrNl,
        addrlen: *mut u32,
    ) -> isize;
    // 原型: `int poll(struct pollfd *fds, nfds_t nfds, int timeout)`
    // （`nfds_t` は `unsigned long`）。
    fn poll(fds: *mut PollFd, nfds: core::ffi::c_ulong, timeout: i32) -> i32;
    // 原型: `int setsockopt(int fd, int level, int optname, const void *optval,
    // socklen_t optlen)`（`socklen_t` は u32）。
    fn setsockopt(
        fd: i32,
        level: i32,
        optname: i32,
        optval: *const core::ffi::c_void,
        optlen: u32,
    ) -> i32;
    // 原型: `int unshare(int flags)`。
    fn unshare(flags: i32) -> i32;
    // 原型: `int mount(const char *source, const char *target, const char *filesystemtype,
    // unsigned long mountflags, const void *data)`（`unsigned long` は `c_ulong`）。
    fn mount(
        source: *const core::ffi::c_char,
        target: *const core::ffi::c_char,
        fstype: *const core::ffi::c_char,
        flags: core::ffi::c_ulong,
        data: *const core::ffi::c_void,
    ) -> i32;
    // 原型: `int umount2(const char *target, int flags)`。
    fn umount2(target: *const core::ffi::c_char, flags: i32) -> i32;
    // 原型: `uid_t geteuid(void)`（`uid_t` は u32。失敗しない）。
    fn geteuid() -> u32;
    // 原型: `int openat(int dirfd, const char *pathname, int flags, ...)`。可変長引数（mode）は
    // `O_CREAT` / `O_TMPFILE` のときだけ読まれる。本モジュールはどちらも渡さないため mode を渡さない。
    fn openat(dirfd: i32, path: *const core::ffi::c_char, flags: i32, ...) -> i32;
}

/// `struct sockaddr_nl`（include/uapi/linux/netlink.h。全アーキテクチャ共通の 12 バイト）。
#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

/// `struct pollfd`（include/uapi/asm-generic/poll.h。全アーキテクチャ共通の 8 バイト）。
#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

const _: () = assert!(core::mem::size_of::<SockaddrNl>() == 12);
const _: () = assert!(core::mem::size_of::<PollFd>() == 8);

/// 受信 1 回分の結果（解釈前のメタ情報）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecvMeta {
    /// データグラムの実長（切り詰め時はバッファ長を超えうる）。
    pub len: usize,
    /// バッファに収まらず切り詰められたか。
    pub truncated: bool,
    /// 送信元の `nl_pid`（カーネルは 0）。
    pub sender_pid: u32,
}

fn kernel_addr() -> SockaddrNl {
    SockaddrNl {
        nl_family: consts::AF_NETLINK,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: 0,
    }
}

/// bind 済みソケットのカーネル採番 `nl_pid`（port ID）を `getsockname(2)` で取得する
/// （NET-11）。
///
/// `NetlinkRouteSocket::open_protocol` が bind 直後に呼び、応答の `nlmsg_pid` 照合に使う。
/// 返った値が 0 かの判定は呼び出し側（socket 層）で行い、ここは値を運ぶだけ。アドレス長が
/// `sockaddr_nl` に満たない、または `nl_family` が `AF_NETLINK` でなければ `BadLocalAddress`。
pub(crate) fn local_nl_pid(fd: BorrowedFd<'_>) -> Result<u32, SysError> {
    if !consts::SUPPORTED {
        return Err(SysError::Unsupported);
    }
    let addr_size = core::mem::size_of::<SockaddrNl>() as u32;
    let mut addr = SockaddrNl {
        nl_family: 0,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: 0,
    };
    let mut addrlen = addr_size;
    // SAFETY: `addr`・`addrlen` はスタック上の初期化済みローカルで、入力の `addrlen` は `addr` の
    // 確保サイズ（12）なので、カーネルは `addr` へ 12 バイトを超えて書かない。`fd` は生存中の
    // `BorrowedFd`。出力の `addrlen` と `nl_family` を検証してから `nl_pid` を使う。
    let rc = unsafe { getsockname(fd.as_raw_fd(), &raw mut addr, &raw mut addrlen) };
    if rc < 0 {
        return Err(last_error());
    }
    if addrlen < addr_size || addr.nl_family != consts::AF_NETLINK {
        return Err(SysError::BadLocalAddress);
    }
    Ok(addr.nl_pid)
}

/// 直前の失敗した syscall の errno を `SysError` にする（失敗直後に呼ぶこと）。
fn last_error() -> SysError {
    SysError::Os(io::Error::last_os_error().raw_os_error().unwrap_or(0))
}

/// `NETLINK_ROUTE` の `SOCK_RAW|SOCK_CLOEXEC` ソケットを開く（未 bind）。
///
/// `SOCK_CLOEXEC` により exec 先（コンテナプロセス）へ fd を漏らさない。
pub(crate) fn open_route_socket() -> Result<OwnedFd, SysError> {
    open_socket(consts::NETLINK_ROUTE)
}

/// `NETLINK_NETFILTER`（nf_tables のバッチ送信用。TASK-137.3）の `SOCK_RAW|SOCK_CLOEXEC`
/// ソケットを開く（未 bind）。`SOCK_CLOEXEC` の理由は [`open_route_socket`] と同じ。
pub(crate) fn open_netfilter_socket() -> Result<OwnedFd, SysError> {
    open_socket(consts::NETLINK_NETFILTER)
}

/// netlink の `SOCK_RAW|SOCK_CLOEXEC` ソケットを `protocol`（`NETLINK_*`）で開く。`protocol` は
/// このモジュールの定数だけが渡される（外部入力を渡す経路を公開しない）。
fn open_socket(protocol: i32) -> Result<OwnedFd, SysError> {
    if !consts::SUPPORTED {
        return Err(SysError::Unsupported);
    }
    // SAFETY: 引数はすべて値渡しの整数でポインタを取らない。`protocol` は上の 2 つの公開関数が渡す
    // 定義済み定数のみ。成功時の戻り値は新規 fd で、直後に `OwnedFd` が唯一の所有者となる
    // （二重 close なし）。
    let fd = unsafe {
        socket(
            i32::from(consts::AF_NETLINK),
            consts::SOCK_RAW | consts::SOCK_CLOEXEC,
            protocol,
        )
    };
    if fd < 0 {
        return Err(last_error());
    }
    // SAFETY: `fd` は上で成功した socket が返した、他に所有者のいない有効な fd。
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `NETLINK_EXT_ACK` を有効にする（拡張 ACK の `NLMSGERR_ATTR_MSG` / `OFFS` を受け取る。Linux 4.12 以降）。
/// 失敗（古いカーネルの `ENOPROTOOPT` 等）は呼び出し側が無視して拡張 ACK なしで続ける（NET-11）。
pub(crate) fn enable_ext_ack(fd: BorrowedFd<'_>) -> Result<(), SysError> {
    set_int_option(fd, consts::SOL_NETLINK, consts::NETLINK_EXT_ACK, 1)
}

/// `NETLINK_CAP_ACK` を有効にする（エラー応答が元要求の本体を写さずヘッダのみになる。Linux 4.3 以降）。
pub(crate) fn enable_cap_ack(fd: BorrowedFd<'_>) -> Result<(), SysError> {
    set_int_option(fd, consts::SOL_NETLINK, consts::NETLINK_CAP_ACK, 1)
}

/// 受信バッファを `bytes` に広げる。カーネルは `net.core.rmem_max` で切り詰めてから 2 倍にして使い、成功を返す。
pub(crate) fn set_receive_buffer(fd: BorrowedFd<'_>, bytes: i32) -> Result<(), SysError> {
    set_int_option(fd, consts::SOL_SOCKET, consts::SO_RCVBUF, bytes)
}

/// `int` 値のソケットオプションを `value` にする。`level`・`optname` はこのモジュールの定数だけが
/// 渡される（任意のオプションを渡す経路を公開しない）。
fn set_int_option(
    fd: BorrowedFd<'_>,
    level: i32,
    optname: i32,
    value: i32,
) -> Result<(), SysError> {
    if !consts::SUPPORTED {
        return Err(SysError::Unsupported);
    }
    // SAFETY: `value` はスタック上の初期化済み `i32` で、`optlen` はその `size_of`（4）と一致する。
    // カーネルは呼び出しの間だけ `optval` を読む。`fd` は生存中の `BorrowedFd`。`level` / `optname` は
    // 値渡しの整数で、このモジュールの定義済み定数のみ。
    let rc = unsafe {
        setsockopt(
            fd.as_raw_fd(),
            level,
            optname,
            (&raw const value).cast(),
            core::mem::size_of::<i32>() as u32,
        )
    };
    if rc < 0 { Err(last_error()) } else { Ok(()) }
}

/// `nl_pid = 0`（カーネルが採番）・`nl_groups = 0`（マルチキャスト購読なし）で bind する。
pub(crate) fn bind_kernel_assigned(fd: BorrowedFd<'_>) -> Result<(), SysError> {
    if !consts::SUPPORTED {
        return Err(SysError::Unsupported);
    }
    let addr = kernel_addr();
    // SAFETY: `addr` はスタック上の初期化済み `SockaddrNl` で、`addrlen` はその `size_of`（12）と一致する。
    // `fd` は生存中の `BorrowedFd`。カーネルは呼び出しの間だけ `addr` を読む。
    let rc = unsafe {
        bind(
            fd.as_raw_fd(),
            &raw const addr,
            core::mem::size_of::<SockaddrNl>() as u32,
        )
    };
    if rc < 0 { Err(last_error()) } else { Ok(()) }
}

/// `buf` 全体を 1 データグラムとしてカーネル（`nl_pid = 0`）へ送り、送れたバイト数を返す。
///
/// `MSG_DONTWAIT` で送信キュー詰まりでも待たず `EAGAIN` で失敗する。EINTR は上限回数まで再試行する。
pub(crate) fn send_to_kernel(fd: BorrowedFd<'_>, buf: &[u8]) -> Result<usize, SysError> {
    if !consts::SUPPORTED {
        return Err(SysError::Unsupported);
    }
    let addr = kernel_addr();
    let mut attempts = 0;
    loop {
        // SAFETY: `buf` は借用したスライスで、`buf.len()` バイトが呼び出しの間読み出し可能。`addr` は
        // スタック上の初期化済み `SockaddrNl` で、`addrlen` はその `size_of`（12）と一致する。`fd` は
        // 生存中の `BorrowedFd`。カーネルは両バッファを呼び出しの間だけ読む。
        let n = unsafe {
            sendto(
                fd.as_raw_fd(),
                buf.as_ptr().cast(),
                buf.len(),
                consts::MSG_DONTWAIT,
                &raw const addr,
                core::mem::size_of::<SockaddrNl>() as u32,
            )
        };
        match usize::try_from(n) {
            Ok(sent) => return Ok(sent),
            Err(_) => {
                let e = last_error();
                attempts += 1;
                if e == SysError::Os(consts::EINTR) && attempts < EINTR_RETRY_MAX {
                    continue;
                }
                return Err(e);
            }
        }
    }
}

/// `fd` が読み取り可能になるまで、`deadline` の残り時間だけ待つ。
///
/// 期限を過ぎていても `poll` を 1 回は（0 ms で）呼ぶため、timeout 0 は「届いていれば読む」の
/// 非ブロック確認になる。EINTR・`i32::MAX` ms で飽和した 1 回分の時間切れは、`deadline` から
/// 残り時間を計算し直して待ち直す（全体で `deadline` を超えて待たず、早くも切り上げない）。
// 対応外アーキテクチャでは `POLLIN` がプレースホルダの 0 で、先頭の `SUPPORTED` 判定により
// マスク演算へ到達しない。その構成でだけ出る lint を、その構成に限って許可する。
#[cfg_attr(
    not(all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )),
    allow(clippy::bad_bit_mask)
)]
pub(crate) fn wait_readable(
    fd: BorrowedFd<'_>,
    deadline: &Deadline,
) -> Result<Readiness, SysError> {
    if !consts::SUPPORTED {
        return Err(SysError::Unsupported);
    }
    loop {
        let ms = poll_timeout_ms(deadline.remaining());
        let mut pfd = PollFd {
            fd: fd.as_raw_fd(),
            events: consts::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` はスタック上の初期化済み 1 要素で、`nfds` = 1 と一致する。カーネルは呼び出しの間だけ
        // `revents` を書く。`fd` は生存中の `BorrowedFd`。`ms` は 0 以上で、負値（無期限待ち）を渡さない。
        let r = unsafe { poll(&raw mut pfd, 1, ms) };
        if r > 0 {
            return Ok(if pfd.revents & consts::POLLIN != 0 {
                Readiness::Readable
            } else {
                Readiness::Exceptional
            });
        }
        if r < 0 {
            let e = last_error();
            if e != SysError::Os(consts::EINTR) {
                return Err(e);
            }
        }
        if deadline.remaining().is_zero() {
            return Ok(Readiness::TimedOut);
        }
    }
}

/// 受信キュー先頭のデータグラムの実長を、キューから取り除かずに待たずに返す
/// （`MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT`）。
///
/// 呼び出し側（`NetlinkRouteSocket::recv`）が、上限検証のうえ必要な長さのバッファを確保してから
/// [`recv_from`] で取り出すために使う。届いていなければ `Os(EAGAIN)`、中断は `Os(EINTR)`。
/// 送信元アドレスは取得しない（検証は取り出す [`recv_from`] 側で行う）。
pub(crate) fn peek_datagram_len(fd: BorrowedFd<'_>) -> Result<usize, SysError> {
    if !consts::SUPPORTED {
        return Err(SysError::Unsupported);
    }
    let mut empty = [0u8; 0];
    // SAFETY: `len` に 0 を渡すため、カーネルは `buf` へ 1 バイトも書かない（`empty` の非 null・
    // 整列済みポインタを渡すが参照されない）。`addr`・`addrlen` は両方 null で、`recvfrom(2)` は
    // この組を「送信元アドレスを返さない」指定として扱い、どちらにも書かない。`fd` は生存中の
    // `BorrowedFd`。`MSG_PEEK` のためキューの状態を変えない。
    let n = unsafe {
        recvfrom(
            fd.as_raw_fd(),
            empty.as_mut_ptr().cast(),
            0,
            consts::MSG_PEEK | consts::MSG_TRUNC | consts::MSG_DONTWAIT,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    usize::try_from(n).map_err(|_| last_error())
}

/// 1 データグラムを待たずに受信する（`MSG_DONTWAIT`）。通常は [`wait_readable`] の後に呼ぶ。
///
/// 読み取り可能でなければ（`poll` の後に他スレッドが先に取った場合を含む）`Os(EAGAIN)`、シグナルで
/// 中断されれば `Os(EINTR)` を返す。ここでは再試行せず、呼び出し側が [`Deadline`] の残り時間で
/// 待ち直すかを決める。送信元が netlink アドレスでなければ `BadSenderAddress` で拒否する。
///
/// `MSG_TRUNC` を渡すため、`buf` に収まらない場合も戻り値は実長になり `truncated` が立つ。
pub(crate) fn recv_from(fd: BorrowedFd<'_>, buf: &mut [u8]) -> Result<RecvMeta, SysError> {
    if !consts::SUPPORTED {
        return Err(SysError::Unsupported);
    }
    let addr_size = core::mem::size_of::<SockaddrNl>() as u32;
    let mut addr = SockaddrNl {
        nl_family: 0,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: 0,
    };
    let mut addrlen = addr_size;
    // SAFETY: `buf` は排他借用したスライスで `buf.len()` バイトが書き込み可能（カーネルは `len` を
    // 超えて書かない。`MSG_TRUNC` でも書き込み量は `len` まで）。`addr`・`addrlen` はスタック上の
    // 初期化済みローカルで、`addrlen` は `addr` の確保サイズ（12）を入力として渡すため、カーネルは
    // `addr` へ 12 バイトを超えて書かない。`fd` は生存中の `BorrowedFd`。
    let n = unsafe {
        recvfrom(
            fd.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            consts::MSG_TRUNC | consts::MSG_DONTWAIT,
            &raw mut addr,
            &raw mut addrlen,
        )
    };
    let Ok(n) = usize::try_from(n) else {
        return Err(last_error());
    };
    // カーネルが書いたアドレス長を検証してから `addr` の中身を使う（短ければ `nl_pid` は未設定）。
    if addrlen < addr_size || addr.nl_family != consts::AF_NETLINK {
        return Err(SysError::BadSenderAddress);
    }
    Ok(RecvMeta {
        len: n,
        truncated: n > buf.len(),
        sender_pid: addr.nl_pid,
    })
}

/// 呼び出しスレッドだけを新しい network namespace へ移す（`unshare(CLONE_NEWNET)`。TASK-139.2.1・NET-1）。
///
/// `crate::netns` の使い捨てスレッド内でのみ呼ぶ。`CLONE_NEWUSER` と違いマルチスレッドの
/// プロセスでも合法で、影響は呼び出しスレッド（Linux ではタスク）だけに閉じる。元の namespace へ
/// 戻る手段は持たないので、呼び出したスレッドは用が済んだら終了させること。`CAP_SYS_ADMIN` が必要。
pub(crate) fn unshare_net() -> Result<(), SysError> {
    if !consts::SUPPORTED {
        return Err(SysError::Unsupported);
    }
    // SAFETY: 引数は値渡しの整数 1 つでポインタを取らない。`CLONE_NEWNET` は定義済み定数。
    // カーネル側の副作用は呼び出しスレッドの netns の差し替えのみで、メモリには触れない。
    let rc = unsafe { unshare(consts::CLONE_NEWNET) };
    if rc < 0 { Err(last_error()) } else { Ok(()) }
}

/// `source` を `target` へ bind マウントする（`mount(source, target, NULL, MS_BIND, NULL)`）。
///
/// netns の pin（`/proc/thread-self/ns/net` を通常ファイルへ重ねる）と、その置き場の自分自身への bind にだけ使う。
/// fstype・data は常に NULL で、他のマウント種別・フラグは公開しない。`CAP_SYS_ADMIN` が必要。
pub(crate) fn bind_mount(source: &CStr, target: &CStr) -> Result<(), SysError> {
    if !consts::SUPPORTED {
        return Err(SysError::Unsupported);
    }
    // SAFETY: `source` / `target` は `CStr` なので NUL 終端済みで、この呼び出しの間は借用により
    // 有効。カーネルは文字列を読むだけで保持しない。fstype と data は NULL（`MS_BIND` では無視される
    // 組み合わせ）。フラグは定義済み定数 `MS_BIND` のみ。
    let rc = unsafe {
        mount(
            source.as_ptr(),
            target.as_ptr(),
            core::ptr::null(),
            consts::MS_BIND,
            core::ptr::null(),
        )
    };
    if rc < 0 { Err(last_error()) } else { Ok(()) }
}

/// `target` のマウントの伝播を private にする（`mount(NULL, target, NULL, MS_PRIVATE, NULL)`）。
///
/// netns の pin の置き場（`crate::netns`）にだけ使う。`MS_REC` は付けず、配下のマウントは変えない。
/// マウントポイントでない場合は `EINVAL`（それを含むマウントへは作用しない）。`CAP_SYS_ADMIN` が必要。
pub(crate) fn make_mount_private(target: &CStr) -> Result<(), SysError> {
    if !consts::SUPPORTED {
        return Err(SysError::Unsupported);
    }
    // SAFETY: `target` は NUL 終端済みの `CStr` で、呼び出しの間は借用により有効。カーネルは文字列を読むだけで
    // 保持しない。source・fstype・data は NULL（伝播だけを変える呼び出しでは無視される）。フラグは定義済み定数
    // `MS_PRIVATE` のみで、新しいマウントは作らない。
    let rc = unsafe {
        mount(
            core::ptr::null(),
            target.as_ptr(),
            core::ptr::null(),
            consts::MS_PRIVATE,
            core::ptr::null(),
        )
    };
    if rc < 0 { Err(last_error()) } else { Ok(()) }
}

/// `target` のマウントを遅延アンマウントする（`umount2(target, MNT_DETACH)`）。
/// 使用中でも名前空間から切り離すだけで、参照が尽きたときにカーネルが片付ける。
/// マウントポイントでない場合は `EINVAL`。`CAP_SYS_ADMIN` が必要。
pub(crate) fn unmount_detach(target: &CStr) -> Result<(), SysError> {
    if !consts::SUPPORTED {
        return Err(SysError::Unsupported);
    }
    // SAFETY: `target` は NUL 終端済みの `CStr` で、呼び出しの間は借用により有効。カーネルは文字列を
    // 読むだけで保持しない。フラグは定義済み定数 `MNT_DETACH` のみ。
    let rc = unsafe { umount2(target.as_ptr(), consts::MNT_DETACH) };
    if rc < 0 { Err(last_error()) } else { Ok(()) }
}

/// 実効 UID を返す（`geteuid(2)`。失敗しない）。netns 置き場ディレクトリの所有者確認に使う。
pub(crate) fn effective_uid() -> u32 {
    // SAFETY: 引数なしで失敗せず、メモリにも触れない（POSIX の geteuid は常に成功する）。
    unsafe { geteuid() }
}

/// ルートディレクトリ `/` を `O_RDONLY | O_DIRECTORY | O_CLOEXEC` で開く（引数を取らない）。
///
/// `crate::add_host_dns` が管理ルートを `/` から [`open_dir_nofollow_at`] で 1 要素ずつ辿る起点に使う。
/// 任意のパスを `AT_FDCWD` 基準で開く経路（途中要素の symlink を辿りうる）を公開しないため、
/// 開くのは `/` に固定する。
pub(crate) fn open_root_dir() -> Result<OwnedFd, SysError> {
    open_at_raw(
        consts::AT_FDCWD,
        c"/",
        consts::O_RDONLY | consts::O_DIRECTORY | consts::O_CLOEXEC,
    )
}

/// `dir` 直下の 1 要素 `name` のディレクトリを `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` で開く。
///
/// `name` は `/` を含まない通常の名前（`.`・`..`・空は `EINVAL`）。symlink なら `ELOOP`
/// または `ENOTDIR`（ディレクトリへの symlink）、ディレクトリでなければ `ENOTDIR`。
pub(crate) fn open_dir_nofollow_at(dir: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, SysError> {
    check_single_component(name)?;
    open_at_raw(
        dir.as_raw_fd(),
        name,
        consts::O_RDONLY | consts::O_DIRECTORY | consts::O_NOFOLLOW | consts::O_CLOEXEC,
    )
}

/// `dir` 直下の 1 要素 `name` を `O_PATH | O_NOFOLLOW | O_CLOEXEC` で開く（中身は開かない・作成しない）。
///
/// `O_PATH` は対象のドライバの `open()` を呼ばずに位置だけを得るため、キャラクタ / ブロックデバイス・FIFO
/// でも副作用が無い。symlink は辿らずリンク自体の fd になる（種別判定は呼び出し側が `fstat` で行う）。
/// 無ければ `ENOENT`。読み書きには種別を確かめた後で [`reopen_append`] で開き直す。
pub(crate) fn open_path_nofollow_at(dir: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, SysError> {
    check_single_component(name)?;
    open_at_raw(
        dir.as_raw_fd(),
        name,
        consts::O_PATH | consts::O_NOFOLLOW | consts::O_CLOEXEC,
    )
}

/// `dir` 直下の 1 要素 `name` のディレクトリを `O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` で開く。
///
/// 読み取り権限が無い（`--x` のみの）ディレクトリでも位置を固定でき、中身は読めない。symlink は
/// 辿らず `ELOOP` または `ENOTDIR`、ディレクトリでなければ `ENOTDIR`。pasta のバイナリの祖先連鎖の検証
/// （`pasta::binary`。NET-9・PLUG-11）が `/` から 1 要素ずつ辿るのに使う。
pub(crate) fn open_dir_path_nofollow_at(
    dir: BorrowedFd<'_>,
    name: &CStr,
) -> Result<OwnedFd, SysError> {
    check_single_component(name)?;
    open_at_raw(
        dir.as_raw_fd(),
        name,
        consts::O_PATH | consts::O_DIRECTORY | consts::O_NOFOLLOW | consts::O_CLOEXEC,
    )
}

/// `dir` 直下の 1 要素 `name` を `O_PATH | O_CLOEXEC` で開く（symlink は辿って実体を固定する・作成しない）。
///
/// 最終要素が symlink のときに実体を 1 回だけ固定するために使う（`pasta::binary`。NET-9）。ループは
/// `ELOOP`、不在（dangling）は `ENOENT`。
pub(crate) fn open_path_follow_at(dir: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, SysError> {
    check_single_component(name)?;
    open_at_raw(dir.as_raw_fd(), name, consts::O_PATH | consts::O_CLOEXEC)
}

/// `O_PATH` の fd `path_fd` が指すファイルを `/proc/self/fd/<fd>` 経由で
/// `O_RDWR | O_APPEND | O_NOCTTY | O_NONBLOCK | O_CLOEXEC` で開き直す（作成しない）。
///
/// `/proc/self/fd/<fd>` は fd が保持する実体（dentry とマウント）を直接指す magic link で、パスを
/// 再解決しない。呼び出し側は事前に `path_fd` が通常ファイルであることを確かめ、開き直した fd の
/// (dev, ino) が `path_fd` と一致することも確かめる。procfs が無ければ失敗する（fail-closed）。
pub(crate) fn reopen_append(path_fd: BorrowedFd<'_>) -> Result<OwnedFd, SysError> {
    let path = std::ffi::CString::new(format!("/proc/self/fd/{}", path_fd.as_raw_fd()))
        .map_err(|_| SysError::Os(consts::EINVAL))?;
    open_at_raw(
        consts::AT_FDCWD,
        &path,
        consts::O_RDWR
            | consts::O_APPEND
            | consts::O_NOCTTY
            | consts::O_NONBLOCK
            | consts::O_CLOEXEC,
    )
}

/// `openat` に渡す名前が 1 要素（`/` を含まない・空 / `.` / `..` でない）であることを確認する。
/// 複数要素を渡すと途中要素の symlink を辿ってしまうため、ラッパーの入口で拒否する。
fn check_single_component(name: &CStr) -> Result<(), SysError> {
    let b = name.to_bytes();
    if b.is_empty() || b == b"." || b == b".." || b.contains(&b'/') {
        return Err(SysError::Os(consts::EINVAL));
    }
    Ok(())
}

/// `openat(dirfd, path, flags)` を呼び、成功時の fd を `OwnedFd` にする。`flags` はこのモジュールの
/// 定数の組み合わせだけが渡される（`O_CREAT` / `O_TMPFILE` を含まないので mode は渡さない）。
fn open_at_raw(dirfd: i32, path: &CStr, flags: i32) -> Result<OwnedFd, SysError> {
    if !consts::SUPPORTED {
        return Err(SysError::Unsupported);
    }
    // SAFETY: `path` は NUL 終端済みの `CStr` で、呼び出しの間は借用により有効（カーネルは読むだけで
    // 保持しない）。`dirfd` は呼び出し側が借用している生存中の fd（`BorrowedFd`）か `AT_FDCWD`
    // （このとき `path` はモジュール内で組み立てた絶対パス `/` または `/proc/self/fd/<n>` に限る）。`flags` に `O_CREAT` / `O_TMPFILE` を含まないため
    // 可変長引数 mode は読まれない。
    let fd = unsafe { openat(dirfd, path.as_ptr(), flags) };
    if fd < 0 {
        return Err(last_error());
    }
    // SAFETY: `fd` は直前の openat が返した非負の新規 fd で他に所有者がおらず、ここで `OwnedFd` が
    // 唯一の所有者になる（二重 close なし）。
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd as _;

    /// NET-11: arch 別定数の具体値とレイアウト。
    #[test]
    fn constants_and_layout() {
        assert_eq!(consts::AF_NETLINK, 16);
        assert_eq!(consts::SOCK_RAW, 3);
        assert_eq!(consts::SOCK_CLOEXEC, 0x80000);
        assert_eq!(consts::NETLINK_ROUTE, 0);
        assert_eq!(consts::SOL_NETLINK, 270);
        assert_eq!(consts::NETLINK_CAP_ACK, 10);
        assert_eq!(consts::NETLINK_EXT_ACK, 11);
        assert_eq!(consts::MSG_PEEK, 0x02);
        assert_eq!(consts::MSG_TRUNC, 0x20);
        assert_eq!(consts::MSG_DONTWAIT, 0x40);
        assert_eq!(consts::POLLIN, 1);
        assert_eq!(consts::EINTR, 4);
        assert_eq!(consts::EAGAIN, 11);
        assert_eq!(consts::ENOENT, 2);
        assert_eq!(consts::EBUSY, 16);
        assert_eq!(consts::EEXIST, 17);
        assert_eq!(consts::ENODEV, 19);
        assert_eq!(consts::EINVAL, 22);
        assert_eq!(consts::EOPNOTSUPP, 95);
        assert_eq!(consts::CLONE_NEWNET, 0x4000_0000);
        assert_eq!(consts::MS_BIND, 4096);
        assert_eq!(consts::MS_PRIVATE, 0x4_0000);
        assert_eq!(consts::MNT_DETACH, 2);
        assert_eq!(consts::ENOTDIR, 20);
        assert_eq!(consts::EISDIR, 21);
        assert_eq!(consts::ELOOP, 40);
        assert_eq!(consts::O_RDWR, 2);
        assert_eq!(consts::O_APPEND, 0o2000);
        assert_eq!(consts::O_CLOEXEC, 0o2_000_000);
        assert_eq!(consts::AT_FDCWD, -100);
        assert_eq!(consts::O_PATH, 0o10_000_000);
        #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
        assert_eq!(
            (consts::O_DIRECTORY, consts::O_NOFOLLOW),
            (0o200_000, 0o400_000)
        );
        #[cfg(all(target_arch = "aarch64", target_pointer_width = "64"))]
        assert_eq!(
            (consts::O_DIRECTORY, consts::O_NOFOLLOW),
            (0o40_000, 0o100_000)
        );
        assert_eq!(core::mem::size_of::<SockaddrNl>(), 12);
        assert_eq!(core::mem::size_of::<PollFd>(), 8);
    }

    /// NET-11: 実カーネルで route ソケットに EXT_ACK / CAP_ACK を設定できる（4.12 以降のカーネル前提）。
    #[test]
    fn enable_ack_options_on_route_socket() {
        let fd = open_route_socket().expect("open");
        enable_ext_ack(fd.as_fd()).expect("ext ack");
        enable_cap_ack(fd.as_fd()).expect("cap ack");
    }

    /// NET-11: bind 後に `getsockname` で得た `nl_pid` は 0 でなく、ソケットごとに異なる。
    #[test]
    fn local_nl_pid_after_bind_is_nonzero_and_distinct() {
        let a = open_route_socket().expect("open a");
        bind_kernel_assigned(a.as_fd()).expect("bind a");
        let b = open_route_socket().expect("open b");
        bind_kernel_assigned(b.as_fd()).expect("bind b");
        let pa = local_nl_pid(a.as_fd()).expect("pid a");
        let pb = local_nl_pid(b.as_fd()).expect("pid b");
        assert_ne!(pa, 0);
        assert_ne!(pb, 0);
        assert_ne!(pa, pb);
    }

    /// NET-11・REPAIR-5: 何も届いていない socket の `wait_readable` は期限まで待って `TimedOut` を返す
    /// （早く切り上げず、無期限にも待たない）。
    #[test]
    fn wait_readable_times_out() {
        let fd = open_route_socket().expect("open");
        bind_kernel_assigned(fd.as_fd()).expect("bind");
        let t = Instant::now();
        let deadline = Deadline::after(Duration::from_millis(50));
        assert_eq!(
            wait_readable(fd.as_fd(), &deadline),
            Ok(Readiness::TimedOut)
        );
        assert!(t.elapsed() >= Duration::from_millis(50));
        assert!(t.elapsed() < Duration::from_secs(5));
        assert_eq!(deadline.remaining(), Duration::ZERO);
    }

    /// NET-11・REPAIR-5: timeout 0 は待たずに `TimedOut`、届いていない socket の `recv_from` は
    /// 待たずに `EAGAIN`（`MSG_DONTWAIT`）。
    #[test]
    fn zero_timeout_and_empty_recv_do_not_block() {
        let fd = open_route_socket().expect("open");
        bind_kernel_assigned(fd.as_fd()).expect("bind");
        let t = Instant::now();
        let deadline = Deadline::after(Duration::ZERO);
        assert_eq!(
            wait_readable(fd.as_fd(), &deadline),
            Ok(Readiness::TimedOut)
        );
        let mut buf = [0u8; 64];
        assert_eq!(
            recv_from(fd.as_fd(), &mut buf),
            Err(SysError::Os(consts::EAGAIN))
        );
        assert!(t.elapsed() < Duration::from_secs(5));
    }

    /// NET-11: 何も届いていない socket の `peek_datagram_len` は待たずに `EAGAIN`。
    #[test]
    fn peek_on_empty_socket_does_not_block() {
        let fd = open_route_socket().expect("open");
        bind_kernel_assigned(fd.as_fd()).expect("bind");
        let t = Instant::now();
        assert_eq!(
            peek_datagram_len(fd.as_fd()),
            Err(SysError::Os(consts::EAGAIN))
        );
        assert!(t.elapsed() < Duration::from_secs(5));
    }

    /// NET-11: `peek_datagram_len` はデータグラムを取り除かずに実長を返し、続く `recv_from` が
    /// 同じ長さのデータグラムを取り出す。小さいバッファでは `truncated` が立ち実長が返る。
    #[test]
    fn peek_reports_full_length_without_consuming() {
        // NLM_F_REQUEST|NLM_F_ACK だけの RTM_GETLINK（ifinfomsg なし）。カーネルは NLMSG_ERROR
        // 1 件（ヘッダ 16 + errno 4 + 元ヘッダ 16 = 36 バイト）を返す。
        let mut req = Vec::new();
        req.extend_from_slice(&16u32.to_ne_bytes());
        req.extend_from_slice(&18u16.to_ne_bytes());
        req.extend_from_slice(&(0x01u16 | 0x04u16).to_ne_bytes());
        req.extend_from_slice(&9u32.to_ne_bytes());
        req.extend_from_slice(&0u32.to_ne_bytes());
        let fd = open_route_socket().expect("open");
        bind_kernel_assigned(fd.as_fd()).expect("bind");
        assert_eq!(send_to_kernel(fd.as_fd(), &req), Ok(16));
        let deadline = Deadline::after(Duration::from_secs(5));
        assert_eq!(
            wait_readable(fd.as_fd(), &deadline),
            Ok(Readiness::Readable)
        );
        assert_eq!(peek_datagram_len(fd.as_fd()), Ok(36));
        let mut small = [0u8; 8];
        assert_eq!(
            recv_from(fd.as_fd(), &mut small),
            Ok(RecvMeta {
                len: 36,
                truncated: true,
                sender_pid: 0
            })
        );
        assert_eq!(
            peek_datagram_len(fd.as_fd()),
            Err(SysError::Os(consts::EAGAIN))
        );
    }

    /// REPAIR-5: 残り時間は `timeout - 経過時間` で、0 未満にならない。`Instant` で期限を表せない
    /// `Duration::MAX` でも、経過した分だけが減る（EINTR・受信競合で早戻りしても短縮されない）。
    #[test]
    fn remaining_after_subtracts_only_elapsed_time() {
        let s = Duration::from_secs;
        assert_eq!(remaining_after(s(10), s(3)), s(7));
        assert_eq!(remaining_after(s(10), s(10)), Duration::ZERO);
        assert_eq!(remaining_after(s(10), s(11)), Duration::ZERO);
        assert_eq!(
            remaining_after(Duration::MAX, s(1)),
            Duration::MAX - Duration::from_secs(1)
        );
        assert!(Deadline::after(Duration::MAX).remaining() > s(u64::MAX / 2));
        assert_eq!(Deadline::after(Duration::ZERO).remaining(), Duration::ZERO);
    }

    /// REPAIR-5: `poll` へ渡す ms は端数切り上げ・`i32::MAX` 飽和で、負値（無期限待ち）にならない。
    #[test]
    fn poll_timeout_ms_rounds_up_and_saturates() {
        assert_eq!(poll_timeout_ms(Duration::ZERO), 0);
        assert_eq!(poll_timeout_ms(Duration::from_nanos(1)), 1);
        assert_eq!(poll_timeout_ms(Duration::from_millis(50)), 50);
        assert_eq!(poll_timeout_ms(Duration::from_micros(50_001)), 51);
        assert_eq!(
            poll_timeout_ms(Duration::from_millis(i32::MAX as u64)),
            i32::MAX
        );
        assert_eq!(
            poll_timeout_ms(Duration::from_millis(i32::MAX as u64 + 1)),
            i32::MAX
        );
        assert_eq!(poll_timeout_ms(Duration::MAX), i32::MAX);
    }

    /// NET-12・TASK-185.2: openat ラッパーは 1 要素の名前だけを受け付け、ディレクトリは symlink・不在・
    /// 種別違いを errno で返す。最終要素は `O_PATH` で（symlink・ディレクトリでも中身を開かずに）得て、
    /// 開き直しは通常ファイルなら追記用、ディレクトリなら `EISDIR`。何も作成しない。
    #[test]
    fn openat_wrappers_follow_no_symlink_and_create_nothing() {
        use std::io::Write as _;
        use std::os::unix::fs::MetadataExt as _;
        let dir = std::env::temp_dir().join(format!("fc-net-sys-openat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("f"), b"x").unwrap();
        std::os::unix::fs::symlink(dir.join("f"), dir.join("lnk")).unwrap();
        std::os::unix::fs::symlink(dir.join("sub"), dir.join("dlnk")).unwrap();
        let mut cur = open_root_dir().unwrap();
        for c in std::fs::canonicalize(&dir).unwrap().components().skip(1) {
            let name = std::ffi::CString::new(c.as_os_str().as_encoded_bytes()).unwrap();
            cur = open_dir_nofollow_at(cur.as_fd(), &name).unwrap();
        }
        let r = cur.as_fd();

        // NET-9: O_PATH 版のディレクトリ open は symlink を辿らず、追従版は実体を固定する。
        assert!(open_dir_path_nofollow_at(r, c"sub").is_ok());
        assert_eq!(
            open_dir_path_nofollow_at(r, c"dlnk").err(),
            Some(SysError::Os(ENOTDIR))
        );
        assert_eq!(
            open_dir_path_nofollow_at(r, c"f").err(),
            Some(SysError::Os(ENOTDIR))
        );
        let followed = std::fs::File::from(open_path_follow_at(r, c"lnk").unwrap());
        assert!(followed.metadata().unwrap().file_type().is_file());
        assert_eq!(
            open_path_follow_at(r, c"none").err(),
            Some(SysError::Os(ENOENT))
        );
        assert_eq!(
            open_path_follow_at(r, c"a/b").err(),
            Some(SysError::Os(EINVAL))
        );

        assert!(open_dir_nofollow_at(r, c"sub").is_ok());
        // O_DIRECTORY と O_NOFOLLOW の併用では、ディレクトリへの symlink は ENOTDIR になる（Linux）。
        assert_eq!(
            open_dir_nofollow_at(r, c"dlnk").err(),
            Some(SysError::Os(ENOTDIR))
        );
        assert_eq!(
            open_dir_nofollow_at(r, c"f").err(),
            Some(SysError::Os(ENOTDIR))
        );
        // O_PATH | O_NOFOLLOW は symlink 自体の fd を返す（辿らない）。
        let l = std::fs::File::from(open_path_nofollow_at(r, c"lnk").unwrap());
        assert!(l.metadata().unwrap().file_type().is_symlink());
        assert_eq!(
            open_path_nofollow_at(r, c"none").err(),
            Some(SysError::Os(ENOENT))
        );
        assert!(!dir.join("none").exists());
        let d = open_path_nofollow_at(r, c"sub").unwrap();
        assert_eq!(reopen_append(d.as_fd()).err(), Some(SysError::Os(EISDIR)));

        let p = open_path_nofollow_at(r, c"f").unwrap();
        let pm = std::fs::File::from(p.try_clone().unwrap())
            .metadata()
            .unwrap();
        let mut w = std::fs::File::from(reopen_append(p.as_fd()).unwrap());
        let wm = w.metadata().unwrap();
        assert_eq!((wm.dev(), wm.ino()), (pm.dev(), pm.ino()));
        w.write_all(b"y").unwrap();
        assert_eq!(std::fs::read(dir.join("f")).unwrap(), b"xy");

        for bad in [c"", c".", c"..", c"sub/x", c"dlnk/x"] {
            assert_eq!(
                open_dir_nofollow_at(r, bad).err(),
                Some(SysError::Os(EINVAL))
            );
            assert_eq!(
                open_path_nofollow_at(r, bad).err(),
                Some(SysError::Os(EINVAL))
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// 自前 FFI 宣言と `libc`（dev-dependencies のみ。`=0.2.189`）の `const` 評価による機械照合
/// （MVM-4・REPAIR-7・REPAIR-12。方式は `docs/design/ffi-libc-check.md`）。
///
/// 宣言の誤りは分離・特権の欠陥になり得る（`CLONE_NEWNET`・`MS_BIND`・`O_NOFOLLOW` など）ため、食い違えば
/// ビルドが失敗する（fail-closed）。関数は呼ばず型だけを比べるので `unsafe` は足さない。
/// `consts` はアーキごとの cfg で 1 つだけ有効なので、`libc` の値はそのターゲットのものと比べられる。
///
/// 対象外（黙って省かない）:
/// - 対応外アーキテクチャの `consts`: カーネルへ渡さないプレースホルダ（`SUPPORTED = false`）で、意図的に
///   `libc` と一致しない。そのため本モジュールの cfg は対応アーキ（LP64 の x86_64・aarch64）に限る
/// - `consts::SUPPORTED`・`EINTR_RETRY_MAX`・`Deadline`・`poll_timeout_ms`・`RecvMeta`・安全なラッパー群:
///   FFI の宣言ではない
/// - `SockaddrNl::nl_pad` のオフセット: `libc::sockaddr_nl` の `nl_pad` は非公開（`Padding`）で `offset_of!`
///   できない。`nl_family`・`nl_pid` のオフセット一致と自前側の `nl_pad` のオフセットで代わりに押さえる
/// - `bind` / `getsockname` / `sendto` / `recvfrom` の `sockaddr` 引数: C の原型は `struct sockaddr *` で、
///   netlink では `sockaddr_nl` を渡すのが通常の用法。自前は `SockaddrNl` を指し、構造体の同一性は下の
///   `sockaddr_nl` の照合が保証する
#[cfg(all(
    test,
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod libc_abi {
    use super::{
        PollFd, SockaddrNl, bind, consts, geteuid, getsockname, mount, openat, poll, recvfrom,
        sendto, setsockopt, socket, umount2, unshare,
    };
    use core::mem::{align_of, offset_of, size_of};

    // 定数（46 件。`AF_NETLINK` は下で別扱い）。
    const _: () = {
        assert!(consts::SOCK_RAW == libc::SOCK_RAW);
        assert!(consts::SOCK_CLOEXEC == libc::SOCK_CLOEXEC);
        assert!(consts::NETLINK_ROUTE == libc::NETLINK_ROUTE);
        assert!(consts::NETLINK_NETFILTER == libc::NETLINK_NETFILTER);
        assert!(consts::SOL_NETLINK == libc::SOL_NETLINK);
        assert!(consts::NETLINK_CAP_ACK == libc::NETLINK_CAP_ACK);
        assert!(consts::SOL_SOCKET == libc::SOL_SOCKET);
        assert!(consts::SO_RCVBUF == libc::SO_RCVBUF);
        assert!(consts::NETLINK_EXT_ACK == libc::NETLINK_EXT_ACK);
        assert!(consts::MSG_PEEK == libc::MSG_PEEK);
        assert!(consts::MSG_TRUNC == libc::MSG_TRUNC);
        assert!(consts::MSG_DONTWAIT == libc::MSG_DONTWAIT);
        assert!(consts::POLLIN == libc::POLLIN);
        assert!(consts::EPERM == libc::EPERM);
        assert!(consts::ENOENT == libc::ENOENT);
        assert!(consts::EINTR == libc::EINTR);
        assert!(consts::ENOMEM == libc::ENOMEM);
        assert!(consts::EAGAIN == libc::EAGAIN);
        assert!(consts::EACCES == libc::EACCES);
        assert!(consts::EBUSY == libc::EBUSY);
        assert!(consts::EEXIST == libc::EEXIST);
        assert!(consts::ENODEV == libc::ENODEV);
        assert!(consts::EINVAL == libc::EINVAL);
        assert!(consts::ENFILE == libc::ENFILE);
        assert!(consts::EMFILE == libc::EMFILE);
        assert!(consts::EPROTONOSUPPORT == libc::EPROTONOSUPPORT);
        assert!(consts::EOPNOTSUPP == libc::EOPNOTSUPP);
        assert!(consts::EAFNOSUPPORT == libc::EAFNOSUPPORT);
        assert!(consts::ENOBUFS == libc::ENOBUFS);
        assert!(consts::EMSGSIZE == libc::EMSGSIZE);
        assert!(consts::CLONE_NEWNET == libc::CLONE_NEWNET);
        assert!(consts::MS_BIND == libc::MS_BIND);
        assert!(consts::MS_PRIVATE == libc::MS_PRIVATE);
        assert!(consts::MNT_DETACH == libc::MNT_DETACH);
        assert!(consts::ENOTDIR == libc::ENOTDIR);
        assert!(consts::EISDIR == libc::EISDIR);
        assert!(consts::ELOOP == libc::ELOOP);
        assert!(consts::O_RDONLY == libc::O_RDONLY);
        assert!(consts::O_RDWR == libc::O_RDWR);
        assert!(consts::O_NOCTTY == libc::O_NOCTTY);
        assert!(consts::O_APPEND == libc::O_APPEND);
        assert!(consts::O_NONBLOCK == libc::O_NONBLOCK);
        assert!(consts::O_DIRECTORY == libc::O_DIRECTORY);
        assert!(consts::O_NOFOLLOW == libc::O_NOFOLLOW);
        assert!(consts::O_CLOEXEC == libc::O_CLOEXEC);
        assert!(consts::O_PATH == libc::O_PATH);
        assert!(consts::AT_FDCWD == libc::AT_FDCWD);
    };

    // `AF_NETLINK` は自前が `u16`（`sockaddr_nl.nl_family` と同幅）、`libc` は `c_int`。切り詰めを隠さず、
    // 範囲外なら評価エラーにして `u16` で比べる。
    const fn family(v: libc::c_int) -> u16 {
        assert!(v >= 0 && v <= 0xffff);
        v as u16
    }
    const _: () = assert!(consts::AF_NETLINK == family(libc::AF_NETLINK));
    const _: () = assert!(size_of::<u16>() == size_of::<libc::sa_family_t>());

    // `struct sockaddr_nl`。
    const _: () = {
        assert!(size_of::<SockaddrNl>() == size_of::<libc::sockaddr_nl>());
        assert!(align_of::<SockaddrNl>() == align_of::<libc::sockaddr_nl>());
        assert!(offset_of!(SockaddrNl, nl_family) == offset_of!(libc::sockaddr_nl, nl_family));
        assert!(offset_of!(SockaddrNl, nl_pid) == offset_of!(libc::sockaddr_nl, nl_pid));
        assert!(offset_of!(SockaddrNl, nl_groups) == offset_of!(libc::sockaddr_nl, nl_groups));
        // `nl_pad` は libc 側が非公開のため、自前のオフセットと型の幅だけを固定する。
        assert!(offset_of!(SockaddrNl, nl_pad) == 2);
        assert!(size_of::<u16>() == size_of::<libc::c_ushort>());
        assert!(size_of::<u32>() == size_of::<libc::__u32>());
    };

    // `struct pollfd`。
    const _: () = {
        assert!(size_of::<PollFd>() == size_of::<libc::pollfd>());
        assert!(align_of::<PollFd>() == align_of::<libc::pollfd>());
        assert!(offset_of!(PollFd, fd) == offset_of!(libc::pollfd, fd));
        assert!(offset_of!(PollFd, events) == offset_of!(libc::pollfd, events));
        assert!(offset_of!(PollFd, revents) == offset_of!(libc::pollfd, revents));
        assert!(size_of::<i32>() == size_of::<libc::c_int>());
        assert!(size_of::<i16>() == size_of::<libc::c_short>());
    };

    // 関数の型（12 件）。
    const _: unsafe extern "C" fn(libc::c_int, libc::c_int, libc::c_int) -> libc::c_int = socket;
    const _: unsafe extern "C" fn(libc::c_int, libc::c_int, libc::c_int) -> libc::c_int =
        libc::socket;

    const _: unsafe extern "C" fn(libc::c_int, *const SockaddrNl, libc::socklen_t) -> libc::c_int =
        bind;
    const _: unsafe extern "C" fn(
        libc::c_int,
        *const libc::sockaddr,
        libc::socklen_t,
    ) -> libc::c_int = libc::bind;

    const _: unsafe extern "C" fn(
        libc::c_int,
        *mut SockaddrNl,
        *mut libc::socklen_t,
    ) -> libc::c_int = getsockname;
    const _: unsafe extern "C" fn(
        libc::c_int,
        *mut libc::sockaddr,
        *mut libc::socklen_t,
    ) -> libc::c_int = libc::getsockname;

    const _: unsafe extern "C" fn(
        libc::c_int,
        *const libc::c_void,
        libc::size_t,
        libc::c_int,
        *const SockaddrNl,
        libc::socklen_t,
    ) -> libc::ssize_t = sendto;
    const _: unsafe extern "C" fn(
        libc::c_int,
        *const libc::c_void,
        libc::size_t,
        libc::c_int,
        *const libc::sockaddr,
        libc::socklen_t,
    ) -> libc::ssize_t = libc::sendto;

    const _: unsafe extern "C" fn(
        libc::c_int,
        *mut libc::c_void,
        libc::size_t,
        libc::c_int,
        *mut SockaddrNl,
        *mut libc::socklen_t,
    ) -> libc::ssize_t = recvfrom;
    const _: unsafe extern "C" fn(
        libc::c_int,
        *mut libc::c_void,
        libc::size_t,
        libc::c_int,
        *mut libc::sockaddr,
        *mut libc::socklen_t,
    ) -> libc::ssize_t = libc::recvfrom;

    const _: unsafe extern "C" fn(*mut PollFd, libc::nfds_t, libc::c_int) -> libc::c_int = poll;
    const _: unsafe extern "C" fn(*mut libc::pollfd, libc::nfds_t, libc::c_int) -> libc::c_int =
        libc::poll;

    const _: unsafe extern "C" fn(
        libc::c_int,
        libc::c_int,
        libc::c_int,
        *const libc::c_void,
        libc::socklen_t,
    ) -> libc::c_int = setsockopt;
    const _: unsafe extern "C" fn(
        libc::c_int,
        libc::c_int,
        libc::c_int,
        *const libc::c_void,
        libc::socklen_t,
    ) -> libc::c_int = libc::setsockopt;

    const _: unsafe extern "C" fn(libc::c_int) -> libc::c_int = unshare;
    const _: unsafe extern "C" fn(libc::c_int) -> libc::c_int = libc::unshare;

    const _: unsafe extern "C" fn(
        *const libc::c_char,
        *const libc::c_char,
        *const libc::c_char,
        libc::c_ulong,
        *const libc::c_void,
    ) -> libc::c_int = mount;
    const _: unsafe extern "C" fn(
        *const libc::c_char,
        *const libc::c_char,
        *const libc::c_char,
        libc::c_ulong,
        *const libc::c_void,
    ) -> libc::c_int = libc::mount;

    const _: unsafe extern "C" fn(*const libc::c_char, libc::c_int) -> libc::c_int = umount2;
    const _: unsafe extern "C" fn(*const libc::c_char, libc::c_int) -> libc::c_int = libc::umount2;

    const _: unsafe extern "C" fn() -> libc::uid_t = geteuid;
    const _: unsafe extern "C" fn() -> libc::uid_t = libc::geteuid;

    // `openat` は自前も `libc` も可変長（mode）。
    const _: unsafe extern "C" fn(
        libc::c_int,
        *const libc::c_char,
        libc::c_int,
        ...
    ) -> libc::c_int = openat;
    const _: unsafe extern "C" fn(
        libc::c_int,
        *const libc::c_char,
        libc::c_int,
        ...
    ) -> libc::c_int = libc::openat;
}

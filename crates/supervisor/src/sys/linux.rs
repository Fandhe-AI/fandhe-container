//! Linux 向け capability / credential syscall の薄いラッパー（`unsafe` 事前承認の範囲。coding-rust.md「unsafe・FFI・
//! syscall」節・オーナー決定〔[#4](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-5856057084)・
//! [範囲限定](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-5856167174)〕）。
//!
//! # 役割と呼び出し文脈
//! `privilege::elevate`（SUP-14・SEC-1・TASK-171.1.3・MS-9）が縮退計画（`ReductionPlan::steps`）を適用する際に
//! 呼ぶ。方式（特権ランチャー + ambient〔file capability〕／setuid root）は #1454 のオーナー判断で承認済み。
//! `crates/core/src/sys.rs` の同等関数は `pub(crate)` で crate をまたげないため、supervisor 側に同等のものを持つ
//! （重複は #1454 で許容済み。依存は増やさない）。
//! `privilege::detach_session`（SUP-14 の要素 (B)。TASK-171.2）向けに、新しいセッションを作る `setsid(2)` も持つ。
//!
//! # 不変条件
//! - `unsafe` は本モジュール内に閉じ、公開するのは安全な関数のみ（`unsafe fn` を外へ出さない）。
//! - capability / keepcaps の操作は呼び出したスレッドだけに効く。`setresuid` 等は glibc / musl のラッパーが全スレッドへ
//!   配る。呼び出し元（`privilege::elevate`）が単一スレッドであることを確認してから使う。
//! - 対応 arch は LP64 の x86_64・aarch64 のみ。`syscall(2)` / `prctl(2)` の宣言・それを使う関数・制御チャネル用 FFI は
//!   同じ cfg に限り、それ以外では仮の番号や食い違う ABI を発行せず `Unsupported` を返す（fail-closed。SUP-6・MVM-4）。
//!   他 arch の番号は流用しない。詳細は `syscall_ffi`・`control_ffi`・`arch` と各関数の doc。
//! - 引数はすべて整数または呼び出しの間有効なスタック上の `#[repr(C)]` 値で、`-1` 戻り時は直後に
//!   `io::Error::last_os_error()` を取る。

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;

use fandhe_container_core::capabilities::Capability;

/// `capget(2)` / `capset(2)` の syscall 番号（`syscall(2)` 経由。glibc にラッパーが無い）。
/// 出典: x86_64 は arch/x86/entry/syscalls/syscall_64.tbl、aarch64 は include/uapi/asm-generic/unistd.h。
/// 値が同じでも arch ごとに別定義にし、他 arch の定義を流用しない。
#[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
mod arch {
    #[cfg(test)]
    pub(super) const SYS_CAPGET: Option<i64> = Some(125);
    pub(super) const SYS_CAPSET: Option<i64> = Some(126);
    pub(super) const SYS_EXECVEAT: Option<i64> = Some(322);
    // waitid(2)（arch/x86/entry/syscalls/syscall_64.tbl の 247）。
    pub(super) const SYS_WAITID: Option<i64> = Some(247);
    // renameat2(2)（arch/x86/entry/syscalls/syscall_64.tbl の 316）。
    pub(super) const SYS_RENAMEAT2: Option<i64> = Some(316);
    // 制御チャネル（#2058）。open(2) の O_DIRECTORY / O_NOFOLLOW は arch ごとに値が違う
    // （arch/x86/include/uapi/asm/fcntl.h は asm-generic の既定値のまま: 0o200000 / 0o400000）。
    pub(super) const O_DIRECTORY: Option<i32> = Some(0o200000);
    pub(super) const O_NOFOLLOW: Option<i32> = Some(0o400000);
    // asm-generic/socket.h の値（x86_64・aarch64 で共通）。
    pub(super) const SOL_SOCKET: Option<i32> = Some(1);
    pub(super) const SO_PEERCRED: Option<i32> = Some(17);
}
#[cfg(all(target_arch = "aarch64", target_pointer_width = "64"))]
mod arch {
    #[cfg(test)]
    pub(super) const SYS_CAPGET: Option<i64> = Some(90);
    pub(super) const SYS_CAPSET: Option<i64> = Some(91);
    pub(super) const SYS_EXECVEAT: Option<i64> = Some(281);
    // waitid(2)（include/uapi/asm-generic/unistd.h の 95）。
    pub(super) const SYS_WAITID: Option<i64> = Some(95);
    // renameat2(2)（include/uapi/asm-generic/unistd.h の 276）。
    pub(super) const SYS_RENAMEAT2: Option<i64> = Some(276);
    // 制御チャネル（#2058）。aarch64 の O_DIRECTORY / O_NOFOLLOW は
    // arch/arm64/include/uapi/asm/fcntl.h の値（0o40000 / 0o100000）。
    pub(super) const O_DIRECTORY: Option<i32> = Some(0o40000);
    pub(super) const O_NOFOLLOW: Option<i32> = Some(0o100000);
    // asm-generic/socket.h の値（x86_64・aarch64 で共通）。
    pub(super) const SOL_SOCKET: Option<i32> = Some(1);
    pub(super) const SO_PEERCRED: Option<i32> = Some(17);
}
#[cfg(not(any(
    all(target_arch = "x86_64", target_pointer_width = "64"),
    all(target_arch = "aarch64", target_pointer_width = "64")
)))]
mod arch {
    pub(super) const O_DIRECTORY: Option<i32> = None;
    pub(super) const O_NOFOLLOW: Option<i32> = None;
    pub(super) const SOL_SOCKET: Option<i32> = None;
    pub(super) const SO_PEERCRED: Option<i32> = None;
}

/// `EPERM`（include/uapi/asm-generic/errno-base.h の 1。x86_64・aarch64 で共通）。`privilege` が `setsid(2)` の
/// 「プロセスグループのリーダー」と capability 系 syscall の権限不足を見分けるのに使う（SUP-14・#2426）。
/// 値は `libc_abi`（#1840）が `libc` と照合し、下の単体テストが具体値も照合する。
pub(crate) const EPERM: i32 = 1;

/// `EIO`（include/uapi/asm-generic/errno-base.h の 5。x86_64・aarch64 で共通）。pty の master は slave の全 fd が
/// 閉じると `read(2)` が `EIO` を返す（EOF の代わり）ため、`attach_io::PtyOutputReader` がこれを EOF とみなす
/// （SUP-7・CRI-6・#4074）。値は `libc_abi`（#1840）が `libc` と照合し、下の単体テストが具体値も照合する。
pub(crate) const EIO: i32 = 5;

/// `PIPE_BUF`（include/uapi/linux/limits.h）。これ以下の pipe への 1 回の書き込みは分割されない（SUP-1・#5734）。
/// 値は `libc_abi`（#1840）が `libc` と照合する。
pub(crate) const PIPE_BUF: usize = 4096;

/// `fcntl(2)` の `F_GETFD`（fd が開いているかの確認に使う）。
const F_GETFD: i32 = 1;
/// `fcntl(2)` の `F_GETFL`・`F_SETFL` と `O_NONBLOCK`（include/uapi/asm-generic/fcntl.h。x86_64・aarch64 で共通）。
/// pod の保持役がフレームを期限つきで書くために使う（#4815・REPAIR-5）。
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const O_NONBLOCK: i32 = 0o4000;
/// capability 番号の上限（排他）。カーネルの `CAP_LAST_CAP` は 63 以下で、64 以上は ambient / bounding に渡さない。
const CAP_NUMBER_LIMIT: u8 = 64;

unsafe extern "C" {
    // SAFETY（宣言そのものの妥当性）: `int setgroups(size_t size, const gid_t *list)`（Linux の `gid_t` は u32）。
    fn setgroups(size: usize, list: *const u32) -> i32;
    // SAFETY（宣言そのものの妥当性）: `int setresgid(gid_t rgid, gid_t egid, gid_t sgid)`。
    fn setresgid(rgid: u32, egid: u32, sgid: u32) -> i32;
    // SAFETY（宣言そのものの妥当性）: `int setresuid(uid_t ruid, uid_t euid, uid_t suid)`。
    fn setresuid(ruid: u32, euid: u32, suid: u32) -> i32;
    // SAFETY（宣言そのものの妥当性）: `int fcntl(int fd, int cmd, ...)`。可変長部は使わない。
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    // SAFETY（宣言そのものの妥当性）: `int close(int fd)`。
    fn close(fd: i32) -> i32;
    // SAFETY（宣言そのものの妥当性）: `pid_t setsid(void)`（`pid_t` は Linux で i32）。引数なし・ポインタなし。
    // `libc` との照合は `libc_abi`（#1840）。#537 で追加。
    fn setsid() -> i32;
    // SAFETY（宣言そのものの妥当性）: `int kill(pid_t pid, int sig)`（`pid_t` は Linux で i32）。整数引数のみ。
    // `libc` との照合は `libc_abi`（#1840）。
    fn kill(pid: i32, sig: i32) -> i32;
    // SAFETY（宣言そのものの妥当性）: `int getsockopt(int sockfd, int level, int optname, void *optval,
    // socklen_t *optlen)`（`socklen_t` は Linux で u32）。制御チャネルの `SO_PEERCRED` 取得だけに使う（#2058）。
    fn getsockopt(
        fd: i32,
        level: i32,
        optname: i32,
        optval: *mut std::ffi::c_void,
        optlen: *mut u32,
    ) -> i32;
    // SAFETY（宣言そのものの妥当性）: `ssize_t lgetxattr(const char *path, const char *name, void *value,
    // size_t size)`（glibc / musl。LP64 で `ssize_t` は isize、`size_t` は usize）。symlink を辿らない。
    // doctor の特権ランチャー診断（#2599）の `security.capability` 読み取りだけに使う。`libc` との照合は
    // `libc_abi`（#1840）。
    fn lgetxattr(
        path: *const std::ffi::c_char,
        name: *const std::ffi::c_char,
        value: *mut std::ffi::c_void,
        size: usize,
    ) -> isize;
    // SAFETY（宣言そのものの妥当性）: `int openat(int dirfd, const char *pathname, int flags, ...)`。可変長部は
    // `mode_t`（u32）1 個だけを渡す。CRI ログの開き直しが、検証済みの親ディレクトリ fd の直下を開くためだけに使う
    // （`open_log_at`・`open_path_at`。#4652）。`libc` との照合は `libc_abi`（#1840）。
    fn openat(dirfd: i32, pathname: *const std::ffi::c_char, flags: i32, ...) -> i32;
    // SAFETY（宣言そのものの妥当性）: `int unlinkat(int dirfd, const char *pathname, int flags)`。整数とポインタ引数のみ。
    // CRI ログの開き直しの後始末が、退避名へ移した自分のファイルを消すためだけに使う（`unlink_at`。#4652）。
    fn unlinkat(dirfd: i32, pathname: *const std::ffi::c_char, flags: i32) -> i32;
    // SAFETY（宣言そのものの妥当性）: `int linkat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath,
    // int flags)`。整数とポインタ引数のみ。CRI ログの開き直しが、`O_TMPFILE` で作った無名のファイルを確定の直前に公開する
    // ためだけに使う（`link_fd_at`。#4652）。
    fn linkat(
        olddirfd: i32,
        oldpath: *const std::ffi::c_char,
        newdirfd: i32,
        newpath: *const std::ffi::c_char,
        flags: i32,
    ) -> i32;
    // SAFETY（宣言そのものの妥当性）: `int mkdirat(int dirfd, const char *pathname, mode_t mode)`（`mode_t` は Linux で u32）。
    // 整数とポインタ引数のみ。CRI ログの最初の open が、検証済みの祖先 fd の直下に親ディレクトリを 1 階層だけ作るためだけに
    // 使う（`mkdir_at`。#4652）。`libc` との照合は `libc_abi`（#1840）。
    fn mkdirat(dirfd: i32, pathname: *const std::ffi::c_char, mode: u32) -> i32;
}

/// `openat(2)` のフラグ（include/uapi/asm-generic/fcntl.h。x86_64・aarch64 で共通。arch で値が違う `O_NOFOLLOW`・`O_DIRECTORY` は
/// `arch`）。`libc_abi`（#1840）が `libc` と照合する。
const O_WRONLY: i32 = 0o1;
const O_CREAT: i32 = 0o100;
const O_EXCL: i32 = 0o200;
const O_NOCTTY: i32 = 0o400;
const O_APPEND: i32 = 0o2000;
const O_CLOEXEC: i32 = 0o2000000;
const O_PATH: i32 = 0o10000000;
/// CRI ログを新規に作るときの権限（umask で更に落ちる。固定しない理由は `logs::cri::open_log_file` の doc。#5615）。
const LOG_CREATE_MODE: u32 = 0o640;

/// `dir` の直下の 1 要素の名前を NUL 終端へ直す（`/`・NUL・`.`・`..`・空は `InvalidInput`。親の再解決を許さない）。
fn single_component(name: &std::ffi::OsStr) -> io::Result<CString> {
    let b = name.as_bytes();
    if b.is_empty() || b == b"." || b == b".." || b.contains(&b'/') {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    CString::new(b).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// `openat` の結果を `File` にする。
fn openat_file(
    dir: BorrowedFd<'_>,
    name: &std::ffi::OsStr,
    flags: i32,
    mode: u32,
) -> io::Result<std::fs::File> {
    let name = single_component(name)?;
    openat_cstr(dir, &name, flags, mode)
}

/// [`openat_file`] の本体（名前は検証済みの 1 要素か、`O_TMPFILE` の起点の `.` だけを受ける）。
fn openat_cstr(
    dir: BorrowedFd<'_>,
    name: &std::ffi::CStr,
    flags: i32,
    mode: u32,
) -> io::Result<std::fs::File> {
    use std::os::fd::{FromRawFd as _, OwnedFd};
    // SAFETY: `dir` は呼び出しの間有効な fd、`name` は NUL 終端で呼び出しの間生きる（呼び出し側が 1 要素か `.` に限る）。
    // 可変長部は u32 1 個。失敗（-1）のときは fd を作らず `last_os_error` を返す。
    let fd = unsafe { openat(dir.as_raw_fd(), name.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat` が成功して返した、他に所有者のいない新しい fd。ここで唯一の所有者になる。
    Ok(std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// 検証済みの親ディレクトリ `dir` の直下の CRI ログを追記で開く（`O_WRONLY | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY |
/// O_CLOEXEC`）。`create_excl` が真なら `O_CREAT | O_EXCL`（0o640）で新規に作る（既にあれば `AlreadyExists`。他者のファイルを開かない）。
/// パスを再解決しない（CRI-2・SEC-1・#4652）。対応外の arch では `Unsupported`。
pub(crate) fn open_log_at(
    dir: BorrowedFd<'_>,
    name: &std::ffi::OsStr,
    create_excl: bool,
) -> io::Result<std::fs::File> {
    let nofollow = arch::O_NOFOLLOW.ok_or_else(unsupported)?;
    let mut flags = O_WRONLY | O_APPEND | nofollow | O_NONBLOCK | O_NOCTTY | O_CLOEXEC;
    if create_excl {
        flags |= O_CREAT | O_EXCL;
    }
    openat_file(dir, name, flags, LOG_CREATE_MODE)
}

/// include/uapi/asm-generic/fcntl.h の `__O_TMPFILE`（x86_64・aarch64 で共通）。`O_TMPFILE` は arch の `O_DIRECTORY` との和。
const O_TMPFILE_BASE: i32 = 0o20000000;

/// 検証済みの親ディレクトリ `dir` の中に、名前の無い CRI ログを作る（`O_TMPFILE | O_WRONLY | O_APPEND | O_NONBLOCK |
/// O_NOCTTY | O_CLOEXEC`・0o640）。どこからも見えず、[`link_fd_at`] で名前を付けるまで公開されない（CRI-2・#4652）。
/// ファイルシステムが `O_TMPFILE` に対応しないときは `EOPNOTSUPP`（古いカーネルでは `EISDIR`）。対応外の arch では
/// `Unsupported`。
pub(crate) fn open_log_tmpfile_at(dir: BorrowedFd<'_>) -> io::Result<std::fs::File> {
    let directory = arch::O_DIRECTORY.ok_or_else(unsupported)?;
    let flags =
        O_WRONLY | O_APPEND | O_NONBLOCK | O_NOCTTY | O_CLOEXEC | O_TMPFILE_BASE | directory;
    openat_cstr(dir, c".", flags, LOG_CREATE_MODE)
}

/// include/uapi/linux/fcntl.h の `AT_FDCWD`（-100）と `AT_SYMLINK_FOLLOW`（0x400）。`libc_abi`（#1840）が照合する。
const AT_FDCWD: i32 = -100;
const AT_SYMLINK_FOLLOW: i32 = 0x400;

/// `file`（[`open_log_tmpfile_at`] で作った名前の無いファイル）に、`dir` の直下の `name` として名前を付ける（`linkat(2)`）。
/// 名前が既にあれば `AlreadyExists` で置き換えない。`AT_EMPTY_PATH` は `CAP_DAC_READ_SEARCH` が要るため使わず、
/// 自分の `/proc/self/fd/<fd>` を `AT_SYMLINK_FOLLOW` で辿る（open(2) の O_TMPFILE の項の方法。自分の fd への参照は
/// non-dumpable でも許される）。名前は 1 要素だけ受ける（CRI-2・SEC-1・#4652）。
pub(crate) fn link_fd_at(
    file: BorrowedFd<'_>,
    dir: BorrowedFd<'_>,
    name: &std::ffi::OsStr,
) -> io::Result<()> {
    let name = single_component(name)?;
    let source = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // 前提: `/proc` は supervisor 自身の procfs である（supervisor の mount namespace は信頼境界の内側）。`/proc` が procfs で
    // なければ別のファイルを指しうるが、その場合も呼び出し側の名前の照合（inode の一致）で不一致になり確定しない。
    // supervisor が `CLONE_FILES` を unshare するなら `/proc/thread-self/fd` に替える。
    // SAFETY: `source`・`name` は NUL 終端で呼び出しの間生きる。`source` は自分の fd を指す procfs のパスで、`name` は上で
    // 1 要素と検証済み（`dir` の直下の 1 エントリだけが作られる）。`file`・`dir` は呼び出しの間有効な fd。flags は
    // `AT_SYMLINK_FOLLOW` だけで、既存の名前を置き換えない（`EEXIST`）。ポインタは保持されない。
    let rc = unsafe {
        linkat(
            AT_FDCWD,
            source.as_ptr(),
            dir.as_raw_fd(),
            name.as_ptr(),
            AT_SYMLINK_FOLLOW,
        )
    };
    check(i64::from(rc)).map(|_| ())
}

/// `dir` の直下の名前を、辿らず（`O_PATH | O_NOFOLLOW`）同一性の照合だけのために開く（読み書きはできない。`fstat` は使える）。
pub(crate) fn open_path_at(
    dir: BorrowedFd<'_>,
    name: &std::ffi::OsStr,
) -> io::Result<std::fs::File> {
    let nofollow = arch::O_NOFOLLOW.ok_or_else(unsupported)?;
    openat_file(dir, name, O_PATH | nofollow | O_CLOEXEC, 0)
}

/// `dir` の直下のディレクトリを、辿らず（`O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`）開く。パスを 1 要素ずつ
/// fd 相対で辿り、祖先の差し替えを受けない用途（CRI-2・SEC-1・#4652）。`O_PATH` なので祖先に読み取り権限は要らず、
/// 検索権限（`x`）だけの祖先（`0711` など）も辿れる。得た fd は `fstat` と `*at` の起点（`openat`・`renameat2`・`unlinkat`）
/// にだけ使い、読み書きはしない。新しい `unsafe` は足さない（[`openat_file`]）。
pub(crate) fn open_dir_at(
    dir: BorrowedFd<'_>,
    name: &std::ffi::OsStr,
) -> io::Result<std::fs::File> {
    openat_file(
        dir,
        name,
        open_dir_nofollow_flags()? | O_PATH | O_CLOEXEC,
        0,
    )
}

/// [`open_dir_at`] の走査の起点の `/` を同じフラグ（`O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`）で開く（CRI-2・#4652）。
pub(crate) fn open_root_dir_path() -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(open_dir_nofollow_flags()? | O_PATH)
        .open("/")
}

/// `dir` の直下の名前を消す（`unlinkat(2)`。ディレクトリは消さない）。
pub(crate) fn unlink_at(dir: BorrowedFd<'_>, name: &std::ffi::OsStr) -> io::Result<()> {
    let name = single_component(name)?;
    // SAFETY: `dir` は呼び出しの間有効な fd、`name` は NUL 終端で呼び出しの間生き、上で 1 要素と検証済み。影響は `dir` 直下の
    // 1 エントリの削除だけで、ポインタは保持されない。
    let rc = unsafe { unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
    check(i64::from(rc)).map(|_| ())
}

/// `dir` の直下にディレクトリ `name` を `mode`（umask で更に落ちる）で作る（`mkdirat(2)`。既にあれば `AlreadyExists`。
/// 最終要素の symlink は辿らない）。名前は 1 要素だけ受ける（CRI-2・SEC-1・#4652）。
pub(crate) fn mkdir_at(dir: BorrowedFd<'_>, name: &std::ffi::OsStr, mode: u32) -> io::Result<()> {
    let name = single_component(name)?;
    // SAFETY: `dir` は呼び出しの間有効な fd、`name` は NUL 終端で呼び出しの間生き、上で 1 要素と検証済み。影響は `dir` 直下の
    // 1 エントリの作成だけで、ポインタは保持されない。
    let rc = unsafe { mkdirat(dir.as_raw_fd(), name.as_ptr(), mode) };
    check(i64::from(rc)).map(|_| ())
}

/// include/uapi/linux/fs.h の `RENAME_NOREPLACE`（全アーキテクチャ共通）。`libc_abi`（#1840）が `libc` と照合する。
// 非 LP64 では `rename_noreplace_at` がスタブで使わない。
#[cfg_attr(
    not(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    )),
    allow(dead_code)
)]
const RENAME_NOREPLACE: u32 = 1;

/// `struct ucred`（`SO_PEERCRED` の結果。include/uapi/asm-generic/socket.h・`<sys/socket.h>`）。
/// `libc::ucred` との照合は `libc_abi`（#1840）。レイアウトは pid_t(i32)・uid_t(u32)・gid_t(u32) の 12 バイトで、
/// 単体テストが大きさも固定する。
#[repr(C)]
struct Ucred {
    pid: i32,
    uid: u32,
    gid: u32,
}

/// 接続相手の資格情報（`SO_PEERCRED`。接続時点の相手プロセスの値）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PeerCredentials {
    pub(crate) pid: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// 呼び出したスレッドの capability（ビット位置は capability 番号。v3 の 2 語を 64 bit に束ねた値）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ThreadCaps {
    pub(crate) effective: u64,
    pub(crate) permitted: u64,
    pub(crate) inheritable: u64,
}

/// 対応外アーキテクチャ向けの失敗。非 LP64 では `pre_exec`（fork 後・exec 前）の `cap_ambient_clear_all` から
/// 呼ばれるため、ヒープを確保しない `ErrorKind` だけの error にする（async-signal-safe を保つ。#3313・SUP-6）。
///
/// メッセージ文字列は持たない。std は `pre_exec` の失敗を親へ EINVAL として返すので、親の `spawn` は `Err`
/// になる（fail-closed）。数値 errno（ENOSYS 等）は arch ごとに値が異なりうるため推測して使わない。
fn unsupported() -> io::Error {
    io::Error::from(io::ErrorKind::Unsupported)
}

/// `PR_GET_DUMPABLE` の戻り値の分類（prctl(2) の `SUID_DUMP_*`）。
///
/// pod 保持役の段 2（`pod_holder`。#2874・#4376・SEC-5・CRI-2）が「0 のときだけ non-dumpable」と
/// 照合するために使う。`Unknown` は未知の値で、呼び出し側は dumpable と同様に拒否する（fail-closed）。
/// 値はカーネル内部の定義（`include/linux/sched/coredump.h`）で uapi の FFI 定数ではないため、
/// `libc_abi` の照合の対象にしない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DumpableMode {
    /// 0 (`SUID_DUMP_DISABLE`)。
    Disable,
    /// 1 (`SUID_DUMP_USER`)。
    User,
    /// 2 (`SUID_DUMP_ROOT`)。
    Root,
    /// 上記以外の値。
    Unknown,
}

/// `PR_GET_DUMPABLE` の戻り値を [`DumpableMode`] へ分類する純関数。
// 非 LP64 では `get_dumpable` のスタブがこの関数を呼ばず、lib ビルドで未使用になるため抑止する。
#[cfg_attr(
    not(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    )),
    allow(dead_code)
)]
pub(crate) fn dumpable_mode_from_prctl(rc: i64) -> DumpableMode {
    match rc {
        0 => DumpableMode::Disable,
        1 => DumpableMode::User,
        2 => DumpableMode::Root,
        _ => DumpableMode::Unknown,
    }
}

/// `-1` なら直後の errno を `io::Error` にする（`-1` の直後に呼ぶこと）。
fn check(rc: i64) -> io::Result<i64> {
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

fn check_cap_number(cap: u8) -> io::Result<()> {
    if cap >= CAP_NUMBER_LIMIT {
        return Err(io::Error::from_raw_os_error(22)); // EINVAL
    }
    Ok(())
}

/// `pgid` のプロセスグループ全体へ SIGKILL を送る（`kill(-pgid, SIGKILL)`。#2390・REPAIR-5）。
///
/// 呼び出し元は `process_group(0)` で起動した子の pid（= pgid）だけを渡す。`pgid` が 2 未満・`i32` 範囲外なら
/// `EINVAL` を返し、全プロセス（-1）や自グループ・init への送信を作らない。
pub(crate) fn kill_process_group(pgid: u32) -> io::Result<()> {
    const SIGKILL: i32 = 9;
    let pgid = i32::try_from(pgid)
        .ok()
        .filter(|p| *p >= 2)
        .ok_or_else(|| io::Error::from_raw_os_error(22))?;
    // SAFETY: 引数は整数のみでポインタを渡さない。負の pid はプロセスグループ宛てで、pgid >= 2 を検証済みのため
    // 全プロセス（-1）や自プロセスへ送らない。影響は対象グループの終了のみ（メモリ安全性に影響しない）。
    let rc = unsafe { kill(-pgid, SIGKILL) };
    check(i64::from(rc)).map(|_| ())
}

/// 子プロセスの exec 直前に、ambient capability をすべて消し `bounding` を bounding set から落とすよう `cmd` へ登録する
/// （#2390・#6172・SEC-5・SUP-14）。
///
/// 特権ランチャー経由の supervisor が持つ権限を、外部コマンド（NSS 参照の `getent`）へ渡さないために使う。
/// - エラー: どちらかに失敗したら子は exec せず `spawn` が `Err` を返す（fail-closed）
/// - 例外: bounding の `EPERM`（`CAP_SETPCAP` を持たない＝特権ランチャー経由でない）だけは、落とさずに exec する
pub(crate) fn drop_inherited_caps_on_exec(
    cmd: &mut std::process::Command,
    bounding: &'static [Capability],
) {
    use std::os::unix::process::CommandExt as _;
    let drop_caps = move || {
        cap_ambient_clear_all()?;
        bounding
            .iter()
            .try_for_each(|c| match cap_bounding_drop(c.index()) {
                Err(e) if e.raw_os_error() != Some(EPERM) => Err(e),
                _ => Ok(()),
            })
    };
    // SAFETY: クロージャは fork 後・exec 前の子で実行される。呼ぶのは整数引数のみの `prctl` だけで、`'static` の一覧を読む以外に
    // 確保・ロック・親との共有状態の操作をしない（async-signal-safe。非 LP64 のスタブも確保しない `unsupported()` を返す）。影響は子の
    // ambient と bounding の縮小のみ。
    unsafe {
        cmd.pre_exec(drop_caps);
    }
}

/// 補助グループを全消去する（`setgroups(0, NULL)`。`CAP_SETGID` が effective に必要）。
pub(crate) fn clear_supplementary_groups() -> io::Result<()> {
    // SAFETY: サイズ 0 のため `list` は読まれず、NULL を渡してよい。影響はプロセスの補助グループの消去のみ。
    let rc = unsafe { setgroups(0, std::ptr::null()) };
    check(i64::from(rc)).map(|_| ())
}

/// `setresgid(r, e, s)`。fs gid は effective に追従する。呼び出し元は単一スレッドに限る。
pub(crate) fn set_resgid(real: u32, effective: u32, saved: u32) -> io::Result<()> {
    // SAFETY: 引数は整数のみでポインタを渡さない。影響はプロセスの gid の変更のみ（メモリ安全性に影響しない）。
    let rc = unsafe { setresgid(real, effective, saved) };
    check(i64::from(rc)).map(|_| ())
}

/// `setresuid(r, e, s)`。fs uid は effective に追従する。呼び出し元は単一スレッドに限る。
pub(crate) fn set_resuid(real: u32, effective: u32, saved: u32) -> io::Result<()> {
    // SAFETY: 引数は整数のみでポインタを渡さない。影響はプロセスの uid の変更のみ（メモリ安全性に影響しない）。
    let rc = unsafe { setresuid(real, effective, saved) };
    check(i64::from(rc)).map(|_| ())
}

/// `syscall(2)` を使う経路（capget / capset / execveat / close_range）。`syscall` の宣言が LP64（`long` が 64 bit）
/// 前提のため、LP64 の x86_64・aarch64 でのみ宣言ごとコンパイルする。cfg は `libc_abi` の照合と同一にし、
/// 宣言があるのに照合されないターゲットを作らない（#3100・SUP-6・MVM-4・REPAIR-12）。他ターゲットは下の
/// スタブが `Unsupported` を返し、`close_fds_from` は `/proc/self/fd` の走査だけで閉じる。`compile_error!` にしない
/// のは、他の fail-closed と形を揃え、非 LP64 でも crate をビルドできるため。
#[cfg(any(
    all(target_arch = "x86_64", target_pointer_width = "64"),
    all(target_arch = "aarch64", target_pointer_width = "64")
))]
mod syscall_ffi {
    use super::*;

    /// include/uapi/linux/capability.h の `_LINUX_CAPABILITY_VERSION_3`（2 語・64 bit 形式）。
    pub(super) const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    /// `execveat(2)` の `AT_EMPTY_PATH`（include/uapi/linux/fcntl.h）。pathname が空のとき dirfd 自体を実行対象にする。
    pub(super) const AT_EMPTY_PATH: i64 = 0x1000;
    /// `close_range(2)` の syscall 番号（全 arch 共通の統一番号表の値。Linux 5.9 以降）。
    pub(super) const SYS_CLOSE_RANGE: i64 = 436;
    /// execveat に渡す argv / envp の要素数の上限（無制限確保の防止）。
    pub(super) const MAX_EXEC_VECTOR: usize = 4096;
    /// `waitid(2)` の引数（include/uapi/linux/wait.h・asm-generic/errno*.h。arch 共通）。
    pub(super) const P_ALL: i64 = 0;
    pub(super) const WNOHANG: i64 = 1;
    pub(super) const WEXITED: i64 = 4;
    pub(super) const WNOWAIT: i64 = 0x0100_0000;
    pub(super) const EINTR: i32 = 4;
    pub(super) const ECHILD: i32 = 10;
    /// `siginfo_t` を受ける領域の大きさ（カーネル ABI で 128 バイト固定。中身は読まない）。
    pub(super) const SIGINFO_BYTES: usize = 128;
    /// include/uapi/linux/prctl.h の値。prctl は可変長部を `unsigned long` で渡すため LP64 限定（ILP32 では引数の並びがずれる。#3202）。
    pub(super) const PR_GET_DUMPABLE: i32 = 3;
    pub(super) const PR_SET_DUMPABLE: i32 = 4;
    pub(super) const PR_GET_KEEPCAPS: i32 = 7;
    pub(super) const PR_SET_KEEPCAPS: i32 = 8;
    pub(super) const PR_CAPBSET_DROP: i32 = 24;
    pub(super) const PR_CAP_AMBIENT: i32 = 47;
    pub(super) const PR_CAP_AMBIENT_RAISE: u64 = 2;
    pub(super) const PR_CAP_AMBIENT_CLEAR_ALL: u64 = 4;
    unsafe extern "C" {
        // SAFETY（宣言そのものの妥当性）: `long syscall(long number, ...)`（glibc / musl。LP64 で `long` は i64）。この宣言は LP64 の x86_64・aarch64 でのみ
        // コンパイルし、cfg は `libc_abi` と同一（#3100）。
        pub(super) fn syscall(number: i64, ...) -> i64;
        // SAFETY（宣言そのものの妥当性）: `int prctl(int option, ...)`（glibc / musl）。可変長引数として宣言する
        // （非可変長で宣言して呼ぶと、可変長引数の渡し方が異なる ABI で未定義動作になる）。可変長部は
        // `unsigned long`（LP64 で u64）に合わせて渡す。この宣言は LP64 の x86_64・aarch64 でのみコンパイルする（#3202）。
        pub(super) fn prctl(option: i32, ...) -> i32;
    }

    /// `cap` を呼び出したスレッドの bounding set から外す（`PR_CAPBSET_DROP`。不可逆。`CAP_SETPCAP` が effective に必要）。
    pub(crate) fn cap_bounding_drop(cap: u8) -> io::Result<()> {
        check_cap_number(cap)?;
        // SAFETY: 引数は整数のみでポインタを渡さない。可変長部は `unsigned long` に合わせて u64 で渡す。
        // 影響は呼び出したスレッドの bounding set の縮小のみ（権限を減らす方向にしか働かない）。
        let rc = unsafe { prctl(PR_CAPBSET_DROP, u64::from(cap), 0u64, 0u64, 0u64) };
        check(i64::from(rc)).map(|_| ())
    }

    /// `cap` を ambient 集合へ載せる（`PR_CAP_AMBIENT_RAISE`。permitted かつ inheritable に含まれる必要がある）。
    pub(crate) fn cap_ambient_raise(cap: u8) -> io::Result<()> {
        check_cap_number(cap)?;
        // SAFETY: 引数は整数のみでポインタを渡さない。可変長部は `unsigned long` に合わせて u64 で渡す。
        // 影響は呼び出したスレッドの ambient 集合の拡大のみで、permitted ∩ inheritable を超えてはカーネルが拒否する。
        let rc = unsafe {
            prctl(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_RAISE,
                u64::from(cap),
                0u64,
                0u64,
            )
        };
        check(i64::from(rc)).map(|_| ())
    }

    /// ambient capability をすべて消す（`PR_CAP_AMBIENT_CLEAR_ALL`）。
    pub(crate) fn cap_ambient_clear_all() -> io::Result<()> {
        // SAFETY: 引数は整数のみでポインタを渡さない。可変長部は `unsigned long` に合わせて u64 で渡す。
        // 影響は呼び出したスレッドの ambient 集合の縮小のみ。
        let rc = unsafe { prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0u64, 0u64, 0u64) };
        check(i64::from(rc)).map(|_| ())
    }

    /// `PR_SET_KEEPCAPS` を設定 / 解除する（`setresuid` をまたいで permitted を保持するための一時設定。
    /// 呼び出したスレッドのみ）。
    pub(crate) fn set_keep_caps(on: bool) -> io::Result<()> {
        // SAFETY: 引数は整数のみでポインタを渡さない。可変長部は `unsigned long` に合わせて u64 で渡す。
        // 影響は呼び出したスレッドの securebits の `SECBIT_KEEP_CAPS` のみ。
        let rc = unsafe { prctl(PR_SET_KEEPCAPS, u64::from(on), 0u64, 0u64, 0u64) };
        check(i64::from(rc)).map(|_| ())
    }

    /// `PR_GET_KEEPCAPS` を読む。戻り値が 0 / 1 以外なら `EINVAL` として扱う。
    pub(crate) fn get_keep_caps() -> io::Result<bool> {
        // SAFETY: 引数は整数のみでポインタを渡さない。読み取りだけで状態を変えない。
        let rc = unsafe { prctl(PR_GET_KEEPCAPS, 0u64, 0u64, 0u64, 0u64) };
        match check(i64::from(rc))? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(io::Error::from_raw_os_error(22)), // EINVAL
        }
    }

    /// `PR_SET_DUMPABLE` を設定する。0 にすると ptrace attach・core dump・`/proc/<pid>/mem` 等の読み取りを
    /// 同一 uid の別プロセスから受けない（昇格中の窓の防御）。
    pub(crate) fn set_dumpable(on: bool) -> io::Result<()> {
        // SAFETY: 引数は整数のみでポインタを渡さない。影響は呼び出しプロセスの dumpable 属性のみ。
        let rc = unsafe { prctl(PR_SET_DUMPABLE, u64::from(on), 0u64, 0u64, 0u64) };
        check(i64::from(rc)).map(|_| ())
    }

    /// `PR_GET_DUMPABLE` で自プロセスの dumpable 属性を読み、[`DumpableMode`] に分類する
    /// （0 だけが `Disable`。2〈SUID_DUMP_ROOT〉と未知の値は non-dumpable とみなさない。#4376）。
    ///
    /// pod の保持役（`pod_holder`。#2874・SEC-5）が、再 exec で dumpable が 1 に戻った後に
    /// `set_dumpable(false)` が効いていることを fail-closed で確かめるために使う。
    pub(crate) fn get_dumpable() -> io::Result<DumpableMode> {
        // SAFETY: 引数は整数のみでポインタを渡さない。読み取りだけで状態を変えない。
        let rc = unsafe { prctl(PR_GET_DUMPABLE, 0u64, 0u64, 0u64, 0u64) };
        check(i64::from(rc)).map(dumpable_mode_from_prctl)
    }

    /// `capget(2)` / `capset(2)` のヘッダ（`struct __user_cap_header_struct`）。
    #[repr(C)]
    pub(super) struct CapUserHeader {
        version: u32,
        pid: i32,
    }

    /// `capget(2)` / `capset(2)` のデータ 1 語分（`struct __user_cap_data_struct`）。v3 は 2 要素の配列。
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct CapUserData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    pub(super) fn split(v: u64) -> [u32; 2] {
        // 下位 32 bit と上位 32 bit への分割（意図的な切り詰め）。
        [(v & 0xffff_ffff) as u32, (v >> 32) as u32]
    }

    #[cfg(test)]
    pub(super) fn join(lo: u32, hi: u32) -> u64 {
        u64::from(lo) | (u64::from(hi) << 32)
    }

    /// 呼び出したスレッドの effective / permitted / inheritable を読む（pid 0 の `capget(2)`）。
    ///
    /// 単体テストで `capset` のレイアウトと `/proc/self/status` の整合を照合するために使う。カーネルが v3 以外を
    /// 返したら `EINVAL` として fail-closed にする。
    #[cfg(test)]
    pub(super) fn cap_get_thread() -> io::Result<ThreadCaps> {
        let nr = arch::SYS_CAPGET.ok_or_else(unsupported)?;
        let mut header = CapUserHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [CapUserData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        // SAFETY: `header` と `data`（v3 が要求する 2 要素）はこの関数のスタック上の `#[repr(C)]` 値で、呼び出しの
        // 間有効かつ排他的に借用されている。カーネルは `CapUserHeader` と `[CapUserData; 2]` の大きさだけ書く。
        // 影響は呼び出したスレッドの読み取りのみ。
        let rc = unsafe { syscall(nr, &raw mut header, data.as_mut_ptr()) };
        check(rc)?;
        if header.version != LINUX_CAPABILITY_VERSION_3 {
            return Err(io::Error::from_raw_os_error(22)); // EINVAL
        }
        Ok(ThreadCaps {
            effective: join(data[0].effective, data[1].effective),
            permitted: join(data[0].permitted, data[1].permitted),
            inheritable: join(data[0].inheritable, data[1].inheritable),
        })
    }

    /// 呼び出したスレッドの effective / permitted / inheritable を設定する（pid 0 の `capset(2)`）。
    pub(crate) fn cap_set_thread(caps: ThreadCaps) -> io::Result<()> {
        let nr = arch::SYS_CAPSET.ok_or_else(unsupported)?;
        let header = CapUserHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let (e, p, i) = (
            split(caps.effective),
            split(caps.permitted),
            split(caps.inheritable),
        );
        let data = [0usize, 1].map(|n| CapUserData {
            effective: e.get(n).copied().unwrap_or(0),
            permitted: p.get(n).copied().unwrap_or(0),
            inheritable: i.get(n).copied().unwrap_or(0),
        });
        // SAFETY: `header` と `data`（v3 が要求する 2 要素）はスタック上の `#[repr(C)]` 値で、呼び出しの間有効。
        // カーネルは読み取りのみ行う。資格情報の変更は呼び出したスレッドに限られ、メモリ安全性には影響しない。
        let rc = unsafe { syscall(nr, &raw const header, data.as_ptr()) };
        check(rc).map(|_| ())
    }

    /// 検証済みの実行ファイルの fd を `execveat(fd, "", argv, envp, AT_EMPTY_PATH)` で実行する（SUP-14・TASK-171 追補・#1719）。
    ///
    /// パス文字列で検証して別途パスで exec する方式の TOCTOU を避けるため、呼び出し元が `fstat` で検証した fd をそのまま
    /// 渡す。成功時は戻らない。戻るのは失敗（`io::Error`）のときだけで、`Unsupported`（対応外 arch）・`EINVAL`
    /// （要素数の上限超過）を含む。`argv` / `envp` は NUL 終端済みの `CString` で受け、ポインタ配列は本関数内で組む。
    pub(crate) fn execveat_fd(fd: i32, argv: &[CString], envp: &[CString]) -> io::Result<()> {
        let nr = arch::SYS_EXECVEAT.ok_or_else(unsupported)?;
        if argv.len() > MAX_EXEC_VECTOR || envp.len() > MAX_EXEC_VECTOR {
            return Err(io::Error::from_raw_os_error(22)); // EINVAL
        }
        let mut argv_ptrs: Vec<*const std::ffi::c_char> = argv.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());
        let mut envp_ptrs: Vec<*const std::ffi::c_char> = envp.iter().map(|s| s.as_ptr()).collect();
        envp_ptrs.push(std::ptr::null());
        let empty = c"";
        // SAFETY: `empty`・`argv_ptrs`・`envp_ptrs` と各 `CString` は呼び出しの間有効で、ポインタ配列は NULL 終端、
        // 各要素は NUL 終端の C 文字列を指す。カーネルは読み取りのみ行う。成功時はプロセス像が置き換わって戻らず、
        // 失敗時は何も変えずに -1 を返す（直後に errno を取る）。
        let rc = unsafe {
            syscall(
                nr,
                i64::from(fd),
                empty.as_ptr(),
                argv_ptrs.as_ptr(),
                envp_ptrs.as_ptr(),
                AT_EMPTY_PATH,
            )
        };
        check(rc).map(|_| ())
    }

    /// 呼び出しプロセスに子（生存中・ゾンビを問わない）が 1 つでも残っているかを返す（SUP-4・SUP-6・REPAIR-5・#2441）。
    ///
    /// `waitid(P_ALL, 0, &info, WEXITED | WNOHANG | WNOWAIT)` を使う。`WNOWAIT` なので子は回収しない。
    /// 子が無ければ `ECHILD`（`Ok(false)`）、あれば成功（`Ok(true)`。ゾンビ・生存中のどちらでも）。`EINTR` は再試行する。
    /// `/proc/<pid>/task/<tid>/children` はタスクが凍結されていないと不正確になり得るため、reaper の終了判定はこちらで行う。
    pub(crate) fn has_any_child() -> io::Result<bool> {
        let nr = arch::SYS_WAITID.ok_or_else(unsupported)?;
        loop {
            // 内容は読まないのでレイアウトに依存しない大きさだけの領域（u64 で 8 バイト境界にそろえる）。
            let mut info = [0u64; SIGINFO_BYTES / 8];
            // SAFETY: `info` は呼び出しの間有効で、カーネルが書く `siginfo_t`（128 バイト）以上の大きさ・8 バイト境界。
            // 第 5 引数の rusage は NULL（カーネルは書かない）。`WNOWAIT` により子の状態は変わらず、メモリ安全性・
            // 他のプロセスの状態に影響しない。引数はすべて整数と `info` へのポインタ。
            let rc = unsafe {
                syscall(
                    nr,
                    P_ALL,
                    0i64,
                    info.as_mut_ptr(),
                    WEXITED | WNOHANG | WNOWAIT,
                    std::ptr::null_mut::<std::ffi::c_void>(),
                )
            };
            if rc == 0 {
                return Ok(true);
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(ECHILD) => return Ok(false),
                Some(EINTR) => {}
                _ => return Err(err),
            }
        }
    }

    /// `dir` の直下の `old` を同じ `dir` の直下の `new` へ改名する（`renameat2(2)` の `RENAME_NOREPLACE`。`new` が既にあれば
    /// `AlreadyExists` で置き換えない）。名前は 1 要素だけ受ける（CRI-2・SEC-1・#4652）。
    /// Rust 同梱の musl に `renameat2` のラッパーが無いため `syscall(2)` で発行する（MAC-4）。
    pub(crate) fn rename_noreplace_at(
        dir: BorrowedFd<'_>,
        old: &std::ffi::OsStr,
        new: &std::ffi::OsStr,
    ) -> io::Result<()> {
        let nr = arch::SYS_RENAMEAT2.ok_or_else(unsupported)?;
        let old = single_component(old)?;
        let new = single_component(new)?;
        // SAFETY: `dir` は呼び出しの間有効な fd、`old`・`new` は NUL 終端で呼び出しの間生き、上で 1 要素と検証済み（`dir` 直下の
        // エントリだけが対象で、中間要素の symlink は辿られない）。flags は `RENAME_NOREPLACE` だけで改名先を置き換えない。
        // 副作用は 1 エントリの改名だけで、ポインタは保持されない。可変長部は i64 とポインタで渡し幅が足りる。
        let rc = unsafe {
            syscall(
                nr,
                i64::from(dir.as_raw_fd()),
                old.as_ptr(),
                i64::from(dir.as_raw_fd()),
                new.as_ptr(),
                i64::from(RENAME_NOREPLACE),
            )
        };
        check(rc).map(|_| ())
    }

    /// `first` 以降の fd をすべて閉じる（`close_range(first, !0, 0)`。Linux 5.9 以降）。`ENOSYS` のときは
    /// `/proc/self/fd` を列挙して閉じる。継承 fd を supervisor へ渡さないために exec の前に呼ぶ。
    pub(crate) fn close_fds_from(first: u32) -> io::Result<()> {
        // SAFETY: 引数は整数のみでポインタを渡さない。影響は呼び出しプロセスの fd 表の縮小のみ。
        let rc = unsafe { syscall(SYS_CLOSE_RANGE, i64::from(first), i64::from(u32::MAX), 0i64) };
        match check(rc) {
            Ok(_) => Ok(()),
            Err(e) if e.raw_os_error() == Some(38) => close_fds_from_proc(first), // ENOSYS
            Err(e) => Err(e),
        }
    }
}

/// 非 LP64 向けのスタブ。仮の番号や食い違う ABI で `syscall(2)` を発行しない（fail-closed）。`close_fds_from` は
/// `close(int)` だけを使う `/proc/self/fd` 経路で、ILP32 でも ABI が正しく、継承 fd を渡さない目的を満たす。
#[cfg(not(any(
    all(target_arch = "x86_64", target_pointer_width = "64"),
    all(target_arch = "aarch64", target_pointer_width = "64")
)))]
mod syscall_ffi {
    use super::*;

    pub(crate) fn cap_set_thread(_caps: ThreadCaps) -> io::Result<()> {
        Err(unsupported())
    }

    pub(crate) fn cap_bounding_drop(cap: u8) -> io::Result<()> {
        check_cap_number(cap)?;
        Err(unsupported())
    }

    pub(crate) fn cap_ambient_raise(cap: u8) -> io::Result<()> {
        check_cap_number(cap)?;
        Err(unsupported())
    }

    /// 非 LP64 では `Err` を返す。`drop_inherited_caps_on_exec` が登録する `pre_exec` も失敗し、`spawn` が
    /// `Err` になる（ambient を持ったまま子を exec しない。fail-closed）。
    pub(crate) fn cap_ambient_clear_all() -> io::Result<()> {
        Err(unsupported())
    }

    pub(crate) fn set_keep_caps(_on: bool) -> io::Result<()> {
        Err(unsupported())
    }

    pub(crate) fn get_keep_caps() -> io::Result<bool> {
        Err(unsupported())
    }

    pub(crate) fn set_dumpable(_on: bool) -> io::Result<()> {
        Err(unsupported())
    }

    pub(crate) fn get_dumpable() -> io::Result<DumpableMode> {
        Err(unsupported())
    }

    pub(crate) fn execveat_fd(_fd: i32, _argv: &[CString], _envp: &[CString]) -> io::Result<()> {
        Err(unsupported())
    }

    pub(crate) fn close_fds_from(first: u32) -> io::Result<()> {
        close_fds_from_proc(first)
    }

    pub(crate) fn has_any_child() -> io::Result<bool> {
        Err(unsupported())
    }

    pub(crate) fn rename_noreplace_at(
        _dir: BorrowedFd<'_>,
        _old: &std::ffi::OsStr,
        _new: &std::ffi::OsStr,
    ) -> io::Result<()> {
        Err(unsupported())
    }
}

#[cfg(any(
    all(target_arch = "x86_64", target_pointer_width = "64"),
    all(target_arch = "aarch64", target_pointer_width = "64")
))]
// 抑止理由: libc との照合試験（FFI 宣言の機械照合。MVM-4）が `super::*` 経由で syscall_ffi の
// 定数・構造体・関数を参照する。通常ビルドでは再 export 済みの 3 関数以外は未使用になるため、
// glob import の `unused_imports` だけを許す（LP64 以外では syscall_ffi ごと cfg で除外される）。
#[allow(unused_imports)]
use syscall_ffi::*;
pub(crate) use syscall_ffi::{
    cap_ambient_clear_all, cap_ambient_raise, cap_bounding_drop, cap_set_thread, close_fds_from,
    execveat_fd, get_dumpable, get_keep_caps, has_any_child, rename_noreplace_at, set_dumpable,
    set_keep_caps,
};

/// `close_range` が無いカーネル向けの代替。`/proc/self/fd` の列挙を先に集めてから閉じる（列挙中の fd を閉じない）。
fn close_fds_from_proc(first: u32) -> io::Result<()> {
    let mut fds: Vec<i32> = Vec::new();
    for entry in std::fs::read_dir("/proc/self/fd")? {
        let name = entry?.file_name();
        if let Some(fd) = name.to_str().and_then(|s| s.parse::<i32>().ok())
            && u32::try_from(fd).is_ok_and(|v| v >= first)
        {
            fds.push(fd);
        }
    }
    for fd in fds {
        // 列挙に使った fd は閉じた時点で EBADF になり得る。それは無視する。
        // SAFETY: `close(2)` の引数は整数のみ。影響は呼び出しプロセスの fd 表の縮小のみ。
        let _ = unsafe { close(fd) };
    }
    Ok(())
}

/// `fd` が開いているか（`fcntl(F_GETFD)`）。
pub(crate) fn fd_is_open(fd: i32) -> bool {
    // SAFETY: 引数は整数のみでポインタを渡さない。読み取りだけで状態を変えない。
    unsafe { fcntl(fd, F_GETFD) != -1 }
}

/// `fd` の open file description の `O_NONBLOCK` を `on` にし、変更前に立っていたかを返す（`fcntl(F_GETFL / F_SETFL)`）。
///
/// file status flags は dup した fd・fork した先と共有されるため、呼び出し側が使い終わったら元へ戻す（#4815）。
pub(crate) fn set_status_nonblocking(fd: BorrowedFd<'_>, on: bool) -> io::Result<bool> {
    // SAFETY: 引数は整数のみでポインタを渡さない。読み取りだけで状態を変えない。
    let prev = unsafe { fcntl(fd.as_raw_fd(), F_GETFL) };
    if prev == -1 {
        return Err(io::Error::last_os_error());
    }
    let next = if on {
        prev | O_NONBLOCK
    } else {
        prev & !O_NONBLOCK
    };
    // SAFETY: 引数は整数のみ（可変長部は `int` 1 個）。変えるのは `fd` の file status flags の `O_NONBLOCK` だけ。
    if next != prev && unsafe { fcntl(fd.as_raw_fd(), F_SETFL, next) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(prev & O_NONBLOCK != 0)
}

/// ディレクトリを symlink を辿らずに開くための `open(2)` フラグ（`O_DIRECTORY | O_NOFOLLOW`）。
/// 対応外の arch では `Unsupported`（別 arch の値を流用しない。fail-closed）。
pub(crate) fn open_dir_nofollow_flags() -> io::Result<i32> {
    match (arch::O_DIRECTORY, arch::O_NOFOLLOW) {
        (Some(d), Some(n)) => Ok(d | n),
        _ => Err(unsupported()),
    }
}

/// `ENODATA`（include/uapi/asm-generic/errno.h の 61。x86_64・aarch64 で共通）。xattr が付いていない。
pub(crate) const ENODATA: i32 = 61;
/// `EOPNOTSUPP`（同 95。Linux の `ENOTSUP` と同値）。ファイルシステムが xattr に非対応。
pub(crate) const EOPNOTSUPP: i32 = 95;
/// `ERANGE`（include/uapi/asm-generic/errno-base.h の 34）。値が渡したバッファより大きい。
pub(crate) const ERANGE: i32 = 34;

/// `security.capability`（file capability。カーネルの `XATTR_NAME_CAPS`）の名前。NUL 終端。
const XATTR_NAME_CAPS: &[u8] = b"security.capability\0";
/// `security.capability` を読むバッファの大きさ（`VFS_CAP_REVISION_3` の 24 バイトちょうど。これを超える値は `ERANGE`）。
pub(crate) const FILE_CAPS_BUF_LEN: usize = 24;

/// `path` の `security.capability` を symlink を辿らず読む（`lgetxattr(2)`。読み取り専用）。
///
/// 値が無ければ `ENODATA`、非対応のファイルシステムなら `EOPNOTSUPP`、24 バイトを超えれば `ERANGE` を `io::Error`
/// の errno で返す。`security.*` はファイルの読み取り権限を要さない。`path` に NUL を含むと `InvalidInput`。
pub(crate) fn read_security_capability(path: &Path) -> io::Result<Vec<u8>> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut buf = [0u8; FILE_CAPS_BUF_LEN];
    // SAFETY: `c_path`・`XATTR_NAME_CAPS` は NUL 終端でこの呼び出しの間有効。`buf` はこの関数のスタック上の
    // 24 バイトで、`size` に同じ長さを渡すためカーネルは最大 24 バイトしか書かない。影響は読み取りのみ。
    let rc = unsafe {
        lgetxattr(
            c_path.as_ptr(),
            XATTR_NAME_CAPS.as_ptr().cast(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    let len = usize::try_from(rc).map_err(|_| io::Error::last_os_error())?;
    // 戻り値が渡した大きさを超えることはないが、外部（カーネル）応答として検証する。
    buf.get(..len)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| io::Error::from_raw_os_error(ERANGE))
}

/// 接続済みの UNIX ドメインソケットの相手の資格情報を取る（`getsockopt(SOL_SOCKET, SO_PEERCRED)`）。
///
/// 制御チャネルの accept 直後（サーバ）と connect 直後（クライアント）に、相手の uid を照合するために呼ぶ
/// （SEC-1・PLUG-12 と同じ考え方）。結果の大きさが `struct ucred` と一致しなければ `EINVAL`。
pub(crate) fn peer_credentials(fd: BorrowedFd<'_>) -> io::Result<PeerCredentials> {
    let (Some(level), Some(optname)) = (arch::SOL_SOCKET, arch::SO_PEERCRED) else {
        return Err(unsupported());
    };
    let mut cred = Ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let expected = u32::try_from(std::mem::size_of::<Ucred>())
        .map_err(|_| io::Error::from_raw_os_error(22))?;
    let mut len = expected;
    // SAFETY: `fd` は借用で呼び出しの間開いている。`cred` は `#[repr(C)]` の 12 バイトで `optval` に渡すポインタは
    // その先頭を指し、`len` は書き込み可能な大きさ（12）を表す `optlen`。カーネルは最大 `len` バイトを `cred` に書き、
    // `len` を実際の大きさへ更新する。いずれもこの関数のスタック上の値で呼び出しの間有効かつ排他的。
    let rc = unsafe {
        getsockopt(
            fd.as_raw_fd(),
            level,
            optname,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    check(i64::from(rc))?;
    if len != expected {
        return Err(io::Error::from_raw_os_error(22)); // EINVAL
    }
    Ok(PeerCredentials {
        pid: u32::try_from(cred.pid).unwrap_or(0),
        uid: cred.uid,
        gid: cred.gid,
    })
}

/// 制御チャネル用 FFI の LP64 限定モジュール（x86_64・aarch64 の 64 ビットのみ。#2140・SUP-1・REPAIR-5）。
///
/// `Timespec` は `time_t`・`long` が 8 バイトの LP64 を、`SOCK_NONBLOCK` / `SOCK_CLOEXEC` は asm-generic の値を
/// 前提とする（`SockaddrUn` 自体は LP64 非依存だが、制御チャネル全体が同じ対象に閉じるためここへ置く）。
/// 対象外のターゲットでは構造体も extern も持たず、後続の `cfg(not(...))` 側が `Unsupported` を返す。
#[cfg(any(
    all(target_arch = "x86_64", target_pointer_width = "64"),
    all(target_arch = "aarch64", target_pointer_width = "64")
))]
mod control_ffi {
    use super::check;
    use std::io;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::net::UnixStream;

    unsafe extern "C" {
        // SAFETY（宣言そのものの妥当性）: `int socket(int domain, int type, int protocol)`。制御チャネルの
        // non-blocking connect だけに使う（#2058・REPAIR-5）。
        fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
        // SAFETY（宣言そのものの妥当性）: `int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen)`
        // （`socklen_t` は Linux で u32）。
        fn connect(fd: i32, addr: *const std::ffi::c_void, addrlen: u32) -> i32;
        // SAFETY（宣言そのものの妥当性）: `int clock_gettime(clockid_t clk_id, struct timespec *tp)`
        // （`clockid_t` は i32）。LP64 の `struct timespec` は `time_t`・`long` がともに 8 バイト。
        fn clock_gettime(clock_id: i32, tp: *mut Timespec) -> i32;
        // SAFETY（宣言そのものの妥当性）: `ssize_t sendmsg(int sockfd, const struct msghdr *msg, int flags)`
        // （`ssize_t` は LP64 で isize）。制御チャネルの exec 用 pidfd の受け渡し（`SCM_RIGHTS`。#2626）だけに使う。
        fn sendmsg(fd: i32, msg: *const Msghdr, flags: i32) -> isize;
        // SAFETY（宣言そのものの妥当性）: `ssize_t recvmsg(int sockfd, struct msghdr *msg, int flags)`。同上。
        fn recvmsg(fd: i32, msg: *mut Msghdr, flags: i32) -> isize;
        // SAFETY（宣言そのものの妥当性）: `int poll(struct pollfd *fds, nfds_t nfds, int timeout)`（`nfds_t` は Linux の
        // glibc / musl の LP64 で `unsigned long` = u64）。`poll_revents` だけが呼ぶ（#4166・#5082）。
        fn poll(fds: *mut Pollfd, nfds: u64, timeout: i32) -> i32;
    }

    /// `struct pollfd`（8 バイト。`fd`・`events`・`revents` の順）。
    #[repr(C)]
    pub(super) struct Pollfd {
        pub(super) fd: i32,
        pub(super) events: i16,
        pub(super) revents: i16,
    }

    /// include/uapi/asm-generic/poll.h の値（x86_64・aarch64 で共通）。
    pub(super) const POLLIN: i16 = 0x0001;
    pub(super) const POLLERR: i16 = 0x0008;
    pub(super) const POLLHUP: i16 = 0x0010;
    pub(super) const POLLNVAL: i16 = 0x0020;
    pub(super) const POLLRDHUP: i16 = 0x2000;

    /// `fds` を 1 回の `poll(2)` で最大 `timeout` 待ち、それぞれの `revents` を返す。`EINTR` は `Interrupted`。
    pub(super) fn poll_revents<const N: usize>(
        fds: [std::os::fd::BorrowedFd<'_>; N],
        events: i16,
        timeout: std::time::Duration,
    ) -> io::Result<[i16; N]> {
        let mut pfds = fds.map(|fd| Pollfd {
            fd: fd.as_raw_fd(),
            events,
            revents: 0,
        });
        let timeout_ms = i32::try_from(timeout.as_nanos().div_ceil(1_000_000)).unwrap_or(i32::MAX);
        // SAFETY: `pfds` は `#[repr(C)]` の 8 バイトの要素が `N` 個並ぶ配列で、この関数のスタック上にあり呼び出しの間
        // 有効かつ排他的。`nfds` は同じ `N`。各 fd は `fds` の借用で開いている。カーネルは `revents` にだけ書く。
        // 本モジュールは LP64 の x86_64 / aarch64 でのみコンパイルされ、`nfds_t` は u64。
        let rc = unsafe { poll(pfds.as_mut_ptr(), N as u64, timeout_ms) };
        check(i64::from(rc))?;
        Ok(pfds.map(|pfd| pfd.revents))
    }

    /// `struct iovec`（LP64 で 16 バイト）。
    // フィールドはカーネルがポインタ越しに読み書きするもので、Rust からは読まない（dead_code の誤検出を避ける）。
    #[repr(C)]
    #[allow(dead_code)]
    struct Iovec {
        iov_base: *mut std::ffi::c_void,
        iov_len: usize,
    }

    /// `struct msghdr`（glibc / musl の LP64 で 56 バイト。カーネルの `struct user_msghdr` と同じ配置）。
    #[repr(C)]
    #[allow(dead_code)]
    struct Msghdr {
        msg_name: *mut std::ffi::c_void,
        msg_namelen: u32,
        msg_iov: *mut Iovec,
        msg_iovlen: usize,
        msg_control: *mut std::ffi::c_void,
        msg_controllen: usize,
        msg_flags: i32,
    }

    /// `struct cmsghdr`（LP64 で 16 バイト。データは 8 バイト境界から始まる）。
    #[repr(C)]
    #[allow(dead_code)]
    struct Cmsghdr {
        cmsg_len: usize,
        cmsg_level: i32,
        cmsg_type: i32,
    }

    /// 送信用の制御メッセージ（`SCM_RIGHTS` で fd を最大 4 本。`CMSG_SPACE(4 * 4)` = 32 バイト、
    /// 8 バイト整列）。使う長さは本数 n に応じた `cmsg_space(n)` だけで、残りはカーネルに見えない。
    #[repr(C)]
    #[allow(dead_code)]
    struct ControlFds {
        hdr: Cmsghdr,
        fds: [i32; MAX_SEND_FDS],
    }

    /// 受信用の制御バッファ（`CMSG_SPACE(4 * 4)` = 32 バイト = fd 4 本分。8 バイト整列）。溢れた fd は
    /// カーネルが `MSG_CTRUNC` を立てて閉じる。
    #[repr(C, align(8))]
    struct ControlBuf([u8; RECV_CONTROL_LEN]);

    /// `struct timespec`（LP64 の Linux。`time_t` と `long` はともに i64）。本モジュールは LP64 でのみ
    /// コンパイルされ、大きさはコンパイル時と単体テストが固定する。
    #[repr(C)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }

    /// `struct sockaddr_un`（`sa_family_t` は u16、`sun_path` は 108 バイト。大きさ 110）。
    #[repr(C)]
    struct SockaddrUn {
        sun_family: u16,
        sun_path: [u8; 108],
    }

    // レイアウトのずれはコンパイル時に検出する（推測したレイアウトで syscall しない）。
    const _: () = assert!(std::mem::size_of::<Timespec>() == 16);
    const _: () = assert!(std::mem::size_of::<SockaddrUn>() == 110);
    const _: () = assert!(std::mem::size_of::<Iovec>() == 16);
    const _: () = assert!(std::mem::size_of::<Msghdr>() == 56);
    const _: () = assert!(std::mem::size_of::<Cmsghdr>() == 16);
    const _: () = assert!(std::mem::size_of::<ControlFds>() == 32);
    const _: () = assert!(std::mem::align_of::<ControlFds>() == 8);

    /// `SOL_SOCKET`（asm-generic/socket.h。x86_64・aarch64 で共通）。
    const SOL_SOCKET: i32 = 1;
    /// `SCM_RIGHTS`（include/linux/socket.h）。
    const SCM_RIGHTS: i32 = 1;
    /// `MSG_NOSIGNAL`（0x4000。x86_64・aarch64 で共通）。
    const MSG_NOSIGNAL: i32 = 0x4000;
    /// `MSG_CMSG_CLOEXEC`（0x40000000。受け取った fd に close-on-exec を付ける）。
    const MSG_CMSG_CLOEXEC: i32 = 0x4000_0000;
    /// `MSG_CTRUNC`（制御データが切り詰められた）。
    const MSG_CTRUNC: i32 = 0x8;
    /// 受信する制御バッファの長さ。
    const RECV_CONTROL_LEN: usize = 32;
    /// cmsg のデータ部の先頭オフセット（`CMSG_LEN(0)` = ヘッダの 16 バイト）。
    const CMSG_HDR_LEN: usize = 16;
    /// 1 回の `sendmsg` で添えられる fd の上限（受信側の制御バッファ `RECV_CONTROL_LEN` と同じ 4 本。#3759）。
    pub(super) const MAX_SEND_FDS: usize = 4;

    /// `CMSG_LEN(4 * n)`（ヘッダ + データ。整列の詰め物を含まない）。
    pub(super) const fn cmsg_len(n: usize) -> usize {
        CMSG_HDR_LEN + 4 * n
    }

    /// `CMSG_SPACE(4 * n)`（`cmsg_len(n)` を 8 バイト境界へ切り上げた値。`msg_controllen` に使う）。
    /// `libc::CMSG_SPACE` は `const unsafe fn` で、照合のために `unsafe` を足さないため自前で計算し、
    /// 単体テストが具体値を照合する。
    pub(super) const fn cmsg_space(n: usize) -> usize {
        (cmsg_len(n) + 7) & !7
    }

    const AF_UNIX: i32 = 1;
    const SOCK_STREAM: i32 = 1;
    /// asm-generic の値（x86_64・aarch64 で共通）: `O_NONBLOCK`（0o4000）と `O_CLOEXEC`（0o2000000）。
    const SOCK_NONBLOCK: i32 = 0o4000;
    const SOCK_CLOEXEC: i32 = 0o2_000_000;
    /// `CLOCK_MONOTONIC`（include/uapi/linux/time.h）。`std::time::Instant` と同じ時計で、同一ホストの
    /// プロセス間で比較できる。
    const CLOCK_MONOTONIC: i32 = 1;

    /// 検証済み（非空・NUL なし・108 バイト未満）のパスバイト列へ non-blocking で 1 回接続する。
    pub(super) fn connect_bytes(bytes: &[u8]) -> io::Result<UnixStream> {
        let mut addr = SockaddrUn {
            sun_family: 0,
            sun_path: [0u8; 108],
        };
        addr.sun_family = u16::try_from(AF_UNIX).map_err(|_| io::Error::from_raw_os_error(22))?;
        for (dst, src) in addr.sun_path.iter_mut().zip(bytes) {
            *dst = *src;
        }
        // SAFETY: 引数は整数のみ。成功時の戻り値は新規に作られた所有権のある fd。本モジュールは LP64 の
        // x86_64 / aarch64 でのみコンパイルされる。
        let fd = unsafe { socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
        check(i64::from(fd))?;
        // SAFETY: `fd` は直前の `socket(2)` が返した有効な fd で、他に所有者がいない。`OwnedFd` が drop で閉じる。
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let len = u32::try_from(std::mem::size_of::<SockaddrUn>())
            .map_err(|_| io::Error::from_raw_os_error(22))?;
        loop {
            // SAFETY: `owned` は開いている fd。`addr` は `#[repr(C)]` の `sockaddr_un`（コンパイル時に 110 バイトを
            // 固定）で、`len` はその大きさ。いずれもこの関数のスタック上の値で呼び出しの間有効。カーネルは読むだけ。
            let rc = unsafe { connect(owned.as_raw_fd(), (&raw const addr).cast(), len) };
            match check(i64::from(rc)) {
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        let stream = UnixStream::from(owned);
        stream.set_nonblocking(false)?;
        Ok(stream)
    }

    pub(super) fn monotonic_now_ns() -> io::Result<u64> {
        let mut ts = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` は `#[repr(C)]` の 16 バイト（コンパイル時に固定）で、呼び出しの間有効かつ排他的。
        // カーネルは `ts` に書くだけ。本モジュールは LP64 の x86_64 / aarch64 でのみコンパイルされる。
        let rc = unsafe { clock_gettime(CLOCK_MONOTONIC, &raw mut ts) };
        check(i64::from(rc))?;
        let secs = u64::try_from(ts.tv_sec).map_err(|_| io::Error::from_raw_os_error(22))?;
        let nanos = u64::try_from(ts.tv_nsec).map_err(|_| io::Error::from_raw_os_error(22))?;
        secs.checked_mul(1_000_000_000)
            .and_then(|v| v.checked_add(nanos))
            .ok_or_else(|| io::Error::from_raw_os_error(22))
    }

    /// `sock` へ `data` を送り、`fds`（最大 4 本。空なら制御メッセージを付けない）を `SCM_RIGHTS` で
    /// 添える。送れたバイト数を返す（ストリームなので短い書き込みはあり得る。fd は最初に送れたバイトに付く。
    /// 呼び出し側が残りを fd なしで書く）。`fds` が上限超なら syscall の前に `InvalidInput`。
    /// `EINTR` は再試行せず `Interrupted` のまま返す（呼び出し側が絶対期限を確認して再試行する。REPAIR-5）。
    pub(super) fn send_with_fds(
        sock: std::os::fd::BorrowedFd<'_>,
        data: &[u8],
        fds: &[std::os::fd::BorrowedFd<'_>],
    ) -> io::Result<usize> {
        if fds.len() > MAX_SEND_FDS {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let mut control = ControlFds {
            hdr: Cmsghdr {
                cmsg_len: cmsg_len(fds.len()),
                cmsg_level: SOL_SOCKET,
                cmsg_type: SCM_RIGHTS,
            },
            fds: [-1; MAX_SEND_FDS],
        };
        for (slot, fd) in control.fds.iter_mut().zip(fds) {
            *slot = fd.as_raw_fd();
        }
        let mut iov = Iovec {
            iov_base: data.as_ptr().cast_mut().cast(),
            iov_len: data.len(),
        };
        let (msg_control, msg_controllen) = if fds.is_empty() {
            (std::ptr::null_mut(), 0)
        } else {
            ((&raw mut control).cast(), cmsg_space(fds.len()))
        };
        let msg = Msghdr {
            msg_name: std::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &raw mut iov,
            msg_iovlen: 1,
            msg_control,
            msg_controllen,
            msg_flags: 0,
        };
        {
            // SAFETY: `sock`・`fds` は借用で呼び出しの間開いている。`msg` は `#[repr(C)]` の 56 バイト（コンパイル時に固定）で、
            // `msg_iov` は 1 要素の `iov`（`data` の先頭と長さ。カーネルは読むだけ）を指す。`fds` が空でなければ
            // `msg_control` は 32 バイトの `ControlFds`（8 バイト整列）を指し、`msg_controllen` = `cmsg_space(n)` は
            // その大きさ（n <= 4 は冒頭で確認済み）以下で、先頭 `cmsg_len(n)` バイトが初期化済みの cmsg。空なら null・長さ 0。
            // いずれもこの関数のスタック上の値か呼び出し元の借用で、呼び出しの間有効。`msg_name` は null・長さ 0。
            // カーネルは各 fd の複製を受け手に作るだけで、呼び出し側の fd の所有権は動かない。
            // 本モジュールは LP64 の x86_64 / aarch64 でのみコンパイルされる。
            let rc = unsafe { sendmsg(sock.as_raw_fd(), &raw const msg, MSG_NOSIGNAL) };
            let n = check(rc as i64)?;
            usize::try_from(n).map_err(|_| io::Error::from_raw_os_error(22))
        }
    }

    #[cfg(test)]
    thread_local! {
        /// 真なら次の [`recv_with_fds`] 1 回だけ、制御データの長さを受信領域いっぱいとして解析させる（SUP-6）。
        /// fd が 2 本なら、後ろの 8 バイトの 0 が足りないヘッダになって解析が失敗する。
        pub(super) static PARSE_WHOLE_CONTROL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// `sock` から最大 `buf.len()` バイトと、添えられた `SCM_RIGHTS` の fd（最大 4 本）を 1 回の `recvmsg` で受ける。
    /// 受け取った fd は close-on-exec で、`OwnedFd` として返す（呼び出し側が不要なら drop で閉じる）。
    /// `EINTR` は再試行せず `Interrupted` のまま返す（呼び出し側が絶対期限を確認して再試行する。REPAIR-5）。
    pub(super) fn recv_with_fds(
        sock: std::os::fd::BorrowedFd<'_>,
        buf: &mut [u8],
    ) -> io::Result<super::Received> {
        let mut control = ControlBuf([0u8; RECV_CONTROL_LEN]);
        let mut iov = Iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut msg = Msghdr {
            msg_name: std::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &raw mut iov,
            msg_iovlen: 1,
            msg_control: (&raw mut control).cast(),
            msg_controllen: RECV_CONTROL_LEN,
            msg_flags: 0,
        };
        let n = {
            // SAFETY: `sock` は借用で呼び出しの間開いている。`msg` は `#[repr(C)]` の 56 バイトで、`msg_iov` は 1 要素の
            // `iov`（`buf` の先頭と長さ。カーネルは `buf` に最大その長さを書く）、`msg_control` は 32 バイトの
            // `ControlBuf`（8 バイト整列。`msg_controllen` はその大きさ）を指す。いずれも呼び出しの間有効かつ排他的。
            // カーネルは `msg_controllen`・`msg_flags` を更新する。本モジュールは LP64 の x86_64 / aarch64 でのみ
            // コンパイルされる。
            let rc = unsafe { recvmsg(sock.as_raw_fd(), &raw mut msg, MSG_CMSG_CLOEXEC) };
            let n = check(rc as i64)?;
            usize::try_from(n).map_err(|_| io::Error::from_raw_os_error(22))?
        };
        let used = msg.msg_controllen.min(RECV_CONTROL_LEN);
        #[cfg(test)]
        let used = if PARSE_WHOLE_CONTROL.take() {
            RECV_CONTROL_LEN
        } else {
            used
        };
        let raw = control.0.get(..used).unwrap_or(&[]);
        // 解析が途中で失敗しても、それまでに読めた fd は `OwnedFd` にして drop で閉じる（fd の漏れを防ぐ）。
        let mut raw_fds = Vec::new();
        let parsed = parse_rights_into(raw, &mut raw_fds);
        let fds: Vec<OwnedFd> = raw_fds
            .into_iter()
            // SAFETY: `recvmsg(2)` が呼び出しプロセスの fd 表へ新規に作った fd で、他に所有者がいない。`OwnedFd` が
            // drop で閉じる。値は `parse_rights_into` がカーネルの返した `SCM_RIGHTS` から読んだもので、非負に限る。
            .map(|raw_fd| unsafe { OwnedFd::from_raw_fd(raw_fd) })
            .collect();
        parsed?;
        Ok(super::Received {
            len: n,
            fds,
            truncated: msg.msg_flags & MSG_CTRUNC != 0,
        })
    }

    /// 制御データのバイト列から `SCM_RIGHTS` の fd 番号を取り出す（純関数。添字アクセスをしない）。
    /// 長さの足りないヘッダ・範囲外の `cmsg_len`・4 の倍数でないデータ・負値の fd は `InvalidData`。他の種別の cmsg は読み飛ばす。
    #[cfg(test)]
    pub(super) fn parse_rights(control: &[u8]) -> io::Result<Vec<i32>> {
        let mut fds = Vec::new();
        parse_rights_into(control, &mut fds)?;
        Ok(fds)
    }

    /// [`parse_rights`] の本体。失敗しても、失敗までに読めた fd 番号は `fds` に残す（呼び出し側が閉じるため）。
    /// `fds` に入るのは非負の値だけ（負値は `OwnedFd` にできないため、積まずに失敗する。SUP-6・#2717）。
    pub(super) fn parse_rights_into(control: &[u8], fds: &mut Vec<i32>) -> io::Result<()> {
        let bad = || io::Error::from(io::ErrorKind::InvalidData);
        let mut pos = 0usize;
        while pos < control.len() {
            let head_end = pos.checked_add(CMSG_HDR_LEN).ok_or_else(bad)?;
            let head = control.get(pos..head_end).ok_or_else(bad)?;
            let (len_bytes, rest) = head.split_first_chunk::<8>().ok_or_else(bad)?;
            let (level_bytes, rest) = rest.split_first_chunk::<4>().ok_or_else(bad)?;
            let (type_bytes, _) = rest.split_first_chunk::<4>().ok_or_else(bad)?;
            let cmsg_len = usize::from_ne_bytes(*len_bytes);
            let level = i32::from_ne_bytes(*level_bytes);
            let kind = i32::from_ne_bytes(*type_bytes);
            let end = pos.checked_add(cmsg_len).ok_or_else(bad)?;
            if cmsg_len < CMSG_HDR_LEN || end > control.len() {
                return Err(bad());
            }
            if level == SOL_SOCKET && kind == SCM_RIGHTS {
                let data = control.get(head_end..end).ok_or_else(bad)?;
                if data.len() % 4 != 0 {
                    return Err(bad());
                }
                let (words, _) = data.as_chunks::<4>();
                for word in words {
                    let fd = i32::from_ne_bytes(*word);
                    if fd < 0 {
                        return Err(bad());
                    }
                    fds.push(fd);
                }
            }
            // 次の cmsg は 8 バイト境界から始まる。
            pos = end.checked_add(7).ok_or_else(bad)? & !7;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn control_constants() -> (i32, i32, i32, i32, i32) {
        (
            SOL_SOCKET,
            SCM_RIGHTS,
            MSG_NOSIGNAL,
            MSG_CMSG_CLOEXEC,
            MSG_CTRUNC,
        )
    }

    #[cfg(test)]
    pub(super) fn layout_sizes() -> (usize, usize) {
        (
            std::mem::size_of::<Timespec>(),
            std::mem::size_of::<SockaddrUn>(),
        )
    }

    /// 制御チャネル用 FFI と `libc` の機械照合（親の `libc_abi` と同じ方針。#1840。コンパイル時評価のみ）。
    #[cfg(test)]
    mod libc_abi {
        use super::*;
        use std::mem::{align_of, offset_of, size_of};

        const _: () = {
            assert!(AF_UNIX == libc::AF_UNIX);
            assert!(SOCK_STREAM == libc::SOCK_STREAM);
            assert!(SOCK_NONBLOCK == libc::SOCK_NONBLOCK);
            assert!(SOCK_CLOEXEC == libc::SOCK_CLOEXEC);
            assert!(CLOCK_MONOTONIC == libc::CLOCK_MONOTONIC);
            // Timespec（LP64 の struct timespec）。
            assert!(size_of::<Timespec>() == size_of::<libc::timespec>());
            assert!(align_of::<Timespec>() == align_of::<libc::timespec>());
            assert!(offset_of!(Timespec, tv_sec) == offset_of!(libc::timespec, tv_sec));
            assert!(offset_of!(Timespec, tv_nsec) == offset_of!(libc::timespec, tv_nsec));
            assert!(size_of::<i64>() == size_of::<libc::c_long>());
            // SockaddrUn。自前の sun_path は u8 で、x86_64 の c_char（i8）と符号が違う。バイト列としてしか使わないため
            // 大きさとオフセットで照合する。
            assert!(size_of::<SockaddrUn>() == size_of::<libc::sockaddr_un>());
            assert!(align_of::<SockaddrUn>() == align_of::<libc::sockaddr_un>());
            assert!(
                offset_of!(SockaddrUn, sun_family) == offset_of!(libc::sockaddr_un, sun_family)
            );
            assert!(offset_of!(SockaddrUn, sun_path) == offset_of!(libc::sockaddr_un, sun_path));
            assert!(size_of::<u16>() == size_of::<libc::sa_family_t>());
            assert!(size_of::<[u8; 108]>() == size_of::<[libc::c_char; 108]>());
        };

        // libc 0.2.189 の musl では `time_t` が非推奨(32 bit musl の 64 bit 化の予告)。LP64 の aarch64 では
        // i64 のままなので照合は残し、警告だけ許す(#2274。ゲスト向け aarch64 musl の型検査)。
        #[cfg_attr(target_env = "musl", allow(deprecated))]
        const _: () = {
            assert!(size_of::<i64>() == size_of::<libc::time_t>());
        };

        const _: unsafe extern "C" fn(libc::c_int, libc::c_int, libc::c_int) -> libc::c_int =
            socket;
        const _: unsafe extern "C" fn(libc::c_int, libc::c_int, libc::c_int) -> libc::c_int =
            libc::socket;
        // connect の第 2 引数は自前が不透明ポインタ（c_void）、libc は sockaddr を指すポインタ。どちらも同じ幅の
        // データポインタで ABI は同じ。渡す SockaddrUn のレイアウトは上で照合している。
        const _: unsafe extern "C" fn(
            libc::c_int,
            *const libc::c_void,
            libc::socklen_t,
        ) -> libc::c_int = connect;
        const _: unsafe extern "C" fn(
            libc::c_int,
            *const libc::sockaddr,
            libc::socklen_t,
        ) -> libc::c_int = libc::connect;
        const _: unsafe extern "C" fn(libc::clockid_t, *mut Timespec) -> libc::c_int =
            clock_gettime;
        const _: unsafe extern "C" fn(libc::clockid_t, *mut libc::timespec) -> libc::c_int =
            libc::clock_gettime;

        // ---- exec 用 pidfd の受け渡し（`SCM_RIGHTS`。#2626・SUP-6・SEC-1）の宣言 ----
        // 定数（`SOL_SOCKET`・`SCM_RIGHTS`・`MSG_*`）。いずれも `libc` は `c_int`。
        const _: () = {
            assert!(SOL_SOCKET == libc::SOL_SOCKET);
            assert!(SCM_RIGHTS == libc::SCM_RIGHTS);
            assert!(MSG_NOSIGNAL == libc::MSG_NOSIGNAL);
            assert!(MSG_CMSG_CLOEXEC == libc::MSG_CMSG_CLOEXEC);
            assert!(MSG_CTRUNC == libc::MSG_CTRUNC);
            // `CMSG_HDR_LEN`（`CMSG_LEN(0)`）は LP64 で `cmsghdr` の大きさと同じ（8 バイト整列の 16 バイト）。
            assert!(CMSG_HDR_LEN == size_of::<libc::cmsghdr>());
            assert!(size_of::<isize>() == size_of::<libc::ssize_t>());
        };

        // `Iovec`: `libc::iovec`（全ターゲット共通。フィールド名も同じ）。
        const _: () = {
            assert!(size_of::<Iovec>() == size_of::<libc::iovec>());
            assert!(align_of::<Iovec>() == align_of::<libc::iovec>());
            assert!(offset_of!(Iovec, iov_base) == offset_of!(libc::iovec, iov_base));
            assert!(offset_of!(Iovec, iov_len) == offset_of!(libc::iovec, iov_len));
        };

        // `Msghdr`・`Cmsghdr`: `libc::msghdr`・`libc::cmsghdr`。musl は `msg_iovlen`・`msg_controllen`・`cmsg_len` を 32 bit と
        // 非公開のパディングで持つため、大きさ・境界・公開フィールドの位置を比べる（core の `seccomp_notify` と同じ。#4825）。
        #[cfg(any(target_env = "gnu", all(target_env = "musl", target_arch = "aarch64")))]
        const _: () = {
            assert!(size_of::<Msghdr>() == size_of::<libc::msghdr>());
            assert!(align_of::<Msghdr>() == align_of::<libc::msghdr>());
            assert!(offset_of!(Msghdr, msg_name) == offset_of!(libc::msghdr, msg_name));
            assert!(offset_of!(Msghdr, msg_namelen) == offset_of!(libc::msghdr, msg_namelen));
            assert!(offset_of!(Msghdr, msg_iov) == offset_of!(libc::msghdr, msg_iov));
            assert!(offset_of!(Msghdr, msg_iovlen) == offset_of!(libc::msghdr, msg_iovlen));
            assert!(offset_of!(Msghdr, msg_control) == offset_of!(libc::msghdr, msg_control));
            assert!(offset_of!(Msghdr, msg_controllen) == offset_of!(libc::msghdr, msg_controllen));
            assert!(offset_of!(Msghdr, msg_flags) == offset_of!(libc::msghdr, msg_flags));

            assert!(size_of::<Cmsghdr>() == size_of::<libc::cmsghdr>());
            // musl は `cmsg_len` が 32 bit で境界が 4。自前の 8 はカーネルの `size_t` に合わせたもので、より厳しい。
            #[cfg(target_env = "gnu")]
            assert!(align_of::<Cmsghdr>() == align_of::<libc::cmsghdr>());
            #[cfg(target_env = "musl")]
            assert!(align_of::<Cmsghdr>() >= align_of::<libc::cmsghdr>());
            assert!(offset_of!(Cmsghdr, cmsg_len) == offset_of!(libc::cmsghdr, cmsg_len));
            assert!(offset_of!(Cmsghdr, cmsg_level) == offset_of!(libc::cmsghdr, cmsg_level));
            assert!(offset_of!(Cmsghdr, cmsg_type) == offset_of!(libc::cmsghdr, cmsg_type));
        };

        // 対象外: `ControlFds`・`ControlBuf`・`RECV_CONTROL_LEN`・`MAX_SEND_FDS` は制御メッセージの入れ物と本実装の上限で、
        // `libc` に対応物が無い（`libc::CMSG_SPACE` は `const unsafe fn` で、照合のために `unsafe` を足さない。
        // `cmsg_len`・`cmsg_space` の具体値は単体テストが照合する）。`cmsghdr` に対する整列と、`ControlFds` のデータ部が
        // `CMSG_DATA`（ヘッダの直後。LP64 で 16 バイト目）に来ることだけを確かめる。
        const _: () = {
            assert!(align_of::<ControlFds>() >= align_of::<libc::cmsghdr>());
            assert!(align_of::<ControlBuf>() >= align_of::<libc::cmsghdr>());
            assert!(offset_of!(ControlFds, hdr) == 0);
            assert!(offset_of!(ControlFds, fds) == size_of::<libc::cmsghdr>());
            // poll（#4166）。
            assert!(size_of::<Pollfd>() == size_of::<libc::pollfd>());
            assert!(align_of::<Pollfd>() == align_of::<libc::pollfd>());
            assert!(offset_of!(Pollfd, fd) == offset_of!(libc::pollfd, fd));
            assert!(offset_of!(Pollfd, events) == offset_of!(libc::pollfd, events));
            assert!(offset_of!(Pollfd, revents) == offset_of!(libc::pollfd, revents));
            assert!(POLLIN == libc::POLLIN);
            assert!(POLLERR == libc::POLLERR);
            assert!(POLLHUP == libc::POLLHUP);
            assert!(POLLNVAL == libc::POLLNVAL);
            assert!(POLLRDHUP == libc::POLLRDHUP);
        };

        // `sendmsg`・`recvmsg`。自前は `Msghdr` を指すため、ポインタ先の型を別々に書く（`Msghdr` の同一性は上の構造体の
        // 照合が保証する）。
        const _: unsafe extern "C" fn(libc::c_int, *const Msghdr, libc::c_int) -> libc::ssize_t =
            sendmsg;
        const _: unsafe extern "C" fn(
            libc::c_int,
            *const libc::msghdr,
            libc::c_int,
        ) -> libc::ssize_t = libc::sendmsg;
        const _: unsafe extern "C" fn(libc::c_int, *mut Msghdr, libc::c_int) -> libc::ssize_t =
            recvmsg;
        const _: unsafe extern "C" fn(
            libc::c_int,
            *mut libc::msghdr,
            libc::c_int,
        ) -> libc::ssize_t = libc::recvmsg;
        // `poll`。自前は `Pollfd` を指すため、ポインタ先の型を別々に書く（`nfds_t` は LP64 で `unsigned long`）。
        const _: unsafe extern "C" fn(*mut Pollfd, u64, libc::c_int) -> libc::c_int = poll;
        const _: unsafe extern "C" fn(*mut libc::pollfd, libc::nfds_t, libc::c_int) -> libc::c_int =
            libc::poll;
    }
}

/// LP64 でない（または x86_64 / aarch64 でない）ターゲットのフォールバック。構造体レイアウトを推測せず
/// `Unsupported` を返す（fail-closed。#2140・REPAIR-5）。
#[cfg(not(any(
    all(target_arch = "x86_64", target_pointer_width = "64"),
    all(target_arch = "aarch64", target_pointer_width = "64")
)))]
mod control_ffi {
    use std::io;
    use std::os::unix::net::UnixStream;

    /// `pre_exec` からは呼ばれない（fork 後の経路ではない）ため、メッセージ付きでヒープを確保してよい（#3313）。
    fn unsupported_control() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "control channel syscalls are not supported on this architecture",
        )
    }

    pub(super) fn connect_bytes(_bytes: &[u8]) -> io::Result<UnixStream> {
        Err(unsupported_control())
    }

    pub(super) fn monotonic_now_ns() -> io::Result<u64> {
        Err(unsupported_control())
    }

    pub(super) fn send_with_fds(
        _sock: std::os::fd::BorrowedFd<'_>,
        _data: &[u8],
        _fds: &[std::os::fd::BorrowedFd<'_>],
    ) -> io::Result<usize> {
        Err(unsupported_control())
    }

    pub(super) fn recv_with_fds(
        _sock: std::os::fd::BorrowedFd<'_>,
        _buf: &mut [u8],
    ) -> io::Result<super::Received> {
        Err(unsupported_control())
    }

    pub(super) const POLLIN: i16 = 0x0001;
    pub(super) const POLLERR: i16 = 0x0008;
    pub(super) const POLLHUP: i16 = 0x0010;
    pub(super) const POLLNVAL: i16 = 0x0020;
    pub(super) const POLLRDHUP: i16 = 0x2000;

    pub(super) fn poll_revents<const N: usize>(
        _fds: [std::os::fd::BorrowedFd<'_>; N],
        _events: i16,
        _timeout: std::time::Duration,
    ) -> io::Result<[i16; N]> {
        Err(unsupported_control())
    }
}

/// [`recv_with_fds`] の結果。
#[derive(Debug)]
pub(crate) struct Received {
    /// 受け取ったバイト数。
    pub(crate) len: usize,
    /// 添えられていた fd（close-on-exec。最大 4 本。drop で閉じる）。
    pub(crate) fds: Vec<std::os::fd::OwnedFd>,
    /// 制御データが切り詰められた（受け切れなかった fd はカーネルが閉じている）。
    pub(crate) truncated: bool,
}

/// `data` を送り、`fd` を `SCM_RIGHTS` で 1 本添える（`sendmsg(2)`）。制御チャネルの exec 用 pidfd の受け渡し
/// （サーバ側。#2626・SUP-6・SEC-1）。送れたバイト数を返す（短い書き込みは呼び出し側が残りを書く）。
/// 製品コードは複数 fd 版 [`send_with_fds`] を使う（#4075）ため、単一 fd 版は試験専用。
/// LP64 の x86_64 / aarch64 以外は `Unsupported`（#2140）。
#[cfg(test)]
pub(crate) fn send_with_fd(
    sock: BorrowedFd<'_>,
    data: &[u8],
    fd: BorrowedFd<'_>,
) -> io::Result<usize> {
    control_ffi::send_with_fds(sock, data, &[fd])
}

/// `data` を送り、`fds`（最大 4 本。空なら制御メッセージなし）を `SCM_RIGHTS` で添える
/// （`sendmsg(2)`。`MSG_NOSIGNAL`）。stream-exec の channel の複数 fd 送信（#3759・SUP-6）。送れたバイト数を返す
/// （短い書き込みは呼び出し側が残りを fd なしで書く）。上限超は `InvalidInput`、`EINTR` は `Interrupted` のまま返す。
/// LP64 の x86_64 / aarch64 以外は `Unsupported`（#2140）。
pub(crate) fn send_with_fds(
    sock: BorrowedFd<'_>,
    data: &[u8],
    fds: &[BorrowedFd<'_>],
) -> io::Result<usize> {
    control_ffi::send_with_fds(sock, data, fds)
}

/// 最大 `buf.len()` バイトと添えられた fd（最大 4 本）を 1 回で受ける（`recvmsg(2)`。close-on-exec）。
/// 制御チャネルの exec 用 pidfd の受け取り（クライアント側。#2626）。呼び出し側は fd の本数と `truncated` を
/// 検証し、想定外なら `fds` を drop して閉じる。LP64 の x86_64 / aarch64 以外は `Unsupported`。
pub(crate) fn recv_with_fds(sock: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<Received> {
    control_ffi::recv_with_fds(sock, buf)
}

/// [`poll_revents_now`] で見る `revents` のうち、相手の消滅・fd の異常を表すビットの集合
/// （`POLLHUP | POLLERR | POLLRDHUP | POLLNVAL`。`POLLIN` は含まない）。
pub(crate) const POLL_GONE_MASK: i16 =
    control_ffi::POLLHUP | control_ffi::POLLERR | control_ffi::POLLRDHUP | control_ffi::POLLNVAL;

/// `POLLIN`（読めるデータがある）。
pub(crate) const POLL_IN: i16 = control_ffi::POLLIN;

/// `POLLRDHUP`（ストリームの相手が書き込み側を閉じた。要求しないと返らない）。
pub(crate) const POLL_RDHUP: i16 = control_ffi::POLLRDHUP;

/// `POLLHUP`（常に返る。試験が個別のビットを確かめるために使う）。
#[cfg(test)]
pub(crate) const POLL_HUP: i16 = control_ffi::POLLHUP;

/// `fd` を `poll(2)` の `timeout = 0` で 1 回だけ見て、立っている `revents` を返す（待たない・読まない・消費しない）。
/// stream-exec の helper が要求元（plugin-cri）の channel の消滅を検知する（`requester_gone`。#4166・SUP-6・REPAIR-5）。
/// `events` には `POLLRDHUP` を含めること（要求しないと返らない）。失敗（`EINTR` 等）は `Err` で、呼び出し側が
/// 「取り消さない」に倒す。LP64 の x86_64 / aarch64 以外は `Unsupported`。
pub(crate) fn poll_revents_now(fd: BorrowedFd<'_>, events: i16) -> io::Result<i16> {
    poll_revents([fd], events, std::time::Duration::ZERO).map(|[revents]| revents)
}

/// `fds` のどれかが準備できるまで `poll(2)` で最大 `timeout` 待ち、それぞれの `revents` を返す（期限切れはすべて 0）。
/// `timeout` はミリ秒へ切り上げ、`i32::MAX` ミリ秒（約 24 日）で頭打ちにする。`EINTR` は `Interrupted` で返す。
/// LP64 の x86_64 / aarch64 以外は `Unsupported`。
pub(crate) fn poll_revents<const N: usize>(
    fds: [BorrowedFd<'_>; N],
    events: i16,
    timeout: std::time::Duration,
) -> io::Result<[i16; N]> {
    control_ffi::poll_revents(fds, events, timeout)
}

/// UNIX ドメインソケットへ non-blocking で 1 回だけ接続を試みる（制御チャネルのクライアント。#2058・REPAIR-5）。
///
/// `UnixStream::connect` は相手の listen backlog が満杯だと無期限にブロックし、期限で打ち切れない。ここでは
/// `SOCK_NONBLOCK` のソケットで `connect(2)` を 1 回呼び、backlog 満杯は `WouldBlock`（`EAGAIN`）で即座に返す。
/// 呼び出し元が絶対期限まで間隔を置いて再試行し、期限で自分の fd を閉じる（作業スレッドも fd も残らない）。
/// 成功時は blocking に戻した `UnixStream` を返す。`NotFound`（`ENOENT`）・`ConnectionRefused` はそのまま返す。
/// パスが空（全 0 の `sun_path` は abstract namespace の名前と解釈されうる）・`sun_path`（108 バイト、終端 NUL を
/// 含む）に収まらない・NUL を含む場合は、syscall より前に `InvalidInput`。LP64 の x86_64 / aarch64 以外は
/// `Unsupported`（#2140）。
pub(crate) fn connect_unix_nonblocking(path: &Path) -> io::Result<UnixStream> {
    let bytes = path.as_os_str().as_bytes();
    // 終端 NUL のために 1 バイト残す。
    if bytes.is_empty() || bytes.len() >= 108 || bytes.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    control_ffi::connect_bytes(bytes)
}

/// `CLOCK_MONOTONIC` の現在値（ナノ秒）。制御チャネルの絶対期限の基準（同一ホストの別プロセスと比較できる。
/// #2058・REPAIR-5）。負の値・桁あふれは `EINVAL`。LP64 の x86_64 / aarch64 以外は `Unsupported`（#2140）。
pub(crate) fn monotonic_now_ns() -> io::Result<u64> {
    control_ffi::monotonic_now_ns()
}

/// 新しいセッションを作り、呼び出しプロセスをそのリーダー兼新しいプロセスグループのリーダーにする（`setsid(2)`）。
/// 制御端末は外れる。SUP-14 の要素 (B)（pty 非経由の起動。TASK-171.2・#537）で、`privilege::detach_session` が
/// ランチャーの入口で呼ぶ。既にプロセスグループのリーダーなら `EPERM`（呼び出し元が扱う）。
pub(crate) fn new_session() -> io::Result<()> {
    // SAFETY: 引数もポインタも無い。影響は呼び出しプロセスのセッション・プロセスグループ・制御端末の関係だけで、
    // メモリ安全性に影響しない。単一スレッドである必要は無い。
    let rc = unsafe { setsid() };
    check(i64::from(rc)).map(|_| ())
}

/// 自前の FFI 宣言と `libc` の機械照合（コンパイル時の `const` 評価のみ。関数は呼ばず `unsafe` を足さない。
/// #1840・#1837・#1318・MVM-4・REPAIR-7・REPAIR-12。方式は docs/design/ffi-libc-check.md）。
///
/// `libc` は dev-dependencies だけ（`libc` =0.2.189）で、製品コードの依存グラフは変わらない。
/// 対象は本モジュールが対応する LP64 の x86_64・aarch64 に限る（`syscall(i64, ...)` が LP64 前提のため、宣言自体も同じ cfg に限った。#3100）。
/// 他の構成は `arch` が `None` を返す `Unsupported` の fail-closed で、照合する値が無い。
/// `arch` の値と `libc` の値はどちらもターゲットの cfg で決まるため、同じ cfg の下で比べる（他ターゲットの値は流用しない）。
///
/// 対象外（`libc` 0.2.189 に対応物が無い）:
/// - `LINUX_CAPABILITY_VERSION_3`・`CapUserHeader`・`CapUserData`: カーネルの include/uapi/linux/capability.h の
///   `_LINUX_CAPABILITY_VERSION_3`・`struct __user_cap_header_struct`・`__user_cap_data_struct`。実行時には
///   `/proc/thread-self/status` との一致を見る単体テストが `capget` の結果を照合する。
/// - `XATTR_NAME_CAPS`: include/uapi/linux/xattr.h の `XATTR_NAME_CAPS`。
/// - `FILE_CAPS_BUF_LEN`: include/uapi/linux/capability.h の `XATTR_CAPS_SZ_3`（24）に対応する。
/// - `MAX_EXEC_VECTOR`・`CAP_NUMBER_LIMIT`: FFI ではなく自前の上限。
/// - `arch` の非 LP64 系統: 値が `None` で照合する値が無い。
///
/// 関数内のローカル定数やリテラルで書いた errno 等は項目として参照できないため、`libc` の値をリテラルと比べる。
#[cfg(all(
    test,
    any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    )
))]
mod libc_abi {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    const fn opt_i64_eq(o: Option<i64>, v: i64) -> bool {
        match o {
            Some(x) => x == v,
            None => false,
        }
    }
    const fn opt_i32_eq(o: Option<i32>, v: libc::c_int) -> bool {
        match o {
            Some(x) => x == v,
            None => false,
        }
    }
    /// `c_int` を負でないことを確かめて `u64` へ広げる（符号の食い違いを見逃さない）。
    const fn widen_u64(v: libc::c_int) -> u64 {
        assert!(v >= 0);
        v as u64
    }
    /// `c_int` を `i64` へ広げる（拡幅で切り詰めは起きない）。
    const fn widen_i64(v: libc::c_int) -> i64 {
        v as i64
    }

    const _: () = {
        // arch（syscall 番号・open フラグ・ソケット定数）。
        assert!(opt_i64_eq(arch::SYS_CAPGET, libc::SYS_capget));
        assert!(opt_i64_eq(arch::SYS_CAPSET, libc::SYS_capset));
        assert!(opt_i64_eq(arch::SYS_EXECVEAT, libc::SYS_execveat));
        assert!(opt_i64_eq(arch::SYS_WAITID, libc::SYS_waitid));
        assert!(opt_i64_eq(arch::SYS_RENAMEAT2, libc::SYS_renameat2));
        assert!(opt_i32_eq(arch::O_DIRECTORY, libc::O_DIRECTORY));
        assert!(opt_i32_eq(arch::O_NOFOLLOW, libc::O_NOFOLLOW));
        assert!(opt_i32_eq(arch::SOL_SOCKET, libc::SOL_SOCKET));
        assert!(opt_i32_eq(arch::SO_PEERCRED, libc::SO_PEERCRED));
        // errno。
        assert!(EPERM == libc::EPERM);
        assert!(EIO == libc::EIO);
        assert!(ENODATA == libc::ENODATA);
        assert!(EOPNOTSUPP == libc::EOPNOTSUPP);
        assert!(ERANGE == libc::ERANGE);
        // prctl。
        assert!(PR_GET_DUMPABLE == libc::PR_GET_DUMPABLE);
        assert!(PR_SET_DUMPABLE == libc::PR_SET_DUMPABLE);
        assert!(PR_GET_KEEPCAPS == libc::PR_GET_KEEPCAPS);
        assert!(PR_SET_KEEPCAPS == libc::PR_SET_KEEPCAPS);
        assert!(PR_CAPBSET_DROP == libc::PR_CAPBSET_DROP);
        assert!(PR_CAP_AMBIENT == libc::PR_CAP_AMBIENT);
        assert!(PR_CAP_AMBIENT_RAISE == widen_u64(libc::PR_CAP_AMBIENT_RAISE));
        assert!(PR_CAP_AMBIENT_CLEAR_ALL == widen_u64(libc::PR_CAP_AMBIENT_CLEAR_ALL));
        // そのほか。
        assert!(AT_EMPTY_PATH == widen_i64(libc::AT_EMPTY_PATH));
        assert!(SYS_CLOSE_RANGE == libc::SYS_close_range);
        // waitid（has_any_child）。P_ALL は列挙型（c_uint）なので i64 へ広げて比べる。
        assert!(P_ALL == libc::P_ALL as i64);
        assert!(WNOHANG == widen_i64(libc::WNOHANG));
        assert!(WEXITED == widen_i64(libc::WEXITED));
        assert!(WNOWAIT == widen_i64(libc::WNOWAIT));
        assert!(EINTR == libc::EINTR);
        assert!(ECHILD == libc::ECHILD);
        // has_any_child の受け領域は libc の `siginfo_t` 以上の大きさ・アラインメントを持つ（`[u64; 16]`）。
        assert!(size_of::<libc::siginfo_t>() <= SIGINFO_BYTES);
        assert!(align_of::<libc::siginfo_t>() <= align_of::<u64>());
        assert!(F_GETFD == libc::F_GETFD);
        assert!(F_GETFL == libc::F_GETFL);
        assert!(F_SETFL == libc::F_SETFL);
        assert!(O_NONBLOCK == libc::O_NONBLOCK);
        assert!(PIPE_BUF == libc::PIPE_BUF);
        // openat（open_log_at・open_path_at）。
        assert!(O_WRONLY == libc::O_WRONLY);
        assert!(O_CREAT == libc::O_CREAT);
        assert!(O_EXCL == libc::O_EXCL);
        assert!(O_NOCTTY == libc::O_NOCTTY);
        assert!(O_APPEND == libc::O_APPEND);
        assert!(O_CLOEXEC == libc::O_CLOEXEC);
        assert!(O_PATH == libc::O_PATH);
        // 関数内のローカル定数・リテラルの errno / シグナル（項目として参照できないため libc の値を固定する）。
        assert!(libc::SIGKILL == 9); // kill_process_group
        assert!(libc::EINVAL == 22); // check_cap_number ほか
        assert!(libc::ENOSYS == 38); // close_fds_from の縮退の判定
        assert!(libc::EBADF == 9); // 試験 sup14_task1719_execveat_bad_fd_returns_ebadf
    };

    // Ucred（struct ucred）。
    const _: () = {
        assert!(size_of::<Ucred>() == size_of::<libc::ucred>());
        assert!(align_of::<Ucred>() == align_of::<libc::ucred>());
        assert!(offset_of!(Ucred, pid) == offset_of!(libc::ucred, pid));
        assert!(offset_of!(Ucred, uid) == offset_of!(libc::ucred, uid));
        assert!(offset_of!(Ucred, gid) == offset_of!(libc::ucred, gid));
        assert!(size_of::<i32>() == size_of::<libc::pid_t>());
        assert!(size_of::<u32>() == size_of::<libc::uid_t>());
        assert!(size_of::<u32>() == size_of::<libc::gid_t>());
    };

    // 関数の型（自前と libc を同じ型の const に代入する。食い違えば型エラー）。
    const _: unsafe extern "C" fn(libc::c_int, ...) -> libc::c_int = prctl;
    const _: unsafe extern "C" fn(libc::c_int, ...) -> libc::c_int = libc::prctl;
    const _: unsafe extern "C" fn(libc::c_long, ...) -> libc::c_long = syscall;
    const _: unsafe extern "C" fn(libc::c_long, ...) -> libc::c_long = libc::syscall;
    const _: unsafe extern "C" fn(libc::c_int, libc::c_int, ...) -> libc::c_int = fcntl;
    const _: unsafe extern "C" fn(libc::c_int, libc::c_int, ...) -> libc::c_int = libc::fcntl;
    const _: unsafe extern "C" fn(libc::size_t, *const libc::gid_t) -> libc::c_int = setgroups;
    const _: unsafe extern "C" fn(libc::size_t, *const libc::gid_t) -> libc::c_int =
        libc::setgroups;
    const _: unsafe extern "C" fn(libc::gid_t, libc::gid_t, libc::gid_t) -> libc::c_int = setresgid;
    const _: unsafe extern "C" fn(libc::gid_t, libc::gid_t, libc::gid_t) -> libc::c_int =
        libc::setresgid;
    const _: unsafe extern "C" fn(libc::uid_t, libc::uid_t, libc::uid_t) -> libc::c_int = setresuid;
    const _: unsafe extern "C" fn(libc::uid_t, libc::uid_t, libc::uid_t) -> libc::c_int =
        libc::setresuid;
    const _: unsafe extern "C" fn(libc::c_int) -> libc::c_int = close;
    const _: unsafe extern "C" fn(libc::c_int) -> libc::c_int = libc::close;
    const _: unsafe extern "C" fn() -> libc::pid_t = setsid;
    const _: unsafe extern "C" fn() -> libc::pid_t = libc::setsid;
    const _: unsafe extern "C" fn(libc::pid_t, libc::c_int) -> libc::c_int = kill;
    const _: unsafe extern "C" fn(libc::pid_t, libc::c_int) -> libc::c_int = libc::kill;
    const _: unsafe extern "C" fn(
        libc::c_int,
        libc::c_int,
        libc::c_int,
        *mut libc::c_void,
        *mut libc::socklen_t,
    ) -> libc::c_int = getsockopt;
    const _: unsafe extern "C" fn(
        libc::c_int,
        libc::c_int,
        libc::c_int,
        *mut libc::c_void,
        *mut libc::socklen_t,
    ) -> libc::c_int = libc::getsockopt;
    const _: unsafe extern "C" fn(
        *const libc::c_char,
        *const libc::c_char,
        *mut libc::c_void,
        libc::size_t,
    ) -> libc::ssize_t = lgetxattr;
    const _: unsafe extern "C" fn(
        *const libc::c_char,
        *const libc::c_char,
        *mut libc::c_void,
        libc::size_t,
    ) -> libc::ssize_t = libc::lgetxattr;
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
    // `openat` の可変長部へ渡す mode（`u32`）が `mode_t` と同じ型であること（fn 型の照合には現れない）。
    const _: libc::mode_t = super::LOG_CREATE_MODE;
    const _: unsafe extern "C" fn(libc::c_int, *const libc::c_char, libc::c_int) -> libc::c_int =
        unlinkat;
    const _: unsafe extern "C" fn(libc::c_int, *const libc::c_char, libc::c_int) -> libc::c_int =
        libc::unlinkat;
    const _: () = assert!(super::RENAME_NOREPLACE == libc::RENAME_NOREPLACE);
    const _: unsafe extern "C" fn(
        libc::c_int,
        *const libc::c_char,
        libc::c_int,
        *const libc::c_char,
        libc::c_int,
    ) -> libc::c_int = linkat;
    const _: unsafe extern "C" fn(
        libc::c_int,
        *const libc::c_char,
        libc::c_int,
        *const libc::c_char,
        libc::c_int,
    ) -> libc::c_int = libc::linkat;
    const _: unsafe extern "C" fn(libc::c_int, *const libc::c_char, libc::mode_t) -> libc::c_int =
        mkdirat;
    const _: unsafe extern "C" fn(libc::c_int, *const libc::c_char, libc::mode_t) -> libc::c_int =
        libc::mkdirat;
    const _: () = assert!(super::AT_FDCWD == libc::AT_FDCWD);
    const _: () = assert!(super::AT_SYMLINK_FOLLOW == libc::AT_SYMLINK_FOLLOW);
    const _: () = assert!(
        super::O_TMPFILE_BASE | {
            match super::arch::O_DIRECTORY {
                Some(d) => d,
                None => 0,
            }
        } == libc::O_TMPFILE
    );
}

#[cfg(test)]
mod tests {
    /// SEC-5・CRI-2・CORE-1・#4376: 0 だけが Disable。2 と未知の値は Disable にならない。
    #[test]
    fn sec5_4376_dumpable_mode_from_prctl_maps_concrete_values() {
        assert_eq!(dumpable_mode_from_prctl(0), DumpableMode::Disable);
        assert_eq!(dumpable_mode_from_prctl(1), DumpableMode::User);
        assert_eq!(dumpable_mode_from_prctl(2), DumpableMode::Root);
        assert_eq!(dumpable_mode_from_prctl(3), DumpableMode::Unknown);
        assert_eq!(dumpable_mode_from_prctl(-2), DumpableMode::Unknown);
        assert_eq!(dumpable_mode_from_prctl(i64::MAX), DumpableMode::Unknown);
    }

    /// 対応外 arch の失敗は `pre_exec`（fork 後）から返るため、ヒープを確保する custom error ではなく
    /// `ErrorKind` だけの error である（inner が無く errno も持たない）。SUP-6・#3313・REPAIR-12。
    #[test]
    fn unsupported_error_is_allocation_free_simple_kind() {
        let e = unsupported();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
        assert!(e.get_ref().is_none(), "custom error would allocate");
        assert_eq!(e.raw_os_error(), None);
    }

    use super::*;

    /// SUP-14・#2599: errno の値（x86_64・aarch64 共通）と、実ファイルの `security.capability` 読み取り。
    #[test]
    fn sup14_xattr_errno_constants_and_read() {
        assert_eq!((ENODATA, EOPNOTSUPP, ERANGE), (61, 95, 34));
        assert_eq!(FILE_CAPS_BUF_LEN, 24);
        // 一意・排他作成の親の子を使う（pid だけの名前の残骸と衝突しない。#3374・REPAIR-12）。
        let scratch =
            crate::scratch_root::ScratchDir::new("fc-xattr", std::time::Duration::from_secs(10));
        let dir = scratch.path().join("root");
        std::fs::create_dir(&dir).expect("mkdir");
        let f = dir.join("plain");
        std::fs::write(&f, b"x").expect("write");
        let err = read_security_capability(&f).expect_err("no file capability");
        assert!(
            matches!(err.raw_os_error(), Some(ENODATA | EOPNOTSUPP)),
            "{err:?}"
        );
        let bad = read_security_capability(Path::new("/nonexistent/fc-xattr")).expect_err("absent");
        assert_eq!(bad.kind(), io::ErrorKind::NotFound);
        let nul = read_security_capability(Path::new("a\0b")).expect_err("nul");
        assert_eq!(nul.kind(), io::ErrorKind::InvalidInput);
    }

    /// SUP-14・#2426: `EPERM` の値と、`io::Error` 上で `PermissionDenied` になることを固定する。
    #[test]
    fn sup14_eperm_constant_is_one_and_permission_denied() {
        assert_eq!(EPERM, 1);
        assert_eq!(
            io::Error::from_raw_os_error(EPERM).kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    /// SUP-7・CRI-6・#4074: `EIO` の値を固定する（pty の master が slave 全閉鎖後に返す errno）。
    #[test]
    fn sup7_cri6_4074_eio_constant_is_five() {
        assert_eq!(EIO, 5);
        assert_eq!(io::Error::from_raw_os_error(EIO).raw_os_error(), Some(5));
    }

    /// SUP-14・TASK-171.1.3: prctl の番号と capability ABI の値を固定する（include/uapi の値との照合）。
    /// 定数は LP64 の x86_64・aarch64 に限って宣言するため、試験も同じ対象に閉じる（#3202）。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn sup14_task171_1_3_constants_are_fixed() {
        assert_eq!(PR_GET_KEEPCAPS, 7);
        assert_eq!(PR_SET_KEEPCAPS, 8);
        assert_eq!(PR_CAPBSET_DROP, 24);
        assert_eq!(PR_CAP_AMBIENT, 47);
        assert_eq!(PR_CAP_AMBIENT_RAISE, 2);
        assert_eq!(PR_CAP_AMBIENT_CLEAR_ALL, 4);
    }

    /// SUP-6・MVM-4・#3100: capability ABI のバージョン値（`syscall` 経路は LP64 限定）。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn sup14_task171_1_3_capability_version_is_fixed() {
        assert_eq!(LINUX_CAPABILITY_VERSION_3, 0x2008_0522);
    }

    /// SUP-6・#3759: `SCM_RIGHTS` の制御メッセージ長（`CMSG_LEN` / `CMSG_SPACE`）を具体値で固定する。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn sup6_cmsg_len_and_space_concrete_values() {
        let got: Vec<(usize, usize)> = (0..=4)
            .map(|n| (control_ffi::cmsg_len(n), control_ffi::cmsg_space(n)))
            .collect();
        assert_eq!(got, vec![(16, 16), (20, 24), (24, 24), (28, 32), (32, 32)]);
        assert_eq!(control_ffi::MAX_SEND_FDS, 4);
    }

    /// SUP-6・#3759: 複数 fd の送信（上限超は syscall 前に拒否・4 本・0 本）。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn sup6_send_with_fds_rejects_over_limit_and_passes_many() {
        use std::os::fd::{AsFd as _, AsRawFd as _};
        let (a, b) = UnixStream::pair().unwrap();
        for s in [&a, &b] {
            s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            s.set_write_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
        }
        let null = std::fs::File::open("/dev/null").unwrap();
        let five = [null.as_fd(); 5];
        assert_eq!(
            send_with_fds(a.as_fd(), b"x", &five).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let four = [null.as_fd(); control_ffi::MAX_SEND_FDS];
        assert_eq!(send_with_fds(a.as_fd(), b"abc", &four).unwrap(), 3);
        let mut buf = [0u8; 8];
        let got = recv_with_fds(b.as_fd(), &mut buf).unwrap();
        assert_eq!((got.len, got.fds.len(), got.truncated), (3, 4, false));
        assert!(got.fds.iter().all(|f| f.as_raw_fd() != null.as_raw_fd()));
        // fd 0 本は制御メッセージを付けない。
        assert_eq!(send_with_fds(a.as_fd(), b"z", &[]).unwrap(), 1);
        let got = recv_with_fds(b.as_fd(), &mut buf).unwrap();
        assert_eq!((got.len, got.fds.len()), (1, 0));
    }

    /// REPAIR-5・SUP-1: 制御チャネル用 FFI 構造体の大きさと時計の単調性を固定する。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn repair5_sup1_control_ffi_layout_and_clock() {
        assert_eq!(control_ffi::layout_sizes(), (16, 110));
        let a = monotonic_now_ns().unwrap();
        let b = monotonic_now_ns().unwrap();
        assert!(b >= a && a > 0);
    }

    /// SUP-6・SEC-1・#2626: `SCM_RIGHTS` 関連の定数は具体値で固定する（x86_64・aarch64 で共通の値。
    /// この crate は libc との機械照合が未導入のため、値は include/uapi の出典と本試験で照合する）。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn sup6_exec_handover_scm_constants() {
        assert_eq!(
            control_ffi::control_constants(),
            (1, 1, 0x4000, 0x4000_0000, 8)
        );
    }

    /// 試験用: `SCM_RIGHTS` の cmsg 1 件（ヘッダ 16 バイト + データ。8 バイトへ詰める）を組み立てる。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    fn cmsg(level: i32, kind: i32, fds: &[i32]) -> Vec<u8> {
        let len = 16 + fds.len() * 4;
        let mut v = Vec::new();
        v.extend_from_slice(&len.to_ne_bytes());
        v.extend_from_slice(&level.to_ne_bytes());
        v.extend_from_slice(&kind.to_ne_bytes());
        for fd in fds {
            v.extend_from_slice(&fd.to_ne_bytes());
        }
        while v.len() % 8 != 0 {
            v.push(0);
        }
        v
    }

    /// SUP-6・#2626: cmsg の解析は fd 番号を具体値で取り出し、壊れた入力を `InvalidData` で拒否する。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn sup6_exec_handover_parse_rights() {
        // 空・fd 1 本・fd 2 本・他種別（読み飛ばし）・種別違いの後ろの fd。
        assert_eq!(control_ffi::parse_rights(&[]).unwrap(), Vec::<i32>::new());
        assert_eq!(
            control_ffi::parse_rights(&cmsg(1, 1, &[7])).unwrap(),
            vec![7]
        );
        assert_eq!(
            control_ffi::parse_rights(&cmsg(1, 1, &[7, 9])).unwrap(),
            vec![7, 9]
        );
        let mut mixed = cmsg(1, 2, &[5]);
        mixed.extend(cmsg(1, 1, &[11]));
        assert_eq!(control_ffi::parse_rights(&mixed).unwrap(), vec![11]);
        // 短いヘッダ・cmsg_len がヘッダ未満・範囲外・データが 4 の倍数でない。
        for bad in [
            vec![0u8; 8],
            {
                let mut v = cmsg(1, 1, &[7]);
                v[..8].copy_from_slice(&8usize.to_ne_bytes());
                v
            },
            {
                let mut v = cmsg(1, 1, &[7]);
                v[..8].copy_from_slice(&1000usize.to_ne_bytes());
                v
            },
            {
                let mut v = cmsg(1, 1, &[7]);
                v[..8].copy_from_slice(&18usize.to_ne_bytes());
                v
            },
        ] {
            assert_eq!(
                control_ffi::parse_rights(&bad).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    /// SUP-6・#2717: 負値の fd は `InvalidData` で拒否し、途中で失敗しても、それまでに読めた fd 番号は残す
    /// （`recv_with_fds` が残った分を `OwnedFd` にして閉じる）。負値そのものは残さない。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn sup6_parse_rights_keeps_fds_read_before_failure() {
        for tail in [&[-1][..], &[i32::MIN], &[8, -2]] {
            assert_eq!(
                control_ffi::parse_rights(&cmsg(1, 1, tail))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        // 有効な cmsg の後ろに、負値の cmsg・ヘッダの足りない cmsg が続く。
        let mut negative = cmsg(1, 1, &[7]);
        negative.extend(cmsg(1, 1, &[9, -1, 10]));
        let mut short = cmsg(1, 1, &[7, 9]);
        short.extend_from_slice(&[0u8; 8]);
        for (control, kept) in [(negative, vec![7, 9]), (short, vec![7, 9])] {
            let mut fds = Vec::new();
            let err = control_ffi::parse_rights_into(&control, &mut fds).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(fds, kept);
        }
    }

    /// SUP-6・#5887: 解析が途中で失敗しても、`recv_with_fds` は受け取った fd を全部閉じる
    /// （渡した fd の対の相手側が EOF になる）。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn sup6_5887_recv_with_fds_closes_received_fds_when_parsing_fails() {
        use std::io::Read as _;
        use std::os::fd::AsFd as _;
        // REPAIR-5: 閉じ漏れがあっても無期限に待たないよう、読みに期限を付ける。
        let pair = || {
            let (near, far) = UnixStream::pair().unwrap();
            near.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            (near, far)
        };
        let (b, a) = pair();
        let (mut peer1, passed1) = pair();
        let (mut peer2, passed2) = pair();
        assert_eq!(
            send_with_fds(a.as_fd(), b"x", &[passed1.as_fd(), passed2.as_fd()]).unwrap(),
            1
        );
        // 残る書き端を、受け手が受け取った複製だけにする。
        drop((passed1, passed2));
        control_ffi::PARSE_WHOLE_CONTROL.set(true);
        let mut buf = [0u8; 8];
        assert_eq!(
            recv_with_fds(b.as_fd(), &mut buf).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        for peer in [&mut peer1, &mut peer2] {
            assert_eq!(peer.read(&mut buf).expect("EOF within the deadline"), 0);
        }
    }

    /// SUP-6・SEC-1・#2626: fd が実際に `SCM_RIGHTS` で届く（ソケット対の上で、パイプの書き端を渡し、
    /// 受け手がそれへ書いて元のパイプの読み端で読める）。受け取った fd は close-on-exec。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn sup6_exec_handover_send_recv_roundtrip() {
        use std::io::{Read as _, Write as _};
        use std::os::fd::{AsFd as _, AsRawFd as _};
        let (a, b) = UnixStream::pair().unwrap();
        // REPAIR-5: 送受信が無期限にブロックしないよう期限を付ける。
        for s in [&a, &b] {
            s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            s.set_write_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
        }
        let (mut read_end, write_end) = std::io::pipe().unwrap();
        let sent = send_with_fd(a.as_fd(), b"hello", write_end.as_fd()).unwrap();
        assert_eq!(sent, 5);
        let mut buf = [0u8; 16];
        let got = recv_with_fds(b.as_fd(), &mut buf).unwrap();
        assert_eq!(got.len, 5);
        assert_eq!(buf.get(..5), Some(&b"hello"[..]));
        assert!(!got.truncated);
        assert_eq!(got.fds.len(), 1);
        let received = got.fds.into_iter().next().unwrap();
        assert_ne!(received.as_raw_fd(), write_end.as_raw_fd());
        // close-on-exec が付いている。unsafe を使わず fdinfo の flags（8 進。O_CLOEXEC = 0o2_000_000。
        // x86_64 / aarch64 共通）で見る（control/target.rs の試験と同じ形。#3805）。
        let info =
            std::fs::read_to_string(format!("/proc/self/fdinfo/{}", received.as_raw_fd())).unwrap();
        let flags = info
            .lines()
            .find_map(|l| l.strip_prefix("flags:"))
            .map(|v| u32::from_str_radix(v.trim(), 8).unwrap())
            .unwrap();
        assert_eq!(flags & 0o2_000_000, 0o2_000_000);
        let mut w = std::fs::File::from(received);
        w.write_all(b"x").unwrap();
        drop(w);
        drop(write_end);
        // REPAIR-5: EOF 待ちは別スレッド + 期限付きの受信で上限を設ける（書き端が漏れていても無期限に待たない）。
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut out = String::new();
            let r = read_end.read_to_string(&mut out).map(|_| out);
            let _ = tx.send(r);
        });
        let out = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("pipe EOF within the deadline")
            .unwrap();
        assert_eq!(out, "x");
    }

    /// SUP-6・#2626: fd が添えられていない通常の送信では `fds` は空で `truncated` は偽。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn sup6_exec_handover_recv_without_fd() {
        use std::io::Write as _;
        use std::os::fd::AsFd as _;
        let (mut a, b) = UnixStream::pair().unwrap();
        // REPAIR-5: 受信が無期限にブロックしないよう期限を付ける。
        a.set_write_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        b.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        a.write_all(b"abc").unwrap();
        let mut buf = [0u8; 8];
        let got = recv_with_fds(b.as_fd(), &mut buf).unwrap();
        assert_eq!((got.len, got.fds.len(), got.truncated), (3, 0, false));
    }

    /// REPAIR-5: 長すぎる・NUL を含むパスは接続を試みず `InvalidInput`、存在しないパスは `NotFound`。
    #[test]
    fn repair5_connect_unix_nonblocking_rejects_bad_paths() {
        let long = std::path::PathBuf::from("/".repeat(120));
        assert_eq!(
            connect_unix_nonblocking(&long).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let nul = std::path::PathBuf::from("/tmp/a\0b");
        assert_eq!(
            connect_unix_nonblocking(&nul).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        // #2140: 空パスは abstract namespace と解釈されうるため syscall 前に拒否する。
        assert_eq!(
            connect_unix_nonblocking(Path::new("")).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    /// REPAIR-5: 存在しないパスは `NotFound`（実際に connect する LP64 のみ）。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn repair5_connect_unix_nonblocking_missing_path_is_not_found() {
        let missing = std::path::PathBuf::from("/nonexistent-fandhe-dir/sock");
        assert_eq!(
            connect_unix_nonblocking(&missing).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    /// #2140・REPAIR-5: LP64 でないターゲットでは制御チャネルの syscall を発行せず `Unsupported`。
    #[cfg(not(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    )))]
    #[test]
    fn repair5_control_ffi_is_unsupported_off_lp64() {
        assert_eq!(
            monotonic_now_ns().unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            connect_unix_nonblocking(Path::new("/tmp/x"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }

    /// 試験用の一時ディレクトリ（0700 の排他作成・drop で削除。#2140）。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    struct TempDir(std::path::PathBuf);

    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    impl TempDir {
        fn new() -> Self {
            use std::os::unix::fs::DirBuilderExt as _;
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            for attempt in 0..16u32 {
                let path = std::env::temp_dir()
                    .join(format!("fc-bl-{}-{nanos}-{attempt}", std::process::id()));
                match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => return Self(path),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => panic!("create temp dir: {e}"),
                }
            }
            panic!("could not create a unique temp dir");
        }
    }

    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// REPAIR-5: listen backlog が満杯の相手へは、ブロックせず `WouldBlock` で即座に戻る。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn repair5_connect_unix_nonblocking_returns_wouldblock_when_backlog_is_full() {
        use std::sync::mpsc::RecvTimeoutError;

        let dir = TempDir::new();
        let path = dir.0.join("s");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        // std の backlog は `net.core.somaxconn`（既定 4096）まで広がるため、接続を持ち続けると fd の上限に先に当たる。
        // accept していない接続は接続側を閉じても listener の待ち行列に残るので、1 本ずつ閉じながら満杯にする。
        // 接続が誤ってブロックしても試験が止まらないよう、別スレッドで行い期限付きで結果を待つ。
        let limit = std::time::Duration::from_secs(5);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let mut queued = 0u32;
            let mut saw = None;
            while saw.is_none() && started.elapsed() < limit {
                match connect_unix_nonblocking(&path) {
                    Ok(_) => queued += 1,
                    Err(e) => saw = Some(e.kind()),
                }
            }
            let _ = tx.send((queued, saw));
        });
        let (queued, saw) = match rx.recv_timeout(limit * 2) {
            Ok(result) => result,
            Err(RecvTimeoutError::Timeout) => panic!("connect blocked on a full backlog"),
            Err(RecvTimeoutError::Disconnected) => {
                panic!("the connecting thread panicked before sending its result")
            }
        };
        assert_eq!(saw, Some(io::ErrorKind::WouldBlock));
        assert!(
            queued > 0,
            "backlog must accept connections before it fills"
        );
    }

    #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
    #[test]
    fn sup14_task171_1_3_syscall_numbers_x86_64() {
        assert_eq!(arch::SYS_CAPGET, Some(125));
        assert_eq!(arch::SYS_CAPSET, Some(126));
    }

    #[cfg(all(target_arch = "aarch64", target_pointer_width = "64"))]
    #[test]
    fn sup14_task171_1_3_syscall_numbers_aarch64() {
        assert_eq!(arch::SYS_CAPGET, Some(90));
        assert_eq!(arch::SYS_CAPSET, Some(91));
    }

    /// SUP-4・REPAIR-5（#2441）: waitid の定数と syscall 番号の具体値。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn sup4_2441_waitid_constants() {
        assert_eq!((P_ALL, WNOHANG, WEXITED, WNOWAIT), (0, 1, 4, 0x0100_0000));
        assert_eq!((EINTR, ECHILD), (4, 10));
        #[cfg(target_arch = "x86_64")]
        assert_eq!(arch::SYS_WAITID, Some(247));
        #[cfg(target_arch = "aarch64")]
        assert_eq!(arch::SYS_WAITID, Some(95));
    }

    /// SUP-4・REPAIR-5（#2441）: `has_any_child` は子が無ければ false、生存中・終了後の未回収（ゾンビ）は true、
    /// 回収後は false。waitid はプロセス全体の子を見るため、他の試験の子が混ざらないよう試験バイナリを 1 試験だけで
    /// 子プロセスとして再実行して照合する。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn sup4_2441_has_any_child_tracks_live_zombie_and_reaped() {
        const GATE: &str = "FANDHE_CONTAINER_TEST_HAS_ANY_CHILD_INNER";
        if std::env::var_os(GATE).is_none() {
            let exe = std::env::current_exe().expect("current_exe");
            let out = std::process::Command::new(exe)
                .args([
                    "--exact",
                    "sys::linux::tests::sup4_2441_has_any_child_tracks_live_zombie_and_reaped",
                    "--test-threads=1",
                    "--nocapture",
                ])
                .env(GATE, "1")
                .output()
                .expect("rerun");
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && text.contains("1 passed"),
                "{text} {}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        assert!(!has_any_child().expect("no child"));
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("spawn");
        assert!(has_any_child().expect("live child"));
        child.kill().expect("kill");
        // 終了済み・未回収（ゾンビ）の間も true（WNOWAIT なので回収しない）。
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(has_any_child().expect("zombie child"));
        assert!(has_any_child().expect("zombie child again"));
        child.wait().expect("wait");
        assert!(!has_any_child().expect("reaped"));
    }

    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn sup14_task171_1_3_split_join_roundtrip() {
        assert_eq!(split(0x0000_0000_2820_1122), [0x2820_1122, 0]);
        assert_eq!(split(0x0000_0001_0000_0002), [2, 1]);
        assert_eq!(join(0x2820_1122, 1), 0x0000_0001_2820_1122);
    }

    #[test]
    fn sup14_task171_1_3_out_of_range_capability_is_einval() {
        let e = cap_bounding_drop(64).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(22));
        let e = cap_ambient_raise(255).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(22));
    }

    /// 状態を変えない読み取りだけを実際に呼ぶ。keepcaps は既定で 0、capget は `/proc/self/status` と一致する。
    #[test]
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    fn sup14_task171_1_3_reads_match_proc_status() {
        assert!(!get_keep_caps().unwrap());
        // libtest はテストごとにスレッドを作るため、`/proc/thread-self/status` が呼び出しスレッドの値になる。
        let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
        let field = |name: &str| -> u64 {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
                .unwrap()
        };
        let caps = cap_get_thread().unwrap();
        assert_eq!(caps.permitted, field("CapPrm:"));
        assert_eq!(caps.effective, field("CapEff:"));
        assert_eq!(caps.inheritable, field("CapInh:"));
    }

    /// SUP-14・TASK-171 追補(#1719): execveat / close_range / dumpable の番号と値を固定する。
    #[test]
    fn sup14_task1719_launcher_constants_are_fixed() {
        assert_eq!(PR_GET_DUMPABLE, 3);
        assert_eq!(PR_SET_DUMPABLE, 4);
        assert_eq!(F_GETFD, 1);
        assert_eq!((F_GETFL, F_SETFL, O_NONBLOCK), (3, 4, 0o4000));
    }

    /// SUP-6・MVM-4・#3100: `syscall` 経由の定数は LP64 の x86_64・aarch64 だけで存在する。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn sup14_task1719_syscall_constants_are_fixed() {
        assert_eq!(AT_EMPTY_PATH, 0x1000);
        assert_eq!(SYS_CLOSE_RANGE, 436);
    }

    #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
    #[test]
    fn sup14_task1719_execveat_number_x86_64() {
        assert_eq!(arch::SYS_EXECVEAT, Some(322));
        assert_eq!(arch::SYS_RENAMEAT2, Some(316));
    }

    #[cfg(all(target_arch = "aarch64", target_pointer_width = "64"))]
    #[test]
    fn sup14_task1719_execveat_number_aarch64() {
        assert_eq!(arch::SYS_EXECVEAT, Some(281));
        assert_eq!(arch::SYS_RENAMEAT2, Some(276));
    }

    /// SEC-1・SUP-1・#2058: `struct ucred` の大きさと制御チャネル用の ABI 定数を固定する。
    #[test]
    fn sup1_sec1_task2058_ucred_layout_and_constants() {
        assert_eq!(std::mem::size_of::<Ucred>(), 12);
        assert_eq!(std::mem::align_of::<Ucred>(), 4);
        assert_eq!(arch::SOL_SOCKET, Some(1));
        assert_eq!(arch::SO_PEERCRED, Some(17));
    }

    #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
    #[test]
    fn sup1_sec1_task2058_open_flags_x86_64() {
        assert_eq!(open_dir_nofollow_flags().unwrap(), 0o200000 | 0o400000);
    }

    #[cfg(all(target_arch = "aarch64", target_pointer_width = "64"))]
    #[test]
    fn sup1_sec1_task2058_open_flags_aarch64() {
        assert_eq!(open_dir_nofollow_flags().unwrap(), 0o40000 | 0o100000);
    }

    /// socketpair 相手（自プロセス）の pid・uid が `/proc/self/status` と一致する。
    #[test]
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    fn sup1_sec1_task2058_peer_credentials_match_self() {
        use std::os::fd::AsFd as _;
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let cred = peer_credentials(a.as_fd()).unwrap();
        assert_eq!(cred.pid, std::process::id());
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let uid_line = status.lines().find(|l| l.starts_with("Uid:")).unwrap();
        let euid: u32 = uid_line.split_whitespace().nth(2).unwrap().parse().unwrap();
        assert_eq!(cred.uid, euid);
    }

    /// 存在しない fd への execveat は exec せず EBADF で戻る。
    #[test]
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    fn sup14_task1719_execveat_bad_fd_returns_ebadf() {
        let argv = [CString::new("x").unwrap()];
        let e = execveat_fd(i32::MAX, &argv, &[]).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(9));
    }

    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn sup14_task1719_execveat_rejects_oversized_vectors() {
        let argv = vec![CString::new("x").unwrap(); MAX_EXEC_VECTOR + 1];
        let e = execveat_fd(i32::MAX, &argv, &[]).unwrap_err();
        // LP64 の対応 arch 限定の試験。EINVAL で戻り、exec しない。
        assert_eq!(e.raw_os_error(), Some(22));
    }

    #[test]
    fn sup14_task1719_fd_is_open_and_close_range() {
        use std::os::fd::AsRawFd;
        let f = std::fs::File::open("/proc/self/status").unwrap();
        let fd = f.as_raw_fd();
        assert!(fd_is_open(fd));
        assert!(!fd_is_open(i32::MAX));
        // 閉じる範囲に fd を含めない（他テストの fd を壊さないよう、自分の fd より大きい未使用範囲を指定する）。
        close_fds_from(u32::try_from(fd).unwrap() + 10_000).unwrap();
        assert!(fd_is_open(fd));
        // /proc フォールバックも、範囲外なら何も閉じない。
        close_fds_from_proc(u32::try_from(fd).unwrap() + 10_000).unwrap();
        assert!(fd_is_open(fd));
    }

    /// SUP-6・REPAIR-5・#4166: `poll(timeout=0)` の 5 定数の具体値と、socketpair の相手の状態ごとの `revents`。
    #[cfg(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        all(target_arch = "aarch64", target_pointer_width = "64")
    ))]
    #[test]
    fn sup6_4166_poll_revents_follow_the_peer_state() {
        use std::os::fd::AsFd as _;
        use std::os::unix::net::UnixStream;
        assert_eq!(POLL_IN, 0x1);
        assert_eq!(POLL_HUP, 0x10);
        assert_eq!(POLL_RDHUP, 0x2000);
        assert_eq!(POLL_GONE_MASK, 0x2038);
        let events = POLL_IN | POLL_RDHUP;

        // 相手が開いている: 何も立たない。
        let (a, b) = UnixStream::pair().expect("pair");
        assert_eq!(poll_revents_now(a.as_fd(), events).unwrap(), 0);
        // 相手が 1 バイト書いただけ: POLLIN だけで、消滅ではない。
        std::io::Write::write_all(&mut &b, b"x").expect("write");
        let r = poll_revents_now(a.as_fd(), events).unwrap();
        assert_eq!(r, POLL_IN);
        assert_eq!(r & POLL_GONE_MASK, 0);
        // 相手が書き込み側を閉じた: POLLRDHUP。
        b.shutdown(std::net::Shutdown::Write).expect("shutdown");
        let r = poll_revents_now(a.as_fd(), events).unwrap();
        assert_ne!(r & POLL_RDHUP, 0, "{r:#x}");
        // 相手を閉じた: POLLHUP。
        let (c, d) = UnixStream::pair().expect("pair");
        drop(d);
        // 並列の他の試験の fork 子は、exec まで `d` の複製を持つ。複製が全部閉じた通知を待ってから見る（#5003）。
        poll_revents([c.as_fd()], events, std::time::Duration::from_secs(5)).unwrap();
        let r = poll_revents_now(c.as_fd(), events).unwrap();
        assert_ne!(r & POLL_HUP, 0, "{r:#x}");
    }
}

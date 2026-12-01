//! 計測ログ（op ログ。`FANDHE_CONTAINER_OP_LOG`）の出力先を、symlink を辿らずディレクトリ fd 相対で
//! 開く macOS の薄いラッパー（SEC-1・REPAIR-4・CLI-1・#4996）。
//!
//! # 呼び出し文脈
//! `commands::create_start` の macOS 版 `open_op_log` だけが呼ぶ。Linux 版は `/proc/self/fd/<fd>/<名前>`
//! で `openat` 相当を unsafe なしに実現しているが、macOS には `/proc` が無く、`/dev/fd/N` 経由の相対解決も
//! 効かない（#2088）ため、`openat`・`fstatat`・`readlinkat` を自前で宣言する。製品の依存に `libc` は
//! 入れない（dependency-policy）。宣言の正しさは dev-dependencies の `libc` との機械照合（`libc_abi`）で守る。
//!
//! # 一次情報
//! 定数・`struct stat` の配置は Apple SDK の `sys/fcntl.h`・`sys/stat.h`・`sys/syslimits.h`（core の
//! `sys/macos.rs` の `plugin_fs` と同じ値）。x86_64 の `fstatat` は 64 bit inode 版の `fstatat$INODE64` に
//! 解決する（`libc` も `not(aarch64)` で同じ `link_name`）。
//!
//! # 契約
//! - `unsafe fn` を公開しない。公開するのは安全な `pub(crate)` 関数だけ。
//! - x86_64・aarch64 以外は定数を確認していないため、すべて `Unsupported` を返す（fail-closed）。
//! - 開いたファイルはすべて `O_CLOEXEC`（子プロセスへ継承しない）・`O_NONBLOCK`（読み手の無い FIFO で
//!   止まらない。REPAIR-5）・`O_NOFOLLOW`（最終要素の symlink を辿らない）で開く。
//! - 拡張 ACL（`chmod +a`）は mode ビットに現れないため、[`extended_acl_grants_modify`] で検査済みの fd から
//!   読む（`acl_get_fd_np`。ACL 関数は `libc` に宣言が無く、型の照合はできない。定数だけ SDK の
//!   `sys/acl.h` の値を本ファイルに写す）。

use std::ffi::{CString, OsStr, c_char, c_int, c_void};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

const O_RDONLY: c_int = 0x0000;
const O_WRONLY: c_int = 0x0001;
const O_NONBLOCK: c_int = 0x0004;
const O_APPEND: c_int = 0x0008;
const O_NOFOLLOW: c_int = 0x0100;
const O_CREAT: c_int = 0x0200;
const O_EXCL: c_int = 0x0800;
const O_NOCTTY: c_int = 0x0002_0000;
const O_DIRECTORY: c_int = 0x0010_0000;
const O_CLOEXEC: c_int = 0x0100_0000;
/// `AT_FDCWD`（Linux の -100 とは異なる）。
const AT_FDCWD: c_int = -2;
const AT_SYMLINK_NOFOLLOW: c_int = 0x0020;
const S_IFMT: u16 = 0o170000;
const S_IFREG: u16 = 0o100000;
const S_IFDIR: u16 = 0o040000;
const S_IFLNK: u16 = 0o120000;
/// `PATH_MAX`（`sys/syslimits.h`）。symlink の内容を読むバッファ長。
const PATH_MAX: usize = 1024;
/// `ENOENT`（`sys/errno.h`）。`acl_get_fd_np` が「拡張 ACL が無い」ときに返す。
const ENOENT: i32 = 2;
/// `EINVAL`（`sys/errno.h`）。`acl_get_entry` が「次の ACE が無い」ときに返す。
const EINVAL: i32 = 22;

// 拡張 ACL の定数（SDK の `sys/acl.h`。`libc` に対応物が無いため照合できない）。
/// `ACL_TYPE_EXTENDED`（`acl_type_t`）。
const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
/// `ACL_FIRST_ENTRY`・`ACL_NEXT_ENTRY`（`acl_entry_id_t`）。
const ACL_FIRST_ENTRY: c_int = 0;
const ACL_NEXT_ENTRY: c_int = -1;
/// `ACL_EXTENDED_ALLOW`（`acl_tag_t`）。
const ACL_EXTENDED_ALLOW: c_int = 1;
/// `ACL_MAX_ENTRIES`。ACE を読む回数の上限（壊れた ACL で回り続けない。REPAIR-5）。
const ACL_MAX_ENTRIES: usize = 128;
/// ディレクトリの中身か自身を他人が差し替えられる権限（`acl_perm_t`）: `ACL_ADD_FILE`(1<<2)・
/// `ACL_DELETE`(1<<4)・`ACL_ADD_SUBDIRECTORY`(1<<5)・`ACL_DELETE_CHILD`(1<<6)・`ACL_WRITE_SECURITY`(1<<12)・
/// `ACL_CHANGE_OWNER`(1<<13)。XNU は ACL の `delete_child` を sticky bit より先に評価するため、sticky でも防げない。
const ACL_DIR_MODIFY_MASK: u64 = (1 << 2) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 12) | (1 << 13);

/// 定数を確認済みのアーキテクチャか。それ以外は `Unsupported` で拒否する。
const SUPPORTED_ARCH: bool = cfg!(any(target_arch = "x86_64", target_arch = "aarch64"));

/// `struct stat`（64 bit inode 版。`sys/stat.h` の `__DARWIN_STRUCT_STAT64`）。読まないフィールドも配置の
/// ために宣言する（サイズ・オフセットは `libc_abi` で `libc::stat` と照合する）。
#[repr(C)]
#[allow(dead_code)]
struct Stat {
    st_dev: i32,
    st_mode: u16,
    st_nlink: u16,
    st_ino: u64,
    st_uid: u32,
    st_gid: u32,
    st_rdev: i32,
    st_atime: i64,
    st_atime_nsec: i64,
    st_mtime: i64,
    st_mtime_nsec: i64,
    st_ctime: i64,
    st_ctime_nsec: i64,
    st_birthtime: i64,
    st_birthtime_nsec: i64,
    st_size: i64,
    st_blocks: i64,
    st_blksize: i32,
    st_flags: u32,
    st_gen: u32,
    st_lspare: i32,
    st_qspare: [i64; 2],
}

// SAFETY（宣言そのものの妥当性）: いずれも libSystem の関数。`openat` は可変長引数で、Apple arm64 ABI は
// 可変長部をスタックに積むため必ず `...` 付きで宣言する。`uid_t`・`gid_t` は `u32`、`ssize_t` は `isize`。
unsafe extern "C" {
    fn openat(dirfd: c_int, path: *const c_char, oflag: c_int, ...) -> c_int;
    #[cfg_attr(target_arch = "x86_64", link_name = "fstatat$INODE64")]
    fn fstatat(dirfd: c_int, path: *const c_char, buf: *mut Stat, flags: c_int) -> c_int;
    fn readlinkat(dirfd: c_int, path: *const c_char, buf: *mut c_char, bufsize: usize) -> isize;
    fn getuid() -> u32;
    fn geteuid() -> u32;
    fn getgid() -> u32;
    fn getegid() -> u32;
    fn issetugid() -> c_int;
    // 拡張 ACL（`sys/acl.h`）。`acl_t`・`acl_entry_t` は不透明なポインタ、`acl_type_t`・`acl_tag_t` は
    // C の enum（`int`）、`acl_permset_mask_t` は `u_int64_t`。
    fn acl_get_fd_np(fd: c_int, ty: c_int) -> *mut c_void;
    fn acl_get_entry(acl: *mut c_void, entry_id: c_int, entry: *mut *mut c_void) -> c_int;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_int) -> c_int;
    fn acl_get_permset_mask_np(entry: *mut c_void, mask: *mut u64) -> c_int;
    fn acl_free(obj: *mut c_void) -> c_int;
}

/// `fstatat`（`AT_SYMLINK_NOFOLLOW`）で得た要素の種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryKind {
    Regular,
    Directory,
    Symlink,
    /// デバイス・FIFO・ソケット等。呼び出し側は開かずに拒否する。
    Other,
}

/// 開く前に `fstatat` で得た検査用の値。open 後の fd の `MetadataExt::dev()`・`ino()` と照合して、
/// 検査と open の間の差し替えを検出する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EntryStat {
    pub(crate) kind: EntryKind,
    pub(crate) uid: u32,
    pub(crate) nlink: u16,
    /// std の `MetadataExt::dev()` と同じ変換（`st_dev as u64`）。
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

fn unsupported() -> io::Error {
    io::Error::from(io::ErrorKind::Unsupported)
}

/// 要素名を NUL 終端に変える。NUL を含む名前は `InvalidInput`。
fn c_name(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// `openat` の薄い包み。`O_CREAT` を含むときだけ可変長部へ `mode` を渡す。
fn openat_file(dirfd: c_int, name: &OsStr, flags: c_int, mode: Option<u16>) -> io::Result<File> {
    if !SUPPORTED_ARCH {
        return Err(unsupported());
    }
    let name = c_name(name)?;
    let fd = match mode {
        // SAFETY: `name` は NUL 終端で呼び出しの間生存する。`O_CREAT` を含む呼び出しのため、可変長部に
        // mode を 1 つ渡す（C の可変長引数の既定昇格で `unsigned int` として積む）。`dirfd` が無効でも
        // `EBADF` が返るだけでメモリ安全性に影響しない。
        Some(m) => unsafe {
            openat(
                dirfd,
                name.as_ptr(),
                flags | O_CREAT,
                std::ffi::c_uint::from(m),
            )
        },
        // SAFETY: 同上。`O_CREAT` を含まないため mode は渡さない。
        None => unsafe { openat(dirfd, name.as_ptr(), flags) },
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat` が返した新しい fd で、他に所有者がいない。`File` が唯一の所有者になる。
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// 権限が持ち上がっていない実行の実効 UID を返す（SEC-1）。
///
/// 実 / 実効の UID・GID が一致し、`issetugid()` が 0（setuid / setgid で起動されておらず、途中で資格情報を
/// 切り替えてもいない）のときだけ `Some`。それ以外は `None` で、呼び出し側は計測を出力しない（fail-closed）。
/// file capability に相当する仕組みは macOS に無い。
pub(crate) fn unelevated_euid() -> Option<u32> {
    // SAFETY: いずれも引数を取らず失敗しない（POSIX・`issetugid(2)`）。プロセスの資格情報を読むだけ。
    let (ruid, euid, rgid, egid, tainted) =
        unsafe { (getuid(), geteuid(), getgid(), getegid(), issetugid()) };
    (ruid == euid && rgid == egid && tainted == 0).then_some(euid)
}

/// ルートディレクトリ `/` を symlink を辿らずディレクトリとして開く。
pub(crate) fn open_root_dir() -> io::Result<File> {
    openat_file(
        AT_FDCWD,
        OsStr::new("/"),
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
        None,
    )
}

/// `dir` 直下の `name` を symlink を辿らずディレクトリとして開く。symlink・非ディレクトリはどちらも
/// `ENOTDIR`（XNU は `O_DIRECTORY` の判定を `O_NOFOLLOW` より先に行う。#3126）。
pub(crate) fn open_dir_at(dir: &File, name: &OsStr) -> io::Result<File> {
    openat_file(
        dir.as_raw_fd(),
        name,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
        None,
    )
}

/// `dir` 直下の `name` を開かずに検査する（`AT_SYMLINK_NOFOLLOW`。デバイス・FIFO を開く副作用が無い）。
pub(crate) fn lstat_at(dir: &File, name: &OsStr) -> io::Result<EntryStat> {
    if !SUPPORTED_ARCH {
        return Err(unsupported());
    }
    let cname = c_name(name)?;
    let mut buf = std::mem::MaybeUninit::<Stat>::uninit();
    // SAFETY: `cname` は NUL 終端で呼び出しの間生存する。`buf` は `Stat` 1 個分の有効な書き込み先で、
    // カーネルは `sizeof(struct stat)` を超えて書かない（`libc_abi` でサイズ・配置を照合）。
    let rc = unsafe {
        fstatat(
            dir.as_raw_fd(),
            cname.as_ptr(),
            buf.as_mut_ptr(),
            AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatat` が 0 を返した場合に限りカーネルが `buf` 全体を書き込んでいる。
    let st = unsafe { buf.assume_init() };
    let kind = match st.st_mode & S_IFMT {
        S_IFREG => EntryKind::Regular,
        S_IFDIR => EntryKind::Directory,
        S_IFLNK => EntryKind::Symlink,
        _ => EntryKind::Other,
    };
    Ok(EntryStat {
        kind,
        uid: st.st_uid,
        nlink: st.st_nlink,
        dev: i64::from(st.st_dev) as u64,
        ino: st.st_ino,
    })
}

/// `acl_get_fd_np` が返した ACL を、drop で `acl_free` する所有者。
struct AclGuard(*mut c_void);

impl Drop for AclGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` は `acl_get_fd_np` が返した NULL でない ACL で、解放はこの 1 回だけ。
        unsafe {
            acl_free(self.0);
        }
    }
}

/// `dir` の拡張 ACL に、誰かへ差し替え系の権限（`ACL_DIR_MODIFY_MASK`）を許す allow の ACE があるか（SEC-1）。
///
/// ACE の対象（ユーザー・グループの GUID）は見ず、自分宛ての allow も `true` にする（保守的に拒否する側）。
/// deny の ACE は許可を増やさないため見ない。拡張 ACL が無ければ `Ok(false)`。読めない（ENOENT 以外の失敗・
/// ACE が上限を超える・ACE の解釈に失敗）なら `Err`（呼び出し側は信頼しない）。
pub(crate) fn extended_acl_grants_modify(dir: &File) -> io::Result<bool> {
    if !SUPPORTED_ARCH {
        return Err(unsupported());
    }
    // SAFETY: `dir` の fd は呼び出しの間有効。失敗時は NULL と errno を返すだけで、成功時の ACL は
    // `AclGuard` が 1 回だけ解放する。
    let acl = unsafe { acl_get_fd_np(dir.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let e = io::Error::last_os_error();
        return if e.raw_os_error() == Some(ENOENT) {
            Ok(false)
        } else {
            Err(e)
        };
    }
    let acl = AclGuard(acl);
    let mut entry_id = ACL_FIRST_ENTRY;
    for _ in 0..=ACL_MAX_ENTRIES {
        let mut entry: *mut c_void = std::ptr::null_mut();
        // SAFETY: `acl.0` は有効な ACL、`entry` は書き込み先として有効。得た `entry` は `acl` の内部を
        // 指し、`acl` が生きている間（このループの中）だけ使う。
        if unsafe { acl_get_entry(acl.0, entry_id, &mut entry) } != 0 {
            // Libc の `acl_get_entry` の EINVAL は「次の ACE が無い」と「不正な ACL」の両方だが、後者は
            // 直前に `acl_get_fd_np` が返した ACL では起きないため終端として扱う。
            let e = io::Error::last_os_error();
            return if e.raw_os_error() == Some(EINVAL) {
                Ok(false)
            } else {
                Err(e)
            };
        }
        entry_id = ACL_NEXT_ENTRY;
        let mut tag: c_int = 0;
        let mut mask: u64 = 0;
        // SAFETY: `entry` は直前の `acl_get_entry` が返した有効な ACE、`tag`・`mask` は書き込み先として有効。
        let ok = unsafe {
            acl_get_tag_type(entry, &mut tag) == 0 && acl_get_permset_mask_np(entry, &mut mask) == 0
        };
        if !ok {
            return Err(io::Error::last_os_error());
        }
        if tag == ACL_EXTENDED_ALLOW && mask & ACL_DIR_MODIFY_MASK != 0 {
            return Ok(true);
        }
    }
    Err(io::Error::from(io::ErrorKind::InvalidData))
}

/// `dir` 直下の symlink `name` の内容を読む。`PATH_MAX` 以上の内容は `InvalidData`（切り詰めを使わない）。
pub(crate) fn read_link_at(dir: &File, name: &OsStr) -> io::Result<PathBuf> {
    if !SUPPORTED_ARCH {
        return Err(unsupported());
    }
    let cname = c_name(name)?;
    let mut buf = [0u8; PATH_MAX];
    // SAFETY: `buf` は `PATH_MAX` バイトの書き込み先で、`readlinkat` は `bufsize` を超えて書かない
    // （NUL 終端もしない）。`cname` は NUL 終端で呼び出しの間生存する。
    let n = unsafe {
        readlinkat(
            dir.as_raw_fd(),
            cname.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
    let bytes = buf
        .get(..n)
        .filter(|_| n < PATH_MAX)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    Ok(PathBuf::from(OsStr::from_bytes(bytes)))
}

/// `dir` 直下の既存の `name` を追記用に開く（symlink は `ELOOP`。作成しない）。
pub(crate) fn open_append_at(dir: &File, name: &OsStr) -> io::Result<File> {
    openat_file(
        dir.as_raw_fd(),
        name,
        O_WRONLY | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC,
        None,
    )
}

/// `dir` 直下に `name` を排他的に作成して追記用に開く（`O_EXCL`。既存の対象・symlink では `EEXIST`）。
pub(crate) fn create_append_at(dir: &File, name: &OsStr, mode: u16) -> io::Result<File> {
    openat_file(
        dir.as_raw_fd(),
        name,
        O_WRONLY | O_APPEND | O_EXCL | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC,
        Some(mode),
    )
}

/// 自前の定数・`struct stat`・関数宣言を `libc` の apple ターゲットと `const` 評価で照合する
/// （#1318・#1838・#4996。方式は `docs/design/ffi-libc-check.md`）。対象外: `SUPPORTED_ARCH`（FFI の値でない）、
/// 拡張 ACL の定数・関数（`libc` に宣言が無い。値は SDK の `sys/acl.h` と目視で照合し、挙動は単体試験の
/// `chmod +a` の拒否で確かめる）。
#[cfg(test)]
mod libc_abi {
    use libc::{c_char, c_int};

    const _: () = {
        assert!(super::O_RDONLY == libc::O_RDONLY);
        assert!(super::O_WRONLY == libc::O_WRONLY);
        assert!(super::O_NONBLOCK == libc::O_NONBLOCK);
        assert!(super::O_APPEND == libc::O_APPEND);
        assert!(super::O_NOFOLLOW == libc::O_NOFOLLOW);
        assert!(super::O_CREAT == libc::O_CREAT);
        assert!(super::O_EXCL == libc::O_EXCL);
        assert!(super::O_NOCTTY == libc::O_NOCTTY);
        assert!(super::O_DIRECTORY == libc::O_DIRECTORY);
        assert!(super::O_CLOEXEC == libc::O_CLOEXEC);
        assert!(super::AT_FDCWD == libc::AT_FDCWD);
        assert!(super::AT_SYMLINK_NOFOLLOW == libc::AT_SYMLINK_NOFOLLOW);
        assert!(super::S_IFMT == libc::S_IFMT);
        assert!(super::S_IFREG == libc::S_IFREG);
        assert!(super::S_IFDIR == libc::S_IFDIR);
        assert!(super::S_IFLNK == libc::S_IFLNK);
        assert!(super::PATH_MAX as i128 == libc::PATH_MAX as i128);
        assert!(super::ENOENT == libc::ENOENT);
        assert!(super::EINVAL == libc::EINVAL);
    };

    // `struct stat`（64 bit inode 版）のサイズ・配置を `libc::stat` と照合する。
    const _: () = {
        use super::Stat;
        use core::mem::{align_of, offset_of, size_of};
        assert!(size_of::<Stat>() == size_of::<libc::stat>());
        assert!(align_of::<Stat>() == align_of::<libc::stat>());
        assert!(offset_of!(Stat, st_dev) == offset_of!(libc::stat, st_dev));
        assert!(offset_of!(Stat, st_mode) == offset_of!(libc::stat, st_mode));
        assert!(offset_of!(Stat, st_nlink) == offset_of!(libc::stat, st_nlink));
        assert!(offset_of!(Stat, st_ino) == offset_of!(libc::stat, st_ino));
        assert!(offset_of!(Stat, st_uid) == offset_of!(libc::stat, st_uid));
        assert!(offset_of!(Stat, st_gid) == offset_of!(libc::stat, st_gid));
        assert!(offset_of!(Stat, st_rdev) == offset_of!(libc::stat, st_rdev));
        assert!(offset_of!(Stat, st_atime) == offset_of!(libc::stat, st_atime));
        assert!(offset_of!(Stat, st_atime_nsec) == offset_of!(libc::stat, st_atime_nsec));
        assert!(offset_of!(Stat, st_mtime) == offset_of!(libc::stat, st_mtime));
        assert!(offset_of!(Stat, st_mtime_nsec) == offset_of!(libc::stat, st_mtime_nsec));
        assert!(offset_of!(Stat, st_ctime) == offset_of!(libc::stat, st_ctime));
        assert!(offset_of!(Stat, st_ctime_nsec) == offset_of!(libc::stat, st_ctime_nsec));
        assert!(offset_of!(Stat, st_birthtime) == offset_of!(libc::stat, st_birthtime));
        assert!(offset_of!(Stat, st_birthtime_nsec) == offset_of!(libc::stat, st_birthtime_nsec));
        assert!(offset_of!(Stat, st_size) == offset_of!(libc::stat, st_size));
        assert!(offset_of!(Stat, st_blocks) == offset_of!(libc::stat, st_blocks));
        assert!(offset_of!(Stat, st_blksize) == offset_of!(libc::stat, st_blksize));
        assert!(offset_of!(Stat, st_flags) == offset_of!(libc::stat, st_flags));
        assert!(offset_of!(Stat, st_gen) == offset_of!(libc::stat, st_gen));
        assert!(offset_of!(Stat, st_lspare) == offset_of!(libc::stat, st_lspare));
        assert!(offset_of!(Stat, st_qspare) == offset_of!(libc::stat, st_qspare));
    };

    // 関数の型（呼ばない）。`openat` は可変長で `libc` も可変長。`fstatat` のポインタ先は別名で、配置は上の
    // `offset_of!` が担う。x86_64 の `fstatat$INODE64` の `link_name` は型照合で検査できない。
    const _: unsafe extern "C" fn(c_int, *const c_char, c_int, ...) -> c_int = super::openat;
    const _: unsafe extern "C" fn(c_int, *const c_char, c_int, ...) -> c_int = libc::openat;
    const _: unsafe extern "C" fn(c_int, *const c_char, *mut super::Stat, c_int) -> c_int =
        super::fstatat;
    const _: unsafe extern "C" fn(c_int, *const c_char, *mut libc::stat, c_int) -> c_int =
        libc::fstatat;
    const _: unsafe extern "C" fn(c_int, *const c_char, *mut c_char, usize) -> isize =
        super::readlinkat;
    const _: unsafe extern "C" fn(
        c_int,
        *const c_char,
        *mut c_char,
        libc::size_t,
    ) -> libc::ssize_t = libc::readlinkat;
    const _: unsafe extern "C" fn() -> u32 = super::getuid;
    const _: unsafe extern "C" fn() -> libc::uid_t = libc::getuid;
    const _: unsafe extern "C" fn() -> u32 = super::geteuid;
    const _: unsafe extern "C" fn() -> libc::uid_t = libc::geteuid;
    const _: unsafe extern "C" fn() -> u32 = super::getgid;
    const _: unsafe extern "C" fn() -> libc::gid_t = libc::getgid;
    const _: unsafe extern "C" fn() -> u32 = super::getegid;
    const _: unsafe extern "C" fn() -> libc::gid_t = libc::getegid;
    const _: unsafe extern "C" fn() -> c_int = super::issetugid;
    const _: unsafe extern "C" fn() -> c_int = libc::issetugid;
}

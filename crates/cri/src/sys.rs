//! cri crate の唯一の `unsafe` 境界（unix 限定）。shim v2 の UDS の所有者・peer UID の照合に使う
//! syscall の薄いラッパー（PLUG-12・SEC-1・CRI-5）。
//!
//! # 呼び出し文脈
//! - `shim_v2::bootstrap`: ディレクトリ・socket の所有者を実効 uid と照合する（[`effective_uid`]）
//! - `shim_v2::server`: accept 直後、要求を読む前に接続元の uid を照合する（[`peer_uid`]）
//!
//! # 契約
//! - 安全な API だけを公開し、`unsafe fn` を外へ出さない
//! - 対応外の OS では [`peer_uid`] が `Err` を返す。呼び出し側は fail-closed（切断）にする
//! - 宣言は x86_64 / aarch64 の Linux と macOS で共通の値（`SOL_SOCKET = 1`・`SO_PEERCRED = 17` は Linux 側）
//!
//! # `libc` 照合について
//! 自前宣言は試験専用モジュール `libc_abi`（`#[cfg(test)]`）で `libc` と `const` 評価により機械照合する
//! （MVM-4・REPAIR-12。dev-dependency の `libc` はオーナー判断で承認済み。方式は
//! `docs/design/ffi-libc-check.md`）。対象外（macOS の `acl_*` と `ACL_*` など）は `libc_abi` の doc に列挙する。
//! `sys` に宣言を足す PR は同じ PR で照合も足す（coding-rust.md）。Linux の `peer_uid` は LP64 の
//! x86_64 / aarch64 に限り、それ以外は `Err`（fail-closed）にする。

#[cfg(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    target_os = "macos"
))]
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

unsafe extern "C" {
    /// 実効 uid（失敗しない）。
    safe fn geteuid() -> u32;
    /// `int dup2(int oldfd, int newfd)`。`newfd` を `oldfd` の複製に置き換える（POSIX。Linux・macOS 共通）。
    fn dup2(oldfd: i32, newfd: i32) -> i32;
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
unsafe extern "C" {
    fn getsockopt(
        fd: i32,
        level: i32,
        name: i32,
        value: *mut std::ffi::c_void,
        len: *mut u32,
    ) -> i32;
}

#[cfg(target_os = "macos")]
// SAFETY（宣言そのものの妥当性）: libSystem の関数。`acl_t acl_get_link_np(const char *, acl_type_t)`
// （`acl_t` は不透明ポインタ・`acl_type_t` は `unsigned int`）、`int acl_get_entry(acl_t, int, acl_entry_t *)`、
// `int acl_free(void *)` と同じ型幅。`libc` 0.2.189 の apple に `acl_*` の宣言が無いため libc 照合の対象外（一次情報は Apple SDK の `sys/acl.h`。core の sys/macos.rs と同じ扱い）。
// `__error` は呼び出しスレッドの `errno`（スレッドローカル）を指す `int *__error(void)`。
unsafe extern "C" {
    fn getpeereid(fd: i32, euid: *mut u32, egid: *mut u32) -> i32;
    fn __error() -> *mut i32;
    fn acl_get_link_np(path: *const std::ffi::c_char, acl_type: u32) -> *mut std::ffi::c_void;
    fn acl_get_entry(
        acl: *mut std::ffi::c_void,
        entry_id: i32,
        entry_p: *mut *mut std::ffi::c_void,
    ) -> i32;
    fn acl_free(obj: *mut std::ffi::c_void) -> i32;
    #[cfg(test)]
    fn acl_from_text(text: *const std::ffi::c_char) -> *mut std::ffi::c_void;
    #[cfg(test)]
    fn acl_set_file(
        path: *const std::ffi::c_char,
        acl_type: u32,
        acl: *mut std::ffi::c_void,
    ) -> i32;
}

/// `ACL_TYPE_EXTENDED`（`sys/acl.h`）。
#[cfg(target_os = "macos")]
const ACL_TYPE_EXTENDED: u32 = 0x0000_0100;
/// `ACL_FIRST_ENTRY`（`sys/acl.h`）。
#[cfg(target_os = "macos")]
const ACL_FIRST_ENTRY: i32 = 0;
/// `ENOENT`（`sys/errno.h`。`acl_get_link_np` が「ACL 無し」と「パスが無い」の両方で返す）。
#[cfg(target_os = "macos")]
const ENOENT: i32 = 2;
/// `EINVAL`（`sys/errno.h`。`acl_get_entry` が空の ACL・不正な引数で返す。区別できないため「ACL あり」に倒す）。
#[cfg(target_os = "macos")]
const EINVAL: i32 = 22;

/// `open(2)` に渡す `O_NOFOLLOW | O_NONBLOCK`(最終要素が symlink なら `ELOOP`、FIFO への書き込みオープンは読み手が
/// 無ければ `ENXIO` で待たずに失敗する。`daemon.log` を開くために使う。PLUG-12・SEC-1・REPAIR-5)。
/// 値は OS・アーキで異なり、`None` の対象は呼び出し側が fail-closed にする。出典は core の `sys.rs`(`O_NOFOLLOW`・`O_NONBLOCK`
/// の記録)と同じ一次情報:
/// - Linux x86_64: `include/uapi/asm-generic/fcntl.h` の `O_NOFOLLOW = 0o400000`・`O_NONBLOCK = 0o4000`
/// - Linux aarch64: `arch/arm64/include/uapi/asm/fcntl.h` の `O_NOFOLLOW = 0o100000`、`O_NONBLOCK = 0o4000`(asm-generic)
/// - macOS: `sys/fcntl.h` の `O_NOFOLLOW = 0x0100`・`O_NONBLOCK = 0x0004`
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) const OPEN_NOFOLLOW_NONBLOCK: Option<i32> = Some(0o400_000 | 0o4_000);
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub(crate) const OPEN_NOFOLLOW_NONBLOCK: Option<i32> = Some(0o100_000 | 0o4_000);
#[cfg(target_os = "macos")]
pub(crate) const OPEN_NOFOLLOW_NONBLOCK: Option<i32> = Some(0x0100 | 0x0004);
#[cfg(not(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    target_os = "macos"
)))]
pub(crate) const OPEN_NOFOLLOW_NONBLOCK: Option<i32> = None;

/// 標準入出力のうち差し替えを許す番号（stdin・stderr）。任意の fd 番号を渡せないようにする。
#[derive(Clone, Copy)]
pub(crate) enum StdSlot {
    Stdin = 0,
    Stderr = 2,
}

/// 標準入力または標準エラーを `src` の複製に置き換える（`dup2`。shim v2 のデーモンが listen socket を fork する
/// 子に持たせない・stderr を検証済みのログへ向けるために使う。SEC-4・PLUG-12・#3663）。
/// 置き換え後の fd は close-on-exec ではない。`EINTR` は数回やり直し、失敗は `Err`。
pub(crate) fn replace_std(slot: StdSlot, src: std::os::fd::BorrowedFd<'_>) -> Result<(), ()> {
    use std::os::fd::AsRawFd;
    // 起動時に fd 0/2 が閉じていると、新たに開いた fd が同じ番号になりうる。`dup2(n, n)` は何もせず成功し、呼び出し元が
    // 元の所有者を drop すると差し替えた fd 自体が閉じるため、拒否する(安全側。起動を止める)。
    if src.as_raw_fd() == slot as i32 {
        return Err(());
    }
    for _ in 0..8 {
        // SAFETY: `src` は呼び出しの間生きている有効な fd で、`slot` は 0 か 2 に限られる。ポインタを渡さず、
        // 戻り値を検査する。`dup2` はプロセス全体の fd 表を書き換えるため、呼び出し元は fd 0/2 を別スレッドが使って
        // いない単一スレッドの起動段で呼ぶ（維持すべき不変条件）。
        let r = unsafe { dup2(src.as_raw_fd(), slot as i32) };
        if r >= 0 {
            return Ok(());
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(());
        }
    }
    Err(())
}

/// 呼び出しプロセスの実効 uid。
pub(crate) fn effective_uid() -> u32 {
    geteuid()
}

/// `struct ucred`（12 バイト）。`SO_PEERCRED` の結果。
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[repr(C)]
struct Ucred {
    pid: i32,
    uid: u32,
    gid: u32,
}

/// `getsockopt` の level（Linux の `SOL_SOCKET`）。libc 照合から参照するためモジュールスコープに置く。
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) const SOL_SOCKET: i32 = 1;
/// `getsockopt` の optname（Linux の `SO_PEERCRED`）。
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) const SO_PEERCRED: i32 = 17;

/// 接続元の実効 uid（Linux は `SO_PEERCRED`）。
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) fn peer_uid(stream: &UnixStream) -> Result<u32, ()> {
    let mut cred = Ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<Ucred>() as u32;
    // SAFETY: `cred`・`len` はスタック上の初期化済みローカルで、入力の `len` は `cred` の確保サイズ（12）。
    // カーネルはそれを超えて書かない。`stream` は生存中で、fd は呼び出しの間有効。
    let rc = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    if rc < 0 || len as usize != std::mem::size_of::<Ucred>() {
        return Err(());
    }
    Ok(cred.uid)
}

/// 接続元の実効 uid（macOS は `getpeereid`）。
#[cfg(target_os = "macos")]
pub(crate) fn peer_uid(stream: &UnixStream) -> Result<u32, ()> {
    let (mut uid, mut gid) = (0u32, 0u32);
    // SAFETY: `uid`・`gid` はスタック上のローカルで、有効な書き込み先。`stream` は生存中で fd は有効。
    let rc = unsafe { getpeereid(stream.as_raw_fd(), &raw mut uid, &raw mut gid) };
    if rc < 0 { Err(()) } else { Ok(uid) }
}

/// `path` に拡張 ACL が付いているかを返す（最終要素が symlink でも辿らない。macOS 限定）。
///
/// 付いていなければ `Ok(false)`。mode bits を迂回して他ユーザーへ変更権限を与えうる ACL の検出に使う
/// （PLUG-12・SEC-1・SEC-4。判定は core の `sys/macos.rs` の `has_extended_acl` と同じ〔#2373〕。core 側は
/// `pub(crate)` で、共有すると core に公開 API が増えるため複製）。
/// - `acl_get_link_np` が `NULL` + `ENOENT`: 「ACL 無し」と「パスが無い」の両方で返るため、`symlink_metadata` で
///   存在を確かめ直す。無ければ `Err(())`
/// - ACL の実体が返った後の曖昧な結果は「ACL あり」（`acl_entry_result`）
/// - 判定不能（NUL を含む・`NULL` で errno が 0 のまま・その他の errno）は `Err(())` で、呼び出し側は拒否する（fail-closed）
///
/// Linux・Windows は mode bits と所有者で判定するため対象外（このシンボル自体を持たない）。
#[cfg(target_os = "macos")]
pub(crate) fn has_extended_acl(path: &std::path::Path) -> Result<bool, ()> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| ())?;
    #[cfg(feature = "acl-test-support")]
    if ACL_NULL_WITHOUT_ERRNO.load(std::sync::atomic::Ordering::SeqCst) {
        // 前の呼び出しが残した ENOENT を置き、errno を設定せずに NULL を返す取得へ差し替える（#5217）。
        // SAFETY: `__error` は呼び出しスレッド自身の errno への有効なポインタを返す。
        unsafe { *__error() = ENOENT };
        return acl_or_absent(std::ptr::null_mut).map(|_| false);
    }
    // SAFETY: `c_path` は NUL 終端で、この呼び出しの間生存する。第 2 引数は定義済みの定数。
    let Some(acl) =
        acl_or_absent(|| unsafe { acl_get_link_np(c_path.as_ptr(), ACL_TYPE_EXTENDED) })?
    else {
        // `ENOENT` は「ACL 無し」と「パスが無い」の両方で返るため、存在を確かめ直す。
        return std::fs::symlink_metadata(path)
            .map(|_| false)
            .map_err(|_| ());
    };
    let mut entry: *mut std::ffi::c_void = std::ptr::null_mut();
    clear_errno();
    // SAFETY: `acl` は直前に得た非 NULL の `acl_t`（未解放）、`entry` は有効な書き込み先。
    let rc = unsafe { acl_get_entry(acl, ACL_FIRST_ENTRY, &raw mut entry) };
    let errno = std::io::Error::last_os_error().raw_os_error();
    // SAFETY: `acl` は `acl_get_link_np` が返した非 NULL の `acl_t` で他に所有者がいない。ここで 1 回だけ
    // 解放し以後使わない（リーク防止）。`entry` は `acl` の内部を指すため解放後は参照しない。
    let _ = unsafe { acl_free(acl) };
    acl_entry_result(rc, errno)
}

/// 試験専用（`acl-test-support`）: 真のとき `has_extended_acl` の ACL の取得を「古い `ENOENT` を残したまま
/// errno を設定せずに `NULL` を返す」ものへ差し替える（結合試験で呼び出し元の拒否を確かめる。#5217・SEC-4）。
#[cfg(all(feature = "acl-test-support", target_os = "macos"))]
pub(crate) static ACL_NULL_WITHOUT_ERRNO: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// 呼び出しスレッドの `errno` を 0 にする（ACL の取得の直前に使う。SEC-4）。
#[cfg(target_os = "macos")]
fn clear_errno() {
    // SAFETY: `__error` は引数なしで、呼び出しスレッド自身の `errno`（スレッドローカル）への有効なポインタを
    // 返す。書き込みはそのスレッドの `errno` だけに閉じ、他スレッド・他の状態に影響しない。
    unsafe { *__error() = 0 };
}

/// errno を 0 にしてから `get`（`acl_get_link_np` の呼び出し）を実行する（SEC-4）。
///
/// - 戻り値: 非 NULL は `Ok(Some(acl))`（解放は呼び出し側）、`NULL` + `ENOENT` は `Ok(None)`
/// - エラー: `NULL` でほかの errno・errno が 0 のまま（古い `ENOENT` を拾わない）は `Err(())`
#[cfg(target_os = "macos")]
fn acl_or_absent(
    get: impl FnOnce() -> *mut std::ffi::c_void,
) -> Result<Option<*mut std::ffi::c_void>, ()> {
    clear_errno();
    let acl = get();
    if acl.is_null() {
        return acl_null_result(std::io::Error::last_os_error().raw_os_error()).map(|_| None);
    }
    Ok(Some(acl))
}

/// `acl_get_link_np` が `NULL` を返したときの判定（SEC-4。core の `acl_null_result` と同じ）。
///
/// `ENOENT` は ACL 無し（`Ok(false)`）。errno が 0・無い（直前に 0 にしたのに設定されなかった）は判定不能で
/// `Err(())`（古い `ENOENT` を拾って許可側へ倒れない。fail-closed）。ほかの errno も `Err(())`。
#[cfg(target_os = "macos")]
fn acl_null_result(errno: Option<i32>) -> Result<bool, ()> {
    match errno {
        Some(ENOENT) => Ok(false),
        _ => Err(()),
    }
}

/// `acl_get_link_np` が非 NULL を返した後の `acl_get_entry` の判定（SEC-4。core の `acl_entry_result` と同じ）。
///
/// ACL の実体がある以上「ACL あり」を既定とし、許可側（`Ok(false)`）へは倒さない（fail-closed）。
/// - `rc == 0` は、エントリが NULL でも `Ok(true)`
/// - `EINVAL` は空の ACL と不正な引数の両方で返り区別できないため `Ok(true)`。APFS は空の ACL を保持せず
///   `acl_get_link_np` が `NULL` + `ENOENT` を返すため、実際の空の ACL はここへ来ない
/// - errno が無い・0・その他は `Err(())`
#[cfg(target_os = "macos")]
fn acl_entry_result(rc: i32, errno: Option<i32>) -> Result<bool, ()> {
    match (rc, errno) {
        (0, _) | (_, Some(EINVAL)) => Ok(true),
        _ => Err(()),
    }
}

/// 試験専用: `path` へ「everyone に write(= ディレクトリでは add_file)・delete_child を許可」の拡張 ACL を付ける
/// （macOS 限定。`has_extended_acl` の陽性対照。CRI 層は子プロセスを起動しないため `chmod +a` を使わない。
/// PLUG-12・SEC-1）。失敗は原因の errno を返す(`acl_from_text` / `acl_set_file` のどちらで失敗したかは区別しない)。
///
/// テキスト形式は Apple Libc の `posix1e/acl_translate.c`(`acl_from_text`)の解析に合わせる:
/// 1 行目 `!#acl 1`、以降 `<user|group>:<uuid>:<name>:<id>:<allow|deny>[,<flags>]:<perms>` を `:` 区切りで読む。
/// 権限は最後の `:` の後にカンマ区切りで置く(`allow` の直後に `,` で続けると flags 扱いで `EINVAL`)。
/// 権限名はディレクトリ用の `add_file` が解析表でコメントアウトされており(`write` と同じビット)、`write` と書く。
/// `libc` に `acl_*` の宣言が無いため、ここでは自前宣言の `acl_from_text` / `acl_set_file` を使う。
#[cfg(all(test, target_os = "macos"))]
pub(crate) fn set_everyone_acl_for_test(path: &std::path::Path) -> Result<(), i32> {
    use std::os::unix::ffi::OsStrExt;
    let errno = || std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| EINVAL)?;
    let text = c"!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:allow:write,delete_child\n";
    // SAFETY: `text` は NUL 終端の定数文字列で、呼び出しの間生存する。
    let acl = unsafe { acl_from_text(text.as_ptr()) };
    if acl.is_null() {
        return Err(errno());
    }
    // SAFETY: `c_path` は NUL 終端で生存中、`acl` は直前に得た非 NULL の `acl_t`。
    let rc = unsafe { acl_set_file(c_path.as_ptr(), ACL_TYPE_EXTENDED, acl) };
    // errno は `acl_free` で上書きされうるので、解放の前に控える。
    let set_errno = errno();
    // SAFETY: `acl` は `acl_from_text` が返した非 NULL の `acl_t` で他に所有者がいない。1 回だけ解放し以後使わない。
    let _ = unsafe { acl_free(acl) };
    if rc == 0 { Ok(()) } else { Err(set_errno) }
}

/// 対応外の unix では取得できない（呼び出し側は fail-closed にする）。
#[cfg(not(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    target_os = "macos"
)))]
pub(crate) fn peer_uid(_stream: &UnixStream) -> Result<u32, ()> {
    Err(())
}

#[cfg(test)]
mod replace_std_tests {
    use super::{StdSlot, replace_std};
    use std::os::fd::AsFd;

    /// #3663: 差し替え元が差し替え先と同じ番号の fd なら(起動時に fd が閉じていた場合)、何もせず `Err` にする。
    #[test]
    fn replace_std_refuses_same_fd_number() {
        let stdin = std::io::stdin();
        assert_eq!(replace_std(StdSlot::Stdin, stdin.as_fd()), Err(()));
    }
}

/// ACL 判定の試験（SEC-4・PLUG-12・#5202。core の #2373 と同じ判定であることを具体値で照合する）。
#[cfg(all(test, target_os = "macos"))]
mod acl_tests {
    use super::{
        EINVAL, ENOENT, acl_entry_result, acl_null_result, acl_or_absent, has_extended_acl,
    };

    /// 呼び出しスレッドの errno を `value` にする（前の呼び出しが残した errno の再現）。
    fn set_errno(value: i32) {
        // SAFETY: `__error` は呼び出しスレッド自身の errno への有効なポインタを返す。
        unsafe { *super::__error() = value };
    }

    #[test]
    fn sec4_5217_stale_enoent_with_null_unset_errno_is_error() {
        // 前の呼び出しの ENOENT が残ったまま、errno を設定せずに NULL が返っても「ACL なし」にしない。
        set_errno(ENOENT);
        assert_eq!(acl_or_absent(std::ptr::null_mut), Err(()));
        // 呼び出し自身が ENOENT を設定した NULL は「ACL なし」。
        assert_eq!(
            acl_or_absent(|| {
                set_errno(ENOENT);
                std::ptr::null_mut()
            }),
            Ok(None)
        );
    }

    #[test]
    fn sec4_5217_null_without_errno_is_not_absent_acl() {
        // NULL が errno を設定せずに返った（0 のまま）なら「ACL なし」にしない。
        assert_eq!(acl_null_result(Some(0)), Err(()));
        assert_eq!(acl_null_result(None), Err(()));
        assert_eq!(acl_null_result(Some(ENOENT)), Ok(false));
        assert_eq!(acl_null_result(Some(45)), Err(()));
    }

    #[test]
    fn sec4_5202_ambiguous_acl_entry_is_treated_as_present() {
        // 空の ACL と不正な引数を区別できない EINVAL は「ACL あり」。
        assert_eq!(acl_entry_result(-1, Some(EINVAL)), Ok(true));
        // 成功（エントリが NULL の場合も含む）は「ACL あり」。古い errno に引きずられない。
        assert_eq!(acl_entry_result(0, None), Ok(true));
        assert_eq!(acl_entry_result(0, Some(EINVAL)), Ok(true));
        // 判定不能は Err。
        assert_eq!(acl_entry_result(-1, None), Err(()));
        assert_eq!(acl_entry_result(-1, Some(0)), Err(()));
        assert_eq!(acl_entry_result(-1, Some(45)), Err(()));
    }

    #[test]
    fn sec4_5202_missing_path_is_error_not_absent_acl() {
        let base = std::env::temp_dir().join(format!("fc-cri-acl-missing-{}", std::process::id()));
        assert_eq!(has_extended_acl(&base.join("nope")), Err(()));
        assert_eq!(has_extended_acl(&base.join("nope").join("x")), Err(()));
    }

    #[test]
    fn sec4_5202_existing_path_without_acl_is_absent() {
        let dir = std::env::temp_dir().join(format!("fc-cri-acl-plain-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let got = has_extended_acl(&dir);
        std::fs::remove_dir(&dir).expect("rmdir");
        assert_eq!(got, Ok(false));
    }
}

/// 自前の FFI 宣言を `libc` と `const` 評価で機械照合する試験専用モジュール（MVM-4・REPAIR-7・REPAIR-12・
/// PLUG-12・SEC-1）。関数は呼ばず、型・値・レイアウトの食い違いはコンパイルエラーにする。
/// 各ブロックの cfg は宣言側と同じにする（`libc` の Linux 専用項目を macOS で解決させない）。
///
/// 対象外（理由）:
/// - macOS の `acl_get_link_np`・`acl_get_entry`・`acl_free`・試験専用の `acl_from_text`・`acl_set_file` と
///   `ACL_TYPE_EXTENDED`・`ACL_FIRST_ENTRY`: `libc` 0.2.189 の apple に宣言が無い（一次情報は Apple SDK の
///   `sys/acl.h`。core の sys/macos.rs と同じ扱い）
/// - `OPEN_NOFOLLOW_NONBLOCK` の `None` の腕（対応外ターゲット。FFI に渡さない）、`replace_std` の再試行回数
///   （方針値）、FFI を持たない安全なラッパー（`effective_uid`・`peer_uid`・`has_extended_acl` 等）
#[cfg(test)]
mod libc_abi {
    // 共通（unix）。`geteuid` は safe fn 宣言のため、fn item から `unsafe extern "C" fn` ポインタへ代入する。
    const _: unsafe extern "C" fn() -> libc::uid_t = super::geteuid;
    const _: unsafe extern "C" fn() -> libc::uid_t = libc::geteuid;
    const _: unsafe extern "C" fn(libc::c_int, libc::c_int) -> libc::c_int = super::dup2;
    const _: unsafe extern "C" fn(libc::c_int, libc::c_int) -> libc::c_int = libc::dup2;
    const _: () = assert!(super::StdSlot::Stdin as libc::c_int == libc::STDIN_FILENO);
    const _: () = assert!(super::StdSlot::Stderr as libc::c_int == libc::STDERR_FILENO);

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    mod linux {
        use std::mem::{align_of, offset_of, size_of};

        type GetsockoptFn = unsafe extern "C" fn(
            libc::c_int,
            libc::c_int,
            libc::c_int,
            *mut libc::c_void,
            *mut libc::socklen_t,
        ) -> libc::c_int;
        const _: GetsockoptFn = super::super::getsockopt;
        const _: GetsockoptFn = libc::getsockopt;

        // `peer_uid` が実際に使うモジュールスコープ定数を `libc` と比べる。
        const _: () = assert!(super::super::SOL_SOCKET == libc::SOL_SOCKET);
        const _: () = assert!(super::super::SO_PEERCRED == libc::SO_PEERCRED);

        use super::super::Ucred;
        const _: () = assert!(size_of::<Ucred>() == size_of::<libc::ucred>());
        const _: () = assert!(align_of::<Ucred>() == align_of::<libc::ucred>());
        const _: () = assert!(offset_of!(Ucred, pid) == offset_of!(libc::ucred, pid));
        const _: () = assert!(offset_of!(Ucred, uid) == offset_of!(libc::ucred, uid));
        const _: () = assert!(offset_of!(Ucred, gid) == offset_of!(libc::ucred, gid));
        const _: () = assert!(size_of::<i32>() == size_of::<libc::pid_t>());
        const _: () = assert!(size_of::<u32>() == size_of::<libc::uid_t>());
        const _: () = assert!(size_of::<u32>() == size_of::<libc::gid_t>());
    }

    #[cfg(target_os = "macos")]
    mod macos {
        const _: unsafe extern "C" fn(
            libc::c_int,
            *mut libc::uid_t,
            *mut libc::gid_t,
        ) -> libc::c_int = super::super::getpeereid;
        const _: unsafe extern "C" fn(
            libc::c_int,
            *mut libc::uid_t,
            *mut libc::gid_t,
        ) -> libc::c_int = libc::getpeereid;
        const _: () = assert!(super::super::ENOENT == libc::ENOENT);
        const _: () = assert!(super::super::EINVAL == libc::EINVAL);
        const _: unsafe extern "C" fn() -> *mut libc::c_int = super::super::__error;
        const _: unsafe extern "C" fn() -> *mut libc::c_int = libc::__error;
    }

    // `open(2)` のフラグ（3 腕）。値は `libc` の `O_NOFOLLOW | O_NONBLOCK` と一致させる。
    #[cfg(any(
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ),
        target_os = "macos"
    ))]
    const _: () = assert!(matches!(
        super::OPEN_NOFOLLOW_NONBLOCK,
        Some(f) if f == libc::O_NOFOLLOW | libc::O_NONBLOCK
    ));
}

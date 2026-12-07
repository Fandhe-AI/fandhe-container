//! Windows 向け FFI の薄いラッパー（cli の `sys`。`unsafe` 事前承認の範囲。coding-rust.md「unsafe・FFI・syscall」節・
//! オーナー決定〔[#4](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-5856057084)・
//! [範囲限定](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-5856167174)〕）。
//!
//! コンソールの制御イベント（Ctrl+C・Ctrl+Break）の受け口も持つ（補助の終了を待つため。WIN-1・ERR-2・#5249）。
//!
//! 計測ログ（op ログ）の出力先の検査（`commands::create_start::op_log_windows`。SEC-1・REPAIR-4・CLI-1）が、開いた
//! ハンドルの所有者 SID・DACL・ハードリンク数と、自プロセスのトークンの SID を読むために使う。std には
//! セキュリティ記述子を読む API が無く、ハードリンク数（`number_of_links`）は unstable のため FFI で持つ。
//!
//! 不変条件:
//! - `unsafe` は本モジュール内に閉じ、公開するのは安全な関数のみ（`unsafe fn` を外へ出さない）。
//! - `windows-sys` 等の依存を増やさず、必要最小限の `extern "system"` 宣言と構造体レイアウトを自前で持つ
//!   （dependency-policy「ユーザー承認制」。`crates/io/src/sys/windows.rs`・`crates/supervisor/src/sys/windows.rs`
//!   と同じ方式）。レイアウトは Windows SDK（`fileapi.h`・`winnt.h`・`aclapi.h`・`securitybaseapi.h`）に合わせ、
//!   ポインタ幅に依存するフィールドは Rust のポインタ型・`usize` で表す（x86_64 / aarch64 共通）。
//! - OS が返したバッファ（トークン情報・セキュリティ記述子）は、長さを OS から得てから byte slice として 1 度だけ
//!   作り、中の SID・ACL はその slice の範囲内であることを確かめてから安全なコードで切り出す（範囲外は
//!   `InvalidData` で拒否する）。返すのは複製した `Vec<u8>` で、OS のメモリを外へ持ち出さない。
//! - `libc` との機械照合（docs/design/ffi-libc-check.md）は対象外: `libc` の Windows ターゲットはここで使う
//!   Win32 の宣言（advapi32 のセキュリティ API・`BY_HANDLE_FILE_INFORMATION`）を持たず、cli の `libc` の
//!   dev-dependency も unix 限定のため。レイアウトは本ファイルの試験で大きさとオフセットを照合する。

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::sync::atomic::{AtomicBool, Ordering};

/// `TOKEN_QUERY`（winnt.h）。
const TOKEN_QUERY: u32 = 0x0008;
/// `TOKEN_INFORMATION_CLASS::TokenUser`。
const TOKEN_USER_CLASS: u32 = 1;
/// `TOKEN_INFORMATION_CLASS::TokenOwner`。
const TOKEN_OWNER_CLASS: u32 = 4;
/// `SE_OBJECT_TYPE::SE_FILE_OBJECT`（aclapi.h / accctrl.h）。
const SE_FILE_OBJECT: u32 = 1;
/// `OWNER_SECURITY_INFORMATION`（winnt.h）。
const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
/// `DACL_SECURITY_INFORMATION`（winnt.h）。
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
/// `ERROR_INSUFFICIENT_BUFFER`（winerror.h）。
const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
/// `CTRL_C_EVENT`・`CTRL_BREAK_EVENT`（wincon.h）。
const CTRL_C_EVENT: u32 = 0;
const CTRL_BREAK_EVENT: u32 = 1;
/// トークン情報のバッファの上限（SID は最大 68 バイト。余裕を持たせても無制限には確保しない）。
const TOKEN_INFO_MAX: u32 = 4096;
/// SID の副機関の数の上限（`SID_MAX_SUB_AUTHORITIES`）。
const SID_MAX_SUB_AUTHORITIES: u8 = 15;

/// `BY_HANDLE_FILE_INFORMATION`（fileapi.h。`FILETIME` は u32 2 つ）。
#[repr(C)]
#[derive(Default)]
struct ByHandleFileInformation {
    file_attributes: u32,
    creation_time: [u32; 2],
    last_access_time: [u32; 2],
    last_write_time: [u32; 2],
    volume_serial_number: u32,
    file_size_high: u32,
    file_size_low: u32,
    number_of_links: u32,
    file_index_high: u32,
    file_index_low: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    // SAFETY（宣言）: `HANDLE GetCurrentProcess(void)`（processthreadsapi.h）。疑似ハンドルを返し、閉じる必要がない。
    fn GetCurrentProcess() -> *mut c_void;
    // SAFETY（宣言）: `BOOL CloseHandle(HANDLE)`（handleapi.h）。`BOOL` は i32（0 で失敗）。
    fn CloseHandle(handle: *mut c_void) -> i32;
    // SAFETY（宣言）: `HLOCAL LocalFree(HLOCAL)`（winbase.h）。成功で NULL を返す。
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
    // SAFETY（宣言）: `BOOL GetFileInformationByHandle(HANDLE, LPBY_HANDLE_FILE_INFORMATION)`（fileapi.h）。
    fn GetFileInformationByHandle(handle: *mut c_void, info: *mut ByHandleFileInformation) -> i32;
    // SAFETY（宣言）: `BOOL SetConsoleCtrlHandler(PHANDLER_ROUTINE, BOOL)`（consoleapi.h）。受け口は
    // `BOOL WINAPI HandlerRoutine(DWORD)`。
    fn SetConsoleCtrlHandler(handler: Option<extern "system" fn(u32) -> i32>, add: i32) -> i32;
    // SAFETY（宣言）: `BOOL GenerateConsoleCtrlEvent(DWORD, DWORD)`（consoleapi2.h）。試験の入口だけが使う。
    #[cfg(feature = "signal-test-support")]
    fn GenerateConsoleCtrlEvent(ctrl_event: u32, process_group_id: u32) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    // SAFETY（宣言）: `BOOL OpenProcessToken(HANDLE, DWORD, PHANDLE)`（processthreadsapi.h）。
    fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
    // SAFETY（宣言）: `BOOL GetTokenInformation(HANDLE, TOKEN_INFORMATION_CLASS, LPVOID, DWORD, PDWORD)`
    // （securitybaseapi.h）。クラスは列挙体（u32 で渡す）。
    fn GetTokenInformation(
        token: *mut c_void,
        class: u32,
        info: *mut c_void,
        length: u32,
        return_length: *mut u32,
    ) -> i32;
    // SAFETY（宣言）: `DWORD GetSecurityInfo(HANDLE, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID*, PSID*, PACL*,
    // PACL*, PSECURITY_DESCRIPTOR*)`（aclapi.h）。戻り値は Win32 のエラーコード（0 で成功）。記述子は `LocalFree` で
    // 解放する。
    fn GetSecurityInfo(
        handle: *mut c_void,
        object_type: u32,
        security_info: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        security_descriptor: *mut *mut c_void,
    ) -> u32;
    // SAFETY（宣言）: `DWORD GetSecurityDescriptorLength(PSECURITY_DESCRIPTOR)`（securitybaseapi.h）。
    fn GetSecurityDescriptorLength(security_descriptor: *mut c_void) -> u32;
}

/// 自プロセスのトークンの SID（`TokenUser` と、新しく作るオブジェクトの既定の所有者 `TokenOwner`）。
/// 昇格した管理者では `owner` が Administrators になる。
pub(crate) struct TokenSids {
    pub(crate) user: Vec<u8>,
    pub(crate) owner: Vec<u8>,
}

/// 開いたハンドルの所有者 SID と DACL（いずれも複製したバイト列）。`None` は記述子に無い（NULL DACL は
/// 全員に全権を与えるため、呼び出し側は拒否する）。
pub(crate) struct Security {
    pub(crate) owner: Option<Vec<u8>>,
    pub(crate) dacl: Option<Vec<u8>>,
}

/// `bytes[off..]` の先頭にある SID の長さ（`8 + 4 * 副機関の数`）を検査して返す。範囲外・不正なら `None`。
pub(crate) fn sid_len_at(bytes: &[u8], off: usize) -> Option<usize> {
    let rev = *bytes.get(off)?;
    let count = *bytes.get(off.checked_add(1)?)?;
    if rev != 1 || count > SID_MAX_SUB_AUTHORITIES {
        return None;
    }
    let len = 8 + 4 * usize::from(count);
    (off.checked_add(len)? <= bytes.len()).then_some(len)
}

/// トークン情報の先頭のポインタ（`TOKEN_USER.User.Sid`・`TOKEN_OWNER.Owner`）が指す SID を、同じバッファの
/// 範囲内にあることを確かめてから複製する。
fn sid_from_token_buf(buf: &[u8]) -> io::Result<Vec<u8>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "token sid out of range");
    let ptr_bytes: [u8; std::mem::size_of::<usize>()] = buf
        .get(..std::mem::size_of::<usize>())
        .and_then(|b| b.try_into().ok())
        .ok_or_else(invalid)?;
    let addr = usize::from_ne_bytes(ptr_bytes);
    let off = addr
        .checked_sub(buf.as_ptr() as usize)
        .ok_or_else(invalid)?;
    let len = sid_len_at(buf, off).ok_or_else(invalid)?;
    buf.get(off..off.saturating_add(len))
        .map(<[u8]>::to_vec)
        .ok_or_else(invalid)
}

/// 開いたトークンを閉じる RAII。
struct TokenHandle(*mut c_void);

impl Drop for TokenHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` は `OpenProcessToken` が返した有効なハンドルで、ここで 1 度だけ閉じる。
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// 自プロセスのトークンの `TokenUser`・`TokenOwner` の SID を返す。
pub(crate) fn token_sids() -> io::Result<TokenSids> {
    let mut raw: *mut c_void = std::ptr::null_mut();
    // SAFETY: `GetCurrentProcess` は疑似ハンドル。`raw` は書き込み可能なハンドル 1 つ分の領域。
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = TokenHandle(raw);
    let user = token_info_sid(&token, TOKEN_USER_CLASS)?;
    let owner = token_info_sid(&token, TOKEN_OWNER_CLASS)?;
    Ok(TokenSids { user, owner })
}

/// トークン情報 `class` を usize 整列のバッファへ読み、OS が書いた元のバッファの上で先頭のポインタが指す SID を
/// 切り出す（ポインタは元のバッファの番地を指すため、複製の前に照合する）。
fn token_info_sid(token: &TokenHandle, class: u32) -> io::Result<Vec<u8>> {
    let mut needed: u32 = 0;
    // SAFETY: 長さ 0・NULL バッファでの問い合わせ。API は `needed` だけを書く（失敗して必要長を返す）。
    let ok = unsafe { GetTokenInformation(token.0, class, std::ptr::null_mut(), 0, &mut needed) };
    if ok == 0 && io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER) {
        return Err(io::Error::last_os_error());
    }
    if needed == 0 || needed > TOKEN_INFO_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "token info size out of range",
        ));
    }
    // 先頭はポインタを含む構造体のため usize 単位で確保して整列を保つ。
    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buf = vec![0usize; words];
    let cap = u32::try_from(words * std::mem::size_of::<usize>())
        .map_err(|_| io::Error::other("token info buffer size overflow"))?;
    let mut ret: u32 = 0;
    // SAFETY: `buf` は `cap` バイトの書き込み可能で usize 整列の領域。API はその範囲だけを書く。
    let ok = unsafe { GetTokenInformation(token.0, class, buf.as_mut_ptr().cast(), cap, &mut ret) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let len = (ret as usize).min(cap as usize);
    // SAFETY: `buf` は `cap` バイトの初期化済み領域で `len <= cap`。slice は `buf` より長く生きない。
    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len) };
    sid_from_token_buf(bytes)
}

/// `LocalFree` で解放する記述子の RAII。
struct LocalMem(*mut c_void);

impl Drop for LocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` は `GetSecurityInfo` が `LocalAlloc` で確保して返した記述子で、ここで 1 度だけ解放する。
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// 開いたハンドルの所有者 SID と DACL を読む（ハンドルは `READ_CONTROL` を含むアクセスで開いていること）。
pub(crate) fn security_of(file: &File) -> io::Result<Security> {
    let mut owner: *mut c_void = std::ptr::null_mut();
    let mut dacl: *mut c_void = std::ptr::null_mut();
    let mut sd: *mut c_void = std::ptr::null_mut();
    // SAFETY: `file` は借用中でハンドルは呼び出しの間有効。出力先はいずれも書き込み可能なポインタ 1 つ分の領域で、
    // 要らない group・SACL には NULL を渡す（API は要求した情報の出力先だけを書く）。
    let rc = unsafe {
        GetSecurityInfo(
            file.as_raw_handle().cast(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    let sd = LocalMem(sd);
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    if sd.0.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no security descriptor",
        ));
    }
    // SAFETY: `sd.0` は API が返した有効な記述子（解放は `sd` の drop まで行わない）。
    let sd_len = unsafe { GetSecurityDescriptorLength(sd.0) } as usize;
    if sd_len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty security descriptor",
        ));
    }
    // SAFETY: 自己相対形式の記述子は `sd.0` から `sd_len` バイトの連続した初期化済み領域。slice は `sd` より
    // 長く生きない（この関数内で複製を作ってから `sd` を解放する）。
    let bytes = unsafe { std::slice::from_raw_parts(sd.0.cast::<u8>(), sd_len) };
    let base = sd.0 as usize;
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "security descriptor field out of range",
        )
    };
    let owner = if owner.is_null() {
        None
    } else {
        let off = (owner as usize).checked_sub(base).ok_or_else(invalid)?;
        let len = sid_len_at(bytes, off).ok_or_else(invalid)?;
        Some(
            bytes
                .get(off..off.saturating_add(len))
                .ok_or_else(invalid)?
                .to_vec(),
        )
    };
    let dacl = if dacl.is_null() {
        None
    } else {
        let off = (dacl as usize).checked_sub(base).ok_or_else(invalid)?;
        // ACL ヘッダ（winnt.h の `ACL`）: AclRevision・Sbz1・AclSize（u16）・AceCount・Sbz2。
        let size = off
            .checked_add(2)
            .zip(off.checked_add(4))
            .and_then(|(a, b)| bytes.get(a..b))
            .and_then(|b| <[u8; 2]>::try_from(b).ok())
            .map(|b| usize::from(u16::from_le_bytes(b)))
            .ok_or_else(invalid)?;
        let end = off.checked_add(size).ok_or_else(invalid)?;
        Some(bytes.get(off..end).ok_or_else(invalid)?.to_vec())
    };
    Ok(Security { owner, dacl })
}

/// 開いたハンドルのハードリンク数を返す。
pub(crate) fn link_count(file: &File) -> io::Result<u32> {
    let mut info = ByHandleFileInformation::default();
    // SAFETY: `file` は借用中でハンドルは呼び出しの間有効。`info` は `BY_HANDLE_FILE_INFORMATION` と同じ
    // レイアウト（`repr(C)`・u32 13 個・52 バイト）の書き込み可能な領域で、API はその範囲だけを書く。
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), &mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.number_of_links)
}

/// Ctrl+C・Ctrl+Break を受けた印。受け口が立て、下ろさない（試験が受信を確かめるために読む）。
static CONSOLE_CTRL_RECEIVED: AtomicBool = AtomicBool::new(false);

/// コンソールの制御イベントの受け口。Ctrl+C・Ctrl+Break だけ印を立てて真（処理済み）を返し、既定の終了を止める。
///
/// 閉じる・ログオフ・シャットダウンは偽を返して既定の処理に任せる。システムが作る別スレッドから呼ばれる。
extern "system" fn console_ctrl(ctrl_type: u32) -> i32 {
    let ours = matches!(ctrl_type, CTRL_C_EVENT | CTRL_BREAK_EVENT);
    if ours {
        CONSOLE_CTRL_RECEIVED.store(true, Ordering::SeqCst);
    }
    i32::from(ours)
}

/// [`console_ctrl`] をプロセスの制御ハンドラの列へ足す。外す口は持たない。
///
/// `SetConsoleCtrlHandler(NULL, TRUE)`（無視）は子へ継承され補助も Ctrl+C を受けなくなるため使わない。
pub(crate) fn add_console_ctrl_handler() -> io::Result<()> {
    // SAFETY: 渡すのは `'static` の関数ポインタと「追加」の真だけで、ポインタやバッファの受け渡しは無い。
    // 登録を外さないので、関数はプロセスの終了まで有効。関数は別スレッドから呼ばれるが、触るのは
    // `Sync` な静的値（`AtomicBool`）だけで、panic せず（unwind が FFI 境界を越えない）、ブロックしない。
    let ok = unsafe { SetConsoleCtrlHandler(Some(console_ctrl), 1) };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Ctrl+C・Ctrl+Break を受けたか（試験の入口。feature `signal-test-support`）。
#[cfg(feature = "signal-test-support")]
pub(crate) fn console_ctrl_received() -> bool {
    CONSOLE_CTRL_RECEIVED.load(Ordering::SeqCst)
}

/// 同じコンソールのプロセスグループ `group` へ Ctrl+Break を送る（試験の入口。feature `signal-test-support`）。
#[cfg(feature = "signal-test-support")]
pub(crate) fn send_ctrl_break(group: u32) -> io::Result<()> {
    // SAFETY: 整数 2 つを渡すだけで、メモリの受け渡しは無い。届く先は呼び出し元とコンソールを共有する
    // `group` のプロセスに限られる。
    let ok = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, group) };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    /// WIN-1・ERR-2・#5249: Ctrl+C・Ctrl+Break だけを処理済みにして印を立てる。閉じる（2）・ログオフ（5）・
    /// シャットダウン（6）は既定の処理へ回す。
    #[test]
    fn win1_5249_console_ctrl_handles_only_ctrl_c_and_break() {
        for other in [2, 5, 6] {
            assert_eq!(console_ctrl(other), 0, "{other}");
        }
        assert!(!CONSOLE_CTRL_RECEIVED.load(Ordering::SeqCst));
        for ev in [CTRL_C_EVENT, CTRL_BREAK_EVENT] {
            CONSOLE_CTRL_RECEIVED.store(false, Ordering::SeqCst);
            assert_eq!(console_ctrl(ev), 1, "{ev}");
            assert!(CONSOLE_CTRL_RECEIVED.load(Ordering::SeqCst), "{ev}");
        }
        assert!(add_console_ctrl_handler().is_ok());
    }

    /// `BY_HANDLE_FILE_INFORMATION` の大きさと `nNumberOfLinks` の位置（fileapi.h。u32 13 個）。
    #[test]
    fn by_handle_file_information_layout() {
        assert_eq!(size_of::<ByHandleFileInformation>(), 52);
        assert_eq!(offset_of!(ByHandleFileInformation, number_of_links), 40);
    }

    /// SID の長さの検査（版 1・副機関 15 以下・範囲内）。
    #[test]
    fn sid_len_at_validates_bounds() {
        // S-1-5-18（SYSTEM）。
        let system = [1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        assert_eq!(sid_len_at(&system, 0), Some(12));
        assert_eq!(sid_len_at(&system[..11], 0), None);
        assert_eq!(
            sid_len_at(&[2u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0], 0),
            None
        );
        assert_eq!(sid_len_at(&[1u8, 16], 0), None);
    }

    /// 自プロセスのトークンの SID が読める（版 1 の SID）。
    #[test]
    fn token_sids_are_valid() {
        let t = token_sids().expect("token sids");
        assert_eq!(sid_len_at(&t.user, 0), Some(t.user.len()));
        assert_eq!(sid_len_at(&t.owner, 0), Some(t.owner.len()));
    }
}

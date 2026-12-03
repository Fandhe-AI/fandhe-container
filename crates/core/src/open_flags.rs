//! symlink 非追従 open のフラグ値を、検証済みの形で公開する薄い層（SEC-1・REPAIR-4・REPAIR-5）。
//!
//! `O_DIRECTORY` / `O_NOFOLLOW` の値は Linux でもアーキテクチャごとに異なる（arm64 は asm-generic を
//! 上書きしている）。値の SSOT を core の `sys` の定数に一本化するため、呼び出し側（現状は cli の
//! 計測ログ出力。`fandhe-container-cli` の `create_start`）は数値を持たず、本モジュールの
//! [`NofollowOpenFlags`] から用途別に合成済みの値を受け取る。
//!
//! # 契約
//!
//! - [`NofollowOpenFlags::current`] は Linux かつ値を確認済みのアーキテクチャ（x86_64 / aarch64）でのみ
//!   `Some` を返す。それ以外は `None` で、呼び出し側は open を行わず拒否する（fail-closed）。
//! - 返す値は `std::fs::OpenOptions::custom_flags` へ渡す前提で、`O_CLOEXEC` は std が常に付けるため
//!   含めない。
//! - 本モジュールは `unsafe` を含まない。fd 相対の open 処理は呼び出し側が持つ。例外は `O_PATH` の固定で、
//!   std が musl で `custom_flags` の `O_PATH` を落とすため、値を渡さず `open_path_nofollow_at` が開く。

/// 検証済みの open フラグの組（アーキテクチャ別の値を `sys` から取り込み済み）。
///
/// 生の `O_*` を呼び出し側で OR させないため、用途ごとに合成済みの値をアクセサで返す。
/// フィールドは非公開で、[`NofollowOpenFlags::current`] 以外では作れない（0 のフラグで open が進む経路を作らない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NofollowOpenFlags {
    // 非 Linux では `current` が常に `None` でフィールドが読まれないため dead_code を許可する。
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    nonblock: i32,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    directory_nofollow_nonblock: i32,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    file_nofollow_nonblock: i32,
}

impl NofollowOpenFlags {
    /// 現在のターゲットで使えるフラグを返す。非 Linux・対応外アーキテクチャでは `None`（fail-closed）。
    #[cfg(target_os = "linux")]
    pub fn current() -> Option<Self> {
        Some(Self {
            nonblock: crate::sys::nonblock_open_flag()?,
            directory_nofollow_nonblock: crate::sys::directory_nofollow_nonblock_open_flags()?,
            file_nofollow_nonblock: crate::sys::nofollow_nonblock_open_flags()?,
        })
    }

    /// 非 Linux では open フラグを提供しない（`None`。fail-closed）。
    #[cfg(not(target_os = "linux"))]
    pub fn current() -> Option<Self> {
        None
    }

    /// `O_NONBLOCK`。`/proc/self/fd` 経由の開き直し・FIFO の読み手の open で止まらないために使う。
    pub fn nonblock(self) -> i32 {
        self.nonblock
    }

    /// `O_NONBLOCK | O_NOFOLLOW | O_DIRECTORY`。ディレクトリを 1 要素ずつ symlink 非追従で開く。
    pub fn directory_nofollow_nonblock(self) -> i32 {
        self.directory_nofollow_nonblock
    }

    /// `dir` 直下の 1 要素 `name` を `O_PATH | O_NOFOLLOW` で副作用なく固定する（SEC-1・REPAIR-5）。
    ///
    /// FIFO・デバイスも開かずに fd を返すため、種別は呼び出し側が `metadata` で確かめる。
    /// `name` が 1 要素でなければ `EINVAL`、不在なら `NotFound`。
    #[cfg(target_os = "linux")]
    pub fn open_path_nofollow_at(
        self,
        dir: std::os::fd::BorrowedFd<'_>,
        name: &std::ffi::OsStr,
    ) -> std::io::Result<std::fs::File> {
        use crate::sys::SysError;
        use std::os::unix::ffi::OsStrExt as _;
        let name = std::ffi::CString::new(name.as_bytes())?;
        match crate::sys::open_path_nofollow_at(dir, &name) {
            Ok(fd) => Ok(fd.into()),
            Err(SysError::Os(errno)) => Err(std::io::Error::from_raw_os_error(errno)),
            Err(_) => Err(std::io::ErrorKind::Unsupported.into()),
        }
    }

    /// `O_NONBLOCK | O_NOFOLLOW`。未存在のファイルを排他作成する。
    pub fn file_nofollow_nonblock(self) -> i32 {
        self.file_nofollow_nonblock
    }
}

#[cfg(test)]
mod tests {
    #[cfg(any(
        all(
            target_os = "linux",
            target_arch = "x86_64",
            target_pointer_width = "64"
        ),
        all(
            target_os = "linux",
            target_arch = "aarch64",
            target_pointer_width = "64"
        ),
        not(target_os = "linux")
    ))]
    use super::*;

    /// SEC-1: x86_64 の合成済みフラグの具体値。
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ))]
    #[test]
    fn sec1_nofollow_open_flags_exact_x86_64() {
        let f = NofollowOpenFlags::current().expect("supported");
        assert_eq!(f.nonblock(), 0o4_000);
        assert_eq!(f.directory_nofollow_nonblock(), 0o604_000);
        assert_eq!(f.file_nofollow_nonblock(), 0o404_000);
    }

    /// SEC-1: aarch64 の合成済みフラグの具体値（O_DIRECTORY / O_NOFOLLOW は arm64 固有値）。
    #[cfg(all(
        target_os = "linux",
        target_arch = "aarch64",
        target_pointer_width = "64"
    ))]
    #[test]
    fn sec1_nofollow_open_flags_exact_aarch64() {
        let f = NofollowOpenFlags::current().expect("supported");
        assert_eq!(f.nonblock(), 0o4_000);
        assert_eq!(f.directory_nofollow_nonblock(), 0o144_000);
        assert_eq!(f.file_nofollow_nonblock(), 0o104_000);
    }

    /// SEC-1・REPAIR-5: 対象を開かずに固定する。普通に開くと `ENXIO` になる socket で確かめる。
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_pointer_width = "64"
    ))]
    #[test]
    fn sec1_open_path_nofollow_at_pins_without_opening() {
        use std::os::fd::AsFd as _;
        use std::os::unix::fs::FileTypeExt as _;
        let f = NofollowOpenFlags::current().expect("supported");
        let d = std::env::temp_dir().join(format!("fc-open-flags-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).expect("create dir");
        let _socket = std::os::unix::net::UnixListener::bind(d.join("s")).expect("bind");
        std::os::unix::fs::symlink("s", d.join("l")).expect("symlink");
        let dir = std::fs::File::open(&d).expect("open dir");
        let kind = |name: &str| {
            f.open_path_nofollow_at(dir.as_fd(), name.as_ref())
                .and_then(|file| file.metadata())
                .map(|m| m.file_type())
        };
        assert!(kind("s").expect("socket").is_socket());
        assert!(kind("l").expect("symlink").is_symlink());
        assert_eq!(
            kind("none").expect_err("missing").kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(kind("a/b").expect_err("path").raw_os_error(), Some(22));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// SEC-1: 非 Linux ではフラグを提供しない（fail-closed）。
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn sec1_nofollow_open_flags_none_off_linux() {
        assert_eq!(NofollowOpenFlags::current(), None);
    }
}

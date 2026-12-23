//! 展開済み rootfs の中の通常ファイルを、rootfs の外へ出ずに上限つきで読む口（SEC-1・SEC-5・OCI-1・REPAIR-5。#2606）。
//!
//! # 役割
//! `fandhe-container-cri` の `ImageRootfsSource` が、イメージ config の `User` に含まれる名前を `/etc/passwd`・
//! `/etc/group` で解決するときに呼ぶ。rootfs の中身はイメージ作者が決めるため、`etc` や `etc/passwd` が
//! ホストの任意の場所（`/etc/shadow` 等）を指す symlink になりうる。パスで開くとその内容を読んでしまうので、
//! `root` を `openat2` で 1 回だけ開き、以後は fd 起点で `RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS |
//! RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV` を付けて開く（`layer::anchored` と同じ方式）。
//!
//! # 契約
//! - 戻り値の `Ok(None)` は「存在しない」（`ENOENT`）だけ。symlink（途中・最終のどちらも）・マウント越え・
//!   非ディレクトリの途中要素・通常ファイル以外（FIFO・デバイス・ディレクトリ）はエラーで、内容を返さない
//! - `max_bytes` を超えたら `ResourceExhausted`（確保は上限に縛られる）
//! - FIFO 等でブロックしないよう、種別は `O_PATH` の fstat で読み取りの open より前に確かめ、読み取りの open は
//!   `O_NONBLOCK` を付けて同じ実体（dev・ino）であることを照合する
//! - `openat2` が使えない環境・Linux の x86_64 / aarch64 以外はパス起点へ縮退せず `Unimplemented`（fail-closed）

use std::path::Path;

use super::extract::ExtractRoot;
use crate::error::OciError;

/// `rel` が指す rootfs 内の通常ファイルを最大 `max_bytes` バイトまで読む。存在しなければ `Ok(None)`。
///
/// `rel` の各要素は 1 コンポーネント（空・`.`・`..`・`/`・NUL を含まない）でなければ `InvalidArgument`。
pub fn read_rootfs_file(
    root: &Path,
    rel: &[&str],
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, OciError> {
    read_rootfs_file_if(root, rel, max_bytes, &|_, _| true)
}

/// [`read_rootfs_file`] の、開いた fd の所有者 uid と mode を `accept(uid, mode)` で確かめる版（SEC-1・#4639）。
///
/// `accept` が偽なら内容を読まずに `PermissionDenied`。ほかの契約は [`read_rootfs_file`] と同じ。
pub fn read_rootfs_file_if(
    root: &Path,
    rel: &[&str],
    max_bytes: u64,
    accept: &dyn Fn(u32, u32) -> bool,
) -> Result<Option<Vec<u8>>, OciError> {
    imp::read_rootfs_file(root, rel, max_bytes, accept)
}

/// [`read_rootfs_file`] の、根を開いたディレクトリ fd（[`ExtractRoot`]）で受ける版（#4283）。
///
/// create 経路が `ExtractRoot::create_private_dir` で作った根を、パスで開き直さずに読む。契約は [`read_rootfs_file`] と同じ。
pub fn read_rootfs_file_in(
    root: &ExtractRoot,
    rel: &[&str],
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, OciError> {
    imp::read_rootfs_file_in(root, rel, max_bytes)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod imp {
    use std::fs::File;
    use std::io::{self, Read as _};
    use std::os::fd::AsFd as _;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;

    use crate::error::{OciError, OciErrorCode};
    use crate::layer::extract::err;
    use crate::sys::at;

    const RESOLVE: u64 = at::RESOLVE_IN_ROOT
        | at::RESOLVE_NO_SYMLINKS
        | at::RESOLVE_NO_MAGICLINKS
        | at::RESOLVE_NO_XDEV;
    /// `RESOLVE_IN_ROOT` の競合検出（`EAGAIN`）の再試行の上限。
    const MAX_EAGAIN_RETRIES: u32 = 8;
    /// `S_IFMT` と `S_IFREG`（`include/uapi/linux/stat.h`）。
    const S_IFMT: u32 = 0o170_000;
    const S_IFREG: u32 = 0o100_000;
    /// `ENOENT`（`errno-base.h`）。
    const ENOENT: i32 = 2;

    fn changed() -> OciError {
        err(
            OciErrorCode::FailedPrecondition,
            "a rootfs path is not a plain file inside the rootfs",
        )
    }

    /// `ENOENT` は `None`（不在）、それ以外は構造化エラー。
    fn map_err(e: &io::Error) -> Option<OciError> {
        match e.raw_os_error() {
            Some(ENOENT) => None,
            Some(at::ELOOP | at::EXDEV | at::ENOTDIR | at::EAGAIN | at::EISDIR) => Some(changed()),
            Some(at::ENOSYS | at::E2BIG | at::EINVAL) => Some(err(
                OciErrorCode::Unimplemented,
                "openat2 is not available on this kernel",
            )),
            _ => Some(err(
                OciErrorCode::Internal,
                "failed to read the rootfs file",
            )),
        }
    }

    fn open_rel(root: &File, rel: &std::ffi::CStr, flags: u64) -> Result<Option<File>, OciError> {
        let mut tries = 0;
        loop {
            match at::openat2(Some(root.as_fd()), rel, flags, 0, RESOLVE) {
                Ok(fd) => return Ok(Some(File::from(fd))),
                Err(e) if e.raw_os_error() == Some(at::EAGAIN) && tries < MAX_EAGAIN_RETRIES => {
                    tries += 1;
                }
                Err(e) => return map_err(&e).map_or(Ok(None), Err),
            }
        }
    }

    pub(super) fn read_rootfs_file(
        root: &Path,
        rel: &[&str],
        max_bytes: u64,
        accept: &dyn Fn(u32, u32) -> bool,
    ) -> Result<Option<Vec<u8>>, OciError> {
        let invalid = || err(OciErrorCode::InvalidArgument, "rootfs path is invalid");
        if rel.is_empty() {
            return Err(invalid());
        }
        let rel_c = at::relative_cstring(rel).map_err(|_| invalid())?;
        let root_c = std::ffi::CString::new(root.as_os_str().as_bytes()).map_err(|_| invalid())?;
        let root_fd = at::openat2(
            None,
            &root_c,
            at::O_RDONLY | at::O_DIRECTORY | at::O_NOFOLLOW | at::O_CLOEXEC,
            0,
            0,
        )
        .map_err(|e| match e.raw_os_error() {
            Some(at::ENOSYS | at::E2BIG | at::EINVAL) => err(
                OciErrorCode::Unimplemented,
                "openat2 is not available on this kernel",
            ),
            _ => err(OciErrorCode::InvalidArgument, "rootfs root is not usable"),
        })?;
        read_in(&File::from(root_fd), &rel_c, max_bytes, accept)
    }

    pub(super) fn read_rootfs_file_in(
        root: &super::ExtractRoot,
        rel: &[&str],
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, OciError> {
        let invalid = || err(OciErrorCode::InvalidArgument, "rootfs path is invalid");
        if rel.is_empty() {
            return Err(invalid());
        }
        let rel_c = at::relative_cstring(rel).map_err(|_| invalid())?;
        let root_file = root.try_clone_file().map_err(|_| {
            err(
                OciErrorCode::Internal,
                "failed to duplicate the rootfs root",
            )
        })?;
        read_in(&root_file, &rel_c, max_bytes, &|_, _| true)
    }

    /// 開いた根 `root_file` を起点に `rel` の通常ファイルを読む（両入口の共通部）。
    fn read_in(
        root_file: &File,
        rel_c: &std::ffi::CStr,
        max_bytes: u64,
        accept: &dyn Fn(u32, u32) -> bool,
    ) -> Result<Option<Vec<u8>>, OciError> {
        // 1. O_PATH で実体の種別だけ確かめる（FIFO・デバイスは読み取りで開かない）。
        let Some(probe) = open_rel(
            root_file,
            rel_c,
            at::O_PATH | at::O_NOFOLLOW | at::O_CLOEXEC,
        )?
        else {
            return Ok(None);
        };
        let probe_meta = probe
            .metadata()
            .map_err(|_| err(OciErrorCode::Internal, "failed to inspect the rootfs file"))?;
        if probe_meta.mode() & S_IFMT != S_IFREG {
            return Err(changed());
        }
        // 2. 同じ経路を非ブロッキングで開き直し、同じ実体であることを照合する（差し替えの検出）。
        let Some(file) = open_rel(
            root_file,
            rel_c,
            at::O_RDONLY | at::O_NOFOLLOW | at::O_NONBLOCK | at::O_CLOEXEC,
        )?
        else {
            return Err(changed());
        };
        let meta = file
            .metadata()
            .map_err(|_| err(OciErrorCode::Internal, "failed to inspect the rootfs file"))?;
        if meta.mode() & S_IFMT != S_IFREG
            || meta.dev() != probe_meta.dev()
            || meta.ino() != probe_meta.ino()
        {
            return Err(changed());
        }
        if !accept(meta.uid(), meta.mode()) {
            return Err(err(
                OciErrorCode::PermissionDenied,
                "the rootfs file owner or mode is not accepted",
            ));
        }
        let mut body = Vec::new();
        (&file)
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut body)
            .map_err(|_| err(OciErrorCode::Internal, "failed to read the rootfs file"))?;
        if body.len() as u64 > max_bytes {
            return Err(err(
                OciErrorCode::ResourceExhausted,
                "rootfs file exceeds the size limit",
            ));
        }
        Ok(Some(body))
    }
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
mod imp {
    use std::path::Path;

    use crate::error::{OciError, OciErrorCode};

    /// fd 起点の読み取りを持たない環境では、パス起点へ縮退せず拒否する（fail-closed）。
    pub(super) fn read_rootfs_file_in(
        _root: &super::ExtractRoot,
        _rel: &[&str],
        _max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, OciError> {
        Err(crate::layer::extract::err(
            OciErrorCode::Unimplemented,
            "rootfs file reading is not available on this platform",
        ))
    }

    /// fd 起点の読み取りを持たない環境では、パス起点へ縮退せず拒否する（fail-closed）。
    pub(super) fn read_rootfs_file(
        _root: &Path,
        _rel: &[&str],
        _max_bytes: u64,
        _accept: &dyn Fn(u32, u32) -> bool,
    ) -> Result<Option<Vec<u8>>, OciError> {
        Err(crate::layer::extract::err(
            OciErrorCode::Unimplemented,
            "rootfs file reading is not available on this platform",
        ))
    }
}

#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod tests {
    use super::*;
    use crate::error::OciErrorCode;
    use std::os::unix::fs::symlink;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("fc-rootfs-read-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// SEC-5・OCI-1: 通常ファイルは具体的なバイト列で読め、不在は None。
    #[test]
    fn sec5_reads_plain_file_and_absent_is_none() {
        let r = tmp("plain");
        std::fs::create_dir(r.join("etc")).unwrap();
        std::fs::write(r.join("etc/passwd"), b"root:x:0:0\n").unwrap();
        assert_eq!(
            read_rootfs_file(&r, &["etc", "passwd"], 1024).unwrap(),
            Some(b"root:x:0:0\n".to_vec())
        );
        assert_eq!(read_rootfs_file(&r, &["etc", "group"], 1024).unwrap(), None);
        assert_eq!(
            read_rootfs_file(&r, &["nope", "group"], 1024).unwrap(),
            None
        );
        let _ = std::fs::remove_dir_all(&r);
    }

    /// OCI-7・SEC-1・SEC-5・#4283: 根を fd で受ける版は、根のパスが別名へ移されておとりに差し替わっても、開いた
    /// 実体の内容を返し、おとりの内容は読まない。
    #[test]
    fn oci7_sec1_read_in_reads_opened_root_after_path_swap() {
        let base = tmp("in-swap");
        let parent = base.join("b");
        std::fs::create_dir(&parent).unwrap();
        let rootfs = parent.join("rootfs");
        let root = ExtractRoot::create_private_dir(&rootfs).unwrap();
        std::fs::create_dir(rootfs.join("etc")).unwrap();
        std::fs::write(rootfs.join("etc/passwd"), b"real\n").unwrap();
        let real = base.join("b-real");
        std::fs::rename(&parent, &real).unwrap();
        let decoy = base.join("decoy");
        std::fs::create_dir_all(decoy.join("rootfs/etc")).unwrap();
        std::fs::write(decoy.join("rootfs/etc/passwd"), b"decoy\n").unwrap();
        symlink(&decoy, &parent).unwrap();
        assert_eq!(
            read_rootfs_file_in(&root, &["etc", "passwd"], 1024).unwrap(),
            Some(b"real\n".to_vec())
        );
        assert_eq!(
            read_rootfs_file_in(&root, &["etc", "group"], 1024).unwrap(),
            None
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// SEC-1・SEC-5: `etc` がホスト側ディレクトリへの symlink でも内容を返さない。
    #[test]
    fn sec1_symlinked_dir_is_rejected() {
        let r = tmp("symdir");
        let host = tmp("symdir-host");
        std::fs::write(host.join("passwd"), b"host:x:0:0\n").unwrap();
        symlink(&host, r.join("etc")).unwrap();
        let e = read_rootfs_file(&r, &["etc", "passwd"], 1024).unwrap_err();
        assert_eq!(e.code(), OciErrorCode::FailedPrecondition);
        let _ = std::fs::remove_dir_all(&r);
        let _ = std::fs::remove_dir_all(&host);
    }

    /// SEC-1・SEC-5: 最終要素が symlink（ホストのファイル）でも内容を返さない。
    #[test]
    fn sec1_symlinked_file_is_rejected() {
        let r = tmp("symfile");
        let host = tmp("symfile-host");
        std::fs::write(host.join("shadow"), b"secret\n").unwrap();
        std::fs::create_dir(r.join("etc")).unwrap();
        symlink(host.join("shadow"), r.join("etc/passwd")).unwrap();
        let e = read_rootfs_file(&r, &["etc", "passwd"], 1024).unwrap_err();
        assert_eq!(e.code(), OciErrorCode::FailedPrecondition);
        let _ = std::fs::remove_dir_all(&r);
        let _ = std::fs::remove_dir_all(&host);
    }

    /// REPAIR-5: FIFO・ディレクトリはブロックせずエラー（FIFO は `mkfifo` コマンドで作る）。
    #[test]
    fn repair5_fifo_and_directory_are_rejected_without_blocking() {
        let r = tmp("fifo");
        std::fs::create_dir(r.join("etc")).unwrap();
        // REPAIR-5: 外部コマンドの待機にも期限を設け、超過時は kill して回収する。
        let mut child = std::process::Command::new("mkfifo")
            .arg(r.join("etc/passwd"))
            .spawn()
            .expect("mkfifo must be available for this test");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let ok = loop {
            match child.try_wait().expect("try_wait") {
                Some(s) => break s.success(),
                None if std::time::Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
                None => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        };
        assert!(ok, "mkfifo must be available for this test");
        let e = read_rootfs_file(&r, &["etc", "passwd"], 1024).unwrap_err();
        assert_eq!(e.code(), OciErrorCode::FailedPrecondition);
        std::fs::create_dir(r.join("etc/group")).unwrap();
        let e = read_rootfs_file(&r, &["etc", "group"], 1024).unwrap_err();
        assert_eq!(e.code(), OciErrorCode::FailedPrecondition);
        let _ = std::fs::remove_dir_all(&r);
    }

    /// REPAIR-5: 上限ちょうどは成功、-1 は ResourceExhausted。
    #[test]
    fn repair5_size_limit_boundary() {
        let r = tmp("limit");
        std::fs::write(r.join("f"), b"12345").unwrap();
        assert_eq!(
            read_rootfs_file(&r, &["f"], 5).unwrap(),
            Some(b"12345".to_vec())
        );
        let e = read_rootfs_file(&r, &["f"], 4).unwrap_err();
        assert_eq!(e.code(), OciErrorCode::ResourceExhausted);
        let _ = std::fs::remove_dir_all(&r);
    }

    /// SEC-1・#5788: `accept` には開いた fd の uid と mode（種別を含む）が 1 回だけ渡り、真なら内容を返す。偽なら
    /// 内容を読まず `PermissionDenied`（上限を超える大きさでも `ResourceExhausted` にならない）。
    #[test]
    fn sec1_5788_accept_sees_opened_owner_and_mode_and_decides() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let r = tmp("accept");
        let f = r.join("f");
        std::fs::write(&f, b"12345").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o620)).unwrap();
        let uid = std::fs::metadata(&f).unwrap().uid();
        let seen = std::cell::RefCell::new(Vec::new());
        let read = |max_bytes, verdict| {
            read_rootfs_file_if(&r, &["f"], max_bytes, &|uid, mode| {
                seen.borrow_mut().push((uid, mode));
                verdict
            })
        };
        assert_eq!(read(5, true).unwrap(), Some(b"12345".to_vec()));
        assert_eq!(seen.take(), [(uid, 0o100_620)]);
        assert_eq!(
            read(4, true).unwrap_err().code(),
            OciErrorCode::ResourceExhausted
        );
        assert_eq!(seen.take(), [(uid, 0o100_620)]);
        let e = read(4, false).unwrap_err();
        assert_eq!(e.code(), OciErrorCode::PermissionDenied);
        assert_eq!(e.message(), "the rootfs file owner or mode is not accepted");
        assert_eq!(seen.take(), [(uid, 0o100_620)]);
        let _ = std::fs::remove_dir_all(&r);
    }

    /// SEC-1: `..`・空要素・空列は InvalidArgument。
    #[test]
    fn sec1_invalid_components_are_rejected() {
        let r = tmp("inv");
        let cases: [&[&str]; 4] = [&[".."], &["etc", ""], &["a/b"], &[]];
        for rel in cases {
            let e = read_rootfs_file(&r, rel, 16).unwrap_err();
            assert_eq!(e.code(), OciErrorCode::InvalidArgument);
        }
        let _ = std::fs::remove_dir_all(&r);
    }
}

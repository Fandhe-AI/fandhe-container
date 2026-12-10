//! syscall の薄いラッパー（`unsafe` 事前承認の範囲。coding-rust.md「unsafe・FFI・syscall」節・
//! オーナー決定
//! 〔[#4](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-5856057084)・
//! [範囲限定](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-5856167174)〕）。
//!
//! # 呼び出し文脈
//! `image_management::store` の `ImageStore::open` / `with_table` が、イメージストア root と祖先の所有者を
//! 現在プロセスの実効 uid と照合するために使う（OCI-7・SEC-1）。製品の依存に `libc` は入れない
//! （dependency-policy。`libc` は dev-dependencies で照合にだけ使う）ため、`extern "C"` 宣言を自前で持つ。
//! Linux の x86_64 / aarch64 では `at`（`openat2` 系）を `layer::anchored` と `image_management::root_handle` が使う。
//! Linux の `syncfs` は、CRI の pull が公開する前の展開済みの木の永続化に使う（#5395・OCI-2・OCI-7）。
//!
//! # libc との照合
//! `geteuid`・`syncfs` の型は子 `libc_abi`、`at.rs` の番号・フラグ・`OpenHow` のレイアウト・関数の型は `at::libc_abi` で、
//! `libc`（dev-dependencies のみ）と `const` 評価で照合する（方式は `docs/design/ffi-libc-check.md`。承認は #2590）。
//!
//! # macOS の拡張 ACL を宣言しない理由（#2547）
//! macOS では本番経路が `ImageStore::open` に届かず（cli は `non_linux_failure` で先に fail-closed）、
//! ACL の FFI と `unsafe` を足す根拠が無い。判断は `docs/design/image-store-root-trust.md`。
//!
//! # 契約
//! - `unsafe fn` はこのモジュールの外へ公開しない（公開するのは安全な関数のみ）
//! - `unsafe` ブロック・`unsafe extern "C"` 宣言に `// SAFETY:` で理由と不変条件を明記する
//! - unix 限定。非 unix では本モジュール自体をコンパイルしない（呼び出し側も `cfg(unix)`）

unsafe extern "C" {
    // SAFETY（宣言そのものの妥当性）: POSIX の `uid_t geteuid(void)` と同じ戻り値の型・幅
    // （`uid_t` は `u32`）。引数を取らず、エラー条件を持たない。
    fn geteuid() -> u32;
}

#[cfg(target_os = "linux")]
mod syncfs_raw {
    unsafe extern "C" {
        // SAFETY（宣言そのものの妥当性）: glibc / musl の `int syncfs(int fd)`（man 2 syncfs）と同じ
        // 引数・戻り値の型・幅（`c_int` は `i32`）。ポインタ引数を取らない。
        pub(super) fn syncfs(fd: i32) -> i32;
    }
}

/// `fd` が属するファイルシステム全体の書き込みを永続化する（`syncfs(2)`。Linux 専用。#5395）。
///
/// - 前提: Linux 5.8 未満は書き戻しの失敗を報告しない（`EBADF` 以外で 0 を返しうる）
/// - エラー: errno を `io::Error` で返す。失敗した fd で再試行しない（errseq は 1 回しか報告しない）
#[cfg(target_os = "linux")]
pub(crate) fn syncfs(fd: std::os::fd::BorrowedFd<'_>) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    // SAFETY: `fd` は借用で、この呼び出しが終わるまで閉じられない。`syncfs` はポインタ引数を取らず
    // メモリへ書き込まない。`-1` の errno は直後の `syncfs_result` が他の処理を挟まず拾う。
    let rc = unsafe { syncfs_raw::syncfs(fd.as_raw_fd()) };
    syncfs_result(rc)
}

/// `syncfs(2)` の戻り値を解釈する（0 は成功・`-1` は errno・それ以外は仕様外として失敗）。
#[cfg(target_os = "linux")]
fn syncfs_result(rc: i32) -> std::io::Result<()> {
    match rc {
        0 => Ok(()),
        -1 => Err(std::io::Error::last_os_error()),
        _ => Err(std::io::Error::other("syncfs returned an unexpected value")),
    }
}

/// 自プロセスの実効 uid を返す（`geteuid(2)`。エラーを返さない）。
pub(crate) fn effective_uid() -> u32 {
    // SAFETY: 引数を取らず、POSIX の規定上エラー条件を持たない。
    unsafe { geteuid() }
}

// ディレクトリ fd 起点の操作（`openat2` 系。OCI-1・SEC-5）。Linux の x86_64 / aarch64 限定。
// 他のアーキテクチャ・OS ではコンパイルせず、呼び出し側（`layer::anchored`）が fail-closed にし、
// `image_management::root_handle` も同じく `Unimplemented` で拒否する（パス起点へは縮退しない）。
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) mod at;

/// `geteuid`・`syncfs` の型を `libc` と照合する（OCI-7・REPAIR-12）。関数は呼ばない。
/// 対象外: `effective_uid`・`syncfs`（安全なラッパー）は FFI ではない。
#[cfg(test)]
mod libc_abi {
    const _: unsafe extern "C" fn() -> libc::uid_t = super::geteuid;
    const _: unsafe extern "C" fn() -> libc::uid_t = libc::geteuid;
    #[cfg(target_os = "linux")]
    const _: unsafe extern "C" fn(libc::c_int) -> libc::c_int = super::syncfs_raw::syncfs;
    #[cfg(target_os = "linux")]
    const _: unsafe extern "C" fn(libc::c_int) -> libc::c_int = libc::syncfs;
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::os::fd::AsFd as _;

    /// 開いたディレクトリへの `syncfs` が成功する（OCI-2・OCI-7・#5395）。
    #[test]
    fn oci7_5395_syncfs_on_open_dir_succeeds() {
        let dir = std::fs::File::open(std::env::temp_dir()).expect("open temp dir");
        assert_eq!(super::syncfs(dir.as_fd()).map_err(|e| e.kind()), Ok(()));
    }

    /// 0 だけを成功とし、仕様外の値を成功に数えない（OCI-7・#5395）。
    #[test]
    fn oci7_5395_syncfs_result_rejects_non_zero() {
        assert!(super::syncfs_result(0).is_ok());
        let e = super::syncfs_result(1).expect_err("1 is not success");
        assert_eq!(e.to_string(), "syncfs returned an unexpected value");
    }
}

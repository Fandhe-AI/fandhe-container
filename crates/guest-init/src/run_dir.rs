//! ゲストの `/run` の tmpfs と状態ルート `/run/fandhe-container` の用意（MAC-4・OCI-5・#5309）。
//!
//! - guest-init（root）が起動時、子を作る前・ready の前に [`prepare`] を 1 回だけ実行する。失敗したら
//!   呼び出し元は ready を出さずに止まる
//! - 状態ルートはゲスト内 CLI が渡す `--root` の固定値（[`STATE_ROOT`]）で、[`GUEST_UID`]:[`GUEST_GID`]・
//!   [`STATE_DIR_MODE`] で作る（状態ストアは所有者だけが触れる前提。OCI-5）
//! - tmpfs の flags と大きさの上限は `sys::mount_run_tmpfs_at` の定数が正

use std::io;

use crate::cgroup::{GUEST_GID, GUEST_UID};

/// tmpfs の mount 先。
pub const RUN_DIR: &str = "/run";
/// ゲスト内の状態ルート（ゲスト内 CLI の `--root`）。
pub const STATE_ROOT: &str = "/run/fandhe-container";
/// [`RUN_DIR`] の直下に作る状態ルートの名前。
pub const STATE_DIR_NAME: &str = "fandhe-container";
/// 状態ルートの mode。
pub const STATE_DIR_MODE: u32 = 0o700;

/// 作ったディレクトリを fd で読み戻した属性。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirMeta {
    /// ディレクトリか。
    pub is_dir: bool,
    /// 所有者の UID。
    pub uid: u32,
    /// 所有者の GID。
    pub gid: u32,
    /// 権限ビット（`& 0o7777`）。
    pub mode: u32,
}

/// [`prepare`] が使う操作。
pub trait RunOps {
    /// tmpfs を [`RUN_DIR`] へ mount する。
    fn mount_tmpfs(&mut self) -> io::Result<()>;
    /// [`RUN_DIR`] の直下に [`STATE_DIR_NAME`] を作り（既存・symlink なら失敗）、所有と mode を移して読み戻す。
    fn create_state_dir(&mut self, uid: u32, gid: u32, mode: u32) -> io::Result<DirMeta>;
}

/// `/run` に tmpfs を mount し、状態ルートを非特権ユーザー所有で作る。
/// - エラー: 最初に失敗した段の `io::Error`。読み戻した属性が期待と違えば `EINVAL`
pub fn prepare<O: RunOps>(ops: &mut O) -> io::Result<()> {
    ops.mount_tmpfs()?;
    let got = ops.create_state_dir(GUEST_UID, GUEST_GID, STATE_DIR_MODE)?;
    let want = DirMeta {
        is_dir: true,
        uid: GUEST_UID,
        gid: GUEST_GID,
        mode: STATE_DIR_MODE,
    };
    if got != want {
        return Err(io::Error::from_raw_os_error(EINVAL));
    }
    Ok(())
}

const EINVAL: i32 = 22;

/// `parent` の直下に `name` を作り、作ったその fd で mode と所有を移して読み戻す（Linux のみ）。
/// - 前提: `name` は単一要素。既存のエントリ（symlink を含む）は `EEXIST` で失敗し、先を変えない
/// - 戻り値: fd の `fstat` で読んだ属性
#[cfg(target_os = "linux")]
pub fn create_owned_dir(
    parent: std::os::fd::BorrowedFd<'_>,
    name: &str,
    uid: u32,
    gid: u32,
    mode: u32,
) -> io::Result<DirMeta> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    crate::sys::mkdir_child(parent, name)?;
    let dir = crate::sys::open_child_dir_readable(parent, name)?;
    // mode を先に狭め、所有を移す前に他者が入れる窓を作らない。
    dir.set_permissions(std::fs::Permissions::from_mode(mode))?;
    std::os::unix::fs::fchown(&dir, Some(uid), Some(gid))?;
    let meta = dir.metadata()?;
    Ok(DirMeta {
        is_dir: meta.is_dir(),
        uid: meta.uid(),
        gid: meta.gid(),
        mode: meta.mode() & 0o7777,
    })
}

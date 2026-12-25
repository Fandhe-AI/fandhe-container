//! named volume の管理ルートの解決と用意（CRI-7・PLUG-1・SEC-5・TASK-4 追補・#4950）。Linux 限定。
//!
//! 管理ルートは利用者ごとに 1 つで、既定は `$XDG_DATA_HOME/fandhe-container/volumes`、無ければ `~/.local/share` の下。
//!
//! - 信頼境界: ルートとその祖先は `trusted_dir` の検査（状態ルートと同じ水準）を通し、足りない分は 0700 で作る
//! - 実装状況（REPAIR-3）: ルートの用意だけ。`VolumeProvider` の実装は未実装（#4950）
//! - 制約: ファイル操作自体は止められない（呼び出し側が期限を付ける。REPAIR-5）

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use crate::plugin_discovery::{PluginDirKind, default_search_dirs};
use crate::state_store::sync_dir;
use crate::traits::{ErrorCode, TraitError};
use crate::trusted_dir::{TrustedDirs, private_dir_builder};

const VOLUME_DIRS: TrustedDirs = TrustedDirs {
    root: "volume root",
    dir: "volume directory",
    entry: "volume store entry",
};

fn err(code: ErrorCode, msg: &'static str) -> TraitError {
    TraitError::new(code, msg)
}

fn internal(msg: &'static str) -> TraitError {
    err(ErrorCode::Internal, msg)
}

/// ボリュームの管理ルートのパス（まだ作っていない・検査していない）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeRoot(PathBuf);

impl VolumeRoot {
    /// 明示したパスから作る。絶対パスでないもの・`..` を含むものは `InvalidArgument`。
    pub fn from_path(path: &Path) -> Result<Self, TraitError> {
        if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
            return Err(err(
                ErrorCode::InvalidArgument,
                "volume root must be an absolute path without parent directory components",
            ));
        }
        Ok(Self(path.components().collect()))
    }

    /// 利用者ごとの既定（`XDG_DATA_HOME`、無ければ `HOME`）を解決する。どちらも絶対パスでなければ
    /// `FailedPrecondition`（ほかの場所へは落とさない）、`..` を含めば `InvalidArgument`。
    /// 基点の規則は plugin の探索先と共有する。
    pub fn resolve_default() -> Result<Self, TraitError> {
        Self::from_plugin_dirs(&default_search_dirs())
    }

    /// 利用者の plugin 置き場（`<基点>/fandhe-container/plugins`）の隣を管理ルートにする。
    fn from_plugin_dirs(
        dirs: &[crate::plugin_discovery::PluginSearchDir],
    ) -> Result<Self, TraitError> {
        let app_dir = dirs
            .iter()
            .find(|d| d.kind() == PluginDirKind::User)
            .and_then(|d| d.path().parent())
            .ok_or_else(|| {
                err(
                    ErrorCode::FailedPrecondition,
                    "volume root cannot be resolved; set XDG_DATA_HOME or HOME to an absolute path",
                )
            })?;
        Self::from_path(&app_dir.join("volumes"))
    }

    /// 管理ルートのパス。
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// ルートを用意して検査し、正規パスを返す。無ければ、足りない親ごと 0700 で作る。
    ///
    /// - エラー: ルートか祖先が信頼できなければ `PermissionDenied`（`trusted_dir`）。祖先は何かを作る前に検査し、
    ///   断るときは何も残さない。既にある祖先のモードは直さない（umask 002 で作られた group 書き込み可の
    ///   `~/.local` なども拒む）
    pub fn prepare(&self) -> Result<PathBuf, TraitError> {
        create_missing_parents(&self.0)?;
        match private_dir_builder().create(&self.0) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => {
                return Err(internal("failed to create the volume root"));
            }
            _ => {}
        }
        let root = VOLUME_DIRS.resolve_root(&self.0)?;
        // 既にあっても同期する（作った側が同期の前に止まった場合を補う）。
        if let Some(parent) = root.parent() {
            sync(parent)?;
        }
        Ok(root)
    }
}

/// `path` の足りない祖先を上から 0700 で作り、1 段ごとに永続化する。作る前に、実在する祖先をすべて検査する。
fn create_missing_parents(path: &Path) -> Result<(), TraitError> {
    let mut missing = Vec::new();
    for dir in path.ancestors().skip(1) {
        // symlink は辿る（`~/.local` が symlink の構成もある）。検査と作成は解決した後のパスで行う。
        let mut base = match fs::canonicalize(dir) {
            Ok(base) => base,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                missing.extend(dir.file_name());
                continue;
            }
            Err(_) => return Err(internal("failed to resolve a parent of the volume root")),
        };
        // `verify_ancestors` は渡したパス自身を見ないので、`base` も見るよう 1 段足す。
        VOLUME_DIRS.verify_ancestors(&base.join("_"))?;
        for name in missing.into_iter().rev() {
            let next = base.join(name);
            match private_dir_builder().create(&next) {
                // 同時に走る別のプロセスが先に作った場合も含む。信頼できるかは後の検査が見る。
                Err(e) if e.kind() != ErrorKind::AlreadyExists => {
                    return Err(internal("failed to create a parent of the volume root"));
                }
                _ => sync(&base)?,
            }
            base = next;
        }
        return Ok(());
    }
    Ok(())
}

fn sync(dir: &Path) -> Result<(), TraitError> {
    sync_dir(dir).map_err(|_| internal("failed to sync a volume store directory"))
}

#[cfg(test)]
mod tests;

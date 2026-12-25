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

use crate::observability::{OpName, OpRecorder};
use crate::plugin_discovery::{PluginDirKind, default_search_dirs};
use crate::state_store::sync_dir;
use crate::traits::{ErrorCode, TraitError};
use crate::trusted_dir::{TrustedDirs, private_dir_builder};

const VOLUME_DIRS: TrustedDirs = TrustedDirs {
    root: "volume root",
    dir: "volume directory",
    entry: "volume store entry",
};

const PREPARE_OP: &str = "volume_root_prepare";

/// この層が [`OpRecorder`] に記録する操作名の全部（REPAIR-4）。呼び出し 1 回ごとに結果と所要時間を記録する。
pub const VOLUME_OP_NAMES: &[&str] = &[PREPARE_OP];

/// `f` の結果と所要時間を記録する。記録の失敗（種類数の上限など）は結果を変えない。
fn record<T>(
    recorder: &OpRecorder,
    op: &'static str,
    f: impl FnOnce() -> Result<T, TraitError>,
) -> Result<T, TraitError> {
    match OpName::new(op) {
        Ok(name) => recorder.record_op(&name, f),
        Err(_) => f(),
    }
}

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
    /// - エラー: ルートか祖先が信頼できなければ `PermissionDenied`（`trusted_dir`）。実在する祖先は何かを作る前に
    ///   検査し、断るときは何も残さない。既にある祖先のモードは直さない（umask 002 で作られた group 書き込み可の
    ///   `~/.local` なども拒む）
    /// - 記録: 結果と所要時間を `recorder` へ `volume_root_prepare` として残す（REPAIR-4）
    pub fn prepare(&self, recorder: &OpRecorder) -> Result<PathBuf, TraitError> {
        record(recorder, PREPARE_OP, || self.prepare_unrecorded())
    }

    fn prepare_unrecorded(&self) -> Result<PathBuf, TraitError> {
        let (Some(parent), Some(name)) = (self.0.parent(), self.0.file_name()) else {
            return Err(err(
                ErrorCode::InvalidArgument,
                "volume root must have a parent directory",
            ));
        };
        let parent = prepare_parent(parent)?;
        let root = parent.join(name);
        create_dir(&root)?;
        let root = VOLUME_DIRS.resolve_root(&root)?;
        // 既にあっても同期する（作った側が同期の前に止まった場合を補う）。
        sync(&parent)?;
        Ok(root)
    }
}

/// `dir` を足りない分だけ上から作り、symlink を解決したパスを返す。作る前に、実在する祖先をすべて検査する。
fn prepare_parent(dir: &Path) -> Result<PathBuf, TraitError> {
    let mut missing = Vec::new();
    for existing in dir.ancestors() {
        // symlink は辿る（`~/.local` が symlink の構成もある）。検査と作成は解決した後のパスで行う。
        let mut base = match fs::canonicalize(existing) {
            Ok(base) => base,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                missing.extend(existing.file_name());
                continue;
            }
            Err(_) => return Err(internal("failed to resolve a parent of the volume root")),
        };
        verify_parent(&base)?;
        for name in missing.into_iter().rev() {
            let next = base.join(name);
            create_dir(&next)?;
            sync(&base)?;
            // sticky の祖先（`/tmp` 等）では他ユーザーが先に作れるので、配下へ進む前に毎回検査する。
            verify_parent(&next)?;
            base = next;
        }
        return Ok(base);
    }
    Err(internal("failed to resolve a parent of the volume root"))
}

/// 0700 で 1 段作る。既にあれば何もしない（信頼できるかは呼び出し元が検査する）。
fn create_dir(path: &Path) -> Result<(), TraitError> {
    match private_dir_builder().create(path) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => {
            Err(internal("failed to create a volume store directory"))
        }
        _ => Ok(()),
    }
}

/// `dir` とその祖先を、symlink でないディレクトリで第三者がすり替えられないものに限る。
fn verify_parent(dir: &Path) -> Result<(), TraitError> {
    let meta = fs::symlink_metadata(dir)
        .map_err(|_| internal("failed to inspect a parent of the volume root"))?;
    if !meta.is_dir() {
        return Err(err(
            ErrorCode::PermissionDenied,
            "parent of the volume root must be a directory and not a symlink",
        ));
    }
    // `verify_ancestors` は渡したパス自身を見ないので、`dir` も見るよう 1 段足す。
    VOLUME_DIRS.verify_ancestors(&dir.join("_"))
}

fn sync(dir: &Path) -> Result<(), TraitError> {
    sync_dir(dir).map_err(|_| internal("failed to sync a volume store directory"))
}

#[cfg(test)]
mod tests;

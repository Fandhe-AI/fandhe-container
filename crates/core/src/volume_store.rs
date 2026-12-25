//! ディレクトリで管理する named volume の `VolumeProvider` 既定実装（CRI-7・PLUG-1・SEC-5・TASK-4 追補・MS-12・#4950）。Linux 限定。
//!
//! 配置（管理用の名前は `@` で始める。`VolumeName` の文字集合に `@` は無い）:
//!
//! - `<ルート>/`（0700）: 既定は `$XDG_DATA_HOME/fandhe-container/volumes`、無ければ `~/.local/share` の下
//! - `<ルート>/@lock`: ストア全体で 1 本の排他ロック。`<ルート>/@new`: 作成の途中（公開は rename）
//! - `<ルート>/<名前>/`（0700）: `_data/`（0755。コンテナへ見せる実体）と `_attachments/`（0700。attach の記録）
//!
//! - 信頼境界: コンテナへ渡すのは `_data/` だけ。その所有者・モードはコンテナが変えうるので種別しか検査しない。
//!   ルートとその祖先は開くときに、`<名前>/` は attach・inspect・`data_path` のたびに `trusted_dir` の検査
//!   （状態ルートと同じ水準）を通す。detach は 0700 のルートの下の記録の名前だけを見る
//! - 実装状況（REPAIR-3）: `up` からは未接続（#4950）。`remove` とホストのパスの attach（`VolumeSource::Bind`）は `Unimplemented`
//! - 制約: 期限があるのはロックの待ちだけで、ファイル操作自体は止められない（呼び出し側が期限を付ける。REPAIR-5）。
//!   容量の上限は無い。大文字小文字を区別しない FS では、表記だけ違う名前を同時に持てない（作成は `AlreadyExists`、
//!   ほかの操作は `NotFound`。別の名前の実体は返さない。IO-5）

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _, fchown};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::flock_release::ExplicitUnlockFile;
use crate::observability::{OpName, OpRecorder};
use crate::plugin_discovery::{PluginDirKind, default_search_dirs};
use crate::state_store::{lock_file_until, open_nowait, sync_dir};
use crate::traits::{
    ContainerId, ErrorCode, StateStore, TraitError, VolumeAttachRequest, VolumeAttachment,
    VolumeCreateRequest, VolumeDetachRequest, VolumeDetachResponse, VolumeInfo,
    VolumeInspectRequest, VolumeName, VolumeProvider, VolumeRemoveRequest, VolumeRemoveResponse,
    VolumeSource,
};
use crate::trusted_dir::{TrustedDirs, private_dir_builder};

mod attachments;

/// ストアのロックを待つ上限時間（REPAIR-5）。
pub const VOLUME_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

const LOCK_FILE: &str = "@lock";
const STAGING_DIR: &str = "@new";
const DATA_DIR: &str = "_data";
const ATTACHMENTS_DIR: &str = "_attachments";

/// `_data/` のモード。コンテナ内の root 以外の利用者も読めるようにする（ホストからは親の 0700 で閉じる）。
const DATA_DIR_MODE: u32 = 0o755;

const VOLUME_DIRS: TrustedDirs = TrustedDirs {
    root: "volume root",
    dir: "volume directory",
    entry: "volume store entry",
};

const PREPARE_OP: &str = "volume_root_prepare";
const CREATE_OP: &str = "volume_create";
const INSPECT_OP: &str = "volume_inspect";
const ATTACH_OP: &str = "volume_attach";
const DETACH_OP: &str = "volume_detach";
const DETACH_CONTAINER_OP: &str = "volume_detach_container";

/// この層が [`OpRecorder`] に記録する操作名の全部（REPAIR-4）。呼び出し 1 回ごとに結果と所要時間を記録する。
pub const VOLUME_OP_NAMES: &[&str] = &[
    PREPARE_OP,
    CREATE_OP,
    INSPECT_OP,
    ATTACH_OP,
    DETACH_OP,
    DETACH_CONTAINER_OP,
];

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

/// ディレクトリで管理する [`VolumeProvider`] の既定実装。
#[derive(Debug)]
pub struct FileVolumeStore {
    /// 検査済みの正規パス。
    root: PathBuf,
    recorder: Arc<OpRecorder>,
    /// attach の記録の鍵にする状態ルート（コンテナ ID が一意な範囲）。
    state_root: PathBuf,
}

impl FileVolumeStore {
    /// 管理ルートを用意して開く（[`VolumeRoot::prepare`]）。操作の結果と所要時間は `recorder` へ残す（REPAIR-4）。
    ///
    /// - 前提: `state` は attach するコンテナの状態を持つストア。状態ルートを示せなければ `FailedPrecondition`
    pub fn open(
        root: &VolumeRoot,
        state: &dyn StateStore,
        recorder: Arc<OpRecorder>,
    ) -> Result<Self, TraitError> {
        let state_root = state.host_state_root().ok_or_else(|| {
            err(
                ErrorCode::FailedPrecondition,
                "volume store requires a state store with a host state root",
            )
        })?;
        Ok(Self {
            root: root.prepare(&recorder)?,
            recorder,
            state_root: state_root.to_path_buf(),
        })
    }

    /// コンテナへ bind する実体（`_data/`）のパス。無いボリュームは `NotFound`。
    /// 返した後に消されないよう、使う側は attach が成功してから呼ぶ。
    pub fn data_path(&self, name: &VolumeName) -> Result<PathBuf, TraitError> {
        Ok(self.volume_dir(name)?.join(DATA_DIR))
    }

    /// `id` の attach をすべて外し、外した数を返す。マウント先を知らなくてよい（定義が変わった後の片付け用）。
    ///
    /// - 前提: コンテナの記録が消えた後（か、同じ ID のコンテナが無いと確かめた後）に呼ぶ。生きているコンテナの
    ///   記録を外すと、使用中のボリュームを `remove` が消せてしまう
    pub fn detach_container(&self, id: &ContainerId) -> Result<usize, TraitError> {
        record(&self.recorder, DETACH_CONTAINER_OP, || {
            let _lock = self.lock()?;
            let prefix = attachments::container_prefix(&self.state_root, id);
            let mut removed = 0;
            for dir in attachments::dirs(&self.root)? {
                removed += attachments::remove_prefixed(&dir, &prefix)?;
            }
            Ok(removed)
        })
    }

    /// `<名前>/` を開くたびに検査し、そのパスを返す。
    fn volume_dir(&self, name: &VolumeName) -> Result<PathBuf, TraitError> {
        let dir = self.root.join(name.as_str());
        match fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() => VOLUME_DIRS.verify_dir(&m, &dir)?,
            Ok(_) => {
                return Err(err(
                    ErrorCode::PermissionDenied,
                    "volume entry is not a directory",
                ));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(err(ErrorCode::NotFound, "volume not found"));
            }
            Err(_) => return Err(internal("failed to inspect the volume directory")),
        }
        if !is_listed(&self.root, name.as_str())? {
            return Err(err(ErrorCode::NotFound, "volume not found"));
        }
        if !fs::symlink_metadata(dir.join(DATA_DIR)).is_ok_and(|m| m.is_dir()) {
            return Err(internal(
                "volume data directory is missing or not a directory",
            ));
        }
        Ok(dir)
    }

    fn lock(&self) -> Result<ExplicitUnlockFile, TraitError> {
        self.lock_until(Instant::now() + VOLUME_LOCK_TIMEOUT)
    }

    /// ストア全体の排他ロックを期限つきで取る。スレッド間でも効く（ロックは開いたファイルごとに付く）。
    fn lock_until(&self, deadline: Instant) -> Result<ExplicitUnlockFile, TraitError> {
        let mut opts = OpenOptions::new();
        opts.create(true).truncate(false).write(true).mode(0o600);
        // symlink は `O_NOFOLLOW` で開けない。
        let file = open_nowait(&self.root.join(LOCK_FILE), &mut opts)
            .map_err(|_| internal("failed to open the volume lock file"))?;
        if !file.metadata().is_ok_and(|m| m.is_file()) {
            return Err(internal("volume lock file is not a regular file"));
        }
        lock_file_until(&file, deadline).map_err(|e| match e.code() {
            ErrorCode::Timeout => err(
                ErrorCode::Timeout,
                "timed out waiting for the volume store lock",
            ),
            _ => internal("failed to lock the volume store"),
        })?;
        Ok(ExplicitUnlockFile::new(file))
    }

    /// `@new/` に中身をそろえて永続化する。前提: ロックを保持している（＝残っている `@new/` は前回の残骸）。
    fn prepare_staging(&self) -> Result<PathBuf, TraitError> {
        let staging = self.root.join(STAGING_DIR);
        // 作成の途中では中身が空なので、空のディレクトリだけを消す（再帰削除はしない）。
        for dir in [
            staging.join(DATA_DIR),
            staging.join(ATTACHMENTS_DIR),
            staging.clone(),
        ] {
            match fs::remove_dir(&dir) {
                Err(e) if e.kind() != ErrorKind::NotFound => {
                    return Err(internal(
                        "failed to clear the unfinished volume directory @new; remove it manually",
                    ));
                }
                _ => {}
            }
        }
        let data = staging.join(DATA_DIR);
        for dir in [&staging, &staging.join(ATTACHMENTS_DIR), &data] {
            private_dir_builder()
                .create(dir)
                .map_err(|_| internal("failed to create a volume directory"))?;
        }
        // umask と親の setgid に左右されないよう、開いた fd に対してグループとモードを付ける。
        open_nowait(&data, OpenOptions::new().read(true))
            .and_then(|d: File| {
                fchown(&d, None, Some(crate::sys::effective_gid()))?;
                d.set_permissions(fs::Permissions::from_mode(DATA_DIR_MODE))?;
                d.sync_all()
            })
            .map_err(|_| internal("failed to set up the volume data directory"))?;
        sync(&staging.join(ATTACHMENTS_DIR))?;
        sync(&staging)?;
        Ok(staging)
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

/// `dir` に `name` が、この表記のとおりにあるか。大文字小文字を区別しない FS では、表記が違っても開けてしまう（IO-5）。
fn is_listed(dir: &Path, name: &str) -> Result<bool, TraitError> {
    let failed = |_| internal("failed to list the volumes");
    for entry in fs::read_dir(dir).map_err(failed)? {
        if entry.map_err(failed)?.file_name() == name {
            return Ok(true);
        }
    }
    Ok(false)
}

fn sync(dir: &Path) -> Result<(), TraitError> {
    sync_dir(dir).map_err(|_| internal("failed to sync a volume store directory"))
}

impl VolumeProvider for FileVolumeStore {
    /// 公開（rename）の後の同期に失敗すると `Internal` だが、ボリュームはできている（再試行は `AlreadyExists`）。
    fn create(&self, req: &VolumeCreateRequest) -> Result<VolumeInfo, TraitError> {
        record(&self.recorder, CREATE_OP, || {
            let _lock = self.lock()?;
            let dir = self.root.join(req.name().as_str());
            match fs::symlink_metadata(&dir) {
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(_) => return Err(internal("failed to inspect the volume directory")),
                // 種別や権限がおかしい場合も「ある」と答え、上書きしない（使う側の検査が断る）。
                // 前の作成が同期の前に止まっていても、「ある」と答える前に永続化する。
                Ok(_) => {
                    sync(&self.root)?;
                    return Err(err(ErrorCode::AlreadyExists, "volume already exists"));
                }
            }
            let staging = self.prepare_staging()?;
            fs::rename(&staging, &dir).map_err(|_| internal("failed to publish the volume"))?;
            sync(&self.root)?;
            Ok(VolumeInfo::new(req.name().clone()))
        })
    }

    fn remove(&self, _req: &VolumeRemoveRequest) -> Result<VolumeRemoveResponse, TraitError> {
        Err(err(
            ErrorCode::Unimplemented,
            "volume remove is not implemented",
        ))
    }

    fn inspect(&self, req: &VolumeInspectRequest) -> Result<VolumeInfo, TraitError> {
        record(&self.recorder, INSPECT_OP, || {
            // 検査の途中で `remove` が名前を外すと「壊れている」に見えるため、照会もロックを取る。
            let _lock = self.lock()?;
            self.volume_dir(req.name())?;
            Ok(VolumeInfo::new(req.name().clone()))
        })
    }

    /// `VolumeSource::Bind` は記録を置く場所が無いので `Unimplemented`（ホストのパスは使用中の判定の対象でもない）。
    fn attach(&self, req: &VolumeAttachRequest) -> Result<VolumeAttachment, TraitError> {
        record(&self.recorder, ATTACH_OP, || {
            let VolumeSource::Named(name) = req.source() else {
                return Err(err(
                    ErrorCode::Unimplemented,
                    "attaching a host path is not supported by the volume store",
                ));
            };
            let (id, destination) = (req.container_id(), req.destination());
            let _lock = self.lock()?;
            let records = self.volume_dir(name)?.join(ATTACHMENTS_DIR);
            match fs::symlink_metadata(&records) {
                Ok(m) if m.is_dir() => VOLUME_DIRS.verify_dir(&m, &records)?,
                _ => {
                    return Err(internal(
                        "volume attachment directory is missing or not a directory",
                    ));
                }
            }
            let record = attachments::file_name(&self.state_root, id, destination);
            if attachments::find(&self.root, &record)?.is_some() {
                return Err(err(
                    ErrorCode::AlreadyExists,
                    "destination is already attached",
                ));
            }
            attachments::write(&records, &self.state_root, req)?;
            Ok(VolumeAttachment::new(
                id.clone(),
                destination.clone(),
                req.access_mode(),
            ))
        })
    }

    /// 前提: コンテナの記録が消えた後に呼ぶ（[`FileVolumeStore::detach_container`] と同じ）。
    fn detach(&self, req: &VolumeDetachRequest) -> Result<VolumeDetachResponse, TraitError> {
        record(&self.recorder, DETACH_OP, || {
            let _lock = self.lock()?;
            let record =
                attachments::file_name(&self.state_root, req.container_id(), req.destination());
            let path = attachments::find(&self.root, &record)?
                .ok_or_else(|| err(ErrorCode::NotFound, "attachment not found"))?;
            attachments::remove(&path)?;
            path.parent().map_or(Ok(()), sync)?;
            Ok(VolumeDetachResponse::new())
        })
    }
}

#[cfg(test)]
mod tests;

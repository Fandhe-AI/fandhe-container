//! ディレクトリで管理する named volume の `VolumeProvider` 既定実装（CRI-7・PLUG-1・SEC-5・TASK-4 追補・MS-12・#4950）。Linux 限定。
//!
//! 配置（管理用の名前は `@` で始める。`VolumeName` の文字集合に `@` は無い）:
//!
//! - `<ルート>/`（0700）: 既定は `$XDG_DATA_HOME/fandhe-container/volumes`、無ければ `~/.local/share` の下
//! - `<ルート>/@lock`: ストア全体で 1 本の排他ロック。`<ルート>/@new`: 作成の途中（公開は rename）。
//!   `<ルート>/@trash-<番号>`: 削除の途中（名前から外した後。消している間と、外した `remove` が終わるまでは、
//!   そのディレクトリの `flock` を持つ）
//! - `<ルート>/<名前>/`（0700）: `_data/`（0755。コンテナへ見せる実体）と `_attachments/`（0700。attach の記録）
//!
//! - 信頼境界: コンテナへ渡すのは `_data/` だけ。その所有者・モードはコンテナが変えうるので種別しか検査しない。
//!   ルートとその祖先は開くときに、`<名前>/` は attach・remove・inspect・`data_path` のたびに `trusted_dir` の検査
//!   （状態ルートと同じ水準）を通す。detach は 0700 のルートの下の記録の名前だけを見る
//! - 実装状況（REPAIR-3）: ホストのパスの attach（`VolumeSource::Bind`）は `Unimplemented`
//! - 制約: 期限があるのはロックの待ちと中身の削除で、ほかのファイル操作は止められない（呼び出し側が期限を付ける。REPAIR-5）。
//!   容量の上限は無い。大文字小文字を区別しない FS では、表記だけ違う名前を同時に持てない（作成は `AlreadyExists`、
//!   ほかの操作は `NotFound`。別の名前の実体は返さない。IO-5）。
//!   深さ 256 を超える木は `remove` が消し切れず `@trash-<番号>` に残る（浅くすれば次の `remove` が消す）

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::os::fd::AsFd as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _, fchown};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::flock_release::ExplicitUnlockFile;
use crate::observability::{OpName, OpRecorder};
use crate::oci_runtime::{ImageRootfsPrivilege, remove_bundle_relative_tree_until};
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
mod host_id;
mod store_id;

use attachments::{Current, Owner};

/// ストアのロックを待つ上限時間（REPAIR-5）。
pub const VOLUME_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// 1 回の `remove` で中身の削除に使う上限時間（REPAIR-5）。残りは次の `remove`（どの名前でもよい）が続きから消す。
pub const VOLUME_REMOVE_TIMEOUT: Duration = Duration::from_secs(120);

const LOCK_FILE: &str = "@lock";
const STAGING_DIR: &str = "@new";
const TRASH_PREFIX: &str = "@trash-";
const DATA_DIR: &str = "_data";
const ATTACHMENTS_DIR: &str = "_attachments";

/// `_data/` のモード。コンテナ内の root 以外の利用者も読めるようにする（ホストからは親の 0700 で閉じる）。
const DATA_DIR_MODE: u32 = 0o755;

const VOLUME_DIRS: TrustedDirs = TrustedDirs {
    root: "volume root",
    dir: "volume directory",
    entry: "volume store entry",
};

/// 別のホストで付けた記録か、確かめられない記録を外さずに断るエラー（SEC-1・#5966）。`dir` は記録の置き場。
fn other_host(dir: &Path) -> TraitError {
    let volume = dir.parent().and_then(Path::file_name);
    let volume = volume.and_then(|n| VolumeName::new(n.to_str()?).ok());
    let volume = volume.as_ref().map_or("a volume", VolumeName::as_str);
    let message = format!(
        "attachments of {volume} were recorded on another host or cannot be verified; see docs/setup/volume-attachment-recovery.md"
    );
    TraitError::new(ErrorCode::FailedPrecondition, message)
}

/// [`FileVolumeStore::attached_containers`] が持つ ID の数の上限（記録の数だけメモリを使わない。SEC-1）。
pub const MAX_ATTACHED_CONTAINERS: usize = 1024;

const PREPARE_OP: &str = "volume_root_prepare";
const CREATE_OP: &str = "volume_create";
const INSPECT_OP: &str = "volume_inspect";
const ATTACH_OP: &str = "volume_attach";
const DETACH_OP: &str = "volume_detach";
const DETACH_CONTAINER_OP: &str = "volume_detach_container";
const LIST_CONTAINERS_OP: &str = "volume_list_containers";
const REMOVE_OP: &str = "volume_remove";
const SWEEP_OP: &str = "volume_trash_sweep";

/// この層が [`OpRecorder`] に記録する操作名の全部（REPAIR-4）。呼び出し 1 回ごとに結果と所要時間を記録する
/// （`volume_trash_sweep` は、消し残し 1 つごと）。
pub const VOLUME_OP_NAMES: &[&str] = &[
    PREPARE_OP,
    CREATE_OP,
    INSPECT_OP,
    ATTACH_OP,
    DETACH_OP,
    DETACH_CONTAINER_OP,
    LIST_CONTAINERS_OP,
    REMOVE_OP,
    SWEEP_OP,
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
    /// 今のホストの値（[`host_id`]）。取れなければ `None`。
    host_id: Option<String>,
    /// ボリュームの中身を消す権限。
    privilege: ImageRootfsPrivilege,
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
            host_id: host_id::read(),
            privilege: ImageRootfsPrivilege::HostEffectiveIds,
        })
    }

    /// 中身を消す権限を指定する。コンテナの root 以外が書いた（subuid 所有の）中身を消すには `SubordinateIds` が要り、
    /// その場合の `remove` は単一スレッドのプロセスから呼ぶ（userns の子を fork するため。違えば何も変えずに
    /// `FailedPrecondition`）。
    pub fn with_removal_privilege(mut self, privilege: ImageRootfsPrivilege) -> Self {
        self.privilege = privilege;
        self
    }

    /// コンテナへ bind する実体（`_data/`）のパス。無いボリュームは `NotFound`。
    /// 返した後に消されないよう、使う側は attach が成功してから呼ぶ。
    pub fn data_path(&self, name: &VolumeName) -> Result<PathBuf, TraitError> {
        Ok(self.volume_dir(name)?.join(DATA_DIR))
    }

    /// `id` の attach をすべて外す（無ければ何もしない）。マウント先を知らなくてよい（定義が変わった後の片付け用）。
    ///
    /// - 前提: コンテナの記録が消えた後（か、同じ ID のコンテナが無いと確かめた後）に呼ぶ。生きているコンテナの
    ///   記録を外すと、使用中のボリュームを `remove` が消せてしまう
    /// - エラー: 別のホストで付けた記録か、確かめられない記録が 1 件でもあれば、何も外さずに `FailedPrecondition`
    ///   （ホームを共有する別のホストで使用中かもしれない。SEC-1・#5966。判定は `attachments::Current::allows`）
    pub fn detach_container(&self, id: &ContainerId) -> Result<VolumeDetachResponse, TraitError> {
        self.detach_accepted(id, other_host, |current, owner| current.allows(owner))
    }

    /// [`Self::detach_container`] と同じだが、今の状態ルートで付けたと確かめられない記録が 1 件でもあれば、何も外さずに
    /// `FailedPrecondition`（ホームを共有する別のホストで使用中かもしれない。SEC-1）。
    ///
    /// 記録の識別子を、状態ルートの `@store-id` と照合する。無ければ作らない（どの記録も確かめられない扱い）。
    pub fn detach_owned_container(
        &self,
        id: &ContainerId,
    ) -> Result<VolumeDetachResponse, TraitError> {
        let refused = |_: &Path| {
            let message = "volume attachments were not recorded by this state store";
            err(ErrorCode::FailedPrecondition, message)
        };
        self.detach_accepted(id, refused, |current, owner| current.owns(owner))
    }

    /// `id` の記録がすべて `accept` を満たすときだけ、全部外す。1 件でも満たさなければ何も外さず、`refused`（記録の置き場を渡す）で断る。
    fn detach_accepted(
        &self,
        id: &ContainerId,
        refused: impl Fn(&Path) -> TraitError,
        accept: impl Fn(&Current<'_>, Option<&Owner>) -> bool,
    ) -> Result<VolumeDetachResponse, TraitError> {
        record(&self.recorder, DETACH_CONTAINER_OP, || {
            let _lock = self.lock()?;
            let prefix = attachments::container_prefix(&self.state_root, id);
            let store_id = store_id::read(&self.state_root);
            let current = self.current(store_id.as_deref());
            let accept = |owner: Option<&Owner>| accept(&current, owner);
            let mut found = Vec::new();
            for dir in attachments::dirs(&self.root)? {
                let dir = dir?;
                if !attachments::collect_accepted(&dir, &prefix, accept, &mut found)? {
                    return Err(refused(&dir));
                }
            }
            attachments::remove_all(&found)?;
            Ok(VolumeDetachResponse::new())
        })
    }

    fn current<'a>(&'a self, store_id: Option<&'a str>) -> Current<'a> {
        Current {
            store_id,
            host_id: self.host_id.as_deref(),
        }
    }

    /// 開いている状態ルートのコンテナのうち、attach の記録を持つものの ID（読むだけ）。
    ///
    /// - 用途: 定義から消えたコンテナの記録を外す候補を見つける。コンテナがまだあるかは呼び出し側が確かめる
    /// - 中身とファイル名の合わない記録は返さない（「使用中」のまま残る）
    /// - [`MAX_ATTACHED_CONTAINERS`] 件を超えたら、途中までの結果を返さずに `ResourceExhausted`
    pub fn attached_containers(&self) -> Result<HashSet<ContainerId>, TraitError> {
        record(&self.recorder, LIST_CONTAINERS_OP, || {
            let _lock = self.lock()?;
            let mut found = HashSet::new();
            for dir in attachments::dirs(&self.root)? {
                attachments::collect_ids(&dir?, &self.state_root, &mut found)?;
            }
            Ok(found)
        })
    }

    /// `<名前>/` を検査し、そのパスを返す。中の `_data/` があることも確かめる。
    fn volume_dir(&self, name: &VolumeName) -> Result<PathBuf, TraitError> {
        let dir = self.entry_dir(name)?;
        if !fs::symlink_metadata(dir.join(DATA_DIR)).is_ok_and(|m| m.is_dir()) {
            return Err(internal(
                "volume data directory is missing or not a directory",
            ));
        }
        Ok(dir)
    }

    /// `<名前>/` を開くたびに検査し、そのパスを返す（中身は見ない）。
    fn entry_dir(&self, name: &VolumeName) -> Result<PathBuf, TraitError> {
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
        let not_cleared =
            || internal("failed to clear the unfinished volume directory @new; remove it manually");
        // `@new` が symlink だと配下のパスはルートの外を指すので、触れる前に断る（SEC-4）。
        match fs::symlink_metadata(&staging) {
            Ok(m) if m.is_dir() => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            _ => return Err(not_cleared()),
        }
        // 作成の途中では中身が空なので、空のディレクトリだけを消す（再帰削除はしない）。
        for dir in [
            staging.join(DATA_DIR),
            staging.join(ATTACHMENTS_DIR),
            staging.clone(),
        ] {
            match fs::remove_dir(&dir) {
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(not_cleared()),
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

    /// `dir` を `@trash-<番号>` へ移して名前から外す。前提: ストアのロックを保持している。
    fn move_to_trash(&self, dir: &Path) -> Result<Trash, TraitError> {
        // 名前を外す前に `flock` を取る。ほかの `remove` が、消している途中のものを残骸と見分ける。
        let trash = Trash::lock(dir)?
            .ok_or_else(|| internal("volume directory is locked by another process"))?;
        let mut number = 0u64;
        let path = loop {
            let path = self.root.join(format!("{TRASH_PREFIX}{number}"));
            match fs::symlink_metadata(&path) {
                Err(e) if e.kind() == ErrorKind::NotFound => break path,
                Err(_) => return Err(internal("failed to inspect the volume trash")),
                Ok(_) => number += 1,
            }
        };
        fs::rename(dir, &path).map_err(|_| internal("failed to unlink the volume"))?;
        sync(&self.root)?;
        Ok(Trash { path, ..trash })
    }

    /// 使用中でない（か force の）ボリュームを名前から外す。
    fn unlink(&self, req: &VolumeRemoveRequest) -> Result<Trash, TraitError> {
        let _lock = self.lock()?;
        let dir = self.entry_dir(req.name())?;
        if !req.force() && attachments::in_use(&dir.join(ATTACHMENTS_DIR)) {
            return Err(err(
                ErrorCode::FailedPrecondition,
                "volume is still attached",
            ));
        }
        self.move_to_trash(&dir)
    }

    /// 名前から外した木を消す。マウントを跨がず、固定した実体と違うものには触れない。
    fn delete_trash(&self, trash: &Trash, deadline: Instant) -> Result<(), TraitError> {
        let root = open_nowait(&self.root, OpenOptions::new().read(true))
            .map_err(|_| internal("failed to open the volume root"))?;
        let name = trash
            .path
            .file_name()
            .ok_or_else(|| internal("volume trash has no name"))?;
        remove_bundle_relative_tree_until(
            root.as_fd(),
            Path::new(name),
            trash.identity,
            &self.privilege,
            Some(deadline),
        )
        .map_err(|e| match e.code() {
            ErrorCode::Timeout => err(
                ErrorCode::Timeout,
                "volume was removed but deleting its data timed out",
            ),
            _ => internal("volume was removed but its data could not be deleted"),
        })?;
        sync(&self.root)
    }

    /// これまでの `remove` が消し残した木を片付ける。消せないものは残し、失敗は記録だけに出す。
    fn sweep_trash(&self, deadline: Instant) {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return;
        };
        for entry in entries.flatten() {
            if !entry
                .file_name()
                .as_encoded_bytes()
                .starts_with(TRASH_PREFIX.as_bytes())
            {
                continue;
            }
            if let Ok(Some(trash)) = Trash::lock(&entry.path()) {
                let _ = record(&self.recorder, SWEEP_OP, || {
                    self.delete_trash(&trash, deadline)
                });
            }
        }
    }
}

/// 削除の途中の木。値がある間は、そのディレクトリの `flock` を持つ。
struct Trash {
    path: PathBuf,
    /// 固定した実体の (dev, ino)。
    identity: (u64, u64),
    _lock: ExplicitUnlockFile,
}

impl Trash {
    /// `path` のディレクトリを開いて `flock` を待たずに取る。ほかが持っていれば `None`。
    fn lock(path: &Path) -> Result<Option<Self>, TraitError> {
        let failed = || internal("failed to open the volume directory");
        let file = open_nowait(path, OpenOptions::new().read(true)).map_err(|_| failed())?;
        let meta = file.metadata().map_err(|_| failed())?;
        if !meta.is_dir() {
            return Err(failed());
        }
        match file.try_lock() {
            Ok(()) => Ok(Some(Self {
                path: path.to_path_buf(),
                identity: (meta.dev(), meta.ino()),
                _lock: ExplicitUnlockFile::new(file),
            })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(_)) => Err(internal("failed to lock the volume directory")),
        }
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

    /// 名前から外した（rename の）後に中身を消し切れないと `Timeout` か `Internal` だが、ボリュームはもう無い
    /// （再試行は `NotFound`）。消し残しは、再試行を含む次の `remove` が、結果によらず片付ける。
    /// 同じ呼び出しの中では再試行しない。この呼び出しが名前から外した木の `flock` は、前の消し残しを片付け終わるまで
    /// 持つ。その間に走った別の `remove` は、その木を飛ばす。
    fn remove(&self, req: &VolumeRemoveRequest) -> Result<VolumeRemoveResponse, TraitError> {
        record(&self.recorder, REMOVE_OP, || {
            // 名前を外した後では戻せないので、fork できない呼び出しは先に断る。
            if matches!(self.privilege, ImageRootfsPrivilege::SubordinateIds(_))
                && !crate::sys::self_is_single_threaded()
            {
                return Err(err(
                    ErrorCode::FailedPrecondition,
                    "removing a volume with subordinate ids requires a single-threaded process",
                ));
            }
            // 中身の削除は長くかかりうるので、ストアのロックの外で行う。
            let unlinked = self.unlink(req);
            let deadline = Instant::now() + VOLUME_REMOVE_TIMEOUT;
            // `_trash` の `flock` を `sweep_trash` の後まで持ち、いま消し損ねた木を残骸として拾わせない。
            let (result, _trash) = match unlinked {
                Ok(trash) => (self.delete_trash(&trash, deadline), Some(trash)),
                Err(e) => (Err(e), None),
            };
            self.sweep_trash(deadline);
            result.map(|()| VolumeRemoveResponse::new())
        })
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
            // 識別子を用意できなくても attach は止めない（その記録は `detach_owned_container` が外さないだけ）。
            let store_id = store_id::ensure(&self.state_root);
            let current = self.current(store_id.as_deref());
            attachments::write(&records, &self.state_root, &current, req)?;
            Ok(VolumeAttachment::new(
                id.clone(),
                destination.clone(),
                req.access_mode(),
            ))
        })
    }

    /// 前提と、別のホストの記録を断る条件は [`FileVolumeStore::detach_container`] と同じ。
    fn detach(&self, req: &VolumeDetachRequest) -> Result<VolumeDetachResponse, TraitError> {
        record(&self.recorder, DETACH_OP, || {
            let _lock = self.lock()?;
            let record =
                attachments::file_name(&self.state_root, req.container_id(), req.destination());
            let path = attachments::find(&self.root, &record)?
                .ok_or_else(|| err(ErrorCode::NotFound, "attachment not found"))?;
            let store_id = store_id::read(&self.state_root);
            if !self
                .current(store_id.as_deref())
                .allows(attachments::read_owner(&path).as_ref())
            {
                return Err(path.parent().map_or_else(
                    || internal("failed to inspect a volume attachment record"),
                    other_host,
                ));
            }
            attachments::remove_all(&[path])?;
            Ok(VolumeDetachResponse::new())
        })
    }
}

#[cfg(test)]
mod tests;

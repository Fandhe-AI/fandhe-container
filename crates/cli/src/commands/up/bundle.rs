//! `up` が 1 サービスごとに用意する bundle（`config.json` と `env/`）の作成（STACK-8・OCI-4・SEC-1・TASK-155・#4638）。
//!
//! # 役割と呼び出し元
//! CLI の `create` は `--bundle` が必須で、`<bundle>/config.json` を core が検証する。TOML には `image` しか無いため、
//! launcher（`launcher::ProductionServiceLauncher`）が `<状態ルート>/.stack/bundles/<コンテナ ID>/` に
//! `config.json` を組んで置き、`create` に rootfs を用意させる（既定は共有の層、`up --unpack` なら `rootfs/` への複製。
//! 前例は CRI の `<状態ルート>/.cri/bundles`）。`env_files` の内容の複製（`env/<n>.env`）もここに置く。
//!
//! # 安全性
//! - ディレクトリ操作は oci の `ExtractRoot`（fd 起点・`RESOLVE_NO_SYMLINKS`）だけで行う。パスで開き直さず、symlink を辿らない。
//!   作るディレクトリは 0700、ファイルは 0600（排他作成）。
//! - `config.json` は `json_escape` で手組みし、**書く前に** core の `parse_config_bytes` で検証する（不合格は書かず
//!   `INTERNAL`。手組みの誤りを core の検証に頼って fail-closed にする）。namespaces は pid・mount・uts・ipc・user の既定集合
//!   だけで、network は書かない（ネットワークは `--network` で決まる）。
//! - 既存の扱い: 残った `rootfs/` は見ず、消しもしない。記録の無い公開済みの木は、続く `create --unpack` の中で core が
//!   孤児と確かめたときだけ回収し、確かめられなければ `ALREADY_EXISTS` で断る（条件は `docs/design/image-rootfs-lifetime.md`
//!   の決定 A）。共有の `create` は回収せず、`rootfs/` か層が残っていれば `ALREADY_EXISTS` で断る。ただし別の ID の記録が指す bundle は、`up` が副作用の前に断る（[`check_not_shared`]）。
//!   `config.json` と `env/` は作り直す（`delete` は bundle ディレクトリを消さないため、前回の後は `config.json` が残っている）。
//! - `env/`（資格情報を含みうる）の寿命は `create` の終わりまで。[`EnvDirGuard`] が消し、`up` が SIGKILL されて残った分は
//!   `delete`（[`remove_env_after_delete`]）か `down`（[`EnvDirGuard::remove`]）が消す。

use std::io::Write as _;
use std::num::NonZeroU32;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use fandhe_container_core::oci_runtime::{
    BUNDLE_OVERLAY_DIR, BundleWriteLock, lock_bundle_for_write, parse_config_bytes,
};
use fandhe_container_core::state_store::{FileStateStore, StateRoot};
use fandhe_container_core::traits::{ErrorCode, ListStateRequest, MAX_PAGE_SIZE, StateStore};
use fandhe_container_oci::error::OciErrorCode;
use fandhe_container_oci::layer::extract::ExtractRoot;
use fandhe_container_stack::cli::up::ProjectName;

use super::super::list_logs::MAX_LIST_PAGES;
use super::super::stop_delete::warn_up_env_removal;
use super::prepare::{Prepared, env_file_name};
use super::run::{PREPARE_TIMEOUT, display_name, name_pair};
use crate::error::CliError;
use crate::json::json_escape;

/// bundle 置き場（状態ルート直下）の隠しディレクトリ名。
const STACK_DIR: &str = ".stack";
/// その下の bundle 群のディレクトリ名。
const BUNDLES_DIR: &str = "bundles";
/// `env_files` の複製を置くディレクトリ名。
pub(super) const ENV_DIR: &str = "env";
/// `config.json` の ociVersion（core が受ける版。他の cli 試験の bundle と同じ）。
const OCI_VERSION: &str = "1.2.0";

/// 用意した bundle のパス。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BundlePaths {
    /// `--bundle` に渡すディレクトリ。
    pub(super) bundle: PathBuf,
    /// `env/` の絶対パス（子の `--env-file` の基準）。
    pub(super) env_dir: PathBuf,
}

fn oci_failure(e: &fandhe_container_oci::error::OciError) -> CliError {
    let code = match e.code() {
        OciErrorCode::AlreadyExists => ErrorCode::AlreadyExists,
        OciErrorCode::NotFound => ErrorCode::NotFound,
        OciErrorCode::Unimplemented => ErrorCode::Unimplemented,
        OciErrorCode::FailedPrecondition => ErrorCode::FailedPrecondition,
        OciErrorCode::PermissionDenied => ErrorCode::PermissionDenied,
        _ => ErrorCode::Internal,
    };
    CliError::new(code, "failed to prepare the service bundle")
}

/// `config.json` の本文を手組みする（キーの並びは固定）。
pub(super) fn config_json(p: &Prepared) -> String {
    let list = |items: &[String]| {
        items
            .iter()
            .map(|s| format!("\"{}\"", json_escape(s)))
            .collect::<Vec<_>>()
            .join(",")
    };
    let mounts = p
        .volumes
        .iter()
        .map(|v| {
            let access = if v.read_only { "ro" } else { "rw" };
            format!(
                "{{\"destination\":\"{}\",\"type\":\"bind\",\"source\":\"{}\",\"options\":[\"bind\",\"{access}\"]}}",
                json_escape(v.destination.as_str()),
                json_escape(&v.source),
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        concat!(
            "{{\"ociVersion\":\"{ver}\",\"root\":{{\"path\":\"rootfs\",\"readonly\":false}},",
            "\"process\":{{\"terminal\":false,\"user\":{{\"uid\":{uid},\"gid\":{gid}}},",
            "\"args\":[{args}],\"env\":[{env}],\"cwd\":\"{cwd}\"}},\"mounts\":[{mounts}],",
            "\"linux\":{{\"namespaces\":[{{\"type\":\"pid\"}},{{\"type\":\"mount\"}},",
            "{{\"type\":\"uts\"}},{{\"type\":\"ipc\"}},{{\"type\":\"user\"}}]}}}}"
        ),
        ver = OCI_VERSION,
        uid = p.uid,
        gid = p.gid,
        args = list(&p.args),
        env = list(&p.image_env),
        cwd = json_escape(&p.cwd),
        mounts = mounts,
    )
}

pub(super) fn write_private(dir: &ExtractRoot, name: &str, body: &[u8]) -> Result<(), CliError> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut f = dir
        .create_new_file(name, 0o600)
        .map_err(|e| oci_failure(&e))?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|_| CliError::new(ErrorCode::Internal, "failed to prepare the service bundle"))?;
    f.write_all(body)
        .and_then(|()| f.sync_all())
        .map_err(|_| CliError::new(ErrorCode::Internal, "failed to write the service bundle"))
}

/// プロジェクト単位の `up` の排他ロック（事前検査から create / start の完了まで保持する。STACK-8・SEC-1・REPAIR-5・#4734）。
///
/// 同じプロジェクトを並行して `up` すると、両者が状態記録なしの事前検査を通り、同じ bundle の `config.json` と
/// `env/` を削除・再作成し合える。`<状態ルート>/.stack/up-<project>.lock` への非ブロッキングの `flock` で、
/// 後行を待たせずに `ABORTED` 相当の `FAILED_PRECONDITION` で拒否する（待ちが無いため期限は不要）。
/// drop（プロセス終了を含む）で解放される。
#[derive(Debug)]
pub(in crate::commands) struct ProjectLock {
    file: Option<std::fs::File>,
}

/// 期限切れで置き去りにした作業の完了フラグ（[`bounded_io`]）。未完了の作業が残る間は [`ProjectLock`] を解放せず、
/// プロセス終了まで排他を保つ（残った作業が次回の `up` の bundle と競合しない。STACK-8・REPAIR-5）。作業が終わった
/// 後は（フラグが立つので）通常どおり解放する。
static ABANDONED_WORK: std::sync::Mutex<Vec<std::sync::Arc<std::sync::atomic::AtomicBool>>> =
    std::sync::Mutex::new(Vec::new());

/// 置き去りにした作業がまだ動いているか。
fn abandoned_work_running() -> bool {
    let Ok(mut v) = ABANDONED_WORK.lock() else {
        return true;
    };
    v.retain(|done| !done.load(std::sync::atomic::Ordering::SeqCst));
    !v.is_empty()
}

impl Drop for ProjectLock {
    fn drop(&mut self) {
        if let Some(f) = self.file.take()
            && abandoned_work_running()
        {
            // fd を閉じない（flock を保つ）。CLI の終了で OS が解放する。
            std::mem::forget(f);
        }
    }
}

/// 戻り値を先に破棄してから完了フラグを立てる入れ物（[`bounded_io`]）。
struct Finished<T> {
    value: Option<T>,
    done: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl<T> Drop for Finished<T> {
    fn drop(&mut self) {
        drop(self.value.take());
        self.done.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// 状態ルート配下のブロックしうる I/O を期限つきの作業スレッドで行う（REPAIR-5）。
///
/// 期限切れは `TIMEOUT`、同時実行枠の満杯は `RESOURCE_EXHAUSTED`。期限切れの作業は止められないため、
/// [`ABANDONED_WORK`] を立ててプロジェクトのロックを手放さない。
pub(in crate::commands) fn bounded_io<T: Send + 'static>(
    timeout: std::time::Duration,
    f: impl FnOnce() -> Result<T, CliError> + Send + 'static,
) -> Result<T, CliError> {
    use fandhe_container_supervisor::supervisor_log::{BoundedFailure, run_bounded_waiting};
    use std::sync::atomic::AtomicBool;
    let done = std::sync::Arc::new(AtomicBool::new(false));
    let done_in = std::sync::Arc::clone(&done);
    // 完了の印は、戻り値（例: `EnvDirGuard`）の Drop まで済んでから立てる。期限切れで受け手が居ない戻り値は
    // 作業スレッド側で破棄されるため、その後始末の I/O も「作業」に含める。
    let job = move || Finished {
        value: Some(f()),
        done: done_in,
    };
    match run_bounded_waiting(job, timeout) {
        Ok(mut fin) => fin.value.take().unwrap_or_else(|| {
            Err(CliError::new(
                ErrorCode::Internal,
                "bounded work lost its result",
            ))
        }),
        Err(BoundedFailure::Busy) => Err(CliError::new(
            ErrorCode::ResourceExhausted,
            "bundle workers are busy",
        )),
        Err(BoundedFailure::Unfinished) => {
            if let Ok(mut v) = ABANDONED_WORK.lock() {
                v.push(done);
            }
            Err(CliError::new(
                ErrorCode::Timeout,
                "a state root operation did not finish within the deadline",
            ))
        }
    }
}

impl ProjectLock {
    /// `state_root` 配下で `project` のロックを取る。他の `up`・`down` が保持していれば `FAILED_PRECONDITION`。
    pub(in crate::commands) fn acquire(state_root: &Path, project: &str) -> Result<Self, CliError> {
        let fail = || CliError::new(ErrorCode::Internal, "failed to lock the project");
        let root = ExtractRoot::open_existing_dir(state_root).map_err(|e| oci_failure(&e))?;
        root.ensure_child_dir(STACK_DIR, 0o700)
            .map_err(|e| oci_failure(&e))?;
        // ロックファイルは `.stack` の fd 起点（openat2・NOFOLLOW）で開く。パスを組み直して開かないので、`.stack` が
        // symlink に差し替えられても状態ルートの外のファイルには flock しない（SEC-1・#4734）。
        let stack = root
            .open_child_dir(STACK_DIR)
            .map_err(|e| oci_failure(&e))?
            .ok_or_else(fail)?;
        let file = stack
            .open_or_create_file(&format!("up-{project}.lock"), 0o600)
            .map_err(|e| oci_failure(&e))?;
        if !file.metadata().map_err(|_| fail())?.is_file() {
            return Err(fail());
        }
        match file.try_lock() {
            Ok(()) => Ok(Self { file: Some(file) }),
            Err(std::fs::TryLockError::WouldBlock) => Err(CliError::new(
                ErrorCode::FailedPrecondition,
                "another up or down for the project is in progress",
            )),
            Err(_) => Err(fail()),
        }
    }
}

/// 合成した `config.json` を core の検証に通す（副作用なし）。`up` の事前検査が全サービスに対して呼び、
/// 後続サービスの入力不正を先行サービスの起動後に初めて見つける事態を防ぐ（STACK-8・SEC-1・#4734）。
/// 不合格は入力起因として `INVALID_ARGUMENT`（メッセージは固定文言で値を含めない）。
pub(super) fn validate_config(p: &Prepared) -> Result<(), CliError> {
    parse_config_bytes(config_json(p).as_bytes())
        .map(|_| ())
        .map_err(|_| {
            CliError::new(
                ErrorCode::InvalidArgument,
                "the service command, environment or working directory was rejected by config validation",
            )
        })
}

/// `<state_root>/.stack/bundles/<id>` を開く（何も作らず、symlink を辿らない）。無ければ `None`。
fn open_bundle(state_root: &Path, id: &str) -> Result<Option<ExtractRoot>, CliError> {
    let mut dir = ExtractRoot::open_existing_dir(state_root).map_err(|e| oci_failure(&e))?;
    for name in [STACK_DIR, BUNDLES_DIR, id] {
        match dir.open_child_dir(name).map_err(|e| oci_failure(&e))? {
            Some(d) => dir = d,
            None => return Ok(None),
        }
    }
    Ok(Some(dir))
}

/// `<state_root>/.stack/bundles/<id>` に `rootfs/` か、共有の rootfs の層（[`BUNDLE_OVERLAY_DIR`]）が残っているか
/// （何も作らず、symlink を辿らず読むだけ）。どちらが残っても、次の共有の `create` は `ALREADY_EXISTS` で断る（#5999）。
pub(in crate::commands) fn rootfs_residue(state_root: &Path, id: &str) -> Result<bool, CliError> {
    match open_bundle(state_root, id)? {
        Some(dir) => Ok(dir
            .child_dir_exists("rootfs")
            .map_err(|e| oci_failure(&e))?
            || dir
                .child_dir_exists(BUNDLE_OVERLAY_DIR)
                .map_err(|e| oci_failure(&e))?),
        None => Ok(false),
    }
}

/// bundle を別の ID の記録が指していれば `ALREADY_EXISTS` で断る（STACK-8・SEC-1・OCI-7・#5949）。
///
/// `services` は（サービス名, コンテナ ID）。[`write_bundle`] は `config.json` と `env/` を作り直すので、手の
/// `create --bundle` で同じ bundle を使うコンテナがあると、その中身を失う。
///
/// - 前提: [`ProjectLock`] の保持中で、`services` の ID の記録が無いと確かめた後に呼ぶ。1 回目は副作用の前に全サービス
///   を、2 回目は [`lock_bundle`] の保持中・書き込みの前にそのサービスだけを見る（間にできた記録を見つける）
/// - 確かめられないとき（一覧の失敗・ページ数の上限・相手の bundle を stat できない）: `rootfs/` か共有の層が残る bundle は同じ
///   コードで断る。core もどちらも回収せず `create` は必ず失敗するので、断って困る構成は無い
/// - どちらも無ければ、確かめられなくても通す。無関係な記録 1 件のために、初めての `up` まで止めないため
pub(super) fn check_not_shared(
    store: &dyn StateStore,
    state_root: &Path,
    services: &[(String, String)],
) -> Result<(), CliError> {
    let refuse = |msg: String| Err(CliError::new(ErrorCode::AlreadyExists, msg));
    let targets: Vec<_> = services
        .iter()
        .map(|(_, id)| ScanTarget::new(state_root, id, None))
        .collect();
    let uses = scan_bundle_users(store, &targets);
    for (((service, id), target), used) in services.iter().zip(&targets).zip(uses) {
        if let BundleUse::Shared(other) = used {
            return refuse(format!(
                "the service bundle is used by another container ({})",
                name_pair(service, &other)
            ));
        }
        let verified = used == BundleUse::NotShared && target.identity.is_some();
        // 調べられない `rootfs`（ディレクトリでない等）も、残っている側として扱う。
        if !verified && rootfs_residue(state_root, id).unwrap_or(true) {
            return refuse(format!(
                "cannot verify that no other container uses the service bundle ({})",
                display_name(service)
            ));
        }
    }
    Ok(())
}

/// [`scan_bundle_users`] で調べる 1 つの bundle。
struct ScanTarget<'a> {
    path: PathBuf,
    /// `path` の (dev, ino)。別名の経路で同じ bundle を指す記録を見つける。まだ無い・stat できない bundle では
    /// `None` で、文字列の一致だけを見る。
    identity: Option<(u64, u64)>,
    /// 使っていても共有に数えない記録の ID。
    own: Option<&'a str>,
}

impl<'a> ScanTarget<'a> {
    /// `id` の bundle を対象にする。
    fn new(state_root: &Path, id: &str, own: Option<&'a str>) -> Self {
        let path = state_root.join(STACK_DIR).join(BUNDLES_DIR).join(id);
        let identity = std::fs::metadata(&path).ok().map(|m| (m.dev(), m.ino()));
        Self {
            path,
            identity,
            own,
        }
    }
}

/// bundle 1 つについての [`scan_bundle_users`] の結果。
#[derive(Debug, Clone, PartialEq, Eq)]
enum BundleUse {
    /// 全記録を見て、使っている記録が無かった。
    NotShared,
    /// この ID の記録が使っている（複数あれば最初の 1 件）。
    Shared(String),
    /// 使っている記録は見つからず、見られなかった記録がある。
    Unverified,
}

/// `targets` のそれぞれを使う記録があるかを、全記録を 1 回走査して `targets` と同じ順に返す（SEC-1・STACK-8）。
///
/// - 共有: 記録の bundle の文字列か (dev, ino) が一致する。相手の bundle がもう無ければ別物とみなす
/// - 確かめられない: 一覧の失敗・ページ数の上限・相手の bundle を stat できない。断るか進むかは呼び出し元が決める
/// - `targets` が空なら一覧を呼ばない
fn scan_bundle_users(store: &dyn StateStore, targets: &[ScanTarget<'_>]) -> Vec<BundleUse> {
    let mut uses = vec![BundleUse::NotShared; targets.len()];
    if targets.is_empty() {
        return uses;
    }
    let mut complete = false;
    let page_size = NonZeroU32::new(MAX_PAGE_SIZE).unwrap_or(NonZeroU32::MIN);
    let mut next = ListStateRequest::new(page_size).ok();
    for _ in 0..MAX_LIST_PAGES {
        let Some(page) = next.take().and_then(|req| {
            let page = store.list(&req).ok()?;
            next = page.next_cursor().map(|c| req.with_cursor(c.clone()));
            Some(page)
        }) else {
            break;
        };
        for record in page.records() {
            let identity = match std::fs::metadata(record.bundle()) {
                Ok(m) => Ok(Some((m.dev(), m.ino()))),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(_) => Err(()),
            };
            let id = record.id().as_str();
            for (target, used) in targets.iter().zip(&mut uses) {
                if target.own == Some(id) || matches!(used, BundleUse::Shared(_)) {
                    continue;
                }
                let same_inode = matches!(identity, Ok(Some(_))) && identity == Ok(target.identity);
                if record.bundle() == target.path || same_inode {
                    *used = BundleUse::Shared(id.to_owned());
                } else if identity.is_err() {
                    *used = BundleUse::Unverified;
                }
            }
        }
        if next.is_none() {
            complete = true;
            break;
        }
    }
    if !complete {
        for used in &mut uses {
            if *used == BundleUse::NotShared {
                *used = BundleUse::Unverified;
            }
        }
    }
    uses
}

/// `ids` のうち、`env/` が残り、別の ID の記録が使っていると確かめられた bundle の ID を返す（SEC-1・#5949）。
///
/// - 前提: [`ProjectLock`] の保持中に、`env/` を消す前に呼ぶ
/// - 確かめられない bundle は含めない。`env/` は `up` が残した資格情報を含みうるので、消す側へ倒す
/// - `env/` がどれにも残っていなければ、記録を走査しない
pub(in crate::commands) fn env_dirs_in_foreign_use(
    store: &dyn StateStore,
    state_root: &Path,
    ids: &[String],
) -> Vec<String> {
    let (kept, targets): (Vec<&String>, Vec<_>) = ids
        .iter()
        .filter(|id| match open_bundle(state_root, id) {
            Ok(Some(dir)) => !matches!(dir.child_dir_exists(ENV_DIR), Ok(false)),
            _ => false,
        })
        .map(|id| (id, ScanTarget::new(state_root, id, Some(id))))
        .unzip();
    kept.into_iter()
        .zip(scan_bundle_users(store, &targets))
        .filter(|(_, used)| matches!(used, BundleUse::Shared(_)))
        .map(|(id, _)| id.clone())
        .collect()
}

/// bundle の `env/` を木ごと消す（不在は成功）。`env/` が symlink ならリンクだけを消し、先には触れない（SEC-1）。
fn remove_env_dir(state_root: &Path, id: &str) -> Result<(), CliError> {
    match open_bundle(state_root, id)? {
        Some(dir) => dir.remove_child_tree(ENV_DIR).map_err(|e| oci_failure(&e)),
        None => Ok(()),
    }
}

/// `env/` の削除に許す時間（REPAIR-5）。
const ENV_CLEANUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// bundle の `env/` 全体の持ち主（STACK-8・SEC-1）。通常は [`EnvDirGuard::remove`]、途中で抜けた経路は Drop が消す。
///
/// - 前提: [`ProjectLock`] の保持中に、[`write_bundle`] より前に作る（途中の失敗でも書いた分を消すため）
/// - 失敗: `up` の結果は変えず、警告 `up_env_removal_failed` を stderr に 1 行出す（ERR-1）
#[derive(Debug)]
pub(in crate::commands) struct EnvDirGuard {
    /// 状態ルートとコンテナ ID。削除を試みたら `None`。
    target: Option<(PathBuf, String)>,
}

impl EnvDirGuard {
    pub(in crate::commands) fn new(state_root: &Path, id: &str) -> Self {
        Self {
            target: Some((state_root.to_path_buf(), id.to_owned())),
        }
    }

    /// `env/` を今消す。失敗したら警告を出す。
    pub(in crate::commands) fn remove(mut self) {
        self.remove_or_warn();
    }

    fn remove_or_warn(&mut self) {
        let Some((root, id)) = self.target.take() else {
            return;
        };
        // 応答しない FS で止まりうるため期限つきで行う。期限切れの間は `ProjectLock` が排他を保つ。
        if let Err(e) = bounded_io(ENV_CLEANUP_TIMEOUT, move || remove_env_dir(&root, &id)) {
            warn_up_env_removal(e.code());
        }
    }
}

impl Drop for EnvDirGuard {
    fn drop(&mut self) {
        self.remove_or_warn();
    }
}

/// `delete` の成功後に、ガードが走らず（`up` の SIGKILL 等）残った `env/` を消す（STACK-8・SEC-1）。
///
/// - 対象: `up` の ID（`<project>.<service>`）で `env/` が残っているときだけ。ほかは何も作らずに成功
/// - エラー: 同じプロジェクトの `up`・`down` が実行中なら `FAILED_PRECONDITION`、別の ID の記録が bundle を使っていれば
///   `ALREADY_EXISTS`。どちらも `env/` を残す
/// - 走査を期限切れを含めて終えられない・確かめられないときは、資格情報を残さないよう消す（`down` と同じ規則。#5956）
/// - 期限: [`bounded_io`] で待つ（REPAIR-5）。作業スレッドを作れないときも panic せず `TIMEOUT`
pub(in crate::commands) fn remove_env_after_delete(
    state_root: &Path,
    id: &str,
) -> Result<(), CliError> {
    let target = || (state_root.to_path_buf(), id.to_owned());
    let (root, name) = target();
    let Some(_lock) = bounded_io(ENV_CLEANUP_TIMEOUT, move || lock_leftover_env(&root, &name))?
    else {
        return Ok(());
    };
    // 走査は記録の数だけ伸びるので、削除の期限に含めない。ストアは作業スレッドの中で開き直す。
    let (root, name) = target();
    let foreign = bounded_io(PREPARE_TIMEOUT, move || {
        let store = StateRoot::from_override(root.clone())
            .and_then(FileStateStore::open)
            .map_err(CliError::from)?;
        Ok(env_dirs_in_foreign_use(&store, &root, &[name]))
    })
    .unwrap_or_default();
    if !foreign.is_empty() {
        return Err(CliError::new(
            ErrorCode::AlreadyExists,
            "the service bundle is used by another container",
        ));
    }
    let (root, name) = target();
    bounded_io(ENV_CLEANUP_TIMEOUT, move || remove_env_dir(&root, &name))
}

/// `up` の ID で `env/` が残っていれば、プロジェクトのロックを取って返す（ブロックしうる）。消すものが無ければ `None`。
fn lock_leftover_env(state_root: &Path, id: &str) -> Result<Option<ProjectLock>, CliError> {
    let Some(project) = id
        .split_once('.')
        .and_then(|(p, _)| ProjectName::new(p).ok())
    else {
        return Ok(None);
    };
    // 種別が違う（symlink 等）ときも残骸として消す側へ進む。
    let absent = match open_bundle(state_root, id)? {
        Some(dir) => matches!(dir.child_dir_exists(ENV_DIR), Ok(false)),
        None => true,
    };
    if absent {
        return Ok(None);
    }
    ProjectLock::acquire(state_root, project.as_str()).map(Some)
}

/// `<state_root>/.stack/bundles/<id>` を無ければ作り、fd 起点（symlink を辿らない）で開く。
fn ensure_bundle_dir(state_root: &Path, id: &str) -> Result<ExtractRoot, CliError> {
    let mut dir = ExtractRoot::open_existing_dir(state_root).map_err(|e| oci_failure(&e))?;
    for name in [STACK_DIR, BUNDLES_DIR, id] {
        dir.ensure_child_dir(name, 0o700)
            .map_err(|e| oci_failure(&e))?;
        dir = dir
            .open_child_dir(name)
            .map_err(|e| oci_failure(&e))?
            .ok_or_else(|| {
                CliError::new(ErrorCode::Internal, "failed to prepare the service bundle")
            })?;
    }
    Ok(dir)
}

/// `id` の bundle のディレクトリを用意し、書き換えの間持つ所有ロックを取る（SEC-1・STACK-8・#5949）。
///
/// - 効果: 保持中は、手の `create --bundle` が同じ bundle を指す記録を作れない。[`check_not_shared`] をもう一度通してから
///   書けば、検査と書き込みの間に記録ができることは無い（展開中でまだ記録の無い `create --unpack` は見えない）
/// - 前提: 子の `create` を呼ぶ前に drop する（`create` も同じロックを取る）
/// - エラー: 1 秒待っても取れなければ `FAILED_PRECONDITION`
pub(super) fn lock_bundle(state_root: &Path, id: &str) -> Result<BundleWriteLock, CliError> {
    ensure_bundle_dir(state_root, id)?;
    lock_bundle_for_write(&state_root.join(STACK_DIR).join(BUNDLES_DIR).join(id))
        .map_err(|e| CliError::new(e.code(), "failed to lock the service bundle"))
}

/// `state_root` 配下に `p` の bundle を用意する。`state_root` は開いた状態ストアの正規パス。
pub(super) fn write_bundle(state_root: &Path, p: &Prepared) -> Result<BundlePaths, CliError> {
    // 書く前に core の検証へ通す（手組みの誤りを fail-closed にする）。
    let config = config_json(p);
    parse_config_bytes(config.as_bytes()).map_err(|_| {
        CliError::new(
            ErrorCode::Internal,
            "generated service config was rejected by validation",
        )
    })?;

    let id = p.id.as_str();
    let dir = ensure_bundle_dir(state_root, id)?;

    // 残った `rootfs/`・共有の層には触れない。消してよい木かは、続く `create` の中で core が決める（OCI-7）。
    dir.unlink_child_file("config.json")
        .map_err(|e| oci_failure(&e))?;
    dir.remove_child_tree(ENV_DIR)
        .map_err(|e| oci_failure(&e))?;
    dir.ensure_child_dir(ENV_DIR, 0o700)
        .map_err(|e| oci_failure(&e))?;
    let env = dir
        .open_child_dir(ENV_DIR)
        .map_err(|e| oci_failure(&e))?
        .ok_or_else(|| {
            CliError::new(ErrorCode::Internal, "failed to prepare the service bundle")
        })?;
    for (n, body) in p.env_files.iter().enumerate() {
        write_private(&env, &env_file_name(n), body)?;
    }
    write_private(&dir, "config.json", config.as_bytes())?;

    let bundle = state_root.join(STACK_DIR).join(BUNDLES_DIR).join(id);
    let env_dir = bundle.join(ENV_DIR);
    Ok(BundlePaths { bundle, env_dir })
}

#[cfg(test)]
mod tests {
    /// 置き去りの作業を作る試験と、[`ProjectLock`] の解放を確かめる試験を直列にする。
    ///
    /// [`ABANDONED_WORK`] はプロセス全体で 1 つで、置き去りの作業がある間の `ProjectLock` の Drop は fd を forget する。
    /// 並んで走ると、別の状態ルートのロックでもプロセスの終わりまで解放されない。
    static ABANDONED_GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// [`ABANDONED_GATE`] を取る。前の試験の panic による poison は無視する。
    fn abandoned_gate() -> std::sync::MutexGuard<'static, ()> {
        ABANDONED_GATE.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// STACK-8・REPAIR-5: 応答しない I/O は期限で TIMEOUT になり、完了する I/O の結果はそのまま返る。
    /// 置き去りの作業が動いている間は、`ProjectLock` を drop しても排他が続く。
    #[test]
    fn stack8_repair5_bounded_io_times_out_and_passes_results() {
        use std::time::{Duration, Instant};
        let _gate = abandoned_gate();
        let enough = Duration::from_secs(10);
        assert_eq!(bounded_io(enough, || Ok(7_u8)).expect("ok"), 7);
        let e = bounded_io(enough, || -> Result<(), CliError> {
            Err(CliError::new(ErrorCode::NotFound, "x"))
        })
        .expect_err("inner");
        assert_eq!(e.code(), ErrorCode::NotFound);

        let s = Scratch::new("abandoned");
        let lock = ProjectLock::acquire(&s.0, "shop").expect("lock");
        // 作業は `release` を落とすまで終わらない。
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let e = bounded_io(Duration::from_millis(200), move || {
            let _ = blocked.recv();
            Ok(())
        })
        .expect_err("timeout");
        assert_eq!(e.code(), ErrorCode::Timeout);
        assert!(abandoned_work_running());
        drop(lock);
        let e = ProjectLock::acquire(&s.0, "shop").expect_err("still locked");
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);

        drop(release);
        let started = Instant::now();
        while abandoned_work_running() {
            assert!(started.elapsed() < enough, "abandoned work did not finish");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// STACK-8・SEC-1: 残った rootfs は何も作らずに検出し、bundle が無ければ false。
    #[test]
    fn stack8_sec1_rootfs_residue_is_detected_without_creating() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = std::env::temp_dir().join(format!("fc-residue-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("base");
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        assert!(!rootfs_residue(&base, "p.s").expect("none"));
        assert!(!base.join(".stack").exists());
        for left in ["rootfs", ".fandhe-overlay"] {
            let left = base.join(".stack/bundles/p.s").join(left);
            std::fs::create_dir_all(&left).expect("residue");
            assert!(rootfs_residue(&base, "p.s").expect("some"), "{left:?}");
            std::fs::remove_dir(&left).expect("remove");
            assert!(!rootfs_residue(&base, "p.s").expect("gone"), "{left:?}");
        }
        assert!(!rootfs_residue(&base, "p.t").expect("other"));
        let _ = std::fs::remove_dir_all(&base);
    }

    use super::*;
    use fandhe_container_core::traits::{
        ContainerId, ContainerStatus, CreateStateRequest, DeleteStateRequest, DeleteStateResponse,
        GetStateRequest, StateList, StateListCursor, StateRecord, StateRevision, TraitError,
        UpdateStateRequest,
    };
    use fandhe_container_stack::cli::up::ServiceContainerId;
    use fandhe_container_stack::schema::Service;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn prepared(args: &[&str], env: &[&str], cwd: &str, env_files: Vec<Vec<u8>>) -> Prepared {
        let id =
            ServiceContainerId::derive(&ProjectName::new("shop").expect("p"), "web").expect("id");
        Prepared {
            id,
            spec: Service::default(),
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            cwd: cwd.to_owned(),
            image_env: env.iter().map(|s| (*s).to_owned()).collect(),
            uid: 1000,
            gid: 2000,
            env_files,
            volumes: vec![],
        }
    }

    struct Scratch(PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Self {
            use std::os::unix::fs::PermissionsExt as _;
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "fc-up-bundle-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&p).expect("mkdir");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).expect("chmod");
            Self(p)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// `list` が毎回同じ応答を返し、呼ばれた回数を数える偽のストア。ほかの操作は使わない。
    struct FixedList {
        reply: Result<StateList, TraitError>,
        calls: AtomicU32,
    }
    impl StateStore for FixedList {
        fn create(&self, _: &CreateStateRequest) -> Result<StateRecord, TraitError> {
            unreachable!("create")
        }
        fn update(&self, _: &UpdateStateRequest) -> Result<StateRecord, TraitError> {
            unreachable!("update")
        }
        fn get(&self, _: &GetStateRequest) -> Result<StateRecord, TraitError> {
            unreachable!("get")
        }
        fn list(&self, _: &ListStateRequest) -> Result<StateList, TraitError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.reply.clone()
        }
        fn delete(&self, _: &DeleteStateRequest) -> Result<DeleteStateResponse, TraitError> {
            unreachable!("delete")
        }
    }

    /// STACK-8・SEC-1・OCI-7・REPAIR-12・#5915: `rootfs/` が残る bundle は、別の ID の記録が指すとき・一覧に失敗したとき・
    /// 一覧がページ数の上限で終わらないときに `ALREADY_EXISTS` で断る。別の bundle の記録だけなら通す。
    #[test]
    fn stack8_sec1_oci7_5915_check_not_shared_is_fail_closed() {
        let s = Scratch::new("shared");
        let bundle = s.0.join(".stack/bundles/p.web");
        std::fs::create_dir_all(bundle.join("rootfs")).expect("rootfs");
        let used_by = |path: &Path| {
            let status = ContainerStatus::created(ContainerId::new("other").expect("id"), None);
            let record = StateRecord::new(status, path.to_path_buf(), StateRevision::INITIAL);
            Ok(StateList::new(vec![record.expect("record")], None))
        };
        let cursor = StateListCursor::from_raw("again".to_owned()).expect("cursor");
        let list_error = || Err(TraitError::new(ErrorCode::Internal, "list failed"));
        let check = |reply: Result<StateList, TraitError>, id: &str| {
            let store = FixedList {
                reply,
                calls: AtomicU32::new(0),
            };
            let result = check_not_shared(&store, &s.0, &[("web".to_owned(), id.to_owned())])
                .map_err(|e| (e.code(), e.message().to_owned()));
            (result, store.calls.into_inner())
        };
        let refused = |message: &str| Err((ErrorCode::AlreadyExists, message.to_owned()));
        let unverified = "cannot verify that no other container uses the service bundle (web)";

        assert_eq!(
            check(used_by(&bundle), "p.web"),
            (
                refused("the service bundle is used by another container (web -> other)"),
                1
            )
        );
        assert_eq!(check(list_error(), "p.web"), (refused(unverified), 1));
        assert_eq!(
            check(Ok(StateList::new(Vec::new(), Some(cursor))), "p.web"),
            (refused(unverified), MAX_LIST_PAGES)
        );
        assert_eq!(check(used_by(&s.0), "p.web"), (Ok(()), 1));
    }

    /// STACK-8・SEC-1・OCI-7・REPAIR-12・#5949: `rootfs/` が無い bundle も、別の ID の記録が指していれば断る。経路の文字列は
    /// ディレクトリが無くても、別名は (dev, ino) で見つける。確かめられないだけ（一覧の失敗・ページ数の上限・相手を
    /// stat できない）なら通す。
    #[test]
    fn stack8_sec1_oci7_5949_check_not_shared_without_rootfs() {
        let s = Scratch::new("shared-no-rootfs");
        let bundles = s.0.join(".stack/bundles");
        let (web, none) = (bundles.join("p.web"), bundles.join("p.none"));
        std::fs::create_dir_all(&web).expect("bundle");
        let alias = s.0.join("alias");
        std::os::unix::fs::symlink(&web, &alias).expect("alias");
        let file = s.0.join("file");
        std::fs::write(&file, "x").expect("file");
        let used_by = |path: &Path| {
            let status = ContainerStatus::created(ContainerId::new("other").expect("id"), None);
            let record = StateRecord::new(status, path.to_path_buf(), StateRevision::INITIAL);
            Ok(StateList::new(vec![record.expect("record")], None))
        };
        // サービス名は ID と同じにする。2 件目が当たっても見つかる。
        let check = |reply: Result<StateList, TraitError>| {
            let store = FixedList {
                reply,
                calls: AtomicU32::new(0),
            };
            let services = ["p.web", "p.none"].map(|id| (id.to_owned(), id.to_owned()));
            let result = check_not_shared(&store, &s.0, &services)
                .map_err(|e| (e.code(), e.message().to_owned()));
            (result, store.calls.into_inner())
        };
        let refused = |service: &str| {
            let message =
                format!("the service bundle is used by another container ({service} -> other)");
            Err((ErrorCode::AlreadyExists, message))
        };

        assert_eq!(check(used_by(&web)), (refused("p.web"), 1));
        assert_eq!(check(used_by(&alias)), (refused("p.web"), 1));
        assert_eq!(check(used_by(&none)), (refused("p.none"), 1));

        assert_eq!(check(used_by(&s.0.join("gone"))), (Ok(()), 1));
        assert_eq!(check(used_by(&file.join("bundle"))), (Ok(()), 1));
        let failed = Err(TraitError::new(ErrorCode::Internal, "list failed"));
        assert_eq!(check(failed), (Ok(()), 1));
        let cursor = StateListCursor::from_raw("again".to_owned()).expect("cursor");
        assert_eq!(
            check(Ok(StateList::new(Vec::new(), Some(cursor)))),
            (Ok(()), MAX_LIST_PAGES)
        );
    }

    /// STACK-8・SEC-1・REPAIR-12・#5949: `down` が `env/` を残すのは、別の ID の記録が使うと確かめられた bundle だけ。
    /// 自分の ID の記録・別の bundle の記録・一覧の失敗・ページ数の上限・相手を stat できないときは残さない。
    /// 見られない記録があっても、ほかの記録で共有と分かった bundle は残す。`env/` が無ければ走査しない。
    #[test]
    fn stack8_sec1_5949_env_in_foreign_use_needs_proof() {
        let s = Scratch::new("env-foreign");
        let web = leftover_env(&s.0, "p.web");
        let web = web.parent().expect("bundle");
        leftover_env(&s.0, "p.db");
        std::fs::create_dir(s.0.join(".stack/bundles/p.clean")).expect("clean");
        let file = s.0.join("file");
        std::fs::write(&file, "x").expect("file");
        let unreadable = file.join("bundle");
        let records = |list: &[(&str, &Path)], cursor: Option<StateListCursor>| {
            let list = list.iter().map(|(id, path)| {
                let status = ContainerStatus::created(ContainerId::new(*id).expect("id"), None);
                StateRecord::new(status, path.to_path_buf(), StateRevision::INITIAL)
                    .expect("record")
            });
            Ok(StateList::new(list.collect(), cursor))
        };
        let again = || Some(StateListCursor::from_raw("again".to_owned()).expect("cursor"));
        let kept = |reply: Result<StateList, TraitError>, ids: &[&str]| {
            let store = FixedList {
                reply,
                calls: AtomicU32::new(0),
            };
            let ids: Vec<String> = ids.iter().map(|id| (*id).to_owned()).collect();
            let kept = env_dirs_in_foreign_use(&store, &s.0, &ids);
            (kept, store.calls.into_inner())
        };
        let all = ["p.db", "p.web", "p.clean", "p.none"];
        let only_web = vec!["p.web".to_owned()];
        let none = Vec::<String>::new();

        assert_eq!(
            kept(records(&[("other", web)], None), &all),
            (only_web.clone(), 1)
        );
        // 同じプロジェクトのほかのサービスの記録も、別の ID として数える。
        assert_eq!(
            kept(records(&[("p.db", web)], None), &all),
            (only_web.clone(), 1)
        );
        assert_eq!(
            kept(records(&[("x", &unreadable), ("other", web)], None), &all),
            (only_web.clone(), 1)
        );
        assert_eq!(
            kept(records(&[("other", web)], again()), &all),
            (only_web, MAX_LIST_PAGES)
        );
        assert_eq!(
            kept(records(&[("p.web", web), ("other", &s.0)], None), &all),
            (none.clone(), 1)
        );
        assert_eq!(
            kept(records(&[("x", &unreadable)], None), &all),
            (none.clone(), 1)
        );
        assert_eq!(
            kept(records(&[], again()), &all),
            (none.clone(), MAX_LIST_PAGES)
        );
        let failed = Err(TraitError::new(ErrorCode::Internal, "list failed"));
        assert_eq!(kept(failed.clone(), &all), (none.clone(), 1));
        assert_eq!(kept(failed, &["p.clean", "p.none"]), (none, 0));
    }

    /// OCI-4・SEC-1・#4638: 手組みの config.json は core の検証を通り、引数・env・cwd・user が具体値で入る。
    /// JSON の特殊文字（引用符・バックスラッシュ・改行）は壊さずにエスケープされる。
    #[test]
    fn oci4_4638_config_json_is_valid_for_core_and_escapes() {
        let p = prepared(
            &["/bin/sh", "-c", "echo \"a\\b\"\n"],
            &["PATH=/usr/bin", "K=v w"],
            "/srv",
            vec![],
        );
        let json = config_json(&p);
        let cfg = parse_config_bytes(json.as_bytes()).expect("core accepts");
        let _ = cfg;
        assert!(
            json.contains(r#""args":["/bin/sh","-c","echo \"a\\b\"\n"]"#),
            "{json}"
        );
        assert!(
            json.contains(r#""env":["PATH=/usr/bin","K=v w"]"#),
            "{json}"
        );
        assert!(json.contains(r#""user":{"uid":1000,"gid":2000}"#), "{json}");
        assert!(json.contains(r#""cwd":"/srv""#), "{json}");
        assert!(!json.contains("\"network\""), "{json}");
    }

    /// SEC-1・#4638: core が受けない内容（空の args）は書く前に拒否される。
    #[test]
    fn sec1_4638_write_bundle_rejects_a_config_core_would_reject() {
        let s = Scratch::new("reject");
        let p = prepared(&[], &[], "/", vec![]);
        let e = write_bundle(&s.0, &p).expect_err("rejected");
        assert_eq!(e.code(), ErrorCode::Internal);
        assert!(!s.0.join(".stack").exists());
    }

    /// STACK-8・SEC-1・#4734: 事前検査用の検証は core が拒否する内容を `INVALID_ARGUMENT` で返し、正常な内容は通す。
    #[test]
    fn stack8_4734_validate_config_is_invalid_argument_not_internal() {
        let e = validate_config(&prepared(&[], &[], "/", vec![])).expect_err("empty args");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        // 上限（CONFIG_MAX_STRING_BYTES）を超える command 要素。
        let huge = "a".repeat(1 << 20);
        let e = validate_config(&prepared(&[huge.as_str()], &[], "/", vec![])).expect_err("huge");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        validate_config(&prepared(&["/bin/true"], &[], "/", vec![])).expect("valid");
    }

    /// STACK-8・SEC-1・#4638: bundle は 0700 のディレクトリ、config.json と env は 0600 で作られ、
    /// 2 回目は config.json と env を作り直す。残った rootfs は拒否せず、中身にも触れない（OCI-7・#5911）。
    #[test]
    fn stack8_4638_write_bundle_layout_modes_and_rewrite() {
        use std::os::unix::fs::PermissionsExt as _;
        let s = Scratch::new("layout");
        let p = prepared(
            &["/bin/true"],
            &[],
            "/",
            vec![b"A=1\n".to_vec(), b"B=2\n".to_vec()],
        );
        let paths = write_bundle(&s.0, &p).expect("bundle");
        assert_eq!(paths.bundle, s.0.join(".stack/bundles/shop.web"));
        assert_eq!(paths.env_dir, paths.bundle.join("env"));
        let mode = |q: &Path| std::fs::metadata(q).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode(&paths.bundle), 0o700);
        assert_eq!(mode(&paths.env_dir), 0o700);
        assert_eq!(mode(&paths.bundle.join("config.json")), 0o600);
        assert_eq!(
            std::fs::read(paths.env_dir.join("1.env")).expect("env1"),
            b"B=2\n"
        );
        assert_eq!(mode(&paths.env_dir.join("0.env")), 0o600);

        // 作り直し: env_files が減っても古い複製は残らない。
        let p2 = prepared(&["/bin/true"], &[], "/", vec![b"C=3\n".to_vec()]);
        write_bundle(&s.0, &p2).expect("rewrite");
        assert_eq!(
            std::fs::read(paths.env_dir.join("0.env")).expect("env0"),
            b"C=3\n"
        );
        assert!(!paths.env_dir.join("1.env").exists());

        // 前回の rootfs が残っていても用意は通り、木はそのまま残る（回収は `create --unpack` の中の core）。
        std::fs::create_dir(paths.bundle.join("rootfs")).expect("rootfs");
        std::fs::write(paths.bundle.join("rootfs/kept"), "data").expect("kept");
        write_bundle(&s.0, &p2).expect("leftover rootfs");
        assert_eq!(
            std::fs::read(paths.bundle.join("rootfs/kept")).expect("kept"),
            b"data"
        );
    }

    /// SEC-1・#4638: `.stack` が symlink に差し替えられていたら辿らずに拒否する。
    #[test]
    fn sec1_4638_write_bundle_does_not_follow_a_symlinked_stack_dir() {
        let s = Scratch::new("symlink");
        let outside = Scratch::new("outside");
        std::os::unix::fs::symlink(&outside.0, s.0.join(".stack")).expect("symlink");
        let p = prepared(&["/bin/true"], &[], "/", vec![]);
        assert!(write_bundle(&s.0, &p).is_err());
        assert!(!outside.0.join("bundles").exists());
    }

    /// SEC-1・STACK-8・#4734: `.stack` が symlink なら、ロックは辿らず拒否し、外側にロックファイルを作らない。
    /// 通常は 2 回目の取得が `FAILED_PRECONDITION`。
    #[test]
    fn sec1_4734_project_lock_is_fd_anchored_and_exclusive() {
        let _gate = abandoned_gate();
        let s = Scratch::new("lock");
        let first = ProjectLock::acquire(&s.0, "shop").expect("lock");
        let e = ProjectLock::acquire(&s.0, "shop").expect_err("second");
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        drop(first);
        ProjectLock::acquire(&s.0, "shop").expect("released");

        let s2 = Scratch::new("lock-link");
        let outside = Scratch::new("lock-outside");
        std::os::unix::fs::symlink(&outside.0, s2.0.join(".stack")).expect("symlink");
        assert!(ProjectLock::acquire(&s2.0, "shop").is_err());
        assert!(!outside.0.join("up-shop.lock").exists());
    }

    /// `<state>/.stack/bundles/<id>/env/0.env` を置き、`env/` のパスを返す。
    fn leftover_env(state: &Path, id: &str) -> PathBuf {
        let env = state.join(".stack/bundles").join(id).join(ENV_DIR);
        std::fs::create_dir_all(&env).expect("env");
        std::fs::write(env.join("0.env"), "K=v\n").expect("0.env");
        env
    }

    /// STACK-8・SEC-1: `write_bundle` が途中で失敗しても、先に作ったガードが `env/` を消し、他の ID には触れない。
    #[test]
    fn stack8_sec1_4787_guard_removes_env_when_write_bundle_fails() {
        let s = Scratch::new("guard");
        let env = leftover_env(&s.0, "shop.web");
        let other = leftover_env(&s.0, "shop.db");
        // config.json がディレクトリなら write_bundle は env/ を作り直す前に失敗する。
        std::fs::create_dir(env.with_file_name("config.json")).expect("config dir");
        let guard = EnvDirGuard::new(&s.0, "shop.web");
        let p = prepared(&["/bin/true"], &[], "/", vec![b"K=v\n".to_vec()]);
        let e = write_bundle(&s.0, &p).expect_err("config.json is a directory");
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert!(env.exists());
        drop(guard);
        assert!(!env.exists());
        assert!(other.join("0.env").exists());
    }

    /// STACK-8・SEC-1: `delete` 後の削除は、プロジェクトのロックが取れたときだけ `env/` を消す。残骸が無い ID と
    /// `up` の形でない ID では `.stack` もロックファイルも作らない。
    #[test]
    fn stack8_sec1_4787_env_removal_after_delete_needs_the_project_lock() {
        let s = Scratch::new("delete-env");
        for id in ["shop.web", "c1", "Shop.web"] {
            remove_env_after_delete(&s.0, id).expect("nothing to do");
        }
        assert!(!s.0.join(".stack").exists());

        let env = leftover_env(&s.0, "shop.web");
        // `ProjectLock` は並行する試験の置き去りの作業があると drop で解放されないため、素のファイルで持つ。
        let lock = std::fs::File::create(s.0.join(".stack/up-shop.lock")).expect("lock file");
        lock.try_lock().expect("lock");
        let e = remove_env_after_delete(&s.0, "shop.web").expect_err("up is running");
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert!(env.join("0.env").exists());
        drop(lock);
        remove_env_after_delete(&s.0, "shop.web").expect("removed");
        assert!(!env.exists());
    }

    /// STACK-8・SEC-1・#5956: 別の ID の記録が使う bundle でも、状態ストアを開けず確かめられなければ `delete` は `env/` を
    /// 消す。開ければ残して `ALREADY_EXISTS`。
    #[test]
    fn stack8_sec1_5956_env_removal_after_delete_when_the_store_cannot_be_opened() {
        use std::os::unix::fs::PermissionsExt as _;
        let s = Scratch::new("delete-foreign");
        let chmod = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        };
        chmod(&s.0, 0o700);
        // 採番の初期化は空のルートでだけ行われるので、`.stack` より先に開く。
        let store = FileStateStore::open(StateRoot::from_override(s.0.clone()).expect("root"))
            .expect("store");
        let env = leftover_env(&s.0, "shop.web");
        chmod(&s.0.join(STACK_DIR), 0o700);
        let status = ContainerStatus::created(ContainerId::new("other").expect("id"), None);
        let bundle = env.parent().expect("bundle").to_path_buf();
        let req = CreateStateRequest::new(status, bundle).expect("request");
        store.create(&req).expect("record");

        let e = remove_env_after_delete(&s.0, "shop.web").expect_err("shared");
        assert_eq!(e.code(), ErrorCode::AlreadyExists);
        assert!(env.join("0.env").exists());

        // 0700 でない状態ルートは、ストアが開くのを断る。
        chmod(&s.0, 0o755);
        remove_env_after_delete(&s.0, "shop.web").expect("removed");
        assert!(!env.exists());
    }

    /// SEC-1: `env/`（とその中・途中のディレクトリ）が symlink に差し替えられていても、bundle の外は消さない。
    #[test]
    fn sec1_4787_env_removal_does_not_follow_symlinks() {
        use std::os::unix::fs::symlink;
        let outside = Scratch::new("env-outside");
        let keep = outside.0.join("0.env");
        std::fs::write(&keep, "keep").expect("keep");

        // env/ 自体が symlink: リンクだけが消える。
        let s = Scratch::new("env-link");
        let env = leftover_env(&s.0, "shop.web");
        std::fs::remove_dir_all(&env).expect("rm");
        symlink(&outside.0, &env).expect("symlink");
        remove_env_after_delete(&s.0, "shop.web").expect("removed");
        assert!(env.symlink_metadata().is_err());

        // env/ の中の symlink: リンクだけが消える。
        let env = leftover_env(&s.0, "shop.web");
        symlink(&outside.0, env.join("dir")).expect("symlink");
        drop(EnvDirGuard::new(&s.0, "shop.web"));
        assert!(!env.exists());

        // 途中の bundle ディレクトリが symlink: 辿らずに拒否する。
        let target = outside.0.join(ENV_DIR);
        std::fs::create_dir(&target).expect("outside env");
        symlink(&outside.0, s.0.join(".stack/bundles/shop.db")).expect("symlink");
        let e = remove_env_after_delete(&s.0, "shop.db").expect_err("refused");
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert!(target.exists());
        assert_eq!(std::fs::read_to_string(&keep).expect("kept"), "keep");
    }
}

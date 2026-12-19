//! 起動オプション文書の置き場と読み書き(SUP-12・CLI-1・SEC-1・REPAIR-5)。
//!
//! 文書の形は [`document`](super::document)。置き場所は `<state_root>/@container-options/<id>`(ディレクトリは
//! 0700、ファイルは 0600)で、`--root` と `<id>` だけから導く(supervisor の起動契約・`start_client`・ランチャーは
//! 変えない)。書くのは CLI の `create`、読むのは supervisor の `start`(`start_entry` の手順 2c)、消すのは CLI の
//! `delete` と、状態の記録が無い ID の残骸を掃除する plugin-cri の `create` / `delete`。
//! ファイルが無ければ既定値で動く(文書を書かない plugin-cri 等)。ファイルがあって壊れている・権限が不正なら fail-closed で拒否する。
//! Linux 以外では `Unimplemented` で拒否する(CLI の create は Linux のローカル実行のみ)。
//!
//! # 外部入力の扱い
//!
//! 読み取りは symlink を辿らず(`O_NOFOLLOW`)、端末を制御端末にせず(`O_NOCTTY`)、FIFO で止まらない
//! (`O_NONBLOCK`)。開いた fd を fstat し、通常ファイル・所有者が実効 uid・group / other のビットなし・サイズが上限以下で
//! あることを確かめてから、上限つき(`take`)で読む。エラーの文言は固定の英語で、パス・errno を含めない。
//! 上限なしの待ち(FUSE 上の状態ルート等)は呼び出し側(`start_entry`)が期限つきの作業スレッドで包む(REPAIR-5)。
//! 単一スレッドを保つ必要がある呼び出し元(CLI の `exec`・healthcheck の exec 専用 helper。`setns` が多スレッドを拒否する)
//! は包まず、プロセス単位の外側の期限(CLI の exec は委譲スコープの親の `--timeout` + 猶予と SIGKILL)を最後の歯止めにする。
//!
//! # 残余(REPAIR-3)
//!
//! 同じ ID の `create` と `delete` は ID 単位のロック(`@container-options/@locks/<id>`。ID 名をそのまま使い、
//! 接頭辞でファイル名の上限を狭めない。[`acquire_lock`])で直列化する(並行 create で成功した側の文書を消さない)。
//! plugin-cri は文書を書かないが、create の前に状態の記録が無い ID の残骸を、delete の後に記録の無くなった ID の文書を、
//! ロックの下で掃除する([`remove_stale_bounded`])。掃除に失敗しても、文書は作成世代(`gen` レコード)を持ち、
//! 状態記録の annotations([`GENERATION_ANNOTATION`])と一致しない文書は採用しない([`select_document`]。SEC-1)ので安全側に倒れる。

use std::path::{Path, PathBuf};

use fandhe_container_core::traits::ContainerId;
use fandhe_container_core::traits::types::{ErrorCode, TraitError};

use super::document::{ContainerOptionsDocument, OPTIONS_DOC_MAX_BYTES};

/// 状態ルート直下の文書ディレクトリ名(`@container-logs` と同じ命名)。
pub const OPTIONS_DIR_NAME: &str = "@container-options";

fn err(code: ErrorCode, message: &'static str) -> TraitError {
    TraitError::new(code, message)
}

#[cfg(target_os = "linux")]
fn io_failed(_: std::io::Error) -> TraitError {
    err(ErrorCode::Internal, "container options file I/O failed")
}

/// 文書ディレクトリの絶対パス。
pub fn options_dir(root: &Path) -> PathBuf {
    root.join(OPTIONS_DIR_NAME)
}

/// ロックファイルを置くサブディレクトリ名(`@` は ID に使えないので文書名と衝突しない)。
pub const LOCKS_DIR_NAME: &str = "@locks";

/// 文書ファイルのパス。
pub fn options_path(root: &Path, id: &ContainerId) -> PathBuf {
    options_dir(root).join(id.as_str())
}

/// 書き込んだ文書の識別(巻き戻しで別の文書を消さないための inode 照合に使う)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrittenOptions {
    dev: u64,
    ino: u64,
}

/// 開いたファイルの fstat 相当の検査(純関数。値の注入で試験できる)。
pub fn check_file_meta(
    is_file: bool,
    owner_uid: u32,
    mode: u32,
    len: u64,
    expected_uid: u32,
) -> Result<(), TraitError> {
    if !is_file || owner_uid != expected_uid || mode & 0o077 != 0 {
        return Err(err(
            ErrorCode::PermissionDenied,
            "the container options file is not private to the current user",
        ));
    }
    if len > OPTIONS_DOC_MAX_BYTES as u64 {
        return Err(err(
            ErrorCode::InvalidArgument,
            "the container options file is too large",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod imp {
    use crate::flock_release::ExplicitUnlockFile;
    use std::fs::{File, OpenOptions};
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};

    use super::*;
    use crate::control::listener::{check_dir_meta, effective_uid};

    /// `<root>/@container-options/` を用意する(無ければ 0700 で作り、あれば所有者・権限・種別を検証する)。
    /// 戻り値は検証済みのディレクトリのパス。
    fn ensure_dir(root: &Path, uid: u32) -> Result<PathBuf, TraitError> {
        let dir = options_dir(root);
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            // 新しく作ったディレクトリのエントリ(状態ルート側)も永続化する。
            Ok(()) => sync_dir(root)?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io_failed(e)),
        }
        // symlink を辿らない lstat で検査する(差し替えられた symlink を拒否する)。
        let meta = std::fs::symlink_metadata(&dir).map_err(io_failed)?;
        check_dir_meta(meta.is_dir(), meta.uid(), meta.mode(), uid)?;
        Ok(dir)
    }

    /// `<root>/@container-options/@locks/` を用意する(文書ディレクトリと同じ検査)。
    ///
    /// ロックファイルは ID 名そのままで置く。接頭辞を付けると `ContainerId` の長さ上限(255 バイト)を狭めてしまうため、
    /// 文書とは別のディレクトリに分ける(SUP-12)。
    fn ensure_lock_dir(root: &Path, uid: u32) -> Result<PathBuf, TraitError> {
        let base = ensure_dir(root, uid)?;
        let dir = base.join(LOCKS_DIR_NAME);
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => sync_dir(&base)?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io_failed(e)),
        }
        let meta = std::fs::symlink_metadata(&dir).map_err(io_failed)?;
        check_dir_meta(meta.is_dir(), meta.uid(), meta.mode(), uid)?;
        Ok(dir)
    }

    /// 文書を新規作成する(既存なら `AlreadyExists`)。0600・`O_EXCL`・`O_NOFOLLOW`。
    pub fn write_new(
        root: &Path,
        id: &ContainerId,
        doc: &ContainerOptionsDocument,
    ) -> Result<WrittenOptions, TraitError> {
        let uid = effective_uid()?;
        let dir = ensure_dir(root, uid)?;
        let path = dir.join(id.as_str());
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(crate::container_options::env::O_NOCTTY | no_follow())
            .open(&path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    err(
                        ErrorCode::AlreadyExists,
                        "the container options file already exists",
                    )
                } else {
                    io_failed(e)
                }
            })?;
        let meta = file.metadata().map_err(io_failed)?;
        let written = WrittenOptions {
            dev: meta.dev(),
            ino: meta.ino(),
        };
        let result = file
            .write_all(&doc.encode())
            .and_then(|()| file.sync_all())
            .map_err(io_failed)
            // 文書の中身に加えて、親ディレクトリのエントリも永続化してから成功を返す。
            .and_then(|()| sync_dir(&dir));
        if let Err(e) = result {
            // 書きかけを残さない(自分が作った inode だけを消す)。
            let _ = remove_if_same(root, id, &written);
            return Err(e);
        }
        Ok(written)
    }

    /// ID 単位の排他ロック(`<dir>/@locks/<id>`)。
    /// drop で明示 unlock して閉じる(fork 子・spawn の複製 fd が残っても外れる)。
    /// ロックファイルは [`OptionsLock::remove_lock_file`] で消す(消さなければ残る)。
    #[derive(Debug)]
    pub struct OptionsLock {
        /// 保持するだけ(drop で `File::unlock` してから閉じる。OCI-5・REPAIR-5)。
        _file: ExplicitUnlockFile,
        path: PathBuf,
    }

    impl OptionsLock {
        /// ロックを保持したままロックファイルを消す(取得側は取得後に実体の一致を確かめるので、孤立 inode を掴んだ側は再取得する)。
        /// 解放は unlink の後、`self` の drop での明示 unlock(順序を保つ)。
        pub fn remove_lock_file(self) {
            let _ = std::fs::remove_file(&self.path);
        }

        /// 試験用: 同じ OFD を指す複製 fd(fork した子が持つ fd の代役)。
        #[cfg(test)]
        pub(super) fn lock_file_clone_for_test(&self) -> File {
            self._file.clone_file_for_test()
        }
    }

    /// 取得の再試行間隔。
    const LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(5);

    /// ID 単位のロックを `timeout` まで待って取る(期限切れは `Timeout`)。
    ///
    /// `try_lock` と短い sleep の繰り返しで、他者が保持し続けても無期限に待たない(REPAIR-5)。
    /// 取れたあと、パスの実体が掴んだ fd と同じ(dev・ino)であることを確かめ、違えば(他者がロックファイルを消した)取り直す。
    /// open 自体が止まる(FUSE 等)場合は呼び出し側が作業スレッドで包む。
    pub fn acquire_lock(
        root: &Path,
        id: &ContainerId,
        timeout: std::time::Duration,
    ) -> Result<OptionsLock, TraitError> {
        let uid = effective_uid()?;
        let dir = ensure_lock_dir(root, uid)?;
        let path = dir.join(id.as_str());
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(crate::container_options::env::O_NOCTTY | no_follow())
                .open(&path)
                .map_err(io_failed)?;
            match file.try_lock() {
                Ok(()) => {
                    // 取得直後に包む。以後どの経路で落ちても drop が明示 unlock する。
                    let lock = ExplicitUnlockFile::new(file);
                    let current = std::fs::symlink_metadata(&path).ok();
                    let held = lock
                        .as_file()
                        .ok_or_else(|| err(ErrorCode::Internal, "the options lock file is gone"))?
                        .metadata()
                        .map_err(io_failed)?;
                    if current.is_some_and(|m| m.dev() == held.dev() && m.ino() == held.ino()) {
                        return Ok(OptionsLock { _file: lock, path });
                    }
                    // 孤立した inode を掴んだ。取り直す(`lock` の drop で明示 unlock)。
                }
                Err(std::fs::TryLockError::WouldBlock) => {}
                Err(std::fs::TryLockError::Error(e)) => return Err(io_failed(e)),
            }
            if std::time::Instant::now() >= deadline {
                return Err(err(
                    ErrorCode::Timeout,
                    "the container options lock was not acquired in time",
                ));
            }
            std::thread::sleep(LOCK_POLL);
        }
    }

    /// 親ディレクトリのエントリを永続化する(クラッシュ後に文書が消えて既定値に戻るのを防ぐ。OCI-5・SUP-12)。
    fn sync_dir(dir: &Path) -> Result<(), TraitError> {
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(io_failed)
    }

    /// `O_NOFOLLOW`(`logs::rotating` と同じ値の取り方に揃える)。
    fn no_follow() -> i32 {
        crate::logs::rotating::NOFOLLOW_FLAG
    }

    /// 文書を読む。無ければ `Ok(None)`。所有者・権限・種別・サイズが不正なら拒否する。
    pub fn read(
        root: &Path,
        id: &ContainerId,
    ) -> Result<Option<ContainerOptionsDocument>, TraitError> {
        let path = options_path(root, id);
        let file = match crate::logs::rotating::open_read_nofollow_nonblocking(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            // symlink(ELOOP)・その他の open 失敗は拒否する(パス・errno は出さない)。
            Err(_) => {
                return Err(err(
                    ErrorCode::InvalidArgument,
                    "the container options file cannot be opened",
                ));
            }
        };
        let meta = file.metadata().map_err(io_failed)?;
        check_file_meta(
            meta.is_file(),
            meta.uid(),
            meta.mode(),
            meta.len(),
            effective_uid()?,
        )?;
        read_bounded(file).map(Some)
    }

    fn read_bounded(file: File) -> Result<ContainerOptionsDocument, TraitError> {
        let mut bytes = Vec::new();
        file.take(OPTIONS_DOC_MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(io_failed)?;
        ContainerOptionsDocument::decode(&bytes)
    }

    /// `written` と同じ inode のときだけ消す(巻き戻し用)。違う・無いときは何もしない。
    pub fn remove_if_same(
        root: &Path,
        id: &ContainerId,
        written: &WrittenOptions,
    ) -> Result<(), TraitError> {
        let path = options_path(root, id);
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.dev() == written.dev && m.ino() == written.ino => {
                std::fs::remove_file(&path).map_err(io_failed)
            }
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_failed(e)),
        }
    }

    /// 作成世代の識別子(`/dev/urandom` の 16 バイトを 16 進にした 32 文字)を作る。
    pub fn new_generation() -> Result<String, TraitError> {
        let mut bytes = [0u8; 16];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut bytes))
            .map_err(io_failed)?;
        Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }

    /// 文書を消す(無ければ成功)。delete と、record の無い残骸の掃除に使う。
    pub fn remove(root: &Path, id: &ContainerId) -> Result<(), TraitError> {
        match std::fs::remove_file(options_path(root, id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_failed(e)),
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    fn unsupported() -> TraitError {
        err(
            ErrorCode::Unimplemented,
            "container options files are not supported on this platform",
        )
    }

    pub fn write_new(
        _root: &Path,
        _id: &ContainerId,
        _doc: &ContainerOptionsDocument,
    ) -> Result<WrittenOptions, TraitError> {
        Err(unsupported())
    }

    pub fn read(
        _root: &Path,
        _id: &ContainerId,
    ) -> Result<Option<ContainerOptionsDocument>, TraitError> {
        Err(unsupported())
    }

    pub fn remove_if_same(
        _root: &Path,
        _id: &ContainerId,
        _written: &WrittenOptions,
    ) -> Result<(), TraitError> {
        Err(unsupported())
    }

    pub fn remove(_root: &Path, _id: &ContainerId) -> Result<(), TraitError> {
        Err(unsupported())
    }

    pub fn new_generation() -> Result<String, TraitError> {
        Err(unsupported())
    }

    /// ID 単位のロック(Linux 以外では取得できない)。
    #[derive(Debug)]
    pub struct OptionsLock;

    impl OptionsLock {
        pub fn remove_lock_file(self) {}
    }

    pub fn acquire_lock(
        _root: &Path,
        _id: &ContainerId,
        _timeout: std::time::Duration,
    ) -> Result<OptionsLock, TraitError> {
        Err(unsupported())
    }
}

pub use imp::{OptionsLock, acquire_lock, new_generation, read, remove, remove_if_same, write_new};

/// 起動オプション文書の削除（ロック取得を含む）を作業スレッドで待つ上限(REPAIR-5)。CLI の delete と plugin-cri の
/// create / delete が共有する唯一の定義。
pub const OPTIONS_REMOVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// ID 単位のロックの取得を待つ上限(`OPTIONS_REMOVE_TIMEOUT` より短くする)。
pub const OPTIONS_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(8);

/// [`remove_stale_bounded`] が hook の作業ディレクトリだけ消せなかったときの `message`（文書は消えている）。
const HOOK_DIR_LEFT: &str =
    "CDI hook work directory removal failed; a leftover directory may remain";
/// [`remove_stale_bounded`] が文書と hook の作業ディレクトリの両方を消せなかったときの `message`。
const OPTIONS_AND_HOOK_DIR_LEFT: &str = "container options file and CDI hook work directory removal failed; a leftover file and directory may remain";

/// [`remove_stale_bounded`] の失敗を知らせる警告行の `message`（固定文言。パス・ID・errno を含めない。ERR-1）。
///
/// CLI の delete と plugin-cri が共有する。期限切れ・枠の満杯・ロック待ちの失敗・文書だけの失敗では、hook の場所を
/// 確かめていないか区別できないため、どちらが残ったとも言い切らない文言を返す。
pub fn stale_removal_warning_message(e: &TraitError) -> &'static str {
    [HOOK_DIR_LEFT, OPTIONS_AND_HOOK_DIR_LEFT]
        .into_iter()
        .find(|m| *m == e.message())
        .unwrap_or("container options file or CDI hook work directory removal failed; a leftover may remain")
}

/// 状態の記録が無い ID の文書(残骸)を、ID 単位のロックの下で `guard` を確かめてから消す(期限つき。SUP-12・REPAIR-5)。
///
/// 同じ ID の CDI の hook の作業ディレクトリ(`@cdi-hooks/<id>`。GPU-2)も、同じロックと `guard` の下で消す。
///
/// 呼び出し元: CLI の `delete` 後の掃除(`remove_container_options`)と、plugin-cri の `create` の前・`delete` の後の掃除。
/// ロック取得・`guard` の評価・削除は作業スレッドで `timeout` まで待つ。`guard` はロック保持中に評価され、`false`
/// (状態に記録がある = 作り直された新しいインスタンスの文書かもしれない)なら何も消さず `Ok`。期限切れは `Timeout`
/// (作業スレッドは残り得るが、guard はロック保持中に評価されるので後から新しい文書を消すことはない)。
/// 作業枠が満杯で何も実行しなかったときは `ResourceExhausted`(待たない)。
/// Linux 以外では `Unimplemented`(文書を書く経路が無いため、呼び出し側は対象外として扱う)。
pub fn remove_stale_bounded(
    root: &Path,
    id: &ContainerId,
    guard: impl FnOnce() -> bool + Send + 'static,
    lock_wait: std::time::Duration,
    timeout: std::time::Duration,
) -> Result<(), TraitError> {
    let root = root.to_path_buf();
    let id = id.clone();
    crate::supervisor_log::run_bounded_classified(
        move || -> Result<(), TraitError> {
            // 文書もロックファイルも無ければ何もしない(ロックディレクトリを作らない。create のたびに状態ルートを汚さない)。
            // 文書が無くてもロックファイルが残っていれば(CLI の create は空オプションでもロックを取って残す)、
            // 下でロックを取って回収する。文書が後から現れうるのは同じ ID の `create` だけで、それは自分でロックを取って書く。
            let doc_missing = matches!(
                std::fs::symlink_metadata(options_path(&root, &id)),
                Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
            );
            #[cfg(target_os = "linux")]
            let hooks_left = crate::cdi_start::has_hook_work_dirs(&root, &id);
            #[cfg(not(target_os = "linux"))]
            let hooks_left = false;
            if doc_missing && !hooks_left {
                let lock_path = options_dir(&root).join(LOCKS_DIR_NAME).join(id.as_str());
                match std::fs::symlink_metadata(&lock_path) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                    _ => {}
                }
            }
            let lock = acquire_lock(&root, &id, lock_wait)?;
            if doc_missing
                && !hooks_left
                && matches!(
                    std::fs::symlink_metadata(options_path(&root, &id)),
                    Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
                )
            {
                // ロック保持中も文書が無い: ロックファイルだけを回収する。
                lock.remove_lock_file();
                return Ok(());
            }
            if !guard() {
                return Ok(());
            }
            // 片方が失敗しても、もう片方を必ず試す。
            let options_removed = remove(&root, &id);
            #[cfg(target_os = "linux")]
            let hooks_removed = crate::cdi_start::remove_hook_work_dirs(&root, &id);
            #[cfg(not(target_os = "linux"))]
            let hooks_removed: Result<(), TraitError> = Ok(());
            lock.remove_lock_file();
            // 何が残ったかを警告から読めるよう、hook の場所の失敗は `message` で分ける（`stale_removal_warning_message`）。
            match (options_removed, hooks_removed) {
                (options, Ok(())) => options,
                (Ok(()), Err(hooks)) => Err(err(hooks.code(), HOOK_DIR_LEFT)),
                (Err(options), Err(_)) => Err(err(options.code(), OPTIONS_AND_HOOK_DIR_LEFT)),
            }
        },
        timeout,
    )
    .unwrap_or_else(|failure| {
        use crate::supervisor_log::BoundedFailure;
        // 枠の満杯は何も実行していないので、期限切れ（`Timeout`）と区別する（ERR-1）。
        Err(match failure {
            BoundedFailure::Busy => err(
                ErrorCode::ResourceExhausted,
                "container options file removal workers are busy",
            ),
            BoundedFailure::Unfinished => err(
                ErrorCode::Timeout,
                "container options file removal did not finish within the deadline",
            ),
        })
    })
}

/// 作成世代の識別子を載せる状態記録の annotations のキー(SEC-1)。
///
/// CLI の create が文書(`gen` レコード)と状態記録の両方へ同じ値を書く。非秘密の識別子で、利用者の label とは
/// 名前空間で分ける。
pub const GENERATION_ANNOTATION: &str = "io.fandhe.container.options-generation";

/// 空でない文書に作成世代を付け、同じ値を `req` の annotations([`GENERATION_ANNOTATION`])にも入れる(SEC-1)。
///
/// 空の文書は書かないので何も変えない。`req` が予約キーを持っていても、ここで入れる値が置き換える。
/// 文書の書き手(CLI の `create` 等)は、この戻り値を [`prepare_create`] と core の create の両方へ渡す。
pub fn bind_generation(
    req: &fandhe_container_core::traits::CreateRequest,
    doc: &ContainerOptionsDocument,
) -> Result<
    (
        fandhe_container_core::traits::CreateRequest,
        ContainerOptionsDocument,
    ),
    TraitError,
> {
    if doc.is_empty() {
        return Ok((req.clone(), doc.clone()));
    }
    let generation = new_generation()?;
    let entries = req
        .annotations()
        .iter()
        .filter(|(k, _)| *k != GENERATION_ANNOTATION)
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .chain(std::iter::once((
            GENERATION_ANNOTATION.to_owned(),
            generation.clone(),
        )));
    let annotations = fandhe_container_core::traits::Annotations::new(entries)?;
    Ok((
        req.clone().with_annotations(annotations),
        doc.clone().with_generation(generation)?,
    ))
}

/// [`prepare_create`] が返す、core の create の間保持する ID 単位のロックと書いた文書(SUP-12)。
///
/// create が成功したら drop する(ロックだけ外れ、文書は残る)。失敗したら [`PreparedOptions::rollback`] を呼ぶ。
#[derive(Debug)]
#[must_use = "dropping it releases the lock before the core create"]
pub struct PreparedOptions {
    lock: OptionsLock,
    root: PathBuf,
    id: ContainerId,
    /// 書かなかった(文書が空)ときは `None`。
    written: Option<WrittenOptions>,
    /// 前の hook の作業ディレクトリ(`@cdi-hooks/<id>`)を消せなかったときの分類(GPU-2)。
    hook_dir_left: Option<ErrorCode>,
}

impl PreparedOptions {
    /// 前の hook の作業ディレクトリを消せなかったことを、分類だけの 1 行で stderr へ出す(消せていれば何もしない。GPU-2・ERR-1)。
    ///
    /// 行の出口は専用スレッドを作るので、単一スレッドを要する処理(CLI の core の create の監査。SEC-4)の後に呼ぶ。
    pub fn report_hook_dir_left(&self) {
        if let Some(code) = self.hook_dir_left {
            crate::start_entry::log_event("cdi_hook_dir_removal_failed", Some(code));
        }
    }

    /// create の失敗時の巻き戻し。自分が書いた inode だけを消し(差し替わった文書は残す)、ロックファイルも消す。
    ///
    /// 文書の I/O は止まりうるので、呼び出し側が期限つきの作業スレッドで包む(REPAIR-5)。
    pub fn rollback(self) -> Result<(), TraitError> {
        let result = match &self.written {
            Some(w) => remove_if_same(&self.root, &self.id, w),
            None => Ok(()),
        };
        self.lock.remove_lock_file();
        result
    }
}

/// core の create の前に、ID 単位のロックの下で前の残骸を消し、空でない文書を書く(SUP-12・SEC-1)。
///
/// - 前提: `doc` は [`bind_generation`] の戻り値。`id_absent` は状態ストアにその ID の記録が無いときだけ `true`
///   (確認できないときは `false`)を返す。ロック保持中に 1 回だけ評価する
/// - 戻り値: core の create が終わるまで保持する [`PreparedOptions`]。ロックが同じ ID の並行 create / delete を直列化する
/// - エラー: 空でないのに世代が無い文書は `InvalidArgument`(記録と照合できず、start が黙って既定値で動くため)。
///   `id_absent` が `false` なら `AlreadyExists`(既存コンテナの文書は触らない)。ロック待ちが `lock_wait` を
///   超えたら `Timeout`。Linux 以外は `Unimplemented`
///
/// 文書の I/O(fsync を含む)は止まりうるので、呼び出し側が期限つきの作業スレッドで包む(REPAIR-5)。
pub fn prepare_create(
    root: &Path,
    id: &ContainerId,
    doc: &ContainerOptionsDocument,
    id_absent: impl FnOnce() -> bool,
    lock_wait: std::time::Duration,
) -> Result<PreparedOptions, TraitError> {
    if !doc.is_empty() && doc.generation().is_none() {
        return Err(err(
            ErrorCode::InvalidArgument,
            "the container options document has no generation",
        ));
    }
    let lock = acquire_lock(root, id, lock_wait)?;
    // 記録の不在を core の create に任せると、確認の後に並行 delete が記録を消したとき、世代つきの新しい記録に
    // 対応する文書が無い(または前の世代の文書が残る)まま create が成功してしまう(SEC-1)。
    if !id_absent() {
        return Err(err(
            ErrorCode::AlreadyExists,
            "the container already exists or its state cannot be checked",
        ));
    }
    remove(root, id)?;
    // delete が消し損ねた hook の作業ディレクトリの再試行。start は毎回別の場所を作るため、消せなくても create は続け、
    // 呼び出し側が `report_hook_dir_left` で知らせる。
    #[cfg(target_os = "linux")]
    let hook_dir_left = crate::cdi_start::remove_hook_work_dirs(root, id)
        .err()
        .map(|e| e.code());
    #[cfg(not(target_os = "linux"))]
    let hook_dir_left = None;
    let written = if doc.is_empty() {
        None
    } else {
        Some(write_new(root, id, doc)?)
    };
    Ok(PreparedOptions {
        lock,
        root: root.to_path_buf(),
        id: id.clone(),
        written,
        hook_dir_left,
    })
}

/// 読んだ文書を、状態記録が持つ作成世代と照合して採否を決める(純関数。SUP-12・SEC-1)。
///
/// - 文書あり・世代が記録と一致: 採用する
/// - 文書あり・記録が世代を持たない: 前のコンテナ(同じ ID の前の世代・plugin-cri 経由で作られた記録)の残骸なので
///   採用しない(`None`。前の世代の env・ulimit・`--ipc=host` を次のコンテナへ適用しない)
/// - 文書あり・記録が世代を持つが文書の世代が無い、または違う: `FailedPrecondition`(削除と作成の競合で旧文書を
///   新記録に当てて env・ulimit を落とさないための fail-closed)
/// - 文書なし・記録が世代を持つ: 文書が失われているため `FailedPrecondition`(オプションを黙って落とさない)
/// - 文書なし・記録も世代なし: 既定値(`None`)
pub fn select_document(
    doc: Option<ContainerOptionsDocument>,
    recorded: Option<&str>,
) -> Result<Option<ContainerOptionsDocument>, TraitError> {
    match (doc, recorded) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err(err(
            ErrorCode::FailedPrecondition,
            "the container options file is missing",
        )),
        (Some(d), Some(r)) => match d.generation() {
            Some(g) if g == r => Ok(Some(d)),
            // 記録が世代を持つのに文書の世代が違う・無い: 文書の読みと記録の取得の間に同じ ID の delete / create が
            // 挟まった等で、新しい記録の世代を旧文書と取り違えうる。オプションを黙って落とさず拒否する(fail-closed)。
            _ => Err(err(
                ErrorCode::FailedPrecondition,
                "the container options file does not match the recorded generation",
            )),
        },
        // 記録が世代を持たない(plugin-cri 経由等)ときの文書は前のコンテナの残骸なので採用しない。
        (Some(_), None) => Ok(None),
    }
}

/// 状態記録と照合した、launch 時の env 上書き(`KEY=VALUE`)を返す。無い・別世代の文書なら空(SUP-12)。
///
/// 順は記録した CDI の env(`cdi-env`)→ `--env`(`env`)。exec は前から後勝ちで重ねるため、launch の
/// `LaunchOptions::merged_env` と同じ値になる(同じキーは `--env` が勝つ。GPU-2・#2774)。
///
/// exec(healthcheck を含む)が launch と同じ env を使うための入口(`exec::run_command_with_pidfd_env` の
/// `launch_env`)。文書の I/O は止まりうるため、呼び出し側は期限つきの作業スレッドで包む(REPAIR-5)。
/// ただし単一スレッドを要する呼び出し元(CLI の exec・healthcheck の exec 専用 helper)は包まず、外側のプロセスの期限に任せる。
pub fn launch_env_for(
    root: &Path,
    record: &fandhe_container_core::traits::StateRecord,
) -> Result<Vec<String>, TraitError> {
    let recorded = record.annotations().get(GENERATION_ANNOTATION);
    let doc = read(root, record.status().id())?;
    Ok(select_document(doc, recorded)?
        .map(|d| launch_env_of(&d))
        .unwrap_or_default())
}

/// 採用した文書の env 上書きを `cdi-env` → `env` の順に並べる([`launch_env_for`] の合成部分)。
pub(crate) fn launch_env_of(doc: &ContainerOptionsDocument) -> Vec<String> {
    doc.cdi_env().iter().chain(doc.env()).cloned().collect()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fcopt-store-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        // 信頼の検査は group / other の書き込みを拒否する。umask に依らせない。
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        dir
    }

    fn id(s: &str) -> ContainerId {
        ContainerId::new(s).expect("id")
    }

    fn doc() -> ContainerOptionsDocument {
        ContainerOptionsDocument::new(
            vec!["nofile=1024:2048".into()],
            vec!["A=1".into()],
            None,
            None,
            vec![],
        )
        .expect("doc")
    }

    /// GPU-2・SUP-12・#2774: exec 用の env は記録した `cdi-env` → `--env` の順。同じキーも両方残し、
    /// exec が前から後勝ちで重ねて `--env` が勝つ(launch の `merged_env` と同じ向き)。
    #[test]
    fn gpu2_sup12_2774_launch_env_orders_cdi_env_before_user_env() {
        assert_eq!(launch_env_of(&doc()), ["A=1"]);
        let with_cdi = doc()
            .with_cdi(
                vec!["example.com/gpu=0".into()],
                vec!["GPU_VISIBLE=0".into(), "A=cdi".into()],
            )
            .expect("cdi");
        assert_eq!(launch_env_of(&with_cdi), ["GPU_VISIBLE=0", "A=cdi", "A=1"]);
    }

    /// SUP-12・SEC-1: 0600 のファイルが 0700 のディレクトリに作られ、読み戻せる。無ければ `None`。
    #[test]
    fn sup12_options_store_write_read_modes() {
        let root = tmp("rw");
        assert_eq!(read(&root, &id("c1")).expect("read"), None);
        write_new(&root, &id("c1"), &doc()).expect("write");
        let dir_mode = std::fs::metadata(options_dir(&root)).expect("dir").mode() & 0o777;
        let file_mode = std::fs::metadata(options_path(&root, &id("c1")))
            .expect("file")
            .mode()
            & 0o777;
        assert_eq!((dir_mode, file_mode), (0o700, 0o600));
        assert_eq!(read(&root, &id("c1")).expect("read"), Some(doc()));
        assert_eq!(
            std::fs::read(options_path(&root, &id("c1"))).expect("bytes"),
            doc().encode()
        );
        let e = write_new(&root, &id("c1"), &doc()).expect_err("exists");
        assert_eq!(e.code(), ErrorCode::AlreadyExists);
        remove(&root, &id("c1")).expect("remove");
        remove(&root, &id("c1")).expect("remove again");
        assert_eq!(read(&root, &id("c1")).expect("read"), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// SEC-1: symlink・group 可読・FIFO・上限超過の文書は読まずに拒否する(FIFO で止まらない)。
    #[test]
    fn sec1_options_store_read_rejections() {
        let root = tmp("rej");
        write_new(&root, &id("seed"), &doc()).expect("seed");
        let dir = options_dir(&root);
        // symlink
        std::fs::write(root.join("target"), doc().encode()).expect("target");
        symlink(root.join("target"), dir.join("lnk")).expect("symlink");
        assert_eq!(
            read(&root, &id("lnk")).expect_err("symlink").code(),
            ErrorCode::InvalidArgument
        );
        // 0644
        write_new(&root, &id("open"), &doc()).expect("write");
        std::fs::set_permissions(dir.join("open"), std::fs::Permissions::from_mode(0o644))
            .expect("chmod");
        assert_eq!(
            read(&root, &id("open")).expect_err("mode").code(),
            ErrorCode::PermissionDenied
        );
        // 上限超過
        let big = dir.join("big");
        std::fs::write(&big, vec![b'x'; OPTIONS_DOC_MAX_BYTES + 1]).expect("big");
        std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        assert_eq!(
            read(&root, &id("big")).expect_err("big").code(),
            ErrorCode::InvalidArgument
        );
        // 壊れた中身
        let junk = dir.join("junk");
        std::fs::write(&junk, b"nonsense").expect("junk");
        std::fs::set_permissions(&junk, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        assert_eq!(
            read(&root, &id("junk")).expect_err("junk").message(),
            "options document has an unknown header"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// SEC-1: `remove_if_same` は別の inode(差し替えられた文書)を消さない。
    #[test]
    fn sec1_options_store_remove_if_same_keeps_other_inode() {
        let root = tmp("same");
        let written = write_new(&root, &id("c1"), &doc()).expect("write");
        let path = options_path(&root, &id("c1"));
        // 元の inode を別名で生かしたまま差し替える(解放された inode 番号の再利用で同一と見なされないようにする)。
        std::fs::hard_link(&path, root.join("keep-old-inode")).expect("link");
        std::fs::remove_file(&path).expect("unlink");
        write_new(&root, &id("c1"), &doc()).expect("rewrite");
        remove_if_same(&root, &id("c1"), &written).expect("noop");
        assert!(path.exists(), "a different inode must survive");
        let current = std::fs::metadata(&path).expect("meta");
        let same = WrittenOptions {
            dev: current.dev(),
            ino: current.ino(),
        };
        remove_if_same(&root, &id("c1"), &same).expect("remove");
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// OCI-5・REPAIR-5: 複製 fd が残っていても `OptionsLock` の drop で明示 unlock され、同じ ID を取り直せる。
    /// 陽性対照の包まない `File` は close だけでは外れない。
    #[test]
    fn oci5_repair5_4517_options_lock_drop_releases_despite_duplicate_fd() {
        let root = tmp("dupfd");
        let short = std::time::Duration::from_millis(50);
        let open = |p: &std::path::Path| {
            std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(p)
                .expect("open")
        };

        let plain_path = root.join("plain-lock");
        let plain = open(&plain_path);
        plain.try_lock().expect("lock");
        let plain_dup = plain.try_clone().expect("dup");
        drop(plain);
        assert!(matches!(
            open(&plain_path).try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(plain_dup);

        let lock = acquire_lock(&root, &id("c1"), short).expect("lock");
        let dup = lock.lock_file_clone_for_test();
        let lock_path = options_dir(&root).join(LOCKS_DIR_NAME).join("c1");
        drop(lock);
        open(&lock_path).try_lock().expect("released despite dup");
        acquire_lock(&root, &id("c1"), short).expect("reacquire despite dup");
        drop(dup);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// SUP-12・REPAIR-5: ID 単位のロックは同じ ID の二重取得を期限で諦め、別 ID とは干渉せず、解放後は取れる。
    #[test]
    fn sup12_options_lock_is_per_id_and_bounded() {
        let root = tmp("lock");
        let short = std::time::Duration::from_millis(50);
        let first = acquire_lock(&root, &id("c1"), short).expect("lock");
        let e = acquire_lock(&root, &id("c1"), short).expect_err("held");
        assert_eq!(e.code(), ErrorCode::Timeout);
        acquire_lock(&root, &id("c2"), short).expect("other id");
        first.remove_lock_file();
        assert!(!options_dir(&root).join(LOCKS_DIR_NAME).join("c1").exists());
        acquire_lock(&root, &id("c1"), short).expect("after release");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// SUP-12: 255 バイトの ID でも、ロックの接頭辞に狭められず create の準備(ロック・書き込み)が通る。
    #[test]
    fn sup12_options_lock_and_write_accept_max_length_id() {
        let root = tmp("maxid");
        let long = id(&"a".repeat(255));
        let short = std::time::Duration::from_millis(50);
        let lock = acquire_lock(&root, &long, short).expect("lock");
        write_new(&root, &long, &doc()).expect("write");
        assert!(read(&root, &long).expect("read").is_some());
        lock.remove_lock_file();
        let _ = std::fs::remove_dir_all(&root);
    }

    /// SEC-1: 検査の純関数(所有者違い・サイズ超過)。
    #[test]
    fn sec1_options_check_file_meta() {
        assert!(check_file_meta(true, 1000, 0o100600, 10, 1000).is_ok());
        assert_eq!(
            check_file_meta(true, 0, 0o100600, 10, 1000)
                .expect_err("owner")
                .code(),
            ErrorCode::PermissionDenied
        );
        assert_eq!(
            check_file_meta(false, 1000, 0o100600, 10, 1000)
                .expect_err("kind")
                .code(),
            ErrorCode::PermissionDenied
        );
    }

    /// SUP-12・SEC-1: 文書は状態記録の作成世代と一致したときだけ採用する。
    #[test]
    fn sup12_select_document_checks_generation() {
        let doc = ContainerOptionsDocument::new(vec![], vec!["A=1".into()], None, None, vec![])
            .expect("doc");
        let with_gen = doc.clone().with_generation("g1".into()).expect("gen");
        assert_eq!(
            select_document(Some(with_gen.clone()), Some("g1")).expect("match"),
            Some(with_gen.clone())
        );
        // 記録に世代なしの文書は残骸として採用しない。
        assert_eq!(
            select_document(Some(with_gen.clone()), None).expect("x"),
            None
        );
        // 記録が世代を持つのに別世代・文書に世代なしは、競合の疑いとして拒否する(fail-closed)。
        for (d, r) in [(with_gen, "g2"), (doc, "g1")] {
            let e = select_document(Some(d), Some(r)).expect_err("mismatch");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        }
        assert_eq!(select_document(None, None).expect("none"), None);
        let e = select_document(None, Some("g1")).expect_err("missing");
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    }

    /// GPU-2・SEC-1・#5581: 同じ ID の CDI の hook の作業ディレクトリも、guard が真のときだけ消える。文書が先に消えていても
    /// 消え、別の ID の場所は残る。信頼できない場所は消さずに失敗し、文書は消える。
    #[cfg(target_os = "linux")]
    #[test]
    fn gpu2_sec1_5581_remove_stale_bounded_removes_hook_work_dirs() {
        use fandhe_container_gpu::cdi_apply::hooks::open_hook_work_dir;
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        use std::time::Duration;
        let root = tmp("hooks");
        let work = root.join(crate::cdi_start::CDI_HOOK_WORK_DIR_NAME);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&work)
            .expect("mkdir");
        let base = open_hook_work_dir(&work).expect("open");
        for name in ["c1", "c10"] {
            let dir = base.create_owned(name).expect("create");
            let leaf = std::fs::read_dir(work.join(name)).expect("read").next();
            let bundle = leaf.expect("leaf").expect("entry").path().join("bundle");
            std::fs::create_dir(&bundle).expect("bundle");
            std::fs::write(bundle.join("config.json"), "{}").expect("write");
            drop(dir);
        }
        let remove = |name: &str, guard: bool| {
            let (wait, limit) = (Duration::from_secs(2), Duration::from_secs(5));
            remove_stale_bounded(&root, &id(name), move || guard, wait, limit)
        };
        remove("c1", false).expect("guard false");
        assert!(work.join("c1").exists());
        remove("c1", true).expect("guard true");
        assert!(!work.join("c1").exists());
        assert!(work.join("c10").exists());
        assert!(!options_dir(&root).join(LOCKS_DIR_NAME).join("c1").exists());

        write_new(&root, &id("c10"), &doc()).expect("write");
        std::fs::set_permissions(work.join("c10"), std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        let err = remove("c10", true).expect_err("untrusted");
        assert_eq!(err.code(), ErrorCode::Internal);
        assert_eq!(
            stale_removal_warning_message(&err),
            "CDI hook work directory removal failed; a leftover directory may remain"
        );
        assert!(work.join("c10").exists());
        assert!(!options_path(&root, &id("c10")).exists());

        // 文書も消せない（同じ名前のディレクトリ）なら、両方が残ったと分かる。
        std::fs::create_dir(options_path(&root, &id("c10"))).expect("mkdir");
        let err = remove("c10", true).expect_err("both");
        assert_eq!(
            stale_removal_warning_message(&err),
            "container options file and CDI hook work directory removal failed; a leftover file and directory may remain"
        );
        std::fs::remove_dir(options_path(&root, &id("c10"))).expect("rmdir");
        // どちらが残ったか確かめていない失敗は、言い切らない。
        assert_eq!(
            stale_removal_warning_message(&TraitError::new(ErrorCode::Timeout, "x")),
            "container options file or CDI hook work directory removal failed; a leftover may remain"
        );

        // 消し損ねた場所は、create を失敗させず、消せるようになった後の同じ ID の create が消す。
        let empty = ContainerOptionsDocument::default();
        let prepare = || prepare_create(&root, &id("c10"), &empty, || true, Duration::from_secs(2));
        let prepared = prepare().expect("create with an untrusted leftover");
        assert_eq!(prepared.hook_dir_left, Some(ErrorCode::Internal));
        drop(prepared);
        assert!(work.join("c10").exists());
        std::fs::set_permissions(work.join("c10"), std::fs::Permissions::from_mode(0o700))
            .expect("chmod");
        assert_eq!(prepare().expect("create").hook_dir_left, None);
        assert!(!work.join("c10").exists());
    }

    /// SUP-12: `remove_stale_bounded` は guard が真なら文書とロックファイルを消し、偽（状態に記録がある）なら
    /// 文書のバイト列を変えずに残す。文書が無ければロックディレクトリも作らない。
    #[test]
    fn sup12_remove_stale_bounded_honors_guard() {
        use std::time::Duration;
        let root = tmp("stale");
        let wait = Duration::from_secs(2);
        let limit = Duration::from_secs(5);
        // 文書が無ければ何も作らない。
        remove_stale_bounded(&root, &id("none"), || true, wait, limit).expect("noop");
        assert!(!options_dir(&root).join(LOCKS_DIR_NAME).exists());

        // 文書なしで残ったロックファイル(空オプションの create の残り)は、異なる ID を繰り返しても蓄積しない。
        for n in ["l1", "l2", "l3"] {
            drop(acquire_lock(&root, &id(n), wait).expect("lock"));
            let lp = options_dir(&root).join(LOCKS_DIR_NAME).join(n);
            assert!(lp.exists());
            remove_stale_bounded(&root, &id(n), || true, wait, limit).expect("reclaim lock");
            assert!(!lp.exists());
        }

        write_new(&root, &id("keep"), &doc()).expect("write keep");
        let before = std::fs::read(options_path(&root, &id("keep"))).expect("read");
        remove_stale_bounded(&root, &id("keep"), || false, wait, limit).expect("guard false");
        assert_eq!(
            std::fs::read(options_path(&root, &id("keep"))).expect("still there"),
            before
        );

        remove_stale_bounded(&root, &id("keep"), || true, wait, limit).expect("guard true");
        assert!(!options_path(&root, &id("keep")).exists());
        assert!(
            !options_dir(&root)
                .join(LOCKS_DIR_NAME)
                .join("keep")
                .exists()
        );
    }
}

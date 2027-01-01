//! ネットワーク定義ストアの Linux 実装（fd 起点の検査・flock・staging と rename による原子的な作成と削除。NET-6・#3059）。
//!
//! 役割と契約は親モジュール `network_store` の doc を参照。ここは std だけで書き、新しい FFI 宣言と `unsafe` は
//! 足さない（実効 uid は既存の `sys::effective_uid`）。親ディレクトリの fd 起点の操作は
//! `/proc/self/fd/<fd>/<名前>` で行う（前例: `sys::reopen_append`・core の `audit_log`）。名前は
//! `NetworkName`（`/`・NUL・`..` を作れない）・定数・`read_dir` の項目だけで、外部入力を直接連結しない。

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read};
use std::marker::PhantomData;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::definition::{
    DEFINITION_MAX_BYTES, InstallMode, MAX_NETWORKS, MSG_RESERVED_NETWORK_NAME, first_free_subnet,
    is_reserved_network_name,
};
use super::{
    DEFAULT_LOCK_TIMEOUT, DIR_MODE, FILE_MODE, LOCK_HANDOFF_GAP, LOCK_RETRY, NetworkDefinition,
    NetworkListing, check_dir_meta, check_file_meta,
};
use crate::error::{NetError, NetErrorCode};
use crate::flock_release::ExplicitUnlockFile;
use crate::instrument::{NetOpKind, NetOpRecorder, NoopNetOpRecorder, record_net_op};
use crate::netlink_route::{IpPrefix, Ipv4IfAddr, NetlinkRouteSocket};
use crate::network::NetworkName;
use crate::sys;

mod dns_control_store;
mod dns_helper_store;

pub(crate) use dns_control_store::{NetworkDir, PeerCredFn, peer_cred_errno_word};

const NETWORKS_DIR: &str = "@networks";
const LOCK_FILE: &str = "@lock";
const DEFINITION_FILE: &str = "definition";
const STAGING_PREFIX: &str = "@staging-";
const REMOVING_PREFIX: &str = "@removing-";
/// `@networks` の走査で許す項目数（定義の上限 + 残骸の余裕分）。
const SCAN_LIMIT: usize = MAX_NETWORKS + 64;
/// ネットワークのディレクトリの走査で許す項目数（これを超えれば確実に余分な項目がある）。
/// 正規の項目は definition・@lock・realized・realized.intent・members・members-intent・pending-reclaim の 7 つ。
const NET_DIR_SCAN_LIMIT: usize = 16;
/// ホストのアドレスの照会を待つ上限（REPAIR-5）。カーネルはすぐ返すので、ふつうは待たない。
const HOST_ADDRS_TIMEOUT: Duration = Duration::from_secs(1);
/// 期限の上限（`Instant` の加算が溢れないよう丸める）。
const MAX_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

const FLAGS_DIR: i32 = sys::O_DIRECTORY | sys::O_NOFOLLOW;
const FLAGS_FILE: i32 = sys::O_NOFOLLOW | sys::O_NOCTTY | sys::O_NONBLOCK;

static LAST_RELEASE: Mutex<Option<Instant>> = Mutex::new(None);
static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

fn err(code: NetErrorCode, msg: &'static str) -> NetError {
    NetError::new(code, msg)
}

/// io エラーを分類へ写す。メッセージは固定で、errno・パスを載せない。
fn map_io(e: &io::Error, msg: &'static str) -> NetError {
    let code = match e.raw_os_error() {
        Some(c) if c == sys::ELOOP || c == sys::ENOTDIR => NetErrorCode::FailedPrecondition,
        Some(c) if c == sys::EACCES || c == sys::EPERM => NetErrorCode::PermissionDenied,
        Some(c) if c == sys::ENOENT => NetErrorCode::NotFound,
        Some(c) if c == sys::EEXIST => NetErrorCode::AlreadyExists,
        Some(c) if c == sys::EMFILE || c == sys::ENFILE || c == sys::ENOMEM => {
            NetErrorCode::ResourceExhausted
        }
        _ => NetErrorCode::Internal,
    };
    NetError::new(code, msg)
}

/// 呼び出したスレッドの netns の link に付いた IPv4 アドレスの全部（NET-1）。権限は要らない。
fn host_ipv4_addrs() -> Result<Vec<Ipv4Addr>, NetError> {
    let addrs = NetlinkRouteSocket::open()?.ipv4_addresses(HOST_ADDRS_TIMEOUT)?;
    Ok(addrs.iter().map(Ipv4IfAddr::local).collect())
}

fn note_release() {
    if let Ok(mut g) = LAST_RELEASE.lock() {
        *g = Some(Instant::now());
    }
}

fn wait_handoff() {
    let last = LAST_RELEASE.lock().ok().and_then(|g| *g);
    if let Some(at) = last {
        let elapsed = at.elapsed();
        if elapsed < LOCK_HANDOFF_GAP {
            std::thread::sleep(LOCK_HANDOFF_GAP - elapsed);
        }
    }
}

/// flock を期限つきで取る（`try_lock` の再試行。REPAIR-5）。
fn acquire(
    file: &File,
    shared: bool,
    timeout: Duration,
    timeout_msg: &'static str,
) -> Result<(), NetError> {
    wait_handoff();
    let deadline = Instant::now() + timeout.min(MAX_TIMEOUT);
    loop {
        let r = if shared {
            file.try_lock_shared()
        } else {
            file.try_lock()
        };
        match r {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(err(NetErrorCode::Timeout, timeout_msg));
                }
                std::thread::sleep(LOCK_RETRY);
            }
            Err(std::fs::TryLockError::Error(_)) => {
                return Err(err(NetErrorCode::Internal, "failed to lock network store"));
            }
        }
    }
}

#[cfg(test)]
thread_local! {
    static SYNC_FAILURES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// このスレッドの、次の `count` 回のディレクトリの同期を失敗させる（試験用）。
#[cfg(test)]
pub(crate) fn fail_next_syncs(count: u32) {
    SYNC_FAILURES.set(count);
}

#[cfg(test)]
fn take_sync_failure() -> bool {
    let left = SYNC_FAILURES.get();
    SYNC_FAILURES.set(left.saturating_sub(1));
    left > 0
}

#[cfg(feature = "attach-fault-test-support")]
thread_local! {
    static UNSYNCABLE: std::cell::Cell<&'static [&'static str]> = const { std::cell::Cell::new(&[]) };
}

/// 試験専用: このスレッドで、パスの末尾が `dirs` のどれかと一致するディレクトリの同期を失敗させ続ける。空の列で元に戻す
/// （NET-1・REPAIR-4・#6068）。
#[cfg(feature = "attach-fault-test-support")]
pub fn fail_syncs_of_for_test(dirs: &'static [&'static str]) {
    UNSYNCABLE.set(dirs);
}

/// 試験専用: `fail_syncs_of_for_test` の故障を、試験が途中で落ちても `Drop` で元へ戻す（NET-1・REPAIR-4・#6068）。
/// 故障はスレッドごとなので、起こしたスレッドで [`SyncFault::on_this_thread`] を呼んで持つ。
///
/// 別のスレッドへ渡すと、渡した先の故障を解き、起こしたスレッドの故障が残る。それを型で防ぐため `!Send`・`!Sync` に
/// している（#6113）。下の 2 つの例の違いは、スレッドへ渡すかどうかだけ。
///
/// ```
/// let fault = fandhe_container_net::network_store::SyncFault::on_this_thread();
/// (move || drop(fault))();
/// ```
///
/// ```compile_fail,E0277
/// let fault = fandhe_container_net::network_store::SyncFault::on_this_thread();
/// std::thread::spawn(move || drop(fault));
/// ```
#[cfg(feature = "attach-fault-test-support")]
#[must_use = "the fault is cleared when this value is dropped"]
pub struct SyncFault(std::marker::PhantomData<*const ()>);

#[cfg(feature = "attach-fault-test-support")]
impl SyncFault {
    /// 呼んだスレッドの同期の故障を、`Drop` で解く値を作る。故障そのものは `fail_syncs_of_for_test` で起こす。
    pub fn on_this_thread() -> Self {
        Self(std::marker::PhantomData)
    }
}

#[cfg(feature = "attach-fault-test-support")]
impl Drop for SyncFault {
    fn drop(&mut self) {
        fail_syncs_of_for_test(&[]);
    }
}

/// 検査済みのディレクトリ fd。子要素はこの fd 起点で開く。
#[derive(Debug)]
struct Dir {
    file: File,
}

impl Dir {
    fn path(&self, name: &str) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}/{name}", self.file.as_raw_fd()))
    }

    /// 子ディレクトリを `O_NOFOLLOW` で開き、権限・所有者を検査する。
    fn open_subdir(&self, name: &str) -> Result<Dir, NetError> {
        open_dir_checked(&self.path(name))
    }

    fn sync(&self) -> Result<(), NetError> {
        #[cfg(test)]
        if take_sync_failure() {
            return Err(err(NetErrorCode::Internal, "injected sync failure"));
        }
        #[cfg(feature = "attach-fault-test-support")]
        if fs::read_link(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
            .is_ok_and(|path| UNSYNCABLE.get().iter().any(|dir| path.ends_with(dir)))
        {
            return Err(err(NetErrorCode::Internal, "injected sync failure"));
        }
        self.file
            .sync_all()
            .map_err(|e| map_io(&e, "failed to sync network store directory"))
    }

    /// 項目名を `limit` 件まで集める。超えたら `ResourceExhausted`。
    fn entries(&self, limit: usize) -> Result<Vec<String>, NetError> {
        let rd = fs::read_dir(self.path("."))
            .map_err(|e| map_io(&e, "failed to read network store directory"))?;
        let mut out = Vec::new();
        for ent in rd {
            let ent = ent.map_err(|e| map_io(&e, "failed to read network store directory"))?;
            if out.len() >= limit {
                return Err(err(
                    NetErrorCode::ResourceExhausted,
                    "network store directory has too many entries",
                ));
            }
            out.push(ent.file_name().to_string_lossy().into_owned());
        }
        Ok(out)
    }

    /// 通常ファイルを開いて検査する。`create` なら無いときだけ 0600 で作る。
    fn open_regular(&self, name: &str, create: bool, max_len: u64) -> Result<File, NetError> {
        let path = self.path(name);
        let msg = "failed to open network store file";
        if create {
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(FILE_MODE)
                .custom_flags(FLAGS_FILE)
                .open(&path)
            {
                Ok(f) => {
                    // umask の影響を除く。
                    f.set_permissions(fs::Permissions::from_mode(FILE_MODE))
                        .map_err(|e| map_io(&e, msg))?;
                    check_file(&f, max_len)?;
                    return Ok(f);
                }
                Err(e) if e.raw_os_error() == Some(sys::EEXIST) => {}
                Err(e) => return Err(map_io(&e, msg)),
            }
        }
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FLAGS_FILE)
            .open(&path)
            .map_err(|e| map_io(&e, msg))?;
        check_file(&f, max_len)?;
        Ok(f)
    }

    /// 追記専用（`O_APPEND`）で開く。無ければ 0600 で作る。検査は [`Self::open_regular`] と同じ
    /// （`O_NOFOLLOW`・`O_NONBLOCK`・通常ファイル・所有者・0600・nlink・上限）。複数のプロセスが 1 行ずつ追記する
    /// 監査記録用で、位置決めと書き込みがカーネルで原子的になり、行どうしが上書きされない（#3534・SEC-4）。
    fn open_regular_append(&self, name: &str, max_len: u64) -> Result<File, NetError> {
        let path = self.path(name);
        let msg = "failed to open network store file";
        match OpenOptions::new()
            .append(true)
            .create_new(true)
            .mode(FILE_MODE)
            .custom_flags(FLAGS_FILE)
            .open(&path)
        {
            Ok(f) => {
                f.set_permissions(fs::Permissions::from_mode(FILE_MODE))
                    .map_err(|e| map_io(&e, msg))?;
                check_file(&f, max_len)?;
                return Ok(f);
            }
            Err(e) if e.raw_os_error() == Some(sys::EEXIST) => {}
            Err(e) => return Err(map_io(&e, msg)),
        }
        let f = OpenOptions::new()
            .append(true)
            .custom_flags(FLAGS_FILE)
            .open(&path)
            .map_err(|e| map_io(&e, msg))?;
        check_file(&f, max_len)?;
        Ok(f)
    }

    /// 定義の読み取り専用で開く（FIFO 等でも止まらない）。
    fn open_regular_ro(&self, name: &str, max_len: u64) -> Result<File, NetError> {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(FLAGS_FILE)
            .open(self.path(name))
            .map_err(|e| map_io(&e, "failed to open network store file"))?;
        check_file(&f, max_len)?;
        Ok(f)
    }
}

/// 全体の @lock の欠落は「定義が無い」ではなく破損なので `NotFound` を `DataLoss` へ直す。
fn global_lock_missing_as_data_loss(e: NetError) -> NetError {
    if e.code() == NetErrorCode::NotFound {
        err(NetErrorCode::DataLoss, "network store lock file is missing")
    } else {
        e
    }
}

fn check_file(f: &File, max_len: u64) -> Result<(), NetError> {
    let m = f
        .metadata()
        .map_err(|e| map_io(&e, "failed to stat network store file"))?;
    check_file_meta(
        m.is_file(),
        m.uid(),
        m.mode(),
        m.nlink(),
        m.len(),
        sys::effective_uid(),
        max_len,
    )
}

fn open_dir_checked(path: &Path) -> Result<Dir, NetError> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(FLAGS_DIR)
        .open(path)
        .map_err(|e| map_io(&e, "failed to open network store directory"))?;
    let m = f
        .metadata()
        .map_err(|e| map_io(&e, "failed to stat network store directory"))?;
    check_dir_meta(m.is_dir(), m.uid(), m.mode(), sys::effective_uid())?;
    Ok(Dir { file: f })
}

/// 初期化で作ったエントリを永続化する。`@networks` 自身 → 親の state_root の順に fsync する。
fn sync_init(root: &Dir, networks: &Dir) -> Result<(), NetError> {
    networks.sync()?;
    root.sync()
}

/// 同一 inode か（取得後の `@lock` 照合）。
fn same_inode(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn stage_name(prefix: &str) -> String {
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{prefix}{}-{seq}-{nanos}", std::process::id())
}

/// ネットワーク定義ストア（`<state_root>/@networks`）。
pub struct NetworkStore {
    dir: Dir,
    /// `open` に渡された状態ルート。DNS ヘルパーの切り離し起動が、ヘルパー自身にストアを開き直させるために
    /// 引数で渡す（絶対パスのときだけ使える。NET-5・#3071）。
    state_root: PathBuf,
    lock_timeout: Duration,
    /// 操作の結果と所要時間の記録先（REPAIR-4）。既定は記録しない。
    recorder: Arc<dyn NetOpRecorder>,
}

impl std::fmt::Debug for NetworkStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkStore")
            .field("dir", &self.dir)
            .field("lock_timeout", &self.lock_timeout)
            .finish_non_exhaustive()
    }
}

/// 全体のロックのガード。解放はドロップ時（明示 unlock してから閉じる。複製 fd が残っても外れる。#4514）。
#[derive(Debug)]
pub struct GlobalLockGuard<'a> {
    store: &'a NetworkStore,
    file: ExplicitUnlockFile,
    /// 共有ロックか。定義の削除は排他ロックでだけ許す（#3550）。
    shared: bool,
}

/// ネットワークのロックのガード。[`GlobalLockGuard`] を借用してしか作れない（順序「全体 → ネットワーク」の強制）。
pub struct NetworkLockGuard<'g> {
    _global: PhantomData<&'g ()>,
    name: NetworkName,
    /// 排他ロックか。記録の書き込みは排他ロックでだけ許す（#3067）。
    exclusive: bool,
    recorder: Arc<dyn NetOpRecorder>,
    /// ストアの状態ルート（[`NetworkStore::state_root`] と同じ）。
    state_root: PathBuf,
    dir: Dir,
    file: ExplicitUnlockFile,
}

impl NetworkLockGuard<'_> {
    /// 操作の結果と所要時間の記録先（REPAIR-4）。ストアに渡された記録先をそのまま返す。
    pub(crate) fn net_op_recorder(&self) -> &dyn NetOpRecorder {
        &*self.recorder
    }
}

impl std::fmt::Debug for NetworkLockGuard<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkLockGuard")
            .field("name", &self.name)
            .field("exclusive", &self.exclusive)
            .finish_non_exhaustive()
    }
}

impl Drop for GlobalLockGuard<'_> {
    fn drop(&mut self) {
        note_release();
    }
}

impl Drop for NetworkLockGuard<'_> {
    fn drop(&mut self) {
        note_release();
    }
}

/// 予約名を `InvalidArgument` で拒否する。ロックやストアの状態で結果が変わらないよう、ロックを取る前に呼ぶ。
fn refuse_reserved_name(name: &NetworkName) -> Result<(), NetError> {
    if is_reserved_network_name(name.as_str()) {
        return Err(err(
            NetErrorCode::InvalidArgument,
            MSG_RESERVED_NETWORK_NAME,
        ));
    }
    Ok(())
}

impl NetworkStore {
    /// `state_root` 配下の `@networks` と全体の `@lock` を用意して検査する。
    ///
    /// `state_root` は呼び出し側が与えた信頼するルート（core の状態ストアと同じ扱い）。`@networks` から先は
    /// 作成時に 0700 を明示し、既存のものは検査して違反なら自動修復せず拒否する。
    pub fn open(state_root: &Path) -> Result<Self, NetError> {
        Self::open_with_recorder(state_root, Arc::new(NoopNetOpRecorder))
    }

    /// [`open`](Self::open) に記録先を渡す。以降の open / create / get / list / remove の結果と所要時間を
    /// `recorder` へ渡す（早期エラー・ロック待ちの時間切れを含む。REPAIR-4）。記録先は有界時間で戻ること。
    pub fn open_with_recorder(
        state_root: &Path,
        recorder: Arc<dyn NetOpRecorder>,
    ) -> Result<Self, NetError> {
        let rec = Arc::clone(&recorder);
        record_net_op(&*rec, NetOpKind::NetworkStoreOpen, || {
            Self::open_inner(state_root, recorder)
        })
    }

    /// 既存のストアだけを、何も作らずに開く(読み取り専用の事前確認用。NET-6・CLI-1・#3329)。
    ///
    /// `create` が副作用(状態ルート・`@networks`・`@lock` の作成)より前に定義の存在を確かめるための入口
    /// (`docs/design/network-wiring.md` D2)。状態ルートまたは `@networks` が無い、または `@networks` が空で
    /// `@lock` も無い場合は `Ok(None)`。それ以外は [`open`](Self::open) と同じ検査(0700・所有者・
    /// `O_NOFOLLOW`)をかけ、違反は自動修復せず拒否する。項目があるのに `@lock` が無い既存ストアは `DataLoss`。
    pub fn open_existing(state_root: &Path) -> Result<Option<Self>, NetError> {
        Self::open_existing_with_recorder(state_root, Arc::new(NoopNetOpRecorder))
    }

    /// [`open_existing`](Self::open_existing) に記録先を渡す(以降の操作の記録は [`open_with_recorder`](Self::open_with_recorder) と同じ)。
    pub fn open_existing_with_recorder(
        state_root: &Path,
        recorder: Arc<dyn NetOpRecorder>,
    ) -> Result<Option<Self>, NetError> {
        let rec = Arc::clone(&recorder);
        record_net_op(&*rec, NetOpKind::NetworkStoreOpen, || {
            Self::open_existing_inner(state_root, recorder)
        })
    }

    fn check_platform() -> Result<(), NetError> {
        // 対応外アーキでは O_NOFOLLOW 等が 0 になり symlink 拒否が効かないため、fail-closed で拒否する。
        if sys::O_NOFOLLOW == 0 || sys::O_DIRECTORY == 0 {
            return Err(err(
                NetErrorCode::Unimplemented,
                "network store requires O_NOFOLLOW support on this architecture",
            ));
        }
        if !Path::new("/proc/self/fd").is_dir() {
            return Err(err(
                NetErrorCode::Unimplemented,
                "network store requires /proc/self/fd",
            ));
        }
        Ok(())
    }

    fn open_existing_inner(
        state_root: &Path,
        recorder: Arc<dyn NetOpRecorder>,
    ) -> Result<Option<Self>, NetError> {
        Self::check_platform()?;
        let root = match OpenOptions::new()
            .read(true)
            .custom_flags(sys::O_DIRECTORY)
            .open(state_root)
        {
            Ok(f) => Dir { file: f },
            Err(e) if e.raw_os_error() == Some(sys::ENOENT) => return Ok(None),
            Err(e) => return Err(map_io(&e, "failed to open network store state root")),
        };
        let dir = match open_dir_checked(&root.path(NETWORKS_DIR)) {
            Ok(d) => d,
            Err(e) if e.code() == NetErrorCode::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        // 空の `@networks` で `@lock` も無いなら、まだ初期化されていないストア(定義は無い)として扱う。
        match dir.open_regular(LOCK_FILE, false, u64::MAX) {
            Ok(_) => {}
            Err(e) if e.code() == NetErrorCode::NotFound => {
                if dir.entries(SCAN_LIMIT)?.is_empty() {
                    return Ok(None);
                }
                return Err(global_lock_missing_as_data_loss(e));
            }
            Err(e) => return Err(e),
        }
        Ok(Some(Self {
            dir,
            state_root: state_root.to_path_buf(),
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
            recorder,
        }))
    }

    fn open_inner(state_root: &Path, recorder: Arc<dyn NetOpRecorder>) -> Result<Self, NetError> {
        Self::check_platform()?;
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(sys::O_DIRECTORY)
            .open(state_root)
            .map_err(|e| map_io(&e, "failed to open network store state root"))?;
        let root = Dir { file: root };
        let path = root.path(NETWORKS_DIR);
        let created = match DirBuilder::new().mode(DIR_MODE).create(&path) {
            Ok(()) => true,
            Err(e) if e.raw_os_error() == Some(sys::EEXIST) => false,
            Err(e) => return Err(map_io(&e, "failed to create network store directory")),
        };
        if created {
            // umask が読み取りビットを落としていても開けるよう、open より先にパスで権限を整える。
            fs::set_permissions(&path, fs::Permissions::from_mode(DIR_MODE))
                .map_err(|e| map_io(&e, "failed to set network store directory mode"))?;
        }
        let dir = open_dir_checked(&path)?;
        // 全体のロックファイルを検査する（以降の取得は検査つきで開き直す）。作るのは初期化時（新規作成、
        // または中身が空）だけで、項目があるのに欠落している既存ストアは破損として拒否する（fail-closed）。
        let initializing = created || dir.entries(SCAN_LIMIT)?.is_empty();
        dir.open_regular(LOCK_FILE, initializing, u64::MAX)
            .map_err(global_lock_missing_as_data_loss)?;
        // 新規作成した `@networks` のエントリと `@lock` を永続化してから使う。既存でも（別プロセスが
        // 作った直後の可能性があるため）同期する。失敗は握りつぶさず返す（NET-6）。
        sync_init(&root, &dir)?;
        Ok(Self {
            dir,
            state_root: state_root.to_path_buf(),
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
            recorder,
        })
    }

    /// ロック待ちの期限を差し替える（試験用。既定は [`DEFAULT_LOCK_TIMEOUT`]）。
    pub fn with_lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock_timeout = timeout;
        self
    }

    fn lock_global(&self, shared: bool) -> Result<GlobalLockGuard<'_>, NetError> {
        // 欠落を作り直すと旧 inode の保持者と排他が破れるため、通常の取得では作らない。
        let file = self
            .dir
            .open_regular(LOCK_FILE, false, u64::MAX)
            .map_err(global_lock_missing_as_data_loss)?;
        acquire(
            &file,
            shared,
            self.lock_timeout,
            "timed out waiting for the network store lock",
        )?;
        // 取得直後に包む（以降の失敗経路でも明示 unlock で外す。#4514）。
        let file = ExplicitUnlockFile::new(file);
        // 取得までに差し替えられていないか、パスの inode と掴んだ fd を照合する。
        let on_disk = fs::symlink_metadata(self.dir.path(LOCK_FILE))
            .map_err(|e| map_io(&e, "failed to stat network store lock file"))?;
        let held = file
            .as_file()
            .ok_or_else(|| {
                err(
                    NetErrorCode::Internal,
                    "network store lock file is not held",
                )
            })?
            .metadata()
            .map_err(|e| map_io(&e, "failed to stat network store lock file"))?;
        if !same_inode(&on_disk, &held) {
            return Err(err(
                NetErrorCode::Internal,
                "network store lock file was replaced",
            ));
        }
        Ok(GlobalLockGuard {
            store: self,
            file,
            shared,
        })
    }

    /// 全体の共有ロックを取る（期限つき）。
    pub fn lock_global_shared(&self) -> Result<GlobalLockGuard<'_>, NetError> {
        self.lock_global(true)
    }

    /// 全体の排他ロックを取る（期限つき）。
    pub fn lock_global_exclusive(&self) -> Result<GlobalLockGuard<'_>, NetError> {
        self.lock_global(false)
    }

    /// 定義を作る。カーネル資源は作らない。全体の排他ロックの下で、staging に書いてから rename で公開する。
    pub fn create(&self, def: &NetworkDefinition) -> Result<(), NetError> {
        self.create_with_sync(def, &Dir::sync)
    }

    /// [`create`](Self::create) の本体。ディレクトリの同期を差し替えられる（同期失敗の試験用）。
    ///
    /// rename 後の同期に失敗したら公開を巻き戻して（定義を staging 名へ戻して捨てる）失敗を返す。
    /// 永続化を確認できないまま成功を返さず、再試行が `AlreadyExists` にならないようにする（NET-6）。
    fn create_with_sync(
        &self,
        def: &NetworkDefinition,
        sync: &dyn Fn(&Dir) -> Result<(), NetError>,
    ) -> Result<(), NetError> {
        record_net_op(&*self.recorder, NetOpKind::NetworkStoreCreate, || {
            refuse_reserved_name(def.name())?;
            let g = self.lock_global_exclusive()?;
            self.create_locked(&g, def, sync)
        })
    }

    /// 空いている先頭の /24 を pool から選び、`bridge` の定義を作って返す（NET-6・D13）。カーネル資源は作らない。
    ///
    /// - 排他: 不在の確認・使用中の subnet の読み取り・書き込みを、1 回の全体の排他ロックの下で行う
    /// - ホストのアドレス: ホストの IPv4 アドレスを含む /24 は飛ばす（NET-1・#6174）。ぶつかりにくくするだけで、守りではない
    ///   （後から付いたアドレスは見えない）。読めなければ、作成の応答を変えないよう、飛ばさずに選ぶ
    /// - エラー: 予約名はロックを待たずに `InvalidArgument`。同名は `AlreadyExists`、空きが無ければ `ResourceExhausted`。
    ///   読めない定義があれば、その subnet を二重に配らないよう `FailedPrecondition`。どれも何も書かない
    pub fn create_bridge(&self, name: &NetworkName) -> Result<NetworkDefinition, NetError> {
        self.create_bridge_with(name, host_ipv4_addrs)
    }

    /// [`create_bridge`](Self::create_bridge) の本体。ホストのアドレスの読み方を差し替えられる（試験用）。
    fn create_bridge_with(
        &self,
        name: &NetworkName,
        host_addrs: impl FnOnce() -> Result<Vec<Ipv4Addr>, NetError>,
    ) -> Result<NetworkDefinition, NetError> {
        record_net_op(&*self.recorder, NetOpKind::NetworkStoreCreate, || {
            refuse_reserved_name(name)?;
            // ほかの作成を待たせないよう、ロックの前に読む。
            let host_addrs = host_addrs().unwrap_or_default();
            let g = self.lock_global_exclusive()?;
            self.ensure_absent(name.as_str())?;
            let listing = self.list_locked()?;
            if !listing.broken.is_empty() {
                return Err(err(
                    NetErrorCode::FailedPrecondition,
                    "an unreadable network definition hides its subnet",
                ));
            }
            let mut used: Vec<_> = listing
                .definitions
                .iter()
                .filter_map(|d| match d.install() {
                    InstallMode::Bridge { subnet } => Some(*subnet),
                    InstallMode::Pasta => None,
                })
                .collect();
            // このストアの bridge の gateway も含むが、定義の subnet と重なるだけなので、空きは余分に減らない。
            // 別の状態ルートの bridge は定義に無いので、ここで避ける。
            for addr in host_addrs {
                used.push(IpPrefix::new(addr.into(), 32)?);
            }
            let def = NetworkDefinition::bridge(name.as_str(), first_free_subnet(&used)?)?;
            self.create_locked(&g, &def, &Dir::sync)?;
            Ok(def)
        })
    }

    /// 定義を作る処理の本体。全体の排他ロックを保持している呼び出し元が使う（ロックを取り直さない）。
    fn create_locked(
        &self,
        _g: &GlobalLockGuard<'_>,
        def: &NetworkDefinition,
        sync: &dyn Fn(&Dir) -> Result<(), NetError>,
    ) -> Result<(), NetError> {
        let name = def.name().as_str();
        self.sweep_leftovers()?;
        self.ensure_absent(name)?;
        let count = self
            .dir
            .entries(SCAN_LIMIT)?
            .iter()
            .filter(|n| NetworkName::new(n).is_ok() && !is_reserved_network_name(n))
            .count();
        if count >= MAX_NETWORKS {
            return Err(err(
                NetErrorCode::ResourceExhausted,
                "too many networks are defined",
            ));
        }
        let stage = stage_name(STAGING_PREFIX);
        let result = self.write_staging(&stage, def).and_then(|()| {
            // rename は空の既存ディレクトリを置き換えるため、直前に不在を確かめ直す。
            self.ensure_absent(name)?;
            fs::rename(self.dir.path(&stage), self.dir.path(name))
                .map_err(|e| map_io(&e, "failed to publish network definition"))
        });
        let result = result.and_then(|()| {
            sync(&self.dir).inspect_err(|_| {
                // 巻き戻し（ベストエフォート）。戻せなければ定義は見えたままで、再試行は AlreadyExists になる。
                let _ = fs::rename(self.dir.path(name), self.dir.path(&stage));
            })
        });
        if result.is_err() {
            self.discard(&stage);
        }
        result
    }

    fn ensure_absent(&self, name: &str) -> Result<(), NetError> {
        match fs::symlink_metadata(self.dir.path(name)) {
            Ok(_) => Err(err(
                NetErrorCode::AlreadyExists,
                "network is already defined",
            )),
            Err(e) if e.raw_os_error() == Some(sys::ENOENT) => Ok(()),
            Err(e) => Err(map_io(&e, "failed to stat network entry")),
        }
    }

    fn write_staging(&self, stage: &str, def: &NetworkDefinition) -> Result<(), NetError> {
        use std::io::Write;
        let msg = "failed to write network definition";
        DirBuilder::new()
            .mode(DIR_MODE)
            .create(self.dir.path(stage))
            .map_err(|e| map_io(&e, msg))?;
        // umask が読み取りビットを落としていても開けるよう、open より先にパスで権限を整える。
        fs::set_permissions(self.dir.path(stage), fs::Permissions::from_mode(DIR_MODE))
            .map_err(|e| map_io(&e, msg))?;
        let sd = self.dir.open_subdir(stage)?;
        let mut f = sd.open_regular(DEFINITION_FILE, true, u64::MAX)?;
        f.write_all(&def.encode()).map_err(|e| map_io(&e, msg))?;
        f.sync_all().map_err(|e| map_io(&e, msg))?;
        sd.open_regular(LOCK_FILE, true, u64::MAX)?;
        sd.sync()
    }

    /// 自分が作った staging だけを消す（ベストエフォート）。
    fn discard(&self, stage: &str) {
        remove_tree(&self.dir, stage);
    }

    /// クラッシュの残骸（`@staging-*`・`@removing-*`）を掃除する。全体の排他ロックの下でだけ呼ぶ。
    fn sweep_leftovers(&self) -> Result<(), NetError> {
        for n in self.dir.entries(SCAN_LIMIT)? {
            if n.starts_with(STAGING_PREFIX) || n.starts_with(REMOVING_PREFIX) {
                remove_tree(&self.dir, &n);
            }
        }
        Ok(())
    }

    fn read_one(&self, name: &str) -> Result<NetworkDefinition, NetError> {
        let sub = self.dir.open_subdir(name)?;
        read_definition_in(&sub, name)
    }
}

/// ネットワークのディレクトリ `sub` から定義を読む（`read_one` と、ロック保持中の再読み込みの共通本体）。
/// `name` はディレクトリ名で、定義の名前と一致しなければ `DataLoss`。
fn read_definition_in(sub: &Dir, name: &str) -> Result<NetworkDefinition, NetError> {
    // 読み取りでも @lock を検査する（欠落・symlink・権限不正・複数ハードリンクは破損として扱う）。
    sub.open_regular_ro(LOCK_FILE, u64::MAX).map_err(|e| {
        if e.code() == NetErrorCode::NotFound {
            err(NetErrorCode::DataLoss, "network lock file is missing")
        } else {
            e
        }
    })?;
    let mut f = sub
        .open_regular_ro(DEFINITION_FILE, DEFINITION_MAX_BYTES as u64)
        .map_err(|e| {
            if e.code() == NetErrorCode::NotFound {
                err(NetErrorCode::DataLoss, "network definition file is missing")
            } else {
                e
            }
        })?;
    let len = usize::try_from(
        f.metadata()
            .map_err(|e| map_io(&e, "failed to stat network definition"))?
            .len(),
    )
    .map_err(|_| err(NetErrorCode::DataLoss, "network definition is too large"))?;
    // metadata は検査時と別の取得で拡張されうるため、確保は固定上限で頭打ちにする。
    let mut buf = Vec::with_capacity(len.min(DEFINITION_MAX_BYTES));
    (&mut f)
        .take(DEFINITION_MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| map_io(&e, "failed to read network definition"))?;
    if buf.len() != len {
        return Err(err(
            NetErrorCode::DataLoss,
            "network definition changed while reading",
        ));
    }
    let def = NetworkDefinition::decode(&buf)?;
    if def.name().as_str() != name {
        return Err(err(
            NetErrorCode::DataLoss,
            "network definition name does not match its directory",
        ));
    }
    Ok(def)
}

impl NetworkStore {
    /// 定義を 1 件読む。無ければ `NotFound`。
    pub fn get(&self, name: &NetworkName) -> Result<NetworkDefinition, NetError> {
        record_net_op(&*self.recorder, NetOpKind::NetworkStoreGet, || {
            let _g = self.lock_global_shared()?;
            self.read_one(name.as_str())
        })
    }

    /// 全定義を名前順に返す。破損した項目は `broken` に分類つきで載せ、他の定義を隠さない。
    pub fn list(&self) -> Result<NetworkListing, NetError> {
        record_net_op(&*self.recorder, NetOpKind::NetworkStoreList, || {
            let _g = self.lock_global_shared()?;
            self.list_locked()
        })
    }

    /// [`list`](Self::list) の本体。全体のロックを保持している呼び出し元（`GlobalLockGuard::list`）が使う。
    fn list_locked(&self) -> Result<NetworkListing, NetError> {
        let mut names = self.dir.entries(SCAN_LIMIT)?;
        names.sort();
        let mut out = NetworkListing::default();
        for n in names {
            if n == LOCK_FILE || n.starts_with(STAGING_PREFIX) || n.starts_with(REMOVING_PREFIX) {
                continue;
            }
            if NetworkName::new(&n).is_err() || is_reserved_network_name(&n) {
                out.unrecognized += 1;
                continue;
            }
            match self.read_one(&n) {
                Ok(d) => out.definitions.push(d),
                Err(e) => out.broken.push((n, e.code())),
            }
        }
        Ok(out)
    }

    /// 定義を消す。`definition` と `@lock` 以外の項目（メンバー等）があれば `FailedPrecondition`。
    ///
    /// 既知の制約: ネットワークのディレクトリに `@lock` が無い破損エントリ（`list` の `broken` に出る）は
    /// ロックを取れず `NotFound` となり、本メソッドでは回収できない。staging と rename で作成するため
    /// 通常運用では起きず、外部要因の破損に限る。その回収手順は後続 issue（#3067 周辺）で扱う（NET-6）。
    pub fn remove(&self, name: &NetworkName) -> Result<(), NetError> {
        self.remove_with_sync(name, &Dir::sync)
    }

    /// [`remove`](Self::remove) の本体。ディレクトリの同期を差し替えられる（同期失敗の試験用）。
    fn remove_with_sync(
        &self,
        name: &NetworkName,
        sync: &dyn Fn(&Dir) -> Result<(), NetError>,
    ) -> Result<(), NetError> {
        record_net_op(&*self.recorder, NetOpKind::NetworkStoreRemove, || {
            let g = self.lock_global_exclusive()?;
            self.remove_locked(&g, name, sync)
        })
    }

    /// [`remove`](Self::remove) の本体。全体の排他ロックを保持している呼び出し元が使う（ロックを取り直さない）。
    fn remove_locked(
        &self,
        g: &GlobalLockGuard<'_>,
        name: &NetworkName,
        sync: &dyn Fn(&Dir) -> Result<(), NetError>,
    ) -> Result<(), NetError> {
        {
            let n = g.lock_network(name)?;
            n.discard_stale_temps()?;
            // 排他ロックの下で、realized / realized.intent の書き込み残骸（`@tmp-*`）を先に掃除する。
            n.dir.sweep_tmp();
            // 死んだ DNS ヘルパーの制御ソケット（`dns.ctl`）が残っていても、記録が両方無ければ消してから検査する
            // （停止後の残骸が `network rm` を止めない。socket でない・所有者違いは消さず、下の検査が拒否する）。
            n.discard_orphan_dns_control_socket();
            let items = n.dir.entries(NET_DIR_SCAN_LIMIT).map_err(|e| {
                if e.code() == NetErrorCode::ResourceExhausted {
                    err(
                        NetErrorCode::FailedPrecondition,
                        "network has members or pending records",
                    )
                } else {
                    e
                }
            })?;
            // 空の既知ディレクトリ（記録が全部消えた後の残り）は許す。`realized` と中身のあるものは拒否する。
            if items.iter().any(|i| {
                i != DEFINITION_FILE
                    && i != LOCK_FILE
                    && i != dns_control_store::CONTROL_AUDIT_FILE
                    && !matches!(records::is_empty_known_dir(&n.dir, i), Ok(true))
            }) {
                return Err(err(
                    NetErrorCode::FailedPrecondition,
                    "network has members or pending records",
                ));
            }
            let gone = stage_name(REMOVING_PREFIX);
            fs::rename(self.dir.path(name.as_str()), self.dir.path(&gone))
                .map_err(|e| map_io(&e, "failed to remove network definition"))?;
            // 名前が消えたことの永続化を確認するまで中身を消さない。失敗したら名前を戻して失敗を返す
            // （戻せなければ残骸として残り、次の create が掃除する）。
            if let Err(e) = sync(&self.dir) {
                let _ = fs::rename(self.dir.path(&gone), self.dir.path(name.as_str()));
                return Err(e);
            }
            // 名前は原子的に消えた。中身の後始末の失敗は残骸として残り、次の create が掃除する。
            remove_tree(&self.dir, &gone);
            Ok(())
        }
    }
}

/// `parent` 直下の `name` ディレクトリを、既知のファイルとディレクトリ自身だけ消す（ベストエフォート）。
fn remove_tree(parent: &Dir, name: &str) {
    if let Ok(sub) = parent.open_subdir(name) {
        let _ = fs::remove_file(sub.path(DEFINITION_FILE));
        let _ = fs::remove_file(sub.path(LOCK_FILE));
        let _ = fs::remove_file(sub.path(dns_control_store::CONTROL_AUDIT_FILE));
        records::remove_known_dirs(&sub);
    }
    let _ = fs::remove_dir(parent.path(name));
}

impl GlobalLockGuard<'_> {
    fn lock_net(&self, name: &NetworkName, shared: bool) -> Result<NetworkLockGuard<'_>, NetError> {
        // 全体のロックの保持を型で示す（未使用警告の回避と、借用の意図の明示）。
        let _held = &self.file;
        let dir = self.store.dir.open_subdir(name.as_str())?;
        let file = dir.open_regular(LOCK_FILE, false, u64::MAX)?;
        acquire(
            &file,
            shared,
            self.store.lock_timeout,
            "timed out waiting for the network lock",
        )?;
        let file = ExplicitUnlockFile::new(file);
        // 取得までに削除・作り直しされていないか、パスの inode と掴んだ fd を照合する。
        let on_disk = fs::symlink_metadata(dir.path(LOCK_FILE))
            .map_err(|e| map_io(&e, "failed to stat network lock file"))?;
        let held = file
            .as_file()
            .ok_or_else(|| err(NetErrorCode::Internal, "network lock file is not held"))?
            .metadata()
            .map_err(|e| map_io(&e, "failed to stat network lock file"))?;
        if !same_inode(&on_disk, &held) {
            return Err(err(
                NetErrorCode::NotFound,
                "network was replaced or removed",
            ));
        }
        Ok(NetworkLockGuard {
            _global: PhantomData,
            name: name.clone(),
            exclusive: !shared,
            recorder: Arc::clone(&self.store.recorder),
            state_root: self.store.state_root.clone(),
            dir,
            file,
        })
    }

    /// 全定義を名前順に返す（[`NetworkStore::list`] と同じ結果）。すでに全体のロックを持つ呼び出し元用で、
    /// ロックを取り直さない（排他ロックの下で `NetworkStore::list` を呼ぶと自分のロックを待って `Timeout` になる。
    /// 再起動後の `PortRegistry` の組み直しが使う。NET-3・#3362）。
    pub fn list(&self) -> Result<NetworkListing, NetError> {
        record_net_op(&*self.store.recorder, NetOpKind::NetworkStoreList, || {
            self.store.list_locked()
        })
    }

    /// 定義を 1 件読む（[`NetworkStore::get`] と同じ結果）。すでに全体のロックを持つ呼び出し元用で、ロックを
    /// 取り直さない（排他ロックの下で `NetworkStore::get` を呼ぶと自分のロックを待って `Timeout` になる）。
    /// 無ければ `NotFound`。`network rm` の「判定から削除までを排他ロックの下で行う」順序が使う
    /// （NET-6・NET-9・CLI-1・REPAIR-5・#3550）。
    pub fn get(&self, name: &NetworkName) -> Result<NetworkDefinition, NetError> {
        record_net_op(&*self.store.recorder, NetOpKind::NetworkStoreGet, || {
            self.store.read_one(name.as_str())
        })
    }

    /// 定義を消す（[`NetworkStore::remove`] と同じ検査）。すでに全体の**排他**ロックを持つ呼び出し元用で、
    /// ロックを取り直さない。共有ロックのガードからの呼び出しは `FailedPrecondition` で拒否する（#3550）。
    pub fn remove(&self, name: &NetworkName) -> Result<(), NetError> {
        record_net_op(&*self.store.recorder, NetOpKind::NetworkStoreRemove, || {
            if self.shared {
                return Err(err(
                    NetErrorCode::FailedPrecondition,
                    "network removal requires the exclusive store lock",
                ));
            }
            self.store.remove_locked(self, name, &Dir::sync)
        })
    }

    /// ネットワークの排他ロックを取る（期限つき）。無ければ `NotFound`。
    pub fn lock_network(&self, name: &NetworkName) -> Result<NetworkLockGuard<'_>, NetError> {
        self.lock_net(name, false)
    }

    /// ネットワークの共有ロックを取る（期限つき）。無ければ `NotFound`。
    pub fn lock_network_shared(
        &self,
        name: &NetworkName,
    ) -> Result<NetworkLockGuard<'_>, NetError> {
        self.lock_net(name, true)
    }
}

mod records;

impl NetworkLockGuard<'_> {
    /// ロックを保持している fd（保持の証跡。ドロップで解放される）。
    pub fn is_held(&self) -> bool {
        self.file.as_file().is_some_and(|f| f.as_raw_fd() >= 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink_route::IpPrefix;
    use std::net::{IpAddr, Ipv4Addr};
    use std::os::unix::fs::symlink;

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("fc-netstore-{}-{tag}", stage_name("t")));
            DirBuilder::new().mode(0o700).create(&p).unwrap();
            Tmp(p)
        }
        fn nets(&self) -> PathBuf {
            self.0.join("@networks")
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// NET-6: rename 後の同期失敗は呼び出し側へ返し、状態を巻き戻して再試行できる。
    #[test]
    fn net6_3059_sync_failure_is_reported_and_rolled_back() {
        let t = Tmp::new("syncfail");
        let store = NetworkStore::open(&t.0).unwrap();
        let fail = |_: &Dir| Err(err(NetErrorCode::Internal, "injected sync failure"));
        let def = pasta("a");
        assert_eq!(
            code(store.create_with_sync(&def, &fail)),
            NetErrorCode::Internal
        );
        assert_eq!(code(store.get(&nn("a"))), NetErrorCode::NotFound);
        store.create(&def).unwrap();
        assert_eq!(
            code(store.remove_with_sync(&nn("a"), &fail)),
            NetErrorCode::Internal
        );
        // 巻き戻され、定義は読める。再試行で消せる。
        assert_eq!(store.get(&nn("a")).unwrap(), def);
        store.remove(&nn("a")).unwrap();
        assert_eq!(code(store.get(&nn("a"))), NetErrorCode::NotFound);
    }

    /// NET-1・REPAIR-4・#6068: 起こした同期の故障は、途中で落ちても `SyncFault` が解き、同じスレッドの後の同期は通る。
    #[test]
    fn net1_6098_sync_fault_is_cleared_when_the_test_panics() {
        let t = Tmp::new("syncfault");
        let _s = NetworkStore::open(&t.0).unwrap();
        let nets = open_dir_checked(&t.nets()).unwrap();
        let panicked = std::panic::catch_unwind(|| {
            let _fault = SyncFault::on_this_thread();
            fail_syncs_of_for_test(&["@networks"]);
            let e = nets.sync().unwrap_err();
            std::panic::panic_any(e.message().to_owned());
        });
        let message = panicked.unwrap_err().downcast::<String>().unwrap();
        assert_eq!(*message, "injected sync failure");
        nets.sync().unwrap();
    }

    /// NET-6: 初期化の同期は成功時に Ok、fsync できない fd（/dev/null）では Err を返す。
    #[test]
    fn sync_init_ok_and_propagates_failure() {
        let t = Tmp::new("syncinit");
        let _s = NetworkStore::open(&t.0).unwrap();
        let root = open_dir_checked(&t.0).unwrap();
        let nets = open_dir_checked(&t.nets()).unwrap();
        assert!(sync_init(&root, &nets).is_ok());
        let bad = Dir {
            file: File::open("/dev/null").unwrap(),
        };
        assert!(sync_init(&root, &bad).is_err());
        assert!(sync_init(&bad, &nets).is_err());
    }

    /// 複製 fd を残したまま guard を drop したとき、別 OFD の取得が通ることを照合する（陽性対照つき）。
    fn assert_drop_releases_despite_dup(lock_path: &Path, dup: File, drop_guard: impl FnOnce()) {
        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(lock_path)
            .unwrap();
        assert!(matches!(
            probe.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop_guard();
        assert!(probe.try_lock().is_ok());
        probe.unlock().unwrap();
        // 陽性対照: 包まない File は close だけでは複製がある間外れない。
        let plain = OpenOptions::new()
            .read(true)
            .write(true)
            .open(lock_path)
            .unwrap();
        plain.try_lock().unwrap();
        let plain_dup = plain.try_clone().unwrap();
        drop(plain);
        assert!(matches!(
            probe.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(plain_dup);
        drop(dup);
    }

    /// OCI-5・REPAIR-5・#4514: 全体ロックの guard は複製 fd が残っても drop で外れる。
    #[test]
    fn oci5_repair5_4514_global_lock_guard_drop_releases_lock_despite_duplicate_fd() {
        let t = Tmp::new("g4514");
        let s = NetworkStore::open(&t.0).unwrap();
        let g = s.lock_global_exclusive().unwrap();
        let dup = g.file.clone_file_for_test();
        assert_drop_releases_despite_dup(&t.0.join("@networks/@lock"), dup, || drop(g));
    }

    /// OCI-5・REPAIR-5・#4514: ネットワークロックの guard も複製 fd が残っても drop で外れる。
    #[test]
    fn oci5_repair5_4514_network_lock_guard_drop_releases_lock_despite_duplicate_fd() {
        let t = Tmp::new("n4514");
        let s = NetworkStore::open(&t.0).unwrap();
        s.create(&pasta("n1")).unwrap();
        let g = s.lock_global_exclusive().unwrap();
        let ng = g.lock_network(&nn("n1")).unwrap();
        let dup = ng.file.clone_file_for_test();
        assert_drop_releases_despite_dup(&t.nets().join("n1/@lock"), dup, || drop(ng));
    }

    fn nn(s: &str) -> NetworkName {
        NetworkName::new(s).unwrap()
    }
    fn pasta(s: &str) -> NetworkDefinition {
        NetworkDefinition::pasta(s).unwrap()
    }
    fn mode(p: &Path) -> u32 {
        fs::symlink_metadata(p).unwrap().mode() & 0o7777
    }
    fn code<T>(r: Result<T, NetError>) -> NetErrorCode {
        match r {
            Ok(_) => panic!("expected error"),
            Err(e) => e.code(),
        }
    }

    #[test]
    fn net6_3059_create_get_list_and_disk_state() {
        let t = Tmp::new("basic");
        let s = NetworkStore::open(&t.0).unwrap();
        let sub = IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 89, 1, 0)), 24).unwrap();
        s.create(&pasta("zeta")).unwrap();
        s.create(&NetworkDefinition::bridge("alpha", sub).unwrap())
            .unwrap();
        assert_eq!(s.get(&nn("zeta")).unwrap(), pasta("zeta"));
        let l = s.list().unwrap();
        let names: Vec<_> = l.definitions.iter().map(|d| d.name().as_str()).collect();
        assert_eq!(names, ["alpha", "zeta"]);
        assert!(l.broken.is_empty());
        assert_eq!(l.unrecognized, 0);
        let uid = sys::effective_uid();
        assert_eq!(mode(&t.nets()), 0o700);
        assert_eq!(mode(&t.nets().join("zeta")), 0o700);
        for p in [
            t.nets().join("@lock"),
            t.nets().join("zeta/definition"),
            t.nets().join("zeta/@lock"),
        ] {
            let m = fs::symlink_metadata(&p).unwrap();
            assert_eq!(m.mode() & 0o7777, 0o600, "{p:?}");
            assert_eq!(m.uid(), uid);
            assert_eq!(m.nlink(), 1);
        }
        assert_eq!(code(s.create(&pasta("zeta"))), NetErrorCode::AlreadyExists);
        assert_eq!(code(s.get(&nn("nope"))), NetErrorCode::NotFound);
    }

    #[test]
    fn net6_3059_limit_256() {
        let t = Tmp::new("limit");
        let s = NetworkStore::open(&t.0).unwrap();
        for i in 0..MAX_NETWORKS {
            s.create(&pasta(&format!("n{i}"))).unwrap();
        }
        let before = fs::read_dir(t.nets()).unwrap().count();
        assert_eq!(
            code(s.create(&pasta("overflow"))),
            NetErrorCode::ResourceExhausted
        );
        assert_eq!(fs::read_dir(t.nets()).unwrap().count(), before);
    }

    fn bridge_subnet(def: Result<NetworkDefinition, NetError>) -> (String, u8) {
        match def.unwrap().install() {
            InstallMode::Bridge { subnet } => (subnet.addr().to_string(), subnet.prefix_len()),
            InstallMode::Pasta => panic!("expected a bridge definition"),
        }
    }

    /// NET-1・NET-6（#6174）: ホストのアドレスを含む /24 を飛ばす。pool の外のアドレスと、定義済みの bridge の
    /// gateway は空きを減らさない。
    #[test]
    fn net1_6174_create_bridge_skips_subnets_holding_host_addresses() {
        let t = Tmp::new("hostaddr");
        let s = NetworkStore::open(&t.0).unwrap();
        let host: Vec<Ipv4Addr> = [
            [127, 0, 0, 1],
            [10, 88, 0, 1],
            [10, 89, 0, 17],
            [10, 89, 1, 1],
            [10, 89, 3, 255],
        ]
        .map(Ipv4Addr::from)
        .into();
        let front = IpPrefix::new(Ipv4Addr::new(10, 89, 1, 0).into(), 24).unwrap();
        s.create(&NetworkDefinition::bridge("front", front).unwrap())
            .unwrap();
        for (n, addr) in [("a", "10.89.2.0"), ("b", "10.89.4.0")] {
            let def = s.create_bridge_with(&nn(n), || Ok(host.clone()));
            assert_eq!(bridge_subnet(def), (addr.to_owned(), 24), "{n}");
        }
    }

    /// NET-1・NET-6（#6174）: ホストのアドレスを読めなくても失敗にせず、定義だけを見て空きの先頭を取る。
    #[test]
    fn net1_6174_create_bridge_ignores_unreadable_host_addresses() {
        let t = Tmp::new("hostaddrerr");
        let s = NetworkStore::open(&t.0).unwrap();
        let def = s.create_bridge_with(&nn("a"), || Err(err(NetErrorCode::Timeout, "timed out")));
        assert_eq!(bridge_subnet(def), ("10.89.0.0".to_owned(), 24));
    }

    /// NET-1・NET-6（#6174）: 全部の /24 がホストのアドレスを含めば、空きが無いときと同じ失敗で、何も書かない。
    #[test]
    fn net1_6174_create_bridge_exhausted_by_host_addresses_writes_nothing() {
        let t = Tmp::new("hostaddrfull");
        let s = NetworkStore::open(&t.0).unwrap();
        let before = fs::read_dir(t.nets()).unwrap().count();
        let all = || Ok((0..=255).map(|i| Ipv4Addr::new(10, 89, i, 9)).collect());
        let e = s.create_bridge_with(&nn("a"), all).unwrap_err();
        assert_eq!(
            (e.code(), e.message()),
            (
                NetErrorCode::ResourceExhausted,
                "no free subnet in the bridge pool"
            )
        );
        assert_eq!(fs::read_dir(t.nets()).unwrap().count(), before);
    }

    /// NET-1（#6174）: ホストのアドレスは、権限なしで実際のカーネルから読める。
    #[test]
    fn net1_6174_host_addresses_are_readable_without_privileges() {
        assert!(host_ipv4_addrs().unwrap().contains(&Ipv4Addr::LOCALHOST));
    }

    /// NET-6・D13（#5826）: 空き・歯抜けで先頭の /24 を取り、消した subnet を次の作成で再び使う。
    #[test]
    fn net6_5826_create_bridge_takes_first_free_subnet_and_reuses_removed() {
        let t = Tmp::new("pool");
        let s = NetworkStore::open(&t.0).unwrap();
        s.create(&pasta("p")).unwrap();
        let subnet = |n: &str| bridge_subnet(s.create_bridge_with(&nn(n), || Ok(vec![])));
        for (n, addr) in [("a", "10.89.0.0"), ("b", "10.89.1.0"), ("c", "10.89.2.0")] {
            assert_eq!(subnet(n), (addr.to_owned(), 24), "{n}");
        }
        s.remove(&nn("b")).unwrap();
        assert_eq!(subnet("d"), ("10.89.1.0".to_owned(), 24));
        assert_eq!(subnet("e"), ("10.89.3.0".to_owned(), 24));
        assert_eq!(code(s.create_bridge(&nn("a"))), NetErrorCode::AlreadyExists);
        assert_eq!(s.list().unwrap().definitions.len(), 5);
        // カーネル資源の記録（realized）は作らない（D13-2 (i)）。
        let mut items: Vec<_> = fs::read_dir(t.nets().join("a"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        items.sort();
        assert_eq!(items, ["@lock", "definition"]);
    }

    /// NET-6・D13（#5826）: 満杯は件数の上限より前でも `ResourceExhausted` になり、何も書かない。
    #[test]
    fn net6_5826_create_bridge_exhausted_pool_writes_nothing() {
        let t = Tmp::new("poolfull");
        let s = NetworkStore::open(&t.0).unwrap();
        let wide = IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 89, 0, 0)), 16).unwrap();
        s.create(&NetworkDefinition::bridge("wide", wide).unwrap())
            .unwrap();
        let before = fs::read_dir(t.nets()).unwrap().count();
        assert_eq!(
            code(s.create_bridge(&nn("n1"))),
            NetErrorCode::ResourceExhausted
        );
        assert_eq!(fs::read_dir(t.nets()).unwrap().count(), before);
    }

    /// NET-6・REPAIR-5（#5826）: 予約名はロックを待たず、ストアの状態にもよらず `InvalidArgument`。
    #[test]
    fn net6_5826_create_bridge_rejects_reserved_names_before_locking() {
        let t = Tmp::new("poolreserved");
        let s = NetworkStore::open(&t.0)
            .unwrap()
            .with_lock_timeout(Duration::from_millis(50));
        let holder = NetworkStore::open(&t.0).unwrap();
        let _g = holder.lock_global_exclusive().unwrap();
        for name in crate::network_store::RESERVED_NETWORK_NAMES {
            let e = s.create_bridge(&nn(name)).unwrap_err();
            assert_eq!(
                (e.code(), e.message()),
                (NetErrorCode::InvalidArgument, "network name is reserved"),
                "{name}"
            );
        }
    }

    /// NET-6・SEC-1（#5826）: 読めない定義があると、subnet を二重に配らないよう何も書かずに拒否する。pasta の作成は通る。
    #[test]
    fn net6_5826_create_bridge_refuses_while_a_definition_is_unreadable() {
        let t = Tmp::new("poolbroken");
        let s = NetworkStore::open(&t.0).unwrap();
        s.create_bridge(&nn("a")).unwrap();
        fs::write(t.nets().join("a/definition"), b"garbage").unwrap();
        assert_eq!(
            code(s.create_bridge(&nn("b"))),
            NetErrorCode::FailedPrecondition
        );
        assert_eq!(code(s.get(&nn("b"))), NetErrorCode::NotFound);
        s.create(&pasta("b")).unwrap();
    }

    /// NET-6・NET-9・REPAIR-5（#3550）: 排他ガードの下で get → remove が自己デッドロックせず成功し、
    /// 共有ガードからの remove は定義を消さずに `FailedPrecondition` で拒否する。
    #[test]
    fn net6_3550_guard_get_and_remove_under_held_lock() {
        let t = Tmp::new("guardrm");
        let s = NetworkStore::open(&t.0)
            .unwrap()
            .with_lock_timeout(Duration::from_millis(300));
        s.create(&pasta("a")).unwrap();
        {
            let g = s.lock_global_shared().unwrap();
            assert_eq!(g.get(&nn("a")).unwrap(), pasta("a"));
            assert_eq!(code(g.remove(&nn("a"))), NetErrorCode::FailedPrecondition);
            assert_eq!(code(g.get(&nn("zz"))), NetErrorCode::NotFound);
        }
        assert_eq!(s.get(&nn("a")).unwrap(), pasta("a"));
        {
            let g = s.lock_global_exclusive().unwrap();
            assert_eq!(g.get(&nn("a")).unwrap(), pasta("a"));
            g.remove(&nn("a")).unwrap();
            assert_eq!(code(g.get(&nn("a"))), NetErrorCode::NotFound);
        }
        assert_eq!(code(s.get(&nn("a"))), NetErrorCode::NotFound);
    }

    #[test]
    fn net6_3059_remove() {
        let t = Tmp::new("remove");
        let s = NetworkStore::open(&t.0).unwrap();
        assert_eq!(code(s.remove(&nn("x"))), NetErrorCode::NotFound);
        s.create(&pasta("x")).unwrap();
        fs::create_dir(t.nets().join("x/members")).unwrap();
        assert_eq!(code(s.remove(&nn("x"))), NetErrorCode::FailedPrecondition);
        assert!(s.get(&nn("x")).is_ok());
        fs::remove_dir(t.nets().join("x/members")).unwrap();
        s.remove(&nn("x")).unwrap();
        assert_eq!(code(s.get(&nn("x"))), NetErrorCode::NotFound);
        let left: Vec<_> = fs::read_dir(t.nets())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(left, ["@lock"]);
    }

    #[test]
    fn net6_3059_fail_closed_on_violations() {
        // @networks が 0755
        let t = Tmp::new("mode");
        NetworkStore::open(&t.0).unwrap();
        fs::set_permissions(t.nets(), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            code(NetworkStore::open(&t.0)),
            NetErrorCode::PermissionDenied
        );
        // @networks が symlink
        let t = Tmp::new("link");
        let other = Tmp::new("linkdst");
        symlink(&other.0, t.nets()).unwrap();
        assert_eq!(
            code(NetworkStore::open(&t.0)),
            NetErrorCode::FailedPrecondition
        );

        let t = Tmp::new("entries");
        let s = NetworkStore::open(&t.0).unwrap();
        for n in ["a", "b", "c", "d", "e", "f", "g"] {
            s.create(&pasta(n)).unwrap();
        }
        let def = |n: &str| t.nets().join(n).join("definition");
        // <name> が symlink
        fs::rename(t.nets().join("a"), t.nets().join("a-real")).unwrap();
        symlink(t.nets().join("a-real"), t.nets().join("a")).unwrap();
        assert_eq!(code(s.get(&nn("a"))), NetErrorCode::FailedPrecondition);
        // definition が symlink
        fs::rename(def("b"), t.nets().join("b/def2")).unwrap();
        symlink(t.nets().join("b/def2"), def("b")).unwrap();
        assert_eq!(code(s.get(&nn("b"))), NetErrorCode::FailedPrecondition);
        // definition が 0644
        fs::set_permissions(def("c"), fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(code(s.get(&nn("c"))), NetErrorCode::PermissionDenied);
        // ハードリンク
        fs::hard_link(def("d"), t.0.join("hl")).unwrap();
        assert_eq!(code(s.get(&nn("d"))), NetErrorCode::FailedPrecondition);
        // ディレクトリ
        fs::remove_file(def("e")).unwrap();
        fs::create_dir(def("e")).unwrap();
        assert_eq!(code(s.get(&nn("e"))), NetErrorCode::FailedPrecondition);
        // 4097 バイト
        fs::write(def("f"), vec![b'a'; 4097]).unwrap();
        fs::set_permissions(def("f"), fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(code(s.get(&nn("f"))), NetErrorCode::DataLoss);
        // 中の名前とディレクトリ名の不一致
        fs::write(def("g"), pasta("other").encode()).unwrap();
        assert_eq!(code(s.get(&nn("g"))), NetErrorCode::DataLoss);

        // list は破損を分類つきで出し、残りを隠さない
        let l = s.list().unwrap();
        assert!(l.definitions.is_empty());
        let broken: std::collections::BTreeMap<_, _> = l.broken.into_iter().collect();
        assert_eq!(broken["a"], NetErrorCode::FailedPrecondition);
        assert_eq!(broken["c"], NetErrorCode::PermissionDenied);
        assert_eq!(broken["f"], NetErrorCode::DataLoss);
        assert_eq!(broken["g"], NetErrorCode::DataLoss);
    }

    #[test]
    fn net6_3059_lock_file_violations() {
        let t = Tmp::new("lockfile");
        let s = NetworkStore::open(&t.0).unwrap();
        s.create(&pasta("n1")).unwrap();
        s.create(&pasta("n2")).unwrap();
        // ネットワークの @lock が nlink 2
        fs::hard_link(t.nets().join("n1/@lock"), t.0.join("hl")).unwrap();
        let g = s.lock_global_exclusive().unwrap();
        assert_eq!(
            code(g.lock_network(&nn("n1"))),
            NetErrorCode::FailedPrecondition
        );
        // ネットワークの @lock が symlink
        fs::remove_file(t.nets().join("n2/@lock")).unwrap();
        symlink("/dev/null", t.nets().join("n2/@lock")).unwrap();
        assert_eq!(
            code(g.lock_network(&nn("n2"))),
            NetErrorCode::FailedPrecondition
        );
        drop(g);
        // 全体の @lock が symlink / nlink 2
        fs::remove_file(t.nets().join("@lock")).unwrap();
        symlink("/dev/null", t.nets().join("@lock")).unwrap();
        assert_eq!(
            code(s.lock_global_shared()),
            NetErrorCode::FailedPrecondition
        );
        fs::remove_file(t.nets().join("@lock")).unwrap();
        fs::write(t.nets().join("@lock"), b"").unwrap();
        fs::set_permissions(t.nets().join("@lock"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::hard_link(t.nets().join("@lock"), t.0.join("hl2")).unwrap();
        assert_eq!(
            code(s.lock_global_shared()),
            NetErrorCode::FailedPrecondition
        );
    }

    /// NET-6: 読み取りでもネットワークの @lock の破損を検出する（get はエラー、list は broken）。
    #[test]
    fn net6_3059_read_detects_broken_lock() {
        let t = Tmp::new("readlock");
        let s = NetworkStore::open(&t.0).unwrap();
        s.create(&pasta("n1")).unwrap();
        s.create(&pasta("n2")).unwrap();
        fs::remove_file(t.nets().join("n1/@lock")).unwrap();
        fs::remove_file(t.nets().join("n2/@lock")).unwrap();
        symlink("/dev/null", t.nets().join("n2/@lock")).unwrap();
        assert_eq!(code(s.get(&nn("n1"))), NetErrorCode::DataLoss);
        assert_eq!(code(s.get(&nn("n2"))), NetErrorCode::FailedPrecondition);
        let l = s.list().unwrap();
        assert!(l.definitions.is_empty());
        assert_eq!(
            l.broken,
            vec![
                ("n1".to_string(), NetErrorCode::DataLoss),
                ("n2".to_string(), NetErrorCode::FailedPrecondition)
            ]
        );
    }

    /// REPAIR-4: 各操作の結果（成功・失敗）が記録される。
    #[test]
    fn net6_3059_operations_are_recorded() {
        use crate::instrument::{NetOpOutcome, testing::Collect};
        let t = Tmp::new("recorded");
        let c = Arc::new(Collect::default());
        let s = NetworkStore::open_with_recorder(&t.0, c.clone()).unwrap();
        s.create(&pasta("n1")).unwrap();
        assert!(s.create(&pasta("n1")).is_err());
        s.get(&nn("n1")).unwrap();
        s.list().unwrap();
        s.remove(&nn("n1")).unwrap();
        assert!(s.get(&nn("n1")).is_err());
        use NetOpKind as K;
        use NetOpOutcome::{Failure as F, Success as S};
        assert_eq!(
            c.kinds(),
            vec![
                (K::NetworkStoreOpen, S),
                (K::NetworkStoreCreate, S),
                (K::NetworkStoreCreate, F),
                (K::NetworkStoreGet, S),
                (K::NetworkStoreList, S),
                (K::NetworkStoreRemove, S),
                (K::NetworkStoreGet, F),
            ]
        );
    }

    #[test]
    fn net6_3059_leftovers_and_unrecognized() {
        let t = Tmp::new("sweep");
        let s = NetworkStore::open(&t.0).unwrap();
        s.create(&pasta("keep")).unwrap();
        let st = t.nets().join("@staging-x");
        DirBuilder::new().mode(0o700).create(&st).unwrap();
        fs::write(st.join("definition"), b"x").unwrap();
        fs::write(st.join("@lock"), b"").unwrap();
        for d in ["Bad_Name", "none"] {
            DirBuilder::new()
                .mode(0o700)
                .create(t.nets().join(d))
                .unwrap();
        }
        let l = s.list().unwrap();
        assert_eq!(l.definitions.len(), 1);
        assert_eq!(l.unrecognized, 2);
        assert!(st.exists(), "list must not sweep");
        s.create(&pasta("other")).unwrap();
        assert!(!st.exists());
    }

    #[test]
    fn net6_3059_lock_timeout_and_order() {
        let t = Tmp::new("lock");
        let s = NetworkStore::open(&t.0)
            .unwrap()
            .with_lock_timeout(Duration::from_millis(50));
        s.create(&pasta("n1")).unwrap();
        s.create(&pasta("n2")).unwrap();
        {
            let _a = s.lock_global_exclusive().unwrap();
            let t0 = Instant::now();
            let e = s.lock_global_shared().unwrap_err();
            assert_eq!(e.code(), NetErrorCode::Timeout);
            assert_eq!(e.message(), "timed out waiting for the network store lock");
            assert!(t0.elapsed() >= Duration::from_millis(50));
        }
        {
            let a = s.lock_global_shared().unwrap();
            let b = s.lock_global_shared().unwrap();
            assert_eq!(code(s.lock_global_exclusive()), NetErrorCode::Timeout);
            drop((a, b));
        }
        // 全体 → ネットワークの順で保持している間、別 open の全体ロックは待たされる。
        let ga = s.lock_global_exclusive().unwrap();
        let _na = ga.lock_network(&nn("n1")).unwrap();
        let s2 = NetworkStore::open(&t.0)
            .unwrap()
            .with_lock_timeout(Duration::from_millis(50));
        // 別 open の B は全体のロック（A が保持）で待たされる。
        assert_eq!(
            s2.lock_global_shared().unwrap_err().message(),
            "timed out waiting for the network store lock"
        );
    }

    #[test]
    fn net6_3059_network_lock_message_and_default_timeout() {
        let t = Tmp::new("netlock");
        let s = NetworkStore::open(&t.0)
            .unwrap()
            .with_lock_timeout(Duration::from_millis(50));
        s.create(&pasta("n1")).unwrap();
        s.create(&pasta("n2")).unwrap();
        // ネットワークのロックだけを別の fd で保持する（全体は取らない）。
        let held = {
            let d = s.dir.open_subdir("n1").unwrap();
            let f = d.open_regular(LOCK_FILE, false, u64::MAX).unwrap();
            f.try_lock().unwrap();
            f
        };
        let g = s.lock_global_exclusive().unwrap();
        let e = g.lock_network(&nn("n1")).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::Timeout);
        assert_eq!(e.message(), "timed out waiting for the network lock");
        assert!(g.lock_network(&nn("n2")).is_ok());
        drop(g);
        drop(held);

        // 既定の期限は 5 秒。
        let s = NetworkStore::open(&t.0).unwrap();
        let _a = s.lock_global_exclusive().unwrap();
        let s2 = NetworkStore::open(&t.0).unwrap();
        let t0 = Instant::now();
        assert_eq!(code(s2.lock_global_shared()), NetErrorCode::Timeout);
        let el = t0.elapsed();
        assert!(
            el >= Duration::from_secs(5) && el < Duration::from_secs(8),
            "{el:?}"
        );
    }

    /// NET-6: 項目があるストアで全体の @lock が欠落したら、取得も open も再作成せず失敗する（fail-closed）。
    #[test]
    fn net6_3059_missing_global_lock_is_not_recreated() {
        let t = Tmp::new("lockgone");
        let s = NetworkStore::open(&t.0).unwrap();
        s.create(&NetworkDefinition::pasta("alpha").unwrap())
            .unwrap();
        fs::remove_file(s.dir.path(LOCK_FILE)).unwrap();
        assert_eq!(code(s.lock_global_exclusive()), NetErrorCode::DataLoss);
        assert_eq!(code(NetworkStore::open(&t.0)), NetErrorCode::DataLoss);
        assert!(!s.dir.path(LOCK_FILE).exists());
    }

    /// NET-6・CLI-1(#3329): 状態ルートも `@networks` も無ければ `None` で、何も作らない。
    #[test]
    fn net6_3329_open_existing_absent_creates_nothing() {
        let t = Tmp::new("exabsent");
        assert!(NetworkStore::open_existing(&t.0).unwrap().is_none());
        assert!(fs::symlink_metadata(t.nets()).is_err());
        let missing = t.0.join("no-such-root");
        assert!(NetworkStore::open_existing(&missing).unwrap().is_none());
        assert!(fs::symlink_metadata(&missing).is_err());
        // 空の `@networks` で `@lock` が無いときも `None` で、`@lock` を作らない。
        DirBuilder::new().mode(0o700).create(t.nets()).unwrap();
        assert!(NetworkStore::open_existing(&t.0).unwrap().is_none());
        assert!(fs::symlink_metadata(t.nets().join("@lock")).is_err());
    }

    /// NET-6(#3329): `open` で作った既存のストアは読める。
    #[test]
    fn net6_3329_open_existing_reads_definition() {
        let t = Tmp::new("exread");
        NetworkStore::open(&t.0)
            .unwrap()
            .create(&pasta("web"))
            .unwrap();
        let s = NetworkStore::open_existing(&t.0).unwrap().expect("some");
        assert_eq!(s.get(&nn("web")).unwrap(), pasta("web"));
        assert_eq!(code(s.get(&nn("nope"))), NetErrorCode::NotFound);
    }

    /// NET-6・SEC-1(#3329): 権限・symlink・`@lock` 欠落の違反は `open` と同じ分類で拒否する。
    #[test]
    fn net6_3329_open_existing_fail_closed_on_violations() {
        let t = Tmp::new("exmode");
        NetworkStore::open(&t.0).unwrap();
        fs::set_permissions(t.nets(), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            code(NetworkStore::open_existing(&t.0)),
            NetErrorCode::PermissionDenied
        );
        let t = Tmp::new("exlink");
        let other = Tmp::new("exlinkdst");
        symlink(&other.0, t.nets()).unwrap();
        assert_eq!(
            code(NetworkStore::open_existing(&t.0)),
            NetErrorCode::FailedPrecondition
        );
        // 項目があるのに `@lock` が無い。
        let t = Tmp::new("exlock");
        NetworkStore::open(&t.0)
            .unwrap()
            .create(&pasta("a"))
            .unwrap();
        fs::remove_file(t.nets().join("@lock")).unwrap();
        assert_eq!(
            code(NetworkStore::open_existing(&t.0)),
            NetErrorCode::DataLoss
        );
    }
}

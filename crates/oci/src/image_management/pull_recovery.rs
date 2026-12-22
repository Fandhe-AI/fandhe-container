//! クラッシュで残った pull のリース・ステージングの回収 GC（OCI-7・TASK-183.11.2・MS-4）。
//!
//! pull は `<root>/staging/<pull-id>/` に新規 blob を書き（`pull` モジュール）、その間 `@pull.lock`
//! （[`PULL_LOCK_FILE_NAME`]）の OS 排他ロックを保持する。クラッシュ・drop で OS がロックを解放するため、
//! [`ImageStore::recover_stale_pulls`] はロックを取れた pull ID を「pull プロセスの不在を確認できた」ものとして、
//! ステージングの削除と同一プロセス内に残ったリースの解放を行う。
//!
//! # 判定の規則（誤る方向は「余分に残す」側だけ。OCI-7）
//!
//! - ロックを取れた: 不在を確認できた。回収する。
//! - ロックが取れない（`WouldBlock`）: pull は生きている。残す。
//! - ロックファイルが無い・通常ファイルでない（symlink を含む）・開けない・差し替えを検出・ロック API の失敗:
//!   確認できない。残す。
//! - pull の終了（公開・中止・drop）と本 GC の判定後は、ロックを明示的に外す（`flock_release`）。close だけでは、
//!   他スレッドの spawn が fork から exec までの間に持つ複製 fd にロックが残り、終わった pull を「生きている」と
//!   誤判定する。
//! - PID の生存確認は使わない。PID の再利用や PID namespace 越しに「不在」と誤判定しうるため。
//!
//! # 排他の規律
//!
//! - `begin_pull` はストアの排他区間（[`ImageStore::lock`]）の内側でロックファイルの作成とロックまでを済ませ、
//!   本 GC も判定（ロックの試行）とリースの解放を同じ排他区間で行う。「作成途中でまだロックされていない」
//!   ロックファイルを誤って回収することはない。
//! - 回収の削除も排他区間を保持したまま行う（`abort` / `publish` も自分のステージングの削除が終わるまで保持）。
//!   手放すと別の GC が同じ残骸を確定し、先行の削除後に `begin_pull` が同 ID で作った新しいステージングを遅れて消す。
//! - `abort` は排他を取れなければステージングを消さずエラーを返す（残骸は本 GC が回収し、メモリに残ったリースも解放する）。
//!
//! # 前提
//!
//! - いつ呼んでも生きている pull を壊さない（想定の呼び出しは再起動時）。ロックはローカルファイルシステムの
//!   OS ロック前提で、NFS 等での意味は保証しない。root は所有者専用である前提で、ロックファイルは symlink を辿らず、
//!   unix では開いた後に dev / inode を照合して差し替えを検出する（`store` の `@lock` と同じ）。
//! - staging の走査・判定・削除は、検査済み root を保持する `RootHandle` の fd 起点（`root_handle::StagingDir` /
//!   `PullDir`。Linux の x86_64 / aarch64。それ以外はパス起点）。入口の再検査の後に root が差し替えられても、
//!   削除は検査済みの実体にだけ届き、おとりの同名の残骸には触れない（OCI-7・SEC-1）。
//!
//! # 回収の順序・永続化
//!
//! - 生存判定の証跡 `@pull.lock` は最後に消す。他の子エントリを先に消し、1 つでも失敗したら `@pull.lock` を残して
//!   失敗として返す（次回も再試行できる）。`@pull.lock` を消した後のクラッシュ・`rmdir` 失敗で残った空ディレクトリは、
//!   作成がストア排他の内側のため「作成途中」にならず、排他下で見たら不在として回収する。
//! - リースは `@image-inventory.json` に永続化され排他取得のたびに読み直されるため、別プロセスの pull が残した
//!   リースも不在の確認後に解放して保存する。解放の保存に失敗したら、その pull のステージングは消さずに
//!   `failed` へ積む（不変条件: 永続化済みのリースがあれば `staging/<id>` がある）。
//!
//! 既知の残り（「余分に残す」側）: `staging/<id>` が無いのに永続化されたリースは、ステージングを手がかりにする本 GC
//! では解放されない（リースは `begin_pull` が `staging/<id>` を作って fsync した後にだけ永続化され、消すのは
//! `abort` / `publish` / 本 GC だけ）。外部から消された場合は不在を確認できないため解放しない（OCI-7。回復は
//! ストアの作り直し。`docs/design/pull-inventory-wiring.md`）。`@pull.lock` を持たない空でないステージングも回収されない。
//!
//! 起動時の呼び出しは plugin-cri の `serve` が行う（`adapter::recover_stale_image_pulls_in`）。CLI は呼ばない
//! （同じ root を使う plugin-cri の次回の起動で回収される）。結果は構造化された戻り値で返す。

use std::ffi::OsStr;
use std::fs::TryLockError;

use super::pull::{PULL_LOCK_FILE_NAME, UNPACK_DIR_NAME};
use super::root_handle::{PullDir, StagingDir};
use super::{ImageStore, MAX_CACHE_SCAN_ENTRIES, PullId};
use crate::error::{OciError, OciErrorCode};
use crate::flock_release::ExplicitUnlockFile;
use crate::instrument::{OciOpKind, record_oci_op};

/// [`ImageStore::recover_stale_pulls`] の結果。各一覧は pull ID の昇順で決定的（将来の拡張に備え非網羅）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StalePullRecovery {
    reclaimed: Vec<PullId>,
    released_leases: Vec<(PullId, usize)>,
    kept_live: Vec<PullId>,
    kept_undetermined: Vec<PullId>,
    failed: Vec<(PullId, OciErrorCode)>,
    foreign_entries: usize,
}

impl StalePullRecovery {
    /// ステージングを消した pull ID。
    pub fn reclaimed(&self) -> &[PullId] {
        &self.reclaimed
    }

    /// 解放したリースの件数（0 件は含まない）。
    pub fn released_leases(&self) -> &[(PullId, usize)] {
        &self.released_leases
    }

    /// ロックが保持されている（pull が生きている）ため残した pull ID。
    pub fn kept_live(&self) -> &[PullId] {
        &self.kept_live
    }

    /// 不在を確認できなかったため残した pull ID。
    pub fn kept_undetermined(&self) -> &[PullId] {
        &self.kept_undetermined
    }

    /// 不在を確認できたがステージングの削除に失敗した pull ID と失敗の code（残置は余分に残す側）。
    pub fn failed(&self) -> &[(PullId, OciErrorCode)] {
        &self.failed
    }

    /// 触らなかったエントリ数（不正な名前・通常ディレクトリ以外）。
    pub fn foreign_entries(&self) -> usize {
        self.foreign_entries
    }
}

/// pull 1 件の判定。`Absent` だけがロックを持ったまま回収へ進む。
enum PullLiveness {
    Live,
    Absent(Option<ExplicitUnlockFile>),
    Undetermined,
}

/// `<pull dir>/@pull.lock` のロックを試して pull の生存を判定する。確認できなければ `Undetermined`。
fn probe_pull(dir: &PullDir) -> PullLiveness {
    let pre = match dir.stat_name(PULL_LOCK_FILE_NAME) {
        Ok(Some(m)) if m.is_file() => m,
        // 回収の途中で `@pull.lock` を消した後に落ちた残骸。排他下の空ディレクトリは不在とみなす。
        Ok(None) => {
            return match dir.list_names(1) {
                Ok(names) if names.is_empty() => PullLiveness::Absent(None),
                _ => PullLiveness::Undetermined,
            };
        }
        _ => return PullLiveness::Undetermined,
    };
    // 作成はしない（無ければ確認できない扱い）。symlink は辿らない。
    let file = match dir.open_lock_for_probe(PULL_LOCK_FILE_NAME) {
        Ok(f) => f,
        Err(_) => return PullLiveness::Undetermined,
    };
    let post = match file.metadata() {
        Ok(m) if m.is_file() => m,
        _ => return PullLiveness::Undetermined,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return PullLiveness::Undetermined;
        }
    }
    #[cfg(not(unix))]
    let _ = (&pre, &post);
    match file.try_lock() {
        Ok(()) => PullLiveness::Absent(Some(ExplicitUnlockFile::new(file))),
        Err(TryLockError::WouldBlock) => PullLiveness::Live,
        Err(TryLockError::Error(_)) => PullLiveness::Undetermined,
    }
}

/// 回収対象と確定したステージングを消す。`@pull.lock` は最後に消し、それ以前に失敗したら残して返す
/// （部分削除の後も次回の判定・再試行ができるように。モジュール doc「回収の順序」）。
///
/// pull 自身の abort / publish 後の後始末（`pull` モジュールの `remove_staging`）も同じ関数を使い、
/// 通常の後始末の中断でも証跡を失わず本 GC が回収できるようにする（OCI-7）。`staging` は検査済み root の
/// fd 起点で開いたもの。ディレクトリが無ければ成功、symlink・非ディレクトリなら `FailedPrecondition`。
pub(super) fn reclaim_dir(
    staging: &StagingDir,
    id: &PullId,
    unpack: &UnpackRemoval<'_>,
) -> Result<(), OciErrorCode> {
    reclaim_dir_with(staging, id, &|dir, name| {
        if name != OsStr::new(UNPACK_DIR_NAME) {
            return remove_entry(dir, name);
        }
        match unpack {
            UnpackRemoval::Host => remove_entry(dir, name),
            UnpackRemoval::Keep => Err(std::io::ErrorKind::PermissionDenied.into()),
            UnpackRemoval::Delegate(f) => {
                f(&StalePullDir { dir }).map_err(|_| std::io::ErrorKind::Other.into())
            }
        }
    })
}

/// 回収・中断で `staging/<id>/unpack`（展開の作業領域）を消す手段（OCI-7・SEC-5）。
///
/// - 理由: 範囲写像（`ChownInUserNamespace`）で展開した木は subuid 所有になりうる。このプロセスの権限で消すと
///   消せる所だけ消して残骸を壊すため、呼び出し側が展開設定から選ぶ（`Delegate` の失敗で `Host` へ縮退しない）
/// - `Keep`・`Delegate` の失敗: `unpack` に触れず、staging を `@pull.lock` ごと残す（次の回収で再試行できる）
/// - 範囲写像か否かを木から見分けない。範囲写像の行を後で外した構成は `Host` を選び、subuid 所有の木は `EPERM`
///   で消せず毎回失敗に残る（消し方を推測で選ばない。plugin-cri の `rootfs_reclaim` と同じ扱い）
#[non_exhaustive]
pub enum UnpackRemoval<'a> {
    /// このプロセスの権限で消す（範囲写像でない構成。既定）。
    Host,
    /// 消さない（範囲写像なのに user namespace で消す手段が無い）。
    Keep,
    /// 渡した関数に消させる（範囲写像）。関数は [`StalePullDir`] の fd 直下の `unpack` だけを消し、パスを組み立てて
    /// 開き直さないこと（おとりへ届かない。SEC-1）。
    Delegate(&'a dyn Fn(&StalePullDir<'_>) -> Result<(), OciErrorCode>),
}

/// [`UnpackRemoval::Delegate`] へ渡す、回収対象と確定して開いた `staging/<id>`。
pub struct StalePullDir<'a> {
    // 読むのは Linux x86_64 / aarch64 だけの `as_fd`。ほかのターゲットでは公開せず、読み手が無い。
    #[cfg_attr(
        not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )),
        allow(dead_code)
    )]
    dir: &'a PullDir,
}

impl StalePullDir<'_> {
    /// 開いた `staging/<id>` の fd（Linux x86_64 / aarch64 のみ）。user namespace の helper へ親として渡す。
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.dir.as_fd()
    }
}

/// 子エントリ 1 件の削除（ディレクトリは再帰）。
fn remove_entry(dir: &PullDir, name: &OsStr) -> std::io::Result<()> {
    dir.remove_child_tree(name)
}

/// [`reclaim_dir`] の本体。子エントリの削除手段を差し替えられる（削除失敗の注入試験用）。
fn reclaim_dir_with(
    staging: &StagingDir,
    id: &PullId,
    remove: &dyn Fn(&PullDir, &OsStr) -> std::io::Result<()>,
) -> Result<(), OciErrorCode> {
    let dir = match staging.open_pull_dir(id) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
            return Err(OciErrorCode::FailedPrecondition);
        }
        Err(_) => return Err(OciErrorCode::Internal),
    };
    // 子の列挙は上限を 1 件超えて読み、超過を検出したら何も消さず `@pull.lock` ごと残す（確認できなければ
    // 残す。未列挙の子が残ったままロックだけ消すと次回の probe_pull が Undetermined になり再回収できない。OCI-7）。
    let names = dir
        .list_names(MAX_CACHE_SCAN_ENTRIES + 1)
        .map_err(|_| OciErrorCode::Internal)?;
    if names.len() > MAX_CACHE_SCAN_ENTRIES {
        return Err(OciErrorCode::ResourceExhausted);
    }
    let mut failed = false;
    for name in names {
        if name == PULL_LOCK_FILE_NAME {
            continue;
        }
        match remove(&dir, &name) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => failed = true,
        }
    }
    if failed {
        return Err(OciErrorCode::Internal);
    }
    match dir.unlink(PULL_LOCK_FILE_NAME) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(OciErrorCode::Internal),
    }
    match staging.remove_pull_dir(id) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(OciErrorCode::Internal),
    }
}

fn scan_err(msg: &str) -> OciError {
    OciError::new(OciErrorCode::Internal, msg)
}

impl ImageStore {
    /// クラッシュで残った pull のリースとステージングを、pull プロセスの不在を確認できたものに限って回収する
    /// （OCI-7・TASK-183.11.2）。
    ///
    /// 排他の取得が失敗したら何も触らずエラーを返す。`staging` が symlink・非ディレクトリなら
    /// `FailedPrecondition`、エントリ数が `MAX_CACHE_SCAN_ENTRIES` を超えたら（何も消す前に）`ResourceExhausted`。
    /// 判定の規則と排他の規律はモジュール doc を参照。
    ///
    /// 操作全体の成否と所要時間を記録する（REPAIR-4）。一部のステージング削除が失敗した場合（`failed()` が
    /// 空でない）は、結果を `Ok` で返しつつ記録上は最初の失敗の code で失敗として数える。
    pub fn recover_stale_pulls(&self) -> Result<StalePullRecovery, OciError> {
        self.recover_stale_pulls_with(&UnpackRemoval::Host)
    }

    /// [`Self::recover_stale_pulls`] の `unpack/` の消し方を選べる形（範囲写像の構成。[`UnpackRemoval`]）。
    pub fn recover_stale_pulls_with(
        &self,
        unpack: &UnpackRemoval<'_>,
    ) -> Result<StalePullRecovery, OciError> {
        let mut out: Option<StalePullRecovery> = None;
        let r = record_oci_op(self.recorder(), OciOpKind::RecoverStalePulls, || {
            let res = self.recover_stale_pulls_inner(unpack)?;
            let partial = res.failed.first().map(|(_, c)| *c);
            out = Some(res);
            match partial {
                Some(code) => Err(OciError::new(code, "failed to remove some stale staging")),
                None => Ok(()),
            }
        });
        match (out, r) {
            (Some(res), _) => Ok(res),
            (None, Err(e)) => Err(e),
            (None, Ok(())) => Err(scan_err("recovery result missing")),
        }
    }

    fn recover_stale_pulls_inner(
        &self,
        unpack: &UnpackRemoval<'_>,
    ) -> Result<StalePullRecovery, OciError> {
        let mut result = StalePullRecovery::default();

        let mut guard = self.lock()?;
        // 検査済み root の fd 起点で `staging` を開く（symlink・非ディレクトリは辿らず拒否。#2694）。
        let staging = match self
            .handle()
            .open_staging_dir("staging is not a plain directory")?
        {
            Some(s) => s,
            None => return Ok(result),
        };
        // 上限を 1 件超えて読み、超過を検出したら何も消す前に拒否する。
        let names = staging
            .list_names(MAX_CACHE_SCAN_ENTRIES + 1)
            .map_err(|_| scan_err("failed to read staging directory"))?;
        if names.len() > MAX_CACHE_SCAN_ENTRIES {
            return Err(OciError::new(
                OciErrorCode::ResourceExhausted,
                "too many entries in staging directory",
            ));
        }
        let mut ids: Vec<PullId> = Vec::new();
        for name in names {
            let id = name.to_str().and_then(|n| PullId::new(n).ok());
            let is_dir = staging
                .stat_name(&name)
                .ok()
                .flatten()
                .is_some_and(|m| m.is_dir());
            match id {
                Some(id) if is_dir => ids.push(id),
                _ => result.foreign_entries += 1,
            }
        }
        ids.sort();

        // 1 件ずつ「判定 → リース解放 → ハンドル解放 → 削除」を行い、開いた `@pull.lock` の同時保持数を
        // 1 に抑える（残骸が多くても fd 上限に達しない）。ストア排他は削除が終わるまで保持する。
        // 手放すと別の GC が同じ残骸を確定し、この削除の後に `begin_pull` が同 ID で作った新しい
        // ステージングを遅れて消しうる（OCI-7）。
        for id in ids {
            let liveness = match staging.open_pull_dir(&id) {
                Ok(dir) => probe_pull(&dir),
                // 開けない（消えた・差し替えられた）ものは確認できない扱いで残す。
                Err(_) => PullLiveness::Undetermined,
            };
            match liveness {
                PullLiveness::Live => result.kept_live.push(id),
                PullLiveness::Undetermined => result.kept_undetermined.push(id),
                PullLiveness::Absent(file) => {
                    // 不在を確認できた pull のリース（排他取得時に永続化から読み直したもの。別プロセスの
                    // リースを含む。#2380）。解放を保存してからステージングを消す（保存の順序の不変条件）。
                    let before = guard.inventory_portion();
                    let n = guard.release_all_leases(&id).len();
                    if let Err(e) = guard.persist_inventory(before) {
                        // 保存できなければリースは残り（戻される）、ステージングも消さない（余分に残す側）。
                        drop(file);
                        result.failed.push((id, e.code()));
                        continue;
                    }
                    if n > 0 {
                        result.released_leases.push((id.clone(), n));
                    }
                    // Windows は開いたハンドルがディレクトリ削除を妨げるため、先に閉じる。
                    drop(file);
                    match reclaim_dir(&staging, &id, unpack) {
                        Ok(()) => result.reclaimed.push(id),
                        Err(code) => result.failed.push((id, code)),
                    }
                }
            }
        }
        drop(guard);
        Ok(result)
    }
}

// Windows ホストは設計上 `ImageStore` を開けない（#4333。拒否は store.rs の試験が照合）ため unix に限る。
#[cfg(all(test, unix))]
mod tests {
    use super::super::root_handle::RootHandle;
    use super::*;
    use crate::reference::Digest;
    use std::fs::{self, File};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    fn pid(s: &str) -> PullId {
        PullId::new(s).unwrap()
    }

    struct Root(PathBuf);
    impl Root {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("fc-oci-recov-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(p.join("blobs").join("sha256")).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).expect("chmod");
            }
            Root(p)
        }
        fn staging(&self) -> PathBuf {
            self.0.join("staging")
        }
    }
    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sha_hex(b: u8) -> String {
        format!("{b:02x}").repeat(32)
    }

    fn cached_blob(root: &Root, b: u8) -> Digest {
        let hex = sha_hex(b);
        let d = Digest::parse(&format!("sha256:{hex}")).unwrap();
        fs::write(root.0.join("blobs").join("sha256").join(&hex), b"x").unwrap();
        d
    }

    fn leases(store: &ImageStore, dg: &Digest) -> Vec<PullId> {
        store.lock().unwrap().blob_references(dg).leases
    }

    fn mk_stale(root: &Root, id: &str, with_lock: bool) -> PathBuf {
        let dir = root.staging().join(id);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("aa"), b"data").unwrap();
        if with_lock {
            fs::write(dir.join(PULL_LOCK_FILE_NAME), b"").unwrap();
        }
        dir
    }

    fn hold_lock(dir: &Path) -> File {
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join(PULL_LOCK_FILE_NAME))
            .unwrap();
        f.try_lock().unwrap();
        f
    }

    /// OCI-7: ロックファイルの無いステージングは不在を確認できないので残す。
    #[test]
    fn oci7_recover_keeps_staging_without_lock_file() {
        let root = Root::new("nolock");
        let dir = mk_stale(&root, "p1", false);
        let store = ImageStore::open(&root.0).unwrap();
        let r = store.recover_stale_pulls().unwrap();
        assert_eq!(r.kept_undetermined(), &[pid("p1")]);
        assert!(r.reclaimed().is_empty());
        assert!(dir.join("aa").exists());
    }

    /// OCI-7: ロックが保持されている（pull が生きている）ステージングは残す。
    #[test]
    fn oci7_recover_keeps_staging_when_lock_is_held() {
        let root = Root::new("held");
        let dir = mk_stale(&root, "p1", true);
        let _held = hold_lock(&dir);
        let store = ImageStore::open(&root.0).unwrap();
        let r = store.recover_stale_pulls().unwrap();
        assert_eq!(r.kept_live(), &[pid("p1")]);
        assert!(r.reclaimed().is_empty());
        assert!(dir.join("aa").exists());
    }

    /// OCI-7: 生きているセッションのリースとステージングは回収されず、その後の abort も成功する。
    #[test]
    fn oci7_recover_keeps_live_session() {
        let root = Root::new("live");
        let dg = cached_blob(&root, 1);
        let store = ImageStore::open(&root.0).unwrap();
        let mut s = store.begin_pull(pid("p1")).unwrap();
        let _t = s.lease_existing_blob(&dg).unwrap();
        let r = store.recover_stale_pulls().unwrap();
        assert_eq!(r.kept_live(), &[pid("p1")]);
        assert_eq!(leases(&store, &dg), vec![pid("p1")]);
        assert!(s.staging_dir().exists());
        let out = s.abort().unwrap();
        assert_eq!(out.released_leases, 1);
        assert!(leases(&store, &dg).is_empty());
    }

    /// OCI-7: ロックファイルが symlink・ディレクトリなら確認できないので残し、先には触れない。
    #[test]
    fn oci7_recover_keeps_when_lock_file_is_dir() {
        let root = Root::new("lockdir");
        let dir = mk_stale(&root, "p1", false);
        fs::create_dir(dir.join(PULL_LOCK_FILE_NAME)).unwrap();
        let store = ImageStore::open(&root.0).unwrap();
        let r = store.recover_stale_pulls().unwrap();
        assert_eq!(r.kept_undetermined(), &[pid("p1")]);
        assert!(dir.join("aa").exists());
    }

    #[cfg(unix)]
    #[test]
    fn oci7_recover_keeps_when_lock_file_is_symlink() {
        let root = Root::new("locklink");
        let dir = mk_stale(&root, "p1", false);
        let target = root.0.join("target");
        fs::write(&target, b"t").unwrap();
        std::os::unix::fs::symlink(&target, dir.join(PULL_LOCK_FILE_NAME)).unwrap();
        let store = ImageStore::open(&root.0).unwrap();
        let r = store.recover_stale_pulls().unwrap();
        assert_eq!(r.kept_undetermined(), &[pid("p1")]);
        assert!(dir.join("aa").exists());
        assert_eq!(fs::read(&target).unwrap(), b"t");
    }

    /// OCI-7: drop されたセッションは回収し、同一プロセスに残ったリースも解放する。
    #[test]
    fn oci7_recover_reclaims_dropped_session_and_releases_its_leases() {
        let root = Root::new("dropped");
        let dg = cached_blob(&root, 2);
        let store = ImageStore::open(&root.0).unwrap();
        let dir = {
            let mut s = store.begin_pull(pid("p1")).unwrap();
            let _t = s.lease_existing_blob(&dg).unwrap();
            let staged = s.staging_dir().join(sha_hex(3));
            fs::write(staged, b"partial").unwrap();
            s.staging_dir().to_path_buf()
        };
        assert!(dir.exists());
        let r = store.recover_stale_pulls().unwrap();
        assert_eq!(r.reclaimed(), &[pid("p1")]);
        assert_eq!(r.released_leases(), &[(pid("p1"), 1)]);
        assert!(r.kept_live().is_empty() && r.kept_undetermined().is_empty());
        assert!(r.failed().is_empty());
        assert!(!dir.exists());
        assert!(leases(&store, &dg).is_empty());
    }

    /// OCI-7: 未ロックのロックファイル（保持者の不在を確認できた）は回収する。
    #[test]
    fn oci7_recover_reclaims_unlocked_lock_file() {
        let root = Root::new("unlocked");
        let dir = mk_stale(&root, "p1", true);
        let store = ImageStore::open(&root.0).unwrap();
        let r = store.recover_stale_pulls().unwrap();
        assert_eq!(r.reclaimed(), &[pid("p1")]);
        assert!(!dir.exists());
    }

    /// 不在の pull に `unpack/entry/f`（このプロセスの所有。消そうとすれば消せる）を置く。
    fn mk_stale_unpack(root: &Root, id: &str) -> PathBuf {
        let dir = mk_stale(root, id, true);
        fs::create_dir_all(dir.join("unpack").join("entry")).unwrap();
        fs::write(dir.join("unpack").join("entry").join("f"), b"tree").unwrap();
        dir
    }

    /// OCI-7・SEC-5: `Keep` と失敗した `Delegate` は `unpack/` に触れず、staging を `@pull.lock` ごと残す
    /// （ホスト権限の削除へ縮退しない）。残りは次の回収で `Delegate` が消せば片付く。
    #[test]
    fn oci7_sec5_5715_recover_never_removes_unpack_with_host_rights_when_told() {
        let root = Root::new("unpack-keep");
        let dir = mk_stale_unpack(&root, "p1");
        let store = ImageStore::open(&root.0).unwrap();
        let calls = std::cell::Cell::new(0);
        let failing = |_: &StalePullDir<'_>| {
            calls.set(calls.get() + 1);
            Err(OciErrorCode::Unavailable)
        };
        for unpack in [UnpackRemoval::Keep, UnpackRemoval::Delegate(&failing)] {
            let r = store.recover_stale_pulls_with(&unpack).unwrap();
            assert_eq!(r.failed(), &[(pid("p1"), OciErrorCode::Internal)]);
            assert!(dir.join("unpack").join("entry").join("f").is_file());
            assert!(dir.join(PULL_LOCK_FILE_NAME).is_file());
        }
        assert_eq!(calls.get(), 1);
        // 消せた `Delegate`（ここではホスト側の削除が代役）の後は staging ごと回収される。
        let removing = |d: &StalePullDir<'_>| {
            d.dir
                .remove_child_tree(OsStr::new("unpack"))
                .map_err(|_| OciErrorCode::Internal)
        };
        let r = store
            .recover_stale_pulls_with(&UnpackRemoval::Delegate(&removing))
            .unwrap();
        assert_eq!(r.reclaimed(), &[pid("p1")]);
        assert!(!dir.exists());
    }

    /// OCI-7: 既定（`recover_stale_pulls`・`Host`）は今までどおり `unpack/` ごと回収する（範囲写像でない構成）。
    #[test]
    fn oci7_5715_default_recover_still_removes_unpack() {
        let root = Root::new("unpack-host");
        let dir = mk_stale_unpack(&root, "p1");
        let store = ImageStore::open(&root.0).unwrap();
        let r = store.recover_stale_pulls().unwrap();
        assert_eq!(r.reclaimed(), &[pid("p1")]);
        assert!(!dir.exists());
    }

    /// OCI-7: 不在を確認できた ID だけを触り、生きている・確認できない ID とそのリースには触れない。
    #[test]
    fn oci7_recover_only_touches_absent_ids() {
        let root = Root::new("mixed");
        let dg = cached_blob(&root, 4);
        let store = ImageStore::open(&root.0).unwrap();
        let mut live = store.begin_pull(pid("live")).unwrap();
        let _t = live.lease_existing_blob(&dg).unwrap();
        let absent = mk_stale(&root, "absent", true);
        let undet = mk_stale(&root, "undet", false);
        let r = store.recover_stale_pulls().unwrap();
        assert_eq!(r.reclaimed(), &[pid("absent")]);
        assert_eq!(r.kept_live(), &[pid("live")]);
        assert_eq!(r.kept_undetermined(), &[pid("undet")]);
        assert!(!absent.exists());
        assert!(undet.join("aa").exists());
        assert!(live.staging_dir().exists());
        assert_eq!(leases(&store, &dg), vec![pid("live")]);
        live.abort().unwrap();
    }

    /// OCI-7: 不正な名前・通常ファイル・symlink のエントリは触らず foreign として数える。
    #[test]
    fn oci7_recover_skips_foreign_entries() {
        let root = Root::new("foreign");
        fs::create_dir_all(root.staging().join("bad name")).unwrap();
        fs::write(root.staging().join("stray"), b"s").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.staging(), root.staging().join("lnk")).unwrap();
        let store = ImageStore::open(&root.0).unwrap();
        let r = store.recover_stale_pulls().unwrap();
        let expected = if cfg!(unix) { 3 } else { 2 };
        assert_eq!(r.foreign_entries(), expected);
        assert!(r.reclaimed().is_empty());
        assert!(root.staging().join("bad name").exists());
        assert!(root.staging().join("stray").exists());
    }

    /// OCI-7: staging が無ければ空の結果。
    #[test]
    fn oci7_recover_without_staging_is_empty() {
        let root = Root::new("nostaging");
        let store = ImageStore::open(&root.0).unwrap();
        assert_eq!(
            store.recover_stale_pulls().unwrap(),
            StalePullRecovery::default()
        );
    }

    /// OCI-7: symlink の staging は辿らず拒否する。
    #[cfg(unix)]
    #[test]
    fn oci7_recover_rejects_symlinked_staging() {
        let root = Root::new("stagelink");
        let other = root.0.join("other");
        fs::create_dir_all(other.join("p1")).unwrap();
        std::os::unix::fs::symlink(&other, root.staging()).unwrap();
        let store = ImageStore::open(&root.0).unwrap();
        let e = store.recover_stale_pulls().unwrap_err();
        assert_eq!(e.code(), OciErrorCode::FailedPrecondition);
        assert!(other.join("p1").exists());
    }

    /// OCI-7: 排他を取れなければ何も消さずに Timeout を返す。
    #[test]
    fn oci7_recover_lock_timeout_touches_nothing() {
        let root = Root::new("timeout");
        let dir = mk_stale(&root, "p1", true);
        let store = ImageStore::open(&root.0)
            .unwrap()
            .with_timeout(Duration::from_millis(50));
        let held = store.lock().unwrap();
        let e = store.recover_stale_pulls().unwrap_err();
        drop(held);
        assert_eq!(e.code(), OciErrorCode::Timeout);
        assert!(dir.join("aa").exists());
    }

    /// OCI-7: begin_pull は 0600 の `@pull.lock` を作ってロックを保持し、abort で全部消える。
    #[test]
    fn oci7_begin_pull_creates_locked_lock_file() {
        let root = Root::new("beginlock");
        let store = ImageStore::open(&root.0).unwrap();
        let s = store.begin_pull(pid("p1")).unwrap();
        let lock = s.staging_dir().join(PULL_LOCK_FILE_NAME);
        let m = fs::symlink_metadata(&lock).unwrap();
        assert!(m.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
        }
        let other = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock)
            .unwrap();
        assert!(matches!(other.try_lock(), Err(TryLockError::WouldBlock)));
        drop(other);
        let dir = s.staging_dir().to_path_buf();
        s.abort().unwrap();
        assert!(!dir.exists());
    }

    /// OCI-7・REPAIR-5（#5782）: 複製 fd（他スレッドの spawn が fork した子の代役）が残っていても、drop した pull は
    /// 不在と判定して回収する。生きている間は複製の有無によらず残す。
    #[test]
    fn oci7_repair5_5782_recover_reclaims_dropped_pull_despite_duplicate_fd() {
        let root = Root::new("dup-drop");
        let store = ImageStore::open(&root.0).unwrap();
        let s = store.begin_pull(pid("p1")).unwrap();
        let dir = s.staging_dir().to_path_buf();
        let dup = s.pull_lock_clone_for_test();
        assert_eq!(
            store.recover_stale_pulls().unwrap().kept_live(),
            &[pid("p1")]
        );
        drop(s);
        let r = store.recover_stale_pulls().unwrap();
        assert_eq!(r.kept_live(), &[]);
        assert_eq!(r.reclaimed(), &[pid("p1")]);
        assert!(!dir.exists());
        drop(dup);
    }

    /// OCI-7・REPAIR-5（#5782）: 排他を取れず残骸を残した abort の後も、複製 fd によらず次の回収が拾う。
    #[test]
    fn oci7_repair5_5782_recover_reclaims_failed_abort_despite_duplicate_fd() {
        let root = Root::new("dup-abort");
        let store = ImageStore::open(&root.0)
            .unwrap()
            .with_timeout(Duration::from_millis(50));
        let s = store.begin_pull(pid("p1")).unwrap();
        let dup = s.pull_lock_clone_for_test();
        let held = store.lock().unwrap();
        assert_eq!(s.abort().unwrap_err().code(), OciErrorCode::Timeout);
        drop(held);
        let r = store.recover_stale_pulls().unwrap();
        assert_eq!(r.reclaimed(), &[pid("p1")]);
        drop(dup);
    }

    /// OCI-7・REPAIR-5（#5782）: 回収側が判定で取ったロックも、複製 fd によらず外れる。残ると、削除に失敗して残した
    /// staging を次の回収が「生きている」と誤判定する。
    #[test]
    fn oci7_repair5_5782_probe_releases_lock_despite_duplicate_fd() {
        let root = Root::new("dup-probe");
        mk_stale(&root, "p1", true);
        let handle = RootHandle::open_unchecked(&root.0).unwrap();
        let staging = handle.open_staging_dir("staging").unwrap().unwrap();
        let dir = staging.open_pull_dir(&pid("p1")).unwrap();
        let PullLiveness::Absent(Some(lock)) = probe_pull(&dir) else {
            panic!("first probe must take the lock");
        };
        let dup = lock.clone_file_for_test();
        assert!(matches!(probe_pull(&dir), PullLiveness::Live));
        drop(lock);
        assert!(matches!(probe_pull(&dir), PullLiveness::Absent(Some(_))));
        drop(dup);
    }

    fn recorded_store(
        root: &Root,
    ) -> (
        ImageStore,
        std::sync::Arc<crate::instrument::testing::Collect>,
    ) {
        let rec = std::sync::Arc::new(crate::instrument::testing::Collect::default());
        let store = ImageStore::open(&root.0)
            .unwrap()
            .with_recorder(rec.clone());
        (store, rec)
    }

    fn gc_samples(
        rec: &crate::instrument::testing::Collect,
    ) -> Vec<crate::instrument::OciOpSample> {
        rec.items()
            .into_iter()
            .filter(|s| s.kind() == OciOpKind::RecoverStalePulls)
            .collect()
    }

    /// REPAIR-4・OCI-7: 回収全体の成功が 1 件記録される。
    #[test]
    fn oci7_recover_records_success() {
        let root = Root::new("recsucc");
        mk_stale(&root, "p1", true);
        let (store, rec) = recorded_store(&root);
        let r = store.recover_stale_pulls().unwrap();
        assert_eq!(r.reclaimed(), &[pid("p1")]);
        let s = gc_samples(&rec);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].outcome(), crate::instrument::OciOpOutcome::Success);
    }

    /// REPAIR-4・OCI-7: 非ディレクトリの staging は失敗として code つきで 1 件記録される。
    #[test]
    fn oci7_recover_records_failure_for_non_directory_staging() {
        let root = Root::new("recfail");
        fs::write(root.staging(), b"x").unwrap();
        let (store, rec) = recorded_store(&root);
        let e = store.recover_stale_pulls().unwrap_err();
        assert_eq!(e.code(), OciErrorCode::FailedPrecondition);
        let s = gc_samples(&rec);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].outcome(), crate::instrument::OciOpOutcome::Failure);
        assert_eq!(s[0].error_code(), Some(OciErrorCode::FailedPrecondition));
    }

    /// REPAIR-4・OCI-7: 一部の削除失敗は結果を返しつつ失敗として記録される。
    /// 失敗は `reclaim_dir_with` の注入で確実に起こす（root でも成立）ため、アサーションは常に実行される。
    #[test]
    fn oci7_reclaim_keeps_lock_on_injected_failure_and_retry_succeeds() {
        let root = Root::new("recpartial");
        let dir = mk_stale(&root, "p1", true);
        fs::write(dir.join("keep"), b"x").unwrap();
        let fail = std::cell::Cell::new(true);
        let inject = |d: &PullDir, n: &OsStr| -> std::io::Result<()> {
            if fail.get() && n == "keep" {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
            }
            remove_entry(d, n)
        };
        let handle = RootHandle::open_unchecked(&root.0).unwrap();
        let staging = handle.open_staging_dir("not a dir").unwrap().unwrap();
        let id = pid("p1");
        assert_eq!(
            reclaim_dir_with(&staging, &id, &inject),
            Err(OciErrorCode::Internal)
        );
        // 証跡の `@pull.lock` と失敗した子は残る。
        assert!(dir.join(PULL_LOCK_FILE_NAME).exists());
        assert!(dir.join("keep").exists());
        // 注入を止めた再試行で回収できる。
        fail.set(false);
        assert_eq!(reclaim_dir_with(&staging, &id, &inject), Ok(()));
        assert!(!dir.exists());
    }

    /// REPAIR-4・OCI-7: `recover_stale_pulls` が削除失敗を `failed()` と失敗記録に反映する
    /// （unix の非 root では実際の権限エラーで確認。root では上の注入試験が契約を担保する）。
    /// fd 起点の再帰削除（Linux の x86_64 / aarch64）は所有者の rwx を戻してから消すため、権限だけでは
    /// 失敗を作れず、その環境では回収成功の分岐になる。失敗経路の契約は注入試験が担保する（#2694）。
    #[cfg(unix)]
    #[test]
    fn oci7_recover_records_partial_removal_failure() {
        use std::os::unix::fs::PermissionsExt;
        let root = Root::new("recpartial2");
        let dir = mk_stale(&root, "p1", true);
        let sub = dir.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("f"), b"x").unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o500)).unwrap();
        let (store, rec) = recorded_store(&root);
        let r = store.recover_stale_pulls().unwrap();
        if r.failed().is_empty() {
            // root では権限で拒否されない。後始末のみ行い、契約は注入試験が担保する。
            assert_eq!(r.reclaimed(), &[pid("p1")]);
            return;
        }
        assert_eq!(r.failed(), &[(pid("p1"), OciErrorCode::Internal)]);
        let s = gc_samples(&rec);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].outcome(), crate::instrument::OciOpOutcome::Failure);
        assert_eq!(s[0].error_code(), Some(OciErrorCode::Internal));
        assert!(dir.join(PULL_LOCK_FILE_NAME).exists());
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        let r2 = store.recover_stale_pulls().unwrap();
        assert_eq!(r2.reclaimed(), &[pid("p1")]);
        assert!(!dir.exists());
    }

    /// OCI-7: `@pull.lock` を消した後に落ちた空のステージングも回収される。
    #[test]
    fn oci7_recover_reclaims_empty_staging_dir() {
        let root = Root::new("emptydir");
        let dir = root.staging().join("p1");
        fs::create_dir_all(&dir).unwrap();
        let store = ImageStore::open(&root.0).unwrap();
        let r = store.recover_stale_pulls().unwrap();
        assert_eq!(r.reclaimed(), &[pid("p1")]);
        assert!(!dir.exists());
    }
}

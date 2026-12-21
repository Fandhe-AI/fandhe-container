//! 参照の無い展開済み rootfs の回収（[`ImageStore::reclaim_unused_rootfs`]。#5395・OCI-7・SEC-5）。
//!
//! `<root>/rootfs/sha256/<config-hex>` のうち、登録済み manifest の config にも pull のリースにも無いものを
//! ストアの排他区間で `<root>/rootfs/reclaim/<hex>` へ rename して名前を外し、排他区間の外で中身ごと消す。
//! 途中で落ちた `reclaim/` の残骸は次の回収で消える。
//!
//! 回収どうしは root 直下の `@reclaim-lock` の排他で 1 本ずつにする。消し始める前の sync の後に、別の回収が
//! `reclaim/` へ未同期の名前を足して落ちると、その名前まで消してしまい、電源断で rename が巻き戻ったときに
//! 消しかけの木が `sha256/` へ戻るため。ロックの順は `@reclaim-lock` ＞ `@lock`。
//! 設計と削除の安全の前提は docs/design/shared-rootfs-overlay.md「回収の手順」。

use std::collections::BTreeSet;
use std::fs::TryLockError;

use super::ImageStore;
use super::MAX_CACHE_SCAN_ENTRIES;
use super::pull::hex_of;
use super::root_handle::{SubDir, SubDirError};
use super::rootfs_record::{RECORD_FILE, ROOTFS_SUBDIR, verify_private_meta};
use super::store::open_named_lock_file;
use crate::error::{OciError, OciErrorCode};
use crate::flock_release::ExplicitUnlockFile;
use crate::instrument::{OciOpKind, record_oci_op};

/// 退避先（`<root>/rootfs/reclaim`）。名前を外した木だけを置く。
const RECLAIM_DIR: &str = "reclaim";

/// 回収を直列にするロックファイル名（ストア root 直下）。
pub const IMAGE_STORE_RECLAIM_LOCK_FILE_NAME: &str = "@reclaim-lock";

/// [`ImageStore::reclaim_unused_rootfs`] の結果。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RootfsReclaim {
    /// 別の回収が進行中で、今回は何もしなかった（次の回収で拾う）。
    pub busy: bool,
    /// 今回 `sha256/` から名前を外した config の hex。
    pub detached: Vec<String>,
    /// 中身ごと消し終えた hex（前回までの残骸を含む）。
    pub removed: Vec<String>,
    /// 外せなかった・消せなかった hex とエラー code（次の回収で再試行する）。
    pub failed: Vec<(String, OciErrorCode)>,
}

/// 退避済みの 1 エントリ `<root>/rootfs/reclaim/<hex>`（削除の注入口へ渡す）。
#[derive(Debug)]
pub struct ReclaimEntry<'a> {
    hex: &'a str,
    dir: &'a SubDir,
}

impl ReclaimEntry<'_> {
    /// config の hex。
    pub fn hex(&self) -> &str {
        self.hex
    }

    /// 直下の `rootfs/` をこのプロセスの権限で消す（symlink を辿らず、マウントを越えない。無ければ成功）。
    pub fn remove_rootfs(&self) -> Result<(), OciError> {
        self.dir.remove_child_tree(ROOTFS_SUBDIR)
    }

    /// [`ReclaimEntry::remove_rootfs`] に期限を足した版（REPAIR-5）。期限を過ぎたら次の 1 件を消す前に `Timeout`
    /// で止まり、消した分は残る（エントリは `reclaim/` に残り、次の回収が続きから消す）。
    pub fn remove_rootfs_until(&self, deadline: std::time::Instant) -> Result<(), OciError> {
        self.dir.remove_child_tree_checked(ROOTFS_SUBDIR, &|| {
            if std::time::Instant::now() >= deadline {
                Err(OciError::new(
                    OciErrorCode::Timeout,
                    "rootfs removal exceeded its deadline",
                ))
            } else {
                Ok(())
            }
        })
    }

    /// エントリのディレクトリの fd（Linux x86_64 / aarch64 のみ）。木が他 uid（subuid）所有で
    /// [`ReclaimEntry::remove_rootfs`] が消せないとき、呼び出し側が user namespace の helper へ親として渡す
    /// （固定名 `rootfs` を消す。SEC-5）。
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub fn dir_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.dir.as_dir_fd()
    }
}

/// `sha256` の hex（小文字 64 桁）か。それ以外の名前には触れない。
fn is_hex64(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn reclaim_err(msg: &str) -> OciError {
    OciError::new(OciErrorCode::Internal, msg)
}

fn open_err(e: SubDirError) -> OciError {
    match e {
        SubDirError::NotPlain => OciError::new(
            OciErrorCode::FailedPrecondition,
            "published rootfs directory is not a plain directory",
        ),
        SubDirError::Io => reclaim_err("failed to open the published rootfs directory"),
    }
}

/// `rootfs/`・`sha256/`・`reclaim/` を `ensure_rootfs` と同じ条件（通常のディレクトリ・実効 uid の所有・
/// group / other の書き込み不可）で、開いた実体のメタデータで検査する（SEC-1・SEC-5）。
/// 満たさなければ `FailedPrecondition` で、呼び出し側は何も動かさず・消さずに返す。
fn verify_dir(dir: &SubDir) -> Result<(), OciError> {
    let meta = dir
        .meta()
        .map_err(|_| reclaim_err("failed to inspect the rootfs directory"))?;
    #[cfg(unix)]
    let owner = crate::sys::effective_uid();
    // 非 unix ではストアを開けない（#4333）。`verify_private_meta` も所有者を見ない。
    #[cfg(not(unix))]
    let owner = 0;
    verify_private_meta(&meta, owner)
        .map_err(|e| OciError::new(e.code(), "rootfs directory is not trusted"))
}

/// `dir` 直下の hex 名を、先頭から `limit` 件までの走査で集める（無制限の走査を避ける）。上限で打ち切ったら
/// `true` を返す。打ち切っても集めた分は処理する。外した・消した名前は次の走査に出ないため、次の回収は先へ進む
/// （hex でない名前・live・ディレクトリ以外は消えずに数に入るので、それだけで上限が埋まると進まない。置くには同じ uid が要る）。
fn hex_names(dir: &SubDir, limit: usize) -> Result<(Vec<String>, bool), OciError> {
    let list_err = |_| reclaim_err("failed to list the rootfs directory");
    let mut names = Vec::new();
    let mut entries = dir.entries().map_err(list_err)?;
    for n in entries.by_ref().take(limit) {
        if let Some(s) = n.map_err(list_err)?.to_str().filter(|s| is_hex64(s)) {
            names.push(s.to_owned());
        }
    }
    names.sort();
    // 上限の次の 1 件の列挙の失敗も `Err` にする（打ち切りと見なして退避・削除へ進まない）。
    let more = entries.next().transpose().map_err(list_err)?.is_some();
    Ok((names, more))
}

impl ImageStore {
    /// 参照の無い展開済み rootfs の名前を外し、退避済みの木を中身ごと消す（OCI-7・SEC-5）。
    ///
    /// - 生きている: 登録済み manifest の config か、pull のリースがある config（`ensure_rootfs` が付ける）。
    ///   在庫に無い manifest を指すコンテナ参照が残る間は何も外さず、`reclaim/` の残骸だけを消す
    /// - 直列: `@reclaim-lock` を取れなければ何もせず `busy` を立てて返す。`@lock` を持ったまま呼ばない
    /// - 守り: `rootfs/`・`sha256/`・`reclaim/` は `ensure_rootfs` と同じ所有者・権限の条件を満たさなければ、何も動かさず
    ///   `FailedPrecondition`。名前の付け替えは排他区間で行い、削除は `reclaim/` の下だけ。symlink を辿らず、ディレクトリ以外は動かさない
    ///   （`reclaim/` 直下の symlink・ファイルは名前だけ消す）。木を消す前に `unpack-record` を外して sync する
    ///   （Linux x86_64 / aarch64 は fd 起点でマウントも越えない。他はパス起点で、同じ uid の差し替えまでは防がない）
    /// - `remove_rootfs`: 各エントリの `rootfs/` を消す注入口。既定は [`ReclaimEntry::remove_rootfs`]。
    ///   `@reclaim-lock` を持ったまま呼ぶので、期限は注入側が持つ（止まると以後の回収は `busy` になる。REPAIR-5）
    /// - 走査: `sha256/`・`reclaim/` はそれぞれ先頭から `MAX_CACHE_SCAN_ENTRIES` 件までを見て、その分を処理する。
    ///   残りは次の回収で拾う（処理した名前は次の走査に出ない）
    /// - エラー: root の再検査・置き場の検査・列挙・sync の失敗は `Err`。エントリごとの失敗は [`RootfsReclaim::failed`] に残して続ける
    /// - 記録: `OciOpKind::ReclaimRootfs` で 1 件。`failed` が空でなければ `Ok` を返しつつ最初の code の失敗として、
    ///   走査を上限で打ち切った回は `ResourceExhausted` の失敗として数える（REPAIR-4）
    pub fn reclaim_unused_rootfs(
        &self,
        remove_rootfs: &mut dyn FnMut(&ReclaimEntry<'_>) -> Result<(), OciError>,
    ) -> Result<RootfsReclaim, OciError> {
        self.reclaim_unused_rootfs_with_limit(remove_rootfs, MAX_CACHE_SCAN_ENTRIES)
    }

    /// [`ImageStore::reclaim_unused_rootfs`] に期限を足した版（REPAIR-5）。
    ///
    /// 期限を過ぎた後のエントリは `unpack-record` も木も触らず `Timeout` で [`RootfsReclaim::failed`] に残す
    /// （次の回収が拾う）。名前の付け替えと sync は期限を見ない。消している途中の 1 件の期限は `remove_rootfs` が持つ。
    pub fn reclaim_unused_rootfs_until(
        &self,
        remove_rootfs: &mut dyn FnMut(&ReclaimEntry<'_>) -> Result<(), OciError>,
        deadline: std::time::Instant,
    ) -> Result<RootfsReclaim, OciError> {
        self.reclaim_with(remove_rootfs, MAX_CACHE_SCAN_ENTRIES, Some(deadline))
    }

    /// [`ImageStore::reclaim_unused_rootfs`] の走査の上限を `limit` にした版。
    ///
    /// 試験のための口（単体の試験と `tests/rootfs_reclaim.rs` の結合試験が小さい上限で打ち切りを再現する。REPAIR-12）。
    /// 本番の呼び出しは [`ImageStore::reclaim_unused_rootfs`]（上限は `MAX_CACHE_SCAN_ENTRIES`）を使う。
    #[doc(hidden)]
    pub fn reclaim_unused_rootfs_with_limit(
        &self,
        remove_rootfs: &mut dyn FnMut(&ReclaimEntry<'_>) -> Result<(), OciError>,
        limit: usize,
    ) -> Result<RootfsReclaim, OciError> {
        self.reclaim_with(remove_rootfs, limit, None)
    }

    fn reclaim_with(
        &self,
        remove_rootfs: &mut dyn FnMut(&ReclaimEntry<'_>) -> Result<(), OciError>,
        limit: usize,
        deadline: Option<std::time::Instant>,
    ) -> Result<RootfsReclaim, OciError> {
        let mut out = None;
        let r = record_oci_op(self.recorder(), OciOpKind::ReclaimRootfs, || {
            let (res, truncated) =
                self.reclaim_unused_rootfs_inner(remove_rootfs, limit, deadline)?;
            let partial = res
                .failed
                .first()
                .map(|(_, c)| *c)
                .or(truncated.then_some(OciErrorCode::ResourceExhausted));
            out = Some(res);
            match partial {
                Some(code) => Err(OciError::new(code, "failed to reclaim some rootfs trees")),
                None => Ok(()),
            }
        });
        match (out, r) {
            (Some(res), _) => Ok(res),
            (None, Err(e)) => Err(e),
            (None, Ok(())) => Err(reclaim_err("reclaim result missing")),
        }
    }

    /// 戻り値の `bool` は走査を上限で打ち切ったか。
    fn reclaim_unused_rootfs_inner(
        &self,
        remove_rootfs: &mut dyn FnMut(&ReclaimEntry<'_>) -> Result<(), OciError>,
        limit: usize,
        deadline: Option<std::time::Instant>,
    ) -> Result<(RootfsReclaim, bool), OciError> {
        let mut out = RootfsReclaim::default();
        let mut truncated = false;
        // root の差し替えを、置き場を開く前に検出する（SEC-1。`sha256/` が無く排他を取らない経路も通す）。
        self.reverify_root()?;
        // 待たない: 進行中の回収が同じ木を拾うか、次の回収が拾う。
        let lock = open_named_lock_file(self.handle(), IMAGE_STORE_RECLAIM_LOCK_FILE_NAME)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                out.busy = true;
                return Ok((out, false));
            }
            Err(TryLockError::Error(_)) => {
                return Err(reclaim_err("failed to lock the reclaim lock file"));
            }
        }
        let _lock = ExplicitUnlockFile::new(lock);
        let Some(rootfs) = self.handle().open_subdir("rootfs").map_err(open_err)? else {
            return Ok((out, false));
        };
        verify_dir(&rootfs)?;
        let sha256 = rootfs.open_subdir("sha256").map_err(open_err)?;
        if let Some(sha256) = &sha256 {
            verify_dir(sha256)?;
            let guard = self.lock()?;
            // コンテナ参照の木は manifest の config として live に入る。参照のある manifest は在庫から外せず
            // （remove_manifest・ジャーナルの再実行が拒否）、在庫に無い manifest への参照が残れば何も外さない。
            // 参照は config を持たないため、それ以上は足せない。計算と rename は参照の登録と同じ `@lock` の中。
            if !guard.has_unresolved_container_refs() {
                let live: BTreeSet<&str> = guard
                    .manifests()
                    .map(|(_, c)| c.config())
                    .chain(guard.pull_leases.keys())
                    .filter_map(|d| hex_of(d).ok())
                    .collect();
                let mut dst = None;
                let (names, cut) = hex_names(sha256, limit)?;
                truncated |= cut;
                for hex in names {
                    if live.contains(hex.as_str()) {
                        continue;
                    }
                    // 無い・ディレクトリ以外（symlink・ファイル）は自分が公開したものではないため動かさない。
                    match sha256.stat(&hex) {
                        Ok(Some(m)) if m.is_dir() => {}
                        Ok(_) => continue,
                        Err(_) => {
                            out.failed.push((hex, OciErrorCode::Internal));
                            continue;
                        }
                    }
                    let d = match &dst {
                        Some(d) => d,
                        None => {
                            let d = rootfs.ensure_subdir(RECLAIM_DIR)?;
                            verify_dir(&d)?;
                            dst.insert(d)
                        }
                    };
                    // 退避先に前回の残骸が残っていれば rename は失敗する。残骸を消した次の回収で外す。
                    match sha256.rename_child_to(&hex, d, &hex) {
                        Ok(()) => out.detached.push(hex),
                        Err(_) => out.failed.push((hex, OciErrorCode::Internal)),
                    }
                }
            }
            drop(guard);
        }
        let Some(reclaim) = rootfs.open_subdir(RECLAIM_DIR).map_err(open_err)? else {
            return Ok((out, truncated));
        };
        verify_dir(&reclaim)?;
        // 名前を外したこと（前回までの残骸を含む）を、中身を消し始める前に永続化する。消し始めた後に rename が
        // 巻き戻ると、削除途中の木が公開先へ戻るため。`@reclaim-lock` の間は、この後に名前は増えない。
        sha256
            .as_ref()
            .map_or(Ok(()), SubDir::sync)
            .and_then(|()| rootfs.sync())
            .and_then(|()| reclaim.sync())
            .map_err(|_| reclaim_err("failed to sync the rootfs directory"))?;
        let (names, cut) = hex_names(&reclaim, limit)?;
        truncated |= cut;
        for hex in names {
            if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
                out.failed.push((hex, OciErrorCode::Timeout));
                continue;
            }
            let result = match reclaim.open_subdir(&hex) {
                // 記録を先に消して永続化する。消しかけの木が公開先へ戻っても ensure_rootfs が拒否する（RecordMissing）。
                Ok(Some(dir)) => dir
                    .remove_child_tree(RECORD_FILE)
                    .and_then(|()| {
                        dir.sync()
                            .map_err(|_| reclaim_err("failed to sync the reclaimed entry"))
                    })
                    .and_then(|()| {
                        remove_rootfs(&ReclaimEntry {
                            hex: &hex,
                            dir: &dir,
                        })
                    })
                    .and_then(|()| reclaim.remove_child_tree(&hex)),
                Ok(None) => continue,
                // symlink・ファイルは辿らず名前だけ消す（残すと毎回 failed に残り続ける）。
                Err(SubDirError::NotPlain) => reclaim.remove_child_tree(&hex),
                Err(e) => Err(open_err(e)),
            };
            match result {
                Ok(()) => out.removed.push(hex),
                Err(e) => out.failed.push((hex, e.code())),
            }
        }
        reclaim
            .sync()
            .map_err(|_| reclaim_err("failed to sync the rootfs directory"))?;
        Ok((out, truncated))
    }
}

#[cfg(test)]
mod tests {
    /// SEC-1・#5395: 64 桁の小文字 hex だけを回収の対象の名前とみなす（全 OS）。
    #[test]
    fn sec1_5395_only_lowercase_hex64_names_are_candidates() {
        assert!(super::is_hex64(&"a1".repeat(32)));
        for bad in [
            "A1".repeat(32),
            "a1".repeat(31),
            "g1".repeat(32),
            format!("{}/", "a".repeat(63)),
        ] {
            assert!(!super::is_hex64(&bad), "{bad}");
        }
    }

    // `ImageStore` は非 unix で開けない（#4333）ため、ストアを使う試験だけ unix に限る。
    #[cfg(unix)]
    mod store {
        use std::fs;
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        use std::path::{Path, PathBuf};

        use super::super::super::{ImageStore, ManifestComposition, PullId};
        use super::super::{ReclaimEntry, RootfsReclaim};
        use crate::error::{OciError, OciErrorCode};
        use crate::reference::Digest;

        fn d(n: u8) -> Digest {
            Digest::parse(&format!("sha256:{}", format!("{n:02x}").repeat(32))).expect("digest")
        }

        fn hex(n: u8) -> String {
            format!("{n:02x}").repeat(32)
        }

        /// `<base>/<hex>/{rootfs/etc/f, unpack-record}` を 0700 で作る（公開済みの木の形。`base` も 0700 にし、
        /// umask に左右されず置き場の検査を通す）。
        fn tree(base: &Path, n: u8) -> PathBuf {
            let entry = base.join(hex(n));
            fs::create_dir_all(entry.join("rootfs").join("etc")).expect("tree");
            fs::write(entry.join("rootfs").join("etc").join("f"), b"x").expect("file");
            fs::write(entry.join("unpack-record"), b"r").expect("record");
            for p in [base, &entry, &entry.join("rootfs")] {
                fs::set_permissions(p, fs::Permissions::from_mode(0o700)).expect("chmod");
            }
            entry
        }

        fn reclaim(store: &ImageStore) -> RootfsReclaim {
            store
                .reclaim_unused_rootfs(&mut |e: &ReclaimEntry<'_>| e.remove_rootfs())
                .expect("reclaim")
        }

        fn setup(tag: &str) -> (crate::test_root::TestRoot, ImageStore, PathBuf) {
            let root = crate::test_root::test_root("fc-oci-reclaim", tag);
            let store = ImageStore::open(&root).expect("open");
            let sha = root.join("rootfs").join("sha256");
            fs::create_dir_all(&sha).expect("sha256");
            for p in [&root.join("rootfs"), &sha] {
                fs::set_permissions(p, fs::Permissions::from_mode(0o700)).expect("chmod");
            }
            (root, store, sha)
        }

        /// SEC-1・SEC-5・#5426: `rootfs/`・`sha256/`・`reclaim/` のどれかが group から書き込めれば
        /// （`ensure_rootfs` と同じ条件）、外す・消すの前に `FailedPrecondition` で返し、木も記録も残す。
        /// 権限を直した後の回収は片付ける。`reclaim/` は退避の前（孤児あり）と、残骸だけを消す前（孤児なし）の
        /// 両方で確かめる。所有者の照合は同じ `verify_private_meta` が受け持つ（chown は root 権限が要るため、
        /// ここでは権限で確かめる）。
        #[test]
        fn sec5_5426_reclaim_rejects_untrusted_directories() {
            for (i, (sub, with_orphan)) in [
                ("rootfs", true),
                ("rootfs/sha256", true),
                ("rootfs/reclaim", true),
                ("rootfs/reclaim", false),
            ]
            .into_iter()
            .enumerate()
            {
                let (root, store, sha) = setup(&format!("perm{i}"));
                let orphan = if with_orphan {
                    tree(&sha, 0x61)
                } else {
                    tree(&root.join("rootfs").join("reclaim"), 0x61)
                };
                let residue = tree(&root.join("rootfs").join("reclaim"), 0x62);
                let dir = root.join(sub);
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o770)).expect("chmod");
                let mut called = 0;
                let err = store
                    .reclaim_unused_rootfs(&mut |_: &ReclaimEntry<'_>| {
                        called += 1;
                        Ok(())
                    })
                    .expect_err(sub);
                assert_eq!(err.code(), OciErrorCode::FailedPrecondition, "{sub}");
                assert_eq!(called, 0, "{sub}");
                for kept in [&orphan, &residue] {
                    assert!(kept.join("unpack-record").is_file(), "{sub}");
                    assert!(kept.join("rootfs").join("etc").join("f").is_file(), "{sub}");
                }

                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
                let out = reclaim(&store);
                assert_eq!(out.removed, vec![hex(0x61), hex(0x62)], "{sub}");
                assert!(!orphan.exists() && !residue.exists(), "{sub}");
            }
        }

        /// OCI-7・REPAIR-4・#5426: 走査を上限で打ち切った回も見た分は外して消し、`ResourceExhausted` の失敗として
        /// 数える。次の回は先へ進み、何回かで参照の無い木と残骸は全部消える。manifest の config の木は残る。
        #[test]
        fn oci7_5426_reclaim_progresses_past_the_scan_limit() {
            use crate::instrument::testing::Collect;
            use crate::instrument::{OciOpKind, OciOpOutcome};
            let (root, _, sha) = setup("limit");
            let rec = std::sync::Arc::new(Collect::default());
            let store = ImageStore::open(&root)
                .expect("open")
                .with_recorder(rec.clone());
            let live = tree(&sha, 0x81);
            {
                let mut g = store.lock().expect("lock");
                let before = g.inventory_portion();
                g.register_manifest(
                    d(0xb0),
                    ManifestComposition::new(d(0x81), vec![d(0x10)]).expect("comp"),
                )
                .expect("manifest");
                g.persist_inventory(before).expect("persist");
            }
            let reclaim_dir = root.join("rootfs").join("reclaim");
            let gone: Vec<PathBuf> = (0x82..0x86)
                .map(|n| tree(&sha, n))
                .chain((0x71..0x74).map(|n| tree(&reclaim_dir, n)))
                .collect();
            let mut rounds = 0;
            // `sha256/` から外れた木も `reclaim/` から消えるまで続ける。
            let left = || {
                gone.iter().any(|p| p.exists())
                    || fs::read_dir(&reclaim_dir).expect("reclaim").count() > 0
            };
            while left() {
                rounds += 1;
                assert!(rounds <= gone.len(), "reclaim stalled at the scan limit");
                let out = store
                    .reclaim_unused_rootfs_with_limit(
                        &mut |e: &ReclaimEntry<'_>| e.remove_rootfs(),
                        2,
                    )
                    .expect("reclaim");
                assert_eq!(out.failed, vec![]);
                assert!(!out.removed.is_empty(), "round {rounds} made no progress");
            }
            assert!(live.join("rootfs").join("etc").join("f").is_file());
            assert!(live.join("unpack-record").is_file());
            let got: Vec<_> = rec
                .items()
                .into_iter()
                .filter(|s| s.kind() == OciOpKind::ReclaimRootfs)
                .map(|s| (s.outcome(), s.error_code()))
                .collect();
            assert_eq!(
                got.first(),
                Some(&(OciOpOutcome::Failure, Some(OciErrorCode::ResourceExhausted)))
            );
            // 打ち切らなかった最後の回は成功として数える。
            assert_eq!(got.last(), Some(&(OciOpOutcome::Success, None)));
        }

        /// OCI-7・SEC-5・#5395: 参照の無い木は消え、manifest の config とリースのある config の木は残る。
        #[test]
        fn oci7_5395_reclaim_removes_only_unreferenced_trees() {
            let (root, store, sha) = setup("live");
            let (gone, by_manifest, by_lease) =
                (tree(&sha, 0xa1), tree(&sha, 0xa2), tree(&sha, 0xa3));
            {
                let mut g = store.lock().expect("lock");
                let before = g.inventory_portion();
                g.register_manifest(
                    d(0xb0),
                    ManifestComposition::new(d(0xa2), vec![d(0x10)]).expect("comp"),
                )
                .expect("manifest");
                g.acquire_lease(d(0xa3), PullId::new("p1").expect("id"))
                    .expect("lease");
                g.persist_inventory(before).expect("persist");
            }
            // 所有者の w が無いディレクトリも消せる（展開した木にありうる形）。
            let ro = gone.join("rootfs").join("etc");
            fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).expect("chmod");
            let out = reclaim(&store);
            assert_eq!(out.detached, vec![hex(0xa1)]);
            assert_eq!(out.removed, vec![hex(0xa1)]);
            assert_eq!(out.failed, vec![]);
            assert!(!gone.exists());
            assert!(by_manifest.join("rootfs").join("etc").join("f").is_file());
            assert!(by_lease.join("unpack-record").is_file());
            let reclaim_dir = root.join("rootfs").join("reclaim");
            assert_eq!(fs::read_dir(&reclaim_dir).expect("reclaim").count(), 0);
            // 2 回目は何もしない。
            assert_eq!(reclaim(&store), RootfsReclaim::default());
        }

        /// OCI-7・#5395: 途中で落ちた `reclaim/` の残骸は次の回収で消える。外す・消すの失敗は `failed` に
        /// 残して次で再試行し、残骸と同名の木は残骸が消えた次の回収で外れる。
        #[test]
        fn oci7_5395_reclaim_cleans_residue_and_retries_failures() {
            let (root, store, sha) = setup("residue");
            let reclaim_dir = root.join("rootfs").join("reclaim");
            let residue = tree(&reclaim_dir, 0xc1);
            let same_name = tree(&sha, 0xc1);
            let mut fail = |_: &ReclaimEntry<'_>| -> Result<(), OciError> {
                Err(OciError::new(OciErrorCode::PermissionDenied, "injected"))
            };
            let out = store.reclaim_unused_rootfs(&mut fail).expect("reclaim");
            assert_eq!(out.detached, Vec::<String>::new());
            assert_eq!(
                out.failed,
                vec![
                    (hex(0xc1), OciErrorCode::Internal),
                    (hex(0xc1), OciErrorCode::PermissionDenied)
                ]
            );
            assert!(residue.join("rootfs").join("etc").join("f").is_file());
            // 記録は消す前に外れている（消しかけの木を ensure_rootfs が使わない）。
            assert!(!residue.join("unpack-record").exists());
            assert!(same_name.is_dir());

            let out = reclaim(&store);
            assert_eq!(out.failed, vec![(hex(0xc1), OciErrorCode::Internal)]);
            assert_eq!(out.removed, vec![hex(0xc1)]);
            assert!(!residue.exists());
            assert!(same_name.is_dir());
            let out = reclaim(&store);
            assert_eq!(
                (out.detached, out.removed),
                (vec![hex(0xc1)], vec![hex(0xc1)])
            );
            assert!(!same_name.exists());
        }

        /// OCI-7・#5395: 在庫に無い manifest を指すコンテナ参照が残る間は `sha256/` から外さず、
        /// `reclaim/` の残骸だけを消す。参照が解決した後は外す。
        #[test]
        fn oci7_5395_unresolved_container_ref_blocks_detach() {
            use super::super::super::container_ref_persist::CONTAINER_REFS_FILE_NAME;
            let (root, store, sha) = setup("unresolved");
            let in_use = tree(&sha, 0xe1);
            let residue = tree(&root.join("rootfs").join("reclaim"), 0xe2);
            let refs = root.join(CONTAINER_REFS_FILE_NAME);
            fs::write(
            &refs,
            format!(
                r#"{{"version":1,"next_generation":2,"entries":[{{"id":"c1","manifest":"sha256:{}","generation":1,"bound":true}}]}}"#,
                hex(0xb0)
            ),
        )
        .expect("refs");
            fs::set_permissions(&refs, fs::Permissions::from_mode(0o600)).expect("chmod");

            let out = reclaim(&store);
            assert_eq!(out.detached, Vec::<String>::new());
            assert_eq!(out.removed, vec![hex(0xe2)]);
            assert_eq!(out.failed, vec![]);
            assert!(in_use.join("rootfs").join("etc").join("f").is_file());
            assert!(!residue.exists());

            fs::write(&refs, r#"{"version":1,"next_generation":2,"entries":[]}"#).expect("resolve");
            let out = reclaim(&store);
            assert_eq!(
                (out.detached, out.removed),
                (vec![hex(0xe1)], vec![hex(0xe1)])
            );
        }

        /// REPAIR-4・#5395: 回収全体が `ReclaimRootfs` で 1 件記録され、`failed` が残れば最初の code の失敗になる。
        #[test]
        fn oci7_5395_reclaim_records_outcome() {
            use crate::instrument::testing::Collect;
            use crate::instrument::{OciOpKind, OciOpOutcome};
            let (root, _, sha) = setup("record");
            let rec = std::sync::Arc::new(Collect::default());
            let store = ImageStore::open(&root)
                .expect("open")
                .with_recorder(rec.clone());
            tree(&sha, 0xf1);
            let mut fail = |_: &ReclaimEntry<'_>| -> Result<(), OciError> {
                Err(OciError::new(OciErrorCode::PermissionDenied, "injected"))
            };
            store.reclaim_unused_rootfs(&mut fail).expect("reclaim");
            reclaim(&store);
            let got: Vec<_> = rec
                .items()
                .into_iter()
                .filter(|s| s.kind() == OciOpKind::ReclaimRootfs)
                .map(|s| (s.outcome(), s.error_code()))
                .collect();
            assert_eq!(
                got,
                vec![
                    (OciOpOutcome::Failure, Some(OciErrorCode::PermissionDenied)),
                    (OciOpOutcome::Success, None),
                ]
            );
        }

        /// REPAIR-5・#5395: 期限切れの削除は `Timeout` で止まり木を残す。次の回収が続きから消す。
        #[test]
        fn repair5_5395_reclaim_tree_removal_stops_at_deadline() {
            let (root, store, sha) = setup("deadline");
            tree(&sha, 0xf3);
            let left = root.join("rootfs").join("reclaim").join(hex(0xf3));
            let expired = std::time::Instant::now();
            let out = store
                .reclaim_unused_rootfs(&mut |e: &ReclaimEntry<'_>| e.remove_rootfs_until(expired))
                .expect("reclaim");
            assert_eq!(out.detached, vec![hex(0xf3)]);
            assert_eq!(out.failed, vec![(hex(0xf3), OciErrorCode::Timeout)]);
            assert!(left.join("rootfs").join("etc").join("f").is_file());

            let later = std::time::Instant::now() + std::time::Duration::from_secs(60);
            let out = store
                .reclaim_unused_rootfs(&mut |e: &ReclaimEntry<'_>| e.remove_rootfs_until(later))
                .expect("reclaim");
            assert_eq!((out.removed, out.failed), (vec![hex(0xf3)], vec![]));
            assert!(!left.exists());
        }

        /// REPAIR-5・#5454: 期限を過ぎた後のエントリは記録も木も触らず、注入口も呼ばずに `Timeout` で残す。
        /// 期限内の次の回収が消す。
        #[test]
        fn repair5_5454_reclaim_until_leaves_entries_untouched_after_deadline() {
            let (root, store, sha) = setup("until");
            tree(&sha, 0xf4);
            tree(&sha, 0xf5);
            let reclaim_dir = root.join("rootfs").join("reclaim");
            let mut called = 0;
            let out = store
                .reclaim_unused_rootfs_until(
                    &mut |_: &ReclaimEntry<'_>| {
                        called += 1;
                        Ok(())
                    },
                    std::time::Instant::now(),
                )
                .expect("reclaim");
            assert_eq!(called, 0);
            assert_eq!(out.detached, vec![hex(0xf4), hex(0xf5)]);
            assert_eq!(
                out.failed,
                vec![
                    (hex(0xf4), OciErrorCode::Timeout),
                    (hex(0xf5), OciErrorCode::Timeout)
                ]
            );
            for n in [0xf4, 0xf5] {
                assert_eq!(
                    fs::read(reclaim_dir.join(hex(n)).join("unpack-record")).expect("record"),
                    b"r"
                );
            }

            let later = std::time::Instant::now() + std::time::Duration::from_secs(60);
            let out = store
                .reclaim_unused_rootfs_until(
                    &mut |e: &ReclaimEntry<'_>| e.remove_rootfs_until(later),
                    later,
                )
                .expect("reclaim");
            assert_eq!(
                (out.removed, out.failed),
                (vec![hex(0xf4), hex(0xf5)], vec![])
            );
        }

        /// SEC-1・#5395: open 後に root が差し替わっていれば、`sha256/` が無く `reclaim/` だけの経路でも何も消さない。
        #[test]
        fn sec1_5395_reclaim_rejects_replaced_root_before_removing() {
            let (root, store, _) = setup("swap");
            let moved = root.with_extension("moved");
            fs::rename(&root, &moved).expect("move");
            let residue = tree(&root.join("rootfs").join("reclaim"), 0xf2);
            fs::set_permissions(&*root, fs::Permissions::from_mode(0o700)).expect("chmod");
            let err = store
                .reclaim_unused_rootfs(&mut |e: &ReclaimEntry<'_>| e.remove_rootfs())
                .expect_err("replaced root");
            assert_eq!(err.code(), OciErrorCode::Internal);
            assert!(residue.join("rootfs").join("etc").join("f").is_file());
            let _ = fs::remove_dir_all(&moved);
        }

        /// SEC-1・#5395: symlink・ファイル・hex でない名前は辿らず動かさない（置き場の外を消さない）。
        /// `reclaim/` 内の symlink は名前だけ消し、毎回 `failed` に残り続けない。
        #[test]
        fn sec1_5395_reclaim_does_not_follow_symlinks_or_touch_foreign_names() {
            let (root, store, sha) = setup("foreign");
            let outside = root.join("outside");
            fs::create_dir_all(&outside).expect("outside");
            fs::write(outside.join("keep"), b"k").expect("keep");
            symlink(&outside, sha.join(hex(0xd1))).expect("symlink");
            fs::write(sha.join(hex(0xd2)), b"f").expect("file");
            let other = sha.join("not-a-digest");
            fs::create_dir_all(&other).expect("other");
            let reclaim_dir = root.join("rootfs").join("reclaim");
            fs::create_dir_all(&reclaim_dir).expect("reclaim");
            symlink(&outside, reclaim_dir.join(hex(0xd3))).expect("symlink in reclaim");
            fs::write(reclaim_dir.join(hex(0xd4)), b"f").expect("file in reclaim");

            let out = reclaim(&store);
            assert_eq!(out.detached, Vec::<String>::new());
            assert_eq!(out.removed, vec![hex(0xd3), hex(0xd4)]);
            assert_eq!(out.failed, vec![]);
            assert!(outside.join("keep").is_file());
            assert!(fs::symlink_metadata(reclaim_dir.join(hex(0xd3))).is_err());
            assert!(fs::symlink_metadata(reclaim_dir.join(hex(0xd4))).is_err());
            assert!(
                fs::symlink_metadata(sha.join(hex(0xd1)))
                    .expect("link")
                    .is_symlink()
            );
            assert!(sha.join(hex(0xd2)).is_file());
            assert!(other.is_dir());
        }

        /// OCI-7・#5395: 別の回収が `@reclaim-lock` を持つ間は待たずに `busy` で返し、外す・消すをしない。
        /// 外れた後の回収が両方を片付ける（回収どうしを直列にし、同期前の退避を他の回収が消さない）。
        #[test]
        fn oci7_5395_reclaim_is_serialized_by_the_reclaim_lock() {
            let (root, store, sha) = setup("serial");
            let orphan = tree(&sha, 0x91);
            let residue = tree(&root.join("rootfs").join("reclaim"), 0x92);
            let held = fs::File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(root.join(super::super::IMAGE_STORE_RECLAIM_LOCK_FILE_NAME))
                .expect("open lock");
            held.try_lock().expect("hold");
            let mut called = 0;
            let out = store
                .reclaim_unused_rootfs(&mut |_: &ReclaimEntry<'_>| {
                    called += 1;
                    Ok(())
                })
                .expect("busy reclaim");
            assert_eq!(
                out,
                RootfsReclaim {
                    busy: true,
                    ..RootfsReclaim::default()
                }
            );
            assert_eq!(called, 0);
            assert!(orphan.join("rootfs").join("etc").join("f").is_file());
            assert!(residue.join("unpack-record").is_file());

            drop(held);
            let out = reclaim(&store);
            assert!(!out.busy);
            assert_eq!(out.detached, vec![hex(0x91)]);
            assert_eq!(out.removed, vec![hex(0x91), hex(0x92)]);
            assert!(!orphan.exists() && !residue.exists());
        }
    }
}

//! pull の展開済み rootfs の命中判定・展開・記録・公開（[`PullSession::ensure_rootfs`]。#2323・OCI-1・#5395）。
//!
//! 公開先は `<root>/rootfs/sha256/<config-hex>/{rootfs/, unpack-record}`（overlay の下位層の元。
//! docs/design/shared-rootfs-overlay.md）。展開器・予算・層の開き方は呼び出し側が [`RootfsUnpackSteps`] で渡す。

use super::PullSession;
use super::pull::hex_of;
use super::rootfs_record::{
    ROOTFS_SUBDIR, RecordMatch, RootfsRecordError, UnpackRecord, check_unpack_record,
    expected_root_owner_for, inspect_published_entry, verify_private_meta, write_unpack_record,
};
use crate::config::ImageRootFs;
use crate::layer::VerifiedLayerBlob;
use crate::layer::extract::{ExtractOptions, ExtractRoot, ImageLayer, image_layers_from};
use crate::manifest::Descriptor;
use crate::reference::Digest;

/// [`PullSession::ensure_rootfs`] の入力（展開するイメージと展開設定）。
#[derive(Debug, Clone, Copy)]
pub struct RootfsUnpackRequest<'a> {
    /// image config の digest（公開先の名前と記録の config）。
    pub config: &'a Digest,
    /// manifest の layers（記録の `layer=` 行と展開順）。
    pub layers: &'a [Descriptor],
    /// 検証済み config の `rootfs`（diff_ids）。
    pub rootfs: &'a ImageRootFs,
    /// 展開設定（所有者の写像・特殊ビット）。
    pub options: &'a ExtractOptions,
    /// キャッシュの所有者（呼び出しプロセスの uid）。
    pub owner: u32,
}

/// layers を `root` へ展開する呼び出し側の本体。
pub type ExtractStep<'a, E> = dyn Fn(&[ImageLayer<'_>], &ExtractRoot) -> Result<(), E> + 'a;

/// [`PullSession::ensure_rootfs`] が呼び出し側へ任せる段。エラーは呼び出し側の型 `E` のまま返る。
pub struct RootfsUnpackSteps<'a, E> {
    /// 予算（期限・取り消し）の確認。各 layer を開く前と展開の前後に呼ぶ。
    pub check: &'a dyn Fn() -> Result<(), E>,
    /// descriptor の layer を検証済みハンドルで開く（重複 digest も 1 件ずつ呼ぶ）。
    pub open_layer: &'a dyn Fn(&Descriptor) -> Result<VerifiedLayerBlob, E>,
    /// 作業領域 `unpack/` を作る直前の確認（展開器の前提など）。命中時は呼ばない。
    pub before_unpack: &'a dyn Fn() -> Result<(), E>,
    /// `root` へ layers を展開する本体。
    pub extract: &'a ExtractStep<'a, E>,
}

impl PullSession<'_> {
    /// 展開済み rootfs があれば省き、無ければステージングで展開して成功時だけ公開する。
    ///
    /// - 命中: 同じ config・展開設定の記録があれば展開しない。layer の表現だけ違えば展開で検証し、公開はしない
    /// - 失敗: 作業領域 `unpack/` は残る（呼び出し側が [`PullSession::remove_unpack_dir`] か `abort` で消す）。
    ///   作りかけは公開先に現れない。公開先が信頼できなければ消さずに拒否する
    /// - 永続化: 記録の前に木を `syncfs`（Linux）、記録の名前・公開の `renameat`・祖先を sync する。
    ///   公開済みを使う前にも sync する（先に公開した pull の sync が済んだとは限らない）
    pub fn ensure_rootfs<E: From<RootfsRecordError>>(
        &self,
        request: RootfsUnpackRequest<'_>,
        steps: &RootfsUnpackSteps<'_, E>,
    ) -> Result<(), E> {
        let store = |e| E::from(RootfsRecordError::Store(e));
        let RootfsUnpackRequest {
            config,
            layers: descriptors,
            rootfs,
            options,
            owner,
        } = request;
        // 公開先 `rootfs/sha256` は検査済み root の fd 起点で作って開く（祖先の差し替えがおとりへ届かない。#4283）。
        // `rootfs` の所有者・権限を確かめてから配下の `sha256` を作る（検証前に配下を作らない）。
        let rootfs_parent = self.ensure_published_rootfs_parent().map_err(store)?;
        verify_private_meta(&rootfs_parent.metadata().map_err(store)?, owner)?;
        let rootfs_dir = rootfs_parent.ensure_sha256().map_err(store)?;
        verify_private_meta(&rootfs_dir.metadata().map_err(store)?, owner)?;
        let published_path = self.store.root().join("rootfs").join("sha256");
        // 公開済みでも件数の照合を飛ばさない（余分な layer を足した不整合な manifest を成功させない。OCI-1）。
        if descriptors.len() != rootfs.diff_ids().len() {
            return Err(RootfsRecordError::LayerCountMismatch.into());
        }
        let record = UnpackRecord::new(config, options, descriptors);
        let root_owner = expected_root_owner_for(options, owner)?;
        // 照合・公開の前に config へこの pull のリースを付け、manifest の登録まで木を回収から守る（OCI-7）。
        // blob のトークンの解放では外れず、publish・abort が外す（`rootfs_held`）。
        self.hold_rootfs(config).map_err(store)?;
        // layer の表現（圧縮 blob の digest・mediaType）だけ違うなら diff_ids が同じため展開物は同じ。
        // その場合は今回の descriptor で展開を検証するだけで（公開はしない）成功とする（OCI-1）。
        let mut verify_only = false;
        if let Some(entry) = inspect_published_entry(&rootfs_dir, config, owner, root_owner)? {
            match check_unpack_record(&entry, &record, owner)? {
                RecordMatch::Exact => {
                    self.sync_published_rootfs_dir(&rootfs_dir).map_err(store)?;
                    return Ok(());
                }
                RecordMatch::SameImageOtherLayers => verify_only = true,
            }
        }
        // descriptor の数だけ開く（重複 digest も別ハンドル。`image_layers_from` が件数の一致を要求する）。
        let verified = descriptors
            .iter()
            .map(|d| {
                (steps.check)()?;
                (steps.open_layer)(d)
            })
            .collect::<Result<Vec<_>, E>>()?;
        let refs: Vec<&VerifiedLayerBlob> = verified.iter().collect();
        let layers =
            image_layers_from(descriptors, &refs, rootfs).map_err(RootfsRecordError::Extract)?;
        // 作業領域は pull ディレクトリの fd 起点で作り、展開・記録・公開元の rename も同じ fd 起点で行う。
        // `staging/<id>` の差し替えは次の照合で fail-closed にする（無駄な展開を避けるため作成の前にも確かめる）。
        self.check_staging_dir_current().map_err(store)?;
        (steps.before_unpack)()?;
        let unpack_dir = self.create_unpack_dir().map_err(store)?;
        let staged_entry = unpack_dir
            .create_subdir("entry")
            .map_err(|_| RootfsRecordError::StagingDirFailed)?;
        let root = staged_entry
            .create_subdir(ROOTFS_SUBDIR)
            .map_err(|_| RootfsRecordError::StagingDirFailed)?;
        let extract_root = root.extract_root().map_err(store)?;
        (steps.check)()?;
        (steps.extract)(&layers, &extract_root)?;
        (steps.check)()?;
        // 展開の間の `staging/<id>` の差し替えを成功に見せない（fd 起点の操作はおとりへ届いていない。#4180）。
        self.check_staging_dir_current().map_err(store)?;
        if verify_only {
            // 検証だけの経路も公開済みのエントリを使うため、Exact と同じく使う前に sync する。
            return self.sync_published_rootfs_dir(&rootfs_dir).map_err(store);
        }
        // 記録より先に木の中身を永続化する（中身の欠けた木を記録つきで残さない）。
        staged_entry.sync_filesystem().map_err(store)?;
        write_unpack_record(&staged_entry, &record)?;
        // 記録の名前を公開の前に永続化する（記録の無いエントリが公開後に残ると、照合で拒否され続ける）。
        staged_entry.sync().map_err(store)?;
        // 公開先のパスが開いた公開先と同じ実体か、公開の前に確かめる（差し替えを成功に見せない。OCI-7・SEC-1・#4283）。
        if !rootfs_dir.matches_path(&published_path) {
            return Err(RootfsRecordError::CacheDirChanged.into());
        }
        let hex = hex_of(config).map_err(store)?;
        if unpack_dir
            .rename_child_into("entry", &rootfs_dir, hex)
            .is_err()
        {
            // 競合で他の pull が先に公開したなら、記録が一致するときだけ成功とする（不一致は拒否）。
            if let Ok(Some(entry)) = inspect_published_entry(&rootfs_dir, config, owner, root_owner)
            {
                check_unpack_record(&entry, &record, owner)?;
                self.sync_published_rootfs_dir(&rootfs_dir).map_err(store)?;
                return Ok(());
            }
            return Err(RootfsRecordError::PublishFailed.into());
        }
        self.sync_published_rootfs_dir(&rootfs_dir).map_err(store)
    }

    /// config のリースを登録・永続化してから `rootfs_held` に載せる（登録は冪等。失敗時は何も載せない）。
    fn hold_rootfs(&self, config: &Digest) -> Result<(), crate::error::OciError> {
        let mut guard = self.store.lock()?;
        let before = guard.inventory_portion();
        guard.acquire_lease(config.clone(), self.id().clone())?;
        guard.persist_inventory(before)?;
        self.rootfs_held.borrow_mut().insert(config.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use crate::image_management::RECORD_FILE;

    /// 試験用ディレクトリを排他作成する（REPAIR-12）。既存の名前（前回の残骸・symlink）は消さず・辿らず、
    /// 別名で作る。Drop で自分が作ったパスだけを消す。呼び出し側は返り値のパスを使う。
    fn fresh_dir(prefix: &str, tag: &str) -> crate::test_root::TestRoot {
        crate::test_root::test_root(prefix, tag)
    }

    /// 公開と命中の試験（Unix。所有者 uid と信頼条件の検査が Unix の前提）。
    #[cfg(unix)]
    mod ensure {
        use std::cell::Cell;
        use std::fs;
        use std::os::unix::fs::MetadataExt as _;

        use sha2::{Digest as _, Sha256};

        use super::super::*;
        use super::fresh_dir;
        use crate::config::parse_image_config_rootfs;
        use crate::image_management::{
            BlobReuse, ImageStore, ManifestComposition, PullId, PullPublishRequest, PullSession,
            RECORD_FILE,
        };

        fn sha256_digest(body: &[u8]) -> Digest {
            let hex: String = Sha256::digest(body)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            Digest::parse(&format!("sha256:{hex}")).expect("digest")
        }

        fn rootfs_of(ids: &[&Digest]) -> ImageRootFs {
            let ids: Vec<String> = ids.iter().map(|d| format!("\"{}\"", d.as_str())).collect();
            let body = format!(
                r#"{{"rootfs":{{"type":"layers","diff_ids":[{}]}}}}"#,
                ids.join(",")
            );
            parse_image_config_rootfs(body.as_bytes()).expect("rootfs")
        }

        /// OCI-1・#5395: 初回は展開して `<root>/rootfs/sha256/<config-hex>/` へ記録つきで公開し、
        /// 同じ設定の 2 回目は層を開かず展開もせずに成功する。
        #[test]
        fn oci1_5395_ensure_rootfs_publishes_then_hits_without_extracting() {
            let root = fresh_dir("fc-oci-unpack", "hit");
            let owner = fs::metadata(&root).expect("meta").uid();
            let store = ImageStore::open(&root).expect("open");
            let session = store.begin_pull_generated().expect("pull");
            let body = b"layer";
            let blob = root.join("layer-blob");
            fs::write(&blob, body).expect("blob");
            let layer = Descriptor {
                media_type: "application/vnd.oci.image.layer.v1.tar".to_owned(),
                digest: sha256_digest(body),
                size: body.len() as u64,
                platform: None,
            };
            let config = sha256_digest(b"config");
            let rootfs = rootfs_of(&[&layer.digest]);
            let options = ExtractOptions::new();
            let (opened, extracted) = (Cell::new(0), Cell::new(0));
            let open_layer = |d: &Descriptor| {
                opened.set(opened.get() + 1);
                let file = fs::File::open(&blob).map_err(|_| RootfsRecordError::RecordMissing)?;
                VerifiedLayerBlob::from_file(file, &d.digest, d.size, owner)
                    .map_err(RootfsRecordError::Extract)
            };
            let extract = |layers: &[ImageLayer<'_>], _: &ExtractRoot| {
                assert_eq!(layers.len(), 1);
                extracted.set(extracted.get() + 1);
                Ok(())
            };
            let steps = RootfsUnpackSteps {
                check: &|| Ok(()),
                open_layer: &open_layer,
                before_unpack: &|| Ok(()),
                extract: &extract,
            };
            let request = RootfsUnpackRequest {
                config: &config,
                layers: std::slice::from_ref(&layer),
                rootfs: &rootfs,
                options: &options,
                owner,
            };
            session.ensure_rootfs(request, &steps).expect("first");
            assert_eq!((opened.get(), extracted.get()), (1, 1));
            let entry = root
                .join("rootfs")
                .join("sha256")
                .join(hex_of(&config).expect("hex"));
            assert!(entry.join("rootfs").is_dir());
            assert!(entry.join(RECORD_FILE).is_file());
            session.ensure_rootfs(request, &steps).expect("second");
            assert_eq!((opened.get(), extracted.get()), (1, 1));

            // 件数の食い違いは公開済みでも拒否する（層は開かない）。
            let two = rootfs_of(&[&layer.digest, &layer.digest]);
            let mismatch = RootfsUnpackRequest {
                rootfs: &two,
                ..request
            };
            assert_eq!(
                session.ensure_rootfs(mismatch, &steps),
                Err(RootfsRecordError::LayerCountMismatch)
            );
            assert_eq!(opened.get(), 1);
            session.abort().expect("abort");
        }

        /// 1 層の固定のイメージ（層の中身は `b"layer"`）。config・層の blob をキャッシュへ置く。
        struct Hold {
            root: crate::test_root::TestRoot,
            owner: u32,
            layer: Descriptor,
            config: Digest,
            rootfs: ImageRootFs,
        }

        impl Hold {
            fn new(tag: &str) -> Self {
                use std::os::unix::fs::PermissionsExt as _;
                let root = fresh_dir("fc-oci-unpack", tag);
                let owner = fs::metadata(&root).expect("meta").uid();
                let blobs = root.join("blobs").join("sha256");
                fs::create_dir_all(&blobs).expect("blobs");
                let layer = Descriptor {
                    media_type: "application/vnd.oci.image.layer.v1.tar".to_owned(),
                    digest: sha256_digest(b"layer"),
                    size: 5,
                    platform: None,
                };
                let config = sha256_digest(b"config");
                for (d, body) in [(&layer.digest, &b"layer"[..]), (&config, &b"config"[..])] {
                    let p = blobs.join(hex_of(d).expect("hex"));
                    fs::write(&p, body).expect("blob");
                    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).expect("chmod");
                }
                let rootfs = rootfs_of(&[&layer.digest]);
                Self {
                    root,
                    owner,
                    layer,
                    config,
                    rootfs,
                }
            }

            /// `ensure_rootfs` を 1 回呼ぶ（展開器は何もしない）。
            fn ensure(&self, session: &PullSession<'_>) {
                self.try_ensure(session, false).expect("ensure");
            }

            /// `fail` なら展開器が失敗する。
            fn try_ensure(
                &self,
                session: &PullSession<'_>,
                fail: bool,
            ) -> Result<(), RootfsRecordError> {
                let blob = self.root.join("blobs").join("sha256").join("layer-src");
                fs::write(&blob, b"layer").expect("src");
                let open_layer = |d: &Descriptor| {
                    let file =
                        fs::File::open(&blob).map_err(|_| RootfsRecordError::RecordMissing)?;
                    VerifiedLayerBlob::from_file(file, &d.digest, d.size, self.owner)
                        .map_err(RootfsRecordError::Extract)
                };
                let steps = RootfsUnpackSteps {
                    check: &|| Ok(()),
                    open_layer: &open_layer,
                    before_unpack: &|| Ok(()),
                    extract: &|_: &[ImageLayer<'_>], _: &ExtractRoot| {
                        if fail {
                            Err(RootfsRecordError::PublishFailed)
                        } else {
                            Ok(())
                        }
                    },
                };
                let options = ExtractOptions::new();
                let request = RootfsUnpackRequest {
                    config: &self.config,
                    layers: std::slice::from_ref(&self.layer),
                    rootfs: &self.rootfs,
                    options: &options,
                    owner: self.owner,
                };
                session.ensure_rootfs(request, &steps)
            }

            fn leases(&self, store: &ImageStore) -> Vec<PullId> {
                store
                    .lock()
                    .expect("lock")
                    .blob_references(&self.config)
                    .leases
            }
        }

        /// OCI-7・#5395: 同じ config の blob トークンを解放しても、`ensure_rootfs` の保持のリースは残る。
        /// abort で外れる。
        #[test]
        fn oci7_5395_rootfs_hold_survives_blob_token_release() {
            let h = Hold::new("hold-token");
            let store = ImageStore::open(&h.root).expect("open");
            let mut session = store.begin_pull_generated().expect("pull");
            let id = session.id().clone();
            let BlobReuse::Leased(token) = session.lease_existing_blob(&h.config).expect("lease")
            else {
                panic!("expected Leased");
            };
            h.ensure(&session);
            session.release_leased(token).expect("release");
            assert_eq!(h.leases(&store), vec![id]);
            session.abort().expect("abort");
            assert_eq!(h.leases(&store), Vec::<PullId>::new());
        }

        /// OCI-7・#5395: `ensure_rootfs` の後の `lease_existing_blob` が Absent でも、保持のリースは残る。
        #[test]
        fn oci7_5395_rootfs_hold_survives_absent_reuse() {
            let h = Hold::new("hold-absent");
            fs::remove_file(
                h.root
                    .join("blobs")
                    .join("sha256")
                    .join(hex_of(&h.config).expect("hex")),
            )
            .expect("rm config");
            let store = ImageStore::open(&h.root).expect("open");
            let mut session = store.begin_pull_generated().expect("pull");
            let id = session.id().clone();
            h.ensure(&session);
            assert_eq!(h.leases(&store), vec![id.clone()]);
            assert!(matches!(
                session.lease_existing_blob(&h.config).expect("lease"),
                BlobReuse::Absent
            ));
            assert_eq!(h.leases(&store), vec![id]);
            session.abort().expect("abort");
            assert_eq!(h.leases(&store), Vec::<PullId>::new());
        }

        /// OCI-7・#5395: `ensure_rootfs` が展開の途中で失敗しても保持は残り（余分に残す側）、abort で外れる。
        #[test]
        fn oci7_5395_rootfs_hold_kept_after_failed_ensure() {
            let h = Hold::new("hold-fail");
            let store = ImageStore::open(&h.root).expect("open");
            let session = store.begin_pull_generated().expect("pull");
            let id = session.id().clone();
            assert_eq!(
                h.try_ensure(&session, true),
                Err(RootfsRecordError::PublishFailed)
            );
            assert_eq!(h.leases(&store), vec![id]);
            session.abort().expect("abort");
            assert_eq!(h.leases(&store), Vec::<PullId>::new());
        }

        /// OCI-7・SEC-5・#5395: `ensure_rootfs` が公開した木は、保持のリースがある間は回収で残り、
        /// abort の後の回収で記録ごと消える。
        #[test]
        fn oci7_5395_reclaim_keeps_held_tree_until_abort() {
            use crate::image_management::{ReclaimEntry, RootfsReclaim};
            let h = Hold::new("hold-reclaim");
            let store = ImageStore::open(&h.root).expect("open");
            let session = store.begin_pull_generated().expect("pull");
            h.ensure(&session);
            let entry = h
                .root
                .join("rootfs")
                .join("sha256")
                .join(hex_of(&h.config).expect("hex"));
            let mut rm = |e: &ReclaimEntry<'_>| e.remove_rootfs();
            let out = store.reclaim_unused_rootfs(&mut rm).expect("reclaim");
            assert_eq!(out, RootfsReclaim::default());
            assert!(entry.join(RECORD_FILE).is_file());
            session.abort().expect("abort");
            let out = store.reclaim_unused_rootfs(&mut rm).expect("reclaim");
            let hex = vec![hex_of(&h.config).expect("hex").to_owned()];
            assert_eq!(
                out,
                RootfsReclaim {
                    detached: hex.clone(),
                    removed: hex,
                    ..RootfsReclaim::default()
                }
            );
            assert!(!entry.exists());
        }

        /// OCI-7・SEC-5・#5395: 記録の無い公開済みの木（回収が記録を外した後に戻ったもの）は使わず拒否する。
        #[test]
        fn oci7_5395_published_tree_without_record_is_refused() {
            let h = Hold::new("no-record");
            let store = ImageStore::open(&h.root).expect("open");
            let session = store.begin_pull_generated().expect("pull");
            h.ensure(&session);
            let entry = h
                .root
                .join("rootfs")
                .join("sha256")
                .join(hex_of(&h.config).expect("hex"));
            fs::remove_file(entry.join(RECORD_FILE)).expect("remove record");
            // 展開器は呼ばれれば PublishFailed を返す。RecordMissing なら展開の前に拒否している。
            let err = h.try_ensure(&session, true).expect_err("refused");
            assert!(matches!(err, RootfsRecordError::RecordMissing), "{err:?}");
        }

        /// OCI-7・#5395: publish は保持のリースも外し、以後は登録済みの manifest が木を守る。
        #[test]
        fn oci7_5395_rootfs_hold_released_by_publish() {
            let h = Hold::new("hold-publish");
            let store = ImageStore::open(&h.root).expect("open");
            let mut session = store.begin_pull_generated().expect("pull");
            for d in [&h.config, &h.layer.digest] {
                assert!(matches!(
                    session.lease_existing_blob(d).expect("lease"),
                    BlobReuse::Leased(_)
                ));
            }
            h.ensure(&session);
            let manifest = sha256_digest(b"manifest");
            let composition =
                ManifestComposition::new(h.config.clone(), vec![h.layer.digest.clone()])
                    .expect("composition");
            session
                .publish(PullPublishRequest::new(manifest, composition))
                .expect("publish");
            assert_eq!(h.leases(&store), Vec::<PullId>::new());
        }
    }

    /// OCI-1・REPAIR-12(#3506): 前回の残骸（同名のディレクトリと古いファイル）があっても消さず、
    /// 別名の空のディレクトリを作る。残骸は無傷で残り、drop で新しい方だけが消える。
    #[test]
    fn oci1_repair12_3506_fresh_dir_leaves_stale_residue_untouched() {
        let parent = fresh_dir("fandhe-oci-stale-parent", "t");
        let stale = parent.join("stale");
        fs::create_dir_all(stale.join("old")).expect("stale dir");
        fs::write(stale.join(RECORD_FILE), b"stale").expect("stale file");
        let dir = crate::test_root::test_root_at(stale.clone());
        assert_ne!(&*dir, stale.as_path());
        assert_eq!(dir.parent(), Some(&*parent));
        assert_eq!(fs::read_dir(&dir).expect("read_dir").count(), 0);
        assert!(stale.join("old").is_dir());
        assert_eq!(fs::read(stale.join(RECORD_FILE)).expect("read"), b"stale");
        let new_path = dir.to_path_buf();
        drop(dir);
        assert!(!new_path.exists());
        assert!(stale.join("old").is_dir());
    }

    /// OCI-1・REPAIR-12(#3506): 残骸の symlink（実在ディレクトリ・宛先なし）を辿らない。
    #[cfg(unix)]
    #[test]
    fn oci1_repair12_3506_fresh_dir_does_not_follow_symlink_residue() {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        let parent = fresh_dir("fandhe-oci-symlink-parent", "t");
        let victim = parent.join("victim");
        fs::DirBuilder::new()
            .mode(0o755)
            .create(&victim)
            .expect("victim");
        fs::write(victim.join("keep"), b"keep").expect("keep");
        let link = parent.join("link");
        std::os::unix::fs::symlink(&victim, &link).expect("symlink");
        let target = parent.join("nowhere");
        let dangling = parent.join("dangling");
        std::os::unix::fs::symlink(&target, &dangling).expect("dangling");

        let d1 = crate::test_root::test_root_at(link.clone());
        let d2 = crate::test_root::test_root_at(dangling.clone());
        assert_ne!(&*d1, link.as_path());
        assert_ne!(&*d2, dangling.as_path());
        assert!(
            !fs::symlink_metadata(&d1)
                .expect("meta")
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_dir(&d1).expect("read_dir").count(), 0);
        assert_eq!(fs::read_dir(&victim).expect("victim dir").count(), 1);
        assert_eq!(fs::read(victim.join("keep")).expect("keep"), b"keep");
        assert_eq!(
            fs::metadata(&victim).expect("meta").permissions().mode() & 0o777,
            0o755
        );
        assert!(!target.exists());
    }
}

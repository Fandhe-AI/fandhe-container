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
        use std::cell::{Cell, RefCell};
        use std::fs;
        use std::os::unix::fs::MetadataExt as _;

        use sha2::{Digest as _, Sha256};

        use super::super::*;
        use super::fresh_dir;
        use crate::config::parse_image_config_rootfs;
        use crate::error::OciErrorCode;
        use crate::image_management::pull::publish_hook;
        use crate::image_management::{
            BlobReuse, ImageStore, ManifestComposition, PullId, PullPublishRequest, PullSession,
            RECORD_FILE,
        };
        use crate::layer::extract::SpecialBitsPolicy;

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
                self.run(
                    session,
                    &self.layer,
                    &ExtractOptions::new(),
                    &|| Ok(()),
                    &|| Ok(()),
                    &|| {
                        if fail {
                            Err(RootfsRecordError::PublishFailed)
                        } else {
                            Ok(())
                        }
                    },
                )
            }

            /// 層の descriptor・展開設定・各段を指定して `ensure_rootfs` を 1 回呼ぶ。
            fn run<E: From<RootfsRecordError>>(
                &self,
                session: &PullSession<'_>,
                layer: &Descriptor,
                options: &ExtractOptions,
                check: &dyn Fn() -> Result<(), E>,
                before_unpack: &dyn Fn() -> Result<(), E>,
                extract: &dyn Fn() -> Result<(), E>,
            ) -> Result<(), E> {
                let blob = self.root.join("blobs").join("sha256").join("layer-src");
                fs::write(&blob, b"layer").expect("src");
                let open_layer = |d: &Descriptor| {
                    let file =
                        fs::File::open(&blob).map_err(|_| RootfsRecordError::RecordMissing)?;
                    VerifiedLayerBlob::from_file(file, &d.digest, d.size, self.owner)
                        .map_err(|e| RootfsRecordError::Extract(e).into())
                };
                let steps = RootfsUnpackSteps {
                    check,
                    open_layer: &open_layer,
                    before_unpack,
                    extract: &|_: &[ImageLayer<'_>], _: &ExtractRoot| extract(),
                };
                let request = RootfsUnpackRequest {
                    config: &self.config,
                    layers: std::slice::from_ref(layer),
                    rootfs: &self.rootfs,
                    options,
                    owner: self.owner,
                };
                session.ensure_rootfs(request, &steps)
            }

            /// 各段が何もせず成功し、展開器だけ `extract` で差し替える。
            fn run_extract(
                &self,
                session: &PullSession<'_>,
                layer: &Descriptor,
                extract: &dyn Fn() -> Result<(), RootfsRecordError>,
            ) -> Result<(), RootfsRecordError> {
                let options = ExtractOptions::new();
                self.run(session, layer, &options, &|| Ok(()), &|| Ok(()), extract)
            }

            /// 公開先 `<root>/rootfs/sha256/<config-hex>`。
            fn entry(&self) -> std::path::PathBuf {
                self.root
                    .join("rootfs")
                    .join("sha256")
                    .join(hex_of(&self.config).expect("hex"))
            }

            /// 公開済みエントリの実体（inode）と記録の中身。
            fn published(&self) -> (u64, Vec<u8>) {
                (
                    fs::metadata(self.entry()).expect("entry").ino(),
                    fs::read(self.entry().join(RECORD_FILE)).expect("record"),
                )
            }

            /// 同じ diff_id で mediaType だけ違う層（`SameImageOtherLayers` になる）。
            fn other_layer(&self) -> Descriptor {
                Descriptor {
                    media_type: "application/vnd.oci.image.layer.nondistributable.v1.tar"
                        .to_owned(),
                    ..self.layer.clone()
                }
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

        /// 公開済みのエントリを使う前・公開の直後の sync の順。
        const PUBLISHED_SYNCS: [&str; 3] = ["rootfs/sha256", "rootfs", "root"];

        /// `ensure_rootfs` のエラーの型。呼び出し側の段の失敗（段の名前と何回目か）を記録の失敗と区別する。
        #[derive(Debug, PartialEq)]
        enum StepError {
            At(&'static str, u32),
            Record(RootfsRecordError),
        }

        impl From<RootfsRecordError> for StepError {
            fn from(e: RootfsRecordError) -> Self {
                Self::Record(e)
            }
        }

        /// OCI-1・#5411: `check`（層を開く前・展開の前・展開の後）・`before_unpack`・`extract` の失敗は
        /// そのまま返り、以降の段へ進まず、公開もしない。
        #[test]
        fn oci1_5411_step_failures_are_returned_and_not_published() {
            let cases = [
                (("check", 1), vec!["check"]),
                (("before_unpack", 1), vec!["check", "before_unpack"]),
                (("check", 2), vec!["check", "before_unpack", "check"]),
                (
                    ("extract", 1),
                    vec!["check", "before_unpack", "check", "extract"],
                ),
                (
                    ("check", 3),
                    vec!["check", "before_unpack", "check", "extract", "check"],
                ),
            ];
            for ((name, nth), expected) in cases {
                let h = Hold::new("step-fail");
                let store = ImageStore::open(&h.root).expect("open");
                let session = store.begin_pull_generated().expect("pull");
                let called = RefCell::new(Vec::new());
                let step = |current: &'static str| {
                    let mut called = called.borrow_mut();
                    called.push(current);
                    let count = called.iter().filter(|c| **c == current).count();
                    if current == name && count == nth as usize {
                        return Err(StepError::At(name, nth));
                    }
                    Ok(())
                };
                let result = h.run(
                    &session,
                    &h.layer,
                    &ExtractOptions::new(),
                    &|| step("check"),
                    &|| step("before_unpack"),
                    &|| step("extract"),
                );
                assert_eq!(result, Err(StepError::At(name, nth)));
                assert_eq!(*called.borrow(), expected, "{name} {nth}");
                assert!(!h.entry().exists(), "{name} {nth}");
                session.abort().expect("abort");
            }
        }

        /// OCI-1・OCI-7・#5411: 層の表現だけ違う公開済みの木は、展開で検証して sync だけ行い、公開し直さない。
        /// 検証の展開が失敗すればそのエラーを返し、公開済みの木は変えない。
        #[test]
        fn oci1_5411_other_layers_are_verified_without_publishing() {
            let h = Hold::new("verify-only");
            let store = ImageStore::open(&h.root).expect("open");
            let session = store.begin_pull_generated().expect("pull");
            h.ensure(&session);
            let before = h.published();
            session.abort().expect("abort");

            let other = h.other_layer();
            let session = store.begin_pull_generated().expect("pull");
            let extracted = Cell::new(0);
            publish_hook::take_steps();
            h.run_extract(&session, &other, &|| {
                extracted.set(extracted.get() + 1);
                Ok(())
            })
            .expect("verify");
            assert_eq!(extracted.get(), 1);
            assert_eq!(publish_hook::take_steps(), PUBLISHED_SYNCS);
            // 公開へ進まないため、作業領域のエントリに記録を書かない。
            let staged = session.staging_dir().join("unpack").join("entry");
            assert!(staged.is_dir());
            assert!(!staged.join(RECORD_FILE).exists());
            assert_eq!(h.published(), before);
            session.abort().expect("abort");

            let session = store.begin_pull_generated().expect("pull");
            assert_eq!(
                h.run_extract(&session, &other, &|| Err(RootfsRecordError::PublishFailed)),
                Err(RootfsRecordError::PublishFailed)
            );
            assert_eq!(publish_hook::take_steps(), Vec::<&str>::new());
            assert_eq!(h.published(), before);
        }

        /// OCI-1・OCI-7・#5411: 展開の間に別の pull が先に公開したら、記録を照合し、一致（層の表現だけの違いを含む）
        /// なら先の木を使って成功し、展開設定が違えば拒否する。どちらも先の木は変えない。
        #[test]
        fn oci1_5411_lost_publish_race_uses_winner_only_when_record_matches() {
            let same = ExtractOptions::new();
            let other_settings = ExtractOptions {
                special_bits: SpecialBitsPolicy::PreserveIfChowned,
                ..ExtractOptions::new()
            };
            let refused = Err(RootfsRecordError::SettingsMismatch);
            for (other_layer, options, expected) in [
                (false, &same, Ok(())),
                (true, &same, Ok(())),
                (false, &other_settings, refused),
            ] {
                let h = Hold::new("race");
                let store = ImageStore::open(&h.root).expect("open");
                let session = store.begin_pull_generated().expect("pull");
                let winner = store.begin_pull_generated().expect("winner");
                let layer = if other_layer {
                    h.other_layer()
                } else {
                    h.layer.clone()
                };
                let before = Cell::new(None);
                let ok = || Ok::<(), RootfsRecordError>(());
                let result = h.run_extract(&session, &h.layer, &|| {
                    h.run(&winner, &layer, options, &ok, &ok, &ok)?;
                    before.set(Some(h.published()));
                    publish_hook::take_steps();
                    Ok(())
                });
                assert_eq!(result, expected);
                let mut steps = vec!["tree", "entry", "publish"];
                if expected.is_ok() {
                    steps.extend(PUBLISHED_SYNCS);
                }
                assert_eq!(publish_hook::take_steps(), steps);
                assert_eq!(Some(h.published()), before.take());
            }
        }

        /// OCI-1・SEC-5・#5411: 公開に失敗し、照合できる公開済みのエントリが無い（無い・信頼できない）なら
        /// `PublishFailed` を返し、信頼できないエントリは消さない。
        #[test]
        fn oci1_5411_failed_publish_without_trusted_entry_is_publish_failed() {
            let h = Hold::new("publish-fail");
            let store = ImageStore::open(&h.root).expect("open");
            let session = store.begin_pull_generated().expect("pull");
            publish_hook::fail_at(Some("publish"));
            assert_eq!(
                h.try_ensure(&session, false),
                Err(RootfsRecordError::PublishFailed)
            );
            publish_hook::fail_at(None);
            assert!(!h.entry().exists());
            session.abort().expect("abort");

            // `rootfs/` の無いエントリが展開の間に現れる（空でないため公開の rename が失敗する）。
            let session = store.begin_pull_generated().expect("pull");
            let stray = h.entry().join("stray");
            let result = h.run_extract(&session, &h.layer, &|| {
                fs::create_dir_all(&stray).expect("stray");
                Ok(())
            });
            assert_eq!(result, Err(RootfsRecordError::PublishFailed));
            assert!(stray.is_dir());
            assert!(!h.entry().join(RECORD_FILE).exists());
        }

        /// OCI-2・OCI-7・#5401: 初回は 木 → エントリ → 公開 → `rootfs/sha256` → `rootfs` → root の順に通り、
        /// 公開済みを使う 2 回目は後ろの 3 つの sync だけを通る。
        #[test]
        fn oci2_oci7_5401_publish_syncs_in_order() {
            let h = Hold::new("sync-order");
            let store = ImageStore::open(&h.root).expect("open");
            let session = store.begin_pull_generated().expect("pull");
            publish_hook::take_steps();
            h.ensure(&session);
            assert_eq!(
                publish_hook::take_steps(),
                [
                    "tree",
                    "entry",
                    "publish",
                    "rootfs/sha256",
                    "rootfs",
                    "root"
                ]
            );
            h.ensure(&session);
            assert_eq!(publish_hook::take_steps(), PUBLISHED_SYNCS);
        }

        /// OCI-2・OCI-7・#5401: 公開の前の sync の失敗は公開せずに返す。公開の後の sync の失敗も返すが、公開した木は
        /// 残り、次の呼び出しが展開せずに sync をやり直す（失敗が続く間は公開済みの木も成功にしない）。
        #[test]
        fn oci2_oci7_5401_sync_failure_is_returned() {
            let order = [
                "tree",
                "entry",
                "publish",
                "rootfs/sha256",
                "rootfs",
                "root",
            ];
            for (at, name) in order.into_iter().enumerate() {
                if name == "publish" {
                    continue;
                }
                let h = Hold::new("sync-fail");
                let store = ImageStore::open(&h.root).expect("open");
                let session = store.begin_pull_generated().expect("pull");
                publish_hook::take_steps();
                publish_hook::fail_at(Some(name));
                let err = h.try_ensure(&session, false).expect_err(name);
                assert!(
                    matches!(err, RootfsRecordError::Store(_)),
                    "{name}: {err:?}"
                );
                assert_eq!(err.code(), OciErrorCode::Internal, "{name}");
                assert_eq!(publish_hook::take_steps(), order[..=at], "{name}");
                let published = at > 2;
                assert_eq!(h.entry().join(RECORD_FILE).is_file(), published, "{name}");
                assert_eq!(h.entry().exists(), published, "{name}");
                if published {
                    // 展開器は呼ばれれば PublishFailed を返す。Store なら展開せずに sync で失敗している。
                    let again = h.try_ensure(&session, true).expect_err(name);
                    assert_eq!(again, err, "{name}");
                    publish_hook::fail_at(None);
                    h.try_ensure(&session, true).expect("retry");
                } else {
                    publish_hook::fail_at(None);
                    // 記録は木の sync の後、エントリの sync の前に書く。
                    let staged = session.staging_dir().join("unpack").join("entry");
                    assert_eq!(staged.join(RECORD_FILE).is_file(), name == "entry");
                }
            }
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

//! `RemoveImage` の後に参照の無い展開済み rootfs を回収する配線の結合試験（OCI-7・CRI-2・REPAIR-12。#5395）。
//!
//! 実際の経路（`CriImageService::remove_image` → `PersistentImageStore::remove_resolving` → 回収）を、
//! 一時ディレクトリの在庫 root だけで通す。レジストリにも root にも出ない。
#![cfg(unix)]

#[path = "../../net/tests/support/exclusive_dir.rs"]
mod exclusive_dir;

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use fandhe_container_cri::image_service::{CriImageService, ImageRecord, ImageStore as _};
use fandhe_container_cri::runtime::v1::{self, image_service_server::ImageService as _};
use fandhe_container_oci::image_management::{
    ImageStore as OciStore, ImageTagSource, ManifestComposition, TagKey,
};
use fandhe_container_oci::layer::extract::ExtractOptions;
use fandhe_container_oci::reference::{Digest, RegistryHost, Repository, Tag};
use fandhe_container_plugin_cri::image_inventory::PersistentImageStore;
use tonic::Request;

const MANIFEST: &str = "sha256:a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0";
const LIVE: &str = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1";
const ORPHAN: &str = "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2";
const CRI_ID: &str = "sha256:c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";

/// 回収のスレッドを待つ上限（届かなければ回数が合わずに落ちる）。
const WAIT: std::time::Duration = std::time::Duration::from_secs(30);

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// manifest（config は `LIVE`）を在庫に載せ、`LIVE` と `ORPHAN` の展開済みの木を置き、CRI の記録を 1 件入れる。
fn fixture(
    tag: &str,
    reclaim: Option<Arc<OnceLock<ExtractOptions>>>,
) -> (Tmp, PathBuf, Arc<PersistentImageStore>, CriImageService) {
    let d = exclusive_dir::create_in(&std::env::temp_dir(), &format!("fc-plugin-cri-{tag}"))
        .expect("tmp dir");
    let t = Tmp(std::fs::canonicalize(d).expect("canonicalize"));
    let images_root = t.0.join("images");
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&images_root)
            .expect("mkdir 0700");
    }
    let oci = OciStore::open(&images_root).expect("open oci");
    oci.lock()
        .expect("lock")
        .register_manifest(
            Digest::parse(MANIFEST).expect("manifest"),
            ManifestComposition::new(
                Digest::parse(&format!("sha256:{LIVE}")).expect("config"),
                vec![],
            )
            .expect("comp"),
        )
        .expect("register manifest");
    oci.tag_image(
        &ImageTagSource::Manifest(Digest::parse(MANIFEST).expect("manifest")),
        TagKey::new(
            RegistryHost::parse("registry.example").expect("host"),
            Repository::parse("lib/app").expect("repo"),
            Tag::parse("seed").expect("tag"),
        ),
    )
    .expect("persist inventory");
    for hex in [LIVE, ORPHAN] {
        let tree = tree(&images_root, hex);
        std::fs::create_dir_all(&tree).expect("tree");
        std::fs::write(tree.join("f"), b"x").expect("file");
    }
    let store = PersistentImageStore::open(&images_root).expect("persistent");
    let store = match reclaim {
        Some(o) => store.with_rootfs_reclaim(o),
        None => store,
    };
    store
        .upsert(
            ImageRecord::new(
                CRI_ID,
                vec!["docker.io/library/busybox:1.36".to_owned()],
                vec![],
                4096,
            )
            .expect("record"),
        )
        .expect("upsert");
    let store = Arc::new(store);
    let svc = CriImageService::with_store(Arc::clone(&store) as _);
    (t, images_root, store, svc)
}

fn tree(images_root: &Path, hex: &str) -> PathBuf {
    images_root
        .join("rootfs")
        .join("sha256")
        .join(hex)
        .join("rootfs")
}

async fn remove_image(svc: &CriImageService) {
    svc.remove_image(Request::new(v1::RemoveImageRequest {
        image: Some(v1::ImageSpec {
            image: "docker.io/library/busybox:1.36".to_owned(),
            ..Default::default()
        }),
    }))
    .await
    .expect("remove image");
}

/// OCI-7・CRI-2（#5395）: `RemoveImage` の後、manifest の参照が無い木だけが消え、参照のある木は残る。
#[tokio::test]
async fn oci7_cri2_5395_remove_image_reclaims_only_unreferenced_tree() {
    let opts = Arc::new(OnceLock::new());
    opts.set(ExtractOptions::new()).expect("set");
    let (_t, root, store, svc) = fixture("reclaim-on", Some(opts));
    remove_image(&svc).await;
    assert_eq!(store.wait_rootfs_reclaim_idle(WAIT), 1);
    assert!(
        !root.join("rootfs").join("sha256").join(ORPHAN).exists(),
        "orphan tree remains"
    );
    assert_eq!(
        std::fs::read(tree(&root, LIVE).join("f")).expect("live tree"),
        b"x"
    );
}

/// OCI-7・SEC-5（#5395）: 展開設定が未確定（所有者の扱いが分からない）なら回収しない。
#[tokio::test]
async fn oci7_sec5_5395_unresolved_extract_options_skip_reclaim() {
    let (_t, root, store, svc) = fixture("reclaim-unset", Some(Arc::new(OnceLock::new())));
    remove_image(&svc).await;
    assert_eq!(store.wait_rootfs_reclaim_idle(WAIT), 0);
    assert_eq!(
        std::fs::read(tree(&root, ORPHAN).join("f")).expect("orphan tree"),
        b"x"
    );
    assert_eq!(
        std::fs::read(tree(&root, LIVE).join("f")).expect("live tree"),
        b"x"
    );
}

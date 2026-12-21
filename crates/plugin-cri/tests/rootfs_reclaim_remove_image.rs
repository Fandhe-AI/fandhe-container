//! `RemoveImage` の後に参照の無い展開済み rootfs を回収する配線の結合試験（OCI-7・CRI-2・SEC-5・REPAIR-12。#5395・#5454）。
//!
//! 実際の経路（`CriImageService::remove_image` → `PersistentImageStore::remove_resolving` → 回収のスレッド）を、
//! 一時ディレクトリの在庫 root だけで通す。レジストリにも root にも出ない。
#![cfg(unix)]

#[path = "../../net/tests/support/exclusive_dir.rs"]
mod exclusive_dir;

use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_container_core::state_store::CRI_IMAGE_STORE_SUBDIR;
use fandhe_container_cri::image_service::{CriImageService, ImageRecord, ImageStore as _};
use fandhe_container_cri::runtime::v1::{self, image_service_server::ImageService as _};
use fandhe_container_oci::image_management::{
    ContainerRefId, ImageStore as OciStore, ImageTagSource, ManifestComposition, TagKey,
};
use fandhe_container_oci::layer::extract::ExtractOptions;
use fandhe_container_oci::reference::{Digest, RegistryHost, Repository, Tag};
use fandhe_container_plugin_cri::adapter::production_image_store_in;
use fandhe_container_plugin_cri::image_inventory::PersistentImageStore;
use tonic::Request;

const MANIFEST: &str = "sha256:a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0";
const LIVE: &str = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1";
const ORPHAN: &str = "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2";
const CRI_ID: &str = "sha256:c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";
const CRI_MANIFEST: &str =
    "sha256:a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3";
const IMAGE: &str = "docker.io/library/busybox:1.36";

/// 回収のスレッドを待つ上限（届かなければ回数が合わずに落ちる）。
const WAIT: Duration = Duration::from_secs(30);

type Options = Arc<Mutex<Option<ExtractOptions>>>;

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> Tmp {
    let d = exclusive_dir::create_in(&std::env::temp_dir(), &format!("fc-plugin-cri-{tag}"))
        .expect("tmp dir");
    Tmp(std::fs::canonicalize(d).expect("canonicalize"))
}

fn resolved() -> Options {
    Arc::new(Mutex::new(Some(ExtractOptions::new())))
}

/// 在庫 root を 0700 で作り、manifest（config は `LIVE`。コンテナ参照つき）を載せ、`LIVE` と `ORPHAN` の
/// 展開済みの木を置く。
fn seed(images_root: &Path) {
    let mut b = std::fs::DirBuilder::new();
    b.mode(0o700)
        .recursive(true)
        .create(images_root)
        .expect("mkdir 0700");
    let oci = OciStore::open(images_root).expect("open oci");
    let manifest = Digest::parse(MANIFEST).expect("manifest");
    oci.lock()
        .expect("lock")
        .register_manifest(
            manifest.clone(),
            ManifestComposition::new(
                Digest::parse(&format!("sha256:{LIVE}")).expect("config"),
                vec![],
            )
            .expect("comp"),
        )
        .expect("register manifest");
    oci.tag_image(
        &ImageTagSource::Manifest(manifest.clone()),
        TagKey::new(
            RegistryHost::parse("registry.example").expect("host"),
            Repository::parse("lib/app").expect("repo"),
            Tag::parse("seed").expect("tag"),
        ),
    )
    .expect("persist inventory");
    oci.register_container_ref(&ContainerRefId::new("c1").expect("ref"), &manifest)
        .expect("container ref");
    for hex in [LIVE, ORPHAN] {
        let tree = tree(images_root, hex);
        std::fs::create_dir_all(&tree).expect("tree");
        std::fs::write(tree.join("f"), b"x").expect("file");
    }
}

/// config が `config` の manifest を、タグつきで oci の在庫に載せる（本番の `upsert` は manifest の無い記録を書かない）。
fn publish(images_root: &Path, manifest: &str, config: &str) {
    let oci = OciStore::open(images_root).expect("open oci");
    let manifest = Digest::parse(manifest).expect("manifest");
    let config = ManifestComposition::new(Digest::parse(config).expect("config"), vec![]);
    let key = TagKey::new(
        RegistryHost::parse("registry.example").expect("host"),
        Repository::parse("lib/app").expect("repo"),
        Tag::parse("cri").expect("tag"),
    );
    let mut guard = oci.lock().expect("lock");
    guard
        .register_manifest(manifest.clone(), config.expect("comp"))
        .expect("register manifest");
    guard
        .tag_image(&ImageTagSource::Manifest(manifest), key)
        .expect("persist inventory");
}

/// `seed` した在庫を直接開き、`id` の CRI の記録を 1 件入れる。
fn fixture(
    tag: &str,
    id: &str,
    reclaim: Option<Options>,
) -> (Tmp, PathBuf, Arc<PersistentImageStore>, CriImageService) {
    let t = tmp(tag);
    let images_root = t.0.join("images");
    seed(&images_root);
    let store = PersistentImageStore::open(&images_root).expect("persistent");
    let store = Arc::new(match reclaim {
        Some(o) => store.with_rootfs_reclaim(o),
        None => store,
    });
    let svc = service(&store, id);
    (t, images_root, store, svc)
}

fn service(store: &Arc<PersistentImageStore>, id: &str) -> CriImageService {
    store
        .upsert(ImageRecord::new(id, vec![IMAGE.to_owned()], vec![], 4096).expect("record"))
        .expect("upsert");
    CriImageService::with_store(Arc::clone(store) as _)
}

fn tree(images_root: &Path, hex: &str) -> PathBuf {
    images_root
        .join("rootfs")
        .join("sha256")
        .join(hex)
        .join("rootfs")
}

fn remains(images_root: &Path, hex: &str) -> bool {
    std::fs::read(tree(images_root, hex).join("f"))
        .ok()
        .as_deref()
        == Some(b"x".as_slice())
}

async fn remove_image(
    svc: &CriImageService,
    image: &str,
) -> Result<v1::RemoveImageResponse, tonic::Status> {
    svc.remove_image(Request::new(v1::RemoveImageRequest {
        image: Some(v1::ImageSpec {
            image: image.to_owned(),
            ..Default::default()
        }),
    }))
    .await
    .map(tonic::Response::into_inner)
}

/// OCI-7・CRI-2（#5395）: `RemoveImage` の後、参照の無い木だけが消え、コンテナ参照のある木は残る。
#[tokio::test]
async fn oci7_cri2_5395_remove_image_reclaims_only_unreferenced_tree() {
    let (_t, root, store, svc) = fixture("reclaim-on", CRI_ID, Some(resolved()));
    remove_image(&svc, IMAGE).await.expect("remove image");
    assert_eq!(store.wait_rootfs_reclaim_idle(WAIT), 1);
    assert!(
        !root.join("rootfs").join("sha256").join(ORPHAN).exists(),
        "orphan tree remains"
    );
    assert!(remains(&root, LIVE));
}

/// OCI-7・SEC-5（#5395）: 展開設定が未確定（所有者の扱いが分からない）なら回収しない。
#[tokio::test]
async fn oci7_sec5_5395_unresolved_extract_options_skip_reclaim() {
    let (_t, root, store, svc) = fixture("reclaim-unset", CRI_ID, Some(Arc::default()));
    remove_image(&svc, IMAGE).await.expect("remove image");
    assert_eq!(store.wait_rootfs_reclaim_idle(WAIT), 0);
    assert!(remains(&root, ORPHAN));
    assert!(remains(&root, LIVE));
}

/// OCI-7・CRI-2（#5454）: 使用中で拒否した `RemoveImage` は回収を依頼しない。
#[tokio::test]
async fn oci7_cri2_5454_in_use_remove_image_does_not_reclaim() {
    let live_id = format!("sha256:{LIVE}");
    let (_t, root, store, svc) = fixture("reclaim-inuse", &live_id, Some(resolved()));
    let err = remove_image(&svc, IMAGE).await.expect_err("in use");
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    assert_eq!(store.wait_rootfs_reclaim_idle(WAIT), 0);
    assert!(remains(&root, ORPHAN));
    assert!(remains(&root, LIVE));
}

/// OCI-7・CRI-2（#5454）: 該当の無い `RemoveImage` は成功を返し、回収を依頼しない。
#[tokio::test]
async fn oci7_cri2_5454_absent_remove_image_does_not_reclaim() {
    let (_t, root, store, svc) = fixture("reclaim-absent", CRI_ID, Some(resolved()));
    remove_image(&svc, "docker.io/library/alpine:3.20")
        .await
        .expect("absent is ok");
    assert_eq!(store.wait_rootfs_reclaim_idle(WAIT), 0);
    assert!(remains(&root, ORPHAN));
}

/// OCI-7・REPAIR-4（#5454）: 回収が失敗しても `RemoveImage` は成功を返し、木は消さずに残す。
#[tokio::test]
async fn oci7_repair4_5454_reclaim_failure_keeps_remove_image_ok() {
    let (_t, root, store, svc) = fixture("reclaim-fail", CRI_ID, Some(resolved()));
    // group から書き込める置き場は信用せず、回収は `FailedPrecondition` で何も動かさない（#5700）。
    let rootfs = root.join("rootfs");
    std::fs::set_permissions(&rootfs, std::fs::Permissions::from_mode(0o770)).expect("chmod");
    remove_image(&svc, IMAGE).await.expect("remove image");
    assert_eq!(store.wait_rootfs_reclaim_idle(WAIT), 1);
    assert!(remains(&root, ORPHAN));
    assert!(remains(&root, LIVE));
    let _ = std::fs::set_permissions(&rootfs, std::fs::Permissions::from_mode(0o700));
}

/// OCI-7・CRI-2（#5454）: 本番の組み立て `production_image_store_in` に展開設定を渡すと、`RemoveImage` の後に回収する。
#[tokio::test]
async fn oci7_cri2_5454_production_image_store_in_wires_reclaim() {
    let t = tmp("reclaim-prod");
    std::fs::set_permissions(&t.0, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let root = t.0.join(CRI_IMAGE_STORE_SUBDIR);
    seed(&root);
    publish(&root, CRI_MANIFEST, CRI_ID);
    let store = production_image_store_in(&t.0, None, None, Some(resolved())).expect("open");
    let svc = service(&store, CRI_ID);
    remove_image(&svc, IMAGE).await.expect("remove image");
    assert_eq!(store.wait_rootfs_reclaim_idle(WAIT), 1);
    assert!(!root.join("rootfs").join("sha256").join(ORPHAN).exists());
    assert!(remains(&root, LIVE));
}

/// OCI-7・REPAIR-5（#5424）: 別の回収が `@reclaim-lock` を持つ間の `RemoveImage` は待たずに返り、回収のスレッドが
/// 間を置いて 1 回やり直して、ロックが外れた後に参照の無い木を消す。
#[tokio::test]
async fn oci7_repair5_5424_busy_reclaim_after_remove_image_retries_in_worker() {
    let t = tmp("reclaim-busy");
    let root = t.0.join("images");
    seed(&root);
    let held = std::fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(fandhe_container_oci::image_management::IMAGE_STORE_RECLAIM_LOCK_FILE_NAME))
        .expect("open lock");
    held.try_lock().expect("hold");
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let held = Mutex::new(Some(held));
    let pauses = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&pauses);
    let wait = Mutex::new(wait);
    let store = PersistentImageStore::open(&root)
        .expect("persistent")
        .with_rootfs_reclaim_pause(resolved(), move || {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // RemoveImage が戻った合図を受けたときだけロックを手放す（RPC が回収を待つと合図が来ず、木が残って落ちる）。
            if wait.lock().expect("wait").recv_timeout(WAIT).is_ok() {
                drop(held.lock().expect("held").take());
            }
        });
    let store = Arc::new(store);
    let svc = service(&store, CRI_ID);
    remove_image(&svc, IMAGE).await.expect("remove image");
    go.send(()).expect("release");
    assert_eq!(store.wait_rootfs_reclaim_idle(WAIT), 1);
    assert_eq!(pauses.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(!root.join("rootfs").join("sha256").join(ORPHAN).exists());
    assert!(remains(&root, LIVE));
}

//! `RemoveImage` の後に参照の無い展開済み rootfs を回収する配線の結合試験（OCI-7・CRI-2・SEC-5・REPAIR-12。#5395・#5454）と、
//! CRI の外で消えたイメージの記録を落とす突き合わせの結合試験（CRI-1・#4264）。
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
use fandhe_container_cri::image_pull::{ImagePuller, PullError, PullRequest, PulledImage};
use fandhe_container_cri::image_service::{CriImageService, ImageRecord, ImageStore as _};
use fandhe_container_cri::runtime::v1::{self, image_service_server::ImageService as _};
use fandhe_container_oci::image_management::{
    ContainerRefId, ImageRmOptions, ImageRmTarget, ImageStore as OciStore, ImageTagSource,
    ManifestComposition, StoppedContainers, TagKey,
};
use fandhe_container_oci::layer::extract::ExtractOptions;
use fandhe_container_oci::reference::{
    Digest, ImageReference, Reference, RegistryHost, Repository, Tag,
};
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
/// `RemoveImage` で外す側の manifest と config（`IMAGE` のタグが指す。コンテナ参照なし）。
const GONE_MANIFEST: &str =
    "sha256:a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4";
const GONE: &str = "c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4";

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

/// OCI-7・REPAIR-5（#5424・#5704）: 別の回収が `@reclaim-lock` を持つ間の `RemoveImage` は待たずに返り、回収のスレッドが
/// 短い間から段階的にやり直す。間の途中に来た `RemoveImage` も待たずに返り、ロックが外れた後の回収が両方の木を消す。
#[tokio::test]
async fn oci7_repair5_5704_busy_reclaim_retries_and_covers_later_remove_image() {
    const LATER: &str = "docker.io/library/alpine:3.20";
    let t = tmp("reclaim-busy");
    let root = t.0.join("images");
    seed_gone(&root, &format!("sha256:{GONE}"), &[LATER]);
    let held = std::fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(fandhe_container_oci::image_management::IMAGE_STORE_RECLAIM_LOCK_FILE_NAME))
        .expect("open lock");
    held.try_lock().expect("hold");
    let (paused_tx, paused) = std::sync::mpsc::channel::<()>();
    let (go, go_rx) = std::sync::mpsc::channel::<()>();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let pause = {
        let seen = Arc::clone(&seen);
        let (held, paused_tx, go_rx) = (
            Mutex::new(Some(held)),
            Mutex::new(paused_tx),
            Mutex::new(go_rx),
        );
        move |d: Duration| {
            let n = {
                let mut seen = seen.lock().expect("seen");
                seen.push(d);
                seen.len()
            };
            // 1 回目の間は後続の RemoveImage が戻るまで止まり、3 回目の間でロックを手放す。
            if n == 1 {
                let _ = paused_tx.lock().expect("tx").send(());
                let _ = go_rx.lock().expect("rx").recv_timeout(WAIT);
            }
            if n == 3 {
                drop(held.lock().expect("held").take());
            }
        }
    };
    let store = PersistentImageStore::open(&root)
        .expect("persistent")
        .with_rootfs_reclaim_pause(resolved(), pause);
    let store = Arc::new(store);
    let svc = service(&store, CRI_ID);
    let later = ImageRecord::new(
        format!("sha256:{GONE}"),
        vec![LATER.to_owned()],
        vec![],
        4096,
    );
    store.upsert(later.expect("record")).expect("upsert");
    remove_image(&svc, IMAGE).await.expect("remove image");
    paused.recv_timeout(WAIT).expect("first pause");
    remove_image(&svc, LATER).await.expect("later remove image");
    // 後続の RemoveImage は回収のスレッドが 1 回目の間で止まったまま返る（回収を待っていない）。
    assert_eq!(seen.lock().expect("seen").len(), 1);
    assert_eq!(store.wait_rootfs_reclaim_idle(Duration::ZERO), 0);
    go.send(()).expect("release");
    // 1 回目の依頼の回（やり直しで両方の木を消す）と、まとめた後続の依頼の回。
    assert_eq!(store.wait_rootfs_reclaim_idle(WAIT), 2);
    let ms = Duration::from_millis;
    assert_eq!(
        *seen.lock().expect("seen"),
        vec![ms(250), ms(500), ms(1000)]
    );
    assert!(!root.join("rootfs").join("sha256").join(ORPHAN).exists());
    assert!(!root.join("rootfs").join("sha256").join(GONE).exists());
    assert!(remains(&root, LIVE));
}

fn tag_key(s: &str) -> TagKey {
    let r = ImageReference::parse(s).expect("parse");
    let Reference::Tag(t) = r.reference() else {
        panic!("not a tag");
    };
    TagKey::new(r.registry().clone(), r.repository().clone(), t.clone())
}

/// `seed` に、config が `config` の manifest `GONE_MANIFEST` と `GONE` の木を足し、`tags` を付ける。
fn seed_gone(images_root: &Path, config: &str, tags: &[&str]) {
    seed(images_root);
    let oci = OciStore::open(images_root).expect("open oci");
    let manifest = Digest::parse(GONE_MANIFEST).expect("manifest");
    let comp = ManifestComposition::new(Digest::parse(config).expect("config"), vec![]);
    // 登録とタグ付けを同じ排他区間で行う（`tag_image` が manifest ごと保存する）。
    let mut guard = oci.lock().expect("lock");
    guard
        .register_manifest(manifest.clone(), comp.expect("comp"))
        .expect("register manifest");
    for t in tags {
        guard
            .tag_image(&ImageTagSource::Manifest(manifest.clone()), tag_key(t))
            .expect("tag");
    }
    if tags.is_empty() {
        // タグの無い manifest を保存させる: 仮のタグで保存し、そのタグを `seed` の manifest へ付け替える。
        let seed = ImageTagSource::Manifest(Digest::parse(MANIFEST).expect("seed"));
        for source in [ImageTagSource::Manifest(manifest.clone()), seed] {
            guard.tag_image(&source, tag_key(MOVED_TAG)).expect("tag");
        }
    }
    drop(guard);
    std::fs::create_dir_all(tree(images_root, GONE)).expect("tree");
    std::fs::write(tree(images_root, GONE).join("f"), b"x").expect("file");
}

/// `seed_gone` の在庫に `id` の記録（タグ `tags`・digest `digests`）を入れ、`IMAGE` を `RemoveImage` して回収を待つ。
/// 戻り値は在庫に残ったタグ（文字列の昇順）と、`GONE_MANIFEST` が在庫に残るか。
async fn remove_gone(
    tag: &str,
    config: &str,
    oci_tags: &[&str],
    record: (Vec<String>, Vec<String>),
) -> (Tmp, PathBuf, Vec<String>, bool) {
    let t = tmp(tag);
    let root = t.0.join("images");
    seed_gone(&root, config, oci_tags);
    let store = Arc::new(
        PersistentImageStore::open(&root)
            .expect("open")
            .with_rootfs_reclaim(resolved()),
    );
    let id = format!("sha256:{GONE}");
    store
        .upsert(ImageRecord::new(&id, record.0, record.1, 4096).expect("record"))
        .expect("upsert");
    let svc = CriImageService::with_store(Arc::clone(&store) as _);
    remove_image(&svc, &id).await.expect("remove image");
    assert_eq!(store.wait_rootfs_reclaim_idle(WAIT), 1);
    let oci = OciStore::open(&root).expect("open oci");
    let guard = oci.lock().expect("lock");
    let mut tags: Vec<String> = guard.tags().map(|(k, _)| k.to_string()).collect();
    tags.sort();
    let kept = guard
        .composition(&Digest::parse(GONE_MANIFEST).expect("d"))
        .is_some();
    drop(guard);
    (t, root, tags, kept)
}

const SEED_TAG: &str = "registry.example/lib/app:seed";
/// タグの無い manifest を作るために `seed` の manifest へ付け替える仮のタグ。
const MOVED_TAG: &str = "registry.example/lib/app:moved";

/// OCI-7・CRI-2（#5424）: `RemoveImage` は在庫の対応するタグと参照の無くなった manifest も外し、その木が回収で消える。
/// コンテナ参照のある manifest・その木は残る。
#[tokio::test]
async fn oci7_cri2_5424_remove_image_untags_inventory_and_reclaims_tree() {
    let config = format!("sha256:{GONE}");
    let (_t, root, tags, kept) = remove_gone(
        "untag-tag",
        &config,
        &[IMAGE],
        (vec![IMAGE.to_owned()], vec![]),
    )
    .await;
    assert_eq!(tags, vec![SEED_TAG.to_owned()]);
    assert!(!kept);
    assert!(!root.join("rootfs").join("sha256").join(GONE).exists());
    assert!(remains(&root, LIVE));
}

/// OCI-7・CRI-2（#5424）: タグの無い（digest で pull した）記録は、digest の指す manifest を外す。
#[tokio::test]
async fn oci7_cri2_5424_digest_only_record_removes_untagged_manifest() {
    let config = format!("sha256:{GONE}");
    let digest = format!("docker.io/library/busybox@{GONE_MANIFEST}");
    let (_t, root, tags, kept) =
        remove_gone("untag-digest", &config, &[], (vec![], vec![digest])).await;
    assert_eq!(tags, vec![MOVED_TAG.to_owned(), SEED_TAG.to_owned()]);
    assert!(!kept);
    assert!(!root.join("rootfs").join("sha256").join(GONE).exists());
}

/// OCI-7・CRI-2（#5424）: 記録に無いタグ（CLI の `image tag` など）が残る manifest は、記録のタグだけ外して木も残す。
#[tokio::test]
async fn oci7_cri2_5424_other_tag_keeps_manifest_and_tree() {
    let config = format!("sha256:{GONE}");
    let other = "registry.example/lib/other:keep";
    let digest = format!("docker.io/library/busybox@{GONE_MANIFEST}");
    let record = (vec![IMAGE.to_owned()], vec![digest]);
    let (_t, root, tags, kept) = remove_gone("untag-other", &config, &[IMAGE, other], record).await;
    assert_eq!(tags, vec![SEED_TAG.to_owned(), other.to_owned()]);
    assert!(kept);
    assert!(remains(&root, GONE));
}

/// OCI-7・CRI-2（#5424）: 記録のタグが在庫で別の image（config）を指していれば、そのタグも manifest も外さない。
#[tokio::test]
async fn oci7_cri2_5424_tag_of_other_image_is_kept() {
    let other_config = format!("sha256:{ORPHAN}");
    let (_t, root, tags, kept) = remove_gone(
        "untag-foreign",
        &other_config,
        &[IMAGE],
        (vec![IMAGE.to_owned()], vec![]),
    )
    .await;
    assert_eq!(tags, vec![tag_key(IMAGE).to_string(), SEED_TAG.to_owned()]);
    assert!(kept);
    assert!(remains(&root, ORPHAN));
}

/// 在庫に載せ済みの `GONE_MANIFEST` を publish 済みとして合図し、解放まで待ってから `IMAGE` の pull の結果を返す。
struct PublishedThenWait {
    published: Mutex<std::sync::mpsc::Sender<()>>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}

impl ImagePuller for PublishedThenWait {
    fn pull(&self, _request: &PullRequest) -> Result<PulledImage, PullError> {
        let _ = self.published.lock().expect("lock").send(());
        let _ = self.release.lock().expect("lock").recv_timeout(WAIT);
        Ok(PulledImage {
            id: format!("sha256:{GONE}"),
            repo_tags: vec![IMAGE.to_owned()],
            repo_digests: vec![],
            size: 4096,
        })
    }
}

/// OCI-7・CRI-2（#5424）: `PullImage` の publish と `upsert` の間に `RemoveImage` が在庫まで外すと、`upsert` は同じ
/// `@lock` の区間で manifest が無いのを見て書かない（記録だけが戻って中身の無いイメージに見えない）。
#[tokio::test]
async fn oci7_cri2_5424_upsert_after_remove_image_sees_untagged_inventory() {
    let t = tmp("reclaim-order");
    let root = t.0.join("images");
    seed_gone(&root, &format!("sha256:{GONE}"), &[IMAGE]);
    let store = PersistentImageStore::open(&root).expect("open");
    let store = Arc::new(store.with_published_check());
    let (published_tx, published_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let puller = PublishedThenWait {
        published: Mutex::new(published_tx),
        release: Mutex::new(release_rx),
    };
    let svc = Arc::new(service(&store, &format!("sha256:{GONE}")).with_puller(Arc::new(puller)));
    let spec = || {
        Some(v1::ImageSpec {
            image: IMAGE.to_owned(),
            ..Default::default()
        })
    };
    let pull = {
        let svc = Arc::clone(&svc);
        let req = v1::PullImageRequest {
            image: spec(),
            ..Default::default()
        };
        tokio::spawn(async move { svc.pull_image(Request::new(req)).await })
    };
    tokio::task::spawn_blocking(move || published_rx.recv_timeout(WAIT))
        .await
        .expect("join")
        .expect("published");
    remove_image(&svc, IMAGE).await.expect("remove image");
    release_tx.send(()).expect("release");
    let err = pull
        .await
        .expect("join")
        .expect_err("upsert must see the removal");
    assert_eq!(err.code(), tonic::Code::Internal);
    let req = v1::ImageStatusRequest {
        image: spec(),
        ..Default::default()
    };
    let status = svc.image_status(Request::new(req)).await.expect("status");
    assert_eq!(status.into_inner().image, None);
    assert_eq!(store.list().expect("list"), vec![]);
}

/// oci の `image rm`（CLI と同じ手順）で `GONE_MANIFEST` を在庫から消す。plugin-cri の記録には触らない。
fn rm_gone_outside_cri(root: &Path) {
    let oci = OciStore::open(root).expect("open oci");
    let target = ImageRmTarget::Tag(tag_key(GONE_TAG));
    oci.lock()
        .expect("lock")
        .execute_image_rm(
            oci.root(),
            &target,
            &ImageRmOptions::default(),
            &StoppedContainers::new(),
        )
        .expect("image rm");
}

const GONE_TAG: &str = "registry.example/lib/gone:1";

/// 本番の組み立てで、コンテナ参照のある `LIVE`（`IMAGE`）と `GONE`（`GONE_TAG`）の記録を入れた状態ルート。
fn production_with_gone(tag: &str) -> (Tmp, PathBuf, Arc<PersistentImageStore>) {
    let t = tmp(tag);
    std::fs::set_permissions(&t.0, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let root = t.0.join(CRI_IMAGE_STORE_SUBDIR);
    seed_gone(&root, &format!("sha256:{GONE}"), &[GONE_TAG]);
    let store = production_image_store_in(&t.0, None, None, Some(resolved())).expect("open");
    for (hex, tag) in [(LIVE, IMAGE), (GONE, GONE_TAG)] {
        let id = format!("sha256:{hex}");
        store
            .upsert(ImageRecord::new(&id, vec![tag.to_owned()], vec![], 4096).expect("record"))
            .expect("upsert");
    }
    (t, root, store)
}

/// `ListImages` の ID の一覧と、`GONE_TAG` の `ImageStatus` がイメージを返すか。
async fn seen(store: &Arc<PersistentImageStore>) -> (Vec<String>, bool) {
    let svc = CriImageService::with_store(Arc::clone(store) as _);
    let list = svc.list_images(Request::new(v1::ListImagesRequest::default()));
    let images = list.await.expect("list").into_inner().images;
    let status = svc.image_status(Request::new(v1::ImageStatusRequest {
        image: Some(v1::ImageSpec {
            image: GONE_TAG.to_owned(),
            ..Default::default()
        }),
        verbose: false,
    }));
    let found = status.await.expect("status").into_inner().image.is_some();
    (images.into_iter().map(|i| i.id).collect(), found)
}

/// CRI-1・CRI-2・OCI-7（#4264）: CRI の外で manifest が消えたイメージは、開き直すと `ListImages`・`ImageStatus` から消える。
/// 参照の無い木は回収し、コンテナが参照する木と記録は残す。
#[tokio::test]
async fn cri1_cri2_oci7_4264_reopen_drops_image_removed_outside_cri() {
    let (t, root, store) = production_with_gone("reconcile-open");
    rm_gone_outside_cri(&root);
    drop(store);
    let store = production_image_store_in(&t.0, None, None, Some(resolved())).expect("reopen");
    assert_eq!(seen(&store).await, (vec![format!("sha256:{LIVE}")], false));
    assert_eq!(store.wait_rootfs_reclaim_idle(WAIT), 1);
    assert!(!root.join("rootfs").join("sha256").join(GONE).exists());
    assert!(remains(&root, LIVE));
}

/// CRI-1・CRI-2・OCI-7（#4264）: 稼働中に CRI の外で manifest が消えたイメージは、次の `ListImages`・`ImageStatus` から消える。
/// 参照の無い木は回収し、コンテナが参照する木と記録は残す。
#[tokio::test]
async fn cri1_cri2_oci7_4264_running_service_sees_image_removed_outside_cri() {
    let (_t, root, store) = production_with_gone("reconcile-read");
    let both = vec![format!("sha256:{LIVE}"), format!("sha256:{GONE}")];
    assert_eq!(seen(&store).await, (both, true));
    rm_gone_outside_cri(&root);
    assert_eq!(seen(&store).await, (vec![format!("sha256:{LIVE}")], false));
    assert_eq!(store.wait_rootfs_reclaim_idle(WAIT), 1);
    assert!(!root.join("rootfs").join("sha256").join(GONE).exists());
    assert!(remains(&root, LIVE));
}

/// CRI-1・CRI-2・OCI-7（#4264）: 開いたままでも、次の `RemoveImage`（該当なし）の区間で消えた記録を落とし、木を回収する。
#[tokio::test]
async fn cri1_cri2_oci7_4264_next_write_drops_image_removed_outside_cri() {
    let (_t, root, store) = production_with_gone("reconcile-write");
    rm_gone_outside_cri(&root);
    let svc = CriImageService::with_store(Arc::clone(&store) as _);
    remove_image(&svc, "docker.io/library/none:1")
        .await
        .expect("absent is ok");
    assert_eq!(seen(&store).await, (vec![format!("sha256:{LIVE}")], false));
    assert_eq!(store.wait_rootfs_reclaim_idle(WAIT), 1);
    assert!(!root.join("rootfs").join("sha256").join(GONE).exists());
    assert!(remains(&root, LIVE));
}

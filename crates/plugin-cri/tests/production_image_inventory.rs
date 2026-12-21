//! 本番の組み立て（`CriPluginBackends::production`）を通した在庫の再起動復元の結合試験
//! （CRI-1・CRI-2・OCI-7・REPAIR-12。#4176）。
//!
//! `production()` は環境の状態ルート（rootless は `$XDG_RUNTIME_DIR/fandhe-container`）を使うため、試験バイナリ自身を
//! 子プロセスとして 2 回（pull 段・再起動後の確認段）起動し、同じ一時の `XDG_RUNTIME_DIR` を渡す。
//! pull はレジストリへ出ない固定の puller で行い、在庫の永続化と共有の配線だけを見る。root では既定の状態ルートが
//! 実機のパスになるため非 root を前提として明示検証し、満たさなければ失敗させる（skip で成功扱いにしない）。
//! 子の実行は期限つきで回収する（REPAIR-5）。`production()` の状態ルートは Linux 以外では解決できない（macOS・Windows ホストは `FailedPrecondition`）ため
//! Linux 限定（永続ストア自体の Unix 共通の検証は oci 側）。
#![cfg(target_os = "linux")]

#[path = "../../net/tests/support/exclusive_dir.rs"]
mod exclusive_dir;
#[path = "../../core/tests/support/reap.rs"]
mod reap;

use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use fandhe_container_core::state_store::{CRI_IMAGE_STORE_SUBDIR, StateRoot};
use fandhe_container_cri::image_pull::{ImagePuller, PullError, PullRequest, PulledImage};
use fandhe_container_cri::image_service::CriImageService;
use fandhe_container_cri::runtime::v1::{self, image_service_server::ImageService as _};
use fandhe_container_oci::image_management::{
    ImageStore as OciStore, ImageTagSource, ManifestComposition, TagKey,
};
use fandhe_container_oci::reference::{Digest, ImageReference, Reference};
use fandhe_container_plugin_cri::adapter::CriPluginBackends;
use tonic::Request;

const ENV_PHASE: &str = "FC_CRI_INV_PHASE";
const CHILD_TEST: &str = "child_phase";
const TAG: &str = "docker.io/library/busybox:1.36";

fn image_id() -> String {
    format!("sha256:{}", "c".repeat(64))
}

struct FixedPuller;

impl ImagePuller for FixedPuller {
    /// 本番の puller と同じく、状態ルートの在庫 root の oci の在庫へ manifest（config は `image_id`）を publish してから
    /// 返す（本番の在庫は manifest の無い記録を書かない）。
    fn pull(&self, _request: &PullRequest) -> Result<PulledImage, PullError> {
        let root = StateRoot::resolve(None).expect("state root");
        let oci = OciStore::open(&root.path().join(CRI_IMAGE_STORE_SUBDIR)).expect("open oci");
        let manifest = Digest::parse(&format!("sha256:{}", "d".repeat(64))).expect("manifest");
        let config = Digest::parse(&image_id()).expect("config");
        let r = ImageReference::parse(TAG).expect("tag");
        let Reference::Tag(tag) = r.reference() else {
            panic!("not a tag");
        };
        let key = TagKey::new(r.registry().clone(), r.repository().clone(), tag.clone());
        let mut guard = oci.lock().expect("lock");
        guard
            .register_manifest(
                manifest.clone(),
                ManifestComposition::new(config, vec![]).expect("comp"),
            )
            .expect("register manifest");
        guard
            .tag_image(&ImageTagSource::Manifest(manifest), key)
            .expect("publish");
        drop(guard);
        Ok(PulledImage {
            id: image_id(),
            repo_tags: vec![TAG.to_owned()],
            repo_digests: vec!["docker.io/library/busybox@sha256:1111".to_owned()],
            size: 4096,
        })
    }
}

fn spec() -> Option<v1::ImageSpec> {
    Some(v1::ImageSpec {
        image: TAG.to_owned(),
        ..Default::default()
    })
}

fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .map(|l| l.split_whitespace().nth(2) == Some("0"))
        })
        .unwrap_or(false)
}

/// 子プロセスの本体。`FC_CRI_INV_PHASE` が無いとき（通常の試験実行）は何もしない。
#[tokio::test]
async fn child_phase() {
    let Ok(phase) = std::env::var(ENV_PHASE) else {
        return;
    };
    let backends = CriPluginBackends::production().expect("production");
    let svc = CriImageService::with_store(Arc::clone(backends.images()))
        .with_puller(Arc::new(FixedPuller));
    match phase.as_str() {
        "pull" => {
            let resp = svc
                .pull_image(Request::new(v1::PullImageRequest {
                    image: spec(),
                    ..Default::default()
                }))
                .await
                .expect("pull");
            assert_eq!(resp.into_inner().image_ref, image_id());
        }
        "verify" => {
            let images = svc
                .list_images(Request::new(v1::ListImagesRequest::default()))
                .await
                .expect("list")
                .into_inner()
                .images;
            assert_eq!(images.len(), 1);
            assert_eq!(images[0].id, image_id());
            assert_eq!(images[0].repo_tags, vec![TAG.to_owned()]);
            let status = svc
                .image_status(Request::new(v1::ImageStatusRequest {
                    image: spec(),
                    ..Default::default()
                }))
                .await
                .expect("status")
                .into_inner();
            assert_eq!(status.image.expect("image").id, image_id());
            // create のタグ解決（bundle 供給と共有の在庫）。
            let rec = backends.images().get(TAG).expect("get").expect("record");
            assert_eq!(rec.id(), image_id());
            backends
                .production_bundle_provider()
                .expect("bundle provider");
        }
        other => panic!("unknown phase {other}"),
    }
}

fn run_child(xdg: &Path, phase: &str) {
    let mut cmd = Command::new(std::env::current_exe().expect("exe"));
    cmd.args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
        .env("XDG_RUNTIME_DIR", xdg)
        .env(ENV_PHASE, phase);
    let out = reap::output_within(&mut cmd, std::time::Duration::from_secs(120))
        .unwrap_or_else(|e| panic!("phase {phase} child: {e}"));
    assert!(
        out.status.success(),
        "phase {phase} failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("1 passed"),
        "phase {phase} did not run the child test"
    );
}

/// CRI-1・CRI-2・OCI-7: 本番の組み立てで PullImage した在庫が、プロセスの再起動後も
/// ListImages・ImageStatus・タグの解決（create の入口）に同じ値で出る。
#[test]
fn cri1_cri2_oci7_production_inventory_survives_restart() {
    if std::env::var_os(ENV_PHASE).is_some() {
        return;
    }
    assert!(
        !is_root(),
        "PRECONDITION FAILED: must run as non-root (the default state root would be a host path)"
    );
    let base = std::env::temp_dir().canonicalize().expect("temp dir");
    let xdg = exclusive_dir::create_in(&base, "fc-cri-prodinv").expect("mkdir");
    run_child(&xdg, "pull");
    run_child(&xdg, "verify");
    let _ = std::fs::remove_dir_all(&xdg);
}

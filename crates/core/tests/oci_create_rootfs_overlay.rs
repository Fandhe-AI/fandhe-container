//! overlay の rootfs の記録（契約 17）の結合試験（OCI-2・OCI-5・#5395）。
//!
//! 公開 API（`create_with_image`・`ContainerImage::with_rootfs_overlay`・`start`・実 `FileStateStore`）だけを
//! crate の外から呼ぶ。記録と印の版、展開器との併用の拒否、既定の不変、start の拒否を具体値で確かめる。
//! `FileStateStore` は Linux 限定のため本ファイルも Linux のみ（root 不要）。

#![cfg(target_os = "linux")]

#[path = "support/scratch_root.rs"]
mod scratch_root;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::oci_runtime::{
    ContainerImage, ContainerImageRefs, ImageManifestDigest, ImageRefGeneration,
    ImageRefRegistration, ImageRefRelease, ImageRootfsUnpacked, ImageRootfsUnpacker, LaunchSpec,
    LaunchedProcess, ProcessLauncher, StartTimeouts, create_with_image, start,
};
use fandhe_container_core::state_store::{FileStateStore, StateRoot};
use fandhe_container_core::traits::{
    ContainerId, ContainerState, CreateRequest, ErrorCode, GetStateRequest, RootfsOverlayRecord,
    StartRequest, StateStore, TraitError,
};
use serde_json::{Value, json};

const MANIFEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const LOWER: &str = "/var/lib/fandhe/images/rootfs/sha256/ab/rootfs";

static SEQ: AtomicU32 = AtomicU32::new(0);

/// bundle（config.json と空の rootfs）と状態ルートを置く一時ディレクトリ。
struct Sandbox {
    dir: PathBuf,
    _scratch: scratch_root::ScratchDir,
}

impl Sandbox {
    fn new() -> Self {
        let scratch = scratch_root::ScratchDir::new(
            &format!(
                "fandhe-core-overlay-it-{}",
                SEQ.fetch_add(1, Ordering::SeqCst)
            ),
            Duration::from_secs(10),
        );
        let dir = scratch.path().join("sandbox");
        let bundle = dir.join("bundle");
        for d in ["rootfs", "upper", "work"] {
            std::fs::create_dir_all(bundle.join(d)).expect("bundle dirs");
        }
        std::fs::write(
            bundle.join("config.json"),
            serde_json::to_vec(&json!({
                "ociVersion": "1.2.0",
                "root": {"path": "rootfs"},
                "process": {"user": {"uid": 0, "gid": 0}, "args": ["/bin/true"], "cwd": "/"},
                "linux": {"namespaces": [{"type": "pid"}, {"type": "mount"}, {"type": "user"}]}
            }))
            .expect("ser"),
        )
        .expect("config");
        Self {
            dir,
            _scratch: scratch,
        }
    }

    fn store(&self) -> FileStateStore {
        let root = StateRoot::from_override(self.dir.join("state")).expect("root");
        FileStateStore::open(root).expect("open store")
    }

    fn request(&self) -> CreateRequest {
        CreateRequest::new(ContainerId::new("c1").expect("id"), self.dir.join("bundle"))
            .expect("request")
    }

    fn state_json(&self) -> Value {
        let bytes = std::fs::read(self.dir.join("state").join("c1").join("state.json"))
            .expect("state.json");
        serde_json::from_slice(&bytes).expect("parse")
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// 呼び出しを記録する `ContainerImageRefs`。
#[derive(Default)]
struct Refs {
    calls: Mutex<Vec<&'static str>>,
}

impl Refs {
    fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    fn push(&self, c: &'static str) {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).push(c);
    }
}

impl ContainerImageRefs for Refs {
    fn register(
        &self,
        _id: &ContainerId,
        _manifest: &ImageManifestDigest,
    ) -> Result<ImageRefRegistration, TraitError> {
        self.push("register");
        Ok(ImageRefRegistration::Registered)
    }
    fn release(&self, _id: &ContainerId) -> Result<ImageRefRelease, TraitError> {
        self.push("release");
        Ok(ImageRefRelease::Released)
    }
    fn bind(&self, _id: &ContainerId) -> Result<ImageRefGeneration, TraitError> {
        self.push("bind");
        Ok(ImageRefGeneration::from_raw(1))
    }
    fn registration(&self, _id: &ContainerId) -> Result<Option<ImageRefGeneration>, TraitError> {
        Ok(None)
    }
    fn release_if(
        &self,
        _id: &ContainerId,
        _expected: ImageRefGeneration,
    ) -> Result<ImageRefRelease, TraitError> {
        self.push("release_if");
        Ok(ImageRefRelease::NotRegistered)
    }
}

/// 呼ばれたら回数だけ数える展開器（overlay との併用では呼ばれてはならない）。
#[derive(Default)]
struct CountingUnpacker(AtomicUsize);

impl ImageRootfsUnpacker for CountingUnpacker {
    fn unpack(
        &self,
        _manifest: &ImageManifestDigest,
        _rootfs: &Path,
    ) -> Result<ImageRootfsUnpacked, TraitError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(ImageRootfsUnpacked::default())
    }
}

/// launch の回数だけ数えて失敗する launcher（start が launch まで進まないことの観測用）。
#[derive(Default)]
struct CountingLauncher(AtomicUsize);

impl ProcessLauncher for CountingLauncher {
    fn launch(
        &self,
        _spec: &LaunchSpec,
        _timeout: Duration,
    ) -> Result<Box<dyn LaunchedProcess>, TraitError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(TraitError::new(ErrorCode::Internal, "must not launch"))
    }
    fn confirm_no_process(&self, _id: &ContainerId, _timeout: Duration) -> Result<(), TraitError> {
        Ok(())
    }
}

fn overlay() -> RootfsOverlayRecord {
    RootfsOverlayRecord::new(
        PathBuf::from(LOWER),
        PathBuf::from("upper"),
        PathBuf::from("work"),
    )
    .expect("overlay")
}

fn manifest() -> ImageManifestDigest {
    ImageManifestDigest::new(MANIFEST).expect("digest")
}

/// OCI-2・OCI-5(#5395): overlay つきの create は参照を登録・確定し、印の版で 3 層を記録する。読み戻しも一致する。
#[test]
fn oci2_oci5_5395_create_with_image_records_rootfs_overlay() {
    let sb = Sandbox::new();
    let store = sb.store();
    let refs = Refs::default();
    let ov = overlay();
    let m = manifest();
    let record = create_with_image(
        &store,
        &OpRecorder::new(),
        ContainerImage::new(&refs, &m).with_rootfs_overlay(&ov),
        &sb.request(),
    )
    .expect("create");
    assert_eq!(record.status().state(), ContainerState::Created);
    assert_eq!(record.rootfs_overlay(), Some(&ov));
    assert_eq!(refs.calls(), vec!["register", "bind"]);
    let state = sb.state_json();
    assert_eq!(state["ociVersion"], "1.2.0+fandhe.rootfs-overlay");
    assert_eq!(
        state["rootfsOverlay"],
        json!({"lower": LOWER, "upper": "upper", "work": "work"})
    );
    let got = store
        .get(&GetStateRequest::new(ContainerId::new("c1").expect("id")))
        .expect("get");
    assert_eq!(got.rootfs_overlay(), Some(&ov));
}

/// OCI-5(#5395): overlay なしの create は従来どおり `1.2.0` で書き、overlay の欄を持たない。
#[test]
fn oci5_5395_create_without_overlay_keeps_legacy_state() {
    let sb = Sandbox::new();
    let store = sb.store();
    let refs = Refs::default();
    let m = manifest();
    let record = create_with_image(
        &store,
        &OpRecorder::new(),
        ContainerImage::new(&refs, &m),
        &sb.request(),
    )
    .expect("create");
    assert_eq!(record.rootfs_overlay(), None);
    let state = sb.state_json();
    assert_eq!(state["ociVersion"], "1.2.0");
    assert_eq!(state.get("rootfsOverlay"), None);
}

/// OCI-2(#5395): overlay と展開器の併用は参照の登録・展開・状態作成の前に `InvalidArgument` で拒む。
#[test]
fn oci2_5395_overlay_with_unpacker_is_rejected_before_register() {
    let sb = Sandbox::new();
    let store = sb.store();
    let refs = Refs::default();
    let unpacker = CountingUnpacker::default();
    let ov = overlay();
    let m = manifest();
    let err = create_with_image(
        &store,
        &OpRecorder::new(),
        ContainerImage::new(&refs, &m)
            .with_unpacker(&unpacker)
            .with_rootfs_overlay(&ov),
        &sb.request(),
    )
    .expect_err("must reject");
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert_eq!(
        err.message(),
        "rootfs overlay cannot be combined with an unpacker"
    );
    assert_eq!(refs.calls(), Vec::<&str>::new());
    assert_eq!(unpacker.0.load(Ordering::SeqCst), 0);
    let missing = store
        .get(&GetStateRequest::new(ContainerId::new("c1").expect("id")))
        .expect_err("no state");
    assert_eq!(missing.code(), ErrorCode::NotFound);
}

/// OCI-2(#5395): start は overlay の記録を launch の前に `Unimplemented` で拒み、状態は Created のまま残る。
#[test]
fn oci2_5395_start_rejects_rootfs_overlay_record() {
    let sb = Sandbox::new();
    let store = sb.store();
    let refs = Refs::default();
    let ov = overlay();
    let m = manifest();
    create_with_image(
        &store,
        &OpRecorder::new(),
        ContainerImage::new(&refs, &m).with_rootfs_overlay(&ov),
        &sb.request(),
    )
    .expect("create");
    let launcher = Arc::new(CountingLauncher::default());
    let dyn_launcher: Arc<dyn ProcessLauncher> = launcher.clone();
    let err = match start(
        &store,
        &OpRecorder::new(),
        &dyn_launcher,
        &StartRequest::new(ContainerId::new("c1").expect("id")),
        &StartTimeouts::default(),
    ) {
        Ok(_) => panic!("must reject"),
        Err(e) => e,
    };
    assert_eq!(err.code(), ErrorCode::Unimplemented);
    assert_eq!(
        err.message(),
        "rootfs overlay is not supported by start yet"
    );
    assert_eq!(launcher.0.load(Ordering::SeqCst), 0);
    let got = store
        .get(&GetStateRequest::new(ContainerId::new("c1").expect("id")))
        .expect("get");
    assert_eq!(got.status().state(), ContainerState::Created);
    assert_eq!(got.revision().value(), 0);
}

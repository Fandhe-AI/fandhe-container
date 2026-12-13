//! overlay の rootfs の記録（契約 17）の結合試験（OCI-2・OCI-5・#5395）。
//!
//! 公開 API（`create_with_image`・`ContainerImage::with_rootfs_overlay`・`start`・実 `FileStateStore`）だけを
//! crate の外から呼ぶ。記録と印の版、展開器との併用の拒否、既定の不変、start の拒否を具体値で確かめる。
//! start の拒否は層の固定・層へ届く bind の元の結果（`InvalidArgument`）と監査の記録で、bind との併用は launch へ進むことで確かめる。
//! `FileStateStore` は Linux 限定のため本ファイルも Linux のみ（root 不要）。

#![cfg(target_os = "linux")]

#[path = "support/scratch_root.rs"]
mod scratch_root;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_container_core::audit_log::{AuditEvent, AuditLayer, AuditRecord, AuditSink};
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

/// 記録を貯める監査 sink。
#[derive(Default)]
struct VecSink(Mutex<Vec<AuditRecord>>);

impl AuditSink for VecSink {
    fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(record.clone());
        Ok(())
    }
}

/// launch の回数だけ数えて失敗する launcher（start が launch まで進まないことの観測用）。拒否は `VecSink` へ記録する。
#[derive(Default)]
struct CountingLauncher(AtomicUsize, VecSink);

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
    fn rejection_audit_sink(&self) -> Option<&dyn AuditSink> {
        Some(&self.1)
    }
}

fn overlay() -> RootfsOverlayRecord {
    overlay_at(Path::new(LOWER))
}

fn overlay_at(lower: &Path) -> RootfsOverlayRecord {
    RootfsOverlayRecord::new(
        lower.to_path_buf(),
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
    assert_eq!(ov.owner(), None);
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

/// OCI-2・SEC-1(#5395): core が bundle へ作った層は、印のトークンと upper・work の (dev, ino) を
/// `rootfsOverlay.owner` に書き、再オープンの読み戻しも一致する。呼び出し側の記録（上の試験）は証跡を持たない。
#[test]
fn oci2_sec1_5395_bundle_overlay_records_owner_marker() {
    use std::os::unix::fs::MetadataExt;
    let sb = Sandbox::new();
    let bundle = sb.dir.join("bundle");
    for d in ["rootfs", "upper", "work"] {
        std::fs::remove_dir(bundle.join(d)).expect("rm");
    }
    let refs = Refs::default();
    let m = manifest();
    let record = create_with_image(
        &sb.store(),
        &OpRecorder::new(),
        ContainerImage::new(&refs, &m).with_bundle_rootfs_overlay(Path::new(LOWER)),
        &sb.request(),
    )
    .expect("create");
    let owner = record
        .rootfs_overlay()
        .and_then(|o| o.owner())
        .expect("owner")
        .clone();
    let marker = bundle.join(".fandhe-overlay/.fandhe-overlay-owner");
    assert_eq!(
        std::fs::read_to_string(&marker).expect("marker"),
        format!("{}\n", owner.token())
    );
    assert_eq!(std::fs::metadata(&marker).unwrap().mode() & 0o7777, 0o400);
    let id = |p: &str| {
        let md = std::fs::metadata(bundle.join(p)).unwrap();
        (md.dev(), md.ino())
    };
    let (up, wk) = (id(".fandhe-overlay/upper"), id(".fandhe-overlay/work"));
    assert_eq!((owner.upper_identity(), owner.work_identity()), (up, wk));
    let state = sb.state_json();
    assert_eq!(
        state["rootfsOverlay"],
        json!({
            "lower": LOWER, "upper": ".fandhe-overlay/upper", "work": ".fandhe-overlay/work",
            "owner": {
                "token": owner.token(),
                "upper": {"dev": up.0, "ino": up.1},
                "work": {"dev": wk.0, "ino": wk.1}
            }
        })
    );
    let got = sb
        .store()
        .get(&GetStateRequest::new(ContainerId::new("c1").expect("id")))
        .expect("get");
    assert_eq!(got.rootfs_overlay().and_then(|o| o.owner()), Some(&owner));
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

/// overlay つきで create し、元が `src` の bind を config に足してから start する。エラーと監査の記録（理由、
/// 理由の無い記録は `path:<宛先>`）を返し、拒否なら launch に進まず Created のまま残ることも確かめる。
fn start_with_overlay(
    sb: &Sandbox,
    name: &str,
    lower: &Path,
    src: &Path,
) -> (ErrorCode, String, Vec<String>) {
    // 起動の予約はプロセス内で ID ごとのため、並列の試験どうしで ID を分ける。
    let id = ContainerId::new(name).expect("id");
    let store = sb.store();
    let refs = Refs::default();
    let ov = overlay_at(lower);
    let m = manifest();
    create_with_image(
        &store,
        &OpRecorder::new(),
        ContainerImage::new(&refs, &m).with_rootfs_overlay(&ov),
        &CreateRequest::new(id.clone(), sb.dir.join("bundle")).expect("request"),
    )
    .expect("create");
    let bundle = sb.dir.join("bundle");
    let mut config: Value =
        serde_json::from_slice(&std::fs::read(bundle.join("config.json")).expect("read config"))
            .expect("parse config");
    config["hostname"] = json!("box");
    config["linux"]["namespaces"] = json!([
        {"type": "pid"}, {"type": "mount"}, {"type": "user"}, {"type": "uts"}, {"type": "ipc"}
    ]);
    config["mounts"] =
        json!([{"destination": "/mnt", "type": "bind", "source": src, "options": ["bind"]}]);
    std::fs::write(
        bundle.join("config.json"),
        serde_json::to_vec(&config).expect("ser"),
    )
    .expect("config");
    let launcher = Arc::new(CountingLauncher::default());
    let dyn_launcher: Arc<dyn ProcessLauncher> = launcher.clone();
    let err = match start(
        &store,
        &OpRecorder::new(),
        &dyn_launcher,
        &StartRequest::new(id.clone()),
        &StartTimeouts::default(),
    ) {
        Ok(_) => panic!("must reject"),
        Err(e) => e,
    };
    if err.message() == "must not launch" {
        // 検証を通った併用は launch へ進む（呼び出し元が launch の回数と記録の無さを見る）。
        assert_eq!(launcher.0.load(Ordering::SeqCst), 1);
        assert!(
            launcher
                .1
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
        );
        return (err.code(), err.message().to_owned(), Vec::new());
    }
    assert_eq!(launcher.0.load(Ordering::SeqCst), 0);
    let got = store.get(&GetStateRequest::new(id.clone())).expect("get");
    assert_eq!(got.status().state(), ContainerState::Created);
    assert_eq!(got.revision().value(), 0);
    let records = launcher.1.0.lock().unwrap_or_else(|e| e.into_inner());
    let reasons = records
        .iter()
        .map(|r| {
            assert_eq!(r.layer(), AuditLayer::Mount);
            assert_eq!(r.container_id(), Some(&id));
            match r.event() {
                AuditEvent::Mount {
                    path: None,
                    reason: Some(reason),
                } => reason.as_str().to_owned(),
                AuditEvent::Mount {
                    path: Some(path),
                    reason: None,
                } => format!("path:{}", path.as_path().display()),
                other => panic!("unexpected event: {other:?}"),
            }
        })
        .collect();
    (err.code(), err.message().to_owned(), reasons)
}

/// 正しい配置の層（lower は bundle の兄弟、upper・work は bundle の中）を作り、lower を返す。
fn good_layers(sb: &Sandbox) -> PathBuf {
    let lower = sb.dir.join("lower");
    std::fs::create_dir_all(&lower).expect("lower");
    lower
}

/// どの層とも重ならない bind の元（sandbox 直下の兄弟）を作って返す。
fn sibling_src(sb: &Sandbox) -> PathBuf {
    let src = sb.dir.join("bind-src");
    std::fs::create_dir_all(&src).expect("bind src");
    src
}

/// OCI-2・SEC-1・SEC-4(#5395): 元が overlay の層（lower・upper・work）と同一・祖先・子孫、または symlink で
/// 層へ届くなら、launch の前に `ForbiddenSource` で拒み、宛先つきの記録を監査へ 1 件残す。
#[test]
fn oci2_sec1_5395_start_rejects_bind_source_reaching_overlay_layers() {
    type Case = (&'static str, fn(&Path) -> PathBuf);
    let cases: [Case; 6] = [
        ("ov-src-lower", |d| d.join("lower")),
        ("ov-src-lower-child", |d| {
            let child = d.join("lower/sub");
            std::fs::create_dir_all(&child).expect("child");
            child
        }),
        ("ov-src-upper", |d| d.join("bundle/upper")),
        ("ov-src-work", |d| d.join("bundle/work")),
        ("ov-src-lower-parent", |d| d.join("lower")),
        ("ov-src-link", |d| {
            let link = d.join("upper-link");
            std::os::unix::fs::symlink(d.join("bundle/upper"), &link).expect("link");
            link
        }),
    ];
    for (name, src) in cases {
        let sb = Sandbox::new();
        let lower = if name == "ov-src-lower-parent" {
            let lower = sb.dir.join("lower/deep");
            std::fs::create_dir_all(&lower).expect("deep lower");
            lower
        } else {
            good_layers(&sb)
        };
        assert_eq!(
            start_with_overlay(&sb, name, &lower, &src(&sb.dir)),
            (
                ErrorCode::InvalidArgument,
                "mounts[0]: bind mount source is a forbidden host path".to_owned(),
                vec!["path:/mnt".to_owned()]
            ),
            "{name}"
        );
    }
}

/// OCI-2・SEC-1(#5395): 層と重ならない bind と overlay の併用は、拒否も監査の記録も無く launch へ進む
/// （launcher が失敗を返すので `Internal`・`must not launch`）。
#[test]
fn oci2_sec1_5395_start_launches_rootfs_overlay_with_bind_mounts() {
    let sb = Sandbox::new();
    let lower = good_layers(&sb);
    assert_eq!(
        start_with_overlay(&sb, "ov-ok", &lower, &sibling_src(&sb)),
        (
            ErrorCode::Internal,
            "must not launch".to_owned(),
            Vec::new()
        )
    );
}

/// OCI-2・SEC-4(#5395): bind があっても、lower の不在・ぶら下がりリンクは bind の検証より前に
/// `InvalidArgument` で拒み、理由を監査へ 1 件記録する。
#[test]
fn oci2_sec4_5395_start_audits_unreachable_overlay_layer_with_bind() {
    let symlink = "rootfs overlay layer must be a directory reachable without symlinks";
    let missing = Sandbox::new();
    assert_eq!(
        start_with_overlay(
            &missing,
            "ov-missing",
            &missing.dir.join("no-such-lower"),
            &sibling_src(&missing)
        ),
        (
            ErrorCode::InvalidArgument,
            symlink.to_owned(),
            vec!["path_missing".to_owned()]
        )
    );
    let dangling = Sandbox::new();
    let link = dangling.dir.join("lower-link");
    std::os::unix::fs::symlink(dangling.dir.join("no-such"), &link).expect("link");
    assert_eq!(
        start_with_overlay(&dangling, "ov-dangling", &link, &sibling_src(&dangling)),
        (
            ErrorCode::InvalidArgument,
            symlink.to_owned(),
            vec!["path_symlink_or_not_directory".to_owned()]
        )
    );
}

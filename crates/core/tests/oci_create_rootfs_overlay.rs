//! overlay の rootfs の記録（契約 17）の結合試験（OCI-2・OCI-5・#5395）。
//!
//! 公開 API（`create_with_image`・`ContainerImage::with_rootfs_overlay`・`start`・実 `FileStateStore`）だけを
//! crate の外から呼ぶ。記録と印の版、展開器との併用の拒否、既定の不変、start の拒否を具体値で確かめる。
//! start の拒否は層の固定・層へ届く bind の元の結果（`InvalidArgument`）と監査の記録で、bind との併用は launch へ進むことで確かめる。
//! `FileStateStore` は Linux 限定のため本ファイルも Linux のみ（root 不要）。

#![cfg(target_os = "linux")]

#[path = "support/reap.rs"]
mod reap;
#[path = "support/scratch_root.rs"]
mod scratch_root;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_container_core::audit_log::{AuditEvent, AuditLayer, AuditRecord, AuditSink};
use fandhe_container_core::observability::{OpName, OpRecorder};
use fandhe_container_core::oci_runtime::{
    CgroupRemoval, ContainerCgroupRemover, ContainerImage, ContainerImageRefs, ImageManifestDigest,
    ImageRefGeneration, ImageRefRegistration, ImageRefRelease, ImageRootfsUnpacked,
    ImageRootfsUnpacker, LaunchSpec, LaunchedProcess, ProcessLauncher, StartTimeouts,
    create_with_image, delete_releasing_image_ref, start,
};
use fandhe_container_core::state_store::{FileStateStore, StateRoot};
use fandhe_container_core::traits::{
    CgroupScope, CleanupOutcome, ContainerId, ContainerState, CreateRequest, DeleteRequest,
    ErrorCode, GetStateRequest, RootfsOverlayRecord, StartRequest, StateRevision, StateStore,
    TraitError,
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
        // 状態ルートの祖先の検査は group / other の書き込みを拒否する。umask に依らせない。
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .expect("chmod sandbox");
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
/// 作った 3 つの mode は rootfs・upper が 0755、work が 0700（#5611）。umask は変えず、setgid を継がせる bundle で
/// mkdir の結果を指定とずらす。ずれるのは rootfs だけで、upper・work の固定は `bundle_overlay` の単体試験で見る。
#[test]
fn oci2_sec1_5395_bundle_overlay_records_owner_marker() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let sb = Sandbox::new();
    let bundle = sb.dir.join("bundle");
    for d in ["rootfs", "upper", "work"] {
        std::fs::remove_dir(bundle.join(d)).expect("rm");
    }
    std::fs::set_permissions(&bundle, std::fs::Permissions::from_mode(0o2755)).expect("setgid");
    let refs = Refs::default();
    let m = manifest();
    let record = create_with_image(
        &sb.store(),
        &OpRecorder::new(),
        ContainerImage::new(&refs, &m).with_bundle_rootfs_overlay(Path::new(LOWER)),
        &sb.request(),
    )
    .expect("create");
    for (dir, want) in [
        ("rootfs", 0o755),
        (".fandhe-overlay/upper", 0o755),
        (".fandhe-overlay/work", 0o700),
    ] {
        let mode = std::fs::metadata(bundle.join(dir)).unwrap().mode();
        assert_eq!(mode & 0o7777, want, "{dir}");
    }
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
    let rootfs = id("rootfs");
    assert_eq!(owner.rootfs_identity(), Some(rootfs));
    let state = sb.state_json();
    assert_eq!(
        state["rootfsOverlay"],
        json!({
            "lower": LOWER, "upper": ".fandhe-overlay/upper", "work": ".fandhe-overlay/work",
            "owner": {
                "token": owner.token(),
                "upper": {"dev": up.0, "ino": up.1},
                "work": {"dev": wk.0, "ino": wk.1},
                "rootfs": {"dev": rootfs.0, "ino": rootfs.1}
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
    let launches = launcher.0.load(Ordering::SeqCst);
    if launches != 0 {
        // 検証を通った併用は launch へ 1 回だけ進む。
        assert_eq!(launches, 1);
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

/// cgroup を持たない（Created のまま delete する）試験用の除去器。呼ばれたら失敗にする。
struct NoCgroup;

impl ContainerCgroupRemover for NoCgroup {
    fn scope(&self) -> Result<CgroupScope, TraitError> {
        CgroupScope::new("/user.slice/user-1000.slice/a.scope")
    }
    fn remove(
        &self,
        _id: &ContainerId,
        _instance: StateRevision,
    ) -> Result<CgroupRemoval, TraitError> {
        Err(TraitError::new(
            ErrorCode::Internal,
            "cgroup must not be touched",
        ))
    }
}

/// bundle の外に目印つきの lower を置き、CLI と同じ形（core が bundle を準備する）で create する。
fn create_bundle_overlay(sb: &Sandbox, rec: &OpRecorder) -> PathBuf {
    create_bundle_overlay_at(sb, rec, &sb.dir.join("lower"))
}

/// `lower` に目印を置き、CLI と同じ形で create する。
fn create_bundle_overlay_at(sb: &Sandbox, rec: &OpRecorder, lower: &Path) -> PathBuf {
    let bundle = sb.dir.join("bundle");
    for d in ["rootfs", "upper", "work"] {
        std::fs::remove_dir(bundle.join(d)).expect("clear bundle dirs");
    }
    let lower = lower.to_path_buf();
    std::fs::create_dir_all(lower.join("etc")).expect("lower");
    std::fs::write(lower.join("etc").join("marker"), b"lower").expect("marker");
    let (refs, m) = (Refs::default(), manifest());
    create_with_image(
        &sb.store(),
        rec,
        ContainerImage::new(&refs, &m).with_bundle_rootfs_overlay(&lower),
        &sb.request(),
    )
    .expect("create");
    lower
}

/// upper に入れ子の中身、work にカーネルが作る mode 0 の `work/work` を模して置く。
fn fill_layers(upper: &Path, work: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(upper.join("a").join("b")).expect("upper dirs");
    std::fs::write(upper.join("a").join("b").join("f"), b"x").expect("upper file");
    let ww = work.join("work");
    std::fs::create_dir(&ww).expect("work/work");
    std::fs::set_permissions(&ww, std::fs::Permissions::from_mode(0o0)).expect("chmod 0");
}

fn delete_c1(sb: &Sandbox, rec: &OpRecorder) -> CleanupOutcome {
    delete_releasing_image_ref(
        &sb.store(),
        rec,
        &NoCgroup,
        &Refs::default(),
        &DeleteRequest::new(ContainerId::new("c1").expect("id")),
    )
    .expect("delete")
    .image_rootfs()
}

fn remove_counts(rec: &OpRecorder) -> (u64, u64) {
    let name = OpName::new("image_rootfs_remove").expect("name");
    rec.snapshot_op(&name)
        .map_or((0, 0), |s| (s.success(), s.failure()))
}

const KEPT: CleanupOutcome = CleanupOutcome::Kept {
    code: ErrorCode::FailedPrecondition,
};

/// OCI-2・SEC-1(#5609): create の後に `root.path` を別の空ディレクトリへ書き換えても、delete はそこを消さず、
/// 元の rootfs・upper・work も残して `Kept{FailedPrecondition}` で止める。
#[test]
fn oci2_sec1_5609_delete_keeps_directory_that_root_path_was_rewritten_to() {
    let sb = Sandbox::new();
    let rec = OpRecorder::new();
    create_bundle_overlay(&sb, &rec);
    let bundle = sb.dir.join("bundle");
    std::fs::create_dir(bundle.join("other")).expect("other");
    let config = bundle.join("config.json");
    let mut json: Value =
        serde_json::from_slice(&std::fs::read(&config).expect("read config")).expect("parse");
    json["root"]["path"] = json!("other");
    std::fs::write(&config, json.to_string()).expect("rewrite config");
    assert_eq!(delete_c1(&sb, &rec), KEPT);
    for dir in [
        "other",
        "rootfs",
        ".fandhe-overlay/upper",
        ".fandhe-overlay/work",
    ] {
        assert!(bundle.join(dir).is_dir(), "{dir} must be kept");
    }
    assert_eq!(remove_counts(&rec), (0, 1));
}

/// OCI-2・OCI-5(#5609): rootfs の (dev, ino) を持たない旧い記録も読め、delete は全部消す。
/// 同じ bundle で次の create が通る。
#[test]
fn oci2_oci5_5609_delete_completes_for_record_without_rootfs_identity() {
    let sb = Sandbox::new();
    let rec = OpRecorder::new();
    create_bundle_overlay(&sb, &rec);
    let mut state = sb.state_json();
    let owner = state["rootfsOverlay"]["owner"]
        .as_object_mut()
        .expect("owner");
    owner.remove("rootfs").expect("rootfs identity");
    std::fs::write(sb.dir.join("state/c1/state.json"), state.to_string()).expect("old record");
    assert_eq!(delete_c1(&sb, &rec), CleanupOutcome::Removed);
    let bundle = sb.dir.join("bundle");
    assert!(!bundle.join("rootfs").exists());
    assert!(!bundle.join(".fandhe-overlay").exists());
    assert_eq!(remove_counts(&rec), (1, 0));
    for d in ["rootfs", "upper", "work"] {
        std::fs::create_dir(bundle.join(d)).expect("bundle dirs");
    }
    create_bundle_overlay(&sb, &rec);
}

/// OCI-2・SEC-1(#5395): CLI の形の overlay を delete すると、rootfs・upper・work・`.fandhe-overlay` が消え、
/// config.json と bundle の外の lower は残る（mode 0 の `work/work` も消える）。
#[test]
fn oci2_sec1_5395_delete_removes_bundle_overlay_dirs_and_keeps_lower() {
    let sb = Sandbox::new();
    let rec = OpRecorder::new();
    let lower = create_bundle_overlay(&sb, &rec);
    let bundle = sb.dir.join("bundle");
    let ov = bundle.join(".fandhe-overlay");
    fill_layers(&ov.join("upper"), &ov.join("work"));
    assert_eq!(delete_c1(&sb, &rec), CleanupOutcome::Removed);
    assert!(!bundle.join("rootfs").exists());
    assert!(!ov.exists());
    assert!(bundle.join("config.json").is_file());
    assert_eq!(
        std::fs::read(lower.join("etc").join("marker")).expect("lower kept"),
        b"lower"
    );
    assert_eq!(remove_counts(&rec), (1, 0));
}

/// OCI-2・SEC-1(#5395): 呼び出し側が用意した形（bundle 直下の upper・work）は作成の証跡を持たないので、
/// delete は何も消さず `Kept{FailedPrecondition}` で止める。
#[test]
fn oci2_sec1_5395_delete_keeps_caller_overlay_dirs_without_owner() {
    let sb = Sandbox::new();
    let bundle = sb.dir.join("bundle");
    let lower = sb.dir.join("lower");
    std::fs::create_dir_all(&lower).expect("lower");
    std::fs::write(lower.join("marker"), b"lower").expect("marker");
    let (refs, m, ov) = (Refs::default(), manifest(), overlay_at(&lower));
    let rec = OpRecorder::new();
    create_with_image(
        &sb.store(),
        &rec,
        ContainerImage::new(&refs, &m).with_rootfs_overlay(&ov),
        &sb.request(),
    )
    .expect("create");
    std::fs::write(bundle.join("upper").join("f"), b"x").expect("upper file");
    assert_eq!(delete_c1(&sb, &rec), KEPT);
    assert!(bundle.join("rootfs").is_dir());
    assert!(bundle.join("upper").join("f").is_file());
    assert!(bundle.join("work").is_dir());
    assert!(lower.join("marker").is_file());
    assert_eq!(remove_counts(&rec), (0, 1));
}

/// OCI-2・SEC-1・REPAIR-5(#5395): 印のトークンが記録と違う、印が FIFO、または upper が作成時の実体と違うなら、
/// 何も消さずに止める。FIFO でも delete は書き手を待って止まらない。
#[test]
fn oci2_sec1_5395_delete_keeps_overlay_when_owner_evidence_mismatches() {
    use std::os::unix::fs::PermissionsExt as _;
    let sb = Sandbox::new();
    let rec = OpRecorder::new();
    create_bundle_overlay(&sb, &rec);
    let bundle = sb.dir.join("bundle");
    let marker = bundle.join(".fandhe-overlay").join(".fandhe-overlay-owner");
    std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    std::fs::write(&marker, b"ffffffffffffffffffffffffffffffff\n").expect("tamper");
    assert_eq!(delete_c1(&sb, &rec), KEPT);
    assert!(bundle.join("rootfs").is_dir());
    assert!(bundle.join(".fandhe-overlay").join("upper").is_dir());
    assert_eq!(remove_counts(&rec), (0, 1));

    let sb = Sandbox::new();
    let rec = OpRecorder::new();
    create_bundle_overlay(&sb, &rec);
    let bundle = sb.dir.join("bundle");
    let marker = bundle.join(".fandhe-overlay").join(".fandhe-overlay-owner");
    std::fs::remove_file(&marker).expect("rm marker");
    let made = reap::run_within(
        std::process::Command::new("mkfifo").arg(&marker),
        reap::reap_within(),
    )
    .expect("mkfifo");
    assert_eq!(made.code(), Some(0));
    // 止まったときに試験ごと止まらないよう、join せず期限つきで結果を待つ。
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let outcome = delete_c1(&sb, &rec);
        let _ = tx.send((outcome, sb, rec));
    });
    let (outcome, _sb, rec) = rx
        .recv_timeout(reap::reap_within())
        .expect("delete must not block on a FIFO owner marker");
    assert_eq!(outcome, KEPT);
    assert!(bundle.join("rootfs").is_dir());
    assert!(bundle.join(".fandhe-overlay").join("upper").is_dir());
    assert_eq!(remove_counts(&rec), (0, 1));

    let sb = Sandbox::new();
    let rec = OpRecorder::new();
    create_bundle_overlay(&sb, &rec);
    let ov = sb.dir.join("bundle").join(".fandhe-overlay");
    let moved = sb.dir.join("moved-upper");
    std::fs::rename(ov.join("upper"), &moved).expect("move upper");
    std::fs::create_dir(ov.join("upper")).expect("new upper");
    std::fs::write(ov.join("upper").join("f"), b"x").expect("new upper file");
    assert_eq!(delete_c1(&sb, &rec), KEPT);
    assert!(sb.dir.join("bundle").join("rootfs").is_dir());
    assert!(ov.join("upper").join("f").is_file());
    assert!(ov.join("work").is_dir());
    assert_eq!(remove_counts(&rec), (0, 1));
}

/// OCI-2・SEC-1(#5395): rootfs が空でないときは何も消さず `Kept{FailedPrecondition}` で止め、失敗を記録する。
#[test]
fn oci2_sec1_5395_delete_keeps_overlay_when_rootfs_not_empty() {
    let sb = Sandbox::new();
    let rec = OpRecorder::new();
    create_bundle_overlay(&sb, &rec);
    let bundle = sb.dir.join("bundle");
    std::fs::write(bundle.join("rootfs").join("leftover"), b"x").expect("leftover");
    assert_eq!(delete_c1(&sb, &rec), KEPT);
    assert!(bundle.join("rootfs").join("leftover").is_file());
    assert!(bundle.join(".fandhe-overlay").join("upper").is_dir());
    assert!(bundle.join(".fandhe-overlay").join("work").is_dir());
    assert_eq!(remove_counts(&rec), (0, 1));
}

/// 外を指す symlink の置き先（中身の目印つき）を作り、その経路を返す。
fn outside_dir(sb: &Sandbox, name: &str) -> PathBuf {
    let out = sb.dir.join(name);
    std::fs::create_dir_all(&out).expect("outside");
    std::fs::write(out.join("keep"), b"outside").expect("outside file");
    out
}

/// OCI-2・SEC-1(#5395): rootfs が bundle の外を指す symlink なら辿らずに止め、外の中身と upper・work を残す。
#[test]
fn oci2_sec1_5395_delete_keeps_overlay_when_rootfs_is_symlink() {
    let sb = Sandbox::new();
    let rec = OpRecorder::new();
    create_bundle_overlay(&sb, &rec);
    let bundle = sb.dir.join("bundle");
    let out = outside_dir(&sb, "outside");
    std::fs::remove_dir(bundle.join("rootfs")).expect("rm rootfs");
    std::os::unix::fs::symlink(&out, bundle.join("rootfs")).expect("link");
    assert_eq!(delete_c1(&sb, &rec), KEPT);
    assert!(out.join("keep").is_file());
    assert!(bundle.join(".fandhe-overlay").join("upper").is_dir());
    assert_eq!(remove_counts(&rec), (0, 1));
}

/// OCI-2・SEC-1(#5395): upper が外を指す symlink、`.fandhe-overlay` 自体が symlink のときも辿らずに止め、
/// 外の中身を消さない。
#[test]
fn oci2_sec1_5395_delete_does_not_follow_symlinked_overlay_dirs() {
    let sb = Sandbox::new();
    let rec = OpRecorder::new();
    create_bundle_overlay(&sb, &rec);
    let ov = sb.dir.join("bundle").join(".fandhe-overlay");
    let out = outside_dir(&sb, "outside");
    std::fs::remove_dir(ov.join("upper")).expect("rm upper");
    std::os::unix::fs::symlink(&out, ov.join("upper")).expect("link upper");
    assert_eq!(delete_c1(&sb, &rec), KEPT);
    assert!(sb.dir.join("bundle").join("rootfs").is_dir());
    assert!(out.join("keep").is_file());
    assert_eq!(remove_counts(&rec), (0, 1));

    let sb = Sandbox::new();
    let rec = OpRecorder::new();
    create_bundle_overlay(&sb, &rec);
    let ov = sb.dir.join("bundle").join(".fandhe-overlay");
    let moved = sb.dir.join("moved-overlay");
    std::fs::rename(&ov, &moved).expect("move overlay dir");
    std::os::unix::fs::symlink(&moved, &ov).expect("link overlay dir");
    assert_eq!(delete_c1(&sb, &rec), KEPT);
    assert!(moved.join("upper").is_dir());
    assert!(moved.join("work").is_dir());
    assert_eq!(remove_counts(&rec), (0, 1));
}

/// OCI-2・SEC-1(#5395): lower が bundle の中に解決されるなら、証跡が合っていても何も消さず止め、lower を残す。
#[test]
fn oci2_sec1_5395_delete_keeps_overlay_when_lower_is_inside_bundle() {
    let sb = Sandbox::new();
    let rec = OpRecorder::new();
    let bundle = sb.dir.join("bundle");
    let lower = create_bundle_overlay_at(&sb, &rec, &bundle.join("shared"));
    assert_eq!(delete_c1(&sb, &rec), KEPT);
    assert!(lower.join("etc").join("marker").is_file());
    assert!(bundle.join("rootfs").is_dir());
    assert!(bundle.join(".fandhe-overlay").join("upper").is_dir());
    assert_eq!(remove_counts(&rec), (0, 1));
}

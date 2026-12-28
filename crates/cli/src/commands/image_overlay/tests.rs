//! `run_overlay_create` の試験（OCI-2・OCI-7・OCI-5・SEC-5・#5395）。
//!
//! 本物の `ImageStore`（pull の公開経路で種入れ）・`FileStateStore`・`StoreImageRefs` と core の `create_with_image`
//! を通す。参照を登録する順（リースの間と参照の登録後は回収が木を消さない）と、CRI と同じ設定での命中を固定する。
//! bundle の overlay は core が Linux でだけ作る（他 OS は `UNIMPLEMENTED`）ため Linux だけ。

// image_unpack の試験も同じ fixture を読む（試験ごとの写しでよく、使わない部品もある）。
#[allow(dead_code, clippy::duplicate_mod)]
#[path = "../../../tests/support/image_fixture.rs"]
mod image_fixture;

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use fandhe_container_core::audit_log::FileAuditSink;
use fandhe_container_core::observability::{OpName, OpRecorder};
use fandhe_container_core::oci_runtime::{
    ContainerImage, ImageManifestDigest, LaunchSpec, LaunchedProcess, ProcessLauncher,
    StartTimeouts, create_with_image_audited, start,
};
use fandhe_container_core::state_store::{FileStateStore, StateRoot};
use fandhe_container_core::traits::{
    ContainerId, CreateRequest, ErrorCode, GetStateRequest, StartRequest, StateStore, TraitError,
};
use fandhe_container_oci::error::{OciError, OciErrorCode};
use fandhe_container_oci::image_management::{
    ImageStore, ReclaimEntry, RootfsRecordError, RootfsUnpackRequest, RootfsUnpackSteps,
};
use fandhe_container_oci::layer::VerifiedLayerBlob;
use fandhe_container_oci::layer::extract::{ExtractOptions, ExtractRoot, ImageLayer};
use fandhe_container_oci::layer::extract_identity::{ExtractIdentity, extract_options_for};
use fandhe_container_oci::manifest::Descriptor;
use fandhe_container_oci::reference::Digest;

use super::{
    RECLAIM_BUDGET, TreeRemoval, begin_overlay_pull, delete_options_with, reclaim_rootfs,
    reclaim_warning, run_overlay_create, run_overlay_create_with, unpack_left_warning,
    userns_child, userns_extract_result, userns_extract_sample, userns_removal_result,
};
use crate::commands::image_refs::{StoreImageRefs, state_scope};
use image_fixture::{Entry, SeededImage, seed_image, tar_of};

/// 一意な一時ディレクトリ（Drop で削除）。
struct TmpDir(
    PathBuf,
    #[allow(dead_code)] // 保持が目的（drop で親を消す）
    crate::scratch_root::ScratchDir,
);

impl TmpDir {
    fn new(tag: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let scratch =
            crate::scratch_root::ScratchDir::new("fc-cli-overlay", Duration::from_secs(10));
        let p = scratch
            .path()
            .join(format!("fc-cli-overlay-{tag}-{}-{n}", std::process::id()));
        std::fs::create_dir(&p).expect("mkdir");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        Self(p, scratch)
    }

    fn images(&self) -> ImageStore {
        use std::os::unix::fs::PermissionsExt;
        let root = self.0.join("images");
        std::fs::create_dir_all(root.join("blobs").join("sha256")).expect("images");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        ImageStore::open(&root).expect("open images")
    }

    /// `rootfs/` の無い bundle（`root.path` は `root_path`）。
    fn bundle(&self, name: &str, root_path: &str) -> PathBuf {
        let b = self.0.join(name);
        std::fs::create_dir_all(&b).expect("bundle");
        std::fs::write(
            b.join("config.json"),
            format!(
                r#"{{"ociVersion":"1.2.0","root":{{"path":"{root_path}"}},"process":{{"user":{{"uid":0,"gid":0}},"args":["/bin/echo","it"],"cwd":"/"}},"linux":{{"namespaces":[{{"type":"pid"}},{{"type":"mount"}},{{"type":"ipc"}},{{"type":"uts"}},{{"type":"user"}}]}}}}"#
            ),
        )
        .expect("config");
        b
    }

    fn state(&self) -> FileStateStore {
        let root = StateRoot::from_override(self.0.join("state")).expect("root");
        FileStateStore::open(root).expect("open state")
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn seed(images: &ImageStore, pull: &str) -> SeededImage {
    let tars = [
        tar_of(&[Entry::File("etc-os", b"lower")]),
        tar_of(&[Entry::File("app.txt", b"app")]),
    ];
    seed_image(images, pull, &tars, None, true)
}

fn manifest_of(s: &SeededImage) -> ImageManifestDigest {
    ImageManifestDigest::new(s.manifest.as_str()).expect("manifest")
}

/// 実行ユーザーの 1 対 1 の写像の設定（cri の rootless の単一 id と同じ対応表）。
fn single_id_options(base: &TmpDir) -> ExtractOptions {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(&base.0).expect("meta");
    extract_options_for(&ExtractIdentity::RootlessSingleId {
        uid: m.uid(),
        gid: m.gid(),
    })
}

fn tree(images: &ImageStore, s: &SeededImage) -> PathBuf {
    let hex = s.config.as_str().strip_prefix("sha256:").expect("hex");
    images.root().join("rootfs/sha256").join(hex).join("rootfs")
}

fn id(s: &str) -> ContainerId {
    ContainerId::new(s).expect("id")
}

/// 参照の無い manifest を消し、参照もリースも無い木を回収する（`image prune` と回収の組）。
fn prune_and_reclaim(images: &ImageStore) {
    images
        .lock()
        .expect("lock")
        .execute_image_prune(images.root())
        .expect("prune");
    images
        .reclaim_unused_rootfs(&mut |e: &ReclaimEntry<'_>| e.remove_rootfs())
        .expect("reclaim");
}

fn ops(rec: &OpRecorder, name: &str) -> u64 {
    rec.snapshot_op(&OpName::new(name).expect("name"))
        .map_or(0, |o| o.success())
}

/// 作成の一式（ストア・記録先・監査）。
struct Env {
    base: TmpDir,
    images: ImageStore,
    state: FileStateStore,
    audit: FileAuditSink,
    recorder: Arc<OpRecorder>,
    scope: String,
}

impl Env {
    fn new(tag: &str) -> Self {
        let base = TmpDir::new(tag);
        let images = base.images();
        let state = base.state();
        let audit = FileAuditSink::in_state_store(&state);
        let scope = state_scope(&state).expect("scope");
        Self {
            base,
            images,
            state,
            audit,
            recorder: Arc::new(OpRecorder::new()),
            scope,
        }
    }

    /// 本番と同じ閉包（`with_bundle_rootfs_overlay` で core の `create_with_image`）で作る。`mid` は登録の直後に呼ぶ。
    fn create(
        &self,
        cid: &str,
        bundle: &Path,
        manifest: &ImageManifestDigest,
        options: &ExtractOptions,
        mid: impl FnOnce(),
    ) -> Result<fandhe_container_core::traits::StateRecord, TraitError> {
        let refs = StoreImageRefs::new(&self.images, &self.scope);
        let req = CreateRequest::new(id(cid), bundle.to_path_buf()).expect("req");
        run_overlay_create(&self.images, manifest, &self.recorder, options, |lower| {
            let r = create_with_image_audited(
                &self.state,
                &self.recorder,
                ContainerImage::new(&refs, manifest).with_bundle_rootfs_overlay(lower),
                &req,
                &self.audit,
            );
            mid();
            r
        })
        .map_err(|e| TraitError::new(e.code(), e.message()))
    }
}

/// OCI-2・OCI-7・#5395: 木・空の rootfs・upper・work ができ、状態に overlay の記録（lower は絶対パス）が残る。
#[test]
fn oci2_oci7_5395_overlay_create_records_tree_and_bundle_dirs() {
    let env = Env::new("ok");
    let seeded = seed(&env.images, "p1");
    let bundle = env.base.bundle("b", "rootfs");
    let rec = env
        .create(
            "c1",
            &bundle,
            &manifest_of(&seeded),
            &single_id_options(&env.base),
            || {},
        )
        .expect("create");

    let lower = tree(&env.images, &seeded);
    assert_eq!(std::fs::read(lower.join("etc-os")).expect("os"), b"lower");
    assert_eq!(std::fs::read(lower.join("app.txt")).expect("app"), b"app");
    let overlay = rec.rootfs_overlay().expect("overlay record");
    assert_eq!(overlay.lower(), lower.as_path());
    assert_eq!(overlay.upper(), Path::new(".fandhe-overlay/upper"));
    assert_eq!(overlay.work(), Path::new(".fandhe-overlay/work"));
    for d in ["rootfs", ".fandhe-overlay/upper", ".fandhe-overlay/work"] {
        let p = bundle.join(d);
        assert!(p.is_dir(), "{d} is a directory");
        assert_eq!(std::fs::read_dir(&p).expect("read").count(), 0, "{d} empty");
    }
    let got = env
        .state
        .get(&GetStateRequest::new(id("c1")))
        .expect("state");
    assert_eq!(got.rootfs_overlay(), Some(overlay));
}

/// OCI-7・#5395（順序）: 参照を登録する前はリース、登録後は参照が木を守る。リースだけの窓で manifest を消して回収
/// しても木は残り、リースが外れた後の回収では消える（対照）。登録後の回収とセッション後の回収では残る。
#[test]
fn oci7_5395_lease_then_container_ref_keep_tree_across_reclaim() {
    // 窓（リースだけ）: 登録の前に prune で manifest を消し回収する。登録は manifest が無く失敗する。
    let env = Env::new("lease");
    let seeded = seed(&env.images, "p1");
    let lower = tree(&env.images, &seeded);
    let bundle = env.base.bundle("b", "rootfs");
    let manifest = manifest_of(&seeded);
    let refs = StoreImageRefs::new(&env.images, &env.scope);
    let req = CreateRequest::new(id("c1"), bundle.clone()).expect("req");
    let in_window = Cell::new(false);
    let err = run_overlay_create(
        &env.images,
        &manifest,
        &env.recorder,
        &single_id_options(&env.base),
        |tree| {
            prune_and_reclaim(&env.images);
            in_window.set(lower.join("app.txt").exists());
            create_with_image_audited(
                &env.state,
                &env.recorder,
                ContainerImage::new(&refs, &manifest).with_bundle_rootfs_overlay(tree),
                &req,
                &env.audit,
            )
        },
    )
    .expect_err("manifest was pruned");
    assert_eq!(err.code(), ErrorCode::NotFound);
    assert!(in_window.get(), "the pull lease keeps the tree");
    prune_and_reclaim(&env.images);
    assert!(!lower.exists(), "without the lease the tree is reclaimed");

    // 登録後: 閉包の中（セッション中）と、セッションを閉じた後の回収で残る。
    let env = Env::new("ref");
    let seeded = seed(&env.images, "p1");
    let lower = tree(&env.images, &seeded);
    let bundle = env.base.bundle("b", "rootfs");
    let after_register = Cell::new(false);
    env.create(
        "c1",
        &bundle,
        &manifest_of(&seeded),
        &single_id_options(&env.base),
        || {
            prune_and_reclaim(&env.images);
            after_register.set(lower.join("app.txt").exists());
        },
    )
    .expect("create");
    assert!(after_register.get());
    prune_and_reclaim(&env.images);
    assert_eq!(std::fs::read(lower.join("app.txt")).expect("app"), b"app");
}

/// OCI-2・OCI-7・#5395（CRI の命中）: 同じ設定の 2 個目の create と cri と同じ入力の `ensure_rootfs` は展開しない。
#[test]
fn oci2_oci7_5395_second_create_and_cri_inputs_hit_published_tree() {
    let env = Env::new("hit");
    let seeded = seed(&env.images, "p1");
    let options = single_id_options(&env.base);
    let manifest = manifest_of(&seeded);
    let b1 = env.base.bundle("b1", "rootfs");
    env.create("c1", &b1, &manifest, &options, || {})
        .expect("first");
    assert_eq!(ops(&env.recorder, "oci.blob.verify"), 2);
    let b2 = env.base.bundle("b2", "rootfs");
    env.create("c2", &b2, &manifest, &options, || {})
        .expect("second");
    assert_eq!(
        ops(&env.recorder, "oci.blob.verify"),
        2,
        "the second create opens no layer"
    );

    // cri の `ensure_rootfs` と同じ入力（owner は store root の所有者・同じ設定）。
    let digest = Digest::parse(manifest.as_str()).expect("digest");
    let layers = env.images.image_layers(&digest).expect("layers");
    let descriptors = env.images.layer_descriptors(&layers).expect("descriptors");
    let session = env.images.begin_pull_generated().expect("session");
    let opened = Cell::new(0u32);
    let extracted = Cell::new(0u32);
    let open_layer = |_: &Descriptor| -> Result<VerifiedLayerBlob, RootfsRecordError> {
        opened.set(opened.get() + 1);
        Err(RootfsRecordError::PublishFailed)
    };
    let extract = |_: &[ImageLayer<'_>], _: &ExtractRoot| -> Result<(), RootfsRecordError> {
        extracted.set(extracted.get() + 1);
        Ok(())
    };
    session
        .ensure_rootfs(
            RootfsUnpackRequest {
                config: layers.config(),
                layers: &descriptors,
                rootfs: layers.rootfs(),
                options: &options,
                owner: env.images.root_owner().expect("owner"),
            },
            &RootfsUnpackSteps::<RootfsRecordError> {
                check: &|| Ok(()),
                open_layer: &open_layer,
                before_unpack: &|| Ok(()),
                extract: &extract,
            },
        )
        .expect("hit");
    let _ = session.abort();
    assert_eq!((opened.get(), extracted.get()), (0, 0));
}

/// OCI-2・SEC-5・#5395: 別の設定で展開済みの木は `FAILED_PRECONDITION` で拒み、bundle に何も作らず、状態を作らない。
#[test]
fn oci2_sec5_5395_settings_mismatch_is_rejected_and_rolled_back() {
    let env = Env::new("mismatch");
    let seeded = seed(&env.images, "p1");
    let manifest = manifest_of(&seeded);
    let b1 = env.base.bundle("b1", "rootfs");
    env.create("c1", &b1, &manifest, &ExtractOptions::new(), || {})
        .expect("first");
    let b2 = env.base.bundle("b2", "rootfs");
    let err = env
        .create("c2", &b2, &manifest, &single_id_options(&env.base), || {
            panic!("create must not be called")
        })
        .expect_err("mismatch");
    assert_eq!(err.code(), ErrorCode::FailedPrecondition);
    assert_eq!(
        err.message(),
        "image rootfs cache entry was unpacked with different settings"
    );
    let mut left: Vec<String> = std::fs::read_dir(&b2)
        .expect("read")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(left, ["config.json"]);
    assert_eq!(
        env.state
            .get(&GetStateRequest::new(id("c2")))
            .expect_err("no state")
            .code(),
        ErrorCode::NotFound
    );
}

/// OCI-2・#5395: `root.path` が bundle 直下の名前 1 つでなければ `INVALID_ARGUMENT`、既存の rootfs は
/// `ALREADY_EXISTS` で、既存のディレクトリと中身を消さない。
#[test]
fn oci2_5395_invalid_root_path_and_existing_rootfs_are_rejected() {
    let env = Env::new("bad");
    let seeded = seed(&env.images, "p1");
    let manifest = manifest_of(&seeded);
    let options = single_id_options(&env.base);
    for (n, path) in [("b1", "a/b"), ("b2", "/abs"), ("b3", ".fandhe-overlay")] {
        let b = env.base.bundle(n, path);
        let err = env
            .create(n, &b, &manifest, &options, || {})
            .expect_err("bad root.path");
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{path}");
        assert_eq!(std::fs::read_dir(&b).expect("read").count(), 1, "{path}");
    }
    let b = env.base.bundle("b4", "rootfs");
    std::fs::create_dir(b.join("rootfs")).expect("rootfs");
    std::fs::write(b.join("rootfs/keep"), b"keep").expect("keep");
    let err = env
        .create("c4", &b, &manifest, &options, || {})
        .expect_err("exists");
    assert_eq!(err.code(), ErrorCode::AlreadyExists);
    assert_eq!(std::fs::read(b.join("rootfs/keep")).expect("keep"), b"keep");
    assert!(!b.join(".fandhe-overlay").exists());
}

/// 呼ばれた回数を数え、起動しない launcher。
struct CountingLauncher(AtomicUsize);

impl ProcessLauncher for CountingLauncher {
    fn launch(
        &self,
        _s: &LaunchSpec,
        _t: Duration,
    ) -> Result<Box<dyn LaunchedProcess>, TraitError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(TraitError::new(
            ErrorCode::Internal,
            "launch is not expected",
        ))
    }
}

/// OCI-2・OCI-5・#5395: overlay の記録つきのコンテナを core の start は launch まで進める（Linux）。
///
/// - 前提: config は start の namespace の検査を通し、層は実在して固定に通る
/// - 非 Linux は層を固定できず `UNIMPLEMENTED` で拒む（launch は 0 回）。固定で弾かれる場合は core の `oci_create_rootfs_overlay`
#[test]
fn oci2_oci5_5395_start_reaches_launch_with_overlay_record() {
    let env = Env::new("start");
    let seeded = seed(&env.images, "p1");
    let bundle = env.base.bundle("b", "rootfs");
    env.create(
        "c1",
        &bundle,
        &manifest_of(&seeded),
        &single_id_options(&env.base),
        || {},
    )
    .expect("create");
    let counting = Arc::new(CountingLauncher(AtomicUsize::new(0)));
    let launcher: Arc<dyn ProcessLauncher> = counting.clone();
    let err = start(
        &env.state,
        &env.recorder,
        &launcher,
        &StartRequest::new(id("c1")),
        &StartTimeouts::default(),
    )
    .expect_err("the counting launcher refuses");
    #[cfg(target_os = "linux")]
    {
        assert_eq!(
            (err.code(), err.message()),
            (ErrorCode::Internal, "launch is not expected"),
            "{err:?}"
        );
        assert_eq!(counting.0.load(Ordering::SeqCst), 1);
    }
    #[cfg(not(target_os = "linux"))]
    {
        assert_eq!(err.code(), ErrorCode::Unimplemented, "{err:?}");
        assert_eq!(counting.0.load(Ordering::SeqCst), 0);
    }
}

/// OCI-2・#5395: core より前の失敗（層の blob の検証）では bundle に何も作らない。
#[test]
fn oci2_5395_failure_before_core_leaves_bundle_untouched() {
    let env = Env::new("rollback");
    let options = single_id_options(&env.base);

    // 未展開の別イメージの層の blob を壊す（検証が core より前で失敗する）。
    let fresh = seed_image(
        &env.images,
        "p2",
        &[tar_of(&[Entry::File("other", b"other")])],
        None,
        true,
    );
    let hex = fresh.layers[0]
        .as_str()
        .strip_prefix("sha256:")
        .expect("hex");
    let blob = env.images.root().join("blobs/sha256").join(hex);
    let len = std::fs::metadata(&blob).expect("blob").len();
    std::fs::write(&blob, vec![0u8; usize::try_from(len).expect("len")]).expect("corrupt");
    let b2 = env.base.bundle("b2", "rootfs");
    let err = env
        .create("c2", &b2, &manifest_of(&fresh), &options, || {
            panic!("create must not be called")
        })
        .expect_err("corrupt layer");
    assert_eq!(err.code(), ErrorCode::Internal, "{err:?}");
    assert_eq!(std::fs::read_dir(&b2).expect("read").count(), 1);
}

/// SEC-5・OCI-1・CORE-6・#4798・#5460: 公開の変換と本番の展開の解決が、どちらも共有 fixture の期待と一致する。
#[test]
fn sec5_oci1_core6_4798_cli_matches_shared_fixture() {
    use crate::image_ownership::{ExtractChownMode, extract_ownership_for};
    let dir = crate::test_root::test_root("fc-imgown-fx", "cli");
    crate::image_ownership_cases::run(
        &dir,
        |r, u, g, in_ns| {
            let mode = if in_ns {
                ExtractChownMode::InUserNamespace
            } else {
                ExtractChownMode::InitialNamespace
            };
            extract_ownership_for(r, u, g, mode)
        },
        |inputs| super::linux_identity(inputs).map_err(|e| format!("{:?}", e.code())),
    );
}

/// コンテナ参照のある木（create で展開）と、参照の無い別イメージの木（展開を経ずに置く）を用意し、prune する。
/// 戻り値は (参照のある木, 参照の無い木, 参照の無い木の config の hex)。
fn prune_with_referenced_and_orphan_trees(env: &Env) -> (PathBuf, PathBuf, String) {
    let kept = seed(&env.images, "p1");
    let bundle = env.base.bundle("b", "rootfs");
    env.create(
        "c1",
        &bundle,
        &manifest_of(&kept),
        &single_id_options(&env.base),
        || {},
    )
    .expect("create");
    let orphan = seed_image(
        &env.images,
        "p2",
        &[tar_of(&[Entry::File("orphan.txt", b"orphan")])],
        None,
        true,
    );
    let orphan_tree = tree(&env.images, &orphan);
    std::fs::create_dir_all(orphan_tree.join("etc")).expect("orphan tree");
    std::fs::write(orphan_tree.join("etc/os"), b"orphan").expect("orphan file");
    env.images
        .lock()
        .expect("lock")
        .execute_image_prune(env.images.root())
        .expect("prune");
    let hex = orphan
        .config
        .as_str()
        .trim_start_matches("sha256:")
        .to_owned();
    (tree(&env.images, &kept), orphan_tree, hex)
}

/// OCI-7・CLI-1（#5425）: `image prune` の後の回収は参照の無い木を消し、コンテナ参照のある木を残す。warn は出ない。
#[test]
fn oci7_cli1_5425_reclaim_after_prune_removes_orphan_keeps_referenced() {
    let env = Env::new("gc-reclaim");
    let (kept, orphan, hex) = prune_with_referenced_and_orphan_trees(&env);
    let r = reclaim_rootfs(&env.images, &TreeRemoval::Host, RECLAIM_BUDGET);
    let got = r.as_ref().expect("reclaim");
    assert_eq!(got.detached, vec![hex.clone()]);
    assert_eq!(got.removed, vec![hex.clone()]);
    assert!(got.failed.is_empty() && !got.busy, "{got:?}");
    assert!(!orphan.exists());
    assert!(!env.images.root().join("rootfs/reclaim").join(&hex).exists());
    assert_eq!(std::fs::read(kept.join("app.txt")).expect("app"), b"app");
    assert_eq!(reclaim_warning(&r), None);
}

/// SEC-5・OCI-7（#5425・#5698）: 範囲写像で写像の入力元が無いとき、CLI は木を消さず（ホスト権限の削除へ縮退しない）、
/// `FAILED_PRECONDITION` の失敗として数える。木は `rootfs/reclaim/` に残り、参照のある木は残る。warn は件数と残り方を出す。
#[test]
fn sec5_oci7_5425_range_mapped_reclaim_fails_closed_and_keeps_trees() {
    let env = Env::new("gc-userns");
    let (kept, orphan, hex) = prune_with_referenced_and_orphan_trees(&env);
    let r = reclaim_rootfs(&env.images, &TreeRemoval::InUserns(None), RECLAIM_BUDGET);
    let got = r.as_ref().expect("reclaim");
    assert_eq!(got.detached, vec![hex.clone()]);
    assert!(got.removed.is_empty() && !got.busy, "{got:?}");
    assert_eq!(
        got.failed,
        vec![(hex.clone(), OciErrorCode::FailedPrecondition)]
    );
    assert!(!orphan.exists(), "the name is detached from rootfs/sha256");
    let moved = env
        .images
        .root()
        .join("rootfs/reclaim")
        .join(&hex)
        .join("rootfs/etc/os");
    assert_eq!(std::fs::read(moved).expect("left under reclaim"), b"orphan");
    assert_eq!(std::fs::read(kept.join("app.txt")).expect("app"), b"app");
    assert_eq!(
        reclaim_warning(&r).as_deref(),
        Some(concat!(
            "{\"level\":\"warn\",\"event\":\"image_rootfs_reclaim_incomplete\",\"busy\":false,",
            "\"removed\":0,\"failed\":1,\"first_failure\":\"FAILED_PRECONDITION\",\"message\":\"",
            "unreferenced image rootfs trees were left for a later reclaim; trees that could not be removed ",
            "stay under rootfs/reclaim and are retried by the next reclaim\"}\n"
        ))
    );
}

/// OCI-7・REPAIR-4（#5425）: busy と回収全体のエラーも warn 1 行（code・件数）になり、何も残らなければ出さない。
#[test]
fn oci7_repair4_5425_reclaim_warning_lines() {
    use fandhe_container_oci::image_management::RootfsReclaim;
    let busy = reclaim_warning(&Ok(RootfsReclaim {
        busy: true,
        ..RootfsReclaim::default()
    }))
    .expect("busy line");
    assert!(
        busy.starts_with(
            "{\"level\":\"warn\",\"event\":\"image_rootfs_reclaim_incomplete\",\"busy\":true,\"removed\":0,\"failed\":0,\"message\":"
        ),
        "{busy}"
    );
    let err =
        reclaim_warning(&Err(OciError::new(OciErrorCode::Internal, "x"))).expect("error line");
    assert!(
        err.starts_with(
            "{\"level\":\"warn\",\"event\":\"image_rootfs_reclaim_incomplete\",\"code\":\"INTERNAL\",\"message\":"
        ),
        "{err}"
    );
    let removed_only = RootfsReclaim {
        removed: vec!["a".to_owned()],
        ..RootfsReclaim::default()
    };
    assert_eq!(reclaim_warning(&Ok(removed_only)), None);
}

/// SEC-5・OCI-7（#5697・#5698）: user namespace の子の結果の写し方。成功は子の 0 だけで、
/// 入れなかった（core の `FailedPrecondition`）・期限切れ・それ以外の値はどれも失敗（木は残る）。
#[test]
fn sec5_oci7_5697_userns_removal_result_counts_only_child_zero_as_removed() {
    use fandhe_container_core::oci_runtime::UsernsChildCode;
    let code =
        |r: Result<UsernsChildCode, TraitError>| userns_removal_result(r).map_err(|e| e.code());
    let child = |c: u8| code(Ok(UsernsChildCode::new(c).expect("in range")));
    assert_eq!(child(0), Ok(()));
    assert_eq!(child(1), Err(OciErrorCode::Timeout));
    assert_eq!(child(2), Err(OciErrorCode::FailedPrecondition));
    for other in [3, 4, UsernsChildCode::MAX] {
        assert_eq!(child(other), Err(OciErrorCode::Internal), "{other}");
    }
    let spawn = |c: ErrorCode| code(Err(TraitError::new(c, "x")));
    assert_eq!(
        spawn(ErrorCode::FailedPrecondition),
        Err(OciErrorCode::FailedPrecondition)
    );
    assert_eq!(
        spawn(ErrorCode::NotFound),
        Err(OciErrorCode::FailedPrecondition)
    );
    assert_eq!(spawn(ErrorCode::Timeout), Err(OciErrorCode::Timeout));
    assert_eq!(spawn(ErrorCode::Internal), Err(OciErrorCode::Internal));
}

/// SEC-5・OCI-2（#5494）: 範囲写像で user namespace の子に入れないとき（subid のファイルが無く写像を解決できない）、
/// ホスト権限で展開し直さず `FAILED_PRECONDITION` で止まり、create を呼ばない。`unpack/` も子の中で消せないため
/// セッションを閉じず、作りかけの `staging/<id>/unpack` をホスト権限で消さずに残す。木は公開されない。
#[test]
fn sec5_oci2_5494_range_mapped_extraction_never_falls_back_to_host() {
    use fandhe_container_core::oci_runtime::SubordinateIdSource;
    use fandhe_container_oci::layer::extract::{IdMap, IdRange};
    let env = Env::new("userns-x");
    let seeded = seed(&env.images, "p1");
    let map = |host: u32| {
        IdMap::new(vec![
            IdRange {
                container_id: 0,
                host_id: host,
                count: 1,
            },
            IdRange {
                container_id: 1,
                host_id: 100_000,
                count: 65_536,
            },
        ])
        .expect("map")
    };
    let options = extract_options_for(&ExtractIdentity::RootlessSubordinateIds {
        uid: map(1000),
        gid: map(1000),
    });
    let missing = env.base.0.join("no-subid");
    let source = SubordinateIdSource::with_id_files(None, &missing, &missing).expect("source");
    let bundle = env.base.bundle("b", "rootfs");
    let err = run_overlay_create_with(
        &env.images,
        &manifest_of(&seeded),
        &env.recorder,
        &options,
        Some(&source),
        |_| panic!("create must not be called"),
    )
    .expect_err("no user namespace");
    assert_eq!(err.code(), ErrorCode::FailedPrecondition, "{err:?}");
    assert_eq!(
        err.message(),
        "cannot extract image layers in a user namespace"
    );
    assert!(!tree(&env.images, &seeded).exists(), "nothing is published");
    let staging: Vec<PathBuf> = std::fs::read_dir(env.images.root().join("staging"))
        .expect("staging")
        .map(|e| e.expect("entry").path())
        .collect();
    assert_eq!(staging.len(), 1, "{staging:?}");
    assert!(
        staging[0].join("unpack/entry/rootfs").is_dir(),
        "the partial tree is left for the next pull's recovery"
    );
    assert_eq!(std::fs::read_dir(&bundle).expect("read").count(), 1);
}

/// SEC-5（#5494）: 展開の子の値の写し方。成功は子の 0 だけで、1〜11 は oci の区分（往復で一致）、12 は `Internal`。
/// 入れなかった（core の失敗）は固定文言で、期限切れ・内部以外は `FAILED_PRECONDITION`。
#[test]
fn sec5_5494_userns_extract_result_maps_child_codes() {
    use fandhe_container_core::oci_runtime::UsernsChildCode;
    let code = |r: Result<UsernsChildCode, TraitError>| {
        userns_extract_result(r).map_err(|super::StepError(e)| e.code())
    };
    assert_eq!(code(Ok(userns_child::EXTRACTED)), Ok(()));
    for (i, c) in userns_child::EXTRACT_FAILURES.iter().enumerate() {
        let child = userns_child::extract_failure(*c);
        assert_eq!(usize::from(child.get()), i + 1);
        assert_eq!(
            userns_extract_result(Ok(child)).map_err(|super::StepError(e)| e.code()),
            Err(super::map_code(*c)),
            "{c:?}"
        );
    }
    let max = UsernsChildCode::new(UsernsChildCode::MAX).expect("max");
    assert_eq!(code(Ok(max)), Err(ErrorCode::Internal));
    for (from, want) in [
        (ErrorCode::FailedPrecondition, ErrorCode::FailedPrecondition),
        (ErrorCode::NotFound, ErrorCode::FailedPrecondition),
        (ErrorCode::Timeout, ErrorCode::Timeout),
        (ErrorCode::Internal, ErrorCode::Internal),
    ] {
        assert_eq!(code(Err(TraitError::new(from, "x"))), Err(want), "{from:?}");
    }
}

/// REPAIR-4（#5494）: 子の中の展開の記録は、ホストの展開（oci の `extract_layers_with`）と同じ種別・同じ区分の 1 件になる。
/// 入れない・期限切れ（core の失敗）も失敗 1 件で、区分はエラーの写しと同じ。
#[test]
fn repair4_5494_userns_extract_sample_matches_host_extraction() {
    use fandhe_container_oci::instrument::{OciOpOutcome, OciOpRecorder, OciOpSample};
    use fandhe_container_oci::layer::extract::{ExtractLimits, extract_layers_with};
    #[derive(Debug, Default)]
    struct Collect(std::sync::Mutex<Vec<OciOpSample>>);
    impl OciOpRecorder for Collect {
        fn record_oci_op(&self, s: &OciOpSample) {
            self.0.lock().expect("lock").push(*s);
        }
    }
    let host = |tag: &str, tar: Vec<u8>| {
        let t = TmpDir::new(tag);
        let root = t.0.join("root");
        std::fs::create_dir(&root).expect("root");
        let rec = Collect::default();
        let r = extract_layers_with(
            &rec,
            [std::io::Cursor::new(tar)],
            &root,
            ExtractLimits::default(),
        );
        let samples = rec.0.into_inner().expect("lock");
        assert_eq!(samples.len(), 1, "{tag}");
        (r.map(|_| ()).map_err(|e| e.code()), samples[0])
    };
    let view = |s: &OciOpSample| (s.kind().as_str(), s.outcome(), s.error_code());

    let (r, want) = host("bad", b"not a tar archive".repeat(64));
    let code = r.expect_err("not a tar");
    let got = userns_extract_sample(&Ok(userns_child::extract_failure(code)), Duration::ZERO);
    assert_eq!(view(&got), view(&want));
    assert_eq!(
        view(&got),
        ("oci.layer.extract", OciOpOutcome::Failure, Some(code))
    );

    let (r, want) = host("empty", vec![0u8; 1024]);
    r.expect("empty tar");
    let got = userns_extract_sample(&Ok(userns_child::EXTRACTED), Duration::ZERO);
    assert_eq!(view(&got), view(&want));
    assert_eq!(
        view(&got),
        ("oci.layer.extract", OciOpOutcome::Success, None)
    );

    let latency = Duration::from_millis(5);
    for (from, want) in [
        (
            ErrorCode::FailedPrecondition,
            OciErrorCode::FailedPrecondition,
        ),
        (ErrorCode::NotFound, OciErrorCode::FailedPrecondition),
        (ErrorCode::Timeout, OciErrorCode::Timeout),
        (ErrorCode::Internal, OciErrorCode::Internal),
    ] {
        let s = userns_extract_sample(&Err(TraitError::new(from, "x")), latency);
        assert_eq!(
            (view(&s), s.latency()),
            (
                ("oci.layer.extract", OciOpOutcome::Failure, Some(want)),
                latency
            ),
            "{from:?}"
        );
    }
}

/// SEC-5・OCI-7（#5720）: 範囲写像の overlay の pull は、子の中で消せずに残った `unpack/` を abort でもホスト権限で
/// 消さず staging ごと残す。範囲写像でなければ今までどおり消す。
#[test]
fn sec5_oci7_5720_range_mapped_overlay_pull_never_removes_unpack_with_host_rights() {
    use fandhe_container_oci::image_management::StagingCleanup;
    use fandhe_container_oci::layer::extract::{IdMap, IdRange};
    let env = Env::new("keep-unpack");
    let map = IdMap::new(vec![IdRange {
        container_id: 0,
        host_id: 1000,
        count: 1,
    }])
    .expect("map");
    let range = extract_options_for(&ExtractIdentity::RootlessSubordinateIds {
        uid: map.clone(),
        gid: map,
    });
    for (options, kept) in [(range, true), (single_id_options(&env.base), false)] {
        let session = begin_overlay_pull(&env.images, &options).expect("begin");
        let staging = session.staging_dir().to_path_buf();
        let leftover = staging.join("unpack/entry/f");
        std::fs::create_dir_all(leftover.parent().expect("parent")).expect("mkdir");
        std::fs::write(&leftover, b"x").expect("write");
        let outcome = session.abort().expect("abort");
        assert_eq!(leftover.is_file(), kept, "{options:?}");
        assert_eq!(staging.exists(), kept);
        assert_eq!(
            matches!(outcome.staging, StagingCleanup::Removed),
            !kept,
            "{:?}",
            outcome.staging
        );
    }
}

/// REPAIR-4（#5717）: 作成が成功して `unpack/` を残したときだけ warn 行を 1 行出す（パスは含めない）。
#[test]
fn repair4_5717_unpack_left_warning_only_after_success_without_close() {
    let ok: Result<(), ()> = Ok(());
    assert_eq!(
        unpack_left_warning(false, &ok).as_deref(),
        Some(
            "{\"level\":\"warn\",\"event\":\"image_overlay_unpack_left\",\"message\":\"the image \
             unpack staging area could not be removed in a user namespace; it is left for the next \
             pull's recovery\"}\n"
        )
    );
    assert_eq!(unpack_left_warning(true, &ok), None);
    assert_eq!(unpack_left_warning(false, &Err::<(), ()>(())), None);
    assert_eq!(unpack_left_warning(true, &Err::<(), ()>(())), None);
}

/// OCI-7・SEC-5・#5999・#6005: delete は、書き込みの層を持つ記録か、起動したことのある複製の記録で、範囲写像の入力元が
/// あるときだけ user namespace の子の中で消す。ほかの記録では入力元を解決しない。入力元が無ければホストの実効 ID のまま。
#[test]
fn oci7_sec5_5999_delete_options_follow_the_record_and_the_id_mapping() {
    use fandhe_container_core::oci_runtime::SubordinateIdSource;
    use fandhe_container_core::traits::{
        ContainerStatus, ImageRootfsRecord, RootfsOverlayRecord, StateRecord, StateRevision,
    };
    let plain = StateRecord::new(
        ContainerStatus::stopped(ContainerId::new("c1").expect("id"), Some(0)),
        PathBuf::from("/b"),
        StateRevision::from_raw(1),
    )
    .expect("record");
    let overlay = plain.clone().with_rootfs_overlay(
        RootfsOverlayRecord::new("/lower".into(), "o/upper".into(), "o/work".into())
            .expect("overlay"),
    );
    let copy = || ImageRootfsRecord::new("rootfs".into(), 1, 2).expect("image rootfs");
    let copied = plain.clone().with_image_rootfs(copy());
    let unstarted = StateRecord::new(
        ContainerStatus::created(ContainerId::new("c1").expect("id"), None),
        PathBuf::from("/b"),
        StateRevision::from_raw(1),
    )
    .expect("record")
    .with_image_rootfs(copy());
    let ids = Path::new("/nonexistent-5999");
    let mapped = || SubordinateIdSource::with_id_files(Some("alice".into()), ids, ids).ok();
    for (tag, record, mapping, want, want_resolved) in [
        ("overlay, mapped", &overlay, true, "SubordinateIds(", 1),
        ("overlay, unmapped", &overlay, false, "HostEffectiveIds", 1),
        ("copied, mapped", &copied, true, "SubordinateIds(", 1),
        ("copied, unmapped", &copied, false, "HostEffectiveIds", 1),
        ("unstarted, mapped", &unstarted, true, "HostEffectiveIds", 0),
        ("user rootfs, mapped", &plain, true, "HostEffectiveIds", 0),
    ] {
        let resolved = Cell::new(0);
        let options = delete_options_with(record, || {
            resolved.set(resolved.get() + 1);
            mapping.then(|| mapped().expect("source"))
        });
        let shown = format!("{options:?}");
        assert!(
            shown.contains(&format!("rootfs_privilege: {want}")),
            "{tag}: {shown}"
        );
        assert_eq!(resolved.get(), want_resolved, "{tag}");
    }
}

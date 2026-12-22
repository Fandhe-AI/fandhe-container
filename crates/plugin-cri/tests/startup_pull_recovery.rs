//! 起動時の pull 回収 GC の結合試験（OCI-7・OCI-1・REPAIR-4・REPAIR-5。#2819）。
//!
//! `adapter::recover_stale_image_pulls_in` を公開 API だけで呼び、別プロセスで生きている pull のリースは
//! 回収せず、drop 済み（クラッシュ相当）の pull だけを回収することを具体値で照合する。root 権限は不要。
#![cfg(unix)]

#[path = "../../net/tests/support/exclusive_dir.rs"]
mod exclusive_dir;
#[path = "../../core/tests/support/reap.rs"]
mod reap;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_oci::error::OciErrorCode;
use fandhe_container_oci::image_management::{ImageStore, PullId, UnpackRemoval};
use fandhe_container_oci::instrument::{
    NoopOciOpRecorder, OciOpKind, OciOpOutcome, OciOpRecorder, OciOpSample,
};
use fandhe_container_oci::reference::Digest;
use fandhe_container_plugin_cri::adapter::{
    pull_recovery_summary_line, recover_stale_image_pulls_in,
};
use std::sync::{Arc, Mutex};

const ENV_ROOT: &str = "FC_CRI_PULLREC_ROOT";
const ENV_READY: &str = "FC_CRI_PULLREC_READY";
const ENV_DONE: &str = "FC_CRI_PULLREC_DONE";
const CHILD_TEST: &str = "oci7_child_holds_live_pull";
const WAIT: Duration = Duration::from_secs(30);

fn noop() -> Arc<dyn OciOpRecorder> {
    Arc::new(NoopOciOpRecorder)
}

/// oci 側の計装を集める試験用の記録先。
#[derive(Debug, Default)]
struct Collect(Mutex<Vec<(OciOpKind, OciOpOutcome)>>);

impl OciOpRecorder for Collect {
    fn record_oci_op(&self, sample: &OciOpSample) {
        self.0
            .lock()
            .expect("lock")
            .push((sample.kind(), sample.outcome()));
    }
}

fn digest() -> Digest {
    Digest::parse(&format!("sha256:{}", "ab".repeat(32))).expect("digest")
}

fn pid(s: &str) -> PullId {
    PullId::new(s).expect("pull id")
}

/// 0700 の一時ディレクトリ（drop で消す）。
struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("canonical temp dir");
        // 予測できる名前を消さずに排他作成する（0700。REPAIR-12・#3479）。
        let p = exclusive_dir::create_in(&base, &format!("fc-cri-pullrec-{tag}")).expect("mkdir");
        Tmp(p)
    }

    fn images(&self) -> PathBuf {
        let p = self.0.join("images");
        fs::create_dir_all(&p).expect("mkdir images");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).expect("chmod images");
        p
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn wait_for(path: &Path) -> bool {
    let start = Instant::now();
    while start.elapsed() < WAIT {
        if path.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

fn put_blob(root: &Path) {
    let dir = root.join("blobs").join("sha256");
    fs::create_dir_all(&dir).expect("blobs");
    let hex = digest().as_str().trim_start_matches("sha256:").to_owned();
    let f = dir.join(hex);
    fs::write(&f, b"cached-layer").expect("blob");
    fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).expect("chmod blob");
}

/// 子プロセス側: 生きている pull を保持したまま親の合図を待つ（環境変数が無ければ何もしない）。
#[test]
fn oci7_child_holds_live_pull() {
    let Ok(root) = std::env::var(ENV_ROOT) else {
        return;
    };
    let ready = PathBuf::from(std::env::var(ENV_READY).expect("ready"));
    let done = PathBuf::from(std::env::var(ENV_DONE).expect("done"));
    let store = ImageStore::open(Path::new(&root)).expect("open");
    let mut session = store.begin_pull(pid("livepull")).expect("begin");
    let _t = session.lease_existing_blob(&digest()).expect("lease");
    fs::write(&ready, b"1").expect("ready");
    // abort も publish もせず、ロックを保持したまま親の終了合図を待つ。
    let _ = wait_for(&done);
    std::process::exit(0);
}

/// OCI-7・OCI-1: 別プロセスで生きている pull のリースは回収せず、drop 済みの pull だけ回収する。
#[test]
fn oci7_startup_recovery_keeps_live_cross_process_pull_and_reclaims_dead_one() {
    let tmp = Tmp::new("mixed");
    let root = tmp.images();
    put_blob(&root);
    let ready = tmp.0.join("ready");
    let done = tmp.0.join("done");

    let mut child = Command::new(std::env::current_exe().expect("exe"))
        .args([CHILD_TEST, "--exact", "--test-threads=1", "--no-capture"])
        .env(ENV_ROOT, &root)
        .env(ENV_READY, &ready)
        .env(ENV_DONE, &done)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn child");
    if !wait_for(&ready) {
        reap::reap_or_report(&mut child, reap::reap_within());
        panic!("child did not become ready in time");
    }

    // 死んだ pull（セッションを drop。ロックの fd が閉じ、リースとステージングが残る）。
    {
        let store = ImageStore::open(&root).expect("open");
        let mut dead = store.begin_pull(pid("deadpull")).expect("begin dead");
        let _t = dead.lease_existing_blob(&digest()).expect("lease dead");
    }

    let recorder = OpRecorder::new();
    let r = recover_stale_image_pulls_in(&root, &recorder, noop(), &UnpackRemoval::Host)
        .expect("recover");
    assert_eq!(r.reclaimed(), &[pid("deadpull")]);
    assert_eq!(r.released_leases(), &[(pid("deadpull"), 1)]);
    assert_eq!(r.kept_live(), &[pid("livepull")]);
    assert!(r.kept_undetermined().is_empty());
    assert!(r.failed().is_empty());
    assert_eq!(r.foreign_entries(), 0);
    assert!(!root.join("staging").join("deadpull").exists());
    assert!(root.join("staging").join("livepull").exists());
    let leases = ImageStore::open(&root)
        .expect("open")
        .lock()
        .expect("lock")
        .blob_references(&digest())
        .leases;
    assert_eq!(leases, vec![pid("livepull")]);
    assert_eq!(
        pull_recovery_summary_line(&r),
        "{\"level\":\"info\",\"event\":\"image_pull_recovery\",\"reclaimed\":1,\"released_leases\":1,\"kept_live\":1,\"kept_undetermined\":0,\"failed\":0,\"foreign_entries\":0}"
    );
    let snap = recorder.snapshot();
    let stat = snap
        .iter()
        .find(|s| s.name().as_str() == "image_pull_recovery")
        .expect("recorded");
    assert_eq!(stat.success(), 1);

    // 子が終われば、残っていたリースも次の回収で解放される。
    fs::write(&done, b"1").expect("done");
    let status = match reap::wait_within(&mut child, WAIT) {
        Ok(st) => st,
        Err(e) => {
            reap::reap_or_report(&mut child, reap::reap_within());
            panic!("child did not finish after done: {e}");
        }
    };
    assert!(status.success());
    let r2 = recover_stale_image_pulls_in(&root, &recorder, noop(), &UnpackRemoval::Host)
        .expect("recover again");
    assert_eq!(r2.reclaimed(), &[pid("livepull")]);
    assert_eq!(r2.released_leases(), &[(pid("livepull"), 1)]);
    let leases = ImageStore::open(&root)
        .expect("open")
        .lock()
        .expect("lock")
        .blob_references(&digest())
        .leases;
    assert!(leases.is_empty());
}

/// 初回起動（置き場が空）は何も回収せず、ログ行を出す必要のない既定値を返す。
#[test]
fn oci7_startup_recovery_on_empty_images_root_is_noop() {
    let tmp = Tmp::new("empty");
    let root = tmp.images();
    let r = recover_stale_image_pulls_in(&root, &OpRecorder::new(), noop(), &UnpackRemoval::Host)
        .expect("recover");
    assert_eq!(r, Default::default());
}

/// fail-closed: group 書き込み可の root は信頼せず `PermissionDenied` で拒否する（起動しない根拠）。
#[test]
fn oci7_startup_recovery_rejects_untrusted_root() {
    let tmp = Tmp::new("untrusted");
    let root = tmp.images();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o770)).expect("chmod");
    let e = recover_stale_image_pulls_in(&root, &OpRecorder::new(), noop(), &UnpackRemoval::Host)
        .expect_err("untrusted");
    assert_eq!(e.code(), OciErrorCode::PermissionDenied);
}

/// REPAIR-4・OCI-1・OCI-7（#2900）: 起動時の回収は共有記録器へ `image_pull_recovery` を、oci の記録先へ
/// `RecoverStalePulls` の成功を 1 件ずつ渡す。
#[test]
fn repair4_startup_recovery_records_oci_ops_in_oci_recorder() {
    let tmp = Tmp::new("ocirec");
    let root = tmp.images();
    let shared = OpRecorder::new();
    let oci = Arc::new(Collect::default());
    recover_stale_image_pulls_in(&root, &shared, oci.clone(), &UnpackRemoval::Host)
        .expect("recover");
    let stat = shared
        .snapshot()
        .into_iter()
        .find(|s| s.name().as_str() == "image_pull_recovery")
        .expect("recorded");
    assert_eq!(stat.success(), 1);
    let got = oci.0.lock().expect("lock").clone();
    assert!(
        got.contains(&(OciOpKind::RecoverStalePulls, OciOpOutcome::Success)),
        "{got:?}"
    );
}

/// OCI-7・SEC-5（#5715）: 範囲写像の構成で落ちた pull の `unpack/` を、本物の user namespace の helper に
/// pull ディレクトリの fd を親として消させる。helper に入れるかは環境で決まるため、起きた結果ごとに照合して印の行を出す。
/// 失敗の枝では、木はこのプロセスの所有（ホスト権限なら消せる）なので、残っていればホスト権限で消していない証拠になる。
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn oci7_sec5_5715_range_mapped_stale_unpack_is_removed_only_in_userns() {
    use std::io::Write as _;

    use fandhe_container_cri::adapter::ReleaseBudget;
    use fandhe_container_cri::bundle::{RemovalTarget, SubordinateTreeRemover as _};
    use fandhe_container_oci::image_management::StalePullDir;
    use fandhe_container_plugin_cri::userns_helper::{
        USERNS_HELPER_ARG, UsernsHelperLauncher, UsernsTreeRemover,
    };

    // 通った試験の `eprintln!` は libtest に取り込まれて出ないため、stderr へ直に書く（CI のログで枝を見る印）。
    let mark = |line: &str| {
        let _ = writeln!(std::io::stderr(), "{line}");
    };
    let tmp = Tmp::new("userns-unpack");
    let root = tmp.images();
    let store = ImageStore::open(&root).expect("open");
    let session = store.begin_pull(pid("p5715")).expect("begin");
    let staging = session.staging_dir().to_path_buf();
    let file = staging.join("unpack").join("entry").join("f");
    fs::create_dir_all(file.parent().expect("parent")).expect("mkdir");
    fs::write(&file, b"tree").expect("write");
    drop(session);
    drop(store);

    let remover = UsernsTreeRemover::with_launcher_and_limit(
        UsernsHelperLauncher::with_fixed_command(
            env!("CARGO_BIN_EXE_fandhe-container-plugin-cri"),
            vec![USERNS_HELPER_ARG.into()],
        ),
        1,
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    let in_userns = |dir: &StalePullDir<'_>| {
        remover
            .remove_child_tree(
                dir.as_fd(),
                RemovalTarget::PullUnpack,
                &ReleaseBudget::new().with_deadline(deadline),
            )
            .map_err(|_| OciErrorCode::Internal)
    };
    let r = recover_stale_image_pulls_in(
        &root,
        &OpRecorder::new(),
        noop(),
        &UnpackRemoval::Delegate(&in_userns),
    )
    .expect("recover");
    if r.reclaimed() == [pid("p5715")] {
        assert!(!staging.exists());
        mark("startup_pull_recovery: range-mapped stale unpack removed in userns");
    } else {
        assert_eq!(
            r.failed(),
            &[(pid("p5715"), OciErrorCode::Internal)],
            "{r:?}"
        );
        assert!(
            file.is_file(),
            "the tree must not be removed with host rights"
        );
        mark("startup_pull_recovery: range-mapped stale unpack kept (userns helper failed)");
    }
}

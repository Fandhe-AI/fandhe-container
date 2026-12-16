//! 孤児コンテナの検知の結合試験（SUP-8・SUP-5・TASK-165.4・TASK-162 の kill シナリオ相当）。
//!
//! supervisor 役（テストバイナリの再実行）が本物の `ControlListener` で制御ソケットを bind し、記録に自分の pid を書く。
//! その supervisor 役を SIGKILL し、ソケットの残骸と `supervisor_pid` が残った状態を `detect_orphan` が孤児と判定することを、
//! kill の前（`Supervised`）と記録を外した後（`NotSupervised`）と並べて照合する。root 不要で既定のテスト集合で動く。
//! 起動時の走査 `scan_orphans` が自分と監視中と判定できないものを止めないことも照合する（supervisor の起動経路からの
//! 呼び出しと、実バイナリで孤児を止める照合はまだ無い。#5510）。
#![cfg(target_os = "linux")]

use std::num::NonZeroU32;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fandhe_container_core::traits::{
    ContainerId, ContainerStatus, CreateStateRequest, ErrorCode, StateStore, SupervisionState,
    TraitError,
};
use fandhe_container_supervisor::control::listener::{ControlListener, effective_uid};
use fandhe_container_supervisor::init::{
    OrphanCheck, OrphanScanReport, detect_orphan, scan_orphans,
};
use fandhe_container_supervisor::state::{SupervisedState, open_default_store};

#[path = "../../core/tests/support/reap.rs"]
mod reap;

const ENV_ROOT: &str = "FANDHE_SUP_ORPHAN_ROOT";
const ID: &str = "orphan";
const READY: &str = "listener-ready";
/// 待ちの上限（role の起動・検知の接続）。
const LIMIT: Duration = Duration::from_secs(10);

/// supervisor 役の子。途中の panic でも drop で kill して期限つきで回収する。
struct Role(std::process::Child);

impl Drop for Role {
    fn drop(&mut self) {
        reap::reap_on_drop(&mut self.0);
    }
}

/// 0700 の一時ルート（drop で削除）。
struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        use std::os::unix::fs::DirBuilderExt as _;
        let p = std::env::temp_dir().join(format!("fc-orphan-it-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// supervisor 役。環境変数が無ければ no-op。制御ソケットを bind して合図を置き、kill されるまで留まる
/// （親が先に死んでも残らないよう上限で抜ける）。
#[test]
fn child_supervisor_role() {
    let Ok(root) = std::env::var(ENV_ROOT) else {
        return;
    };
    let root = PathBuf::from(root);
    let _listener = ControlListener::bind(&root, &ContainerId::new(ID).unwrap()).unwrap();
    std::fs::write(root.join(READY), b"").unwrap();
    let until = Instant::now() + LIMIT;
    while Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_for(path: &Path) {
    let until = Instant::now() + LIMIT;
    while !path.exists() {
        assert!(Instant::now() < until, "role did not bind in time");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn detect(store: &Arc<dyn StateStore>, root: &Path) -> OrphanCheck {
    detect_until(store, root, Instant::now() + LIMIT).unwrap()
}

fn detect_until(
    store: &Arc<dyn StateStore>,
    root: &Path,
    deadline: Instant,
) -> Result<OrphanCheck, TraitError> {
    detect_orphan(
        store.as_ref(),
        root,
        &ContainerId::new(ID).unwrap(),
        deadline,
    )
}

/// 記録を作り、`supervisor_pid` に自 pid を書いた（監視中と記録された）ストアを返す。
fn supervised_store(root: &TempRoot) -> Arc<dyn StateStore> {
    let store = open_default_store(Some(root.0.clone())).unwrap();
    add_supervised(&store, root, ID);
    store
}

/// `id` の記録を作り、`supervisor_pid` に自 pid を書く。
fn add_supervised(store: &Arc<dyn StateStore>, root: &TempRoot, id: &str) {
    let id = ContainerId::new(id).unwrap();
    let req = CreateStateRequest::new(ContainerStatus::created(id.clone(), None), root.0.clone())
        .unwrap();
    store.create(&req).unwrap();
    let pid = NonZeroU32::new(std::process::id()).unwrap();
    SupervisedState::attach(Arc::clone(store), id)
        .unwrap()
        .write_supervision(SupervisionState::new(Some(pid), None, 0))
        .unwrap();
}

fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// SUP-8: 不在（`ENOENT`・`ECONNREFUSED`）以外の失敗は孤児と決めずに `Err` で返す（fail-closed）。
#[test]
fn sup8_513_unverifiable_channel_is_not_orphaned() {
    // listen 中のソケットに書き込み権が無い（`EACCES`）。
    let root = TempRoot::new("eacces");
    let store = supervised_store(&root);
    let sock = root.0.join(ID).join("supervisor.sock");
    let _live = UnixListener::bind(&sock).unwrap();
    set_mode(&sock, 0o000);
    let result = detect_until(&store, &root.0, Instant::now() + LIMIT);
    if effective_uid().unwrap() == 0 {
        // root は権限の検査を受けずに接続でき、listen 中の相手を見つける。
        assert_eq!(result.unwrap(), OrphanCheck::Supervised);
    } else {
        let e = result.unwrap_err();
        assert_eq!(e.code(), ErrorCode::Internal);
        assert_eq!(
            e.message(),
            "the supervisor control channel could not be probed"
        );
    }
}

/// SUP-8・REPAIR-5: 期限切れは不在と取り違えず `Timeout`（開始時に過ぎている・再試行の窓より先に期限が来る）。
#[test]
fn sup8_repair5_513_deadline_is_timeout_not_orphan() {
    let root = TempRoot::new("deadline");
    let store = supervised_store(&root);
    let e = detect_until(&store, &root.0, Instant::now()).unwrap_err();
    assert_eq!(e.code(), ErrorCode::Timeout);

    // 残骸のソケット（`ECONNREFUSED`）。期限 100ms は再試行の窓 500ms より短い。
    drop(UnixListener::bind(root.0.join(ID).join("supervisor.sock")).unwrap());
    let e = detect_until(&store, &root.0, Instant::now() + Duration::from_millis(100)).unwrap_err();
    assert_eq!(e.code(), ErrorCode::Timeout);
    // 窓より長い期限なら同じ残骸を不在と判定する（上の Timeout が環境の不具合でないことの対照）。
    assert_eq!(
        detect(&store, &root.0),
        OrphanCheck::Orphaned {
            supervisor_pid: NonZeroU32::new(std::process::id()).unwrap()
        }
    );
}

/// SUP-8・SUP-5: supervisor の SIGKILL 後、残ったソケットと `supervisor_pid` から孤児と判定する。
#[test]
fn sup8_513_killed_supervisor_is_detected_as_orphan() {
    let root = TempRoot::new("kill");
    let id = ContainerId::new(ID).unwrap();
    let store = open_default_store(Some(root.0.clone())).unwrap();
    let req = CreateStateRequest::new(ContainerStatus::created(id.clone(), None), root.0.clone())
        .unwrap();
    store.create(&req).unwrap();
    assert_eq!(detect(&store, &root.0), OrphanCheck::NotSupervised);

    let mut role = Role(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child_supervisor_role", "--test-threads=1"])
            .env(ENV_ROOT, &root.0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let pid = NonZeroU32::new(role.0.id()).unwrap();
    wait_for(&root.0.join(READY));
    let mut state = SupervisedState::attach(Arc::clone(&store), id.clone()).unwrap();
    state
        .write_supervision(SupervisionState::new(Some(pid), None, 0))
        .unwrap();
    assert_eq!(detect(&store, &root.0), OrphanCheck::Supervised);

    reap::reap(&mut role.0, reap::reap_within()).unwrap();
    // SIGKILL では listener の drop が走らず、ソケットの残骸が残る（空振りの合格を防ぐ）。
    assert!(root.0.join(ID).join("supervisor.sock").exists());
    assert_eq!(
        detect(&store, &root.0),
        OrphanCheck::Orphaned {
            supervisor_pid: pid
        }
    );

    // supervisor が記録を外した後（正常終了相当）は孤児にしない。
    state.refresh().unwrap();
    state
        .write_supervision(SupervisionState::new(None, None, 0))
        .unwrap();
    assert_eq!(detect(&store, &root.0), OrphanCheck::NotSupervised);
}

/// SUP-8・REPAIR-4: 起動時の走査は自分（`own`）を見ず、監視中は残し、止める手立て（scope の記録）の無い孤児は
/// 失敗に数えて止めない。どれも記録を変えない。
#[test]
fn sup8_5510_scan_skips_own_and_keeps_what_it_cannot_stop() {
    let root = TempRoot::new("scan");
    let store = supervised_store(&root);
    add_supervised(&store, &root, "own");
    add_supervised(&store, &root, "live");
    let _live = ControlListener::bind(&root.0, &ContainerId::new("live").unwrap()).unwrap();
    let before: Vec<_> = ["orphan", "own", "live"]
        .map(|id| record(&store, id))
        .into();

    let (report, result) = scan_orphans(
        store.as_ref(),
        &root.0,
        &ContainerId::new("own").unwrap(),
        Instant::now() + LIMIT,
    );
    result.unwrap();
    let mut want = OrphanScanReport::default();
    want.kept = 1;
    want.failed = 1;
    assert_eq!(report, want);
    let after: Vec<_> = ["orphan", "own", "live"]
        .map(|id| record(&store, id))
        .into();
    assert_eq!(after, before);
}

/// REPAIR-5: 期限を過ぎた走査は判定に入らず `Timeout` と `truncated` を返す。
#[test]
fn repair5_5510_expired_scan_is_timeout() {
    let root = TempRoot::new("scan-deadline");
    let store = supervised_store(&root);
    let (report, result) = scan_orphans(
        store.as_ref(),
        &root.0,
        &ContainerId::new("own").unwrap(),
        Instant::now(),
    );
    assert_eq!(result.unwrap_err().code(), ErrorCode::Timeout);
    let mut want = OrphanScanReport::default();
    want.truncated = true;
    assert_eq!(report, want);
}

/// REPAIR-5: 最後の記録の判定が期限を使い切ったら、完了と報告せず `Timeout` と `truncated` を返す。
/// 不在の判定は 500 ms の再試行の窓を要るので、300 ms の期限ではその前に切れる。
#[test]
fn repair5_5510_deadline_spent_on_last_record_is_timeout() {
    let root = TempRoot::new("scan-last-deadline");
    let store = supervised_store(&root);
    let (report, result) = scan_orphans(
        store.as_ref(),
        &root.0,
        &ContainerId::new("own").unwrap(),
        Instant::now() + Duration::from_millis(300),
    );
    assert_eq!(result.unwrap_err().code(), ErrorCode::Timeout);
    let mut want = OrphanScanReport::default();
    want.failed = 1;
    want.truncated = true;
    assert_eq!(report, want);
}

fn record(store: &Arc<dyn StateStore>, id: &str) -> fandhe_container_core::traits::StateRecord {
    store
        .get(&fandhe_container_core::traits::GetStateRequest::new(
            ContainerId::new(id).unwrap(),
        ))
        .unwrap()
}

//! 孤児コンテナの検知の結合試験（SUP-8・SUP-5・TASK-165.4・TASK-162 の kill シナリオ相当）。
//!
//! supervisor 役（テストバイナリの再実行）が本物の `ControlListener` で制御ソケットを bind し、記録に自分の pid を書く。
//! その supervisor 役を SIGKILL し、ソケットの残骸と `supervisor_pid` が残った状態を `detect_orphan` が孤児と判定することを、
//! kill の前（`Supervised`）と記録を外した後（`NotSupervised`）と並べて照合する。root 不要で既定のテスト集合で動く。
#![cfg(target_os = "linux")]

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fandhe_container_core::traits::{
    ContainerId, ContainerStatus, CreateStateRequest, StateStore, SupervisionState,
};
use fandhe_container_supervisor::control::listener::ControlListener;
use fandhe_container_supervisor::init::{OrphanCheck, detect_orphan};
use fandhe_container_supervisor::state::{SupervisedState, open_default_store};

const ENV_ROOT: &str = "FANDHE_SUP_ORPHAN_ROOT";
const ID: &str = "orphan";
const READY: &str = "listener-ready";
/// 待ちの上限（role の起動・検知の接続）。
const LIMIT: Duration = Duration::from_secs(10);

/// 0700 の一時ルート（drop で削除）。
struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        use std::os::unix::fs::DirBuilderExt as _;
        let p = std::env::temp_dir().join(format!("fc-orphan-it-{}", std::process::id()));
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
    let id = ContainerId::new(ID).unwrap();
    detect_orphan(store.as_ref(), root, &id, Instant::now() + LIMIT).unwrap()
}

/// SUP-8・SUP-5: supervisor の SIGKILL 後、残ったソケットと `supervisor_pid` から孤児と判定する。
#[test]
fn sup8_513_killed_supervisor_is_detected_as_orphan() {
    let root = TempRoot::new();
    let id = ContainerId::new(ID).unwrap();
    let store = open_default_store(Some(root.0.clone())).unwrap();
    let req = CreateStateRequest::new(ContainerStatus::created(id.clone(), None), root.0.clone())
        .unwrap();
    store.create(&req).unwrap();
    assert_eq!(detect(&store, &root.0), OrphanCheck::NotSupervised);

    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_supervisor_role", "--test-threads=1"])
        .env(ENV_ROOT, &root.0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = NonZeroU32::new(child.id()).unwrap();
    wait_for(&root.0.join(READY));
    let mut state = SupervisedState::attach(Arc::clone(&store), id.clone()).unwrap();
    state
        .write_supervision(SupervisionState::new(Some(pid), None, 0))
        .unwrap();
    assert_eq!(detect(&store, &root.0), OrphanCheck::Supervised);

    child.kill().unwrap();
    child.wait().unwrap();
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

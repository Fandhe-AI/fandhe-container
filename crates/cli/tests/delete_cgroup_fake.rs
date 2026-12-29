//! CLI の実バイナリ `fandhe-container delete` が、偽の cgroup ツリー上でコンテナ cgroup と状態記録を消す結合試験
//! （OCI-6・CORE-3・REPAIR-12）。
//!
//! core の feature `cgroup-root-test-support` で cgroup ルート（`FANDHE_CONTAINER_TEST_CGROUP_ROOT`）と自プロセスの
//! cgroup（`FANDHE_CONTAINER_TEST_CGROUP_SELF`）を一時ディレクトリへ差し替え、`DelegatedCgroup::detect` から記録との照合・
//! 削除・状態記録の削除までを、委譲 cgroup の無い既定のテスト集合で通す。実 cgroup での同じ流れは `delete_cgroup_real`。
//!
//! 偽ツリーの限界: 普通のディレクトリはファイルを持つと `rmdir` できないため、消すコンテナ cgroup は空のディレクトリにする
//! （`cgroup.procs` の欠落を core は並行削除済みと読み、そのまま `rmdir` する）。プロセスの所属・kill は試せない。

#![cfg(target_os = "linux")]
// x86_64 musl では CLI が起動時に `Unsupported` で終わる（`src/sys.rs` の代替の `imp`。配布物が無い）ため、対象から外す。
#![cfg(not(all(target_env = "musl", target_arch = "x86_64")))]

#[path = "../../core/tests/support/scratch_root.rs"]
mod scratch_root;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use fandhe_container_core::cgroups::CgroupName;
use fandhe_container_core::state_store::{FileStateStore, StateRoot};
use fandhe_container_core::traits::{
    CgroupScope, ContainerId, ContainerStatus, CreateStateRequest, StateStore,
};

/// CLI を待つ上限（REPAIR-5）。
const CHILD_TIMEOUT: Duration = Duration::from_secs(30);
const ROOT_ENV: &str = "FANDHE_CONTAINER_TEST_CGROUP_ROOT";
const SELF_ENV: &str = "FANDHE_CONTAINER_TEST_CGROUP_SELF";
/// CLI の自プロセスの cgroup として見せる委譲スコープ。
const DETECTED: &str = "/user.slice/detected.scope";
/// 検出と食い違う記録のスコープ（`remove_recorded` の経路）。
const OTHER: &str = "/user.slice/other.scope";

/// 一致・空でない・記録のスコープの 3 場面を、同じ偽ツリーで順に確かめる。
#[test]
fn oci6_core3_cli_delete_removes_cgroup_and_state_on_fake_tree() {
    let _cleanup = scratch_root::ScratchRootCleanup;
    let base = scratch_root::scratch_root("fandhe-delete-fake", Duration::from_secs(10))
        .join(format!("delete-fake-{}", std::process::id()));
    let cg = base.join("cg");
    make_scope(&cg, DETECTED);
    make_scope(&cg, OTHER);

    // 一致: 検出したスコープの `fc-<id>@<n>` と状態記録が消え、2 回目は NOT_FOUND。
    let fx = Fixture::new(&base, "match", DETECTED);
    let cgroup = scope_dir(&cg, DETECTED).join(fx.cgroup_name.as_str());
    fs::create_dir(&cgroup).unwrap();
    let out = fx.delete(&cg);
    assert_eq!(
        (out.status.code(), stdout(&out), stderr(&out)),
        (Some(0), String::new(), String::new())
    );
    assert!(!cgroup.exists(), "container cgroup was not removed");
    assert!(!fx.state_json().exists(), "state record was not removed");
    let out = fx.delete(&cg);
    assert_eq!(out.status.code(), Some(3));
    assert_op_code(&out, "NOT_FOUND");

    // 空でない: `cgroup.procs` にプロセスが居れば cgroup も状態記録も残して FAILED_PRECONDITION。
    let fx = Fixture::new(&base, "busy", DETECTED);
    let cgroup = scope_dir(&cg, DETECTED).join(fx.cgroup_name.as_str());
    fs::create_dir(&cgroup).unwrap();
    fs::write(cgroup.join("cgroup.procs"), "4242\n").unwrap();
    let out = fx.delete(&cg);
    assert_eq!(out.status.code(), Some(5));
    assert_op_code(&out, "FAILED_PRECONDITION");
    assert!(cgroup.join("cgroup.procs").exists());
    assert!(fx.state_json().exists(), "state record must be kept");

    // 記録のスコープ: 検出と違うスコープに記録された cgroup を、記録のスコープから開いて消す。
    let fx = Fixture::new(&base, "recorded", OTHER);
    let cgroup = scope_dir(&cg, OTHER).join(fx.cgroup_name.as_str());
    fs::create_dir(&cgroup).unwrap();
    let out = fx.delete(&cg);
    assert_eq!((out.status.code(), stderr(&out)), (Some(0), String::new()));
    assert!(!cgroup.exists(), "recorded-scope cgroup was not removed");
    assert!(!fx.state_json().exists(), "state record was not removed");

    fs::remove_dir_all(&base).unwrap();
}

/// 委譲スコープに見えるディレクトリ（`detect` / `RecordedCgroupScope::open` の検証が読むファイルつき）を作る。
fn make_scope(cg: &Path, scope: &str) {
    let dir = scope_dir(cg, scope);
    fs::create_dir_all(&dir).unwrap();
    for (file, body) in [
        ("cgroup.procs", ""),
        ("cgroup.subtree_control", ""),
        ("cgroup.controllers", ""),
        ("cgroup.type", "domain\n"),
    ] {
        fs::write(dir.join(file), body).unwrap();
    }
}

fn scope_dir(cg: &Path, scope: &str) -> PathBuf {
    cg.join(scope.trim_start_matches('/'))
}

struct Fixture {
    id: ContainerId,
    root: PathBuf,
    cgroup_name: CgroupName,
}

impl Fixture {
    /// 状態ルート（0700）に、`scope` の cgroup 配置を持つ Stopped の記録を作る。
    fn new(base: &Path, tag: &str, scope: &str) -> Self {
        let id = ContainerId::new(format!("{tag}{}", std::process::id())).unwrap();
        let root = base.join(format!("state-{tag}"));
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let store = FileStateStore::open(StateRoot::from_override(root.clone()).unwrap()).unwrap();
        let req = CreateStateRequest::new(
            ContainerStatus::stopped(id.clone(), Some(0)),
            root.join("bundle"),
        )
        .unwrap()
        .with_cgroup_scope(CgroupScope::new(scope).unwrap());
        let record = store.create(&req).unwrap();
        let placement = record.cgroup().unwrap();
        let cgroup_name = CgroupName::for_instance(&id, placement.instance()).unwrap();
        Self {
            id,
            root,
            cgroup_name,
        }
    }

    fn state_json(&self) -> PathBuf {
        self.root.join(self.id.as_str()).join("state.json")
    }

    /// `delete` を期限つきで実行する（REPAIR-5。出力は小さく pipe は詰まらない）。
    fn delete(&self, cg: &Path) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_fandhe-container"))
            .arg("--root")
            .arg(&self.root)
            .args(["delete", self.id.as_str()])
            .env(ROOT_ENV, cg)
            .env(SELF_ENV, DETECTED)
            .env_remove("FANDHE_CONTAINER_PLUGIN_PATH_SEARCH")
            .env_remove("FANDHE_CONTAINER_OP_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + CHILD_TIMEOUT;
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("cli delete did not exit within {CHILD_TIMEOUT:?}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        child.wait_with_output().unwrap()
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// stderr がちょうど 1 行の構造化エラーで、`op` が delete・`code` が `code` であること。
fn assert_op_code(out: &Output, code: &str) {
    let err = stderr(out);
    assert_eq!(err.matches('\n').count(), 1, "stderr: {err:?}");
    assert!(err.contains("\"op\":\"delete\""), "stderr: {err:?}");
    assert!(
        err.contains(&format!("\"code\":\"{code}\"")),
        "stderr: {err:?}"
    );
}

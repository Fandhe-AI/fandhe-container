//! 孤児の終了（`terminate_orphan`）が kill で期限を使い切っても、止めた記録を猶予の中で `Stopped` にする結合試験
//! （SUP-8・REPAIR-5）。
//!
//! core の feature `cgroup-root-test-support`（自己参照の dev-dependency で常に有効）で cgroup ルートを偽ツリーへ
//! 差し替え、コンテナ cgroup の `cgroup.events` を試験側で書き換えて、kill の待ちが終わる時刻を決める。環境変数は
//! このプロセスで書き換えられないため、試験は自分自身を環境つきで起動し直し（`INNER_ENV`）、内側で `terminate_orphan`
//! を呼ぶ。外側は状態ロック（`@lock`）を期限の後まで持つ。本物の `cgroup.kill` は `supervisor_bin_real` のシナリオ L。

#![cfg(target_os = "linux")]

#[path = "../../core/tests/support/scratch_root.rs"]
mod scratch_root;

use std::fs;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use fandhe_container_core::cgroups::CgroupName;
use fandhe_container_core::state_store::{FileStateStore, LOCK_FILE_NAME, StateRoot};
use fandhe_container_core::traits::{
    CgroupScope, ContainerId, ContainerStatus, CreateStateRequest, ExplicitStop, GetStateRequest,
    StateStore, SupervisionState, UpdateStateRequest,
};
use fandhe_container_supervisor::init::{OrphanTermination, OrphanTrigger, terminate_orphan};

const ROOT_ENV: &str = "FANDHE_CONTAINER_TEST_CGROUP_ROOT";
const SELF_ENV: &str = "FANDHE_CONTAINER_TEST_CGROUP_SELF";
/// 内側の実行の目印（値は状態ルート）。
const INNER_ENV: &str = "FANDHE_CONTAINER_TEST_ORPHAN_TERMINATE_ROOT";
/// 内側が期限を決めた直後に置く目印のパス。
const ARMED_ENV: &str = "FANDHE_CONTAINER_TEST_ORPHAN_TERMINATE_ARMED";
const SCOPE: &str = "/user.slice/orphan.scope";
const ID: &str = "orphan5686";
/// 内側の `terminate_orphan` の期限。判定（記録の読み取り・制御ソケットの不在）を済ませるのに十分な長さ。
const BUDGET: Duration = Duration::from_secs(2);
/// kill の待ちを終わらせる（`populated 0`）のは期限のこれだけ前。外側が目印を見る遅れと寝過ごしの和がこれを超えると、
/// kill が期限切れ（`Timeout`）になって落ちる（誤って通る向きには倒れない）。
const EMPTY_BEFORE_DEADLINE: Duration = Duration::from_millis(500);
/// 状態ロックを放すのは期限のこれだけ後（必ず期限より後なので、猶予が無ければ更新は `Timeout` で落ちる）。
/// 猶予（1 秒）は kill が終わった時刻から数えるので、余裕は 1 秒 − 500 ms − 100 ms = 400 ms。
/// 目印を見る遅れは上の 500 ms 側だけに効き、放す時刻の寝過ごしはこの 400 ms 側に効くので、両側を同じくらいに取った。
const RELEASE_AFTER_DEADLINE: Duration = Duration::from_millis(100);
/// 子・目印を待つ上限（REPAIR-5）。
const LIMIT: Duration = Duration::from_secs(30);

/// SUP-8・REPAIR-5: kill の待ちで期限の直前まで使い、状態ロックが期限の後まで塞がっていても、止めた孤児の記録は
/// `Stopped`・`supervisor_pid` なしで保存される（`Running` のまま残らない）。起動時の走査なので明示 stop は記録しない。
#[test]
fn sup8_repair5_5686_terminated_orphan_is_recorded_after_kill_spends_deadline() {
    let scratch = scratch_root::ScratchDir::new("fc5686", LIMIT);
    let cg = scratch.path().join("cg");
    let root = scratch.path().join("state");
    let armed = scratch.path().join("armed");
    let container = make_tree(&cg, &root);

    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "inner_terminate_orphan",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ROOT_ENV, &cg)
        .env(SELF_ENV, SCOPE)
        .env(INNER_ENV, &root)
        .env(ARMED_ENV, &armed)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // 内側の期限は目印を書く直前に決まるので、期限 ≦ 目印を見た時刻 + BUDGET。
    wait_until(|| armed.exists(), "the inner run did not arm");
    let deadline_bound = Instant::now() + BUDGET;
    // `cgroup.kill` が書かれていれば判定は済み、状態ロックは空いている。
    wait_until(
        || fs::read(container.join("cgroup.kill")).unwrap() == b"1",
        "cgroup.kill was not written",
    );
    let lock = fs::File::open(root.join(LOCK_FILE_NAME)).unwrap();
    lock.try_lock().unwrap();
    sleep_until(deadline_bound - EMPTY_BEFORE_DEADLINE);
    // 読み手が書きかけを読まないよう rename で差し替える。
    let next = scratch.path().join("events.next");
    fs::write(&next, "populated 0\nfrozen 0\n").unwrap();
    fs::rename(&next, container.join("cgroup.events")).unwrap();
    sleep_until(deadline_bound + RELEASE_AFTER_DEADLINE);
    drop(lock);

    let out = wait(child);
    assert_eq!(
        (out.status.code(), result_line(&out)),
        (
            Some(0),
            Some("outcome terminated killed=Some(1)".to_owned())
        ),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let saved = open_store(&root).get(&GetStateRequest::new(id())).unwrap();
    assert_eq!(
        (
            saved.status().clone(),
            saved.supervisor_pid(),
            saved.explicit_stop()
        ),
        (
            ContainerStatus::stopped(id(), None),
            None,
            ExplicitStop::NotRecorded
        )
    );
}

/// 内側: `INNER_ENV` があるときだけ、期限を決めて目印を置き、`terminate_orphan` の結果を 1 行で出す（外側が照合する）。
#[test]
fn inner_terminate_orphan() {
    let Some(root) = std::env::var_os(INNER_ENV) else {
        return;
    };
    let armed = std::env::var_os(ARMED_ENV).unwrap();
    let root = PathBuf::from(root);
    let store = open_store(&root);
    let deadline = Instant::now() + BUDGET;
    fs::write(armed, b"").unwrap();
    match terminate_orphan(&store, &root, &id(), deadline, OrphanTrigger::StartupScan) {
        Ok(OrphanTermination::Terminated { killed }) => {
            println!("outcome terminated killed={killed:?}");
        }
        Ok(other) => println!("outcome other {other:?}"),
        Err(e) => println!("outcome error code={:?}", e.code()),
    }
}

fn id() -> ContainerId {
    ContainerId::new(ID).unwrap()
}

fn open_store(root: &Path) -> FileStateStore {
    FileStateStore::open(StateRoot::from_override(root.to_path_buf()).unwrap()).unwrap()
}

/// 偽ツリー（委譲スコープとプロセスの居るコンテナ cgroup）と、そのスコープに置かれ `supervisor_pid` の残った記録を作る。
/// 制御ソケットは置かない（孤児）。戻り値はコンテナ cgroup のディレクトリ。
fn make_tree(cg: &Path, root: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let scope = cg.join(SCOPE.trim_start_matches('/'));
    fs::create_dir_all(&scope).unwrap();
    for (file, body) in [
        ("cgroup.procs", ""),
        ("cgroup.subtree_control", ""),
        ("cgroup.controllers", ""),
        ("cgroup.type", "domain\n"),
    ] {
        fs::write(scope.join(file), body).unwrap();
    }

    fs::create_dir(root).unwrap();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let store = open_store(root);
    let req = CreateStateRequest::new(ContainerStatus::created(id(), None), root.join("bundle"))
        .unwrap()
        .with_cgroup_scope(CgroupScope::new(SCOPE).unwrap());
    let created = store.create(&req).unwrap();
    let pid = SupervisionState::new(NonZeroU32::new(4242), None, 0);
    store
        .update(
            &UpdateStateRequest::new(created.status().clone(), created.revision())
                .with_supervision(pid),
        )
        .unwrap();

    let name = CgroupName::for_instance(&id(), created.cgroup().unwrap().instance()).unwrap();
    let container = scope.join(name.as_str());
    fs::create_dir(&container).unwrap();
    for (file, body) in [
        ("cgroup.procs", "4242\n"),
        ("cgroup.events", "populated 1\nfrozen 0\n"),
        ("cgroup.kill", ""),
    ] {
        fs::write(container.join(file), body).unwrap();
    }
    container
}

fn wait_until(mut ready: impl FnMut() -> bool, what: &str) {
    let until = Instant::now() + LIMIT;
    while !ready() {
        assert!(Instant::now() < until, "{what} within {LIMIT:?}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn sleep_until(at: Instant) {
    std::thread::sleep(at.saturating_duration_since(Instant::now()));
}

/// 期限つきで待つ（REPAIR-5。出力は小さく pipe は詰まらない）。
fn wait(mut child: std::process::Child) -> Output {
    let until = Instant::now() + LIMIT;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the inner run did not exit within {LIMIT:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

/// 内側の出力の `outcome ` からの部分（libtest が同じ行の頭に試験名を出す）。
fn result_line(out: &Output) -> Option<String> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.find("outcome ").map(|i| l[i..].to_owned()))
}

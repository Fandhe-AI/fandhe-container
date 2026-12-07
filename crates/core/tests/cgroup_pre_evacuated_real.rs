//! 委譲スコープの退避リーフ `fc-runtime` と `prepare` の実 cgroup 試験（CORE-3・REPAIR-12。#4659）。
//!
//! A. 通常経路: `detect` → `prepare` が自プロセスを `<スコープ>/fc-runtime` へ移し、スコープの `cgroup.procs` と
//!    コンテナ用子 cgroup を空にする。`remove_child` で子が消える
//! C. 退避済みの経路の拒否: 親に他者がいれば `detect_pre_evacuated` からの `prepare` は `FailedPrecondition` で、
//!    自プロセスは退避リーフのまま・子 cgroup は作られない
//! B. 退避済みの経路: `detect_pre_evacuated` → `prepare` が自プロセスを動かさずに通り、`enable_controllers` で pids を
//!    有効にできる
//! D. 試験用ルートの差し替えを実 cgroupfs の部分木へ向ける（`FANDHE_CONTAINER_TEST_CGROUP_ROOT` だけを渡した子で
//!    `<スコープ>/fc-g` を委譲スコープとして検出し、その下に子 cgroup を作る）
//!
//! B で pids を有効にするとスコープへ PID を書けなくなるため、C は B より前に置く。
//!
//! 必要環境: Linux・cgroup v2・非特権ユーザーに委譲された cgroup v2 サブツリー。`prepare` が自プロセスを動かすため
//! 1 プロセス 1 回の実行とし、`-- --ignored` 指定時のみ委譲スコープの中で直接実行する（ci.md「実機前提テスト」）:
//!
//! ```text
//! cargo test -p fandhe-container-core --test cgroup_pre_evacuated_real --no-run
//! systemd-run --user --scope -p Delegate=yes <target/debug/deps/cgroup_pre_evacuated_real-XXXX> --ignored
//! ```

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("cgroup_pre_evacuated_real: Linux only, not applicable on this OS");
}

#[cfg(target_os = "linux")]
fn main() {
    precondition::self_check();
    if std::env::args().any(|a| a == "--ignored") {
        linux::run();
    } else {
        println!(
            "cgroup_pre_evacuated_real: ignored (real-machine test; run with `-- --ignored`, see AGENTS.md)"
        );
    }
}

#[cfg(target_os = "linux")]
#[path = "support/precondition.rs"]
mod precondition;

#[cfg(target_os = "linux")]
#[path = "support/reap.rs"]
mod reap;

#[cfg(target_os = "linux")]
mod linux {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use fandhe_container_core::cgroups::{CgroupName, Controller, ControllerSet, DelegatedCgroup};
    use fandhe_container_core::traits::ContainerId;
    use fandhe_container_core::traits::ErrorCode;

    use super::{precondition, reap};

    /// `/proc/self/cgroup` の `0::` の後ろ（例 `/user.slice/x.scope/fc-runtime`）。
    fn self_cgroup() -> String {
        let text = fs::read_to_string("/proc/self/cgroup").expect("read /proc/self/cgroup");
        text.lines()
            .find_map(|l| l.strip_prefix("0::"))
            .expect("cgroup v2 entry")
            .to_owned()
    }

    /// `cgroup.procs` の PID 一覧。
    fn procs(dir: &Path) -> Vec<u32> {
        fs::read_to_string(dir.join("cgroup.procs"))
            .expect("read cgroup.procs")
            .split_whitespace()
            .map(|p| p.parse().expect("pid"))
            .collect()
    }

    fn name(id: &str) -> CgroupName {
        CgroupName::new(&ContainerId::new(id).expect("container id")).expect("cgroup name")
    }

    const ROOT_ENV: &str = "FANDHE_CONTAINER_TEST_CGROUP_ROOT";
    const CHILD_ARG: &str = "--rooted-child";

    fn real(rel: &str) -> PathBuf {
        PathBuf::from("/sys/fs/cgroup").join(rel.trim_start_matches('/'))
    }

    pub fn run() {
        if std::env::args().any(|a| a == CHILD_ARG) {
            rooted_child();
            return;
        }
        let scope_rel = scenario_a();
        scenario_c(&scope_rel);
        scenario_b(&scope_rel);
        scenario_d(&scope_rel);
    }

    /// A: 通常経路の `prepare` が自プロセスを `fc-runtime` へ移し、スコープを空にする。スコープの相対パスを返す。
    fn scenario_a() -> String {
        let d = precondition::delegated_cgroup();
        let scope_rel = d.path();
        let scope = real(&scope_rel);
        let (child, _proof) = d.prepare(&name("pre-a")).expect("normal prepare");
        assert_eq!(self_cgroup(), format!("{scope_rel}/fc-runtime"));
        assert_eq!(procs(&scope), Vec::<u32>::new());
        assert_eq!(procs(&scope.join("fc-pre-a")), Vec::<u32>::new());
        assert_eq!(procs(&scope.join("fc-runtime")), vec![std::process::id()]);
        d.remove_child(&child).expect("remove fc-pre-a");
        assert!(!scope.join("fc-pre-a").exists());
        println!("cgroup_pre_evacuated_real: ok normal prepare moved self into fc-runtime");
        scope_rel
    }

    /// C: 親に他者がいれば退避済みの経路でも拒否し、自プロセスも子 cgroup も動かさない。
    fn scenario_c(scope_rel: &str) {
        let scope = real(scope_rel);
        let mut other = Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("spawn sleep");
        fs::write(scope.join("cgroup.procs"), other.id().to_string()).expect("move sleep to scope");
        let d = DelegatedCgroup::detect_pre_evacuated().expect("detect_pre_evacuated");
        let err = d.prepare(&name("pre-c")).expect_err("prepare must refuse");
        if let Err(e) = reap::reap(&mut other, reap::reap_within()) {
            panic!("scenario C: {e}");
        }
        assert_eq!(err.code, ErrorCode::FailedPrecondition, "{err:?}");
        assert_eq!(self_cgroup(), format!("{scope_rel}/fc-runtime"));
        assert!(!scope.join("fc-pre-c").exists());
        println!("cgroup_pre_evacuated_real: ok pre-evacuated prepare refused a non-empty scope");
    }

    /// B: 退避済みの経路の `prepare` が自プロセスを動かさずに通り、pids を有効にできる。
    fn scenario_b(scope_rel: &str) {
        let scope = real(scope_rel);
        let d = DelegatedCgroup::detect_pre_evacuated().expect("detect_pre_evacuated");
        assert_eq!(d.path(), scope_rel);
        if !d.controllers().contains(Controller::Pids) {
            precondition::failed(precondition::Kind::DelegatedCgroup, "pids controller");
        }
        let (child, proof) = d.prepare(&name("pre-b")).expect("pre-evacuated prepare");
        assert_eq!(self_cgroup(), format!("{scope_rel}/fc-runtime"));
        assert_eq!(procs(&scope), Vec::<u32>::new());
        let want = ControllerSet::of(&[Controller::Pids]);
        let enabled = d.enable_controllers(&proof, &want).expect("enable pids");
        assert!(enabled.contains(Controller::Pids));
        d.remove_child(&child).expect("remove fc-pre-b");
        assert!(!scope.join("fc-pre-b").exists());
        println!("cgroup_pre_evacuated_real: ok pre-evacuated prepare kept self and enabled pids");
    }

    /// D: 試験用ルートを実 cgroupfs の部分木（スコープ）へ向けた子が `/fc-g` を委譲スコープとして扱う。
    fn scenario_d(scope_rel: &str) {
        let g = real(scope_rel).join("fc-g");
        fs::create_dir_all(g.join("fc-runtime")).expect("mkdir fc-g/fc-runtime");
        let exe = std::env::current_exe().expect("current_exe");
        // 期限切れでは run_within が子を kill・回収してから返すため、後始末の rmdir は通る。
        let status = reap::run_within(
            Command::new(exe)
                .args(["--ignored", CHILD_ARG])
                .env(ROOT_ENV, real(scope_rel)),
            reap::reap_within(),
        );
        fs::remove_dir(g.join("fc-runtime")).expect("rmdir fc-g/fc-runtime");
        fs::remove_dir(&g).expect("rmdir fc-g");
        let status = status.unwrap_or_else(|e| panic!("scenario D: rooted child: {e}"));
        assert_eq!(status.code(), Some(0), "rooted child failed");
        println!("cgroup_pre_evacuated_real: ok test root pointed at a real delegated subtree");
    }

    /// D の子: `<スコープ>/fc-g/fc-runtime` へ移り、試験用ルートから見た `/fc-g` で `prepare` を通す。
    fn rooted_child() {
        let root = PathBuf::from(std::env::var_os(ROOT_ENV).expect("test root"));
        let g = root.join("fc-g");
        fs::write(
            g.join("fc-runtime/cgroup.procs"),
            std::process::id().to_string(),
        )
        .expect("move self into fc-g/fc-runtime");
        let d = DelegatedCgroup::detect_pre_evacuated().expect("detect under test root");
        assert_eq!(d.path(), "/fc-g");
        let (child, _proof) = d.prepare(&name("pre-d")).expect("prepare under test root");
        assert_eq!(procs(&g.join("fc-pre-d")), Vec::<u32>::new());
        d.remove_child(&child).expect("remove fc-pre-d");
        assert!(!g.join("fc-pre-d").exists());
    }
}

//! 委譲スコープの退避リーフ `fc-runtime` と `prepare` の実 cgroup 試験（CORE-3・REPAIR-12。#4659）。
//!
//! A. 通常経路: `detect` → `prepare` が自プロセスを `<スコープ>/fc-runtime` へ移し、スコープの `cgroup.procs` と
//!    コンテナ用子 cgroup を空にする。`remove_child` で子が消える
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
mod linux {
    use std::fs;
    use std::path::{Path, PathBuf};

    use fandhe_container_core::cgroups::CgroupName;
    use fandhe_container_core::traits::ContainerId;

    use super::precondition;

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

    pub fn run() {
        scenario_a();
    }

    /// A: 通常経路の `prepare` が自プロセスを `fc-runtime` へ移し、スコープを空にする。スコープの相対パスを返す。
    fn scenario_a() -> String {
        let d = precondition::delegated_cgroup();
        let scope_rel = d.path();
        let scope = PathBuf::from("/sys/fs/cgroup").join(scope_rel.trim_start_matches('/'));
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
}

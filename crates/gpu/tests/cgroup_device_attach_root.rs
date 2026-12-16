//! CDI `deviceNodes` の許可リストを cgroup に付け、許可リスト外のデバイスが拒否されることの実機試験（GPU-4・TASK-129.3）。
//!
//! root・委譲された cgroup v2・`bpf(2)` の cgroup-device 対応カーネルが要るため `#[ignore]` で既定の集合から分離する。
//! 自プロセスを cgroup 間で移すため 1 ファイル 1 試験。`TMPDIR` は nodev でないマウントにする。実行:
//!
//! ```text
//! cargo test -p fandhe-container-gpu --test cgroup_device_attach_root --no-run
//! sudo systemd-run --scope -p Delegate=yes <target/debug/deps/cgroup_device_attach_root-XXXX> --ignored
//! ```
//!
//! 使うのは c 1:11（`/dev/kmsg`）と c 10:200（`/dev/net/tun`）で、読み取りで開くだけ（副作用なし）。cgroup の外での
//! open の結果を対照にし、cgroup の中では許したノードが同じ結果、許していないノードが `EPERM` になることを照合する。
//! 後半は件数の上限ちょうどの規則を verifier が受理することを確かめる。
#![cfg(target_os = "linux")]

#[path = "../../core/tests/support/precondition.rs"]
mod precondition;

use fandhe_container_core::cgroups::{
    CgroupName, DeviceAccess, DevicePolicyMode, DevicePolicyOutcome, DeviceRule, DeviceType,
};
use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::traits::ContainerId;
use fandhe_container_gpu::cdi_apply::{create_device_nodes, resolve_device_nodes};
use fandhe_container_gpu::cdi_spec::DeviceNode;
use fandhe_container_gpu::cgroup_device::{device_allow_list, to_core_device_rules};
use std::os::fd::AsFd as _;
use std::path::Path;

const EPERM: i32 = 1;

/// REPAIR-12: 前提欠如の分類の自己照合（自プロセスを移さない純粋計算）。
#[test]
fn repair12_precondition_self_check() {
    precondition::self_check();
}

fn node(path: &str, major: i64, minor: i64, permissions: Option<&str>) -> DeviceNode {
    DeviceNode {
        path: path.to_owned(),
        host_path: None,
        r#type: Some("c".to_owned()),
        major: Some(major),
        minor: Some(minor),
        file_mode: None,
        permissions: permissions.map(str::to_owned),
        uid: None,
        gid: None,
    }
}

fn open_errno(path: &Path) -> Option<i32> {
    std::fs::File::open(path)
        .err()
        .map(|e| e.raw_os_error().unwrap_or(-1))
}

fn write_pid(procs: &Path) {
    std::fs::write(procs, std::process::id().to_string()).expect("write cgroup.procs");
}

/// GPU-4: CDI で許したノード（c 1:11）は cgroup の外と同じ結果で開け、`permissions: none` で許していない
/// ノード（c 10:200）は `EPERM`、OCI 既定の `/dev/null` は開ける。
#[test]
#[ignore = "requires root with CAP_BPF+CAP_NET_ADMIN (or CAP_SYS_ADMIN), cgroup v2 and bpf(2) cgroup-device support (sudo systemd-run --scope -p Delegate=yes)"]
fn gpu4_task129_attached_allow_list_denies_unlisted_device() {
    let dir = std::env::temp_dir().join(format!("fc-gpu-cgdev-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("create private temp dir");
    let resolved = resolve_device_nodes(&[
        node("/dev/fc-kmsg", 1, 11, None),
        node("/dev/fc-tun", 10, 200, Some("none")),
    ])
    .unwrap();
    create_device_nodes(std::fs::File::open(&dir).unwrap().as_fd(), &resolved).unwrap();
    let (allowed, unlisted) = (dir.join("fc-kmsg"), dir.join("fc-tun"));
    let baseline = (open_errno(&allowed), open_errno(&unlisted));
    assert!(
        baseline.0 != Some(EPERM) && baseline.1 != Some(EPERM),
        "outside the test cgroup both nodes must not be EPERM (TMPDIR must not be nodev; no ancestor device filter): {baseline:?}"
    );

    let rules = to_core_device_rules(&device_allow_list(&resolved)).unwrap();
    assert_eq!(rules.len(), 1);

    let delegated = precondition::delegated_cgroup();
    let id = ContainerId::new(format!("gpucg{}", std::process::id())).unwrap();
    let name = CgroupName::new(&id).unwrap();
    let (child, _proof) = delegated.prepare(&name).expect("prepare");
    let outcome = child
        .apply_device_policy_with_extra_rules(&OpRecorder::new(), DevicePolicyMode::Rootful, &rules)
        .expect("rootful apply with GPU rules");
    assert!(
        matches!(outcome, DevicePolicyOutcome::Applied(_)),
        "{outcome:?}"
    );

    let base = Path::new("/sys/fs/cgroup").join(delegated.path().trim_start_matches('/'));
    write_pid(&base.join(name.as_str()).join("cgroup.procs"));
    let got = (
        open_errno(&allowed),
        open_errno(&unlisted),
        open_errno(Path::new("/dev/null")),
    );
    write_pid(&base.join("fc-runtime").join("cgroup.procs"));
    delegated.remove_child(&child).expect("remove child cgroup");
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(got, (baseline.0, Some(EPERM), None));

    // 件数の上限（673 件）ちょうどで、major がすべて違う最悪の形でも verifier が受理する。
    let max: Vec<_> = (1..=673)
        .map(|major| DeviceRule::exact(DeviceType::Char, major, 0, DeviceAccess::RWM).unwrap())
        .collect();
    let id = ContainerId::new(format!("gpucgmax{}", std::process::id())).unwrap();
    // 自プロセスは前半の prepare で退避リーフ（fc-runtime）にいる。
    let delegated = fandhe_container_core::cgroups::DelegatedCgroup::detect_pre_evacuated()
        .expect("detect pre-evacuated scope");
    let (child, _proof) = delegated
        .prepare(&CgroupName::new(&id).unwrap())
        .expect("prepare");
    let r = child.apply_device_policy_with_extra_rules(
        &OpRecorder::new(),
        DevicePolicyMode::Rootful,
        &max,
    );
    delegated.remove_child(&child).expect("remove child cgroup");
    assert!(matches!(r, Ok(DevicePolicyOutcome::Applied(_))), "{r:?}");
}

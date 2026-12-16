//! CDI `deviceNodes` から GPU 用の Landlock 規則までを公開 API で通す結合試験（GPU-3・TASK-128.1・MS-10）。
//!
//! ノードは type・major・minor・fileMode をすべて指定する（完全指定）。ホストの `lstat` の結果を使わないので、
//! ホストの `/dev` の状態に依らない。

use fandhe_container_gpu::cdi_apply::resolve_device_nodes;
use fandhe_container_gpu::cdi_spec::DeviceNode;
#[cfg(unix)]
use fandhe_container_gpu::landlock_seccomp::{DeviceAccess, landlock_rules_for_device_nodes};

fn node(path: &str, ty: &str, major: i64, minor: i64) -> DeviceNode {
    DeviceNode {
        path: path.to_owned(),
        host_path: None,
        r#type: Some(ty.to_owned()),
        major: Some(major),
        minor: Some(minor),
        file_mode: Some(0o660),
        permissions: None,
        uid: None,
        gid: None,
    }
}

fn nodes() -> Vec<DeviceNode> {
    vec![
        node("/dev/fandhe-gpu3-it/nvidia0", "c", 195, 0),
        node("/dev/fandhe-gpu3-it/nvidia-uvm", "c", 510, 0),
        node("/dev/fandhe-gpu3-it/dri/card0", "c", 226, 0),
        node("/dev/fandhe-gpu3-it/blk", "b", 8, 16),
        node("/dev/fandhe-gpu3-it/unbuf", "u", 240, 1),
        node("/dev/fandhe-gpu3-it/fifo", "p", 0, 0),
    ]
}

/// GPU-3: パス・権利は deviceNodes の順に一致し、handled には常に `IOCTL_DEV` が入る。
#[cfg(unix)]
#[test]
fn gpu3_rules_from_public_api() {
    let resolved = resolve_device_nodes(&nodes()).unwrap();
    let r = landlock_rules_for_device_nodes(&resolved);
    let rw = DeviceAccess::READ_FILE.union(DeviceAccess::WRITE_FILE);
    let rwi = rw.union(DeviceAccess::IOCTL_DEV);
    let got: Vec<_> = r
        .rules()
        .iter()
        .map(|d| (d.path.as_str(), d.allowed))
        .collect();
    assert_eq!(
        got,
        [
            ("/dev/fandhe-gpu3-it/nvidia0", rwi),
            ("/dev/fandhe-gpu3-it/nvidia-uvm", rwi),
            ("/dev/fandhe-gpu3-it/dri/card0", rwi),
            ("/dev/fandhe-gpu3-it/blk", rwi),
            ("/dev/fandhe-gpu3-it/unbuf", rwi),
            ("/dev/fandhe-gpu3-it/fifo", rw),
        ]
    );
    assert_eq!(r.handled_access_fs(), rwi);
    assert!(r.handled_access_fs().contains(DeviceAccess::IOCTL_DEV));
    assert!(!rw.contains(DeviceAccess::IOCTL_DEV));

    // 空の deviceNodes でも handled は変わらない（受け入れ条件）。
    let empty = landlock_rules_for_device_nodes(&[]);
    assert!(empty.rules().is_empty());
    assert_eq!(empty.handled_access_fs(), rwi);
}

/// GPU-3: 非 unix では解決自体が `Unimplemented` で、規則は作られない。
#[cfg(not(unix))]
#[test]
fn gpu3_resolve_is_unimplemented_on_non_unix() {
    use fandhe_container_gpu::cdi_apply::CdiApplyErrorCode;
    let e = resolve_device_nodes(&nodes()).unwrap_err();
    assert_eq!(e.code(), CdiApplyErrorCode::Unimplemented);
}

//! CDI `deviceNodes` から cgroup device の許可リストまでを公開 API で通す結合試験（GPU-4・TASK-129.1）。
//!
//! ノードは type・major・minor・fileMode をすべて指定する（完全指定）。ホストの `lstat` の結果を使わないので、
//! ホストの `/dev` の状態に依らない。

use fandhe_container_gpu::cdi_apply::{CdiApplyErrorCode, resolve_device_nodes};
use fandhe_container_gpu::cdi_spec::DeviceNode;
#[cfg(unix)]
use fandhe_container_gpu::cgroup_device::{
    CgroupDeviceAccess, CgroupDeviceType, device_allow_list,
};

fn node(path: &str, ty: &str, major: i64, minor: i64, perm: Option<&str>) -> DeviceNode {
    DeviceNode {
        path: path.to_owned(),
        host_path: None,
        r#type: Some(ty.to_owned()),
        major: Some(major),
        minor: Some(minor),
        file_mode: Some(0o660),
        permissions: perm.map(str::to_owned),
        uid: None,
        gid: None,
    }
}

fn nodes() -> Vec<DeviceNode> {
    vec![
        node("/dev/fandhe-gpu4-it/nvidia0", "c", 195, 0, None),
        node("/dev/fandhe-gpu4-it/nvidiactl", "c", 195, 255, Some("")),
        node("/dev/fandhe-gpu4-it/uvm", "c", 510, 1, Some("rw")),
        node("/dev/fandhe-gpu4-it/blk", "b", 8, 16, Some("mr")),
        node("/dev/fandhe-gpu4-it/unbuf", "u", 240, 1, None),
        node("/dev/fandhe-gpu4-it/fifo", "p", 0, 0, None),
        node("/dev/fandhe-gpu4-it/none", "c", 241, 2, Some("none")),
    ]
}

/// GPU-4: 種別・major・minor・権限が deviceNodes と一致し、`u`・`p`・`none` は規則にならない。
#[cfg(unix)]
#[test]
fn gpu4_allow_list_from_public_api() {
    let resolved = resolve_device_nodes(&nodes()).unwrap();
    let got: Vec<_> = device_allow_list(&resolved)
        .iter()
        .map(|r| (r.ty(), r.major(), r.minor(), r.access().bits()))
        .collect();
    use CgroupDeviceType::{Block, Char};
    assert_eq!(
        got,
        [
            (Char, 195, 0, 7),
            (Char, 195, 255, 7),
            (Char, 510, 1, 6),
            (Block, 8, 16, 3),
        ]
    );
    // 除外の理由を区別する: u・p は規則の対象外（None）、none は権限なし（空）。
    let access: Vec<_> = resolved.iter().map(|n| n.cgroup_access()).collect();
    assert_eq!(access[4..], [None, None, Some(CgroupDeviceAccess::NONE)]);
}

/// GPU-4・SEC-1: 解析を通らない不正な permissions は公開の解決関数が拒否する。
#[cfg(unix)]
#[test]
fn gpu4_invalid_permissions_rejected_by_public_api() {
    let bad = [node("/dev/fandhe-gpu4-it/x", "c", 1, 3, Some("rwx"))];
    let e = resolve_device_nodes(&bad).unwrap_err();
    assert_eq!(e.code(), CdiApplyErrorCode::InvalidArgument);
}

/// GPU-4: 非 unix では解決自体が `Unimplemented` で、許可リストは作られない。
#[cfg(not(unix))]
#[test]
fn gpu4_resolve_is_unimplemented_on_non_unix() {
    let e = resolve_device_nodes(&nodes()).unwrap_err();
    assert_eq!(e.code(), CdiApplyErrorCode::Unimplemented);
}

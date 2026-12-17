//! rootless の CDI デバイスノードの要求の検証と、ホストのノードとの照合の結合試験（CORE-6・SEC-5・GPU-2）。
//!
//! 入口は `exec-test-support` の `exec::check_cdi_device_node_for_test`。ホストの `/dev/null`・`/dev/stdin` の実値で照合する。
#![cfg(target_os = "linux")]

use fandhe_container_core::exec::{
    CdiDeviceNodeError as E, CdiDeviceNodeSpec, CdiNodeKind,
    check_cdi_device_node_for_test as check,
};
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt as _;

const DEV_MNT: u64 = 7;

fn null_spec() -> CdiDeviceNodeSpec<'static> {
    CdiDeviceNodeSpec {
        path: "/dev/null",
        host_path: "/dev/null",
        kind: CdiNodeKind::Char,
        major: 1,
        minor: 3,
        file_mode: None,
        uid: None,
        gid: None,
        permissions: None,
    }
}

fn lstat(path: &str) -> Metadata {
    std::fs::symlink_metadata(path).unwrap_or_else(|e| panic!("lstat {path}: {e}"))
}

/// CORE-6・SEC-5・GPU-2（Q2・Q4・Q6）: 文字デバイスで `rw` を含む要求だけを受け、パスは字句検証を通した値を返す。
#[test]
fn core6_sec5_gpu2_request_is_accepted_or_rejected() {
    let null = lstat("/dev/null");
    assert_eq!(
        check(&null_spec(), &null, DEV_MNT, DEV_MNT),
        Ok("/dev/null".to_owned())
    );

    let mut s = null_spec();
    s.path = "/dev/nvidia0";
    s.permissions = Some("rwm");
    assert_eq!(
        check(&s, &null, DEV_MNT, DEV_MNT),
        Ok("/dev/nvidia0".to_owned())
    );

    type Edit = fn(&mut CdiDeviceNodeSpec<'static>);
    let cases: [(Edit, E); 5] = [
        (|s| s.kind = CdiNodeKind::Block, E::NotCharKind),
        (|s| s.kind = CdiNodeKind::Fifo, E::NotCharKind),
        (|s| s.permissions = Some("r"), E::PermissionsNotReadWrite),
        (
            |s| s.path = "/dev/../etc/passwd",
            E::InvalidPath { host: false },
        ),
        (
            |s| s.host_path = "/proc/self/mem",
            E::InvalidPath { host: true },
        ),
    ];
    for (edit, want) in cases {
        let mut s = null_spec();
        edit(&mut s);
        assert_eq!(check(&s, &null, DEV_MNT, DEV_MNT), Err(want), "{s:?}");
    }
}

/// CORE-6・SEC-5（Q3・Q5）: ホストのノードの実値が要求と食い違えば、実値つきで拒否する。
#[test]
fn core6_sec5_host_node_mismatch_is_rejected_with_actual_values() {
    let null = lstat("/dev/null");
    assert_eq!(null.rdev(), 0x103);

    let mut s = null_spec();
    s.minor = 5;
    assert_eq!(
        check(&s, &null, DEV_MNT, DEV_MNT),
        Err(E::UnexpectedRdev {
            actual: 0x103,
            expected: 0x105
        })
    );

    let mut s = null_spec();
    s.file_mode = Some(0o600);
    assert_eq!(
        check(&s, &null, DEV_MNT, DEV_MNT),
        Err(E::ModeMismatch {
            actual: 0o666,
            expected: 0o600
        })
    );

    let other_uid = null.uid().wrapping_add(1);
    let mut s = null_spec();
    s.uid = Some(other_uid);
    assert_eq!(
        check(&s, &null, DEV_MNT, DEV_MNT),
        Err(E::UidMismatch {
            actual: null.uid(),
            expected: other_uid
        })
    );

    let other_gid = null.gid().wrapping_add(1);
    let mut s = null_spec();
    s.gid = Some(other_gid);
    assert_eq!(
        check(&s, &null, DEV_MNT, DEV_MNT),
        Err(E::GidMismatch {
            actual: null.gid(),
            expected: other_gid
        })
    );

    assert_eq!(
        check(&null_spec(), &null, DEV_MNT + 1, DEV_MNT),
        Err(E::MountMismatch {
            actual: DEV_MNT + 1,
            expected: DEV_MNT
        })
    );

    // symlink は辿らず、リンク自体の種別で拒否する。
    let stdin = lstat("/dev/stdin");
    assert_eq!(stdin.mode() & 0o170_000, 0o120_000);
    assert_eq!(
        check(&null_spec(), &stdin, DEV_MNT, DEV_MNT),
        Err(E::NotCharDevice { mode: stdin.mode() })
    );
}

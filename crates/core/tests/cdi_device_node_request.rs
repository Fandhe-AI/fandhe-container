//! rootless の CDI デバイスノードの要求の検証と、ホストのノードとの照合の結合試験（CORE-6・SEC-5・GPU-2）。
//!
//! 入口は `exec-test-support` の `exec::check_cdi_device_node_for_test`（照合の判定）と
//! `exec::open_cdi_host_node_for_test`（ホストの `/dev` の fd 起点の探索・照合・複製）。実ノードの実値で照合する。
//! 要求の一覧の検証（既定の名前・入れ子・下位ディレクトリ）は `exec::check_cdi_device_node_requests_for_test`。
#![cfg(target_os = "linux")]

use fandhe_container_core::exec::{
    CdiDeviceNodeError as E, CdiDeviceNodeSpec, CdiNodeKind, DevptsGidSource, IsolationViolation,
    ViolationKind, ViolationReason, check_cdi_device_node_for_test as check,
    check_cdi_device_node_requests_for_test as check_requests, open_cdi_host_node_for_test as open,
};
use fandhe_container_core::rootless::single_id_mapping;
use fandhe_container_core::traits::ErrorCode;
use std::fs::{File, Metadata};
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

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

fn mnt_id(f: &File) -> u64 {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", f.as_raw_fd()))
        .expect("read fdinfo");
    let line = info.lines().find_map(|l| l.strip_prefix("mnt_id:"));
    line.expect("mnt_id in fdinfo")
        .trim()
        .parse()
        .expect("mnt_id")
}

fn has_cap_sys_admin() -> bool {
    let status = std::fs::read_to_string("/proc/self/status").expect("read status");
    let eff = status.lines().find_map(|l| l.strip_prefix("CapEff:"));
    let eff = u64::from_str_radix(eff.expect("CapEff").trim(), 16).expect("CapEff hex");
    eff & (1 << 21) != 0
}

/// 違反の理由・種別・ビヘイビア ID・対象（検証済みのコンテナ内のパス）を照合する（SEC-4・Q6）。
fn assert_unexpected(v: Option<Box<IsolationViolation>>, path: &str) {
    let v = v.expect("violation for a host node mismatch");
    assert_eq!(v.reason, ViolationReason::CdiDeviceNodeUnexpected);
    assert_eq!(v.reason.as_str(), "cdi_device_node_unexpected");
    assert_eq!(v.kind, ViolationKind::MountTarget);
    assert_eq!(v.behavior_id, "SEC-5");
    assert_eq!(v.subject.as_ref().map(|s| s.as_str()), Some(path));
}

/// CORE-6・SEC-5（Q3・Q5）: ホストの `/dev` の fd 起点で `/dev/null` を辿って照合し、複製は
/// root なら `1:3` の文字デバイス、root 以外は `EPERM` になる。`fileMode` 違いは複製の前に拒否する。
#[test]
fn core6_sec5_host_null_is_verified_and_cloned_from_dev_fd() {
    let dev = File::open("/dev").expect("open /dev");

    let mut s = null_spec();
    s.file_mode = Some(0o600);
    let (e, v) = open(&s, dev.as_fd()).expect_err("fileMode 0o600 must be rejected");
    assert_eq!(
        e,
        E::ModeMismatch {
            actual: 0o666,
            expected: 0o600
        }
    );
    assert_unexpected(v, "/dev/null");

    s.file_mode = Some(0o666);
    let clone = open(&s, dev.as_fd()).expect("verify /dev/null");
    match (has_cap_sys_admin(), clone) {
        (true, Ok(fd)) => {
            let m = File::from(fd).metadata().expect("fstat clone");
            assert!(m.file_type().is_char_device(), "clone is not a char device");
            assert_eq!(m.rdev(), 0x103);
        }
        (false, Err(err)) => assert_eq!(err.raw_os_error(), Some(1)), // EPERM
        (root, other) => panic!("CAP_SYS_ADMIN={root}: unexpected clone result: {other:?}"),
    }
}

/// CORE-6・SEC-5・SEC-4（Q3・Q6）: `rdev`・種別（末尾の symlink）・マウント（devpts）の違いを
/// 実値つきで拒否し、`cdi_device_node_unexpected` の違反を添える。
#[test]
fn core6_sec5_host_walk_rejects_rdev_kind_and_mount_with_violation() {
    let dev = File::open("/dev").expect("open /dev");

    let mut s = null_spec();
    s.minor = 5;
    let (e, v) = open(&s, dev.as_fd()).expect_err("minor 5 must be rejected");
    assert_eq!(
        e,
        E::UnexpectedRdev {
            actual: 0x103,
            expected: 0x105
        }
    );
    assert_unexpected(v, "/dev/null");

    let mut s = null_spec();
    s.host_path = "/dev/stdin";
    let (e, v) = open(&s, dev.as_fd()).expect_err("symlink must be rejected");
    assert_eq!(
        e,
        E::NotCharDevice {
            mode: lstat("/dev/stdin").mode()
        }
    );
    assert_eq!(lstat("/dev/stdin").mode() & 0o170_000, 0o120_000);
    assert_unexpected(v, "/dev/null");

    let pts = File::open("/dev/pts").expect("open /dev/pts");
    let (pts_mnt, dev_mnt) = (mnt_id(&pts), mnt_id(&dev));
    assert_ne!(pts_mnt, dev_mnt, "/dev/pts must be a separate mount");
    let mut s = null_spec();
    (s.path, s.host_path, s.major, s.minor) = ("/dev/ptmx", "/dev/pts/ptmx", 5, 2);
    let (e, v) = open(&s, dev.as_fd()).expect_err("devpts node must be rejected");
    assert_eq!(
        e,
        E::MountMismatch {
            actual: pts_mnt,
            expected: dev_mnt
        }
    );
    assert_unexpected(v, "/dev/ptmx");

    // 要求の誤り・システムエラー（不在）は違反にしない。
    let mut s = null_spec();
    s.kind = CdiNodeKind::Block;
    assert_eq!(
        open(&s, dev.as_fd()).map(|_| ()),
        Err((E::NotCharKind, None))
    );
    let mut s = null_spec();
    s.host_path = "/dev/no-such-node";
    let (e, v) = open(&s, dev.as_fd()).expect_err("missing node must be rejected");
    assert_eq!(format!("{e:?}"), "Sys(Os(2))"); // ENOENT
    assert_eq!(v, None);
}

/// GPU-2・SEC-1: 要求の一覧は、`/dev` の下位ディレクトリの宛先を受け、先頭の要素が既定の名前（`/dev/pts/x`・
/// `/dev/shm/x`・`/dev/fd/x`・`/dev/null/x`）か bind の許可リストの宛先（`/dev/termination-log`）のものと、ノード同士の
/// 入れ子を `InvalidArgument` で拒否する。
#[test]
fn gpu2_sec1_request_list_accepts_subdirs_and_rejects_reserved_and_nested() {
    let map = single_id_mapping(1000).expect("single id mapping");
    let rootless = DevptsGidSource::Rootless(&map);
    let at = |path| CdiDeviceNodeSpec {
        path,
        ..null_spec()
    };
    // 前方一致でも `/` の境界で分かれていなければ入れ子ではない（`nvidia1` と `nvidia10`、`dri/card1` と `dri/card10`）。
    let accepted = [
        "/dev/nvidia1",
        "/dev/nvidia10",
        "/dev/ttyS0",
        "/dev/dri/card1",
        "/dev/dri/card10",
        "/dev/dri/renderD128",
    ];
    let specs: Vec<_> = accepted.iter().map(|p| at(p)).collect();
    assert_eq!(
        check_requests(rootless, &specs).expect("accepted"),
        accepted
    );
    for path in [
        "/dev/pts/x",
        "/dev/shm/x",
        "/dev/fd/x",
        "/dev/null/x",
        "/dev/termination-log",
    ] {
        let err = check_requests(rootless, &[at(path)]).expect_err(path);
        assert_eq!(
            (err.code, err.message.as_str()),
            (
                ErrorCode::InvalidArgument,
                format!("the CDI device node {path} collides with a default /dev entry").as_str()
            )
        );
        assert!(err.violation.is_none(), "{path}");
    }
    let err =
        check_requests(rootless, &[at("/dev/dri"), at("/dev/dri/card0")]).expect_err("nested");
    assert_eq!(
        (err.code, err.message.as_str()),
        (
            ErrorCode::InvalidArgument,
            "the CDI device node /dev/dri/card0 is nested with another CDI device node"
        )
    );
    let err =
        check_requests(DevptsGidSource::Rootful, &[at("/dev/dri/card0")]).expect_err("rootful");
    assert_eq!(err.code, ErrorCode::FailedPrecondition);
}

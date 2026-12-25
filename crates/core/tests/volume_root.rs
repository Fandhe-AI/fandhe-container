//! named volume の管理ルートの結合試験（CRI-7・SEC-4・SEC-5・REPAIR-4・REPAIR-12・#4950）。
//!
//! 公開 API の `VolumeRoot` だけを使い、作られるパス・権限、断るときに何も残らないこと、記録の件数を照合する。
//! 祖先が第三者に作られる競合は単体試験（`src/volume_store/tests.rs`）で見る。
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::Duration;

use fandhe_container_core::observability::{OpName, OpRecorder};
use fandhe_container_core::volume_store::{VOLUME_OP_NAMES, VolumeRoot};

#[path = "support/scratch_root.rs"]
mod scratch_root;

fn mode(path: &Path) -> u32 {
    let meta = fs::symlink_metadata(path).expect("stat");
    assert!(meta.is_dir(), "{}", path.display());
    meta.permissions().mode() & 0o7777
}

/// 足りない親ごと 0700 で作って正規パスを返し、信頼できない祖先の下には何も作らない。どちらも 1 件ずつ記録する。
#[test]
fn cri7_sec4_4950_prepare_creates_a_private_root_or_leaves_nothing() {
    let guard = scratch_root::ScratchDir::new("fandhe-vol-root", Duration::from_secs(10));
    let base = fs::canonicalize(guard.path()).expect("canonicalize");
    let recorder = OpRecorder::new();

    let root = base.join("share/fandhe-container/volumes");
    for _ in 0..2 {
        let prepared = VolumeRoot::from_path(&root)
            .expect("root")
            .prepare(&recorder)
            .expect("prepare");
        assert_eq!(prepared, root);
    }
    for dir in [
        "share",
        "share/fandhe-container",
        "share/fandhe-container/volumes",
    ] {
        assert_eq!(mode(&base.join(dir)), 0o700, "{dir}");
    }

    let shared = base.join("shared");
    fs::create_dir(&shared).expect("mkdir");
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o775)).expect("chmod");
    let denied = VolumeRoot::from_path(&shared.join("fandhe-container/volumes"))
        .expect("root")
        .prepare(&recorder)
        .unwrap_err();
    assert_eq!(
        (denied.code().as_str(), denied.message()),
        (
            "PERMISSION_DENIED",
            "ancestor of the volume root must not be writable by group or others"
        )
    );
    assert_eq!(fs::read_dir(&shared).expect("read_dir").count(), 0);

    assert_eq!(VOLUME_OP_NAMES, ["volume_root_prepare"]);
    let stats = recorder
        .snapshot_op(&OpName::new("volume_root_prepare").expect("name"))
        .expect("recorded");
    assert_eq!((stats.success(), stats.failure()), (2, 1));
    assert!(stats.latency().is_some());
}

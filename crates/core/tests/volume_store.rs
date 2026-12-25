//! `FileVolumeStore` の結合試験（CRI-7・PLUG-1・SEC-5・REPAIR-4・REPAIR-12・#4950）。
//!
//! 公開 API だけを使い、作成・照会の結果、できる実体の種別・権限・所有者、エラー、記録の件数を照合する。
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use fandhe_container_core::observability::{OpName, OpRecorder};
use fandhe_container_core::traits::{
    TraitError, VolumeCreateRequest, VolumeInspectRequest, VolumeName, VolumeProvider,
};
use fandhe_container_core::volume_store::{FileVolumeStore, VOLUME_OP_NAMES, VolumeRoot};

#[path = "support/scratch_root.rs"]
mod scratch_root;

/// 権限ビットと所有者。
fn stat(path: &Path) -> (u32, u32) {
    let meta = fs::symlink_metadata(path).expect("stat");
    assert!(meta.is_dir(), "{}", path.display());
    (meta.permissions().mode() & 0o7777, meta.uid())
}

#[track_caller]
fn assert_err<T: std::fmt::Debug>(r: Result<T, TraitError>, code: &str, message: &str) {
    let e = r.unwrap_err();
    assert_eq!((e.code().as_str(), e.message()), (code, message));
}

/// 作ったボリュームは別に開いたストアからも見え、実体は実行した利用者の所有になる。二重の作成と無い名前は断る。
#[test]
fn cri7_sec5_4950_created_volume_is_visible_to_another_store() {
    let guard = scratch_root::ScratchDir::new("fandhe-vol-store", Duration::from_secs(10));
    let base = fs::canonicalize(guard.path()).expect("canonicalize");
    let owner = fs::metadata(&base).expect("stat").uid();
    let root = VolumeRoot::from_path(&base.join("volumes")).expect("root");
    let recorder = Arc::new(OpRecorder::new());
    let open = || FileVolumeStore::open(&root, Arc::clone(&recorder)).expect("open");
    let name = |v: &str| VolumeName::new(v).expect("name");

    let created = open()
        .create(&VolumeCreateRequest::new(name("db")))
        .expect("create");
    assert_eq!(created.name(), &name("db"));

    let other = open();
    let seen = other
        .inspect(&VolumeInspectRequest::new(name("db")))
        .expect("inspect");
    assert_eq!(seen, created);
    let data = other.data_path(&name("db")).expect("data path");
    assert_eq!(data, base.join("volumes/db/_data"));
    assert_eq!(stat(&data), (0o755, owner));
    assert_eq!(stat(&base.join("volumes/db")), (0o700, owner));

    assert_err(
        other.create(&VolumeCreateRequest::new(name("db"))),
        "ALREADY_EXISTS",
        "volume already exists",
    );
    assert_err(
        other.inspect(&VolumeInspectRequest::new(name("none"))),
        "NOT_FOUND",
        "volume not found",
    );

    let counts: Vec<_> = VOLUME_OP_NAMES
        .iter()
        .map(|op| {
            let stats = recorder
                .snapshot_op(&OpName::new(*op).expect("op name"))
                .expect("recorded");
            (*op, stats.success(), stats.failure())
        })
        .collect();
    assert_eq!(
        counts,
        [
            ("volume_root_prepare", 2, 0),
            ("volume_create", 1, 1),
            ("volume_inspect", 1, 1)
        ]
    );
}

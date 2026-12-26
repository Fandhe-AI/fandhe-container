//! `FileVolumeStore` の結合試験（CRI-7・PLUG-1・SEC-5・REPAIR-4・REPAIR-12・#4950）。
//!
//! 公開 API だけを使い、作成・照会の結果、できる実体の種別・権限・所有者、エラー、記録の件数を照合する。
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use fandhe_container_core::observability::{OpName, OpRecorder};
use fandhe_container_core::state_store::{FileStateStore, StateRoot};
use fandhe_container_core::traits::{
    AccessMode, ContainerId, GuestPath, TraitError, VolumeAttachRequest, VolumeCreateRequest,
    VolumeDetachRequest, VolumeInspectRequest, VolumeName, VolumeProvider, VolumeRemoveRequest,
    VolumeSource,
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

/// REPAIR-4: 中身を消し損ねた remove は同じ木を再試行せず、残骸の片付けは次の remove の 1 件だけ記録する（CRI-7・#5927）。
#[test]
fn cri7_repair4_5927_failed_remove_is_not_retried_in_the_same_call() {
    let guard = scratch_root::ScratchDir::new("fandhe-vol-retry", Duration::from_secs(10));
    let base = fs::canonicalize(guard.path()).expect("canonicalize");
    let root = VolumeRoot::from_path(&base.join("volumes")).expect("root");
    let recorder = Arc::new(OpRecorder::new());
    let state = StateRoot::from_override(base.join("state")).expect("state root");
    let state = FileStateStore::open(state).expect("state store");
    let store = FileVolumeStore::open(&root, &state, Arc::clone(&recorder)).expect("open");
    let db = VolumeName::new("db").expect("name");
    let remove = || store.remove(&VolumeRemoveRequest::new(db.clone()));
    // (成功, 失敗)。記録が無ければ 0 件。
    let sweeps = || {
        recorder
            .snapshot_op(&OpName::new("volume_trash_sweep").expect("op name"))
            .map_or((0, 0), |s| (s.success(), s.failure()))
    };
    store
        .create(&VolumeCreateRequest::new(db.clone()))
        .expect("create");
    // 削除の深さの上限（256）を超える木は消し切れない。
    let data = store.data_path(&db).expect("data path");
    fs::create_dir_all(data.join("d/".repeat(300))).expect("mkdir");
    assert_err(
        remove(),
        "INTERNAL",
        "volume was removed but its data could not be deleted",
    );
    assert!(base.join("volumes/@trash-0").is_dir());
    assert_eq!(sweeps(), (0, 0));
    assert_err(remove(), "NOT_FOUND", "volume not found");
    assert_eq!(sweeps(), (0, 1));
}

/// 作ったボリュームは別に開いたストアからも見え、実体は実行した利用者の所有になる。二重の作成と無い名前は断る。
#[test]
fn cri7_sec5_4950_created_volume_is_visible_to_another_store() {
    let guard = scratch_root::ScratchDir::new("fandhe-vol-store", Duration::from_secs(10));
    let base = fs::canonicalize(guard.path()).expect("canonicalize");
    let owner = fs::metadata(&base).expect("stat").uid();
    let root = VolumeRoot::from_path(&base.join("volumes")).expect("root");
    let recorder = Arc::new(OpRecorder::new());
    let state = StateRoot::from_override(base.join("state")).expect("state root");
    let state = FileStateStore::open(state).expect("state store");
    let open = || FileVolumeStore::open(&root, &state, Arc::clone(&recorder)).expect("open");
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

    let id = ContainerId::new("c1").expect("id");
    let to = GuestPath::new("/data").expect("destination");
    let request = VolumeAttachRequest::new(
        id.clone(),
        VolumeSource::named(name("db")),
        to.clone(),
        AccessMode::ReadWrite,
    );
    other.attach(&request).expect("attach");
    assert_err(
        open().attach(&request),
        "ALREADY_EXISTS",
        "destination is already attached",
    );
    assert_err(
        open().remove(&VolumeRemoveRequest::new(name("db"))),
        "FAILED_PRECONDITION",
        "volume is still attached",
    );
    let detach = VolumeDetachRequest::new(id.clone(), to);
    other.detach(&detach).expect("detach");
    assert_err(other.detach(&detach), "NOT_FOUND", "attachment not found");
    other.attach(&request).expect("attach again");
    let attached = other.attached_containers().expect("list");
    assert_eq!(attached.iter().collect::<Vec<_>>(), [&id]);
    open().detach_container(&id).expect("detach all");
    assert_err(other.detach(&detach), "NOT_FOUND", "attachment not found");
    fs::write(data.join("f"), b"x").expect("write");
    other
        .remove(&VolumeRemoveRequest::new(name("db")))
        .expect("remove");
    assert!(!base.join("volumes/db").exists());

    let counts: Vec<_> = VOLUME_OP_NAMES
        .iter()
        .map(|op| {
            // 片付ける消し残しが無かった操作は記録も無い。
            recorder
                .snapshot_op(&OpName::new(*op).expect("op name"))
                .map_or((*op, 0, 0), |s| (*op, s.success(), s.failure()))
        })
        .collect();
    assert_eq!(
        counts,
        [
            ("volume_root_prepare", 5, 0),
            ("volume_create", 1, 1),
            ("volume_inspect", 1, 1),
            ("volume_attach", 2, 1),
            ("volume_detach", 1, 2),
            ("volume_detach_container", 1, 0),
            ("volume_list_containers", 1, 0),
            ("volume_remove", 1, 1),
            ("volume_trash_sweep", 0, 0),
        ]
    );
}

/// SEC-4: 作成の残骸 `@new` が symlink なら断り、リンクと、その先の空のディレクトリに触れない（CRI-7・#5920）。
#[test]
fn cri7_sec4_5920_create_refuses_a_symlinked_staging_directory() {
    let guard = scratch_root::ScratchDir::new("fandhe-vol-staging", Duration::from_secs(10));
    let base = fs::canonicalize(guard.path()).expect("canonicalize");
    let root = VolumeRoot::from_path(&base.join("volumes")).expect("root");
    let state = StateRoot::from_override(base.join("state")).expect("state root");
    let state = FileStateStore::open(state).expect("state store");
    let store = FileVolumeStore::open(&root, &state, Arc::default()).expect("open");
    let create = || {
        let name = VolumeName::new("db").expect("name");
        store.create(&VolumeCreateRequest::new(name)).map(|_| ())
    };
    let (outside, staging) = (base.join("outside"), base.join("volumes/@new"));
    for dir in ["_attachments", "_data"] {
        fs::create_dir_all(outside.join(dir)).expect("mkdir");
    }
    symlink(&outside, &staging).expect("symlink");
    assert_err(
        create(),
        "INTERNAL",
        "failed to clear the unfinished volume directory @new; remove it manually",
    );
    for dir in ["_attachments", "_data"] {
        assert!(outside.join(dir).is_dir(), "{dir}");
    }
    assert_eq!(fs::read_link(&staging).expect("read link"), outside);
    assert!(!base.join("volumes/db").exists());

    fs::remove_file(&staging).expect("unlink @new");
    create().expect("create after @new is gone");
    assert!(base.join("volumes/db/_data").is_dir());
}

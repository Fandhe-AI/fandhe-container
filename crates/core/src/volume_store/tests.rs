//! `volume_store` の単体試験（CRI-7・SEC-4・SEC-5・REPAIR-5・REPAIR-12・#4950）。

use super::*;
use crate::plugin_discovery::PluginSearchDir;
use crate::state_store::{FileStateStore, StateRoot};
use crate::traits::volume_provider::tests::contract;
use crate::traits::{AccessMode, ContainerId, GuestPath};
use std::os::unix::fs::symlink;

/// 正規化済みの作業ディレクトリと後始末の guard。
fn scratch(tag: &str) -> (PathBuf, crate::scratch_root::ScratchDir) {
    let guard =
        crate::scratch_root::ScratchDir::new(&format!("fandhe-vol-{tag}"), Duration::from_secs(10));
    (fs::canonicalize(guard.path()).expect("temp dir"), guard)
}

fn prepare(root: &Path) -> Result<PathBuf, TraitError> {
    VolumeRoot::from_path(root)
        .expect("root")
        .prepare(&OpRecorder::new())
}

/// 状態ルートを `root` の隣の `state` にして開く。
fn open(root: &Path) -> Result<FileVolumeStore, TraitError> {
    open_with_state(root, "state")
}

fn open_with_state(root: &Path, state: &str) -> Result<FileVolumeStore, TraitError> {
    let state = StateRoot::from_override(root.with_file_name(state)).expect("state root");
    let state = FileStateStore::open(state).expect("state store");
    let root = VolumeRoot::from_path(root).expect("root");
    FileVolumeStore::open(&root, &state, Arc::default())
}

/// 今のホストの値を差し替えたストア（試験を動かす環境の machine-id によらない）。
fn on_host(mut store: FileVolumeStore, host: Option<&str>) -> FileVolumeStore {
    store.host_id = host.map(str::to_owned);
    store
}

fn other_host_message(volume: &str) -> String {
    format!(
        "attachments of {volume} were recorded on another host or cannot be verified; see docs/setup/volume-attachment-recovery.md"
    )
}

fn name(value: &str) -> VolumeName {
    VolumeName::new(value).expect("name")
}

fn create(store: &FileVolumeStore, value: &str) -> Result<VolumeInfo, TraitError> {
    store.create(&VolumeCreateRequest::new(name(value)))
}

fn inspect(store: &FileVolumeStore, value: &str) -> Result<VolumeInfo, TraitError> {
    store.inspect(&VolumeInspectRequest::new(name(value)))
}

fn attach(store: &FileVolumeStore, id: &str, volume: &str, to: &str) -> Result<(), TraitError> {
    let attached = store.attach(&VolumeAttachRequest::new(
        ContainerId::new(id).expect("id"),
        VolumeSource::named(name(volume)),
        GuestPath::new(to).expect("destination"),
        AccessMode::ReadOnly,
    ))?;
    assert_eq!(attached.destination().as_str(), to);
    Ok(())
}

fn detach(store: &FileVolumeStore, id: &str, to: &str) -> Result<(), TraitError> {
    let id = ContainerId::new(id).expect("id");
    let to = GuestPath::new(to).expect("destination");
    store.detach(&VolumeDetachRequest::new(id, to)).map(|_| ())
}

fn remove(store: &FileVolumeStore, value: &str, force: bool) -> Result<(), TraitError> {
    store
        .remove(&VolumeRemoveRequest::new(name(value)).with_force(force))
        .map(|_| ())
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).expect("stat").mode() & 0o7777
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

/// 直下の名前を並べて返す。
fn names(dir: &Path) -> Vec<String> {
    let mut found: Vec<String> = fs::read_dir(dir)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name().into_string().expect("utf-8"))
        .collect();
    found.sort();
    found
}

#[track_caller]
fn assert_err<T: std::fmt::Debug>(r: Result<T, TraitError>, code: &str, message: &str) {
    let e = r.unwrap_err();
    assert_eq!((e.code().as_str(), e.message()), (code, message));
}

/// SEC-5: 足りない親ごと 0700 で作り、実体は実行した利用者の所有・0755 で置く。
#[test]
fn cri7_sec5_4950_create_places_the_volume_under_private_dirs() {
    let (d, _guard) = scratch("create");
    let root = d.join("share").join("fandhe-container").join("volumes");
    prepare(&root).expect("prepare");
    let store = open(&root).expect("open");
    let info = create(&store, "app.db").expect("create");
    assert_eq!(info.name().as_str(), "app.db");
    let volume = root.join("app.db");
    for dir in [
        &d.join("share"),
        &d.join("share").join("fandhe-container"),
        &root,
        &volume,
        &volume.join("_attachments"),
    ] {
        assert_eq!(mode(dir), 0o700, "{dir:?}");
    }
    assert_eq!(mode(&volume.join("_data")), 0o755);
    assert_eq!(names(&volume), ["_attachments", "_data"]);
    assert_eq!(names(&root), ["@lock", "app.db"]);
    let data = store.data_path(&name("app.db")).expect("data path");
    assert_eq!(data, volume.join("_data"));
    let meta = fs::metadata(&data).expect("stat");
    assert_eq!(
        (meta.uid(), meta.gid()),
        (crate::sys::effective_uid(), crate::sys::effective_gid())
    );
}

/// SEC-5: 管理ルートに setgid があっても、実体に setgid を引き継がず 0755 で作る。
#[test]
fn sec5_4950_data_mode_ignores_setgid_root() {
    let (d, _guard) = scratch("setgid");
    let root = d.join("volumes");
    let store = open(&root).expect("open");
    chmod(&root, 0o2700);
    create(&store, "db").expect("create");
    let data = store.data_path(&name("db")).expect("path");
    assert_eq!(mode(&data), 0o755);
    let gid = fs::metadata(&data).expect("stat").gid();
    assert_eq!(gid, crate::sys::effective_gid());
}

/// `~/.local` が symlink でも、解決した先に足りない親ごと 0700 で作る。2 回目も同じ答えを返す。
#[test]
fn cri7_4950_missing_parents_follow_a_symlinked_ancestor() {
    let (d, _guard) = scratch("symlink");
    fs::create_dir(d.join("real")).expect("mkdir");
    chmod(&d.join("real"), 0o755);
    symlink(d.join("real"), d.join("local")).expect("symlink");
    let root = d.join("real").join("share").join("volumes");
    for _ in 0..2 {
        let path = d.join("local").join("share").join("volumes");
        assert_eq!(prepare(&path).expect("prepare"), root);
    }
    assert_eq!(
        (mode(&d.join("real").join("share")), mode(&root)),
        (0o700, 0o700)
    );
}

/// 同名の作成は `AlreadyExists` で中身に触らず、照会は開き直しても同じ答えを返す。
#[test]
fn cri7_4950_existing_volume_is_kept() {
    let (d, _guard) = scratch("exists");
    let root = d.join("volumes");
    let store = open(&root).expect("open");
    assert_err(inspect(&store, "db"), "NOT_FOUND", "volume not found");
    assert_err(
        store.data_path(&name("db")),
        "NOT_FOUND",
        "volume not found",
    );
    create(&store, "db").expect("create");
    let file = store.data_path(&name("db")).expect("path").join("f");
    fs::write(&file, b"kept").expect("write");
    let store = open(&root).expect("reopen");
    assert_err(
        create(&store, "db"),
        "ALREADY_EXISTS",
        "volume already exists",
    );
    assert_eq!(
        inspect(&store, "db").expect("inspect").name().as_str(),
        "db"
    );
    assert_eq!(fs::read(&file).expect("read"), b"kept");
}

/// IO-5: 表記だけ違う名前は別のボリュームとして扱う。大文字小文字を区別しない FS でも、`db` を `DB` として返さない。
#[test]
fn cri7_io5_4950_names_are_case_sensitive() {
    let (d, _guard) = scratch("case");
    let root = d.join("volumes");
    let store = open(&root).expect("open");
    create(&store, "db").expect("create");
    assert_err(inspect(&store, "DB"), "NOT_FOUND", "volume not found");
    assert_err(
        store.data_path(&name("DB")),
        "NOT_FOUND",
        "volume not found",
    );
    assert_err(remove(&store, "DB", true), "NOT_FOUND", "volume not found");
    // 試験の FS が区別しても、判定そのものが表記を見ることを確かめる。
    assert!(is_listed(&root, "db").expect("list"));
    assert!(!is_listed(&root, "DB").expect("list"));
}

/// 作成の途中で止まった `@new/` は次の作成が片付ける。中身があれば消さずに断る。
#[test]
fn cri7_4950_unfinished_create_is_cleared_without_recursive_delete() {
    let (d, _guard) = scratch("staging");
    let root = d.join("volumes");
    let store = open(&root).expect("open");
    let staging = root.join("@new");
    // 作る順（`@new` → `_attachments` → `_data`）のどこで止まっても片付く。
    for (volume, residue) in [
        ("a", &[][..]),
        ("b", &["_attachments"]),
        ("c", &["_attachments", "_data"]),
    ] {
        fs::create_dir(&staging).expect("residue");
        for dir in residue {
            fs::create_dir(staging.join(dir)).expect("residue");
        }
        create(&store, volume).expect("create over residue");
    }
    assert_eq!(names(&root), ["@lock", "a", "b", "c"]);

    fs::create_dir_all(staging.join("_data").join("x")).expect("residue");
    assert_err(
        create(&store, "d"),
        "INTERNAL",
        "failed to clear the unfinished volume directory @new; remove it manually",
    );
    assert!(staging.join("_data").join("x").is_dir());
    assert_eq!(names(&root), ["@lock", "@new", "a", "b", "c"]);
}

/// SEC-4: `@new` がディレクトリでなければ配下へ触れる前に断り、symlink の先の空のディレクトリを消さない。
#[test]
fn cri7_sec4_5920_staging_that_is_not_a_directory_is_refused() {
    let (d, _guard) = scratch("staging-kind");
    let root = d.join("volumes");
    let store = open(&root).expect("open");
    let staging = root.join("@new");
    let outside = d.join("outside");
    for dir in ["_attachments", "_data"] {
        fs::create_dir_all(outside.join(dir)).expect("mkdir");
    }
    let refused = |case: &str| {
        assert_err(
            create(&store, "db"),
            "INTERNAL",
            "failed to clear the unfinished volume directory @new; remove it manually",
        );
        assert_eq!(names(&outside), ["_attachments", "_data"], "{case}");
        assert_eq!(names(&root), ["@lock", "@new"], "{case}");
        fs::remove_file(&staging).expect("unlink @new");
    };
    symlink(&outside, &staging).expect("symlink");
    refused("symlink to a directory");
    symlink(d.join("missing"), &staging).expect("symlink");
    refused("dangling symlink");
    fs::write(&staging, b"").expect("write");
    refused("regular file");
    create(&store, "db").expect("create after @new is gone");
    assert_eq!(names(&root), ["@lock", "db"]);
}

/// SEC-4: 開くたびに `<名前>/` を検査し、symlink・種別違い・ゆるい権限を断る。
#[test]
fn sec4_4950_volume_directory_is_verified_on_every_use() {
    let (d, _guard) = scratch("verify");
    let root = d.join("volumes");
    let store = open(&root).expect("open");
    create(&store, "real").expect("create");
    symlink(root.join("real"), root.join("link")).expect("symlink");
    fs::write(root.join("file"), b"").expect("file");
    for entry in ["link", "file"] {
        assert_err(
            inspect(&store, entry),
            "PERMISSION_DENIED",
            "volume entry is not a directory",
        );
        assert_err(
            create(&store, entry),
            "ALREADY_EXISTS",
            "volume already exists",
        );
    }
    chmod(&root.join("real"), 0o750);
    assert_err(
        store.data_path(&name("real")),
        "PERMISSION_DENIED",
        "volume directory must not be accessible by group or others",
    );
    chmod(&root.join("real"), 0o700);
    let data = root.join("real").join("_data");
    // コンテナが実体のモードを変えても使える。
    chmod(&data, 0o770);
    store.data_path(&name("real")).expect("mode of _data");
    fs::remove_dir(&data).expect("rmdir");
    symlink(&d, &data).expect("symlink");
    assert_err(
        store.data_path(&name("real")),
        "INTERNAL",
        "volume data directory is missing or not a directory",
    );
}

/// SEC-4: 信頼できないルート・祖先を断る。何も作らず、既にある祖先のモードも直さない。
#[test]
fn sec4_4950_untrusted_root_is_denied() {
    let (d, _guard) = scratch("root");
    let shared = d.join("shared");
    fs::create_dir(&shared).expect("mkdir");
    chmod(&shared, 0o775);
    assert_err(
        prepare(&shared.join("fandhe-container").join("volumes")),
        "PERMISSION_DENIED",
        "ancestor of the volume root must not be writable by group or others",
    );
    assert_err(
        prepare(&shared.join("volumes")),
        "PERMISSION_DENIED",
        "ancestor of the volume root must not be writable by group or others",
    );
    assert_eq!(mode(&shared), 0o775);
    assert_eq!(names(&shared), [""; 0]);
    let wide = d.join("wide");
    fs::create_dir(&wide).expect("mkdir");
    chmod(&wide, 0o755);
    assert_err(
        prepare(&wide),
        "PERMISSION_DENIED",
        "volume root must not be accessible by group or others",
    );
    symlink(&wide, d.join("link")).expect("symlink");
    assert_err(
        prepare(&d.join("link")),
        "PERMISSION_DENIED",
        "volume root must be a directory and not a symlink",
    );
}

/// SEC-4: 祖先を検査した後に第三者が作った親（書き込み可・symlink・ファイル）の配下へは進まない。
#[test]
fn sec4_4950_parent_created_by_another_user_is_denied() {
    let (d, _guard) = scratch("race");
    let (wide, link, file) = (d.join("wide"), d.join("link"), d.join("file"));
    fs::create_dir(&wide).expect("mkdir");
    chmod(&wide, 0o777);
    symlink("/", &link).expect("symlink");
    fs::write(&file, "").expect("write");
    for (path, message) in [
        (
            &wide,
            "ancestor of the volume root must not be writable by group or others",
        ),
        (
            &link,
            "parent of the volume root must be a directory and not a symlink",
        ),
        (
            &file,
            "parent of the volume root must be a directory and not a symlink",
        ),
    ] {
        // 先に作られていても作成は成功扱いになり、直後の検査が断る。
        create_dir(path).expect("already exists");
        assert_err(verify_parent(path), "PERMISSION_DENIED", message);
    }
}

/// REPAIR-5: ロックを持つ相手がいれば期限で `Timeout`。解放すれば取れる。symlink のロックは辿らない。
#[test]
fn repair5_4950_lock_wait_is_bounded() {
    let (d, _guard) = scratch("lock");
    let root = d.join("volumes");
    let (a, b) = (open(&root).expect("open"), open(&root).expect("open"));
    let held = a.lock().expect("lock");
    assert_err(
        b.lock_until(Instant::now()),
        "TIMEOUT",
        "timed out waiting for the volume store lock",
    );
    drop(held);
    drop(b.lock().expect("lock after release"));
    assert_eq!(mode(&root.join("@lock")), 0o600);

    fs::remove_file(root.join("@lock")).expect("remove");
    symlink(d.join("elsewhere"), root.join("@lock")).expect("symlink");
    assert_err(
        create(&a, "x"),
        "INTERNAL",
        "failed to open the volume lock file",
    );
    let message = "failed to open the volume lock file";
    assert_err(inspect(&a, "x"), "INTERNAL", message);
    assert_err(attach(&a, "c1", "x", "/d"), "INTERNAL", message);
    assert_err(detach(&a, "c1", "/d"), "INTERNAL", message);
    let id = ContainerId::new("c1").expect("id");
    assert_err(a.detach_container(&id), "INTERNAL", message);
    assert_err(remove(&a, "x", true), "INTERNAL", message);
    assert!(!d.join("elsewhere").exists());
}

/// 同名の同時作成は 1 つだけが成功する（スレッドごとに別のストアを開く）。
#[test]
fn cri7_4950_concurrent_create_has_one_winner() {
    let (d, _guard) = scratch("race");
    let root = d.join("volumes");
    let codes: Vec<String> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| match open(&root).and_then(|st| create(&st, "db")) {
                    Ok(_) => "OK".to_owned(),
                    Err(e) => e.code().as_str().to_owned(),
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|w| w.join().expect("join"))
            .collect()
    });
    assert_eq!(codes.iter().filter(|c| *c == "OK").count(), 1, "{codes:?}");
    assert_eq!(
        codes.iter().filter(|c| *c == "ALREADY_EXISTS").count(),
        7,
        "{codes:?}"
    );
    assert_eq!(names(&root), ["@lock", "db"]);
}

/// トレイトの契約試験のうち attach・detach の分を、本番の実装に当てる（1 件ごとに新しいストア）。
#[test]
fn cri7_4950_attach_contract() {
    for (i, case) in [
        contract::create_duplicate_returns_already_exists,
        contract::inspect_missing_volume_returns_not_found,
        contract::attach_named_missing_volume_returns_not_found,
        contract::attach_duplicate_destination_returns_already_exists,
        contract::detach_missing_attachment_returns_not_found,
        contract::detach_twice_returns_not_found_on_second_call,
    ]
    .into_iter()
    .enumerate()
    {
        let (d, _guard) = scratch(&format!("attach{i}"));
        case(&open(&d.join("volumes")).expect("open"));
    }
}

/// 記録はボリュームの側に 0600 で 1 接続 1 ファイル置き、開き直しても残る。detach で消える。
#[test]
fn cri7_4950_attach_leaves_one_private_record() {
    let (d, _guard) = scratch("record");
    let root = d.join("volumes");
    let host = "a".repeat(32);
    let open = |root: &Path| open(root).map(|store| on_host(store, Some(&host)));
    let store = open(&root).expect("open");
    create(&store, "db").expect("create");
    attach(&store, "c1", "db", "/data").expect("attach");
    let records = root.join("db").join("_attachments");
    let found = names(&records);
    assert_eq!(found.len(), 1);
    let record = records.join(&found[0]);
    assert_eq!(mode(&record), 0o600);
    let body: serde_json::Value =
        serde_json::from_slice(&fs::read(&record).expect("read")).expect("json");
    assert_eq!(
        body,
        serde_json::json!({
            "version": 1,
            "state_root": d.join("state").to_str().expect("utf-8"),
            "container_id": "c1",
            "destination": "/data",
            "read_only": true,
            "store_id": fs::read_to_string(d.join("state/@store-id")).expect("store id"),
            "host_id": host,
        })
    );
    let store = open(&root).expect("reopen");
    assert_err(
        attach(&store, "c1", "db", "/data"),
        "ALREADY_EXISTS",
        "destination is already attached",
    );
    // 書きかけで止まった記録は、どのホストのものか確かめられないので外さない（#5966）。
    let written = fs::read(&record).expect("read");
    fs::write(&record, b"").expect("truncate");
    assert_err(
        detach(&store, "c1", "/data"),
        "FAILED_PRECONDITION",
        &other_host_message("db"),
    );
    fs::write(&record, written).expect("restore");
    detach(&store, "c1", "/data").expect("detach");
    assert_eq!(names(&records), [""; 0]);
    assert_err(
        detach(&store, "c1", "/data"),
        "NOT_FOUND",
        "attachment not found",
    );
}

/// SEC-1: 状態ルートが違えば、同じコンテナ ID でも別の接続。一方の detach は他方の記録に触れない。
#[test]
fn sec1_4950_records_are_scoped_by_state_root() {
    let (d, _guard) = scratch("scope");
    let root = d.join("volumes");
    let ours = open_with_state(&root, "state-a").expect("open");
    let theirs = open_with_state(&root, "state-b").expect("open");
    for volume in ["db", "log"] {
        create(&ours, volume).expect("create");
    }
    for (volume, to) in [("db", "/data"), ("log", "/log")] {
        attach(&ours, "c1", volume, to).expect("ours");
        attach(&theirs, "c1", volume, to).expect("theirs");
    }
    attach(&ours, "c10", "db", "/data").expect("another container");
    let id = ContainerId::new("c1").expect("id");
    let count = |volume: &str| names(&root.join(volume).join("_attachments")).len();
    assert_eq!((count("db"), count("log")), (3, 2));
    for _ in 0..2 {
        ours.detach_container(&id).expect("detach all");
        assert_eq!((count("db"), count("log")), (2, 1));
    }
    detach(&ours, "c10", "/data").expect("the other container is kept");
    detach(&theirs, "c1", "/data").expect("theirs is kept");
}

/// SEC-1・#5932: 一覧は、中身の ID とファイル名の合う、この状態ルートの記録だけを返し、何も変えない。壊れた記録・版の
/// 違う記録・ほかの ID を騙る記録・大きすぎる記録・symlink は返さない。
#[test]
fn sec1_5932_attached_containers_returns_only_verified_records() {
    let (d, _guard) = scratch("list");
    let root = d.join("volumes");
    let ours = open_with_state(&root, "state-a").expect("open");
    let theirs = open_with_state(&root, "state-b").expect("open");
    for volume in ["db", "log"] {
        create(&ours, volume).expect("create");
        attach(&ours, "c1", volume, &format!("/{volume}")).expect("ours");
    }
    let dir = root.join("db/_attachments");
    let state = |s: &str| fs::canonicalize(d.join(s)).expect("state root");
    let file = |id: &str| {
        let id = ContainerId::new(id).expect("id");
        let to = GuestPath::new("/data").expect("destination");
        dir.join(attachments::file_name(&state("state-a"), &id, &to))
    };
    let json =
        |version: u32, id: &str| format!("{{\"version\":{version},\"container_id\":\"{id}\"}}");
    fs::write(file("good"), json(1, "good")).expect("same shape as the refused ones");
    fs::write(file("broken"), "{").expect("broken");
    fs::write(file("version"), json(2, "version")).expect("version");
    fs::write(file("claimed"), json(1, "victim")).expect("claimed");
    fs::write(file("huge"), json(1, "huge") + &" ".repeat(64 * 1024)).expect("huge");
    fs::write(d.join("target"), json(1, "link")).expect("target");
    symlink(d.join("target"), file("link")).expect("symlink");
    fs::write(dir.join("x"), json(1, "unnamed")).expect("unknown name");
    attach(&theirs, "theirs", "db", "/data").expect("theirs");

    let before = names(&dir);
    let listed = |store: &FileVolumeStore| {
        let found = store.attached_containers().expect("list");
        let mut ids: Vec<_> = found.iter().map(|id| id.as_str().to_owned()).collect();
        ids.sort();
        ids
    };
    assert_eq!(listed(&ours), ["c1", "good"]);
    assert_eq!(listed(&theirs), ["theirs"]);
    assert_eq!(names(&dir), before);
}

/// SEC-1・#5932: 一覧は上限ちょうどまで返し、1 件でも超えたら途中までの結果を返さず、記録も変えない。
#[test]
fn sec1_5932_attached_containers_is_bounded() {
    let (d, _guard) = scratch("bound");
    let root = d.join("volumes");
    let store = open_with_state(&root, "state").expect("open");
    let state = fs::canonicalize(d.join("state")).expect("state root");
    let put = |volume: &str, id: usize| {
        let id = ContainerId::new(format!("c{id}")).expect("id");
        let to = GuestPath::new("/data").expect("destination");
        let file = attachments::file_name(&state, &id, &to);
        let json = format!("{{\"version\":1,\"container_id\":\"{}\"}}", id.as_str());
        fs::write(root.join(volume).join("_attachments").join(file), json).expect("record");
    };
    for volume in ["db", "log"] {
        create(&store, volume).expect("create");
    }
    (0..1024).for_each(|id| put("db", id));
    // 同じコンテナの 2 件目は数えない。
    put("log", 0);
    assert_eq!(
        store.attached_containers().expect("at the limit").len(),
        1024
    );

    put("log", 1024);
    let dirs = ["db", "log"].map(|volume| root.join(volume).join("_attachments"));
    let before = dirs.each_ref().map(|dir| names(dir));
    assert_err(
        store.attached_containers(),
        "RESOURCE_EXHAUSTED",
        "too many containers have volume attachments",
    );
    assert_eq!(dirs.each_ref().map(|dir| names(dir)), before);
}

/// SEC-1・CRI-7・#5932: 掃除用の detach は、全記録の識別子が状態ルートの `@store-id` と一致するときだけ外す。確かめられなければ
/// 1 件も外さず、識別子も作らない・書き直さない。
#[test]
fn sec1_5932_detach_owned_container_requires_the_recorded_store_id() {
    let (d, _guard) = scratch("owned");
    let root = d.join("volumes");
    let store = open_with_state(&root, "state").expect("open");
    let id_file = d.join("state/@store-id");
    let c1 = ContainerId::new("c1").expect("id");
    // 記録が無ければ、識別子が無くても成功し、作らない。
    store.detach_owned_container(&c1).expect("nothing to do");
    assert!(!id_file.exists());

    for volume in ["db", "log"] {
        create(&store, volume).expect("create");
        attach(&store, "c1", volume, &format!("/{volume}")).expect("attach");
    }
    let id = fs::read_to_string(&id_file).expect("store id");
    assert_eq!((id.len(), mode(&id_file)), (32, 0o600));
    let dirs = ["db", "log"].map(|volume| root.join(volume).join("_attachments"));
    let record = dirs[1].join(&names(&dirs[1])[0]);
    let original = fs::read_to_string(&record).expect("record");
    let field = format!(",\"store_id\":\"{id}\"");
    assert!(original.contains(&field), "{original}");
    let refused = |what: &str| {
        let e = store.detach_owned_container(&c1).expect_err(what);
        assert_eq!(
            (e.code().as_str(), e.message()),
            (
                "FAILED_PRECONDITION",
                "volume attachments were not recorded by this state store"
            ),
            "{what}"
        );
        assert_eq!(
            dirs.each_ref().map(|dir| names(dir).len()),
            [1, 1],
            "{what}"
        );
    };

    // 2 件のうち 1 件だけが確かめられない。
    let other = "0".repeat(32);
    for (what, text) in [
        ("another store", original.replace(&id, &other)),
        ("no store id", original.replace(&field, "")),
        ("broken record", "{".to_owned()),
    ] {
        fs::write(&record, text).expect("rewrite");
        refused(what);
    }
    fs::write(&record, &original).expect("restore");

    let saved = d.join("saved-id");
    fs::rename(&id_file, &saved).expect("save");
    refused("missing id file");
    assert!(!id_file.exists());
    symlink(&saved, &id_file).expect("symlink");
    refused("symlink id file");
    fs::remove_file(&id_file).expect("unlink");
    for text in [
        "",
        &id[1..],
        &format!("{id}\n"),
        &id.to_uppercase().replace('0', "G"),
    ] {
        fs::write(&id_file, text).expect("broken id");
        fs::set_permissions(&id_file, fs::Permissions::from_mode(0o600)).expect("chmod");
        refused("broken id file");
        // 壊れた識別子は attach を止めず、書き直しもしない。
        attach(&store, "c2", "db", "/c2").expect("attach");
        assert_eq!(fs::read_to_string(&id_file).expect("id"), text);
        let c2 = ContainerId::new("c2").expect("id");
        store
            .detach_owned_container(&c2)
            .expect_err("unknown owner");
        store.detach_container(&c2).expect("by name");
    }
    fs::write(&id_file, &id).expect("id");
    fs::set_permissions(&id_file, fs::Permissions::from_mode(0o644)).expect("chmod");
    refused("loose mode");
    fs::set_permissions(&id_file, fs::Permissions::from_mode(0o600)).expect("chmod");

    store.detach_owned_container(&c1).expect("owned");
    assert_eq!(dirs.each_ref().map(|dir| names(dir).len()), [0, 0]);
}

/// SEC-1・CRI-7・#5966: 別のホストで付けた記録と、確かめられない記録は、1 件でもあれば何も外さない。同じホストの記録は、
/// 状態ルートの識別子が変わっても（再起動の後）外せる。
#[test]
fn sec1_cri7_5966_detach_refuses_records_of_another_host() {
    let (d, _guard) = scratch("host");
    let root = d.join("volumes");
    let id_file = d.join("state/@store-id");
    let c1 = ContainerId::new("c1").expect("id");
    let (a, b) = ("a".repeat(32), "b".repeat(32));
    let (a, b) = (Some(a.as_str()), Some(b.as_str()));
    let store = |host| on_host(open_with_state(&root, "state").expect("open"), host);
    for volume in ["db", "log"] {
        create(&store(a), volume).expect("create");
    }
    let dirs = ["db", "log"].map(|volume| root.join(volume).join("_attachments"));
    let count = || dirs.each_ref().map(|dir| names(dir).len());

    // (記録のホスト, 今のホスト, 状態ルートの識別子が同じか, 外せるか)
    for case in [
        (a, a, true, true),
        (a, a, false, true),
        (a, b, true, false),
        (a, b, false, false),
        (a, None, true, true),
        (a, None, false, false),
        (None, b, true, true),
        (None, b, false, false),
        (None, None, true, true),
        (None, None, false, true),
    ] {
        let (recorded, current, same_store, allowed) = case;
        // 2 件のうち `log` だけが `recorded` の記録。
        attach(&store(current), "c1", "db", "/db").expect("attach");
        attach(&store(recorded), "c1", "log", "/log").expect("attach");
        let record = dirs[1].join(&names(&dirs[1])[0]);
        let original = fs::read_to_string(&record).expect("record");
        if !same_store {
            let id = fs::read_to_string(&id_file).expect("store id");
            let text = original.replace(&id, &"0".repeat(32));
            assert_ne!(text, original);
            fs::write(&record, text).expect("rewrite");
        }
        let now = store(current);
        if !allowed {
            let refused = |r| assert_err(r, "FAILED_PRECONDITION", &other_host_message("log"));
            refused(now.detach_container(&c1).map(|_| ()));
            refused(detach(&now, "c1", "/log"));
            assert_eq!(count(), [1, 1], "{case:?}");
            assert_err(
                now.detach_owned_container(&c1),
                "FAILED_PRECONDITION",
                "volume attachments were not recorded by this state store",
            );
            assert_eq!(count(), [1, 1], "{case:?}");
            fs::write(&record, original).expect("restore");
            // 付けたホストからは外せる。
            detach(&store(recorded), "c1", "/log").expect("own host");
        }
        now.detach_container(&c1).expect("detach");
        assert_eq!(count(), [0, 0], "{case:?}");
    }

    // 読めない記録は、記録の値が無いのとは違い、今のホストに値が無くても断る。
    attach(&store(None), "c1", "log", "/log").expect("attach");
    let record = dirs[1].join(&names(&dirs[1])[0]);
    let original = fs::read_to_string(&record).expect("record");
    let next_version = original.replace("\"version\":1", "\"version\":2");
    assert_ne!(next_version, original);
    let too_big = format!("{original}{}", " ".repeat(64 * 1024));
    for text in ["", "{", next_version.as_str(), too_big.as_str()] {
        fs::write(&record, text).expect("break");
        for host in [a, None] {
            let refused = store(host).detach_container(&c1).map(|_| ());
            assert_err(refused, "FAILED_PRECONDITION", &other_host_message("log"));
            assert_eq!(count(), [0, 1]);
        }
    }
    // symlink は、指す先が正しい記録でも読まない。
    fs::write(d.join("copy"), &original).expect("copy");
    fs::remove_file(&record).expect("unlink");
    symlink(d.join("copy"), &record).expect("symlink");
    let refused = store(None).detach_container(&c1);
    assert_err(refused, "FAILED_PRECONDITION", &other_host_message("log"));
    fs::remove_file(&record).expect("unlink");
    fs::write(&record, original).expect("restore");
    store(None).detach_container(&c1).expect("detach");
    assert_eq!(count(), [0, 0]);
}

/// SEC-1・#5966: 1 つのコンテナの記録は 1024 件まで一度に外せ、超えれば 1 件も外さない。
#[test]
fn sec1_5966_detach_container_is_bounded() {
    let (d, _guard) = scratch("detach-bound");
    let root = d.join("volumes");
    let store = on_host(open_with_state(&root, "state").expect("open"), None);
    let state = fs::canonicalize(d.join("state")).expect("state root");
    let c1 = ContainerId::new("c1").expect("id");
    create(&store, "db").expect("create");
    let records = root.join("db/_attachments");
    let put = |n: usize| {
        let to = GuestPath::new(format!("/data{n}")).expect("destination");
        let file = attachments::file_name(&state, &c1, &to);
        fs::write(records.join(file), r#"{"version":1,"container_id":"c1"}"#).expect("record");
    };
    (0..1025).for_each(put);
    assert_err(
        store.detach_container(&c1),
        "RESOURCE_EXHAUSTED",
        "too many volume attachment records for a container",
    );
    let left = names(&records);
    assert_eq!(left.len(), 1025);
    fs::remove_file(records.join(&left[0])).expect("unlink");
    store.detach_container(&c1).expect("at the limit");
    assert_eq!(names(&records), [""; 0]);
}

/// SEC-1・#5966: ホストの値は machine-id のハッシュで、生の値を含まない。形式の違う machine-id は値なし。
#[test]
fn sec1_5966_host_id_is_a_hash_of_a_valid_machine_id() {
    let (d, _guard) = scratch("machine-id");
    let file = d.join("machine-id");
    let id = "0123456789abcdef0123456789abcdef";
    let read = |text: &str| {
        fs::write(&file, text).expect("write");
        host_id::from_file(&file)
    };
    // sha256("fandhe-container volume attachment host\0" + id) の先頭 32 文字。
    let expected = Some("56c539a0460a100ca3d54d99cf0877af".to_owned());
    assert_eq!(read(&format!("{id}\n")), expected);
    assert_eq!(read(id), expected);
    let link = d.join("link");
    symlink(&file, &link).expect("symlink");
    assert_eq!(host_id::from_file(&link), expected);
    for text in [
        "",
        "\n",
        "uninitialized\n",
        &"0".repeat(32),
        &id[1..],
        &format!("{id}0"),
        &format!("{id}\n\n"),
        &id.to_uppercase(),
    ] {
        assert_eq!(read(text), None, "{text:?}");
    }
    assert_eq!(host_id::from_file(&d.join("none")), None);
}

/// SEC-1・#5932: 識別子を同時に作っても、全員が先に公開された 1 つを使い、一時ファイルを残さない。
#[test]
fn sec1_5932_concurrent_store_ids_converge() {
    let (d, _guard) = scratch("store-id");
    let start = std::sync::Barrier::new(8);
    let ids: std::collections::HashSet<_> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    start.wait();
                    store_id::ensure(&d).expect("id")
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|w| w.join().expect("worker"))
            .collect()
    });
    assert_eq!(ids.len(), 1);
    assert_eq!(names(&d), ["@store-id"]);
}

/// ホストのパスの attach は未対応と答え、記録の置き場が壊れていれば attach しない。
#[test]
fn cri7_4950_attach_refuses_what_it_cannot_record() {
    let (d, _guard) = scratch("refuse");
    let root = d.join("volumes");
    let store = open(&root).expect("open");
    let bind = VolumeAttachRequest::new(
        ContainerId::new("c1").expect("id"),
        VolumeSource::bind("/srv".into()).expect("host path"),
        GuestPath::new("/data").expect("destination"),
        AccessMode::ReadWrite,
    );
    assert_err(
        store.attach(&bind),
        "UNIMPLEMENTED",
        "attaching a host path is not supported by the volume store",
    );
    create(&store, "db").expect("create");
    let records = root.join("db").join("_attachments");
    fs::remove_dir(&records).expect("rmdir");
    symlink(&d, &records).expect("symlink");
    let before = names(&d);
    assert_err(
        attach(&store, "c1", "db", "/data"),
        "INTERNAL",
        "volume attachment directory is missing or not a directory",
    );
    assert_eq!(names(&d), before);
}

/// トレイトの契約試験のうち remove の分を、本番の実装に当てる。
#[test]
fn cri7_4950_remove_contract() {
    for (i, case) in [
        contract::remove_in_use_returns_failed_precondition,
        contract::remove_unused_succeeds_without_force,
        contract::remove_after_detach_succeeds_without_force,
        contract::remove_missing_volume_returns_not_found,
    ]
    .into_iter()
    .enumerate()
    {
        let (d, _guard) = scratch(&format!("remove{i}"));
        case(&open(&d.join("volumes")).expect("open"));
    }
}

/// SEC-1: 使用中か分からないボリュームは force なしで消さない（ほかの状態ルートの記録・読めない記録・置き場の欠落）。
#[test]
fn sec1_4950_remove_treats_unknown_records_as_in_use() {
    let (d, _guard) = scratch("in-use");
    let root = d.join("volumes");
    let store = open(&root).expect("open");
    for volume in ["other", "garbage", "empty", "missing"] {
        create(&store, volume).expect("create");
    }
    let theirs = open_with_state(&root, "state-b").expect("open");
    attach(&theirs, "c1", "other", "/data").expect("attach");
    fs::write(root.join("garbage/_attachments/x"), b"{").expect("garbage");
    // attach がファイルを作った直後に止まった跡。
    fs::write(root.join("empty/_attachments/x"), b"").expect("empty");
    fs::remove_dir(root.join("missing/_attachments")).expect("rmdir");
    for volume in ["other", "garbage", "empty", "missing"] {
        assert_err(
            remove(&store, volume, false),
            "FAILED_PRECONDITION",
            "volume is still attached",
        );
        assert!(root.join(volume).join("_data").is_dir());
        remove(&store, volume, true).expect("force");
    }
    assert_eq!(names(&root), ["@lock"]);
}

/// SEC-1: 中身を再帰的に消すが、中の symlink の先と、名前が symlink のボリュームの先には触れない。
#[test]
fn sec1_4950_remove_stays_inside_the_volume() {
    let (d, _guard) = scratch("inside");
    let root = d.join("volumes");
    let store = open(&root).expect("open");
    let outside = d.join("outside");
    fs::create_dir(&outside).expect("mkdir");
    fs::write(outside.join("keep"), b"").expect("write");
    create(&store, "db").expect("create");
    let data = store.data_path(&name("db")).expect("path");
    fs::create_dir_all(data.join("a/b")).expect("mkdir");
    fs::write(data.join("a/b/f"), b"x").expect("write");
    symlink(&outside, data.join("link")).expect("symlink");
    remove(&store, "db", false).expect("remove");
    assert_err(inspect(&store, "db"), "NOT_FOUND", "volume not found");

    symlink(&outside, root.join("alias")).expect("symlink");
    assert_err(
        remove(&store, "alias", true),
        "PERMISSION_DENIED",
        "volume entry is not a directory",
    );
    assert_eq!(names(&outside), ["keep"]);
    assert_eq!(names(&root), ["@lock", "alias"]);
}

/// 消し切れなかった中身は名前から外れたまま残り、次の remove が片付ける。ほかが消している途中のものは残す。
#[test]
fn repair5_4950_interrupted_remove_is_swept_by_the_next_one() {
    let (d, _guard) = scratch("trash");
    let root = d.join("volumes");
    let store = open(&root).expect("open");
    for volume in ["a", "b", "c"] {
        create(&store, volume).expect("create");
        fs::write(root.join(volume).join("_data/f"), b"x").expect("write");
    }
    let trash = store.move_to_trash(&root.join("a")).expect("trash");
    assert_err(
        store.delete_trash(&trash, Instant::now()),
        "TIMEOUT",
        "volume was removed but deleting its data timed out",
    );
    assert_err(inspect(&store, "a"), "NOT_FOUND", "volume not found");
    // `trash` を持っている間は、ほかの remove から見て「消している途中」。
    remove(&store, "b", false).expect("remove");
    assert_eq!(names(&root), ["@lock", "@trash-0", "c"]);
    drop(trash);
    remove(&store, "c", false).expect("remove");
    assert_eq!(names(&root), ["@lock"]);
}

/// REPAIR-4: 中身を消し切れなかった remove は、その場では同じ木を再試行せず、同じ名前の再試行（`NotFound`）が片付ける（#5927）。
#[test]
fn repair5_4950_retrying_a_failed_remove_sweeps_the_leftover() {
    let (d, _guard) = scratch("retry");
    let root = d.join("volumes");
    let store = open(&root).expect("open");
    create(&store, "a").expect("create");
    // 削除の深さの上限（256）を超える木。
    let deep = "d/".repeat(300);
    fs::create_dir_all(root.join("a/_data").join(&deep)).expect("mkdir");
    assert_err(
        remove(&store, "a", false),
        "INTERNAL",
        "volume was removed but its data could not be deleted",
    );
    // 記録が無ければ 0 件。
    let sweeps = || {
        store
            .recorder
            .snapshot_op(&OpName::new(SWEEP_OP).expect("op"))
            .map_or((0, 0), |s| (s.success(), s.failure()))
    };
    assert_eq!(sweeps(), (0, 0));
    assert_err(remove(&store, "a", false), "NOT_FOUND", "volume not found");
    assert_eq!(names(&root), ["@lock", "@trash-0"]);
    assert_eq!(sweeps(), (0, 1));

    let half = root.join("@trash-0/_data").join("d/".repeat(150));
    fs::rename(half, root.join("@trash-0/half")).expect("flatten");
    assert_err(remove(&store, "a", false), "NOT_FOUND", "volume not found");
    assert_eq!(names(&root), ["@lock"]);
    assert_eq!(sweeps(), (1, 1));
}

/// 同名の同時 remove は 1 つだけが成功し、残りは `NotFound`。消し残しも無い。
#[test]
fn cri7_4950_concurrent_remove_has_one_winner() {
    let (d, _guard) = scratch("remove-race");
    let root = d.join("volumes");
    create(&open(&root).expect("open"), "db").expect("create");
    fs::write(root.join("db/_data/f"), b"x").expect("write");
    let codes: Vec<String> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(
                    || match open(&root).and_then(|st| remove(&st, "db", false)) {
                        Ok(()) => "OK".to_owned(),
                        Err(e) => e.code().as_str().to_owned(),
                    },
                )
            })
            .collect();
        workers
            .into_iter()
            .map(|w| w.join().expect("join"))
            .collect()
    });
    let count = |code: &str| codes.iter().filter(|c| *c == code).count();
    assert_eq!((count("OK"), count("NOT_FOUND")), (1, 7), "{codes:?}");
    assert_eq!(names(&root), ["@lock"]);
}

/// SEC-5: userns の子を fork できない（複数スレッドの）呼び出しは、名前を外す前に断る。
#[test]
fn sec5_4950_subordinate_remove_needs_a_single_thread() {
    let (d, _guard) = scratch("threads");
    let root = d.join("volumes");
    let store = open(&root).expect("open");
    create(&store, "db").expect("create");
    attach(&store, "c1", "db", "/data").expect("attach");
    let ids = crate::oci_runtime::SubordinateIdSource::system(None).expect("ids");
    let store = store.with_removal_privilege(ImageRootfsPrivilege::SubordinateIds(ids));
    // 試験の枠組みによらず 2 本以上にする（送信側を持つ間、相手のスレッドは終わらない）。
    let (hold, wait) = std::sync::mpsc::channel::<()>();
    let other = std::thread::spawn(move || wait.recv().is_err());
    assert_err(
        remove(&store, "db", true),
        "FAILED_PRECONDITION",
        "removing a volume with subordinate ids requires a single-threaded process",
    );
    drop(hold);
    assert!(other.join().expect("join"));
    assert_eq!(names(&root), ["@lock", "db"]);
    assert_eq!(names(&root.join("db/_attachments")).len(), 1);
}

/// 既定のルートは利用者の plugin 置き場の隣。基点が決まらなければほかの場所へ落とさない。
#[test]
fn cri7_4950_default_root_is_next_to_the_user_plugin_dir() {
    let dir = |kind, path: &str| PluginSearchDir::new(kind, PathBuf::from(path));
    let system = dir(
        PluginDirKind::System,
        "/usr/libexec/fandhe-container/plugins",
    );
    let user = dir(
        PluginDirKind::User,
        "/home/u/.local/share/fandhe-container/plugins",
    );
    let root = VolumeRoot::from_plugin_dirs(&[system.clone(), user]).expect("root");
    assert_eq!(
        root.path(),
        Path::new("/home/u/.local/share/fandhe-container/volumes")
    );
    assert_err(
        VolumeRoot::from_plugin_dirs(&[system]),
        "FAILED_PRECONDITION",
        "volume root cannot be resolved; set XDG_DATA_HOME or HOME to an absolute path",
    );
    for bad in ["rel/volumes", "/a/../volumes"] {
        assert_err(
            VolumeRoot::from_path(Path::new(bad)),
            "INVALID_ARGUMENT",
            "volume root must be an absolute path without parent directory components",
        );
    }
}

/// CRI-7・REPAIR-12・#5924: 状態ルートを示せない `StateStore` では開かず、管理ルートも作らない。
#[test]
fn cri7_5924_open_requires_a_host_state_root() {
    use crate::traits::{
        CreateStateRequest, DeleteStateRequest, DeleteStateResponse, GetStateRequest,
        ListStateRequest, StateList, StateRecord, UpdateStateRequest,
    };

    /// `host_state_root` が既定（`None`）のままのストア。ほかの操作は使わない。
    struct Rootless;
    fn unused<T>() -> Result<T, TraitError> {
        Err(err(ErrorCode::Unimplemented, "unused"))
    }
    impl StateStore for Rootless {
        fn create(&self, _: &CreateStateRequest) -> Result<StateRecord, TraitError> {
            unused()
        }
        fn update(&self, _: &UpdateStateRequest) -> Result<StateRecord, TraitError> {
            unused()
        }
        fn get(&self, _: &GetStateRequest) -> Result<StateRecord, TraitError> {
            unused()
        }
        fn list(&self, _: &ListStateRequest) -> Result<StateList, TraitError> {
            unused()
        }
        fn delete(&self, _: &DeleteStateRequest) -> Result<DeleteStateResponse, TraitError> {
            unused()
        }
    }

    let (d, _guard) = scratch("no-state-root");
    let root = d.join("volumes");
    let opened = FileVolumeStore::open(
        &VolumeRoot::from_path(&root).expect("root"),
        &Rootless,
        Arc::default(),
    );
    assert_err(
        opened,
        "FAILED_PRECONDITION",
        "volume store requires a state store with a host state root",
    );
    assert_eq!(names(&d), Vec::<String>::new());
}

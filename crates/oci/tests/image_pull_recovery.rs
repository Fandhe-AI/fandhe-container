//! pull のクラッシュ復旧 GC の結合試験（OCI-7・TASK-183.11.2・#852）。
//!
//! 公開 API だけを通し、生きている pull は回収されず、drop された pull（クラッシュ相当）は
//! ステージングとリースが回収され、不在を確認できない残骸は残ることを具体値で照合する。

// Windows ホストは設計上 `ImageStore` を開けない（#4333・#2428 案 C。拒否は src/image_management/store.rs の試験が照合）ため unix に限る。
#![cfg(unix)]

use std::fs;
use std::path::PathBuf;

use fandhe_container_oci::image_management::{ImageStore, PULL_LOCK_FILE_NAME, PullId};
use fandhe_container_oci::reference::Digest;
use sha2::{Digest as _, Sha256};

fn sha_of(data: &[u8]) -> Digest {
    let mut hex = String::new();
    for b in Sha256::digest(data) {
        hex.push_str(&format!("{b:02x}"));
    }
    Digest::parse(&format!("sha256:{hex}")).expect("digest")
}

fn pid(s: &str) -> PullId {
    PullId::new(s).expect("pull id")
}

struct Root(PathBuf);

impl Root {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("fc-oci-rec-it-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("blobs").join("sha256")).expect("mkdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        Root(p)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// OCI-7: live は残り、drop した pull は回収され、ロックファイルの無い残骸は残る。
#[test]
fn oci7_recovery_reclaims_only_confirmed_absent_pulls() {
    let root = Root::new("mixed");
    let data = b"cached-layer";
    let dg = sha_of(data);
    let hex = dg.as_str().trim_start_matches("sha256:").to_string();
    fs::write(root.0.join("blobs").join("sha256").join(&hex), data).expect("blob");
    let store = ImageStore::open(&root.0).expect("open");

    let mut live = store.begin_pull(pid("live")).expect("begin live");
    let _t = live.lease_existing_blob(&dg).expect("lease live");

    let dropped_dir = {
        let mut s = store.begin_pull(pid("crashed")).expect("begin crashed");
        let _t2 = s.lease_existing_blob(&dg).expect("lease crashed");
        s.staging_dir().to_path_buf()
    };
    let orphan = root.0.join("staging").join("orphan");
    fs::create_dir_all(&orphan).expect("orphan");
    fs::write(orphan.join("aa"), b"x").expect("orphan file");

    let r = store.recover_stale_pulls().expect("recover");
    assert_eq!(r.reclaimed(), &[pid("crashed")]);
    assert_eq!(r.released_leases(), &[(pid("crashed"), 1)]);
    assert_eq!(r.kept_live(), &[pid("live")]);
    assert_eq!(r.kept_undetermined(), &[pid("orphan")]);
    assert!(r.failed().is_empty());
    assert!(!dropped_dir.exists());
    assert!(orphan.join("aa").exists());
    assert!(live.staging_dir().join(PULL_LOCK_FILE_NAME).exists());
    let leases = store.lock().expect("lock").blob_references(&dg).leases;
    assert_eq!(leases, vec![pid("live")]);

    // 2 回目は何も回収しない（冪等）。
    let again = store.recover_stale_pulls().expect("recover again");
    assert!(again.reclaimed().is_empty());
    live.abort().expect("abort live");
}

/// `path` を指す、このプロセスの fd の複製（同じ OFD。`flock` を共有する）を安全な API だけで作る。
///
/// macOS の `/dev/fd/N` の open は `dup(N)` と同じで、OFD を共有する。Linux の `/proc/self/fd/N` は開き直しで
/// 別の OFD になり代役にならないため、この手段は macOS だけで使える。
#[cfg(target_os = "macos")]
fn duplicate_own_fd_of(path: &std::path::Path) -> fs::File {
    use std::os::unix::fs::MetadataExt;
    let want = fs::metadata(path).expect("stat lock file");
    let same = |m: &fs::Metadata| m.dev() == want.dev() && m.ino() == want.ino();
    let mut found: Vec<fs::File> = fs::read_dir("/dev/fd")
        .expect("read /dev/fd")
        .filter_map(|e| {
            let path = e.expect("fd entry").path();
            fs::OpenOptions::new().write(true).open(path).ok()
        })
        .filter(|f| f.metadata().is_ok_and(|m| same(&m)))
        .collect();
    assert_eq!(found.len(), 1, "the session must hold exactly one lock fd");
    found.remove(0)
}

/// OCI-7・REPAIR-5（#5782）: 終わった pull のロックを指す複製 fd（他スレッドの spawn が fork した子の代役）が残って
/// いても、次の回収がステージングとリースを回収する。生きている間は残す。
///
/// macOS だけの理由は [`duplicate_own_fd_of`]。解放のコードは OS で分かれず、Linux では `pull_recovery` の単体試験
/// `oci7_repair5_5782_*` が同じ条件を照合する。
#[cfg(target_os = "macos")]
#[test]
fn oci7_repair5_5782_recovery_reclaims_ended_pull_while_duplicate_lock_fd_is_open() {
    let root = Root::new("dup5782");
    let data = b"cached-layer";
    let dg = sha_of(data);
    let hex = dg.as_str().trim_start_matches("sha256:");
    fs::write(root.0.join("blobs").join("sha256").join(hex), data).expect("blob");
    let store = ImageStore::open(&root.0).expect("open");
    let leases = || store.lock().expect("lock").blob_references(&dg).leases;

    let mut session = store.begin_pull(pid("p1")).expect("begin");
    let _ticket = session.lease_existing_blob(&dg).expect("lease");
    let staging = session.staging_dir().to_path_buf();
    let dup = duplicate_own_fd_of(&staging.join(PULL_LOCK_FILE_NAME));

    let live = store.recover_stale_pulls().expect("recover while live");
    assert_eq!(live.kept_live(), &[pid("p1")]);
    assert_eq!(live.reclaimed(), &[]);
    assert_eq!(leases(), vec![pid("p1")]);

    drop(session);
    let ended = store.recover_stale_pulls().expect("recover after end");
    assert_eq!(ended.kept_live(), &[]);
    assert_eq!(ended.reclaimed(), &[pid("p1")]);
    assert_eq!(ended.released_leases(), &[(pid("p1"), 1)]);
    assert!(!staging.exists());
    assert_eq!(leases(), vec![]);
    drop(dup);
}

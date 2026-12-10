//! 展開済み rootfs の回収の結合試験（OCI-7・SEC-5・#5395）。
//!
//! 公開 API だけを通し、manifest と pull のリースが木を守ること、どちらも外れた後の回収で木が消えることを照合する。

// Windows ホストは設計上 `ImageStore` を開けない（#4333・#2428 案 C）ため unix に限る。
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use fandhe_container_oci::image_management::{
    BlobReuse, ImageRmOptions, ImageRmTarget, ImageStore, ManifestComposition, PullId,
    PullPublishRequest, ReclaimEntry, RootfsReclaim, StoppedContainers,
};
use fandhe_container_oci::reference::Digest;
use sha2::{Digest as _, Sha256};

fn sha_of(data: &[u8]) -> Digest {
    let mut hex = String::new();
    for b in Sha256::digest(data) {
        hex.push_str(&format!("{b:02x}"));
    }
    Digest::parse(&format!("sha256:{hex}")).expect("digest")
}

fn hex(d: &Digest) -> String {
    d.as_str().trim_start_matches("sha256:").to_string()
}

struct Root(PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `<root>/rootfs/sha256/<hex>/{rootfs/etc/f, unpack-record}`（公開済みの木の形）を作る。
fn tree(root: &Path, hex: &str) -> PathBuf {
    let entry = root.join("rootfs").join("sha256").join(hex);
    fs::create_dir_all(entry.join("rootfs").join("etc")).expect("tree");
    fs::write(entry.join("rootfs").join("etc").join("f"), b"x").expect("file");
    fs::write(entry.join("unpack-record"), b"r").expect("record");
    entry
}

fn reclaim(store: &ImageStore) -> RootfsReclaim {
    store
        .reclaim_unused_rootfs(&mut |e: &ReclaimEntry<'_>| e.remove_rootfs())
        .expect("reclaim")
}

/// OCI-7・SEC-5・#5395: manifest の config とリースの間は残り、両方が外れた後の回収で消える。
#[test]
fn oci7_5395_reclaim_keeps_trees_until_manifest_and_lease_are_gone() {
    let root = Root(std::env::temp_dir().join(format!("fc-oci-reclaim-it-{}", std::process::id())));
    let _ = fs::remove_dir_all(&root.0);
    fs::create_dir_all(root.0.join("blobs").join("sha256")).expect("mkdir");
    fs::set_permissions(&root.0, fs::Permissions::from_mode(0o700)).expect("chmod");
    let store = ImageStore::open(&root.0).expect("open");

    let cfg = sha_of(b"config");
    let layer = sha_of(b"layer");
    let manifest = sha_of(b"manifest");
    let mut s = store
        .begin_pull(PullId::new("it-1").expect("id"))
        .expect("begin");
    for (d, data) in [(&cfg, &b"config"[..]), (&layer, &b"layer"[..])] {
        let mut w = s.open_staged_blob(d).expect("writer");
        std::io::Write::write_all(&mut w, data).expect("write");
        w.commit().expect("commit");
        s.verify_staged_blob(d, 1024).expect("verify");
    }
    let comp = ManifestComposition::new(cfg.clone(), vec![layer.clone()]).expect("comp");
    s.publish(PullPublishRequest::new(manifest.clone(), comp))
        .expect("publish");

    let kept = tree(&root.0, &hex(&cfg));
    let orphan_hex = "ab".repeat(32);
    let orphan = tree(&root.0, &orphan_hex);
    let out = reclaim(&store);
    assert_eq!(out.detached, vec![orphan_hex.clone()]);
    assert_eq!(out.removed, vec![orphan_hex]);
    assert_eq!(out.failed, vec![]);
    assert!(!orphan.exists());
    assert!(kept.join("rootfs").join("etc").join("f").is_file());

    // 別の pull が config にリースを付けた後で image rm しても、リースの間は残る。
    let mut p2 = store
        .begin_pull(PullId::new("it-2").expect("id"))
        .expect("begin");
    assert!(matches!(
        p2.lease_existing_blob(&cfg).expect("lease"),
        BlobReuse::Leased(_)
    ));
    {
        let mut g = store.lock().expect("lock");
        g.execute_image_rm(
            store.root(),
            &ImageRmTarget::Manifest(manifest),
            &ImageRmOptions::default(),
            &StoppedContainers::new(),
        )
        .expect("rm");
        assert_eq!(g.manifests().count(), 0);
    }
    assert_eq!(reclaim(&store), RootfsReclaim::default());
    assert!(kept.join("unpack-record").is_file());

    p2.abort().expect("abort");
    let out = reclaim(&store);
    assert_eq!(
        (out.detached, out.removed, out.failed),
        (vec![hex(&cfg)], vec![hex(&cfg)], vec![])
    );
    assert!(!kept.exists());
    assert_eq!(
        fs::read_dir(root.0.join("rootfs").join("reclaim"))
            .expect("reclaim dir")
            .count(),
        0
    );
}

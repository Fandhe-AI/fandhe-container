//! 展開済み rootfs の回収の結合試験（OCI-7・SEC-5・#5395）。
//!
//! 公開 API だけを通し、次を照合する。
//! - manifest と pull のリースが木を守り、どちらも外れた後の回収で木が消える
//! - コンテナ参照のある木は image rm（実行中・停止中＋force）の後も残り、参照を外して消した後に消える
//! - 別プロセスの回収の間は待たずに `busy` で返し、そのプロセスが落ちた後の回収が残骸ごと片付ける
//! - `rootfs/`・`sha256/`・`reclaim/` が group から書ければ、木も記録も残して `FailedPrecondition` で返す（#5426）
//! - 走査の上限を超えた回も見た分を外して消し、次の回が先へ進む（#5426）
//!
//! 待ちにはすべて期限を置く（REPAIR-5）。

// 全項目が `ImageStore` を使い、Windows ホストは設計上それを開けない（#4333・#2428 案 C）ため unix に限る。
#![cfg(unix)]

#[path = "support/test_root.rs"]
mod test_root;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use fandhe_container_oci::error::OciErrorCode;
use fandhe_container_oci::image_management::{
    BlobReuse, ContainerRefId, ImageRmKind, ImageRmOptions, ImageRmTarget, ImageStore,
    ManifestComposition, PullId, PullPublishRequest, ReclaimEntry, RootfsReclaim,
    StoppedContainers,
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

/// SEC-1・SEC-5・OCI-7・#5426: 置き場（`rootfs/`・`sha256/`・`reclaim/`）のどれかが group から書ければ
/// （`ensure_rootfs` と同じ条件）、注入口を呼ばず、`sha256/` の木も `reclaim/` の残骸も記録ごと残して
/// `FailedPrecondition` で返す。権限を 0700 に戻した後の回収は両方を片付ける。
#[test]
fn sec5_5426_reclaim_keeps_trees_when_store_dirs_are_group_writable() {
    use std::os::unix::fs::PermissionsExt as _;
    let chmod = |p: &Path, mode: u32| {
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).expect("chmod");
    };
    for (i, sub) in ["rootfs", "rootfs/sha256", "rootfs/reclaim"]
        .into_iter()
        .enumerate()
    {
        let root = test_root::test_root("fc-oci-reclaim-it", &format!("perm{i}"));
        let store = ImageStore::open(&root).expect("open");
        let orphan_hex = "cd".repeat(32);
        let orphan = tree(&root, &orphan_hex);
        // `reclaim/` の残骸（前の回収が消し終える前に落ちた形）。
        let residue_hex = "ce".repeat(32);
        let reclaim_dir = root.join("rootfs").join("reclaim");
        fs::create_dir_all(&reclaim_dir).expect("reclaim");
        fs::rename(tree(&root, &residue_hex), reclaim_dir.join(&residue_hex)).expect("residue");
        let residue = reclaim_dir.join(&residue_hex);
        for d in ["rootfs", "rootfs/sha256", "rootfs/reclaim"] {
            chmod(&root.join(d), 0o700);
        }
        let dir = root.join(sub);
        chmod(&dir, 0o770);

        let mut called = 0;
        let err = store
            .reclaim_unused_rootfs(&mut |_: &ReclaimEntry<'_>| {
                called += 1;
                Ok(())
            })
            .expect_err(sub);
        assert_eq!(err.code(), OciErrorCode::FailedPrecondition, "{sub}");
        assert_eq!(called, 0, "{sub}");
        for kept in [&orphan, &residue] {
            assert!(kept.join("unpack-record").is_file(), "{sub}");
            assert!(kept.join("rootfs").join("etc").join("f").is_file(), "{sub}");
        }

        chmod(&dir, 0o700);
        let out = reclaim(&store);
        assert_eq!(out.detached, vec![orphan_hex.clone()], "{sub}");
        assert_eq!(out.removed, vec![orphan_hex, residue_hex], "{sub}");
        assert!(!orphan.exists() && !residue.exists(), "{sub}");
    }
}

/// 回収の上限を `limit` にして 1 回まわす（試験のための口）。
fn reclaim_with_limit(store: &ImageStore, limit: usize) -> RootfsReclaim {
    store
        .reclaim_unused_rootfs_with_limit(&mut |e: &ReclaimEntry<'_>| e.remove_rootfs(), limit)
        .expect("reclaim")
}

/// `sha256/` の木を `reclaim/` へ移した残骸（前の回収が消し終える前に落ちた形）を作る。
fn residue(root: &Path, hex: &str) -> PathBuf {
    let reclaim_dir = root.join("rootfs").join("reclaim");
    fs::create_dir_all(&reclaim_dir).expect("reclaim");
    let to = reclaim_dir.join(hex);
    fs::rename(tree(root, hex), &to).expect("residue");
    to
}

/// OCI-7・REPAIR-4・#5426: 走査の上限を超えた回も、見た分だけを外して消し、次の回が残りを消す。
/// 件数は列挙の順に依らない形にする（打ち切るのは片方の置き場だけ。生きている木は打ち切らない置き場に置く）。
#[test]
fn oci7_repair4_5426_reclaim_progresses_past_the_scan_limit() {
    use std::os::unix::fs::PermissionsExt as _;
    let chmod = |p: &Path| {
        fs::set_permissions(p, fs::Permissions::from_mode(0o700)).expect("chmod");
    };

    // `reclaim/` を打ち切る: 上限 3、`sha256/` は manifest の config の木と孤児 1、`reclaim/` は残骸 4。
    let root = test_root::test_root("fc-oci-reclaim-it", "limit-reclaim");
    let store = ImageStore::open(&root).expect("open");
    let cfg = sha_of(b"limit-config");
    let layer = sha_of(b"limit-layer");
    let mut s = store
        .begin_pull(PullId::new("it-limit").expect("id"))
        .expect("begin");
    for (d, data) in [(&cfg, &b"limit-config"[..]), (&layer, &b"limit-layer"[..])] {
        let mut w = s.open_staged_blob(d).expect("writer");
        std::io::Write::write_all(&mut w, data).expect("write");
        w.commit().expect("commit");
        s.verify_staged_blob(d, 1024).expect("verify");
    }
    let comp = ManifestComposition::new(cfg.clone(), vec![layer]).expect("comp");
    s.publish(PullPublishRequest::new(sha_of(b"limit-manifest"), comp))
        .expect("publish");
    let kept = tree(&root, &hex(&cfg));
    let orphan = "e0".repeat(32);
    tree(&root, &orphan);
    let residues: Vec<String> = (1..=4).map(|n| format!("e{n}").repeat(32)).collect();
    for r in &residues {
        residue(&root, r);
    }
    for d in ["rootfs", "rootfs/sha256", "rootfs/reclaim"] {
        chmod(&root.join(d));
    }
    let mut all = vec![orphan.clone()];
    all.extend(residues);

    // 1 回目: `sha256/` は 2 件で打ち切らず孤児を外す。`reclaim/` は 5 件のうち 3 件だけを消す。
    let first = reclaim_with_limit(&store, 3);
    assert_eq!(first.detached, vec![orphan]);
    assert_eq!(first.removed.len(), 3);
    assert_eq!(first.failed, vec![]);
    // 2 回目: 残りの 2 件を消す。3 回目は何もしない。
    let second = reclaim_with_limit(&store, 3);
    assert_eq!(second.detached, Vec::<String>::new());
    assert_eq!(second.removed.len(), 2);
    assert_eq!(second.failed, vec![]);
    assert_eq!(reclaim_with_limit(&store, 3), RootfsReclaim::default());
    let mut removed = [first.removed, second.removed].concat();
    removed.sort();
    assert_eq!(removed, all);
    let reclaim_dir = root.join("rootfs").join("reclaim");
    assert_eq!(fs::read_dir(&reclaim_dir).expect("reclaim").count(), 0);
    assert!(kept.join("rootfs").join("etc").join("f").is_file());
    assert!(kept.join("unpack-record").is_file());

    // `sha256/` を打ち切る: 上限 2、孤児 3。1 回目は 2 件を外して消し、2 回目が残りの 1 件を片付ける。
    let root = test_root::test_root("fc-oci-reclaim-it", "limit-sha256");
    let store = ImageStore::open(&root).expect("open");
    let orphans: Vec<String> = (1..=3).map(|n| format!("f{n}").repeat(32)).collect();
    for o in &orphans {
        tree(&root, o);
    }
    for d in ["rootfs", "rootfs/sha256"] {
        chmod(&root.join(d));
    }
    let first = reclaim_with_limit(&store, 2);
    assert_eq!((first.detached.len(), first.removed.len()), (2, 2));
    assert_eq!(first.detached, first.removed);
    assert_eq!(first.failed, vec![]);
    let second = reclaim_with_limit(&store, 2);
    assert_eq!(second.detached, second.removed);
    assert_eq!(second.failed, vec![]);
    assert_eq!(reclaim_with_limit(&store, 2), RootfsReclaim::default());
    let mut removed = [first.removed, second.removed].concat();
    removed.sort();
    assert_eq!(removed, orphans);
    let sha = root.join("rootfs").join("sha256");
    assert_eq!(fs::read_dir(&sha).expect("sha256").count(), 0);
}

/// OCI-7・SEC-5・#5395: manifest の config とリースの間は残り、両方が外れた後の回収で消える。
#[test]
fn oci7_5395_reclaim_keeps_trees_until_manifest_and_lease_are_gone() {
    let root = test_root::test_root("fc-oci-reclaim-it", "keep");
    let store = ImageStore::open(&root).expect("open");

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

    let kept = tree(&root, &hex(&cfg));
    let orphan_hex = "ab".repeat(32);
    let orphan = tree(&root, &orphan_hex);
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
        fs::read_dir(root.join("rootfs").join("reclaim"))
            .expect("reclaim dir")
            .count(),
        0
    );
}

/// OCI-7・SEC-5・#5395: 走っているコンテナが下位層に使う木は、image rm の拒否・停止中の `--force`
/// （タグだけ外す）の後の回収でも残り、参照を外して image rm した後の回収で消える。
/// 回収はコンテナ参照を manifest の config として守る（rootfs_reclaim.rs の live の計算）ため、その前提の回帰試験。
#[test]
fn oci7_sec5_5395_reclaim_keeps_trees_referenced_by_containers() {
    let root = test_root::test_root("fc-oci-reclaim-it", "container");
    let store = ImageStore::open(&root).expect("open");
    let cfg = sha_of(b"config-c");
    let layer = sha_of(b"layer-c");
    let manifest = sha_of(b"manifest-c");
    let mut s = store
        .begin_pull(PullId::new("it-c").expect("id"))
        .expect("begin");
    for (d, data) in [(&cfg, &b"config-c"[..]), (&layer, &b"layer-c"[..])] {
        let mut w = s.open_staged_blob(d).expect("writer");
        std::io::Write::write_all(&mut w, data).expect("write");
        w.commit().expect("commit");
        s.verify_staged_blob(d, 1024).expect("verify");
    }
    let comp = ManifestComposition::new(cfg.clone(), vec![layer]).expect("comp");
    s.publish(PullPublishRequest::new(manifest.clone(), comp))
        .expect("publish");
    let kept = tree(&root, &hex(&cfg));
    let id = ContainerRefId::new("c-1").expect("id");
    store.register_container_ref(&id, &manifest).expect("ref");
    store.bind_container_ref(&id).expect("bind");
    let rm = |opts: &ImageRmOptions, stopped: &StoppedContainers| {
        store.lock().expect("lock").execute_image_rm(
            store.root(),
            &ImageRmTarget::Manifest(manifest.clone()),
            opts,
            stopped,
        )
    };

    // 実行中: force でも拒否し、回収は何も外さない。
    rm(&ImageRmOptions::force(), &StoppedContainers::new()).expect_err("in use");
    assert_eq!(reclaim(&store), RootfsReclaim::default());
    assert!(kept.join("rootfs").join("etc").join("f").is_file());

    // 停止中＋force: タグだけ外し manifest は残るため、回収の後も木は残る。
    let mut stopped = StoppedContainers::new();
    stopped.insert(id.clone());
    let out = rm(&ImageRmOptions::force(), &stopped).expect("untag");
    assert_eq!(out.kind, ImageRmKind::UntagOnly);
    assert_eq!(reclaim(&store), RootfsReclaim::default());
    assert!(kept.join("unpack-record").is_file());

    // 参照を外して消すと、次の回収で木が消える。
    store.release_container_ref(&id).expect("release");
    let out = rm(&ImageRmOptions::default(), &StoppedContainers::new()).expect("rm");
    assert_eq!(out.kind, ImageRmKind::Deleted);
    let out = reclaim(&store);
    assert_eq!(
        (out.detached, out.removed, out.failed),
        (vec![hex(&cfg)], vec![hex(&cfg)], vec![])
    );
    assert!(!kept.exists());
}

const CHILD_TEST: &str = "oci7_5395_reclaim_child_stops_mid_removal";
const ROOT_ENV: &str = "FC_OCI_RECLAIM_TEST_ROOT";
const DEADLINE: Duration = Duration::from_secs(30);

/// 子側: 回収の削除の途中（外し終えた後・消す前）で ready を書き、kill されるのを待つ。
/// 環境変数が無ければ何もしない。期限を過ぎたら自分で終わる（親が落ちたときの孤児化を防ぐ）。
#[test]
fn oci7_5395_reclaim_child_stops_mid_removal() {
    let Some(root) = std::env::var_os(ROOT_ENV).map(PathBuf::from) else {
        return;
    };
    let store = ImageStore::open(&root).expect("open");
    let _ = store.reclaim_unused_rootfs(&mut |_: &ReclaimEntry<'_>| {
        fs::write(root.join("ready"), b"").expect("ready");
        let deadline = Instant::now() + DEADLINE;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    });
}

/// 子を kill し、`try_wait` のポーリングで期限内に回収する。
fn kill_and_reap(child: &mut std::process::Child) -> Result<(), String> {
    child
        .kill()
        .map_err(|e| format!("kill child failed: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => {}
            Err(e) => return Err(format!("try_wait child failed: {e}")),
        }
        if Instant::now() >= deadline {
            return Err("child was not reaped within the deadline after kill".to_string());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// OCI-7・SEC-5・#5395: 別プロセスの回収の間は `busy` で返して何も外さず、そのプロセスが削除の途中で
/// kill された後の回収が、残った退避と新しい孤児の両方を消す。
#[test]
fn oci7_5395_reclaim_serializes_across_processes_and_cleans_after_kill() {
    let root = test_root::test_root("fc-oci-reclaim-it", "serial");
    drop(ImageStore::open(&root).expect("open"));
    let first = "c1".repeat(32);
    let second = "c2".repeat(32);
    tree(&root, &first);
    let mut child = Command::new(std::env::current_exe().expect("exe"))
        .args(["--exact", CHILD_TEST, "--test-threads=1", "--no-capture"])
        .env(ROOT_ENV, &*root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");

    let result = std::panic::catch_unwind(|| {
        let ready = root.join("ready");
        let deadline = Instant::now() + DEADLINE;
        while !ready.exists() {
            assert!(
                Instant::now() < deadline,
                "child did not reach removal in time"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let store = ImageStore::open(&root).expect("open");
        let fresh = tree(&root, &second);
        let out = reclaim(&store);
        assert_eq!(
            out,
            RootfsReclaim {
                busy: true,
                ..RootfsReclaim::default()
            }
        );
        assert!(fresh.join("unpack-record").is_file());
        let residue = root.join("rootfs").join("reclaim").join(&first);
        assert!(residue.join("rootfs").join("etc").join("f").is_file());
    });
    let reaped = kill_and_reap(&mut child);
    if let Err(p) = result {
        std::panic::resume_unwind(p);
    }
    reaped.expect("reap");

    let store = ImageStore::open(&root).expect("open");
    let out = reclaim(&store);
    assert!(!out.busy);
    assert_eq!(out.detached, vec![second.clone()]);
    assert_eq!(out.removed, vec![first, second]);
    assert_eq!(out.failed, vec![]);
    assert_eq!(
        fs::read_dir(root.join("rootfs").join("reclaim"))
            .expect("reclaim dir")
            .count(),
        0
    );
    assert_eq!(
        fs::read_dir(root.join("rootfs").join("sha256"))
            .expect("sha256 dir")
            .count(),
        0
    );
}

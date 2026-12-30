//! 消えた netns の番号が新しい netns に使い回されたときの、pin の解除の実機結合試験（NET-1・SEC-1・REPAIR-4・#6061・#6065）。
//!
//! - 新しい netns を作るのが、このプロセスのとき（#6061）と、別のプロセスのとき（#6065。子はこの実行ファイルの再入）を見る
//! - 前提: 新しい network・mount namespace の中の `CAP_SYS_ADMIN`・`CAP_NET_ADMIN` と、util-linux の `umount`。本物の root でも、
//!   `unshare -Urnm` の user namespace の中でもよい。無ければ skip せず失敗する。Linux のみ
//! - `#[ignore]` の理由: 実物の netns を mount するため、普段の CI（非特権・非特権 user namespace も制限）では作れない。
//!   実行の手順は `docs/verification/real-machine-tests.md`
//! - 番号の使い回しはカーネル任せで待てないので、試験専用の入口 `reuse_next_netns_id_for_test`・
//!   `reuse_netns_id_of_for_test`（feature `attach-fault-test-support`）で、古い記録へ番号を書いて起こす。
//!   作成と解除は公開 API を通す

#![cfg(target_os = "linux")]

#[path = "support/exclusive_dir.rs"]
mod exclusive_dir;
#[path = "../../core/tests/support/reap.rs"]
mod reap;

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use fandhe_container_net::error::NetErrorCode;
use fandhe_container_net::instrument::{NetOpRecorder, NoopNetOpRecorder};
use fandhe_container_net::netlink_route::NetlinkRouteSocket;
use fandhe_container_net::netns::{
    ContainerNetns, reuse_netns_id_of_for_test, reuse_next_netns_id_for_test, unpin_path,
};
use fandhe_container_net::network::{EndpointId, FailedAttachClaim, reclaim_failed_attach};
use fandhe_container_net::network_mode::none::{
    NoneModeContainer, NoneModeSpec, create_none_netns, release_none_netns,
};
use fandhe_container_net::nftables_batch::NetlinkNetfilterSocket;

/// 番号を書く入口はプロセスで 1 つなので、このプロセスで pin を作る試験を 1 本ずつ動かす。
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// 子役へ渡す pin の置き場。
const CHILD_DIR_ENV: &str = "FANDHE_PIN_REUSE_CHILD_DIR";

fn create(dir: &Path, name: &str) -> NoneModeContainer<ContainerNetns> {
    let recorder: Arc<dyn NetOpRecorder> = Arc::new(NoopNetOpRecorder);
    let spec = NoneModeSpec::new(EndpointId::new(name).unwrap(), dir.to_path_buf()).unwrap();
    create_none_netns(&spec, Duration::from_secs(10), &recorder)
        .unwrap_or_else(|e| panic!("create {name} failed at {:?}: {}", e.step, e.error))
}

/// このプロセスが作った pin `old` の netns を、このプロセスの外で umount する。pin ファイルとメモリの記録だけが残る。
fn create_then_lose_mount(dir: &Path) -> PathBuf {
    let old = create(dir, "old");
    let old_pin = old.netns_path.clone();
    let status = reap::run_within(Command::new("umount").arg(&old_pin), reap::reap_within());
    assert!(status.unwrap().success(), "umount of the old pin failed");
    drop(old);
    assert_eq!(std::fs::read(&old_pin).unwrap(), b"");
    old_pin
}

/// 古い pin の記録と同じ番号を持つ新しい pin を解除でき、pin ファイルが残った古い pin も解除をやり直せる。
#[test]
#[ignore = "mounts real netns pins; run inside `unshare --net --mount` as root, see docs/verification/real-machine-tests.md"]
fn net1_sec1_repair4_6061_unpin_survives_a_reused_netns_id() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let dir = exclusive_dir::create("fandhe-pin-reuse-test").unwrap();
    let ledger = dir.join(".owned");
    let old_pin = create_then_lose_mount(&dir);

    reuse_next_netns_id_for_test(&old_pin).unwrap();
    let new = create(&dir, "new");
    let new_pin = new.netns_path.clone();
    let mounted = std::fs::metadata(&new_pin).unwrap();
    let held = std::fs::File::from(new.netns.fd().try_clone_to_owned().unwrap());
    let held = held.metadata().unwrap();
    assert_eq!((mounted.dev(), mounted.ino()), (held.dev(), held.ino()));

    let released = release_none_netns(new).map_err(|e| e.error.to_string());
    assert_eq!(released, Ok(()));
    assert!(!new_pin.exists() && !ledger.join("new").exists());

    assert!(old_pin.exists() && ledger.join("old").exists());
    assert_eq!(unpin_path(&old_pin).map_err(|e| e.to_string()), Ok(()));
    assert!(!old_pin.exists() && !ledger.join("old").exists());

    std::fs::remove_dir_all(&dir).unwrap();
}

/// 子役: 環境変数の置き場に pin `foreign` を作り、外さずに終わる。環境変数が無ければ何もしない。
#[test]
#[ignore = "child role of the net1_sec1_repair4_6065 tests"]
fn net1_6065_child_creates_the_foreign_pin() {
    if let Some(dir) = std::env::var_os(CHILD_DIR_ENV) {
        drop(create(Path::new(&dir), "foreign"));
    }
}

/// 別のプロセスが作り、このプロセスに残る古い記録と同じ番号を引いた pin。
struct ForeignPin {
    pin: PathBuf,
    ledger: PathBuf,
    /// 番号を引かれた側の、このプロセスの古い pin。
    old_pin: PathBuf,
}

impl ForeignPin {
    fn create(dir: &Path) -> Self {
        let old_pin = create_then_lose_mount(dir);
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--ignored", "--exact", "--test-threads=1"])
            .arg("net1_6065_child_creates_the_foreign_pin")
            .env(CHILD_DIR_ENV, dir);
        let status = reap::run_within(&mut child, Duration::from_secs(60));
        assert!(status.unwrap().success(), "the child failed");
        let foreign = Self {
            pin: dir.join("foreign"),
            ledger: dir.join(".owned").join("foreign"),
            old_pin,
        };
        // 所有記録の `ns=` は netns の番号なので、マウントされていれば見える番号と一致する。
        let (dev, ino, ledger) = foreign.state();
        assert!(ledger.contains(&format!("\nns={dev}:{ino}\n")), "{ledger}");
        reuse_netns_id_of_for_test(&foreign.old_pin, &foreign.pin).unwrap();
        foreign
    }

    /// パスに見える実体の番号（マウントが外れると変わる）と、所有記録の中身。
    fn state(&self) -> (u64, u64, String) {
        let m = std::fs::metadata(&self.pin).unwrap();
        let ledger = std::fs::read_to_string(&self.ledger).unwrap();
        (m.dev(), m.ino(), ledger)
    }

    /// この pin だけを含む正しい請求書で、公開の入口から回収する。
    fn reclaim(&self) {
        let ledger = self.state().2;
        let field = |key: &str| ledger.lines().find_map(|l| l.strip_prefix(key)).unwrap();
        let claim = FailedAttachClaim::from_record(&format!(
            "fandhe-net-attach-claim v1\nnetwork=reuse\nendpoint=foreign\ntoken=fandhe-net:reuse:1\n\
             generation={}\nveth=0\nnetns=1\npin={}:{}\nquarantine=0\n",
            "0a".repeat(16),
            field("file="),
            field("serial=")
        ))
        .unwrap();
        let route = NetlinkRouteSocket::open().unwrap();
        let nft = NetlinkNetfilterSocket::open().unwrap();
        let dir = self.pin.parent().unwrap();
        reclaim_failed_attach(&route, &nft, &claim, dir, Duration::from_secs(10))
            .unwrap_or_else(|e| panic!("reclaim failed at {:?}: {}", e.step, e.error));
        assert!(!self.pin.exists() && !self.ledger.exists());
    }
}

/// 識別子なしの解除は、古い記録と同じ番号を引いた別のプロセスの pin を umount せずに断る。
#[test]
#[ignore = "mounts real netns pins; run inside `unshare --net --mount` as root, see docs/verification/real-machine-tests.md"]
fn net1_sec1_repair4_6065_unpin_path_refuses_a_foreign_pin_before_umount() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let dir = exclusive_dir::create("fandhe-pin-foreign-test").unwrap();
    let foreign = ForeignPin::create(&dir);

    let before = foreign.state();
    let e = unpin_path(&foreign.pin).unwrap_err();
    assert_eq!(foreign.state(), before, "the refused unpin changed the pin");
    assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
    assert_eq!(
        e.message(),
        "path is not a netns pin created by this process"
    );

    // 所有記録を読めないときも、番号だけでは自分の pin と認めない。
    let aside = dir.join("ledger-aside");
    std::fs::rename(&foreign.ledger, &aside).unwrap();
    let e = unpin_path(&foreign.pin).unwrap_err();
    assert_eq!(
        e.message(),
        "netns pin has no valid ownership record",
        "{e}"
    );
    std::fs::rename(&aside, &foreign.ledger).unwrap();
    assert_eq!(foreign.state(), before, "the refused unpin changed the pin");

    foreign.reclaim();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 古い記録と同じ番号を引いた別のプロセスの pin を、正しい請求書で回収できる。古い pin の解除もやり直せる。
#[test]
#[ignore = "mounts real netns pins; run inside `unshare --net --mount` as root, see docs/verification/real-machine-tests.md"]
fn net1_sec1_repair4_6065_claim_reclaims_a_foreign_pin() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let dir = exclusive_dir::create("fandhe-pin-foreign-claim-test").unwrap();
    let foreign = ForeignPin::create(&dir);

    foreign.reclaim();
    assert_eq!(
        unpin_path(&foreign.old_pin).map_err(|e| e.to_string()),
        Ok(())
    );
    assert!(!foreign.old_pin.exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

//! 消えた netns の番号が新しい netns に使い回されたときの、pin の解除の実機結合試験（NET-1・SEC-1・REPAIR-4・#6061）。
//!
//! - 前提: 新しい network・mount namespace の中の `CAP_SYS_ADMIN`・`CAP_NET_ADMIN` と、util-linux の `umount`。本物の root でも、
//!   `unshare -Urnm` の user namespace の中でもよい。無ければ skip せず失敗する。Linux のみ
//! - `#[ignore]` の理由: 実物の netns を mount するため、普段の CI（非特権・非特権 user namespace も制限）では作れない。
//!   実行の手順は `docs/verification/real-machine-tests.md`
//! - 番号の使い回しはカーネル任せで待てないので、試験専用の入口 `reuse_next_netns_id_for_test`（feature
//!   `attach-fault-test-support`）で、本番の作成の途中に古い記録へ番号を書いて起こす。作成と解除は公開 API を通す

#![cfg(target_os = "linux")]

#[path = "support/exclusive_dir.rs"]
mod exclusive_dir;
#[path = "../../core/tests/support/reap.rs"]
mod reap;

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use fandhe_container_net::instrument::{NetOpRecorder, NoopNetOpRecorder};
use fandhe_container_net::netns::{ContainerNetns, reuse_next_netns_id_for_test, unpin_path};
use fandhe_container_net::network::EndpointId;
use fandhe_container_net::network_mode::none::{
    NoneModeContainer, NoneModeSpec, create_none_netns, release_none_netns,
};

fn create(dir: &Path, name: &str) -> NoneModeContainer<ContainerNetns> {
    let recorder: Arc<dyn NetOpRecorder> = Arc::new(NoopNetOpRecorder);
    let spec = NoneModeSpec::new(EndpointId::new(name).unwrap(), dir.to_path_buf()).unwrap();
    create_none_netns(&spec, Duration::from_secs(10), &recorder)
        .unwrap_or_else(|e| panic!("create {name} failed at {:?}: {}", e.step, e.error))
}

/// 古い pin の記録と同じ番号を持つ新しい pin を解除でき、pin ファイルが残った古い pin も解除をやり直せる。
#[test]
#[ignore = "mounts real netns pins; run inside `unshare --net --mount` as root, see docs/verification/real-machine-tests.md"]
fn net1_sec1_repair4_6061_unpin_survives_a_reused_netns_id() {
    let dir = exclusive_dir::create("fandhe-pin-reuse-test").unwrap();
    let ledger = dir.join(".owned");

    // 古い pin: netns がこのプロセスの外で umount され、pin ファイルとメモリの記録だけが残った。
    let old = create(&dir, "old");
    let old_pin = old.netns_path.clone();
    let status = reap::run_within(Command::new("umount").arg(&old_pin), reap::reap_within());
    assert!(status.unwrap().success(), "umount of the old pin failed");
    drop(old);
    assert_eq!(std::fs::read(&old_pin).unwrap(), b"");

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

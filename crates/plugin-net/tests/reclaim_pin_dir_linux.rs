//! 再起動後の plugin が、設定の置き場を取り違えて接続の失敗の請求書を消さないことの結合試験（NET-1・SEC-1・#6059）。
//!
//! `NetsetupNetwork` に本番の backend（`LinuxNetsetup`）と請求書の置き場をつないで、公開の `detach` から照合する。
//! root 不要で既定の集合で動く: pin は netns を mount する前の実物のファイルで表し、ホストの link は読むだけ。
#![cfg(target_os = "linux")]

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use fandhe_container_core::traits::{
    ContainerId, DetachRequest, ErrorCode, NetworkName, NetworkPlugin as _, TraitError,
};
use fandhe_container_plugin_net::netsetup::{LinuxNetsetup, NetsetupNetwork, ReclaimStore};

/// ホストに実在する veth と名前が重ならない endpoint。
const ENDPOINT: &str = "it6059-plugin-c1";

struct Root(PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn create(path: &Path, mode: u32) -> fs::File {
    let mut new = fs::OpenOptions::new();
    new.write(true).create_new(true).mode(mode);
    new.open(path).unwrap()
}

/// 状態ルートの請求書を読み直した plugin を、`netns_dir` を置き場に設定して起動し、切り離しを頼む。
fn restart_and_detach(state: &Path, netns_dir: &Path) -> Result<(), TraitError> {
    let store = ReclaimStore::open(state).unwrap();
    let backend = LinuxNetsetup::new(netns_dir.to_path_buf());
    let plugin = NetsetupNetwork::with_reclaim_store(backend, store, None).unwrap();
    let request = DetachRequest::new(
        NetworkName::new("it6059").unwrap(),
        ContainerId::new(ENDPOINT).unwrap(),
    );
    plugin.detach(&request).map(drop)
}

/// NET-1・SEC-1・#6059: 置き場の設定を変えて起動した plugin の切り離しは失敗し、請求書と元の pin を残す。設定を
/// 戻せば回収でき、請求書も消える。
#[test]
fn net1_6059_detach_with_another_directory_keeps_the_claim_and_the_pin() {
    let root = Root(std::env::temp_dir().join(format!("fc-pnet-6059-{}", std::process::id())));
    let [state, used, other] = ["state", "used", "other"].map(|d| root.0.join(d));
    for dir in [&root.0, &state, &used, &used.join(".owned"), &other] {
        mkdir(dir);
    }

    let (pin, owned) = (used.join(ENDPOINT), used.join(".owned").join(ENDPOINT));
    let file = create(&pin, 0o400).metadata().unwrap();
    let file = format!("{}:{}", file.dev(), file.ino());
    write!(
        create(&owned, 0o600),
        "fandhe-net-pin-owner v1\nendpoint={ENDPOINT}\nfile={file}\nns=-\nserial=7\n"
    )
    .unwrap();
    let dir = fs::metadata(&used).unwrap();
    let record = format!(
        "fandhe-net-attach-claim v3\nnetwork=it6059\nendpoint={ENDPOINT}\n\
         token=fandhe-net:it6059:1:0:0\ngeneration=00000000000000000000000000000001\n\
         veth=0\nnetns=1\npin={file}:7\nquarantine=0\npin-dir={}:{}\n",
        dir.dev(),
        dir.ino()
    );
    let store = ReclaimStore::open(&state).unwrap();
    store.save_attach(ENDPOINT, &record).unwrap();
    drop(store);
    let claim = state
        .join(".cri/net/pending-reclaim/attach")
        .join(format!("{ENDPOINT}.attach"));

    let e = restart_and_detach(&state, &other).unwrap_err();
    // 取り残しがある失敗は、分類を問わず `Internal` になる（元の分類は文言に入る）。
    assert_eq!(e.code(), ErrorCode::Internal);
    assert_eq!(
        e.message(),
        "netns directory differs from the one used at attach (FAILED_PRECONDITION); \
         1 resource(s) left behind"
    );
    assert_eq!(fs::read_to_string(&claim).unwrap(), record);
    assert!(pin.exists() && owned.exists());

    restart_and_detach(&state, &used).unwrap();
    assert!(!claim.exists() && !pin.exists() && !owned.exists());
}

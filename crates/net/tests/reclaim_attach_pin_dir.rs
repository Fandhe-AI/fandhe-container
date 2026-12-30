//! 接続の失敗で残った請求書の回収 `reclaim_failed_attach` が、pin を作った置き場を取り違えないことの結合試験
//! （NET-1・SEC-1・#6059）。
//!
//! 公開 API だけで、実物の netlink ソケットと置き場に対して照合する。root 不要で既定の集合で動く: pin は netns を
//! mount する前の実物のファイルで表し、ホストの link は読むだけ。Linux のみ。

#![cfg(target_os = "linux")]

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use fandhe_container_net::error::{NetError, NetErrorCode};
use fandhe_container_net::netlink_route::NetlinkRouteSocket;
use fandhe_container_net::network::{
    DeleteResource, DeleteStep, FailedAttachClaim, reclaim_failed_attach,
};
use fandhe_container_net::nftables_batch::NetlinkNetfilterSocket;

/// ホストに実在する veth と名前が重ならない endpoint。
const ENDPOINT: &str = "it6059-reclaim-c1";
const SERIAL: u64 = 7;
/// 今の起動ではない boot ID。
const OLD_BOOT: &str = "00000000-0000-4000-8000-000000000001";
const DIR_DIFFERS: &str = "netns directory differs from the one used at attach";
const NO_DIR: &str = "claim has no netns directory identity; netns pin not confirmed absent";

/// 接続時の置き場 `a` と、設定を変えた後の置き場 `b`。
struct Fixture {
    base: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir().join(format!("fc-pin-dir-it-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        for dir in ["", "a", "a/.owned", "b", "b/.owned"] {
            let path = base.join(dir);
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        Self { base }
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.base.join(name)
    }

    fn pin(&self, dir: &str) -> PathBuf {
        self.dir(dir).join(ENDPOINT)
    }

    /// netns を mount する前に落ちた接続の pin と所有記録を `dir` に置き、請求書の `pin=` の値を返す。
    fn put_pin(&self, dir: &str) -> String {
        let create = |path: &Path, mode| {
            let mut new = fs::OpenOptions::new();
            new.write(true).create_new(true).mode(mode);
            new.open(path).unwrap()
        };
        let meta = create(&self.pin(dir), 0o400).metadata().unwrap();
        let (dev, ino) = (meta.dev(), meta.ino());
        write!(
            create(&self.dir(dir).join(".owned").join(ENDPOINT), 0o600),
            "fandhe-net-pin-owner v1\nendpoint={ENDPOINT}\nfile={dev}:{ino}\nns=-\nserial={SERIAL}\n"
        )
        .unwrap();
        format!("{dev}:{ino}:{SERIAL}")
    }

    /// `dir` を請求書の `pin-dir=` の行にする。
    fn dir_line(&self, dir: &str) -> String {
        let meta = fs::metadata(self.dir(dir)).unwrap();
        format!("pin-dir={}:{}\n", meta.dev(), meta.ino())
    }

    /// 公開の入口から回収する。成功なら外したと報告した pin のパス、失敗なら原因を返す。
    fn reclaim(&self, record: &str, dir: &str) -> Result<PathBuf, NetError> {
        let claim = FailedAttachClaim::from_record(record).unwrap();
        assert_eq!(claim.to_record(), record);
        let route = NetlinkRouteSocket::open().unwrap();
        let nft = NetlinkNetfilterSocket::open().unwrap();
        let timeout = Duration::from_secs(10);
        match reclaim_failed_attach(&route, &nft, &claim, &self.dir(dir), timeout) {
            Ok(report) => match &report.removed[..] {
                [DeleteResource::Netns(p)] if report.leftover.is_empty() => Ok(p.clone()),
                _ => panic!("{report:?}"),
            },
            Err(e) => {
                assert_eq!(e.step, DeleteStep::UnpinNetns);
                assert!(e.report.removed.is_empty(), "{:?}", e.report);
                Err(e.error)
            }
        }
    }

    fn assert_refused(&self, record: &str, dir: &str, message: &str) {
        let e = self.reclaim(record, dir).expect_err(message);
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(e.message(), message);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

/// netns の pin だけを挙げた請求書。`tail` は版ごとに足す行。
fn record(version: u8, pin: &str, tail: &str) -> String {
    format!(
        "fandhe-net-attach-claim v{version}\nnetwork=it6059\nendpoint={ENDPOINT}\n\
         token=fandhe-net:it6059:1:0:0\ngeneration=00000000000000000000000000000001\n\
         veth=0\nnetns=1\npin={pin}\nquarantine=0\n{tail}"
    )
}

fn this_boot() -> String {
    let id = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    id.trim_end().to_owned()
}

/// NET-1・SEC-1・#6059: 別の置き場を渡した回収は、同名の pin が無くても回収済みと答えず、元の pin に触れない。
/// 正しい置き場なら回収でき、2 回目も成功する。
#[test]
fn net1_6059_reclaim_refuses_another_directory_and_keeps_the_pin() {
    let fx = Fixture::new("v3");
    let pin = fx.put_pin("a");
    let claim = record(3, &pin, &fx.dir_line("a"));

    fx.assert_refused(&claim, "b", DIR_DIFFERS);
    assert!(fx.pin("a").exists());

    for round in ["first", "second"] {
        assert_eq!(fx.reclaim(&claim, "a").expect(round), fx.pin("a"));
        assert!(!fx.pin("a").exists(), "{round}");
    }
}

/// NET-1・SEC-1・#6059: 置き場を控えていない請求書（v1・v2）は、pin が見つからなければ回収済みと答えない。pin が
/// あれば、所有記録との照合が置き場の証明になるので今までどおり外す。
#[test]
fn net1_6059_claim_without_directory_needs_the_pin_in_place() {
    let fx = Fixture::new("v1");
    let pin = fx.put_pin("a");
    for claim in [record(1, &pin, ""), record(1, "-", "")] {
        fx.assert_refused(&claim, "b", NO_DIR);
        assert!(fx.pin("a").exists());
    }
    let claim = record(1, &pin, "");
    assert_eq!(fx.reclaim(&claim, "a").unwrap(), fx.pin("a"));
    assert!(!fx.pin("a").exists());
}

/// NET-1・REPAIR-4・#6059: 再起動で置き場の識別子が変わっても、設定の置き場に同名の pin が無ければ回収できる。同じ
/// 起動の間と、同名の pin が残っているときは断る。
#[test]
fn net1_6059_reboot_does_not_leave_the_claim_stuck() {
    let fx = Fixture::new("v4");
    let pin = fx.put_pin("a");
    let claim = |boot: &str| {
        let tail = format!("{}boot-id={boot}\n", fx.dir_line("a"));
        record(4, &pin, &tail)
    };

    fx.assert_refused(&claim(&this_boot()), "b", DIR_DIFFERS);
    assert_eq!(fx.reclaim(&claim(OLD_BOOT), "b").unwrap(), fx.pin("b"));

    fx.put_pin("b");
    fx.assert_refused(&claim(OLD_BOOT), "b", DIR_DIFFERS);
    assert!(fx.pin("a").exists() && fx.pin("b").exists());

    // 置き場が同じなら、起動に依らず通常の照合で外れ、2 回目も成功する。
    for boot in [OLD_BOOT, &this_boot()] {
        assert_eq!(fx.reclaim(&claim(boot), "a").unwrap(), fx.pin("a"));
        assert!(!fx.pin("a").exists());
    }
}

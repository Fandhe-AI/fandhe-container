//! 請求書（接続の失敗で残った回収待ちの記録）の回収 `reclaim_attach_recorded` の結合試験
//! （NET-1・SEC-1・REPAIR-4・REPAIR-5・#5834）。
//!
//! 公開 API だけで、実物のストア・netlink ソケット・pin の置き場に対して回収・拒否・再実行を照合する。pin は netns を
//! mount する前の実物のファイルで表す。実物の veth と mount 済みの pin は `network_recorded_lifecycle_privileged` が見る。
//!
//! - 既定の集合: 権限なしで動く。pin だけを挙げる請求書を使い、ホストの link は読むだけ。非 root で流す（pin を消せない
//!   失敗は置き場の権限、表を読めない失敗は `CAP_NET_ADMIN` が無いことで起こす）
//! - `#[ignore]`: veth も挙げる請求書の回収。守りの表の照会に `CAP_NET_ADMIN` が要るので、`unshare -rn` で自分を起動し直す

#![cfg(target_os = "linux")]

use std::fs;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_container_net::error::{NetError, NetErrorCode};
use fandhe_container_net::instrument::{NetOpKind, NetOpOutcome, NetOpRecorder, NetOpSample};
use fandhe_container_net::netlink_route::{IpPrefix, NetlinkRouteSocket};
use fandhe_container_net::netns::ContainerNetns;
use fandhe_container_net::network::recorded::{RecordedError, reclaim_attach_recorded};
use fandhe_container_net::network::{
    DeleteResource, DeleteStep, EndpointId, FailedAttachClaim, NetworkDeleteError,
    NetworkDeleteReport, NetworkName, NetworkResourceNames, VethNames,
};
use fandhe_container_net::network_store::{NetworkDefinition, NetworkStore, RealizedRecord};
use fandhe_container_net::nftables_batch::NetlinkNetfilterSocket;

const NETWORK: &str = "it5834";
/// ホストに実在する veth と名前が重ならない endpoint。
const ENDPOINT: &str = "it5834-reclaim-c1";
const BRIDGE_TOKEN: &str = "fandhe-net:it5834:1:0:0";
const GENERATION: &str = "00000000000000000000000000000001";
const SERIAL: u64 = 7;
const TIMEOUT: Duration = Duration::from_secs(10);

type Reclaimed = Result<
    NetworkDeleteReport,
    RecordedError<Box<NetworkDeleteError<ContainerNetns>>, NetworkDeleteReport>,
>;

fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// `armed` のとき、次の netlink の往復（veth の照会）で請求書の置き場 `dir` を閉じる計測の受け口。
/// 置き場はそれより前に読まれるので、「資源を消した後に請求書を消せない」失敗を決まった位置で起こせる。
struct CloseClaims {
    dir: PathBuf,
    armed: AtomicBool,
}

impl NetOpRecorder for CloseClaims {
    fn record_net_op(&self, _: &NetOpSample) {
        if self.armed.swap(false, Ordering::SeqCst) {
            chmod(&self.dir, 0o500);
        }
    }
}

/// 回収 1 件ごとの結果を順に控える計測の受け口。
#[derive(Default)]
struct Outcomes(Mutex<Vec<NetOpOutcome>>);

impl NetOpRecorder for Outcomes {
    fn record_net_op(&self, sample: &NetOpSample) {
        if sample.kind() == NetOpKind::AttachReclaimRecorded {
            self.0.lock().unwrap().push(sample.outcome());
        }
    }
}

/// 請求書 1 件を持つ、作成済みのネットワーク 1 つ。
struct Fixture {
    base: PathBuf,
    close_claims: Arc<CloseClaims>,
    outcomes: Arc<Outcomes>,
    route: NetlinkRouteSocket,
    nft: NetlinkNetfilterSocket,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir().join(format!("fc-reclaim-it-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        for dir in ["", "store", "ns", "ns/.owned"] {
            mkdir(&base.join(dir));
        }
        let close_claims = Arc::new(CloseClaims {
            dir: base.join("store/@networks/it5834/pending-reclaim/attach"),
            armed: AtomicBool::new(false),
        });
        let fx = Self {
            base,
            route: NetlinkRouteSocket::open_with_recorder(close_claims.clone()).unwrap(),
            close_claims,
            outcomes: Arc::default(),
            nft: NetlinkNetfilterSocket::open().unwrap(),
        };
        let subnet = IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 24).unwrap();
        let store = NetworkStore::open(&fx.base.join("store")).unwrap();
        store
            .create(&NetworkDefinition::bridge(NETWORK, subnet).unwrap())
            .unwrap();
        let guard = store.lock_global_exclusive().unwrap();
        guard
            .lock_network(&NetworkName::new(NETWORK).unwrap())
            .unwrap()
            .commit_realized(&fx.realized())
            .unwrap();
        fx
    }

    /// 今のホストの世代の `realized`（`CreatedNetwork` は外から作れないため復号経由）。
    fn realized(&self) -> RealizedRecord {
        let names = NetworkResourceNames::derive(&NetworkName::new(NETWORK).unwrap()).unwrap();
        let host = self.nft.host_generation().unwrap();
        let netns = format!("{}:{}", host.netns().dev(), host.netns().ino());
        let mut text = String::from("FCREA1\n");
        for (k, v) in [
            ("name", NETWORK),
            ("bridge", names.bridge().as_str()),
            ("ifindex", "7"),
            ("token", BRIDGE_TOKEN),
            ("table", names.table().as_str()),
            ("table-handle", "42"),
            ("boot-id", host.boot_id()),
            ("netns", &netns),
            ("gateway", "10.0.0.1/24"),
            ("subnet", "10.0.0.0/24"),
        ] {
            text.push_str(&format!("{k} {}\n{v}\n", v.len()));
        }
        RealizedRecord::decode(text.as_bytes()).unwrap()
    }

    fn ns_dir(&self) -> PathBuf {
        self.base.join("ns")
    }
    fn pin(&self) -> PathBuf {
        self.ns_dir().join(ENDPOINT)
    }
    fn owned(&self) -> PathBuf {
        self.ns_dir().join(".owned").join(ENDPOINT)
    }

    /// netns を mount する前に落ちた接続の pin（空・0400）を置く。`token` があれば、その接続の所有記録も置く。
    fn put_pin(&self, token: Option<&str>) -> u64 {
        let create = |path: &Path, mode| {
            let mut new = fs::OpenOptions::new();
            new.write(true).create_new(true).mode(mode);
            new.open(path).unwrap()
        };
        let meta = create(&self.pin(), 0o400).metadata().unwrap();
        if let Some(token) = token {
            let (dev, ino) = (meta.dev(), meta.ino());
            write!(
                create(&self.owned(), 0o600),
                "fandhe-net-pin-owner v2\nendpoint={ENDPOINT}\nfile={dev}:{ino}\nns=-\nserial={SERIAL}\ntoken={token}\n"
            )
            .unwrap();
        }
        meta.ino()
    }

    /// 今の `ns` の識別子（`pin-dir` の値）。
    fn ns_id(&self) -> (u64, u64) {
        let ns = fs::metadata(self.ns_dir()).unwrap();
        (ns.dev(), ns.ino())
    }

    /// inode が `ino` の pin を今の `ns` に作った接続の請求書（v3）を保存する。`veth` なら veth も挙げる。
    fn save_claim(&self, ino: u64, veth: bool) {
        let record = v3_record(self.ns_id(), ino, 0);
        self.save_record(&match veth {
            true => record,
            false => record.replace("\nveth=1\n", "\nveth=0\n"),
        });
    }

    fn save_record(&self, record: &str) {
        let claim = FailedAttachClaim::from_record(record).unwrap();
        let store = NetworkStore::open(&self.base.join("store")).unwrap();
        let guard = store.lock_global_exclusive().unwrap();
        guard
            .lock_network(claim.network())
            .unwrap()
            .save_reclaim_attach(&claim)
            .unwrap();
    }

    /// ストアを開き直して回収する（別の起動からの再実行と同じ条件）。
    fn reclaim(&self, timeout: Duration) -> Reclaimed {
        let store =
            NetworkStore::open_with_recorder(&self.base.join("store"), self.outcomes.clone())
                .unwrap();
        let guard = store.lock_global_exclusive().unwrap();
        let network = guard
            .lock_network(&NetworkName::new(NETWORK).unwrap())
            .unwrap();
        reclaim_attach_recorded(
            &self.route,
            &self.nft,
            &network,
            &EndpointId::new(ENDPOINT).unwrap(),
            &self.ns_dir(),
            timeout,
        )
    }

    /// ここまでの回収の結果（1 回につき 1 件）。
    fn outcomes(&self) -> Vec<NetOpOutcome> {
        self.outcomes.0.lock().unwrap().clone()
    }

    /// (請求書, 所有記録, pin の inode)。無いものは `None`。
    fn left(&self) -> (Option<String>, Option<String>, Option<u64>) {
        (
            fs::read_to_string(self.close_claims.dir.join(ENDPOINT)).ok(),
            fs::read_to_string(self.owned()).ok(),
            fs::symlink_metadata(self.pin()).ok().map(|m| m.ino()),
        )
    }

    /// 回収が成功し、pin（`veth` なら veth も）を報告し、請求書・所有記録・pin が消えたことを確かめる。
    fn assert_reclaims(&self, case: &str, veth: bool) {
        let report = self
            .reclaim(TIMEOUT)
            .unwrap_or_else(|e| panic!("{case}: {e:?}"));
        let host = VethNames::derive(&EndpointId::new(ENDPOINT).unwrap()).unwrap();
        let host = veth.then(|| DeleteResource::Veth(host.host().clone()));
        let removed: Vec<_> = host
            .into_iter()
            .chain([DeleteResource::Netns(self.pin())])
            .collect();
        assert_eq!(report.removed, removed, "{case}");
        assert!(report.leftover.is_empty(), "{case}: {report:?}");
        assert_eq!(self.left(), (None, None, None), "{case}");
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for dir in [&self.ns_dir(), &self.close_claims.dir] {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        let _ = fs::remove_dir_all(&self.base);
    }
}

/// 版 `version` の請求書のうち、どの版にもある 9 行。
fn record(version: u8, flags: (u8, u8, u8), pin: &str) -> String {
    let (veth, netns, quarantine) = flags;
    format!(
        "fandhe-net-attach-claim v{version}\nnetwork={NETWORK}\nendpoint={ENDPOINT}\ntoken={BRIDGE_TOKEN}\n\
         generation={GENERATION}\nveth={veth}\nnetns={netns}\npin={pin}\nquarantine={quarantine}\n"
    )
}

/// 識別子が `dir` の置き場に pin を作った接続の請求書（v3）。
fn v3_record(dir: (u64, u64), ino: u64, quarantine: u8) -> String {
    let pin = format!("{}:{ino}:{SERIAL}", dir.0);
    let nine = record(3, (1, 1, quarantine), &pin);
    format!("{nine}pin-dir={}:{}\n", dir.0, dir.1)
}

fn connection_token() -> String {
    format!("{BRIDGE_TOKEN}/ep/{ENDPOINT}/g/{GENERATION}")
}

/// 回収の手順 `step` の失敗であることを確かめ、原因を返す。
fn op_failure(result: Reclaimed, step: DeleteStep, case: &str) -> NetError {
    match result {
        Err(RecordedError::Op(e)) if e.step == step => e.error,
        other => panic!("{case}: {other:?}"),
    }
}

/// NET-1・SEC-1・REPAIR-4・REPAIR-5・#5834: 期限切れでは何も変えず、期限内の再実行で pin・所有記録・請求書を消す。
/// 回収済みの endpoint は `NOT_FOUND`。
#[test]
fn net1_5834_public_reclaim_removes_a_proven_pin_and_the_claim() {
    removes_a_proven_pin_and_the_claim(false);
}

fn removes_a_proven_pin_and_the_claim(veth: bool) {
    let fx = Fixture::new("ok");
    let ino = fx.put_pin(Some(&connection_token()));
    fx.save_claim(ino, veth);
    let before = fx.left();
    assert!(before.0.is_some() && before.1.is_some() && before.2 == Some(ino));

    let e = op_failure(fx.reclaim(Duration::ZERO), DeleteStep::Validate, "expired");
    assert_eq!(e.code(), NetErrorCode::Timeout);
    assert_eq!(e.message(), "reclaim deadline exceeded");
    assert_eq!(fx.left(), before);

    fx.assert_reclaims("in time", veth);
    match fx.reclaim(TIMEOUT) {
        Err(RecordedError::Store(e)) => {
            assert_eq!(e.code(), NetErrorCode::NotFound);
            assert_eq!(e.message(), "endpoint has no pending reclaim record");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        fx.outcomes(),
        [
            NetOpOutcome::Failure,
            NetOpOutcome::Success,
            NetOpOutcome::Failure
        ]
    );
}

/// NET-1・REPAIR-4・#5834: 資源が既に無く請求書だけが残っていても回収できる。
#[test]
fn net1_5834_public_reclaim_clears_a_claim_whose_resources_are_gone() {
    clears_a_claim_whose_resources_are_gone(false);
}

fn clears_a_claim_whose_resources_are_gone(veth: bool) {
    let fx = Fixture::new("gone");
    fx.save_claim(1, veth);
    fx.assert_reclaims("gone", veth);
}

/// SEC-1・NET-5・#6187: 守りの表を読む権限が無ければ、veth が既に無くても、表が残りうるので pin・所有記録・請求書を残す。
#[test]
fn sec1_6187_public_reclaim_without_net_admin_keeps_the_claim() {
    let fx = Fixture::new("no-net-admin");
    let ino = fx.put_pin(Some(&connection_token()));
    fx.save_claim(ino, true);
    let before = fx.left();
    let e = op_failure(
        fx.reclaim(TIMEOUT),
        DeleteStep::DeleteSourceGuard,
        "PRECONDITION FAILED: this test must run without CAP_NET_ADMIN",
    );
    assert_eq!(e.code(), NetErrorCode::PermissionDenied);
    assert!(before.0.is_some());
    assert_eq!(fx.left(), before);
    assert_eq!(fx.outcomes(), [NetOpOutcome::Failure]);
}

/// veth だけを挙げた古い請求書（v1）は、置き場の印が無くても回収できる。
fn clears_a_veth_only_v1_claim() {
    let fx = Fixture::new("veth-only");
    fx.save_record(&record(1, (1, 0, 0), "-"));
    let report = fx.reclaim(TIMEOUT).unwrap();
    assert!(
        matches!(&report.removed[..], [DeleteResource::Veth(_)]),
        "{report:?}"
    );
    assert_eq!(fx.left(), (None, None, None));
}

/// 証明できずに断ったことと、pin・所有記録・請求書のどれも変わっていないことを確かめる。
fn assert_refused(fx: &Fixture, reason: &str, case: &str) {
    let before = fx.left();
    assert!(before.0.is_some(), "{case}");
    let e = op_failure(fx.reclaim(TIMEOUT), DeleteStep::Validate, case);
    assert_eq!(e.code(), NetErrorCode::FailedPrecondition, "{case}");
    assert_eq!(
        e.message(),
        format!("unfinished attach left resources: {reason}; manual reclaim required"),
        "{case}"
    );
    assert_eq!(fx.left(), before, "{case}");
}

const NOT_THE_DIR: &str = "netns directory not proven (FAILED_PRECONDITION)";

/// NET-1・NET-3・SEC-1・#5834: 所有を証明できなければ断り、pin・所有記録・請求書のどれも変えない。
#[test]
fn net1_5834_public_reclaim_refuses_what_it_cannot_prove() {
    let own = connection_token();
    let other = own.replace(
        "/g/00000000000000000000000000000001",
        "/g/00000000000000000000000000000002",
    );
    let not_owned = "netns pin ownership not proven (FAILED_PRECONDITION)";
    let no_dir = "record has no netns directory identity";
    let held = "address or port rules are held";
    type Record = fn((u64, u64), u64) -> String;
    let v3: Record = |dir, ino| v3_record(dir, ino, 0);
    let cases: [(&str, Option<&str>, Record, &str); 8] = [
        ("no-owner-record", None, v3, not_owned),
        ("other-connection", Some(&other), v3, not_owned),
        (
            "other-inode",
            Some(&own),
            |(dev, dir), ino| v3_record((dev, dir + 1), ino, 0),
            NOT_THE_DIR,
        ),
        (
            "other-device",
            Some(&own),
            |(dev, dir), ino| v3_record((dev + 1, dir), ino, 0),
            NOT_THE_DIR,
        ),
        (
            "v1-with-pin",
            Some(&own),
            |(dev, _), ino| record(1, (1, 1, 0), &format!("{dev}:{ino}:{SERIAL}")),
            no_dir,
        ),
        (
            "v1-without-pin-identity",
            Some(&own),
            |_, _| record(1, (1, 1, 0), "-"),
            no_dir,
        ),
        (
            "address-held",
            Some(&own),
            |dir, ino| v3_record(dir, ino, 1),
            held,
        ),
        (
            "v2-rules-held",
            Some(&own),
            |(dev, _), ino| {
                let nine = record(2, (1, 1, 1), &format!("{dev}:{ino}:{SERIAL}"));
                format!("{nine}table-handle=42\nrule=tcp 192.0.2.10:8080 80 2 3\n")
            },
            held,
        ),
    ];
    for (case, token, record, reason) in cases {
        let fx = Fixture::new(case);
        let ino = fx.put_pin(token);
        fx.save_record(&record(fx.ns_id(), ino));
        let before = fx.left();
        assert_eq!(
            (before.1.is_some(), before.2),
            (token.is_some(), Some(ino)),
            "{case}"
        );
        assert_refused(&fx, reason, case);
        assert_eq!(fx.outcomes(), [NetOpOutcome::Failure], "{case}");
    }
}

/// NET-1・SEC-1・REPAIR-4・#5834: pin を作った置き場が別名へ動き、同じパスに空のディレクトリができていても、
/// 「pin は無い」と取り違えず請求書を残す。置き場を戻すと回収できる。
#[test]
fn net1_5834_public_reclaim_does_not_trust_a_replaced_directory() {
    does_not_trust_a_replaced_directory(false);
}

fn does_not_trust_a_replaced_directory(veth: bool) {
    let fx = Fixture::new("replaced-dir");
    let ino = fx.put_pin(Some(&connection_token()));
    fx.save_claim(ino, veth);
    let moved = fx.base.join("moved");
    let (made_dev, made_ino) = fx.ns_id();
    fs::rename(fx.ns_dir(), &moved).unwrap();
    mkdir(&fx.ns_dir());
    let now = fx.ns_id();
    assert!(
        now.0 == made_dev && now.1 != made_ino,
        "same filesystem only"
    );

    assert_refused(&fx, NOT_THE_DIR, "replaced");
    assert_eq!(fs::metadata(moved.join(ENDPOINT)).unwrap().ino(), ino);
    assert!(moved.join(".owned").join(ENDPOINT).exists());

    fs::remove_dir(fx.ns_dir()).unwrap();
    fs::rename(&moved, fx.ns_dir()).unwrap();
    fx.assert_reclaims("restored", veth);
}

/// NET-1・REPAIR-4・#5834: pin を消せずに失敗したら pin・所有記録・請求書を残し、原因が消えた後の再実行で収束する。
#[test]
fn net1_5834_public_reclaim_converges_after_the_pin_could_not_be_removed() {
    let fx = Fixture::new("pin-fails");
    let ino = fx.put_pin(Some(&connection_token()));
    fx.save_claim(ino, false);
    let before = fx.left();

    chmod(&fx.ns_dir(), 0o500);
    assert!(
        symlink("x", fx.ns_dir().join("probe")).is_err(),
        "PRECONDITION FAILED: this test must run as a non-root user"
    );
    let e = op_failure(fx.reclaim(TIMEOUT), DeleteStep::UnpinNetns, "read-only");
    assert_eq!(e.code(), NetErrorCode::PermissionDenied);
    assert_eq!(fx.left(), before);

    chmod(&fx.ns_dir(), 0o700);
    fx.assert_reclaims("retry", false);
}

/// 資源を消した後に請求書を消せなければ `Uncommitted` で請求書を残し、再実行で収束する。
fn converges_after_the_claim_could_not_be_removed() {
    let fx = Fixture::new("claim-fails");
    let ino = fx.put_pin(Some(&connection_token()));
    fx.save_claim(ino, true);
    let claim = fx.left().0;
    assert!(claim.is_some());

    fx.close_claims.armed.store(true, Ordering::SeqCst);
    match fx.reclaim(TIMEOUT) {
        Err(RecordedError::Uncommitted { error, value }) => {
            assert_eq!(error.code(), NetErrorCode::PermissionDenied);
            assert_eq!(error.message(), "network store directory mode must be 0700");
            assert_eq!(value.removed.len(), 2, "{value:?}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(fx.left(), (claim, None, None));

    chmod(&fx.close_claims.dir, 0o700);
    fx.assert_reclaims("retry", true);
    assert_eq!(
        fx.outcomes(),
        [NetOpOutcome::Failure, NetOpOutcome::Success]
    );
}

/// 子役へ、親の network namespace（子が隔離されたことの確認用）を渡す。
const PARENT_NS: &str = "FANDHE_NET_RECLAIM_RENAMED_PARENT_NS";

/// 試験 `name` を `unshare -rn` の中で起動し直して成功行 `ok` を確かめる（親役。`true`）。中で呼ばれた子役なら `false`。
fn ran_in_userns(name: &str, ok: &str) -> bool {
    let own_ns = fs::read_link("/proc/self/ns/net").unwrap();
    if let Some(parent) = std::env::var_os(PARENT_NS) {
        assert_ne!(own_ns.as_os_str(), parent, "run via the parent role");
        return false;
    }
    let out = Command::new("timeout")
        .args(["-k", "5", "60", "unshare", "-rn", "--"])
        .arg(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "--no-capture", name])
        .env(PARENT_NS, own_ns)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "child failed: {out:?}");
    assert!(stdout.contains(ok), "{stdout}");
    println!("{ok}");
    true
}

const VETH_CLAIM_OK: &str = "net1_5834: ok veth claims=5";

/// NET-1・SEC-1・REPAIR-4・#5834: veth も挙げる請求書は、veth も守りの表も既に無ければ、pin だけのものと同じに回収できる。
/// 古い請求書（v1）と、請求書を消せなかった後の再実行も見る。
#[test]
#[ignore = "needs an unprivileged user namespace (CAP_NET_ADMIN to read nft tables); NET-1・SEC-1・#5834. See AGENTS.md real-machine tests"]
fn net1_5834_public_reclaim_clears_claims_that_list_a_veth() {
    if ran_in_userns(
        "net1_5834_public_reclaim_clears_claims_that_list_a_veth",
        VETH_CLAIM_OK,
    ) {
        return;
    }
    removes_a_proven_pin_and_the_claim(true);
    clears_a_claim_whose_resources_are_gone(true);
    clears_a_veth_only_v1_claim();
    does_not_trust_a_replaced_directory(true);
    converges_after_the_claim_could_not_be_removed();
    println!("{VETH_CLAIM_OK}");
}

const RENAMED_OK: &str = "net1_6063: ok refused=2 reclaimed=1 bystanders=kept";

fn ip(args: &[&str]) -> String {
    let out = Command::new("ip").args(args).output().unwrap();
    assert!(out.status.success(), "ip {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

/// NET-1・SEC-1・REPAIR-4・#6063: 名前を変えられた自分の veth を「無い」と取り違えず、証明できれば消し、
/// できなければ請求書ごと残す。ほかの接続の別名を持つ link と別名の無い link には触れない。
#[test]
#[ignore = "needs an unprivileged user namespace and ip; NET-1・SEC-1・#6063. See AGENTS.md real-machine tests"]
fn net1_6063_public_reclaim_finds_a_renamed_veth() {
    if ran_in_userns("net1_6063_public_reclaim_finds_a_renamed_veth", RENAMED_OK) {
        return;
    }
    let token = connection_token();
    let other = token.replace("/g/0", "/g/1");
    let veth = VethNames::derive(&EndpointId::new(ENDPOINT).unwrap()).unwrap();
    for (name, peer) in [(veth.host().as_str(), "peer0"), ("other0", "plain0")] {
        ip(&["link", "add", name, "type", "veth", "peer", "name", peer]);
    }
    ip(&["link", "set", "other0", "alias", &other]);
    let bystanders = || ["other0", "plain0"].map(|name| ip(&["-o", "link", "show", name]));
    let before = bystanders();
    assert!(before[0].contains(&other) && !before[1].contains("alias"));
    ip(&["link", "set", veth.host().as_str(), "alias", &token]);
    ip(&["link", "set", veth.host().as_str(), "name", "moved0"]);

    let fx = Fixture::new("renamed");
    let ino = fx.put_pin(Some(&token));
    fx.save_claim(ino, true);
    let refused = |reason: &str| {
        let links = ip(&["-o", "link", "show"]);
        assert_refused(&fx, reason, reason);
        assert_eq!(ip(&["-o", "link", "show"]), links, "{reason}");
    };
    ip(&["link", "set", "peer0", "alias", &token]);
    refused("host veth ownership token is on several links");
    ip(&["link", "set", "peer0", "alias", ""]);
    ip(&["link", "add", "foreign0", "type", "bridge"]);
    ip(&["link", "set", "moved0", "master", "foreign0"]);
    refused("host veth is attached elsewhere");
    ip(&["link", "set", "moved0", "nomaster"]);

    fx.assert_reclaims("renamed", true);
    assert!(!ip(&["-o", "link", "show"]).contains("moved0"));
    // 自分の veth がもう無く、ほかの link だけがあるとき。
    fx.save_claim(ino, true);
    fx.assert_reclaims("bystanders only", true);
    assert_eq!(bystanders(), before);
    println!("{RENAMED_OK}");
}

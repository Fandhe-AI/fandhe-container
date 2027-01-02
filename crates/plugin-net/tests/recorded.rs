//! 記録つきの `NetworkPlugin` の実装を、実物の記録の置き場で動かす結合試験（NET-1・PLUG-1・ERR-1・#4723・#4724）。Linux だけで動く。
//!
//! カーネル資源に触れる前に断る経路と、pin だけを挙げる請求書の回収（実物の pin のファイルまで）は、権限なしで照合する。
//! 確定記録のあるメンバーの切り離しは守りの表の照会に `CAP_NET_ADMIN` が要るので、`unshare -rn` で包む 1 件（`#[ignore]`）に分ける。実物の veth と mount 済みの pin は `bin_linux.rs` の実機前提の試験が見る。
//! pin を消せない失敗は置き場の権限で、再起動後の `PermissionDenied` は `CAP_NET_ADMIN` が無いことで起こすため、その 2 件は root では失敗する。
#![cfg(target_os = "linux")]

use std::io::Write as _;
use std::net::IpAddr;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use fandhe_container_core::observability::{OpName, OpRecorder};
use fandhe_container_core::traits::{
    AttachRequest, ContainerId, CreateNetworkRequest, DeleteNetworkRequest, DetachRequest,
    ErrorCode, IpCidr, NetworkName, NetworkPlugin as _,
};
use fandhe_container_net::dns_helper::DnsListenAddr;
use fandhe_container_net::dns_helper::identity::read_identity;
use fandhe_container_net::dns_helper::record::{DnsHelperIntent, DnsHelperRecord, HelperNonce};
use fandhe_container_net::netlink_route::IpPrefix;
use fandhe_container_net::network::{
    self, EndpointId, FailedAttachClaim, FailedCreateClaim, NetworkResourceNames, PortProtocol,
    PortPublish,
};
use fandhe_container_net::network_store::{
    HostGeneration, MemberId, MemberIntent, MemberRecord, NetnsIdentity, NetworkDefinition,
    NetworkLockGuard, NetworkStore, RealizedIntent, RealizedOp, RealizedRecord, SyncFault,
    fail_syncs_of_for_test,
};
use fandhe_container_plugin_net::recorded::{RecordedNetwork, netns_dir};
use fandhe_container_plugin_net::rpc::RpcNetwork as _;

#[path = "../../oci/tests/support/test_root.rs"]
mod test_root;

/// `0700` の状態ルート。`TestRoot` の `Drop` で消す。
struct Root(PathBuf, #[allow(dead_code)] test_root::TestRoot);

impl Root {
    fn new(tag: &str) -> Self {
        let root = test_root::test_root("fc-pnet-rec", tag);
        Self(root.to_path_buf(), root)
    }
}

fn addr(value: &str) -> IpAddr {
    value.parse().expect("addr")
}

fn prefix(value: &str, len: u8) -> IpPrefix {
    IpPrefix::new(addr(value), len).expect("prefix")
}

type Outcome = Result<(), (ErrorCode, String)>;

fn create(plugin: &RecordedNetwork, name: &str, subnet: &str, len: u8) -> Outcome {
    let request = CreateNetworkRequest::new(
        NetworkName::new(name).expect("name"),
        IpCidr::new(addr(subnet), len).expect("cidr"),
    );
    plugin
        .create_network(&request)
        .map(drop)
        .map_err(|e| (e.code(), e.message().to_owned()))
}

fn delete(plugin: &RecordedNetwork, name: &str) -> Outcome {
    let request = DeleteNetworkRequest::new(NetworkName::new(name).expect("name"));
    plugin
        .delete_network(&request)
        .map(drop)
        .map_err(|e| (e.code(), e.message().to_owned()))
}

fn attach_request(name: &str, container: &str) -> AttachRequest {
    AttachRequest::new(
        NetworkName::new(name).expect("name"),
        ContainerId::new(container).expect("id"),
    )
}

fn attach(plugin: &RecordedNetwork, request: &AttachRequest) -> Outcome {
    attach_published(plugin, request, &[])
}

fn attach_published(
    plugin: &RecordedNetwork,
    request: &AttachRequest,
    publishes: &[PortPublish],
) -> Outcome {
    plugin
        .attach_member(request, publishes)
        .map(drop)
        .map_err(|e| (e.code(), e.message().to_owned()))
}

fn detach(plugin: &RecordedNetwork, name: &str, container: &str) -> Outcome {
    let request = DetachRequest::new(
        NetworkName::new(name).expect("name"),
        ContainerId::new(container).expect("id"),
    );
    plugin
        .detach_member(&request)
        .map(drop)
        .map_err(|e| (e.code(), e.message().to_owned()))
}

fn failure(code: ErrorCode, message: &str) -> Outcome {
    Err((code, message.to_owned()))
}

const ABSENT: &str = "network does not exist";

/// NET-1: 状態ルートか定義が無ければ `NotFound` で断り、置き場も定義も作らない。ストアを開いた回数は計測に出る（REPAIR-4）。
#[test]
fn net1_4723_absent_definition_is_not_found_and_nothing_is_created() {
    let root = Root::new("absent");
    let missing = root.0.join("missing");
    let ops = Arc::new(OpRecorder::new());
    let plugin = RecordedNetwork::new(missing.clone(), Arc::clone(&ops));
    let absent = failure(ErrorCode::NotFound, ABSENT);
    assert_eq!(create(&plugin, "web", "10.89.1.0", 24), absent);
    assert_eq!(delete(&plugin, "web"), absent);
    assert!(!missing.exists());

    let plugin = RecordedNetwork::new(root.0.clone(), Arc::clone(&ops));
    assert_eq!(create(&plugin, "web", "10.89.1.0", 24), absent);
    assert_eq!(std::fs::read_dir(&root.0).expect("root").count(), 0);

    let store = NetworkStore::open(&root.0).expect("store");
    assert_eq!(create(&plugin, "web", "10.89.1.0", 24), absent);
    assert_eq!(delete(&plugin, "web"), absent);
    let name = network::NetworkName::new("web").expect("name");
    assert!(store.get(&name).is_err());

    let opened = ops
        .snapshot_op(&OpName::new("network.store.open").expect("op"))
        .expect("store open is recorded");
    assert_eq!((opened.success(), opened.failure()), (5, 0));
}

/// NET-1・ERR-1: 要求が定義と合わないときと、資源の記録が無いネットワークの削除を断る。
#[test]
fn net1_4723_request_must_match_the_definition() {
    let root = Root::new("mismatch");
    let store = NetworkStore::open(&root.0).expect("store");
    for definition in [
        NetworkDefinition::bridge("web", prefix("10.89.1.0", 24)),
        NetworkDefinition::pasta("web-pasta"),
    ] {
        store
            .create(&definition.expect("definition"))
            .expect("create");
    }
    let plugin = RecordedNetwork::new(root.0.clone(), Arc::new(OpRecorder::new()));
    let mismatch = failure(
        ErrorCode::FailedPrecondition,
        "requested subnet does not match the network definition",
    );
    assert_eq!(create(&plugin, "web", "10.89.2.0", 24), mismatch);
    assert_eq!(create(&plugin, "web", "10.89.1.0", 25), mismatch);
    assert_eq!(create(&plugin, "web-pasta", "10.89.1.0", 24), mismatch);
    assert_eq!(
        create(&plugin, "web", "10.89.1.0", 31),
        failure(
            ErrorCode::InvalidArgument,
            "subnet prefix length must be 1 to 30"
        )
    );
    assert_eq!(delete(&plugin, "web"), failure(ErrorCode::NotFound, ABSENT));
}

/// NET-1（D11）: 別の boot で途中まで進んだ操作の意図記録があれば、作成も削除も断って意図記録を残す。
#[test]
fn net1_4723_unprovable_intent_blocks_and_is_kept() {
    let root = Root::new("stale");
    let store = NetworkStore::open(&root.0).expect("store");
    let subnet = prefix("10.89.1.0", 24);
    store
        .create(&NetworkDefinition::bridge("web", subnet).expect("definition"))
        .expect("create");
    let name = network::NetworkName::new("web").expect("name");
    let intent = RealizedIntent::new(
        RealizedOp::Create,
        name.clone(),
        "fandhe-net:web:1:0:0",
        subnet,
        prefix("10.89.1.1", 24),
        HostGeneration::new(
            "00000000-0000-0000-0000-000000000000",
            HostGeneration::current().expect("generation").netns(),
        )
        .expect("generation"),
    )
    .expect("intent");
    {
        let global = store.lock_global_exclusive().expect("global lock");
        let guard = global.lock_network(&name).expect("lock");
        guard.write_realized_intent(&intent).expect("write intent");
    }

    let plugin = RecordedNetwork::new(root.0.clone(), Arc::new(OpRecorder::new()));
    assert_eq!(
        create(&plugin, "web", "10.89.1.0", 24),
        failure(
            ErrorCode::FailedPrecondition,
            "network has an unreconciled operation"
        )
    );
    assert_eq!(
        delete(&plugin, "web"),
        failure(ErrorCode::FailedPrecondition, "network is not realized")
    );

    let global = store.lock_global_exclusive().expect("global lock");
    let guard = global.lock_network(&name).expect("lock");
    assert_eq!(guard.realized_intent().expect("intent"), Some(intent));
    let bridge = NetworkResourceNames::derive(&name).expect("names");
    let devices = std::fs::read_to_string("/proc/self/net/dev").expect("net/dev");
    assert!(!devices.contains(bridge.bridge().as_str()), "{devices}");
}

/// `web`（10.89.1.0/24）の確定記録を、保存形式（FCREA1）から組み立てる。
fn realized(generation: &HostGeneration) -> RealizedRecord {
    let names = NetworkResourceNames::derive(&network::NetworkName::new("web").expect("name"))
        .expect("names");
    let netns = generation.netns();
    let mut text = String::from("FCREA1\n");
    for (kind, value) in [
        ("name", "web"),
        ("bridge", names.bridge().as_str()),
        ("ifindex", "7"),
        ("token", "fandhe-net:web:1:0:0"),
        ("table", names.table().as_str()),
        ("table-handle", "9"),
        ("boot-id", generation.boot_id()),
        ("netns", &format!("{}:{}", netns.dev(), netns.ino())),
        ("gateway", "10.89.1.1/24"),
        ("subnet", "10.89.1.0/24"),
    ] {
        text.push_str(&format!("{kind} {}\n{value}\n", value.len()));
    }
    RealizedRecord::decode(text.as_bytes()).expect("realized record")
}

/// NET-1: 同じ boot の別の network namespace で作った記録と、作成の失敗の請求書が残るときは、削除を断って記録を残す。
/// 「資源が無い」と読んで成功や `NotFound` を返さない。
#[test]
fn net1_4723_delete_keeps_records_it_cannot_settle() {
    let name = network::NetworkName::new("web").expect("name");
    let now = HostGeneration::current().expect("generation");
    let other = NetnsIdentity::new(now.netns().dev().wrapping_add(1), now.netns().ino());
    let elsewhere = realized(&HostGeneration::new(now.boot_id(), other).expect("generation"));
    let claim = FailedCreateClaim::from_created(&elsewhere.to_created(Default::default()));
    for (tag, record, message) in [
        (
            "netns",
            Some(&elsewhere),
            "record is from another network namespace of the same boot",
        ),
        ("claim", None, "network is not realized"),
    ] {
        let root = Root::new(tag);
        let store = NetworkStore::open(&root.0).expect("store");
        store
            .create(&NetworkDefinition::bridge("web", prefix("10.89.1.0", 24)).expect("definition"))
            .expect("create");
        {
            let global = store.lock_global_exclusive().expect("global lock");
            let guard = global.lock_network(&name).expect("lock");
            match record {
                Some(r) => guard.commit_realized(r).expect("commit"),
                None => guard.save_reclaim_create(&claim).expect("save claim"),
            }
        }
        let plugin = RecordedNetwork::new(root.0.clone(), Arc::new(OpRecorder::new()));
        assert_eq!(
            delete(&plugin, "web"),
            failure(ErrorCode::FailedPrecondition, message),
            "{tag}"
        );
        assert_eq!(
            attach(&plugin, &attach_request("web", "c1")),
            failure(ErrorCode::FailedPrecondition, message),
            "{tag}"
        );
        let global = store.lock_global_exclusive().expect("global lock");
        let guard = global.lock_network(&name).expect("lock");
        assert_eq!(guard.realized().expect("realized").as_ref(), record);
        let kept = guard.reclaim_records().expect("reclaim").create.is_some();
        assert_eq!(kept, record.is_none(), "{tag}");
    }
}

/// NET-1・SEC-1・#4724: 応答に載せられない ID・置き場のパスと固定アドレスの接続は、ストアも開かずに断る。
#[test]
fn net1_4724_attach_rejects_unusable_input_before_opening_the_store() {
    let root = Root::new("input");
    let ops = Arc::new(OpRecorder::new());
    let plugin = RecordedNetwork::new(root.0.clone(), Arc::clone(&ops));
    let long = "a".repeat(65);
    for id in ["a_b", "a.b", "Web", long.as_str()] {
        let error = attach(&plugin, &attach_request("web", id)).expect_err(id);
        assert_eq!(error.0, ErrorCode::InvalidArgument, "{id}");
    }
    let address = IpCidr::new(addr("10.89.1.9"), 24).expect("cidr");
    let error = attach(&plugin, &attach_request("web", "c1").with_address(address));
    assert_eq!(error.expect_err("address").0, ErrorCode::Unimplemented);
    let dotted = RecordedNetwork::new(root.0.join("./state"), Arc::clone(&ops));
    let error = attach(&dotted, &attach_request("web", "c1")).expect_err("path");
    assert_eq!(error.0, ErrorCode::InvalidArgument);
    assert!(ops.snapshot().is_empty(), "{:?}", ops.snapshot());
    assert_eq!(std::fs::read_dir(&root.0).expect("root").count(), 0);
}

/// NET-1・ERR-1・#4724: 定義が無い・作成していないネットワークは `NotFound`、別の network namespace の記録は
/// `FailedPrecondition`。どれも netns の置き場を作らない。接続していないコンテナの切り離しは `NotFound`。
#[test]
fn net1_4724_attach_and_detach_need_a_realized_network_of_this_netns() {
    let request = attach_request("web", "c1");
    let absent = failure(ErrorCode::NotFound, ABSENT);
    let setup = |tag: &str, record: Option<&RealizedRecord>| {
        let root = Root::new(tag);
        let plugin = RecordedNetwork::new(root.0.clone(), Arc::new(OpRecorder::new()));
        assert_eq!(attach(&plugin, &request), absent);
        assert_eq!(detach(&plugin, "web", "c1"), absent);
        let store = NetworkStore::open(&root.0).expect("store");
        let subnet = prefix("10.89.1.0", 24);
        store
            .create(&NetworkDefinition::bridge("web", subnet).expect("definition"))
            .expect("create");
        if let Some(record) = record {
            let name = network::NetworkName::new("web").expect("name");
            let global = store.lock_global_exclusive().expect("global lock");
            let guard = global.lock_network(&name).expect("lock");
            guard.commit_realized(record).expect("commit");
        }
        (root, plugin)
    };

    let (root, plugin) = setup("unrealized", None);
    assert_eq!(attach(&plugin, &request), absent);
    assert_eq!(detach(&plugin, "web", "c1"), absent);
    assert!(!netns_dir(&root.0).exists());

    let now = HostGeneration::current().expect("generation");
    let other = NetnsIdentity::new(now.netns().dev().wrapping_add(1), now.netns().ino());
    let other = HostGeneration::new(now.boot_id(), other).expect("generation");
    let (root, plugin) = setup("other-netns", Some(&realized(&other)));
    assert_eq!(
        attach(&plugin, &request),
        failure(
            ErrorCode::FailedPrecondition,
            "record is from another network namespace of the same boot"
        )
    );
    let error = detach(&plugin, "web", "c1").expect_err("other netns");
    assert_eq!(error.0, ErrorCode::FailedPrecondition);
    assert!(!netns_dir(&root.0).exists());

    let (_root, plugin) = setup("no-member", Some(&realized(&now)));
    assert_eq!(
        detach(&plugin, "web", "c1"),
        failure(ErrorCode::NotFound, "member not found")
    );
}

/// NET-1・SEC-1・#4724・#5834: 接続の失敗の請求書が残るコンテナは接続を断り、残りを証明できなければ切り離しも断って請求書を
/// 残す。ほかのコンテナの接続は断らず、netns の置き場を `0700` で作る（権限か資源が無いので、その先のカーネル操作で失敗する）。
#[test]
fn net1_4724_pending_attach_claim_blocks_only_its_container() {
    let root = Root::new("attach-claim");
    let store = NetworkStore::open(&root.0).expect("store");
    let subnet = prefix("10.89.1.0", 24);
    store
        .create(&NetworkDefinition::bridge("web", subnet).expect("definition"))
        .expect("create");
    let name = network::NetworkName::new("web").expect("name");
    let claim = FailedAttachClaim::from_record(
        "fandhe-net-attach-claim v1\nnetwork=web\nendpoint=c1\ntoken=fandhe-net:web:1:0:0\n\
         generation=00000000000000000000000000000001\nveth=0\nnetns=1\npin=-\nquarantine=0\n",
    )
    .expect("claim");
    {
        let global = store.lock_global_exclusive().expect("global lock");
        let guard = global.lock_network(&name).expect("lock");
        let now = HostGeneration::current().expect("generation");
        guard.commit_realized(&realized(&now)).expect("commit");
        guard.save_reclaim_attach(&claim).expect("save claim");
    }
    let plugin = RecordedNetwork::new(root.0.clone(), Arc::new(OpRecorder::new()));
    let pending = failure(
        ErrorCode::FailedPrecondition,
        "endpoint has a pending reclaim record",
    );
    assert_eq!(attach(&plugin, &attach_request("web", "c1")), pending);
    assert_eq!(
        detach(&plugin, "web", "c1"),
        claim_kept("record has no netns directory identity")
    );
    assert!(!netns_dir(&root.0).exists());

    let error = attach(&plugin, &attach_request("web", "c2")).expect_err("no bridge");
    assert!(
        matches!(
            error.0,
            ErrorCode::PermissionDenied | ErrorCode::FailedPrecondition
        ),
        "{error:?}"
    );
    let mode = std::fs::metadata(netns_dir(&root.0)).expect("netns dir");
    assert_eq!(mode.permissions().mode() & 0o7777, 0o700);

    let global = store.lock_global_exclusive().expect("global lock");
    let guard = global.lock_network(&name).expect("lock");
    assert_eq!(guard.reclaim_records().expect("reclaim").attach, [claim]);
    assert!(guard.members().expect("members").is_empty());
    assert!(guard.member_intents().expect("intents").is_empty());
}

/// NET-1・SEC-1・REPAIR-4・#5833: 接続の途中で落ちて意図記録だけが残り、残った pin を自分のものと証明できないコンテナの
/// 切り離しは、`NotFound` ではなく `FailedPrecondition` で手動の回収へ案内し、記録も pin も残す。
#[test]
fn net1_5833_unprovable_unfinished_attach_needs_manual_reclaim() {
    let root = Root::new("unfinished");
    let store = NetworkStore::open(&root.0).expect("store");
    let subnet = prefix("10.89.1.0", 24);
    store
        .create(&NetworkDefinition::bridge("web", subnet).expect("definition"))
        .expect("create");
    let dir = netns_dir(&root.0);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .expect("netns dir");
    // 所有記録の無い pin。権限の有無によらず、自分のものと証明できない。
    std::fs::write(dir.join("c1"), "").expect("pin");
    let meta = std::fs::metadata(&dir).expect("netns dir");
    let intent = MemberIntent::new(
        MemberId::new("c1").expect("member"),
        EndpointId::new("c1").expect("endpoint"),
        prefix("10.89.1.2", 24),
        "fandhe-net:web:1:0:0/ep/c1/g/00000000000000000000000000000001",
    )
    .and_then(|i| i.with_netns_dir(&dir))
    .and_then(|i| i.with_netns_dir_id((meta.dev(), meta.ino())))
    .expect("intent");
    let name = network::NetworkName::new("web").expect("name");
    {
        let global = store.lock_global_exclusive().expect("global lock");
        let guard = global.lock_network(&name).expect("lock");
        let now = HostGeneration::current().expect("generation");
        guard.commit_realized(&realized(&now)).expect("commit");
        guard.write_member_intent(&intent).expect("write intent");
    }

    let plugin = RecordedNetwork::new(root.0.clone(), Arc::new(OpRecorder::new()));
    let (code, message) = detach(&plugin, "web", "c1").expect_err("unprovable");
    assert_eq!(code, ErrorCode::FailedPrecondition, "{message}");
    assert!(
        message.starts_with("unfinished attach left resources: ")
            && message.ends_with("; manual reclaim required"),
        "{message}"
    );
    assert_eq!(
        detach(&plugin, "web", "c2"),
        failure(ErrorCode::NotFound, "member not found")
    );
    // 意図記録の置き場を開けなければ、記録の無い c2 も「無い」とは答えずに断る。
    let intents = root.0.join("@networks/web/members-intent");
    let chmod = |mode| {
        std::fs::set_permissions(&intents, std::fs::Permissions::from_mode(mode)).expect("chmod")
    };
    chmod(0o755);
    assert_eq!(
        detach(&plugin, "web", "c2"),
        failure(
            ErrorCode::FailedPrecondition,
            "unfinished attach record cannot be read (PERMISSION_DENIED); manual reclaim required"
        )
    );
    chmod(0o700);

    assert!(dir.join("c1").exists());
    let global = store.lock_global_exclusive().expect("global lock");
    let guard = global.lock_network(&name).expect("lock");
    assert_eq!(guard.member_intents().expect("intents"), [intent]);
}

/// 証明できない請求書の残る切り離しの失敗。
fn claim_kept(reason: &str) -> Outcome {
    failure(
        ErrorCode::FailedPrecondition,
        &format!(
            "endpoint has a pending reclaim record: unfinished attach left resources: {reason}; \
             manual reclaim required (FAILED_PRECONDITION)"
        ),
    )
}

/// 同じコンテナの確定記録（保存形式 FCMEM1 から組み立てる）。
fn member(pins: &Path) -> MemberRecord {
    member_of(TOKEN, pins, &[])
}

/// `token` のネットワークの確定記録。`publishes` は公開の行。
fn member_of(token: &str, pins: &Path, publishes: &[&str]) -> MemberRecord {
    let dir = std::fs::metadata(pins).expect("netns dir");
    let mut text = String::from("FCMEM1\n");
    let rules = publishes.iter().map(|p| ("publish", *p));
    let table = publishes.iter().take(1).map(|_| ("table-handle", "9"));
    for (kind, value) in [
        ("id", FAILED),
        ("endpoint", FAILED),
        ("address", "10.89.1.2/24"),
        ("token", &format!("{token}/ep/{FAILED}/g/{GENERATION}")),
        ("netns-dir", pins.to_str().expect("utf8")),
        ("netns-dir-id", &format!("{}:{}", dir.dev(), dir.ino())),
    ]
    .into_iter()
    .chain(table)
    .chain(rules)
    {
        text.push_str(&format!("{kind} {}\n{value}\n", value.len()));
    }
    MemberRecord::decode(text.as_bytes()).expect("member record")
}

/// ホストに実在する veth と名前が重ならないコンテナ。
const FAILED: &str = "it5834-rpc-c1";
const TOKEN: &str = "fandhe-net:web:1:0:0";
const GENERATION: &str = "00000000000000000000000000000001";

/// 作成済みの `web` と、接続に失敗した [`FAILED`] の pin・所有記録・請求書を持つ状態ルート。
struct FailedAttach {
    root: Root,
    ops: Arc<OpRecorder>,
    plugin: RecordedNetwork,
}

impl FailedAttach {
    /// pin は netns を mount する前に失敗した接続の実物（空・0400）。請求書はまだ書かない。
    fn new(tag: &str) -> Self {
        Self::created_by(tag, &HostGeneration::current().expect("generation"))
    }

    /// 前の boot で作った記録を持つもの。
    fn before_reboot(tag: &str) -> Self {
        let now = HostGeneration::current().expect("generation");
        let old = HostGeneration::new("00000000-0000-0000-0000-000000000000", now.netns());
        Self::created_by(tag, &old.expect("generation"))
    }

    fn created_by(tag: &str, generation: &HostGeneration) -> Self {
        let root = Root::new(tag);
        let store = NetworkStore::open(&root.0).expect("store");
        let subnet = prefix("10.89.1.0", 24);
        store
            .create(&NetworkDefinition::bridge("web", subnet).expect("definition"))
            .expect("create");
        let ops = Arc::new(OpRecorder::new());
        let fx = Self {
            plugin: RecordedNetwork::new(root.0.clone(), Arc::clone(&ops)),
            root,
            ops,
        };
        fx.with_guard(|g| g.commit_realized(&realized(generation)).expect("commit"));
        let mkdir = |dir: &Path| {
            let mut new = std::fs::DirBuilder::new();
            new.mode(0o700).create(dir).expect("netns dir");
        };
        mkdir(&fx.pins());
        mkdir(&fx.pins().join(".owned"));
        let create = |path: PathBuf, mode| {
            let mut new = std::fs::OpenOptions::new();
            new.write(true).create_new(true).mode(mode);
            new.open(path).expect("create")
        };
        let pin = create(fx.pins().join(FAILED), 0o400);
        let pin = pin.metadata().expect("pin");
        write!(
            create(fx.pins().join(".owned").join(FAILED), 0o600),
            "fandhe-net-pin-owner v2\nendpoint={FAILED}\nfile={}:{}\nns=-\nserial=7\n\
             token={TOKEN}/ep/{FAILED}/g/{GENERATION}\n",
            pin.dev(),
            pin.ino()
        )
        .expect("owner record");
        fx
    }

    fn pins(&self) -> PathBuf {
        netns_dir(&self.root.0)
    }

    fn claims(&self) -> PathBuf {
        self.root.0.join("@networks/web/pending-reclaim/attach")
    }

    fn with_guard<T>(&self, run: impl FnOnce(&NetworkLockGuard<'_>) -> T) -> T {
        let store = NetworkStore::open(&self.root.0).expect("store");
        let global = store.lock_global_exclusive().expect("global lock");
        let name = network::NetworkName::new("web").expect("name");
        run(&global.lock_network(&name).expect("lock"))
    }

    /// pin だけを挙げる請求書を保存する。`v3` でなければ、置き場の識別子を持たない v1。
    fn save_claim(&self, token: &str, generation: &str, quarantine: u8, v3: bool) {
        let pin = std::fs::metadata(self.pins().join(FAILED)).expect("pin");
        let dir = std::fs::metadata(self.pins()).expect("netns dir");
        let (version, id) = match v3 {
            true => (3, format!("pin-dir={}:{}\n", dir.dev(), dir.ino())),
            false => (1, String::new()),
        };
        let claim = FailedAttachClaim::from_record(&format!(
            "fandhe-net-attach-claim v{version}\nnetwork=web\nendpoint={FAILED}\ntoken={token}\n\
             generation={generation}\nveth=0\nnetns=1\npin={}:{}:7\nquarantine={quarantine}\n{id}",
            pin.dev(),
            pin.ino()
        ))
        .expect("claim");
        self.with_guard(|g| g.save_reclaim_attach(&claim).expect("save claim"));
    }

    /// 状態ルートの全ファイルの (パス, inode, 内容)。
    fn files(&self) -> Vec<(PathBuf, u64, Vec<u8>)> {
        let (mut dirs, mut files) = (vec![self.root.0.clone()], Vec::new());
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).expect("read_dir") {
                let path = entry.expect("entry").path();
                let meta = std::fs::symlink_metadata(&path).expect("metadata");
                match meta.is_dir() {
                    true => dirs.push(path),
                    false => {
                        let text = std::fs::read(&path).expect("read");
                        files.push((path, meta.ino(), text));
                    }
                }
            }
        }
        files.sort();
        files
    }

    /// pin・所有記録・請求書のうち残っているもの。
    fn left(&self) -> [bool; 3] {
        [
            self.pins().join(FAILED),
            self.pins().join(".owned").join(FAILED),
            self.claims().join(FAILED),
        ]
        .map(|path| path.exists())
    }

    /// 請求書の回収の（成功, 失敗）の件数。
    fn reclaims(&self) -> (u64, u64) {
        self.count("network.attach.reclaim_recorded")
    }

    /// 操作 `name` の（成功, 失敗）の件数。
    fn count(&self, name: &str) -> (u64, u64) {
        self.ops
            .snapshot_op(&OpName::new(name).expect("op"))
            .map_or((0, 0), |s| (s.success(), s.failure()))
    }
}

impl Drop for FailedAttach {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(self.pins(), std::fs::Permissions::from_mode(0o700));
    }
}

/// NET-1・SEC-1・REPAIR-4・#5834: 接続の失敗の残りを全部証明できれば、切り離しは pin・所有記録・請求書を消して成功する。
/// その後の接続とネットワークの削除は、請求書を理由に断られない。初めから何も無い 2 回目は `NotFound`。
#[test]
fn net1_5834_detach_reclaims_a_failed_attach_and_unblocks_the_network() {
    let fx = FailedAttach::new("reclaim");
    fx.save_claim(TOKEN, GENERATION, 0, true);
    let pending = "endpoint has a pending reclaim record";
    let request = attach_request("web", FAILED);
    assert_eq!(
        attach(&fx.plugin, &request),
        failure(ErrorCode::FailedPrecondition, pending)
    );
    assert_eq!(
        delete(&fx.plugin, "web"),
        failure(
            ErrorCode::FailedPrecondition,
            "network has pending reclaim records"
        )
    );
    assert_eq!(fx.left(), [true; 3]);

    assert_eq!(detach(&fx.plugin, "web", FAILED), Ok(()));
    assert_eq!(fx.left(), [false; 3]);
    assert_eq!(fx.reclaims(), (1, 0));
    let writes = fx.count("network.store.reclaim_write");
    let syncs = fx.count("network.store.reclaim_sync");
    assert_eq!(
        detach(&fx.plugin, "web", FAILED),
        failure(ErrorCode::NotFound, "member not found")
    );
    assert_eq!(fx.reclaims(), (1, 0));
    // 前の切り離しが削除の同期に失敗していた場合に備えて、「無い」と答える前に、メンバーの記録の置き場と DNS ヘルパーの
    // 記録の置き場を 1 回ずつ同期し直している。
    let synced = (syncs.0 + 2, syncs.1);
    assert_eq!(fx.count("network.store.reclaim_sync"), synced);
    assert_eq!(fx.count("network.store.reclaim_write"), writes);

    // その先のカーネル操作は、権限か bridge が無いので失敗する（成功までは `bin_linux.rs` の実機前提の試験が見る）。
    for later in [attach(&fx.plugin, &request), delete(&fx.plugin, "web")] {
        if let Err((_, message)) = later {
            assert!(!message.contains("reclaim"), "{message}");
        }
    }
}

/// NET-1・REPAIR-4・#5834: 証明した後に pin を消せなければ `Internal` で請求書を残し、原因が消えた後の切り離しで収束する。
#[test]
fn net1_5834_detach_retry_finishes_a_partial_reclaim() {
    let fx = FailedAttach::new("partial");
    fx.save_claim(TOKEN, GENERATION, 0, true);
    let chmod = |mode| {
        std::fs::set_permissions(fx.pins(), std::fs::Permissions::from_mode(mode)).expect("chmod")
    };
    chmod(0o500);
    assert!(
        std::fs::write(fx.pins().join("probe"), "").is_err(),
        "PRECONDITION FAILED: this test must run as a non-root user"
    );
    let (code, message) = detach(&fx.plugin, "web", FAILED).expect_err("read-only");
    assert_eq!(code, ErrorCode::Internal, "{message}");
    assert!(
        message.starts_with("failed to finish reclaiming the endpoint: ")
            && message.ends_with(" (PERMISSION_DENIED); retry the detach"),
        "{message}"
    );
    assert_eq!(fx.left(), [true; 3]);

    chmod(0o700);
    assert_eq!(detach(&fx.plugin, "web", FAILED), Ok(()));
    assert_eq!(fx.left(), [false; 3]);
    assert_eq!(fx.reclaims(), (1, 1));
}

/// NET-1・SEC-1・#5834: 請求書と意図記録は別々に証明する。請求書を回収した後に意図記録を証明できなければ、意図記録だけを
/// 残して断る。
#[test]
fn net1_5834_unprovable_intent_is_kept_after_the_claim_is_reclaimed() {
    let fx = FailedAttach::new("claim-and-intent");
    fx.save_claim(TOKEN, GENERATION, 0, true);
    // 置き場の無い意図記録（旧形式）は、カーネルを見る前に証明できないと決まる。
    let intent = MemberIntent::new(
        MemberId::new(FAILED).expect("id"),
        EndpointId::new(FAILED).expect("endpoint"),
        prefix("10.89.1.2", 24),
        &format!("{TOKEN}/ep/{FAILED}/g/{GENERATION}"),
    )
    .expect("intent");
    fx.with_guard(|g| g.write_member_intent(&intent).expect("write intent"));

    for _ in 0..2 {
        assert_eq!(
            detach(&fx.plugin, "web", FAILED),
            failure(
                ErrorCode::FailedPrecondition,
                "unfinished attach used another netns directory; manual reclaim required"
            )
        );
        assert_eq!(fx.left(), [false; 3]);
        assert_eq!(fx.reclaims(), (1, 0));
        let left = fx.with_guard(|g| g.member_intents().expect("intents"));
        assert_eq!(left, std::slice::from_ref(&intent));
    }
}

/// NET-1・NET-3・SEC-1・#5834: 証明できない・隔離つき・確定記録もある・読めない請求書のどれかなら、切り離しは断って何も変えない。
#[test]
fn net1_5834_detach_changes_nothing_it_cannot_prove() {
    let other = "00000000000000000000000000000002";
    let kept = |tag: &str, fx: &FailedAttach, expected: Outcome| {
        let before = fx.files();
        assert_eq!(detach(&fx.plugin, "web", FAILED), expected, "{tag}");
        assert_eq!(fx.files(), before, "{tag}");
    };
    for (tag, token, generation, quarantine, v3, reason) in [
        (
            "other-network",
            "fandhe-net:web:2:0:0",
            GENERATION,
            0,
            true,
            "record is from another network",
        ),
        (
            "other-connection",
            TOKEN,
            other,
            0,
            true,
            "netns pin ownership not proven (FAILED_PRECONDITION)",
        ),
        (
            "quarantine",
            TOKEN,
            GENERATION,
            1,
            true,
            "address or port rules are held",
        ),
        (
            "v1",
            TOKEN,
            GENERATION,
            0,
            false,
            "record has no netns directory identity",
        ),
    ] {
        let fx = FailedAttach::new(tag);
        fx.save_claim(token, generation, quarantine, v3);
        kept(tag, &fx, claim_kept(reason));
    }

    let fx = FailedAttach::new("still-member");
    fx.save_claim(TOKEN, GENERATION, 0, true);
    fx.with_guard(|g| g.commit_member(&member(&fx.pins())).expect("commit member"));
    kept(
        "still-member",
        &fx,
        failure(
            ErrorCode::FailedPrecondition,
            "endpoint has a pending reclaim record: endpoint with a pending reclaim record is still a \
             member; manual reclaim required (FAILED_PRECONDITION)",
        ),
    );

    // 読めないのがほかのコンテナの請求書でも断る。
    let fx = FailedAttach::new("unreadable");
    fx.save_claim(TOKEN, GENERATION, 0, true);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(fx.claims().join("c9"))
        .expect("broken claim");
    let before = fx.files();
    let (code, message) = detach(&fx.plugin, "web", FAILED).expect_err("unreadable");
    assert_eq!(code, ErrorCode::Internal, "{message}");
    assert!(message.starts_with("DATA_LOSS: "), "{message}");
    assert_eq!(fx.files(), before);
}

/// NET-1・ERR-1・#5834: 前の boot のネットワークでも、記録が何も無いコンテナの切り離しは、請求書と DNS ヘルパーの記録の
/// 置き場を同期してから `NotFound` を返す。何も変えない。
#[test]
fn net1_5834_detach_after_reboot_without_records_is_not_found() {
    let fx = FailedAttach::before_reboot("reboot-none");
    let before = fx.files();
    assert_eq!(
        detach(&fx.plugin, "web", FAILED),
        failure(ErrorCode::NotFound, "member not found")
    );
    assert_eq!(fx.files(), before);
    assert_eq!(fx.count("network.member.detach_after_reboot"), (0, 1));
    assert_eq!(fx.count("network.member.detach_recorded"), (0, 0));
    assert_eq!(fx.count("network.store.reclaim_sync"), (2, 0));
}

/// NET-1・SEC-1・ERR-1・#5834: 前の boot の確定記録の切り離しは、資源が無いことを確かめる権限が無ければ `PermissionDenied`。
/// 「済んだ」と答えないので同期もせず、何も変えない（権限のある成功は `bin_linux.rs` の実機前提の試験が見る）。
#[test]
fn net1_5834_detach_after_reboot_reports_why_it_failed() {
    let fx = FailedAttach::before_reboot("reboot-denied");
    fx.with_guard(|g| g.commit_member(&member(&fx.pins())).expect("commit member"));
    let before = fx.files();
    let (code, message) = detach(&fx.plugin, "web", FAILED).expect_err("no capability");
    assert_eq!(
        code,
        ErrorCode::PermissionDenied,
        "PRECONDITION: this test must run without CAP_NET_ADMIN: {message}"
    );
    assert_eq!(fx.files(), before);
    assert_eq!(fx.count("network.member.detach_after_reboot"), (0, 1));
    assert_eq!(fx.count("network.store.reclaim_sync"), (0, 0));
}

/// NET-1・NET-3・SEC-1・#5834: 前の boot の記録でも、請求書・意図記録だけ・解除の途中の公開・ほかのネットワークや置き場の
/// 確定記録のどれかなら、再起動後の道へ回さずに断って何も変えない。
#[test]
fn net1_5834_detach_after_reboot_changes_nothing_it_cannot_prove() {
    const OTHER_BOOT: &str = "recorded nft handles belong to another boot or network namespace";
    type Prepare = fn(&FailedAttach);
    fn commit(fx: &FailedAttach, member: MemberRecord) {
        fx.with_guard(|g| g.commit_member(&member).expect("commit member"));
    }
    let claimed =
        format!("endpoint has a pending reclaim record: {OTHER_BOOT} (FAILED_PRECONDITION)");
    let cases: [(&str, &str, Prepare); 8] = [
        ("claim", &claimed, |fx| {
            fx.save_claim(TOKEN, GENERATION, 0, true)
        }),
        ("quarantine", &claimed, |fx| {
            fx.save_claim(TOKEN, GENERATION, 1, true)
        }),
        ("claim-and-member", &claimed, |fx| {
            fx.save_claim(TOKEN, GENERATION, 0, true);
            commit(fx, member(&fx.pins()));
        }),
        ("intent", OTHER_BOOT, |fx| {
            let dir = std::fs::metadata(fx.pins()).expect("netns dir");
            let intent = MemberIntent::new(
                MemberId::new(FAILED).expect("id"),
                EndpointId::new(FAILED).expect("endpoint"),
                prefix("10.89.1.2", 24),
                &format!("{TOKEN}/ep/{FAILED}/g/{GENERATION}"),
            )
            .and_then(|i| i.with_netns_dir(&fx.pins()))
            .and_then(|i| i.with_netns_dir_id((dir.dev(), dir.ino())))
            .expect("intent");
            fx.with_guard(|g| g.write_member_intent(&intent).expect("write intent"));
        }),
        ("unpublishing", OTHER_BOOT, |fx| {
            let publish = "tcp 192.0.2.10:8080 80 2 3 unpublishing";
            commit(fx, member_of(TOKEN, &fx.pins(), &[publish]));
        }),
        ("other-network", OTHER_BOOT, |fx| {
            commit(fx, member_of("fandhe-net:web:2:0:0", &fx.pins(), &[]))
        }),
        ("other-dir", OTHER_BOOT, |fx| commit(fx, member(&fx.root.0))),
        ("unreadable-member", OTHER_BOOT, |fx| {
            commit(fx, member(&fx.pins()));
            let path = fx.root.0.join("@networks/web/members").join(FAILED);
            std::fs::write(path, "broken").expect("break the record");
        }),
    ];
    for (tag, message, prepare) in cases {
        let fx = FailedAttach::before_reboot(&format!("reboot-{tag}"));
        prepare(&fx);
        let before = fx.files();
        assert_eq!(
            detach(&fx.plugin, "web", FAILED),
            failure(ErrorCode::FailedPrecondition, message),
            "{tag}"
        );
        assert_eq!(fx.files(), before, "{tag}");
        assert_eq!(fx.count("network.member.detach_after_reboot"), (0, 0));
    }
}

const MEMBERS: &[&str] = &["web/members"];
const INTENTS: &[&str] = &["web/members-intent"];
const CLAIMS: &[&str] = &["web/pending-reclaim/attach"];

/// NET-3・#5838: 記録から予約表を組み直しきれないときは、公開つきの接続を何も作る前に断る。公開の無い接続は断らない（権限か
/// 資源が無いので、その先のカーネル操作で失敗する）。時間切れは単体の `net3_5838_*` が見る。
#[test]
fn net3_5838_published_attach_is_refused_before_anything_is_created() {
    let address = std::net::Ipv4Addr::new(192, 0, 2, 10);
    let port = PortPublish::new(PortProtocol::Tcp, address, 8081, 80).expect("publish");
    let request = attach_request("web", "c2");
    let fx = FailedAttach::new("publish-refused");
    let unpublished = attach(&fx.plugin, &request);
    let unpublished_code = unpublished.clone().expect_err("no bridge").0;
    assert!(
        matches!(
            unpublished_code,
            ErrorCode::PermissionDenied | ErrorCode::FailedPrecondition
        ),
        "{unpublished:?}"
    );

    // ほかのネットワークの記録が 1 つ読めないだけでも、受け口の持ち主を確かめきれない。
    let store = NetworkStore::open(&fx.root.0).expect("store");
    let subnet = prefix("10.89.2.0", 24);
    store
        .create(&NetworkDefinition::bridge("db", subnet).expect("definition"))
        .expect("create");
    let broken = fx.root.0.join("@networks/db/realized");
    std::fs::write(&broken, "broken").expect("break the record");
    let before = fx.files();
    assert_eq!(
        attach_published(&fx.plugin, &request, &[port]),
        failure(
            ErrorCode::FailedPrecondition,
            "published ports cannot be verified against the network records"
        )
    );
    assert_eq!(fx.files(), before);
    assert_eq!(attach(&fx.plugin, &request), unpublished);
}

/// 消した記録の置き場を同期できない間の、切り離しの失敗。
fn unsynced() -> Outcome {
    failure(
        ErrorCode::Internal,
        "failed to finish reclaiming the endpoint: injected sync failure (INTERNAL); retry the detach",
    )
}

/// 接続の途中で落ちた [`FAILED`] の意図記録。
fn unfinished(pins: &Path) -> MemberIntent {
    let dir = std::fs::metadata(pins).expect("netns dir");
    MemberIntent::new(
        MemberId::new(FAILED).expect("id"),
        EndpointId::new(FAILED).expect("endpoint"),
        prefix("10.89.1.2", 24),
        &format!("{TOKEN}/ep/{FAILED}/g/{GENERATION}"),
    )
    .and_then(|i| i.with_netns_dir(pins))
    .and_then(|i| i.with_netns_dir_id((dir.dev(), dir.ino())))
    .expect("intent")
}

/// NET-1・REPAIR-4・#6068: 確定記録・意図記録・請求書のどれでも、消した後の同期に失敗したら、同期が通るまで切り離しは
/// `NotFound` と答えず、ネットワークの削除は始まらない。通れば頼み直しで収束する。
#[test]
fn net1_6068_absence_is_not_reported_until_the_removal_is_synced() {
    let _fault = SyncFault::on_this_thread();
    type Step = fn(&FailedAttach);
    let cases: [(&str, &'static [&'static str], Step, Step); 3] = [
        (
            "member",
            MEMBERS,
            |fx| fx.with_guard(|g| g.commit_member(&member(&fx.pins())).expect("commit")),
            |fx| {
                let id = MemberId::new(FAILED).expect("id");
                assert!(fx.with_guard(|g| g.remove_member(&id)).is_err());
            },
        ),
        (
            "intent",
            INTENTS,
            |fx| {
                fx.with_guard(|g| {
                    g.write_member_intent(&unfinished(&fx.pins()))
                        .expect("write")
                })
            },
            |fx| {
                let id = MemberId::new(FAILED).expect("id");
                assert!(fx.with_guard(|g| g.remove_member_intent(&id)).is_err());
            },
        ),
        (
            "claim",
            CLAIMS,
            |fx| fx.save_claim(TOKEN, GENERATION, 0, true),
            |fx| {
                fx.with_guard(|g| {
                    let claim = g.reclaim_records().expect("reclaim").attach.remove(0);
                    assert!(g.remove_reclaim_attach_if(&claim).is_err());
                });
            },
        ),
    ];
    for (tag, dir, write, remove) in cases {
        let fx = FailedAttach::new(&format!("unsynced-{tag}"));
        write(&fx);
        fail_syncs_of_for_test(dir);
        remove(&fx);
        let before = fx.files();
        for _ in 0..2 {
            assert_eq!(detach(&fx.plugin, "web", FAILED), unsynced(), "{tag}");
            assert_eq!(
                delete(&fx.plugin, "web"),
                failure(ErrorCode::Internal, "injected sync failure"),
                "{tag}"
            );
            assert_eq!(fx.files(), before, "{tag}");
        }
        fail_syncs_of_for_test(&[]);
        assert_eq!(
            detach(&fx.plugin, "web", FAILED),
            failure(ErrorCode::NotFound, "member not found"),
            "{tag}"
        );
        // 削除はカーネル操作まで進む。権限が無ければ、そこで失敗する。
        if let Err((_, message)) = delete(&fx.plugin, "web") {
            assert!(!message.contains("sync"), "{tag}: {message}");
        }
    }
}

/// NET-1・REPAIR-4・#6068: 切り離しが資源を片付けても、先に消えていた意図記録の削除を同期できなければ成功と答えない。
/// 接続に失敗して請求書を残し、意図記録を消した同期に失敗した場合。
#[test]
fn net1_6068_detach_does_not_succeed_until_earlier_removals_are_synced() {
    detach_waits_for_earlier_removals("claimed", |fx| {
        fx.save_claim(TOKEN, GENERATION, 0, true);
        fx.with_guard(|g| {
            let intent = unfinished(&fx.pins());
            g.write_member_intent(&intent).expect("write");
            fail_syncs_of_for_test(INTENTS);
            assert!(g.remove_member_intent(intent.id()).is_err());
        });
    });
}

/// 同上。確定記録を書いた後、意図記録を消した同期だけに失敗した接続で、pin は片付いている場合。
#[test]
#[ignore = "requires CAP_NET_ADMIN in a fresh network namespace (unshare -rn): NET-1, #6068"]
fn net1_6068_member_detach_does_not_succeed_until_earlier_removals_are_synced() {
    detach_waits_for_earlier_removals("committed", |fx| {
        fx.with_guard(|g| {
            g.write_member_intent(&unfinished(&fx.pins()))
                .expect("write");
            fail_syncs_of_for_test(INTENTS);
            assert!(g.commit_member(&member(&fx.pins())).is_err());
        });
        std::fs::remove_file(fx.pins().join(FAILED)).expect("pin");
        std::fs::remove_file(fx.pins().join(".owned").join(FAILED)).expect("owner record");
    });
}

fn detach_waits_for_earlier_removals(tag: &str, prepare: fn(&FailedAttach)) {
    let _fault = SyncFault::on_this_thread();
    let fx = FailedAttach::new(&format!("earlier-{tag}"));
    prepare(&fx);
    for _ in 0..2 {
        assert_eq!(detach(&fx.plugin, "web", FAILED), unsynced());
        assert_eq!(fx.left(), [false; 3]);
    }
    fail_syncs_of_for_test(&[]);
    assert_eq!(
        detach(&fx.plugin, "web", FAILED),
        failure(ErrorCode::NotFound, "member not found")
    );
}

/// NET-1・REPAIR-4・#6068: 確定記録を消した後の同期に失敗したら、同期が通るまで、記録が 1 つも無いネットワークを「無い」と答えない。
#[test]
fn net1_6068_network_is_not_absent_until_its_removal_is_synced() {
    let _fault = SyncFault::on_this_thread();
    let fx = FailedAttach::new("unsynced-realized");
    let answers = || {
        [
            delete(&fx.plugin, "web"),
            attach(&fx.plugin, &attach_request("web", FAILED)),
            detach(&fx.plugin, "web", FAILED),
        ]
    };
    fail_syncs_of_for_test(&["@networks/web"]);
    assert!(fx.with_guard(|g| g.remove_realized()).is_err());
    // DNS ヘルパーの記録も同じ置き場なので、止まったとも確かめられない（#5837）。
    let unsynced = [
        "failed to stop or reload the dns helper: injected sync failure (INTERNAL); retry the request",
        "injected sync failure; the dns helper was not stopped or reloaded: injected sync failure (INTERNAL)",
        "injected sync failure; the dns helper was not stopped or reloaded: injected sync failure (INTERNAL)",
    ]
    .map(|message| failure(ErrorCode::Internal, message));
    for _ in 0..2 {
        assert_eq!(answers(), unsynced);
    }
    fail_syncs_of_for_test(&[]);
    let absent = failure(ErrorCode::NotFound, ABSENT);
    assert_eq!(answers(), [(); 3].map(|()| absent.clone()));
}

/// 生きたプロセスを `web` の DNS ヘルパーとして記録し、pid を返す。制御 socket は持たないので、停止は SIGKILL になる。
/// 止め損ねても 60 秒で終わる。本物のヘルパーは `bin_linux.rs` の実機前提の試験が見る。
fn start_helper(fx: &FailedAttach) -> u32 {
    // 停止が pidfd で回収するので、`wait` は呼ばない。
    #[allow(clippy::zombie_processes)]
    let pid = Command::new("sleep").arg("60").spawn().expect("sleep").id();
    let (nonce, listen) = helper_id();
    let identity = read_identity(pid).expect("identity");
    let record = DnsHelperRecord::new(identity, nonce, listen).expect("record");
    fx.with_guard(|g| g.write_dns_helper(&record).expect("write record"));
    pid
}

fn helper_id() -> (HelperNonce, DnsListenAddr) {
    let nonce = HelperNonce::new(GENERATION).expect("nonce");
    let listen = DnsListenAddr::new("10.89.1.1".parse().expect("addr"), 53).expect("listen");
    (nonce, listen)
}

/// ヘルパーのプロセスと、`dns-helper`・`dns-helper.intent` が残っているか。
fn helper_left(fx: &FailedAttach, pid: u32) -> [bool; 3] {
    let web = fx.root.0.join("@networks/web");
    [
        PathBuf::from(format!("/proc/{pid}")),
        web.join("dns-helper"),
        web.join("dns-helper.intent"),
    ]
    .map(|path| path.exists())
}

/// NET-5・REPAIR-4・D11: 確定記録のメンバーが居る間はヘルパーに触れず、居なくなれば切り離し・接続の失敗・削除のどれもが
/// プロセスと記録を片付ける。ヘルパーが無ければ何もしない。
#[test]
fn net5_5837_dns_helper_is_stopped_once_no_member_is_left() {
    let fx = FailedAttach::new("dns-stop");
    let not_found = failure(ErrorCode::NotFound, "member not found");
    let gone = [false; 3];
    assert_eq!(detach(&fx.plugin, "web", "c9"), not_found);
    assert_eq!(fx.count("dns.helper.stop"), (0, 0));

    let used = member(&fx.pins());
    fx.with_guard(|g| g.commit_member(&used).expect("commit member"));
    let pid = start_helper(&fx);
    // 動いているのに名前の読み直しに答えないので、切り離し済みとは答えない。
    assert_eq!(
        detach(&fx.plugin, "web", "c9"),
        failure(
            ErrorCode::Internal,
            "failed to stop or reload the dns helper: dns control socket is missing \
             (FAILED_PRECONDITION); retry the request"
        )
    );
    assert_eq!(helper_left(&fx, pid), [true, true, false]);
    assert_eq!(fx.count("dns.helper.stop"), (0, 0));
    fx.with_guard(|g| assert!(g.remove_member(used.id()).expect("remove member")));

    // 前の切り離しが止め損ねたヘルパーも、頼み直しの `NotFound` までに片付く。
    assert_eq!(detach(&fx.plugin, "web", "c9"), not_found);
    assert_eq!(helper_left(&fx, pid), gone);
    assert_eq!(fx.count("dns.helper.stop"), (1, 0));

    fx.save_claim(TOKEN, GENERATION, 0, true);
    let pid = start_helper(&fx);
    assert_eq!(
        attach(&fx.plugin, &attach_request("web", FAILED)),
        failure(
            ErrorCode::FailedPrecondition,
            "endpoint has a pending reclaim record"
        )
    );
    assert_eq!(helper_left(&fx, pid), gone);

    // 確定記録と同じ起動の意図記録は、候補を探さずに消える。
    let pid = start_helper(&fx);
    let (nonce, listen) = helper_id();
    let web = network::NetworkName::new("web").expect("name");
    let intent = DnsHelperIntent::new(web, nonce, listen);
    fx.with_guard(|g| g.write_dns_helper_intent(&intent).expect("write intent"));
    assert_eq!(detach(&fx.plugin, "web", FAILED), Ok(()));
    assert_eq!(helper_left(&fx, pid), gone);

    // その先の削除は、権限か bridge が無いので失敗する（成功までは `bin_linux.rs` が見る）。
    let pid = start_helper(&fx);
    let _ = delete(&fx.plugin, "web");
    assert_eq!(helper_left(&fx, pid), gone);
    assert_eq!(fx.count("dns.helper.stop"), (4, 0));
}

/// NET-5・ERR-1・REPAIR-5: 意図記録を片付けられない間は、記録のヘルパーだけを止め、切り離しを「済んだ」と答えず、
/// ネットワークも削除しない。接続の失敗は元のコードを保つ。原因が消えた後の切り離しで片付く。
#[test]
fn net5_5837_unfinished_dns_helper_start_is_reported_and_kept() {
    let fx = FailedAttach::new("dns-intent");
    fx.save_claim(TOKEN, GENERATION, 0, true);
    let pid = start_helper(&fx);
    let path = fx.root.0.join("@networks/web/dns-helper.intent");
    let mut new = std::fs::OpenOptions::new();
    let mut broken = new
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .expect("intent");
    broken.write_all(b"broken").expect("write intent");

    let (code, message) =
        attach(&fx.plugin, &attach_request("web", FAILED)).expect_err("pending claim");
    assert_eq!(code, ErrorCode::FailedPrecondition, "{message}");
    assert!(
        message.starts_with(
            "endpoint has a pending reclaim record; the dns helper was not stopped or reloaded: "
        ) && message.ends_with(" (DATA_LOSS)"),
        "{message}"
    );
    assert_eq!(helper_left(&fx, pid), [false, false, true]);

    // 削除の失敗が停止から来たものなら、コードは `Internal` で、切り離しと同じ文言になる。
    for answer in [
        detach(&fx.plugin, "web", FAILED),
        detach(&fx.plugin, "web", FAILED),
        delete(&fx.plugin, "web"),
    ] {
        let (code, message) = answer.expect_err("intent is kept");
        assert_eq!(code, ErrorCode::Internal, "{message}");
        assert!(
            message.starts_with("failed to stop or reload the dns helper: ")
                && message.ends_with(" (DATA_LOSS); retry the request"),
            "{message}"
        );
        assert_eq!(fx.left(), [false; 3]);
    }
    assert!(fx.root.0.join("@networks/web/realized").exists());
    assert!(path.exists());

    std::fs::remove_file(&path).expect("remove intent");
    assert_eq!(
        detach(&fx.plugin, "web", FAILED),
        failure(ErrorCode::NotFound, "member not found")
    );
}

/// NET-5・REPAIR-4・#6068: ヘルパーの記録を消した後の同期に失敗したら、同期が通るまで、記録が見えないことを「止まった」と
/// 読まない。切り離しと削除は `Internal`、接続の失敗は元のコードを保つ。使うメンバーが居る間は同期を求めない。
#[test]
fn net5_5837_dns_helper_is_not_stopped_until_its_removal_is_synced() {
    let _fault = SyncFault::on_this_thread();
    let fx = FailedAttach::new("dns-unsynced");
    fx.save_claim(TOKEN, GENERATION, 0, true);
    let pid = start_helper(&fx);
    let not_found = failure(ErrorCode::NotFound, "member not found");
    let pending = "endpoint has a pending reclaim record";
    let refused = || attach(&fx.plugin, &attach_request("web", FAILED));

    fail_syncs_of_for_test(&["@networks/web"]);
    // 1 回目は記録を消した同期に、2 回目からは見えない記録の同期のやり直しに失敗する。
    for answer in [
        detach(&fx.plugin, "web", "c9"),
        detach(&fx.plugin, "web", "c9"),
        delete(&fx.plugin, "web"),
    ] {
        assert_eq!(
            answer,
            failure(
                ErrorCode::Internal,
                "failed to stop or reload the dns helper: injected sync failure (INTERNAL); retry the request"
            )
        );
    }
    assert_eq!(helper_left(&fx, pid), [false; 3]);
    let unsynced = "the dns helper was not stopped or reloaded: injected sync failure (INTERNAL)";
    assert_eq!(
        refused(),
        failure(
            ErrorCode::FailedPrecondition,
            &format!("{pending}; {unsynced}")
        )
    );
    fail_syncs_of_for_test(&[]);
    assert_eq!(detach(&fx.plugin, "web", "c9"), not_found);
    assert_eq!(refused(), failure(ErrorCode::FailedPrecondition, pending));

    fx.with_guard(|g| g.commit_member(&member(&fx.pins())).expect("commit member"));
    fail_syncs_of_for_test(&["@networks/web"]);
    assert_eq!(detach(&fx.plugin, "web", "c9"), not_found);
}

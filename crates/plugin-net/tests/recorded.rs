//! 記録つきの `NetworkPlugin` の実装を、実物の記録の置き場で動かす結合試験（NET-1・PLUG-1・ERR-1・#4723・#4724）。Linux だけで動く。
//!
//! カーネル資源に触れる前に断る経路だけを、権限なしで照合する。
#![cfg(target_os = "linux")]

use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;
use std::sync::Arc;

use fandhe_container_core::observability::{OpName, OpRecorder};
use fandhe_container_core::traits::{
    AttachRequest, ContainerId, CreateNetworkRequest, DeleteNetworkRequest, DetachRequest,
    ErrorCode, IpCidr, NetworkName, NetworkPlugin as _,
};
use fandhe_container_net::netlink_route::IpPrefix;
use fandhe_container_net::network::{
    self, EndpointId, FailedAttachClaim, FailedCreateClaim, NetworkResourceNames,
};
use fandhe_container_net::network_store::{
    HostGeneration, MemberId, MemberIntent, NetnsIdentity, NetworkDefinition, NetworkStore,
    RealizedIntent, RealizedOp, RealizedRecord,
};
use fandhe_container_plugin_net::recorded::{RecordedNetwork, netns_dir};
use fandhe_container_plugin_net::rpc::RpcNetwork as _;

/// `0700` の状態ルート。`Drop` で消す。
struct Root(PathBuf);

impl Root {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("fc-pnet-rec-{tag}-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("state root");
        Self(path)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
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
    plugin
        .attach_member(request)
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

/// NET-1・SEC-1・#4724: 接続の失敗の請求書が残るコンテナは、接続も切り離しも断って請求書を残す。ほかのコンテナの接続は断らず、
/// netns の置き場を `0700` で作る（権限か資源が無いので、その先のカーネル操作で失敗する）。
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
    assert_eq!(detach(&plugin, "web", "c1"), pending);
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

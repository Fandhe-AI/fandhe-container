//! 名前を変えられた host veth の切り離しと、名前を変えられた bridge の削除の結合試験（NET-1・SEC-1・REPAIR-4・#6069）。
//!
//! 公開の入口で作ったネットワークと接続の、実物の veth と bridge の名前を `ip` で変え、切り離し・ネットワークの削除・
//! 途中で落ちた操作の照合・作成の失敗の回収が「無い」と取り違えないことを確かめる。非特権 user namespace と `ip` が要るため
//! `#[ignore]` で分ける。実行方法は `docs/verification/real-machine-tests.md`。Linux のみ。

#![cfg(target_os = "linux")]

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use fandhe_container_net::error::NetErrorCode;
use fandhe_container_net::netlink_route::{IpPrefix, NetlinkRouteSocket};
use fandhe_container_net::netns::ContainerNetns;
use fandhe_container_net::network::reconcile::{RealizedReconcile, reconcile_network_recorded};
use fandhe_container_net::network::recorded::{
    RecordedError, attach_container_recorded, create_network_recorded, delete_network_recorded,
    detach_container_recorded, detach_member_recorded,
};
use fandhe_container_net::network::{
    AttachedContainer, ContainerAttachSpec, CreatedNetwork, EndpointId, FailedCreateClaim,
    NetworkCreateSpec, NetworkName, PortRegistry, StaticIpam, attach_container, create_network,
    delete_network, reclaim_failed_create,
};
use fandhe_container_net::network_store::{
    HostGeneration, MemberId, NetworkDefinition, NetworkStore, RealizedIntent, RealizedOp,
};
use fandhe_container_net::nftables_batch::{NetlinkNetfilterSocket, NftFamily};

const NETWORK: &str = "it6069";
const TIMEOUT: Duration = Duration::from_secs(10);
/// 子役へ、親の network namespace（子が隔離されたことの確認用）と置き場を渡す。
const PARENT_NS: &str = "FANDHE_NET_DETACH_RENAMED_PARENT_NS";
const BASE: &str = "FANDHE_NET_DETACH_RENAMED_BASE";
const OK_LINE: &str = "net1_6069: ok detached=3 refused=4 bystanders=kept";
const BRIDGE_OK_LINE: &str = "net1_6069: ok deleted=7 refused=5 bystanders=kept";

const SEVERAL: &str = "veth ownership token is on several links (ownership not proven)";
const ELSEWHERE: &str = "veth is not attached to the network bridge (ownership not proven)";
const SEVERAL_BRIDGES: &str = "bridge ownership token is on several links (ownership not proven)";
const NOT_PASSED: &str = "a live container is attached but not passed to delete";

/// 失敗したときの (コード, 文言)。
type Detached = Result<(), (NetErrorCode, String)>;
/// link の一覧とテーブル名の一覧。
type Kernel = (String, Vec<String>);

fn ip(args: &[&str]) -> String {
    let out = Command::new("ip").args(args).output().unwrap();
    assert!(out.status.success(), "ip {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

/// link の一覧。カーネルが遅れて変えるフラグと `state` は除く（番号・名前・master・別名・アドレスは残る）。
fn links() -> String {
    settled(&ip(&["-o", "link", "show"]))
}

fn link(name: &str) -> String {
    settled(&ip(&["-o", "link", "show", name]))
}

fn settled(shown: &str) -> String {
    let line = |line: &str| {
        let mut words: Vec<&str> = line.split_whitespace().collect();
        words.retain(|word| !word.starts_with('<'));
        if let Some(at) = words.iter().position(|word| *word == "state") {
            words.drain(at..at + 2);
        }
        words.join(" ") + "\n"
    };
    shown.lines().map(line).collect()
}

fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

struct Fixture {
    route: NetlinkRouteSocket,
    nft: NetlinkNetfilterSocket,
    store: NetworkStore,
    ns_dir: PathBuf,
    net: CreatedNetwork,
}

impl Fixture {
    fn new(base: &Path) -> Self {
        let (store_dir, ns_dir) = (base.join("store"), base.join("ns"));
        mkdir(&store_dir);
        mkdir(&ns_dir);
        let route = NetlinkRouteSocket::open().unwrap();
        let nft = NetlinkNetfilterSocket::open().unwrap();
        let prefix = |last| IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 233, 0, last)), 24).unwrap();
        let name = NetworkName::new(NETWORK).unwrap();
        let def = NetworkDefinition::bridge(NETWORK, prefix(0)).unwrap();
        let store = NetworkStore::open(&store_dir).unwrap();
        store.create(&def).unwrap();
        let net = {
            let global = store.lock_global_exclusive().unwrap();
            let guard = global.lock_network(&name).unwrap();
            let spec = NetworkCreateSpec::new(name.clone(), prefix(1)).unwrap();
            create_network_recorded(&route, &nft, &guard, &def, &spec, TIMEOUT).unwrap()
        };
        Self {
            route,
            nft,
            store,
            ns_dir,
            net,
        }
    }

    fn attach(&self, id: &str) -> AttachedContainer<ContainerNetns> {
        let global = self.store.lock_global_exclusive().unwrap();
        let guard = global.lock_network(&self.net.name).unwrap();
        let ep = EndpointId::new(id).unwrap();
        let spec = ContainerAttachSpec::new(ep, &self.net, self.ns_dir.clone()).unwrap();
        attach_container_recorded(
            &self.route,
            &self.nft,
            &guard,
            &MemberId::new(id).unwrap(),
            &spec,
            &[],
            &mut PortRegistry::new(),
            TIMEOUT,
        )
        .unwrap()
    }

    /// c1 を、生きたハンドルで切り離す。
    fn detach_container(&self, c1: AttachedContainer<ContainerNetns>) -> Detached {
        let global = self.store.lock_global_exclusive().unwrap();
        let guard = global.lock_network(&self.net.name).unwrap();
        detach_container_recorded(
            &self.route,
            &self.nft,
            &guard,
            &MemberId::new("c1").unwrap(),
            c1,
            Vec::new(),
            &mut PortRegistry::new(),
            TIMEOUT,
        )
        .map(|report| assert!(report.leftover.is_empty(), "{report:?}"))
        .map_err(|e| match e {
            RecordedError::Op(e) => (e.code(), e.message().to_owned()),
            other => panic!("{other:?}"),
        })
    }

    /// c1 を、記録だけから切り離す（古い入口の `reclaim_failed_attach` と同じ本体を通る）。
    fn detach_member(&self, timeout: Duration) -> Detached {
        let global = self.store.lock_global_exclusive().unwrap();
        let guard = global.lock_network(&self.net.name).unwrap();
        detach_member_recorded(
            &self.route,
            &self.nft,
            &guard,
            &MemberId::new("c1").unwrap(),
            &self.ns_dir,
            &mut PortRegistry::new(),
            timeout,
        )
        .map(|report| assert!(report.leftover.is_empty(), "{report:?}"))
        .map_err(|e| match e {
            RecordedError::Op(e) => (e.code(), e.message().to_owned()),
            other => panic!("{other:?}"),
        })
    }

    /// (メンバー記録の id, c1 の pin の有無, c1 の所有記録の有無)。
    fn left(&self) -> (Vec<String>, bool, bool) {
        let global = self.store.lock_global_exclusive().unwrap();
        let guard = global.lock_network(&self.net.name).unwrap();
        let members = guard.members().unwrap();
        (
            members.iter().map(|m| m.id().as_str().to_owned()).collect(),
            self.ns_dir.join("c1").exists(),
            self.ns_dir.join(".owned/c1").exists(),
        )
    }

    /// 断られ、link・pin・記録のどれも変わらないことを確かめる。
    fn refuses(&self, run: impl FnOnce() -> Detached, code: NetErrorCode, message: Option<&str>) {
        let before = (links(), self.left());
        let (got, text) = run().unwrap_err();
        assert_eq!(got, code, "{text}");
        if let Some(message) = message {
            assert_eq!(text, message);
        }
        assert_eq!((links(), self.left()), before, "{text}");
    }
}

/// NET-1・SEC-1・REPAIR-4・#6069: 名前を変えられた自分の veth を「無い」と取り違えず、証明できれば消し、できなければ
/// 記録ごと残す。ほかの接続の veth・別の世代の別名を持つ link・別名の無い link には触れない。
#[test]
#[ignore = "needs an unprivileged user namespace and ip; NET-1・SEC-1・#6069. See AGENTS.md real-machine tests"]
fn net1_6069_public_detach_finds_a_renamed_veth() {
    in_own_namespaces(
        "net1_6069_public_detach_finds_a_renamed_veth",
        OK_LINE,
        child,
    );
}

/// NET-1・SEC-1・REPAIR-4・#6069: 名前を変えられた自分の bridge を「無い」と取り違えず、証明できれば消し、できなければ
/// 記録ごと残す。`delete_network` に渡されていない接続の veth も同じ。ほかのネットワークの bridge・前方一致だけの別名を
/// 持つ link・別名の無い link には触れない。
#[test]
#[ignore = "needs an unprivileged user namespace and ip; NET-1・SEC-1・#6069. See AGENTS.md real-machine tests"]
fn net1_6069_public_delete_finds_a_renamed_bridge() {
    let test = "net1_6069_public_delete_finds_a_renamed_bridge";
    in_own_namespaces(test, BRIDGE_OK_LINE, bridge_child);
}

/// `test` の自分自身を user・network・mount namespace の中で動かし直し、`child` が最後まで通ったことを確かめる。
fn in_own_namespaces(test: &str, ok_line: &str, child: fn(&Path)) {
    let own_ns = fs::read_link("/proc/self/ns/net").unwrap();
    if let (Some(parent), Some(base)) = (std::env::var_os(PARENT_NS), std::env::var_os(BASE)) {
        assert_ne!(own_ns.as_os_str(), parent, "run via the parent role");
        child(Path::new(&base));
        println!("{ok_line}");
        return;
    }
    let base = std::env::temp_dir().join(format!("fc-{test}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    mkdir(&base);
    let out = Command::new("timeout")
        .args(["-k", "5", "60", "unshare", "-rnm", "--"])
        .arg(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "--no-capture"])
        .arg(test)
        .env(PARENT_NS, own_ns)
        .env(BASE, &base)
        .output()
        .unwrap();
    // 子の mount namespace は消えているので、pin のファイルも消せる。
    fs::remove_dir_all(&base).unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "child failed: {out:?}");
    assert!(stdout.contains(ok_line), "{stdout}");
    println!("{ok_line}");
}

fn child(base: &Path) {
    let fx = Fixture::new(base);
    let sibling = fx.attach("c2");
    let bridge = fx.net.bridge.as_str();
    ip(&[
        "link", "add", "dup0", "type", "veth", "peer", "name", "plain0",
    ]);
    ip(&[
        "link", "add", "stale0", "type", "veth", "peer", "name", "stale1",
    ]);
    ip(&["link", "add", "foreign0", "type", "bridge"]);
    // 自分の別名と世代だけが違う link。同じ bridge につながっている。
    let stale = format!("{}/ep/c1/g/{}", fx.net.bridge_token, "0".repeat(32));
    ip(&["link", "set", "stale0", "alias", &stale, "master", bridge]);
    let names = [sibling.host_veth.as_str(), "stale0", "plain0", "dup0"];
    let bystanders = || names.map(link);
    let before = bystanders();
    assert!(before[1].contains(&stale) && !before[2].contains("alias"));

    let attach_renamed = || {
        let c1 = fx.attach("c1");
        ip(&["link", "set", c1.host_veth.as_str(), "name", "moved0"]);
        assert_eq!(fx.left(), (vec!["c1".into(), "c2".into()], true, true));
        c1
    };
    let detached = |case: &str| {
        assert!(
            !links().contains("moved0"),
            "{case}: the renamed veth is left"
        );
        assert_eq!(fx.left(), (vec!["c2".into()], false, false), "{case}");
        assert_eq!(bystanders(), before, "{case}");
    };

    // 生きたハンドルからの切り離し。元の名前が空いているときと、他人の link に使われているとき。
    fx.detach_container(attach_renamed()).unwrap();
    detached("container");
    let c1 = attach_renamed();
    let name = c1.host_veth.as_str().to_owned();
    ip(&[
        "link", "add", &name, "type", "veth", "peer", "name", "taken1",
    ]);
    let taken = link(&name);
    fx.detach_container(c1).unwrap();
    detached("container, name taken");
    assert_eq!(link(&name), taken);
    ip(&["link", "del", &name]);

    // 記録だけからの切り離し。断った後は、原因が消えれば同じ呼び出しで収束する。
    let token = attach_renamed().host_token;
    let failed = NetErrorCode::FailedPrecondition;
    ip(&["link", "set", "dup0", "alias", &token]);
    fx.refuses(|| fx.detach_member(TIMEOUT), failed, Some(SEVERAL));
    ip(&["link", "set", "dup0", "alias", ""]);
    ip(&["link", "set", "moved0", "master", "foreign0"]);
    fx.refuses(|| fx.detach_member(TIMEOUT), failed, Some(ELSEWHERE));
    ip(&["link", "set", "moved0", "master", bridge]);
    fx.refuses(
        || fx.detach_member(Duration::ZERO),
        NetErrorCode::Timeout,
        None,
    );
    fx.detach_member(TIMEOUT).unwrap();
    detached("member");

    // 生きたハンドルからの切り離しも、決めきれなければ断る。
    let c1 = attach_renamed();
    ip(&["link", "set", "dup0", "alias", &c1.host_token]);
    fx.refuses(|| fx.detach_container(c1), failed, Some(SEVERAL));
}

/// 記録つきの入口で使うネットワーク `web6069`（10.234.0.0/24）と、記録の無い入口で使う `raw6069`。
fn bridge_child(base: &Path) {
    // `it6069` は、触れてはいけないほかのネットワーク。接続も 1 つ持つ。
    let other = Fixture::new(base);
    let other_veth = other.attach("c2").host_veth;
    let (route, nft, store) = (&other.route, &other.nft, &other.store);
    let prefix = |last| IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 234, 0, last)), 24).unwrap();
    let web = NetworkName::new("web6069").unwrap();
    let def = NetworkDefinition::bridge("web6069", prefix(0)).unwrap();
    store.create(&def).unwrap();

    ip(&["link", "add", "near0", "type", "bridge"]);
    ip(&["link", "add", "plain0", "type", "bridge"]);
    ip(&["link", "add", "dup0", "type", "bridge"]);
    let names = [
        other.net.bridge.as_str(),
        other_veth.as_str(),
        "near0",
        "plain0",
        "dup0",
    ];
    let bystanders = || names.map(link);
    let tables = || {
        let all = nft.dump_table_names(NftFamily::Ipv4, "fandhe", 64, TIMEOUT);
        let mut all: Vec<_> = all.unwrap().iter().map(|t| t.as_str().to_owned()).collect();
        all.sort();
        all
    };
    let (links_before, tables_before) = (links(), tables());

    let spec = |name: &NetworkName| NetworkCreateSpec::new(name.clone(), prefix(1)).unwrap();
    let rename = |from: &str, to: &str| {
        ip(&["link", "set", from, "down"]);
        ip(&["link", "set", from, "name", to, "up"]);
    };
    // `moved0` へ名前を変え、所有トークンに 1 文字足しただけの別名を `near0` に付ける。
    let renamed = |net: CreatedNetwork| {
        rename(net.bridge.as_str(), "moved0");
        let near = format!("{}0", net.bridge_token);
        ip(&["link", "set", "near0", "alias", &near]);
        (net, bystanders())
    };
    let create = || {
        let global = store.lock_global_exclusive().unwrap();
        let guard = global.lock_network(&web).unwrap();
        renamed(create_network_recorded(route, nft, &guard, &def, &spec(&web), TIMEOUT).unwrap())
    };
    let delete = || -> Detached {
        let global = store.lock_global_exclusive().unwrap();
        let guard = global.lock_network(&web).unwrap();
        delete_network_recorded(route, nft, &guard, &mut PortRegistry::new(), TIMEOUT)
            .map(|report| assert!(report.leftover.is_empty(), "{report:?}"))
            .map_err(|e| match e {
                RecordedError::Op(e) => (e.code(), e.message().to_owned()),
                RecordedError::Store(e) => (e.code(), e.message().to_owned()),
                other => panic!("{other:?}"),
            })
    };
    // (`realized` の有無, `realized.intent` の有無)。
    let recorded = || {
        let global = store.lock_global_exclusive().unwrap();
        let guard = global.lock_network(&web).unwrap();
        (
            guard.realized().unwrap().is_some(),
            guard.realized_intent().unwrap().is_some(),
        )
    };
    // bridge とテーブルが消え、ほかの link とテーブルは変わらない。
    let gone = |case: &str, before: &[String; 5]| {
        assert!(!links().contains("moved0"), "{case}: the bridge is left");
        assert_eq!(&bystanders(), before, "{case}");
        assert_eq!(tables(), tables_before, "{case}");
        assert_eq!(recorded(), (false, false), "{case}");
    };
    // 断られ、link とテーブルのどれも変わらない。
    let refused = |got: Detached, code: NetErrorCode, text: Option<&str>, before: &Kernel| {
        let (got, message) = got.unwrap_err();
        assert_eq!(got, code, "{message}");
        assert!(text.is_none_or(|text| message == text), "{message}");
        assert_eq!(&(links(), tables()), before, "{message}");
    };
    let failed = NetErrorCode::FailedPrecondition;

    // ネットワークの削除。元の名前が空いているときと、他人の bridge に使われているとき。
    let (_, before) = create();
    delete().unwrap();
    gone("delete", &before);
    let (net, before) = create();
    let name = net.bridge.as_str();
    ip(&["link", "add", name, "type", "bridge"]);
    let taken = link(name);
    delete().unwrap();
    gone("delete, name taken", &before);
    assert_eq!(link(name), taken);
    ip(&["link", "del", name]);

    // 2 本の一致では断り、削除の途中の記録が残る。続く削除（先頭の照合）も断る。原因が消えれば片付く。
    let (net, before) = create();
    ip(&["link", "set", "dup0", "alias", &net.bridge_token]);
    let kernel = (links(), tables());
    refused(delete(), failed, Some(SEVERAL_BRIDGES), &kernel);
    assert_eq!(recorded(), (true, true));
    refused(delete(), failed, None, &kernel);
    assert_eq!(recorded(), (true, true));
    ip(&["link", "set", "dup0", "alias", ""]);
    delete().unwrap();
    gone("delete, resumed", &before);

    // 前の boot の記録からの削除。link の一覧で決められなくても断らない（断ると、残った意図記録を照合できない）。
    let (net, _) = create();
    ip(&["link", "del", "moved0"]);
    for name in ["dup0", "near0"] {
        ip(&["link", "set", name, "alias", &net.bridge_token]);
    }
    let before = bystanders();
    let path = base.join("store/@networks/web6069/realized");
    let record = std::fs::read_to_string(&path).unwrap();
    let now = HostGeneration::current().unwrap();
    let old = record.replace(now.boot_id(), "00000000-0000-0000-0000-000000000000");
    assert_ne!(record, old);
    std::fs::write(&path, old).unwrap();
    delete().unwrap();
    gone("delete after a reboot", &before);
    ip(&["link", "set", "dup0", "alias", ""]);

    // 途中で落ちた作成（カーネルの資源と意図記録だけがある）。昇格せずに巻き戻し、同じ名前で作り直せる。
    let (net, before) = renamed(create_network(route, nft, &spec(&web), TIMEOUT).unwrap());
    {
        let global = store.lock_global_exclusive().unwrap();
        let guard = global.lock_network(&web).unwrap();
        let intent = RealizedIntent::new(
            RealizedOp::Create,
            web.clone(),
            &net.bridge_token,
            prefix(0),
            prefix(1),
            HostGeneration::current().unwrap(),
        );
        guard.write_realized_intent(&intent.unwrap()).unwrap();
        let report = reconcile_network_recorded(route, nft, &guard, TIMEOUT).unwrap();
        assert_eq!(report.realized, RealizedReconcile::RolledBack);
    }
    gone("crashed create", &before);

    // 作成の失敗の回収。
    let raw = NetworkName::new("raw6069").unwrap();
    let (net, before) = renamed(create_network(route, nft, &spec(&raw), TIMEOUT).unwrap());
    let claim = FailedCreateClaim::from_created(&net);
    ip(&["link", "set", "dup0", "alias", &net.bridge_token]);
    let kernel = (links(), tables());
    let reclaim = || {
        reclaim_failed_create(route, nft, &claim, TIMEOUT)
            .map(drop)
            .map_err(|e| (e.code(), e.message().to_owned()))
    };
    refused(reclaim(), failed, Some(SEVERAL_BRIDGES), &kernel);
    ip(&["link", "set", "dup0", "alias", ""]);
    reclaim().unwrap();
    gone("reclaim", &before);

    // 名前を変えられた bridge の下の接続。c1 の veth も名前を変えられていて、渡さなければ何も消さずに断る。
    let net = create_network(route, nft, &spec(&raw), TIMEOUT).unwrap();
    let mut ipam = StaticIpam::for_network(&net).unwrap();
    let mut ports = PortRegistry::new();
    let mut attach = |id: &str| {
        let ep = EndpointId::new(id).unwrap();
        let spec = ContainerAttachSpec::new(ep, &net, base.join("raw-ns")).unwrap();
        attach_container(route, nft, &spec, &mut ipam, &mut ports, TIMEOUT).unwrap()
    };
    mkdir(&base.join("raw-ns"));
    let (c1, c3) = (attach("c1"), attach("c3"));
    rename(c1.host_veth.as_str(), "moved1");
    for bridge_renamed in [false, true] {
        let (net, before) = if bridge_renamed {
            renamed(net.clone())
        } else {
            (net.clone(), bystanders())
        };
        let kernel = (links(), tables());
        let e = delete_network(route, nft, &net, Vec::new(), &mut ipam, &mut ports, TIMEOUT);
        let refusal = e.map(drop).map_err(|e| (e.code(), e.message().to_owned()));
        refused(refusal, failed, Some(NOT_PASSED), &kernel);
        assert_eq!(bystanders(), before);
    }
    let before = bystanders();
    let passed = vec![c1, c3];
    let report = delete_network(route, nft, &net, passed, &mut ipam, &mut ports, TIMEOUT).unwrap();
    assert!(report.leftover.is_empty(), "{report:?}");
    gone("delete with containers", &before);

    // 後始末の確認。目印の別名を外せば、始めの状態に戻っている。
    ip(&["link", "set", "near0", "alias", ""]);
    assert_eq!(links(), links_before);
}

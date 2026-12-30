//! 名前を変えられた host veth の切り離しの結合試験（NET-1・SEC-1・REPAIR-4・#6069）。
//!
//! 公開の入口で作ったネットワークと接続の、実物の veth の名前を `ip` で変え、`detach_container_recorded` と
//! `detach_member_recorded` が「無い」と取り違えないことを確かめる。非特権 user namespace と `ip` が要るため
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
use fandhe_container_net::network::recorded::{
    RecordedError, attach_container_recorded, create_network_recorded, detach_container_recorded,
    detach_member_recorded,
};
use fandhe_container_net::network::{
    AttachedContainer, ContainerAttachSpec, CreatedNetwork, EndpointId, NetworkCreateSpec,
    NetworkName, PortRegistry,
};
use fandhe_container_net::network_store::{MemberId, NetworkDefinition, NetworkStore};
use fandhe_container_net::nftables_batch::NetlinkNetfilterSocket;

const NETWORK: &str = "it6069";
const TIMEOUT: Duration = Duration::from_secs(10);
/// 子役へ、親の network namespace（子が隔離されたことの確認用）と置き場を渡す。
const PARENT_NS: &str = "FANDHE_NET_DETACH_RENAMED_PARENT_NS";
const BASE: &str = "FANDHE_NET_DETACH_RENAMED_BASE";
const OK_LINE: &str = "net1_6069: ok detached=3 refused=4 bystanders=kept";

const SEVERAL: &str = "veth ownership token is on several links (ownership not proven)";
const ELSEWHERE: &str = "veth is not attached to the network bridge (ownership not proven)";

/// 失敗したときの (コード, 文言)。
type Detached = Result<(), (NetErrorCode, String)>;

fn ip(args: &[&str]) -> String {
    let out = Command::new("ip").args(args).output().unwrap();
    assert!(out.status.success(), "ip {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn links() -> String {
    ip(&["-o", "link", "show"])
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
    let own_ns = fs::read_link("/proc/self/ns/net").unwrap();
    if let (Some(parent), Some(base)) = (std::env::var_os(PARENT_NS), std::env::var_os(BASE)) {
        assert_ne!(own_ns.as_os_str(), parent, "run via the parent role");
        return child(Path::new(&base));
    }
    let base = std::env::temp_dir().join(format!("fc-detach-renamed-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    mkdir(&base);
    let out = Command::new("timeout")
        .args(["-k", "5", "60", "unshare", "-rnm", "--"])
        .arg(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "--no-capture"])
        .arg("net1_6069_public_detach_finds_a_renamed_veth")
        .env(PARENT_NS, own_ns)
        .env(BASE, &base)
        .output()
        .unwrap();
    // 子の mount namespace は消えているので、pin のファイルも消せる。
    fs::remove_dir_all(&base).unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "child failed: {out:?}");
    assert!(stdout.contains(OK_LINE), "{stdout}");
    println!("{OK_LINE}");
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
    let bystanders = || names.map(|name| ip(&["-o", "link", "show", name]));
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
    let taken = ip(&["-o", "link", "show", &name]);
    fx.detach_container(c1).unwrap();
    detached("container, name taken");
    assert_eq!(ip(&["-o", "link", "show", &name]), taken);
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
    println!("{OK_LINE}");
}

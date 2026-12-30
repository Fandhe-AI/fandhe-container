//! 意図記録だけ・請求書だけが残った接続の回収を、実物の veth・netns の pin・nftables で確かめる実機前提の試験（NET-1・SEC-1・REPAIR-4）。
//!
//! root・`unshare --net --mount`・`ip` を要するため `#[ignore]` で分ける。実行方法は `docs/verification/real-machine-tests.md`。

use std::path::Path;
use std::process::Command;

use super::*;
use crate::netns::tests::output_bounded;
use crate::network::recorded::{
    attach_container_recorded, create_network_recorded, detach_member_recorded,
    reclaim_attach_recorded,
};
use crate::network::{
    ContainerAttachSpec, DeleteResource, DeleteStep, FailedAttachClaim, IpPrefix,
    NetworkCreateSpec, PortRegistry, host_owner_token,
};
use crate::network_store::{MemberId, NetworkLockGuard};

const T: Duration = Duration::from_secs(10);
/// 子役へ、親の network namespace（子が隔離されたことの確認用）と置き場を渡す。
const PARENT_NS: &str = "FANDHE_NET_RECLAIM_PARENT_NS";
const BASE: &str = "FANDHE_NET_RECLAIM_BASE";
const OK_LINE: &str = "net1_5833: ok reclaimed=4 refused=3 sibling=kept claim=reclaimed";

fn net_ns() -> String {
    let link = std::fs::read_link("/proc/self/ns/net").unwrap();
    link.to_str().unwrap().to_owned()
}

fn ip(args: &[&str]) -> std::process::Output {
    output_bounded(Command::new("ip").args(args), T)
}

fn ip_ok(args: &[&str]) {
    let out = ip(args);
    assert!(out.status.success(), "ip {args:?}: {out:?}");
}

/// `ip -o link show` の 1 行。デバイスが無いときだけ `None`。
fn link(name: &str) -> Option<String> {
    let out = ip(&["-o", "link", "show", name]);
    if out.status.success() {
        return Some(String::from_utf8(out.stdout).unwrap());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(stderr.contains("does not exist"), "{stderr}");
    None
}

/// 確定記録を同じ内容の意図記録へ戻し、確定記録を書く前に落ちた状態にする。
fn uncommit(guard: &NetworkLockGuard<'_>, id: &MemberId) -> MemberIntent {
    let members = guard.members().unwrap();
    let rec = members.iter().find(|m| m.id() == id).unwrap();
    let dir = rec.netns_dir_record();
    let intent = MemberIntent::new(
        id.clone(),
        rec.endpoint().clone(),
        rec.address(),
        rec.token(),
    )
    .and_then(|i| i.with_netns_dir(dir.path()))
    .and_then(|i| i.with_netns_dir_id(dir.dir_id()))
    .unwrap();
    guard.remove_member(id).unwrap();
    guard.write_member_intent(&intent).unwrap();
    intent
}

/// 確定記録を請求書へ置き換え、接続の失敗で veth と pin だけが残った状態にする。
fn unclaimed(guard: &NetworkLockGuard<'_>, id: &MemberId) -> FailedAttachClaim {
    let members = guard.members().unwrap();
    let rec = members.iter().find(|m| m.id() == id).unwrap();
    let (network, generation) = rec.token().split_once("/ep/c1/g/").unwrap();
    let claim = FailedAttachClaim::for_test(
        name(),
        rec.endpoint().clone(),
        network,
        generation,
        true,
        true,
        false,
    )
    .with_pin_for_test(rec.pin())
    .with_pin_dir_for_test(rec.netns_dir_record().dir_id());
    guard.remove_member(id).unwrap();
    guard.save_reclaim_attach(&claim).unwrap();
    claim
}

/// NET-1・SEC-1・REPAIR-4・#5833: 全部・pin だけ・bridge につながる前の veth・名前を変えられた veth のどれが残っても回収でき、同じアドレスで
/// 接続し直せる。実体が無く記録だけのときも成功する。
/// veth の別名・master・pin の所有記録のどれかが違えば何も消さない。ポートを公開した別の接続は残る。
/// 請求書だけが残った接続も同じ（#5834）。期限切れなら何も消さない（REPAIR-5）。
#[test]
#[ignore = "needs root, unshare --net --mount and ip; NET-1・SEC-1・#5833. See AGENTS.md real-machine tests"]
fn net1_5833_real_pending_attach_is_reclaimed_or_kept() {
    if let (Ok(parent), Ok(base)) = (std::env::var(PARENT_NS), std::env::var(BASE)) {
        assert_ne!(net_ns(), parent, "run via the parent role");
        return child(Path::new(&base));
    }
    let base = Tmp::new("real-pending");
    let mut cmd = Command::new("unshare");
    cmd.args(["--net", "--mount", "--"])
        .arg(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "--no-capture", "--test-threads=1"])
        .arg("network::reconcile::tests::pending_privileged::net1_5833_real_pending_attach_is_reclaimed_or_kept")
        .env(PARENT_NS, net_ns())
        .env(BASE, &base.0);
    let out = output_bounded(&mut cmd, Duration::from_secs(60));
    assert!(out.status.success(), "child failed: {out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(OK_LINE),
        "{out:?}"
    );
    println!("{OK_LINE}");
}

fn child(base: &Path) {
    use std::os::unix::fs::DirBuilderExt as _;
    let (store_dir, ns_dir) = (base.join("store"), base.join("ns"));
    for d in [&store_dir, &ns_dir] {
        std::fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    let route = NetlinkRouteSocket::open().unwrap();
    let nft = NetlinkNetfilterSocket::open().unwrap();
    // 公開先はホスト自身のアドレスでなければ断られる（NET-1）。
    ip_ok(&["addr", "add", "192.0.2.10/32", "dev", "lo"]);
    let prefix = |last| IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 232, 0, last)), 24).unwrap();
    let def = NetworkDefinition::bridge("web", prefix(0)).unwrap();
    let store = NetworkStore::open(&store_dir).unwrap();
    store.create(&def).unwrap();
    let global = store.lock_global_exclusive().unwrap();
    let guard = global.lock_network(&name()).unwrap();
    let spec = NetworkCreateSpec::new(name(), prefix(1)).unwrap();
    let net = create_network_recorded(&route, &nft, &guard, &def, &spec, T).unwrap();

    let mut ports = PortRegistry::new();
    let mut attach = |id: &str, publishes: Vec<PortPublish>| {
        let spec = ContainerAttachSpec::new(ep(id), &net, ns_dir.clone())
            .and_then(|s| s.with_port_publishes(publishes))
            .unwrap();
        let id = MemberId::new(id).unwrap();
        attach_container_recorded(&route, &nft, &guard, &id, &spec, &[], &mut ports, T).unwrap()
    };
    let web = PortPublish::new(PortProtocol::Tcp, Ipv4Addr::new(192, 0, 2, 10), 8091, 80).unwrap();
    let sibling = attach("c2", vec![web]);
    let sibling_link = link(sibling.host_veth.as_str());
    assert!(sibling_link.is_some());

    let c1 = MemberId::new("c1").unwrap();
    let veth = VethNames::derive(&ep("c1")).unwrap().host().clone();
    let veth = veth.as_str();
    let (pin, owned) = (ns_dir.join("c1"), ns_dir.join(".owned/c1"));
    let detach = || {
        // c1 はポートを公開しないので、解放する予約は無い。
        let mut ports = PortRegistry::new();
        detach_member_recorded(&route, &nft, &guard, &c1, &ns_dir, &mut ports, T)
    };

    let mut address = None;
    for crash in ["all", "pin-only", "no-master", "renamed"] {
        let attached = attach("c1", Vec::new());
        assert_eq!(*address.get_or_insert(attached.address), attached.address);
        drop(attached);
        let intent = uncommit(&guard, &c1);

        match crash {
            "pin-only" => ip_ok(&["link", "del", veth]),
            "no-master" => ip_ok(&["link", "set", veth, "nomaster"]),
            "renamed" => {
                ip_ok(&["link", "set", veth, "name", "moved0"]);
                assert!(link("moved0").is_some());
            }
            _ => {
                let refused = |what: &str| {
                    let before = (link(veth), std::fs::read(&owned).unwrap());
                    let Err(RecordedError::Op(e)) = detach() else {
                        panic!("{what}: not refused");
                    };
                    assert_eq!(
                        (e.step, e.error.code(), e.error.message()),
                        (
                            DeleteStep::Validate,
                            NetErrorCode::FailedPrecondition,
                            format!(
                                "unfinished attach left resources: {what}; manual reclaim required"
                            )
                            .as_str()
                        )
                    );
                    assert!(before.0.is_some() && pin.exists(), "{what}");
                    assert_eq!(
                        (link(veth), std::fs::read(&owned).unwrap()),
                        before,
                        "{what}"
                    );
                };
                ip_ok(&["link", "set", veth, "alias", "someone-else"]);
                refused("host veth ownership not proven");
                ip_ok(&["link", "set", veth, "alias", intent.token()]);

                ip_ok(&["link", "add", "other0", "type", "bridge"]);
                ip_ok(&["link", "set", veth, "master", "other0"]);
                refused("host veth is attached elsewhere");
                ip_ok(&["link", "set", veth, "master", net.bridge.as_str()]);

                let record = std::fs::read_to_string(&owned).unwrap();
                let other = record.replace(
                    intent.token(),
                    &intent.token().replace("/ep/c1/", "/ep/c2/"),
                );
                assert_ne!(other, record);
                std::fs::write(&owned, other).unwrap();
                refused("netns pin ownership not proven (FAILED_PRECONDITION)");
                std::fs::write(&owned, record).unwrap();
            }
        }

        let report = detach().unwrap_or_else(|e| panic!("{crash}: {e:?}"));
        assert_eq!(
            report.removed,
            [
                DeleteResource::Veth(VethNames::derive(&ep("c1")).unwrap().host().clone()),
                DeleteResource::Netns(pin.clone()),
            ],
            "{crash}"
        );
        assert_eq!((link(veth), link("moved0")), (None, None), "{crash}");
        assert!(!pin.exists() && !owned.exists(), "{crash}");
        assert!(guard.member_intents().unwrap().is_empty(), "{crash}");
        // 記録だけが残り実体が無いときも成功し、記録を消す。
        guard.write_member_intent(&intent).unwrap();
        detach().unwrap_or_else(|e| panic!("{crash}: {e:?}"));
        assert!(guard.member_intents().unwrap().is_empty(), "{crash}");
        assert_eq!(link(sibling.host_veth.as_str()), sibling_link, "{crash}");
        assert!(ns_dir.join("c2").exists() && ns_dir.join(".owned/c2").exists());
    }

    // 請求書だけが残った接続（#5834）。
    let attached = attach("c1", Vec::new());
    assert_eq!(Some(attached.address), address);
    drop(attached);
    let claim = unclaimed(&guard, &c1);
    let alias = host_owner_token(claim.token(), claim.endpoint(), claim.generation());
    let reclaim =
        |timeout| reclaim_attach_recorded(&route, &nft, &guard, claim.endpoint(), &ns_dir, timeout);
    let claims = || guard.reclaim_records().unwrap().attach;
    let kept = |timeout, code: NetErrorCode| {
        let before = (link(veth), std::fs::read(&owned).unwrap());
        let Err(RecordedError::Op(e)) = reclaim(timeout) else {
            panic!("{code:?}: not refused");
        };
        assert_eq!((e.step, e.error.code()), (DeleteStep::Validate, code));
        assert!(before.0.is_some() && pin.exists(), "{code:?}");
        assert_eq!((link(veth), std::fs::read(&owned).unwrap()), before);
        assert_eq!(claims(), std::slice::from_ref(&claim), "{code:?}");
    };
    ip_ok(&["link", "set", veth, "alias", "someone-else"]);
    kept(T, NetErrorCode::FailedPrecondition);
    ip_ok(&["link", "set", veth, "alias", &alias]);
    kept(Duration::ZERO, NetErrorCode::Timeout);
    // 2 回目は、実体が無く請求書だけが残った状態。
    for _ in 0..2 {
        let report = reclaim(T).unwrap();
        assert_eq!((report.removed.len(), report.leftover.len()), (2, 0));
        assert_eq!(link(veth), None);
        assert!(!pin.exists() && !owned.exists());
        assert!(claims().is_empty());
        guard.save_reclaim_attach(&claim).unwrap();
    }
    reclaim(T).unwrap();
    assert_eq!(link(sibling.host_veth.as_str()), sibling_link);
    assert!(ns_dir.join("c2").exists() && ns_dir.join(".owned/c2").exists());

    let attached = attach("c1", Vec::new());
    assert_eq!(Some(attached.address), address);
    println!("{OK_LINE}");
}

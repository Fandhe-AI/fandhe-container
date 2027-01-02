//! コンテナの口ごとの送信元の固定（`network::source_guard`）の実カーネルの結合試験（NET-5・SEC-1・#6186）。
//!
//! 公開の入口だけを使い、隔離した netns で、通る枠・落ちる枠、読み戻しの照合・所有の確認と、切り離し・ネットワークの
//! 削除・接続の巻き戻し・記録からの回収が表を残さないことを確かめる。照合の途中にほかの nftables の更新を
//! 割り込ませても、答えが変わらないことも確かめる。
//! 生の枠は `source_guard_userns/frames.py`（python3 の標準ライブラリだけ）で送る。Rust で書くと、試験に新しい
//! `unsafe` が要るため。非特権 user namespace と `ip`・`bridge`・`nft`・`python3` が要るため `#[ignore]` で分ける。
//! 実行方法は `docs/verification/real-machine-tests.md`。Linux のみ。

#![cfg(target_os = "linux")]

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_container_net::error::{NetError, NetErrorCode};
use fandhe_container_net::instrument::{NetOpKind, NetOpOutcome, NetOpRecorder, NetOpSample};
use fandhe_container_net::netlink_route::{IfName, IpPrefix, NetlinkRouteSocket};
use fandhe_container_net::netns::ContainerNetns;
use fandhe_container_net::network::reconcile::{IntentKeep, reconcile_network_recorded};
use fandhe_container_net::network::recorded::{
    RecordedError, attach_container_recorded, create_network_recorded, delete_network_recorded,
    detach_member_recorded, detach_member_recorded_after_reboot, reclaim_attach_recorded,
};
use fandhe_container_net::network::source_guard::{
    SourceGuard, SourceGuardRemoval, SourceGuardState, remove_source_guard,
};
use fandhe_container_net::network::{
    AttachFault, AttachFaultPoint, AttachResource, AttachedContainer, ContainerAttachSpec,
    CreatedNetwork, DeleteResource, DeleteStep, EndpointId, FailedAttachClaim, NetworkCreateSpec,
    NetworkDeleteError, NetworkDeleteReport, NetworkName, PortProtocol, PortPublish, PortRegistry,
    ResourceState, StaticIpam, VethNames, attach_container, attach_container_with_fault_for_test,
    create_network, delete_network, detach_container,
};
use fandhe_container_net::network_store::{
    HostGeneration, MemberId, MemberIntent, NetworkDefinition, NetworkLockGuard, NetworkStore,
};
use fandhe_container_net::nftables_batch::{
    ChainCreate, ChainPolicy, NetlinkNetfilterSocket, NftBatch, NftFamily, NftName, TableCreate,
    TableDelete, TableGet,
};
use fandhe_container_net::nftables_rules::{RuleCreate, RuleDump};

const TIMEOUT: Duration = Duration::from_secs(5);
/// 子役へ渡す、親の network namespace（子が隔離されたことの確認用）。
const PARENT_NS: &str = "FANDHE_NET_SOURCE_GUARD_PARENT_NS";
/// 呼び出し 1 回の中で割り込む箇所の上限。今は最大の回収が 61 で尽きる。
const MAX_POINTS: usize = 128;
const FRAMES: &str = include_str!("source_guard_userns/frames.py");

fn run(program: &str, args: &[&str]) -> String {
    let out = Command::new(program).args(args).output();
    let ok = out.as_ref().is_ok_and(|out| out.status.success());
    assert!(ok, "{program} {args:?}: {out:?}");
    String::from_utf8(out.unwrap().stdout).unwrap()
}

/// `test` の自分自身を user・network・mount namespace の中で動かし直す。namespace は試験ごとに別。
fn in_own_namespaces(test: &str, child: fn()) {
    let own_ns = fs::read_link("/proc/self/ns/net").unwrap();
    if let Some(parent) = std::env::var_os(PARENT_NS) {
        assert_ne!(own_ns.as_os_str(), parent, "run via the parent role");
        child();
        println!("{test}: child ok");
        return;
    }
    // 期限を過ぎたら、`timeout` が自分と子孫のプロセスグループを SIGKILL で止め、試験は失敗する（REPAIR-5）。
    // 子の中の外部のコマンドの待ちも、この期限で切れる。
    let out = Command::new("timeout")
        .args(["-s", "KILL", "60", "unshare", "-rnm", "--"])
        .arg(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "--no-capture", test])
        .env(PARENT_NS, own_ns)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "child failed: {out:?}");
    assert!(stdout.contains(&format!("{test}: child ok")), "{stdout}");
    print!("{stdout}");
}

/// 守りの投入・削除の記録を控える。`after_batch` があれば、次に成功したバッチの直後に `nft` で 1 回流す。
#[derive(Default)]
struct Ops {
    seen: Mutex<Vec<(NetOpKind, NetOpOutcome)>>,
    after_batch: Mutex<Option<String>>,
}

impl NetOpRecorder for Ops {
    fn record_net_op(&self, sample: &NetOpSample) {
        match (sample.kind(), sample.outcome()) {
            (NetOpKind::NftBatch, NetOpOutcome::Success) => {
                if let Some(change) = self.after_batch.lock().unwrap().take() {
                    run("nft", &[&change]);
                }
            }
            op @ (NetOpKind::SourceGuardInstall | NetOpKind::SourceGuardRemove, _) => {
                self.seen.lock().unwrap().push(op);
            }
            _ => {}
        }
    }
}

/// NET-5・SEC-1・REPAIR-4・#6186: 投入・削除は、成功も失敗も 1 回につき 1 件として記録先へ届く。バッチが成功した後の
/// 読み戻しの不一致と、バッチを送らずに断る所有の不一致も失敗になる。
fn check_recorded(id: &EndpointId, guard: &SourceGuard, chain: &str) {
    use NetOpKind::{SourceGuardInstall as Install, SourceGuardRemove as Remove};
    use NetOpOutcome::{Failure, Success};
    let ops = Arc::new(Ops::default());
    let nft = NetlinkNetfilterSocket::open_with_recorder(ops.clone()).unwrap();
    let remove = |token, timeout| remove_source_guard(&nft, id, token, timeout);
    let seen = || std::mem::take(&mut *ops.seen.lock().unwrap());

    *ops.after_batch.lock().unwrap() = Some(format!("add rule {chain} accept"));
    let err = guard.install(&nft, TIMEOUT).unwrap_err();
    assert_eq!(err.code(), NetErrorCode::FailedPrecondition);
    assert!(ops.after_batch.lock().unwrap().is_none());
    assert_eq!(seen(), [(Install, Failure)]);

    let err = remove("other", TIMEOUT).unwrap_err();
    assert_eq!(err.code(), NetErrorCode::FailedPrecondition);
    let err = remove("token", Duration::ZERO).unwrap_err();
    assert_eq!(err.code(), NetErrorCode::Timeout);
    assert_eq!(seen(), [(Remove, Failure); 2]);

    assert_eq!(remove("token", TIMEOUT), Ok(SourceGuardRemoval::Removed));
    assert_eq!(
        remove("token", TIMEOUT),
        Ok(SourceGuardRemoval::AlreadyAbsent)
    );
    guard.install(&nft, TIMEOUT).unwrap();
    assert_eq!(remove("token", TIMEOUT), Ok(SourceGuardRemoval::Removed));
    assert_eq!(
        seen(),
        [
            (Remove, Success),
            (Remove, Success),
            (Install, Success),
            (Remove, Success)
        ]
    );
}

type Container = AttachedContainer<ContainerNetns>;

/// コンテナの口の MAC と、それを通す守り。
fn guard_of(container: &Container) -> (String, SourceGuard) {
    let pin = format!("--net={}", container.netns_path.display());
    let text = run("nsenter", &[&pin, "ip", "-o", "link", "show", "eth0"]);
    let mac = text.split("link/ether ").nth(1).unwrap()[..17].to_owned();
    let mut bytes = mac.split(':').map(|b| u8::from_str_radix(b, 16).unwrap());
    let bytes = std::array::from_fn(|_| bytes.next().unwrap());
    let IpAddr::V4(addr) = container.address.addr() else {
        panic!("not IPv4");
    };
    let guard = SourceGuard::new(&container.endpoint, &container.host_token, bytes, addr).unwrap();
    (mac, guard)
}

/// 枠を流し、届いた枠の名前・送った枠の数・`b` の MAC を覚えている口を返す。
fn send_frames(
    net: &CreatedNetwork,
    [a, b]: [&Container; 2],
    [mac_a, mac_b]: [&str; 2],
) -> (Vec<String>, usize, String) {
    let pins = [a, b].map(|c| c.netns_path.to_str().unwrap().to_owned());
    let [ip_a, ip_b, gateway] =
        [a.address, b.address, net.gateway].map(|prefix| prefix.addr().to_string());
    let (bridge, port) = (net.bridge.as_str(), a.host_veth.as_str());
    let out = run(
        "python3",
        &[
            "-I",
            "-c",
            FRAMES,
            bridge,
            port,
            &pins[0],
            &pins[1],
            mac_a,
            mac_b,
            &ip_a,
            &ip_b,
            &gateway,
            "10.237.0.99",
        ],
    );
    print!("{out}");
    let (mut arrived, mut sent, mut learned) = (Vec::new(), 0, String::new());
    for line in out.lines() {
        match line.split_once(' ').unwrap() {
            ("fdb", port) => learned = port.to_owned(),
            (name, seen) => {
                sent += 1;
                if seen == "1" {
                    arrived.push(name.to_owned());
                }
            }
        }
    }
    (arrived, sent, learned)
}

/// NET-5・SEC-1・#6186: 守りを入れた口からは正しい IPv4 と ARP だけが通り、隣の MAC の付け替わりも起きない。
/// 守りを消すと同じ枠が全部届き、付け替わりも起きる（対照）。
#[test]
#[ignore = "needs an unprivileged user namespace, ip, bridge, nsenter and python3; NET-5・SEC-1・#6186. See AGENTS.md real-machine tests"]
fn sec1_6186_only_the_recorded_source_passes() {
    in_own_namespaces("sec1_6186_only_the_recorded_source_passes", || {
        // pin の置き場。この mount namespace と一緒に消える。
        run("mount", &["-t", "tmpfs", "-o", "mode=700", "tmpfs", "/mnt"]);
        let route = NetlinkRouteSocket::open().unwrap();
        let nft = NetlinkNetfilterSocket::open().unwrap();
        let gateway = IpPrefix::new(Ipv4Addr::new(10, 237, 0, 1).into(), 24).unwrap();
        let spec = NetworkCreateSpec::new(NetworkName::new("guarded").unwrap(), gateway).unwrap();
        let net = create_network(&route, &nft, &spec, TIMEOUT).unwrap();
        let (mut ipam, mut ports) = (StaticIpam::for_network(&net).unwrap(), PortRegistry::new());
        let [a, b] = ["a", "b"].map(|id| {
            let id = EndpointId::new(id).unwrap();
            let spec = ContainerAttachSpec::new(id, &net, "/mnt".into()).unwrap();
            attach_container(&route, &nft, &spec, &mut ipam, &mut ports, TIMEOUT).unwrap()
        });
        let ((mac_a, guard_a), (mac_b, guard_b)) = (guard_of(&a), guard_of(&b));
        guard_a.install(&nft, TIMEOUT).unwrap();
        guard_b.install(&nft, TIMEOUT).unwrap();

        let send = || send_frames(&net, [&a, &b], [&mac_a, &mac_b]);
        let (arrived, sent, learned) = send();
        assert_eq!(arrived, ["ipv4", "arp-request", "arp-reply", "last"]);
        assert_eq!(learned, b.host_veth.as_str());

        let removed = remove_source_guard(&nft, &a.endpoint, &a.host_token, TIMEOUT);
        assert_eq!(removed, Ok(SourceGuardRemoval::Removed));
        let other = guard_b.is_installed(&nft, TIMEOUT);
        assert_eq!(other, Ok(SourceGuardState::Installed));
        let (arrived, _, learned) = send();
        assert_eq!((arrived.len(), sent), (29, 29));
        assert_eq!(learned, a.host_veth.as_str());
    });
}

/// NET-5・SEC-1・#6186: 入れた守りはそのまま読み戻せて、外から 1 か所変えると「不一致」になる。別のトークンの表は
/// 消さず、自分の表は chain が無くても口が消えた後でも消す。
#[test]
#[ignore = "needs an unprivileged user namespace, ip and nft; NET-5・SEC-1・#6186. See AGENTS.md real-machine tests"]
fn sec1_6186_read_back_and_ownership() {
    in_own_namespaces("sec1_6186_read_back_and_ownership", || {
        let nft = NetlinkNetfilterSocket::open().unwrap();
        let id = EndpointId::new("a").unwrap();
        let veth = VethNames::derive(&id).unwrap();
        let (host, peer) = (veth.host().as_str(), veth.peer().as_str());
        run(
            "ip",
            &["link", "add", host, "type", "veth", "peer", "name", peer],
        );
        let table = format!("fandhe_ep_{}", host.strip_prefix("fcvh").unwrap());
        let chain = format!("netdev {table} ingress");
        let guard = |last| {
            let addr = Ipv4Addr::new(10, 237, 0, last);
            SourceGuard::new(&id, "token", [2, 0, 0, 0, 0, 1], addr).unwrap()
        };
        let (own, other) = (guard(2), guard(3));
        let state = |guard: &SourceGuard| guard.is_installed(&nft, TIMEOUT).unwrap();
        let installed = || state(&own) == SourceGuardState::Installed;
        let remove = |token| remove_source_guard(&nft, &id, token, TIMEOUT);

        assert!(!installed());
        check_recorded(&id, &own, &chain);
        assert_eq!(remove("token"), Ok(SourceGuardRemoval::AlreadyAbsent));
        own.install(&nft, TIMEOUT).unwrap();
        assert_eq!(state(&own), SourceGuardState::Installed);
        assert_eq!(state(&other), SourceGuardState::NotInstalled);

        // 同名の表があれば、中身が同じでも断り、何も変えない。
        for guard in [&own, &other] {
            let err = guard.install(&nft, TIMEOUT).unwrap_err();
            assert_eq!(err.code(), NetErrorCode::AlreadyExists);
            assert!(err.to_string().contains(&table), "{err}");
            assert!(installed());
        }
        // 別のトークンでは消さない。
        let err = remove("other").unwrap_err();
        assert_eq!(err.code(), NetErrorCode::FailedPrecondition);
        assert!(installed());

        let rules = run("nft", &["-a", "list", "chain", "netdev", &table, "ingress"]);
        let first = rules
            .lines()
            .find(|l| l.contains("accept # handle "))
            .unwrap();
        let first = first.rsplit(' ').next().unwrap();
        for change in [
            format!("add rule {chain} accept"),
            format!("insert rule {chain} counter"),
            format!("delete rule {chain} handle {first}"),
            format!("replace rule {chain} handle {first} accept"),
            format!("flush chain {chain}"),
            format!("add chain {chain} {{ policy accept; }}"),
            format!("add table netdev {table} {{ flags dormant; }}"),
            format!("add chain netdev {table} extra; add rule netdev {table} extra accept"),
            format!("flush chain {chain}; delete chain {chain}"),
        ] {
            // handle は表ごとの通し番号なので、作り直した表でも `first` は同じ規則を指す（違えば `nft` が失敗する）。
            run("nft", &[&change]);
            assert!(!installed(), "{change}");
            assert_eq!(remove("token"), Ok(SourceGuardRemoval::Removed), "{change}");
            own.install(&nft, TIMEOUT).unwrap();
            assert!(installed(), "{change}");
        }

        // 読み出した規則をそのまま使い、chain の口・優先度・policy だけを変えて作り直す。先頭は変えない対照。
        let name = NftName::new(&table).unwrap();
        let ingress = NftName::new("ingress").unwrap();
        let dump = RuleDump::new(NftFamily::Netdev, name.clone());
        let rules = nft.dump_rules(&dump, TIMEOUT).unwrap();
        for (device, priority, policy, want) in [
            (host, -500, ChainPolicy::Drop, true),
            (peer, -500, ChainPolicy::Drop, false),
            (host, -499, ChainPolicy::Drop, false),
            (host, -500, ChainPolicy::Accept, false),
        ] {
            assert_eq!(remove("token"), Ok(SourceGuardRemoval::Removed));
            let create = TableCreate::new(NftFamily::Netdev, name.clone());
            let create = create.with_userdata(b"token").unwrap();
            let device = IfName::new(device).unwrap();
            let chain = ChainCreate::netdev_ingress(
                name.clone(),
                ingress.clone(),
                device.clone(),
                priority,
                policy,
            )
            .unwrap();
            nft.send_batch(TIMEOUT, |batch| {
                batch.push_with(|seq| create.build(seq))?;
                batch.push_with(|seq| chain.build(seq))?;
                for rule in &rules {
                    let (name, ingress) = (name.clone(), ingress.clone());
                    let rule =
                        RuleCreate::new(NftFamily::Netdev, name, ingress, rule.exprs().clone());
                    batch.push_with(|seq| rule.build(seq))?;
                }
                Ok(())
            })
            .unwrap();
            assert_eq!(installed(), want, "{device:?} {priority} {policy:?}");
        }

        // 口が消えた後も、表は残っていれば消せる。
        run("ip", &["link", "del", host]);
        assert_eq!(remove("token"), Ok(SourceGuardRemoval::Removed));
        assert_eq!(remove("token"), Ok(SourceGuardRemoval::AlreadyAbsent));

        // 持ち主の印が無い表・別の持ち主の表は、どちらの入口からも変えない。
        let create = TableCreate::new(NftFamily::Netdev, name.clone());
        for create in [create.clone(), create.with_userdata(b"other").unwrap()] {
            nft.send_batch(TIMEOUT, |batch| {
                batch.push_with(|seq| create.build(seq)).map(drop)
            })
            .unwrap();
            let info = || nft.table_info(&TableGet::new(NftFamily::Netdev, name.clone()), TIMEOUT);
            let before = info().unwrap();
            let err = remove("token").unwrap_err();
            assert_eq!(err.code(), NetErrorCode::FailedPrecondition);
            assert_eq!(info().unwrap(), before);
            run("nft", &["delete", "table", "netdev", &table]);
        }
    });
}

/// ソケットの操作を数え、`at` 番目の操作の直後に、別のソケットで無関係な表を作って消す。
struct Interrupt {
    seen: AtomicUsize,
    at: usize,
    other: NetlinkNetfilterSocket,
}

impl NetOpRecorder for Interrupt {
    fn record_net_op(&self, _: &NetOpSample) {
        if self.seen.fetch_add(1, Ordering::Relaxed) != self.at {
            return;
        }
        let name = NftName::new("noise").unwrap();
        let create = TableCreate::new(NftFamily::Ipv4, name.clone());
        let delete = TableDelete::new(NftFamily::Ipv4, name);
        let batch = |fill: &dyn Fn(&mut NftBatch) -> Result<(), NetError>| {
            self.other.send_batch(TIMEOUT, fill).unwrap();
        };
        batch(&|b| b.push_with(|seq| create.build(seq)).map(drop));
        batch(&|b| b.push_with(|seq| delete.build(seq)).map(drop));
    }
}

/// NET-5・NET-11・SEC-1・#6186: 照合の途中のどの操作の直後に無関係な nftables の更新が入っても、入れた守りは
/// 「一致」と読める。
#[test]
#[ignore = "needs an unprivileged user namespace and ip; NET-5・NET-11・SEC-1・#6186. See AGENTS.md real-machine tests"]
fn sec1_6186_read_back_survives_unrelated_nftables_changes() {
    let test = "sec1_6186_read_back_survives_unrelated_nftables_changes";
    in_own_namespaces(test, || {
        let id = EndpointId::new("a").unwrap();
        let veth = VethNames::derive(&id).unwrap();
        let (host, peer) = (veth.host().as_str(), veth.peer().as_str());
        run(
            "ip",
            &["link", "add", host, "type", "veth", "peer", "name", peer],
        );
        let addr = Ipv4Addr::new(10, 237, 0, 2);
        let guard = SourceGuard::new(&id, "token", [2, 0, 0, 0, 0, 1], addr).unwrap();
        let plain = NetlinkNetfilterSocket::open().unwrap();
        guard.install(&plain, TIMEOUT).unwrap();
        let points = interrupt_everywhere(|nft, at| {
            let state = guard.is_installed(&nft, TIMEOUT);
            assert_eq!(
                state,
                Ok(SourceGuardState::Installed),
                "interrupted at {at}"
            );
        });
        println!("sec1_6186: interrupted at {points} points");
    });
}

/// 割り込む箇所を 1 つずつ後ろへずらしながら、尽きるまで `job` を呼ぶ。箇所の数を返す。
fn interrupt_everywhere(mut job: impl FnMut(NetlinkNetfilterSocket, usize)) -> usize {
    for at in 0..MAX_POINTS {
        let hook = Arc::new(Interrupt {
            seen: AtomicUsize::new(0),
            at,
            other: NetlinkNetfilterSocket::open().unwrap(),
        });
        job(
            NetlinkNetfilterSocket::open_with_recorder(hook.clone()).unwrap(),
            at,
        );
        if hook.seen.load(Ordering::Relaxed) <= at {
            return at;
        }
    }
    panic!("still had operations to interrupt after {MAX_POINTS} points");
}

/// 次に成功した `kind` の操作の直後に、`job` を 1 回だけ流す記録先。
struct After {
    kind: NetOpKind,
    job: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl After {
    fn route(
        kind: NetOpKind,
        job: impl FnOnce() + Send + 'static,
    ) -> (Arc<Self>, NetlinkRouteSocket) {
        let job = Mutex::new(Some(Box::new(job) as Box<dyn FnOnce() + Send>));
        let after = Arc::new(Self { kind, job });
        let route = NetlinkRouteSocket::open_with_recorder(after.clone()).unwrap();
        (after, route)
    }

    fn ran(&self) -> bool {
        self.job.lock().unwrap().is_none()
    }
}

impl NetOpRecorder for After {
    fn record_net_op(&self, sample: &NetOpSample) {
        if sample.kind() == self.kind && sample.outcome() == NetOpOutcome::Success {
            let job = self.job.lock().unwrap().take();
            if let Some(job) = job {
                job();
            }
        }
    }
}

/// 公開の受け口。`lo` に付ける。
const HOST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

/// コンテナ `a` を 1 つつなぐネットワーク。
struct Lab {
    route: NetlinkRouteSocket,
    nft: NetlinkNetfilterSocket,
    net: CreatedNetwork,
    ipam: StaticIpam,
    ports: PortRegistry,
    id: EndpointId,
    host: String,
    table: String,
}

impl Lab {
    fn new() -> Self {
        let route = NetlinkRouteSocket::open().unwrap();
        let nft = NetlinkNetfilterSocket::open().unwrap();
        let net = create_network(&route, &nft, &Self::network(), TIMEOUT).unwrap();
        Self::of(route, nft, net)
    }

    fn network() -> NetworkCreateSpec {
        let gateway = IpPrefix::new(Ipv4Addr::new(10, 237, 0, 1).into(), 24).unwrap();
        NetworkCreateSpec::new(NetworkName::new("guarded").unwrap(), gateway).unwrap()
    }

    fn of(route: NetlinkRouteSocket, nft: NetlinkNetfilterSocket, net: CreatedNetwork) -> Self {
        let id = EndpointId::new("a").unwrap();
        let host = VethNames::derive(&id).unwrap().host().as_str().to_owned();
        Self {
            ipam: StaticIpam::for_network(&net).unwrap(),
            ports: PortRegistry::new(),
            table: format!("fandhe_ep_{}", host.strip_prefix("fcvh").unwrap()),
            route,
            nft,
            net,
            id,
            host,
        }
    }

    fn spec(&self) -> ContainerAttachSpec {
        let publish = PortPublish::new(PortProtocol::Tcp, HOST, 8080, 80).unwrap();
        let spec = ContainerAttachSpec::new(self.id.clone(), &self.net, "/mnt".into()).unwrap();
        spec.with_port_publishes(vec![publish]).unwrap()
    }

    fn attach(&mut self) -> Container {
        let (spec, ipam, ports) = (self.spec(), &mut self.ipam, &mut self.ports);
        attach_container(&self.route, &self.nft, &spec, ipam, ports, TIMEOUT).unwrap()
    }

    /// `a` の口の表の名前で、chain の無い表を入れる。
    fn bare_table(&self, owner: &str) {
        bare_table(&self.nft, &self.table, owner);
    }

    /// 表から chain だけを消す。
    fn drop_chain(&self) {
        let chain = format!("netdev {} ingress", self.table);
        let change = format!("flush chain {chain}; delete chain {chain}");
        run("nft", &[&change]);
    }

    fn drop_table(&self) {
        run("nft", &["delete", "table", "netdev", &self.table]);
    }

    /// 何も変わっていないことを見るための、規則の全体と、link の番号・名前・所属先（状態は遅れて変わるので除く）。
    fn snapshot(&self) -> [String; 2] {
        let links = run("ip", &["-o", "link", "show"]);
        let links = links.lines().map(|link| {
            let (id, rest) = link.split_once(" <").unwrap();
            let master = rest.split_once(" master ").map_or("", |(_, name)| name);
            format!("{id} {}\n", master.split(' ').next().unwrap())
        });
        [run("nft", &["-a", "list", "ruleset"]), links.collect()]
    }

    /// `a` の表・veth・pin・アドレス・公開が 1 つも残っていない。
    fn assert_clean(&self) {
        let [rules, links] = self.snapshot();
        assert!(!rules.contains(&self.table), "{rules}");
        assert!(!rules.contains("8080"), "{rules}");
        assert!(!links.contains(&self.host), "{links}");
        let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
        assert!(!mounts.contains(" /mnt/"), "{mounts}");
        assert_eq!((self.ipam.allocated_count(), self.ports.len()), (0, 0));
    }
}

fn bare_table(nft: &NetlinkNetfilterSocket, table: &str, owner: &str) {
    let create = TableCreate::new(NftFamily::Netdev, NftName::new(table).unwrap());
    let create = create.with_userdata(owner.as_bytes()).unwrap();
    nft.send_batch(TIMEOUT, |batch| {
        batch.push_with(|seq| create.build(seq)).map(drop)
    })
    .unwrap();
}

/// 生きているコンテナの口を消す入口。
#[derive(Clone, Copy, Debug, PartialEq)]
enum Way {
    Detach,
    DeleteNetwork,
}

/// 失敗した手順・コード・報告と、返ってきたコンテナ。
type Refused = Box<(
    DeleteStep,
    NetErrorCode,
    NetworkDeleteReport,
    Option<Container>,
)>;

impl Way {
    fn run(
        self,
        lab: &mut Lab,
        route: &NetlinkRouteSocket,
        c: Container,
    ) -> Result<NetworkDeleteReport, Refused> {
        let (nft, net, ipam, ports) = (&lab.nft, &lab.net, &mut lab.ipam, &mut lab.ports);
        if self == Self::Detach {
            detach_container(route, nft, net, c, vec![], ipam, ports, TIMEOUT).map_err(|e| {
                let code = e.code();
                Box::new((e.step, code, e.report, e.retry.map(|c| *c)))
            })
        } else {
            delete_network(route, nft, net, vec![c], ipam, ports, TIMEOUT).map_err(|mut e| {
                let code = e.code();
                Box::new((e.step, code, e.report, e.retry.pop()))
            })
        }
    }
}

fn prepare() {
    // pin の置き場。この mount namespace と一緒に消える。
    run("mount", &["-t", "tmpfs", "-o", "mode=700", "tmpfs", "/mnt"]);
    run("ip", &["addr", "add", &format!("{HOST}/24"), "dev", "lo"]);
    run("ip", &["link", "set", "lo", "up"]);
}

/// NET-5・SEC-1・#6187: 生きているコンテナの切り離しとネットワークの削除は、他人の表があれば DNAT も veth も変えずに
/// 断り、自分の表は chain が無くても veth が先に消えていても消す。表が無ければ、表を報告に載せない。
#[test]
#[ignore = "needs an unprivileged user namespace, ip, nft and nsenter; NET-5・SEC-1・#6187. See AGENTS.md real-machine tests"]
fn sec1_6187_detach_and_delete_leave_no_guard() {
    in_own_namespaces("sec1_6187_detach_and_delete_leave_no_guard", || {
        prepare();
        for way in [Way::Detach, Way::DeleteNetwork] {
            for state in ["whole", "no chain", "no veth", "no table"] {
                let mut lab = Lab::new();
                let route = NetlinkRouteSocket::open().unwrap();
                let c = lab.attach();

                lab.bare_table("other");
                let before = lab.snapshot();
                assert!(before[0].contains("8080"), "{before:?}");
                let (step, code, report, c) = *way.run(&mut lab, &route, c).unwrap_err();
                let want = match way {
                    Way::Detach => DeleteStep::Validate,
                    Way::DeleteNetwork => DeleteStep::Preflight,
                };
                assert_eq!((step, code), (want, NetErrorCode::FailedPrecondition));
                assert_eq!(report, NetworkDeleteReport::default());
                assert_eq!(lab.snapshot(), before, "{way:?}");
                lab.drop_table();

                let c = c.unwrap();
                if state != "no table" {
                    guard_of(&c).1.install(&lab.nft, TIMEOUT).unwrap();
                }
                match state {
                    "no chain" => lab.drop_chain(),
                    "no veth" => drop(run("ip", &["link", "del", &lab.host])),
                    _ => {}
                }
                let report = way.run(&mut lab, &route, c).unwrap();
                let guard = DeleteResource::SourceGuard(lab.id.clone());
                assert_eq!(report.removed.contains(&guard), state != "no table");
                assert!(report.leftover.is_empty(), "{way:?} {state}: {report:?}");
                lab.assert_clean();
                if way == Way::Detach {
                    let (ipam, ports) = (&mut lab.ipam, &mut lab.ports);
                    delete_network(&route, &lab.nft, &lab.net, vec![], ipam, ports, TIMEOUT)
                        .unwrap();
                }
            }
        }
        interrupted_delete_converges();
    });
}

/// veth を消した直後に表を消せなくなったネットワークの削除は、pin を残してコンテナを返し、2 回目で全部消える。
fn interrupted_delete_converges() {
    let mut lab = Lab::new();
    let c = lab.attach();
    guard_of(&c).1.install(&lab.nft, TIMEOUT).unwrap();
    let token = c.host_token.clone();
    let table = lab.table.clone();
    let (after, route) = After::route(NetOpKind::LinkDelete, move || {
        run("nft", &["delete", "table", "netdev", &table]);
        bare_table(&NetlinkNetfilterSocket::open().unwrap(), &table, "other");
    });
    let (step, code, report, c) = *Way::DeleteNetwork.run(&mut lab, &route, c).unwrap_err();
    assert!(after.ran());
    assert_eq!(
        (step, code),
        (
            DeleteStep::DeleteSourceGuard,
            NetErrorCode::FailedPrecondition
        )
    );
    let guard = DeleteResource::SourceGuard(lab.id.clone());
    assert!(report.leftover.contains(&(guard, ResourceState::Present)));
    let c = c.unwrap();
    assert!(!lab.snapshot()[1].contains(&lab.host));
    let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert!(mounts.contains(c.netns_path.to_str().unwrap()), "{mounts}");

    lab.drop_table();
    lab.bare_table(&token);
    let report = Way::DeleteNetwork.run(&mut lab, &route, c).unwrap();
    assert!(report.leftover.is_empty(), "{report:?}");
    lab.assert_clean();
}

/// NET-1・NET-5・SEC-1・#6187: 接続の途中で守りが入った後に失敗すると、巻き戻しは veth の後に表も消す。他人の表は
/// 変えず、取り残しにも数えない。どちらの後も、同じコンテナをつなぎ直せる。
#[test]
#[ignore = "needs an unprivileged user namespace, ip, nft and nsenter; NET-5・SEC-1・#6187. See AGENTS.md real-machine tests"]
fn net5_6187_rollback_leaves_no_guard() {
    in_own_namespaces("net5_6187_rollback_leaves_no_guard", || {
        prepare();
        let mut lab = Lab::new();
        for point in [AttachFaultPoint::SetMaster, AttachFaultPoint::DefaultRoute] {
            for own in [true, false] {
                if !own {
                    lab.bare_table("other");
                }
                // 最初の link の設定は、host 側の veth に所有トークン（別名）を付ける。
                let (id, host) = (lab.id.clone(), lab.host.clone());
                let (after, route) = After::route(NetOpKind::LinkSet, move || {
                    if own {
                        let link = run("ip", &["-d", "link", "show", "dev", &host]);
                        let token = link.split("alias ").nth(1).unwrap();
                        let token = token.split_whitespace().next().unwrap();
                        let addr = Ipv4Addr::new(10, 237, 0, 2);
                        let guard = SourceGuard::new(&id, token, [2, 0, 0, 0, 0, 1], addr).unwrap();
                        let nft = NetlinkNetfilterSocket::open().unwrap();
                        guard.install(&nft, TIMEOUT).unwrap();
                    }
                });
                let before = lab.snapshot();
                let (spec, fault) = (lab.spec(), AttachFault::new(point));
                let (nft, ipam, ports) = (&lab.nft, &mut lab.ipam, &mut lab.ports);
                let e = attach_container_with_fault_for_test(
                    &route, nft, &spec, ipam, ports, TIMEOUT, fault,
                )
                .unwrap_err();
                assert!(after.ran());
                assert_eq!(e.step, point.step());
                let guard = AttachResource::SourceGuard(lab.id.clone());
                assert_eq!(e.rollback.removed.contains(&guard), own, "{point:?}");
                assert_eq!(e.rollback.removed.len(), if own { 3 } else { 2 });
                assert!(e.rollback.leftover.is_empty(), "{:?}", e.rollback);
                assert_eq!(lab.snapshot()[0], before[0], "{point:?} own: {own}");
                if !own {
                    lab.drop_table();
                }
                lab.assert_clean();

                let c = lab.attach();
                let route = NetlinkRouteSocket::open().unwrap();
                Way::Detach.run(&mut lab, &route, c).unwrap();
                lab.assert_clean();
            }
        }
    });
}

/// 記録だけを頼りに接続を片付ける入口。
#[derive(Clone, Copy, Debug, PartialEq)]
enum Record {
    /// メンバー記録からの切り離し。
    Member,
    /// 確定記録を書く前に落ちて残った意図記録からの切り離し。
    Intent,
    /// 接続の失敗で残った請求書の回収。
    Claim,
    /// 再起動の後の、メンバー記録からの切り離し。
    AfterReboot,
}

type Recovered = Result<
    NetworkDeleteReport,
    RecordedError<Box<NetworkDeleteError<ContainerNetns>>, NetworkDeleteReport>,
>;

/// 記録を `/mnt/store`、pin を `/mnt/ns` に置くネットワーク。
struct Recorded {
    store: NetworkStore,
    lab: Lab,
    id: MemberId,
}

impl Recorded {
    fn new() -> Self {
        for dir in ["/mnt/store", "/mnt/ns"] {
            run("mkdir", &["-m", "700", dir]);
        }
        let store = NetworkStore::open(Path::new("/mnt/store")).unwrap();
        let subnet = IpPrefix::new(Ipv4Addr::new(10, 237, 0, 0).into(), 24).unwrap();
        let def = NetworkDefinition::bridge("guarded", subnet).unwrap();
        store.create(&def).unwrap();
        let route = NetlinkRouteSocket::open().unwrap();
        let nft = NetlinkNetfilterSocket::open().unwrap();
        let net = locked(&store, |guard| {
            create_network_recorded(&route, &nft, guard, &def, &Lab::network(), TIMEOUT).unwrap()
        });
        let id = MemberId::new("a").unwrap();
        let lab = Lab::of(route, nft, net);
        Self { store, lab, id }
    }

    /// `a` をつなぎ、`record` の入口が読む記録だけが残った状態にする。請求書は DNAT を持たないので公開しない。
    fn attach(&mut self, record: Record) -> Container {
        let Self { store, lab, id } = self;
        let ns = Path::new("/mnt/ns");
        let mut spec = ContainerAttachSpec::new(lab.id.clone(), &lab.net, ns.into()).unwrap();
        if record != Record::Claim {
            let publish = PortPublish::new(PortProtocol::Tcp, HOST, 8080, 80).unwrap();
            spec = spec.with_port_publishes(vec![publish]).unwrap();
        }
        locked(store, |guard| {
            let (route, nft, ports) = (&lab.route, &lab.nft, &mut lab.ports);
            let c = attach_container_recorded(route, nft, guard, id, &spec, &[], ports, TIMEOUT);
            let c = c.unwrap();
            let dir = fs::metadata(ns).unwrap();
            let dir = (dir.dev(), dir.ino());
            match record {
                Record::Member | Record::AfterReboot => {}
                Record::Intent => {
                    let intent =
                        MemberIntent::new(id.clone(), lab.id.clone(), c.address, &c.host_token)
                            .and_then(|intent| intent.with_netns_dir(ns))
                            .and_then(|intent| intent.with_netns_dir_id(dir))
                            .unwrap();
                    assert!(guard.remove_member(id).unwrap());
                    guard.write_member_intent(&intent).unwrap();
                }
                Record::Claim => {
                    let (token, generation) = c.host_token.split_once("/ep/a/g/").unwrap();
                    let claim = FailedAttachClaim::from_record(&format!(
                        "fandhe-net-attach-claim v3\nnetwork=guarded\nendpoint=a\ntoken={token}\n\
                         generation={generation}\nveth=1\nnetns=1\npin={}\nquarantine=0\n\
                         pin-dir={}:{}\n",
                        c.netns_pin_record_value(),
                        dir.0,
                        dir.1
                    ));
                    assert!(guard.remove_member(id).unwrap());
                    guard.save_reclaim_attach(&claim.unwrap()).unwrap();
                }
            }
            c
        })
    }

    fn recover(&mut self, record: Record, route: &NetlinkRouteSocket) -> Recovered {
        let Self { store, lab, id } = self;
        let (nft, ports, ns) = (&lab.nft, &mut lab.ports, Path::new("/mnt/ns"));
        locked(store, |guard| match record {
            Record::Member | Record::Intent => {
                detach_member_recorded(route, nft, guard, id, ns, ports, TIMEOUT)
            }
            Record::Claim => reclaim_attach_recorded(route, nft, guard, &lab.id, ns, TIMEOUT),
            Record::AfterReboot => {
                detach_member_recorded_after_reboot(route, nft, guard, id, ns, ports, TIMEOUT)
            }
        })
    }

    /// 残っている記録の数（メンバー・意図記録・請求書）。
    fn records(&self) -> [usize; 3] {
        locked(&self.store, |guard| {
            [
                guard.members().unwrap().len(),
                guard.member_intents().unwrap().len(),
                guard.reclaim_records().unwrap().attach.len(),
            ]
        })
    }

    /// 手順 `step` で断られ、記録が残っている。
    fn refused(&mut self, record: Record, route: &NetlinkRouteSocket, step: DeleteStep) {
        let records = self.records();
        assert_eq!(records.iter().sum::<usize>(), 1, "{record:?}: {records:?}");
        match self.recover(record, route) {
            Err(RecordedError::Op(e)) => assert_eq!(
                (e.step, e.code()),
                (step, NetErrorCode::FailedPrecondition),
                "{record:?}: {e:?}"
            ),
            other => panic!("{record:?}: {other:?}"),
        }
        assert_eq!(self.records(), records, "{record:?}");
    }

    fn recovered(&mut self, record: Record, guarded: bool) {
        let route = NetlinkRouteSocket::open().unwrap();
        let report = self.recover(record, &route).unwrap();
        let guard = DeleteResource::SourceGuard(self.lab.id.clone());
        assert_eq!(report.removed.contains(&guard), guarded, "{record:?}");
        assert!(report.leftover.is_empty(), "{record:?}: {report:?}");
        assert_eq!(self.records(), [0, 0, 0], "{record:?}");
        self.lab.assert_clean();
    }
}

fn locked<T>(store: &NetworkStore, job: impl FnOnce(&NetworkLockGuard<'_>) -> T) -> T {
    let global = store.lock_global_exclusive().unwrap();
    let name = NetworkName::new("guarded").unwrap();
    job(&global.lock_network(&name).unwrap())
}

/// NET-1・NET-5・SEC-1・REPAIR-4・#6187: 記録からの回収は、他人の表があれば DNAT も veth も記録も変えずに断り、自分の
/// 表は chain が無くても veth が先に消えていても消す。途中で止まっても記録が残り、2 回目で全部消える。
#[test]
#[ignore = "needs an unprivileged user namespace, ip, nft and nsenter; NET-5・SEC-1・#6187. See AGENTS.md real-machine tests"]
fn sec1_6187_recovery_from_records_leaves_no_guard() {
    in_own_namespaces("sec1_6187_recovery_from_records_leaves_no_guard", || {
        prepare();
        let mut all = Recorded::new();
        let route = NetlinkRouteSocket::open().unwrap();
        for record in [Record::Member, Record::Intent, Record::Claim] {
            for state in ["whole", "no chain", "no veth", "no table"] {
                let c = all.attach(record);
                all.lab.bare_table("other");
                let before = all.lab.snapshot();
                all.refused(record, &route, DeleteStep::Validate);
                assert_eq!(all.lab.snapshot(), before, "{record:?}");
                all.lab.drop_table();

                if state != "no table" {
                    guard_of(&c).1.install(&all.lab.nft, TIMEOUT).unwrap();
                }
                match state {
                    "no chain" => all.lab.drop_chain(),
                    "no veth" => drop(run("ip", &["link", "del", &all.lab.host])),
                    _ => {}
                }
                if (record, state) == (Record::Intent, "no veth") {
                    // 掃除は、表だけが残った意図記録も残す。
                    let nft = &all.lab.nft;
                    let report = locked(&all.store, |guard| {
                        reconcile_network_recorded(&route, nft, guard, TIMEOUT).unwrap()
                    });
                    let kept = (all.id.clone(), IntentKeep::SourceGuard);
                    assert_eq!(report.kept_intents, [kept]);
                }
                all.recovered(record, state != "no table");
            }

            // veth を消した直後に表を消せなくなると、記録と pin が残る。
            let c = all.attach(record);
            guard_of(&c).1.install(&all.lab.nft, TIMEOUT).unwrap();
            let table = all.lab.table.clone();
            let (after, swapped) = After::route(NetOpKind::LinkDelete, move || {
                run("nft", &["delete", "table", "netdev", &table]);
                bare_table(&NetlinkNetfilterSocket::open().unwrap(), &table, "other");
            });
            all.refused(record, &swapped, DeleteStep::DeleteSourceGuard);
            assert!(after.ran());
            assert!(!all.lab.snapshot()[1].contains(&all.lab.host));
            let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
            assert!(mounts.contains(" /mnt/ns/a "), "{mounts}");
            all.lab.drop_table();
            all.lab.bare_table(&c.host_token);
            all.recovered(record, true);
        }
        after_reboot_refuses_any_guard(all);
    });
}

/// NET-1・NET-11・SEC-1・REPAIR-4・#6187: 意図記録からの回収と掃除は、途中のどの操作の直後に無関係な nftables の
/// 更新が入っても、1 回で片付く。
#[test]
#[ignore = "needs an unprivileged user namespace, ip, nft and nsenter; NET-1・NET-11・#6187. See AGENTS.md real-machine tests"]
fn net11_6187_recovery_survives_unrelated_nftables_changes() {
    let test = "net11_6187_recovery_survives_unrelated_nftables_changes";
    in_own_namespaces(test, || {
        prepare();
        let mut all = Recorded::new();
        let mut intent = None;
        let recovery = interrupt_everywhere(|nft, _| {
            let c = all.attach(Record::Intent);
            guard_of(&c).1.install(&all.lab.nft, TIMEOUT).unwrap();
            intent = locked(&all.store, |guard| guard.member_intents().unwrap().pop());
            let plain = std::mem::replace(&mut all.lab.nft, nft);
            all.recovered(Record::Intent, true);
            all.lab.nft = plain;
        });

        // 実体の無い意図記録の掃除。DNAT の帳尻を読めなければ、記録が残る。
        let intent = intent.unwrap();
        let route = NetlinkRouteSocket::open().unwrap();
        let sweep = interrupt_everywhere(|nft, at| {
            let report = locked(&all.store, |guard| {
                guard.write_member_intent(&intent).unwrap();
                reconcile_network_recorded(&route, &nft, guard, TIMEOUT).unwrap()
            });
            assert!(report.kept_intents.is_empty(), "{at}: {report:?}");
            assert_eq!(all.records(), [0, 0, 0], "{at}");
        });
        println!("net11_6187: recovery interrupted at {recovery} points, sweep at {sweep}");
    });
}

/// 記録を前の起動のものにし、表のほかを消した後の切り離しは、自分の表でも断る。表が無くなれば片付く。
fn after_reboot_refuses_any_guard(mut all: Recorded) {
    let route = NetlinkRouteSocket::open().unwrap();
    let c = all.attach(Record::AfterReboot);
    let path = "/mnt/store/@networks/guarded/realized";
    let record = fs::read_to_string(path).unwrap();
    let now = HostGeneration::current().unwrap();
    let old = record.replace(now.boot_id(), "00000000-0000-0000-0000-000000000000");
    assert_ne!(record, old);
    fs::write(path, old).unwrap();
    run("ip", &["link", "del", &all.lab.host]);
    run("ip", &["link", "del", all.lab.net.bridge.as_str()]);
    run(
        "nft",
        &["delete", "table", "ip", all.lab.net.table.as_str()],
    );
    run("umount", &[c.netns_path.to_str().unwrap()]);

    for owner in [c.host_token.as_str(), "other"] {
        all.lab.bare_table(owner);
        let before = all.lab.snapshot();
        all.refused(Record::AfterReboot, &route, DeleteStep::Validate);
        assert_eq!(all.lab.snapshot(), before, "{owner}");
        assert!(c.netns_path.exists());
        all.lab.drop_table();
    }
    all.recovered(Record::AfterReboot, false);
    assert!(!c.netns_path.exists());
    let (nft, ports) = (&all.lab.nft, &mut all.lab.ports);
    locked(&all.store, |guard| {
        delete_network_recorded(&route, nft, guard, ports, TIMEOUT).unwrap();
    });
}

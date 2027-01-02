//! コンテナの口ごとの送信元の固定（`network::source_guard`）の実カーネルの結合試験（NET-5・SEC-1・#6186）。
//!
//! 公開の入口だけを使い、隔離した netns で、通る枠・落ちる枠と、読み戻しの照合・所有の確認を確かめる。照合の途中に
//! ほかの nftables の更新を割り込ませても、答えが変わらないことも確かめる。
//! 生の枠は `source_guard_userns/frames.py`（python3 の標準ライブラリだけ）で送る。Rust で書くと、試験に新しい
//! `unsafe` が要るため。非特権 user namespace と `ip`・`bridge`・`nft`・`python3` が要るため `#[ignore]` で分ける。
//! 実行方法は `docs/verification/real-machine-tests.md`。Linux のみ。

#![cfg(target_os = "linux")]

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_container_net::error::{NetError, NetErrorCode};
use fandhe_container_net::instrument::{NetOpKind, NetOpOutcome, NetOpRecorder, NetOpSample};
use fandhe_container_net::netlink_route::{IfName, IpPrefix, NetlinkRouteSocket};
use fandhe_container_net::netns::ContainerNetns;
use fandhe_container_net::network::source_guard::{
    SourceGuard, SourceGuardRemoval, SourceGuardState, remove_source_guard,
};
use fandhe_container_net::network::{
    AttachedContainer, ContainerAttachSpec, CreatedNetwork, EndpointId, NetworkCreateSpec,
    NetworkName, PortRegistry, StaticIpam, VethNames, attach_container, create_network,
};
use fandhe_container_net::nftables_batch::{
    ChainCreate, ChainPolicy, NetlinkNetfilterSocket, NftBatch, NftFamily, NftName, TableCreate,
    TableDelete, TableGet,
};
use fandhe_container_net::nftables_rules::{RuleCreate, RuleDump};

const TIMEOUT: Duration = Duration::from_secs(5);
/// 子役へ渡す、親の network namespace（子が隔離されたことの確認用）。
const PARENT_NS: &str = "FANDHE_NET_SOURCE_GUARD_PARENT_NS";
/// 照合 1 回の中で割り込む箇所の上限。今は 26 で尽きる。
const MAX_POINTS: usize = 64;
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
        for at in 0.. {
            assert!(
                at < MAX_POINTS,
                "is_installed still had operations to interrupt after {MAX_POINTS} points"
            );
            let hook = Arc::new(Interrupt {
                seen: AtomicUsize::new(0),
                at,
                other: NetlinkNetfilterSocket::open().unwrap(),
            });
            let nft = NetlinkNetfilterSocket::open_with_recorder(hook.clone()).unwrap();
            let state = guard.is_installed(&nft, TIMEOUT);
            assert_eq!(
                state,
                Ok(SourceGuardState::Installed),
                "interrupted at {at}"
            );
            if hook.seen.load(Ordering::Relaxed) <= at {
                println!("sec1_6186: interrupted at {at} points");
                break;
            }
        }
    });
}

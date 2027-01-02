//! ほかの口からの送信元詐称が落ち、正しい通信は変わらないことの実カーネルの結合試験（NET-5・SEC-1・#6189）。
//!
//! 公開の入口だけを使い、隔離した netns に本物の bridge とコンテナの netns を作る。「ほかの口」は別のネットワークの
//! bridge で、そこのコンテナが相手のサブネットのアドレスを名乗る。落ちることは、同じ道を通る正しい送信が届いたことで
//! 判定する（時間に頼らない）。規則を消すと同じ詐称が届くことも対照として確かめる。作成の途中にほかの nftables の更新を
//! 割り込ませても、作成が成功することも確かめる。非特権 user namespace と
//! `ip`・`nft`・`nsenter`・`bash` が要るため `#[ignore]` で分ける。実行方法は `docs/verification/real-machine-tests.md`。
//! Linux のみ。

#![cfg(target_os = "linux")]

use std::fs;
use std::io::{BufRead as _, BufReader};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use fandhe_container_net::error::NetError;
use fandhe_container_net::instrument::{NetOpRecorder, NetOpSample};
use fandhe_container_net::netlink_route::{IpPrefix, NetlinkRouteSocket};
use fandhe_container_net::netns::ContainerNetns;
use fandhe_container_net::network::reconcile::{RealizedReconcile, reconcile_network_recorded};
use fandhe_container_net::network::recorded::{
    attach_container_recorded, create_network_recorded, delete_network_recorded,
    detach_container_recorded,
};
use fandhe_container_net::network::{
    AttachedContainer, ContainerAttachSpec, CreatedNetwork, EndpointId, NetworkCreateSpec,
    NetworkName, PortProtocol, PortPublish, PortRegistry, StaticIpam, attach_container,
    create_network, publish_container_ports,
};
use fandhe_container_net::network_store::{
    HostGeneration, MemberId, NetworkDefinition, NetworkStore, RealizedIntent, RealizedOp,
};
use fandhe_container_net::nftables_batch::{
    NetlinkNetfilterSocket, NftBatch, NftFamily, NftName, TableCreate, TableDelete,
};

const TIMEOUT: Duration = Duration::from_secs(5);
/// 公開先。ホストの `lo` に付ける。
const HOST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
/// 子役へ、親の network namespace（子が隔離されたことの確認用）と置き場を渡す。
const PARENT_NS: &str = "FANDHE_NET_FOREIGN_SOURCE_PARENT_NS";
const BASE: &str = "FANDHE_NET_FOREIGN_SOURCE_BASE";
/// コンテナの netns の中の役へ、`serve <待つ先>` か `send <宛先> <送信元>...` を渡す。
const ROLE: &str = "FANDHE_NET_FOREIGN_SOURCE_ROLE";
/// 1 回の確かめで、それぞれの送信元から送る数。
const ROUNDS: usize = 5;

fn run(program: &str, args: &str) {
    let out = Command::new(program).args(args.split(' ')).output();
    let ok = out.as_ref().is_ok_and(|out| out.status.success());
    assert!(ok, "{program} {args}: {out:?}");
}

/// 試験 `test` の役を、コンテナの netns の中で始める。
fn in_container(test: &str, container: &AttachedContainer<ContainerNetns>, role: &str) -> Command {
    let mut cmd = Command::new("nsenter");
    cmd.arg(format!("--net={}", container.netns_path.display()))
        .arg(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "--no-capture", test])
        .env(ROLE, role);
    cmd
}

/// コンテナの中の役として起動されていれば、それをして真を返す。
fn played_role() -> bool {
    let Ok(role) = std::env::var(ROLE) else {
        return false;
    };
    let mut words = role.split(' ');
    let what = words.next().unwrap();
    let at: SocketAddr = words.next().unwrap().parse().unwrap();
    if what == "serve" {
        // 止められるまで、届くたびに返す。
        let socket = UdpSocket::bind(at).unwrap();
        println!("ready");
        loop {
            let (_, from) = socket.recv_from(&mut [0; 8]).unwrap();
            socket.send_to(b"ok\n", from).unwrap();
        }
    }
    let sources: Vec<_> = words
        .map(|ip| UdpSocket::bind((ip.parse::<Ipv4Addr>().unwrap(), 0)).unwrap())
        .collect();
    for _ in 0..ROUNDS {
        for socket in &sources {
            socket.send_to(b"x", at).unwrap();
        }
    }
    true
}

/// `test` の自分自身を user・network・mount namespace の中で動かし直す。namespace は試験ごとに別。
fn in_own_namespaces(test: &str, child: fn(&Path)) {
    let own_ns = fs::read_link("/proc/self/ns/net").unwrap();
    if let (Some(parent), Some(base)) = (std::env::var_os(PARENT_NS), std::env::var_os(BASE)) {
        assert_ne!(own_ns.as_os_str(), parent, "run via the parent role");
        run("ip", &format!("addr add {HOST}/32 dev lo"));
        run("ip", "link set lo up");
        child(Path::new(&base));
        println!("{test}: child ok");
        return;
    }
    let base = std::env::temp_dir().join(format!("fc-{test}-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
    // 期限を過ぎたら、`timeout` が自分と子孫のプロセスグループを SIGKILL で止め、試験は失敗する（REPAIR-5）。
    // 子の中の待ち（外部のコマンド・役の起動）も、この期限で切れる。
    let out = Command::new("timeout")
        .args(["-s", "KILL", "60", "unshare", "-rnm", "--"])
        .arg(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "--no-capture", test])
        .env(PARENT_NS, own_ns)
        .env(BASE, &base)
        .output()
        .unwrap();
    // 子の mount namespace は消えているので、pin のファイルも消せる。
    fs::remove_dir_all(&base).unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "child failed: {out:?}");
    assert!(stdout.contains(&format!("{test}: child ok")), "{stdout}");
    print!("{stdout}");
}

struct Kernel {
    route: NetlinkRouteSocket,
    nft: NetlinkNetfilterSocket,
}

impl Kernel {
    fn open() -> Self {
        Self {
            route: NetlinkRouteSocket::open().unwrap(),
            nft: NetlinkNetfilterSocket::open().unwrap(),
        }
    }
}

fn prefix(subnet: u8, host: u8) -> IpPrefix {
    IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 236, subnet, host)), 24).unwrap()
}

fn private_dir(base: &Path, name: &str) -> PathBuf {
    let dir = base.join(name);
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    dir
}

/// ネットワークと、そこにつないだコンテナ `N` 個。
fn network<const N: usize>(
    k: &Kernel,
    base: &Path,
    name: &str,
    subnet: u8,
) -> (CreatedNetwork, [AttachedContainer<ContainerNetns>; N]) {
    let ns_dir = private_dir(base, name);
    let spec = NetworkCreateSpec::new(NetworkName::new(name).unwrap(), prefix(subnet, 1)).unwrap();
    let net = create_network(&k.route, &k.nft, &spec, TIMEOUT).unwrap();
    let (mut ipam, mut ports) = (StaticIpam::for_network(&net).unwrap(), PortRegistry::new());
    let containers = std::array::from_fn(|i| {
        let id = EndpointId::new(&format!("{name}{i}")).unwrap();
        let spec = ContainerAttachSpec::new(id, &net, ns_dir.clone()).unwrap();
        attach_container(&k.route, &k.nft, &spec, &mut ipam, &mut ports, TIMEOUT).unwrap()
    });
    (net, containers)
}

/// 止め忘れない子プロセス。
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

fn serve(test: &str, container: &AttachedContainer<ContainerNetns>) -> Server {
    let at = SocketAddr::new(container.address.addr(), 80);
    let mut child = in_container(test, container, &format!("serve {at}"))
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let ready = lines.any(|l| l.unwrap().ends_with("ready"));
    let server = Server(child);
    assert!(ready, "the server did not start");
    server
}

/// `from`（無ければホスト）から `to` へ UDP で聞き、返事が来ることを確かめる。
fn assert_answered(from: Option<&AttachedContainer<ContainerNetns>>, to: (IpAddr, u16)) {
    let mut cmd = Command::new("timeout");
    if let Some(container) = from {
        cmd = Command::new("nsenter");
        cmd.arg(format!("--net={}", container.netns_path.display()))
            .arg("timeout");
    }
    let (ip, port) = to;
    let script = format!("exec 3<>/dev/udp/{ip}/{port}; echo >&3; head -n 1 <&3");
    let out = cmd.args(["5", "bash", "-c", &script]).output().unwrap();
    let host = from.is_none();
    assert_eq!(out.stdout, b"ok\n", "from host: {host}, to {to:?}: {out:?}");
}

/// ホストのアプリが、gateway で待つホストのソケットと往復できる。返りは送信元がサブネット内で、`lo` から入る。
fn assert_host_reaches(gateway: IpAddr) {
    let [server, client] = [gateway, HOST.into()].map(|ip| {
        let socket = UdpSocket::bind((ip, 0)).unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        socket
    });
    let at = server.local_addr().unwrap();
    client.send_to(b"x", at).unwrap();
    let (_, from) = server.recv_from(&mut [0; 8]).unwrap();
    server.send_to(b"ok", from).unwrap();
    assert_eq!(client.recv_from(&mut [0; 8]).unwrap(), (2, at));
}

/// `sender` から、詐称した送信元と正しい送信元を交互に `ROUNDS` 回ずつ送り、ホストのソケットに届いた数を確かめる。
/// 詐称を先に送るので、正しい方が全部届いた時点で、落ちなかった詐称も届いている。
fn assert_spoofed(
    test: &str,
    sender: &AttachedContainer<ContainerNetns>,
    gateway: IpAddr,
    spoof: Ipv4Addr,
    want: usize,
) {
    let socket = UdpSocket::bind((gateway, 0)).unwrap();
    socket.set_read_timeout(Some(TIMEOUT)).unwrap();
    let (to, real) = (socket.local_addr().unwrap(), sender.address.addr());
    let role = format!("send {to} {spoof} {real}");
    let out = in_container(test, sender, &role).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let (mut spoofed, mut genuine) = (0, 0);
    while (spoofed, genuine) != (want, ROUNDS) {
        let (_, from) = socket.recv_from(&mut [0; 8]).unwrap();
        if from.ip() == IpAddr::V4(spoof) {
            spoofed += 1;
        } else {
            assert_eq!(from.ip(), real);
            genuine += 1;
        }
        assert!(spoofed <= want, "a spoofed datagram reached the host");
    }
}

/// NET-5・SEC-1・#6189: 別のネットワークのコンテナがサブネット内の送信元を名乗っても、その口の `rp_filter` が 0 でも 2 でも
/// ホストに届かない。ホストから・コンテナどうし・公開したポートの通信は変わらず、bridge の名前を変えた後も同じ。
#[test]
#[ignore = "needs an unprivileged user namespace, ip, nft, nsenter and bash; NET-5・SEC-1・#6189. See AGENTS.md real-machine tests"]
fn sec1_6189_spoofing_from_another_link_is_dropped() {
    const TEST: &str = "sec1_6189_spoofing_from_another_link_is_dropped";
    if played_role() {
        return;
    }
    in_own_namespaces(TEST, |base| {
        fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
        let k = Kernel::open();
        let (net, [server, peer]) = network(&k, base, "victim", 1);
        let (other, [attacker]) = network(&k, base, "other", 2);
        let (spoof, gateway) = (Ipv4Addr::new(10, 236, 1, 99), net.gateway.addr());
        let pin = attacker.netns_path.display();
        run(
            "nsenter",
            &format!("--net={pin} ip addr add {spoof}/32 dev lo"),
        );

        let _server = serve(TEST, &server);
        let inside = (server.address.addr(), 80);
        let port = PortPublish::new(PortProtocol::Udp, HOST, 8080, 80).unwrap();
        let mut ports = PortRegistry::new();
        let (r, n) = (&k.route, &k.nft);
        publish_container_ports(r, n, &net, &server, &[port], &mut ports, TIMEOUT).unwrap();

        let set_rp_filter = |value: &str| {
            for dev in ["all", other.bridge.as_str()] {
                let path = format!("/proc/sys/net/ipv4/conf/{dev}/rp_filter");
                fs::write(path, value).unwrap();
            }
        };
        let bridge = net.bridge.as_str();
        for name in [bridge, "renamed"] {
            if name != bridge {
                // 古いカーネルは up のままの改名を断る。
                run("ip", &format!("link set {bridge} down"));
                run("ip", &format!("link set {bridge} name {name}"));
                run("ip", &format!("link set {name} up"));
            }
            for value in ["0", "2"] {
                set_rp_filter(value);
                assert_spoofed(TEST, &attacker, gateway, spoof, 0);
                assert_host_reaches(gateway);
                assert_answered(None, inside);
                assert_answered(Some(&peer), inside);
                assert_answered(None, (HOST.into(), 8080));
                assert_answered(Some(&attacker), (HOST.into(), 8080));
            }
        }

        // 対照: 規則を消すと、同じ詐称が届く。
        let table = net.table.as_str();
        run("nft", &format!("delete chain ip {table} foreign_source"));
        for value in ["0", "2"] {
            set_rp_filter(value);
            assert_spoofed(TEST, &attacker, gateway, spoof, ROUNDS);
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

/// NET-1・NET-11・SEC-1・#6189: 作成の途中のどの操作の直後に無関係な nftables の更新が入っても、作成は成功する。
#[test]
#[ignore = "needs an unprivileged user namespace, ip and nft; NET-1・NET-11・SEC-1・#6189. See AGENTS.md real-machine tests"]
fn net1_6189_create_survives_unrelated_nftables_changes() {
    let test = "net1_6189_create_survives_unrelated_nftables_changes";
    in_own_namespaces(test, |base| {
        for at in 0.. {
            let hook = Arc::new(Interrupt {
                seen: AtomicUsize::new(0),
                at,
                other: NetlinkNetfilterSocket::open().unwrap(),
            });
            let k = Kernel {
                route: NetlinkRouteSocket::open().unwrap(),
                nft: NetlinkNetfilterSocket::open_with_recorder(hook.clone()).unwrap(),
            };
            network::<0>(&k, base, &format!("n{at}"), u8::try_from(at).unwrap());
            // 残すと、次の作成の公開の照合が読む表が増え、割り込む箇所が尽きない。
            run("nft", &format!("delete table ip fandhe_net_n{at}"));
            if hook.seen.load(Ordering::Relaxed) <= at {
                println!("net1_6189: interrupted at {at} points");
                break;
            }
        }
    });
}

/// NET-1・NET-5・SEC-1・#6189: 確定記録のあるネットワークは、詐称を落とす chain が無くても接続・切断・削除ができる。
/// 作成の途中で落ちて chain が無いものは、確定させずに片付ける。
#[test]
#[ignore = "needs an unprivileged user namespace, ip and nft; NET-1・NET-5・SEC-1・#6189. See AGENTS.md real-machine tests"]
fn net1_6189_network_without_the_filter_is_used_but_not_promoted() {
    in_own_namespaces(
        "net1_6189_network_without_the_filter_is_used_but_not_promoted",
        |base| {
            let k = Kernel::open();
            let (r, n) = (&k.route, &k.nft);
            let store = NetworkStore::open(&private_dir(base, "store")).unwrap();
            let ns_dir = private_dir(base, "ns");
            let name = NetworkName::new("old").unwrap();
            let subnet = prefix(3, 0);
            let definition = NetworkDefinition::bridge("old", subnet).unwrap();
            store.create(&definition).unwrap();
            let global = store.lock_global_exclusive().unwrap();
            let guard = global.lock_network(&name).unwrap();
            let spec = NetworkCreateSpec::new(name.clone(), prefix(3, 1)).unwrap();
            let create = || {
                let net = create_network_recorded(r, n, &guard, &definition, &spec, TIMEOUT);
                let net = net.unwrap();
                let table = net.table.as_str();
                run("nft", &format!("delete chain ip {table} foreign_source"));
                net
            };
            let link_exists = |net: &CreatedNetwork| {
                let args = ["link", "show", net.bridge.as_str()];
                let out = Command::new("ip").args(args).output().unwrap();
                out.status.success()
            };

            let net = create();
            let report = reconcile_network_recorded(r, n, &guard, TIMEOUT).unwrap();
            assert_eq!(report.realized, RealizedReconcile::None);
            let mut ports = PortRegistry::new();
            let id = MemberId::new("c1").unwrap();
            let endpoint = EndpointId::new("c1").unwrap();
            let attach = ContainerAttachSpec::new(endpoint, &net, ns_dir).unwrap();
            let c = attach_container_recorded(r, n, &guard, &id, &attach, &[], &mut ports, TIMEOUT)
                .unwrap();
            detach_container_recorded(r, n, &guard, &id, c, vec![], &mut ports, TIMEOUT).unwrap();
            assert!(link_exists(&net));
            delete_network_recorded(r, n, &guard, &mut ports, TIMEOUT).unwrap();
            assert!(!link_exists(&net));

            // 表と bridge を作った後、確定記録の前に落ちた形にする。
            let net = create();
            guard.remove_realized().unwrap();
            let generation = HostGeneration::current().unwrap();
            let token = &net.bridge_token;
            let op = RealizedOp::Create;
            let intent = RealizedIntent::new(op, name, token, subnet, net.gateway, generation);
            guard.write_realized_intent(&intent.unwrap()).unwrap();
            let report = reconcile_network_recorded(r, n, &guard, TIMEOUT).unwrap();
            assert_eq!(report.realized, RealizedReconcile::RolledBack);
            assert_eq!(guard.realized().unwrap(), None);
            assert!(!link_exists(&net));
        },
    );
}

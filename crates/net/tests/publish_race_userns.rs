//! 別の状態ルートとの同時の公開と、上限の件数の一括の公開と、ホストのアプリが待ち受けているポートへの公開と、
//! 公開先のアドレスがホストから外れた後の通信と、公開先のアドレスを含むネットワークの作成の結合試験
//! （NET-1・NET-3・NET-11・SEC-1・REPAIR-5・#3191・#6163・#6173・#6174）。
//!
//! 公開の入口だけを使い、同じ受け口の片方だけが成功すること、照合の最中の更新ではやり直して成功すること、更新が続けば
//! 期限で断って何も残さないことを確かめる。アプリが待ち受けている間は断って何も残さず、やめれば成功することも、実物の
//! ソケットで確かめる。割り込みは、公開する側の nf_tables のソケットの記録先（`NetOpRecorder`）から、
//! カーネルとのやり取りの番号を 1 つずつずらして起こす（時間に頼らない）。非特権 user namespace と `ip`・`nft` が
//! 要るため `#[ignore]` で分ける。実行方法は `docs/verification/real-machine-tests.md`。Linux のみ。

#![cfg(target_os = "linux")]

use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::ops::Range;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::time::Duration;

use fandhe_container_net::error::{NetError, NetErrorCode};
use fandhe_container_net::instrument::{NetOpKind, NetOpRecorder, NetOpSample};
use fandhe_container_net::netlink_route::{IpPrefix, NetlinkRouteSocket};
use fandhe_container_net::netns::ContainerNetns;
use fandhe_container_net::network::{
    AttachStep, AttachedContainer, ContainerAttachSpec, CreateStep, CreatedNetwork, EndpointId,
    NetworkCreateSpec, NetworkName, PortProtocol, PortPublish, PortRegistry, PublishPortsError,
    PublishedPort, StaticIpam, attach_container, create_network, delete_network, detach_container,
    publish_container_ports, published_dnat_listeners, unpublish_container_port,
};
use fandhe_container_net::nftables_batch::{
    ChainCreate, NetlinkNetfilterSocket, NftFamily, NftName, TableCreate, TableDelete,
};
use fandhe_container_net::nftables_rules::{NftRuleExprs, RuleCreate};

const TIMEOUT: Duration = Duration::from_secs(5);
const HOST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
/// 子役へ、親の network namespace（子が隔離されたことの確認用）と置き場を渡す。
const PARENT_NS: &str = "FANDHE_NET_PUBLISH_RACE_PARENT_NS";
const BASE: &str = "FANDHE_NET_PUBLISH_RACE_BASE";
/// 同時に公開する回数。手元で多く回すときに変える。
const ROUNDS: &str = "FANDHE_NET_PUBLISH_RACE_ROUNDS";

/// 応答役へ、返す名前と待つ先を渡す。
const ANSWER: &str = "FANDHE_NET_PUBLISH_RACE_ANSWER";

type Published = Result<Vec<PublishedPort>, PublishPortsError>;

fn listener() -> PortPublish {
    PortPublish::new(PortProtocol::Tcp, HOST, 8080, 80).unwrap()
}

/// 1 つの状態ルート。ネットワーク・接続済みのコンテナ 1 つ・予約表・ソケットを、ほかと共有しない。
struct Root {
    route: NetlinkRouteSocket,
    nft: NetlinkNetfilterSocket,
    ns_dir: PathBuf,
    net: CreatedNetwork,
    ipam: StaticIpam,
    ports: PortRegistry,
    container: AttachedContainer<ContainerNetns>,
}

impl Root {
    fn new(base: &Path, name: &str, subnet: u8) -> Self {
        let ns_dir = base.join(name);
        fs::DirBuilder::new().mode(0o700).create(&ns_dir).unwrap();
        let route = NetlinkRouteSocket::open().unwrap();
        let nft = NetlinkNetfilterSocket::open().unwrap();
        let gateway = IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 235, subnet, 1)), 24).unwrap();
        let spec = NetworkCreateSpec::new(NetworkName::new(name).unwrap(), gateway).unwrap();
        let net = create_network(&route, &nft, &spec, TIMEOUT).unwrap();
        let (mut ipam, mut ports) = (StaticIpam::for_network(&net).unwrap(), PortRegistry::new());
        // veth の名前は endpoint だけから決まるので、状態ルートごとに変える。
        let id = EndpointId::new(name).unwrap();
        let spec = ContainerAttachSpec::new(id, &net, ns_dir.clone()).unwrap();
        let container =
            attach_container(&route, &nft, &spec, &mut ipam, &mut ports, TIMEOUT).unwrap();
        Self {
            route,
            nft,
            ns_dir,
            net,
            ipam,
            ports,
            container,
        }
    }

    /// 受け口を公開する。`nft` を渡せば、そのソケットで照合と投入をする。
    fn publish(&mut self, nft: Option<&NetlinkNetfilterSocket>) -> Published {
        publish_container_ports(
            &self.route,
            nft.unwrap_or(&self.nft),
            &self.net,
            &self.container,
            &[listener()],
            &mut self.ports,
            TIMEOUT,
        )
    }

    /// `port` を、接続済みのコンテナへの公開と、新しいコンテナの接続と同時の公開の順に試し、成功したら片付ける。
    /// 2 つの結果は同じで、失敗なら規則・予約・アドレスが残らないことも確かめる。
    fn try_publish(&mut self, port: PortPublish) -> Result<(), (NetErrorCode, String)> {
        let (route, nft, net) = (&self.route, &self.nft, &self.net);
        let reason = |e: &NetError| (e.code(), e.message().to_owned());
        let later = publish_container_ports(
            route,
            nft,
            net,
            &self.container,
            &[port],
            &mut self.ports,
            TIMEOUT,
        );
        let later = match later {
            Ok(published) => {
                self.unpublish(published);
                Ok(())
            }
            Err(e) => {
                assert!(!e.rules_unknown);
                Err(reason(&e.error))
            }
        };
        self.nothing_left();

        let (route, nft, net) = (&self.route, &self.nft, &self.net);
        let id = EndpointId::new("app").unwrap();
        let spec = ContainerAttachSpec::new(id, net, self.ns_dir.clone())
            .and_then(|spec| spec.with_port_publishes(vec![port]))
            .unwrap();
        let (ipam, ports) = (&mut self.ipam, &mut self.ports);
        let attached = match attach_container(route, nft, &spec, ipam, ports, TIMEOUT) {
            Ok(c) => {
                detach_container(route, nft, net, c, Vec::new(), ipam, ports, TIMEOUT).unwrap();
                Ok(())
            }
            Err(e) => {
                assert_eq!(e.step, AttachStep::PublishPorts);
                assert!(e.rollback.leftover.is_empty(), "{e:?}");
                Err(reason(&e.error))
            }
        };
        self.nothing_left();
        assert_eq!(later, attached);
        later
    }

    /// 公開の規則と予約が無く、アドレスは初めのコンテナの 1 つだけ。
    fn nothing_left(&self) {
        assert_eq!(self.listeners(), 0);
        assert_eq!((self.ipam.allocated_count(), self.ports.len()), (1, 0));
    }

    fn unpublish(&mut self, published: Vec<PublishedPort>) {
        for port in published {
            unpublish_container_port(&self.nft, &self.net, port, &mut self.ports, TIMEOUT).unwrap();
        }
    }

    fn listeners(&self) -> usize {
        published_dnat_listeners(&self.nft, TIMEOUT).unwrap().len()
    }
}

/// ちょうど片方が成功し、もう片方が「公開済み」で断られて何も残していないことを確かめ、公開を解除する。
fn exactly_one(roots: [&mut Root; 2], got: [Published; 2]) {
    let [a, b] = roots;
    let (winner, loser, published, refused) = match got {
        [Ok(p), Err(e)] => (a, b, p, e),
        [Err(e), Ok(p)] => (b, a, p, e),
        other => panic!("exactly one publish must succeed: {other:?}"),
    };
    assert_eq!(refused.error.code(), NetErrorCode::AlreadyExists);
    assert!(!refused.rules_unknown && loser.ports.is_empty());
    assert_eq!(winner.listeners(), 1);
    winner.unpublish(published);
    assert_eq!(winner.listeners(), 0);
}

/// ソケットの操作（`only` があればその種別だけ）を数え、番号が `when` に入る操作の直後に `run` を割り込ませる。
struct Interrupt {
    only: Option<NetOpKind>,
    seen: AtomicUsize,
    when: Range<usize>,
    run: Mutex<Box<dyn FnMut() + Send>>,
}

impl NetOpRecorder for Interrupt {
    fn record_net_op(&self, op: &NetOpSample) {
        if self.only.is_some_and(|kind| kind != op.kind()) {
            return;
        }
        if self
            .when
            .contains(&self.seen.fetch_add(1, Ordering::Relaxed))
        {
            (self.run.lock().unwrap())();
        }
    }
}

fn interrupted(
    when: Range<usize>,
    run: impl FnMut() + Send + 'static,
) -> (Arc<Interrupt>, NetlinkNetfilterSocket) {
    interrupted_at(None, when, run)
}

fn interrupted_at(
    only: Option<NetOpKind>,
    when: Range<usize>,
    run: impl FnMut() + Send + 'static,
) -> (Arc<Interrupt>, NetlinkNetfilterSocket) {
    let hook = Arc::new(Interrupt {
        only,
        seen: AtomicUsize::new(0),
        when,
        run: Mutex::new(Box::new(run)),
    });
    let nft = NetlinkNetfilterSocket::open_with_recorder(hook.clone()).unwrap();
    (hook, nft)
}

fn create_table(nft: &NetlinkNetfilterSocket, name: &str) {
    let create = TableCreate::new(NftFamily::Ipv4, NftName::new(name).unwrap());
    nft.send_batch(TIMEOUT, |b| b.push_with(|seq| create.build(seq)).map(drop))
        .unwrap();
}

fn delete_table(nft: &NetlinkNetfilterSocket, name: &str) {
    let delete = TableDelete::new(NftFamily::Ipv4, NftName::new(name).unwrap());
    nft.send_batch(TIMEOUT, |b| b.push_with(|seq| delete.build(seq)).map(drop))
        .unwrap();
}

/// dump が何回もの受信に分かれる大きさの `fandhe_net_*` テーブルを作る。
fn create_big_table(nft: &NetlinkNetfilterSocket) {
    create_table(nft, "fandhe_net_big");
    let (ip, chain) = (NftFamily::Ipv4, NftName::new("c").unwrap());
    let table = NftName::new("fandhe_net_big").unwrap();
    let create = ChainCreate::regular(ip, table.clone(), chain.clone());
    nft.send_batch(TIMEOUT, |b| b.push_with(|seq| create.build(seq)).map(drop))
        .unwrap();
    let rule = RuleCreate::new(ip, table, chain, NftRuleExprs::new());
    for _ in 0..100 {
        nft.send_batch(TIMEOUT, |b| {
            (0..100).try_for_each(|_| b.push_with(|seq| rule.build(seq)).map(drop))
        })
        .unwrap();
    }
}

/// `test` の自分自身を user・network・mount namespace の中で動かし直す。namespace は試験ごとに別。
fn in_own_namespaces(test: &str, child: fn(&Path)) {
    let own_ns = fs::read_link("/proc/self/ns/net").unwrap();
    if let (Some(parent), Some(base)) = (std::env::var_os(PARENT_NS), std::env::var_os(BASE)) {
        assert_ne!(own_ns.as_os_str(), parent, "run via the parent role");
        let up = format!("ip addr add {HOST}/24 dev lo && ip link set lo up");
        assert!(
            Command::new("sh")
                .args(["-c", &up])
                .status()
                .unwrap()
                .success()
        );
        child(Path::new(&base));
        println!("{test}: child ok");
        return;
    }
    let base = std::env::temp_dir().join(format!("fc-{test}-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
    // 期限を過ぎたら、`timeout` が自分と子孫のプロセスグループを SIGKILL で止め、試験は失敗する（REPAIR-5）。
    // 子の中の待ち（`ip`・`Barrier`・スレッドの `join`）も、この期限で切れる。
    let out = Command::new("timeout")
        .args(["-s", "KILL", "100", "unshare", "-rnm", "--"])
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

/// コンテナの中で `at` の TCP と UDP を待ち、つながるたびに名前を返すプロセス。
struct Responder(Child);

impl Responder {
    fn start(test: &str, root: &Root, name: &str, at: (IpAddr, u16)) -> Self {
        let mut child = in_netns(&root.container.netns_path)
            .arg(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "--no-capture", test])
            .env(ANSWER, format!("{name} {}", SocketAddr::from(at)))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let started = Self(child);
        let (ready, wait) = mpsc::channel();
        std::thread::spawn(move || {
            if lines.map_while(Result::ok).any(|l| l.ends_with("ready")) {
                let _ = ready.send(());
            }
        });
        // 期限を過ぎるか、言わずに終われば失敗。`started` の drop が止めて回収する（REPAIR-5）。
        let got = wait.recv_timeout(TIMEOUT);
        assert!(got.is_ok(), "{name} did not start: {got:?}");
        started
    }

    /// 応答役として起動されていれば、止められるまで応答する。
    fn serve_if_asked() {
        let Ok(answer) = std::env::var(ANSWER) else {
            return;
        };
        let (name, at) = answer.split_once(' ').unwrap();
        let (reply, at) = (format!("{name}\n"), at.parse::<SocketAddr>().unwrap());
        let (tcp, udp) = (TcpListener::bind(at).unwrap(), UdpSocket::bind(at).unwrap());
        println!("ready");
        std::thread::scope(|s| {
            s.spawn(|| {
                for stream in tcp.incoming() {
                    let mut stream = stream.unwrap();
                    stream.read_exact(&mut [0]).unwrap();
                    stream.write_all(reply.as_bytes()).unwrap();
                }
            });
            loop {
                let (_, from) = udp.recv_from(&mut [0; 8]).unwrap();
                udp.send_to(reply.as_bytes(), from).unwrap();
            }
        });
    }
}

impl Drop for Responder {
    fn drop(&mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

fn in_netns(netns: &Path) -> Command {
    let mut cmd = Command::new("nsenter");
    cmd.arg(format!("--net={}", netns.display())).arg("--");
    cmd
}

fn ip(mut cmd: Command, args: &str) {
    let out = cmd.args(args.split(' ')).output().unwrap();
    assert!(out.status.success(), "{args}: {out:?}");
}

/// `HOST` の 8080 番へ新しくつなぎ、返った名前を、ホスト発と `sender` のコンテナ発の TCP・UDP の順に返す。
fn who_answers(sender: &Root) -> [String; 4] {
    let ask = |mut cmd: Command, protocol: &str| {
        let script = format!("exec 3<>/dev/{protocol}/{HOST}/8080; echo >&3; head -n 1 <&3");
        let out = cmd
            .args(["timeout", "5", "bash", "-c", &script])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let host = || Command::new("env");
    let container = || in_netns(&sender.container.netns_path);
    [
        ask(host(), "tcp"),
        ask(host(), "udp"),
        ask(container(), "tcp"),
        ask(container(), "udp"),
    ]
}

/// NET-1・NET-3・SEC-1・#6173: 公開先のアドレスがホストから外れている間、規則は残っていても当たらず、通信はその
/// アドレスを持つ別の機械に届く。アドレスが戻ればまたコンテナに届く。
#[test]
#[ignore = "needs an unprivileged user namespace, ip, nsenter and bash; NET-1・NET-3・SEC-1・#6173. See AGENTS.md real-machine tests"]
fn net1_6173_rules_match_only_while_the_host_has_the_address() {
    const TEST: &str = "net1_6173_rules_match_only_while_the_host_has_the_address";
    Responder::serve_if_asked();
    in_own_namespaces(TEST, |base| {
        fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
        let mut published = Root::new(base, "race-a", 1);
        let mut sender = Root::new(base, "race-b", 2);
        // アドレスを引き継ぐ「別の機械」。ホストにアドレスがある間は、ホスト自身への経路が先に選ばれる。
        let other = Root::new(base, "race-c", 3);
        ip(
            in_netns(&other.container.netns_path),
            &format!("ip addr add {HOST}/32 dev lo"),
        );
        let via = other.container.address.addr();
        ip(
            Command::new("ip"),
            &format!("route add {HOST}/32 via {via}"),
        );
        let inside = published.container.address.addr();
        let _container = Responder::start(TEST, &published, "container", (inside, 80));
        let _other = Responder::start(TEST, &other, "other", (HOST.into(), 8080));

        let ports = [PortProtocol::Tcp, PortProtocol::Udp]
            .map(|protocol| PortPublish::new(protocol, HOST, 8080, 80).unwrap());
        let handles = publish_container_ports(
            &published.route,
            &published.nft,
            &published.net,
            &published.container,
            &ports,
            &mut published.ports,
            TIMEOUT,
        )
        .unwrap();
        for _ in 0..2 {
            assert_eq!(who_answers(&sender), ["container"; 4]);
            let taken = sender.publish(None).unwrap_err();
            assert_eq!(taken.error.code(), NetErrorCode::AlreadyExists);

            ip(Command::new("ip"), &format!("addr del {HOST}/24 dev lo"));
            assert_eq!(who_answers(&sender), ["other"; 4]);
            assert_eq!(published.listeners(), 2);
            ip(Command::new("ip"), &format!("addr add {HOST}/24 dev lo"));
        }
        published.unpublish(handles);
        assert_eq!(published.listeners(), 0);
    });
}

/// NET-3・NET-11・#6163: 1 回の上限の 64 件を接続の後に公開しても、応答で受信バッファがあふれず、ルールが 128 本入る。
#[test]
#[ignore = "needs an unprivileged user namespace, ip and nft; NET-3・NET-11・#6163. See AGENTS.md real-machine tests"]
fn net3_6163_the_most_ports_are_published_at_once() {
    in_own_namespaces("net3_6163_the_most_ports_are_published_at_once", |base| {
        let mut a = Root::new(base, "race-a", 1);
        let most: Vec<_> = (8001..=8064)
            .map(|port| PortPublish::new(PortProtocol::Udp, HOST, port, 80).unwrap())
            .collect();
        let published = publish_container_ports(
            &a.route,
            &a.nft,
            &a.net,
            &a.container,
            &most,
            &mut a.ports,
            TIMEOUT,
        )
        .unwrap();
        let rules = Command::new("nft").args(["list", "ruleset"]).output();
        let rules = String::from_utf8(rules.unwrap().stdout).unwrap();
        assert_eq!(rules.matches("dnat to").count(), 128, "{rules}");
        a.unpublish(published);
        assert_eq!(a.listeners(), 0);
    });
}

/// NET-3・SEC-1・#3191: 公開のどの操作の直後に別の状態ルートが同じ受け口を公開しても、片方だけが成功する。
#[test]
#[ignore = "needs an unprivileged user namespace and ip; NET-3・SEC-1・#3191. See AGENTS.md real-machine tests"]
fn net3_3191_interleaved_publish_has_one_winner() {
    in_own_namespaces("net3_3191_interleaved_publish_has_one_winner", |base| {
        let mut a = Root::new(base, "race-a", 1);
        let b = Arc::new(Mutex::new(Root::new(base, "race-b", 2)));
        for at in 0.. {
            let second = Arc::new(Mutex::new(None));
            let (other, slot) = (b.clone(), second.clone());
            let (_, nft) = interrupted(at..at + 1, move || {
                *slot.lock().unwrap() = Some(other.lock().unwrap().publish(None));
            });
            let first = a.publish(Some(&nft));
            let Some(second) = second.lock().unwrap().take() else {
                a.unpublish(first.unwrap());
                println!("net3_3191: interleaved at {at} points");
                break;
            };
            exactly_one([&mut a, &mut b.lock().unwrap()], [first, second]);
        }
    });
}

/// NET-3・SEC-1・#3191: 2 つの状態ルートが同じ受け口を同時に公開すると、毎回ちょうど片方が成功する。
#[test]
#[ignore = "needs an unprivileged user namespace and ip; NET-3・SEC-1・#3191. See AGENTS.md real-machine tests"]
fn net3_3191_concurrent_publish_has_one_winner() {
    in_own_namespaces("net3_3191_concurrent_publish_has_one_winner", |base| {
        let (mut a, mut b) = (Root::new(base, "race-a", 1), Root::new(base, "race-b", 2));
        let rounds = std::env::var(ROUNDS).map_or(1000, |n| n.parse().unwrap());
        let start = Barrier::new(2);
        let mut wins = [0; 2];
        for _ in 0..rounds {
            let got = std::thread::scope(|s| {
                let other = s.spawn(|| {
                    start.wait();
                    b.publish(None)
                });
                start.wait();
                [a.publish(None), other.join().unwrap()]
            });
            wins[usize::from(got[0].is_err())] += 1;
            exactly_one([&mut a, &mut b], got);
        }
        println!("net3_3191: rounds={rounds} wins={wins:?}");
    });
}

/// NET-3・NET-11・#3191: 照合の最中に別の `fandhe_net_*` テーブルが消えても、やり直して公開できる。
#[test]
#[ignore = "needs an unprivileged user namespace and ip; NET-3・NET-11・#3191. See AGENTS.md real-machine tests"]
fn net3_3191_publish_survives_a_vanishing_table() {
    in_own_namespaces("net3_3191_publish_survives_a_vanishing_table", |base| {
        let mut a = Root::new(base, "race-a", 1);
        create_big_table(&a.nft);
        for at in 0.. {
            create_table(&a.nft, "fandhe_net_gone");
            let other = NetlinkNetfilterSocket::open().unwrap();
            let (hook, nft) =
                interrupted(at..at + 1, move || delete_table(&other, "fandhe_net_gone"));
            let published = a.publish(Some(&nft)).unwrap();
            a.unpublish(published);
            if hook.seen.load(Ordering::Relaxed) <= at {
                println!("net3_3191: a table vanished at {at} points");
                break;
            }
        }
    });
}

/// NET-1・NET-3・REPAIR-5・#3191: 更新が続いて終わらない接続は期限で断られ、規則・予約・アドレスが残らない。
#[test]
#[ignore = "needs an unprivileged user namespace and ip; NET-1・NET-3・REPAIR-5・#3191. See AGENTS.md real-machine tests"]
fn net3_3191_endless_changes_time_out_and_leave_nothing() {
    in_own_namespaces(
        "net3_3191_endless_changes_time_out_and_leave_nothing",
        |base| {
            let mut a = Root::new(base, "race-a", 1);
            let (one_scan, nft) = interrupted(0..0, || {});
            published_dnat_listeners(&nft, TIMEOUT).unwrap();
            let one_scan = one_scan.seen.load(Ordering::Relaxed);
            // 更新が始まる時点をずらす。初めは予約の前の照合で、`one_scan` を過ぎると予約の後で終わらなくなる。
            for from in 0.. {
                let other = NetlinkNetfilterSocket::open().unwrap();
                let (_, nft) = interrupted(from..usize::MAX, move || {
                    create_table(&other, "noise");
                    delete_table(&other, "noise");
                });
                let id = EndpointId::new("late").unwrap();
                let spec = ContainerAttachSpec::new(id, &a.net, a.ns_dir.clone())
                    .and_then(|spec| spec.with_port_publishes(vec![listener()]))
                    .unwrap();
                // やり直しは残りが 1 秒を切ると止まる。
                let limit = Duration::from_millis(1100);
                let got = attach_container(&a.route, &nft, &spec, &mut a.ipam, &mut a.ports, limit);
                let Err(e) = got else {
                    assert!(from > one_scan, "{from} {one_scan}");
                    println!("net3_3191: timed out at {from} points, one scan is {one_scan}");
                    break;
                };
                assert_eq!(
                    (e.step, e.code(), e.error.message()),
                    (
                        AttachStep::PublishPorts,
                        NetErrorCode::Timeout,
                        "nftables kept changing while checking published ports"
                    )
                );
                assert!(e.rollback.leftover.is_empty(), "{e:?}");
                assert_eq!((a.ipam.allocated_count(), a.ports.len()), (1, 0));
                assert_eq!(a.listeners(), 0);
            }
        },
    );
}

/// NET-3・SEC-1・#3191: ホストのアプリが待ち受けているポートへの公開は断られて何も残らず、待ち受けをやめれば成功する。
/// 公開先に当たらない待ち受けと、待ち受けでないソケットは妨げない。
#[test]
#[ignore = "needs an unprivileged user namespace and ip; NET-3・SEC-1・#3191. See AGENTS.md real-machine tests"]
fn net3_3191_port_in_use_on_the_host_is_refused() {
    in_own_namespaces("net3_3191_port_in_use_on_the_host_is_refused", |base| {
        let mut a = Root::new(base, "race-a", 1);
        let tcp = |addr: &str| TcpListener::bind((addr, 8080)).unwrap();
        let udp = |addr: &str| UdpSocket::bind((addr, 8080)).unwrap();
        let udp_port = PortPublish::new(PortProtocol::Udp, HOST, 8080, 80).unwrap();
        let used = Err((
            NetErrorCode::AlreadyExists,
            "port is already in use on the host".to_owned(),
        ));
        for addr in ["192.0.2.10", "0.0.0.0", "::", "::ffff:192.0.2.10"] {
            let app = tcp(addr);
            assert_eq!(a.try_publish(listener()), used, "{addr}");
            assert_eq!(a.try_publish(udp_port), Ok(()), "{addr}");
            drop(app);
            assert_eq!(a.try_publish(listener()), Ok(()), "{addr}");

            let app = udp(addr);
            assert_eq!(a.try_publish(udp_port), used, "{addr}");
            assert_eq!(a.try_publish(listener()), Ok(()), "{addr}");
            drop(app);
            assert_eq!(a.try_publish(udp_port), Ok(()), "{addr}");
        }

        // 別のアドレスと別のポートで待つアプリ。
        let _others = (tcp("127.0.0.1"), udp("127.0.0.1"));
        let next = TcpListener::bind((HOST, 8081)).unwrap();
        // 公開先と同じアドレスとポートの、確立済みの TCP と接続済みの UDP。
        let app = tcp("192.0.2.10");
        let _client = TcpStream::connect((HOST, 8080)).unwrap();
        let _accepted = app.accept().unwrap();
        drop(app);
        let connected = udp("192.0.2.10");
        connected.connect((HOST, 9)).unwrap();
        assert_eq!(a.try_publish(listener()), Ok(()));
        assert_eq!(a.try_publish(udp_port), Ok(()));
        drop(next);
    });
}

/// `gateway`/24 のネットワークの作成の仕様。
fn network_at(gateway: [u8; 4]) -> NetworkCreateSpec {
    let gateway = IpPrefix::new(IpAddr::from(gateway), 24).unwrap();
    NetworkCreateSpec::new(NetworkName::new("race-new").unwrap(), gateway).unwrap()
}

fn delete(root: &Root, net: &CreatedNetwork) {
    let (mut ipam, mut ports) = (StaticIpam::for_network(net).unwrap(), PortRegistry::new());
    let (route, nft) = (&root.route, &root.nft);
    delete_network(route, nft, net, Vec::new(), &mut ipam, &mut ports, TIMEOUT).unwrap();
}

/// 1 つの流れ。渡されたソケットの操作の番号で止められる。
type Turn<'a> = &'a mut (dyn FnMut(&NetlinkRouteSocket, &NetlinkNetfilterSocket) + Send);

/// 2 つの流れを、決めた番号の受信の直後で順に止めてから、1 つめ、2 つめの順に終わりまで進める。同時には動かさない。
/// 戻り値は、それぞれが終わる前に止まったか。
///
/// 受信だけを数えるのは、応答を読み終えてから次の要求を送るまでの間で止めるため。送信の直後で止めると、dump が途中の
/// 変更として失敗してやり直しになり、読んだ後に変わる場面を作れない。
fn take_turns(turns: [(usize, Turn<'_>); 2]) -> [bool; 2] {
    std::thread::scope(|s| {
        let stopped = turns.map(|(at, run)| {
            let ((reached, stop), (go, wait)) = (mpsc::channel(), mpsc::channel());
            let running = s.spawn(move || {
                let only = Some(NetOpKind::NetlinkRecv);
                let (hook, nft) = interrupted_at(only, at..at + 1, move || {
                    reached.send(()).unwrap();
                    wait.recv().unwrap();
                });
                let route = NetlinkRouteSocket::open_with_recorder(hook).unwrap();
                run(&route, &nft);
            });
            // 止まらずに終われば、送る側が消えて `Err` になる。
            (stop.recv().is_ok(), go, running)
        });
        stopped.map(|(stopped, go, running)| {
            if stopped {
                go.send(()).unwrap();
            }
            running.join().unwrap();
            stopped
        })
    })
}

/// 公開と、その公開先のアドレスを含むネットワークの作成を、どの受信の直後で止めて交互に進めても、ちょうど片方だけが
/// 成功し、もう片方が何も残さないことを確かめる。`create_first` なら作成から始める。
fn create_and_publish_have_one_winner(base: &Path, create_first: bool) {
    ip(Command::new("ip"), "addr add 10.236.0.5/32 dev lo");
    let port = PortPublish::new(PortProtocol::Tcp, [10, 236, 0, 5].into(), 8080, 80).unwrap();
    let spec = network_at([10, 236, 0, 1]);
    let mut a = Root::new(base, "race-a", 1);
    let (mut stops, mut rounds, mut wins) = ([0; 2], 0, [0; 2]);
    loop {
        let (mut created, mut published) = (None, None);
        let mut create = |route: &NetlinkRouteSocket, nft: &NetlinkNetfilterSocket| {
            created = Some(create_network(route, nft, &spec, TIMEOUT));
        };
        let mut publish = |route: &NetlinkRouteSocket, nft: &NetlinkNetfilterSocket| {
            let (net, container, ports) = (&a.net, &a.container, &mut a.ports);
            let got = publish_container_ports(route, nft, net, container, &[port], ports, TIMEOUT);
            published = Some(got);
        };
        let [first, second]: [Turn<'_>; 2] = if create_first {
            [&mut create, &mut publish]
        } else {
            [&mut publish, &mut create]
        };
        let stopped = take_turns([(stops[0], first), (stops[1], second)]);
        rounds += 1;
        // 断られた側が何か残せば、次の回が別のエラーで落ちる。
        match (created.unwrap(), published.unwrap()) {
            (Ok(net), Err(e)) => {
                let refused = "publish address belongs to a container network";
                assert_eq!(e.error.message(), refused, "{stops:?}");
                assert!(!e.rules_unknown && a.ports.is_empty());
                delete(&a, &net);
                wins[0] += 1;
            }
            (Err(e), Ok(port)) => {
                let refused = "network subnet contains an address published by a container";
                assert_eq!(e.error.message(), refused, "{stops:?}");
                assert!(e.rollback.leftover.is_empty(), "{e:?}");
                a.unpublish(port);
                wins[1] += 1;
            }
            other => panic!("exactly one must succeed: {stops:?} {other:?}"),
        }
        stops = match stopped {
            [_, true] => [stops[0], stops[1] + 1],
            [true, false] => [stops[0] + 1, 0],
            [false, false] => break,
        };
    }
    println!("net1_6174: create_first={create_first} rounds={rounds} wins={wins:?}");
    assert!(wins.iter().all(|n| *n > 0), "{wins:?}");
}

/// NET-1・NET-3・SEC-1・#6174: 作成から始めて交互に進める。公開の側の見直しを外すと両方が成功する。
#[test]
#[ignore = "needs an unprivileged user namespace and ip; NET-1・NET-3・SEC-1・#6174. See AGENTS.md real-machine tests"]
fn net1_6174_create_then_publish_have_one_winner() {
    in_own_namespaces("net1_6174_create_then_publish_have_one_winner", |base| {
        create_and_publish_have_one_winner(base, true);
    });
}

/// NET-1・NET-3・SEC-1・#6174: 公開から始めて交互に進める。作成の側の版番号を外すと両方が成功する。
#[test]
#[ignore = "needs an unprivileged user namespace and ip; NET-1・NET-3・SEC-1・#6174. See AGENTS.md real-machine tests"]
fn net1_6174_publish_then_create_have_one_winner() {
    in_own_namespaces("net1_6174_publish_then_create_have_one_winner", |base| {
        create_and_publish_have_one_winner(base, false);
    });
}

/// NET-1・NET-3・SEC-1・#6174: 公開先のアドレスを含むネットワークは、アドレスがホストから外れて規則が止まっていても、
/// gateway を付ける前に断られて何も残らない。公開をやめれば作れる。重ならないネットワークは妨げない。
#[test]
#[ignore = "needs an unprivileged user namespace, ip and nft; NET-1・NET-3・SEC-1・#6174. See AGENTS.md real-machine tests"]
fn net1_6174_network_over_a_published_address_is_refused() {
    in_own_namespaces(
        "net1_6174_network_over_a_published_address_is_refused",
        |base| {
            let mut a = Root::new(base, "race-a", 1);
            let create = |gateway| create_network(&a.route, &a.nft, &network_at(gateway), TIMEOUT);
            let state = || {
                // link の状態と IPv6 の重複確認は、後から裏で変わるので見ない。
                let script = "ip -o link | cut -d' ' -f2 && ip -4 -o addr && nft list ruleset";
                let out = Command::new("sh").args(["-c", script]).output().unwrap();
                assert!(out.status.success(), "{out:?}");
                String::from_utf8(out.stdout).unwrap()
            };
            // サブネットの中のアドレスと、作る gateway そのもの。
            for addr in ["10.236.0.5", "10.236.0.1"] {
                ip(Command::new("ip"), &format!("addr add {addr}/32 dev lo"));
                let port = PortPublish::new(PortProtocol::Udp, addr.parse().unwrap(), 53, 53);
                let (net, container) = (&a.net, &a.container);
                let published = publish_container_ports(
                    &a.route,
                    &a.nft,
                    net,
                    container,
                    &[port.unwrap()],
                    &mut a.ports,
                    TIMEOUT,
                )
                .unwrap();
                for host_has_it in [true, false] {
                    if !host_has_it {
                        ip(Command::new("ip"), &format!("addr del {addr}/32 dev lo"));
                    }
                    let before = state();
                    let e = create([10, 236, 0, 1]).unwrap_err();
                    assert_eq!(
                        (e.step, e.error.code(), e.error.message()),
                        (
                            CreateStep::AddAddress,
                            NetErrorCode::FailedPrecondition,
                            "network subnet contains an address published by a container"
                        )
                    );
                    assert!(e.rollback.leftover.is_empty(), "{e:?}");
                    assert_eq!(state(), before);
                    delete(&a, &create([10, 236, 1, 1]).unwrap());
                }
                for port in published {
                    unpublish_container_port(&a.nft, &a.net, port, &mut a.ports, TIMEOUT).unwrap();
                }
                delete(&a, &create([10, 236, 0, 1]).unwrap());
            }
        },
    );
}

//! コンテナの口ごとの送信元の固定（`network::source_guard`）の実カーネルの結合試験（NET-5・SEC-1・#6186）。
//!
//! 公開の入口だけを使い、隔離した netns で、読み戻しの照合と所有の確認を確かめる。非特権 user namespace と
//! `ip`・`nft` が要るため `#[ignore]` で分ける。実行方法は `docs/verification/real-machine-tests.md`。Linux のみ。

#![cfg(target_os = "linux")]

use std::fs;
use std::net::Ipv4Addr;
use std::process::Command;
use std::time::Duration;

use fandhe_container_net::error::NetErrorCode;
use fandhe_container_net::netlink_route::IfName;
use fandhe_container_net::network::source_guard::{SourceGuard, remove_source_guard};
use fandhe_container_net::network::{EndpointId, VethNames};
use fandhe_container_net::nftables_batch::{
    ChainCreate, ChainPolicy, NetlinkNetfilterSocket, NftFamily, NftName, TableCreate, TableGet,
};
use fandhe_container_net::nftables_rules::{RuleCreate, RuleDump};

const TIMEOUT: Duration = Duration::from_secs(5);
/// 子役へ渡す、親の network namespace（子が隔離されたことの確認用）。
const PARENT_NS: &str = "FANDHE_NET_SOURCE_GUARD_PARENT_NS";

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
        let installed = || own.is_installed(&nft, TIMEOUT).unwrap();
        let remove = |token| remove_source_guard(&nft, &id, token, TIMEOUT);

        assert!(!installed());
        assert!(!remove("token").unwrap());
        own.install(&nft, TIMEOUT).unwrap();
        assert!(installed());
        assert!(!other.is_installed(&nft, TIMEOUT).unwrap());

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
            assert!(remove("token").unwrap(), "{change}");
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
            assert!(remove("token").unwrap());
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
        assert!(remove("token").unwrap());
        assert!(!remove("token").unwrap());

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

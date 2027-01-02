//! netdev の表と ingress の chain の作成・読み戻し・family 単位の列挙の結合試験（NET-5・NET-11・SEC-1・#6185）。
//!
//! 隔離した netns の実カーネルで、作った口・優先度・policy がそのまま読み戻せることと、chain の無い表・口の無い chain・
//! 口が消えた後の表も読み戻せることを確かめる。非特権 user namespace と `ip`・`nft` が要るため `#[ignore]` で分ける。
//! 実行方法は `docs/verification/real-machine-tests.md`。Linux のみ。

#![cfg(target_os = "linux")]

use std::fs;
use std::process::Command;
use std::time::Duration;

use fandhe_container_net::error::NetErrorCode;
use fandhe_container_net::netlink::NlMsgBuilder;
use fandhe_container_net::netlink_route::IfName;
use fandhe_container_net::nftables_batch::{
    ChainCreate, ChainGet, ChainInfo, ChainPolicy, NF_NETDEV_INGRESS, NFTA_CHAIN_HOOK,
    NFTA_CHAIN_NAME, NFTA_CHAIN_POLICY, NFTA_CHAIN_TABLE, NFTA_CHAIN_TYPE, NFTA_HOOK_HOOKNUM,
    NFTA_HOOK_PRIORITY, NetlinkNetfilterSocket, NfGenMsg, NftFamily, NftName, TableCreate,
    TableGet,
};

const TEST: &str = "net5_6185_netdev_tables_and_ingress_chains_read_back";
/// 子役へ渡す、親の network namespace（子が隔離されたことの確認用）。
const PARENT_NS: &str = "FANDHE_NET_NETDEV_PARENT_NS";
const TIMEOUT: Duration = Duration::from_secs(5);
const PREFIX: &str = "fandhe_ep_";
const NETDEV: NftFamily = NftFamily::Netdev;

fn run(program: &str, args: &[&str]) -> String {
    let out = Command::new(program).args(args).output();
    let ok = out.as_ref().is_ok_and(|out| out.status.success());
    assert!(ok, "PRECONDITION FAILED: {program} {args:?}: {out:?}");
    String::from_utf8(out.unwrap().stdout).unwrap()
}

fn name(name: &str) -> NftName {
    NftName::new(name).unwrap()
}

/// 照合する値: hook・優先度・policy・口の名前。
fn shape(info: &ChainInfo) -> (Option<u32>, Option<i32>, Option<ChainPolicy>, Vec<&str>) {
    let devices = info.devices().iter().map(IfName::as_str).collect();
    (info.hook(), info.priority(), info.policy(), devices)
}

/// 口を書かない ingress の chain の作成。製品の型では作れないので、試験だけで組み立てる（v6.4 以降が受け付ける）。
fn ingress_without_device(table: &str, mut b: NlMsgBuilder) -> NlMsgBuilder {
    NfGenMsg::new(NETDEV.nfproto(), 0).put_into(&mut b).unwrap();
    b.put_attr(NFTA_CHAIN_TABLE, format!("{table}\0").as_bytes())
        .unwrap();
    b.put_attr(NFTA_CHAIN_NAME, b"ingress\0").unwrap();
    b.put_nested(NFTA_CHAIN_HOOK, |h| {
        h.put_attr(NFTA_HOOK_HOOKNUM, &NF_NETDEV_INGRESS.to_be_bytes())?;
        h.put_attr(NFTA_HOOK_PRIORITY, &(-500i32).to_be_bytes())
    })
    .unwrap();
    b.put_attr(NFTA_CHAIN_POLICY, &0u32.to_be_bytes()).unwrap();
    b.put_attr(NFTA_CHAIN_TYPE, b"filter\0").unwrap();
    b
}

fn child() {
    run(
        "ip",
        &[
            "link", "add", "fcvh0", "type", "veth", "peer", "name", "fcvp0",
        ],
    );
    let nft = NetlinkNetfilterSocket::open().unwrap();
    let ingress = ChainCreate::netdev_ingress(
        name("fandhe_ep_a"),
        name("ingress"),
        IfName::new("fcvh0").unwrap(),
        -500,
        ChainPolicy::Drop,
    )
    .unwrap();
    let owned = TableCreate::new(NETDEV, name("fandhe_ep_a"));
    let owned = owned.with_userdata(b"token").unwrap();
    nft.send_batch(TIMEOUT, |batch| {
        batch.push_with(|seq| owned.build(seq))?;
        batch.push_with(|seq| ingress.build(seq))?;
        // chain の無い表・口の無い chain・他者の表。
        for table in ["fandhe_ep_b", "fandhe_ep_c", "other"] {
            let table = TableCreate::new(NETDEV, name(table));
            batch.push_with(|seq| table.build(seq))?;
        }
        let (ty, flags) = (ingress.msg_type(), ingress.flags() | 0x5);
        batch.push_with(|seq| {
            let b = NlMsgBuilder::new(ty, flags, seq, 0);
            Ok(ingress_without_device("fandhe_ep_c", b))
        })?;
        Ok(())
    })
    .unwrap();
    run("nft", &["add", "chain", "netdev", "other", "foreign"]);
    for table in ["fandhe_ep_a", "other"] {
        let chain = if table == "other" {
            "foreign"
        } else {
            "ingress"
        };
        run(
            "nft",
            &["add", "rule", "netdev", table, chain, "counter", "drop"],
        );
    }

    let get = |table| {
        nft.chain_info(
            &ChainGet::new(NETDEV, name(table), name("ingress")),
            TIMEOUT,
        )
    };
    let with = |devices| (Some(0), Some(-500), Some(ChainPolicy::Drop), devices);
    assert_eq!(shape(&get("fandhe_ep_a").unwrap()), with(vec!["fcvh0"]));
    assert_eq!(shape(&get("fandhe_ep_c").unwrap()), with(vec![]));
    assert_eq!(
        get("fandhe_ep_b").unwrap_err().code(),
        NetErrorCode::NotFound
    );
    let table = TableGet::new(NETDEV, name("fandhe_ep_a"));
    let table = nft.table_info(&table, TIMEOUT).unwrap();
    assert_eq!(table.userdata(), Some(&b"token"[..]));
    // 自分の復号だけに頼らず、`nft` からも同じ形に見えることを確かめる。
    let text = run("nft", &["list", "table", "netdev", "fandhe_ep_a"]);
    for part in [
        "type filter hook ingress",
        "\"fcvh0\"",
        "priority -500; policy drop;",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }

    let tables = || {
        let names = nft.dump_table_names(NETDEV, PREFIX, 64, TIMEOUT).unwrap();
        let mut names: Vec<String> = names.iter().map(|n| n.as_str().to_owned()).collect();
        names.sort();
        names
    };
    let all = ["fandhe_ep_a", "fandhe_ep_b", "fandhe_ep_c"];
    assert_eq!(tables(), all);
    let chains = nft.dump_chains(NETDEV, PREFIX, 64, TIMEOUT).unwrap();
    let mut got: Vec<_> = chains
        .iter()
        .map(|c| (c.table().as_str(), c.name().as_str(), shape(c.info())))
        .collect();
    got.sort_by_key(|(table, ..)| *table);
    let want = [
        ("fandhe_ep_a", "ingress", with(vec!["fcvh0"])),
        ("fandhe_ep_c", "ingress", with(vec![])),
    ];
    assert_eq!(got, want);
    let rules = nft.dump_family_rules(NETDEV, PREFIX, 64, TIMEOUT).unwrap();
    let got: Vec<_> = rules
        .iter()
        .map(|(t, r)| (t.as_str(), r.chain().as_str()))
        .collect();
    assert_eq!(got, [("fandhe_ep_a", "ingress")]);
    // 上限は、接頭辞で絞る前の 3 件（他者の表の 1 件を含む）に掛かる。
    let over = nft.dump_chains(NETDEV, PREFIX, 2, TIMEOUT).unwrap_err();
    assert_eq!(over.code(), NetErrorCode::ResourceExhausted);

    // 口が消えると、v6.13 以前は chain も消え、v6.14 以降は chain が残る。どちらでも読み戻せて、表は残る。
    run("ip", &["link", "del", "fcvh0"]);
    let left = match get("fandhe_ep_a") {
        Ok(info) => {
            assert_eq!((info.hook(), info.priority()), (Some(0), Some(-500)));
            2
        }
        Err(e) => {
            assert_eq!(e.code(), NetErrorCode::NotFound, "{e}");
            1
        }
    };
    let chains = nft.dump_chains(NETDEV, PREFIX, 64, TIMEOUT).unwrap();
    assert_eq!(chains.len(), left);
    assert_eq!(tables(), all);
}

/// NET-5・NET-11・SEC-1・#6185: 作った表と chain が、単独の照会と family 単位の列挙の両方で、そのまま読み戻せる。
#[test]
#[ignore = "needs an unprivileged user namespace, ip and nft; NET-5・NET-11・#6185. See AGENTS.md real-machine tests"]
fn net5_6185_netdev_tables_and_ingress_chains_read_back() {
    let own_ns = fs::read_link("/proc/self/ns/net").unwrap();
    if let Some(parent) = std::env::var_os(PARENT_NS) {
        assert_ne!(own_ns.as_os_str(), parent, "run via the parent role");
        child();
        println!("{TEST}: child ok");
        return;
    }
    // 期限を過ぎたら、`timeout` が自分と子孫のプロセスグループを SIGKILL で止め、試験は失敗する（REPAIR-5）。
    let out = Command::new("timeout")
        .args(["-s", "KILL", "60", "unshare", "-rn", "--"])
        .arg(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "--no-capture", TEST])
        .env(PARENT_NS, own_ns)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "child failed: {out:?}");
    assert!(stdout.contains(&format!("{TEST}: child ok")), "{stdout}");
}

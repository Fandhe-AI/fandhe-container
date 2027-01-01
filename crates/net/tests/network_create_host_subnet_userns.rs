//! `NetworkStore::create_bridge` が、ホストのアドレスを含む /24 を避けて定義を保存することの結合試験（NET-1・NET-6・#6174）。
//!
//! 公開の入口だけを使い、隔離した netns に `ip` で付けた実物のアドレスを、カーネルから読ませる。非特権 user namespace と
//! `ip` が要るため `#[ignore]` で分ける。実行方法は `docs/verification/real-machine-tests.md`。Linux のみ。

#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::Path;
use std::process::Command;

use fandhe_container_net::network::NetworkName;
use fandhe_container_net::network_store::{InstallMode, NetworkStore};

const TEST: &str = "net1_6174_create_bridge_avoids_subnets_of_real_host_addresses";
/// 子役へ、親の network namespace（子が隔離されたことの確認用）と置き場を渡す。
const PARENT_NS: &str = "FANDHE_NET_CREATE_HOST_SUBNET_PARENT_NS";
const BASE: &str = "FANDHE_NET_CREATE_HOST_SUBNET_BASE";

fn ip(args: &[&str]) {
    let out = Command::new("ip").args(args).output();
    let ok = out.as_ref().is_ok_and(|out| out.status.success());
    assert!(ok, "PRECONDITION FAILED: ip {args:?}: {out:?}");
}

/// 新しい network namespace の中の役。アドレスを付けてから作り、開き直したストアの subnet を照合する。
fn child(base: &Path) {
    // pool（10.89.0.0/16）の 1 つめと 3 つめの /24。片方は止まった link に付け、link の状態に依らないことも見る。
    ip(&["link", "set", "lo", "up"]);
    ip(&["addr", "add", "10.89.0.17/32", "dev", "lo"]);
    ip(&[
        "link", "add", "fc6174a", "type", "veth", "peer", "name", "fc6174b",
    ]);
    ip(&["addr", "add", "10.89.2.1/24", "dev", "fc6174a"]);

    let names = ["a", "b"].map(|name| NetworkName::new(name).unwrap());
    let store = NetworkStore::open(base).unwrap();
    for name in &names {
        store.create_bridge(name).unwrap();
    }
    let reopened = NetworkStore::open(base).unwrap();
    let saved = names.map(|name| match reopened.get(&name).unwrap().install() {
        InstallMode::Bridge { subnet } => format!("{}/{}", subnet.addr(), subnet.prefix_len()),
        InstallMode::Pasta => panic!("expected a bridge definition"),
    });
    assert_eq!(saved, ["10.89.1.0/24", "10.89.3.0/24"]);
}

/// NET-1・NET-6・#6174: ホストのアドレスを含む /24 を飛ばし、次に空いている /24 を保存する。
#[test]
#[ignore = "needs an unprivileged user namespace and ip; NET-1・NET-6・#6174. See AGENTS.md real-machine tests"]
fn net1_6174_create_bridge_avoids_subnets_of_real_host_addresses() {
    let own_ns = fs::read_link("/proc/self/ns/net").unwrap();
    if let (Some(parent), Some(base)) = (std::env::var_os(PARENT_NS), std::env::var_os(BASE)) {
        assert_ne!(own_ns.as_os_str(), parent, "run via the parent role");
        child(Path::new(&base));
        println!("{TEST}: child ok");
        return;
    }
    let base = std::env::temp_dir().join(format!("fc-{TEST}-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
    // 期限を過ぎたら、`timeout` が自分と子孫のプロセスグループを SIGKILL で止め、試験は失敗する（REPAIR-5）。
    let out = Command::new("timeout")
        .args(["-s", "KILL", "60", "unshare", "-rn", "--"])
        .arg(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "--no-capture", TEST])
        .env(PARENT_NS, own_ns)
        .env(BASE, &base)
        .output()
        .unwrap();
    fs::remove_dir_all(&base).unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "child failed: {out:?}");
    assert!(stdout.contains(&format!("{TEST}: child ok")), "{stdout}");
}

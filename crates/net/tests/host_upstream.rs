//! ホストの `resolv.conf` から DNS の転送先を読む・読み直す公開 API の結合試験（NET-5・NET-12・SEC-1・REPAIR-5・#6190）。
//!
//! 一時ファイルだけを使い権限が要らないので、3 OS の既定の集合で実行する。決まりの正本は
//! `docs/design/network-wiring.md` の D18。

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fandhe_container_net::dns_helper::host_upstream::{
    HostResolver, HostUpstream, REREAD_INTERVAL, read_host_upstreams_from,
};

#[cfg(target_os = "linux")]
#[path = "../../core/tests/support/reap.rs"]
mod reap;

const GW: Ipv4Addr = Ipv4Addr::new(10, 215, 0, 1);

/// 試験ごとの一時ディレクトリ（drop で消す）。
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let name = format!("fc-host-upstream-{tag}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).expect("mkdir");
        Self(dir)
    }

    fn conf(&self) -> PathBuf {
        self.0.join("resolv.conf")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn strings(servers: Vec<HostUpstream>) -> Vec<String> {
    let addr = |s: &HostUpstream| s.socket_addr().to_string();
    servers.iter().map(addr).collect()
}

fn read(path: &Path) -> Option<Vec<String>> {
    read_host_upstreams_from(path, GW).map(strings)
}

/// NET-5・NET-12: loopback と IPv4 の link-local も使い、ヘルパー自身・scope つきなどは飛ばして、上から 3 件を返す。
#[test]
fn net12_6190_reads_usable_servers_in_order() {
    let dir = Dir::new("order");
    let text = "search corp.example\nnameserver 10.215.0.1\nnameserver 127.0.0.53\n\
        nameserver fe80::1%eth0\nnameserver 0.0.0.0\nnameserver 169.254.169.253\n\
        nameserver 2001:db8::53\nnameserver 192.0.2.4\n";
    std::fs::write(dir.conf(), text).unwrap();
    let want = ["127.0.0.53:53", "169.254.169.253:53", "[2001:db8::53]:53"];
    assert_eq!(read(&dir.conf()).unwrap(), want);
}

/// NET-5・REPAIR-5: 読めないもの（無い・ディレクトリ・64 KiB 超）は `None`、読めて使えるものが無ければ空。
#[test]
fn net5_6190_unreadable_differs_from_no_servers() {
    let dir = Dir::new("none");
    let conf = dir.conf();
    assert_eq!(read(&conf), None, "missing");
    assert_eq!(read(&dir.0), None, "directory");
    for text in ["", "search corp.example\n", "nameserver 10.215.0.1\n"] {
        std::fs::write(&conf, text).unwrap();
        assert_eq!(read(&conf), Some(vec![]), "{text:?}");
    }
    let mut big = b"nameserver 192.0.2.1\n".to_vec();
    big.resize(65_536, b'#');
    std::fs::write(&conf, &big).unwrap();
    assert_eq!(read(&conf).unwrap(), ["192.0.2.1:53"], "at the limit");
    big.push(b'#');
    std::fs::write(&conf, &big).unwrap();
    assert_eq!(read(&conf), None, "over the limit");
}

/// NET-5: symlink はたどる（systemd-resolved の `/etc/resolv.conf` の形）。
#[cfg(unix)]
#[test]
fn net5_6190_follows_symlink() {
    let dir = Dir::new("symlink");
    std::fs::write(dir.0.join("stub"), "nameserver 127.0.0.53\n").unwrap();
    std::os::unix::fs::symlink("stub", dir.conf()).unwrap();
    assert_eq!(read(&dir.conf()).unwrap(), ["127.0.0.53:53"]);
}

/// NET-5・REPAIR-5: 書き手のいない FIFO でも止まらず、読めない扱いにする。
#[cfg(target_os = "linux")]
#[test]
fn net5_6190_fifo_does_not_block() {
    let dir = Dir::new("fifo");
    let conf = dir.conf();
    let mut mkfifo = std::process::Command::new("mkfifo");
    let made = reap::run_within(mkfifo.arg(&conf), reap::reap_within());
    assert!(made.expect("mkfifo").success());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(read(&conf)));
    assert_eq!(rx.recv_timeout(reap::reap_within()), Ok(None));
}

/// NET-5・NET-12: 前の読み込みから 5 秒で読み直す。読めない間は前の内容を保ち、読めて 0 件なら捨てる。
#[test]
fn net5_6190_resolver_rereads_after_five_seconds() {
    let dir = Dir::new("reread");
    let conf = dir.conf();
    std::fs::write(&conf, "nameserver 192.0.2.1\n").unwrap();
    let start = Instant::now();
    let r = HostResolver::from_path(conf.clone(), GW);
    // 作ったときの読み込みは `start` 以後・`t0` 以前なので、`t0` から 5 秒なら必ず読み直す。
    let t0 = Instant::now();
    let at = |t: Instant, ms: u64| strings(r.servers(t + Duration::from_millis(ms)));
    assert_eq!(REREAD_INTERVAL, Duration::from_secs(5));

    std::fs::write(&conf, "nameserver 192.0.2.2\n").unwrap();
    assert_eq!(at(start, 4_999), ["192.0.2.1:53"]);
    assert_eq!(at(t0, 5_000), ["192.0.2.2:53"]);
    // ここからは前の読み込みの時刻が `t0` からちょうど決まる。
    std::fs::remove_file(&conf).unwrap();
    assert_eq!(at(t0, 10_000), ["192.0.2.2:53"], "unreadable");
    // 読めなかった回も 1 回に数える。
    std::fs::write(&conf, "search corp.example\n").unwrap();
    assert_eq!(at(t0, 14_999), ["192.0.2.2:53"]);
    assert_eq!(at(t0, 15_000), [""; 0], "no servers");
    // 0 件が「前の内容」になるので、続けて読めなくても古い転送先に戻らない。
    std::fs::remove_file(&conf).unwrap();
    assert_eq!(at(t0, 20_000), [""; 0], "unreadable after no servers");
}

/// NET-5: 作るときに読めなくても失敗にせず、後で読めるようになれば使う。
#[test]
fn net5_6190_resolver_recovers_when_first_read_failed() {
    let dir = Dir::new("recover");
    let r = HostResolver::from_path(dir.conf(), GW);
    let t0 = Instant::now();
    assert_eq!(strings(r.servers(t0)), [""; 0]);
    std::fs::write(dir.conf(), "nameserver 127.0.0.53\n").unwrap();
    let later = strings(r.servers(t0 + REREAD_INTERVAL));
    assert_eq!(later, ["127.0.0.53:53"]);
}

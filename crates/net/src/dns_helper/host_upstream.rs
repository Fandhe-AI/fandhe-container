//! ホストの `/etc/resolv.conf` から DNS ヘルパーの転送先を読む（NET-5・NET-12・SEC-1）。
//!
//! 決まりの正本は `docs/design/network-wiring.md` の D18「`--dns` が無いコンテナの上流」。
//! - [`HostUpstream`] はホストの設定から来た値だけの型で、loopback と IPv4 の link-local を許す。作れるのは本モジュールの
//!   解釈だけで、`--dns` の型（[`super::upstream::UpstreamServer`]）との変換は置かない（`--dns` の拒否を緩める道を作らない）
//! - `search`・`options` は読まない。systemd-resolved の stub のときも別のファイルへ読み替えない
//!
//! 未実装（REPAIR-3）: 5 秒ごとの読み直し（#6190 の続き）と、製品の待受での転送（#6191）。今は使う所が無い。

use std::fs::OpenOptions;
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;

use super::DNS_PORT;
use crate::add_host_dns::parse_ip_addr;

/// 読むファイル（固定。symlink はたどる）。
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// 読むファイルの大きさの上限。超えるものは読めない扱いにする。
const MAX_RESOLV_CONF_BYTES: usize = 64 * 1024;
/// 使う `nameserver` の上限（glibc の MAXNS と同じ）。
pub const MAX_HOST_UPSTREAMS: usize = 3;

/// ホストの設定から来た上流 DNS サーバー（ポートは 53 固定）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostUpstream(SocketAddr);

impl HostUpstream {
    /// 使えるアドレスなら作る。`gateway` はヘルパー自身のアドレスで、自分への転送（輪）になるので飛ばす。
    fn new(ip: IpAddr, gateway: Ipv4Addr) -> Option<Self> {
        let ip = ip.to_canonical();
        let skip = match ip {
            IpAddr::V4(v4) => v4 == gateway || v4.is_broadcast(),
            // scope を持てないので、どの口から送るかを決められない。
            IpAddr::V6(v6) => v6.is_unicast_link_local(),
        };
        (!skip && !ip.is_unspecified() && !ip.is_multicast())
            .then(|| Self(SocketAddr::new(ip, DNS_PORT)))
    }

    /// 送信先ソケットアドレス。
    pub fn socket_addr(&self) -> SocketAddr {
        self.0
    }
}

/// `nameserver` 行から使える上流を上から [`MAX_HOST_UPSTREAMS`] 件まで取り出す。
///
/// glibc と同じく、行頭の `nameserver` の後に空白が要り、値の後ろは無視する。読めない値（`%eth0` つきなど）は飛ばす。
fn parse(conf: &[u8], gateway: Ipv4Addr) -> Vec<HostUpstream> {
    String::from_utf8_lossy(conf)
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("nameserver")?;
            if !rest.starts_with([' ', '\t']) {
                return None;
            }
            let ip = parse_ip_addr(rest.split_ascii_whitespace().next()?).ok()?;
            HostUpstream::new(ip, gateway)
        })
        .take(MAX_HOST_UPSTREAMS)
        .collect()
}

/// 通常ファイルで上限以下のときだけ中身を返す。Linux（ヘルパーの動く OS）では、FIFO でも open で止まらない（REPAIR-5）。
fn read_conf(path: &Path) -> Option<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(crate::sys::O_NONBLOCK);
    }
    let file = opts.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    file.take(MAX_RESOLV_CONF_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .ok()?;
    (buf.len() <= MAX_RESOLV_CONF_BYTES).then_some(buf)
}

/// ホストの `/etc/resolv.conf` を読み、使える上流を設定の順に返す。
///
/// - 戻り値: 読めなければ `None`。読めて使えるものが無ければ空（前の内容を捨てるべきことを、読めないときと区別する）
pub fn read_host_upstreams(gateway: Ipv4Addr) -> Option<Vec<HostUpstream>> {
    read_conf(Path::new(RESOLV_CONF)).map(|conf| parse(&conf, gateway))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_helper::upstream::UpstreamServer;

    const GW: Ipv4Addr = Ipv4Addr::new(10, 215, 0, 1);

    fn strings(servers: &[HostUpstream]) -> Vec<String> {
        servers
            .iter()
            .map(|s| s.socket_addr().to_string())
            .collect()
    }

    fn parsed(conf: &str) -> Vec<String> {
        strings(&parse(conf.as_bytes(), GW))
    }

    /// NET-5・NET-12・SEC-1: D18 の `nameserver` の種別の表の全行。
    #[test]
    fn net5_6190_nameserver_kinds() {
        for (value, want) in [
            ("127.0.0.53", Some("127.0.0.53:53")),
            ("127.0.0.1", Some("127.0.0.1:53")),
            ("::1", Some("[::1]:53")),
            ("::ffff:127.0.0.53", Some("127.0.0.53:53")),
            ("169.254.169.253", Some("169.254.169.253:53")),
            ("192.0.2.53", Some("192.0.2.53:53")),
            ("2001:db8::53", Some("[2001:db8::53]:53")),
            ("fe80::1%eth0", None),
            ("fe80::1", None),
            ("10.215.0.1", None),
            ("::ffff:10.215.0.1", None),
            ("0.0.0.0", None),
            ("::", None),
            ("224.0.0.251", None),
            ("ff02::fb", None),
            ("255.255.255.255", None),
        ] {
            let want: Vec<String> = want.iter().map(ToString::to_string).collect();
            assert_eq!(parsed(&format!("nameserver {value}\n")), want, "{value}");
        }
    }

    /// NET-12・SEC-1: ホストの設定なら使う loopback・link-local も、`--dns` では今までどおり断る。
    #[test]
    fn net12_6190_dns_option_still_rejects_host_only_kinds() {
        for value in ["127.0.0.53", "::1", "169.254.169.253"] {
            assert_eq!(parsed(&format!("nameserver {value}\n")).len(), 1, "{value}");
            let e = UpstreamServer::new(value.parse().unwrap()).expect_err(value);
            assert_eq!(e.code().as_str(), "INVALID_ARGUMENT", "{value}");
        }
    }

    /// NET-5: 行の読み方は glibc に合わせる。`search`・`options`・コメント・壊れた行は無視する。
    #[test]
    fn net5_6190_line_syntax() {
        let conf =
            b"# nameserver 192.0.2.1\n; nameserver 192.0.2.2\n\xff\xfe\nsearch corp.example\n\
            options ndots:5\nnameserver\nnameserver192.0.2.3\n nameserver 192.0.2.4\nnameserver x\n\
            nameserver \t192.0.2.5 trailing\r\nnameserver\t192.0.2.6";
        assert_eq!(strings(&parse(conf, GW)), ["192.0.2.5:53", "192.0.2.6:53"]);
    }

    /// NET-5: 3 件を超えたら、飛ばすものを除いて上から 3 件。
    #[test]
    fn net5_6190_takes_first_three_usable() {
        let conf = "nameserver 10.215.0.1\nnameserver 192.0.2.1\nnameserver fe80::1%eth0\n\
            nameserver 192.0.2.2\nnameserver 192.0.2.3\nnameserver 192.0.2.4\n";
        assert_eq!(
            parsed(conf),
            ["192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53"]
        );
    }

    /// NET-5・REPAIR-5: 通常ファイルで 64 KiB 以下のものだけを読み、symlink はたどる。FIFO では止まらない。
    #[test]
    fn net5_6190_reads_only_bounded_regular_files() {
        let dir = std::env::temp_dir().join(format!("fc-host-resolv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("resolv.conf");
        assert_eq!(read_conf(&conf), None, "missing");
        assert_eq!(read_conf(&dir), None, "directory");
        std::fs::write(&conf, vec![b'#'; 65_536]).unwrap();
        assert_eq!(read_conf(&conf).map(|b| b.len()), Some(65_536));
        std::fs::write(&conf, vec![b'#'; 65_537]).unwrap();
        assert_eq!(read_conf(&conf), None, "too large");
        #[cfg(unix)]
        {
            std::fs::write(&conf, "nameserver ::1\n").unwrap();
            let link = dir.join("link");
            std::os::unix::fs::symlink(&conf, &link).unwrap();
            assert_eq!(read_conf(&link).unwrap(), b"nameserver ::1\n");
        }
        #[cfg(target_os = "linux")]
        {
            let fifo = dir.join("fifo");
            let made = std::process::Command::new("mkfifo").arg(&fifo).status();
            assert!(made.unwrap().success());
            assert_eq!(read_conf(&fifo), None, "fifo");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

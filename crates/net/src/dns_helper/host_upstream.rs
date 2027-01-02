//! ホストの `/etc/resolv.conf` から DNS ヘルパーの転送先を読む（NET-5・NET-12・SEC-1）。
//!
//! 決まりの正本は `docs/design/network-wiring.md` の D18「`--dns` が無いコンテナの上流」。
//! - [`HostUpstream`] はホストの設定から来た値だけの型で、loopback と IPv4 の link-local を許す。作れるのは本モジュールの
//!   解釈だけで、`--dns` の型（[`super::upstream::UpstreamServer`]）との変換は置かない（`--dns` の拒否を緩める道を作らない）
//! - [`HostResolver`] は作るときと、転送の直前に前の読み込みから [`REREAD_INTERVAL`] 以上たっていたときに読む。
//!   呼ぶのは転送のワーカーだけで、`serve` の受信ループ（登録済みの名前の応答）は読み込みを待たない
//! - `search`・`options` は読まない。systemd-resolved の stub のときも別のファイルへ読み替えない
//!
//! 製品の待受は、まだ転送を有効にしていない（REPAIR-3。[`super::upstream`] の「未実装」を参照）。

use std::fs::OpenOptions;
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::DNS_PORT;
use crate::add_host_dns::parse_ip_addr;

/// 読むファイル（固定。symlink はたどる）。
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// 読むファイルの大きさの上限。超えるものは読めない扱いにする。
const MAX_RESOLV_CONF_BYTES: usize = 64 * 1024;
/// 使う `nameserver` の上限（glibc の MAXNS と同じ）。
pub const MAX_HOST_UPSTREAMS: usize = 3;
/// 前の読み込みからこの時間がたっていれば、次の転送の直前に読み直す。
pub const REREAD_INTERVAL: Duration = Duration::from_secs(5);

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
    read_host_upstreams_from(Path::new(RESOLV_CONF), gateway)
}

/// `path` を読む版（戻り値は [`read_host_upstreams`] と同じ）。製品は場所を固定した [`read_host_upstreams`] だけを使う。
///
/// `--dns` の値はパスでなく IP で来て [`super::upstream::UpstreamServer`] が検証するので、この入口があっても
/// `--dns` の拒否は緩まない（SEC-1）。`path` に外から来た値を渡さない。
pub fn read_host_upstreams_from(path: &Path, gateway: Ipv4Addr) -> Option<Vec<HostUpstream>> {
    read_conf(path).map(|conf| parse(&conf, gateway))
}

/// 今の上流を読む関数。読めなければ `None`。
type ReadUpstreams = Box<dyn Fn() -> Option<Vec<HostUpstream>> + Send + Sync>;

struct State {
    /// 最後に読もうとした時刻（読めなかったときも進める）。
    read_at: Instant,
    /// 最後に読めた内容の上流。一度も読めていない・使えるものが 0 件なら空。
    servers: Vec<HostUpstream>,
}

/// ホストの DNS サーバーの今の一覧。読めない間は最後に読めた内容を使う。
pub struct HostResolver {
    read: ReadUpstreams,
    state: Mutex<State>,
}

impl std::fmt::Debug for HostResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostResolver").finish_non_exhaustive()
    }
}

impl HostResolver {
    /// ホストの `/etc/resolv.conf` を読んで作る。読めなくても失敗にせず、上流が無い状態で始める。
    pub fn new(gateway: Ipv4Addr) -> Self {
        Self::with_reader(move || read_host_upstreams(gateway), Instant::now())
    }

    /// 読む関数と、最初の読み込みの時刻を渡して作る（試験が差し替える）。
    pub(super) fn with_reader(
        read: impl Fn() -> Option<Vec<HostUpstream>> + Send + Sync + 'static,
        now: Instant,
    ) -> Self {
        let servers = read().unwrap_or_default();
        Self {
            read: Box::new(read),
            state: Mutex::new(State {
                read_at: now,
                servers,
            }),
        }
    }

    /// 任意のポートの模擬上流だけを持つ（試験専用）。読み直しは必ず失敗するので、ずっとこのまま。
    #[cfg(test)]
    pub(super) fn fixed_for_test(servers: &[SocketAddr]) -> Self {
        let r = Self::with_reader(|| None, Instant::now());
        r.state.lock().unwrap().servers = servers.iter().copied().map(HostUpstream).collect();
        r
    }

    /// `now` の時点の上流（ホストの設定の順）。空なら転送できない（呼び出し側が SERVFAIL を返す）。
    ///
    /// ファイルを読むことがあるので、`serve` の受信ループから呼ばない。
    pub fn servers(&self, now: Instant) -> Vec<HostUpstream> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if now.saturating_duration_since(state.read_at) >= REREAD_INTERVAL {
            state.read_at = now;
            if let Some(servers) = (self.read)() {
                state.servers = servers;
            }
        }
        state.servers.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_helper::upstream::UpstreamServer;
    use std::sync::Arc;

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

    /// NET-5: 読み直しは 5 秒以上たってから。読めなければ前の内容を保ち、読めて 0 件なら捨てる。
    #[test]
    fn net5_6190_reread_keeps_last_readable_content() {
        let file: Arc<Mutex<Option<&str>>> = Arc::new(Mutex::new(Some("nameserver 192.0.2.1\n")));
        let f = Arc::clone(&file);
        let t0 = Instant::now();
        let read = move || f.lock().unwrap().map(|s| parse(s.as_bytes(), GW));
        let r = HostResolver::with_reader(read, t0);
        let at = |ms: u64| strings(&r.servers(t0 + Duration::from_millis(ms)));

        *file.lock().unwrap() = Some("nameserver 192.0.2.2\n");
        assert_eq!(at(4_999), ["192.0.2.1:53"]);
        assert_eq!(at(5_000), ["192.0.2.2:53"]);
        // 間隔は前の読み込みから数える。
        *file.lock().unwrap() = None;
        assert_eq!(at(9_999), ["192.0.2.2:53"]);
        assert_eq!(at(10_000), ["192.0.2.2:53"]);
        // 読めなかった回も 1 回に数える。
        *file.lock().unwrap() = Some("search corp.example\n");
        assert_eq!(at(14_999), ["192.0.2.2:53"]);
        assert_eq!(at(15_000), [""; 0]);
        // 0 件は「前の内容」になるので、続けて読めなくても古い上流に戻らない。
        *file.lock().unwrap() = None;
        assert_eq!(at(20_000), [""; 0]);
    }

    /// NET-5: 起動のときに読めなくても、後で読めるようになれば使う。
    #[test]
    fn net5_6190_recovers_when_first_read_failed() {
        let file: Arc<Mutex<Option<&str>>> = Arc::new(Mutex::new(None));
        let f = Arc::clone(&file);
        let t0 = Instant::now();
        let read = move || f.lock().unwrap().map(|s| parse(s.as_bytes(), GW));
        let r = HostResolver::with_reader(read, t0);
        *file.lock().unwrap() = Some("nameserver 127.0.0.53\n");
        assert_eq!(strings(&r.servers(t0)), [""; 0]);
        assert_eq!(strings(&r.servers(t0 + REREAD_INTERVAL)), ["127.0.0.53:53"]);
    }
}

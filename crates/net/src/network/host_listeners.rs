//! ホストのアプリが待ち受けているポートかを、公開の前に確かめる（NET-3・SEC-1・REPAIR-5・#3191）。
//!
//! 公開の DNAT はホストのソケットより先に効く。アプリが待っているポートへ公開すると、そのアプリに外から届かなくなるので、
//! `/proc/net/{tcp,tcp6,udp,udp6}` を読み、公開先のアドレスか全アドレスで待つソケットがあれば断る。見るのは TCP の
//! 待ち受け中と UDP の未接続のもの。IPv4 に写した IPv6 のアドレス（`::ffff:a.b.c.d`）は IPv4 として比べる。
//! `bind` で試す形は、1024 未満のポートに権限が要り、試す間はアプリの待ち受けを邪魔するので採らない。
//!
//! 呼び出し元は `network::attach_with_source` と `network::publish_ports_with`。どちらも受け口の予約の前に 1 回だけ読む。
//! 投入のやり直し（`listener_dump`）の中では読み直さない。
//!
//! # 信頼境界・上限
//!
//! `/proc/net` は読むスレッドの network namespace を映す。ルールを入れるソケットと同じ namespace のときだけ読む。
//! 読めない・形の分からない行は公開を失敗にする（fail-closed）。`tcp6`・`udp6` が無いのは IPv6 が無効なホストなので、
//! 待ち受けが無いものとして扱う。1 行の長さ・行の数・期限に上限があり、行は溜めない。エラーにアドレスとポートは載せない。
//!
//! # 断りすぎるもの・防げないもの（利用者が承認した範囲。`docs/design/network-wiring.md` の D11）
//!
//! - IPv6 だけで待つアプリ（`IPV6_V6ONLY`）は、全アドレスで待つものと見分けられないので断る
//! - 未接続の UDP は、応答を待つだけの一時的な送信元ポートでも断る
//! - 1 つのインターフェースに縛って全アドレスで待つソケット（`SO_BINDTODEVICE`）も断る。一覧に縛り先が出ない
//! - 照合の後に待ち受けを始めたアプリは防げない。読む間にほかのソケットが増減すると、1 件を読み落とすこともある
//! - 待ち受けを持たない公開（docker-proxy を切った docker など）は見えない

#[cfg(any(target_os = "linux", test))]
use std::{
    io::{self, BufRead, BufReader, Read},
    net::{IpAddr, Ipv6Addr},
    time::Duration,
};

#[cfg(any(target_os = "linux", test))]
use super::publish::{PortProtocol, PortPublish};
use crate::error::{NetError, NetErrorCode};

/// 1 行の長さの上限（改行を含む。今のカーネルの最長は 200 バイト前後）。
#[cfg(any(target_os = "linux", test))]
const MAX_LINE: u64 = 512;
/// 1 回の照合で読む行の数の上限（4 つのファイルの合計）。確立済みの接続も 1 行に数える。
#[cfg(any(target_os = "linux", test))]
const MAX_ROWS: usize = 1 << 20;

/// 読むファイル（プロトコル・名前・IPv6 か）。同じプロトコルでは IPv4 を先に読む。
#[cfg(any(target_os = "linux", test))]
const TABLES: [(PortProtocol, &str, bool); 4] = [
    (PortProtocol::Tcp, "tcp", false),
    (PortProtocol::Tcp, "tcp6", true),
    (PortProtocol::Udp, "udp", false),
    (PortProtocol::Udp, "udp6", true),
];

/// `in_use`（照会の結果）なら `AlreadyExists`。
pub(crate) fn ensure_not_in_use(in_use: bool) -> Result<(), NetError> {
    if in_use {
        return Err(NetError::new(
            NetErrorCode::AlreadyExists,
            "port is already in use on the host",
        ));
    }
    Ok(())
}

/// `ports` のどれかを、ホスト（`nft` を開いた netns）のソケットが待ち受けているか。
///
/// 呼び出したスレッドが別の netns にいれば、別のホストの一覧を見てしまうので `FailedPrecondition`。
#[cfg(target_os = "linux")]
pub(crate) fn scan_in_use(
    nft: &crate::nftables_batch::NetlinkNetfilterSocket,
    ports: &[PortPublish],
    deadline: &crate::sys::Deadline,
) -> Result<bool, NetError> {
    let here = crate::network_store::NetnsIdentity::of_current_thread()?;
    if nft.host_generation()?.netns() != here {
        return Err(NetError::new(
            NetErrorCode::FailedPrecondition,
            "host sockets belong to another network namespace",
        ));
    }
    scan_with(
        ports,
        MAX_ROWS,
        || deadline.remaining(),
        |name| std::fs::File::open(format!("/proc/thread-self/net/{name}")),
    )
}

/// [`scan_in_use`] の本体。公開するプロトコルのファイルだけを `open` で開いて読む。
#[cfg(any(target_os = "linux", test))]
fn scan_with<R: Read>(
    ports: &[PortPublish],
    max_rows: usize,
    remaining: impl Fn() -> Duration,
    open: impl Fn(&str) -> io::Result<R>,
) -> Result<bool, NetError> {
    let mut rows = 0;
    for (protocol, name, v6) in TABLES {
        let wanted = || ports.iter().filter(move |p| p.protocol() == protocol);
        if wanted().next().is_none() {
            continue;
        }
        let mut table = match open(name) {
            Err(e) if v6 && e.kind() == io::ErrorKind::NotFound => continue,
            opened => BufReader::new(opened.map_err(|e| unreadable(&e))?),
        };
        let mut line = Vec::new();
        if !next_line(&mut table, &mut line)? || !is_header(&line) {
            return Err(unrecognized());
        }
        while next_line(&mut table, &mut line)? {
            rows += 1;
            if rows > max_rows {
                return Err(NetError::new(
                    NetErrorCode::ResourceExhausted,
                    "too many host sockets to check",
                ));
            }
            if remaining().is_zero() {
                return Err(NetError::new(
                    NetErrorCode::Timeout,
                    "timed out while checking host sockets",
                ));
            }
            let (addr, port, state) = parse_row(&line, v6).ok_or_else(unrecognized)?;
            // TCP は LISTEN（0x0A）だけ。UDP は接続済み（0x01）の相手からしか受けないものを除く。
            let waiting = match protocol {
                PortProtocol::Tcp => state == 0x0A,
                PortProtocol::Udp => state != 0x01,
            };
            let covers = |p: &PortPublish| {
                p.host_port() == port && (addr.is_unspecified() || addr == p.host_addr())
            };
            if waiting && wanted().any(covers) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// 改行までの 1 行を `line` へ読む。終わりなら偽。改行の無い行（途中切れ・長すぎ）は失敗。
#[cfg(any(target_os = "linux", test))]
fn next_line(table: &mut impl BufRead, line: &mut Vec<u8>) -> Result<bool, NetError> {
    line.clear();
    let read = table.take(MAX_LINE).read_until(b'\n', line);
    read.map_err(|e| unreadable(&e))?;
    match line.last() {
        None => Ok(false),
        Some(b'\n') => Ok(true),
        Some(_) => Err(unrecognized()),
    }
}

#[cfg(any(target_os = "linux", test))]
fn is_header(line: &[u8]) -> bool {
    std::str::from_utf8(line).is_ok_and(|l| {
        l.split_ascii_whitespace()
            .take(2)
            .eq(["sl", "local_address"])
    })
}

/// `<番号>: <アドレス>:<ポート> <相手> <状態> …` から、自分のアドレス・ポート・状態を取り出す。
#[cfg(any(target_os = "linux", test))]
fn parse_row(line: &[u8], v6: bool) -> Option<(IpAddr, u16, u32)> {
    let mut fields = std::str::from_utf8(line).ok()?.split_ascii_whitespace();
    fields.next()?.strip_suffix(':')?.parse::<u32>().ok()?;
    let (addr, port) = parse_endpoint(fields.next()?, v6)?;
    parse_endpoint(fields.next()?, v6)?;
    Some((addr, port, hex(fields.next()?.as_bytes(), 2)?))
}

/// アドレスは 32 ビットごとにホストのバイト順の 16 進、ポートは 4 桁の 16 進。
#[cfg(any(target_os = "linux", test))]
fn parse_endpoint(field: &str, v6: bool) -> Option<(IpAddr, u16)> {
    let (addr, port) = field.split_once(':')?;
    let port = u16::try_from(hex(port.as_bytes(), 4)?).ok()?;
    let mut octets = Vec::with_capacity(16);
    for word in addr.as_bytes().chunks(8) {
        octets.extend(hex(word, 8)?.to_ne_bytes());
    }
    let addr = if v6 {
        IpAddr::from(Ipv6Addr::from(<[u8; 16]>::try_from(octets).ok()?)).to_canonical()
    } else {
        IpAddr::from(<[u8; 4]>::try_from(octets).ok()?)
    };
    Some((addr, port))
}

/// ちょうど `len` 桁（8 桁まで）の 16 進。符号や空白は受け付けない。
#[cfg(any(target_os = "linux", test))]
fn hex(digits: &[u8], len: usize) -> Option<u32> {
    if digits.len() != len {
        return None;
    }
    digits
        .iter()
        .try_fold(0, |n, d| Some((n << 4) | char::from(*d).to_digit(16)?))
}

#[cfg(any(target_os = "linux", test))]
fn unrecognized() -> NetError {
    NetError::new(
        NetErrorCode::FailedPrecondition,
        "unrecognized host socket table",
    )
}

#[cfg(any(target_os = "linux", test))]
fn unreadable(e: &io::Error) -> NetError {
    NetError::new(
        NetErrorCode::FailedPrecondition,
        format!("cannot read the host socket table: {}", e.kind()),
    )
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    const HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when\n";
    const SECOND: Duration = Duration::from_secs(1);

    /// カーネルと同じ書き方（32 ビットごとにホストのバイト順）のアドレス。
    fn words(octets: &[u8]) -> String {
        let word = |w: &[u8]| format!("{:08X}", u32::from_ne_bytes(w.try_into().unwrap()));
        octets.chunks(4).map(word).collect()
    }

    fn row(addr: &str, port: u16, state: u8) -> String {
        let octets = match addr.parse().unwrap() {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        };
        let (addr, peer) = (words(&octets), words(&vec![0; octets.len()]));
        format!("   0: {addr}:{port:04X} {peer}:0000 {state:02X} 00000000:00000000 00:00000000\n")
    }

    /// `table` の中身が `text` のホスト。残りの 3 つは見出しだけ。
    fn scan(protocol: PortProtocol, table: &str, text: &str) -> Result<bool, NetError> {
        let host = Ipv4Addr::new(192, 0, 2, 10);
        let port = PortPublish::new(protocol, host, 8080, 80).unwrap();
        let text = format!("{HEADER}{text}").into_bytes();
        let open = |name: &str| {
            let text = if name == table {
                text.clone()
            } else {
                HEADER.into()
            };
            Ok(io::Cursor::new(text))
        };
        scan_with(&[port], MAX_ROWS, || SECOND, open)
    }

    /// NET-3・SEC-1・#3191: 公開先のアドレスか全アドレスで待つソケットだけを「使用中」と数える。
    #[test]
    fn net3_3191_only_listeners_on_the_published_address_count() {
        use PortProtocol::{Tcp, Udp};
        // (待つアドレス, TCP6・UDP6 か, 使用中か)
        for (addr, v6, used) in [
            ("192.0.2.10", false, true),
            ("0.0.0.0", false, true),
            ("192.0.2.11", false, false),
            ("10.2.0.192", false, false),
            ("127.0.0.1", false, false),
            ("::", true, true),
            ("::ffff:192.0.2.10", true, true),
            ("::ffff:0.0.0.0", true, true),
            ("::ffff:192.0.2.11", true, false),
            ("::192.0.2.10", true, false),
            ("2001:db8::1", true, false),
        ] {
            let (tcp, udp) = if v6 { ("tcp6", "udp6") } else { ("tcp", "udp") };
            assert_eq!(scan(Tcp, tcp, &row(addr, 8080, 0x0A)), Ok(used), "{addr}");
            assert_eq!(scan(Udp, udp, &row(addr, 8080, 0x07)), Ok(used), "{addr}");
            // 別のポート・別のプロトコル。
            assert_eq!(scan(Tcp, tcp, &row(addr, 8081, 0x0A)), Ok(false), "{addr}");
            assert_eq!(scan(Tcp, udp, &row(addr, 8080, 0x07)), Ok(false), "{addr}");
            // 確立済み・TIME_WAIT の TCP と、接続済みの UDP。後ろの行に待ち受けがあれば使用中。
            let busy = row(addr, 8080, 0x01) + &row(addr, 8080, 0x06);
            assert_eq!(scan(Tcp, tcp, &busy), Ok(false), "{addr}");
            assert_eq!(scan(Udp, udp, &row(addr, 8080, 0x01)), Ok(false), "{addr}");
            assert_eq!(scan(Tcp, tcp, &(busy + &row(addr, 8080, 0x0A))), Ok(used));
        }
    }

    /// NET-3・SEC-1・#3191: 形の分からない一覧は、待ち受けが無いと読まずに失敗にする。エラーに中身を載せない。
    #[test]
    fn net3_3191_unrecognized_tables_are_refused() {
        let good = row("192.0.2.11", 8080, 0x0A);
        assert_eq!(scan(PortProtocol::Tcp, "tcp", &good), Ok(false));
        let long = format!("{}{}\n", good.trim_end(), " ".repeat(512));
        for bad in [
            "\n",
            "garbage\n",
            good.trim_end(),
            &long,
            &good.replacen("0:", "0", 1),
            &good.replace(":1F90", ":+F90"),
            &good.replace(":1F90", ":01F90"),
            &good.replace(" 0A ", " 0G "),
            &good.replace(" 0A ", " "),
            &row("::1", 8080, 0x0A),
            "\u{ff}\n",
        ] {
            let e = scan(PortProtocol::Tcp, "tcp", bad).unwrap_err();
            let got = (e.code(), e.message());
            let want = "unrecognized host socket table";
            assert_eq!(got, (NetErrorCode::FailedPrecondition, want), "{bad:?}");
        }
        let v4_in_v6 = scan(PortProtocol::Tcp, "tcp6", &good).unwrap_err();
        assert_eq!(v4_in_v6.code(), NetErrorCode::FailedPrecondition);
    }

    /// NET-3・REPAIR-5・#3191: 無くてよいのは IPv6 の一覧だけ。行の数と期限を超えたら打ち切る。
    #[test]
    fn net3_3191_missing_files_and_limits() {
        let port = |protocol| {
            [PortPublish::new(protocol, Ipv4Addr::new(192, 0, 2, 10), 8080, 80).unwrap()]
        };
        let code = |r: Result<bool, NetError>| r.map_err(|e| e.code());
        for protocol in [PortProtocol::Tcp, PortProtocol::Udp] {
            let missing = |suffix: &'static str, kind: io::ErrorKind| {
                let open = move |name: &str| match name.ends_with('6') == (suffix == "6") {
                    true => Err(kind.into()),
                    false => Ok(HEADER.as_bytes()),
                };
                code(scan_with(&port(protocol), MAX_ROWS, || SECOND, open))
            };
            let refused = Err(NetErrorCode::FailedPrecondition);
            assert_eq!(missing("6", io::ErrorKind::NotFound), Ok(false));
            assert_eq!(missing("6", io::ErrorKind::PermissionDenied), refused);
            assert_eq!(missing("", io::ErrorKind::NotFound), refused);
            let empty = scan_with(&port(protocol), MAX_ROWS, || SECOND, |_| Ok(&b""[..]));
            assert_eq!(code(empty), refused);
        }
        // 一覧ごとに 1 行。上限は 2 つの一覧の合計に効く。
        let tcp = port(PortProtocol::Tcp);
        let open = |name: &str| {
            let addr = if name == "tcp6" { "::1" } else { "192.0.2.11" };
            Ok(io::Cursor::new(format!(
                "{HEADER}{}",
                row(addr, 8080, 0x0A)
            )))
        };
        assert_eq!(code(scan_with(&tcp, 2, || SECOND, open)), Ok(false));
        let many = scan_with(&tcp, 1, || SECOND, open);
        assert_eq!(code(many), Err(NetErrorCode::ResourceExhausted));
        let late = scan_with(&tcp, 2, || Duration::ZERO, open);
        assert_eq!(code(late), Err(NetErrorCode::Timeout));
    }
}

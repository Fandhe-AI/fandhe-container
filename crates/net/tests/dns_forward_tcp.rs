//! DNS ヘルパーが TCP の問い合わせを上流へ転送する結合試験（NET-5・NET-12・REPAIR-5・#6192）。
//!
//! 公開 API（[`DnsHelperServer`]・[`ForwardingHandler`]）で本物の待受を動かし、同じプロセスの模擬の上流へ転送する。
//! loopback だけを使い権限が要らないので、3 OS の既定の集合で実行する。製品の待受は転送しない（`SourceVerified` を
//! 作る製品の経路が無い）ので、証明と上流は feature `dns-helper-test-support` の入口で作る。

use std::io::{self, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use fandhe_container_net::dns_helper::host_upstream::HostResolver;
use fandhe_container_net::dns_helper::upstream::{
    DnsUpstreamMap, FORWARD_ATTEMPT_TIMEOUT, ForwardTarget, ForwardingHandler, SourceVerified,
};
use fandhe_container_net::dns_helper::{
    DnsHelperServer, DnsHelperStats, DnsListenAddr, DnsRegistry, HEADER_LEN, MAX_DATAGRAM_LEN,
};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// 1 回の待ちの期限。転送 1 件の期限（2.5 秒）より長い。
const WAIT: Duration = Duration::from_secs(10);
/// `external.example` の A の問い合わせ（ID 0x4242・RD=1）。
const QUERY: &[u8] = b"\x42\x42\x01\x00\0\x01\0\0\0\0\0\0\x08external\x07example\0\0\x01\0\x01";

/// `query` への応答（198.51.100.7 の A を `answers` 件。質問は 1 件で、後ろに何も付かない前提）。
fn reply_to(query: &[u8], answers: u16) -> Vec<u8> {
    let mut r = [&query[..2], &[0x81, 0x80, 0, 1]].concat();
    r.extend_from_slice(&answers.to_be_bytes());
    r.extend_from_slice(&[0; 4]);
    r.extend_from_slice(&query[HEADER_LEN..]);
    for _ in 0..answers {
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 198, 51, 100, 7]);
    }
    r
}

fn write_framed(mut s: &TcpStream, msg: &[u8]) -> io::Result<()> {
    let len = u16::try_from(msg.len()).unwrap().to_be_bytes();
    s.write_all(&[&len, msg].concat())
}

fn read_framed(mut s: &TcpStream) -> io::Result<Vec<u8>> {
    let mut len = [0; 2];
    s.read_exact(&mut len)?;
    let mut msg = vec![0; usize::from(u16::from_be_bytes(len))];
    s.read_exact(&mut msg)?;
    Ok(msg)
}

fn with_deadlines(s: TcpStream) -> TcpStream {
    s.set_read_timeout(Some(WAIT)).unwrap();
    s.set_write_timeout(Some(WAIT)).unwrap();
    s
}

/// UDP の 1 件を受ける。シグナルによる中断は待ち直す。
fn recv(sock: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let until = Instant::now() + WAIT;
    let mut buf = [0; 2048];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "no datagram within {WAIT:?}");
        sock.set_read_timeout(Some(left)).unwrap();
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => return (buf[..n].to_vec(), from),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => panic!("udp recv: {e}"),
        }
    }
}

/// TCP の模擬の上流。問い合わせを 1 件読んだら `name` を `seen` へ知らせ、`answer` に任せて接続を閉じる。
/// 接続を待つスレッドは試験のプロセスの終わりまで残る。
fn upstream(
    listener: TcpListener,
    (name, seen): (&'static str, &mpsc::Sender<&'static str>),
    answer: fn(&TcpStream, &[u8]) -> io::Result<()>,
) -> SocketAddr {
    let addr = listener.local_addr().unwrap();
    let seen = seen.clone();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let stream = with_deadlines(stream);
            if let Ok(query) = read_framed(&stream) {
                let _ = seen.send(name);
                let _ = answer(&stream, &query);
            }
        }
    });
    addr
}

fn local() -> TcpListener {
    TcpListener::bind((LOCAL, 0)).unwrap()
}

/// 相手が見切って閉じるまで黙る。
fn silent(mut s: &TcpStream, _query: &[u8]) -> io::Result<()> {
    s.read_to_end(&mut Vec::new()).map(drop)
}

/// 何も返さずに閉じる。
fn cut(_s: &TcpStream, _query: &[u8]) -> io::Result<()> {
    Ok(())
}

/// 512 バイトを超える応答になる件数。
const MANY: u16 = 300;

fn good(s: &TcpStream, query: &[u8]) -> io::Result<()> {
    write_framed(s, &reply_to(query, MANY))
}

/// `servers` へ順に転送するヘルパー。問い合わせるのは登録済みのメンバーの 127.0.0.1。
struct Helper {
    addr: SocketAddr,
    handler: Arc<ForwardingHandler>,
    stop: Arc<AtomicBool>,
    stats: mpsc::Receiver<DnsHelperStats>,
}

impl Helper {
    fn start(servers: &[SocketAddr]) -> Self {
        let registry = Arc::new(DnsRegistry::new());
        registry.replace_members([LOCAL].into());
        let map = Arc::new(DnsUpstreamMap::new());
        map.replace_all(&[(LOCAL, ForwardTarget::Host)]).unwrap();
        let host = HostResolver::fixed_for_test(servers);
        let proof = SourceVerified::for_test();
        let handler = Arc::new(ForwardingHandler::new(registry, map, host, proof));
        let mut server = DnsHelperServer::bind(DnsListenAddr::new(LOCAL, 0).unwrap()).unwrap();
        let addr = server.local_addr().into();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, stats) = mpsc::channel();
        let (h, flag) = (Arc::clone(&handler), Arc::clone(&stop));
        thread::spawn(move || {
            server.serve(&*h, &flag).unwrap();
            tx.send(server.stats().clone()).unwrap();
        });
        Self {
            addr,
            handler,
            stop,
            stats,
        }
    }

    fn connect(&self) -> TcpStream {
        with_deadlines(TcpStream::connect_timeout(&self.addr, WAIT).unwrap())
    }

    /// 1 接続で 1 件聞く。
    fn ask(&self) -> Vec<u8> {
        let c = self.connect();
        write_framed(&c, QUERY).unwrap();
        read_framed(&c).unwrap()
    }

    fn stop(self) -> DnsHelperStats {
        self.stop.store(true, Ordering::Relaxed);
        self.stats.recv_timeout(WAIT).unwrap()
    }
}

/// NET-5・NET-12: 512 バイトを超える応答は、UDP では TC=1 のまま届き、TCP で聞き直すと全部そのまま届く。
#[test]
fn net12_6192_large_reply_is_truncated_on_udp_and_whole_on_tcp() {
    // 同じ番号の UDP と TCP を持つ上流。UDP は質問だけを TC=1 で返す。
    let (udp, tcp) = (0..16)
        .find_map(|_| {
            let udp = UdpSocket::bind((LOCAL, 0)).unwrap();
            let tcp = TcpListener::bind(udp.local_addr().unwrap()).ok()?;
            Some((udp, tcp))
        })
        .unwrap();
    thread::spawn(move || {
        let (query, from) = recv(&udp);
        let mut r = reply_to(&query, 0);
        r[2] |= 0x02;
        udp.send_to(&r, from).unwrap();
    });
    let (seen, _rx) = mpsc::channel();
    let helper = Helper::start(&[upstream(tcp, ("good", &seen), good)]);

    let client = UdpSocket::bind((LOCAL, 0)).unwrap();
    client.send_to(QUERY, helper.addr).unwrap();
    let mut truncated = reply_to(QUERY, 0);
    truncated[2] |= 0x02;
    assert_eq!(recv(&client).0, truncated);

    let whole = reply_to(QUERY, MANY);
    assert!(whole.len() > MAX_DATAGRAM_LEN);
    // 1 接続で 2 件続けて（glibc の A と AAAA の聞き方）。
    let c = helper.connect();
    for _ in 0..2 {
        write_framed(&c, QUERY).unwrap();
        assert_eq!(read_framed(&c).unwrap(), whole);
    }
    assert_eq!(helper.handler.forward_failed(), 0);
    let stats = helper.stop();
    assert_eq!((stats.forwarded, stats.tcp_answered), (1, 2));
}

/// NET-12・REPAIR-5: 1 つめの上流が黙っても、答えずに切っても、次の上流の答えが届く。
#[test]
fn net12_6192_next_upstream_answers_when_the_first_is_silent_or_cuts() {
    let (seen, asked) = mpsc::channel();
    let good = upstream(local(), ("good", &seen), good);
    let silent = upstream(local(), ("silent", &seen), silent);
    let cut = upstream(local(), ("cut", &seen), cut);
    for (name, bad, at_least) in [
        ("silent", silent, FORWARD_ATTEMPT_TIMEOUT),
        ("cut", cut, Duration::ZERO),
    ] {
        let helper = Helper::start(&[bad, good]);
        let started = Instant::now();
        assert_eq!(helper.ask(), reply_to(QUERY, MANY), "{name}");
        assert!(started.elapsed() >= at_least, "{name}");
        for want in [name, "good"] {
            assert_eq!(asked.recv_timeout(WAIT), Ok(want));
        }
        assert_eq!(helper.handler.forward_failed(), 0, "{name}");
        assert_eq!(helper.stop().tcp_answered, 1, "{name}");
    }
}

/// NET-12・REPAIR-5: 上流が全部だめなら、TCP の問い合わせにも SERVFAIL を返し、`forward_failed` に数える。
#[test]
fn net12_6192_servfail_when_every_upstream_fails() {
    let (seen, asked) = mpsc::channel();
    let silent = upstream(local(), ("silent", &seen), silent);
    let cut = upstream(local(), ("cut", &seen), cut);
    let helper = Helper::start(&[silent, cut]);
    // QR=1・RD=1・RCODE=2 で、質問だけを写した応答。
    let mut servfail = QUERY.to_vec();
    servfail[2..4].copy_from_slice(&[0x81, 0x02]);
    assert_eq!(helper.ask(), servfail);
    for want in ["silent", "cut"] {
        assert_eq!(asked.recv_timeout(WAIT), Ok(want));
    }
    assert_eq!(helper.handler.forward_failed(), 1);
    assert_eq!(helper.stop().tcp_answered, 1);
}

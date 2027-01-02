//! DNS ヘルパーの TCP の受け口と、上流への TCP の 1 往復（NET-5・NET-12・SEC-1・REPAIR-5。`docs/design/network-wiring.md` D18「TCP の受け口」）。
//!
//! - 受け付け: UDP の受信ループとは別のスレッド。1 接続を 1 スレッドで処理する
//! - 送信元: accept の直後、接続の枠に数える前に確かめる（[`QueryHandler::tcp_source`]）。違えば何も読まずに閉じる
//! - 名前の扱いは UDP と同じ [`QueryHandler::respond_from`]。転送（`Defer`）は同じスレッドのまま上流へも TCP で聞く
//!   （[`QueryHandler::respond_deferred_tcp`]。NET-12）。製品の待受は転送しない
//! - 増幅の上限（UDP の `guarded_send`）は課さない。TCP は接続が成り立った時点で送信元を騙れないため

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use super::{
    DEFERRED_WORKER_STACK, DatagramVerdict, DnsHelperStats, HandlerOutcome, InflightSlot,
    MAX_DATAGRAM_LEN, QueryHandler, RECV_POLL_INTERVAL, ResponseBuf, TcpSource, classify_datagram,
};

/// 同時に受け持つ接続の上限（暫定値。spec に規定なし）。UDP の転送の枠とは別に数える。全コンテナで分けるので、
/// 1 つのコンテナが使い切ると、ほかのコンテナの TCP は閉じられる（UDP は影響を受けない）。
pub const MAX_TCP_CONNECTIONS: usize = 16;
/// 1 接続の全体の期限（途中で延ばさない）。glibc は A と AAAA を 1 接続で続けて聞くので、上流への転送
/// （1 件 `upstream::FORWARD_TOTAL_DEADLINE` = 2.5 秒）2 件と、読み書きの 1 秒を見込む。
pub const TCP_CONNECTION_DEADLINE: Duration = Duration::from_secs(6);
/// accept が失敗し続けても（fd の枯渇など）CPU を使い切らないための間。
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(10);

/// 受け口の統計。`DnsHelperServer::serve` の終わりに [`DnsHelperStats`] へ合算する。
#[derive(Debug, Default)]
pub(super) struct TcpCounters {
    answered: AtomicU64,
    rejected_source: AtomicU64,
    over_limit: AtomicU64,
    accept_errors: AtomicU64,
}

impl TcpCounters {
    pub(super) fn merge_into(&self, stats: &mut DnsHelperStats) {
        for (dst, src) in [
            (&mut stats.tcp_answered, &self.answered),
            (&mut stats.tcp_rejected_source, &self.rejected_source),
            (&mut stats.tcp_over_limit, &self.over_limit),
            (&mut stats.tcp_accept_errors, &self.accept_errors),
        ] {
            *dst = dst.saturating_add(src.load(Ordering::Relaxed));
        }
    }
}

fn count(slot: &AtomicU64) {
    slot.fetch_add(1, Ordering::Relaxed);
}

/// 接続が来るか [`RECV_POLL_INTERVAL`] が過ぎるまで待つ（`listener` は nonblocking）。
#[cfg(target_os = "linux")]
fn wait_connection(listener: &TcpListener) {
    use std::os::fd::AsFd as _;
    let deadline = crate::sys::Deadline::after(RECV_POLL_INTERVAL);
    if crate::sys::wait_readable(listener.as_fd(), &deadline).is_err() {
        thread::sleep(ACCEPT_RETRY_DELAY);
    }
}

/// ヘルパーの製品は Linux だけなので、ほかの OS（試験）は短い間隔で見に行く。
#[cfg(not(target_os = "linux"))]
fn wait_connection(_listener: &TcpListener) {
    thread::sleep(ACCEPT_RETRY_DELAY);
}

/// `stop` が立つまで接続を受ける。accept の失敗では止まらず、UDP の応答も止めない。
/// 戻るのは処理中の接続が全部終わってから（接続も `stop` を [`RECV_POLL_INTERVAL`] ごとに見る）。
pub(super) fn serve(
    listener: &TcpListener,
    handler: &(dyn QueryHandler + Sync),
    stop: &AtomicBool,
    counters: &TcpCounters,
) {
    let inflight = AtomicUsize::new(0);
    thread::scope(|scope| {
        while !stop.load(Ordering::Relaxed) {
            let (stream, peer) = match listener.accept() {
                Ok(v) => v,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    wait_connection(listener);
                    continue;
                }
                Err(_) => {
                    count(&counters.accept_errors);
                    thread::sleep(ACCEPT_RETRY_DELAY);
                    continue;
                }
            };
            if handler.tcp_source(peer) != TcpSource::Registered {
                count(&counters.rejected_source);
                continue;
            }
            let Some(slot) = InflightSlot::try_acquire(&inflight, MAX_TCP_CONNECTIONS) else {
                count(&counters.over_limit);
                continue;
            };
            let until = Instant::now() + TCP_CONNECTION_DEADLINE;
            let spawned = thread::Builder::new()
                .name("dns-helper-tcp".to_owned())
                .stack_size(DEFERRED_WORKER_STACK)
                .spawn_scoped(scope, move || {
                    let _slot = slot;
                    // 切断・期限切れは相手の都合なので、閉じるだけでよい。
                    let _ = handle(stream, peer, handler, stop, until, &counters.answered);
                });
            if spawned.is_err() {
                count(&counters.over_limit);
            }
        }
    });
}

/// 1 接続の問い合わせ（2 バイトの長さ + 本文。RFC 1035 4.2.2）に順に答える。
/// 受け取る長さは UDP と同じ 512 バイトまで。問い合わせとして読めないものには答えずに閉じる。
fn handle(
    stream: TcpStream,
    peer: SocketAddr,
    handler: &(dyn QueryHandler + Sync),
    stop: &AtomicBool,
    until: Instant,
    answered: &AtomicU64,
) -> io::Result<()> {
    // accept した socket が nonblocking を引き継ぐ OS がある。
    stream.set_nonblocking(false)?;
    let mut conn = Conn {
        stream,
        stop,
        until,
    };
    let mut buf = [0u8; MAX_DATAGRAM_LEN];
    let mut out = ResponseBuf::new();
    loop {
        let mut len = [0u8; 2];
        conn.read_exact(&mut len)?;
        let Some(query) = buf.get_mut(..usize::from(u16::from_be_bytes(len))) else {
            return Ok(());
        };
        conn.read_exact(query)?;
        let DatagramVerdict::Accept(header) = classify_datagram(query) else {
            return Ok(());
        };
        out.clear();
        let mut reply = Vec::new();
        let mut outcome = handler.respond_from(peer, &header, query, &mut out);
        if outcome == HandlerOutcome::Defer {
            outcome = handler.respond_deferred_tcp(peer, &header, query, until, stop, &mut reply);
        } else {
            reply.extend_from_slice(out.as_bytes());
        }
        match outcome {
            HandlerOutcome::Respond | HandlerOutcome::RespondForwarded(_) => {}
            HandlerOutcome::Defer | HandlerOutcome::NoResponse => return Ok(()),
        }
        conn.write_all(&framed(&reply)?)?;
        count(answered);
    }
}

/// 長さを前に付ける（1 回で書くため、本文とつなげて返す）。
fn framed(msg: &[u8]) -> io::Result<Vec<u8>> {
    let len = u16::try_from(msg.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    Ok([&len.to_be_bytes(), msg].concat())
}

/// 上流へ 1 往復する（NET-12）。接続・送信・受信の全部を 1 つの期限 `until` で切る（REPAIR-5）。
/// 停止要求の後は接続しない（上流が複数あっても、次の上流へ進まずに終わる）。
/// 返す応答は検証していない（長さは申告どおりで、65,535 バイトまで）。
pub(super) fn exchange(
    server: SocketAddr,
    query: &[u8],
    until: Instant,
    stop: &AtomicBool,
) -> io::Result<Vec<u8>> {
    if stop.load(Ordering::Relaxed) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let left = until.saturating_duration_since(Instant::now());
    let stream = TcpStream::connect_timeout(&server, left)?;
    let mut conn = Conn {
        stream,
        stop,
        until,
    };
    conn.write_all(&framed(query)?)?;
    let mut len = [0u8; 2];
    conn.read_exact(&mut len)?;
    let mut reply = vec![0; usize::from(u16::from_be_bytes(len))];
    conn.read_exact(&mut reply)?;
    Ok(reply)
}

/// 全体の期限と停止要求を、読み書きの 1 回ごとに確かめる接続（REPAIR-5）。
/// 1 回の待ちは [`RECV_POLL_INTERVAL`] までで、少しずつ送る・受け取らない相手でも `until` より延びない。
struct Conn<'a> {
    stream: TcpStream,
    stop: &'a AtomicBool,
    until: Instant,
}

impl Conn<'_> {
    fn bounded<T>(
        &mut self,
        set_timeout: fn(&TcpStream, Option<Duration>) -> io::Result<()>,
        mut op: impl FnMut(&mut TcpStream) -> io::Result<T>,
    ) -> io::Result<T> {
        loop {
            let left = self.until.saturating_duration_since(Instant::now());
            if left.is_zero() || self.stop.load(Ordering::Relaxed) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            set_timeout(&self.stream, Some(left.min(RECV_POLL_INTERVAL)))?;
            match op(&mut self.stream) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                r => return r,
            }
        }
    }
}

impl Read for Conn<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.bounded(TcpStream::set_read_timeout, |s| s.read(buf))
    }
}

impl Write for Conn<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bounded(TcpStream::set_write_timeout, |s| s.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::dns_helper::tests::{named_query, recv_uninterrupted};
    use crate::dns_helper::{
        DnsHelperServer, DnsListenAddr, DnsName, DnsRegistry, RegistryHandler,
    };
    use crate::error::NetErrorCode;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::sync::{Arc, mpsc};

    const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

    /// 待受を動かし、(アドレス, レジストリ, 止めて統計を受け取る関数) を返す。`web` = 10.0.0.2 を登録済み。
    fn start() -> (
        SocketAddr,
        Arc<DnsRegistry>,
        impl FnOnce() -> DnsHelperStats,
    ) {
        let registry = Arc::new(DnsRegistry::new());
        registry
            .register(&DnsName::new("web").unwrap(), Ipv4Addr::new(10, 0, 0, 2))
            .unwrap();
        let handler = RegistryHandler::new(Arc::clone(&registry));
        let mut server = DnsHelperServer::bind(DnsListenAddr::new(LOCAL, 0).unwrap()).unwrap();
        let addr = server.local_addr().into();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let flag = Arc::clone(&stop);
        thread::spawn(move || {
            server.serve(&handler, &flag).unwrap();
            tx.send(server.stats().clone()).unwrap();
        });
        (addr, registry, move || {
            stop.store(true, Ordering::Relaxed);
            // 1 接続の期限より短い。黙る接続が残っていても、停止要求で終わることを兼ねて確かめる。
            rx.recv_timeout(TCP_CONNECTION_DEADLINE / 2).unwrap()
        })
    }

    fn connect(addr: SocketAddr) -> TcpStream {
        let c = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        c
    }

    pub(in crate::dns_helper) fn framed(msg: &[u8]) -> Vec<u8> {
        super::framed(msg).unwrap()
    }

    fn read_reply(mut c: &TcpStream) -> Vec<u8> {
        let mut len = [0; 2];
        c.read_exact(&mut len).unwrap();
        let mut body = vec![0; usize::from(u16::from_be_bytes(len))];
        c.read_exact(&mut body).unwrap();
        body
    }

    /// 相手が何も返さずに閉じたか（期限切れは `false`）。
    fn closed(mut c: &TcpStream) -> bool {
        match c.read(&mut [0; 1]) {
            Ok(n) => n == 0,
            Err(e) => !matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
        }
    }

    /// NET-5: 1 接続の続けての問い合わせに UDP と同じ答えを返し、読めない問い合わせには答えず閉じる。
    #[test]
    fn net5_6192_answers_like_udp_on_one_connection() {
        let (addr, registry, stop) = start();
        registry.replace_members([LOCAL].into());
        let mut c = connect(addr);
        let (known, unknown) = (
            named_query(1, 0x0100, "web", 1, 1),
            named_query(2, 0x0100, "example.com", 1, 1),
        );
        c.write_all(&[framed(&known), framed(&unknown)].concat())
            .unwrap();
        let reply = read_reply(&c);
        assert_eq!(reply[..4], [0, 1, 0x85, 0]);
        assert_eq!(reply[reply.len() - 4..], [10, 0, 0, 2]);
        assert_eq!(read_reply(&c)[..4], [0, 2, 0x81, 5]);
        // 512 バイトを超える長さの申告と、応答（QR=1）。
        for bad in [vec![2, 1], framed(&named_query(3, 0x8100, "web", 1, 1))] {
            let mut c = connect(addr);
            c.write_all(&bad).unwrap();
            assert!(closed(&c));
        }
        let stats = stop();
        assert_eq!((stats.tcp_answered, stats.answered), (2, 0));
    }

    /// SEC-1・REPAIR-5: 黙る接続が枠を使い切っても UDP は答え、未登録の送信元は枠の判定まで進まない。
    #[test]
    fn sec1_6192_silent_connections_and_unregistered_sources() {
        let (addr, registry, stop) = start();
        let query = named_query(1, 0x0100, "web", 1, 1);
        // 登録の前: 枠の数より多くつないでも、全部読まれずに閉じる。
        let strangers: Vec<_> = (0..=MAX_TCP_CONNECTIONS).map(|_| connect(addr)).collect();
        assert!(strangers.iter().all(closed));
        registry.replace_members([LOCAL].into());
        let silent: Vec<_> = (0..MAX_TCP_CONNECTIONS)
            .map(|_| {
                let mut c = connect(addr);
                c.write_all(&framed(&query)).unwrap();
                read_reply(&c);
                c
            })
            .collect();
        assert!(closed(&connect(addr)), "over the limit");
        // 満杯のまま登録を外すと、上限ではなく送信元で断られる = 枠より先に確かめている。
        registry.replace_members([].into());
        assert!(closed(&connect(addr)));
        // 黙る接続の期限より短く待つので、届けば待たされていない。
        let udp = UdpSocket::bind((LOCAL, 0)).unwrap();
        udp.set_read_timeout(Some(TCP_CONNECTION_DEADLINE / 2))
            .unwrap();
        udp.send_to(&query, addr).unwrap();
        recv_uninterrupted(&udp, &mut [0; 600]).unwrap();
        let stats = stop();
        drop(silent);
        assert_eq!(stats.tcp_over_limit, 1);
        assert_eq!(
            stats.tcp_rejected_source,
            MAX_TCP_CONNECTIONS as u64 + 1 + 1
        );
        assert_eq!(stats.tcp_answered, MAX_TCP_CONNECTIONS as u64);
    }

    /// REPAIR-5: 1 バイトずつ送る相手も、受け取らない相手も、接続の全体の期限で切れる。
    #[test]
    fn repair5_6192_slow_peers_end_at_the_deadline() {
        let listener = TcpListener::bind((LOCAL, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let limit = Duration::from_millis(300);
        let run = |send_all: bool| {
            let mut client = connect(addr);
            let (stream, peer) = listener.accept().unwrap();
            let (tx, rx) = mpsc::channel();
            let started = Instant::now();
            thread::spawn(move || {
                let (stop, until) = (AtomicBool::new(false), started + limit);
                let r = if send_all {
                    // 受け取らない相手へ、詰まって切られるまで書き続ける。1 回の大きさには頼らない
                    // （Windows は送信待ちが空なら、大きな書き込みも 1 回で引き受ける）。
                    let mut conn = Conn {
                        stream,
                        stop: &stop,
                        until,
                    };
                    let chunk = vec![0; 64 << 10];
                    loop {
                        if let Err(e) = conn.write_all(&chunk) {
                            break Err(e);
                        }
                    }
                } else {
                    let h = RegistryHandler::new(Arc::new(DnsRegistry::new()));
                    handle(stream, peer, &h, &stop, until, &AtomicU64::new(0))
                };
                tx.send((r.map_err(|e| e.kind()), started.elapsed()))
            });
            // 512 バイトの申告に 1 バイトずつ送る（全部送るには期限の 30 倍以上かかる）。
            let _ = client.write_all(&[2, 0]);
            let result = loop {
                match rx.recv_timeout(Duration::from_millis(20)) {
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        assert!(started.elapsed() < Duration::from_secs(8), "not cut");
                        let _ = client.write_all(&[0]);
                    }
                    r => break r.unwrap(),
                }
            };
            assert_eq!(result.0, Err(io::ErrorKind::TimedOut));
            assert!(result.1 >= limit);
        };
        run(false);
        run(true);
    }

    /// NET-12・REPAIR-5: 停止要求の後は、上流へ新しい接続を作らない。
    #[test]
    fn repair5_6192_no_upstream_connection_after_stop() {
        let listener = TcpListener::bind((LOCAL, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        let e = exchange(addr, b"query", until, &AtomicBool::new(true)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        // 接続は来た順に受けるので、後からつないだ方が最初に出てくれば、`exchange` はつないでいない。
        let marker = connect(addr);
        assert_eq!(listener.accept().unwrap().1, marker.local_addr().unwrap());
    }

    /// NET-5・SEC-1: 待受を作った時点で TCP も開いている（権限はこの直後に捨てる）。片方でも塞がっていれば作れない。
    #[test]
    fn net5_6192_bind_opens_both_or_fails() {
        let server = DnsHelperServer::bind(DnsListenAddr::new(LOCAL, 0).unwrap()).unwrap();
        connect(server.local_addr().into());
        drop(server);
        let taken = TcpListener::bind((LOCAL, 0)).unwrap();
        let port = taken.local_addr().unwrap().port();
        let e = DnsHelperServer::bind(DnsListenAddr::new(LOCAL, port).unwrap()).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::AlreadyExists);
    }
}

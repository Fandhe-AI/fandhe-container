//! 中継の約束 4 点の照合（MAC-4・CLI-1・TASK-191・#2273）。
//!
//! CLI は `/bin/sh -c <script>`。回収は `ChildTable::reap_own` を回すスレッドで行い、`waitpid(-1)` は使わない。
//! 子の表そのものは tests/child_table.rs。どの試験も [`join`] で計装行が結果と一致することを照合する。
#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fandhe_container_guest_init::child_table::ChildTable;
use fandhe_container_guest_init::frame::{
    self, ExitStatus, Frame, MAX_PAYLOAD, ReadError, RejectReason,
};
use fandhe_container_guest_init::relay::{Outcome, Relay};
use fandhe_container_guest_init::report::ReportLine;

type Served = JoinHandle<(Outcome, ReportLine)>;

/// 試験の待ちの上限（これを超えたら止まらなかったとみなす）。
const LIMIT: Duration = Duration::from_secs(20);

fn relay() -> Relay {
    Relay::new(PathBuf::from("/bin/sh"))
}

/// 中継を別スレッドで回し、ホスト側の端を返す。
fn start(r: Relay) -> (UnixStream, Served) {
    let (host, guest) = UnixStream::pair().unwrap();
    host.set_read_timeout(Some(LIMIT)).unwrap();
    (host, spawn_serve(r, guest))
}

/// 要求（`Args` と `StdinEof`）を書き終えてから中継を回し、ホスト側の端を返す。
///
/// 中継は `StdinEof` を待たずに終わってよい（起動前の拒否・標準入力を読まない CLI・期限）。[`start`] の後に
/// `StdinEof` を送ると、中継が先に閉じたときに書き込みが `BrokenPipe` で落ちるので、その形の試験はこちらを使う。
fn start_with_request(r: Relay, args: &Frame) -> (UnixStream, Served) {
    let (mut host, guest) = UnixStream::pair().unwrap();
    host.set_read_timeout(Some(LIMIT)).unwrap();
    send(&mut host, args);
    send(&mut host, &Frame::StdinEof);
    (host, spawn_serve(r, guest))
}

/// `serve` を別スレッドで回す。回収は `reap_own` を回すスレッドで行う。
fn spawn_serve(r: Relay, guest: UnixStream) -> Served {
    spawn_serve_at(r, guest, Instant::now())
}

/// 接続を受けた時刻を `accepted_at` として `serve` を回す（期限の時刻を試験が知るため）。
fn spawn_serve_at(r: Relay, guest: UnixStream, accepted_at: Instant) -> Served {
    thread::spawn(move || {
        let table = Arc::new(ChildTable::default());
        let end = Arc::new(AtomicBool::new(false));
        let reaper = {
            let (t, end) = (table.clone(), end.clone());
            thread::spawn(move || {
                while !end.load(Ordering::SeqCst) {
                    t.reap_own();
                    thread::sleep(Duration::from_millis(5));
                }
            })
        };
        let o = r.serve(guest, accepted_at, &table, |mut c| c.spawn());
        end.store(true, Ordering::SeqCst);
        reaper.join().unwrap();
        o
    })
}

fn args(deadline_ms: u32, script: &str) -> Frame {
    Frame::Args {
        deadline_ms,
        argv: vec![b"-c".to_vec(), script.as_bytes().to_vec()],
    }
}

fn send(h: &mut UnixStream, f: &Frame) {
    frame::write_frame(h, f).unwrap();
}

struct Got {
    out: Vec<u8>,
    err: Vec<u8>,
    last: Frame,
}

/// 最後のフレーム（`Exit`・`Reject`）まで読む。
fn collect(h: &mut UnixStream) -> Got {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    loop {
        match frame::read_frame(h) {
            Ok(Frame::Stdout(b)) => out.extend(b),
            Ok(Frame::Stderr(b)) => err.extend(b),
            Ok(last) => return Got { out, err, last },
            Err(e) => panic!("no final frame: {e:?}"),
        }
    }
}

/// 中継の終わりを待ち、計装行が結果・返答・止まらなかった数と一致することを照合する（REPAIR-4）。
fn join(h: Served) -> Outcome {
    let (o, line) = h.join().unwrap();
    let result = match o.result {
        Ok(_) => "result=ok".to_string(),
        Err(r) => format!("result=error reason={}", r.as_str()),
    };
    let want = format!(
        "fandhe-guest: init op=relay {result} replied={} stuck={} elapsed_us=",
        o.replied, o.stuck_threads
    );
    let us = line.as_str().strip_prefix(&want);
    assert!(
        us.is_some_and(|u| u.parse::<u64>().is_ok()),
        "{}",
        line.as_str()
    );
    o
}

// --- 約束 1: 期限は 1 つ ---

#[test]
fn mac4_2273_deadline_stops_running_cli() {
    let t0 = Instant::now();
    let (mut h, j) = start_with_request(relay(), &args(300, "sleep 30"));
    assert_eq!(collect(&mut h).last, Frame::Reject(RejectReason::Timeout));
    let o = join(j);
    assert_eq!(
        o,
        Outcome {
            result: Err(RejectReason::Timeout),
            replied: true,
            stuck_threads: 0
        }
    );
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
}

/// 出力し続ける CLI でも、期限ではフレームの境目を保って `Reject(Timeout)` を返し切る（書きかけで切らない）。
#[test]
fn mac4_2273_streaming_cli_deadline_replies_timeout() {
    let t0 = Instant::now();
    let (mut h, j) = start_with_request(relay(), &args(1000, "yes"));
    let g = collect(&mut h);
    assert_eq!(g.last, Frame::Reject(RejectReason::Timeout));
    assert!(g.out.starts_with(b"y\n"), "{}", g.out.len());
    assert!(g.out.iter().all(|&b| b == b'y' || b == b'\n'));
    assert_eq!(
        join(j),
        Outcome {
            result: Err(RejectReason::Timeout),
            replied: true,
            stuck_threads: 0
        }
    );
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
}

#[test]
fn mac4_2273_args_wait_is_bounded() {
    let r = Relay {
        args_wait: Duration::from_millis(200),
        ..relay()
    };
    let (mut h, j) = start(r);
    assert_eq!(collect(&mut h).last, Frame::Reject(RejectReason::Timeout));
    assert_eq!(join(j).result, Err(RejectReason::Timeout));
}

#[test]
fn mac4_2273_host_not_reading_is_timeout() {
    let r = Relay {
        write_stall: Duration::from_millis(200),
        ..relay()
    };
    let t0 = Instant::now();
    let (mut h, j) = start_with_request(r, &args(60_000, "head -c 10000000 /dev/zero"));
    // ホストは読まない。止めた後に読むと、出力のフレームの後に最後のフレームは無い。
    let o = join(j);
    assert_eq!(
        o,
        Outcome {
            result: Err(RejectReason::Timeout),
            replied: false,
            stuck_threads: 0
        }
    );
    assert!(t0.elapsed() < Duration::from_secs(10), "{:?}", t0.elapsed());
    let mut frames = 0;
    let end = loop {
        match frame::read_frame(&mut h) {
            Ok(Frame::Stdout(b)) => {
                assert!(b.iter().all(|&x| x == 0));
                frames += 1;
            }
            other => break other,
        }
    };
    assert!(frames > 0);
    assert!(
        matches!(end, Err(ReadError::Closed | ReadError::Invalid(_))),
        "{end:?}"
    );
}

#[test]
fn mac4_2273_host_not_reading_exit_is_timeout() {
    // 出力は無く、最後の `Exit` だけが書けない場面（ゲストからホストへの送り口を先に埋めておく）。
    let (mut h, guest) = UnixStream::pair().unwrap();
    let mut filler = guest.try_clone().unwrap();
    filler.set_nonblocking(true).unwrap();
    while filler.write(&[0u8; 4096]).is_ok() {}
    filler.set_nonblocking(false).unwrap();
    send(&mut h, &args(60_000, "true"));
    send(&mut h, &Frame::StdinEof);
    let r = Relay {
        write_stall: Duration::from_millis(200),
        ..relay()
    };
    let t0 = Instant::now();
    let j = spawn_serve(r, guest);
    let o = join(j);
    assert_eq!(
        o,
        Outcome {
            result: Err(RejectReason::Timeout),
            replied: false,
            stuck_threads: 0
        }
    );
    assert!(t0.elapsed() < Duration::from_secs(10), "{:?}", t0.elapsed());
    drop(filler);
}

/// MAC-4・REPAIR-5: CLI は期限内に終わったが、`Exit` を 1 バイトも書けないまま期限が切れたときは
/// `Reject(Timeout)` を返す（終了コードを黙って落とさない。#5297 の P1）。
#[test]
fn mac4_2273_exit_unwritable_until_deadline_replies_timeout() {
    // ゲストからホストへの送り口を先に埋め、期限が切れてからホストが読み始める。
    let (mut h, guest) = UnixStream::pair().unwrap();
    h.set_read_timeout(Some(LIMIT)).unwrap();
    let mut filler = guest.try_clone().unwrap();
    filler.set_nonblocking(true).unwrap();
    let mut filled = 0;
    while let Ok(n) = filler.write(&[0u8; 4096]) {
        filled += n;
    }
    // O_NONBLOCK はファイル記述（`guest` と共有）の属性なので戻してから閉じる（#5298）。
    filler.set_nonblocking(false).unwrap();
    drop(filler);
    send(&mut h, &args(500, "true"));
    send(&mut h, &Frame::StdinEof);
    let at = Instant::now();
    let j = spawn_serve_at(relay(), guest, at);
    // 期限（at + 500 ms）の後、`Reject` を書く上限（1 秒）の内に読み始める。
    let start_reading = at + Duration::from_millis(900);
    thread::sleep(start_reading.saturating_duration_since(Instant::now()));
    let mut skip = vec![0u8; filled];
    h.read_exact(&mut skip).unwrap();
    assert_eq!(collect(&mut h).last, Frame::Reject(RejectReason::Timeout));
    assert_eq!(
        join(j),
        Outcome {
            result: Err(RejectReason::Timeout),
            replied: true,
            stuck_threads: 0
        }
    );
}

// --- 約束 2: 止め方 ---

#[test]
fn mac4_2273_descendant_holding_output_does_not_block() {
    let t0 = Instant::now();
    let (mut h, j) = start_with_request(relay(), &args(10_000, "sleep 30 & echo $!; echo hi"));
    let g = collect(&mut h);
    assert_eq!(g.last, Frame::Exit(ExitStatus::Code(0)));
    let o = join(j);
    assert_eq!(o.stuck_threads, 0);
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    let out = String::from_utf8(g.out).unwrap();
    let mut lines = out.lines();
    let pid = lines.next().unwrap();
    assert_eq!(lines.next(), Some("hi"));
    std::process::Command::new("/bin/sh")
        .args(["-c", &format!("kill {pid}")])
        .status()
        .unwrap();
}

// --- 約束 3: 送り切ったときだけ終了コード ---

#[test]
fn mac4_2273_exit_after_all_output() {
    let (mut h, j) = start(relay());
    send(
        &mut h,
        &args(10_000, "head -c 1000000 /dev/zero; echo e >&2; exit 7"),
    );
    send(&mut h, &Frame::StdinEof);
    let g = collect(&mut h);
    assert_eq!((g.out.len(), g.err.as_slice()), (1_000_000, &b"e\n"[..]));
    assert_eq!(g.last, Frame::Exit(ExitStatus::Code(7)));
    assert_eq!(
        join(j),
        Outcome {
            result: Ok(ExitStatus::Code(7)),
            replied: true,
            stuck_threads: 0
        }
    );
}

#[test]
fn mac4_2273_stdin_roundtrip_and_signal() {
    let (mut h, j) = start(relay());
    send(&mut h, &args(10_000, "cat"));
    send(&mut h, &Frame::Stdin(b"abc".to_vec()));
    send(&mut h, &Frame::Stdin(b"def".to_vec()));
    send(&mut h, &Frame::StdinEof);
    let g = collect(&mut h);
    assert_eq!(
        (g.out.as_slice(), g.last),
        (&b"abcdef"[..], Frame::Exit(ExitStatus::Code(0)))
    );
    join(j);

    let (mut h, j) = start_with_request(relay(), &args(10_000, "kill -9 $$"));
    assert_eq!(collect(&mut h).last, Frame::Exit(ExitStatus::Signal(9)));
    join(j);
}

/// MAC-4・CLI-1: CLI が標準入力を先に閉じた後に届く `Stdin` は捨て、中継は続ける（`Truncated` にしない）。
#[test]
fn mac4_2273_stdin_after_cli_closed_stdin_is_discarded() {
    let flag = std::env::temp_dir().join(format!("relay-stdin-{}", std::process::id()));
    let _ = std::fs::remove_file(&flag);
    let (mut h, j) = start(relay());
    let script = format!(
        "exec 0<&-; echo ready; while [ ! -e '{}' ]; do sleep 0.01; done; echo done",
        flag.display()
    );
    send(&mut h, &args(10_000, &script));
    assert_eq!(
        frame::read_frame(&mut h).unwrap(),
        Frame::Stdout(b"ready\n".to_vec())
    );
    for _ in 0..3 {
        send(&mut h, &Frame::Stdin(b"ignored".to_vec()));
    }
    send(&mut h, &Frame::StdinEof);
    std::fs::write(&flag, b"").unwrap();
    let g = collect(&mut h);
    std::fs::remove_file(&flag).unwrap();
    assert_eq!(
        (g.out.as_slice(), g.last),
        (&b"done\n"[..], Frame::Exit(ExitStatus::Code(0)))
    );
    assert_eq!(
        join(j),
        Outcome {
            result: Ok(ExitStatus::Code(0)),
            replied: true,
            stuck_threads: 0
        }
    );
}

#[test]
fn mac4_2273_descendant_output_after_exit_is_not_carried() {
    // 子孫は CLI 側の標準入力の EOF（＝中継が 3 本を閉じた後）を待ってから書く。
    let (mut h, j) = start(relay());
    send(
        &mut h,
        &args(
            10_000,
            "exec 3<&0; (cat <&3 >/dev/null; echo late) & echo early",
        ),
    );
    let g = collect(&mut h);
    assert_eq!(
        (g.out.as_slice(), g.last),
        (&b"early\n"[..], Frame::Exit(ExitStatus::Code(0)))
    );
    assert_eq!(join(j).stuck_threads, 0);
    assert!(matches!(frame::read_frame(&mut h), Err(ReadError::Closed)));
}

// --- 約束 4: 理由を分ける ---

fn crc32c(bytes: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in bytes {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 == 1 {
                (c >> 1) ^ 0x82f6_3b78
            } else {
                c >> 1
            };
        }
    }
    !c
}

fn raw(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![frame::VERSION, kind];
    b.extend((payload.len() as u32).to_le_bytes());
    b.extend(payload);
    let crc = crc32c(&b);
    b.extend(crc.to_le_bytes());
    b
}

fn encoded(f: &Frame) -> Vec<u8> {
    let mut b = Vec::new();
    frame::write_frame(&mut b, f).unwrap();
    b
}

#[test]
fn mac4_2273_reasons_before_spawn() {
    let ok = encoded(&args(10_000, "true"));
    let mut bad_crc = ok.clone();
    *bad_crc.last_mut().unwrap() ^= 1;
    let mut too_long = vec![frame::VERSION, 1];
    too_long.extend((MAX_PAYLOAD + 1).to_le_bytes());
    let cases: [(&str, Vec<u8>, RejectReason); 5] = [
        ("truncated", ok[..5].to_vec(), RejectReason::Truncated),
        ("checksum", bad_crc, RejectReason::Checksum),
        ("too long", too_long, RejectReason::TooLong),
        (
            "not args",
            encoded(&Frame::StdinEof),
            RejectReason::Unexpected,
        ),
        ("deadline 0", raw(1, &[0, 0, 0, 0]), RejectReason::Malformed),
    ];
    for (name, bytes, want) in cases {
        let (mut h, j) = start(relay());
        h.write_all(&bytes).unwrap();
        h.shutdown(Shutdown::Write).unwrap();
        assert_eq!(collect(&mut h).last, Frame::Reject(want), "{name}");
        assert_eq!(join(j).result, Err(want), "{name}");
    }
}

#[test]
fn mac4_2273_spawn_failure_is_spawn() {
    let (mut h, j) = start(Relay::new(PathBuf::from("/nonexistent/fandhe")));
    send(&mut h, &args(10_000, "true"));
    assert_eq!(collect(&mut h).last, Frame::Reject(RejectReason::Spawn));
    assert_eq!(join(j).result, Err(RejectReason::Spawn));
}

/// CLI は絶対パスに限る。相対パス（`PATH`・作業ディレクトリで解決されうる）は起動せず `Spawn` で断る（#5292）。
#[test]
fn mac4_2273_relative_cli_is_spawn() {
    let (mut h, j) = start_with_request(Relay::new(PathBuf::from("sh")), &args(10_000, "true"));
    assert_eq!(collect(&mut h).last, Frame::Reject(RejectReason::Spawn));
    assert_eq!(join(j).result, Err(RejectReason::Spawn));
}

#[test]
fn mac4_2273_unexpected_frame_while_running() {
    let (mut h, j) = start(relay());
    send(&mut h, &args(10_000, "cat"));
    send(&mut h, &Frame::Stdout(b"x".to_vec()));
    assert_eq!(
        collect(&mut h).last,
        Frame::Reject(RejectReason::Unexpected)
    );
    assert_eq!(
        join(j),
        Outcome {
            result: Err(RejectReason::Unexpected),
            replied: true,
            stuck_threads: 0
        }
    );
}

#[test]
fn mac4_2273_host_gone_while_running_is_truncated() {
    let (mut h, j) = start(relay());
    send(&mut h, &args(10_000, "sleep 30"));
    drop(h);
    let o = join(j);
    assert_eq!(
        (o.result, o.stuck_threads),
        (Err(RejectReason::Truncated), 0)
    );
}

#[test]
fn mac4_2273_read_side_waits_only_remaining_time() {
    // `Args` の後、ホストが何も送らなくても期限で終わる（標準入力の読みも残り時間だけ待つ）。
    let t0 = Instant::now();
    let (mut h, j) = start(relay());
    send(&mut h, &args(300, "cat"));
    assert_eq!(collect(&mut h).last, Frame::Reject(RejectReason::Timeout));
    assert_eq!(join(j).stuck_threads, 0);
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    let mut rest = Vec::new();
    h.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
}

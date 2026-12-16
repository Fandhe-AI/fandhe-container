//! child subreaper の設定と、再親付けされた孫の pid 指定回収の結合試験（CORE-1・CORE-2・TASK-29 追補・#1813）。Linux 専用。
//!
//! 本番 launcher は中間プロセスの中でコンテナの PID 1 を起動し、中間プロセスが先に終わると PID 1 は孫になる。
//! 呼び出し側を child subreaper にしておくと、再親付けされた孫を `waitpid(<pid>)` で回収できる。本試験は
//! 試験バイナリ自身を `--intermediate` で再起動して中間プロセスにし、次を具体値で照合する。
//!
//! - 再親付け前（中間プロセスの生存中）の adopt は `ECHILD` 由来の `Err`（段 `Wait`）で、他の子を巻き込まない
//! - 中間プロセスの終了後、孫の ppid が自プロセスになり、`wait_timeout` が `Exited(7)` を返す
//! - 対照の無関係な子は、孫の回収の後でも自分の終了コード 9 で回収できる（`waitpid(-1)` で奪っていない）
//!
//! 加えて、`--init` の PID 1 が、引き継いだ stdout のバッファを満杯の pipe へ書き出そうとして止まらないことを照合する
//! （fork と終了の両方。REPAIR-5・SUP-8・#5519）。fork は単一スレッドの呼び出し元を要るので、この独自 `main` に置く。
//! init が受けた SIGTERM を、ハンドラの無い主の子へ転送して `128 + 15` で終わることも照合する（SUP-8・#512）。
//!
//! subreaper はプロセス全体の属性なので、`harness = false` の単一スレッド `main` で動かす。
//! root・実コンテナは不要。subreaper 未設定の対照は、init の構成（systemd --user 等が subreaper の場合がある）に
//! 依存して不安定になるため置かない。

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("child_subreaper: Linux only, not applicable on this OS");
}

#[cfg(target_os = "linux")]
fn main() {
    linux::run();
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::num::NonZeroU32;
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use fandhe_container_core::exec::{
        ChildExit, ChildSubreaper, ContainerChild, IsolationStage, fork_init_exec_for_test,
    };

    /// init の主の子（`/bin/sh`）の終了コード。init はこれで終わる。
    const INIT_MAIN_EXIT: i32 = 7;

    /// 各待ちの期限（REPAIR-5）。超過したら対象を kill して試験を失敗させる。
    const IO_DEADLINE: Duration = Duration::from_secs(30);

    /// kill 後の回収猶予（REPAIR-5）。SIGKILL は終了完了を保証しないため、回収待ちも有界にする。
    const REAP_GRACE: Duration = Duration::from_secs(5);

    /// kill して有限の猶予内に回収する。回収できなければ諦めて戻る（無期限の `wait` を使わない）。
    fn kill_and_reap_bounded(child: &mut Child) {
        let _ = child.kill();
        let start = Instant::now();
        while start.elapsed() < REAP_GRACE {
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        eprintln!(
            "child {} could not be reaped within {REAP_GRACE:?}",
            child.id()
        );
    }

    /// 期限付きの終了待ち。超過時は kill して有界に回収し panic する。
    fn wait_deadline(child: &mut Child, what: &str) -> ExitStatus {
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait().expect("try_wait") {
                return status;
            }
            if start.elapsed() >= IO_DEADLINE {
                kill_and_reap_bounded(child);
                panic!("{what} did not exit within {IO_DEADLINE:?}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    pub fn run() {
        if std::env::args().any(|a| a == "--intermediate") {
            intermediate();
            return;
        }
        if std::env::args().any(|a| a == "--init-full-pipe") {
            init_with_full_stdout();
        }
        if std::env::args().any(|a| a == "--init-forward") {
            init_with_waiting_main();
        }
        if std::env::args().any(|a| a == "--wait-stdin") {
            // 主の子: SIGTERM のハンドラを持たず、起動を 1 行知らせて stdin の EOF（試験が書き端を閉じる）まで待つ。
            println!("main ready");
            let _ = std::io::stdin().read_to_end(&mut Vec::new());
            std::process::exit(0);
        }
        parent();
        rep5_5519_init_does_not_flush_into_full_stdout();
        sup8_512_init_forwards_sigterm_to_main();
        println!("child_subreaper: ok");
    }

    /// 中間プロセス: 孫を起動して pid を 1 行出し、stdin が EOF になるまで待って終わる（孫は待たない）。
    fn intermediate() {
        let grandchild = Command::new("sh")
            .args(["-c", "sleep 0.3; exit 7"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn grandchild");
        let mut out = std::io::stdout();
        writeln!(out, "{}", grandchild.id()).expect("write pid");
        out.flush().expect("flush");
        // 親が止まっても無期限に残らないよう、stdin の EOF 待ちに期限を付ける（REPAIR-5）。
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut sink = Vec::new();
            let _ = std::io::stdin().read_to_end(&mut sink);
            let _ = tx.send(());
        });
        let _ = rx.recv_timeout(IO_DEADLINE);
        // 孫は意図的に待たない（回収は呼び出し側の subreaper が行う）。
        std::mem::forget(grandchild);
    }

    fn ppid_of(pid: u32) -> u32 {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("read stat");
        // comm は括弧内に空白を含み得るため、最後の ')' の後ろを分割する。
        let rest = &stat[stat.rfind(')').expect("paren") + 2..];
        rest.split(' ')
            .nth(1)
            .expect("ppid")
            .parse()
            .expect("ppid number")
    }

    fn parent() {
        let proof = ChildSubreaper::enable().expect("enable subreaper");
        // 冪等。
        ChildSubreaper::enable().expect("enable twice");

        let exe = std::env::current_exe().expect("current_exe");
        let mut mid = Command::new(&exe)
            .arg("--intermediate")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn intermediate");
        let mut unrelated = Command::new("sh")
            .args(["-c", "exit 9"])
            .spawn()
            .expect("spawn unrelated");

        // pid 通知の読み取りは別スレッド＋期限付き受信にする（通知前に停止しても無期限に待たない）。
        let stdout = mid.stdout.take().expect("stdout");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let res = BufReader::new(stdout).read_line(&mut line).map(|_| line);
            let _ = tx.send(res);
        });
        let line = match rx.recv_timeout(IO_DEADLINE) {
            Ok(res) => res.expect("read grandchild pid"),
            Err(_) => {
                kill_and_reap_bounded(&mut mid);
                kill_and_reap_bounded(&mut unrelated);
                panic!("intermediate did not report grandchild pid within {IO_DEADLINE:?}");
            }
        };
        let gpid: u32 = line.trim().parse().expect("grandchild pid");
        let gpid_nz = NonZeroU32::new(gpid).expect("non-zero pid");

        // A: 再親付け前は自分の子ではなく ECHILD。
        let early = ContainerChild::adopt_reparented(gpid_nz, &proof);
        let err = early
            .wait_timeout(Duration::from_millis(50))
            .expect_err("grandchild is not yet our child");
        assert_eq!(err.stage, IsolationStage::Wait, "{}", err.message);

        // B: 中間プロセスを終わらせて回収し、孫が自分へ再親付けされたことを確認する。
        drop(mid.stdin.take());
        let mid_status = wait_deadline(&mut mid, "intermediate");
        assert_eq!(mid_status.code(), Some(0));
        let me = std::process::id();
        let mut reparented = false;
        for _ in 0..200 {
            if ppid_of(gpid) == me {
                reparented = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(reparented, "grandchild {gpid} was not reparented to {me}");
        let adopted = ContainerChild::adopt_reparented(gpid_nz, &proof);
        assert_eq!(
            adopted
                .wait_timeout(Duration::from_secs(5))
                .expect("reap grandchild"),
            ChildExit::Exited(7)
        );

        // C: 無関係な子は奪われていない。
        assert_eq!(wait_deadline(&mut unrelated, "unrelated").code(), Some(9));
    }

    /// `--init` の PID 1 の役: 改行なしの出力を stdout のバッファに残し、合図（stdin の 1 バイト）の後に init になる。
    /// stdout は試験が満杯にした pipe。init は主の子の終了コードで終わり、fork までの失敗なら abort する（flush しない）。
    fn init_with_full_stdout() -> ! {
        print!("unflushed");
        let mut go = [0u8; 1];
        std::io::stdin().read_exact(&mut go).expect("read go");
        let err = fork_init_exec_for_test("/bin/sh", &["-c", "exit 7"]);
        eprintln!("fork_init_exec_for_test failed: {err}");
        std::process::abort();
    }

    /// `--init` の PID 1 の役: 主の子に自分を `--wait-stdin` で exec させる。fork までの失敗なら abort する。
    fn init_with_waiting_main() -> ! {
        let exe = std::env::current_exe().expect("current_exe");
        let err = fork_init_exec_for_test(exe.to_str().expect("utf-8 exe path"), &["--wait-stdin"]);
        eprintln!("fork_init_exec_for_test failed: {err}");
        std::process::abort();
    }

    /// init がシグナルをブロック済みか（`/proc/<pid>/status`）。主の子の起動を見た後に呼ぶ。
    ///
    /// - `SigBlk` に SIGTERM が立つ: 回収ループの待ちの外でブロック中
    /// - `State` が `S`: 待ちの中。`rt_sigtimedwait` の間はカーネルが待つ集合を `SigBlk` から外して見せる（保留は続く）。
    ///   fork の後の init がブロックより前に眠る呼び出しは無いので、主の子の起動後の `S` は待ちの中に限る
    fn init_is_waiting(pid: u32) -> bool {
        const SIGTERM_BIT: u64 = 1 << 14;
        let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
            return false;
        };
        let field = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .map(str::trim)
        };
        let blocked = field("SigBlk:")
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            .is_some_and(|b| b & SIGTERM_BIT != 0);
        blocked || field("State:").is_some_and(|st| st.starts_with('S'))
    }

    /// SUP-8（#512）: init が受けた SIGTERM は、ハンドラの無い主の子へ届き、init は `128 + 15` で終わる。
    /// SIGTERM を送るのは init がブロックした後（ブロック前のものは init 自身を止める）。転送が無ければ、init は
    /// SIGTERM で死にコードを持たない。主の子は stdin の EOF でも終わるので、失敗しても残らない。
    fn sup8_512_init_forwards_sigterm_to_main() {
        let exe = std::env::current_exe().expect("current_exe");
        let mut init = Command::new(&exe)
            .arg("--init-forward")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn init role");
        let hold = init.stdin.take().expect("init stdin");
        let stdout = init.stdout.take().expect("init stdout");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let res = BufReader::new(stdout).read_line(&mut line).map(|_| line);
            let _ = tx.send(res);
        });
        match rx.recv_timeout(IO_DEADLINE) {
            Ok(Ok(line)) if line == "main ready\n" => {}
            other => {
                kill_and_reap_bounded(&mut init);
                panic!("main child did not start within {IO_DEADLINE:?}: {other:?}");
            }
        }
        let until = Instant::now() + IO_DEADLINE;
        while !init_is_waiting(init.id()) {
            if Instant::now() >= until {
                kill_and_reap_bounded(&mut init);
                panic!("init did not enter its wait within {IO_DEADLINE:?}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut kill = Command::new("sh")
            .args(["-c", "kill -TERM \"$1\"", "sh", &init.id().to_string()])
            .spawn()
            .expect("spawn kill");
        let sent = wait_deadline(&mut kill, "kill -TERM");
        assert!(sent.success(), "kill -TERM failed: {sent}");
        let status = wait_deadline(&mut init, "init after SIGTERM");
        drop(hold);
        assert_eq!(status.code(), Some(128 + 15), "{status}");
    }

    /// REPAIR-5・SUP-8（#5519）: stdout が読み手の止まった満杯の pipe でも、init は fork と終了で引き継いだバッファを
    /// 書き出そうとせず、主の子の終了コードで期限内に終わる。修正前は fork 前か終了時の flush で止まり、期限で落ちる。
    fn rep5_5519_init_does_not_flush_into_full_stdout() {
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        let exe = std::env::current_exe().expect("current_exe");
        let mut init = Command::new(&exe)
            .arg("--init-full-pipe")
            .stdin(Stdio::piped())
            .stdout(writer.try_clone().expect("dup pipe writer"))
            .spawn()
            .expect("spawn init role");

        // pipe を満杯にする。書けた量が 300ms 増えなければ、書き手は満杯で止まっている。
        let written = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&written);
        let filler = std::thread::spawn(move || {
            let chunk = [b'x'; 4096];
            while writer.write_all(&chunk).is_ok() {
                counter.fetch_add(chunk.len() as u64, Ordering::SeqCst);
            }
        });
        let fill_deadline = Instant::now() + IO_DEADLINE;
        let (mut last, mut stable_since) = (0, Instant::now());
        loop {
            std::thread::sleep(Duration::from_millis(20));
            let now = written.load(Ordering::SeqCst);
            if now != last {
                (last, stable_since) = (now, Instant::now());
            } else if now > 0 && stable_since.elapsed() >= Duration::from_millis(300) {
                break;
            }
            if Instant::now() >= fill_deadline {
                kill_and_reap_bounded(&mut init);
                panic!("the stdout pipe did not fill within {IO_DEADLINE:?}");
            }
        }

        let mut go = init.stdin.take().expect("init stdin");
        go.write_all(b"g").expect("send go");
        drop(go);
        let status = wait_deadline(&mut init, "init with a full stdout pipe");
        assert_eq!(status.code(), Some(INIT_MAIN_EXIT), "{status}");

        // 読み端を閉じると、満杯で止まっていた書き手は EPIPE で抜ける。
        drop(reader);
        filler.join().expect("join filler");
    }
}

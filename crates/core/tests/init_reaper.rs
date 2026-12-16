//! 自前の最小 init のゾンビ回収ループの結合試験（SUP-8・TASK-165.2・REPAIR-5）。Linux のみ。
//!
//! `waitpid(-1)` は同じプロセスの他の試験の子も回収するので、この試験だけを別プロセスで再実行して照合する。
//! 子・孫も同じ試験バイナリを役割の環境変数つきで再実行して作り、`/bin/sh` の挙動に頼らない。
#![cfg(target_os = "linux")]

#[path = "support/reap.rs"]
mod reap;

use std::fs;
use std::io::{Read as _, Write as _};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use fandhe_container_core::exec::reap_as_init_for_test;

const ROLE_ENV: &str = "FANDHE_INIT_REAPER_ROLE";
const TEST_NAME: &str = "sup8_511_reaps_orphans_and_main_child_as_init";
/// 主の子の終了コード。
const MAIN_EXIT: i32 = 3;
/// 孫（中間の子の終了後に subreaper の自分へ再親付けされる孤児）の終了コード。
const ORPHAN_EXIT: i32 = 5;

/// SUP-8: subreaper の init として、孤児と主の子を回収し、子を 1 つも残さない。
/// 期限切れは `timeout`、子が居なければ `no_child`、期限を過ぎたら孤児の回収の途中でも返す。
#[test]
fn sup8_511_reaps_orphans_and_main_child_as_init() {
    match std::env::var(ROLE_ENV).as_deref() {
        Ok("isolated") => checks_as_init(),
        Ok("main") => exit_on_stdin_eof(MAIN_EXIT),
        Ok("orphan") => exit_on_stdin_eof(ORPHAN_EXIT),
        Ok("mid") => spawn_orphan_and_exit(),
        _ => {
            let status = reap::run_within(&mut self_as("isolated"), Duration::from_secs(60))
                .expect("isolated run finishes within 60s");
            assert_eq!(status.code(), Some(0), "isolated run failed: {status}");
        }
    }
}

/// この試験だけを、役割 `role` の別プロセスとして実行するコマンド。
fn self_as(role: &str) -> Command {
    let mut cmd = Command::new(std::env::current_exe().expect("current_exe"));
    cmd.args(["--exact", TEST_NAME, "--no-capture", "--test-threads=1"])
        .env(ROLE_ENV, role);
    cmd
}

/// stdin の EOF（試験が書き端を閉じる）まで待って `code` で終わる。
fn exit_on_stdin_eof(code: i32) -> ! {
    let mut sink = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut sink);
    std::process::exit(code);
}

/// 孤児になる孫を起こして pid を 1 行書き、孫を待たずに終わる。孫は stdin（試験の pipe）を受け継ぐ。
fn spawn_orphan_and_exit() -> ! {
    let orphan = self_as("orphan")
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn orphan");
    let mut out = std::io::stdout();
    writeln!(out, "orphan_pid={}", orphan.id()).expect("write orphan pid");
    out.flush().expect("flush");
    std::process::exit(0);
}

/// `/proc/<pid>/stat` の状態の 1 文字。プロセスが無ければ `None`。
fn state(pid: u32) -> Option<char> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(") ")?.1.chars().next()
}

/// `pid` の状態が `want`（`None` は消えた）になるまで、10 秒の期限で待つ。
fn wait_state(pid: u32, want: Option<char>) {
    let until = Instant::now() + Duration::from_secs(10);
    while state(pid) != want {
        assert!(Instant::now() < until, "pid {pid} did not reach {want:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// 隔離したプロセスでの照合の本体。
#[expect(
    clippy::zombie_processes,
    reason = "子の回収は試験対象の waitpid(-1) のループが行う"
)]
fn checks_as_init() {
    let me = std::process::id();
    let no_child = reap_as_init_for_test(me, Duration::from_secs(5)).unwrap_err();
    assert!(
        no_child.contains(r#""outcome":"no_child","others":0,"#),
        "{no_child}"
    );

    let mut main = self_as("main")
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn main");
    let main_in = main.stdin.take().expect("main stdin");
    let timeout = reap_as_init_for_test(main.id(), Duration::from_millis(100)).unwrap_err();
    assert!(
        timeout.contains(r#""outcome":"timeout","others":0,"#),
        "{timeout}"
    );

    // 中間が終わってゾンビになってから孫の stdin を閉じるので、孫は必ず中間の後に終わり自分へ再親付けされる。
    let mut mid = self_as("mid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn mid");
    let orphan_in = mid.stdin.take().expect("mid stdin");
    let mut printed = String::new();
    mid.stdout
        .take()
        .expect("mid stdout")
        .read_to_string(&mut printed)
        .expect("read orphan pid");
    let orphan: u32 = printed
        .lines()
        .find_map(|l| l.split_once("orphan_pid=").map(|(_, p)| p))
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("orphan pid not printed: {printed}"));
    wait_state(mid.id(), Some('Z'));
    drop(orphan_in);
    wait_state(orphan, Some('Z'));

    // ゾンビが 2 つ残る状態で期限 0: 1 つ回収した所で期限切れを返す。
    let expired = reap_as_init_for_test(main.id(), Duration::ZERO).unwrap_err();
    assert!(
        expired.contains(r#""outcome":"timeout","others":1,"#),
        "{expired}"
    );

    // 残りのゾンビが回収されて /proc から消えてから主の子を終わらせる。
    let (mid_pid, main_pid) = (mid.id(), main.id());
    let watcher = std::thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(10);
        while (state(mid_pid).is_some() || state(orphan).is_some()) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(main_in);
    });
    let reaped = reap_as_init_for_test(main_pid, Duration::from_secs(20));
    watcher.join().expect("watcher");
    assert_eq!(reaped, Ok((MAIN_EXIT << 8, 1)));
    assert_eq!(state(orphan), None);
    let none_left = reap_as_init_for_test(me, Duration::from_secs(5)).unwrap_err();
    assert!(
        none_left.contains(r#""outcome":"no_child","others":0,"#),
        "{none_left}"
    );
}

//! 自前の最小 init（`--init`）の回収ループと fork 後の本体の結合試験（SUP-8・TASK-165.2・REPAIR-5）。Linux のみ。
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

use fandhe_container_core::exec::{
    init_report_channel_for_test, read_init_report_for_test, reap_as_init_for_test,
    run_as_init_for_test,
};

const ROLE_ENV: &str = "FANDHE_INIT_REAPER_ROLE";
/// 要約の読み手（役割 `report_reader`）が結果の 1 行を書くファイル。
const REPORT_OUT_ENV: &str = "FANDHE_INIT_REAPER_REPORT_OUT";
const TEST_NAME: &str = "sup8_511_reaps_orphans_and_main_child_as_init";
const INIT_TEST_NAME: &str = "sup8_511_init_closes_fds_reaps_and_exits_with_main_code";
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
            let status =
                reap::run_within(&mut self_as(TEST_NAME, "isolated"), Duration::from_secs(60))
                    .expect("isolated run finishes within 60s");
            assert_eq!(status.code(), Some(0), "isolated run failed: {status}");
        }
    }
}

/// SUP-8: `--init` の PID 1 の fork 後の本体は要約の端以外の fd 3 以上を閉じ、孤児と主の子を回収して、主の子の
/// 終了コードを返し、要約（`ok`）を 1 行送る。主の子と孤児は stdin の pipe の EOF で終わる（書き端は init が閉じる fd の中）。
#[test]
fn sup8_511_init_closes_fds_reaps_and_exits_with_main_code() {
    match std::env::var(ROLE_ENV).as_deref() {
        Ok("isolated") => init_closes_fds_and_reaps(),
        Ok("report_reader") => read_report_to_file(),
        Ok("main") => exit_on_stdin_eof(MAIN_EXIT),
        Ok("orphan") => exit_on_stdin_eof(ORPHAN_EXIT),
        Ok("mid") => spawn_orphan_and_exit(),
        _ => {
            let status = reap::run_within(
                &mut self_as(INIT_TEST_NAME, "isolated"),
                Duration::from_secs(60),
            )
            .expect("isolated run finishes within 60s");
            assert_eq!(status.code(), Some(0), "isolated run failed: {status}");
        }
    }
}

/// SUP-8・REPAIR-5（#5512）: init の失敗は stderr へ書かず（読み手の止まった pipe / pty で止まらない）、要約だけで
/// ホストへ届く。終了コードは 125 のまま。失敗は主の子の pid が 0（`EINVAL`）で起こす。
#[test]
fn sup8_5512_init_failure_reports_without_stderr() {
    const NAME: &str = "sup8_5512_init_failure_reports_without_stderr";
    if std::env::var(ROLE_ENV).as_deref() == Ok("fail_init") {
        use std::os::fd::AsFd as _;
        let end = std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .expect("dup stdin");
        std::process::exit(run_as_init_for_test(0, Some(end)));
    }
    let (host, init_end) = init_report_channel_for_test().expect("init report channel");
    let err_path = std::env::temp_dir().join(format!("fandhe-init-stderr-{}", std::process::id()));
    let err_file = fs::File::create(&err_path).expect("create stderr file");
    let status = reap::run_within(
        self_as(NAME, "fail_init")
            .stdin(Stdio::from(init_end))
            .stdout(Stdio::null())
            .stderr(err_file),
        Duration::from_secs(60),
    )
    .expect("failing init finishes within 60s");
    let stderr = fs::read_to_string(&err_path).expect("read stderr");
    let _ = fs::remove_file(&err_path);
    assert_eq!(status.code(), Some(125), "{status}");
    assert_eq!(stderr, "");
    let line = read_init_report_for_test(&host, Duration::from_secs(10));
    assert!(
        line.starts_with(r#"{"event":"init_reap","outcome":"error","others":0,"elapsed_us":"#)
            && line.ends_with(r#","errno":22,"main_exit":null,"main_signal":null}"#),
        "{line}"
    );
}

/// 試験 `test` だけを、役割 `role` の別プロセスとして実行するコマンド。
fn self_as(test: &str, role: &str) -> Command {
    let mut cmd = Command::new(std::env::current_exe().expect("current_exe"));
    cmd.args(["--exact", test, "--no-capture", "--test-threads=1"])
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
    let test = std::env::args().nth(2).expect("test name");
    let orphan = self_as(&test, "orphan")
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn orphan");
    let mut out = std::io::stdout();
    writeln!(out, "orphan_pid={}", orphan.id()).expect("write orphan pid");
    out.flush().expect("flush");
    std::process::exit(0);
}

/// stdin（要約のホストの端）から要約を読み、構造化ログの 1 行を [`REPORT_OUT_ENV`] のファイルへ書いて終わる。
fn read_report_to_file() -> ! {
    use std::os::fd::AsFd as _;
    let host = fs::File::from(
        std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .expect("dup stdin"),
    );
    let line = read_init_report_for_test(&host, Duration::from_secs(30));
    let out = std::env::var(REPORT_OUT_ENV).expect("report out path");
    fs::write(out, line).expect("write report line");
    std::process::exit(0);
}

/// `/proc/<pid>/stat` の状態の 1 文字。プロセスが無ければ `None`。
fn state(pid: u32) -> Option<char> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(") ")?.1.chars().next()
}

/// `/proc/<pid>/status` の `key` の行の値。プロセスが無ければ `None`。
fn status_field(pid: u32, key: &str) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':')?.trim().parse().ok())
}

/// `/proc/<pid>/status` の `PPid`。プロセスが無ければ `None`。
fn parent(pid: u32) -> Option<u32> {
    status_field(pid, "PPid")
}

/// `pid` の状態が `want`（`None` は消えた）になるまで、10 秒の期限で待つ。
fn wait_state(pid: u32, want: Option<char>) {
    let until = Instant::now() + Duration::from_secs(10);
    while state(pid) != want {
        assert!(Instant::now() < until, "pid {pid} did not reach {want:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// 中間の子 `pid` の全スレッドが終わる（回収できるゾンビになる）まで、10 秒の期限で待つ。
/// 主スレッドは孫を起こしたスレッドより先に `Z` になりうる。孫の再親付けはそのスレッドの終了時なので、
/// `Threads` が 1 に減るまで待たないと孫の親はまだ中間の子のまま。
fn wait_all_threads_exited(pid: u32) {
    let until = Instant::now() + Duration::from_secs(10);
    while state(pid) != Some('Z') || status_field(pid, "Threads") != Some(1) {
        assert!(Instant::now() < until, "pid {pid} did not exit all threads");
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

    let mut main = self_as(TEST_NAME, "main")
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
    let mut mid = self_as(TEST_NAME, "mid")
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
    wait_all_threads_exited(mid.id());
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

/// 3 以上の開いている fd の番号（`/proc/self/fd` を読むための 1 本を含む）。
fn fds_above_stdio() -> Vec<u32> {
    let mut fds: Vec<u32> = fs::read_dir("/proc/self/fd")
        .expect("read /proc/self/fd")
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .filter(|&fd| fd >= 3)
        .collect();
    fds.sort_unstable();
    fds
}

/// `--init` の本体の照合（隔離したプロセスで。fd 3 以上を閉じるので、閉じられる fd の所有者は drop しない）。
#[expect(
    clippy::zombie_processes,
    reason = "子の回収は試験対象の waitpid(-1) のループが行う"
)]
fn init_closes_fds_and_reaps() {
    let me = std::process::id();
    // 孫を起こす前に subreaper にする（子が居ないので no_child で返る）。孤児が外の init へ行くと、外が回収しても通ってしまう。
    let no_child = reap_as_init_for_test(me, Duration::ZERO).unwrap_err();
    assert!(no_child.contains(r#""outcome":"no_child","#), "{no_child}");
    let held = fs::File::open(std::env::current_exe().expect("current_exe")).expect("open");
    let mut mid = self_as(INIT_TEST_NAME, "mid")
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
    wait_all_threads_exited(mid.id());
    // 孤児の親は自分。以降に孤児が消えれば、回収したのは自分の回収ループに限られる。
    assert_eq!(parent(orphan), Some(me));
    let mut main = self_as(INIT_TEST_NAME, "main")
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn main");
    let main_in = main.stdin.take().expect("main stdin");
    // 要約のホストの端は別プロセス（読み手）だけが持つ（init は自分の fd 3 以上を閉じるため）。
    let (host, init_end) = init_report_channel_for_test().expect("init report channel");
    let out = std::env::temp_dir().join(format!("fandhe-init-report-{me}"));
    let _reader = self_as(INIT_TEST_NAME, "report_reader")
        .env(REPORT_OUT_ENV, &out)
        .stdin(Stdio::from(host))
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn report reader");
    // 開いた file・2 本の pipe の書き端・要約の init の端・読むための 1 本。
    let before = fds_above_stdio();
    assert!(before.len() >= 5, "{before:?}");

    assert_eq!(run_as_init_for_test(main.id(), Some(init_end)), MAIN_EXIT);
    // 読むための 1 本だけが 3 以上に残る（0〜2 は残す。要約の端は送った後に閉じる）。
    let after = fds_above_stdio();
    assert_eq!(after.len(), 1, "{after:?}");
    std::mem::forget((held, orphan_in, main_in));
    // 主の子の後に終わった孤児も回収し切ると子は残らない。
    let rest = reap_as_init_for_test(me, Duration::from_secs(10)).unwrap_err();
    assert!(rest.contains(r#""outcome":"no_child","#), "{rest}");
    assert_eq!(state(orphan), None);
    assert_eq!(state(mid.id()), None);
    // 読み手も回収済み（上の no_child）なので、要約の行は書き終わっている。
    let line = fs::read_to_string(&out).expect("read report line");
    let _ = fs::remove_file(&out);
    assert!(
        line.starts_with(r#"{"event":"init_reap","outcome":"ok","others":"#),
        "{line}"
    );
}

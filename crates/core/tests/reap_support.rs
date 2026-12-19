//! 試験共有補助 `support/reap.rs`（全 crate の正本。#3410）の期限切れ経路の照合（REPAIR-5・REPAIR-12・#3302・#3409）。
//! 全 crate の試験が使う期限つき回収・期限つき実行（`run_within`・`output_within`）が、止まった子に対して無期限に待たず、具体的な
//! メッセージの `Err` で失敗を表に出すことを固定する。libtest ハーネス・全 OS で動く。

#[path = "support/reap.rs"]
mod reap;

#[cfg(unix)]
use std::os::unix::process::ExitStatusExt as _;
use std::process::{Child, Command};
use std::time::Duration;

/// `flood_forever` が 4 KiB を書くごとに挟む休み（書き込み速度の上限。1 秒で最大 500 回 = 約 2 MiB）。
const FLOOD_PAUSE: Duration = Duration::from_millis(2);

const CHILD_ENV: &str = "FANDHE_CONTAINER_REAP_SUPPORT_CHILD";

/// 子の役。環境変数があるときだけ上限つきで眠る（通常実行では即座に返る no-op）。
#[test]
fn reap_support_child_blocks() {
    match std::env::var(CHILD_ENV).as_deref() {
        Ok("1") => std::thread::sleep(Duration::from_secs(30)),
        // 出力先を保持した孫の役。数秒眠り、試験プロセスの終了を待たずに自分で終わる。
        Ok("short") => std::thread::sleep(Duration::from_secs(10)),
        _ => {}
    }
}

/// 子の役。標準出力に固定の印を出して終わる。
#[test]
fn reap_support_child_prints() {
    if std::env::var(CHILD_ENV).as_deref() == Ok("print") {
        println!("REAP_MARK_STDOUT");
        eprintln!("REAP_MARK_STDERR");
    }
}

/// 子の役。役が `flood:<N>` なら標準出力へ N バイトを書いて終わり、`flood_forever` なら終了まで書き続ける。
#[test]
fn reap_support_child_floods() {
    use std::io::Write as _;
    let Ok(role) = std::env::var(CHILD_ENV) else {
        return;
    };
    let chunk = [b'x'; 4096];
    let mut out = std::io::stdout();
    if let Some(n) = role.strip_prefix("flood:") {
        let mut left: usize = n.parse().expect("flood size");
        while left > 0 {
            let k = left.min(chunk.len());
            out.write_all(&chunk[..k]).expect("write");
            left -= k;
        }
        out.flush().expect("flush");
    } else if role == "flood_forever" {
        // 親に kill されるまで書き続ける（上限で打ち切られることの確認用。念のため 60 秒で自分も止まる）。
        // 後始末が漏れても出力先のディスクを埋めないよう、書き込みに速度上限をつける（4 KiB / 2 ms 以下
        // = 毎秒 2 MiB 程度。60 秒でも百数十 MiB。REPAIR-5・REPAIR-12・#3504）。
        let until = std::time::Instant::now() + Duration::from_secs(60);
        while std::time::Instant::now() < until {
            if out.write_all(&chunk).is_err() {
                break;
            }
            std::thread::sleep(FLOOD_PAUSE);
        }
    }
}

/// 子の役。出力先を継承した孫を起こして、自身は待たずに終了する。
#[test]
fn reap_support_child_leaves_holder() {
    if std::env::var(CHILD_ENV).as_deref() == Ok("holder") {
        let exe = std::env::current_exe().expect("current_exe");
        // 孫は待たずに残すのが目的（子が終了した後も出力先を保持させる）。
        #[allow(clippy::zombie_processes, reason = "孫を意図して待たずに残す")]
        Command::new(exe)
            .args(["--exact", "reap_support_child_blocks", "--test-threads=1"])
            .env(CHILD_ENV, "short")
            .spawn()
            .expect("spawn holder grandchild");
    }
}

/// 子の役。出力先を継承した孫（`flood_forever`）を起こし、`holder_flood` は自身も眠って待つ。
#[test]
fn reap_support_child_leaves_flooder() {
    if std::env::var(CHILD_ENV).as_deref() == Ok("holder_flood") {
        let exe = std::env::current_exe().expect("current_exe");
        // 孫は待たずに残すのが目的（子の終了後も書き続けさせる）。
        #[allow(clippy::zombie_processes, reason = "孫を意図して待たずに残す")]
        Command::new(exe)
            .args(["--exact", "reap_support_child_floods", "--test-threads=1"])
            .env(CHILD_ENV, "flood_forever")
            .spawn()
            .expect("spawn flooding grandchild");
    }
}

fn self_cmd(test: &str, role: &str) -> Command {
    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, role);
    cmd
}

/// 試験が途中で panic しても子を残さないためのガード。
struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        reap::reap_on_drop(&mut self.0);
    }
}

fn spawn_self(blocks: bool) -> Guard {
    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", "reap_support_child_blocks", "--test-threads=1"]);
    if blocks {
        cmd.env(CHILD_ENV, "1");
    }
    Guard(cmd.spawn().expect("spawn self as child"))
}

#[test]
fn repair5_wait_within_reports_expiry() {
    let mut g = spawn_self(true);
    let pid = g.0.id();
    let err = reap::wait_within(&mut g.0, Duration::from_millis(200)).expect_err("must expire");
    assert_eq!(err, format!("child {pid} did not exit within 200ms"));
    reap::reap(&mut g.0, Duration::from_secs(10)).expect("reap after kill");
    assert!(g.0.try_wait().expect("try_wait").is_some());
    #[cfg(unix)]
    assert_eq!(
        g.0.try_wait().expect("try_wait").expect("reaped").signal(),
        Some(9)
    );
}

#[test]
fn repair5_reap_is_ok_for_already_reaped_child() {
    let mut g = spawn_self(false);
    reap::wait_within(&mut g.0, Duration::from_secs(10)).expect("child exits by itself");
    reap::reap(&mut g.0, Duration::from_secs(10)).expect("reaping a reaped child is Ok");
}

#[test]
fn repair5_run_within_reports_expiry_and_reaps() {
    let mut cmd = self_cmd("reap_support_child_blocks", "1");
    let program = cmd.get_program().to_string_lossy().into_owned();
    let err = reap::run_within(&mut cmd, Duration::from_millis(200)).expect_err("must expire");
    assert_eq!(err, format!("{program} did not finish within 200ms"));
}

#[test]
fn repair5_run_within_returns_success_status() {
    let mut cmd = self_cmd("reap_support_child_blocks", "none");
    let st = reap::run_within(&mut cmd, Duration::from_secs(30)).expect("child exits by itself");
    assert!(st.success(), "status: {st}");
}

#[test]
fn repair5_output_within_returns_stdout_and_stderr() {
    let mut cmd = self_cmd("reap_support_child_prints", "print");
    let out = reap::output_within(&mut cmd, Duration::from_secs(30)).expect("output");
    assert!(out.status.success(), "status: {}", out.status);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("REAP_MARK_STDOUT"), "stdout: {stdout}");
    assert!(stderr.contains("REAP_MARK_STDERR"), "stderr: {stderr}");
}

#[test]
fn repair5_output_within_reports_expiry() {
    let mut cmd = self_cmd("reap_support_child_blocks", "1");
    let program = cmd.get_program().to_string_lossy().into_owned();
    let err = reap::output_within(&mut cmd, Duration::from_millis(300)).expect_err("must expire");
    assert_eq!(err, format!("{program} did not finish within 300ms"));
}

/// 受け入れ条件 2: 子の終了後に孫が出力先を持ち続けても、pipe の EOF を待たずに戻る
/// （`wait_with_output()` ならこの孫が眠る間ずっと戻らない）。
#[test]
fn repair5_output_within_returns_when_descendant_holds_output() {
    let mut cmd = self_cmd("reap_support_child_leaves_holder", "holder");
    let start = std::time::Instant::now();
    let out = reap::output_within(&mut cmd, Duration::from_secs(30)).expect("output");
    assert!(out.status.success(), "status: {}", out.status);
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "returned late: {:?}",
        start.elapsed()
    );
}

#[test]
fn repair5_run_within_reports_spawn_failure() {
    let missing = std::env::temp_dir().join("fandhe-container-reap-support-no-such-program");
    let program = missing.to_string_lossy().into_owned();
    let mut cmd = Command::new(&missing);
    let err = reap::run_within(&mut cmd, Duration::from_secs(10)).expect_err("spawn must fail");
    assert!(
        err.starts_with(&format!("spawn {program} failed: ")),
        "unexpected message: {err}"
    );
}

const FLOOD_TEST: &str = "reap_support_child_floods";

/// 上限以下の出力は完全に返る。
#[test]
fn repair5_repair12_output_under_cap_is_returned_in_full() {
    let mut cmd = self_cmd(FLOOD_TEST, "flood:1000");
    // 子はテストハーネスの出力（"running 1 test" 等）も stdout に出すため、上限は十分大きく取る。
    let out = reap::output_within_capped(&mut cmd, Duration::from_secs(30), 1 << 20)
        .expect("small output");
    let n = out.stdout.iter().filter(|b| **b == b'x').count();
    assert_eq!(n, 1000);
}

/// 指摘 1: 上限を超えた出力は先頭だけを返さず `Err`（後続のパス漏れ等を見逃さない）。
#[test]
fn repair5_repair12_output_over_cap_is_err() {
    let mut cmd = self_cmd(FLOOD_TEST, "flood:100000");
    let program = cmd.get_program().to_string_lossy().into_owned();
    let err = reap::output_within_capped(&mut cmd, Duration::from_secs(30), 4096)
        .expect_err("over cap must fail");
    assert_eq!(
        err,
        format!("{program} stdout exceeded the 4096 byte capture cap")
    );
}

/// 指摘 3: 書き続ける子は上限で打ち切られ、保存量が上限付近で止まり、期限まで待たない。
#[test]
fn repair5_repair12_endless_output_is_cut_at_cap() {
    let mut cmd = self_cmd(FLOOD_TEST, "flood_forever");
    let program = cmd.get_program().to_string_lossy().into_owned();
    let start = std::time::Instant::now();
    let err = reap::output_within_capped(&mut cmd, Duration::from_secs(40), 64 * 1024)
        .expect_err("endless output must fail");
    assert_eq!(
        err,
        format!("{program} stdout exceeded the 65536 byte capture cap")
    );
    assert!(
        start.elapsed() < Duration::from_secs(20),
        "not cut early: {:?}",
        start.elapsed()
    );
}

/// 指摘 3: 上限超過で捨てた後、一時ファイルは残らない（spawn_captured 経路でも finish が Err）。
#[test]
fn repair5_repair12_captured_finish_rejects_over_cap_and_removes_files() {
    let mut cmd = self_cmd(FLOOD_TEST, "flood:50000");
    let (mut child, captured) =
        reap::spawn_captured_capped(&mut cmd, 1024).expect("spawn captured");
    let st = reap::wait_within(&mut child, Duration::from_secs(30)).expect("exit");
    let out_path = captured.out_path.clone();
    let err = captured.finish(st).expect_err("over cap");
    assert_eq!(err, "stdout exceeded the 1024 byte capture cap");
    assert!(!out_path.exists(), "temp file left: {}", out_path.display());
}

/// 指摘 2: 読み取りの失敗（存在しない・読めない）は空出力にせず `Err`。
#[test]
fn repair5_repair12_drain_reports_open_and_read_failure() {
    let dir = std::env::temp_dir();
    let missing = dir.join(format!("fc-reap-test-missing-{}", std::process::id()));
    let err = reap::drain_output_file(&missing, 1024).expect_err("missing file");
    assert!(
        err.starts_with(&format!("open output file {}: ", missing.display())),
        "unexpected message: {err}"
    );
    // ディレクトリは Unix では open が成功して read が失敗し、Windows では open が失敗する。どちらも `Err`。
    let sub = dir.join(format!("fc-reap-test-dir-{}", std::process::id()));
    std::fs::create_dir_all(&sub).expect("mkdir");
    let err = reap::drain_output_file(&sub, 1024);
    let _ = std::fs::remove_dir(&sub);
    let err = err.expect_err("directory is not readable as a file");
    assert!(
        err.starts_with(&format!("open output file {}: ", sub.display()))
            || err.starts_with(&format!("read output file {}: ", sub.display())),
        "unexpected message: {err}"
    );
}

/// P1: 子が終了した後も出力先へ書き続ける孫は、`finish` の前にグループごと止められる。
/// 孫の書き込み先は同じ inode のため、止まらなければ削除後も増え続ける。止めたことは、`finish` の後に孫の
/// プロセスが居なくなること（`/proc` で pid が消える）で確かめる。
#[cfg(target_os = "linux")]
#[test]
fn repair5_repair12_finish_kills_descendant_that_keeps_writing() {
    let mut cmd = self_cmd("reap_support_child_leaves_flooder", "holder_flood");
    let (mut child, captured) =
        reap::spawn_captured_capped(&mut cmd, 1 << 30).expect("spawn captured");
    let pgid = child.id();
    let st = reap::wait_within(&mut child, Duration::from_secs(30)).expect("child exit");
    // 孫が同じグループに居る（子の pid を pgid とするメンバーが残っている）ことを確認する。
    assert!(
        group_members(pgid) >= 1,
        "no flooding grandchild in group {pgid}"
    );
    let out_path = captured.out_path.clone();
    let _ = captured.finish(st);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while group_members(pgid) > 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(group_members(pgid), 0, "grandchild survived finish");
    assert!(!out_path.exists());
}

/// プロセスグループ `pgid` のメンバー数（/proc/<pid>/stat の第 5 フィールド pgrp で数える。ゾンビは除く）。
#[cfg(target_os = "linux")]
fn group_members(pgid: u32) -> usize {
    let mut n = 0;
    for e in std::fs::read_dir("/proc").expect("read /proc").flatten() {
        let Ok(stat) = std::fs::read_to_string(e.path().join("stat")) else {
            continue;
        };
        // comm は括弧で囲まれ空白を含みうるため、最後の ')' の後ろから数える: state ppid pgrp ...
        let Some(rest) = stat.rsplit_once(')').map(|(_, r)| r) else {
            continue;
        };
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.first() != Some(&"Z") && f.get(2).and_then(|v| v.parse::<u32>().ok()) == Some(pgid) {
            n += 1;
        }
    }
    n
}

/// P2: `spawn_captured` の待機（`Captured::wait_within`）でも保存量を監視し、書き続ける子を期限前に `Err` にする。
#[test]
fn repair5_repair12_captured_wait_cuts_endless_output_before_deadline() {
    let mut cmd = self_cmd(FLOOD_TEST, "flood_forever");
    let (mut child, captured) =
        reap::spawn_captured_capped(&mut cmd, 64 * 1024).expect("spawn captured");
    let start = std::time::Instant::now();
    let err = captured
        .wait_within(&mut child, Duration::from_secs(40))
        .expect_err("endless output must fail");
    assert_eq!(err, "stdout exceeded the 65536 byte capture cap");
    assert!(
        start.elapsed() < Duration::from_secs(20),
        "not cut early: {:?}",
        start.elapsed()
    );
    assert!(
        child.try_wait().expect("try_wait").is_some(),
        "child not reaped"
    );
    let out_path = captured.out_path.clone();
    captured.discard().expect("discard after kill");
    assert!(!out_path.exists());
}

/// kill の引数形式（`group_kill_arg_forms`。Linux は `--` つきだけ、BSD 系は `--` なしも試す）で、すでに空のグループは成功扱いで、
/// 生きているグループは実際に止まる。macOS でも同じ試験が通ること（`--` を pid と誤解する kill への対応）を見る。
#[cfg(unix)]
#[test]
fn repair5_repair12_group_kill_succeeds_for_live_and_empty_groups() {
    // 生きているグループ: 眠る子を止める。
    let mut cmd = self_cmd("reap_support_child_blocks", "1");
    let (mut child, captured) = reap::spawn_captured_capped(&mut cmd, 1 << 20).expect("spawn");
    std::thread::sleep(Duration::from_millis(100));
    captured.discard().expect("kill live group");
    let st = reap::wait_within(&mut child, Duration::from_secs(10)).expect("child stopped");
    assert_eq!(st.signal(), Some(9));
    // 空のグループ（子はすでに回収済み）: ESRCH は成功扱い。
    let mut cmd = self_cmd("reap_support_child_blocks", "");
    let (mut child, captured) = reap::spawn_captured_capped(&mut cmd, 1 << 20).expect("spawn");
    let st = reap::wait_within(&mut child, Duration::from_secs(30)).expect("exit");
    let out = captured.finish(st).expect("empty group is not an error");
    assert!(out.status.success());
}

/// #3505・#5594・REPAIR-5・REPAIR-12: グループ kill の引数形式。Linux では `-KILL -- -<pgid>` の 1 形式だけを使う。
/// `--` なしは使わない（ubuntu-24.04 の procps `2:4.0.4-4ubuntu3.3` は `-s KILL -12706` を `kill(-1, SIGKILL)` として
/// 発行する）。BSD 系だけ `--` なしを次に試す。0・1 は自分のグループと全プロセスなので、引数を作らない。
#[cfg(unix)]
#[test]
fn repair5_3505_group_kill_arg_forms_keep_double_dash_on_linux() {
    for pgid in [2_u32, 93, 12_706, 17_898, 2_706, 99_999, 1_048_576] {
        let target = format!("-{pgid}");
        let forms = reap::group_kill_arg_forms(pgid);
        let expected: &[&[&str]] = if cfg!(target_os = "linux") {
            &[&["-KILL", "--", &target]]
        } else {
            &[&["-s", "KILL", "--", &target], &["-s", "KILL", &target]]
        };
        assert_eq!(forms, expected, "pgid={pgid}");
    }
    for pgid in [0, 1] {
        assert!(reap::group_kill_arg_forms(pgid).is_empty(), "pgid={pgid}");
    }
}

/// #5594・#3505・REPAIR-5・REPAIR-12: OS の `kill` が、小さい pgid も大きい pgid もグループとして解釈する。
/// シグナル 0（存在の確認だけ）で呼ぶので、どのプロセスにも届かない。
///
/// - 2〜93: グループの有無に応じて、成功・ESRCH・EPERM のどれか。シグナルの指定と取り違えると、使い方の表示で落ちる
/// - 14194305: pid の上限（2^22）を超えて存在しえないので、必ず ESRCH。先頭の桁だけを読むと `kill(-1)` が成功して落ちる
#[cfg(target_os = "linux")]
#[test]
fn repair5_5594_kill_reads_every_pgid_as_a_group() {
    for pgid in (2..=93).chain([14_194_305]) {
        let forms = reap::group_signal_arg_forms("0", pgid);
        assert_eq!(forms.len(), 1, "pgid={pgid}");
        let mut cmd = Command::new("/bin/kill");
        cmd.args(&forms[0]).env_clear();
        let out = reap::output_within(&mut cmd, Duration::from_secs(30)).expect("run kill");
        let err = String::from_utf8_lossy(&out.stderr);
        let missing = err.contains("No such process");
        let seen = out.status.success() || err.contains("Operation not permitted");
        assert!(missing || (seen && pgid <= 93), "pgid={pgid}: {err}");
    }
}

/// #5594・REPAIR-12: 期限切れの後にグループを止められなければ、その理由が `output_within` の `Err` に残る。
#[test]
fn repair5_5594_expiry_message_keeps_the_group_kill_failure() {
    let within = Duration::from_secs(1);
    let msg = |e: &str| reap::output_wait_err("sh", 42, within, e);
    assert_eq!(
        msg("child 42 did not exit within 1s"),
        "sh did not finish within 1s"
    );
    assert_eq!(
        msg("child 42 did not exit within 1s; kill process group 42 failed: usage"),
        "sh did not finish within 1s; kill process group 42 failed: usage"
    );
    // 上限超過の後の停止が `kill` の期限切れで失敗しても、期限切れとは言い換えない。
    assert_eq!(
        msg(
            "stdout exceeded 9 bytes; kill process group 42 failed: child 43 did not exit within 10s"
        ),
        "sh stdout exceeded 9 bytes; kill process group 42 failed: child 43 did not exit within 10s"
    );
}

/// Windows の既定方式（pipe と読み手スレッド）。Unix でも明示指定で同じ経路を試す（REPAIR-5・REPAIR-12）。
#[test]
fn repair5_repair12_pipe_mode_returns_output_under_cap() {
    let mut cmd = self_cmd(FLOOD_TEST, "flood:1000");
    let out = reap::output_within_mode(
        &mut cmd,
        Duration::from_secs(30),
        1 << 20,
        reap::CaptureMode::Pipes,
    )
    .expect("small output");
    assert_eq!(out.stdout.iter().filter(|b| **b == b'x').count(), 1000);
    assert!(out.status.success());
}

#[test]
fn repair5_repair12_pipe_mode_cuts_endless_output_at_cap() {
    let mut cmd = self_cmd(FLOOD_TEST, "flood_forever");
    let program = cmd.get_program().to_string_lossy().into_owned();
    let start = std::time::Instant::now();
    let err = reap::output_within_mode(
        &mut cmd,
        Duration::from_secs(40),
        64 * 1024,
        reap::CaptureMode::Pipes,
    )
    .expect_err("endless output must fail");
    // 子が先に終わっても（読み手の閉鎖で書き込みエラー）、終了の検出時に上限超過を確かめて同じ文言にする。
    assert_eq!(
        err,
        format!("{program} stdout exceeded the 65536 byte capture cap")
    );
    assert!(
        start.elapsed() < Duration::from_secs(20),
        "not cut early: {:?}",
        start.elapsed()
    );
}

/// pipe を握ったままの孫が居ても、EOF 待ちは猶予（2 秒）で切り上げて戻り、子の出力は失わない。
#[test]
fn repair5_repair12_pipe_mode_returns_when_descendant_holds_pipe() {
    let mut cmd = self_cmd("reap_support_child_leaves_holder", "holder");
    let start = std::time::Instant::now();
    let out = reap::output_within_mode(
        &mut cmd,
        Duration::from_secs(30),
        1 << 20,
        reap::CaptureMode::Pipes,
    )
    .expect("output");
    assert!(out.status.success(), "status: {}", out.status);
    assert!(
        start.elapsed() < Duration::from_secs(8),
        "returned late: {:?}",
        start.elapsed()
    );
}

/// 孫が書き続けても、読み手が上限で pipe を閉じるため待機中に `Err` になる（保存量は増えない）。
#[test]
fn repair5_repair12_pipe_mode_descendant_flood_is_cut() {
    let mut cmd = self_cmd("reap_support_child_leaves_flooder", "holder_flood");
    let err = reap::output_within_mode(
        &mut cmd,
        Duration::from_secs(40),
        64 * 1024,
        reap::CaptureMode::Pipes,
    );
    // 子は孫を残してすぐ終わる。孫の書き込みが上限を超える前に子の終了を見れば Ok、先に超えれば Err。
    // どちらでも保存量は上限以下で、戻りは期限より十分前。Ok の場合は出力が上限以下であることを確かめる。
    match err {
        Ok(out) => assert!(out.stdout.len() <= 64 * 1024),
        Err(e) => assert!(e.contains("exceeded the 65536 byte capture cap"), "{e}"),
    }
}

/// 検出経路によらず上限超過の文言は 1 通り（子が出力後すぐ終了する場面を、ファイル・pipe の両方式で）。
/// `flood:N` は N バイトを書いて直ちに終わるため、終了の検出と上限超過が同じポーリングに重なる。
#[test]
fn repair5_repair12_over_cap_error_is_same_when_child_exits_immediately() {
    for mode in [reap::CaptureMode::Files, reap::CaptureMode::Pipes] {
        for _ in 0..5 {
            let mut cmd = self_cmd(FLOOD_TEST, "flood:200000");
            let program = cmd.get_program().to_string_lossy().into_owned();
            let err = reap::output_within_mode(&mut cmd, Duration::from_secs(30), 4096, mode)
                .expect_err("over cap must fail");
            assert_eq!(
                err,
                format!("{program} stdout exceeded the 4096 byte capture cap"),
                "mode {mode:?}"
            );
        }
    }
}

/// Pipes 方式でも `finish` の上限超過の文言は Files 方式・`check_cap` と同じ（Windows の既定方式の文言差を
/// Linux でも検出する）。
#[test]
fn repair5_repair12_pipe_mode_captured_finish_rejects_over_cap() {
    let mut cmd = self_cmd(FLOOD_TEST, "flood:50000");
    let (mut child, captured) =
        reap::spawn_captured_mode(&mut cmd, 1024, reap::CaptureMode::Pipes).expect("spawn");
    let st = reap::wait_within(&mut child, Duration::from_secs(30));
    // 読み手の閉鎖で子が書き込みエラーになる場合があるため、終了の様子（成功・失敗）は問わず finish を見る。
    let st = st.expect("exit");
    let err = captured.finish(st).expect_err("over cap");
    assert_eq!(err, "stdout exceeded the 1024 byte capture cap");
}

/// EOF 待ちの猶予は 1 回の操作で合計 1 回: 孫が pipe を握ったままでも、`wait_within` で待った後の
/// `wait_finished` は残り時間だけで戻る（合計で猶予 2 秒 + 余裕以下）。
#[cfg(unix)]
#[test]
fn repair5_repair12_pipe_grace_is_shared_across_waits() {
    let mut cmd = self_cmd("reap_support_child_leaves_holder", "holder");
    let (mut child, captured) =
        reap::spawn_captured_mode(&mut cmd, 1 << 20, reap::CaptureMode::Pipes).expect("spawn");
    let start = std::time::Instant::now();
    captured
        .wait_within(&mut child, Duration::from_secs(30))
        .expect("exit");
    let pipes = captured.pipes.as_ref().expect("pipe mode");
    pipes.wait_finished();
    pipes.wait_finished();
    let el = start.elapsed();
    assert!(
        el < Duration::from_millis(3500),
        "grace waited twice: {el:?}"
    );
    captured.discard().expect("discard");
}

/// 孫の居ないグループは、直接の子の回収後に空になる（ESRCH）ので、後始末がどの OS でも `Ok` になる
/// （macOS で一時的に EPERM でも、空になるまでの有界な再試行で `Ok`。REPAIR-5）。終了済みで未回収の間を作り、
/// 回収（`wait_within`）の後に `discard` する順序を固定する。
#[cfg(unix)]
#[test]
fn repair5_repair12_group_kill_of_empty_group_after_child_reaped_is_ok() {
    for mode in [reap::CaptureMode::Files, reap::CaptureMode::Pipes] {
        let mut cmd = self_cmd("reap_support_child_blocks", "");
        let (mut child, captured) =
            reap::spawn_captured_mode(&mut cmd, 1 << 20, mode).expect("spawn");
        // 終了済みだが未回収（ゾンビ）の時間を作ってから、wait_within（try_wait）で回収させる。
        std::thread::sleep(Duration::from_millis(300));
        captured
            .wait_within(&mut child, Duration::from_secs(30))
            .expect("exit");
        captured.discard().expect("discard after reaped child");
    }
}

/// 判定の契約（REPAIR-5・REPAIR-12）: 回収済みの EPERM は有界に再試行して、空（ESRCH）になれば `Ok`。
#[test]
fn repair5_repair12_kill_eperm_then_gone_is_ok_when_child_reaped() {
    let mut seq = vec![
        reap::KillOnce::Eperm("a".into()),
        reap::KillOnce::Eperm("b".into()),
        reap::KillOnce::Gone,
    ]
    .into_iter();
    let mut calls = 0;
    let r = reap::kill_group_with(
        42,
        true,
        Duration::from_millis(1),
        Duration::from_secs(5),
        &mut || {
            calls += 1;
            seq.next().expect("no extra call")
        },
    );
    assert_eq!(r, Ok(()));
    assert_eq!(calls, 3);
}

/// 上限まで EPERM が続けば `Err`（最後の記録を含む）。生存する孫を残したまま成功扱いにしない。
#[test]
fn repair5_repair12_kill_eperm_until_deadline_is_err_with_last_record() {
    let mut calls = 0u32;
    let r = reap::kill_group_with(
        42,
        true,
        Duration::from_millis(5),
        Duration::from_millis(100),
        &mut || {
            calls += 1;
            reap::KillOnce::Eperm(format!("record {calls}"))
        },
    );
    let err = r.expect_err("persistent EPERM must fail");
    assert!(calls >= 2, "must retry: {calls}");
    assert_eq!(
        err,
        format!(
            "kill process group 42 failed with EPERM (still after retries; a live descendant may remain): record {calls}"
        )
    );
}

/// 子が未回収のときの EPERM は再試行せず即 `Err`。それ以外の失敗も即 `Err`。
#[test]
fn repair5_repair12_kill_eperm_unreaped_and_other_failures_are_immediate_errors() {
    let mut calls = 0;
    let r = reap::kill_group_with(
        7,
        false,
        Duration::from_millis(1),
        Duration::from_secs(5),
        &mut || {
            calls += 1;
            reap::KillOnce::Eperm("denied".into())
        },
    );
    assert_eq!(
        r,
        Err("kill process group 7 failed with EPERM: denied".to_string())
    );
    assert_eq!(calls, 1);
    let r = reap::kill_group_with(
        7,
        true,
        Duration::from_millis(1),
        Duration::from_secs(5),
        &mut || reap::KillOnce::Failed("boom".into()),
    );
    assert_eq!(r, Err("kill process group 7 failed: boom".to_string()));
}

/// `flood_forever` の書き込み速度の上限（REPAIR-5・REPAIR-12・#3504）: 約 1 秒で書く量は 4 KiB 以上
/// 4 MiB 以下（理論上限は 1 秒 500 回 x 4 KiB = 約 2 MiB）。上限を外すと数百 MiB に達する。
#[cfg(unix)]
#[test]
fn repair5_repair12_flood_forever_write_rate_is_bounded() {
    let mut cmd = self_cmd(FLOOD_TEST, "flood_forever");
    let (mut child, captured) =
        reap::spawn_captured_capped(&mut cmd, 1 << 30).expect("spawn captured");
    std::thread::sleep(Duration::from_secs(1));
    let size = std::fs::metadata(&captured.out_path).map(|m| m.len());
    // 先に後始末して、書き続ける子を残さない。
    // 期限つきで kill・回収する（REPAIR-5）。失敗しても discard を先に済ませてから表に出す。
    let reaped = reap::reap(&mut child, reap::reap_within());
    let discarded = captured.discard();
    reaped.expect("reap flooding child");
    discarded.expect("discard");
    let size = size.expect("metadata");
    assert!(
        (4096..=4 << 20).contains(&size),
        "write rate out of bounds: {size} bytes in about 1s"
    );
}

/// `finish` / `discard` を経ずに drop された `Captured` は、書き続ける孫のグループを kill し、一時ファイルを
/// 残さない（REPAIR-5・REPAIR-12・#3504）。
#[cfg(target_os = "linux")]
#[test]
fn repair5_repair12_captured_drop_without_finish_kills_group_and_removes_files() {
    let mut cmd = self_cmd("reap_support_child_leaves_flooder", "holder_flood");
    let (mut child, captured) =
        reap::spawn_captured_capped(&mut cmd, 1 << 30).expect("spawn captured");
    let pgid = child.id();
    let (out_path, err_path) = (captured.out_path.clone(), captured.err_path.clone());
    let st = reap::wait_within(&mut child, Duration::from_secs(30)).expect("child exit");
    assert!(st.success(), "child status: {st:?}");
    assert!(
        group_members(pgid) >= 1,
        "no flooding grandchild in group {pgid}"
    );
    drop(captured);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while group_members(pgid) > 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(group_members(pgid), 0, "grandchild survived drop");
    assert!(
        !out_path.exists(),
        "stdout file left: {}",
        out_path.display()
    );
    assert!(
        !err_path.exists(),
        "stderr file left: {}",
        err_path.display()
    );
}

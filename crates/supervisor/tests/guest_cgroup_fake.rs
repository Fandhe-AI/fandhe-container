//! ゲスト向けモード（`--guest-cgroup`）の起動を、偽の cgroup ツリーと supervisor の実バイナリで通す結合試験（MAC-4・CORE-3・
//! REPAIR-12）。
//!
//! core の feature `cgroup-root-test-support` で cgroup ルートと自プロセスの cgroup を一時ディレクトリへ差し替える。
//! 環境変数はこのプロセスで書き換えられないため、試験は自分自身を環境つきで起動し直し（`INNER_ENV`）、内側で
//! `start_guest_with_options` を呼ぶ。spawn する supervisor へは `start_client` が同じ変数を渡す。
//!
//! 偽ツリーの限界: mkdir したスコープには `cgroup.procs` が無く supervisor の移動は失敗し、`cgroup.*` の通常ファイルを
//! 持つスコープは `rmdir` できない。そのため「delete でスコープが消える」「起動失敗でスコープを回収する」は実機確認
//! （#2282）で確かめ、ここでは作成・拒否・回収の失敗の報告を照合する。

#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use fandhe_container_core::traits::{ContainerId, ErrorCode};
use fandhe_container_supervisor::start_client::{
    GUEST_MODE_OUTSIDE_GUEST_MESSAGE, GuestSupervisorLaunch, StartOptions, start_guest_with_options,
};

const ROOT_ENV: &str = "FANDHE_CONTAINER_TEST_CGROUP_ROOT";
const SELF_ENV: &str = "FANDHE_CONTAINER_TEST_CGROUP_SELF";
/// 内側の実行の目印（値は状態ルート）。
const INNER_ENV: &str = "FANDHE_CONTAINER_TEST_GUEST_INNER_ROOT";
/// 子を待つ上限（REPAIR-5）。
const CHILD_TIMEOUT: Duration = Duration::from_secs(60);
const SUPERVISOR: &str = env!("CARGO_BIN_EXE_fandhe-container-supervisor");
const ID: &str = "guest1";

/// MAC-4・CORE-3: ゲスト内 CLI の cgroup からの起動で、偽ツリーに `fc-<id>` が作られ、supervisor の移動の失敗に
/// 回収の失敗（スコープを開けない）が `; cleanup also failed:` で足される。ゲスト外の cgroup からは spawn せず拒否する。
#[test]
fn mac4_core3_guest_start_creates_scope_and_reports_kept_scope_on_fake_tree() {
    let base = std::env::temp_dir().join(format!("fandhe-guest-fake-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let cg = base.join("cg");
    let parent = cg.join("fandhe/containers");
    fs::create_dir_all(&parent).unwrap();
    let state = base.join("state");
    fs::create_dir_all(&state).unwrap();

    let out = run_inner(&cg, "/fandhe/cli", &state);
    assert_eq!(
        (out.status.code(), result_line(&out)),
        (
            Some(0),
            Some(format!("result code={:?} kept=true", ErrorCode::NotFound))
        ),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    let scope = parent.join(format!("fc-{ID}"));
    assert!(scope.is_dir(), "the guest container scope was not created");
    assert_eq!(fs::read_dir(&scope).unwrap().count(), 0);

    fs::remove_dir(&scope).unwrap();
    let out = run_inner(&cg, "/user.slice/x.scope", &state);
    assert_eq!(
        (out.status.code(), result_line(&out)),
        (
            Some(0),
            Some(format!(
                "result code={:?} message={GUEST_MODE_OUTSIDE_GUEST_MESSAGE}",
                ErrorCode::FailedPrecondition
            ))
        )
    );
    assert!(
        !scope.exists(),
        "no supervisor may run outside the guest cli cgroup"
    );

    fs::remove_dir_all(&base).unwrap();
}

/// 内側: `INNER_ENV` があるときだけ、`start_guest_with_options` の結果を 1 行で出す（外側が照合する）。
#[test]
fn inner_guest_start() {
    let Some(root) = std::env::var_os(INNER_ENV) else {
        return;
    };
    let id = ContainerId::new(ID).unwrap();
    let r = GuestSupervisorLaunch::resolve_beside(Path::new(SUPERVISOR)).and_then(|launch| {
        let (r, child) = start_guest_with_options(
            &launch,
            Path::new(&root),
            &StartOptions::new(),
            &id,
            CHILD_TIMEOUT,
        );
        drop(child);
        r.map(|_| ())
    });
    let e = r.expect_err("the start must fail on the fake tree");
    match e.message().split_once("; cleanup also failed: ") {
        Some((_, kept)) => {
            assert_eq!(kept, "guest container scope kept: failed to open it");
            println!("result code={:?} kept=true", e.code());
        }
        None => println!("result code={:?} message={}", e.code(), e.message()),
    }
}

/// MAC-4・CORE-3: supervisor の実バイナリは `--guest-cgroup` に値を付けた形と重複を `INVALID_ARGUMENT` で拒む。
#[test]
fn mac4_core3_supervisor_rejects_malformed_guest_cgroup() {
    for args in [
        &["start", "--guest-cgroup=1", "--root", "/r", ID][..],
        &[
            "start",
            "--guest-cgroup",
            "--guest-cgroup",
            "--root",
            "/r",
            ID,
        ][..],
    ] {
        let out = wait(
            Command::new(SUPERVISOR)
                .args(args)
                .env_remove(ROOT_ENV)
                .env_remove(SELF_ENV),
        );
        let line = stdout(&out);
        assert!(
            line.contains("INVALID_ARGUMENT"),
            "{args:?}: status={:?} stdout={line:?}",
            out.status.code()
        );
    }
}

fn run_inner(cg: &Path, self_cgroup: &str, state: &PathBuf) -> Output {
    wait(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "inner_guest_start",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ROOT_ENV, cg)
            .env(SELF_ENV, self_cgroup)
            .env(INNER_ENV, state),
    )
}

/// 期限つきで待つ（REPAIR-5。出力は小さく pipe は詰まらない）。
fn wait(cmd: &mut Command) -> Output {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + CHILD_TIMEOUT;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child did not exit within {CHILD_TIMEOUT:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

/// 内側の出力の `result code=` からの部分（libtest が同じ行の頭に試験名を出す）。
fn result_line(out: &Output) -> Option<String> {
    stdout(out)
        .lines()
        .find_map(|l| l.find("result code=").map(|i| l[i..].to_owned()))
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

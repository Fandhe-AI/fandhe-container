//! ゲスト向けモード（`--guest-cgroup`）の、実 cgroup では作れない拒否を偽の cgroup ツリーと supervisor の実バイナリで
//! 照合する結合試験（MAC-4・CORE-3・REPAIR-12）。起動・delete・回収・回復は実 cgroup の `crates/cli/tests/guest_scope_real.rs`。
//!
//! core の feature `cgroup-root-test-support` で cgroup ルートと自プロセスの cgroup を一時ディレクトリへ差し替える。
//! 環境変数はこのプロセスで書き換えられないため、試験は自分自身を環境つきで起動し直し（`INNER_ENV`）、内側で
//! `start_guest_with_options` を呼ぶ。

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
/// 内側で supervisor を探す CLI のパス（省略時は supervisor の実バイナリの隣）。
const INNER_EXE_ENV: &str = "FANDHE_CONTAINER_TEST_GUEST_INNER_EXE";
/// 子を待つ上限（REPAIR-5）。
const CHILD_TIMEOUT: Duration = Duration::from_secs(60);
const SUPERVISOR: &str = env!("CARGO_BIN_EXE_fandhe-container-supervisor");
const ID: &str = "guest1";

/// MAC-4・CORE-3: ゲスト内 CLI の cgroup（`/fandhe/cli`）の外からの起動は、supervisor を spawn せず拒否する。
#[test]
fn mac4_core3_guest_start_outside_guest_cli_cgroup_is_rejected_on_fake_tree() {
    let base = std::env::temp_dir().join(format!("fandhe-guest-fake-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let cg = base.join("cg");
    let parent = cg.join("fandhe/containers");
    fs::create_dir_all(&parent).unwrap();
    let state = base.join("state");
    fs::create_dir_all(&state).unwrap();

    let out = run_inner(&cg, "/user.slice/x.scope", &state);
    assert_eq!(
        (out.status.code(), result_line(&out)),
        (
            Some(0),
            Some(format!(
                "result code={:?} message={GUEST_MODE_OUTSIDE_GUEST_MESSAGE}",
                ErrorCode::FailedPrecondition
            ))
        ),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !parent.join(format!("fc-{ID}")).exists(),
        "no supervisor may run outside the guest cli cgroup"
    );

    fs::remove_dir_all(&base).unwrap();
}

/// MAC-4・CORE-3: 公開の入口で spawn 自体が失敗したら、回収の文言を足さず元の code と message を返す。
/// 実行ビットの無い supervisor を置き、`resolve_beside` を通したうえで `execve` を `EACCES` で失敗させる。
#[test]
fn mac4_5265_guest_spawn_failure_keeps_the_original_error_on_fake_tree() {
    use std::os::unix::fs::PermissionsExt;

    let base = std::env::temp_dir().join(format!("fandhe-guest-spawn-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let cg = base.join("cg");
    fs::create_dir_all(cg.join("fandhe/containers")).unwrap();
    fs::create_dir_all(cg.join("fandhe/cli")).unwrap();
    let state = base.join("state");
    fs::create_dir_all(&state).unwrap();
    let bin = base.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let supervisor = bin.join("fandhe-container-supervisor");
    fs::write(&supervisor, b"").unwrap();
    fs::set_permissions(&supervisor, fs::Permissions::from_mode(0o644)).unwrap();

    let out = wait(
        inner_command(&cg, "/fandhe/cli", &state).env(INNER_EXE_ENV, bin.join("fandhe-container")),
    );
    assert_eq!(
        (out.status.code(), result_line(&out)),
        (
            Some(0),
            Some(format!(
                "result code={:?} message=failed to spawn the supervisor: permission denied",
                ErrorCode::Internal
            ))
        ),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        String::from_utf8_lossy(&out.stderr)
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
    let exe =
        std::env::var_os(INNER_EXE_ENV).map_or_else(|| PathBuf::from(SUPERVISOR), PathBuf::from);
    let r = GuestSupervisorLaunch::resolve_beside(&exe).and_then(|launch| {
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
    println!("result code={:?} message={}", e.code(), e.message());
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
    wait(&mut inner_command(cg, self_cgroup, state))
}

fn inner_command(cg: &Path, self_cgroup: &str, state: &PathBuf) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args([
        "--exact",
        "inner_guest_start",
        "--nocapture",
        "--test-threads=1",
    ])
    .env(ROOT_ENV, cg)
    .env(SELF_ENV, self_cgroup)
    .env(INNER_ENV, state);
    cmd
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

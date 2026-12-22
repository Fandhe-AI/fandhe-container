//! ビルドされた `fandhe-container-plugin-cri` を起動する結合試験（TASK-114.1・#457・PLUG-1）。
//!
//! 絶対パスで起動し（PATH 探索なし）、環境は `env_clear()`。子の待機は期限つき（REPAIR-5）。

#[path = "../../core/tests/support/reap.rs"]
mod reap;

use std::process::Command;
use std::time::Duration;

// 予測できる名前を消さずに排他作成する補助（REPAIR-12・#3479）。
#[cfg(target_os = "linux")]
#[path = "../../net/tests/support/exclusive_dir.rs"]
mod exclusive_dir;

#[cfg(target_os = "linux")]
#[path = "../../core/tests/support/nproc_limit.rs"]
mod nproc_limit;

const BIN: &str = env!("CARGO_BIN_EXE_fandhe-container-plugin-cri");
const DEADLINE: Duration = Duration::from_secs(10);

struct Out {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run(args: &[&str]) -> Out {
    run_inner(args, None)
}

/// `production()` が状態ルートを解決できるよう `XDG_RUNTIME_DIR` を与えて起動する。
#[cfg(target_os = "linux")]
fn run_with_env(args: &[&str], xdg: &std::path::Path) -> Out {
    run_inner(args, Some(xdg.to_path_buf()))
}

fn run_inner(args: &[&str], xdg: Option<std::path::PathBuf>) -> Out {
    let mut cmd = Command::new(BIN);
    cmd.args(args).env_clear();
    if let Some(x) = xdg {
        cmd.env("XDG_RUNTIME_DIR", x);
    }
    // spawn・期限・出力回収を一括で期限つきにする。孫が pipe を持ち続けても戻る（REPAIR-5・#3409）。
    let o =
        reap::output_within(&mut cmd, DEADLINE).unwrap_or_else(|e| panic!("plugin binary: {e}"));
    Out {
        code: o.status.code(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

#[test]
fn help_exits_zero_with_usage() {
    let o = run(&["--help"]);
    assert_eq!(o.code, Some(0));
    assert_eq!(
        o.stdout,
        "usage: fandhe-container-plugin-cri [--help] | --socket <PATH> [--streaming-bind <ADDR>] [--streaming-allow-external] [--streaming-advertise <IP>] [--op-stats-file <PATH>]\n"
    );
    assert_eq!(o.stderr, "");
}

#[test]
fn no_args_exits_one_unimplemented() {
    let o = run(&[]);
    assert_eq!(o.code, Some(1));
    assert_eq!(
        o.stderr,
        "error: UNIMPLEMENTED: default socket path is not defined yet; pass --socket <PATH>\n"
    );
    assert_eq!(o.stdout, "");
}

#[test]
fn unknown_flag_exits_two_without_echoing_value() {
    let o = run(&["--bogus"]);
    assert_eq!(o.code, Some(2));
    assert_eq!(o.stderr, "error: INVALID_ARGUMENT: unexpected argument\n");
    assert!(!o.stderr.contains("bogus"));
    assert_eq!(o.stdout, "");
}

/// 相対パスの `--socket` は InvalidArgument（終了コード 2）で、パスを echo しない。
#[test]
fn relative_socket_exits_two_without_echoing_path() {
    let o = run(&["--socket", "rel/secret.sock"]);
    assert_eq!(o.code, Some(2));
    assert_eq!(
        o.stderr,
        "error: INVALID_ARGUMENT: invalid --socket argument\n"
    );
    assert!(!o.stderr.contains("secret"));
    assert_eq!(o.stdout, "");
}

/// CRI-6・REPAIR-3・#4110: 不正な `--streaming-*` は終了コード 2・固定文言・値の非エコーで、socket を作らない。
#[cfg(unix)]
#[test]
fn invalid_streaming_args_exit_two_without_echoing_value() {
    for (extra, secret) in [
        (vec!["--streaming-bind=0.0.0.0:0"], "0.0.0.0"),
        (vec!["--streaming-bind=not-an-addr"], "not-an-addr"),
        (
            vec!["--streaming-bind=0.0.0.0:0", "--streaming-allow-external"],
            "0.0.0.0",
        ),
    ] {
        let mut args = vec!["--socket", "/nonexistent-4110/s.sock"];
        args.extend(extra.iter().copied());
        let o = run(&args);
        assert_eq!(o.code, Some(2), "args: {args:?}");
        assert_eq!(
            o.stderr, "error: INVALID_ARGUMENT: invalid --streaming-* argument\n",
            "args: {args:?}"
        );
        assert!(!o.stderr.contains(secret));
        assert_eq!(o.stdout, "");
    }
}

/// 配置ディレクトリが 0700 でない socket パスは bind が失敗して終了コード 1（fail-closed）。パスを echo しない。
#[cfg(target_os = "linux")]
#[test]
fn insecure_socket_dir_exits_one_without_echoing_path() {
    use std::os::unix::fs::PermissionsExt as _;
    // 予測できる名前を消さずに排他作成し、drop で自分の分だけ消す（REPAIR-12・#3479）。
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let dir = Guard(exclusive_dir::create("fcpc-insecure").expect("mkdir"));
    // 排他作成は 0700。umask に依らず 0755 にする（安全でない配置ディレクトリの再現）。
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let xdg = Guard(exclusive_dir::create("fcpc-xdg").expect("mkdir xdg"));
    let sock = dir.0.join("s.sock");
    let o = run_with_env(&["--socket", sock.to_str().expect("utf8")], &xdg.0);
    assert_eq!(o.code, Some(1));
    assert!(o.stderr.starts_with("error: "), "stderr: {}", o.stderr);
    assert!(!o.stderr.contains("fcpc-insecure"));
    assert_eq!(o.stdout, "");
}

/// SEC-4・REPAIR-4・#5732: 監査の記録経路を用意できないときの 1 行。記録先がディレクトリなら従来の文言のまま、
/// プロセス数の上限で helper を fork できなければ、末尾に副原因が付く。どちらも socket を作る前に終了コード 1。
#[cfg(target_os = "linux")]
#[test]
fn sec4_5732_audit_log_failure_names_the_fork_limit() {
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let run_in = |xdg: &std::path::Path, mut cmd: Command| {
        let sock = xdg.join("s.sock");
        cmd.arg("--socket").arg(&sock).env_clear();
        cmd.env("XDG_RUNTIME_DIR", xdg);
        let o = reap::output_within(&mut cmd, DEADLINE)
            .unwrap_or_else(|e| panic!("plugin binary: {e}"));
        assert!(!sock.exists());
        assert!(o.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
        (o.status.code(), stderr)
    };

    let xdg = Guard(exclusive_dir::create("fcpc-5732d").expect("mkdir xdg"));
    let root = xdg.0.join("fandhe-container");
    exclusive_dir_child(&root);
    std::fs::create_dir(root.join("@audit.log")).expect("a directory as the audit log");
    assert_eq!(
        run_in(&xdg.0, Command::new(BIN)),
        (
            Some(1),
            "error: INTERNAL: failed to open the audit log\n".to_owned()
        )
    );

    if nproc_limit::skip_if_exempt("sec4_5732_audit_log_failure_names_the_fork_limit") {
        return;
    }
    nproc_limit::require_prlimit();
    let xdg = Guard(exclusive_dir::create("fcpc-5732f").expect("mkdir xdg"));
    // 上限は起動するプログラムだけに掛かる（試験自身の上限は変えない）。
    let mut limited = Command::new("prlimit");
    limited.args(["--nproc=1:", BIN]);
    assert_eq!(
        run_in(&xdg.0, limited),
        (
            Some(1),
            "error: UNAVAILABLE: failed to open the audit log (primary: isolation_fork_again)\n"
                .to_owned()
        )
    );
}

/// 本人だけが書ける（0700）ディレクトリを新しく作る。
#[cfg(target_os = "linux")]
fn exclusive_dir_child(path: &std::path::Path) {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .expect("mkdir the state root");
}

/// CRI-6・SEC-1・REPAIR-4・#4340: 置き先のディレクトリが無い指定は、状態ルート・socket に触る前に固定文言で起動を断る。
/// 環境は `env_clear()`（XDG なし）なので、状態ルートの解決より前に失敗していることも示す。値は出さない。
#[cfg(target_os = "linux")]
#[test]
fn cri6_4340_op_stats_file_untrusted_dir_fails_before_state_root() {
    let o = run(&[
        "--socket",
        "/nonexistent-4340/s.sock",
        "--op-stats-file",
        "/nonexistent-4340/secret-stats.jsonl",
    ]);
    assert_eq!(o.code, Some(1));
    assert_eq!(
        o.stderr,
        "error: PERMISSION_DENIED: failed to open the op-stats snapshot file: untrusted_directory\n"
    );
    assert_eq!(o.stdout, "");
}

/// SEC-5・CRI-2・#5206: uid（real・effective・saved・fs）のどれかが 0 なら、状態ルート・op-stats の置き先・socket を
/// 作る前に start と同じ区分と固定文言で起動を断る。`/proc/self/status` の内容は試験専用の環境変数で注入する。
#[cfg(all(target_os = "linux", feature = "rootful-test-support"))]
#[test]
fn sec5_5206_rootful_refused_before_state_root_is_created() {
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    for uid in [
        "0\t0\t0\t0",
        "0\t1000\t1000\t1000",
        "1000\t0\t1000\t1000",
        "1000\t1000\t0\t1000",
        "1000\t1000\t1000\t0",
    ] {
        let xdg = Guard(exclusive_dir::create("fcpc-rootful").expect("mkdir xdg"));
        let status = xdg.0.join("status");
        std::fs::write(
            &status,
            format!(
                "Name:\tx\nUid:\t{uid}\nGid:\t1000\t1000\t1000\t1000\nGroups:\t\nNoNewPrivs:\t0\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n"
            ),
        )
        .expect("write status");
        let sock = xdg.0.join("s.sock");
        let stats = xdg.0.join("stats.jsonl");
        let mut cmd = Command::new(BIN);
        cmd.args([
            "--socket",
            sock.to_str().expect("utf8"),
            "--op-stats-file",
            stats.to_str().expect("utf8"),
        ])
        .env_clear()
        .env("XDG_RUNTIME_DIR", &xdg.0)
        .env("FANDHE_CONTAINER_TEST_SELF_STATUS", &status);
        let o = reap::output_within(&mut cmd, DEADLINE)
            .unwrap_or_else(|e| panic!("plugin binary: {e}"));
        assert_eq!(o.status.code(), Some(1), "{uid}");
        assert_eq!(
            String::from_utf8_lossy(&o.stderr),
            "error: PERMISSION_DENIED: the rootful privilege model is permanently refused by policy (SEC-5)\n",
            "{uid}"
        );
        assert!(o.stdout.is_empty(), "{uid}");
        let mut left: Vec<_> = std::fs::read_dir(&xdg.0)
            .expect("read xdg")
            .map(|e| e.expect("entry").file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["status"], "{uid}");
    }
}

/// CRI-6・#4340: Linux 以外では指定を `UNIMPLEMENTED` で拒否する（fail-closed）。PR では型検査のみで、実行は main の 3 OS 実行。
#[cfg(all(unix, not(target_os = "linux")))]
#[test]
fn cri6_4340_op_stats_file_is_unimplemented_on_non_linux() {
    let o = run(&[
        "--socket",
        "/nonexistent-4340/s.sock",
        "--op-stats-file",
        "/nonexistent-4340/secret-stats.jsonl",
    ]);
    assert_eq!(o.code, Some(1));
    assert_eq!(
        o.stderr,
        "error: UNIMPLEMENTED: failed to open the op-stats snapshot file: unsupported\n"
    );
    assert_eq!(o.stdout, "");
}

/// CRI-6・#4340: socket と同じパスの指定は終了コード 2 の固定文言で、値をエコーしない。
#[cfg(unix)]
#[test]
fn cri6_4340_op_stats_file_same_as_socket_exits_two() {
    let o = run(&[
        "--socket",
        "/nonexistent-4340/same-secret",
        "--op-stats-file",
        "/nonexistent-4340/same-secret",
    ]);
    assert_eq!(o.code, Some(2));
    assert_eq!(
        o.stderr,
        "error: INVALID_ARGUMENT: invalid --op-stats-file argument\n"
    );
    assert!(!o.stderr.contains("secret"));
    assert_eq!(o.stdout, "");
}

/// CRI-6・REPAIR-4・#4336: 相対パスは終了コード 2 で、値をエコーしない。
#[cfg(unix)]
#[test]
fn cri6_4336_invalid_op_stats_file_exits_two_without_echo() {
    let o = run(&[
        "--socket",
        "/nonexistent-4336/s.sock",
        "--op-stats-file",
        "rel/secret.jsonl",
    ]);
    assert_eq!(o.code, Some(2));
    assert_eq!(
        o.stderr,
        "error: INVALID_ARGUMENT: invalid --op-stats-file argument\n"
    );
    assert!(!o.stderr.contains("secret"));
    assert_eq!(o.stdout, "");
}

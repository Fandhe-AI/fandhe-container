//! ビルドされた `fandhe-container-plugin-macos` を起動する結合試験（TASK-115.1・#385・PLUG-1・MAC-1）。
//!
//! 絶対パスで起動し（PATH 探索なし）、環境は `env_clear()` 後に必要分のみ渡す。
//! 子の待機は期限つき（REPAIR-5）。期限超過は kill して失敗にする。

#[path = "../../core/tests/support/reap.rs"]
mod reap;

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use fandhe_container_plugin::PluginErrorCode;

const BIN: &str = env!("CARGO_BIN_EXE_fandhe-container-plugin-macos");
const DEADLINE: Duration = Duration::from_secs(10);

struct Out {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run(args: &[&str], envs: &[(&str, &std::ffi::OsStr)]) -> Out {
    let mut cmd = Command::new(BIN);
    cmd.args(args).env_clear();
    for (k, v) in envs {
        cmd.env(k, v);
    }
    // spawn・期限・出力回収を一括で期限つきにする。孫が pipe を持ち続けても戻る（REPAIR-5・#3409）。
    let o = crate::reap::output_within(&mut cmd, DEADLINE)
        .unwrap_or_else(|e| panic!("plugin binary: {e}"));
    Out {
        code: o.status.code(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        // macOS の TMPDIR（/var/folders/...）は長く、既定 socket パスが UDS の `sun_path`
        // 上限（104 バイト）を超えるため、unix では短い /tmp 配下を使う。
        #[cfg(unix)]
        let base = PathBuf::from("/tmp");
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        // 既存パスは削除せず、排他的な `create_dir` が衝突したら連番を進めて別名で作り直す
        // （予測可能なパスの先取り・symlink 差し替えに対して fail-closed。短さも維持する）。
        for n in 0..1000u32 {
            let p = base.join(format!("fc-pm-{tag}-{}-{n}", std::process::id()));
            match std::fs::create_dir(&p) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700))
                            .expect("chmod tmp dir");
                    }
                    return Tmp(p);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create tmp dir: {e}"),
            }
        }
        panic!("no free tmp dir name for tag {tag}");
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn help_exits_zero_with_usage() {
    let o = run(&["--help"], &[]);
    assert_eq!(o.code, Some(0));
    assert!(o.stdout.contains("--socket"), "stdout: {}", o.stdout);
    assert!(o.stdout.contains("--share-root"), "stdout: {}", o.stdout);
    assert!(
        o.stdout.contains("--console-log-dir"),
        "stdout: {}",
        o.stdout
    );
}

#[test]
fn unknown_flag_exits_two_with_invalid_argument() {
    let o = run(&["--bogus"], &[]);
    assert_eq!(o.code, Some(2));
    assert_eq!(
        o.stderr.trim(),
        format!(
            "error: {}: unknown argument",
            PluginErrorCode::InvalidArgument.as_str()
        )
    );
}

/// MAC-4・#2281: `--share-root`・`--console-log-dir` の誤りは接続前に終了コード 2 と固定文言で断り、値を出さない。
#[test]
fn mac4_2281_dir_arguments_rejected_before_connect() {
    let t = Tmp::new("dirs");
    let sock = t.0.join("a.sock");
    let sock_str = sock.to_str().expect("utf8 path");
    let gone = t.0.join("SECRET-missing");
    let gone_str = gone.to_str().expect("utf8 path");
    let file = t.0.join("SECRET-file");
    std::fs::write(&file, b"").expect("write file");
    let file_str = file.to_str().expect("utf8 path");
    for (args, msg) in [
        (
            vec!["--share-root", "rel", "--socket", sock_str],
            "share root must be absolute",
        ),
        (
            vec!["--console-log-dir=", "--socket", sock_str],
            "empty value for --console-log-dir",
        ),
        (
            vec!["--share-root", gone_str, "--share-root", gone_str],
            "duplicate --share-root",
        ),
        // 実在しないログの置き場所・ファイルは起動時に断る（#5318）。
        (
            vec!["--console-log-dir", gone_str, "--socket", sock_str],
            "console log directory is not a usable directory",
        ),
        (
            vec!["--console-log-dir", file_str, "--socket", sock_str],
            "console log directory is not a usable directory",
        ),
        // 実在しない共有ルートは `SharedDirectoryPath` の検証で断る（接続より前）。
        (
            vec!["--share-root", gone_str, "--socket", sock_str],
            "share root is not a usable directory",
        ),
    ] {
        let o = run(&args, &[]);
        assert_eq!(o.code, Some(2), "stderr: {}", o.stderr);
        assert_eq!(
            o.stderr.trim(),
            format!(
                "error: {}: {msg}",
                PluginErrorCode::InvalidArgument.as_str()
            )
        );
    }
    assert!(!sock.exists());
}

/// 存在しない socket への接続失敗は終了コード 3（TASK-115.2）。socket は作られず、パスも出力しない。
#[test]
fn explicit_socket_connect_failure_exits_three_and_creates_nothing() {
    let t = Tmp::new("arg");
    let sock = t.0.join("a.sock");
    let sock_str = sock.to_str().expect("utf8 path");
    let o = run(&["--socket", sock_str], &[]);
    assert_eq!(o.code, Some(3), "stderr: {}", o.stderr);
    #[cfg(unix)]
    let want = PluginErrorCode::NotFound.as_str();
    #[cfg(not(unix))]
    let want = PluginErrorCode::Unimplemented.as_str();
    assert!(
        o.stderr.starts_with(&format!("error: {want}: ")),
        "stderr: {}",
        o.stderr
    );
    assert!(!o.stderr.contains(sock_str), "stderr: {}", o.stderr);
    assert!(!sock.exists());
}

#[cfg(unix)]
#[test]
fn default_path_resolves_runtime_dir_without_creating_socket() {
    let t = Tmp::new("def");
    let o = run(&[], &[("XDG_RUNTIME_DIR", t.0.as_os_str())]);
    assert_eq!(o.code, Some(3), "stderr: {}", o.stderr);
    assert!(o.stderr.contains(PluginErrorCode::NotFound.as_str()));
    assert!(t.0.join("fandhe-container").is_dir());
    assert!(
        !t.0.join("fandhe-container")
            .join("plugin-macos.sock")
            .exists()
    );
}

#[cfg(not(unix))]
#[test]
fn default_path_fails_closed_on_non_unix() {
    let o = run(&[], &[]);
    assert_eq!(o.code, Some(1));
    assert!(o.stderr.contains(PluginErrorCode::Unimplemented.as_str()));
}

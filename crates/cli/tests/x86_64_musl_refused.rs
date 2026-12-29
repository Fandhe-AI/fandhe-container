//! x86_64 musl の CLI がコマンドを実行せずに拒否することの結合試験（CLI-1・ERR-1・#6031）。
//!
//! x86_64 musl は配布物が無く、`src/sys.rs` の `imp` がシグナルの設定を拒否する（fail-closed。
//! `docs/design/ffi-libc-check.md`「musl の扱い」）。実行は `scripts/test-musl-x86.sh`。
#![cfg(all(target_os = "linux", target_env = "musl", target_arch = "x86_64"))]

use std::process::Command;
use std::time::Duration;

#[path = "../../core/tests/support/reap.rs"]
mod reap;

#[test]
fn cli1_err1_6031_commands_are_refused_before_running() {
    // 引数の誤り（終了コード 2）より先に拒否することで、コマンドの処理に入っていないと分かる。
    for args in [&["list"][..], &["no-such-command"], &[]] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fandhe-container"));
        let out =
            reap::output_within(cmd.args(args), Duration::from_secs(30)).expect("run the CLI");
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        assert!(out.stdout.is_empty(), "args={args:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INTERNAL\",\"message\":\"failed to reset the SIGCHLD disposition for plugin forwarding\"}\n",
            "args={args:?}"
        );
    }
}

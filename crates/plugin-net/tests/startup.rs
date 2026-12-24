//! ビルドされた `fandhe-container-plugin-net` の起動と、パッケージの宣言の結合試験（PLUG-1・PLUG-11・NET-1・#4673）。
//!
//! bin 名・パッケージ名・license は、cargo がマニフェストから試験へ渡す `CARGO_BIN_EXE_<bin 名>`・`CARGO_PKG_NAME`・
//! `CARGO_PKG_LICENSE` で照合する。`cargo metadata` が返すのと同じマニフェストの値で、JSON の解析のために
//! `serde_json` を依存へ足さずに済むため、この形にした（依存の追加は承認制）。

#[path = "../../core/tests/support/reap.rs"]
mod reap;

use std::process::Command;
use std::time::Duration;

use fandhe_container_plugin::PLUGIN_SOCKET_ENV;

/// bin 名が違うと、この環境変数が無くコンパイルが失敗する。
const BIN: &str = env!("CARGO_BIN_EXE_fandhe-container-plugin-net");
const DEADLINE: Duration = Duration::from_secs(10);

const NON_LINUX: &str = "network plugin is only supported on Linux";

/// socket の環境変数なしで起動して（終了コード, stdout, stderr）を返す。待機は期限つき（REPAIR-5）。
fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let mut cmd = Command::new(BIN);
    cmd.args(args).env_remove(PLUGIN_SOCKET_ENV);
    let out =
        reap::output_within(&mut cmd, DEADLINE).unwrap_or_else(|e| panic!("plugin binary: {e}"));
    (
        out.status.code(),
        String::from_utf8(out.stdout).expect("stdout is UTF-8"),
        String::from_utf8(out.stderr).expect("stderr is UTF-8"),
    )
}

/// stdout が空で、stderr が起動失敗の 1 行だけであることを照合する。実行ごとに変わる `elapsed_us` の値は
/// 10 進の整数（余分な 0・符号なし）であることを、ほかの欄は行末の改行まで完全一致で確かめる（REPAIR-4）。
#[track_caller]
fn assert_start_failure(args: &[&str], exit: i32, code: &str, message: &str) {
    let (status, stdout, stderr) = run(args);
    assert_eq!((status, stdout.as_str()), (Some(exit), ""), "{stderr:?}");
    let elapsed = stderr
        .strip_prefix(&format!(
            "level=error op=plugin.net.start outcome=error code={code} elapsed_us="
        ))
        .and_then(|rest| rest.strip_suffix(&format!(" message=\"{message}\"\n")))
        .unwrap_or_else(|| panic!("unexpected stderr: {stderr:?}"));
    let value: u128 = elapsed
        .parse()
        .unwrap_or_else(|e| panic!("elapsed_us is not an integer ({e}): {stderr:?}"));
    assert_eq!(value.to_string(), elapsed, "{stderr:?}");
}

/// 発見対象のバイナリ名（`fandhe-container-plugin-*`）と、中核 crate の license。
#[test]
fn plug11_bin_name_and_license_match_manifest() {
    let name = std::path::Path::new(BIN)
        .file_stem()
        .and_then(|s| s.to_str());
    assert_eq!(name, Some("fandhe-container-plugin-net"));
    assert_eq!(env!("CARGO_PKG_NAME"), "fandhe-container-plugin-net");
    assert_eq!(env!("CARGO_PKG_LICENSE"), "Apache-2.0");
}

/// PLUG-1・NET-1・REPAIR-3: 状態ルートの引数が無い・空・相対・`..` 入り・重複・不明な引数、socket の環境変数の未設定は、
/// Linux では `INVALID_ARGUMENT`・終了コード 2。Linux 以外は引数を見ずに `UNIMPLEMENTED`・1。値は出力しない。
#[test]
fn plug1_4723_rejected_start_arguments_exit_2_without_echo() {
    let shape = "state root must be absolute without parent components";
    let cases: [(&[&str], &str); 8] = [
        (&[], "state root is not set"),
        (&["--state-root="], "state root is not set"),
        (&["--state-root=secret/root"], shape),
        (&["--state-root=/tmp/../secret"], shape),
        (&["--state-root", "/tmp/secret"], "unexpected argument"),
        (
            &["--state-root=/tmp/secret", "--state-root=/tmp/secret"],
            "unexpected argument",
        ),
        (&["--socket=/tmp/secret.sock"], "unexpected argument"),
        (&["--state-root=/tmp/secret"], "socket path is not set"),
    ];
    for (args, message) in cases {
        let (exit, code, message) = if cfg!(target_os = "linux") {
            (2, "INVALID_ARGUMENT", message)
        } else {
            (1, "UNIMPLEMENTED", NON_LINUX)
        };
        assert_start_failure(args, exit, code, message);
    }
}

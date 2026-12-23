//! ビルドされた `fandhe-container-plugin-net` の起動と、パッケージの宣言の結合試験（PLUG-1・PLUG-11・NET-1・#4673）。
//!
//! bin 名・パッケージ名・license は、cargo がマニフェストから試験へ渡す `CARGO_BIN_EXE_<bin 名>`・`CARGO_PKG_NAME`・
//! `CARGO_PKG_LICENSE` で照合する。`cargo metadata` が返すのと同じマニフェストの値で、JSON の解析のために
//! `serde_json` を依存へ足さずに済むため、この形にした（依存の追加は承認制）。

#[path = "../../core/tests/support/reap.rs"]
mod reap;

use std::process::Command;
use std::time::Duration;

/// bin 名が違うと、この環境変数が無くコンパイルが失敗する。
const BIN: &str = env!("CARGO_BIN_EXE_fandhe-container-plugin-net");
const DEADLINE: Duration = Duration::from_secs(10);

const NON_LINUX: &str = "level=error op=plugin.net.start outcome=error code=UNIMPLEMENTED \
                         message=\"network plugin is only supported on Linux\"\n";

/// 起動して（終了コード, stdout, stderr）を返す。待機は期限つき（REPAIR-5）。
fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let out = reap::output_within(Command::new(BIN).args(args), DEADLINE)
        .unwrap_or_else(|e| panic!("plugin binary: {e}"));
    (
        out.status.code(),
        String::from_utf8(out.stdout).expect("stdout is UTF-8"),
        String::from_utf8(out.stderr).expect("stderr is UTF-8"),
    )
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

/// 引数なしの起動は成功を装わず、`UNIMPLEMENTED` の 1 行だけを出して終了コード 1 で終える（REPAIR-3）。
#[test]
fn net1_start_without_args_is_unimplemented() {
    let expected = if cfg!(target_os = "linux") {
        "level=error op=plugin.net.start outcome=error code=UNIMPLEMENTED \
         message=\"network plugin is not implemented yet\"\n"
    } else {
        NON_LINUX
    };
    assert_eq!(run(&[]), (Some(1), String::new(), expected.to_owned()));
}

/// Linux は引数を拒否し、値を出力しない。Linux 以外は引数を見ずに `UNIMPLEMENTED` で終える。
#[test]
fn plug1_unexpected_argument_is_rejected_without_echo() {
    let (code, expected) = if cfg!(target_os = "linux") {
        (
            2,
            "level=error op=plugin.net.start outcome=error code=INVALID_ARGUMENT \
             message=\"unexpected argument\"\n",
        )
    } else {
        (1, NON_LINUX)
    };
    assert_eq!(
        run(&["--socket=/tmp/secret.sock"]),
        (Some(code), String::new(), expected.to_owned())
    );
}

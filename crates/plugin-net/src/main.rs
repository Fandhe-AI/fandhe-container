//! `fandhe-container-plugin-net` バイナリの入口（PLUG-1・PLUG-11・NET-1・#4673）。
//!
//! 未実装（REPAIR-3）: 今は必ず非ゼロで終了する。将来は supervisor（#3074）が起動し、UDS で受けた
//! `create_network`・`delete_network`（#4723）と `attach`・`detach`（#4724）を lib の netsetup へ渡す。
//!
//! - 失敗時は stderr へ `level=error op=plugin.net.start outcome=error code=<CODE> elapsed_us=<整数> message="<固定文言>"`
//!   を 1 行出す（REPAIR-4）。`elapsed_us` は起動判定の所要時間（マイクロ秒）。引数の値は載せない
//! - ほかの plugin の起動失敗 `error: <CODE>: <message>` と形が違うのは、#4673 の受け入れ条件（`code=UNIMPLEMENTED`）と
//!   plugin-microvm の操作ログの key=value に合わせたため
//! - 終了コード: 1 = 未実装（Linux 以外は引数によらずこれ）、2 = `INVALID_ARGUMENT`（引数は 1 つも受け付けない）

use std::process::ExitCode;
use std::time::Instant;

use fandhe_container_plugin::PluginErrorCode;

/// 起動失敗の終了コード（ほかの plugin の「その他の起動失敗」と同じ値）。
const EXIT_FAILURE: u8 = 1;
/// `InvalidArgument` の終了コード（ほかの plugin と同じ値）。
const EXIT_INVALID_ARGUMENT: u8 = 2;

/// 起動失敗の内容。未実装の間、起動判定は必ずこれを返す。
#[derive(Debug, PartialEq, Eq)]
struct StartFailure {
    exit: u8,
    code: PluginErrorCode,
    message: &'static str,
}

/// 起動判定。どの OS の分岐も同じホストで試せるよう、OS と引数の有無を呼び出し元から受け取る。
fn judge_start(is_linux: bool, has_args: bool) -> StartFailure {
    let (exit, code, message) = match (is_linux, has_args) {
        (false, _) => (
            EXIT_FAILURE,
            PluginErrorCode::Unimplemented,
            "network plugin is only supported on Linux",
        ),
        (true, true) => (
            EXIT_INVALID_ARGUMENT,
            PluginErrorCode::InvalidArgument,
            "unexpected argument",
        ),
        (true, false) => (
            EXIT_FAILURE,
            PluginErrorCode::Unimplemented,
            "network plugin is not implemented yet",
        ),
    };
    StartFailure {
        exit,
        code,
        message,
    }
}

/// 起動失敗の記録行（末尾の改行は含まない）。
fn failure_log_line(failure: &StartFailure, elapsed_us: u128) -> String {
    format!(
        "level=error op=plugin.net.start outcome=error code={} elapsed_us={elapsed_us} message=\"{}\"",
        failure.code.as_str(),
        failure.message
    )
}

fn main() -> ExitCode {
    let started = Instant::now();
    let failure = judge_start(
        cfg!(target_os = "linux"),
        std::env::args_os().nth(1).is_some(),
    );
    let elapsed_us = started.elapsed().as_micros();
    eprintln!("{}", failure_log_line(&failure, elapsed_us));
    ExitCode::from(failure.exit)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NET-1・REPAIR-3: Linux の引数なしは、成功を装わず `UNIMPLEMENTED`・終了コード 1。
    #[test]
    fn net1_linux_without_args_is_unimplemented() {
        assert_eq!(
            judge_start(true, false),
            StartFailure {
                exit: 1,
                code: PluginErrorCode::Unimplemented,
                message: "network plugin is not implemented yet",
            }
        );
    }

    /// PLUG-1: Linux の引数ありは `INVALID_ARGUMENT`・終了コード 2。
    #[test]
    fn plug1_linux_with_args_is_invalid_argument() {
        assert_eq!(
            judge_start(true, true),
            StartFailure {
                exit: 2,
                code: PluginErrorCode::InvalidArgument,
                message: "unexpected argument",
            }
        );
    }

    /// NET-1・REPAIR-3: Linux 以外は引数の有無によらず `UNIMPLEMENTED`・終了コード 1。
    #[test]
    fn net1_non_linux_is_unimplemented_regardless_of_args() {
        for has_args in [false, true] {
            assert_eq!(
                judge_start(false, has_args),
                StartFailure {
                    exit: 1,
                    code: PluginErrorCode::Unimplemented,
                    message: "network plugin is only supported on Linux",
                },
                "has_args={has_args}"
            );
        }
    }

    /// REPAIR-4: 記録行は全分岐で所要時間（`elapsed_us`）を載せる。0 でも省かない。
    #[test]
    fn repair4_log_line_has_elapsed_us_in_every_branch() {
        assert_eq!(
            failure_log_line(&judge_start(true, false), 42),
            "level=error op=plugin.net.start outcome=error code=UNIMPLEMENTED elapsed_us=42 \
             message=\"network plugin is not implemented yet\""
        );
        assert_eq!(
            failure_log_line(&judge_start(true, true), 0),
            "level=error op=plugin.net.start outcome=error code=INVALID_ARGUMENT elapsed_us=0 \
             message=\"unexpected argument\""
        );
        assert_eq!(
            failure_log_line(&judge_start(false, false), 7),
            "level=error op=plugin.net.start outcome=error code=UNIMPLEMENTED elapsed_us=7 \
             message=\"network plugin is only supported on Linux\""
        );
    }
}

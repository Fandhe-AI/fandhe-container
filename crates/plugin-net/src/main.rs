//! `fandhe-container-plugin-net` バイナリの入口（PLUG-1・PLUG-11・NET-1・#4673）。
//!
//! 未実装（REPAIR-3）: 今は必ず非ゼロで終了する。将来は supervisor（#3074）が起動し、UDS で受けた
//! `create_network`・`delete_network`（#4723）と `attach`・`detach`（#4724）を lib の netsetup へ渡す。
//!
//! - 失敗時は stderr へ `level=error op=plugin.net.start outcome=error code=<CODE> message="<固定文言>"` を 1 行出す
//!   （REPAIR-4）。引数の値は載せない
//! - ほかの plugin の起動失敗 `error: <CODE>: <message>` と形が違うのは、#4673 の受け入れ条件（`code=UNIMPLEMENTED`）と
//!   plugin-microvm の操作ログの key=value に合わせたため
//! - 終了コード: 1 = 未実装（Linux 以外は引数によらずこれ）、2 = `INVALID_ARGUMENT`（引数は 1 つも受け付けない）

use std::process::ExitCode;

use fandhe_container_plugin::PluginErrorCode;

/// 起動失敗の終了コード（ほかの plugin の「その他の起動失敗」と同じ値）。
const EXIT_FAILURE: u8 = 1;
/// `InvalidArgument` の終了コード（ほかの plugin と同じ値）。
const EXIT_INVALID_ARGUMENT: u8 = 2;

fn main() -> ExitCode {
    let (exit, code, message) = if !cfg!(target_os = "linux") {
        (
            EXIT_FAILURE,
            PluginErrorCode::Unimplemented,
            "network plugin is only supported on Linux",
        )
    } else if std::env::args_os().nth(1).is_some() {
        (
            EXIT_INVALID_ARGUMENT,
            PluginErrorCode::InvalidArgument,
            "unexpected argument",
        )
    } else {
        (
            EXIT_FAILURE,
            PluginErrorCode::Unimplemented,
            "network plugin is not implemented yet",
        )
    };
    eprintln!(
        "level=error op=plugin.net.start outcome=error code={} message=\"{message}\"",
        code.as_str()
    );
    ExitCode::from(exit)
}

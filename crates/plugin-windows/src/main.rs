//! Windows ホストの起動役 `fandhe-container-windows-host`（plugin 境界の外。PLUG-1・WIN-1・#2230 の D2）。
//!
//! スタブ（REPAIR-3）: ゲスト内の CLI への中継（`wsl.exe --exec`）は #4674 で実装する。
//! それまでは引数を読まず、`UNIMPLEMENTED` の 1 行 JSON を stderr へ出して終了コード 8 で終える（fail-closed）。

use std::process::ExitCode;

use fandhe_container_plugin_windows::stderr_line;

/// ERR-2 の `UNIMPLEMENTED` の終了コード（core の `OCI_EXIT_UNIMPLEMENTED` と同じ値）。
const EXIT_UNIMPLEMENTED: u8 = 8;

fn main() -> ExitCode {
    stderr_line(
        "{\"source\":\"host-launcher\",\"code\":\"UNIMPLEMENTED\",\"message\":\"relay to the WSL2 guest is not implemented\"}",
    );
    ExitCode::from(EXIT_UNIMPLEMENTED)
}

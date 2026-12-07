//! Windows ホストの起動役 `fandhe-container-windows-host`（WIN-1・ERR-2・#2230 の D2）。
//!
//! 引数を検証し、ゲスト内 CLI（`GUEST_CLI`）へ `wsl.exe -d <distro> --exec` で中継する。
//! - 診断は stderr へ `"source":"host-launcher"` の 1 行 JSON。stdio はゲストへそのまま継承する
//! - スタブ（REPAIR-3）: distro の選択は未実装で、`wsl.exe` の解決後に `UNIMPLEMENTED` で終える（#4676）

use std::process::ExitCode;

use fandhe_container_platform_windows::error::WinErrorCode;
use fandhe_container_platform_windows::wsl2::{validate_relay_args, wsl_exe_path};
use fandhe_container_plugin_windows::{fail, fail_invalid, map_path_args};

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let Err(e) = validate_relay_args(&args) {
        return ExitCode::from(fail(e.code()));
    }
    // パスを取る引数は wsl.exe を起動する前に検証し、置き換える（設計 5 節）。共有の準備は #4679。
    let _mapping = match map_path_args(&args) {
        Ok(m) => m,
        Err(e) => return ExitCode::from(fail_invalid(e.message())),
    };
    if let Err(e) = wsl_exe_path() {
        return ExitCode::from(fail(e.code()));
    }
    // distro 選択（#4676）の後は `exec_in_guest_with_recorder`（期限は `relay_deadline`、割り込みは
    // `install_interrupt_relay`、記録先は `StderrJsonRecorder`）の結果を `finish` で写す。
    ExitCode::from(fail(WinErrorCode::Unimplemented))
}

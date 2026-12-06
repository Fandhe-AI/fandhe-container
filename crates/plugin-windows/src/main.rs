//! Windows ホストの起動役 `fandhe-container-windows-host`（WIN-1・ERR-2・#2230 の D2）。
//!
//! 引数を検証し、前処理（検出・既定の distro の選択・`.wslconfig`）の後に、ゲスト内 CLI（`GUEST_CLI`）へ
//! `wsl.exe -d <distro> --exec` で中継する。
//! - 診断は stderr へ `"source":"host-launcher"` の 1 行 JSON。stdio はゲストへそのまま継承する
//! - 未実装（REPAIR-3）: 共有の準備・解除（#4679）

use std::process::ExitCode;

use fandhe_container_platform_windows::wsl2::{
    exec_in_guest_with_recorder, probe, validate_relay_args, wsl_exe_path,
};
use fandhe_container_platform_windows::wslconfig;
use fandhe_container_plugin_windows::{
    GUEST_CLI, PREFLIGHT_TIMEOUT, StderrJsonRecorder, fail, fail_invalid, finish,
    install_interrupt_relay, map_path_args, preflight, relay_deadline,
};

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let Err(e) = validate_relay_args(&args) {
        return ExitCode::from(fail(e.code()));
    }
    // パスを取る引数は wsl.exe を起動する前に検証し、置き換える（設計 5 節）。共有の準備は #4679。
    let mapping = match map_path_args(&args) {
        Ok(m) => m,
        Err(e) => return ExitCode::from(fail_invalid(e.message())),
    };
    if let Err(e) = wsl_exe_path() {
        return ExitCode::from(fail(e.code()));
    }
    let distro = match preflight(
        || probe(PREFLIGHT_TIMEOUT),
        || {
            wslconfig::default_path()
                .and_then(|p| wslconfig::load_with_recorder(&p, &StderrJsonRecorder))
        },
        &StderrJsonRecorder,
    ) {
        Ok(d) => d,
        Err(exit) => return ExitCode::from(exit),
    };
    let interrupt = match install_interrupt_relay() {
        Ok(i) => i,
        Err(code) => return ExitCode::from(fail(code)),
    };
    let r = exec_in_guest_with_recorder(
        &distro,
        GUEST_CLI,
        &mapping.args,
        relay_deadline(&mapping.args),
        Some(interrupt),
        &StderrJsonRecorder,
    );
    ExitCode::from(finish(r))
}

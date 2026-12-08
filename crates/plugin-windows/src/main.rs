//! Windows ホストの起動役 `fandhe-container-windows-host`（WIN-1・ERR-2・#2230 の D2）。
//!
//! 引数を検証し、前処理（検出・既定の distro の選択・`.wslconfig`）の後に、ゲスト内 CLI（`GUEST_CLI`）へ
//! `wsl.exe -d <distro> --exec` で中継する（本体は lib の `run`）。
//! - 診断は stderr へ `"source":"host-launcher"` の 1 行 JSON。stdio はゲストへそのまま継承する
//! - 共有つきの `create` の前の準備・失敗時の解除と、`delete` の後の回収も lib の `run` が行う

use std::process::ExitCode;

use fandhe_container_plugin_windows::{SystemWsl, run};

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ExitCode::from(run(&args, &SystemWsl))
}

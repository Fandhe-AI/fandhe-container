//! `fandhe-container-plugin-macos` バイナリの入口（TASK-115.1・TASK-115.2。MAC-1・PLUG-1）。
//!
//! 呼び出し元: core の入口 `plugin_backend::open_backend_runtime`（設計は docs/design/plugin-backend-wiring.md）が
//! `PluginLaunchSpec` で検証済み fd を持つ起動対象（`PluginLaunchTarget`）経由で spawn し、
//! `env_clear()` 後に `PLUGIN_SOCKET_ENV` のみ渡す（stdin / stdout は null、stderr は専用ソケット）。
//! 起動引数の解析と socket パス解決を `startup::run` へ委ね、core が bind 済みの UDS へ接続し、
//! `frame_loop::serve_typed_until` で要求を順次処理して結果を終了コードへ写す。
//!
//! - 接続は peer 認証つき `UdsStream::connect`（PLUG-12）のみ（TASK-115.4）。別 UID の listener には 1 バイトも送らず
//!   `PERMISSION_DENIED`・終了コード 3 で fail-closed する
//! - 失敗時は stderr へ 1 行 `error: <CODE>: <message>`（機械可読な code と固定文言。REPAIR-4）。出力は固定文言と
//!   列挙名のみで、socket パス・引数値・環境変数値・受信データを含めない（peer 認証の拒否イベント行は
//!   socket パスを含むため転記しない。永続的な監査ログへの配線は core 側 #1869 で未実装。REPAIR-3・SEC-4）
//! - `--share-root`・`--console-log-dir` が渡されたときだけ共有とコンソールログの置き場所を adapter へ渡す。既定値は
//!   持たず、無ければ create を `FAILED_PRECONDITION` で断る（MAC-4）
//! - core の入口は 2 つの引数を渡せるが、保持役から渡す配線は #2281 の次の本で入れる。それまで本番の create は
//!   `FAILED_PRECONDITION` で断られ、これは今の main と同じ（後退ではない）。今の main でも本番は plugin-macos を
//!   起動しない（`vm_keeper` の VM 起動は未配線）
//! - 終了コード: 0 = 正常（`--help`・相手の正常切断）、1 = その他の起動失敗、2 = `InvalidArgument`（起動引数・パス）、
//!   3 = 接続失敗、4 = フレームループの異常終了、5 = 終了時に停止できなかった VM が残った。3・4 は plugin-windows と同じ値
//! - SIGTERM（core の終了要求は接続切断）を受けると、次の受信境界でループを抜け、`plugin.shutdown`（1 行 JSON）を出して
//!   `stop_all` で VM を停止してから終了する（TASK-115.5。検知は最大 `IDLE_POLL` 1 秒＋`SHUTDOWN_BUDGET` 4 秒）。
//!   SIGKILL・猶予超過では VM が残留しうる（残余リスク。REPAIR-3）。SIGINT / SIGHUP は対象外
//! - 要求は `adapter::MacosRuntimeAdapter`（TASK-115.3）が処理し、終了時に実行中 VM を `stop_all`
//!   （総予算 4 秒。core の 5 秒の終了猶予内。REPAIR-5）で停止する。`ping` は adapter が即応答し、create / start / stop は
//!   入力値抜きの 1 行 JSON（`plugin.op`。形式は `OpEvent::to_json_line`）で累計とレイテンシ、stop が止めた経路を stderr へ出す
//! - 停止結果は件数と経路ごとの内訳のみの 1 行 JSON（`plugin.cleanup`。形式は `StopAllSummary::to_json_line`）で
//!   stderr へ出す。停止を確認できない VM も `remaining` に数え、終了コード 5
//!   で成功終了を避ける。フレームループの異常終了時は `remaining` があっても終了コード 4 のまま（5 にはしない）

use std::process::ExitCode;
use std::time::Duration;

use fandhe_container_plugin::{JsonLinesPeerAuthObserver, PluginError, PluginErrorCode, UdsStream};
use fandhe_container_plugin_macos::adapter::{MacosRuntimeAdapter, PlatformBackend};
use fandhe_container_plugin_macos::frame_loop::{LoopExit, serve_typed_until};
use fandhe_container_plugin_macos::startup::{self, RunOutcome};
use fandhe_container_plugin_macos::sys::install_sigterm_flag;

/// `InvalidArgument` の終了コード。
const EXIT_INVALID_ARGUMENT: u8 = 2;
/// その他の起動失敗の終了コード。
const EXIT_FAILURE: u8 = 1;
/// 接続失敗の終了コード。
const EXIT_CONNECT_FAILED: u8 = 3;
/// フレームループ異常終了の終了コード。
const EXIT_LOOP_FAILED: u8 = 4;
/// 終了時の停止に失敗した VM が残った場合の終了コード。
const EXIT_CLEANUP_INCOMPLETE: u8 = 5;

/// 接続期限（core の常駐起動期限より短くする。REPAIR-5）。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn report(e: &PluginError) {
    eprintln!("error: {}: {}", e.code().as_str(), e.message());
}

fn main() -> ExitCode {
    let cfg = match startup::run(std::env::args_os().skip(1)) {
        Ok(RunOutcome::HelpPrinted) => {
            print!("{}", startup::usage());
            return ExitCode::SUCCESS;
        }
        Ok(RunOutcome::Ready(cfg)) => cfg,
        Err(e) => {
            report(&e);
            return if e.code() == PluginErrorCode::InvalidArgument {
                ExitCode::from(EXIT_INVALID_ARGUMENT)
            } else {
                ExitCode::from(EXIT_FAILURE)
            };
        }
    };
    // 共有ルートとログの置き場所は接続前に検証し、使えなければ `InvalidArgument`（終了コード 2）で止める。
    let checked = cfg
        .console_log_dir()
        .map(startup::check_console_log_dir)
        .transpose()
        .and_then(|_| cfg.share_root().map(startup::share_spec).transpose());
    let shares = match checked {
        Ok(s) => s,
        Err(e) => {
            report(&e);
            return ExitCode::from(EXIT_INVALID_ARGUMENT);
        }
    };
    // SIGTERM で起動中の VM を止めてから終了する（TASK-115.5）。接続前に登録して取りこぼしを避ける。登録に失敗した
    // 場合と Linux の未確認アーキテクチャ（`UNIMPLEMENTED`）は、VM を止められない状態で動かさないため fail-closed で
    // 終了する。Linux 以外の非対応 OS は何も登録せず `Ok` が返る（`sys` の doc 参照。REPAIR-3）。
    let stop = match install_sigterm_flag() {
        Ok(f) => f,
        Err(e) => {
            report(&e);
            return ExitCode::from(EXIT_FAILURE);
        }
    };
    let mut observer = JsonLinesPeerAuthObserver::new();
    let mut stream = match UdsStream::connect(cfg.socket_path(), CONNECT_TIMEOUT, &mut observer) {
        Ok(s) => s,
        Err(e) => {
            report(&e);
            return ExitCode::from(EXIT_CONNECT_FAILED);
        }
    };
    let mut adapter = MacosRuntimeAdapter::new(PlatformBackend::default())
        .with_op_sink(|ev| eprintln!("{}", ev.to_json_line()));
    if let Some(shares) = shares {
        adapter = adapter.with_shares(shares);
    }
    if let Some(dir) = cfg.console_log_dir() {
        adapter = adapter.with_console_log_dir(dir);
    }
    let outcome = serve_typed_until(&mut stream, &mut adapter, stop);
    if matches!(outcome, Ok(LoopExit::ShutdownRequested)) {
        eprintln!("{{\"event\":\"plugin.shutdown\",\"reason\":\"signal\"}}");
    }
    // Vm の Drop は停止を待たないため、正常切断・異常終了のどちらでも期限つきで明示停止する。
    let summary = adapter.stop_all();
    if summary.stopped > 0 || summary.remaining > 0 {
        eprintln!("{}", summary.to_json_line());
    }
    match outcome {
        Err(e) => {
            report(&e);
            ExitCode::from(EXIT_LOOP_FAILED)
        }
        // 停止できなかった VM が残るなら成功扱いにしない（機械可読な code を stderr へ出す）。
        Ok(LoopExit::PeerClosed | LoopExit::ShutdownRequested) if summary.remaining > 0 => {
            eprintln!("error: INTERNAL: failed to stop remaining VMs");
            ExitCode::from(EXIT_CLEANUP_INCOMPLETE)
        }
        Ok(LoopExit::PeerClosed | LoopExit::ShutdownRequested) => ExitCode::SUCCESS,
        // `LoopExit` は non_exhaustive のため将来の要因は成功扱いにせず異常終了にする。
        Ok(_) => ExitCode::from(EXIT_LOOP_FAILED),
    }
}

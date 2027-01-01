//! `fandhe-container-plugin-net` バイナリの入口（PLUG-1・PLUG-11・PLUG-12・NET-1・#4723）。
//!
//! 起動側（supervisor の `net_plugin_rpc`）が bind 済みの UDS へ接続し、`rpc::NetworkRpcHandler` で要求を順に処理する。
//!
//! - 接続の向き（PLUG-12）: plugin 側は bind / listen を持たない。socket の配置ディレクトリの所有者・権限・symlink は
//!   起動側の `UdsListener::bind` が検証し、別 UID の相手は `UdsStream::connect` の peer 照合が 1 バイトも送らず切断する
//! - socket のパスは `PLUGIN_SOCKET_ENV` だけから受ける。引数は `--state-root=<絶対パス>`（必須・1 つだけ・UTF-8）で、
//!   どちらも既定値は無い。状態ルート自体の所有者・権限・symlink は検証しないので、起動側が保証する（`NetworkStore` が
//!   検証するのは、その下の `@networks` から先）
//! - 最初の引数が `--dns-helper-detach`・`--dns-helper-stage2` なら、DNS ヘルパーの起動の段として動く（NET-5・D14。Linux 限定）。
//!   この形で起動するのは本 bin 自身だけで、引数・出力・終了コードは net の `run_dns_helper_main` が決める
//! - create_network・delete_network・attach・detach は `recorded::RecordedNetwork` が処理する
//! - 終了の契機は相手の切断（EOF）。終了時に資源を解放しない（作成したネットワークは記録とともに残り、後の plugin の
//!   プロセスが削除する。D13）。途中で止められたときの回収と、手動回収になる場合は `recorded` の doc
//! - stderr（REPAIR-4・SEC-4）: 失敗は `level=error op=<op> outcome=error code=<CODE> elapsed_us=<整数> message="<固定文言>"` の行、
//!   公開の予約表の組み直しで見つけた問題は `op=net.attach.port_rebuild` の件数の 1 行、peer の拒否は JSON の 1 行、終了時に RPC と net（記録・netlink・nftables）の 2 組の操作ごとの件数と所要時間
//!   （`op_stats`）。引数・パス・要求の値は載せない
//! - 終了コード: 0 = 相手の切断、1 = Linux 以外（引数によらない）、2 = 不明な引数、状態ルート・socket のパスの未設定・相対・`..`、
//!   3 = 接続失敗（長すぎるパスの `INVALID_ARGUMENT` を含む）、4 = 受信ループの異常終了

use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use fandhe_container_net::dns_helper::detach::{ARG_DETACH, ARG_STAGE2};
use fandhe_container_net::dns_helper::run_dns_helper_main;
use fandhe_container_plugin::{PLUGIN_SOCKET_ENV, PluginError, PluginErrorCode};

/// Linux 以外での起動の終了コード（ほかの plugin の「その他の起動失敗」と同じ値）。
const EXIT_FAILURE: u8 = 1;
/// `InvalidArgument` の終了コード（ほかの plugin と同じ値）。
const EXIT_INVALID_ARGUMENT: u8 = 2;

/// 状態ルートを渡す引数の接頭辞（`--state-root=<絶対パス>`）。
const STATE_ROOT_PREFIX: &str = "--state-root=";

/// 起動失敗を記録する操作名。
const OP_START: &str = "plugin.net.start";

/// 非ゼロで終わる失敗の内容。
#[derive(Debug, PartialEq, Eq)]
struct Failure {
    op: &'static str,
    exit: u8,
    error: PluginError,
}

impl Failure {
    fn start(exit: u8, code: PluginErrorCode, message: &str) -> Self {
        Self {
            op: OP_START,
            exit,
            error: PluginError::new(code, message),
        }
    }

    /// 記録行（末尾の改行は含まない）。文言は引用符と制御文字をエスケープする。
    fn log_line(&self, elapsed_us: u128) -> String {
        format!(
            "level=error op={} outcome=error code={} elapsed_us={elapsed_us} message={:?}",
            self.op,
            self.error.code().as_str(),
            self.error.message()
        )
    }
}

/// 検証済みの起動設定。
#[derive(Debug, PartialEq, Eq)]
struct Startup {
    state_root: PathBuf,
    socket: PathBuf,
}

/// 起動判定。どの OS の分岐も同じホストで試せるよう、入力は呼び出し元から受け取る。`args` は `argv[0]` を除く。
fn judge_start(
    is_linux: bool,
    args: impl IntoIterator<Item = OsString>,
    socket: Option<OsString>,
) -> Result<Startup, Failure> {
    if !is_linux {
        return Err(Failure::start(
            EXIT_FAILURE,
            PluginErrorCode::Unimplemented,
            "network plugin is only supported on Linux",
        ));
    }
    let invalid = |message| {
        Failure::start(
            EXIT_INVALID_ARGUMENT,
            PluginErrorCode::InvalidArgument,
            message,
        )
    };
    let is_clean_absolute =
        |path: &Path| path.has_root() && path.components().all(|c| c != Component::ParentDir);
    let mut state_root = None;
    for arg in args {
        let value = arg.to_str().and_then(|a| a.strip_prefix(STATE_ROOT_PREFIX));
        match (value, &state_root) {
            (Some(value), None) => state_root = Some(PathBuf::from(value)),
            _ => return Err(invalid("unexpected argument")),
        }
    }
    let state_root = state_root
        .filter(|v| !v.as_os_str().is_empty())
        .ok_or_else(|| invalid("state root is not set"))?;
    if !is_clean_absolute(&state_root) {
        return Err(invalid(
            "state root must be absolute without parent components",
        ));
    }
    let socket = socket
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| invalid("socket path is not set"))?;
    if !is_clean_absolute(&socket) {
        return Err(invalid(
            "socket path must be absolute without parent components",
        ));
    }
    Ok(Startup { state_root, socket })
}

#[cfg(target_os = "linux")]
mod linux {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use fandhe_container_core::observability::OpRecorder;
    use fandhe_container_plugin::frame_loop::{LoopExit, serve_typed_until};
    use fandhe_container_plugin::{PluginError, PluginErrorCode, UdsStream};
    use fandhe_container_plugin_net::peer_audit::PathlessPeerAuthObserver;
    use fandhe_container_plugin_net::recorded::RecordedNetwork;
    use fandhe_container_plugin_net::rpc::NetworkRpcHandler;

    use super::{Failure, OP_START, Startup};

    /// 接続失敗（別 UID の listener による `PERMISSION_DENIED` を含む）の終了コード。
    const EXIT_CONNECT_FAILED: u8 = 3;
    /// 受信ループの異常終了の終了コード。
    const EXIT_LOOP_FAILED: u8 = 4;
    /// 接続期限（REPAIR-5）。plugin-macos・plugin-microvm の `CONNECT_TIMEOUT` と同じ値。
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

    /// 接続して、相手が切断するまで要求を処理する。
    pub fn serve(startup: Startup) -> Result<(), Failure> {
        let mut observer = PathlessPeerAuthObserver::default();
        let connected = UdsStream::connect(&startup.socket, CONNECT_TIMEOUT, &mut observer);
        for line in observer.drain_lines() {
            eprintln!("{line}");
        }
        let mut stream = connected.map_err(|error| Failure {
            op: OP_START,
            exit: EXIT_CONNECT_FAILED,
            error,
        })?;
        // 操作名の種類の合計が 1 つの記録器の上限を超えうるため、RPC と net の操作を分けて数える。
        let rpc_ops = Arc::new(OpRecorder::new());
        let net_ops = Arc::new(OpRecorder::new());
        let network = RecordedNetwork::new(startup.state_root, Arc::clone(&net_ops));
        let mut handler = NetworkRpcHandler::new(network, Arc::clone(&rpc_ops));
        let outcome = serve_typed_until(&mut stream, &mut handler, &AtomicBool::new(false));
        for ops in [rpc_ops, net_ops] {
            if !ops.snapshot().is_empty() {
                // 書き出しの失敗は処理の結果を変えない（書き出し先の stderr が使えないので、知らせる先も無い）。
                let _ = ops.export_json_lines(Some(&mut std::io::stderr()));
            }
        }
        let error = match outcome {
            Ok(LoopExit::PeerClosed) => return Ok(()),
            // 停止フラグは立てない。将来の終了要因も成功扱いにしない。
            Ok(_) => PluginError::new(PluginErrorCode::Internal, "unexpected loop exit"),
            Err(e) => e,
        };
        Err(Failure {
            op: "plugin.net.serve",
            exit: EXIT_LOOP_FAILED,
            error,
        })
    }
}

fn run() -> Result<(), Failure> {
    let _startup = judge_start(
        cfg!(target_os = "linux"),
        std::env::args_os().skip(1),
        std::env::var_os(PLUGIN_SOCKET_ENV),
    )?;
    #[cfg(target_os = "linux")]
    linux::serve(_startup)?;
    Ok(())
}

/// DNS ヘルパーの起動の段としての再実行か（`first` は `argv[1]`）。Linux 以外は [`judge_start`] が断る。
fn is_dns_helper(is_linux: bool, first: Option<&OsStr>) -> bool {
    is_linux && first.is_some_and(|a| a == ARG_DETACH || a == ARG_STAGE2)
}

fn main() -> ExitCode {
    // 権限はスレッドごとなので、スレッドを作る前に分ける（SEC-1）。
    let args = || std::env::args_os().skip(1);
    if is_dns_helper(cfg!(target_os = "linux"), args().next().as_deref()) {
        return run_dns_helper_main(args());
    }
    let started = Instant::now();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("{}", failure.log_line(started.elapsed().as_micros()));
            ExitCode::from(failure.exit)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "--state-root=/var/lib/fc";

    fn judge(is_linux: bool, args: &[&str], socket: Option<&str>) -> Result<Startup, Failure> {
        judge_start(
            is_linux,
            args.iter().map(OsString::from),
            socket.map(OsString::from),
        )
    }

    /// PLUG-1・PLUG-12: Linux は状態ルートの引数 1 つと環境変数の socket の絶対パスだけを受け、ほかは終了コード 2 で断る。
    #[test]
    fn plug1_linux_accepts_only_absolute_state_root_and_socket() {
        assert_eq!(
            judge(true, &[ROOT], Some("/run/p.sock")),
            Ok(Startup {
                state_root: PathBuf::from("/var/lib/fc"),
                socket: PathBuf::from("/run/p.sock"),
            })
        );
        let unexpected = "unexpected argument";
        let root_unset = "state root is not set";
        let root_shape = "state root must be absolute without parent components";
        let socket_shape = "socket path must be absolute without parent components";
        let sock = Some("/run/p.sock");
        let cases: [(&[&str], Option<&str>, &str); 14] = [
            (&[], sock, root_unset),
            (&["--state-root="], sock, root_unset),
            (&["--state-root=var/fc"], sock, root_shape),
            (&["--state-root=/var/../fc"], sock, root_shape),
            (&["--state-root=/var/fc/.."], sock, root_shape),
            (&["--state-root", "/var/lib/fc"], sock, unexpected),
            (&[ROOT, ROOT], sock, unexpected),
            (&[ROOT, "x"], sock, unexpected),
            (&["--socket=/run/p.sock", ROOT], sock, unexpected),
            (&[""], sock, unexpected),
            (&[ROOT], None, "socket path is not set"),
            (&[ROOT], Some(""), "socket path is not set"),
            (&[ROOT], Some("p.sock"), socket_shape),
            (&[ROOT], Some("/run/../p.sock"), socket_shape),
        ];
        for (args, socket, message) in cases {
            assert_eq!(
                judge(true, args, socket),
                Err(Failure::start(2, PluginErrorCode::InvalidArgument, message)),
                "{args:?} {socket:?}"
            );
        }
    }

    /// NET-1・REPAIR-3: Linux 以外は引数と環境変数によらず `UNIMPLEMENTED`・終了コード 1。
    #[test]
    fn net1_non_linux_is_unimplemented_regardless_of_input() {
        let cases: [(&[&str], Option<&str>); 3] =
            [(&[], None), (&["x"], None), (&[ROOT], Some("/run/p.sock"))];
        for (args, socket) in cases {
            assert_eq!(
                judge(false, args, socket),
                Err(Failure::start(
                    1,
                    PluginErrorCode::Unimplemented,
                    "network plugin is only supported on Linux"
                )),
                "{args:?} {socket:?}"
            );
        }
    }

    /// NET-5・D14: 起動の 2 段の引数が先頭にあるときだけ、DNS ヘルパーとして動く。試験専用の `--listen` は受けない。
    #[test]
    fn net5_5837_only_the_two_helper_stages_run_as_the_dns_helper() {
        let cases = [
            (Some("--dns-helper-detach"), true),
            (Some("--dns-helper-stage2"), true),
            (Some("--listen"), false),
            (Some(ROOT), false),
            (None, false),
        ];
        for (first, expected) in cases {
            let first = first.map(OsStr::new);
            assert_eq!(is_dns_helper(true, first), expected, "{first:?}");
            assert!(!is_dns_helper(false, first), "{first:?}");
        }
    }

    /// REPAIR-4: 記録行は操作名・コード・所要時間を載せ（0 でも省かない）、文言の引用符と改行をエスケープする。
    #[test]
    fn repair4_log_line_has_every_field_and_escapes_message() {
        assert_eq!(
            judge(true, &["x"], None).unwrap_err().log_line(0),
            "level=error op=plugin.net.start outcome=error code=INVALID_ARGUMENT elapsed_us=0 \
             message=\"unexpected argument\""
        );
        let failure = Failure {
            op: "plugin.net.serve",
            exit: 4,
            error: PluginError::new(PluginErrorCode::DataLoss, "a\"b\nc"),
        };
        assert_eq!(
            failure.log_line(42),
            "level=error op=plugin.net.serve outcome=error code=DATA_LOSS elapsed_us=42 \
             message=\"a\\\"b\\nc\""
        );
    }
}

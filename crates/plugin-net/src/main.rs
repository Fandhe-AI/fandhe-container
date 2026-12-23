//! `fandhe-container-plugin-net` バイナリの入口（PLUG-1・PLUG-11・PLUG-12・NET-1・#4723）。
//!
//! 起動側（将来は supervisor。#3074）が bind 済みの UDS へ接続し、`rpc::NetworkRpcHandler` で要求を順に処理する。
//!
//! - 接続の向き（PLUG-12）: plugin 側は bind / listen を持たない。socket の配置ディレクトリの所有者・権限・symlink は
//!   起動側の `UdsListener::bind` が検証し、別 UID の相手は `UdsStream::connect` の peer 照合が 1 バイトも送らず切断する
//! - socket のパスは `PLUGIN_SOCKET_ENV` だけから受ける。既定のパスは無く、引数は 1 つも受け付けない
//! - 未実装（REPAIR-3）: ping のほかの操作は、カーネル資源に触れずに `UNIMPLEMENTED` を返す。作成は所有情報を先に
//!   永続化する経路（D11 の `create_network_recorded`）へつないでから有効にする（#4723・#3074）
//! - 終了の契機は相手の切断（EOF）。資源を持たないため、シグナルで止められて失うのは計測だけ
//! - stderr（REPAIR-4・SEC-4）: 失敗は `level=error op=<op> outcome=error code=<CODE> elapsed_us=<整数> message="<固定文言>"` の行、
//!   peer の拒否は JSON の 1 行、処理した要求は終了時に操作ごとの件数と所要時間（`op_stats`）。引数・パス・要求の値は載せない
//! - 終了コード: 0 = 相手の切断、1 = Linux 以外（引数によらない）、2 = 引数・socket のパスの未設定・相対・`..`、
//!   3 = 接続失敗（長すぎるパスの `INVALID_ARGUMENT` を含む）、4 = 受信ループの異常終了

use std::ffi::OsString;
use std::path::{Component, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use fandhe_container_plugin::{PLUGIN_SOCKET_ENV, PluginError, PluginErrorCode};

/// Linux 以外での起動の終了コード（ほかの plugin の「その他の起動失敗」と同じ値）。
const EXIT_FAILURE: u8 = 1;
/// `InvalidArgument` の終了コード（ほかの plugin と同じ値）。
const EXIT_INVALID_ARGUMENT: u8 = 2;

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

/// 起動判定。接続先の socket のパスを返す。どの OS の分岐も同じホストで試せるよう、入力は呼び出し元から受け取る。
fn judge_start(
    is_linux: bool,
    has_args: bool,
    socket: Option<OsString>,
) -> Result<PathBuf, Failure> {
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
    if has_args {
        return Err(invalid("unexpected argument"));
    }
    let path = socket
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| invalid("socket path is not set"))?;
    if !path.has_root() || path.components().any(|c| c == Component::ParentDir) {
        return Err(invalid(
            "socket path must be absolute without parent components",
        ));
    }
    Ok(path)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use fandhe_container_core::observability::OpRecorder;
    use fandhe_container_core::traits::{
        AttachRequest, AttachResponse, CreateNetnsRequest, CreateNetworkRequest,
        DeleteNetworkRequest, DeleteNetworkResponse, DetachRequest, DetachResponse, ErrorCode,
        NetnsStatus, NetworkPlugin, NetworkStatus, PortMapping, PublishPortRequest, TraitError,
    };
    use fandhe_container_plugin::frame_loop::{LoopExit, serve_typed_until};
    use fandhe_container_plugin::{PluginError, PluginErrorCode, UdsStream};
    use fandhe_container_plugin_net::peer_audit::PathlessPeerAuthObserver;
    use fandhe_container_plugin_net::rpc::NetworkRpcHandler;

    use super::{Failure, OP_START};

    /// 接続失敗（別 UID の listener による `PERMISSION_DENIED` を含む）の終了コード。
    const EXIT_CONNECT_FAILED: u8 = 3;
    /// 受信ループの異常終了の終了コード。
    const EXIT_LOOP_FAILED: u8 = 4;
    /// 接続期限（REPAIR-5）。plugin-macos・plugin-microvm の `CONNECT_TIMEOUT` と同じ値。
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

    /// 所有情報の永続化につなぐまでの実装（REPAIR-3）。どの操作もカーネル資源に触れずに `UNIMPLEMENTED` を返す。
    /// 目指す挙動は D11 の記録つき経路での作成・削除（NET-1。#4723・#3074）。
    struct UnpersistedNetwork;

    fn unimplemented<T>() -> Result<T, TraitError> {
        Err(TraitError::new(
            ErrorCode::Unimplemented,
            "network state is not persisted yet",
        ))
    }

    impl NetworkPlugin for UnpersistedNetwork {
        fn create_network(&self, _: &CreateNetworkRequest) -> Result<NetworkStatus, TraitError> {
            unimplemented()
        }
        fn create_netns(&self, _: &CreateNetnsRequest) -> Result<NetnsStatus, TraitError> {
            unimplemented()
        }
        fn attach(&self, _: &AttachRequest) -> Result<AttachResponse, TraitError> {
            unimplemented()
        }
        fn publish_port(&self, _: &PublishPortRequest) -> Result<PortMapping, TraitError> {
            unimplemented()
        }
        fn detach(&self, _: &DetachRequest) -> Result<DetachResponse, TraitError> {
            unimplemented()
        }
        fn delete_network(
            &self,
            _: &DeleteNetworkRequest,
        ) -> Result<DeleteNetworkResponse, TraitError> {
            unimplemented()
        }
    }

    /// 接続して、相手が切断するまで要求を処理する。
    pub fn serve(socket: &Path) -> Result<(), Failure> {
        let mut observer = PathlessPeerAuthObserver::default();
        let connected = UdsStream::connect(socket, CONNECT_TIMEOUT, &mut observer);
        for line in observer.drain_lines() {
            eprintln!("{line}");
        }
        let mut stream = connected.map_err(|error| Failure {
            op: OP_START,
            exit: EXIT_CONNECT_FAILED,
            error,
        })?;
        let recorder = Arc::new(OpRecorder::new());
        let mut handler = NetworkRpcHandler::new(UnpersistedNetwork, recorder.clone());
        let outcome = serve_typed_until(&mut stream, &mut handler, &AtomicBool::new(false));
        if !recorder.snapshot().is_empty() {
            // 書き出しの失敗は処理の結果を変えない（書き出し先の stderr が使えないので、知らせる先も無い）。
            let _ = recorder.export_json_lines(Some(&mut std::io::stderr()));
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
    let _socket = judge_start(
        cfg!(target_os = "linux"),
        std::env::args_os().nth(1).is_some(),
        std::env::var_os(PLUGIN_SOCKET_ENV),
    )?;
    #[cfg(target_os = "linux")]
    linux::serve(&_socket)?;
    Ok(())
}

fn main() -> ExitCode {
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

    fn judge(is_linux: bool, has_args: bool, socket: Option<&str>) -> Result<PathBuf, Failure> {
        judge_start(is_linux, has_args, socket.map(OsString::from))
    }

    /// PLUG-1・PLUG-12: Linux は環境変数の絶対パスだけを受け、引数・未設定・空・相対・`..` を終了コード 2 で断る。
    #[test]
    fn plug1_linux_accepts_only_absolute_socket_from_env() {
        assert_eq!(
            judge(true, false, Some("/run/p.sock")),
            Ok(PathBuf::from("/run/p.sock"))
        );
        let path = "socket path must be absolute without parent components";
        for (has_args, socket, message) in [
            (true, Some("/run/p.sock"), "unexpected argument"),
            (false, None, "socket path is not set"),
            (false, Some(""), "socket path is not set"),
            (false, Some("p.sock"), path),
            (false, Some("/run/../p.sock"), path),
        ] {
            assert_eq!(
                judge(true, has_args, socket),
                Err(Failure::start(2, PluginErrorCode::InvalidArgument, message)),
                "{has_args} {socket:?}"
            );
        }
    }

    /// NET-1・REPAIR-3: Linux 以外は引数と環境変数によらず `UNIMPLEMENTED`・終了コード 1。
    #[test]
    fn net1_non_linux_is_unimplemented_regardless_of_input() {
        for (has_args, socket) in [(false, None), (true, None), (false, Some("/run/p.sock"))] {
            assert_eq!(
                judge(false, has_args, socket),
                Err(Failure::start(
                    1,
                    PluginErrorCode::Unimplemented,
                    "network plugin is only supported on Linux"
                )),
                "{has_args} {socket:?}"
            );
        }
    }

    /// REPAIR-4: 記録行は操作名・コード・所要時間を載せ（0 でも省かない）、文言の引用符と改行をエスケープする。
    #[test]
    fn repair4_log_line_has_every_field_and_escapes_message() {
        assert_eq!(
            judge(true, true, None).unwrap_err().log_line(0),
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

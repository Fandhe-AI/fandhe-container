//! `fandhe-container-plugin-net` バイナリの入口（PLUG-1・PLUG-11・PLUG-12・NET-1・#4723）。
//!
//! 起動側（将来は supervisor。#3074）が bind 済みの UDS へ接続し、`rpc::serve_network` で要求を順に処理する。
//! - 接続の向き（PLUG-12）: 起動側の `UdsListener::bind` が配置先の所有者・権限・symlink を検証し、`UdsStream::connect` の
//!   peer 照合が別 UID の相手を 1 バイトも送らず切断する。socket のパスは `PLUGIN_SOCKET_ENV` だけから受け、引数は受け付けない
//! - 終了の契機は相手の切断（EOF）と受信ループの失敗。どちらでも、この接続で作ったネットワークを解放してから終わる（`rpc`）。
//!   SIGTERM は登録しないため、シグナルで止められると解放も記録も走らない
//! - 接続の前に、既定の状態ルート（`StateRoot::resolve(None)`）に `ReclaimStore` の置き場を作り、前回の記録を読む（読まないと
//!   再起動後の delete で回収できない）。準備できなければ、記録を残せないまま資源を作らないよう終了コード 1 で終わる
//! - 解放できなかったネットワークの請求書はそこへ残す。状態ルートが決まらない環境（`XDG_RUNTIME_DIR` の無い rootless）では
//!   置き場を作らず、失敗の行と終了コードだけで知らせる
//! - stderr（REPAIR-4・SEC-4）: 失敗は `level=error op=<op> outcome=error code=<CODE> elapsed_us=<整数> message="<固定文言>"` の行、
//!   peer の拒否と操作の計測は JSON Lines。引数・パス・ネットワーク名は載せない
//! - 終了コード: 0 = 相手の切断、1 = Linux 以外・状態ルートを準備できない、2 = 引数・socket のパスの未設定・相対・`..`、
//!   3 = 接続失敗（長すぎるパスを含む）、4 = 受信ループの異常終了、5 = 解放できないネットワークが残った（4 より優先）

use std::ffi::OsString;
use std::path::{Component, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

#[cfg(any(target_os = "linux", test))]
use fandhe_container_plugin::frame_loop::LoopExit;
use fandhe_container_plugin::{PLUGIN_SOCKET_ENV, PluginError, PluginErrorCode};
#[cfg(any(target_os = "linux", test))]
use fandhe_container_plugin_net::rpc::{Served, rpc_error};

/// Linux 以外での起動と、状態ルートを準備できないときの終了コード（ほかの plugin の「その他の起動失敗」と同じ値）。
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

/// 受信ループと解放の結果を失敗の一覧にする（空なら正常終了）。終了コードは末尾の失敗が決める。
#[cfg(any(target_os = "linux", test))]
fn judge_served(served: Served) -> Vec<Failure> {
    let mut failures = Vec::new();
    let loop_error = match served.exit {
        Ok(LoopExit::PeerClosed) => None,
        // 停止フラグは立てない。将来の終了要因も成功扱いにしない。
        Ok(_) => Some(PluginError::new(
            PluginErrorCode::Internal,
            "unexpected loop exit",
        )),
        Err(e) => Some(e),
    };
    failures.extend(loop_error.map(|error| Failure {
        op: "plugin.net.serve",
        exit: 4,
        error,
    }));
    let release_error = match served.released {
        Ok(r) if r.recorded == 0 && r.unrecorded == 0 => None,
        Ok(r) => Some(PluginError::new(
            PluginErrorCode::Internal,
            format!(
                "networks were not released at exit: recorded={} unrecorded={}",
                r.recorded, r.unrecorded
            ),
        )),
        Err(e) => Some(rpc_error(e)),
    };
    failures.extend(release_error.map(|error| Failure {
        op: "plugin.net.release",
        exit: 5,
        error,
    }));
    failures
}

#[cfg(target_os = "linux")]
mod linux {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use fandhe_container_core::observability::OpRecorder;
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::TraitError;
    use fandhe_container_plugin::UdsStream;
    use fandhe_container_plugin_net::netsetup::{LinuxNetsetup, NetsetupNetwork, ReclaimStore};
    use fandhe_container_plugin_net::peer_audit::PathlessPeerAuthObserver;
    use fandhe_container_plugin_net::rpc::{rpc_error, serve_network};

    use super::{EXIT_FAILURE, Failure, OP_START, judge_served};

    /// 接続失敗（別 UID の listener による `PERMISSION_DENIED` を含む）の終了コード。
    const EXIT_CONNECT_FAILED: u8 = 3;
    /// 接続期限（REPAIR-5）。plugin-macos・plugin-microvm の `CONNECT_TIMEOUT` と同じ値。
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

    /// 接続して、受信ループが終わるまで要求を処理する。終了時に操作ごとの件数と所要時間を JSON Lines で stderr へ出す
    /// （操作が 1 件も無ければ出さない。REPAIR-4）。
    pub fn serve(socket: &Path) -> Result<(), Vec<Failure>> {
        let start_failure = |exit, error| {
            vec![Failure {
                op: OP_START,
                exit,
                error,
            }]
        };
        let recorder = Arc::new(OpRecorder::new());
        let network =
            open_network(&recorder).map_err(|e| start_failure(EXIT_FAILURE, rpc_error(e)))?;
        let mut observer = PathlessPeerAuthObserver::default();
        let connected = UdsStream::connect(socket, CONNECT_TIMEOUT, &mut observer);
        for line in observer.drain_lines() {
            eprintln!("{line}");
        }
        let mut stream = connected.map_err(|e| start_failure(EXIT_CONNECT_FAILED, e))?;
        let served = serve_network(&mut stream, network);
        if !recorder.snapshot().is_empty() {
            // 計測の書き出しの失敗は、処理の結果を変えない。
            let _ = recorder.export_json_lines(Some(&mut std::io::stderr()));
        }
        let failures = judge_served(served);
        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures)
        }
    }

    /// 既定の状態ルートの回収記録を読み込んで作る（置き場と順序は plugin-cri の `production` と同じ）。
    ///
    /// 状態ルートが決まらない環境では記録なしで動く。決まったのに準備できなければ、記録を残せないまま
    /// 資源を作らないよう失敗する（fail-closed）。
    fn open_network(
        recorder: &Arc<OpRecorder>,
    ) -> Result<NetsetupNetwork<LinuxNetsetup>, TraitError> {
        let Ok(root) = StateRoot::resolve(None) else {
            // netns の置き場を使うのは attach 系だけ。空のパスは、誤って使われても作成に失敗する。
            let backend = LinuxNetsetup::new(PathBuf::new());
            return Ok(NetsetupNetwork::with_recorder(backend, recorder.clone()));
        };
        let path = root.path().to_path_buf();
        // 状態ルートの初期化は `.cri` を作る前に済ませる（新規かどうかの判定を壊さない）。
        FileStateStore::open(root)?;
        NetsetupNetwork::with_reclaim_store(
            LinuxNetsetup::new(path.join(".netns")),
            ReclaimStore::open(&path)?,
            Some(recorder.clone()),
        )
    }
}

fn run() -> Result<(), Vec<Failure>> {
    let _socket = judge_start(
        cfg!(target_os = "linux"),
        std::env::args_os().nth(1).is_some(),
        std::env::var_os(PLUGIN_SOCKET_ENV),
    )
    .map_err(|failure| vec![failure])?;
    #[cfg(target_os = "linux")]
    linux::serve(&_socket)?;
    Ok(())
}

fn main() -> ExitCode {
    let started = Instant::now();
    let mut code = ExitCode::SUCCESS;
    for failure in run().err().unwrap_or_default() {
        eprintln!("{}", failure.log_line(started.elapsed().as_micros()));
        code = ExitCode::from(failure.exit);
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_container_plugin_net::netsetup::ReleaseReport;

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

    /// NET-1・REPAIR-3: 解放できないネットワークが残れば、受信ループの終わり方によらず終了コード 5 と件数で知らせる。
    #[test]
    fn net1_4723_unreleased_networks_decide_the_exit_code() {
        let judge = |exit, recorded, unrecorded| {
            let mut report = ReleaseReport::default();
            (report.recorded, report.unrecorded) = (recorded, unrecorded);
            judge_served(Served {
                exit,
                released: Ok(report),
            })
        };
        let broken = || PluginError::new(PluginErrorCode::DataLoss, "broken");
        let serve = Failure {
            op: "plugin.net.serve",
            exit: 4,
            error: broken(),
        };
        let release = |message: &str| Failure {
            op: "plugin.net.release",
            exit: 5,
            error: PluginError::new(PluginErrorCode::Internal, message),
        };
        assert_eq!(judge(Ok(LoopExit::PeerClosed), 0, 0), []);
        assert_eq!(judge(Err(broken()), 0, 0), [serve]);
        assert_eq!(
            judge(Ok(LoopExit::PeerClosed), 1, 0),
            [release(
                "networks were not released at exit: recorded=1 unrecorded=0"
            )]
        );
        let both = judge(Err(broken()), 0, 2);
        assert_eq!(both.iter().map(|f| f.exit).collect::<Vec<_>>(), [4, 5]);
        assert_eq!(
            both[1],
            release("networks were not released at exit: recorded=0 unrecorded=2")
        );
    }
}

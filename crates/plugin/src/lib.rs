//! fandhe-container-plugin: plugin 境界機構（UDS・長さ接頭辞フレーム・gRPC・常駐/都度起動・信頼性検証）。
//!
//! PLUG-1 区分は core・plugin 双方が依存する境界基盤ライブラリ（crate-naming.md 決定 4）。plugin 発見・登録
//! （TASK-109）の成果物は `fandhe-container-core` 側にあり、本 crate ではない。モジュールと対応 ID:
//! - `error`（TASK-107.1）・`frame`（TASK-107.2）・`message`（TASK-107.3）・`runtime_rpc`（ランタイム操作の
//!   要求・応答 DTO。版 2 の本体。PLUG-1・PLUG-2）・`network_rpc`（ネットワーク操作の要求・応答 DTO。PLUG-1・
//!   NET-1）・`frame_loop`（共通の受信ループ。PLUG-1・REPAIR-1）。
//! - `transport`: UDS listener（TASK-107.4。配置検証・peer 認証・I/O 期限）・client 接続 `UdsStream::connect`
//!   （TASK-107.5）・ACK/RPC 待機タイムアウト（`RpcTimeout`・`read_frame` / `write_frame`。TASK-107.6）。
//! - `uds_security`: runtime directory の解決・作成・検証（TASK-123.1）・bind 前検証（TASK-123.3）・lstat 検証と
//!   stale socket 再 bind（TASK-123.2）・XDG 未設定時のフォールバック（TASK-123.4）。peer 認証（PLUG-12・TASK-124）は
//!   Linux の `SO_PEERCRED`（`verify_peer`。TASK-124.1）と macOS の `getpeereid`（TASK-124.2）。Windows は WIN-1 により
//!   固有実装を持たない（TASK-124.3）。結合試験は TASK-124.4・TASK-124.6。
//! - `audit`: 拒否した接続の監査イベント（TASK-124.5・SEC-4）。永続的な監査ログへの配線は core 側（`plugin_backend::peer_audit`）。
//! - `lifecycle`: 都度起動（TASK-110.1）・常駐（TASK-110.2）・モード選択（TASK-110.3）・`ChildGuard` の `Drop` で
//!   書けなかった後始末の失敗記録の取り出し API（REPAIR-4・REPAIR-5）。`signal_forward`: 起動中 plugin の登録表と
//!   シグナル転送（PLUG-7）。`rss`: OS 別 RSS サンプラー（TASK-112.1）。`peer_backoff`: 受付ループの peer 拒否の
//!   上限つきバックオフ（PLUG-12・REPAIR-5）。`grpc`: 非既定 feature `grpc`（TASK-108.1・TASK-108.2・PLUG-2・MS-3。CRI proto 疎通の試験は TASK-108.3）。
//! - 実装範囲（REPAIR-3）: 本体は G8（TASK-107・TASK-108・TASK-110・TASK-113・TASK-122〜124）で実装する。
//!
//! `unsafe` は `sys` だけに置き、crate 全体を `deny(unsafe_code)` にして機械的に担保する（REPAIR-9。coding-rust.md）。

#![deny(unsafe_code)]

pub mod audit;
pub(crate) mod checksum;
pub mod error;
pub mod frame;
pub mod frame_loop;
#[cfg(feature = "grpc")]
pub mod grpc;
pub mod lifecycle;
pub mod message;
pub mod network_rpc;
pub mod peer_backoff;
pub mod rss;
pub mod runtime_rpc;
pub mod signal_forward;
// fd の生成と spawn の直列化（macOS の std の close-on-exec 非原子化の窓。PLUG-7・SEC-1・#3139）。
#[cfg(unix)]
pub(crate) mod spawn_gate;
// syscall・FFI の薄いラッパーの置き場で、`unsafe` を許すのはここだけ（#4 の事前承認は `sys` に限る。
// `unsafe fn` を外へ公開せず安全な `pub(crate)` 関数だけを出す契約は `sys` の冒頭 doc を参照）。
#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) mod sys;

/// 実機前提の観測試験専用（macOS）: `getpeereid` の失敗時 errno を返す。UID は返さない。
/// 製品経路から呼ばない。PLUG-12・SEC-4・#2252 P2-1（結果の判断は #2405）。
#[cfg(target_os = "macos")]
#[doc(hidden)]
pub fn observe_peer_uid_errno(stream: &std::os::unix::net::UnixStream) -> Option<i32> {
    sys::observe_peer_uid_errno(stream)
}
pub mod transport;
pub mod uds_security;

pub use audit::{
    JsonLinesPeerAuthObserver, MAX_PEER_AUTH_AUDIT_LOG_BUFFER_BYTES, PEER_AUTH_AUDIT_LOG_CAPACITY,
    PEER_AUTH_SOCKET_PATH_MAX_BYTES, PeerAuthObserver, PeerAuthOp, PeerAuthRejectReason,
    PeerAuthRejection,
};
pub use error::{PLUGIN_ERROR_MESSAGE_MAX_BYTES, PluginError, PluginErrorCode};
pub use frame::{
    CHECKSUM_LEN, FRAME_HEADER_LEN, Frame, FrameChecksum, FrameHeader, MAX_FRAME_LEN,
    MAX_PAYLOAD_LEN, PROTOCOL_VERSION, PayloadLen,
};
#[cfg(unix)]
pub use lifecycle::PluginFileIdentity;
pub use lifecycle::{
    ChildCleanupFailure, DROP_REPORT_CAPACITY, ONE_SHOT_TIMEOUT_DEFAULT, ONE_SHOT_TIMEOUT_MAX,
    OneShotOutcome, OneShotRecord, OneShotSummary, OneShotTimeout, PLUGIN_ARGS_MAX_BYTES,
    PLUGIN_ARGS_MAX_COUNT, PLUGIN_ENV_MAX_BYTES, PLUGIN_ENV_MAX_COUNT, PLUGIN_ENV_NAME_MAX_BYTES,
    PLUGIN_ENV_VALUE_MAX_BYTES, PLUGIN_EXIT_TIMEOUT, PLUGIN_REAP_TIMEOUT, PLUGIN_SOCKET_ENV,
    PLUGIN_STDERR_DRAIN_TIMEOUT, PLUGIN_STDERR_MAX_BYTES, PLUGIN_STDERR_STOP_TIMEOUT,
    PendingChildCleanup, PluginCallOutcome, PluginCallRecord, PluginLaunchSpec, PluginLaunchTarget,
    PluginMode, PluginModeKind, PluginSession, PluginSessionShutdown, PluginStderr,
    PluginTermination, RESIDENT_EXIT_DETECT_TIMEOUT, RESIDENT_START_TIMEOUT_DEFAULT,
    RESIDENT_START_TIMEOUT_MAX, ResidentCallRecord, ResidentPlugin, ResidentShutdown,
    ResidentShutdownError, ResidentStartTimeout, ResidentState, call_once, call_once_observed,
    take_pending_child_cleanup_failures, write_stderr_nonblocking,
};
pub use message::{ControlMessage, MessageId, decode_message, encode_message};
pub use network_rpc::{
    NETWORK_RPC_CIDR_MAX_BYTES, NETWORK_RPC_NAME_MAX_BYTES, NETWORK_RPC_PUBLISH_MAX,
    NetworkAttachBody, NetworkAttachedBody, NetworkBody, NetworkMemberBody, NetworkNameBody,
    NetworkNetnsBody, NetworkPublishBody, NetworkRequest, NetworkResponse, NetworkRpcCidr,
    NetworkRpcName, NetworkRpcNetnsPath, NetworkRpcPortProtocol, NetworkRpcPublishes,
};
pub use rss::{RssSample, RssSource};
pub use runtime_rpc::{
    CreateBody, DeleteBody, IdBody, KillBody, RUNTIME_ANNOTATION_KEY_MAX_BYTES,
    RUNTIME_ANNOTATIONS_MAX_ENTRIES, RUNTIME_ANNOTATIONS_MAX_TOTAL_BYTES, RUNTIME_BUNDLE_MAX_BYTES,
    RUNTIME_ID_MAX_BYTES, RUNTIME_SIGNAL_MAX, RUNTIME_STOP_GRACE_MAX_MS, RuntimeAnnotations,
    RuntimeBundle, RuntimeId, RuntimeKillTarget, RuntimeRequest, RuntimeResponse, RuntimeSignal,
    RuntimeState, StatusBody, StopBody, StopGraceMillis,
};
pub use signal_forward::{
    ForwardReport, ForwardSignal, PLUGIN_SIGNAL_TABLE_CAPACITY, forward_to_running_plugins,
    registered_plugin_pids,
};
pub use transport::{
    RpcTimeout, UDS_ACCEPT_TIMEOUT_MAX, UDS_CONNECT_TIMEOUT_MAX, UDS_DEFAULT_IO_TIMEOUT,
    UDS_RPC_TIMEOUT_DEFAULT, UDS_RPC_TIMEOUT_MAX, UdsListener, UdsStream,
};
pub use uds_security::{
    ONE_SHOT_SWEEP_MAX_ENTRIES, ONE_SHOT_SWEEP_MAX_SCAN, OneShotSweep, RUNTIME_DIR_NAME,
    RuntimeDir, SweepFailure,
};

// pid だけの名前の一時ディレクトリを残骸に強くする共有部品（oci の結合試験の補助を取り込む。
// REPAIR-12・#3375）。試験専用で製品・rlib に影響しない。
#[cfg(test)]
#[path = "../../oci/tests/support/test_root.rs"]
mod test_root;

// 「1 行 1 JSON」の共有検査器による構造化ログの横断照合（ERR-4・#3122・#3114 の判断 (f)）。試験専用。
#[cfg(test)]
mod err4_cross_check;

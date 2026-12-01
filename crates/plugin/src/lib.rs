//! fandhe-container-plugin: plugin 境界機構（UDS・長さ接頭辞フレーム・gRPC・常駐/都度起動・信頼性検証）。
//!
//! 現状はエラー型（`error`。TASK-107.1・#244）、長さ接頭辞フレームのヘッダ・チェックサム型
//! （`frame`。TASK-107.2・#245）、制御メッセージの serde_json 符号化・復号（`message`。
//! TASK-107.3・#247）と UDS listener（`transport`。TASK-107.4・#248。配置検証・peer 認証・I/O 期限を含む）と UDS client 接続
//! （`UdsStream::connect`。TASK-107.5・#249）、フレーム単位の ACK/RPC 待機タイムアウト
//! （`RpcTimeout`・`UdsStream::read_frame` / `write_frame`。TASK-107.6・#250）と runtime directory の解決・作成・検証
//! （`uds_security`。TASK-123.1・#286。socket 名・`sun_path` 長の bind 前検証は TASK-123.3・#288）、
//! 既存 socket パスの lstat 検証・stale socket 再 bind（`uds_security`。TASK-123.2・#287）と
//! 都度起動モード（`lifecycle`。TASK-110.1・#258）と
//! OS 別 RSS サンプラー（`rss`。TASK-112.1・#265）と
//! 起動中 plugin の登録表と親が受けたシグナルの転送 API（`signal_forward`。#1513・PLUG-7）と
//! `ChildGuard` の `Drop` で書けなかった後始末の失敗記録の延期表と取り出し API・ブロックしないと保証できる場合だけの stderr 書き込み（`lifecycle`。#1673・REPAIR-4・REPAIR-5）と
//! gRPC（tonic）サーバー/クライアント基盤（`grpc`。非既定 feature `grpc`。TASK-108.1・#453・PLUG-2・MS-3。UDS 統合は TASK-108.2・#454 で実装済み、CRI proto 疎通は TASK-108.3・#455 で未実装）と
//! XDG 未設定時のフォールバック（TASK-123.4・#289）と常駐モード（`lifecycle`。TASK-110.2・#259）のみ実装済み。
//! モード選択 API（`lifecycle`。TASK-110.3・#260）は実装済み。gRPC と
//! PLUG-12 の peer 認証（TASK-124）は Linux の SO_PEERCRED（`uds_security::verify_peer`。TASK-124.1・#292）と
//! macOS の `getpeereid` 経路（TASK-124.2・#293）が実装・検証済みで、
//! 別 UID 接続拒否の結合試験（TASK-124.4・#295。実機前提の 2 件は人間が実行）と peer 認証が最初の読み書きより前であることの照合テスト（TASK-124.6・#1389）も追加済みで、
//! 拒否した接続の監査イベント通知（`audit`。TASK-124.5・#1388・SEC-4）も実装済みで、永続的な監査ログへの配線は core 側 proxy（#1869 の設計〔docs/design/plugin-backend-wiring.md。承認と実装 issue の起票は #2232〕・TASK-114）で未実装（Windows は WIN-1 により固有実装を持たない旨を `uds_security` に文書化済み。TASK-124.3・#294。TASK-108 ほか。REPAIR-3）。
//! 受付ループの peer 拒否の上限つきバックオフ（`peer_backoff`。#2438・#4684・PLUG-12・REPAIR-5）は `grpc::UdsIncoming` と
//! `UdsListener::accept_with_backoff`（supervisor の VM 保持役）が共有する。
//! ランタイム操作の要求・応答 DTO（`runtime_rpc`。#4662・#2232 の W1・PLUG-1・PLUG-2。版 2 の本体。core 側との写像は W2 以降）。
//! 共通の受信ループ（`frame_loop`。#3774・#3773 の案 a・PLUG-1・REPAIR-1）は plugin-microvm・plugin-windows（#3776）が利用済み（plugin-macos は #3775 で切り替え）。
//! 本体は G8（TASK-107 が crate 本体、TASK-108 が gRPC〔tonic〕境界、TASK-110・TASK-113・TASK-122〜124）で
//! 実装する。plugin 発見・登録（TASK-109）の成果物は `fandhe-container-core` 側に置かれ、本 crate ではない。
//! PLUG-1 区分は core・plugin 双方が依存する境界基盤ライブラリ（crate-naming.md 決定 4）。
//!
//! `unsafe` は `sys` モジュールだけに置く（coding-rust.md「unsafe・FFI・syscall」・#4 の事前承認の範囲）。
//! crate 全体を `deny(unsafe_code)` にし、`sys` だけを許可して機械的に担保する（REPAIR-9）。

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
    PeerAuthObserver, PeerAuthOp, PeerAuthRejectReason, PeerAuthRejection,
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
    ONE_SHOT_SWEEP_MAX_ENTRIES, ONE_SHOT_SWEEP_MAX_SCAN, OneShotSweep, RUNTIME_DIR_NAME, RuntimeDir,
};

// pid だけの名前の一時ディレクトリを残骸に強くする共有部品（oci の結合試験の補助を取り込む。
// REPAIR-12・#3375）。試験専用で製品・rlib に影響しない。
#[cfg(test)]
#[path = "../../oci/tests/support/test_root.rs"]
mod test_root;

// 「1 行 1 JSON」の共有検査器による構造化ログの横断照合（ERR-4・#3122・#3114 の判断 (f)）。試験専用。
#[cfg(test)]
mod err4_cross_check;

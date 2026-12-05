//! I/O 共有層（パイプライン送信・バッチ write-back・フラッシュバリア・FS 正規化）。
//! ホストとゲストの間のファイル共有プロトコル（IO-1）の土台（TASK-11.1・MS-1）。
//!
//! - 構成: [`transport`]・[`error`]・[`protocol`]（TASK-11.2・TASK-11.3）・[`batch`]（TASK-13.1）・[`client::PipelineClient`]
//!   （TASK-12.1・REPAIR-4・REPAIR-5。観測は [`observe`]）・[`payload`]（TASK-12.2。request id と ACK の対応付け）・
//!   [`recv_limits::ReceiveLimits`]（TASK-13.4。本体バッファ確保前に長さ・件数を検証）・[`settings`]（TASK-13.3）。
//! - ACK: 通常 ACK と FLUSH ACK は [`barrier`]（TASK-15.1・IO-1・IO-2）が別型（[`barrier::WriteAck`] / [`barrier::FlushAck`]）にする。
//! - トランスポート: UDS は Linux / macOS のサーバー側が [`server::UdsServer`]（TASK-13.2.1）、クライアント側が
//!   [`uds_client::UdsClientConnection`]（期限つき connect と接続先 uid の照合）。vsock は Linux（x86_64 / aarch64）だけ [`vsock`] が
//!   実装し、macOS・Windows は `Unimplemented`。named pipe は未実装（REPAIR-3）。受付ループ・同時接続数の上限は後続 sub-issue が担う。
//! - write-back: [`writeback`]（TASK-13.2.2）が [`batch::BatchBuffer`] の集約結果をディスクへ書き、
//!   書き込み完了後に通常 ACK を返す。`Flush` 受信時は [`writeback::BatchSink::persist`] 経由で
//!   Linux 用 `syncfs(2)` ラッパー（`sys`・非公開。TASK-15.2.1）を呼び、成功したときだけ FlushAck を返す
//!   （IO-2・TASK-15.2.2）。失敗・タイムアウト・Linux 5.8 未満・その他の OS は FlushAck なしで終了し、
//!   対応可否は [`barrier::persist_support`] で判定する。macOS / Windows は `fcntl(F_FULLFSYNC)` /
//!   `FlushFileBuffers` の明示発行によるファイル単位の代替フラッシュを持ち、ファイルを開いた・作った
//!   ディレクトリのハンドルも同期する（[`writeback::AppendFileSink::open_in`]・[`GuestFileCreator`]。TASK-15.3）。
//! - FS 正規化: 大文字小文字（と NFC / NFD の別表記）だけで衝突するゲスト相対パスを、黙った上書きを防ぐため検出する
//!   （[`fs_normalize::CaseCollisionSet`]・[`fs_normalize::check_case_collisions`]・TASK-19.1・TASK-21.1・IO-5）。作成経路は
//!   [`guest_files::GuestFileCreator`]（TASK-19.2）、パス構文は [`guest_path::GuestPath`]（IO-5・REPAIR-2）、パス長 260 超は
//!   [`fs_normalize::check_host_path_length`]（TASK-20.1。Windows ホストはエラー、その他の OS は警告だけで続行し、
//!   警告は [`file_serve::FileServeStats`] の件数へ流す）。
//! - 計装: [`instrument::IoOpRecorder`]（TASK-84.5・REPAIR-4）は core を参照しない io 内のトレイトで、core の `OpRecorder` への接続は
//!   `docs/architecture.md` の「計装アダプタの配置」に従い io を本番で呼ぶ crate のアダプタが担う。write 経路の入口は
//!   [`writeback::serve_connection_with_recorder`] / [`settings::BoundConnection::serve_with_recorder`]（既存の `serve_*` は計装しない）。
//!   read は io にファイル読み出し経路がなく未計装（REPAIR-3）。
//!
//! PLUG-1 区分は core（`fandhe-container-plugin` の境界機構とは別に、コアの一部として直接リンクされる）。
//! crate 名 `fandhe-container-io` は `docs/design/crate-naming.md`（TASK-1・REPAIR-1）で確定済み。
//! 依存方向は `core → io` であり、本 crate は `fandhe-container-core` に依存しない（`docs/architecture.md`「依存関係グラフ」）。

pub mod barrier;
pub mod batch;
mod checksum;
pub mod client;
mod display_sanitize;
pub mod error;
pub mod file_serve;
pub mod fs_normalize;
pub mod guest_files;
pub mod guest_path;
pub mod instrument;
mod nack_reason;
pub mod observe;
pub mod payload;
pub mod protocol;
pub mod recv_limits;
pub mod server;
pub mod settings;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod stream_io;
mod sys;
#[cfg(windows)]
#[path = "sys/windows.rs"]
mod sys_windows;
pub mod transport;
pub mod uds_client;
pub mod vsock;
pub mod writeback;

pub use barrier::{
    AckReceipt, DEFAULT_UNFLUSHED_MAX_BYTES, DEFAULT_UNFLUSHED_MAX_FRAMES, FlushAck, FlushBarrier,
    MAX_UNFLUSHED_MAX_BYTES, MAX_UNFLUSHED_MAX_FRAMES, MaxConcurrentPersist, PersistSupport,
    RejectedRequest, UnflushedBacklog, UnflushedLimit, WriteAck, max_concurrent_persist,
    persist_support, set_max_concurrent_persist,
};
pub use batch::{
    Batch, BatchBuffer, BatchConfig, BatchTrigger, DEFAULT_BATCH_SIZE, MAX_BATCH_SIZE, PushOutcome,
};
pub use client::{
    AckMetrics, AckOutcome, DEFAULT_IN_FLIGHT_LIMIT, FileHandle, InFlightLimit, InFlightRequest,
    LATENCY_HISTOGRAM_BUCKETS, LatencyStats, MAX_IN_FLIGHT_LIMIT, PipelineClient, RequestId,
    SendMetrics, SendOutcome, SendQueue,
};
pub use error::{IoError, IoErrorCode, MAX_IO_ERROR_MESSAGE_BYTES};
pub use file_serve::{
    DEFAULT_MAX_OPEN_FILES, DEFAULT_MAX_RETAINED_DIRTY_FILES, FileServeLimits, FileServeReport,
    FileServeStats, MAX_MAX_OPEN_FILES, MAX_MAX_RETAINED_DIRTY_FILES, MaxOpenFiles,
    MaxRetainedDirtyFiles, NackReasonCounts, serve_file_connection,
    serve_file_connection_with_limit, serve_file_connection_with_recorder,
};
pub use fs_normalize::{
    CaseCollisionSet, HostPathLength, MAX_COLLISION_MESSAGE_PATH_CHARS, MAX_HOST_PATH_CHARS,
    check_case_collisions, check_host_path_length, measure_host_path_length,
};
pub use guest_files::{GuestFileCreator, MAX_TRACKED_GUEST_PATHS};
pub use guest_path::{
    GuestPath, GuestPathError, MAX_GUEST_NAME_BYTES, MAX_GUEST_PATH_BYTES,
    MAX_GUEST_PATH_COMPONENTS,
};
pub use instrument::{
    IoOpKind, IoOpOutcome, IoOpRecorder, IoOpSample, IoOpTimer, NoopIoOpRecorder, record_io_op,
};
pub use observe::{
    AckEvent, AckEventError, CoalescedServerEvents, DEFAULT_SEND_LOG_CAPACITY,
    JsonLinesSendObserver, JsonLinesServerObserver, MAX_SEND_LOG_BUFFER_BYTES,
    MAX_SEND_LOG_CAPACITY, MAX_SEND_LOG_MESSAGE_BYTES, MAX_SERVER_AUDIT_LOG_BUFFER_BYTES,
    NoopSendObserver, NoopServerObserver, SERVER_AUDIT_LOG_CAPACITY, SendEvent, SendEventError,
    SendObserver, ServerEvent, ServerObserver, ServerOp, ServerOutcome,
};
pub use payload::{
    ACK_PAYLOAD_LEN, AckEnvelope, CLOSE_PAYLOAD_LEN, CREATE_FIXED_LEN, CloseEnvelope,
    CreateEnvelope, FILE_HANDLE_WIRE_LEN, MAX_CREATE_PAYLOAD_LEN, MAX_WRITE_BODY_LEN,
    MAX_WRITE_FILE_BODY_LEN, NACK_PAYLOAD_LEN, NackCode, NackEnvelope, NackReason,
    REQUEST_ID_WIRE_LEN, RequestEnvelope, UnknownNackReason, WRITE_FILE_FIXED_LEN, WireRequestId,
    WriteFileEnvelope, decode_ack, decode_close, decode_create, decode_nack, decode_request,
    decode_write_file, encode_ack, encode_close, encode_create, encode_nack, encode_request,
    encode_write_file,
};
pub use protocol::{
    CHECKSUM_LEN, FRAME_HEADER_LEN, Frame, FrameChecksum, FrameHeader, FrameKind, MAX_FRAME_LEN,
    MAX_PAYLOAD_LEN, PROTOCOL_VERSION, PayloadLen,
};
pub use recv_limits::{
    AdmittedHeader, MAX_CLIENT_RESPONSE_PAYLOAD_LEN, MAX_CONTROL_PAYLOAD_LEN,
    MAX_RECV_PENDING_FRAMES, ReceiveLimits,
};
pub use server::{UdsConnection, UdsRecvHalf, UdsSendHalf, UdsServer};
pub use settings::{
    BATCH_SIZE_OPTION, BATCH_SIZE_SETTING_KEY, BoundConnection, BoundWriteback,
    MAX_BATCH_SIZE_ARG_LEN, MAX_UNFLUSHED_ARG_LEN, UNFLUSHED_MAX_BYTES_OPTION,
    UNFLUSHED_MAX_BYTES_SETTING_KEY, UNFLUSHED_MAX_FRAMES_OPTION, UNFLUSHED_MAX_FRAMES_SETTING_KEY,
    WritebackSettings, parse_batch_size, parse_unflushed_limit,
};
pub use transport::{
    FrameReceiver, FrameSender, FrameTransport, IoTimeout, MAX_IO_TIMEOUT, SplitTransport,
    WireFrame,
};
pub use uds_client::{UdsClientConnection, UdsServerPolicy};
pub use vsock::{
    VsockAddr, VsockConnection, VsockPeerPolicy, VsockRecvHalf, VsockSendHalf, VsockServer,
};
pub use writeback::{
    AppendFileSink, BatchSink, SinkOpenMode, SinkPersistReport, SinkWriteReport, WritebackReport,
    WritebackStats, WritebackTimeouts, serve_connection, serve_connection_with_limit,
    serve_connection_with_recorder,
};

// pid だけの名前の一時ディレクトリを残骸に強くする共有部品（oci の結合試験の補助を取り込む。
// REPAIR-12）。試験専用で製品・rlib に影響しない。
#[cfg(test)]
#[path = "../../oci/tests/support/test_root.rs"]
mod test_root;

// 試験用の一時ファイルを先行削除・上書きなしで排他作成する補助（REPAIR-12）。
#[cfg(test)]
mod test_temp_file;

// 「1 行 1 JSON」の共有検査器による観測ログの横断照合（ERR-4）。試験専用。
#[cfg(test)]
mod err4_cross_check;

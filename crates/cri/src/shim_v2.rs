//! containerd shim v2 の ttrpc サーバーの骨格（CRI-5・TASK-62.1・MS-7）。
//!
//! containerd の shim v2 Task API は ttrpc（unary のみ）の上で動く。`ttrpc` クレートと `containerd-shim-protos` は導入しない
//! （オーナー判断）。ワイヤー形式（10 バイトのヘッダと Request / Response）は本モジュールで自作し、メッセージの符号化は
//! 承認済みの prost（derive）で行う。出典: containerd/ttrpc の `PROTOCOL.md`・`request.proto`・`channel.go`・`server.go`。
//!
//! サブモジュール: [`frame`]（10 バイトのヘッダ。壊れた値を表現できない型。REPAIR-2）・[`message`]（ttrpc の封筒）・
//! [`service`]（登録口と dispatch）・[`task_api`]・[`task_service`]（Task API。TASK-62.2〜62.7.2）・[`publish`]（TaskCreate 等の
//! イベントを期限つきの子プロセスで送る。TASK-62.6）・[`shutdown`]・[`bootstrap`]（起動バイナリの手順。TASK-62.7.1）・
//! [`wait`]（Wait の期限とポーリング。TASK-62.3.2）・[`exec`]（Exec の登録簿と起動役。TASK-62.4）・`server`（unix のみ。UDS 上のサーバー）。
//!
//! [`TaskService`] は `crate::adapter::RuntimeAdapter`（core の `ContainerRuntime`）だけを通して実行層を呼び（TASK-62.5・CRI-5・CRI-7）、
//! `CriRuntimeService::with_runtime` と同じ adapter を clone して渡せば同一の実装を共有する。
//!
//! 範囲外（REPAIR-3。未実装を装わない）:
//! - task API の `.proto` 取り込みと v2 / v3 の決定（#669）。メッセージ型は手書きでサービス名だけで版を分ける
//! - exec_id つきの Kill の `all`・State の `bundle`・stdio は常に空・未設定または `UNIMPLEMENTED`。Pause / Resume / Pids / Stats 等は `Unimplemented`
//! - Wait の `timeout_nano` は Wait の期限にだけ使い（実効は `min(timeout_nano, wait::WaitConfig::timeout)`、負値は即 `DEADLINE_EXCEEDED`）、
//!   待ちは他の RPC を止めず、停止・切断・書き込み失敗で期限前に取り消される。
//!   Create の rootfs mount・stdio・terminal・`options`・checkpoint は `UNIMPLEMENTED`
//! - exec の stdio・terminal（#677）。起動役（plugin-cri の `ShimExecLauncher`。Linux のみ）が無い `TaskService` は `Exec`・`Start(exec_id)` と
//!   `exec_id` つきの `State`・`Kill`・`Wait`・`Delete` を `UNIMPLEMENTED` で拒否する
//! - peer UID の照合は `server::ServerConfig::allowed_peer_uids`（PLUG-12）。ストリーミング（Data フレーム・remote open）は拒否する
//! - Windows（named pipe）は未対応。上限超過のペイロードは `ResourceExhausted` を返して接続を閉じる

pub mod bootstrap;
pub mod exec;
mod exec_exit_watch;
pub mod frame;
pub mod message;
pub mod publish;
#[cfg(unix)]
pub mod server;
pub mod service;
pub mod shutdown;
pub mod task_api;
pub mod task_service;
pub mod wait;

pub use exec::{
    ExecId, ExecProcessSpec, ExecProcessStatus, ExecUser, TaskExecLauncher, TaskExecProcess,
};
pub use frame::{FrameError, FrameHeader, HEADER_LEN, MAX_PAYLOAD_LEN, MessageType};
pub use message::{KeyValue, RpcStatus, TtrpcRequest, TtrpcResponse};
#[cfg(unix)]
pub use server::{ServerConfig, ServerHandle, ShimV2Error, TtrpcServer};
pub use service::{
    CallContext, EmptyTaskService, RequestDeadline, ServiceRegistry, TaskApiVersion, TtrpcService,
};
pub use shutdown::ShutdownSignal;
pub use task_api::{
    Any, ConnectRequest, ConnectResponse, CreateTaskRequest, CreateTaskResponse, DeleteRequest,
    DeleteResponse, ExecProcessRequest, KillRequest, Mount, ShutdownRequest, StartRequest,
    StartResponse, StateRequest, StateResponse, TaskStatus, Timestamp, WaitRequest, WaitResponse,
};
pub use task_service::TaskService;
pub use wait::WaitConfig;

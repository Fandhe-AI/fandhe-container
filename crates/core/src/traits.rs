//! オーケストレーション拡張点のトレイト群（TASK-4・CRI-7・PLUG-1・MS-0）。
//!
//! CRI-7（Must・確定）は 4 トレイト（`ContainerRuntime`・`StateStore`・`NetworkPlugin`・
//! `VolumeProvider`）を core に定義し、CRI サーバー層・I/O 層・実行層が互いの具象型を
//! 知らずにトレイトだけで呼び合う構造を求めている。境界配置（PLUG-1・D-14）は次の通り。
//!
//! | トレイト | 実装の置き場所 |
//! | -------- | -------------- |
//! | `ContainerRuntime` | plugin（別プロセス＋UDS。#1869 の設計〔docs/design/plugin-backend-wiring.md。2026-11-13 に #2232 で承認〕。core 側の proxy は #4664） |
//! | `NetworkPlugin` | plugin（別プロセス＋UDS） |
//! | `StateStore` | core に既定実装（ファイルベース）。plugin で差し替え可能 |
//! | `VolumeProvider` | core（データパス。トレイト定義・実装とも core 側） |
//!
//! 本モジュールは索引のみを持ち、実体はサブモジュールに分ける（兄弟 issue #16〜#18・
//! TASK-4.2〜4.4 が同じファイルへ追記する際の衝突を 1 行単位に抑えるため）。
//! `ContainerRuntime`・`NetworkPlugin`・`StateStore`・`VolumeProvider` の 4 トレイトは
//! すべて定義済みである。
//!
//! シグネチャは人間のアーキテクチャレビュー（#19・TASK-4.h1）前の暫定版であり、
//! 「確認済み」の確定仕様ではない。

pub mod container_runtime;
pub mod network_plugin;
pub mod state_store;
pub mod types;
pub mod volume_provider;

pub use container_runtime::{
    CONTAINER_LOG_PATH_MAX_BYTES, CleanupOutcome, CleanupTarget, ContainerInstance,
    ContainerLogPath, ContainerRuntime, ContainerState, ContainerStatus, CreateRequest,
    DeleteRequest, DeleteResponse, ExitTime, KillRequest, KillTarget, PodShmSource, Signal,
    StartRequest, StateRequest, StdinMode, StopRequest, TerminationReason, WaitExitRequest,
};
pub use network_plugin::{
    AttachRequest, AttachResponse, CreateNetnsRequest, CreateNetworkRequest, DeleteNetworkRequest,
    DeleteNetworkResponse, DetachRequest, DetachResponse, IpCidr, MSG_UNPUBLISH_PORT_UNSUPPORTED,
    NetnsName, NetnsStatus, NetworkName, NetworkPlugin, NetworkStatus, PortMapping, Protocol,
    PublishPortRequest, UnpublishPortRequest, UnpublishPortResponse,
};
pub use state_store::{
    ANNOTATION_MAX_KEY_BYTES, ANNOTATIONS_MAX_ENTRIES, ANNOTATIONS_MAX_TOTAL_BYTES, Annotations,
    CgroupPlacement, CgroupPlacementAbsence, CgroupScope, CreateStateRequest, DeleteStateRequest,
    DeleteStateResponse, ExplicitStop, GetStateRequest, HealthStatus, ImageRootfsOwnership,
    ImageRootfsRecord, LaunchIsolationUpdate, ListStateRequest, MAX_CGROUP_SCOPE_BYTES,
    MAX_CURSOR_LEN, MAX_PAGE_SIZE, StateList, StateListCursor, StateRecord, StateRevision,
    StateStore, SupervisionState, UpdateStateRequest,
};
pub use types::{ContainerId, ErrorCode, ErrorDetail, TRAIT_ERROR_MESSAGE_MAX_BYTES, TraitError};
pub use volume_provider::{
    AccessMode, GuestPath, HostBindPath, VolumeAttachRequest, VolumeAttachment,
    VolumeCreateRequest, VolumeDetachRequest, VolumeDetachResponse, VolumeInfo,
    VolumeInspectRequest, VolumeName, VolumeProvider, VolumeRemoveRequest, VolumeRemoveResponse,
    VolumeSource,
};

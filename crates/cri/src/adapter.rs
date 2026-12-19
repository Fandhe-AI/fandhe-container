//! CRI サーバー層から `ContainerRuntime` トレイト境界を呼ぶアダプタ（TASK-59.1・#437・CRI-2・CRI-7・MS-4）。
//!
//! `runtime_service` の RPC ハンドラ（`CreateContainer`・`StartContainer` 等）が、実行層の具象型を
//! 一切知らずにコンテナのライフサイクルを操作するための薄い変換層である。参照してよい core の
//! 項目は `fandhe_container_core::traits` のみで、`oci_runtime`・`exec`・`cgroups` 等の具象モジュールへ
//! 依存しない（CRI-7。依存の向きは cri → core の一方向で、core 側は cri に依存しない）。
//!
//! CRI の語彙（ID 文字列・秒・bool）を受け、`ContainerRuntime` の検証つき要求型へ変換して呼び、
//! 結果のエラーを `CriError`（ERR-3）へ写す。core の型は公開 API へ漏らさず、
//! [`RuntimeContainerStatus`] へ写して返す。
//!
//! 呼び出し元は `runtime_service` の RPC ハンドラと、shim v2 の `shim_v2::TaskService`（TASK-62.5）。
//! 同じ [`RuntimeAdapter`] を clone して両方へ渡せる。
//!
//! **同期 API**: `ContainerRuntime` は同期トレイトで、plugin 越しの実装は REPAIR-5 のタイムアウトを持つ
//! RPC になり得る。async ハンドラからは `tokio::task::spawn_blocking` 上で呼ぶこと（`image_pull` の前例）。
//!
//! **未実装・簡易実装（REPAIR-3）**: 本モジュールは呼び出し境界だけを提供する。RPC ハンドラへの接続は
//! create・start が TASK-59.2（#438。`CriRuntimeService::with_runtime` で注入したときだけ有効）、
//! stop・delete が TASK-59.3（#439。接続済み）、全ライフサイクルの結合試験は TASK-59.4（#440。`tests/adapter_integration.rs`）で実施済みで、
//! `ContainerRuntime` の実装（plugin 側。TASK-114）も本モジュールの範囲外である
//! （bundle の供給は [`BundleProvider`] の注入点だけを定義し、config 変換と bundle の寿命は `crate::bundle`）。

use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fandhe_container_core::traits::{
    Annotations, CleanupOutcome, ContainerId, ContainerLogPath, ContainerRuntime, ContainerState,
    ContainerStatus, CreateRequest, DeleteRequest, DeleteResponse, KillRequest, PodShmSource,
    Signal, StartRequest, StateRequest, StdinMode, StopRequest, TerminationReason, TraitError,
    WaitExitRequest,
};
use tonic::Status;

use crate::error::{CriError, CriErrorCode};
use crate::port_mapping::PodPortPublish;
use crate::runtime::v1::ContainerState as CriContainerState;
use crate::runtime::v1::{ContainerConfig, PodSandboxConfig};

/// 実行層が報告した生の状態（CRI の外向き状態へ写す前の区別。CRI-2・REPAIR-5）。
///
/// CRI の `ContainerCreated` は実行層の Creating と Created を区別しない。しかし作成完了の検査や
/// 「未起動と確定できるか」の判定では、Creating（作成途中で結果が不確定）を Created と同一視してはならない。
/// 判定は [`RuntimeContainerStatus::lifecycle`] のこの値で行う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuntimeLifecycle {
    /// 作成途中（完了未確定）。
    Creating,
    /// 作成完了・未起動。
    Created,
    /// 実行中。
    Running,
    /// 停止済み。
    Stopped,
    /// 未知の状態（将来追加される状態を含む）。
    Unknown,
}

/// 実行層が報告した特別な終了理由（core の `TerminationReason` を写した値。CRI-2・CORE-4）。
///
/// core の型を cri の公開 API へ漏らさないための型。`ContainerStatus.reason` の `OOMKilled` の元になる。
/// 将来の理由追加に備えて `#[non_exhaustive]` とする。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuntimeTerminationReason {
    /// cgroup の OOM killer によって kill された。
    OomKilled,
}

impl RuntimeTerminationReason {
    /// core の理由を写す。未知の理由（将来追加分）は `None`（理由なしとして扱い、reason を捏造しない）。
    fn from_core(reason: TerminationReason) -> Option<Self> {
        match reason {
            TerminationReason::OomKilled => Some(Self::OomKilled),
            _ => None,
        }
    }
}

/// `ContainerRuntime` の状態照会結果を CRI 側の語彙へ写した値（CRI-2）。
///
/// core の型を cri の公開 API へ漏らさないための型。将来の拡張に備えて `#[non_exhaustive]` とする。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RuntimeContainerStatus {
    /// コンテナ ID。
    pub id: String,
    /// CRI の状態。Creating・Created は `ContainerCreated`、Running は `ContainerRunning`、
    /// Stopped は `ContainerExited`、将来追加される未知の状態は `ContainerUnknown` に写す。
    pub state: CriContainerState,
    /// 実行層が報告した生の状態。完了・未起動の厳密な判定はこちらで行う（`state` は Creating を Created に写す）。
    pub lifecycle: RuntimeLifecycle,
    /// init プロセスの PID（判明していれば）。
    pub pid: Option<u32>,
    /// 終了コード（Stopped で判明していれば）。
    pub exit_code: Option<i32>,
    /// 特別な終了理由（実行層が報告したときだけ。`None` は「OOM ではない」と「未検出」を区別しない。CRI-2・CORE-4）。
    pub termination: Option<RuntimeTerminationReason>,
    /// 終了検知時刻（UNIX epoch からのナノ秒。Stopped で core が記録していたときだけ。未記録は `None`で、
    /// 値を捏造しない。CRI-5・OCI-5・SUP-1・#3682）。
    pub exited_at_nanos: Option<i64>,
    /// インスタンス識別子（同じ ID の削除と再作成で変わる不透明な値。実行層が報告したときだけ。`None` は
    /// 同一性を判定できない。shim v2 の exec 登録簿の照合に使う。CRI-5・SEC-1・CORE-1・#4220）。
    pub instance: Option<u64>,
}

/// コンテナのインスタンス識別子の照合規則（shim v2 の exec 登録簿と RuntimeService の Exec の起動で共有する。
/// #4220・#4286・CRI-5・SEC-1・CORE-1）。
///
/// `expected` は登録・URL 発行時に実行層が報告した値、`current` は照合時点で同じ実行層から読んだ値。
/// `None` 同士は判定できないので通す（識別子を報告しない実装・記録の無い旧い状態は保護されない）。
/// 値が違うもの・片側だけ `None` のものは不一致（fail-closed）。値の大小に意味は持たせず等値だけを見る。
pub fn instance_matches(expected: Option<u64>, current: Option<u64>) -> bool {
    expected == current
}

impl From<&ContainerStatus> for RuntimeContainerStatus {
    fn from(s: &ContainerStatus) -> Self {
        let (state, lifecycle) = match s.state() {
            ContainerState::Creating => (
                CriContainerState::ContainerCreated,
                RuntimeLifecycle::Creating,
            ),
            ContainerState::Created => (
                CriContainerState::ContainerCreated,
                RuntimeLifecycle::Created,
            ),
            ContainerState::Running => (
                CriContainerState::ContainerRunning,
                RuntimeLifecycle::Running,
            ),
            ContainerState::Stopped => (
                CriContainerState::ContainerExited,
                RuntimeLifecycle::Stopped,
            ),
            _ => (
                CriContainerState::ContainerUnknown,
                RuntimeLifecycle::Unknown,
            ),
        };
        Self {
            id: s.id().as_str().to_owned(),
            state,
            lifecycle,
            pid: s.pid().map(|p| p.get()),
            exit_code: s.exit_code(),
            termination: s
                .termination_reason()
                .and_then(RuntimeTerminationReason::from_core),
            exited_at_nanos: s.exited_at().map(|t| t.as_unix_nanos()),
            instance: s.instance().map(|i| i.value()),
        }
    }
}

/// CRI の `CreateContainer` が実行層へイメージ ID を渡す `CreateRequest` の annotations の予約キー（OCI-7・CRI-2・#2791）。
///
/// 値は [`crate::bundle::ResolvedImage::id_str`]（image ID = config digest）。状態記録の annotations は
/// `CreateRequest` からしか入らず、CRI 利用者の annotations や config.json の値は混ざらない。
pub const CRI_IMAGE_ID_ANNOTATION: &str = "io.fandhe.container.cri.image-id";

/// CRI の `cdi_devices` の完全修飾名を実行層へ渡す `CreateRequest` の annotations の予約キー（GPU-2・CRI-2・#2774）。
///
/// 値は名前を `,` で連結したもの。実行層（plugin-cri）は値を信頼せず、起動オプション文書の上限と形で検証し直す。
/// 名前の合計は core の annotations の合計の上限（`ANNOTATIONS_MAX_TOTAL_BYTES`）にも収まる必要があり、超えれば入口で
/// `INVALID_ARGUMENT`（ほかの注釈の分は [`RuntimeAdapter::with_annotation_reserve`]）。
/// 利用者の annotations がこのキーを持てば bundle 変換が `INVALID_ARGUMENT` で拒否する（cri だけが付ける）。
pub const CRI_CDI_DEVICES_ANNOTATION: &str = "io.fandhe.container.cri.cdi-devices";
/// `cdi_devices` の最大件数（supervisor の起動オプション文書の `CDI_DEVICE_MAX_RECORDS` と同じ。plugin-cri の試験で照合）。
pub const CRI_CDI_DEVICES_MAX: usize = 128;
/// CDI の名前 1 件の最大バイト数（supervisor の `CDI_DEVICE_RECORD_MAX` と同じ。plugin-cri の試験で照合）。
pub const CRI_CDI_DEVICE_NAME_MAX: usize = 256;

/// delete の後始末 1 件の結果を CRI 側の語彙へ写した値（core の `CleanupOutcome` を写す。
/// OCI-7・CRI-2・SUP-7・REPAIR-4・#2633）。
///
/// core の型を公開 API へ漏らさないための型。`Kept` の `code` は core の `ErrorCode` を
/// [`CriError`] の写像表（`From<&TraitError>`）と同じ規則で写した値。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuntimeCleanupOutcome {
    /// この層では対象が無い。既定値。
    #[default]
    NotApplicable,
    /// 消した。
    Removed,
    /// 既に無かった。
    AlreadyAbsent,
    /// 同じ ID が再作成済みで、新しいインスタンスの資源として消さずに残した（失敗ではない。SUP-7・#3143）。
    Superseded,
    /// 消せずに残した。
    Kept {
        /// 残した理由の分類。
        code: CriErrorCode,
    },
}

impl RuntimeCleanupOutcome {
    /// core の結果を写す。未知の値（将来追加分）は成功に見せず `Kept { Internal }` へ倒す（fail-closed）。
    fn from_core(outcome: CleanupOutcome) -> Self {
        match outcome {
            CleanupOutcome::NotApplicable => Self::NotApplicable,
            CleanupOutcome::Removed => Self::Removed,
            CleanupOutcome::AlreadyAbsent => Self::AlreadyAbsent,
            CleanupOutcome::Superseded => Self::Superseded,
            CleanupOutcome::Kept { code } => Self::Kept {
                code: CriError::from(&TraitError::new(code, "")).code(),
            },
            _ => Self::Kept {
                code: CriErrorCode::Internal,
            },
        }
    }
}

/// `ContainerRuntime::delete` の結果を CRI 側の語彙へ写した値（CRI-2）。
///
/// core の `DeleteResponse` を公開 API へ漏らさず、将来の拡張に備えて `#[non_exhaustive]` とする。
/// 後始末（rootfs・ログ・イメージ参照）の結果を載せる。cri-api の `RemoveContainerResponse` にはフィールドが無い
/// （無改変。CRI-3）ため、`runtime_service` は結果を応答へ載せない。残した資源は後始末をした層
/// （`fandhe-container-plugin-cri`）が構造化ログで出す。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RuntimeDeleteResult {
    /// イメージ由来 rootfs の後始末の結果。
    pub image_rootfs: RuntimeCleanupOutcome,
    /// supervisor ログの後始末の結果。
    pub supervisor_log: RuntimeCleanupOutcome,
    /// コンテナログの後始末の結果。
    pub container_log: RuntimeCleanupOutcome,
    /// イメージ参照（OCI-7）の解除の結果。実行層がイメージ参照つきで作ったコンテナだけ `Removed` 等になる。
    pub image_ref: RuntimeCleanupOutcome,
}

impl From<&DeleteResponse> for RuntimeDeleteResult {
    fn from(resp: &DeleteResponse) -> Self {
        Self {
            image_rootfs: RuntimeCleanupOutcome::from_core(resp.image_rootfs()),
            supervisor_log: RuntimeCleanupOutcome::from_core(resp.supervisor_log()),
            container_log: RuntimeCleanupOutcome::from_core(resp.container_log()),
            image_ref: RuntimeCleanupOutcome::from_core(resp.image_ref()),
        }
    }
}

/// `ContainerRuntime` のエラーを ERR-3 の gRPC ステータスへ写す。
///
/// 写像は [`CriError`] の `From<&TraitError>`（`crate::error`）に一本化されており、本関数はその薄いラッパー
/// （未知のコードは `Internal`、メッセージは 4096 バイトへ切り詰め）。
pub fn trait_error_to_status(err: &TraitError) -> Status {
    Status::from(CriError::from(err))
}

/// [`BundleProvider::prepare`] への入力（CRI-1・CRI-2・#2395）。
///
/// `sandbox_config` は要求ではなくサンドボックスの登録記録（RunPodSandbox 時に上限検証済み）の複製で、
/// hostname・namespace_options の正は登録記録である。`CreateContainerRequest.sandbox_config` は使わない。
/// 将来の項目追加に備えて `#[non_exhaustive]` とし、外部 crate は [`BundleRequest::new`] で作る。
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct BundleRequest<'a> {
    /// コンテナ ID（`CreateContainer` が採番した値）。
    pub container_id: &'a str,
    /// 所属サンドボックスの ID。
    pub sandbox_id: &'a str,
    /// 所属サンドボックスの登録済み設定。
    pub sandbox_config: &'a PodSandboxConfig,
    /// 作成するコンテナの設定。
    pub config: &'a ContainerConfig,
    /// 所属サンドボックスの pod network namespace のパス（[`PodNetworkProvider::set_up`] が返した値。
    /// 無ければ `None`）。`namespace_options.network` が `POD` のときだけ `linux.namespaces` の network に
    /// `path` として出す（#2675・CRI-2・NET-1）。
    pub pod_netns_path: Option<&'a Path>,
    /// pod の保持役が作った user・ipc namespace のパス（CRI-2・CORE-3。#2674）。`Some` で ipc が `POD` のとき
    /// だけ ipc を join にする。`CriRuntimeService` は保持役の provider を注入したときだけ、自 sandbox の記録の pid から作った値を渡す（#2876）。
    /// パスは sandbox の記録の保持役の pid から `crate::bundle::PodNamespacePaths::for_holder_pid` で作る（#2776）。
    pub pod_namespaces: Option<&'a crate::bundle::PodNamespacePaths>,
    /// 立ったら rootfs の用意（レイヤー展開）をエントリ単位で打ち切る取り消しの旗（REPAIR-5・CRI-2・#2899）。
    /// `CreateContainer` の RPC が期限切れで worker を手放したときに立つ。`None` は取り消しなし。
    pub cancel: Option<&'a std::sync::atomic::AtomicBool>,
}

impl<'a> BundleRequest<'a> {
    /// 各項目から入力を作る。
    pub fn new(
        container_id: &'a str,
        sandbox_id: &'a str,
        sandbox_config: &'a PodSandboxConfig,
        config: &'a ContainerConfig,
    ) -> Self {
        Self {
            container_id,
            sandbox_id,
            sandbox_config,
            config,
            pod_netns_path: None,
            pod_namespaces: None,
            cancel: None,
        }
    }

    /// rootfs の用意を打ち切る取り消しの旗を足す（#2899）。
    #[must_use]
    pub fn with_cancel(mut self, cancel: &'a std::sync::atomic::AtomicBool) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// pod network namespace のパスを足す（#2675）。
    #[must_use]
    pub fn with_pod_netns_path(mut self, path: Option<&'a Path>) -> Self {
        self.pod_netns_path = path;
        self
    }

    /// pod の user・ipc・net namespace のパスを足す（#2674・#2878）。
    #[must_use]
    pub fn with_pod_namespaces(
        mut self,
        pod_namespaces: &'a crate::bundle::PodNamespacePaths,
    ) -> Self {
        self.pod_namespaces = Some(pod_namespaces);
        self
    }
}

/// pod の network namespace を `NetworkPlugin` 経由で作って結線する注入点（#2675・CRI-2・NET-1・PLUG-1）。
///
/// `RunPodSandbox`（`namespace_options.network` が `POD`）が worker スレッドから [`PodNetworkProvider::set_up`] を、
/// `StopPodSandbox`・`RemovePodSandbox` が [`PodNetworkProvider::tear_down`] を呼ぶ。実装は plugin-cri が
/// `NetworkPlugin`（core のトレイト境界）へ写して差す。cri は net の具象型を知らない（CRI-7）。
///
/// # 保持役の netns の契約（#2878・NET-3）
///
/// [`PodNetworkRequest::holder_namespaces`] が `Some` のとき、pod の netns は保持役が作ったもの（`/proc/<pid>/ns/net`）で、
/// provider は新しい netns を作らず、その netns を結線する。返す [`PodNetns`] のパスは
/// `holder_namespaces().net()` と完全一致させる（`CriRuntimeService` が照合し、食い違えば `INTERNAL` で
/// 失敗にして `tear_down` で回収する）。結線できない provider は資源を作らずに `Err`（`UNIMPLEMENTED`）を返す。
///
/// **簡易実装（REPAIR-3）**: コンテナが netns へ入る側（core の join）は #2872 で実装済みで、保持役がある構成では
/// bundle が保持役の netns へ join する。本番の plugin-cri はまだ provider を注入しない（H10・#2879。
/// `docs/design/cri-config-acceptance.md` の順 13）。
/// エラー文言に config の値・パスを含めないこと。
pub trait PodNetworkProvider: Send + Sync {
    /// サンドボックスの netns を作って結線し、そのパスを返す。失敗時は資源を残さない（残るなら `Err` で報告）。
    /// 割り当てた IP は [`PodNetns::with_ips`] で報告できる。報告しなければ Status の network は空（CRI-2・NET-3）。
    fn set_up(&self, req: &PodNetworkRequest<'_>) -> Result<PodNetns, CriError>;

    /// `set_up` で用意した資源を解放する。冪等で、未知の ID・不在は `Ok`。失敗は資源が残るとみなされる。
    fn tear_down(&self, sandbox_id: &str) -> Result<(), CriError>;
}

/// [`PodNetworkProvider::set_up`] への入力。将来の項目追加に備えて `#[non_exhaustive]`。
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct PodNetworkRequest<'a> {
    /// サンドボックス ID（`RunPodSandbox` が採番した値）。
    pub sandbox_id: &'a str,
    /// サンドボックスの設定（dns_config 等。現状の実装は読まない）。公開指定は [`Self::port_publishes`] を使い、
    /// `config.port_mappings` を直接読まない（検証済みの値だけを下流へ流すため）。
    pub config: &'a PodSandboxConfig,
    /// 検証済みの公開指定（`port_mappings` のうち `host_port > 0` のもの。#2676・CRI-2・NET-3）。
    port_publishes: &'a [PodPortPublish],
    /// pod の保持役の namespace（net は `/proc/<pid>/ns/net`。#2878・NET-3）。無ければ provider が netns を作る。
    holder_namespaces: Option<&'a crate::bundle::PodNamespacePaths>,
}

impl<'a> PodNetworkRequest<'a> {
    /// 各項目から入力を作る。公開指定は空（[`Self::with_port_publishes`] で足す）。
    pub fn new(sandbox_id: &'a str, config: &'a PodSandboxConfig) -> Self {
        Self {
            sandbox_id,
            config,
            port_publishes: &[],
            holder_namespaces: None,
        }
    }

    /// 検証済みの公開指定を足す。
    pub fn with_port_publishes(mut self, port_publishes: &'a [PodPortPublish]) -> Self {
        self.port_publishes = port_publishes;
        self
    }

    /// 保持役の namespace を足す（#2878）。`set_up` は新しい netns を作らず `net()` の netns を結線する。
    #[must_use]
    pub fn with_holder_namespaces(mut self, p: &'a crate::bundle::PodNamespacePaths) -> Self {
        self.holder_namespaces = Some(p);
        self
    }

    /// 保持役の namespace。`Some` のとき provider は [`PodNetworkProvider`] の契約に従う。
    pub fn holder_namespaces(&self) -> Option<&'a crate::bundle::PodNamespacePaths> {
        self.holder_namespaces
    }

    /// 検証済みの公開指定。`set_up` はこれをすべて公開するか、失敗して資源を残さない。
    pub fn port_publishes(&self) -> &'a [PodPortPublish] {
        self.port_publishes
    }
}

/// [`PodNetworkProvider::set_up`] の結果（結線済みの pod network namespace）。
///
/// 将来の項目の追加に備えて `#[non_exhaustive]` とし、[`PodNetns::new`] で作る。
///
/// IP は provider が [`PodNetns::with_ips`] で報告した値だけを保持し、`PodSandboxStatus.network` へそのまま返す
/// （サブネットのリース等からの推測はしない。無報告なら Status の network は空。CRI-2・NET-3・REPAIR-3）。
/// provider は plugin 側の実装で untrusted のため、`with_ips` が型（`IpAddr`）・範囲・重複・件数を検証する（SEC-1）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PodNetns {
    path: PathBuf,
    ip: Option<IpAddr>,
    additional_ips: Vec<IpAddr>,
}

/// 追加 IP の保持件数の上限。メモリの有界化のための値で、Kubernetes の意味論ではない（件数は取り込み前に検査する）。
pub const MAX_POD_ADDITIONAL_IPS: usize = 8;

/// IPv4 射影形を IPv4 に寄せ、pod の IP になり得ない範囲を拒否する（`port_mapping` の host_ip と同じ IPv4 範囲）。
fn canonical_pod_ip(ip: IpAddr) -> Result<IpAddr, CriError> {
    let ip = ip.to_canonical();
    let bad = match ip {
        IpAddr::V4(v4) => {
            // 添字アクセスを避け、分配束縛で先頭オクテットを取り出す。
            let [first, ..] = v4.octets();
            v4.is_unspecified()
                || v4.is_loopback()
                || first == 0
                || v4.is_multicast()
                || first >= 240
        }
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_loopback() || v6.is_multicast(),
    };
    if bad {
        Err(CriError::internal("invalid pod ip report"))
    } else {
        Ok(ip)
    }
}

impl PodNetns {
    /// Linux 側の netns の絶対パスから作る。bundle の `linux.namespaces[].path` へ載せる値なので、ホスト OS に
    /// よらず `SpecBundleProvider` と同じ規則（`crate::bundle::spec` の `check_host_source`: `/` 始まり・`\` 無し・
    /// `.`・`..`・空要素無し・4096 バイト以内・NUL 無し）で検証する（provider が受けたパスを bundle が拒否する
    /// 食い違いを作らない。壊れた値を bundle へ流さない多層防御。違反は `INTERNAL`）。
    pub fn new(path: PathBuf) -> Result<Self, CriError> {
        let ok = path
            .to_str()
            .is_some_and(|s| crate::bundle::spec::check_host_source("pod netns path", s).is_ok());
        if ok {
            Ok(Self {
                path,
                ip: None,
                additional_ips: Vec::new(),
            })
        } else {
            Err(CriError::internal("invalid pod network namespace path"))
        }
    }

    /// netns のパス。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// provider が割り当てた IP（主 IP と追加 IP）の報告を足す（CRI-2・NET-3）。
    ///
    /// 射影形（`::ffff:a.b.c.d`）は IPv4 に正規化する。未指定・loopback・multicast（IPv4 は加えて 0/8・240/4）、
    /// 追加 IP 同士および主 IP との重複、[`MAX_POD_ADDITIONAL_IPS`] 超過は `INTERNAL`（文言は固定で値を含めない）。
    pub fn with_ips(mut self, ip: IpAddr, additional: Vec<IpAddr>) -> Result<Self, CriError> {
        if additional.len() > MAX_POD_ADDITIONAL_IPS {
            return Err(CriError::internal("invalid pod ip report"));
        }
        let primary = canonical_pod_ip(ip)?;
        let mut extra: Vec<IpAddr> = Vec::with_capacity(additional.len());
        for a in additional {
            let a = canonical_pod_ip(a)?;
            if a == primary || extra.contains(&a) {
                return Err(CriError::internal("invalid pod ip report"));
            }
            extra.push(a);
        }
        self.ip = Some(primary);
        self.additional_ips = extra;
        Ok(self)
    }

    /// 報告された主 IP。無報告なら `None`。
    pub fn ip(&self) -> Option<IpAddr> {
        self.ip
    }

    /// 報告された追加 IP（主 IP を含まない）。
    pub fn additional_ips(&self) -> &[IpAddr] {
        &self.additional_ips
    }
}

/// pod の namespace を持ち続ける「保持役」プロセスの注入点（#2871・CRI-2・CORE-3・REPAIR-5。設計は
/// `docs/design/pod-namespace-holder.md`、実装単位 H4）。
///
/// `RunPodSandbox` が [`PodNamespaceHolderProvider::spawn`] で保持役を起動し、`StopPodSandbox`・
/// `RemovePodSandbox` が [`PodNamespaceHolderProvider::release`] で解放する。`PodSandboxStatus`・
/// `ListPodSandbox`・`CreateContainer` は [`PodNamespaceHolderProvider::liveness`] で死活を照会し、
/// 保持役が死んだ sandbox を `SANDBOX_NOTREADY`（`CreateContainer` は `FAILED_PRECONDITION`）にする。
/// キーは sandbox ID（[`PodNetworkProvider::tear_down`] と同じ）。pid と子プロセスの対応は実装側が持つ。
///
/// 実装は `/proc`・pidfd・シグナルを扱うため cri には置かない（cri は 3 OS でビルドされる。CRI-7）。
/// **未実装・簡易実装（REPAIR-3）**: 本番の実装（supervisor の `pod-holder` モードを exec する provider）は plugin-cri の
/// `ProductionPodHolder`（H6・#2877。Linux・非 root の本番構成で注入）。pid から namespace のパスを作って bundle へ渡す配線は
/// H5（#2876）で `CriRuntimeService` に実装済み。本 trait は
/// 注入点と sandbox 記録への pid の保持（メモリ上）に加え、保持役の素性（[`HolderIdentity`]）の記録と、再採用した記録の
/// 終了済み確認（[`PodNamespaceHolderProvider::observe_process_start`]。R11・#2940）を定める。再採用した記録の pid は
/// namespace のパス・シグナルの根拠にしない（診断と終了済みの確認だけ。SEC-5・SEC-1）。
/// エラー文言に config の値・パス・pid を含めないこと。
pub trait PodNamespaceHolderProvider: Send + Sync {
    /// 保持役を起動し、READY を受けて pid を返す。`req.ready_timeout()` 以内に戻ること（REPAIR-5）。
    /// 失敗・期限超過のときは子を SIGKILL して回収してから `Err` を返し、資源を残さない。
    /// SIGKILL の後も回収を確認できない子が残るときだけ例外で、provider が子を sandbox ID 付きで保持し、
    /// [`CriError::with_resource_retained`] 付きの `Err` を返す（呼び出し側は記録を残し、`release` で回収を再試行する）。
    fn spawn(&self, req: &PodHolderRequest<'_>) -> Result<PodHolder, CriError>;

    /// 保持役を解放する（stdin を閉じる → `timeout` まで待つ → 超過なら SIGKILL → 回収）。冪等で、
    /// 未知の ID・解放済みは `Ok`。`Err` は保持役が残りうることを意味し、呼び出し側は記録を残して再試行する。
    fn release(&self, sandbox_id: &str, timeout: Duration) -> Result<(), CriError>;

    /// 保持役が生きているかを返す。ブロックせず、回収もしない（pid を zombie のまま保って再利用を防ぐため。
    /// 記録が残る間は実装が回収しない契約）。cri のロックを保ったまま呼ばれることはない。
    /// `Err` は判定不能で、呼び出し側は fail-closed に not ready として扱う。
    fn liveness(&self, sandbox_id: &str) -> Result<PodHolderLiveness, CriError>;

    /// 再採用した記録の保持役 pid の `/proc/<pid>/stat` を読むだけの観測（R11・#2940・CRI-2・SEC-5）。
    ///
    /// `readopt_sandboxes` が、素性を持つ記録 1 件につき 1 回、registry のロックの外で呼ぶ。結果は診断と「終了済み」の
    /// 確認にだけ使い、Ready・namespace のパス・シグナルの根拠にしない。契約: ブロックしない・pidfd を開かない・
    /// シグナルを送らない・回収しない・`/proc/<pid>/ns/*` に触れない。エラー文言に pid・パスを含めない。
    /// 既定実装は観測できない（`UNIMPLEMENTED`。呼び出し側は「観測できず」として数える）。
    fn observe_process_start(&self, _pid: u32) -> Result<ProcessStartObservation, CriError> {
        Err(CriError::unimplemented(
            "observing a recorded pod holder is not supported",
        ))
    }
}

/// [`PodNamespaceHolderProvider::observe_process_start`] の結果。将来の項目追加に備えて `#[non_exhaustive]`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessStartObservation {
    /// `/proc/<pid>` が無い（終了済み）。
    Absent,
    /// pid のプロセスが居る。`/proc/<pid>/stat` の starttime（22 番目のフィールド。クロック数）。
    Present {
        /// starttime。
        start_time_ticks: u64,
    },
}

/// nsfs 上の namespace の素性（`st_dev`・`st_ino`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamespaceIdentity {
    /// `st_dev`。
    pub dev: u64,
    /// `st_ino`。
    pub ino: u64,
}

/// 起動中の保持役の素性（pid・starttime・user / ipc / net の namespace）。R11・#2940・CRI-2・SEC-5。
///
/// provider が READY の検証後に集めて [`PodHolder::from_identity`] で返す。`CriRuntimeService` は記録ファイルへ
/// 診断用に書き写すが、再採用した記録の素性から [`PodHolder`] を作る口は無い（再採用した pid から namespace の
/// パスやシグナルを作らない。型で分ける）。将来の項目追加に備えて `#[non_exhaustive]`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HolderIdentity {
    pid: std::num::NonZeroU32,
    start_time_ticks: u64,
    user: NamespaceIdentity,
    ipc: NamespaceIdentity,
    net: NamespaceIdentity,
    /// pod の pid namespace（保持役の `pid_for_children`。pid を共有する sandbox だけ。#4816）。
    pid_ns: Option<NamespaceIdentity>,
    /// 保持役の mount ns の `/dev/shm` に載せた pod の tmpfs のルート（READY の shm。nsfs ではない。#4823）。
    shm: NamespaceIdentity,
    /// pod の uts namespace（保持役に hostname を渡した sandbox だけ。#4611）。記録ファイルには書かない（メモリ上だけ）。
    uts: Option<NamespaceIdentity>,
}

/// 素性の項目の整合性（supervisor の `PodHolderReady::new` と同じ不変条件）。pid は `1..=i32::MAX`、ino は非 0 で
/// 互いに異なり、dev は 3 つで一致（nsfs は 1 つの superblock）。
pub(crate) fn holder_fields_consistent(
    pid: u32,
    user: NamespaceIdentity,
    ipc: NamespaceIdentity,
    net: NamespaceIdentity,
) -> bool {
    let pid_ok = (1..=i32::MAX as u32).contains(&pid);
    let ino_ok = user.ino != 0
        && ipc.ino != 0
        && net.ino != 0
        && user.ino != ipc.ino
        && user.ino != net.ino
        && ipc.ino != net.ino;
    let dev_ok = user.dev == ipc.dev && user.dev == net.dev;
    pid_ok && ino_ok && dev_ok
}

impl HolderIdentity {
    /// 検証つきで作る。不変条件を満たさなければ `INVALID_ARGUMENT`（固定文言。値を載せない）。
    pub fn new(
        pid: u32,
        start_time_ticks: u64,
        user: NamespaceIdentity,
        ipc: NamespaceIdentity,
        net: NamespaceIdentity,
        shm: NamespaceIdentity,
    ) -> Result<Self, CriError> {
        let bad = || CriError::invalid_argument("pod holder identity is inconsistent");
        // shm は tmpfs のルート。dev・ino は非 0 で、dev は nsfs と違う（supervisor の `PodHolderReady::new` と同じ。#4823）。
        if !holder_fields_consistent(pid, user, ipc, net)
            || shm.dev == 0
            || shm.ino == 0
            || shm.dev == user.dev
        {
            return Err(bad());
        }
        let pid = std::num::NonZeroU32::new(pid).ok_or_else(bad)?;
        Ok(Self {
            pid,
            start_time_ticks,
            user,
            ipc,
            net,
            pid_ns: None,
            shm,
            uts: None,
        })
    }

    /// pod の pid namespace の素性を添える（pid を共有する sandbox。CRI-2・SEC-5・#4816）。ino が 0・他の ns と重なる・
    /// dev が違うなら `INVALID_ARGUMENT`（固定文言）。
    pub fn with_pid_ns(mut self, pid_ns: NamespaceIdentity) -> Result<Self, CriError> {
        let mut others = vec![self.user, self.ipc, self.net];
        others.extend(self.uts);
        if pid_ns.ino == 0
            || pid_ns.dev != self.user.dev
            || others.iter().any(|o| o.ino == pid_ns.ino)
        {
            return Err(CriError::invalid_argument(
                "pod holder identity is inconsistent",
            ));
        }
        self.pid_ns = Some(pid_ns);
        Ok(self)
    }

    /// pod の uts namespace の素性を添える（保持役に hostname を渡した sandbox。CRI-2・CORE-3・SEC-5・#4611）。ino が 0・
    /// 他の ns（pid ns を含む）と重なる・dev が違うなら `INVALID_ARGUMENT`（固定文言）。
    pub fn with_uts(mut self, uts: NamespaceIdentity) -> Result<Self, CriError> {
        let mut others = vec![self.user, self.ipc, self.net];
        others.extend(self.pid_ns);
        if uts.ino == 0 || uts.dev != self.user.dev || others.iter().any(|o| o.ino == uts.ino) {
            return Err(CriError::invalid_argument(
                "pod holder identity is inconsistent",
            ));
        }
        self.uts = Some(uts);
        Ok(self)
    }

    /// pod の uts namespace の素性（hostname を渡さなかった sandbox は `None`。#4611）。
    pub fn uts(&self) -> Option<NamespaceIdentity> {
        self.uts
    }

    /// pod の `/dev/shm` の tmpfs のルートの素性（READY の値。`--pod-shm` の照合に使う。CRI-2・CORE-3・SEC-1・#4823）。
    pub fn shm(&self) -> NamespaceIdentity {
        self.shm
    }

    /// pod の pid namespace の素性（pid を共有しない sandbox は `None`）。
    pub fn pid_ns(&self) -> Option<NamespaceIdentity> {
        self.pid_ns
    }

    /// 保持役の pid。
    pub fn pid(&self) -> std::num::NonZeroU32 {
        self.pid
    }

    /// `/proc/<pid>/stat` の starttime（クロック数）。
    pub fn start_time_ticks(&self) -> u64 {
        self.start_time_ticks
    }

    /// user namespace の素性。
    pub fn user(&self) -> NamespaceIdentity {
        self.user
    }

    /// ipc namespace の素性。
    pub fn ipc(&self) -> NamespaceIdentity {
        self.ipc
    }

    /// net namespace の素性。
    pub fn net(&self) -> NamespaceIdentity {
        self.net
    }
}

/// [`PodNamespaceHolderProvider::spawn`] への入力。将来の項目追加に備えて `#[non_exhaustive]`。
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct PodHolderRequest<'a> {
    /// サンドボックス ID（`RunPodSandbox` が採番した値）。
    pub sandbox_id: &'a str,
    /// サンドボックスの設定。
    pub config: &'a PodSandboxConfig,
    ready_timeout: Duration,
}

impl<'a> PodHolderRequest<'a> {
    /// 各項目から入力を作る。
    pub fn new(sandbox_id: &'a str, config: &'a PodSandboxConfig, ready_timeout: Duration) -> Self {
        Self {
            sandbox_id,
            config,
            ready_timeout,
        }
    }

    /// READY を待つ上限。`spawn` はこれ以内に戻る。
    pub fn ready_timeout(&self) -> Duration {
        self.ready_timeout
    }

    /// sandbox が pod の pid namespace を求めるか（`namespace_options.pid` が `POD`。未指定は CRI の既定値の `POD`。
    /// CRI-2・#4816）。真なら provider は保持役に pid ns と pod-init を作らせる。`CONTAINER`・`NODE`・`TARGET`・未知の値は
    /// 求めない（pid ns を作らない。受け入れの判断は `RunPodSandbox` の検証が担う）。
    pub fn shares_pod_pid(&self) -> bool {
        let mode = self
            .config
            .linux
            .as_ref()
            .and_then(|l| l.security_context.as_ref())
            .and_then(|s| s.namespace_options.as_ref())
            .map_or(crate::runtime::v1::NamespaceMode::Pod as i32, |o| o.pid);
        mode == crate::runtime::v1::NamespaceMode::Pod as i32
    }
}

/// [`PodNamespaceHolderProvider::spawn`] の結果（保持役の pid と、あれば素性）。将来の項目追加に備えて `#[non_exhaustive]`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PodHolder {
    pid: std::num::NonZeroU32,
    identity: Option<HolderIdentity>,
}

impl PodHolder {
    /// 保持役の pid から作る（0 は表現できない）。
    pub fn new(pid: std::num::NonZeroU32) -> Self {
        Self {
            pid,
            identity: None,
        }
    }

    /// 素性つきで作る（pid は素性から導くので食い違いを表現できない。R11・#2940）。
    pub fn from_identity(identity: HolderIdentity) -> Self {
        Self {
            pid: identity.pid(),
            identity: Some(identity),
        }
    }

    /// 起動時に集めた素性。`new` で作った保持役（検証が無効な構成・試験用の偽 provider）は `None`
    /// （記録ファイルでは `holder=-`）。
    pub fn identity(&self) -> Option<&HolderIdentity> {
        self.identity.as_ref()
    }

    /// 保持役の pid（`/proc/<pid>/ns/*` の入力。パスへの変換は `CriRuntimeService` が H5〔#2876〕で行う）。
    pub fn pid(&self) -> std::num::NonZeroU32 {
        self.pid
    }
}

/// [`PodNamespaceHolderProvider::liveness`] の結果。真偽値にせず将来の状態を足せる形にする。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PodHolderLiveness {
    /// 生きている。
    Alive,
    /// 終了している。
    Exited,
}

/// [`BundleProvider::prepare`] の結果（bundle のパスと、実際に適用する値の報告。#2771・CRI-2・OCI-1・SEC-5）。
///
/// 将来の報告項目の追加に備えて `#[non_exhaustive]` とし、[`PreparedBundle::new`] と `with_*` で作る。
/// `CriRuntimeService` が受け取って `ContainerRecord` に記録し、`ContainerStatus` の `user`・`stop_signal` と
/// StopContainer が使うシグナルに反映する。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PreparedBundle {
    path: PathBuf,
    user: Option<crate::bundle::AppliedUser>,
    stop_signal: Option<crate::runtime::v1::Signal>,
    image: Option<crate::bundle::ResolvedImage>,
}

impl PreparedBundle {
    /// 報告なしで bundle のパスだけを返す。
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            user: None,
            stop_signal: None,
            image: None,
        }
    }
    /// create 時に解決したイメージ（image ID と digest 参照）の報告を足す（#2831。`image_ref`・`image_id` の元）。
    pub fn with_image(mut self, image: crate::bundle::ResolvedImage) -> Self {
        self.image = Some(image);
        self
    }
    /// 解決したイメージ（報告が無ければ `None`。`image_ref`・`image_id` は空になる）。
    pub fn image(&self) -> Option<&crate::bundle::ResolvedImage> {
        self.image.as_ref()
    }
    /// 起動時に適用する uid・gid・補助グループの報告を足す。
    pub fn with_user(mut self, user: crate::bundle::AppliedUser) -> Self {
        self.user = Some(user);
        self
    }
    /// 実際に stop で使うシグナル（解決済み。`RUNTIME_DEFAULT` ではない）の報告を足す。
    pub fn with_stop_signal(mut self, signal: crate::runtime::v1::Signal) -> Self {
        self.stop_signal = Some(signal);
        self
    }
    /// bundle の絶対パス。
    pub fn path(&self) -> &Path {
        &self.path
    }
    /// 適用する識別情報（報告が無ければ `None`。root を作り出さない）。
    pub fn user(&self) -> Option<&crate::bundle::AppliedUser> {
        self.user.as_ref()
    }
    /// 解決済みの stop signal（報告が無ければ `None`）。
    pub fn stop_signal(&self) -> Option<crate::runtime::v1::Signal> {
        self.stop_signal
    }
}

/// bundle 解放に付ける期限と取り消しの旗（#3142・CRI-2・REPAIR-5・OCI-7）。
///
/// `RemoveContainer` の worker と `CreateContainer` の巻き戻しが `BundleProvider::release_bounded` へ渡す。
/// 期限は絶対時刻、旗は RPC の期限切れ・future の破棄で立つ。尽きたら実装は次のエントリの前で止まり
/// `Timeout` を返す（消した分は残り、再実行が続きから消す）。
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct ReleaseBudget<'a> {
    /// この時刻以降は尽きたとみなす（`None` は期限なし）。
    pub deadline: Option<std::time::Instant>,
    /// 立ったら尽きたとみなす（`None` は取り消しなし）。
    pub cancel: Option<&'a std::sync::atomic::AtomicBool>,
}

impl<'a> ReleaseBudget<'a> {
    /// 期限も取り消しも無い予算（従来の `release` と同じ）。
    pub fn new() -> Self {
        Self::default()
    }

    /// 期限（絶対時刻）を足す。
    #[must_use]
    pub fn with_deadline(mut self, deadline: std::time::Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// 取り消しの旗を足す。
    #[must_use]
    pub fn with_cancel(mut self, cancel: &'a std::sync::atomic::AtomicBool) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// 尽きていれば固定文言の `Timeout`（ID・パスを含めない。ERR-3）。
    pub fn check(&self) -> Result<(), CriError> {
        if self
            .cancel
            .is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire))
            || self
                .deadline
                .is_some_and(|d| std::time::Instant::now() >= d)
        {
            return Err(CriError::timeout("bundle release exceeded its deadline"));
        }
        Ok(())
    }

    /// oci の削除用の予算へ写す（`RootfsSource` の実装が使う）。
    pub fn to_extract_budget(&self) -> fandhe_container_oci::layer::extract::ExtractBudget<'a> {
        let mut b = fandhe_container_oci::layer::extract::ExtractBudget::new();
        if let Some(d) = self.deadline {
            b = b.with_deadline(d);
        }
        if let Some(c) = self.cancel {
            b = b.with_cancel(c);
        }
        b
    }
}

/// CRI の `ContainerConfig` から OCI bundle（rootfs と `config.json`）を用意する注入点（TASK-59.2・#438・CRI-2）。
///
/// `CreateContainer` ハンドラが `ContainerRuntime::create` を呼ぶ直前に呼ぶ。CRI の要求は bundle の
/// パスを持たないため、image の展開と `ContainerConfig` から `config.json` への変換は本トレイトの実装側の
/// 責務とする。同期 API で、ハンドラは tokio の blocking pool を使わず専用スレッド（worker）上から呼ぶ。
///
/// 汎用の実装として `crate::bundle::SpecBundleProvider`（config 変換と bundle ディレクトリの寿命。#2395）がある。
///
/// 本番の rootfs 供給は `crate::bundle::ImageRootfsSource`（pull 済みイメージの再展開と既定値の読み取り。#2433）で、
/// plugin-cri が `SpecBundleProvider` と組んで差す。`ImageStore` を注入するとタグ・digest 参照も image ID へ解決し、解決結果を `PreparedBundle::image` で報告する（#2592・#2831）。未注入では image ID のみ受ける（REPAIR-3）。
/// `config` の内容（envs 等の秘密値を含みうる）をエラー文言へ含めないこと。
pub trait BundleProvider: Send + Sync {
    /// コンテナ用の bundle を用意し、その絶対パスと実際に適用する値の報告を返す。失敗は ERR-3 の gRPC ステータスで返す。
    ///
    /// 報告（[`PreparedBundle::user`]・[`PreparedBundle::stop_signal`]）の無い実装は [`PreparedBundle::new`] だけを返す。
    /// その場合 `ContainerStatus.user` は未報告（`None`）、stop signal は CRI の config の値だけで解決する。
    fn prepare(&self, req: &BundleRequest<'_>) -> Result<PreparedBundle, CriError>;

    /// `prepare` で用意した資源を解放する（`create` 失敗時の後始末。stop・delete は TASK-59.3 で接続済み）。
    ///
    /// 削除・解除に失敗したら `Err` を返す。呼び出し側は `Err` のとき資源が残っているとみなし、
    /// コンテナの記録と件数枠を保持して追跡を失わない（fail-closed）。不在は `Ok` としてよい。
    fn release(&self, container_id: &str) -> Result<(), CriError>;

    /// `release` に期限と取り消しを足した版（#3142・CRI-2・REPAIR-5）。尽きたら `Timeout` を返し、残りは再実行が消す。
    ///
    /// 既定は予算を無視して `release` を呼ぶ（時間で打ち切れない実装向け。REPAIR-3: 打ち切れる実装だけが上書きする）。
    fn release_bounded(
        &self,
        container_id: &str,
        budget: &ReleaseBudget<'_>,
    ) -> Result<(), CriError> {
        let _ = budget;
        self.release(container_id)
    }
}

/// RPC ハンドラから `ContainerRuntime` を呼ぶアダプタ（CRI-2・CRI-7）。
///
/// トレイトオブジェクト（[`RuntimeAdapter::new`]）とジェネリクス（[`RuntimeAdapter::from_runtime`]）の
/// 両方で受けられ、core の具象実装に依存しない。`Clone` は `Arc` の複製で安価で、複製は同じ実装を指す
/// （RuntimeService と shim v2 の `TaskService` が共有する。TASK-62.5・CRI-7）。
#[derive(Clone)]
pub struct RuntimeAdapter {
    runtime: Arc<dyn ContainerRuntime>,
    annotation_reserve: usize,
}

impl fmt::Debug for RuntimeAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeAdapter").finish_non_exhaustive()
    }
}

impl RuntimeAdapter {
    /// トレイトオブジェクトからアダプタを作る（plugin proxy 等を `Arc<dyn ContainerRuntime>` で渡す経路）。
    pub fn new(runtime: Arc<dyn ContainerRuntime>) -> Self {
        Self {
            runtime,
            annotation_reserve: 0,
        }
    }

    /// `cdi_devices` つきの create で、[`CRI_CDI_DEVICES_ANNOTATION`] 以外に必ず載る注釈の合計（キーと値のバイト数）を
    /// 渡す（GPU-2・CRI-2・#5570）。
    ///
    /// `CreateContainer` の入口がこの分を引いた上限で `cdi_devices` を拒否する。実行層を組み立てる側が実際に足す分だけを
    /// 渡すこと（多いと通る要求まで拒否する）。既定は 0 で、少ない分の超過は従来どおり実行層の create が拒否する。
    #[must_use]
    pub fn with_annotation_reserve(mut self, bytes: usize) -> Self {
        self.annotation_reserve = bytes;
        self
    }

    /// [`Self::with_annotation_reserve`] の値。
    pub(crate) fn annotation_reserve(&self) -> usize {
        self.annotation_reserve
    }

    /// 具象型（ジェネリクス）からアダプタを作る。
    pub fn from_runtime<R: ContainerRuntime + 'static>(runtime: R) -> Self {
        Self::new(Arc::new(runtime))
    }

    /// CRI 由来の ID 文字列を検証して [`ContainerId`] にする（不正は `INVALID_ARGUMENT`）。
    fn id(id: &str) -> Result<ContainerId, CriError> {
        ContainerId::new(id).map_err(|e| CriError::from(&e))
    }

    /// OCI bundle（絶対パス）からコンテナを作成する。
    pub fn create(&self, id: &str, bundle: PathBuf) -> Result<RuntimeContainerStatus, CriError> {
        self.create_with_image_id(id, bundle, None)
    }

    /// [`Self::create`] に、bundle が使うイメージの ID（config digest。`sha256:<64 桁>`）を添えて作成する
    /// （OCI-7・CRI-2・#2791）。`None` は [`Self::create`] と同じ。
    ///
    /// cri は `core::traits` しか参照しない（CRI-7）ため、イメージの受け渡しは `CreateRequest` の annotations の
    /// 予約キー [`CRI_IMAGE_ID_ANNOTATION`] で行う。実行層（plugin-cri の `CoreLifecycleRuntime`）が値を検証して
    /// 在庫の manifest に解決し、コンテナ参照を登録する。値は信頼せず、不正なら実行層が `INVALID_ARGUMENT` で拒否する。
    pub fn create_with_image_id(
        &self,
        id: &str,
        bundle: PathBuf,
        image_id: Option<&str>,
    ) -> Result<RuntimeContainerStatus, CriError> {
        self.create_with_image_and_cdi(id, bundle, image_id, &[])
    }

    /// [`Self::create_with_image_id`] に CDI の完全修飾名を添えて作成する（GPU-2・CRI-2・#2774）。
    ///
    /// - 前提: `cdi_devices` は `bundle::spec` が検証済み（件数・長さ・形・重複・合計）
    /// - エラー: 連結すると別の名前の並びに化ける空の名前・`,` を含む名前は、ここでも `INVALID_ARGUMENT`
    /// - 名前は予約キー [`CRI_CDI_DEVICES_ANNOTATION`] で渡す。空なら付けない。実行層が起動オプション文書へ記録する
    pub fn create_with_image_and_cdi(
        &self,
        id: &str,
        bundle: PathBuf,
        image_id: Option<&str>,
        cdi_devices: &[String],
    ) -> Result<RuntimeContainerStatus, CriError> {
        if cdi_devices.iter().any(|n| n.is_empty() || n.contains(',')) {
            return Err(CriError::invalid_argument("cdi_devices is invalid"));
        }
        let mut req = CreateRequest::new(Self::id(id)?, bundle).map_err(|e| CriError::from(&e))?;
        let mut entries = Vec::new();
        if let Some(image_id) = image_id {
            entries.push((CRI_IMAGE_ID_ANNOTATION.to_owned(), image_id.to_owned()));
        }
        if !cdi_devices.is_empty() {
            entries.push((CRI_CDI_DEVICES_ANNOTATION.to_owned(), cdi_devices.join(",")));
        }
        if !entries.is_empty() {
            let annotations = Annotations::new(entries).map_err(|e| CriError::from(&e))?;
            req = req.with_annotations(annotations);
        }
        Self::finish(id, self.runtime.create(&req))
    }

    /// `created` 状態のコンテナを開始する。
    pub fn start(&self, id: &str) -> Result<RuntimeContainerStatus, CriError> {
        self.start_with_log_path(id, None)
    }

    /// CRI ログの書き先つきで開始する（CRI-2・SUP-4・#2671）。`None` は [`Self::start`] と同じ。
    pub fn start_with_log_path(
        &self,
        id: &str,
        log_path: Option<ContainerLogPath>,
    ) -> Result<RuntimeContainerStatus, CriError> {
        self.start_with_options(id, log_path, StdinMode::Closed)
    }

    /// CRI ログの書き先と stdin の扱いつきで開始する（CRI-2・CRI-6・#4076）。
    ///
    /// `stdin` は記録の config から導いた値（tty のコンテナは `Closed`）で、`StartRequest::with_stdin` で実行層へ運ぶ。
    /// `Closed` は [`Self::start_with_log_path`] と同じ。
    pub fn start_with_options(
        &self,
        id: &str,
        log_path: Option<ContainerLogPath>,
        stdin: StdinMode,
    ) -> Result<RuntimeContainerStatus, CriError> {
        self.start_with_pod_shm(id, log_path, stdin, None)
    }

    /// [`Self::start_with_options`] に pod の `/dev/shm` の指定元を足して開始する（CRI-2・CORE-3・SEC-1・#4823）。
    ///
    /// `pod_shm` は `CriRuntimeService` が保持役の READY の値から作ったもので、`StartRequest::with_pod_shm` で実行層へ
    /// 運ぶ。`None` は [`Self::start_with_options`] と同じ。
    pub fn start_with_pod_shm(
        &self,
        id: &str,
        log_path: Option<ContainerLogPath>,
        stdin: StdinMode,
        pod_shm: Option<PodShmSource>,
    ) -> Result<RuntimeContainerStatus, CriError> {
        self.start_with_pid_target(id, log_path, stdin, pod_shm, None)
    }

    /// [`Self::start_with_pod_shm`] に pid namespace の TARGET（対象コンテナの ID）を足して開始する
    /// （CRI-2・CORE-3・SEC-1・SEC-5・#4820）。検証は `CriRuntimeService` が済ませた値で、`StartRequest::with_pid_target`
    /// で実行層へ運ぶ。`None` は [`Self::start_with_pod_shm`] と同じ。
    pub fn start_with_pid_target(
        &self,
        id: &str,
        log_path: Option<ContainerLogPath>,
        stdin: StdinMode,
        pod_shm: Option<PodShmSource>,
        pid_target: Option<ContainerId>,
    ) -> Result<RuntimeContainerStatus, CriError> {
        let mut req = StartRequest::new(Self::id(id)?).with_stdin(stdin);
        if let Some(log_path) = log_path {
            req = req.with_log_path(log_path);
        }
        if let Some(pod_shm) = pod_shm {
            req = req.with_pod_shm(pod_shm);
        }
        if let Some(target) = pid_target {
            req = req.with_pid_target(target);
        }
        Self::finish(id, self.runtime.start(&req))
    }

    /// SIGTERM 後 `timeout_secs` 秒で SIGKILL へ切り替えて停止する。
    ///
    /// 負値は 0（即時 SIGKILL）に丸める。上限（24 時間。REPAIR-5）超過は `INVALID_ARGUMENT`。
    pub fn stop(&self, id: &str, timeout_secs: i64) -> Result<RuntimeContainerStatus, CriError> {
        self.stop_with_signal(id, timeout_secs, Signal::SIGTERM.as_u8())
    }

    /// 最初に送るシグナル（Linux の番号 1..=64。範囲外は `INVALID_ARGUMENT`）を指定して停止する。
    ///
    /// CRI の `stop_signal`（`stop_signal::linux_stop_signal` で写した番号。CRI-2・PLUG-1。#2668）を
    /// `StopRequest::with_signal` で実行層へ運ぶ。猶予後の SIGKILL への切り替えは実行層が無条件に行う。
    pub fn stop_with_signal(
        &self,
        id: &str,
        timeout_secs: i64,
        signal: u8,
    ) -> Result<RuntimeContainerStatus, CriError> {
        let signal = Signal::new(signal).map_err(|e| CriError::from(&e))?;
        let grace = Duration::from_secs(u64::try_from(timeout_secs).unwrap_or(0));
        let req = StopRequest::new(Self::id(id)?, grace)
            .map_err(|e| CriError::from(&e))?
            .with_signal(signal);
        Self::finish(id, self.runtime.stop(&req))
    }

    /// コンテナの資源を解放する（`ContainerRuntime::delete`）。`force` は実行中でも停止してから削除する。
    pub fn remove(&self, id: &str, force: bool) -> Result<RuntimeDeleteResult, CriError> {
        let req = DeleteRequest::new(Self::id(id)?).with_force(force);
        self.runtime
            .delete(&req)
            .as_ref()
            .map(RuntimeDeleteResult::from)
            .map_err(CriError::from)
    }

    /// シグナル番号（1..=64）を送る。範囲外は `INVALID_ARGUMENT`。
    pub fn kill(&self, id: &str, signal: u8) -> Result<RuntimeContainerStatus, CriError> {
        let signal = Signal::new(signal).map_err(|e| CriError::from(&e))?;
        let req = KillRequest::new(Self::id(id)?, signal);
        Self::finish(id, self.runtime.kill(&req))
    }

    /// コンテナの cgroup 全体へ SIGKILL を送る（shim v2 `Kill(all=true)`。CRI-5・CORE-4・TASK-62.7.2）。
    ///
    /// `signal` は SIGKILL（9）以外を `INVALID_ARGUMENT`（`cgroup.kill` は SIGKILL 専用。core の
    /// `KillRequest::all_processes` が検査する）。cgroup 配置の記録が無ければ `FAILED_PRECONDITION`。
    pub fn kill_all(&self, id: &str, signal: u8) -> Result<RuntimeContainerStatus, CriError> {
        Self::check_kill_all_signal(signal)?;
        let signal = Signal::new(signal).map_err(|e| CriError::from(&e))?;
        let req =
            KillRequest::all_processes(Self::id(id)?, signal).map_err(|e| CriError::from(&e))?;
        Self::finish(id, self.runtime.kill(&req))
    }

    /// `Kill(all=true)` が受けるシグナルかを、ID や状態に触れずに検査する（SIGKILL のみ）。
    /// shim が状態の照会より前に拒否するために使う（停止済み・不在の ID でも `INVALID_ARGUMENT`）。
    pub fn check_kill_all_signal(signal: u8) -> Result<(), CriError> {
        let signal = Signal::new(signal).map_err(|e| CriError::from(&e))?;
        KillRequest::check_all_processes_signal(signal).map_err(|e| CriError::from(&e))
    }

    /// コンテナの現在状態を照会する。
    pub fn state(&self, id: &str) -> Result<RuntimeContainerStatus, CriError> {
        let req = StateRequest::new(Self::id(id)?);
        Self::finish(id, self.runtime.state(&req))
    }

    /// コンテナが `Stopped` になるまで `timeout` を上限に待つ（`ContainerRuntime::wait_exit`。CRI-1・REPAIR-5）。
    ///
    /// shim v2 の `Wait` が呼ぶ。`poll_interval` は既定実装（状態の照会）の間隔のヒントで、
    /// イベント駆動の実装は無視してよい。`cancelled` が真になれば `UNAVAILABLE` で戻る。
    /// 実行層が `Stopped` 以外の状態を返したら、plugin の不正な応答として `INTERNAL` で拒否する。
    pub fn wait_exit(
        &self,
        id: &str,
        timeout: Duration,
        poll_interval: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<RuntimeContainerStatus, CriError> {
        let req = WaitExitRequest::new(Self::id(id)?, timeout)
            .and_then(|r| r.with_poll_interval(poll_interval))
            .map_err(|e| CriError::from(&e))?
            .with_cancel(cancelled);
        let st = Self::finish(id, self.runtime.wait_exit(&req))?;
        if st.lifecycle != RuntimeLifecycle::Stopped {
            return Err(CriError::internal(
                "runtime returned a non-stopped status from wait",
            ));
        }
        Ok(st)
    }

    /// 実行層の応答を CRI の語彙へ写す。応答の ID が要求の ID と異なれば plugin の不正な応答として
    /// `INTERNAL`（結果不明）で拒否する（plugin 入力は untrusted。別コンテナの状態を受理しない）。
    fn finish(
        expected_id: &str,
        r: Result<ContainerStatus, TraitError>,
    ) -> Result<RuntimeContainerStatus, CriError> {
        let status = r.as_ref().map_err(CriError::from)?;
        if status.id().as_str() != expected_id {
            return Err(CriError::internal(
                "runtime returned a status for a different container id",
            ));
        }
        Ok(RuntimeContainerStatus::from(status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::STATUS_MESSAGE_MAX_BYTES;
    use fandhe_container_core::traits::ErrorCode;
    use std::num::NonZeroU32;
    use tonic::Code;

    fn cid(s: &str) -> ContainerId {
        ContainerId::new(s).unwrap()
    }

    /// CRI-2・CORE-3・SEC-5・#4611: uts の素性は `with_uts` で添えたときだけあり、ino 0・他の ns（pid ns を含む）との重複・
    /// dev の違いは固定文言で拒否する。pid ns と uts はどちらの順で添えても互いの重複を拒否する。
    #[test]
    fn cri2_core3_sec5_4611_holder_identity_with_uts() {
        let ns = |dev, ino| NamespaceIdentity { dev, ino };
        let base = HolderIdentity::new(4242, 1, ns(4, 1), ns(4, 2), ns(4, 3), ns(48, 2)).unwrap();
        assert_eq!(base.uts(), None);
        let with = base.with_uts(ns(4, 5)).unwrap();
        assert_eq!(with.uts(), Some(ns(4, 5)));
        assert_eq!(with.pid_ns(), None);
        let both = base
            .with_pid_ns(ns(4, 4))
            .unwrap()
            .with_uts(ns(4, 5))
            .unwrap();
        assert_eq!(
            (both.pid_ns(), both.uts()),
            (Some(ns(4, 4)), Some(ns(4, 5)))
        );
        let pid_ns = base.with_pid_ns(ns(4, 4)).unwrap();
        for bad in [ns(4, 0), ns(4, 1), ns(4, 2), ns(4, 3), ns(4, 4), ns(5, 5)] {
            let e = pid_ns.with_uts(bad).unwrap_err();
            assert_eq!(
                e.message(),
                "pod holder identity is inconsistent",
                "{bad:?}"
            );
        }
        assert_eq!(
            with.with_pid_ns(ns(4, 5)).unwrap_err().message(),
            "pod holder identity is inconsistent"
        );
    }

    /// start の要求を記録するだけの実行層（#4823 の `start_with_pod_shm` の試験用）。
    struct StartSpy(
        std::sync::Mutex<Vec<Option<(u64, u64)>>>,
        std::sync::Mutex<Vec<Option<String>>>,
    );

    impl ContainerRuntime for StartSpy {
        fn create(&self, _: &CreateRequest) -> Result<ContainerStatus, TraitError> {
            Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
        }
        fn start(&self, r: &StartRequest) -> Result<ContainerStatus, TraitError> {
            self.0
                .lock()
                .unwrap()
                .push(r.pod_shm().map(PodShmSource::identity));
            self.1
                .lock()
                .unwrap()
                .push(r.pid_target().map(|t| t.as_str().to_string()));
            Ok(ContainerStatus::running(r.id().clone(), None))
        }
        fn kill(&self, _: &KillRequest) -> Result<ContainerStatus, TraitError> {
            Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
        }
        fn stop(&self, _: &StopRequest) -> Result<ContainerStatus, TraitError> {
            Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
        }
        fn delete(&self, _: &DeleteRequest) -> Result<DeleteResponse, TraitError> {
            Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
        }
        fn state(&self, _: &StateRequest) -> Result<ContainerStatus, TraitError> {
            Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
        }
    }

    /// CRI-2・CORE-3・SEC-1・#4823: `start_with_pod_shm` は指定元を `StartRequest::pod_shm()` に載せ、
    /// `start_with_options`（と `start`）は載せない。
    #[test]
    fn cri2_4823_start_with_pod_shm_reaches_the_request() {
        let spy = Arc::new(StartSpy(Default::default(), Default::default()));
        let adapter = RuntimeAdapter::new(spy.clone());
        let src = PodShmSource::new(std::path::PathBuf::from("/proc/4242/ns/mnt"), 48, 2).unwrap();
        adapter
            .start_with_pod_shm("a", None, StdinMode::Closed, Some(src))
            .unwrap();
        adapter
            .start_with_options("a", None, StdinMode::Closed)
            .unwrap();
        adapter.start("a").unwrap();
        assert_eq!(*spy.0.lock().unwrap(), vec![Some((48, 2)), None, None]);
    }

    /// CRI-2・CORE-3・SEC-1・#4820: `start_with_pid_target` は対象の ID を `StartRequest::pid_target()` に載せ、
    /// `start_with_pod_shm` は載せない。
    #[test]
    fn cri2_4820_start_with_pid_target_reaches_the_request() {
        let spy = Arc::new(StartSpy(Default::default(), Default::default()));
        let adapter = RuntimeAdapter::new(spy.clone());
        adapter
            .start_with_pid_target("a", None, StdinMode::Closed, None, Some(cid("t1")))
            .unwrap();
        adapter
            .start_with_pod_shm("a", None, StdinMode::Closed, None)
            .unwrap();
        assert_eq!(*spy.1.lock().unwrap(), vec![Some("t1".to_string()), None]);
    }

    /// CRI-5・SEC-1・CORE-1（#4220）: インスタンス識別子を写し、報告が無ければ `None`。
    #[test]
    fn core1_4220_instance_is_mapped() {
        use fandhe_container_core::traits::ContainerInstance;
        let st = ContainerStatus::running(cid("a"), None);
        assert_eq!(RuntimeContainerStatus::from(&st).instance, None);
        let st = st.with_instance(ContainerInstance::from_raw(9));
        assert_eq!(RuntimeContainerStatus::from(&st).instance, Some(9));
    }

    /// CRI-5・SEC-1・CORE-1（#4286）: 照合規則は等値で、None 同士だけ通り、片側だけ None は不一致。
    #[test]
    fn cri5_4286_instance_matches_rule() {
        assert!(instance_matches(None, None));
        assert!(instance_matches(Some(1), Some(1)));
        assert!(!instance_matches(Some(1), Some(2)));
        assert!(!instance_matches(Some(1), None));
        assert!(!instance_matches(None, Some(1)));
    }

    /// CRI-2: core の状態を CRI の状態へ具体値で写す。
    #[test]
    fn cri2_state_mapping() {
        let pid = NonZeroU32::new(42);
        let cases = [
            (
                ContainerStatus::creating(cid("a")),
                CriContainerState::ContainerCreated,
                None,
                None,
            ),
            (
                ContainerStatus::created(cid("a"), pid),
                CriContainerState::ContainerCreated,
                Some(42),
                None,
            ),
            (
                ContainerStatus::running(cid("a"), pid),
                CriContainerState::ContainerRunning,
                Some(42),
                None,
            ),
            (
                ContainerStatus::stopped(cid("a"), Some(137)),
                CriContainerState::ContainerExited,
                None,
                Some(137),
            ),
        ];
        let lifecycles = [
            RuntimeLifecycle::Creating,
            RuntimeLifecycle::Created,
            RuntimeLifecycle::Running,
            RuntimeLifecycle::Stopped,
        ];
        for ((src, state, pid, code), lifecycle) in cases.into_iter().zip(lifecycles) {
            let got = RuntimeContainerStatus::from(&src);
            assert_eq!(got.lifecycle, lifecycle);
            assert_eq!(got.id, "a");
            assert_eq!(got.state, state);
            assert_eq!(got.pid, pid);
            assert_eq!(got.exit_code, code);
            assert_eq!(got.termination, None);
        }
    }

    /// CRI-2・CORE-4: 実行層が報告した OOM の停止は終了コードと独立に写る。
    #[test]
    fn cri2_oom_termination_is_mapped() {
        let src =
            ContainerStatus::stopped_with_reason(cid("a"), Some(137), TerminationReason::OomKilled);
        let got = RuntimeContainerStatus::from(&src);
        assert_eq!(got.exit_code, Some(137));
        assert_eq!(got.termination, Some(RuntimeTerminationReason::OomKilled));
    }

    /// CRI-5・OCI-5（#3682）: 終了検知時刻はナノ秒の具体値で写り、時刻なしは `None`。
    #[test]
    fn cri5_3682_exit_time_is_mapped() {
        let at =
            fandhe_container_core::traits::ExitTime::from_unix_nanos(1_700_000_000_000_000_005);
        let got = RuntimeContainerStatus::from(&ContainerStatus::stopped_at(cid("a"), Some(1), at));
        assert_eq!(got.exited_at_nanos, Some(1_700_000_000_000_000_005));
        let got = RuntimeContainerStatus::from(&ContainerStatus::stopped(cid("a"), Some(1)));
        assert_eq!(got.exited_at_nanos, None);
    }

    /// CRI-2: 応答の ID が要求と異なれば拒否する。
    #[test]
    fn cri2_finish_rejects_mismatched_id() {
        let ok = RuntimeAdapter::finish("a", Ok(ContainerStatus::creating(cid("a"))));
        assert_eq!(ok.unwrap().id, "a");
        let err = RuntimeAdapter::finish("a", Ok(ContainerStatus::created(cid("b"), None)))
            .expect_err("mismatch");
        assert_eq!(err.code().grpc_code(), Code::Internal);
    }

    /// CRI-2: 削除応答を CRI 側の型へ写す。
    #[test]
    fn cri2_delete_result_mapping() {
        assert_eq!(
            RuntimeDeleteResult::from(&DeleteResponse::new()),
            RuntimeDeleteResult::default()
        );
    }

    /// OCI-7・CRI-2・REPAIR-4: 後始末の結果（残した理由を含む）を CRI の語彙へ具体値で写す。
    #[test]
    fn oci7_delete_result_maps_cleanup_outcomes() {
        let resp = DeleteResponse::new()
            .with_image_rootfs(CleanupOutcome::AlreadyAbsent)
            .with_supervisor_log(CleanupOutcome::Kept {
                code: ErrorCode::Timeout,
            })
            .with_container_log(CleanupOutcome::Kept {
                code: ErrorCode::FailedPrecondition,
            });
        let superseded = DeleteResponse::new().with_container_log(CleanupOutcome::Superseded);
        assert_eq!(
            RuntimeDeleteResult::from(&superseded).container_log,
            RuntimeCleanupOutcome::Superseded
        );
        let got = RuntimeDeleteResult::from(&resp);
        assert_eq!(got.image_rootfs, RuntimeCleanupOutcome::AlreadyAbsent);
        assert_eq!(
            got.supervisor_log,
            RuntimeCleanupOutcome::Kept {
                code: CriErrorCode::Timeout
            }
        );
        assert_eq!(
            got.container_log,
            RuntimeCleanupOutcome::Kept {
                code: CriErrorCode::FailedPrecondition
            }
        );
    }

    /// OCI-7・CRI-2（#2791）: イメージ参照の解除結果（成功・残した理由）を CRI の語彙へ具体値で写す。
    #[test]
    fn oci7_cri2_2791_delete_result_maps_image_ref() {
        let removed = DeleteResponse::new().with_image_ref(CleanupOutcome::Removed);
        assert_eq!(
            RuntimeDeleteResult::from(&removed).image_ref,
            RuntimeCleanupOutcome::Removed
        );
        let kept = DeleteResponse::new().with_image_ref(CleanupOutcome::Kept {
            code: ErrorCode::Timeout,
        });
        assert_eq!(
            RuntimeDeleteResult::from(&kept).image_ref,
            RuntimeCleanupOutcome::Kept {
                code: CriErrorCode::Timeout
            }
        );
    }

    /// ERR-3: ErrorCode を gRPC コードへ具体値で写す。
    #[test]
    fn err3_error_code_mapping() {
        let cases = [
            (ErrorCode::InvalidArgument, Code::InvalidArgument),
            (ErrorCode::NotFound, Code::NotFound),
            (ErrorCode::AlreadyExists, Code::AlreadyExists),
            (ErrorCode::FailedPrecondition, Code::FailedPrecondition),
            (ErrorCode::Unimplemented, Code::Unimplemented),
            (ErrorCode::PermissionDenied, Code::PermissionDenied),
            (ErrorCode::Timeout, Code::DeadlineExceeded),
            (ErrorCode::Unavailable, Code::Unavailable),
        ];
        for (ec, code) in cases {
            let st = trait_error_to_status(&TraitError::new(ec, "msg"));
            assert_eq!(st.code(), code);
            assert_eq!(st.message(), "msg");
        }
    }

    /// ERR-3: 長いメッセージは文字境界で 4096 バイト以下に切る。
    #[test]
    fn err3_message_truncated_on_char_boundary() {
        let long = "あ".repeat(2000);
        let st = trait_error_to_status(&TraitError::new(ErrorCode::NotFound, long));
        assert!(st.message().len() <= STATUS_MESSAGE_MAX_BYTES);
        assert_eq!(st.message().len(), 4095);
    }
}

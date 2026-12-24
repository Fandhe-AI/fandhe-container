//! plugin プロセス側で `ContainerRuntime`・`StateStore`・`NetworkPlugin` の実装を選んで組み立てる口（TASK-114.2・PLUG-1・CRI-2・CRI-7）。
//!
//! 呼び出し元: `main.rs` の `Serve`（`--socket`。TASK-114.3）が [`CriPluginBackends::production`] で組み立て、[`CriPluginBackends::runtime_service`]
//! で `CriRuntimeService` を得て `server::serve` で UDS＋gRPC にサーブする（既定 socket パスの解決と lifecycle からの起動は #459）。
//! 依存の向きは plugin-cri → cri・core の一方向で、逆向きの辺は無い（CRI-7。
//! `crates/cri/tests/dependency_direction.rs` が機械照合する）。[`CriPluginBackends`] は trait object だけを持ち、
//! 具象型を型として露出しない。
//!
//! # 実装の置き場（CRI-7・PLUG-1）
//! - `ContainerRuntime`: 実装は plugin 側（[`CoreLifecycleRuntime`]）。core のライブラリ関数へ委ねる
//! - `StateStore`: 既定実装 `FileStateStore` は core にある。選んで開き注入するだけ（差し替えは [`CriPluginBackends::new`] の注入口）
//! - `NetworkPlugin`: Linux では [`crate::netsetup::NetsetupNetwork`]（TASK-139 の統合 API。TASK-114.4・MS-4）。macOS
//!   ・Windows ホストは `production()` 自体が恒久拒否の `FailedPrecondition`。注入口では [`UnimplementedNetwork`] を差せる
//! - `VolumeProvider`: 実装は core 側に置く（データパスに接するため）
//!
//! # 未実装・簡易実装（REPAIR-3）
//! 詳細は [`CoreLifecycleRuntime`]（`wait_exit`・`start`・`kill`・`stop`・`delete` の後始末・OCI-7 のイメージ参照）と
//! [`CriPluginBackends`]（bundle 供給・在庫・状態ルート）の doc。`create` の `mounts[].destination` 拒否の監査記録（SEC-4・OCI-4）
//! は記録先を注入したときだけ行う（`production_with_audit_sink` の doc。`production()` と非 Linux は記録しない）。

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use crate::netsetup::{LinuxNetsetup, NetsetupNetwork};
#[cfg(target_os = "linux")]
use crate::supervised::FORCE_DELETE_STOP_BUDGET;
#[cfg(target_os = "linux")]
use crate::supervised::SupervisedLifecycle;
use fandhe_container_core::audit_log::{AuditRecord, AuditSink, RECORD_WAIT_LIMIT};
use fandhe_container_core::observability::{OpName, OpOutcome, OpRecorder};
use fandhe_container_core::oci_runtime::{self, ContainerCgroupRemover};
use fandhe_container_core::state_store::{CRI_IMAGE_STORE_SUBDIR, FileStateStore, StateRoot};
#[cfg(target_os = "linux")]
use fandhe_container_core::traits::WaitExitRequest;
use fandhe_container_core::traits::{
    AttachRequest, AttachResponse, CleanupOutcome, CleanupTarget, ContainerId, ContainerRuntime,
    ContainerStatus, CreateNetnsRequest, CreateNetworkRequest, CreateRequest, DeleteNetworkRequest,
    DeleteNetworkResponse, DeleteRequest, DeleteResponse, DetachRequest, DetachResponse, ErrorCode,
    ErrorDetail, GetStateRequest, KillRequest, NetnsStatus, NetworkPlugin, NetworkStatus,
    PortMapping, PublishPortRequest, StartRequest, StateRecord, StateRequest, StateStore,
    StopRequest, TraitError,
};
#[cfg(not(target_os = "linux"))]
use fandhe_container_cri::adapter::CRI_CDI_DEVICES_ANNOTATION;
#[cfg(unix)]
use fandhe_container_cri::adapter::CRI_IMAGE_ID_ANNOTATION;
use fandhe_container_cri::adapter::{
    BundleProvider, BundleRequest, PodNamespaceHolderProvider, PreparedBundle, RuntimeAdapter,
};
use fandhe_container_cri::error::CriError;
#[cfg(unix)]
use fandhe_container_cri::image_pull::PullConfig;
#[cfg(unix)]
use fandhe_container_cri::image_service::CriImageService;
use fandhe_container_cri::image_service::{ImageStore, InMemoryImageStore};
use fandhe_container_cri::instrument::{CriOpOutcome, CriOpRecorder, CriOpSample};
use fandhe_container_cri::runtime_service::CriRuntimeService;
#[cfg(unix)]
use fandhe_container_cri::runtime_service::{
    FileRecordStore, RecordStore, RecordStoreOp, RecordStoreOpRecorder, RecordStoreOpSample,
    RecordStoreOutcome,
};
#[cfg(unix)]
use fandhe_container_oci::instrument::{OciOpKind, OciOpOutcome, OciOpRecorder, OciOpSample};
#[cfg(unix)]
use fandhe_container_oci::registry::RegistryClientConfig;
use fandhe_container_supervisor::cgroup_remover::production_cgroup_remover;
use fandhe_container_supervisor::logs::{
    CONTAINER_LOG_LOCK_WAIT, CONTAINER_LOG_REMOVE_TIMEOUT, RemovedLogs, StaleLogReclaim,
    container_log_removal_reason, reclaim_stale_container_logs,
    remove_container_logs_guarded_bounded_waiting,
};
use fandhe_container_supervisor::supervisor_log::{
    SUPERVISOR_LOG_REMOVE_TIMEOUT, remove_guarded_bounded, remove_guarded_bounded_waiting,
    sweep_stale_supervisor_logs,
};

/// 起動・シグナル系の未実装文言（固定。入力を含めない。非 Linux でだけ返す。Linux は supervisor 経由で結線済み）。
#[cfg(not(target_os = "linux"))]
pub const MSG_LAUNCH_UNAVAILABLE: &str =
    "container start/kill/stop is not available in the CRI plugin yet";
/// ネットワーク系の未実装文言。
pub const MSG_NETWORK_UNAVAILABLE: &str = "network plugin is not available in the CRI plugin yet";
/// bundle 供給の未実装文言。
pub const MSG_BUNDLE_UNAVAILABLE: &str =
    "bundle provisioning is not available in the CRI plugin yet";

/// 権限モデルの解決器（[`crate::extract_identity::ExtractIdentity`] を返す）。
#[cfg(unix)]
type ExtractResolver =
    Arc<dyn Fn() -> Result<crate::extract_identity::ExtractIdentity, CriError> + Send + Sync>;

/// plugin プロセスが core のトレイト境界へ差す実装の組（trait object だけを持つ。CRI-7）。
///
/// # bundle 供給と在庫（REPAIR-3）
/// 本番は `production_bundle_provider`（unix のみ）。`ImageService` は同じ UDS・同じ在庫でサーブし（`image_service`）、在庫は
/// `production()`（unix）では永続の `PersistentImageStore`、注入と非 unix は `InMemoryImageStore`（プロセス内だけ）。
/// 展開の所有者・特殊ビットは `extract_options_for` が start と同じ権限モデルの解決から選ぶ。参照の無い rootfs は `RemoveImage` の後と
/// 起動時に回収する（`crate::rootfs_reclaim`。unix のみ）。未実装: blob の回収は #471 系、稼働中に外で消えた manifest の検知は #4264、取り消しの窓は #4178。pull・展開・回収の計装は oci 専用の
/// `OpRecorder`（[`CriPluginBackends::oci_op_recorder`]）へ記録する（REPAIR-4）。[`UnimplementedBundleProvider`] は試験と非 unix 用に残す。
/// 状態ルートは既定（`StateRoot::resolve(None)`）に固定し、外部入力から受けない。
#[derive(Clone)]
pub struct CriPluginBackends {
    runtime: Arc<dyn ContainerRuntime>,
    state: Arc<dyn StateStore>,
    network: Arc<dyn NetworkPlugin>,
    /// CRI 側の記録器（`cri.*`。`CriOpKind` の全種・記録ストア 3 種・ストリーミングの接続観測 4 種・
    /// `image_pull_recovery`。名前は最悪 53 種で、`MAX_TRACKED_OPS` に 8 の余裕を残すことを試験で固定する。
    /// REPAIR-4・CRI-6・#4380）。注入（`with_recorder`）では実行層もここへ書く。
    recorder: Arc<OpRecorder>,
    /// 本番（`production()`）だけが持つライフサイクル記録器（core の `oci_runtime`・コンテナログ・net の bridge / netsetup の
    /// 操作名。最悪 53 種）。CRI 記録器と枠を分け、合算が `MAX_TRACKED_OPS` を超えて記録が捨てられるのを防ぐ
    /// （REPAIR-4。pull 用は別の記録器 `oci_recorder`）。注入で組んだときは `None`。
    lifecycle_recorder: Option<Arc<OpRecorder>>,
    /// oci の pull・展開・回収の操作統計（`oci.*`）と `cri.pull_image.registry_http.*` 専用の記録器。共有記録器とは枠を分ける（`MAX_TRACKED_OPS`。REPAIR-4）。
    oci_recorder: Arc<OpRecorder>,
    /// pull と create の展開設定（`ExtractOptions`）を選ぶ権限モデルの解決器（本番は start と同じ解決。試験で差し替える。
    /// SEC-5・OCI-1・#2792）。
    #[cfg(unix)]
    extract_resolver: ExtractResolver,
    /// 解決結果の共有キャッシュ。`image_service` と `production_bundle_provider` が同じ値を使う（pull と create の
    /// 展開設定を食い違わせない）。失敗は保持せず、毎回同じ解決器で再試行する（縮退しない）。在庫の回収も同じ枠を読む。
    #[cfg(unix)]
    extract_options:
        Arc<std::sync::Mutex<Option<fandhe_container_oci::layer::extract::ExtractOptions>>>,
    /// `production()` が解決した状態ルート（bundle とイメージキャッシュの置き場の親。注入で組んだときは `None`）。
    state_root: Option<PathBuf>,
    /// `production()` が取った状態ルートのインスタンスロック（`.cri/@instance.lock`。注入で組んだときは `None`）。
    /// 全 clone が共有し、最後の clone が drop されるまで保持する（CRI-2・CORE-1・#2931）。
    _instance_lock: Option<Arc<crate::instance_lock::InstanceLock>>,
    /// `ImageService`（`PullImage` の登録先）と本番の `BundleProvider`（`CreateContainer` のタグ解決）が共有する在庫。
    /// `production()`（unix）は永続の `PersistentImageStore`、注入（`new`・`with_recorder`）と非 unix は
    /// プロセス内だけの `InMemoryImageStore`（#4176。`CriPluginBackends` の doc）。
    images: Arc<dyn ImageStore>,
    /// pod の namespace の保持役 provider（H6・#2877・CRI-2）。`production()` の Linux・非 root の構成だけが差し、注入で組んだ
    /// ときは `None`（[`Self::with_pod_holder_provider`] で差せる）。`runtime_service` が `with_pod_holder` へ渡す。
    pod_holder: Option<Arc<dyn PodNamespaceHolderProvider>>,
    /// 本番の保持役の具象（Linux のみ）。`pod_holder` と必ず同じ割り当て（同じ表）を指す。PortForward の `PodNetnsDialer` が
    /// 同じ表から netns の fd を開くため、別インスタンスにすると URL は返るのに dial がすべて `UNAVAILABLE` になる（CRI-6・NET-3・#4486）。
    /// 差すのは [`Self::with_production_pod_holder`] だけで、別の provider へ差し替えたら `None` に戻る（fail-closed）。
    #[cfg(target_os = "linux")]
    production_pod_holder: Option<Arc<crate::pod_holder::ProductionPodHolder>>,
}

impl fmt::Debug for CriPluginBackends {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CriPluginBackends").finish_non_exhaustive()
    }
}

impl CriPluginBackends {
    /// 実装を注入して組む（試験と、別実装への差し替え。PLUG-1）。
    pub fn new(
        runtime: Arc<dyn ContainerRuntime>,
        state: Arc<dyn StateStore>,
        network: Arc<dyn NetworkPlugin>,
    ) -> Self {
        Self::with_recorder(runtime, state, network, Arc::new(OpRecorder::new()))
    }

    /// 実装と共有の記録器を注入して組む。`runtime` が同じ記録器へ書くように作られている前提で、
    /// [`Self::op_recorder`] で件数・レイテンシを取り出せる（REPAIR-4）。
    pub fn with_recorder(
        runtime: Arc<dyn ContainerRuntime>,
        state: Arc<dyn StateStore>,
        network: Arc<dyn NetworkPlugin>,
        recorder: Arc<OpRecorder>,
    ) -> Self {
        Self {
            runtime,
            state,
            network,
            recorder,
            lifecycle_recorder: None,
            oci_recorder: Arc::new(OpRecorder::new()),
            #[cfg(unix)]
            extract_resolver: Arc::new(crate::extract_identity::resolve_extract_identity),
            #[cfg(unix)]
            extract_options: Arc::default(),
            state_root: None,
            _instance_lock: None,
            images: Arc::new(InMemoryImageStore::new()),
            pod_holder: None,
            #[cfg(target_os = "linux")]
            production_pod_holder: None,
        }
    }

    /// pod の namespace の保持役 provider を差す（試験と別実装への差し替え。H6・PLUG-1）。
    /// 本番の provider は `production()` が Linux・非 root の構成で自動的に差す。
    ///
    /// Linux では具象の保持役の記憶を消す（`Self::pod_namespace_source` が `None` に戻り、PortForward の POD は
    /// `UNIMPLEMENTED` のまま。古い表を dialer が引く乖離を作らない）。
    pub fn with_pod_holder_provider(
        mut self,
        provider: Arc<dyn PodNamespaceHolderProvider>,
    ) -> Self {
        self.pod_holder = Some(provider);
        #[cfg(target_os = "linux")]
        {
            self.production_pod_holder = None;
        }
        self
    }

    /// 本番の保持役を差す（Linux のみ）。cri へ渡す provider と PortForward の netns の出所を同じ割り当てから作る（#4486・CRI-6・PLUG-1）。
    #[cfg(target_os = "linux")]
    pub fn with_production_pod_holder(
        mut self,
        holder: Arc<crate::pod_holder::ProductionPodHolder>,
    ) -> Self {
        self.pod_holder = Some(Arc::clone(&holder) as Arc<dyn PodNamespaceHolderProvider>);
        self.production_pod_holder = Some(holder);
        self
    }

    /// PortForward の POD ネットワーク用に、保持役の netns を開く口を返す（Linux のみ）。本番の保持役があるときだけ `Some`。
    /// `main.rs` がこれで `ProductionPortForward::pod_network` を選ぶ。`None`（rootful・注入なし・別 provider）は POD が `UNIMPLEMENTED`（#4486）。
    #[cfg(target_os = "linux")]
    pub fn pod_namespace_source(&self) -> Option<Arc<dyn crate::streaming::PodNamespaceSource>> {
        self.production_pod_holder
            .as_ref()
            .map(|h| Arc::clone(h) as Arc<dyn crate::streaming::PodNamespaceSource>)
    }

    /// 既定の組み合わせを作る（`FileStateStore`・[`CoreLifecycleRuntime`]・`NetworkPlugin` は Linux で
    /// [`crate::netsetup::NetsetupNetwork`]、macOS・Windows ホストは状態ルートの解決が `FailedPrecondition` で失敗する）。
    ///
    /// 状態ルートは既定の解決（`StateRoot::resolve(None)`）に固定する。解決できない OS では
    /// そのエラー（macOS・Windows ホストは恒久拒否の `FailedPrecondition`）をそのまま返す（fail-closed）。
    pub fn production() -> Result<Self, TraitError> {
        Self::production_inner(None)
    }

    /// [`Self::production`] に、`create` の `mounts[].destination` 拒否の監査の記録先を足したもの（SEC-4・OCI-4・CRI-7・#2594）。
    ///
    /// Linux の本番（`main.rs`）はこちらを呼び、`sink` に単一スレッドの間に作った `ControlAuditRelay` を渡す。
    /// `production()` の `create` はこの拒否を記録しない。記録に失敗しても拒否の `code`・`message` は変えず、失敗は固定語彙の
    /// 1 行を stderr へ出す（relay の待ちは有界。`PLUGIN_RUNTIME_TIMEOUT` の内側）。
    /// `production()` と非 Linux（#2430 の判断待ち）では記録しない。`start` の再検証は supervisor 側で記録する。
    pub fn production_with_audit_sink(sink: Arc<dyn AuditSink>) -> Result<Self, TraitError> {
        Self::production_inner(Some(sink))
    }

    fn production_inner(create_audit: Option<Arc<dyn AuditSink>>) -> Result<Self, TraitError> {
        let root = StateRoot::resolve(None)?;
        let state_root = root.path().to_path_buf();
        // CRI 側（`cri.*`）とライフサイクル側（core・net・ログ）で記録器を分ける（REPAIR-4・#4380）。
        let recorder = Arc::new(OpRecorder::new());
        let lifecycle_recorder = Arc::new(OpRecorder::new());
        // 状態ルートの作成・検証・初期化（`FileStateStore::open`）を先に済ませる。`ReclaimStore::open` はルートが
        // 既にあることを前提にし、先に `.cri` を作ると新規ストアの判定を壊すため（NET-1・#2604）。
        let state: Arc<dyn StateStore> = Arc::new(FileStateStore::open(root)?);
        // 同じ状態ルートの別インスタンスを排他する（CRI-2・CORE-1・#2931）。回収記録（`ReclaimStore`）の読み込みは
        // メモリへ取り込むため、先行インスタンスの追加・削除を見落とさないよう、必ずその読み込みより前に取る。
        // 期限内に取れなければ `Timeout`（固定文言 `MSG_INSTANCE_LOCK_BUSY`）を返す。
        let instance_lock = Arc::new(crate::instance_lock::acquire_instance_lock_in(
            &state_root,
            crate::instance_lock::INSTANCE_LOCK_TIMEOUT,
        )?);
        // netns の pin の置き場は状態ルート配下の固定の場所（要求の入力からは受けない。TASK-114.4）。
        // 先頭が `.` のため、英数字始まりの `ContainerId` の状態ディレクトリと衝突しない。
        #[cfg(target_os = "linux")]
        let network: Arc<dyn NetworkPlugin> = Arc::new(NetsetupNetwork::with_reclaim_store(
            LinuxNetsetup::with_recorder(
                state_root.join(".netns"),
                Arc::new(CoreNetRecorder(Arc::clone(&lifecycle_recorder))),
            ),
            // 作成失敗の回収待ちの記録は状態ルート配下の固定の場所に残し、再起動後に読み込む（NET-1・#2604）。
            crate::netsetup::ReclaimStore::open(&state_root)?,
            Some(Arc::clone(&lifecycle_recorder)),
        )?);
        #[cfg(not(target_os = "linux"))]
        let network: Arc<dyn NetworkPlugin> = Arc::new(UnimplementedNetwork);
        let mut runtime = CoreLifecycleRuntime::with_recorder(
            Arc::clone(&state),
            Arc::clone(&lifecycle_recorder),
        )
        .with_image_store_root(state_root.join(CRI_IMAGE_STORE_SUBDIR));
        if let Some(sink) = create_audit {
            runtime = runtime.with_create_audit_sink(sink);
        }
        let runtime = Arc::new(runtime);
        let mut backends = Self::with_recorder(runtime, state, network, recorder);
        backends.lifecycle_recorder = Some(lifecycle_recorder);
        // 在庫は pull と同じ root（`.cri/images`）の永続の記録を開く。インスタンスロックの取得後に開き、
        // 先行インスタンスの書き込みを読み落とさない（#4176・CRI-1・CRI-2・OCI-7）。
        #[cfg(unix)]
        {
            let store = production_image_store_in(
                &state_root,
                Some(backends.oci_adapter()),
                Some(Arc::clone(&backends.state)),
                Some(Arc::clone(&backends.extract_options)),
            )
            .map_err(|_| {
                TraitError::new(
                    ErrorCode::FailedPrecondition,
                    "failed to prepare the image store",
                )
            })?;
            backends.images = store;
        }
        backends.state_root = Some(state_root);
        backends._instance_lock = Some(instance_lock);
        // 保持役は Linux・非 root の本番構成だけで差す（rootful は差さず、start は #2241 の決定で `PERMISSION_DENIED`）。
        // 試験ビルドでは環境変数で止められる（既定の集合の試験が AppArmor の緩和・supervisor の bin なしで動くように）。
        #[cfg(target_os = "linux")]
        if pod_holder_injection_enabled() {
            backends = backends.with_production_pod_holder(Arc::new(
                crate::pod_holder::ProductionPodHolder::production(),
            ));
        }
        Ok(backends)
    }

    /// `production()` が取ったインスタンスロック（注入で組んだときは `None`。R8 #2937 の孤児 bundle の回収が使う）。
    #[cfg(unix)]
    pub(crate) fn instance_lock(&self) -> Option<&Arc<crate::instance_lock::InstanceLock>> {
        self._instance_lock.as_ref()
    }

    /// 展開設定の権限モデルの解決器を差し替える（試験専用 feature `pod-holder-test-support`。SEC-5・OCI-1・#2792）。
    /// 解決済みの値は捨てる。枠は在庫の回収と共有したまま中身だけ空にする（回収が古い権限モデルで消さない）。
    #[cfg(all(unix, any(test, feature = "pod-holder-test-support")))]
    #[must_use]
    pub fn with_extract_identity_resolver(
        mut self,
        resolver: impl Fn() -> Result<crate::extract_identity::ExtractIdentity, CriError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.extract_resolver = Arc::new(resolver);
        if let Ok(mut cached) = self.extract_options.lock() {
            *cached = None;
        }
        self
    }

    /// pull と create が共有する展開設定。初回に 1 度だけ権限モデルを解決して保持する（start と同じ解決。
    /// 失敗は縮退せずエラー。SEC-5・OCI-1・#2792）。
    #[cfg(unix)]
    fn extract_options(
        &self,
    ) -> Result<fandhe_container_oci::layer::extract::ExtractOptions, CriError> {
        // 解決の間も枠を持ち、解決を 1 回にする。
        let mut cached = self
            .extract_options
            .lock()
            .map_err(|_| CriError::internal("extract options cache is poisoned"))?;
        if let Some(options) = &*cached {
            return Ok(options.clone());
        }
        let identity = (self.extract_resolver)()?;
        let options = crate::extract_identity::extract_options_for(&identity);
        *cached = Some(options.clone());
        Ok(options)
    }

    /// 展開設定の権限モデルを解決して保持する（起動時に受付の前に呼ぶ。失敗は縮退せず返す。SEC-5・CRI-2・#4764）。
    #[cfg(unix)]
    pub fn prepare_extract_options(&self) -> Result<(), CriError> {
        self.extract_options().map(|_| ())
    }

    /// 本番の bundle 供給を作る（状態ルート配下の固定位置。要求の入力から受けない。#2433）。
    ///
    /// `production()` で組んだときだけ使え、注入で組んだときは `FAILED_PRECONDITION`。詳細は `bundle_provider_in`。
    #[cfg(unix)]
    pub fn production_bundle_provider(
        &self,
    ) -> Result<Arc<fandhe_container_cri::bundle::SpecBundleProvider>, CriError> {
        match &self.state_root {
            Some(root) => bundle_provider_with_options(
                root,
                Some(Arc::clone(&self.images)),
                Some(self.oci_adapter()),
                &self.extract_options()?,
            ),
            None => Err(CriError::failed_precondition(
                "state root is not configured",
            )),
        }
    }

    /// 本番の読み取り専用 `AttachBackend`（回転ログの follow。CRI-6・SUP-4・#3763）を作る。
    ///
    /// ログは状態ルート配下の固定位置（`container_log_dir`）で、要求の入力から受けない。`production()` で組んだときだけ使え、
    /// 注入で組んだとき（状態ルートが無い）は `FAILED_PRECONDITION`。
    #[cfg(unix)]
    pub fn log_attach_backend(
        &self,
    ) -> Result<Arc<crate::streaming::log_attach::LogFollowAttachBackend>, CriError> {
        let Some(root) = &self.state_root else {
            return Err(CriError::failed_precondition(
                "state root is not configured",
            ));
        };
        let probe = Arc::new(crate::streaming::log_attach::StateStoreAttachProbe::new(
            Arc::clone(&self.state),
        ));
        Ok(Arc::new(
            crate::streaming::log_attach::LogFollowAttachBackend::new(
                fandhe_container_supervisor::logs::container_log_dir(root),
                probe,
            )?,
        ))
    }

    /// 本番の完全版 `AttachBackend`（supervisor の kind 9 で fd と tap を受ける。CRI-6・SEC-1・SUP-4・#4077）を作る。
    ///
    /// 状態ルートは `production()` の固定位置で、要求の入力から受けない。注入で組んだとき（状態ルートが無い）と、終了購読の口を
    /// 作れないストアは `FAILED_PRECONDITION`（縮退しない）。
    #[cfg(target_os = "linux")]
    pub fn supervisor_attach_backend(
        &self,
    ) -> Result<Arc<crate::streaming::supervisor_attach::SupervisorAttachBackend>, CriError> {
        if self.state_root.is_none() {
            return Err(CriError::failed_precondition(
                "state root is not configured",
            ));
        }
        let io_source =
            fandhe_container_supervisor::control::production_attach_io_source(&*self.state);
        let notifier = fandhe_container_supervisor::control::production_exit_notifier(&*self.state)
            .ok_or_else(|| CriError::failed_precondition("exit notifier is not available"))?;
        Ok(Arc::new(
            crate::streaming::supervisor_attach::SupervisorAttachBackend::new(
                Arc::clone(&self.state),
                io_source,
                notifier,
            ),
        ))
    }

    /// ストリーミング（Exec のセッション・stdio の読み書き）の計装先。`runtime_service` と同じ共有記録器へ `cri.*` で記録する
    /// （統計出力に届く。REPAIR-4・CRI-6）。
    pub fn streaming_op_recorder(&self) -> Arc<dyn CriOpRecorder> {
        Arc::new(CoreCriRecorder::new(
            Arc::clone(&self.recorder),
            Arc::clone(&self.oci_recorder),
        ))
    }

    /// 本番の Exec の起動役（supervisor の `stream-exec` helper 経由。CRI-6・SEC-1・SUP-6・#3761）を作る。
    ///
    /// 状態ルートは `production()` の固定位置で、要求の入力から受けない。注入で組んだとき（状態ルートが無い）は
    /// `FAILED_PRECONDITION`。
    #[cfg(target_os = "linux")]
    pub fn exec_stream_launcher(
        &self,
    ) -> Result<Arc<crate::streaming::exec_launcher::SupervisorExecLauncher>, CriError> {
        let Some(root) = &self.state_root else {
            return Err(CriError::failed_precondition(
                "state root is not configured",
            ));
        };
        Ok(Arc::new(
            crate::streaming::exec_launcher::SupervisorExecLauncher::production(
                root.clone(),
                Arc::clone(&self.state),
            ),
        ))
    }

    /// 本番の `ImageService`（`PullImage`・`ImageStatus`・`ListImages`・`RemoveImage`・`ImageFsInfo`）を作る（CRI-3・CRI-4・PLUG-1）。
    ///
    /// `production_bundle_provider` と同じ在庫（[`Self::images`]）と、同じ `PullConfig`（キャッシュは
    /// `<state_root>/.cri/images`）を共有するため、`PullImage` で登録したタグを `CreateContainer` が解決でき、
    /// pull と create の展開設定が食い違わない。`production()` で組んだときだけ使え、注入で組んだときは
    /// `FAILED_PRECONDITION`。レジストリクライアント（OS のルート証明書の読み込み）を作れなければエラーを返す。
    /// 呼び出しは `production_bundle_provider` の後にする（置き場の作成と検証を先に済ませるため）。
    #[cfg(unix)]
    pub fn image_service(&self) -> Result<CriImageService, CriError> {
        use fandhe_container_cri::image_pull::{OciImagePuller, OciRegistryClient};
        let Some(root) = &self.state_root else {
            return Err(CriError::failed_precondition(
                "state root is not configured",
            ));
        };
        let pull = production_pull_config(root, &self.extract_options()?)?;
        let client = OciRegistryClient::new(&production_registry_config())
            .map_err(|_| CriError::failed_precondition("failed to prepare the registry client"))?
            .with_recorder(self.oci_adapter());
        Ok(CriImageService::with_store_and_recorder(
            Arc::clone(&self.images),
            Arc::new(CoreCriRecorder::new(
                Arc::clone(&self.recorder),
                Arc::clone(&self.oci_recorder),
            )),
        )
        .with_puller(Arc::new(attach_userns_helpers(
            OciImagePuller::new(client, pull).with_recorder(self.oci_adapter()),
        ))))
    }

    /// 起動時に 1 回、`<state_root>/.cri/images` に残った pull のステージングとリースを回収する（OCI-7・OCI-1。#2819）。
    ///
    /// `image_service` の成功後、RPC を受け付ける前に `main.rs` の `serve` が呼ぶ。期限は [`STARTUP_PULL_RECOVERY_BUDGET`]。
    /// 結果の扱い（どれで起動を止めるか）は `main.rs` と `docs/design/pull-inventory-wiring.md`。注入で組んだ場合は
    /// `Failed("FAILED_PRECONDITION")`。
    #[cfg(unix)]
    pub fn recover_stale_image_pulls(&self, budget: Duration) -> StartupPullRecovery {
        let Some(root) = &self.state_root else {
            return StartupPullRecovery::Failed("FAILED_PRECONDITION");
        };
        let images_root = root.join(CRI_IMAGE_STORE_SUBDIR);
        let recorder = Arc::clone(&self.recorder);
        let oci = self.oci_adapter();
        let options = self.extract_options.lock().ok().and_then(|o| o.clone());
        // helper の期限は予算の半分（子の後始末と unlink の分を残し、起動の TimedOut を避ける）。
        // 計算できなければ尽きた扱い（helper を呼ばず残す側）。
        let deadline = Instant::now()
            .checked_add(budget / 2)
            .unwrap_or_else(Instant::now);
        run_startup_pull_recovery(
            move || {
                stale_unpack_removal(options.as_ref(), deadline, |unpack| {
                    recover_stale_image_pulls_in(&images_root, &recorder, oci, unpack)
                })
            },
            budget,
        )
    }

    /// 起動時に 1 回だけ走らせる、参照の無い展開済み rootfs の回収（OCI-7・SEC-5・#5395）。
    ///
    /// - 前提: `prepare_extract_options` の後に組み、起動前の関門をすべて通ってから受付と並行に走らせる
    /// - 戻り値: 展開設定が未確定・注入で組んだときは `None`
    /// - 結果と失敗はログだけで、残りは次の回収が拾う（[`crate::rootfs_reclaim`]）
    #[cfg(unix)]
    pub fn startup_rootfs_reclaim_job(&self) -> Option<impl FnOnce() + Send + 'static> {
        let options = self.extract_options.lock().ok().and_then(|o| o.clone());
        let (Some(root), Some(options)) = (&self.state_root, options) else {
            return None;
        };
        let images_root = root.join(CRI_IMAGE_STORE_SUBDIR);
        let oci = self.oci_adapter();
        Some(move || {
            let r = fandhe_container_oci::image_management::ImageStore::open(&images_root)
                .map(|store| store.with_recorder(oci))
                .and_then(|store| {
                    crate::rootfs_reclaim::reclaim_unused_rootfs(
                        &store,
                        &options,
                        crate::rootfs_reclaim::STARTUP_RECLAIM_BUDGET,
                    )
                });
            if let Some(line) =
                crate::rootfs_reclaim::outcome_line(crate::rootfs_reclaim::Trigger::Startup, &r)
            {
                let _ = crate::telemetry::stderr_sink().submit(line);
            }
        })
    }

    /// `ImageService` と bundle 供給が共有する在庫。
    pub fn images(&self) -> &Arc<dyn ImageStore> {
        &self.images
    }

    /// `ContainerRuntime` の実装。
    pub fn runtime(&self) -> &Arc<dyn ContainerRuntime> {
        &self.runtime
    }

    /// `StateStore` の実装。
    pub fn state(&self) -> &Arc<dyn StateStore> {
        &self.state
    }

    /// `NetworkPlugin` の実装。写像は [`crate::pod_network`]（`NetsetupPodNetwork` が cri の `PodNetworkProvider` を実装）。
    /// 本番の RPC からはまだ呼ばれない: 本番は rootless で `NetsetupPodNetwork` は rootful 前提のため `with_pod_network` を差さない
    /// （保持役のある構成は `UNIMPLEMENTED` で拒否される。rootless の provider は未実装で H10〔#2879〕が追跡する。REPAIR-3）。
    pub fn network(&self) -> &Arc<dyn NetworkPlugin> {
        &self.network
    }

    /// 共有の記録器。`snapshot`・`export_json_lines` で操作ごとの成功・失敗件数とレイテンシを取り出す
    /// （実行層の `create`・`delete` と CRI の各 RPC が同じ記録器へ書く。REPAIR-4）。
    pub fn op_recorder(&self) -> &Arc<OpRecorder> {
        &self.recorder
    }

    /// ライフサイクル記録器（本番のみ。注入で組んだときは `None`）。起動時のコンテナログ走査の記録先に使う
    /// （`CoreLifecycleRuntime` の削除時の記録と同じ名前の枠にそろえる。REPAIR-4・#4380）。
    pub fn lifecycle_op_recorder(&self) -> Option<&Arc<OpRecorder>> {
        self.lifecycle_recorder.as_ref()
    }

    /// 操作統計の出力対象を CRI → ライフサイクル（あれば）→ oci の順で返す
    /// （`op_stats_meta` のブロックの並び。`main.rs` の周期の出力と停止時の最後のスナップショットが使う。#4380）。
    pub fn op_stats_recorders(&self) -> Vec<Arc<OpRecorder>> {
        let mut v = vec![Arc::clone(&self.recorder)];
        if let Some(l) = &self.lifecycle_recorder {
            v.push(Arc::clone(l));
        }
        v.push(Arc::clone(&self.oci_recorder));
        v
    }

    /// oci の pull・展開・起動時の回収の操作統計（`oci.*`）と、`PullImage` の失敗のレジストリ HTTP 状態の区分
    /// （`cri.pull_image.registry_http.*`）の記録器。共有記録器とは枠を分ける
    /// （操作名の種類の上限 `MAX_TRACKED_OPS` を pull が使い切って `create`・`delete` の記録を捨てさせないため。REPAIR-4）。
    pub fn oci_op_recorder(&self) -> &Arc<OpRecorder> {
        &self.oci_recorder
    }

    /// oci の `OciOpRecorder` を [`Self::oci_op_recorder`] へ流す橋渡し（pull・展開・回収の 3 か所へ渡す）。
    #[cfg(unix)]
    fn oci_adapter(&self) -> Arc<dyn OciOpRecorder> {
        Arc::new(CoreOciRecorder(Arc::clone(&self.oci_recorder)))
    }

    /// 本番の記録ストア（`<状態ルート>/.cri/records`）を開く（R9 #2938。CRI-1・OCI-7・CORE-1）。
    ///
    /// `production()` で組んだときだけ使え、注入で組んだときは `FAILED_PRECONDITION`。インスタンスロックの取得後に
    /// 呼ぶ（`production_inner` の後。受付の前）。操作の統計は `cri.record_store.{put,remove,list}` として共有記録器へ流す。
    #[cfg(unix)]
    pub fn production_record_store(&self) -> Result<Arc<FileRecordStore>, CriError> {
        match &self.state_root {
            Some(root) => Ok(Arc::new(FileRecordStore::open(root)?.with_recorder(
                Arc::new(CoreRecordStoreRecorder(Arc::clone(&self.recorder))),
            ))),
            None => Err(CriError::failed_precondition(
                "state root is not configured",
            )),
        }
    }

    /// [`Self::runtime_service`] に記録ストアを注入したもの（R9 #2938。書く・消す時点と再採用が有効になる）。
    #[cfg(unix)]
    pub fn runtime_service_with_record_store(
        &self,
        bundles: Arc<dyn BundleProvider>,
        records: Arc<dyn RecordStore>,
    ) -> CriRuntimeService {
        self.runtime_service(bundles).with_record_store(records)
    }

    /// 実行層を接続した `CriRuntimeService` を作る。サーブは `server::serve` が担う。
    ///
    /// CRI 側の計測は共有記録器（[`Self::op_recorder`]）へ `cri.*` の操作名で記録する。
    ///
    /// 実行層の呼び出しの待ち上限は [`PLUGIN_RUNTIME_TIMEOUT`] にする（CRI の既定 10 秒では supervisor の起動の受信期限
    /// 〔約 58.9 秒〕より先に結果不明へ倒れるため。REPAIR-5）。
    pub fn runtime_service(&self, bundles: Arc<dyn BundleProvider>) -> CriRuntimeService {
        let adapter = RuntimeAdapter::new(Arc::clone(&self.runtime));
        // 本番の create が足す注釈の分を、cri の入口の `cdi_devices` の上限から引く（GPU-2・#5570）。
        #[cfg(target_os = "linux")]
        let adapter = match &self.state_root {
            Some(root) => adapter.with_annotation_reserve(crate::cdi_options::annotation_reserve(
                &root.join(CRI_IMAGE_STORE_SUBDIR),
            )),
            None => adapter,
        };
        let service = CriRuntimeService::with_recorder(Arc::new(CoreCriRecorder::new(
            Arc::clone(&self.recorder),
            Arc::clone(&self.oci_recorder),
        )))
        .with_runtime_timeout(PLUGIN_RUNTIME_TIMEOUT)
        .with_runtime(adapter, bundles);
        let service = match &self.pod_holder {
            Some(p) => service.with_pod_holder(Arc::clone(p)),
            None => service,
        };
        self.with_production_log_reopener(service)
    }

    /// `ReopenContainerLog` の本番の注入（Linux のみ。状態ルートが分かる構成だけ。CRI-2・SUP-7・#4652）。
    /// 注入で組んだ構成・非 Linux は差さず、RPC は `UNIMPLEMENTED` のまま（REPAIR-3）。
    #[cfg(target_os = "linux")]
    fn with_production_log_reopener(&self, service: CriRuntimeService) -> CriRuntimeService {
        match &self.state_root {
            Some(root) => service.with_log_reopener(Arc::new(ProductionLogReopener(
                fandhe_container_supervisor::control::ControlReopenLog::new(root.clone()),
            ))),
            None => service,
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn with_production_log_reopener(&self, service: CriRuntimeService) -> CriRuntimeService {
        service
    }
}

/// supervisor の制御チャネル（kind 10）で CRI ログを開き直す本番の注入口。
#[cfg(target_os = "linux")]
struct ProductionLogReopener(fandhe_container_supervisor::control::ControlReopenLog);

#[cfg(target_os = "linux")]
impl fandhe_container_cri::runtime_service::ContainerLogReopener for ProductionLogReopener {
    fn reopen(
        &self,
        id: &fandhe_container_core::traits::ContainerId,
        deadline: std::time::Instant,
        cancel: &fandhe_container_cri::runtime_service::ReopenCancel,
    ) -> Result<(), fandhe_container_core::traits::TraitError> {
        // 接続を開いたら、取り消しの瞬間に接続を閉じる後始末を登録する（supervisor へ切断が即座に届く。#4652）。
        let on_connect = |conn: fandhe_container_supervisor::control::ConnectionShutdown| {
            cancel.on_cancel(Box::new(move || conn.shutdown()));
        };
        self.0.reopen(id, deadline, cancel.flag(), &on_connect)
    }
}

/// 本番の保持役 provider を注入するか（Linux のみ）。実効 uid が 0 のプロセスは注入しない。試験用 feature
/// `pod-holder-test-support` のビルドでは、環境変数 `FANDHE_CONTAINER_TEST_POD_HOLDER=off` でも止める（`off` 以外の値は無視）。
#[cfg(target_os = "linux")]
fn pod_holder_injection_enabled() -> bool {
    #[cfg(feature = "pod-holder-test-support")]
    if std::env::var("FANDHE_CONTAINER_TEST_POD_HOLDER").is_ok_and(|v| v == "off") {
        return false;
    }
    crate::pod_holder::inject_for_current_process()
}

/// CRI サービスが実行層の呼び出しを待つ上限（REPAIR-5）。
///
/// supervisor の起動結果の受信期限（`start_contract::cli_receive_deadline`）に 2 秒の余裕を足した値。CRI の既定
/// （10 秒）のままだと、起動が成功しても結果不明（exited）に倒れる。`stop` の待ちは CRI 側がこれに SIGTERM の猶予を足す。
///
/// `create` の最悪: コンテナログ回収 5 秒 + supervisor ログ回収 5 秒 + 起動オプション文書の掃除 10 秒 + 状態ロック 5 秒 +
/// 監査記録 2 回（22.9 秒）= 47.9 秒。
/// running への force `delete` の最悪: 全体を [`PLUGIN_FORCE_DELETE_DEADLINE`]（47 秒）で打ち切る。後始末の前は、状態の読み取り 5 秒、
/// stop 22 秒（`FORCE_DELETE_STOP_BUDGET`。状態ロックの待ちを含めて各段を admission で頭打ちにする）、
/// core の delete 20 秒（状態ロック 3 回と exec 掃除 5 秒）の計 47 秒で、後始末（ログ 2 件〔共有の待ち 10 秒と各最後の試行 5 秒ずつ〕と
/// 起動オプション文書 10 秒）は 47 秒までの残りに収める。bundle の解放は件数で有界（`runtime_remove_one`）。
/// どちらもこの値に収まる（`tests/lifecycle_supervisor.rs` の `repair5_*_worst_case_fits_runtime_timeout` で照合する）。
/// bundle の用意（`BundleProvider::prepare`）と core の create のファイル I/O は 2 段で上限づける。RPC の応答は
/// この値で打ち切られ（DEADLINE_EXCEEDED）、実行層への dispatch より前の worker は取り消しの旗で打ち切られる（展開は
/// エントリ単位）。dispatch 後の worker は打ち切れず、core の create 47.9 秒 + 失敗時の削除確認（この値）で有限になる
/// （内訳は `docs/design/container-log-removal-wait.md`、照合は `repair5_create_worker_residual_is_bounded`）。
pub const PLUGIN_RUNTIME_TIMEOUT: Duration = Duration::from_millis(60_900);

/// `CoreLifecycleRuntime::delete`（force を含む）が自分で守る全体の期限（REPAIR-5・CRI-2）。
///
/// stop 17 秒 + ログ 2 件 20 秒 + 起動オプション文書 10 秒 = 47 秒を上限にする
/// （17 秒は signaler の期限だけを数えた名目で、状態ロックの待ちを含めた stop の厳密な最悪は 42 秒。force delete の stop には
/// 予算 `FORCE_DELETE_STOP_BUDGET`〔22 秒〕を持たせ、前置きの読み取り 5 秒・core の delete 20 秒と合わせて 47 秒に収める）。
/// 後始末（ログ・起動オプション文書）の各段は、いまの上限とこの期限までの残りの小さい方で試し、残りが 0 の段は試さず
/// `Timeout` として残す（消さずに残す側。`Kept` と警告行で知らせる）。core の delete を含む stop までの 42 秒は
/// 打ち切れないが、この値より先に終わる（stop は予算つき、core の delete の 20 秒は上限）。
/// `PLUGIN_RUNTIME_TIMEOUT` との余裕（13.9 秒）は I/O の時間だけに充てる。
pub const PLUGIN_FORCE_DELETE_DEADLINE: Duration = Duration::from_secs(47);

/// イメージ由来 rootfs の用意（blob の検証と展開）の期限（REPAIR-5）。
///
/// `CreateContainer` の worker が `prepare` に使える時間の上限で、blob 1 本ごと・展開のエントリごと・展開の前後で確かめる。
/// RPC の応答は [`PLUGIN_RUNTIME_TIMEOUT`] で先に打ち切られ、そのとき worker には取り消しの旗が立つ（dispatch 前なら次の確認で
/// 止まる）。この値は取り消しが届かない場合の上限として残る。
/// 値は既定（600 秒）のまま。変更はオーナー判断。
pub const PLUGIN_ROOTFS_DEADLINE: Duration = fandhe_container_cri::bundle::DEFAULT_ROOTFS_DEADLINE;

/// 本番の rootfs 展開設定（`ImageService` の pull と同じ値 + [`PLUGIN_ROOTFS_DEADLINE`] の明示）。
#[cfg(unix)]
fn production_extract_config(
    state_root: &std::path::Path,
    options: &fandhe_container_oci::layer::extract::ExtractOptions,
) -> Result<fandhe_container_cri::bundle::ImageExtractConfig, CriError> {
    let pull = production_pull_config(state_root, options)?;
    let mut cfg = fandhe_container_cri::bundle::ImageExtractConfig::from_pull_config(&pull);
    cfg.deadline = PLUGIN_ROOTFS_DEADLINE;
    Ok(cfg)
}

/// 起動時の残りログの走査の全体の期限（REPAIR-5。サーブの開始は待たせず、別スレッドで走る）。
///
/// コンテナログの走査と supervisor ログの走査が共有する 1 つの枠で、コンテナログが先に全期限で走り、
/// supervisor ログは残りの時間を使う（置き去りにされうる blocking タスクの壁時計の上限を 30 秒のまま保つ。
/// 既存のコンテナログの走査の期限を食わず、2 つが共有の作業枠を奪い合わないよう並行させない）。
pub const STARTUP_LOG_SWEEP_BUDGET: Duration = Duration::from_secs(30);

/// plugin の起動時に 1 回、状態の記録が無い ID の残りコンテナログを回収する（CRI-2・SUP-7・REPAIR-4）。
///
/// CRI は ID を使い回さないため、delete の待ちを超えて残ったログは同じ ID の `create` では回収されない。ここで
/// `@container-logs` を走査し、状態ストアに記録が無く、sink も生きていない ID のログだけを消す
/// （`fandhe_container_supervisor::logs::sweep_stale_container_logs`。生きている sink・記録のある ID・帰属できない名前は残す。
/// 読み取りに失敗した ID も消さない）。状態ルートを持たないストアでは `None`。消せた ID ごとに記録器の
/// `container_log_reclaim` へ Success を計上する。呼び出し元は `main.rs` の `serve`（ブロッキングスレッド）と、shim v2 の serve の
/// 起動時（`shim::startup_sweep`。scoped 状態ルートを裏の thread で走査する）。
/// 走査はこの時点で存在する残りだけを対象にし、稼働中に発生した残りは次の起動まで残る（設計: `docs/design/container-log-removal-wait.md`）。
/// supervisor ログ側は [`sweep_leftover_supervisor_logs`]。
pub fn sweep_leftover_container_logs(
    store: &Arc<dyn StateStore>,
    recorder: &OpRecorder,
    budget: Duration,
) -> Option<fandhe_container_supervisor::logs::SweepReport> {
    sweep_leftover_with(
        store,
        recorder,
        budget,
        fandhe_container_supervisor::logs::sweep_stale_container_logs,
        "container_log_reclaim",
    )
}

/// plugin の起動時に 1 回、状態の記録が無い ID の残り supervisor ログ（`@supervisor-logs`）を回収する
/// （CRI-2・SUP-7・REPAIR-4）。
///
/// [`sweep_leftover_container_logs`] と同じ guard（記録が無く、sink の flock が外れている ID だけ）と契約で、走査本体は
/// `supervisor_log::sweep_stale_supervisor_logs`。消せた ID ごとに記録器の `supervisor_log_reclaim` へ Success を計上する
/// （`container_log_reclaim` とは別の固定の名前）。呼び出し元は `main.rs` の `serve`（コンテナログの走査の後、残りの期限で）。
pub fn sweep_leftover_supervisor_logs(
    store: &Arc<dyn StateStore>,
    recorder: &OpRecorder,
    budget: Duration,
) -> Option<fandhe_container_supervisor::logs::SweepReport> {
    sweep_leftover_with(
        store,
        recorder,
        budget,
        sweep_stale_supervisor_logs,
        "supervisor_log_reclaim",
    )
}

/// 走査関数の型（ディレクトリ別の走査関数を差し替える）。
type SweepFn = fn(
    &std::path::Path,
    Arc<dyn Fn(&ContainerId) -> bool + Send + Sync>,
    Duration,
) -> fandhe_container_supervisor::logs::SweepReport;

/// 起動時の走査の共通本体（REPAIR-1）。ディレクトリ別の走査関数と計上する操作名だけが 2 種の入口で違う。
fn sweep_leftover_with(
    store: &Arc<dyn StateStore>,
    recorder: &OpRecorder,
    budget: Duration,
    sweep: SweepFn,
    op_name: &'static str,
) -> Option<fandhe_container_supervisor::logs::SweepReport> {
    let root = store.host_state_root()?;
    let started = Instant::now();
    let guard_store = Arc::clone(store);
    let report = sweep(
        root,
        Arc::new(move |id| CoreLifecycleRuntime::id_is_absent(&guard_store, id)),
        budget,
    );
    if report.reclaimed_ids > 0
        && let Ok(name) = OpName::new(op_name)
    {
        let each = started.elapsed() / u32::try_from(report.reclaimed_ids).unwrap_or(u32::MAX);
        for _ in 0..report.reclaimed_ids {
            let _ = recorder.record(&name, OpOutcome::Success, each);
        }
    }
    Some(report)
}

/// 起動時の 2 種の走査（コンテナログ → supervisor ログ）を [`STARTUP_LOG_SWEEP_BUDGET`] の 1 つの枠で順に行う
/// （#4342・REPAIR-5）。supervisor ログは `budget` からコンテナログの走査に使った時間を引いた残りで走る
/// （残りが 0 なら期限切れの報告になる）。戻りは（コンテナログ, supervisor ログ）。
pub fn sweep_leftover_logs_at_startup(
    store: &Arc<dyn StateStore>,
    recorder: &OpRecorder,
    budget: Duration,
) -> (
    Option<fandhe_container_supervisor::logs::SweepReport>,
    Option<fandhe_container_supervisor::logs::SweepReport>,
) {
    let started = Instant::now();
    let containers = sweep_leftover_container_logs(store, recorder, budget);
    let supervisors =
        sweep_leftover_supervisor_logs(store, recorder, budget.saturating_sub(started.elapsed()));
    (containers, supervisors)
}

/// ログ削除の結果（`Ok`／`Err`）を `container_delete_cleanup` の結果へ写す（ERR-1）。
///
/// `Err` はコードをそのまま `Kept` に載せる。supervisor ログ側の枠の満杯は `ResourceExhausted`、期限切れは `Timeout`、
/// ロックが待ちの期限まで解放されなかったときは `FailedPrecondition`（`remove_guarded_bounded_waiting` が分類する）。
fn cleanup_outcome_of(result: &Result<RemovedLogs, TraitError>) -> CleanupOutcome {
    match result {
        // guard が偽（同じ ID が再作成済み）の 0 件成功は `Removed` と報告しない（SUP-7）。
        Ok(removed) if removed.guard_declined() => CleanupOutcome::Superseded,
        Ok(_) => CleanupOutcome::Removed,
        Err(e) => CleanupOutcome::Kept { code: e.code() },
    }
}

/// 起動時の走査の結果の構造化ログ 1 行（`event: container_log_sweep`。REPAIR-4）。件数だけで、パス・ID は含めない。
/// `workers_busy` は枠の満杯で打ち切ったことを示し、期限切れの `timed_out` とは別。
pub fn sweep_summary_line(r: &fandhe_container_supervisor::logs::SweepReport) -> String {
    sweep_line("container_log_sweep", r)
}

/// supervisor ログの起動時の走査の結果の構造化ログ 1 行（`event: supervisor_log_sweep`。#4342・REPAIR-4）。
/// 欄は [`sweep_summary_line`] と同じ並びで、`event` だけが違う（コンテナログと supervisor ログの件数を区別する）。
pub fn supervisor_log_sweep_summary_line(
    r: &fandhe_container_supervisor::logs::SweepReport,
) -> String {
    sweep_line("supervisor_log_sweep", r)
}

fn sweep_line(event: &'static str, r: &fandhe_container_supervisor::logs::SweepReport) -> String {
    format!(
        "{{\"level\":\"info\",\"event\":\"{event}\",\"scanned\":{},\"reclaimed_ids\":{},\"removed_files\":{},\"skipped_live\":{},\"skipped_present\":{},\"skipped_undecodable\":{},\"failed\":{},\"timed_out\":{},\"workers_busy\":{}}}",
        r.scanned,
        r.reclaimed_ids,
        r.removed_files,
        r.skipped_live,
        r.skipped_present,
        r.skipped_undecodable,
        r.failed,
        r.timed_out,
        r.workers_busy
    )
}

/// 起動時の pull 回収 GC の全体の期限（#2819・REPAIR-5）。超えたら起動しない（取り残した worker が `@lock` を握ったまま受け付けないため）。
#[cfg(unix)]
pub const STARTUP_PULL_RECOVERY_BUDGET: Duration = Duration::from_secs(60);

/// 起動時の記録の再採用（sandbox・コンテナ・stale create・孤児 bundle の 4 段）の全体の期限（R9 #2938・REPAIR-5）。
///
/// 1 件の期限は 10 秒（containerd の 10 秒/件を参考にした値）、4 段で全体の残りを分け合う。超えたら起動しない
/// （registry は空のまま）。起動の最悪時間は [`STARTUP_PULL_RECOVERY_BUDGET`]（60 秒）+ 本予算（120 秒）。
#[cfg(unix)]
pub const STARTUP_RECORD_READOPTION_BUDGET: fandhe_container_cri::runtime_service::ListBudget =
    fandhe_container_cri::runtime_service::ListBudget {
        per_record: Duration::from_secs(10),
        total: Duration::from_secs(120),
    };

/// 起動時の pull 回収 GC の結果の件数（パス・pull ID は含めない。REPAIR-4）。
#[cfg(unix)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PullRecoveryCounts {
    /// ステージングを消した pull の数。
    pub reclaimed: usize,
    /// 解放したリースの合計。
    pub released_leases: usize,
    /// 生きている pull のため残した数。
    pub kept_live: usize,
    /// 不在を確認できず残した数。
    pub kept_undetermined: usize,
    /// 削除に失敗した数（1 以上なら warn）。
    pub failed: usize,
    /// 触らなかったエントリ数。
    pub foreign_entries: usize,
}

#[cfg(unix)]
impl PullRecoveryCounts {
    /// oci の回収結果から件数だけを写す（リースの和は飽和加算）。
    pub fn from_recovery(r: &fandhe_container_oci::image_management::StalePullRecovery) -> Self {
        Self {
            reclaimed: r.reclaimed().len(),
            released_leases: r
                .released_leases()
                .iter()
                .fold(0usize, |acc, (_, n)| acc.saturating_add(*n)),
            kept_live: r.kept_live().len(),
            kept_undetermined: r.kept_undetermined().len(),
            failed: r.failed().len(),
            foreign_entries: r.foreign_entries(),
        }
    }

    /// 構造化ログ 1 行（`event: image_pull_recovery`）。`failed` が 1 以上なら `warn`。
    pub fn summary_line(&self) -> String {
        format!(
            "{{\"level\":\"{}\",\"event\":\"image_pull_recovery\",\"reclaimed\":{},\"released_leases\":{},\"kept_live\":{},\"kept_undetermined\":{},\"failed\":{},\"foreign_entries\":{}}}",
            if self.failed > 0 { "warn" } else { "info" },
            self.reclaimed,
            self.released_leases,
            self.kept_live,
            self.kept_undetermined,
            self.failed,
            self.foreign_entries
        )
    }
}

/// 起動時の結果の構造化ログ 1 行（`event: image_pull_recovery`。#2819・REPAIR-4）。件数だけで、パス・ID は含めない。
#[cfg(unix)]
pub fn pull_recovery_summary_line(
    r: &fandhe_container_oci::image_management::StalePullRecovery,
) -> String {
    PullRecoveryCounts::from_recovery(r).summary_line()
}

/// 起動時の pull 回収 GC の結末（`main.rs` の `serve` が分岐する）。
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StartupPullRecovery {
    /// 回収を終えた（一部失敗は `failed` 件数に出る。起動は続ける）。
    Completed(PullRecoveryCounts),
    /// 開けない・排他を取れない等（エラーコード文字列）。起動しない。
    Failed(&'static str),
    /// 期限内に終わらなかった。起動しない。
    TimedOut,
    /// worker を作れなかった。起動しない。
    SpawnFailed,
}

/// `images_root` の在庫を開いて `recover_stale_pulls` を 1 回呼び、`image_pull_recovery` を記録器へ計上する
/// （OCI-7・OCI-1・REPAIR-4）。生存判定は `@pull.lock` の OS ロックで、生きている pull は回収しない。
/// root は呼び出し側が状態ルート配下の固定位置を渡す（外部入力から受けない）。
/// `oci` は oci 側の計装（`oci.pull.gc_recover`・`oci.store.lock`）の記録先で、本番は oci 専用の記録器への橋渡しを渡す。
#[cfg(unix)]
pub fn recover_stale_image_pulls_in(
    images_root: &std::path::Path,
    recorder: &OpRecorder,
    oci: Arc<dyn OciOpRecorder>,
    unpack: &fandhe_container_oci::image_management::UnpackRemoval<'_>,
) -> Result<
    fandhe_container_oci::image_management::StalePullRecovery,
    fandhe_container_oci::error::OciError,
> {
    let started = Instant::now();
    let r = fandhe_container_oci::image_management::ImageStore::open(images_root)
        .map(|store| store.with_recorder(oci))
        .and_then(|store| store.recover_stale_pulls_with(unpack));
    if let Ok(name) = OpName::new("image_pull_recovery") {
        let ok = matches!(&r, Ok(v) if v.failed().is_empty());
        let outcome = if ok {
            OpOutcome::Success
        } else {
            OpOutcome::Failure
        };
        let _ = recorder.record(&name, outcome, started.elapsed());
    }
    r
}

/// 起動時の pull 回収で、`staging/<id>/unpack` の消し方を展開設定から選んで `f` に渡す（OCI-7・SEC-5）。
///
/// - 範囲写像: user namespace の helper（親は回収対象の pull ディレクトリの fd）だけで消す。helper の無いターゲット・
///   失敗・期限切れでもホスト権限へ縮退しない（`unpack` ごと staging を残し、次の起動で再試行する）
/// - 展開設定が未確定: 範囲写像か分からないので消さない
/// - それ以外: このプロセスの権限で消す。木からは見分けないため、範囲写像の行を外した後の subuid 所有の木は
///   `EPERM` で失敗に残る（`UnpackRemoval` の doc）
#[cfg(unix)]
fn stale_unpack_removal<R>(
    options: Option<&fandhe_container_oci::layer::extract::ExtractOptions>,
    deadline: Instant,
    f: impl FnOnce(&fandhe_container_oci::image_management::UnpackRemoval<'_>) -> R,
) -> R {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        let remover = crate::userns_helper::UsernsTreeRemover::shared();
        stale_unpack_removal_with(options, remover.as_ref(), deadline, f)
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        use fandhe_container_oci::image_management::UnpackRemoval;
        let _ = deadline;
        match options {
            Some(o) if !fandhe_container_cri::bundle::needs_userns_removal(o) => {
                f(&UnpackRemoval::Host)
            }
            _ => f(&UnpackRemoval::Keep),
        }
    }
}

/// [`stale_unpack_removal`] の本体（helper を差し替えられる。試験用）。
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn stale_unpack_removal_with<R>(
    options: Option<&fandhe_container_oci::layer::extract::ExtractOptions>,
    remover: &dyn fandhe_container_cri::bundle::SubordinateTreeRemover,
    deadline: Instant,
    f: impl FnOnce(&fandhe_container_oci::image_management::UnpackRemoval<'_>) -> R,
) -> R {
    use fandhe_container_cri::bundle::{RemovalTarget, needs_userns_removal};
    use fandhe_container_oci::error::OciErrorCode;
    use fandhe_container_oci::image_management::{StalePullDir, UnpackRemoval};

    let in_userns = |dir: &StalePullDir<'_>| {
        remover
            .remove_child_tree(
                dir.as_fd(),
                RemovalTarget::PullUnpack,
                &fandhe_container_cri::adapter::ReleaseBudget::new().with_deadline(deadline),
            )
            .map_err(|_| OciErrorCode::Internal)
    };
    match options {
        Some(o) if !needs_userns_removal(o) => f(&UnpackRemoval::Host),
        Some(_) => f(&UnpackRemoval::Delegate(&in_userns)),
        None => f(&UnpackRemoval::Keep),
    }
}

/// `f` を別スレッドで走らせ、`budget` 内の結果を待つ（REPAIR-5）。超えたら `TimedOut`（worker は取り残すため、
/// 呼び出し側は起動を中止してプロセスを終える。ロックは終了時に OS が解放する）。
#[cfg(unix)]
pub fn run_startup_pull_recovery<F>(f: F, budget: Duration) -> StartupPullRecovery
where
    F: FnOnce() -> Result<
            fandhe_container_oci::image_management::StalePullRecovery,
            fandhe_container_oci::error::OciError,
        > + Send
        + 'static,
{
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let spawned = std::thread::Builder::new()
        .name("pull-recovery".to_owned())
        .spawn(move || {
            let _ = tx.send(f());
        });
    if spawned.is_err() {
        return StartupPullRecovery::SpawnFailed;
    }
    match rx.recv_timeout(budget) {
        Ok(Ok(r)) => StartupPullRecovery::Completed(PullRecoveryCounts::from_recovery(&r)),
        Ok(Err(e)) => StartupPullRecovery::Failed(e.code().as_str()),
        Err(_) => StartupPullRecovery::TimedOut,
    }
}

/// gRPC サーバーが 1 リクエストを待つ上限（REPAIR-5・#2592）。`GrpcServerConfig` の既定（10 秒）では `PullImage`
/// （ネットワーク越し）も `StartContainer`（[`PLUGIN_RUNTIME_TIMEOUT`]）も途中で切れるため、`GRPC_TIMEOUT_MAX`（600 秒）以下で
/// 引き上げる。クライアントが付ける `grpc-timeout` はこれより短ければそちらが効く。
pub const PLUGIN_REQUEST_TIMEOUT: Duration = Duration::from_secs(600);

/// 停止シグナルを受けてから、実行中の RPC の完了を待つ猶予（REPAIR-5・CRI-1・#3226）。`GrpcServerConfig::with_shutdown_grace` へ渡す。
/// 値は `GRPC_SHUTDOWN_GRACE_DEFAULT` と同じ 10 秒で、systemd の既定の停止猶予（90 秒）より十分短い。超えた RPC
/// （PullImage の最大 540 秒や StartContainer 等）は意図して打ち切り、接続を強制的に閉じて結果不明のまま終える
/// （記録は再起動時の再採用〔R7〕、pull は `recover_stale_image_pulls`〔OCI-7〕が扱う）。新しいインスタンスは
/// `INSTANCE_LOCK_TIMEOUT`（5 秒）しか待たないため、旧インスタンスの終了（プロセスの消滅）を待ってから起動する運用を前提とする。
pub const PLUGIN_SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// `PullImage` 全体の期限（[`PLUGIN_REQUEST_TIMEOUT`] より短くする）。gRPC 側が先に切れても、裏の `spawn_blocking` の取り込みが
/// 有界時間で終わるようにするため（oci の既定は pull 1 時間・blob 30 分で、request timeout より長い）。
/// 展開の `ExtractBudget` にも pull の開始時に求めた同じ絶対時刻を渡して期限を共有する（展開に別の予算は持たせない。
/// 別予算にすると pull 全体が本値を超えうる。#2967・CRI-3・REPAIR-5。設計は `docs/design/container-log-removal-wait.md`。
/// 照合は `cri3_repair5_extraction_shares_the_pull_deadline`・`repair5_pull_deadline_fits_inside_request_timeout`）。
pub const PLUGIN_PULL_DEADLINE: Duration = Duration::from_secs(540);

/// 本番の `PullConfig`（キャッシュは `<state_root>/.cri/images`。pull と create の展開設定の単一の出所）。
///
/// 所有者・特殊ビットは呼び出し元が `crate::extract_identity::extract_options_for` で選んだ値を渡す
/// （start と同じ権限モデルの解決から。範囲写像の行は `ChownInUserNamespace` + `PreserveIfChowned`。SEC-5・OCI-1・REPAIR-3）。
#[cfg(unix)]
fn production_pull_config(
    state_root: &std::path::Path,
    options: &fandhe_container_oci::layer::extract::ExtractOptions,
) -> Result<PullConfig, CriError> {
    let mut pull = PullConfig::new(state_root.join(CRI_IMAGE_STORE_SUBDIR))?;
    pull.extract_options = options.clone();
    pull.pull_deadline = PLUGIN_PULL_DEADLINE;
    Ok(pull)
}

/// 本番のレジストリクライアント設定。blob 1 本の期限を [`PLUGIN_PULL_DEADLINE`] に揃える。
#[cfg(unix)]
fn production_registry_config() -> RegistryClientConfig {
    RegistryClientConfig {
        blob_request_timeout: PLUGIN_PULL_DEADLINE,
        ..RegistryClientConfig::default()
    }
}

/// core の `oci_runtime` のライブラリ関数へ委ねる plugin 側の `ContainerRuntime`（CRI-2）。
///
/// `create`・`state`・`delete` は core の呼び出しで完結する。`start`・`kill`・`stop` は Linux で supervisor 経由
/// （`crate::supervised`）、非 Linux では `Unimplemented`（下記の REPAIR-3）。
///
/// # 未実装・簡易実装（REPAIR-3）
/// - `wait_exit` は Linux で supervisor の終了通知（制御チャネルの ExitWatchRequest）を使ったイベント駆動に上書きする
///   （CRI-1・SUP-1・REPAIR-5。shim v2 の Wait が呼ぶ）。通知が使えなければ core の既定と同じ照会へ退避し、期限・取り消しの
///   戻り値も既定と同じ。非 Linux は core の既定のまま。
/// - `start`・`kill`・`stop` は Linux で supervisor 経由に結線済み（`crate::supervised`）。契約・期限・子プロセスの回収・前提
///   （supervisor を plugin の実体と同じディレクトリに置く・`XDG_RUNTIME_DIR` が環境にある・rootful は `UNIMPLEMENTED`）は
///   同 module の doc に従う。実機での通し（委譲 scope 内）は未実施（#2062）。非 Linux は `Unimplemented`（`MSG_LAUNCH_UNAVAILABLE`）。
/// - `delete` の cgroup 削除は `DetectedCgroupRemover`（CLI と共有）で、plugin 自身の cgroup から委譲スコープを検出する。
///   委譲スコープの外で動かすと検出に失敗し、cgroup の配置を記録したコンテナの `delete`
///   は記録を残したまま失敗する（fail-closed。検出失敗を記録の経路へ回すかはオーナー判断待ち。#2133・#2060）。非 Linux は
///   `Unimplemented`。
/// - `delete` の後始末（supervisor ログ・コンテナログ・起動オプション文書。SUP-7・CRI-2・CLI-1・SUP-12）は core の `delete`
///   が成功した後に限り CLI と同じ guard つきで消す。消せなくても `delete` は `Ok` のままで、結果は
///   `Kept { code }`（`DeleteResponse` の `supervisor_log`・`container_log`）・記録器（REPAIR-4。失敗は
///   `container_log_remove.<code>` の操作名でも計上）・警告行（`event: container_delete_cleanup`）に出る。待ちを超えて残ったログ
///   （`FailedPrecondition`）は警告行に `reason: sink_open_after_wait` を足して区別し、起動時の走査（[`sweep_leftover_container_logs`]）と
///   `create` 前の回収（`reclaim_before_create`）で消える（生きている sink・状態がある ID・帰属できない名前は残り、手動回収は
///   docs/setup/container-log-recovery.md。最悪の上乗せは supervisor ログと合わせて 20 秒。詳細は各削除メソッドの doc）。
/// - OCI-7 のイメージ参照: 本番は `with_image_store_root` で在庫 root を持ち、`create` が参照を登録・確定して image root
///   を状態記録に残し、`delete` が外す。`RemoveImage` は `PersistentImageStore` が使用中を `FAILED_PRECONDITION` で拒否する。アダプタは
///   `crate::image_refs`（置き場所は #2315 の判断待ち）。未確定の参照と `Kept` で残った確定済みの参照は、`RemoveImage` の拒否時に
///   状態が無いと確かめたものだけ回収する（`crate::image_refs::reconcile_refs`）。
pub struct CoreLifecycleRuntime {
    store: Arc<dyn StateStore>,
    recorder: Arc<OpRecorder>,
    /// `delete` が cgroup の配置を記録したコンテナを消すための remover（本番は遅延検出。注入で差し替えられる）。
    cgroups: Arc<dyn ContainerCgroupRemover>,
    /// `create` の `mounts[].destination` 拒否の記録先（`with_create_audit_sink`）。無ければ記録しない。
    create_audit: Option<Arc<dyn AuditSink>>,
    /// supervisor ログとコンテナログの削除で共有する、ロック解放を待つ上限（`CONTAINER_LOG_LOCK_WAIT` 以下。REPAIR-5）。
    container_log_lock_wait: Duration,
    /// `delete` 全体の期限（`PLUGIN_FORCE_DELETE_DEADLINE` 以下。後始末の各段の予算を残りで頭打ちにする。REPAIR-5）。
    delete_deadline: Duration,
    /// core の delete へ渡す絶対期限（`None` は期限なし）。shim の delete が段の期限から決めて渡す（#4152）。
    core_delete_deadline: Option<Instant>,
    /// `delete` の後始末で残した資源の構造化ログ 1 行の出力先（本番は stderr の `LineSink`。試験で差し替える。#2633）。
    cleanup_warn: Arc<dyn Fn(String) + Send + Sync>,
    /// OCI-7 のイメージ参照の登録・解除に使う在庫 root（oci の `ImageStore` の root。本番は `<state_root>/.cri/images`）。
    /// `None` の間は参照の登録も解除もしない（参照を扱わない create / delete。REPAIR-3）。
    image_store_root: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    supervised: SupervisedLifecycle,
}

/// `delete` の後始末で残した資源 1 件の構造化ログ 1 行（末尾の改行は付けない。`LineSink` が書き込み時に付ける）
/// を作る（OCI-7・CRI-2・SUP-7・REPAIR-4）。
///
/// 値は `ContainerId`（検証済みの文字種）・`CleanupTarget::as_str`・`ErrorCode::as_str` の固定語彙だけで組み、
/// パス・errno・外部入力の文字列を含めない（ERR-1・ERR-2）。
fn cleanup_warning_line(id: &ContainerId, target: CleanupTarget, code: ErrorCode) -> String {
    // コンテナログが「待ちを使い切っても sink が閉じなかった」ときだけ `reason` を足す（他の失敗と見分ける。#2760・REPAIR-4）。
    let reason = match target {
        CleanupTarget::ContainerLog | CleanupTarget::SupervisorLog => {
            container_log_removal_reason(code)
        }
        _ => None,
    }
    .map(|r| format!(",\"reason\":\"{r}\""))
    .unwrap_or_default();
    format!(
        "{{\"level\":\"warn\",\"event\":\"container_delete_cleanup\",\"id\":\"{}\",\"target\":\"{}\",\"code\":\"{}\"{reason},\"message\":\"cleanup after delete left resources behind\"}}",
        id.as_str(),
        target.as_str(),
        code.as_str()
    )
}

/// 試さなかった supervisor ログ・コンテナログの段の警告行（#3260・SUP-7・CRI-2・REPAIR-4・REPAIR-5）。
///
/// 全体の期限を使い切って段を試さなかったときだけ使う。ファイルの有無を確かめていないため、警告行だけを見た読み手が
/// 「ファイルが残った」と誤読しないよう `existence: unverified` を足す（起動オプション文書の行と同じ規則。`reason` の語彙は
/// 増やさない）。コードは `Timeout` 固定で、試して失敗した行（[`cleanup_warning_line`]）は変えない。期限後に存在を確かめる
/// I/O は足さない（REPAIR-5）。値は `ContainerId`・`CleanupTarget::as_str`・固定語彙だけ（ERR-1・ERR-2）。
fn skipped_log_cleanup_warning_line(id: &ContainerId, target: CleanupTarget) -> String {
    format!(
        "{{\"level\":\"warn\",\"event\":\"container_delete_cleanup\",\"id\":\"{}\",\"target\":\"{}\",\"code\":\"{}\",\"existence\":\"unverified\",\"message\":\"cleanup after delete left resources behind\"}}",
        id.as_str(),
        target.as_str(),
        ErrorCode::Timeout.as_str()
    )
}

/// ログ 1 段の後始末の結果。全体の期限を使い切って試さなかった段を、試して期限切れになった段と区別する（#3260・REPAIR-4）。
///
/// `delete` が応答（`outcome`）と警告行の出し分け（`is_skipped`）に使う。core の `CleanupOutcome` は変えない（plugin 境界の型）。
#[derive(Debug, Clone, PartialEq, Eq)]
enum LogStage {
    /// 試した（成功・guard 見送り・失敗を含む）。
    Attempted(CleanupOutcome),
    /// 全体の期限を使い切り、存在を確かめずに試さなかった（コードは `Timeout` 固定）。
    Skipped,
}

impl LogStage {
    /// 応答へ載せる `CleanupOutcome`。`Skipped` は `Kept { Timeout }`。
    fn outcome(&self) -> CleanupOutcome {
        match self {
            Self::Attempted(o) => *o,
            Self::Skipped => CleanupOutcome::Kept {
                code: ErrorCode::Timeout,
            },
        }
    }

    fn is_skipped(&self) -> bool {
        matches!(self, Self::Skipped)
    }
}

/// `delete` の後の起動オプション文書の掃除に失敗した旨の構造化ログ 1 行（#2760・SUP-12・REPAIR-4）。
///
/// `CleanupTarget`（plugin 境界の型）には語彙を足さないため、`target` はこの module の固定文字列 `container_options` を使う。
/// 同じ掃除が消す CDI の hook の作業ディレクトリ（GPU-2）が残ったことは、`target` でなく `message` の固定文言で示す。
/// 値は `ContainerId`・`ErrorCode::as_str` の固定語彙だけで、パス・errno・文書の中身（env の値）を含めない（ERR-1・ERR-2）。
fn options_cleanup_warning_line(id: &ContainerId, failure: OptionsCleanupFailure) -> String {
    // 全体の期限を使い切って試さなかった段は、文書が実在したか確かめていない。警告行だけを見た読み手が「文書が残った」と
    // 誤読しないよう `existence` で示す（`reason` の語彙は増やさない。REPAIR-4）。
    let (code, existence, message) = match failure {
        OptionsCleanupFailure::Skipped => (
            ErrorCode::Timeout,
            ",\"existence\":\"unverified\"",
            "cleanup after delete left resources behind",
        ),
        OptionsCleanupFailure::Failed { code, message } => (code, "", message),
    };
    format!(
        "{{\"level\":\"warn\",\"event\":\"container_delete_cleanup\",\"id\":\"{}\",\"target\":\"container_options\",\"code\":\"{}\"{existence},\"message\":\"{message}\"}}",
        id.as_str(),
        code.as_str()
    )
}

/// 起動オプション文書の掃除が残した理由（`remove_stale_options` の失敗。#3143・REPAIR-4・REPAIR-5）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OptionsCleanupFailure {
    /// 全体の期限を使い切り、文書の存在を確かめずに試さなかった（コードは `Timeout` 固定）。
    Skipped,
    /// 試して失敗した。`message` は何が残ったかの固定文言（`store::stale_removal_warning_message`）。
    Failed {
        code: ErrorCode,
        message: &'static str,
    },
}

/// `create` の拒否の記録先を包み、記録の失敗を固定語彙の 1 行で stderr へ残す（結果は内側のまま返す。#2594）。
///
/// 記録の失敗で拒否は覆さない（fail-closed）が、失敗が見えなくなるのも避ける。supervisor の `ObservedRejectionSink` と同じ趣旨。
/// 通知行はエラーコードのトークンだけで、メッセージ・入力値を含めない。
struct ObservedCreateAudit {
    inner: Arc<dyn AuditSink>,
}

impl ObservedCreateAudit {
    /// 失敗なら `log` へコードと副原因（fork の `EAGAIN` 等。#4702）を渡してから、同じ結果を返す（`log` は試験で
    /// 差し替える）。
    fn observe(
        result: Result<(), TraitError>,
        log: impl FnOnce(ErrorCode, Option<ErrorDetail>),
    ) -> Result<(), TraitError> {
        if let Err(e) = &result {
            log(e.code(), e.detail());
        }
        result
    }
}

/// 失敗の通知行（固定語彙とコードのトークンのみ）を作る。副原因があるときだけ `"primary"` を足す（SEC-4・
/// REPAIR-4・#4702）。
fn create_audit_failure_line(code: ErrorCode, detail: Option<ErrorDetail>) -> String {
    let primary = detail.map_or(String::new(), |d| {
        format!(",\"primary\":\"{}\"", d.as_str())
    });
    format!(
        "{{\"component\":\"plugin-cri\",\"event\":\"create_audit_record_failed\",\"outcome\":\"error\",\"code\":\"{}\"{primary}}}",
        code.as_str()
    )
}

/// 通知行を待たずに stderr へ出す（REPAIR-5）。
///
/// 呼び出し元の `create` は CRI では `run_bounded` の専用スレッド、shim では接続ごとのスレッドで動き、ランタイムの task では動かない。
fn log_create_audit_failure(code: ErrorCode, detail: Option<ErrorDetail>) {
    let _ = crate::telemetry::stderr_sink()
        .submit_or_write_stderr(create_audit_failure_line(code, detail));
}

/// create の destination 拒否 1 件の記録に許す合計時間（ロック取得と配送の合計。REPAIR-5・SEC-4・#2594）。
///
/// relay は peer 認証の転送スレッドと共有するため、ロック待ち 1 回分と配送 1 回分で `RECORD_WAIT_LIMIT` の 2 倍。
/// `PLUGIN_RUNTIME_TIMEOUT` に収まる。
const CREATE_AUDIT_BUDGET: Duration = RECORD_WAIT_LIMIT.saturating_mul(2);

impl AuditSink for ObservedCreateAudit {
    /// 期限なしの `record` は relay のロックを無期限に待つため、入口で絶対期限を決めて `record_until` へ渡す。
    fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
        self.record_until(record, Instant::now() + CREATE_AUDIT_BUDGET)
    }

    fn record_until(&self, record: &AuditRecord, deadline: Instant) -> Result<(), TraitError> {
        Self::observe(
            self.inner.record_until(record, deadline),
            log_create_audit_failure,
        )
    }
}

/// cri の計測結果を core の `OpRecorder` へ流す橋渡し（操作名は `CriOpKind::as_str`）。
/// 記録の失敗（名前種類の上限等）は `dropped_records` に計上され、RPC の結果は変えない。
///
/// 2 本の記録器を持つ。`shared` は `cri.<操作>` の成功 / 失敗とレイテンシを受ける。
/// `pull` は oci 専用の記録器で、`PullImage` の失敗に付いたレジストリの HTTP 状態の区分
/// （`RegistryHttpClass`）を `cri.pull_image.registry_http.<区分>` の失敗として受ける（REPAIR-4・CRI-3）。
/// CRI 記録器の `MAX_TRACKED_OPS` を区分の 8 種で圧迫しないため分ける。pull 用記録器の名前数は
/// oci 24 種 + 区分 8 種 = 32 種で上限（64）に収まる。CRI 記録器・ライフサイクル記録器の最悪数
/// （48 種・53 種）は試験 `repair4_4380_*` が固定する。
/// `cri.pull_image`（共有）の失敗 1 件と区分側の 1 件は同じ失敗を別の切り口で数えたもの（二重計上）。
/// 生の HTTP 状態・URL・資格情報は記録しない。
struct CoreCriRecorder {
    shared: Arc<OpRecorder>,
    pull: Arc<OpRecorder>,
}

impl CoreCriRecorder {
    fn new(shared: Arc<OpRecorder>, pull: Arc<OpRecorder>) -> Self {
        Self { shared, pull }
    }
}

impl CriOpRecorder for CoreCriRecorder {
    fn record_cri_op(&self, sample: &CriOpSample) {
        let outcome = match sample.outcome() {
            CriOpOutcome::Success => OpOutcome::Success,
            _ => OpOutcome::Failure,
        };
        if let Ok(name) = OpName::new(sample.kind().as_str()) {
            let _ = self.shared.record(&name, outcome, sample.latency());
        }
        if outcome == OpOutcome::Failure
            && let Some(class) = sample.registry_http()
            && let Ok(name) = OpName::new(class.op_name())
        {
            let _ = self
                .pull
                .record(&name, OpOutcome::Failure, sample.latency());
        }
    }
}

/// 記録ストアの操作の計測結果を共有 `OpRecorder` へ流す橋渡し（R9 #2938・REPAIR-4）。
///
/// 操作名は `cri.record_store.{put,remove,list}` の 3 種に固定し、結果は Success / Failure に縮約する
/// （`MAX_TRACKED_OPS` の枠を結果区分・種別で増やさないため）。未知の操作は記録しない。記録の失敗は無視する。
#[cfg(unix)]
struct CoreRecordStoreRecorder(Arc<OpRecorder>);

#[cfg(unix)]
impl RecordStoreOpRecorder for CoreRecordStoreRecorder {
    fn record_store_op(&self, sample: &RecordStoreOpSample) {
        let name = match sample.op {
            RecordStoreOp::Put => "cri.record_store.put",
            RecordStoreOp::Remove => "cri.record_store.remove",
            RecordStoreOp::List => "cri.record_store.list",
            _ => return,
        };
        let outcome = if sample.outcome == RecordStoreOutcome::Ok {
            OpOutcome::Success
        } else {
            OpOutcome::Failure
        };
        if let Ok(name) = OpName::new(name) {
            let _ = self.0.record(&name, outcome, sample.latency);
        }
    }
}

/// ライフサイクル記録器へ通す net の操作種別（`NetOpKind::as_str` と同じ名前）。
///
/// `LinuxNetsetup` が route・nft のソケットから出す 8 種だけを明示して通し、それ以外は記録しない。
/// `NetOpKind` は 32 種あり、全種を通すと配線が増えたとき（DNS ヘルパー・pasta・ネットワークストア等）に
/// ライフサイクル記録器の名前数が `MAX_TRACKED_OPS` を超えうるため。種別の配線を足すときは本写像と
/// 名前数の試験（`repair4_4380_*`）を一緒に直す（REPAIR-4・NET-1・#4380）。
#[cfg(target_os = "linux")]
fn net_op_name(kind: fandhe_container_net::instrument::NetOpKind) -> Option<&'static str> {
    use fandhe_container_net::instrument::NetOpKind as K;
    match kind {
        K::NetlinkOpen
        | K::NetlinkSend
        | K::NetlinkRecv
        | K::NetlinkRequest
        | K::LinkCreate
        | K::LinkSet
        | K::LinkDelete
        | K::NftBatch => Some(kind.as_str()),
        _ => None,
    }
}

/// net の計測結果を core の `OpRecorder` へ流す橋渡し（操作名は [`net_op_name`] の 8 種。REPAIR-4）。
#[cfg(target_os = "linux")]
struct CoreNetRecorder(Arc<OpRecorder>);

#[cfg(target_os = "linux")]
impl fandhe_container_net::instrument::NetOpRecorder for CoreNetRecorder {
    fn record_net_op(&self, sample: &fandhe_container_net::instrument::NetOpSample) {
        use fandhe_container_net::instrument::NetOpOutcome;
        let Some(raw) = net_op_name(sample.kind()) else {
            return;
        };
        let Ok(name) = OpName::new(raw) else {
            return;
        };
        let outcome = match sample.outcome() {
            NetOpOutcome::Success => OpOutcome::Success,
            _ => OpOutcome::Failure,
        };
        let _ = self.0.record(&name, outcome, sample.latency());
    }
}

/// oci の計測結果を oci 専用の `OpRecorder` へ流す橋渡し（操作名は `OciOpKind::as_str` と同じ固定 24 種。REPAIR-4・OCI-1・#2900）。
///
/// 呼び出し元は `CriPluginBackends` の pull（`OciImagePuller`・`OciRegistryClient`）・展開（`ImageRootfsSource`）・
/// 起動時の回収（`recover_stale_image_pulls_in`）。`OciOpKind` は `#[non_exhaustive]` のため未知の種別は記録しない
/// （名前の種類数を有界に保つ。追加時はここと試験を足す）。エラー code は名前に混ぜず落とす（種類数が掛け算で増えるため。
/// 分類は oci のエラー応答と構造化ログに残る）。記録の失敗は無視し、操作の結果は変えない。
#[cfg(unix)]
struct CoreOciRecorder(Arc<OpRecorder>);

#[cfg(unix)]
impl fmt::Debug for CoreOciRecorder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreOciRecorder").finish_non_exhaustive()
    }
}

/// `OciOpKind` から操作名への写像（24 種。未知の種別は `None`）。
#[cfg(unix)]
fn oci_op_name(kind: OciOpKind) -> Option<&'static str> {
    Some(match kind {
        OciOpKind::AuthenticateAnonymous => "oci.auth.anonymous",
        OciOpKind::AuthenticateBasic => "oci.auth.basic",
        OciOpKind::AuthenticateBearer => "oci.auth.bearer",
        OciOpKind::Authenticate => "oci.auth",
        OciOpKind::FetchManifest => "oci.manifest.fetch",
        OciOpKind::FetchBlob => "oci.blob.fetch",
        OciOpKind::VerifyBlobDigest => "oci.blob.verify",
        OciOpKind::DecompressLayer => "oci.layer.decompress",
        OciOpKind::ExtractLayer => "oci.layer.extract",
        OciOpKind::ListImages => "oci.image.list",
        OciOpKind::DiskUsage => "oci.image.df",
        OciOpKind::RemoveImage => "oci.image.rm",
        OciOpKind::AcquireImageStoreLock => "oci.store.lock",
        OciOpKind::BeginPull => "oci.pull.begin",
        OciOpKind::LeaseBlob => "oci.pull.lease",
        OciOpKind::ReleaseBlobLease => "oci.pull.release",
        OciOpKind::PublishPull => "oci.pull.publish",
        OciOpKind::AbortPull => "oci.pull.abort",
        OciOpKind::PruneImages => "oci.image.prune",
        OciOpKind::TagImage => "oci.image.tag",
        OciOpKind::RecoverPendingDeletion => "oci.image.gc_recover",
        OciOpKind::RecoverStalePulls => "oci.pull.gc_recover",
        OciOpKind::ReclaimRootfs => "oci.rootfs.reclaim",
        OciOpKind::ReconcileImageRecords => "oci.image.records_reconcile",
        _ => return None,
    })
}

#[cfg(unix)]
impl OciOpRecorder for CoreOciRecorder {
    fn record_oci_op(&self, sample: &OciOpSample) {
        let Some(raw) = oci_op_name(sample.kind()) else {
            return;
        };
        let Ok(name) = OpName::new(raw) else {
            return;
        };
        let outcome = match sample.outcome() {
            OciOpOutcome::Success => OpOutcome::Success,
            _ => OpOutcome::Failure,
        };
        let _ = self.0.record(&name, outcome, sample.latency());
    }
}

impl fmt::Debug for CoreLifecycleRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreLifecycleRuntime")
            .finish_non_exhaustive()
    }
}

impl CoreLifecycleRuntime {
    /// 状態ストアを受けて作る。
    pub fn new(store: Arc<dyn StateStore>) -> Self {
        Self::with_recorder(store, Arc::new(OpRecorder::new()))
    }

    /// 状態ストアと共有の記録器を受けて作る（`create`・`delete` の観測値を呼び出し元と共有する。REPAIR-4）。
    pub fn with_recorder(store: Arc<dyn StateStore>, recorder: Arc<OpRecorder>) -> Self {
        Self {
            store,
            recorder,
            cgroups: Arc::new(production_cgroup_remover()),
            create_audit: None,
            container_log_lock_wait: CONTAINER_LOG_LOCK_WAIT,
            delete_deadline: PLUGIN_FORCE_DELETE_DEADLINE,
            core_delete_deadline: None,
            cleanup_warn: Arc::new(|line| {
                let _ = crate::telemetry::stderr_sink().submit(line);
            }),
            image_store_root: None,
            #[cfg(target_os = "linux")]
            supervised: SupervisedLifecycle::production(),
        }
    }

    /// `delete` の後始末で残した資源の構造化ログの出力先を差し替える（試験用。本番の既定は stderr の `LineSink`。#2633）。
    #[must_use]
    pub fn with_cleanup_warning_sink(mut self, sink: Arc<dyn Fn(String) + Send + Sync>) -> Self {
        self.cleanup_warn = sink;
        self
    }

    /// cgroup remover を差し替える（結合試験と別実装。本番の既定は supervisor crate の遅延検出つき remover）。
    #[must_use]
    pub fn with_cgroup_remover(mut self, cgroups: Arc<dyn ContainerCgroupRemover>) -> Self {
        self.cgroups = cgroups;
        self
    }

    /// ログ 2 件の削除で共有するロック解放の待ちの上限を変える（試験用。`CONTAINER_LOG_LOCK_WAIT` を超える値は切り詰める。
    /// `PLUGIN_RUNTIME_TIMEOUT` に収まる予算の不変条件を壊さないため。#2634・REPAIR-5）。
    #[must_use]
    pub fn with_container_log_lock_wait(mut self, wait: Duration) -> Self {
        self.container_log_lock_wait = wait.min(CONTAINER_LOG_LOCK_WAIT);
        self
    }

    /// `delete` 全体の期限を変える（試験用。`PLUGIN_FORCE_DELETE_DEADLINE` を超える値は切り詰める。
    /// `PLUGIN_RUNTIME_TIMEOUT` に収まる予算の不変条件を壊さないため。#3027・REPAIR-5）。
    #[must_use]
    pub fn with_delete_deadline(mut self, deadline: Duration) -> Self {
        self.delete_deadline = deadline.min(PLUGIN_FORCE_DELETE_DEADLINE);
        self
    }

    /// core の delete（状態記録の削除・cgroup・rootfs の木）へ絶対期限を渡す（`DeleteOptions::with_deadline`）。
    ///
    /// 期限までに始められなければ記録を残して `Timeout`、rootfs の削除が期限で止まれば delete は成功のまま応答の
    /// `image_rootfs` が `Kept { Timeout }` になり、警告として出る（REPAIR-4・REPAIR-5）。既定は期限なし。
    #[must_use]
    pub fn with_core_delete_deadline(mut self, deadline: Instant) -> Self {
        self.core_delete_deadline = Some(deadline);
        self
    }

    /// `create` の `mounts[].destination` 拒否（SEC-4・OCI-4・#2594）の記録先を設定する。
    ///
    /// プロセスが複数スレッドのため `FileAuditSink` は直接渡せない。単一スレッドの間に作った `ControlAuditRelay` を渡す
    /// （呼び出し元は `main.rs`。[`CriPluginBackends::production_with_audit_sink`] 経由）。記録の待ちは有界で、relay を
    /// peer 認証の転送スレッドと共有するため最悪で `RECORD_WAIT_LIMIT` の約 2 倍待つが `PLUGIN_RUNTIME_TIMEOUT` に収まる。
    #[must_use]
    pub fn with_create_audit_sink(mut self, sink: Arc<dyn AuditSink>) -> Self {
        self.create_audit = Some(Arc::new(ObservedCreateAudit { inner: sink }));
        self
    }

    /// OCI-7 のイメージ参照の登録・解除に使う在庫 root を設定する（#2791・CRI-2）。
    ///
    /// 設定すると、`CreateRequest` の annotations に `CRI_IMAGE_ID_ANNOTATION` があるイメージつきの `create` が
    /// コンテナ参照を登録・確定し、`delete` が create 時に状態記録へ残した root の参照を外す。`RemoveImage` が見る在庫
    /// （`PersistentImageStore`）と同じ root を渡すこと（本番は `<state_root>/.cri/images`）。unix のみ有効で、
    /// 非 unix では設定しても参照を扱わない create / delete のまま（REPAIR-3）。
    #[must_use]
    pub fn with_image_store_root(mut self, root: PathBuf) -> Self {
        self.image_store_root = Some(root);
        self
    }

    /// supervisor の起動・signaler の組を差し替える（結合試験と別実装。Linux のみ）。
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_supervision(mut self, supervised: SupervisedLifecycle) -> Self {
        self.supervised = supervised;
        self
    }

    /// 起動した supervisor の子プロセスの追跡数（回収の観測用。Linux のみ）。
    #[cfg(target_os = "linux")]
    pub fn tracked_supervisors(&self) -> usize {
        self.supervised.tracked_children()
    }

    /// 記録器。`snapshot` 等で `create`・`delete` の件数とレイテンシを取り出せる。
    pub fn recorder(&self) -> &Arc<OpRecorder> {
        &self.recorder
    }

    /// core の `delete` が成功した後に、supervisor の構造化ログを期限つきで消す（REPAIR-4・REPAIR-5）。
    ///
    /// CLI の `delete` と同じ契約。`FailedPrecondition`（同じ ID の supervisor が drain 中にログの flock を保持）のあいだ
    /// 最大 `lock_wait` まで試し直し、1 回の試行の期限は [`SUPERVISOR_LOG_REMOVE_TIMEOUT`]（5 秒）。guard（状態ストアが
    /// `NotFound`）はロック保持中に試行ごと評価し、待つ間に同じ ID で作り直されたインスタンスのログは消さない。
    /// 失敗・期限切れでも `delete` の結果は変えない（状態の削除は完了済み）が、握りつぶさず `Kept { code }` と記録器の
    /// `supervisor_log_remove` の失敗として観測できるようにする。
    ///
    /// `remaining` は `delete` 全体の期限までの残り。`lock_wait` と 1 回の試行の期限をこの残りで頭打ちにし
    /// （最悪の所要は `lock_wait` + 試行の期限）、残りが 0 なら試さず `Timeout` として残す（REPAIR-5）。
    /// 試さなかったときは [`LogStage::Skipped`] を返し、`delete` が警告行に `existence: unverified` を足す。
    fn remove_supervisor_log(
        &self,
        id: &ContainerId,
        lock_wait: Duration,
        remaining: Duration,
    ) -> LogStage {
        let Some(root) = self.store.host_state_root() else {
            return LogStage::Attempted(CleanupOutcome::NotApplicable);
        };
        let started = Instant::now();
        let store = Arc::clone(&self.store);
        let guard_id = id.clone();
        let mut skipped = false;
        let removed = match stage_budget(remaining, lock_wait, SUPERVISOR_LOG_REMOVE_TIMEOUT) {
            Some((lock_wait, attempt)) => remove_guarded_bounded_waiting(
                root,
                id,
                lock_wait,
                attempt,
                Arc::new(move || Self::id_is_absent(&store, &guard_id)),
            ),
            None => {
                skipped = true;
                Err(delete_deadline_exhausted())
            }
        };
        if let Ok(name) = OpName::new("supervisor_log_remove") {
            let result = match &removed {
                Ok(_) => OpOutcome::Success,
                Err(_) => OpOutcome::Failure,
            };
            let _ = self.recorder.record(&name, result, started.elapsed());
        }
        if skipped {
            LogStage::Skipped
        } else {
            LogStage::Attempted(cleanup_outcome_of(&removed))
        }
    }

    /// コンテナログ（現在ログ・全世代・ロック）を消す。core の `delete` が成功した後にだけ呼ぶ（失敗した delete で
    /// 稼働中のコンテナのログを消さないため。SUP-7・CRI-2・CLI-1）。
    ///
    /// CLI の `delete` と同じ契約に、sink の閉鎖待ちを足したもの。`FailedPrecondition` のあいだ最大
    /// `container_log_lock_wait`（既定 10 秒）まで 50ms 間隔で試し直し、1 回の試行の期限は 5 秒（同時実行枠は
    /// supervisor ログの削除と共有し、試行の間だけ占める）。running への force 削除では `Stopped` の記録後に supervisor が
    /// drain してから sink を閉じるため、この待ちで窓を覆う。stderr へは何も書かない。ロック取得後に状態ストアで ID が
    /// `NotFound` のままであることを確かめ、
    /// 読み取りに失敗したら fail-closed で削除を見送る（同じ ID で再作成されたインスタンスのログを消さない）。
    /// 状態ルートが無い（ホスト上のパスを持たない）ストアでは何もせず `Ok`。
    ///
    /// # Errors
    /// supervisor の `TraitError` をそのまま返す。`FailedPrecondition`（待ちの期限まで同じ ID の sink が閉じなかった）・
    /// `Timeout`（期限切れ）・`ResourceExhausted`（枠の満杯。何も実行していない）・`InvalidArgument`（名前空間の不正）・`Internal`
    /// （ディレクトリ検査の失敗）。
    pub fn remove_container_log(&self, id: &ContainerId) -> Result<RemovedLogs, TraitError> {
        self.remove_container_log_within(
            id,
            self.container_log_lock_wait,
            CONTAINER_LOG_REMOVE_TIMEOUT,
        )
    }

    /// [`Self::remove_container_log`] の待ちの上限を呼び出し側が渡す版。`delete` が supervisor ログと待ちを共有するため、
    /// 残りの予算（`container_log_lock_wait` 以下）と、`delete` 全体の期限で頭打ちにした 1 回の試行の期限を受け取る
    /// （REPAIR-5）。
    fn remove_container_log_within(
        &self,
        id: &ContainerId,
        lock_wait: Duration,
        attempt_timeout: Duration,
    ) -> Result<RemovedLogs, TraitError> {
        let Some(root) = self.store.host_state_root() else {
            return Ok(RemovedLogs::default());
        };
        let store = Arc::clone(&self.store);
        let guard_id = id.clone();
        remove_container_logs_guarded_bounded_waiting(
            root,
            id,
            lock_wait,
            attempt_timeout,
            Arc::new(move || {
                matches!(
                    store.get(&GetStateRequest::new(guard_id.clone())),
                    Err(e) if e.code() == ErrorCode::NotFound
                )
            }),
        )
    }

    /// [`Self::remove_container_log`] の結果を記録器の `container_log_remove` に計上する（戻り値には影響させない）。
    ///
    /// `remaining` は `delete` 全体の期限までの残り。0 なら試さず `Timeout` として残す（REPAIR-5）。
    /// 試さなかったときは [`LogStage::Skipped`]（警告行に `existence: unverified`）。
    fn record_container_log_removal(
        &self,
        id: &ContainerId,
        lock_wait: Duration,
        remaining: Duration,
    ) -> LogStage {
        if self.store.host_state_root().is_none() {
            return LogStage::Attempted(CleanupOutcome::NotApplicable);
        }
        let started = Instant::now();
        let mut skipped = false;
        let removed = match stage_budget(remaining, lock_wait, CONTAINER_LOG_REMOVE_TIMEOUT) {
            Some((lock_wait, attempt)) => self.remove_container_log_within(id, lock_wait, attempt),
            None => {
                skipped = true;
                Err(delete_deadline_exhausted())
            }
        };
        let elapsed = started.elapsed();
        let result = match &removed {
            Ok(_) => OpOutcome::Success,
            Err(_) => OpOutcome::Failure,
        };
        if let Ok(name) = OpName::new("container_log_remove") {
            let _ = self.recorder.record(&name, result, elapsed);
        }
        // エラーコード別の内訳（固定語彙 5 種。失敗したときだけ名前を作る。REPAIR-4・#2634）。
        if let Err(e) = &removed
            && let Ok(name) = OpName::new(container_log_remove_failure_op(e.code()))
        {
            let _ = self.recorder.record(&name, OpOutcome::Failure, elapsed);
        }
        if skipped {
            LogStage::Skipped
        } else {
            LogStage::Attempted(cleanup_outcome_of(&removed))
        }
    }
}

impl CoreLifecycleRuntime {
    /// 状態ストアに `id` の記録が無い（`NotFound`）ときだけ `true`。読み取りに失敗したら `false`（fail-closed）。
    ///
    /// ログ・起動オプション文書の回収の guard（ロック保持中に評価される）。記録のある ID の資源は消さない。
    fn id_is_absent(store: &Arc<dyn StateStore>, id: &ContainerId) -> bool {
        matches!(
            store.get(&GetStateRequest::new(id.clone())),
            Err(e) if e.code() == ErrorCode::NotFound
        )
    }

    /// core の `create` の前に、同じ ID の前のインスタンスが残したコンテナログを回収し、起動オプション文書の残骸を掃除する
    /// （CLI の `create` と同じ契約。CRI-2・SUP-7・SUP-12・REPAIR-4・REPAIR-5）。
    ///
    /// CRI は ID を使い回さないため通常は何も無いが、`CreateContainer` が失敗した後の再試行や、手動で ID を指定した再作成で
    /// 残りが新しい sink に混ざるのを防ぐ。待たずに 1 回だけ試し（コンテナログ 5 秒・supervisor ログ 5 秒・文書 10
    /// 秒が上限）、生きている sink・状態が既にある
    /// ID には触れない。ログ回収（どちらの種類でも）が期限切れなら、作業スレッドが残り得るため core を呼ばずに `Timeout` で失敗させる
    /// （後続の監査記録は単一スレッド前提の fork を要する。SEC-4）。それ以外の失敗は best effort で create を続ける。
    /// 状態ルートを持たないストアでは何もしない。
    ///
    /// # Errors
    /// ログ回収が期限切れのとき `Timeout`。
    fn reclaim_before_create(&self, id: &ContainerId) -> Result<(), TraitError> {
        use fandhe_container_supervisor::container_options::store as options_store;
        let Some(root) = self.store.host_state_root() else {
            return Ok(());
        };
        let started = Instant::now();
        let store = Arc::clone(&self.store);
        let guard_id = id.clone();
        let reclaim =
            reclaim_stale_container_logs(root, id, move || Self::id_is_absent(&store, &guard_id));
        let result = reclaim_timeout_result(reclaim);
        let outcome = match reclaim {
            StaleLogReclaim::Removed(_) => Some(OpOutcome::Success),
            StaleLogReclaim::Nothing => None,
            StaleLogReclaim::Failed(_) | StaleLogReclaim::TimedOut => Some(OpOutcome::Failure),
        };
        if let Some(outcome) = outcome
            && let Ok(name) = OpName::new("container_log_reclaim")
        {
            let _ = self.recorder.record(&name, outcome, started.elapsed());
        }
        result?;
        // supervisor ログ（`@supervisor-logs`）の残り。コンテナログと同じ規則で、待たずに 1 回だけ試す（#4342・SUP-7）。
        let started = Instant::now();
        let store = Arc::clone(&self.store);
        let guard_id = id.clone();
        let removed = remove_guarded_bounded(root, id, SUPERVISOR_LOG_REMOVE_TIMEOUT, move || {
            Self::id_is_absent(&store, &guard_id)
        });
        let sup_reclaim = supervisor_log_reclaim_of(&removed);
        let sup_outcome = match sup_reclaim {
            StaleLogReclaim::Removed(_) => Some(OpOutcome::Success),
            StaleLogReclaim::Nothing => None,
            StaleLogReclaim::Failed(_) | StaleLogReclaim::TimedOut => Some(OpOutcome::Failure),
        };
        if let Some(outcome) = sup_outcome
            && let Ok(name) = OpName::new("supervisor_log_reclaim")
        {
            let _ = self.recorder.record(&name, outcome, started.elapsed());
        }
        supervisor_reclaim_timeout_result(sup_reclaim)?;
        // 起動オプション文書の残骸（best effort。失敗しても create は続ける。文書は世代の照合で採用されない）。
        let _ = self.remove_stale_options(id, options_store::OPTIONS_REMOVE_TIMEOUT);
        Ok(())
    }

    /// 状態の記録が無い ID の起動オプション文書を、ID 単位のロックの下で期限つきに消す（SUP-12・REPAIR-5）。
    ///
    /// 同じ ID の記録がある（作り直された新しいインスタンスかもしれない）ときは消さない。文書が無ければロックも作らない。
    /// 失敗は記録器の `container_options_remove` の Failure として計上する。Linux 以外は文書を書く経路が無く
    /// （`Unimplemented`）、対象外として `Ok` を返し何も計上しない。戻り値は呼び出し元が警告行を出すかの判断に使う。
    ///
    /// `remaining` は呼び出し元の残りの予算（`create` は `OPTIONS_REMOVE_TIMEOUT`、`delete` は全体の期限までの残り）。
    /// 全体の期限と `OPTIONS_REMOVE_TIMEOUT` の小さい方を期限にし、ロックの待ちはそれ以下にする。0 なら試さず `Timeout`。
    fn remove_stale_options(
        &self,
        id: &ContainerId,
        remaining: Duration,
    ) -> Result<(), OptionsCleanupFailure> {
        use fandhe_container_supervisor::container_options::store as options_store;
        self.remove_stale_options_with(id, remaining, options_store::OPTIONS_LOCK_WAIT)
    }

    /// [`Self::remove_stale_options`] のロックの待ちの上限を呼び出し側が渡す版。shim の delete の `AlreadyReclaimed` の回収は
    /// flock を待たず 1 回だけ試すため `Duration::ZERO` を渡す（#4279・REPAIR-5）。
    fn remove_stale_options_with(
        &self,
        id: &ContainerId,
        remaining: Duration,
        lock_wait_cap: Duration,
    ) -> Result<(), OptionsCleanupFailure> {
        use fandhe_container_supervisor::container_options::store as options_store;
        let Some(root) = self.store.host_state_root() else {
            return Ok(());
        };
        let started = Instant::now();
        let store = Arc::clone(&self.store);
        let guard_id = id.clone();
        let timeout = remaining.min(options_store::OPTIONS_REMOVE_TIMEOUT);
        let skipped = timeout.is_zero();
        let removed = if skipped {
            Err(delete_deadline_exhausted())
        } else {
            options_store::remove_stale_bounded(
                root,
                id,
                move || Self::id_is_absent(&store, &guard_id),
                lock_wait_cap.min(timeout),
                timeout,
            )
        };
        match removed {
            Ok(()) => Ok(()),
            Err(e) if e.code() == ErrorCode::Unimplemented => Ok(()),
            Err(e) => {
                if let Ok(name) = OpName::new("container_options_remove") {
                    let _ = self
                        .recorder
                        .record(&name, OpOutcome::Failure, started.elapsed());
                }
                Err(if skipped {
                    OptionsCleanupFailure::Skipped
                } else {
                    OptionsCleanupFailure::Failed {
                        code: e.code(),
                        message: options_store::stale_removal_warning_message(&e),
                    }
                })
            }
        }
    }

    /// shim の delete が `AlreadyReclaimed`（状態記録が既に無い）と照合した ID の残骸 3 種（supervisor ログ・コンテナログ・
    /// 起動オプション文書）を 1 回ずつ回収する（CRI-5・REPAIR-4・REPAIR-5・OCI-7・SEC-1・SUP-7・SUP-12。
    /// `docs/design/shim-v2-production-binary.md` D7 の案 B）。
    ///
    /// 呼び出し元は `shim::reclaim::GuardedCore::reclaim_leftovers`。状態記録・cgroup・プロセスには触れず、パスは
    /// 状態ストアの `host_state_root()`（外部入力から受けない）と検証済みの `ContainerId` だけから組む。各段の guard
    /// （[`Self::id_is_absent`]）はロック保持中に試行ごと評価され、記録のある ID・生きている sink には触れない。
    /// 段は `delete` と同じ順に直列で回し、flock は待たず（`lock_wait = 0`）1 回だけ試す。各段の予算は
    /// `deadline` までの残りから `reserve`（後続の警告の書き出しと socket 掃除の分）を引いた値で、`min_attempt` に
    /// 満たない段は試さず `existence: unverified` の警告行を出す。失敗した段は `delete` と同じ警告行（パス・errno なし）で
    /// `cleanup_warn` へ流し、戻り値でも段ごとに返す。状態ルートを持たないストアでは何もしない。
    #[cfg(target_os = "linux")]
    pub(crate) fn reclaim_unrecorded_leftovers(
        &self,
        id: &ContainerId,
        deadline: Instant,
        reserve: Duration,
        min_attempt: Duration,
    ) -> LeftoverReclaim {
        let budget = || {
            deadline
                .saturating_duration_since(Instant::now())
                .saturating_sub(reserve)
        };
        let mut out = LeftoverReclaim::default();
        if self.store.host_state_root().is_none() {
            return out;
        }
        for target in [CleanupTarget::SupervisorLog, CleanupTarget::ContainerLog] {
            let b = budget();
            let stage = if b < min_attempt {
                LogStage::Skipped
            } else if target == CleanupTarget::SupervisorLog {
                self.remove_supervisor_log(id, Duration::ZERO, b)
            } else {
                self.record_container_log_removal(id, Duration::ZERO, b)
            };
            match &stage {
                LogStage::Skipped => {
                    (self.cleanup_warn)(skipped_log_cleanup_warning_line(id, target));
                }
                LogStage::Attempted(CleanupOutcome::Kept { code }) => {
                    (self.cleanup_warn)(cleanup_warning_line(id, target, *code));
                }
                LogStage::Attempted(_) => {}
            }
            let slot = LeftoverStage::of_log(&stage);
            if target == CleanupTarget::SupervisorLog {
                out.supervisor_log = slot;
            } else {
                out.container_log = slot;
            }
        }
        let b = budget();
        let failure = if b < min_attempt {
            Err(OptionsCleanupFailure::Skipped)
        } else {
            self.remove_stale_options_with(id, b, Duration::ZERO)
        };
        out.options = match failure {
            Ok(()) => LeftoverStage::Done,
            Err(f) => {
                (self.cleanup_warn)(options_cleanup_warning_line(id, f));
                match f {
                    OptionsCleanupFailure::Skipped => LeftoverStage::Skipped,
                    OptionsCleanupFailure::Failed { code, .. } => LeftoverStage::Kept(code),
                }
            }
        };
        out
    }
}

/// [`CoreLifecycleRuntime::reclaim_unrecorded_leftovers`] の 1 段の結果（CRI-5・REPAIR-4・#4279）。
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum LeftoverStage {
    /// 対象が無い、または消した（ファイルが無かった成功を含む）。既定値。
    #[default]
    Done,
    /// guard が拒否した（同じ ID が再作成済み）。消さずに残した。失敗ではない。
    Superseded,
    /// 消せずに残した（理由の分類）。
    Kept(ErrorCode),
    /// 残り時間が下限に満たず試さなかった（存在は未確認）。
    Skipped,
}

#[cfg(target_os = "linux")]
impl LeftoverStage {
    fn of_log(stage: &LogStage) -> Self {
        match stage {
            LogStage::Skipped => Self::Skipped,
            LogStage::Attempted(CleanupOutcome::Superseded) => Self::Superseded,
            LogStage::Attempted(CleanupOutcome::Kept { code }) => Self::Kept(*code),
            LogStage::Attempted(_) => Self::Done,
        }
    }
}

/// 残骸 3 種の回収結果（段ごと。真偽値に潰さない。#4279）。
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct LeftoverReclaim {
    /// supervisor ログ（`@supervisor-logs/<id>.log*`）。
    pub(crate) supervisor_log: LeftoverStage,
    /// コンテナログ（`@container-logs/<id>.log*`）。
    pub(crate) container_log: LeftoverStage,
    /// 起動オプション文書（`@container-options/<id>`）。
    pub(crate) options: LeftoverStage,
}

/// `delete` の後始末の 1 段に使える (ロックの待ち, 1 回の試行の期限) を、全体の期限までの `remaining` で頭打ちにして決める
/// （最悪の所要は両者の和なので、和が `remaining` を超えないようにする。残りが 0 なら `None` で、その段は試さない。#3027・REPAIR-5）。
fn stage_budget(
    remaining: Duration,
    lock_wait_cap: Duration,
    attempt_cap: Duration,
) -> Option<(Duration, Duration)> {
    if remaining.is_zero() {
        return None;
    }
    // 残りが小さいときは半分ずつ。試行の期限は上限であって通常は短時間で終わるため、残りを全部渡すとロックの待ちが消える。
    let attempt = attempt_cap.min(remaining / 2);
    let lock_wait = lock_wait_cap.min(remaining.saturating_sub(attempt));
    Some((lock_wait, attempt))
}

/// `delete` 全体の期限を使い切って後始末の段を試さなかったときのエラー（`Timeout`。固定文言。#3027・REPAIR-5）。
fn delete_deadline_exhausted() -> TraitError {
    TraitError::new(
        ErrorCode::Timeout,
        "delete deadline exhausted before cleanup stage",
    )
}

/// create 前のログ回収の結果を、core を呼ぶかの判断へ写す（期限切れだけが失敗。#2760・SEC-4・REPAIR-5）。
fn reclaim_timeout_result(reclaim: StaleLogReclaim) -> Result<(), TraitError> {
    match reclaim {
        StaleLogReclaim::TimedOut => Err(TraitError::new(
            ErrorCode::Timeout,
            "stale container log reclaim did not finish within the deadline",
        )),
        _ => Ok(()),
    }
}

/// supervisor ログの回収結果を `StaleLogReclaim` へ写す（`reclaim_stale_container_logs` と同じ分類。#4342・SUP-7）。
fn supervisor_log_reclaim_of(result: &Result<RemovedLogs, TraitError>) -> StaleLogReclaim {
    match result {
        Ok(r) if r.log_files() > 0 => StaleLogReclaim::Removed(r.log_files()),
        Ok(_) => StaleLogReclaim::Nothing,
        Err(e) if e.code() == ErrorCode::Timeout => StaleLogReclaim::TimedOut,
        Err(e) => StaleLogReclaim::Failed(e.code()),
    }
}

/// create 前の supervisor ログ回収の結果を、core を呼ぶかの判断へ写す（期限切れだけが失敗。固定文言。#4342・SEC-4・REPAIR-5）。
fn supervisor_reclaim_timeout_result(reclaim: StaleLogReclaim) -> Result<(), TraitError> {
    match reclaim {
        StaleLogReclaim::TimedOut => Err(TraitError::new(
            ErrorCode::Timeout,
            "stale supervisor log reclaim did not finish within the deadline",
        )),
        _ => Ok(()),
    }
}

/// コンテナログ削除の失敗をコード別に計上する操作名（固定語彙 5 種。ID・パス・errno は入れない。ERR-1・REPAIR-4・#2634）。
///
/// 記録器の名前の種類には上限（`MAX_TRACKED_OPS`）があるため、語彙を絞り、失敗したときだけ作る。
fn container_log_remove_failure_op(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::FailedPrecondition => "container_log_remove.failed_precondition",
        ErrorCode::Timeout => "container_log_remove.timeout",
        ErrorCode::InvalidArgument => "container_log_remove.invalid_argument",
        ErrorCode::Internal => "container_log_remove.internal",
        _ => "container_log_remove.other",
    }
}

/// イメージ参照の操作が排他の取得を待つ上限（create 側の個別上限。実際の値は [`image_ref_create_lock_timeout`] が残り時間から決める）。
///
/// create の予算（REPAIR-5・#2791）: 事前回収 20 秒・状態作成 5 秒・監査記録 `CREATE_AUDIT_BUDGET`（22.9 秒）の計 47.9 秒に、
/// イメージ参照の排他待ち 5 回（create ゲート・manifest 解決・register・bind または release・bind 後の `StateStore::get`）が
/// 各 2 秒で 10 秒加わり、計 57.9 秒で `PLUGIN_RUNTIME_TIMEOUT`（60.9 秒）に収まる。
#[cfg(unix)]
const IMAGE_REF_CREATE_LOCK_TIMEOUT: Duration = Duration::from_secs(2);

/// create 内のイメージ参照の排他待ちの最大回数（上記の 5 回）。
#[cfg(unix)]
const IMAGE_REF_CREATE_LOCK_STAGES: u32 = 5;

/// 既存経路（状態作成）の最悪の待ち。
#[cfg(unix)]
const CREATE_STATE_BUDGET: Duration = Duration::from_secs(5);

/// create の入口で決めた絶対期限 `deadline` までの残りから、イメージ参照の排他待ちの 1 回分の上限を決める。
///
/// 後続の状態作成と監査記録の最悪分を先に差し引き、残りを段数で割って `IMAGE_REF_CREATE_LOCK_TIMEOUT` で頭打ちにする。
/// 残りが無ければ `None`（呼び出し側は何も作らず `Timeout` で失敗する）。
#[cfg(unix)]
fn image_ref_create_lock_timeout(deadline: Instant, now: Instant) -> Option<Duration> {
    let remaining = deadline.saturating_duration_since(now);
    let reserved = CREATE_STATE_BUDGET + CREATE_AUDIT_BUDGET;
    let per_stage = remaining.checked_sub(reserved)? / IMAGE_REF_CREATE_LOCK_STAGES;
    if per_stage.is_zero() {
        return None;
    }
    Some(per_stage.min(IMAGE_REF_CREATE_LOCK_TIMEOUT))
}

/// delete 側の上限。delete は `PLUGIN_FORCE_DELETE_DEADLINE`（47 秒）の中で stop の予算とログの後始末（最悪 20 秒）を
/// 残す必要があるため短くする。解除は lookup と release の 2 回で、最悪 2 秒 × 2 = 4 秒（REPAIR-5）。
#[cfg(unix)]
const IMAGE_REF_DELETE_LOCK_TIMEOUT: Duration = Duration::from_secs(2);

/// 記録した在庫 root が設定済みの root と食い違うときの固定文言（状態を消さずに失敗する）。
#[cfg(unix)]
const MSG_IMAGE_ROOT_MISMATCH: &str = "recorded image store root does not match the configured one";
/// 記録はあるが在庫 root が設定されていないときの固定文言。
#[cfg(unix)]
const MSG_IMAGE_ROOT_UNCONFIGURED: &str = "image store root is not configured for this container";

#[cfg(unix)]
impl CoreLifecycleRuntime {
    /// イメージつき create（OCI-7・CRI-2）。
    ///
    /// 手順: image ID の検証 → 在庫を開く → 状態ルートの scope → create ゲートの共有 → manifest の解決 →
    /// image root を状態記録の annotations へ追加 → `create_with_image[_audited]`。呼び出し全体をゲートの共有で包む
    /// （`ImageStore::quiesce_container_creates` が進行中の create を待てるようにする規約。ロック順序は ゲート > `@lock` > StateStore）。
    /// rootfs は `BundleProvider` が展開済みの前提で、展開器は付けない（core は検証だけを行う）。
    /// manifest が在庫に無ければ `NotFound` で、状態も参照も作らない（fail-closed）。
    fn create_with_image_refs(
        &self,
        req: &CreateRequest,
        root: &std::path::Path,
        image_id: &str,
        deadline: Instant,
    ) -> Result<StateRecord, TraitError> {
        use crate::image_refs::{
            StoreImageRefs, attach_image_root, oci_failure, open_image_store, parse_image_id,
            resolve_manifest, state_scope,
        };
        use fandhe_container_core::oci_runtime::ContainerImage;
        let image_id = parse_image_id(image_id)?;
        let lock_timeout = image_ref_create_lock_timeout(deadline, Instant::now())
            .ok_or_else(|| TraitError::new(ErrorCode::Timeout, "create deadline exhausted"))?;
        let images = open_image_store(root, lock_timeout)?;
        let scope = state_scope(&*self.store)?;
        let _pass = images
            .enter_container_create()
            .map_err(|e| oci_failure(&e))?;
        let manifest = resolve_manifest(&images, &image_id)?;
        let req = attach_image_root(req, &images)?;
        let refs = StoreImageRefs::new(&images, &scope);
        let image = ContainerImage::new(&refs, &manifest);
        match &self.create_audit {
            Some(sink) => oci_runtime::create_with_image_audited(
                &*self.store,
                &self.recorder,
                image,
                &req,
                sink.as_ref(),
            ),
            None => oci_runtime::create_with_image(&*self.store, &self.recorder, image, &req),
        }
        .map_err(TraitError::from)
    }

    /// core の delete に、記録した在庫 root があればイメージ参照の解除を後置する（OCI-7・#2791）。
    ///
    /// create が状態記録へ残した image root を読み、設定済みの root を開いて一致を確かめる（値は信頼しない）。
    /// 記録が無ければ通常の delete（`image_ref` は `NotApplicable`）。開けない・食い違う・root 未設定のときは
    /// 状態を消さずに失敗する（fail-closed。CLI の `delete_with_recorded_image_root` と同じ方針）。
    /// 解除の失敗は `DeleteResponse::image_ref` の `Kept { code }` になり、delete の成否は変えない。
    fn delete_releasing_refs(
        &self,
        req: &DeleteRequest,
        options: &oci_runtime::DeleteOptions,
    ) -> Result<DeleteResponse, TraitError> {
        use crate::image_refs::{
            IMAGE_ROOT_ANNOTATION, StoreImageRefs, open_image_store, state_scope,
        };
        let recorded = match self.store.get(&GetStateRequest::new(req.id().clone())) {
            Ok(r) => r
                .annotations()
                .get(IMAGE_ROOT_ANNOTATION)
                .map(str::to_owned),
            Err(e) if e.code() == ErrorCode::NotFound => None,
            Err(e) => return Err(e),
        };
        let Some(recorded) = recorded else {
            return oci_runtime::delete_with_options(
                &*self.store,
                &self.recorder,
                &*self.cgroups,
                req,
                options,
            )
            .map_err(TraitError::from);
        };
        let configured = self.image_store_root.as_deref().ok_or_else(|| {
            TraitError::new(ErrorCode::FailedPrecondition, MSG_IMAGE_ROOT_UNCONFIGURED)
        })?;
        let images = open_image_store(configured, IMAGE_REF_DELETE_LOCK_TIMEOUT)?;
        if images.root() != std::path::Path::new(&recorded) {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                MSG_IMAGE_ROOT_MISMATCH,
            ));
        }
        let scope = state_scope(&*self.store)?;
        let refs = StoreImageRefs::new(&images, &scope);
        oci_runtime::delete_releasing_image_ref_with_options(
            &*self.store,
            &self.recorder,
            &*self.cgroups,
            &refs,
            req,
            options,
        )
        .map_err(TraitError::from)
    }
}

#[cfg(not(unix))]
impl CoreLifecycleRuntime {
    /// 非 unix は在庫 root を使わず、参照を扱わない delete のまま（REPAIR-3）。
    fn delete_releasing_refs(
        &self,
        req: &DeleteRequest,
        options: &oci_runtime::DeleteOptions,
    ) -> Result<DeleteResponse, TraitError> {
        oci_runtime::delete_with_options(&*self.store, &self.recorder, &*self.cgroups, req, options)
            .map_err(TraitError::from)
    }
}

impl CoreLifecycleRuntime {
    /// force 削除の前に、生きている（Running・pid あり、または pid あり Created）コンテナを停止して終了を確認する。
    ///
    /// 猶予 0 で SIGTERM の直後に SIGKILL へ進み、最長 `STOP_KILL_WAIT` で有界、かつ全体を `FORCE_DELETE_STOP_BUDGET` で
    /// 頭打ちにする（REPAIR-5・#3143）。記録が無い・停止済み・
    /// pid の無い状態は何もせず、core の delete の判定に任せる。
    #[cfg(target_os = "linux")]
    fn stop_live_before_force_delete(&self, id: &ContainerId) -> Result<(), TraitError> {
        use fandhe_container_core::traits::ContainerState;
        let status = match self.store.get(&GetStateRequest::new(id.clone())) {
            Ok(r) => r.status().clone(),
            Err(e) if e.code() == ErrorCode::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let live = matches!(
            status.state(),
            ContainerState::Running | ContainerState::Created
        ) && status.pid().is_some();
        if live {
            let stop = StopRequest::new(id.clone(), Duration::ZERO)?;
            // 予算つき: 状態ロックの待ちを含めて stop の最悪を頭打ちにし、delete 全体を期限に収める（#3143・REPAIR-5）。
            self.supervised.stop_within(
                &*self.store,
                &self.recorder,
                &stop,
                Some(FORCE_DELETE_STOP_BUDGET),
            )?;
        }
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
fn launch_unavailable() -> TraitError {
    TraitError::new(ErrorCode::Unimplemented, MSG_LAUNCH_UNAVAILABLE)
}

impl CoreLifecycleRuntime {
    /// core の create（イメージ参照つきなら在庫の登録も）。`deadline` は create 全体の絶対期限（REPAIR-5）。
    fn create_core(
        &self,
        req: &CreateRequest,
        #[cfg(unix)] deadline: Instant,
    ) -> Result<ContainerStatus, TraitError> {
        #[cfg(unix)]
        if let (Some(root), Some(image_id)) = (
            self.image_store_root.as_deref(),
            req.annotations().get(CRI_IMAGE_ID_ANNOTATION),
        ) {
            return self
                .create_with_image_refs(req, root, image_id, deadline)
                .map(|r| status_with_instance(&r));
        }
        let created = match &self.create_audit {
            Some(sink) => {
                oci_runtime::create_audited(&*self.store, &self.recorder, req, sink.as_ref())
            }
            None => oci_runtime::create(&*self.store, &self.recorder, req),
        };
        created
            .map(|r| status_with_instance(&r))
            .map_err(TraitError::from)
    }
}

impl ContainerRuntime for CoreLifecycleRuntime {
    fn create(&self, req: &CreateRequest) -> Result<ContainerStatus, TraitError> {
        // create 全体の絶対期限（`PLUGIN_RUNTIME_TIMEOUT` 未満。REPAIR-5）。イメージ参照の排他待ちはここからの残りで割り当てる。
        #[cfg(unix)]
        let deadline = Instant::now() + PLUGIN_RUNTIME_TIMEOUT;
        self.reclaim_before_create(req.id())?;
        // CRI の cdi_devices を文書へ書き、core の create が終わるまでロックを持つ。失敗したら書いた文書を消す（GPU-2・SUP-12）。
        #[cfg(target_os = "linux")]
        {
            let store = Arc::clone(&self.store);
            let id = req.id().clone();
            let root = self.store.host_state_root();
            let id_absent = move || Self::id_is_absent(&store, &id);
            if let Some((bound, prepared)) =
                crate::cdi_options::prepare(root, &self.recorder, req, id_absent, deadline)?
            {
                let created = self.create_core(&bound, deadline);
                if created.is_err() {
                    // 巻き戻しの失敗は元のエラーを優先する。残った文書は記録が無いので次の create / delete が掃除する。
                    let _ = crate::cdi_options::rollback(prepared, deadline);
                }
                return created;
            }
        }
        #[cfg(not(target_os = "linux"))]
        if req.annotations().get(CRI_CDI_DEVICES_ANNOTATION).is_some() {
            return Err(TraitError::new(
                ErrorCode::Unimplemented,
                "cdi devices are not supported on this platform",
            ));
        }
        self.create_core(
            req,
            #[cfg(unix)]
            deadline,
        )
    }

    #[cfg(target_os = "linux")]
    fn start(&self, req: &StartRequest) -> Result<ContainerStatus, TraitError> {
        self.supervised.start_with_pid_target(
            &*self.store,
            req.id(),
            req.log_path(),
            req.stdin(),
            req.pod_shm(),
            req.pid_target(),
        )
    }

    #[cfg(not(target_os = "linux"))]
    fn start(&self, _req: &StartRequest) -> Result<ContainerStatus, TraitError> {
        Err(launch_unavailable())
    }

    #[cfg(target_os = "linux")]
    fn kill(&self, req: &KillRequest) -> Result<ContainerStatus, TraitError> {
        self.supervised.kill(&*self.store, &self.recorder, req)
    }

    #[cfg(not(target_os = "linux"))]
    fn kill(&self, _req: &KillRequest) -> Result<ContainerStatus, TraitError> {
        Err(launch_unavailable())
    }

    #[cfg(target_os = "linux")]
    fn stop(&self, req: &StopRequest) -> Result<ContainerStatus, TraitError> {
        self.supervised.stop(&*self.store, &self.recorder, req)
    }

    #[cfg(not(target_os = "linux"))]
    fn stop(&self, _req: &StopRequest) -> Result<ContainerStatus, TraitError> {
        Err(launch_unavailable())
    }

    /// supervisor の終了通知で起きる待ち（Linux。CRI-1・SUP-1・REPAIR-5・#3683）。状態の取得は自身の `state` を使う。
    #[cfg(target_os = "linux")]
    fn wait_exit(&self, req: &WaitExitRequest<'_>) -> Result<ContainerStatus, TraitError> {
        let state_req = StateRequest::new(req.id().clone());
        self.supervised
            .wait_exit(&*self.store, req, &|| self.state(&state_req))
    }

    fn delete(&self, req: &DeleteRequest) -> Result<DeleteResponse, TraitError> {
        // 全体の期限（#3027）。stop・core の delete は打ち切れないが、後始末の各段はここまでの残りで頭打ちにする。
        let deadline = Instant::now() + self.delete_deadline;
        let remaining = || deadline.saturating_duration_since(Instant::now());
        #[cfg(target_os = "linux")]
        {
            self.supervised.reap();
            // force は停止してから削除する（ContainerRuntime::delete の契約。CORE-2・CRI-2）。core の delete は
            // 生きたコンテナの force を拒否するため、ここで停止と終了確認を済ませる。
            if req.force() {
                self.stop_live_before_force_delete(req.id())?;
            }
        }
        let mut options = oci_runtime::DeleteOptions::default();
        if let Some(d) = self.core_delete_deadline {
            options = options.with_deadline(d);
        }
        let response = self.delete_releasing_refs(req, &options)?;
        // 2 つのログで待ちを共有する（最悪 10 + 5 + 5 = 20 秒。独立に待つと 30 秒で `PLUGIN_RUNTIME_TIMEOUT` の余裕が尽きる。#2964）。
        // 順序の根拠: コンテナログの sink は drain の終わりに閉じ、supervisor ログの flock はプロセス終了で外れる。
        // supervisor ログが解放されればコンテナログはほぼ即座に消せるため、先に supervisor ログを待つ。
        let wait = self.container_log_lock_wait;
        let wait_deadline = Instant::now() + wait;
        let supervisor_log = self.remove_supervisor_log(req.id(), wait, remaining());
        let container_log = self.record_container_log_removal(
            req.id(),
            wait_deadline.saturating_duration_since(Instant::now()),
            remaining(),
        );
        // 起動オプション文書の残骸（記録の無くなった ID の分。失敗は応答に載せず、計上と構造化ログで知らせる。#2760）。
        if let Err(failure) = self.remove_stale_options(req.id(), remaining()) {
            (self.cleanup_warn)(options_cleanup_warning_line(req.id(), failure));
        }
        let response = response
            .with_supervisor_log(supervisor_log.outcome())
            .with_container_log(container_log.outcome());
        // 残した資源は `Err` にせず、応答と構造化ログで知らせる（再試行は core の `NOT_FOUND` で止まるため。#2633）。
        for (target, code) in response.kept() {
            // 期限切れで試さなかったログの段だけ `existence: unverified` を足す。
            let skipped = match target {
                CleanupTarget::SupervisorLog => supervisor_log.is_skipped(),
                CleanupTarget::ContainerLog => container_log.is_skipped(),
                _ => false,
            };
            let line = if skipped {
                skipped_log_cleanup_warning_line(req.id(), target)
            } else {
                cleanup_warning_line(req.id(), target, code)
            };
            (self.cleanup_warn)(line);
        }
        Ok(response)
    }

    fn state(&self, req: &StateRequest) -> Result<ContainerStatus, TraitError> {
        self.store
            .get(&GetStateRequest::new(req.id().clone()))
            .map(|r| status_with_instance(&r))
    }
}

/// 記録の status にインスタンス識別子を付けて返す（CRI-5・SEC-1・CORE-1・#4220）。
///
/// 識別子は状態ストアが create で割り当てて記録の別欄に持つ（`ContainerRuntime::state` の境界でだけ
/// `ContainerStatus` に載せる）。記録に無い旧い状態は付けない（`None`）。cri の shim v2 が exec 登録簿の
/// 照合に使う。
fn status_with_instance(record: &StateRecord) -> ContainerStatus {
    let status = record.status().clone();
    match record.instance() {
        Some(i) => status.with_instance(i),
        None => status,
    }
}

/// 全メソッドが `Unimplemented` を返す `NetworkPlugin`（CRI-7。TASK-139 の netsetup への対応付けは #460）。
#[derive(Debug, Clone, Copy, Default)]
pub struct UnimplementedNetwork;

fn network_unavailable() -> TraitError {
    TraitError::new(ErrorCode::Unimplemented, MSG_NETWORK_UNAVAILABLE)
}

impl NetworkPlugin for UnimplementedNetwork {
    fn create_network(&self, _req: &CreateNetworkRequest) -> Result<NetworkStatus, TraitError> {
        Err(network_unavailable())
    }

    fn create_netns(&self, _req: &CreateNetnsRequest) -> Result<NetnsStatus, TraitError> {
        Err(network_unavailable())
    }

    fn attach(&self, _req: &AttachRequest) -> Result<AttachResponse, TraitError> {
        Err(network_unavailable())
    }

    fn publish_port(&self, _req: &PublishPortRequest) -> Result<PortMapping, TraitError> {
        Err(network_unavailable())
    }

    fn detach(&self, _req: &DetachRequest) -> Result<DetachResponse, TraitError> {
        Err(network_unavailable())
    }

    fn delete_network(
        &self,
        _req: &DeleteNetworkRequest,
    ) -> Result<DeleteNetworkResponse, TraitError> {
        Err(network_unavailable())
    }
}

/// bundle の置き場（状態ルート直下。先頭が `.` のため `ContainerId` の状態ディレクトリと衝突しない）。
#[cfg(unix)]
const BUNDLES_DIR: &str = ".cri/bundles";

/// 状態ルート `state_root` 配下に bundle の置き場とイメージキャッシュを用意し、本番の [`BundleProvider`] を作る
/// （CRI-2・OCI-4・SEC-1）。
///
/// 置き場は `<state_root>/.cri/{bundles,images}` の固定位置で、各ディレクトリは 0700 で作る。既存のものは symlink でなく、
/// 状態ルートと同じ所有者で、group / other の権限が無いことを確かめ、反すれば消さずに拒否する（fail-closed）。
/// 失敗の文言は固定で、パスや OS の文字列を含めない。
///
/// 展開設定（所有者・特殊ビット）は既定（`Keep` + `Strip`）を明示して渡す。本番の `production_bundle_provider` は
/// 権限モデルの解決結果を [`bundle_provider_with_options`] で渡す（`fandhe_container_cri::image_pull` の
/// 「未実装範囲」を参照）。
#[cfg(unix)]
pub fn bundle_provider_in(
    state_root: &std::path::Path,
) -> Result<Arc<fandhe_container_cri::bundle::SpecBundleProvider>, CriError> {
    bundle_provider_with(state_root, None, None)
}

/// [`bundle_provider_in`] に、タグ・digest 参照を image ID へ解決する在庫 `store` を足した形（CRI-2・CRI-3）。
///
/// `store` は `ImageService` と同じものを渡す。`None` なら image ID（`sha256:<hex>`）だけを受ける。展開設定は
/// `production_pull_config`（`ImageService` の pull と同じ値）から `ImageExtractConfig::from_pull_config` で作る。
/// `recorder` が `Some` なら展開の計装（`oci.layer.extract` 等）をそこへ渡す（REPAIR-4）。
#[cfg(unix)]
pub fn bundle_provider_with(
    state_root: &std::path::Path,
    store: Option<Arc<dyn ImageStore>>,
    recorder: Option<Arc<dyn OciOpRecorder>>,
) -> Result<Arc<fandhe_container_cri::bundle::SpecBundleProvider>, CriError> {
    bundle_provider_with_options(
        state_root,
        store,
        recorder,
        &fandhe_container_oci::layer::extract::ExtractOptions::new(),
    )
}

/// pull 側にも、範囲写像で展開した `unpack/` の削除器（再 exec helper の削除モード）を差す（SEC-5・OCI-7）。
/// create 側（[`bundle_provider_with_options`]）と同じプロセス共有の削除器を使い、同時実行の上限を 1 つにする。
#[cfg(unix)]
fn attach_userns_helpers<C: fandhe_container_cri::image_pull::RegistryPullClient>(
    puller: fandhe_container_cri::image_pull::OciImagePuller<C>,
) -> fandhe_container_cri::image_pull::OciImagePuller<C> {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        puller
            .with_tree_remover(crate::userns_helper::UsernsTreeRemover::shared())
            .with_layer_extractor(crate::userns_helper::UsernsLayerExtractor::shared())
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        puller
    }
}

/// [`bundle_provider_with`] に展開設定 `options`（pull と同じ値）を足した形（SEC-5・OCI-1）。
#[cfg(unix)]
pub fn bundle_provider_with_options(
    state_root: &std::path::Path,
    store: Option<Arc<dyn ImageStore>>,
    recorder: Option<Arc<dyn OciOpRecorder>>,
    options: &fandhe_container_oci::layer::extract::ExtractOptions,
) -> Result<Arc<fandhe_container_cri::bundle::SpecBundleProvider>, CriError> {
    use fandhe_container_cri::bundle::{ImageRootfsSource, SpecBundleProvider};

    let fail = || CriError::failed_precondition("failed to prepare the bundle store");
    let bundles = prepare_private_dir(state_root, BUNDLES_DIR).map_err(|_| fail())?;
    prepare_private_dir(state_root, CRI_IMAGE_STORE_SUBDIR).map_err(|_| fail())?;
    // SpecBundleProvider は root の正規化済みパスを要求する（途中の symlink を拒否する）。
    let bundles = std::fs::canonicalize(bundles).map_err(|_| fail())?;
    let mut source = ImageRootfsSource::new(production_extract_config(state_root, options)?);
    if let Some(store) = store {
        source = source.with_image_store(store);
    }
    if let Some(recorder) = recorder {
        source = source.with_recorder(recorder);
    }
    // 範囲写像で展開した subuid 所有の木の削除は再 exec helper の削除モードへ回す（SEC-5・OCI-7）。
    // 使うかどうかは展開設定（`ChownInUserNamespace` か）で決まり、範囲写像の行（`RootlessSubordinateIds`）で通る。
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        source = source
            .with_tree_remover(crate::userns_helper::UsernsTreeRemover::shared())
            .with_layer_extractor(crate::userns_helper::UsernsLayerExtractor::shared());
    }
    Ok(Arc::new(SpecBundleProvider::new(
        bundles,
        Arc::new(source),
    )?))
}

/// `state_root` 配下の相対パス `rel`（`.` 始まりの固定の置き場）を 0700 で用意して返す（CRI-2・OCI-4・SEC-1）。
///
/// 各要素は新規なら 0700 で作り、既存のものは symlink でなく、状態ルートと同じ所有者で、group / other の権限が
/// 無いことを確かめる。反すれば消さずに `Err(())`（呼び出し側が固定文言の `CriError` にする）。
/// `bundle_provider_with` と `production_image_store_in` が同じ基準で共有する。
#[cfg(unix)]
fn prepare_private_dir(state_root: &std::path::Path, rel: &str) -> Result<PathBuf, ()> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

    let owner = std::fs::symlink_metadata(state_root).map_err(|_| ())?.uid();
    let mut cur = state_root.to_path_buf();
    for part in rel.split('/') {
        cur.push(part);
        match std::fs::DirBuilder::new().mode(0o700).create(&cur) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(()),
        }
        let m = std::fs::symlink_metadata(&cur).map_err(|_| ())?;
        if !m.file_type().is_dir() || m.uid() != owner || m.permissions().mode() & 0o077 != 0 {
            return Err(());
        }
    }
    Ok(cur)
}

/// 状態ルート配下の `.cri/images`（pull と同じ root）を 0700 で用意し、永続の在庫 `PersistentImageStore` を開く
/// （CRI-1・CRI-2・OCI-7。#4176）。`production()` の組み立てで 1 回だけ呼ぶ。
///
/// root が不信・排他が取れない場合は `Err`（起動を止める）。記録ファイルだけが壊れているときは `Ok` で、
/// 在庫の操作が `Internal` を返す（詳細は `crate::image_inventory`）。`state` を渡すと `RemoveImage` の拒否時に
/// 残った参照を照合する（`PersistentImageStore::with_ref_reconcile`）。`reclaim` を渡すと記録を外した後に参照の無い
/// 展開済み rootfs を回収する（`PersistentImageStore::with_rootfs_reclaim`。#5395）。開いた後に、oci の在庫から
/// manifest が消えた記録を落とす（`PersistentImageStore::reconcile_with_inventory`。#4264）。
#[cfg(unix)]
pub fn production_image_store_in(
    state_root: &std::path::Path,
    recorder: Option<Arc<dyn OciOpRecorder>>,
    state: Option<Arc<dyn StateStore>>,
    reclaim: Option<
        Arc<std::sync::Mutex<Option<fandhe_container_oci::layer::extract::ExtractOptions>>>,
    >,
) -> Result<Arc<crate::image_inventory::PersistentImageStore>, CriError> {
    let root = prepare_private_dir(state_root, CRI_IMAGE_STORE_SUBDIR)
        .map_err(|_| CriError::failed_precondition("failed to prepare the image store"))?;
    let store = match recorder {
        Some(recorder) => {
            crate::image_inventory::PersistentImageStore::open_with_recorder(&root, recorder)
        }
        None => crate::image_inventory::PersistentImageStore::open(&root),
    }?;
    let store = match state {
        Some(state) => store.with_ref_reconcile(state),
        None => store,
    }
    .with_published_check();
    let store = match reclaim {
        Some(options) => store.with_rootfs_reclaim(options),
        None => store,
    };
    // 突き合わせに失敗しても記録は残るだけなので、起動は止めない（次の書き込みか起動でやり直す）。
    if store.reconcile_with_inventory().is_err() {
        let _ = crate::telemetry::stderr_sink().submit(
            r#"{"level":"warn","event":"image_records_reconcile","error":"FAILED"}"#.to_owned(),
        );
    }
    Ok(Arc::new(store))
}

/// bundle を供給できない `BundleProvider`（REPAIR-3）。`prepare` は `UNIMPLEMENTED`、`release` は
/// 解放する資源が無いので `Ok`。`config`（envs に秘密値を含みうる）は文言へ含めない。
#[derive(Debug, Clone, Copy, Default)]
pub struct UnimplementedBundleProvider;

impl BundleProvider for UnimplementedBundleProvider {
    fn prepare(&self, _req: &BundleRequest<'_>) -> Result<PreparedBundle, CriError> {
        Err(CriError::unimplemented(MSG_BUNDLE_UNAVAILABLE))
    }

    fn release(&self, _container_id: &str) -> Result<(), CriError> {
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    //! 単体テスト（エラー変換のコード保持・cgroup 配置を持つ記録の delete の fail-closed・記録器の共有。
    //! CRI-2・REPAIR-4・REPAIR-5）。

    use std::sync::Mutex;

    use fandhe_container_core::oci_runtime::{CgroupRemoval, LifecycleOp, OciRuntimeError};
    use fandhe_container_core::traits::{
        CgroupPlacement, CgroupScope, CreateStateRequest, DeleteStateRequest, DeleteStateResponse,
        ListStateRequest, StateList, StateRecord, StateRevision, UpdateStateRequest,
    };
    use fandhe_container_cri::instrument::{CriOpKind, CriOpTimer};

    use super::*;

    /// CRI-2・REPAIR-5・#5363: `ExecSync` の最長の経路（起動前の状態読み取り → 起動 → コマンド → 流し切り）が
    /// gRPC の要求の期限より短い。どの定数を変えても照合が追従し、逆転すれば落ちる。
    #[test]
    fn cri2_repair5_5363_exec_sync_worst_case_fits_request_timeout() {
        use fandhe_container_cri::runtime_service::CONTAINER_EXIT_OBSERVE_TIMEOUT;
        use fandhe_container_cri::streaming::exec_sync::{
            EXEC_SYNC_DRAIN_TIMEOUT, EXEC_SYNC_LAUNCH_TIMEOUT, MAX_EXEC_SYNC_TIMEOUT,
        };
        let worst = CONTAINER_EXIT_OBSERVE_TIMEOUT
            + EXEC_SYNC_LAUNCH_TIMEOUT
            + MAX_EXEC_SYNC_TIMEOUT
            + EXEC_SYNC_DRAIN_TIMEOUT;
        assert_eq!(worst, Duration::from_secs(576));
        assert!(
            PLUGIN_REQUEST_TIMEOUT > worst,
            "request timeout {PLUGIN_REQUEST_TIMEOUT:?} must exceed exec sync worst case {worst:?}"
        );
    }

    /// CRI-1・CRI-2・OCI-7・#4176・#5424: `.cri/images` を 0700 で作って永続の在庫を開き、開き直しで記録が見える。
    /// oci の在庫に manifest の無い記録は `NotPublished` で書かない。既存の `.cri/images` が group 書き込み可なら
    /// （`bundle_provider_with` と同じ基準で）拒否する。
    #[cfg(unix)]
    #[test]
    fn cri1_production_image_store_in_creates_private_dir_and_persists() {
        use std::os::unix::fs::PermissionsExt as _;

        use fandhe_container_cri::image_service::ImageStoreError;
        use fandhe_container_oci::image_management::{
            ImageStore as OciStore, ImageTagSource, ManifestComposition, TagKey,
        };
        use fandhe_container_oci::reference::{Digest, RegistryHost, Repository, Tag};

        const ID: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const MANIFEST: &str =
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let record = || {
            fandhe_container_cri::image_service::ImageRecord::new(
                ID,
                vec!["docker.io/library/a:1".to_owned()],
                vec![],
                7,
            )
            .expect("record")
        };

        let state = crate::test_root::test_root("fcpc-imgstore", "t");
        let store = production_image_store_in(&state, None, None, None).expect("open");
        let images = state.join(".cri").join("images");
        let mode = std::fs::symlink_metadata(&images)
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        assert_eq!(store.upsert(record()), Err(ImageStoreError::NotPublished));
        assert!(store.list().expect("list").is_empty());
        let oci = OciStore::open(&images).expect("open oci");
        let manifest = Digest::parse(MANIFEST).expect("manifest");
        let config = ManifestComposition::new(Digest::parse(ID).expect("id"), vec![]).expect("c");
        let key = TagKey::new(
            RegistryHost::parse("registry.example").expect("host"),
            Repository::parse("lib/a").expect("repo"),
            Tag::parse("1").expect("tag"),
        );
        let mut guard = oci.lock().expect("lock");
        guard
            .register_manifest(manifest.clone(), config)
            .expect("register manifest");
        guard
            .tag_image(&ImageTagSource::Manifest(manifest), key)
            .expect("persist inventory");
        drop(guard);
        store.upsert(record()).expect("upsert");
        drop(store);
        let again = production_image_store_in(&state, None, None, None).expect("reopen");
        let listed = again.list().expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id(), ID);
        drop(again);

        std::fs::set_permissions(&images, std::fs::Permissions::from_mode(0o770)).expect("chmod");
        let err = production_image_store_in(&state, None, None, None).expect_err("must reject");
        assert_eq!(err.message(), "failed to prepare the image store");
    }

    /// REPAIR-5・#2821: 本番の rootfs 展開設定は `PLUGIN_ROOTFS_DEADLINE`（600 秒）を明示して使う。
    #[cfg(unix)]
    #[test]
    fn repair5_production_extract_config_uses_plugin_rootfs_deadline() {
        let dir = std::env::temp_dir().join(format!("fcpc-extract-cfg-{}", std::process::id()));
        let cfg = production_extract_config(
            &dir,
            &fandhe_container_oci::layer::extract::ExtractOptions::new(),
        )
        .expect("config");
        assert_eq!(cfg.deadline, PLUGIN_ROOTFS_DEADLINE);
        assert_eq!(cfg.deadline, Duration::from_secs(600));
    }

    /// SEC-5・OCI-1・#2792: pull と create の展開設定は同じ `ExtractOptions` から作られ、一致する。
    #[cfg(unix)]
    #[test]
    fn sec5_oci1_2792_pull_and_create_extract_options_match() {
        let dir = std::env::temp_dir().join(format!("fcpc-2792-match-{}", std::process::id()));
        // 補助関数へ既定値を渡さず、解決器の返した値が `extract_options()` 経由で使われることを確かめる。
        let store: Arc<dyn StateStore> = Arc::new(OneRecord::new(record(false)));
        let rt = Arc::new(CoreLifecycleRuntime::with_recorder(
            Arc::clone(&store),
            Arc::new(OpRecorder::new()),
        ));
        let backends = CriPluginBackends::new(rt, store, Arc::new(UnimplementedNetwork))
            .with_extract_identity_resolver(|| {
                Ok(crate::extract_identity::ExtractIdentity::RootlessSingleId {
                    uid: 1000,
                    gid: 1000,
                })
            });
        let opts = backends.extract_options().expect("resolved");
        assert_eq!(
            opts,
            crate::extract_identity::extract_options_for(
                &crate::extract_identity::ExtractIdentity::RootlessSingleId {
                    uid: 1000,
                    gid: 1000,
                }
            )
        );
        let pull = production_pull_config(&dir, &opts).expect("pull");
        let create = production_extract_config(&dir, &opts).expect("create");
        assert_eq!(pull.extract_options, opts);
        assert_eq!(create.extract_options, pull.extract_options);
        assert_eq!(
            fandhe_container_cri::bundle::ImageExtractConfig::from_pull_config(&pull)
                .extract_options,
            create.extract_options
        );
    }

    /// SEC-5・OCI-1・#4801: 範囲写像の行（`ChownInUserNamespace` + `PreserveIfChowned`）が pull と create の設定へ同じ値で届き、
    /// 削除器・展開器を使う条件（写像つきの所有者）を満たす。符号化・照合の本体は cri 側の試験が担う。
    #[cfg(unix)]
    #[test]
    fn sec5_oci1_4801_subordinate_row_reaches_pull_and_create() {
        use fandhe_container_oci::layer::extract::{IdMap, IdRange, OwnershipPolicy};
        let dir = std::env::temp_dir().join(format!("fcpc-4801-row-{}", std::process::id()));
        let map = IdMap::new(vec![
            IdRange {
                container_id: 0,
                host_id: 1000,
                count: 1,
            },
            IdRange {
                container_id: 1,
                host_id: 100_000,
                count: 65_536,
            },
        ])
        .expect("map");
        let store: Arc<dyn StateStore> = Arc::new(OneRecord::new(record(false)));
        let rt = Arc::new(CoreLifecycleRuntime::with_recorder(
            Arc::clone(&store),
            Arc::new(OpRecorder::new()),
        ));
        let m = map.clone();
        let backends = CriPluginBackends::new(rt, store, Arc::new(UnimplementedNetwork))
            .with_extract_identity_resolver(move || {
                Ok(
                    crate::extract_identity::ExtractIdentity::RootlessSubordinateIds {
                        uid: m.clone(),
                        gid: m.clone(),
                    },
                )
            });
        let opts = backends.extract_options().expect("resolved");
        assert!(matches!(
            &opts.ownership,
            OwnershipPolicy::ChownInUserNamespace { uid, gid } if *uid == map && *gid == map
        ));
        assert_eq!(
            opts.special_bits,
            fandhe_container_oci::layer::extract::SpecialBitsPolicy::PreserveIfChowned
        );
        let pull = production_pull_config(&dir, &opts).expect("pull");
        let create = production_extract_config(&dir, &opts).expect("create");
        assert_eq!(pull.extract_options, opts);
        assert_eq!(create.extract_options, opts);
    }

    /// SEC-5・OCI-7・#5454: 解決後に解決器を差し替えると、在庫の回収と共有する枠の中身を空にし、次の解決の値を
    /// 同じ枠に入れる（在庫が古い権限モデルの展開設定で回収し続けない）。
    #[cfg(unix)]
    #[test]
    fn sec5_oci7_5454_resolver_swap_resets_options_shared_with_reclaim() {
        use crate::extract_identity::{ExtractIdentity, extract_options_for};
        let single = || ExtractIdentity::RootlessSingleId {
            uid: 1000,
            gid: 1000,
        };
        let store: Arc<dyn StateStore> = Arc::new(OneRecord::new(record(false)));
        let rt = Arc::new(CoreLifecycleRuntime::with_recorder(
            Arc::clone(&store),
            Arc::new(OpRecorder::new()),
        ));
        let backends = CriPluginBackends::new(rt, store, Arc::new(UnimplementedNetwork))
            .with_extract_identity_resolver(move || Ok(single()));
        backends.prepare_extract_options().expect("first");
        // `production_image_store_in` へ渡すのと同じ枠。
        let shared = Arc::clone(&backends.extract_options);
        assert_eq!(
            shared.lock().expect("lock").clone(),
            Some(extract_options_for(&single()))
        );
        let backends = backends.with_extract_identity_resolver(|| Ok(ExtractIdentity::Unsupported));
        assert_eq!(shared.lock().expect("lock").clone(), None);
        backends.prepare_extract_options().expect("second");
        assert_eq!(
            shared.lock().expect("lock").clone(),
            Some(extract_options_for(&ExtractIdentity::Unsupported))
        );
    }

    /// SEC-5・OCI-1・#2792: 解決は 1 回だけで pull / create が共有し、失敗は既定値へ縮退せず毎回同じ区分で失敗する。
    #[cfg(unix)]
    #[test]
    fn sec5_oci1_2792_resolution_is_shared_and_fails_closed() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let store: Arc<dyn StateStore> = Arc::new(OneRecord::new(record(false)));
        let rt = Arc::new(CoreLifecycleRuntime::with_recorder(
            Arc::clone(&store),
            Arc::new(OpRecorder::new()),
        ));
        let calls = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        let ok = CriPluginBackends::new(
            rt.clone(),
            Arc::clone(&store),
            Arc::new(UnimplementedNetwork),
        )
        .with_extract_identity_resolver(move || {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(crate::extract_identity::ExtractIdentity::RootlessSingleId {
                uid: 1000,
                gid: 1000,
            })
        });
        let a = ok.extract_options().expect("first");
        let b = ok.extract_options().expect("second");
        assert_eq!(a, b);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let bad = CriPluginBackends::new(rt, store, Arc::new(UnimplementedNetwork))
            .with_extract_identity_resolver(|| {
                Err(CriError::failed_precondition("failed to resolve"))
            });
        let e1 = bad.extract_options().expect_err("fails");
        let e2 = bad.extract_options().expect_err("fails again");
        assert_eq!(
            e1.code(),
            fandhe_container_cri::error::CriErrorCode::FailedPrecondition
        );
        assert_eq!(e2.code(), e1.code());
        // 起動時の入口も同じ解決の結果を縮退せず返す（SEC-5・CRI-2・#4764）。
        ok.prepare_extract_options().expect("startup ok");
        assert_eq!(
            bad.prepare_extract_options()
                .expect_err("startup fails")
                .code(),
            e1.code()
        );
    }

    /// CRI-2・REPAIR-12(#3506): 前回の残骸（古い `.cri/@instance.lock`）があっても消さず、別名の空のディレクトリを
    /// 作る。残骸のロックファイルは無傷で残り、新しいディレクトリ上で `acquire_instance_lock_in` が取れる。
    #[cfg(unix)]
    #[test]
    fn cri2_repair12_3506_fresh_dir_leaves_stale_lock_residue_untouched() {
        let parent = crate::test_root::test_root("fcpc-stale-parent", "t");
        let stale = parent.join("stale");
        std::fs::create_dir_all(stale.join(".cri")).expect("stale dir");
        let stale_lock = stale.join(".cri").join("@instance.lock");
        std::fs::write(&stale_lock, b"x").expect("stale lock");
        let dir = crate::test_root::test_root_at(stale.clone());
        assert_ne!(&*dir, stale.as_path());
        assert_eq!(dir.parent(), Some(&*parent));
        assert_eq!(std::fs::read_dir(&dir).expect("read_dir").count(), 0);
        let lock = crate::instance_lock::acquire_instance_lock_in(
            &dir,
            std::time::Duration::from_millis(200),
        )
        .expect("lock on the fresh directory");
        drop(lock);
        assert_eq!(std::fs::read(&stale_lock).expect("read"), b"x");
    }

    /// CRI-2・REPAIR-12(#3506): 残骸の symlink（実在ディレクトリ・宛先なし）を辿らない。
    #[cfg(unix)]
    #[test]
    fn cri2_repair12_3506_fresh_dir_does_not_follow_symlink_residue() {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        let parent = crate::test_root::test_root("fcpc-symlink-parent", "t");
        let victim = parent.join("victim");
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&victim)
            .expect("victim");
        std::fs::write(victim.join("keep"), b"keep").expect("keep");
        let link = parent.join("link");
        std::os::unix::fs::symlink(&victim, &link).expect("symlink");
        let target = parent.join("nowhere");
        let dangling = parent.join("dangling");
        std::os::unix::fs::symlink(&target, &dangling).expect("dangling");

        let d1 = crate::test_root::test_root_at(link.clone());
        let d2 = crate::test_root::test_root_at(dangling.clone());
        assert_ne!(&*d1, link.as_path());
        assert_ne!(&*d2, dangling.as_path());
        assert_eq!(std::fs::read_dir(&d1).expect("read_dir").count(), 0);
        assert_eq!(std::fs::read_dir(&victim).expect("victim").count(), 1);
        assert_eq!(std::fs::read(victim.join("keep")).expect("keep"), b"keep");
        assert_eq!(
            std::fs::metadata(&victim)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert!(!target.exists());
    }

    /// CRI-2・CORE-1・REPAIR-12・#3035: 注入で組んだバックエンドはインスタンスロックを持たず、状態ルートも持たない
    /// （ロックファイル `.cri/@instance.lock` を作る経路が無い）。同じ状態ルートへの `production()` の排他を妨げない。
    #[cfg(unix)]
    #[test]
    fn cri2_injected_backends_hold_no_instance_lock_and_create_no_lock_file() {
        let dir = crate::test_root::test_root("fcpc-inj-nolock", "t");
        let store: Arc<dyn StateStore> = Arc::new(OneRecord::new(record(false)));
        let rt = Arc::new(CoreLifecycleRuntime::with_recorder(
            Arc::clone(&store),
            Arc::new(OpRecorder::new()),
        ));

        let injected = CriPluginBackends::new(
            rt.clone(),
            Arc::clone(&store),
            Arc::new(UnimplementedNetwork),
        );
        assert!(injected.instance_lock().is_none());
        assert!(injected.state_root.is_none());

        let with_rec = CriPluginBackends::with_recorder(
            rt,
            store,
            Arc::new(UnimplementedNetwork),
            Arc::new(OpRecorder::new()),
        );
        assert!(with_rec.instance_lock().is_none());
        assert!(with_rec.state_root.is_none());

        // 構築しても注入側は状態ルート配下に何も作らず、同じルートの排他は別の取得者が取れる。
        assert!(!dir.join(".cri").exists());
        let lock = crate::instance_lock::acquire_instance_lock_in(
            &dir,
            std::time::Duration::from_millis(200),
        )
        .expect("lock is free for another acquirer");
        drop(lock);
    }

    fn cid(s: &str) -> ContainerId {
        ContainerId::new(s).expect("valid id")
    }

    /// 1 件の記録だけを持つ `StateStore`。`delete` の呼び出し回数を数える。
    struct OneRecord {
        record: StateRecord,
        deletes: Mutex<u32>,
    }

    impl OneRecord {
        fn new(record: StateRecord) -> Self {
            Self {
                record,
                deletes: Mutex::new(0),
            }
        }
    }

    fn unused() -> TraitError {
        TraitError::new(ErrorCode::Unimplemented, "unused")
    }

    impl StateStore for OneRecord {
        fn create(&self, _r: &CreateStateRequest) -> Result<StateRecord, TraitError> {
            Err(unused())
        }
        fn get(&self, _r: &GetStateRequest) -> Result<StateRecord, TraitError> {
            Ok(self.record.clone())
        }
        fn update(&self, _r: &UpdateStateRequest) -> Result<StateRecord, TraitError> {
            Err(unused())
        }
        fn delete(&self, _r: &DeleteStateRequest) -> Result<DeleteStateResponse, TraitError> {
            *self.deletes.lock().expect("lock") += 1;
            Err(unused())
        }
        fn list(&self, _r: &ListStateRequest) -> Result<StateList, TraitError> {
            Err(unused())
        }
    }

    fn record(with_cgroup: bool) -> StateRecord {
        let r = StateRecord::new(
            ContainerStatus::created(cid("c1"), None),
            // Windows では `/bundle` が絶対パスにならないため、OS ごとの絶対パスを使う。
            PathBuf::from(if cfg!(windows) {
                r"C:\bundle"
            } else {
                "/bundle"
            }),
            StateRevision::INITIAL,
        )
        .expect("record");
        if with_cgroup {
            r.with_cgroup(CgroupPlacement::new(
                CgroupScope::new("/fc").expect("scope"),
                StateRevision::INITIAL,
            ))
        } else {
            r
        }
    }

    /// `ErrorCode` を潰さずに `TraitError` へ戻す（REPAIR-5 の `Timeout` 等）。
    #[test]
    fn trait_error_from_core_preserves_code_and_message() {
        for code in [
            ErrorCode::Timeout,
            ErrorCode::NotFound,
            ErrorCode::AlreadyExists,
        ] {
            let e = TraitError::from(OciRuntimeError::new(LifecycleOp::Delete, code, "boom"));
            assert_eq!(e.code(), code);
            assert_eq!(e.message(), "boom");
        }
    }

    const MSG_CGROUP_UNAVAILABLE: &str =
        "container cgroup removal is not available in the CRI plugin yet";

    /// 常に失敗する remover（本番の遅延検出は実環境の cgroup に依存するため、注入して fail-closed の経路を固定する）。
    struct UnavailableRemover;

    fn cgroup_unavailable() -> TraitError {
        TraitError::new(ErrorCode::Unimplemented, MSG_CGROUP_UNAVAILABLE)
    }

    impl ContainerCgroupRemover for UnavailableRemover {
        fn scope(&self) -> Result<CgroupScope, TraitError> {
            Err(cgroup_unavailable())
        }
        fn remove(
            &self,
            _id: &ContainerId,
            _instance: StateRevision,
        ) -> Result<CgroupRemoval, TraitError> {
            Err(cgroup_unavailable())
        }
        fn remove_recorded(
            &self,
            _id: &ContainerId,
            _placement: &CgroupPlacement,
            _recorder: &OpRecorder,
        ) -> Result<CgroupRemoval, TraitError> {
            Err(cgroup_unavailable())
        }
    }

    /// cgroup の配置を持つ記録の delete は、remover の失敗で fail-closed になり、状態記録を消さず失敗を記録する
    /// （CRI-2・REPAIR-4。remover は注入。本番の遅延検出の失敗は `tests/lifecycle_supervisor.rs`）。
    #[test]
    fn delete_with_cgroup_placement_fails_closed_and_keeps_record() {
        let store = Arc::new(OneRecord::new(record(true)));
        let recorder = Arc::new(OpRecorder::new());
        let rt = CoreLifecycleRuntime::with_recorder(store.clone(), Arc::clone(&recorder))
            .with_cgroup_remover(Arc::new(UnavailableRemover));
        let e = rt
            .delete(&DeleteRequest::new(cid("c1")))
            .expect_err("cgroup unavailable");
        assert_eq!(e.code(), ErrorCode::Unimplemented);
        assert_eq!(e.message(), MSG_CGROUP_UNAVAILABLE);
        assert_eq!(*store.deletes.lock().expect("lock"), 0);
        let stats = recorder
            .snapshot_op(&OpName::new("delete").expect("name"))
            .expect("delete recorded");
        assert_eq!((stats.success(), stats.failure()), (0, 1));
    }

    /// CRI-2・CORE-2: 未起動（pid なし）の Created への stop は FAILED_PRECONDITION にならず、停止済みを返す。
    #[cfg(target_os = "linux")]
    #[test]
    fn stop_on_created_without_pid_reports_stopped() {
        let store = Arc::new(OneRecord::new(record(false)));
        let rt = CoreLifecycleRuntime::new(store);
        let status = rt
            .stop(&StopRequest::new(cid("c1"), Duration::ZERO).expect("req"))
            .expect("created is already stopped");
        assert_eq!(
            status.state(),
            fandhe_container_core::traits::ContainerState::Stopped
        );
    }

    /// CRI-2・CORE-2: force 削除は、停止対象の無い pid なし Created をそのまま core の delete へ渡す。
    #[test]
    fn force_delete_on_created_without_pid_reaches_store_delete() {
        let store = Arc::new(OneRecord::new(record(false)));
        let rt = CoreLifecycleRuntime::new(store.clone());
        let e = rt
            .delete(&DeleteRequest::new(cid("c1")).with_force(true))
            .expect_err("fake store delete fails");
        assert_eq!(e.message(), "unused");
        assert_eq!(*store.deletes.lock().expect("lock"), 1);
    }

    /// cgroup の配置が無い記録の delete は remover に触れず store.delete まで進む。
    #[test]
    fn delete_without_cgroup_placement_reaches_store_delete() {
        let store = Arc::new(OneRecord::new(record(false)));
        let rt = CoreLifecycleRuntime::new(store.clone());
        let e = rt
            .delete(&DeleteRequest::new(cid("c1")))
            .expect_err("fake store delete fails");
        assert_eq!(e.message(), "unused");
        assert_eq!(*store.deletes.lock().expect("lock"), 1);
    }

    /// #2760・SEC-4: create 前のログ回収は期限切れのときだけ create を失敗（`Timeout`）させ、それ以外は続ける。
    #[test]
    fn repair5_cri2_reclaim_timeout_fails_create_only_on_timeout() {
        let e = reclaim_timeout_result(StaleLogReclaim::TimedOut).expect_err("timeout");
        assert_eq!(e.code(), ErrorCode::Timeout);
        for ok in [
            StaleLogReclaim::Removed(2),
            StaleLogReclaim::Nothing,
            StaleLogReclaim::Failed(ErrorCode::FailedPrecondition),
            // 作業スレッドの枠が満杯（何も実行していない）。create を恒久的に失敗させない（#2760）。
            StaleLogReclaim::Failed(ErrorCode::ResourceExhausted),
        ] {
            assert!(reclaim_timeout_result(ok).is_ok());
        }
    }

    /// REPAIR-4: 警告行の `reason` は、コンテナログが待ち切れなかった失敗にだけ付く。options 用の行は固定語彙。
    /// REPAIR-4・REPAIR-5・CRI-5: rootfs の木の削除が期限で止まった（`Kept { Timeout }`）ときの警告の行は固定語彙で、
    /// 既存の `LineSink` 経路（delete の終了前の書き出し待ち）へそのまま載る。
    #[test]
    fn repair4_4152_image_rootfs_timeout_warning_line() {
        let id = ContainerId::new("c1").unwrap();
        assert_eq!(
            cleanup_warning_line(&id, CleanupTarget::ImageRootfs, ErrorCode::Timeout),
            "{\"level\":\"warn\",\"event\":\"container_delete_cleanup\",\"id\":\"c1\",\"target\":\"image_rootfs\",\"code\":\"TIMEOUT\",\"message\":\"cleanup after delete left resources behind\"}"
        );
    }

    #[test]
    fn repair4_cri2_cleanup_warning_reason_only_for_sink_open() {
        let id = cid("c1");
        assert_eq!(
            cleanup_warning_line(
                &id,
                CleanupTarget::ContainerLog,
                ErrorCode::FailedPrecondition
            ),
            "{\"level\":\"warn\",\"event\":\"container_delete_cleanup\",\"id\":\"c1\",\"target\":\"container_log\",\"code\":\"FAILED_PRECONDITION\",\"reason\":\"sink_open_after_wait\",\"message\":\"cleanup after delete left resources behind\"}"
        );
        assert!(
            !cleanup_warning_line(&id, CleanupTarget::ContainerLog, ErrorCode::Timeout)
                .contains("reason")
        );
        assert_eq!(
            cleanup_warning_line(
                &id,
                CleanupTarget::SupervisorLog,
                ErrorCode::FailedPrecondition
            ),
            "{\"level\":\"warn\",\"event\":\"container_delete_cleanup\",\"id\":\"c1\",\"target\":\"supervisor_log\",\"code\":\"FAILED_PRECONDITION\",\"reason\":\"sink_open_after_wait\",\"message\":\"cleanup after delete left resources behind\"}"
        );
        assert!(
            !cleanup_warning_line(&id, CleanupTarget::SupervisorLog, ErrorCode::Timeout)
                .contains("reason")
        );
        assert_eq!(
            options_cleanup_warning_line(
                &id,
                OptionsCleanupFailure::Failed {
                    code: ErrorCode::Timeout,
                    message: "fixed"
                }
            ),
            "{\"level\":\"warn\",\"event\":\"container_delete_cleanup\",\"id\":\"c1\",\"target\":\"container_options\",\"code\":\"TIMEOUT\",\"message\":\"fixed\"}"
        );
        // 試さなかった段（期限切れ）だけ `existence` を足す。試して失敗した行はそのまま。
        assert_eq!(
            options_cleanup_warning_line(&id, OptionsCleanupFailure::Skipped),
            "{\"level\":\"warn\",\"event\":\"container_delete_cleanup\",\"id\":\"c1\",\"target\":\"container_options\",\"code\":\"TIMEOUT\",\"existence\":\"unverified\",\"message\":\"cleanup after delete left resources behind\"}"
        );
    }

    /// REPAIR-4: 試さなかったログ 2 段の警告行だけ `existence` を持ち、試して失敗した行・段の写像はそのまま。
    #[test]
    fn repair4_sup7_3260_skipped_log_warning_has_unverified_existence() {
        let id = cid("c1");
        assert_eq!(
            skipped_log_cleanup_warning_line(&id, CleanupTarget::SupervisorLog),
            "{\"level\":\"warn\",\"event\":\"container_delete_cleanup\",\"id\":\"c1\",\"target\":\"supervisor_log\",\"code\":\"TIMEOUT\",\"existence\":\"unverified\",\"message\":\"cleanup after delete left resources behind\"}"
        );
        assert_eq!(
            skipped_log_cleanup_warning_line(&id, CleanupTarget::ContainerLog),
            "{\"level\":\"warn\",\"event\":\"container_delete_cleanup\",\"id\":\"c1\",\"target\":\"container_log\",\"code\":\"TIMEOUT\",\"existence\":\"unverified\",\"message\":\"cleanup after delete left resources behind\"}"
        );
        // 試して期限切れになった行は変えない（existence も reason も無い）。
        assert_eq!(
            cleanup_warning_line(&id, CleanupTarget::SupervisorLog, ErrorCode::Timeout),
            "{\"level\":\"warn\",\"event\":\"container_delete_cleanup\",\"id\":\"c1\",\"target\":\"supervisor_log\",\"code\":\"TIMEOUT\",\"message\":\"cleanup after delete left resources behind\"}"
        );
        assert_eq!(
            cleanup_warning_line(&id, CleanupTarget::ContainerLog, ErrorCode::Timeout),
            "{\"level\":\"warn\",\"event\":\"container_delete_cleanup\",\"id\":\"c1\",\"target\":\"container_log\",\"code\":\"TIMEOUT\",\"message\":\"cleanup after delete left resources behind\"}"
        );
        assert_eq!(
            LogStage::Skipped.outcome(),
            CleanupOutcome::Kept {
                code: ErrorCode::Timeout
            }
        );
        assert!(LogStage::Skipped.is_skipped());
        for o in [
            CleanupOutcome::Removed,
            CleanupOutcome::Superseded,
            CleanupOutcome::Kept {
                code: ErrorCode::FailedPrecondition,
            },
        ] {
            let stage = LogStage::Attempted(o);
            assert_eq!(stage.outcome(), o);
            assert!(!stage.is_skipped());
        }
    }

    /// ERR-1: ログ削除の `Err` は code をそのまま `Kept` に載せ、枠の満杯は `RESOURCE_EXHAUSTED` で警告行に出る。
    #[test]
    fn err1_2894_supervisor_log_busy_is_not_timeout() {
        assert_eq!(
            cleanup_outcome_of(&Err(TraitError::new(ErrorCode::ResourceExhausted, "busy"))),
            CleanupOutcome::Kept {
                code: ErrorCode::ResourceExhausted
            }
        );
        assert_eq!(
            cleanup_outcome_of(&Err(TraitError::new(ErrorCode::Timeout, "t"))),
            CleanupOutcome::Kept {
                code: ErrorCode::Timeout
            }
        );
        assert_eq!(
            cleanup_outcome_of(&Ok(RemovedLogs::default())),
            CleanupOutcome::Removed
        );
        let id = cid("c1");
        assert_eq!(
            cleanup_warning_line(
                &id,
                CleanupTarget::SupervisorLog,
                ErrorCode::ResourceExhausted
            ),
            "{\"level\":\"warn\",\"event\":\"container_delete_cleanup\",\"id\":\"c1\",\"target\":\"supervisor_log\",\"code\":\"RESOURCE_EXHAUSTED\",\"message\":\"cleanup after delete left resources behind\"}"
        );
        assert_eq!(
            options_cleanup_warning_line(
                &id,
                OptionsCleanupFailure::Failed {
                    code: ErrorCode::ResourceExhausted,
                    message: "fixed"
                }
            ),
            "{\"level\":\"warn\",\"event\":\"container_delete_cleanup\",\"id\":\"c1\",\"target\":\"container_options\",\"code\":\"RESOURCE_EXHAUSTED\",\"message\":\"fixed\"}"
        );
    }

    /// #4342: supervisor ログの要約の行は `event` だけが違い、欄の並びは同じ。
    #[test]
    fn sup7_4342_supervisor_sweep_summary_line_differs_only_in_event() {
        let r = fandhe_container_supervisor::logs::SweepReport {
            workers_busy: true,
            ..Default::default()
        };
        assert_eq!(
            supervisor_log_sweep_summary_line(&r),
            "{\"level\":\"info\",\"event\":\"supervisor_log_sweep\",\"scanned\":0,\"reclaimed_ids\":0,\"removed_files\":0,\"skipped_live\":0,\"skipped_present\":0,\"skipped_undecodable\":0,\"failed\":0,\"timed_out\":false,\"workers_busy\":true}"
        );
        assert_eq!(
            supervisor_log_sweep_summary_line(&r)
                .replace("supervisor_log_sweep", "container_log_sweep"),
            sweep_summary_line(&r)
        );
    }

    /// #4342: supervisor ログ回収の結果の写像（失敗・期限切れ・0 件）と、期限切れだけが失敗になること。
    #[test]
    fn sup7_4342_supervisor_log_reclaim_mapping() {
        let err = |c| Err(TraitError::new(c, "x"));
        assert_eq!(
            supervisor_log_reclaim_of(&err(ErrorCode::Timeout)),
            StaleLogReclaim::TimedOut
        );
        assert_eq!(
            supervisor_log_reclaim_of(&err(ErrorCode::FailedPrecondition)),
            StaleLogReclaim::Failed(ErrorCode::FailedPrecondition)
        );
        assert_eq!(
            supervisor_log_reclaim_of(&err(ErrorCode::ResourceExhausted)),
            StaleLogReclaim::Failed(ErrorCode::ResourceExhausted)
        );
        let e = supervisor_reclaim_timeout_result(StaleLogReclaim::TimedOut).expect_err("timeout");
        assert_eq!(e.code(), ErrorCode::Timeout);
        assert_eq!(
            e.message(),
            "stale supervisor log reclaim did not finish within the deadline"
        );
        for ok in [
            StaleLogReclaim::Removed(2),
            StaleLogReclaim::Nothing,
            StaleLogReclaim::Failed(ErrorCode::FailedPrecondition),
        ] {
            assert!(supervisor_reclaim_timeout_result(ok).is_ok());
        }
    }

    /// #2894: 走査の要約行は `workers_busy` を `timed_out` と別に出す。
    #[test]
    fn err1_2894_sweep_summary_line_has_workers_busy() {
        let r = fandhe_container_supervisor::logs::SweepReport {
            workers_busy: true,
            ..Default::default()
        };
        assert_eq!(
            sweep_summary_line(&r),
            "{\"level\":\"info\",\"event\":\"container_log_sweep\",\"scanned\":0,\"reclaimed_ids\":0,\"removed_files\":0,\"skipped_live\":0,\"skipped_present\":0,\"skipped_undecodable\":0,\"failed\":0,\"timed_out\":false,\"workers_busy\":true}"
        );
    }

    /// 注入した記録器が CRI 計測の橋渡しにも使われ、`op_recorder` から件数を読める（REPAIR-4）。
    #[test]
    fn cri_recorder_bridge_writes_to_shared_recorder() {
        let store: Arc<dyn StateStore> = Arc::new(OneRecord::new(record(false)));
        let recorder = Arc::new(OpRecorder::new());
        let rt = Arc::new(CoreLifecycleRuntime::with_recorder(
            Arc::clone(&store),
            Arc::clone(&recorder),
        ));
        let backends = CriPluginBackends::with_recorder(
            rt,
            store,
            Arc::new(UnimplementedNetwork),
            Arc::clone(&recorder),
        );
        assert!(Arc::ptr_eq(backends.op_recorder(), &recorder));
        let bridge = CoreCriRecorder::new(
            Arc::clone(backends.op_recorder()),
            Arc::clone(backends.oci_op_recorder()),
        );
        // 成功は `Ok(())`（Status 型は推論される）、未確定のまま Drop した場合は Internal の失敗。
        CriOpTimer::start(&bridge, CriOpKind::CreateContainer).finish_with(&Ok(()));
        drop(CriOpTimer::start(&bridge, CriOpKind::CreateContainer));
        let stats = recorder
            .snapshot_op(&OpName::new("cri.create_container").expect("name"))
            .expect("recorded");
        assert_eq!((stats.success(), stats.failure()), (1, 1));
    }

    /// REPAIR-4・CRI-3（#2966）: `PullImage` の失敗の HTTP 状態の区分は pull 用の記録器だけに入り、共有記録器へは入らない。
    #[test]
    fn repair4_2966_pull_http_class_goes_to_pull_recorder() {
        use fandhe_container_cri::instrument::RegistryHttpClass;
        const {
            assert!(
                22 + RegistryHttpClass::ALL.len()
                    <= fandhe_container_core::observability::MAX_TRACKED_OPS
            )
        };
        let shared = Arc::new(OpRecorder::new());
        let pull = Arc::new(OpRecorder::new());
        let bridge = CoreCriRecorder::new(Arc::clone(&shared), Arc::clone(&pull));
        let ms = Duration::from_millis;
        bridge.record_cri_op(
            &CriOpSample::new(CriOpKind::PullImage, tonic::Code::Unavailable, ms(3))
                .with_registry_http(RegistryHttpClass::RateLimited),
        );
        bridge.record_cri_op(
            &CriOpSample::new(CriOpKind::PullImage, tonic::Code::Unavailable, ms(4))
                .with_registry_http(RegistryHttpClass::ServerError),
        );
        // 成功には区分が付かない前提だが、付いていても数えない。
        bridge.record_cri_op(
            &CriOpSample::new(CriOpKind::PullImage, tonic::Code::Ok, ms(1))
                .with_registry_http(RegistryHttpClass::RateLimited),
        );
        let get = |r: &OpRecorder, n: &str| {
            r.snapshot_op(&OpName::new(n).expect("name"))
                .map(|s| (s.success(), s.failure()))
        };
        assert_eq!(get(&shared, "cri.pull_image"), Some((1, 2)));
        assert_eq!(
            get(&pull, "cri.pull_image.registry_http.rate_limited"),
            Some((0, 1))
        );
        assert_eq!(
            get(&pull, "cri.pull_image.registry_http.server_error"),
            Some((0, 1))
        );
        assert_eq!(pull.snapshot().len(), 2);
        assert_eq!(shared.snapshot().len(), 1);
        assert_eq!(pull.dropped_records(), 0);
    }

    /// 名前の一覧を新しい記録器へ全件記録し、種類数・取りこぼしなし・`OpName` 規則・重複なしを確かめる補助（#4380）。
    /// 呼び出し側の試験が Linux 限定のため同じ gate を付ける（他 OS では未使用になり dead_code になる）。
    #[cfg(target_os = "linux")]
    fn record_all_names(names: &[&str]) -> OpRecorder {
        let distinct: std::collections::BTreeSet<&str> = names.iter().copied().collect();
        assert_eq!(distinct.len(), names.len(), "duplicate op name in the list");
        let rec = OpRecorder::new();
        for n in names {
            let name = OpName::new(*n).unwrap_or_else(|e| panic!("{n}: {e:?}"));
            rec.record(&name, OpOutcome::Success, Duration::from_millis(1))
                .unwrap_or_else(|e| panic!("{n}: {e:?}"));
        }
        assert_eq!(rec.dropped_records(), 0);
        assert_eq!(rec.snapshot().len(), names.len());
        rec
    }

    /// 今後の追加分として残す余裕（名前の種類数）。
    #[cfg(unix)]
    const NAME_HEADROOM: usize = 8;

    /// REPAIR-4・CRI-6（#4380）: CRI 記録器（本番の `recorder`）へ届きうる操作名の最悪数は 53 種で、
    /// `MAX_TRACKED_OPS - 8` 以下。`CriOpKind` の全種（`CriOpKind::ALL`）を数えるので、種別を足すと本試験が落ちて列挙の見直しを求める。
    #[cfg(unix)]
    #[test]
    fn repair4_4380_cri_recorder_worst_case_name_count_leaves_headroom() {
        let rec = Arc::new(OpRecorder::new());
        let pull = Arc::new(OpRecorder::new());
        let bridge = CoreCriRecorder::new(Arc::clone(&rec), pull);
        for kind in CriOpKind::ALL {
            bridge.record_cri_op(&CriOpSample::new(
                kind,
                tonic::Code::Ok,
                Duration::from_millis(1),
            ));
        }
        assert_eq!(rec.snapshot().len(), CriOpKind::ALL.len());
        // CriOpKind 以外の固定名: 記録ストア 3（CoreRecordStoreRecorder）・ストリーミングの接続観測 4・起動時の pull 回収 1。
        let fixed: [&str; 8] = [
            "cri.record_store.put",
            "cri.record_store.remove",
            "cri.record_store.list",
            crate::streaming::connection_observer::OP_CONNECTION,
            crate::streaming::connection_observer::OP_CONNECTION_DEADLINE,
            crate::streaming::connection_observer::OP_CONNECTION_REJECTED,
            crate::streaming::connection_observer::OP_ACCEPT_FAILED,
            "image_pull_recovery",
        ];
        for n in fixed {
            let name = OpName::new(n).expect("name");
            let _ = rec.record(&name, OpOutcome::Success, Duration::from_millis(1));
        }
        assert_eq!(rec.dropped_records(), 0);
        let total = rec.snapshot().len();
        assert_eq!(total, 45 + 8, "CriOpKind::ALL.len() = 45 + 8 fixed names");
        assert!(
            total <= fandhe_container_core::observability::MAX_TRACKED_OPS - NAME_HEADROOM,
            "{total} names leave less than {NAME_HEADROOM} of headroom"
        );
    }

    /// REPAIR-4・NET-1・CORE-1: ライフサイクル記録器（本番のみ）へ届きうる操作名の最悪数は 54 種（core の一覧が
    /// start を含むため実際より 1 多い安全側の数え方。実際は 53 種）で、`MAX_TRACKED_OPS - 8` 以下。名前の出典: core の
    /// `oci_runtime::LIFECYCLE_OP_NAMES`（create・start・kill・delete と image_ref_*・image_rootfs_*。公開一覧から数え直す）・本ファイルの
    /// `CoreLifecycleRuntime` の記録・`netsetup.rs` の `net.*`・`net_op_name` の 8 種・delete が `remove_with_recorder` 経由で書く `exec_cgroup_sweep_*`
    /// （core の `cgroups::EXEC_CGROUP_SWEEP_OP_NAMES`。kill_all と unpopulated の各 5 名）。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair4_4380_lifecycle_recorder_worst_case_name_count_leaves_headroom() {
        use fandhe_container_net::instrument::NetOpKind as K;
        // core の名前は core の公開一覧から取る（書き写さない。core に名前が増えたら数え直される。#4409）。
        let core_names = fandhe_container_core::oci_runtime::LIFECYCLE_OP_NAMES;
        let sweep_names = fandhe_container_core::cgroups::EXEC_CGROUP_SWEEP_OP_NAMES;
        let plugin_names = [
            "supervisor_log_remove",
            "container_log_remove",
            "container_log_reclaim",
            "supervisor_log_reclaim",
            "container_options_remove",
        ];
        let failure_ops: Vec<&str> = [
            ErrorCode::FailedPrecondition,
            ErrorCode::Timeout,
            ErrorCode::InvalidArgument,
            ErrorCode::Internal,
            ErrorCode::NotFound,
        ]
        .into_iter()
        .map(container_log_remove_failure_op)
        .collect();
        let netsetup_names = [
            "net.create_network",
            "net.create_netns",
            "net.attach",
            "net.publish_port",
            "net.unpublish_port",
            "net.detach",
            "net.delete_network",
            "net.reclaim_store_load",
        ];
        // 実際の橋渡し（`CoreNetRecorder`）に net の全種別を通し、写像の外が記録されないことも確かめる。
        let net_rec = Arc::new(OpRecorder::new());
        let bridge = CoreNetRecorder(Arc::clone(&net_rec));
        let all_net = [
            K::NetlinkOpen,
            K::NetlinkSend,
            K::NetlinkRecv,
            K::NetlinkRequest,
            K::LinkCreate,
            K::LinkSet,
            K::LinkDelete,
            K::NftBatch,
            K::DnsHelperStart,
            K::PastaStart,
            K::NetworkStoreOpen,
            K::AddHostsApply,
        ];
        for k in all_net {
            fandhe_container_net::instrument::NetOpRecorder::record_net_op(
                &bridge,
                &fandhe_container_net::instrument::NetOpSample::new(
                    k,
                    fandhe_container_net::instrument::NetOpOutcome::Success,
                    Duration::from_millis(1),
                ),
            );
        }
        let net_recorded: Vec<String> = net_rec
            .snapshot()
            .iter()
            .map(|s| s.name().to_string())
            .collect();
        assert_eq!(
            net_recorded.len(),
            8,
            "only the 8 wired kinds: {net_recorded:?}"
        );
        let net_names: Vec<&str> = net_recorded.iter().map(String::as_str).collect();

        let mut all: Vec<&str> = Vec::new();
        all.extend(core_names.iter().copied());
        all.extend(sweep_names);
        all.extend(plugin_names);
        all.extend(failure_ops.iter().copied());
        all.extend(netsetup_names);
        all.extend(net_names.iter().copied());
        let rec = record_all_names(&all);
        let total = rec.snapshot().len();
        assert_eq!(
            total,
            core_names.len()
                + sweep_names.len()
                + plugin_names.len()
                + failure_ops.len()
                + netsetup_names.len()
                + net_names.len(),
            "lifecycle recorder worst case"
        );
        assert!(
            total <= fandhe_container_core::observability::MAX_TRACKED_OPS - NAME_HEADROOM,
            "{total} names leave less than {NAME_HEADROOM} of headroom"
        );
    }

    /// REPAIR-4・NET-1: `net_op_name` は配線済みの 8 種だけを `NetOpKind::as_str` と同じ名前で通し、他は通さない。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair4_4380_net_op_name_passes_only_wired_kinds() {
        use fandhe_container_net::instrument::NetOpKind as K;
        for (k, expected) in [
            (K::NetlinkOpen, "netlink.open"),
            (K::NetlinkSend, "netlink.send"),
            (K::NetlinkRecv, "netlink.recv"),
            (K::NetlinkRequest, "netlink.request"),
            (K::LinkCreate, "netlink.link.create"),
            (K::LinkSet, "netlink.link.set"),
            (K::LinkDelete, "netlink.link.delete"),
            (K::NftBatch, "nftables.batch"),
        ] {
            assert_eq!(net_op_name(k), Some(expected));
        }
        for k in [
            K::DnsHelperStart,
            K::PastaStart,
            K::NetworkStoreOpen,
            K::AddHostsApply,
        ] {
            assert_eq!(net_op_name(k), None, "{k:?}");
        }
    }

    /// CRI-6・REPAIR-4・#4380: 出力対象は CRI → ライフサイクル（本番のみ）→ oci の順。注入で組むとライフサイクルは無い。
    #[test]
    fn repair4_4380_op_stats_recorders_order() {
        let store: Arc<dyn StateStore> = Arc::new(OneRecord::new(record(false)));
        let rt = Arc::new(CoreLifecycleRuntime::with_recorder(
            Arc::clone(&store),
            Arc::new(OpRecorder::new()),
        ));
        let backends = CriPluginBackends::new(rt, store, Arc::new(UnimplementedNetwork));
        assert!(backends.lifecycle_op_recorder().is_none());
        let v = backends.op_stats_recorders();
        assert_eq!(v.len(), 2);
        assert!(Arc::ptr_eq(&v[0], backends.op_recorder()));
        assert!(Arc::ptr_eq(&v[1], backends.oci_op_recorder()));
    }

    /// CRI-6・REPAIR-4・#4324: インスタンス不一致による Exec 拒否は `cri.exec.instance_changed` の別の行として出る。
    #[test]
    fn cri6_repair4_4324_instance_changed_is_separate_op_stats_line() {
        let shared = Arc::new(OpRecorder::new());
        let pull = Arc::new(OpRecorder::new());
        let bridge = CoreCriRecorder::new(Arc::clone(&shared), Arc::clone(&pull));
        let ms = Duration::from_millis;
        bridge.record_cri_op(&CriOpSample::new(
            CriOpKind::ExecSession,
            tonic::Code::FailedPrecondition,
            ms(2),
        ));
        bridge.record_cri_op(&CriOpSample::new(
            CriOpKind::ExecInstanceChanged,
            tonic::Code::FailedPrecondition,
            ms(2),
        ));
        bridge.record_cri_op(&CriOpSample::new(
            CriOpKind::ExecSession,
            tonic::Code::Unavailable,
            ms(3),
        ));
        let get = |n: &str| {
            shared
                .snapshot_op(&OpName::new(n).expect("name"))
                .map(|s| (s.success(), s.failure()))
        };
        assert_eq!(get("cri.exec.session"), Some((0, 2)));
        assert_eq!(get("cri.exec.instance_changed"), Some((0, 1)));
        assert_eq!(pull.snapshot().len(), 0);
        assert_eq!(shared.dropped_records(), 0);
        let mut out: Vec<u8> = Vec::new();
        shared.export_json_lines(Some(&mut out)).expect("export");
        let text = String::from_utf8(out).expect("utf8");
        let changed: Vec<&str> = text
            .lines()
            .filter(|l| l.contains(r#""op":"cri.exec.instance_changed""#))
            .collect();
        let session: Vec<&str> = text
            .lines()
            .filter(|l| l.contains(r#""op":"cri.exec.session""#))
            .collect();
        assert_eq!(changed.len(), 1, "{text}");
        assert_eq!(session.len(), 1, "{text}");
        assert!(changed[0].contains(r#""failure":1"#), "{}", changed[0]);
        assert!(session[0].contains(r#""failure":2"#), "{}", session[0]);
    }

    /// CRI-6・REPAIR-4・#4381: Exec の起動失敗の 3 原因は、それぞれ別の `op_stats` 行（failure:1）として出る。
    #[test]
    fn cri6_repair4_4381_launch_failure_causes_are_separate_op_stats_lines() {
        let shared = Arc::new(OpRecorder::new());
        let pull = Arc::new(OpRecorder::new());
        let bridge = CoreCriRecorder::new(Arc::clone(&shared), Arc::clone(&pull));
        for kind in [
            CriOpKind::ExecLaunchTimeout,
            CriOpKind::ExecStdioMismatch,
            CriOpKind::ExecLaunchError,
        ] {
            bridge.record_cri_op(&CriOpSample::new(
                kind,
                tonic::Code::Unavailable,
                Duration::from_millis(2),
            ));
        }
        let mut out: Vec<u8> = Vec::new();
        shared.export_json_lines(Some(&mut out)).expect("export");
        let text = String::from_utf8(out).expect("utf8");
        for name in [
            "cri.exec.launch_timeout",
            "cri.exec.stdio_mismatch",
            "cri.exec.launch_error",
        ] {
            let lines: Vec<&str> = text
                .lines()
                .filter(|l| l.contains(&format!(r#""op":"{name}""#)))
                .collect();
            assert_eq!(lines.len(), 1, "{name}: {text}");
            assert!(lines[0].contains(r#""failure":1"#), "{}", lines[0]);
        }
        assert_eq!(pull.snapshot().len(), 0);
        assert_eq!(shared.dropped_records(), 0);
    }

    /// 24 種すべての `OciOpKind` の名前（REPAIR-4・OCI-1・#2900 の写像の固定用）。
    #[cfg(unix)]
    fn all_oci_kinds() -> [(OciOpKind, &'static str); 24] {
        [
            (OciOpKind::AuthenticateAnonymous, "oci.auth.anonymous"),
            (OciOpKind::AuthenticateBasic, "oci.auth.basic"),
            (OciOpKind::AuthenticateBearer, "oci.auth.bearer"),
            (OciOpKind::Authenticate, "oci.auth"),
            (OciOpKind::FetchManifest, "oci.manifest.fetch"),
            (OciOpKind::FetchBlob, "oci.blob.fetch"),
            (OciOpKind::VerifyBlobDigest, "oci.blob.verify"),
            (OciOpKind::DecompressLayer, "oci.layer.decompress"),
            (OciOpKind::ExtractLayer, "oci.layer.extract"),
            (OciOpKind::ListImages, "oci.image.list"),
            (OciOpKind::DiskUsage, "oci.image.df"),
            (OciOpKind::RemoveImage, "oci.image.rm"),
            (OciOpKind::AcquireImageStoreLock, "oci.store.lock"),
            (OciOpKind::BeginPull, "oci.pull.begin"),
            (OciOpKind::LeaseBlob, "oci.pull.lease"),
            (OciOpKind::ReleaseBlobLease, "oci.pull.release"),
            (OciOpKind::PublishPull, "oci.pull.publish"),
            (OciOpKind::AbortPull, "oci.pull.abort"),
            (OciOpKind::PruneImages, "oci.image.prune"),
            (OciOpKind::TagImage, "oci.image.tag"),
            (OciOpKind::RecoverPendingDeletion, "oci.image.gc_recover"),
            (OciOpKind::RecoverStalePulls, "oci.pull.gc_recover"),
            (OciOpKind::ReclaimRootfs, "oci.rootfs.reclaim"),
            (
                OciOpKind::ReconcileImageRecords,
                "oci.image.records_reconcile",
            ),
        ]
    }

    /// REPAIR-4・CRI-1（#2938）: 記録ストアの操作は `cri.record_store.{put,remove,list}` の 3 名へ成功 / 失敗で計上される。
    #[cfg(unix)]
    #[test]
    fn repair4_2938_record_store_ops_reach_shared_recorder() {
        // 排他作成(0700)した私有ディレクトリ。既存の名前は消さず・辿らず・chmod しない(REPAIR-12・#3506)。
        let dir = crate::test_root::test_root("fandhe-plugin-cri-rsrec", "t");
        let recorder = Arc::new(OpRecorder::new());
        let store = FileRecordStore::open(&dir)
            .expect("open")
            .with_recorder(Arc::new(CoreRecordStoreRecorder(Arc::clone(&recorder))));
        let kind = fandhe_container_cri::runtime_service::RecordKind::Sandbox;
        let id = fandhe_container_cri::runtime_service::RecordId::new(&"a".repeat(64)).unwrap();
        store.put(kind, &id, b"x").expect("put");
        store
            .list(
                kind,
                fandhe_container_cri::runtime_service::ListBudget::default(),
                fandhe_container_cri::runtime_service::ListLimits::for_kind(kind),
            )
            .expect("list");
        store.remove(kind, &id).expect("remove");
        let get = |n: &str| {
            recorder
                .snapshot_op(&OpName::new(n).expect("name"))
                .map(|s| (s.success(), s.failure()))
        };
        assert_eq!(get("cri.record_store.put"), Some((1, 0)));
        assert_eq!(get("cri.record_store.list"), Some((1, 0)));
        assert_eq!(get("cri.record_store.remove"), Some((1, 0)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// REPAIR-4・OCI-1: 写像の名前は 24 種で重複なく、`as_str` と一致し、`OpName` として有効で、記録器の枠に収まる。
    #[cfg(unix)]
    #[test]
    fn repair4_oci_op_names_are_valid_and_bounded() {
        let mut seen = std::collections::BTreeSet::new();
        for (kind, expected) in all_oci_kinds() {
            assert_eq!(oci_op_name(kind), Some(expected));
            assert_eq!(kind.as_str(), expected);
            assert!(OpName::new(expected).is_ok(), "{expected}");
            seen.insert(expected);
        }
        assert_eq!(seen.len(), 24);
        const { assert!(24 + 8 <= fandhe_container_core::observability::MAX_TRACKED_OPS) };
    }

    /// REPAIR-4・OCI-1: 成功と失敗が操作名ごとに具体値で計上され、エラー code は名前に混ざらない。
    #[cfg(unix)]
    #[test]
    fn repair4_oci_adapter_maps_success_and_failure() {
        use fandhe_container_oci::error::OciErrorCode;
        let rec = Arc::new(OpRecorder::new());
        let bridge = CoreOciRecorder(Arc::clone(&rec));
        bridge.record_oci_op(&OciOpSample::new(
            OciOpKind::ExtractLayer,
            OciOpOutcome::Success,
            None,
            Duration::from_millis(5),
        ));
        bridge.record_oci_op(&OciOpSample::new(
            OciOpKind::PublishPull,
            OciOpOutcome::Failure,
            Some(OciErrorCode::Timeout),
            Duration::from_millis(7),
        ));
        let get = |n: &str| {
            rec.snapshot_op(&OpName::new(n).expect("name"))
                .expect("recorded")
        };
        let ex = get("oci.layer.extract");
        assert_eq!((ex.success(), ex.failure()), (1, 0));
        let pu = get("oci.pull.publish");
        assert_eq!((pu.success(), pu.failure()), (0, 1));
        assert_eq!(rec.snapshot().len(), 2);
        assert_eq!(rec.dropped_records(), 0);
    }

    /// REPAIR-4・#2900: oci の記録は専用記録器へ入り、共有記録器の枠を使わない。
    #[cfg(unix)]
    #[test]
    fn repair4_oci_recorder_is_separate_from_shared() {
        let store: Arc<dyn StateStore> = Arc::new(OneRecord::new(record(false)));
        let shared = Arc::new(OpRecorder::new());
        let rt = Arc::new(CoreLifecycleRuntime::with_recorder(
            Arc::clone(&store),
            Arc::clone(&shared),
        ));
        let backends =
            CriPluginBackends::with_recorder(rt, store, Arc::new(UnimplementedNetwork), shared);
        backends.oci_adapter().record_oci_op(&OciOpSample::new(
            OciOpKind::FetchBlob,
            OciOpOutcome::Success,
            None,
            Duration::from_millis(1),
        ));
        assert!(backends.op_recorder().snapshot().is_empty());
        let s = backends
            .oci_op_recorder()
            .snapshot_op(&OpName::new("oci.blob.fetch").expect("name"))
            .expect("recorded");
        assert_eq!((s.success(), s.failure()), (1, 0));
    }

    /// SEC-4・REPAIR-4（#2594）: 記録の失敗は固定語彙の 1 行にだけ出し、結果（`code`）は内側のまま返す。成功では何も出さない。
    #[test]
    fn sec4_2594_observed_create_audit_logs_only_failures() {
        let seen = std::cell::RefCell::new(Vec::new());
        let log = |c: ErrorCode, d: Option<ErrorDetail>| seen.borrow_mut().push((c, d));
        assert!(ObservedCreateAudit::observe(Ok(()), log).is_ok());
        assert!(seen.borrow().is_empty());
        let e = ObservedCreateAudit::observe(
            Err(TraitError::new(ErrorCode::Unavailable, "secret detail")),
            log,
        )
        .expect_err("passes the failure through");
        assert_eq!(e.code(), ErrorCode::Unavailable);
        assert_eq!(seen.borrow().as_slice(), [(ErrorCode::Unavailable, None)]);
        // fork の `EAGAIN` の副原因は `primary` として 1 行に出る（SEC-4・REPAIR-4・#4702）。
        let forked =
            TraitError::new(ErrorCode::Internal, "x").with_detail(ErrorDetail::IsolationForkAgain);
        let _ = ObservedCreateAudit::observe(Err(forked), log);
        assert_eq!(
            seen.borrow().last(),
            Some(&(ErrorCode::Internal, Some(ErrorDetail::IsolationForkAgain)))
        );
        assert_eq!(
            create_audit_failure_line(ErrorCode::Internal, Some(ErrorDetail::IsolationForkAgain)),
            "{\"component\":\"plugin-cri\",\"event\":\"create_audit_record_failed\",\"outcome\":\"error\",\"code\":\"INTERNAL\",\"primary\":\"isolation_fork_again\"}"
        );
        let line = create_audit_failure_line(ErrorCode::Unavailable, None);
        assert!(
            line.contains(r#""event":"create_audit_record_failed""#),
            "{line}"
        );
        assert!(line.contains(r#""outcome":"error""#), "{line}");
        assert!(
            line.contains(&format!(r#""code":"{}""#, ErrorCode::Unavailable.as_str())),
            "{line}"
        );
        assert!(!line.contains("secret"), "{line}");
        // 改行は書き手が 1 つ足す。
        assert!(!line.contains('\n'));
    }

    /// REPAIR-5・SEC-4・#2594: `record` は期限なしの内側の `record` を呼ばず、`CREATE_AUDIT_BUDGET` 以内の
    /// 絶対期限つきで `record_until` を呼ぶ（ロック待ちを含む合計の制限）。期限切れの `Timeout` はそのまま返る。
    #[test]
    fn repair5_2594_create_audit_record_uses_a_bounded_deadline() {
        use std::sync::Mutex;
        struct Probe(Mutex<Vec<Instant>>);
        impl AuditSink for Probe {
            fn record(&self, _: &AuditRecord) -> Result<(), TraitError> {
                panic!("unbounded record must not be used");
            }
            fn record_until(&self, _: &AuditRecord, d: Instant) -> Result<(), TraitError> {
                self.0.lock().expect("lock").push(d);
                Err(TraitError::new(ErrorCode::Timeout, "deadline"))
            }
        }
        let probe = Arc::new(Probe(Mutex::new(Vec::new())));
        let observed = ObservedCreateAudit {
            inner: Arc::clone(&probe) as Arc<dyn AuditSink>,
        };
        let rec = fandhe_container_core::audit_log::AuditRecord::new(
            fandhe_container_core::audit_log::AuditTimestamp::from_unix_duration(Duration::new(
                1_700_000_000,
                0,
            )),
            fandhe_container_core::audit_log::AuditPid::new(4242).expect("pid"),
            fandhe_container_core::audit_log::AuditEvent::Mount {
                path: None,
                reason: None,
            },
        );
        let before = Instant::now();
        let e = observed.record(&rec).expect_err("timeout passes through");
        assert_eq!(e.code(), ErrorCode::Timeout);
        let seen = probe.0.lock().expect("lock");
        assert_eq!(seen.len(), 1);
        assert!(seen[0] > before && seen[0] <= Instant::now() + CREATE_AUDIT_BUDGET);
        assert_eq!(CREATE_AUDIT_BUDGET, RECORD_WAIT_LIMIT * 2);
    }

    /// create の期限予算（OCI-7・CRI-2・REPAIR-5・#2791）。最悪の合計が `PLUGIN_RUNTIME_TIMEOUT` に収まることを具体値で固定する。
    #[cfg(unix)]
    #[test]
    fn create_image_ref_budget_fits_runtime_timeout() {
        // 事前回収 20 秒 + 状態作成 5 秒 + 監査 22.9 秒 + 排他待ち 5 回 x 2 秒 = 57.9 秒 < 60.9 秒。
        let worst = Duration::from_secs(20)
            + CREATE_STATE_BUDGET
            + CREATE_AUDIT_BUDGET
            + IMAGE_REF_CREATE_LOCK_TIMEOUT * IMAGE_REF_CREATE_LOCK_STAGES;
        assert_eq!(worst, Duration::from_millis(57_900));
        assert!(worst <= PLUGIN_RUNTIME_TIMEOUT);

        let now = Instant::now();
        // 事前回収が 20 秒を使い切った後でも 2 秒が割り当たる。
        let after_reclaim = now + PLUGIN_RUNTIME_TIMEOUT - Duration::from_secs(20);
        assert_eq!(
            image_ref_create_lock_timeout(after_reclaim, now),
            Some(Duration::from_secs(2))
        );
        // 残りが予約分 + 5 x 1 秒ちょうどなら 1 秒。
        let tight = now + CREATE_STATE_BUDGET + CREATE_AUDIT_BUDGET + Duration::from_secs(5);
        assert_eq!(
            image_ref_create_lock_timeout(tight, now),
            Some(Duration::from_secs(1))
        );
        // 予約分しか残っていなければ何も始めない。
        let none = now + CREATE_STATE_BUDGET + CREATE_AUDIT_BUDGET;
        assert_eq!(image_ref_create_lock_timeout(none, now), None);
        assert_eq!(image_ref_create_lock_timeout(now, now), None);
    }

    /// SEC-4・#2594: 常に失敗する sink でも `create` の拒否の `code`・`message` は変わらない（fail-closed）。
    #[test]
    fn sec4_2594_create_rejection_is_unchanged_when_the_audit_sink_fails() {
        struct Failing;
        impl AuditSink for Failing {
            fn record(&self, _: &AuditRecord) -> Result<(), TraitError> {
                Err(TraitError::new(ErrorCode::Internal, "sink down"))
            }
        }
        let dir = crate::test_root::test_root("fc-cri-2594", "t");
        std::fs::create_dir_all(dir.join("rootfs")).expect("rootfs");
        std::fs::write(
            dir.join("config.json"),
            r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/true"],"cwd":"/"},"mounts":[{"destination":"/../..","type":"bind","source":"/srv/x","options":["bind","rw"]}]}"#,
        )
        .expect("config");
        let req = CreateRequest::new(ContainerId::new("c1").expect("id"), dir.to_path_buf())
            .expect("req");
        let store: Arc<dyn StateStore> = Arc::new(OneRecord::new(record(false)));
        let plain = CoreLifecycleRuntime::new(Arc::clone(&store))
            .create(&req)
            .expect_err("rejected");
        let audited = CoreLifecycleRuntime::new(store)
            .with_create_audit_sink(Arc::new(Failing))
            .create(&req)
            .expect_err("rejected");
        assert_eq!(audited.code(), ErrorCode::InvalidArgument);
        assert_eq!(audited.code(), plain.code());
        assert_eq!(audited.message(), plain.message());
    }

    /// SEC-4: Linux の本番の入口は、単一スレッドの間に作った relay を create の記録先として渡す。
    /// 実プロセスの結線は単一スレッド条件のためソースで固定する。
    #[test]
    fn sec4_2594_main_wires_the_relay_to_create() {
        let src = include_str!("main.rs");
        let wire = src
            .find("CriPluginBackends::production_with_audit_sink(")
            .expect("main passes the relay to the backends");
        assert!(src[wire..].contains("std::sync::Arc::clone(&audit_sink)"));
        let forwarder = src
            .find("telemetry::PeerAuditForwarder::spawn(")
            .expect("the forwarder keeps the original sink");
        assert!(wire < forwarder);
    }

    /// REPAIR-4・#2634: コンテナログ削除のコード別の操作名は固定語彙 5 種で、記録器の名前の規則に収まる。
    #[test]
    fn repair4_container_log_failure_op_names_are_valid_and_bounded() {
        use fandhe_container_core::observability::OpName;
        let cases = [
            (
                ErrorCode::FailedPrecondition,
                "container_log_remove.failed_precondition",
            ),
            (ErrorCode::Timeout, "container_log_remove.timeout"),
            (
                ErrorCode::InvalidArgument,
                "container_log_remove.invalid_argument",
            ),
            (ErrorCode::Internal, "container_log_remove.internal"),
            (ErrorCode::NotFound, "container_log_remove.other"),
            (ErrorCode::AlreadyExists, "container_log_remove.other"),
            (ErrorCode::Unimplemented, "container_log_remove.other"),
            (ErrorCode::PermissionDenied, "container_log_remove.other"),
            (ErrorCode::Unavailable, "container_log_remove.other"),
            (ErrorCode::ResourceExhausted, "container_log_remove.other"),
        ];
        let mut names = std::collections::BTreeSet::new();
        for (code, expected) in cases {
            let name = container_log_remove_failure_op(code);
            assert_eq!(name, expected);
            assert!(OpName::new(name).is_ok(), "{name}");
            names.insert(name);
        }
        assert_eq!(names.len(), 5);
    }

    /// REPAIR-5: 期限を超えたら待たずに `TimedOut`（#2819）。
    #[cfg(unix)]
    #[test]
    fn repair5_startup_pull_recovery_times_out() {
        let r = run_startup_pull_recovery(
            || {
                std::thread::sleep(Duration::from_secs(2));
                Ok(Default::default())
            },
            Duration::from_millis(50),
        );
        assert_eq!(r, StartupPullRecovery::TimedOut);
    }

    /// OCI-7: 結果は `Completed` / `Failed(code)` に写る（#2819）。
    #[cfg(unix)]
    #[test]
    fn oci7_startup_pull_recovery_maps_outcomes() {
        let ok = run_startup_pull_recovery(|| Ok(Default::default()), Duration::from_secs(5));
        assert_eq!(
            ok,
            StartupPullRecovery::Completed(PullRecoveryCounts::default())
        );
        let ng = run_startup_pull_recovery(
            || {
                Err(fandhe_container_oci::error::OciError::new(
                    fandhe_container_oci::error::OciErrorCode::Timeout,
                    "x",
                ))
            },
            Duration::from_secs(5),
        );
        assert_eq!(ng, StartupPullRecovery::Failed("TIMEOUT"));
    }

    /// REPAIR-4: `failed` が 1 以上なら warn、0 なら info（#2819）。
    #[cfg(unix)]
    #[test]
    fn repair4_pull_recovery_summary_level_follows_failed() {
        let warn = PullRecoveryCounts {
            failed: 1,
            ..Default::default()
        };
        assert_eq!(
            warn.summary_line(),
            "{\"level\":\"warn\",\"event\":\"image_pull_recovery\",\"reclaimed\":0,\"released_leases\":0,\"kept_live\":0,\"kept_undetermined\":0,\"failed\":1,\"foreign_entries\":0}"
        );
        assert!(
            PullRecoveryCounts::default()
                .summary_line()
                .starts_with("{\"level\":\"info\"")
        );
    }

    /// 注入で組んだ backends が使う一時ディレクトリ（0700）。Drop で消す。
    #[cfg(unix)]
    struct ScratchDir(PathBuf);

    #[cfg(unix)]
    impl ScratchDir {
        fn new() -> Self {
            use std::os::unix::fs::DirBuilderExt;
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let p =
                std::env::temp_dir().join(format!("fcpc-nolock-{}-{nanos}", std::process::id()));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&p)
                .expect("scratch dir");
            Self(p)
        }
    }

    #[cfg(unix)]
    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// CRI-2・CORE-1・#3035: 注入（`new` / `with_recorder`）で組んだ backends はインスタンスロックも
    /// 状態ルートも持たない。ロックを要する孤児 bundle の回収・記録の再採用は `instance_lock()` が
    /// `None` のとき拒否される（拒否の挙動は tests/orphan_bundles.rs・tests/record_readoption.rs が補う）。
    #[test]
    fn cri2_core1_injected_backends_hold_no_instance_lock() {
        let store: Arc<dyn StateStore> = Arc::new(OneRecord::new(record(false)));
        let rec = Arc::new(OpRecorder::new());
        let rt = || {
            Arc::new(CoreLifecycleRuntime::with_recorder(
                Arc::clone(&store),
                Arc::clone(&rec),
            ))
        };
        let built = [
            CriPluginBackends::new(rt(), Arc::clone(&store), Arc::new(UnimplementedNetwork)),
            CriPluginBackends::with_recorder(
                rt(),
                Arc::clone(&store),
                Arc::new(UnimplementedNetwork),
                Arc::clone(&rec),
            ),
        ];
        for b in built {
            for x in [b.clone(), b] {
                assert!(x._instance_lock.is_none());
                assert!(x.state_root.is_none());
                #[cfg(unix)]
                assert!(x.instance_lock().is_none());
            }
        }
    }

    /// CRI-2・CORE-1・#3035: 注入で組んでも状態ルート配下へ `.cri/@instance.lock` を作らない。
    /// 陽性対照として、同じルートで別にロックを取ると `.cri/@instance.lock` が現れる。
    #[cfg(unix)]
    #[test]
    fn cri2_core1_injected_backends_create_no_instance_lock_file() {
        use crate::instance_lock::{INSTANCE_LOCK_NAME, acquire_instance_lock_in};

        fn entries(dir: &std::path::Path) -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(dir)
                .expect("read_dir")
                .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        }

        let scratch = ScratchDir::new();
        let state = scratch.0.join("state");
        let store: Arc<dyn StateStore> = Arc::new(
            FileStateStore::open(StateRoot::resolve(Some(state.clone())).expect("root"))
                .expect("open"),
        );
        let before = entries(&state);

        let rec = Arc::new(OpRecorder::new());
        let backends = CriPluginBackends::with_recorder(
            Arc::new(CoreLifecycleRuntime::with_recorder(
                Arc::clone(&store),
                Arc::clone(&rec),
            )),
            store,
            Arc::new(UnimplementedNetwork),
            rec,
        );
        let cloned = backends.clone();

        for b in [&backends, &cloned] {
            assert!(b.instance_lock().is_none());
            assert!(b.state_root.is_none());
        }
        // 状態ルート未設定の経路は早期に返り、何も作らない。
        let e = backends.production_record_store().expect_err("err");
        assert_eq!(
            e.code(),
            fandhe_container_cri::error::CriErrorCode::FailedPrecondition
        );
        assert_eq!(
            backends.recover_stale_image_pulls(Duration::from_secs(1)),
            StartupPullRecovery::Failed("FAILED_PRECONDITION")
        );

        let missing = |p: &std::path::Path| {
            std::fs::symlink_metadata(p)
                .expect_err("must not exist")
                .kind()
        };
        assert_eq!(missing(&state.join(".cri")), std::io::ErrorKind::NotFound);
        assert_eq!(
            missing(&state.join(".cri").join(INSTANCE_LOCK_NAME)),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(entries(&state), before);

        // 陽性対照: backends が生きていても同じルートのロックを取れ、照合したパスに実体ができる。
        let _held = acquire_instance_lock_in(&state, Duration::ZERO).expect("acquire");
        let meta = std::fs::symlink_metadata(state.join(".cri").join(INSTANCE_LOCK_NAME))
            .expect("lock file");
        assert!(meta.is_file());
    }

    /// テスト用の保持役（偽の実行ファイル。spawn はしない）。
    #[cfg(target_os = "linux")]
    fn fixed_holder() -> Arc<crate::pod_holder::ProductionPodHolder> {
        Arc::new(crate::pod_holder::ProductionPodHolder::with_fixed_program(
            PathBuf::from("/bin/sh"),
            Vec::new(),
            false,
            2,
        ))
    }

    /// CRI-6・PLUG-1・#4486: cri へ渡す provider と PortForward の netns の出所は同じ割り当て（同じ表）を指す。
    #[cfg(target_os = "linux")]
    #[test]
    fn plug1_4486_production_pod_holder_is_shared_with_namespace_source() {
        let holder = fixed_holder();
        let backends = backends_for_pod_holder().with_production_pod_holder(Arc::clone(&holder));
        let source = backends.pod_namespace_source().expect("source");
        let provider = backends.pod_holder.as_ref().expect("provider");
        let want = Arc::as_ptr(&holder) as *const ();
        assert_eq!(Arc::as_ptr(&source) as *const (), want);
        assert_eq!(Arc::as_ptr(provider) as *const (), want);
    }

    /// CRI-6・PLUG-1・#4486: 別の provider へ差し替えたら netns の出所は消える（POD は node-only のまま）。
    #[cfg(target_os = "linux")]
    #[test]
    fn plug1_4486_dyn_provider_injection_clears_namespace_source() {
        let backends = backends_for_pod_holder().with_production_pod_holder(fixed_holder());
        assert!(backends.pod_namespace_source().is_some());
        let backends = backends.with_pod_holder_provider(fixed_holder());
        assert!(backends.pod_namespace_source().is_none());
        assert!(backends.pod_holder.is_some());
    }

    /// CRI-2・SUP-7・PLUG-1（#4652）: 状態ルートのある本番相当の構成は `ReopenContainerLog` の注入口を差し（未知の ID は
    /// `NOT_FOUND`）、注入で組んだ構成は差さない（`UNIMPLEMENTED`）。
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cri2_4652_log_reopener_is_injected_only_with_state_root() {
        use fandhe_container_cri::runtime::v1::{
            self, runtime_service_server::RuntimeService as _,
        };
        let call = |svc: CriRuntimeService| async move {
            svc.reopen_container_log(tonic::Request::new(v1::ReopenContainerLogRequest {
                container_id: "unknown".into(),
            }))
            .await
            .expect_err("unknown id")
            .code()
        };
        let bundles: Arc<dyn BundleProvider> = Arc::new(UnimplementedBundleProvider);
        let injected = backends_for_pod_holder();
        assert_eq!(
            call(injected.runtime_service(Arc::clone(&bundles))).await,
            tonic::Code::Unimplemented
        );
        let mut production = backends_for_pod_holder();
        production.state_root = Some(PathBuf::from("/nonexistent-state-root"));
        assert_eq!(
            call(production.runtime_service(bundles)).await,
            tonic::Code::NotFound
        );
    }

    /// GPU-2・CRI-2（#5570）: 状態ルートのある本番相当の構成は、create が足す注釈の分を引いて `cdi_devices` を入口で拒否する。
    /// 同じ要求が注入で組んだ構成（引かない）と、少ない名前の本番相当では供給元（`UNIMPLEMENTED`）まで進む。
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn gpu2_cri2_5570_annotation_reserve_is_wired_with_state_root() {
        use fandhe_container_cri::runtime::v1::{
            self, runtime_service_server::RuntimeService as _,
        };
        let injected = backends_for_pod_holder();
        let mut production = backends_for_pod_holder();
        production.state_root = Some(PathBuf::from("/nonexistent-state-root"));
        // 16 件で 3,986 バイト（キーを含む）: 単独では core の上限 4,096 に収まり、足す注釈の分（200 バイト強）を加えると超える。
        for (backends, count, expected) in [
            (&production, 16, tonic::Code::InvalidArgument),
            (&production, 1, tonic::Code::Unimplemented),
            (&injected, 16, tonic::Code::Unimplemented),
        ] {
            let svc = backends.runtime_service(Arc::new(UnimplementedBundleProvider));
            let sandbox = v1::RunPodSandboxRequest {
                config: Some(v1::PodSandboxConfig {
                    metadata: Some(v1::PodSandboxMetadata {
                        name: "pod".into(),
                        uid: "uid".into(),
                        namespace: "ns".into(),
                        attempt: 0,
                    }),
                    ..Default::default()
                }),
                runtime_handler: String::new(),
            };
            let sandbox = svc.run_pod_sandbox(tonic::Request::new(sandbox)).await;
            let config = v1::ContainerConfig {
                metadata: Some(v1::ContainerMetadata {
                    name: "c".into(),
                    attempt: 0,
                }),
                image: Some(v1::ImageSpec {
                    image: "busybox:1.36".into(),
                    ..Default::default()
                }),
                cdi_devices: (0..count)
                    .map(|i| v1::CdiDevice {
                        name: format!("v/c={i:0>242}"),
                    })
                    .collect(),
                ..Default::default()
            };
            let create = v1::CreateContainerRequest {
                pod_sandbox_id: sandbox.expect("sandbox").into_inner().pod_sandbox_id,
                config: Some(config),
                sandbox_config: None,
            };
            let e = svc.create_container(tonic::Request::new(create)).await;
            assert_eq!(e.expect_err("rejected").code(), expected, "{count}");
        }
    }

    /// 保持役を差さない状態の backends（注入の試験用）。
    #[cfg(target_os = "linux")]
    fn backends_for_pod_holder() -> CriPluginBackends {
        let store: Arc<dyn StateStore> = Arc::new(OneRecord::new(record(false)));
        let rt = Arc::new(CoreLifecycleRuntime::with_recorder(
            Arc::clone(&store),
            Arc::new(OpRecorder::new()),
        ));
        CriPluginBackends::new(rt, store, Arc::new(UnimplementedNetwork))
    }
}

#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod stale_unpack_tests {
    use std::os::fd::{AsRawFd as _, BorrowedFd};
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use fandhe_container_cri::adapter::ReleaseBudget;
    use fandhe_container_cri::bundle::{RemovalTarget, SubordinateTreeRemover};
    use fandhe_container_oci::image_management::ImageStore as OciStore;
    use fandhe_container_oci::layer::extract::{ExtractOptions, IdMap, IdRange, OwnershipPolicy};

    use super::*;

    /// 呼び出しを記録し、`ok` なら親 fd の直下の `unpack` を消す（helper の代役）、偽なら何も消さず失敗する。
    #[derive(Debug)]
    struct FakeRemover {
        ok: bool,
        calls: Mutex<Vec<RemovalTarget>>,
    }

    impl SubordinateTreeRemover for FakeRemover {
        fn remove_child_tree(
            &self,
            parent: BorrowedFd<'_>,
            target: RemovalTarget,
            _budget: &ReleaseBudget<'_>,
        ) -> Result<(), CriError> {
            self.calls.lock().unwrap().push(target);
            if !self.ok {
                return Err(CriError::internal("injected"));
            }
            std::fs::remove_dir_all(format!("/proc/self/fd/{}/unpack", parent.as_raw_fd()))
                .map_err(|_| CriError::internal("remove"))
        }
    }

    /// 0700 の在庫 root に、pull が落ちた後の `staging/<id>/unpack/entry/f`（このプロセスの所有）を残す。
    fn stale_root(tag: &str) -> (PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!("fc-5715-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = OciStore::open(&root).unwrap();
        let session = store.begin_pull_generated().unwrap();
        let unpack = session.staging_dir().join("unpack");
        std::fs::create_dir_all(unpack.join("entry")).unwrap();
        std::fs::write(unpack.join("entry").join("f"), b"tree").unwrap();
        drop(session);
        (root, unpack)
    }

    fn range_mapped() -> ExtractOptions {
        let map = || {
            IdMap::new(vec![IdRange {
                container_id: 0,
                host_id: 100_000,
                count: 65_536,
            }])
            .unwrap()
        };
        ExtractOptions::new().with_ownership(OwnershipPolicy::ChownInUserNamespace {
            uid: map(),
            gid: map(),
        })
    }

    fn recover(root: &Path, options: Option<&ExtractOptions>, rm: &FakeRemover) -> (usize, usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        let r = stale_unpack_removal_with(options, rm, deadline, |unpack| {
            recover_stale_image_pulls_in(root, &OpRecorder::new(), noop_oci(), unpack)
        })
        .unwrap();
        (r.reclaimed().len(), r.failed().len())
    }

    fn noop_oci() -> Arc<dyn OciOpRecorder> {
        Arc::new(fandhe_container_oci::instrument::NoopOciOpRecorder)
    }

    /// OCI-7・SEC-5: 範囲写像の展開設定では helper だけで `unpack/` を消し、失敗してもホスト権限で消さない。
    /// 未確定の設定では消さず、範囲写像でない設定は今までどおりホスト権限で消す（#5715）。
    #[test]
    fn oci7_sec5_5715_stale_unpack_removal_follows_extract_options() {
        let failing = FakeRemover {
            ok: false,
            calls: Mutex::default(),
        };
        let (root, unpack) = stale_root("userns");
        assert_eq!(recover(&root, Some(&range_mapped()), &failing), (0, 1));
        assert_eq!(
            *failing.calls.lock().unwrap(),
            vec![RemovalTarget::PullUnpack]
        );
        assert!(unpack.join("entry").join("f").is_file());
        assert_eq!(recover(&root, None, &failing), (0, 1));
        assert_eq!(failing.calls.lock().unwrap().len(), 1);
        assert!(unpack.join("entry").join("f").is_file());
        let removing = FakeRemover {
            ok: true,
            calls: Mutex::default(),
        };
        assert_eq!(recover(&root, Some(&range_mapped()), &removing), (1, 0));
        assert_eq!(
            *removing.calls.lock().unwrap(),
            vec![RemovalTarget::PullUnpack]
        );
        let _ = std::fs::remove_dir_all(&root);

        let (root, unpack) = stale_root("host");
        assert_eq!(
            recover(&root, Some(&ExtractOptions::new()), &failing),
            (1, 0)
        );
        assert_eq!(failing.calls.lock().unwrap().len(), 1);
        assert!(!unpack.exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}

//! `CreateContainer`・`StartContainer` を `ContainerRuntime` アダプタへ接続した経路の結合試験
//! （TASK-59.2・#438・CRI-2・CRI-7・ERR-3・REPAIR-4）。
//!
//! フェイクの `ContainerRuntime` と `BundleProvider` を `CriRuntimeService::with_runtime` へ注入し、
//! plugin-cri（TASK-108）と同じ立場で生成された `RuntimeService` トレイト経由で呼ぶ。実際の namespace
//! 分離プロセスの確認は実機前提の `runtime_service_namespaces.rs`（`#[ignore]`）で行う。

use fandhe_container_oci::reference::Digest;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fandhe_container_core::traits::{
    ContainerId, ContainerRuntime, ContainerStatus, CreateRequest, DeleteRequest, DeleteResponse,
    ErrorCode, ExitTime, KillRequest, StartRequest, StateRequest, StopRequest, TerminationReason,
    TraitError,
};
use fandhe_container_cri::adapter::{
    BundleProvider, BundleRequest, PreparedBundle, ReleaseBudget, RuntimeAdapter,
};
use fandhe_container_cri::error::CriError;
use fandhe_container_cri::instrument::{CriOpRecorder, CriOpSample, code_name};
use fandhe_container_cri::runtime::v1::{
    self, ContainerConfig, ContainerMetadata, ContainerState as S, ImageSpec, PodSandboxConfig,
    PodSandboxMetadata, runtime_service_server::RuntimeService,
};
use fandhe_container_cri::runtime_service::{ContainerLogReopener, CriRuntimeService};
use tonic::{Code, Request, Status};

/// フェイクの実行層。呼び出しを記録し、失敗・返す状態・start の保留を注入できる。
#[derive(Default)]
struct FakeRuntime {
    calls: Mutex<Vec<String>>,
    /// stop が受けたシグナル番号（CRI-2・#2668）。
    stop_signals: Mutex<Vec<u8>>,
    fail_create: Mutex<Option<ErrorCode>>,
    fail_start: Mutex<Option<ErrorCode>>,
    /// true のとき start は created を返す（running でない応答の検証用）。
    start_returns_created: AtomicBool,
    /// true のとき create は running を返す（created 以外の応答の検証用）。
    create_returns_running: AtomicBool,
    /// true の間、start は保留する（並行 Start の検証用）。
    hold_start: AtomicBool,
    /// true の間、create は保留する（期限超過・中断の検証用）。
    hold_create: AtomicBool,
    /// true のとき start は stopped を返す（終了済みの応答の検証用）。
    start_returns_stopped: AtomicBool,
    /// true のとき delete は成功する（実行層の削除完了の確認用。偽なら Unimplemented で失敗する）。
    delete_ok: AtomicBool,
    /// true のとき state は running を返す（FailedPrecondition が Created 以外でも返る場合の検証用）。
    state_running: AtomicBool,
    /// true のとき create・start・state は creating を返す（作成途中の応答の検証用）。
    returns_creating: AtomicBool,
    /// true のとき start は creating を返す。
    start_returns_creating: AtomicBool,
    /// true のとき state は creating を返す。
    state_creating: AtomicBool,
    /// true の間、delete は保留する（後始末の期限の検証用）。
    hold_delete: AtomicBool,
    /// 設定されていれば delete はそのコードで失敗する（NOT_FOUND は実行層に既にコンテナが無い場合。TASK-59.3）。
    fail_delete: Mutex<Option<ErrorCode>>,
    /// 設定されていれば stop はそのコードで失敗する（TASK-59.3）。
    fail_stop: Mutex<Option<ErrorCode>>,
    /// true の間、stop は保留する（並行操作・期限の検証用）。
    hold_stop: AtomicBool,
    /// true のとき stop は running を返す（想定外の応答の検証用）。
    stop_returns_running: AtomicBool,
    /// stop が返す終了コード（既定 0。137 等の検証用）。
    stop_exit_code: std::sync::atomic::AtomicI32,
    /// stop が報告する core の終了検知時刻（UNIX ナノ秒。0 は未記録。CRI-5・#4056 の検証用）。
    stop_exited_at: std::sync::atomic::AtomicI64,
    /// start が stopped を返すときの終了検知時刻（同上）。
    start_exited_at: std::sync::atomic::AtomicI64,
    /// start が stopped を返すときの終了コード（既定 0。CRI-2・REPAIR-3 の検証用）。
    start_exit_code: std::sync::atomic::AtomicI32,
    /// true のとき stop が OOM の停止を報告する（CRI-2・CORE-4 の検証用）。
    stop_oom_killed: AtomicBool,
    /// true のとき start の stopped 応答が OOM の停止を報告する（同上）。
    start_oom_killed: AtomicBool,
    /// true のとき state は stopped を返す（自然終了の報告の模擬。#4174）。
    state_returns_stopped: AtomicBool,
    /// state の stopped 応答の終了コード（#4174）。
    state_exit_code: std::sync::atomic::AtomicI32,
    /// state の stopped 応答の終了検知時刻（UNIX ナノ秒。0 は未記録。#4174）。
    state_exited_at: std::sync::atomic::AtomicI64,
    /// 設定されていれば state はそのコードで失敗する（#4174）。
    fail_state: Mutex<Option<ErrorCode>>,
    /// true の間、state は保留する（観測の期限・競合の検証用。#4174）。
    hold_state: AtomicBool,
    /// state の呼び出し回数（#4174）。
    state_calls: std::sync::atomic::AtomicU64,
    /// ID ごとの stopped 応答（終了コード・終了検知時刻）。全体の切り替えより先に見る（#4175）。
    state_stopped_ids: Mutex<std::collections::HashMap<String, (i32, i64)>>,
    /// ID ごとの state の失敗（#4175）。
    fail_state_ids: Mutex<std::collections::HashMap<String, ErrorCode>>,
    /// start が受けた `StartRequest::log_path()`（CRI-2・SUP-4・#2671 の検証用）。
    start_log_paths: Mutex<Vec<Option<String>>>,
    /// ID ごとに state が報告するインスタンス識別子（無ければ報告しない。#4286 の検証用）。
    instances: Mutex<std::collections::HashMap<String, u64>>,
    /// 設定されていれば、create が報告するインスタンス識別子（同じ値を `instances` へも登録し、以後の state も
    /// 同じ値を返す。#4322 の検証用）。
    create_instance: Mutex<Option<u64>>,
    /// start が受けた `StartRequest::stdin()`（CRI-6・#4076 の検証用）。
    start_stdin_modes: Mutex<Vec<fandhe_container_core::traits::StdinMode>>,
    /// create が受けた予約 annotation `CRI_IMAGE_ID_ANNOTATION` の値（OCI-7・#2791 の検証用）。
    create_image_ids: Mutex<Vec<Option<String>>>,
    /// create が受けた予約 annotation `CRI_CDI_DEVICES_ANNOTATION` の値（GPU-2・#2774 の検証用）。
    create_cdi_devices: Mutex<Vec<Option<String>>>,
}

impl FakeRuntime {
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

struct Shared(Arc<FakeRuntime>);

impl ContainerRuntime for Shared {
    fn create(&self, r: &CreateRequest) -> Result<ContainerStatus, TraitError> {
        self.0.create_cdi_devices.lock().unwrap().push(
            r.annotations()
                .get(fandhe_container_cri::adapter::CRI_CDI_DEVICES_ANNOTATION)
                .map(str::to_owned),
        );
        self.0.create_image_ids.lock().unwrap().push(
            r.annotations()
                .get(fandhe_container_cri::adapter::CRI_IMAGE_ID_ANNOTATION)
                .map(str::to_owned),
        );
        self.0.calls.lock().unwrap().push(format!(
            "create {} {}",
            r.id().as_str(),
            r.bundle().display()
        ));
        while self.0.hold_create.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        if let Some(c) = *self.0.fail_create.lock().unwrap() {
            return Err(TraitError::new(c, "create failed"));
        }
        if self.0.returns_creating.load(Ordering::SeqCst) {
            return Ok(ContainerStatus::creating(r.id().clone()));
        }
        if self.0.create_returns_running.load(Ordering::SeqCst) {
            return Ok(ContainerStatus::running(r.id().clone(), None));
        }
        let status = ContainerStatus::created(r.id().clone(), None);
        if let Some(i) = *self.0.create_instance.lock().unwrap() {
            self.0
                .instances
                .lock()
                .unwrap()
                .insert(r.id().as_str().to_owned(), i);
            return Ok(status.with_instance(
                fandhe_container_core::traits::ContainerInstance::from_raw(i),
            ));
        }
        Ok(status)
    }
    fn start(&self, r: &StartRequest) -> Result<ContainerStatus, TraitError> {
        self.0
            .calls
            .lock()
            .unwrap()
            .push(format!("start {}", r.id().as_str()));
        self.0
            .start_log_paths
            .lock()
            .unwrap()
            .push(r.log_path().map(|p| p.as_str().to_owned()));
        self.0.start_stdin_modes.lock().unwrap().push(r.stdin());
        while self.0.hold_start.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        if let Some(c) = *self.0.fail_start.lock().unwrap() {
            return Err(TraitError::new(c, "start failed"));
        }
        if self.0.start_returns_creating.load(Ordering::SeqCst) {
            return Ok(ContainerStatus::creating(r.id().clone()));
        }
        if self.0.start_returns_stopped.load(Ordering::SeqCst) {
            let code = Some(self.0.start_exit_code.load(Ordering::SeqCst));
            if self.0.start_oom_killed.load(Ordering::SeqCst) {
                return Ok(ContainerStatus::stopped_with_reason(
                    r.id().clone(),
                    code,
                    TerminationReason::OomKilled,
                ));
            }
            let at = ExitTime::from_unix_nanos(self.0.start_exited_at.load(Ordering::SeqCst));
            return Ok(ContainerStatus::stopped_at(r.id().clone(), code, at));
        }
        if self.0.start_returns_created.load(Ordering::SeqCst) {
            return Ok(ContainerStatus::created(r.id().clone(), None));
        }
        Ok(ContainerStatus::running(
            r.id().clone(),
            std::num::NonZeroU32::new(4242),
        ))
    }
    fn kill(&self, _: &KillRequest) -> Result<ContainerStatus, TraitError> {
        Err(TraitError::new(ErrorCode::Unimplemented, "not used"))
    }
    fn stop(&self, r: &StopRequest) -> Result<ContainerStatus, TraitError> {
        self.0.stop_signals.lock().unwrap().push(r.signal().as_u8());
        self.0.calls.lock().unwrap().push(format!(
            "stop {} {}s",
            r.id().as_str(),
            r.grace().as_secs()
        ));
        while self.0.hold_stop.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        if let Some(c) = *self.0.fail_stop.lock().unwrap() {
            return Err(TraitError::new(c, "stop failed"));
        }
        if self.0.stop_returns_running.load(Ordering::SeqCst) {
            return Ok(ContainerStatus::running(r.id().clone(), None));
        }
        let code = Some(self.0.stop_exit_code.load(Ordering::SeqCst));
        if self.0.stop_oom_killed.load(Ordering::SeqCst) {
            return Ok(ContainerStatus::stopped_with_reason(
                r.id().clone(),
                code,
                TerminationReason::OomKilled,
            ));
        }
        let at = ExitTime::from_unix_nanos(self.0.stop_exited_at.load(Ordering::SeqCst));
        Ok(ContainerStatus::stopped_at(r.id().clone(), code, at))
    }
    fn delete(&self, r: &DeleteRequest) -> Result<DeleteResponse, TraitError> {
        self.0.calls.lock().unwrap().push(format!(
            "delete {} force={}",
            r.id().as_str(),
            r.force()
        ));
        while self.0.hold_delete.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        if let Some(c) = *self.0.fail_delete.lock().unwrap() {
            return Err(TraitError::new(c, "delete failed"));
        }
        if self.0.delete_ok.load(Ordering::SeqCst) {
            return Ok(DeleteResponse::new());
        }
        Err(TraitError::new(ErrorCode::Unimplemented, "not used"))
    }
    fn state(&self, r: &StateRequest) -> Result<ContainerStatus, TraitError> {
        let status = self.state_inner(r)?;
        Ok(
            match self.0.instances.lock().unwrap().get(r.id().as_str()) {
                Some(i) => status.with_instance(
                    fandhe_container_core::traits::ContainerInstance::from_raw(*i),
                ),
                None => status,
            },
        )
    }
}

impl Shared {
    fn state_inner(&self, r: &StateRequest) -> Result<ContainerStatus, TraitError> {
        self.0.state_calls.fetch_add(1, Ordering::SeqCst);
        while self.0.hold_state.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        if let Some(c) = self.0.fail_state_ids.lock().unwrap().get(r.id().as_str()) {
            return Err(TraitError::new(*c, "state failed"));
        }
        if let Some((code, at)) = self
            .0
            .state_stopped_ids
            .lock()
            .unwrap()
            .get(r.id().as_str())
        {
            return Ok(ContainerStatus::stopped_at(
                r.id().clone(),
                Some(*code),
                ExitTime::from_unix_nanos(*at),
            ));
        }
        if let Some(c) = *self.0.fail_state.lock().unwrap() {
            return Err(TraitError::new(c, "state failed"));
        }
        if self.0.state_returns_stopped.load(Ordering::SeqCst) {
            let code = Some(self.0.state_exit_code.load(Ordering::SeqCst));
            let at = ExitTime::from_unix_nanos(self.0.state_exited_at.load(Ordering::SeqCst));
            return Ok(ContainerStatus::stopped_at(r.id().clone(), code, at));
        }
        if self.0.state_creating.load(Ordering::SeqCst) {
            return Ok(ContainerStatus::creating(r.id().clone()));
        }
        if self.0.state_running.load(Ordering::SeqCst) {
            return Ok(ContainerStatus::running(r.id().clone(), None));
        }
        Ok(ContainerStatus::created(r.id().clone(), None))
    }
}

/// フェイクの bundle 供給元。
#[derive(Default)]
struct FakeBundles {
    calls: Mutex<Vec<String>>,
    /// prepare に渡った sandbox_config の hostname（登録記録の複製が渡ることの検証用。#2395）。
    sandbox_hostnames: Mutex<Vec<String>>,
    fail: AtomicBool,
    fail_release: AtomicBool,
    /// 設定されていれば prepare が報告する識別情報（#2771）。
    report_user: Mutex<Option<fandhe_container_cri::bundle::AppliedUser>>,
    /// 設定されていれば prepare が報告する解決済みの stop signal（#2771）。
    report_stop_signal: Mutex<Option<v1::Signal>>,
    /// 設定されていれば prepare が報告する解決済みイメージ（#2831）。
    report_image: Mutex<Option<fandhe_container_cri::bundle::ResolvedImage>>,
    /// true の間、prepare は保留する（RPC の期限切れ後の worker の打ち切りの検証用。#2899）。
    hold_prepare: AtomicBool,
    /// 保留明けの prepare が見た取り消しの旗の値（#2899）。
    cancel_seen: Mutex<Vec<bool>>,
    /// 0 でなければ `release_bounded` はこのミリ秒だけ遅く動く。5ms ごとに予算（期限・取り消しの旗）を見て、
    /// 尽きたら `release_cut` を記録して `Timeout` を返す（予算を守る遅い解放の模擬。#3142）。
    slow_release_ms: AtomicU64,
}

fn bundle_root() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(r"C:\bundles")
    } else {
        PathBuf::from("/bundles")
    }
}

impl BundleProvider for FakeBundles {
    fn prepare(&self, req: &BundleRequest<'_>) -> Result<PreparedBundle, CriError> {
        let (container_id, sandbox_id, config) = (req.container_id, req.sandbox_id, req.config);
        let name = config.metadata.as_ref().map(|m| m.name.as_str());
        self.sandbox_hostnames
            .lock()
            .unwrap()
            .push(req.sandbox_config.hostname.clone());
        self.calls.lock().unwrap().push(format!(
            "prepare {container_id} {sandbox_id} {}",
            name.unwrap_or("")
        ));
        while self.hold_prepare.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        if req.cancel.is_some() {
            self.cancel_seen
                .lock()
                .unwrap()
                .push(req.cancel.is_some_and(|c| c.load(Ordering::SeqCst)));
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(CriError::resource_exhausted("no space"));
        }
        let mut prepared = PreparedBundle::new(bundle_root().join(container_id));
        if let Some(u) = self.report_user.lock().unwrap().clone() {
            prepared = prepared.with_user(u);
        }
        if let Some(sig) = *self.report_stop_signal.lock().unwrap() {
            prepared = prepared.with_stop_signal(sig);
        }
        if let Some(i) = self.report_image.lock().unwrap().clone() {
            prepared = prepared.with_image(i);
        }
        Ok(prepared)
    }
    fn release_bounded(
        &self,
        container_id: &str,
        budget: &ReleaseBudget<'_>,
    ) -> Result<(), CriError> {
        let slow = self.slow_release_ms.load(Ordering::SeqCst);
        let started = std::time::Instant::now();
        while started.elapsed() < Duration::from_millis(slow) {
            if let Err(e) = budget.check() {
                self.calls
                    .lock()
                    .unwrap()
                    .push(format!("release_cut {container_id}"));
                return Err(e);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        self.release(container_id)
    }
    fn release(&self, container_id: &str) -> Result<(), CriError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("release {container_id}"));
        if self.fail_release.load(Ordering::SeqCst) {
            return Err(CriError::internal("release failed"));
        }
        Ok(())
    }
}

#[derive(Default)]
struct Collect(Mutex<Vec<CriOpSample>>);

impl CriOpRecorder for Collect {
    fn record_cri_op(&self, sample: &CriOpSample) {
        self.0.lock().unwrap().push(*sample);
    }
}

struct Harness {
    service: CriRuntimeService,
    runtime: Arc<FakeRuntime>,
    bundles: Arc<FakeBundles>,
    recorder: Arc<Collect>,
}

fn harness() -> Harness {
    let runtime = Arc::new(FakeRuntime::default());
    let bundles = Arc::new(FakeBundles::default());
    let recorder = Arc::new(Collect::default());
    let service = CriRuntimeService::with_recorder(recorder.clone()).with_runtime(
        RuntimeAdapter::new(Arc::new(Shared(runtime.clone()))),
        bundles.clone(),
    );
    Harness {
        service,
        runtime,
        bundles,
        recorder,
    }
}

async fn run_sandbox(service: &CriRuntimeService) -> String {
    let config = PodSandboxConfig {
        metadata: Some(PodSandboxMetadata {
            name: "pod".into(),
            uid: "uid-1".into(),
            namespace: "ns".into(),
            attempt: 0,
        }),
        ..Default::default()
    };
    RuntimeService::run_pod_sandbox(
        service,
        Request::new(v1::RunPodSandboxRequest {
            config: Some(config),
            runtime_handler: String::new(),
        }),
    )
    .await
    .expect("run sandbox")
    .into_inner()
    .pod_sandbox_id
}

fn container(name: &str) -> ContainerConfig {
    ContainerConfig {
        metadata: Some(ContainerMetadata {
            name: name.into(),
            attempt: 0,
        }),
        image: Some(ImageSpec {
            image: "busybox:1.36".into(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

async fn create(service: &CriRuntimeService, sandbox: &str, name: &str) -> Result<String, Status> {
    RuntimeService::create_container(
        service,
        Request::new(v1::CreateContainerRequest {
            pod_sandbox_id: sandbox.into(),
            config: Some(container(name)),
            sandbox_config: None,
        }),
    )
    .await
    .map(|r| r.into_inner().container_id)
}

async fn create_with_signal(
    service: &CriRuntimeService,
    sandbox: &str,
    name: &str,
    stop_signal: v1::Signal,
) -> Result<String, Status> {
    let mut config = container(name);
    config.stop_signal = stop_signal as i32;
    RuntimeService::create_container(
        service,
        Request::new(v1::CreateContainerRequest {
            pod_sandbox_id: sandbox.into(),
            config: Some(config),
            sandbox_config: None,
        }),
    )
    .await
    .map(|r| r.into_inner().container_id)
}

async fn start(service: &CriRuntimeService, id: &str) -> Result<(), Status> {
    RuntimeService::start_container(
        service,
        Request::new(v1::StartContainerRequest {
            container_id: id.into(),
        }),
    )
    .await
    .map(|_| ())
}

async fn status(service: &CriRuntimeService, id: &str) -> v1::ContainerStatus {
    RuntimeService::container_status(
        service,
        Request::new(v1::ContainerStatusRequest {
            container_id: id.into(),
            verbose: false,
        }),
    )
    .await
    .expect("status")
    .into_inner()
    .status
    .expect("status body")
}

async fn remove(service: &CriRuntimeService, id: &str) -> Result<(), Status> {
    RuntimeService::remove_container(
        service,
        Request::new(v1::RemoveContainerRequest {
            container_id: id.into(),
        }),
    )
    .await
    .map(|_| ())
}

async fn list_count(service: &CriRuntimeService) -> usize {
    RuntimeService::list_containers(
        service,
        Request::new(v1::ListContainersRequest { filter: None }),
    )
    .await
    .expect("list")
    .into_inner()
    .containers
    .len()
}

/// CRI-2: Create は bundle を用意して `ContainerRuntime::create` を呼び、Start は `start` を呼んで running にする。
#[tokio::test]
async fn task_59_2_create_and_start_reach_the_runtime() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "c").await.expect("create");
    assert_eq!(id.len(), 64);
    let bundle = bundle_root().join(&id);
    assert_eq!(
        h.bundles.calls.lock().unwrap().clone(),
        vec![format!("prepare {id} {sb} c")]
    );
    assert_eq!(
        h.runtime.calls(),
        vec![format!("create {id} {}", bundle.display())]
    );
    assert_eq!(
        status(&h.service, &id).await.state,
        S::ContainerCreated as i32
    );

    start(&h.service, &id).await.expect("start");
    assert_eq!(h.runtime.calls().last().unwrap(), &format!("start {id}"));
    let st = status(&h.service, &id).await;
    assert_eq!(st.state, S::ContainerRunning as i32);
    assert!(st.started_at > 0);
}

/// CRI-1・CRI-2（#2395）: bundle 供給元へ渡る sandbox_config は登録記録の値で、
/// CreateContainer 要求の `sandbox_config` に別の値が入っていても使われない。
#[tokio::test]
async fn cri_1_bundle_request_carries_registered_sandbox_config() {
    let h = harness();
    let mut cfg = PodSandboxConfig {
        metadata: Some(PodSandboxMetadata {
            name: "pod".into(),
            uid: "uid-9".into(),
            namespace: "ns".into(),
            attempt: 0,
        }),
        ..Default::default()
    };
    cfg.hostname = "registered-host".into();
    let sb = RuntimeService::run_pod_sandbox(
        &h.service,
        Request::new(v1::RunPodSandboxRequest {
            config: Some(cfg.clone()),
            runtime_handler: String::new(),
        }),
    )
    .await
    .expect("run sandbox")
    .into_inner()
    .pod_sandbox_id;
    cfg.hostname = "forged-host".into();
    RuntimeService::create_container(
        &h.service,
        Request::new(v1::CreateContainerRequest {
            pod_sandbox_id: sb,
            config: Some(container("c")),
            sandbox_config: Some(cfg),
        }),
    )
    .await
    .expect("create");
    assert_eq!(
        h.bundles.sandbox_hostnames.lock().unwrap().clone(),
        vec!["registered-host".to_owned()]
    );
}

/// ERR-3: create 失敗は実行層のコードへ写され、記録・重複キー・件数を巻き戻して再作成できる。
#[tokio::test]
async fn task_59_2_create_failure_is_rolled_back() {
    let h = harness();
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    let sb = run_sandbox(&h.service).await;
    for (code, expect) in [
        (ErrorCode::AlreadyExists, Code::AlreadyExists),
        (ErrorCode::Timeout, Code::DeadlineExceeded),
        (ErrorCode::Unavailable, Code::Unavailable),
    ] {
        *h.runtime.fail_create.lock().unwrap() = Some(code);
        let err = create(&h.service, &sb, "c").await.expect_err("create");
        assert_eq!(err.code(), expect);
        assert_eq!(list_count(&h.service).await, 0);
    }
    // 失敗のたびに bundle を解放している。
    let releases = h
        .bundles
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.starts_with("release "))
        .count();
    assert_eq!(releases, 3);
    // 同じ (name, attempt) で再作成できる。
    *h.runtime.fail_create.lock().unwrap() = None;
    create(&h.service, &sb, "c").await.expect("retry");
    assert_eq!(list_count(&h.service).await, 1);
}

/// ERR-3: bundle の用意に失敗したら実行層を呼ばず、記録を巻き戻す。
#[tokio::test]
async fn task_59_2_bundle_failure_skips_the_runtime() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    h.bundles.fail.store(true, Ordering::SeqCst);
    let err = create(&h.service, &sb, "c").await.expect_err("create");
    assert_eq!(err.code(), Code::ResourceExhausted);
    assert!(h.runtime.calls().is_empty());
    assert_eq!(list_count(&h.service).await, 0);
}

/// ERR-3・fail-closed: start 失敗は created のまま残り、再試行できる（記録上だけ running にしない）。
#[tokio::test]
async fn task_59_2_start_failure_keeps_created() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "c").await.expect("create");
    *h.runtime.fail_start.lock().unwrap() = Some(ErrorCode::FailedPrecondition);
    let err = start(&h.service, &id).await.expect_err("start");
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(
        status(&h.service, &id).await.state,
        S::ContainerCreated as i32
    );
    *h.runtime.fail_start.lock().unwrap() = None;
    start(&h.service, &id).await.expect("retry");
    assert_eq!(
        status(&h.service, &id).await.state,
        S::ContainerRunning as i32
    );
}

/// bundle の解放に失敗したら記録と件数枠を保持する（資源の追跡を失わない。CRI-2・REPAIR-5）。
#[tokio::test]
async fn task_59_2_release_failure_keeps_record() {
    let h = harness();
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    let sb = run_sandbox(&h.service).await;
    h.bundles.fail_release.store(true, Ordering::SeqCst);
    h.runtime
        .create_returns_running
        .store(true, Ordering::SeqCst);
    let err = create(&h.service, &sb, "c").await.expect_err("create");
    assert_eq!(err.code(), Code::Internal);
    assert_eq!(list_count(&h.service).await, 1);
}

/// 実行層が created 以外を返したら INTERNAL とし、記録を巻き戻して bundle を解放する（CRI-2）。
#[tokio::test]
async fn task_59_2_unexpected_create_state_releases_bundle() {
    let h = harness();
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    let sb = run_sandbox(&h.service).await;
    h.runtime
        .create_returns_running
        .store(true, Ordering::SeqCst);
    let err = create(&h.service, &sb, "c").await.expect_err("create");
    assert_eq!(err.code(), Code::Internal);
    assert_eq!(list_count(&h.service).await, 0);
    let releases = h
        .bundles
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.starts_with("release "))
        .count();
    assert_eq!(releases, 1);
}

/// 実行層が running 以外を返したら INTERNAL とし、created のまま残す。
#[tokio::test]
async fn task_59_2_unexpected_runtime_state_is_internal() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "c").await.expect("create");
    h.runtime
        .start_returns_created
        .store(true, Ordering::SeqCst);
    let err = start(&h.service, &id).await.expect_err("start");
    assert_eq!(err.code(), Code::Internal);
    assert_eq!(
        status(&h.service, &id).await.state,
        S::ContainerCreated as i32
    );
}

/// REPAIR-5・fail-closed: 応答不明の失敗（Timeout・Unavailable・Internal）は CONTAINER_UNKNOWN にし（CRI-2）、再 Start させない。
/// Stop・Remove 側の挙動は TASK-59.3 で接続済みのため `task_59_3_*` で検証する。
#[tokio::test]
async fn task_59_2_ambiguous_start_failure_marks_unknown() {
    for code in [
        ErrorCode::Timeout,
        ErrorCode::Unavailable,
        ErrorCode::Internal,
    ] {
        let h = harness();
        let sb = run_sandbox(&h.service).await;
        let id = create(&h.service, &sb, "c").await.expect("create");
        *h.runtime.fail_start.lock().unwrap() = Some(code);
        start(&h.service, &id).await.expect_err("start");
        assert_eq!(
            status(&h.service, &id).await.state,
            S::ContainerUnknown as i32
        );
        // 生存中かもしれないプロセスを終了済みとして公開しない(終了時刻・終了コード未設定)。
        let st = status(&h.service, &id).await;
        assert_eq!((st.finished_at, st.exit_code), (0, 0));
        *h.runtime.fail_start.lock().unwrap() = None;
        let err = start(&h.service, &id).await.expect_err("restart");
        assert_eq!(err.code(), Code::FailedPrecondition);
        let starts = h
            .runtime
            .calls()
            .iter()
            .filter(|c| c.starts_with("start "))
            .count();
        assert_eq!(starts, 1);
    }
}

/// CRI-1・REPAIR-3: Start の実行中の StopPodSandbox は TASK-59.3(停止の接続)まで拒否し、Start は running を確定する。
#[tokio::test]
async fn task_59_3_stop_sandbox_during_start_is_rejected() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "c").await.expect("create");
    h.runtime.hold_start.store(true, Ordering::SeqCst);
    let (first, stop) = tokio::join!(start(&h.service, &id), async {
        let r = stop_sb(&h.service, &sb).await;
        h.runtime.hold_start.store(false, Ordering::SeqCst);
        r
    });
    first.expect("start");
    assert_eq!(stop.expect_err("stop").code(), Code::FailedPrecondition);
    assert_eq!(
        status(&h.service, &id).await.state,
        S::ContainerRunning as i32
    );
}

/// 並行する Start は一方だけが実行層へ到達し、他方は FAILED_PRECONDITION。実行中の Remove も拒否する。
#[tokio::test]
async fn task_59_2_concurrent_start_reaches_runtime_once() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "c").await.expect("create");
    h.runtime.hold_start.store(true, Ordering::SeqCst);
    let (first, (second, removal)) = tokio::join!(start(&h.service, &id), async {
        let second = start(&h.service, &id).await;
        let removal = remove(&h.service, &id).await;
        h.runtime.hold_start.store(false, Ordering::SeqCst);
        (second, removal)
    });
    first.expect("first start");
    assert_eq!(second.expect_err("second").code(), Code::FailedPrecondition);
    assert_eq!(
        removal.expect_err("remove").code(),
        Code::FailedPrecondition
    );
    let starts = h
        .runtime
        .calls()
        .iter()
        .filter(|c| c.starts_with("start "))
        .count();
    assert_eq!(starts, 1);
    assert_eq!(
        status(&h.service, &id).await.state,
        S::ContainerRunning as i32
    );
}

/// 停止済み（notready）のサンドボックスへの Create は実行層を呼ばず FAILED_PRECONDITION。
/// Start 側は lib の `task_59_3_start_in_notready_sandbox_never_reaches_the_runtime` が検証する。
#[tokio::test]
async fn task_59_2_notready_sandbox_never_reaches_the_runtime() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    stop_sb(&h.service, &sb).await.expect("stop empty sandbox");
    assert_eq!(
        create(&h.service, &sb, "d")
            .await
            .expect_err("create")
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(h.runtime.calls().len(), 0);
    assert_eq!(h.bundles.calls.lock().unwrap().len(), 0);
}

/// REPAIR-4: 実行層経由でも全経路で 1 件ずつ記録し、コード名は期待どおり。
#[tokio::test]
async fn task_59_2_outcomes_are_recorded() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "c").await.expect("create");
    *h.runtime.fail_start.lock().unwrap() = Some(ErrorCode::Timeout);
    let _ = start(&h.service, &id).await;
    *h.runtime.fail_start.lock().unwrap() = None;
    let _ = start(&h.service, &id).await;
    let lines: Vec<_> = h
        .recorder
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|s| (s.kind().as_str(), code_name(s.code())))
        .filter(|(k, _)| k.contains("container"))
        .collect();
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines[0].1, "OK");
    assert_eq!(lines[1].1, "DEADLINE_EXCEEDED");
    // タイムアウトは結果不明のため unknown(CONTAINER_UNKNOWN)になり、再 Start は拒否される。
    assert_eq!(lines[2].1, "FAILED_PRECONDITION");
}

/// 未注入の `CriRuntimeService::new()` は従来どおりスタブ動作で、実行層を持たない。
#[tokio::test]
async fn task_59_2_without_runtime_keeps_stub_behavior() {
    let service = CriRuntimeService::new();
    let sb = run_sandbox(&service).await;
    let id = create(&service, &sb, "c").await.expect("create");
    start(&service, &id).await.expect("start");
    assert_eq!(
        status(&service, &id).await.state,
        S::ContainerRunning as i32
    );
}

/// 実行層が stopped を返したら created へ戻さず exited にし、再 Start を実行層へ届けない。
#[tokio::test]
async fn task_59_2_stopped_start_response_marks_exited() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "c").await.expect("create");
    h.runtime
        .start_returns_stopped
        .store(true, Ordering::SeqCst);
    start(&h.service, &id).await.expect_err("start");
    let st = status(&h.service, &id).await;
    assert_eq!(
        (st.state, st.exit_code, st.reason.as_str()),
        (S::ContainerExited as i32, 0, "Completed")
    );
    h.runtime
        .start_returns_stopped
        .store(false, Ordering::SeqCst);
    let err = start(&h.service, &id).await.expect_err("restart");
    assert_eq!(err.code(), Code::FailedPrecondition);
    let starts = h
        .runtime
        .calls()
        .iter()
        .filter(|c| c.starts_with("start "))
        .count();
    assert_eq!(starts, 1);
}

/// 実行層の応答が期限を超えたら DEADLINE_EXCEEDED。worker は最後まで走って記録を確定する（REPAIR-5）。
#[tokio::test]
async fn task_59_2_start_timeout_is_bounded_and_worker_finalizes() {
    let h = harness();
    let service = h.service.with_runtime_timeout(Duration::from_millis(50));
    let sb = run_sandbox(&service).await;
    let id = create(&service, &sb, "c").await.expect("create");
    h.runtime.hold_start.store(true, Ordering::SeqCst);
    let err = start(&service, &id).await.expect_err("start");
    assert_eq!(err.code(), Code::DeadlineExceeded);
    // worker が終わるまでは in_flight のまま（再 Start・Remove は拒否される）。
    assert_eq!(
        start(&service, &id).await.expect_err("restart").code(),
        Code::FailedPrecondition
    );
    h.runtime.hold_start.store(false, Ordering::SeqCst);
    for _ in 0..500 {
        if status(&service, &id).await.state == S::ContainerRunning as i32 {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("worker did not finalize the record");
}

/// Create が期限超過しても、実行層の処理中は bundle を解放せず、worker の完了後に巻き戻す。
#[tokio::test]
async fn task_59_2_create_timeout_defers_release_until_worker_finishes() {
    let h = harness();
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    let service = h.service.with_runtime_timeout(Duration::from_millis(50));
    let sb = run_sandbox(&service).await;
    h.runtime.hold_create.store(true, Ordering::SeqCst);
    h.runtime
        .fail_create
        .lock()
        .unwrap()
        .replace(ErrorCode::Internal);
    let err = create(&service, &sb, "c").await.expect_err("create");
    assert_eq!(err.code(), Code::DeadlineExceeded);
    assert!(
        !h.bundles
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("release ")),
        "release must wait for the worker"
    );
    h.runtime.hold_create.store(false, Ordering::SeqCst);
    for _ in 0..500 {
        let released = h
            .bundles
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("release "));
        if released && list_count(&service).await == 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("worker did not roll back");
}

/// REPAIR-5・CRI-2（#2899）: bundle 用意の途中で RPC が期限切れになると、worker は後続の create へ進まず、
/// bundle を解放して記録を除去する。prepare は取り消しの旗が立った状態を観測する。
#[tokio::test]
async fn repair5_create_timeout_during_prepare_stops_worker_before_dispatch() {
    let h = harness();
    let service = h.service.with_runtime_timeout(Duration::from_millis(50));
    let sb = run_sandbox(&service).await;
    h.bundles.hold_prepare.store(true, Ordering::SeqCst);
    let err = create(&service, &sb, "c").await.expect_err("create");
    assert_eq!(err.code(), Code::DeadlineExceeded);
    h.bundles.hold_prepare.store(false, Ordering::SeqCst);
    for _ in 0..500 {
        if released(&h.bundles) == 1 && list_count(&service).await == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(released(&h.bundles), 1);
    assert_eq!(list_count(&service).await, 0);
    assert_eq!(h.bundles.cancel_seen.lock().unwrap().clone(), vec![true]);
    assert_eq!(
        h.runtime.calls(),
        Vec::<String>::new(),
        "the runtime layer must never be reached"
    );
}

/// REPAIR-5・CRI-2（#2899）: RPC の future が破棄されても（kubelet の取り消し）、dispatch 前の worker は
/// 後続へ進まない。
#[tokio::test]
async fn repair5_create_future_drop_during_prepare_stops_worker_before_dispatch() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    h.bundles.hold_prepare.store(true, Ordering::SeqCst);
    let fut = create(&h.service, &sb, "c");
    let timed = tokio::time::timeout(Duration::from_millis(50), fut).await;
    assert!(timed.is_err(), "the create future must still be pending");
    h.bundles.hold_prepare.store(false, Ordering::SeqCst);
    for _ in 0..500 {
        if released(&h.bundles) == 1 && list_count(&h.service).await == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(released(&h.bundles), 1);
    assert_eq!(list_count(&h.service).await, 0);
    assert_eq!(h.runtime.calls(), Vec::<String>::new());
}

fn released(b: &FakeBundles) -> usize {
    b.calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.starts_with("release "))
        .count()
}

fn release_count(h: &Harness) -> usize {
    h.bundles
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.starts_with("release "))
        .count()
}

/// REPAIR-5: 結果不明の create 失敗で削除完了を確認できなければ、記録（unknown）と bundle を保持する。
#[tokio::test]
async fn task_59_2_ambiguous_create_failure_retains_record_and_bundle() {
    for code in [
        ErrorCode::Timeout,
        ErrorCode::Unavailable,
        ErrorCode::Internal,
    ] {
        let h = harness();
        let sb = run_sandbox(&h.service).await;
        *h.runtime.fail_create.lock().unwrap() = Some(code);
        create(&h.service, &sb, "c").await.expect_err("create");
        // 削除を確認できない（delete は Unimplemented）ため、追跡情報と bundle を失わせない。
        assert_eq!(list_count(&h.service).await, 1);
        assert_eq!(release_count(&h), 0);
        assert!(h.runtime.calls().iter().any(|c| c.starts_with("delete ")));
    }
}

/// 確定失敗（実行層が処理前に拒否）は delete を試さず全解放する。
#[tokio::test]
async fn task_59_2_definite_create_failure_skips_remove_and_releases() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    *h.runtime.fail_create.lock().unwrap() = Some(ErrorCode::InvalidArgument);
    create(&h.service, &sb, "c").await.expect_err("create");
    assert_eq!(list_count(&h.service).await, 0);
    assert_eq!(release_count(&h), 1);
    assert!(!h.runtime.calls().iter().any(|c| c.starts_with("delete ")));
}

/// created 以外の応答のあと delete が失敗したら、実行層に残った資源の追跡のため記録と bundle を保持する。
#[tokio::test]
async fn task_59_2_unexpected_create_state_with_failed_remove_retains() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    h.runtime
        .create_returns_running
        .store(true, Ordering::SeqCst);
    let err = create(&h.service, &sb, "c").await.expect_err("create");
    assert_eq!(err.code(), Code::Internal);
    assert_eq!(list_count(&h.service).await, 1);
    assert_eq!(release_count(&h), 0);
}

/// REPAIR-5: 実行層がハングして blocking pool が埋まっても、期限で DEADLINE_EXCEEDED を返す。
#[test]
fn task_59_2_timeout_does_not_depend_on_blocking_pool() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .expect("runtime");
    rt.block_on(async {
        let h = harness();
        let service = h.service.with_runtime_timeout(Duration::from_millis(100));
        let sb = run_sandbox(&service).await;
        // blocking pool の唯一のスレッドを塞ぐ。
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let blocker = tokio::task::spawn_blocking(move || {
            while !stop2.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        h.runtime.hold_create.store(true, Ordering::SeqCst);
        let started = std::time::Instant::now();
        let err = create(&service, &sb, "c").await.expect_err("create");
        assert_eq!(err.code(), Code::DeadlineExceeded);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "must return near the deadline"
        );
        h.runtime.hold_create.store(false, Ordering::SeqCst);
        stop.store(true, Ordering::SeqCst);
        blocker.await.expect("blocker");
    });
}

/// REPAIR-5: Start の FailedPrecondition でも state が Created 以外なら結果不明として unknown にする。
#[tokio::test]
async fn task_59_2_start_precondition_failure_with_non_created_state_marks_unknown() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "c").await.expect("create");
    *h.runtime.fail_start.lock().unwrap() = Some(ErrorCode::FailedPrecondition);
    h.runtime.state_running.store(true, Ordering::SeqCst);
    start(&h.service, &id).await.expect_err("start");
    assert_eq!(
        status(&h.service, &id).await.state,
        S::ContainerUnknown as i32
    );
}

/// REPAIR-5: 後始末の delete が止まっても、期限で打ち切って in_flight を解く。
#[tokio::test]
async fn task_59_2_hung_cleanup_delete_is_bounded() {
    let h = harness();
    let service = h.service.with_runtime_timeout(Duration::from_millis(100));
    let sb = run_sandbox(&service).await;
    *h.runtime.fail_create.lock().unwrap() = Some(ErrorCode::Internal);
    h.runtime.hold_delete.store(true, Ordering::SeqCst);
    create(&service, &sb, "c").await.expect_err("create");
    // delete は止まったままでも、worker が期限で打ち切って記録を unknown にして in_flight を解く。
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let id = loop {
        let resp = RuntimeService::list_containers(
            &service,
            Request::new(v1::ListContainersRequest::default()),
        )
        .await
        .expect("list")
        .into_inner();
        if let Some(c) = resp.containers.first()
            && c.state == S::ContainerUnknown as i32
        {
            break c.id.clone();
        }
        assert!(std::time::Instant::now() < deadline, "worker must finish");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(
        status(&service, &id).await.state,
        S::ContainerUnknown as i32
    );
    h.runtime.hold_delete.store(false, Ordering::SeqCst);
}

async fn stop_c(service: &CriRuntimeService, id: &str) -> Result<(), Status> {
    RuntimeService::stop_container(
        service,
        Request::new(v1::StopContainerRequest {
            container_id: id.into(),
            timeout: 0,
        }),
    )
    .await
    .map(|_| ())
}

async fn stop_sb(service: &CriRuntimeService, id: &str) -> Result<(), Status> {
    RuntimeService::stop_pod_sandbox(
        service,
        Request::new(v1::StopPodSandboxRequest {
            pod_sandbox_id: id.into(),
        }),
    )
    .await
    .map(|_| ())
}

/// CRI-1・REPAIR-3: Create 実行中(in_flight)の sandbox の停止も拒否する(停止後に create が完了する競合の防止)。
#[tokio::test]
async fn task_59_3_stop_sandbox_during_create_is_rejected() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    h.runtime.hold_create.store(true, Ordering::SeqCst);
    let (created, stop) = tokio::join!(create(&h.service, &sb, "c"), async {
        let r = stop_sb(&h.service, &sb).await;
        h.runtime.hold_create.store(false, Ordering::SeqCst);
        r
    });
    created.expect("create");
    assert_eq!(stop.unwrap_err().code(), Code::FailedPrecondition);
}

/// CRI-1: 実行層未接続の経路は従来どおり記録上の停止が成功する。
#[tokio::test]
async fn task_59_3_without_runtime_stop_still_succeeds() {
    let service = CriRuntimeService::new();
    let sb = run_sandbox(&service).await;
    let id = create(&service, &sb, "c").await.expect("create");
    start(&service, &id).await.expect("start");
    stop_c(&service, &id).await.expect("stop container");
    assert_eq!(status(&service, &id).await.state, S::ContainerExited as i32);
    stop_sb(&service, &sb).await.expect("stop sandbox");
}

/// CRI-2・REPAIR-5: create が creating を返しても作成完了とは見なさない。CreateContainer は INTERNAL で
/// 失敗し、Start は実行層へ届かない（資源は削除を確認して解放する）。
#[tokio::test]
async fn cri_2_repair_5_create_returning_creating_is_not_complete() {
    let h = harness();
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    h.runtime.returns_creating.store(true, Ordering::SeqCst);
    let sb = run_sandbox(&h.service).await;
    let err = create(&h.service, &sb, "c").await.expect_err("create");
    assert_eq!(err.code(), Code::Internal);
    assert_eq!(list_count(&h.service).await, 0);
    assert!(h.runtime.calls().iter().all(|c| !c.starts_with("start ")));
}

/// CRI-2・REPAIR-5: start 失敗後の状態照会が creating でも「created のまま」と確定せず、unknown にする。
#[tokio::test]
async fn cri_2_repair_5_start_failure_with_creating_state_is_not_definite() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "c").await.expect("create");
    *h.runtime.fail_start.lock().unwrap() = Some(ErrorCode::FailedPrecondition);
    h.runtime.state_creating.store(true, Ordering::SeqCst);
    start(&h.service, &id).await.expect_err("start");
    assert_eq!(
        status(&h.service, &id).await.state,
        S::ContainerUnknown as i32
    );
}

/// CRI-2・REPAIR-5: start が creating を返しても created へ戻さず unknown にする。
#[tokio::test]
async fn cri_2_repair_5_start_returning_creating_marks_unknown() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "c").await.expect("create");
    h.runtime
        .start_returns_creating
        .store(true, Ordering::SeqCst);
    assert_eq!(
        start(&h.service, &id).await.expect_err("start").code(),
        Code::Internal
    );
    assert_eq!(
        status(&h.service, &id).await.state,
        S::ContainerUnknown as i32
    );
}

// ---- TASK-59.3（#439）: Stop・Remove の実行層への接続 ----

async fn stop_t(service: &CriRuntimeService, id: &str, timeout: i64) -> Result<(), Status> {
    RuntimeService::stop_container(
        service,
        Request::new(v1::StopContainerRequest {
            container_id: id.into(),
            timeout,
        }),
    )
    .await
    .map(|_| ())
}

async fn remove_sb(service: &CriRuntimeService, id: &str) -> Result<(), Status> {
    RuntimeService::remove_pod_sandbox(
        service,
        Request::new(v1::RemovePodSandboxRequest {
            pod_sandbox_id: id.into(),
        }),
    )
    .await
    .map(|_| ())
}

async fn running_container(h: &Harness, sb: &str, name: &str) -> String {
    let id = create(&h.service, sb, name).await.expect("create");
    start(&h.service, &id).await.expect("start");
    id
}

async fn state_of(service: &CriRuntimeService, id: &str) -> i32 {
    status(service, id).await.state
}

/// bundle 供給元の release 呼び出し回数。
fn count_releases(h: &Harness) -> usize {
    h.bundles
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.starts_with("release "))
        .count()
}

fn count_calls(h: &Harness, prefix: &str) -> usize {
    h.runtime
        .calls()
        .iter()
        .filter(|c| c.starts_with(prefix))
        .count()
}

/// worker の終了後に unknown になるまで待つ（期限超過の後始末の検証用）。
async fn wait_unknown(service: &CriRuntimeService, id: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while state_of(service, id).await != S::ContainerUnknown as i32 {
        assert!(std::time::Instant::now() < deadline, "worker must finish");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// CRI-2: StopContainer は ContainerRuntime::stop（猶予つき）へ届き、exited と終了時刻を記録する。
#[tokio::test]
async fn task_59_3_stop_container_reaches_runtime_and_marks_exited() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "c").await;
    stop_t(&h.service, &id, 5).await.expect("stop");
    assert_eq!(h.runtime.calls().last().unwrap(), &format!("stop {id} 5s"));
    let st = status(&h.service, &id).await;
    assert_eq!(st.state, S::ContainerExited as i32);
    assert!(st.finished_at > 0);
}

/// CRI-2: exited への再 Stop は冪等で実行層を呼ばない。
#[tokio::test]
async fn task_59_3_stop_exited_is_idempotent_without_runtime_call() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "c").await;
    stop_t(&h.service, &id, 0).await.expect("stop");
    stop_t(&h.service, &id, 0).await.expect("stop again");
    assert_eq!(count_calls(&h, "stop "), 1);
}

/// CRI-2・ERR-3・#2032: created の Stop は成功し、実行層を呼ばず状態も変えない。
#[tokio::test]
async fn task_59_3_stop_created_succeeds_without_runtime_call() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "c").await.expect("create");
    stop_t(&h.service, &id, 0).await.expect("stop created");
    assert_eq!(count_calls(&h, "stop "), 0);
    assert_eq!(state_of(&h.service, &id).await, S::ContainerCreated as i32);
}

/// CRI-2・ERR-3: 24 時間超の timeout は仮登録の前に拒否する。
#[tokio::test]
async fn task_59_3_oversized_timeout_is_rejected() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let rid = running_container(&h, &sb, "r").await;
    assert_eq!(
        stop_t(&h.service, &rid, 24 * 60 * 60 + 1)
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(count_calls(&h, "stop "), 0);
    assert_eq!(state_of(&h.service, &rid).await, S::ContainerRunning as i32);
    // 上限ちょうどは受理される。
    stop_t(&h.service, &rid, 24 * 60 * 60).await.expect("stop");
    assert_eq!(count_calls(&h, "stop "), 1);
}

/// REPAIR-5: 確定失敗は running のまま、結果不明は unknown。unknown からの再 Stop で exited に回復できる。
#[tokio::test]
async fn task_59_3_stop_failure_classification_and_recovery() {
    for code in [ErrorCode::FailedPrecondition, ErrorCode::PermissionDenied] {
        let h = harness();
        let sb = run_sandbox(&h.service).await;
        let id = running_container(&h, &sb, "c").await;
        *h.runtime.fail_stop.lock().unwrap() = Some(code);
        stop_t(&h.service, &id, 0).await.expect_err("stop");
        assert_eq!(state_of(&h.service, &id).await, S::ContainerRunning as i32);
    }
    for code in [
        ErrorCode::Timeout,
        ErrorCode::Unavailable,
        ErrorCode::Internal,
    ] {
        let h = harness();
        let sb = run_sandbox(&h.service).await;
        let id = running_container(&h, &sb, "c").await;
        *h.runtime.fail_stop.lock().unwrap() = Some(code);
        stop_t(&h.service, &id, 0).await.expect_err("stop");
        let st = status(&h.service, &id).await;
        assert_eq!(st.state, S::ContainerUnknown as i32);
        assert_eq!(st.finished_at, 0);
        *h.runtime.fail_stop.lock().unwrap() = None;
        stop_t(&h.service, &id, 0).await.expect("retry");
        assert_eq!(state_of(&h.service, &id).await, S::ContainerExited as i32);
    }
}

/// CRI-2: 実行層にコンテナが無い（NOT_FOUND）なら exited に確定する。想定外の応答（running）は unknown。
#[tokio::test]
async fn task_59_3_stop_not_found_exits_and_unexpected_state_is_unknown() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "c").await;
    *h.runtime.fail_stop.lock().unwrap() = Some(ErrorCode::NotFound);
    stop_t(&h.service, &id, 0).await.expect("stop");
    assert_eq!(state_of(&h.service, &id).await, S::ContainerExited as i32);

    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "c").await;
    h.runtime.stop_returns_running.store(true, Ordering::SeqCst);
    let err = stop_t(&h.service, &id, 0).await.unwrap_err();
    assert_eq!(err.code(), Code::Internal);
    assert_eq!(state_of(&h.service, &id).await, S::ContainerUnknown as i32);
}

/// CRI-2: RemoveContainer は delete(force) → bundle 解放の順に呼び、記録と枠と名前キーを解放する。
#[tokio::test]
async fn task_59_3_remove_container_deletes_with_force_and_releases_bundle() {
    let h = harness();
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "c").await;
    remove(&h.service, &id).await.expect("remove");
    assert_eq!(
        h.runtime.calls().last().unwrap(),
        &format!("delete {id} force=true")
    );
    assert_eq!(
        h.bundles.calls.lock().unwrap().last().unwrap(),
        &format!("release {id}")
    );
    assert_eq!(list_count(&h.service).await, 0);
    // 名前キーと件数枠が解放され、同じ (name, attempt) で作り直せる。
    create(&h.service, &sb, "c").await.expect("recreate");
    // 未知 ID は冪等に成功する。
    remove(&h.service, &id).await.expect("idempotent");
}

/// REPAIR-5: delete の確定失敗は記録を保持し、結果不明は unknown で保持する。再試行で削除できる。
#[tokio::test]
async fn task_59_3_remove_failure_retains_record_and_retry_succeeds() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "c").await;
    // delete_ok が偽のとき delete は Unimplemented（確定失敗）。
    assert_eq!(
        remove(&h.service, &id).await.unwrap_err().code(),
        Code::Unimplemented
    );
    assert_eq!(state_of(&h.service, &id).await, S::ContainerRunning as i32);
    assert_eq!(count_releases(&h), 0);
    assert_eq!(list_count(&h.service).await, 1);
    // 結果不明（INTERNAL）は unknown で保持する。
    *h.runtime.fail_delete.lock().unwrap() = Some(ErrorCode::Internal);
    assert_eq!(
        remove(&h.service, &id).await.unwrap_err().code(),
        Code::Internal
    );
    assert_eq!(state_of(&h.service, &id).await, S::ContainerUnknown as i32);
    assert_eq!(count_releases(&h), 0);
    // unknown からの再試行で削除できる。
    *h.runtime.fail_delete.lock().unwrap() = None;
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    remove(&h.service, &id).await.expect("retry");
    assert_eq!(list_count(&h.service).await, 0);
    assert_eq!(count_releases(&h), 1);
}

/// REPAIR-5: bundle の解放に失敗したら記録を保持し、再試行で解放できる。
#[tokio::test]
async fn task_59_3_remove_release_failure_retains_record() {
    let h = harness();
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "c").await;
    h.bundles.fail_release.store(true, Ordering::SeqCst);
    assert_eq!(
        remove(&h.service, &id).await.unwrap_err().code(),
        Code::Internal
    );
    assert_eq!(list_count(&h.service).await, 1);
    h.bundles.fail_release.store(false, Ordering::SeqCst);
    remove(&h.service, &id).await.expect("retry");
    assert_eq!(list_count(&h.service).await, 0);
}

/// CRI-2: 実行層に既にコンテナが無い（delete が NOT_FOUND）なら削除済みとして bundle を解放し記録を除去する。
#[tokio::test]
async fn task_59_3_remove_not_found_from_runtime_is_removed() {
    let h = harness();
    *h.runtime.fail_delete.lock().unwrap() = Some(ErrorCode::NotFound);
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "c").await.expect("create");
    remove(&h.service, &id).await.expect("remove");
    assert_eq!(list_count(&h.service).await, 0);
    assert_eq!(count_releases(&h), 1);
}

/// CRI-2: 実行中の Stop・Remove・Start・親 sandbox の操作は FAILED_PRECONDITION で、実行層へは 1 回だけ届く。
#[tokio::test]
async fn task_59_3_concurrent_operations_during_stop_are_rejected() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "c").await;
    h.runtime.hold_stop.store(true, Ordering::SeqCst);
    let (first, others) = tokio::join!(stop_t(&h.service, &id, 0), async {
        let codes = [
            stop_t(&h.service, &id, 0).await.unwrap_err().code(),
            remove(&h.service, &id).await.unwrap_err().code(),
            start(&h.service, &id).await.unwrap_err().code(),
            stop_sb(&h.service, &sb).await.unwrap_err().code(),
            remove_sb(&h.service, &sb).await.unwrap_err().code(),
        ];
        h.runtime.hold_stop.store(false, Ordering::SeqCst);
        codes
    });
    first.expect("stop");
    assert_eq!(others, [Code::FailedPrecondition; 5]);
    assert_eq!(count_calls(&h, "stop "), 1);
    assert_eq!(count_calls(&h, "delete "), 0);
    assert_eq!(state_of(&h.service, &id).await, S::ContainerExited as i32);
}

/// REPAIR-5: stop が止まっても期限（runtime_timeout + 猶予）で DEADLINE_EXCEEDED を返し、worker の終了後に unknown になる。
#[tokio::test]
async fn task_59_3_stop_timeout_is_bounded_and_worker_finalizes() {
    let h = harness();
    let service = h.service.with_runtime_timeout(Duration::from_millis(100));
    let sb = run_sandbox(&service).await;
    let id = create(&service, &sb, "c").await.expect("create");
    start(&service, &id).await.expect("start");
    h.runtime.hold_stop.store(true, Ordering::SeqCst);
    *h.runtime.fail_stop.lock().unwrap() = Some(ErrorCode::Internal);
    let started = std::time::Instant::now();
    let err = stop_t(&service, &id, 0).await.unwrap_err();
    assert_eq!(err.code(), Code::DeadlineExceeded);
    assert!(started.elapsed() < Duration::from_secs(10));
    // 保留を解くと worker は結果不明（INTERNAL）で終わり、記録は unknown で残る。
    h.runtime.hold_stop.store(false, Ordering::SeqCst);
    wait_unknown(&service, &id).await;
    *h.runtime.fail_stop.lock().unwrap() = None;
    stop_t(&service, &id, 0).await.expect("recover");
    assert_eq!(state_of(&service, &id).await, S::ContainerExited as i32);
}

/// CRI-2: StopPodSandbox は配下の running を猶予 0 で停止して notready にする。created も停止して exited にし（init を持ちうる）、停止後の Create は拒否する。
#[tokio::test]
async fn task_59_3_stop_sandbox_stops_runtime_containers() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let run_id = running_container(&h, &sb, "r").await;
    let created_id = create(&h.service, &sb, "c").await.expect("create");
    stop_sb(&h.service, &sb).await.expect("stop sandbox");
    assert!(h.runtime.calls().contains(&format!("stop {run_id} 0s")));
    assert!(h.runtime.calls().contains(&format!("stop {created_id} 0s")));
    assert_eq!(count_calls(&h, "stop "), 2);
    assert_eq!(
        state_of(&h.service, &run_id).await,
        S::ContainerExited as i32
    );
    assert_eq!(
        state_of(&h.service, &created_id).await,
        S::ContainerExited as i32
    );
    assert_eq!(
        create(&h.service, &sb, "d").await.unwrap_err().code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        start(&h.service, &created_id).await.unwrap_err().code(),
        Code::FailedPrecondition
    );
    // 冪等: 再呼び出しは実行層を呼ばない。
    stop_sb(&h.service, &sb).await.expect("again");
    assert_eq!(count_calls(&h, "stop "), 2);
}

/// CRI-2: StopPodSandbox の一部失敗は最初のエラーを返し、再呼び出しで残りを再試行できる。
#[tokio::test]
async fn task_59_3_stop_sandbox_partial_failure_is_retryable() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "r").await;
    *h.runtime.fail_stop.lock().unwrap() = Some(ErrorCode::Unavailable);
    assert_eq!(
        stop_sb(&h.service, &sb).await.unwrap_err().code(),
        Code::Unavailable
    );
    assert_eq!(state_of(&h.service, &id).await, S::ContainerUnknown as i32);
    *h.runtime.fail_stop.lock().unwrap() = None;
    stop_sb(&h.service, &sb).await.expect("retry");
    assert_eq!(state_of(&h.service, &id).await, S::ContainerExited as i32);
}

/// CRI-2: RemovePodSandbox は配下を全件 delete(force) と bundle 解放で回収してから sandbox を除去する。
#[tokio::test]
async fn task_59_3_remove_sandbox_deletes_all_runtime_containers() {
    let h = harness();
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    let sb = run_sandbox(&h.service).await;
    let a = running_container(&h, &sb, "a").await;
    let b = create(&h.service, &sb, "b").await.expect("create");
    remove_sb(&h.service, &sb).await.expect("remove sandbox");
    let calls = h.runtime.calls();
    assert!(calls.contains(&format!("delete {a} force=true")));
    assert!(calls.contains(&format!("delete {b} force=true")));
    assert_eq!(count_calls(&h, "delete "), 2);
    assert_eq!(count_releases(&h), 2);
    assert_eq!(list_count(&h.service).await, 0);
    let err = RuntimeService::pod_sandbox_status(
        &h.service,
        Request::new(v1::PodSandboxStatusRequest {
            pod_sandbox_id: sb.clone(),
            verbose: false,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
}

/// CRI-2: delete が失敗したら sandbox と記録を保持し、復旧後の再呼び出しで除去できる。
#[tokio::test]
async fn task_59_3_remove_sandbox_failure_retains_sandbox() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    running_container(&h, &sb, "a").await;
    assert_eq!(
        remove_sb(&h.service, &sb).await.unwrap_err().code(),
        Code::Unimplemented
    );
    assert_eq!(list_count(&h.service).await, 1);
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    remove_sb(&h.service, &sb).await.expect("retry");
    assert_eq!(list_count(&h.service).await, 0);
}

/// REPAIR-5・fail-closed: Create の結果不明（unknown）の記録も、Start は拒否したまま Stop・Remove は実行層へ届く。
#[tokio::test]
async fn task_59_3_ambiguous_create_is_recoverable_via_stop_and_remove() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    *h.runtime.fail_create.lock().unwrap() = Some(ErrorCode::Timeout);
    create(&h.service, &sb, "c").await.expect_err("create");
    let id = RuntimeService::list_containers(
        &h.service,
        Request::new(v1::ListContainersRequest::default()),
    )
    .await
    .expect("list")
    .into_inner()
    .containers[0]
        .id
        .clone();
    let st = status(&h.service, &id).await;
    assert_eq!(
        (st.state, st.finished_at, st.exit_code),
        (S::ContainerUnknown as i32, 0, 0)
    );
    assert_eq!(
        start(&h.service, &id).await.unwrap_err().code(),
        Code::FailedPrecondition
    );
    // delete が失敗する間は記録を保持する。
    assert_eq!(
        remove(&h.service, &id).await.unwrap_err().code(),
        Code::Unimplemented
    );
    assert_eq!(list_count(&h.service).await, 1);
    stop_t(&h.service, &id, 0).await.expect("stop");
    assert_eq!(state_of(&h.service, &id).await, S::ContainerExited as i32);
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    remove(&h.service, &id).await.expect("remove");
    assert_eq!(list_count(&h.service).await, 0);
}

/// REPAIR-4: 実行層経由の 4 RPC も結果を 1 件ずつ記録する。
#[tokio::test]
async fn task_59_3_outcomes_are_recorded() {
    let h = harness();
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "c").await;
    stop_t(&h.service, &id, 0).await.expect("stop");
    remove(&h.service, &id).await.expect("remove");
    stop_sb(&h.service, &sb).await.expect("stop sb");
    remove_sb(&h.service, &sb).await.expect("remove sb");
    let samples = h.recorder.0.lock().unwrap().clone();
    let names: Vec<_> = samples.iter().map(|s| code_name(s.code())).collect();
    // run, create, start, stop, remove, stop sb, remove sb: すべて OK。
    assert_eq!(names, vec!["OK"; 7]);
}

/// CRI-2・TASK-59.3: 実行層の Stop 応答の終了コード（137）が ContainerStatus.exit_code に反映される
/// （StopContainer・StopPodSandbox の両経路）。
#[tokio::test]
async fn task_59_3_stop_exit_code_is_reflected_in_status() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "c").await.expect("create");
    start(&h.service, &id).await.expect("start");
    h.runtime.stop_exit_code.store(137, Ordering::SeqCst);
    stop_c(&h.service, &id).await.expect("stop container");
    let st = status(&h.service, &id).await;
    assert_eq!(
        (st.state, st.exit_code, st.reason.as_str()),
        (S::ContainerExited as i32, 137, "Error")
    );

    let id2 = create(&h.service, &sb, "d").await.expect("create");
    start(&h.service, &id2).await.expect("start");
    h.runtime.stop_exit_code.store(143, Ordering::SeqCst);
    stop_sb(&h.service, &sb).await.expect("stop sandbox");
    let st = status(&h.service, &id2).await;
    assert_eq!(
        (st.state, st.exit_code, st.reason.as_str()),
        (S::ContainerExited as i32, 143, "Error")
    );
}

/// CRI-2・CORE-4: 実行層が OOM の停止を報告したら reason は `OOMKilled`（Stop・StopPodSandbox の経路。終了コード 0 でも OOMKilled）。message は REPAIR-3 のスタブで空。image_ref・image_id・user は報告の無い経路では空（#2831）。
#[tokio::test]
async fn cri_2_oom_killed_is_reflected_in_reason() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;

    let id = running_container(&h, &sb, "c").await;
    h.runtime.stop_exit_code.store(137, Ordering::SeqCst);
    h.runtime.stop_oom_killed.store(true, Ordering::SeqCst);
    stop_c(&h.service, &id).await.expect("stop container");
    let st = status(&h.service, &id).await;
    assert_eq!(
        (st.state, st.exit_code, st.reason.as_str()),
        (S::ContainerExited as i32, 137, "OOMKilled")
    );
    assert_eq!(
        (
            st.message.as_str(),
            st.image_ref.as_str(),
            st.image_id.as_str()
        ),
        ("", "", "")
    );
    assert_eq!(st.user, None);

    // 終了コード 0 でも OOM の報告があれば OOMKilled。StopPodSandbox の経路。
    let id2 = running_container(&h, &sb, "d").await;
    h.runtime.stop_exit_code.store(0, Ordering::SeqCst);
    stop_sb(&h.service, &sb).await.expect("stop sandbox");
    let st = status(&h.service, &id2).await;
    assert_eq!(
        (st.state, st.exit_code, st.reason.as_str()),
        (S::ContainerExited as i32, 0, "OOMKilled")
    );
}

/// CRI-2・CORE-4: Start の応答が OOM の停止だった経路も `OOMKilled` になる。
#[tokio::test]
async fn cri_2_oom_killed_start_response_is_reflected_in_reason() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id3 = create(&h.service, &sb, "e").await.expect("create");
    h.runtime.start_exit_code.store(137, Ordering::SeqCst);
    h.runtime
        .start_returns_stopped
        .store(true, Ordering::SeqCst);
    h.runtime.start_oom_killed.store(true, Ordering::SeqCst);
    start(&h.service, &id3).await.expect_err("start");
    let st = status(&h.service, &id3).await;
    assert_eq!(
        (st.state, st.exit_code, st.reason.as_str()),
        (S::ContainerExited as i32, 137, "OOMKilled")
    );
}

/// CRI-2・REPAIR-3: 終了コード 0 の Stop は reason `Completed`。停止前の running は reason が空。
#[tokio::test]
async fn cri_2_repair_3_stop_exit_zero_reports_completed() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "c").await;
    let st = status(&h.service, &id).await;
    assert_eq!(
        (st.state, st.exit_code, st.reason.as_str()),
        (S::ContainerRunning as i32, 0, "")
    );
    stop_c(&h.service, &id).await.expect("stop");
    let st = status(&h.service, &id).await;
    assert_eq!(
        (st.state, st.exit_code, st.reason.as_str()),
        (S::ContainerExited as i32, 0, "Completed")
    );
    assert!(st.finished_at > 0);
}

/// CRI-2・REPAIR-3: 実行層にコンテナが無く終了コードが不明な Stop は、Completed と見せず reason を空にする。
#[tokio::test]
async fn cri_2_repair_3_stop_not_found_leaves_reason_empty() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "c").await;
    *h.runtime.fail_stop.lock().unwrap() = Some(ErrorCode::NotFound);
    stop_c(&h.service, &id).await.expect("stop");
    let st = status(&h.service, &id).await;
    assert_eq!(
        (st.state, st.exit_code, st.reason.as_str()),
        (S::ContainerExited as i32, 0, "")
    );
}

/// CRI-2・REPAIR-3: Start の応答が stopped のとき、その終了コードが記録へ反映される。
#[tokio::test]
async fn cri_2_repair_3_stopped_start_response_reflects_exit_code() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "c").await.expect("create");
    h.runtime
        .start_returns_stopped
        .store(true, Ordering::SeqCst);
    h.runtime.start_exit_code.store(1, Ordering::SeqCst);
    start(&h.service, &id).await.expect_err("start");
    let st = status(&h.service, &id).await;
    assert_eq!(
        (st.state, st.exit_code, st.reason.as_str()),
        (S::ContainerExited as i32, 1, "Error")
    );
}

/// CRI-2・SUP-4（#2671）: log_directory と log_path は結合され、status と StartRequest に同じ値で現れる。
#[tokio::test]
async fn cri_2_log_path_is_joined_and_reaches_start_request() {
    let h = harness();
    let sb = RuntimeService::run_pod_sandbox(
        &h.service,
        Request::new(v1::RunPodSandboxRequest {
            config: Some(PodSandboxConfig {
                metadata: Some(PodSandboxMetadata {
                    name: "pod".into(),
                    uid: "uid-1".into(),
                    namespace: "ns".into(),
                    attempt: 0,
                }),
                log_directory: "/var/log/pods/ns_pod_uid-1".into(),
                ..Default::default()
            }),
            runtime_handler: String::new(),
        }),
    )
    .await
    .expect("run sandbox")
    .into_inner()
    .pod_sandbox_id;
    let mut cfg = container("c");
    cfg.log_path = "c/0.log".into();
    let id = RuntimeService::create_container(
        &h.service,
        Request::new(v1::CreateContainerRequest {
            pod_sandbox_id: sb.clone(),
            config: Some(cfg),
            sandbox_config: None,
        }),
    )
    .await
    .expect("create")
    .into_inner()
    .container_id;
    let expected = "/var/log/pods/ns_pod_uid-1/c/0.log";
    assert_eq!(status(&h.service, &id).await.log_path, expected);
    start(&h.service, &id).await.expect("start");
    assert_eq!(
        h.runtime.start_log_paths.lock().unwrap().clone(),
        vec![Some(expected.to_owned())]
    );
    assert_eq!(status(&h.service, &id).await.log_path, expected);
}

/// CRI-6・CRI-2（#4076）: 記録の `stdin`・`stdin_once`・`tty` から導いた stdin の扱いが StartContainer で実行層へ届く
/// （tty のコンテナは `Closed`。既定も `Closed`）。
#[tokio::test]
async fn cri6_start_container_carries_stdin_mode_from_record() {
    use fandhe_container_core::traits::StdinMode;
    let cases = [
        (false, false, false, StdinMode::Closed),
        (false, true, false, StdinMode::Open),
        (false, true, true, StdinMode::Once),
        (false, false, true, StdinMode::Closed),
        (true, true, true, StdinMode::Closed),
        (true, true, false, StdinMode::Closed),
    ];
    for (tty, stdin, stdin_once, want) in cases {
        let h = harness();
        let sb = run_sandbox(&h.service).await;
        let mut cfg = container("c");
        cfg.tty = tty;
        cfg.stdin = stdin;
        cfg.stdin_once = stdin_once;
        let id = RuntimeService::create_container(
            &h.service,
            Request::new(v1::CreateContainerRequest {
                pod_sandbox_id: sb,
                config: Some(cfg),
                sandbox_config: None,
            }),
        )
        .await
        .expect("create")
        .into_inner()
        .container_id;
        start(&h.service, &id).await.expect("start");
        assert_eq!(
            h.runtime.start_stdin_modes.lock().unwrap().clone(),
            vec![want],
            "tty={tty} stdin={stdin} stdin_once={stdin_once}"
        );
    }
}

/// CRI-2・SUP-4（#2671）: log_path だけ（基点なし）の CreateContainer は INVALID_ARGUMENT で、記録を残さない。
#[tokio::test]
async fn cri_2_log_path_without_directory_is_rejected_on_create() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let mut cfg = container("c");
    cfg.log_path = "c/0.log".into();
    let err = RuntimeService::create_container(
        &h.service,
        Request::new(v1::CreateContainerRequest {
            pod_sandbox_id: sb,
            config: Some(cfg),
            sandbox_config: None,
        }),
    )
    .await
    .expect_err("must be rejected");
    assert_eq!(err.code(), Code::InvalidArgument);
    assert_eq!(list_count(&h.service).await, 0);
}

/// CRI-2・SUP-4（#2671）: 実行層が Unimplemented（supervisor が CRI ログを受けられない構成）で
/// start に失敗したら確定失敗として created へ戻る。
#[tokio::test]
async fn cri_2_start_unimplemented_returns_to_created() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "c").await.expect("create");
    *h.runtime.fail_start.lock().unwrap() = Some(ErrorCode::Unimplemented);
    let err = start(&h.service, &id).await.expect_err("start");
    assert_eq!(err.code(), Code::Unimplemented);
    assert_eq!(
        status(&h.service, &id).await.state,
        S::ContainerCreated as i32
    );
}

/// CRI-2・PLUG-1（#2668）: StopContainer は作成時の stop_signal を Linux の番号へ写して実行層へ渡す（既定は SIGTERM）。
#[tokio::test]
async fn cri2_stop_container_uses_config_stop_signal() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let a = create_with_signal(&h.service, &sb, "a", v1::Signal::Sigint)
        .await
        .expect("create a");
    start(&h.service, &a).await.expect("start a");
    stop_c(&h.service, &a).await.expect("stop a");
    let b = create(&h.service, &sb, "b").await.expect("create b");
    start(&h.service, &b).await.expect("start b");
    stop_c(&h.service, &b).await.expect("stop b");
    assert_eq!(h.runtime.stop_signals.lock().unwrap().clone(), vec![2, 15]);
}

/// CRI-2・PLUG-1（#2668）: StopPodSandbox はコンテナごとの stop_signal を使う。
#[tokio::test]
async fn cri2_stop_pod_sandbox_uses_each_container_stop_signal() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    for (name, sig) in [("a", v1::Signal::Sigint), ("b", v1::Signal::Sigusr1)] {
        let id = create_with_signal(&h.service, &sb, name, sig)
            .await
            .expect("create");
        start(&h.service, &id).await.expect("start");
    }
    stop_sb(&h.service, &sb).await.expect("stop sandbox");
    let mut got = h.runtime.stop_signals.lock().unwrap().clone();
    got.sort_unstable();
    assert_eq!(got, vec![2, 10]);
}

/// CRI-2・OCI-1・SEC-5（#2771）: 報告された識別情報と解決済みの stop signal が ContainerStatus と stop に反映される。
#[tokio::test]
async fn cri2_status_reports_applied_user_and_resolved_stop_signal() {
    let h = harness();
    *h.bundles.report_user.lock().unwrap() = Some(fandhe_container_cri::bundle::AppliedUser::new(
        1000,
        2000,
        vec![3000],
    ));
    *h.bundles.report_stop_signal.lock().unwrap() = Some(v1::Signal::Sigint);
    let sb = run_sandbox(&h.service).await;
    // config は RUNTIME_DEFAULT。
    let id = create(&h.service, &sb, "a").await.expect("create");
    let st = status(&h.service, &id).await;
    assert_eq!(st.stop_signal, v1::Signal::Sigint as i32);
    let linux = st.user.expect("user").linux.expect("linux");
    assert_eq!(
        (linux.uid, linux.gid, linux.supplemental_groups),
        (1000, 2000, vec![3000])
    );
    start(&h.service, &id).await.expect("start");
    stop_c(&h.service, &id).await.expect("stop");
    assert_eq!(h.runtime.stop_signals.lock().unwrap().clone(), vec![2]);
}

/// CRI-2・SEC-5（#2771）: 補助グループが空の識別情報は、core が起動元のグループを現状維持し得る
/// （`KeptSetgroupsDenied`）ため実プロセスとの一致を保証できず、user は未報告になる。
#[tokio::test]
async fn cri2_status_omits_user_when_supplemental_groups_empty() {
    let h = harness();
    *h.bundles.report_user.lock().unwrap() = Some(fandhe_container_cri::bundle::AppliedUser::new(
        1000,
        2000,
        Vec::new(),
    ));
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "a").await.expect("create");
    let st = status(&h.service, &id).await;
    assert!(st.user.is_none());
}

/// CRI-2・OCI-1（#2831）: 報告された解決結果が ContainerStatus と ListContainers の image_ref・image_id になる。
/// Status の image_ref は digest 参照、image_id と List の両項目は image ID（containerd main cfb18c4）。
#[tokio::test]
async fn cri2_status_and_list_report_resolved_image() {
    use fandhe_container_cri::bundle::ResolvedImage;
    let hex = "a".repeat(64);
    let id = Digest::parse(&format!("sha256:{hex}")).unwrap();
    let digest_ref = format!("docker.io/library/alpine@sha256:{}", "b".repeat(64));
    let h = harness();
    *h.bundles.report_image.lock().unwrap() =
        Some(ResolvedImage::new(id, Some(digest_ref.clone())));
    let sb = run_sandbox(&h.service).await;
    let cid = create(&h.service, &sb, "a").await.expect("create");
    let st = status(&h.service, &cid).await;
    assert_eq!(st.image_ref, digest_ref);
    assert_eq!(st.image_id, format!("sha256:{hex}"));
    let list = RuntimeService::list_containers(
        &h.service,
        Request::new(v1::ListContainersRequest { filter: None }),
    )
    .await
    .expect("list")
    .into_inner()
    .containers;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].image_ref, format!("sha256:{hex}"));
    assert_eq!(list[0].image_id, format!("sha256:{hex}"));
}

/// OCI-7・CRI-2（#2791）: bundle が報告したイメージの ID が、実行層への `CreateRequest` の予約 annotation として
/// 届く。報告の無い bundle では annotation を付けない。
#[tokio::test]
async fn oci7_cri2_2791_create_passes_resolved_image_id_to_runtime() {
    use fandhe_container_cri::bundle::ResolvedImage;
    let hex = "a".repeat(64);
    let h = harness();
    *h.bundles.report_image.lock().unwrap() = Some(ResolvedImage::new(
        Digest::parse(&format!("sha256:{hex}")).unwrap(),
        None,
    ));
    let sb = run_sandbox(&h.service).await;
    create(&h.service, &sb, "a").await.expect("create");
    assert_eq!(
        *h.runtime.create_image_ids.lock().unwrap(),
        vec![Some(format!("sha256:{hex}"))]
    );

    let h2 = harness();
    let sb2 = run_sandbox(&h2.service).await;
    create(&h2.service, &sb2, "b").await.expect("create");
    assert_eq!(*h2.runtime.create_image_ids.lock().unwrap(), vec![None]);
}

/// GPU-2・CRI-2（#2774）: `cdi_devices` の名前が、実行層への `CreateRequest` の予約 annotation に順のまま `,` で連結して
/// 届く。指定が無ければ付けない。イメージの ID とは別の予約 annotation で、両方付く。
#[tokio::test]
async fn gpu2_cri2_2774_create_passes_cdi_devices_to_runtime() {
    let h = harness();
    let image_id = format!("sha256:{}", "a".repeat(64));
    *h.bundles.report_image.lock().unwrap() = Some(
        fandhe_container_cri::bundle::ResolvedImage::new(Digest::parse(&image_id).unwrap(), None),
    );
    let sb = run_sandbox(&h.service).await;
    let mut config = container("a");
    config.cdi_devices = ["vendor.example/gpu=1", "vendor.example/gpu=0"]
        .map(|name| v1::CdiDevice { name: name.into() })
        .to_vec();
    create_config(&h, &sb, config).await.expect("create");
    create(&h.service, &sb, "b").await.expect("create");
    assert_eq!(
        *h.runtime.create_cdi_devices.lock().unwrap(),
        vec![
            Some("vendor.example/gpu=1,vendor.example/gpu=0".to_owned()),
            None
        ]
    );
    assert_eq!(
        *h.runtime.create_image_ids.lock().unwrap(),
        vec![Some(image_id.clone()), Some(image_id)]
    );
}

async fn create_config(h: &Harness, sb: &str, config: ContainerConfig) -> Result<(), Status> {
    RuntimeService::create_container(
        &h.service,
        Request::new(v1::CreateContainerRequest {
            pod_sandbox_id: sb.into(),
            config: Some(config),
            sandbox_config: None,
        }),
    )
    .await
    .map(|_| ())
}

/// GPU-2・SEC-1（#5570）: 供給元が検証しなくても、利用者の `annotations` の予約キーは `CreateRequest` に載らない。
#[tokio::test]
async fn gpu2_sec1_5570_user_annotations_never_reach_the_create_request() {
    use fandhe_container_cri::adapter::{CRI_CDI_DEVICES_ANNOTATION, CRI_IMAGE_ID_ANNOTATION};
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let mut config = container("a");
    for key in [CRI_CDI_DEVICES_ANNOTATION, CRI_IMAGE_ID_ANNOTATION] {
        config.annotations.insert(key.into(), "v/c=forged".into());
    }
    create_config(&h, &sb, config).await.expect("create");
    assert_eq!(*h.runtime.create_cdi_devices.lock().unwrap(), vec![None]);
    assert_eq!(*h.runtime.create_image_ids.lock().unwrap(), vec![None]);
}

/// GPU-2・SEC-1（#5570）: 公開の adapter も、連結で別の並びに化ける空の名前・`,` を含む名前を実行層を呼ばずに拒否する。
#[test]
fn gpu2_sec1_5570_adapter_rejects_unjoinable_cdi_names() {
    let runtime = Arc::new(FakeRuntime::default());
    let adapter = RuntimeAdapter::new(Arc::new(Shared(runtime.clone())));
    let create = |names: &[&str]| {
        let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        adapter.create_with_image_and_cdi("c1", bundle_root().join("c1"), None, &names)
    };
    for bad in [&[""][..], &["v/c=a", ""], &["v/c=a,v/c=b"]] {
        let e = create(bad).expect_err("must reject");
        assert_eq!(
            e.code(),
            fandhe_container_cri::error::CriErrorCode::InvalidArgument
        );
        assert_eq!(e.message(), "cdi_devices is invalid");
    }
    assert_eq!(runtime.calls(), Vec::<String>::new());
    create(&["v/c=a", "v/c=b"]).expect("valid names");
    assert_eq!(
        *runtime.create_cdi_devices.lock().unwrap(),
        vec![Some("v/c=a,v/c=b".to_owned())]
    );
}

/// CRI-2・OCI-1（#2831）: digest 参照が無い解決結果は image_ref も image ID。報告が無い経路は空。
#[tokio::test]
async fn cri2_status_image_without_digest_ref_and_without_report() {
    use fandhe_container_cri::bundle::ResolvedImage;
    let hex = "c".repeat(64);
    let h = harness();
    *h.bundles.report_image.lock().unwrap() = Some(ResolvedImage::new(
        Digest::parse(&format!("sha256:{hex}")).unwrap(),
        None,
    ));
    let sb = run_sandbox(&h.service).await;
    let cid = create(&h.service, &sb, "a").await.expect("create");
    let st = status(&h.service, &cid).await;
    assert_eq!(
        (st.image_ref.as_str(), st.image_id.as_str()),
        (
            format!("sha256:{hex}").as_str(),
            format!("sha256:{hex}").as_str()
        )
    );
    let h2 = harness();
    let sb2 = run_sandbox(&h2.service).await;
    let cid2 = create(&h2.service, &sb2, "a").await.expect("create");
    let st2 = status(&h2.service, &cid2).await;
    assert_eq!((st2.image_ref.as_str(), st2.image_id.as_str()), ("", ""));
}

/// CRI-2・OCI-1（#2901）: 在庫のタグがあれば Status の image は新しい ImageSpec（タグのみ）、List は config の値のまま。
/// タグが無い・報告が無い経路は config の値。message は常に空、verbose でも info は空。
#[tokio::test]
async fn cri2_status_image_uses_inventory_tag_and_message_info_stay_empty() {
    use fandhe_container_cri::bundle::ResolvedImage;
    let id = Digest::parse(&format!("sha256:{}", "d".repeat(64))).unwrap();
    let h = harness();
    *h.bundles.report_image.lock().unwrap() = Some(
        ResolvedImage::new(id.clone(), None)
            .with_tag(Some("docker.io/library/busybox:1.36".into())),
    );
    let sb = run_sandbox(&h.service).await;
    let cid = create(&h.service, &sb, "a").await.expect("create");
    let st = status(&h.service, &cid).await;
    assert_eq!(
        st.image,
        Some(ImageSpec {
            image: "docker.io/library/busybox:1.36".into(),
            ..Default::default()
        })
    );
    assert_eq!(st.message, "");
    let verbose = RuntimeService::container_status(
        &h.service,
        Request::new(v1::ContainerStatusRequest {
            container_id: cid.clone(),
            verbose: true,
        }),
    )
    .await
    .expect("verbose status")
    .into_inner();
    assert!(verbose.info.is_empty());
    let list = RuntimeService::list_containers(
        &h.service,
        Request::new(v1::ListContainersRequest { filter: None }),
    )
    .await
    .expect("list")
    .into_inner()
    .containers;
    assert_eq!(
        list[0].image.as_ref().map(|i| i.image.as_str()),
        Some("busybox:1.36")
    );

    // タグが無い報告・報告が無い経路は config の値。
    let h2 = harness();
    *h2.bundles.report_image.lock().unwrap() = Some(ResolvedImage::new(id, None));
    let sb2 = run_sandbox(&h2.service).await;
    let cid2 = create(&h2.service, &sb2, "a").await.expect("create");
    assert_eq!(
        status(&h2.service, &cid2).await.image.map(|i| i.image),
        Some("busybox:1.36".to_string())
    );
    let h3 = harness();
    let sb3 = run_sandbox(&h3.service).await;
    let cid3 = create(&h3.service, &sb3, "a").await.expect("create");
    assert_eq!(
        status(&h3.service, &cid3).await.image.map(|i| i.image),
        Some("busybox:1.36".to_string())
    );
}

/// CRI-2（#2771）: 報告の無い bundle 供給元では user は未報告で、RUNTIME_DEFAULT は SIGTERM（23）と報告される。
#[tokio::test]
async fn cri2_status_without_report_has_no_user_and_defaults_to_sigterm() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "a").await.expect("create");
    let st = status(&h.service, &id).await;
    assert!(st.user.is_none());
    assert_eq!(st.stop_signal, v1::Signal::Sigterm as i32);
}

/// CRI-2・REPAIR-5（#2771）: 報告された識別情報が保持量の上限を超えたら FAILED_PRECONDITION で、記録と bundle を残さない。
#[tokio::test]
async fn cri2_applied_user_over_retained_limit_is_rejected_and_rolled_back() {
    let runtime = Arc::new(FakeRuntime::default());
    let bundles = Arc::new(FakeBundles::default());
    let service = CriRuntimeService::new()
        .with_container_limits(
            fandhe_container_cri::runtime_service::ContainerLimits::default()
                .with_max_retained_bytes(8 * 1024),
        )
        .with_runtime(
            RuntimeAdapter::new(Arc::new(Shared(runtime.clone()))),
            bundles.clone(),
        );
    *bundles.report_user.lock().unwrap() = Some(fandhe_container_cri::bundle::AppliedUser::new(
        1000,
        2000,
        (1..=4000).collect(),
    ));
    let sb = run_sandbox(&service).await;
    let err = create(&service, &sb, "a").await.expect_err("over limit");
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(list_count(&service).await, 0);
    assert!(
        bundles
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("release "))
    );
    assert_eq!(runtime.calls().len(), 0);
}

/// OCI-1・CRI-2（#2771）: runtime_features は supplemental_groups_policy だけを真にする。
#[test]
fn cri2_runtime_features_enable_supplemental_groups_policy() {
    let f = fandhe_container_cri::runtime_service::runtime_features();
    assert!(f.supplemental_groups_policy);
    assert!(!f.user_namespaces_host_network);
    assert!(!f.mount_options);
}

/// 記録上の最初のコンテナ ID（1 件だけ残っている前提）。
async fn only_container_id(service: &CriRuntimeService) -> String {
    let list = RuntimeService::list_containers(
        service,
        Request::new(v1::ListContainersRequest { filter: None }),
    )
    .await
    .expect("list")
    .into_inner()
    .containers;
    assert_eq!(list.len(), 1);
    list[0].id.clone()
}

fn cut_count(b: &FakeBundles) -> usize {
    b.calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.starts_with("release_cut "))
        .count()
}

/// `release_cut` が `n` 件になるまで待つ（上限 `limit`）。
async fn wait_cuts(b: &FakeBundles, n: usize, limit: Duration) {
    let until = std::time::Instant::now() + limit;
    while cut_count(b) < n {
        assert!(std::time::Instant::now() < until, "release must be cut");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// 解放を速くして Remove を再試行し、成功するまで（worker の終了を待つ間の FAILED_PRECONDITION を除き）繰り返す。
async fn retry_remove_until_ok(service: &CriRuntimeService, b: &FakeBundles, id: &str) {
    b.slow_release_ms.store(0, Ordering::SeqCst);
    for _ in 0..200 {
        match remove(service, id).await {
            Ok(()) => return,
            Err(e) if e.code() == Code::FailedPrecondition => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(e) => panic!("retry must succeed: {e:?}"),
        }
    }
    panic!("retry did not settle");
}

/// CRI-2・REPAIR-5・OCI-7（#3142）: RemoveContainer の bundle 解放は RPC の期限で打ち切られる。RPC は期限で
/// `DEADLINE_EXCEEDED`、worker も期限の直後に止まり、再試行（delete は再実行、解放は続きから）で記録が消える。
#[tokio::test]
async fn cri2_repair5_3142_remove_container_release_cut_at_deadline() {
    let h = harness();
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    let (runtime, bundles) = (h.runtime.clone(), h.bundles.clone());
    let service = h.service.with_runtime_timeout(Duration::from_millis(300));
    let sb = run_sandbox(&service).await;
    let id = create(&service, &sb, "c").await.expect("create");
    start(&service, &id).await.expect("start");
    bundles.slow_release_ms.store(5_000, Ordering::SeqCst);
    let started = std::time::Instant::now();
    let err = remove(&service, &id).await.expect_err("remove");
    assert_eq!(err.code(), Code::DeadlineExceeded);
    assert!(started.elapsed() < Duration::from_millis(900));
    wait_cuts(&bundles, 1, Duration::from_millis(600)).await;
    assert!(started.elapsed() < Duration::from_millis(1_200));
    assert_eq!(released(&bundles), 0);
    // 記録は exited で保持される（所有の証明を失わない）。
    for _ in 0..200 {
        if state_of(&service, &id).await == S::ContainerExited as i32 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(state_of(&service, &id).await, S::ContainerExited as i32);
    retry_remove_until_ok(&service, &bundles, &id).await;
    assert_eq!(list_count(&service).await, 0);
    assert_eq!(released(&bundles), 1);
    assert_eq!(
        runtime
            .calls()
            .iter()
            .filter(|c| c.starts_with("delete "))
            .count(),
        2
    );
}

/// CRI-2・REPAIR-5（#3142）: RemoveContainer の RPC の future を破棄すると取り消しの旗が立ち、worker の解放は
/// 期限（60 秒）を待たずに止まる。
#[tokio::test]
async fn cri2_repair5_3142_remove_container_future_drop_cancels_worker() {
    let h = harness();
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    let bundles = h.bundles.clone();
    let service = h.service;
    let sb = run_sandbox(&service).await;
    let id = create(&service, &sb, "c").await.expect("create");
    start(&service, &id).await.expect("start");
    bundles.slow_release_ms.store(30_000, Ordering::SeqCst);
    let fut = remove(&service, &id);
    let timed = tokio::time::timeout(Duration::from_millis(100), fut).await;
    assert!(timed.is_err(), "the remove future must still be pending");
    wait_cuts(&bundles, 1, Duration::from_millis(500)).await;
    retry_remove_until_ok(&service, &bundles, &id).await;
    assert_eq!(list_count(&service).await, 0);
}

/// CRI-2・REPAIR-5・OCI-7（#3142）: Create の巻き戻しの解放も期限で打ち切られる。打ち切ったら結果不明（unknown・
/// `runtime_owned`）で記録を保持し、続く RemoveContainer（delete → 続きから解放）で回収できる。
///
/// RPC の期限と巻き戻しの解放の期限はどちらも同じ `runtime_timeout` のため、prepare が即座に失敗すると RPC の
/// コードが OS のタイマー粒度の競争で決まっていた（macOS・Windows で `ResourceExhausted` になった。#3257）。
/// #3307 で解放の打ち切りは `DeadlineExceeded` に揃えた（競争の場面は下の `cri2_repair5_3307_*` が照合する）。
/// 本試験は prepare を保留して RPC の期限切れを先に確定させる経路の照合として残す。
#[tokio::test]
async fn cri2_repair5_3142_create_rollback_release_is_bounded() {
    let h = harness();
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    h.bundles.fail.store(true, Ordering::SeqCst);
    h.bundles.hold_prepare.store(true, Ordering::SeqCst);
    h.bundles.slow_release_ms.store(5_000, Ordering::SeqCst);
    let bundles = h.bundles.clone();
    let service = h.service.with_runtime_timeout(Duration::from_millis(300));
    let sb = run_sandbox(&service).await;
    let started = std::time::Instant::now();
    let err = create(&service, &sb, "c").await.expect_err("create");
    assert_eq!(err.code(), Code::DeadlineExceeded);
    assert!(started.elapsed() < Duration::from_millis(900));
    // 保留を解く。prepare が失敗し、巻き戻しの解放が期限（Drop の開始から 300ms）で打ち切られる。
    bundles.hold_prepare.store(false, Ordering::SeqCst);
    wait_cuts(&bundles, 1, Duration::from_millis(600)).await;
    // 結果不明として記録が残る。
    let mut id = None;
    for _ in 0..200 {
        let list = RuntimeService::list_containers(
            &service,
            Request::new(v1::ListContainersRequest { filter: None }),
        )
        .await
        .expect("list")
        .into_inner()
        .containers;
        if let Some(c) = list.first()
            && state_of(&service, &c.id).await == S::ContainerUnknown as i32
        {
            id = Some(c.id.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let id = id.expect("the record must be kept as unknown");
    assert_eq!(only_container_id(&service).await, id);
    retry_remove_until_ok(&service, &bundles, &id).await;
    assert_eq!(list_count(&service).await, 0);
}

/// CRI-2・REPAIR-4・REPAIR-5（#3307）: prepare が即座に失敗し、巻き戻しの解放が期限で打ち切られる場面（#3257 で
/// OS により `ResourceExhausted` と `DeadlineExceeded` に揺れた競争そのもの）でも、3 OS で常に `DeadlineExceeded`
/// と固定文言を返す。記録は結果不明で残り、続く RemoveContainer で回収できる。
#[tokio::test]
async fn cri2_repair5_3307_create_rollback_cut_returns_deadline_exceeded() {
    let h = harness();
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    h.bundles.fail.store(true, Ordering::SeqCst);
    h.bundles.slow_release_ms.store(5_000, Ordering::SeqCst);
    let bundles = h.bundles.clone();
    let service = h.service.with_runtime_timeout(Duration::from_millis(300));
    let sb = run_sandbox(&service).await;
    let started = std::time::Instant::now();
    let err = create(&service, &sb, "c").await.expect_err("create");
    assert_eq!(err.code(), Code::DeadlineExceeded);
    assert_eq!(err.message(), "runtime operation timed out");
    assert!(started.elapsed() < Duration::from_millis(900));
    wait_cuts(&bundles, 1, Duration::from_millis(600)).await;
    assert_eq!(list_count(&service).await, 1);
    let id = only_container_id(&service).await;
    assert_eq!(state_of(&service, &id).await, S::ContainerUnknown as i32);
    retry_remove_until_ok(&service, &bundles, &id).await;
    assert_eq!(list_count(&service).await, 0);
}

/// CRI-2・REPAIR-5（#3307）: 解放が期限以外の理由で失敗したときは、元のコード（prepare の `ResourceExhausted`）を
/// 保つ。記録は結果不明で残る。
#[tokio::test]
async fn cri2_repair5_3307_create_rollback_release_failure_keeps_original_code() {
    let h = harness();
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    h.bundles.fail.store(true, Ordering::SeqCst);
    h.bundles.fail_release.store(true, Ordering::SeqCst);
    let service = h.service;
    let sb = run_sandbox(&service).await;
    let err = create(&service, &sb, "c").await.expect_err("create");
    assert_eq!(err.code(), Code::ResourceExhausted);
    assert_eq!(list_count(&service).await, 1);
    let id = only_container_id(&service).await;
    assert_eq!(state_of(&service, &id).await, S::ContainerUnknown as i32);
}

/// CRI-2・REPAIR-5（#3142）: 手放した Create（RPC の期限切れで取り消しの旗が立った後）の巻き戻しの解放は、その旗で
/// 即座には止まらない（止まると bundle が必ず残る）。期限内に終わる解放は最後まで走る。
#[tokio::test]
async fn cri2_repair5_3142_abandoned_create_rollback_release_ignores_the_cancel_flag() {
    let h = harness();
    h.bundles.hold_prepare.store(true, Ordering::SeqCst);
    h.bundles.slow_release_ms.store(40, Ordering::SeqCst);
    let bundles = h.bundles.clone();
    let service = h.service.with_runtime_timeout(Duration::from_millis(200));
    let sb = run_sandbox(&service).await;
    let err = create(&service, &sb, "c").await.expect_err("create");
    assert_eq!(err.code(), Code::DeadlineExceeded);
    bundles.hold_prepare.store(false, Ordering::SeqCst);
    for _ in 0..500 {
        if released(&bundles) == 1 && list_count(&service).await == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(released(&bundles), 1);
    assert_eq!(cut_count(&bundles), 0);
    assert_eq!(list_count(&service).await, 0);
}

/// CRI-2・REPAIR-5（#3142）: RemovePodSandbox の合計は `runtime_timeout` 1 回分で頭打ちになる（配下 N 件 ×
/// `runtime_timeout` にならない）。尽きたら新しい段を始めず、未処理の配下は `in_flight` が外れ、sandbox は残る。
/// 再試行を重ねると全件と sandbox が消える。
#[tokio::test]
async fn cri2_repair5_3142_remove_pod_sandbox_total_is_bounded() {
    let h = harness();
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    let (runtime, bundles) = (h.runtime.clone(), h.bundles.clone());
    let service = h.service.with_runtime_timeout(Duration::from_millis(500));
    let sb = run_sandbox(&service).await;
    for name in ["a", "b", "c"] {
        create(&service, &sb, name).await.expect("create");
    }
    // 1 件 400ms。逐次に各 500ms を使えば 1,200ms かかるが、合計 500ms で頭打ちになる。
    bundles.slow_release_ms.store(400, Ordering::SeqCst);
    let started = std::time::Instant::now();
    let err = remove_sb(&service, &sb).await.expect_err("remove sandbox");
    let elapsed = started.elapsed();
    assert_eq!(err.code(), Code::DeadlineExceeded);
    assert!(elapsed < Duration::from_millis(900), "elapsed={elapsed:?}");
    // 3 件目は始めない（delete は最大 2 回）。
    assert!(
        runtime
            .calls()
            .iter()
            .filter(|c| c.starts_with("delete "))
            .count()
            <= 2
    );
    // sandbox と未回収の記録は残る。
    assert!(list_count(&service).await >= 1);
    bundles.slow_release_ms.store(0, Ordering::SeqCst);
    let mut done = false;
    for _ in 0..200 {
        match remove_sb(&service, &sb).await {
            Ok(()) => {
                done = true;
                break;
            }
            Err(e) if e.code() == Code::FailedPrecondition => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(e) => panic!("retry must succeed: {e:?}"),
        }
    }
    assert!(done, "the retry must settle");
    assert_eq!(list_count(&service).await, 0);
    let status = RuntimeService::pod_sandbox_status(
        &service,
        Request::new(v1::PodSandboxStatusRequest {
            pod_sandbox_id: sb,
            verbose: false,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(status.code(), Code::NotFound);
}

/// 現在の UNIX ナノ秒（finished_at の範囲照合用）。
fn unix_nanos_now() -> i64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock");
    i64::try_from(d.as_nanos()).expect("nanos")
}

/// CRI-1・CRI-2・CRI-5・#4056: Stop の `finished_at` は core の ExitTime に揃う（started_at より後の固定値）。
#[tokio::test]
async fn cri_5_4056_stop_finished_at_follows_core_exit_time() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "c").await;
    h.runtime
        .stop_exited_at
        .store(4_000_000_000_000_000_000, Ordering::SeqCst);
    stop_c(&h.service, &id).await.expect("stop");
    let st = status(&h.service, &id).await;
    assert_eq!(st.state, S::ContainerExited as i32);
    assert_eq!(st.finished_at, 4_000_000_000_000_000_000);
}

/// CRI-5・#4056: ExitTime が started_at より前なら started_at へ丸める（下限）。
#[tokio::test]
async fn cri_5_4056_stop_finished_at_is_clamped_to_started_at() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "c").await;
    h.runtime
        .stop_exited_at
        .store(1_000_000_000, Ordering::SeqCst);
    stop_c(&h.service, &id).await.expect("stop");
    let st = status(&h.service, &id).await;
    assert!(st.started_at > 1_000_000_000);
    assert_eq!(st.finished_at, st.started_at);
}

/// CRI-5・REPAIR-3・#4056: 終了時刻が未記録なら ExitTime を捏造せず、確定時刻（呼び出し前後の範囲）を使う。
#[tokio::test]
async fn cri_5_4056_stop_without_exit_time_uses_confirm_time() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "c").await;
    let t0 = unix_nanos_now();
    stop_c(&h.service, &id).await.expect("stop");
    let t1 = unix_nanos_now();
    let st = status(&h.service, &id).await;
    assert!(
        st.finished_at >= t0 && st.finished_at <= t1,
        "finished_at {} not in [{t0}, {t1}]",
        st.finished_at
    );
    assert!(st.finished_at >= st.started_at);
}

/// CRI-5・#4056: Start の応答が Stopped のとき ExitTime を反映し、started_at が 0 の経路では created_at が下限。
#[tokio::test]
async fn cri_5_4056_stopped_start_response_uses_exit_time() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "c").await.expect("create");
    h.runtime
        .start_returns_stopped
        .store(true, Ordering::SeqCst);
    h.runtime
        .start_exited_at
        .store(4_000_000_000_000_000_000, Ordering::SeqCst);
    start(&h.service, &id).await.expect_err("start");
    let st = status(&h.service, &id).await;
    assert_eq!(st.state, S::ContainerExited as i32);
    assert_eq!(st.finished_at, 4_000_000_000_000_000_000);

    let id2 = create(&h.service, &sb, "d").await.expect("create");
    h.runtime.start_exited_at.store(5, Ordering::SeqCst);
    start(&h.service, &id2).await.expect_err("start");
    let st2 = status(&h.service, &id2).await;
    assert_eq!(st2.state, S::ContainerExited as i32);
    assert_eq!(st2.finished_at, st2.created_at);
}

// ---- #4174（#4173 の E1）: ContainerStatus による自然終了の取り込み ----

fn observe_outcomes(h: &Harness) -> Vec<&'static str> {
    h.recorder
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|s| s.kind().as_str() == "cri.container_exit_observe")
        .map(|s| code_name(s.code()))
        .collect()
}

fn state_calls(h: &Harness) -> u64 {
    h.runtime.state_calls.load(Ordering::SeqCst)
}

async fn running_one(h: &Harness) -> String {
    let sb = run_sandbox(&h.service).await;
    let id = create(&h.service, &sb, "c").await.expect("create");
    start(&h.service, &id).await.expect("start");
    id
}

async fn status_result(
    service: &CriRuntimeService,
    id: &str,
) -> Result<v1::ContainerStatus, Status> {
    RuntimeService::container_status(
        service,
        Request::new(v1::ContainerStatusRequest {
            container_id: id.into(),
            verbose: false,
        }),
    )
    .await
    .map(|r| r.into_inner().status.expect("status body"))
}

/// 実行層が自然終了（終了コード 3）を報告したら、StopContainer なしで exited・3・finished_at を返す。
#[tokio::test]
async fn cri_1_4174_natural_exit_is_reported_without_stop() {
    let h = harness();
    let id = running_one(&h).await;
    let before = status(&h.service, &id).await;
    assert_eq!(before.state, S::ContainerRunning as i32);
    let exited_at = before.started_at + 5_000_000_000;
    h.runtime.state_exit_code.store(3, Ordering::SeqCst);
    h.runtime.state_exited_at.store(exited_at, Ordering::SeqCst);
    h.runtime
        .state_returns_stopped
        .store(true, Ordering::SeqCst);
    let st = status(&h.service, &id).await;
    assert_eq!(
        (st.state, st.exit_code, st.reason.as_str(), st.finished_at),
        (S::ContainerExited as i32, 3, "Error", exited_at)
    );
    assert_eq!(count_calls(&h, "stop "), 0);
    // 1 件目は上の running の照会、2 件目が自然終了の取り込み。
    assert_eq!(observe_outcomes(&h), vec!["OK", "OK"]);
}

/// 実行層の読み取りの失敗は記録の値（running）で成功し、失敗が 1 件記録される。
#[tokio::test]
async fn repair5_4174_observe_failure_returns_running_and_records_one_failure() {
    let h = harness();
    let id = running_one(&h).await;
    *h.runtime.fail_state.lock().unwrap() = Some(ErrorCode::Unavailable);
    let st = status(&h.service, &id).await;
    assert_eq!(st.state, S::ContainerRunning as i32);
    assert_eq!(observe_outcomes(&h), vec!["UNAVAILABLE"]);
}

/// 期限切れは running で成功し DEADLINE_EXCEEDED を 1 件記録する。保留が明けると印が外れ、遅れた報告が取り込まれる。
#[tokio::test]
async fn repair5_4174_observe_timeout_returns_running_and_records_deadline() {
    let h = harness();
    let id = running_one(&h).await;
    let service = h
        .service
        .with_exit_observe_timeout(Duration::from_millis(100));
    h.runtime.hold_state.store(true, Ordering::SeqCst);
    let st = status(&service, &id).await;
    assert_eq!(st.state, S::ContainerRunning as i32);
    let outcomes: Vec<_> = h
        .recorder
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|s| s.kind().as_str() == "cri.container_exit_observe")
        .map(|s| code_name(s.code()))
        .collect();
    assert_eq!(outcomes, vec!["DEADLINE_EXCEEDED"]);
    h.runtime.state_exit_code.store(7, Ordering::SeqCst);
    h.runtime
        .state_returns_stopped
        .store(true, Ordering::SeqCst);
    h.runtime.hold_state.store(false, Ordering::SeqCst);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let st = status(&service, &id).await;
        if st.state == S::ContainerExited as i32 {
            assert_eq!(st.exit_code, 7);
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "mark must be released"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// StopContainer で取り込み済みの値は従来どおりで、実行層の state は読まない（回帰）。
#[tokio::test]
async fn cri_1_4174_status_after_stop_is_unchanged() {
    let h = harness();
    let id = running_one(&h).await;
    h.runtime.stop_exit_code.store(137, Ordering::SeqCst);
    let started = status(&h.service, &id).await.started_at;
    h.runtime
        .stop_exited_at
        .store(started + 1_000_000_000, Ordering::SeqCst);
    stop_c(&h.service, &id).await.expect("stop");
    let calls_before = state_calls(&h);
    let st = status(&h.service, &id).await;
    assert_eq!(
        (st.state, st.exit_code, st.reason.as_str(), st.finished_at),
        (
            S::ContainerExited as i32,
            137,
            "Error",
            started + 1_000_000_000
        )
    );
    assert_eq!(state_calls(&h), calls_before);
}

/// 同じ終了の報告を 2 回取り込んでも finished_at・終了コードは変わない（取り込みは 1 回だけ）。
#[tokio::test]
async fn cri_1_4174_double_observation_keeps_values() {
    for exited_at_set in [true, false] {
        let h = harness();
        let id = running_one(&h).await;
        let started = status(&h.service, &id).await.started_at;
        if exited_at_set {
            h.runtime
                .state_exited_at
                .store(started + 2_000_000_000, Ordering::SeqCst);
        }
        h.runtime.state_exit_code.store(3, Ordering::SeqCst);
        h.runtime
            .state_returns_stopped
            .store(true, Ordering::SeqCst);
        let first = status(&h.service, &id).await;
        let second = status(&h.service, &id).await;
        assert_eq!(first.state, S::ContainerExited as i32);
        assert_eq!(
            (first.finished_at, first.exit_code),
            (second.finished_at, second.exit_code)
        );
        assert!(first.finished_at > 0);
        assert_eq!(
            state_calls(&h),
            2,
            "started 取得の 1 回と取り込みの 1 回だけ"
        );
        stop_c(&h.service, &id).await.expect("idempotent stop");
        let third = status(&h.service, &id).await;
        assert_eq!(
            (third.finished_at, third.exit_code),
            (first.finished_at, first.exit_code)
        );
    }
}

/// 観測の保留中でも StopContainer は拒否されず、後から届いた自然終了の報告で Stop の値を上書きしない。
#[tokio::test]
async fn cri_2_4174_stop_during_observation_wins() {
    let h = harness();
    let id = running_one(&h).await;
    let service = Arc::new(
        h.service
            .with_exit_observe_timeout(Duration::from_millis(100)),
    );
    h.runtime.hold_state.store(true, Ordering::SeqCst);
    let s2 = Arc::clone(&service);
    let id2 = id.clone();
    let observer = tokio::spawn(async move { status(&s2, &id2).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    h.runtime.stop_exit_code.store(137, Ordering::SeqCst);
    stop_c(&service, &id)
        .await
        .expect("stop must not be rejected");
    observer.await.expect("observer");
    h.runtime.state_exit_code.store(3, Ordering::SeqCst);
    h.runtime
        .state_returns_stopped
        .store(true, Ordering::SeqCst);
    h.runtime.hold_state.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let st = status(&service, &id).await;
    assert_eq!((st.state, st.exit_code), (S::ContainerExited as i32, 137));
}

/// 観測の保留中の 2 本目の ContainerStatus は実行層を読まず、記録の値を返す。
#[tokio::test]
async fn repair5_4174_pending_mark_prevents_duplicate_reads() {
    let h = harness();
    let id = running_one(&h).await;
    let service = Arc::new(
        h.service
            .with_exit_observe_timeout(Duration::from_millis(500)),
    );
    h.runtime.hold_state.store(true, Ordering::SeqCst);
    let s2 = Arc::clone(&service);
    let id2 = id.clone();
    let first = tokio::spawn(async move { status(&s2, &id2).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let second = status(&service, &id).await;
    assert_eq!(second.state, S::ContainerRunning as i32);
    assert_eq!(h.runtime.state_calls.load(Ordering::SeqCst), 1);
    h.runtime.hold_state.store(false, Ordering::SeqCst);
    first.await.expect("first");
}

/// 観測中の StopContainer と RemoveContainer が通り、保留明けの worker が記録を復活させない。
#[tokio::test]
async fn cri_2_4174_remove_during_observation_is_not_resurrected() {
    let h = harness();
    let id = running_one(&h).await;
    h.runtime.delete_ok.store(true, Ordering::SeqCst);
    let service = Arc::new(
        h.service
            .with_exit_observe_timeout(Duration::from_millis(500)),
    );
    h.runtime.hold_state.store(true, Ordering::SeqCst);
    let s2 = Arc::clone(&service);
    let id2 = id.clone();
    let observer = tokio::spawn(async move { status_result(&s2, &id2).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    stop_c(&service, &id).await.expect("stop");
    remove(&service, &id).await.expect("remove");
    h.runtime
        .state_returns_stopped
        .store(true, Ordering::SeqCst);
    h.runtime.hold_state.store(false, Ordering::SeqCst);
    // 観測の応答は記録の値か NOT_FOUND のどちらか。復活しないことは後続の照会で確かめる。
    let _ = observer.await.expect("observer");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let err = status_result(&service, &id).await.expect_err("removed");
    assert_eq!(err.code(), Code::NotFound);
}

// ---- #4175（#4173 の E2）: ListContainers の状態フィルタでの自然終了の取り込み ----

async fn list_with_state(service: &CriRuntimeService, state: Option<S>) -> Vec<v1::Container> {
    RuntimeService::list_containers(
        service,
        Request::new(v1::ListContainersRequest {
            filter: Some(v1::ContainerFilter {
                state: state.map(|s| v1::ContainerStateValue { state: s as i32 }),
                ..Default::default()
            }),
        }),
    )
    .await
    .expect("list")
    .into_inner()
    .containers
}

async fn running_n(h: &Harness, n: usize) -> Vec<String> {
    let sb = run_sandbox(&h.service).await;
    let mut ids = Vec::new();
    for i in 0..n {
        let id = create(&h.service, &sb, &format!("c{i}"))
            .await
            .expect("create");
        start(&h.service, &id).await.expect("start");
        ids.push(id);
    }
    ids
}

fn stop_in_fake(rt: &FakeRuntime, id: &str, code: i32) {
    rt.state_stopped_ids
        .lock()
        .unwrap()
        .insert(id.to_owned(), (code, 0));
}

fn count_observe(h: &Harness, code: &str) -> usize {
    observe_outcomes(h).iter().filter(|c| **c == code).count()
}

/// CRI-1・CRI-2: 自然終了したコンテナは EXITED のフィルタで返り、RUNNING のフィルタでは返らない。
#[tokio::test]
async fn cri_1_4175_list_exited_filter_returns_natural_exit() {
    let h = harness();
    let id = running_one(&h).await;
    stop_in_fake(&h.runtime, &id, 3);
    let exited = list_with_state(&h.service, Some(S::ContainerExited)).await;
    assert_eq!(
        exited.iter().map(|c| c.id.clone()).collect::<Vec<_>>(),
        vec![id.clone()]
    );
    assert!(
        list_with_state(&h.service, Some(S::ContainerRunning))
            .await
            .is_empty()
    );
    let st = status(&h.service, &id).await;
    assert_eq!(
        (st.state, st.exit_code, st.reason.as_str()),
        (S::ContainerExited as i32, 3, "Error")
    );
    assert!(st.finished_at > 0);
    assert_eq!(count_calls(&h, "stop "), 0);
}

/// CRI-1: 自然終了 1 件と running 2 件の一覧で、状態ごとの件数が具体値で一致する。
#[tokio::test]
async fn cri_1_4175_mixed_list_counts() {
    let h = harness();
    let ids = running_n(&h, 3).await;
    stop_in_fake(&h.runtime, &ids[1], 1);
    assert_eq!(
        list_with_state(&h.service, Some(S::ContainerExited))
            .await
            .len(),
        1
    );
    assert_eq!(
        list_with_state(&h.service, Some(S::ContainerRunning))
            .await
            .len(),
        2
    );
    let all = list_with_state(&h.service, None).await;
    assert_eq!(all.len(), 3);
    assert_eq!(
        all.iter()
            .filter(|c| c.state == S::ContainerExited as i32)
            .count(),
        1
    );
    assert_eq!(
        all.iter()
            .filter(|c| c.state == S::ContainerRunning as i32)
            .count(),
        2
    );
}

/// REPAIR-4: 観測に失敗したコンテナは記録の値で返り、他のコンテナの取り込みに影響しない。
#[tokio::test]
async fn repair4_4175_partial_failure_does_not_affect_others() {
    let h = harness();
    let ids = running_n(&h, 3).await;
    h.runtime
        .fail_state_ids
        .lock()
        .unwrap()
        .insert(ids[0].clone(), ErrorCode::Unavailable);
    stop_in_fake(&h.runtime, &ids[1], 2);
    stop_in_fake(&h.runtime, &ids[2], 4);
    assert_eq!(
        list_with_state(&h.service, Some(S::ContainerExited))
            .await
            .len(),
        2
    );
    assert_eq!(count_observe(&h, "OK"), 2);
    assert_eq!(count_observe(&h, "UNAVAILABLE"), 1);
    let running = list_with_state(&h.service, Some(S::ContainerRunning)).await;
    assert_eq!(
        running.iter().map(|c| c.id.clone()).collect::<Vec<_>>(),
        vec![ids[0].clone()]
    );
    // 失敗した記録は ContainerStatus でも running のまま（失敗は成功応答に影響しない）。
    assert_eq!(
        status(&h.service, &ids[0]).await.state,
        S::ContainerRunning as i32
    );
}

/// REPAIR-5: 候補が 64 件を超えても 1 回の List の読み取りは 64 回以下で、`RESOURCE_EXHAUSTED` は 1 件。
/// 読まなかった分は次の List で先に読まれる。
#[tokio::test]
async fn repair5_4175_list_reads_at_most_64_and_records_exhausted_once() {
    let h = harness();
    let ids = running_n(&h, 65).await;
    let last = ids.last().unwrap().clone();
    stop_in_fake(&h.runtime, &last, 9);
    let before = state_calls(&h);
    let first = list_with_state(&h.service, Some(S::ContainerExited)).await;
    assert!(state_calls(&h) - before <= 64);
    assert_eq!(count_observe(&h, "RESOURCE_EXHAUSTED"), 1);
    // 最後に作った 1 件は created_at の昇順で切り捨てられた側。
    assert!(first.is_empty());
    let second = list_with_state(&h.service, Some(S::ContainerExited)).await;
    assert_eq!(
        second.iter().map(|c| c.id.clone()).collect::<Vec<_>>(),
        vec![last]
    );
}

/// REPAIR-5: CREATED・UNKNOWN のフィルタでは実行層を読まない。
#[tokio::test]
async fn repair5_4175_created_or_unknown_filter_does_not_read() {
    let h = harness();
    let _ = running_n(&h, 2).await;
    let before = state_calls(&h);
    let _ = list_with_state(&h.service, Some(S::ContainerCreated)).await;
    let _ = list_with_state(&h.service, Some(S::ContainerUnknown)).await;
    assert_eq!(state_calls(&h), before);
}

/// REPAIR-5: 先行する List の worker が残っている間の List は実行層を読まず、保留が明ければ排他が外れる。
#[tokio::test]
async fn repair5_4175_concurrent_list_skips_while_worker_remains() {
    let h = harness();
    let id = running_one(&h).await;
    let service = h
        .service
        .with_exit_observe_timeout(Duration::from_millis(100));
    h.runtime.hold_state.store(true, Ordering::SeqCst);
    let first = list_with_state(&service, None).await;
    assert_eq!(first[0].state, S::ContainerRunning as i32);
    let calls = h.runtime.state_calls.load(Ordering::SeqCst);
    let second = list_with_state(&service, None).await;
    assert_eq!(second[0].state, S::ContainerRunning as i32);
    assert_eq!(h.runtime.state_calls.load(Ordering::SeqCst), calls);
    stop_in_fake(&h.runtime, &id, 5);
    h.runtime.hold_state.store(false, Ordering::SeqCst);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let exited = list_with_state(&service, Some(S::ContainerExited)).await;
        if exited.len() == 1 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "busy flag must be released"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// REPAIR-4: 観測が正常に終わった List は、確定し忘れの `INTERNAL` を記録しない（OK だけが読み取りの数だけ並ぶ）。
#[tokio::test]
async fn repair4_4175_successful_list_records_no_internal() {
    let h = harness();
    let ids = running_n(&h, 2).await;
    stop_in_fake(&h.runtime, &ids[0], 1);
    let _ = list_with_state(&h.service, Some(S::ContainerExited)).await;
    assert_eq!(count_observe(&h, "OK"), 2);
    assert_eq!(observe_outcomes(&h).len(), 2);
    assert_eq!(count_observe(&h, "INTERNAL"), 0);
}

/// REPAIR-4・REPAIR-5: 期限切れは `DEADLINE_EXCEEDED` を 1 件だけ記録し、遅れて戻った読み取りは重ねて記録しない。
/// 予算切れで読まなかった候補は `RESOURCE_EXHAUSTED` を別に 1 件記録する。
#[tokio::test]
async fn repair4_4175_expired_list_records_deadline_once_and_exhausted_once() {
    let h = harness();
    let count = |code: &str| {
        h.recorder
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.kind().as_str() == "cri.container_exit_observe")
            .filter(|s| code_name(s.code()) == code)
            .count()
    };
    let _ = running_n(&h, 2).await;
    let service = h
        .service
        .with_exit_observe_timeout(Duration::from_millis(100));
    h.runtime.hold_state.store(true, Ordering::SeqCst);
    let _ = list_with_state(&service, None).await;
    h.runtime.hold_state.store(false, Ordering::SeqCst);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while count("RESOURCE_EXHAUSTED") == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "skipped candidates must be recorded"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count("DEADLINE_EXCEEDED"), 1);
    assert_eq!(count("RESOURCE_EXHAUSTED"), 1);
    assert_eq!(count("INTERNAL"), 0);
    assert_eq!(count("OK"), 0);
}

/// REPAIR-5・REPAIR-4: 期限切れ後に保留が明けても worker は実行層を追加で呼ばず、遅れた OK を記録せず、排他を解除する（#4175）。
#[tokio::test]
async fn repair5_4175_expired_worker_makes_no_further_state_calls() {
    let h = harness();
    let _ = running_n(&h, 3).await;
    let count = |code: &str| {
        h.recorder
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.kind().as_str() == "cri.container_exit_observe")
            .filter(|s| code_name(s.code()) == code)
            .count()
    };
    let service = h
        .service
        .with_exit_observe_timeout(Duration::from_millis(100));
    let before = h.runtime.state_calls.load(Ordering::SeqCst);
    h.runtime.hold_state.store(true, Ordering::SeqCst);
    let _ = list_with_state(&service, None).await;
    h.runtime.hold_state.store(false, Ordering::SeqCst);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while count("RESOURCE_EXHAUSTED") == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "worker must finish and release"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(h.runtime.state_calls.load(Ordering::SeqCst) - before, 1);
    assert_eq!(count("OK"), 0);
    assert_eq!(count("DEADLINE_EXCEEDED"), 1);
    // 印と排他が残らないので、次の List は残りの候補を読む。
    let _ = list_with_state(&service, None).await;
    assert!(h.runtime.state_calls.load(Ordering::SeqCst) - before > 1);
}

/// CRI-2: List の観測の保留中でも StopContainer は拒否されず、Stop の値が後から届いた観測で上書きされない。
#[tokio::test]
async fn cri_2_4175_stop_during_list_observation_wins() {
    let h = harness();
    let id = running_one(&h).await;
    let service = Arc::new(
        h.service
            .with_exit_observe_timeout(Duration::from_millis(100)),
    );
    h.runtime.hold_state.store(true, Ordering::SeqCst);
    let s2 = Arc::clone(&service);
    let lister = tokio::spawn(async move { list_with_state(&s2, None).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    h.runtime.stop_exit_code.store(137, Ordering::SeqCst);
    stop_c(&service, &id)
        .await
        .expect("stop must not be rejected");
    lister.await.expect("lister");
    stop_in_fake(&h.runtime, &id, 3);
    h.runtime.hold_state.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let st = status(&service, &id).await;
    assert_eq!((st.state, st.exit_code), (S::ContainerExited as i32, 137));
}

// ---- #4286: RuntimeService の Exec の URL 発行時にインスタンスを記録する（CRI-5・SEC-1・CORE-1） ----

/// 発行された要求を記録して 200 を返すテスト用ハンドラ（Exec を結線済みと答える）。
#[cfg(unix)]
#[derive(Default)]
struct RecordingHandler(Mutex<Vec<fandhe_container_cri::streaming::StreamRequest>>);

#[cfg(unix)]
impl fandhe_container_cri::streaming::StreamHandler for RecordingHandler {
    fn wiring(&self) -> fandhe_container_cri::streaming::StreamWiring {
        fandhe_container_cri::streaming::StreamWiring::only(
            fandhe_container_cri::streaming::StreamKind::Exec,
        )
        .with_exec_tty()
        .with_exec_relative_command()
    }

    fn handle(
        &self,
        request: fandhe_container_cri::streaming::StreamRequest,
        _http: hyper::Request<hyper::body::Incoming>,
        _permit: fandhe_container_cri::streaming::ConnectionPermit,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = hyper::Response<fandhe_container_cri::streaming::StreamBody>,
                > + Send
                + '_,
        >,
    > {
        self.0.lock().unwrap().push(request);
        Box::pin(async {
            hyper::Response::new(fandhe_container_cri::streaming::StreamBody::empty())
        })
    }
}

#[cfg(unix)]
struct ExecHarness {
    h: Harness,
    handler: Arc<RecordingHandler>,
    server: fandhe_container_cri::streaming::StreamingServer,
}

#[cfg(unix)]
async fn exec_harness(exit_observe_timeout: Option<Duration>) -> ExecHarness {
    let handler = Arc::new(RecordingHandler::default());
    let server = fandhe_container_cri::streaming::StreamingServer::bind_with_handler(
        fandhe_container_cri::streaming::StreamingConfig::default(),
        handler.clone(),
    )
    .await
    .expect("bind");
    let runtime = Arc::new(FakeRuntime::default());
    let bundles = Arc::new(FakeBundles::default());
    let recorder = Arc::new(Collect::default());
    let mut service = CriRuntimeService::with_recorder(recorder.clone()).with_runtime(
        RuntimeAdapter::new(Arc::new(Shared(runtime.clone()))),
        bundles.clone(),
    );
    if let Some(t) = exit_observe_timeout {
        service = service.with_exit_observe_timeout(t);
    }
    let service = service.with_streaming(server.issuer());
    ExecHarness {
        h: Harness {
            service,
            runtime,
            bundles,
            recorder,
        },
        handler,
        server,
    }
}

#[cfg(unix)]
async fn issue_exec(h: &Harness, container_id: &str) -> Result<String, Status> {
    use fandhe_container_cri::runtime::v1::runtime_service_server::RuntimeService as _;
    h.service
        .exec(Request::new(v1::ExecRequest {
            container_id: container_id.to_string(),
            cmd: vec!["/bin/true".to_string()],
            tty: false,
            stdin: false,
            stdout: true,
            stderr: false,
        }))
        .await
        .map(|r| r.into_inner().url)
}

/// 発行した URL へ GET を送り、ハンドラが受けた最後の要求の Exec のインスタンスを返す。
#[cfg(unix)]
async fn fetch_and_instance(x: &ExecHarness, url: &str) -> Option<u64> {
    use std::io::{Read, Write};
    let addr = x.server.local_addr();
    let rest = url.strip_prefix("http://").expect("http url");
    let path = rest[rest.find('/').expect("path")..].to_string();
    tokio::task::spawn_blocking(move || {
        let mut stream =
            std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let raw = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(raw.as_bytes()).expect("write");
        let mut out = Vec::new();
        let _ = stream.read_to_end(&mut out);
    })
    .await
    .expect("join");
    let got = x.handler.0.lock().unwrap();
    match got.last().expect("handler received the request") {
        fandhe_container_cri::streaming::StreamRequest::Exec { instance, .. } => *instance,
        other => panic!("unexpected request: {other:?}"),
    }
}

/// CRI-5・SEC-1・CORE-1（#4286）: 実行層が報告したインスタンスが、発行時に保存した要求へ入る。
/// create 時の値（#4322）と発行時の値が同じなので発行される。
#[cfg(unix)]
#[tokio::test]
async fn cri5_4286_exec_url_records_runtime_instance() {
    let x = exec_harness(None).await;
    *x.h.runtime.create_instance.lock().unwrap() = Some(7);
    let sb = run_sandbox(&x.h.service).await;
    let id = running_container(&x.h, &sb, "c").await;
    let url = issue_exec(&x.h, &id).await.expect("exec");
    assert_eq!(fetch_and_instance(&x, &url).await, Some(7));
}

/// CRI-5・SEC-1（#4286・#4322）: 保存される値は発行時のもので、発行後の作り直し（識別子の変化）で書き換わらない。
/// 作り直し後の新しい Exec は create 時の値と合わず、URL を発行しない。
#[cfg(unix)]
#[tokio::test]
async fn cri5_4286_exec_url_keeps_issue_time_instance_after_recreate() {
    let x = exec_harness(None).await;
    *x.h.runtime.create_instance.lock().unwrap() = Some(7);
    let sb = run_sandbox(&x.h.service).await;
    let id = running_container(&x.h, &sb, "c").await;
    let old_url = issue_exec(&x.h, &id).await.expect("exec");
    x.h.runtime.instances.lock().unwrap().insert(id.clone(), 8);
    let e = issue_exec(&x.h, &id).await.expect_err("recreated");
    assert_eq!(e.code(), Code::FailedPrecondition);
    assert_eq!(
        e.message(),
        "container was recreated after it was created through CRI"
    );
    assert_eq!(fetch_and_instance(&x, &old_url).await, Some(7));
    assert_eq!(x.handler.0.lock().unwrap().len(), 1);
}

/// CRI-2・CRI-6・SEC-1（#4322）: CRI の外で作り直された（create 時と違う値の）コンテナへの Exec は、
/// URL を発行する前に `FAILED_PRECONDITION` で拒否する。
#[cfg(unix)]
#[tokio::test]
async fn cri6_sec1_4322_exec_rejects_container_recreated_before_exec() {
    let x = exec_harness(None).await;
    *x.h.runtime.create_instance.lock().unwrap() = Some(7);
    let sb = run_sandbox(&x.h.service).await;
    let id = running_container(&x.h, &sb, "c").await;
    x.h.runtime.instances.lock().unwrap().insert(id.clone(), 8);
    let e = issue_exec(&x.h, &id).await.expect_err("recreated");
    assert_eq!(e.code(), Code::FailedPrecondition);
    assert_eq!(
        e.message(),
        "container was recreated after it was created through CRI"
    );
    assert!(x.handler.0.lock().unwrap().is_empty());
}

/// CRI-2・CRI-6・SEC-1（#4322）: create 時の値が無い記録（旧版の記録・write-ahead 段階で落ちた記録と同じ形）に
/// 対し、現在値が報告されるなら fail-closed で拒否する。
#[cfg(unix)]
#[tokio::test]
async fn cri6_sec1_4322_exec_rejects_when_record_has_no_instance() {
    let x = exec_harness(None).await;
    let sb = run_sandbox(&x.h.service).await;
    let id = running_container(&x.h, &sb, "c").await;
    x.h.runtime.instances.lock().unwrap().insert(id.clone(), 7);
    let e = issue_exec(&x.h, &id)
        .await
        .expect_err("no recorded instance");
    assert_eq!(e.code(), Code::FailedPrecondition);
    assert_eq!(
        e.message(),
        "container was recreated after it was created through CRI"
    );
    assert!(x.handler.0.lock().unwrap().is_empty());
}

/// CRI-5（#4286）: 実行層が識別子を報告しなければ `None`（保護されない残余。doc に記載）。
#[cfg(unix)]
#[tokio::test]
async fn cri5_4286_exec_url_without_reported_instance_is_none() {
    let x = exec_harness(None).await;
    let sb = run_sandbox(&x.h.service).await;
    let id = running_container(&x.h, &sb, "c").await;
    let url = issue_exec(&x.h, &id).await.expect("exec");
    assert_eq!(fetch_and_instance(&x, &url).await, None);
}

/// SEC-1（#4286）: 発行時に状態を読めなければ URL を発行しない（fail-closed）。
#[cfg(unix)]
#[tokio::test]
async fn cri5_4286_exec_state_not_found_fails_rpc() {
    let x = exec_harness(None).await;
    let sb = run_sandbox(&x.h.service).await;
    let id = running_container(&x.h, &sb, "c").await;
    x.h.runtime
        .fail_state_ids
        .lock()
        .unwrap()
        .insert(id.clone(), ErrorCode::NotFound);
    let e = issue_exec(&x.h, &id).await.expect_err("not found");
    assert_eq!(e.code(), Code::NotFound);
    assert_eq!(e.message(), "container not found");
    assert!(x.handler.0.lock().unwrap().is_empty());
}

/// REPAIR-5（#4286）: 発行時の状態読み取りは有界で、期限で `DEADLINE_EXCEEDED` になる。
#[cfg(unix)]
#[tokio::test]
async fn repair5_4286_exec_state_read_is_bounded() {
    let x = exec_harness(Some(Duration::from_millis(50))).await;
    let sb = run_sandbox(&x.h.service).await;
    let id = running_container(&x.h, &sb, "c").await;
    x.h.runtime.hold_state.store(true, Ordering::SeqCst);
    let e = issue_exec(&x.h, &id).await.expect_err("deadline");
    x.h.runtime.hold_state.store(false, Ordering::SeqCst);
    assert_eq!(e.code(), Code::DeadlineExceeded);
    assert!(x.handler.0.lock().unwrap().is_empty());
}

/// 偽のリオープナー。渡された ID を記録し、`fail` があればそのエラーを返す。
#[derive(Default)]
struct FakeReopener {
    calls: Mutex<Vec<String>>,
    fail: Mutex<Option<ErrorCode>>,
}

impl ContainerLogReopener for FakeReopener {
    fn reopen(
        &self,
        id: &ContainerId,
        _deadline: Instant,
        _cancel: &fandhe_container_cri::runtime_service::ReopenCancel,
    ) -> Result<(), TraitError> {
        self.calls.lock().unwrap().push(id.as_str().to_owned());
        match *self.fail.lock().unwrap() {
            Some(code) => Err(TraitError::new(code, "reopen failed")),
            None => Ok(()),
        }
    }
}

async fn reopen(service: &CriRuntimeService, id: &str) -> Result<(), Status> {
    RuntimeService::reopen_container_log(
        service,
        Request::new(v1::ReopenContainerLogRequest {
            container_id: id.into(),
        }),
    )
    .await
    .map(|_| ())
}

/// log_path つきで作る（sandbox の log_directory も付ける）。
async fn create_with_log(service: &CriRuntimeService, name: &str) -> String {
    let sb = RuntimeService::run_pod_sandbox(
        service,
        Request::new(v1::RunPodSandboxRequest {
            config: Some(PodSandboxConfig {
                metadata: Some(PodSandboxMetadata {
                    name: "pod".into(),
                    uid: "uid-1".into(),
                    namespace: "ns".into(),
                    attempt: 0,
                }),
                log_directory: "/var/log/pods/ns_pod_uid-1".into(),
                ..Default::default()
            }),
            runtime_handler: String::new(),
        }),
    )
    .await
    .expect("run sandbox")
    .into_inner()
    .pod_sandbox_id;
    let mut cfg = container(name);
    cfg.log_path = "c/0.log".into();
    RuntimeService::create_container(
        service,
        Request::new(v1::CreateContainerRequest {
            pod_sandbox_id: sb,
            config: Some(cfg),
            sandbox_config: None,
        }),
    )
    .await
    .expect("create")
    .into_inner()
    .container_id
}

/// CRI-2・SUP-7・REPAIR-12（#4652）: running で成功し、リオープナーへ同じ ID が渡る。
#[tokio::test]
async fn cri_2_reopen_container_log_running_reaches_reopener() {
    let h = harness();
    let fake = Arc::new(FakeReopener::default());
    let service = h.service.with_log_reopener(fake.clone());
    let id = create_with_log(&service, "c").await;
    start(&service, &id).await.expect("start");
    reopen(&service, &id).await.expect("reopen");
    assert_eq!(fake.calls.lock().unwrap().clone(), vec![id]);
}

/// CRI-2・SUP-7（#4652）: running でない（created・exited）は `FAILED_PRECONDITION` で、リオープナーを呼ばない。
#[tokio::test]
async fn cri_2_reopen_container_log_not_running_is_rejected() {
    let h = harness();
    let fake = Arc::new(FakeReopener::default());
    let service = h.service.with_log_reopener(fake.clone());
    let id = create_with_log(&service, "c").await;
    let err = reopen(&service, &id).await.expect_err("created");
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(err.message(), "container is not running");
    start(&service, &id).await.expect("start");
    stop_c(&service, &id).await.expect("stop");
    let err = reopen(&service, &id).await.expect_err("exited");
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(err.message(), "container is not running");
    assert!(fake.calls.lock().unwrap().is_empty());
}

/// CRI-2・CRI-1（#4652・#4174）: 実行層が自然終了を報告した後の開き直しは、自然終了を先に取り込み、終了した supervisor へ
/// 接続して `UNAVAILABLE` になる代わりに `FAILED_PRECONDITION` で返す。リオープナーは呼ばない。
#[tokio::test]
async fn cri_2_reopen_container_log_after_natural_exit_is_rejected() {
    let h = harness();
    let fake = Arc::new(FakeReopener::default());
    let service = h.service.with_log_reopener(fake.clone());
    let id = create_with_log(&service, "c").await;
    start(&service, &id).await.expect("start");
    h.runtime.state_exit_code.store(0, Ordering::SeqCst);
    h.runtime
        .state_returns_stopped
        .store(true, Ordering::SeqCst);
    let err = reopen(&service, &id).await.expect_err("exited naturally");
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(err.message(), "container is not running");
    assert!(fake.calls.lock().unwrap().is_empty());
}

/// CRI-2（#4652）: 未知の ID は `NOT_FOUND`、空の ID は `INVALID_ARGUMENT`。
#[tokio::test]
async fn cri_2_reopen_container_log_unknown_id() {
    let h = harness();
    let fake = Arc::new(FakeReopener::default());
    let service = h.service.with_log_reopener(fake.clone());
    let err = reopen(&service, "nope").await.expect_err("unknown");
    assert_eq!(err.code(), Code::NotFound);
    let err = reopen(&service, "").await.expect_err("empty");
    assert_eq!(err.code(), Code::InvalidArgument);
    assert!(fake.calls.lock().unwrap().is_empty());
}

/// CRI-2・SUP-7（#4652）: log_path の無いコンテナは `FAILED_PRECONDITION`。
#[tokio::test]
async fn cri_2_reopen_container_log_without_log_path_is_rejected() {
    let h = harness();
    let fake = Arc::new(FakeReopener::default());
    let service = h.service.with_log_reopener(fake.clone());
    let sb = run_sandbox(&service).await;
    let id = create(&service, &sb, "c").await.expect("create");
    start(&service, &id).await.expect("start");
    let err = reopen(&service, &id).await.expect_err("no log path");
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(err.message(), "the container has no CRI log path");
    assert!(fake.calls.lock().unwrap().is_empty());
}

/// CRI-2・SUP-7（#4652）: リオープナーのエラーは code のまま返る。
#[tokio::test]
async fn cri_2_reopen_container_log_reopener_error_keeps_code() {
    let h = harness();
    let fake = Arc::new(FakeReopener::default());
    let service = h.service.with_log_reopener(fake.clone());
    let id = create_with_log(&service, "c").await;
    start(&service, &id).await.expect("start");
    for (code, want) in [
        (ErrorCode::Unavailable, Code::Unavailable),
        (ErrorCode::FailedPrecondition, Code::FailedPrecondition),
        (ErrorCode::PermissionDenied, Code::PermissionDenied),
    ] {
        *fake.fail.lock().unwrap() = Some(code);
        let err = reopen(&service, &id).await.expect_err("fails");
        assert_eq!(err.code(), want);
    }
}

/// CRI-2・REPAIR-3（#4652）: リオープナー未注入は `UNIMPLEMENTED`。
#[tokio::test]
async fn cri_2_reopen_container_log_without_reopener_is_unimplemented() {
    let h = harness();
    let id = create_with_log(&h.service, "c").await;
    start(&h.service, &id).await.expect("start");
    let err = reopen(&h.service, &id).await.expect_err("unimplemented");
    assert_eq!(err.code(), Code::Unimplemented);
}

/// 解放されるまで止まるリオープナー（処理スレッドの枠の試験用）。
#[derive(Default)]
struct BlockingReopener {
    entered: Mutex<usize>,
    released: Mutex<bool>,
    cv: std::sync::Condvar,
}

impl ContainerLogReopener for BlockingReopener {
    fn reopen(
        &self,
        _id: &ContainerId,
        deadline: Instant,
        _cancel: &fandhe_container_cri::runtime_service::ReopenCancel,
    ) -> Result<(), TraitError> {
        *self.entered.lock().unwrap() += 1;
        let mut released = self.released.lock().unwrap();
        while !*released {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(TraitError::new(ErrorCode::Timeout, "not released"));
            }
            released = self.cv.wait_timeout(released, left).unwrap().0;
        }
        Ok(())
    }
}

/// 取り消しの旗が立つまで（または期限まで）待ち、旗を見たか・受けた期限の残りを記録するリオープナー（#4652）。
#[derive(Default)]
struct CancelAwareReopener {
    saw_cancel: std::sync::atomic::AtomicBool,
    budget_ms: Mutex<Option<u128>>,
}

impl ContainerLogReopener for CancelAwareReopener {
    fn reopen(
        &self,
        _id: &ContainerId,
        deadline: Instant,
        cancel: &fandhe_container_cri::runtime_service::ReopenCancel,
    ) -> Result<(), TraitError> {
        let cancel = cancel.flag();
        *self.budget_ms.lock().unwrap() = Some(
            deadline
                .saturating_duration_since(Instant::now())
                .as_millis(),
        );
        while Instant::now() < deadline {
            if cancel.load(std::sync::atomic::Ordering::Acquire) {
                self.saw_cancel
                    .store(true, std::sync::atomic::Ordering::Release);
                return Err(TraitError::new(ErrorCode::Unavailable, "cancelled"));
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        Err(TraitError::new(ErrorCode::Timeout, "not cancelled"))
    }
}

/// REPAIR-5・#4652: 状態照会と開き直しの待ちは受付の時点で決めた 1 つの絶対期限を共有する。実行層の `state` が止まり、
/// 照会が `grpc-timeout`（300 ms）を使い切ったら、開き直しの処理スレッドを起動せずに `DEADLINE_EXCEEDED` を返す
/// （照会の上限 1 秒と開き直しの 5 秒を足して待たない）。
#[tokio::test]
async fn repair5_4652_reopen_shares_one_deadline_with_state_query() {
    let h = harness();
    let fake = Arc::new(FakeReopener::default());
    let service = h.service.with_log_reopener(fake.clone());
    let id = create_with_log(&service, "c").await;
    start(&service, &id).await.expect("start");
    h.runtime.hold_state.store(true, Ordering::SeqCst);
    let mut req = Request::new(v1::ReopenContainerLogRequest {
        container_id: id.clone(),
    });
    req.metadata_mut()
        .insert("grpc-timeout", "300m".parse().unwrap());
    let started = Instant::now();
    let err = RuntimeService::reopen_container_log(&service, req)
        .await
        .expect_err("the state query used up the deadline");
    let elapsed = started.elapsed();
    h.runtime.hold_state.store(false, Ordering::SeqCst);
    assert_eq!(err.code(), Code::DeadlineExceeded);
    assert_eq!(
        err.message(),
        "the container log reopen did not complete within the deadline"
    );
    assert!(fake.calls.lock().unwrap().is_empty());
    assert!(
        elapsed < std::time::Duration::from_millis(900),
        "{elapsed:?}"
    );
}

/// CRI-2・REPAIR-5・#4652: RPC の future が破棄されたら（期限切れ・取り消し）リオープナーに取り消しの旗が届き、
/// `grpc-timeout` が既定（5 秒）より短ければリオープナーの期限もそれに合わせる。
#[tokio::test]
async fn cri2_4652_dropped_rpc_cancels_reopener_and_grpc_timeout_bounds_deadline() {
    let h = harness();
    let fake = Arc::new(CancelAwareReopener::default());
    let service = h.service.with_log_reopener(fake.clone());
    let id = create_with_log(&service, "c").await;
    start(&service, &id).await.expect("start");
    let mut req = Request::new(v1::ReopenContainerLogRequest {
        container_id: id.clone(),
    });
    req.metadata_mut()
        .insert("grpc-timeout", "2S".parse().unwrap());
    let rpc = RuntimeService::reopen_container_log(&service, req);
    let dropped = tokio::time::timeout(std::time::Duration::from_millis(200), rpc).await;
    assert!(dropped.is_err(), "the rpc must still be waiting");
    let until = Instant::now() + std::time::Duration::from_secs(2);
    while !fake.saw_cancel.load(std::sync::atomic::Ordering::Acquire) {
        assert!(
            Instant::now() < until,
            "the reopener did not see the cancel"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let budget = fake.budget_ms.lock().unwrap().expect("called");
    // 処理スレッドの期限は応答の余裕（200 ms）だけ RPC の期限より手前になる。
    assert!((1300..=1800).contains(&budget), "{budget}");
}

/// 取り消しの後始末を登録し、旗を見ずに期限まで待つリオープナー（後始末が取り消しの瞬間に呼ばれることの確認用。#4652）。
#[derive(Default)]
struct HookReopener {
    hook_called: Arc<std::sync::atomic::AtomicBool>,
}

impl ContainerLogReopener for HookReopener {
    fn reopen(
        &self,
        _id: &ContainerId,
        deadline: Instant,
        cancel: &fandhe_container_cri::runtime_service::ReopenCancel,
    ) -> Result<(), TraitError> {
        let called = Arc::clone(&self.hook_called);
        cancel.on_cancel(Box::new(move || {
            called.store(true, std::sync::atomic::Ordering::Release);
        }));
        while Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        Err(TraitError::new(ErrorCode::Timeout, "not cancelled"))
    }
}

/// CRI-2・REPAIR-5・#4652: RPC の future が破棄されたら、リオープナーが旗を見るのを待たずに、登録した後始末
/// （本番では supervisor との接続の `shutdown`）がその場で呼ばれる。
#[tokio::test]
async fn cri2_4652_dropped_rpc_runs_registered_cancel_hook_immediately() {
    let h = harness();
    let fake = Arc::new(HookReopener::default());
    let service = h.service.with_log_reopener(fake.clone());
    let id = create_with_log(&service, "c").await;
    start(&service, &id).await.expect("start");
    let mut req = Request::new(v1::ReopenContainerLogRequest {
        container_id: id.clone(),
    });
    req.metadata_mut()
        .insert("grpc-timeout", "3S".parse().unwrap());
    let rpc = RuntimeService::reopen_container_log(&service, req);
    let dropped = tokio::time::timeout(std::time::Duration::from_millis(200), rpc).await;
    assert!(dropped.is_err(), "the rpc must still be waiting");
    // 破棄の時点で後始末は呼ばれている（リオープナーは期限まで旗を見ない）。
    assert!(
        fake.hook_called.load(std::sync::atomic::Ordering::Acquire),
        "the cancel hook must run when the rpc is dropped"
    );
}

/// REPAIR-5・#4652: `ReopenContainerLog` が先に行う状態照会（自然終了の取り込み）も同時実行の枠の内側で走る。実行層の
/// `state` が止まると、照会の待ちは期限で戻って開き直しは成功するが、止まった照会の処理スレッドは枠を持ち続ける。
/// 別々のコンテナで 4 件止まると 5 件目は `UNAVAILABLE` で断られ、照会が終わると枠が返る。
#[tokio::test]
async fn repair5_4652_reopen_state_queries_are_bounded() {
    use fandhe_container_cri::runtime_service::MAX_CONTAINER_LOG_REOPENS;
    let h = harness();
    let fake = Arc::new(FakeReopener::default());
    let service = h
        .service
        .with_log_reopener(fake.clone())
        .with_exit_observe_timeout(std::time::Duration::from_millis(100));
    let sb = RuntimeService::run_pod_sandbox(
        &service,
        Request::new(v1::RunPodSandboxRequest {
            config: Some(PodSandboxConfig {
                metadata: Some(PodSandboxMetadata {
                    name: "pod".into(),
                    uid: "uid-1".into(),
                    namespace: "ns".into(),
                    attempt: 0,
                }),
                log_directory: "/var/log/pods/ns_pod_uid-1".into(),
                ..Default::default()
            }),
            runtime_handler: String::new(),
        }),
    )
    .await
    .expect("run sandbox")
    .into_inner()
    .pod_sandbox_id;
    let mut ids = Vec::new();
    for n in 0..=MAX_CONTAINER_LOG_REOPENS {
        let name = format!("c{n}");
        let mut cfg = container(&name);
        cfg.log_path = format!("{name}/0.log");
        let id = RuntimeService::create_container(
            &service,
            Request::new(v1::CreateContainerRequest {
                pod_sandbox_id: sb.clone(),
                config: Some(cfg),
                sandbox_config: None,
            }),
        )
        .await
        .expect("create")
        .into_inner()
        .container_id;
        start(&service, &id).await.expect("start");
        ids.push(id);
    }
    h.runtime.hold_state.store(true, Ordering::SeqCst);
    for id in ids.iter().take(MAX_CONTAINER_LOG_REOPENS) {
        reopen(&service, id)
            .await
            .expect("the observe times out and the reopen succeeds");
    }
    let last = ids.last().expect("one more container");
    let err = reopen(&service, last)
        .await
        .expect_err("the slots are held by the stuck state queries");
    assert_eq!(err.code(), Code::Unavailable);
    assert_eq!(
        err.message(),
        "too many container log reopens are in progress"
    );
    h.runtime.hold_state.store(false, Ordering::SeqCst);
    let until = Instant::now() + std::time::Duration::from_secs(10);
    loop {
        match reopen(&service, last).await {
            Ok(()) => break,
            Err(e) => {
                assert_eq!(e.code(), Code::Unavailable);
                assert!(Instant::now() < until, "the slots were not released");
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
    }
    assert_eq!(
        fake.calls.lock().unwrap().len(),
        MAX_CONTAINER_LOG_REOPENS + 1
    );
}

/// REPAIR-5・#4652: 同時に走る `ReopenContainerLog` の処理スレッドは `MAX_CONTAINER_LOG_REOPENS` 件まで。超えた要求は
/// リオープナーを呼ばずに `UNAVAILABLE` で断り、枠は処理スレッドが終わると返る。
#[tokio::test]
async fn repair5_4652_reopen_workers_are_bounded() {
    use fandhe_container_cri::runtime_service::MAX_CONTAINER_LOG_REOPENS;
    assert_eq!(MAX_CONTAINER_LOG_REOPENS, 4);
    let h = harness();
    let fake = Arc::new(BlockingReopener::default());
    let service = h.service.with_log_reopener(fake.clone());
    let id = create_with_log(&service, "c").await;
    start(&service, &id).await.expect("start");
    let over = async {
        let until = Instant::now() + std::time::Duration::from_secs(5);
        while *fake.entered.lock().unwrap() < MAX_CONTAINER_LOG_REOPENS {
            assert!(
                Instant::now() < until,
                "the 4 reopens did not reach the reopener"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let err = reopen(&service, &id).await.expect_err("over the limit");
        let entered = *fake.entered.lock().unwrap();
        *fake.released.lock().unwrap() = true;
        fake.cv.notify_all();
        (err, entered)
    };
    let (a, b, c, d, (err, entered)) = tokio::join!(
        reopen(&service, &id),
        reopen(&service, &id),
        reopen(&service, &id),
        reopen(&service, &id),
        over
    );
    assert_eq!(err.code(), Code::Unavailable);
    assert_eq!(
        err.message(),
        "too many container log reopens are in progress"
    );
    assert_eq!(entered, MAX_CONTAINER_LOG_REOPENS);
    for r in [a, b, c, d] {
        r.expect("bounded reopen");
    }
    // 枠が返った後は再び受ける。
    reopen(&service, &id)
        .await
        .expect("reopen after the slots are released");
}

/// CRI-2・#4652: 取り消しの後で登録した後始末はその場で呼ばれ、取り消しを繰り返しても後始末は 1 回だけ呼ばれる。
#[test]
fn cri2_4652_reopen_cancel_runs_each_hook_once() {
    use fandhe_container_cri::runtime_service::ReopenCancel;
    use std::sync::atomic::AtomicUsize;
    let cancel = ReopenCancel::default();
    let early = Arc::new(AtomicUsize::new(0));
    let e2 = Arc::clone(&early);
    cancel.on_cancel(Box::new(move || {
        e2.fetch_add(1, Ordering::SeqCst);
    }));
    assert_eq!(early.load(Ordering::SeqCst), 0, "not cancelled yet");
    assert!(!cancel.flag().load(Ordering::Acquire));
    cancel.cancel();
    cancel.cancel();
    assert_eq!(early.load(Ordering::SeqCst), 1);
    assert!(cancel.flag().load(Ordering::Acquire));
    let late = Arc::new(AtomicUsize::new(0));
    let l2 = Arc::clone(&late);
    cancel.on_cancel(Box::new(move || {
        l2.fetch_add(1, Ordering::SeqCst);
    }));
    assert_eq!(
        late.load(Ordering::SeqCst),
        1,
        "registered after cancel runs at once"
    );
}

// ---- #5361: ExecSync RPC（CRI-2・CRI-6・SEC-1・REPAIR-5） ----

/// 受けた起動要求を記録し、固定の出力と終了コード 3 の session を返す偽の起動役。
#[derive(Default)]
struct SyncLauncher(Mutex<Vec<fandhe_container_cri::streaming::exec::ExecLaunch>>);

impl fandhe_container_cri::streaming::exec::ExecStreamLauncher for SyncLauncher {
    fn launch(
        &self,
        req: fandhe_container_cri::streaming::exec::ExecLaunch,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<fandhe_container_cri::streaming::exec::ExecSession, CriError>,
                > + Send
                + '_,
        >,
    > {
        self.0.lock().unwrap().push(req);
        Box::pin(async {
            Ok(fandhe_container_cri::streaming::exec::ExecSession {
                stdin: None,
                stdout: Some(Box::new(&b"out"[..])),
                stderr: Some(Box::new(&b"err"[..])),
                exit: Box::pin(async { Ok(3) }),
                resize: None,
            })
        })
    }
}

fn exec_sync_harness() -> (Harness, Arc<SyncLauncher>) {
    let mut h = harness();
    let launcher = Arc::new(SyncLauncher::default());
    h.service = h.service.with_exec_sync(launcher.clone(), false);
    (h, launcher)
}

async fn exec_sync(service: &CriRuntimeService, id: &str) -> Result<v1::ExecSyncResponse, Status> {
    RuntimeService::exec_sync(
        service,
        Request::new(v1::ExecSyncRequest {
            container_id: id.into(),
            cmd: vec!["/bin/secret-cmd".into(), "secret-arg".into()],
            timeout: 0,
        }),
    )
    .await
    .map(|r| r.into_inner())
}

/// CRI-2・CRI-6・#5361: 起動役を注入しなければ `UNIMPLEMENTED`。
#[tokio::test]
async fn cri6_5361_exec_sync_without_launcher_is_unimplemented() {
    let h = harness();
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "c").await;
    let e = exec_sync(&h.service, &id).await.expect_err("unimplemented");
    assert_eq!(e.code(), Code::Unimplemented);
}

/// CRI-2・CRI-6・#5361: running のコンテナで、起動役へ stdout・stderr だけの要求と create 時のインスタンスを渡し、
/// 出力と終了コードを応答へ写す。
#[tokio::test]
async fn cri6_5361_exec_sync_returns_output_and_exit_code() {
    let (h, launcher) = exec_sync_harness();
    *h.runtime.create_instance.lock().unwrap() = Some(7);
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "c").await;
    let resp = exec_sync(&h.service, &id).await.expect("exec sync");
    assert_eq!(
        (
            resp.stdout.as_slice(),
            resp.stderr.as_slice(),
            resp.exit_code
        ),
        (&b"out"[..], &b"err"[..], 3)
    );
    let got = launcher.0.lock().unwrap();
    assert_eq!(got.len(), 1);
    let l = &got[0];
    assert_eq!(l.container_id, id);
    assert_eq!(l.cmd, ["/bin/secret-cmd", "secret-arg"]);
    assert_eq!(
        (l.tty, l.stdin, l.stdout, l.stderr, l.instance),
        (false, false, true, true, Some(7))
    );
}

/// CRI-2・CRI-6・SEC-1・#5361: running でない・CRI の外で作り直された（#4322）・create 時の値が無いのに現在値がある
/// （#4286）コンテナは、起動役を呼ばずに `FAILED_PRECONDITION` で断る。文に argv・ID を含めない。
#[tokio::test]
async fn sec1_5361_exec_sync_rejects_not_running_and_recreated() {
    let (h, launcher) = exec_sync_harness();
    let sb = run_sandbox(&h.service).await;
    let created = create(&h.service, &sb, "created").await.expect("create");
    // create 時の値が無いコンテナ。
    let no_record = running_container(&h, &sb, "no-record").await;
    h.runtime
        .instances
        .lock()
        .unwrap()
        .insert(no_record.clone(), 8);
    *h.runtime.create_instance.lock().unwrap() = Some(7);
    let recreated = running_container(&h, &sb, "recreated").await;
    h.runtime
        .instances
        .lock()
        .unwrap()
        .insert(recreated.clone(), 8);
    let recreated_msg = "container was recreated after it was created through CRI";
    for (id, msg) in [
        (&created, "container is not running"),
        (&recreated, recreated_msg),
        (&no_record, recreated_msg),
    ] {
        let e = exec_sync(&h.service, id).await.expect_err("rejected");
        assert_eq!((e.code(), e.message()), (Code::FailedPrecondition, msg));
        assert!(!e.message().contains(id.as_str()) && !e.message().contains("secret"));
    }
    assert!(launcher.0.lock().unwrap().is_empty());
}

/// REPAIR-5・#5361: `ExecSync` の枠は実行層への状態照会の前に取り、照会の処理スレッドが終わるまで持つ。`state` が
/// 止まると照会は期限で戻るがスレッドは枠を持ち続け、16 件で埋まると 17 件目は照会を始めずに `RESOURCE_EXHAUSTED`。
/// 照会が終わると枠が返る。
#[tokio::test]
async fn repair5_5361_exec_sync_state_queries_hold_the_slots() {
    use fandhe_container_cri::streaming::exec_sync::MAX_EXEC_SYNC_SESSIONS;
    let (mut h, launcher) = exec_sync_harness();
    h.service = h
        .service
        .with_exit_observe_timeout(Duration::from_millis(100));
    let sb = run_sandbox(&h.service).await;
    let id = running_container(&h, &sb, "c").await;
    h.runtime.hold_state.store(true, Ordering::SeqCst);
    for _ in 0..MAX_EXEC_SYNC_SESSIONS {
        let e = exec_sync(&h.service, &id)
            .await
            .expect_err("query times out");
        assert_ne!(e.code(), Code::ResourceExhausted);
    }
    let queries = h.runtime.state_calls.load(Ordering::SeqCst);
    let e = exec_sync(&h.service, &id)
        .await
        .expect_err("the slots are held by the stuck state queries");
    assert_eq!(
        (e.code(), e.message()),
        (
            Code::ResourceExhausted,
            "too many exec sync sessions are in progress"
        )
    );
    assert_eq!(
        h.runtime.state_calls.load(Ordering::SeqCst),
        queries,
        "the rejected request must not start a query"
    );
    h.runtime.hold_state.store(false, Ordering::SeqCst);
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        match exec_sync(&h.service, &id).await {
            Ok(_) => break,
            Err(e) => {
                assert_eq!(e.code(), Code::ResourceExhausted);
                assert!(Instant::now() < until, "the slots were not released");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
    assert_eq!(launcher.0.lock().unwrap().len(), 1);
}

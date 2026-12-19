//! CDI の完全修飾名を起動の計画（core の型）へ写す（GPU-1・GPU-4・CRI-2・#2774）。
//!
//! gpu で名前を spec から解決・集計し、`deviceNodes` をホストの `/dev` で補ってから、device cgroup の追加規則を
//! core の [`CgroupLimitPlan`] へ載せる。core は gpu に依存しない（依存は supervisor → gpu → core の一方向。
//! `docs/design/cri-devices-cdi.md` 案 B の配線の境界）。
//!
//! - 適用済み: device cgroup の追加規則（[`CdiStartPlan::apply_to_cgroup_plan`]。rootless では core が付けない）と、
//!   rootless のノードの bind の要求・env（[`CdiStartPlan::apply_to_launch_options`]。ノードの照合は core の init が
//!   pivot 前に行う。env は利用者の `--env` が同じキーを上書きする）と mounts の bind（core が `mounts[]` の後ろへ足す）
//! - 呼び出し元: start の `ProductionStartDeps`（起動オプション文書の `cdi-device` の名前を解決し、cgroup の計画と
//!   launcher の起動オプションへ載せる）と、create の書き手（plugin-cri。[`CdiStartPlan::env`] を記録する）
//! - hooks は検証して計画に持ち、start が実行ファイルの信頼を検査して、init の pivot 前の段で走らせる
//!   （[`CdiStartPlan::pre_pivot_hook`]）。`additionalGids`・`intelRdt` は `Unimplemented`（黙って落とさない）
//!
//! エラーの `message` は gpu・core の固定文言のままで、名前・パス・env の値を含まない（CRI へ返しうる。A09）。

use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use fandhe_container_core::audit_log::{
    AuditEvent, AuditRecord, AuditSink, AuditTimestamp, current_pid,
};
use fandhe_container_core::cgroups::{CgroupLimitPlan, DeviceRule};
use fandhe_container_core::exec::{DevptsGidSource, ViolationReason};
use fandhe_container_core::observability::{OpName, OpOutcome, OpRecorder};
use fandhe_container_core::oci_runtime::{
    LaunchOptions, OciConfig, OciMount, PrePivotHook, PrePivotReport, RootfsDir, RootfsPinError,
    load_config, pin_bundle_rootfs_audited,
};
use fandhe_container_core::traits::{ContainerId, ErrorCode, TraitError};

use crate::container_options::ContainerOptions;
// gpu は supervisor の Linux 限定の既存の依存（gpu -> core も既存。依存の向きは cri-devices-cdi.md 案 B）。
use fandhe_container_gpu::cdi_apply::hooks::{
    CdiCreateContainerHook, CdiHookExecutables, CdiHookOwnedDir, CdiHookRunRecorder,
    CdiHookRunSample, CdiHookState, open_hook_work_dir, run_create_container_hooks_with_recorder,
    validate_create_container_hooks, verify_hook_stage,
};
use fandhe_container_gpu::cdi_apply::mounts::cdi_bind_mounts;
use fandhe_container_gpu::cdi_apply::{
    CdiApplyError, CdiApplyErrorCode, DeviceNodeSupply, ResolvedDeviceNode, device_node_supply,
    resolve_device_nodes,
};
use fandhe_container_gpu::cdi_edits::AggregatedEdits;
use fandhe_container_gpu::cdi_paths::{PathLayouts, detect_usr_merge_layout};
use fandhe_container_gpu::cdi_resolve::resolve_cdi_devices_with_recorder;
use fandhe_container_gpu::cdi_spec::{
    CdiSpecError, CdiSpecReadRecorder, CdiSpecReadSample, EnvList,
};
use fandhe_container_gpu::cgroup_device::{device_allow_list, to_core_device_rules};

/// 計画作り全体（[`CdiStartPlan::resolve_with_recorder`]）の op 名（REPAIR-4）。
pub const CDI_PLAN_OP: &str = "supervisor.cdi_plan";
/// spec ファイル 1 本の読み込みの op 名（REPAIR-4。パスは載せない）。
pub const CDI_SPEC_READ_OP: &str = "supervisor.cdi_spec_read";
/// hook の bundle を作る作業ディレクトリの名前（状態ルート直下。`@` 始まりはストアのメタデータの名前空間で、コンテナ ID と
/// 衝突しない）。中は `<id>/<起動ごとの一意名>` で、並んで動く別のコンテナ・別の起動とは分かれる。
pub const CDI_HOOK_WORK_DIR_NAME: &str = "@cdi-hooks";

/// 開いた hook の処理と、その起動専用の作業ディレクトリ。
pub(crate) type OpenedPrePivotHook = (Arc<dyn PrePivotHook>, Arc<CdiHookOwnedDir>);

/// 解決済みの CDI 要求を、起動の各段が受け取る core の型にしたもの。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdiStartPlan {
    /// ホストで補った `deviceNodes`（pivot の前に作る。作成の配線は後続）。
    device_nodes: Vec<ResolvedDeviceNode>,
    /// OCI 既定に足す device cgroup の規則。
    device_rules: Vec<DeviceRule>,
    /// CDI の env（`Debug` は件数だけを出す）。
    env: EnvList,
    /// CDI の mounts（bind だけ。集計順。core の `LaunchOptions::with_cdi_mounts` へ渡す）。
    mounts: Vec<OciMount>,
    /// 検証済みの `createContainer` hook（集計順 = 実行順）。
    hooks: Vec<CdiCreateContainerHook>,
}

impl CdiStartPlan {
    /// 既定の spec ディレクトリ（`/etc/cdi`・`/var/run/cdi`）から名前を解決して計画を作る。
    ///
    /// - 前提: ホストの mount namespace で呼ぶ（spec と `/dev` をホストのものとして読む）
    /// - 計測: 全体の成否・所要時間を [`CDI_PLAN_OP`]、spec ファイルごとを [`CDI_SPEC_READ_OP`] へ記録する
    /// - エラー: 名前の形式違反は `InvalidArgument`、どの spec にも無い名前は `NotFound`、spec ディレクトリが
    ///   root 所有でない・他者が書けるなら `PermissionDenied`（gpu の `resolve_cdi_devices`）。ほかは [`Self::from_edits`]
    pub fn resolve_with_recorder(
        qualified_names: &[&str],
        recorder: &OpRecorder,
    ) -> Result<Self, TraitError> {
        Self::resolve_with_layouts(qualified_names, &PathLayouts::default(), recorder)
    }

    /// [`Self::resolve_with_recorder`] に、集計の前の usr-merge の正規化（`layouts`）を足したもの（GPU-1・GPU-2）。
    ///
    /// 既定の `PathLayouts`（両方 split）は何も書き換えない。start は [`Self::resolve_for_start`] が検出した値を渡す。
    pub fn resolve_with_layouts(
        qualified_names: &[&str],
        layouts: &PathLayouts,
        recorder: &OpRecorder,
    ) -> Result<Self, TraitError> {
        let started = Instant::now();
        let result = resolve_cdi_devices_with_recorder(qualified_names, &SpecReads(recorder))
            .and_then(|mut resolved| {
                resolved.normalize_paths(layouts);
                resolved.aggregate()
            })
            .map_err(spec_error)
            .and_then(|edits| Self::from_edits(&edits));
        record(
            recorder,
            CDI_PLAN_OP,
            OpOutcome::from_result(&result),
            started,
        );
        result
    }

    /// 起動オプションの CDI の要求を start のために解決する（GPU-2・SUP-12・#2774）。
    ///
    /// - 戻り値: 名前が無ければ `None`（spec も bundle も読まない）
    /// - usr-merge: `hostPath` は `/`、`containerPath` は bundle の `root.path` で検出して正規化する（[`usr_merge_layouts`]。
    ///   rootfs の差し替えの違反は `audit` へ記録してから拒否する）
    /// - エラー: 解決の失敗は [`Self::resolve_with_recorder`] の分類。解決した env が記録した `cdi-env`
    ///   （exec・healthcheck が `store::launch_env_for` で使う値）と違えば `FailedPrecondition`（[`Self::check_recorded_env`]）
    pub fn resolve_for_start(
        options: &ContainerOptions,
        bundle: &Path,
        audit: Option<(&ContainerId, &dyn AuditSink)>,
        recorder: &OpRecorder,
    ) -> Result<Option<Self>, TraitError> {
        if options.cdi_devices().is_empty() {
            return Ok(None);
        }
        let names: Vec<&str> = options.cdi_devices().iter().map(String::as_str).collect();
        let layouts = usr_merge_layouts(Path::new("/"), bundle, audit)?;
        let plan = Self::resolve_with_layouts(&names, &layouts, recorder)?;
        plan.check_recorded_env(options.cdi_env().entries())?;
        Ok(Some(plan))
    }

    /// 集計済みの edits から計画を作る。`deviceNodes` の欠けた値はホストの `lstat` で補う。
    ///
    /// - エラー: `additionalGids`・`intelRdt` を含めば `Unimplemented`。hooks・ノード・mounts の検証・規則への写しの失敗は
    ///   gpu の分類のまま（`createContainer` 以外の hook は `Unimplemented`）
    pub fn from_edits(edits: &AggregatedEdits) -> Result<Self, TraitError> {
        if !edits.additional_gids().is_empty() || edits.intel_rdt().is_some() {
            return Err(TraitError::new(
                ErrorCode::Unimplemented,
                "CDI additionalGids and intelRdt are not applied yet",
            ));
        }
        let hooks = validate_create_container_hooks(edits.hooks()).map_err(apply_error)?;
        let mounts = cdi_bind_mounts(edits)
            .map_err(spec_error)?
            .iter()
            .map(|m| {
                let options = m.oci_options().into_iter().map(String::from).collect();
                OciMount::bind(m.destination(), Path::new(m.source()), options)
                    .map_err(|e| TraitError::new(e.code(), e.message()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let device_nodes = resolve_device_nodes(edits.device_nodes()).map_err(apply_error)?;
        let device_rules =
            to_core_device_rules(&device_allow_list(&device_nodes)).map_err(apply_error)?;
        Ok(Self {
            device_nodes,
            device_rules,
            env: edits.env().clone(),
            mounts,
            hooks,
        })
    }

    /// 検証済みの `createContainer` hook（実行順）。
    pub fn hooks(&self) -> &[CdiCreateContainerHook] {
        &self.hooks
    }

    /// hook の実行ファイルを呼び出したプロセスの資格情報で検査して開く（GPU-2・SEC-4・OWASP A08）。
    ///
    /// - 前提: ホストの mount namespace で、user namespace に入る前に呼ぶ（中ではホスト root の所有が overflow uid に見える）
    /// - 戻り値: hook が無ければ `None`。あれば検査した実体の fd（実行はこの fd から。差し替えを防ぐ）
    /// - 監査: 信頼の検査に通らない（`PermissionDenied`）ときだけ、`audit` へ hook のパスつきで 1 件残してから拒否する
    ///   （[`AuditEvent::cdi_hook_untrusted`]。記録の成否は拒否を変えない）。存在しない（`NotFound`）は記録しない
    /// - エラー: gpu の分類と固定文言（パスを含まない。A09）
    ///
    /// [`AuditEvent::cdi_hook_untrusted`]: fandhe_container_core::audit_log::AuditEvent::cdi_hook_untrusted
    pub fn open_hook_executables(
        &self,
        audit: Option<(&ContainerId, &dyn AuditSink)>,
    ) -> Result<Option<CdiHookExecutables>, TraitError> {
        if self.hooks.is_empty() {
            return Ok(None);
        }
        fandhe_container_gpu::cdi_apply::hooks::open_hook_executables(&self.hooks)
            .map(Some)
            .map_err(|e| {
                if e.error.code() == CdiApplyErrorCode::PermissionDenied
                    && let Some(hook) = self.hooks.get(e.index)
                {
                    record_audit(
                        AuditEvent::cdi_hook_untrusted(Path::new(hook.path())),
                        audit,
                    );
                }
                apply_error(e.error)
            })
    }

    /// hook を init の pivot 前の段で走らせる処理を作る（core の `ProductionLauncherBuilder::pre_pivot_hook` へ渡す。GPU-2・SEC-5）。
    ///
    /// - 前提: [`Self::open_hook_executables`] と同じ（ホストの資格情報で、user namespace に入る前）。実行ファイルと
    ///   作業ディレクトリ（`state_root` 直下の [`CDI_HOOK_WORK_DIR_NAME`] の下に、この呼び出し専用の 0700 で作る）を検査した fd で持つ
    /// - 戻り値: hook が無ければ `None`
    /// - エラー: 検査の失敗は [`Self::open_hook_executables`] と gpu の分類（固定文言。A09）
    /// - 時間: 待ちは二重に有限（REPAIR-5）。hook 1 件の期限は gpu が持ち（spec の `timeout`。省略時は
    ///   `CDI_HOOK_DEFAULT_TIMEOUT_SECS` の 30 秒）、過ぎると gpu がその hook を kill して `Timeout` を返す。launch 全体の期限
    ///   （`StartTimeouts::DEFAULT_LAUNCH` の 10 秒、restart は `DEFAULT_RELAUNCH_TIMEOUT` の 10 秒）を先に過ぎると、親が
    ///   init を kill し（core の `ContainerChild::kill_and_reap`）、起動は `Timeout` で失敗する
    /// - 期限切れで残る物: hook の bundle は残りうる。launch までの失敗なら start の後始末が、ほかは delete が作業ディレクトリごと消す
    ///   （[`remove_hook_work_dirs`]）。hook の子は、init が PID 1 なら一緒に止まる。pod の
    ///   pid namespace を共有する起動では止まらないが、init が hook の直前に入ったコンテナの cgroup に居るため、start の
    ///   失敗の後始末（`start_entry::release_after_failure`）が kill-all で止める
    /// - 計測: 終わった hook の成否・分類・所要時間を `report` へ渡す（REPAIR-4）。launcher にも同じ `report` を渡すと、supervisor が
    ///   start は `start_metrics`、再 launch は `restart_metrics` の行の op `pre_pivot_hook` に出す。launch の期限で init ごと止めた
    ///   hook の分は出ない（start の行には `supervisor.start` の失敗が残る）
    pub fn pre_pivot_hook(
        &self,
        id: &ContainerId,
        state_root: &Path,
        audit: Option<(&ContainerId, &dyn AuditSink)>,
        report: &Arc<PrePivotReport>,
    ) -> Result<Option<Arc<dyn PrePivotHook>>, TraitError> {
        let opened = self.open_pre_pivot_hook(id, state_root, audit, report)?;
        Ok(opened.map(|(hook, _)| hook))
    }

    /// [`Self::pre_pivot_hook`] に、起動が失敗したとき [`CdiHookOwnedDir::remove`] で消す作業ディレクトリを添えて返す。
    pub(crate) fn open_pre_pivot_hook(
        &self,
        id: &ContainerId,
        state_root: &Path,
        audit: Option<(&ContainerId, &dyn AuditSink)>,
        report: &Arc<PrePivotReport>,
    ) -> Result<Option<OpenedPrePivotHook>, TraitError> {
        let Some(exes) = self.open_hook_executables(audit)? else {
            return Ok(None);
        };
        let dir = state_root.join(CDI_HOOK_WORK_DIR_NAME);
        if let Err(e) =
            std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
                .create(&dir)
            && e.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(TraitError::new(
                ErrorCode::Internal,
                "failed to create the CDI hook work directory",
            ));
        }
        let work = open_hook_work_dir(&dir)
            .and_then(|base| base.create_owned(id.as_str()))
            .map_err(apply_error)?;
        let work = Arc::new(work);
        let hook = Arc::new(CdiHookRunner {
            hooks: self.hooks.clone(),
            exes,
            work: Arc::clone(&work),
            id: id.as_str().to_string(),
            report: Arc::clone(report),
        });
        Ok(Some((hook, work)))
    }

    /// CDI の mounts（core の bind の 1 件ずつ。集計順）。
    pub fn mounts(&self) -> &[OciMount] {
        &self.mounts
    }

    /// ホストで補った `deviceNodes`。
    pub fn device_nodes(&self) -> &[ResolvedDeviceNode] {
        &self.device_nodes
    }

    /// OCI 既定に足す device cgroup の規則。
    pub fn device_rules(&self) -> &[DeviceRule] {
        &self.device_rules
    }

    /// 解決した CDI の env（`KEY=VALUE`。spec の順）。create の書き手が文書の `cdi-env` へ記録する。
    pub fn env(&self) -> Vec<String> {
        self.env.iter().cloned().collect()
    }

    /// create の時点で記録した CDI の env と、解決し直した env が同じかを確かめる（GPU-2・SUP-12）。
    ///
    /// 記録した env は exec・healthcheck が使う（`store::launch_env_for`）ため、spec が create の後に書き換わって
    /// 食い違ったまま起動すると launch と exec の env が揃わない。
    /// - エラー: 件数・順・値のどれかが違えば `FailedPrecondition`（固定文言。キー・値を含まない。A09）
    pub fn check_recorded_env(&self, recorded: &[String]) -> Result<(), TraitError> {
        if self.env.iter().eq(recorded.iter()) {
            Ok(())
        } else {
            Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "CDI env differs from the one recorded at create",
            ))
        }
    }

    /// cgroup の制限の計画に device cgroup の追加規則を載せる（GPU-4）。`plan` の既存の追加規則は置き換える。
    #[must_use]
    pub fn apply_to_cgroup_plan(&self, plan: CgroupLimitPlan) -> CgroupLimitPlan {
        plan.with_extra_device_rules(self.device_rules.clone())
    }

    /// 起動オプションに CDI の env と `deviceNodes` の bind の要求を載せる（GPU-2・CORE-6・SEC-5）。
    ///
    /// - env: `process.env` の後・`--env` の前に重なる（core の `LaunchOptions::merged_env`）。申告に依らない
    /// - mounts: `LaunchOptions::with_cdi_mounts` へ渡す（bind 以外は作らない。検証は core の `BindMountSet`）
    /// - 空: env も mounts もノードも無ければ `options` のまま
    /// - 申告: 同じ `source` を gpu の振り分けと core の検証へ渡す。launcher の申告（rootless のみ。#2241）との食い違いは
    ///   core が拒否する（`LaunchOptions::with_cdi_device_nodes`・launch の冒頭）
    /// - エラー: rootful の申告は、hooks を持つ計画（hook はコンテナの uid 0 として走らせる前提。SEC-5）とノード（`mknod` の
    ///   配線は無い）で `Unimplemented`。env・要求の誤り・tmpfs との重なりは core の検証のまま `InvalidArgument` で、
    ///   `message` は core の固定文言（パス・キー・値を含まない。A09）
    pub fn apply_to_launch_options(
        &self,
        mut options: LaunchOptions,
        source: DevptsGidSource<'_>,
    ) -> Result<LaunchOptions, TraitError> {
        if !self.hooks.is_empty() && matches!(source, DevptsGidSource::Rootful) {
            return Err(TraitError::new(
                ErrorCode::Unimplemented,
                "CDI hooks are not run for a rootful launch",
            ));
        }
        if !self.env.is_empty() {
            options = options.with_cdi_env(self.env.iter().cloned().collect())?;
        }
        if !self.mounts.is_empty() {
            options = options.with_cdi_mounts(self.mounts.clone())?;
        }
        if self.device_nodes.is_empty() {
            return Ok(options);
        }
        match device_node_supply(source, &self.device_nodes) {
            DeviceNodeSupply::BindFromHost(specs) => options.with_cdi_device_nodes(&specs, source),
            _ => Err(TraitError::new(
                ErrorCode::Unimplemented,
                "CDI device nodes are supported only for rootless starts",
            )),
        }
    }
}

/// usr-merge のレイアウトを、`hostPath` 用はホストの `host_root`、`containerPath` 用は bundle の `root.path` で検出する（GPU-1・GPU-2）。
///
/// - 前提: ホストの mount namespace で呼ぶ。rootfs は core の start と同じ固定（`pin_bundle_rootfs_audited`）を経て fd 越しに見る
/// - 監査: 検証後の rootfs の差し替え（`RootfsPinError::violation`）は、`audit` があれば mount 層へ記録してから拒否する
///   （SEC-4。start ではここが最初に固定する点。記録の成否は拒否を変えない）
/// - 残余: overlay の rootfs（`--rootfs-overlay`）は start がコンテナの namespace で組むため、ここでは空のディレクトリが
///   見えて split になる。usr-merge のイメージで `/lib/...` の `containerPath` は core が symlink として拒否する（安全側）
/// - エラー: config・rootfs の固定の失敗は core の固定文言、検出の I/O 失敗は `Internal`
pub fn usr_merge_layouts(
    host_root: &Path,
    bundle: &Path,
    audit: Option<(&ContainerId, &dyn AuditSink)>,
) -> Result<PathLayouts, TraitError> {
    usr_merge_layouts_with(host_root, bundle, audit, pin_bundle_rootfs_audited)
}

/// 試験専用: [`usr_merge_layouts`] の rootfs の検証と固定の間で `swap` を呼ぶ（検証後の差し替えの再現。SEC-4）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn usr_merge_layouts_with_swap_for_test(
    host_root: &Path,
    bundle: &Path,
    audit: Option<(&ContainerId, &dyn AuditSink)>,
    swap: impl FnOnce(),
) -> Result<PathLayouts, TraitError> {
    usr_merge_layouts_with(host_root, bundle, audit, |b, c| {
        fandhe_container_core::oci_runtime::pin_bundle_rootfs_with_swap_for_test(b, c, swap)
    })
}

fn usr_merge_layouts_with(
    host_root: &Path,
    bundle: &Path,
    audit: Option<(&ContainerId, &dyn AuditSink)>,
    pin: impl FnOnce(&Path, &OciConfig) -> Result<RootfsDir, RootfsPinError>,
) -> Result<PathLayouts, TraitError> {
    let host = detect_usr_merge_layout(host_root).map_err(spec_error)?;
    let config = load_config(&bundle.join("config.json"))
        .map_err(|e| TraitError::new(e.code(), e.message()))?;
    let rootfs = pin(bundle, &config).map_err(|e| audit_pin_violation(e, audit))?;
    let fd_path = format!("/proc/self/fd/{}", rootfs.as_fd().as_raw_fd());
    let container = detect_usr_merge_layout(Path::new(&fd_path)).map_err(spec_error)?;
    Ok(PathLayouts::new(host, container))
}

/// rootfs の固定の違反を mount 層の監査へ 1 件記録し、元のエラーを返す（SEC-4）。
///
/// 違反を運ばない失敗（検証前の拒否・I/O エラー）は記録しない。記録の失敗は拒否を変えない（通知は sink 側の責務）。
fn audit_pin_violation(
    err: RootfsPinError,
    audit: Option<(&ContainerId, &dyn AuditSink)>,
) -> TraitError {
    if let Some(event) = err
        .violation()
        .and_then(ViolationReason::exec_worker_audit_event)
    {
        record_audit(event, audit);
    }
    err.into_error()
}

/// `audit` があれば、コンテナ ID つきで 1 件記録する。記録の失敗は呼び出し元の拒否を変えない（SEC-4）。
fn record_audit(event: AuditEvent, audit: Option<(&ContainerId, &dyn AuditSink)>) {
    if let Some((id, sink)) = audit
        && let (Ok(ts), Ok(pid)) = (AuditTimestamp::now(), current_pid())
    {
        let _ = sink.record(&AuditRecord::new(ts, pid, event).with_container_id(id.clone()));
    }
}

/// `id` の hook の作業ディレクトリが残っているか。確かめられなければ残っている扱いにする。
pub(crate) fn has_hook_work_dirs(state_root: &Path, id: &ContainerId) -> bool {
    let dir = state_root.join(CDI_HOOK_WORK_DIR_NAME).join(id.as_str());
    !matches!(std::fs::symlink_metadata(dir), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// `id` の hook の作業ディレクトリを全部消す（無ければ成功。SEC-1・GPU-2）。
///
/// - 前提: 呼び出し側が ID ロックの下で、`id` の状態の記録が無いことを確かめている（`store::remove_stale_bounded`）
/// - symlink は辿らず、自分所有・0700 相当でない物は消さずにエラーにする（gpu の `CdiHookWorkDir::remove_owner`）
pub(crate) fn remove_hook_work_dirs(state_root: &Path, id: &ContainerId) -> Result<(), TraitError> {
    if !has_hook_work_dirs(state_root, id) {
        return Ok(());
    }
    open_hook_work_dir(&state_root.join(CDI_HOOK_WORK_DIR_NAME))
        .and_then(|base| base.remove_owner(id.as_str()))
        .map_err(apply_error)
}

/// init の pivot 前の段で hook を直列に走らせる（core の [`PrePivotHook`]。GPU-2・SEC-5）。
///
/// 実行ファイルと作業ディレクトリは、ホストで検査した fd から使う（パスを解決し直さない。OWASP A08）。
struct CdiHookRunner {
    hooks: Vec<CdiCreateContainerHook>,
    exes: CdiHookExecutables,
    work: Arc<CdiHookOwnedDir>,
    id: String,
    report: Arc<PrePivotReport>,
}

impl PrePivotHook for CdiHookRunner {
    fn run(&self, rootfs: &Path) -> Result<(), TraitError> {
        let stage = verify_hook_stage(rootfs).map_err(apply_error)?;
        // pid ns の中の getpid は 1 のため、pivot 前に見えるホストの procfs から自分の pid を引く（gpu の `CdiHookState`）。
        let pid = std::fs::read_link("/proc/self")
            .ok()
            .and_then(|p| p.to_str()?.parse().ok())
            .ok_or_else(|| TraitError::new(ErrorCode::Internal, "failed to read the host pid"))?;
        let state = CdiHookState::new(&self.id, pid).map_err(apply_error)?;
        // この待ちは無期限ではない: hook ごとに gpu の期限（`CDI_HOOK_DEFAULT_TIMEOUT_SECS` か spec の `timeout`）で kill して戻り、
        // 全体は launch の期限（`StartTimeouts::launch`）で親が init を kill する（`CdiStartPlan::pre_pivot_hook` の「時間」）。
        run_create_container_hooks_with_recorder(
            &stage,
            &self.hooks,
            Some(&self.exes),
            &state,
            self.work.dir(),
            &HookRuns(&self.report),
        )
        .map(drop)
        .map_err(|e| apply_error(e.error))
    }
}

/// hook ごとの成否・失敗の分類・所要時間を、起動元の記録器へ返す口へ写す（REPAIR-4。パス・argv・stderr は渡さない。A09）。
struct HookRuns<'a>(&'a PrePivotReport);

impl CdiHookRunRecorder for HookRuns<'_> {
    fn record(&self, sample: CdiHookRunSample) {
        let code = sample.error_code.map(|c| code_from_name(c.as_str()));
        self.0.record(code, sample.latency);
    }
}

/// gpu の分類名を core の `ErrorCode` へ写す。gpu の名前はすべて core にある。無ければ `Internal`（試験が全件を照合する）。
fn code_from_name(name: &str) -> ErrorCode {
    ErrorCode::from_name(name).unwrap_or(ErrorCode::Internal)
}

/// gpu の spec 読み込みの計測を core の `OpRecorder` へ写す。
struct SpecReads<'a>(&'a OpRecorder);

impl CdiSpecReadRecorder for SpecReads<'_> {
    fn record(&self, sample: CdiSpecReadSample) {
        let outcome = if sample.is_success() {
            OpOutcome::Success
        } else {
            OpOutcome::Failure
        };
        if let Ok(name) = OpName::new(CDI_SPEC_READ_OP) {
            let _ = self.0.record(&name, outcome, sample.latency());
        }
    }
}

/// 計測の失敗（op 名の上限など）は計画作りの結果を変えない。
fn record(recorder: &OpRecorder, op: &str, outcome: OpOutcome, started: Instant) {
    if let Ok(name) = OpName::new(op) {
        let _ = recorder.record(&name, outcome, started.elapsed());
    }
}

fn spec_error(e: CdiSpecError) -> TraitError {
    TraitError::new(code_from_name(e.code().as_str()), e.message())
}

pub(crate) fn apply_error(e: CdiApplyError) -> TraitError {
    TraitError::new(code_from_name(e.code().as_str()), e.message())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_container_gpu::cdi_apply::CdiApplyErrorCode;
    use fandhe_container_gpu::cdi_spec::CdiSpecErrorCode;

    /// ERR-1・#2774: gpu の全分類が同名の core の `ErrorCode` へ写る（`Internal` へ落ちるのは `INTERNAL` だけ）。
    #[test]
    fn err1_2774_gpu_codes_map_by_name() {
        let names = CdiSpecErrorCode::ALL
            .iter()
            .map(CdiSpecErrorCode::as_str)
            .chain(CdiApplyErrorCode::ALL.iter().map(|c| c.as_str()));
        for name in names {
            assert_eq!(code_from_name(name).as_str(), name);
        }
    }
}

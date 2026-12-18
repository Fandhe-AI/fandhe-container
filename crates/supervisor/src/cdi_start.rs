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
//! - hooks は検証して計画に持ち、start が実行ファイルの信頼を検査する（[`CdiStartPlan::open_hook_executables`]）。
//!   実行の配線までは検査に通っても `Unimplemented`。`additionalGids`・`intelRdt` も `Unimplemented`（黙って落とさない）
//!
//! エラーの `message` は gpu・core の固定文言のままで、名前・パス・env の値を含まない（CRI へ返しうる。A09）。

use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::Instant;

use fandhe_container_core::audit_log::{
    AuditEvent, AuditRecord, AuditSink, AuditTimestamp, current_pid,
};
use fandhe_container_core::cgroups::{CgroupLimitPlan, DeviceRule};
use fandhe_container_core::exec::{DevptsGidSource, ViolationReason};
use fandhe_container_core::observability::{OpName, OpOutcome, OpRecorder};
use fandhe_container_core::oci_runtime::{
    LaunchOptions, OciConfig, OciMount, RootfsDir, RootfsPinError, load_config,
    pin_bundle_rootfs_audited,
};
use fandhe_container_core::traits::{ContainerId, ErrorCode, TraitError};

use crate::container_options::ContainerOptions;
// gpu は supervisor の Linux 限定の既存の依存（gpu -> core も既存。依存の向きは cri-devices-cdi.md 案 B）。
use fandhe_container_gpu::cdi_apply::hooks::{
    CdiCreateContainerHook, CdiHookExecutables, validate_create_container_hooks,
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
        if plan.open_hook_executables(audit)?.is_some() {
            // 実行の配線は #5573 の後続。信頼の検査に通っても走らせずに拒否する（REPAIR-3）。
            return Err(TraitError::new(
                ErrorCode::Unimplemented,
                "CDI hooks are not run yet",
            ));
        }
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
    /// - エラー: hooks を持つ計画・rootful の申告は `Unimplemented`（`mknod` の配線は無い）。env・要求の誤り・tmpfs との重なりは core の検証の
    ///   まま `InvalidArgument` で、`message` は core の固定文言（パス・キー・値を含まない。A09）
    pub fn apply_to_launch_options(
        &self,
        mut options: LaunchOptions,
        source: DevptsGidSource<'_>,
    ) -> Result<LaunchOptions, TraitError> {
        if !self.hooks.is_empty() {
            // 実行の配線は #5573 の後続。hook を落として起動しない（REPAIR-3）。
            return Err(TraitError::new(
                ErrorCode::Unimplemented,
                "CDI hooks are not run yet",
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

fn apply_error(e: CdiApplyError) -> TraitError {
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

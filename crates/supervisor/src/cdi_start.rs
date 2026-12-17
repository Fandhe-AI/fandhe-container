//! CDI の完全修飾名を起動の計画（core の型）へ写す（GPU-1・GPU-4・CRI-2・#2774）。
//!
//! gpu で名前を spec から解決・集計し、`deviceNodes` をホストの `/dev` で補ってから、device cgroup の追加規則を
//! core の [`CgroupLimitPlan`] へ載せる。core は gpu に依存しない（依存は supervisor → gpu → core の一方向。
//! `docs/design/cri-devices-cdi.md` 案 B の配線の境界）。
//!
//! - 適用済み: device cgroup の追加規則（[`CdiStartPlan::apply_to_cgroup_plan`]。rootless では core が付けない）
//! - 未配線（REPAIR-3）: ノードの作成・mounts・hooks・env と、start への受け渡し（`ProductionStartDeps`）は #2774 の後続。
//!   それまで起動の経路から本モジュールを呼ぶ箇所は無い
//! - 未対応の edits（mounts・hooks・env・`additionalGids`・`intelRdt`）を含む要求は `Unimplemented` で拒否する
//!   （要求したものを黙って落として起動しない。fail-closed）
//!
//! エラーの `message` は gpu の固定文言のままで、名前・パス・env の値を含まない（CRI へ返しうる。A09）。

use fandhe_container_core::cgroups::{CgroupLimitPlan, DeviceRule};
use fandhe_container_core::traits::{ErrorCode, TraitError};
use fandhe_container_gpu::cdi_apply::{CdiApplyError, ResolvedDeviceNode, resolve_device_nodes};
use fandhe_container_gpu::cdi_edits::AggregatedEdits;
use fandhe_container_gpu::cdi_resolve::resolve_cdi_devices;
use fandhe_container_gpu::cdi_spec::CdiSpecError;
use fandhe_container_gpu::cgroup_device::{device_allow_list, to_core_device_rules};

/// 解決済みの CDI 要求を、起動の各段が受け取る core の型にしたもの。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdiStartPlan {
    /// ホストで補った `deviceNodes`（pivot の前に作る。作成の配線は後続）。
    device_nodes: Vec<ResolvedDeviceNode>,
    /// OCI 既定に足す device cgroup の規則。
    device_rules: Vec<DeviceRule>,
}

impl CdiStartPlan {
    /// 既定の spec ディレクトリ（`/etc/cdi`・`/var/run/cdi`）から名前を解決して計画を作る。
    ///
    /// - 前提: ホストの mount namespace で呼ぶ（spec と `/dev` をホストのものとして読む）
    /// - エラー: 名前の形式違反は `InvalidArgument`、どの spec にも無い名前は `NotFound`、spec ディレクトリが
    ///   root 所有でない・他者が書けるなら `PermissionDenied`（gpu の `resolve_cdi_devices`）。ほかは [`Self::from_edits`]
    pub fn resolve(qualified_names: &[&str]) -> Result<Self, TraitError> {
        let resolved = resolve_cdi_devices(qualified_names).map_err(spec_error)?;
        Self::from_edits(&resolved.aggregate().map_err(spec_error)?)
    }

    /// 集計済みの edits から計画を作る。`deviceNodes` の欠けた値はホストの `lstat` で補う。
    ///
    /// - エラー: 未対応の edits を含めば `Unimplemented`。ノードの検証・規則への写しの失敗は gpu の分類のまま
    pub fn from_edits(edits: &AggregatedEdits) -> Result<Self, TraitError> {
        if !edits.mounts().is_empty()
            || !edits.hooks().is_empty()
            || !edits.env().is_empty()
            || !edits.additional_gids().is_empty()
            || edits.intel_rdt().is_some()
        {
            return Err(TraitError::new(
                ErrorCode::Unimplemented,
                "CDI mounts, hooks, env, additionalGids and intelRdt are not applied yet",
            ));
        }
        let device_nodes = resolve_device_nodes(edits.device_nodes()).map_err(apply_error)?;
        let device_rules =
            to_core_device_rules(&device_allow_list(&device_nodes)).map_err(apply_error)?;
        Ok(Self {
            device_nodes,
            device_rules,
        })
    }

    /// ホストで補った `deviceNodes`。
    pub fn device_nodes(&self) -> &[ResolvedDeviceNode] {
        &self.device_nodes
    }

    /// OCI 既定に足す device cgroup の規則。
    pub fn device_rules(&self) -> &[DeviceRule] {
        &self.device_rules
    }

    /// cgroup の制限の計画に device cgroup の追加規則を載せる（GPU-4）。`plan` の既存の追加規則は置き換える。
    #[must_use]
    pub fn apply_to_cgroup_plan(&self, plan: CgroupLimitPlan) -> CgroupLimitPlan {
        plan.with_extra_device_rules(self.device_rules.clone())
    }
}

/// gpu の分類名を core の `ErrorCode` へ写す。gpu の名前はすべて core にある。無ければ `Internal`（試験が全件を照合する）。
fn code_from_name(name: &str) -> ErrorCode {
    ErrorCode::from_name(name).unwrap_or(ErrorCode::Internal)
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
    use fandhe_container_core::cgroups::{DeviceAccess, DevicePolicyMode, DeviceType};
    use fandhe_container_gpu::cdi_apply::CdiApplyErrorCode;
    use fandhe_container_gpu::cdi_edits::aggregate_container_edits;
    use fandhe_container_gpu::cdi_spec::{CdiSpecErrorCode, parse_cdi_spec};

    /// `deviceNodes` だけの spec（type・major・minor・fileMode を全部書くので、ホストの `lstat` を使わない）。
    const NODES_ONLY: &str = r#"
cdiVersion: "0.7.0"
kind: example.com/gpu
devices:
  - name: "0"
    containerEdits:
      deviceNodes:
        - {path: /dev/gpu0, type: c, major: 195, minor: 0, fileMode: 0o666}
        - {path: /dev/gpuctl, type: c, major: 195, minor: 255, fileMode: 0o666, permissions: rw}
        - {path: /dev/gpufifo, type: p, major: 0, minor: 0, fileMode: 0o600}
"#;

    fn edits(spec: &str) -> AggregatedEdits {
        aggregate_container_edits(&parse_cdi_spec(spec).unwrap(), &["0"]).unwrap()
    }

    fn rule(minor: u32, access: DeviceAccess) -> DeviceRule {
        DeviceRule::exact(DeviceType::Char, 195, minor, access).unwrap()
    }

    /// GPU-4・#2774: `deviceNodes` の c は permissions どおりの規則になり（省略は rwm）、FIFO は規則にしない。
    /// 規則は cgroup の計画の追加規則へそのまま載る。
    #[test]
    fn gpu4_2774_device_nodes_become_cgroup_plan_rules() {
        let plan = CdiStartPlan::from_edits(&edits(NODES_ONLY)).unwrap();
        assert_eq!(plan.device_nodes().len(), 3);
        let rw = DeviceAccess::READ.union(DeviceAccess::WRITE);
        let want = [rule(0, DeviceAccess::RWM), rule(255, rw)];
        assert_eq!(plan.device_rules(), want);

        let cgroup = plan.apply_to_cgroup_plan(CgroupLimitPlan::new(DevicePolicyMode::Rootful));
        assert_eq!(cgroup.extra_device_rules, want);
        assert_eq!(cgroup.device_policy, DevicePolicyMode::Rootful);
    }

    /// GPU-1・REPAIR-3・#2774: まだ適用しない edits（mounts・env・hooks・additionalGids・intelRdt）を含む要求は `Unimplemented` で拒否する。
    #[test]
    fn gpu1_2774_unwired_edits_are_rejected() {
        let extras = [
            "      mounts: [{hostPath: /usr/lib/libgpu.so, containerPath: /usr/lib/libgpu.so}]",
            "      env: [GPU_VISIBLE=0]",
            "      hooks: [{hookName: createContainer, path: /usr/bin/gpu-hook}]",
            "      additionalGids: [44]",
            "      intelRdt: {closID: gpu}",
        ];
        for extra in extras {
            let spec = format!("{NODES_ONLY}{extra}\n");
            let err = CdiStartPlan::from_edits(&edits(&spec)).unwrap_err();
            assert_eq!(err.code(), ErrorCode::Unimplemented, "{extra}");
            assert_eq!(
                err.message(),
                "CDI mounts, hooks, env, additionalGids and intelRdt are not applied yet"
            );
        }
    }

    /// GPU-2・#2774: ノードの検証の失敗は gpu の分類と固定文言のまま返す（`/dev` の外のパス）。
    #[test]
    fn gpu2_2774_invalid_device_node_keeps_gpu_code() {
        let spec = NODES_ONLY.replace("/dev/gpu0", "/etc/gpu0");
        let err = CdiStartPlan::from_edits(&edits(&spec)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(err.message(), "device node path must be under /dev/");
    }

    /// CRI-2・GPU-1・#2774: 形式の違う名前は spec を読む前に `InvalidArgument`（名前を文言に含めない）。
    #[test]
    fn cri2_gpu1_2774_malformed_name_is_invalid_argument() {
        let err = CdiStartPlan::resolve(&["no-equals-sign"]).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "CDI device name is not a fully qualified vendor/class=name"
        );
    }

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

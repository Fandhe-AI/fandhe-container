//! start 時の cgroup 手順を型で固定する（TASK-32 追補・MS-2。関連: CORE-1・CORE-3・CORE-4・OCI-6・SEC-1・REPAIR-3）。
//!
//! create（CLI）は委譲スコープを記録せず、start の時点で supervisor が `detect` → スコープを状態記録へ追記 →
//! `prepare`（`fc-<id>@<n>` を mkdir）→ 制限の設定 → `join_hook` を行う。本モジュールはこの順序を、
//! 前段のトークンを値で消費する型の連鎖にして固定する。順序を入れ替えた呼び出しはコンパイルできない。
//! 特に「記録の前に mkdir する」と cgroup が delete に回収されずリークするため、記録を最初の段にしている。
//!
//! ```text
//! DelegatedCgroup::record_scope(store, observed)   -> CgroupScopeRecorded   （状態記録へ追記）
//!   ※ 回復後（配置が記録済みの Created）は resume_recorded_scope(store, observed) から入る（#2245）
//!   .create_cgroup()                               -> CgroupPrepared        （prepare = mkdir・退避・検証）
//!   .apply_limits(recorder, plan)                  -> CgroupLimited         （デバイス許可プログラム・資源制限）
//!   .into_join()                                   -> StartCgroup           （CgroupJoin の取得）
//! ```
//!
//! - 呼び出し元: start 経路の supervisor（`ProductionStartDeps::prepare_cgroup`）。fork の前に親で呼ぶ（デバイス許可プログラムは
//!   cgroup にプロセスが入る前に付ける必要がある）
//! - 既存の低レベル API（`prepare`・`join_hook`・`apply_default_device_policy`）は実機試験や exec 経路のために `pub` のままだが、
//!   start の経路ではこの連鎖だけを使う
//! - 失敗時の回収と並行 delete との競合は `record_scope` の doc、資源制限（TASK-29 追補。CORE-3・CORE-4・SUP-13）は `apply_limits`
//!   の doc
//! - 待機はストアの I/O とファイル I/O のみ（ストア側のタイムアウトは `StateStore` の契約 2）。エラーは [`CgroupError`]。
//!   ストア由来のメッセージ（plugin が返しうる）は外へ流さず固定文言にする
//! - 未実装（REPAIR-3）: `memory.reservation`・`cpu.shares`・cpuset・hugetlb・`io.weight` のデバイス別・`unified`・`devices`
//!   はパーサが未適用として拒否する（対応する setter が無い。追跡 issue は #2019 の PR 本文に記す）

use super::{
    AppliedMemoryLimits, BlkioWeightTarget, CgroupError, CgroupJoin, CgroupName, CgroupStep,
    ContainerCgroup, ControllerSet, CpuMax, DelegatedCgroup, DevicePolicyMode, DevicePolicyOutcome,
    DeviceRule, Evacuated, IoMax, PidsMax, ResourceLimitPlan,
};
use crate::exec::IsolationPrivilege;
use crate::observability::OpRecorder;
use crate::oci_runtime::{CgroupRemoval, ContainerCgroupRemover};
use crate::traits::{
    CgroupPlacement, CgroupPlacementAbsence, ContainerId, ContainerState, ErrorCode, StateRecord,
    StateStore, TraitError, UpdateStateRequest,
};

/// 記録の配置のコンテナ cgroup を何も止めずに消す関数（本番は `recorded_scope::remove_recorded_without_kill`。
/// 試験が実 `/sys/fs/cgroup` の代わりに差し替える）。
type RemoveRecordedWithoutKill<'f> =
    &'f dyn Fn(&ContainerId, &CgroupPlacement) -> Result<CgroupRemoval, TraitError>;

/// ストアのエラーを `CgroupError` へ写す。`code` だけを保ち、メッセージは固定文言にする。
fn store_error(e: &TraitError) -> CgroupError {
    let message = match e.code() {
        ErrorCode::FailedPrecondition => "state revision changed or cgroup scope already recorded",
        ErrorCode::NotFound => "container state not found",
        _ => "failed to record the cgroup scope",
    };
    CgroupError::new(e.code(), CgroupStep::RecordScope, message)
}

impl DelegatedCgroup {
    /// 検出した委譲スコープを、`observed`（supervisor が `get` したレコード）の状態記録へ追記する（段 1）。
    ///
    /// 事前の確認（満たさなければストアへ書かず `FailedPrecondition`）: レコードが Created で pid が無いこと、
    /// 配置が未記録であること。追記は `observed.revision()` で排他する（合わなければ `FailedPrecondition`）。
    /// 追記後は返ったレコードの配置が `(このスコープ, observed.revision())` であることを照合し、合わなければ
    /// `Internal`（`cgroup_scope` を落とす plugin 実装の検出。この時点では mkdir していない）。
    /// instance は `observed.revision()` になり、標準の流れ（create の後の最初の書き込みで追記）では create の
    /// revision と一致する（トレイト契約 8）。
    ///
    /// 失敗時の回収: 記録の後に落ちた場合、スコープは記録済みなので、作った cgroup は delete が記録の instance
    /// の名前で回収する。記録の後・mkdir の前に落ちても delete は `NotPresent` で冪等に閉じる。`apply_limits`
    /// 以降の失敗では巻き戻さない（`prepare` の失敗時の巻き戻しは `prepare` 自身が行う）。追記の後 `oci_runtime::start`
    /// の予約の前に、並行する delete が Created のレコードを消す競合がある。このとき作った cgroup
    /// は記録が無くなるため、呼び出し元が [`StartCgroup::cgroup`] で `remove_child` する。
    pub fn record_scope<'a>(
        &'a self,
        store: &dyn StateStore,
        observed: &StateRecord,
    ) -> Result<CgroupScopeRecorded<'a>, CgroupError> {
        let step = CgroupStep::RecordScope;
        let status = observed.status();
        if status.state() != ContainerState::Created || status.pid().is_some() {
            return Err(CgroupError::precondition(
                step,
                "container is not in created state",
            ));
        }
        if observed.cgroup().is_some() {
            return Err(CgroupError::precondition(
                step,
                "cgroup scope is already recorded",
            ));
        }
        let scope = ContainerCgroupRemover::scope(self).map_err(|e| store_error(&e))?;
        let req = UpdateStateRequest::new(status.clone(), observed.revision())
            .with_cgroup_scope(scope.clone());
        let updated = store.update(&req).map_err(|e| store_error(&e))?;
        let expected = CgroupPlacement::new(scope, observed.revision());
        if updated.id() != observed.id() || updated.cgroup() != Some(&expected) {
            return Err(CgroupError::new(
                ErrorCode::Internal,
                step,
                "state store did not record the cgroup scope",
            ));
        }
        Ok(CgroupScopeRecorded {
            delegated: self,
            id: observed.id().clone(),
            placement: expected,
            record: updated,
        })
    }

    /// 回復後（`recover_interrupted_start` が予約を Created へ戻した後）に、記録済みの配置から連鎖を再開する（段 1
    /// の代わり。CORE-2・OCI-6・SEC-1）。
    ///
    /// 回復後のレコードは Created だが配置は記録済みのまま残り、[`Self::record_scope`] は記録済みを拒否する。そのため
    /// delete と再作成なしに start し直す入口として、次の順で進める（順序は固定。破壊的な操作の前に照合と CAS
    /// を済ませる）:
    ///
    /// 1. `observed` が Created・pid なし、かつ配置が記録済みであること（満たさなければ `FailedPrecondition`）
    /// 2. 検出した委譲スコープが記録済みのスコープと **一致する**か、一致しなければ **記録し直す**（StateStore
    ///    の契約 8。手順は `resume_recorded_scope_with` の doc）。記録し直した新しい instance は使われたことのない revision
    ///    のため残った cgroup は無く、手順 3・4 は飛ばす
    /// 3. 一致したとき: `observed.revision()` での CAS で状態を書く（配置は契約 8 により引き継がれ、revision だけが進む）。
    ///    並行する再開を、破壊的な手順 4 の前に直列化する。書いた後に配置が保たれていることを照合する
    /// 4. 一致したとき: 残った `fc-<id>@<instance>` を fd 起点の削除経路で消す（`prepare` は同名の既存 cgroup
    ///    を拒否するため）。プロセスが居る場合は kill せず、元の code を保って失敗する（止めるのは回復の責務）
    ///
    /// 返る [`CgroupScopeRecorded`] の instance は、一致なら記録済みのまま、記録し直しなら新しい値で、以後は
    /// `.create_cgroup()` 以下を使う。
    ///
    /// 残余: CAS で直列化した後も、先行する再開の `prepare` の後・launch の前に、後続の再開の手順 4 が先行の空の cgroup
    /// を消しうる。その場合、先行の参加フックは削除済みの cgroup へ参加できず（`cgroup.procs` への書き込みが失敗）、
    /// launch は fail-closed で失敗する（cgroup の外では起動しない）。
    pub fn resume_recorded_scope<'a>(
        &'a self,
        store: &dyn StateStore,
        observed: &StateRecord,
    ) -> Result<CgroupScopeRecorded<'a>, CgroupError> {
        self.resume_recorded_scope_with(
            store,
            observed,
            &super::recorded_scope::remove_recorded_without_kill,
        )
    }

    /// [`Self::resume_recorded_scope`] の本体。`remove_old` は記録し直しの前に旧い配置を消す関数（試験の継ぎ目）。
    ///
    /// 手順 2（記録し直し）: 記録のスコープを検証つきで開いて旧い `fc-<id>@<instance>`
    /// を何も止めずに消し（無ければそのまま）、不在の証跡（[`CgroupPlacementAbsence`]）を添えて `observed.revision()` での CAS
    /// で新しいスコープと書き込み直前の revision の組を書く（旧い配置を消してから新しい配置を書く）。
    /// 旧い配置にプロセスが居る（回復していない）ときは何も止めず、ストアにも触れずに `FailedPrecondition`。
    /// 書いた後に新しい配置になったことを照合する（食い違えば `Internal`）。
    ///
    /// CLI の `start` は毎回新しい一時 scope で supervisor を起動するため、実運用では検出スコープが記録済みと
    /// 一致しないことが多く、手順 2 の記録し直しを通る（`docs/design/start-chain-resume.md`）。
    ///
    /// 記録し直しで消すのは、空であることを確かめた旧い cgroup だけである。後続の CAS が負けても
    /// （並行する再開・古い `observed`）、旧い配置は記録に残り、delete は `NotPresent` として扱う（何も止めていない）。
    fn resume_recorded_scope_with<'a>(
        &'a self,
        store: &dyn StateStore,
        observed: &StateRecord,
        remove_old: RemoveRecordedWithoutKill<'_>,
    ) -> Result<CgroupScopeRecorded<'a>, CgroupError> {
        let step = CgroupStep::ResumeScope;
        let status = observed.status();
        if status.state() != ContainerState::Created || status.pid().is_some() {
            return Err(CgroupError::precondition(
                step,
                "container is not in created state",
            ));
        }
        let Some(placement) = observed.cgroup() else {
            return Err(CgroupError::precondition(
                step,
                "cgroup scope is not recorded",
            ));
        };
        let scope = ContainerCgroupRemover::scope(self).map_err(|e| resume_error(&e))?;
        if scope.as_str() != placement.scope().as_str() {
            // 旧い配置を消してから新しい配置を書く（契約 8 の記録し直し）。
            remove_old(observed.id(), placement).map_err(|e| absence_error(&e))?;
            let absent = CgroupPlacementAbsence::confirmed(placement.clone());
            let updated = store
                .update(
                    &UpdateStateRequest::new(status.clone(), observed.revision())
                        .with_cgroup_scope_replacement(scope.clone(), absent),
                )
                .map_err(|e| resume_error(&e))?;
            let expected = CgroupPlacement::new(scope, observed.revision());
            if updated.id() != observed.id() || updated.cgroup() != Some(&expected) {
                return Err(CgroupError::new(
                    ErrorCode::Internal,
                    step,
                    "state store did not record the replaced cgroup placement",
                ));
            }
            return Ok(CgroupScopeRecorded {
                delegated: self,
                id: observed.id().clone(),
                placement: expected,
                record: updated,
            });
        }
        // 配置は指定しない（契約 8 により引き継がれる）。revision の CAS だけが目的。
        let updated = store
            .update(&UpdateStateRequest::new(
                status.clone(),
                observed.revision(),
            ))
            .map_err(|e| resume_error(&e))?;
        if updated.id() != observed.id() || updated.cgroup() != Some(placement) {
            return Err(CgroupError::new(
                ErrorCode::Internal,
                step,
                "state store did not keep the cgroup placement",
            ));
        }
        // 前回の中断が残した空のコンテナ cgroup を消す。居るプロセスは kill しない（元の code を保って失敗）。
        self.remove_container_cgroup_without_kill(observed.id(), placement.instance())
            .map_err(|e| remove_error(&e))?;
        Ok(CgroupScopeRecorded {
            delegated: self,
            id: observed.id().clone(),
            placement: placement.clone(),
            record: updated,
        })
    }
}

/// 再開の状態書き込みのエラーを `CgroupError` へ写す。`code` だけを保ち、メッセージは固定文言にする。
fn resume_error(e: &TraitError) -> CgroupError {
    let message = match e.code() {
        ErrorCode::FailedPrecondition => "state revision changed",
        ErrorCode::NotFound => "container state not found",
        _ => "failed to resume the recorded cgroup scope",
    };
    CgroupError::new(e.code(), CgroupStep::ResumeScope, message)
}

/// 記録し直しの前の旧い配置の削除（不在の確認）のエラーを `CgroupError` へ写す（`code` を保ち、固定文言）。
fn absence_error(e: &TraitError) -> CgroupError {
    CgroupError::new(
        e.code(),
        CgroupStep::ResumeScope,
        "could not confirm that the recorded cgroup placement is absent; recover the container first",
    )
}

/// 残った cgroup の削除のエラーを `CgroupError` へ写す（`code` を保ち、パス・errno を含めない固定文言）。
fn remove_error(e: &TraitError) -> CgroupError {
    CgroupError::new(
        e.code(),
        CgroupStep::ResumeScope,
        "could not remove the leftover container cgroup",
    )
}

/// 段 1 の結果: 委譲スコープを状態記録へ追記済み。`record_scope` の中でしか作れない。
#[derive(Debug)]
pub struct CgroupScopeRecorded<'a> {
    delegated: &'a DelegatedCgroup,
    id: ContainerId,
    placement: CgroupPlacement,
    record: StateRecord,
}

impl<'a> CgroupScopeRecorded<'a> {
    /// 記録した配置（スコープと instance）。
    pub fn placement(&self) -> &CgroupPlacement {
        &self.placement
    }

    /// 追記後のレコード。`oci_runtime::start` に渡す revision はこれの `revision()` である。
    pub fn record(&self) -> &StateRecord {
        &self.record
    }

    /// 記録した instance から `fc-<id>@<n>` を作り、`prepare` で mkdir・退避・検証する（段 2）。
    ///
    /// 失敗時の巻き戻しは `prepare` に任せる。スコープは記録済みなので、残った cgroup は delete が回収する。
    pub fn create_cgroup(self) -> Result<CgroupPrepared<'a>, CgroupError> {
        let name = CgroupName::for_instance(&self.id, self.placement.instance())?;
        let (cgroup, evacuated) = self.delegated.prepare(&name)?;
        Ok(CgroupPrepared {
            delegated: self.delegated,
            cgroup,
            evacuated,
            record: self.record,
        })
    }
}

/// 段 2 の結果: コンテナ用 cgroup を作成済み（自プロセスは退避リーフへ移動済み）。
#[derive(Debug)]
pub struct CgroupPrepared<'a> {
    delegated: &'a DelegatedCgroup,
    cgroup: ContainerCgroup,
    evacuated: Evacuated,
    record: StateRecord,
}

impl CgroupPrepared<'_> {
    /// 作成した cgroup。
    pub fn cgroup(&self) -> &ContainerCgroup {
        &self.cgroup
    }

    /// 退避済みの証明。`enable_controllers` を呼ぶ段（`apply_limits`）が使う。
    pub fn evacuation_proof(&self) -> &Evacuated {
        &self.evacuated
    }

    /// 作成元の委譲スコープ。
    pub fn delegated(&self) -> &DelegatedCgroup {
        self.delegated
    }

    /// `plan` に従って制限を設定する（段 3）。デバイス許可プログラム（OCI 既定に `plan` の追加規則を足したもの。rootful では
    /// 適用、rootless では `NotApplied(Rootless)` を結果として返す。SEC-1・GPU-4）の後、`plan` に資源制限があれば必要な controller を
    /// 有効化して memory → cpu → pids → blkio weight → io.max（デバイス順）の順に書く。
    /// 失敗しても巻き戻さない（delete が回収する）。
    ///
    /// 資源制限（TASK-29 追補。CORE-3・CORE-4・SUP-13）: [`CgroupLimitPlan::with_resources`] で渡された [`ResourceLimitPlan`]（OCI
    /// `linux.resources` の memory・cpu・pids・blockIO を cgroup v2 の型へ変換したもの）をここで書く。`enable_controllers`
    /// を呼べるのは退避済みの証明 [`Evacuated`] を持つ段 2 の結果だけなので、controller の有効化と setter
    /// の呼び出しはここに置く。controller が委譲に無ければ `FailedPrecondition` で止まり、
    /// 制限なしでは起動しない（fail-closed）。
    pub fn apply_limits(
        self,
        recorder: &OpRecorder,
        plan: &CgroupLimitPlan,
    ) -> Result<CgroupLimited, CgroupError> {
        let device_policy = self.cgroup.apply_device_policy_with_extra_rules(
            recorder,
            plan.device_policy,
            &plan.extra_device_rules,
        )?;
        let resources = match &plan.resources {
            Some(resources) => Some(self.apply_resources(recorder, resources)?),
            None => None,
        };
        Ok(CgroupLimited {
            cgroup: self.cgroup,
            record: self.record,
            report: CgroupLimitReport {
                device_policy,
                resources,
            },
        })
    }

    /// 資源制限を書く。controller の有効化（親の `cgroup.subtree_control`）→ 各 setter の順で、setter は読み戻した
    /// 実効値を返す。必要な controller が無ければ書かずに `FailedPrecondition`。
    fn apply_resources(
        &self,
        recorder: &OpRecorder,
        plan: &ResourceLimitPlan,
    ) -> Result<AppliedResourceLimits, CgroupError> {
        let want = plan.required_controllers();
        let enabled = if want.is_empty() {
            ControllerSet::default()
        } else {
            self.delegated.enable_controllers(&self.evacuated, &want)?
        };
        let mut applied = AppliedResourceLimits::default();
        if let Some(memory) = &plan.memory {
            applied.memory = Some(self.cgroup.set_memory_limits(recorder, &enabled, memory)?);
        }
        if let Some(cpu) = &plan.cpu {
            applied.cpu = Some(self.cgroup.set_cpu_max(recorder, cpu)?);
        }
        if let Some(pids) = &plan.pids {
            applied.pids = Some(self.cgroup.set_pids_max(recorder, pids)?);
        }
        if let Some(weight) = &plan.blkio_weight {
            applied.blkio_weight = Some(self.cgroup.set_blkio_weight(recorder, weight)?);
        }
        for io in &plan.io_max {
            applied.io_max.push(self.cgroup.set_io_max(recorder, io)?);
        }
        Ok(applied)
    }
}

/// 設定する制限の計画。デバイス許可の経路と、OCI `linux.resources` 由来の資源制限を持つ。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CgroupLimitPlan {
    /// デバイス許可プログラムの適用経路。
    pub device_policy: DevicePolicyMode,
    /// 資源制限（memory・cpu・pids・blockIO）。`None` なら controller の有効化もしない。
    pub resources: Option<ResourceLimitPlan>,
    /// OCI 既定に足すデバイスの許可（CDI の `deviceNodes` を gpu が写したもの。GPU-4）。空なら OCI 既定だけ。
    pub extra_device_rules: Vec<DeviceRule>,
}

impl CgroupLimitPlan {
    /// 適用経路を直接指定して作る（資源制限なし）。
    pub fn new(device_policy: DevicePolicyMode) -> Self {
        Self {
            device_policy,
            resources: None,
            extra_device_rules: Vec::new(),
        }
    }

    /// OCI 既定の許可リストに足す規則を載せる（GPU-4・#2774）。
    ///
    /// - 前提: 規則は gpu の `to_core_device_rules` が CDI の `deviceNodes` から写したもの（外部の major / minor を直に入れない）
    /// - 順は OCI 既定 → `rules` → 既定で拒否。件数の上限超過は `apply_limits` が `InvalidArgument` で止める
    /// - `Rootless` では device cgroup 自体を付けないため、規則も効かない（`NotApplied(Rootless)`）
    #[must_use]
    pub fn with_extra_device_rules(mut self, rules: Vec<DeviceRule>) -> Self {
        self.extra_device_rules = rules;
        self
    }

    /// 資源制限の計画を載せる。`linux.resources` の指定が無い config では呼ばない。
    #[must_use]
    pub fn with_resources(mut self, resources: ResourceLimitPlan) -> Self {
        self.resources = Some(resources);
        self
    }

    /// launcher がこれから使う権限モデルから作る（子の `isolate` の結果ではなく、fork 前に決めた値を渡す）。
    pub fn for_privilege(privilege: IsolationPrivilege) -> Self {
        Self::new(DevicePolicyMode::from(privilege))
    }
}

/// 制限の設定結果（将来拡張できる構造。`#[non_exhaustive]`）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CgroupLimitReport {
    /// デバイス許可プログラムの結果（適用した、または適用しなかった理由）。
    pub device_policy: DevicePolicyOutcome,
    /// 資源制限を書いた結果（各 setter が読み戻した実効値）。計画に資源制限が無ければ `None`。
    pub resources: Option<AppliedResourceLimits>,
}

/// 書いた資源制限の読み戻し値（指定しなかった項目は `None` / 空）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AppliedResourceLimits {
    /// `memory.max` / `memory.swap.max` の実効値。
    pub memory: Option<AppliedMemoryLimits>,
    /// `cpu.max` の実効値。
    pub cpu: Option<CpuMax>,
    /// `pids.max` の実効値。
    pub pids: Option<PidsMax>,
    /// blkio weight の書き込み先と実効値。
    pub blkio_weight: Option<BlkioWeightTarget>,
    /// デバイスごとの `io.max` の実効値。
    pub io_max: Vec<IoMax>,
}

/// 段 3 の結果: 制限の設定済み。
#[derive(Debug)]
pub struct CgroupLimited {
    cgroup: ContainerCgroup,
    record: StateRecord,
    report: CgroupLimitReport,
}

impl CgroupLimited {
    /// 制限の設定結果。
    pub fn limits(&self) -> &CgroupLimitReport {
        &self.report
    }

    /// 子プロセスの参加フックを取得する（段 4）。
    pub fn into_join(self) -> Result<StartCgroup, CgroupError> {
        let join = self.cgroup.join_hook()?;
        Ok(StartCgroup {
            cgroup: self.cgroup,
            join,
            record: self.record,
            report: self.report,
        })
    }
}

/// 連鎖の最終結果: 起動に必要なものが揃った cgroup。
#[derive(Debug)]
pub struct StartCgroup {
    cgroup: ContainerCgroup,
    join: CgroupJoin,
    record: StateRecord,
    report: CgroupLimitReport,
}

impl StartCgroup {
    /// 追記後のレコード。
    pub fn record(&self) -> &StateRecord {
        &self.record
    }

    /// 制限の設定結果。
    pub fn limits(&self) -> &CgroupLimitReport {
        &self.report
    }

    /// 作成した cgroup。起動に失敗したときの `remove_child` に使う。
    pub fn cgroup(&self) -> &ContainerCgroup {
        &self.cgroup
    }

    /// `(cgroup, 参加フック, 追記後のレコード, 制限の結果)` に分解する。フックは launcher の `CgroupJoin` 段へ渡す。
    pub fn into_parts(self) -> (ContainerCgroup, CgroupJoin, StateRecord, CgroupLimitReport) {
        (self.cgroup, self.join, self.record, self.report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cgroups::{CgroupPath, ControllerSet};
    use crate::oci_runtime::CgroupRemoval;
    use crate::state_store::{FileStateStore, StateRoot};
    use crate::traits::{
        ContainerStatus, CreateStateRequest, DeleteRequest, GetStateRequest, StateRevision,
    };
    use std::os::fd::OwnedFd;
    use std::path::{Path, PathBuf};

    struct TmpDir(PathBuf, #[allow(dead_code)] crate::scratch_root::ScratchDir);

    impl TmpDir {
        fn new(tag: &str) -> Self {
            // pid＋nanos の名前を create_dir_all せず、排他作成の ScratchDir の子（0700。状態ルートの祖先は
            // group / others 書き込み不可でなければならない）を使う（REPAIR-12）。
            let (scratch, p) =
                crate::test_support::scratch_child(&format!("fandhe-start-chain-{tag}"), "d");
            Self(p, scratch)
        }
    }

    fn cid(s: &str) -> ContainerId {
        ContainerId::new(s).unwrap()
    }

    /// 一時ディレクトリを委譲スコープ（`/test.slice/x.scope`）の代わりにする。
    fn delegated_for_test(dir: &Path) -> DelegatedCgroup {
        let fd = OwnedFd::from(std::fs::File::open(dir).unwrap());
        DelegatedCgroup {
            path: CgroupPath {
                components: vec!["test.slice".to_owned(), "x.scope".to_owned()],
            },
            fd,
            controllers: ControllerSet::of(&[]),
            companions: Vec::new(),
            pre_evacuated: false,
        }
    }

    fn open_store(root: &Path) -> FileStateStore {
        use std::os::unix::fs::PermissionsExt as _;
        let state = root.join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        FileStateStore::open(StateRoot::from_override(state).unwrap()).unwrap()
    }

    fn create(store: &dyn StateStore, id: &str) -> StateRecord {
        let bundle = std::env::temp_dir().join("fandhe-bundle");
        store
            .create(
                &CreateStateRequest::new(ContainerStatus::created(cid(id), None), bundle).unwrap(),
            )
            .unwrap()
    }

    /// GPU-4・#2774: 計画の追加規則が `apply_limits` のデバイス許可プログラムに入る。既定の計画は追加なしで、
    /// 上限（673 件）を超える追加は `bpf(2)` の前に `InvalidArgument` で止まる（試験ビルドの bpf は dry-run）。
    #[test]
    fn gpu4_2774_apply_limits_passes_extra_device_rules() {
        use crate::cgroups::{DeviceAccess, DeviceType, Evacuated};
        let t = TmpDir::new("extra");
        let delegated = delegated_for_test(&t.0);
        let store = open_store(&t.0);
        let record = create(&store, "gpu");
        let prepared = || CgroupPrepared {
            delegated: &delegated,
            cgroup: ContainerCgroup::from_dir_for_test(
                CgroupName::new(&cid("gpu")).unwrap(),
                OwnedFd::from(std::fs::File::open(&t.0).unwrap()),
            ),
            evacuated: Evacuated {
                parent: delegated.path.clone(),
                parent_id: (0, 0),
            },
            record: record.clone(),
        };
        let rule = DeviceRule::exact(DeviceType::Char, 195, 0, DeviceAccess::RWM).unwrap();
        let plan = CgroupLimitPlan::new(DevicePolicyMode::Rootful);
        assert_eq!(plan.extra_device_rules, []);

        let ok = prepared()
            .apply_limits(
                &OpRecorder::new(),
                &plan.clone().with_extra_device_rules(vec![rule]),
            )
            .unwrap();
        let DevicePolicyOutcome::Applied(applied) = &ok.report.device_policy else {
            panic!("{:?}", ok.report.device_policy);
        };
        assert_eq!((applied.prog_id(), applied.attach_flags()), (42, 0));

        let err = prepared()
            .apply_limits(
                &OpRecorder::new(),
                &plan.with_extra_device_rules(vec![rule; 674]),
            )
            .unwrap_err();
        assert_eq!(
            (err.code, err.step),
            (ErrorCode::InvalidArgument, CgroupStep::BuildDeviceProgram)
        );
    }

    /// CORE-3・OCI-6・TASK-32: Created のレコードに追記すると、配置は (スコープ, create の revision) で、
    /// ストアから読んだ値と一致する。
    #[test]
    fn core3_oci6_task32_record_scope_appends_create_revision() {
        let t = TmpDir::new("rec");
        let delegated = delegated_for_test(&t.0);
        let store = open_store(&t.0);
        let created = create(&store, "web");
        let recorded = delegated.record_scope(&store, &created).unwrap();
        assert_eq!(recorded.placement().scope().as_str(), "/test.slice/x.scope");
        assert_eq!(recorded.placement().instance(), created.revision());
        assert_eq!(recorded.placement().instance(), StateRevision::from_raw(0));
        let got = store.get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(got, *recorded.record());
        assert_eq!(got.cgroup(), Some(recorded.placement()));
        assert_eq!(got.status().state(), ContainerState::Created);
    }

    /// CORE-3・TASK-32: Created 以外・配置が既にある・observed が古い、はいずれも `FailedPrecondition`
    /// （段は `RecordScope`）で、ストアの revision を変えない。
    #[test]
    fn core3_task32_record_scope_rejects_non_created_and_recorded() {
        let t = TmpDir::new("rej");
        let delegated = delegated_for_test(&t.0);
        let store = open_store(&t.0);
        let created = create(&store, "web");
        // 古い observed（間に別の update が入った）。
        let running = store
            .update(&UpdateStateRequest::new(
                ContainerStatus::running(cid("web"), std::num::NonZeroU32::new(7)),
                created.revision(),
            ))
            .unwrap();
        let e = delegated.record_scope(&store, &running).unwrap_err();
        assert_eq!(e.code, ErrorCode::FailedPrecondition);
        assert_eq!(e.step, CgroupStep::RecordScope);
        assert_eq!(e.message, "container is not in created state");
        let e = delegated.record_scope(&store, &created).unwrap_err();
        assert_eq!(e.code, ErrorCode::FailedPrecondition);
        assert_eq!(
            e.message,
            "state revision changed or cgroup scope already recorded"
        );
        let after = store.get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(after.revision(), running.revision());
        assert_eq!(after.cgroup(), None);

        // 配置が既にあるレコード。
        let c2 = create(&store, "api");
        let recorded = delegated.record_scope(&store, &c2).unwrap();
        let e = delegated
            .record_scope(&store, recorded.record())
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::FailedPrecondition);
        assert_eq!(e.message, "cgroup scope is already recorded");
    }

    /// `cgroup_scope` を黙って落とすストア（plugin 実装の不具合の模擬）。
    struct DroppingStore(FileStateStore);

    impl StateStore for DroppingStore {
        fn create(&self, r: &CreateStateRequest) -> Result<StateRecord, TraitError> {
            self.0.create(r)
        }
        fn update(&self, r: &UpdateStateRequest) -> Result<StateRecord, TraitError> {
            let plain = UpdateStateRequest::new(r.status().clone(), r.expected_revision());
            self.0.update(&plain)
        }
        fn get(&self, r: &GetStateRequest) -> Result<StateRecord, TraitError> {
            self.0.get(r)
        }
        fn list(
            &self,
            r: &crate::traits::ListStateRequest,
        ) -> Result<crate::traits::StateList, TraitError> {
            self.0.list(r)
        }
        fn delete(
            &self,
            r: &crate::traits::DeleteStateRequest,
        ) -> Result<crate::traits::DeleteStateResponse, TraitError> {
            self.0.delete(r)
        }
    }

    /// CORE-3・TASK-32: 追記を落とすストアは `Internal` で検出し、mkdir しない。
    #[test]
    fn core3_task32_record_scope_detects_store_dropping_scope() {
        let t = TmpDir::new("drop");
        let delegated = delegated_for_test(&t.0);
        let store = DroppingStore(open_store(&t.0));
        let created = create(&store, "web");
        let e = delegated.record_scope(&store, &created).unwrap_err();
        assert_eq!(e.code, ErrorCode::Internal);
        assert_eq!(e.step, CgroupStep::RecordScope);
        assert_eq!(e.message, "state store did not record the cgroup scope");
        let entries: Vec<_> = std::fs::read_dir(&t.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(entries, vec!["state".to_owned()]);
    }

    /// OCI-6・CORE-3・TASK-32（受け入れ条件 4）: スコープを記録したが mkdir していない（トークンを捨てた）
    /// コンテナの delete は、`NotPresent` を経て冪等に成功する。
    #[test]
    fn oci6_core3_task32_delete_after_scope_recorded_without_mkdir_is_idempotent() {
        let t = TmpDir::new("idem");
        let delegated = delegated_for_test(&t.0);
        let store = open_store(&t.0);
        let created = create(&store, "web");
        let instance = {
            let recorded = delegated.record_scope(&store, &created).unwrap();
            recorded.placement().instance()
        };
        assert_eq!(
            ContainerCgroupRemover::remove(&delegated, &cid("web"), instance).unwrap(),
            CgroupRemoval::NotPresent
        );
        let recorder = OpRecorder::new();
        crate::oci_runtime::delete(
            &store,
            &recorder,
            &delegated,
            &DeleteRequest::new(cid("web")),
        )
        .unwrap();
        let e = store.get(&GetStateRequest::new(cid("web"))).unwrap_err();
        assert_eq!(e.code(), ErrorCode::NotFound);
        assert!(!t.0.join("state").join("web").exists());
        assert!(!t.0.join("fc-web@0").exists());
        let again = crate::oci_runtime::delete(
            &store,
            &recorder,
            &delegated,
            &DeleteRequest::new(cid("web")),
        );
        assert!(again.is_err());
    }
    /// 回復の確認結果を固定で返す launcher（launch は使わない）。
    struct EvidenceLauncher(crate::oci_runtime::NoProcessEvidence);

    impl crate::oci_runtime::ProcessLauncher for EvidenceLauncher {
        fn launch(
            &self,
            _spec: &crate::oci_runtime::LaunchSpec,
            _timeout: std::time::Duration,
        ) -> Result<Box<dyn crate::oci_runtime::LaunchedProcess>, TraitError> {
            Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
        }

        fn confirm_no_process_recorded_detailed(
            &self,
            _id: &ContainerId,
            _recorded: Option<&CgroupPlacement>,
            _timeout: std::time::Duration,
        ) -> Result<crate::oci_runtime::NoProcessEvidence, TraitError> {
            Ok(self.0)
        }
    }

    /// 実在する bundle ディレクトリ（回復の所有ロックが開く）つきで Created を作る。
    fn create_with_bundle(store: &dyn StateStore, root: &Path, id: &str) -> StateRecord {
        let bundle = root.join(format!("bundle-{id}"));
        std::fs::create_dir_all(&bundle).unwrap();
        store
            .create(
                &CreateStateRequest::new(ContainerStatus::created(cid(id), None), bundle).unwrap(),
            )
            .unwrap()
    }

    /// CORE-2・OCI-6・REPAIR-4: 回復（予約 → Created）の後、delete なしで同じ配置から連鎖を再開できる。
    /// 配置は変わらず revision だけが進み、回復結果は構造化ログの 1 行になり、`record_scope` は拒否する。
    #[test]
    fn core2_oci6_2245_resume_recorded_scope_keeps_placement_after_recovery() {
        let t = TmpDir::new("resume");
        let delegated = delegated_for_test(&t.0);
        let store = open_store(&t.0);
        let created = create_with_bundle(&store, &t.0, "web");
        let recorded = delegated.record_scope(&store, &created).unwrap();
        let placement = recorded.placement().clone();
        assert_eq!(placement.scope().as_str(), "/test.slice/x.scope");
        assert_eq!(placement.instance(), StateRevision::from_raw(0));
        let reserved = store
            .update(&UpdateStateRequest::new(
                ContainerStatus::running(cid("web"), None),
                recorded.record().revision(),
            ))
            .unwrap();
        assert_eq!(reserved.cgroup(), Some(&placement));
        drop(recorded);

        let launcher: std::sync::Arc<dyn crate::oci_runtime::ProcessLauncher> = std::sync::Arc::new(
            EvidenceLauncher(crate::oci_runtime::NoProcessEvidence::RecordedCgroup(
                crate::oci_runtime::RecordedCgroupOutcome::WasEmpty,
            )),
        );
        let recovered = crate::oci_runtime::recover_interrupted_start_reported(
            &store,
            &launcher,
            &cid("web"),
            &crate::oci_runtime::StartTimeouts::default(),
        )
        .unwrap();
        assert_eq!(
            recovered.evidence(),
            crate::oci_runtime::NoProcessEvidence::RecordedCgroup(
                crate::oci_runtime::RecordedCgroupOutcome::WasEmpty
            )
        );
        assert_eq!(
            String::from_utf8(recovered.encode_log_line().unwrap()).unwrap(),
            "{\"level\":\"info\",\"event\":\"interrupted_start_recovered\",\"outcome\":\"was_empty\"}\n"
        );
        let after_recovery = recovered.into_record();
        assert_eq!(after_recovery.status().state(), ContainerState::Created);
        assert_eq!(after_recovery.cgroup(), Some(&placement));

        // 回復後の Created では record_scope は拒否され、resume_recorded_scope が受理する。
        let e = delegated.record_scope(&store, &after_recovery).unwrap_err();
        assert_eq!(e.message, "cgroup scope is already recorded");
        let resumed = delegated
            .resume_recorded_scope(&store, &after_recovery)
            .unwrap();
        assert_eq!(resumed.placement(), &placement);
        assert_eq!(
            resumed.record().revision(),
            after_recovery.revision().next().unwrap()
        );
        assert_eq!(resumed.record().status().state(), ContainerState::Created);
        assert_eq!(resumed.record().cgroup(), Some(&placement));
        let stored = store.get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(stored, *resumed.record());
        assert!(!t.0.join("fc-web@0").exists());
    }

    /// CORE-2・SEC-1: 再開の前提が崩れていれば、ストアの revision も配置も変えずに
    /// `FailedPrecondition`（段は `ResumeScope`）で拒否する。
    #[test]
    fn core2_2245_resume_recorded_scope_rejects_unmet_preconditions() {
        let t = TmpDir::new("resume-rej");
        let delegated = delegated_for_test(&t.0);
        let store = open_store(&t.0);

        // 配置が未記録。
        let fresh = create(&store, "plain");
        let e = delegated.resume_recorded_scope(&store, &fresh).unwrap_err();
        assert_eq!(e.code, ErrorCode::FailedPrecondition);
        assert_eq!(e.step, CgroupStep::ResumeScope);
        assert_eq!(e.message, "cgroup scope is not recorded");
        assert_eq!(
            store
                .get(&GetStateRequest::new(cid("plain")))
                .unwrap()
                .revision(),
            fresh.revision()
        );

        // Running・pid なし（予約が残ったまま。回復が先）。
        let created = create(&store, "web");
        let recorded = delegated.record_scope(&store, &created).unwrap();
        let placement = recorded.placement().clone();
        let reserved = store
            .update(&UpdateStateRequest::new(
                ContainerStatus::running(cid("web"), None),
                recorded.record().revision(),
            ))
            .unwrap();
        drop(recorded);
        let e = delegated
            .resume_recorded_scope(&store, &reserved)
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::FailedPrecondition);
        assert_eq!(e.step, CgroupStep::ResumeScope);
        assert_eq!(e.message, "container is not in created state");

        // 別の委譲スコープで、旧い配置の不在を確かめられない（プロセスが居る）。ストアは変わらない。
        let back = store
            .update(&UpdateStateRequest::new(
                ContainerStatus::created(cid("web"), None),
                reserved.revision(),
            ))
            .unwrap();
        let other = other_scope(&t.0);
        let busy = |_: &ContainerId, _: &CgroupPlacement| {
            Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "container cgroup still has processes; nothing was killed",
            ))
        };
        let e = other
            .resume_recorded_scope_with(&store, &back, &busy)
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::FailedPrecondition);
        assert_eq!(e.step, CgroupStep::ResumeScope);
        assert_eq!(
            e.message,
            "could not confirm that the recorded cgroup placement is absent; recover the container first"
        );
        let stored = store.get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(stored.revision(), back.revision());
        assert_eq!(stored.cgroup(), Some(&placement));

        // 古い observed（間に別の update が入った）。
        let _newer = store
            .update(&UpdateStateRequest::new(
                ContainerStatus::created(cid("web"), None),
                back.revision(),
            ))
            .unwrap();
        let e = delegated.resume_recorded_scope(&store, &back).unwrap_err();
        assert_eq!(e.code, ErrorCode::FailedPrecondition);
        assert_eq!(e.step, CgroupStep::ResumeScope);
        assert_eq!(e.message, "state revision changed");
        let stored = store.get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(stored.cgroup(), Some(&placement));
        assert_eq!(stored.revision(), _newer.revision());
    }

    /// 別の委譲スコープ（`/other.slice/y.scope`）の代わりに `dir` を使う。
    fn other_scope(dir: &Path) -> DelegatedCgroup {
        DelegatedCgroup {
            path: CgroupPath {
                components: vec!["other.slice".to_owned(), "y.scope".to_owned()],
            },
            fd: OwnedFd::from(std::fs::File::open(dir).unwrap()),
            controllers: ControllerSet::of(&[]),
            companions: Vec::new(),
            pre_evacuated: false,
        }
    }

    /// CORE-2・OCI-6・SEC-1・PLUG-1: 検出スコープが記録と違っても、旧い配置を消して不在を確かめた後なら、
    /// CAS で新しいスコープと書き込み直前の revision の組へ記録し直して再開する（旧い配置を消してから書く）。
    /// 古い `observed` では消した後の CAS で負け、記録は変わらない。
    #[test]
    fn core2_oci6_4814_resume_replaces_placement_after_confirmed_absence() {
        let t = TmpDir::new("resume-replace");
        let delegated = delegated_for_test(&t.0);
        let store = open_store(&t.0);
        let created = create(&store, "web");
        let recorded = delegated.record_scope(&store, &created).unwrap();
        let old = recorded.placement().clone();
        let back = recorded.record().clone();
        drop(recorded);
        let other = other_scope(&t.0);
        let order = std::sync::Mutex::new(Vec::new());
        let remove = |id: &ContainerId, p: &CgroupPlacement| {
            // 消す時点では、ストアはまだ旧い配置のまま（書く前に消す）。
            let now = store.get(&GetStateRequest::new(id.clone())).unwrap();
            order
                .lock()
                .unwrap()
                .push((p.clone(), now.cgroup().cloned()));
            Ok(CgroupRemoval::Removed)
        };

        // 古い observed は、消した後の CAS で負ける。
        let newer = store
            .update(&UpdateStateRequest::new(
                ContainerStatus::created(cid("web"), None),
                back.revision(),
            ))
            .unwrap();
        let e = other
            .resume_recorded_scope_with(&store, &back, &remove)
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::FailedPrecondition);
        assert_eq!(e.message, "state revision changed");
        let stored = store.get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(stored.cgroup(), Some(&old));
        assert_eq!(stored.revision(), newer.revision());

        let resumed = other
            .resume_recorded_scope_with(&store, &newer, &remove)
            .unwrap();
        let want = CgroupPlacement::new(
            crate::traits::CgroupScope::new("/other.slice/y.scope").unwrap(),
            newer.revision(),
        );
        assert_eq!(resumed.placement(), &want);
        assert_ne!(want.instance(), old.instance());
        assert_eq!(resumed.record().cgroup(), Some(&want));
        assert_eq!(resumed.record().status().state(), ContainerState::Created);
        assert_eq!(
            store.get(&GetStateRequest::new(cid("web"))).unwrap(),
            *resumed.record()
        );
        assert_eq!(
            *order.lock().unwrap(),
            vec![(old.clone(), Some(old.clone())), (old.clone(), Some(old))]
        );
        // 記録し直した後は、新しいスコープでの再開が「一致」の経路を通る。
        let again = store
            .update(&UpdateStateRequest::new(
                ContainerStatus::created(cid("web"), None),
                resumed.record().revision(),
            ))
            .unwrap();
        drop(resumed);
        let matched = other
            .resume_recorded_scope_with(&store, &again, &|_: &ContainerId, _: &CgroupPlacement| {
                panic!("matching scope must not remove the old placement")
            })
            .unwrap();
        assert_eq!(matched.placement(), &want);
    }

    /// CORE-3・SEC-1: 配置を落とすストアは `Internal` で検出し、cgroup に触れない。
    #[test]
    fn core2_2245_resume_recorded_scope_detects_store_dropping_placement() {
        let t = TmpDir::new("resume-drop");
        let delegated = delegated_for_test(&t.0);
        let real = open_store(&t.0);
        let created = create(&real, "web");
        let recorded = delegated.record_scope(&real, &created).unwrap();
        let record = recorded.record().clone();
        drop(recorded);
        // update が配置を引き継がない（契約 8 違反）ストア。
        struct ForgetfulStore(FileStateStore);
        impl StateStore for ForgetfulStore {
            fn create(&self, r: &CreateStateRequest) -> Result<StateRecord, TraitError> {
                self.0.create(r)
            }
            fn update(&self, r: &UpdateStateRequest) -> Result<StateRecord, TraitError> {
                let rec = self.0.update(r)?;
                Ok(StateRecord::new(
                    rec.status().clone(),
                    rec.bundle().to_path_buf(),
                    rec.revision(),
                )
                .unwrap())
            }
            fn get(&self, r: &GetStateRequest) -> Result<StateRecord, TraitError> {
                self.0.get(r)
            }
            fn list(
                &self,
                r: &crate::traits::ListStateRequest,
            ) -> Result<crate::traits::StateList, TraitError> {
                self.0.list(r)
            }
            fn delete(
                &self,
                r: &crate::traits::DeleteStateRequest,
            ) -> Result<crate::traits::DeleteStateResponse, TraitError> {
                self.0.delete(r)
            }
        }
        let store = ForgetfulStore(real);
        let e = delegated
            .resume_recorded_scope(&store, &record)
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Internal);
        assert_eq!(e.step, CgroupStep::ResumeScope);
        assert_eq!(e.message, "state store did not keep the cgroup placement");
    }
}

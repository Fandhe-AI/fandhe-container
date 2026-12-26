//! OCI Runtime の `start`（`process.args` の起動と Running への遷移。TASK-29.3・CORE-2・OCI-4）。
//!
//! create（`create.rs`）が作った「Created・pid なし」の状態を入力に、
//! bundle の `config.json` を再検証して [`LaunchSpec`] を組み立て、[`ProcessLauncher`] に起動を委ね、
//! [`StateStore`] を Running（pid 付き）へ更新する。`ContainerRuntime` の実装は plugin 側に置く（PLUG-1）ため、
//! `StateStore` と launcher は依存注入する。
//!
//! 処理順（固定）:
//! 1. 状態取得（不在は `NotFound`。launcher は呼ばない）
//! 2. `Created` 以外は `FailedPrecondition`（`ContainerRuntime::start` の契約）
//! 3. `config.json` を**一度だけ**読み込んで検証する（create 後の書き換え = TOCTOU 対策。ダイジェスト保持は
//!    `StateRecord` の拡張〔TASK-31・TASK-157.2 の領域〕を要するため採らない）。以後の検査と [`LaunchSpec`] は
//!    この 1 回の読み込み結果から作り、読み直さない（読み直すと検査した内容と起動する内容が食い違い得る）
//! 4. 適用できない指定の fail-closed 拒否・args / env の上限検証・rootfs の fd 固定（3・4 は `build_spec_with_swap`）
//! 5. 所有ロック（bundle の `flock`。`BundleLock`）の取得と、revision 照合つきの予約（Created → Running・pid なし。
//!    `claim_inner`）
//! 6. launcher 起動（上限 [`StartTimeouts::launch`]）。失敗は予約を Created へ戻し、
//!    上限超過は `Timeout` で予約を残す（`launch_inner`）
//!    netns の参加先を予約の後で渡す起動（[`claim_start_awaiting_netns`]。NET-1・#3074）は、5 と 6 の間で固定し、
//!    6・7 の失敗では予約を戻さずに返す
//! 7. Running（pid 付き）へ更新し、ハンドル（[`StartedContainer`]）を返して監視・回収の責務を渡す（CORE-1。`launch_inner`）
//!
//! 排他: 同一 ID はプロセス内でも排他し、プロセス間は手順 5 の所有ロックと revision 照合で排他する（CORE-2）。
//! 手順 5〜7 の間に異常終了して残った予約は [`recover_interrupted_start`] で Created へ戻す（所有ロックを取れ、
//! launcher が生存プロセス無しを確認できたときだけ。SEC-1）。時間上限（REPAIR-5）は `call_bounded`、
//! 拒否の一覧（SEC-1・SEC-5・CORE-5・REPAIR-3）は `reject_unsupported_linux`・`build_spec_with_swap` の doc を参照する。
//! エラーメッセージは固定文言と静的なフィールドパスのみで、config の値や OS 依存の I/O エラー文字列を含めない。

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use super::bind_mounts::{BindMountError, BindMountSet, ProtectedFsRoot, audit_bind_mount_error};
use super::cgroup_requirement::CgroupRequirement;
use super::config::{NamespaceKind, OciConfig};
use super::create::{ConfigAudit, validate_bundle_audited};
use super::error::{LifecycleOp, OciRuntimeError};
use super::implicit_mounts::check_implicit_mounts;
use super::launch::{
    BundleLock, LaunchMode, LaunchSpec, LaunchedProcess, NoProcessEvidence, ProcessLauncher,
    RecordedCgroupOutcome, RootfsDir, RootfsPinError, StartTimeouts,
};
use super::mountinfo_identity::{
    FsIdentity, MountinfoReadError, dir_identity_chain, fs_identity, mounts_under, parse_mountinfo,
    path_mount_id, read_mountinfo_bounded, source_contains, source_reaches,
};
use super::namespace_join::{NamespaceJoin, NetnsJoinTarget, PinnedNetnsJoin};
use super::network_mode::{EffectiveNetwork, reconcile_network};
use super::rootfs_overlay_pin::RootfsOverlayPins;
use super::sysfs_mount::{SysfsMountSpec, audit_sysfs_mount_error};
use super::working_dir::ContainerWorkingDir;
use crate::logging::{LogEvent, LogLevel, LogLine, LogLineError, encode_json_line};
use crate::observability::{OpName, OpRecorder};
use crate::sysctl::SysctlNamespace;
use crate::traits::{
    ContainerId, ContainerState, ContainerStatus, ErrorCode, GetStateRequest, RootfsOverlayRecord,
    StartRequest, StateRecord, StateStore, TraitError, UpdateStateRequest,
};

/// [`OpRecorder`] に記録する操作名（REPAIR-4）。
pub(super) const START_OP_NAME: &str = "start";

/// 上限を過ぎてから実装自身の `Timeout` 応答（後始末済み）を受け取るまで待つ猶予（REPAIR-5）。
///
/// launcher は同じ上限を引数で受け取るため、上限ちょうどで打ち切ると協調的な実装の `Timeout` 応答
/// （子を kill・回収済み）と境界の打ち切りが競合する。猶予内に応答があればそれを使い、予約を正しく戻す。
pub const LAUNCHER_REPLY_GRACE: Duration = Duration::from_secs(1);

/// start の成功結果（更新後の状態と、起動済みプロセスのハンドル）。
///
/// ハンドルは呼び出し元へ引き渡され、呼び出し元（supervisor〔TASK-157・SUP 系〕等）が監視・回収の
/// 所有者になる。`ContainerChildProcess` 等のハンドルは `Drop` で回収しないため、所有者は
/// [`LaunchedProcess::wait`] で終了を待って回収する（捨てるとゾンビが残り得る。CORE-1）。
#[must_use = "the launched process must be monitored and reaped by its owner"]
pub struct StartedContainer {
    record: StateRecord,
    process: Box<dyn LaunchedProcess>,
    shares_pod_pid_namespace: bool,
}

impl StartedContainer {
    /// 更新後（Running・pid 付き）の状態。
    pub fn record(&self) -> &StateRecord {
        &self.record
    }

    /// 起動済みプロセスのハンドル。
    pub fn process(&self) -> &dyn LaunchedProcess {
        self.process.as_ref()
    }

    /// pod の pid namespace を共有するか（[`LaunchSpec::shares_pod_pid_namespace`]）。真なら監視側は init の終了時と
    /// 停止時にコンテナの cgroup を kill-all する（CRI-2・SUP-1・#4811）。
    pub fn shares_pod_pid_namespace(&self) -> bool {
        self.shares_pod_pid_namespace
    }

    /// 状態とハンドルに分解する（ハンドルの所有権を監視側へ移す）。
    pub fn into_parts(self) -> (StateRecord, Box<dyn LaunchedProcess>) {
        (self.record, self.process)
    }
}

impl std::fmt::Debug for StartedContainer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartedContainer")
            .field("record", &self.record)
            .field("pid", &self.process.pid())
            .finish()
    }
}

/// Created 状態のコンテナのプロセスを起動し、Running（pid 付き）へ遷移させる。
///
/// 戻り値は更新後の [`StateRecord`] と起動済みプロセスのハンドル（[`StartedContainer`]。監視・回収は
/// 呼び出し元の責務）。未 create の ID は [`ErrorCode::NotFound`]、Created 以外は
/// [`ErrorCode::FailedPrecondition`]、launcher の応答が上限（`timeouts`）を超えたら
/// [`ErrorCode::Timeout`]（予約は残り [`recover_interrupted_start`] で回復する）。launcher は上限超過後も
/// 後始末スレッドから使うため `Arc` で受ける。成功・失敗の件数と所要時間は `recorder` へ操作名 `start` で
/// 記録する（全終了経路。REPAIR-4）。
///
/// 失敗は [`OciRuntimeError`]（`op` = start・内部エラーと同一の `code`・非ゼロの
/// [`OciRuntimeError::exit_code`]）で返す。標準エラーへの書き出しと終了は呼び出し元の責務
/// （ERR-2・TASK-96.2）。[`recover_interrupted_start`] は ERR-2 の 4 操作外のため `TraitError` のまま。
///
/// 到達範囲（REPAIR-3）: 本関数は launcher の実装を知らない。`process.args` 等がそのまま launcher へ渡り、launcher の
/// 返した pid で Running へ遷移するところまでが責務。本番の [`ProcessLauncher`]（`ProductionLauncher`。Linux）が
/// 制限ステージ（TASK-37〜39）を通して起こす実プロセスは `tests/production_launcher.rs`（実機前提）で通している。
/// supervisor の start 経路と restart の再 launch は、呼び出しスレッドで直接 launch する。
pub fn start(
    store: &dyn StateStore,
    recorder: &OpRecorder,
    launcher: &Arc<dyn ProcessLauncher>,
    req: &StartRequest,
    timeouts: &StartTimeouts,
) -> Result<StartedContainer, OciRuntimeError> {
    // 変換は最上位 1 か所のみ。内部関数は `TraitError` のまま（波及最小）。
    let to_err = |e: TraitError| OciRuntimeError::from_trait_error(LifecycleOp::Start, e);
    let name = OpName::new(START_OP_NAME).map_err(to_err)?;
    recorder.record_op(&name, || {
        start_inner(store, launcher, req, timeouts).map_err(to_err)
    })
}

/// [`call_bounded`] の結果を保持する枠（呼び出し側と実行スレッドの受け渡し）。
enum Slot<T> {
    /// 実行中。
    Pending,
    /// 上限内に戻った結果（呼び出し側が取り出す）。
    Done(T),
    /// 呼び出し側が上限超過で待つのをやめた。以後の結果は実行スレッドが後始末する。
    Abandoned,
}

/// [`call_bounded`] が結果を得られなかった理由。
pub(super) enum Unbounded {
    /// 上限（＋猶予）を過ぎた、または実行スレッドが結果を返さずに終わった（panic 等）。
    TimedOut,
    /// 実行スレッドを作れなかった（`call` は実行されていない）。
    SpawnFailed,
}

/// `call` を別スレッドで実行し、`limit` ＋ [`LAUNCHER_REPLY_GRACE`] までに戻った結果だけを返す（REPAIR-5）。
///
/// launcher・起動済みプロセスへの呼び出し境界で上限を強制する（`kill.rs` の signaler 呼び出しからも使う）。上限を過ぎたら `Unbounded::TimedOut` を
/// 返して待つのをやめ、後から戻った結果は実行スレッド上で `on_late` に渡す（起動済みプロセスの
/// terminate 等）。結果の受け渡しと「待つのをやめた」印は同じ `Mutex` の下で行うため、戻った結果が
/// 誰にも処理されずに捨てられることはない。実行スレッドが `call` の途中で panic した場合は結果が
/// 無いまま上限を迎え `TimedOut` になる（結果が不明なので予約は残す側に倒す）。実装が永久に戻らない
/// 場合、実行スレッドはプロセス終了まで残る（Rust にスレッドの強制停止は無い）が、呼び出し側は上限で戻る。
///
/// 呼び出し対象は launch・terminate・confirm_no_process で、上限は引数で実装へも渡す。実装が上限を守らず戻らなくても
/// start は有限時間で戻り、上限超過後に戻った結果は後始末スレッドが処理する（起動済みプロセスなら terminate）。
/// 例外として、launcher が [`LaunchMode::SelfBounded`] を宣言した場合（fork する本番 launcher。
/// 単一スレッドの呼び出しを要求する）は、launch を呼び出しスレッドで直接呼ぶ（`launch_inner`）。
pub(super) fn call_bounded<T, F, L>(limit: Duration, call: F, on_late: L) -> Result<T, Unbounded>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
    L: FnOnce(T) + Send + 'static,
{
    let shared = Arc::new((Mutex::new(Slot::<T>::Pending), Condvar::new()));
    let worker = Arc::clone(&shared);
    std::thread::Builder::new()
        .name("fandhe-start-call".to_owned())
        .spawn(move || {
            let value = call();
            let (lock, cvar) = &*worker;
            let mut slot = lock.lock().unwrap_or_else(PoisonError::into_inner);
            if matches!(*slot, Slot::Abandoned) {
                drop(slot);
                on_late(value);
                return;
            }
            // 結果を渡す前に後始末用の捕捉（予約の複製等）を解放する。呼び出し側が結果を受け取って
            // 戻った時点で、実行スレッド側の複製が残っていないことを保証する（直後の同一 ID の操作が
            // 予約の残りに阻まれないようにする）。
            drop(on_late);
            *slot = Slot::Done(value);
            cvar.notify_all();
        })
        .map_err(|_| Unbounded::SpawnFailed)?;
    // `limit` は `StartTimeouts` が上限つきで検証済みのため加算は溢れないが、念のため checked で扱う。
    let wait = limit.saturating_add(LAUNCHER_REPLY_GRACE);
    let deadline = Instant::now().checked_add(wait);
    let (lock, cvar) = &*shared;
    let mut slot = lock.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        // 結果があれば取り出す（取り出した後は Abandoned にして二重に取り出さない）。
        match std::mem::replace(&mut *slot, Slot::Abandoned) {
            Slot::Done(value) => return Ok(value),
            other => *slot = other,
        }
        let now = Instant::now();
        let remaining = match deadline {
            Some(d) if d > now => d - now,
            _ => {
                *slot = Slot::Abandoned;
                return Err(Unbounded::TimedOut);
            }
        };
        slot = cvar
            .wait_timeout(slot, remaining)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
    }
}

/// プロセス内で start 実行中の ID 集合（同一 ID の並行 start による二重 launch を防ぐ予約表）。
fn in_flight() -> &'static Mutex<HashSet<ContainerId>> {
    static IN_FLIGHT: OnceLock<Mutex<HashSet<ContainerId>>> = OnceLock::new();
    IN_FLIGHT.get_or_init(|| Mutex::new(HashSet::new()))
}

/// ID の予約。Drop で解放する（全終了経路・panic でも残さない）。
///
/// start は `Arc` で包み、上限を超えた launch の実行スレッドにも複製を持たせる。予約は最後の複製が
/// 落ちるまで（＝start が戻り、かつ進行中の launch と遅れて返ったプロセスの後始末が終わるまで）解放
/// されないため、その間の同一プロセス内の start・[`recover_interrupted_start`] は `FailedPrecondition`
/// で拒否される（進行中の launch が後からプロセスを作る二重起動を防ぐ。CORE-2・SEC-1）。
/// [`recover_interrupted_start`] の生存確認（ID 単位で終了・回収し得る）も、上限超過後に確認が終わるまで
/// 複製を保持する。一方、上限を超えた `terminate` は特定のプロセスのハンドルに対する操作で、同じ ID の
/// 後続のプロセスには作用しないため、上限で予約を手放す（戻らない実装で予約が永久に残るのを避ける）。
///
/// プロセス間の排他は、予約に載せる起動権の所有ロック（`BundleLock`。bundle ディレクトリの `flock`）が
/// 担う。所有ロックも予約と同じ寿命（最後の複製が落ちるまで）で保持される。
struct StartReservation {
    id: ContainerId,
    /// 起動権の所有ロック（取得後に載せる。予約の解放と同時に閉じてロックを解放する）。
    owner: OnceLock<BundleLock>,
}

impl StartReservation {
    fn acquire(id: &ContainerId) -> Result<Self, TraitError> {
        let mut set = in_flight().lock().unwrap_or_else(|e| e.into_inner());
        if !set.insert(id.clone()) {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "container start is already in progress",
            ));
        }
        Ok(Self {
            id: id.clone(),
            owner: OnceLock::new(),
        })
    }

    /// `bundle` の起動権の所有ロックを取得して予約に載せる（プロセス間の排他。CORE-2）。
    fn lock_owner(&self, bundle: &Path) -> Result<(), TraitError> {
        let lock = BundleLock::acquire(bundle)?;
        // 1 つの予約で所有ロックを取るのは 1 回だけ（start・recover とも 1 回呼ぶ）。
        let _ = self.owner.set(lock);
        Ok(())
    }
}

impl Drop for StartReservation {
    fn drop(&mut self) {
        // 所有ロックを先に解放してからプロセス内の予約を外す（プロセス内で予約が外れたのを見た回復が、
        // まだ残る自分の所有ロックに阻まれないようにする）。
        let _ = self.owner.take();
        let mut set = in_flight().lock().unwrap_or_else(|e| e.into_inner());
        set.remove(&self.id);
    }
}

/// 中断された start の起動権予約（Running・pid なし）を Created へ戻す（CORE-2）。
///
/// start は launch 前に Running・pid なしへ更新して起動権を予約する。launch 中に異常終了すると予約だけが残り、次の
/// start は `FailedPrecondition`（`start was interrupted` を含むメッセージ）で拒否される。本関数はその状態を
/// revision 照合つきで Created へ戻す。Running・pid なし以外の状態は `FailedPrecondition`、不在は `NotFound`。
///
/// - 同一プロセス内の start との排他: launch が上限を超えて start が `Timeout` で戻った後も、
///   遅れて返ったプロセスの後始末が済むまで予約は解放されず、
///   `FailedPrecondition`（`container start is already in progress`）で拒否する
/// - 別プロセスの start との排他: 起動権の所有ロック（`BundleLock`）を取れた場合（＝所有プロセスが終了済みか launch
///   が完了済み）に限って回復へ進む。取れなければ `FailedPrecondition`（`container start is in progress in another process`）。
///   Linux 以外はロックを取れないため `Unimplemented`（fail-closed）
/// - 生存確認: launch 後・pid 記録前の中断では生きたプロセスが残り得るため、Created へ戻す前に
///   [`ProcessLauncher::confirm_no_process_recorded`] で確認する（記録された cgroup の配置を渡すので、
///   別プロセスで起動した残存も確かめられる）。
///   確認できない場合（既定実装を含む）はそのエラーを返して予約を残す（二重起動の防止。SEC-1・CORE-2）
/// - 時間: 確認の待ちは `timeouts.confirm()` まで（REPAIR-5。呼び出し境界で強制する）。超過したら `Timeout`
///   を返して予約を残し、確認が終わるまでプロセス内の予約を保持して同一プロセス内の回復・start を
///   `FailedPrecondition` で拒否する（遅れた確認が後続のプロセスを終了させないため）
pub fn recover_interrupted_start(
    store: &dyn StateStore,
    launcher: &Arc<dyn ProcessLauncher>,
    id: &ContainerId,
    timeouts: &StartTimeouts,
) -> Result<StateRecord, TraitError> {
    recover_interrupted_start_reported(store, launcher, id, timeouts)
        .map(RecoveredStart::into_record)
}

/// [`recover_interrupted_start`] の結果に、生存プロセスが居ないと確かめた根拠を添えたもの（#2245・REPAIR-4）。
///
/// 呼び出し元（supervisor の start 入口）が [`Self::encode_log_line`] で構造化ログへ写す。回復後の配置は
/// 記録済みのまま残るため、start の連鎖を続けるには `DelegatedCgroup::resume_recorded_scope`
/// （`crate::cgroups`。CORE-2・OCI-6）で入る。
#[derive(Debug)]
pub struct RecoveredStart {
    record: StateRecord,
    evidence: NoProcessEvidence,
}

/// 回復結果の構造化ログ行の本体（`level`・`event` は封筒 [`LogLine`] が持つ。値は固定語彙だけ）。
#[derive(serde::Serialize)]
struct RecoveryLogBody {
    outcome: &'static str,
}

/// 回復結果の行のイベント名。規則に合わなければ const 評価でコンパイルが失敗する。
const RECOVERY_EVENT: LogEvent = match LogEvent::from_static("interrupted_start_recovered") {
    Some(e) => e,
    None => panic!("invalid log event name"),
};

impl RecoveredStart {
    /// 試験用の構築口(ログ行の横断照合が、回復を走らせずに行を組むため)。製品コードでは作れない。
    #[cfg(test)]
    pub(crate) fn for_test(record: StateRecord, evidence: NoProcessEvidence) -> Self {
        Self { record, evidence }
    }

    /// 回復後のレコード（Created・pid なし）。
    pub fn record(&self) -> &StateRecord {
        &self.record
    }

    /// 生存プロセスが居ないと確かめた根拠。
    pub fn evidence(&self) -> NoProcessEvidence {
        self.evidence
    }

    /// レコードだけを取り出す。
    pub fn into_record(self) -> StateRecord {
        self.record
    }

    /// 回復結果の語彙（`already_absent`・`was_empty`・`killed`・`launch_ledger`・`unreported`）。
    fn outcome_word(&self) -> &'static str {
        match self.evidence {
            NoProcessEvidence::LaunchLedger => "launch_ledger",
            NoProcessEvidence::RecordedCgroup(RecordedCgroupOutcome::AlreadyAbsent) => {
                "already_absent"
            }
            NoProcessEvidence::RecordedCgroup(RecordedCgroupOutcome::WasEmpty) => "was_empty",
            NoProcessEvidence::RecordedCgroup(RecordedCgroupOutcome::Killed) => "killed",
            NoProcessEvidence::Unreported => "unreported",
        }
    }

    /// 回復結果を共通ログ型 [`LogLine`]（level `info`・event `interrupted_start_recovered`）の JSON Lines
    /// 1 行（末尾 LF つき）にする（REPAIR-4・ERR-4）。パス・errno・pid・ID は載せない。
    pub fn encode_log_line(&self) -> Result<Vec<u8>, LogLineError> {
        let body = RecoveryLogBody {
            outcome: self.outcome_word(),
        };
        encode_json_line(&LogLine::new(RECOVERY_EVENT, &body).with_level(LogLevel::Info))
    }
}

/// [`recover_interrupted_start`] の本体。確認は [`ProcessLauncher::confirm_no_process_recorded_detailed`] で行い、
/// 成功した根拠を [`RecoveredStart`] で返す（期限・所有ロック・読み直しの順序は変えない）。
pub fn recover_interrupted_start_reported(
    store: &dyn StateStore,
    launcher: &Arc<dyn ProcessLauncher>,
    id: &ContainerId,
    timeouts: &StartTimeouts,
) -> Result<RecoveredStart, TraitError> {
    let reservation = Arc::new(StartReservation::acquire(id)?);
    let record = store.get(&GetStateRequest::new(id.clone()))?;
    if record.status().state() != ContainerState::Running || record.status().pid().is_some() {
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "no interrupted start reservation to recover",
        ));
    }
    // 別プロセスの launch が進行中でないこと（所有プロセスの終了または launch の完了）を所有ロックで
    // 確かめてから、生存プロセスの確認へ進む（CORE-2）。
    reservation.lock_owner(record.bundle())?;
    // 所有ロックの取得前に読んだレコードは古い可能性がある（別プロセスの start が pid を記録して
    // ロックを手放した直後に取れた場合）。破壊的な確認（cgroup.kill 等）の前に読み直し、revision と
    // Running・pid なしの予約が変わっていなければ進む。変わっていれば何もせず拒否する（CORE-2・SEC-1）。
    let fresh = store.get(&GetStateRequest::new(id.clone()))?;
    if fresh.revision() != record.revision()
        || fresh.status().state() != ContainerState::Running
        || fresh.status().pid().is_some()
    {
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "the start reservation changed while acquiring the owner lock",
        ));
    }
    let record = fresh;
    let confirm = timeouts.confirm();
    let l = Arc::clone(launcher);
    let target = id.clone();
    // 別プロセスで起動した残存は、記録済みの cgroup 配置から確かめる（#2011）。配置は start の手順 5 で 1 回だけ
    // 記録され上書きされない。所有ロック取得後に読み直したレコードの値を使う。
    let recorded = record.cgroup().cloned();
    // confirm_no_process は ID 単位で「残っていれば終了・回収」し得るため、上限超過で本関数が戻った後も
    // 確認が終わるまでプロセス内の予約を保持する（回復の再試行・新しい start が先に進み、その後に
    // 遅れた確認が新しいプロセスを終了させることを防ぐ。CORE-2）。
    let hold = Arc::clone(&reservation);
    let evidence = match call_bounded(
        confirm,
        move || {
            let result =
                l.confirm_no_process_recorded_detailed(&target, recorded.as_ref(), confirm);
            drop(hold);
            result
        },
        drop,
    ) {
        Ok(result) => result?,
        Err(Unbounded::TimedOut) => {
            return Err(TraitError::new(
                ErrorCode::Timeout,
                "the launcher did not confirm within the timeout; the start reservation remains",
            ));
        }
        Err(Unbounded::SpawnFailed) => {
            return Err(TraitError::new(
                ErrorCode::Internal,
                "failed to run the launcher confirmation",
            ));
        }
    };
    let record = store.update(&UpdateStateRequest::new(
        ContainerStatus::created(id.clone(), None),
        record.revision(),
    ))?;
    Ok(RecoveredStart { record, evidence })
}

fn start_inner(
    store: &dyn StateStore,
    launcher: &Arc<dyn ProcessLauncher>,
    req: &StartRequest,
    timeouts: &StartTimeouts,
) -> Result<StartedContainer, TraitError> {
    let claimed = claim_inner(store, launcher.as_ref(), req)?;
    launch_or_release(store, launcher, claimed, timeouts)
}

/// 起動権を予約済みで、launch だけが残った状態（[`claim_start`] の結果。CORE-2・REPAIR-5・#1819）。
///
/// 状態の読み取り・bundle の検証・所有ロックの取得・予約の更新（`StateStore` と bundle のファイル I/O）を
/// 済ませたもの。呼び出し元（supervisor）はこの段階までを別スレッドで期限つきに実行し、`SelfBounded` の
/// launcher を呼ぶ [`launch_claimed`] だけを単一スレッドの入口スレッドで行える。launch を行わずに捨てる場合は
/// [`ClaimedStart::release`] で予約を Created へ戻す（戻さずに落とすと Running・pid なしの予約が残り、
/// [`recover_interrupted_start`] での回復が要る）。
#[must_use = "a claimed start must be launched or released"]
pub struct ClaimedStart {
    reservation: Arc<StartReservation>,
    id: ContainerId,
    claimed: StateRecord,
    spec: LaunchSpec,
}

impl ClaimedStart {
    /// pod の pid namespace を共有する起動（[`LaunchSpec::shares_pod_pid_namespace`]）なら、記録済みの cgroup の配置。
    ///
    /// 共有では init を回収しても子孫が cgroup に残り得る。呼び出し元は launch の前に控え、失敗の後始末で
    /// この配置だけを kill-all する（CRI-2・CORE-2・CORE-4）。共有しない・配置の記録が無いなら `None`。
    pub fn shared_pid_cgroup(&self) -> Option<&crate::traits::CgroupPlacement> {
        self.claimed
            .cgroup()
            .filter(|_| self.spec.shares_pod_pid_namespace())
    }

    /// launch せずに予約を Created へ戻す。戻せなければ `Internal`（予約は残り、回復が要る）。
    pub fn release(self, store: &dyn StateStore) -> Result<(), OciRuntimeError> {
        let Self {
            reservation,
            id,
            claimed,
            spec,
        } = self;
        let result = store.update(&UpdateStateRequest::new(
            ContainerStatus::created(id.clone(), None),
            claimed.revision(),
        ));
        // 予約（プロセス内・所有ロック）は状態を戻した後に手放す。
        drop(spec);
        drop(reservation);
        result.map(|_| ()).map_err(|_| {
            OciRuntimeError::new(
                LifecycleOp::Start,
                ErrorCode::Internal,
                "the start reservation could not be released",
            )
        })
    }
}

impl std::fmt::Debug for ClaimedStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimedStart")
            .field("id", &self.id)
            .finish()
    }
}

/// 起動権を予約済みで、netns の参加先を待っている状態（[`claim_start_awaiting_netns`] の結果。NET-1・CORE-2・PLUG-1・#3074）。
///
/// 呼び出し元は予約を握ったまま attach し、[`Self::pin_netns_join`] → [`Self::launch`] と進める。[`launch_claimed`] へは渡せない
/// 型にする（失敗で予約が先に戻ると、後からの detach が並行する start の接続を切りうる）。
/// - やめるとき: 先に detach し、その後で [`Self::release`] を呼ぶ（呼ばずに落とすと予約の記録が残り、回復が要る）
#[must_use = "a claimed start must be launched or released"]
#[derive(Debug)]
pub struct ClaimedNetnsStart(ClaimedStart);

/// [`ClaimedNetnsStart::launch`] の失敗（NET-1・CORE-2・#3074）。
///
/// - `claim` が `Some`: プロセスは残っておらず、予約を握ったまま。detach してから release する。参加先の固定は外れている
///   （detach した netns で起動し直せない）。`error` が store の期限切れなら、書き込みが遅れて確定し得る。
///   確定を待って記録を直してから release する（待たないと release が revision の食い違いで失敗する）
/// - `claim` が `None`: プロセスが残り得て、予約の記録も残る。ここでは detach しない。[`recover_interrupted_start`] で回復し、
///   起動権を取り直してから行う
#[must_use = "the reservation in `claim` must be released after the network is detached"]
#[derive(Debug)]
#[non_exhaustive]
pub struct NetnsLaunchFailure {
    /// 失敗の内容。
    pub error: OciRuntimeError,
    /// 握ったままの予約。
    pub claim: Option<Box<ClaimedNetnsStart>>,
}

impl ClaimedNetnsStart {
    /// 参加先を開いて素性を検証し、fd に固定する（SEC-1・SEC-4・CORE-3）。検査・拒否・監査は [`claim_start`] での固定と同じ。
    ///
    /// - 前提: `launcher` は claim に使ったもの（監査の記録先に使う）
    /// - エラー: 予約は握ったまま。固定に失敗しても別の参加先でやり直せるが、固定済みなら `FailedPrecondition`
    pub fn pin_netns_join(
        &mut self,
        launcher: &dyn ProcessLauncher,
        target: &NetnsJoinTarget,
    ) -> Result<(), OciRuntimeError> {
        let claim = &mut self.0;
        let pinned = if claim.spec.pinned_netns().is_some() {
            Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "the network namespace to join is already pinned",
            ))
        } else {
            pin_netns_join_audited(Some(target), &claim.id, launcher)
        };
        let pinned =
            pinned.map_err(|e| OciRuntimeError::from_trait_error(LifecycleOp::Start, e))?;
        claim.spec = claim.spec.clone().with_pinned_netns(pinned);
        Ok(())
    }

    /// [`launch_claimed`] と同じ手順で起動する。違いは失敗時に予約を戻さず [`NetnsLaunchFailure`] で返す点。
    /// 参加先を固定していなければ、launcher を呼ばずに `FailedPrecondition` で断る（予約は `claim` で返る。計数には載せない）。
    pub fn launch(
        self,
        store: &dyn StateStore,
        recorder: &OpRecorder,
        launcher: &Arc<dyn ProcessLauncher>,
        timeouts: &StartTimeouts,
    ) -> Result<StartedContainer, NetnsLaunchFailure> {
        let fail = |(error, claim): LaunchFailure| NetnsLaunchFailure {
            error: OciRuntimeError::from_trait_error(LifecycleOp::Start, error),
            claim: claim.map(|mut c| {
                c.spec = c.spec.with_pinned_netns(None);
                Box::new(Self(*c))
            }),
        };
        if self.0.spec.pinned_netns().is_none() {
            let error = TraitError::new(
                ErrorCode::FailedPrecondition,
                "the network namespace to join is not pinned yet",
            );
            return Err(fail((error, Some(Box::new(self.0)))));
        }
        let name = match OpName::new(START_OP_NAME) {
            Ok(name) => name,
            Err(error) => return Err(fail((error, Some(Box::new(self.0))))),
        };
        recorder.record_op(&name, || {
            launch_inner(store, launcher, self.0, timeouts).map_err(fail)
        })
    }

    /// launch せずに予約を Created へ戻す（[`ClaimedStart::release`]）。attach 済みなら detach の後に呼ぶ。
    pub fn release(self, store: &dyn StateStore) -> Result<(), OciRuntimeError> {
        self.0.release(store)
    }
}

/// [`start`] の前半（launch の前まで）。状態を検証し、起動権を予約して [`ClaimedStart`] を返す。
///
/// launcher の launch は呼ばない（bind mount の検証の拒否を `launcher` の監査 sink へ記録するために受け取る）。`StateStore` と bundle のファイル I/O を含むため、呼び出し元が期限を課したい場合は
/// 別スレッドで呼ぶ（REPAIR-5）。失敗時は予約を取っておらず、状態は変わらない（拒否の条件は [`start`] と同じ）。
pub fn claim_start(
    store: &dyn StateStore,
    launcher: &dyn ProcessLauncher,
    req: &StartRequest,
) -> Result<ClaimedStart, OciRuntimeError> {
    claim_inner(store, launcher, req)
        .map_err(|e| OciRuntimeError::from_trait_error(LifecycleOp::Start, e))
}

/// netns の参加先を後から渡す [`claim_start`]（rootful のユーザー定義ネットワーク。NET-1・CORE-2・PLUG-1・SEC-1・#3074）。
///
/// attach は起動権を握った後でしか安全に行えないため、参加先なしで予約し、[`ClaimedNetnsStart::pin_netns_join`] で受け取る。
/// - 前提: launcher の起動オプションは [`LaunchOptions::with_deferred_netns_join`](super::LaunchOptions::with_deferred_netns_join)
/// - エラー: `JoinPinned` でない・参加先を既に持つ launcher は `InvalidArgument`。ほかは [`claim_start`] と同じ（予約の前）
pub fn claim_start_awaiting_netns(
    store: &dyn StateStore,
    launcher: &dyn ProcessLauncher,
    req: &StartRequest,
) -> Result<ClaimedNetnsStart, OciRuntimeError> {
    claim_inner_with_swap(store, launcher, req, None, true)
        .map(ClaimedNetnsStart)
        .map_err(|e| OciRuntimeError::from_trait_error(LifecycleOp::Start, e))
}

/// 試験専用: [`claim_start`] の `build_spec` で、rootfs の検証（`check_rootfs`）と固定（`RootfsDir::pin`）の間に
/// `swap` を差し込む（SEC-4・SEC-1・#2623）。
///
/// 「検証後に bundle 配下の要素が差し替えられた」競合を決定的に再現し、start の経路の pin 違反の記録を
/// 結合試験で通すための入口。overlay では rootfs の固定の前と層の固定の前の 2 回呼ぶ（OCI-2）。
/// 本番経路には存在しない（`exec-test-support` feature の下のみ。この feature を付けたリリースビルドは
/// supervisor が `compile_error!` で拒否する）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn claim_start_with_pin_swap_for_test(
    store: &dyn StateStore,
    launcher: &dyn ProcessLauncher,
    req: &StartRequest,
    mut swap: impl FnMut(),
) -> Result<ClaimedStart, OciRuntimeError> {
    claim_inner_with_swap(store, launcher, req, Some(&mut swap), false)
        .map_err(|e| OciRuntimeError::from_trait_error(LifecycleOp::Start, e))
}

/// [`start`] の後半。`SelfBounded` の launcher は呼び出しスレッドで直接呼ぶ（単一スレッドの要求）。
///
/// 成功・失敗の件数と所要時間は `recorder` へ操作名 `start` で記録する（launch から状態記録まで）。失敗時の
/// 予約の扱いは [`start`] と同じ。
pub fn launch_claimed(
    store: &dyn StateStore,
    recorder: &OpRecorder,
    launcher: &Arc<dyn ProcessLauncher>,
    claimed: ClaimedStart,
    timeouts: &StartTimeouts,
) -> Result<StartedContainer, OciRuntimeError> {
    let to_err = |e: TraitError| OciRuntimeError::from_trait_error(LifecycleOp::Start, e);
    let name = OpName::new(START_OP_NAME).map_err(to_err)?;
    recorder.record_op(&name, || {
        launch_or_release(store, launcher, claimed, timeouts).map_err(to_err)
    })
}

/// [`start`] の手順 1〜5（launch の前まで）。
///
/// 手順 5: 起動権の所有ロック（bundle ディレクトリの `flock`。`BundleLock`）を取得する。別プロセスの start の launch
/// が進行中なら `FailedPrecondition`。ロックは launch が終わるまで保持し、
/// プロセスが終了すればカーネルが解放する（中断回復が所有プロセスの終了を確かめる手段。CORE-2）。
/// 続けて起動権の予約として、`StateStore::update` を revision 照合つきで呼び、
/// Created を Running（pid なし）へ原子的に遷移させる。別プロセスの同時 start はここで revision
/// 不一致（`FailedPrecondition`）になり launch へ進めない（CORE-2）。
fn claim_inner(
    store: &dyn StateStore,
    launcher: &dyn ProcessLauncher,
    req: &StartRequest,
) -> Result<ClaimedStart, TraitError> {
    claim_inner_with_swap(store, launcher, req, None, false)
}

/// [`claim_inner`] の本体。`pin_swap` は試験専用の差し込み（本番は常に `None`。#2623）。`awaiting_netns` は
/// [`claim_start_awaiting_netns`] だけが真にする。
///
/// 残る隙（OCI-2・SEC-1）: `config.json` の読み取り・rootfs の固定・所有ロックは、bundle を別々に `/` から辿る。
/// - 照合するのは overlay の rootfs と層だけで、config とロックが固定した rootfs と同じ bundle のものかは確かめない
/// - 間に bundle が別のディレクトリへ替わると、旧い config で新しい rootfs を起動するか、新しい bundle をロックする
/// - 起こせるのは bundle か祖先を差し替えられる者だけ。`config.json` ごと差し替えられる者なので、新たな能力には
///   ならない（[`BundleLock`] の「前提（信頼境界）」）
fn claim_inner_with_swap(
    store: &dyn StateStore,
    launcher: &dyn ProcessLauncher,
    req: &StartRequest,
    pin_swap: Option<&mut dyn FnMut()>,
    awaiting_netns: bool,
) -> Result<ClaimedStart, TraitError> {
    // 要求の pod shm と launcher 側の指定が食い違えば、予約・fork の前に拒否する(欄を黙って無視しない。
    // CRI-2・CORE-3・SEC-1・#4823)。`None` は通す。
    if let Some(want) = req.pod_shm()
        && launcher.pod_shm_source() != Some(want)
    {
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "the requested pod shm does not match the launcher's pod shm",
        ));
    }
    // pid の TARGET も同様（launcher に固定済みの対象が無ければ拒否。逆は pod_shm と同じく通す。CRI-2）。
    // `PinnedPidTarget` は ID を持たないため有無だけを見る。対象の同一性は supervisor の resolve が状態記録と
    // launch pidfd で固定する。
    if req.pid_target().is_some() && launcher.pid_target().is_none() {
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "the requested pid namespace target does not match the launcher's pid namespace target",
        ));
    }
    let reservation = Arc::new(StartReservation::acquire(req.id())?);
    let record = store.get(&GetStateRequest::new(req.id().clone()))?;
    if record.status().state() != ContainerState::Created {
        // Running・pid なしは start の起動権予約が残った状態（中断・クラッシュ後）。識別できる
        // メッセージで返し、`recover_interrupted_start` での回復を促す（CORE-2）。
        let interrupted =
            record.status().state() == ContainerState::Running && record.status().pid().is_none();
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            if interrupted {
                "container start was interrupted; recover the start reservation"
            } else {
                "container is not in created state"
            },
        ));
    }
    let spec = build_spec_with_swap(
        record.bundle(),
        req.id(),
        launcher,
        store.host_state_root(),
        record.rootfs_overlay(),
        pin_swap,
        awaiting_netns,
    )?;

    // 起動権の所有ロック（プロセス間の排他）を予約の前に取り、launch が終わるまで保持する。所有ロックを
    // 持つプロセスが終了すればカーネルが解放するため、回復はその終了を条件にできる（CORE-2）。
    reservation.lock_owner(record.bundle())?;

    // 起動権の予約。revision 照合つき更新は別プロセスの同時 start と排他になる（CORE-2）。
    let claimed = store.update(&UpdateStateRequest::new(
        ContainerStatus::running(req.id().clone(), None),
        record.revision(),
    ))?;
    Ok(ClaimedStart {
        reservation,
        id: req.id().clone(),
        claimed,
        spec,
    })
}

/// [`launch_inner`] の失敗。予約を Created へ戻してよい（プロセスが残っていない）ときだけ、握ったままの予約を返す。
type LaunchFailure = (TraitError, Option<Box<ClaimedStart>>);

/// [`launch_inner`] を行い、失敗で返った予約をその場で Created へ戻す（戻せない場合は `Internal`）。
fn launch_or_release(
    store: &dyn StateStore,
    launcher: &Arc<dyn ProcessLauncher>,
    claimed: ClaimedStart,
    timeouts: &StartTimeouts,
) -> Result<StartedContainer, TraitError> {
    launch_inner(store, launcher, claimed, timeouts).map_err(|(err, claim)| match claim {
        Some(c) => release_claim(store, &c.id, &c.claimed, err),
        None => err,
    })
}

/// [`start`] の手順 6・7（launch と Running への更新。REPAIR-5・CORE-1・CORE-2）。
///
/// - 手順 6: launcher 起動（上限 [`StartTimeouts::launch`]）。失敗時は予約を握ったまま返す（戻すのは呼び出し元）。
///   上限を超えたら待つのをやめて `Timeout` を返し、予約は残す（launch がまだ進行中で、
///   プロセスが後から現れ得るため Created へ戻さない）
/// - 後始末: 後から返ってきた起動済みプロセスは後始末スレッドが [`LaunchedProcess::terminate`]（上限
///   [`StartTimeouts::terminate`] を強制）で kill・回収する。launch と後始末が終わるまでプロセス内の予約
///   （`StartReservation`）も保持し、同一プロセス内の start・回復を拒否する（進行中の launch との二重起動防止）
/// - `SelfBounded` の launcher: 上限は launcher 自身が `timeout` から導き、start はこの呼び出しを強制しない（`SpawnFailed`・
///   `TimedOut` の枝には到達しない）。予約・claim・解放・Running 記録は同じ手順で行う
/// - 手順 7: Running（pid 付き）へ状態更新。ハンドルが [`LaunchedProcess::launch_isolation`] を持てば、launch
///   時の分離の記録も同じ 1 回の更新で `state.json` へ書く（SUP-6）。更新に失敗した場合は起動済みプロセスを上限
///   [`StartTimeouts::terminate`] つきで終了し、予約を握ったまま元のエラーを返す
/// - 終了にも失敗した・上限を超えた場合は、未記録プロセスが残り得ることを示す `Internal` を返し、
///   元のエラーで隠さない（予約は残す）
fn launch_inner(
    store: &dyn StateStore,
    launcher: &Arc<dyn ProcessLauncher>,
    prepared: ClaimedStart,
    timeouts: &StartTimeouts,
) -> Result<StartedContainer, LaunchFailure> {
    let launch_timeout = timeouts.launch();
    let terminate_timeout = timeouts.terminate();
    let shares_pod_pid_namespace = prepared.spec.shares_pod_pid_namespace();
    let l = Arc::clone(launcher);
    // 実行スレッドが launch を終えて後始末を済ませるまで、プロセス内の予約を保持する（CORE-2）。
    let hold = Arc::clone(&prepared.reservation);
    let launched = if launcher.launch_mode() == LaunchMode::SelfBounded {
        // 自身で上限を守る launcher（fork する本番 launcher）は単一スレッドの呼び出しを要求するため、
        // 呼び出しスレッドで直接呼ぶ。上限は launcher が `launch_timeout` から導く（REPAIR-5）。
        Ok(l.launch(&prepared.spec, launch_timeout))
    } else {
        let spec = prepared.spec.clone();
        call_bounded(
            launch_timeout,
            move || l.launch(&spec, launch_timeout),
            move |late: Result<Box<dyn LaunchedProcess>, TraitError>| {
                late_launch_cleanup(late, terminate_timeout);
                drop(hold);
            },
        )
    };
    let process = match launched {
        Ok(Ok(p)) => p,
        // 回収を確認できていない子が残り得る失敗は、予約を Created へ戻さない(戻すと二重起動・delete が通る。CORE-2)。
        Ok(Err(err)) if launcher.last_launch_may_have_left_process() => {
            let message = format!(
                "{}; a launched process may remain, so the start reservation remains until recovered",
                err.message()
            );
            return Err((TraitError::new(err.code(), message), None));
        }
        Ok(Err(err)) => return Err((err, Some(Box::new(prepared)))),
        // launch は呼ばれていないため予約を戻してよい。
        Err(Unbounded::SpawnFailed) => {
            let err = TraitError::new(ErrorCode::Internal, "failed to run the process launcher");
            return Err((err, Some(Box::new(prepared))));
        }
        // launch がまだ進行中でプロセスが後から現れ得るため、予約は Created へ戻さない（CORE-2）。
        Err(Unbounded::TimedOut) => {
            let err = TraitError::new(
                ErrorCode::Timeout,
                "the process launch did not complete within the timeout; \
                 the start reservation remains until recovered",
            );
            return Err((err, None));
        }
    };

    let running = ContainerStatus::running(prepared.id.clone(), Some(process.pid()));
    // launch が確定した分離の記録は Running の記録と同じ 1 回の update で書く(exec の根拠。SUP-6・CORE-5)。
    // 記録を持たない launcher(偽の実装・Linux 以外)では付けず Inherit のままにする(契約 12)。start は Created からの
    // 初回 launch で引き継ぐ前の値は常に None のため、消去と等価。restart の再 launch は Clear を使う。
    // 本番 launcher は記録を作れなければ launch 自体が失敗するため、ここへ記録なしの Running は届かない。
    let mut running_update = UpdateStateRequest::new(running, prepared.claimed.revision());
    if let Some(isolation) = process.launch_isolation() {
        running_update = running_update.with_launch_isolation(isolation.clone());
    }
    // launch が適用した rlimit(16 種)も同じ update で書く。exec の再適用が launch と同じ制限を載せる(SUP-12・#2713)。
    if let Some(rlimits) = process.launch_rlimits() {
        running_update = running_update.with_rlimits(rlimits.clone());
    }
    match store.update(&running_update) {
        // ハンドルは呼び出し元（監視・回収の所有者）へ引き渡す（捨てると回収できない。CORE-1）。
        Ok(record) => Ok(StartedContainer {
            record,
            process,
            shares_pod_pid_namespace,
        }),
        Err(err) => {
            // 状態を記録できないまま生きたプロセスを残さない。終了できなかった・上限を超えた場合は
            // 未記録プロセスが残り得ることを呼び出し元へ伝える（元のエラーで隠さない。予約は残す）。
            // 回収を確認できなかったハンドルは未回収レジストリに残り、監視側が引き取って再試行する。
            if terminate_bounded(process, terminate_timeout) {
                Err((err, Some(Box::new(prepared))))
            } else {
                let err = TraitError::new(
                    ErrorCode::Internal,
                    "failed to record running state and failed to terminate the launched process",
                );
                Err((err, None))
            }
        }
    }
}

/// 上限超過後に返ってきた launch の結果を後始末する（`call_bounded` の実行スレッド上で呼ばれる）。
///
/// 起動済みプロセスは状態に記録されていないため kill・回収する。この terminate にも上限
/// `terminate_timeout` を呼び出し境界で強制し、戻らない実装でも有限時間で予約（プロセス内）を手放す。
/// 終了を確認できなかった場合も、状態には start が残した起動権の予約（Running・pid なし）が残るため、
/// 回復は [`recover_interrupted_start`]（`confirm_no_process` による生存確認つき）に限られる
/// （回復可能な失敗状態として保持する。REPAIR-5・CORE-2）。ハンドルは未回収レジストリに残る
/// （[`take_unreaped_processes`]）。
fn late_launch_cleanup(
    late: Result<Box<dyn LaunchedProcess>, TraitError>,
    terminate_timeout: Duration,
) {
    if let Ok(process) = late {
        let _ = terminate_bounded(process, terminate_timeout);
    }
}

/// 回収を確認できなかった起動済みプロセスのハンドル（プロセス内の未回収レジストリ。CORE-1・REPAIR-5）。
///
/// start の後始末（状態記録の失敗後・上限を超えて返った launch）で `terminate` が失敗した、または上限を
/// 超えた後に失敗したハンドルを、捨てずにここへ残す。監視側（supervisor〔TASK-157・SUP 系〕等）が
/// [`take_unreaped_processes`] で引き取り、`terminate` / `wait` を再試行して回収する。start を実行した
/// プロセスが終了すれば子は init（または subreaper）に引き取られて回収されるため、レジストリの寿命は
/// プロセスの寿命で足りる。
static UNREAPED: Mutex<Vec<Box<dyn LaunchedProcess>>> = Mutex::new(Vec::new());

/// 回収を確認できなかったハンドルを未回収レジストリへ残す。
fn keep_unreaped(process: Box<dyn LaunchedProcess>) {
    UNREAPED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(process);
}

/// start の後始末で回収を確認できなかった起動済みプロセスのハンドルをすべて引き取る（CORE-1・REPAIR-5）。
///
/// 返したハンドルの所有権は呼び出し元（監視側）へ移り、レジストリからは消える。呼び出し元は
/// [`LaunchedProcess::terminate`]・[`LaunchedProcess::wait`] を再試行して回収する（ハンドルは `Drop` で
/// kill / 回収しない。本番 launcher のハンドルは drop で未回収の子を起動台帳へ戻す〔#3432〕が、それ以外の実装では
/// 捨てるとゾンビが残り得る）。
pub fn take_unreaped_processes() -> Vec<Box<dyn LaunchedProcess>> {
    std::mem::take(&mut *UNREAPED.lock().unwrap_or_else(PoisonError::into_inner))
}

/// 起動済みプロセスを上限 `timeout` つきで終了・回収する。上限内に回収を確認できたら `true`。
///
/// terminate は `call_bounded` の実行スレッドで呼び、ハンドルは共有の枠を通して渡す。terminate が
/// `Err` を返したら（上限の前後を問わず）ハンドルを未回収レジストリへ残し、実行スレッドを作れなかった
/// 場合も枠に残ったハンドルをレジストリへ残す。上限を超えて戻らない場合はハンドルを実行スレッドが持ち
/// 続け、後から `Err` で戻ればレジストリへ残す（`Ok` なら回収済みとして手放す）。
fn terminate_bounded(process: Box<dyn LaunchedProcess>, timeout: Duration) -> bool {
    let cell = Arc::new(Mutex::new(Some(process)));
    let worker_cell = Arc::clone(&cell);
    let outcome = call_bounded(
        timeout,
        move || {
            let taken = worker_cell
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            let Some(process) = taken else {
                return false;
            };
            if process.terminate(timeout).is_ok() {
                true
            } else {
                keep_unreaped(process);
                false
            }
        },
        drop,
    );
    match outcome {
        Ok(reaped) => reaped,
        Err(Unbounded::TimedOut) => false,
        Err(Unbounded::SpawnFailed) => {
            let left = cell.lock().unwrap_or_else(PoisonError::into_inner).take();
            if let Some(process) = left {
                keep_unreaped(process);
            }
            false
        }
    }
}

/// 予約（Running・pid なし）を Created へ戻す。戻せない場合は状態が残り得ることを `Internal` で伝える。
fn release_claim(
    store: &dyn StateStore,
    id: &ContainerId,
    claimed: &StateRecord,
    original: TraitError,
) -> TraitError {
    let created = ContainerStatus::created(id.clone(), None);
    match store.update(&UpdateStateRequest::new(created, claimed.revision())) {
        Ok(_) => original,
        Err(_) => TraitError::new(
            ErrorCode::Internal,
            "start failed and the start reservation could not be released",
        ),
    }
}

/// bundle の `config.json` を一度だけ読んで検証し、start が適用できない指定を拒否したうえで、rootfs を
/// fd で固定して [`LaunchSpec`] を組み立てる（`config.json` は読み直さない）。
///
/// 呼び出し元の試験がすべて Linux 限定のため、定義も同じ cfg に揃える（非 Linux の lib test で
/// dead_code になるのを避ける。CORE-3・SUP-14）。
#[cfg(all(test, target_os = "linux"))]
fn build_spec(
    bundle: &Path,
    id: &ContainerId,
    launcher: &dyn ProcessLauncher,
    state_root: Option<&Path>,
) -> Result<LaunchSpec, TraitError> {
    build_spec_with_swap(bundle, id, launcher, state_root, None, None, false)
}

/// `build_spec`（試験用の薄い入口）の本体。start の本番経路（`claim_inner_with_swap`）が呼ぶ。
/// `pin_swap` は rootfs の固定の直前（overlay では層の固定の直前にも）に呼ぶ試験専用の差し込み（本番は `None`。#2623）。
/// `overlay` は状態に記録した overlay の 3 層（OCI-2・#5395。固定して仕様へ載せる）。
/// `awaiting_netns` が真なら、`JoinPinned` の参加先を固定せずに返す（後から [`ClaimedNetnsStart::pin_netns_join`] が載せる）。
///
/// 拒否と適用（SEC-1・SEC-5・CORE-5・REPAIR-3。`linux` の指定の拒否は `reject_unsupported_linux`）:
/// - 適用済み: `process.cwd`（pivot 直後に fd 起点で適用）と、`process.user` の uid・gid・`additionalGids`（launcher が user namespace
///   の写像と照合して適用。写像外・単一 ID 写像での指定は launcher が fork の前に拒否。OCI-1・SEC-5・CORE-6）
/// - 適用済み: `root.readonly=true`（pivot 直後に rootfs の mount top へ `MOUNT_ATTR_RDONLY` を非再帰で足す。`mount_setattr`。`nodev`
///   等の既存属性を落とさず rootless でも成り立つ。`/proc`・`/dev` 系・tmpfs・bind は自分の属性のまま。Landlock
///   の規則も同じ実効値から決まる。実効値は config の値と起動オプション `--read-only` の OR で、狭める方向のみ。
///   CLI-1・CORE-5・SEC-1・SUP-12）
/// - `process.terminal: true`: launcher が端末対応を opt-in していない（`ProcessLauncher::supports_terminal` が `false`。
///   既定）ときの指定を拒否する（opt-in した本番 launcher は init の pty を割り当てて master を返す。CRI-6・SEC-1）
/// - `linux.namespaces`: user が無ければ `PermissionDenied`（`process.user` がホストの uid として働くため。SEC-5）。PID・mount・UTS・
///   IPC が無ければ `InvalidArgument`（CORE-1 の最小分離を欠く起動を防ぐ。UTS は hostname 指定の有無にかかわらず必須。IPC
///   の共有の明示許可は launcher の起動オプション〔`LaunchOptions` の `Host`。SUP-12〕だけで、config.json からは外せない。
///   SEC-1）
/// - `process.args[0]`: 空でなければ受ける（絶対パス・名前〔pivot 後に `PATH` で探索〕・`/` を含む相対パス〔pivot 後に
///   `process.cwd` 起点で解決。`..` は拒否〕）。解決は exec 側の担当。コンテナパスはホスト OS 非依存に文字列で
///   判定する（Windows でも `/bin/echo` を受理する。3 OS 一級対応）
/// - `mounts[]`: bind（`validate_bind_mounts`）・`/sys` の sysfs（`SysfsMountSpec`。読み取り専用で供給する）・暗黙の
///   供給済み項目だけを受け、他の種類（config.json の tmpfs を含む）は拒否する。launcher の CDI の mounts（`ProcessLauncher::cdi_mounts`）は
///   後ろへ足して同じ検査で受ける
fn build_spec_with_swap(
    bundle: &Path,
    id: &ContainerId,
    launcher: &dyn ProcessLauncher,
    state_root: Option<&Path>,
    overlay: Option<&RootfsOverlayRecord>,
    pin_swap: Option<&mut dyn FnMut()>,
    awaiting_netns: bool,
) -> Result<LaunchSpec, TraitError> {
    // destination の拒否は launcher の拒否の記録先へ残す（TOCTOU の再検証。#2594・SEC-4・OCI-4）。手順 5 の
    // `load_resource_limits_audited` で既に拒否された場合はここへ来ないため、1 回の start で高々 1 件。
    let audit = launcher
        .rejection_audit_sink()
        .map(|sink| ConfigAudit { id, sink });
    let (config, rootfs) = validate_bundle_audited(bundle, audit)?;
    // 起動オプションの CDI の mounts は `mounts[]` の後ろへ足し、以後の検査・監査・Landlock の規則を config の bind と同じにする
    // (GPU-2・SEC-1)。
    let config = config.with_appended_mounts(launcher.cdi_mounts())?;
    let process = config.process().ok_or_else(|| {
        TraitError::new(
            ErrorCode::InvalidArgument,
            "config.json: process is required",
        )
    })?;

    // 絶対パス、`/` を含まない名前(pivot 後に `process.env` の `PATH` で解決する。OCI-1。`PATH` の有無は
    // launcher の fork 前の検証で見る)、`/` を含む相対パス(pivot と cwd の適用後に cwd 起点で解決する。OCI-1・
    // OCI-4。`..` 等の字句検証は launcher の `Entrypoint::cwd_relative`)のいずれでもよい。ここでは空だけ拒否する。
    let first_is_usable = process.args().first().is_some_and(|a| !a.is_empty());
    if !first_is_usable {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "process.args[0] must not be empty",
        ));
    }
    validate_entrypoint_limits(process.args(), process.env())?;
    let user = process.user();
    let ids = (user.uid(), user.gid());
    let additional_gids = user.additional_gids().to_vec();
    // cwd は字句検証だけここで行い、適用は子が pivot 直後に fd 起点で行う（不在・非ディレクトリは launch 側の拒否。OCI-1）。
    let working_dir = ContainerWorkingDir::parse(process.cwd()).ok_or_else(|| {
        TraitError::new(
            ErrorCode::InvalidArgument,
            "process.cwd must be a normalized absolute path without .. components",
        )
    })?;
    // uid・gid・補助グループは launcher が写像と照合して適用する（SEC-5）。
    // 端末つき起動は launcher が opt-in(`supports_terminal`)しているときだけ受ける。既定は拒否(fail-closed。
    // CRI-6・SEC-1)。
    let terminal = process.terminal();
    if terminal && !launcher.supports_terminal() {
        return Err(unsupported("process.terminal"));
    }
    // 起動オプションの network モードと config の突き合わせ(D7)は予約・fork より前に終える(NET-6・SEC-1・#3058)。
    let network_mode = launcher.network_mode();
    // `JoinPinned` と参加先は対でしか成り立たない(転送漏れによる黙った縮退を作らない。NET-1・SEC-1・#3069)。
    let netns_target = launcher.netns_join_target();
    let join_pinned = network_mode == super::network_mode::LaunchNetworkMode::JoinPinned;
    if awaiting_netns {
        if !join_pinned || netns_target.is_some() {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "a start awaiting a network namespace requires the pinned network join mode without a join target",
            ));
        }
    } else if join_pinned != netns_target.is_some() {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "the pinned network join mode and its join target must be given together",
        ));
    }
    // path の形(pod の user・ipc の組と任意の net)は I/O なしの純粋関数で先に決め、network の突き合わせへ渡す(#2872)。
    // 形の誤りは突き合わせの拒否(`InvalidArgument` / `Unimplemented`)より後に返し、判定順を保つ。
    let join_paths = NamespaceJoin::paths_of(&config);
    let pod_net_join = matches!(&join_paths, Ok(Some(p)) if p.net.is_some());
    let network = reconcile_network(&config, network_mode, pod_net_join)?;
    let join_paths = join_paths?;
    // pod の user namespace へ参加すると、init 所有の netns へは参加できない(カーネルが両方の user namespace で
    // CAP_SYS_ADMIN を要求する)。別の入口どうしの併用は拒否する(NET-1・SEC-1・#3069)。
    if network == EffectiveNetwork::PinnedJoined && join_paths.is_some() {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "a pod namespace join cannot be combined with a pinned network namespace join",
        ));
    }
    reject_unsupported_linux(&config)?;
    reject_net_sysctls_without_network_namespace(&config, network)?;
    reject_protected_paths_over_implicit_dev(&config)?;
    // user namespace が無いと process.user がホストの uid として働いてしまう（SEC-5）。
    if !config
        .namespaces()
        .iter()
        .any(|n| n.kind() == NamespaceKind::User)
    {
        return Err(TraitError::new(
            ErrorCode::PermissionDenied,
            "a user namespace is required (SEC-5)",
        ));
    }

    let namespaces: Vec<NamespaceKind> = config.namespaces().iter().map(|n| n.kind()).collect();
    // CORE-1 の最小分離（PID・mount・UTS・IPC）を必須とする（exec::plan の組合せ検証より強い）。
    let has = |k: NamespaceKind| namespaces.contains(&k);
    if !has(NamespaceKind::Pid) || !has(NamespaceKind::Mount) {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "the PID and mount namespaces are required",
        ));
    }
    // IPC namespace が無いとホストの IPC（SysV IPC・POSIX メッセージキュー）を共有する。共有の明示許可は
    // launcher の起動オプション（`LaunchOptions` の `Host`。#2625）だけで、config.json からは外せない。fail-closed で必須とする（SEC-1）。
    if !has(NamespaceKind::Ipc) {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "the IPC namespace is required",
        ));
    }
    // UTS namespace が無いとホストの hostname・domainname を共有し、コンテナ内から変更し得る。hostname
    // 指定の有無にかかわらず fail-closed で必須とする（SEC-1・CORE-1）。
    if !has(NamespaceKind::Uts) {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "the UTS namespace is required",
        ));
    }
    // overlay は rootfs と層を bind の検証より前に固定し、層の拒否も理由つきで監査へ届ける（OCI-2・SEC-4・#5395）。
    let mut pin_swap = pin_swap;
    let overlay_pinned = match overlay {
        Some(overlay) => {
            let mut swap = pin_swap.take();
            if let Some(swap) = swap.as_mut() {
                swap();
            }
            let rootfs_dir = pin_rootfs_audited(bundle, &rootfs, id, launcher)?;
            // 試験専用の 2 回目: rootfs と層の固定の間の差し替え（本番は `None`）。
            if let Some(swap) = swap {
                swap();
            }
            let pins = super::rootfs_overlay_pin::pin_rootfs_overlay(bundle, &rootfs_dir, overlay)
                .map_err(|err| audit_rootfs_pin_error(err, id, launcher))?;
            Some((rootfs_dir, pins))
        }
        None => None,
    };
    // bind mount の検証は予約と fork の前に終える（失敗してもプロセスのいない Running を残さない。#1915）。
    // overlay では固定した層も保護ルートに載せる。宛先は適用の段の `exec::bind_mounts::mount_binds_over` が
    // overlay の top と照合して解決し（`check_overlay_root`）、照合できなければ `FailedPrecondition` で拒む（OCI-2・SEC-1・#5395）。
    let overlay_layers = overlay_pinned.as_ref().map(|(_, pins)| pins);
    let bind_mounts = validate_bind_mounts(
        &config,
        bundle,
        &rootfs,
        state_root,
        overlay_layers,
        id,
        launcher,
    )?;
    // `/sys` の sysfs（#2020）。拒否は bind と同じく launcher の監査 sink へ記録する（記録の成否は結果を変えない）。
    let sysfs = SysfsMountSpec::from_mounts(config.mounts()).map_err(|err| {
        let (code, message) = (err.code(), err.message());
        if let Some(sink) = launcher.rejection_audit_sink() {
            let _ = audit_sysfs_mount_error(err, config.mounts(), Some(id), sink);
        }
        TraitError::new(code, message)
    })?;
    // 検査済みの rootfs を、`/` から祖先を含む全要素を symlink 非追従で辿って fd で固定する（SEC-1）。
    // 以後の使用はこの fd に限るため、検査後に祖先や rootfs を差し替えても固定した実体は変わらない。
    // 試験専用の差し込み（検証後の差し替えの再現。本番は `None`。#2623）。overlay は固定済み。
    if let Some(swap) = pin_swap {
        swap();
    }
    // 違反の理由（`RootfsPinError::violation`）は launcher の拒否の記録先へ記録する。
    let (rootfs_dir, overlay_pins) = match overlay_pinned {
        Some((dir, pins)) => (dir, Some(pins)),
        None => (pin_rootfs_audited(bundle, &rootfs, id, launcher)?, None),
    };
    // pod の user・ipc namespace への join（`linux.namespaces[].path`）。path を 1 回だけ開いて fd へ固定し、
    // 所有者・種別・親子関係を fork の前に検証する（失敗してもプロセスのいない Running を残さない。#2674）。
    let namespace_join = pin_namespace_join_audited(join_paths, id, launcher)?;
    // pod で共有する `/dev/shm` の元(保持役の mount namespace)。join の固定の直後に、同じ join の user namespace が所有する
    // ものに限って 1 回だけ開いて固定する(CRI-2・CORE-3・SEC-1・SEC-5・#4822)。
    let pinned_pod_shm = pin_pod_shm_audited(
        launcher.pod_shm_source(),
        namespace_join.as_ref(),
        join_paths.as_ref(),
        id,
        launcher,
    )?;
    // init user namespace 所有の pin 済み netns(`JoinPinned`)。置き場の fd 起点で 1 回だけ開いて固定し、素性・所有者を
    // fork の前に検証する(D12。NET-1・SEC-1・CORE-3・#3069)。
    let pinned_netns = pin_netns_join_audited(netns_target, id, launcher)?;
    Ok(LaunchSpec::new(
        rootfs,
        rootfs_dir,
        process.args().to_vec(),
        process.env().to_vec(),
        config.hostname().map(str::to_owned),
        namespaces,
        CgroupRequirement::of_config(&config),
        Arc::new(config),
        id.clone(),
        bind_mounts,
        working_dir,
        ids,
    )
    .with_sysfs(sysfs)
    .with_additional_gids(additional_gids)
    .with_namespace_join(namespace_join)
    .with_pinned_pod_shm(pinned_pod_shm)
    .with_pinned_netns(pinned_netns)
    .with_network(network, network_mode)
    .with_state_root(state_root.map(Path::to_path_buf))
    .with_terminal(terminal)
    .with_rootfs_overlay(overlay_pins))
}

/// pod の namespace join を固定し、素性検査の結果（受理と拒否）を launcher の拒否の記録先へ記録する
/// （SEC-4・SEC-1・SEC-5・CORE-3・NET-3）。
///
/// 記録は層 `pod_namespace_join`・閉じた語彙の結果（[`PodNamespaceJoinOutcome`](crate::audit_log::PodNamespaceJoinOutcome)）で、
/// パス・pid・inode は載せない（型で持たない）。受理は素性検査の受理（fork の前）に 1 件で、後段の launch の失敗は別の記録。
/// 記録の成否で判定は覆さない。開けない path（`FailedPrecondition`）・I/O の失敗（`Internal`）・非 Linux の
/// `Unimplemented`・path の形の拒否（`paths_of`）は素性検査の結果ではないため記録しない。
fn pin_namespace_join_audited(
    paths: Option<super::namespace_join::JoinPaths<'_>>,
    id: &ContainerId,
    launcher: &dyn ProcessLauncher,
) -> Result<Option<NamespaceJoin>, TraitError> {
    let Some(paths) = paths else {
        // pid の TARGET（#4819）は pod の user・ipc の join に足す形でだけ受ける。組が無ければ黙って捨てずに拒否する。
        if launcher.pid_target().is_some() {
            return Err(TraitError::new(
                ErrorCode::Unimplemented,
                "a pid namespace target requires a pod user and ipc namespace join",
            ));
        }
        return Ok(None);
    };
    let record = |outcome: crate::audit_log::PodNamespaceJoinOutcome| {
        if let Some(sink) = launcher.rejection_audit_sink() {
            let _ = crate::audit_log::mount::deliver(outcome.audit_event(), Some(id), sink);
        }
    };
    match NamespaceJoin::pin(paths, launcher.pid_target()) {
        Ok((join, outcome)) => {
            record(outcome);
            Ok(Some(join))
        }
        Err(rejection) => {
            if let Some(outcome) = rejection.outcome {
                record(outcome);
            }
            Err(rejection.error)
        }
    }
}

/// pod で共有する `/dev/shm` の元(保持役の mount namespace)を固定し、素性検査の拒否を launcher の拒否の記録先へ記録する
/// (SEC-4・SEC-1・SEC-5・CORE-3・CRI-2・#4822)。
///
/// 記録は層 `pod_namespace_join` の閉じた語彙([`PodNamespaceJoinOutcome`](crate::audit_log::PodNamespaceJoinOutcome))で、
/// パス・pid・inode は載せない。受理の記録は同じ config の user・ipc の join が出した 1 件で足りるため出さない。
/// 記録の成否で判定は覆さない。指定が無ければ何もしない。
fn pin_pod_shm_audited(
    source: Option<&super::namespace_join::PodShmSource>,
    join: Option<&NamespaceJoin>,
    join_paths: Option<&super::namespace_join::JoinPaths<'_>>,
    id: &ContainerId,
    launcher: &dyn ProcessLauncher,
) -> Result<Option<super::namespace_join::PinnedPodShm>, TraitError> {
    let Some(source) = source else {
        return Ok(None);
    };
    match super::namespace_join::PinnedPodShm::pin(source, join, join_paths) {
        Ok(pinned) => Ok(Some(pinned)),
        Err(rejection) => {
            if let (Some(outcome), Some(sink)) =
                (rejection.outcome, launcher.rejection_audit_sink())
            {
                let _ = crate::audit_log::mount::deliver(outcome.audit_event(), Some(id), sink);
            }
            Err(rejection.error)
        }
    }
}

/// init user namespace 所有の pin 済み netns への参加先を固定し、素性検査の結果（受理と拒否）を launcher の拒否の記録先へ
/// 記録する（SEC-4・SEC-1・NET-1・CORE-3・#3069）。
///
/// 記録は層 `netns_join`・閉じた語彙の結果（[`NetnsJoinOutcome`](crate::audit_log::NetnsJoinOutcome)）で、パス・inode は
/// 載せない（型で持たない）。受理は素性検査の受理（fork の前）に 1 件。記録の成否で判定は覆さない。不在・I/O の失敗・
/// 非 Linux の `Unimplemented` は素性検査の結果ではないため記録しない。本番の supervisor では作業スレッドから呼ばれ、
/// 記録先は制御チャネルの監査 relay（`audit_log::control_relay` の閉じた表で運ぶ）。
fn pin_netns_join_audited(
    target: Option<&NetnsJoinTarget>,
    id: &ContainerId,
    launcher: &dyn ProcessLauncher,
) -> Result<Option<PinnedNetnsJoin>, TraitError> {
    let Some(target) = target else {
        return Ok(None);
    };
    let record = |outcome: crate::audit_log::NetnsJoinOutcome| {
        if let Some(sink) = launcher.rejection_audit_sink() {
            let _ = crate::audit_log::mount::deliver(outcome.audit_event(), Some(id), sink);
        }
    };
    match PinnedNetnsJoin::pin(target) {
        Ok((pinned, outcome)) => {
            record(outcome);
            Ok(Some(pinned))
        }
        Err(rejection) => {
            if let Some(outcome) = rejection.outcome {
                record(outcome);
            }
            Err(rejection.error)
        }
    }
}

/// rootfs を固定し、検証後の差し替えによる違反（`RootfsPinError::violation`）なら launcher の拒否の記録先
/// （[`ProcessLauncher::rejection_audit_sink`]）へ層 `mount`・パスなし・理由コードつきの 1 件を残す
/// （SEC-4・SEC-1）。
///
/// 違反を伴わない失敗（I/O エラー・bundle 自体や祖先の差し替え）は記録しない。記録の成否で拒否は覆さない
/// （bind・sysfs の拒否と同じ）。本番の supervisor では作業スレッドから呼ばれ、記録先は制御チャネルの
/// 監査 relay（閉じた表の理由として運ぶ。`audit_log::control_relay`）。非 Linux は rootfs を固定できず違反も起きない。
///
/// 固定: `/` から bundle を経て rootfs までの全要素（祖先を含む）を、直前の fd を起点に symlink
/// 非追従（`O_PATH|O_DIRECTORY|O_NOFOLLOW`）で 1 要素ずつ開いて fd で固定し、その fd を `LaunchSpec` に載せる（`exec::mount_proc`
/// と同じ `exec::open_dir_beneath` を再利用。検査から使用まで・祖先の差し替え = TOCTOU を閉じる。SEC-1。`RootfsDir`
/// 参照）。
/// 失敗: `PermissionDenied`（bundle 配下の差し替え）または `InvalidArgument`（bundle 自体や祖先に symlink がある。本番 launcher
/// の `exec::prepare_rootfs` も `/` から同条件で辿るため先に拒否する。create は受理するため「create 成功・start
/// 拒否」になる）。fd 相対の open は Linux にしか無いため、Linux 以外では固定段（予約の前）で `Unimplemented`
/// を返し起動しない（fail-closed。本番 launcher も Linux のみ。CLI-1）。
fn pin_rootfs_audited(
    bundle: &Path,
    rootfs: &Path,
    id: &ContainerId,
    launcher: &dyn ProcessLauncher,
) -> Result<RootfsDir, TraitError> {
    RootfsDir::pin(bundle, rootfs).map_err(|err| audit_rootfs_pin_error(err, id, launcher))
}

/// 固定の失敗の理由を launcher の拒否の記録先へ層 `mount` で記録し、拒否の `TraitError` を返す（SEC-4）。
/// 記録の成否で拒否は変えない。
fn audit_rootfs_pin_error(
    err: RootfsPinError,
    id: &ContainerId,
    launcher: &dyn ProcessLauncher,
) -> TraitError {
    #[cfg(target_os = "linux")]
    if let (Some(event), Some(sink)) = (
        err.violation().and_then(|r| r.launch_mount_audit_event()),
        launcher.rejection_audit_sink(),
    ) {
        let _ = crate::audit_log::mount::deliver(event, Some(id), sink);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (id, launcher);
    err.into_error()
}

/// `mounts[]` の暗黙の供給済み項目を照合して読み飛ばし、残りを bind mount の集合へ字句で変換する（ホストの実体は見ない）。
/// 拒否は launcher の監査 sink へ記録する（記録の成否で拒否は覆さない。OCI-4・SEC-4）。
fn parse_bind_mounts(
    config: &OciConfig,
    id: &ContainerId,
    launcher: &dyn ProcessLauncher,
) -> Result<BindMountSet, TraitError> {
    let accepted = check_implicit_mounts(config.mounts(), launcher.implicit_mount_supply())
        .map_err(|err| {
            if let Some(sink) = launcher.rejection_audit_sink() {
                let path = config
                    .mounts()
                    .get(err.index())
                    .map(|m| m.mount_destination().as_path());
                // 記録の成否は拒否の結果を変えない。
                let _ = crate::audit_log::record_mount_rejection(err, path, Some(id), sink);
            }
            err.to_trait_error()
        })?;
    BindMountSet::from_mounts_accepting(config.mounts(), &accepted).map_err(|err| {
        let (code, message) = (err.code(), err.message());
        if let Some(sink) = launcher.rejection_audit_sink() {
            // 記録の成否は拒否の結果を変えない。
            let _ = audit_bind_mount_error(err, config.mounts(), Some(id), sink);
        }
        TraitError::new(code, message)
    })
}

/// `mounts[]` を検証済みの bind mount 集合へ変換する（TASK-29 追補・OCI-4・CORE-5・SEC-1・SEC-4）。
///
/// 先に暗黙の供給済み項目（`/proc`・`/dev`・`/dev/pts`・`/dev/shm`）を launcher の供給
/// （[`ProcessLauncher::implicit_mount_supply`]）の許可表で照合し、一致した項目は読み飛ばす（違えば拒否）。
/// 種類・オプション・元の字句（`BindMountSet::from_mounts_accepting`）、元が rootfs・bundle と同一またはその祖先で
/// ないこと、`linux.readonlyPaths` / `maskedPaths` と宛先が重ならないことを検査する。いずれも fork の前に
/// 終わる純粋な字句検査で、実体の照合は適用の段（`exec::mount_binds`）が担う。拒否は launcher の監査 sink
/// （[`ProcessLauncher::rejection_audit_sink`]）へ記録する。記録の成否で拒否は覆さない。
///
/// 状態ルート（`StateStore::host_state_root`）は、元が同一・祖先・子孫のいずれでも拒否する（字句比較と、
/// 元を `canonicalize` した実体の比較。state.json・@revision・@audit.log の改変を防ぐ。SEC-1）。状態ルートを
/// 示せないストアでは、`mounts[]` が非空なら fail-closed で拒否する。
///
/// 検査と適用の間の差し替え（TOCTOU）に備え、検査した状態ルートの実体（`major:minor` と FS 内パス）を
/// 集合へ持たせる。適用の段（`exec::mount_binds`）が、固定した元と配下のマウントに対して毎回照合する（SEC-1）。
///
/// 暗黙の供給済み項目（A-2）を受けるのは、launcher が `ProcessLauncher::implicit_mount_supply` で供給を示す場合のみ（launch の
/// Landlock の規則生成も読み飛ばす）。許可表に無い種類（`/dev/mqueue`・`/sys/fs/cgroup`・tmpfs 等）は拒否する。
/// `ro` の bind は root が書き込み可能でも受ける（Landlock のルール生成へ検証済みの集合を渡す）。
///
/// `overlay` の固定済みの層（lower・upper・work）は状態ルートと同じく、元が同一・祖先・子孫なら拒み、実体と鎖を
/// 集合へ載せる（OCI-2・SEC-1・#5395）。層のパスは symlink を含まない固定時の値で、`canonicalize` しない。
fn validate_bind_mounts(
    config: &OciConfig,
    bundle: &Path,
    rootfs: &Path,
    state_root: Option<&Path>,
    overlay: Option<&RootfsOverlayPins>,
    id: &ContainerId,
    launcher: &dyn ProcessLauncher,
) -> Result<BindMountSet, TraitError> {
    let reject = |err: BindMountError| -> TraitError {
        let (code, message) = (err.code(), err.message());
        if let Some(sink) = launcher.rejection_audit_sink() {
            // 記録の成否は拒否の結果を変えない。
            let _ = audit_bind_mount_error(err, config.mounts(), Some(id), sink);
        }
        TraitError::new(code, message)
    };
    // 暗黙の供給済み項目（`/proc`・`/dev` 系）を bind の検証より先に許可表で照合し、受けた項目は何もせず読み飛ばす
    // （config の値で載せ直さない）。供給を示さない launcher では何も受けず拒否する。
    let set = parse_bind_mounts(config, id, launcher)?;
    if set.is_empty() {
        return Ok(set);
    }
    // 禁止するホストパスは字句正規化できたものだけを使う。できなければ fail-closed（mounts 非空のときのみ）。
    let (Some(rootfs_lex), Some(bundle_lex)) = (lexical_abs(rootfs), lexical_abs(bundle)) else {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "the bundle or rootfs path cannot be compared with bind mount sources",
        ));
    };
    set.check_against_host_paths(&[rootfs_lex.as_str(), bundle_lex.as_str()])
        .map_err(reject)?;
    let Some(state_root) = state_root else {
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "the state store root is unknown, so bind mounts cannot be checked",
        ));
    };
    // 字句比較できない・正規化できない状態ルートは fail-closed。
    let (Some(state_lex), Some(state_real)) = (
        lexical_abs(state_root),
        std::fs::canonicalize(state_root)
            .ok()
            .and_then(|p| lexical_abs(&p)),
    ) else {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "the state store root cannot be compared with bind mount sources",
        ));
    };
    // overlay の層の絶対パス（固定時の値。symlink を含まないため字句と実体の両方の照合に使う）。
    let layers = overlay.map(RootfsOverlayPins::layer_identities);
    let mut layer_paths = Vec::with_capacity(3);
    for (path, _, _) in layers.iter().flatten() {
        let Some(lex) = lexical_abs(path) else {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "the rootfs overlay layers cannot be compared with bind mount sources",
            ));
        };
        layer_paths.push(lex);
    }
    let trees = |first: &str| -> Vec<String> {
        std::iter::once(first.to_owned())
            .chain(layer_paths.iter().cloned())
            .collect()
    };
    let lex_trees = trees(&state_lex);
    set.check_against_protected_trees(&lex_trees.iter().map(String::as_str).collect::<Vec<_>>())
        .map_err(reject)?;
    // symlink 経由で状態ルート・層へ到達する元を、実体のパスで検出する（存在しない元は適用の段が拒否する）。
    let real_trees = trees(&state_real);
    let real_trees: Vec<&str> = real_trees.iter().map(String::as_str).collect();
    set.check_resolved_sources_against_protected_trees(&real_trees, |src| {
        std::fs::canonicalize(src)
            .ok()
            .and_then(|p| lexical_abs(&p))
    })
    .map_err(reject)?;
    // bind mount による別名（`canonicalize` では解決されない）を、mountinfo のファイルシステム内の実体で検出する。
    // `canonicalize` は呼び出しスレッドの mount namespace で解決するため、mountinfo も同じ namespace の
    // `/proc/thread-self/mountinfo` から読む（`/proc/self/mountinfo` はスレッドグループ代表の namespace を示す。SEC-1）。
    let mountinfo = read_mountinfo_bounded("/proc/thread-self/mountinfo").map_err(|e| match e {
        MountinfoReadError::TooLarge => TraitError::new(
            ErrorCode::FailedPrecondition,
            "mountinfo exceeds the size limit, so bind mounts cannot be checked against the state store root",
        ),
        MountinfoReadError::Unreadable => TraitError::new(
            ErrorCode::FailedPrecondition,
            "mountinfo cannot be read, so bind mounts cannot be checked against the state store root",
        ),
    })?;
    let mounts = parse_mountinfo(&mountinfo).ok_or_else(|| {
        TraitError::new(
            ErrorCode::FailedPrecondition,
            "mountinfo is malformed or too large, so bind mounts cannot be checked against the state store root",
        )
    })?;
    // 属するマウントはパスの最長一致ではなく、開いた fd の mnt_id で特定する（overmount で覆われた行に惑わされない）。
    let Some(state_id) =
        path_mount_id(&state_real).and_then(|mnt| fs_identity(&mounts, mnt, &state_real))
    else {
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "the state store root is not found in mountinfo",
        ));
    };
    // 状態ルート配下の子マウント（別名の bind mount を含む）も保護対象に加える（SEC-1・#1915）。
    let children = mounts_under(&mounts, &state_real);
    let mut roots = build_protected_roots(&state_id, &state_real, &children, &child_is_visible);
    // 状態ルートの実体（dev, ino）の鎖を fd で固定する。適用の段（restart を含む毎回）が、mountinfo の文字列に依らず
    // 元との同一・祖先・子孫を inode で照合する（SEC-1・SEC-4・#2066）。固定できなければ fail-closed（パスは載せない）。
    let Some(chain) = dir_identity_chain(&state_real) else {
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "the state store root cannot be pinned, so bind mounts cannot be checked",
        ));
    };
    if let Some(first) = roots.first_mut() {
        *first = first.clone().with_inode_chain(state_real.to_owned(), chain);
    }
    // rootfs・bundle の実体も保護する。rbind が公開する子マウントが別名で rootfs・bundle を含む場合を拒否する（SEC-1）。
    let mut contained = Vec::with_capacity(2);
    for dir in [rootfs, bundle] {
        let identity = std::fs::canonicalize(dir)
            .ok()
            .and_then(|p| lexical_abs(&p))
            .and_then(|real| path_mount_id(&real).and_then(|mnt| fs_identity(&mounts, mnt, &real)));
        let Some(identity) = identity else {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "the bundle or rootfs is not found in mountinfo",
            ));
        };
        roots.push(ProtectedFsRoot::contained(
            identity.dev.clone(),
            identity.path.clone(),
        ));
        contained.push(identity);
    }
    // 層は固定した fd の mount ID で実体を求め、固定時の鎖を付けて保護する。求められなければ fail-closed。
    let mut layer_ids = Vec::with_capacity(3);
    for ((_, chain, mnt), real) in layers.iter().flatten().zip(&layer_paths) {
        let Some(identity) = mnt.and_then(|mnt| fs_identity(&mounts, mnt, real)) else {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "the rootfs overlay layers are not found in mountinfo",
            ));
        };
        roots.push(
            ProtectedFsRoot::new(identity.dev.clone(), identity.path.clone(), false)
                .with_inode_chain(real.clone(), chain.to_vec()),
        );
        layer_ids.push(identity);
    }
    set.check_sources_with(|spec| {
        let Some(real) = std::fs::canonicalize(spec.source())
            .ok()
            .and_then(|p| lexical_abs(&p))
        else {
            // 存在しない元は適用の段が拒否する。
            return false;
        };
        // ディレクトリ・通常ファイル以外・開けない元も適用の段が拒否する（種別・権限の検査）。
        let Some(mnt) = path_mount_id(&real) else {
            return false;
        };
        // 状態ルート自身と配下の子マウントのいずれかに到達する元は拒否する（適用の段と同じ照合を fork 前に行う）。
        // 元のマウントを特定できないときは fail-closed（到達するものとして拒否）。
        source_reaches_protected(&mounts, mnt, &real, spec.recursive(), &state_id, &children)
            || layer_ids.iter().any(|layer| {
                source_reaches_protected(&mounts, mnt, &real, spec.recursive(), layer, &[])
            })
            || contained.iter().any(|target| {
                source_contains(&mounts, mnt, &real, spec.recursive(), target).unwrap_or(true)
            })
    })
    .map_err(reject)?;
    // 検査済みの実体を集合に持たせる。適用の段（restart を含む毎回）が、固定した元に対して再照合する。
    let set = set.with_protected_roots(roots);
    set.check_against_protected_paths(config.readonly_paths(), config.masked_paths())
        .map_err(reject)?;
    Ok(set)
}

/// 元が状態ルートまたは配下の子マウントのいずれかに到達するか。位置を特定できない場合は到達とみなす（fail-closed）。
fn source_reaches_protected(
    mounts: &[super::mountinfo_identity::MountRow],
    src_mnt_id: u64,
    src_real: &str,
    recursive: bool,
    state_id: &FsIdentity,
    children: &[(FsIdentity, String, u64)],
) -> bool {
    std::iter::once(state_id)
        .chain(children.iter().map(|(id, _, _)| id))
        .any(|protected| {
            source_reaches(mounts, src_mnt_id, src_real, recursive, protected).unwrap_or(true)
        })
}

/// 保護対象（状態ルートと配下の子マウント）ごとの `ProtectedFsRoot` を作る（SEC-1）。
///
/// 状態ファイルのハードリンクは、適用の段が毎回走査し直す。走査は保護対象ごとに自分のマウントの木に限り、別の FS の
/// マウントポイントへは降りない（他の FS 上のリンクのせいで無関係な FS 上のディレクトリ元を誤って拒否しない）。
/// 子マウントは自分のマウントポイントを走査根にする。同じマウントポイントに複数のマウントが重なるなど、走査で
/// 実体を確定できないもの（祖先の overmount で隠れた子を含む）は「リンクあり」に固定する（fail-closed）。
fn build_protected_roots(
    state_id: &FsIdentity,
    state_real: &str,
    children: &[(FsIdentity, String, u64)],
    is_visible: &dyn Fn(&str, u64) -> bool,
) -> Vec<ProtectedFsRoot> {
    // 見えているか（point を `/` から辿った先の mount ID が子の ID と一致するか）。祖先の overmount で隠れた子は
    // 見えていない。見えていない子の中身を point のパスで歩くと覆っている別のマウントの中身を取り違えるため、
    // 走査せず「リンクあり」に固定し、他の走査の枝刈りからも外す（走査範囲が広がる向きだけに倒す）。
    let visible: Vec<bool> = children
        .iter()
        .map(|(_, point, id)| is_visible(point, *id))
        .collect();
    let prune_for = |dev: &str, scan_root: &str| -> Vec<String> {
        children
            .iter()
            .zip(&visible)
            .filter(|((id, point, _), vis)| {
                **vis
                    && id.dev != dev
                    && point != scan_root
                    && Path::new(point).starts_with(Path::new(scan_root))
            })
            .map(|((_, point, _), _)| point.clone())
            .collect()
    };
    let mut roots = vec![
        ProtectedFsRoot::new(state_id.dev.clone(), state_id.path.clone(), true)
            .with_scan_root(state_real.to_owned(), prune_for(&state_id.dev, state_real)),
    ];
    for ((id, point, _), vis) in children.iter().zip(&visible) {
        let shared = children.iter().filter(|(_, p, _)| p == point).count() > 1;
        let root = ProtectedFsRoot::new(id.dev.clone(), id.path.clone(), true);
        roots.push(if shared || !vis {
            root
        } else {
            root.with_scan_root(point.clone(), prune_for(&id.dev, point))
        });
    }
    roots
}

/// 状態ルート配下の子マウントが、いま見えている（point を `/` から辿った先の mount ID が一致する）か（#2823・SEC-1・CORE-2）。
///
/// 辿れない（symlink・ディレクトリでない・深すぎる）ときも見えていないものとして扱い、呼び出し側が fail-closed にする。
/// start と同じ mount namespace・同じスレッドで呼ぶこと（mount ID は namespace ごとに振られる）。
#[cfg(target_os = "linux")]
fn child_is_visible(point: &str, id: u64) -> bool {
    super::mountinfo_identity::dir_identity_chain_with_mnt_id(point).is_some_and(|(_, m)| m == id)
}

/// Linux 以外では fd の mount ID を取れないため、見えていないものとして扱う（bind mount は Linux 限定。fail-closed）。
#[cfg(not(target_os = "linux"))]
fn child_is_visible(_point: &str, _id: u64) -> bool {
    false
}

/// 絶対パスを `Component::Normal` だけの `/a/b` 形式へ字句正規化する（`.` は落とす）。
/// 相対・`..` を含む・UTF-8 でない場合は `None`。
fn lexical_abs(path: &Path) -> Option<String> {
    use std::path::Component;
    let mut out = String::new();
    let mut absolute = false;
    for c in path.components() {
        match c {
            Component::RootDir => absolute = true,
            Component::CurDir => {}
            Component::Normal(n) => {
                out.push('/');
                out.push_str(n.to_str()?);
            }
            _ => return None,
        }
    }
    (absolute && !out.is_empty()).then_some(out)
}

/// 端末つき起動で init の slave を bind する先（正規化済みの絶対パス。#4071）。
const CONSOLE_DESTINATION: &str = "/dev/console";

/// 保護パス（`linux.readonlyPaths` / `maskedPaths`）が暗黙の `/dev` 系マウントと同じか祖先を指す config を、
/// fork・予約より前に `InvalidArgument` で拒否する（SEC-2・CORE-5・OCI-4・TASK-29 追補）。
///
/// 同じパスか祖先を指すと、覆い・読み取り専用化で最上位のマウントが入れ替わるか覆いの下に隠れ、暗黙のマウントが
/// 期待する fs 種別・識別子が崩れる。本番 launcher では Landlock 段の照合が fork 後に
/// `FailedPrecondition` で止めるが、拒否が遅く理由が分かりにくいうえ、exec の再適用（SUP-6）は照合しない。
/// ここで入口に前倒しして閉じる。子孫（`/dev/null` 等）は最上位のマウントを変えないため受ける。
/// 比較は要素単位で、字面だけが似たパス（`/devices`）は祖先ではない。`mounts[]` との衝突
/// （`ImplicitMountConflict`）と揃えて監査には記録しない（config の誤りであり実行時の脱出の試行ではない）。
/// 暗黙マウントの集合は `ImplicitDevMount::ALL`（start は IPC namespace 必須で `/dev/shm` を常に載せる）。
fn reject_protected_paths_over_implicit_dev(config: &OciConfig) -> Result<(), TraitError> {
    let groups = [
        ("linux.readonlyPaths", config.readonly_paths()),
        ("linux.maskedPaths", config.masked_paths()),
    ];
    // 端末つき起動(`process.terminal: true`)は init の slave を `/dev/console` へ bind する(#4071)。`maskedPaths`・
    // `readonlyPaths` は pivot 前に走り、対象が無ければ飛ばすため、`/dev/console` を指定しても保護が効かないまま
    // console が作られる。要求より弱い状態を装わないよう、terminal のときだけ同じパスを拒否する。
    let terminal = config.process().is_some_and(|p| p.terminal());
    for (field, paths) in groups {
        for (index, path) in paths.iter().enumerate() {
            if terminal && path.as_str() == CONSOLE_DESTINATION {
                return Err(TraitError::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "{field}[{index}] targets /dev/console, which the runtime provides when process.terminal is true"
                    ),
                ));
            }
            let overlaps = crate::dev_mounts::ImplicitDevMount::ALL
                .iter()
                .any(|m| is_same_or_ancestor(path.as_str(), m.destination()));
            if overlaps {
                return Err(TraitError::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "{field}[{index}] targets a mount point the runtime provides implicitly (/dev, /dev/pts or /dev/shm)"
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// 正規化済みの絶対パス `candidate` が `target` と同じか、その祖先かを要素単位で判定する。
fn is_same_or_ancestor(candidate: &str, target: &str) -> bool {
    if candidate == "/" || candidate == target {
        return true;
    }
    target
        .strip_prefix(candidate)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// config の `linux.uidMappings` / `gidMappings` が非空なら `InvalidArgument` で拒否する（空配列は受ける）。
///
/// `start` の fork・予約より前に呼ばれる。ID 写像は launcher が権限モデルから導く（`RootlessSingleId` は
/// 呼び出し側の euid / egid の単一写像、`RootlessSubordinateIds` は `/etc/subuid`・`/etc/subgid` の範囲写像）ため、
/// config 指定を受けると SEC-5（コンテナ内 root をホストの非特権 UID へ写す）の契約を迂回しうる。
/// 拒否は決定済み（SEC-5・CORE-6・TASK-40・MS-2。`docs/design/config-id-mappings.md`）。
/// config の誤りであり脱出の試行ではないため監査には記録しない。
fn reject_config_id_mappings(config: &OciConfig) -> Result<(), TraitError> {
    if !config.uid_mappings().is_empty() || !config.gid_mappings().is_empty() {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "linux.uidMappings / linux.gidMappings are not accepted: ID mappings are derived from the runtime privilege model (SEC-5)",
        ));
    }
    Ok(())
}

/// start 経路が適用できない `linux` の指定を `Unimplemented` で拒否する（SEC-1・SEC-5・CORE-5・REPAIR-3）。
///
/// 黙って無視せず、指定より強い権限・弱い分離での起動を防ぐ。
/// 後続タスクが適用を実装した時点で該当検査を外す。
/// - `linux.namespaces[].path`: `NamespaceJoin::paths_of` が形を検査する。`user` と `ipc` を組で指す形だけを受け（pod の join。
///   `NamespaceJoin` が fork の前に fd へ固定して所有者・種別・親子を検証し、受理と拒否を監査に残す）、`network`・
///   `pid`・`uts` の path は組に足す形だけ受ける。他の種別の path・片方だけの path・network 等の単独の path
///   は未実装（CRI-2・CORE-3・NET-3）
/// - `cgroup`・`time` namespace: exec の対応は PID/Mount/UTS/IPC/User のみ。指定が無ければ OCI の規定どおりランタイムの namespace
///   を引き継ぐ（cgroup の分離・制限は TASK-32・CORE-3 の範囲）
/// - `network`: 起動オプションの network モードとの突き合わせ（`network_mode.rs` の D7 の表。NET-6・SEC-1）で決める。既定の
///   `FromConfig` で指定が無ければホストの network namespace を共有する NET-6 の host モード（ネットワーク分離は
///   `NetworkPlugin`〔NET 系〕の担当）で、エントリありは `Unimplemented`（pod の user・ipc の path の組に足した network の path
///   は `PodJoined`）。`Host` / `Loopback` / `Attachable` との突き合わせは予約・fork の前に行う。`Attachable` は `Loopback`
///   と同じ行で、exec 直前の同期点が netns と user namespace を呼び出し側へ渡す点だけが違う（NET-9）
fn reject_unsupported_linux(config: &OciConfig) -> Result<(), TraitError> {
    // `root.readonly=true` は受ける: launcher が pivot 直後に rootfs の mount top へ `MOUNT_ATTR_RDONLY` を足し、
    // Landlock の規則（`root_rights`）も同じ config から決まる（CORE-5・SEC-1・SUP-12・#2767）。
    reject_config_id_mappings(config)?;
    // path は user と ipc の組だけを受ける（pod の join。形の検査だけここで行い、開いて固定するのは rootfs の
    // 固定の段。他の種別の path・片方だけの path は `Unimplemented`。#2674）。
    NamespaceJoin::paths_of(config)?;
    for ns in config.namespaces() {
        // network の扱いは起動オプションとの突き合わせ(`reconcile_network`)が先に決めて拒否済み(NET-6・#3058)。
        if matches!(ns.kind(), NamespaceKind::Cgroup | NamespaceKind::Time) {
            return Err(unsupported("network / cgroup / time namespace"));
        }
    }
    Ok(())
}

/// `net.*` の sysctl は network namespace が無いとホストの値を書き換えるため拒否する（CRI-2・CORE-3・SEC-1）。
///
/// 実効の network が `HostShared`（ホストの netns を共有）なら `net.*` を拒否する。`NewLoopback`（新しい netns。
/// 実体は launcher が作る）なら通す。`FromConfig` で network エントリがある構成は `reconcile_network` が先に `Unimplemented`
/// で拒否し、pod の netns へ join する構成（`PodJoined`）は pod の netns に書く（通す）。
/// 起動オプションの network モードとの突き合わせは NET-6。
/// IPC 系は IPC namespace の必須検査（本関数の呼び出し側）と、launcher の実効の名前空間との照合
/// （`--ipc=host` との組み合わせの拒否）が担う。
fn reject_net_sysctls_without_network_namespace(
    config: &OciConfig,
    network: EffectiveNetwork,
) -> Result<(), TraitError> {
    if config.sysctls().has_namespace(SysctlNamespace::Net)
        && network == EffectiveNetwork::HostShared
    {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "linux.sysctl net.* requires a network namespace",
        ));
    }
    // init 所有の pin 済み netns(`PinnedJoined`)は plugin が管理するもので、コンテナの設定から変えさせない
    // (子の user namespace からは書けない見込みでもあり、fail-closed。NET-1・SEC-1・#3069)。
    if config.sysctls().has_namespace(SysctlNamespace::Net)
        && network == EffectiveNetwork::PinnedJoined
    {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "linux.sysctl net.* cannot be applied to a pinned network namespace",
        ));
    }
    Ok(())
}

/// `exec::ENTRYPOINT_MAX_ARGS`（`exec` は Linux 限定のため複製。Linux ではテストで一致を確認する）。
const ARGS_MAX: usize = 4096;
/// `exec::ENTRYPOINT_MAX_ENV`。
const ENV_MAX: usize = 4096;
/// `exec::ENTRYPOINT_MAX_STRING_BYTES`（NUL を含む 1 要素の上限）。
const STRING_MAX_BYTES: usize = 131_072;
/// `exec::ENTRYPOINT_MAX_TOTAL_BYTES`（path・argv・env の NUL 込み合計。path は `args[0]`）。
const TOTAL_MAX_BYTES: usize = 1 << 20;

/// `exec::Entrypoint::new` 相当の上限・形式検証を `LaunchSpec` 構築前に行う（DoS 防止・REPAIR-2）。
///
/// 上限の検証は要素を走査する前の件数で先に行い、以後は加算のみで確保しない。
///
/// 上限は `exec::Entrypoint::new` と同じ（件数 4096・1 要素 131072 バイト・合計 1 MiB。NUL 禁止・env は `KEY=VALUE`）で、
/// 違反は `InvalidArgument`。`exec` は Linux 限定のため、値は本ファイルに複製し Linux では一致をテストで固定する。
fn validate_entrypoint_limits(args: &[String], env: &[String]) -> Result<(), TraitError> {
    let invalid = |msg: &'static str| TraitError::new(ErrorCode::InvalidArgument, msg);
    if args.is_empty() || args.len() > ARGS_MAX || env.len() > ENV_MAX {
        return Err(invalid(
            "process.args / process.env exceed the count limits",
        ));
    }
    // path（args[0]）は argv とは別に数えられるため、合計に 2 回加算される。
    let mut total = args.first().map_or(0, |a| a.len().saturating_add(1));
    for item in args.iter().chain(env.iter()) {
        let size = item.len().saturating_add(1);
        if size > STRING_MAX_BYTES {
            return Err(invalid("a process.args / process.env element is too large"));
        }
        if item.contains('\0') {
            return Err(invalid("process.args / process.env must not contain NUL"));
        }
        total = total.saturating_add(size);
        if total > TOTAL_MAX_BYTES {
            return Err(invalid(
                "process.args / process.env exceed the total size limit",
            ));
        }
    }
    for entry in env {
        if !matches!(entry.find('='), Some(i) if i > 0) {
            return Err(invalid("each process.env element must be KEY=VALUE"));
        }
    }
    Ok(())
}

/// 静的なフィールド名だけを含む `Unimplemented` を作る（config の値は含めない）。
fn unsupported(field: &'static str) -> TraitError {
    TraitError::new(
        ErrorCode::Unimplemented,
        format!("start does not support yet: {field}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oci_runtime::{LaunchedProcess, ProcessExit, create};
    use crate::traits::{
        ContainerId, CreateRequest, CreateStateRequest, DeleteStateRequest, DeleteStateResponse,
        ListStateRequest, StateList, StateRevision,
    };
    use serde_json::{Value, json};
    use std::collections::HashMap;
    use std::num::NonZeroU32;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// テスト専用のインメモリ `StateStore`。`update` は revision を照合し、失敗注入もできる。
    struct MemStateStore {
        records: Mutex<HashMap<ContainerId, StateRecord>>,
        /// `update` の n 回目（0 始まり）の呼び出しだけ失敗させる。
        fail_update_at: Option<usize>,
        update_calls: AtomicUsize,
        /// `host_state_root` が返す場所（テストでは実在する一時ディレクトリ）。
        state_root: PathBuf,
        /// 設定すると最初の `get` だけがこの（古い）レコードを返す（ロック取得前の読み取りとの競合の模擬）。
        stale_first_get: Mutex<Option<StateRecord>>,
    }

    impl MemStateStore {
        fn new(fail_update_at: Option<usize>) -> Self {
            Self {
                records: Mutex::new(HashMap::new()),
                fail_update_at,
                update_calls: AtomicUsize::new(0),
                state_root: std::env::temp_dir(),
                stale_first_get: Mutex::new(None),
            }
        }
    }

    impl StateStore for MemStateStore {
        /// bind mount の検証を通すため、実在し bundle の元になり得ない場所を状態ルートとして示す。
        fn host_state_root(&self) -> Option<&Path> {
            Some(self.state_root.as_path())
        }

        fn create(&self, req: &CreateStateRequest) -> Result<StateRecord, TraitError> {
            let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
            if records.contains_key(req.id()) {
                return Err(TraitError::new(ErrorCode::AlreadyExists, "exists"));
            }
            let record = StateRecord::new(
                req.status().clone(),
                req.bundle().to_path_buf(),
                StateRevision::from_raw(1),
            )?;
            records.insert(req.id().clone(), record.clone());
            Ok(record)
        }

        fn update(&self, req: &UpdateStateRequest) -> Result<StateRecord, TraitError> {
            let n = self.update_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_update_at == Some(n) {
                return Err(TraitError::new(ErrorCode::FailedPrecondition, "conflict"));
            }
            let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
            let cur = records
                .get(req.status().id())
                .ok_or_else(|| TraitError::new(ErrorCode::NotFound, "not found"))?;
            if cur.revision() != req.expected_revision() {
                return Err(TraitError::new(ErrorCode::FailedPrecondition, "stale"));
            }
            let mut next = StateRecord::new(
                req.status().clone(),
                cur.bundle().to_path_buf(),
                cur.revision().next()?,
            )?;
            // 契約 12: Replace は置き換え、Clear は消し、Inherit は既存の値を引き継ぐ。
            if let Some(l) = req.launch_isolation_update().apply(cur.launch_isolation()) {
                next = next.with_launch_isolation(l.clone());
            }
            if let Some(r) = req.rlimits().or(cur.rlimits()) {
                next = next.with_rlimits(r.clone());
            }
            records.insert(req.status().id().clone(), next.clone());
            Ok(next)
        }

        fn get(&self, req: &GetStateRequest) -> Result<StateRecord, TraitError> {
            if let Some(stale) = self
                .stale_first_get
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                return Ok(stale);
            }
            let records = self.records.lock().unwrap_or_else(|e| e.into_inner());
            records
                .get(req.id())
                .cloned()
                .ok_or_else(|| TraitError::new(ErrorCode::NotFound, "not found"))
        }

        fn list(&self, _req: &ListStateRequest) -> Result<StateList, TraitError> {
            Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
        }

        fn delete(&self, _req: &DeleteStateRequest) -> Result<DeleteStateResponse, TraitError> {
            Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
        }
    }

    /// 開くまで呼び出しを塞ぐ門（上限を守らず戻らない実装の模擬）。
    struct Gate {
        open: Mutex<bool>,
        cvar: std::sync::Condvar,
    }

    impl Gate {
        fn new(open: bool) -> Arc<Self> {
            Arc::new(Self {
                open: Mutex::new(open),
                cvar: std::sync::Condvar::new(),
            })
        }

        #[cfg(target_os = "linux")]
        fn set_open(&self, open: bool) {
            *self.open.lock().unwrap_or_else(|e| e.into_inner()) = open;
            self.cvar.notify_all();
        }

        /// 門が開くまで待つ（テストが固まらないよう最大 30 秒で諦める）。
        fn pass(&self) {
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
            while !*open {
                let now = Instant::now();
                if now >= deadline {
                    return;
                }
                open = self
                    .cvar
                    .wait_timeout(open, deadline - now)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
        }
    }

    /// 受け取った `LaunchSpec`・上限を記録し、固定 pid を返す launcher。
    ///
    /// `gate` が閉じている間は launch・confirm_no_process が、`term_gate` が閉じている間は起動した
    /// プロセスの terminate が戻らない。
    struct RecordingLauncher {
        specs: Mutex<Vec<LaunchSpec>>,
        /// launch・confirm_no_process に渡された上限（呼び出し順）。
        timeouts: Mutex<Vec<Duration>>,
        terminated: Arc<AtomicUsize>,
        fail: bool,
        fail_terminate: AtomicBool,
        /// `confirm_no_process` が生存プロセス無しを確認できるか。
        confirms_no_process: AtomicBool,
        gate: Arc<Gate>,
        term_gate: Arc<Gate>,
        /// 起動した模擬プロセスの pid（未回収レジストリは並行テストで共有されるため、テストごとに変える）。
        pid: std::sync::atomic::AtomicU32,
        /// `launch_mode` が `SelfBounded` を返すか（#1816）。
        self_bounded: AtomicBool,
        /// launch を呼んだスレッドの ID（呼び出し順）。
        launch_threads: Mutex<Vec<std::thread::ThreadId>>,
        /// 失敗した launch が子を残し得ると答えるか（`last_launch_may_have_left_process`。CORE-2）。
        may_leave: AtomicBool,
        /// `rejection_audit_sink` が返す sink（未設定なら `None`。#1915）。
        audit: std::sync::OnceLock<Arc<crate::audit_log::mount::tests::VecSink>>,
        /// launch が返すハンドルに持たせる分離の記録(未設定なら記録なし。#2007)。
        isolation: Mutex<Option<crate::launch_isolation::LaunchIsolationRecord>>,
        /// launch が返すハンドルに持たせる rlimit 集合(未設定なら記録なし。#2713)。
        rlimits: Mutex<Option<crate::rlimits::Rlimits>>,
        /// `confirm_no_process_recorded` に渡された配置（呼び出し順。#2011）。
        recorded: Mutex<Vec<Option<crate::traits::CgroupPlacement>>>,
        /// `network_mode` が返すモード(既定 `FromConfig`。NET-6・#3058)。
        network_mode: Mutex<super::super::network_mode::LaunchNetworkMode>,
        /// `supports_terminal` が返す値(既定は偽。CRI-6・#4070)。
        terminal_support: AtomicBool,
        /// `netns_join_target` が返す参加先(未設定なら `None`。NET-1・#3069)。
        netns_target: std::sync::OnceLock<super::super::NetnsJoinTarget>,
        /// `pod_shm_source` が返す指定(未設定なら `None`。#4823)。
        pod_shm: std::sync::OnceLock<super::super::PodShmSource>,
        /// `pid_target` が返す参加先(未設定なら `None`。#4819)。
        pid_target: std::sync::OnceLock<super::super::PinnedPidTarget>,
        /// `implicit_mount_supply` が返す供給(未設定なら `None`。#4717)。
        implicit: std::sync::OnceLock<super::super::ImplicitSupply>,
        /// `cdi_mounts` が返す CDI の mounts(未設定なら空。GPU-2)。
        cdi_mounts: std::sync::OnceLock<Vec<super::super::OciMount>>,
    }

    impl RecordingLauncher {
        fn new(fail: bool) -> Arc<Self> {
            Arc::new(Self {
                specs: Mutex::new(Vec::new()),
                timeouts: Mutex::new(Vec::new()),
                terminated: Arc::new(AtomicUsize::new(0)),
                fail,
                fail_terminate: AtomicBool::new(false),
                confirms_no_process: AtomicBool::new(false),
                gate: Gate::new(true),
                term_gate: Gate::new(true),
                pid: std::sync::atomic::AtomicU32::new(4242),
                self_bounded: AtomicBool::new(false),
                launch_threads: Mutex::new(Vec::new()),
                may_leave: AtomicBool::new(false),
                audit: std::sync::OnceLock::new(),
                isolation: Mutex::new(None),
                rlimits: Mutex::new(None),
                recorded: Mutex::new(Vec::new()),
                network_mode: Mutex::new(super::super::network_mode::LaunchNetworkMode::FromConfig),
                terminal_support: AtomicBool::new(false),
                netns_target: std::sync::OnceLock::new(),
                pod_shm: std::sync::OnceLock::new(),
                pid_target: std::sync::OnceLock::new(),
                implicit: std::sync::OnceLock::new(),
                cdi_mounts: std::sync::OnceLock::new(),
            })
        }

        fn set_network_mode(&self, mode: super::super::network_mode::LaunchNetworkMode) {
            *self.network_mode.lock().unwrap_or_else(|e| e.into_inner()) = mode;
        }

        /// 次の launch が返すハンドルに持たせる分離の記録を設定する。
        #[cfg(target_os = "linux")]
        fn set_isolation(&self, record: crate::launch_isolation::LaunchIsolationRecord) {
            *self.isolation.lock().unwrap_or_else(|e| e.into_inner()) = Some(record);
        }

        #[cfg(target_os = "linux")]
        fn received_timeouts(&self) -> Vec<Duration> {
            self.timeouts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        }

        fn calls(&self) -> usize {
            self.specs.lock().unwrap_or_else(|e| e.into_inner()).len()
        }

        fn terminations(&self) -> usize {
            self.terminated.load(Ordering::SeqCst)
        }
    }

    /// 起動済みプロセスの模擬（terminate の回数を数え、`gate` が開くまで terminate が戻らない）。
    struct FakeProcess(
        Arc<AtomicUsize>,
        bool,
        Arc<Gate>,
        NonZeroU32,
        Option<crate::launch_isolation::LaunchIsolationRecord>,
        Option<crate::rlimits::Rlimits>,
    );

    impl LaunchedProcess for FakeProcess {
        fn pid(&self) -> NonZeroU32 {
            self.3
        }

        fn launch_isolation(&self) -> Option<&crate::launch_isolation::LaunchIsolationRecord> {
            self.4.as_ref()
        }

        fn launch_rlimits(&self) -> Option<&crate::rlimits::Rlimits> {
            self.5.as_ref()
        }

        /// 模擬プロセスは terminate されるまで終了しない（terminate 後は SIGKILL 相当で終了済み）。
        fn wait(&self, _timeout: Duration) -> Result<Option<ProcessExit>, TraitError> {
            if self.0.load(Ordering::SeqCst) > 0 {
                Ok(Some(ProcessExit::Signaled(9)))
            } else {
                Ok(None)
            }
        }

        fn terminate(&self, _timeout: Duration) -> Result<(), TraitError> {
            self.2.pass();
            self.0.fetch_add(1, Ordering::SeqCst);
            if self.1 {
                return Err(TraitError::new(ErrorCode::Timeout, "terminate timed out"));
            }
            Ok(())
        }
    }

    impl ProcessLauncher for RecordingLauncher {
        fn supports_terminal(&self) -> bool {
            self.terminal_support.load(Ordering::SeqCst)
        }

        fn network_mode(&self) -> super::super::network_mode::LaunchNetworkMode {
            *self.network_mode.lock().unwrap_or_else(|e| e.into_inner())
        }

        fn netns_join_target(&self) -> Option<&super::super::NetnsJoinTarget> {
            self.netns_target.get()
        }

        fn pod_shm_source(&self) -> Option<&super::super::PodShmSource> {
            self.pod_shm.get()
        }

        fn pid_target(&self) -> Option<&super::super::PinnedPidTarget> {
            self.pid_target.get()
        }

        fn implicit_mount_supply(&self) -> Option<super::super::ImplicitSupply> {
            self.implicit.get().copied()
        }

        fn cdi_mounts(&self) -> &[super::super::OciMount] {
            self.cdi_mounts.get().map_or(&[], Vec::as_slice)
        }

        fn rejection_audit_sink(&self) -> Option<&dyn crate::audit_log::AuditSink> {
            self.audit
                .get()
                .map(|s| s.as_ref() as &dyn crate::audit_log::AuditSink)
        }

        fn launch_mode(&self) -> LaunchMode {
            if self.self_bounded.load(Ordering::SeqCst) {
                LaunchMode::SelfBounded
            } else {
                LaunchMode::CallerBounded
            }
        }

        fn last_launch_may_have_left_process(&self) -> bool {
            self.may_leave.load(Ordering::SeqCst)
        }

        fn confirm_no_process_recorded(
            &self,
            id: &ContainerId,
            recorded: Option<&crate::traits::CgroupPlacement>,
            timeout: Duration,
        ) -> Result<(), TraitError> {
            self.recorded
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(recorded.cloned());
            self.confirm_no_process(id, timeout)
        }

        fn confirm_no_process(
            &self,
            _id: &ContainerId,
            timeout: Duration,
        ) -> Result<(), TraitError> {
            self.timeouts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(timeout);
            self.gate.pass();
            if self.confirms_no_process.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(TraitError::new(ErrorCode::Unimplemented, "cannot confirm"))
            }
        }

        fn launch(
            &self,
            spec: &LaunchSpec,
            timeout: Duration,
        ) -> Result<Box<dyn LaunchedProcess>, TraitError> {
            self.launch_threads
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(std::thread::current().id());
            self.specs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(spec.clone());
            self.timeouts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(timeout);
            self.gate.pass();
            if self.fail {
                return Err(TraitError::new(ErrorCode::Internal, "launch failed"));
            }
            Ok(Box::new(FakeProcess(
                self.terminated.clone(),
                self.fail_terminate.load(Ordering::SeqCst),
                self.term_gate.clone(),
                NonZeroU32::new(self.pid.load(Ordering::SeqCst)).expect("nonzero"),
                self.isolation
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
                self.rlimits
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
            )))
        }
    }

    /// `Arc<RecordingLauncher>` を start が受ける `Arc<dyn ProcessLauncher>` にする。
    fn dynl(l: &Arc<RecordingLauncher>) -> Arc<dyn ProcessLauncher> {
        l.clone()
    }

    /// 既定の上限で start し、更新後の状態を返す（模擬プロセスのハンドルは回収不要のため捨てる）。
    fn run(
        store: &MemStateStore,
        launcher: &Arc<RecordingLauncher>,
        id: &str,
    ) -> Result<StateRecord, OciRuntimeError> {
        start(
            store,
            &OpRecorder::new(),
            &dynl(launcher),
            &sid(id),
            &StartTimeouts::default(),
        )
        .map(|started| started.into_parts().0)
    }

    /// 既定の上限で中断回復する。
    fn recover(
        store: &MemStateStore,
        launcher: &Arc<RecordingLauncher>,
        id: &ContainerId,
    ) -> Result<StateRecord, TraitError> {
        recover_interrupted_start(store, &dynl(launcher), id, &StartTimeouts::default())
    }

    /// `cond` が真になるまで最大 `limit` ポーリングする（固定 sleep に頼らない）。
    #[cfg(target_os = "linux")]
    fn eventually(limit: Duration, cond: impl Fn() -> bool) -> bool {
        let deadline = Instant::now() + limit;
        while Instant::now() < deadline {
            if cond() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        cond()
    }

    /// 起動待ち 200ms・終了待ち 1s・確認待ち 200ms の短い上限（REPAIR-5 のテスト用）。
    #[cfg(target_os = "linux")]
    fn short_timeouts() -> StartTimeouts {
        StartTimeouts::new(
            Duration::from_millis(200),
            Duration::from_secs(1),
            Duration::from_millis(200),
        )
        .expect("timeouts")
    }

    /// テストごとに一意な bundle ディレクトリ（`ScratchDir` の子。終了時に親ごと削除される）。
    ///
    /// bundle は親の子にする。親は Linux で共有 flock を持つため、`BundleLock` の排他 flock を親に取ると失敗する
    /// （REPAIR-12）。
    struct Bundle {
        dir: PathBuf,
        _scratch: crate::scratch_root::ScratchDir,
    }

    impl Bundle {
        fn new(name: &str) -> Self {
            let (scratch, dir) =
                crate::test_support::scratch_child(&format!("fandhe-oci-start-{name}"), "bundle");
            Self {
                dir,
                _scratch: scratch,
            }
        }

        fn write_config(&self, v: &Value) {
            std::fs::write(
                self.dir.join("config.json"),
                serde_json::to_vec(v).expect("serialize"),
            )
            .expect("write config");
        }

        fn create_req(&self, id: &str) -> CreateRequest {
            CreateRequest::new(ContainerId::new(id).expect("id"), self.dir.clone())
                .expect("absolute bundle")
        }
    }

    fn valid_config() -> Value {
        json!({
            "ociVersion": "1.2.0",
            "root": {"path": "rootfs"},
            "hostname": "box",
            "process": {
                "user": {"uid": 0, "gid": 0},
                "args": ["/bin/echo", "hello"],
                "env": ["PATH=/bin", "K=V"],
                "cwd": "/"
            },
            "linux": {"namespaces": [
                {"type": "pid"}, {"type": "mount"}, {"type": "user"}, {"type": "uts"},
                {"type": "ipc"}
            ]}
        })
    }

    /// overlay の記録を `name` のコンテナへ足す（lower は与えたパス、upper・work は bundle 直下）。
    #[cfg(target_os = "linux")]
    fn with_overlay(store: &MemStateStore, name: &str, lower: &Path) -> ContainerId {
        let id = ContainerId::new(name).expect("id");
        let mut records = store.records.lock().unwrap_or_else(|e| e.into_inner());
        let cur = records.get(&id).expect("created").clone();
        let ov = crate::traits::RootfsOverlayRecord::new(
            lower.to_path_buf(),
            PathBuf::from("ov/upper"),
            PathBuf::from("ov/work"),
        )
        .expect("overlay");
        records.insert(id.clone(), cur.with_rootfs_overlay(ov));
        id
    }

    /// overlay つきで start し、エラーと監査の理由（層 `mount`・path なし）を返す。予約・launch に進まず Created のまま残ることも確かめる。
    #[cfg(target_os = "linux")]
    fn start_overlay_rejected(
        name: &str,
        prepare: fn(&Path) -> PathBuf,
        with_bind: bool,
    ) -> (ErrorCode, String, Vec<String>) {
        let (b, mut store) = created(name);
        let parent = b.dir.parent().expect("parent");
        std::fs::create_dir_all(parent.join("lower")).expect("lower");
        // 既定の状態ルート（`temp_dir()`）は scratch の祖先で、元が状態ルートの検査で拒まれるため兄弟へ替える。
        store.state_root = parent.join("state");
        std::fs::create_dir_all(&store.state_root).expect("state");
        if with_bind {
            let src = parent.join(format!("{name}-src"));
            std::fs::create_dir_all(&src).expect("src");
            let mut cfg = valid_config();
            cfg["mounts"] = json!([{"destination": "/mnt", "type": "bind", "source": src, "options": ["bind"]}]);
            b.write_config(&cfg);
        }
        let id = with_overlay(&store, name, &prepare(&b.dir));
        let launcher = RecordingLauncher::new(false);
        let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(false));
        assert!(launcher.audit.set(Arc::clone(&sink)).is_ok());
        let err = run(&store, &launcher, name).expect_err(name);
        let recs = sink.snapshot();
        assert!(
            recs.iter()
                .all(|r| r.container_id().map(|c| c.as_str()) == Some(name)),
            "{name}"
        );
        let reasons = recs
            .iter()
            .map(|r| match r.event() {
                crate::audit_log::AuditEvent::Mount {
                    path: None,
                    reason: Some(r),
                } => r.as_str().to_owned(),
                other => panic!("unexpected event: {other:?}"),
            })
            .collect();
        assert_eq!(launcher.calls(), 0, "{name}");
        let got = store.get(&GetStateRequest::new(id)).expect("stored");
        assert_eq!(got.status().state(), ContainerState::Created, "{name}");
        (err.code(), err.message().to_owned(), reasons)
    }

    /// 正しい配置（lower は bundle の兄弟、upper・work は bundle の中）を作り、lower を返す。
    #[cfg(target_os = "linux")]
    fn good_layers(b: &Path) -> PathBuf {
        std::fs::create_dir_all(b.join("ov/upper")).expect("upper");
        std::fs::create_dir_all(b.join("ov/work")).expect("work");
        b.parent().expect("parent").join("lower")
    }

    /// OCI-2(#5395): 層の固定に通った overlay は、固定した 3 層を launch の仕様へ載せて起動する（監査なし）。
    #[cfg(target_os = "linux")]
    #[test]
    fn oci2_5395_start_launches_with_pinned_rootfs_overlay() {
        let name = "ov-start";
        let (b, store) = created(name);
        std::fs::create_dir_all(b.dir.parent().expect("parent").join("lower")).expect("lower");
        let lower = good_layers(&b.dir);
        with_overlay(&store, name, &lower);
        let launcher = RecordingLauncher::new(false);
        let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(false));
        assert!(launcher.audit.set(Arc::clone(&sink)).is_ok());
        let rec = run(&store, &launcher, name).expect("start");
        assert_eq!(rec.status().state(), ContainerState::Running);
        assert!(sink.snapshot().is_empty());
        let specs = launcher.specs.lock().expect("lock");
        let [spec] = specs.as_slice() else {
            panic!("launch calls: {}", specs.len());
        };
        let pins = spec.rootfs_overlay().expect("overlay pins");
        assert_eq!(
            pins.paths(),
            [
                lower.as_path(),
                &b.dir.join("ov/upper"),
                &b.dir.join("ov/work")
            ]
        );
    }

    /// OCI-2・SEC-1(#5395): overlay と bind mount の併用は、固定した 3 層と bind の集合を同じ launch の仕様へ載せて
    /// 起動する（監査なし）。層が保護ルートに載ることは `..._validate_bind_mounts_carries_overlay_layers` が見る。
    #[cfg(target_os = "linux")]
    #[test]
    fn oci2_sec1_5395_start_launches_rootfs_overlay_with_bind_mounts() {
        let name = "ov-start-bind";
        let (b, mut store) = created(name);
        let parent = b.dir.parent().expect("parent");
        std::fs::create_dir_all(parent.join("lower")).expect("lower");
        store.state_root = parent.join("state");
        std::fs::create_dir_all(&store.state_root).expect("state");
        let src = parent.join(format!("{name}-src"));
        std::fs::create_dir_all(&src).expect("src");
        let mut cfg = valid_config();
        cfg["mounts"] =
            json!([{"destination": "/mnt", "type": "bind", "source": src, "options": ["bind"]}]);
        b.write_config(&cfg);
        let lower = good_layers(&b.dir);
        with_overlay(&store, name, &lower);
        let launcher = RecordingLauncher::new(false);
        let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(false));
        assert!(launcher.audit.set(Arc::clone(&sink)).is_ok());
        let rec = run(&store, &launcher, name).expect("start");
        assert_eq!(rec.status().state(), ContainerState::Running);
        assert!(sink.snapshot().is_empty());
        let specs = launcher.specs.lock().expect("lock");
        let [spec] = specs.as_slice() else {
            panic!("launch calls: {}", specs.len());
        };
        assert!(spec.rootfs_overlay().is_some());
        assert_eq!(
            spec.bind_mounts()
                .mounts()
                .iter()
                .map(|m| (m.destination().as_str(), m.source_path()))
                .collect::<Vec<_>>(),
            [("/mnt", src.as_path())]
        );
    }

    /// OCI-2・SEC-1(#5395): 固定した 3 層は、層のパスと固定時の鎖を持つ保護ルートとして bind の集合へ載る
    /// （適用の段が inode と mountinfo で照合する。containment ではなく同一・祖先・子孫を拒む形）。
    #[cfg(target_os = "linux")]
    #[test]
    fn oci2_sec1_5395_validate_bind_mounts_carries_overlay_layers() {
        use std::os::unix::fs::MetadataExt;
        let name = "ov-validate";
        let (b, _store) = created(name);
        let parent = b.dir.parent().expect("parent");
        let lower = good_layers(&b.dir);
        let (src, state) = (
            parent.join("ov-validate-src"),
            parent.join("ov-validate-state"),
        );
        for d in [&lower, &src, &state] {
            std::fs::create_dir_all(d).expect("dir");
        }
        let mut cfg = valid_config();
        cfg["mounts"] =
            json!([{"destination": "/mnt", "type": "bind", "source": src, "options": ["bind"]}]);
        b.write_config(&cfg);
        let bytes = std::fs::read(b.dir.join("config.json")).expect("read");
        let config = super::super::config::parse_config_bytes(&bytes).expect("parse");
        let id = ContainerId::new(name).expect("id");
        let launcher = RecordingLauncher::new(false);
        let rootfs = b.dir.join("rootfs");
        let rootfs_dir =
            pin_rootfs_audited(&b.dir, &rootfs, &id, launcher.as_ref()).expect("rootfs");
        let record = crate::traits::RootfsOverlayRecord::new(
            lower.clone(),
            PathBuf::from("ov/upper"),
            PathBuf::from("ov/work"),
        )
        .expect("overlay");
        let pins =
            super::super::rootfs_overlay_pin::pin_rootfs_overlay(&b.dir, &rootfs_dir, &record)
                .expect("pins");
        let set = validate_bind_mounts(
            &config,
            &b.dir,
            &rootfs,
            Some(&state),
            Some(&pins),
            &id,
            launcher.as_ref(),
        )
        .expect("validate");
        let mountinfo =
            read_mountinfo_bounded("/proc/thread-self/mountinfo").expect("read mountinfo");
        let mounts = parse_mountinfo(&mountinfo).expect("parse mountinfo");
        let layers: Vec<_> = set
            .protected_roots()
            .iter()
            // 先頭は状態ルート（鎖つき）、rootfs・bundle は鎖を持たない containment。
            .skip(1)
            .filter(|r| r.chain_path().is_some())
            .map(|r| {
                let path = PathBuf::from(r.chain_path().expect("path"));
                let meta = std::fs::metadata(&path).expect("meta");
                // 鎖と実体は、固定した fd ではなくパスから求め直した値と一致する（取り違えの検出）。
                let (chain, mnt) =
                    super::super::mountinfo_identity::dir_identity_chain_with_mnt_id(
                        r.chain_path().expect("path"),
                    )
                    .expect("chain");
                assert_eq!(r.inode_chain(), chain.as_slice(), "{path:?}");
                assert_eq!(chain.first(), Some(&(meta.dev(), meta.ino())), "{path:?}");
                let identity =
                    fs_identity(&mounts, mnt, r.chain_path().expect("path")).expect("identity");
                assert_eq!(
                    (r.dev(), r.path()),
                    (identity.dev.as_str(), identity.path.as_str())
                );
                assert!(!r.has_hard_linked_files(None, Instant::now()), "{path:?}");
                assert!(!r.is_containment_only(), "{path:?}");
                path
            })
            .collect();
        assert_eq!(
            layers,
            [lower, b.dir.join("ov/upper"), b.dir.join("ov/work")]
        );
    }

    /// OCI-2・SEC-1・SEC-4(#5395): 層が symlink・ぶら下がりリンク・重なり・不在なら、bind の有無によらず
    /// 予約・launch の前に `InvalidArgument` で拒み、理由を 1 件だけ監査へ記録する。
    #[cfg(target_os = "linux")]
    #[test]
    fn oci2_5395_start_rejects_tampered_overlay_layers() {
        let symlink = "rootfs overlay layer must be a directory reachable without symlinks";
        let overlap = "rootfs overlay layers must not overlap";
        type Case = (
            &'static str,
            fn(&Path) -> PathBuf,
            &'static str,
            &'static str,
        );
        let cases: [Case; 4] = [
            (
                "ov-sym",
                |b| {
                    let lower = good_layers(b);
                    std::fs::remove_dir(b.join("ov/upper")).expect("rm upper");
                    std::fs::create_dir_all(b.join("real")).expect("real");
                    std::os::unix::fs::symlink(b.join("real"), b.join("ov/upper")).expect("link");
                    lower
                },
                symlink,
                "path_symlink_or_not_directory",
            ),
            (
                "ov-dangling",
                |b| {
                    good_layers(b);
                    let link = b.parent().expect("parent").join("dangling");
                    std::os::unix::fs::symlink(b.join("no-such"), &link).expect("link");
                    link
                },
                symlink,
                "path_symlink_or_not_directory",
            ),
            (
                "ov-missing",
                |b| {
                    good_layers(b);
                    b.join("no-such-lower")
                },
                symlink,
                "path_missing",
            ),
            (
                "ov-lower-rootfs",
                |b| {
                    good_layers(b);
                    b.join("rootfs")
                },
                overlap,
                "rootfs_overlay_layers_overlap",
            ),
        ];
        for (name, prepare, want, reason) in cases {
            for with_bind in [false, true] {
                let label = format!("{name}-{with_bind}");
                assert_eq!(
                    start_overlay_rejected(
                        if with_bind { &label } else { name },
                        prepare,
                        with_bind
                    ),
                    (
                        ErrorCode::InvalidArgument,
                        want.to_owned(),
                        vec![reason.to_owned()]
                    ),
                    "{label}"
                );
            }
        }
    }

    /// CRI-2・CORE-3・SEC-1(#4820): 要求に pid の TARGET があり launcher に無ければ、予約・launch の前に拒否する。
    #[test]
    fn cri2_4820_start_rejects_pid_target_without_launcher_target() {
        let name = "ptgt-none";
        let (_b, store) = created(name);
        let launcher = RecordingLauncher::new(false);
        let req = sid(name).with_pid_target(ContainerId::new("target1").expect("id"));
        let err = match start(
            &store,
            &OpRecorder::new(),
            &dynl(&launcher),
            &req,
            &StartTimeouts::default(),
        ) {
            Ok(_) => panic!("must fail"),
            Err(e) => e,
        };
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "the requested pid namespace target does not match the launcher's pid namespace target"
        );
        assert_eq!(launcher.calls(), 0);
        let got = store
            .get(&GetStateRequest::new(ContainerId::new(name).expect("id")))
            .expect("stored");
        assert_eq!(got.status().state(), ContainerState::Created);
    }

    /// CRI-2・CORE-3・SEC-1(#4823): 要求の pod shm が launcher の指定と食い違えば、予約・launch の前に
    /// `FailedPrecondition` で拒否し、状態は Created のまま残る。
    #[test]
    fn cri2_4823_start_rejects_pod_shm_mismatch_before_launch() {
        let want = super::super::PodShmSource::new(PathBuf::from("/proc/1234/ns/mnt"), 48, 2)
            .expect("source");
        let other = super::super::PodShmSource::new(PathBuf::from("/proc/1234/ns/mnt"), 48, 3)
            .expect("source");
        for (name, launcher_side) in [("pshm-none", None), ("pshm-other", Some(other))] {
            let (_b, store) = created(name);
            let launcher = RecordingLauncher::new(false);
            if let Some(o) = launcher_side {
                assert!(launcher.pod_shm.set(o).is_ok());
            }
            let req = sid(name).with_pod_shm(want.clone());
            let err = match start(
                &store,
                &OpRecorder::new(),
                &dynl(&launcher),
                &req,
                &StartTimeouts::default(),
            ) {
                Ok(_) => panic!("must fail"),
                Err(e) => e,
            };
            assert_eq!(err.code(), ErrorCode::FailedPrecondition);
            assert_eq!(
                err.message(),
                "the requested pod shm does not match the launcher's pod shm"
            );
            assert_eq!(launcher.calls(), 0);
            let got = store
                .get(&GetStateRequest::new(ContainerId::new(name).expect("id")))
                .expect("stored");
            assert_eq!(got.status().state(), ContainerState::Created);
        }
    }

    /// CRI-2・CORE-3・SEC-1・SEC-5(#4819): pid の TARGET が launcher にあるのに config に pod の user・ipc の path の組が無ければ、
    /// 予約・launch の前に `Unimplemented` の固定文言で拒否し、状態は Created のまま残る(黙って捨てない)。
    #[cfg(target_os = "linux")]
    #[test]
    fn cri2_4819_start_rejects_pid_target_without_user_ipc_join() {
        let (mut child, pidfd) = {
            let child = std::process::Command::new("sleep")
                .arg("60")
                .spawn()
                .expect("spawn");
            let fd = crate::sys::pidfd_open(child.id()).expect("pidfd");
            (child, fd)
        };
        let null =
            || -> std::os::fd::OwnedFd { std::fs::File::open("/dev/null").expect("open").into() };
        let name = "ptarget-nojoin";
        let (_b, store) = created(name);
        let launcher = RecordingLauncher::new(false);
        assert!(
            launcher
                .pid_target
                .set(super::super::PinnedPidTarget::for_test(
                    pidfd,
                    null(),
                    (1, 2)
                ))
                .is_ok()
        );
        let err = match start(
            &store,
            &OpRecorder::new(),
            &dynl(&launcher),
            &sid(name),
            &StartTimeouts::default(),
        ) {
            Ok(_) => panic!("must fail"),
            Err(e) => e,
        };
        assert_eq!(err.code(), ErrorCode::Unimplemented);
        assert_eq!(
            err.message(),
            "a pid namespace target requires a pod user and ipc namespace join"
        );
        assert_eq!(launcher.calls(), 0);
        let got = store
            .get(&GetStateRequest::new(ContainerId::new(name).expect("id")))
            .expect("stored");
        assert_eq!(got.status().state(), ContainerState::Created);
        let _ = child.kill();
        let _ = child.wait();
    }

    /// 拒否ケース名と config 変更関数の組。
    type Case = (&'static str, Box<dyn Fn(&mut Value)>);

    fn sid(id: &str) -> StartRequest {
        StartRequest::new(ContainerId::new(id).expect("id"))
    }

    /// create 済みの bundle・ストアを用意する。
    fn created(name: &str) -> (Bundle, MemStateStore) {
        let b = Bundle::new(name);
        b.write_config(&valid_config());
        std::fs::create_dir(b.dir.join("rootfs")).expect("rootfs");
        let store = MemStateStore::new(None);
        create(&store, &OpRecorder::new(), &b.create_req(name)).expect("create");
        (b, store)
    }

    /// create 後に config を差し替えて start し、エラーを返す（状態は Created のまま・launcher 0 回を確認）。
    fn start_rejected_after_rewrite(name: &str, cfg: &Value) -> OciRuntimeError {
        let (b, store) = created(name);
        b.write_config(cfg);
        let launcher = RecordingLauncher::new(false);
        let err = run(&store, &launcher, name).expect_err("must fail");
        assert_eq!(launcher.calls(), 0);
        let got = store
            .get(&GetStateRequest::new(ContainerId::new(name).expect("id")))
            .expect("stored");
        assert_eq!(got.status().state(), ContainerState::Created);
        err
    }

    /// `build_spec` を状態ルートを指定して直接呼ぶ（`StateStore` を介さず、ルート不明の経路を検証する）。
    #[cfg(target_os = "linux")]
    fn build_spec_with_state_root(
        name: &str,
        cfg: &Value,
        state_root: Option<&Path>,
    ) -> Result<LaunchSpec, TraitError> {
        let (b, _store) = created(name);
        b.write_config(cfg);
        let launcher = RecordingLauncher::new(false);
        build_spec(
            &b.dir,
            &ContainerId::new(name).expect("id"),
            launcher.as_ref(),
            state_root,
        )
    }

    /// OCI-4・CORE-1: start で `process.args` 等がそのまま launcher に渡り、Running・pid 付きへ遷移する。
    /// 起動済みプロセスのハンドルは終了させずに呼び出し元へ引き渡される（監視・回収の所有者）。
    #[cfg(target_os = "linux")]
    #[test]
    fn oci4_start_launches_process_args_and_transitions_to_running() {
        let (b, store) = created("ok");
        let before = store
            .get(&GetStateRequest::new(ContainerId::new("ok").expect("id")))
            .expect("get");
        let launcher = RecordingLauncher::new(false);
        let started = start(
            &store,
            &OpRecorder::new(),
            &dynl(&launcher),
            &sid("ok"),
            &StartTimeouts::default(),
        )
        .expect("start");
        assert_eq!(started.process().pid(), NonZeroU32::new(4242).expect("pid"));
        assert_eq!(started.process().wait(Duration::ZERO).expect("wait"), None);
        assert_eq!(launcher.terminations(), 0);
        let (record, process) = started.into_parts();
        assert_eq!(record.status().state(), ContainerState::Running);
        assert_eq!(record.status().pid(), NonZeroU32::new(4242));
        assert!(record.revision() > before.revision());
        assert_eq!(launcher.calls(), 1);
        let specs = launcher.specs.lock().expect("lock");
        let spec = specs.first().expect("spec");
        assert_eq!(spec.args(), ["/bin/echo", "hello"]);
        assert_eq!(spec.env(), ["PATH=/bin", "K=V"]);
        assert_eq!(spec.hostname(), Some("box"));
        assert_eq!(spec.rootfs(), b.dir.join("rootfs"));
        // REPAIR-5: 呼び出し側の上限（既定 10 秒）がそのまま launcher へ渡る。
        assert_eq!(launcher.received_timeouts(), [Duration::from_secs(10)]);
        assert_eq!(
            spec.namespaces(),
            [
                NamespaceKind::Pid,
                NamespaceKind::Mount,
                NamespaceKind::User,
                NamespaceKind::Uts,
                NamespaceKind::Ipc
            ]
        );
        // 引き渡されたハンドルで所有者が終了・回収できる。
        process
            .terminate(Duration::from_secs(5))
            .expect("terminate");
        assert_eq!(
            process.wait(Duration::ZERO).expect("wait"),
            Some(ProcessExit::Signaled(9))
        );
        assert_eq!(launcher.terminations(), 1);
    }

    /// REPAIR-5・CORE-1（#1816）: `SelfBounded` の launcher は start を呼んだスレッドで直接呼ばれ、
    /// 起動待ち上限（既定 10 秒）がそのまま渡り、成功は Running（pid つき）で返る。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair5_self_bounded_launcher_is_called_on_the_caller_thread() {
        let (_b, store) = created("self-bounded-ok");
        let launcher = RecordingLauncher::new(false);
        launcher.self_bounded.store(true, Ordering::SeqCst);
        let record = run(&store, &launcher, "self-bounded-ok").expect("start");
        assert_eq!(record.status().state(), ContainerState::Running);
        assert_eq!(record.status().pid(), NonZeroU32::new(4242));
        let threads = launcher.launch_threads.lock().expect("lock").clone();
        assert_eq!(threads, [std::thread::current().id()]);
        assert_eq!(
            launcher.timeouts.lock().expect("lock").as_slice(),
            [Duration::from_secs(10)]
        );
    }

    /// REPAIR-5: 既定（`CallerBounded`）は別スレッドで呼ばれる。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair5_default_launcher_is_called_on_a_separate_thread() {
        let (_b, store) = created("caller-bounded-thread");
        let launcher = RecordingLauncher::new(false);
        run(&store, &launcher, "caller-bounded-thread").expect("start");
        let threads = launcher.launch_threads.lock().expect("lock").clone();
        assert_eq!(threads.len(), 1);
        assert_ne!(threads.first(), Some(&std::thread::current().id()));
    }

    /// CORE-2（#1816）: `SelfBounded` の launch が `Err` なら、起動権の予約は Created へ戻る。
    #[cfg(target_os = "linux")]
    #[test]
    fn core2_self_bounded_launch_failure_releases_the_reservation() {
        let (_b, store) = created("self-bounded-fail");
        let launcher = RecordingLauncher::new(true);
        launcher.self_bounded.store(true, Ordering::SeqCst);
        let err = run(&store, &launcher, "self-bounded-fail").expect_err("launch fails");
        assert_eq!(err.code(), ErrorCode::Internal);
        let got = store
            .get(&GetStateRequest::new(
                ContainerId::new("self-bounded-fail").expect("id"),
            ))
            .expect("stored");
        assert_eq!(got.status().state(), ContainerState::Created);
        assert_eq!(launcher.calls(), 1);
    }

    /// CORE-2: 失敗した launch が子を残し得るなら、予約(Running・pid なし)を Created へ戻さず、同じ ID の
    /// 再 start は中断された start として拒否される(二重起動させない)。
    #[cfg(target_os = "linux")]
    #[test]
    fn core2_launch_failure_that_may_leave_a_process_keeps_the_reservation() {
        let (_b, store) = created("may-leave");
        let launcher = RecordingLauncher::new(true);
        launcher.self_bounded.store(true, Ordering::SeqCst);
        launcher.may_leave.store(true, Ordering::SeqCst);
        let err = run(&store, &launcher, "may-leave").expect_err("launch fails");
        assert_eq!(err.code(), ErrorCode::Internal);
        assert!(
            err.message()
                .contains("the start reservation remains until recovered"),
            "{}",
            err.message()
        );
        let got = store
            .get(&GetStateRequest::new(
                ContainerId::new("may-leave").expect("id"),
            ))
            .expect("stored");
        assert_eq!(got.status().state(), ContainerState::Running);
        assert_eq!(got.status().pid(), None);
        let again = run(&store, &launcher, "may-leave").expect_err("second start");
        assert_eq!(again.code(), ErrorCode::FailedPrecondition);
        assert_eq!(launcher.calls(), 1);
    }

    /// CORE-2: create されていない ID の start は NotFound で、launcher は呼ばれない。
    #[test]
    fn core2_start_unknown_id_returns_not_found() {
        let store = MemStateStore::new(None);
        let launcher = RecordingLauncher::new(false);
        let err = run(&store, &launcher, "nope").expect_err("fail");
        assert_eq!(err.code(), ErrorCode::NotFound);
        assert_eq!(launcher.calls(), 0);
    }

    /// CORE-2: Running への再 start は FailedPrecondition で、launcher は 1 回のまま。
    #[cfg(target_os = "linux")]
    #[test]
    fn core2_start_twice_returns_failed_precondition() {
        let (_b, store) = created("twice");
        let launcher = RecordingLauncher::new(false);
        run(&store, &launcher, "twice").expect("first");
        let err = run(&store, &launcher, "twice").expect_err("second");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(launcher.calls(), 1);
    }

    /// CORE-2・REPAIR-5（#1819）: claim_start は launcher を呼ばずに予約し、release で Created へ戻る。
    /// 予約中は同じ ID の start が拒否される。launch_claimed は予約済みから launch して Running へ進む。
    #[cfg(target_os = "linux")]
    #[test]
    fn core2_claim_release_and_launch_claimed_split_start() {
        let (_b, store) = created("split");
        let launcher = RecordingLauncher::new(false);
        let claimed = claim_start(&store, launcher.as_ref(), &sid("split")).expect("claim");
        assert_eq!(launcher.calls(), 0);
        let rec = store
            .get(&GetStateRequest::new(
                ContainerId::new("split").expect("id"),
            ))
            .expect("get");
        assert_eq!(rec.status().state(), ContainerState::Running);
        assert!(rec.status().pid().is_none());
        let err = run(&store, &launcher, "split").expect_err("claimed");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        claimed.release(&store).expect("release");
        let rec = store
            .get(&GetStateRequest::new(
                ContainerId::new("split").expect("id"),
            ))
            .expect("get");
        assert_eq!(rec.status().state(), ContainerState::Created);

        let claimed = claim_start(&store, launcher.as_ref(), &sid("split")).expect("claim again");
        let started = launch_claimed(
            &store,
            &OpRecorder::new(),
            &dynl(&launcher),
            claimed,
            &StartTimeouts::default(),
        )
        .expect("launch");
        assert_eq!(launcher.calls(), 1);
        assert_eq!(started.record().status().state(), ContainerState::Running);
        assert!(started.record().status().pid().is_some());
    }

    /// SEC-1: create 後に壊れた JSON へ書き換えられた config は start で拒否される（TOCTOU）。
    #[test]
    fn sec1_start_revalidates_malformed_config_after_create() {
        let (b, store) = created("rewrite-bad");
        std::fs::write(b.dir.join("config.json"), b"{ not json").expect("write");
        let launcher = RecordingLauncher::new(false);
        let err = run(&store, &launcher, "rewrite-bad").expect_err("fail");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(launcher.calls(), 0);
    }

    /// SEC-1: create 後に seccomp 等の未解釈フィールドが加わった config は Unimplemented。
    #[test]
    fn sec1_start_rejects_unapplied_field_added_after_create() {
        let mut cfg = valid_config();
        cfg["linux"]["seccomp"] = json!({"defaultAction": "SCMP_ACT_ALLOW"});
        let err = start_rejected_after_rewrite("rewrite-seccomp", &cfg);
        assert_eq!(err.code(), ErrorCode::Unimplemented);
    }

    /// SEC-1: create 後に rootfs が symlink へ差し替えられたら拒否する。
    #[cfg(unix)]
    #[test]
    fn sec1_start_rejects_symlinked_rootfs_after_create() {
        let (b, store) = created("swap-rootfs");
        std::fs::remove_dir(b.dir.join("rootfs")).expect("rm");
        std::fs::create_dir(b.dir.join("real")).expect("real");
        std::os::unix::fs::symlink(b.dir.join("real"), b.dir.join("rootfs")).expect("symlink");
        let launcher = RecordingLauncher::new(false);
        let err = run(&store, &launcher, "swap-rootfs").expect_err("fail");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(launcher.calls(), 0);
    }

    /// SEC-1・OCI-1・OCI-4（#2432）: args[0] が空なら InvalidArgument。`/` を含む相対パスは start の検証を通る
    /// (`..` 等の字句検証は launcher の `Entrypoint::cwd_relative`)。
    #[test]
    fn sec1_start_rejects_empty_entrypoint() {
        let mut cfg = valid_config();
        cfg["process"]["args"] = json!(["", "hi"]);
        let err = start_rejected_after_rewrite("emptyarg", &cfg);
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(err.message(), "process.args[0] must not be empty");
    }

    /// CRI-2・CORE-3・SEC-1（#2674）: user と ipc の path が呼び出し側自身の namespace を指す config は、
    /// 予約・launch の前に `PermissionDenied` で拒否し、状態は Created のまま。
    #[cfg(target_os = "linux")]
    #[test]
    fn cri2_start_rejects_pod_join_to_own_namespaces() {
        let mut cfg = valid_config();
        cfg["linux"]["namespaces"] = json!([
            {"type": "pid"}, {"type": "mount"}, {"type": "uts"},
            {"type": "ipc", "path": "/proc/self/ns/ipc"},
            {"type": "user", "path": "/proc/self/ns/user"}
        ]);
        let err = start_rejected_after_rewrite("pod-join-own", &cfg);
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        // 開けない path は FailedPrecondition。
        cfg["linux"]["namespaces"] = json!([
            {"type": "pid"}, {"type": "mount"}, {"type": "uts"},
            {"type": "ipc", "path": "/proc/2147483647/ns/ipc"},
            {"type": "user", "path": "/proc/2147483647/ns/user"}
        ]);
        let err = start_rejected_after_rewrite("pod-join-gone", &cfg);
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
    }

    /// SEC-4・CORE-3: pod の namespace join の検証による拒否は、launcher の拒否の記録先へ
    /// `pod_namespace_join` 層・閉じた語彙の結果（`pod_join_user_is_own`）・コンテナ ID つき 1 件記録され、パスは載らない。
    /// 開けない path（`FailedPrecondition`）は検証による拒否ではなく記録しない。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec4_start_records_pod_join_rejection_to_launcher_audit_sink() {
        let mut cfg = valid_config();
        cfg["linux"]["namespaces"] = json!([
            {"type": "pid"}, {"type": "mount"}, {"type": "uts"},
            {"type": "ipc", "path": "/proc/self/ns/ipc"},
            {"type": "user", "path": "/proc/self/ns/user"}
        ]);
        let (b, store) = created("rej-join-audit");
        b.write_config(&cfg);
        let launcher = RecordingLauncher::new(false);
        let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(false));
        assert!(launcher.audit.set(Arc::clone(&sink)).is_ok());
        let err = run(&store, &launcher, "rej-join-audit").expect_err("must fail");
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert_eq!(launcher.calls(), 0);
        let recs = sink.snapshot();
        assert_eq!(recs.len(), 1);
        assert_eq!(
            recs[0].layer(),
            crate::audit_log::AuditLayer::PodNamespaceJoin
        );
        assert_eq!(
            recs[0].reason().map(crate::audit_log::AuditReason::as_str),
            Some("pod_join_user_is_own")
        );
        assert_eq!(recs[0].path(), None);
        assert_eq!(
            recs[0].container_id().map(ContainerId::as_str),
            Some("rej-join-audit")
        );
        let line = format!("{:?}", recs[0]);
        assert!(!line.contains("/proc/self/ns"), "{line}");
        // 開けない path は検証による拒否ではなく、記録先に増えない。
        let mut gone = valid_config();
        gone["linux"]["namespaces"] = json!([
            {"type": "pid"}, {"type": "mount"}, {"type": "uts"},
            {"type": "ipc", "path": "/proc/2147483647/ns/ipc"},
            {"type": "user", "path": "/proc/2147483647/ns/user"}
        ]);
        let (b2, store2) = created("rej-join-gone");
        b2.write_config(&gone);
        let err = run(&store2, &launcher, "rej-join-gone").expect_err("must fail");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(sink.snapshot().len(), 1);
    }

    /// NET-3・SEC-1・SEC-4（#2872）: network の path 単独、user と net だけ（ipc なし）の path は fork の前に
    /// `Unimplemented`（ipc と組でない pod の path）。network のエントリが無いのに user・ipc の path だけの config
    /// はそのまま通る。
    #[cfg(target_os = "linux")]
    #[test]
    fn net3_2872_start_rejects_net_path_without_the_user_ipc_pair() {
        let base = |extra: Vec<Value>| {
            let mut v = vec![
                json!({"type": "pid"}),
                json!({"type": "mount"}),
                json!({"type": "uts"}),
            ];
            v.extend(extra);
            let mut cfg = valid_config();
            cfg["linux"]["namespaces"] = Value::Array(v);
            cfg
        };
        let cases = [
            (
                "net-only",
                base(vec![
                    json!({"type": "ipc"}),
                    json!({"type": "user"}),
                    json!({"type": "network", "path": "/proc/self/ns/net"}),
                ]),
            ),
            (
                "user-net",
                base(vec![
                    json!({"type": "ipc"}),
                    json!({"type": "user", "path": "/proc/self/ns/user"}),
                    json!({"type": "network", "path": "/proc/self/ns/net"}),
                ]),
            ),
        ];
        for (name, cfg) in cases {
            let err = start_rejected_after_rewrite(name, &cfg);
            assert_eq!(err.code(), ErrorCode::Unimplemented, "{name}");
        }
        // pod の組があり net の所有が呼び出し側(user が自身)なら、素性検査で拒否される(user の自身検査が先)。
        let triple = base(vec![
            json!({"type": "ipc", "path": "/proc/self/ns/ipc"}),
            json!({"type": "user", "path": "/proc/self/ns/user"}),
            json!({"type": "network", "path": "/proc/self/ns/net"}),
        ]);
        let err = start_rejected_after_rewrite("triple-own", &triple);
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
    }

    /// SEC-1・SEC-5・CORE-5: start が適用できない指定は黙って無視せず Unimplemented で拒否する。
    #[test]
    fn sec1_start_rejects_unsupported_fields() {
        let cases: Vec<Case> = vec![
            ("tty", Box::new(|c| c["process"]["terminal"] = json!(true))),
            (
                "nspath",
                Box::new(|c| {
                    c["linux"]["namespaces"] = json!([{"type": "pid", "path": "/proc/1/ns/pid"}])
                }),
            ),
            // #2674: path は user と ipc の組だけを受ける。mount・uts への path と片方だけの path は未実装。
            (
                "nspath-mount",
                Box::new(|c| {
                    c["linux"]["namespaces"] = json!([
                        {"type": "pid"}, {"type": "mount", "path": "/proc/1/ns/mnt"},
                        {"type": "uts"}, {"type": "ipc"}, {"type": "user"}
                    ])
                }),
            ),
            (
                "nspath-ipc-only",
                Box::new(|c| {
                    c["linux"]["namespaces"] = json!([
                        {"type": "pid"}, {"type": "mount"}, {"type": "uts"},
                        {"type": "ipc", "path": "/proc/1/ns/ipc"}, {"type": "user"}
                    ])
                }),
            ),
            (
                "nspath-user-only",
                Box::new(|c| {
                    c["linux"]["namespaces"] = json!([
                        {"type": "pid"}, {"type": "mount"}, {"type": "uts"}, {"type": "ipc"},
                        {"type": "user", "path": "/proc/1/ns/user"}
                    ])
                }),
            ),
            (
                "netns",
                Box::new(|c| c["linux"]["namespaces"] = json!([{"type": "network"}])),
            ),
        ];
        for (name, mutate) in cases {
            let mut cfg = valid_config();
            mutate(&mut cfg);
            let err = start_rejected_after_rewrite(&format!("rej-{name}"), &cfg);
            assert_eq!(err.code(), ErrorCode::Unimplemented, "case {name}");
            assert!(
                err.message().starts_with("start does not support yet: "),
                "case {name}: {}",
                err.message()
            );
        }
    }

    /// CORE-5・SEC-1・SUP-12: `root.readonly=true` は start が受け、launcher へ届く `LaunchSpec` の
    /// config が同じ値を持つ（本番の launcher はここから `PrePivotSetup::root_readonly` と Landlock の規則を作る）。
    /// 成功する start は rootfs の固定（Linux 限定）を要するため Linux 限定。
    #[cfg(target_os = "linux")]
    #[test]
    fn core5_sec1_start_accepts_root_readonly() {
        let name = "ro-root";
        let (b, store) = created(name);
        let mut cfg = valid_config();
        cfg["root"]["readonly"] = json!(true);
        b.write_config(&cfg);
        let launcher = RecordingLauncher::new(false);
        let record = run(&store, &launcher, name).expect("start");
        assert_eq!(record.status().state(), ContainerState::Running);
        assert_eq!(launcher.calls(), 1);
        let specs = launcher.specs.lock().expect("lock");
        let spec = specs.first().expect("spec");
        assert!(spec.config().root().readonly());
    }

    /// SEC-5・CORE-6・TASK-40（#2240）: config 指定の ID 写像は uid のみ・gid のみ・両方のどれでも
    /// `InvalidArgument` と固定文言で拒否し（launcher 呼び出し 0 回・状態は Created のまま）、空配列は受ける。
    #[test]
    fn sec5_core6_start_rejects_config_id_mappings() {
        let map = json!([{"containerID": 0, "hostID": 1000, "size": 1}]);
        let cases: Vec<(&str, Value, Value)> = vec![
            ("uid", map.clone(), json!([])),
            ("gid", json!([]), map.clone()),
            ("both", map.clone(), map.clone()),
        ];
        for (name, uid, gid) in cases {
            let mut cfg = valid_config();
            cfg["linux"]["uidMappings"] = uid;
            cfg["linux"]["gidMappings"] = gid;
            let err = start_rejected_after_rewrite(&format!("idmap-{name}"), &cfg);
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "case {name}");
            // 終了コードは InvalidArgument の値 2（ERR-2）。
            assert_eq!(err.exit_code().get(), 2, "case {name}");
            assert_eq!(
                err.message(),
                "linux.uidMappings / linux.gidMappings are not accepted: ID mappings are derived from the runtime privilege model (SEC-5)",
                "case {name}"
            );
        }
        let mut cfg = valid_config();
        cfg["linux"]["uidMappings"] = json!([]);
        cfg["linux"]["gidMappings"] = json!([]);
        let bytes = serde_json::to_vec(&cfg).expect("json");
        let parsed = super::super::config::parse_config_bytes(&bytes).expect("parse");
        reject_config_id_mappings(&parsed).expect("empty arrays are accepted");
    }

    /// SEC-5・CORE-6・TASK-40: 空配列の `uidMappings` / `gidMappings` は start の経路でも拒否されず、
    /// launcher が 1 回呼ばれて Running になる。成功する start は rootfs の固定を要するため Linux 限定。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec5_core6_start_accepts_empty_config_id_mappings() {
        let name = "idmap-empty";
        let (b, store) = created(name);
        let mut cfg = valid_config();
        cfg["linux"]["uidMappings"] = json!([]);
        cfg["linux"]["gidMappings"] = json!([]);
        b.write_config(&cfg);
        let launcher = RecordingLauncher::new(false);
        let record = run(&store, &launcher, name).expect("start");
        assert_eq!(record.status().state(), ContainerState::Running);
        assert_eq!(launcher.calls(), 1);
    }

    /// OCI-1・SEC-5: `process.cwd` と非 root の `process.user`（uid・gid）は start で拒否せず、検証済みの値として
    /// launcher へ渡る（適用は子と launcher が行う）。`cwd` の正規化と、`..` を含む `cwd` の拒否も確かめる。
    #[cfg(target_os = "linux")]
    #[test]
    fn oci1_start_passes_cwd_and_user_to_launcher() {
        let mut cfg = valid_config();
        cfg["process"]["cwd"] = json!("//work/./dir/");
        cfg["process"]["user"]["uid"] = json!(1000);
        cfg["process"]["user"]["gid"] = json!(1001);
        let spec = build_spec_with_state_root("cwd-user", &cfg, None).expect("spec");
        assert_eq!(
            spec.working_dir(),
            &ContainerWorkingDir::parse(Path::new("/work/dir")).expect("parse")
        );
        assert_eq!(spec.working_dir().components(), ["work", "dir"]);
        assert_eq!(spec.user(), (1000, 1001));

        let mut cfg = valid_config();
        cfg["process"]["cwd"] = json!("/a/../b");
        let err = build_spec_with_state_root("cwd-dotdot", &cfg, None).expect_err("must fail");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "process.cwd must be a normalized absolute path without .. components"
        );
    }

    /// OCI-1・SEC-5・CORE-6（#2667）: `process.user.additionalGids` は start で拒否せず、検証済みの値として
    /// launcher へ渡る（写像との照合と適用は launcher と子）。指定が無ければ空。
    #[cfg(target_os = "linux")]
    #[test]
    fn oci1_start_passes_additional_gids_to_launcher() {
        let mut cfg = valid_config();
        cfg["process"]["user"]["uid"] = json!(1000);
        cfg["process"]["user"]["gid"] = json!(1000);
        cfg["process"]["user"]["additionalGids"] = json!([5, 6]);
        let spec = build_spec_with_state_root("addgids", &cfg, None).expect("spec");
        assert_eq!(spec.additional_gids(), [5, 6]);

        let spec = build_spec_with_state_root("no-addgids", &valid_config(), None).expect("spec");
        assert_eq!(spec.additional_gids(), [] as [u32; 0]);
    }

    /// bind mount つきの config（宛先・元・オプションを指定）。
    fn with_mounts(mounts: Value) -> Value {
        let mut cfg = valid_config();
        cfg["mounts"] = mounts;
        cfg
    }

    fn bind_json(dest: &str, source: &str, opts: &[&str]) -> Value {
        json!({"destination": dest, "type": "bind", "source": source, "options": opts})
    }

    /// OCI-4・SEC-1・CORE-5（#1915）: 検証を通らない `mounts[]` は ERR-2 の構造化エラーで拒否し、
    /// launcher は呼ばれず状態は Created のまま。メッセージは固定英文で入力値を含まない。
    #[test]
    fn oci4_sec1_start_rejects_invalid_bind_mounts() {
        let cases: Vec<(&str, Value, ErrorCode, &str)> = vec![
            (
                "proc",
                with_mounts(json!([{"destination": "/mnt", "type": "proc", "source": "proc"}])),
                ErrorCode::Unimplemented,
                "mounts[0]: mount type is not supported (only bind mounts)",
            ),
            (
                "suid",
                with_mounts(json!([bind_json("/mnt", "/srv/x", &["bind", "suid"])])),
                ErrorCode::InvalidArgument,
                "mounts[0]: mount option lifts a mandatory restriction",
            ),
            (
                "shared",
                with_mounts(json!([bind_json("/mnt", "/srv/x", &["bind", "shared"])])),
                ErrorCode::InvalidArgument,
                "mounts[0]: mount propagation options are not supported",
            ),
            (
                "relsrc",
                with_mounts(json!([bind_json("/mnt", "rel/x", &["bind"])])),
                ErrorCode::InvalidArgument,
                "mounts[0]: bind mount source is not a valid absolute path",
            ),
            (
                "nosrc",
                with_mounts(json!([{"destination": "/mnt", "type": "bind", "options": ["bind"]}])),
                ErrorCode::InvalidArgument,
                "mounts[0]: bind mount has no source",
            ),
            (
                "procdst",
                with_mounts(json!([bind_json("/proc/x", "/srv/x", &["bind"])])),
                ErrorCode::InvalidArgument,
                "mounts[0]: bind mount destination is reserved (/proc, /sys or /dev)",
            ),
        ];
        for (name, cfg, code, message) in cases {
            let err = start_rejected_after_rewrite(&format!("rej-bind-{name}"), &cfg);
            assert_eq!(err.code(), code, "case {name}");
            assert_eq!(err.message(), message, "case {name}");
        }
    }

    /// runc の `Example()` と同じ暗黙の供給済み項目と `/sys`（`/dev/mqueue`・`/sys/fs/cgroup` は除く。#4717）。
    fn runc_implicit_mounts() -> Value {
        json!([
            {"destination": "/proc", "type": "proc", "source": "proc"},
            {"destination": "/dev", "type": "tmpfs", "source": "tmpfs",
             "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]},
            {"destination": "/dev/pts", "type": "devpts", "source": "devpts",
             "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620", "gid=5"]},
            {"destination": "/dev/shm", "type": "tmpfs", "source": "shm",
             "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"]},
            {"destination": "/sys", "type": "sysfs", "source": "sysfs",
             "options": ["nosuid", "noexec", "nodev", "ro"]}
        ])
    }

    fn state_of(store: &MemStateStore, name: &str) -> ContainerState {
        let id = ContainerId::new(name).expect("id");
        store
            .get(&GetStateRequest::new(id))
            .expect("stored")
            .status()
            .state()
    }

    /// 既定の起動オプション（private IPC・既定の `/dev/shm`）の供給を返す launcher。
    fn implicit_launcher(tty_gid_mapped: bool) -> Arc<RecordingLauncher> {
        let launcher = RecordingLauncher::new(false);
        let opts = super::super::LaunchOptions::try_default().expect("default options");
        let supply = super::super::ImplicitSupply::for_launch(&opts, tty_gid_mapped);
        assert!(launcher.implicit.set(supply).is_ok());
        launcher
    }

    /// OCI-4・SEC-1: 供給を示す launcher では runc の標準的な config が start の検証を通り、
    /// 暗黙の項目は bind として launcher へ渡らない（読み飛ばすだけで config の値で載せ直さない）。供給を示さない
    /// launcher では `Unimplemented`。
    #[test]
    fn oci4_sec1_4717_start_accepts_runc_standard_implicit_mounts() {
        let cfg = with_mounts(runc_implicit_mounts());
        let (b, store) = created("implicit-ok");
        b.write_config(&cfg);
        let launcher = implicit_launcher(true);
        let got = run(&store, &launcher, "implicit-ok");
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                got.expect("start").status().state(),
                ContainerState::Running
            );
            let specs = launcher.specs.lock().expect("lock");
            assert_eq!(specs.first().expect("spec").bind_mounts().mounts().len(), 0);
        }
        // Linux 以外は検証を通った先の rootfs の固定で止まる（暗黙の項目では止まらない）。
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            got.expect_err("off linux").message(),
            "start requires Linux to pin the rootfs directory"
        );

        let err = start_rejected_after_rewrite("implicit-nosupply", &cfg);
        assert_eq!(err.code(), ErrorCode::Unimplemented);
        assert_eq!(
            err.message(),
            "mounts[0]: mount type is not supported (only bind mounts)"
        );
    }

    /// OCI-4・SEC-1（#4717）: `/dev/mqueue`・`/sys/fs/cgroup`・許可表に無い tmpfs は供給を示す launcher でも
    /// `Unimplemented` のまま（launcher 0 回・状態は Created のまま）。
    #[test]
    fn oci4_sec1_4717_start_keeps_rejecting_mqueue_cgroup_and_other_tmpfs() {
        let cases = [
            (
                "mq",
                json!({"destination": "/dev/mqueue", "type": "mqueue", "source": "mqueue",
                          "options": ["nosuid", "noexec", "nodev"]}),
            ),
            (
                "cg",
                json!({"destination": "/sys/fs/cgroup", "type": "cgroup", "source": "cgroup",
                          "options": ["nosuid", "noexec", "nodev", "relatime", "ro"]}),
            ),
            (
                "tmp",
                json!({"destination": "/tmp", "type": "tmpfs", "source": "tmpfs"}),
            ),
        ];
        for (name, extra) in cases {
            let mut mounts = runc_implicit_mounts();
            mounts.as_array_mut().expect("array").push(extra);
            let name = format!("implicit-rej-{name}");
            let (b, store) = created(&name);
            b.write_config(&with_mounts(mounts));
            let launcher = implicit_launcher(true);
            let err = run(&store, &launcher, &name).expect_err("must fail");
            assert_eq!(err.code(), ErrorCode::Unimplemented, "{name}");
            assert_eq!(
                err.message(),
                "mounts[5]: mount type is not supported (only bind mounts)",
                "{name}"
            );
            assert_eq!(launcher.calls(), 0, "{name}");
            assert_eq!(state_of(&store, &name), ContainerState::Created);
        }
    }

    /// OCI-4・SEC-1・SEC-4（#4717）: 許可表に反する暗黙の項目（tty の gid を写さない起動での devpts の `gid=5`）と、
    /// tmpfs と bind が併存する `/dev/shm` は fork の前に `InvalidArgument` で拒否し、launcher の監査 sink へ宛先つきで
    /// 1 件残す（launcher 0 回・状態は Created のまま）。
    #[test]
    fn oci4_sec1_sec4_4717_start_rejects_mismatching_implicit_mount_with_audit() {
        let shm_bind = json!([
            {"destination": "/dev/shm", "type": "bind", "source": "/srv/shm", "options": ["rbind"]},
            {"destination": "/dev/shm", "type": "tmpfs", "source": "shm",
             "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"]}
        ]);
        let cases = [
            (
                "gid",
                runc_implicit_mounts(),
                false,
                "mounts[2]: option value differs from the implicitly supplied mount",
                "/dev/pts",
            ),
            (
                "shm",
                shm_bind,
                true,
                "mounts[1]: /dev/shm is specified both as a tmpfs and as a bind mount",
                "/dev/shm",
            ),
        ];
        for (name, mounts, tty, message, dest) in cases {
            let name = format!("implicit-mis-{name}");
            let (b, store) = created(&name);
            b.write_config(&with_mounts(mounts));
            let launcher = implicit_launcher(tty);
            let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(false));
            assert!(launcher.audit.set(Arc::clone(&sink)).is_ok());
            let err = run(&store, &launcher, &name).expect_err("must fail");
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{name}");
            assert_eq!(err.message(), message, "{name}");
            assert_eq!(launcher.calls(), 0, "{name}");
            assert_eq!(state_of(&store, &name), ContainerState::Created);
            let recs = sink.snapshot();
            assert_eq!(recs.len(), 1, "{name}");
            let line = format!("{:?}", recs[0]);
            assert!(line.contains(dest), "{line}");
            assert!(!line.contains("/srv/shm"), "{line}");
        }
    }

    /// SEC-2・CORE-5・OCI-4（#2015）: 暗黙の `/dev` 系と同じか祖先を指す保護パスは start の fork 前に拒否する
    /// （launcher 0 回・状態は Created のまま）。メッセージは静的で位置だけを含む。
    #[test]
    fn sec2_oci4_start_rejects_protected_paths_over_implicit_dev_mounts() {
        let tail =
            "targets a mount point the runtime provides implicitly (/dev, /dev/pts or /dev/shm)";
        let mk = |ro: Value, masked: Value| {
            let mut c = valid_config();
            c["linux"]["readonlyPaths"] = ro;
            c["linux"]["maskedPaths"] = masked;
            c
        };
        let cases: Vec<(&str, Value, String)> = vec![
            (
                "ro-dev",
                mk(json!(["/dev"]), json!([])),
                format!("linux.readonlyPaths[0] {tail}"),
            ),
            (
                "ro-pts",
                mk(json!(["/dev/pts"]), json!([])),
                format!("linux.readonlyPaths[0] {tail}"),
            ),
            (
                "ro-shm",
                mk(json!(["/dev/shm"]), json!([])),
                format!("linux.readonlyPaths[0] {tail}"),
            ),
            (
                "m-dev",
                mk(json!([]), json!(["/dev"])),
                format!("linux.maskedPaths[0] {tail}"),
            ),
            (
                "m-pts",
                mk(json!([]), json!(["/dev/pts"])),
                format!("linux.maskedPaths[0] {tail}"),
            ),
            (
                "m-shm",
                mk(json!([]), json!(["/dev/shm"])),
                format!("linux.maskedPaths[0] {tail}"),
            ),
            (
                "norm-slash",
                mk(json!(["/dev/"]), json!([])),
                format!("linux.readonlyPaths[0] {tail}"),
            ),
            (
                "norm-dslash",
                mk(json!(["//dev"]), json!([])),
                format!("linux.readonlyPaths[0] {tail}"),
            ),
            (
                "norm-dot",
                mk(json!(["/dev/./pts"]), json!([])),
                format!("linux.readonlyPaths[0] {tail}"),
            ),
            (
                "norm-shm",
                mk(json!(["/dev//shm/"]), json!([])),
                format!("linux.readonlyPaths[0] {tail}"),
            ),
            (
                "pos",
                mk(json!(["/data", "/dev/shm"]), json!([])),
                format!("linux.readonlyPaths[1] {tail}"),
            ),
            (
                "order",
                mk(json!(["/dev"]), json!(["/dev/pts"])),
                format!("linux.readonlyPaths[0] {tail}"),
            ),
        ];
        for (name, cfg, message) in cases {
            let err = start_rejected_after_rewrite(&format!("rej-devov-{name}"), &cfg);
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "case {name}");
            assert_eq!(err.message(), message, "case {name}");
        }
    }

    /// OCI-4・CORE-2・SEC-2（#4071）: terminal 有効のときだけ、`/dev/console` を指す保護パスを fork 前に拒否する。
    /// 字面だけ似たパス・子孫は受け、terminal 無効では `/dev/console` の指定も受ける（console を作らないため）。
    #[test]
    fn oci4_4071_protected_paths_over_console_rejected_only_with_terminal() {
        let parse = |terminal: bool, ro: Value, masked: Value| {
            let mut cfg = valid_config();
            cfg["process"]["terminal"] = json!(terminal);
            cfg["linux"]["readonlyPaths"] = ro;
            cfg["linux"]["maskedPaths"] = masked;
            let bytes = serde_json::to_vec(&cfg).expect("json");
            super::super::config::parse_config_bytes(&bytes).expect("parse")
        };
        let tail = "targets /dev/console, which the runtime provides when process.terminal is true";
        let err = reject_protected_paths_over_implicit_dev(&parse(
            true,
            json!(["/dev/console"]),
            json!([]),
        ))
        .expect_err("ro console");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(err.message(), format!("linux.readonlyPaths[0] {tail}"));
        let err = reject_protected_paths_over_implicit_dev(&parse(
            true,
            json!(["/data"]),
            json!(["/dev//console/"]),
        ))
        .expect_err("masked console");
        assert_eq!(err.message(), format!("linux.maskedPaths[0] {tail}"));
        for p in ["/dev/console/x", "/dev/consoles", "/dev/consol"] {
            assert!(
                reject_protected_paths_over_implicit_dev(&parse(true, json!([p]), json!([p])))
                    .is_ok(),
                "case {p}"
            );
        }
        assert!(
            reject_protected_paths_over_implicit_dev(&parse(
                false,
                json!(["/dev/console"]),
                json!(["/dev/console"])
            ))
            .is_ok()
        );
    }

    /// SEC-2（#2015）: 子孫・字面だけ似たパス・無関係なパスは拒否しない。
    #[test]
    fn sec2_protected_paths_under_or_beside_implicit_dev_are_accepted() {
        for p in [
            "/dev/null",
            "/dev/pts/ptmx",
            "/dev/shm/x",
            "/devices",
            "/dev-x",
            "/dev/shmx",
            "/proc/kcore",
        ] {
            let mut cfg = valid_config();
            cfg["linux"]["readonlyPaths"] = json!([p]);
            cfg["linux"]["maskedPaths"] = json!([p]);
            let bytes = serde_json::to_vec(&cfg).expect("json");
            let config = super::super::config::parse_config_bytes(&bytes)
                .unwrap_or_else(|e| panic!("parse {p}: {e:?}"));
            assert!(
                reject_protected_paths_over_implicit_dev(&config).is_ok(),
                "case {p}"
            );
        }
    }

    /// SEC-2（#2015）: 祖先判定は要素単位で、前方一致の取り違えをしない。
    #[test]
    fn sec2_is_same_or_ancestor_is_component_wise() {
        assert!(is_same_or_ancestor("/dev", "/dev"));
        assert!(is_same_or_ancestor("/dev", "/dev/pts"));
        assert!(is_same_or_ancestor("/", "/dev"));
        assert!(!is_same_or_ancestor("/de", "/dev"));
        assert!(!is_same_or_ancestor("/dev/pts", "/dev"));
        assert!(!is_same_or_ancestor("/dev/shmx", "/dev/shm"));
        assert!(!is_same_or_ancestor("/dev/shm/x", "/dev/shm"));
    }

    /// OCI-4・SEC-1: ホストパスの字句比較に入る拒否（bundle の祖先・保護パスとの重なり・状態ルート）。
    /// ホストの絶対パスが POSIX 形式であることを前提とするため Linux 限定（Windows はドライブ接頭辞を
    /// 字句正規化できず、macOS は rootfs の固定が未実装）。OS 非依存の判定は `tests/bind_mounts.rs` で照合する。
    #[cfg(target_os = "linux")]
    #[test]
    fn oci4_sec1_start_rejects_host_path_overlaps() {
        let tmp = std::env::temp_dir();
        let tmp_src = tmp
            .to_str()
            .expect("utf8 temp dir")
            .trim_end_matches('/')
            .to_owned();
        let forbidden = "mounts[0]: bind mount source is a forbidden host path";
        // 状態ルート（テストでは temp_dir）の子孫を元にしても拒否する（子孫は bundle の祖先判定では通る）。
        let state_child = format!("{tmp_src}/fandhe-state-child");
        let cases: Vec<(&str, Value, &str)> = vec![
            (
                "bundlesrc",
                with_mounts(json!([bind_json("/mnt", &tmp_src, &["bind"])])),
                forbidden,
            ),
            (
                "statechild",
                with_mounts(json!([bind_json("/mnt", &state_child, &["bind", "rw"])])),
                forbidden,
            ),
            (
                "protected",
                {
                    let mut c = with_mounts(json!([bind_json("/etc/secret", "/srv/x", &["bind"])]));
                    c["linux"]["readonlyPaths"] = json!(["/etc/secret"]);
                    c
                },
                "mounts[0]: bind mount destination overlaps a readonly or masked path",
            ),
        ];
        for (name, cfg, message) in cases {
            let err = start_rejected_after_rewrite(&format!("rej-host-{name}"), &cfg);
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "case {name}");
            assert_eq!(err.message(), message, "case {name}");
        }
    }

    /// SEC-1・OCI-4（#2063 の決定 (d)）: bundle・rootfs の配下の実在する元は受け、状態ルートの配下の実在する元は拒否する。
    /// `MemStateStore` の状態ルートは `temp_dir()` で bundle の祖先になるため使わず、bundle の兄弟の別ディレクトリを
    /// 状態ルートとして `build_spec` を直接呼ぶ。元は実在させ、実体照合（mountinfo）の段を通した結果を照合する。
    /// POSIX 形式のホストパスと rootfs の固定を前提とするため Linux 限定。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_oci4_start_bundle_rootfs_descendants_accepted_state_root_descendant_rejected() {
        let name = "decision-d";
        let (b, _store) = created(name);
        let state = Bundle::new(&format!("{name}-state"));
        let data = b.dir.join("data");
        let sub = b.dir.join("rootfs/sub");
        std::fs::create_dir(&data).expect("data");
        std::fs::create_dir(&sub).expect("sub");
        let data_s = data.to_str().expect("utf8").to_owned();
        let sub_s = sub.to_str().expect("utf8").to_owned();
        b.write_config(&with_mounts(json!([
            bind_json("/data", &data_s, &["bind", "rw"]),
            bind_json("/sub", &sub_s, &["bind"]),
        ])));
        let launcher = RecordingLauncher::new(false);
        let id = ContainerId::new(name).expect("id");
        let spec = build_spec(&b.dir, &id, launcher.as_ref(), Some(state.dir.as_path()))
            .expect("bundle and rootfs descendants are accepted");
        let got: Vec<_> = spec
            .bind_mounts()
            .mounts()
            .iter()
            .map(|m| {
                (
                    m.index(),
                    m.destination().as_str().to_owned(),
                    m.source().to_owned(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (0, "/data".to_owned(), data_s),
                (1, "/sub".to_owned(), sub_s)
            ]
        );

        // 状態ルートの配下に実在するディレクトリを元にすると拒否する。
        let ctr = state.dir.join("ctr");
        std::fs::create_dir(&ctr).expect("ctr");
        b.write_config(&with_mounts(json!([bind_json(
            "/ctr",
            ctr.to_str().expect("utf8"),
            &["bind"]
        )])));
        let err = build_spec(&b.dir, &id, launcher.as_ref(), Some(state.dir.as_path()))
            .expect_err("state root descendant is rejected");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "mounts[0]: bind mount source is a forbidden host path"
        );
    }

    /// GPU-2・SEC-1: launcher の CDI の mounts は `mounts[]` の後ろに足され、config の bind と同じ検査を受ける
    /// (状態ルートの配下を元にすると、足した位置の添字で拒否する)。
    #[cfg(target_os = "linux")]
    #[test]
    fn gpu2_start_appends_launcher_cdi_mounts_after_config_mounts() {
        let name = "cdi-mounts";
        let (b, _store) = created(name);
        let state = Bundle::new(&format!("{name}-state"));
        let data = b.dir.join("data");
        let cdi = b.dir.join("cdi");
        std::fs::create_dir(&data).expect("data");
        std::fs::create_dir(&cdi).expect("cdi");
        let data_s = data.to_str().expect("utf8").to_owned();
        let cdi_s = cdi.to_str().expect("utf8").to_owned();
        b.write_config(&with_mounts(json!([bind_json(
            "/data",
            &data_s,
            &["bind"]
        )])));
        let id = ContainerId::new(name).expect("id");
        let mount = |src: &Path| {
            super::super::OciMount::bind("/cdi", src, vec!["bind".into(), "ro".into()])
                .expect("cdi mount")
        };
        let launcher = RecordingLauncher::new(false);
        launcher.cdi_mounts.set(vec![mount(&cdi)]).expect("set");
        let spec = build_spec(&b.dir, &id, launcher.as_ref(), Some(state.dir.as_path()))
            .expect("cdi mounts are accepted");
        let got: Vec<_> = spec
            .bind_mounts()
            .mounts()
            .iter()
            .map(|m| {
                (
                    m.index(),
                    m.destination().as_str().to_owned(),
                    m.source().to_owned(),
                    m.read_only(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (0, "/data".to_owned(), data_s, false),
                (1, "/cdi".to_owned(), cdi_s, true)
            ]
        );

        let ctr = state.dir.join("ctr");
        std::fs::create_dir(&ctr).expect("ctr");
        let launcher = RecordingLauncher::new(false);
        launcher.cdi_mounts.set(vec![mount(&ctr)]).expect("set");
        let err = build_spec(&b.dir, &id, launcher.as_ref(), Some(state.dir.as_path()))
            .expect_err("state root descendant is rejected");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "mounts[1]: bind mount source is a forbidden host path"
        );
    }

    /// SEC-1・OCI-4（#1915）: 状態ルートを示せないストアでは bind mount つきの start を fail-closed で拒否する。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_start_rejects_bind_when_state_root_unknown() {
        let err = build_spec_with_state_root(
            "no-state-root",
            &with_mounts(json!([bind_json("/data", "/srv/data", &["bind"])])),
            None,
        )
        .expect_err("must fail");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "the state store root is unknown, so bind mounts cannot be checked"
        );
    }

    fn sysfs_json(dest: &str, opts: &[&str]) -> Value {
        json!({"destination": dest, "type": "sysfs", "source": "sysfs", "options": opts})
    }

    /// SEC-2・OCI-4（#2020）: 受けない sysfs の指定は ERR-2 の構造化エラーで拒否し、launcher は呼ばれない。
    #[test]
    fn sec2_oci4_start_rejects_invalid_sysfs() {
        let cases: Vec<(&str, Value, &str)> = vec![
            (
                "dest",
                with_mounts(json!([sysfs_json("/x", &["ro"])])),
                "mounts[0]: sysfs mount destination must be /sys",
            ),
            (
                "rw",
                with_mounts(json!([sysfs_json("/sys", &["rw"])])),
                "mounts[0]: sysfs mount option lifts a mandatory restriction",
            ),
            (
                "unknown",
                with_mounts(json!([sysfs_json("/sys", &["defaults"])])),
                "mounts[0]: unsupported sysfs mount option",
            ),
        ];
        for (name, cfg, message) in cases {
            let err = start_rejected_after_rewrite(&format!("rej-sysfs-{name}"), &cfg);
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "case {name}");
            assert_eq!(err.message(), message, "case {name}");
        }
    }

    /// SEC-2・OCI-4（#2020）: 正しい sysfs は launcher へ `spec.sysfs_mount()` として渡り、bind は空のまま。
    /// 成功する start は rootfs の固定（Linux 限定）を要するため Linux 限定。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec2_oci4_start_passes_sysfs_to_launcher() {
        let name = "sysfs-ok";
        let b = Bundle::new(name);
        b.write_config(&with_mounts(json!([sysfs_json(
            "/sys",
            &["nosuid", "noexec", "nodev", "ro"]
        )])));
        std::fs::create_dir(b.dir.join("rootfs")).expect("rootfs");
        let store = MemStateStore::new(None);
        create(&store, &OpRecorder::new(), &b.create_req(name)).expect("create");
        let launcher = RecordingLauncher::new(false);
        let record = run(&store, &launcher, name).expect("start");
        assert_eq!(record.status().state(), ContainerState::Running);
        let specs = launcher.specs.lock().expect("lock");
        let spec = specs.first().expect("spec");
        assert_eq!(spec.sysfs_mount().map(|s| s.index()), Some(0));
        assert!(spec.bind_mounts().is_empty());
    }

    /// OCI-4・OCI-5（#1915）: 検証を通った bind は launcher へ `spec.bind_mounts()` として渡り、
    /// Landlock の入力である `spec.config().mounts()` と同じ並び・宛先になる。
    /// 成功する start は rootfs の固定（Linux 限定）を要するため Linux 限定。
    #[cfg(target_os = "linux")]
    #[test]
    fn oci4_start_passes_validated_bind_mounts_to_launcher() {
        let name = "bind-ok";
        let b = Bundle::new(name);
        b.write_config(&with_mounts(json!([
            bind_json("/data", "/srv/data", &["bind", "rw"]),
            bind_json("/cache", "/srv/cache", &["rbind", "noexec"]),
        ])));
        std::fs::create_dir(b.dir.join("rootfs")).expect("rootfs");
        let store = MemStateStore::new(None);
        create(&store, &OpRecorder::new(), &b.create_req(name)).expect("create");
        let launcher = RecordingLauncher::new(false);
        let record = run(&store, &launcher, name).expect("start");
        assert_eq!(record.status().state(), ContainerState::Running);
        assert_eq!(launcher.calls(), 1);
        let specs = launcher.specs.lock().expect("lock");
        let spec = specs.first().expect("spec");
        let got: Vec<_> = spec
            .bind_mounts()
            .mounts()
            .iter()
            .map(|m| {
                (
                    m.index(),
                    m.destination().as_str().to_owned(),
                    m.source().to_owned(),
                    m.read_only(),
                    m.noexec(),
                    m.recursive(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    0,
                    "/data".to_owned(),
                    "/srv/data".to_owned(),
                    false,
                    false,
                    false
                ),
                (
                    1,
                    "/cache".to_owned(),
                    "/srv/cache".to_owned(),
                    false,
                    true,
                    true
                ),
            ]
        );
        let config_dests: Vec<_> = spec
            .config()
            .mounts()
            .iter()
            .map(|m| m.mount_destination().as_str().to_owned())
            .collect();
        assert_eq!(config_dests, ["/data", "/cache"]);
    }

    /// SEC-1（#2066）: start の段が状態ルートの inode の鎖（先頭が状態ルート自身）を固定して launcher へ渡す。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_start_pins_state_root_inode_chain() {
        use std::os::unix::fs::MetadataExt as _;
        let name = "bind-pin";
        let b = Bundle::new(name);
        b.write_config(&with_mounts(json!([bind_json(
            "/data",
            "/srv/data",
            &["bind", "rw"]
        )])));
        std::fs::create_dir(b.dir.join("rootfs")).expect("rootfs");
        let store = MemStateStore::new(None);
        create(&store, &OpRecorder::new(), &b.create_req(name)).expect("create");
        let launcher = RecordingLauncher::new(false);
        run(&store, &launcher, name).expect("start");
        let specs = launcher.specs.lock().expect("lock");
        let spec = specs.first().expect("spec");
        let meta = std::fs::metadata(std::env::temp_dir()).expect("state root");
        let first_state = spec
            .bind_mounts()
            .protected_roots()
            .iter()
            .find(|r| !r.is_containment_only())
            .expect("state root");
        assert_eq!(
            first_state.inode_chain().first(),
            Some(&(meta.dev(), meta.ino()))
        );
        assert!(first_state.inode_chain().len() >= 2);
        // 適用の段が辿り直すホスト側パス（#2129）。
        let real = std::fs::canonicalize(std::env::temp_dir()).expect("canonical");
        assert_eq!(first_state.chain_path(), real.to_str());
    }

    /// SEC-4（#1915）: 設定の検証での拒否は launcher の sink へ宛先のみで 1 件記録される。sink が無くても
    /// エラーは同じ。
    #[test]
    fn sec4_start_records_bind_rejection_to_launcher_audit_sink() {
        let cfg = with_mounts(json!([bind_json(
            "/mnt/x",
            "/secret-host-dir",
            &["bind", "suid"]
        )]));
        let (b, store) = created("rej-bind-audit");
        b.write_config(&cfg);
        let launcher = RecordingLauncher::new(false);
        let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(false));
        assert!(launcher.audit.set(Arc::clone(&sink)).is_ok());
        let err = run(&store, &launcher, "rej-bind-audit").expect_err("must fail");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(launcher.calls(), 0);
        let recs = sink.snapshot();
        assert_eq!(recs.len(), 1);
        let line = format!("{:?}", recs[0]);
        assert!(line.contains("/mnt/x"), "{line}");
        assert!(!line.contains("secret-host-dir"), "{line}");
        // sink 無し(既定)でも拒否の内容は同じ。
        let err2 = start_rejected_after_rewrite("rej-bind-nosink", &cfg);
        assert_eq!(err2.code(), err.code());
        assert_eq!(err2.message(), err.message());
    }

    /// SEC-4・OCI-4（#2594）: create 後に書き換えられた `mounts[].destination`（遡り・`/`・相対 `..`）の拒否は、
    /// launcher の拒否の記録先へ mount 層・`path` なしで 1 件記録される。sink が無くても code・message は同じ。
    #[test]
    fn sec4_start_records_destination_rejection_to_launcher_audit_sink() {
        for (i, dest) in ["/../..", "/", "run/../../.."].into_iter().enumerate() {
            let cfg = with_mounts(json!([bind_json(dest, "/srv/x", &["bind", "rw"])]));
            let name = format!("rej-dest-audit-{i}");
            let (b, store) = created(&name);
            b.write_config(&cfg);
            let launcher = RecordingLauncher::new(false);
            let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(false));
            assert!(launcher.audit.set(Arc::clone(&sink)).is_ok());
            let err = run(&store, &launcher, &name).expect_err("must fail");
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{dest}");
            assert_eq!(launcher.calls(), 0);
            let recs = sink.snapshot();
            assert_eq!(recs.len(), 1, "{dest}");
            assert_eq!(
                recs[0].container_id().map(|c| c.as_str()),
                Some(name.as_str())
            );
            assert!(
                matches!(
                    recs[0].event(),
                    crate::audit_log::AuditEvent::Mount {
                        path: None,
                        reason: None,
                        ..
                    }
                ),
                "{:?}",
                recs[0]
            );
            let err2 = start_rejected_after_rewrite(&format!("rej-dest-nosink-{i}"), &cfg);
            assert_eq!(err2.code(), err.code());
            assert_eq!(err2.message(), err.message());
        }
    }

    /// 検証後（`claim_inner_with_swap` の差し込み点）に rootfs を `swap` で差し替えて claim する。
    #[cfg(target_os = "linux")]
    fn claim_with_swap(
        name: &str,
        launcher: &Arc<RecordingLauncher>,
        swap: impl Fn(&Path),
    ) -> (TraitError, MemStateStore) {
        let (b, store) = created(name);
        let rootfs = b.dir.join("rootfs");
        let mut f = || swap(&rootfs);
        let err = claim_inner_with_swap(&store, launcher.as_ref(), &sid(name), Some(&mut f), false)
            .expect_err("must fail");
        (err, store)
    }

    /// SEC-4・SEC-1・#2623: 検証後に rootfs が symlink / 不在へ差し替えられた start は、launcher の拒否の記録先へ
    /// 層 `mount`・パスなし・理由コードつきで 1 件記録し、拒否の code・文言は記録先が無くても同じ。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec4_2623_start_pin_violation_records_one_mount_reason() {
        type Swap = fn(&Path);
        let cases: [(&str, Swap, &str); 2] = [
            (
                "pin-symlink",
                |rootfs| {
                    std::fs::remove_dir(rootfs).expect("rmdir");
                    std::os::unix::fs::symlink("/", rootfs).expect("symlink");
                },
                "path_symlink_or_not_directory",
            ),
            (
                "pin-missing",
                |rootfs| std::fs::remove_dir(rootfs).expect("rmdir"),
                "path_missing",
            ),
        ];
        for (name, swap, reason) in cases {
            let launcher = RecordingLauncher::new(false);
            let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(false));
            assert!(launcher.audit.set(Arc::clone(&sink)).is_ok());
            let (err, store) = claim_with_swap(name, &launcher, swap);
            assert_eq!(err.code(), ErrorCode::PermissionDenied, "{name}");
            assert_eq!(err.message(), "rootfs changed after validation", "{name}");
            assert_eq!(launcher.calls(), 0);
            let recs = sink.snapshot();
            assert_eq!(recs.len(), 1, "{name}");
            assert_eq!(
                recs[0].container_id().map(|c| c.as_str()),
                Some(name),
                "{name}"
            );
            match recs[0].event() {
                crate::audit_log::AuditEvent::Mount {
                    path: None,
                    reason: Some(r),
                } => assert_eq!(r.as_str(), reason, "{name}"),
                other => panic!("unexpected event: {other:?}"),
            }
            let got = store
                .get(&GetStateRequest::new(ContainerId::new(name).expect("id")))
                .expect("stored");
            assert_eq!(got.status().state(), ContainerState::Created);

            // 記録先が無い launcher でも拒否の内容は同じ（記録の有無で結果を変えない）。
            let plain = RecordingLauncher::new(false);
            let (err2, _store2) = claim_with_swap(&format!("{name}-nosink"), &plain, swap);
            assert_eq!(err2.code(), err.code());
            assert_eq!(err2.message(), err.message());
        }
    }

    /// SEC-4・SEC-1・#2623: 記録先が失敗しても拒否の code・文言は変わらない（fail-closed）。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec4_2623_start_pin_violation_sink_failure_keeps_rejection() {
        let launcher = RecordingLauncher::new(false);
        let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(true));
        assert!(launcher.audit.set(Arc::clone(&sink)).is_ok());
        let (err, _store) = claim_with_swap("pin-sink-fail", &launcher, |rootfs| {
            std::fs::remove_dir(rootfs).expect("rmdir");
        });
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert_eq!(err.message(), "rootfs changed after validation");
        assert!(sink.snapshot().is_empty());
        assert_eq!(launcher.calls(), 0);
    }

    /// SEC-4・#2623: 違反を伴わない成功（差し替えなし）は記録 0 件。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec4_2623_start_without_pin_violation_records_nothing() {
        let (_b, store) = created("pin-none");
        let launcher = RecordingLauncher::new(false);
        let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(false));
        assert!(launcher.audit.set(Arc::clone(&sink)).is_ok());
        let mut noop = || {};
        let claimed = claim_inner_with_swap(
            &store,
            launcher.as_ref(),
            &sid("pin-none"),
            Some(&mut noop),
            false,
        );
        assert!(claimed.is_ok());
        assert!(sink.snapshot().is_empty());
    }

    /// REPAIR-5: 状態更新に失敗したら起動済みプロセスをちょうど 1 回 terminate し、元のエラーを返す。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair5_start_terminates_process_when_state_update_fails() {
        let b = Bundle::new("upd-fail");
        b.write_config(&valid_config());
        std::fs::create_dir(b.dir.join("rootfs")).expect("rootfs");
        let store = MemStateStore::new(Some(1));
        create(&store, &OpRecorder::new(), &b.create_req("upd-fail")).expect("create");
        let launcher = RecordingLauncher::new(false);
        let err = run(&store, &launcher, "upd-fail").expect_err("fail");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(launcher.calls(), 1);
        assert_eq!(launcher.terminations(), 1);
    }

    /// 試験用の分離の記録(`/` が `(dev, ino)`・Landlock は rootfs のルール 1 件)。
    #[cfg(target_os = "linux")]
    fn iso_record(dev: u64, ino: u64) -> crate::launch_isolation::LaunchIsolationRecord {
        use crate::launch_isolation::{
            LaunchIsolationRecord, RecordedLandlock, RecordedRule, RecordedTarget, RootIdentity,
        };
        let landlock =
            RecordedLandlock::new(0x3f, vec![RecordedRule::new(RecordedTarget::Root, 0x0f)])
                .expect("landlock");
        LaunchIsolationRecord::from_parts(RootIdentity::new(dev, ino), landlock)
    }

    /// SUP-6(#2007): ハンドルが持つ分離の記録は、Running の更新と同じ update で状態へ載る。
    #[cfg(target_os = "linux")]
    #[test]
    fn sup6_running_record_carries_launch_isolation() {
        let (_b, store) = created("iso-carry");
        let launcher = RecordingLauncher::new(false);
        launcher.set_isolation(iso_record(7, 11));
        let record = run(&store, &launcher, "iso-carry").expect("start");
        let got = record.launch_isolation().expect("recorded");
        assert_eq!(got.root().dev(), 7);
        assert_eq!(got.root().ino(), 11);
        assert!(got == &iso_record(7, 11));
        let stored = store
            .get(&GetStateRequest::new(
                ContainerId::new("iso-carry").expect("id"),
            ))
            .expect("get");
        assert!(stored.launch_isolation() == Some(&iso_record(7, 11)));
    }

    /// SUP-12・CLI-1(#2713): ハンドルが持つ rlimit 集合は、Running の更新と同じ update で状態へ載る。
    #[cfg(target_os = "linux")]
    #[test]
    fn sup12_running_record_carries_launch_rlimits() {
        use crate::rlimits::{Rlimit, RlimitKind, Rlimits};
        let (_b, store) = created("rl-carry");
        let launcher = RecordingLauncher::new(false);
        let set = Rlimits::new(vec![
            Rlimit::new(RlimitKind::Nofile, 1024, 2048).expect("rlimit"),
        ])
        .expect("rlimits");
        *launcher.rlimits.lock().unwrap() = Some(set.clone());
        let record = run(&store, &launcher, "rl-carry").expect("start");
        assert_eq!(record.rlimits(), Some(&set));
        let (_b2, store2) = created("rl-none");
        let none = run(&store2, &RecordingLauncher::new(false), "rl-none").expect("start");
        assert!(none.rlimits().is_none());
    }

    /// SUP-6: 記録を持たないハンドルでは、分離の記録は付かない。
    #[cfg(target_os = "linux")]
    #[test]
    fn sup6_running_record_without_launch_isolation_is_unchanged() {
        let (_b, store) = created("iso-none");
        let launcher = RecordingLauncher::new(false);
        let record = run(&store, &launcher, "iso-none").expect("start");
        assert!(record.launch_isolation().is_none());
    }

    /// SEC-1・SUP-6(#2007): Running の更新に失敗したら Created へ戻り、分離の記録も残らない。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_failed_running_write_leaves_no_launch_isolation() {
        let b = Bundle::new("iso-upd-fail");
        b.write_config(&valid_config());
        std::fs::create_dir(b.dir.join("rootfs")).expect("rootfs");
        let store = MemStateStore::new(Some(1));
        create(&store, &OpRecorder::new(), &b.create_req("iso-upd-fail")).expect("create");
        let launcher = RecordingLauncher::new(false);
        launcher.set_isolation(iso_record(7, 11));
        let err = run(&store, &launcher, "iso-upd-fail").expect_err("fail");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(launcher.terminations(), 1);
        let stored = store
            .get(&GetStateRequest::new(
                ContainerId::new("iso-upd-fail").expect("id"),
            ))
            .expect("get");
        assert!(stored.launch_isolation().is_none());
    }

    /// SEC-5: user namespace が無い config（ホスト root での起動になる）は PermissionDenied で拒否する。
    #[test]
    fn sec5_start_rejects_missing_user_namespace() {
        let mut cfg = valid_config();
        cfg["linux"]["namespaces"] = json!([{"type": "pid"}, {"type": "mount"}]);
        let err = start_rejected_after_rewrite("no-userns", &cfg);
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert_eq!(err.message(), "a user namespace is required (SEC-5)");
    }

    /// CORE-2: 同一 ID の start が進行中なら二重に launch せず FailedPrecondition を返す。
    #[cfg(target_os = "linux")]
    #[test]
    fn core2_start_rejects_concurrent_start_of_same_id() {
        let (_b, store) = created("concurrent");
        let launcher = RecordingLauncher::new(false);
        let id = ContainerId::new("concurrent").expect("id");
        let guard = StartReservation::acquire(&id).expect("reserve");
        let err = run(&store, &launcher, "concurrent").expect_err("busy");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(launcher.calls(), 0);
        drop(guard);
        run(&store, &launcher, "concurrent").expect("after release");
        assert_eq!(launcher.calls(), 1);
    }

    /// 未回収レジストリから `pid` のハンドルだけを引き取る。レジストリは並行テストで共有されるため、
    /// 取り出しと残りの書き戻しを 1 回のロックの中で行い、他のテストから一時的に空に見えないようにする。
    #[cfg(target_os = "linux")]
    fn take_unreaped_pid(pid: u32) -> Vec<Box<dyn LaunchedProcess>> {
        let mut registry = UNREAPED.lock().unwrap_or_else(PoisonError::into_inner);
        let (mine, others): (Vec<_>, Vec<_>) = std::mem::take(&mut *registry)
            .into_iter()
            .partition(|p| p.pid().get() == pid);
        *registry = others;
        mine
    }

    /// REPAIR-5・CORE-1: 状態更新と terminate の両方に失敗したら、終了失敗を Internal で伝え、回収を
    /// 確認できなかったハンドルは捨てずに未回収レジストリへ残す（監視側が引き取って再試行できる）。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair5_start_reports_terminate_failure() {
        let b = Bundle::new("term-fail");
        b.write_config(&valid_config());
        std::fs::create_dir(b.dir.join("rootfs")).expect("rootfs");
        let store = MemStateStore::new(Some(1));
        create(&store, &OpRecorder::new(), &b.create_req("term-fail")).expect("create");
        let launcher = RecordingLauncher::new(false);
        launcher.pid.store(5101, Ordering::SeqCst);
        launcher.fail_terminate.store(true, Ordering::SeqCst);
        let err = run(&store, &launcher, "term-fail").expect_err("fail");
        assert_eq!(err.code(), ErrorCode::Internal);
        assert_eq!(launcher.terminations(), 1);
        let kept = take_unreaped_pid(5101);
        assert_eq!(kept.len(), 1);
        // 引き取った監視側は同じハンドルで再試行できる（模擬プロセスは terminate 済みとして終了扱い）。
        let handle = kept.into_iter().next().expect("handle");
        assert_eq!(
            handle.wait(Duration::ZERO).expect("wait"),
            Some(ProcessExit::Signaled(9))
        );
        assert_eq!(take_unreaped_pid(5101).len(), 0);
    }

    /// REPAIR-5・CORE-1: 上限を超えて返った launch の後始末で terminate が失敗しても、ハンドルは未回収
    /// レジストリへ残る。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair5_late_launch_keeps_unreaped_handle() {
        let (_b, store) = created("late-unreaped");
        let launcher = RecordingLauncher::new(false);
        launcher.pid.store(5102, Ordering::SeqCst);
        launcher.fail_terminate.store(true, Ordering::SeqCst);
        launcher.gate.set_open(false);
        let err = start(
            &store,
            &OpRecorder::new(),
            &dynl(&launcher),
            &sid("late-unreaped"),
            &short_timeouts(),
        )
        .expect_err("must time out");
        assert_eq!(err.code(), ErrorCode::Timeout);
        launcher.gate.set_open(true);
        let kept = Mutex::new(Vec::new());
        assert!(eventually(Duration::from_secs(10), || {
            let mut got = kept.lock().expect("lock");
            got.extend(take_unreaped_pid(5102));
            got.len() == 1
        }));
        assert_eq!(launcher.terminations(), 1);
    }

    /// OCI-4: launcher 失敗はそのまま返り、状態は Created のまま。
    #[cfg(target_os = "linux")]
    #[test]
    fn oci4_start_propagates_launcher_error_without_state_change() {
        let (_b, store) = created("launch-fail");
        let launcher = RecordingLauncher::new(true);
        let err = run(&store, &launcher, "launch-fail").expect_err("fail");
        assert_eq!(err.code(), ErrorCode::Internal);
        let got = store
            .get(&GetStateRequest::new(
                ContainerId::new("launch-fail").expect("id"),
            ))
            .expect("stored");
        assert_eq!(got.status().state(), ContainerState::Created);
        assert_eq!(launcher.terminations(), 0);
    }

    /// REPAIR-4: 成功・失敗が `start` 操作名で 1 件ずつ記録される。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair4_start_records_success_and_failure() {
        let (_b, store) = created("rec");
        let launcher = RecordingLauncher::new(false);
        let rec = OpRecorder::new();
        let started = start(
            &store,
            &rec,
            &dynl(&launcher),
            &sid("rec"),
            &StartTimeouts::default(),
        )
        .expect("first");
        assert_eq!(started.record().status().state(), ContainerState::Running);
        start(
            &store,
            &rec,
            &dynl(&launcher),
            &sid("rec"),
            &StartTimeouts::default(),
        )
        .expect_err("second");
        let stats = rec
            .snapshot_op(&OpName::new("start").expect("name"))
            .expect("recorded");
        assert_eq!(stats.success(), 1);
        assert_eq!(stats.failure(), 1);
        assert!(stats.latency().is_some());
    }

    /// SEC-1・CORE-1: PID・mount・UTS・IPC namespace のいずれかが欠けた config は拒否する（UTS は
    /// hostname 指定が無くても必須）。
    #[test]
    fn sec1_start_rejects_incomplete_namespace_sets() {
        let cases: Vec<(&str, Value, &str)> = vec![
            (
                "userns-only",
                json!([{"type": "user"}, {"type": "uts"}, {"type": "ipc"}]),
                "the PID and mount namespaces are required",
            ),
            (
                "no-mount",
                json!([{"type": "pid"}, {"type": "user"}, {"type": "uts"}, {"type": "ipc"}]),
                "the PID and mount namespaces are required",
            ),
            (
                "no-uts",
                json!([{"type": "pid"}, {"type": "mount"}, {"type": "user"}, {"type": "ipc"}]),
                "the UTS namespace is required",
            ),
            (
                "no-ipc",
                json!([{"type": "pid"}, {"type": "mount"}, {"type": "user"}, {"type": "uts"}]),
                "the IPC namespace is required",
            ),
        ];
        for (name, namespaces, message) in cases {
            let mut cfg = valid_config();
            cfg["linux"]["namespaces"] = namespaces;
            let err = start_rejected_after_rewrite(&format!("ns-{name}"), &cfg);
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "case {name}");
            assert_eq!(err.message(), message, "case {name}");
        }
        // hostname 指定が無くても UTS namespace の欠落は拒否する。
        let mut cfg = valid_config();
        cfg.as_object_mut().expect("object").remove("hostname");
        cfg["linux"]["namespaces"] =
            json!([{"type": "pid"}, {"type": "mount"}, {"type": "user"}, {"type": "ipc"}]);
        let err = start_rejected_after_rewrite("ns-no-uts-no-hostname", &cfg);
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(err.message(), "the UTS namespace is required");
    }

    /// CRI-2・CORE-3（#2670）: IPC 系の `linux.sysctl` は start を通り、launcher の `spec.config()` に検証済みで渡る。
    #[cfg(target_os = "linux")]
    #[test]
    fn cri2_start_passes_ipc_sysctls_to_launcher() {
        let name = "sysctl-ipc";
        let b = Bundle::new(name);
        let mut cfg = valid_config();
        cfg["linux"]["sysctl"] =
            json!({"kernel.shmmax": "68719476736", "kernel.sem": "250 32000 32 128"});
        b.write_config(&cfg);
        std::fs::create_dir(b.dir.join("rootfs")).expect("rootfs");
        let store = MemStateStore::new(None);
        create(&store, &OpRecorder::new(), &b.create_req(name)).expect("create");
        let launcher = RecordingLauncher::new(false);
        run(&store, &launcher, name).expect("start");
        let specs = launcher.specs.lock().expect("lock");
        let got: Vec<(&str, &str)> = specs
            .first()
            .expect("spec")
            .config()
            .sysctls()
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("kernel.sem", "250 32000 32 128"),
                ("kernel.shmmax", "68719476736")
            ]
        );
    }

    /// 指定のモードで start を試み、拒否されたときの誤りを返す(launcher 0 回・記録は Created のまま)。
    fn start_rejected_with_mode(
        name: &str,
        cfg: &Value,
        mode: super::super::network_mode::LaunchNetworkMode,
    ) -> OciRuntimeError {
        let (b, store) = created(name);
        b.write_config(cfg);
        let launcher = RecordingLauncher::new(false);
        launcher.set_network_mode(mode);
        let err = run(&store, &launcher, name).expect_err("must fail");
        assert_eq!(launcher.calls(), 0);
        let got = store
            .get(&GetStateRequest::new(ContainerId::new(name).expect("id")))
            .expect("stored");
        assert_eq!(got.status().state(), ContainerState::Created);
        err
    }

    /// `JoinPinned` と参加先 `target` で start を試み、拒否されたときの誤りと launcher の記録先を返す
    /// (launcher 0 回・記録は Created のまま)。`target` が `None` なら参加先を持たせない。
    fn start_rejected_pinned(
        name: &str,
        cfg: &Value,
        target: Option<super::super::NetnsJoinTarget>,
    ) -> (
        OciRuntimeError,
        Arc<crate::audit_log::mount::tests::VecSink>,
    ) {
        let (b, store) = created(name);
        b.write_config(cfg);
        let launcher = RecordingLauncher::new(false);
        launcher.set_network_mode(super::super::network_mode::LaunchNetworkMode::JoinPinned);
        if let Some(target) = target {
            assert!(launcher.netns_target.set(target).is_ok());
        }
        let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(false));
        assert!(launcher.audit.set(Arc::clone(&sink)).is_ok());
        let err = run(&store, &launcher, name).expect_err("must fail");
        assert_eq!(launcher.calls(), 0);
        let got = store
            .get(&GetStateRequest::new(ContainerId::new(name).expect("id")))
            .expect("stored");
        assert_eq!(got.status().state(), ContainerState::Created);
        (err, sink)
    }

    #[cfg(target_os = "linux")]
    fn pinned_target(dir: &Path, name: &str) -> super::super::NetnsJoinTarget {
        super::super::NetnsJoinTarget::new(dir.to_path_buf(), dir.join(name), 5, 4_026_532_008)
            .expect("target")
    }

    /// NET-1・SEC-1（#3069）: `JoinPinned` と参加先は対でしか成り立たない。モードだけ・参加先だけは、予約の前に固定文言の
    /// `InvalidArgument` で拒否する(転送漏れで黙って縮退しない)。
    #[test]
    fn net1_sec1_3069_start_rejects_unpaired_pinned_join() {
        use super::super::network_mode::LaunchNetworkMode;
        let message = "the pinned network join mode and its join target must be given together";
        let cfg = valid_config();
        let (err, sink) = start_rejected_pinned("pinned-no-target", &cfg, None);
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(err.message(), message);
        assert!(sink.snapshot().is_empty());
        // 参加先だけ(モードは `FromConfig`)。
        let (b, store) = created("pinned-target-only");
        b.write_config(&cfg);
        let launcher = RecordingLauncher::new(false);
        launcher.set_network_mode(LaunchNetworkMode::FromConfig);
        // 参加先は Linux のパス(`/` 区切り)で検査されるため、ホストの一時ディレクトリではなく固定のリテラルにする
        // (Windows の `C:\...` は字句検査で落ちる)。拒否は参加先の実在より前なので実在は要らない。
        let target = super::super::NetnsJoinTarget::new(
            "/run/n".into(),
            "/run/n/pin".into(),
            5,
            4_026_532_008,
        )
        .expect("target");
        assert!(launcher.netns_target.set(target).is_ok());
        let err = run(&store, &launcher, "pinned-target-only").expect_err("must fail");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(err.message(), message);
        assert_eq!(launcher.calls(), 0);
    }

    /// NET-1・SEC-1（#3069）: pod の namespace join(user・ipc の path)と `JoinPinned` の併用、`JoinPinned` と
    /// network の path 付きエントリ、`JoinPinned` での `net.*` の sysctl は、pin の前に `InvalidArgument` で拒否する。
    #[test]
    fn net1_sec1_3069_start_rejects_conflicting_pinned_join_configs() {
        let dummy = |name: &str| {
            super::super::NetnsJoinTarget::new(
                "/run/n".into(),
                format!("/run/n/{name}").into(),
                5,
                1,
            )
            .expect("target")
        };
        let mut pod = valid_config();
        pod["linux"]["namespaces"] = json!([
            {"type": "pid"}, {"type": "mount"}, {"type": "uts"},
            {"type": "ipc", "path": "/proc/self/ns/ipc"},
            {"type": "user", "path": "/proc/self/ns/user"}
        ]);
        let (err, sink) = start_rejected_pinned("pinned-pod", &pod, Some(dummy("a")));
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "a pod namespace join cannot be combined with a pinned network namespace join"
        );
        assert!(sink.snapshot().is_empty());

        let path_cfg = with_network_entry(json!({"type": "network", "path": "/run/netns/x"}));
        let (err, _) = start_rejected_pinned("pinned-path", &path_cfg, Some(dummy("b")));
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "the network mode conflicts with a linux.namespaces network path"
        );

        let mut sysctl = with_network_entry(json!({"type": "network"}));
        sysctl["linux"]["sysctl"] = json!({"net.ipv4.ip_forward": "1"});
        let (err, _) = start_rejected_pinned("pinned-sysctl", &sysctl, Some(dummy("c")));
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "linux.sysctl net.* cannot be applied to a pinned network namespace"
        );
    }

    /// SEC-4・NET-1・SEC-1（#3069）: 参加先の素性検査による拒否は、launcher の拒否の記録先へ `netns_join` 層・閉じた語彙の
    /// 結果・コンテナ ID つき 1 件記録され、パスは載らない。不在の参加先は素性検査ではなく記録しない。
    #[cfg(target_os = "linux")]
    #[test]
    fn net1_sec1_3069_start_records_pinned_join_rejection_to_audit_sink() {
        let cfg = valid_config();
        let name = "pinned-audit";
        let (b, store) = created(name);
        b.write_config(&cfg);
        std::fs::write(b.dir.join("plain-pin"), b"x").expect("write");
        let launcher = RecordingLauncher::new(false);
        launcher.set_network_mode(super::super::network_mode::LaunchNetworkMode::JoinPinned);
        assert!(
            launcher
                .netns_target
                .set(pinned_target(&b.dir, "plain-pin"))
                .is_ok()
        );
        let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(false));
        assert!(launcher.audit.set(Arc::clone(&sink)).is_ok());
        let err = run(&store, &launcher, name).expect_err("must fail");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(launcher.calls(), 0);
        let recs = sink.snapshot();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].layer(), crate::audit_log::AuditLayer::NetnsJoin);
        assert_eq!(
            recs[0].reason().map(crate::audit_log::AuditReason::as_str),
            Some("netns_join_not_namespace_file")
        );
        assert_eq!(recs[0].path(), None);
        assert_eq!(recs[0].container_id().map(ContainerId::as_str), Some(name));
        let line = format!("{:?}", recs[0]);
        assert!(!line.contains("plain-pin"), "{line}");
        let got = store
            .get(&GetStateRequest::new(ContainerId::new(name).expect("id")))
            .expect("stored");
        assert_eq!(got.status().state(), ContainerState::Created);

        // 不在は記録しない。
        let (err, sink) = start_rejected_pinned_in(&b, "pinned-audit-absent", &cfg, "absent");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert!(sink.snapshot().is_empty());
    }

    /// NET-1・SEC-1・CORE-2（#3074）: 参加先を起動前に渡す経路（`claim_start`・`start`）は、所有ロックと予約より前に固定する。
    /// 固定の失敗は code・文言・監査が決まっていて、状態は 1 度も更新されない（revision も変わらない）。
    #[cfg(target_os = "linux")]
    #[test]
    fn net1_sec1_3074_early_pin_failure_precedes_lock_and_reservation() {
        let cases = [
            (
                "early-plain",
                "plain-pin",
                ErrorCode::InvalidArgument,
                "the netns join path is not a namespace file",
                1,
            ),
            (
                "early-absent",
                "absent",
                ErrorCode::FailedPrecondition,
                "the netns join path cannot be opened",
                0,
            ),
        ];
        for (name, entry, code, message, audited) in cases {
            let (b, store) = created(name);
            std::fs::write(b.dir.join("plain-pin"), b"x").expect("write");
            let launcher = RecordingLauncher::new(false);
            launcher.set_network_mode(super::super::network_mode::LaunchNetworkMode::JoinPinned);
            assert!(
                launcher
                    .netns_target
                    .set(pinned_target(&b.dir, entry))
                    .is_ok()
            );
            let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(false));
            assert!(launcher.audit.set(Arc::clone(&sink)).is_ok());
            let id = ContainerId::new(name).expect("id");
            let before = store.get(&GetStateRequest::new(id.clone())).expect("get");
            // 所有ロックを別の持ち主が握っていても、返るのは固定の失敗（ロックより前に固定する）。
            let held = BundleLock::acquire(&b.dir).expect("hold the bundle lock");
            let by_claim = claim_start(&store, launcher.as_ref(), &sid(name)).expect_err("claim");
            let by_start = run(&store, &launcher, name).expect_err("start");
            drop(held);
            for err in [by_claim, by_start] {
                assert_eq!((err.code(), err.message()), (code, message), "{name}");
            }
            assert_eq!(sink.snapshot().len(), audited * 2, "{name}");
            assert_eq!(launcher.calls(), 0, "{name}");
            assert_eq!(store.update_calls.load(Ordering::SeqCst), 0, "{name}");
            let after = store.get(&GetStateRequest::new(id)).expect("get");
            assert_eq!(after.revision(), before.revision(), "{name}");
            assert_eq!(after.status().state(), ContainerState::Created, "{name}");
        }
    }

    /// 参加先を後から渡す起動の模擬 launcher（モードは `JoinPinned`・参加先なし）と、その監査の記録先。
    fn awaiting_launcher(
        fail: bool,
    ) -> (
        Arc<RecordingLauncher>,
        Arc<crate::audit_log::mount::tests::VecSink>,
    ) {
        let launcher = RecordingLauncher::new(fail);
        launcher.set_network_mode(super::super::network_mode::LaunchNetworkMode::JoinPinned);
        let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(false));
        assert!(launcher.audit.set(Arc::clone(&sink)).is_ok());
        (launcher, sink)
    }

    /// 予約（Running・pid なし）が残り、同じ ID の並行の start が断られることを確かめる。
    #[cfg(target_os = "linux")]
    fn assert_still_claimed(store: &MemStateStore, name: &str) {
        let got = store
            .get(&GetStateRequest::new(ContainerId::new(name).expect("id")))
            .expect("stored");
        assert_eq!(got.status().state(), ContainerState::Running, "{name}");
        assert_eq!(got.status().pid(), None, "{name}");
        let other = RecordingLauncher::new(false);
        let err = run(store, &other, name).expect_err("concurrent start");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition, "{name}");
        assert_eq!(other.calls(), 0, "{name}");
    }

    /// 予約し、参加先を固定済みにする（実際の init 所有の netns は root が要るため、検証を通さない fd で代える）。
    #[cfg(target_os = "linux")]
    fn claimed_and_pinned(
        store: &MemStateStore,
        launcher: &RecordingLauncher,
        name: &str,
    ) -> ClaimedNetnsStart {
        let mut claimed = claim_start_awaiting_netns(store, launcher, &sid(name)).expect("claim");
        let fd = std::fs::File::open("/proc/self/ns/net")
            .expect("open")
            .into();
        let spec = claimed.0.spec.clone();
        claimed.0.spec = spec.with_pinned_netns(Some(PinnedNetnsJoin::for_test(fd)));
        claimed
    }

    /// NET-1・CORE-2・SEC-1・SEC-4（#3074）: 参加先なしで予約し、後からの固定が失敗しても予約は握ったまま。
    /// 拒否と監査は予約の前の固定と同じ。参加先なしの launch は launcher を呼ばずに断り、release で Created へ戻る。
    #[cfg(target_os = "linux")]
    #[test]
    fn net1_core2_3074_failed_pin_after_claim_keeps_the_reservation() {
        let name = "await-pin-fail";
        let (b, store) = created(name);
        std::fs::write(b.dir.join("plain-pin"), b"x").expect("write");
        let (launcher, sink) = awaiting_launcher(false);
        let mut claimed =
            claim_start_awaiting_netns(&store, launcher.as_ref(), &sid(name)).expect("claim");
        assert_still_claimed(&store, name);
        assert!(sink.snapshot().is_empty());

        let err = claimed
            .pin_netns_join(launcher.as_ref(), &pinned_target(&b.dir, "plain-pin"))
            .expect_err("not a namespace file");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(err.message(), "the netns join path is not a namespace file");
        let recs = sink.snapshot();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].layer(), crate::audit_log::AuditLayer::NetnsJoin);
        assert_eq!(
            recs[0].reason().map(crate::audit_log::AuditReason::as_str),
            Some("netns_join_not_namespace_file")
        );
        assert_eq!(recs[0].container_id().map(ContainerId::as_str), Some(name));
        let err = claimed
            .pin_netns_join(launcher.as_ref(), &pinned_target(&b.dir, "absent"))
            .expect_err("absent");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(sink.snapshot().len(), 1);
        assert_still_claimed(&store, name);

        let failure = claimed
            .launch(
                &store,
                &OpRecorder::new(),
                &dynl(&launcher),
                &StartTimeouts::default(),
            )
            .expect_err("not pinned");
        assert_eq!(failure.error.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            failure.error.message(),
            "the network namespace to join is not pinned yet"
        );
        assert_eq!(launcher.calls(), 0);
        assert_still_claimed(&store, name);
        let claim = failure.claim.expect("the reservation is handed back");
        claim.release(&store).expect("release");
        assert_eq!(state_of(&store, name), ContainerState::Created);
    }

    /// NET-1・SEC-1（#3074）: 参加先を待つ予約は、`JoinPinned` でない・参加先を既に持つ launcher と、`JoinPinned` と
    /// 衝突する config を、状態を更新する前に拒否する。
    #[test]
    fn net1_sec1_3074_awaiting_claim_rejects_conflicts_before_the_reservation() {
        use super::super::network_mode::LaunchNetworkMode;
        let unpaired = "a start awaiting a network namespace requires the pinned network join mode without a join target";
        let target = || {
            super::super::NetnsJoinTarget::new("/run/n".into(), "/run/n/a".into(), 5, 1)
                .expect("target")
        };
        let mut pod = valid_config();
        pod["linux"]["namespaces"] = json!([
            {"type": "pid"}, {"type": "mount"}, {"type": "uts"},
            {"type": "ipc", "path": "/proc/self/ns/ipc"},
            {"type": "user", "path": "/proc/self/ns/user"}
        ]);
        let mut sysctl = with_network_entry(json!({"type": "network"}));
        sysctl["linux"]["sysctl"] = json!({"net.ipv4.ip_forward": "1"});
        let (pinned, from_config) = (LaunchNetworkMode::JoinPinned, LaunchNetworkMode::FromConfig);
        let cases = [
            ("await-mode", from_config, false, valid_config(), unpaired),
            ("await-target", pinned, true, valid_config(), unpaired),
            (
                "await-pod",
                pinned,
                false,
                pod,
                "a pod namespace join cannot be combined with a pinned network namespace join",
            ),
            (
                "await-path",
                pinned,
                false,
                with_network_entry(json!({"type": "network", "path": "/run/netns/x"})),
                "the network mode conflicts with a linux.namespaces network path",
            ),
            (
                "await-sysctl",
                pinned,
                false,
                sysctl,
                "linux.sysctl net.* cannot be applied to a pinned network namespace",
            ),
        ];
        for (name, mode, has_target, cfg, message) in cases {
            let (b, store) = created(name);
            b.write_config(&cfg);
            let (launcher, sink) = awaiting_launcher(false);
            launcher.set_network_mode(mode);
            if has_target {
                assert!(launcher.netns_target.set(target()).is_ok());
            }
            let err = claim_start_awaiting_netns(&store, launcher.as_ref(), &sid(name))
                .expect_err("must fail");
            assert_eq!(
                (err.code(), err.message()),
                (ErrorCode::InvalidArgument, message),
                "{name}"
            );
            assert!(sink.snapshot().is_empty(), "{name}");
            assert_eq!(store.update_calls.load(Ordering::SeqCst), 0, "{name}");
        }
    }

    /// NET-1・CORE-3（#3074）: 予約の後で固定した参加先が launcher へ渡り Running へ進む。固定は 1 回だけ。
    #[cfg(target_os = "linux")]
    #[test]
    fn net1_core3_3074_launch_after_pin_hands_the_netns_to_the_launcher() {
        let name = "await-ok";
        let (b, store) = created(name);
        let (launcher, sink) = awaiting_launcher(false);
        let mut claimed = claimed_and_pinned(&store, &launcher, name);
        let want = claimed.0.spec.pinned_netns().cloned();
        let err = claimed
            .pin_netns_join(launcher.as_ref(), &pinned_target(&b.dir, "absent"))
            .expect_err("already pinned");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "the network namespace to join is already pinned"
        );
        assert!(sink.snapshot().is_empty());
        let recorder = OpRecorder::new();
        let started = claimed
            .launch(
                &store,
                &recorder,
                &dynl(&launcher),
                &StartTimeouts::default(),
            )
            .expect("launch");
        assert_eq!(started.record().status().state(), ContainerState::Running);
        assert_eq!(started.record().status().pid().map(|p| p.get()), Some(4242));
        let specs = launcher.specs.lock().expect("lock");
        assert_eq!(specs.len(), 1);
        assert!(want.is_some());
        assert_eq!(specs[0].pinned_netns().cloned(), want);
        assert_eq!(specs[0].network(), EffectiveNetwork::PinnedJoined);
        assert_eq!(recorder.snapshot().len(), 1);
    }

    /// NET-1・CORE-2（#3074）: プロセスが残らない失敗（launch の失敗・Running の記録の失敗）では予約を握ったまま返り、
    /// 呼び出し元が detach する間の並行の start は断られる。release で Created へ戻る。
    #[cfg(target_os = "linux")]
    #[test]
    fn net1_core2_3074_launch_failure_hands_the_reservation_back() {
        for (name, fail_launch, self_bounded, terminated) in [
            ("await-fail", true, false, 0),
            ("await-fail-self", true, true, 0),
            ("await-record", false, false, 1),
        ] {
            let b = Bundle::new(name);
            b.write_config(&valid_config());
            std::fs::create_dir(b.dir.join("rootfs")).expect("rootfs");
            // 0 回目の更新は予約、1 回目は Running の記録（launch が成功した場合）か release。
            let store = MemStateStore::new((!fail_launch).then_some(1));
            create(&store, &OpRecorder::new(), &b.create_req(name)).expect("create");
            let (launcher, _sink) = awaiting_launcher(fail_launch);
            launcher.self_bounded.store(self_bounded, Ordering::SeqCst);
            let failure = claimed_and_pinned(&store, &launcher, name)
                .launch(
                    &store,
                    &OpRecorder::new(),
                    &dynl(&launcher),
                    &StartTimeouts::default(),
                )
                .expect_err("must fail");
            let want = if fail_launch {
                (ErrorCode::Internal, "launch failed")
            } else {
                (ErrorCode::FailedPrecondition, "conflict")
            };
            assert_eq!((failure.error.code(), failure.error.message()), want);
            assert_eq!(launcher.calls(), 1, "{name}");
            assert_eq!(launcher.terminations(), terminated, "{name}");
            assert_still_claimed(&store, name);
            // 所有ロックも握ったままなので、別プロセスの start・回復も断られる。
            assert!(BundleLock::acquire(&b.dir).is_err(), "{name}");
            let claim = failure.claim.expect("the reservation is handed back");
            // detach した netns で起動し直せないよう、固定は外れている。
            assert_eq!(claim.0.spec.pinned_netns(), None, "{name}");
            claim.release(&store).expect("release");
            assert_eq!(state_of(&store, name), ContainerState::Created, "{name}");
        }
    }

    /// NET-1・CORE-2・REPAIR-5（#3074）: プロセスが残り得る失敗（子を残し得る・上限超過・終了の失敗）では予約を返さず、
    /// 予約の記録が残る（その場の detach と release を型で防ぐ）。
    #[cfg(target_os = "linux")]
    #[test]
    fn net1_core2_3074_launch_that_may_leave_a_process_returns_no_reservation() {
        for (name, fail, may_leave, hang, code) in [
            ("await-leave", true, true, false, ErrorCode::Internal),
            ("await-hang", false, false, true, ErrorCode::Timeout),
            ("await-term", false, false, false, ErrorCode::Internal),
        ] {
            let b = Bundle::new(name);
            b.write_config(&valid_config());
            std::fs::create_dir(b.dir.join("rootfs")).expect("rootfs");
            let store = MemStateStore::new(Some(1));
            create(&store, &OpRecorder::new(), &b.create_req(name)).expect("create");
            let (launcher, _sink) = awaiting_launcher(fail);
            launcher.pid.store(5174, Ordering::SeqCst);
            launcher.may_leave.store(may_leave, Ordering::SeqCst);
            launcher.fail_terminate.store(!hang, Ordering::SeqCst);
            launcher.gate.set_open(!hang);
            let failure = claimed_and_pinned(&store, &launcher, name)
                .launch(
                    &store,
                    &OpRecorder::new(),
                    &dynl(&launcher),
                    &short_timeouts(),
                )
                .expect_err("must fail");
            assert_eq!(failure.error.code(), code, "{name}");
            assert!(failure.claim.is_none(), "{name}");
            assert_still_claimed(&store, name);
            launcher.gate.set_open(true);
            if hang {
                assert!(eventually(Duration::from_secs(10), || {
                    launcher.terminations() == 1
                }));
            }
        }
        assert_eq!(take_unreaped_pid(5174).len(), 1);
    }

    /// `start_rejected_pinned` の、bundle の置き場を参加先の置き場に使う版。
    #[cfg(target_os = "linux")]
    fn start_rejected_pinned_in(
        dir_of: &Bundle,
        name: &str,
        cfg: &Value,
        entry: &str,
    ) -> (
        OciRuntimeError,
        Arc<crate::audit_log::mount::tests::VecSink>,
    ) {
        let target = pinned_target(&dir_of.dir, entry);
        start_rejected_pinned(name, cfg, Some(target))
    }

    fn with_network_entry(entry: Value) -> Value {
        let mut cfg = valid_config();
        cfg["linux"]["namespaces"]
            .as_array_mut()
            .expect("array")
            .push(entry);
        cfg
    }

    /// CRI-6・SEC-1（#4070）: launcher が端末対応を opt-in していなければ、`process.terminal: true` は
    /// `Unimplemented` で断り、launcher は呼ばれない（既定は拒否）。
    #[test]
    fn cri6_4070_start_rejects_terminal_without_opt_in() {
        let name = "tty-no-opt-in";
        let (b, store) = created(name);
        let mut cfg = valid_config();
        cfg["process"]["terminal"] = json!(true);
        b.write_config(&cfg);
        let launcher = RecordingLauncher::new(false);
        assert!(!launcher.supports_terminal());
        let err = run(&store, &launcher, name).expect_err("must fail");
        assert_eq!(err.code(), ErrorCode::Unimplemented);
        assert_eq!(launcher.calls(), 0);
    }

    /// CRI-6・SEC-1（#4070）: opt-in した launcher には `process.terminal: true` が `LaunchSpec::terminal() == true` で届き、
    /// terminal でない config では偽。成功する start は rootfs の固定を要するため Linux 限定。
    #[cfg(target_os = "linux")]
    #[test]
    fn cri6_4070_start_passes_terminal_to_opted_in_launcher() {
        for (name, terminal) in [("tty-opt-in-on", true), ("tty-opt-in-off", false)] {
            let (b, store) = created(name);
            let mut cfg = valid_config();
            cfg["process"]["terminal"] = json!(terminal);
            b.write_config(&cfg);
            let launcher = RecordingLauncher::new(false);
            launcher.terminal_support.store(true, Ordering::SeqCst);
            run(&store, &launcher, name).expect("start");
            let specs = launcher.specs.lock().expect("lock");
            assert_eq!(specs.first().expect("spec").terminal(), terminal, "{name}");
        }
    }

    /// NET-6・NET-9・SEC-1: `Loopback` / `Attachable` / `Host` と path 付きの network エントリは予約の前に `InvalidArgument`。
    #[test]
    fn net6_sec1_start_rejects_network_mode_conflicting_with_path() {
        use super::super::network_mode::LaunchNetworkMode;
        let cfg = with_network_entry(json!({"type": "network", "path": "/run/netns/x"}));
        for (name, mode) in [
            ("net-loop-path", LaunchNetworkMode::Loopback),
            ("net-attach-path", LaunchNetworkMode::Attachable),
            ("net-host-path", LaunchNetworkMode::Host),
        ] {
            let err = start_rejected_with_mode(name, &cfg, mode);
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{name}");
            assert_eq!(
                err.message(),
                "the network mode conflicts with a linux.namespaces network path"
            );
        }
    }

    /// NET-6・SEC-1（#3058）: `Host` で `net.*` の sysctl はホストの値を書き換えるため拒否する。
    #[test]
    fn net6_sec1_start_rejects_net_sysctls_in_host_mode() {
        use super::super::network_mode::LaunchNetworkMode;
        let mut cfg = with_network_entry(json!({"type": "network"}));
        cfg["linux"]["sysctl"] = json!({"net.ipv4.ip_forward": "1"});
        let err = start_rejected_with_mode("net-host-sysctl", &cfg, LaunchNetworkMode::Host);
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "linux.sysctl net.* requires a network namespace"
        );
    }

    /// NET-6（#3058）: `Host` + path 無しの network エントリは start が受け、spec に `HostShared` と
    /// モードが載る。成功する start は rootfs の固定を要するため Linux 限定。
    #[cfg(target_os = "linux")]
    #[test]
    fn net6_start_host_mode_with_pathless_entry_shares_host() {
        use super::super::network_mode::{EffectiveNetwork, LaunchNetworkMode};
        let name = "net-host-ok";
        let (b, store) = created(name);
        b.write_config(&with_network_entry(json!({"type": "network"})));
        let launcher = RecordingLauncher::new(false);
        launcher.set_network_mode(LaunchNetworkMode::Host);
        run(&store, &launcher, name).expect("start");
        let specs = launcher.specs.lock().expect("lock");
        let spec = specs.first().expect("spec");
        assert_eq!(spec.network(), EffectiveNetwork::HostShared);
        assert_eq!(spec.network_mode(), LaunchNetworkMode::Host);
    }

    /// CRI-2・CORE-3・SEC-1（#2670）: network namespace の無い `net.*` は host の値を書き換えるため `InvalidArgument`、
    /// network namespace ありは未実装の名前空間として `Unimplemented`。launcher は呼ばれない。
    #[test]
    fn cri2_start_rejects_net_sysctls_without_usable_network_namespace() {
        let mut cfg = valid_config();
        cfg["linux"]["sysctl"] = json!({"net.ipv4.ip_unprivileged_port_start": "0"});
        let err = start_rejected_after_rewrite("sysctl-net-host", &cfg);
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "linux.sysctl net.* requires a network namespace"
        );

        cfg["linux"]["namespaces"]
            .as_array_mut()
            .expect("array")
            .push(json!({"type": "network"}));
        let err = start_rejected_after_rewrite("sysctl-net-own", &cfg);
        assert_eq!(err.code(), ErrorCode::Unimplemented);
    }

    /// CORE-2: 中断された予約（Running・pid なし）は識別でき、回復後に start できる。
    #[cfg(target_os = "linux")]
    #[test]
    fn core2_interrupted_reservation_is_recoverable() {
        let (b, store) = created("recover");
        let id = ContainerId::new("recover").expect("id");
        let rec = store.get(&GetStateRequest::new(id.clone())).expect("get");
        store
            .update(&UpdateStateRequest::new(
                ContainerStatus::running(id.clone(), None),
                rec.revision(),
            ))
            .expect("claim");
        let launcher = RecordingLauncher::new(false);
        let err = run(&store, &launcher, "recover").expect_err("stuck");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "container start was interrupted; recover the start reservation"
        );
        // 生存プロセス無しを確認できない launcher では予約を残す（二重起動防止。SEC-1）。
        let err = recover(&store, &launcher, &id).expect_err("unconfirmed");
        assert_eq!(err.code(), ErrorCode::Unimplemented);
        let rec = store.get(&GetStateRequest::new(id.clone())).expect("get");
        assert_eq!(rec.status().state(), ContainerState::Running);
        launcher.confirms_no_process.store(true, Ordering::SeqCst);
        let got = recover(&store, &launcher, &id).expect("recover");
        assert_eq!(got.status().state(), ContainerState::Created);
        let err = recover(&store, &launcher, &id).expect_err("not stuck");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        run(&store, &launcher, "recover").expect("start");
        drop(b);
    }

    /// 中断された予約（Running・pid なし）を手で作る。
    fn claim_interrupted(store: &MemStateStore, id: &ContainerId) {
        let rec = store.get(&GetStateRequest::new(id.clone())).expect("get");
        store
            .update(&UpdateStateRequest::new(
                ContainerStatus::running(id.clone(), None),
                rec.revision(),
            ))
            .expect("claim");
    }

    /// 別プロセスの所有者を模して bundle ディレクトリへ別の記述子で `flock` をかける（flock は同一
    /// プロセス内でも別に開いた記述子同士で競合する）。
    ///
    /// 解放は呼び出し側が `unlock()` で明示する。`flock` は open file description に付くため、並行する
    /// テストの `Command::spawn` が fork から exec までの間この記述子を引き継ぐと、`drop`（close）だけでは
    /// ロックが外れない（#1537）。
    #[cfg(target_os = "linux")]
    fn lock_bundle_as_other_owner(b: &Bundle) -> std::fs::File {
        let file = std::fs::File::open(&b.dir).expect("open bundle");
        file.try_lock().expect("lock bundle");
        file
    }

    /// CORE-2・SEC-1: 別プロセスが起動権の所有ロックを持つ間は、生存確認が Ok を返す launcher でも回復を
    /// 拒否し（確認も呼ばない）、所有者が終了してロックが外れれば回復できる。
    #[cfg(target_os = "linux")]
    #[test]
    fn core2_recover_requires_owner_lock_across_processes() {
        let (b, store) = created("owner-recover");
        let id = ContainerId::new("owner-recover").expect("id");
        claim_interrupted(&store, &id);
        let launcher = RecordingLauncher::new(false);
        launcher.confirms_no_process.store(true, Ordering::SeqCst);
        let other = lock_bundle_as_other_owner(&b);
        let err = recover(&store, &launcher, &id).expect_err("owner alive");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "container start is in progress in another process"
        );
        assert_eq!(launcher.received_timeouts(), [] as [Duration; 0]);
        let got = store.get(&GetStateRequest::new(id.clone())).expect("get");
        assert_eq!(got.status().state(), ContainerState::Running);
        other.unlock().expect("unlock other owner");
        drop(other);
        let got = recover(&store, &launcher, &id).expect("owner gone");
        assert_eq!(got.status().state(), ContainerState::Created);
    }

    /// CORE-2: 別プロセスが所有ロックを持つ間の start は、予約・launch をせず FailedPrecondition。
    #[cfg(target_os = "linux")]
    #[test]
    fn core2_start_requires_owner_lock_across_processes() {
        let (b, store) = created("owner-start");
        let launcher = RecordingLauncher::new(false);
        let other = lock_bundle_as_other_owner(&b);
        let err = run(&store, &launcher, "owner-start").expect_err("locked");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "container start is in progress in another process"
        );
        assert_eq!(launcher.calls(), 0);
        let id = ContainerId::new("owner-start").expect("id");
        let got = store.get(&GetStateRequest::new(id)).expect("get");
        assert_eq!(got.status().state(), ContainerState::Created);
        other.unlock().expect("unlock other owner");
        drop(other);
        run(&store, &launcher, "owner-start").expect("start after unlock");
        assert_eq!(launcher.calls(), 1);
    }

    /// SEC-1・CLI-1: Linux 以外は起動権の所有ロックを取れないため、回復は Unimplemented で予約を残す。
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn core2_recover_fails_closed_without_owner_lock() {
        let (_b, store) = created("recover-nolinux");
        let id = ContainerId::new("recover-nolinux").expect("id");
        claim_interrupted(&store, &id);
        let launcher = RecordingLauncher::new(false);
        launcher.confirms_no_process.store(true, Ordering::SeqCst);
        let err = recover(&store, &launcher, &id).expect_err("must fail");
        assert_eq!(err.code(), ErrorCode::Unimplemented);
        assert_eq!(
            err.message(),
            "start requires Linux to lock the bundle directory"
        );
        let got = store.get(&GetStateRequest::new(id)).expect("get");
        assert_eq!(got.status().state(), ContainerState::Running);
    }

    /// SEC-1: 絶対指定の `root.path` でホストの `/` を rootfs にする起動は拒否する。
    #[test]
    fn sec1_start_rejects_host_root_as_rootfs() {
        let mut cfg = valid_config();
        cfg["root"]["path"] = json!("/");
        let err = start_rejected_after_rewrite("hostroot", &cfg);
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(err.message(), "rootfs must not be the filesystem root");
    }

    /// REPAIR-2: args / env の件数・サイズ・形式の違反は launcher に渡る前に InvalidArgument で拒否する。
    #[test]
    fn repair2_start_rejects_oversized_or_malformed_entrypoint() {
        let big = "a".repeat(STRING_MAX_BYTES);
        let many: Vec<String> = (0..=ARGS_MAX).map(|i| format!("/x{i}")).collect();
        let cases: Vec<(&str, Value, Value)> = vec![
            ("bigarg", json!(["/bin/echo", big]), json!(["K=V"])),
            ("manyargs", json!(many), json!(["K=V"])),
            (
                "total",
                json!(["/bin/echo", "a".repeat(100_000), "a".repeat(100_000)]),
                Value::Array(
                    (0..10)
                        .map(|i| json!(format!("K{i}={}", "v".repeat(100_000))))
                        .collect(),
                ),
            ),
            ("badenv", json!(["/bin/echo"]), json!(["NOEQUALS"])),
            ("emptykey", json!(["/bin/echo"]), json!(["=V"])),
        ];
        for (name, args, env) in cases {
            let mut cfg = valid_config();
            cfg["process"]["args"] = args;
            cfg["process"]["env"] = env;
            let err = start_rejected_after_rewrite(&format!("lim-{name}"), &cfg);
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "case {name}");
        }
    }

    /// REPAIR-2: 複製した上限値が `exec::Entrypoint` の定数と一致する（Linux）。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair2_entrypoint_limits_match_exec() {
        use crate::exec;
        assert_eq!(ARGS_MAX, exec::ENTRYPOINT_MAX_ARGS);
        assert_eq!(ENV_MAX, exec::ENTRYPOINT_MAX_ENV);
        assert_eq!(STRING_MAX_BYTES, exec::ENTRYPOINT_MAX_STRING_BYTES);
        assert_eq!(TOTAL_MAX_BYTES, exec::ENTRYPOINT_MAX_TOTAL_BYTES);
    }

    /// CORE-2: 起動権の予約（Created から Running への revision 照合つき更新）に負けたら launch しない。
    #[cfg(target_os = "linux")]
    #[test]
    fn core2_start_does_not_launch_when_claim_is_lost() {
        let b = Bundle::new("claim-lost");
        b.write_config(&valid_config());
        std::fs::create_dir(b.dir.join("rootfs")).expect("rootfs");
        let store = MemStateStore::new(Some(0));
        create(&store, &OpRecorder::new(), &b.create_req("claim-lost")).expect("create");
        let launcher = RecordingLauncher::new(false);
        let err = run(&store, &launcher, "claim-lost").expect_err("lost");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(launcher.calls(), 0);
    }

    /// SEC-1: 成功時の LaunchSpec は検査済み rootfs を固定した fd を持つ（Linux）。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_launch_spec_carries_rootfs_handle() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        let (b, store) = created("handle");
        let launcher = RecordingLauncher::new(false);
        run(&store, &launcher, "handle").expect("start");
        let specs = launcher.specs.lock().expect("lock");
        let spec = specs.first().expect("spec");
        let fd = spec.rootfs_dir().as_fd().as_raw_fd();
        let held = std::fs::metadata(format!("/proc/thread-self/fd/{fd}")).expect("meta");
        let named = std::fs::metadata(b.dir.join("rootfs")).expect("meta");
        assert_eq!((held.dev(), held.ino()), (named.dev(), named.ino()));
        // CORE-3: cgroup 指定の無い config では要件なし。
        assert!(!spec.cgroup_requirement().is_required());
    }

    /// #2019・CORE-3: 資源つきの config を start すると、launcher へ渡る `LaunchSpec` は cgroup 要件ありで、
    /// config の `linux.resources` が具体値で載る。create 後に `cgroupsPath` を足されたら起動前に拒否する。
    #[cfg(target_os = "linux")]
    #[test]
    fn core3_start_carries_resources_and_requires_cgroup() {
        use crate::oci_runtime::ByteLimit;
        let b = Bundle::new("resources");
        let mut cfg = valid_config();
        cfg["linux"]["resources"] = json!({"memory": {"limit": 67108864}, "pids": {"limit": 64}});
        b.write_config(&cfg);
        std::fs::create_dir(b.dir.join("rootfs")).expect("rootfs");
        let store = MemStateStore::new(None);
        create(&store, &OpRecorder::new(), &b.create_req("resources")).expect("create");
        let launcher = RecordingLauncher::new(false);
        run(&store, &launcher, "resources").expect("start");
        let specs = launcher.specs.lock().expect("lock");
        let spec = specs.first().expect("spec");
        assert!(spec.cgroup_requirement().is_required());
        assert_eq!(spec.cgroup_requirement().reasons(), vec!["linux.resources"]);
        let limits = spec.config().linux_resources().expect("resources");
        assert_eq!(limits.memory_max(), Some(ByteLimit::Bytes(67_108_864)));
        assert_eq!(limits.pids_limit(), Some(64));

        let mut rewritten = valid_config();
        rewritten["linux"]["cgroupsPath"] = json!("/x");
        let err = start_rejected_after_rewrite("resources-path", &rewritten);
        assert_eq!(err.code(), ErrorCode::Unimplemented);
        // 委譲スコープの外へ出る指定（`..`）も値を見ずに起動前に拒否する（#2010・SEC-1）。
        rewritten["linux"]["cgroupsPath"] = json!("../escape");
        let err = start_rejected_after_rewrite("resources-path-dotdot", &rewritten);
        assert_eq!(err.code(), ErrorCode::Unimplemented);
    }

    /// SEC-1: bundle の祖先が symlink なら（create は受理しても）start は起動前に拒否し、予約もしない。
    /// 本番 launcher の `exec::prepare_rootfs` も `/` から symlink 非追従で辿るため、先に拒否する。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_start_rejects_bundle_under_symlinked_ancestor() {
        // pid だけの名前を先に消さず、排他作成の `ScratchDir` の子を使う（#3434・REPAIR-12）。
        let (_scratch, base) = crate::test_support::scratch_child("fandhe-oci-start-anc", "d");
        let real = base.join("real");
        std::fs::create_dir_all(real.join("bundle").join("rootfs")).expect("mkdir");
        std::fs::write(
            real.join("bundle").join("config.json"),
            serde_json::to_vec(&valid_config()).expect("serialize"),
        )
        .expect("write");
        std::os::unix::fs::symlink(&real, base.join("link")).expect("symlink");
        let bundle = base.join("link").join("bundle");
        let store = MemStateStore::new(None);
        let id = ContainerId::new("anc").expect("id");
        create(
            &store,
            &OpRecorder::new(),
            &CreateRequest::new(id.clone(), bundle).expect("absolute"),
        )
        .expect("create accepts the bundle");
        let launcher = RecordingLauncher::new(false);
        let err = run(&store, &launcher, "anc").expect_err("must fail");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "bundle path must be a directory reachable without symlinks"
        );
        assert_eq!(launcher.calls(), 0);
        let got = store.get(&GetStateRequest::new(id)).expect("stored");
        assert_eq!(got.status().state(), ContainerState::Created);
    }

    /// SEC-1・CLI-1: Linux 以外は rootfs を fd で固定できないため、予約・launch の前に Unimplemented で拒否する。
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn sec1_start_fails_closed_without_rootfs_pinning() {
        let (_b, store) = created("nolinux");
        let launcher = RecordingLauncher::new(false);
        let err = run(&store, &launcher, "nolinux").expect_err("must fail");
        assert_eq!(err.code(), ErrorCode::Unimplemented);
        assert_eq!(
            err.message(),
            "start requires Linux to pin the rootfs directory"
        );
        assert_eq!((launcher.calls(), launcher.terminations()), (0, 0));
        let got = store
            .get(&GetStateRequest::new(
                ContainerId::new("nolinux").expect("id"),
            ))
            .expect("stored");
        assert_eq!(got.status().state(), ContainerState::Created);
    }

    /// REPAIR-5・CORE-2: launch が上限内に戻らなければ start は上限＋猶予で Timeout を返し、予約は残す。
    /// launch が進行中の間はプロセス内の予約も保持され、同一 ID の start・回復は拒否される（二重起動防止）。
    /// 後から返った起動済みプロセスは 1 回だけ terminate され、その後は回復できる。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair5_start_times_out_when_launcher_does_not_return() {
        let (b, store) = created("launch-hang");
        let launcher = RecordingLauncher::new(false);
        launcher.gate.set_open(false);
        let begin = Instant::now();
        let err = start(
            &store,
            &OpRecorder::new(),
            &dynl(&launcher),
            &sid("launch-hang"),
            &short_timeouts(),
        )
        .expect_err("must time out");
        let elapsed = begin.elapsed();
        assert_eq!(err.code(), ErrorCode::Timeout);
        assert_eq!(
            err.message(),
            "the process launch did not complete within the timeout; \
             the start reservation remains until recovered"
        );
        assert!(elapsed >= Duration::from_millis(200), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
        assert_eq!(launcher.received_timeouts(), [Duration::from_millis(200)]);
        let id = ContainerId::new("launch-hang").expect("id");
        let got = store.get(&GetStateRequest::new(id)).expect("stored");
        assert_eq!(got.status().state(), ContainerState::Running);
        assert_eq!(got.status().pid(), None);
        assert_eq!(launcher.terminations(), 0);
        // launch が進行中の間は、生存確認が「プロセスなし」を返す launcher でも回復・再 start を拒否する。
        launcher.confirms_no_process.store(true, Ordering::SeqCst);
        let id = ContainerId::new("launch-hang").expect("id");
        let err = recover(&store, &launcher, &id).expect_err("launch in flight");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(err.message(), "container start is already in progress");
        let err = run(&store, &launcher, "launch-hang").expect_err("launch in flight");
        assert_eq!(err.message(), "container start is already in progress");
        assert_eq!(launcher.received_timeouts(), [Duration::from_millis(200)]);
        // 別プロセスからも、launch の進行中は所有ロック（bundle の flock）が取れないことで観測できる。
        let probe = std::fs::File::open(&b.dir).expect("open bundle");
        assert!(matches!(
            probe.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        launcher.gate.set_open(true);
        assert!(eventually(Duration::from_secs(10), || launcher
            .terminations()
            == 1));
        assert!(eventually(Duration::from_secs(10), || {
            run(&store, &launcher, "launch-hang").is_err_and(|e| {
                e.message() == "container start was interrupted; recover the start reservation"
            })
        }));
        assert!(eventually(Duration::from_secs(10), || probe
            .try_lock()
            .is_ok()));
        probe.unlock().expect("unlock probe");
        drop(probe);
        let got = recover(&store, &launcher, &id).expect("recover after the launch ended");
        assert_eq!(got.status().state(), ContainerState::Created);
        assert_eq!(launcher.calls(), 1);
    }

    /// REPAIR-5・CORE-2: 上限超過後に返った起動済みプロセスの terminate も上限で打ち切り、プロセス内の
    /// 予約を有限時間で手放す。終了を確認できないため状態の予約（Running・pid なし）は残す。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair5_late_terminate_is_bounded_and_keeps_reservation() {
        let (_b, store) = created("late-term-hang");
        let launcher = RecordingLauncher::new(false);
        launcher.gate.set_open(false);
        launcher.term_gate.set_open(false);
        let err = start(
            &store,
            &OpRecorder::new(),
            &dynl(&launcher),
            &sid("late-term-hang"),
            &short_timeouts(),
        )
        .expect_err("must time out");
        assert_eq!(err.code(), ErrorCode::Timeout);
        launcher.gate.set_open(true);
        let begin = Instant::now();
        // 遅れて返ったプロセスの terminate が戻らなくても、上限 1 秒＋猶予 1 秒でプロセス内の予約が外れる。
        assert!(eventually(Duration::from_secs(10), || {
            run(&store, &launcher, "late-term-hang").is_err_and(|e| {
                e.message() == "container start was interrupted; recover the start reservation"
            })
        }));
        assert!(
            begin.elapsed() >= Duration::from_secs(1),
            "{:?}",
            begin.elapsed()
        );
        assert_eq!(launcher.terminations(), 0);
        let id = ContainerId::new("late-term-hang").expect("id");
        let got = store.get(&GetStateRequest::new(id)).expect("stored");
        assert_eq!(got.status().state(), ContainerState::Running);
        assert_eq!(got.status().pid(), None);
        launcher.term_gate.set_open(true);
        assert!(eventually(Duration::from_secs(10), || launcher
            .terminations()
            == 1));
    }

    /// REPAIR-5: 状態記録の失敗後に terminate が上限内に戻らなければ、Internal で未記録プロセスの
    /// 残存を伝え、予約は残す。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair5_start_bounds_terminate_after_record_failure() {
        let b = Bundle::new("term-hang");
        b.write_config(&valid_config());
        std::fs::create_dir(b.dir.join("rootfs")).expect("rootfs");
        let store = MemStateStore::new(Some(1));
        create(&store, &OpRecorder::new(), &b.create_req("term-hang")).expect("create");
        let launcher = RecordingLauncher::new(false);
        launcher.term_gate.set_open(false);
        let begin = Instant::now();
        let err = start(
            &store,
            &OpRecorder::new(),
            &dynl(&launcher),
            &sid("term-hang"),
            &short_timeouts(),
        )
        .expect_err("must fail");
        let elapsed = begin.elapsed();
        assert_eq!(err.code(), ErrorCode::Internal);
        assert_eq!(
            err.message(),
            "failed to record running state and failed to terminate the launched process"
        );
        assert!(elapsed >= Duration::from_secs(1), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
        let id = ContainerId::new("term-hang").expect("id");
        let got = store.get(&GetStateRequest::new(id)).expect("stored");
        assert_eq!(got.status().state(), ContainerState::Running);
        assert_eq!(got.status().pid(), None);
        launcher.term_gate.set_open(true);
        assert!(eventually(Duration::from_secs(10), || launcher
            .terminations()
            == 1));
    }

    /// 予約（Running・pid なし）のレコードを、cgroup の配置つき（`None` なら配置なし）で直接ストアへ置く。
    #[cfg(target_os = "linux")]
    fn claimed_with_cgroup(
        name: &str,
        placement: Option<crate::traits::CgroupPlacement>,
    ) -> (Bundle, MemStateStore, ContainerId) {
        let (b, store) = created(name);
        let id = ContainerId::new(name).expect("id");
        let rec = store.get(&GetStateRequest::new(id.clone())).expect("get");
        let mut next = StateRecord::new(
            ContainerStatus::running(id.clone(), None),
            rec.bundle().to_path_buf(),
            rec.revision().next().expect("next"),
        )
        .expect("record");
        if let Some(p) = placement {
            next = next.with_cgroup(p);
        }
        store
            .records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.clone(), next);
        (b, store, id)
    }

    /// CORE-2・SEC-1（#2011）: 回復は、レコードに記録された cgroup の配置をそのまま launcher へ渡す。
    #[cfg(target_os = "linux")]
    #[test]
    fn core2_issue2011_recover_passes_recorded_placement_to_launcher() {
        let placement = crate::traits::CgroupPlacement::new(
            crate::traits::CgroupScope::new("/user.slice/x.scope").expect("scope"),
            crate::traits::StateRevision::from_raw(3),
        );
        let (_b, store, id) = claimed_with_cgroup("rec-placement", Some(placement.clone()));
        let launcher = RecordingLauncher::new(false);
        launcher.confirms_no_process.store(true, Ordering::SeqCst);
        let got = recover(&store, &launcher, &id).expect("recover");
        assert_eq!(got.status().state(), ContainerState::Created);
        assert_eq!(
            launcher.recorded.lock().unwrap().clone(),
            vec![Some(placement)]
        );
    }

    /// CORE-2・SEC-1: ロック取得前に読んだ予約が古い（別プロセスの start が間に pid を記録した）場合、
    /// 回復は破壊的な確認へ進まず拒否する。
    #[cfg(target_os = "linux")]
    #[test]
    fn core2_recover_aborts_when_pid_recorded_between_read_and_lock() {
        let (_b, store, id) = claimed_with_cgroup("rec-race", None);
        let stale = store.get(&GetStateRequest::new(id.clone())).expect("get");
        store
            .update(&UpdateStateRequest::new(
                ContainerStatus::running(id.clone(), std::num::NonZeroU32::new(4242)),
                stale.revision(),
            ))
            .expect("record pid");
        *store.stale_first_get.lock().unwrap() = Some(stale);
        let launcher = RecordingLauncher::new(false);
        launcher.confirms_no_process.store(true, Ordering::SeqCst);
        let err = recover(&store, &launcher, &id).expect_err("must abort");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert!(launcher.recorded.lock().unwrap().is_empty());
        let got = store.get(&GetStateRequest::new(id)).expect("get");
        assert_eq!(got.status().pid(), std::num::NonZeroU32::new(4242));
    }

    /// CORE-2（#2011）: 配置の記録が無いレコードでは `None` を渡す（launcher が fail-closed にする）。
    #[cfg(target_os = "linux")]
    #[test]
    fn core2_issue2011_recover_passes_none_without_recorded_placement() {
        let (_b, store, id) = claimed_with_cgroup("rec-none", None);
        let launcher = RecordingLauncher::new(false);
        launcher.confirms_no_process.store(true, Ordering::SeqCst);
        recover(&store, &launcher, &id).expect("recover");
        assert_eq!(launcher.recorded.lock().unwrap().clone(), vec![None]);
    }

    /// REPAIR-4・CORE-2（#2245）: 内訳を返さない launcher（既定の detailed 実装）の回復は `Unreported` を返し、
    /// 状態は Created・配置は不変になる。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair4_2245_default_launcher_reports_unreported_evidence() {
        let placement = crate::traits::CgroupPlacement::new(
            crate::traits::CgroupScope::new("/user.slice/x.scope").expect("scope"),
            crate::traits::StateRevision::from_raw(3),
        );
        let (_b, store, id) = claimed_with_cgroup("rec-unreported", Some(placement));
        let launcher = RecordingLauncher::new(false);
        launcher.confirms_no_process.store(true, Ordering::SeqCst);
        let got = recover_interrupted_start_reported(
            &store,
            &dynl(&launcher),
            &id,
            &StartTimeouts::default(),
        )
        .expect("recover");
        assert_eq!(got.evidence(), NoProcessEvidence::Unreported);
        assert_eq!(got.record().status().state(), ContainerState::Created);
    }

    /// REPAIR-4・ERR-4（#2245）: 回復結果の行は、根拠 5 種それぞれ固定語彙の 1 行（level `info`・末尾 LF）で、
    /// パス・errno・ID を含まない。
    #[test]
    fn repair4_2245_recovery_log_line_bytes() {
        let rec = StateRecord::new(
            ContainerStatus::created(ContainerId::new("web").expect("id"), None),
            std::env::temp_dir().join("b"),
            crate::traits::StateRevision::from_raw(1),
        )
        .expect("record");
        let cases = [
            (NoProcessEvidence::LaunchLedger, "launch_ledger"),
            (
                NoProcessEvidence::RecordedCgroup(RecordedCgroupOutcome::AlreadyAbsent),
                "already_absent",
            ),
            (
                NoProcessEvidence::RecordedCgroup(RecordedCgroupOutcome::WasEmpty),
                "was_empty",
            ),
            (
                NoProcessEvidence::RecordedCgroup(RecordedCgroupOutcome::Killed),
                "killed",
            ),
            (NoProcessEvidence::Unreported, "unreported"),
        ];
        for (evidence, word) in cases {
            let r = RecoveredStart {
                record: rec.clone(),
                evidence,
            };
            assert_eq!(
                String::from_utf8(r.encode_log_line().expect("line")).expect("utf8"),
                format!(
                    "{{\"level\":\"info\",\"event\":\"interrupted_start_recovered\",\"outcome\":\"{word}\"}}\n"
                )
            );
        }
    }

    /// REPAIR-5・CORE-2: 生存確認が上限内に戻らなければ回復は Timeout を返して予約を残す。確認が終わる
    /// までは同一 ID の回復・start を拒否し、確認が戻った後に回復できる。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair5_recover_times_out_when_confirmation_does_not_return() {
        let (_b, store) = created("confirm-hang");
        let id = ContainerId::new("confirm-hang").expect("id");
        let rec = store.get(&GetStateRequest::new(id.clone())).expect("get");
        store
            .update(&UpdateStateRequest::new(
                ContainerStatus::running(id.clone(), None),
                rec.revision(),
            ))
            .expect("claim");
        let launcher = RecordingLauncher::new(false);
        launcher.confirms_no_process.store(true, Ordering::SeqCst);
        launcher.gate.set_open(false);
        let begin = Instant::now();
        let err = recover_interrupted_start(&store, &dynl(&launcher), &id, &short_timeouts())
            .expect_err("must time out");
        let elapsed = begin.elapsed();
        assert_eq!(err.code(), ErrorCode::Timeout);
        assert_eq!(
            err.message(),
            "the launcher did not confirm within the timeout; the start reservation remains"
        );
        assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
        assert_eq!(launcher.received_timeouts(), [Duration::from_millis(200)]);
        let got = store.get(&GetStateRequest::new(id.clone())).expect("get");
        assert_eq!(got.status().state(), ContainerState::Running);
        // 確認が終わるまでは、プロセス内の回復の再試行・start を拒否する（遅れた確認との競合防止）。
        let err = recover(&store, &launcher, &id).expect_err("confirmation in flight");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(err.message(), "container start is already in progress");
        let err = run(&store, &launcher, "confirm-hang").expect_err("confirmation in flight");
        assert_eq!(err.message(), "container start is already in progress");
        assert_eq!(launcher.received_timeouts(), [Duration::from_millis(200)]);
        launcher.gate.set_open(true);
        assert!(eventually(Duration::from_secs(10), || recover(
            &store, &launcher, &id
        )
        .is_ok()));
        let got = store.get(&GetStateRequest::new(id.clone())).expect("get");
        assert_eq!(got.status().state(), ContainerState::Created);
        assert_eq!(
            launcher.received_timeouts(),
            [Duration::from_millis(200), Duration::from_secs(10)]
        );
    }

    /// ERR-2・TASK-96.2: 未 create の start が op = start・NOT_FOUND・終了コード 3・構造化 1 行で得られ、失敗が計数される。
    #[test]
    fn err2_start_unknown_container_is_not_found() {
        let store = MemStateStore::new(None);
        let launcher = RecordingLauncher::new(false);
        let rec = OpRecorder::new();
        let err = start(
            &store,
            &rec,
            &dynl(&launcher),
            &sid("ghost"),
            &StartTimeouts::default(),
        )
        .expect_err("must fail");
        assert_eq!(err.op(), LifecycleOp::Start);
        assert_eq!(err.code(), ErrorCode::NotFound);
        assert_eq!(err.exit_code().get(), 3);
        let mut out = Vec::new();
        err.write_json_line(&mut out).expect("write");
        let line = String::from_utf8(out).expect("utf8");
        assert!(
            line.starts_with("{\"level\":\"error\",\"event\":\"oci_runtime_error\",\"op\":\"start\",\"code\":\"NOT_FOUND\",\"message\":"),
            "{line}"
        );
        assert!(line.ends_with("}\n"));
        let stats = rec
            .snapshot_op(&OpName::new("start").expect("name"))
            .expect("recorded");
        assert_eq!(stats.failure(), 1);
    }

    /// ERR-2・TASK-96.2: Created 以外の start が FAILED_PRECONDITION・終了コード 5 になる。
    #[test]
    fn err2_start_non_created_is_failed_precondition() {
        let (_b, store) = created("err2-twice");
        let id = ContainerId::new("err2-twice").expect("id");
        let rec = store.get(&GetStateRequest::new(id.clone())).expect("get");
        // 1 回目の start は Linux 以外では rootfs 固定が未実装（Unimplemented）で成功しないため、
        // 状態検査（rootfs 固定より前）だけを 3 OS で検証できるよう Running を直接設定する。
        store
            .update(&UpdateStateRequest::new(
                ContainerStatus::running(id, std::num::NonZeroU32::new(4242)),
                rec.revision(),
            ))
            .expect("mark running");
        let launcher = RecordingLauncher::new(false);
        let err = run(&store, &launcher, "err2-twice").expect_err("second start");
        assert_eq!(err.op(), LifecycleOp::Start);
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(err.exit_code().get(), 5);
    }

    /// SEC-1（#1915）: 他の FS 上のハードリンクは、無関係な FS の保護対象のリンク判定に混ぜない。
    /// 状態ルート直下の別 FS のマウントポイント配下にだけリンクがあるとき、状態ルート側は「なし」、子マウント側は「あり」。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_hard_link_scan_is_confined_to_each_protected_filesystem() {
        // 排他作成の `ScratchDir` の子を使う（#3434・REPAIR-12）。
        let (_scratch, base) = crate::test_support::scratch_child("fandhe-oci-hl", "d");
        let state = base.join("state");
        let sub = state.join("sub");
        std::fs::create_dir_all(&sub).expect("mkdir");
        std::fs::write(state.join("plain"), b"x").expect("write");
        std::fs::write(sub.join("f"), b"x").expect("write");
        std::fs::hard_link(sub.join("f"), base.join("outside")).expect("link");
        let state_s = state.to_str().expect("utf8").to_owned();
        let sub_s = sub.to_str().expect("utf8").to_owned();
        let state_id = FsIdentity {
            dev: "8:1".to_owned(),
            path: "/srv/state".to_owned(),
        };
        let children = vec![(
            FsIdentity {
                dev: "8:2".to_owned(),
                path: "/c1".to_owned(),
            },
            sub_s.clone(),
            30,
        )];
        let roots = build_protected_roots(&state_id, &state_s, &children, &|_, _| true);
        assert_eq!(roots.len(), 2);
        assert_eq!(roots[0].dev(), "8:1");
        assert!(
            !roots[0].has_hard_linked_files(None, Instant::now()),
            "other FS link must not count"
        );
        assert_eq!(roots[1].dev(), "8:2");
        assert!(roots[1].has_hard_linked_files(None, Instant::now()));
        // 同じ FS（同じ dev）の子マウントは枝刈りしない（リンクは状態ルート側でも見つかる）。
        let same = vec![(
            FsIdentity {
                dev: "8:1".to_owned(),
                path: "/srv/state/sub".to_owned(),
            },
            sub_s,
            31,
        )];
        let roots = build_protected_roots(&state_id, &state_s, &same, &|_, _| true);
        assert!(roots[0].has_hard_linked_files(None, Instant::now()));
    }

    /// SEC-1（#1915）: 同じマウントポイントに複数のマウントが重なる子は走査で確定できないため「リンクあり」に固定する。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_shared_mount_point_child_is_fixed_to_linked() {
        // 排他作成の `ScratchDir` の子を使う（#3434・REPAIR-12）。
        let (_scratch, base) = crate::test_support::scratch_child("fandhe-oci-hl2", "d");
        let sub = base.join("sub");
        std::fs::create_dir_all(&sub).expect("mkdir");
        let state_s = base.to_str().expect("utf8").to_owned();
        let sub_s = sub.to_str().expect("utf8").to_owned();
        let state_id = FsIdentity {
            dev: "8:1".to_owned(),
            path: "/s".to_owned(),
        };
        let child = |dev: &str| {
            (
                FsIdentity {
                    dev: dev.to_owned(),
                    path: "/".to_owned(),
                },
                sub_s.clone(),
                40,
            )
        };
        let roots = build_protected_roots(
            &state_id,
            &state_s,
            &[child("8:2"), child("8:3")],
            &|_, _| true,
        );
        assert!(roots[1].has_hard_linked_files(None, Instant::now()));
        assert!(roots[2].has_hard_linked_files(None, Instant::now()));
    }

    /// SEC-1・CORE-2（#2823）: 祖先の overmount で隠れた子は走査せず「リンクあり」に固定し、他の走査の枝刈りから外す。
    /// 状態ルート `/state`(dev A・ID 20)、X(dev C・ID 30・`/state/x/y`・隠れている)、Y(dev A・ID 35・`/state/x`)。
    #[test]
    fn sec1_2823_hidden_child_is_fixed_to_linked_and_not_pruned() {
        let id = |dev: &str| FsIdentity {
            dev: dev.to_owned(),
            path: "/".to_owned(),
        };
        let state_id = id("A");
        let children = vec![
            (id("C"), "/state/x/y".to_owned(), 30),
            (id("A"), "/state/x".to_owned(), 35),
        ];
        let roots = build_protected_roots(&state_id, "/state", &children, &|_, mnt| mnt != 30);
        assert_eq!(roots.len(), 3);
        // 隠れた X の point は状態ルートの枝刈りに入らない（Y の中の `/y` 配下も走査する）。
        assert_eq!(
            roots[0],
            ProtectedFsRoot::new("A".to_owned(), "/".to_owned(), true)
                .with_scan_root("/state".to_owned(), vec![])
        );
        // X は走査根を持たず固定で「リンクあり」。
        assert_eq!(
            roots[1],
            ProtectedFsRoot::new("C".to_owned(), "/".to_owned(), true)
        );
        #[cfg(target_os = "linux")]
        assert!(roots[1].has_hard_linked_files(None, Instant::now()));
        // Y は自分の point を走査根にする。
        assert_eq!(
            roots[2],
            ProtectedFsRoot::new("A".to_owned(), "/".to_owned(), true)
                .with_scan_root("/state/x".to_owned(), vec![])
        );
        // 対照: すべて見えているなら、別 FS の X の point は Y(同 dev)の枝刈りに入らず、状態ルート（同 dev A）の枝刈りには入る。
        let roots = build_protected_roots(&state_id, "/state", &children, &|_, _| true);
        assert_eq!(
            roots[0],
            ProtectedFsRoot::new("A".to_owned(), "/".to_owned(), true)
                .with_scan_root("/state".to_owned(), vec!["/state/x/y".to_owned()])
        );
    }

    /// SEC-1・CORE-2（#2823）の本番経路: 実際の fd の mount ID 照合（`child_is_visible`）を通す。
    /// 実在するディレクトリは自分の mount ID と一致して「見える」、食い違う ID は「見えない」と判定される。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_2823_child_is_visible_matches_real_mount_id() {
        let (_scratch, base) = crate::test_support::scratch_child("fandhe-oci-vis", "d");
        let point = base.to_str().expect("utf8").to_owned();
        let mnt = path_mount_id(&point).expect("mount id");
        assert!(child_is_visible(&point, mnt));
        assert!(!child_is_visible(&point, mnt + 1));
        assert!(!child_is_visible(&format!("{point}/missing"), mnt));
        // 本番の判定を build_protected_roots へ渡すと、ID が食い違う子は走査根を持たず「リンクあり」に固定される。
        let state_id = FsIdentity {
            dev: "A".to_owned(),
            path: "/".to_owned(),
        };
        let child = |id: u64| {
            vec![(
                FsIdentity {
                    dev: "B".to_owned(),
                    path: "/".to_owned(),
                },
                point.clone(),
                id,
            )]
        };
        let roots = build_protected_roots(&state_id, "/state", &child(mnt), &child_is_visible);
        assert!(!roots[1].has_hard_linked_files(None, Instant::now()));
        let roots = build_protected_roots(&state_id, "/state", &child(mnt + 1), &child_is_visible);
        assert!(roots[1].has_hard_linked_files(None, Instant::now()));
    }

    /// SEC-1・CORE-2（#2823）の実マウント結合試験（実機前提・`--ignored`）。非特権 user / mount namespace
    /// （util-linux の `unshare`）の中で、子マウント Y（ハードリンクを持つ tmpfs）を祖先の overmount で隠し、
    /// 本番経路（mountinfo の解釈・`path_mount_id`・`child_is_visible`・`build_protected_roots`）で隠れた子が
    /// 「リンクあり」に固定されることを具体値で照合する。成功行は `ok: sec1_2823_overmount`。
    /// 同じ名前空間で、状態ルートの中の bind が名前の数え方を崩さないことと、`/proc` が使えないときの拒否も確かめる（#5946）。
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires unprivileged user namespaces and util-linux unshare/mount (SEC-1, CORE-2, #2823)"]
    fn sec1_2823_overmount_hides_child_in_real_namespace() {
        const NAME: &str =
            "oci_runtime::start::tests::sec1_2823_overmount_hides_child_in_real_namespace";
        // マウント先は外側が排他作成した `ScratchDir` の子にそろえる。外側は環境変数で親を渡し、内側は子 `base`
        // にだけマウントする（親自体にはマウントしないので、外側の drop が EBUSY にならない）。旧方式の pid
        // だけの名前の残骸に強いことは `repair12_3373_scratch_dir_ignores_legacy_pid_residue` が担保する（#3434・REPAIR-12）。
        const OVERMOUNT_DIR_ENV: &str = "FANDHE_OCI_2823_DIR";
        if std::env::var_os("FANDHE_2823_INNER").is_none() {
            let scratch = crate::scratch_root::ScratchDir::new(
                "fandhe-oci-2823",
                std::time::Duration::from_secs(10),
            );
            let exe = std::env::current_exe().expect("current_exe");
            let mut cmd = std::process::Command::new("unshare");
            cmd.args([
                "--user",
                "--map-root-user",
                "--mount",
                "--propagation",
                "private",
            ])
            .arg(exe)
            .args([
                "--exact",
                NAME,
                "--ignored",
                "--no-capture",
                "--test-threads=1",
            ])
            .env("FANDHE_2823_INNER", "1")
            .env(OVERMOUNT_DIR_ENV, scratch.path());
            // 外側の待機は期限つき（REPAIR-5）。内側の mount 3 回分より長く 30 秒とする。
            let out = crate::test_support::run_bounded(cmd, std::time::Duration::from_secs(30))
                .expect("unshare must finish before the deadline");
            let text = String::from_utf8_lossy(&out.stdout).into_owned()
                + &String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "inner failed: {text}");
            assert!(
                text.contains("ok: sec1_2823_overmount"),
                "no success line: {text}"
            );
            println!("ok: sec1_2823_overmount");
            return;
        }
        let parent = std::path::PathBuf::from(
            std::env::var_os(OVERMOUNT_DIR_ENV).expect("FANDHE_OCI_2823_DIR must be set"),
        );
        assert!(parent.is_dir(), "scratch parent must exist: {parent:?}");
        let base = parent.join("base");
        std::fs::create_dir(&base).expect("create base");
        let mount_tmpfs = |dir: &Path| {
            let mut cmd = std::process::Command::new("mount");
            cmd.args(["-t", "tmpfs", "tmpfs"]).arg(dir);
            let out = crate::test_support::run_bounded(cmd, std::time::Duration::from_secs(5))
                .expect("mount must finish before the deadline");
            assert!(
                out.status.success(),
                "mount tmpfs on {}: {}",
                dir.display(),
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let x = base.join("x");
        let y = x.join("y");
        std::fs::create_dir_all(&y).expect("mkdir");
        // 状態ルート = base(tmpfs A)。その下の x/y に tmpfs Y を置き、Y にハードリンクを作る。
        mount_tmpfs(&base);
        std::fs::create_dir_all(&y).expect("mkdir y");
        mount_tmpfs(&y);
        std::fs::write(y.join("f"), b"x").expect("write");
        std::fs::hard_link(y.join("f"), y.join("g")).expect("link");
        // 祖先 x を別の tmpfs で覆う。Y は mountinfo に残るが x/y のパスからは辿れなくなる。
        mount_tmpfs(&x);
        std::fs::create_dir_all(&y).expect("mkdir y over");
        let base_s = base.to_str().expect("utf8").to_owned();
        let mountinfo = read_mountinfo_bounded("/proc/thread-self/mountinfo").expect("mountinfo");
        let mounts = parse_mountinfo(&mountinfo).expect("parse");
        let state_mnt = path_mount_id(&base_s).expect("state mnt");
        let state_id = fs_identity(&mounts, state_mnt, &base_s).expect("state id");
        let children = mounts_under(&mounts, &base_s);
        assert_eq!(children.len(), 2);
        // 覆われた Y（x/y の位置の行）は見えず、覆っている tmpfs（x の位置の行）は見える。
        let hidden = children
            .iter()
            .find(|(_, p, _)| {
                p.ends_with("/x/y") && !child_is_visible(p, children_id(&children, p))
            })
            .expect("hidden child");
        let roots = build_protected_roots(&state_id, &base_s, &children, &child_is_visible);
        let idx = children.iter().position(|c| c.2 == hidden.2).expect("pos") + 1;
        assert!(
            roots[idx].has_hard_linked_files(None, Instant::now()),
            "hidden child must be fixed to linked"
        );
        // 覆っている x は見えていて、走査してもリンクは無い。
        let xi = children
            .iter()
            .position(|c| c.1.ends_with("/x"))
            .expect("x")
            + 1;
        assert!(!roots[xi].has_hard_linked_files(None, Instant::now()));

        // #5946: 状態ルート `s` の中に同じ FS の bind があっても、外の別名を見落とさない。
        let run_mount = |program: &str, args: &[&std::ffi::OsStr]| {
            let mut cmd = std::process::Command::new(program);
            cmd.args(args);
            let out = crate::test_support::run_bounded(cmd, std::time::Duration::from_secs(5))
                .expect("mount must finish before the deadline");
            assert!(out.status.success(), "{program} {args:?}: {out:?}");
        };
        let bind = |from: &Path, to: &Path| {
            run_mount("mount", &["--bind".as_ref(), from.as_ref(), to.as_ref()]);
        };
        let umount = |at: &Path| run_mount("umount", &[at.as_ref()]);
        let s = base.join("s");
        let (real, view, sub) = (s.join("real"), s.join("view"), Path::new("sub"));
        std::fs::create_dir_all(real.join(sub)).expect("mkdir real");
        std::fs::create_dir(&view).expect("mkdir view");
        std::fs::write(real.join("sub/f"), b"x").expect("write");
        let s_text = s.to_str().expect("utf8").to_owned();
        // 本番と同じく、`s` の中のマウントを mountinfo から拾って子として渡す。
        let protected = || {
            let text = read_mountinfo_bounded("/proc/thread-self/mountinfo").expect("mountinfo");
            let mounts = parse_mountinfo(&text).expect("parse");
            let id = fs_identity(&mounts, path_mount_id(&s_text).expect("mnt"), &s_text);
            let children = mounts_under(&mounts, &s_text);
            build_protected_roots(&id.expect("id"), &s_text, &children, &child_is_visible)
        };
        let linked = || -> Vec<bool> {
            // やり直しても判定は変わらない（#5952）。
            let until = Instant::now() + Duration::from_secs(60);
            let scan = |r: &ProtectedFsRoot| r.has_hard_linked_files(None, until);
            protected().iter().map(scan).collect()
        };
        // 中で閉じたリンクは、bind で 2 か所に見えても「なし」（状態ルート・子の順）。
        std::fs::hard_link(real.join("sub/f"), real.join("g")).expect("link");
        bind(&real, &view);
        assert_eq!(linked(), [false, false]);
        // 名前 2 つのうち 1 つを外へ移す。bind 越しの同じ名前で埋め合わせない。
        std::fs::rename(real.join("g"), base.join("outside")).expect("rename");
        assert_eq!(linked(), [true, true]);
        // 片方の道だけを別の FS で覆っても、もう片方に見える名前を見落とさない。
        for side in [&real, &view] {
            mount_tmpfs(&side.join(sub));
            assert!(linked()[0], "a name is visible only beside {side:?}");
            umount(&side.join(sub));
        }
        umount(&view);
        // ファイルへの bind は名前に数えない。
        let cover = s.join("cover");
        std::fs::write(&cover, b"").expect("write cover");
        bind(&real.join("sub/f"), &cover);
        assert_eq!(linked(), [true, true]);
        umount(&cover);
        // `/proc` の magic link を開けなければ、別名が無くても「リンクあり」に倒す。
        std::fs::rename(base.join("outside"), real.join("g")).expect("rename back");
        let roots = protected();
        assert!(!roots[0].has_hard_linked_files(None, Instant::now()));
        mount_tmpfs(Path::new("/proc"));
        assert!(roots[0].has_hard_linked_files(None, Instant::now()));
        println!("ok: sec1_2823_overmount");

        fn children_id(children: &[(FsIdentity, String, u64)], p: &str) -> u64 {
            children.iter().find(|c| c.1 == p).map_or(0, |c| c.2)
        }
    }

    /// SEC-1（#1915）: rbind が公開する子マウントが別名で bundle を含むとき、元の位置を問わず拒否する。
    /// bundle の配下だけを指す子マウントや無関係な FS の元は拒否しない。
    #[test]
    fn sec1_rbind_child_mount_containing_bundle_is_rejected() {
        use super::super::mountinfo_identity::parse_mountinfo;
        let info = "10 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                    20 10 8:1 /srv/bundle /bundle rw - ext4 /dev/sda1 rw\n\
                    30 10 8:1 / /opt/export rw - ext4 /dev/sda1 rw\n\
                    40 30 8:1 /srv/bundle /opt/export/inner rw - ext4 /dev/sda1 rw\n\
                    50 10 8:1 /srv/bundle/data /opt/data rw - ext4 /dev/sda1 rw\n\
                    60 10 8:5 / /opt/other rw - ext4 /dev/sda5 rw\n\
                    70 60 8:1 /srv/bundle /opt/other/inner rw - ext4 /dev/sda1 rw\n";
        let mounts = parse_mountinfo(info).expect("parse");
        let bundle = fs_identity(&mounts, 20, "/bundle").expect("bundle");
        // /opt/export 自体は FS の `/` なので祖先として含む（字句検査でも拒否される形）。
        assert_eq!(
            source_contains(&mounts, 30, "/opt/export", true, &bundle),
            Some(true)
        );
        // 子マウント経由の別名: root が `/srv/bundle` の子を持つ別 FS の元を rbind。
        assert_eq!(
            source_contains(&mounts, 60, "/opt/other", true, &bundle),
            Some(true)
        );
        // 非再帰（bind）なら子マウントは公開されず、元自身（8:5）は含まない。
        assert_eq!(
            source_contains(&mounts, 60, "/opt/other", false, &bundle),
            Some(false)
        );
        // bundle の配下だけを指す元は含まない。
        assert_eq!(
            source_contains(&mounts, 50, "/opt/data", true, &bundle),
            Some(false)
        );
        // 位置を特定できない元は None（呼び出し側が fail-closed）。
        assert_eq!(source_contains(&mounts, 99, "/x", true, &bundle), None);
    }

    /// SEC-1（#1915）: 状態ルート配下の子マウントの別名を元にした bind は、start の検査（fork 前）で拒否される。
    #[test]
    fn sec1_start_check_rejects_alias_of_nested_state_mount() {
        use super::super::mountinfo_identity::parse_mountinfo;
        let info = "10 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                    20 10 8:1 /srv/state /state rw - ext4 /dev/sda1 rw\n\
                    30 20 8:2 /c1 /state/c1 rw - ext4 /dev/sda2 rw\n\
                    40 10 8:2 /c1 /alias rw - ext4 /dev/sda2 rw\n\
                    50 10 8:3 / /other rw - ext4 /dev/sda3 rw\n";
        let mounts = parse_mountinfo(info).expect("parse");
        let state_id = fs_identity(&mounts, 20, "/state").expect("state");
        let children = mounts_under(&mounts, "/state");
        assert_eq!(children.len(), 1);
        assert!(source_reaches_protected(
            &mounts, 40, "/alias", true, &state_id, &children
        ));
        assert!(!source_reaches_protected(
            &mounts, 50, "/other", true, &state_id, &children
        ));
        // 子マウントを考慮しない（状態ルートだけの）照合では見逃していた。
        assert!(!source_reaches_protected(
            &mounts,
            40,
            "/alias",
            true,
            &state_id,
            &[]
        ));
        // 位置を特定できない元は fail-closed。
        assert!(source_reaches_protected(
            &mounts, 99, "/x", true, &state_id, &children
        ));
    }
}

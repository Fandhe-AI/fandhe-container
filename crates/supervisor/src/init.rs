//! 孤児コンテナの検知と終了（SUP-8・TASK-165.4・TASK-165.5）。
//!
//! 孤児は「記録に `supervisor_pid` が残っているのに、制御ソケットに listen 側が居ない」コンテナ。supervisor は正常に
//! 終わるとき `supervisor_pid` を `None` に戻すので、残っていれば異常終了（SIGKILL 等）したと分かる。
//! 記録の pid へはシグナルを送らず、生存の判定にも使わない（pid 再利用。SEC-1）。
//! 既定のポリシーは終了で、止めるのは CLI の `stop` と supervisor の起動時の走査（[`scan_orphans`]）だけ（孤児になっただけでは止めない）。
//! re-adopt は PID 1 の同一性の証跡が要り、まだ無い。方式とポリシーは `docs/design/init-mechanism.md`（D3）。

use std::num::NonZeroU32;
use std::path::Path;
use std::time::{Duration, Instant};

use fandhe_container_core::traits::{
    ContainerId, ContainerState, ContainerStatus, ErrorCode, ExplicitStop, GetStateRequest,
    ListStateRequest, StateRecord, StateStore, SupervisionState, TraitError, UpdateStateRequest,
};

use crate::control::client::ListenerProbe;
use crate::notified_thread::NotifiedThread;

/// [`detect_orphan`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OrphanCheck {
    /// 記録に `supervisor_pid` が無い（監視の開始前か、supervisor が正常に終わった後）。
    NotSupervised,
    /// 制御ソケットに listen 側が居る。
    Supervised,
    /// 孤児。`supervisor_pid` は記録値で、照合や送信先には使わない。
    Orphaned {
        /// 記録に残っていた supervisor の pid。
        supervisor_pid: NonZeroU32,
    },
}

/// コンテナ `id` が孤児かを判定する（CLI と supervisor の起動時の走査から呼ぶ。SUP-8）。
///
/// - 前提: `store` は `state_root` を開いたもの
/// - 戻り値: 制御ソケットの不在（`ENOENT`・`ECONNREFUSED`）を確かめ、その前後で記録が変わっていないときだけ `Orphaned`
/// - エラー: `Err` は不在を意味しない（code が `Unavailable` でも）。記録の読み取り・状態ディレクトリの検証・接続の失敗・
///   期限切れ（`Timeout`）・別 uid の相手はそのまま返す。判定の間に記録が書き換わったら `FailedPrecondition`
/// - 副作用: 結果と所要時間を 1 行 1 JSON で stderr へ出す（REPAIR-4）
pub fn detect_orphan(
    store: &dyn StateStore,
    state_root: &Path,
    id: &ContainerId,
    deadline: Instant,
) -> Result<OrphanCheck, TraitError> {
    let started = Instant::now();
    let result = detect(store, state_root, id, deadline).map(|(check, _)| check);
    let outcome = result.as_ref().map(|c| check_word(*c));
    emit(&log_line("detect_orphan", outcome, started.elapsed()));
    result
}

/// [`terminate_orphan`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OrphanTermination {
    /// 孤児ではなかった（判定をそのまま返す）。何も止めず、記録も変えない。
    NotOrphaned(OrphanCheck),
    /// 記録済みの scope のコンテナ cgroup を空にし、記録を `Stopped`（`supervisor_pid` なし）にした。
    /// 明示 stop を記録したかは契機（[`OrphanTrigger`]）に従う。
    Terminated {
        /// `cgroup.kill` の直前にコンテナ cgroup に居たプロセスの数（無い・空なら 0。読めなければ `None`）。
        killed: Option<u32>,
    },
}

/// [`terminate_orphan`] を呼んだ契機。明示 stop を記録するかを決める（SUP-9）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OrphanTrigger {
    /// CLI の `stop`。明示 stop として記録する（unless-stopped で再開させない）。
    ExplicitStop,
    /// supervisor の起動時の走査（[`scan_orphans`]）。利用者は止めていないので明示 stop は記録しない（既存の値は保つ）。
    StartupScan,
}

/// コンテナ `id` が孤児なら終わらせる（D3 の既定ポリシー。CLI の `stop` と起動時の走査から呼ぶ。SUP-8）。
///
/// - 手順: [`detect_orphan`] と同じ判定 → 記録済みの scope の `fc-<id>@<instance>` へ `cgroup.kill` → 空を待つ → 記録を `Stopped`
/// - 明示 stop の記録は `trigger` で決める（[`OrphanTrigger`]。SUP-9）
/// - stop-signal と猶予は省く。PID 1 の同一性の証跡（`docs/design/exec-without-supervisor.md` 案 (iii)）が無く、宛先を
///   確かめられないため。記録の pid へ `kill(2)` は送らない（SEC-1）。止めるのは検証済みの cgroup の中だけ
/// - エラー: 判定のエラーはそのまま。scope の記録が無ければ `FailedPrecondition`（プロセスが居ないと確かめられない）。
///   kill・待ちの失敗（`cgroup.kill` の無いカーネルは `Unimplemented`、期限切れは `Timeout`）は記録を変えずに返す。
///   止めた後に記録が書き換わっていたら `FailedPrecondition`。終了コードは分からないので記録しない
/// - 止めた後の記録の更新は `deadline` を過ぎても猶予（1 秒。`TERMINATED_RECORD_GRACE`）まで待つ。そのため待ちの上限は
///   `deadline` より最大 1 秒延びる（CLI の `stop` も同じ）
/// - 副作用: 結果と所要時間を 1 行 1 JSON で stderr へ出す（REPAIR-4）
pub fn terminate_orphan(
    store: &dyn StateStore,
    state_root: &Path,
    id: &ContainerId,
    deadline: Instant,
    trigger: OrphanTrigger,
) -> Result<OrphanTermination, TraitError> {
    let started = Instant::now();
    let result = terminate(store, state_root, id, deadline, trigger);
    let outcome = result.as_ref().map(|t| match t {
        OrphanTermination::NotOrphaned(c) => check_word(*c),
        OrphanTermination::Terminated { .. } => "terminated",
    });
    emit(&log_line("terminate_orphan", outcome, started.elapsed()));
    result
}

fn terminate(
    store: &dyn StateStore,
    state_root: &Path,
    id: &ContainerId,
    deadline: Instant,
    trigger: OrphanTrigger,
) -> Result<OrphanTermination, TraitError> {
    let (check, record) = detect(store, state_root, id, deadline)?;
    if !matches!(check, OrphanCheck::Orphaned { .. }) {
        return Ok(OrphanTermination::NotOrphaned(check));
    }
    let placement = record.cgroup().ok_or_else(|| {
        TraitError::new(
            ErrorCode::FailedPrecondition,
            "the orphaned container has no recorded cgroup to stop",
        )
    })?;
    let (_, killed) = crate::pid_share::kill_all(id, placement, deadline)?;
    record_stopped(store, &record, trigger, deadline)?;
    Ok(OrphanTermination::Terminated { killed })
}

/// 孤児を止めた後の記録の更新に、`deadline` と別に与える猶予（REPAIR-5）。
pub(crate) const TERMINATED_RECORD_GRACE: Duration = Duration::from_secs(1);

/// 止めた孤児の記録を `Stopped` にする。kill で期限を使い切っても、止めたのに `Running` と `supervisor_pid` が
/// 残らないよう、状態ロックの待ちには少なくとも [`TERMINATED_RECORD_GRACE`] を与える。
fn record_stopped(
    store: &dyn StateStore,
    record: &StateRecord,
    trigger: OrphanTrigger,
    deadline: Instant,
) -> Result<StateRecord, TraitError> {
    let deadline = deadline.max(Instant::now() + TERMINATED_RECORD_GRACE);
    store.update_until(&stopped_request(record, trigger), deadline)
}

/// 止めた孤児の記録の更新。`Stopped` 済みならその状態（終了コード）を保ち、監視者を外す。明示 stop は `trigger` しだい。
fn stopped_request(record: &StateRecord, trigger: OrphanTrigger) -> UpdateStateRequest {
    let status = record.status();
    let next = if status.state() == ContainerState::Stopped {
        status.clone()
    } else {
        ContainerStatus::stopped(status.id().clone(), None)
    };
    let req = UpdateStateRequest::new(next, record.revision()).with_supervision(
        SupervisionState::new(None, record.health(), record.restart_count()),
    );
    match trigger {
        OrphanTrigger::ExplicitStop => req.with_explicit_stop(ExplicitStop::Recorded),
        OrphanTrigger::StartupScan => req,
    }
}

/// 起動時の走査で見る記録の上限（REPAIR-5）。超えた分は見ない（`truncated`）。
pub const MAX_SCAN_RECORDS: usize = 4096;
/// 起動時の走査の全体の期限（REPAIR-5）。孤児 1 件の判定に不在の再試行の窓（約 0.5 秒）がかかるので、1 回で止められる
/// 孤児は数件まで。残りは次の起動か CLI の `stop` が止める。
pub const SCAN_BUDGET: Duration = Duration::from_secs(2);
const SCAN_PAGE_SIZE: NonZeroU32 = NonZeroU32::new(256).unwrap();

/// [`scan_orphans`] の件数（ID は含めない）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OrphanScanReport {
    /// 止めた孤児の数。
    pub terminated: u32,
    /// 判定して止めなかった数（監視中・監視者なし）。
    pub kept: u32,
    /// 判定・終了に失敗した数（止めていない。各 ID の結果は [`terminate_orphan`] のログ）。
    pub failed: u32,
    /// 上限（[`MAX_SCAN_RECORDS`]）か期限で、見ていない記録が残った。
    pub truncated: bool,
}

/// 状態ルートの記録を一覧し、孤児を終わらせる（supervisor の起動時の走査。D3・SUP-8・REPAIR-4・REPAIR-5）。
///
/// - 対象: `supervisor_pid` が残る記録のうち `own`（自分が監視するコンテナ）以外。各件は [`terminate_orphan`]
///   （[`OrphanTrigger::StartupScan`]）で、判定できないものは止めない
/// - 1 件の失敗で止めず、件数と所要時間を 1 行 1 JSON で stderr へ出す。一覧の失敗・期限切れは `Err` で、それまでの件数も返す
/// - 呼び出し元のスレッドで回す。supervisor は監視権の取得の後に専用スレッドで回す（`arm_startup_scan`）
pub fn scan_orphans(
    store: &dyn StateStore,
    state_root: &Path,
    own: &ContainerId,
    deadline: Instant,
) -> (OrphanScanReport, Result<(), TraitError>) {
    let started = Instant::now();
    let mut report = OrphanScanReport::default();
    let result = scan(store, state_root, own, deadline, &mut report);
    emit(&scan_log_line(
        &report,
        result.as_ref().err(),
        started.elapsed(),
    ));
    (report, result)
}

fn scan(
    store: &dyn StateStore,
    state_root: &Path,
    own: &ContainerId,
    deadline: Instant,
    report: &mut OrphanScanReport,
) -> Result<(), TraitError> {
    let mut next = Some(ListStateRequest::new(SCAN_PAGE_SIZE)?);
    let mut page = Vec::new().into_iter();
    let mut seen = 0usize;
    loop {
        // 期限の確認はここだけ: 一覧の取得・各記録の処理の前と、最後の記録の処理の後（完了の報告の前）。
        check_scan_deadline(deadline, report)?;
        let Some(record) = page.next() else {
            let Some(req) = next.take() else {
                return Ok(());
            };
            // ロック待ちと全件の検証にも期限を効かせ、超えたら見ていない記録が残ったとする。
            let list = store.list_until(&req, deadline).inspect_err(|e| {
                report.truncated |= e.code() == ErrorCode::Timeout;
            })?;
            if let Some(cursor) = list.next_cursor().cloned() {
                next = Some(ListStateRequest::new(SCAN_PAGE_SIZE)?.with_cursor(cursor));
            }
            page = list.into_records().into_iter();
            continue;
        };
        if seen >= MAX_SCAN_RECORDS {
            report.truncated = true;
            return Ok(());
        }
        seen += 1;
        let id = record.status().id();
        if id == own || record.supervisor_pid().is_none() {
            continue;
        }
        let slot =
            match terminate_orphan(store, state_root, id, deadline, OrphanTrigger::StartupScan) {
                Ok(OrphanTermination::Terminated { .. }) => &mut report.terminated,
                Ok(_) => &mut report.kept,
                Err(_) => &mut report.failed,
            };
        *slot = slot.saturating_add(1);
    }
}

/// 判定。`Orphaned` のときの記録は接続の後に読み直したもの（終了の更新の CAS に使う）。
fn detect(
    store: &dyn StateStore,
    state_root: &Path,
    id: &ContainerId,
    deadline: Instant,
) -> Result<(OrphanCheck, StateRecord), TraitError> {
    let before = store.get_until(&GetStateRequest::new(id.clone()), deadline)?;
    if before.supervisor_pid().is_none() {
        return Ok((OrphanCheck::NotSupervised, before));
    }
    match crate::control::client::probe_listener(state_root, id, deadline)? {
        ListenerProbe::Present => Ok((OrphanCheck::Supervised, before)),
        ListenerProbe::Absent => {
            let after = store.get_until(&GetStateRequest::new(id.clone()), deadline)?;
            Ok((settle_absent(&before, &after)?, after))
        }
    }
}

fn check_word(check: OrphanCheck) -> &'static str {
    match check {
        OrphanCheck::NotSupervised => "not_supervised",
        OrphanCheck::Supervised => "supervised",
        OrphanCheck::Orphaned { .. } => "orphaned",
    }
}

/// 満杯・書き込み失敗でも結果は返す（ログの欠落は許す。REPAIR-5）。
fn emit(line: &str) {
    let _ = crate::stderr_sink::stderr().emit(line.as_bytes().to_vec());
}

/// 1 件の構造化ログ（値は固定語彙と数値だけ。id・pid は出さない）。
fn log_line(operation: &str, outcome: Result<&str, &TraitError>, elapsed: Duration) -> String {
    let (outcome, code) = match outcome {
        Ok(word) => (word, ""),
        Err(e) => ("error", e.code().as_str()),
    };
    format!(
        "{{\"component\":\"supervisor.init\",\"operation\":\"{operation}\",\"result\":\"{outcome}\",\"code\":\"{code}\",\"elapsed_us\":{}}}\n",
        elapsed.as_micros()
    )
}

fn check_scan_deadline(deadline: Instant, report: &mut OrphanScanReport) -> Result<(), TraitError> {
    if Instant::now() < deadline {
        return Ok(());
    }
    report.truncated = true;
    Err(TraitError::new(
        ErrorCode::Timeout,
        "the orphan scan did not finish within the deadline",
    ))
}

/// 走査の 1 行（件数・固定語彙・数値だけ）。
fn scan_log_line(report: &OrphanScanReport, err: Option<&TraitError>, elapsed: Duration) -> String {
    let (result, code) = err.map_or(("ok", ""), |e| ("error", e.code().as_str()));
    format!(
        "{{\"component\":\"supervisor.init\",\"operation\":\"scan_orphans\",\"result\":\"{result}\",\"code\":\"{code}\",\"terminated\":{},\"kept\":{},\"failed\":{},\"truncated\":{},\"elapsed_us\":{}}}\n",
        report.terminated,
        report.kept,
        report.failed,
        report.truncated,
        elapsed.as_micros()
    )
}

/// 制御ソケットが居なかったときの判定。接続の前後で記録を比べ、正常終了の直後（記録の書き換え）を孤児と取り違えない。
fn settle_absent(before: &StateRecord, after: &StateRecord) -> Result<OrphanCheck, TraitError> {
    if after.revision() != before.revision() {
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "the container state changed during the orphan check",
        ));
    }
    match after.supervisor_pid() {
        Some(supervisor_pid) => Ok(OrphanCheck::Orphaned { supervisor_pid }),
        None => Ok(OrphanCheck::NotSupervised),
    }
}

/// 起動時の走査のスレッドの終わりを待つ上限（走査の期限 [`SCAN_BUDGET`] に、期限の確認の後の 1 件ぶんの余裕と、
/// 止めた後の記録の更新の猶予 [`TERMINATED_RECORD_GRACE`] を足す）。
pub(crate) const STARTUP_SCAN_JOIN_LIMIT: Duration = SCAN_BUDGET
    .saturating_add(Duration::from_secs(1))
    .saturating_add(TERMINATED_RECORD_GRACE);

/// 起動時の走査の受け渡し（入口が arm → 監視権の取得の後に start → 再 launch・終了の前に join）。
enum StartupScan {
    Armed(Box<dyn FnOnce() + Send>),
    Running(NotifiedThread),
}

/// 預けた走査をコンテナ ID ごとに持つ（無い ID は何も預けていない）。supervisor は 1 つの ID しか預けないので数件で済む。
static STARTUP_SCANS: std::sync::Mutex<Vec<(ContainerId, StartupScan)>> =
    std::sync::Mutex::new(Vec::new());

fn startup_scans() -> std::sync::MutexGuard<'static, Vec<(ContainerId, StartupScan)>> {
    STARTUP_SCANS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `id` の預けを取り出す（`pick` が受け入れる状態のときだけ）。
fn take_startup_scan(
    scans: &mut Vec<(ContainerId, StartupScan)>,
    id: &ContainerId,
    pick: fn(&StartupScan) -> bool,
) -> Option<StartupScan> {
    let at = scans.iter().position(|(own, s)| own == id && pick(s))?;
    Some(scans.swap_remove(at).1)
}

/// 起動時の走査（`task`）を、`own` の監視権の取得の後に専用スレッドで 1 回だけ回すよう預ける（D3・SUP-8）。
///
/// - `supervisor_pid` の記録の前に走査すると、その間に SIGKILL されたとき記録が残らず孤児と判定できないため後に回す
/// - スレッドは restart の再 launch（`Threads: 1` が要る）と supervisor の終了の前に [`join_startup_scan`] で待つ
/// - 同じ `own` で預け直すと未起動の預けを置き換える。走っている走査は置き換えず `task` を捨てる（待てなくなるため）
// 預けるのは Linux の起動入口（start_entry）だけで、非 Linux のビルドでは試験以外から呼ばれないため。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn arm_startup_scan(own: ContainerId, task: Box<dyn FnOnce() + Send>) {
    let mut scans = startup_scans();
    match scans.iter_mut().find(|(id, _)| *id == own) {
        Some((_, StartupScan::Running(_))) => {}
        Some((_, slot)) => *slot = StartupScan::Armed(task),
        None => scans.push((own, StartupScan::Armed(task))),
    }
}

/// `id` の監視権を取った直後に呼ぶ。`id` で預けた走査があればスレッドを起こす（無ければ・2 回目以降は何もしない）。
/// 起こせなければ 1 行 1 JSON で報告し、監視は続ける（走査は次の起動か CLI の `stop` が補う）。
pub(crate) fn start_startup_scan(id: &ContainerId) {
    // 起こして Running を戻すまでロックを持つ（その間の join が「起こしていない」と取り違えないため）。
    let mut scans = startup_scans();
    let Some(StartupScan::Armed(task)) =
        take_startup_scan(&mut scans, id, |s| matches!(s, StartupScan::Armed(_)))
    else {
        return;
    };
    match NotifiedThread::spawn("fandhe-orphan-scan", task) {
        Ok(thread) => scans.push((id.clone(), StartupScan::Running(thread))),
        Err(_) => {
            let e = TraitError::new(ErrorCode::Internal, "spawn failed");
            emit(&log_line("startup_scan", Err(&e), Duration::ZERO));
        }
    }
}

/// `id` の起動時の走査のスレッドの終わりを `limit` まで待つ。起こしていなければすぐ `true`。
/// 期限内に終わらなければ `false`（スレッドは残し、次の呼び出しで待てる）。panic は 1 行 1 JSON で報告して `true`。
pub(crate) fn join_startup_scan(id: &ContainerId, limit: Duration) -> bool {
    let started = Instant::now();
    let taken = take_startup_scan(&mut startup_scans(), id, |s| {
        matches!(s, StartupScan::Running(_))
    });
    let Some(StartupScan::Running(thread)) = taken else {
        return true;
    };
    if !thread.finished_within(limit) {
        startup_scans().push((id.clone(), StartupScan::Running(thread)));
        let e = TraitError::new(ErrorCode::Timeout, "join timed out");
        emit(&log_line("startup_scan", Err(&e), started.elapsed()));
        return false;
    }
    if thread.join().is_err() {
        let e = TraitError::new(ErrorCode::Internal, "panicked");
        emit(&log_line("startup_scan", Err(&e), started.elapsed()));
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_container_core::traits::{
        ContainerStatus, CreateStateRequest, DeleteStateRequest, DeleteStateResponse, StateList,
        StateListCursor, StateRevision, SupervisionState,
    };
    use std::sync::mpsc;

    fn record(rev: u64, pid: Option<u32>) -> StateRecord {
        let id = ContainerId::new("c1").unwrap();
        StateRecord::new(
            ContainerStatus::created(id, None),
            std::env::temp_dir().join("b"),
            StateRevision::from_raw(rev),
        )
        .unwrap()
        .with_supervision(SupervisionState::new(
            pid.and_then(NonZeroU32::new),
            None,
            0,
        ))
    }

    /// SUP-8: 接続の前後で記録が同じなら、残った `supervisor_pid` をそのまま孤児として返す。
    #[test]
    fn sup8_513_unchanged_record_with_pid_is_orphaned() {
        let r = record(3, Some(4242));
        assert_eq!(
            settle_absent(&r, &r).unwrap(),
            OrphanCheck::Orphaned {
                supervisor_pid: NonZeroU32::new(4242).unwrap()
            }
        );
    }

    /// SUP-8: 接続の間に supervisor が正常に終わって記録を書き換えたら、孤児と決めずに `FailedPrecondition`。
    #[test]
    fn sup8_513_record_rewritten_during_probe_is_not_orphaned() {
        let e = settle_absent(&record(3, Some(4242)), &record(4, None)).unwrap_err();
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            e.message(),
            "the container state changed during the orphan check"
        );
    }

    fn with_status(status: ContainerStatus) -> StateRecord {
        StateRecord::new(
            status,
            std::env::temp_dir().join("b"),
            StateRevision::from_raw(9),
        )
        .unwrap()
        .with_supervision(SupervisionState::new(NonZeroU32::new(42), None, 2))
    }

    /// SUP-8・SUP-9: 止めた孤児は終了コードなしの明示 stop 済み `Stopped` にし、監視者を外す（再起動の回数は保つ）。
    /// CAS は判定時の revision。
    #[test]
    fn sup8_514_terminated_running_orphan_becomes_stopped_without_exit_code() {
        let id = ContainerId::new("c1").unwrap();
        let req = stopped_request(
            &with_status(ContainerStatus::running(id.clone(), NonZeroU32::new(7))),
            OrphanTrigger::ExplicitStop,
        );
        assert_eq!(req.status(), &ContainerStatus::stopped(id, None));
        assert_eq!(req.expected_revision(), StateRevision::from_raw(9));
        assert_eq!(
            req.supervision(),
            Some(SupervisionState::new(None, None, 2))
        );
        assert_eq!(req.explicit_stop(), Some(ExplicitStop::Recorded));
    }

    /// SUP-8: `Stopped` 済みの孤児（バックオフ中に supervisor が落ちた）は終了コードを保つ。
    #[test]
    fn sup8_514_already_stopped_orphan_keeps_its_exit_code() {
        let id = ContainerId::new("c1").unwrap();
        let req = stopped_request(
            &with_status(ContainerStatus::stopped(id.clone(), Some(3))),
            OrphanTrigger::ExplicitStop,
        );
        assert_eq!(req.status(), &ContainerStatus::stopped(id, Some(3)));
        assert_eq!(req.explicit_stop(), Some(ExplicitStop::Recorded));
    }

    /// SUP-9: 起動時の走査で止めた孤児は明示 stop を記録しない（未指定の update は既存の値を保つ。unless-stopped を妨げない）。
    #[test]
    fn sup9_5510_startup_scan_does_not_record_explicit_stop() {
        let id = ContainerId::new("c1").unwrap();
        let req = stopped_request(
            &with_status(ContainerStatus::running(id.clone(), NonZeroU32::new(7))),
            OrphanTrigger::StartupScan,
        );
        assert_eq!(req.status(), &ContainerStatus::stopped(id, None));
        assert_eq!(
            req.supervision(),
            Some(SupervisionState::new(None, None, 2))
        );
        assert_eq!(req.explicit_stop(), None);
    }

    /// REPAIR-4: 走査の結果は件数だけの 1 行 1 JSON（ID・pid は出さない）。
    #[test]
    fn repair4_5510_scan_log_line() {
        let report = OrphanScanReport {
            terminated: 1,
            kept: 2,
            truncated: true,
            ..OrphanScanReport::default()
        };
        let e = TraitError::new(ErrorCode::Timeout, "x");
        assert_eq!(
            scan_log_line(&report, Some(&e), Duration::from_micros(9)),
            "{\"component\":\"supervisor.init\",\"operation\":\"scan_orphans\",\"result\":\"error\",\"code\":\"TIMEOUT\",\"terminated\":1,\"kept\":2,\"failed\":0,\"truncated\":true,\"elapsed_us\":9}\n"
        );
    }

    /// REPAIR-4: 終了の結果も同じ形の 1 行 1 JSON で出す。
    #[test]
    fn repair4_514_terminate_log_line() {
        assert_eq!(
            log_line(
                "terminate_orphan",
                Ok("terminated"),
                Duration::from_micros(5)
            ),
            "{\"component\":\"supervisor.init\",\"operation\":\"terminate_orphan\",\"result\":\"terminated\",\"code\":\"\",\"elapsed_us\":5}\n"
        );
    }

    /// REPAIR-4: 早期 return・エラーを含む結果ごとに、固定語彙の 1 行 1 JSON を出す。
    #[test]
    fn repair4_513_log_line_has_outcome_code_and_elapsed() {
        let us = Duration::from_micros(1234);
        let pid = NonZeroU32::new(7).unwrap();
        let cases = [
            (Ok(OrphanCheck::NotSupervised), "not_supervised", ""),
            (Ok(OrphanCheck::Supervised), "supervised", ""),
            (
                Ok(OrphanCheck::Orphaned {
                    supervisor_pid: pid,
                }),
                "orphaned",
                "",
            ),
            (
                Err(TraitError::new(ErrorCode::Timeout, "x")),
                "error",
                "TIMEOUT",
            ),
        ];
        for (result, outcome, code) in cases {
            assert_eq!(
                log_line("detect_orphan", result.as_ref().map(|c| check_word(*c)), us),
                format!(
                    "{{\"component\":\"supervisor.init\",\"operation\":\"detect_orphan\",\"result\":\"{outcome}\",\"code\":\"{code}\",\"elapsed_us\":1234}}\n"
                )
            );
        }
    }

    fn sup_record(id: &str, pid: Option<u32>) -> StateRecord {
        StateRecord::new(
            ContainerStatus::created(ContainerId::new(id).unwrap(), None),
            std::env::temp_dir().join("b"),
            StateRevision::from_raw(1),
        )
        .unwrap()
        .with_supervision(SupervisionState::new(
            pid.and_then(NonZeroU32::new),
            None,
            0,
        ))
    }

    /// 一覧は位置をカーソルにしてページで返す。get は監視者なしの記録を返す（判定は `NotSupervised`＝kept で、
    /// 制御ソケットを見に行かない）。
    struct ListStore(Vec<StateRecord>);

    impl StateStore for ListStore {
        fn create(&self, _: &CreateStateRequest) -> Result<StateRecord, TraitError> {
            Err(TraitError::new(ErrorCode::Unimplemented, "fake"))
        }
        fn update(&self, _: &UpdateStateRequest) -> Result<StateRecord, TraitError> {
            Err(TraitError::new(ErrorCode::Unimplemented, "fake"))
        }
        fn get(&self, req: &GetStateRequest) -> Result<StateRecord, TraitError> {
            Ok(sup_record(req.id().as_str(), None))
        }
        fn list(&self, req: &ListStateRequest) -> Result<StateList, TraitError> {
            let from: usize = req.cursor().map_or(0, |c| c.as_str().parse().unwrap());
            let to = self.0.len().min(from + req.page_size().get() as usize);
            let next =
                (to < self.0.len()).then(|| StateListCursor::from_raw(to.to_string()).unwrap());
            Ok(StateList::new(self.0[from..to].to_vec(), next))
        }
        fn delete(&self, _: &DeleteStateRequest) -> Result<DeleteStateResponse, TraitError> {
            Err(TraitError::new(ErrorCode::Unimplemented, "fake"))
        }
    }

    /// `n` 件の記録。`with_pid` の位置だけ `supervisor_pid` を持つ（他は走査が読み飛ばす）。
    fn records(n: usize, with_pid: &[usize]) -> Vec<StateRecord> {
        (0..n)
            .map(|i| sup_record(&format!("c{i}"), with_pid.contains(&i).then_some(7)))
            .collect()
    }

    fn scan_counts(store: &ListStore) -> (OrphanScanReport, Result<(), ErrorCode>) {
        let own = ContainerId::new("own").unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        let (report, result) = scan_orphans(store, Path::new("/nonexistent"), &own, deadline);
        (report, result.map_err(|e| e.code()))
    }

    /// SUP-8・REPAIR-5: 2 ページ目（`next_cursor`）の記録も判定し、自分の記録は飛ばす。
    #[test]
    fn sup8_5526_scan_reads_next_page() {
        let mut recs = records(300, &[0, 299]);
        recs.push(sup_record("own", Some(7)));
        let (report, result) = scan_counts(&ListStore(recs));
        assert_eq!(result, Ok(()));
        let want = OrphanScanReport {
            kept: 2,
            ..OrphanScanReport::default()
        };
        assert_eq!(report, want);
    }

    /// REPAIR-5: 上限ちょうどは全件を見て `truncated` にしない。上限を超えた分は見ずに `truncated`。
    #[test]
    fn repair5_5526_scan_truncates_after_max_records() {
        let last = MAX_SCAN_RECORDS - 1;
        let (report, result) = scan_counts(&ListStore(records(MAX_SCAN_RECORDS, &[0, last])));
        assert_eq!(result, Ok(()));
        let want = OrphanScanReport {
            kept: 2,
            ..OrphanScanReport::default()
        };
        assert_eq!(report, want);

        let over = MAX_SCAN_RECORDS;
        let recs = records(MAX_SCAN_RECORDS + 1, &[0, over]);
        let (report, result) = scan_counts(&ListStore(recs));
        assert_eq!(result, Ok(()));
        let want = OrphanScanReport {
            kept: 1,
            truncated: true,
            ..OrphanScanReport::default()
        };
        assert_eq!(report, want);
    }

    /// SUP-8・D3: 走査の預けは ID ごと。別の ID を預けても、走っている走査を待てる。
    #[test]
    fn sup8_5526_arm_for_other_id_keeps_running_scan() {
        let (a, b) = (
            ContainerId::new("scan5526a").unwrap(),
            ContainerId::new("scan5526b").unwrap(),
        );
        let (release_tx, release_rx) = mpsc::channel::<()>();
        arm_startup_scan(
            a.clone(),
            Box::new(move || {
                let _ = release_rx.recv();
            }),
        );
        start_startup_scan(&a);
        arm_startup_scan(b.clone(), Box::new(|| {}));
        assert!(!join_startup_scan(&a, Duration::from_millis(50)));
        // b は起こしていないので待つものが無い。
        assert!(join_startup_scan(&b, Duration::ZERO));
        release_tx.send(()).unwrap();
        assert!(join_startup_scan(&a, Duration::from_secs(10)));
    }

    /// SUP-8・D3: 別の ID の start は預けを起こさない。預けた ID の start で 1 回だけ走る。
    #[test]
    fn sup8_5526_start_for_other_id_is_ignored() {
        let own = ContainerId::new("scan5526own").unwrap();
        let other = ContainerId::new("scan5526other").unwrap();
        let (tx, rx) = mpsc::channel();
        arm_startup_scan(
            own.clone(),
            Box::new(move || {
                let _ = tx.send(());
            }),
        );
        start_startup_scan(&other);
        assert!(join_startup_scan(&own, Duration::ZERO));
        assert_eq!(rx.try_recv(), Err(mpsc::TryRecvError::Empty));
        start_startup_scan(&own);
        assert!(join_startup_scan(&own, Duration::from_secs(10)));
        assert_eq!(rx.try_recv(), Ok(()));
    }

    /// CORE-10・SUP-1・SUP-8: 待ち始めてすぐ終わる走査を、一定間隔（5 ms）眠り切らずに回収して戻る。
    /// 混んだ機械では 1 回ごとの時間が延びるので、いちばん短い回で見る（眠り切る実装は、待った回が 5 ms 以上かかる）。
    #[test]
    fn core10_sup8_join_returns_as_soon_as_the_scan_ends() {
        let id = ContainerId::new("scanfast").unwrap();
        let fastest = (0..20)
            .map(|_| {
                let (go, started) = mpsc::channel::<()>();
                arm_startup_scan(
                    id.clone(),
                    Box::new(move || {
                        let _ = started.recv();
                        // join が先に待ち始めるだけの間、終わらずに回る。
                        let end = Instant::now() + Duration::from_millis(1);
                        while Instant::now() < end {
                            std::hint::spin_loop();
                        }
                    }),
                );
                start_startup_scan(&id);
                let start = Instant::now();
                go.send(()).unwrap();
                assert!(join_startup_scan(&id, Duration::from_secs(10)));
                start.elapsed()
            })
            .min()
            .unwrap();
        assert!(fastest < Duration::from_millis(5), "{fastest:?}");
    }

    /// REPAIR-5・SUP-8: 終わらない走査は期限で `false` に戻り、待つ間に一定間隔で起きない。放せば次の join で回収できる。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair5_sup8_join_gives_up_at_the_deadline_without_polling() {
        let sleeps = || -> u64 {
            std::fs::read_to_string("/proc/thread-self/status")
                .unwrap()
                .lines()
                .find_map(|l| l.strip_prefix("voluntary_ctxt_switches:"))
                .and_then(|v| v.trim().parse().ok())
                .unwrap()
        };
        let id = ContainerId::new("scanstuck").unwrap();
        let (release, gate) = mpsc::channel::<()>();
        arm_startup_scan(
            id.clone(),
            Box::new(move || {
                let _ = gate.recv();
            }),
        );
        start_startup_scan(&id);
        let limit = Duration::from_millis(500);
        let (start, before) = (Instant::now(), sleeps());
        assert!(!join_startup_scan(&id, limit));
        let (took, slept) = (start.elapsed(), sleeps() - before);
        assert!(took >= limit, "{took:?}");
        assert!(took < limit + Duration::from_secs(2), "{took:?}");
        // 5 ms ごとの見直しなら約 100 回眠る。
        assert!(slept < 30, "slept {slept} times");
        drop(release);
        assert!(join_startup_scan(&id, Duration::from_secs(10)));
    }

    /// SUP-8・REPAIR-4: 走査のスレッドが panic しても join は `true` を返し（supervisor は続く）、預けは残らない。
    #[test]
    fn sup8_5526_join_reports_panicked_scan_and_continues() {
        let id = ContainerId::new("scan5526panic").unwrap();
        arm_startup_scan(id.clone(), Box::new(|| panic!("scan panicked in test")));
        start_startup_scan(&id);
        assert!(join_startup_scan(&id, Duration::from_secs(10)));
        assert!(!startup_scans().iter().any(|(own, _)| *own == id));
    }

    /// SUP-8・REPAIR-5: kill で期限を使い切っても、止めた孤児の記録の更新は猶予の中で済ませる
    /// （`Running`・`supervisor_pid` 付きのまま残さない）。実のファイルの状態ストアで、状態ロックを
    /// 期限の後・猶予の中で放し、保存された記録を読み直して照合する。
    #[cfg(unix)]
    #[test]
    fn sup8_repair5_5686_stopped_record_is_saved_within_grace_after_deadline() {
        use fandhe_container_core::state_store::{FileStateStore, LOCK_FILE_NAME, StateRoot};
        use std::os::unix::fs::PermissionsExt;
        let scratch = crate::scratch_root::ScratchDir::new("fc5686", Duration::from_secs(10));
        let (bundle, dir) = (scratch.path().join("bundle"), scratch.path().join("root"));
        std::fs::create_dir(&bundle).unwrap();
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = FileStateStore::open(StateRoot::from_override(dir.clone()).unwrap()).unwrap();
        let id = ContainerId::new("c5686").unwrap();
        let req = CreateStateRequest::new(ContainerStatus::created(id.clone(), None), bundle);
        let created = store.create(&req.unwrap()).unwrap();
        let pid = SupervisionState::new(NonZeroU32::new(4242), None, 0);
        let orphan = store
            .update(
                &UpdateStateRequest::new(created.status().clone(), created.revision())
                    .with_supervision(pid),
            )
            .unwrap();

        let lock = std::fs::File::open(dir.join(LOCK_FILE_NAME)).unwrap();
        lock.lock().unwrap();
        let deadline = Instant::now();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(lock);
        });
        let written = record_stopped(&store, &orphan, OrphanTrigger::StartupScan, deadline);
        releaser.join().unwrap();
        assert_eq!(
            written.map(|r| r.revision()).map_err(|e| e.code()),
            Ok(StateRevision::from_raw(2))
        );
        let saved = store.get(&GetStateRequest::new(id.clone())).unwrap();
        assert_eq!(saved.status(), &ContainerStatus::stopped(id, None));
        assert_eq!(saved.supervisor_pid(), None);
    }
}

//! 猶予停止（stop-signal → 猶予 → SIGKILL → `Stopped` の確認。SUP-9・CLI-1・CRI-2）。
//!
//! 起動ハンドルを持たない呼び出し元（CLI と plugin-cri の `stop`）のための共有部品で、送信は制御チャネルの signaler、終了の
//! 確認は状態ストアの記録で行う。起動ハンドルを持つ側の部品は [`crate::restart::stop_with_grace`]。
//!
//! - `state.json` の pid へ生の `kill(2)` は送らない（PID 再利用で無関係なプロセスを止めない。SEC-1・CORE-1）。
//! - 予算なしの最悪は `grace + 42 秒`（読み取り 5 + 送信 11 + 読み取り 5 + 送信 11 + 待ち 10。REPAIR-5）。
//! - 残余: 猶予の途中で呼び出し元が死ぬと SIGKILL は送られない（stop の意図は supervisor に記録済み）。

use std::sync::Arc;
use std::time::{Duration, Instant};

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::oci_runtime::{
    KillTimeout, LAUNCHER_REPLY_GRACE, ProcessSignaler, kill,
};
use fandhe_container_core::state_store::STATE_LOCK_TIMEOUT;
use fandhe_container_core::traits::{
    ContainerId, ContainerState, ContainerStatus, ErrorCode, GetStateRequest, KillRequest, Signal,
    StateStore, StopRequest, TraitError,
};

/// SIGKILL を送った後に Stopped への遷移を待つ上限（REPAIR-5）。
pub const STOP_KILL_WAIT: Duration = Duration::from_secs(5);
/// 予算を使い切って stop の次の段を始められなかったときの固定文言。
pub const MSG_STOP_BUDGET: &str = "container stop did not fit in the delete budget";
/// 猶予後の SIGKILL でも Stopped にならなかったときの固定文言。
pub const MSG_STOP_DEADLINE: &str = "container did not stop within the deadline";
/// Stopped への遷移を状態ストアで見る間隔。
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// `req.signal()` を送り、`req.grace()` の間に Stopped にならなければ SIGKILL を送って確認する。
///
/// - 前提: `stop_signaler` は stop の意図を supervisor に記録させてから届ける（再起動させない。SUP-9）。
///   `plain_signaler` は意図なしで、SIGKILL の段だけが使う
/// - 戻り値: `Stopped`。停止済みと、未起動（pid なし）の `Created` には何も送らない
/// - エラー: SIGKILL の後 [`STOP_KILL_WAIT`] で止まらない・`budget` の残りが次の段の最悪の所要に足りない（その段を
///   始めない）なら `Timeout`。送信の失敗はコードを保つ
pub fn stop_within(
    store: &dyn StateStore,
    recorder: &OpRecorder,
    stop_signaler: &Arc<dyn ProcessSignaler>,
    plain_signaler: &Arc<dyn ProcessSignaler>,
    req: &StopRequest,
    budget: Option<Duration>,
) -> Result<ContainerStatus, TraitError> {
    let budget = StopBudget::start(budget);
    let id = req.id();
    let status = read_status(store, id, &budget)?;
    match status.state() {
        // 冪等: 停止済みには何も送らない。
        ContainerState::Stopped => return Ok(status),
        ContainerState::Running => {}
        // 未起動（pid なし）の Created は止めるプロセスが無く、既に停止済みと同じである。記録は書き換えず
        // 停止済みの状態を返す（削除は core が pid なしの Created を許す。CRI-2・CORE-2）。
        ContainerState::Created if status.pid().is_none() => {
            return Ok(ContainerStatus::stopped(id.clone(), None));
        }
        // pid つきの Created は生きているため Running と同じく停止する。
        ContainerState::Created => {}
        // Creating と、将来追加される状態は送らずに拒否する（fail-closed）。
        _ => {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "container is not running",
            ));
        }
    }
    let first = KillRequest::new(id.clone(), req.signal());
    // 送信の失敗後の読み直しで Stopped を観測済みなら、追加の読み取りをせずそれを返す。
    if let Some(s) = send_or_observe_exit(store, recorder, stop_signaler, &first, &budget)? {
        return Ok(s);
    }
    if let Some(s) = wait_stopped(store, id, req.grace(), &budget)? {
        return Ok(s);
    }
    // 意図は最初のシグナルの段階で記録済みのため、SIGKILL は意図なしの signaler で送る。
    let sigkill = KillRequest::new(id.clone(), Signal::SIGKILL);
    if let Some(s) = send_or_observe_exit(store, recorder, plain_signaler, &sigkill, &budget)? {
        return Ok(s);
    }
    match wait_stopped(store, id, STOP_KILL_WAIT, &budget)? {
        Some(s) => Ok(s),
        None => Err(TraitError::new(ErrorCode::Timeout, MSG_STOP_DEADLINE)),
    }
}

/// `stop_within` の予算。stop を始めた時点からの期限を持ち、各段を「残り ≥ その段の最悪の所要」のときだけ許す。
///
/// `deadline` が `None` なら予算なし（常に許す）。
struct StopBudget {
    deadline: Option<Instant>,
}

/// 状態の読み取り 1 回の最悪の所要（`StateStore` の呼び出し 1 回 = `STATE_LOCK_TIMEOUT`）。
const GET_NEED: Duration = STATE_LOCK_TIMEOUT;
/// シグナル送信 1 段の最悪の所要: core の `kill` の中の `get`（`STATE_LOCK_TIMEOUT`）+ signaler の期限
/// （`KillTimeout::DEFAULT` + `LAUNCHER_REPLY_GRACE`）。
const KILL_NEED: Duration = STATE_LOCK_TIMEOUT
    .saturating_add(KillTimeout::DEFAULT)
    .saturating_add(LAUNCHER_REPLY_GRACE);

impl StopBudget {
    fn start(budget: Option<Duration>) -> Self {
        Self {
            deadline: budget.and_then(|b| Instant::now().checked_add(b)),
        }
    }

    /// 残りが `need` 以上なら許す。足りなければ固定文言の `Timeout`。
    fn admit(&self, need: Duration) -> Result<(), TraitError> {
        match self.deadline {
            Some(d) if d.saturating_duration_since(Instant::now()) < need => {
                Err(TraitError::new(ErrorCode::Timeout, MSG_STOP_BUDGET))
            }
            _ => Ok(()),
        }
    }
}

/// 予算の許す範囲で状態を 1 回読む（`StateStore` の呼び出し 1 回 = `STATE_LOCK_TIMEOUT` を数える）。
fn read_status(
    store: &dyn StateStore,
    id: &ContainerId,
    budget: &StopBudget,
) -> Result<ContainerStatus, TraitError> {
    budget.admit(GET_NEED)?;
    store
        .get(&GetStateRequest::new(id.clone()))
        .map(|r| r.status().clone())
}

/// シグナルを 1 回送る。直前に終了していて core が `FAILED_PRECONDITION` を返したときは、記録を読み直し
/// Stopped ならそれを成功として扱う（stop の競合）。それ以外の失敗はコードを保ったまま返す。
///
/// 送信の前に [`KILL_NEED`] を、失敗後の読み直しの前に [`GET_NEED`] を予算に照らす。読み直しを許されなければ
/// 元の失敗をそのまま返す。
/// 戻り値の `Some` は読み直しで観測済みの Stopped（呼び出し元は追加の読み取りなしでそれを返す）。
fn send_or_observe_exit(
    store: &dyn StateStore,
    recorder: &OpRecorder,
    signaler: &Arc<dyn ProcessSignaler>,
    req: &KillRequest,
    budget: &StopBudget,
) -> Result<Option<ContainerStatus>, TraitError> {
    budget.admit(KILL_NEED)?;
    match kill(store, recorder, signaler, req, &KillTimeout::default()) {
        Ok(_) => Ok(None),
        Err(e) => {
            let e = TraitError::from(e);
            // 直前に終了した場合、core は FAILED_PRECONDITION を返し、本番の制御チャネルは supervisor が
            // ソケットを閉じた後の接続・読み取りの失敗を UNAVAILABLE で返す。どちらも記録を読み直す（CRI-2）。
            if matches!(
                e.code(),
                ErrorCode::FailedPrecondition | ErrorCode::Unavailable
            ) && let Ok(s) = read_status(store, req.id(), budget)
                && s.state() == ContainerState::Stopped
            {
                // 観測済みの Stopped を呼び出し元へ返し、追加の読み取りを省く。
                return Ok(Some(s));
            }
            Err(e)
        }
    }
}

/// `within` まで状態ストアを見て、Stopped になれば状態を返す（`within` が 0 なら 1 回だけ見る。REPAIR-5）。
///
/// 期限つきのポーリングの最悪は `within + STATE_LOCK_TIMEOUT`（最後の読み取りが期限の直前に始まりうる）。
/// 各読み取りは予算に照らして許されたときだけ出す。
fn wait_stopped(
    store: &dyn StateStore,
    id: &ContainerId,
    within: Duration,
    budget: &StopBudget,
) -> Result<Option<ContainerStatus>, TraitError> {
    let deadline = Instant::now().checked_add(within);
    loop {
        let status = read_status(store, id, budget)?;
        if status.state() == ContainerState::Stopped {
            return Ok(Some(status));
        }
        let remaining = match deadline {
            Some(d) => d.saturating_duration_since(Instant::now()),
            None => within,
        };
        if remaining.is_zero() {
            return Ok(None);
        }
        std::thread::sleep(remaining.min(STOP_POLL_INTERVAL));
    }
}

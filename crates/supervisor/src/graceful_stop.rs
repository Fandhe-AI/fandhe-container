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

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;
    use std::sync::Mutex;

    use fandhe_container_core::traits::{
        CreateStateRequest, DeleteStateRequest, DeleteStateResponse, ListStateRequest, StateList,
        StateRecord, StateRevision, UpdateStateRequest,
    };

    use super::*;

    /// signaler の種別（stop の意図つきか、意図なしか）。
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Kind {
        Stop,
        Plain,
    }

    /// 状態ストアと signaler が共有する模擬の世界。時間でなく、読み取りの回数とシグナルで状態を進める。
    struct World {
        status: ContainerStatus,
        gets: u32,
        sent: Vec<(Kind, Signal)>,
        /// この回数目の `get` から Stopped を返す。
        stop_on_get: Option<u32>,
        /// このシグナルを受けたら Stopped にする。
        stop_on_signal: Option<Signal>,
        /// 送信をこのコードで失敗させる。
        fail: Option<ErrorCode>,
    }

    fn cid() -> ContainerId {
        ContainerId::new("c1").unwrap()
    }

    fn running() -> ContainerStatus {
        ContainerStatus::running(cid(), NonZeroU32::new(4242))
    }

    fn exited() -> ContainerStatus {
        ContainerStatus::stopped(cid(), Some(143))
    }

    impl World {
        fn new(status: ContainerStatus) -> Self {
            Self {
                status,
                gets: 0,
                sent: Vec::new(),
                stop_on_get: None,
                stop_on_signal: None,
                fail: None,
            }
        }
    }

    struct FakeStore(Arc<Mutex<World>>);

    fn unused<T>() -> Result<T, TraitError> {
        Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
    }

    impl StateStore for FakeStore {
        fn create(&self, _: &CreateStateRequest) -> Result<StateRecord, TraitError> {
            unused()
        }
        fn get(&self, _: &GetStateRequest) -> Result<StateRecord, TraitError> {
            let mut w = self.0.lock().unwrap();
            w.gets += 1;
            if w.stop_on_get.is_some_and(|n| w.gets >= n) {
                w.status = exited();
            }
            StateRecord::new(
                w.status.clone(),
                std::env::temp_dir().join("b"),
                StateRevision::INITIAL,
            )
        }
        fn update(&self, _: &UpdateStateRequest) -> Result<StateRecord, TraitError> {
            unused()
        }
        fn delete(&self, _: &DeleteStateRequest) -> Result<DeleteStateResponse, TraitError> {
            unused()
        }
        fn list(&self, _: &ListStateRequest) -> Result<StateList, TraitError> {
            unused()
        }
    }

    struct FakeSignaler(Kind, Arc<Mutex<World>>);

    impl ProcessSignaler for FakeSignaler {
        fn signal(
            &self,
            _: &ContainerId,
            _: NonZeroU32,
            signal: Signal,
            _: Instant,
        ) -> Result<(), TraitError> {
            let mut w = self.1.lock().unwrap();
            w.sent.push((self.0, signal));
            if w.stop_on_signal == Some(signal) {
                w.status = exited();
            }
            match w.fail {
                Some(code) => Err(TraitError::new(code, "injected signaler failure")),
                None => Ok(()),
            }
        }
    }

    /// `stop_within` の結果・`get` の回数・送信の記録。
    type Outcome = (
        Result<ContainerStatus, (ErrorCode, String)>,
        u32,
        Vec<(Kind, Signal)>,
    );

    /// `stop_within` を 1 回呼び、呼び終えた後の [`Outcome`] を返す。
    fn stop(world: World, grace: Duration, budget: Option<Duration>) -> Outcome {
        let world = Arc::new(Mutex::new(world));
        let intent: Arc<dyn ProcessSignaler> =
            Arc::new(FakeSignaler(Kind::Stop, Arc::clone(&world)));
        let plain: Arc<dyn ProcessSignaler> =
            Arc::new(FakeSignaler(Kind::Plain, Arc::clone(&world)));
        let result = stop_within(
            &FakeStore(Arc::clone(&world)),
            &OpRecorder::new(),
            &intent,
            &plain,
            &StopRequest::new(cid(), grace).unwrap(),
            budget,
        )
        .map_err(|e| (e.code(), e.message().to_string()));
        let w = world.lock().unwrap();
        (result, w.gets, w.sent.clone())
    }

    /// 試験の間に使い切らない猶予（`StopRequest` の上限の 24 時間）。
    const LONG_GRACE: Duration = Duration::from_secs(24 * 60 * 60);

    /// SUP-9・CRI-2: 停止済みと未起動（pid なし）の Created は、何も送らず 1 回の読み取りで Stopped を返す。
    #[test]
    fn sup9_cri2_nothing_to_stop_returns_stopped_without_sending() {
        let already = ContainerStatus::stopped(cid(), Some(3));
        assert_eq!(
            stop(World::new(already.clone()), LONG_GRACE, None),
            (Ok(already), 1, vec![])
        );
        assert_eq!(
            stop(
                World::new(ContainerStatus::created(cid(), None)),
                LONG_GRACE,
                None
            ),
            (Ok(ContainerStatus::stopped(cid(), None)), 1, vec![])
        );
    }

    /// SUP-9: Creating には何も送らず FAILED_PRECONDITION で拒否する（fail-closed）。
    #[test]
    fn sup9_creating_is_rejected_without_sending() {
        assert_eq!(
            stop(
                World::new(ContainerStatus::creating(cid())),
                LONG_GRACE,
                None
            ),
            (
                Err((
                    ErrorCode::FailedPrecondition,
                    "container is not running".to_string()
                )),
                1,
                vec![]
            )
        );
    }

    /// SUP-9: pid つきの Created と Running は、猶予の途中で Stopped になれば意図つきの SIGTERM 1 回だけで終わる。
    /// 読み取りは入口・core の kill・猶予の間の 3 回の計 5 回（5 回目で Stopped）。
    #[test]
    fn sup9_stops_within_grace_without_sigkill() {
        for status in [
            running(),
            ContainerStatus::created(cid(), NonZeroU32::new(4242)),
        ] {
            let mut world = World::new(status);
            world.stop_on_get = Some(5);
            assert_eq!(
                stop(world, LONG_GRACE, None),
                (Ok(exited()), 5, vec![(Kind::Stop, Signal::SIGTERM)])
            );
        }
    }

    /// SUP-9・REPAIR-5: 猶予（0）で止まらなければ、意図なしの signaler で SIGKILL へ切り替える。
    /// 読み取りは入口・SIGTERM の kill・猶予後・SIGKILL の kill・SIGKILL 後の 5 回。
    #[test]
    fn sup9_repair5_escalates_to_plain_sigkill_after_grace() {
        let mut world = World::new(running());
        world.stop_on_signal = Some(Signal::SIGKILL);
        assert_eq!(
            stop(world, Duration::ZERO, None),
            (
                Ok(exited()),
                5,
                vec![
                    (Kind::Stop, Signal::SIGTERM),
                    (Kind::Plain, Signal::SIGKILL)
                ]
            )
        );
    }

    /// REPAIR-5: 予算が次の段の最悪の所要（読み取り 5 秒・送信 11 秒）に足りなければ、その段を始めず TIMEOUT。
    #[test]
    fn repair5_short_budget_refuses_the_next_stage() {
        for (budget_secs, gets) in [(0, 0), (10, 1)] {
            assert_eq!(
                stop(
                    World::new(running()),
                    LONG_GRACE,
                    Some(Duration::from_secs(budget_secs))
                ),
                (
                    Err((
                        ErrorCode::Timeout,
                        "container stop did not fit in the delete budget".to_string()
                    )),
                    gets,
                    vec![]
                ),
                "budget {budget_secs}s"
            );
        }
    }

    /// SUP-9・CRI-2: 送信が終了と競合して失敗しても、読み直して Stopped なら成功。追加の読み取りはしない。
    #[test]
    fn sup9_cri2_send_failure_rereads_and_accepts_stopped() {
        for code in [ErrorCode::FailedPrecondition, ErrorCode::Unavailable] {
            let mut world = World::new(running());
            world.stop_on_signal = Some(Signal::SIGTERM);
            world.fail = Some(code);
            assert_eq!(
                stop(world, LONG_GRACE, None),
                (Ok(exited()), 3, vec![(Kind::Stop, Signal::SIGTERM)]),
                "{code:?}"
            );
        }
    }

    /// SUP-9: 読み直しても Running なら元の失敗を返し、SIGKILL へ進まない。競合を表さないコードは、記録が
    /// Stopped でも読み直さない。
    #[test]
    fn sup9_send_failure_is_kept_when_not_an_exit_race() {
        for (code, stop_on_signal, gets) in [
            (ErrorCode::FailedPrecondition, None, 3),
            (ErrorCode::Unavailable, None, 3),
            (ErrorCode::Internal, Some(Signal::SIGTERM), 2),
        ] {
            let mut world = World::new(running());
            world.stop_on_signal = stop_on_signal;
            world.fail = Some(code);
            assert_eq!(
                stop(world, LONG_GRACE, None),
                (
                    Err((code, "injected signaler failure".to_string())),
                    gets,
                    vec![(Kind::Stop, Signal::SIGTERM)]
                ),
                "{code:?}"
            );
        }
    }
}

//! `ContainerRuntime` を plugin 境界へ転送する proxy と、`PluginSession` の包み（PLUG-1・PLUG-4・
//! REPAIR-3・REPAIR-5・ERR-1・SEC-1・#4664）。
//!
//! 設計は docs/design/plugin-backend-wiring.md 4.3（案 A の DTO・ID の検証・エラーの写像）。呼び出し側
//! （W4 の入口・CLI の非 Linux 経路）は [`PluginContainerRuntime`] を `Box<dyn ContainerRuntime>` として
//! 受け取る。往復・採番・応答のエンベロープの検証は親の [`RuntimeRpcSession`] が行い、本モジュールは
//! core の型と DTO の変換と、応答の本体（種別・id・状態と pid / exit_code の組）の検査だけを持つ。

use std::sync::{Mutex, MutexGuard, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

use fandhe_container_plugin::{
    CreateBody, DeleteBody, Frame, IdBody, KillBody, PeerAuthObserver, PluginCallOutcome,
    PluginError, PluginErrorCode, PluginSession, RuntimeAnnotations, RuntimeBundle, RuntimeId,
    RuntimeKillTarget, RuntimeRequest, RuntimeResponse, RuntimeSignal, RuntimeState, StatusBody,
    StopBody, StopGraceMillis,
};

use super::{FrameExchange, RuntimeRpcSession, trait_error_from_plugin};
use crate::traits::{
    ContainerId, ContainerInstance, ContainerRuntime, ContainerState, ContainerStatus,
    CreateRequest, DeleteRequest, DeleteResponse, ErrorCode, KillRequest, KillTarget, StartRequest,
    StateRequest, StopRequest, TraitError, WaitExitRequest,
};

/// バックエンド plugin へ各操作を転送する `ContainerRuntime` の実装（`plugin` feature。#4664）。
///
/// - 1 つのセッションを `Mutex` で包み、複数スレッドからの呼び出しを 1 往復ずつ直列にする
/// - 応答の種別が操作と合わない・id が要求と違う・状態と pid / exit_code の組が表せない（created・running
///   は exit_code を持たない、stopped は pid を持たない、creating はどちらも持たない）・create の結果が
///   created でない、のどれでもセッションを閉じ、`Internal`（`DataLoss` の写し）を返す。以後の呼び出しは
///   往復せず `Unavailable`（閉じたセッションは再利用しない）
/// - plugin の `Error` の応答は code だけを [`trait_error_from_plugin`] で写す（`Unimplemented` は
///   `Unimplemented` のまま）。message は固定文言で、plugin の文字列を含まない
/// - インスタンス識別子（契約 16）は状態の応答から [`ContainerStatus::with_instance`] で付け、落とさない
/// - 1 往復は呼び出しごとの期限を受け取れない（[`FrameExchange::round_trip_limit`] で一律）。そこで
///   往復の期限に収まらない約束は往復の前に断る: stop の猶予が期限の半分を超えれば `FailedPrecondition`、
///   wait_exit の残り時間が期限より短ければ往復せず `Timeout`（REPAIR-5）
///
/// # 段階 1 の制限（REPAIR-3）
///
/// start は往復せず固定の `FailedPrecondition` を返す（入出力・ログの受け渡しの設計が済むまで。
/// plugin-backend-wiring.md 4.3）。create は core の `CreateRequest` が instance を持たないため
/// `instance: null` で送る。長い猶予の stop（kill と state の短い往復への分割）は W9 で扱う。
pub struct PluginContainerRuntime<X> {
    session: Mutex<RuntimeRpcSession<X>>,
    round_trip_limit: Duration,
}

impl<X> std::fmt::Debug for PluginContainerRuntime<X> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginContainerRuntime")
            .finish_non_exhaustive()
    }
}

/// core の要求を DTO の上限で表せないとき（core と plugin の上限がずれたとき）の固定のエラー。
fn unencodable() -> TraitError {
    TraitError::new(
        ErrorCode::InvalidArgument,
        "request cannot be encoded for the plugin backend",
    )
}

fn runtime_id(id: &ContainerId) -> Result<RuntimeId, TraitError> {
    RuntimeId::new(id.as_str()).map_err(|_| unencodable())
}

fn runtime_signal(signal: u8) -> Result<RuntimeSignal, TraitError> {
    RuntimeSignal::new(signal).map_err(|_| unencodable())
}

/// 猶予をミリ秒へ切り上げる（要求より短い猶予で SIGKILL へ切り替えないため。1500µs → 2ms）。
fn grace_millis(grace: std::time::Duration) -> Result<StopGraceMillis, TraitError> {
    let ms = grace.as_millis() + u128::from(!grace.subsec_nanos().is_multiple_of(1_000_000));
    let ms = u64::try_from(ms).map_err(|_| unencodable())?;
    StopGraceMillis::new(ms).map_err(|_| unencodable())
}

/// 状態の応答を検査して core の型へ写す。表せない組・id の不一致・`expect` に合わない状態は `None`。
fn status_from_body(
    id: &ContainerId,
    body: StatusBody,
    expect: fn(ContainerState) -> bool,
) -> Option<ContainerStatus> {
    if body.id.as_str() != id.as_str() {
        return None;
    }
    let id = id.clone();
    let status = match (body.state, body.pid, body.exit_code) {
        (RuntimeState::Creating, None, None) => ContainerStatus::creating(id),
        (RuntimeState::Created, pid, None) => ContainerStatus::created(id, pid),
        (RuntimeState::Running, pid, None) => ContainerStatus::running(id, pid),
        (RuntimeState::Stopped, None, code) => ContainerStatus::stopped(id, code),
        _ => return None,
    };
    let status = match body.instance {
        Some(raw) => status.with_instance(ContainerInstance::from_raw(raw)),
        None => status,
    };
    expect(status.state()).then_some(status)
}

fn any_state(_: ContainerState) -> bool {
    true
}

/// 猶予が 1 往復の期限に収まるか。期限の半分までを猶予に使い、残りを猶予の後の SIGKILL・回収・応答に
/// 残す（収まらない猶予を送ると、猶予の途中で往復が `Timeout` になりセッションごと閉じるため）。
///
/// ponytail: 余裕は固定の比率（半分）。plugin 側の SIGKILL 後の回収時間を実測で詰めるなら比率を見直す。
fn grace_fits(grace: StopGraceMillis, limit: Duration) -> bool {
    Duration::from_millis(grace.get()).saturating_mul(2) <= limit
}

/// wait_exit の取り消し・期限を確かめる刻み（既定実装の `CANCEL_SLICE` と同じ 10 ミリ秒）。
const WAIT_SLICE: Duration = Duration::from_millis(10);

fn wait_cancelled() -> TraitError {
    TraitError::new(ErrorCode::Unavailable, "wait cancelled")
}

fn wait_timed_out() -> TraitError {
    TraitError::new(ErrorCode::Timeout, "wait exceeded its deadline")
}

fn session_unusable() -> TraitError {
    TraitError::new(ErrorCode::Unavailable, "plugin backend session is unusable")
}

impl<X: FrameExchange> PluginContainerRuntime<X> {
    /// セッションを受け取って proxy を作る（セッションの記録器が往復ごとの計測を持つ。REPAIR-4）。
    pub fn new(session: RuntimeRpcSession<X>) -> Self {
        Self {
            round_trip_limit: session.round_trip_limit,
            session: Mutex::new(session),
        }
    }

    /// 死活確認を 1 往復させる（`ContainerRuntime` には無い操作。応答が `pong` 以外なら違反）。
    pub fn ping(&self) -> Result<(), TraitError> {
        self.call(RuntimeRequest::Ping, |r| {
            matches!(r, RuntimeResponse::Pong).then_some(())
        })
    }

    fn call<T>(
        &self,
        request: RuntimeRequest,
        accept: impl FnOnce(RuntimeResponse) -> Option<T>,
    ) -> Result<T, TraitError> {
        // 往復中の panic で毒されたら、セッションの状態が分からないので使わない（fail-closed）。
        let mut session = self.session.lock().map_err(|_| session_unusable())?;
        Self::call_locked(&mut session, request, accept)
    }

    fn call_locked<T>(
        session: &mut RuntimeRpcSession<X>,
        request: RuntimeRequest,
        accept: impl FnOnce(RuntimeResponse) -> Option<T>,
    ) -> Result<T, TraitError> {
        session
            .call_checked(request, accept)
            .map_err(|e| trait_error_from_plugin(&e))
    }

    /// wait_exit 用のロック取得。取り消し・期限を [`WAIT_SLICE`] ごとに確かめ、残り時間が 1 往復の期限より
    /// 短くなったら往復を始めずに `Timeout` を返す（往復中は取り消しも期限も見られないため）。
    ///
    /// ponytail: `Mutex` に期限つきの lock が無いため try_lock と刻みの sleep で待つ。待ちが混むなら
    /// Condvar で起こす形にする。
    fn lock_for_wait(
        &self,
        req: &WaitExitRequest<'_>,
        deadline: Instant,
    ) -> Result<MutexGuard<'_, RuntimeRpcSession<X>>, TraitError> {
        loop {
            if req.is_cancelled() {
                return Err(wait_cancelled());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining < self.round_trip_limit {
                return Err(wait_timed_out());
            }
            match self.session.try_lock() {
                Ok(guard) => return Ok(guard),
                Err(TryLockError::Poisoned(_)) => return Err(session_unusable()),
                Err(TryLockError::WouldBlock) => thread::sleep(WAIT_SLICE),
            }
        }
    }

    fn status(
        &self,
        request: RuntimeRequest,
        id: &ContainerId,
        expect: fn(ContainerState) -> bool,
    ) -> Result<ContainerStatus, TraitError> {
        self.call(request, |r| match r {
            RuntimeResponse::Status(body) => status_from_body(id, body, expect),
            _ => None,
        })
    }
}

impl<X: FrameExchange + Send> ContainerRuntime for PluginContainerRuntime<X> {
    fn create(&self, req: &CreateRequest) -> Result<ContainerStatus, TraitError> {
        let bundle = req.bundle().to_str().ok_or_else(unencodable)?;
        let annotations = req
            .annotations()
            .iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()));
        let body = CreateBody {
            id: runtime_id(req.id())?,
            bundle: RuntimeBundle::new(bundle).map_err(|_| unencodable())?,
            annotations: RuntimeAnnotations::new(annotations).map_err(|_| unencodable())?,
            instance: None,
        };
        self.status(RuntimeRequest::Create(body), req.id(), |s| {
            s == ContainerState::Created
        })
    }

    fn start(&self, _req: &StartRequest) -> Result<ContainerStatus, TraitError> {
        Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "start through the plugin backend is not supported yet",
        ))
    }

    fn kill(&self, req: &KillRequest) -> Result<ContainerStatus, TraitError> {
        let target = match req.target() {
            KillTarget::Init => RuntimeKillTarget::Init,
            KillTarget::AllProcesses => RuntimeKillTarget::AllProcesses,
        };
        let body = KillBody {
            id: runtime_id(req.id())?,
            signal: runtime_signal(req.signal().as_u8())?,
            target,
        };
        self.status(RuntimeRequest::Kill(body), req.id(), any_state)
    }

    fn stop(&self, req: &StopRequest) -> Result<ContainerStatus, TraitError> {
        let grace_ms = grace_millis(req.grace())?;
        if !grace_fits(grace_ms, self.round_trip_limit) {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "stop grace does not fit the plugin backend round-trip limit",
            ));
        }
        let body = StopBody {
            id: runtime_id(req.id())?,
            signal: runtime_signal(req.signal().as_u8())?,
            grace_ms,
        };
        self.status(RuntimeRequest::Stop(body), req.id(), any_state)
    }

    fn delete(&self, req: &DeleteRequest) -> Result<DeleteResponse, TraitError> {
        let body = DeleteBody {
            id: runtime_id(req.id())?,
            force: req.force(),
        };
        let id = req.id();
        self.call(RuntimeRequest::Delete(body), |r| match r {
            RuntimeResponse::Deleted(IdBody { id: got }) if got.as_str() == id.as_str() => {
                Some(DeleteResponse::new())
            }
            _ => None,
        })
    }

    fn state(&self, req: &StateRequest) -> Result<ContainerStatus, TraitError> {
        let body = IdBody {
            id: runtime_id(req.id())?,
        };
        self.status(RuntimeRequest::State(body), req.id(), any_state)
    }

    /// 既定の本体（`state` の照会）を、ロック待ちと往復の前にも期限・取り消しを確かめる形で置き換える。
    ///
    /// 1 往復には呼び出しごとの期限を渡せないため、残り時間が [`FrameExchange::round_trip_limit`] より
    /// 短ければ往復せず `Timeout` を返す（往復の期限より短い `timeout` は 1 度も照会せずに `Timeout`）。
    /// 取り消しはロック待ち・照会の間の待ちで 10 ミリ秒ごとに確かめ、往復の最中は確かめない
    /// （遅れは高々 1 往復の期限で、それは残り時間以内）。`Stopped` 以外は返さず、照会の失敗はそのまま返す。
    fn wait_exit(&self, req: &WaitExitRequest<'_>) -> Result<ContainerStatus, TraitError> {
        let deadline = Instant::now()
            .checked_add(req.timeout())
            .ok_or_else(|| TraitError::new(ErrorCode::Internal, "wait deadline overflow"))?;
        let body = IdBody {
            id: runtime_id(req.id())?,
        };
        loop {
            let mut session = self.lock_for_wait(req, deadline)?;
            let st =
                Self::call_locked(
                    &mut session,
                    RuntimeRequest::State(body.clone()),
                    |r| match r {
                        RuntimeResponse::Status(b) => status_from_body(req.id(), b, any_state),
                        _ => None,
                    },
                )?;
            drop(session);
            if st.state() == ContainerState::Stopped {
                return Ok(st);
            }
            let sleep_end = Instant::now() + req.poll_interval();
            loop {
                if req.is_cancelled() {
                    return Err(wait_cancelled());
                }
                let now = Instant::now();
                if now >= sleep_end || now >= deadline {
                    break;
                }
                thread::sleep(WAIT_SLICE.min(sleep_end - now));
            }
        }
    }
}

/// `PluginSession` を [`FrameExchange`] として包む（#4664）。値の drop で常駐の子を kill・回収する。
///
/// 往復ごとの記録（モード・成否・エラーコード・所要時間）は `PluginSession::call` が JSON Lines で
/// stderr へ 1 行出す（REPAIR-4）。peer 認証の拒否は `audit` へ渡る（PLUG-12・SEC-4）。
///
/// 暫定: stderr の JSON Lines は仮の出口で、`OpRecorder` へ渡す形（設計 4.7）は W6 で入れる。
/// Linux の常駐の子はセッションを開いたスレッドの終了で SIGKILL される（`PluginSession::start` の
/// スレッド寿命の契約。#1514・PLUG-7）。呼び出し側はそのスレッドを往復の間生かしておく。
pub struct SessionExchange {
    session: PluginSession,
    audit: Box<dyn PeerAuthObserver>,
}

impl std::fmt::Debug for SessionExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionExchange")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

impl SessionExchange {
    /// 開始済みのセッションと監査の受け手を包む。
    pub fn new(session: PluginSession, audit: Box<dyn PeerAuthObserver>) -> Self {
        Self { session, audit }
    }
}

/// unix の往復の `Unimplemented`（フレームの版の不一致）と `InvalidArgument`（長さの超過・本体長の
/// 不一致）を `DataLoss` へ読み替え、[`RuntimeRpcSession`] がフレーム層の違反として区別できるようにする。
///
/// ponytail: code だけで判定するため、都度起動の socket パスの不正（`InvalidArgument`）も `DataLoss` に
/// なる（どちらもセッションを閉じる点は同じ）。区別が要るなら plugin crate に分類つきのエラーを足す。
/// 非 unix の `PluginSession` は往復自体が `Unimplemented` のため読み替えない。
fn frame_violation_as_data_loss(error: PluginError) -> PluginError {
    let frame_violation = matches!(
        error.code(),
        PluginErrorCode::Unimplemented | PluginErrorCode::InvalidArgument
    );
    if cfg!(unix) && frame_violation {
        PluginError::new(
            PluginErrorCode::DataLoss,
            "plugin backend frame violated the protocol",
        )
    } else {
        error
    }
}

impl FrameExchange for SessionExchange {
    fn exchange(&mut self, request: &Frame) -> Result<Frame, PluginError> {
        self.session
            .call(request, &mut *self.audit)
            .map(PluginCallOutcome::into_response)
            .map_err(frame_violation_as_data_loss)
    }

    fn round_trip_limit(&self) -> Duration {
        self.session.round_trip_timeout()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cid() -> ContainerId {
        ContainerId::new("web").unwrap()
    }

    fn body(state: RuntimeState, pid: Option<u32>, exit_code: Option<i32>) -> StatusBody {
        StatusBody {
            id: RuntimeId::new("web").unwrap(),
            state,
            pid: pid.and_then(std::num::NonZeroU32::new),
            exit_code,
            instance: Some(9),
        }
    }

    /// PLUG-1・SEC-1: 状態と pid / exit_code の組の表。表せない組と id の不一致は受けない。
    #[test]
    fn plug1_4664_status_combinations() {
        use RuntimeState::*;
        let ok = |s, p, e| status_from_body(&cid(), body(s, p, e), any_state);
        let pid = std::num::NonZeroU32::new(42);
        assert_eq!(
            ok(Creating, None, None),
            Some(ContainerStatus::creating(cid()).with_instance(ContainerInstance::from_raw(9)))
        );
        assert_eq!(
            ok(Created, Some(42), None),
            Some(
                ContainerStatus::created(cid(), pid).with_instance(ContainerInstance::from_raw(9))
            )
        );
        assert_eq!(
            ok(Running, None, None),
            Some(
                ContainerStatus::running(cid(), None).with_instance(ContainerInstance::from_raw(9))
            )
        );
        assert_eq!(
            ok(Stopped, None, Some(3)),
            Some(
                ContainerStatus::stopped(cid(), Some(3))
                    .with_instance(ContainerInstance::from_raw(9))
            )
        );
        assert_eq!(ok(Creating, Some(42), None), None);
        assert_eq!(ok(Creating, None, Some(0)), None);
        assert_eq!(ok(Created, None, Some(0)), None);
        assert_eq!(ok(Running, Some(42), Some(0)), None);
        assert_eq!(ok(Stopped, Some(42), Some(0)), None);
        let other = ContainerId::new("db").unwrap();
        assert_eq!(
            status_from_body(&other, body(Running, None, None), any_state),
            None
        );
        let created_only: fn(ContainerState) -> bool = |s| s == ContainerState::Created;
        assert_eq!(
            status_from_body(&cid(), body(Running, None, None), created_only),
            None
        );
    }

    /// PLUG-1: 猶予はミリ秒へ切り上げる。
    #[test]
    fn plug1_4664_grace_rounds_up_to_millis() {
        let ms = |d| grace_millis(d).unwrap().get();
        assert_eq!(ms(Duration::ZERO), 0);
        assert_eq!(ms(Duration::from_micros(1)), 1);
        assert_eq!(ms(Duration::from_micros(1500)), 2);
        assert_eq!(ms(Duration::from_secs(10)), 10_000);
    }

    /// REPAIR-5: 猶予は 1 往復の期限の半分まで（10 秒の期限なら 5000ms は可、5001ms は不可）。
    #[test]
    fn repair5_4664_grace_fits_half_of_round_trip_limit() {
        let fits = |ms| grace_fits(StopGraceMillis::new(ms).unwrap(), Duration::from_secs(10));
        assert!(fits(0));
        assert!(fits(5_000));
        assert!(!fits(5_001));
        assert!(!fits(24 * 60 * 60 * 1_000));
    }

    /// PLUG-2・SEC-1: unix ではフレーム層の違反の code を DataLoss へ読み替え、他は素通しする。
    #[test]
    fn plug2_4664_frame_violation_codes_become_data_loss() {
        let map = |c| frame_violation_as_data_loss(PluginError::new(c, "x")).code();
        let expected = if cfg!(unix) {
            PluginErrorCode::DataLoss
        } else {
            PluginErrorCode::Unimplemented
        };
        let expected_invalid = if cfg!(unix) {
            PluginErrorCode::DataLoss
        } else {
            PluginErrorCode::InvalidArgument
        };
        assert_eq!(map(PluginErrorCode::Unimplemented), expected);
        assert_eq!(map(PluginErrorCode::InvalidArgument), expected_invalid);
        assert_eq!(map(PluginErrorCode::DataLoss), PluginErrorCode::DataLoss);
        assert_eq!(map(PluginErrorCode::Timeout), PluginErrorCode::Timeout);
        assert_eq!(map(PluginErrorCode::NotFound), PluginErrorCode::NotFound);
    }

    /// CORE-1・PLUG-1: 本番の包みの proxy を `Box<dyn ContainerRuntime>` として渡せる（Send + Sync）。
    #[test]
    fn plug1_4664_session_proxy_is_dyn_runtime() {
        fn boxed(p: PluginContainerRuntime<SessionExchange>) -> Box<dyn ContainerRuntime> {
            Box::new(p)
        }
        let _ = boxed;
    }
}

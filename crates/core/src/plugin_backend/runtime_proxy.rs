//! `ContainerRuntime` を plugin 境界へ転送する proxy と、`PluginSession` の包み（PLUG-1・PLUG-4・
//! REPAIR-3・REPAIR-5・ERR-1・SEC-1）。
//!
//! 設計は docs/design/plugin-backend-wiring.md 4.3（案 A の DTO・ID の検証・エラーの写像）。呼び出し側
//! （W4 の入口・CLI の非 Linux 経路）は [`PluginContainerRuntime`] を `Box<dyn ContainerRuntime>` として
//! 受け取る。往復・採番・応答のエンベロープの検証は親の [`RuntimeRpcSession`] が行い、本モジュールは
//! core の型と DTO の変換と、応答の本体（種別・id・状態と pid / exit_code の組）の検査だけを持つ。

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

use fandhe_container_plugin::{
    CreateBody, DeleteBody, Frame, IdBody, KillBody, PluginCallOutcome, PluginCallRecord,
    PluginError, PluginErrorCode, PluginModeKind, PluginSession, PluginSessionShutdown,
    PluginStderr, PluginTermination, ResidentShutdown, RuntimeAnnotations, RuntimeBundle,
    RuntimeId, RuntimeKillTarget, RuntimeRequest, RuntimeResponse, RuntimeSignal, RuntimeState,
    StatusBody,
};

use super::{AuditPeerAuthObserver, FrameExchange, RuntimeRpcSession, trait_error_from_plugin};
use crate::observability::{OpName, OpOutcome, OpRecorder};
use crate::traits::container_runtime::{
    WAIT_CANCEL_SLICE, wait_cancelled, wait_deadline_exceeded, wait_exit_polling_with,
};
use crate::traits::{
    ContainerId, ContainerInstance, ContainerRuntime, ContainerState, ContainerStatus,
    CreateRequest, DeleteRequest, DeleteResponse, ErrorCode, KillRequest, KillTarget, Signal,
    StartRequest, StateRequest, StopRequest, TraitError, WaitExitRequest,
};

/// バックエンド plugin へ各操作を転送する `ContainerRuntime` の実装（`plugin` feature）。
///
/// - 1 つのセッションを `Mutex` で包み、複数スレッドからの呼び出しを 1 往復ずつ直列にする
/// - 応答の種別が操作と合わない・id が要求と違う・状態と pid / exit_code の組が表せない（created・running
///   は exit_code を持たない、stopped は pid を持たない、creating はどちらも持たない）・create の結果が
///   created でない、のどれでもセッションを閉じ、`Internal`（`DataLoss` の写し）を返す。以後の呼び出しは
///   往復せず `Unavailable`（閉じたセッションは再利用しない）
/// - plugin の `Error` の応答は code だけを [`trait_error_from_plugin`] で写す（`Unimplemented` は
///   `Unimplemented` のまま）。message は固定文言で、plugin の文字列を含まない
/// - インスタンス識別子（契約 16）は状態の応答から [`ContainerStatus::with_instance`] で付け、落とさない
///
/// # 段階 1 の制限（REPAIR-3）
///
/// start は往復せず固定の `FailedPrecondition` を返す（入出力・ログの受け渡しの設計が済むまで。
/// plugin-backend-wiring.md 4.3）。create は core の `CreateRequest` が instance を持たないため
/// `instance: null` で送る。stop は plugin の stop RPC を使わず kill・state の往復に分ける（W9）。
/// wait_exit はトレイトの既定と同じ state RPC の照会の繰り返しで、セッションのロックの取得待ちにも期限と
/// 取り消しを効かせる（W9。docs/design/plugin-backend-wiring.md 4.5）。期限
/// （[`WaitExitRequest::timeout`]）を 1 往復に載せないので、どの往復の期限もセッションの値（10 秒以内）の
/// まま。往復は始めたら止められないため、期限と取り消しは往復の合間とロックの取得待ちの間（10 ミリ秒刻み）に
/// 確かめ、戻りは自分の state 1 往復分（往復の期限と後片付け〔都度起動の子の終了待ち 5 秒・回収 2 秒・stderr
/// 0.5 秒〕）まで遅れうる。他スレッドがロックを握っている間は往復を始めず、期限か取り消しで戻る（最初の照会も
/// 同じで、既定の「最初の 1 回は照会する」はロックを待たずに取れた場合に限る）。plugin が state を
/// `Unimplemented` で返す間（plugin-macos。W7）は最初の照会の `Unimplemented` がそのまま返る。
pub struct PluginContainerRuntime<X> {
    session: Mutex<RuntimeRpcSession<X>>,
    /// 往復の失敗で閉じた常駐セッションの置き場（[`SessionExchange`] と共有。[`Self::from_exchange`] だけがつなぐ）。
    failed: FailedSession,
}

/// 往復に失敗した常駐の [`PluginSession`] を、終了の診断を取り出すまで預かる場所。
type FailedSession = Arc<Mutex<Option<PluginSession>>>;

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

/// bundle を DTO にする。`/` で始まらない（Windows のホストのパス）ものは理由の分かる固定の文言で拒否する（PLUG-1・SEC-1）。
///
/// - 前提: Windows のホストは入口が `UnsupportedHost` で止め、ここへ来ない。ゲストの位置へ写すのは起動役で、
///   proxy・plugin は写さない（docs/design/plugin-backend-wiring.md 4.9）
/// - エラー: 文言にパスを載せない。NUL・長さの違反は [`unencodable`]
fn runtime_bundle(bundle: &str) -> Result<RuntimeBundle, TraitError> {
    if !bundle.starts_with('/') {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "bundle must be a guest absolute path; host paths are not mapped by the plugin backend",
        ));
    }
    RuntimeBundle::new(bundle).map_err(|_| unencodable())
}

fn runtime_id(id: &ContainerId) -> Result<RuntimeId, TraitError> {
    RuntimeId::new(id.as_str()).map_err(|_| unencodable())
}

fn runtime_signal(signal: u8) -> Result<RuntimeSignal, TraitError> {
    RuntimeSignal::new(signal).map_err(|_| unencodable())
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

/// 受け側（core の `ContainerRuntime` を背に持つ plugin）が kill の DTO を core の要求へ写す
/// （[`PluginContainerRuntime`] の kill の逆。PLUG-1・SUP-9）。
///
/// ワイヤーでは `all_processes` と `stop_intent: true` の組も復号できるため、受け手は kill の副作用
/// （シグナルの送信・状態の変更）より前にこの変換を通す。意図つきは [`KillRequest::with_stop_intent`] を
/// 通るので、その組と `all_processes` の SIGKILL 以外は core の構築子と同じ `InvalidArgument` で断る。
impl TryFrom<&KillBody> for KillRequest {
    type Error = TraitError;

    fn try_from(body: &KillBody) -> Result<Self, TraitError> {
        let id = ContainerId::new(body.id.as_str())?;
        let signal = Signal::new(body.signal.get())?;
        let req = match body.target {
            RuntimeKillTarget::Init => KillRequest::new(id, signal),
            RuntimeKillTarget::AllProcesses => KillRequest::all_processes(id, signal)?,
        };
        if body.stop_intent {
            req.with_stop_intent()
        } else {
            Ok(req)
        }
    }
}

fn session_unusable() -> TraitError {
    TraitError::new(ErrorCode::Unavailable, "plugin backend session is unusable")
}

impl<X: FrameExchange> PluginContainerRuntime<X> {
    /// セッションを受け取って proxy を作る（セッションの記録器が往復ごとの計測を持つ。REPAIR-4）。
    pub fn new(session: RuntimeRpcSession<X>) -> Self {
        Self {
            session: Mutex::new(session),
            failed: FailedSession::default(),
        }
    }

    /// 死活確認を 1 往復させる（`ContainerRuntime` には無い操作。応答が `pong` 以外なら違反）。
    pub fn ping(&self) -> Result<(), TraitError> {
        self.call(RuntimeRequest::Ping, |r| {
            matches!(r, RuntimeResponse::Pong).then_some(())
        })
    }

    /// 受け取った要求をそのまま 1 往復させ、応答を返す（VM 保持役の中継用。MAC-4）。
    ///
    /// - 戻り値: 要求の種別に合い、`ContainerRuntime` の各操作と同じ検査（id の一致・状態と pid /
    ///   exit_code の組・create の結果が created）を通った応答（ping は pong、delete は deleted、ほかは status）
    /// - エラー: 要求の id を core の `ContainerId` で表せなければ送らず `InvalidArgument`。検査に通らない
    ///   応答は違反としてセッションを閉じ `Internal`。送った後の失敗は実行の有無が分からない
    pub fn relay(&self, request: RuntimeRequest) -> Result<RuntimeResponse, TraitError> {
        let cid = |id: &RuntimeId| ContainerId::new(id.as_str());
        let expect = match &request {
            RuntimeRequest::Ping => RelayExpect::Pong,
            RuntimeRequest::Delete(b) => RelayExpect::Deleted(cid(&b.id)?),
            RuntimeRequest::Create(b) => {
                RelayExpect::Status(cid(&b.id)?, |s| s == ContainerState::Created)
            }
            RuntimeRequest::Start(b) | RuntimeRequest::State(b) => {
                RelayExpect::Status(cid(&b.id)?, any_state)
            }
            RuntimeRequest::Kill(b) => RelayExpect::Status(cid(&b.id)?, any_state),
            RuntimeRequest::Stop(b) => RelayExpect::Status(cid(&b.id)?, any_state),
        };
        self.call(request, |r| expect.accepts(&r).then_some(r))
    }

    /// [`Self::ping`] の `TraitError` へ写す前の形（入口の probe が `DataLoss` と plugin の `Internal` を
    /// 分けるため。`trait_error_from_plugin` はどちらも `Internal` にする）。
    pub(crate) fn ping_unmapped(&self) -> Result<(), PluginError> {
        let mut session = self.session.lock().map_err(|_| {
            PluginError::new(
                PluginErrorCode::Unavailable,
                "plugin backend session is unusable",
            )
        })?;
        session.call_checked(RuntimeRequest::Ping, |r| {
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
        call_on(&mut session, request, accept)
    }

    fn status(
        &self,
        request: RuntimeRequest,
        id: &ContainerId,
        expect: fn(ContainerState) -> bool,
    ) -> Result<ContainerStatus, TraitError> {
        self.call(request, accept_status(id, expect))
    }

    /// 待ち（wait_exit・stop の照会）の往復のためにセッションのロックを取る。他スレッドが握っている間は
    /// 取り消しの刻み（10 ミリ秒）ごとに取り直し、取り消しなら `Unavailable`、期限を過ぎたら `None`
    /// （往復しない）を返す。取れたら送る前に取り消しを、待ったうえで取れたときは期限ももう一度確かめる
    /// （REPAIR-5）。
    fn lock_for_wait(
        &self,
        req: &WaitExitRequest<'_>,
        deadline: Instant,
    ) -> Result<Option<MutexGuard<'_, RuntimeRpcSession<X>>>, TraitError> {
        let mut waited = false;
        loop {
            match self.session.try_lock() {
                Ok(session) => {
                    if req.is_cancelled() {
                        return Err(wait_cancelled());
                    }
                    if waited && Instant::now() >= deadline {
                        return Ok(None);
                    }
                    return Ok(Some(session));
                }
                Err(TryLockError::Poisoned(_)) => return Err(session_unusable()),
                Err(TryLockError::WouldBlock) => {}
            }
            if req.is_cancelled() {
                return Err(wait_cancelled());
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            thread::sleep(WAIT_CANCEL_SLICE.min(deadline - now));
            waited = true;
        }
    }

    /// state の照会を stopped・期限・取り消しまで繰り返す（wait_exit と stop の照会が共有する。
    /// 照会の期限切れ〔ロックの取得待ちの期限切れを含む〕は `Ok(None)`。W9）。
    fn poll_until_stopped(
        &self,
        req: &WaitExitRequest<'_>,
    ) -> Result<Option<ContainerStatus>, TraitError> {
        wait_exit_polling_with(req, |state_req, deadline| {
            let body = IdBody {
                id: runtime_id(state_req.id())?,
            };
            let Some(mut session) = self.lock_for_wait(req, deadline)? else {
                return Ok(None);
            };
            call_on(
                &mut session,
                RuntimeRequest::State(body),
                accept_status(state_req.id(), any_state),
            )
            .map(Some)
        })
    }
}

/// [`PluginContainerRuntime::relay`] が受ける応答（各操作の `accept` と同じ検査をする）。
enum RelayExpect {
    Pong,
    Deleted(ContainerId),
    Status(ContainerId, fn(ContainerState) -> bool),
}

impl RelayExpect {
    fn accepts(&self, r: &RuntimeResponse) -> bool {
        match (self, r) {
            (Self::Pong, RuntimeResponse::Pong) => true,
            (Self::Deleted(id), RuntimeResponse::Deleted(IdBody { id: got })) => {
                got.as_str() == id.as_str()
            }
            (Self::Status(id, expect), RuntimeResponse::Status(body)) => {
                status_from_body(id, body.clone(), *expect).is_some()
            }
            _ => false,
        }
    }
}

/// ロック済みのセッションで 1 往復させ、plugin のエラーを core の型へ写す。
fn call_on<X: FrameExchange, T>(
    session: &mut RuntimeRpcSession<X>,
    request: RuntimeRequest,
    accept: impl FnOnce(RuntimeResponse) -> Option<T>,
) -> Result<T, TraitError> {
    session
        .call_checked(request, accept)
        .map_err(|e| trait_error_from_plugin(&e))
}

/// 状態の応答を受け取る `accept`（種別が状態でない・[`status_from_body`] が拒否する応答は `None`）。
fn accept_status(
    id: &ContainerId,
    expect: fn(ContainerState) -> bool,
) -> impl FnOnce(RuntimeResponse) -> Option<ContainerStatus> + '_ {
    move |r| match r {
        RuntimeResponse::Status(body) => status_from_body(id, body, expect),
        _ => None,
    }
}

impl<X: FrameExchange + Send> PluginContainerRuntime<X> {
    /// kill を 1 往復させる。`FailedPrecondition` なら state を 1 回読み直し、stopped ならそれを返す
    /// （送る直前に終わった場合。plugin-cri の stop と同じ扱い。CRI-2）。それ以外は kill の結果のまま。
    fn kill_or_observe_exit(&self, req: &KillRequest) -> Result<ContainerStatus, TraitError> {
        match self.kill(req) {
            Err(e) if e.code() == ErrorCode::FailedPrecondition => {
                match self.state(&StateRequest::new(req.id().clone())) {
                    Ok(st) if st.state() == ContainerState::Stopped => Ok(st),
                    _ => Err(e),
                }
            }
            other => other,
        }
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
            bundle: runtime_bundle(bundle)?,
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
            stop_intent: req.stop_intent(),
        };
        self.status(RuntimeRequest::Kill(body), req.id(), any_state)
    }

    /// stop を短い往復に分ける（W9。PLUG-1・REPAIR-5。docs/design/plugin-backend-wiring.md 4.5）。
    ///
    /// 1. [`StopRequest::signal`] の kill RPC を 1 回送る。応答が stopped ならそれを返す
    /// 2. 猶予（[`StopRequest::grace`]）を期限に、state RPC で [`WaitExitRequest`] の既定の間隔
    ///    （100 ミリ秒）ごとに照会する（`wait_exit` と同じ照会で、ロックの取得待ちも猶予で打ち切る。猶予 0 なら照会しない）
    /// 3. 猶予内に stopped にならなければ SIGKILL の kill RPC を送り、その応答の状態を返す
    ///    （SIGKILL の後の終了は待たない。状態は running のまま返りうる）
    ///
    /// plugin の stop RPC は使わない。猶予（最大 24 時間）を 1 往復に載せると往復の期限（`RpcTimeout`。
    /// 上限 10 秒）を超えうるため。各往復の期限は [`SessionExchange`] のセッションが持つ値のまま。
    ///
    /// 限界: 猶予は最初の kill の応答を受けてから数える。往復は始めたら止められないため、猶予の切れ目で
    /// 照会の往復が飛んでいれば、SIGKILL はその往復の期限（10 秒以内）と後片付け（都度起動の子の終了待ち
    /// 5 秒・回収 2 秒・stderr 0.5 秒）の分まで遅れうる（有界）。kill の往復のロックの取得待ちは、他の操作と
    /// 同じく期限を持たない（照会の取得待ちだけ猶予で打ち切る）。先に state を読まないため、停止済み・
    /// 未起動（created）の扱いは plugin の kill の応答による（created で kill が成功すれば猶予いっぱい
    /// 照会する）。kill の失敗が `FailedPrecondition`（直前に終わった等）なら state を 1 回読み直し、
    /// stopped ならそれを返す。plugin が kill・state を `Unimplemented` で返す間（plugin-macos。W7）は
    /// 最初の kill の `Unimplemented` をそのまま返す。2 回の kill はどちらも停止の意図つき
    /// （[`KillRequest::with_stop_intent`]・DTO の `stop_intent`）で送り、plugin が外からの kill と区別できる
    /// ようにする（再起動の方針の対象から外す。SUP-9）。照会の間に state が返したエラーは（`Timeout` も
    /// 経過時間によらず）猶予切れとみなさず、SIGKILL を送らずそのまま返す（plugin の応答は untrusted）。
    fn stop(&self, req: &StopRequest) -> Result<ContainerStatus, TraitError> {
        let id = req.id();
        let first = self.kill_or_observe_exit(
            &KillRequest::new(id.clone(), req.signal()).with_stop_intent()?,
        )?;
        if first.state() == ContainerState::Stopped {
            return Ok(first);
        }
        // 照会の期限切れ（None）だけを猶予切れとみなす。state が返した Timeout は経過時間によらずそのまま返す。
        if !req.grace().is_zero()
            && let Some(st) =
                self.poll_until_stopped(&WaitExitRequest::new(id.clone(), req.grace())?)?
        {
            return Ok(st);
        }
        self.kill_or_observe_exit(
            &KillRequest::new(id.clone(), Signal::SIGKILL).with_stop_intent()?,
        )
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

    /// 既定と同じ state の照会の繰り返しで、ロックの取得待ちにも期限と取り消しを効かせる（W9。
    /// REPAIR-5。型の doc を参照）。
    fn wait_exit(&self, req: &WaitExitRequest<'_>) -> Result<ContainerStatus, TraitError> {
        self.poll_until_stopped(req)?
            .ok_or_else(wait_deadline_exceeded)
    }
}

/// `PluginSession` を [`FrameExchange`] として包む。値の drop で常駐の子を kill・回収する。
///
/// 往復ごとの記録は起動 API の observer（`PluginSession::call_observed` の `PluginCallRecord`）を受け、
/// その操作名（都度起動は `plugin.call_once`）の成否と所要時間として `recorder` へ 1 往復 1 件入れる
/// （設計 4.7・REPAIR-4）。成功・plugin の起動や接続の失敗・期限切れのどれでも 1 件で、
/// エラーコード別の名前は作らない（種類数の上限 `MAX_TRACKED_OPS` を使い切らないため。失敗の内訳は
/// [`RuntimeRpcSession`] の記録が持つ）。記録の失敗（種類数の上限など）は往復の結果を変えず、
/// `dropped_records` に数えられるだけ。stderr へは出さない。
/// peer 認証の拒否は受付の中では `audit` の箱に積むだけで、往復が戻った後に
/// `flush` で記録先へ送る（PLUG-12・SEC-4。待たない・上限つき・戻った後に書く）。
///
/// Linux の常駐の子はセッションを開いたスレッドの終了で SIGKILL される（`PluginSession::start` の
/// スレッド寿命の契約。PLUG-7）。呼び出し側はそのスレッドを往復の間生かしておく。
///
/// 常駐の往復が失敗したら、セッションを捨てずに `failed` へ移す。子は失敗を返す前に plugin 側が回収済みで、
/// 残るのは終了状況と stderr の収集だけ。stderr の読み切りは [`PluginContainerRuntime::shutdown`] まで待たない。
/// 応答の検証の違反などで閉じたときは、[`FrameExchange::discard`] で常駐の子をすぐ kill・回収してから `failed` へ移す。
pub struct SessionExchange {
    /// 往復に使えるセッション。`failed` へ移した後は `None`。
    session: Option<PluginSession>,
    failed: FailedSession,
    audit: AuditPeerAuthObserver,
    recorder: Arc<OpRecorder>,
}

impl std::fmt::Debug for SessionExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionExchange")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

impl SessionExchange {
    /// 開始済みのセッションと監査の受け手、往復の記録先を包む。
    pub fn new(
        session: PluginSession,
        audit: AuditPeerAuthObserver,
        recorder: Arc<OpRecorder>,
    ) -> Self {
        Self {
            session: Some(session),
            failed: FailedSession::default(),
            audit,
            recorder,
        }
    }
}

/// unix の往復の `Unimplemented`（フレームの版の不一致）と `InvalidArgument`（長さの超過・本体長の
/// 不一致）を `DataLoss` へ読み替え、[`RuntimeRpcSession`] がフレーム層の違反として区別できるようにする。
///
/// 都度起動の socket パスの不正は plugin が `FailedPrecondition` で返すため、ここでは読み替えない。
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

/// 起動 API の 1 往復の記録を操作名（`plugin.call_once` 等）の成否と所要時間として入れる（REPAIR-4）。
/// 操作名の検証の失敗・記録の失敗は捨てる（往復の結果を変えない。上限は `dropped_records` が数える）。
fn record_plugin_call(recorder: &OpRecorder, record: &PluginCallRecord) {
    record_call(recorder, record.operation, record.success, record.elapsed);
}

/// [`record_plugin_call`] の本体（`PluginCallRecord` は plugin crate の外で組めないため、試験はこちらを呼ぶ）。
fn record_call(recorder: &OpRecorder, operation: &str, success: bool, elapsed: Duration) {
    let outcome = if success {
        OpOutcome::Success
    } else {
        OpOutcome::Failure
    };
    if let Ok(name) = OpName::new(operation) {
        let _ = recorder.record(&name, outcome, elapsed);
    }
}

impl FrameExchange for SessionExchange {
    fn exchange(&mut self, request: &Frame) -> Result<Frame, PluginError> {
        let recorder = &self.recorder;
        let Some(session) = self.session.as_mut() else {
            return Err(PluginError::new(
                PluginErrorCode::FailedPrecondition,
                "plugin backend session is closed",
            ));
        };
        let resident = session.mode() == PluginModeKind::Resident;
        let result = session.call_observed(request, &mut self.audit, &mut |record| {
            record_plugin_call(recorder, record);
        });
        // 記録の成否は往復の結果を変えない（届かなかった分は flush が数えて固定の 1 行を出す）。
        let _ = self.audit.flush();
        if result.is_err() && resident {
            *self.failed.lock().unwrap_or_else(PoisonError::into_inner) = self.session.take();
        }
        result
            .map(PluginCallOutcome::into_response)
            .map_err(frame_violation_as_data_loss)
    }

    /// 閉じたときだけ常駐の子を abort して預ける。閉じずに捨てる経路は `PluginSession` の drop に任せ、
    /// 回収の失敗を延期の記録へ積ませる（`shutdown` を経ない子の記録の正はそちら）。
    fn discard(mut self) {
        if let Some(mut session) = self.session.take()
            && session.mode() == PluginModeKind::Resident
        {
            session.abort();
            *self.failed.lock().unwrap_or_else(PoisonError::into_inner) = Some(session);
        }
    }
}

/// [`PluginContainerRuntime::shutdown`] の失敗。エラーと、取れた範囲の plugin の stderr を併せ持つ。
#[derive(Debug)]
pub struct BackendShutdownError {
    error: TraitError,
    termination: Option<PluginTermination>,
    stderr: Option<PluginStderr>,
}

impl BackendShutdownError {
    /// 失敗の構造化エラー。
    pub fn error(&self) -> &TraitError {
        &self.error
    }

    /// 失敗経路でも回収した stderr（untrusted・上限つき）。毒されたロックで子に届かなかったときは `None`。
    pub fn stderr(&self) -> Option<&PluginStderr> {
        self.stderr.as_ref()
    }

    /// 失敗と判定した子の終了状況。毒されたロックで子に届かなかったときは `None`。
    pub fn termination(&self) -> Option<PluginTermination> {
        self.termination
    }

    /// 構造化エラーだけを取り出す（stderr は捨てる）。
    pub fn into_error(self) -> TraitError {
        self.error
    }
}

impl PluginContainerRuntime<SessionExchange> {
    /// `exchange` の往復の失敗の後も [`Self::shutdown`] が終了の診断を返せる proxy を作る。
    pub(super) fn from_exchange(exchange: SessionExchange, recorder: Arc<OpRecorder>) -> Self {
        let failed = Arc::clone(&exchange.failed);
        Self {
            session: Mutex::new(RuntimeRpcSession::new(exchange, recorder)),
            failed,
        }
    }

    /// セッションを閉じ、常駐の子の終了状況と stderr を返す（MAC-4。EOF を送り `PLUGIN_EXIT_TIMEOUT` まで待ち、過ぎたら kill）。
    ///
    /// - 戻り値: 常駐なら `Some`（stderr は untrusted・上限つき）。都度起動は `None`
    /// - 往復の失敗・応答の検証の違反（id・種別の不一致など）で閉じた後: 入口が開いたランタイムなら、回収済みの子の
    ///   終了状況と stderr を同じ形で返す（子は待たない）
    /// - エラー: 終了待ち・回収の失敗（非 0 の終了を含む）は [`trait_error_from_plugin`] の写像で、stderr も残す。
    ///   毒されたロックは `Unavailable`（stderr なし。閉じていない子は `PluginSession` の drop が kill・回収し、失敗は延期の記録へ積む）
    pub fn shutdown(self) -> Result<Option<ResidentShutdown>, BackendShutdownError> {
        let session = self
            .session
            .into_inner()
            .map_err(|_| BackendShutdownError {
                error: session_unusable(),
                termination: None,
                stderr: None,
            })?;
        let failed = self
            .failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(session) = session.into_exchange().and_then(|x| x.session).or(failed) else {
            return Ok(None);
        };
        match session.shutdown() {
            Ok(PluginSessionShutdown::Resident(r)) => Ok(Some(r)),
            Ok(_) => Ok(None),
            Err(e) => Err(BackendShutdownError {
                error: trait_error_from_plugin(e.error()),
                termination: Some(e.termination()),
                stderr: Some(e.stderr().clone()),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cid() -> ContainerId {
        ContainerId::new("web").unwrap()
    }

    /// PLUG-1・SEC-1: `/` で始まらない bundle（Windows のホストのパス）は理由の分かる文言で、NUL は固定の
    /// `unencodable` で拒否し、どちらもパスを載せない。ゲストの絶対パスはそのまま通す。
    #[test]
    fn plug1_runtime_bundle_rejects_host_paths() {
        for host in [r"C:\b", r"\\server\share\b", "b", ""] {
            let err = runtime_bundle(host).unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument);
            assert_eq!(
                err.message(),
                "bundle must be a guest absolute path; host paths are not mapped by the plugin backend"
            );
        }
        let err = runtime_bundle("/b\0").unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "request cannot be encoded for the plugin backend"
        );
        assert_eq!(
            runtime_bundle("/mnt/fandhe/b").unwrap().as_str(),
            "/mnt/fandhe/b"
        );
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

    /// 偽の plugin が stderr へ書く量。[`KILLED_STDERR`] だけが保持の上限（64 KiB）を超える。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    const EXITED_STDERR: usize = 1_000;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    const KILLED_STDERR: usize = 70_000;

    /// 偽の plugin の役: 要求を 1 つ読み、stderr へ `len` バイト書く。`bad_reply` なら id の違う応答を返し、
    /// そうでなければ応答せずに、接続だけを閉じる。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn read_one_then_close(sock: std::ffi::OsString, len: usize, bad_reply: bool) {
        use fandhe_container_plugin::{
            ControlMessage, JsonLinesPeerAuthObserver, MessageId, RpcTimeout, UdsStream,
            encode_message,
        };
        use std::io::Write as _;
        let t = RpcTimeout::default();
        let mut observer = JsonLinesPeerAuthObserver::new();
        let mut s = UdsStream::connect(sock.as_ref(), t.as_duration(), &mut observer).unwrap();
        s.read_frame(t).unwrap();
        std::io::stderr().write_all(&vec![b'e'; len]).unwrap();
        if bad_reply {
            let id = MessageId::new(999);
            let reply = ControlMessage::Response {
                id,
                body: RuntimeResponse::Pong,
            };
            s.write_frame(&encode_message(&reply).unwrap(), t).unwrap();
        }
    }

    /// この試験バイナリの `test` だけを偽の plugin として常駐で開き、ping が `first` で失敗した後の `shutdown` を返す。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn shutdown_after_failed_ping(
        test: &str,
        first: ErrorCode,
    ) -> Result<Option<ResidentShutdown>, BackendShutdownError> {
        use super::super::PeerAuditTarget;
        use crate::plugin_discovery::{
            DiscoveryOptions, PluginDirKind, PluginSearchDir, discover_with_options,
        };
        use crate::plugin_trust::{AllowedPluginHashes, verify_candidate};
        use fandhe_container_plugin::{PluginLaunchSpec, PluginMode};
        // macOS の `temp_dir()` は長く socket の `sun_path` を超えうるため、`/tmp` 直下に置く。
        let tmp = std::path::Path::new("/tmp").canonicalize().unwrap();
        let sockets =
            crate::test_root::test_root_at(tmp.join(format!("fcrp-{}", std::process::id())));
        // 起動対象は本番と同じ変換（発見 → 検証 → 照合）で作る。祖先の所有者・権限・ACL も検証されるため、複製は
        // Linux では `/tmp` でなく `$HOME` に、ホームに ACL が付く macOS では `temp_dir()` に置く。書き込みは
        // 子プロセスに任せ、並列の試験の fork が書き込み用の fd を引き継いで起動が ETXTBSY になるのを避ける。
        let base = if cfg!(target_os = "macos") {
            std::env::temp_dir()
        } else {
            std::env::var_os("HOME").unwrap().into()
        };
        let base = base.canonicalize().unwrap();
        let plugins =
            crate::test_root::test_root_at(base.join(format!(".fcrp-{}", std::process::id())));
        let mut install = std::process::Command::new("install");
        install
            .args(["-m", "755"])
            .arg(std::env::current_exe().unwrap())
            .arg(plugins.join("fandhe-container-plugin-macos"));
        // 期限は AGENTS.md の推奨値。期限切れは補助が kill・回収して `Err` を返す。
        let copied = crate::reap::run_within(&mut install, Duration::from_secs(10)).unwrap();
        assert!(copied.success());
        let dirs = [PluginSearchDir::new(
            PluginDirKind::System,
            plugins.to_path_buf(),
        )];
        let report = discover_with_options(&dirs, None, &DiscoveryOptions::new()).unwrap();
        let (candidates, _) = report.into_parts();
        let file = verify_candidate(candidates.first().unwrap()).unwrap();
        let allowed = AllowedPluginHashes::from_digests([file.sha256().unwrap()]);
        let verified = file.verify_hash(&allowed).unwrap();
        let target = verified.into_launch_target().unwrap();
        let name = format!("plugin_backend::runtime_proxy::tests::{test}");
        let args = vec!["--exact".into(), name.into(), "--test-threads=1".into()];
        let spec = PluginLaunchSpec::new(target, args, sockets.to_path_buf()).unwrap();
        let rec = Arc::new(OpRecorder::new());
        let mut audit = AuditPeerAuthObserver::new(PeerAuditTarget::Unavailable, Arc::clone(&rec));
        let session = PluginSession::start(&spec, PluginMode::resident(), &mut audit).unwrap();
        let exchange = SessionExchange::new(session, audit, Arc::clone(&rec));
        let rt = PluginContainerRuntime::from_exchange(exchange, rec);
        // 1 回目が下位のセッションを閉じる。2 回目は plugin へ届かず、預けた診断も消さない。
        for want in [first, ErrorCode::Unavailable] {
            let e = rt.relay(RuntimeRequest::Ping).unwrap_err();
            assert_eq!(e.code(), want);
        }
        rt.shutdown()
    }

    /// MAC-4・REPAIR-4: 応答せずに終了コード 7 で終わった常駐の子は、往復の失敗の後の `shutdown` がエラーとして
    /// 終了状況と stderr の全量を返す。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn mac4_5340_shutdown_after_failed_call_keeps_exit_and_stderr() {
        if let Some(sock) = std::env::var_os(fandhe_container_plugin::PLUGIN_SOCKET_ENV) {
            read_one_then_close(sock, EXITED_STDERR, false);
            std::process::exit(7);
        }
        let e = shutdown_after_failed_ping(
            "mac4_5340_shutdown_after_failed_call_keeps_exit_and_stderr",
            ErrorCode::Unavailable,
        )
        .unwrap_err();
        assert_eq!(e.error().code(), ErrorCode::Unavailable);
        assert_eq!(
            e.termination(),
            Some(PluginTermination::Exited { code: Some(7) })
        );
        let stderr = e.stderr().unwrap();
        assert_eq!(stderr.bytes(), [b'e'; EXITED_STDERR]);
        assert_eq!(stderr.total_bytes(), 1_000);
        assert!(!stderr.is_truncated());
    }

    /// MAC-4・REPAIR-4: 生きたまま接続だけを閉じた常駐の子は kill され、往復の失敗の後の `shutdown` が `Killed` と
    /// 上限で打ち切った stderr を返す。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn mac4_5340_shutdown_after_failed_call_keeps_kill_and_truncated_stderr() {
        if let Some(sock) = std::env::var_os(fandhe_container_plugin::PLUGIN_SOCKET_ENV) {
            read_one_then_close(sock, KILLED_STDERR, false);
            // kill を待つ。上限は親が先に落ちたときに残らないためで、判定には使わない。
            thread::sleep(Duration::from_secs(60));
            std::process::exit(8);
        }
        let r = shutdown_after_failed_ping(
            "mac4_5340_shutdown_after_failed_call_keeps_kill_and_truncated_stderr",
            ErrorCode::Unavailable,
        )
        .unwrap()
        .unwrap();
        assert_eq!(r.termination(), PluginTermination::Killed);
        assert_eq!(r.stderr().bytes(), [b'e'; 64 * 1024]);
        assert_eq!(r.stderr().total_bytes(), 70_000);
        assert!(r.stderr().is_truncated());
    }

    /// MAC-4・REPAIR-4: id の違う応答（違反）を返して生き続ける常駐の子は、その場で kill され、後の `shutdown` が
    /// `Killed` と stderr の全量を返す（違反は `DataLoss` の写しの `Internal`）。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn mac4_5639_shutdown_after_violation_keeps_kill_and_stderr() {
        if let Some(sock) = std::env::var_os(fandhe_container_plugin::PLUGIN_SOCKET_ENV) {
            read_one_then_close(sock, EXITED_STDERR, true);
            // kill を待つ。上限は親が先に落ちたときに残らないためで、判定には使わない。
            thread::sleep(Duration::from_secs(60));
            std::process::exit(8);
        }
        let r = shutdown_after_failed_ping(
            "mac4_5639_shutdown_after_violation_keeps_kill_and_stderr",
            ErrorCode::Internal,
        )
        .unwrap()
        .unwrap();
        assert_eq!(r.termination(), PluginTermination::Killed);
        assert_eq!(r.stderr().bytes(), [b'e'; EXITED_STDERR]);
        assert_eq!(r.stderr().total_bytes(), 1_000);
        assert!(!r.stderr().is_truncated());
    }

    /// MAC-4・REPAIR-4: 往復中の panic でセッションのロックが毒されたら、`shutdown` は子に届かないまま
    /// `Unavailable` を返し、終了状況と stderr を `None` にする（不明を既定値で装わない）。
    #[test]
    fn mac4_5342_shutdown_on_poisoned_lock_has_no_termination() {
        use super::super::PeerAuditTarget;
        let rec = Arc::new(OpRecorder::new());
        let exchange = SessionExchange {
            session: None,
            failed: FailedSession::default(),
            audit: AuditPeerAuthObserver::new(PeerAuditTarget::Unavailable, Arc::clone(&rec)),
            recorder: Arc::clone(&rec),
        };
        let rt = PluginContainerRuntime::from_exchange(exchange, rec);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = rt.session.lock().unwrap();
            panic!("poison the session lock");
        }));
        assert!(panicked.is_err());
        assert!(rt.session.is_poisoned());
        let e = rt.shutdown().unwrap_err();
        assert_eq!(e.error().code(), ErrorCode::Unavailable);
        assert_eq!(e.error().message(), "plugin backend session is unusable");
        assert_eq!(e.termination(), None);
        assert!(e.stderr().is_none());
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

    /// 受けた要求の数を数え、どの要求にも stopped の状態を返す偽の往復。
    struct CountingExchange(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl FrameExchange for CountingExchange {
        fn exchange(&mut self, request: &Frame) -> Result<Frame, PluginError> {
            use fandhe_container_plugin::{ControlMessage, decode_message, encode_message};
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let Ok(ControlMessage::Request { id, .. }) = decode_message::<RuntimeRequest>(request)
            else {
                panic!("proxy sent a non-request envelope");
            };
            let body = RuntimeResponse::Status(body(RuntimeState::Stopped, None, Some(0)));
            Ok(encode_message(&ControlMessage::Response { id, body }).unwrap())
        }
    }

    /// PLUG-1・REPAIR-5: stop は kill の 1 往復で stopped を受けたらそこで返す。wait_exit は state の 1 往復で
    /// stopped を受けたらそこで返す。往復の順序の詳細は crates/core/tests/plugin_backend_proxy.rs。
    #[test]
    fn plug1_4692_stop_and_wait_exit_return_on_first_stopped() {
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let recorder = std::sync::Arc::new(crate::observability::OpRecorder::new());
        let rt = PluginContainerRuntime::new(RuntimeRpcSession::new(
            CountingExchange(std::sync::Arc::clone(&count)),
            recorder,
        ));
        let grace = std::time::Duration::from_secs(1);
        let stop = rt.stop(&StopRequest::new(cid(), grace).unwrap()).unwrap();
        assert_eq!(stop.state(), ContainerState::Stopped);
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        let wait = WaitExitRequest::new(cid(), grace).unwrap();
        assert_eq!(
            rt.wait_exit(&wait).unwrap(),
            ContainerStatus::stopped(cid(), Some(0)).with_instance(ContainerInstance::from_raw(9))
        );
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// MAC-4・PLUG-2: relay は種別に合う応答だけを返し、合わない応答（ping への status）は違反として Internal。
    #[test]
    fn mac4_2281_relay_accepts_only_matching_response() {
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let rt = PluginContainerRuntime::new(RuntimeRpcSession::new(
            CountingExchange(std::sync::Arc::clone(&count)),
            std::sync::Arc::new(OpRecorder::new()),
        ));
        let state = RuntimeRequest::State(IdBody {
            id: RuntimeId::new("web").unwrap(),
        });
        assert_eq!(
            rt.relay(state).unwrap(),
            RuntimeResponse::Status(body(RuntimeState::Stopped, None, Some(0)))
        );
        let e = rt.relay(RuntimeRequest::Ping).unwrap_err();
        assert_eq!(e.code(), ErrorCode::Internal);
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// 受けた要求に決まった応答を返す偽の往復。
    struct FixedExchange(RuntimeResponse);

    impl FrameExchange for FixedExchange {
        fn exchange(&mut self, request: &Frame) -> Result<Frame, PluginError> {
            use fandhe_container_plugin::{ControlMessage, decode_message, encode_message};
            let Ok(ControlMessage::Request { id, .. }) = decode_message::<RuntimeRequest>(request)
            else {
                panic!("proxy sent a non-request envelope");
            };
            let body = self.0.clone();
            Ok(encode_message(&ControlMessage::Response { id, body }).unwrap())
        }
    }

    /// MAC-4・PLUG-2・SEC-1: relay は各操作と同じ検査をする。別コンテナの status・deleted、stopped と
    /// pid の同居、create への running は違反として `Internal` で、以後は往復せず `Unavailable`。
    #[test]
    fn mac4_2281_relay_rejects_foreign_id_and_inconsistent_state() {
        let web = || RuntimeId::new("web").unwrap();
        let other = || RuntimeId::new("other").unwrap();
        let state = || RuntimeRequest::State(IdBody { id: web() });
        let create = RuntimeRequest::Create(CreateBody {
            id: web(),
            bundle: RuntimeBundle::new("/b").unwrap(),
            annotations: RuntimeAnnotations::new(std::iter::empty()).unwrap(),
            instance: None,
        });
        let foreign_status = StatusBody {
            id: other(),
            ..body(RuntimeState::Stopped, None, Some(0))
        };
        let cases = [
            (state(), RuntimeResponse::Status(foreign_status)),
            (
                state(),
                RuntimeResponse::Status(body(RuntimeState::Stopped, Some(7), Some(0))),
            ),
            (
                RuntimeRequest::Delete(DeleteBody {
                    id: web(),
                    force: false,
                }),
                RuntimeResponse::Deleted(IdBody { id: other() }),
            ),
            (
                create,
                RuntimeResponse::Status(body(RuntimeState::Running, Some(7), None)),
            ),
        ];
        for (request, reply) in cases {
            let rt = PluginContainerRuntime::new(RuntimeRpcSession::new(
                FixedExchange(reply.clone()),
                std::sync::Arc::new(OpRecorder::new()),
            ));
            let e = rt.relay(request).unwrap_err();
            assert_eq!(e.code(), ErrorCode::Internal, "{reply:?}");
            let e = rt.relay(state()).unwrap_err();
            assert_eq!(e.code(), ErrorCode::Unavailable, "{reply:?}");
        }
        // 検査を通る応答はそのまま返る（何でも断る誤りを見逃さない）。
        let ok = [
            (
                state(),
                RuntimeResponse::Status(body(RuntimeState::Running, Some(7), None)),
            ),
            (
                RuntimeRequest::Delete(DeleteBody {
                    id: web(),
                    force: false,
                }),
                RuntimeResponse::Deleted(IdBody { id: web() }),
            ),
            (RuntimeRequest::Ping, RuntimeResponse::Pong),
        ];
        for (request, reply) in ok {
            let rt = PluginContainerRuntime::new(RuntimeRpcSession::new(
                FixedExchange(reply.clone()),
                std::sync::Arc::new(OpRecorder::new()),
            ));
            assert_eq!(rt.relay(request).unwrap(), reply);
        }
    }

    /// CORE-1・PLUG-1: 本番の包みの proxy を `Box<dyn ContainerRuntime>` として渡せる（Send + Sync）。
    #[test]
    fn plug1_4664_session_proxy_is_dyn_runtime() {
        fn boxed(p: PluginContainerRuntime<SessionExchange>) -> Box<dyn ContainerRuntime> {
            Box::new(p)
        }
        let _ = boxed;
    }

    /// REPAIR-4: 往復の記録は操作名ごとに成否 1 件ずつ入る。名前の検証の失敗と種類数の上限は
    /// 往復の結果に関わらず捨てられ、上限の分だけ `dropped_records` に数えられる。
    #[test]
    fn repair4_4690_record_call_counts_each_call_and_never_fails() {
        use crate::observability::MAX_TRACKED_OPS;
        let rec = OpRecorder::new();
        let ms = Duration::from_millis;
        record_call(&rec, "plugin.call_once", true, ms(3));
        record_call(&rec, "plugin.call_once", false, ms(7));
        record_call(&rec, "plugin.call_once", true, ms(1));
        let s = rec
            .snapshot_op(&OpName::new("plugin.call_once").unwrap())
            .unwrap();
        assert_eq!((s.success(), s.failure()), (2, 1));
        record_call(&rec, "bad name\n", true, ms(1));
        assert_eq!((rec.snapshot().len(), rec.dropped_records()), (1, 0));

        let full = OpRecorder::new();
        for i in 0..MAX_TRACKED_OPS {
            record_call(&full, &format!("op{i}"), true, ms(1));
        }
        record_call(&full, "plugin.call_once", false, ms(1));
        assert_eq!(
            (full.snapshot().len(), full.dropped_records()),
            (MAX_TRACKED_OPS, 1)
        );
    }

    fn kill_dto(signal: u8, target: RuntimeKillTarget, stop_intent: bool) -> KillBody {
        KillBody {
            id: RuntimeId::new("web").unwrap(),
            signal: RuntimeSignal::new(signal).unwrap(),
            target,
            stop_intent,
        }
    }

    /// PLUG-1・SUP-9: 受け側の kill の DTO → core の要求。意図は init だけで受け、
    /// `all_processes` との組と `all_processes` の SIGKILL 以外は `InvalidArgument`。
    #[test]
    fn sup9_5010_kill_body_into_request() {
        use RuntimeKillTarget::{AllProcesses, Init};
        let to = |b: KillBody| KillRequest::try_from(&b);

        let plain = to(kill_dto(15, Init, false)).unwrap();
        assert_eq!(plain, KillRequest::new(cid(), Signal::SIGTERM));
        let intent = to(kill_dto(15, Init, true)).unwrap();
        assert_eq!(
            intent,
            KillRequest::new(cid(), Signal::SIGTERM)
                .with_stop_intent()
                .unwrap()
        );
        assert!(intent.stop_intent());
        let all = to(kill_dto(9, AllProcesses, false)).unwrap();
        assert_eq!(
            all,
            KillRequest::all_processes(cid(), Signal::SIGKILL).unwrap()
        );

        let err = to(kill_dto(9, AllProcesses, true)).unwrap_err();
        assert_eq!(
            (err.code(), err.message()),
            (
                ErrorCode::InvalidArgument,
                "stop intent supports only the init process"
            )
        );
        let err = to(kill_dto(15, AllProcesses, false)).unwrap_err();
        assert_eq!(
            (err.code(), err.message()),
            (
                ErrorCode::InvalidArgument,
                KillRequest::ALL_PROCESSES_SIGNAL_MESSAGE
            )
        );
    }
}

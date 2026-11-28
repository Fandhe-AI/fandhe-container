//! `ContainerRuntime` を plugin 境界へ転送する proxy と、`PluginSession` の包み（PLUG-1・PLUG-4・
//! REPAIR-3・REPAIR-5・ERR-1・SEC-1・#4664）。
//!
//! 設計は docs/design/plugin-backend-wiring.md 4.3（案 A の DTO・ID の検証・エラーの写像）。呼び出し側
//! （W4 の入口・CLI の非 Linux 経路）は [`PluginContainerRuntime`] を `Box<dyn ContainerRuntime>` として
//! 受け取る。往復・採番・応答のエンベロープの検証は親の [`RuntimeRpcSession`] が行い、本モジュールは
//! core の型と DTO の変換と、応答の本体（種別・id・状態と pid / exit_code の組）の検査だけを持つ。

use std::sync::Mutex;

use fandhe_container_plugin::{
    CreateBody, DeleteBody, Frame, IdBody, KillBody, PluginCallOutcome, PluginError,
    PluginErrorCode, PluginSession, PluginStderr, RuntimeAnnotations, RuntimeBundle, RuntimeId,
    RuntimeKillTarget, RuntimeRequest, RuntimeResponse, RuntimeSignal, RuntimeState, StatusBody,
};

use super::{AuditPeerAuthObserver, FrameExchange, RuntimeRpcSession, trait_error_from_plugin};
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
///
/// # 段階 1 の制限（REPAIR-3）
///
/// start は往復せず固定の `FailedPrecondition` を返す（入出力・ログの受け渡しの設計が済むまで。
/// plugin-backend-wiring.md 4.3）。create は core の `CreateRequest` が instance を持たないため
/// `instance: null` で送る。stop と wait_exit は往復せず固定の `Unimplemented` を返す（理由は各メソッド。
/// W9・#4692）。
pub struct PluginContainerRuntime<X> {
    session: Mutex<RuntimeRpcSession<X>>,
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

fn session_unusable() -> TraitError {
    TraitError::new(ErrorCode::Unavailable, "plugin backend session is unusable")
}

impl<X: FrameExchange> PluginContainerRuntime<X> {
    /// セッションを受け取って proxy を作る（セッションの記録器が往復ごとの計測を持つ。REPAIR-4）。
    pub fn new(session: RuntimeRpcSession<X>) -> Self {
        Self {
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
        session
            .call_checked(request, accept)
            .map_err(|e| trait_error_from_plugin(&e))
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

    /// 往復せず固定の `Unimplemented` を返す（W9・#4692 まで。REPAIR-3・REPAIR-5）。
    ///
    /// 1 往復は始めたら止められず、呼び出しごとの期限も渡せない。往復の後片付け（都度起動の子の終了待ち
    /// 5 秒・回収 2 秒・stderr の読み切り 0.5 秒）も省けないため、猶予つきの stop は既定の往復の期限
    /// 10 秒に収まる保証が無く、期限を超えるとセッションごと閉じる。kill と state の短い往復へ分ける形は W9。
    fn stop(&self, _req: &StopRequest) -> Result<ContainerStatus, TraitError> {
        Err(TraitError::new(
            ErrorCode::Unimplemented,
            "stop through the plugin backend is not supported yet",
        ))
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

    /// 往復せず固定の `Unimplemented` を返す（W9・#4692 まで。REPAIR-3・REPAIR-5）。
    ///
    /// 既定の本体（`state` の照会の繰り返し）は使わない。plugin 境界の往復は始めたら止められず、
    /// 往復の期限（既定 10 秒）と後片付け（子の終了待ち 5 秒・回収 2 秒・stderr 0.5 秒）の間は取り消しも
    /// 期限も確かめられない。そのため [`WaitExitRequest::timeout`] と取り消しの 10 ミリ秒の刻み
    /// （トレイトの契約）をこの経路では守れない。
    fn wait_exit(&self, _req: &WaitExitRequest<'_>) -> Result<ContainerStatus, TraitError> {
        Err(TraitError::new(
            ErrorCode::Unimplemented,
            "wait through the plugin backend is not supported yet",
        ))
    }
}

/// `PluginSession` を [`FrameExchange`] として包む（#4664）。値の drop で常駐の子を kill・回収する。
///
/// 往復ごとの記録（モード・成否・エラーコード・所要時間）は `PluginSession::call` が JSON Lines で
/// stderr へ 1 行出す（REPAIR-4）。peer 認証の拒否は `audit` へためられ、往復が戻った後（失敗のときも）に
/// 監査の記録先へ書かれる（PLUG-12・SEC-4・#4689）。往復の stderr 読み取りスレッドの停止を確かめられないか
/// 記録先が今は書けない間は書かずにため、次の往復の前に渡す。渡せないか記録先が書けなければ plugin を
/// 起動せず `FailedPrecondition` で返す（本番の記録先に書けない間は新しい拒否を生まない。
/// `AuditPeerAuthObserver::ready_for_call`。`RuntimeRpcSession` はこれを `Unavailable` に畳んでセッションを
/// 閉じる）。常駐は読み取りスレッドがセッションの間残るため、本番の `FileAuditSink` では往復を断る
/// （core が開くのは都度起動だけ）。
///
/// 暫定: stderr の JSON Lines は仮の出口で、`OpRecorder` へ渡す形（設計 4.7）は W6 で入れる。
/// Linux の常駐の子はセッションを開いたスレッドの終了で SIGKILL される（`PluginSession::start` の
/// スレッド寿命の契約。#1514・PLUG-7）。呼び出し側はそのスレッドを往復の間生かしておく。
pub struct SessionExchange {
    session: PluginSession,
    audit: AuditPeerAuthObserver,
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
    pub fn new(session: PluginSession, audit: AuditPeerAuthObserver) -> Self {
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
        self.audit.ready_for_call()?;
        let mut reader_stopped = false;
        let result = self
            .session
            .call_observed(request, &mut self.audit, &mut |record| {
                use std::io::Write;
                // `PluginSession::call` と同じ 1 行。書き込み失敗は往復の結果に影響させない。
                let _ = writeln!(std::io::stderr(), "{}", record.to_json_line());
                reader_stopped = record
                    .stderr
                    .as_ref()
                    .is_none_or(PluginStderr::reader_stopped);
            });
        self.audit.set_reader_stopped(reader_stopped);
        let _ = self.audit.flush();
        result
            .map(PluginCallOutcome::into_response)
            .map_err(frame_violation_as_data_loss)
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

    /// REPAIR-3・REPAIR-5: stop と wait_exit は往復 0 件で Unimplemented。その後の state は往復する（W9）。
    #[test]
    fn repair3_4664_stop_and_wait_exit_do_not_round_trip() {
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let recorder = std::sync::Arc::new(crate::observability::OpRecorder::new());
        let rt = PluginContainerRuntime::new(RuntimeRpcSession::new(
            CountingExchange(std::sync::Arc::clone(&count)),
            recorder,
        ));
        let grace = std::time::Duration::from_secs(1);
        let stop = rt.stop(&StopRequest::new(cid(), grace).unwrap());
        assert_eq!(stop.unwrap_err().code(), ErrorCode::Unimplemented);
        let wait = WaitExitRequest::new(cid(), grace).unwrap();
        assert_eq!(
            rt.wait_exit(&wait).unwrap_err().code(),
            ErrorCode::Unimplemented
        );
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 0);
        let st = rt.state(&StateRequest::new(cid())).unwrap();
        assert_eq!(st.state(), ContainerState::Stopped);
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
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

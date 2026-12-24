//! バックエンド plugin（`ContainerRuntime` の実装を持つ別プロセス）へ要求を転送する core 側の部品
//! （`plugin` feature 配下。PLUG-1・PLUG-12・REPAIR-5・ERR-1・SEC-1）。
//!
//! 設計は docs/design/plugin-backend-wiring.md 4.3「ID の検証」「エラーの写像」。本モジュールは次を持つ。
//!
//! - [`RuntimeRpcSession`]: [`MessageId`] をセッションごとに 1 から採番し、応答（untrusted）の id と
//!   エンベロープの種別を検証する。違反したらセッションを閉じて（下位の往復の値を drop して子を
//!   kill・回収させる）`DataLoss` を返し、以後は再利用しない（fail-closed）
//!   ほかの RPC の型（ネットワーク plugin）は [`RuntimeRpcSession::call_with`] で同じ検証を通す
//! - [`trait_error_from_plugin`]: `PluginErrorCode` → core の [`ErrorCode`] の対応表。plugin が返した
//!   `message` は使わず固定文言にする
//! - [`PluginContainerRuntime`]: `ContainerRuntime` の proxy。core の要求型と DTO を相互に変換し、
//!   `Mutex` で 1 往復ずつ直列にし、応答の種別・id・状態と pid / exit_code の組を検査する
//! - [`SessionExchange`]: `PluginSession` を [`FrameExchange`] として包む
//! - [`open_backend_runtime`]: 発見 → 検証 → 起動 → proxy の 1 本の入口（W4。PLUG-11・SEC-4。都度起動）と、
//!   開いた後の死活確認 [`probe_backend_runtime`]。常駐で開く [`open_backend_resident`]（macOS の VM 保持役。MAC-4）
//! - [`open_peer_audit_relay`]: peer 認証の拒否の記録先（中継）を状態ルートから作る（4.7）
//!
//! 呼び出しごとの成功 / 失敗と所要時間は注入された [`OpRecorder`] へ記録する（REPAIR-4。操作名は
//! [`RUNTIME_RPC_OP_NAMES`]）。
//!
//! # 未実装（REPAIR-3）
//!
//! proxy の start は段階 1 のため往復せず `FailedPrecondition` を返す（[`PluginContainerRuntime`] を
//! 参照）。cli の入口は都度起動で、常駐は macOS の VM 保持役だけが使う（cli から保持役への中継は #2281 の後続）。

mod open;
mod peer_audit;
mod runtime_proxy;

pub use open::{
    BACKEND_OPEN_OP_NAMES, BACKEND_PROBE_OP_NAME, BackendKind, BackendLaunchArgs, BackendOpenError,
    BackendOpenErrorKind, BackendOpenOptions, BackendRuntime, open_backend_resident,
    open_backend_runtime, probe_backend_runtime,
};
pub use peer_audit::{
    AuditPeerAuthObserver, PEER_AUDIT_OP_NAMES, PEER_AUDIT_UNDELIVERED_LINE, PeerAuditFlush,
    PeerAuditTarget, open_peer_audit_relay,
};
pub use runtime_proxy::{BackendShutdownError, PluginContainerRuntime, SessionExchange};

use fandhe_container_plugin::{
    ControlMessage, Frame, MessageId, PluginError, PluginErrorCode, RuntimeRequest,
    RuntimeResponse, decode_message, encode_message,
};

use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::observability::{OpName, OpOutcome, OpRecorder};
use crate::traits::{ErrorCode, TraitError};

/// [`RuntimeRpcSession::call`] 1 回ごとに成功 / 失敗と所要時間を記録する操作名（REPAIR-4）。
const CALL_OP_NAME: &str = "plugin_backend_call";
const PLUGIN_ERROR_OP_NAME: &str = "plugin_backend_call_plugin_error";
const EXCHANGE_FAILED_OP_NAME: &str = "plugin_backend_call_exchange_failed";
const PROTOCOL_VIOLATION_OP_NAME: &str = "plugin_backend_call_protocol_violation";
const CLOSED_OP_NAME: &str = "plugin_backend_call_closed";
const IDS_EXHAUSTED_OP_NAME: &str = "plugin_backend_call_ids_exhausted";
const ENCODE_FAILED_OP_NAME: &str = "plugin_backend_call_encode_failed";

/// [`RuntimeRpcSession::call`] が記録器へ書く操作名の全部（REPAIR-4）。
///
/// 先頭の `plugin_backend_call` が全終了経路（panic の巻き戻しを含む）の成功 / 失敗と所要時間を持ち、
/// 残りは失敗の内訳（所要時間 0 の失敗 1 件）。記録器を他の操作と共有する利用者が
/// `observability::MAX_TRACKED_OPS` の余裕を数えるために公開する（`ALLOWLIST_LOAD_OP_NAMES` と同じ形）。
pub const RUNTIME_RPC_OP_NAMES: &[&str] = &[
    CALL_OP_NAME,
    PLUGIN_ERROR_OP_NAME,
    EXCHANGE_FAILED_OP_NAME,
    PROTOCOL_VIOLATION_OP_NAME,
    CLOSED_OP_NAME,
    IDS_EXHAUSTED_OP_NAME,
    ENCODE_FAILED_OP_NAME,
];

/// [`RuntimeRpcSession::call`] の失敗の内訳（記録の操作名を選ぶためだけの内部の分類）。
#[derive(Clone, Copy)]
enum CallFailure {
    PluginError,
    ExchangeFailed,
    ProtocolViolation,
    Closed,
    IdsExhausted,
    /// 今の DTO の上限（id 255 バイト・bundle 4096 バイト等）ではフレームの上限に届かず起きない。
    /// 上限の大きい DTO が足されたときのために内訳を分けておく。
    EncodeFailed,
}

impl CallFailure {
    fn op_name(self) -> &'static str {
        match self {
            Self::PluginError => PLUGIN_ERROR_OP_NAME,
            Self::ExchangeFailed => EXCHANGE_FAILED_OP_NAME,
            Self::ProtocolViolation => PROTOCOL_VIOLATION_OP_NAME,
            Self::Closed => CLOSED_OP_NAME,
            Self::IdsExhausted => IDS_EXHAUSTED_OP_NAME,
            Self::EncodeFailed => ENCODE_FAILED_OP_NAME,
        }
    }
}

/// 要求フレームを 1 往復させる下位の経路（本番は `PluginSession` を包む [`SessionExchange`]）。
///
/// 応答のフレームは解釈せずに返す（検証は [`RuntimeRpcSession`] の責務）。往復は期限つきであること
/// （REPAIR-5。`PluginSession` は `RpcTimeout` / `OneShotTimeout` を持つ）。値の破棄で子を kill・回収する
/// 型を渡すこと（[`RuntimeRpcSession`] はセッションを閉じるときに値を drop する）。
pub trait FrameExchange {
    /// `request` を送り、応答のフレームを 1 つ受け取る。
    fn exchange(&mut self, request: &Frame) -> Result<Frame, PluginError>;

    /// [`RuntimeRpcSession`] がセッションを閉じるとき（違反・往復の失敗・id の枯渇）に値を渡す。既定は drop するだけ。
    ///
    /// セッションを閉じずに値ごと捨てる経路（ロックの毒・proxy の破棄）では呼ばれない。
    fn discard(self)
    where
        Self: Sized,
    {
    }
}

/// 1 つの plugin とのランタイム RPC のセッション。id の採番と応答の検証を行う。
///
/// 返す [`PluginError`] の `message` はすべて本モジュールの固定文言か下位の経路が作ったもので、
/// plugin が返した文字列は含まない。[`TraitError`] へは [`trait_error_from_plugin`] で写す。
pub struct RuntimeRpcSession<X> {
    exchange: Option<X>,
    next_id: u64,
    recorder: Arc<OpRecorder>,
}

impl<X> std::fmt::Debug for RuntimeRpcSession<X> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeRpcSession")
            .field("closed", &self.exchange.is_none())
            .field("next_id", &self.next_id)
            .finish_non_exhaustive()
    }
}

/// [`RuntimeRpcSession::call_with`] の失敗。plugin が要求を断ったのか、結果が分からないのかを分ける。
///
/// code だけでは分けられない（plugin も `Timeout` や `Internal` を返せる）ため、別の型で運ぶ。
#[derive(Debug)]
pub enum RpcCallError {
    /// plugin が `Error` の応答を返した（code は plugin のもの、message は固定文言）。
    Plugin(PluginError),
    /// 検証に通った応答を得られなかった。plugin が要求を実行したかは分からない。
    Exchange(PluginError),
}

fn session_error(code: PluginErrorCode, message: &'static str) -> PluginError {
    PluginError::new(code, message)
}

fn closed_error() -> PluginError {
    session_error(
        PluginErrorCode::Unavailable,
        "plugin backend session is closed",
    )
}

/// 往復の失敗を、plugin の意味的な応答（`NotFound` 等）と混ざらない code と固定文言へ畳む
/// （docs/design/plugin-backend-wiring.md 4.10 の `TimedOut` / `ProtocolViolation` / `LaunchFailed`）。
///
/// 下位の経路の code は bind・spawn の失敗（`NotFound`・`AlreadyExists`）やフレーム層の検査
/// （`Unimplemented`・`InvalidArgument`）を含むため素通ししない。不正なフレームを `DataLoss` として
/// 区別したい経路は、下位の経路が `DataLoss` を返す（[`SessionExchange`]）。元の message は
/// 返さないので、診断が要るなら下位の経路が返す前に構造化ログへ出す（REPAIR-4）。
fn exchange_failure(error: &PluginError) -> PluginError {
    match error.code() {
        PluginErrorCode::Timeout => session_error(
            PluginErrorCode::Timeout,
            "plugin backend exchange timed out",
        ),
        PluginErrorCode::DataLoss => session_error(
            PluginErrorCode::DataLoss,
            "plugin backend response violated the protocol",
        ),
        _ => session_error(
            PluginErrorCode::Unavailable,
            "plugin backend exchange failed",
        ),
    }
}

fn protocol_violation() -> (CallFailure, PluginError) {
    (
        CallFailure::ProtocolViolation,
        session_error(
            PluginErrorCode::DataLoss,
            "plugin backend response violated the protocol",
        ),
    )
}

impl<X: FrameExchange> RuntimeRpcSession<X> {
    /// 下位の経路と記録器を受け取り、最初の要求の id を 1 にしたセッションを作る。
    ///
    /// 閉じたかどうかを返す公開の口は持たない（閉じた後の呼び出しは往復せず `Unavailable` を返し、
    /// 下位の経路は drop 済み）。
    pub fn new(exchange: X, recorder: Arc<OpRecorder>) -> Self {
        Self {
            exchange: Some(exchange),
            next_id: 1,
            recorder,
        }
    }

    /// 下位の経路を取り出す（閉じたセッションは `None`。drop 済み）。
    pub(crate) fn into_exchange(self) -> Option<X> {
        self.exchange
    }

    /// 要求を 1 往復させ、検証した応答の本体を返す。
    ///
    /// - 閉じたセッション: I/O せず `Unavailable`（「未作成への start」の `FailedPrecondition` と分ける）
    /// - 要求の符号化の失敗（上限超過等。plugin と無関係）: そのエラー。セッションは閉じない
    /// - 往復の失敗: セッションを閉じ、`Timeout` / `DataLoss` / `Unavailable` へ畳む（固定文言）
    /// - 応答の復号の失敗・id の不一致（巻き戻りを含む）・`Request` の返却: `DataLoss`。セッションを閉じる
    /// - id の合った `Error` の応答: code だけを保ち固定文言の `PluginError`。セッションは閉じない
    ///
    /// どの経路でも `plugin_backend_call` へ成功 / 失敗と所要時間を 1 件記録し、失敗はその内訳
    /// （[`RUNTIME_RPC_OP_NAMES`] の残り）にも所要時間 0 で 1 件記録する。記録の失敗（種類数の上限など）は
    /// 呼び出しの結果を変えない。
    pub fn call(&mut self, request: RuntimeRequest) -> Result<RuntimeResponse, PluginError> {
        self.call_checked(request, Some)
    }

    /// [`Self::call`] に応答の本体の検査 `accept` を足したもの（proxy の種別・組み合わせの照合用）。
    ///
    /// `accept` が `None` を返したら、復号の失敗と同じく違反としてセッションを閉じ `DataLoss` を返す。
    fn call_checked<T>(
        &mut self,
        request: RuntimeRequest,
        accept: impl FnOnce(RuntimeResponse) -> Option<T>,
    ) -> Result<T, PluginError> {
        self.call_recorded(request, accept)
            .map_err(|(_, error)| error)
    }

    /// 要求と応答の型を選べる [`Self::call`]（ネットワーク plugin の RPC 用。PLUG-1・NET-1）。
    ///
    /// - `accept`: 応答の本体の検査。`None` は復号の失敗と同じ違反（`DataLoss`。セッションを閉じる）
    /// - エラー: 固定文言と code は [`Self::call`] と同じ。plugin の応答か往復の失敗かを [`RpcCallError`] で分ける
    pub fn call_with<Req: Serialize, Resp: DeserializeOwned, T>(
        &mut self,
        request: Req,
        accept: impl FnOnce(Resp) -> Option<T>,
    ) -> Result<T, RpcCallError> {
        self.call_recorded(request, accept)
            .map_err(|(failure, error)| match failure {
                CallFailure::PluginError => RpcCallError::Plugin(error),
                _ => RpcCallError::Exchange(error),
            })
    }

    /// 1 往復の成否と所要時間、失敗の内訳を記録する。
    fn call_recorded<Req: Serialize, Resp: DeserializeOwned, T>(
        &mut self,
        request: Req,
        accept: impl FnOnce(Resp) -> Option<T>,
    ) -> Result<T, (CallFailure, PluginError)> {
        let recorder = Arc::clone(&self.recorder);
        // 操作名は固定の定数で検証は失敗しない。
        let result = match OpName::new(CALL_OP_NAME) {
            Ok(name) => recorder.record_op(&name, || self.call_unrecorded(request, accept)),
            Err(_) => self.call_unrecorded(request, accept),
        };
        if let Err((failure, _)) = &result
            && let Ok(name) = OpName::new(failure.op_name())
        {
            let _ = recorder.record(&name, OpOutcome::Failure, Duration::ZERO);
        }
        result
    }

    /// [`Self::call`] の計測なしの本体。失敗は記録の内訳つきで返す。
    fn call_unrecorded<Req: Serialize, Resp: DeserializeOwned, T>(
        &mut self,
        request: Req,
        accept: impl FnOnce(Resp) -> Option<T>,
    ) -> Result<T, (CallFailure, PluginError)> {
        if self.exchange.is_none() {
            return Err((CallFailure::Closed, closed_error()));
        }
        let id = self.next_id;
        let Some(next) = id.checked_add(1) else {
            // 巻き戻して再利用しない（2^64 回の往復で到達。実運用では起きない）。
            self.close();
            return Err((
                CallFailure::IdsExhausted,
                session_error(
                    PluginErrorCode::ResourceExhausted,
                    "plugin backend message ids exhausted",
                ),
            ));
        };
        self.next_id = next;
        let id = MessageId::new(id);
        let frame = encode_message(&ControlMessage::Request { id, body: request })
            .map_err(|e| (CallFailure::EncodeFailed, e))?;
        let Some(exchange) = self.exchange.as_mut() else {
            return Err((CallFailure::Closed, closed_error()));
        };
        let response = match exchange.exchange(&frame) {
            Ok(response) => response,
            Err(e) => {
                self.close();
                return Err((CallFailure::ExchangeFailed, exchange_failure(&e)));
            }
        };
        match decode_message::<Resp>(&response) {
            Ok(ControlMessage::Response { id: got, body }) if got == id => {
                if let Some(value) = accept(body) {
                    return Ok(value);
                }
                self.close();
                Err(protocol_violation())
            }
            // plugin の message は untrusted のため捨て、code だけを運ぶ。
            Ok(ControlMessage::Error { id: got, error }) if got == id => Err((
                CallFailure::PluginError,
                session_error(error.code(), "plugin backend returned an error"),
            )),
            // 復号の失敗・id の不一致・Request・未知の種別。
            _ => {
                self.close();
                Err(protocol_violation())
            }
        }
    }

    /// 下位の経路を [`FrameExchange::discard`] へ渡してセッションを閉じる。
    fn close(&mut self) {
        if let Some(exchange) = self.exchange.take() {
            exchange.discard();
        }
    }
}

/// [`PluginError`] を [`TraitError`] へ写す。`PluginErrorCode` → [`ErrorCode`] の対応表の唯一の置き場所
/// （docs/design/plugin-backend-wiring.md 4.3。PLUG-1・ERR-1）。
///
/// 同名のコードは 1 対 1、core に無いもの（`DataLoss` と将来足されるもの）は `Internal`。`message` は
/// `error` の message を読まずに固定文言 `plugin backend call failed with <CODE>`（`<CODE>` は
/// plugin 側のコード名）にする。plugin が返した文字列（パス・長大な文字列）を出力へ反射しないため。
pub fn trait_error_from_plugin(error: &PluginError) -> TraitError {
    let plugin_code = error.code();
    let code = match plugin_code {
        PluginErrorCode::InvalidArgument => ErrorCode::InvalidArgument,
        PluginErrorCode::NotFound => ErrorCode::NotFound,
        PluginErrorCode::AlreadyExists => ErrorCode::AlreadyExists,
        PluginErrorCode::FailedPrecondition => ErrorCode::FailedPrecondition,
        PluginErrorCode::Unimplemented => ErrorCode::Unimplemented,
        PluginErrorCode::Internal => ErrorCode::Internal,
        PluginErrorCode::PermissionDenied => ErrorCode::PermissionDenied,
        PluginErrorCode::Timeout => ErrorCode::Timeout,
        PluginErrorCode::Unavailable => ErrorCode::Unavailable,
        PluginErrorCode::ResourceExhausted => ErrorCode::ResourceExhausted,
        // `DataLoss` と、`#[non_exhaustive]` の将来の値。
        _ => ErrorCode::Internal,
    };
    TraitError::new(
        code,
        format!("plugin backend call failed with {}", plugin_code.as_str()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 何も送らない経路（id の枯渇の試験用。往復に来たら失敗させる）。
    struct Unreachable;

    impl FrameExchange for Unreachable {
        fn exchange(&mut self, _: &Frame) -> Result<Frame, PluginError> {
            panic!("exchange must not be called");
        }
    }

    /// PLUG-1・REPAIR-5・REPAIR-4: id が尽きたら巻き戻さず、往復せずに閉じ、内訳つきで記録する。
    #[test]
    fn plug1_4663_exhausted_ids_close_without_exchange() {
        let recorder = Arc::new(OpRecorder::new());
        let mut session = RuntimeRpcSession::new(Unreachable, Arc::clone(&recorder));
        session.next_id = u64::MAX;
        let err = session.call(RuntimeRequest::Ping).unwrap_err();
        assert_eq!(err.code(), PluginErrorCode::ResourceExhausted);
        assert_eq!(err.message(), "plugin backend message ids exhausted");
        assert!(session.exchange.is_none());
        assert_eq!(session.next_id, u64::MAX);
        let counts: Vec<_> = recorder
            .snapshot()
            .iter()
            .map(|s| (s.name().as_str().to_owned(), s.success(), s.failure()))
            .collect();
        assert_eq!(
            counts,
            vec![
                ("plugin_backend_call".to_owned(), 0, 1),
                ("plugin_backend_call_ids_exhausted".to_owned(), 0, 1),
            ]
        );
    }

    /// 壊れた応答を返し、`discard` で渡されたか・ただ drop されたかを記録する経路。
    struct Discarded(Arc<std::sync::Mutex<Vec<&'static str>>>);

    impl FrameExchange for Discarded {
        fn exchange(&mut self, _: &Frame) -> Result<Frame, PluginError> {
            Frame::new(b"not json".to_vec())
        }

        fn discard(self) {
            self.0.lock().unwrap().push("discard");
        }
    }

    impl Drop for Discarded {
        fn drop(&mut self) {
            self.0.lock().unwrap().push("drop");
        }
    }

    /// PLUG-1・REPAIR-4: 違反で閉じるときだけ `discard` を通り、閉じずに捨てるセッションは drop だけ（#5639。
    /// `SessionExchange` は `discard` でだけ子を abort し、捨てる経路の回収の失敗は延期の記録に残す）。
    #[test]
    fn plug1_5639_only_close_discards_exchange() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let rec = Arc::new(OpRecorder::new());
        let mut session = RuntimeRpcSession::new(Discarded(Arc::clone(&log)), Arc::clone(&rec));
        let err = session.call(RuntimeRequest::Ping).unwrap_err();
        assert_eq!(err.code(), PluginErrorCode::DataLoss);
        assert_eq!(*log.lock().unwrap(), ["discard", "drop"]);
        log.lock().unwrap().clear();
        drop(RuntimeRpcSession::new(Discarded(Arc::clone(&log)), rec));
        assert_eq!(*log.lock().unwrap(), ["drop"]);
    }

    /// ERR-1・SEC-1: core に無い DataLoss は Internal へ写り、plugin の message は使わない。
    #[test]
    fn err1_4663_data_loss_maps_to_internal_with_fixed_message() {
        let got =
            trait_error_from_plugin(&PluginError::new(PluginErrorCode::DataLoss, "/etc/shadow"));
        assert_eq!(got.code(), ErrorCode::Internal);
        assert_eq!(got.message(), "plugin backend call failed with DATA_LOSS");
    }
}

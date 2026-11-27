//! バックエンド plugin（`ContainerRuntime` の実装を持つ別プロセス）へ要求を転送する core 側の部品
//! （`plugin` feature 配下。PLUG-1・PLUG-12・REPAIR-5・ERR-1・SEC-1・#4663）。
//!
//! 設計は docs/design/plugin-backend-wiring.md 4.3「ID の検証」「エラーの写像」（#1869。2026-11-13 に
//! #2232 でオーナー承認）。本モジュールは次の 2 つだけを持つ。
//!
//! - [`RuntimeRpcSession`]: [`MessageId`] をセッションごとに 1 から採番し、応答（untrusted）の id と
//!   エンベロープの種別を検証する。違反したらセッションを閉じて（下位の往復の値を drop して子を
//!   kill・回収させる）`DataLoss` を返し、以後は再利用しない（fail-closed）
//! - [`trait_error_from_plugin`]: `PluginErrorCode` → core の [`ErrorCode`] の対応表。plugin が返した
//!   `message` は使わず固定文言にする
//!
//! # 未実装（REPAIR-3）
//!
//! `ContainerRuntime` の proxy（core の要求型と DTO の相互変換・`Mutex` での直列化・応答の種別と
//! 状態の組み合わせの検査）と、`PluginSession` を [`FrameExchange`] として包む部分は W3（#4664）。
//! 発見 → 検証 → 起動の入口は W4。

use fandhe_container_plugin::{
    ControlMessage, Frame, MessageId, PluginError, PluginErrorCode, RuntimeRequest,
    RuntimeResponse, decode_message, encode_message,
};

use crate::traits::{ErrorCode, TraitError};

/// 要求フレームを 1 往復させる下位の経路（本番は W3 で `PluginSession` を包む）。
///
/// 応答のフレームは解釈せずに返す（検証は [`RuntimeRpcSession`] の責務）。往復は期限つきであること
/// （REPAIR-5。`PluginSession` は `RpcTimeout` / `OneShotTimeout` を持つ）。値の破棄で子を kill・回収する
/// 型を渡すこと（[`RuntimeRpcSession`] はセッションを閉じるときに値を drop する）。
pub trait FrameExchange {
    /// `request` を送り、応答のフレームを 1 つ受け取る。
    fn exchange(&mut self, request: &Frame) -> Result<Frame, PluginError>;
}

/// 1 つの plugin とのランタイム RPC のセッション。id の採番と応答の検証を行う。
///
/// 返す [`PluginError`] の `message` はすべて本モジュールの固定文言か下位の経路が作ったもので、
/// plugin が返した文字列は含まない。[`TraitError`] へは [`trait_error_from_plugin`] で写す。
pub struct RuntimeRpcSession<X> {
    exchange: Option<X>,
    next_id: u64,
}

impl<X> std::fmt::Debug for RuntimeRpcSession<X> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeRpcSession")
            .field("closed", &self.exchange.is_none())
            .field("next_id", &self.next_id)
            .finish_non_exhaustive()
    }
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
/// 区別したい経路は、下位の経路が `DataLoss` を返す（W3 の `PluginSession` の包み）。元の message は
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

impl<X: FrameExchange> RuntimeRpcSession<X> {
    /// 下位の経路を受け取り、最初の要求の id を 1 にしたセッションを作る。
    pub fn new(exchange: X) -> Self {
        Self {
            exchange: Some(exchange),
            next_id: 1,
        }
    }

    /// セッションが閉じているか（違反・往復の失敗の後は `true` のまま戻らない）。
    pub fn is_closed(&self) -> bool {
        self.exchange.is_none()
    }

    /// 要求を 1 往復させ、検証した応答の本体を返す。
    ///
    /// - 閉じたセッション: I/O せず `Unavailable`（「未作成への start」の `FailedPrecondition` と分ける）
    /// - 要求の符号化の失敗（上限超過等。plugin と無関係）: そのエラー。セッションは閉じない
    /// - 往復の失敗: セッションを閉じ、[`exchange_failure`] で `Timeout` / `DataLoss` / `Unavailable` へ畳む
    /// - 応答の復号の失敗・id の不一致（巻き戻りを含む）・`Request` の返却: `DataLoss`。セッションを閉じる
    /// - id の合った `Error` の応答: code だけを保ち固定文言の `PluginError`。セッションは閉じない
    pub fn call(&mut self, request: RuntimeRequest) -> Result<RuntimeResponse, PluginError> {
        if self.exchange.is_none() {
            return Err(closed_error());
        }
        let id = self.next_id;
        let Some(next) = id.checked_add(1) else {
            // 巻き戻して再利用しない（2^64 回の往復で到達。実運用では起きない）。
            self.close();
            return Err(session_error(
                PluginErrorCode::ResourceExhausted,
                "plugin backend message ids exhausted",
            ));
        };
        self.next_id = next;
        let id = MessageId::new(id);
        let frame = encode_message(&ControlMessage::Request { id, body: request })?;
        let Some(exchange) = self.exchange.as_mut() else {
            return Err(closed_error());
        };
        let response = match exchange.exchange(&frame) {
            Ok(response) => response,
            Err(e) => {
                self.close();
                return Err(exchange_failure(&e));
            }
        };
        match decode_message::<RuntimeResponse>(&response) {
            Ok(ControlMessage::Response { id: got, body }) if got == id => Ok(body),
            // plugin の message は untrusted のため捨て、code だけを運ぶ。
            Ok(ControlMessage::Error { id: got, error }) if got == id => Err(session_error(
                error.code(),
                "plugin backend returned an error",
            )),
            // 復号の失敗・id の不一致・Request・未知の種別。
            _ => {
                self.close();
                Err(session_error(
                    PluginErrorCode::DataLoss,
                    "plugin backend response violated the protocol",
                ))
            }
        }
    }

    /// 下位の経路を drop してセッションを閉じる（子の kill・回収は下位の型の `Drop` が行う）。
    fn close(&mut self) {
        self.exchange = None;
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

    /// PLUG-1・REPAIR-5: id が尽きたら巻き戻さず、往復せずに閉じる。
    #[test]
    fn plug1_4663_exhausted_ids_close_without_exchange() {
        let mut session = RuntimeRpcSession::new(Unreachable);
        session.next_id = u64::MAX;
        let err = session.call(RuntimeRequest::Ping).unwrap_err();
        assert_eq!(err.code(), PluginErrorCode::ResourceExhausted);
        assert_eq!(err.message(), "plugin backend message ids exhausted");
        assert!(session.is_closed());
        assert_eq!(session.next_id, u64::MAX);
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

//! `probe_backend_runtime`（入口の後の 1 往復の確認）の結合試験（PLUG-11・PLUG-12・REPAIR-4・REPAIR-5・ERR-1・#4705）。
//!
//! 偽の下位経路（[`FrameExchange`]。1 往復分の結果を返す）で、往復の結果から入口の失敗の種別への写像と、
//! 記録（先頭 `plugin_backend_probe` の成否 1 件と、失敗のときだけ内訳 1 件）を具体値で照合する。plugin の message は
//! 種別の文言へ出ない。
#![cfg(feature = "plugin")]

use std::sync::Arc;

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::plugin_backend::{
    BACKEND_PROBE_OP_NAME, BackendOpenErrorKind, FrameExchange, PluginContainerRuntime,
    RuntimeRpcSession, probe_backend_runtime,
};
use fandhe_container_core::traits::ErrorCode;
use fandhe_container_plugin::{
    ControlMessage, Frame, MessageId, PluginError, PluginErrorCode, RuntimeRequest,
    RuntimeResponse, decode_message, encode_message,
};

/// 1 往復の振る舞い。
enum Reply {
    /// 要求と同じ id で返す応答。
    Body(RuntimeResponse),
    /// 要求と同じ id で返す plugin の `Error`。
    Error(PluginErrorCode),
    /// 要求と違う id の `pong`。
    WrongId,
    /// 下位経路の失敗（spawn・接続・期限切れなど）。
    Exchange(PluginErrorCode),
}

struct FakePlugin(Option<Reply>);

impl FrameExchange for FakePlugin {
    fn exchange(&mut self, request: &Frame) -> Result<Frame, PluginError> {
        let Ok(ControlMessage::Request { id, body }) = decode_message::<RuntimeRequest>(request)
        else {
            panic!("probe sent a non-request envelope");
        };
        assert!(matches!(body, RuntimeRequest::Ping), "probe sends ping");
        let message = match self.0.take().expect("one exchange only") {
            Reply::Body(body) => ControlMessage::Response { id, body },
            Reply::Error(code) => ControlMessage::Error {
                id,
                error: PluginError::new(code, "secret /plugin/path"),
            },
            Reply::WrongId => ControlMessage::Response {
                id: MessageId::new(id.get() + 1),
                body: RuntimeResponse::Pong,
            },
            Reply::Exchange(code) => return Err(PluginError::new(code, "secret /plugin/path")),
        };
        Ok(encode_message(&message).unwrap())
    }
}

/// probe を 1 回回し、結果の種別（成功は `None`）と probe の記録の (op 名, 成功件数, 失敗件数) を名前の昇順で返す。
fn probe(reply: Reply) -> (Option<BackendOpenErrorKind>, Vec<(String, u64, u64)>) {
    let session = RuntimeRpcSession::new(FakePlugin(Some(reply)), Arc::new(OpRecorder::new()));
    let runtime = PluginContainerRuntime::new(session);
    let recorder = OpRecorder::new();
    let result = probe_backend_runtime(&runtime, &recorder);
    let ops = recorder
        .snapshot()
        .iter()
        .map(|s| (s.name().as_str().to_owned(), s.success(), s.failure()))
        .collect();
    (result.err().map(|e| e.kind()), ops)
}

#[test]
fn plug11_4705_probe_pong_is_ok_and_records_only_the_head() {
    assert_eq!(BACKEND_PROBE_OP_NAME, "plugin_backend_probe");
    let head = (BACKEND_PROBE_OP_NAME.to_owned(), 1, 0);
    assert_eq!(
        probe(Reply::Body(RuntimeResponse::Pong)),
        (None, vec![head])
    );
}

#[test]
fn plug11_4705_probe_failures_map_to_exact_kinds() {
    use BackendOpenErrorKind::{LaunchFailed, ProtocolViolation, TimedOut};
    let cases = [
        (Reply::Exchange(PluginErrorCode::Timeout), TimedOut),
        (Reply::Exchange(PluginErrorCode::Unavailable), LaunchFailed),
        (
            Reply::Exchange(PluginErrorCode::PermissionDenied),
            LaunchFailed,
        ),
        (
            Reply::Exchange(PluginErrorCode::DataLoss),
            ProtocolViolation,
        ),
        (Reply::WrongId, ProtocolViolation),
        (
            Reply::Body(RuntimeResponse::Deleted(fandhe_container_plugin::IdBody {
                id: fandhe_container_plugin::RuntimeId::new("c1").unwrap(),
            })),
            ProtocolViolation,
        ),
        (Reply::Error(PluginErrorCode::Internal), LaunchFailed),
        (Reply::Error(PluginErrorCode::Timeout), TimedOut),
    ];
    for (reply, want) in cases {
        let (got, ops) = probe(reply);
        assert_eq!(got, Some(want));
        let op = match want {
            TimedOut => "plugin_backend_open_timed_out",
            ProtocolViolation => "plugin_backend_open_protocol_violation",
            _ => "plugin_backend_open_launch_failed",
        };
        let head = (BACKEND_PROBE_OP_NAME.to_owned(), 0, 1);
        assert_eq!(ops, vec![(op.to_owned(), 0, 1), head], "{want:?}");
        assert!(!want.message().contains("secret"), "{want:?}");
    }
}

#[test]
fn plug11_4705_probe_kinds_have_fixed_codes_and_messages() {
    use BackendOpenErrorKind::{ProtocolViolation, TimedOut};
    assert_eq!(TimedOut.code(), ErrorCode::Timeout);
    assert_eq!(
        TimedOut.message(),
        "platform backend plugin did not respond in time"
    );
    assert_eq!(ProtocolViolation.code(), ErrorCode::Internal);
    assert_eq!(
        ProtocolViolation.message(),
        "platform backend plugin violated the protocol"
    );
}

//! `plugin_backend` の結合試験（PLUG-1・PLUG-12・REPAIR-5・ERR-1・SEC-1・#4663）。
//!
//! 偽の [`FrameExchange`]（応答フレームの列を返し、受けた要求を記録し、drop を印で残す）で、
//! id の採番・応答の検証・違反時のセッションの破棄（下位の経路の drop = 子の kill・回収）と、
//! `PluginErrorCode` → `ErrorCode` の写像が plugin の message を出力へ流さないことと、全終了経路の
//! 記録（REPAIR-4）を具体値で照合する。閉じたことは drop の印と、次の呼び出しが往復しないことで見る。
#![cfg(feature = "plugin")]

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::plugin_backend::{
    FrameExchange, RUNTIME_RPC_OP_NAMES, RpcCallError, RuntimeRpcSession, trait_error_from_plugin,
};
use fandhe_container_core::traits::ErrorCode;
use fandhe_container_plugin::{
    ControlMessage, Frame, IdBody, MessageId, NetworkNameBody, NetworkRequest, NetworkResponse,
    NetworkRpcName, PluginError, PluginErrorCode, RuntimeId, RuntimeRequest, RuntimeResponse,
    decode_message, encode_message,
};

/// 偽の下位経路。応答は前もって積んだフレームを順に返す。
struct FakeExchange {
    responses: VecDeque<Result<Frame, PluginError>>,
    sent_ids: Arc<Mutex<Vec<u64>>>,
    dropped: Arc<AtomicBool>,
}

impl FrameExchange for FakeExchange {
    fn exchange(&mut self, request: &Frame) -> Result<Frame, PluginError> {
        let id = match decode_message::<RuntimeRequest>(request) {
            Ok(ControlMessage::Request { id, .. }) => id.get(),
            other => panic!("unexpected request envelope: {}", other.is_ok()),
        };
        self.sent_ids.lock().unwrap().push(id);
        self.responses
            .pop_front()
            .unwrap_or_else(|| Err(PluginError::new(PluginErrorCode::Internal, "no response")))
    }
}

impl Drop for FakeExchange {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

struct Probe {
    sent_ids: Arc<Mutex<Vec<u64>>>,
    dropped: Arc<AtomicBool>,
    recorder: Arc<OpRecorder>,
}

impl Probe {
    fn sent(&self) -> Vec<u64> {
        self.sent_ids.lock().unwrap().clone()
    }
    fn dropped(&self) -> bool {
        self.dropped.load(Ordering::SeqCst)
    }
    /// 記録された (操作名, 成功, 失敗) を名前の昇順で返す。
    fn counts(&self) -> Vec<(String, u64, u64)> {
        self.recorder
            .snapshot()
            .iter()
            .map(|s| (s.name().as_str().to_owned(), s.success(), s.failure()))
            .collect()
    }
}

fn c(name: &str, success: u64, failure: u64) -> (String, u64, u64) {
    (name.to_owned(), success, failure)
}

fn session(responses: Vec<Frame>) -> (RuntimeRpcSession<FakeExchange>, Probe) {
    session_with(responses.into_iter().map(Ok).collect())
}

fn session_with(
    responses: Vec<Result<Frame, PluginError>>,
) -> (RuntimeRpcSession<FakeExchange>, Probe) {
    let sent_ids = Arc::new(Mutex::new(Vec::new()));
    let dropped = Arc::new(AtomicBool::new(false));
    let fake = FakeExchange {
        responses: responses.into(),
        sent_ids: Arc::clone(&sent_ids),
        dropped: Arc::clone(&dropped),
    };
    let recorder = Arc::new(OpRecorder::new());
    (
        RuntimeRpcSession::new(fake, Arc::clone(&recorder)),
        Probe {
            sent_ids,
            dropped,
            recorder,
        },
    )
}

fn response(id: u64, body: RuntimeResponse) -> Frame {
    encode_message(&ControlMessage::Response {
        id: MessageId::new(id),
        body,
    })
    .unwrap()
}

fn error_response(id: u64, code: PluginErrorCode, message: &str) -> Frame {
    encode_message::<RuntimeResponse>(&ControlMessage::Error {
        id: MessageId::new(id),
        error: PluginError::new(code, message),
    })
    .unwrap()
}

fn deleted(id: &str) -> RuntimeResponse {
    RuntimeResponse::Deleted(IdBody {
        id: RuntimeId::new(id).unwrap(),
    })
}

/// 違反の後: DataLoss・閉じた・drop 済み・次の呼び出しは往復せず Unavailable。
fn assert_closed_by_violation(
    session: &mut RuntimeRpcSession<FakeExchange>,
    probe: &Probe,
    err: PluginError,
    sent_before_retry: &[u64],
) {
    assert_eq!(err.code(), PluginErrorCode::DataLoss);
    assert_eq!(
        err.message(),
        "plugin backend response violated the protocol"
    );
    assert!(probe.dropped());
    let again = session.call(RuntimeRequest::Ping).unwrap_err();
    assert_eq!(again.code(), PluginErrorCode::Unavailable);
    assert_eq!(again.message(), "plugin backend session is closed");
    assert_eq!(probe.sent(), sent_before_retry);
    // 違反の前の成功（巻き戻りの試験の 2 件）・違反・閉じた後の呼び出しを 1 件ずつ数える。
    let ok = u64::try_from(sent_before_retry.len() - 1).unwrap();
    assert_eq!(
        probe.counts(),
        vec![
            c("plugin_backend_call", ok, 2),
            c("plugin_backend_call_closed", 0, 1),
            c("plugin_backend_call_protocol_violation", 0, 1),
        ]
    );
}

/// PLUG-1: id は 1 から 1 ずつ増え、合った応答の本体がそのまま返る。
#[test]
fn plug1_4663_ids_start_at_one_and_increase() {
    let (mut s, probe) = session(vec![
        response(1, RuntimeResponse::Pong),
        response(2, deleted("c1")),
        response(3, RuntimeResponse::Pong),
    ]);
    assert_eq!(s.call(RuntimeRequest::Ping).unwrap(), RuntimeResponse::Pong);
    assert_eq!(
        s.call(RuntimeRequest::Ping).unwrap(),
        deleted("c1"),
        "body is returned as is (kind vs request is checked in W3)"
    );
    assert_eq!(s.call(RuntimeRequest::Ping).unwrap(), RuntimeResponse::Pong);
    assert_eq!(probe.sent(), vec![1, 2, 3]);
    assert!(!probe.dropped());
    assert_eq!(probe.counts(), vec![c("plugin_backend_call", 3, 0)]);
}

/// PLUG-1・SEC-1: 応答の id が要求と違えば DataLoss で閉じる。
#[test]
fn plug1_4663_mismatched_id_closes_session_with_data_loss() {
    let (mut s, probe) = session(vec![response(2, RuntimeResponse::Pong)]);
    let err = s.call(RuntimeRequest::Ping).unwrap_err();
    assert_closed_by_violation(&mut s, &probe, err, &[1]);
}

/// PLUG-1・SEC-1: 先の id へ巻き戻った応答も DataLoss で閉じる。
#[test]
fn plug1_4663_rewound_id_closes_session_with_data_loss() {
    let (mut s, probe) = session(vec![
        response(1, RuntimeResponse::Pong),
        response(2, RuntimeResponse::Pong),
        response(1, RuntimeResponse::Pong),
    ]);
    s.call(RuntimeRequest::Ping).unwrap();
    s.call(RuntimeRequest::Ping).unwrap();
    let err = s.call(RuntimeRequest::Ping).unwrap_err();
    assert_closed_by_violation(&mut s, &probe, err, &[1, 2, 3]);
}

/// PLUG-1・SEC-1: id が合っていても `Request` の返却は DataLoss で閉じる（本体が応答形でも要求形でも）。
#[test]
fn plug1_4663_returned_request_closes_session_with_data_loss() {
    let response_shaped = encode_message(&ControlMessage::Request {
        id: MessageId::new(1),
        body: RuntimeResponse::Pong,
    })
    .unwrap();
    let (mut s, probe) = session(vec![response_shaped]);
    let err = s.call(RuntimeRequest::Ping).unwrap_err();
    assert_closed_by_violation(&mut s, &probe, err, &[1]);

    let request_shaped = encode_message(&ControlMessage::Request {
        id: MessageId::new(1),
        body: RuntimeRequest::Ping,
    })
    .unwrap();
    let (mut s, probe) = session(vec![request_shaped]);
    let err = s.call(RuntimeRequest::Ping).unwrap_err();
    assert_closed_by_violation(&mut s, &probe, err, &[1]);
}

/// PLUG-1・SEC-1: 復号できない応答も DataLoss で閉じる。
#[test]
fn plug1_4663_malformed_response_closes_session_with_data_loss() {
    let (mut s, probe) = session(vec![Frame::new(b"{\"oops\":1}".to_vec()).unwrap()]);
    let err = s.call(RuntimeRequest::Ping).unwrap_err();
    assert_closed_by_violation(&mut s, &probe, err, &[1]);
}

/// REPAIR-5・ERR-1: 往復の失敗はセッションを閉じ、`Timeout` / `DataLoss` 以外は `Unavailable` へ畳む
/// （bind・spawn の `NotFound` 等を「コンテナが無い」と読ませない）。下位の message も返さない。
#[test]
fn repair5_4663_exchange_failure_closes_session_and_folds_code() {
    let cases = [
        (
            PluginErrorCode::Timeout,
            PluginErrorCode::Timeout,
            "plugin backend exchange timed out",
        ),
        (
            PluginErrorCode::DataLoss,
            PluginErrorCode::DataLoss,
            "plugin backend response violated the protocol",
        ),
        (
            PluginErrorCode::NotFound,
            PluginErrorCode::Unavailable,
            "plugin backend exchange failed",
        ),
        (
            PluginErrorCode::AlreadyExists,
            PluginErrorCode::Unavailable,
            "plugin backend exchange failed",
        ),
        (
            PluginErrorCode::Unimplemented,
            PluginErrorCode::Unavailable,
            "plugin backend exchange failed",
        ),
        (
            PluginErrorCode::InvalidArgument,
            PluginErrorCode::Unavailable,
            "plugin backend exchange failed",
        ),
        (
            PluginErrorCode::Internal,
            PluginErrorCode::Unavailable,
            "plugin backend exchange failed",
        ),
    ];
    for (injected, want, message) in cases {
        let (mut s, probe) = session_with(vec![Err(PluginError::new(injected, "/run/x.sock"))]);
        let err = s.call(RuntimeRequest::Ping).unwrap_err();
        assert_eq!(err.code(), want, "{}", injected.as_str());
        assert_eq!(err.message(), message);
        assert!(probe.dropped());
        let again = s.call(RuntimeRequest::Ping).unwrap_err();
        assert_eq!(again.code(), PluginErrorCode::Unavailable);
        assert_eq!(again.message(), "plugin backend session is closed");
        assert_eq!(probe.sent(), vec![1]);
        assert_eq!(
            probe.counts(),
            vec![
                c("plugin_backend_call", 0, 2),
                c("plugin_backend_call_closed", 0, 1),
                c("plugin_backend_call_exchange_failed", 0, 1),
            ]
        );
    }
}

/// PLUG-1・SEC-1: id が合っていても未知の code の Error は復号できず DataLoss で閉じる。
#[test]
fn plug1_4663_error_with_unknown_code_closes_session() {
    let known = error_response(1, PluginErrorCode::NotFound, "x");
    let payload = String::from_utf8(known.payload().to_vec()).unwrap();
    assert!(payload.contains("\"NOT_FOUND\""), "{payload}");
    let unknown = Frame::new(payload.replace("\"NOT_FOUND\"", "\"NOPE\"").into_bytes()).unwrap();
    let (mut s, probe) = session(vec![unknown]);
    let err = s.call(RuntimeRequest::Ping).unwrap_err();
    assert_closed_by_violation(&mut s, &probe, err, &[1]);
}

/// ERR-1・SEC-1: id の合った Error は code だけを運び、plugin の message を捨て、セッションを保つ。
#[test]
fn err1_4663_error_response_keeps_code_drops_message_and_session() {
    let leaked = "/home/victim/.ssh/id_ed25519";
    let (mut s, probe) = session(vec![
        error_response(1, PluginErrorCode::NotFound, leaked),
        response(2, RuntimeResponse::Pong),
    ]);
    let err = s.call(RuntimeRequest::Ping).unwrap_err();
    assert_eq!(err.code(), PluginErrorCode::NotFound);
    assert_eq!(err.message(), "plugin backend returned an error");
    assert_eq!(s.call(RuntimeRequest::Ping).unwrap(), RuntimeResponse::Pong);
    assert_eq!(probe.sent(), vec![1, 2]);
    assert!(!probe.dropped());
    assert_eq!(
        probe.counts(),
        vec![
            c("plugin_backend_call", 1, 1),
            c("plugin_backend_call_plugin_error", 0, 1),
        ]
    );
}

/// ERR-1・SEC-1: id の合わない Error も違反として閉じる。
#[test]
fn err1_4663_mismatched_error_response_closes_session() {
    let (mut s, probe) = session(vec![error_response(7, PluginErrorCode::NotFound, "x")]);
    let err = s.call(RuntimeRequest::Ping).unwrap_err();
    assert_closed_by_violation(&mut s, &probe, err, &[1]);
}

/// ERR-1: `PluginErrorCode::ALL` の全件の写像（同名は 1 対 1、DataLoss は Internal）と固定文言。
#[test]
fn err1_4663_mapping_table_covers_all_plugin_codes() {
    let expected = [
        (PluginErrorCode::InvalidArgument, ErrorCode::InvalidArgument),
        (PluginErrorCode::NotFound, ErrorCode::NotFound),
        (PluginErrorCode::AlreadyExists, ErrorCode::AlreadyExists),
        (
            PluginErrorCode::FailedPrecondition,
            ErrorCode::FailedPrecondition,
        ),
        (PluginErrorCode::Unimplemented, ErrorCode::Unimplemented),
        (PluginErrorCode::Internal, ErrorCode::Internal),
        (
            PluginErrorCode::PermissionDenied,
            ErrorCode::PermissionDenied,
        ),
        (PluginErrorCode::Timeout, ErrorCode::Timeout),
        (PluginErrorCode::Unavailable, ErrorCode::Unavailable),
        (PluginErrorCode::DataLoss, ErrorCode::Internal),
        (
            PluginErrorCode::ResourceExhausted,
            ErrorCode::ResourceExhausted,
        ),
    ];
    assert_eq!(PluginErrorCode::ALL.len(), expected.len());
    for code in PluginErrorCode::ALL {
        let want = expected
            .iter()
            .find(|(p, _)| *p == code)
            .map(|(_, c)| *c)
            .unwrap_or_else(|| panic!("{} missing from expected table", code.as_str()));
        let got = trait_error_from_plugin(&PluginError::new(code, "ignored"));
        assert_eq!(got.code(), want, "{}", code.as_str());
        assert_eq!(
            got.message(),
            format!("plugin backend call failed with {}", code.as_str())
        );
        if code != PluginErrorCode::DataLoss {
            assert_eq!(got.code().as_str(), code.as_str());
        }
    }
}

/// SEC-1: パス風・長大な plugin の message は TraitError の message に現れない。
#[test]
fn sec1_4663_plugin_message_never_reaches_trait_error() {
    let long = "A".repeat(4096);
    for message in ["/etc/shadow", "../../../root/.kube/config", long.as_str()] {
        for code in PluginErrorCode::ALL {
            let got = trait_error_from_plugin(&PluginError::new(code, message));
            assert!(!got.message().contains(message), "{}", code.as_str());
            assert!(got.message().len() <= 64, "{}", got.message());
        }
        // セッション経由（Error 応答 → PluginError → TraitError）でも同じ。
        let (mut s, _probe) = session(vec![error_response(
            1,
            PluginErrorCode::PermissionDenied,
            message,
        )]);
        let err = s.call(RuntimeRequest::Ping).unwrap_err();
        assert!(!err.message().contains(message));
        let mapped = trait_error_from_plugin(&err);
        assert_eq!(mapped.code(), ErrorCode::PermissionDenied);
        assert_eq!(
            mapped.message(),
            "plugin backend call failed with PERMISSION_DENIED"
        );
    }
}

/// REPAIR-4: 記録する操作名は公開の一覧と一致する（記録器の種類数の見積もりに使うため）。
#[test]
fn repair4_4663_op_names_are_listed() {
    assert_eq!(
        RUNTIME_RPC_OP_NAMES,
        &[
            "plugin_backend_call",
            "plugin_backend_call_plugin_error",
            "plugin_backend_call_exchange_failed",
            "plugin_backend_call_protocol_violation",
            "plugin_backend_call_closed",
            "plugin_backend_call_ids_exhausted",
            "plugin_backend_call_encode_failed",
        ]
    );
}

/// ネットワークの要求だけを受け、積んだ結果を順に返す下位経路。
struct NetworkExchange(VecDeque<Result<Frame, PluginError>>);

impl FrameExchange for NetworkExchange {
    fn exchange(&mut self, request: &Frame) -> Result<Frame, PluginError> {
        let ControlMessage::Request { body, .. } = decode_message::<NetworkRequest>(request)?
        else {
            panic!("expected a request envelope");
        };
        assert_eq!(body, delete_app());
        self.0.pop_front().expect("unexpected exchange")
    }
}

fn delete_app() -> NetworkRequest {
    NetworkRequest::DeleteNetwork(NetworkNameBody {
        name: NetworkRpcName::new("app").unwrap(),
    })
}

/// PLUG-1・NET-1・REPAIR-5: ネットワークの型でも同じ検証を通り、同じ `TIMEOUT` でも plugin の応答（セッションは保つ）と
/// 往復の期限切れ（閉じる）を分けて返す。検査 `accept` の `None` は違反として閉じる。
#[test]
fn plug1_3074_call_with_separates_plugin_errors_from_exchange_failures() {
    let deleted = |id, name: &str| {
        encode_message(&ControlMessage::Response {
            id: MessageId::new(id),
            body: NetworkResponse::NetworkDeleted(NetworkNameBody {
                name: NetworkRpcName::new(name).unwrap(),
            }),
        })
    };
    let session = |frames: Vec<Result<Frame, PluginError>>| {
        RuntimeRpcSession::new(NetworkExchange(frames.into()), Arc::new(OpRecorder::new()))
    };
    let call = |s: &mut RuntimeRpcSession<NetworkExchange>| {
        s.call_with(delete_app(), |r| match r {
            NetworkResponse::NetworkDeleted(b) if b.name.as_str() == "app" => Some("deleted"),
            _ => None,
        })
        .map_err(|e| match e {
            RpcCallError::Plugin(e) => ("plugin", e.code(), e.message().to_owned()),
            RpcCallError::Exchange(e) => ("exchange", e.code(), e.message().to_owned()),
        })
    };
    let closed = || {
        Err((
            "exchange",
            PluginErrorCode::Unavailable,
            "plugin backend session is closed".to_owned(),
        ))
    };

    let mut s = session(vec![
        Ok(error_response(1, PluginErrorCode::Timeout, "/run/x")),
        deleted(2, "app"),
        deleted(3, "other"),
    ]);
    assert_eq!(
        call(&mut s),
        Err((
            "plugin",
            PluginErrorCode::Timeout,
            "plugin backend returned an error".to_owned()
        ))
    );
    assert_eq!(call(&mut s), Ok("deleted"));
    assert_eq!(
        call(&mut s),
        Err((
            "exchange",
            PluginErrorCode::DataLoss,
            "plugin backend response violated the protocol".to_owned()
        ))
    );
    assert_eq!(call(&mut s), closed());

    let mut s = session(vec![Err(PluginError::new(
        PluginErrorCode::Timeout,
        "/run/x",
    ))]);
    assert_eq!(
        call(&mut s),
        Err((
            "exchange",
            PluginErrorCode::Timeout,
            "plugin backend exchange timed out".to_owned()
        ))
    );
    assert_eq!(call(&mut s), closed());
}

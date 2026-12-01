//! core の proxy（`PluginContainerRuntime`）と plugin 側の型つきの受信ループ（`handle_typed_frame`）を
//! 突き合わせる結合試験（PLUG-1・PLUG-2・REPAIR-3・#4691）。
//!
//! [`FrameExchange`] の実装が要求フレームをそのまま plugin 側の [`handle_typed_frame`] へ渡すため、
//! proxy が送る DTO と plugin が返す DTO が同じワイヤーで往復することを、ソケットを使わずに照合する。
//! plugin 役は create と ping だけを実装し、kill・delete・state は `UNIMPLEMENTED` を返す
//! （plugin-macos の段階 1 と同じ形。実装済みを装わない）。
#![cfg(all(feature = "plugin", unix))]

use std::sync::{Arc, Mutex};

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::plugin_backend::{
    FrameExchange, PluginContainerRuntime, RuntimeRpcSession,
};
use fandhe_container_core::traits::{
    Annotations, ContainerId, ContainerInstance, ContainerRuntime, ContainerStatus, CreateRequest,
    DeleteRequest, ErrorCode, KillRequest, Signal, StateRequest,
};
use fandhe_container_plugin::frame_loop::{TypedRequestHandler, handle_typed_frame};
use fandhe_container_plugin::{
    Frame, PluginError, PluginErrorCode, RuntimeRequest, RuntimeResponse, RuntimeState, StatusBody,
};

/// plugin 役。受けた要求を `log` へ積む。
struct TypedPlugin {
    log: Arc<Mutex<Vec<RuntimeRequest>>>,
}

impl TypedRequestHandler for TypedPlugin {
    type Request = RuntimeRequest;
    type Response = RuntimeResponse;

    fn handle(&mut self, request: RuntimeRequest) -> Result<RuntimeResponse, PluginError> {
        self.log.lock().unwrap().push(request.clone());
        match request {
            RuntimeRequest::Create(body) => Ok(RuntimeResponse::Status(StatusBody {
                id: body.id,
                state: RuntimeState::Created,
                pid: None,
                exit_code: None,
                instance: Some(11),
            })),
            RuntimeRequest::Ping => Ok(RuntimeResponse::Pong),
            _ => Err(PluginError::new(
                PluginErrorCode::Unimplemented,
                "operation is not implemented",
            )),
        }
    }
}

/// 要求フレームを plugin 側の型つきの処理へ直接渡す下位の経路。
struct Loopback(TypedPlugin);

impl FrameExchange for Loopback {
    fn exchange(&mut self, request: &Frame) -> Result<Frame, PluginError> {
        handle_typed_frame(request, &mut self.0)
    }
}

fn cid(s: &str) -> ContainerId {
    ContainerId::new(s).unwrap()
}

/// PLUG-1・PLUG-2: create の annotations が plugin 側の型つきの本体まで届き、状態の応答のインスタンス識別子が
/// 戻る。ping が往復する。REPAIR-3: kill・delete・state は plugin の `UNIMPLEMENTED` が `Unimplemented` で返る。
#[test]
fn plug1_plug2_4691_proxy_round_trips_with_typed_plugin_loop() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let plugin = TypedPlugin {
        log: Arc::clone(&log),
    };
    let session = RuntimeRpcSession::new(Loopback(plugin), Arc::new(OpRecorder::new()));
    let runtime = PluginContainerRuntime::new(session);
    let rt: &dyn ContainerRuntime = &runtime;

    let annotations = Annotations::new([("io.example.role".to_owned(), "web".to_owned())]).unwrap();
    let create = CreateRequest::new(cid("web"), "/var/lib/b/web".into())
        .unwrap()
        .with_annotations(annotations);
    assert_eq!(
        rt.create(&create).unwrap(),
        ContainerStatus::created(cid("web"), None).with_instance(ContainerInstance::from_raw(11))
    );
    runtime.ping().unwrap();

    let kill = KillRequest::new(cid("web"), Signal::new(15).unwrap());
    let errors = [
        rt.kill(&kill).unwrap_err(),
        rt.delete(&DeleteRequest::new(cid("web"))).unwrap_err(),
        rt.state(&StateRequest::new(cid("web"))).unwrap_err(),
    ];
    for err in &errors {
        assert_eq!(err.code(), ErrorCode::Unimplemented);
        assert_eq!(
            err.message(),
            "plugin backend call failed with UNIMPLEMENTED"
        );
    }
    // Unimplemented の後もセッションは閉じない。
    runtime.ping().unwrap();

    let log = log.lock().unwrap();
    let names: Vec<&str> = log
        .iter()
        .map(|r| match r {
            RuntimeRequest::Create(_) => "create",
            RuntimeRequest::Ping => "ping",
            RuntimeRequest::Kill(_) => "kill",
            RuntimeRequest::Delete(_) => "delete",
            RuntimeRequest::State(_) => "state",
            _ => "other",
        })
        .collect();
    assert_eq!(names, ["create", "ping", "kill", "delete", "state", "ping"]);
    let Some(RuntimeRequest::Create(body)) = log.first() else {
        panic!("first request must be create");
    };
    assert_eq!(body.bundle.as_str(), "/var/lib/b/web");
    assert_eq!(
        body.annotations.iter().collect::<Vec<_>>(),
        [("io.example.role", "web")]
    );
    assert_eq!(body.instance, None);
}

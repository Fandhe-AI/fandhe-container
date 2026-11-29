//! `PluginContainerRuntime`（`ContainerRuntime` の proxy）の結合試験（PLUG-1・PLUG-4・CORE-1・ERR-1・
//! SEC-1・REPAIR-4・#4664）。
//!
//! 偽の plugin（[`FrameExchange`] を実装し、受けた要求の id で応答を組む）で、各操作の要求の DTO と
//! 返る core の型を具体値で照合する。plugin の message が呼び出し側へ出ないこと、応答の種別・組の違反で
//! セッションが閉じること、複数スレッドからの呼び出しがデッドロックせず全往復が届くことも見る。
//! stop と wait_exit は往復せず `Unimplemented` を返し、その後もセッションが使えることも見る（REPAIR-3・W9）。
#![cfg(feature = "plugin")]

use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::plugin_backend::{
    FrameExchange, PluginContainerRuntime, RuntimeRpcSession,
};
use fandhe_container_core::traits::{
    Annotations, ContainerId, ContainerInstance, ContainerRuntime, ContainerStatus, CreateRequest,
    DeleteRequest, DeleteResponse, ErrorCode, KillRequest, Signal, StartRequest, StateRequest,
    StopRequest, WaitExitRequest,
};
use fandhe_container_plugin::{
    ControlMessage, CreateBody, DeleteBody, Frame, IdBody, KillBody, PluginError, PluginErrorCode,
    RuntimeAnnotations, RuntimeBundle, RuntimeId, RuntimeKillTarget, RuntimeRequest,
    RuntimeResponse, RuntimeSignal, RuntimeState, StatusBody, decode_message, encode_message,
};

type Reply = Result<RuntimeResponse, PluginError>;

/// 偽の plugin。受けた要求を `log` へ積み、`respond` の結果を要求と同じ id で返す。
struct FakePlugin<F> {
    respond: F,
    log: Arc<Mutex<Vec<RuntimeRequest>>>,
}

impl<F: FnMut(&RuntimeRequest) -> Reply> FrameExchange for FakePlugin<F> {
    fn exchange(&mut self, request: &Frame) -> Result<Frame, PluginError> {
        let Ok(ControlMessage::Request { id, body }) = decode_message::<RuntimeRequest>(request)
        else {
            panic!("proxy sent a non-request envelope");
        };
        let reply = (self.respond)(&body);
        self.log.lock().unwrap().push(body);
        let message = match reply {
            Ok(body) => ControlMessage::Response { id, body },
            Err(error) => ControlMessage::Error { id, error },
        };
        Ok(encode_message(&message).unwrap())
    }
}

struct Harness<F> {
    runtime: PluginContainerRuntime<FakePlugin<F>>,
    log: Arc<Mutex<Vec<RuntimeRequest>>>,
    recorder: Arc<OpRecorder>,
}

fn harness<F: FnMut(&RuntimeRequest) -> Reply>(respond: F) -> Harness<F> {
    let log = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::new(OpRecorder::new());
    let fake = FakePlugin {
        respond,
        log: Arc::clone(&log),
    };
    Harness {
        runtime: PluginContainerRuntime::new(RuntimeRpcSession::new(fake, Arc::clone(&recorder))),
        log,
        recorder,
    }
}

impl<F> Harness<F> {
    fn sent(&self) -> Vec<RuntimeRequest> {
        self.log.lock().unwrap().clone()
    }
    fn failures(&self, name: &str) -> u64 {
        self.recorder
            .snapshot()
            .iter()
            .find(|s| s.name().as_str() == name)
            .map_or(0, |s| s.failure())
    }
}

fn cid(s: &str) -> ContainerId {
    ContainerId::new(s).unwrap()
}

fn rid(s: &str) -> RuntimeId {
    RuntimeId::new(s).unwrap()
}

/// 試験の bundle に渡すホストの絶対パス。`CreateRequest::new` はホストの OS で絶対パスかを判定するため、
/// Windows ではドライブ文字つきの形にする（`container_runtime.rs` の `sample_bundle()` と同じ扱い。#4984）。
fn host_bundle(unix_path: &str) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(format!("C:{}", unix_path.replace('/', "\\")))
    } else {
        PathBuf::from(unix_path)
    }
}

/// Windows のホストの絶対パスは `/` で始まらず [`RuntimeBundle`]（ゲスト側の位置を文字列で運ぶ）にできないため、
/// proxy の create は往復せず固定文言の `InvalidArgument` を返す（PLUG-1・SEC-1・#4984）。その値を照合する。
fn assert_create_unencodable(err: &fandhe_container_core::traits::TraitError) {
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert_eq!(
        err.message(),
        "request cannot be encoded for the plugin backend"
    );
}

fn status(
    id: &str,
    state: RuntimeState,
    pid: Option<u32>,
    exit_code: Option<i32>,
    instance: Option<u64>,
) -> RuntimeResponse {
    RuntimeResponse::Status(StatusBody {
        id: rid(id),
        state,
        pid: pid.and_then(NonZeroU32::new),
        exit_code,
        instance,
    })
}

/// PLUG-1・CORE-1: create・kill・state・delete・ping が往復し、start は往復せず FailedPrecondition。
/// create の annotations と、状態の応答のインスタンス識別子が往復して一致する。
/// Windows のホストでは create は往復せず `InvalidArgument` になり（[`assert_create_unencodable`]）、残りの操作は同じ値で往復する。
#[test]
fn plug1_4664_operations_round_trip_with_concrete_values() {
    let h = harness(|req| {
        Ok(match req {
            RuntimeRequest::Create(_) => {
                status("web", RuntimeState::Created, Some(42), None, Some(7))
            }
            RuntimeRequest::Kill(_) => {
                status("web", RuntimeState::Running, Some(42), None, Some(7))
            }
            RuntimeRequest::State(_) => {
                status("web", RuntimeState::Stopped, None, Some(143), Some(7))
            }
            RuntimeRequest::Delete(_) => RuntimeResponse::Deleted(IdBody { id: rid("web") }),
            RuntimeRequest::Ping => RuntimeResponse::Pong,
            RuntimeRequest::Start(_) | RuntimeRequest::Stop(_) => {
                panic!("start and stop must not reach the plugin")
            }
        })
    });
    let rt: &dyn ContainerRuntime = &h.runtime;
    let pid = NonZeroU32::new(42);
    let instance = ContainerInstance::from_raw(7);
    let annotations = Annotations::new([("io.example.role".to_owned(), "web".to_owned())]).unwrap();
    let create = CreateRequest::new(cid("web"), host_bundle("/var/lib/b/web"))
        .unwrap()
        .with_annotations(annotations);

    let mut expected = Vec::new();
    if cfg!(windows) {
        // bundle が `/` で始まらないこと（拒否の原因）を具体値で固定する。
        assert_eq!(create.bundle(), PathBuf::from(r"C:\var\lib\b\web"));
        assert_create_unencodable(&rt.create(&create).unwrap_err());
        assert_eq!(h.sent(), Vec::<RuntimeRequest>::new());
    } else {
        let created = rt.create(&create).unwrap();
        assert_eq!(
            created,
            ContainerStatus::created(cid("web"), pid).with_instance(instance)
        );
        assert_eq!(created.instance(), Some(instance));
        expected.push(RuntimeRequest::Create(CreateBody {
            id: rid("web"),
            bundle: RuntimeBundle::new("/var/lib/b/web").unwrap(),
            annotations: RuntimeAnnotations::new([(
                "io.example.role".to_owned(),
                "web".to_owned(),
            )])
            .unwrap(),
            instance: None,
        }));
    }

    let start = rt.start(&StartRequest::new(cid("web"))).unwrap_err();
    assert_eq!(start.code(), ErrorCode::FailedPrecondition);
    assert_eq!(
        start.message(),
        "start through the plugin backend is not supported yet"
    );

    let kill = KillRequest::all_processes(cid("web"), Signal::new(9).unwrap()).unwrap();
    assert_eq!(
        rt.kill(&kill).unwrap(),
        ContainerStatus::running(cid("web"), pid).with_instance(instance)
    );
    let stopped = ContainerStatus::stopped(cid("web"), Some(143)).with_instance(instance);
    assert_eq!(rt.state(&StateRequest::new(cid("web"))).unwrap(), stopped);
    let delete = DeleteRequest::new(cid("web")).with_force(true);
    assert_eq!(rt.delete(&delete).unwrap(), DeleteResponse::new());
    h.runtime.ping().unwrap();

    expected.extend([
        RuntimeRequest::Kill(KillBody {
            id: rid("web"),
            signal: RuntimeSignal::new(9).unwrap(),
            target: RuntimeKillTarget::AllProcesses,
        }),
        RuntimeRequest::State(IdBody { id: rid("web") }),
        RuntimeRequest::Delete(DeleteBody {
            id: rid("web"),
            force: true,
        }),
        RuntimeRequest::Ping,
    ]);
    assert_eq!(h.sent(), expected);
}

/// ERR-1・SEC-1: plugin の Error の応答は code だけが写り、message は固定文言。セッションは閉じない。
/// kill・delete・state の UNIMPLEMENTED は Unimplemented のまま返る。
#[test]
fn err1_4664_plugin_error_message_is_not_reflected() {
    let h = harness(|req| match req {
        RuntimeRequest::State(body) if body.id == rid("db") => {
            Err(PluginError::new(PluginErrorCode::Unimplemented, "not here"))
        }
        RuntimeRequest::State(_) => Err(PluginError::new(
            PluginErrorCode::NotFound,
            "/etc/shadow: secret-token",
        )),
        RuntimeRequest::Ping => Ok(RuntimeResponse::Pong),
        _ => Err(PluginError::new(PluginErrorCode::Unimplemented, "not here")),
    });
    let err = h.runtime.state(&StateRequest::new(cid("web"))).unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotFound);
    assert_eq!(err.message(), "plugin backend call failed with NOT_FOUND");
    assert!(!format!("{err:?}").contains("secret-token"));

    let kill = KillRequest::new(cid("web"), Signal::new(15).unwrap());
    let codes = [
        h.runtime.kill(&kill).unwrap_err(),
        h.runtime
            .delete(&DeleteRequest::new(cid("web")))
            .unwrap_err(),
        h.runtime.state(&StateRequest::new(cid("db"))).unwrap_err(),
    ];
    for e in codes {
        assert_eq!(e.code(), ErrorCode::Unimplemented);
        assert_eq!(e.message(), "plugin backend call failed with UNIMPLEMENTED");
    }
    h.runtime.ping().unwrap();
    assert_eq!(h.failures("plugin_backend_call_plugin_error"), 4);
}

/// PLUG-1・SEC-1・REPAIR-4: 種別・id・状態の組・create の結果の状態・delete の種別と id が合わない応答は違反として
/// セッションを閉じ（Internal = DataLoss の写し）、次の呼び出しは往復せず Unavailable。
/// Windows のホストでは「create not created」の場面は create が往復しないため、往復 0 件の拒否を照合する。
#[test]
fn plug1_4664_mismatched_responses_close_the_session() {
    let cases: Vec<(&str, RuntimeResponse)> = vec![
        ("wrong kind", RuntimeResponse::Pong),
        (
            "other id",
            status("db", RuntimeState::Running, None, None, None),
        ),
        (
            "running with exit code",
            status("web", RuntimeState::Running, Some(1), Some(0), None),
        ),
        (
            "stopped with pid",
            status("web", RuntimeState::Stopped, Some(1), Some(0), None),
        ),
        (
            "create not created",
            status("web", RuntimeState::Running, Some(1), None, None),
        ),
        (
            "delete other id",
            RuntimeResponse::Deleted(IdBody { id: rid("db") }),
        ),
        (
            "delete answered with status",
            status("web", RuntimeState::Stopped, None, Some(0), None),
        ),
    ];
    for (name, response) in cases {
        let mut response = Some(response);
        let h = harness(move |_| Ok(response.take().expect("only one round trip")));
        let err = if name == "create not created" {
            let req = CreateRequest::new(cid("web"), host_bundle("/b")).unwrap();
            let err = h.runtime.create(&req).unwrap_err();
            if cfg!(windows) {
                assert_eq!(req.bundle(), PathBuf::from(r"C:\b"), "{name}");
                // 往復しないので応答の違反に届かない。往復 0 件で拒否されることを照合する（#4984）。
                assert_create_unencodable(&err);
                assert_eq!(h.sent().len(), 0, "{name}");
                continue;
            }
            err
        } else if name.starts_with("delete") {
            h.runtime
                .delete(&DeleteRequest::new(cid("web")))
                .unwrap_err()
        } else {
            h.runtime.state(&StateRequest::new(cid("web"))).unwrap_err()
        };
        assert_eq!(err.code(), ErrorCode::Internal, "{name}");
        assert_eq!(
            err.message(),
            "plugin backend call failed with DATA_LOSS",
            "{name}"
        );
        let again = h.runtime.ping().unwrap_err();
        assert_eq!(again.code(), ErrorCode::Unavailable, "{name}");
        assert_eq!(
            again.message(),
            "plugin backend call failed with UNAVAILABLE",
            "{name}"
        );
        assert_eq!(h.sent().len(), 1, "{name}");
        assert_eq!(
            h.failures("plugin_backend_call_protocol_violation"),
            1,
            "{name}"
        );
    }
}

/// CORE-1・PLUG-1: 複数スレッドから同時に呼んでもデッドロックせず完走し、全往復が届く（smoke）。
/// 重なりの排除そのものは型が担う（`&mut` の往復を `Mutex` 越しにしか呼べない）ため、この試験は
/// 直列化の欠落を検出する主張ではない。
#[test]
fn core1_4664_concurrent_calls_are_serialized() {
    const THREADS: usize = 8;
    const CALLS: usize = 50;
    let events = Arc::new(Mutex::new(Vec::new()));
    let active = Arc::new(Mutex::new(0usize));
    let (ev, act) = (Arc::clone(&events), Arc::clone(&active));
    let h = harness(move |_| {
        {
            let mut a = act.lock().unwrap();
            *a += 1;
            ev.lock().unwrap().push(*a);
        }
        // 往復の途中で他のスレッドへ譲り、直列化が無ければ重なる窓を作る。
        for _ in 0..10 {
            std::thread::yield_now();
        }
        *act.lock().unwrap() -= 1;
        Ok(RuntimeResponse::Pong)
    });
    std::thread::scope(|s| {
        for _ in 0..THREADS {
            s.spawn(|| {
                for _ in 0..CALLS {
                    h.runtime.ping().unwrap();
                }
            });
        }
    });
    let events = events.lock().unwrap();
    assert_eq!(events.len(), THREADS * CALLS);
    assert!(events.iter().all(|&n| n == 1), "overlapping round trips");
    assert_eq!(h.sent().len(), THREADS * CALLS);
}

/// REPAIR-3・REPAIR-5・PLUG-1: stop と wait_exit は往復 0 件で固定文言の Unimplemented を返し、
/// セッションは閉じない（その後の state は往復して返る）。往復は始めたら止められず、猶予・期限・取り消しの
/// 刻みを守れないため（W9・#4692）。
#[test]
fn repair3_4664_stop_and_wait_exit_are_unimplemented_without_round_trip() {
    let h = harness(|_| Ok(status("web", RuntimeState::Stopped, None, Some(0), None)));
    let rt: &dyn ContainerRuntime = &h.runtime;
    let stop = StopRequest::new(cid("web"), Duration::from_secs(10)).unwrap();
    let err = rt.stop(&stop).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unimplemented);
    assert_eq!(
        err.message(),
        "stop through the plugin backend is not supported yet"
    );
    let wait = WaitExitRequest::new(cid("web"), Duration::from_secs(30)).unwrap();
    let err = rt.wait_exit(&wait).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unimplemented);
    assert_eq!(
        err.message(),
        "wait through the plugin backend is not supported yet"
    );
    assert_eq!(h.sent(), Vec::<RuntimeRequest>::new());

    assert_eq!(
        rt.state(&StateRequest::new(cid("web"))).unwrap(),
        ContainerStatus::stopped(cid("web"), Some(0))
    );
    assert_eq!(
        h.sent(),
        vec![RuntimeRequest::State(IdBody { id: rid("web") })]
    );
}

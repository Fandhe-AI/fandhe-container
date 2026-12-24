//! `PluginContainerRuntime`（`ContainerRuntime` の proxy）の結合試験（PLUG-1・PLUG-4・CORE-1・ERR-1・
//! SEC-1・REPAIR-4・#4664）。
//!
//! 偽の plugin（[`FrameExchange`] を実装し、受けた要求の id で応答を組む）で、各操作の要求の DTO と
//! 返る core の型を具体値で照合する。plugin の message が呼び出し側へ出ないこと、応答の種別・組の違反で
//! セッションが閉じること、複数スレッドからの呼び出しがデッドロックせず全往復が届くことも見る。
//! stop が kill・state の往復に分かれる順序と、wait_exit が state の往復だけで終了を待ち、期限・取り消しを往復の
//! 合間と、他スレッドが握るセッションのロックの取得待ちの間に確かめること（PLUG-1・REPAIR-5・#4692）も見る。
//! 受け側の kill の DTO → core の要求の変換が、停止の意図と `all_processes` の組をシグナルの送信より前に
//! 断ること（PLUG-1・SUP-9・#5010）も見る。
#![cfg(feature = "plugin")]

use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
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
    ControlMessage, CreateBody, DeleteBody, Frame, IdBody, KillBody, MessageId, PluginError,
    PluginErrorCode, RuntimeAnnotations, RuntimeBundle, RuntimeId, RuntimeKillTarget,
    RuntimeRequest, RuntimeResponse, RuntimeSignal, RuntimeState, StatusBody, decode_message,
    encode_message,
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
/// proxy の create は往復せず固定文言の `InvalidArgument` を返す（PLUG-1・SEC-1。plugin-backend-wiring.md 4.9）。
fn assert_create_rejects_host_path(err: &fandhe_container_core::traits::TraitError) {
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert_eq!(
        err.message(),
        "bundle must be a guest absolute path; host paths are not mapped by the plugin backend"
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
/// Windows のホストでは create は往復せず `InvalidArgument` になり（[`assert_create_rejects_host_path`]）、残りの操作は同じ値で往復する。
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
        assert_create_rejects_host_path(&rt.create(&create).unwrap_err());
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
    let intent = KillRequest::new(cid("web"), Signal::SIGTERM)
        .with_stop_intent()
        .unwrap();
    assert_eq!(
        rt.kill(&intent).unwrap(),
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
            stop_intent: false,
        }),
        RuntimeRequest::Kill(KillBody {
            id: rid("web"),
            signal: RuntimeSignal::new(15).unwrap(),
            target: RuntimeKillTarget::Init,
            stop_intent: true,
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
                assert_create_rejects_host_path(&err);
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

/// stop が送る kill（停止の意図つき。SUP-9・#4692）。
fn kill_body(id: &str, signal: u8) -> RuntimeRequest {
    RuntimeRequest::Kill(KillBody {
        id: rid(id),
        signal: RuntimeSignal::new(signal).unwrap(),
        target: RuntimeKillTarget::Init,
        stop_intent: true,
    })
}

fn state_body(id: &str) -> RuntimeRequest {
    RuntimeRequest::State(IdBody { id: rid(id) })
}

/// PLUG-1・REPAIR-5: stop は SIGTERM の kill → state の照会 → stopped で返る。猶予が 24 時間でも plugin の
/// stop RPC（猶予を 1 往復に載せる）は送らず、どの往復も kill か state（#4692）。
#[test]
fn repair5_4692_stop_polls_state_until_stopped_within_grace() {
    let mut states = 0;
    let h = harness(move |req| match req {
        RuntimeRequest::Kill(_) => Ok(status("web", RuntimeState::Running, Some(42), None, None)),
        RuntimeRequest::State(_) => {
            states += 1;
            Ok(if states < 2 {
                status("web", RuntimeState::Running, Some(42), None, None)
            } else {
                status("web", RuntimeState::Stopped, None, Some(143), None)
            })
        }
        other => panic!("unexpected request: {other:?}"),
    });
    let rt: &dyn ContainerRuntime = &h.runtime;
    let stop = StopRequest::new(cid("web"), Duration::from_secs(24 * 60 * 60)).unwrap();
    assert_eq!(
        rt.stop(&stop).unwrap(),
        ContainerStatus::stopped(cid("web"), Some(143))
    );
    assert_eq!(
        h.sent(),
        vec![kill_body("web", 15), state_body("web"), state_body("web")]
    );
}

/// REPAIR-5・PLUG-1: 猶予の間に stopped にならなければ、照会の後に SIGKILL の kill を 1 回送り、その応答を返す
/// （SIGKILL の後の終了は待たない。#4692）。
#[test]
fn repair5_4692_stop_sends_sigkill_after_grace() {
    let h = harness(|req| match req {
        RuntimeRequest::Kill(_) | RuntimeRequest::State(_) => {
            Ok(status("web", RuntimeState::Running, Some(42), None, None))
        }
        other => panic!("unexpected request: {other:?}"),
    });
    let rt: &dyn ContainerRuntime = &h.runtime;
    let stop = StopRequest::new(cid("web"), Duration::from_millis(50)).unwrap();
    assert_eq!(
        rt.stop(&stop).unwrap(),
        ContainerStatus::running(cid("web"), NonZeroU32::new(42))
    );
    let sent = h.sent();
    assert!(sent.len() >= 3, "kill, state..., kill: {sent:?}");
    assert_eq!(sent.first(), Some(&kill_body("web", 15)));
    assert_eq!(sent.last(), Some(&kill_body("web", 9)));
    assert!(
        sent[1..sent.len() - 1]
            .iter()
            .all(|r| *r == state_body("web"))
    );
}

/// REPAIR-5・CRI-2: 猶予 0 は照会せず、指定のシグナル → SIGKILL の 2 往復。最初の kill が stopped なら 1 往復で返る。
#[test]
fn repair5_4692_stop_zero_grace_uses_requested_signal_then_sigkill() {
    let h = harness(|req| match req {
        RuntimeRequest::Kill(body) if body.signal == RuntimeSignal::new(9).unwrap() => {
            Ok(status("web", RuntimeState::Stopped, None, Some(137), None))
        }
        RuntimeRequest::Kill(_) => Ok(status("web", RuntimeState::Running, Some(42), None, None)),
        other => panic!("unexpected request: {other:?}"),
    });
    let rt: &dyn ContainerRuntime = &h.runtime;
    let stop = StopRequest::new(cid("web"), Duration::ZERO)
        .unwrap()
        .with_signal(Signal::new(2).unwrap());
    assert_eq!(
        rt.stop(&stop).unwrap(),
        ContainerStatus::stopped(cid("web"), Some(137))
    );
    assert_eq!(h.sent(), vec![kill_body("web", 2), kill_body("web", 9)]);

    let h = harness(|_| Ok(status("web", RuntimeState::Stopped, None, Some(0), None)));
    let stop = StopRequest::new(cid("web"), Duration::from_secs(10)).unwrap();
    assert_eq!(
        h.runtime.stop(&stop).unwrap(),
        ContainerStatus::stopped(cid("web"), Some(0))
    );
    assert_eq!(h.sent(), vec![kill_body("web", 15)]);
}

/// CRI-2・REPAIR-5: SIGKILL の kill が FailedPrecondition（直前に終わった等）なら state を 1 回読み直し、stopped なら
/// それを返す。stopped でなければ kill のエラーを返す（#4692）。
#[test]
fn cri2_4692_stop_rereads_state_after_failed_precondition() {
    for (final_state, expected) in [
        (
            status("web", RuntimeState::Stopped, None, Some(137), None),
            Ok(ContainerStatus::stopped(cid("web"), Some(137))),
        ),
        (
            status("web", RuntimeState::Running, Some(42), None, None),
            Err(ErrorCode::FailedPrecondition),
        ),
    ] {
        let h = harness(move |req| match req {
            RuntimeRequest::Kill(body) if body.signal == RuntimeSignal::new(9).unwrap() => Err(
                PluginError::new(PluginErrorCode::FailedPrecondition, "gone"),
            ),
            RuntimeRequest::Kill(_) => {
                Ok(status("web", RuntimeState::Running, Some(42), None, None))
            }
            RuntimeRequest::State(_) => Ok(final_state.clone()),
            other => panic!("unexpected request: {other:?}"),
        });
        let stop = StopRequest::new(cid("web"), Duration::ZERO).unwrap();
        let got = h.runtime.stop(&stop).map_err(|e| e.code());
        assert_eq!(got, expected);
        assert_eq!(
            h.sent(),
            vec![kill_body("web", 15), kill_body("web", 9), state_body("web")]
        );
    }
}

/// CRI-2・REPAIR-5: 最初の kill が FailedPrecondition（送る直前に終わった等）で state が stopped なら、照会も
/// SIGKILL も送らずそれを返す（#4692）。
#[test]
fn cri2_4692_stop_first_kill_failed_precondition_observes_exit() {
    let h = harness(|req| match req {
        RuntimeRequest::Kill(_) => Err(PluginError::new(
            PluginErrorCode::FailedPrecondition,
            "gone",
        )),
        RuntimeRequest::State(_) => Ok(status("web", RuntimeState::Stopped, None, Some(0), None)),
        other => panic!("unexpected request: {other:?}"),
    });
    let stop = StopRequest::new(cid("web"), Duration::from_secs(10)).unwrap();
    assert_eq!(
        h.runtime.stop(&stop).unwrap(),
        ContainerStatus::stopped(cid("web"), Some(0))
    );
    assert_eq!(h.sent(), vec![kill_body("web", 15), state_body("web")]);
}

/// REPAIR-5・PLUG-1: 猶予の内に state が Timeout を返したら猶予切れとみなさず、SIGKILL を送らずそのエラーを返す
/// （plugin の応答は untrusted。#4692）。
#[test]
fn repair5_4692_stop_does_not_sigkill_on_state_timeout_within_grace() {
    let h = harness(|req| match req {
        RuntimeRequest::Kill(_) => Ok(status("web", RuntimeState::Running, Some(42), None, None)),
        RuntimeRequest::State(_) => Err(PluginError::new(PluginErrorCode::Timeout, "slow")),
        other => panic!("unexpected request: {other:?}"),
    });
    let stop = StopRequest::new(cid("web"), Duration::from_secs(24 * 60 * 60)).unwrap();
    assert_eq!(
        h.runtime.stop(&stop).unwrap_err().code(),
        ErrorCode::Timeout
    );
    assert_eq!(h.sent(), vec![kill_body("web", 15), state_body("web")]);
}

/// REPAIR-5・PLUG-1: 猶予（50 ミリ秒）を過ぎてから state が Timeout を返しても、照会の期限切れと取り違えず
/// SIGKILL を送らずそのエラーを返す（#4692。応答の遅れは偽の plugin が 100 ミリ秒止まって作る）。
#[test]
fn repair5_4692_stop_returns_state_timeout_arriving_after_grace() {
    let h = harness(|req| match req {
        RuntimeRequest::Kill(_) => Ok(status("web", RuntimeState::Running, Some(42), None, None)),
        RuntimeRequest::State(_) => {
            std::thread::sleep(Duration::from_millis(100));
            Err(PluginError::new(PluginErrorCode::Timeout, "slow"))
        }
        other => panic!("unexpected request: {other:?}"),
    });
    let stop = StopRequest::new(cid("web"), Duration::from_millis(50)).unwrap();
    assert_eq!(
        h.runtime.stop(&stop).unwrap_err().code(),
        ErrorCode::Timeout
    );
    assert_eq!(h.sent(), vec![kill_body("web", 15), state_body("web")]);
}

/// PLUG-1・REPAIR-3: kill・state が UNIMPLEMENTED の plugin（plugin-macos。W7）では、stop は kill の 1 往復で、
/// wait_exit は state の 1 往復で Unimplemented を返し、照会も SIGKILL も重ねない（#4692）。セッションは閉じない。
#[test]
fn plug1_4692_stop_and_wait_exit_pass_through_unimplemented() {
    let h = harness(|req| match req {
        RuntimeRequest::Kill(_) | RuntimeRequest::State(_) => {
            Err(PluginError::new(PluginErrorCode::Unimplemented, "no"))
        }
        RuntimeRequest::Ping => Ok(RuntimeResponse::Pong),
        other => panic!("unexpected request: {other:?}"),
    });
    let rt: &dyn ContainerRuntime = &h.runtime;
    let stop = StopRequest::new(cid("web"), Duration::from_secs(10)).unwrap();
    assert_eq!(rt.stop(&stop).unwrap_err().code(), ErrorCode::Unimplemented);
    assert_eq!(h.sent(), vec![kill_body("web", 15)]);

    let wait = WaitExitRequest::new(cid("web"), Duration::from_secs(30)).unwrap();
    let err = rt.wait_exit(&wait).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unimplemented);
    assert_eq!(
        err.message(),
        "plugin backend call failed with UNIMPLEMENTED"
    );
    assert_eq!(h.sent(), vec![kill_body("web", 15), state_body("web")]);

    h.runtime.ping().unwrap();
}

/// PLUG-1・REPAIR-5: wait_exit は期限（24 時間）を 1 往復に載せず、state の照会を繰り返して stopped で返る。
/// 送るのは state だけで、kill・stop は送らない（#4692）。
#[test]
fn repair5_4692_wait_exit_polls_state_until_stopped() {
    let mut states = 0;
    let h = harness(move |req| match req {
        RuntimeRequest::State(_) => {
            states += 1;
            Ok(if states < 3 {
                status("web", RuntimeState::Running, Some(42), None, Some(7))
            } else {
                status("web", RuntimeState::Stopped, None, Some(143), Some(7))
            })
        }
        other => panic!("unexpected request: {other:?}"),
    });
    let rt: &dyn ContainerRuntime = &h.runtime;
    let wait = WaitExitRequest::new(cid("web"), Duration::from_secs(24 * 60 * 60))
        .unwrap()
        .with_poll_interval(Duration::from_millis(1))
        .unwrap();
    assert_eq!(
        rt.wait_exit(&wait).unwrap(),
        ContainerStatus::stopped(cid("web"), Some(143))
            .with_instance(ContainerInstance::from_raw(7))
    );
    assert_eq!(h.sent(), vec![state_body("web"); 3]);
}

/// REPAIR-5・PLUG-1: 照会の途中で state が TIMEOUT を返したら、再試行せずそのまま返す（期限切れの
/// message とは別。#4692）。
#[test]
fn repair5_4692_wait_exit_returns_state_timeout_without_retry() {
    let mut states = 0;
    let h = harness(move |req| match req {
        RuntimeRequest::State(_) => {
            states += 1;
            if states < 2 {
                Ok(status("web", RuntimeState::Running, Some(42), None, None))
            } else {
                Err(PluginError::new(PluginErrorCode::Timeout, "slow"))
            }
        }
        other => panic!("unexpected request: {other:?}"),
    });
    let wait = WaitExitRequest::new(cid("web"), Duration::from_secs(24 * 60 * 60))
        .unwrap()
        .with_poll_interval(Duration::from_millis(1))
        .unwrap();
    let err = h.runtime.wait_exit(&wait).unwrap_err();
    assert_eq!(
        (err.code(), err.message()),
        (
            ErrorCode::Timeout,
            "plugin backend call failed with TIMEOUT"
        )
    );
    assert_eq!(h.sent(), vec![state_body("web"); 2]);
}

/// REPAIR-5・PLUG-1: 取り消しは往復の合間に確かめる。照会の前に取り消されていれば往復 0 件、2 回目の応答の後に
/// 取り消されれば state 2 往復で Unavailable を返す（#4692）。
#[test]
fn repair5_4692_wait_exit_checks_cancel_between_round_trips() {
    let states = Arc::new(Mutex::new(0usize));
    let counted = Arc::clone(&states);
    let h = harness(move |req| match req {
        RuntimeRequest::State(_) => {
            *counted.lock().unwrap() += 1;
            Ok(status("web", RuntimeState::Running, Some(42), None, None))
        }
        other => panic!("unexpected request: {other:?}"),
    });
    let rt: &dyn ContainerRuntime = &h.runtime;
    let always = || true;
    let wait = WaitExitRequest::new(cid("web"), Duration::from_secs(60))
        .unwrap()
        .with_cancel(&always);
    let err = rt.wait_exit(&wait).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unavailable);
    assert_eq!(err.message(), "wait cancelled");
    assert_eq!(h.sent(), Vec::<RuntimeRequest>::new());

    let after_two = || *states.lock().unwrap() >= 2;
    let wait = WaitExitRequest::new(cid("web"), Duration::from_secs(60))
        .unwrap()
        .with_poll_interval(Duration::from_millis(1))
        .unwrap()
        .with_cancel(&after_two);
    let err = rt.wait_exit(&wait).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unavailable);
    assert_eq!(err.message(), "wait cancelled");
    assert_eq!(h.sent(), vec![state_body("web"); 2]);
}

/// REPAIR-5・PLUG-1: 往復が期限（10 ミリ秒）より長くかかっても最初の 1 回は照会し、期限を過ぎて届いた stopped は
/// そのまま返す。running なら次の往復を始めず Timeout を返す（#4692。応答の遅れは偽の plugin が 50 ミリ秒止まって作る）。
#[test]
fn repair5_4692_wait_exit_checks_deadline_after_each_round_trip() {
    for (reply, expected) in [
        (
            status("web", RuntimeState::Stopped, None, Some(0), None),
            Ok(ContainerStatus::stopped(cid("web"), Some(0))),
        ),
        (
            status("web", RuntimeState::Running, Some(42), None, None),
            Err((ErrorCode::Timeout, "wait exceeded its deadline")),
        ),
    ] {
        let h = harness(move |req| match req {
            RuntimeRequest::State(_) => {
                std::thread::sleep(Duration::from_millis(50));
                Ok(reply.clone())
            }
            other => panic!("unexpected request: {other:?}"),
        });
        let wait = WaitExitRequest::new(cid("web"), Duration::from_millis(10)).unwrap();
        let got = h
            .runtime
            .wait_exit(&wait)
            .map_err(|e| (e.code(), e.message().to_owned()));
        assert_eq!(
            got,
            expected.map_err(|(code, message)| (code, message.to_owned()))
        );
        assert_eq!(h.sent(), vec![state_body("web")]);
    }
}

/// REPAIR-5・PLUG-1: 他スレッドが往復の途中でセッションのロックを握ったままでも、wait_exit は往復を始めず、
/// 期限（50 ミリ秒）なら Timeout、ロックの取得待ちの間に取り消されたら Unavailable で戻る（#4692）。
/// 握る側は ping の往復の中で、試験本体が放すまで留まる。戻らなければ（ロックを待ち続けていれば）上限 10 秒で
/// 放してから失敗にする。
#[test]
fn repair5_4692_wait_exit_honors_deadline_and_cancel_while_session_is_locked() {
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let h = harness(move |req| match req {
        RuntimeRequest::Ping => {
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            Ok(RuntimeResponse::Pong)
        }
        other => panic!("unexpected request: {other:?}"),
    });
    let rt = &h.runtime;
    std::thread::scope(|s| {
        let holder = s.spawn(|| rt.ping());
        entered_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("holder must enter the round trip");
        let (done_tx, done_rx) = mpsc::channel();
        s.spawn(move || {
            let as_pair =
                |e: fandhe_container_core::traits::TraitError| (e.code(), e.message().to_owned());
            let wait = WaitExitRequest::new(cid("web"), Duration::from_millis(50)).unwrap();
            let by_deadline = rt.wait_exit(&wait).map_err(as_pair);
            // 1 回目（照会のループの先頭）は偽、2 回目（ロックの取得待ちの中）から真。
            let calls = AtomicUsize::new(0);
            let cancel = || calls.fetch_add(1, Ordering::SeqCst) >= 1;
            let wait = WaitExitRequest::new(cid("web"), Duration::from_secs(60))
                .unwrap()
                .with_cancel(&cancel);
            let by_cancel = rt.wait_exit(&wait).map_err(as_pair);
            done_tx.send((by_deadline, by_cancel)).unwrap();
        });
        let got = done_rx.recv_timeout(Duration::from_secs(10));
        release_tx.send(()).unwrap();
        holder.join().unwrap().unwrap();
        let (by_deadline, by_cancel) =
            got.expect("wait_exit must return while another thread holds the session");
        assert_eq!(
            by_deadline,
            Err((ErrorCode::Timeout, "wait exceeded its deadline".to_owned()))
        );
        assert_eq!(
            by_cancel,
            Err((ErrorCode::Unavailable, "wait cancelled".to_owned()))
        );
    });
    assert_eq!(h.sent(), vec![RuntimeRequest::Ping]);
}

/// PLUG-1・SUP-9・#5010: ワイヤーで復号できた `all_processes` と `stop_intent: true` の組を、受け側は
/// kill の DTO → core の要求の変換で断り、シグナルを送らない。意図つきの init の kill は意図を保って届く。
#[test]
fn sup9_5010_receiver_rejects_stop_intent_with_all_processes_before_signal() {
    let sent: Mutex<Vec<KillRequest>> = Mutex::new(Vec::new());
    // 受け手: フレームを復号し、変換を通ったものだけを「送る」（副作用の記録）。
    let receive = |frame: &Frame| -> Result<(), ErrorCode> {
        let Ok(ControlMessage::Request {
            body: RuntimeRequest::Kill(body),
            ..
        }) = decode_message::<RuntimeRequest>(frame)
        else {
            panic!("not a kill request");
        };
        let req = KillRequest::try_from(&body).map_err(|e| e.code())?;
        sent.lock().unwrap().push(req);
        Ok(())
    };
    let wire = |target, signal: u8, stop_intent| {
        encode_message(&ControlMessage::Request {
            id: MessageId::new(1),
            body: RuntimeRequest::Kill(KillBody {
                id: rid("web-1"),
                signal: RuntimeSignal::new(signal).unwrap(),
                target,
                stop_intent,
            }),
        })
        .unwrap()
    };

    let bad = wire(RuntimeKillTarget::AllProcesses, 9, true);
    assert!(
        std::str::from_utf8(bad.payload())
            .unwrap()
            .contains(r#""target":"all_processes","stop_intent":true"#)
    );
    assert_eq!(receive(&bad), Err(ErrorCode::InvalidArgument));
    assert_eq!(sent.lock().unwrap().len(), 0);

    assert_eq!(receive(&wire(RuntimeKillTarget::Init, 15, true)), Ok(()));
    let id = ContainerId::new("web-1").unwrap();
    assert_eq!(
        *sent.lock().unwrap(),
        vec![
            KillRequest::new(id, Signal::SIGTERM)
                .with_stop_intent()
                .unwrap()
        ]
    );
}

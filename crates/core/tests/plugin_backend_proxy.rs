//! `PluginContainerRuntime`（`ContainerRuntime` の proxy）の結合試験（PLUG-1・PLUG-4・CORE-1・ERR-1・
//! SEC-1・REPAIR-4・#4664）。
//!
//! 偽の plugin（[`FrameExchange`] を実装し、受けた要求の id で応答を組む）で、各操作の要求の DTO と
//! 返る core の型を具体値で照合する。plugin の message が呼び出し側へ出ないこと、応答の種別・組の違反で
//! セッションが閉じること、複数スレッドからの呼び出しがデッドロックせず全往復が届くことも見る。
//! 1 往復の期限に収まらない stop の猶予・wait_exit の期限を往復の前に断ることと、wait_exit がロック待ちの
//! 間も期限・取り消しを守ることも見る（REPAIR-5）。
#![cfg(feature = "plugin")]

use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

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
    RuntimeResponse, RuntimeSignal, RuntimeState, StatusBody, StopBody, StopGraceMillis,
    decode_message, encode_message,
};

type Reply = Result<RuntimeResponse, PluginError>;

/// 偽の plugin。受けた要求を `log` へ積み、`respond` の結果を要求と同じ id で返す。
struct FakePlugin<F> {
    respond: F,
    log: Arc<Mutex<Vec<RuntimeRequest>>>,
    limit: Duration,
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

    fn round_trip_limit(&self) -> Duration {
        self.limit
    }
}

struct Harness<F> {
    runtime: PluginContainerRuntime<FakePlugin<F>>,
    log: Arc<Mutex<Vec<RuntimeRequest>>>,
    recorder: Arc<OpRecorder>,
}

fn harness<F: FnMut(&RuntimeRequest) -> Reply>(respond: F) -> Harness<F> {
    harness_with_limit(Duration::from_secs(10), respond)
}

fn harness_with_limit<F: FnMut(&RuntimeRequest) -> Reply>(
    limit: Duration,
    respond: F,
) -> Harness<F> {
    let log = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::new(OpRecorder::new());
    let fake = FakePlugin {
        respond,
        log: Arc::clone(&log),
        limit,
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

/// PLUG-1・CORE-1: create・kill・stop・state・delete・ping が往復し、start は往復せず FailedPrecondition。
/// create の annotations と、状態の応答のインスタンス識別子が往復して一致する。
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
            RuntimeRequest::Stop(_) | RuntimeRequest::State(_) => {
                status("web", RuntimeState::Stopped, None, Some(143), Some(7))
            }
            RuntimeRequest::Delete(_) => RuntimeResponse::Deleted(IdBody { id: rid("web") }),
            RuntimeRequest::Ping => RuntimeResponse::Pong,
            RuntimeRequest::Start(_) => panic!("start must not reach the plugin"),
        })
    });
    let rt: &dyn ContainerRuntime = &h.runtime;
    let pid = NonZeroU32::new(42);
    let instance = ContainerInstance::from_raw(7);
    let annotations = Annotations::new([("io.example.role".to_owned(), "web".to_owned())]).unwrap();
    let create = CreateRequest::new(cid("web"), PathBuf::from("/var/lib/b/web"))
        .unwrap()
        .with_annotations(annotations);

    let created = rt.create(&create).unwrap();
    assert_eq!(
        created,
        ContainerStatus::created(cid("web"), pid).with_instance(instance)
    );
    assert_eq!(created.instance(), Some(instance));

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
    let stop = StopRequest::new(cid("web"), Duration::from_micros(1_500)).unwrap();
    assert_eq!(rt.stop(&stop).unwrap(), stopped);
    assert_eq!(rt.state(&StateRequest::new(cid("web"))).unwrap(), stopped);
    let delete = DeleteRequest::new(cid("web")).with_force(true);
    assert_eq!(rt.delete(&delete).unwrap(), DeleteResponse::new());
    h.runtime.ping().unwrap();

    let expected = vec![
        RuntimeRequest::Create(CreateBody {
            id: rid("web"),
            bundle: RuntimeBundle::new("/var/lib/b/web").unwrap(),
            annotations: RuntimeAnnotations::new([(
                "io.example.role".to_owned(),
                "web".to_owned(),
            )])
            .unwrap(),
            instance: None,
        }),
        RuntimeRequest::Kill(KillBody {
            id: rid("web"),
            signal: RuntimeSignal::new(9).unwrap(),
            target: RuntimeKillTarget::AllProcesses,
        }),
        RuntimeRequest::Stop(StopBody {
            id: rid("web"),
            signal: RuntimeSignal::new(15).unwrap(),
            grace_ms: StopGraceMillis::new(2).unwrap(),
        }),
        RuntimeRequest::State(IdBody { id: rid("web") }),
        RuntimeRequest::Delete(DeleteBody {
            id: rid("web"),
            force: true,
        }),
        RuntimeRequest::Ping,
    ];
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
            let req = CreateRequest::new(cid("web"), PathBuf::from("/b")).unwrap();
            h.runtime.create(&req).unwrap_err()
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

/// REPAIR-5・PLUG-1: 1 往復の期限（10 秒）の半分を超える猶予の stop は往復せず FailedPrecondition。
/// 半分ちょうどは送り、断った後もセッションは閉じない。
#[test]
fn repair5_4664_stop_grace_beyond_round_trip_limit_is_refused_without_round_trip() {
    let h = harness(|req| {
        Ok(match req {
            RuntimeRequest::Ping => RuntimeResponse::Pong,
            _ => status("web", RuntimeState::Stopped, None, Some(143), None),
        })
    });
    for grace in [
        Duration::from_millis(5_001),
        Duration::from_secs(24 * 60 * 60),
    ] {
        let stop = StopRequest::new(cid("web"), grace).unwrap();
        let err = h.runtime.stop(&stop).unwrap_err();
        assert_eq!(err.code(), ErrorCode::FailedPrecondition, "{grace:?}");
        assert_eq!(
            err.message(),
            "stop grace does not fit the plugin backend round-trip limit"
        );
    }
    let fits = StopRequest::new(cid("web"), Duration::from_secs(5)).unwrap();
    assert_eq!(
        h.runtime.stop(&fits).unwrap(),
        ContainerStatus::stopped(cid("web"), Some(143))
    );
    h.runtime.ping().unwrap();
    assert_eq!(
        h.sent(),
        vec![
            RuntimeRequest::Stop(StopBody {
                id: rid("web"),
                signal: RuntimeSignal::new(15).unwrap(),
                grace_ms: StopGraceMillis::new(5_000).unwrap(),
            }),
            RuntimeRequest::Ping,
        ]
    );
}

/// REPAIR-5・CRI-1: 1 往復の期限（10 秒）より短い期限の wait_exit は照会せずに Timeout で戻る。
#[test]
fn repair5_4664_wait_exit_shorter_than_round_trip_limit_times_out_without_round_trip() {
    let h = harness(|_| Ok(status("web", RuntimeState::Running, None, None, None)));
    let req = WaitExitRequest::new(cid("web"), Duration::from_millis(100)).unwrap();
    let err = h.runtime.wait_exit(&req).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Timeout);
    assert_eq!(err.message(), "wait exceeded its deadline");
    assert_eq!(h.sent(), Vec::<RuntimeRequest>::new());
}

/// CRI-1: 期限に余裕があれば照会を繰り返し、Stopped の状態を返す。
#[test]
fn cri1_4664_wait_exit_polls_until_stopped() {
    let mut polls = 0;
    let h = harness_with_limit(Duration::from_millis(50), move |_| {
        polls += 1;
        Ok(if polls < 2 {
            status("web", RuntimeState::Running, Some(42), None, None)
        } else {
            status("web", RuntimeState::Stopped, None, Some(0), None)
        })
    });
    let req = WaitExitRequest::new(cid("web"), Duration::from_secs(30))
        .unwrap()
        .with_poll_interval(Duration::from_millis(1))
        .unwrap();
    assert_eq!(
        h.runtime.wait_exit(&req).unwrap(),
        ContainerStatus::stopped(cid("web"), Some(0))
    );
    let state = RuntimeRequest::State(IdBody { id: rid("web") });
    assert_eq!(h.sent(), vec![state.clone(), state]);
}

/// 別のスレッドの ping を、`release` を受けるまで（上限 10 秒）往復の中で止めた状態で `f` を呼ぶ。
/// 戻り値は `f` の結果と所要時間。
fn while_session_is_held<T>(
    f: impl FnOnce(
        &PluginContainerRuntime<FakePlugin<Box<dyn FnMut(&RuntimeRequest) -> Reply + Send>>>,
    ) -> T,
) -> (T, Duration, Vec<RuntimeRequest>) {
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let respond: Box<dyn FnMut(&RuntimeRequest) -> Reply + Send> = Box::new(move |req| match req {
        RuntimeRequest::Ping => {
            started_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(Duration::from_secs(10));
            Ok(RuntimeResponse::Pong)
        }
        _ => Ok(status("web", RuntimeState::Running, None, None, None)),
    });
    let h = harness_with_limit(Duration::from_millis(50), respond);
    let (out, elapsed) = std::thread::scope(|s| {
        let holder = s.spawn(|| h.runtime.ping());
        started_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let begin = Instant::now();
        let out = f(&h.runtime);
        let elapsed = begin.elapsed();
        release_tx.send(()).unwrap();
        holder.join().unwrap().unwrap();
        (out, elapsed)
    });
    (out, elapsed, h.sent())
}

/// REPAIR-5: 別の往復がセッションを持っている間も、wait_exit は期限で戻る（ロック待ちで止まらない）。
#[test]
fn repair5_4664_wait_exit_meets_deadline_while_session_is_held() {
    let (err, elapsed, sent) = while_session_is_held(|rt| {
        let req = WaitExitRequest::new(cid("web"), Duration::from_millis(300)).unwrap();
        rt.wait_exit(&req).unwrap_err()
    });
    assert_eq!(err.code(), ErrorCode::Timeout);
    assert_eq!(err.message(), "wait exceeded its deadline");
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    assert_eq!(sent, vec![RuntimeRequest::Ping]);
}

/// REPAIR-5: 別の往復がセッションを持っている間も、wait_exit は取り消しで戻る。取り消しは 2 回目の
/// 判定で真になる（1 回目はロック待ちに入る前）。
#[test]
fn repair5_4664_wait_exit_is_cancellable_while_session_is_held() {
    let (err, elapsed, sent) = while_session_is_held(|rt| {
        let checks = AtomicUsize::new(0);
        let cancel = || checks.fetch_add(1, Ordering::SeqCst) >= 1;
        let req = WaitExitRequest::new(cid("web"), Duration::from_secs(60))
            .unwrap()
            .with_cancel(&cancel);
        rt.wait_exit(&req).unwrap_err()
    });
    assert_eq!(err.code(), ErrorCode::Unavailable);
    assert_eq!(err.message(), "wait cancelled");
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    assert_eq!(sent, vec![RuntimeRequest::Ping]);
}

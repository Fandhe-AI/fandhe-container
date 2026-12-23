//! plugin-macos の E2E 結合試験（TASK-115.6・#390。PLUG-1・MAC-1・REPAIR-3・REPAIR-5・REPAIR-12）。
//!
//! 「plugin 起動 → UDS 接続 → VM 起動（create / start）→ 停止（stop・切断・終了要求）」を 1 本の流れで通す。
//! 既存の `frame_loop.rs`（フレーム不正・ping 単体・SIGTERM 配送・create 検証エラー）と重複させず、
//! 正常系のライフサイクル全体と終了時の VM 回収だけを扱う。UDS 実体が unix のみのため unix に限定する
//! （Windows では 0 件になる。走っているように見せない。REPAIR-3）。
//!
//! 二層構成（`platform-macos/tests/vm_boot.rs` と同じ流儀）:
//! - 層 A（既定集合）: テスト本体が core 役（`UdsListener` を bind して `accept`）、別スレッドが plugin 役
//!   （peer 認証つき `UdsStream::connect` → `serve_typed_until` → `stop_all`。`main.rs` と同じ実行順）になり、
//!   偽バックエンドの `MacosBackend` で VM 起動・停止を記録する。実バイナリは `PlatformBackend::default()`
//!   固定のため、CI では start の正常系を UDS 越しに通せない穴を、この層が埋める。
//! - 層 B（`#[ignore]`・macOS のみ）: 実バイナリを spawn し、実 VM を plugin 経由で起動・停止する。
//!   必要環境と実行コマンドは `AGENTS.md`「実機前提テスト」節。
//!
//! 待ちはすべて期限つきで、裸の `join()` は使わない（REPAIR-5）。本体は型つきの `RuntimeRequest` /
//! `RuntimeResponse`（#4691・docs/design/plugin-backend-wiring.md 4.3）。create は bundle の `config.json` を
//! plugin 側で検証し、カーネルと initrd は固定の設置場所（層 A は `with_guest_boot` で一時ディレクトリへ差し替え）。
#![cfg(unix)]

#[cfg(target_os = "macos")]
#[allow(dead_code, reason = "層 B は write_pause_bundle だけを使う")]
#[path = "support/guest_rootfs.rs"]
mod guest_rootfs;
#[path = "../../core/tests/support/reap.rs"]
mod reap;
#[path = "support/typed.rs"]
mod typed;

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use std::collections::VecDeque;

use fandhe_container_guest_init::frame::ExitStatus;
use fandhe_container_platform_macos::config::VmConfigSpec;
use fandhe_container_platform_macos::error::{PlatformError, VmError, VmOp};
use fandhe_container_platform_macos::vm::VmState;
use fandhe_container_plugin::{
    ControlMessage, JsonLinesPeerAuthObserver, PluginError, PluginErrorCode, RpcTimeout,
    RuntimeRequest, RuntimeResponse, RuntimeState, UdsListener, UdsStream, decode_message,
};
use fandhe_container_plugin_macos::adapter::{
    BackendError, MacosBackend, MacosRuntimeAdapter, RelayReport, StopAllSummary, StopPoll,
    StopRequest,
};
use fandhe_container_plugin_macos::frame_loop::{LoopExit, serve_typed_until};
use typed::*;

/// core 役が plugin 役の接続を待つ上限。
const ACCEPT_WAIT: Duration = Duration::from_secs(20);
/// plugin 役スレッド・子プロセスの結果を待つ上限（裸の `join()` で待たない。REPAIR-5）。
const OUTCOME_WAIT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// 共通ヘルパー（層 A・層 B）
// ---------------------------------------------------------------------------

/// 排他作成した 0700 の一時ディレクトリ。Drop で自分が作ったものだけを削除する。
struct TempDir(PathBuf);

impl TempDir {
    /// macOS の `sun_path` 104 バイト上限に収めるため `/tmp` 直下の短い名前にする。
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        for n in 0..100u32 {
            let p =
                PathBuf::from("/tmp").join(format!("fc-e2e-{}-{nanos:x}-{n}", std::process::id()));
            match std::fs::DirBuilder::new().mode(0o700).create(&p) {
                // 共有ルートは symlink を含まないパスを要求する（macOS の `/tmp` は symlink）。
                Ok(()) => return Self(p.canonicalize().expect("canonical test dir")),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create test dir: {e}"),
            }
        }
        panic!("could not create a unique test dir");
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn join_str(&self, name: &str) -> String {
        self.0.join(name).to_str().expect("utf8 path").to_string()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 要求を 1 件送り、応答 1 件を受ける（期限つき）。
fn call(stream: &mut UdsStream, id: u64, body: RuntimeRequest) -> ControlMessage<RuntimeResponse> {
    stream
        .write_frame(&request(id, body), RpcTimeout::default())
        .expect("write");
    let r = stream.read_frame(RpcTimeout::default()).expect("read");
    decode_message(&r).expect("decode")
}

fn rec_stops(h: &E2e) -> u32 {
    h.record.lock().expect("lock").stops
}

fn deleted(id: &str) -> RuntimeResponse {
    RuntimeResponse::Deleted(fandhe_container_plugin::IdBody {
        id: fandhe_container_plugin::RuntimeId::new(id).expect("id"),
    })
}

// ---------------------------------------------------------------------------
// 層 A: モッククライアント（core 役）＋偽バックエンド（plugin 役スレッド）
// ---------------------------------------------------------------------------

/// 偽バックエンドの呼び出し記録。
#[derive(Default)]
struct Record {
    launched: Vec<VmConfigSpec>,
    stops: u32,
    /// 真なら launch が VM 生成後の期限切れ相当（`vm_may_exist` が真になる変種）で失敗する。
    fail_launch: bool,
    /// 設定されていれば `request_stop` がこれを返す（既定は `Refused`）。
    request: Option<StopRequest>,
    /// `poll_stopped` が先頭から返す結果（空なら `QueryFailed`）。
    polls: VecDeque<StopPoll>,
    /// 真なら停止要求を電源断の途中（`Stopping`）で拒否する。
    stopping_stop: bool,
    /// 設定されていれば `stop_timeout` がこれを返す（既定 100 ms）。
    stop_timeout: Option<Duration>,
    /// 中継した argv（UTF-8 として空白区切りで連結）。
    relays: Vec<String>,
    /// `relay` が先頭から返す結果（空なら終了コード 0）。
    relay_outcomes: VecDeque<Result<ExitStatus, &'static str>>,
    /// 設定されていれば `state` の中継の stdout にする（既定は `stopped` の 1 行）。
    state_stdout: Option<&'static str>,
}

/// `MacosBackend` の偽実装。本物の VZ を呼ばず、launch / stop の呼び出しだけを共有記録へ残す。
#[derive(Clone)]
struct TestBackend(Arc<Mutex<Record>>);

impl MacosBackend for TestBackend {
    type Handle = u32;

    fn launch(&self, spec: &VmConfigSpec, _within: Duration) -> Result<u32, BackendError> {
        let mut r = self.0.lock().expect("lock");
        if r.fail_launch {
            return Err(BackendError::LaunchTimedOut {
                after: Duration::from_secs(7),
            });
        }
        r.launched.push(spec.clone());
        Ok(u32::try_from(r.launched.len()).expect("small"))
    }

    fn stop(&self, _handle: &u32) -> Result<(), BackendError> {
        let mut r = self.0.lock().expect("lock");
        r.stops += 1;
        if r.stopping_stop {
            return Err(BackendError::Platform(PlatformError::Vm(
                VmError::InvalidState {
                    op: VmOp::Stop,
                    state: VmState::Stopping,
                },
            )));
        }
        Ok(())
    }

    fn stop_timeout(&self) -> Duration {
        self.0
            .lock()
            .expect("lock")
            .stop_timeout
            .unwrap_or(Duration::from_millis(100))
    }

    fn request_stop(&self, _handle: &u32) -> StopRequest {
        self.0
            .lock()
            .expect("lock")
            .request
            .unwrap_or(StopRequest::Refused)
    }

    fn poll_stopped(&self, _handle: &u32, _within: Duration) -> StopPoll {
        self.0
            .lock()
            .expect("lock")
            .polls
            .pop_front()
            .unwrap_or(StopPoll::QueryFailed)
    }

    /// ゲストの CLI は `relay_outcomes` が空なら終了コード 0 で答える。`state` には `stopped` の 1 行を返す。
    fn relay(&self, _handle: &u32, _deadline: Duration, argv: &[&[u8]]) -> (RelayReport, Vec<u8>) {
        let line: Vec<String> = argv
            .iter()
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        let mut r = self.0.lock().expect("lock");
        let stdout = if line.iter().any(|a| a == "state") {
            r.state_stdout
                .unwrap_or(r#"{"ociVersion":"1.2.0","id":"c1","status":"stopped","pid":0}"#)
                .as_bytes()
                .to_vec()
        } else {
            Vec::new()
        };
        r.relays.push(line.join(" "));
        let report = RelayReport {
            outcome: r
                .relay_outcomes
                .pop_front()
                .unwrap_or(Ok(ExitStatus::Code(0))),
            elapsed: Duration::ZERO,
        };
        (report, stdout)
    }
}

/// 計測イベントの要点 `(op, error_code, ok_total, err_total)`。
type EventRow = (&'static str, Option<&'static str>, u64, u64);

/// plugin 役の最終結果（`main.rs` の serve → stop_all と同じ順で得る）。
struct Outcome {
    exit: Result<LoopExit, PluginError>,
    summary: StopAllSummary,
    events: Vec<EventRow>,
}

/// core 役のテスト側ハーネス。plugin 役スレッドと UDS で接続済みの状態で始まる。
struct E2e {
    stream: Option<UdsStream>,
    outcome: Receiver<Outcome>,
    record: Arc<Mutex<Record>>,
    stop_flag: Arc<AtomicBool>,
    dir: TempDir,
}

impl E2e {
    fn start() -> Self {
        let dir = TempDir::new();
        let sock = dir.path().join("p.sock");
        let listener = UdsListener::bind(&sock).expect("bind");
        for name in ["kernel", "initrd"] {
            std::fs::write(dir.path().join(name), b"k").expect("guest asset");
        }
        let guest = dir.path().to_path_buf();
        let console = guest.join("console");
        std::fs::create_dir(&console).expect("console dir");
        let record = Arc::new(Mutex::new(Record::default()));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let (tx, outcome) = channel();
        {
            let backend = TestBackend(Arc::clone(&record));
            let stop = Arc::clone(&stop_flag);
            // アダプタは `Send` でないため、plugin 役スレッドの中で生成する。
            std::thread::spawn(move || {
                let mut observer = JsonLinesPeerAuthObserver::new();
                let mut stream = UdsStream::connect(&sock, Duration::from_secs(5), &mut observer)
                    .expect("plugin role connect");
                let events: Arc<Mutex<Vec<EventRow>>> = Arc::new(Mutex::new(Vec::new()));
                let sink = Arc::clone(&events);
                let mut adapter = MacosRuntimeAdapter::new(backend)
                    .with_guest_boot(guest.join("kernel"), guest.join("initrd"))
                    .with_shares(shares(&guest))
                    .with_console_log_dir(&console)
                    .with_op_sink(move |ev| {
                        sink.lock().expect("lock").push((
                            ev.op,
                            ev.error_code,
                            ev.ok_total,
                            ev.err_total,
                        ));
                    });
                let exit = serve_typed_until(&mut stream, &mut adapter, &stop);
                let summary = adapter.stop_all();
                let events = events.lock().expect("lock").clone();
                let _ = tx.send(Outcome {
                    exit,
                    summary,
                    events,
                });
            });
        }
        let mut obs = JsonLinesPeerAuthObserver::new();
        let stream = listener.accept(ACCEPT_WAIT, &mut obs).expect("accept");
        Self {
            stream: Some(stream),
            outcome,
            record,
            stop_flag,
            dir,
        }
    }

    fn call(&mut self, id: u64, body: RuntimeRequest) -> ControlMessage<RuntimeResponse> {
        call(self.stream.as_mut().expect("stream"), id, body)
    }

    /// ゲスト側が用意する種類だけを持つ bundle。
    fn plain(&self, name: &str) -> fandhe_container_plugin::RuntimeBundle {
        bundle(self.dir.path(), name, PLAIN)
    }

    /// 接続を閉じて plugin 役の結果を期限つきで受ける。
    fn disconnect(mut self) -> (Outcome, Arc<Mutex<Record>>) {
        self.stream = None;
        self.wait_outcome()
    }

    fn wait_outcome(self) -> (Outcome, Arc<Mutex<Record>>) {
        match self.outcome.recv_timeout(OUTCOME_WAIT) {
            Ok(o) => (o, self.record),
            Err(RecvTimeoutError::Timeout) => panic!("plugin role did not finish within deadline"),
            Err(RecvTimeoutError::Disconnected) => panic!("plugin role thread panicked"),
        }
    }
}

/// PLUG-1・MAC-1・MAC-4（#4691・#2281）: 型つきの create → start → stop → delete → ping が同一接続で往復し、
/// create は bundle と固定の設置場所から VM の仕様を組む。stop は VM を止めず、delete が止める。切断後は回収対象が残らない。
#[test]
fn plug1_mac1_4691_typed_roundtrip_over_uds() {
    let mut h = E2e::start();
    let b = h.plain("b1");
    assert_eq!(
        expect_ok(h.call(1, create("c1", &b, Some(7))), 1),
        status("c1", RuntimeState::Created, 7)
    );
    assert_eq!(
        expect_ok(h.call(2, start("c1")), 2),
        status("c1", RuntimeState::Running, 7)
    );
    assert_eq!(
        expect_ok(h.call(3, stop("c1")), 3),
        status("c1", RuntimeState::Running, 7)
    );
    assert_eq!(rec_stops(&h), 0);
    assert_eq!(expect_ok(h.call(4, delete("c1")), 4), deleted("c1"));
    assert_eq!(
        expect_ok(h.call(5, RuntimeRequest::Ping), 5),
        RuntimeResponse::Pong
    );
    let guest = h.dir.path().to_path_buf();
    let (o, rec) = h.disconnect();
    assert!(matches!(o.exit, Ok(LoopExit::PeerClosed)), "{:?}", o.exit);
    assert_eq!(
        o.summary,
        StopAllSummary {
            stopped: 0,
            remaining: 0,
            graceful: 0,
            forced: 0,
            already_stopped: 0,
        }
    );
    // ping は計測対象外。create / start / stop / delete が各 1 回成功・失敗 0 回。
    assert_eq!(
        o.events,
        vec![
            ("create", None, 1, 0),
            ("start", None, 1, 0),
            ("stop", None, 1, 0),
            ("delete", None, 1, 0)
        ]
    );
    let rec = rec.lock().expect("lock");
    assert_eq!(rec.launched.len(), 1);
    let spec = &rec.launched[0];
    assert_eq!(spec.kernel.as_path(), guest.join("kernel"));
    assert_eq!(
        spec.initrd.as_ref().map(|p| p.as_path().to_path_buf()),
        Some(guest.join("initrd"))
    );
    assert_eq!(
        spec.effective_cmdline().expect("cmdline").as_str(),
        "console=hvc0 fandhe.virtiofs=b:/mnt/fandhe/b:ro"
    );
    // 共有は bundle を置いたルートの 1 件だけ。ゲストが用意する種類（proc・tmpfs）は足さない。
    assert_eq!(spec.shares.shares().len(), 1);
    assert_eq!(rec.stops, 1);
}

/// MAC-1: stop しないまま切断しても、終了時の `stop_all` が実行中 VM を停止する（VM リークなし）。
#[test]
fn task115_6_mac1_disconnect_with_running_vm_is_stopped_by_stop_all() {
    let mut h = E2e::start();
    let b = h.plain("b1");
    expect_ok(h.call(1, create("c1", &b, None)), 1);
    expect_ok(h.call(2, start("c1")), 2);
    let (o, rec) = h.disconnect();
    assert!(matches!(o.exit, Ok(LoopExit::PeerClosed)), "{:?}", o.exit);
    assert_eq!(
        o.summary,
        StopAllSummary {
            stopped: 1,
            remaining: 0,
            graceful: 0,
            forced: 1,
            already_stopped: 0,
        }
    );
    assert_eq!(rec.lock().expect("lock").stops, 1);
}

/// MAC-4・REPAIR-5（#5242）: 切断時の回収で、強制停止を `Stopping` で断られた後の照会が 1 回失敗しても
/// 待ちを抜けず、後から `Stopped` を確かめた要求済みの VM を graceful に数えて登録に残さない。
#[test]
fn mac4_repair5_5242_disconnect_stopping_wait_survives_query_failed() {
    let mut h = E2e::start();
    let b = h.plain("b1");
    expect_ok(h.call(1, create("c1", &b, None)), 1);
    expect_ok(h.call(2, start("c1")), 2);
    {
        let mut r = h.record.lock().expect("lock");
        r.stop_timeout = Some(Duration::from_secs(1));
        r.request = Some(StopRequest::Requested);
        r.stopping_stop = true;
        // 協調停止の待ちで 1 回、Stopping の後の待ちで 1 回照会に失敗してから止まる。
        r.polls = [
            StopPoll::QueryFailed,
            StopPoll::QueryFailed,
            StopPoll::Stopped,
        ]
        .into();
    }
    let (o, rec) = h.disconnect();
    assert!(matches!(o.exit, Ok(LoopExit::PeerClosed)), "{:?}", o.exit);
    assert_eq!(
        o.summary,
        StopAllSummary {
            stopped: 1,
            remaining: 0,
            graceful: 1,
            forced: 0,
            already_stopped: 0,
        }
    );
    let rec = rec.lock().expect("lock");
    assert_eq!(rec.stops, 1);
    assert!(rec.polls.is_empty());
}

/// MAC-1・PLUG-1: 停止フラグ（SIGTERM 相当）は接続が開いたままでも次の受信境界でループを抜け、VM を停止する。
#[test]
fn task115_6_mac1_shutdown_flag_stops_running_vm() {
    let mut h = E2e::start();
    let b = h.plain("b1");
    expect_ok(h.call(1, create("c1", &b, None)), 1);
    expect_ok(h.call(2, start("c1")), 2);
    h.stop_flag.store(true, Ordering::SeqCst);
    // 接続は開いたまま（`IDLE_POLL` 1 秒＋余裕の期限内に抜けることを `wait_outcome` が検証する）。
    let (o, rec) = h.wait_outcome();
    assert!(
        matches!(o.exit, Ok(LoopExit::ShutdownRequested)),
        "{:?}",
        o.exit
    );
    assert_eq!(
        o.summary,
        StopAllSummary {
            stopped: 1,
            remaining: 0,
            graceful: 0,
            forced: 1,
            already_stopped: 0,
        }
    );
    assert_eq!(rec.lock().expect("lock").stops, 1);
}

/// MAC-1・SEC-4・PLUG-1（#4691・#2281）: 不正な bundle（bind・`config.json` が無い・JSON でない）は plugin 側で
/// 固定文言の Error フレームで断られ、入力値（パス）を反射せず、接続は維持され、バックエンドへは届かない。
#[test]
fn mac1_sec4_4691_invalid_bundle_is_rejected_over_uds() {
    let mut h = E2e::start();
    let bind = bundle(
        h.dir.path(),
        "bind",
        r#"{"mounts":[{"destination":"/d","type":"bind","source":"/SECRET","options":["rbind"]}]}"#,
    );
    let broken = bundle(h.dir.path(), "broken", "{SECRET");
    let missing =
        fandhe_container_plugin::RuntimeBundle::new(h.dir.join_str("SECRET")).expect("bundle");
    let cases = [
        (
            &bind,
            PluginErrorCode::Unimplemented,
            "bind mounts are not supported on macOS yet",
        ),
        (
            &missing,
            PluginErrorCode::InvalidArgument,
            // 無いパスは共有ルートの配下と確かめられない。
            "bundle is not under a shared directory",
        ),
        (
            &broken,
            PluginErrorCode::InvalidArgument,
            "bundle config.json is not valid",
        ),
    ];
    for (i, (b, code, msg)) in cases.into_iter().enumerate() {
        let id = u64::try_from(i).expect("small") + 1;
        assert_eq!(
            expect_err(h.call(id, create("c1", b, None)), id),
            (code, msg.to_string())
        );
    }
    // 拒否された create は登録されていない（start は NOT_FOUND）。接続は維持される。
    assert_eq!(expect_err(h.call(4, start("c1")), 4), not_found());
    assert_eq!(
        expect_ok(h.call(5, RuntimeRequest::Ping), 5),
        RuntimeResponse::Pong
    );
    let (_o, rec) = h.disconnect();
    assert!(rec.lock().expect("lock").launched.is_empty());
}

/// MAC-4・PLUG-1（#2281）: kill・state・delete はゲスト内 CLI へ中継される。kill は VM を止めず、state は
/// ゲストの状態を返し、delete は VM を止めて登録を外す。全プロセス宛ての kill は中継せず `UNIMPLEMENTED`。
#[test]
fn mac4_plug1_2281_kill_state_delete_relay_over_uds() {
    let mut h = E2e::start();
    let b = h.plain("b1");
    expect_ok(h.call(1, create("c1", &b, Some(3))), 1);
    expect_ok(h.call(2, start("c1")), 2);
    let [kill, delete_req, state] = unregistered_ops("c1");
    assert_eq!(
        expect_ok(h.call(3, kill), 3),
        status("c1", RuntimeState::Running, 3)
    );
    assert_eq!(
        expect_err(h.call(4, kill_all("c1")), 4),
        (
            PluginErrorCode::Unimplemented,
            "killing all processes is not supported on macOS yet".to_string()
        )
    );
    assert_eq!(
        expect_ok(h.call(5, state), 5),
        status("c1", RuntimeState::Stopped, 3)
    );
    assert_eq!(rec_stops(&h), 0);
    assert_eq!(expect_ok(h.call(6, delete_req), 6), deleted("c1"));
    assert_eq!(expect_err(h.call(7, start("c1")), 7), not_found());
    let (o, rec) = h.disconnect();
    assert_eq!(o.summary.stopped + o.summary.remaining, 0);
    let rec = rec.lock().expect("lock");
    assert_eq!(rec.stops, 1);
    let r = "--root /run/fandhe-container";
    assert_eq!(
        rec.relays[2..],
        [
            format!("{r} kill -- c1 9"),
            format!("{r} state -- c1"),
            format!("{r} delete -- c1"),
        ]
    );
}

/// MAC-4・ERR-1・#5326: ゲストの state の出力が JSON の配列なら、RPC 越しに固定文言の `INTERNAL` になる。
/// VM と登録は変わらず、次にオブジェクトが返れば state が通る。
#[test]
fn mac4_err1_5326_guest_state_array_is_internal_over_uds() {
    let mut h = E2e::start();
    let b = h.plain("b1");
    expect_ok(h.call(1, create("c1", &b, Some(3))), 1);
    let state = || RuntimeRequest::State(fandhe_container_plugin::IdBody { id: rid("c1") });
    h.record.lock().expect("lock").state_stdout = Some(r#"["running"]"#);
    assert_eq!(
        expect_err(h.call(2, state()), 2),
        (
            PluginErrorCode::Internal,
            "guest state output is not valid".to_string()
        )
    );
    assert_eq!(rec_stops(&h), 0);
    h.record.lock().expect("lock").state_stdout = Some(r#"{"status":"running"}"#);
    assert_eq!(
        expect_ok(h.call(3, state()), 3),
        status("c1", RuntimeState::Running, 3)
    );
    let (o, rec) = h.disconnect();
    assert!(matches!(o.exit, Ok(LoopExit::PeerClosed)), "{:?}", o.exit);
    assert_eq!(
        o.summary,
        StopAllSummary {
            stopped: 1,
            remaining: 0,
            graceful: 0,
            forced: 1,
            already_stopped: 0,
        }
    );
    assert_eq!(rec.lock().expect("lock").stops, 1);
}

/// REPAIR-5・MAC-4・#5382: VM の vsock 接続の枠が埋まった中継（`connect-busy`）は RPC 越しに
/// `RESOURCE_EXHAUSTED` になり、start・delete の失敗の後も VM と登録が残る。回復は `force` の delete。
#[test]
fn repair5_mac4_5382_connect_busy_over_uds_keeps_vm_until_force_delete() {
    let mut h = E2e::start();
    let b = h.plain("b1");
    expect_ok(h.call(1, create("c1", &b, Some(3))), 1);
    h.record.lock().expect("lock").relay_outcomes =
        VecDeque::from([Err("connect-busy"), Err("connect-busy")]);
    let busy = (
        PluginErrorCode::ResourceExhausted,
        "vsock connection slots of the VM are exhausted; \
         force-delete and re-create the container to recover"
            .to_string(),
    );
    assert_eq!(expect_err(h.call(2, start("c1")), 2), busy);
    assert_eq!(expect_err(h.call(3, delete("c1")), 3), busy);
    assert_eq!(rec_stops(&h), 0);
    // 登録は `created` のまま残り、枠が空けば同じ VM で start が通る。
    expect_ok(h.call(4, start("c1")), 4);
    let force = RuntimeRequest::Delete(fandhe_container_plugin::DeleteBody {
        id: rid("c1"),
        force: true,
    });
    assert_eq!(expect_ok(h.call(5, force), 5), deleted("c1"));
    let (o, rec) = h.disconnect();
    assert_eq!(o.summary.stopped + o.summary.remaining, 0);
    let rec = rec.lock().expect("lock");
    assert_eq!(rec.launched.len(), 1);
    assert_eq!(rec.stops, 1);
    let r = "--root /run/fandhe-container";
    assert_eq!(
        rec.relays[1..],
        [
            format!("{r} --guest-cgroup start -- c1"),
            format!("{r} delete -- c1"),
            format!("{r} --guest-cgroup start -- c1"),
        ]
    );
}

/// PLUG-1: 状態違反はエラーフレームになるが接続は維持され、固定文言に入力値（id・パス）を反射しない。
#[test]
fn task115_6_plug1_error_frames_keep_connection() {
    let mut h = E2e::start();
    let b = h.plain("b1");
    let secret_id = "secret-id";
    assert_eq!(expect_err(h.call(1, start(secret_id)), 1), not_found());
    assert_eq!(expect_err(h.call(2, stop(secret_id)), 2), not_found());
    expect_ok(h.call(3, create(secret_id, &b, None)), 3);
    let (code, msg) = expect_err(h.call(4, create(secret_id, &b, None)), 4);
    assert_eq!(
        (code, msg.as_str()),
        (PluginErrorCode::AlreadyExists, "container already exists")
    );
    assert!(!msg.contains(secret_id) && !msg.contains("b1"), "{msg}");
    expect_ok(h.call(5, start(secret_id)), 5);
    let (code, msg) = expect_err(h.call(6, start(secret_id)), 6);
    assert_eq!(
        (code, msg.as_str()),
        (
            PluginErrorCode::FailedPrecondition,
            "container is not in the created state"
        )
    );
    // 失敗のあとも同じ接続で応答する。
    assert_eq!(
        expect_ok(h.call(7, RuntimeRequest::Ping), 7),
        RuntimeResponse::Pong
    );
    let (o, _) = h.disconnect();
    assert_eq!(
        o.summary,
        StopAllSummary {
            stopped: 1,
            remaining: 0,
            graceful: 0,
            forced: 1,
            already_stopped: 0,
        }
    );
}

/// MAC-1・REPAIR-3: VM が作られ得た起動失敗は create の `TIMEOUT` で報告し、停止を確認できない VM は成功扱いにせず
/// remaining に数える（VM は create で起動する。#2281）。
#[test]
fn task115_6_mac1_launch_failure_is_reported_and_counted_remaining() {
    let mut h = E2e::start();
    let b = h.plain("b1");
    h.record.lock().expect("lock").fail_launch = true;
    let (code, msg) = expect_err(h.call(1, create("c1", &b, None)), 1);
    assert_eq!(
        (code, msg.as_str()),
        (PluginErrorCode::Timeout, "VM launch did not finish in time")
    );
    let (o, rec) = h.disconnect();
    assert_eq!(
        o.summary,
        StopAllSummary {
            stopped: 0,
            remaining: 1,
            graceful: 0,
            forced: 0,
            already_stopped: 0,
        }
    );
    assert_eq!(o.events, vec![("create", Some("TIMEOUT"), 0, 1)]);
    assert_eq!(rec.lock().expect("lock").stops, 0);
}

// ---------------------------------------------------------------------------
// 層 B: 実機前提（実バイナリ＋実 VM。macOS のみ・`#[ignore]`）
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod real_vm {
    use super::*;
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    use fandhe_container_plugin::PLUGIN_SOCKET_ENV;
    use fandhe_container_plugin_macos::adapter::{GUEST_INITRD_PATH, GUEST_KERNEL_PATH};

    const BIN: &str = env!("CARGO_BIN_EXE_fandhe-container-plugin-macos");

    /// 子プロセスを Drop で必ず回収する。
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            crate::reap::reap_on_drop(&mut self.0);
        }
    }

    /// PLUG-1・MAC-1・MAC-4: 実バイナリを spawn し、plugin 経由で実 VM を起動し、stop・state・delete の中継で止めて終了コード 0 で終わる。
    ///
    /// 実機前提のため `#[ignore]` で既定集合から分離している（CI 通過のための弱体化ではない）。
    /// ゲストのカーネルと initrd は固定の設置場所（`GUEST_KERNEL_PATH`・`GUEST_INITRD_PATH`）に置く。bundle は
    /// ゲスト側が用意する種類だけを持ち、`--share-root` で渡す共有ルートの下に置く。コンソールログは
    /// `--console-log-dir` へ書く（MAC-4・#2281）。署名対象は plugin バイナリ。手順は `docs/verification/real-machine-tests.md`。
    /// bundle は `write_pause_bundle`（`root.path`・ゲストで動く aarch64 の `/pause`・SIGTERM で終わる process。
    /// #5310）。ゲストの状態ルート（`GUEST_STATE_ROOT`）は guest-init が用意する（#5309）。
    #[test]
    #[ignore = "requires real macOS 13+ with Virtualization.framework, the plugin binary codesigned with com.apple.security.virtualization, and the guest kernel and initrd installed at /usr/local/libexec/fandhe-container/guest/{Image,initrd.img}; MAC-1 PLUG-1; see docs/verification/real-machine-tests.md"]
    fn task115_6_plug1_mac1_real_vm_boots_and_stops_via_plugin_binary() {
        for p in [GUEST_KERNEL_PATH, GUEST_INITRD_PATH] {
            assert!(
                Path::new(p).is_file(),
                "{p} is required (see docs/setup/macos.md)"
            );
        }
        let dir = TempDir::new();
        let sock = dir.join_str("p.sock");
        let listener = UdsListener::bind(Path::new(&sock)).expect("bind");
        let (share, logs) = (dir.path().join("share"), dir.path().join("logs"));
        for d in [&share, &logs] {
            // `--console-log-dir` は group・other が書けると起動時に断られる。umask に依らず 0700 で作る（#5320）。
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(d)
                .expect("dir");
        }
        let mut child = Child(
            Command::new(BIN)
                .arg("--share-root")
                .arg(&share)
                .arg("--console-log-dir")
                .arg(&logs)
                .env_clear()
                .env(PLUGIN_SOCKET_ENV, &sock)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn"),
        );
        let mut obs = JsonLinesPeerAuthObserver::new();
        let mut stream = listener.accept(ACCEPT_WAIT, &mut obs).expect("accept");
        let b = fandhe_container_plugin::RuntimeBundle::new(
            crate::guest_rootfs::write_pause_bundle(&share, "real1")
                .expect("pause bundle")
                .to_str()
                .expect("utf8"),
        )
        .expect("bundle");

        assert_eq!(
            expect_ok(call(&mut stream, 1, RuntimeRequest::Ping), 1),
            RuntimeResponse::Pong
        );
        assert_eq!(
            expect_ok(call(&mut stream, 2, create("real1", &b, Some(1))), 2),
            status("real1", RuntimeState::Created, 1)
        );
        // VM は create で起動し、検証と launch には予算 9 秒から後ろの分を引いた約 2 秒しか残らない
        // （docs/design/macos-shared-vm.md 項目 3）。失敗時はまず create の Error フレームのコード（TIMEOUT か）を見る。
        assert_eq!(
            expect_ok(call(&mut stream, 3, start("real1")), 3),
            status("real1", RuntimeState::Running, 1)
        );
        // stop はゲストの stop を中継して VM を残す。止まったことは state の照会で確かめ、VM は delete で止める。
        assert_eq!(
            expect_ok(call(&mut stream, 4, stop("real1")), 4),
            status("real1", RuntimeState::Running, 1)
        );
        let polled = Instant::now();
        let mut id = 5;
        while expect_ok(call(&mut stream, id, state("real1")), id)
            != status("real1", RuntimeState::Stopped, 1)
        {
            assert!(
                polled.elapsed() < OUTCOME_WAIT,
                "guest did not report stopped within deadline"
            );
            std::thread::sleep(Duration::from_millis(100));
            id += 1;
        }
        id += 1;
        assert_eq!(
            expect_ok(call(&mut stream, id, delete("real1")), id),
            deleted("real1")
        );
        // delete はログと全世代を消し、`<id>/` だけを残す（MAC-1・#5327）。
        let left: Vec<_> = std::fs::read_dir(logs.join("real1"))
            .expect("console log dir")
            .collect();
        assert!(left.is_empty(), "{left:?}");
        drop(stream);

        let start = Instant::now();
        let status = loop {
            if let Some(s) = child.0.try_wait().expect("try_wait") {
                break s;
            }
            assert!(
                start.elapsed() < OUTCOME_WAIT,
                "plugin binary did not exit within deadline"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut err = String::new();
        if let Some(mut s) = child.0.stderr.take() {
            let _ = s.read_to_string(&mut err);
        }
        assert_eq!(status.code(), Some(0), "{err}");
        assert!(err.contains("\"op\":\"start\",\"result\":\"ok\""), "{err}");
        for op in ["stop", "state", "delete"] {
            assert!(
                err.contains(&format!("\"op\":\"{op}\",\"result\":\"ok\"")),
                "{err}"
            );
        }
        assert!(!err.contains("\"remaining\":"), "{err}");
        assert!(
            !err.contains(&sock) && !err.contains(GUEST_KERNEL_PATH),
            "stderr leaks a path: {err}"
        );
    }
}

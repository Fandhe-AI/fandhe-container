//! plugin-macos の停止経路の観測（#4769。REPAIR-4・MAC-1・PLUG-1）。
//!
//! 公開 API（`MacosRuntimeAdapter`・`OpEvent`・`StopAllSummary`）だけで、`delete` の `plugin.op` 行の `stop_route` と
//! `stop_all` の `plugin.cleanup` 行の経路ごとの件数を具体値で照合する。実 VM は使わない。
//! delete がコンソールログと全世代を消すこと（#5327。MAC-1・MAC-4・REPAIR-4）も、本物の書き出しで確かめる。
//! bundle が `/` 始まりのパスを要求するため unix に限る。
#![cfg(unix)]

#[allow(dead_code, reason = "共有補助のうちフレーム系は使わない")]
#[path = "support/typed.rs"]
mod typed;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use fandhe_container_guest_init::frame::ExitStatus;
use fandhe_container_platform_macos::config::VmConfigSpec;
use fandhe_container_platform_macos::console_log::ConsoleLogSink;
use fandhe_container_platform_macos::error::{PlatformError, VmError, VmOp};
use fandhe_container_platform_macos::vm::VmState;
use fandhe_container_plugin::{DeleteBody, RuntimeRequest, RuntimeState};
use fandhe_container_plugin_macos::adapter::{
    BackendError, MacosBackend, MacosRuntimeAdapter, OpEvent, RelayReport, SHUTDOWN_BUDGET,
    StopAllSummary, StopPoll, StopRequest, StopRoute,
};
use fandhe_container_plugin_macos::frame_loop::TypedRequestHandler;
use typed::*;

/// 停止済みの VM への停止要求が返すエラー（`Stopped` の `InvalidState`）。
fn halted() -> BackendError {
    BackendError::Platform(PlatformError::Vm(VmError::InvalidState {
        op: VmOp::Stop,
        state: VmState::Stopped,
    }))
}

#[derive(Default)]
struct Script {
    /// 破壊的な停止で停止済みのエラーを返すハンドル。
    halted: BTreeSet<u32>,
    /// 協調停止の要求を断るハンドル。
    refuse: BTreeSet<u32>,
    /// 要求を受けて、この回数目の状態照会で止まったと答えるハンドル（無ければ止まらない）。
    stops_at_poll: BTreeMap<u32, u32>,
    polls: BTreeMap<u32, u32>,
    /// 状態照会が期限内に決着しないハンドル。
    query_fails: BTreeSet<u32>,
    /// 強制停止を `Stopping` で断り、以後の照会で止まったと答えるハンドル。
    stopping: BTreeSet<u32>,
    /// 状態照会が `within` を超えて戻る時間（sleep・照会の遅れの模擬）。
    poll_overshoot: Duration,
    /// 設定されていれば (`stop_timeout`, `request_timeout`)。無ければ 100 ms ずつ。
    timeouts: Option<(Duration, Duration)>,
    requested: Vec<u32>,
    forced: Vec<u32>,
    next: u32,
}

#[derive(Clone, Default)]
struct Backend(Rc<RefCell<Script>>);

impl MacosBackend for Backend {
    type Handle = u32;

    fn launch(&self, _spec: &VmConfigSpec, _within: Duration) -> Result<u32, BackendError> {
        let mut s = self.0.borrow_mut();
        s.next += 1;
        Ok(s.next)
    }

    fn stop(&self, handle: &u32) -> Result<(), BackendError> {
        if self.0.borrow().halted.contains(handle) {
            return Err(halted());
        }
        if self.0.borrow().stopping.contains(handle) {
            self.0.borrow_mut().stops_at_poll.insert(*handle, 0);
            return Err(BackendError::Platform(PlatformError::Vm(
                VmError::InvalidState {
                    op: VmOp::Stop,
                    state: VmState::Stopping,
                },
            )));
        }
        self.0.borrow_mut().forced.push(*handle);
        Ok(())
    }

    fn request_stop(&self, handle: &u32) -> StopRequest {
        let mut s = self.0.borrow_mut();
        if s.halted.contains(handle) {
            return StopRequest::AlreadyStopped;
        }
        if s.refuse.contains(handle) {
            return StopRequest::Refused;
        }
        s.requested.push(*handle);
        StopRequest::Requested
    }

    fn poll_stopped(&self, handle: &u32, within: Duration) -> StopPoll {
        let overshoot = self.0.borrow().poll_overshoot;
        if !overshoot.is_zero() {
            std::thread::sleep(within + overshoot);
        }
        let mut s = self.0.borrow_mut();
        let n = s.polls.entry(*handle).or_insert(0);
        *n += 1;
        let n = *n;
        if s.query_fails.contains(handle) {
            StopPoll::QueryFailed
        } else if s.stops_at_poll.get(handle).is_some_and(|&at| n >= at) {
            StopPoll::Stopped
        } else {
            StopPoll::NotStopped
        }
    }

    fn request_timeout(&self) -> Duration {
        self.0
            .borrow()
            .timeouts
            .map_or(Duration::from_millis(100), |t| t.1)
    }

    fn stop_timeout(&self) -> Duration {
        self.0
            .borrow()
            .timeouts
            .map_or(Duration::from_millis(100), |t| t.0)
    }

    /// ゲストの CLI は常に終了コード 0 で答える。
    fn relay(&self, _handle: &u32, _deadline: Duration, _argv: &[&[u8]]) -> (RelayReport, Vec<u8>) {
        let report = RelayReport {
            outcome: Ok(ExitStatus::Code(0)),
            elapsed: Duration::ZERO,
        };
        (report, Vec::new())
    }
}

/// 排他作成した一時ディレクトリ。Drop で削除する。
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("fc-stop-route-{tag}-{}", std::process::id()));
        std::fs::create_dir(&p).expect("create test dir");
        // 共有ルートは symlink を含まないパスを要求する（macOS の `/var` は symlink）。
        Self(p.canonicalize().expect("canonical test dir"))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

type Events = Rc<RefCell<Vec<OpEvent>>>;

fn adapter(dir: &TempDir) -> (MacosRuntimeAdapter<Backend>, Backend, Events) {
    for name in ["kernel", "initrd"] {
        std::fs::write(dir.path().join(name), b"k").expect("guest asset");
    }
    let console = dir.path().join("console");
    std::fs::create_dir(&console).expect("console dir");
    let backend = Backend::default();
    let events: Events = Rc::default();
    let sink = Rc::clone(&events);
    let a = MacosRuntimeAdapter::new(backend.clone())
        .with_guest_boot(dir.path().join("kernel"), dir.path().join("initrd"))
        .with_shares(shares(dir.path()))
        .with_console_log_dir(console)
        .with_op_sink(move |e| sink.borrow_mut().push(e.clone()));
    (a, backend, events)
}

fn handle_ok<B: MacosBackend>(a: &mut MacosRuntimeAdapter<B>, req: RuntimeRequest) {
    a.handle(req).expect("request succeeds");
}

/// 計測値（`latency_us`）を 0 に揃えた最後の `plugin.op` 行。
fn last_line(events: &Events) -> String {
    let ev = events.borrow().last().cloned().expect("event");
    OpEvent {
        latency_us: 0,
        ..ev
    }
    .to_json_line()
}

/// REPAIR-4・MAC-4・PLUG-1（#4769・#2281）: VM を止める delete の `plugin.op` 行は、VM を止めれば `forced`、
/// 既に止まっていれば `already_stopped` を末尾の `stop_route` に出す。VM に触れない stop の行は `stop_route` を
/// 持たず、中継の結果（`relay`・`relay_exit`）を出す。
#[test]
fn repair4_mac4_plug1_2281_delete_op_event_carries_stop_route() {
    let dir = TempDir::new("op");
    let (mut a, backend, events) = adapter(&dir);
    let b = bundle(dir.path(), "b", PLAIN);
    handle_ok(&mut a, create("s", &b, None));
    handle_ok(&mut a, start("s"));
    assert_eq!(
        a.handle(stop("s")).expect("stop"),
        status("s", RuntimeState::Running, 1)
    );
    assert_eq!(
        last_line(&events),
        "{\"event\":\"plugin.op\",\"op\":\"stop\",\"result\":\"ok\",\"latency_us\":0,\"ok_total\":1,\"err_total\":0,\"relay\":\"exit\",\"relay_exit\":0,\"relay_us\":0}"
    );
    assert!(backend.0.borrow().forced.is_empty());
    // "f"（2）は止め、"h"（3）は既に止まっている。
    backend.0.borrow_mut().halted.insert(3);
    for (n, (id, route, want)) in [
        ("f", "forced", StopRoute::Forced),
        ("h", "already_stopped", StopRoute::AlreadyStopped),
    ]
    .into_iter()
    .enumerate()
    {
        handle_ok(&mut a, create(id, &b, None));
        handle_ok(&mut a, delete(id));
        assert_eq!(
            last_line(&events),
            format!(
                "{{\"event\":\"plugin.op\",\"op\":\"delete\",\"result\":\"ok\",\"latency_us\":0,\"ok_total\":{},\"err_total\":0,\"stop_route\":\"{route}\",\"relay\":\"exit\",\"relay_exit\":0,\"relay_us\":0}}",
                n + 1
            )
        );
        assert_eq!(
            events.borrow().last().expect("event").stop_route,
            Some(want)
        );
    }
    assert_eq!(backend.0.borrow().forced, vec![2]);
}

/// REPAIR-4・MAC-1・PLUG-1（#4769）: `stop_all` の `plugin.cleanup` 行は、既存の `stopped`・`remaining` の後に
/// 経路ごとの件数（`graceful`・`forced`・`already_stopped`）を足す。破壊的な停止で止めた VM は `forced`、
/// 既に止まっていた VM は `already_stopped` に数える。
#[test]
fn repair4_mac1_plug1_4769_stop_all_cleanup_line_counts_routes() {
    let dir = TempDir::new("all");
    let (mut a, backend, _events) = adapter(&dir);
    let b = bundle(dir.path(), "b", PLAIN);
    for id in ["a", "b"] {
        handle_ok(&mut a, create(id, &b, None));
        handle_ok(&mut a, start(id));
    }
    // "a"（1）は協調停止の要求を断り、"b"（2）は既に止まっている。
    backend.0.borrow_mut().refuse.insert(1);
    backend.0.borrow_mut().halted.insert(2);
    let summary = a.stop_all();
    assert_eq!(
        summary,
        StopAllSummary {
            stopped: 2,
            remaining: 0,
            graceful: 0,
            forced: 1,
            already_stopped: 1,
        }
    );
    let line = summary.to_json_line();
    // 既存の項目と順序は変えない。
    assert!(
        line.starts_with("{\"event\":\"plugin.cleanup\",\"stopped\":2,\"remaining\":0,"),
        "{line}"
    );
    assert_eq!(
        line,
        "{\"event\":\"plugin.cleanup\",\"stopped\":2,\"remaining\":0,\"graceful\":0,\"forced\":1,\"already_stopped\":1}"
    );
}

/// MAC-4・REPAIR-5・PLUG-1（#4770）: 協調停止に応じる VM・応じない VM・要求を断る VM が混在するとき、`stop_all` は
/// 全台へ要求を出してから待ち、`SHUTDOWN_BUDGET`（4 秒）以内に戻る。応じた VM は協調停止（graceful 1 件）、
/// 応じない VM と断った VM は強制停止（forced 2 件）で止まる。応じない VM は強制停止の分（2 台 × 100 ms）を残して
/// 予算の終わりまで待つ。
#[test]
fn mac4_repair5_4770_stop_all_mixes_graceful_and_forced_within_budget() {
    let dir = TempDir::new("mixed");
    let (mut a, backend, _events) = adapter(&dir);
    let b = bundle(dir.path(), "b", PLAIN);
    for id in ["a", "b", "c"] {
        handle_ok(&mut a, create(id, &b, None));
        handle_ok(&mut a, start(id));
    }
    {
        let mut s = backend.0.borrow_mut();
        s.stops_at_poll.insert(1, 2);
        s.refuse.insert(3);
    }
    let began = Instant::now();
    let summary = a.stop_all();
    let elapsed = began.elapsed();
    assert_eq!(
        summary,
        StopAllSummary {
            stopped: 3,
            remaining: 0,
            graceful: 1,
            forced: 2,
            already_stopped: 0,
        }
    );
    assert!(elapsed <= SHUTDOWN_BUDGET, "elapsed={elapsed:?}");
    assert!(
        elapsed >= Duration::from_millis(3_500),
        "elapsed={elapsed:?}"
    );
    let s = backend.0.borrow();
    assert_eq!(s.requested, vec![1, 2]);
    assert_eq!(s.forced, vec![2, 3]);
    assert_eq!(s.polls.get(&1), Some(&2));
    drop(s);
    assert_eq!(
        a.stop_all(),
        StopAllSummary {
            stopped: 0,
            remaining: 0,
            graceful: 0,
            forced: 0,
            already_stopped: 0,
        }
    );
}

/// 1 台を起動したアダプタと偽の backend。
fn one_running(tag: &str) -> (TempDir, MacosRuntimeAdapter<Backend>, Backend) {
    let dir = TempDir::new(tag);
    let (mut a, backend, _events) = adapter(&dir);
    let b = bundle(dir.path(), "b", PLAIN);
    handle_ok(&mut a, create("a", &b, None));
    handle_ok(&mut a, start("a"));
    (dir, a, backend)
}

fn summary(graceful: usize, forced: usize) -> StopAllSummary {
    StopAllSummary {
        stopped: graceful + forced,
        remaining: 0,
        graceful,
        forced,
        already_stopped: 0,
    }
}

/// MAC-4・REPAIR-5（#4770）: 待ちの状態照会が上限を 150 ms 超えて戻っても、協調停止に応じない最後の VM の
/// 強制停止を飛ばさない（待ちは強制停止の予約に切り替えの余裕を足した所で終わる）。
#[test]
fn mac4_repair5_4770_stop_all_forces_last_vm_after_wait_overshoot() {
    let (_dir, mut a, backend) = one_running("overshoot");
    backend.0.borrow_mut().poll_overshoot = Duration::from_millis(150);
    assert_eq!(a.stop_all_within(Duration::from_secs(1)), summary(0, 1));
    let s = backend.0.borrow();
    assert_eq!(s.requested, vec![1]);
    assert_eq!(s.forced, vec![1]);
}

/// MAC-4・REPAIR-5（#4770）: 強制停止が `Stopping`（電源断の途中）で断られた VM は、`Stopped` を待って
/// 協調停止として数え、`remaining` に残さない（`Vm::shutdown` と同じ扱い）。
#[test]
fn mac4_repair5_4770_stop_all_waits_out_stopping_as_graceful() {
    let (_dir, mut a, backend) = one_running("stopping");
    backend.0.borrow_mut().stopping.insert(1);
    assert_eq!(a.stop_all_within(Duration::from_secs(1)), summary(1, 0));
    let s = backend.0.borrow();
    assert_eq!(s.requested, vec![1]);
    assert!(s.forced.is_empty(), "forced={:?}", s.forced);
    drop(s);
    assert_eq!(a.stop_all(), summary(0, 0));
}

/// MAC-4・REPAIR-5（#4770）: 状態を照会できない VM は待たずに強制停止へ進む（照会は 1 回だけ）。
#[test]
fn mac4_repair5_4770_stop_all_forces_vm_whose_state_query_failed() {
    let (_dir, mut a, backend) = one_running("query-failed");
    backend.0.borrow_mut().query_fails.insert(1);
    assert_eq!(a.stop_all(), summary(0, 1));
    let s = backend.0.borrow();
    assert_eq!(s.polls.get(&1), Some(&1));
    assert_eq!(s.forced, vec![1]);
}

/// MAC-4・REPAIR-5（#4770）: 強制停止の予約は停止を確かめていない VM だけで数える。強制停止 1 秒・要求 0 秒・
/// 総予算 1.5 秒で先頭の VM が既に止まっていても、後の VM は 1 台分の予約で要求を受けて協調停止で止まる。
#[test]
fn mac4_repair5_4770_already_stopped_does_not_consume_force_reserve() {
    let dir = TempDir::new("reserve");
    let (mut a, backend, _events) = adapter(&dir);
    let b = bundle(dir.path(), "b", PLAIN);
    for id in ["a", "b"] {
        handle_ok(&mut a, create(id, &b, None));
        handle_ok(&mut a, start(id));
    }
    {
        let mut s = backend.0.borrow_mut();
        s.timeouts = Some((Duration::from_secs(1), Duration::ZERO));
        s.halted.insert(1);
        s.stops_at_poll.insert(2, 1);
    }
    assert_eq!(
        a.stop_all_within(Duration::from_millis(1_500)),
        StopAllSummary {
            stopped: 2,
            remaining: 0,
            graceful: 1,
            forced: 0,
            already_stopped: 1,
        }
    );
    let s = backend.0.borrow();
    assert_eq!(s.requested, vec![2]);
    assert!(s.forced.is_empty());
}

/// 本物のコンソールログの書き出しをハンドルに持つバックエンド（ハンドルがある間、ログは使用中になる）。
struct LoggingBackend;

impl MacosBackend for LoggingBackend {
    type Handle = ConsoleLogSink;

    fn launch(&self, spec: &VmConfigSpec, _: Duration) -> Result<ConsoleLogSink, BackendError> {
        let sink = spec.open_serial_console().expect("open console");
        Ok(sink.expect("console is configured"))
    }

    fn stop(&self, _: &ConsoleLogSink) -> Result<(), BackendError> {
        Ok(())
    }

    fn stop_timeout(&self) -> Duration {
        Duration::from_millis(100)
    }

    fn relay(&self, _: &ConsoleLogSink, _: Duration, _: &[&[u8]]) -> (RelayReport, Vec<u8>) {
        Backend::default().relay(&0, Duration::ZERO, &[])
    }
}

/// MAC-1・MAC-4・REPAIR-4（#5327）: stop ではコンソールログと世代が残り、delete（force の有無とも）は VM の
/// ハンドルを手放してから現在のログと全世代を消す。消せたときの `plugin.op` 行は `console_log_error` を持たない。
#[test]
fn mac1_mac4_repair4_5327_delete_removes_console_logs_and_stop_keeps_them() {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    let dir = TempDir::new("logs");
    let (_, _, events) = adapter(&dir);
    let sink = Rc::clone(&events);
    let mut a = MacosRuntimeAdapter::new(LoggingBackend)
        .with_guest_boot(dir.path().join("kernel"), dir.path().join("initrd"))
        .with_shares(shares(dir.path()))
        .with_console_log_dir(dir.path().join("console"))
        .with_op_sink(move |e| sink.borrow_mut().push(e.clone()));
    let b = bundle(dir.path(), "b", PLAIN);
    for (id, force) in [("plain", false), ("forced", true)] {
        // 前の起動のログと 1 世代。create の回転で `.1`・`.2` へ送られ、全 3 世代がそろう。
        let logs = dir.path().join("console").join(id);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&logs)
            .expect("log dir");
        for name in ["console.log", "console.log.1"] {
            let p = logs.join(name);
            std::fs::write(&p, name).expect("old log");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        let names = ["console.log", "console.log.1", "console.log.2"];
        handle_ok(&mut a, create(id, &b, None));
        handle_ok(&mut a, start(id));
        handle_ok(&mut a, stop(id));
        assert!(names.iter().all(|n| logs.join(n).is_file()), "{id}");

        handle_ok(
            &mut a,
            RuntimeRequest::Delete(DeleteBody { id: rid(id), force }),
        );
        let left: Vec<_> = std::fs::read_dir(&logs).expect("log dir stays").collect();
        assert!(left.is_empty(), "{id}: {left:?}");
        let line = last_line(&events);
        assert!(
            line.contains("\"op\":\"delete\",\"result\":\"ok\""),
            "{line}"
        );
        assert!(!line.contains("console_log_error"), "{line}");
    }
}

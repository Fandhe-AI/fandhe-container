//! plugin-macos の停止経路の観測（#4769。REPAIR-4・MAC-1・PLUG-1）。
//!
//! 公開 API（`MacosRuntimeAdapter`・`OpEvent`・`StopAllSummary`）だけで、`stop` の `plugin.op` 行の `stop_route` と
//! `stop_all` の `plugin.cleanup` 行の経路ごとの件数を具体値で照合する。偽バックエンドは `Vm::shutdown` の結果
//! （`ShutdownOutcome`）を `StopRoute::from_outcome` で写し、実バックエンドと同じ変換を通る。実 VM は使わない。
//! bundle が `/` 始まりのパスを要求するため unix に限る。
#![cfg(unix)]

#[allow(dead_code, reason = "共有補助のうちフレーム系は使わない")]
#[path = "support/typed.rs"]
mod typed;

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use fandhe_container_platform_macos::config::VmConfigSpec;
use fandhe_container_platform_macos::error::{PlatformError, VmError, VmOp};
use fandhe_container_platform_macos::vm::{ForceReason, ShutdownOutcome, VmState};
use fandhe_container_plugin::{RuntimeRequest, RuntimeState};
use fandhe_container_plugin_macos::adapter::{
    BackendError, MacosBackend, MacosRuntimeAdapter, OpEvent, StopAllSummary, StopRoute,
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
    /// 次の `stop_graceful` が返す `Vm::shutdown` の結果（`None` は停止済みのエラー）。
    shutdown: Option<ShutdownOutcome>,
    /// 破壊的な停止で停止済みのエラーを返すハンドル。
    halted: BTreeSet<u32>,
    next: u32,
}

#[derive(Clone, Default)]
struct Backend(Rc<RefCell<Script>>);

impl MacosBackend for Backend {
    type Handle = u32;

    fn launch(&self, _spec: &VmConfigSpec) -> Result<u32, BackendError> {
        let mut s = self.0.borrow_mut();
        s.next += 1;
        Ok(s.next)
    }

    fn stop(&self, handle: &u32) -> Result<(), BackendError> {
        if self.0.borrow().halted.contains(handle) {
            return Err(halted());
        }
        Ok(())
    }

    fn stop_graceful(&self, _handle: &u32) -> Result<StopRoute, BackendError> {
        match self.0.borrow_mut().shutdown.take() {
            Some(o) => Ok(StopRoute::from_outcome(&o)),
            None => Err(halted()),
        }
    }

    fn stop_timeout(&self) -> Duration {
        Duration::from_millis(100)
    }
}

/// 排他作成した一時ディレクトリ。Drop で削除する。
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("fc-stop-route-{tag}-{}", std::process::id()));
        std::fs::create_dir(&p).expect("create test dir");
        Self(p)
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
    let backend = Backend::default();
    let events: Events = Rc::default();
    let sink = Rc::clone(&events);
    let a = MacosRuntimeAdapter::new(backend.clone())
        .with_guest_boot(dir.path().join("kernel"), dir.path().join("initrd"))
        .with_op_sink(move |e| sink.borrow_mut().push(e.clone()));
    (a, backend, events)
}

fn handle_ok(a: &mut MacosRuntimeAdapter<Backend>, req: RuntimeRequest) {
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

/// REPAIR-4・MAC-1・PLUG-1（#4769）: stop の `plugin.op` 行は、協調停止で止まれば `graceful`、強制停止に落ちれば
/// `forced`、既に止まっていれば `already_stopped` を末尾の `stop_route` に出す。起動前の登録を外すだけの stop は
/// `stop_route` を出さず、既存の項目と順序のまま。
#[test]
fn repair4_mac1_plug1_4769_stop_op_event_carries_stop_route() {
    let dir = TempDir::new("op");
    let (mut a, backend, events) = adapter(&dir);
    let b = bundle(dir.path(), "b", PLAIN);
    let cases = [
        ("g", Some(ShutdownOutcome::GuestStopped), Some("graceful")),
        (
            "f",
            Some(ShutdownOutcome::Forced {
                reason: ForceReason::Deadline,
            }),
            Some("forced"),
        ),
        ("h", None, Some("already_stopped")),
    ];
    for (n, (id, outcome, route)) in cases.into_iter().enumerate() {
        handle_ok(&mut a, create(id, &b, None));
        handle_ok(&mut a, start(id));
        backend.0.borrow_mut().shutdown = outcome;
        assert_eq!(
            a.handle(stop(id)).expect("stop"),
            status(id, RuntimeState::Stopped, n as u64 + 1)
        );
        let route = route.expect("route");
        assert_eq!(
            last_line(&events),
            format!(
                "{{\"event\":\"plugin.op\",\"op\":\"stop\",\"result\":\"ok\",\"latency_us\":0,\"ok_total\":{},\"err_total\":0,\"stop_route\":\"{route}\"}}",
                n + 1
            )
        );
    }
    handle_ok(&mut a, create("c", &b, None));
    handle_ok(&mut a, stop("c"));
    assert_eq!(
        last_line(&events),
        "{\"event\":\"plugin.op\",\"op\":\"stop\",\"result\":\"ok\",\"latency_us\":0,\"ok_total\":4,\"err_total\":0}"
    );
    assert_eq!(events.borrow().last().expect("event").stop_route, None);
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
    // "b" のハンドル（2）は既に止まっている。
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

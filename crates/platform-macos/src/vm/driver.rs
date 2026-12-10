//! VZ 呼び出しの差し込み口（[`VmQueue`]・[`VmOps`]）と、その上で start / stop / 状態照会を進める [`Driver`]（MAC-1・REPAIR-12）。
//!
//! 本番は `sys::VmHost` / `sys::VmRef`（macOS。`vm::mac` で実装）を差し込み、試験は偽物を差し込む。
//! `Driver` は OS 非依存のため、操作の受付・完了・期限切れ・破棄時の停止の流れを Linux の `cargo test` でも通せる。

use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
#[cfg(unix)]
use std::{os::fd::OwnedFd, time::Instant};

use super::{
    AbandonOutcome, BeginOutcome, Core, ErrInfo, GRACEFUL_POLL_INTERVAL, LifecycleInput, OpTicket,
    OpTimeouts, RequestOutcome, STOPPING_SETTLE, ShutdownOutcome, VmError, VmOp, VmState,
    await_op_result, run_graceful_stop,
};
use crate::vsock;
#[cfg(unix)]
use crate::vsock::{VsockConnectError, VsockPort, VsockStream};

/// VM キュー上で 1 回実行する処理。
pub(crate) type QueueFn = Box<dyn FnOnce(&dyn VmOps) + Send>;

/// start / stop の完了通知。VM キュー上で高々 1 回、その時点の窓口とともに呼ばれる。
pub(crate) type CompletionFn = Box<dyn Fn(&dyn VmOps, Result<(), ErrInfo>) + Send>;

/// `VmOps::start` / `stop` が事前条件（`canStart` / `canStop`）を満たさず要求しなかったこと。
///
/// handler は呼ばれずに破棄される。`state_raw` はその時点の `VZVirtualMachineState` の生値。
pub(crate) struct OpRejected {
    pub(crate) state_raw: isize,
}

/// `VmOps::request_stop` の失敗（MAC-4・#2270）。
// macOS 以外では本番の `Vm` が無く、試験以外のビルドで使われないため。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) enum RequestStopError {
    /// `canRequestStop` が偽（要求できない状態。ゲストが要求を受け付けない構成を含む）。
    NotRequestable,
    /// 要求が失敗した（NSError の要約）。
    Failed(ErrInfo),
}

/// `VmOps::vsock_connect` の失敗（MAC-4・#2272）。
// 失敗を作るのは macOS の `VmRef` だけのため、他 OS では構築されない。
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) enum VsockFailure {
    /// VM に virtio-vsock デバイスが無い。
    NoDevice,
    /// 接続が失敗した（NSError の要約）。
    Failed(ErrInfo),
    /// 成功の通知だが、接続または fd が得られなかった（fd が -1・複製の失敗を含む）。
    BadDescriptor,
}

/// vsock 接続の完了通知。高々 1 回呼ばれる（ゲストが待ち受けていなければ呼ばれない）。
#[cfg(unix)]
pub(crate) type VsockFn = Box<dyn FnOnce(Result<OwnedFd, VsockFailure>) + Send>;

/// VM 専用のシリアルキュー。投入した処理は投入順に 1 つずつ、VM の窓口とともに実行される。
///
/// - 契約: 持ち主（`Driver`）の生存中に投入した処理は必ず実行される（破棄後もキューは処理を続けてよい）
pub(crate) trait VmQueue: Send + Sync {
    /// 処理を投入する。完了は待たない。
    fn run_async(&self, f: QueueFn);
}

/// VM キュー上でだけ渡される VM 操作の窓口（本番は `sys::VmRef`）。
pub(crate) trait VmOps {
    /// 現在の状態の生値（`VZVirtualMachineState`）。
    fn state_raw(&self) -> isize;
    fn can_start(&self) -> bool;
    fn can_stop(&self) -> bool;
    /// ゲストへ協調停止を要求する（完了は待たない）。
    fn request_stop(&self) -> Result<(), RequestStopError>;
    /// 起動を要求する。拒否なら `handler` は呼ばれない。
    fn start(&self, handler: CompletionFn) -> Result<(), OpRejected>;
    /// 破壊的な停止を要求する。戻り値と `handler` は `start` と同じ。
    fn stop(&self, handler: CompletionFn) -> Result<(), OpRejected>;
    /// `delay` 後に VM キュー上で `f` を実行する。
    fn run_after(&self, delay: Duration, f: QueueFn);
    /// ゲストの vsock の `port` へ接続を要求する（完了は待たない。期限は呼び出し元が持つ）。
    #[cfg(unix)]
    fn vsock_connect(&self, port: u32, handler: VsockFn);
}

/// 破棄時の停止が失敗した後、要求し直すまでの間隔（失敗直後は同じ理由で失敗しやすいため）。
const DROP_STOP_RETRY_DELAY: Duration = Duration::from_secs(1);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // 毒化しても状態機械・チケットは壊れないため、中身をそのまま使う（コールバック内で panic させない）。
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn actual_state(vm: &dyn VmOps) -> VmState {
    VmState::from_raw(vm.state_raw())
}

/// VM キュー上で `f` を実行し、結果を `timeout` まで待つ。期限切れなら `None`（`f` は後から実行され得る。REPAIR-5）。
fn run_timeout<R: Send + 'static>(
    host: &dyn VmQueue,
    timeout: Duration,
    f: impl FnOnce(&dyn VmOps) -> R + Send + 'static,
) -> Option<R> {
    let (tx, rx) = std::sync::mpsc::sync_channel::<R>(1);
    host.run_async(Box::new(move |vm| {
        let _ = tx.try_send(f(vm));
    }));
    rx.recv_timeout(timeout).ok()
}

/// 差し込んだキュー上で状態機械（`Core`）を進め、`Vm` の同期 API を実装する。
///
/// `Drop` は実行中の VM に停止を要求する（ブロックしない。失敗時は有界回数やり直す）。
// macOS 以外では本番の `Vm` が無く、試験以外のビルドで使われないため。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) struct Driver {
    host: Box<dyn VmQueue>,
    core: Arc<Mutex<Core>>,
    timeouts: OpTimeouts,
    vsock_in_flight: vsock::InFlight,
    vsock_outstanding: vsock::Outstanding,
}

// macOS 以外では本番の `Vm` が無く、試験以外のビルドで使われないため。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
impl Driver {
    /// `core` は停止通知（delegate）の中継先と共有する。
    pub(crate) fn new(
        host: Box<dyn VmQueue>,
        core: Arc<Mutex<Core>>,
        timeouts: OpTimeouts,
    ) -> Driver {
        let vsock_outstanding = lock(&core).vsock_outstanding();
        Driver {
            host,
            core,
            timeouts,
            vsock_in_flight: vsock::InFlight::default(),
            vsock_outstanding,
        }
    }

    /// ゲストの vsock の `port` へ期限つきで接続する（`Vm::connect_vsock` の本体。MAC-4・REPAIR-5）。
    ///
    /// - 枠: 呼び出しの間だけ持ち、戻るときに返す（VZ が完了の block を保持し続けても枠は減らない）
    /// - 未完了の要求: VZ へ出した要求は完了の block が呼ばれるか解放されるまで数え、上限なら VZ へ出さない
    /// - 期限: 要求の前に締め切りを決め、締め切り後にキューで実行された要求は VZ へ出さない
    /// - 実行中でなければ VZ へ要求しない。期限後に届いた接続はその場で閉じる
    #[cfg(unix)]
    pub(crate) fn connect_vsock(
        &self,
        port: VsockPort,
        timeout: Duration,
    ) -> Result<VsockStream, VsockConnectError> {
        vsock::validate_timeout(timeout)?;
        let _permit = self.vsock_in_flight.try_acquire()?;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let outstanding = self.vsock_outstanding.clone();
        let raw = port.get();
        // 待ちより先に決めるため、キュー上の判定は呼び出し元が諦める時点より遅れない。
        let deadline = Instant::now() + timeout;
        self.host.run_async(Box::new(move |vm| {
            if Instant::now() >= deadline {
                let _ = tx.try_send(Err(VsockConnectError::Timeout {
                    port: raw,
                    after: timeout,
                }));
                return;
            }
            // 実行中でない VM への接続は要求しない（VZ の振る舞いが未確認で、ObjC 例外は abort になるため）。
            if actual_state(vm) != VmState::Running {
                let _ = tx.try_send(Err(VsockConnectError::NotRunning));
                return;
            }
            let issued = match outstanding.try_issue() {
                Ok(issued) => issued,
                Err(e) => {
                    let _ = tx.try_send(Err(e));
                    return;
                }
            };
            vm.vsock_connect(
                raw,
                Box::new(move |res| {
                    // block の呼び出しか解放で未完了の数を戻す。
                    let _issued = issued;
                    let res = res.map_err(|f| match f {
                        VsockFailure::NoDevice => VsockConnectError::NoSocketDevice,
                        VsockFailure::Failed((domain, code)) => VsockConnectError::ConnectFailed {
                            port: raw,
                            domain,
                            code,
                        },
                        VsockFailure::BadDescriptor => {
                            VsockConnectError::InvalidDescriptor { port: raw }
                        }
                    });
                    // 期限後なら受け手は無く、fd はここで drop されて閉じる。
                    let _ = tx.try_send(res);
                }),
            );
        }));
        vsock::await_connect(rx, port, timeout).map(|fd| VsockStream::new(fd, port))
    }

    /// 停止を要求し（`requestStop`）、猶予の間ゲストの停止を待ち、だめなら破壊的に停止する（`Vm::shutdown`）。
    pub(crate) fn shutdown(&self) -> Result<ShutdownOutcome, VmError> {
        let started = std::time::Instant::now();
        run_graceful_stop(
            || self.request_stop(),
            |remaining| self.state_within(remaining),
            || self.run_op(VmOp::Stop),
            self.timeouts.graceful_stop(),
            // Stopping の追加待ちは状態照会 1 回分の期限までに絞る（呼び出し元の応答期限の予算に収める）。
            STOPPING_SETTLE.min(self.timeouts.state_query()),
            GRACEFUL_POLL_INTERVAL,
            || started.elapsed(),
            std::thread::sleep,
        )
    }

    /// ゲストへ停止を要求し、止まるのを待たずに返す。要求の発行は `state_query` の期限つき。
    pub(crate) fn request_stop(&self) -> RequestOutcome {
        run_timeout(&*self.host, self.timeouts.state_query(), |vm| {
            let state = actual_state(vm);
            if state == VmState::Stopped {
                return RequestOutcome::AlreadyStopped;
            }
            match vm.request_stop() {
                Ok(()) => RequestOutcome::Requested,
                Err(RequestStopError::NotRequestable) => RequestOutcome::NotRequestable(state),
                Err(RequestStopError::Failed((domain, code))) => {
                    RequestOutcome::Failed { domain, code }
                }
            }
        })
        .unwrap_or(RequestOutcome::Unresponsive)
    }

    /// 現在の状態。`state_query` の期限内に取得できなければ `Unknown(-1)`（REPAIR-5）。
    pub(crate) fn state(&self) -> VmState {
        run_timeout(&*self.host, self.timeouts.state_query(), actual_state)
            .unwrap_or(VmState::Unknown(-1))
    }

    /// `state` の照会時間を `budget` でも制限する版。決着しなければ `None`（REPAIR-5）。
    pub(crate) fn state_within(&self, budget: Duration) -> Option<VmState> {
        let limit = self
            .timeouts
            .state_query()
            .min(budget.max(Duration::from_millis(1)));
        run_timeout(&*self.host, limit, actual_state)
    }

    /// start / stop を要求し、完了（または失敗・タイムアウト）まで待つ。
    pub(crate) fn run_op(&self, op: VmOp) -> Result<(), VmError> {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Result<(), VmError>>(1);
        let core = Arc::clone(&self.core);
        let ticket = Arc::new(Mutex::new(OpTicket::Pending));
        let queue_ticket = Arc::clone(&ticket);
        self.host.run_async(Box::new(move |vm| {
            let actual = actual_state(vm);
            let allowed = match op {
                VmOp::Start => vm.can_start(),
                VmOp::Stop => vm.can_stop(),
            };
            let request = match op {
                VmOp::Start => LifecycleInput::StartRequested,
                VmOp::Stop => LifecycleInput::StopRequested,
            };
            // 受付は Core → チケットの順にロックして行い、呼び出し元の放棄（`abandon`）と直列化する。
            // VZ への要求（FFI）はロックを外してから行う。
            let generation = {
                let mut c = lock(&core);
                let mut t = lock(&queue_ticket);
                match c.begin(&mut t, request, allowed, actual) {
                    BeginOutcome::Cancelled => return,
                    BeginOutcome::Rejected(state) => {
                        let _ = tx.try_send(Err(VmError::InvalidState { op, state }));
                        return;
                    }
                    BeginOutcome::Begun(generation) => generation,
                }
            };
            let handler_core = Arc::clone(&core);
            let reject_tx = tx.clone();
            let handler: CompletionFn = Box::new(move |vm, res| {
                let outcome = res.clone().map_err(|(domain, code)| match op {
                    VmOp::Start => VmError::StartFailed { domain, code },
                    VmOp::Stop => VmError::StopFailed { domain, code },
                });
                let input = match op {
                    VmOp::Start => LifecycleInput::StartCompleted(generation, res),
                    VmOp::Stop => LifecycleInput::StopCompleted(generation, res),
                };
                let retry_drop_stop = {
                    let mut c = lock(&handler_core);
                    // 停止通知で無効化済みの操作は成功を返さず、その時点の状態に応じた InvalidState を返す。
                    let outcome = match c.complete_and_settle(generation, input, actual_state(vm)) {
                        Ok(()) => outcome,
                        Err(state) => Err(VmError::InvalidState { op, state }),
                    };
                    // 呼び出し元の放棄と直列化するため、Core のロック内で結果を送る（block しない）。
                    let _ = tx.try_send(outcome);
                    c.drop_stop_due()
                };
                // 破棄時に停止できなかった（起動途中等）VM は、この完了を機に停止を要求し直す。
                if retry_drop_stop {
                    issue_drop_stop(vm, &handler_core);
                }
            });
            let requested = match op {
                VmOp::Start => vm.start(handler),
                VmOp::Stop => vm.stop(handler),
            };
            // 受付後に要求直前の確認で拒否された（シリアルキュー上のため通常は起きない）。操作を取り消し、
            // 呼び出し元の放棄と直列化するため Core のロック内で InvalidState を返す。
            if let Err(rejected) = requested {
                let actual = VmState::from_raw(rejected.state_raw);
                let mut c = lock(&core);
                let state = c.cancel_begun(generation, actual);
                let _ = reject_tx.try_send(Err(VmError::InvalidState { op, state }));
            }
        }));
        await_op_result(&rx, op, self.timeouts.for_op(op), |error| {
            self.give_up(&ticket, &rx, error)
        })
    }

    /// 待機期限切れ・通知経路の喪失の後始末（REPAIR-5）。操作を取り消すか放棄して後続の start / stop を
    /// 受け付けられるようにし、放棄した場合は VM キュー上で実状態へ追従させる。直前に結果が確定していれば
    /// それを、なければ `error` を返す。
    fn give_up(
        &self,
        ticket: &Mutex<OpTicket>,
        rx: &Receiver<Result<(), VmError>>,
        error: VmError,
    ) -> Result<(), VmError> {
        let abandoned = {
            let mut c = lock(&self.core);
            let mut t = lock(ticket);
            let outcome = c.abandon(&mut t);
            // 結果はロック内で送られるため、ここで空なら以後この操作の結果は呼び出し元へ届かない。
            if let Ok(result) = rx.try_recv() {
                return result;
            }
            matches!(outcome, AbandonOutcome::Abandoned(_))
        };
        if abandoned {
            // キュー自体が詰まっていれば追従は後回しになるが、次の操作の受付時にも実状態へ追従する。
            let core = Arc::clone(&self.core);
            self.host
                .run_async(Box::new(move |vm| lock(&core).reconcile(actual_state(vm))));
        }
        Err(error)
    }
}

/// 破棄時の停止を VM キュー上で要求する（`Driver::drop` と、破棄後に届いた操作の完了通知から呼ばれる）。
///
/// 停止の完了・失敗は `Core::finish_drop_stop` が状態機械とイベントへ記録する。失敗して要求回数が残って
/// いれば `DROP_STOP_RETRY_DELAY` 後に VM キュー上でやり直す。停止できない状態なら破棄済みの印だけを残す。
fn issue_drop_stop(vm: &dyn VmOps, core: &Arc<Mutex<Core>>) {
    let actual = actual_state(vm);
    let can_stop = vm.can_stop();
    let Some(generation) = lock(core).request_drop_stop(can_stop, actual) else {
        return;
    };
    let handler_core = Arc::clone(core);
    let requested = vm.stop(Box::new(move |vm, res| {
        let retry = lock(&handler_core).finish_drop_stop(generation, res);
        if retry {
            let core = Arc::clone(&handler_core);
            vm.run_after(
                DROP_STOP_RETRY_DELAY,
                Box::new(move |vm| issue_drop_stop(vm, &core)),
            );
        }
    }));
    // 要求直前の確認で停止できなかった（既に止まった等）。完了通知は来ないので取り消す。
    if let Err(rejected) = requested {
        lock(core).cancel_begun(generation, VmState::from_raw(rejected.state_raw));
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        // ブロックしない: 停止要求を VM キューへ投入するだけ。キューはシリアルのため、この後に
        // キューの持ち主の破棄が投入する解放より先に実行される。
        let core = Arc::clone(&self.core);
        self.host
            .run_async(Box::new(move |vm| issue_drop_stop(vm, &core)));
    }
}

#[cfg(test)]
#[path = "driver_tests.rs"]
mod tests;

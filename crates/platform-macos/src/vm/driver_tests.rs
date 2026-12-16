//! `Driver` を偽の VM キュー・窓口で通す結合試験（MAC-1・MAC-4・REPAIR-5・REPAIR-12）。
//!
//! 偽物は VZ の振る舞いのうち `Driver` が頼る部分（シリアルキュー・`canStart` / `canStop` の拒否・
//! 完了通知が後からキュー上で届くこと・vsock の接続の完了が届かない／遅れること）だけを模す。

use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{CompletionFn, Driver, OpRejected, QueueFn, RequestStopError, VmOps, VmQueue};
use crate::vm::{
    Core, EVENT_CHANNEL_CAPACITY, LifecycleInput, OpTimeouts, ShutdownOutcome, VmError, VmEvent,
    VmOp, VmState, event_channel,
};

const STOPPED: isize = 0;
const RUNNING: isize = 1;
const STARTING: isize = 4;
const STOPPING: isize = 7;

/// 試験側から「この時点を過ぎたら来るはずのもの」を待つ上限（来なければ失敗）。
const WAIT: Duration = Duration::from_secs(10);

/// 偽の VM。状態は `VZVirtualMachineState` の生値で持つ。
struct FakeVm {
    state: Mutex<isize>,
    /// 真なら start の完了通知を `held` に溜め、試験が投入するまで届けない。
    hold_start: Mutex<bool>,
    held: Mutex<Vec<QueueFn>>,
    /// 停止要求を受けたらゲストが自ら止まる（delegate の `guestDidStopVirtualMachine:` を模す）。
    core: Arc<Mutex<Core>>,
    queue: Sender<QueueFn>,
    /// vsock の接続要求の記録（ポート）と、試験が後から届ける完了通知。
    #[cfg(unix)]
    vsock: Mutex<FakeVsock>,
}

/// 偽の vsock デバイスの振る舞い。
#[cfg(unix)]
#[derive(Default)]
struct FakeVsock {
    ports: Vec<u32>,
    /// 偽なら socketpair の一端を即座に返し、もう一端を `peers` に残す。真なら完了通知を `held` に溜める。
    hold: bool,
    peers: Vec<std::os::unix::net::UnixStream>,
    held: Vec<super::VsockFn>,
}

impl FakeVm {
    fn set(&self, raw: isize) {
        *self.state.lock().unwrap() = raw;
    }

    /// 完了通知を後からキュー上で届ける（VZ と同じく、要求の呼び出し中には呼ばない）。
    fn complete_later(self: &Arc<Self>, done: isize, handler: CompletionFn, hold: bool) {
        let fake = Arc::clone(self);
        let job: QueueFn = Box::new(move |vm| {
            fake.set(done);
            handler(vm, Ok(()));
        });
        if hold {
            self.held.lock().unwrap().push(job);
        } else {
            self.queue.send(job).unwrap();
        }
    }
}

struct FakeOps(Arc<FakeVm>);

impl VmOps for FakeOps {
    fn state_raw(&self) -> isize {
        *self.0.state.lock().unwrap()
    }
    fn can_start(&self) -> bool {
        self.state_raw() == STOPPED
    }
    fn can_stop(&self) -> bool {
        self.state_raw() == RUNNING
    }
    fn request_stop(&self) -> Result<(), RequestStopError> {
        if self.state_raw() != RUNNING {
            return Err(RequestStopError::NotRequestable);
        }
        self.0.set(STOPPED);
        self.0
            .core
            .lock()
            .unwrap()
            .apply(LifecycleInput::GuestStopped);
        Ok(())
    }
    fn start(&self, handler: CompletionFn) -> Result<(), OpRejected> {
        if !self.can_start() {
            return Err(OpRejected {
                state_raw: self.state_raw(),
            });
        }
        self.0.set(STARTING);
        let hold = *self.0.hold_start.lock().unwrap();
        self.0.complete_later(RUNNING, handler, hold);
        Ok(())
    }
    fn stop(&self, handler: CompletionFn) -> Result<(), OpRejected> {
        if !self.can_stop() {
            return Err(OpRejected {
                state_raw: self.state_raw(),
            });
        }
        self.0.set(STOPPING);
        self.0.complete_later(STOPPED, handler, false);
        Ok(())
    }
    fn run_after(&self, _delay: Duration, f: QueueFn) {
        // 偽物では遅延を省いて投入する（再要求の間隔は試験しない）。
        self.0.queue.send(f).unwrap();
    }
    #[cfg(unix)]
    fn vsock_connect(&self, port: u32, handler: super::VsockFn) {
        let mut v = self.0.vsock.lock().unwrap();
        v.ports.push(port);
        if v.hold {
            v.held.push(handler);
            return;
        }
        let (ours, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        v.peers.push(peer);
        handler(Ok(ours.into()));
    }
}

/// 偽のシリアルキュー。1 本のスレッドが投入順に実行する。
struct FakeQueue(Sender<QueueFn>);

impl VmQueue for FakeQueue {
    fn run_async(&self, f: QueueFn) {
        let _ = self.0.send(f);
    }
}

struct Harness {
    driver: Driver,
    events: Receiver<VmEvent>,
    fake: Arc<FakeVm>,
}

fn harness(timeouts: OpTimeouts) -> Harness {
    let (sink, events) = event_channel(EVENT_CHANNEL_CAPACITY);
    let core = Arc::new(Mutex::new(Core::new(sink)));
    let (tx, rx) = channel::<QueueFn>();
    let fake = Arc::new(FakeVm {
        state: Mutex::new(STOPPED),
        hold_start: Mutex::new(false),
        held: Mutex::new(Vec::new()),
        core: Arc::clone(&core),
        queue: tx.clone(),
        #[cfg(unix)]
        vsock: Mutex::new(FakeVsock::default()),
    });
    let ops = FakeOps(Arc::clone(&fake));
    // 偽 VM が送信端を持つためスレッドは試験プロセスの終了まで残る（VZ のキューも `Vm` より長く生きる）。
    std::thread::spawn(move || {
        for f in rx {
            f(&ops);
        }
    });
    Harness {
        driver: Driver::new(Box::new(FakeQueue(tx)), core, timeouts),
        events,
        fake,
    }
}

fn changed(from: VmState, to: VmState) -> VmEvent {
    VmEvent::StateChanged { from, to }
}

fn drain(rx: &Receiver<VmEvent>) -> Vec<VmEvent> {
    rx.try_iter().collect()
}

/// MAC-1・TASK-64.4: 起動 → 停止がキュー上の受付・後から届く完了通知を経て同期 API で返り、状態とイベントが揃う。
#[test]
fn mac1_driver_start_then_stop() {
    let h = harness(OpTimeouts::default());
    assert_eq!(h.driver.run_op(VmOp::Start), Ok(()));
    assert_eq!(h.driver.state(), VmState::Running);
    assert_eq!(h.driver.run_op(VmOp::Stop), Ok(()));
    assert_eq!(h.driver.state(), VmState::Stopped);
    assert_eq!(
        drain(&h.events),
        vec![
            changed(VmState::Stopped, VmState::Starting),
            changed(VmState::Starting, VmState::Running),
            changed(VmState::Running, VmState::Stopping),
            changed(VmState::Stopping, VmState::Stopped),
        ]
    );
}

/// MAC-1: `canStart` が偽なら VZ へ要求せず、その時点の状態で `InvalidState` を返す。
#[test]
fn mac1_driver_start_while_running_is_rejected() {
    let h = harness(OpTimeouts::default());
    assert_eq!(h.driver.run_op(VmOp::Start), Ok(()));
    assert_eq!(
        h.driver.run_op(VmOp::Start),
        Err(VmError::InvalidState {
            op: VmOp::Start,
            state: VmState::Running,
        })
    );
}

/// REPAIR-5・TASK-64.5: 完了通知が期限内に来なければ `Timeout`。放棄した操作の遅れた完了は状態へ反映され、
/// 後続の stop を受け付ける。
#[test]
fn repair5_driver_start_timeout_then_late_completion() {
    let short = Duration::from_millis(100);
    let h = harness(
        OpTimeouts::try_new(short, Duration::from_secs(5), Duration::from_secs(5)).unwrap(),
    );
    *h.fake.hold_start.lock().unwrap() = true;
    assert_eq!(
        h.driver.run_op(VmOp::Start),
        Err(VmError::Timeout {
            op: VmOp::Start,
            after: short,
        })
    );
    for job in h.fake.held.lock().unwrap().drain(..) {
        h.fake.queue.send(job).unwrap();
    }
    // キューはシリアルのため、照会の時点で遅れた完了は適用済み。
    assert_eq!(h.driver.state(), VmState::Running);
    assert_eq!(h.driver.run_op(VmOp::Stop), Ok(()));
    assert_eq!(h.driver.state(), VmState::Stopped);
}

/// MAC-4・#2270: ゲストが停止要求を受けて止まれば、破壊的な停止へ進まず `GuestStopped`。
#[test]
fn mac4_driver_shutdown_guest_stops() {
    let h = harness(OpTimeouts::default());
    assert_eq!(h.driver.run_op(VmOp::Start), Ok(()));
    assert_eq!(h.driver.shutdown(), Ok(ShutdownOutcome::GuestStopped));
    assert_eq!(h.driver.state(), VmState::Stopped);
    assert_eq!(h.driver.shutdown(), Ok(ShutdownOutcome::AlreadyStopped));
}

/// MAC-1: 実行中に破棄すると、ブロックせずに停止を要求し、停止の完了がイベントで届く。
#[test]
fn mac1_driver_drop_requests_stop() {
    let h = harness(OpTimeouts::default());
    assert_eq!(h.driver.run_op(VmOp::Start), Ok(()));
    drain(&h.events);
    drop(h.driver);
    assert_eq!(
        h.events.recv_timeout(WAIT),
        Ok(changed(VmState::Running, VmState::Stopping))
    );
    assert_eq!(
        h.events.recv_timeout(WAIT),
        Ok(changed(VmState::Stopping, VmState::Stopped))
    );
    assert_eq!(*h.fake.state.lock().unwrap(), STOPPED);
}

#[cfg(unix)]
mod vsock {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    use super::*;
    use crate::vm::MIN_OP_TIMEOUT;
    use crate::vsock::{
        DEFAULT_VSOCK_CONNECT_TIMEOUT, MAX_VSOCK_CONNECTS_IN_FLIGHT, VsockConnectError, VsockPort,
    };

    /// 期限切れの場面の期限。キューが期限内に要求を実行し `ports` に残るよう、負荷時の遅れより長く取る。
    const HOLD_TIMEOUT: Duration = Duration::from_secs(1);

    fn port(raw: u32) -> VsockPort {
        VsockPort::try_new(raw).unwrap()
    }

    /// MAC-4・#2272: 実行中の VM ではキュー上で接続を要求し、届いた fd が同じポートのストリームとして返る。
    #[test]
    fn mac4_driver_vsock_connect_running() {
        let h = harness(OpTimeouts::default());
        assert_eq!(h.driver.run_op(VmOp::Start), Ok(()));
        let stream = h
            .driver
            .connect_vsock(port(5000), DEFAULT_VSOCK_CONNECT_TIMEOUT)
            .unwrap();
        assert_eq!(stream.port(), port(5000));
        let mut peer = h.fake.vsock.lock().unwrap().peers.pop().unwrap();
        UnixStream::from(stream.into_owned_fd())
            .write_all(b"ping")
            .unwrap();
        let mut buf = [0u8; 4];
        peer.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        assert_eq!(h.fake.vsock.lock().unwrap().ports, vec![5000]);
    }

    /// MAC-4・#2272: 停止中の VM へは VZ に要求せず `NotRunning` を返す。
    #[test]
    fn mac4_driver_vsock_connect_stopped_is_rejected() {
        let h = harness(OpTimeouts::default());
        assert_eq!(
            h.driver
                .connect_vsock(port(5000), DEFAULT_VSOCK_CONNECT_TIMEOUT)
                .map(|_| ()),
            Err(VsockConnectError::NotRunning)
        );
        assert_eq!(h.fake.vsock.lock().unwrap().ports, Vec::<u32>::new());
    }

    /// REPAIR-5・MAC-4: 完了が届かなければ期限で `Timeout` を返し、遅れて届いた fd は閉じられて相手は EOF を読む。
    #[test]
    fn repair5_driver_vsock_timeout_then_late_fd_is_closed() {
        let h = harness(OpTimeouts::default());
        assert_eq!(h.driver.run_op(VmOp::Start), Ok(()));
        h.fake.vsock.lock().unwrap().hold = true;
        assert_eq!(
            h.driver.connect_vsock(port(5001), HOLD_TIMEOUT).map(|_| ()),
            Err(VsockConnectError::Timeout {
                port: 5001,
                after: HOLD_TIMEOUT,
            })
        );
        let handler = {
            let mut v = h.fake.vsock.lock().unwrap();
            assert_eq!(v.ports, vec![5001]);
            v.held.pop().unwrap()
        };
        let (late, mut peer) = UnixStream::pair().unwrap();
        // 相手の端が閉じた後の setsockopt は macOS で EINVAL になるため、閉じうる処理を投入する前に設定する。
        peer.set_read_timeout(Some(WAIT)).unwrap();
        h.fake
            .queue
            .send(Box::new(move |_| handler(Ok(late.into()))))
            .unwrap();
        let mut buf = [0u8; 1];
        assert_eq!(peer.read(&mut buf).unwrap(), 0);
    }

    /// 完了の block を保持させたまま期限切れを並行に上限回起こし、枠を使い切った状態にする。
    fn fill_held(h: &Harness, raw: u32) {
        h.fake.vsock.lock().unwrap().hold = true;
        let driver = &h.driver;
        std::thread::scope(|s| {
            let calls: Vec<_> = (0..MAX_VSOCK_CONNECTS_IN_FLIGHT)
                .map(|_| s.spawn(move || driver.connect_vsock(port(raw), HOLD_TIMEOUT).map(|_| ())))
                .collect();
            for call in calls {
                assert_eq!(
                    call.join().unwrap(),
                    Err(VsockConnectError::Timeout {
                        port: raw,
                        after: HOLD_TIMEOUT,
                    })
                );
            }
        });
        let v = h.fake.vsock.lock().unwrap();
        assert_eq!(v.held.len(), MAX_VSOCK_CONNECTS_IN_FLIGHT);
        assert_eq!(v.ports, vec![raw; MAX_VSOCK_CONNECTS_IN_FLIGHT]);
        assert_eq!(
            h.driver.vsock_in_flight.count(),
            MAX_VSOCK_CONNECTS_IN_FLIGHT
        );
    }

    /// REPAIR-5・MAC-4・ERR-1・#5239: VZ が完了を返さない要求は期限切れの後も枠を持ち、上限で `TooManyInFlight`。
    /// 停止・再起動でも枠は戻らず、同じ固定のエラーが続く（block の解放を確かめずに戻さない。#2282）。
    /// 溜まった block が解放されて初めて接続できる。
    #[test]
    fn repair5_5239_driver_vsock_held_blocks_keep_slots_across_stop_and_restart() {
        let h = harness(OpTimeouts::default());
        assert_eq!(h.driver.run_op(VmOp::Start), Ok(()));
        fill_held(&h, 5002);
        let too_many = || {
            let err = h
                .driver
                .connect_vsock(port(5003), DEFAULT_VSOCK_CONNECT_TIMEOUT)
                .map(|_| ())
                .unwrap_err();
            assert_eq!(err, VsockConnectError::TooManyInFlight { limit: 8 });
            assert_eq!(err.code(), "vsock.too_many_in_flight");
        };
        too_many();

        for _ in 0..2 {
            assert_eq!(h.driver.run_op(VmOp::Stop), Ok(()));
            assert_eq!(h.driver.vsock_in_flight.count(), 8);
            assert_eq!(h.driver.run_op(VmOp::Start), Ok(()));
            assert_eq!(h.driver.vsock_in_flight.count(), 8);
            too_many();
        }
        // 停止・再起動の後も VZ へ出た要求は上限の 8 件のまま（積み増していない）。
        assert_eq!(h.fake.vsock.lock().unwrap().ports.len(), 8);

        let old = {
            let mut v = h.fake.vsock.lock().unwrap();
            v.hold = false;
            std::mem::take(&mut v.held)
        };
        drop(old);
        assert_eq!(h.driver.vsock_in_flight.count(), 0);
        let stream = h
            .driver
            .connect_vsock(port(5004), DEFAULT_VSOCK_CONNECT_TIMEOUT)
            .unwrap();
        assert_eq!(stream.port(), port(5004));
    }

    /// REPAIR-5・MAC-4・#5239: 遅れた完了 1 つ・呼ばれずに解放された block 1 つで、それぞれ 1 枠戻る。
    #[test]
    fn repair5_5239_driver_vsock_late_completion_returns_one_slot() {
        let h = harness(OpTimeouts::default());
        assert_eq!(h.driver.run_op(VmOp::Start), Ok(()));
        fill_held(&h, 5005);
        let (late_handler, released) = {
            let mut v = h.fake.vsock.lock().unwrap();
            v.hold = false;
            (v.held.pop().unwrap(), v.held.pop().unwrap())
        };
        // 受け手は期限で去っているため、遅れて届いた fd は閉じられる。
        let (late, _peer) = UnixStream::pair().unwrap();
        h.fake
            .queue
            .send(Box::new(move |_| late_handler(Ok(late.into()))))
            .unwrap();
        // キューはシリアルのため、照会が返った時点で遅れた完了は処理済み。
        assert_eq!(h.driver.state(), VmState::Running);
        assert_eq!(h.driver.vsock_in_flight.count(), 7);
        drop(released);
        assert_eq!(h.driver.vsock_in_flight.count(), 6);
        let stream = h
            .driver
            .connect_vsock(port(5006), DEFAULT_VSOCK_CONNECT_TIMEOUT)
            .unwrap();
        assert_eq!(stream.port(), port(5006));
        // 結果を受け取った時点で、成功した要求の枠は返っている。
        assert_eq!(h.driver.vsock_in_flight.count(), 6);
    }

    /// REPAIR-5・MAC-4・#5239: キューが詰まると積まれた要求が期限切れの後も枠を持ち、上限で `TooManyInFlight`。
    /// 締め切り後に実行された要求は VZ へ出さず、枠を返す。
    ///
    /// 公開入口 `Vm::connect_vsock` からは VZ へ要求が出たかを観測できない（取消の API も無い）ため、
    /// 偽の VM で要求の有無を数えるこの単体試験だけが照合する（結合試験は `tests/vsock_connect.rs`）。
    #[test]
    fn repair5_5239_driver_vsock_stalled_queue_holds_slots_and_skips_late_requests() {
        let h = harness(OpTimeouts::default());
        assert_eq!(h.driver.run_op(VmOp::Start), Ok(()));
        let (release, gate) = channel::<()>();
        h.fake
            .queue
            .send(Box::new(move |_| {
                let _ = gate.recv_timeout(WAIT);
            }))
            .unwrap();
        for _ in 0..MAX_VSOCK_CONNECTS_IN_FLIGHT {
            assert_eq!(
                h.driver
                    .connect_vsock(port(5007), MIN_OP_TIMEOUT)
                    .map(|_| ()),
                Err(VsockConnectError::Timeout {
                    port: 5007,
                    after: MIN_OP_TIMEOUT,
                })
            );
        }
        // 呼び出し元は戻っており、枠を持つのは積まれた 8 個の closure。
        assert_eq!(h.driver.vsock_in_flight.count(), 8);
        assert_eq!(
            h.driver
                .connect_vsock(port(5008), DEFAULT_VSOCK_CONNECT_TIMEOUT)
                .map(|_| ()),
            Err(VsockConnectError::TooManyInFlight { limit: 8 })
        );
        release.send(()).unwrap();
        // キューはシリアルのため、照会が返った時点で積まれた要求の処理は済んでいる。
        assert_eq!(h.driver.state(), VmState::Running);
        assert_eq!(h.fake.vsock.lock().unwrap().ports, Vec::<u32>::new());
        assert_eq!(h.driver.vsock_in_flight.count(), 0);
    }
}

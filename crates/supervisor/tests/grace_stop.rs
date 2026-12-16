//! 猶予停止（stop-signal → 猶予 → 最後の手段）の結合試験（SUP-9・TASK-166.1・REPAIR-5）。
//!
//! 公開 API の `restart::stop_with_grace` を crate の外から呼び、猶予内の終了・猶予超過後の SIGKILL と回収・
//! 猶予切れ直後の終了を、送ったシグナルと待った秒数の具体値で照合する。
//! 対象は本番の起動ハンドル（core の `ContainerChildProcess`）の回収の契約を写した模擬で、時計を持たない
//! （`wait` は渡された期限と終了までの時間を比べて答える。固定の sleep なし）。終了済みの子への送信は
//! 回収して `FailedPrecondition`、回収後の `wait` は記録した終了状態を返す。OS に依らず既定のテスト集合で動く。

use std::num::NonZeroU32;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use fandhe_container_core::oci_runtime::{LaunchedProcess, ProcessExit};
use fandhe_container_core::traits::{ErrorCode, Signal, TraitError};
use fandhe_container_supervisor::restart::{
    FORCED_STOP_WAIT, GraceStopOutcome, sigkill_last_resort, stop_with_grace,
};

/// 回収の状態（本番の `ReapState` の写し）。
#[derive(Clone, Copy)]
enum Reap {
    Running,
    /// 終わったが未回収（ゾンビ）。
    Exited(ProcessExit),
    Reaped(ProcessExit),
}

struct Child {
    /// stop-signal から終了までの時間。`None` は stop-signal を無視する。
    exits_after_stop: Option<Duration>,
    state: Mutex<Reap>,
    stop_sent: Mutex<bool>,
    sent: Mutex<Vec<u8>>,
    waits: Mutex<Vec<Duration>>,
}

impl Child {
    fn new(exits_after_stop: Option<Duration>) -> Self {
        Self {
            exits_after_stop,
            state: Mutex::new(Reap::Running),
            stop_sent: Mutex::new(false),
            sent: Mutex::new(Vec::new()),
            waits: Mutex::new(Vec::new()),
        }
    }

    /// 子が自分で終わる（送信や待ちとは別の時機）。
    fn exit_now(&self, exit: ProcessExit) {
        let mut st = self.state.lock().unwrap();
        if matches!(*st, Reap::Running) {
            *st = Reap::Exited(exit);
        }
    }

    fn sent(&self) -> Vec<u8> {
        self.sent.lock().unwrap().clone()
    }

    fn waits(&self) -> Vec<Duration> {
        self.waits.lock().unwrap().clone()
    }
}

impl LaunchedProcess for Child {
    fn pid(&self) -> NonZeroU32 {
        NonZeroU32::new(4242).unwrap()
    }

    fn wait(&self, timeout: Duration) -> Result<Option<ProcessExit>, TraitError> {
        self.waits.lock().unwrap().push(timeout);
        let mut st = self.state.lock().unwrap();
        match *st {
            Reap::Exited(e) | Reap::Reaped(e) => {
                *st = Reap::Reaped(e);
                Ok(Some(e))
            }
            Reap::Running => {
                let exits = *self.stop_sent.lock().unwrap()
                    && self.exits_after_stop.is_some_and(|d| d <= timeout);
                if !exits {
                    return Ok(None);
                }
                let e = ProcessExit::Signaled(15);
                *st = Reap::Reaped(e);
                Ok(Some(e))
            }
        }
    }

    fn terminate(&self, _: Duration) -> Result<(), TraitError> {
        unreachable!("stop_with_grace does not terminate")
    }

    /// 本番と同じく、終了済み（未回収を含む）の子へは送らず、回収して `FailedPrecondition` を返す。
    fn signal(&self, signal: Signal, _: Instant) -> Result<(), TraitError> {
        let mut st = self.state.lock().unwrap();
        if let Reap::Exited(e) | Reap::Reaped(e) = *st {
            *st = Reap::Reaped(e);
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "the container process has already exited",
            ));
        }
        self.sent.lock().unwrap().push(signal.as_u8());
        if signal == Signal::SIGKILL {
            *st = Reap::Exited(ProcessExit::Signaled(9));
        } else {
            *self.stop_sent.lock().unwrap() = true;
        }
        Ok(())
    }
}

const GRACE: Duration = Duration::from_secs(10);

/// SUP-9: 猶予 10 秒のうち 3 秒で終われば、SIGTERM だけを送り 10 秒の待ち 1 回で `Exited` を返す。
#[test]
fn sup9_exit_within_grace() {
    let child = Child::new(Some(Duration::from_secs(3)));
    let out = stop_with_grace(&child, Signal::SIGTERM, GRACE, sigkill_last_resort);
    assert_eq!(
        out.unwrap(),
        GraceStopOutcome::Exited(ProcessExit::Signaled(15))
    );
    assert_eq!(child.sent(), [15]);
    assert_eq!(child.waits(), [GRACE]);
}

/// SUP-9: SIGTERM を無視する子は、猶予 10 秒の後に SIGKILL を受け、5 秒の上限の待ちで回収される。
#[test]
fn sup9_grace_exceeded_kills_and_reaps() {
    let child = Child::new(None);
    let out = stop_with_grace(&child, Signal::SIGTERM, GRACE, sigkill_last_resort);
    assert_eq!(
        out.unwrap(),
        GraceStopOutcome::Forced(ProcessExit::Signaled(9))
    );
    assert_eq!(child.sent(), [15, 9]);
    assert_eq!(FORCED_STOP_WAIT, Duration::from_secs(5));
    assert_eq!(child.waits(), [GRACE, FORCED_STOP_WAIT]);
}

/// SUP-9: 猶予切れの直後（SIGKILL の前）に終わった子は、SIGKILL が届かなくてもエラーにせず `Exited` を返す。
#[test]
fn sup9_exit_right_after_grace_is_exited() {
    let child = Child::new(None);
    let out = stop_with_grace(&child, Signal::SIGTERM, GRACE, |t, d| {
        child.exit_now(ProcessExit::Exited(0));
        sigkill_last_resort(t, d)
    });
    assert_eq!(
        out.unwrap(),
        GraceStopOutcome::Exited(ProcessExit::Exited(0))
    );
    assert_eq!(child.sent(), [15]);
    assert_eq!(child.waits(), [GRACE, Duration::ZERO]);
}

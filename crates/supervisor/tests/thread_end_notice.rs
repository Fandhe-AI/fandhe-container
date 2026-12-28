//! supervisor がスレッドの終わりを知らせで待つことの結合試験（CORE-10・SUP-1・SEC-4・REPAIR-5・#6016）。
//!
//! 公開の口 `SeccompNotifyHub::finish`（supervisor の全終了経路が呼ぶ）を偽の供給元で通す。内部の待ちの部品
//! `NotifiedThread` は起動時の孤児の走査（SUP-8）と共有で、そちらの期限・再度の待ち・panic は `src/init.rs` の
//! 単体試験が、本番バイナリでの走査は `supervisor_bin_real` のシナリオ L が照合する。3 OS の既定集合で動く。

use std::sync::mpsc::{Receiver, SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fandhe_container_core::audit_log::{AuditRecord, AuditSink};
use fandhe_container_core::traits::{ContainerId, TraitError};
use fandhe_container_supervisor::seccomp_notify::{
    CounterSnapshot, Notified, NotifyConfig, NotifySource, Ready, Responded, SeccompNotifyHub,
    SourceError,
};

/// 何も拒否が起きないので、呼ばれない記録先。
struct NoRecords;

impl AuditSink for NoRecords {
    fn record(&self, _: &AuditRecord) -> Result<(), TraitError> {
        panic!("no notification was sent");
    }
}

/// `release` が届くまで `wait` から戻らない供給元。戻る前に 1 ms 回る（`finish` が先に待ち始めるだけの間）。
struct Gated {
    release: Mutex<Receiver<()>>,
    /// `finish` の停止の合図をつなぐ先（`None` なら合図を無視する、応答しない供給元）。
    waker: Option<SyncSender<()>>,
    /// `wait` に入ると 1 件届き、listener のスレッドが終わって供給元が破棄されると閉じる。
    listener: SyncSender<()>,
}

impl NotifySource for Gated {
    type Id = u64;

    fn wait(&self, _: Duration) -> Result<Ready, SourceError> {
        let _ = self.listener.try_send(());
        let _ = self.release.lock().unwrap().recv();
        let end = Instant::now() + Duration::from_millis(1);
        while Instant::now() < end {
            std::hint::spin_loop();
        }
        Ok(Ready::Idle)
    }

    fn waker(&self) -> Option<Box<dyn Fn() + Send>> {
        let tx = self.waker.clone();
        Some(Box::new(move || {
            if let Some(tx) = &tx {
                let _ = tx.try_send(());
            }
        }))
    }

    fn receive(&self) -> Result<Option<(u64, Notified)>, SourceError> {
        Ok(None)
    }

    fn is_pending(&self, _: u64) -> Result<bool, SourceError> {
        Ok(false)
    }

    fn deny_eperm(&self, _: u64) -> Result<Responded, SourceError> {
        Ok(Responded::TargetGone)
    }
}

/// listener が `wait` に入るまで待って返す（先に `finish` すると、listener は `wait` を呼ばずに終わる）。
fn attached(source: Gated, listener: &Receiver<()>) -> SeccompNotifyHub {
    let id = ContainerId::new("web-1").unwrap();
    let hub = SeccompNotifyHub::new(Arc::new(NoRecords), id, NotifyConfig::default());
    hub.attach_with(source, Box::new(Some)).unwrap();
    assert_eq!(listener.recv_timeout(Duration::from_secs(10)), Ok(()));
    hub
}

/// 呼び出しスレッドがこれまでに眠った回数。
#[cfg(target_os = "linux")]
fn sleeps() -> u64 {
    std::fs::read_to_string("/proc/thread-self/status")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("voluntary_ctxt_switches:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap()
}

/// CORE-10・SUP-1: 停止の合図ですぐ終わる 2 本を、一定間隔（5 ms）眠り切らずに回収して戻る。
/// 混んだ機械では 1 回ごとの時間が延びるので、いちばん短い回で見る（眠り切る実装は、待った回が 5 ms 以上かかる）。
#[test]
fn core10_sup1_6016_finish_returns_as_soon_as_the_threads_end() {
    let fastest = (0..20)
        .map(|_| {
            let (tx, rx) = sync_channel(1);
            let (listener, ended) = sync_channel(1);
            let hub = attached(
                Gated {
                    release: Mutex::new(rx),
                    waker: Some(tx),
                    listener,
                },
                &ended,
            );
            let start = Instant::now();
            let counts = hub.finish(Duration::from_secs(10));
            let took = start.elapsed();
            assert_eq!(counts, Some(CounterSnapshot::default()));
            // 戻った時点で listener は終わり、供給元（本番では listener の fd）は閉じている。
            assert_eq!(
                ended.try_recv(),
                Err(std::sync::mpsc::TryRecvError::Disconnected)
            );
            took
        })
        .min()
        .unwrap();
    assert!(fastest < Duration::from_millis(5), "{fastest:?}");
}

/// REPAIR-5・SEC-4: listener が終わらなければ、期限と recorder の猶予（50 ms）で戻り、待つ間に一定間隔で起きない。
/// 残したスレッドは止めず、後で終われば供給元を閉じる。
#[test]
fn repair5_sec4_6016_finish_gives_up_at_the_deadline_without_polling() {
    let (release, rx) = channel();
    let (listener, ended) = sync_channel(1);
    let hub = attached(
        Gated {
            release: Mutex::new(rx),
            waker: None,
            listener,
        },
        &ended,
    );
    let expected = Duration::from_millis(500 + 50);
    #[cfg(target_os = "linux")]
    let before = sleeps();
    let start = Instant::now();
    let counts = hub.finish(Duration::from_millis(500));
    let took = start.elapsed();
    // 5 ms ごとの見直しなら約 110 回眠る。
    #[cfg(target_os = "linux")]
    {
        let slept = sleeps() - before;
        assert!(slept < 30, "slept {slept} times");
    }
    assert_eq!(counts, Some(CounterSnapshot::default()));
    assert!(took >= expected, "{took:?}");
    assert!(took < expected + Duration::from_secs(2), "{took:?}");
    assert!(!hub.is_attached());
    assert_eq!(
        ended.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Empty),
        "the listener must still be waiting"
    );
    release.send(()).unwrap();
    assert_eq!(
        ended.recv_timeout(Duration::from_secs(10)),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
    );
}

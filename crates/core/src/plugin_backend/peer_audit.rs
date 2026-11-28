//! peer 認証の拒否を監査の記録先（`AuditSink`）へ 1 件ずつ書く observer（W5・#4689。PLUG-12・SEC-4・
//! REPAIR-4・REPAIR-5）。
//!
//! 設計は docs/design/plugin-backend-wiring.md 4.7（2026-11-13 に #2232 でオーナー承認）。フック
//! （[`PeerAuthObserver::on_rejection`]）はブロックする I/O をしない契約のため、拒否は有界のバッファに
//! 型つきの [`AuditRecord`] として積み（時刻と自 pid の読み取りだけ）、呼び出しが戻った後の
//! [`AuditPeerAuthObserver::flush`] で sink へ書く。呼び出し元は [`super::SessionExchange`]（往復の後）と
//! [`super::open_backend_runtime`]（`PluginSession::start` の後）。文字列の `drain_lines` を読み直さない点は
//! plugin-cri の `PeerAuditForwarder`（#2484）と同じ。
//!
//! - 記録は層 `plugin_peer`・理由は閉じた語彙（`plugin_peer_uid_mismatch` 等）・パスは socket。socket の
//!   パスは監査の記録にだけ載り、呼び出し側のエラー値・CLI の出力には出ない
//! - バッファの容量は 1 回の受付が出しうる最大件数（`UDS_ACCEPT_PEER_REJECTION_LIMIT` + 1）。新しい数値は
//!   持たない。あふれ・記録を組み立てられない拒否は欠落として数え、黙って捨てない。ためたまま（下の
//!   `held`）の記録は次の受付の分と容量を分け合うため、その間に出た拒否はあふれうる（欠落として数える）
//! - sink の失敗は再送しない（再送すると書けていた場合に 1 拒否 1 件を破る。audit-delivery.md）。成否と
//!   所要時間は [`PEER_AUDIT_OP_NAMES`] の名前で `OpRecorder` へ残す。両経路の失敗の stderr 通知は本番の
//!   `FileAuditSink` が 1 回だけ出す（`AuditSink` の契約。呼び出し側は出さない）
//! - 期限は新しい数値を持たない（`record` の待ちの上限は sink 側の既定のまま）。`flush` は往復の中で
//!   呼ばれるため、往復の所要時間には最大で容量の件数分の `record` の待ちが足される
//! - 本番の `FileAuditSink` は記録ごとに fork した子で書くため、呼び出し元が単一スレッドでないと代替経路へ
//!   回る（`FileAuditSink` の前提。本 observer はスレッドを作らない）。そこで `flush` は、プロセスのスレッド数が
//!   observer を作った時点の数以下へ戻ったこと（往復の stderr 読み取りスレッドが数から消えたこと）を
//!   `NOTIFY_THREAD_EXIT_WAIT` まで待って確かめてから sink へ渡す。戻らなければ渡さずにためたまま残し
//!   （`plugin_peer_audit_held`）、次の `flush` で渡す。drop は最後の機会なので、戻らなくても sink へ渡す
//!   （sink が多スレッドを検出して代替経路へ回し、両経路の失敗は `plugin_peer_audit` の失敗と sink の
//!   stderr の通知に残る）。数えられない OS では確かめずに渡す（#4689 のレビュー）
//!
//! `consecutive_rejections`・`backoff_ms` は記録に載せない。`AuditEvent::PluginPeer` が path と理由だけを
//! 持つため（CRI の経路 #2484 と同じ）で、都度起動の受付ではどちらも常に `None`。

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fandhe_container_plugin::transport::UDS_ACCEPT_PEER_REJECTION_LIMIT;
use fandhe_container_plugin::{PeerAuthObserver, PeerAuthRejectReason, PeerAuthRejection};

use crate::audit_log::{
    AuditRecord, AuditSink, AuditTimestamp, PluginPeerRejection, current_pid, current_threads,
    threads_settled_to,
};
use crate::observability::{OpName, OpOutcome, OpRecorder};

/// 1 回の受付が出しうる拒否の最大件数（上限 + 打ち切りの 1 件）。flush までにためる上限。
const PENDING_CAPACITY: usize = UDS_ACCEPT_PEER_REJECTION_LIMIT as usize + 1;

const RECORD_OP_NAME: &str = "plugin_peer_audit";
const DROPPED_OP_NAME: &str = "plugin_peer_audit_dropped";
const HELD_OP_NAME: &str = "plugin_peer_audit_held";

/// [`AuditPeerAuthObserver::flush`] が記録器へ書く操作名の全部（REPAIR-4）。
///
/// 先頭の `plugin_peer_audit` が sink への 1 件ごとの成功 / 失敗と所要時間、`plugin_peer_audit_dropped` が
/// sink へ渡せなかった拒否（バッファのあふれ・記録の組み立ての失敗）1 件ごとの
/// 失敗（所要時間 0）、`plugin_peer_audit_held` がスレッド数が戻らず渡さずにためた記録の 1 件ごとの失敗
/// （所要時間 0。flush のたびに数える）。
pub const PEER_AUDIT_OP_NAMES: &[&str] = &[RECORD_OP_NAME, DROPPED_OP_NAME, HELD_OP_NAME];

/// peer 認証の拒否を [`AuditSink`] へ 1 件ずつ記録する observer（モジュール doc 参照）。
pub struct AuditPeerAuthObserver {
    sink: Arc<dyn AuditSink>,
    recorder: Arc<OpRecorder>,
    pending: Vec<AuditRecord>,
    dropped: u32,
    /// 作った時点のスレッド数（数えられなければ `None` で、配送の前に確かめない）。
    baseline: Option<u64>,
    threads: fn() -> Option<u64>,
}

impl std::fmt::Debug for AuditPeerAuthObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditPeerAuthObserver")
            .field("pending", &self.pending.len())
            .field("dropped", &self.dropped)
            .finish_non_exhaustive()
    }
}

/// [`AuditPeerAuthObserver::flush`] 1 回の結果（件数だけ。パスは載せない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerAuditFlush {
    /// sink が受け付けた件数。
    pub recorded: u32,
    /// sink が `Err` を返した件数（再送しない）。
    pub failed: u32,
    /// sink へ渡せなかった件数（バッファのあふれ・記録の組み立ての失敗）。
    pub dropped: u32,
    /// スレッド数が戻らず、sink へ渡さずにためたままの件数（次の `flush` で渡す）。
    pub held: u32,
}

impl AuditPeerAuthObserver {
    /// 記録先と記録器を受け取る。バッファは容量ぶんを先に確保し、フックの中で伸ばさない。
    ///
    /// 呼び出しプロセスのスレッド数をここで読み、`flush` の配送の基準にする（モジュール doc）。
    pub fn new(sink: Arc<dyn AuditSink>, recorder: Arc<OpRecorder>) -> Self {
        Self::with_threads(sink, recorder, current_threads)
    }

    fn with_threads(
        sink: Arc<dyn AuditSink>,
        recorder: Arc<OpRecorder>,
        threads: fn() -> Option<u64>,
    ) -> Self {
        Self {
            sink,
            recorder,
            pending: Vec::with_capacity(PENDING_CAPACITY),
            dropped: 0,
            baseline: threads(),
            threads,
        }
    }

    /// 拒否 1 件を記録としてためる（I/O をしない）。[`PeerAuthObserver::on_rejection`] の本体で、
    /// `PeerAuthRejection` を crate の外で組み立てられない試験もここから入れる。
    pub fn buffer_rejection(&mut self, reason: PeerAuthRejectReason, socket_path: &Path) {
        let (Ok(ts), Ok(pid)) = (AuditTimestamp::now(), current_pid()) else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        if self.pending.len() >= PENDING_CAPACITY {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.pending.push(AuditRecord::new(
            ts,
            pid,
            peer_rejection(reason).audit_event(socket_path),
        ));
    }

    /// ためた記録を sink へ 1 件ずつ書き、成否と所要時間を記録器へ残す。フックの外で呼ぶ。
    ///
    /// スレッド数が作った時点の数以下へ戻らなければ sink を呼ばず、記録はためたまま残す（`held`）。
    pub fn flush(&mut self) -> PeerAuditFlush {
        self.flush_with(true)
    }

    /// [`Self::flush`] の本体。`gate` が偽なら（drop の最後の機会）スレッド数を確かめずに渡す。
    fn flush_with(&mut self, gate: bool) -> PeerAuditFlush {
        let mut out = PeerAuditFlush::default();
        if gate
            && !self.pending.is_empty()
            && let Some(baseline) = self.baseline
            && !threads_settled_to(baseline, self.threads)
        {
            out.held = u32::try_from(self.pending.len()).unwrap_or(u32::MAX);
            record_failures(&self.recorder, HELD_OP_NAME, out.held);
        }
        let deliver = if out.held == 0 { self.pending.len() } else { 0 };
        let record_name = OpName::new(RECORD_OP_NAME).ok();
        for record in self.pending.drain(..deliver) {
            let started = Instant::now();
            let outcome = match self.sink.record(&record) {
                Ok(()) => {
                    out.recorded = out.recorded.saturating_add(1);
                    OpOutcome::Success
                }
                Err(_) => {
                    out.failed = out.failed.saturating_add(1);
                    OpOutcome::Failure
                }
            };
            if let Some(name) = &record_name {
                let _ = self.recorder.record(name, outcome, started.elapsed());
            }
        }
        out.dropped = std::mem::take(&mut self.dropped);
        record_failures(&self.recorder, DROPPED_OP_NAME, out.dropped);
        out
    }
}

/// `name` の失敗を所要時間 0 で `n` 件記録する（sink を呼ばなかった件数）。
fn record_failures(recorder: &OpRecorder, name: &str, n: u32) {
    if let Ok(name) = OpName::new(name) {
        for _ in 0..n {
            let _ = recorder.record(&name, OpOutcome::Failure, Duration::ZERO);
        }
    }
}

impl PeerAuthObserver for AuditPeerAuthObserver {
    fn on_rejection(&mut self, event: &PeerAuthRejection<'_>) {
        self.buffer_rejection(event.reason, event.socket_path);
    }
}

impl Drop for AuditPeerAuthObserver {
    /// 往復の途中の panic などで flush されずに残った記録も書く（黙って捨てない）。スレッド数が戻らず
    /// ためたままの記録も、最後の機会として sink へ渡す。
    fn drop(&mut self) {
        let _ = self.flush();
        if !self.pending.is_empty() {
            let _ = self.flush_with(false);
        }
    }
}

/// plugin 側の拒否理由を core の閉じた語彙へ写す。将来 plugin 側に足される値は `Unknown` として記録する
/// （plugin-cri の `telemetry::plugin_peer_rejection` と同じ表）。
fn peer_rejection(reason: PeerAuthRejectReason) -> PluginPeerRejection {
    match reason {
        PeerAuthRejectReason::UidMismatch => PluginPeerRejection::PeerUidMismatch,
        PeerAuthRejectReason::PeerUidUnavailable => PluginPeerRejection::PeerUidUnavailable,
        PeerAuthRejectReason::PidMismatch => PluginPeerRejection::PeerPidMismatch,
        PeerAuthRejectReason::PeerPidUnavailable => PluginPeerRejection::PeerPidUnavailable,
        _ => PluginPeerRejection::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex;

    use super::*;
    use crate::audit_log::AuditEvent;
    use crate::traits::{ErrorCode, TraitError};

    /// 受け取った記録を残し、`fail` が真なら `Err` を返す記録先。
    #[derive(Default)]
    struct Collect {
        fail: bool,
        records: Mutex<Vec<AuditRecord>>,
    }

    impl AuditSink for Collect {
        fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
            if self.fail {
                return Err(TraitError::new(ErrorCode::Unavailable, "sink failed"));
            }
            self.records
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(record.clone());
            Ok(())
        }
    }

    fn observer(fail: bool) -> (AuditPeerAuthObserver, Arc<Collect>, Arc<OpRecorder>) {
        let sink = Arc::new(Collect {
            fail,
            ..Collect::default()
        });
        let recorder = Arc::new(OpRecorder::new());
        // libtest は他の試験のスレッドで数が揺れるため、スレッド数は固定値にする。
        let obs =
            AuditPeerAuthObserver::with_threads(sink.clone(), Arc::clone(&recorder), || Some(1));
        (obs, sink, recorder)
    }

    fn counts(recorder: &OpRecorder, name: &str) -> Option<(u64, u64)> {
        recorder
            .snapshot_op(&OpName::new(name).expect("name"))
            .map(|s| (s.success(), s.failure()))
    }

    /// 記録の (理由, パス) の一覧。
    fn reasons(sink: &Collect) -> Vec<(String, PathBuf)> {
        sink.records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|r| match r.event() {
                AuditEvent::PluginPeer { path, reason } => {
                    (reason.as_str().to_owned(), path.as_path().to_path_buf())
                }
                other => panic!("unexpected event: {other:?}"),
            })
            .collect()
    }

    /// PLUG-12・SEC-4・#4689: 拒否 1 件につき記録 1 件。理由は閉じた語彙へ写り、パスは socket。flush まで
    /// sink へは書かない。
    #[test]
    fn sec4_4689_one_record_per_rejection_after_flush() {
        let (mut obs, sink, recorder) = observer(false);
        let p = Path::new("/run/user/1000/fandhe/p.sock");
        obs.buffer_rejection(PeerAuthRejectReason::UidMismatch, p);
        obs.buffer_rejection(PeerAuthRejectReason::PidMismatch, p);
        obs.buffer_rejection(PeerAuthRejectReason::PeerUidUnavailable, p);
        obs.buffer_rejection(PeerAuthRejectReason::PeerPidUnavailable, p);
        assert!(reasons(&sink).is_empty());
        let out = obs.flush();
        assert_eq!(
            out,
            PeerAuditFlush {
                recorded: 4,
                failed: 0,
                dropped: 0,
                held: 0
            }
        );
        let want: Vec<_> = [
            "plugin_peer_uid_mismatch",
            "plugin_peer_pid_mismatch",
            "plugin_peer_uid_unavailable",
            "plugin_peer_pid_unavailable",
        ]
        .iter()
        .map(|r| ((*r).to_owned(), p.to_path_buf()))
        .collect();
        assert_eq!(reasons(&sink), want);
        assert_eq!(counts(&recorder, RECORD_OP_NAME), Some((4, 0)));
        assert_eq!(counts(&recorder, DROPPED_OP_NAME), None);
        // 2 回目は空。
        assert_eq!(obs.flush(), PeerAuditFlush::default());
    }

    /// PLUG-12・SEC-4・#4689: 上限ちょうど（16 件）と上限 + 1（17 件）はすべて記録し、容量を超えた分は
    /// 欠落として数える（黙って捨てない）。
    #[test]
    fn sec4_4689_limit_and_limit_plus_one_are_all_recorded() {
        let p = Path::new("/tmp/p.sock");
        for n in [
            UDS_ACCEPT_PEER_REJECTION_LIMIT,
            UDS_ACCEPT_PEER_REJECTION_LIMIT + 1,
        ] {
            let (mut obs, sink, _) = observer(false);
            for _ in 0..n {
                obs.buffer_rejection(PeerAuthRejectReason::PidMismatch, p);
            }
            assert_eq!(
                obs.flush(),
                PeerAuditFlush {
                    recorded: n,
                    failed: 0,
                    dropped: 0,
                    held: 0
                },
                "n={n}"
            );
            assert_eq!(reasons(&sink).len(), n as usize);
        }
        assert_eq!(UDS_ACCEPT_PEER_REJECTION_LIMIT, 16);
        let (mut obs, sink, recorder) = observer(false);
        for _ in 0..UDS_ACCEPT_PEER_REJECTION_LIMIT + 3 {
            obs.buffer_rejection(PeerAuthRejectReason::PidMismatch, p);
        }
        assert_eq!(
            obs.flush(),
            PeerAuditFlush {
                recorded: 17,
                failed: 0,
                dropped: 2,
                held: 0
            }
        );
        assert_eq!(reasons(&sink).len(), 17);
        assert_eq!(counts(&recorder, DROPPED_OP_NAME), Some((0, 2)));
    }

    /// SEC-4・REPAIR-4・#4689: sink の失敗は再送せず、固定の操作名の失敗として件数が残る。
    #[test]
    fn sec4_4689_sink_failure_is_counted_under_fixed_name() {
        let (mut obs, _sink, recorder) = observer(true);
        obs.buffer_rejection(PeerAuthRejectReason::UidMismatch, Path::new("/tmp/p.sock"));
        obs.buffer_rejection(PeerAuthRejectReason::UidMismatch, Path::new("/tmp/p.sock"));
        assert_eq!(
            obs.flush(),
            PeerAuditFlush {
                recorded: 0,
                failed: 2,
                dropped: 0,
                held: 0
            }
        );
        assert_eq!(counts(&recorder, RECORD_OP_NAME), Some((0, 2)));
        assert_eq!(obs.flush(), PeerAuditFlush::default());
        for n in PEER_AUDIT_OP_NAMES {
            assert!(OpName::new(*n).is_ok(), "{n}");
        }
    }

    /// SEC-4・#4689: flush されずに drop された記録も sink へ書く。
    #[test]
    fn sec4_4689_drop_flushes_pending_records() {
        let (mut obs, sink, _) = observer(false);
        obs.buffer_rejection(PeerAuthRejectReason::UidMismatch, Path::new("/tmp/p.sock"));
        drop(obs);
        assert_eq!(reasons(&sink).len(), 1);
    }

    /// 試験 `sec4_4689_records_are_held_while_a_thread_lingers` だけが使うスレッド数。
    static THREADS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

    fn lingering_threads() -> Option<u64> {
        Some(THREADS.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// SEC-4・REPAIR-5・#4689: スレッド数が作った時点より多いまま（stderr 読み取りスレッドが残っている）なら
    /// sink を呼ばずにためたまま残し、戻った後の flush で全件渡す。drop まで戻らなくても sink へ渡す。
    #[test]
    fn sec4_4689_records_are_held_while_a_thread_lingers() {
        use std::sync::atomic::Ordering::SeqCst;
        let p = Path::new("/tmp/p.sock");
        let sink = Arc::new(Collect::default());
        let recorder = Arc::new(OpRecorder::new());
        THREADS.store(1, SeqCst);
        let mut obs = AuditPeerAuthObserver::with_threads(
            sink.clone(),
            Arc::clone(&recorder),
            lingering_threads,
        );
        obs.buffer_rejection(PeerAuthRejectReason::PidMismatch, p);
        obs.buffer_rejection(PeerAuthRejectReason::PidMismatch, p);
        THREADS.store(2, SeqCst);
        let held = PeerAuditFlush {
            held: 2,
            ..PeerAuditFlush::default()
        };
        assert_eq!(obs.flush(), held);
        assert!(reasons(&sink).is_empty());
        assert_eq!(counts(&recorder, HELD_OP_NAME), Some((0, 2)));
        THREADS.store(1, SeqCst);
        let delivered = PeerAuditFlush {
            recorded: 2,
            ..PeerAuditFlush::default()
        };
        assert_eq!(obs.flush(), delivered);
        assert_eq!(reasons(&sink).len(), 2);
        assert_eq!(counts(&recorder, RECORD_OP_NAME), Some((2, 0)));

        // drop は最後の機会なので、戻らなくても sink へ渡す（捨てない）。
        obs.buffer_rejection(PeerAuthRejectReason::UidMismatch, p);
        THREADS.store(2, SeqCst);
        drop(obs);
        assert_eq!(reasons(&sink).len(), 3);
        assert_eq!(counts(&recorder, HELD_OP_NAME), Some((0, 3)));
        assert_eq!(counts(&recorder, RECORD_OP_NAME), Some((3, 0)));
        assert_eq!(counts(&recorder, DROPPED_OP_NAME), None);
    }
}

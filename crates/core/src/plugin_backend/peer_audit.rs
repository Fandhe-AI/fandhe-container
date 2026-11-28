//! peer 認証の拒否を監査の記録先（`AuditSink`）へ 1 件ずつ書く observer（W5・#4689。PLUG-12・SEC-4・
//! REPAIR-4・REPAIR-5）。
//!
//! 設計は docs/design/plugin-backend-wiring.md 4.7（2026-11-13 に #2232 でオーナー承認）。フック
//! （[`PeerAuthObserver::on_rejection`]）はブロックする I/O をしない契約のため、拒否は有界のバッファに
//! 型つきの [`AuditRecord`] として積み（時刻と自 pid の読み取りだけ）、呼び出しが戻った後の
//! [`AuditPeerAuthObserver::flush`] で sink へ書く。呼び出し元は [`super::SessionExchange`]（往復の前と後。
//! 都度起動の `PluginSession::start` は受付をしないため拒否を生まない）。文字列の `drain_lines` を読み直さない点は
//! plugin-cri の `PeerAuditForwarder`（#2484）と同じ。
//!
//! - 記録は層 `plugin_peer`・理由は閉じた語彙（`plugin_peer_uid_mismatch` 等）・パスは socket。socket の
//!   パスは監査の記録にだけ載り、呼び出し側のエラー値・CLI の出力には出ない
//! - バッファの容量は 1 回の受付が出しうる最大件数（`UDS_ACCEPT_PEER_REJECTION_LIMIT` + 1）。新しい数値は
//!   持たない。あふれ・記録を組み立てられない拒否は欠落として数え、黙って捨てない
//! - sink の失敗は再送しない（再送すると書けていた場合に 1 拒否 1 件を破る。audit-delivery.md）。成否と
//!   所要時間は [`PEER_AUDIT_OP_NAMES`] の名前で `OpRecorder` へ残す。両経路の失敗の stderr 通知は本番の
//!   `FileAuditSink` が 1 回だけ出す（`AuditSink` の契約。呼び出し側は出さない）
//! - 期限は新しい数値を持たない（`record` の待ちの上限は sink 側の既定のまま）。`flush` は往復の中で
//!   呼ばれるため、往復の所要時間には最大で容量の件数分の `record` の待ちが足される
//! - 本番の記録先に書けない間は、新しい拒否が生まれる操作をしない（#4689 の数え直し）。本番の
//!   `FileAuditSink` は記録ごとに fork した子で書くため、単一スレッドの呼び出し側でしか主経路へ進めない。
//!   書けるかは記録先に答えさせる（[`AuditSink::check_ready`]。`FileAuditSink` はスレッド数が 1 へ戻るのを
//!   既存の待ちの上限まで待つ）。`flush` は、往復の stderr 読み取りスレッドの停止を確かめられ
//!   （`reader_stopped`）、かつ `check_ready` が `Ok` のときだけ渡し、それ以外はためたまま残す
//!   （`plugin_peer_audit_held`）。往復の前の [`AuditPeerAuthObserver::ready_for_call`] は、前の往復の記録が
//!   残っているか `check_ready` が `Err` なら plugin を起動させない（`FailedPrecondition`）。往復ごとに
//!   バッファは空から始まるため、ためた記録が次の受付と容量を分け合うことはない
//! - 読み取りスレッドの停止を確かめられなかった往復の後は、その後スレッドが終わっても記録を渡さず、次の往復も
//!   しない（`set_reader_stopped(false)` は解除しない）。本番の `RuntimeRpcSession` は往復の失敗でセッションを
//!   閉じる（呼び出し側に見える code は `Unavailable`）ため、ためた記録は drop で欠落になる
//! - drop で残っていた記録は sink へ渡さず欠落として数える（`plugin_peer_audit_dropped`）。確かめずに渡すと
//!   多スレッドの呼び出し側で代替経路へ回り、macOS・rootless の Linux では失われるため。最後の往復の後に
//!   読み取りスレッドが止まらなかった分はこうして数と stderr の観測記録（`plugin_stderr_reader_stopped`）に
//!   だけ残る（#4689 の「やらないこと」）
//!
//! `consecutive_rejections`・`backoff_ms` は記録に載せない。`AuditEvent::PluginPeer` が path と理由だけを
//! 持つため（CRI の経路 #2484 と同じ）で、都度起動の受付ではどちらも常に `None`。

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fandhe_container_plugin::transport::UDS_ACCEPT_PEER_REJECTION_LIMIT;
use fandhe_container_plugin::{PeerAuthObserver, PeerAuthRejectReason, PeerAuthRejection};

use fandhe_container_plugin::{PluginError, PluginErrorCode};

use crate::audit_log::{AuditRecord, AuditSink, AuditTimestamp, PluginPeerRejection, current_pid};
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
/// 失敗（所要時間 0。drop の時点で残っていた記録を含む）、`plugin_peer_audit_held` が記録先に書けない
/// 間に渡さずにためた記録の 1 件ごとの失敗（所要時間 0。flush のたびに数える）。
pub const PEER_AUDIT_OP_NAMES: &[&str] = &[RECORD_OP_NAME, DROPPED_OP_NAME, HELD_OP_NAME];

/// peer 認証の拒否を [`AuditSink`] へ 1 件ずつ記録する observer（モジュール doc 参照）。
pub struct AuditPeerAuthObserver {
    sink: Arc<dyn AuditSink>,
    recorder: Arc<OpRecorder>,
    pending: Vec<AuditRecord>,
    dropped: u32,
    /// 直前の往復の stderr 読み取りスレッドの停止を確かめられたか（往復の前は真。#4689）。
    reader_stopped: bool,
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
    /// 記録先に書けず、sink へ渡さずにためたままの件数（次の `flush` で渡す）。
    pub held: u32,
}

impl AuditPeerAuthObserver {
    /// 記録先と記録器を受け取る。バッファは容量ぶんを先に確保し、フックの中で伸ばさない。
    pub fn new(sink: Arc<dyn AuditSink>, recorder: Arc<OpRecorder>) -> Self {
        Self {
            sink,
            recorder,
            pending: Vec::with_capacity(PENDING_CAPACITY),
            dropped: 0,
            reader_stopped: true,
        }
    }

    /// 直前の往復の stderr 読み取りスレッドの停止を確かめられたかを渡す（[`super::SessionExchange`] が
    /// 往復の観測記録から読む）。偽の間は `flush` が sink へ渡さない。
    pub(crate) fn set_reader_stopped(&mut self, stopped: bool) {
        self.reader_stopped = stopped;
    }

    /// plugin を起動する往復の前に呼ぶ。ためた記録を渡し、前の往復の記録が残っているか記録先が今は書けない
    /// （[`AuditSink::check_ready`]）なら `FailedPrecondition` を返す。呼び出し側は往復をしない
    /// （本番の記録先に書けない間は新しい拒否を生まない。#4689）。
    pub(crate) fn ready_for_call(&mut self) -> Result<(), PluginError> {
        let _ = self.flush();
        if !self.pending.is_empty() {
            return Err(PluginError::new(
                PluginErrorCode::FailedPrecondition,
                "peer audit records of the previous call are not delivered",
            ));
        }
        self.sink.check_ready().map_err(|_| {
            PluginError::new(
                PluginErrorCode::FailedPrecondition,
                "the audit sink cannot record peer rejections now",
            )
        })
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
    /// 読み取りスレッドの停止を確かめられていないか、記録先が今は書けない（[`AuditSink::check_ready`]）なら
    /// sink を呼ばず、記録はためたまま残す（`held`）。
    pub fn flush(&mut self) -> PeerAuditFlush {
        let mut out = PeerAuditFlush::default();
        if !self.pending.is_empty() && !(self.reader_stopped && self.sink.check_ready().is_ok()) {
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
    /// 往復の途中の panic などで flush されずに残った記録も、書ける状態なら書く。書けずに残った記録は
    /// sink へ渡さず欠落として数える（黙って捨てない。確かめずに渡さない。モジュール doc）。
    fn drop(&mut self) {
        let _ = self.flush();
        let left = u32::try_from(self.pending.len()).unwrap_or(u32::MAX);
        self.pending.clear();
        record_failures(&self.recorder, DROPPED_OP_NAME, left);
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
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering::SeqCst;

    use super::*;
    use crate::audit_log::AuditEvent;
    use crate::traits::{ErrorCode, TraitError};

    /// 受け取った記録を残し、`fail` が真なら `Err` を返す記録先。`ready` が偽の間は `check_ready` が
    /// `Err`（単一スレッドでない呼び出し側の本番の記録先に相当）。
    struct Collect {
        fail: bool,
        ready: AtomicBool,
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

        fn check_ready(&self) -> Result<(), TraitError> {
            if self.ready.load(SeqCst) {
                Ok(())
            } else {
                Err(TraitError::new(ErrorCode::FailedPrecondition, "not ready"))
            }
        }
    }

    fn observer(fail: bool) -> (AuditPeerAuthObserver, Arc<Collect>, Arc<OpRecorder>) {
        let sink = Arc::new(Collect {
            fail,
            ready: AtomicBool::new(true),
            records: Mutex::new(Vec::new()),
        });
        let recorder = Arc::new(OpRecorder::new());
        let obs = AuditPeerAuthObserver::new(sink.clone(), Arc::clone(&recorder));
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

    /// SEC-4・REPAIR-5・#4689: 記録先が今は書けない（本番では呼び出し側が単一スレッドでない）間は sink を
    /// 呼ばずにためたまま残し、`ready_for_call` が plugin の起動を止める。書けるようになった後の flush で
    /// 全件渡し、次の往復を許す。
    #[test]
    fn sec4_4689_records_are_held_and_call_refused_while_sink_is_not_ready() {
        let (mut obs, sink, recorder) = observer(false);
        let p = Path::new("/tmp/p.sock");
        obs.buffer_rejection(PeerAuthRejectReason::PidMismatch, p);
        obs.buffer_rejection(PeerAuthRejectReason::PidMismatch, p);
        sink.ready.store(false, SeqCst);
        let held = PeerAuditFlush {
            held: 2,
            ..PeerAuditFlush::default()
        };
        assert_eq!(obs.flush(), held);
        assert!(reasons(&sink).is_empty());
        let err = obs.ready_for_call().expect_err("records are pending");
        assert_eq!(err.code(), PluginErrorCode::FailedPrecondition);
        assert!(reasons(&sink).is_empty());
        assert_eq!(counts(&recorder, HELD_OP_NAME), Some((0, 4)));

        sink.ready.store(true, SeqCst);
        obs.ready_for_call().expect("delivered and ready");
        assert_eq!(reasons(&sink).len(), 2);
        assert_eq!(counts(&recorder, RECORD_OP_NAME), Some((2, 0)));
        assert_eq!(obs.flush(), PeerAuditFlush::default());

        // ためた記録が無くても、記録先が書けなければ起動させない。
        sink.ready.store(false, SeqCst);
        let err = obs.ready_for_call().expect_err("sink is not ready");
        assert_eq!(err.code(), PluginErrorCode::FailedPrecondition);
    }

    /// SEC-4・REPAIR-5・#4689: 読み取りスレッドの停止を確かめられていない間は、記録先が書ける状態でも
    /// 渡さない。drop まで残った記録は sink へ渡さず欠落として数える（確かめずに渡さない）。
    #[test]
    fn sec4_4689_records_are_not_delivered_until_reader_stops() {
        let (mut obs, sink, recorder) = observer(false);
        let p = Path::new("/tmp/p.sock");
        obs.buffer_rejection(PeerAuthRejectReason::UidMismatch, p);
        obs.set_reader_stopped(false);
        assert_eq!(
            obs.flush(),
            PeerAuditFlush {
                held: 1,
                ..PeerAuditFlush::default()
            }
        );
        assert!(obs.ready_for_call().is_err());
        drop(obs);
        assert!(reasons(&sink).is_empty());
        assert_eq!(counts(&recorder, RECORD_OP_NAME), None);
        assert_eq!(counts(&recorder, DROPPED_OP_NAME), Some((0, 1)));
    }
}

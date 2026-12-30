//! peer 認証と応答の拒否を監査の中継（`ControlAuditRelay`）越しに記録先へ 1 件ずつ書く observer（W5。
//! PLUG-12・SEC-4・REPAIR-4・REPAIR-5）。
//!
//! 設計は docs/design/plugin-backend-wiring.md 4.7。呼び出し元は
//! [`super::SessionExchange`]（往復の後）と W4 の入口（`PluginSession::start` の受け手。都度起動の start は
//! 受付をしないため拒否を生まない）。
//!
//! - 記録先は [`PeerAuditTarget`] の 2 値（中継・作れなかった）に限る。`FileAuditSink` は記録ごとに fork した子で
//!   書くため単一スレッドの呼び出し側でしか主経路へ進めず、macOS には逃げ先が無い。中継は単一スレッドの時点で
//!   作った helper へ socketpair 越しに渡すので、親が多スレッドでも書ける。`FileAuditSink`・`dyn AuditSink` を
//!   受ける口は持たない（信頼性検証の記録先とは欄を分ける）
//! - フック（[`PeerAuthObserver::on_rejection`]）はブロックする I/O をしない契約のため、拒否は件数上限つきの箱に
//!   型つきの [`AuditRecord`] として積むだけにする（時刻と自 pid の読み取りだけ）。容量は 1 回の受付が出しうる最大
//!   件数（`UDS_ACCEPT_PEER_REJECTION_LIMIT` + 1）。あふれ・記録を組み立てられない拒否は欠落として数える
//! - [`AuditPeerAuthObserver::flush`] は呼び出しが戻った後に、期限 [`RECORD_WAIT_LIMIT`] の 1 回分を全件で分け合い
//!   `record_until` で送る（新しい待ち時間の数値は持たない）。期限切れ・失敗・欠落は数え、1 件でもあれば
//!   固定の 1 行 [`PEER_AUDIT_UNDELIVERED_LINE`] を stderr へ出す。失敗は再送しない（書けていた場合に 1 拒否
//!   1 件を破る。audit-delivery.md）
//! - その 1 行は、stderr が書けるようになるのを最大 200 ms（`NOTIFY_WAIT`）待ち、書けなければ捨てる（#6076）。
//!   件数は記録器と戻り値に残る
//! - 成否と所要時間は [`PEER_AUDIT_OP_NAMES`] の名前で `OpRecorder` へ残す
//!
//! 限界: シグナル（Ctrl-C など）で呼び出し側のプロセスが終わると、箱に積んだまま flush されていない拒否は
//! 書かれない（drop が走らないため）。`consecutive_rejections`・`backoff_ms` は記録に載せない
//! （`AuditEvent::PluginPeer` が path と理由だけを持つため）。都度起動の受付ではどちらも常に `None`。
//! 固定の 1 行の書き込みは、`poll` が書けると答えても、読み手が動くまで戻らないことがある
//! （`emit_undelivered_line`。#6088）。

use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fandhe_container_plugin::transport::UDS_ACCEPT_PEER_REJECTION_LIMIT;
use fandhe_container_plugin::{PeerAuthObserver, PeerAuthRejectReason, PeerAuthRejection};

use crate::audit_log::{
    AuditRecord, AuditTimestamp, PluginPeerRejection, RECORD_WAIT_LIMIT, current_pid,
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::audit_log::{AuditSink as _, ControlAuditRelay, NOTIFY_WAIT};
use crate::observability::{OpName, OpOutcome, OpRecorder};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::sys::{self, SysError};
use crate::traits::ContainerId;

/// 1 回の受付が出しうる拒否の最大件数（上限 + 打ち切りの 1 件）。flush までにためる上限。
const PENDING_CAPACITY: usize = UDS_ACCEPT_PEER_REJECTION_LIMIT as usize + 1;

const RECORD_OP_NAME: &str = "plugin_peer_audit";
const DROPPED_OP_NAME: &str = "plugin_peer_audit_dropped";

/// [`AuditPeerAuthObserver::flush`] が記録器へ書く操作名の全部（REPAIR-4）。
///
/// `plugin_peer_audit` が記録 1 件ごとの成功 / 失敗と所要時間（期限切れ・中継が無いときも失敗）、
/// `plugin_peer_audit_dropped` が記録先へ渡せなかった拒否（箱のあふれ・記録の組み立ての失敗）1 件ごとの失敗
/// （所要時間 0）。
pub const PEER_AUDIT_OP_NAMES: &[&str] = &[RECORD_OP_NAME, DROPPED_OP_NAME];

/// 届かなかった拒否があった flush が stderr へ 1 行出す固定の文言（値・パスを含めない。改行は書き手が付ける）。
pub const PEER_AUDIT_UNDELIVERED_LINE: &str = r#"{"component":"core.plugin_backend","operation":"plugin_peer_audit","outcome":"undelivered"}"#;

/// peer 認証の拒否の記録先（閉じた 2 値。`FileAuditSink` を直接渡せない形にする。モジュール doc）。
///
/// 複製は同じ中継を指す（往復ごとに observer を作る呼び出し側が使う）。
#[derive(Clone)]
pub enum PeerAuditTarget {
    /// 単一スレッドの時点で作った中継（Linux・macOS）。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Relay(Arc<ControlAuditRelay>),
    /// 中継を作れなかった（または対応外のホスト）。拒否は記録せず失敗として数え、固定の 1 行を出す。
    Unavailable,
}

impl std::fmt::Debug for PeerAuditTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Relay(_) => f.write_str("Relay"),
            Self::Unavailable => f.write_str("Unavailable"),
        }
    }
}

/// 状態ルート直下の `@audit.log` を記録先にした中継を作り、`PeerAuditTarget::Relay` を返す（4.7）。
///
/// 呼び出し元: cli の `plugin_backend`（macOS。入口 [`super::open_backend_runtime`] の直前）。`state_root` が `None`
/// なら `StateRoot::resolve` の既定規則に従う（macOS は既定が無く失敗する）。
///
/// - 呼び出しプロセスが単一スレッドのときだけ作れる（中継の fork の条件。macOS は SIGCHLD が自動回収でないことも）。
///   作れない・対応外のホストは [`PeerAuditTarget::Unavailable`]（拒否は失敗として数え、固定の 1 行を出す。入口は止めない）
/// - plugin-cri・supervisor と違い、作った後に `ControlAuditRelay::probe` で記録先を確かめない。probe の書き込み確認は
///   Linux の `O_TMPFILE` だけで、macOS では常に失敗するため。記録先が書けなければ記録のときに失敗として数えられ、
///   結果は `Unavailable` と同じ（固定の 1 行。入口は止めない）
/// - helper は SIGTERM・SIGINT を無視する（`ControlAuditRelay::spawn_ignoring_stop_signals`）。cli が停止シグナルを
///   plugin へ転送して終わる間も、積んだ拒否の送り先が先に死なないため。helper は cli の終了（socketpair の EOF）か
///   SIGKILL で終わる
pub fn open_peer_audit_relay(state_root: Option<std::path::PathBuf>) -> PeerAuditTarget {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let relay = crate::audit_log::FileAuditSink::open_in_state_root(state_root)
            .and_then(ControlAuditRelay::spawn_ignoring_stop_signals);
        match relay {
            Ok(relay) => PeerAuditTarget::Relay(Arc::new(relay)),
            Err(_) => PeerAuditTarget::Unavailable,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = state_root;
        PeerAuditTarget::Unavailable
    }
}

/// [`AuditPeerAuthObserver::flush`] 1 回の結果（件数だけ。パスは載せない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerAuditFlush {
    /// 中継が受け付けた件数。
    pub recorded: u32,
    /// 届かなかった件数（中継の失敗・期限切れ・中継が無い。再送しない）。
    pub failed: u32,
    /// 記録先へ渡せなかった件数（箱のあふれ・記録の組み立ての失敗）。
    pub dropped: u32,
}

/// peer 認証の拒否を [`PeerAuditTarget`] へ 1 件ずつ記録する observer（モジュール doc 参照）。
pub struct AuditPeerAuthObserver {
    target: PeerAuditTarget,
    recorder: Arc<OpRecorder>,
    pending: Vec<AuditRecord>,
    dropped: u32,
}

impl std::fmt::Debug for AuditPeerAuthObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditPeerAuthObserver")
            .field("target", &self.target)
            .field("pending", &self.pending.len())
            .field("dropped", &self.dropped)
            .finish_non_exhaustive()
    }
}

impl AuditPeerAuthObserver {
    /// 記録先と記録器を受け取る。箱は容量ぶんを先に確保し、フックの中で伸ばさない。
    pub fn new(target: PeerAuditTarget, recorder: Arc<OpRecorder>) -> Self {
        Self {
            target,
            recorder,
            pending: Vec::with_capacity(PENDING_CAPACITY),
            dropped: 0,
        }
    }

    /// 拒否 1 件を記録として箱に積む（I/O をしない）。[`PeerAuthObserver::on_rejection`] の本体で、
    /// `PeerAuthRejection` を crate の外で組み立てられない試験もここから入れる。
    pub fn buffer_rejection(&mut self, reason: PeerAuthRejectReason, socket_path: &Path) {
        self.buffer(peer_rejection(reason), socket_path, None);
    }

    /// plugin の応答の拒否（壊れた応答・要求した対象と違う応答）1 件を箱に積む（I/O をしない。SEC-1・SEC-4）。
    ///
    /// - `socket_dir`: socket の置き場。`container`: 要求の対象
    /// - plugin が返した値は渡さない（untrusted な文字列を監査ログへ載せない）
    pub fn buffer_response_violation(
        &mut self,
        socket_dir: &Path,
        container: Option<&ContainerId>,
    ) {
        self.buffer(
            PluginPeerRejection::ResponseViolation,
            socket_dir,
            container,
        );
    }

    fn buffer(
        &mut self,
        rejection: PluginPeerRejection,
        path: &Path,
        container: Option<&ContainerId>,
    ) {
        let (Ok(ts), Ok(pid)) = (AuditTimestamp::now(), current_pid()) else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        if self.pending.len() >= PENDING_CAPACITY {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        let record = AuditRecord::new(ts, pid, rejection.audit_event(path));
        self.pending.push(match container {
            Some(id) => record.with_container_id(id.clone()),
            None => record,
        });
    }

    /// 積んだ記録を期限 [`RECORD_WAIT_LIMIT`] の 1 回分で記録先へ送る。フックの外（呼び出しが戻った後）で呼ぶ。
    /// 届かなかった分があれば、固定の 1 行のために stderr を待つ時間（最大 200 ms）が足される。
    // 中継の無い OS（Windows）では `Unavailable` だけになり、記録と期限を使わない。
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "macos")),
        allow(unused_variables)
    )]
    pub fn flush(&mut self) -> PeerAuditFlush {
        let deadline = Instant::now() + RECORD_WAIT_LIMIT;
        let mut out = PeerAuditFlush::default();
        let record_name = OpName::new(RECORD_OP_NAME).ok();
        for record in self.pending.drain(..) {
            let started = Instant::now();
            let delivered = match &self.target {
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                PeerAuditTarget::Relay(relay) => relay.record_until(&record, deadline).is_ok(),
                PeerAuditTarget::Unavailable => false,
            };
            let outcome = if delivered {
                out.recorded = out.recorded.saturating_add(1);
                OpOutcome::Success
            } else {
                out.failed = out.failed.saturating_add(1);
                OpOutcome::Failure
            };
            if let Some(name) = &record_name {
                let _ = self.recorder.record(name, outcome, started.elapsed());
            }
        }
        out.dropped = std::mem::take(&mut self.dropped);
        if let Ok(name) = OpName::new(DROPPED_OP_NAME) {
            for _ in 0..out.dropped {
                let _ = self
                    .recorder
                    .record(&name, OpOutcome::Failure, Duration::ZERO);
            }
        }
        if out.failed > 0 || out.dropped > 0 {
            // 出せなくても本来の結果は変えない（監査の失敗は判定を覆さない）。
            emit_undelivered_line();
        }
        out
    }
}

impl PeerAuthObserver for AuditPeerAuthObserver {
    fn on_rejection(&mut self, event: &PeerAuthRejection<'_>) {
        self.buffer_rejection(event.reason, event.socket_path);
    }
}

impl Drop for AuditPeerAuthObserver {
    /// 往復の途中の panic などで flush されずに残った記録も送る（黙って捨てない）。待ちは [`Self::flush`] と同じ。
    fn drop(&mut self) {
        if !self.pending.is_empty() || self.dropped > 0 {
            let _ = self.flush();
        }
    }
}

/// [`PEER_AUDIT_UNDELIVERED_LINE`] を stderr へ 1 行出す。書けるようになるのを最大 [`NOTIFY_WAIT`] 待ち、
/// 書けなければ捨てる（REPAIR-5・#6076）。
///
/// - 子やスレッドには書かせない。書き手を作れない・遅れるときに、空きのある stderr でも行が落ちるため
/// - 待つのは stderr のロックを取る前。詰まった stderr へ書いているスレッドがロックを持ったままでも、ここで戻れる
/// - 改行まで 1 回の `write_all` で渡す。`writeln!` は文言と改行が別の `write` に割れ得る
/// - 書けるかは `poll` の答えで決める。読み手が止まっていると、空きが少し残っていても捨てることがある
/// - 限界（#6088）: 次のときは、`write` が読み手の動くまで戻らないことがある
///   - 書けると判定した後に、同じ pipe の別の書き手が空きを埋めた
///   - macOS の名前付き FIFO で、残りの空きが行より小さい（`poll` は 1 バイトでも空きがあれば書けると答える）
///   - macOS の `/dev/tty` で、端末の出力が止まっている（`poll` が使えず、待たずに書く）
/// - 対応外の OS では待たずに書く
fn emit_undelivered_line() {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::fd::AsFd as _;
        let stderr = std::io::stderr();
        if !writable_within(NOTIFY_WAIT, |ms| sys::poll_writable(stderr.as_fd(), ms)) {
            return;
        }
    }
    let line = format!("{PEER_AUDIT_UNDELIVERED_LINE}\n");
    let _ = std::io::stderr().lock().write_all(line.as_bytes());
}

/// `poll`（引数は待つミリ秒）を合計 `wait` まで呼び、書き込みへ進んでよいかを返す。
///
/// シグナルによる中断は残り時間でやり直す。待てない失敗（対応外のアーキテクチャなど）は `true`（待たずに書く）。
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn writable_within(wait: Duration, mut poll: impl FnMut(i32) -> Result<bool, SysError>) -> bool {
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match poll(i32::try_from(left.as_millis()).unwrap_or(i32::MAX)) {
            Ok(ready) => return ready,
            // 中断は「まだ書けない」ときにだけ返るので、残り時間が無ければ時間切れと同じ。
            Err(SysError::Os(sys::EINTR)) if left.is_zero() => return false,
            Err(SysError::Os(sys::EINTR)) => {}
            Err(_) => return true,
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
    use super::*;
    use crate::audit_log::AuditEvent;

    fn counts(recorder: &OpRecorder, name: &str) -> Option<(u64, u64)> {
        recorder
            .snapshot_op(&OpName::new(name).expect("name"))
            .map(|s| (s.success(), s.failure()))
    }

    /// PLUG-12・SEC-4: 理由 4 種が閉じた語彙へ写り、記録の層は `plugin_peer`・パスは socket。
    #[test]
    fn sec4_4689_reasons_map_to_closed_vocabulary() {
        let p = Path::new("/run/user/1000/fandhe/p.sock");
        for (reason, token) in [
            (
                PeerAuthRejectReason::UidMismatch,
                "plugin_peer_uid_mismatch",
            ),
            (
                PeerAuthRejectReason::PidMismatch,
                "plugin_peer_pid_mismatch",
            ),
            (
                PeerAuthRejectReason::PeerUidUnavailable,
                "plugin_peer_uid_unavailable",
            ),
            (
                PeerAuthRejectReason::PeerPidUnavailable,
                "plugin_peer_pid_unavailable",
            ),
        ] {
            match peer_rejection(reason).audit_event(p) {
                AuditEvent::PluginPeer { path, reason } => {
                    assert_eq!(reason.as_str(), token);
                    assert_eq!(path.as_path(), p);
                }
                other => panic!("unexpected event: {other:?}"),
            }
        }
    }

    /// SEC-4・REPAIR-4: 中継が無いときは記録せず、1 件ずつ固定の操作名の失敗として数える。
    /// 容量（上限 + 1）を超えた分は欠落として数える（黙って捨てない）。2 回目の flush は空。
    #[test]
    fn sec4_4689_unavailable_target_counts_failures_and_overflow() {
        let recorder = Arc::new(OpRecorder::new());
        let mut obs =
            AuditPeerAuthObserver::new(PeerAuditTarget::Unavailable, Arc::clone(&recorder));
        assert_eq!(UDS_ACCEPT_PEER_REJECTION_LIMIT, 16);
        for _ in 0..UDS_ACCEPT_PEER_REJECTION_LIMIT + 3 {
            obs.buffer_rejection(PeerAuthRejectReason::PidMismatch, Path::new("/tmp/p.sock"));
        }
        assert_eq!(
            obs.flush(),
            PeerAuditFlush {
                recorded: 0,
                failed: 17,
                dropped: 2
            }
        );
        assert_eq!(counts(&recorder, RECORD_OP_NAME), Some((0, 17)));
        assert_eq!(counts(&recorder, DROPPED_OP_NAME), Some((0, 2)));
        assert_eq!(obs.flush(), PeerAuditFlush::default());
        for n in PEER_AUDIT_OP_NAMES {
            assert!(OpName::new(*n).is_ok(), "{n}");
        }
        assert!(!PEER_AUDIT_UNDELIVERED_LINE.contains('\n'));
    }

    /// SEC-4・SEC-1: 応答の拒否は、固定の理由・socket の置き場・要求の対象のコンテナ ID を持つ 1 件になる。
    #[test]
    fn sec4_3074_response_violation_becomes_one_record() {
        let recorder = Arc::new(OpRecorder::new());
        let mut obs =
            AuditPeerAuthObserver::new(PeerAuditTarget::Unavailable, Arc::clone(&recorder));
        let dir = Path::new("/run/fandhe/@plugin-net");
        obs.buffer_response_violation(dir, Some(&ContainerId::new("app").expect("id")));
        obs.buffer_response_violation(dir, None);
        let got: Vec<_> = obs
            .pending
            .iter()
            .map(|r| {
                (
                    r.layer().as_str(),
                    r.reason().map(|x| x.as_str()),
                    r.path(),
                    r.container_id().map(ContainerId::as_str),
                )
            })
            .collect();
        let reason = Some("plugin_peer_response_violation");
        assert_eq!(
            got,
            [
                ("plugin_peer", reason, Some(dir), Some("app")),
                ("plugin_peer", reason, Some(dir), None),
            ]
        );
        assert_eq!(obs.flush().failed, 2);
        assert_eq!(counts(&recorder, RECORD_OP_NAME), Some((0, 2)));
    }

    /// SEC-4: flush されずに drop された記録も記録先へ送る（数えずに捨てない）。
    #[test]
    fn sec4_4689_drop_flushes_pending_records() {
        let recorder = Arc::new(OpRecorder::new());
        let mut obs =
            AuditPeerAuthObserver::new(PeerAuditTarget::Unavailable, Arc::clone(&recorder));
        obs.buffer_rejection(PeerAuthRejectReason::UidMismatch, Path::new("/tmp/p.sock"));
        drop(obs);
        assert_eq!(counts(&recorder, RECORD_OP_NAME), Some((0, 1)));
    }

    /// 書けないと判定されるまで埋めた pipe。1 回の量は、書けると判定されれば待たずに入る 512 バイト
    /// （macOS の `PIPE_BUF`。Linux は 4096）以下にする。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn full_pipe() -> (std::io::PipeReader, std::io::PipeWriter) {
        use std::os::fd::AsFd as _;
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        assert_eq!(sys::poll_writable(writer.as_fd(), 0), Ok(true));
        while sys::poll_writable(writer.as_fd(), 0) == Ok(true) {
            writer.write_all(&[b'x'; 512]).expect("fill");
        }
        assert_eq!(sys::poll_writable(writer.as_fd(), 0), Ok(false));
        (reader, writer)
    }

    /// REPAIR-5・#6076: `poll_writable` は pipe でも socket でも、満杯なら `false`、空けば `true`。
    /// 読み手がいない pipe は、書けば直ちに失敗するので `true`。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn repair5_6076_poll_writable_tells_full_from_free() {
        use std::io::{ErrorKind, Read as _};
        use std::os::fd::AsFd as _;
        let (mut reader, writer) = full_pipe();
        let mut buf = vec![0u8; 1 << 20];
        assert!(reader.read(&mut buf).expect("drain") > 512);
        assert_eq!(sys::poll_writable(writer.as_fd(), 0), Ok(true));
        let (reader, writer) = full_pipe();
        drop(reader);
        // 並行する試験の fork した子が読み端の写しを一時的に持ち得るので、閉じるのを待つ。
        assert_eq!(sys::poll_writable(writer.as_fd(), 10_000), Ok(true));

        let (mut tx, mut rx) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        tx.set_nonblocking(true).expect("nonblocking");
        rx.set_nonblocking(true).expect("nonblocking");
        assert_eq!(sys::poll_writable(tx.as_fd(), 0), Ok(true));
        let full = loop {
            if let Err(e) = tx.write(&[b'x'; 512]) {
                break e.kind();
            }
        };
        assert_eq!(full, ErrorKind::WouldBlock);
        assert_eq!(sys::poll_writable(tx.as_fd(), 0), Ok(false));
        while rx.read(&mut buf).is_ok_and(|n| n > 0) {}
        assert_eq!(sys::poll_writable(tx.as_fd(), 0), Ok(true));
    }

    /// REPAIR-4・REPAIR-5・#6076: 満杯の pipe を待っている間に読み手が空ければ、書き込みへ進む。
    /// 読み手は、待ちに入る直前（中断のやり直しの後）の合図で動く。待ちの上限は余裕を持って長く取る。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn repair4_6076_line_arrives_when_reader_drains_during_the_wait() {
        use std::io::Read as _;
        use std::os::fd::AsFd as _;
        let (mut reader, mut writer) = full_pipe();
        let (go, wait_go) = std::sync::mpsc::channel::<()>();
        let drain = std::thread::spawn(move || {
            wait_go.recv().expect("go");
            let mut got = String::new();
            reader.read_to_string(&mut got).expect("read");
            got
        });
        let mut calls = 0;
        let ready = writable_within(Duration::from_secs(30), |ms| {
            calls += 1;
            assert!(ms > 0, "must wait");
            if calls == 1 {
                assert_eq!(sys::poll_writable(writer.as_fd(), 0), Ok(false));
                return Err(SysError::Os(sys::EINTR));
            }
            go.send(()).expect("go");
            sys::poll_writable(writer.as_fd(), ms)
        });
        assert!(ready);
        assert_eq!(calls, 2);
        writer.write_all(b"line\n").expect("write");
        drop(writer);
        let got = drain.join().expect("join");
        assert_eq!(got.trim_start_matches('x'), "line\n");
    }

    /// REPAIR-5・#6076: 中断が続いても合計の待ちで戻る。待てない失敗は書き込みへ進む（前より行を落とさない）。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn repair5_6076_wait_ends_and_unpollable_output_is_written() {
        let interrupted = || Err(SysError::Os(sys::EINTR));
        assert!(!writable_within(Duration::from_millis(5), |_| interrupted()));
        assert!(!writable_within(NOTIFY_WAIT, |ms| {
            assert!(ms <= 200, "{ms}");
            Ok(false)
        }));
        assert!(writable_within(NOTIFY_WAIT, |_| Err(SysError::Unsupported)));
    }
}

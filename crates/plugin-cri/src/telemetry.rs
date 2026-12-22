//! 稼働中の可観測性出力（peer 認証の拒否の監査行と CRI 操作の件数・レイテンシ。SEC-4・REPAIR-4・REPAIR-5）。
//!
//! 呼び出し元は `server::serve`（監査の配送）と `main.rs`（操作統計の定期出力）。`fandhe-container-plugin` の
//! `JsonLinesPeerAuthObserver` はメモリへ積むだけで出力しないため、受付の外（別 task）で回収し、有限キュー経由で専用 thread が
//! stderr へ JSON Lines で書く。受付処理（`on_rejection`）は短い mutex の取得とメモリへの追記だけで、I/O をしない。
//! ストリーミングサーバーの接続の件数（`cri.streaming.*`）は共有記録器に載り、異常の構造化行（`cri_streaming_connection`。
//! 2 のべき乗の累計でのみ出す）もこの sink へ出る（`streaming::connection_observer`。CRI-6）。
//!
//! - 監査の永続化（SEC-4・PLUG-12）は [`PeerAuditForwarder`]、スナップショットファイル（CRI-6・REPAIR-4・REPAIR-5・SEC-4。
//!   設計は `docs/design/cri-op-stats-export.md` の案 C）は [`OpStatsFileSink`] の doc。
//! - 未実装（REPAIR-3）: Prometheus / OpenMetrics 形式の公開口は未対応（形式は stderr と同じ JSON Lines のまま）。
//!   監視基盤の要件が出たら再評価する（`docs/design/cri-op-stats-export.md` 7 章。CRI-6・REPAIR-4）

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use crate::snapshot_file::{SnapshotError, SnapshotTarget};
use fandhe_container_core::audit_log::{
    AuditRecord, AuditSink, AuditTimestamp, PluginPeerRejection, current_pid,
};
use fandhe_container_core::observability::OpRecorder;
use fandhe_container_plugin::transport::UDS_ACCEPT_PEER_REJECTION_LIMIT;
use fandhe_container_plugin::{
    JsonLinesPeerAuthObserver, PeerAuthObserver, PeerAuthRejectReason, PeerAuthRejection,
    PluginError, PluginErrorCode,
};

/// 監査行を回収して書き出す間隔。
pub const AUDIT_DRAIN_INTERVAL: Duration = Duration::from_secs(1);
/// 操作統計を書き出す間隔。
pub const OP_STATS_EXPORT_INTERVAL: Duration = Duration::from_secs(60);

/// 操作統計の書き出し周期。既定は [`OP_STATS_EXPORT_INTERVAL`]。試験用 feature `op-stats-test-support` が有効なときだけ、
/// 環境変数 `FANDHE_CONTAINER_TEST_OP_STATS_INTERVAL_MS`（10 進ミリ秒。1..=60000 のみ採用し、範囲外・不正は既定）で短くできる
/// （周期の書き出しを数秒で見る結合試験のため。CRI-6・REPAIR-5。リリースビルドでは feature が有効にならない）。
/// `main.rs` の `serve` が [`op_stats_export_loop_with`] へ渡す。
pub fn op_stats_export_interval() -> Duration {
    #[cfg(feature = "op-stats-test-support")]
    if let Some(d) = std::env::var("FANDHE_CONTAINER_TEST_OP_STATS_INTERVAL_MS")
        .ok()
        .as_deref()
        .and_then(parse_interval_ms)
    {
        return d;
    }
    OP_STATS_EXPORT_INTERVAL
}

/// 試験用の周期指定の解釈（10 進ミリ秒の 1..=60000 だけ。それ以外は `None`）。
#[cfg(any(test, feature = "op-stats-test-support"))]
fn parse_interval_ms(s: &str) -> Option<Duration> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let ms: u64 = s.parse().ok()?;
    (1..=60_000)
        .contains(&ms)
        .then(|| Duration::from_millis(ms))
}

/// 本番の記録器の数（共有記録器と oci 専用記録器の 2 つ）。スナップショットのサイズ上限（64 KiB × 2）の根拠。
pub const PRODUCTION_OP_STATS_BLOCKS: usize = 2;

/// 停止時の最後の書き出しの結果（[`write_final_snapshot`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FinalSnapshot {
    /// 期限内に置き換えが済んだ。
    Written,
    /// 期限内に書き込み thread が空かず、または書き終わらなかったため諦めた（失敗として数え、行を残した）。
    TimedOut,
    /// 書き込みに失敗した（行は書き込み thread が残した）。
    Failed,
    /// 記録器の符号化に失敗したため書かなかった（失敗として数え、行を残した）。
    EncodeFailed,
}

/// `--op-stats-file` の置き先を検査して開く（CRI-6・REPAIR-4・SEC-1）。`main.rs` の `serve` が、audit relay の fork・状態ルート・
/// ロック・socket より前に呼ぶ（thread を作らず、開いた fd は `O_CLOEXEC`）。置き先ディレクトリ（symlink・他 UID 所有・
/// group/other 書き込み可は拒否）に加え、最終名が通常ファイルか不在であることも起動時に確かめる（fail-closed）。
/// 失敗は固定文言（パス・errno を含めない）。非 Linux は `UNIMPLEMENTED`。
pub fn open_op_stats_target(path: &std::path::Path) -> Result<SnapshotTarget, PluginError> {
    use crate::snapshot_file::SnapshotLimit;
    let blocks = std::num::NonZeroUsize::new(PRODUCTION_OP_STATS_BLOCKS)
        .ok_or_else(|| op_stats_open_error(SnapshotError::LimitOutOfRange))?;
    let limit = SnapshotLimit::for_blocks(blocks).map_err(op_stats_open_error)?;
    let target = SnapshotTarget::open(path, limit).map_err(op_stats_open_error)?;
    target.check_target().map_err(op_stats_open_error)?;
    Ok(target)
}

/// 検証済みの置き先から書き込み sink を起こす（thread を作る）。audit relay の fork の後に呼ぶ（relay は単一スレッドを要求する）。
/// thread を作れなければ起動を中止する（fail-closed）。
pub fn spawn_op_stats_file_sink(
    target: SnapshotTarget,
    notices: LineSink,
) -> Result<OpStatsFileSink, PluginError> {
    OpStatsFileSink::spawn(target, notices)
        .map_err(|_| PluginError::new(PluginErrorCode::Internal, MSG_OP_STATS_FILE_SPAWN_FAILED))
}

/// 置き先を開けないときの固定文言の前半（後ろに `: <SnapshotError::code()>` が付く。パス・errno は含めない）。
pub const MSG_OP_STATS_FILE_OPEN_FAILED: &str = "failed to open the op-stats snapshot file";
/// 書き込み thread を作れないときの固定文言。
pub const MSG_OP_STATS_FILE_SPAWN_FAILED: &str = "failed to start the op-stats snapshot writer";

/// [`SnapshotError`] を `PluginError`（固定文言 + 固定コード）へ写す。
fn op_stats_open_error(e: SnapshotError) -> PluginError {
    let code = match e {
        SnapshotError::Unsupported => PluginErrorCode::Unimplemented,
        SnapshotError::RelativePath | SnapshotError::InvalidPath => {
            PluginErrorCode::InvalidArgument
        }
        SnapshotError::UntrustedDirectory
        | SnapshotError::UntrustedProcess
        | SnapshotError::TargetNotRegular => PluginErrorCode::PermissionDenied,
        _ => PluginErrorCode::Internal,
    };
    PluginError::new(
        code,
        format!("{MSG_OP_STATS_FILE_OPEN_FAILED}: {}", e.code()),
    )
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // 毒化しても記録は続ける（監査を落とさない）。
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// 監査キューの容量。1 回の受付で出得る拒否の最大件数（`UDS_ACCEPT_PEER_REJECTION_LIMIT` + 1）以上にして、
/// 1 回の受付の拒否を取りこぼさない。
pub const PEER_AUDIT_QUEUE_CAPACITY: usize = 256;
const _: () = assert!(PEER_AUDIT_QUEUE_CAPACITY > UDS_ACCEPT_PEER_REJECTION_LIMIT as usize);

/// 監査キューが空でも欠落通知を出すために待つ間隔。
const FORWARDER_IDLE_TICK: Duration = Duration::from_secs(1);

/// plugin 側の拒否理由を core の閉じた語彙へ写す。将来 plugin 側に足される値は `Unknown` に落とす（落とさず記録する）。
pub fn plugin_peer_rejection(reason: PeerAuthRejectReason) -> PluginPeerRejection {
    match reason {
        PeerAuthRejectReason::UidMismatch => PluginPeerRejection::PeerUidMismatch,
        PeerAuthRejectReason::PeerUidUnavailable => PluginPeerRejection::PeerUidUnavailable,
        PeerAuthRejectReason::PidMismatch => PluginPeerRejection::PeerPidMismatch,
        PeerAuthRejectReason::PeerPidUnavailable => PluginPeerRejection::PeerPidUnavailable,
        _ => PluginPeerRejection::Unknown,
    }
}

/// peer 認証の拒否を core の `AuditSink` へ運ぶ有界キューと専用 thread（SEC-4・PLUG-12）。
///
/// 呼び出し元は [`SharedPeerAuthObserver::on_rejection`]（accept の最中。`current_thread` ランタイム上）。そこでは
/// ブロックできない（REPAIR-5）ので `try_send` だけを行い、`AuditSink::record`（`ControlAuditRelay` なら最大
/// `RECORD_WAIT_LIMIT` 待つ）は専用 OS thread が行う。キューがあふれた記録と、sink が失敗した記録は黙って捨てず、
/// 構造化行（固定語彙のみ）で `notices` へ残す。判定（接続の切断）は記録の成否に影響されない（fail-closed）。
///
/// 永続化: 拒否は stderr の JSON Lines に加えて、型つきの `AuditRecord`（層 `plugin_peer`）を core の `AuditSink`（本番は `ControlAuditRelay`
/// → `FileAuditSink`。`<状態ルート>/@audit.log`）へ 1 件ずつ渡す。フック（`on_rejection`）では有界キューへ `try_send` するだけで I/O
/// をしない（`plugin-backend-wiring.md` 4.7 の「フックでは I/O をしない・有界バッファ・書き込み失敗を黙って捨てない」
/// と同じ趣旨。ただし文字列回収ではなく型つきの記録を直接渡し、JSON 行の読み直しを避ける。REPAIR-2）。永続化経路は
/// Linux 限定（`ControlAuditRelay` が Linux 限定、非 Linux の `FileAuditSink` は #2430 の判断待ち）。非 Linux では `PeerAuditForwarder`
/// を渡さず、拒否は stderr にだけ残る。
pub struct PeerAuditForwarder {
    tx: std::sync::mpsc::SyncSender<AuditRecord>,
    dropped: Arc<AtomicU64>,
    pending: Arc<AtomicUsize>,
}

impl PeerAuditForwarder {
    /// `sink` へ書く thread を起こす。thread を作れなければ `Err` を返す（呼び出し側は受付を始めない。
    /// 記録経路なしで受け付けると以後の拒否が全て欠落するため。SEC-4・PLUG-12）。
    pub fn spawn(
        sink: Arc<dyn AuditSink>,
        capacity: usize,
        notices: LineSink,
    ) -> std::io::Result<Self> {
        Self::spawn_with(
            |job| {
                std::thread::Builder::new()
                    .name("cri-peer-audit".into())
                    .spawn(job)
                    .map(drop)
            },
            sink,
            capacity,
            notices,
        )
    }

    /// [`Self::spawn`] の本体。thread の生成器を差し替えられる（起動失敗の試験用）。
    fn spawn_with(
        start: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
        sink: Arc<dyn AuditSink>,
        capacity: usize,
        notices: LineSink,
    ) -> std::io::Result<Self> {
        let (tx, rx) = std::sync::mpsc::sync_channel::<AuditRecord>(capacity);
        let dropped = Arc::new(AtomicU64::new(0));
        let pending = Arc::new(AtomicUsize::new(0));
        let (d, p) = (Arc::clone(&dropped), Arc::clone(&pending));
        // join しない（sink が詰まってもシャットダウンを止めない）。tx が全て落ちると rx が閉じて終わる。
        start(Box::new(move || {
            loop {
                let received = rx.recv_timeout(FORWARDER_IDLE_TICK);
                let n = d.load(Ordering::Relaxed);
                if n > 0 {
                    let line = format!(
                        "{{\"event\":\"plugin_peer_audit_dropped\",\"outcome\":\"error\",\"count\":{n}}}"
                    );
                    // 通知を積めたときだけ引く（積めなければ保持して次回に回す。SEC-4）。
                    if notices.submit(line) {
                        d.fetch_sub(n, Ordering::Relaxed);
                    }
                }
                match received {
                    Ok(record) => {
                        if let Err(e) = sink.record(&record) {
                            let token = record.reason().map_or("unknown", |r| r.as_str());
                            // 副原因（固定トークン）があるときだけ `"primary"` を足す（REPAIR-4・#4930）。
                            let primary = e.detail().map_or(String::new(), |d| {
                                format!(",\"primary\":\"{}\"", d.as_str())
                            });
                            notices.submit_or_write_stderr(format!(
                                    "{{\"event\":\"plugin_peer_audit_unavailable\",\"outcome\":\"error\",\"reason\":\"{token}\"{primary}}}"
                                ));
                        }
                        p.fetch_sub(1, Ordering::Relaxed);
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                }
            }
        }))?;
        Ok(Self {
            tx,
            dropped,
            pending,
        })
    }

    /// 拒否 1 件を型つきの記録にしてキューへ積む。ブロックしない。組み立てられない・積めない場合は欠落として数える。
    pub fn submit_rejection(&self, rejection: PluginPeerRejection, socket_path: &std::path::Path) {
        let (Ok(ts), Ok(pid)) = (AuditTimestamp::now(), current_pid()) else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let record = AuditRecord::new(ts, pid, rejection.audit_event(socket_path));
        self.pending.fetch_add(1, Ordering::Relaxed);
        if self.tx.try_send(record).is_err() {
            self.pending.fetch_sub(1, Ordering::Relaxed);
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// 通知にまだ出していない欠落件数。
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// 書き込み待ちが空になるまで最大 `timeout` 待つ（終了時の最後の書き出し・試験用。sink が止まっていても返る）。
    pub fn wait_idle(&self, timeout: Duration) {
        let deadline = std::time::Instant::now() + timeout;
        while self.pending.load(Ordering::Relaxed) > 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// 共有バッファへ積む `PeerAuthObserver`。`UdsIncoming` に所有を渡した後も、共有側から回収できる。
/// 監査の永続化先（[`PeerAuditForwarder`]）を持たせると、拒否 1 件ごとに `AuditRecord` も 1 件渡す。
pub struct SharedPeerAuthObserver {
    inner: Arc<Mutex<JsonLinesPeerAuthObserver>>,
    audit: Option<Arc<PeerAuditForwarder>>,
}

impl SharedPeerAuthObserver {
    /// 観測フックと、回収用の共有バッファを作る。
    pub fn new() -> (Self, Arc<Mutex<JsonLinesPeerAuthObserver>>) {
        let inner = Arc::new(Mutex::new(JsonLinesPeerAuthObserver::new()));
        (
            Self {
                inner: Arc::clone(&inner),
                audit: None,
            },
            inner,
        )
    }

    /// 拒否を core の監査ログへも渡す口を付ける（SEC-4）。
    #[must_use]
    pub fn with_audit(mut self, audit: Arc<PeerAuditForwarder>) -> Self {
        self.audit = Some(audit);
        self
    }
}

impl PeerAuthObserver for SharedPeerAuthObserver {
    fn on_rejection(&mut self, event: &PeerAuthRejection<'_>) {
        lock(&self.inner).on_rejection(event);
        if let Some(audit) = &self.audit {
            audit.submit_rejection(plugin_peer_rejection(event.reason), event.socket_path);
        }
    }
}

/// 書き出し待ちの行の上限（満杯なら捨てて件数へ集約する。REPAIR-5）。
pub const SINK_CAPACITY: usize = 256;

/// `bytes` を書いて flush する。どちらかの失敗を呼び出し側へ返す。
fn write_flushed(w: &mut dyn Write, bytes: &[u8]) -> std::io::Result<()> {
    w.write_all(bytes)?;
    w.flush()
}

/// 出力先が止まってもランタイムを止めない有限容量の書き出し口。
///
/// `main.rs` は current_thread ランタイムのため、stderr への同期書き込みを task 内で行うと、
/// 受け手が読まなくなった時に accept・全 RPC・タイムアウト監視が止まる（REPAIR-5）。
/// 行は有限キューへ `try_send` するだけにし、実際の書き込みは専用 OS thread が行う。
/// 満杯・切断時は捨てず件数に集約し、次に書ける時に `telemetry_dropped` 行として残す（SEC-4）。
#[derive(Clone)]
pub struct LineSink {
    tx: std::sync::mpsc::SyncSender<String>,
    dropped: Arc<AtomicU64>,
    pending: Arc<AtomicUsize>,
}

impl LineSink {
    /// 専用 thread で `w` へ書く口を作る。thread を作れない場合は全行を件数へ集約する口になる。
    pub fn spawn(mut w: Box<dyn Write + Send>, capacity: usize) -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel::<String>(capacity);
        let dropped = Arc::new(AtomicU64::new(0));
        let pending = Arc::new(AtomicUsize::new(0));
        let (d, p) = (Arc::clone(&dropped), Arc::clone(&pending));
        // join しない（書き込みが止まっていてもシャットダウンを止めないため）。失敗時は rx が落ちて Disconnected になる。
        let _ = std::thread::Builder::new()
            .name("cri-telemetry-writer".into())
            .spawn(move || {
                while let Ok(line) = rx.recv() {
                    // 通知は書けた後にだけ件数を引く（書けなければ保持して次回に回す。SEC-4）。
                    let n = d.load(Ordering::Relaxed);
                    if n > 0 {
                        let notice = format!(
                            "{{\"event\":\"telemetry_dropped\",\"outcome\":\"error\",\"count\":{n}}}\n"
                        );
                        if write_flushed(&mut w, notice.as_bytes()).is_ok() {
                            d.fetch_sub(n, Ordering::Relaxed);
                        }
                    }
                    let mut bytes = line.into_bytes();
                    bytes.push(b'\n');
                    // 書き出しに失敗した行も欠落として件数へ加える（SEC-4）。
                    if write_flushed(&mut w, &bytes).is_err() {
                        d.fetch_add(1, Ordering::Relaxed);
                    }
                    p.fetch_sub(1, Ordering::Relaxed);
                }
            });
        Self {
            tx,
            dropped,
            pending,
        }
    }

    /// 1 行を積む。ブロックしない。積めなければ件数へ集約して false。
    pub fn submit(&self, line: String) -> bool {
        self.pending.fetch_add(1, Ordering::Relaxed);
        match self.tx.try_send(line) {
            Ok(()) => true,
            Err(_) => {
                self.pending.fetch_sub(1, Ordering::Relaxed);
                self.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// [`Self::submit`] と同じ。ただし専用 thread が居なければ、プロセスの stderr へ待たずに直接書く（Linux。#4930）。
    ///
    /// - 前提: 本番の書き先は [`stderr_sink`]（監査の欠落の診断だけに使う）
    /// - 直接書けなければ件数へ集約して false
    pub(crate) fn submit_or_write_stderr(&self, line: String) -> bool {
        self.submit_or(line, write_stderr_without_waiting)
    }

    /// [`Self::submit`] と同じ。専用 thread が居なければ `direct` に渡し、false なら件数へ集約する。
    fn submit_or(&self, line: String, direct: impl FnOnce(String) -> bool) -> bool {
        self.pending.fetch_add(1, Ordering::Relaxed);
        let delivered = match self.tx.try_send(line) {
            Ok(()) => return true,
            Err(std::sync::mpsc::TrySendError::Disconnected(line)) => direct(line),
            Err(std::sync::mpsc::TrySendError::Full(_)) => false,
        };
        self.pending.fetch_sub(1, Ordering::Relaxed);
        if !delivered {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        delivered
    }

    /// 捨てた行の累計（まだ通知行にしていない分）。
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// 書き出し待ちが空になるまで最大 `timeout` 待つ（終了時の最後の書き出し用。書き込みが止まっていても返る）。
    pub fn wait_idle(&self, timeout: Duration) {
        let deadline = std::time::Instant::now() + timeout;
        while self.pending.load(Ordering::Relaxed) > 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl LineSink {
    /// 書き出し待ちが空になるまで最大 `timeout` 待ち、空になったか（積んだ行が全て書き出されたか）を返す。
    ///
    /// [`Self::wait_idle`] と違い結果を返すので、短命プロセス（shim の delete 等）が終了前に行の欠落を検知できる
    /// （REPAIR-4・REPAIR-5）。書き込みが止まっていても `timeout` で返る。
    pub fn flush(&self, timeout: Duration) -> bool {
        self.wait_idle(timeout);
        self.pending.load(Ordering::Relaxed) == 0
    }
}

/// プロセスの stderr へ [`write_without_waiting`] で書く。Linux 以外では書かずに false。
fn write_stderr_without_waiting(line: String) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsFd as _;
        std::io::stderr()
            .as_fd()
            .try_clone_to_owned()
            .is_ok_and(|fd| write_without_waiting(&fd.into(), &line))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = line;
        false
    }
}

/// 待たないと言い切れる `file` にだけ 1 行を書き、全部書けたかを返す（REPAIR-5・#4930）。
///
/// - FIFO: 専用の `O_NONBLOCK` 記述に開き直して書く（満杯なら即 false）
/// - AF_UNIX の socket: `MSG_DONTWAIT` で送る（満杯なら即 false）
/// - それ以外（端末・通常ファイル・開き直せない FIFO）: 書き込みが止まり得るため、書かずに false
#[cfg(target_os = "linux")]
fn write_without_waiting(file: &std::fs::File, line: &str) -> bool {
    use fandhe_container_core::exec::{DiagnosticDelivery, emit_diagnostic_line_to};
    use std::os::fd::AsFd as _;
    /// Linux の `PIPE_BUF`。これ以下の書き込みは分割されない。
    const MAX: usize = 4096;
    if line.len() >= MAX {
        return false;
    }
    if let Some(mut own) = crate::streaming::supervisor_attach::reopen_pipe_nonblocking(file) {
        let bytes = format!("{line}\n").into_bytes();
        return own.write(&bytes).is_ok_and(|n| n == bytes.len());
    }
    emit_diagnostic_line_to(file.as_fd(), line) == DiagnosticDelivery::Sent
}

/// プロセス共通の stderr 書き出し口（初回利用時に専用 thread を起こす）。
pub fn stderr_sink() -> &'static LineSink {
    static SINK: OnceLock<LineSink> = OnceLock::new();
    SINK.get_or_init(|| LineSink::spawn(Box::new(std::io::stderr()), SINK_CAPACITY))
}

/// 積まれた監査行を `sink` へ渡す。積めた行数を返す（積めない行は件数へ集約され、受付に影響しない）。
pub fn drain_audit_to(buf: &Mutex<JsonLinesPeerAuthObserver>, sink: &LineSink) -> usize {
    let lines = lock(buf).drain_lines();
    lines.into_iter().filter(|l| sink.submit(l.clone())).count()
}

/// `period` ごとに監査行を stderr 書き出し口へ渡し続ける（呼び出し側が abort して止める）。
pub async fn audit_drain_loop(buf: Arc<Mutex<JsonLinesPeerAuthObserver>>, period: Duration) {
    loop {
        tokio::time::sleep(period).await;
        drain_audit_to(&buf, stderr_sink());
    }
}

/// 記録器の集計を `export_json_lines` の形式で行に分けて返す（行の一覧と集計対象の操作の種類数。符号化の失敗は `None`）。
///
/// shim の起動時の走査（`shim::startup_sweep`）と終了時の書き出し（`shim::serve_end`）が共有する。1 回のスナップショットで
/// 種類数と行を得るので、呼び出し側の「0 件なら出さない」の判定と出力の時点がずれない（CRI-5・REPAIR-4）。
#[cfg(target_os = "linux")]
pub(crate) fn op_stats_lines(recorder: &OpRecorder) -> Option<(Vec<String>, usize)> {
    let mut buf: Vec<u8> = Vec::new();
    let report = recorder.export_json_lines(Some(&mut buf)).ok()?;
    let lines = String::from_utf8_lossy(&buf)
        .lines()
        .map(str::to_owned)
        .collect();
    Some((lines, report.ops()))
}

/// 操作統計を JSON Lines で `sink` へ渡す。積めた行数（符号化失敗時は 0）を返す。
pub fn export_op_stats_to(recorder: &OpRecorder, sink: &LineSink) -> usize {
    let mut out: Vec<u8> = Vec::new();
    match recorder.export_json_lines(Some(&mut out)) {
        Ok(_) => String::from_utf8_lossy(&out)
            .lines()
            .filter(|l| sink.submit((*l).to_string()))
            .count(),
        Err(_) => 0,
    }
}

/// 複数の記録器の操作統計を、記録器ごとのブロック（各ブロックは自分の `op_stats_meta` 行で終わる）として順に `sink` へ渡す。
/// 積めた行数の合計を返す（共有記録器と oci 専用記録器を分けて持つため。REPAIR-4）。
pub fn export_many_to(recorders: &[Arc<OpRecorder>], sink: &LineSink) -> usize {
    export_cycle(recorders, sink, None).stderr_lines
}

/// スナップショットを原子的に置き換える口（[`OpStatsFileSink`] の書き込み先）。本番は [`SnapshotTarget`]、
/// 試験では詰まる・失敗する fake に差し替える。
trait SnapshotWrite: Send {
    fn replace(&self, contents: &[u8]) -> Result<(), SnapshotError>;
}

impl SnapshotWrite for SnapshotTarget {
    fn replace(&self, contents: &[u8]) -> Result<(), SnapshotError> {
        SnapshotTarget::replace(self, contents).map(drop)
    }
}

/// [`OpStatsFileSink::submit`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileSubmit {
    /// 書き込み thread に渡した。
    Queued,
    /// 前の書き込みが終わっていないので、この周期は飛ばして数えた。
    SkippedBusy,
    /// 書き込み thread が使えない（失敗として数えた）。
    Unavailable,
    /// 記録器の符号化に失敗したため、この周期のファイルは書かなかった（失敗として数えた）。
    EncodeFailed,
}

/// [`OpStatsFileSink`] の累計（観測用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct OpStatsFileCounts {
    /// 置き換えに成功した回数。
    pub written: u64,
    /// 仕事中のため飛ばした周期の回数。
    pub skipped_busy: u64,
    /// サイズ上限超過で書かなかった回数。
    pub too_large: u64,
    /// 書き込み失敗（thread 不在・符号化失敗を含む）の回数。
    pub failed: u64,
}

#[derive(Default)]
struct FileCounters {
    written: AtomicU64,
    skipped_busy: AtomicU64,
    too_large: AtomicU64,
    failed: AtomicU64,
}

struct FileSinkInner {
    tx: std::sync::mpsc::SyncSender<Vec<u8>>,
    busy: AtomicBool,
    counters: FileCounters,
    notices: LineSink,
}

/// 操作統計のスナップショットファイル（`docs/design/cri-op-stats-export.md` 案 C。CRI-6・REPAIR-4・REPAIR-5・SEC-4）の
/// 書き込み口。書き込みは専用 OS thread だけが行い、送り手（`op_stats_export_loop_with` の task。current_thread ランタイム上）は
/// ブロックしない。前の書き込みが終わっていなければその周期は飛ばして数える（同時に抱えるスナップショットは高々 1 つ）。
///
/// 失敗（上限超過・書き込み失敗）と飛ばしは黙って捨てず、固定語彙の 1 行（パス・errno・コンテナ ID を含めない）を
/// `notices`（本番は stderr の [`LineSink`]）へ残す。呼び出し元は `main.rs` が `spawn` し、
/// [`op_stats_export_loop_with`] へ渡す（`--op-stats-file` 指定時のみ。停止時は [`write_final_snapshot`] が最後の 1 回を書く）。
///
/// 1 周期分の操作統計（記録器ごとのブロックを CRI → ライフサイクル → oci の順に連結。版のヘッダ行は付けない）を専用
/// thread が `SnapshotTarget::replace` で原子的に置き換える。失敗・飛ばしは `op_stats_file_failed` / `op_stats_file_skipped`
/// の固定語彙の行で残す。本番は CRI 記録器・ライフサイクル記録器・oci 専用記録器の 3 つで、1 周期に `op_stats_meta` 行が 3
/// 行出る（この順）。
#[derive(Clone)]
pub struct OpStatsFileSink {
    inner: Arc<FileSinkInner>,
}

impl OpStatsFileSink {
    /// `target` へ書く thread を起こす。thread を作れなければ `Err` を返す（呼び出し側は起動を中止する。fail-closed）。
    pub fn spawn(target: SnapshotTarget, notices: LineSink) -> std::io::Result<Self> {
        Self::spawn_with(
            |job| {
                std::thread::Builder::new()
                    .name("cri-op-stats-file".into())
                    .spawn(job)
                    .map(drop)
            },
            Box::new(target),
            notices,
        )
    }

    /// [`Self::spawn`] の本体。thread の生成器と書き込み先を差し替えられる（試験用）。
    fn spawn_with(
        start: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
        writer: Box<dyn SnapshotWrite>,
        notices: LineSink,
    ) -> std::io::Result<Self> {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(1);
        let inner = Arc::new(FileSinkInner {
            tx,
            busy: AtomicBool::new(false),
            counters: FileCounters::default(),
            notices,
        });
        // thread は Weak で持つ。送り手が全て落ちると rx が閉じて終わる（join しない）。
        let weak = Arc::downgrade(&inner);
        start(Box::new(move || {
            while let Ok(bytes) = rx.recv() {
                let result = writer.replace(&bytes);
                let Some(inner) = weak.upgrade() else { return };
                match result {
                    Ok(()) => {
                        inner.counters.written.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(SnapshotError::TooLarge) => {
                        let n = inner.counters.too_large.fetch_add(1, Ordering::Relaxed) + 1;
                        inner.notice_failed(SnapshotError::TooLarge.code(), n);
                    }
                    Err(e) => {
                        let n = inner.counters.failed.fetch_add(1, Ordering::Relaxed) + 1;
                        inner.notice_failed(e.code(), n);
                    }
                }
                inner.busy.store(false, Ordering::Release);
            }
        }))?;
        Ok(Self { inner })
    }

    /// スナップショット 1 つを書き込み thread へ渡す。ブロックしない。
    pub fn submit(&self, snapshot: Vec<u8>) -> FileSubmit {
        let inner = &self.inner;
        if inner
            .busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            let n = inner.counters.skipped_busy.fetch_add(1, Ordering::Relaxed) + 1;
            inner.notices.submit(format!(
                "{{\"event\":\"op_stats_file_skipped\",\"outcome\":\"error\",\"reason\":\"busy\",\"count\":{n}}}"
            ));
            return FileSubmit::SkippedBusy;
        }
        if inner.tx.try_send(snapshot).is_err() {
            inner.busy.store(false, Ordering::Release);
            let n = inner.counters.failed.fetch_add(1, Ordering::Relaxed) + 1;
            inner.notice_failed("writer_unavailable", n);
            return FileSubmit::Unavailable;
        }
        FileSubmit::Queued
    }

    /// 符号化に失敗してスナップショットを作れなかった周期を失敗として数え、行を残す。
    fn note_encode_failure(&self) {
        let n = self.inner.counters.failed.fetch_add(1, Ordering::Relaxed) + 1;
        self.inner.notice_failed("encode_failed", n);
    }

    /// 最後の書き出しが期限内に済まなかったことを失敗として数え、固定語彙の行を残す（[`write_final_snapshot`]）。
    fn note_final_timeout(&self) {
        let n = self.inner.counters.failed.fetch_add(1, Ordering::Relaxed) + 1;
        self.inner.notice_failed("final_timeout", n);
    }

    /// 累計を返す。
    pub fn counts(&self) -> OpStatsFileCounts {
        let c = &self.inner.counters;
        OpStatsFileCounts {
            written: c.written.load(Ordering::Relaxed),
            skipped_busy: c.skipped_busy.load(Ordering::Relaxed),
            too_large: c.too_large.load(Ordering::Relaxed),
            failed: c.failed.load(Ordering::Relaxed),
        }
    }

    /// 書き込みが終わる（仕事中でなくなる）まで最大 `timeout` 待ち、終わったかを返す。
    /// 停止時の最後の書き出しと試験用。書き込みが止まっていても `timeout` で返る。
    pub fn wait_idle(&self, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        while self.inner.busy.load(Ordering::Acquire) {
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        true
    }
}

impl FileSinkInner {
    /// 失敗の固定語彙の行を残す。`reason` は固定語彙（`SnapshotError::code()` など）だけを渡す（SEC-4）。
    fn notice_failed(&self, reason: &str, count: u64) {
        self.notices.submit(format!(
            "{{\"event\":\"op_stats_file_failed\",\"outcome\":\"error\",\"reason\":\"{reason}\",\"count\":{count}}}"
        ));
    }
}

/// [`export_cycle`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpStatsCycle {
    /// stderr 側へ積めた行数。
    pub stderr_lines: usize,
    /// ファイル sink を渡したときの結果（渡さなければ `None`）。
    pub file: Option<FileSubmit>,
}

/// 1 周期分の操作統計を、記録器ごとに 1 回だけ符号化して `stderr` へ行で渡し、`file` があれば
/// 同じ内容を連結した 1 つのスナップショット（共有 → oci の順。既存の JSON Lines のまま）としてファイル sink へ渡す。
/// どちらもブロックしない。1 ブロックでも符号化に失敗したら、不完全なスナップショットを出さないためその周期のファイルは書かない。
pub fn export_cycle(
    recorders: &[Arc<OpRecorder>],
    stderr: &LineSink,
    file: Option<&OpStatsFileSink>,
) -> OpStatsCycle {
    let mut snapshot: Vec<u8> = Vec::new();
    let mut encode_ok = true;
    let mut stderr_lines = 0;
    for r in recorders {
        match encode_block(r) {
            Some(block) => {
                stderr_lines += String::from_utf8_lossy(&block)
                    .lines()
                    .filter(|l| stderr.submit((*l).to_string()))
                    .count();
                snapshot.extend_from_slice(&block);
            }
            None => encode_ok = false,
        }
    }
    let file = file.map(|f| {
        if encode_ok {
            f.submit(snapshot)
        } else {
            f.note_encode_failure();
            FileSubmit::EncodeFailed
        }
    });
    OpStatsCycle { stderr_lines, file }
}

/// 記録器 1 つ分のブロック（JSON Lines。`op_stats_meta` 行で終わる）を符号化する。失敗は `None`。
fn encode_block(recorder: &OpRecorder) -> Option<Vec<u8>> {
    let mut block: Vec<u8> = Vec::new();
    recorder.export_json_lines(Some(&mut block)).ok()?;
    Some(block)
}

/// 停止時の最後のスナップショットを `budget` 以内で 1 回書く（CRI-6・REPAIR-4・REPAIR-5）。
/// `main.rs` が、周期の task を止めランタイムを畳んだ後（周期の送り手がいない状態）に呼ぶ。期限は `budget` 全体で 1 つ:
/// 書き込み中の分を待つ → ファイル用だけに符号化して渡す（stderr へはブロックを出さない）→ 書き終わるのを待つ。
/// 期限を超えたら諦めて `final_timeout` の行を残し、停止を続ける（無期限に待たない）。成否は書き込み thread の累計
/// （[`OpStatsFileCounts::written`]）が増えたかで判定する。
pub fn write_final_snapshot(
    recorders: &[Arc<OpRecorder>],
    file: &OpStatsFileSink,
    budget: Duration,
) -> FinalSnapshot {
    let deadline = std::time::Instant::now() + budget;
    let remaining = || deadline.saturating_duration_since(std::time::Instant::now());
    if !file.wait_idle(remaining()) {
        file.note_final_timeout();
        return FinalSnapshot::TimedOut;
    }
    let mut snapshot: Vec<u8> = Vec::new();
    for r in recorders {
        match encode_block(r) {
            Some(block) => snapshot.extend_from_slice(&block),
            None => {
                file.note_encode_failure();
                return FinalSnapshot::EncodeFailed;
            }
        }
    }
    let before = file.counts().written;
    match file.submit(snapshot) {
        FileSubmit::Queued => {}
        FileSubmit::EncodeFailed => return FinalSnapshot::EncodeFailed,
        FileSubmit::Unavailable => return FinalSnapshot::Failed,
        // 直前に空きを確認済みのため通常は起きない。起きたら書けていないので諦めた扱いにする。
        FileSubmit::SkippedBusy => {
            file.note_final_timeout();
            return FinalSnapshot::TimedOut;
        }
    }
    if !file.wait_idle(remaining()) {
        file.note_final_timeout();
        return FinalSnapshot::TimedOut;
    }
    if file.counts().written > before {
        FinalSnapshot::Written
    } else {
        FinalSnapshot::Failed
    }
}

/// `period` ごとに操作統計を stderr 書き出し口へ渡し続ける（呼び出し側が abort して止める）。
pub async fn op_stats_export_loop(recorder: Arc<OpRecorder>, period: Duration) {
    op_stats_export_loop_many(vec![recorder], period).await;
}

/// [`op_stats_export_loop`] の複数記録器版。1 周期に記録器の数だけブロック（`op_stats_meta` 行も同数）が出る
/// （本番は CRI・ライフサイクル・oci 専用の順）。
pub async fn op_stats_export_loop_many(recorders: Vec<Arc<OpRecorder>>, period: Duration) {
    op_stats_export_loop_with(recorders, period, stderr_sink().clone(), None).await;
}

/// [`op_stats_export_loop_many`] の出力先を差し替えられる版。`file` が `Some` なら、同じ周期の内容をスナップショットファイルへも
/// 渡す。`None` の挙動は `op_stats_export_loop_many` と同じ。`main.rs` は、`--op-stats-file` が
/// 有効なときに [`spawn_op_stats_file_sink`] した sink をここへ渡す。
pub async fn op_stats_export_loop_with(
    recorders: Vec<Arc<OpRecorder>>,
    period: Duration,
    stderr: LineSink,
    file: Option<OpStatsFileSink>,
) {
    loop {
        tokio::time::sleep(period).await;
        export_cycle(&recorders, &stderr, file.as_ref());
    }
}

#[cfg(test)]
mod op_stats_file_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_container_core::observability::{OpName, OpOutcome};

    /// 拒否が無ければ何も書かない。拒否の構築は `#[non_exhaustive]` のため plugin 側の試験が担う。
    #[test]
    fn empty_audit_buffer_writes_nothing() {
        let (obs, buf) = SharedPeerAuthObserver::new();
        fn assert_send<T: Send>(_: &T) {}
        assert_send(&obs);
        let sink = LineSink::spawn(Box::new(std::io::sink()), 4);
        assert_eq!(drain_audit_to(&buf, &sink), 0);
        assert_eq!(sink.dropped(), 0);
    }

    /// 書き込み先が止まっても submit はブロックせず、あふれた分は件数へ集約される（REPAIR-5・SEC-4）。
    #[test]
    fn stalled_writer_does_not_block_and_counts_drops() {
        struct Stall(std::sync::mpsc::Receiver<()>);
        impl Write for Stall {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                let _ = self.0.recv();
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (gate, rx) = std::sync::mpsc::channel();
        let sink = LineSink::spawn(Box::new(Stall(rx)), 2);
        let accepted = (0..20).filter(|i| sink.submit(format!("l{i}"))).count();
        assert!(accepted <= 4, "accepted={accepted}");
        assert_eq!(sink.dropped(), (20 - accepted) as u64);
        sink.wait_idle(Duration::from_millis(20));
        drop(gate);
    }

    /// 書き込み失敗は欠落件数へ加算され、復旧後の通知行で報告されて件数が 0 に戻る（SEC-4）。
    #[test]
    fn write_failure_is_counted_and_reported_after_recovery() {
        #[derive(Clone)]
        struct Flaky(Arc<Mutex<Vec<u8>>>, Arc<std::sync::atomic::AtomicBool>);
        impl Write for Flaky {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                if self.1.load(Ordering::Relaxed) {
                    return Err(std::io::Error::other("broken pipe"));
                }
                lock(&self.0).extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let out = Arc::new(Mutex::new(Vec::new()));
        let failing = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let sink = LineSink::spawn(Box::new(Flaky(out.clone(), failing.clone())), 8);
        assert!(sink.submit("a".into()));
        assert!(sink.submit("b".into()));
        sink.wait_idle(Duration::from_secs(5));
        assert_eq!(sink.dropped(), 2);
        failing.store(false, Ordering::Relaxed);
        assert!(sink.submit("c".into()));
        sink.wait_idle(Duration::from_secs(5));
        let text = String::from_utf8(lock(&out).clone()).unwrap();
        assert!(text.contains("\"count\":2"), "{text}");
        assert!(text.ends_with("c\n"), "{text}");
        assert_eq!(sink.dropped(), 0);
    }

    /// REPAIR-5・#4930: 直接書く経路は、空きのある pipe へ 1 行を書き、満杯の pipe では待たずに諦める。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair5_4930_direct_write_never_waits_on_a_full_pipe() {
        use std::io::Read as _;
        let (mut reader, writer) = std::io::pipe().expect("pipe");
        let file = || std::fs::File::from(std::os::fd::OwnedFd::from(writer.try_clone().unwrap()));
        assert!(write_without_waiting(&file(), "{\"a\":1}"));
        let mut got = [0u8; 8];
        reader.read_exact(&mut got).expect("read the line");
        assert_eq!(&got, b"{\"a\":1}\n");

        let (tx, rx) = std::sync::mpsc::channel();
        let full = file();
        std::thread::spawn(move || {
            while write_without_waiting(&full, &"x".repeat(4095)) {}
            let _ = tx.send(write_without_waiting(&full, "y"));
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(false));
        assert!(!write_without_waiting(&file(), &"z".repeat(4096)));
        drop(reader);
    }

    /// REPAIR-5・#4930: 直接書く経路は、AF_UNIX の socket へ 1 行を送り、送信バッファが満杯なら待たずに諦める。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair5_4930_direct_write_never_waits_on_a_full_socket() {
        use std::io::Read as _;
        let (mut reader, writer) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let file = std::fs::File::from(std::os::fd::OwnedFd::from(writer));
        assert!(write_without_waiting(&file, "{\"a\":1}"));
        let mut got = [0u8; 8];
        reader.read_exact(&mut got).expect("read the line");
        assert_eq!(&got, b"{\"a\":1}\n");

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            while write_without_waiting(&file, &"x".repeat(1023)) {}
            let _ = tx.send(write_without_waiting(&file, &"x".repeat(1023)));
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(false));
        drop(reader);
    }

    /// REPAIR-5・SEC-4・#4930: 専用 thread が居なくても、待ち得る書き先（端末・通常ファイル・開き直せない FIFO）には書かず、
    /// 待たずに件数へ集約する。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair5_4930_direct_write_skips_targets_that_may_block() {
        /// 1 行でも書けば端末の空きを使い切って止まる量。
        const LINES: u64 = 64;
        let path = std::env::temp_dir().join(format!("fandhe-cri-4930-{}", std::process::id()));
        let regular = std::fs::File::create_new(&path).expect("create a regular file");
        let terminal = std::fs::File::options()
            .read(true)
            .write(true)
            .open("/dev/ptmx")
            .expect("open a terminal");
        assert!(std::io::IsTerminal::is_terminal(&terminal));
        let (reader, writer) = std::io::pipe().expect("pipe");
        // 読み手の居ない FIFO は `O_NONBLOCK` で開き直せない（`ENXIO`）。
        drop(reader);
        let fifo = std::fs::File::from(std::os::fd::OwnedFd::from(writer));
        for (name, file) in [("regular", regular), ("terminal", terminal), ("fifo", fifo)] {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let (line_tx, line_rx) = std::sync::mpsc::sync_channel(1);
                drop(line_rx);
                let sink = LineSink {
                    tx: line_tx,
                    dropped: Arc::new(AtomicU64::new(0)),
                    pending: Arc::new(AtomicUsize::new(0)),
                };
                let written = (0..LINES)
                    .filter(|_| {
                        sink.submit_or("x".repeat(4095), |l| write_without_waiting(&file, &l))
                    })
                    .count();
                let _ = tx.send((written, sink.dropped()));
            });
            let got = rx.recv_timeout(Duration::from_secs(10));
            assert_eq!(got, Ok((0, LINES)), "{name}");
        }
        let written = std::fs::metadata(&path).expect("stat").len();
        let _ = std::fs::remove_file(&path);
        assert_eq!(written, 0);
    }

    /// 通知行の書き出しに失敗したら件数は保持される（SEC-4）。
    #[test]
    fn notice_failure_keeps_dropped_count() {
        struct FailNotice;
        impl Write for FailNotice {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                if String::from_utf8_lossy(b).contains("telemetry_dropped") {
                    return Err(std::io::Error::other("full"));
                }
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let sink = LineSink::spawn(Box::new(FailNotice), 1);
        sink.dropped.store(3, Ordering::Relaxed);
        assert!(sink.submit("x".into()));
        sink.wait_idle(Duration::from_secs(5));
        assert_eq!(sink.dropped(), 3);
    }

    /// テスト用の sink: 記録を溜める。`gate` が `Some` なら受信するまで `record` を止める。
    struct VecSink {
        records: Mutex<Vec<AuditRecord>>,
        gate: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        /// `record` が gate に入った（ワーカーが sink で止まった）ことを試験へ知らせる。
        entered: std::sync::atomic::AtomicBool,
        fail: bool,
    }

    impl VecSink {
        fn new(fail: bool) -> Arc<Self> {
            Arc::new(Self {
                records: Mutex::new(Vec::new()),
                gate: Mutex::new(None),
                entered: std::sync::atomic::AtomicBool::new(false),
                fail,
            })
        }
    }

    impl AuditSink for VecSink {
        fn record(
            &self,
            record: &AuditRecord,
        ) -> Result<(), fandhe_container_core::traits::TraitError> {
            let gate = lock(&self.gate).take();
            if let Some(rx) = gate {
                self.entered.store(true, Ordering::SeqCst);
                let _ = rx.recv();
            }
            if self.fail {
                return Err(fandhe_container_core::traits::TraitError::new(
                    fandhe_container_core::traits::ErrorCode::Internal,
                    "stub failure",
                ));
            }
            lock(&self.records).push(record.clone());
            Ok(())
        }
    }

    #[derive(Clone)]
    struct Collect(Arc<Mutex<Vec<u8>>>);
    impl Write for Collect {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            lock(&self.0).extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// SEC-4・PLUG-12: plugin 側の 4 理由が core の語彙へ写る。
    #[test]
    fn sec4_2484_reason_mapping_is_exact() {
        let cases = [
            (
                PeerAuthRejectReason::UidMismatch,
                "plugin_peer_uid_mismatch",
            ),
            (
                PeerAuthRejectReason::PeerUidUnavailable,
                "plugin_peer_uid_unavailable",
            ),
            (
                PeerAuthRejectReason::PidMismatch,
                "plugin_peer_pid_mismatch",
            ),
            (
                PeerAuthRejectReason::PeerPidUnavailable,
                "plugin_peer_pid_unavailable",
            ),
        ];
        for (reason, token) in cases {
            assert_eq!(plugin_peer_rejection(reason).as_str(), token);
        }
    }

    /// SEC-4: 1 回の受付の最大件数（LIMIT + 1 = 17）を連続で積んでも全件 sink に届く。
    #[test]
    fn sec4_2484_max_burst_is_not_dropped() {
        let sink = VecSink::new(false);
        let notices = LineSink::spawn(Box::new(std::io::sink()), 4);
        let fwd =
            PeerAuditForwarder::spawn(sink.clone(), PEER_AUDIT_QUEUE_CAPACITY, notices).unwrap();
        let burst = UDS_ACCEPT_PEER_REJECTION_LIMIT as usize + 1;
        assert_eq!(burst, 17);
        for _ in 0..burst {
            fwd.submit_rejection(
                PluginPeerRejection::PeerUidMismatch,
                std::path::Path::new("/run/p/cri.sock"),
            );
        }
        fwd.wait_idle(Duration::from_secs(5));
        let records = lock(&sink.records);
        assert_eq!(records.len(), 17);
        assert_eq!(fwd.dropped(), 0);
        let first = records.first().unwrap();
        assert_eq!(
            first.reason().map(|r| r.as_str()),
            Some("plugin_peer_uid_mismatch")
        );
        assert_eq!(first.path(), Some(std::path::Path::new("/run/p/cri.sock")));
    }

    /// REPAIR-5・SEC-4: sink が止まっても submit はブロックせず、あふれた分は件数に集約され通知される。
    #[test]
    fn repair5_2484_stalled_sink_does_not_block_and_reports_drops() {
        let sink = VecSink::new(false);
        let (gate, rx) = std::sync::mpsc::channel();
        *lock(&sink.gate) = Some(rx);
        let out = Arc::new(Mutex::new(Vec::new()));
        let notices = LineSink::spawn(Box::new(Collect(out.clone())), 8);
        let fwd = PeerAuditForwarder::spawn(sink.clone(), 2, notices.clone()).unwrap();
        let reject = || {
            fwd.submit_rejection(
                PluginPeerRejection::PeerUidMismatch,
                std::path::Path::new("/s.sock"),
            )
        };
        // ワーカーが sink の gate で止まるまで待つ。ワーカーは記録を取り出す前に欠落件数を通知して引くため、
        // 止まる前に溢れさせると件数が引かれて下限が不定になる（間欠失敗の原因）。
        reject();
        let wait = std::time::Instant::now() + Duration::from_secs(5);
        while !sink.entered.load(Ordering::SeqCst) {
            assert!(
                std::time::Instant::now() < wait,
                "worker never entered sink"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let started = std::time::Instant::now();
        for _ in 0..20 {
            reject();
        }
        assert!(started.elapsed() < Duration::from_secs(2));
        // ワーカーは止まっているので引かれない。キュー容量 2 が埋まり、残り 18 件がちょうど欠落になる。
        let dropped = fwd.dropped();
        assert_eq!(dropped, 18);
        drop(gate);
        fwd.wait_idle(Duration::from_secs(5));
        // 次の記録（または 1 秒の周期）で欠落が通知される。
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while fwd.dropped() > 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(fwd.dropped(), 0);
        notices.wait_idle(Duration::from_secs(5));
        let text = String::from_utf8(lock(&out).clone()).unwrap();
        assert!(
            text.contains(&format!(
                "{{\"event\":\"plugin_peer_audit_dropped\",\"outcome\":\"error\",\"count\":{dropped}}}"
            )),
            "{text}"
        );
    }

    /// SEC-4・PLUG-12: thread を作れないときは `Err` を返し、黙って欠落口を返さない。
    #[test]
    fn sec4_2484_spawn_failure_is_returned() {
        let sink = VecSink::new(false);
        let notices = LineSink::spawn(Box::new(std::io::sink()), 4);
        let r = PeerAuditForwarder::spawn_with(
            |_job| Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
            sink,
            8,
            notices,
        );
        assert_eq!(
            r.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::WouldBlock)
        );
    }

    /// SEC-4: sink が失敗したら黙らず固定語彙の通知行を出す。
    #[test]
    fn sec4_2484_sink_failure_is_reported() {
        let sink = VecSink::new(true);
        let out = Arc::new(Mutex::new(Vec::new()));
        let notices = LineSink::spawn(Box::new(Collect(out.clone())), 8);
        let fwd = PeerAuditForwarder::spawn(sink, 8, notices.clone()).unwrap();
        fwd.submit_rejection(
            PluginPeerRejection::PeerPidMismatch,
            std::path::Path::new("/s.sock"),
        );
        fwd.wait_idle(Duration::from_secs(5));
        notices.wait_idle(Duration::from_secs(5));
        let text = String::from_utf8(lock(&out).clone()).unwrap();
        assert_eq!(
            text,
            "{\"event\":\"plugin_peer_audit_unavailable\",\"outcome\":\"error\",\"reason\":\"plugin_peer_pid_mismatch\"}\n"
        );
    }

    #[test]
    fn op_stats_are_exported_with_meta_line() {
        let r = OpRecorder::new();
        r.record(
            &OpName::new("cri.run_pod_sandbox").unwrap(),
            OpOutcome::Success,
            Duration::from_millis(3),
        )
        .unwrap();
        #[derive(Clone)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                lock(&self.0).extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf(Arc::new(Mutex::new(Vec::new())));
        let sink = LineSink::spawn(Box::new(buf.clone()), 16);
        assert_eq!(export_op_stats_to(&r, &sink), 2);
        sink.wait_idle(Duration::from_secs(5));
        let text = String::from_utf8(lock(&buf.0).clone()).unwrap();
        assert!(text.contains("cri.run_pod_sandbox"), "{text}");
    }

    /// REPAIR-4: 2 つの記録器は記録器ごとのブロック（データ行 + `op_stats_meta` 行）で、共有・oci の順に出る。
    #[test]
    fn op_stats_many_exports_one_block_per_recorder() {
        let mk = |n: &str| {
            let r = Arc::new(OpRecorder::new());
            r.record(
                &OpName::new(n).unwrap(),
                OpOutcome::Success,
                Duration::from_millis(1),
            )
            .unwrap();
            r
        };
        let recorders = vec![mk("cri.run_pod_sandbox"), mk("oci.layer.extract")];
        #[derive(Clone)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                lock(&self.0).extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf(Arc::new(Mutex::new(Vec::new())));
        let sink = LineSink::spawn(Box::new(buf.clone()), 16);
        assert_eq!(export_many_to(&recorders, &sink), 4);
        sink.wait_idle(Duration::from_secs(5));
        let text = String::from_utf8(lock(&buf.0).clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{text}");
        assert!(lines[0].contains("cri.run_pod_sandbox"), "{text}");
        assert!(lines[1].contains("op_stats_meta"), "{text}");
        assert!(lines[2].contains("oci.layer.extract"), "{text}");
        assert!(lines[3].contains("op_stats_meta"), "{text}");
    }
}

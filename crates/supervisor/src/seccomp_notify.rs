//! seccomp の通知を受けて記録し、`-EPERM` で応答する listener ループ（SEC-4・REPAIR-5・SUP-2・TASK-41 追補。
//! 監査配送 3/6。方式は `docs/design/audit-delivery.md`）。
//!
//! # 役割と呼び出し文脈
//! 本番 launcher は supervisor の start 経路の opt-in で ERRNO 側の 43 件の syscall を `SECCOMP_RET_USER_NOTIF` にし、
//! PID 1 が `NEW_LISTENER` 付きで載せた listener fd を supervisor へ渡す（core の `exec::seccomp_listener`）。
//! 本モジュールの [`SeccompNotifyHub`] は、その listener を監視の間保持し、専用スレッドで通知を読んで
//! 「PID を対象自身の PID namespace の値へ変換 → cookie 検証 → 記録 → `-EPERM` 応答」を行う。
//! 呼び出し元は `start_entry::run_supervised`（初回の listener）と `restart::LauncherRelauncher`（再 launch のたび）。
//!
//! # 守ること（SEC-4。詳細は `NotifySource::deny_eperm`・`respond`・`NotifyConfig` と各定数の doc）
//! - **許可しない**: 応答は `-EPERM` の 1 種類だけで、記録の可否に関わらず必ず応答する
//! - **対象を止め続けない（REPAIR-5）**: 記録の完了は通知ごとに `NotifyConfig` の応答の期限まで待ち、超えても応答する。
//!   記録は別スレッド（recorder）で行い、sink が詰まっても後続の受信と応答期限は遅れず、有界(`MAX_IN_FLIGHT`)の
//!   待ち行列の上限を超えた分は待たずに拒否応答する
//! - **洪水で DoS されない**: 記録の段にだけトークンバケットと有界キューを置き、超えた分は記録せず待たずに応答する（集計のみ）
//! - **取り違えない**: `/proc/<tid>/status` を読んだ **後** に `ID_VALID` で cookie を検証し、無効なら記録しない（pid の再利用対策）
//! - **応答を送れなくなったら閉じる**: 再送の上限まで送れないとき（応答者のスレッドが終了したときも）は listener を閉じ、
//!   カーネルが待機中の syscall を `ENOSYS` で解く（許可に倒れない）
//! - **監査の保証範囲**: 記録されるのはランタイムが載せた最終フィルタ(`USER_NOTIF`)による拒否だけ（`SeccompNotifyHub` の doc）
//!
//! # 範囲（REPAIR-3）
//! 記録先を作れないときの起動拒否は入口（`start_entry::require_seccomp_audit_sink`）が行い、本モジュールは起動した後に
//! 記録に失敗した分の `unrecorded` の集計とログまで。exec 経路（SUP-6）の応答者は下の [`ExecResponder`]。ハブへの exec の
//! listener の 2 段目の受け渡し（案 A）は採らない判断（#2632。`audit-delivery.md` 9.4。再評価の条件も同所）。

use std::collections::VecDeque;
use std::io::Read as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use fandhe_container_core::audit_log::{
    AuditSink, AuditTimestamp, SeccompDenialReport, record_seccomp_denial_for,
    record_seccomp_denial_for_until,
};
use fandhe_container_core::traits::{ContainerId, ErrorCode, ErrorDetail, TraitError};

use crate::notified_thread::NotifiedThread;

/// 1 件の応答を待つ記録の完了の上限（既定。REPAIR-5）。
pub const NOTIFY_RESPONSE_DEADLINE: Duration = Duration::from_secs(1);
/// 応答の期限として受け付ける最大値（これを超える指定は拒否する。対象が止まる時間の上限）。
pub const MAX_RESPONSE_DEADLINE: Duration = Duration::from_secs(5);
/// recorder の有界キューの容量。
pub const RECORD_QUEUE_CAPACITY: usize = 64;
/// 記録のレート（件/秒）とバースト。
pub const RECORD_RATE_PER_SEC: u32 = 20;
/// トークンバケットのバースト（一度に記録できる件数）。
pub const RECORD_BURST: u32 = 64;
/// listener を待つ 1 回の長さ（停止フラグと、未報告の集計を見る間隔）。
const POLL_INTERVAL: Duration = Duration::from_millis(100);
/// 集計の構造化ログを出す最小間隔。
const REPORT_INTERVAL: Duration = Duration::from_secs(1);
/// `/proc/<tid>/status` を読む量の上限（`NSpid` は先頭付近。無制限に読まない）。
const PROC_STATUS_READ_LIMIT: u64 = 64 * 1024;

/// ループの設定。既定は本番の値。試験は短い期限などを注入する。
#[derive(Debug, Clone, Copy)]
pub struct NotifyConfig {
    response_deadline: Duration,
    queue_capacity: usize,
    rate_per_sec: u32,
    burst: u32,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            response_deadline: NOTIFY_RESPONSE_DEADLINE,
            queue_capacity: RECORD_QUEUE_CAPACITY,
            rate_per_sec: RECORD_RATE_PER_SEC,
            burst: RECORD_BURST,
        }
    }
}

impl NotifyConfig {
    /// 応答の期限を指定する。0 と [`MAX_RESPONSE_DEADLINE`] 超は `InvalidArgument`（対象を無期限に止めない。REPAIR-5）。
    pub fn with_response_deadline(mut self, deadline: Duration) -> Result<Self, TraitError> {
        if deadline.is_zero() || deadline > MAX_RESPONSE_DEADLINE {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "the seccomp response deadline must be within (0, 5s]",
            ));
        }
        self.response_deadline = deadline;
        Ok(self)
    }

    /// キュー容量とレートを指定する（試験用）。いずれも 1 以上。
    pub fn with_limits(
        mut self,
        queue_capacity: usize,
        rate_per_sec: u32,
        burst: u32,
    ) -> Result<Self, TraitError> {
        if queue_capacity == 0 || rate_per_sec == 0 || burst == 0 {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "the seccomp record limits must be positive",
            ));
        }
        self.queue_capacity = queue_capacity;
        self.rate_per_sec = rate_per_sec;
        self.burst = burst;
        Ok(self)
    }
}

/// ループが扱う通知の中身（記録に要る値だけ）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Notified {
    /// listener の PID namespace での対象 TID。
    pub pid_in_listener_ns: u32,
    /// 拒否された syscall 番号。
    pub nr: i32,
    /// `AUDIT_ARCH_*`。
    pub arch: u32,
}

/// 応答の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Responded {
    /// `-EPERM` を返した。
    Sent,
    /// 応答の前に対象が消えていた。
    TargetGone,
}

/// listener の待機状態。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ready {
    /// 通知なし。
    Idle,
    /// 通知あり。
    Readable,
    /// 利用者がいなくなった。
    Closed,
}

/// 供給元の失敗（原因は呼び出し側で区別しない。ループは受信側の失敗で終了し、listener を閉じる）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceError;

/// 通知の供給元。本番は core の `SeccompListener`、試験は偽物（ループの全分岐を実カーネル無しで確かめる）。
pub trait NotifySource: Send + 'static {
    /// 通知の識別子。
    type Id: Copy + Send + 'static;
    /// 最大 `timeout` 待つ。
    fn wait(&self, timeout: Duration) -> Result<Ready, SourceError>;
    /// 別スレッドから [`Self::wait`] を戻らせる口。返す供給元には、静かな間の `wait` に期限なし（`Duration::MAX`）を渡す。
    fn waker(&self) -> Option<Box<dyn Fn() + Send>> {
        None
    }
    /// 通知を 1 件受け取る（対象が消えていれば `None`）。
    fn receive(&self) -> Result<Option<(Self::Id, Notified)>, SourceError>;
    /// 通知が応答待ちか（cookie 検証）。
    fn is_pending(&self, id: Self::Id) -> Result<bool, SourceError>;
    /// `-EPERM` で応答する。通知の引数・命令ポインタは core が公開しないので、ポインタ先を判断に使う TOCTOU の余地が無い。
    fn deny_eperm(&self, id: Self::Id) -> Result<Responded, SourceError>;
}

/// 取り出した pid を対象自身の PID namespace の値へ変換する。変換できなければ `None`。
type PidResolver = Box<dyn Fn(u32) -> Option<u32> + Send>;

/// 集計（原子的。listener スレッドと recorder が書き、`finish` が読む）。
#[derive(Debug, Default)]
pub struct Counters {
    recorded: AtomicU64,
    suppressed: AtomicU64,
    late: AtomicU64,
    /// 下の `unrecorded_fork_again` を除いた件数。
    unrecorded: AtomicU64,
    /// 記録先が副原因 `IsolationForkAgain` を返して記録できなかった件数（SEC-4・REPAIR-4・#4930・#5733）。
    unrecorded_fork_again: AtomicU64,
    target_gone: AtomicU64,
    pid_unresolved: AtomicU64,
    respond_failed: AtomicU64,
    /// 拒否応答を再送の上限まで試しても送れなかった(以後 listener を閉じて待機中の syscall を `ENOSYS` で解く)。
    respond_broken: AtomicBool,
    wait_failed: AtomicU64,
    receive_failed: AtomicU64,
    /// listener スレッドが最終ログで報告済みとした時点の値（回収後に recorder の増分だけを出すため）。
    reported_at_exit: Mutex<Option<CounterSnapshot>>,
}

/// [`Counters`] の時点の値。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CounterSnapshot {
    /// sink に記録できた件数。
    pub recorded: u64,
    /// レート超過・キュー満杯で記録しなかった件数。
    pub suppressed: u64,
    /// 期限内に記録が終わらず、先に応答した件数。
    pub late: u64,
    /// sink が失敗した（または記録先が無い）件数。
    pub unrecorded: u64,
    /// `unrecorded` のうち、プロセス数の上限で書き込みプロセスを作れなかった件数（内数。SEC-4・REPAIR-4・#5733）。
    pub unrecorded_fork_again: u64,
    /// 応答の前に対象が消えた（または cookie が無効だった）件数。
    pub target_gone: u64,
    /// pid を変換できず、記録せずに応答した件数。
    pub pid_unresolved: u64,
    /// 応答の送信が失敗した件数。
    pub respond_failed: u64,
    /// listener の待機（poll）が失敗してループを終えた件数。以後の禁止 syscall は ENOSYS になる（監査配送の停止）。
    pub wait_failed: u64,
    /// 通知の受信が失敗してループを終えた件数。意味は `wait_failed` と同じ。
    pub receive_failed: u64,
}

impl Counters {
    /// 記録の結果を数える。副原因 `IsolationForkAgain` の失敗は分けて数える（SEC-4・REPAIR-4・#5733）。
    fn count_record(&self, result: &Result<(), TraitError>) {
        let counter = match result {
            Ok(()) => &self.recorded,
            Err(e) if e.detail() == Some(ErrorDetail::IsolationForkAgain) => {
                &self.unrecorded_fork_again
            }
            Err(_) => &self.unrecorded,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> CounterSnapshot {
        // 内数と合計がずれないよう 1 回だけ読む。
        let unrecorded_fork_again = self.unrecorded_fork_again.load(Ordering::Relaxed);
        CounterSnapshot {
            recorded: self.recorded.load(Ordering::Relaxed),
            suppressed: self.suppressed.load(Ordering::Relaxed),
            late: self.late.load(Ordering::Relaxed),
            unrecorded: self
                .unrecorded
                .load(Ordering::Relaxed)
                .saturating_add(unrecorded_fork_again),
            unrecorded_fork_again,
            target_gone: self.target_gone.load(Ordering::Relaxed),
            pid_unresolved: self.pid_unresolved.load(Ordering::Relaxed),
            respond_failed: self.respond_failed.load(Ordering::Relaxed),
            wait_failed: self.wait_failed.load(Ordering::Relaxed),
            receive_failed: self.receive_failed.load(Ordering::Relaxed),
        }
    }
}

/// seccomp 通知の集計行（構造化ログ）の `event` の閉じた語彙（SEC-4・SUP-6・REPAIR-4・#4233）。
///
/// 行の出口は 2 つある。exec 経路は [`report_lines`] の行を core の `emit_diagnostic_line_to` で helper の fd 2 へ出し、
/// start 経路は `emit_report` が共有の stderr sink へ出す。読み手の `fandhe-container-plugin-cri` の
/// `streaming::exec_launcher::diagnostics` は、fd 2 の行の `event` を [`Self::from_token`] で引き直し、失敗の欄を
/// 持たない語彙内の行として出さずに数える（unparsed と区別するため）。生成側の語彙をこの型 1 つに寄せ、文字列の
/// 二重管理によるずれを防ぐ。start 経路のハブだけが出す `seccomp_notify_join_timeout` は fd 2 に来ないため含めない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompReportEvent {
    /// 抑止（トークンバケット超過）した件数。
    Suppressed,
    /// 期限切れ直後に届いた通知の件数。
    Late,
    /// 監査へ記録できなかった件数。
    Unrecorded,
    /// 応答前に対象が消えた件数。
    TargetGone,
    /// 対象の pid を解決できなかった件数。
    PidUnresolved,
    /// 応答に失敗した件数。
    RespondFailed,
    /// 待ちに失敗した件数。
    WaitFailed,
    /// 受信に失敗した件数。
    ReceiveFailed,
}

impl SeccompReportEvent {
    /// 全語彙（出力の順序もこの並び）。
    pub const ALL: [Self; 8] = [
        Self::Suppressed,
        Self::Late,
        Self::Unrecorded,
        Self::TargetGone,
        Self::PidUnresolved,
        Self::RespondFailed,
        Self::WaitFailed,
        Self::ReceiveFailed,
    ];

    /// 構造化ログの `event` の値（固定の静的文字列）。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Suppressed => "seccomp_audit_suppressed",
            Self::Late => "seccomp_audit_late",
            Self::Unrecorded => "seccomp_audit_unrecorded",
            Self::TargetGone => "seccomp_audit_target_gone",
            Self::PidUnresolved => "seccomp_audit_pid_unresolved",
            Self::RespondFailed => "seccomp_audit_respond_failed",
            Self::WaitFailed => "seccomp_audit_wait_failed",
            Self::ReceiveFailed => "seccomp_audit_receive_failed",
        }
    }

    /// 受信した `event` の値を閉じた語彙で引き直す。語彙外は `None`。
    pub fn from_token(token: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.as_str() == token)
    }
}

/// 構造化ログの固定語彙と値の組。入力由来の値は含めない。
fn report_events(now: CounterSnapshot, prev: CounterSnapshot) -> Vec<(SeccompReportEvent, u64)> {
    use SeccompReportEvent as E;
    [
        (E::Suppressed, now.suppressed, prev.suppressed),
        (E::Late, now.late, prev.late),
        (E::Unrecorded, now.unrecorded, prev.unrecorded),
        (E::TargetGone, now.target_gone, prev.target_gone),
        (E::PidUnresolved, now.pid_unresolved, prev.pid_unresolved),
        (E::RespondFailed, now.respond_failed, prev.respond_failed),
        (E::WaitFailed, now.wait_failed, prev.wait_failed),
        (E::ReceiveFailed, now.receive_failed, prev.receive_failed),
    ]
    .into_iter()
    .filter_map(|(event, n, p)| n.checked_sub(p).filter(|d| *d > 0).map(|d| (event, d)))
    .collect()
}

/// 構造化ログ 1 行（改行なし）。語彙 `event` は固定で、`count` は数値のみ。
fn report_line(event: SeccompReportEvent, count: u64) -> String {
    format!(
        "{{\"component\":\"supervisor\",\"event\":\"{}\",\"count\":{count}}}",
        event.as_str()
    )
}

/// 集計の構造化ログの行（改行なし。固定語彙と数値のみ）。単一スレッドを保つ exec の親は、共有の出力口（専用スレッドを
/// 作る）を使えないため、この行を待たない出口（core の `emit_diagnostic_line_to`）で出す（#2544）。
pub fn report_lines(counts: CounterSnapshot) -> Vec<String> {
    report_lines_since(counts, CounterSnapshot::default())
}

/// `prev` からの増分の行（改行なし）。`seccomp_audit_unrecorded` は副原因ごとに行を分ける（SEC-4・REPAIR-4・#4930）。
///
/// 行の `count` は互いに重ならず、同じ `event` の合計が `unrecorded` の増分になる（1 行に固定トークンを足すと、ほかの
/// 原因の失敗が混ざったときに件数を取り違えるため分ける）。
fn report_lines_since(now: CounterSnapshot, prev: CounterSnapshot) -> Vec<String> {
    let fork_again = now
        .unrecorded_fork_again
        .saturating_sub(prev.unrecorded_fork_again);
    let mut lines = Vec::new();
    for (event, count) in report_events(now, prev) {
        if event != SeccompReportEvent::Unrecorded || fork_again == 0 {
            lines.push(report_line(event, count));
            continue;
        }
        let other = count.saturating_sub(fork_again);
        if other > 0 {
            lines.push(report_line(event, other));
        }
        lines.push(format!(
            "{{\"component\":\"supervisor\",\"event\":\"{}\",\"count\":{fork_again},\"primary\":\"{}\"}}",
            event.as_str(),
            ErrorDetail::IsolationForkAgain.as_str()
        ));
    }
    lines
}

fn emit_report(now: CounterSnapshot, prev: CounterSnapshot) {
    for mut line in report_lines_since(now, prev) {
        line.push('\n');
        // 満杯・書き込み失敗でも処理は止めない（ログの欠落は許す。REPAIR-5）。
        let _ = crate::stderr_sink::stderr().emit(line.into_bytes());
    }
}

/// トークンバケット（時計は呼び出し側が渡す）。
#[derive(Debug)]
struct Bucket {
    /// 1 トークン = 1000 ミリトークン。
    milli: u64,
    cap_milli: u64,
    rate_milli_per_sec: u64,
    last: Instant,
}

impl Bucket {
    fn new(rate_per_sec: u32, burst: u32, now: Instant) -> Self {
        let cap = u64::from(burst) * 1000;
        Self {
            milli: cap,
            cap_milli: cap,
            rate_milli_per_sec: u64::from(rate_per_sec) * 1000,
            last: now,
        }
    }

    /// 1 件分を取れたら `true`。
    fn take(&mut self, now: Instant) -> bool {
        let elapsed_ms =
            u64::try_from(now.saturating_duration_since(self.last).as_millis()).unwrap_or(u64::MAX);
        if elapsed_ms > 0 {
            let add = elapsed_ms.saturating_mul(self.rate_milli_per_sec) / 1000;
            self.milli = self.milli.saturating_add(add).min(self.cap_milli);
            self.last = now;
        }
        if self.milli >= 1000 {
            self.milli -= 1000;
            true
        } else {
            false
        }
    }
}

/// `/proc/<pid>/status` の本文から `NSpid` の末尾（対象自身の PID namespace での pid）を取り出す。
/// 行が無い・空・0・壊れた値は `None`（捏造しない）。
///
/// 本文はバイト列で受ける。`Name:` 行はワークロードが `prctl(PR_SET_NAME)` で非 UTF-8 の
/// バイトを入れられるため、全体を UTF-8 として検証すると `NSpid` が正常でも変換に失敗し、
/// 監査記録を回避できてしまう（SEC-4）。ASCII の `NSpid:` 行だけを解析する。
pub fn parse_nspid_innermost(status: &[u8]) -> Option<u32> {
    let line = status
        .split(|b| *b == b'\n')
        .find_map(|l| l.strip_prefix(b"NSpid:".as_slice()))?;
    let last = line
        .split(|b| b.is_ascii_whitespace())
        .rfind(|t| !t.is_empty())?;
    std::str::from_utf8(last)
        .ok()?
        .parse::<u32>()
        .ok()
        .filter(|n| *n > 0)
}

/// 本番の pid 変換: `/proc/<tid>/status` を上限つきで読み、`NSpid` の末尾を返す。
fn resolve_pid_from_proc(pid_in_listener_ns: u32) -> Option<u32> {
    let file = std::fs::File::open(format!("/proc/{pid_in_listener_ns}/status")).ok()?;
    let mut body = Vec::new();
    file.take(PROC_STATUS_READ_LIMIT)
        .read_to_end(&mut body)
        .ok()?;
    parse_nspid_innermost(&body)
}

/// recorder への依頼。
struct Job {
    report: SeccompDenialReport,
    at: AuditTimestamp,
    done: SyncSender<()>,
}

/// recorder スレッドの本体。依頼ごとに sink へ記録し、完了を知らせる。sender が全部消えたら終わる。
fn recorder_main(
    jobs: &Receiver<Job>,
    sink: &Arc<dyn AuditSink>,
    container_id: &ContainerId,
    counters: &Counters,
) {
    while let Ok(job) = jobs.recv() {
        // ロックを持たずに呼ぶ（sink が詰まっても他を巻き込まない）。
        counters.count_record(&record_seccomp_denial_for(
            &job.report,
            job.at,
            Some(container_id),
            sink.as_ref(),
        ));
        // 待っていなければ（期限切れ）送れないだけ。
        let _ = job.done.try_send(());
    }
}

/// 記録の完了待ちの通知(応答は完了か期限のどちらか早い方で返す)。
struct InFlight<I> {
    id: I,
    deadline: Instant,
    finished: Receiver<()>,
}

/// 完了待ちの通知の上限。recorder のキュー容量(`RECORD_QUEUE_CAPACITY`)と recorder が処理中の 1 件までしか入らないが、
/// 受信と待ちを分けた構造の上限として明示する。超える分は待たずに拒否応答する(REPAIR-5)。
const MAX_IN_FLIGHT: usize = RECORD_QUEUE_CAPACITY + 1;
/// 完了待ちがあるときに listener を待つ 1 回の長さ(完了は poll を起こさないため短く刻んで確かめる)。
const IN_FLIGHT_POLL: Duration = Duration::from_millis(2);

/// 拒否応答の送信を試す回数の上限(一過性の失敗〔`EINTR` 等〕を吸収する。無限には再試行しない。REPAIR-5)。
const RESPOND_ATTEMPTS: u32 = 3;

/// `-EPERM` で応答して結果を数える。送信に失敗しても通知は受信済みで再受信できないため、上限つきで再送する。
/// 使い切っても送れないときは `respond_broken` を立てる。listener ループはそれを見て終了し、listener を閉じる
/// (カーネルが待機中の syscall を `ENOSYS` で解く。許可には倒れない。SEC-4・REPAIR-5)。
fn respond<S: NotifySource>(source: &S, counters: &Counters, id: S::Id) {
    for _ in 0..RESPOND_ATTEMPTS {
        match source.deny_eperm(id) {
            Ok(Responded::Sent) => return,
            Ok(Responded::TargetGone) => {
                counters.target_gone.fetch_add(1, Ordering::Relaxed);
                return;
            }
            Err(SourceError) => {}
        }
    }
    counters.respond_failed.fetch_add(1, Ordering::Relaxed);
    counters.respond_broken.store(true, Ordering::Release);
}

/// 先頭から、記録が完了したか期限を過ぎた通知に応答する。FIFO の recorder と同じ期限幅のため先頭だけ見れば足りる。
fn settle_in_flight<S: NotifySource>(
    source: &S,
    counters: &Counters,
    in_flight: &mut VecDeque<InFlight<S::Id>>,
    last_record: &mut Option<Receiver<()>>,
) {
    while let Some(front) = in_flight.front() {
        match front.finished.try_recv() {
            Ok(()) => {}
            Err(TryRecvError::Empty) => {
                if Instant::now() < front.deadline {
                    return;
                }
                // 期限切れ: 先に応答する。記録は recorder で続く。
                counters.late.fetch_add(1, Ordering::Relaxed);
            }
            Err(TryRecvError::Disconnected) => {
                counters.unrecorded.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Some(done) = in_flight.pop_front() {
            respond(source, counters, done.id);
            *last_record = Some(done.finished);
        }
    }
}

/// 待たずに全件へ応答する(停止要求・供給元の異常)。記録は recorder で続くか、捨てられる。
fn drain_in_flight<S: NotifySource>(
    source: &S,
    counters: &Counters,
    in_flight: &mut VecDeque<InFlight<S::Id>>,
) {
    while let Some(done) = in_flight.pop_front() {
        counters.late.fetch_add(1, Ordering::Relaxed);
        respond(source, counters, done.id);
    }
}

/// listener スレッドの本体。受信と記録の完了待ちを分け、1 件の記録の遅れが後続の応答期限に響かないようにする(REPAIR-5)。
// 理由: ループは供給元・pid 変換・設定・キュー・集計・停止フラグを毎回使う独立した入力で、束ねる型を作っても
// 呼び出しが増えるだけのため引数のまま渡す。
#[allow(clippy::too_many_arguments)]
fn listener_main<S: NotifySource>(
    source: &S,
    resolve: &PidResolver,
    config: NotifyConfig,
    jobs: &SyncSender<Job>,
    counters: &Counters,
    stop: &AtomicBool,
    idle_wait: Duration,
) {
    let mut bucket = Bucket::new(config.rate_per_sec, config.burst, Instant::now());
    let mut reported = CounterSnapshot::default();
    let mut last_report = Instant::now();
    let mut in_flight: VecDeque<InFlight<S::Id>> = VecDeque::new();
    // 最後に応答した通知の記録の完了（recorder は FIFO なので、これが済めばそれ以前も済んでいる）。
    let mut last_record: Option<Receiver<()>> = None;
    // 供給元が閉じた後は、完了待ちの分だけ期限まで見届けてから終わる(対象は既にいないが記録は残す)。
    let mut closing = false;
    loop {
        // 通知が連続していても毎反復で停止要求を確かめる(REPAIR-5)。
        if stop.load(Ordering::Acquire) {
            break;
        }
        settle_in_flight(source, counters, &mut in_flight, &mut last_record);
        // 応答を送れなくなったら終了して listener を閉じる(取りこぼした通知を保持し続けない。fail-closed)。
        if counters.respond_broken.load(Ordering::Acquire) {
            break;
        }
        if closing {
            if in_flight.is_empty() {
                break;
            }
            std::thread::sleep(IN_FLIGHT_POLL);
            continue;
        }
        let wait = if !in_flight.is_empty() {
            IN_FLIGHT_POLL
        } else if last_record
            .as_ref()
            .is_some_and(|r| matches!(r.try_recv(), Err(TryRecvError::Empty)))
            || !report_events(counters.snapshot(), reported).is_empty()
        {
            // これから増える集計と、まだ出していない集計を、次の通知を待たずに出す（REPAIR-4）。
            POLL_INTERVAL
        } else {
            idle_wait
        };
        match source.wait(wait) {
            Ok(Ready::Readable) => {}
            Ok(Ready::Idle) => {
                report_if_due(counters, &mut reported, &mut last_report);
                continue;
            }
            // 利用者の消滅(コンテナの全プロセスが終了)。以後通知は来ない。
            Ok(Ready::Closed) => {
                closing = true;
                continue;
            }
            // 読めない状態。以後の完了待ちは見届けず応答して終わる。
            Err(SourceError) => {
                counters.wait_failed.fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
        let (id, notified) = match source.receive() {
            Ok(Some(n)) => n,
            Ok(None) => {
                counters.target_gone.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            Err(SourceError) => {
                counters.receive_failed.fetch_add(1, Ordering::Relaxed);
                break;
            }
        };
        match handle_one(
            source,
            resolve,
            jobs,
            counters,
            &mut bucket,
            id,
            notified,
            in_flight.len(),
        ) {
            Handled::Done => {}
            Handled::Waiting(finished) => in_flight.push_back(InFlight {
                id,
                deadline: Instant::now() + config.response_deadline,
                finished,
            }),
        }
        if counters.respond_broken.load(Ordering::Acquire) {
            break;
        }
        report_if_due(counters, &mut reported, &mut last_report);
    }
    drain_in_flight(source, counters, &mut in_flight);
    let last = counters.snapshot();
    emit_report(last, reported);
    *counters
        .reported_at_exit
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(last);
}

fn report_if_due(counters: &Counters, reported: &mut CounterSnapshot, last: &mut Instant) {
    if last.elapsed() < REPORT_INTERVAL {
        return;
    }
    *last = Instant::now();
    let now = counters.snapshot();
    emit_report(now, *reported);
    *reported = now;
}

/// [`handle_one`] の結果。
enum Handled {
    /// 応答まで済んだ。
    Done,
    /// 記録の完了待ち(応答は呼び出し側が完了か期限で返す)。
    Waiting(Receiver<()>),
}

/// 受け取った 1 件の処理: 変換 → 検証 → 記録の依頼。記録を待たない場合はその場で応答する。必ず応答する(検証が無効のときを除く)。
// 理由: listener_main と同じく、毎回使う独立した入力のため引数のまま渡す。
#[allow(clippy::too_many_arguments)]
fn handle_one<S: NotifySource>(
    source: &S,
    resolve: &PidResolver,
    jobs: &SyncSender<Job>,
    counters: &Counters,
    bucket: &mut Bucket,
    id: S::Id,
    notified: Notified,
    in_flight_len: usize,
) -> Handled {
    // /proc を読んだ後に cookie を検証する(読んでいる間に対象が消えて pid が再利用されていないことの確認)。
    let resolved = resolve(notified.pid_in_listener_ns);
    let valid = match source.is_pending(id) {
        Ok(true) => true,
        // 応答待ちでない通知には応答できない(対象は既に消えた)。記録もしない。
        Ok(false) => {
            counters.target_gone.fetch_add(1, Ordering::Relaxed);
            return Handled::Done;
        }
        // 検証できなかったときは記録しない(取り違えの恐れ)。ただし対象は止まっているので応答は試みる。
        Err(SourceError) => false,
    };
    if valid {
        let report = resolved.and_then(|pid| {
            SeccompDenialReport::from_user_notif(pid, notified.nr, notified.arch).ok()
        });
        match report {
            None => {
                counters.pid_unresolved.fetch_add(1, Ordering::Relaxed);
            }
            Some(report) => {
                if let Some(finished) = submit_record(jobs, counters, bucket, report, in_flight_len)
                {
                    return Handled::Waiting(finished);
                }
            }
        }
    } else {
        counters.unrecorded.fetch_add(1, Ordering::Relaxed);
    }
    respond(source, counters, id);
    Handled::Done
}

/// 記録を recorder へ渡す。完了待ちにするときは受け取り口を返す。レート超過・キュー満杯・完了待ちの上限超えは
/// 待たずに数えて `None`(その場で応答させる)。
fn submit_record(
    jobs: &SyncSender<Job>,
    counters: &Counters,
    bucket: &mut Bucket,
    report: SeccompDenialReport,
    in_flight_len: usize,
) -> Option<Receiver<()>> {
    if in_flight_len >= MAX_IN_FLIGHT {
        counters.suppressed.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    if !bucket.take(Instant::now()) {
        counters.suppressed.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let Ok(at) = AuditTimestamp::now() else {
        counters.unrecorded.fetch_add(1, Ordering::Relaxed);
        return None;
    };
    let (done, finished) = sync_channel(1);
    match jobs.try_send(Job { report, at, done }) {
        Ok(()) => Some(finished),
        Err(TrySendError::Full(_)) => {
            counters.suppressed.fetch_add(1, Ordering::Relaxed);
            None
        }
        Err(TrySendError::Disconnected(_)) => {
            counters.unrecorded.fetch_add(1, Ordering::Relaxed);
            None
        }
    }
}

/// 動作中の 2 本のスレッド。
struct Live {
    stop: Arc<AtomicBool>,
    wake: Option<Box<dyn Fn() + Send>>,
    listener: NotifiedThread,
    recorder: NotifiedThread,
    counters: Arc<Counters>,
}

/// `thread` の終了を `timeout` まで待つ。終了したら回収して `true`。間に合わなければ放置して `false`。
fn join_within(thread: NotifiedThread, timeout: Duration) -> bool {
    thread.finished_within(timeout) && thread.join().is_ok()
}

/// seccomp の listener ループの所有者。start と restart の再 launch で同じものを使い、listener を差し替える。
///
/// 監査の保証範囲（SEC-4）: 記録されるのはランタイムが載せた最終フィルタ(`USER_NOTIF`)による拒否だけ。既定フィルタは
/// Docker / OCI 互換のため `seccomp(2)`・`prctl(PR_SET_SECCOMP)` を許可しており、ワークロードが自分で追加した
/// フィルタ(例: `kcmp` に `ERRNO`)は `USER_NOTIF` より優先されて先に拒否する。これはワークロード自身の制限であり
/// ランタイムの分離違反ではないため監査対象外(`audit-delivery.md`「保証範囲」)。
pub struct SeccompNotifyHub {
    sink: Arc<dyn AuditSink>,
    container_id: ContainerId,
    config: NotifyConfig,
    live: Mutex<Option<Live>>,
}

impl std::fmt::Debug for SeccompNotifyHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeccompNotifyHub").finish_non_exhaustive()
    }
}

impl SeccompNotifyHub {
    /// `sink`（`ControlAuditRelay` 等）へ、`container_id` を付けて記録するハブを作る。スレッドはまだ作らない。
    pub fn new(sink: Arc<dyn AuditSink>, container_id: ContainerId, config: NotifyConfig) -> Self {
        Self {
            sink,
            container_id,
            config,
            live: Mutex::new(None),
        }
    }

    /// 新しい listener の監視を始める。直前の監視があれば畳む（呼び出し側は先に [`Self::quiesce`] する）。
    /// スレッドを作れなければ `Err`（`source` は破棄される。呼び出し側がコンテナを回収すること。fail-closed）。
    pub fn attach_source<S: NotifySource>(&self, source: S) -> Result<(), TraitError> {
        self.attach_with(source, Box::new(resolve_pid_from_proc))
    }

    /// [`Self::attach_source`] の pid 変換を差し替える版（試験用）。
    pub fn attach_with<S: NotifySource>(
        &self,
        source: S,
        resolve: PidResolver,
    ) -> Result<(), TraitError> {
        self.quiesce();
        let counters = Arc::new(Counters::default());
        let stop = Arc::new(AtomicBool::new(false));
        let wake = source.waker();
        let idle_wait = if wake.is_some() {
            Duration::MAX
        } else {
            POLL_INTERVAL
        };
        let (jobs_tx, jobs_rx) = sync_channel::<Job>(self.config.queue_capacity);
        let thread_err = |_e: std::io::Error| {
            TraitError::new(
                ErrorCode::Unavailable,
                "failed to start the seccomp notification threads",
            )
        };
        let recorder = {
            let sink = Arc::clone(&self.sink);
            let id = self.container_id.clone();
            let counters = Arc::clone(&counters);
            NotifiedThread::spawn("seccomp-audit-rec", move || {
                recorder_main(&jobs_rx, &sink, &id, &counters);
            })
            .map_err(thread_err)?
        };
        let listener = {
            let config = self.config;
            let counters = Arc::clone(&counters);
            let stop = Arc::clone(&stop);
            NotifiedThread::spawn("seccomp-notify", move || {
                listener_main(
                    &source, &resolve, config, &jobs_tx, &counters, &stop, idle_wait,
                );
                // source（listener fd）と jobs_tx をここで閉じる。以後カーネルは待機中の syscall を ENOSYS にする。
            })
            .map_err(thread_err)
            .inspect_err(|_| {
                // recorder は sender（jobs_tx）が listener 用の move で作れず残るため、ここで終わらせる手段が無い。
                // jobs_tx は closure と共に破棄済みなので、recorder の recv は Err で終わる。
            })?
        };
        *self.live.lock().unwrap_or_else(PoisonError::into_inner) = Some(Live {
            stop,
            wake,
            listener,
            recorder,
            counters,
        });
        Ok(())
    }

    /// 現在の監視を畳み、スレッドを 0 本にする（restart の再 launch の直前。core の launch は `Threads: 1` を要する）。
    /// 旧プロセスは回収済みで listener は `Closed` になり、通常は即座に終わる。間に合わなければ放置して先へ進む
    /// （スレッドが残ると再 launch が `MultiThreaded` で拒否され、restart が失敗として表に出る）。
    pub fn quiesce(&self) {
        self.quiesce_within(QUIESCE_TIMEOUT);
    }

    /// [`Self::quiesce`] の待ちを `limit`（と `QUIESCE_TIMEOUT` の小さい方）に切り詰める版。
    /// 再 launch の全体期限の残りを渡すために使う（REPAIR-5・SUP-3）。
    pub fn quiesce_within(&self, limit: Duration) {
        let live = self
            .live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(live) = live {
            stop_and_join(live, limit.min(QUIESCE_TIMEOUT));
        }
    }

    /// 監視が動いているか（listener を渡し済みか）。start の報告の前に attach 済みなら `run_supervised` は渡し直さない。
    pub fn is_attached(&self) -> bool {
        self.live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// 監視を `timeout` まで待って畳む。集計を返す（動いていなければ `None`）。supervisor の全終了経路で呼ぶ。
    pub fn finish(&self, timeout: Duration) -> Option<CounterSnapshot> {
        let live = self
            .live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        live.map(|l| stop_and_join(l, timeout))
    }
}

/// `quiesce` が listener スレッドを待つ上限（旧プロセスは回収済み。REPAIR-5）。
const QUIESCE_TIMEOUT: Duration = Duration::from_secs(2);

/// 停止を要求して 2 本を期限内に回収し、最終の集計を返す。
fn stop_and_join(live: Live, timeout: Duration) -> CounterSnapshot {
    let Live {
        stop,
        wake,
        listener,
        recorder,
        counters,
    } = live;
    stop.store(true, Ordering::Release);
    if let Some(wake) = wake {
        wake();
    }
    let deadline = Instant::now() + timeout;
    let listener_done = join_within(listener, timeout);
    // listener が終わると jobs_tx が閉じ、recorder は残りの依頼を処理して終わる。
    let remaining = deadline.saturating_duration_since(Instant::now());
    let recorder_done = join_within(recorder, remaining.max(Duration::from_millis(50)));
    if !listener_done || !recorder_done {
        let line = "{\"component\":\"supervisor\",\"event\":\"seccomp_notify_join_timeout\"}\n";
        let _ = crate::stderr_sink::stderr().emit(line.as_bytes().to_vec());
    }
    let last = counters.snapshot();
    // listener の最終ログより後に recorder が確定した記録失敗などの増分を、回収後に出す（REPAIR-4）。
    if listener_done {
        let reported = counters
            .reported_at_exit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .unwrap_or_default();
        emit_report(last, reported);
    }
    last
}
/// 同期の応答者が通知を待つ 1 回の長さ（停止判定と期限を見る間隔）。
const SERVE_STEP: Duration = Duration::from_millis(20);

/// [`ExecResponder::serve`] の終わり方。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServeEnd {
    /// 呼び出し側の停止判定が真になった（exec では worker が終了した）。
    Stopped,
    /// 利用者がいなくなった（filter を持つプロセスが全て終了した）。
    Closed,
    /// 全体の期限に達した。
    DeadlineReached,
    /// 応答者を続けられなくなった（待機・受信・応答の送信の失敗）。呼び出し側は listener を閉じること。
    /// カーネルが待機中の syscall を `ENOSYS` で解く（許可に倒れない。SEC-4・REPAIR-5）。
    Lost,
}

/// [`ExecResponder::serve`] の結果（将来拡張できる構造。REPAIR-3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServeReport {
    /// 終わり方。
    pub end: ServeEnd,
    /// 集計（固定語彙の構造化ログと同じ値）。
    pub counts: CounterSnapshot,
}

/// exec の親が seccomp の通知に同期で応答する主体（SEC-4・SUP-6・REPAIR-5・#2544。判断は `audit-delivery.md` 9.4）。
///
/// 呼び出し元は `exec::run_in_worker_with`（exec の親）で、worker から受け取った listener を worker の回収まで保持する間に
/// [`Self::serve`] を回す。exec の親は fork と `FileAuditSink` の主経路のため単一スレッドでなければならず、
/// [`SeccompNotifyHub`] のスレッドを持てない。そのため通知ごとに「pid 変換 → cookie 検証 → トークンバケット →
/// 期限つき記録 → `-EPERM` 応答」を呼び出しスレッドで直列に行う。応答は `-EPERM` の 1 種類だけで、記録の可否に関わらず
/// 必ず応答する。記録は `min(応答期限, 全体期限)` で打ち切る（打ち切った分は `unrecorded`。ハブの `late` 相当の後追いはしない。
/// 打ち切った記録が実は書けていた場合に二重に記録して「1 拒否 1 件」を破るため。#2632・9.4）。
/// 直列処理の待ちの上限: 記録先が詰まったとき、キューの k 件目の応答は `k × 応答期限` 以内（既定 1 秒、最大 5 秒）で、
/// 全体は exec の全体期限で頭打ち（超えた分は listener を閉じて `ENOSYS`）。試験 `repair5_2632_*` が照合する。
/// `audit` は `record_until` を期限どおりに実装すること（既定実装は期限切れでなければ `record` に委ねる）。
pub struct ExecResponder<'a> {
    sink: &'a dyn AuditSink,
    container_id: Option<&'a ContainerId>,
    config: NotifyConfig,
}

impl std::fmt::Debug for ExecResponder<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecResponder").finish_non_exhaustive()
    }
}

impl<'a> ExecResponder<'a> {
    /// 記録先と、記録に付けるコンテナ ID で作る。スレッドは作らない。
    pub fn new(
        sink: &'a dyn AuditSink,
        container_id: Option<&'a ContainerId>,
        config: NotifyConfig,
    ) -> Self {
        Self {
            sink,
            container_id,
            config,
        }
    }

    /// 本番の pid 変換（`/proc/<tid>/status` の `NSpid`）で [`Self::serve_with`] を回す。
    pub fn serve<S: NotifySource>(
        &self,
        source: &S,
        deadline: Instant,
        stop: &mut dyn FnMut() -> bool,
    ) -> ServeReport {
        self.serve_with(source, &resolve_pid_from_proc, deadline, stop)
    }

    /// `deadline`（全体の絶対期限）か `stop` が真になるまで、または供給元が閉じる・応答者を続けられなくなるまで、
    /// 通知を 1 件ずつ処理する。反復ごとに先に `stop` と期限を確かめるため、通知が連続していても戻れる（REPAIR-5）。
    /// スレッドを作らない（呼び出しプロセスの単一スレッドを保つ）。集計のログは出さず、[`report_lines`] で呼び出し側が出す。
    pub fn serve_with<S: NotifySource>(
        &self,
        source: &S,
        resolve: &dyn Fn(u32) -> Option<u32>,
        deadline: Instant,
        stop: &mut dyn FnMut() -> bool,
    ) -> ServeReport {
        let counters = Counters::default();
        let mut bucket = Bucket::new(self.config.rate_per_sec, self.config.burst, Instant::now());
        let end = loop {
            if stop() {
                break ServeEnd::Stopped;
            }
            let now = Instant::now();
            if now >= deadline {
                break ServeEnd::DeadlineReached;
            }
            if counters.respond_broken.load(Ordering::Acquire) {
                break ServeEnd::Lost;
            }
            match source.wait(SERVE_STEP.min(deadline.saturating_duration_since(now))) {
                Ok(Ready::Readable) => {}
                Ok(Ready::Idle) => continue,
                Ok(Ready::Closed) => break ServeEnd::Closed,
                Err(SourceError) => {
                    counters.wait_failed.fetch_add(1, Ordering::Relaxed);
                    break ServeEnd::Lost;
                }
            }
            match source.receive() {
                Ok(Some((id, notified))) => {
                    self.serve_one(
                        source,
                        resolve,
                        &counters,
                        &mut bucket,
                        id,
                        notified,
                        deadline,
                    );
                }
                Ok(None) => {
                    counters.target_gone.fetch_add(1, Ordering::Relaxed);
                }
                Err(SourceError) => {
                    counters.receive_failed.fetch_add(1, Ordering::Relaxed);
                    break ServeEnd::Lost;
                }
            }
        };
        // 最後の応答が送れず `respond_broken` を立てた場合を `Lost` に数える。
        let end = if counters.respond_broken.load(Ordering::Acquire) {
            ServeEnd::Lost
        } else {
            end
        };
        // ログは出さない（専用スレッドを作る共有の出力口は、単一スレッドを要する exec の親では使えない）。
        // 呼び出し側が [`report_lines`] を待たない出口へ出す。
        ServeReport {
            end,
            counts: counters.snapshot(),
        }
    }

    /// 受け取った 1 件の処理。必ず応答する（cookie が無効のときを除く）。
    // 理由: 毎回使う独立した入力のため、束ねる型を作らず引数のまま渡す（`handle_one` と同じ）。
    #[allow(clippy::too_many_arguments)]
    fn serve_one<S: NotifySource>(
        &self,
        source: &S,
        resolve: &dyn Fn(u32) -> Option<u32>,
        counters: &Counters,
        bucket: &mut Bucket,
        id: S::Id,
        notified: Notified,
        deadline: Instant,
    ) {
        // /proc を読んだ後に cookie を検証する（pid の再利用で別プロセスを記録しない）。
        let resolved = resolve(notified.pid_in_listener_ns);
        match source.is_pending(id) {
            Ok(true) => {
                let report = resolved.and_then(|pid| {
                    SeccompDenialReport::from_user_notif(pid, notified.nr, notified.arch).ok()
                });
                match report {
                    None => {
                        counters.pid_unresolved.fetch_add(1, Ordering::Relaxed);
                    }
                    Some(report) => self.record(counters, bucket, &report, deadline),
                }
            }
            // 応答待ちでない通知には応答できない（対象は既に消えた）。記録もしない。
            Ok(false) => {
                counters.target_gone.fetch_add(1, Ordering::Relaxed);
                return;
            }
            // 検証できなかったときは記録しない（取り違えの恐れ）。ただし対象は止まっているので応答は試みる。
            Err(SourceError) => {
                counters.unrecorded.fetch_add(1, Ordering::Relaxed);
            }
        }
        respond(source, counters, id);
    }

    /// レート内なら、応答期限と全体期限の早い方までに記録する。超過は待たずに数える。
    fn record(
        &self,
        counters: &Counters,
        bucket: &mut Bucket,
        report: &SeccompDenialReport,
        deadline: Instant,
    ) {
        let now = Instant::now();
        if !bucket.take(now) {
            counters.suppressed.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Ok(at) = AuditTimestamp::now() else {
            counters.unrecorded.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let until = now
            .checked_add(self.config.response_deadline)
            .map_or(deadline, |t| t.min(deadline));
        counters.count_record(&record_seccomp_denial_for_until(
            report,
            at,
            self.container_id,
            self.sink,
            until,
        ));
    }
}

#[cfg(target_os = "linux")]
mod real {
    use super::{Notified, NotifySource, POLL_INTERVAL, Ready, Responded, SourceError};
    use crate::wake::Waker;
    use fandhe_container_core::exec::{
        DenyOutcome, ListenerReadiness, NotificationId, SeccompListener,
    };
    use std::io;
    use std::sync::Arc;
    use std::time::Duration;

    /// core の `SeccompListener` を [`NotifySource`] として使うアダプタ。
    pub struct ListenerSource {
        listener: SeccompListener,
        waker: Option<Arc<Waker>>,
    }

    impl ListenerSource {
        /// 同期の応答者（`ExecResponder`）向け。待ちを起こす口は持たない。
        pub fn new(listener: SeccompListener) -> Self {
            Self {
                listener,
                waker: None,
            }
        }

        /// 専用スレッド向け。口を作れなければ、定期的に起きる待ち方に戻るだけで監視は成り立つ。
        pub(super) fn with_waker(listener: SeccompListener) -> Self {
            Self {
                listener,
                waker: Waker::new().ok().map(Arc::new),
            }
        }
    }

    impl NotifySource for ListenerSource {
        type Id = NotificationId;

        fn wait(&self, mut timeout: Duration) -> Result<Ready, SourceError> {
            if let Some(waker) = &self.waker {
                timeout = match waker.wait(self.listener.as_fd(), timeout) {
                    // 通知と閉鎖の読み分けは core に任せる（待たずに見る）。
                    Ok(_) => Duration::ZERO,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(Ready::Idle),
                    Err(_) => timeout.min(POLL_INTERVAL),
                };
            }
            self.listener
                .wait(timeout)
                .map(|r| match r {
                    ListenerReadiness::Readable => Ready::Readable,
                    ListenerReadiness::Closed => Ready::Closed,
                    _ => Ready::Idle,
                })
                .map_err(|_| SourceError)
        }

        fn waker(&self) -> Option<Box<dyn Fn() + Send>> {
            let waker = Arc::clone(self.waker.as_ref()?);
            Some(Box::new(move || waker.wake()))
        }

        fn receive(&self) -> Result<Option<(NotificationId, Notified)>, SourceError> {
            self.listener
                .receive()
                .map(|n| {
                    n.map(|n| {
                        (
                            n.id(),
                            Notified {
                                pid_in_listener_ns: n.pid_in_listener_ns(),
                                nr: n.nr(),
                                arch: n.arch(),
                            },
                        )
                    })
                })
                .map_err(|_| SourceError)
        }

        fn is_pending(&self, id: NotificationId) -> Result<bool, SourceError> {
            self.listener.is_pending(id).map_err(|_| SourceError)
        }

        fn deny_eperm(&self, id: NotificationId) -> Result<Responded, SourceError> {
            self.listener
                .deny_eperm(id)
                .map(|o| match o {
                    DenyOutcome::Sent => Responded::Sent,
                    _ => Responded::TargetGone,
                })
                .map_err(|_| SourceError)
        }
    }
}

#[cfg(target_os = "linux")]
pub use real::ListenerSource;

#[cfg(target_os = "linux")]
impl SeccompNotifyHub {
    /// core が渡した listener の監視を始める（`LaunchedProcess::take_seccomp_listener` の戻り値）。
    pub fn attach(
        &self,
        listener: fandhe_container_core::exec::SeccompListener,
    ) -> Result<(), TraitError> {
        self.attach_source(ListenerSource::with_waker(listener))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_container_core::audit_log::AuditRecord;
    use std::collections::VecDeque;
    use std::sync::Condvar;

    /// 偽の供給元。台本の通知を順に返し、応答を記録する。台本が尽きたら `Closed`。
    struct Fake {
        script: Mutex<VecDeque<Option<(u64, Notified)>>>,
        pending: bool,
        answered: Arc<Mutex<Vec<u64>>>,
        gone_on_send: bool,
        /// 1: wait が失敗する / 2: receive が失敗する。
        fail_at: u8,
        /// 応答の送信を失敗させる残り回数(`u32::MAX` は常に失敗)。
        send_failures: std::sync::atomic::AtomicU32,
    }

    impl Fake {
        fn new(items: Vec<Option<(u64, Notified)>>) -> (Self, Arc<Mutex<Vec<u64>>>) {
            let answered = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    script: Mutex::new(items.into()),
                    pending: true,
                    answered: Arc::clone(&answered),
                    gone_on_send: false,
                    fail_at: 0,
                    send_failures: std::sync::atomic::AtomicU32::new(0),
                },
                answered,
            )
        }
    }

    impl NotifySource for Fake {
        type Id = u64;
        fn wait(&self, _t: Duration) -> Result<Ready, SourceError> {
            if self.fail_at == 1 {
                return Err(SourceError);
            }
            if self.script.lock().unwrap().is_empty() {
                Ok(Ready::Closed)
            } else {
                Ok(Ready::Readable)
            }
        }
        fn receive(&self) -> Result<Option<(u64, Notified)>, SourceError> {
            if self.fail_at == 2 {
                return Err(SourceError);
            }
            Ok(self.script.lock().unwrap().pop_front().flatten())
        }
        fn is_pending(&self, _id: u64) -> Result<bool, SourceError> {
            Ok(self.pending)
        }
        fn deny_eperm(&self, id: u64) -> Result<Responded, SourceError> {
            let left = self.send_failures.load(Ordering::SeqCst);
            if left > 0 {
                if left != u32::MAX {
                    self.send_failures.store(left - 1, Ordering::SeqCst);
                }
                return Err(SourceError);
            }
            self.answered.lock().unwrap().push(id);
            Ok(if self.gone_on_send {
                Responded::TargetGone
            } else {
                Responded::Sent
            })
        }
    }

    fn n(pid: u32) -> Notified {
        Notified {
            pid_in_listener_ns: pid,
            nr: 312,
            arch: 0xC000_003E,
        }
    }

    /// 記録を集める sink。`gate` が閉じている間は `record` が戻らない。
    #[derive(Default)]
    struct Sink {
        records: Mutex<Vec<AuditRecord>>,
        gate: Mutex<bool>,
        gate_cv: Condvar,
        fail: bool,
    }

    impl Sink {
        fn closed() -> Self {
            Self {
                gate: Mutex::new(true),
                ..Self::default()
            }
        }
        fn open(&self) {
            *self.gate.lock().unwrap() = false;
            self.gate_cv.notify_all();
        }
    }

    impl AuditSink for Sink {
        fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
            let mut closed = self.gate.lock().unwrap();
            while *closed {
                closed = self.gate_cv.wait(closed).unwrap();
            }
            drop(closed);
            if self.fail {
                return Err(TraitError::new(ErrorCode::Internal, "sink failed"));
            }
            self.records.lock().unwrap().push(record.clone());
            Ok(())
        }
    }

    fn hub(sink: Arc<Sink>, config: NotifyConfig) -> SeccompNotifyHub {
        SeccompNotifyHub::new(sink, ContainerId::new("web-1").unwrap(), config)
    }

    fn identity() -> PidResolver {
        Box::new(Some)
    }

    fn run(
        sink: &Arc<Sink>,
        config: NotifyConfig,
        fake: Fake,
        resolve: PidResolver,
    ) -> CounterSnapshot {
        let h = hub(Arc::clone(sink), config);
        h.attach_with(fake, resolve).unwrap();
        // 台本が尽きると Closed でスレッドが終わる。終わる前に finish（停止要求）を出すと、毎反復の停止確認で
        // 台本を処理し切る前に抜けるので、先に終了を待つ。
        if let Some(live) = h.live.lock().unwrap().as_ref() {
            live.listener.finished_within(Duration::from_secs(10));
        }
        h.finish(Duration::from_secs(10)).expect("live")
    }

    /// SEC-4・#2025: 1 件を記録して EPERM で応答する。記録の pid・番号・arch・コンテナ ID を具体値で確かめる。
    #[test]
    fn sec4_2025_one_notification_is_recorded_then_denied() {
        let sink = Arc::new(Sink::default());
        let (fake, answered) = Fake::new(vec![Some((7, n(4242)))]);
        let snap = run(&sink, NotifyConfig::default(), fake, identity());
        assert_eq!(answered.lock().unwrap().as_slice(), &[7]);
        let recs = sink.records.lock().unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].pid().get(), 4242);
        assert_eq!(recs[0].syscall().map(|s| s.get()), Some(312));
        assert_eq!(recs[0].seccomp_arch().map(|a| a.get()), Some(0xC000_003E));
        assert_eq!(
            recs[0].container_id().map(ContainerId::as_str),
            Some("web-1")
        );
        assert_eq!(
            snap,
            CounterSnapshot {
                recorded: 1,
                ..CounterSnapshot::default()
            }
        );
    }

    /// SEC-4: cookie が無効なら記録せず、応答もしない（取り違えない）。`target_gone` は 1。
    #[test]
    fn sec4_2025_invalid_cookie_records_nothing() {
        let sink = Arc::new(Sink::default());
        let (mut fake, answered) = Fake::new(vec![Some((1, n(10)))]);
        fake.pending = false;
        let snap = run(&sink, NotifyConfig::default(), fake, identity());
        assert!(sink.records.lock().unwrap().is_empty());
        assert!(answered.lock().unwrap().is_empty());
        assert_eq!((snap.target_gone, snap.recorded), (1, 0));
    }

    /// SEC-4: pid を変換できなければ記録せずに EPERM で応答し、`pid_unresolved` は 1。
    #[test]
    fn sec4_2025_unresolved_pid_is_denied_without_a_record() {
        let sink = Arc::new(Sink::default());
        let (fake, answered) = Fake::new(vec![Some((3, n(10)))]);
        let snap = run(&sink, NotifyConfig::default(), fake, Box::new(|_| None));
        assert_eq!(answered.lock().unwrap().as_slice(), &[3]);
        assert!(sink.records.lock().unwrap().is_empty());
        assert_eq!(snap.pid_unresolved, 1);
    }

    /// REPAIR-5・#2025: sink が詰まっても期限で EPERM を返し、`late` は 1。ゲートを開けると記録は後から 1 件届く。
    #[test]
    fn repair5_2025_slow_sink_is_answered_at_the_deadline_and_recorded_later() {
        let sink = Arc::new(Sink::closed());
        let (fake, answered) = Fake::new(vec![Some((9, n(55)))]);
        let config = NotifyConfig::default()
            .with_response_deadline(Duration::from_millis(100))
            .unwrap();
        let h = hub(Arc::clone(&sink), config);
        h.attach_with(fake, identity()).unwrap();
        let started = Instant::now();
        while answered.lock().unwrap().is_empty() {
            assert!(started.elapsed() < Duration::from_secs(5), "no response");
            std::thread::sleep(Duration::from_millis(5));
        }
        let waited = started.elapsed();
        assert!(waited >= Duration::from_millis(100), "{waited:?}");
        assert!(sink.records.lock().unwrap().is_empty());
        sink.open();
        let snap = h.finish(Duration::from_secs(10)).expect("live");
        assert_eq!((snap.late, snap.recorded), (1, 1));
        assert_eq!(sink.records.lock().unwrap().len(), 1);
    }

    /// REPAIR-5・#2025: sink が詰まっていても、2 件目の応答は自分の受信から期限以内(1 件目の完了待ちに積まれない)。
    #[test]
    fn repair5_2025_stuck_sink_does_not_delay_the_second_response() {
        let sink = Arc::new(Sink::closed());
        let (fake, answered) = Fake::new(vec![Some((1, n(55))), Some((2, n(56)))]);
        let config = NotifyConfig::default()
            .with_response_deadline(Duration::from_millis(200))
            .unwrap();
        let h = hub(Arc::clone(&sink), config);
        h.attach_with(fake, identity()).unwrap();
        let started = Instant::now();
        while answered.lock().unwrap().len() < 2 {
            assert!(started.elapsed() < Duration::from_secs(5), "no response");
            std::thread::sleep(Duration::from_millis(2));
        }
        let waited = started.elapsed();
        assert!(waited < Duration::from_millis(380), "{waited:?}");
        sink.open();
        let snap = h.finish(Duration::from_secs(10)).expect("live");
        assert_eq!(snap.late, 2);
    }

    /// CORE-10・SUP-1: 停止の合図ですぐ終わる 2 本を、一定間隔（5 ms）眠り切らずに回収して戻る。
    /// 混んだ機械では 1 回ごとの時間が延びるので、いちばん短い回で見る（眠り切る実装は、待った回が 5 ms 以上かかる）。
    #[test]
    fn core10_sup1_finish_returns_as_soon_as_the_threads_end() {
        /// 合図が来るまで待ち、来たら 1 ms 回ってから戻る供給元（finish が先に待ち始めるだけの間）。
        struct Woken(SyncSender<()>, Mutex<Receiver<()>>);
        impl NotifySource for Woken {
            type Id = u64;
            fn wait(&self, _: Duration) -> Result<Ready, SourceError> {
                let _ = self.1.lock().unwrap().recv();
                let end = Instant::now() + Duration::from_millis(1);
                while Instant::now() < end {
                    std::hint::spin_loop();
                }
                Ok(Ready::Idle)
            }
            fn waker(&self) -> Option<Box<dyn Fn() + Send>> {
                let tx = self.0.clone();
                Some(Box::new(move || {
                    let _ = tx.try_send(());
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
        let fastest = (0..20)
            .map(|_| {
                let h = hub(Arc::new(Sink::default()), NotifyConfig::default());
                let (tx, rx) = sync_channel(1);
                h.attach_with(Woken(tx, Mutex::new(rx)), identity())
                    .unwrap();
                let start = Instant::now();
                h.finish(Duration::from_secs(10)).expect("live");
                start.elapsed()
            })
            .min()
            .unwrap();
        assert!(fastest < Duration::from_millis(5), "{fastest:?}");
    }

    /// #2025: sink の失敗は `unrecorded` に数え、応答は止めない。
    #[test]
    fn sec4_2025_sink_failure_is_counted_and_still_denied() {
        let sink = Arc::new(Sink {
            fail: true,
            ..Sink::default()
        });
        let (fake, answered) = Fake::new(vec![Some((5, n(8)))]);
        let snap = run(&sink, NotifyConfig::default(), fake, identity());
        assert_eq!(answered.lock().unwrap().as_slice(), &[5]);
        assert_eq!((snap.unrecorded, snap.recorded), (1, 0));
    }

    /// REPAIR-5・#2025: バースト 2 を超えた分は記録せずに応答し、`suppressed` に数える（全件が応答される）。
    #[test]
    fn repair5_2025_rate_limit_suppresses_records_but_not_responses() {
        let sink = Arc::new(Sink::default());
        let items = (1..=5).map(|i| Some((i, n(100)))).collect();
        let (fake, answered) = Fake::new(items);
        let config = NotifyConfig::default().with_limits(64, 1, 2).unwrap();
        let snap = run(&sink, config, fake, identity());
        assert_eq!(answered.lock().unwrap().len(), 5);
        assert_eq!(snap.recorded, 2);
        assert_eq!(snap.suppressed, 3);
        assert_eq!(sink.records.lock().unwrap().len(), 2);
    }

    /// REPAIR-5・SEC-4・#2025: 応答の送信が一過性に失敗しても上限つきで再送し、通知を取りこぼさない。
    #[test]
    fn repair5_2025_transient_send_failure_is_retried() {
        let sink = Arc::new(Sink::default());
        let (fake, answered) = Fake::new(vec![Some((7, n(8)))]);
        fake.send_failures.store(2, Ordering::SeqCst);
        let snap = run(&sink, NotifyConfig::default(), fake, identity());
        assert_eq!(answered.lock().unwrap().as_slice(), &[7]);
        assert_eq!(snap.respond_failed, 0);
    }

    /// REPAIR-5・SEC-4・#2025: 再送の上限まで送れないときは `respond_failed` を数えてループを終え、listener を閉じる
    /// (待機中の syscall は `ENOSYS` で解かれる)。後続の通知を受けたまま黙って保持しない。
    #[test]
    fn repair5_2025_persistent_send_failure_ends_the_loop() {
        let sink = Arc::new(Sink::default());
        let (fake, answered) = Fake::new(vec![Some((1, n(8))), Some((2, n(9)))]);
        fake.send_failures.store(u32::MAX, Ordering::SeqCst);
        let snap = run(&sink, NotifyConfig::default(), fake, identity());
        assert!(answered.lock().unwrap().is_empty());
        // 完了待ちに積まれていた分の drain 時の再失敗も数えるため 1 以上(2 件目は受信されない)。
        assert!(snap.respond_failed >= 1, "{snap:?}");
    }

    /// REPAIR-5: 受信時点で消えていた通知（`None`）と、応答時に消えた対象は `target_gone`。
    #[test]
    fn sec4_2025_vanished_targets_are_counted() {
        let sink = Arc::new(Sink::default());
        let (mut fake, _answered) = Fake::new(vec![None, Some((2, n(9)))]);
        fake.gone_on_send = true;
        let snap = run(&sink, NotifyConfig::default(), fake, identity());
        assert_eq!(snap.target_gone, 2);
    }

    /// REPAIR-5・#2025: キューが満杯なら待たずに応答する（recorder が詰まっても listener は止まらない）。
    #[test]
    fn repair5_2025_full_queue_does_not_block_responses() {
        let sink = Arc::new(Sink::closed());
        let items = (1..=6).map(|i| Some((i, n(100)))).collect();
        let (fake, answered) = Fake::new(items);
        let config = NotifyConfig::default()
            .with_response_deadline(Duration::from_millis(50))
            .unwrap()
            .with_limits(1, 1000, 1000)
            .unwrap();
        let h = hub(Arc::clone(&sink), config);
        h.attach_with(fake, identity()).unwrap();
        let started = Instant::now();
        while answered.lock().unwrap().len() < 6 {
            assert!(started.elapsed() < Duration::from_secs(10), "stalled");
            std::thread::sleep(Duration::from_millis(5));
        }
        sink.open();
        let snap = h.finish(Duration::from_secs(10)).expect("live");
        // 1 件目は recorder が取り（late）、2 件目がキューに入り（late）、残りは満杯で間引かれる。
        assert_eq!(snap.late + snap.suppressed, 6);
        assert!(snap.suppressed >= 3, "{snap:?}");
    }

    /// SUP-1・REPAIR-4・#5082: 起こす口がある供給元では、集計を出し終えた後は期限なしで待ち、停止は口で起こす。
    #[test]
    fn sup1_quiet_listener_waits_until_woken() {
        struct Quiet {
            first: Mutex<Option<(u64, Notified)>>,
            waits: std::sync::mpsc::Sender<Duration>,
            wake: Arc<(Mutex<bool>, Condvar)>,
        }
        impl NotifySource for Quiet {
            type Id = u64;
            fn wait(&self, t: Duration) -> Result<Ready, SourceError> {
                if self.first.lock().unwrap().is_some() {
                    return Ok(Ready::Readable);
                }
                let _ = self.waits.send(t);
                let woken = self.wake.0.lock().unwrap();
                drop(self.wake.1.wait_timeout_while(woken, t, |w| !*w).unwrap());
                Ok(Ready::Idle)
            }
            fn waker(&self) -> Option<Box<dyn Fn() + Send>> {
                let wake = Arc::clone(&self.wake);
                Some(Box::new(move || {
                    *wake.0.lock().unwrap() = true;
                    wake.1.notify_all();
                }))
            }
            fn receive(&self) -> Result<Option<(u64, Notified)>, SourceError> {
                Ok(self.first.lock().unwrap().take())
            }
            fn is_pending(&self, _: u64) -> Result<bool, SourceError> {
                Ok(true)
            }
            fn deny_eperm(&self, _: u64) -> Result<Responded, SourceError> {
                Ok(Responded::Sent)
            }
        }
        let (waits, seen) = std::sync::mpsc::channel();
        let h = hub(Arc::new(Sink::default()), NotifyConfig::default());
        let source = Quiet {
            first: Mutex::new(Some((1, n(7)))),
            waits,
            wake: Arc::default(),
        };
        h.attach_with(source, identity()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while seen.recv_timeout(Duration::from_secs(10)).unwrap() != Duration::MAX {
            assert!(Instant::now() < deadline, "listener kept a timer");
        }
        let snap = h.finish(Duration::from_secs(10)).expect("live");
        assert_eq!((snap.recorded, snap.late), (1, 0));
    }

    /// REPAIR-5: 停止要求で、通知が来ていなくてもスレッドが終わり、`finish` が期限内に戻る。
    #[test]
    fn repair5_2025_stop_ends_an_idle_loop_within_the_deadline() {
        struct Idle;
        impl NotifySource for Idle {
            type Id = u64;
            fn wait(&self, t: Duration) -> Result<Ready, SourceError> {
                std::thread::sleep(t);
                Ok(Ready::Idle)
            }
            fn receive(&self) -> Result<Option<(u64, Notified)>, SourceError> {
                Ok(None)
            }
            fn is_pending(&self, _: u64) -> Result<bool, SourceError> {
                Ok(false)
            }
            fn deny_eperm(&self, _: u64) -> Result<Responded, SourceError> {
                Ok(Responded::Sent)
            }
        }
        let sink = Arc::new(Sink::default());
        let h = hub(sink, NotifyConfig::default());
        h.attach_with(Idle, identity()).unwrap();
        let started = Instant::now();
        assert!(h.finish(Duration::from_secs(5)).is_some());
        assert!(started.elapsed() < Duration::from_secs(2));
        // 2 回目は動いていないので None。
        assert!(h.finish(Duration::from_secs(1)).is_none());
    }

    /// REPAIR-5: 応答の期限は 0 と 5 秒超を拒否する。
    #[test]
    fn repair5_2025_deadline_bounds_are_enforced() {
        for d in [Duration::ZERO, Duration::from_secs(6)] {
            let e = NotifyConfig::default()
                .with_response_deadline(d)
                .unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument);
        }
        assert!(
            NotifyConfig::default()
                .with_response_deadline(MAX_RESPONSE_DEADLINE)
                .is_ok()
        );
    }

    /// SEC-4・REPAIR-2: `NSpid` の末尾（対象自身の namespace の pid）だけを採る。壊れた値・0・欠落は `None`。
    #[test]
    fn sec4_2025_nspid_parsing() {
        assert_eq!(
            parse_nspid_innermost(b"Name:\tx\nNSpid:\t4242\t17\t1\nUmask:\t0022\n"),
            Some(1)
        );
        assert_eq!(parse_nspid_innermost(b"NSpid:\t77\n"), Some(77));
        assert_eq!(parse_nspid_innermost(b"NSpid:\t77\t0\n"), None);
        assert_eq!(parse_nspid_innermost(b"NSpid:\t77\tabc\n"), None);
        assert_eq!(parse_nspid_innermost(b"NSpid:\n"), None);
        assert_eq!(parse_nspid_innermost(b"Pid:\t1\n"), None);
        assert_eq!(parse_nspid_innermost(b"NSpid:\t-3\n"), None);
        assert_eq!(parse_nspid_innermost(b"NSpid:\t99999999999\n"), None);
        // SEC-4: prctl(PR_SET_NAME) で Name に非 UTF-8 のバイトを入れても NSpid は読める。
        assert_eq!(
            parse_nspid_innermost(b"Name:\t\xff\xfe\x80x\nNSpid:\t4242\t17\t1\nUmask:\t0022\n"),
            Some(1)
        );
        assert_eq!(parse_nspid_innermost(b"Name:\t\xff\nPid:\t1\n"), None);
    }

    /// トークンバケットは時間経過で補充され、バースト以上には溜まらない。
    #[test]
    fn sec4_2025_bucket_refills_with_time_and_caps_at_burst() {
        let t0 = Instant::now();
        let mut b = Bucket::new(10, 2, t0);
        assert!(b.take(t0));
        assert!(b.take(t0));
        assert!(!b.take(t0));
        // 100 ms で 1 トークン。
        assert!(b.take(t0 + Duration::from_millis(100)));
        assert!(!b.take(t0 + Duration::from_millis(100)));
        // 長く待ってもバースト（2）まで。
        let later = t0 + Duration::from_secs(60);
        assert!(b.take(later));
        assert!(b.take(later));
        assert!(!b.take(later));
    }

    /// REPAIR-4・#2025: wait / receive の失敗は正常な Closed と区別して数える。
    #[test]
    fn repair4_2025_source_failures_are_counted_separately_from_close() {
        let sink = Arc::new(Sink::default());
        let (mut fake, _a) = Fake::new(vec![Some((1, n(10)))]);
        fake.fail_at = 1;
        let snap = run(&sink, NotifyConfig::default(), fake, identity());
        assert_eq!((snap.wait_failed, snap.receive_failed), (1, 0));
        let (mut fake, _a) = Fake::new(vec![Some((1, n(10)))]);
        fake.fail_at = 2;
        let snap = run(&sink, NotifyConfig::default(), fake, identity());
        assert_eq!((snap.wait_failed, snap.receive_failed), (0, 1));
        let (fake, _a) = Fake::new(vec![]);
        let snap = run(&sink, NotifyConfig::default(), fake, identity());
        assert_eq!((snap.wait_failed, snap.receive_failed), (0, 0));
    }

    /// 語彙は閉じており、往復し、語彙外は引けない（#4233）。
    #[test]
    fn sup6_4233_seccomp_report_event_vocabulary_is_exact() {
        let names: Vec<&str> = SeccompReportEvent::ALL.iter().map(|e| e.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "seccomp_audit_suppressed",
                "seccomp_audit_late",
                "seccomp_audit_unrecorded",
                "seccomp_audit_target_gone",
                "seccomp_audit_pid_unresolved",
                "seccomp_audit_respond_failed",
                "seccomp_audit_wait_failed",
                "seccomp_audit_receive_failed",
            ]
        );
        for e in SeccompReportEvent::ALL {
            assert_eq!(SeccompReportEvent::from_token(e.as_str()), Some(e));
        }
        for bad in ["seccomp_audit_bogus", "seccomp_notify_join_timeout", ""] {
            assert_eq!(SeccompReportEvent::from_token(bad), None);
        }
        let all = CounterSnapshot {
            suppressed: 1,
            late: 1,
            unrecorded: 1,
            target_gone: 1,
            pid_unresolved: 1,
            respond_failed: 1,
            wait_failed: 1,
            receive_failed: 1,
            ..CounterSnapshot::default()
        };
        let lines = report_lines(all);
        assert_eq!(lines.len(), 8);
        for (line, e) in lines.iter().zip(SeccompReportEvent::ALL) {
            assert_eq!(
                *line,
                format!(
                    "{{\"component\":\"supervisor\",\"event\":\"{}\",\"count\":1}}",
                    e.as_str()
                )
            );
        }
    }

    /// 構造化ログの語彙は固定で、増分のあるものだけを出す。
    #[test]
    fn sec4_2025_report_events_are_fixed_vocabulary_deltas() {
        let prev = CounterSnapshot {
            suppressed: 2,
            ..CounterSnapshot::default()
        };
        let now = CounterSnapshot {
            suppressed: 5,
            late: 1,
            ..CounterSnapshot::default()
        };
        assert_eq!(
            report_events(now, prev),
            vec![
                (SeccompReportEvent::Suppressed, 3),
                (SeccompReportEvent::Late, 1)
            ]
        );
        assert!(report_events(now, now).is_empty());
    }

    // ---- ExecResponder（exec の親の同期の応答者。#2544） ----

    /// `record_until` が期限まで眠って `Timeout` を返す記録先（詰まった記録先の再現）。
    struct StuckUntilDeadline;

    impl AuditSink for StuckUntilDeadline {
        fn record(&self, _record: &AuditRecord) -> Result<(), TraitError> {
            Err(TraitError::new(ErrorCode::Internal, "must not be called"))
        }
        fn record_until(&self, _record: &AuditRecord, deadline: Instant) -> Result<(), TraitError> {
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
            Err(TraitError::new(ErrorCode::Timeout, "stuck"))
        }
    }

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(30)
    }

    fn serve(
        sink: &dyn AuditSink,
        config: NotifyConfig,
        fake: &Fake,
        stop: &mut dyn FnMut() -> bool,
    ) -> ServeReport {
        let id = ContainerId::new("web-1").unwrap();
        ExecResponder::new(sink, Some(&id), config).serve_with(fake, &Some, far(), stop)
    }

    /// SEC-4・SUP-6・#2544: 通知 1 件は、変換後の pid・番号・arch・コンテナ ID の記録がちょうど 1 件で、応答もちょうど 1 回。
    #[test]
    fn sec4_2544_one_notification_is_recorded_once_and_answered_once() {
        let sink = Sink::default();
        let (fake, answered) = Fake::new(vec![Some((7, n(4242)))]);
        let report = serve(&sink, NotifyConfig::default(), &fake, &mut || false);
        assert_eq!(report.end, ServeEnd::Closed);
        assert_eq!(answered.lock().unwrap().as_slice(), &[7]);
        let recs = sink.records.lock().unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].pid().get(), 4242);
        assert_eq!(recs[0].syscall().map(|s| s.get()), Some(312));
        assert_eq!(recs[0].seccomp_arch().map(|a| a.get()), Some(0xC000_003E));
        assert_eq!(
            recs[0].container_id().map(ContainerId::as_str),
            Some("web-1")
        );
        assert_eq!(
            report.counts,
            CounterSnapshot {
                recorded: 1,
                ..CounterSnapshot::default()
            }
        );
    }

    /// 複数の拒否は 1 拒否 1 件で、応答は通知の順。
    #[test]
    fn sec4_2544_each_denial_is_one_record() {
        let sink = Sink::default();
        let (fake, answered) =
            Fake::new(vec![Some((1, n(10))), Some((2, n(11))), Some((3, n(12)))]);
        let report = serve(&sink, NotifyConfig::default(), &fake, &mut || false);
        assert_eq!(answered.lock().unwrap().as_slice(), &[1, 2, 3]);
        let pids: Vec<u32> = sink
            .records
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.pid().get())
            .collect();
        assert_eq!(pids, vec![10, 11, 12]);
        assert_eq!(report.counts.recorded, 3);
    }

    /// REPAIR-5・#2544: 期限まで眠る記録先でも、応答は応答期限＋余裕以内に返り、`unrecorded` は 1。
    #[test]
    fn repair5_2544_stuck_sink_is_answered_at_the_response_deadline() {
        let (fake, answered) = Fake::new(vec![Some((9, n(55)))]);
        let config = NotifyConfig::default()
            .with_response_deadline(Duration::from_millis(100))
            .unwrap();
        let started = Instant::now();
        let report = serve(&StuckUntilDeadline, config, &fake, &mut || false);
        let took = started.elapsed();
        assert_eq!(answered.lock().unwrap().as_slice(), &[9]);
        assert!(took < Duration::from_secs(2), "{took:?}");
        assert_eq!(
            report.counts,
            CounterSnapshot {
                unrecorded: 1,
                ..CounterSnapshot::default()
            }
        );
    }

    /// 1 件目は副原因なし、2 件目以降は副原因 `IsolationForkAgain` で失敗する記録先。
    struct ForkAgainAfterFirst(AtomicBool);

    impl AuditSink for ForkAgainAfterFirst {
        fn record(&self, _record: &AuditRecord) -> Result<(), TraitError> {
            let e = TraitError::new(ErrorCode::Internal, "not persisted");
            Err(if self.0.swap(true, Ordering::SeqCst) {
                e.with_detail(ErrorDetail::IsolationForkAgain)
            } else {
                e
            })
        }
    }

    /// SEC-4・SUP-6・REPAIR-4・#5733: exec の応答者も副原因を件数に分け、合計と応答は変えない。
    #[test]
    fn sec4_5733_exec_responder_counts_fork_again_separately() {
        let sink = ForkAgainAfterFirst(AtomicBool::new(false));
        let (fake, answered) =
            Fake::new(vec![Some((1, n(10))), Some((2, n(11))), Some((3, n(12)))]);
        let report = serve(&sink, NotifyConfig::default(), &fake, &mut || false);
        assert_eq!(answered.lock().unwrap().as_slice(), &[1, 2, 3]);
        assert_eq!(
            report.counts,
            CounterSnapshot {
                unrecorded: 3,
                unrecorded_fork_again: 2,
                ..CounterSnapshot::default()
            }
        );
    }

    /// `record_until` に渡された期限を残して直ちに `Timeout` を返す記録先。
    struct DeadlineProbe(Mutex<Vec<Instant>>);

    impl AuditSink for DeadlineProbe {
        fn record(&self, _record: &AuditRecord) -> Result<(), TraitError> {
            Err(TraitError::new(ErrorCode::Internal, "must not be called"))
        }
        fn record_until(&self, _record: &AuditRecord, deadline: Instant) -> Result<(), TraitError> {
            self.0.lock().unwrap().push(deadline);
            Err(TraitError::new(ErrorCode::Timeout, "probe"))
        }
    }

    /// REPAIR-5・SEC-4・#2632: 記録の期限は `min(応答期限, 全体期限)`。遠い全体期限なら応答期限、近ければ全体期限そのもの。
    #[test]
    fn repair5_2632_record_deadline_is_the_response_deadline_clamped_to_the_overall_deadline() {
        let d = Duration::from_millis(200);
        let config = NotifyConfig::default().with_response_deadline(d).unwrap();
        let id = ContainerId::new("web-1").unwrap();

        // (a) 全体期限が遠い。
        let probe = DeadlineProbe(Mutex::new(Vec::new()));
        let (fake, _) = Fake::new(vec![Some((1, n(10)))]);
        let before = Instant::now();
        let report = ExecResponder::new(&probe, Some(&id), config).serve_with(
            &fake,
            &Some,
            far(),
            &mut || false,
        );
        let after = Instant::now();
        let seen = probe.0.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert!(seen[0] >= before + d && seen[0] <= after + d, "{seen:?}");
        assert_eq!(report.counts.unrecorded, 1);

        // (b) 全体期限が応答期限より近い。
        let probe = DeadlineProbe(Mutex::new(Vec::new()));
        let (fake, _) = Fake::new(vec![Some((1, n(10)))]);
        let overall = Instant::now() + Duration::from_millis(50);
        let report = ExecResponder::new(&probe, Some(&id), config).serve_with(
            &fake,
            &Some,
            overall,
            &mut || false,
        );
        assert_eq!(probe.0.lock().unwrap().as_slice(), &[overall]);
        assert_eq!(report.counts.unrecorded, 1);
    }

    /// 応答の時刻を残す供給元の包み（直列処理の待ちの照合用）。
    struct TimedSource {
        inner: Fake,
        times: Arc<Mutex<Vec<Instant>>>,
    }

    impl NotifySource for TimedSource {
        type Id = u64;
        fn wait(&self, t: Duration) -> Result<Ready, SourceError> {
            self.inner.wait(t)
        }
        fn receive(&self) -> Result<Option<(u64, Notified)>, SourceError> {
            self.inner.receive()
        }
        fn is_pending(&self, id: u64) -> Result<bool, SourceError> {
            self.inner.is_pending(id)
        }
        fn deny_eperm(&self, id: u64) -> Result<Responded, SourceError> {
            let r = self.inner.deny_eperm(id);
            self.times.lock().unwrap().push(Instant::now());
            r
        }
    }

    fn many_notifications(count: u64) -> Fake {
        let items = (0..count).map(|i| Some((i, n(100 + i as u32)))).collect();
        Fake::new(items).0
    }

    /// [`StuckUntilDeadline`] に、呼び出しごとの（入った時刻・渡された期限・戻った時刻）の記録を足した記録先。
    /// `thread::sleep` の延び（macOS の runner では 1 回 100ms を超えることがある。#4876）を、応答者の所要時間から分けて測る。
    #[derive(Default)]
    struct StuckRecording {
        spans: Mutex<Vec<(Instant, Instant, Instant)>>,
    }

    impl AuditSink for StuckRecording {
        fn record(&self, _record: &AuditRecord) -> Result<(), TraitError> {
            Err(TraitError::new(ErrorCode::Internal, "must not be called"))
        }
        fn record_until(&self, _record: &AuditRecord, deadline: Instant) -> Result<(), TraitError> {
            let entered = Instant::now();
            std::thread::sleep(deadline.saturating_duration_since(entered));
            self.spans
                .lock()
                .unwrap()
                .push((entered, deadline, Instant::now()));
            Err(TraitError::new(ErrorCode::Timeout, "stuck"))
        }
    }

    /// REPAIR-5・SEC-4・#2632: 記録先が詰まっても、k 件目（1 始まり）の応答は `k × 応答期限` 以上かつ余裕を足した範囲内。
    /// バケットは補充（20 件/秒）が処理（1 件/応答期限）を上回るため尽きず、間引き（`suppressed`）は 0。
    ///
    /// 上限は sleep の精度に頼らない 2 つの照合に分ける（#4876）: 記録先へ渡る期限は呼び出しの時点から応答期限以内（余裕なし）、
    /// k 件目までの所要時間から記録先の中にいた時間を除いた残り（応答者自身の時間）は 500ms 未満。
    #[test]
    fn repair5_2632_serial_wait_with_a_stuck_sink_is_bounded_by_position_times_the_response_deadline()
     {
        let d = Duration::from_millis(50);
        let config = NotifyConfig::default().with_response_deadline(d).unwrap();
        let fake = many_notifications(4);
        let times: Arc<Mutex<Vec<Instant>>> = Arc::new(Mutex::new(Vec::new()));
        let wrapped = TimedSource {
            inner: fake,
            times: Arc::clone(&times),
        };
        let sink = StuckRecording::default();
        let id = ContainerId::new("web-1").unwrap();
        let started = Instant::now();
        let report = ExecResponder::new(&sink, Some(&id), config).serve_with(
            &wrapped,
            &Some,
            far(),
            &mut || false,
        );
        let times = times.lock().unwrap().clone();
        let spans = sink.spans.lock().unwrap().clone();
        assert_eq!(times.len(), 4);
        assert_eq!(spans.len(), 4);
        let mut in_sink = Duration::ZERO;
        for (i, (at, (entered, deadline, left))) in times.iter().zip(&spans).enumerate() {
            let k = u32::try_from(i + 1).unwrap();
            let took = at.duration_since(started);
            assert!(took >= d * k, "k={k} took={took:?}");
            let budget = deadline.saturating_duration_since(*entered);
            assert!(budget <= d, "k={k} budget={budget:?}");
            in_sink += left.duration_since(*entered);
            let outside = took.saturating_sub(in_sink);
            assert!(
                outside < Duration::from_millis(500),
                "k={k} took={took:?} in_sink={in_sink:?}"
            );
        }
        assert_eq!(
            report.counts,
            CounterSnapshot {
                unrecorded: 4,
                ..CounterSnapshot::default()
            }
        );
    }

    /// 呼び出しの `stuck_from` 回目（1 始まり）からだけ期限まで眠る記録先。それより前は待たずに `Timeout` を返す。
    /// 全体期限での打ち切りを、`thread::sleep` の精度（macOS の runner では数十 ms 以上延びる）に頼らずに再現する。
    struct StuckFrom {
        stuck_from: usize,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl AuditSink for StuckFrom {
        fn record(&self, _record: &AuditRecord) -> Result<(), TraitError> {
            Err(TraitError::new(ErrorCode::Internal, "must not be called"))
        }
        fn record_until(&self, _record: &AuditRecord, deadline: Instant) -> Result<(), TraitError> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if call >= self.stuck_from {
                std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
            }
            Err(TraitError::new(ErrorCode::Timeout, "stuck"))
        }
    }

    /// REPAIR-5・SEC-4・#2632: exec の全体期限が直列の待ちの上限。期限に達したら `DeadlineReached` で戻り、残りは応答しない
    /// （本番では listener を閉じてカーネルが `ENOSYS` で解く。実カーネルの照合は `exec_seccomp_listener`）。
    ///
    /// 1・2 件目の記録は待たずに失敗し、3 件目の記録だけが詰まる。応答期限（上限の 5 秒）より先に全体期限（300ms）が来るため、
    /// 3 件目の待ちは全体期限で打ち切られて応答し、4 件目以降は処理しない。k 件目が `k × 応答期限` で応答することは
    /// 直前の試験が照合する。
    #[test]
    fn repair5_2632_overall_deadline_caps_the_serial_wait() {
        let d = Duration::from_secs(5);
        let config = NotifyConfig::default().with_response_deadline(d).unwrap();
        let fake = many_notifications(10);
        let times: Arc<Mutex<Vec<Instant>>> = Arc::new(Mutex::new(Vec::new()));
        let wrapped = TimedSource {
            inner: fake,
            times: Arc::clone(&times),
        };
        let sink = StuckFrom {
            stuck_from: 3,
            calls: std::sync::atomic::AtomicUsize::new(0),
        };
        let id = ContainerId::new("web-1").unwrap();
        let started = Instant::now();
        let overall = started + Duration::from_millis(300);
        let report = ExecResponder::new(&sink, Some(&id), config).serve_with(
            &wrapped,
            &Some,
            overall,
            &mut || false,
        );
        let took = started.elapsed();
        assert_eq!(report.end, ServeEnd::DeadlineReached);
        let times = times.lock().unwrap();
        assert_eq!(times.len(), 3);
        assert_eq!(report.counts.unrecorded, 3);
        assert_eq!(sink.calls.load(Ordering::SeqCst), 3);
        // 3 件目の応答は全体期限の後で、応答期限（5 秒）よりずっと前。
        let third = times[2].duration_since(started);
        assert!(third >= Duration::from_millis(300), "{third:?}");
        assert!(third < Duration::from_millis(2300), "{third:?}");
        assert!(took >= Duration::from_millis(300), "{took:?}");
        assert!(took < Duration::from_millis(2300), "{took:?}");
    }

    /// cookie が無効なら記録も応答もしない（`target_gone` は 1）。
    #[test]
    fn sec4_2544_invalid_cookie_records_and_answers_nothing() {
        let sink = Sink::default();
        let (mut fake, answered) = Fake::new(vec![Some((1, n(10)))]);
        fake.pending = false;
        let report = serve(&sink, NotifyConfig::default(), &fake, &mut || false);
        assert!(sink.records.lock().unwrap().is_empty());
        assert!(answered.lock().unwrap().is_empty());
        assert_eq!(report.counts.target_gone, 1);
    }

    /// pid を変換できなければ記録せずに応答する（`pid_unresolved` は 1）。
    #[test]
    fn sec4_2544_unresolved_pid_is_answered_without_a_record() {
        let sink = Sink::default();
        let (fake, answered) = Fake::new(vec![Some((3, n(10)))]);
        let id = ContainerId::new("web-1").unwrap();
        let report = ExecResponder::new(&sink, Some(&id), NotifyConfig::default()).serve_with(
            &fake,
            &|_| None,
            far(),
            &mut || false,
        );
        assert_eq!(answered.lock().unwrap().as_slice(), &[3]);
        assert!(sink.records.lock().unwrap().is_empty());
        assert_eq!(report.counts.pid_unresolved, 1);
    }

    /// レート超過は記録を間引くが、応答は全件に返す。
    #[test]
    fn repair5_2544_rate_limit_suppresses_records_but_not_responses() {
        let sink = Sink::default();
        let items = (0..5).map(|i| Some((i, n(100 + i as u32)))).collect();
        let (fake, answered) = Fake::new(items);
        let config = NotifyConfig::default().with_limits(8, 1, 2).unwrap();
        let report = serve(&sink, config, &fake, &mut || false);
        assert_eq!(answered.lock().unwrap().len(), 5);
        assert_eq!(report.counts.recorded, 2);
        assert_eq!(report.counts.suppressed, 3);
    }

    /// 待機・受信の失敗、応答の送信の失敗は応答者の喪失（`Lost`）になり、集計は具体値。
    #[test]
    fn sec4_2544_source_failures_end_as_lost() {
        let sink = Sink::default();
        let (mut fake, _) = Fake::new(vec![Some((1, n(10)))]);
        fake.fail_at = 1;
        let report = serve(&sink, NotifyConfig::default(), &fake, &mut || false);
        assert_eq!(report.end, ServeEnd::Lost);
        assert_eq!(report.counts.wait_failed, 1);

        let (mut fake, _) = Fake::new(vec![Some((1, n(10)))]);
        fake.fail_at = 2;
        let report = serve(&sink, NotifyConfig::default(), &fake, &mut || false);
        assert_eq!(report.end, ServeEnd::Lost);
        assert_eq!(report.counts.receive_failed, 1);

        let (fake, _) = Fake::new(vec![Some((1, n(10)))]);
        fake.send_failures.store(u32::MAX, Ordering::SeqCst);
        let report = serve(&sink, NotifyConfig::default(), &fake, &mut || false);
        assert_eq!(report.end, ServeEnd::Lost);
        assert_eq!(report.counts.respond_failed, 1);
    }

    /// 通知が途切れない台本でも、停止判定が真になれば処理を打ち切って戻る（`Stopped`）。
    #[test]
    fn repair5_2544_stop_ends_a_busy_loop() {
        let sink = Sink::default();
        let items = (0..1000).map(|i| Some((i, n(10)))).collect();
        let (fake, answered) = Fake::new(items);
        let mut calls = 0;
        let report = serve(&sink, NotifyConfig::default(), &fake, &mut || {
            calls += 1;
            calls > 3
        });
        assert_eq!(report.end, ServeEnd::Stopped);
        assert_eq!(answered.lock().unwrap().len(), 3);
    }

    /// 全体の期限に達したら戻る（`DeadlineReached`）。
    #[test]
    fn repair5_2544_deadline_ends_an_idle_loop() {
        struct Idle;
        impl NotifySource for Idle {
            type Id = u64;
            fn wait(&self, t: Duration) -> Result<Ready, SourceError> {
                std::thread::sleep(t);
                Ok(Ready::Idle)
            }
            fn receive(&self) -> Result<Option<(u64, Notified)>, SourceError> {
                Ok(None)
            }
            fn is_pending(&self, _id: u64) -> Result<bool, SourceError> {
                Ok(true)
            }
            fn deny_eperm(&self, _id: u64) -> Result<Responded, SourceError> {
                Ok(Responded::Sent)
            }
        }
        let sink = Sink::default();
        let started = Instant::now();
        let report = ExecResponder::new(&sink, None, NotifyConfig::default()).serve_with(
            &Idle,
            &Some,
            Instant::now() + Duration::from_millis(100),
            &mut || false,
        );
        assert_eq!(report.end, ServeEnd::DeadlineReached);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// SEC-4・REPAIR-4・#4930: 集計の行は記録の失敗を副原因ごとに分け、合計は従来の件数のまま。増分だけを出す。
    #[test]
    fn sec4_4930_report_splits_unrecorded_by_primary() {
        let snap = |unrecorded, unrecorded_fork_again| CounterSnapshot {
            unrecorded,
            unrecorded_fork_again,
            ..CounterSnapshot::default()
        };
        let other = |n: u64| {
            format!(
                "{{\"component\":\"supervisor\",\"event\":\"seccomp_audit_unrecorded\",\"count\":{n}}}"
            )
        };
        let fork = |n: u64| {
            format!(
                "{{\"component\":\"supervisor\",\"event\":\"seccomp_audit_unrecorded\",\"count\":{n},\"primary\":\"isolation_fork_again\"}}"
            )
        };
        assert_eq!(report_lines_since(snap(2, 0), snap(0, 0)), [other(2)]);
        assert_eq!(report_lines_since(snap(3, 3), snap(0, 0)), [fork(3)]);
        assert_eq!(
            report_lines_since(snap(8, 4), snap(3, 1)),
            [other(2), fork(3)]
        );
        assert!(report_lines_since(snap(8, 4), snap(8, 4)).is_empty());
    }

    /// #2544: 待たない出口へ渡す行は改行なしの固定語彙の JSON で、増分のある項目だけ。
    #[test]
    fn sec4_2544_report_lines_are_fixed_vocabulary_without_newlines() {
        let counts = CounterSnapshot {
            recorded: 4,
            unrecorded: 2,
            ..CounterSnapshot::default()
        };
        assert_eq!(
            report_lines(counts),
            vec![
                "{\"component\":\"supervisor\",\"event\":\"seccomp_audit_unrecorded\",\"count\":2}"
                    .to_string()
            ]
        );
        assert!(report_lines(CounterSnapshot::default()).is_empty());
    }
}

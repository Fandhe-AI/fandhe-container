//! 分離違反の監査レコード型（SEC-4・TASK-41.1）。固定スキーマで、syscall も I/O も持たない（OS 非依存。3 OS でコンパイルされる）。
//!
//! # 役割
//!
//! `AuditLayer` の各層で起きた分離違反の試行と補助の記録を、原因特定に要る情報（syscall 番号・対象パス・プロセス ID・
//! タイムスタンプ）付きで表す。`exit_signal` は回収点が見た終了シグナルの補助記録、`audit_coverage` は監査を 100% 満たせない
//! 環境で起動を続けた縮退の記録で、いずれも違反そのものではない。I/O は下位モジュール（`file_writer`・`kernel_audit`・
//! `control_relay`・`file_sink` など）が持つ。層ごとの記録点・理由語彙・パスの有無は [`AuditEvent`] の各 variant の doc に書く。
//!
//! # 契約
//!
//! - ペイロードは [`AuditEvent`] の enum で持ち、不正な組み合わせを構築できない（REPAIR-2）。値は各 newtype の構築子が検証する
//! - 秘密情報（資格情報・環境変数・namespace 識別子）は含めない。ホスト側の実パスを載せるかは各フックで判断する
//! - 書き込み: 主経路は `file_writer` の JSON Lines（TASK-41.5.1）、失敗時のカーネル監査（NETLINK_AUDIT）は `kernel_audit`（TASK-41.5.2）。
//!   両者を束ねる本番 sink は `FileAuditSink`（[`AuditSink`] 実装）。型に `serde` の derive は付けず、非公開 DTO でワイヤースキーマへ写す（ERR-4）
//! - mount の記録ヘルパと記録先は [`mount`]・[`AuditSink`]（TASK-41.4）。Landlock は [`landlock_denial_record`]（TASK-41.3。
//!   プロセス内で観測した `EACCES` の写像まで）
//! - seccomp（TASK-41.2）: 拒否報告 [`SeccompDenialReport`] から 1 件組み立てて [`AuditSink`] へ渡す。現行フィルタは禁止 syscall に
//!   `ERRNO(EPERM)`（`unshare`・`ptrace`・`kexec_load` は `KILL_PROCESS` で終了し、終了するプロセス自身は記録を書けない）を返して通知しないため、
//!   既定の launcher ではフックは呼ばれない。KILL 側の正の記録はカーネルの `AUDIT_SECCOMP` で、親の回収点の補助記録は `exit_signal` 層。
//!   supervisor の start 経路と exec 経路（SUP-6）は USER_NOTIF にし、listener が `record_seccomp_denial_for` で記録する（`docs/design/audit-delivery.md` 9.4）
//! - 未実装（REPAIR-3: 実装済みを装わない）: 常時の二重記録（tee）によるクラッシュ・改ざん時の記録保持（追跡先 #3417）・CLI の exec への
//!   配線（#2626）・landlock への container_id の配線・ワークロードの Landlock 拒否のカーネル監査（Linux 6.15+ の `AUDIT_LANDLOCK_*`）による捕捉
//! - 非 Linux（#2430 の決定）: macOS は代替経路を持たず（N-0）、主経路が失敗すれば `SinkFailed`。Windows ホストは記録先を持たず
//!   （W-C。`FileStateStore` の恒久拒否）`SinkFailed`
//! - plugin 信頼検証は CLI の plugin バックエンド（macOS・Windows の本番経路）に配線済みで、発見・検証・spawn は
//!   `plugin_backend::open_backend_runtime`、peer 拒否の記録は `plugin_backend::peer_audit`（設計は docs/design/plugin-backend-wiring.md 4.7）

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod control_relay;
mod coverage;
mod file_sink;
mod file_writer;
mod kernel_audit;
mod landlock;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use control_relay::ControlAuditRelay;
pub use coverage::{
    AUDIT_COVERAGE_RECORD_FAILED_LINE, AUDIT_COVERAGE_STRICT_REFUSAL, AuditCoverage,
    AuditCoveragePolicy, CoverageLayer, DegradeReason, KernelAuditLayerStatus, KernelAuditProbe,
    assess,
};
#[cfg(all(feature = "plugin", any(target_os = "linux", target_os = "macos")))]
pub(crate) use file_sink::NOTIFY_WAIT;
pub use file_sink::{AUDIT_LOG_FILE_NAME, FileAuditSink, RECORD_WAIT_LIMIT, UndeliveredNotices};
pub use file_writer::{
    AUDIT_LINE_MAX_BYTES, AUDIT_LOG_MAX_BYTES, AuditFallback, AuditFileWriter, AuditWriteError,
    AuditWriteErrorKind, AuditWriteFailure, AuditWriteOutcome, NoAuditFallback, encode_json_line,
    write_with_fallback,
};

pub use kernel_audit::{KERNEL_AUDIT_ACK_TIMEOUT, KernelAuditFallback};
pub use landlock::{LANDLOCK_DENIED_ERRNO, landlock_denial_record, landlock_denial_record_now};

use std::fmt;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::seccomp::{AuditArch, SyscallNr};
use crate::traits::{ContainerId, ErrorCode};

pub mod mount;
mod seccomp_hook;
mod sink;

pub use mount::{
    AuditDelivery, AuditedRejection, current_pid, record_exit_signal, record_exit_signal_until,
    record_mount_rejection,
};
pub use seccomp_hook::{
    SeccompDenialReport, SeccompReportSource, record_seccomp_denial, record_seccomp_denial_for,
    record_seccomp_denial_for_until,
};
pub use sink::AuditSink;

/// [`AuditPath`] が保持するバイト長の上限（Linux の `PATH_MAX` に合わせる。超過分は切り詰める）。
pub const AUDIT_PATH_MAX_BYTES: usize = 4096;

/// 監査レコード構築エラーの分類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuditRecordErrorKind {
    /// PID が 0 以下。
    PidNotPositive,
    /// syscall 番号が負。
    SyscallNegative,
    /// 時計が UNIX エポックより前を指している。
    ClockBeforeEpoch,
    /// SIGSYS の `si_code` が `SYS_SECCOMP` ではない（seccomp 由来でないシグナル）。
    NotSeccompSignal,
    /// シグナル番号が `1..=64` の範囲外（[`AuditSignal`]）。
    SignalOutOfRange,
}

/// 監査レコード構築エラー（ERR 系の構造化形式）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuditRecordError {
    kind: AuditRecordErrorKind,
}

impl AuditRecordError {
    fn new(kind: AuditRecordErrorKind) -> Self {
        Self { kind }
    }

    /// 分類を返す。
    pub fn kind(&self) -> AuditRecordErrorKind {
        self.kind
    }

    /// 構造化エラーコード。入力検証は `InvalidArgument`、時計の異常は `Internal`。
    pub fn error_code(&self) -> ErrorCode {
        match self.kind {
            AuditRecordErrorKind::ClockBeforeEpoch => ErrorCode::Internal,
            _ => ErrorCode::InvalidArgument,
        }
    }

    /// 人間向け説明（英語。入力値は含めない）。
    pub fn message(&self) -> &'static str {
        match self.kind {
            AuditRecordErrorKind::PidNotPositive => "audit pid must be positive",
            AuditRecordErrorKind::SyscallNegative => "audit syscall number must not be negative",
            AuditRecordErrorKind::ClockBeforeEpoch => "system clock is before the UNIX epoch",
            AuditRecordErrorKind::NotSeccompSignal => "signal is not a seccomp report",
            AuditRecordErrorKind::SignalOutOfRange => "audit signal number must be in 1..=64",
        }
    }
}

impl fmt::Display for AuditRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.error_code().as_str(), self.message())
    }
}

impl std::error::Error for AuditRecordError {}

/// 監査対象の syscall 番号。
///
/// `seccomp::SyscallNr` は禁止テーブル専用で構築できないため、カーネルが報告した任意の番号
/// （`siginfo.si_syscall` 等。C の `int`）を記録できる独自型を置く。番号はアーキテクチャ相対。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditSyscallNr(u32);

impl AuditSyscallNr {
    /// カーネル報告値（`int`）から構築する。負値は拒否する。
    pub fn new(nr: i32) -> Result<Self, AuditRecordError> {
        u32::try_from(nr)
            .map(Self)
            .map_err(|_| AuditRecordError::new(AuditRecordErrorKind::SyscallNegative))
    }

    /// `seccomp_data.nr`（カーネルの `int`）のビットパターンを u32 として保持する（失敗しない）。
    ///
    /// BPF は `nr` を u32 として比較するため、`syscall(-1)`（0xFFFF_FFFF）や x32 ビット付き番号も
    /// フィルタで拒否されうる。[`AuditSyscallNr::new`] は負値を拒否するので、拒否された試行の記録が
    /// 落ちないよう seccomp 報告経路ではこちらを使う（SEC-4 の 100% 記録）。
    pub const fn from_seccomp_data_nr(nr: i32) -> Self {
        Self(nr.cast_unsigned())
    }

    /// 番号を返す。
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// syscall 番号を解釈するためのアーキ識別子（`AUDIT_ARCH_*` の生の値）。
///
/// `KILL_PROCESS` は対象アーキと異なる arch で発火するため、外部アーキの値こそ記録対象になる。
/// そのためどんな値でも受け付ける。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditSyscallArch(u32);

impl AuditSyscallArch {
    /// カーネル報告値から構築する（失敗しない）。
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// `AUDIT_ARCH_*` の値を返す。
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl From<AuditArch> for AuditSyscallArch {
    /// 禁止テーブル由来の値を取り込む。
    fn from(a: AuditArch) -> Self {
        Self(a.get())
    }
}

impl From<SyscallNr> for AuditSyscallNr {
    /// 禁止テーブル由来の番号を取り込む。
    fn from(nr: SyscallNr) -> Self {
        Self(nr.get())
    }
}

/// 監査対象のプロセス ID（`pid_t` の有効範囲 `1..=i32::MAX`）。
///
/// 記録したプロセス自身の PID namespace から見た PID。違反したプロセスの PID とは限らない
/// （層ごとの意味は [`AuditRecord`] の doc。コンテナとの対応は `container_id` で取る）。他の namespace（例: seccomp USER_NOTIF の
/// listener 側 PID）の値は、呼び出し側が変換してから渡す契約（SEC-4。`seccomp_hook` 参照）。
/// ホスト側 PID との突き合わせはカーネル監査経路の担当（#840 の `KernelAuditFallback` は本 PID を本文に載せるだけで、変換はしない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditPid(NonZeroU32);

impl AuditPid {
    /// `pid_t` から構築する。0 以下は拒否する。
    pub fn new(pid: i32) -> Result<Self, AuditRecordError> {
        u32::try_from(pid)
            .ok()
            .and_then(NonZeroU32::new)
            .map(Self)
            .ok_or_else(|| AuditRecordError::new(AuditRecordErrorKind::PidNotPositive))
    }

    /// PID を返す（常に 1 以上 `i32::MAX` 以下）。
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

/// 終了シグナルの番号（Linux のシグナル番号の有効範囲 `1..=64`）。
///
/// [`AuditEvent::ExitSignal`] が持つ。親の `waitpid` が得た終了シグナルの値で、syscall の情報は一切含まない
/// （SEC-4・ESC-06・#2004）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditSignal(u8);

impl AuditSignal {
    /// シグナル番号から構築する。`1..=64` の範囲外は `SignalOutOfRange`。
    pub fn new(signal: i32) -> Result<Self, AuditRecordError> {
        u8::try_from(signal)
            .ok()
            .filter(|s| (1..=64).contains(s))
            .map(Self)
            .ok_or_else(|| AuditRecordError::new(AuditRecordErrorKind::SignalOutOfRange))
    }

    /// シグナル番号を返す（常に 1 以上 64 以下）。
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// UNIX エポックからの経過時間（壁時計）で表すタイムスタンプ。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AuditTimestamp(Duration);

impl AuditTimestamp {
    /// エポックからの経過時間から構築する。
    pub const fn from_unix_duration(d: Duration) -> Self {
        Self(d)
    }

    /// 現在時刻から構築する。時計がエポック前なら `ClockBeforeEpoch`（panic させない）。
    pub fn now() -> Result<Self, AuditRecordError> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(Self)
            .map_err(|_| AuditRecordError::new(AuditRecordErrorKind::ClockBeforeEpoch))
    }

    /// エポックからの経過時間を返す。
    pub const fn as_unix_duration(self) -> Duration {
        self.0
    }

    /// エポックからのナノ秒を返す。
    pub const fn as_unix_nanos(self) -> u128 {
        self.0.as_nanos()
    }
}

/// 違反対象のパス。拒否された入力そのものを記録するため、不正なパスも受け入れる（SEC-4）。
///
/// 空・NUL 含有・[`AUDIT_PATH_MAX_BYTES`] 超のパスはまさにマウント検証等で拒否される入力であり、
/// 構築を拒否すると拒否試行の記録（100%）が失われる。そのため構築は失敗せず、上限超過分は
/// UTF-8 文字境界で切り詰めて保持し（`ViolationSubject::from_path` と同じ方針）、
/// 元のバイト長を [`AuditPath::original_len`] で残す。
///
/// 改行・制御文字・NUL を含みうるため、出力時は書き込み側（`file_writer`・実装済み）が必ずエスケープすること
/// （ログ注入対策）。相対パスも要求しない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditPath {
    path: PathBuf,
    original_len: usize,
}

impl AuditPath {
    /// 任意のパスから構築する（失敗しない）。
    ///
    /// 上限以下ならそのまま保持する。超過時のみ先頭上限バイトを lossy UTF-8 に変換した上で文字境界まで切り詰める
    /// （非 UTF-8 バイトは U+FFFD に置換される）。保持バイト長は常に [`AUDIT_PATH_MAX_BYTES`] 以下。
    pub fn new<P: AsRef<Path> + ?Sized>(path: &P) -> Self {
        let path = path.as_ref();
        let original_len = path.as_os_str().as_encoded_bytes().len();
        if original_len <= AUDIT_PATH_MAX_BYTES {
            return Self {
                path: path.to_path_buf(),
                original_len,
            };
        }
        // 先頭 AUDIT_PATH_MAX_BYTES バイトだけを lossy 変換する（入力全体に比例する確保を避ける。
        // 非 UTF-8 バイトは 1 バイト→3 バイトに膨らむが、確保は上限の定数倍に収まる）。
        let head = path
            .as_os_str()
            .as_encoded_bytes()
            .get(..AUDIT_PATH_MAX_BYTES)
            .unwrap_or_default();
        let lossy = String::from_utf8_lossy(head);
        let mut end = AUDIT_PATH_MAX_BYTES.min(lossy.len());
        while end > 0 && !lossy.is_char_boundary(end) {
            end -= 1;
        }
        let kept = lossy.get(..end).unwrap_or("");
        Self {
            path: PathBuf::from(kept),
            original_len,
        }
    }

    /// 保持しているパス（切り詰め後の場合あり）を返す。
    pub fn as_path(&self) -> &Path {
        &self.path
    }

    /// 元のパスのバイト長を返す。
    pub fn original_len(&self) -> usize {
        self.original_len
    }

    /// 上限超過で切り詰められたか。
    pub fn is_truncated(&self) -> bool {
        self.original_len > AUDIT_PATH_MAX_BYTES
    }
}

/// 監査レコードに載せる拒否理由トークン（PLUG-11・TASK-122.5）。
///
/// crate 内の静的 ASCII トークンからのみ構築できる（`pub(crate)` 構築子）。外部入力由来の文字列を
/// 載せられない型にしてログ注入を防ぐ（REPAIR-2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditReason(&'static str);

impl AuditReason {
    /// 静的トークンから構築する（crate 内専用）。
    pub(crate) const fn new(token: &'static str) -> Self {
        Self(token)
    }

    /// トークンを返す。
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

/// 監査レコードに載せる、拒否した段（stage）のトークン（SEC-4・ERR-4・REPAIR-4・#3121）。
///
/// 語彙は実行層の `IsolationStage`（`ExecError::stage`）の固定語彙（snake_case）と同じで、Linux 限定の
/// `From<IsolationStage>`（`exec.rs`）が唯一の生成経路。構築子は crate 内専用なので、外部入力由来の
/// 文字列を載せられない（ログ注入の防止。REPAIR-2）。`audit_log` は 3 OS でコンパイルされ
/// `IsolationStage` は Linux 限定のため、型自体は文字列の newtype にしてある。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditStage(&'static str);

impl AuditStage {
    /// 静的トークンから構築する（crate 内専用）。
    #[cfg(any(target_os = "linux", test))]
    pub(crate) const fn new(token: &'static str) -> Self {
        Self(token)
    }

    /// トークンを返す。
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

/// 違反を検知したレイヤー。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuditLayer {
    /// seccomp フィルタ（CORE-5）。
    Seccomp,
    /// Landlock ruleset（CORE-5）。
    Landlock,
    /// マウント検証 / API（SEC-4）。
    Mount,
    /// plugin・CDI の hook の実行ファイルの信頼検証（所有者・モード・ハッシュ。PLUG-11・SEC-4・GPU-2）。
    PluginTrust,
    /// plugin の gRPC サーバー（plugin-cri）が受付時の peer credential 照合で接続を拒否した記録
    /// （別 uid・資格情報を確かめられない接続。SEC-4・PLUG-12・#2484）。
    PluginPeer,
    /// 稼働中コンテナへの exec の対象の拒否（SEC-4・SUP-6・TASK-163 追補・#1465）。
    ExecTarget,
    /// エントリポイント検証の拒否（launch と exec の子で共有。SEC-4・SUP-6・TASK-163 追補・#1595）。
    Entrypoint,
    /// supervisor の制御チャネルの接続元の拒否（別 uid・資格情報を確かめられない接続。SEC-4・SEC-1・SUP-1・#2058）。
    ControlChannel,
    /// 親（回収した側）が `waitpid` で得た終了シグナルの補助記録（SEC-4・ESC-06・#2004）。
    ///
    /// seccomp 由来とは断定しない（コンテナ内の `kill(SIGSYS)` と区別できない）ため、層は `Seccomp` と別にする。
    ExitSignal,
    /// 監査の記録を 100% 満たせない環境で起動を続けた縮退の記録（SEC-4・#2027）。
    AuditCoverage,
    /// start の起動時に行う pasta バイナリの再検証が改ざんの疑いで拒否した記録（SEC-4・PLUG-11・NET-9・#3330）。
    PastaVerify,
    /// pod の namespace への join（`linux.namespaces[].path`）の受理と拒否の記録（SEC-4・SEC-5・CORE-3・NET-3・#2872）。
    PodNamespaceJoin,
    /// init user namespace 所有の netns（pin）への参加指定の受理と拒否の記録（SEC-4・NET-1・SEC-1・CORE-3・#3069）。
    NetnsJoin,
}

impl AuditLayer {
    /// 後続エンコーダが使う安定トークン。
    pub const fn as_str(self) -> &'static str {
        match self {
            AuditLayer::Seccomp => "seccomp",
            AuditLayer::Landlock => "landlock",
            AuditLayer::Mount => "mount",
            AuditLayer::PluginTrust => "plugin_trust",
            AuditLayer::PluginPeer => "plugin_peer",
            AuditLayer::ExecTarget => "exec_target",
            AuditLayer::Entrypoint => "entrypoint",
            AuditLayer::ControlChannel => "control_channel",
            AuditLayer::ExitSignal => "exit_signal",
            AuditLayer::AuditCoverage => "audit_coverage",
            AuditLayer::PastaVerify => "pasta_verify",
            AuditLayer::PodNamespaceJoin => "pod_namespace_join",
            AuditLayer::NetnsJoin => "netns_join",
        }
    }
}

/// レイヤー別のペイロード。不正な組み合わせ（syscall の無い seccomp 違反等）を構築できない。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuditEvent {
    /// seccomp 違反。syscall・arch は必須。パスは持たない（ユーザー空間ポインタは TOCTOU になるため）。
    ///
    /// syscall 番号はアーキ相対で arch 無しでは解釈できず、任意項目にすると誤解釈した記録を構築できてしまうため、
    /// `arch` は必須とし互換形（任意項目・別 variant）にしない（TASK-41.2・SEC-4。本 crate は `publish = false`）。
    /// パターンは `Seccomp { syscall, .. }` と書く（`arch` を読むなら `AuditRecord::seccomp_arch()`）。
    Seccomp {
        /// 拒否された syscall。
        syscall: AuditSyscallNr,
        /// syscall 番号の解釈に必要なアーキ識別子。
        arch: AuditSyscallArch,
    },
    /// Landlock 違反。パスは必須、syscall は観測できた場合のみ。
    Landlock {
        /// 拒否されたアクセスの対象パス。
        path: AuditPath,
        /// 観測できた場合の syscall。
        syscall: Option<AuditSyscallNr>,
    },
    /// マウント検証 / API の拒否。パス検証による拒否ならパスあり、計画段階の拒否ならなし。
    ///
    /// 違反の理由コード（`ViolationReason` の静的トークン。例: `rootfs_is_host_root`）を `reason` に載せる（SEC-4・TASK-41.4）。
    /// 理由の語彙を持たない API 層（OCI config の拒否。`record_mount_rejection`）は `None`。
    /// OCI 側に理由トークンを持たせるかは #652（TASK-98.1）の共通ログ型と合わせて決める（REPAIR-3）。
    ///
    /// パターンは `Mount { path, .. }` と書く（理由を読むなら `AuditRecord::reason()`）。
    Mount {
        /// 拒否されたマウント先パス。
        path: Option<AuditPath>,
        /// 違反の理由コード（静的トークン。[`AuditReason`] 参照）。API 層の拒否では `None`。
        reason: Option<AuditReason>,
    },
    /// plugin・CDI の hook の信頼検証の拒否（PLUG-11・GPU-2）。パスと拒否理由は必須。
    PluginTrust {
        /// 拒否された plugin ファイル・探索先ディレクトリ・hook の実行ファイルのパス。
        path: AuditPath,
        /// 拒否理由トークン（静的トークン。[`AuditReason`] 参照）。
        reason: AuditReason,
    },
    /// plugin 境界で相手を拒否した記録（接続元の拒否と、plugin の応答の拒否。SEC-4・PLUG-12・#2484）。
    ///
    /// socket のパス（`plugin-backend-wiring.md` 4.7）と閉じた語彙の理由トークンを持ち、接続元の
    /// uid・pid の値と plugin が返した値は持たない（REPAIR-2）。
    /// 構築は [`PluginPeerRejection::audit_event`] で行う。
    PluginPeer {
        /// 受付に使った socket のパス（応答の拒否では socket の置き場）。
        path: AuditPath,
        /// 拒否理由トークン（[`PluginPeerRejection::as_str`]）。
        reason: AuditReason,
    },
    /// 稼働中コンテナへの exec の対象の拒否（SEC-4・SUP-6・TASK-163 追補・#1465）。
    ///
    /// 理由トークンだけを持ち、**パスは持たない**（型で保証する。REPAIR-2）。期待 cgroup パス・
    /// ホスト側パス・namespace 識別子はコンテナ ID と cgroup 配置の記録から再導出でき原因特定に不要で、
    /// システム共通の監査ログ（カーネル監査フォールバック）へホスト構成を露出させないため。
    ///
    /// supervisor の通しの入口 `run_command` が親プロセス側で 1 拒否 1 件を記録する。worker の経路の拒否は
    /// `exec::record_exec_worker_rejection_at` で、種別 `rootfs_pivot` の `rootfs_is_host_root` は層 `mount` のパスなし・理由コードつきの 1 件になる。
    ExecTarget {
        /// 拒否理由トークン（`exec_target_*` 等の静的トークン。[`AuditReason`] 参照）。
        reason: AuditReason,
    },
    /// エントリポイント検証の拒否（SEC-4・SUP-6・SEC-1・TASK-163 追補・#1595）。
    ///
    /// 理由トークンだけを持ち、**パスは持たない**（型で保証する。REPAIR-2）。対象は常にそのコンテナの
    /// エントリポイントか新 root の `/dev`・`/proc`・`/dev/null` で理由コードだけで原因を特定でき、
    /// システム共通の監査ログへコンテナ内パスやホスト構成を出さないため。
    ///
    /// launch と exec の子が共有する検証（`exec_checked_entrypoint` 等）の拒否理由を載せる層で、exec の `SetupFailed` は
    /// supervisor の `run_command*` が親側で 1 拒否 1 件を記録する。
    /// 記録の PID と時刻は記録を行った親プロセスのもので、時刻は拒否から最大で exec の上限時間ぶん遅れ得る。launch 経路の違反は子が
    /// 状態 pipe の exec 前の 2 行目で返し、親が `exec::audit_entrypoint_violation` で記録する。`R` の後の `execveat` の errno 由来の失敗は
    /// `X` 行で届き起動失敗になるが、違反ではないため記録しない。状態 pipe を持たない `spawn_container` 系の子は製品コードからの
    /// 呼び出し元が無く配線しない（製品の入口を足すときは状態 pipe 付きの `spawn_container_via_intermediate` を通す。REPAIR-3）。
    Entrypoint {
        /// 拒否理由トークン（`entrypoint_*` 等の静的トークン。[`AuditReason`] 参照）。
        reason: AuditReason,
    },
    /// start の起動時の pasta バイナリの再検証が改ざんの疑いで拒否した記録（SEC-4・PLUG-11・NET-9・#3330）。
    ///
    /// 理由トークンだけを持ち、**パスは持たない**（型で保証する。REPAIR-2）。構築は
    /// [`PastaVerifyRejection::audit_event`] で行う。
    ///
    /// supervisor の start の入口が中継 sink（`ControlAuditRelay`）経由で 1 拒否 1 件を配送する。作成時（CLI の create）の
    /// `PermissionDenied` は D2 と両立しないため記録しない。
    PastaVerify {
        /// 拒否理由トークン（[`PastaVerifyRejection::as_str`]）。
        reason: AuditReason,
    },
    /// pod の namespace への join の受理または拒否の記録（SEC-4・SEC-5・CORE-3・NET-3・#2872）。
    ///
    /// 理由トークンだけを持ち、**パス・pid・inode は持たない**（型で保証する。REPAIR-2・REPAIR-4）。コンテナ ID は
    /// 記録の共通部に載る。構築は [`PodNamespaceJoinOutcome::audit_event`] で行う。
    ///
    /// start の素性検査の受理と拒否を 1 件ずつ配送する（閉じた語彙の [`PodNamespaceJoinOutcome`] 21 種）。作業スレッドからは `ControlAuditRelay` が運ぶ。
    PodNamespaceJoin {
        /// 結果の理由トークン（[`PodNamespaceJoinOutcome::as_str`]）。
        reason: AuditReason,
    },
    /// init user namespace 所有の netns（pin）への参加指定の受理または拒否の記録（SEC-4・NET-1・SEC-1・CORE-3・#3069）。
    ///
    /// 理由トークンだけを持ち、**パス・inode は持たない**（型で保証する。REPAIR-2・REPAIR-4）。構築は
    /// [`NetnsJoinOutcome::audit_event`] で行う。
    NetnsJoin {
        /// 結果の理由トークン（[`NetnsJoinOutcome::as_str`]）。
        reason: AuditReason,
    },
    /// supervisor の制御チャネルが接続元を拒否した記録（SEC-4・SEC-1・SUP-1・#2058）。
    ///
    /// 理由トークンだけを持ち、パス・接続元の uid・pid は持たない（型で保証する。REPAIR-2）。
    /// 構築は [`ControlPeerRejection::audit_event`] で行う。
    ///
    /// 制御チャネルのサーバー（supervisor の `control/server.rs`）が `ControlObserver::record_peer_rejection`（`control/observe.rs`）経由で記録する。
    /// コンテナ ID は observer が持っていれば付く。複数スレッドのため中継 `ControlAuditRelay` を通し、
    /// 記録先へ書けなければ構造化ログ（`control_peer_rejected`）に出す。
    ControlPeer {
        /// 拒否理由トークン（[`ControlPeerRejection::as_str`]）。
        reason: AuditReason,
    },
    /// 親が回収したコンテナプロセスの終了シグナル（SEC-4・ESC-06・TASK-41 追補・#2004。補助の記録）。
    ///
    /// `SECCOMP_RET_KILL_PROCESS` で終了したプロセスは自分では記録を書けない。正の記録（syscall・arch・pid）は
    /// カーネルの `AUDIT_SECCOMP` が担い、本種別はそれと突き合わせるための補助に限る。コンテナ内の
    /// `kill(SIGSYS)` と区別できないため seccomp 由来とは断定せず、**syscall・arch を型として持たない**
    /// （終了シグナルから syscall を推測した記録を作れない。REPAIR-2）。
    ///
    /// 本番 launcher の回収点（`oci_runtime::launch` の `with_exit_audit`・`record_exit_signal_once`）が、SIGSYS で終わったのを初めて見たときに
    /// 回収の後で 1 回だけ `record_exit_signal_until` を `RECORD_WAIT_LIMIT` の期限つきで使って記録する。記録先は supervisor が
    /// 単一スレッドの間に作った `ControlAuditRelay`（`exit_audit_sink`）。コンテナ ID を載せる。pid 1 以外の子孫は観測できない。
    ExitSignal {
        /// 終了シグナル。
        signal: AuditSignal,
        /// 終了したプロセスの PID。**回収した側の PID namespace** から見た値で、`AuditPid` の doc にある
        /// 「対象プロセス自身の名前空間」とは異なる。ホストの PID namespace の回収者なら、カーネル記録の
        /// `pid=` と一致する。記録した側の PID は [`AuditRecord::pid`]。
        target_pid: AuditPid,
    },
    /// カーネル監査頼みの層が縮退したまま起動を続けた記録（SEC-4・TASK-41 追補。監査配送 6/6）。
    ///
    /// 固定語彙の理由トークンだけを持ち、パス・ホスト由来の文字列は持たない（型で保証する。REPAIR-2）。
    /// 縮退していない層は `None`。構築は [`AuditCoverage::degraded_event`]（両方 `None` の値を作らない）。
    ///
    /// 本番 launcher の `assess_audit_coverage` が fork の前に評価し、縮退していれば `mount::deliver_until` でコンテナ ID つき・launch の期限つきの
    /// 1 件として配送する。書けなければ `AUDIT_COVERAGE_RECORD_FAILED_LINE` を出し、分離の記録（`state.json` の `launchIsolation`・inspect）にも
    /// 失敗を載せる。ワイヤーでは理由を `reason` ではなく `seccomp_kill_reason`・`landlock_reason` の 2 欄で持つ（`coverage_reasons()`）。
    AuditCoverageDegraded {
        /// `KILL_PROCESS` の `AUDIT_SECCOMP` が縮退している場合の理由。
        seccomp_kill: Option<AuditReason>,
        /// Landlock の `AUDIT_LANDLOCK_*` が縮退している場合の理由。
        landlock: Option<AuditReason>,
    },
}

/// pasta バイナリの起動時の再検証が改ざんの疑いで拒否した理由（SEC-4・PLUG-11・NET-9・#3330）。固定語彙で、入力値を載せない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PastaVerifyRejection {
    /// 記録した識別（所有者・inode・サイズ・ハッシュ等）と今のバイナリが一致しない。
    RecordChanged,
    /// バイナリまたは祖先ディレクトリの権限・所有者の検査に通らない。
    PermissionDenied,
}

impl PastaVerifyRejection {
    /// 監査レコードに入る静的トークン。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RecordChanged => "pasta_record_changed",
            Self::PermissionDenied => "pasta_permission_denied",
        }
    }

    /// 対応する監査イベントを返す。
    pub fn audit_event(self) -> AuditEvent {
        AuditEvent::PastaVerify {
            reason: AuditReason::new(self.as_str()),
        }
    }
}

/// pod の namespace への join の素性検査の結果（SEC-4・SEC-5・CORE-3・NET-3・#2872）。固定語彙で、入力値を載せない。
///
/// 呼び出し元は `oci_runtime::start` の join の固定（`NamespaceJoin::pin`）。受理は素性検査の受理（fork の前）で、
/// 後段の launch の失敗は別の記録になる。開けない path（`FailedPrecondition`）・I/O の失敗は素性検査の結果ではなく
/// 系のエラーのため、ここには含めない。中継（`control_relay`）はこの表の添字で運ぶ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PodNamespaceJoinOutcome {
    /// user と ipc の組を受理した。
    AcceptedUserIpc,
    /// user・ipc・net の組を受理した。
    AcceptedUserIpcNet,
    /// path が相対・`..` を含む・長さ上限超過。
    PathMalformed,
    /// path が namespace ファイルでない、または宣言した種別と違う。
    NotNamespaceFile,
    /// path を開く権限が無い。
    OpenDenied,
    /// user が呼び出し側自身の namespace。
    UserIsOwn,
    /// user が呼び出し側の直下の子でない。
    UserNotChild,
    /// user の作成者 uid が起動ユーザーと違う。
    UserOwnerMismatch,
    /// ipc を所有するのが join する user namespace でない。
    IpcOwnerMismatch,
    /// net を所有するのが join する user namespace でない（別 pod の userns 所有など）。
    NetOwnerMismatch,
    /// net が pod の user namespace 所有でなくホスト側（呼び出し側）の所有（未対応。`Unimplemented`）。
    NetNotPodOwned,
    /// user・ipc・pid の組を受理した（#4809）。
    AcceptedUserIpcPid,
    /// user・ipc・net・pid の組を受理した（#4809）。
    AcceptedUserIpcNetPid,
    /// pid を所有するのが join する user namespace でない（#4809）。
    PidOwnerMismatch,
    /// pid の親が呼び出し側の pid namespace でない（呼び出し側自身・孫以下・無関係。#4809）。
    PidNotChild,
    /// pod の `/dev/shm` の元（保持役の mount namespace）を所有するのが join する user namespace でない
    /// （呼び出し側自身・ホスト・別 pod の mount namespace。CRI-2・SEC-5・#4822）。
    PodShmOwnerMismatch,
    /// user・ipc・uts の組を受理した（#4609）。
    AcceptedUserIpcUts,
    /// user・ipc・net・uts の組を受理した（#4609）。
    AcceptedUserIpcNetUts,
    /// user・ipc・pid・uts の組を受理した（#4609）。
    AcceptedUserIpcPidUts,
    /// user・ipc・net・pid・uts の組を受理した（#4609）。
    AcceptedUserIpcNetPidUts,
    /// uts を所有するのが join する user namespace でない（呼び出し側自身・ホスト・別 pod の uts。#4609）。
    UtsOwnerMismatch,
}

impl PodNamespaceJoinOutcome {
    /// 中継の閉じた表（添字がワイヤー上の値。増やすときは末尾に足す。中継はこの種類を Linux だけで運ぶ）。
    #[cfg(target_os = "linux")]
    pub(crate) const ALL: [Self; 21] = [
        Self::AcceptedUserIpc,
        Self::AcceptedUserIpcNet,
        Self::PathMalformed,
        Self::NotNamespaceFile,
        Self::OpenDenied,
        Self::UserIsOwn,
        Self::UserNotChild,
        Self::UserOwnerMismatch,
        Self::IpcOwnerMismatch,
        Self::NetOwnerMismatch,
        Self::NetNotPodOwned,
        Self::AcceptedUserIpcPid,
        Self::AcceptedUserIpcNetPid,
        Self::PidOwnerMismatch,
        Self::PidNotChild,
        Self::PodShmOwnerMismatch,
        Self::AcceptedUserIpcUts,
        Self::AcceptedUserIpcNetUts,
        Self::AcceptedUserIpcPidUts,
        Self::AcceptedUserIpcNetPidUts,
        Self::UtsOwnerMismatch,
    ];

    /// 監査レコードに入る静的トークン。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AcceptedUserIpc => "pod_join_accepted_user_ipc",
            Self::AcceptedUserIpcNet => "pod_join_accepted_user_ipc_net",
            Self::PathMalformed => "pod_join_path_malformed",
            Self::NotNamespaceFile => "pod_join_not_namespace_file",
            Self::OpenDenied => "pod_join_open_denied",
            Self::UserIsOwn => "pod_join_user_is_own",
            Self::UserNotChild => "pod_join_user_not_child",
            Self::UserOwnerMismatch => "pod_join_user_owner_mismatch",
            Self::IpcOwnerMismatch => "pod_join_ipc_owner_mismatch",
            Self::NetOwnerMismatch => "pod_join_net_owner_mismatch",
            Self::NetNotPodOwned => "pod_join_net_not_pod_owned",
            Self::AcceptedUserIpcPid => "pod_join_accepted_user_ipc_pid",
            Self::AcceptedUserIpcNetPid => "pod_join_accepted_user_ipc_net_pid",
            Self::PidOwnerMismatch => "pod_join_pid_owner_mismatch",
            Self::PidNotChild => "pod_join_pid_not_child",
            Self::PodShmOwnerMismatch => "pod_join_shm_owner_mismatch",
            Self::AcceptedUserIpcUts => "pod_join_accepted_user_ipc_uts",
            Self::AcceptedUserIpcNetUts => "pod_join_accepted_user_ipc_net_uts",
            Self::AcceptedUserIpcPidUts => "pod_join_accepted_user_ipc_pid_uts",
            Self::AcceptedUserIpcNetPidUts => "pod_join_accepted_user_ipc_net_pid_uts",
            Self::UtsOwnerMismatch => "pod_join_uts_owner_mismatch",
        }
    }

    /// 対応する監査イベントを返す。
    pub fn audit_event(self) -> AuditEvent {
        AuditEvent::PodNamespaceJoin {
            reason: AuditReason::new(self.as_str()),
        }
    }
}

/// init user namespace 所有の netns（pin）への参加指定の素性検査の結果（SEC-4・NET-1・SEC-1・CORE-3・#3069）。
/// 固定語彙で、入力値（パス・inode）を載せない。
///
/// 呼び出し元は `oci_runtime::start` の `PinnedNetnsJoin::pin`。受理は素性検査の受理（fork の前）で、後段の launch の
/// 失敗は別の記録になる。置き場・pin が存在しない場合と I/O の失敗は素性検査の結果ではないため含めない。
/// 中継（`control_relay`）はこの表の添字で運ぶ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetnsJoinOutcome {
    /// 受理した。
    Accepted,
    /// path が相対・`..` を含む・長さ上限超過・置き場の直下の 1 要素でない。
    PathMalformed,
    /// 置き場または pin が symlink（辿らない）。
    PathSymlink,
    /// 開く権限が無い。
    OpenDenied,
    /// namespace ファイルでない。
    NotNamespaceFile,
    /// network namespace でない。
    NotNetworkNamespace,
    /// 開いた fd の (dev, ino) が指定と違う。
    IdentityMismatch,
    /// 所有する user namespace が init でない。
    OwnerNotInit,
}

impl NetnsJoinOutcome {
    /// 中継の閉じた表（添字がワイヤー上の値。増やすときは末尾に足す。中継はこの種類を Linux だけで運ぶ）。
    #[cfg(target_os = "linux")]
    pub(crate) const ALL: [Self; 8] = [
        Self::Accepted,
        Self::PathMalformed,
        Self::PathSymlink,
        Self::OpenDenied,
        Self::NotNamespaceFile,
        Self::NotNetworkNamespace,
        Self::IdentityMismatch,
        Self::OwnerNotInit,
    ];

    /// 監査レコードに入る静的トークン。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "netns_join_accepted",
            Self::PathMalformed => "netns_join_path_malformed",
            Self::PathSymlink => "netns_join_path_symlink",
            Self::OpenDenied => "netns_join_open_denied",
            Self::NotNamespaceFile => "netns_join_not_namespace_file",
            Self::NotNetworkNamespace => "netns_join_not_network_namespace",
            Self::IdentityMismatch => "netns_join_identity_mismatch",
            Self::OwnerNotInit => "netns_join_owner_not_init",
        }
    }

    /// 対応する監査イベントを返す。
    pub fn audit_event(self) -> AuditEvent {
        AuditEvent::NetnsJoin {
            reason: AuditReason::new(self.as_str()),
        }
    }
}

/// 制御チャネルが接続元を拒否した理由（SEC-4・SEC-1・SUP-1・#2058）。固定語彙で、入力値を載せない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ControlPeerRejection {
    /// 接続元の uid が supervisor の実効 uid と違う。
    PeerUidMismatch,
    /// `SO_PEERCRED` で接続元の資格情報を取れなかった。
    PeerCredentialsUnavailable,
}

impl ControlPeerRejection {
    /// 監査レコードに入る静的トークン。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PeerUidMismatch => "control_peer_uid_mismatch",
            Self::PeerCredentialsUnavailable => "control_peer_credentials_unavailable",
        }
    }

    /// 対応する監査イベントを返す。
    pub fn audit_event(self) -> AuditEvent {
        AuditEvent::ControlPeer {
            reason: AuditReason::new(self.as_str()),
        }
    }
}

/// plugin 境界で相手を拒否した理由（SEC-4・PLUG-12・#2484）。固定語彙で、入力値を載せない。
///
/// `ResponseViolation` のほかは plugin crate の `PeerAuthRejectReason` に対応する。core は plugin crate に依存しないため、
/// 写像は plugin-cri 側で行い、将来 plugin 側に足される値は `Unknown` に落とす。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PluginPeerRejection {
    /// 接続元の uid が期待値と違う。
    PeerUidMismatch,
    /// 接続元の uid を取得できなかった。
    PeerUidUnavailable,
    /// 接続元の pid が期待値と違う。
    PeerPidMismatch,
    /// 接続元の pid を取得できなかった。
    PeerPidUnavailable,
    /// 上記以外（呼び出し側が知らない理由。落とさず記録するための受け皿）。
    Unknown,
    /// plugin の応答が壊れているか、要求した対象と違う（別のコンテナ・置き場の外を指すものを含む。SEC-1）。
    ResponseViolation,
}

impl PluginPeerRejection {
    /// 監査レコードに入る静的トークン。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PeerUidMismatch => "plugin_peer_uid_mismatch",
            Self::PeerUidUnavailable => "plugin_peer_uid_unavailable",
            Self::PeerPidMismatch => "plugin_peer_pid_mismatch",
            Self::PeerPidUnavailable => "plugin_peer_pid_unavailable",
            Self::Unknown => "plugin_peer_unknown",
            Self::ResponseViolation => "plugin_peer_response_violation",
        }
    }

    /// socket のパスから監査イベントを返す。
    pub fn audit_event(self, path: &Path) -> AuditEvent {
        AuditEvent::PluginPeer {
            path: AuditPath::new(path),
            reason: AuditReason::new(self.as_str()),
        }
    }
}

impl AuditEvent {
    /// CDI の `createContainer` hook の実行ファイルが信頼の検査に通らなかった記録（SEC-4・GPU-2・#5573）。
    ///
    /// 層は `PluginTrust`（ホストの実行ファイルの所有者・権限の検査で、PLUG-11 と同型）、理由は `cdi_hook_untrusted`。
    pub fn cdi_hook_untrusted(path: &Path) -> Self {
        AuditEvent::PluginTrust {
            path: AuditPath::new(path),
            reason: AuditReason::new("cdi_hook_untrusted"),
        }
    }

    /// 対応するレイヤーを返す。
    pub fn layer(&self) -> AuditLayer {
        match self {
            AuditEvent::Seccomp { .. } => AuditLayer::Seccomp,
            AuditEvent::Landlock { .. } => AuditLayer::Landlock,
            AuditEvent::Mount { .. } => AuditLayer::Mount,
            AuditEvent::PluginTrust { .. } => AuditLayer::PluginTrust,
            AuditEvent::PluginPeer { .. } => AuditLayer::PluginPeer,
            AuditEvent::ExecTarget { .. } => AuditLayer::ExecTarget,
            AuditEvent::Entrypoint { .. } => AuditLayer::Entrypoint,
            AuditEvent::PastaVerify { .. } => AuditLayer::PastaVerify,
            AuditEvent::PodNamespaceJoin { .. } => AuditLayer::PodNamespaceJoin,
            AuditEvent::NetnsJoin { .. } => AuditLayer::NetnsJoin,
            AuditEvent::ControlPeer { .. } => AuditLayer::ControlChannel,
            AuditEvent::ExitSignal { .. } => AuditLayer::ExitSignal,
            AuditEvent::AuditCoverageDegraded { .. } => AuditLayer::AuditCoverage,
        }
    }
}

/// 固定スキーマの監査レコード（SEC-4）。
///
/// # `pid` と `container_id` の意味
///
/// - [`AuditRecord::pid`] は**記録を組み立てたプロセス**の PID であり、違反した側とは限らない。
///   mount・exec_target・entrypoint の層（`mount::deliver` 経由）では supervisor・exec の親・launch の側の
///   PID で、違反したプロセスでも pid1 でもない。seccomp は報告元（ハンドラ / listener）が伝えた
///   違反プロセスの PID（[`SeccompDenialReport`] の契約）、landlock は `landlock_denial_record_now` を
///   呼んだプロセスの PID
/// - 「どのコンテナに対する試行か」は [`AuditRecord::container_id`] で取る。検証済みの
///   [`ContainerId`]（文字種 `[A-Za-z0-9._-]`・255 バイト以下）だけを載せるので、ログ注入の
///   経路にならず、パスなどホスト構成も出ない（REPAIR-2）。ID が不明な呼び出し側は載せない（`None`）
///
/// # 将来仕様（REPAIR-3）
///
/// 対象 pid1 の PID は載せない。`StateRecord` の pid は `identify_pid1` を通るまで未検証の候補で、
/// exec_target の拒否はその検証が失敗した場合なので、載せると未検証の値を「対象」と誤記する
/// 恐れがある（PID の再利用もあり得る）。検証済み pid1 の記録は別設計（TASK-41 追補・TASK-163）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuditRecord {
    timestamp: AuditTimestamp,
    pid: AuditPid,
    event: AuditEvent,
    container_id: Option<ContainerId>,
    stage: Option<AuditStage>,
}

impl AuditRecord {
    /// 検証済みの要素から組み立てる（失敗しない）。
    pub fn new(timestamp: AuditTimestamp, pid: AuditPid, event: AuditEvent) -> Self {
        Self {
            timestamp,
            pid,
            event,
            container_id: None,
            stage: None,
        }
    }

    /// 拒否した段を載せる（SEC-4・ERR-4）。
    ///
    /// 経路検査の拒否は汎用の理由トークンで記録されるため、どの段（readonly_paths か masked_paths か等）かは `ExecError::stage` にしか無い。
    /// 段を知る記録点（`exec` のマウント・exec 対象・entrypoint の違反と launch の pre-pivot 失敗、supervisor の exec の親）だけがこれで足す。
    /// 段を持たない記録ではワイヤーにキー自体を出さない。親の記録点の段の対応づけ:
    ///
    /// - entrypoint（worker の `ok` 行。`exec::record_entrypoint_rejection_at`）: 結果行で届いた `ExecChildStep` を `ExecChildStep::stage` で写す。届かなければ載せない
    /// - worker の失敗（`err` 行。`exec::record_exec_worker_rejection_at`）: `err` 行の段の欄は `IsolationStage::as_str` のトークンで、
    ///   親は `IsolationStage::from_token` で引き直してそのまま載せる（恒等の写像で第 2 の対応表は持たない）。worker は違反を伴うときだけ
    ///   `ExecError::stage` を運ぶ。bundle の rootfs の固定の拒否（`RootfsPinError`）は段を持たないため、利用者向けメッセージ
    ///   （`exec stage validate:`）と同じ出所の `Validate` を呼び出した段として運ぶ。段の欄が無い行・未知のトークン・違反なしで段ありは
    ///   壊れた行として拒否し記録しない（fail-closed）。違反ありで段なしは受理し、段を捏造せず段なしで記録する
    ///
    /// 載せない記録点（未実装。REPAIR-3・#3209）: 制御チャネルの中継（`ControlAuditRelay`）は枠が段を運ばず、通すと段は落ちる（試験で固定）。
    /// 現行の段つきの記録（単一スレッドの launch と pre-pivot・exec の親）は `FileAuditSink` へ直接書かれ中継を通らないため、運ぶ必要が無い。
    /// 複数スレッドの文脈から中継経由で段つきの層を記録する経路を足すときは、段だけでなく Entrypoint・ExecTarget などの層ごと運べるようにする
    /// （healthcheck は単一スレッドの helper が `FileAuditSink` を直接使うため該当しない）。
    #[must_use]
    pub(crate) fn with_stage(mut self, stage: AuditStage) -> Self {
        self.stage = Some(stage);
        self
    }

    /// 記録に載せた段。載せない記録は `None`（ワイヤーではキー自体が無い）。
    pub fn stage(&self) -> Option<AuditStage> {
        self.stage
    }

    /// 検証済みのコンテナ ID を載せる。
    ///
    /// [`ContainerId`] は構築時に文字種・長さが検証済みなので、ファイル（JSON Lines）にもカーネル監査の key=value にも生の値で出せる。
    /// ID を知る呼び出し側（`mount::deliver` 等）だけがこれで足す。載せる層: mount・exec_target・entrypoint（配送ヘルパ）、seccomp（supervisor の
    /// listener ループが `record_seccomp_denial_for` で）、pasta_verify・control_channel（observer が分かる場合）・exit_signal・audit_coverage。
    /// 載せない層: plugin_trust（検証がコンテナを特定する前に走る）・plugin_peer（特定のコンテナに属さない）。
    #[must_use]
    pub fn with_container_id(mut self, id: ContainerId) -> Self {
        self.container_id = Some(id);
        self
    }

    /// 記録に載せたコンテナ ID。不明な呼び出し側の記録は `None`（ワイヤーでは null / `?`）。
    pub fn container_id(&self) -> Option<&ContainerId> {
        self.container_id.as_ref()
    }

    /// 発生時刻。
    pub fn timestamp(&self) -> AuditTimestamp {
        self.timestamp
    }

    /// 記録を組み立てたプロセスの PID（層ごとの意味は [`AuditRecord`] の doc）。
    ///
    /// 「違反したプロセス」とは限らない。コンテナとの対応は [`AuditRecord::container_id`] で取る。
    pub fn pid(&self) -> AuditPid {
        self.pid
    }

    /// レイヤー別ペイロード。
    pub fn event(&self) -> &AuditEvent {
        &self.event
    }

    /// 検知レイヤー。
    pub fn layer(&self) -> AuditLayer {
        self.event.layer()
    }

    /// syscall があれば返す。
    pub fn syscall(&self) -> Option<AuditSyscallNr> {
        match &self.event {
            AuditEvent::Seccomp { syscall, .. } => Some(*syscall),
            AuditEvent::Landlock { syscall, .. } => *syscall,
            AuditEvent::Mount { .. }
            | AuditEvent::PluginTrust { .. }
            | AuditEvent::PluginPeer { .. }
            | AuditEvent::ExecTarget { .. }
            | AuditEvent::Entrypoint { .. }
            | AuditEvent::PastaVerify { .. }
            | AuditEvent::PodNamespaceJoin { .. }
            | AuditEvent::NetnsJoin { .. }
            | AuditEvent::ControlPeer { .. }
            | AuditEvent::ExitSignal { .. }
            | AuditEvent::AuditCoverageDegraded { .. } => None,
        }
    }

    /// 終了シグナル（[`AuditEvent::ExitSignal`] のみ。他は `None`）。
    pub fn exit_signal(&self) -> Option<AuditSignal> {
        match &self.event {
            AuditEvent::ExitSignal { signal, .. } => Some(*signal),
            _ => None,
        }
    }

    /// 終了したプロセスの PID（[`AuditEvent::ExitSignal`] のみ。回収した側の PID namespace の値）。
    pub fn target_pid(&self) -> Option<AuditPid> {
        match &self.event {
            AuditEvent::ExitSignal { target_pid, .. } => Some(*target_pid),
            _ => None,
        }
    }

    /// seccomp レコードのアーキ識別子（他レイヤーでは `None`）。
    pub fn seccomp_arch(&self) -> Option<AuditSyscallArch> {
        match &self.event {
            AuditEvent::Seccomp { arch, .. } => Some(*arch),
            _ => None,
        }
    }

    /// 対象パスがあれば返す。
    pub fn path(&self) -> Option<&Path> {
        match &self.event {
            AuditEvent::Seccomp { .. }
            | AuditEvent::ExecTarget { .. }
            | AuditEvent::Entrypoint { .. }
            | AuditEvent::PastaVerify { .. }
            | AuditEvent::PodNamespaceJoin { .. }
            | AuditEvent::NetnsJoin { .. }
            | AuditEvent::ControlPeer { .. }
            | AuditEvent::ExitSignal { .. }
            | AuditEvent::AuditCoverageDegraded { .. } => None,
            AuditEvent::Landlock { path, .. } => Some(path.as_path()),
            AuditEvent::Mount { path, .. } => path.as_ref().map(AuditPath::as_path),
            AuditEvent::PluginTrust { path, .. } | AuditEvent::PluginPeer { path, .. } => {
                Some(path.as_path())
            }
        }
    }

    /// 縮退の理由トークン（[`AuditEvent::AuditCoverageDegraded`] のみ。`(seccomp_kill, landlock)`）。
    pub fn coverage_reasons(&self) -> Option<(Option<AuditReason>, Option<AuditReason>)> {
        match &self.event {
            AuditEvent::AuditCoverageDegraded {
                seccomp_kill,
                landlock,
            } => Some((*seccomp_kill, *landlock)),
            _ => None,
        }
    }

    /// 拒否理由トークン（plugin_trust・plugin_peer・exec_target・entrypoint・pasta_verify・control_channel、
    /// および理由を持つ mount のレコード。seccomp・landlock・exit_signal・理由なしの mount は `None`。
    /// audit_coverage の理由は 2 欄に分かれるため `coverage_reasons()` で得る）。
    pub fn reason(&self) -> Option<AuditReason> {
        match &self.event {
            AuditEvent::Mount { reason, .. } => *reason,
            AuditEvent::PluginTrust { reason, .. }
            | AuditEvent::PluginPeer { reason, .. }
            | AuditEvent::ExecTarget { reason }
            | AuditEvent::Entrypoint { reason }
            | AuditEvent::PastaVerify { reason }
            | AuditEvent::PodNamespaceJoin { reason }
            | AuditEvent::NetnsJoin { reason }
            | AuditEvent::ControlPeer { reason } => Some(*reason),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEC-4・#1701: 理由つきの `Mount` は `reason()` が静的トークンを返し、理由なしは `None`。
    #[test]
    fn sec4_1701_mount_reason_accessor() {
        let with = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 5)),
            AuditPid::new(9).unwrap(),
            AuditEvent::Mount {
                path: None,
                reason: Some(AuditReason::new("rootfs_is_host_root")),
            },
        );
        assert_eq!(
            with.reason().map(|r| r.as_str()),
            Some("rootfs_is_host_root")
        );
        assert_eq!(with.path(), None);
        let without = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 5)),
            AuditPid::new(9).unwrap(),
            AuditEvent::Mount {
                path: None,
                reason: None,
            },
        );
        assert_eq!(without.reason(), None);
    }

    /// SEC-4・ESC-06・#2004: `ExitSignal` は syscall・arch・パスを持たず、シグナルと対象 PID を返す。
    /// `AuditSignal` は `1..=64` だけ受け付ける。
    #[test]
    fn sec4_2004_exit_signal_record_has_no_syscall() {
        let r = AuditRecord::new(
            ts(),
            pid(9),
            AuditEvent::ExitSignal {
                signal: AuditSignal::new(31).unwrap(),
                target_pid: pid(1234),
            },
        );
        assert_eq!(r.layer(), AuditLayer::ExitSignal);
        assert_eq!(r.layer().as_str(), "exit_signal");
        assert_eq!(r.syscall(), None);
        assert_eq!(r.seccomp_arch(), None);
        assert_eq!(r.path(), None);
        assert_eq!(r.reason(), None);
        assert_eq!(r.exit_signal().map(AuditSignal::get), Some(31));
        assert_eq!(r.target_pid().map(AuditPid::get), Some(1234));
        for bad in [0, 65, -1] {
            assert_eq!(
                AuditSignal::new(bad).unwrap_err().kind(),
                AuditRecordErrorKind::SignalOutOfRange
            );
        }
        for ok in [1u8, 31, 64] {
            assert_eq!(AuditSignal::new(i32::from(ok)).unwrap().get(), ok);
        }
    }

    fn ts() -> AuditTimestamp {
        AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 5))
    }

    fn pid(n: i32) -> AuditPid {
        AuditPid::new(n).unwrap()
    }

    #[test]
    fn sec4_task41_1_seccomp_record_accessors() {
        let r = AuditRecord::new(
            ts(),
            pid(42),
            AuditEvent::Seccomp {
                syscall: AuditSyscallNr::new(272).unwrap(),
                arch: AuditSyscallArch::from_raw(0xC000_003E),
            },
        );
        assert_eq!(
            r.seccomp_arch().map(AuditSyscallArch::get),
            Some(0xC000_003E)
        );
        assert_eq!(r.layer(), AuditLayer::Seccomp);
        assert_eq!(r.syscall().map(AuditSyscallNr::get), Some(272));
        assert_eq!(r.path(), None);
        assert_eq!(r.pid().get(), 42);
        assert_eq!(
            r.timestamp().as_unix_duration(),
            Duration::new(1_700_000_000, 5)
        );
        assert_eq!(r.timestamp().as_unix_nanos(), 1_700_000_000_000_000_005);
    }

    #[test]
    fn sec4_task41_1_landlock_record_with_and_without_syscall() {
        let p = AuditPath::new("/etc/shadow");
        let with = AuditRecord::new(
            ts(),
            pid(7),
            AuditEvent::Landlock {
                path: p.clone(),
                syscall: Some(AuditSyscallNr::new(2).unwrap()),
            },
        );
        assert_eq!(with.layer(), AuditLayer::Landlock);
        assert_eq!(with.syscall().map(AuditSyscallNr::get), Some(2));
        assert_eq!(with.path(), Some(Path::new("/etc/shadow")));
        let without = AuditRecord::new(
            ts(),
            pid(7),
            AuditEvent::Landlock {
                path: p,
                syscall: None,
            },
        );
        assert_eq!(without.syscall(), None);
        assert_eq!(without.path(), Some(Path::new("/etc/shadow")));
    }

    #[test]
    fn sec4_task41_1_mount_record_with_and_without_path() {
        let with = AuditRecord::new(
            ts(),
            pid(9),
            AuditEvent::Mount {
                path: Some(AuditPath::new("/proc/sys")),
                reason: None,
            },
        );
        assert_eq!(with.layer(), AuditLayer::Mount);
        assert_eq!(with.path(), Some(Path::new("/proc/sys")));
        assert_eq!(with.syscall(), None);
        let without = AuditRecord::new(
            ts(),
            pid(9),
            AuditEvent::Mount {
                path: None,
                reason: None,
            },
        );
        assert_eq!(without.path(), None);
    }

    #[test]
    fn sec4_task41_1_layer_tokens() {
        assert_eq!(AuditLayer::Seccomp.as_str(), "seccomp");
        assert_eq!(AuditLayer::Landlock.as_str(), "landlock");
        assert_eq!(AuditLayer::Mount.as_str(), "mount");
        assert_eq!(AuditLayer::ExecTarget.as_str(), "exec_target");
        assert_eq!(AuditLayer::Entrypoint.as_str(), "entrypoint");
        assert_eq!(AuditLayer::ControlChannel.as_str(), "control_channel");
        assert_eq!(
            ControlPeerRejection::PeerUidMismatch.as_str(),
            "control_peer_uid_mismatch"
        );
        assert_eq!(
            ControlPeerRejection::PeerCredentialsUnavailable
                .audit_event()
                .layer(),
            AuditLayer::ControlChannel
        );
    }

    /// SEC-4・NET-9・#3330: pasta_verify の層トークン・理由トークン・レコードのアクセサ（パスを持たない）。
    #[test]
    fn sec4_3330_pasta_verify_tokens_and_accessors() {
        assert_eq!(AuditLayer::PastaVerify.as_str(), "pasta_verify");
        assert_eq!(
            PastaVerifyRejection::RecordChanged.as_str(),
            "pasta_record_changed"
        );
        assert_eq!(
            PastaVerifyRejection::PermissionDenied.as_str(),
            "pasta_permission_denied"
        );
        let r = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 5)),
            AuditPid::new(9).unwrap(),
            PastaVerifyRejection::PermissionDenied.audit_event(),
        );
        assert_eq!(r.layer(), AuditLayer::PastaVerify);
        assert_eq!(
            r.reason().map(AuditReason::as_str),
            Some("pasta_permission_denied")
        );
        assert!(r.path().is_none());
        assert!(r.syscall().is_none());
    }

    /// SEC-4・NET-1・SEC-1・#3069: netns_join の層トークンと 8 結果のトークン(固定値・重複なし・`netns_join_` 接頭辞)、
    /// レコードのアクセサ(パスを持たない)。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec4_3069_netns_join_tokens_and_accessors() {
        assert_eq!(AuditLayer::NetnsJoin.as_str(), "netns_join");
        let tokens: Vec<&str> = NetnsJoinOutcome::ALL.iter().map(|o| o.as_str()).collect();
        assert_eq!(
            tokens,
            [
                "netns_join_accepted",
                "netns_join_path_malformed",
                "netns_join_path_symlink",
                "netns_join_open_denied",
                "netns_join_not_namespace_file",
                "netns_join_not_network_namespace",
                "netns_join_identity_mismatch",
                "netns_join_owner_not_init",
            ]
        );
        let r = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 5)),
            AuditPid::new(9).unwrap(),
            NetnsJoinOutcome::OwnerNotInit.audit_event(),
        );
        assert_eq!(r.layer(), AuditLayer::NetnsJoin);
        assert_eq!(
            r.reason().map(AuditReason::as_str),
            Some("netns_join_owner_not_init")
        );
        assert!(r.path().is_none());
        assert!(r.syscall().is_none());
    }

    /// SEC-4・SEC-5・NET-3: pod_namespace_join の層トークンと 21 結果のトークン(固定値・重複なし・
    /// `pod_join_` 接頭辞)、レコードのアクセサ(パスを持たない)。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec4_2872_pod_namespace_join_tokens_and_accessors() {
        assert_eq!(AuditLayer::PodNamespaceJoin.as_str(), "pod_namespace_join");
        let tokens: Vec<&str> = PodNamespaceJoinOutcome::ALL
            .iter()
            .map(|o| o.as_str())
            .collect();
        assert_eq!(
            tokens,
            [
                "pod_join_accepted_user_ipc",
                "pod_join_accepted_user_ipc_net",
                "pod_join_path_malformed",
                "pod_join_not_namespace_file",
                "pod_join_open_denied",
                "pod_join_user_is_own",
                "pod_join_user_not_child",
                "pod_join_user_owner_mismatch",
                "pod_join_ipc_owner_mismatch",
                "pod_join_net_owner_mismatch",
                "pod_join_net_not_pod_owned",
                "pod_join_accepted_user_ipc_pid",
                "pod_join_accepted_user_ipc_net_pid",
                "pod_join_pid_owner_mismatch",
                "pod_join_pid_not_child",
                "pod_join_shm_owner_mismatch",
                "pod_join_accepted_user_ipc_uts",
                "pod_join_accepted_user_ipc_net_uts",
                "pod_join_accepted_user_ipc_pid_uts",
                "pod_join_accepted_user_ipc_net_pid_uts",
                "pod_join_uts_owner_mismatch",
            ]
        );
        let r = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 5)),
            AuditPid::new(9).unwrap(),
            PodNamespaceJoinOutcome::NetOwnerMismatch.audit_event(),
        );
        assert_eq!(r.layer(), AuditLayer::PodNamespaceJoin);
        assert_eq!(
            r.reason().map(AuditReason::as_str),
            Some("pod_join_net_owner_mismatch")
        );
        assert!(r.path().is_none());
        assert!(r.syscall().is_none());
    }

    /// SEC-4・PLUG-12・#2484: plugin_peer の理由トークン 6 種・層トークン・パスと理由のアクセサ。
    #[test]
    fn sec4_2484_plugin_peer_tokens_and_accessors() {
        assert_eq!(AuditLayer::PluginPeer.as_str(), "plugin_peer");
        let tokens = [
            (
                PluginPeerRejection::PeerUidMismatch,
                "plugin_peer_uid_mismatch",
            ),
            (
                PluginPeerRejection::PeerUidUnavailable,
                "plugin_peer_uid_unavailable",
            ),
            (
                PluginPeerRejection::PeerPidMismatch,
                "plugin_peer_pid_mismatch",
            ),
            (
                PluginPeerRejection::PeerPidUnavailable,
                "plugin_peer_pid_unavailable",
            ),
            (PluginPeerRejection::Unknown, "plugin_peer_unknown"),
            (
                PluginPeerRejection::ResponseViolation,
                "plugin_peer_response_violation",
            ),
        ];
        for (rejection, token) in tokens {
            assert_eq!(rejection.as_str(), token);
            let rec = AuditRecord::new(
                AuditTimestamp::from_unix_duration(Duration::new(1, 0)),
                AuditPid::new(1).unwrap(),
                rejection.audit_event(Path::new("/s.sock")),
            );
            assert_eq!(rec.layer(), AuditLayer::PluginPeer);
            assert_eq!(rec.path(), Some(Path::new("/s.sock")));
            assert_eq!(rec.reason().map(AuditReason::as_str), Some(token));
            assert_eq!(rec.syscall(), None);
            assert_eq!(rec.container_id(), None);
        }
    }

    /// SEC-4・SUP-6・TASK-163 追補・#1595: entrypoint レコードは理由だけを持ち、パス・syscall は持たない。
    #[test]
    fn sec4_sup6_task163_entrypoint_record_accessors() {
        let r = AuditRecord::new(
            ts(),
            pid(12),
            AuditEvent::Entrypoint {
                reason: AuditReason::new("entrypoint_is_runtime_binary"),
            },
        );
        assert_eq!(r.layer(), AuditLayer::Entrypoint);
        assert_eq!(
            r.reason().map(AuditReason::as_str),
            Some("entrypoint_is_runtime_binary")
        );
        assert_eq!(r.path(), None);
        assert_eq!(r.syscall(), None);
        assert_eq!(r.seccomp_arch(), None);
        assert_eq!(r.pid().get(), 12);
    }

    /// SEC-4・SUP-6・TASK-163 追補: exec 対象レコードは理由だけを持ち、パス・syscall は持たない。
    #[test]
    fn sec4_sup6_task163_exec_target_record_accessors() {
        let r = AuditRecord::new(
            ts(),
            pid(11),
            AuditEvent::ExecTarget {
                reason: AuditReason::new("exec_target_cgroup_mismatch"),
            },
        );
        assert_eq!(r.layer(), AuditLayer::ExecTarget);
        assert_eq!(
            r.reason().map(AuditReason::as_str),
            Some("exec_target_cgroup_mismatch")
        );
        assert_eq!(r.path(), None);
        assert_eq!(r.syscall(), None);
        assert_eq!(r.seccomp_arch(), None);
        assert_eq!(r.pid().get(), 11);
    }

    #[test]
    fn sec4_task41_1618_record_container_id_accessor() {
        let rec = AuditRecord::new(
            ts(),
            pid(7),
            AuditEvent::Mount {
                path: None,
                reason: None,
            },
        );
        assert_eq!(rec.container_id(), None);
        let with = rec.with_container_id(ContainerId::new("c1").unwrap());
        assert_eq!(with.container_id().map(ContainerId::as_str), Some("c1"));
    }

    #[test]
    fn sec4_task41_1_pid_bounds() {
        for bad in [0, -1, i32::MIN] {
            assert_eq!(
                AuditPid::new(bad).unwrap_err().kind(),
                AuditRecordErrorKind::PidNotPositive
            );
        }
        assert_eq!(AuditPid::new(1).unwrap().get(), 1);
        assert_eq!(AuditPid::new(i32::MAX).unwrap().get(), 2_147_483_647);
    }

    #[test]
    fn sec4_task41_1_syscall_bounds() {
        assert_eq!(
            AuditSyscallNr::new(-1).unwrap_err().kind(),
            AuditRecordErrorKind::SyscallNegative
        );
        assert_eq!(AuditSyscallNr::new(0).unwrap().get(), 0);
        assert_eq!(AuditSyscallNr::new(272).unwrap().get(), 272);
    }

    #[test]
    fn sec4_task41_1_path_accepts_rejected_inputs() {
        // 拒否される入力そのものも記録できる（SEC-4 の 100% 記録）。
        let empty = AuditPath::new("");
        assert_eq!(empty.as_path(), Path::new(""));
        assert!(!empty.is_truncated());
        let nul = AuditPath::new("/a\0b");
        assert_eq!(nul.as_path(), Path::new("/a\0b"));
        assert_eq!(nul.original_len(), 4);
        assert_eq!(AuditPath::new("rel/path").as_path(), Path::new("rel/path"));
        let exact = AuditPath::new(&"a".repeat(AUDIT_PATH_MAX_BYTES));
        assert!(!exact.is_truncated());
        assert_eq!(exact.as_path().as_os_str().len(), AUDIT_PATH_MAX_BYTES);
    }

    #[cfg(unix)]
    #[test]
    fn sec4_task41_1_path_truncates_non_utf8_within_limit() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let bytes = vec![0xffu8; AUDIT_PATH_MAX_BYTES * 4];
        let p = AuditPath::new(OsStr::from_bytes(&bytes));
        assert!(p.is_truncated());
        assert_eq!(p.original_len(), AUDIT_PATH_MAX_BYTES * 4);
        // U+FFFD（3 バイト）単位で境界まで切り詰められる。
        assert_eq!(p.as_path().as_os_str().len(), 4095);
    }

    #[test]
    fn sec4_task41_1_path_truncates_over_limit() {
        let long = AuditPath::new(&"a".repeat(AUDIT_PATH_MAX_BYTES + 10));
        assert!(long.is_truncated());
        assert_eq!(long.original_len(), AUDIT_PATH_MAX_BYTES + 10);
        assert_eq!(long.as_path().as_os_str().len(), AUDIT_PATH_MAX_BYTES);
        // マルチバイト文字の境界で切り詰める（3 バイト文字が上限をまたぐ）。
        let multi = AuditPath::new(&"あ".repeat(AUDIT_PATH_MAX_BYTES / 3 + 1));
        assert!(multi.is_truncated());
        assert_eq!(multi.as_path().as_os_str().len(), 4095);
        let mount = AuditRecord::new(
            ts(),
            pid(3),
            AuditEvent::Mount {
                path: Some(AuditPath::new(&"b".repeat(5000))),
                reason: None,
            },
        );
        assert_eq!(mount.path().map(|p| p.as_os_str().len()), Some(4096));
    }

    #[test]
    #[cfg(all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn sec4_task41_1_from_table_syscall_nr() {
        use crate::seccomp::{DeniedSyscall, SyscallLookup};
        let table = crate::seccomp::table_for_target_arch().unwrap();
        let SyscallLookup::Present(nr) = table.number_of(DeniedSyscall::Unshare) else {
            panic!("unshare must be present in the host table");
        };
        let expected = if cfg!(all(target_arch = "x86_64", target_pointer_width = "64")) {
            272
        } else {
            97
        };
        assert_eq!(AuditSyscallNr::from(nr).get(), expected);
    }

    #[test]
    fn sec4_task41_1_timestamp_now_is_after_epoch() {
        let t = AuditTimestamp::now().unwrap();
        assert!(t.as_unix_duration() > Duration::from_secs(1_600_000_000));
    }

    #[test]
    fn sec4_task41_1_error_codes_and_messages() {
        let e = AuditPid::new(0).unwrap_err();
        assert_eq!(e.error_code(), ErrorCode::InvalidArgument);
        assert_eq!(e.message(), "audit pid must be positive");
        assert_eq!(
            e.to_string(),
            "INVALID_ARGUMENT: audit pid must be positive"
        );
        let c = AuditRecordError::new(AuditRecordErrorKind::ClockBeforeEpoch);
        assert_eq!(c.error_code(), ErrorCode::Internal);
        assert_eq!(c.message(), "system clock is before the UNIX epoch");
    }
}

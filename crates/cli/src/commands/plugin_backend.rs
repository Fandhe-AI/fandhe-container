//! macOS / Windows のバックエンドを plugin 発見・登録機構（PLUG-4）経由で解決する入口
//! （TASK-79.4・CLI-1・PLUG-4・PLUG-11・MS-6）。
//!
//! `create_start::production_runtime` が非 Linux でだけ呼ぶ（Linux は plugin を介さず core を直接呼ぶ）。
//! 本 CLI は `crates/platform-macos`・`crates/platform-windows` およびそれらの plugin crate へ直接依存せず（`make check-cli-backend-deps`
//! が `cargo tree` で機械判定する）、core の発見・レジストリ・信頼性検証（`plugin_trust`）だけを使う。
//!
//! 段階: 発見 → レジストリ登録 → 期待名の plugin を引く → 信頼性検証（所有者・モード・許可済みハッシュ）。
//! 各段階の失敗は固定文言の [`TraitError`] に落とし、パス・plugin 名・検証失敗の詳細は出力へ反射しない
//! （インジェクション・情報漏えい回避）。未検証の候補は spawn も接続もしない（fail-closed。PLUG-11）。
//! 失敗の分類と文言は [`BackendFailure`] の表（SSOT）に集約する。
//!
//! - 監査（SEC-4・PLUG-11）・記録先・探索先・macOS の入口（`plugin` feature あり）は `unavailable` の doc、
//!   段階ごとの失敗の写像は `backend_failure` の doc。
//! - 現状（REPAIR-3。実装済みを装わない）: CLI 経由の 3 OS 最終確認は TASK-125。RPC を配線する際は REPAIR-5 の
//!   タイムアウトを必須とする。したがって [`backend_failure`] は現状必ず失敗を返す。
//! - `list` / `logs` の失敗は `list_logs::store_open_failure` が [`BackendFailure::classify`] で表との完全一致を確かめたときだけ
//!   同じ定数を出す（発見の失敗だけは走査の 3 コードも受け、コードは元のまま）。表に無い失敗は汎用文言に
//!   落とし、core の `TraitError::message` を出力へ流さない。`PluginTrustError` の `Display` と `From<PluginTrustError> for TraitError` は
//!   拒否対象のパスを含む（C2）ため、出力へ流すときは `?` で `TraitError` へ変換せず `kind()` だけを固定文言表へ
//!   写す（TASK-122）。

use std::io::Write;
#[cfg(feature = "plugin")]
use std::sync::Arc;
use std::time::Instant;

use fandhe_container_core::audit_log::{AuditRecord, AuditSink, FileAuditSink, RECORD_WAIT_LIMIT};
use fandhe_container_core::logging::{LogEvent, LogFields, LogLine, LogValue, encode_json_line};
use fandhe_container_core::observability::OpRecorder;
#[cfg(feature = "plugin")]
use fandhe_container_core::plugin_backend::{
    BackendKind, BackendOpenError, BackendOpenErrorKind, BackendOpenOptions, FrameExchange,
    PluginContainerRuntime, open_backend_runtime, open_peer_audit_relay, probe_backend_runtime,
};
use fandhe_container_core::plugin_discovery::{
    DiscoveryOptions, DiscoveryReport, PathSearchPolicy, ScopedAllowlists,
    discover_default_with_options, write_path_warnings,
};
use fandhe_container_core::plugin_trust::{
    AllowlistLoadError, LoadedAllowlist, PluginTrustErrorKind,
};
use fandhe_container_core::state_store::StateRoot;
use fandhe_container_core::traits::{ErrorCode, TraitError};

use super::args::GlobalArgs;
use super::create_start::{OP_LOG_ENV, export_ops};

/// plugin 解決の失敗種別（閉じた列挙）。コードと固定文言の対応表の SSOT。
///
/// `backend_failure` / `unavailable` が生成し、`list_logs::store_open_failure` が
/// [`BackendFailure::classify`] で逆引きする。文言はエスケープ不要の英語定数のみで、パス・plugin 名を含まない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BackendFailure {
    NotInstalled,
    TrustNotPerformedOnHost,
    Untrusted,
    /// 候補のスコープの許可済みハッシュ一覧が無い（I5）。
    AllowlistMissing,
    /// 許可済みハッシュ一覧が読めない・信頼できない・不正（I5）。
    AllowlistUntrustedOrMalformed,
    /// 発見の走査が失敗した（core の入口の `DiscoveryFailed`）。コードの表の `Internal` は既定で、
    /// 入口の経路は走査のコード（権限 6・上限 5・その他 1）を保つ（[`error_for_open`]）。
    DiscoveryFailed,
    /// 検証を通過した plugin の起動対象・セッションを作れなかった、または死活確認の往復で起動・接続・peer 認証に
    /// 失敗した（core の入口と probe の `LaunchFailed`）。
    LaunchFailed,
    /// 死活確認の往復が期限を過ぎた（core の probe の `TimedOut`。設計 4.10）。
    TimedOut,
    /// 死活確認の応答がプロトコルに違反した（core の probe の `ProtocolViolation`。設計 4.10）。
    ProtocolViolation,
    /// 検証を通過して死活確認も通ったが、都度起動（段階 1・設計 4.4 の A）ではコマンドをまたいでコンテナを
    /// 保てないため操作の往復はせずに止める（常駐の保持役は段階 2・#370）。
    DetachedLifecycleUnsupported,
    /// 起動の配線を持たない構成（`plugin` feature 無効の macOS・Windows）で検証を通過した。
    /// `plugin` feature 有効の macOS は core の入口を通るため返さない。
    NotInvokable,
    NoBackend,
}

impl BackendFailure {
    /// 全 variant（`classify` の走査対象。表の追加漏れをテストで検出する）。
    pub(super) const ALL: [Self; 12] = [
        Self::NotInstalled,
        Self::TrustNotPerformedOnHost,
        Self::Untrusted,
        Self::AllowlistMissing,
        Self::AllowlistUntrustedOrMalformed,
        Self::DiscoveryFailed,
        Self::LaunchFailed,
        Self::TimedOut,
        Self::ProtocolViolation,
        Self::DetachedLifecycleUnsupported,
        Self::NotInvokable,
        Self::NoBackend,
    ];

    pub(super) fn code(self) -> ErrorCode {
        match self {
            Self::NotInstalled | Self::AllowlistMissing | Self::DetachedLifecycleUnsupported => {
                ErrorCode::FailedPrecondition
            }
            Self::DiscoveryFailed | Self::ProtocolViolation => ErrorCode::Internal,
            Self::LaunchFailed => ErrorCode::Unavailable,
            Self::TimedOut => ErrorCode::Timeout,
            Self::TrustNotPerformedOnHost | Self::NotInvokable | Self::NoBackend => {
                ErrorCode::Unimplemented
            }
            Self::Untrusted | Self::AllowlistUntrustedOrMalformed => ErrorCode::PermissionDenied,
        }
    }

    pub(super) fn message(self) -> &'static str {
        match self {
            Self::NotInstalled => MSG_NOT_INSTALLED,
            Self::TrustNotPerformedOnHost => MSG_TRUST_NOT_PERFORMED_ON_HOST,
            Self::Untrusted => MSG_UNTRUSTED,
            Self::AllowlistMissing => MSG_ALLOWLIST_MISSING,
            Self::AllowlistUntrustedOrMalformed => MSG_ALLOWLIST_UNTRUSTED_OR_MALFORMED,
            Self::DiscoveryFailed => MSG_DISCOVERY_FAILED,
            Self::LaunchFailed => MSG_LAUNCH_FAILED,
            Self::TimedOut => MSG_TIMED_OUT,
            Self::ProtocolViolation => MSG_PROTOCOL_VIOLATION,
            Self::DetachedLifecycleUnsupported => MSG_DETACHED_LIFECYCLE_UNSUPPORTED,
            Self::NotInvokable => MSG_NOT_INVOKABLE,
            Self::NoBackend => MSG_NO_BACKEND,
        }
    }

    pub(super) fn into_error(self) -> TraitError {
        TraitError::new(self.code(), self.message())
    }

    /// 種別が受けるコードか。表のコードに加え、[`Self::DiscoveryFailed`] だけは入口が保つ走査のコード
    /// （[`DISCOVERY_CODES`]。[`error_for_open`]）も受ける。
    fn accepts(self, code: ErrorCode) -> bool {
        code == self.code() || (self == Self::DiscoveryFailed && DISCOVERY_CODES.contains(&code))
    }

    /// 文言が表と完全一致し、コードをその種別が受けるときだけ種別を返す（それ以外は `None`）。
    /// 呼び出し側は種別の文言と元のコード（`e.code()`）で出す。
    pub(super) fn classify(e: &TraitError) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|k| k.message() == e.message() && k.accepts(e.code()))
    }
}

/// 発見の走査の失敗が保つコード（読めない探索先・上限超過・その他。core の `BackendOpenError::discovery_failed`）。
const DISCOVERY_CODES: [ErrorCode; 3] = [
    ErrorCode::PermissionDenied,
    ErrorCode::FailedPrecondition,
    ErrorCode::Internal,
];

const MSG_NOT_INSTALLED: &str = "platform backend plugin is not installed";
const MSG_TRUST_NOT_PERFORMED_ON_HOST: &str =
    "plugin trust verification is not performed on this host";
const MSG_UNTRUSTED: &str = "platform backend plugin failed trust verification";
const MSG_ALLOWLIST_MISSING: &str = "plugin hash allowlist is missing";
const MSG_ALLOWLIST_UNTRUSTED_OR_MALFORMED: &str =
    "plugin hash allowlist is untrusted or malformed";
const MSG_DISCOVERY_FAILED: &str = "platform backend plugin discovery failed";
const MSG_LAUNCH_FAILED: &str = "platform backend plugin could not be launched";
const MSG_TIMED_OUT: &str = "platform backend plugin did not respond in time";
const MSG_PROTOCOL_VIOLATION: &str = "platform backend plugin violated the protocol";
const MSG_DETACHED_LIFECYCLE_UNSUPPORTED: &str =
    "platform backend plugin cannot keep containers across commands";
const MSG_NOT_INVOKABLE: &str = "plugin backend invocation is not implemented";
const MSG_NO_BACKEND: &str = "no platform backend plugin exists for this platform";

/// ホスト OS が必要とするバックエンド plugin（閉じた列挙。外部入力から plugin 名を組み立てない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BackendPlugin {
    Macos,
    Windows,
}

impl BackendPlugin {
    /// レジストリのキー（`fandhe-container-plugin-` 接頭辞を除いた名前。PLUG-4）。
    pub(super) fn name(self) -> &'static str {
        match self {
            BackendPlugin::Macos => "macos",
            BackendPlugin::Windows => "windows",
        }
    }
}

/// ホスト OS に対応するバックエンド（macOS / Windows 以外は `None`）。CLI-1 の OS 分岐はここに局所化する。
///
/// Linux では module が単体テスト時だけコンパイルされ、本番経路（[`unavailable`]）は呼ばれないため dead_code を許す。
/// OS 別のバックエンド振り分けであり OS 固有設定（CLI-2・TASK-80.2）ではない。setup module は参照しない。
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(super) fn host_backend() -> Option<BackendPlugin> {
    if cfg!(target_os = "macos") {
        Some(BackendPlugin::Macos)
    } else if cfg!(windows) {
        Some(BackendPlugin::Windows)
    } else {
        None
    }
}

/// 発見結果を登録・検証し、現時点で到達できる段階の失敗を返す（常に失敗。モジュール doc 参照）。
///
/// - 対応表: 候補なし → `FailedPrecondition`、ホストが検証しない（Windows）→ `Unimplemented`、検証・ハッシュ照合の
///   拒否（macOS の拡張 ACL を含む）→ `PermissionDenied`、全検証通過後（起動未実装）→ `Unimplemented`。
///   同名候補の shadowed へは自動フォールバックしない（レジストリの契約どおり）。
/// - PATH 由来の候補は登録前に除く（core の `DiscoveryReport::registry_without_path`。`PluginDirKind::Path` の候補は名前が
///   一致しても「未導入」。A1）。警告は `report` に残るが、出力は呼び出し元が本関数より先に行う。
/// - 許可済みハッシュ一覧（設計は `docs/design/plugin-hash-allowlist.md`）は候補が見つかった後で `load` により
///   呼び出しごとに読み（本番は core の `ScopedAllowlists::load_default`。キャッシュしない）、
///   候補を自分のスコープの一覧だけで照合する。
///   試験は `ScopedAllowlists::load_in` で隔離した一覧を渡す。読み込みの成否と所要時間は `recorder` へ記録される（REPAIR-4。
///   op ログの出力経路へ渡すのは呼び出し元の [`unavailable`]）。
/// - 信頼性検証の拒否は `sink` へ 1 件記録する（SEC-4。モジュール doc の「監査」）。記録の成否は戻り値を変えない。
pub(super) fn backend_failure(
    backend: BackendPlugin,
    report: DiscoveryReport,
    load: impl FnOnce(&OpRecorder) -> Result<ScopedAllowlists, AllowlistLoadError>,
    recorder: &OpRecorder,
    sink: &dyn AuditSink,
) -> TraitError {
    let registry = match report.registry_without_path() {
        Ok(r) => r,
        Err(e) => return e,
    };
    let Some(candidate) = registry.get(backend.name()) else {
        return BackendFailure::NotInstalled.into_error();
    };
    // 一覧の失敗は `AllowlistLoadError` のパスを含む message を使わず、コードだけを固定文言へ写す（C2）。
    let lists = match load(recorder) {
        Ok(l) => l,
        Err(e) => return failure_for_allowlist_error(e.code()).into_error(),
    };
    // 所有者・モード・ハッシュの順の検証と、どの段の拒否の記録も 1 回の呼び出しで行う。
    let verified = lists
        .verify_audited(candidate, sink)
        .map(drop)
        .map_err(|rejection| rejection.error.kind());
    failure_for_verification(verified, lists.for_scope(candidate.origin())).into_error()
}

/// 一覧の読み込みの失敗（`AllowlistLoadError::code`）から分類への写像。
/// 一覧の検証も plugin と同じ判定のため、検証しないホストの `Unimplemented` は
/// [`BackendFailure::TrustNotPerformedOnHost`] に、それ以外（所有者・モード・種別・読み取り・構文・上限超過）は
/// [`BackendFailure::AllowlistUntrustedOrMalformed`] に写す（core の入口 `open_backend_runtime` と同じ分け方）。
fn failure_for_allowlist_error(code: ErrorCode) -> BackendFailure {
    match code {
        ErrorCode::Unimplemented => BackendFailure::TrustNotPerformedOnHost,
        _ => BackendFailure::AllowlistUntrustedOrMalformed,
    }
}

/// 照合の結果と候補のスコープの一覧から分類への写像。
///
/// 一覧が無いスコープは空の一覧（全件拒否）で照合するので、拒否は `HashMismatch` で返る。この組だけを
/// [`BackendFailure::AllowlistMissing`] に分け、所有者・モード等の拒否は一覧の有無によらずその種別のまま
/// [`failure_for_trust_kind`] で写す。検証を通過したら起動は未実装（[`BackendFailure::NotInvokable`]）。
fn failure_for_verification(
    verified: Result<(), PluginTrustErrorKind>,
    scope_list: Option<&LoadedAllowlist>,
) -> BackendFailure {
    match verified {
        Ok(()) => BackendFailure::NotInvokable,
        Err(PluginTrustErrorKind::HashMismatch)
            if matches!(scope_list, Some(LoadedAllowlist::Missing)) =>
        {
            BackendFailure::AllowlistMissing
        }
        Err(kind) => failure_for_trust_kind(kind),
    }
}

/// 信頼性検証の拒否の種別から失敗の分類への写像（PLUG-11）。`Unsupported`（検証しないホスト = Windows）だけを
/// [`BackendFailure::TrustNotPerformedOnHost`] に、それ以外（macOS の拡張 ACL を含む全拒否）を
/// [`BackendFailure::Untrusted`] に写す。種別は `#[non_exhaustive]` のため未知の種別も拒否（`Untrusted`）に落とす（fail-closed）。
/// `VerificationMethodNotImplemented` は既定の方式では到達せず、方式を選べる配線（#2231・#2232）の時点で見直す。
fn failure_for_trust_kind(kind: PluginTrustErrorKind) -> BackendFailure {
    match kind {
        PluginTrustErrorKind::Unsupported => BackendFailure::TrustNotPerformedOnHost,
        _ => BackendFailure::Untrusted,
    }
}

/// 記録先の作成失敗。`record` が常に作成時の失敗を返し、拒否の記録は `SinkFailed` になる
/// （黙って捨てない。拒否は覆らない）。
///
/// `FileAuditSink` の失敗通知は記録先を作れたときの書き込み失敗にしか走らないため、作成失敗はここで同じ
/// 経路（stderr への固定スキーマ 1 行。REPAIR-4）へ通知する。本番は [`HostAuditSink::NoSink`] が縮退の行と
/// まとめて書く。
struct UnavailableAuditSink(TraitError);

/// 作成失敗通知の event 名（コンパイル時に検証する）。
const AUDIT_SINK_UNAVAILABLE_EVENT: LogEvent = match LogEvent::from_static("audit_sink_unavailable")
{
    Some(e) => e,
    None => panic!("invalid log event name"),
};

impl UnavailableAuditSink {
    /// 作成失敗を固定スキーマの 1 行（LF 終端）で `out` へ書く。値は固定トークンで、パス・errno・
    /// 元のメッセージを含めない（ログ注入・情報漏えいの回避）。
    fn write_json_line(&self, out: &mut dyn Write) -> std::io::Result<()> {
        // level なし（監査系の通知。core の `audit_write_failure` と同じ流儀。ERR-4）。
        let entries = [
            ("code", LogValue::Str(self.0.code().as_str())),
            (
                "message",
                LogValue::Str("audit record sink could not be created"),
            ),
        ];
        let fields = LogFields::new(&entries);
        let bytes = encode_json_line(&LogLine::new(AUDIT_SINK_UNAVAILABLE_EVENT, &fields))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        out.write_all(&bytes)
    }
}

/// 通知の出力を待つ上限。stderr が満杯のパイプで読み手が止まっていても、拒否はこの時間内に返る（REPAIR-5）。
const NOTICE_DEADLINE: std::time::Duration = std::time::Duration::from_millis(500);

impl UnavailableAuditSink {
    /// 通知を [`write_bounded_until`] で `out` へ書く（REPAIR-5）。
    fn notify_bounded(&self, out: Box<dyn Write + Send>, deadline: std::time::Duration) {
        let mut line = Vec::new();
        if self.write_json_line(&mut line).is_ok() {
            write_bounded_until(line, out, Instant::now() + deadline);
        }
    }
}

/// `bytes` を別スレッドで `out` へ書き、絶対期限 `deadline` を超えたら待たずに戻る（REPAIR-5）。
/// 期限が過ぎていればスレッドを作らず書かない。詰まったスレッドは取り残すが、CLI は拒否を返してすぐ終了する。
/// 出力失敗・スレッド生成失敗は無視する。
fn write_bounded_until(bytes: Vec<u8>, mut out: Box<dyn Write + Send>, deadline: Instant) {
    let Some(wait) = deadline.checked_duration_since(Instant::now()) else {
        return;
    };
    if wait.is_zero() {
        return;
    }
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let spawned = std::thread::Builder::new()
        .name("audit-sink-notice".into())
        .spawn(move || {
            let _ = out.write_all(&bytes);
            let _ = out.flush();
            let _ = tx.send(());
        });
    if spawned.is_ok() {
        let _ = rx.recv_timeout(wait);
    }
}

impl AuditSink for UnavailableAuditSink {
    fn record(&self, _record: &AuditRecord) -> Result<(), TraitError> {
        // 通知の出力失敗・停止は本来の拒否を隠さない。待ちは上限付きの別スレッドで隔離する。
        self.notify_bounded(Box::new(std::io::stderr()), NOTICE_DEADLINE);
        Err(self.0.clone())
    }
}

/// 非 Linux のホストで監査の記録を残せなかった理由（SEC-4・#2430 の D1・D2・D4）。
///
/// 表示は #2027 の縮退の語彙（`component`・`operation`・`outcome: degraded`・固定の理由トークン）に載せる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostAuditGap {
    /// 記録先を作れない。Windows ホストは記録先を持たない（W-C。記録はゲスト内の Linux 経路）。
    NoSink,
    /// 記録先（監査ファイル）への書き込みが失敗し、代替経路を持たない（macOS は N-0）。
    NoFallback,
}

impl HostAuditGap {
    /// 縮退の表示 1 行（LF なし。固定語彙だけで、パス・errno を含めない）。
    const fn line(self) -> &'static str {
        match self {
            Self::NoSink => {
                r#"{"component":"core.audit","operation":"audit_record","outcome":"degraded","reason":"no_audit_sink_on_host"}"#
            }
            Self::NoFallback => {
                r#"{"component":"core.audit","operation":"audit_record","outcome":"degraded","reason":"no_audit_fallback_on_host"}"#
            }
        }
    }
}

/// 非 Linux の本番の記録先。記録が失敗したら（`SinkFailed`）縮退の 1 行を stderr へ出し、失敗はそのまま返す
/// （拒否は覆らない。表示は記録の成否を変えない）。
///
/// 1 回の記録の待ち（記録と通知）は 1 つの絶対期限に収め、通知は 1 回の書き込みにまとめる（REPAIR-5）。
enum HostAuditSink {
    /// 記録先を作れない。作成失敗の通知と縮退の行を 1 回の書き込みで出す。
    NoSink(UnavailableAuditSink),
    /// 監査ファイル（代替経路なし）。
    File(Box<dyn AuditSink>),
}

impl HostAuditSink {
    fn gap(&self) -> HostAuditGap {
        match self {
            Self::NoSink(_) => HostAuditGap::NoSink,
            Self::File(_) => HostAuditGap::NoFallback,
        }
    }

    /// `record` を絶対期限 `deadline` までに記録し、失敗なら通知を `out` へ書く。
    /// 通知の待ちは `deadline` と [`NOTICE_DEADLINE`] の早い方まで（期限切れなら書かない）。
    fn record_with_notice(
        &self,
        record: &AuditRecord,
        out: Box<dyn Write + Send>,
        deadline: Instant,
    ) -> Result<(), TraitError> {
        let mut notice = Vec::new();
        let result = match self {
            Self::NoSink(unavailable) => {
                // 作成失敗の行の符号化失敗は縮退の行だけを出す（通知の失敗は拒否を隠さない）。
                let _ = unavailable.write_json_line(&mut notice);
                Err(unavailable.0.clone())
            }
            Self::File(inner) => inner.record_until(record, deadline),
        };
        if result.is_err() {
            notice.extend_from_slice(self.gap().line().as_bytes());
            notice.push(b'\n');
            let notice_deadline = deadline.min(Instant::now() + NOTICE_DEADLINE);
            write_bounded_until(notice, out, notice_deadline);
        }
        result
    }
}

impl AuditSink for HostAuditSink {
    fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
        let limit = match self {
            Self::NoSink(_) => NOTICE_DEADLINE,
            Self::File(_) => RECORD_WAIT_LIMIT,
        };
        self.record_until(record, Instant::now() + limit)
    }

    fn record_until(&self, record: &AuditRecord, deadline: Instant) -> Result<(), TraitError> {
        self.record_with_notice(record, Box::new(std::io::stderr()), deadline)
    }
}

/// 本番の記録先を作る（`<状態ルート>/@audit.log`。作れなければ常に失敗する sink）。非 Linux からだけ呼ぶ
/// （[`HostAuditGap::NoFallback`] は代替経路を持たないホストの語彙のため）。
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn production_audit_sink(global: &GlobalArgs) -> HostAuditSink {
    match FileAuditSink::open_in_state_root(global.root.clone()) {
        Ok(sink) => HostAuditSink::File(Box::new(sink)),
        Err(e) => HostAuditSink::NoSink(UnavailableAuditSink(e)),
    }
}

/// 非 Linux の本番経路。`--root` 検証 → 発見（`PATH` 警告は stderr へ）→ 記録先の作成 → [`backend_failure`]。
///
/// - 出力順: opt-in 時は `PATH` 警告行（候補ごとに 1 行）を先に stderr へ書き、エラー行は戻り値を受けた呼び出し元
///   （`main`）が最後に書く。したがってエラー行は stderr の最終行になる（ERR-1・PLUG-11）。
/// - 探索先: macOS は system の `/usr/local/libexec/fandhe-container/plugins` と user の
///   `<XDG_DATA_HOME>/fandhe-container/plugins`（無ければ `~/Library/Application Support/fandhe-container/plugins`）の
///   2 か所、Windows は空で実環境では「候補なし」になる。macOS の既定の user の置き場所は祖先（ホーム）の既定の
///   拡張 ACL で拒否されうる（扱いは #3110）。
/// - 監査（SEC-4・PLUG-11）: 信頼性検証の拒否 1 回につき層 `plugin_trust` の監査レコードを 1 件 `AuditSink`（本番は
///   `<状態ルート>/@audit.log` の `FileAuditSink`）へ記録する。記録先を作れないときは常に失敗する私的な sink を渡し
///   `AuditDelivery::SinkFailed` として扱う（黙って捨てない）。記録の成否は CLI の終了コード・構造化エラーを変えない。
///   失敗の通知は [`HostAuditSink`] が [`HostAuditGap`] の縮退の 1 行（記録先を作れないときは作成失敗の固定スキーマ 1 行を
///   前に付ける）を 1 回の書き込みで stderr へ出す（REPAIR-4・#2027 の語彙。パス・errno は含めない）。
///   記録に `container_id` は付けない（検証はコンテナを特定する前にバックエンドを解決するために走るため）。
/// - 記録先（#2430 の決定）: macOS は `FileStateStore`（OCI-5）の監査ファイルだけで、代替経路を持たない（N-0。主経路が
///   失敗すれば `SinkFailed`）。Windows ホストは記録先を持たない（W-C。`FileStateStore::open` の恒久拒否
///   `FailedPrecondition` で `SinkFailed`。記録はゲスト内の Linux 経路が担う）。Windows ホストの拒否 `unsupported` も記録を試みる。
/// - macOS（`plugin` feature あり）は発見・一覧・検証・監査・計測を core の入口 `open_backend_runtime` に任せ、
///   失敗の種別を [`BackendFailure`] へ写す（plugin-backend-wiring.md 4.10）。Windows はこの関数の中で発見・検証し
///   `TrustNotPerformedOnHost` で止まる。
///
/// Linux では module が単体テスト時だけコンパイルされ、本番経路からは呼ばれないため dead_code を許す。
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(super) fn unavailable(global: &GlobalArgs) -> TraitError {
    // Linux の `open_store` と揃え、不正な `--root`（相対パス・`..`）は plugin 解決より先に INVALID_ARGUMENT で拒否する。
    if let Some(root) = global.root.clone()
        && let Err(e) = StateRoot::from_override(root)
    {
        return e;
    }
    let Some(backend) = host_backend() else {
        return BackendFailure::NoBackend.into_error();
    };
    let policy = if global.plugin_path_search {
        PathSearchPolicy::Enabled
    } else {
        PathSearchPolicy::Disabled
    };
    let options = DiscoveryOptions::new().with_path_search(policy);
    #[cfg(feature = "plugin")]
    if backend == BackendPlugin::Macos {
        return open_through_core(global, options);
    }
    match discover_default_with_options(&options) {
        Ok(report) => {
            let mut err = std::io::stderr();
            // 警告の出力失敗は本来の失敗を隠さないよう無視する。
            let _ = write_path_warnings(&report, &mut err);
            let _ = err.flush();
            let sink = production_audit_sink(global);
            // 一覧の読み込みの記録は、他のコマンドと同じ op ログの出力経路へ渡す（REPAIR-4）。
            // 呼び出し元には記録器を持たないコマンドもあるため、全経路が通るここで書く。ここへ来るのは Windows と
            // plugin 無効の macOS だけ（出力先は `open_op_log` が安全に開く）。
            let recorder = OpRecorder::new();
            let e = backend_failure(
                backend,
                report,
                ScopedAllowlists::load_default,
                &recorder,
                &sink,
            );
            export_ops(&recorder, std::env::var_os(OP_LOG_ENV).as_deref());
            e
        }
        Err(e) => e,
    }
}

/// macOS（`plugin` feature 有効）の本番経路: core の入口 `open_backend_runtime` で発見 → 検証 → 起動対象の作成 → proxy まで
/// 進め、開けたら `probe_backend_runtime` で死活確認を 1 往復させ、結果を [`error_for_open`] でエラーへ写す（設計
/// 4.1・4.4・4.10）。
///
/// - 死活確認が通っても `DetachedLifecycleUnsupported`（5）で止まる。段階 1 の都度起動では plugin が往復ごとに起動して
///   終わり、コマンドをまたいでコンテナを保てないため（4.4 の A。保持役は段階 2・#370）。
///   死活確認の期限は都度起動の既定（`OneShotTimeout`）のままで、新しい数値を持たない。
/// - peer 認証の拒否の記録先は、入口の直前に core の `open_peer_audit_relay` で作る中継（4.7）。作るのはこの経路に
///   来たときだけで、プロセスが単一スレッドのうちに限られる（macOS のこの経路は store を開く前に来るため、
///   cli のスレッドはまだ無い）。`--root` が無い・中継を作れないときは `Unavailable`（拒否は失敗として数え、固定の
///   1 行を出す。入口は止めない）。
/// - `PATH` 警告は入口が stderr へ先に書き、エラー行は呼び出し元が最後に書く。記録器の内容（入口と死活確認の
///   成否と内訳・一覧の読み込み・往復・peer 監査）は op ログの出力経路へ渡す（REPAIR-4）。
/// - 既知の挙動: 入口は開く前に runtime directory を解決・作成するため、`XDG_RUNTIME_DIR` が不正・基底が信頼できない
///   ときは検証を通っても `LaunchFailed`（9）になり、作った directory は残る。
#[cfg(feature = "plugin")]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn open_through_core(global: &GlobalArgs, discovery: DiscoveryOptions) -> TraitError {
    let sink = production_audit_sink(global);
    let peer_audit = open_peer_audit_relay(global.root.clone());
    let recorder = Arc::new(OpRecorder::new());
    let mut err = std::io::stderr();
    let opened = open_backend_runtime(
        BackendKind::Macos,
        BackendOpenOptions {
            discovery,
            warnings: &mut err,
            sink: &sink,
            peer_audit,
            recorder: Arc::clone(&recorder),
        },
    );
    let _ = err.flush();
    let error = finish_open(opened, &recorder);
    export_ops(&recorder, std::env::var_os(OP_LOG_ENV).as_deref());
    error
}

/// 開けたランタイムへ死活確認を 1 往復だけ送り、入口と死活確認の結果をエラーへ写す。下位経路の型で
/// 汎用にしてあるのは、偽の往復で配線（成功でも 5・期限切れ 7・違反 1・起動失敗 9）を固定するため。
/// 都度起動の子は往復の中で起動・回収され、ランタイムを捨てても残らない。
#[cfg(feature = "plugin")]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn finish_open<X: FrameExchange>(
    opened: Result<PluginContainerRuntime<X>, BackendOpenError>,
    recorder: &OpRecorder,
) -> TraitError {
    error_for_open(opened.and_then(|runtime| probe_backend_runtime(&runtime, recorder)))
}

/// 入口の結果からエラーへの写像。文言は [`failure_for_open`] の固定文言表から取り、発見の失敗だけはコードを
/// 走査の原因（権限 6・上限 5・その他 1）のまま保つ。
#[cfg(feature = "plugin")]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn error_for_open(opened: Result<(), BackendOpenError>) -> TraitError {
    let failure = failure_for_open(opened.map_err(|e| e.kind()));
    let code = match opened {
        Err(e) if failure == BackendFailure::DiscoveryFailed => e.code(),
        _ => failure.code(),
    };
    TraitError::new(code, failure.message())
}

/// core の入口と死活確認の結果から失敗の分類への写像。入口の文言は使わず、種別だけを本 module の
/// 固定文言表へ写す
/// （C2）。種別は `#[non_exhaustive]` ではないが、追加時は試験の全件表が落ちる。
///
/// `UnsupportedHost` は macOS では起きない（入口の対象外ホスト）が、写すなら [`BackendFailure::NoBackend`]。
#[cfg(feature = "plugin")]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn failure_for_open(opened: Result<(), BackendOpenErrorKind>) -> BackendFailure {
    use BackendOpenErrorKind as K;
    match opened {
        Ok(()) => BackendFailure::DetachedLifecycleUnsupported,
        Err(K::UnsupportedHost) => BackendFailure::NoBackend,
        Err(K::DiscoveryFailed) => BackendFailure::DiscoveryFailed,
        Err(K::NotInstalled) => BackendFailure::NotInstalled,
        Err(K::AllowlistUnavailable) => BackendFailure::AllowlistUntrustedOrMalformed,
        Err(K::AllowlistMissing) => BackendFailure::AllowlistMissing,
        Err(K::Untrusted) => BackendFailure::Untrusted,
        Err(K::TrustNotPerformed) => BackendFailure::TrustNotPerformedOnHost,
        Err(K::LaunchFailed) => BackendFailure::LaunchFailed,
        Err(K::TimedOut) => BackendFailure::TimedOut,
        Err(K::ProtocolViolation) => BackendFailure::ProtocolViolation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_container_core::audit_log::{AuditEvent, AuditLayer, AuditPid, AuditTimestamp};
    use fandhe_container_core::plugin_discovery::{
        PATH_WARNING_CODE, PluginDirKind, PluginSearchDir, discover_with_options,
    };
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    /// ERR-4: 監査 sink の作成失敗通知は level なしの固定スキーマ 1 行 1 JSON。
    #[test]
    fn err4_3122_audit_sink_unavailable_line() {
        use crate::json_lines_contract::{SHARED_MAX_LOG_LINE_BYTES, check_stream};
        let sink = UnavailableAuditSink(TraitError::new(ErrorCode::Internal, "a\nb"));
        let mut buf = Vec::new();
        sink.write_json_line(&mut buf).unwrap();
        let f = &check_stream(&buf, SHARED_MAX_LOG_LINE_BYTES).unwrap()[0];
        assert_eq!(f.event, "audit_sink_unavailable");
        assert_eq!(f.level, None);
        assert_eq!(f.keys_vec(), ["event", "code", "message"]);
        assert_eq!(
            f.str_of("message"),
            Some("audit record sink could not be created")
        );
    }

    /// 記録を集めるだけの sink（件数に上限を置く）。
    struct CollectSink(Mutex<Vec<AuditRecord>>);
    impl CollectSink {
        fn new() -> Self {
            Self(Mutex::new(Vec::new()))
        }
        fn records(&self) -> Vec<AuditRecord> {
            self.0.lock().map(|g| g.clone()).unwrap_or_default()
        }
    }
    impl AuditSink for CollectSink {
        fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
            let mut g = self
                .0
                .lock()
                .map_err(|_| TraitError::new(ErrorCode::Internal, "poisoned"))?;
            if g.len() >= 8 {
                return Err(TraitError::new(ErrorCode::Internal, "sink full"));
            }
            g.push(record.clone());
            Ok(())
        }
    }

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "fc-cli-pb-{tag}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).expect("tmp");
            Tmp(p)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// C2: 失敗の message は一時ディレクトリのパスも plugin 名も含まない（出力へ反射しない）。
    fn assert_no_path_or_name(e: &TraitError, tmp: &Tmp) {
        let dir = tmp.0.to_string_lossy();
        assert!(!e.message().contains(dir.as_ref()), "{}", e.message());
        assert!(!e.message().contains("fandhe-container-plugin"));
        assert!(!e.message().contains("macos"));
    }

    fn exe_name(name: &str) -> String {
        let suffix = if cfg!(windows) { ".exe" } else { "" };
        format!("fandhe-container-plugin-{name}{suffix}")
    }

    /// 一覧を 1 つも読まない（system・user とも無い = 全件拒否）。ファイルシステムに触れず OS に依らない。
    fn no_lists(r: &OpRecorder) -> Result<ScopedAllowlists, AllowlistLoadError> {
        ScopedAllowlists::load_in(Vec::new(), r)
    }

    /// 一覧を [`no_lists`] に固定した [`backend_failure`]。
    fn failure(
        backend: BackendPlugin,
        report: DiscoveryReport,
        sink: &dyn AuditSink,
    ) -> TraitError {
        backend_failure(backend, report, no_lists, &OpRecorder::new(), sink)
    }

    fn report_with(tmp: &Tmp, names: &[&str]) -> DiscoveryReport {
        for n in names {
            std::fs::write(tmp.0.join(exe_name(n)), b"stub").expect("write");
        }
        let dirs = [PluginSearchDir::new(PluginDirKind::System, tmp.0.clone())];
        discover_with_options(&dirs, None, &DiscoveryOptions::new()).expect("discover")
    }

    /// PLUG-4: 候補が無ければ FailedPrecondition（終了コード 5）。
    #[test]
    fn plug4_no_candidates_is_failed_precondition() {
        let tmp = Tmp::new("empty");
        let e = failure(
            BackendPlugin::Macos,
            report_with(&tmp, &[]),
            &CollectSink::new(),
        );
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(e.message(), MSG_NOT_INSTALLED);
    }

    /// PLUG-4: 別名の plugin だけがあっても期待名が無ければ FailedPrecondition。
    #[test]
    fn plug4_other_plugin_only_is_failed_precondition() {
        let tmp = Tmp::new("other");
        let e = failure(
            BackendPlugin::Windows,
            report_with(&tmp, &["other"]),
            &CollectSink::new(),
        );
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    }

    /// PLUG-11（Linux）: 一時ディレクトリは祖先（sticky の /tmp 等）が不適格なため拒否 = PermissionDenied。
    #[cfg(target_os = "linux")]
    #[test]
    fn plug11_untrusted_location_is_permission_denied() {
        let tmp = Tmp::new("untrusted");
        let e = failure(
            BackendPlugin::Macos,
            report_with(&tmp, &["macos"]),
            &CollectSink::new(),
        );
        assert_eq!(e.code(), ErrorCode::PermissionDenied);
        assert_eq!(e.message(), MSG_UNTRUSTED);
        assert_no_path_or_name(&e, &tmp);
    }

    /// 置き場を group/other 書き込み可（0777）にした決定的な拒否の fixture。
    #[cfg(target_os = "linux")]
    fn writable_dir_report(tag: &str) -> (Tmp, DiscoveryReport) {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = Tmp::new(tag);
        std::fs::set_permissions(&tmp.0, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        let report = report_with(&tmp, &["macos"]);
        (tmp, report)
    }

    /// SEC-4・PLUG-11（Linux）: 信頼性検証の拒否は層 `plugin_trust` の記録 1 件になり、理由は
    /// `group_or_other_writable`、パスは置き場かその祖先、`container_id` は付かない。CLI の失敗は記録の有無に依らない。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec4_2013_untrusted_rejection_is_recorded_once() {
        let (tmp, report) = writable_dir_report("audit-rec");
        let sink = CollectSink::new();
        let e = failure(BackendPlugin::Macos, report, &sink);
        assert_eq!(e.code(), ErrorCode::PermissionDenied);
        assert_eq!(e.message(), MSG_UNTRUSTED);
        assert_no_path_or_name(&e, &tmp);
        let recs = sink.records();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].layer(), AuditLayer::PluginTrust);
        assert_eq!(
            recs[0].reason().map(|r| r.as_str().to_string()).as_deref(),
            Some("group_or_other_writable")
        );
        let path = recs[0].path().expect("path");
        assert!(
            tmp.0.starts_with(path) || path.starts_with(&tmp.0),
            "{path:?}"
        );
        assert_eq!(recs[0].container_id(), None);
    }

    /// SEC-4（Linux）: 記録先を作れない sink（常に失敗）でも拒否は覆らず、コードと文言は記録できる sink と
    /// 完全に同じ。候補なしの失敗は検証に至らないので記録 0 件。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec4_2013_sink_failure_does_not_change_the_rejection() {
        let (_tmp, report) = writable_dir_report("audit-fail");
        let failing = UnavailableAuditSink(TraitError::new(ErrorCode::Internal, "x"));
        let e = failure(BackendPlugin::Macos, report, &failing);
        assert_eq!(e.code(), ErrorCode::PermissionDenied);
        assert_eq!(e.message(), MSG_UNTRUSTED);

        let tmp = Tmp::new("audit-none");
        let sink = CollectSink::new();
        let e = failure(BackendPlugin::Macos, report_with(&tmp, &[]), &sink);
        assert_eq!(e.message(), MSG_NOT_INSTALLED);
        assert!(sink.records().is_empty());
    }

    /// SEC-4・REPAIR-4: 記録先の作成失敗は、機械可読な固定スキーマ 1 行で通知される（パスを含めない）。
    #[test]
    fn sec4_2013_unavailable_audit_sink_notice_is_structured() {
        let sink = UnavailableAuditSink(TraitError::new(ErrorCode::Unimplemented, "/secret/path"));
        let mut buf = Vec::new();
        sink.write_json_line(&mut buf).expect("write");
        assert_eq!(
            String::from_utf8(buf).expect("utf8"),
            "{\"event\":\"audit_sink_unavailable\",\"code\":\"UNIMPLEMENTED\",\"message\":\"audit record sink could not be created\"}\n"
        );
    }

    /// REPAIR-5・SEC-4: 通知の出力先が永久に詰まっていても、`notify_bounded` は期限内に戻る。
    #[test]
    fn repair5_2013_blocked_notice_output_does_not_hang() {
        struct Blocked;
        impl Write for Blocked {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                loop {
                    std::thread::park();
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let sink = UnavailableAuditSink(TraitError::new(ErrorCode::Unimplemented, "x"));
        let start = std::time::Instant::now();
        sink.notify_bounded(Box::new(Blocked), std::time::Duration::from_millis(100));
        let elapsed = start.elapsed();
        assert!(elapsed < std::time::Duration::from_secs(5), "{elapsed:?}");
        assert!(
            elapsed >= std::time::Duration::from_millis(100),
            "{elapsed:?}"
        );
    }

    /// SEC-4: 記録先を作れなかったときの sink は、`record` が保持した `TraitError` を常にそのまま返す。
    #[test]
    fn sec4_2013_unavailable_audit_sink_keeps_its_error() {
        let want = TraitError::new(ErrorCode::Unimplemented, "no store");
        let sink = UnavailableAuditSink(want.clone());
        let rec = AuditRecord::new(
            AuditTimestamp::from_unix_duration(std::time::Duration::from_secs(1)),
            AuditPid::new(1).expect("pid"),
            AuditEvent::Mount {
                path: None,
                reason: None,
            },
        );
        assert_eq!(sink.record(&rec), Err(want));
    }

    /// 書いたバイト列を共有する出力先（縮退の表示の照合用）。
    #[derive(Clone, Default)]
    struct SharedOut(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedOut {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("out").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn mount_record() -> AuditRecord {
        AuditRecord::new(
            AuditTimestamp::from_unix_duration(std::time::Duration::from_secs(1)),
            AuditPid::new(1).expect("pid"),
            AuditEvent::Mount {
                path: None,
                reason: None,
            },
        )
    }

    /// SEC-4・#2430 の D4: 縮退の表示は #2027 の語彙（`core.audit`・`degraded`）の固定の 1 行。
    #[test]
    fn sec4_4943_host_audit_gap_lines_are_fixed() {
        assert_eq!(
            HostAuditGap::NoSink.line(),
            r#"{"component":"core.audit","operation":"audit_record","outcome":"degraded","reason":"no_audit_sink_on_host"}"#
        );
        assert_eq!(
            HostAuditGap::NoFallback.line(),
            r#"{"component":"core.audit","operation":"audit_record","outcome":"degraded","reason":"no_audit_fallback_on_host"}"#
        );
    }

    /// SEC-4・#2430 の D4: 記録が失敗したときだけ縮退の 1 行を出し、失敗はそのまま返す（拒否・記録の成否を変えない）。
    #[test]
    fn sec4_4943_host_audit_sink_notices_only_on_failure() {
        let ok = HostAuditSink::File(Box::new(CollectSink::new()));
        let out = SharedOut::default();
        assert_eq!(
            ok.record_with_notice(&mount_record(), Box::new(out.clone()), far_deadline()),
            Ok(())
        );
        assert!(out.0.lock().expect("out").is_empty());

        let failing = HostAuditSink::File(Box::new(DeadlineSink::default()));
        let out = SharedOut::default();
        assert_eq!(
            failing.record_with_notice(&mount_record(), Box::new(out.clone()), far_deadline()),
            Err(DeadlineSink::error())
        );
        let text = String::from_utf8(out.0.lock().expect("out").clone()).expect("utf8");
        assert_eq!(text, format!("{}\n", HostAuditGap::NoFallback.line()));
    }

    /// SEC-4・REPAIR-5・ERR-1: 記録先を作れないときは、作成失敗の行と縮退の行を同じ出力へ 1 回の書き込みで出す
    /// （2 回待たない。2 行の順序は固定）。
    #[test]
    fn sec4_4943_no_sink_notice_is_one_write() {
        let want = TraitError::new(ErrorCode::FailedPrecondition, "no store");
        let sink = HostAuditSink::NoSink(UnavailableAuditSink(want.clone()));
        let out = SharedOut::default();
        assert_eq!(
            sink.record_with_notice(&mount_record(), Box::new(out.clone()), far_deadline()),
            Err(want)
        );
        let text = String::from_utf8(out.0.lock().expect("out").clone()).expect("utf8");
        assert_eq!(
            text,
            format!(
                "{{\"event\":\"audit_sink_unavailable\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"audit record sink could not be created\"}}\n{}\n",
                HostAuditGap::NoSink.line()
            )
        );
    }

    /// REPAIR-5: 監査ファイルの記録は呼び出し元の絶対期限をそのまま受け取る（通知と同じ期限を共有する）。
    #[test]
    fn repair5_4943_file_record_gets_the_callers_deadline() {
        let inner = DeadlineSink::default();
        let sink = HostAuditSink::File(Box::new(inner.clone()));
        let deadline = far_deadline();
        let _ = sink.record_with_notice(&mount_record(), Box::new(SharedOut::default()), deadline);
        assert_eq!(*inner.seen.lock().expect("seen"), Some(deadline));
    }

    /// REPAIR-5: 期限が尽きていれば通知の書き込みスレッドを作らない（出力は同期で手放される）。
    #[test]
    fn repair5_4943_expired_deadline_starts_no_notice_writer() {
        let out = HeldBlocked::default();
        let sink = HostAuditSink::File(Box::new(DeadlineSink::default()));
        let _ = sink.record_with_notice(&mount_record(), Box::new(out.clone()), Instant::now());
        assert_eq!(Arc::strong_count(&out.0), 1);
    }

    /// REPAIR-5: 出力が詰まっていても、記録と通知は合わせて 1 つの期限の内に戻り、書き込みスレッドは 1 本だけ。
    #[test]
    fn repair5_4943_blocked_notice_returns_within_one_deadline() {
        let out = HeldBlocked::default();
        let sink = HostAuditSink::NoSink(UnavailableAuditSink(TraitError::new(
            ErrorCode::FailedPrecondition,
            "x",
        )));
        let start = Instant::now();
        let _ = sink.record_with_notice(
            &mount_record(),
            Box::new(out.clone()),
            start + std::time::Duration::from_millis(100),
        );
        let elapsed = start.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(100),
            "{elapsed:?}"
        );
        assert!(elapsed < std::time::Duration::from_secs(5), "{elapsed:?}");
        assert_eq!(Arc::strong_count(&out.0), 2);
    }

    /// 十分先の絶対期限（試験が待ちで止まらないための値）。
    fn far_deadline() -> Instant {
        Instant::now() + std::time::Duration::from_secs(30)
    }

    /// `record_until` に渡された期限を覚えて失敗する sink。
    #[derive(Clone, Default)]
    struct DeadlineSink {
        seen: Arc<Mutex<Option<Instant>>>,
    }
    impl DeadlineSink {
        fn error() -> TraitError {
            TraitError::new(ErrorCode::Internal, "write failed")
        }
    }
    impl AuditSink for DeadlineSink {
        fn record(&self, _record: &AuditRecord) -> Result<(), TraitError> {
            Err(Self::error())
        }
        fn record_until(&self, _record: &AuditRecord, deadline: Instant) -> Result<(), TraitError> {
            *self.seen.lock().expect("seen") = Some(deadline);
            Err(Self::error())
        }
    }
    /// 書き込みで永久に止まる出力。複製の数（`Arc` の参照数）で、書き込みスレッドが出力を持っているかを見る。
    #[derive(Clone, Default)]
    struct HeldBlocked(Arc<()>);
    impl Write for HeldBlocked {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            loop {
                std::thread::park();
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// SEC-4・PLUG-11・#2430 の D1（W-C）: Windows ホストの本番の記録先は `--root` の有無によらず作れず、記録は
    /// `FailedPrecondition` で失敗する（`SinkFailed`）。拒否 `TrustNotPerformedOnHost` は覆らない。
    #[cfg(windows)]
    #[test]
    fn sec4_4943_windows_host_has_no_audit_sink() {
        let tmp = Tmp::new("windows-no-sink");
        for root in [None, Some(tmp.0.clone())] {
            let global = GlobalArgs {
                root,
                ..GlobalArgs::default()
            };
            let sink = production_audit_sink(&global);
            assert_eq!(sink.gap(), HostAuditGap::NoSink);
            let e = sink
                .record_with_notice(
                    &mount_record(),
                    Box::new(SharedOut::default()),
                    far_deadline(),
                )
                .expect_err("no audit sink on a Windows host");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            let e = failure(BackendPlugin::Macos, report_with(&tmp, &["macos"]), &sink);
            assert_eq!(e.code(), ErrorCode::Unimplemented);
            assert_eq!(e.message(), MSG_TRUST_NOT_PERFORMED_ON_HOST);
        }
    }

    /// SEC-4・#2430 の D2（N-0）: macOS は `--root` が無ければ記録先を作れない。作れたときの縮退の理由は代替経路なし。
    #[cfg(target_os = "macos")]
    #[test]
    fn sec4_4943_macos_audit_sink_gap() {
        let sink = production_audit_sink(&GlobalArgs::default());
        assert_eq!(sink.gap(), HostAuditGap::NoSink);
        assert!(
            sink.record_with_notice(
                &mount_record(),
                Box::new(SharedOut::default()),
                far_deadline()
            )
            .is_err()
        );
        let tmp = Tmp::new("macos-sink");
        let sink = production_audit_sink(&GlobalArgs {
            root: Some(tmp.0.join("state")),
            ..GlobalArgs::default()
        });
        assert_eq!(sink.gap(), HostAuditGap::NoFallback);
    }

    /// PLUG-11（Windows 等。Linux・macOS 以外）: ホストでは信頼性検証をしないため Unimplemented（fail-closed）。
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn plug11_windows_trust_not_performed_on_host() {
        let tmp = Tmp::new("unsupported");
        let sink = CollectSink::new();
        let e = failure(BackendPlugin::Macos, report_with(&tmp, &["macos"]), &sink);
        assert_eq!(e.code(), ErrorCode::Unimplemented);
        assert_eq!(e.message(), MSG_TRUST_NOT_PERFORMED_ON_HOST);
        assert_no_path_or_name(&e, &tmp);
        // 拒否 `unsupported` も記録を試みる（SEC-4）。
        let recs = sink.records();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].layer(), AuditLayer::PluginTrust);
        assert_eq!(
            recs[0].reason().map(|r| r.as_str().to_string()).as_deref(),
            Some("unsupported")
        );
    }

    /// PLUG-11・MAC-1（macOS）: 検証は実装済みで、`temp_dir()`（`/var/...`。`/var` は symlink）配下の
    /// 候補は祖先の symlink として拒否され、Untrusted / PermissionDenied になる。パス・名前は出力へ反射しない。
    #[cfg(target_os = "macos")]
    #[test]
    fn plug11_macos_symlinked_ancestor_is_untrusted() {
        let tmp = Tmp::new("macos-untrusted");
        let sink = CollectSink::new();
        let e = failure(BackendPlugin::Macos, report_with(&tmp, &["macos"]), &sink);
        assert_eq!(e.code(), ErrorCode::PermissionDenied);
        assert_eq!(e.message(), MSG_UNTRUSTED);
        assert_no_path_or_name(&e, &tmp);
        let recs = sink.records();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].layer(), AuditLayer::PluginTrust);
        assert_eq!(
            recs[0].reason().map(|r| r.as_str().to_string()).as_deref(),
            Some("not_directory")
        );
    }

    /// PLUG-11: PATH opt-in の候補は警告 1 行ずつ出て、登録前に除かれる（名前が一致しても未導入。検証もしない）。
    #[test]
    fn plug11_path_candidates_warn_and_are_not_adopted() {
        let tmp = Tmp::new("path");
        std::fs::write(tmp.0.join(exe_name("macos")), b"stub").expect("write");
        std::fs::write(tmp.0.join(exe_name("windows")), b"stub").expect("write");
        let opts = DiscoveryOptions::new().with_path_search(PathSearchPolicy::Enabled);
        let report = discover_with_options(&[], Some(tmp.0.as_os_str()), &opts).expect("discover");
        let mut out = Vec::new();
        write_path_warnings(&report, &mut out).expect("warn");
        let text = String::from_utf8(out).expect("utf8");
        assert_eq!(text.lines().count(), 2);
        assert!(text.lines().all(|l| l.contains(PATH_WARNING_CODE)));
        assert!(
            text.lines()
                .all(|l| l.starts_with("{\"level\":\"warn\",\"event\":\"plugin_path_candidate\","))
        );
        // A1: 発見の報告には PATH 由来の候補が 2 件あるが、登録前に除かれる。
        let origins: Vec<_> = report
            .candidates()
            .iter()
            .map(|c| (c.name(), c.origin()))
            .collect();
        assert_eq!(
            origins,
            [
                ("macos", PluginDirKind::Path),
                ("windows", PluginDirKind::Path)
            ]
        );
        assert_eq!(report.registry_without_path().expect("registry").len(), 0);
        // 名前が一致しても未導入（FailedPrecondition）で、検証をしないので監査も 0 件。どの OS でも同じ。
        let sink = CollectSink::new();
        let e = failure(BackendPlugin::Macos, report, &sink);
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(e.message(), MSG_NOT_INSTALLED);
        assert_no_path_or_name(&e, &tmp);
        assert_eq!(sink.records().len(), 0);
    }

    /// CLI-1: ホスト OS ごとのバックエンド選択。
    #[test]
    fn cli1_host_backend_per_os() {
        let expected = if cfg!(target_os = "macos") {
            Some(BackendPlugin::Macos)
        } else if cfg!(windows) {
            Some(BackendPlugin::Windows)
        } else {
            None
        };
        assert_eq!(host_backend(), expected);
        assert_eq!(BackendPlugin::Macos.name(), "macos");
        assert_eq!(BackendPlugin::Windows.name(), "windows");
    }

    /// CLI-1・ERR-2: 不正な `--root`（相対パス・`..`）は plugin 解決より先に INVALID_ARGUMENT で拒否される。
    #[test]
    fn err2_unavailable_rejects_invalid_root_first() {
        for root in ["rel/root", "../x"] {
            let global = GlobalArgs {
                root: Some(PathBuf::from(root)),
                ..GlobalArgs::default()
            };
            let e = unavailable(&global);
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "root={root}");
        }
    }

    /// PLUG-11: 拒否の種別から分類への写像を具体値で固定する（3 OS で走る。拡張 ACL は macOS の拒否で `Untrusted`）。
    #[test]
    fn plug11_trust_kind_mapping_is_exact() {
        use PluginTrustErrorKind as K;
        let table = [
            (K::UntrustedOwner, BackendFailure::Untrusted),
            (K::GroupOrOtherWritable, BackendFailure::Untrusted),
            (K::ExtendedAcl, BackendFailure::Untrusted),
            (K::NotRegularFile, BackendFailure::Untrusted),
            (K::NotDirectory, BackendFailure::Untrusted),
            (K::InvalidPath, BackendFailure::Untrusted),
            (K::Io, BackendFailure::Untrusted),
            // 消えた候補は `Io` と同じく拒否する。一覧が無いことは `failure_for_verification` が分ける。
            (K::NotFound, BackendFailure::Untrusted),
            (K::SymlinkLoop, BackendFailure::Untrusted),
            (K::Unsupported, BackendFailure::TrustNotPerformedOnHost),
            (K::HashMismatch, BackendFailure::Untrusted),
            (K::TooLarge, BackendFailure::Untrusted),
            (
                K::VerificationMethodNotImplemented,
                BackendFailure::Untrusted,
            ),
        ];
        for (kind, want) in table {
            assert_eq!(failure_for_trust_kind(kind), want, "{kind:?}");
        }
    }

    /// 固定文言は引用符・バックスラッシュ・制御文字を含まない（出力への反射・エスケープ不要）。
    /// パス・plugin 名・行番号も含まない（C2）。
    #[test]
    fn fixed_messages_need_no_escaping() {
        for k in BackendFailure::ALL {
            let m = k.message();
            assert!(!m.contains(['"', '\\', '/']), "{m}");
            assert!(
                !m.chars().any(|c| c.is_control() || c.is_ascii_digit()),
                "{m}"
            );
            for word in ["macos", "windows", "fandhe-container-plugin", "sha256sums"] {
                assert!(!m.contains(word), "{m}");
            }
        }
    }

    /// PLUG-11・ERR-2: 一覧用の 2 値の終了コード（無い = 5・信頼できない / 不正 = 6）。
    #[test]
    fn plug11_4697_allowlist_failures_exit_codes() {
        for (k, want) in [
            (BackendFailure::AllowlistMissing, 5),
            (BackendFailure::AllowlistUntrustedOrMalformed, 6),
        ] {
            let e = crate::error::CliError::new(k.code(), k.message());
            assert_eq!(e.exit_code().get(), want, "{k:?}");
        }
    }

    /// PLUG-11: 一覧の読み込みの失敗のコードから分類への写像。
    #[test]
    fn plug11_4697_allowlist_error_mapping_is_exact() {
        use BackendFailure as F;
        for (code, want) in [
            (ErrorCode::Unimplemented, F::TrustNotPerformedOnHost),
            (
                ErrorCode::PermissionDenied,
                F::AllowlistUntrustedOrMalformed,
            ),
            (ErrorCode::InvalidArgument, F::AllowlistUntrustedOrMalformed),
            (ErrorCode::Internal, F::AllowlistUntrustedOrMalformed),
            (
                ErrorCode::FailedPrecondition,
                F::AllowlistUntrustedOrMalformed,
            ),
        ] {
            assert_eq!(failure_for_allowlist_error(code), want, "{code:?}");
        }
    }

    /// PLUG-11: 照合の結果とスコープの一覧から分類への写像。`HashMismatch` だけが
    /// 一覧の有無で分かれ、所有者・モード等の拒否は一覧が無くてもその種別のまま。
    #[test]
    fn plug11_4697_verification_mapping_is_exact() {
        use BackendFailure as F;
        use PluginTrustErrorKind as K;
        let missing = LoadedAllowlist::Missing;
        let present = LoadedAllowlist::Present(Default::default());
        let table = [
            (Ok(()), Some(&missing), F::NotInvokable),
            (Ok(()), Some(&present), F::NotInvokable),
            (Err(K::HashMismatch), Some(&missing), F::AllowlistMissing),
            (Err(K::HashMismatch), Some(&present), F::Untrusted),
            // PATH のスコープ（一覧を持たない）は登録前に除かれるが、来ても無いとは言わない。
            (Err(K::HashMismatch), None, F::Untrusted),
            (Err(K::UntrustedOwner), Some(&missing), F::Untrusted),
            (Err(K::GroupOrOtherWritable), Some(&missing), F::Untrusted),
            (Err(K::ExtendedAcl), Some(&missing), F::Untrusted),
            (
                Err(K::Unsupported),
                Some(&missing),
                F::TrustNotPerformedOnHost,
            ),
        ];
        for (verified, list, want) in table {
            assert_eq!(
                failure_for_verification(verified, list),
                want,
                "{verified:?} {list:?}"
            );
        }
    }

    /// PLUG-11: core の入口と死活確認の結果から失敗の分類への写像を全種別で固定する。死活確認まで通ったら
    /// `DetachedLifecycleUnsupported`（設計 4.4 の A）。一覧の 2 値は I5 の分類のまま。
    #[cfg(feature = "plugin")]
    #[test]
    fn plug11_4705_open_result_mapping_is_exact() {
        use BackendFailure as F;
        use BackendOpenErrorKind as K;
        let table = [
            (K::UnsupportedHost, F::NoBackend),
            (K::DiscoveryFailed, F::DiscoveryFailed),
            (K::NotInstalled, F::NotInstalled),
            (K::AllowlistUnavailable, F::AllowlistUntrustedOrMalformed),
            (K::AllowlistMissing, F::AllowlistMissing),
            (K::Untrusted, F::Untrusted),
            (K::TrustNotPerformed, F::TrustNotPerformedOnHost),
            (K::LaunchFailed, F::LaunchFailed),
            (K::TimedOut, F::TimedOut),
            (K::ProtocolViolation, F::ProtocolViolation),
        ];
        assert_eq!(table.len(), K::ALL.len());
        for (kind, want) in table {
            assert_eq!(failure_for_open(Err(kind)), want, "{kind:?}");
        }
        assert_eq!(failure_for_open(Ok(())), F::DetachedLifecycleUnsupported);
        // 発見の失敗は走査のコードを保ち、文言は固定。逆引きも同じ種別に戻る。他の種別は表のコード。
        for code in DISCOVERY_CODES {
            let e = error_for_open(Err(BackendOpenError::discovery_failed(code)));
            assert_eq!(e.code(), code);
            assert_eq!(e.message(), "platform backend plugin discovery failed");
            assert_eq!(BackendFailure::classify(&e), Some(F::DiscoveryFailed));
        }
        for kind in K::ALL.iter().filter(|k| **k != K::DiscoveryFailed) {
            let want = failure_for_open(Err(*kind));
            let e = error_for_open(Err(BackendOpenError::from(*kind)));
            assert_eq!(
                (e.code(), e.message()),
                (want.code(), want.message()),
                "{kind:?}"
            );
        }
        let e = error_for_open(Ok(()));
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        // 終了コード: 死活確認まで通ったら 5、起動できなければ 9、期限切れは 7、違反と発見の失敗は 1。
        for (f, exit) in [
            (F::DetachedLifecycleUnsupported, 5),
            (F::LaunchFailed, 9),
            (F::TimedOut, 7),
            (F::ProtocolViolation, 1),
            (F::DiscoveryFailed, 1),
        ] {
            let e = crate::error::CliError::new(f.code(), f.message());
            assert_eq!(e.exit_code().get(), exit, "{f:?}");
        }
    }

    /// PLUG-11・REPAIR-5: 開けた後の死活確認の配線を偽の往復で固定する。応答があっても 5（都度起動で
    /// コンテナが残らないため）、期限切れ 7、違反 1、起動失敗 9。開けなければ往復しない。
    #[cfg(feature = "plugin")]
    #[test]
    fn plug11_4705_finish_open_probes_once_and_maps_exit_codes() {
        use fandhe_container_core::plugin_backend::RuntimeRpcSession;
        use fandhe_container_plugin::{
            ControlMessage, Frame, PluginError, PluginErrorCode, RuntimeRequest, RuntimeResponse,
            decode_message, encode_message,
        };

        /// 1 往復だけ答える偽の下位経路。`Ok` は pong、`Err` は下位経路の失敗。
        struct Fake(Option<Result<(), PluginErrorCode>>);
        impl FrameExchange for Fake {
            fn exchange(&mut self, request: &Frame) -> Result<Frame, PluginError> {
                let Ok(ControlMessage::Request { id, body }) =
                    decode_message::<RuntimeRequest>(request)
                else {
                    panic!("not a request");
                };
                assert!(matches!(body, RuntimeRequest::Ping));
                match self.0.take().expect("one exchange only") {
                    Ok(()) => Ok(encode_message(&ControlMessage::Response {
                        id,
                        body: RuntimeResponse::Pong,
                    })
                    .unwrap()),
                    Err(code) => Err(PluginError::new(code, "x")),
                }
            }
        }
        let run = |reply| {
            let session = RuntimeRpcSession::new(Fake(Some(reply)), Arc::new(OpRecorder::new()));
            let e = finish_open(Ok(PluginContainerRuntime::new(session)), &OpRecorder::new());
            crate::error::CliError::new(e.code(), e.message())
                .exit_code()
                .get()
        };
        assert_eq!(run(Ok(())), 5);
        assert_eq!(run(Err(PluginErrorCode::Timeout)), 7);
        assert_eq!(run(Err(PluginErrorCode::DataLoss)), 1);
        assert_eq!(run(Err(PluginErrorCode::Unavailable)), 9);
        let e = finish_open::<Fake>(
            Err(BackendOpenError::from(BackendOpenErrorKind::NotInstalled)),
            &OpRecorder::new(),
        );
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    }

    /// C1・REPAIR-12: 失敗種別ごとのコードと文言を具体値で固定する。
    #[test]
    fn c1_backend_failure_table_is_exact() {
        let table = [
            (
                BackendFailure::NotInstalled,
                ErrorCode::FailedPrecondition,
                "platform backend plugin is not installed",
            ),
            (
                BackendFailure::TrustNotPerformedOnHost,
                ErrorCode::Unimplemented,
                "plugin trust verification is not performed on this host",
            ),
            (
                BackendFailure::Untrusted,
                ErrorCode::PermissionDenied,
                "platform backend plugin failed trust verification",
            ),
            (
                BackendFailure::AllowlistMissing,
                ErrorCode::FailedPrecondition,
                "plugin hash allowlist is missing",
            ),
            (
                BackendFailure::AllowlistUntrustedOrMalformed,
                ErrorCode::PermissionDenied,
                "plugin hash allowlist is untrusted or malformed",
            ),
            (
                BackendFailure::DiscoveryFailed,
                ErrorCode::Internal,
                "platform backend plugin discovery failed",
            ),
            (
                BackendFailure::LaunchFailed,
                ErrorCode::Unavailable,
                "platform backend plugin could not be launched",
            ),
            (
                BackendFailure::TimedOut,
                ErrorCode::Timeout,
                "platform backend plugin did not respond in time",
            ),
            (
                BackendFailure::ProtocolViolation,
                ErrorCode::Internal,
                "platform backend plugin violated the protocol",
            ),
            (
                BackendFailure::DetachedLifecycleUnsupported,
                ErrorCode::FailedPrecondition,
                "platform backend plugin cannot keep containers across commands",
            ),
            (
                BackendFailure::NotInvokable,
                ErrorCode::Unimplemented,
                "plugin backend invocation is not implemented",
            ),
            (
                BackendFailure::NoBackend,
                ErrorCode::Unimplemented,
                "no platform backend plugin exists for this platform",
            ),
        ];
        assert_eq!(table.len(), BackendFailure::ALL.len());
        for (k, code, msg) in table {
            assert_eq!(k.code(), code);
            assert_eq!(k.message(), msg);
        }
    }

    /// C1: 表の逆引きは文言の完全一致と種別が受けるコード（発見の失敗だけは走査の 3 コード）のみ。
    /// 任意の文言・別コードは `None`（出力へ素通ししない）。
    #[test]
    fn c1_classify_round_trips_and_rejects_others() {
        for k in BackendFailure::ALL {
            assert_eq!(BackendFailure::classify(&k.into_error()), Some(k));
        }
        for e in [
            TraitError::new(ErrorCode::FailedPrecondition, "failed precondition"),
            TraitError::new(
                ErrorCode::Unimplemented,
                "platform backend plugin is not installed",
            ),
            TraitError::new(ErrorCode::FailedPrecondition, "detail"),
            // 発見の失敗の文言でも、走査のコード以外は逆引きしない。
            TraitError::new(
                ErrorCode::Unavailable,
                "platform backend plugin discovery failed",
            ),
            // 表から消えた文言は逆引きされない。
            TraitError::new(
                ErrorCode::Unimplemented,
                "plugin trust verification is not implemented on this platform",
            ),
        ] {
            assert_eq!(BackendFailure::classify(&e), None);
        }
    }

    /// C1: 文言は互いに異なり、汎用文言（`failure_message`）とも一致しない。
    #[test]
    fn c1_backend_messages_are_distinct() {
        let msgs: Vec<&str> = BackendFailure::ALL.iter().map(|k| k.message()).collect();
        for (i, a) in msgs.iter().enumerate() {
            for b in &msgs[i + 1..] {
                assert_ne!(a, b);
            }
            for k in BackendFailure::ALL {
                assert_ne!(*a, crate::commands::failure_message(k.code()));
            }
        }
    }

    /// 一覧と候補を置く隔離した探索先（system・user の 2 つ）。起点は信頼できる場所に置き、ホームの ACL に
    /// 依らない（Linux は `$HOME`、macOS は正規化した `temp_dir()`。core の `plugin_allowlist_load` と同じ）。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    struct ScopeFixture(PathBuf);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl ScopeFixture {
        fn new(tag: &str) -> Self {
            #[cfg(target_os = "linux")]
            let base = PathBuf::from(std::env::var_os("HOME").expect("HOME must be set"));
            #[cfg(target_os = "macos")]
            let base = std::fs::canonicalize(std::env::temp_dir()).expect("canonicalize temp_dir");
            fandhe_container_core::plugin_trust::verify_plugin_dir(&base)
                .unwrap_or_else(|e| panic!("fixture base is not trusted: {:?}", e.kind()));
            let root = base.join(format!(
                "fc-cli-pb-scope-{tag}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&root);
            for d in [&root, &root.join("system"), &root.join("user")] {
                std::fs::create_dir_all(d).expect("mkdir");
                Self::chmod(d, 0o755);
            }
            Self(root)
        }
        fn chmod(p: &std::path::Path, mode: u32) {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).expect("chmod");
        }
        fn dir(&self, scope: &str) -> PathBuf {
            self.0.join(scope)
        }
        fn search_dirs(&self) -> Vec<PluginSearchDir> {
            vec![
                PluginSearchDir::new(PluginDirKind::System, self.dir("system")),
                PluginSearchDir::new(PluginDirKind::User, self.dir("user")),
            ]
        }
        /// `scope` の探索先へ一覧を `mode` で書く。
        fn write_list(&self, scope: &str, body: &str, mode: u32) {
            let f = self.dir(scope).join("allowed-sha256sums");
            std::fs::write(&f, body).expect("write list");
            Self::chmod(&f, mode);
        }
        /// user の探索先へ macOS の backend の候補（中身 `stub`・0o755）を置いて発見する。
        fn report(&self) -> DiscoveryReport {
            let exe = self.dir("user").join(exe_name("macos"));
            std::fs::write(&exe, b"stub").expect("write candidate");
            Self::chmod(&exe, 0o755);
            discover_with_options(&self.search_dirs(), None, &DiscoveryOptions::new())
                .expect("discover")
        }
        /// 発見 → 本番と同じ `backend_failure`（一覧は本フィクスチャの探索先）→ CLI の構造化エラーの順に通し、
        /// 終了コード・stderr の 1 行・監査の件数・一覧の読み込みの記録件数を返す。
        fn run(&self) -> (u8, String, usize, u64) {
            let sink = CollectSink::new();
            let recorder = OpRecorder::new();
            let dirs = self.search_dirs();
            let e = backend_failure(
                BackendPlugin::Macos,
                self.report(),
                |r| ScopedAllowlists::load_in(dirs, r),
                &recorder,
                &sink,
            );
            let dir = self.0.to_string_lossy();
            assert!(!e.message().contains(dir.as_ref()), "{}", e.message());
            let cli = crate::error::CliError::from(e);
            let loads = recorder
                .snapshot_op(
                    &fandhe_container_core::observability::OpName::new("plugin_allowlist_load")
                        .expect("op name"),
                )
                .map_or(0, |s| s.total());
            (
                cli.exit_code().get(),
                cli.to_json_line(),
                sink.records().len(),
                loads,
            )
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl Drop for ScopeFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn cli_line(code: &str, message: &str) -> String {
        format!(r#"{{"level":"error","event":"cli_error","code":"{code}","message":"{message}"}}"#)
            + "\n"
    }

    /// sha256("stub")。[`ScopeFixture::report`] の候補の中身のハッシュ。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    const STUB_SHA256: &str = "725c546b990dd1b41f3d5791b37c3c0edcb1f08cf150bdae32a73dfd166e02d7";

    /// PLUG-11・ERR-2・REPAIR-4: 隔離した一覧と候補で、一覧の欠落・ハッシュの一致 / 不一致・他スコープの
    /// 一覧だけにある場合が、`backend_failure` を経て CLI の終了コードと構造化エラーの 1 行になる。
    /// 一覧は呼び出しごとに system・user の 2 つを読み、記録器へ 2 件残る（読み込みの記録）。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn plug11_4697_allowlist_reaches_cli_output() {
        let mismatch = "0".repeat(64);
        let cases = [
            (
                "missing",
                None,
                None,
                5,
                "FAILED_PRECONDITION",
                "plugin hash allowlist is missing",
                1,
            ),
            (
                "match",
                None,
                Some(STUB_SHA256),
                8,
                "UNIMPLEMENTED",
                "plugin backend invocation is not implemented",
                0,
            ),
            (
                "mismatch",
                None,
                Some(mismatch.as_str()),
                6,
                "PERMISSION_DENIED",
                MSG_UNTRUSTED,
                1,
            ),
            // system の一覧にだけあっても user の候補は通らない（自分のスコープの一覧だけで照合）。
            (
                "system-only",
                Some(STUB_SHA256),
                None,
                5,
                "FAILED_PRECONDITION",
                "plugin hash allowlist is missing",
                1,
            ),
        ];
        for (tag, system, user, exit, code, message, audits) in cases {
            let f = ScopeFixture::new(tag);
            if let Some(h) = system {
                f.write_list("system", &format!("{h}  macos\n"), 0o644);
            }
            if let Some(h) = user {
                f.write_list("user", &format!("{h}  macos\n"), 0o644);
            }
            assert_eq!(f.run(), (exit, cli_line(code, message), audits, 2), "{tag}");
        }
    }

    /// PLUG-11・ERR-2: 一覧の読み込みの失敗（構文エラー・group 書き込み可）は
    /// 照合へ進まず（監査 0 件）、終了コード 6 と固定文言の 1 行になる。message にパスを含まない。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn plug11_4697_allowlist_load_failure_reaches_cli_output() {
        for (tag, body, mode) in [
            ("malformed", "not-a-hash\n".to_owned(), 0o644),
            ("writable", format!("{STUB_SHA256}\n"), 0o664),
        ] {
            let f = ScopeFixture::new(tag);
            f.write_list("user", &body, mode);
            let (exit, line, audits, loads) = f.run();
            assert_eq!(exit, 6, "{tag}");
            assert_eq!(
                line,
                cli_line(
                    "PERMISSION_DENIED",
                    "plugin hash allowlist is untrusted or malformed"
                ),
                "{tag}"
            );
            assert_eq!(audits, 0, "{tag}");
            assert_eq!(loads, 2, "{tag}");
        }
    }
}

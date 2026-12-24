//! 発見 → 検証 → 起動 → proxy をまとめた 1 本の入口（W4。PLUG-1・PLUG-11・PLUG-12・SEC-4・REPAIR-4・REPAIR-5）。
//!
//! 設計は docs/design/plugin-backend-wiring.md 4.1・4.2・4.5・4.6・4.8・4.9。呼び出し元は cli の
//! `plugin_backend`（macOS）。順序は
//! 発見 → `PATH` 由来の除外 → レジストリ → 許可済みハッシュ一覧の読み込み → 所有者・モード・ハッシュの検証
//! （拒否は監査へ 1 件）→ 保持 fd からの起動対象（`HashVerifiedPluginFile::into_launch_target`。パスを
//! 開き直さない）→ `PluginSession::start` → [`PluginContainerRuntime`]。
//!
//! - 失敗は [`BackendOpenError`] の閉じた種別と固定文言だけで返し、パス・plugin 名・plugin 由来の文字列を
//!   含めない。信頼性検証の拒否の詳細は監査の記録（`sink`）にだけ載る
//! - 期限は新しい数値を持たない。都度起動・常駐とも plugin crate の既定（`PluginMode::one_shot` /
//!   `PluginMode::resident`）の入れ子のまま
//! - 環境変数は追加しない（`HOME` / `TMPDIR` は W13 の実機確認で反映）。起動引数は呼び出し側の [`BackendLaunchArgs`]
//!
//! 起動モードは入口で分ける: cli の [`open_backend_runtime`] は都度起動（設計 4.4 の段階 1）、macOS の
//! VM 保持役の [`open_backend_resident`] は常駐（MAC-4・docs/design/macos-shared-vm.md 項目 1）。
//!
//! 対象のホストは macOS と Linux。Windows とその他は発見もせず [`BackendOpenErrorKind::UnsupportedHost`]
//! を返す（4.9）。Linux は本番の呼び出し元を持たない（cli はホストごとにバックエンドを選び、Linux では
//! 呼ばない）が、検証と起動の経路を PR の CI（ubuntu）で試験するため入口では拒否しない。

use std::ffi::OsString;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use fandhe_container_plugin::{
    PLUGIN_ARGS_MAX_BYTES, PluginErrorCode, PluginLaunchSpec, PluginMode, PluginSession, RuntimeDir,
};

use super::{
    AuditPeerAuthObserver, FrameExchange, PeerAuditTarget, PluginContainerRuntime, SessionExchange,
};
use crate::audit_log::AuditSink;
use crate::observability::{OpName, OpOutcome, OpRecorder};
use crate::plugin_discovery::{
    DiscoveryOptions, ScopedAllowlists, discover_default_with_options, write_path_warnings,
};
use crate::plugin_trust::{LoadedAllowlist, PluginTrustErrorKind};
use crate::state_store::PLUGIN_SOCKET_SUBDIR;
use crate::traits::{ErrorCode, TraitError};

/// 入口が開くバックエンド（閉じた列挙。外部入力から plugin 名を組み立てない。将来 microvm）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    /// plugin-macos（Virtualization.framework）。
    Macos,
}

impl BackendKind {
    /// レジストリで引く plugin 名（接頭辞 `fandhe-container-plugin-` を除いた部分）。
    fn plugin_name(self) -> &'static str {
        match self {
            Self::Macos => "macos",
        }
    }
}

/// バックエンド plugin へ渡す起動引数（検証済みの argv だけを持つ。既定は空。MAC-4・#2281）。
///
/// 値は `--<flag>=<値>` の 1 要素にし、値が別のフラグとして読まれない形で渡す。中身の検査（実在・所有者・
/// symlink）は plugin 側の責務で、ここでは形と大きさだけを見る。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackendLaunchArgs(Vec<OsString>);

impl BackendLaunchArgs {
    /// plugin-macos の共有ルートとコンソールログの置き場所（[`BackendKind::Macos`] 用）。
    ///
    /// - 前提: どちらも UTF-8・NUL なし・絶対・`/` だけでない・`/` 区切りの `.` / `..` の要素なし
    /// - 戻り値: `--share-root=<共有ルート>`・`--console-log-dir=<置き場所>` の 2 要素
    /// - エラー: 形の違反・合計が `PLUGIN_ARGS_MAX_BYTES` 超は `InvalidArgument`（固定文言。パスを含めない）
    /// - 合計の長さは argv を組む前に借用のまま確かめ、超過の入力では確保しない
    pub fn macos(share_root: &Path, console_log_dir: &Path) -> Result<Self, TraitError> {
        const SHARE: &str = "--share-root";
        const LOG: &str = "--console-log-dir";
        let share = checked_path(
            share_root,
            "share root must be an absolute normalized UTF-8 path",
        )?;
        let log = checked_path(
            console_log_dir,
            "console log directory must be an absolute normalized UTF-8 path",
        )?;
        let total = [SHARE.len(), 1, share.len(), LOG.len(), 1, log.len()]
            .into_iter()
            .try_fold(0usize, usize::checked_add);
        if total.is_none_or(|t| t > PLUGIN_ARGS_MAX_BYTES) {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "platform backend launch arguments are too long",
            ));
        }
        Ok(Self(vec![
            OsString::from(format!("{SHARE}={share}")),
            OsString::from(format!("{LOG}={log}")),
        ]))
    }

    /// plugin へ渡す argv（実行ファイル名を除く）。
    pub fn as_argv(&self) -> &[OsString] {
        &self.0
    }
}

/// `path` の形を確かめて借用のまま返す（確保しない）。違反は `message` の `InvalidArgument`。
///
/// `.` は `/` で割って見る（`Path::components` は途中の `.` を落とすため）。`\` は macOS・Linux では
/// 名前の一部なので区切りとして扱わない（`\` を含む形の扱いは plugin 側の起動時検査に任せる）。
fn checked_path<'a>(path: &'a Path, message: &'static str) -> Result<&'a str, TraitError> {
    let invalid = || TraitError::new(ErrorCode::InvalidArgument, message);
    let s = path.to_str().ok_or_else(invalid)?;
    let dot = s.split('/').any(|c| c == "." || c == "..");
    let root_only = s.bytes().all(|b| b == b'/');
    if !s.starts_with('/') || root_only || s.contains('\0') || dot {
        return Err(invalid());
    }
    Ok(s)
}

/// [`open_backend_runtime`] が開いたランタイム。`Box<dyn ContainerRuntime>` へ変換して使える。
pub type BackendRuntime = PluginContainerRuntime<SessionExchange>;

/// [`open_backend_runtime`]・[`open_backend_resident`] への入力。
pub struct BackendOpenOptions<'a> {
    /// 発見の方針（`PATH` 探索の opt-in。`PATH` 由来の候補は警告を残して登録前に除く）。
    pub discovery: DiscoveryOptions,
    /// `PATH` 警告の出力先（呼び出し側の stderr。書き込みの失敗は本来の結果を変えない）。
    pub warnings: &'a mut dyn Write,
    /// 信頼性検証の拒否を 1 件ずつ記録する先（SEC-4。単一スレッドの入口で書く。中継を渡してもよい）。
    pub sink: &'a dyn AuditSink,
    /// peer 認証の拒否の記録先（PLUG-12・SEC-4）。中継か「作れなかった」の 2 値で、`FileAuditSink` は
    /// 渡せない（往復の後に多スレッドの呼び出し側から書くため。[`AuditPeerAuthObserver`]）。
    pub peer_audit: PeerAuditTarget,
    /// 入口・一覧の読み込み・往復の成功 / 失敗と所要時間の記録先（REPAIR-4）。
    pub recorder: Arc<OpRecorder>,
    /// plugin へ渡す起動引数（既定は空。往復ごとの起動に同じ argv を渡す）。
    pub launch_args: BackendLaunchArgs,
}

/// [`open_backend_runtime`] の失敗の種別（閉じた列挙。docs/design/plugin-backend-wiring.md 4.10）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendOpenErrorKind {
    /// このホストでは plugin を発見も起動もしない（Windows とその他。4.9）。
    UnsupportedHost,
    /// 探索先の走査・レジストリの作成に失敗した。
    DiscoveryFailed,
    /// 管理ディレクトリに候補が無い（`PATH` 由来の候補は数えない）。
    NotInstalled,
    /// 許可済みハッシュ一覧が読めない・信頼できない・不正。
    AllowlistUnavailable,
    /// 候補のスコープに許可済みハッシュ一覧が無く、ハッシュの照合で拒否した（#2231 の決定 (5)(10)）。
    AllowlistMissing,
    /// 所有者・モード・祖先・ハッシュの検証で拒否した。
    Untrusted,
    /// ホストが信頼性検証を行わない（`PluginTrustErrorKind::Unsupported`。対応外のアーキテクチャ）。
    TrustNotPerformed,
    /// 起動対象・起動仕様・runtime directory・セッションの準備（常駐は spawn・接続・peer 認証を含む）、
    /// または [`probe_backend_runtime`] の往復（spawn・接続・peer 認証）に失敗した。
    LaunchFailed,
    /// [`probe_backend_runtime`] の往復（都度起動の既定 `OneShotTimeout`）か、常駐の起動・接続
    /// （既定 `ResidentStartTimeout`）が期限を過ぎた。
    TimedOut,
    /// [`probe_backend_runtime`] の応答がプロトコルに違反した（不正なフレーム・id の不一致・`pong` 以外）。
    ProtocolViolation,
}

impl BackendOpenErrorKind {
    /// 全種別（固定文言の試験が走査する）。
    pub const ALL: &'static [Self] = &[
        Self::UnsupportedHost,
        Self::DiscoveryFailed,
        Self::NotInstalled,
        Self::AllowlistUnavailable,
        Self::AllowlistMissing,
        Self::Untrusted,
        Self::TrustNotPerformed,
        Self::LaunchFailed,
        Self::TimedOut,
        Self::ProtocolViolation,
    ];

    /// 固定の英語の文言（パス・plugin 名・plugin 由来の文字列を含めない）。
    pub fn message(self) -> &'static str {
        match self {
            Self::UnsupportedHost => "platform backend plugins are not used on this host",
            Self::DiscoveryFailed => "platform backend plugin discovery failed",
            Self::NotInstalled => "platform backend plugin is not installed",
            Self::AllowlistUnavailable => "plugin allowlist could not be loaded",
            Self::AllowlistMissing => "plugin allowlist is missing",
            Self::Untrusted => "platform backend plugin is not trusted",
            Self::TrustNotPerformed => "plugin trust verification is not performed on this host",
            Self::LaunchFailed => "platform backend plugin could not be launched",
            Self::TimedOut => "platform backend plugin did not respond in time",
            Self::ProtocolViolation => "platform backend plugin violated the protocol",
        }
    }

    /// 対応する core のエラーコード。
    pub fn code(self) -> ErrorCode {
        match self {
            Self::UnsupportedHost | Self::TrustNotPerformed => ErrorCode::Unimplemented,
            Self::DiscoveryFailed => ErrorCode::Internal,
            Self::NotInstalled | Self::AllowlistUnavailable | Self::AllowlistMissing => {
                ErrorCode::FailedPrecondition
            }
            Self::Untrusted => ErrorCode::PermissionDenied,
            Self::LaunchFailed => ErrorCode::Unavailable,
            Self::TimedOut => ErrorCode::Timeout,
            // core の `ErrorCode` に `DataLoss` は無く、往復の写像（`trait_error_from_plugin`）と同じく `Internal`。
            Self::ProtocolViolation => ErrorCode::Internal,
        }
    }

    /// 失敗の内訳を記録する操作名（[`BACKEND_OPEN_OP_NAMES`] の 2 件目以降）。
    fn op_name(self) -> &'static str {
        match self {
            Self::UnsupportedHost => "plugin_backend_open_unsupported_host",
            Self::DiscoveryFailed => "plugin_backend_open_discovery_failed",
            Self::NotInstalled => "plugin_backend_open_not_installed",
            Self::AllowlistUnavailable => "plugin_backend_open_allowlist_unavailable",
            Self::AllowlistMissing => "plugin_backend_open_allowlist_missing",
            Self::Untrusted => "plugin_backend_open_untrusted",
            Self::TrustNotPerformed => "plugin_backend_open_trust_not_performed",
            Self::LaunchFailed => "plugin_backend_open_launch_failed",
            Self::TimedOut => "plugin_backend_open_timed_out",
            Self::ProtocolViolation => "plugin_backend_open_protocol_violation",
        }
    }
}

/// [`open_backend_runtime`] の失敗。種別・コード・固定文言だけを持つ（パス・plugin 名を持たない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendOpenError {
    kind: BackendOpenErrorKind,
    code: ErrorCode,
}

impl BackendOpenError {
    /// 発見の走査・レジストリの作成の失敗。コードは走査の失敗のコード
    /// （[`crate::plugin_discovery::DISCOVERY_FAILED_CODES`]）を保つ（cli の終了コードを発見の原因で分ける）。
    pub fn discovery_failed(code: ErrorCode) -> Self {
        Self {
            kind: BackendOpenErrorKind::DiscoveryFailed,
            code,
        }
    }

    /// 種別。
    pub fn kind(&self) -> BackendOpenErrorKind {
        self.kind
    }

    /// コード。[`Self::discovery_failed`] で作ったものは走査のコード、それ以外は種別のコード
    /// （[`BackendOpenErrorKind::code`]）。
    pub fn code(&self) -> ErrorCode {
        self.code
    }
}

impl From<BackendOpenErrorKind> for BackendOpenError {
    fn from(kind: BackendOpenErrorKind) -> Self {
        Self {
            kind,
            code: kind.code(),
        }
    }
}

impl std::fmt::Display for BackendOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.kind.message())
    }
}

impl std::error::Error for BackendOpenError {}

const OPEN_OP_NAME: &str = "plugin_backend_open";

/// [`open_backend_runtime`] と [`probe_backend_runtime`] が記録器へ書く操作名の全部（REPAIR-4。
/// `RUNTIME_RPC_OP_NAMES` と同じ形）。
///
/// 先頭の `plugin_backend_open` が入口の成功 / 失敗と所要時間を持ち、残りは失敗の内訳（所要時間 0 の失敗 1 件）。
/// probe は先頭を [`BACKEND_PROBE_OP_NAME`] に分けて書き、失敗の内訳は同じ名前を使う（内訳の和 = 入口と probe の
/// 失敗数の和）。一覧の読み込みは別に `ALLOWLIST_LOAD_OP_NAMES` の名前で記録される。
pub const BACKEND_OPEN_OP_NAMES: &[&str] = &[
    OPEN_OP_NAME,
    "plugin_backend_open_unsupported_host",
    "plugin_backend_open_discovery_failed",
    "plugin_backend_open_not_installed",
    "plugin_backend_open_allowlist_unavailable",
    "plugin_backend_open_allowlist_missing",
    "plugin_backend_open_untrusted",
    "plugin_backend_open_trust_not_performed",
    "plugin_backend_open_launch_failed",
    "plugin_backend_open_timed_out",
    "plugin_backend_open_protocol_violation",
];

/// [`probe_backend_runtime`] の成功 / 失敗と所要時間を持つ操作名（REPAIR-4。内訳は [`BACKEND_OPEN_OP_NAMES`] と共有）。
pub const BACKEND_PROBE_OP_NAME: &str = "plugin_backend_probe";

/// `kind` のバックエンドを発見・検証し、都度起動のセッションを持つ proxy を返す（モジュール doc 参照）。
///
/// 一覧は呼び出しごとに読み、キャッシュしない（CORE-1・#2231 の決定 (8)）。同名候補の shadowed へは
/// 自動フォールバックしない（レジストリの契約どおり）。start の段階 1 の扱い・stop / wait_exit を短い
/// 往復に分ける形は [`PluginContainerRuntime`] のまま。
pub fn open_backend_runtime(
    kind: BackendKind,
    options: BackendOpenOptions<'_>,
) -> Result<BackendRuntime, BackendOpenError> {
    open_recorded(kind, options, PluginMode::one_shot())
}

/// [`open_backend_runtime`] と同じ検証を通し、plugin を常駐で起動して接続まで済ませた proxy を返す（MAC-4）。
///
/// - 戻り値: 接続済みのランタイム。閉じるときは [`PluginContainerRuntime::shutdown`]（drop でも子を kill・回収する）
/// - エラー: 起動・接続の期限切れは [`BackendOpenErrorKind::TimedOut`]、それ以外の起動の失敗は `LaunchFailed`
/// - 前提: Linux では開いたスレッドの終了で子が SIGKILL される（PLUG-7）。呼び出し側は同じスレッドで保持する
pub fn open_backend_resident(
    kind: BackendKind,
    options: BackendOpenOptions<'_>,
) -> Result<BackendRuntime, BackendOpenError> {
    open_recorded(kind, options, PluginMode::resident())
}

fn open_recorded(
    kind: BackendKind,
    options: BackendOpenOptions<'_>,
    mode: PluginMode,
) -> Result<BackendRuntime, BackendOpenError> {
    let recorder = Arc::clone(&options.recorder);
    let result = match OpName::new(OPEN_OP_NAME) {
        Ok(name) => recorder.record_op(&name, || open_unrecorded(kind, options, mode)),
        Err(_) => open_unrecorded(kind, options, mode),
    };
    if let Err(e) = &result
        && let Ok(name) = OpName::new(e.kind.op_name())
    {
        let _ = recorder.record(&name, OpOutcome::Failure, Duration::ZERO);
    }
    result
}

fn open_unrecorded(
    kind: BackendKind,
    options: BackendOpenOptions<'_>,
    mode: PluginMode,
) -> Result<BackendRuntime, BackendOpenError> {
    use BackendOpenErrorKind as K;
    if !cfg!(any(target_os = "linux", target_os = "macos")) {
        return Err(K::UnsupportedHost.into());
    }
    let report = discover_default_with_options(&options.discovery)
        .map_err(|e| BackendOpenError::discovery_failed(e.code()))?;
    // 警告の出力失敗は本来の結果を隠さないよう無視する（cli の扱いと同じ）。
    let _ = write_path_warnings(&report, options.warnings);
    let registry = report
        .registry_without_path()
        .map_err(|e| BackendOpenError::discovery_failed(e.code()))?;
    let candidate = registry.get(kind.plugin_name()).ok_or(K::NotInstalled)?;
    // 一覧の検証も plugin と同じ判定のため、対応外のホストではここで `Unimplemented` になる。
    let lists = ScopedAllowlists::load_default(&options.recorder).map_err(|e| {
        if e.code() == ErrorCode::Unimplemented {
            K::TrustNotPerformed
        } else {
            K::AllowlistUnavailable
        }
    })?;
    // 拒否は `sink` へ記録済み。記録の成否（`delivery`）は戻り値を変えない。
    let verified = lists
        .verify_audited(candidate, options.sink)
        .map_err(|r| kind_for_rejection(r.error.kind(), lists.for_scope(candidate.origin())))?;
    let target = verified.into_launch_target().map_err(|_| K::LaunchFailed)?;
    // socket パスの長さは往復のたびに、その回の名前で plugin の `call_once_inner` が bind の前に確かめる
    // （`sun_path` 超えは `FailedPrecondition` になり probe で `LaunchFailed`）。
    // runtime directory の直下は既定の状態ルートでもあるため、socket は状態の一覧に混ざらない下位に置く（OCI-5）。
    let dir = RuntimeDir::from_env()
        .and_then(|d| d.ensure_subdir(PLUGIN_SOCKET_SUBDIR))
        .map_err(|_| K::LaunchFailed)?;
    let spec = PluginLaunchSpec::new(target, options.launch_args.0, dir.path().to_path_buf())
        .map_err(|_| K::LaunchFailed)?;
    let mut peer_audit =
        AuditPeerAuthObserver::new(options.peer_audit, Arc::clone(&options.recorder));
    // 都度起動の start は spawn しない。常駐は spawn・接続・peer 認証まで済ませ、期限切れだけを分ける。
    let session = PluginSession::start(&spec, mode, &mut peer_audit).map_err(|e| {
        if e.code() == PluginErrorCode::Timeout {
            K::TimedOut
        } else {
            K::LaunchFailed
        }
    })?;
    // 起動時の接続で積んだ拒否を、最初の往復を待たずに送る（起動の失敗時は drop が送る。届かなかった分は再送しない）。
    let _ = peer_audit.flush();
    Ok(PluginContainerRuntime::from_exchange(
        SessionExchange::new(session, peer_audit, Arc::clone(&options.recorder)),
        options.recorder,
    ))
}

/// 開いたランタイムへ死活確認（`ping`）を 1 往復させ、失敗を入口の種別へ写す（4.10）。
///
/// 都度起動（設計 4.4 の段階 1）では [`open_backend_runtime`] は spawn せず、plugin の起動・接続・peer 認証は
/// 最初の往復で初めて起きる。cli はこの関数で起動できるかを確かめてから段階 1 の固定の失敗を返す。
///
/// 写像は往復の失敗の code（`RuntimeRpcSession` の畳み込みの後）で決める: `Timeout` は
/// [`BackendOpenErrorKind::TimedOut`]、`DataLoss`（不正なフレーム・id の不一致・`pong` 以外の応答）は
/// [`BackendOpenErrorKind::ProtocolViolation`]、それ以外（spawn・接続・peer 認証の失敗、閉じたセッション、
/// plugin の `Error` の応答）は [`BackendOpenErrorKind::LaunchFailed`]。plugin の `Error` の応答は code だけが
/// 運ばれるため、plugin が `Timeout` / `DataLoss` を返したときもその種別になる（どれも失敗で、成功へは倒れない）。
/// 期限は新しい数値を持たず、セッションの既定（`OneShotTimeout`）のまま。`recorder` へ [`BACKEND_PROBE_OP_NAME`] の
/// 成功 / 失敗と所要時間を書き、失敗なら内訳を 1 件足す。
///
/// 都度起動の socket パスがその回の名前で `sun_path` を超えるときは、plugin が bind・spawn の前に
/// `FailedPrecondition` を返すため `LaunchFailed` になる（フレームの違反の `DataLoss` とは分かれる）。
pub fn probe_backend_runtime<X: FrameExchange>(
    runtime: &PluginContainerRuntime<X>,
    recorder: &OpRecorder,
) -> Result<(), BackendOpenError> {
    let ping = || {
        runtime.ping_unmapped().map_err(|e| {
            BackendOpenError::from(match e.code() {
                PluginErrorCode::Timeout => BackendOpenErrorKind::TimedOut,
                PluginErrorCode::DataLoss => BackendOpenErrorKind::ProtocolViolation,
                _ => BackendOpenErrorKind::LaunchFailed,
            })
        })
    };
    let result = match OpName::new(BACKEND_PROBE_OP_NAME) {
        Ok(name) => recorder.record_op(&name, ping),
        Err(_) => ping(),
    };
    if let Err(e) = &result
        && let Ok(name) = OpName::new(e.kind.op_name())
    {
        let _ = recorder.record(&name, OpOutcome::Failure, Duration::ZERO);
    }
    result
}

/// 信頼性検証の拒否の種別と候補のスコープの一覧から、入口の失敗の種別への写像（PLUG-11・#2231 の決定 (5)(10)）。
///
/// - 一覧が無いスコープは空の一覧（全件拒否）で照合するため、拒否は `HashMismatch` で返る。この組だけを
///   [`BackendOpenErrorKind::AllowlistMissing`] に分け、所有者・モード等の拒否は一覧の有無によらず `Untrusted`
/// - `Unsupported`（ホストが検証しない）は [`BackendOpenErrorKind::TrustNotPerformed`]
/// - `VerificationMethodNotImplemented`（署名検証など未実装の方式）は `Untrusted`。既定の方式（ハッシュ照合）では到達せず、到達したら
///   その候補を検証できなかったことを意味するので、ホスト全体の「検証しない」ではなく候補の拒否に倒す（fail-closed）
/// - 種別は `#[non_exhaustive]` のため、未知の種別も `Untrusted` に落とす
fn kind_for_rejection(
    kind: PluginTrustErrorKind,
    scope_list: Option<&LoadedAllowlist>,
) -> BackendOpenErrorKind {
    match kind {
        PluginTrustErrorKind::Unsupported => BackendOpenErrorKind::TrustNotPerformed,
        PluginTrustErrorKind::HashMismatch
            if matches!(scope_list, Some(LoadedAllowlist::Missing)) =>
        {
            BackendOpenErrorKind::AllowlistMissing
        }
        _ => BackendOpenErrorKind::Untrusted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PLUG-11: 固定文言にパスの区切り・plugin 名・接頭辞が現れず、内訳の操作名が一覧と一致する。
    #[test]
    fn plug11_4684_messages_are_fixed_and_op_names_are_listed() {
        for k in BackendOpenErrorKind::ALL {
            let m = BackendOpenError::from(*k).to_string();
            assert_eq!(m, k.message());
            for banned in ["/", "\\", "macos", "fandhe-container-plugin"] {
                assert!(!m.contains(banned), "{k:?}: {m}");
            }
        }
        let names: Vec<_> = BackendOpenErrorKind::ALL
            .iter()
            .map(|k| k.op_name())
            .collect();
        assert_eq!(BACKEND_OPEN_OP_NAMES.get(1..), Some(names.as_slice()));
        for n in BACKEND_OPEN_OP_NAMES {
            assert!(OpName::new(*n).is_ok(), "{n}");
        }
        assert_eq!(BackendKind::Macos.plugin_name(), "macos");
    }

    /// PLUG-11・REPAIR-12: 発見の失敗だけが走査のコードを保ち、他の種別のコードは種別の表のまま。
    #[test]
    fn plug11_4705_error_code_keeps_discovery_cause() {
        for kind in BackendOpenErrorKind::ALL {
            assert_eq!(
                BackendOpenError::from(*kind).code(),
                kind.code(),
                "{kind:?}"
            );
        }
        for code in crate::plugin_discovery::DISCOVERY_FAILED_CODES {
            let e = BackendOpenError::discovery_failed(code);
            assert_eq!(e.kind(), BackendOpenErrorKind::DiscoveryFailed);
            assert_eq!(e.code(), code);
            assert_eq!(e.to_string(), "platform backend plugin discovery failed");
        }
    }

    /// PLUG-11・#2231 の決定 (5)(10): 拒否の種別と一覧の有無から入口の種別への写像。`HashMismatch` だけが
    /// 一覧の有無で分かれ、`VerificationMethodNotImplemented` は候補の拒否（`Untrusted`）に倒す。
    #[test]
    fn plug11_4705_rejection_mapping_is_exact() {
        use BackendOpenErrorKind as B;
        use PluginTrustErrorKind as K;
        let missing = LoadedAllowlist::Missing;
        let present = LoadedAllowlist::Present(Default::default());
        let table = [
            (K::HashMismatch, Some(&missing), B::AllowlistMissing),
            (K::HashMismatch, Some(&present), B::Untrusted),
            // PATH のスコープ（一覧を持たない）は登録前に除かれるが、来ても「無い」とは言わない。
            (K::HashMismatch, None, B::Untrusted),
            (K::UntrustedOwner, Some(&missing), B::Untrusted),
            (K::GroupOrOtherWritable, Some(&missing), B::Untrusted),
            (K::ExtendedAcl, Some(&missing), B::Untrusted),
            (
                K::VerificationMethodNotImplemented,
                Some(&present),
                B::Untrusted,
            ),
            (K::Unsupported, Some(&missing), B::TrustNotPerformed),
        ];
        for (kind, list, want) in table {
            assert_eq!(kind_for_rejection(kind, list), want, "{kind:?} {list:?}");
        }
    }

    /// MAC-4・#2281: plugin-macos の起動引数は `--<flag>=<値>` の 2 要素で、既定は空。
    #[test]
    fn mac4_2281_macos_launch_args_render_exact_argv() {
        let args = BackendLaunchArgs::macos(Path::new("/srv/share"), Path::new("/var/log/fc"))
            .expect("valid");
        assert_eq!(
            args.as_argv(),
            [
                OsString::from("--share-root=/srv/share"),
                OsString::from("--console-log-dir=/var/log/fc"),
            ]
        );
        assert!(BackendLaunchArgs::default().as_argv().is_empty());
        // `\` は macOS・Linux では名前の一部で、`..` の要素として断らない。
        let back = BackendLaunchArgs::macos(Path::new("/srv/back\\..\\up"), Path::new("/l"))
            .expect("backslash");
        assert_eq!(
            back.as_argv()[0],
            OsString::from("--share-root=/srv/back\\..\\up")
        );
    }

    /// MAC-4・#2281: 形の違反と上限超過は固定文言の `InvalidArgument` で、入力のパスを含めない。
    #[test]
    fn mac4_2281_macos_launch_args_reject_bad_shapes_with_fixed_messages() {
        let share = "share root must be an absolute normalized UTF-8 path";
        let log = "console log directory must be an absolute normalized UTF-8 path";
        let long = format!("/{}", "a".repeat(PLUGIN_ARGS_MAX_BYTES));
        let cases = [
            ("rel/SECRET", "/l", share),
            ("/a/./SECRET", "/l", share),
            ("/a/../SECRET", "/l", share),
            ("/a/SECRET/..", "/l", share),
            ("/a/SE\0CRET", "/l", share),
            ("/s", "SECRET", log),
            ("/s", "/SECRET/.", log),
            ("/", "/l", share),
            ("//", "/l", share),
            ("/s", "///", log),
            ("", "/l", share),
            ("/s", "/", log),
            (
                "/s",
                long.as_str(),
                "platform backend launch arguments are too long",
            ),
        ];
        for (s, l, want) in cases {
            let e = BackendLaunchArgs::macos(Path::new(s), Path::new(l)).expect_err(s);
            assert_eq!(
                (e.code(), e.message()),
                (ErrorCode::InvalidArgument, want),
                "{s} {l}"
            );
        }
        // `--share-root=/s`（15）+ `--console-log-dir=/`（19）+ 4062 = ちょうど上限の 4096 バイト。
        let edge = format!("/{}", "a".repeat(PLUGIN_ARGS_MAX_BYTES - 34));
        let ok = BackendLaunchArgs::macos(Path::new("/s"), Path::new(&edge)).expect("edge");
        let total: usize = ok.as_argv().iter().map(|a| a.len()).sum();
        assert_eq!(total, 4096);
        // 1 バイト超過は上限超過の固定文言で断る。
        let over = format!("{edge}a");
        let e = BackendLaunchArgs::macos(Path::new("/s"), Path::new(&over)).expect_err("over");
        assert_eq!(
            e.message(),
            "platform backend launch arguments are too long"
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            let bad = std::ffi::OsStr::from_bytes(b"/a/\xff");
            let e = BackendLaunchArgs::macos(Path::new(bad), Path::new("/l")).expect_err("utf8");
            assert_eq!(e.message(), share);
        }
    }

    /// PLUG-1: Windows とその他のホストは発見もせず `UnsupportedHost` を返し、内訳が残る（4.9）。
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn plug1_4684_unsupported_host_does_not_discover() {
        struct NoSink;
        impl AuditSink for NoSink {
            fn record(
                &self,
                _: &crate::audit_log::AuditRecord,
            ) -> Result<(), crate::traits::TraitError> {
                Ok(())
            }
        }
        let recorder = Arc::new(OpRecorder::new());
        let mut warnings = Vec::new();
        let err = open_backend_runtime(
            BackendKind::Macos,
            BackendOpenOptions {
                discovery: DiscoveryOptions::new(),
                warnings: &mut warnings,
                sink: &NoSink,
                peer_audit: PeerAuditTarget::Unavailable,
                recorder: Arc::clone(&recorder),
                launch_args: BackendLaunchArgs::default(),
            },
        )
        .err()
        .map(|e| e.kind());
        assert_eq!(err, Some(BackendOpenErrorKind::UnsupportedHost));
        assert!(warnings.is_empty());
        let name = OpName::new("plugin_backend_open_unsupported_host").expect("name");
        assert_eq!(recorder.snapshot_op(&name).map(|s| s.failure()), Some(1));
    }
}

//! 特権を持つ supervisor が plugin-net を起動する前の検証の入口（PLUG-11・SEC-1・SUP-14・NET-1）。
//!
//! 順序は system の探索先の走査 → 許可済みハッシュ一覧の読み込み → 所有者・モード・祖先・symlink・sha256 の検証。
//! 通った候補だけを、検証に使った fd を持つ [`HashVerifiedPluginFile`] で返す。起動側は
//! `HashVerifiedPluginFile::into_launch_target`（core の `plugin` feature）で起動対象へ変え、パスを開き直さない。
//!
//! - 探索先は system だけ: plugin-net は supervisor の `CAP_SYS_ADMIN` などを引き継ぐ。呼び出し元の利用者が書ける
//!   user の探索先を認めると、その利用者が任意の bin を特権つきで起動できる（docs/design/privilege-separation.md 7 章）
//! - 所有者は root だけ: supervisor の実効 UID はその利用者なので、利用者が持つ bin・一覧・祖先は拒否する
//! - 環境変数は結果に影響しない: user の探索先は捨て、`PATH` 探索の opt-in（`PATH_SEARCH_ENV`）も効かない
//! - 一覧は呼び出しごとに読み、キャッシュしない（CORE-1。docs/design/plugin-hash-allowlist.md 3.6）
//! - 起動と attach / detach の往復は `net_plugin_rpc`（feature `net-plugin`）。start への結線は未実装（REPAIR-3・#3074）

use std::path::{Path, PathBuf};

use fandhe_container_core::audit_log::AuditSink;
use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::plugin_discovery::{
    DiscoveryOptions, PluginDirKind, PluginSearchDir, ScopedAllowlists, default_search_dirs,
    discover_with_options,
};
use fandhe_container_core::plugin_trust::{
    HashVerifiedPluginFile, LoadedAllowlist, PluginTrustErrorKind, TrustedOwners,
};
use fandhe_container_core::traits::{ErrorCode, TraitError};

/// レジストリで引く plugin 名（接頭辞 `fandhe-container-plugin-` を除いた部分）。
const PLUGIN_NAME: &str = "net";

/// [`verify_net_plugin`] の失敗の種別（閉じた列挙。ERR-1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetPluginVerifyError {
    /// このホストは plugin の信頼性検証を行わない。
    TrustNotPerformed,
    /// system の探索先を走査できない。走査のコードを保つ。
    DiscoveryFailed(ErrorCode),
    /// system の探索先に plugin-net が無い。
    NotInstalled,
    /// 許可済みハッシュ一覧が無い。
    AllowlistMissing,
    /// 許可済みハッシュ一覧が読めない・信頼できない・不正。
    AllowlistUntrustedOrMalformed,
    /// 所有者・モード・祖先・symlink・ハッシュの検証で拒否した（詳細は監査の記録だけに載る）。
    Untrusted,
}

impl NetPluginVerifyError {
    /// 固定の英語の文言（パス・plugin のファイル名を含めない）。一覧の 2 つは cli の `plugin_backend` と同じ。
    pub fn message(self) -> &'static str {
        match self {
            Self::TrustNotPerformed => "plugin trust verification is not performed on this host",
            Self::DiscoveryFailed(_) => "network plugin discovery failed",
            Self::NotInstalled => "network plugin is not installed",
            Self::AllowlistMissing => "plugin hash allowlist is missing",
            Self::AllowlistUntrustedOrMalformed => {
                "plugin hash allowlist is untrusted or malformed"
            }
            Self::Untrusted => "network plugin is not trusted",
        }
    }

    /// 対応する core のエラーコード。
    pub fn code(self) -> ErrorCode {
        match self {
            Self::TrustNotPerformed => ErrorCode::Unimplemented,
            Self::DiscoveryFailed(code) => code,
            Self::NotInstalled | Self::AllowlistMissing => ErrorCode::FailedPrecondition,
            Self::AllowlistUntrustedOrMalformed | Self::Untrusted => ErrorCode::PermissionDenied,
        }
    }
}

impl std::fmt::Display for NetPluginVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for NetPluginVerifyError {}

impl From<NetPluginVerifyError> for TraitError {
    fn from(e: NetPluginVerifyError) -> Self {
        TraitError::new(e.code(), e.message())
    }
}

/// 既定の system の探索先にある plugin-net を検証する（本番の入口。モジュール doc 参照）。
///
/// - 戻り値: 検証に使った fd を持つ plugin。パスでの開き直しはしない
/// - エラー: [`NetPluginVerifyError`]。どの失敗でも起動してはならない
/// - `sink`: 検証の拒否を 1 件記録する（SEC-4）。記録の失敗は結果を変えない
/// - `recorder`: 一覧の読み込みの成否と所要時間を記録する（REPAIR-4）
pub fn verify_net_plugin(
    sink: &dyn AuditSink,
    recorder: &OpRecorder,
) -> Result<HashVerifiedPluginFile, NetPluginVerifyError> {
    let dir = default_system_dir().ok_or(NetPluginVerifyError::TrustNotPerformed)?;
    verify_in(&dir, TrustedOwners::RootOnly, sink, recorder)
}

/// 試験専用: 探索先と所有者の範囲を差し替えて検証する（一時ディレクトリに root なしで作った bin を渡すため）。
/// 所有者を root に限る守りを外せるので、リリースビルドでは `exec-test-support` ごとコンパイルを止める（`lib.rs`）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn verify_net_plugin_in_for_test(
    system_dir: &Path,
    owners: TrustedOwners,
    sink: &dyn AuditSink,
    recorder: &OpRecorder,
) -> Result<HashVerifiedPluginFile, NetPluginVerifyError> {
    verify_in(system_dir, owners, sink, recorder)
}

/// 既定の探索先のうち system のもの。plugin を発見しないホスト（Windows など）では `None`。
fn default_system_dir() -> Option<PathBuf> {
    default_search_dirs()
        .into_iter()
        .find(|d| d.kind() == PluginDirKind::System)
        .map(|d| d.path().to_path_buf())
}

/// `system_dir` を system の探索先として検証する、[`verify_net_plugin`] の本体。
fn verify_in(
    system_dir: &Path,
    owners: TrustedOwners,
    sink: &dyn AuditSink,
    recorder: &OpRecorder,
) -> Result<HashVerifiedPluginFile, NetPluginVerifyError> {
    use NetPluginVerifyError as E;
    let dirs = vec![PluginSearchDir::new(
        PluginDirKind::System,
        system_dir.to_path_buf(),
    )];
    let registry = discover_with_options(&dirs, None, &DiscoveryOptions::new())
        .and_then(|report| report.registry_without_path())
        .map_err(|e| E::DiscoveryFailed(e.code()))?;
    let candidate = registry.get(PLUGIN_NAME).ok_or(E::NotInstalled)?;
    let lists = ScopedAllowlists::load_in_owned_by(dirs, owners, recorder)
        .map_err(|e| allowlist_error(e.code()))?;
    lists
        .verify_audited(candidate, sink)
        .map_err(|r| rejection_error(r.error.kind(), lists.for_scope(candidate.origin())))
}

/// 一覧の読み込みの失敗の写像。検証しないホストだけを分け、ほかは一覧の不備にする。
fn allowlist_error(code: ErrorCode) -> NetPluginVerifyError {
    match code {
        ErrorCode::Unimplemented => NetPluginVerifyError::TrustNotPerformed,
        _ => NetPluginVerifyError::AllowlistUntrustedOrMalformed,
    }
}

/// 候補の拒否の写像。一覧が無いと空の一覧で照合され `HashMismatch` になるので、その組だけを分ける。
fn rejection_error(
    kind: PluginTrustErrorKind,
    list: Option<&LoadedAllowlist>,
) -> NetPluginVerifyError {
    match kind {
        PluginTrustErrorKind::Unsupported => NetPluginVerifyError::TrustNotPerformed,
        PluginTrustErrorKind::HashMismatch if matches!(list, Some(LoadedAllowlist::Missing)) => {
            NetPluginVerifyError::AllowlistMissing
        }
        _ => NetPluginVerifyError::Untrusted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PLUG-11・SUP-14: 本番の探索先は system の固定パスだけ（`HOME`・`XDG_DATA_HOME` があっても user を含まない）。
    #[test]
    fn plug11_4725_default_dir_is_the_fixed_system_dir() {
        let want = if cfg!(target_os = "linux") {
            Some(PathBuf::from("/usr/libexec/fandhe-container/plugins"))
        } else if cfg!(target_os = "macos") {
            Some(PathBuf::from("/usr/local/libexec/fandhe-container/plugins"))
        } else {
            None
        };
        assert_eq!(default_system_dir(), want);
    }

    /// PLUG-11・ERR-1: 拒否の種別の写像。他 UID 所有は chown（root）が要るため、実ファイルでなくここで見る。
    #[test]
    fn plug11_4725_rejections_map_to_closed_errors() {
        use NetPluginVerifyError as E;
        use PluginTrustErrorKind as K;
        let missing = LoadedAllowlist::Missing;
        for (kind, list, want) in [
            (K::UntrustedOwner, None, E::Untrusted),
            (K::UntrustedOwner, Some(&missing), E::Untrusted),
            (K::GroupOrOtherWritable, Some(&missing), E::Untrusted),
            (K::HashMismatch, Some(&missing), E::AllowlistMissing),
            (K::HashMismatch, None, E::Untrusted),
            (K::Unsupported, Some(&missing), E::TrustNotPerformed),
        ] {
            assert_eq!(rejection_error(kind, list), want, "{kind:?}");
        }
        assert_eq!(
            allowlist_error(ErrorCode::Unimplemented),
            E::TrustNotPerformed
        );
        for code in [
            ErrorCode::PermissionDenied,
            ErrorCode::InvalidArgument,
            ErrorCode::Internal,
        ] {
            assert_eq!(allowlist_error(code), E::AllowlistUntrustedOrMalformed);
        }
    }

    /// PLUG-11・ERR-1: コードと文言は固定で、パスと plugin のファイル名を含まない。
    #[test]
    fn plug11_4725_codes_and_messages_are_fixed() {
        use NetPluginVerifyError as E;
        for (e, code, message) in [
            (
                E::TrustNotPerformed,
                ErrorCode::Unimplemented,
                "plugin trust verification is not performed on this host",
            ),
            (
                E::DiscoveryFailed(ErrorCode::Internal),
                ErrorCode::Internal,
                "network plugin discovery failed",
            ),
            (
                E::NotInstalled,
                ErrorCode::FailedPrecondition,
                "network plugin is not installed",
            ),
            (
                E::AllowlistMissing,
                ErrorCode::FailedPrecondition,
                "plugin hash allowlist is missing",
            ),
            (
                E::AllowlistUntrustedOrMalformed,
                ErrorCode::PermissionDenied,
                "plugin hash allowlist is untrusted or malformed",
            ),
            (
                E::Untrusted,
                ErrorCode::PermissionDenied,
                "network plugin is not trusted",
            ),
        ] {
            let t = TraitError::from(e);
            assert_eq!((t.code(), t.message()), (code, message));
            assert_eq!(e.to_string(), message);
        }
    }
}

//! インストールの権限モデル（rootless か rootful か）の判定（SUP-14・SEC-5・CLI-1・REPAIR-1）。
//!
//! ネットワークとボリュームの各コマンドが共有する。rootful などを断る文言とコードは、呼び出し元が決める。

use fandhe_container_core::traits::types::TraitError;

/// インストールの権限モデル。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InstallPrivilege {
    /// rootless のインストール（CLI の隣に特権ランチャーが無い）。
    // 非 Linux の本番解決は構築しない（Linux の解決と試験が使う）。
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Rootless,
    /// rootful のインストール（uid 0、または信頼できるランチャーが隣にある）。
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Rootful,
    /// 権限モデルを判定できない環境（非 Linux）。
    // Linux の本番解決は構築しない（非 Linux の解決と試験が使う）。
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    Unavailable,
}

/// 本番の権限モデルの解決。`start` と同じ `classify_launcher_beside` を使い、規則を重ねて書かない（SUP-14）。
///
/// ランチャーが在るのに信頼できない場合は rootless へ黙って落とさず `FailedPrecondition` にする。
#[cfg(target_os = "linux")]
pub(super) fn resolve_install_privilege() -> Result<InstallPrivilege, TraitError> {
    use crate::user_scope::{Identity, identity_from_status, read_self_status};
    use fandhe_container_core::traits::types::ErrorCode;
    use fandhe_container_supervisor::start_client::{LauncherPresence, classify_launcher_beside};
    let fail = |m: &'static str| TraitError::new(ErrorCode::FailedPrecondition, m);
    let euid = match read_self_status()
        .as_deref()
        .map_or(Identity::Unreadable, identity_from_status)
    {
        Identity::Rootless { euid } => euid,
        Identity::Rootful => return Ok(InstallPrivilege::Rootful),
        Identity::Unreadable => return Err(fail("process status is unreadable")),
    };
    let exe =
        std::env::current_exe().map_err(|_| fail("the cli executable path cannot be resolved"))?;
    match classify_launcher_beside(&exe, euid) {
        Ok(LauncherPresence::Absent) => Ok(InstallPrivilege::Rootless),
        Ok(LauncherPresence::Trusted(_)) => Ok(InstallPrivilege::Rootful),
        Ok(_) => Err(fail("privileged launcher is not a trusted executable")),
        Err(_) => Err(fail("the cli executable path cannot be resolved")),
    }
}

/// 本番の権限モデルの解決（非 Linux は判定しない）。
#[cfg(not(target_os = "linux"))]
pub(super) fn resolve_install_privilege() -> Result<InstallPrivilege, TraitError> {
    Ok(InstallPrivilege::Unavailable)
}

//! rootfs の展開に使う資格情報を、start と同じ権限モデルの解決から決める（SEC-5・OCI-1・CRI-2）。
//!
//! 分担: 本モジュールは権限モデルの解決（[`crate::start_entry::resolve_self_launch_privilege`]）と、実効 uid / gid・
//! 範囲写像（core の `IdMapSet`）の解決までを担う。oci の `IdMap` への変換と展開設定の対応表
//! （oci の `layer::extract_identity`）は呼び出し元（plugin-cri）が行う。supervisor は oci に依存しない。
//! 解決の失敗は既定値へ縮退させず、元の区分を保った固定の英語の文言で返す（パス・ユーザー名・errno を含めない）。

use fandhe_container_core::exec::IsolationPrivilege;
use fandhe_container_core::oci_runtime::{ROOTFUL_REFUSED_MESSAGE, SubordinateIdSource};
use fandhe_container_core::rootless::IdMapSet;
use fandhe_container_core::traits::{ErrorCode, TraitError};

/// 範囲写像の解決に失敗したときの固定文言。呼び出し元の `IdMap` への変換の失敗にも同じ文言を使う。
pub const ID_MAP_FAILED_MESSAGE: &str = "failed to resolve the id mapping for image extraction";

/// 権限モデルの解決結果と、展開プロセスの実効 uid / gid。
#[derive(Debug, Clone)]
pub struct ExtractInputs {
    /// start と同じ解決による権限モデル。
    pub privilege: IsolationPrivilege,
    /// 範囲写像の入力元（`RootlessSubordinateIds` のときだけ `Some`）。
    pub source: Option<SubordinateIdSource>,
    /// 展開プロセスの実効 uid。
    pub euid: u32,
    /// 展開プロセスの実効 gid。
    pub egid: u32,
}

/// 展開の資格情報。将来の variant 追加に備え `non_exhaustive`（呼び出し元は未知の形を拒否する）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtractCredentials {
    /// 1 対 1。コンテナの 0 を展開プロセスの実効 uid / gid へ写す。
    RootlessSingleId {
        /// 実効 uid。
        uid: u32,
        /// 実効 gid。
        gid: u32,
    },
    /// subuid / subgid の範囲写像（start の launcher と同じ `resolve_id_maps` の結果）。
    RootlessSubordinateIds {
        /// uid の写像。
        uid: IdMapSet,
        /// gid の写像。
        gid: IdMapSet,
    },
}

/// 本番の解決。start と同じ関数・同じ既定パスで権限モデルを決め、実効 uid / gid を読む。
///
/// - エラー: rootful（uid のどれかが 0）は start と同じ `PERMISSION_DENIED` と文言。他は区分を保った固定文言
pub fn resolve_self_extract_inputs() -> Result<ExtractInputs, TraitError> {
    inputs_with(crate::start_entry::resolve_self_launch_privilege)
}

/// [`resolve_self_extract_inputs`] の `/proc/self/status` の内容だけを差し替えた版（試験専用 feature
/// `start-status-test-support`。uid 0 の拒否 SEC-5 を非 root で通すため）。
#[cfg(feature = "start-status-test-support")]
pub fn resolve_extract_inputs_with_status(status_text: &str) -> Result<ExtractInputs, TraitError> {
    inputs_with(|| crate::start_entry::resolve_launch_privilege_with_status(status_text))
}

fn inputs_with(
    resolve: impl FnOnce() -> Result<(IsolationPrivilege, Option<SubordinateIdSource>), TraitError>,
) -> Result<ExtractInputs, TraitError> {
    let (privilege, source) = resolve().map_err(|e| {
        let message = if e.message() == ROOTFUL_REFUSED_MESSAGE {
            ROOTFUL_REFUSED_MESSAGE
        } else {
            "failed to resolve the isolation privilege for image extraction"
        };
        TraitError::new(e.code(), message)
    })?;
    let (euid, egid) = current_euid_egid().map_err(|()| {
        TraitError::new(
            ErrorCode::FailedPrecondition,
            "cannot determine the plugin process credentials",
        )
    })?;
    Ok(ExtractInputs {
        privilege,
        source,
        euid,
        egid,
    })
}

/// 実効 uid / gid（`/proc/self/status` を 64 KiB まで読む）。読めなければ `Err`（縮退しない）。
fn current_euid_egid() -> Result<(u32, u32), ()> {
    use std::io::Read as _;
    let mut text = String::new();
    std::fs::File::open("/proc/self/status")
        .and_then(|f| f.take(64 * 1024).read_to_string(&mut text))
        .map_err(|_| ())?;
    let snap = crate::privilege::parse_proc_status(&text).map_err(|_| ())?;
    Ok((snap.uid.effective, snap.gid.effective))
}

impl ExtractInputs {
    /// 権限モデルを展開の資格情報へ写す。rootless の 2 つだけを受け、他は拒否する（fail-closed）。
    ///
    /// - エラー: 範囲写像の入力元が無い・未対応の権限モデルは `FAILED_PRECONDITION`。範囲写像の解決の失敗は
    ///   区分を保って [`ID_MAP_FAILED_MESSAGE`]。1 対 1 へ縮退しない（start も同じ前提で拒否する）
    /// - 前提: フィールドは公開のため、解決を経ない値の実効 ID 0 もここで拒否する（SEC-5）
    pub fn into_credentials(self) -> Result<ExtractCredentials, TraitError> {
        match self.privilege {
            // 範囲写像の側は resolve_id_maps が 0 を拒否する。
            IsolationPrivilege::RootlessSingleId if self.euid == 0 || self.egid == 0 => Err(
                TraitError::new(ErrorCode::PermissionDenied, ROOTFUL_REFUSED_MESSAGE),
            ),
            IsolationPrivilege::RootlessSingleId => Ok(ExtractCredentials::RootlessSingleId {
                uid: self.euid,
                gid: self.egid,
            }),
            IsolationPrivilege::RootlessSubordinateIds => {
                let source = self.source.ok_or_else(|| {
                    TraitError::new(
                        ErrorCode::FailedPrecondition,
                        "subordinate id source is not available for image extraction",
                    )
                })?;
                let maps = source
                    .resolve_id_maps(self.euid, self.egid)
                    .map_err(|e| TraitError::new(e.code(), ID_MAP_FAILED_MESSAGE))?;
                Ok(ExtractCredentials::RootlessSubordinateIds {
                    uid: maps.uid().clone(),
                    gid: maps.gid().clone(),
                })
            }
            // RootfulHostRoot は解決が uid 0 を先に拒否するため来ないが、将来の variant と合わせて受けない。
            _ => Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "unsupported isolation privilege for image extraction",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use IsolationPrivilege as P;

    fn inputs(privilege: P, source: Option<SubordinateIdSource>, id: u32) -> ExtractInputs {
        ExtractInputs {
            privilege,
            source,
            euid: id,
            egid: id + 1,
        }
    }

    /// 一時ディレクトリに alice:100000:65536 の subuid / subgid を置いた入力元。戻り値の dir は呼び出し元が消す。
    fn alice_source(tag: &str) -> (std::path::PathBuf, SubordinateIdSource) {
        let dir = std::env::temp_dir().join(format!("extract-cred-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let (su, sg) = (dir.join("subuid"), dir.join("subgid"));
        std::fs::write(&su, "alice:100000:65536\n").expect("subuid");
        std::fs::write(&sg, "alice:100000:65536\n").expect("subgid");
        let source =
            SubordinateIdSource::with_id_files(Some("alice".to_owned()), &su, &sg).expect("source");
        (dir, source)
    }

    /// SEC-5・OCI-1: 1 対 1 は実効 ID、範囲写像は start と同じ `resolve_id_maps`。入力元なし・rootful は拒否する。
    #[test]
    fn sec5_oci1_2792_credentials_mapping_rejects_rootful_host_root() {
        assert_eq!(
            inputs(P::RootlessSingleId, None, 1000)
                .into_credentials()
                .expect("single"),
            ExtractCredentials::RootlessSingleId {
                uid: 1000,
                gid: 1001
            }
        );
        let (dir, source) = alice_source("2792");
        let maps = source.resolve_id_maps(1000, 1001).expect("maps");
        let got = inputs(P::RootlessSubordinateIds, Some(source), 1000)
            .into_credentials()
            .expect("subordinate");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            got,
            ExtractCredentials::RootlessSubordinateIds {
                uid: maps.uid().clone(),
                gid: maps.gid().clone(),
            }
        );
        for (euid, egid) in [(0, 1001), (1000, 0)] {
            let zero = ExtractInputs {
                privilege: P::RootlessSingleId,
                source: None,
                euid,
                egid,
            }
            .into_credentials()
            .expect_err("effective id 0 is rejected");
            assert_eq!(zero.code(), ErrorCode::PermissionDenied);
            assert_eq!(zero.message(), ROOTFUL_REFUSED_MESSAGE);
        }
        let none = inputs(P::RootlessSubordinateIds, None, 1000)
            .into_credentials()
            .expect_err("no source");
        assert_eq!(none.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            none.message(),
            "subordinate id source is not available for image extraction"
        );
        let err = inputs(P::RootfulHostRoot, None, 0)
            .into_credentials()
            .expect_err("rootful is rejected");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "unsupported isolation privilege for image extraction"
        );
    }

    /// SEC-5・OCI-1: 範囲写像の解決の失敗は区分（uid 0 は `PERMISSION_DENIED`）を保ち、文言は固定にする。
    #[test]
    fn sec5_oci1_5395_subordinate_resolution_failure_keeps_code_with_fixed_message() {
        let (dir, source) = alice_source("5395");
        let err = ExtractInputs {
            privilege: P::RootlessSubordinateIds,
            source: Some(source),
            euid: 0,
            egid: 0,
        }
        .into_credentials()
        .expect_err("uid 0 is rejected");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert_eq!(err.message(), ID_MAP_FAILED_MESSAGE);
    }

    /// SEC-5・CRI-2: 解決の実効 uid / gid は自プロセスのもの。
    #[test]
    fn sec5_cri2_5395_resolve_uses_effective_ids() {
        use std::os::unix::fs::MetadataExt as _;
        // 新しく作ったファイルの所有者は実効 uid / gid（一時ディレクトリに setgid が無い前提）。
        let probe =
            std::env::temp_dir().join(format!("extract-cred-5395-ids-{}", std::process::id()));
        std::fs::write(&probe, b"").expect("probe");
        let meta = std::fs::metadata(&probe).expect("stat");
        let _ = std::fs::remove_file(&probe);
        let got = inputs_with(|| Ok((P::RootlessSingleId, None))).expect("single");
        assert_eq!((got.euid, got.egid), (meta.uid(), meta.gid()));
        assert_eq!(got.privilege, P::RootlessSingleId);
        assert!(got.source.is_none());
    }

    /// SEC-5・CRI-2・#4764: 解決の rootful 拒否は start と同じ区分・文言のまま返し、他の失敗は区分だけ保って固定文言にする。
    #[test]
    fn sec5_cri2_4764_resolve_keeps_rootful_refusal_and_fixes_other_messages() {
        let rootful = inputs_with(|| {
            Err(TraitError::new(
                ErrorCode::PermissionDenied,
                ROOTFUL_REFUSED_MESSAGE,
            ))
        })
        .expect_err("rootful");
        assert_eq!(rootful.code(), ErrorCode::PermissionDenied);
        assert_eq!(
            rootful.message(),
            "the rootful privilege model is permanently refused by policy (SEC-5)"
        );
        let other = inputs_with(|| {
            Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "subordinate id file /etc/subuid is broken",
            ))
        })
        .expect_err("other");
        assert_eq!(other.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            other.message(),
            "failed to resolve the isolation privilege for image extraction"
        );
    }
}

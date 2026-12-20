//! 本番の rootfs 展開設定（`ExtractOptions`）を、start と同じ権限モデルの解決から選ぶ（SEC-5・OCI-1・CRI-2）。
//!
//! 呼び出し元は [`crate::adapter::CriPluginBackends`] で、`ImageService` の pull（`production_pull_config`）と
//! `CreateContainer` の bundle 供給（`bundle_provider_with`）が **同じ 1 回の解決結果**を使う。pull と create で
//! 展開の設定がずれると、cri の unpack-record 照合が `FAILED_PRECONDITION` で拒否するため、出所を 1 つにする。
//!
//! 解決は supervisor の `extract_credentials`、対応表は oci の `layer::extract_identity` にあり、本モジュールは
//! 写像を oci の `IdMap` へ移して `CriError` にするだけ（cli からも同じ部品を使えるよう分けてある）。解決の失敗は縮退させない。
//! 範囲写像の行の特殊ビットは、create が 0700 の bundle を祖先として helper へ渡して保持する（pull は根自身の 0700 で判定）。
//! subuid のずれの照合は cri 側（#4799）。

use fandhe_container_cri::error::CriError;
pub use fandhe_container_oci::layer::extract_identity::{ExtractIdentity, extract_options_for};

/// 本番の解決。Linux は start と同じ解決（`resolve_self_launch_privilege`）の結果を写す。
///
/// - uid（実・実効・保存・fs）のどれかが 0: start と同じ `PERMISSION_DENIED` と固定文言で拒否する（#2241 D1:A）
/// - 他の失敗: 元の区分を保ち、固定の英語の文言（パス・ユーザー名・errno を含めない）
pub fn resolve_extract_identity() -> Result<ExtractIdentity, CriError> {
    #[cfg(target_os = "linux")]
    {
        identity_from(
            fandhe_container_supervisor::extract_credentials::resolve_self_extract_inputs(),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(ExtractIdentity::Unsupported)
    }
}

/// [`resolve_extract_identity`] の `/proc/self/status` の内容だけを差し替えた版（試験専用 feature
/// `rootful-test-support`。uid 0 の拒否 SEC-5 を非 root で通すため）。
/// - 前提: 呼ぶ supervisor の入口は `start-status-test-support` の下にある。`crates/plugin-cri/Cargo.toml` の
///   `rootful-test-support` がその feature を有効にするため、feature の統一に頼らず単独のビルドでも解決する
#[cfg(all(target_os = "linux", feature = "rootful-test-support"))]
pub fn resolve_extract_identity_with_status(
    status_text: &str,
) -> Result<ExtractIdentity, CriError> {
    identity_from(
        fandhe_container_supervisor::extract_credentials::resolve_extract_inputs_with_status(
            status_text,
        ),
    )
}

/// supervisor の解決結果を [`ExtractIdentity`] へ写す。エラーの区分と文言は supervisor のものを保つ。
#[cfg(target_os = "linux")]
fn identity_from(
    inputs: Result<
        fandhe_container_supervisor::extract_credentials::ExtractInputs,
        fandhe_container_core::traits::TraitError,
    >,
) -> Result<ExtractIdentity, CriError> {
    use crate::image_ownership::to_oci_map;
    use fandhe_container_cri::error::CriErrorCode;
    use fandhe_container_supervisor::extract_credentials::{
        ExtractCredentials, ID_MAP_FAILED_MESSAGE,
    };
    let inputs = inputs.map_err(|e| CriError::from(&e))?;
    // 試験専用: userns を作れない環境の既定の集合が範囲写像の helper 展開へ入らないよう 1 対 1 に固定する。
    #[cfg(feature = "pod-holder-test-support")]
    if std::env::var("FANDHE_CONTAINER_TEST_EXTRACT_IDENTITY").is_ok_and(|v| v == "single-id") {
        return Ok(ExtractIdentity::RootlessSingleId {
            uid: inputs.euid,
            gid: inputs.egid,
        });
    }
    let map_err = |e: fandhe_container_core::traits::TraitError| {
        CriError::new(CriError::from(&e).code(), ID_MAP_FAILED_MESSAGE)
    };
    match inputs.into_credentials().map_err(|e| CriError::from(&e))? {
        ExtractCredentials::RootlessSingleId { uid, gid } => {
            Ok(ExtractIdentity::RootlessSingleId { uid, gid })
        }
        ExtractCredentials::RootlessSubordinateIds { uid, gid } => {
            Ok(ExtractIdentity::RootlessSubordinateIds {
                uid: to_oci_map(&uid).map_err(map_err)?,
                gid: to_oci_map(&gid).map_err(map_err)?,
            })
        }
        _ => Err(CriError::new(
            CriErrorCode::Internal,
            "unexpected ownership policy for image extraction",
        )),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use fandhe_container_core::exec::IsolationPrivilege as P;
    use fandhe_container_core::oci_runtime::SubordinateIdSource;
    use fandhe_container_cri::error::CriErrorCode;
    use fandhe_container_supervisor::extract_credentials::ExtractInputs;

    fn inputs(privilege: P, source: Option<SubordinateIdSource>, id: u32) -> ExtractInputs {
        ExtractInputs {
            privilege,
            source,
            euid: id,
            egid: id + 1,
        }
    }

    /// SEC-5・OCI-1: 権限モデルの写し（1 対 1・範囲写像・入力元なし・rootful・uid 0）が区分と文言を保つ。
    #[test]
    fn sec5_oci1_2792_privilege_mapping_rejects_rootful_host_root() {
        assert_eq!(
            identity_from(Ok(inputs(P::RootlessSingleId, None, 1000))).expect("single"),
            ExtractIdentity::RootlessSingleId {
                uid: 1000,
                gid: 1001
            }
        );
        let dir =
            std::env::temp_dir().join(format!("extract-identity-4801-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let (su, sg) = (dir.join("subuid"), dir.join("subgid"));
        std::fs::write(&su, "alice:100000:65536\n").expect("subuid");
        std::fs::write(&sg, "alice:100000:65536\n").expect("subgid");
        let source =
            SubordinateIdSource::with_id_files(Some("alice".to_owned()), &su, &sg).expect("source");
        let maps = source.resolve_id_maps(1000, 1001).expect("maps");
        let got = identity_from(Ok(inputs(
            P::RootlessSubordinateIds,
            Some(source.clone()),
            1000,
        )))
        .expect("subordinate");
        assert_eq!(
            got,
            ExtractIdentity::RootlessSubordinateIds {
                uid: crate::image_ownership::to_oci_map(maps.uid()).expect("uid"),
                gid: crate::image_ownership::to_oci_map(maps.gid()).expect("gid"),
            }
        );
        let zero = identity_from(Ok(inputs(P::RootlessSubordinateIds, Some(source), 0)))
            .expect_err("uid 0 is rejected");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(zero.code(), CriErrorCode::PermissionDenied);
        assert_eq!(
            zero.message(),
            "failed to resolve the id mapping for image extraction"
        );
        let none = identity_from(Ok(inputs(P::RootlessSubordinateIds, None, 1000)))
            .expect_err("no source");
        assert_eq!(none.code(), CriErrorCode::FailedPrecondition);
        assert_eq!(
            none.message(),
            "subordinate id source is not available for image extraction"
        );
        let err = identity_from(Ok(inputs(P::RootfulHostRoot, None, 0)))
            .expect_err("rootful is rejected");
        assert_eq!(err.code(), CriErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "unsupported isolation privilege for image extraction"
        );
    }

    /// SEC-5・CRI-2・#4764: 解決の rootful 拒否は start と同じ区分・文言のまま `CriError` へ写す。
    #[test]
    fn sec5_cri2_4764_rootful_refusal_keeps_code_and_message() {
        use fandhe_container_core::oci_runtime::ROOTFUL_REFUSED_MESSAGE;
        use fandhe_container_core::traits::{ErrorCode, TraitError};
        let rootful = identity_from(Err(TraitError::new(
            ErrorCode::PermissionDenied,
            ROOTFUL_REFUSED_MESSAGE,
        )))
        .expect_err("rootful");
        assert_eq!(rootful.code(), CriErrorCode::PermissionDenied);
        assert_eq!(
            rootful.message(),
            "the rootful privilege model is permanently refused by policy (SEC-5)"
        );
    }

    /// SEC-5・OCI-1・CORE-6・#4798・#5460: 公開の変換と本番の展開の解決が、どちらも共有 fixture の期待と一致する。
    #[test]
    fn sec5_oci1_core6_4798_plugin_cri_matches_shared_fixture() {
        use crate::image_ownership::{ExtractChownMode, extract_ownership_for};
        let dir = crate::test_root::test_root("fc-imgown-fx", "plugin_cri");
        crate::image_ownership_cases::run(
            &dir,
            |r, u, g, in_ns| {
                let mode = if in_ns {
                    ExtractChownMode::InUserNamespace
                } else {
                    ExtractChownMode::InitialNamespace
                };
                extract_ownership_for(r, u, g, mode)
            },
            |inputs| identity_from(Ok(inputs)).map_err(|e| format!("{:?}", e.code())),
        );
    }
}

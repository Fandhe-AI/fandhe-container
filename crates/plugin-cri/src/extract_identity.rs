//! 本番の rootfs 展開設定（`ExtractOptions`）を、start と同じ権限モデルの解決から選ぶ（SEC-5・OCI-1・CRI-2）。
//!
//! 呼び出し元は [`crate::adapter::CriPluginBackends`] で、`ImageService` の pull（`production_pull_config`）と
//! `CreateContainer` の bundle 供給（`bundle_provider_with`）が **同じ 1 回の解決結果**を使う。pull と create で
//! 展開の設定がずれると、cri の unpack-record 照合が `FAILED_PRECONDITION` で拒否するため、出所を 1 つにする。
//!
//! 権限モデルの判定は supervisor の `resolve_self_launch_privilege`（start の `resolve_launch_privilege` と同じ関数・
//! 同じ既定パス）を使い、pull / create と start の食い違いを構造で防ぐ。解決の失敗は既定値へ縮退させず、
//! 固定文言の `CriError` で失敗させる（fail-closed）。
//!
//! 対応表（[`extract_options_for`]）は `RootlessSingleId` が `Keep` + `PreserveIfOwnerMapped`（bundle の閉じ込めを
//! 0700 の祖先で判定する入口が cri 側に結線済み）、`RootlessSubordinateIds` が `ChownInUserNamespace` +
//! `PreserveIfChowned`（写像は start と同じ解決から作る）で、他の行は `Keep` + `Strip`。
//! 範囲写像の行の特殊ビットは、create が 0700 の bundle を祖先として helper へ渡して保持する（pull は根自身の 0700 で判定）。
//! subuid のずれの照合は cri 側（#4799）。

use fandhe_container_cri::error::CriError;
use fandhe_container_oci::layer::extract::{
    ExtractOptions, IdMap, IdRange, OwnershipPolicy, SpecialBitsPolicy,
};

/// 展開設定を選ぶための、自プロセスの権限モデル（start の解決結果の写し）。将来の variant 追加に備え `non_exhaustive`。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtractIdentity {
    /// 非 root・範囲写像なし（1 対 1）。所有者は自 ID のままで `Keep` が正しい。特殊ビットは tar の uid / gid 0 を
    /// 展開プロセスの euid / egid（`uid` / `gid`）へ写す `PreserveIfOwnerMapped` で保持する。bundle の rootfs が 0755 でも、
    /// cri が 0700 の bundle ディレクトリを閉じ込めの祖先として渡すため成り立つ（SEC-5・SEC-1・OCI-2）。
    RootlessSingleId {
        /// 展開プロセスの実効 uid（コンテナの 0 の写像先）。
        uid: u32,
        /// 展開プロセスの実効 gid。
        gid: u32,
    },
    /// 非 root・subuid / subgid の範囲写像あり。コンテナと同じ写像の user namespace の中で `chown` する
    /// `ChownInUserNamespace` + `PreserveIfChowned`。展開は再 exec した helper が行い（`userns_helper`）、
    /// helper が参加した写像と `uid` / `gid` の指紋が違えば書き込みの前に拒否する。削除は `UsernsTreeRemover`。
    /// 写像は start の launcher・helper と同じ解決（`resolve_id_maps`）から作り、要求の入力からは受けない。
    /// 特殊ビットは `PreserveIfChowned`（create は 0700 の bundle を閉じ込めの祖先として helper へ渡す）。
    RootlessSubordinateIds {
        /// uid の写像（コンテナ id → ホスト id）。
        uid: IdMap,
        /// gid の写像。
        gid: IdMap,
    },
    /// 権限モデルを解決できない OS（Linux 以外）。本番の経路には到達しないため `Keep` + `Strip`。
    Unsupported,
}

/// 権限モデルから展開設定を選ぶ対応表（網羅的な `match`。未知の variant を丸めない）。
#[must_use]
pub fn extract_options_for(identity: &ExtractIdentity) -> ExtractOptions {
    match identity {
        ExtractIdentity::RootlessSingleId { uid, gid } => {
            ExtractOptions::new().with_special_bits(SpecialBitsPolicy::PreserveIfOwnerMapped {
                uid: IdRange {
                    container_id: 0,
                    host_id: *uid,
                    count: 1,
                },
                gid: IdRange {
                    container_id: 0,
                    host_id: *gid,
                    count: 1,
                },
            })
        }
        ExtractIdentity::RootlessSubordinateIds { uid, gid } => ExtractOptions::new()
            .with_ownership(OwnershipPolicy::ChownInUserNamespace {
                uid: uid.clone(),
                gid: gid.clone(),
            })
            .with_special_bits(SpecialBitsPolicy::PreserveIfChowned),
        ExtractIdentity::Unsupported => ExtractOptions::new(),
    }
}

/// supervisor の権限モデルを [`ExtractIdentity`] に写す。
///
/// 写すのは rootless の 2 つだけ。`RootfulHostRoot` は解決（`privilege_for_status`）が uid 0 を先に拒否するため
/// 来ないが、`#[non_exhaustive]` の将来の variant と合わせて受けずに拒否する（fail-closed）。
#[cfg(target_os = "linux")]
fn identity_from_privilege(
    privilege: fandhe_container_core::exec::IsolationPrivilege,
    source: Option<&fandhe_container_core::oci_runtime::SubordinateIdSource>,
    euid: u32,
    egid: u32,
) -> Result<ExtractIdentity, CriError> {
    use fandhe_container_core::exec::IsolationPrivilege;
    use fandhe_container_cri::error::CriErrorCode;
    match privilege {
        IsolationPrivilege::RootlessSingleId => Ok(ExtractIdentity::RootlessSingleId {
            uid: euid,
            gid: egid,
        }),
        IsolationPrivilege::RootlessSubordinateIds => {
            use crate::image_ownership::{ExtractChownMode, extract_ownership_for};
            use fandhe_container_supervisor::id_model::RootlessIdResolution;
            // 入力元が無いときに 1 対 1 へ縮退しない（start も同じ前提で拒否する）。
            let source = source.ok_or_else(|| {
                CriError::new(
                    CriErrorCode::FailedPrecondition,
                    "subordinate id source is not available for image extraction",
                )
            })?;
            let policy = extract_ownership_for(
                &RootlessIdResolution::SubordinateIds(source.clone()),
                euid,
                egid,
                ExtractChownMode::InUserNamespace,
            )
            .map_err(|e| {
                CriError::new(
                    CriError::from(&e).code(),
                    "failed to resolve the id mapping for image extraction",
                )
            })?;
            let OwnershipPolicy::ChownInUserNamespace { uid, gid } = policy else {
                return Err(CriError::new(
                    CriErrorCode::Internal,
                    "unexpected ownership policy for image extraction",
                ));
            };
            Ok(ExtractIdentity::RootlessSubordinateIds { uid, gid })
        }
        _ => Err(CriError::new(
            CriErrorCode::FailedPrecondition,
            "unsupported isolation privilege for image extraction",
        )),
    }
}

/// 実効 uid / gid（`/proc/self/status`。`current_euid` と同じ上限つきの読み方）。読めなければ `Err`（縮退しない）。
#[cfg(target_os = "linux")]
fn current_euid_egid() -> Result<(u32, u32), ()> {
    use std::io::Read as _;
    let mut text = String::new();
    std::fs::File::open("/proc/self/status")
        .and_then(|f| f.take(64 * 1024).read_to_string(&mut text))
        .map_err(|_| ())?;
    let snap = fandhe_container_supervisor::privilege::parse_proc_status(&text).map_err(|_| ())?;
    Ok((snap.uid.effective, snap.gid.effective))
}

/// 本番の解決。Linux は start と同じ解決（`resolve_self_launch_privilege`）の結果を写す。
///
/// - uid（実・実効・保存・fs）のどれかが 0: start と同じ `PERMISSION_DENIED` と固定文言で拒否する（#2241 D1:A）
/// - 他の失敗: 元の区分を保ち、固定の英語の文言（パス・ユーザー名・errno を含めない）
pub fn resolve_extract_identity() -> Result<ExtractIdentity, CriError> {
    #[cfg(target_os = "linux")]
    {
        resolve_with(fandhe_container_supervisor::start_entry::resolve_self_launch_privilege)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(ExtractIdentity::Unsupported)
    }
}

/// [`resolve_extract_identity`] の `/proc/self/status` の内容だけを差し替えた版（試験専用 feature
/// `rootful-test-support`。uid 0 の拒否 SEC-5 を非 root で通すため）。
#[cfg(all(target_os = "linux", feature = "rootful-test-support"))]
pub fn resolve_extract_identity_with_status(
    status_text: &str,
) -> Result<ExtractIdentity, CriError> {
    resolve_with(|| {
        fandhe_container_supervisor::start_entry::resolve_launch_privilege_with_status(status_text)
    })
}

/// 権限モデルの解決（`resolve`）の結果を [`ExtractIdentity`] へ写す。rootful の拒否は start と同じ文言のまま返す。
#[cfg(target_os = "linux")]
fn resolve_with(
    resolve: impl FnOnce() -> Result<
        (
            fandhe_container_core::exec::IsolationPrivilege,
            Option<fandhe_container_core::oci_runtime::SubordinateIdSource>,
        ),
        fandhe_container_core::traits::TraitError,
    >,
) -> Result<ExtractIdentity, CriError> {
    use fandhe_container_core::oci_runtime::ROOTFUL_REFUSED_MESSAGE;
    let (privilege, source) = resolve().map_err(|e| {
        let message = if e.message() == ROOTFUL_REFUSED_MESSAGE {
            ROOTFUL_REFUSED_MESSAGE
        } else {
            "failed to resolve the isolation privilege for image extraction"
        };
        CriError::new(CriError::from(&e).code(), message)
    })?;
    let (euid, egid) = current_euid_egid().map_err(|()| {
        CriError::failed_precondition("cannot determine the plugin process credentials")
    })?;
    // 試験専用: userns を作れない環境の既定の集合が範囲写像の helper 展開へ入らないよう 1 対 1 に固定する。
    #[cfg(feature = "pod-holder-test-support")]
    if std::env::var("FANDHE_CONTAINER_TEST_EXTRACT_IDENTITY").is_ok_and(|v| v == "single-id") {
        return Ok(ExtractIdentity::RootlessSingleId {
            uid: euid,
            gid: egid,
        });
    }
    identity_from_privilege(privilege, source.as_ref(), euid, egid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_map(host: u32) -> IdMap {
        IdMap::new(vec![
            IdRange {
                container_id: 0,
                host_id: host,
                count: 1,
            },
            IdRange {
                container_id: 1,
                host_id: 100_000,
                count: 65_536,
            },
        ])
        .expect("valid map")
    }

    /// SEC-5・OCI-1: 対応表は `RootlessSingleId` が `PreserveIfOwnerMapped`（0 → euid / egid の 1 行）、
    /// `RootlessSubordinateIds` が `ChownInUserNamespace` + `PreserveIfChowned`（写像そのまま）で、他は既定。
    #[test]
    fn sec5_oci1_2792_extract_options_table() {
        let sub = extract_options_for(&ExtractIdentity::RootlessSubordinateIds {
            uid: sample_map(1000),
            gid: sample_map(1001),
        });
        assert_eq!(
            sub,
            ExtractOptions::new()
                .with_ownership(OwnershipPolicy::ChownInUserNamespace {
                    uid: sample_map(1000),
                    gid: sample_map(1001),
                })
                .with_special_bits(SpecialBitsPolicy::PreserveIfChowned)
        );
        assert_eq!(
            extract_options_for(&ExtractIdentity::Unsupported),
            ExtractOptions::new()
        );
        let want =
            ExtractOptions::new().with_special_bits(SpecialBitsPolicy::PreserveIfOwnerMapped {
                uid: IdRange {
                    container_id: 0,
                    host_id: 1000,
                    count: 1,
                },
                gid: IdRange {
                    container_id: 0,
                    host_id: 1001,
                    count: 1,
                },
            });
        assert_eq!(
            extract_options_for(&ExtractIdentity::RootlessSingleId {
                uid: 1000,
                gid: 1001
            }),
            want
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sec5_oci1_2792_privilege_mapping_rejects_rootful_host_root() {
        use fandhe_container_core::exec::IsolationPrivilege as P;
        use fandhe_container_core::oci_runtime::SubordinateIdSource;
        use fandhe_container_cri::error::CriErrorCode;
        assert_eq!(
            identity_from_privilege(P::RootlessSingleId, None, 1000, 1001).expect("single"),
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
        let got = identity_from_privilege(P::RootlessSubordinateIds, Some(&source), 1000, 1001)
            .expect("subordinate");
        let maps = source.resolve_id_maps(1000, 1001).expect("maps");
        assert_eq!(
            got,
            ExtractIdentity::RootlessSubordinateIds {
                uid: crate::image_ownership::to_oci_map(maps.uid()).expect("uid"),
                gid: crate::image_ownership::to_oci_map(maps.gid()).expect("gid"),
            }
        );
        let _ = std::fs::remove_dir_all(&dir);
        let none = identity_from_privilege(P::RootlessSubordinateIds, None, 1000, 1001)
            .expect_err("no source");
        assert_eq!(none.code(), CriErrorCode::FailedPrecondition);
        assert_eq!(
            none.message(),
            "subordinate id source is not available for image extraction"
        );
        let err = identity_from_privilege(P::RootfulHostRoot, None, 0, 0)
            .expect_err("rootful is rejected");
        assert_eq!(err.code(), CriErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "unsupported isolation privilege for image extraction"
        );
    }

    /// SEC-5・OCI-1: 範囲写像の解決の失敗は区分（uid 0 は `PERMISSION_DENIED`）を保ち、文言は固定にする。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec5_oci1_5395_subordinate_resolution_failure_keeps_code_with_fixed_message() {
        use fandhe_container_core::exec::IsolationPrivilege as P;
        use fandhe_container_core::oci_runtime::SubordinateIdSource;
        use fandhe_container_cri::error::CriErrorCode;
        let dir =
            std::env::temp_dir().join(format!("extract-identity-5395-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let (su, sg) = (dir.join("subuid"), dir.join("subgid"));
        std::fs::write(&su, "alice:100000:65536\n").expect("subuid");
        std::fs::write(&sg, "alice:100000:65536\n").expect("subgid");
        let source =
            SubordinateIdSource::with_id_files(Some("alice".to_owned()), &su, &sg).expect("source");
        let err = identity_from_privilege(P::RootlessSubordinateIds, Some(&source), 0, 0)
            .expect_err("uid 0 is rejected");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(err.code(), CriErrorCode::PermissionDenied);
        assert_eq!(
            err.message(),
            "failed to resolve the id mapping for image extraction"
        );
    }

    /// SEC-5・CRI-2: 解決が 1 対 1 なら、自プロセスの実効 uid / gid を写像先にする。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec5_cri2_5395_resolve_single_id_uses_effective_ids() {
        use fandhe_container_core::exec::IsolationPrivilege as P;
        use std::os::unix::fs::MetadataExt as _;
        // 新しく作ったファイルの所有者は実効 uid / gid（一時ディレクトリに setgid が無い前提）。
        let probe =
            std::env::temp_dir().join(format!("extract-identity-5395-ids-{}", std::process::id()));
        std::fs::write(&probe, b"").expect("probe");
        let meta = std::fs::metadata(&probe).expect("stat");
        let _ = std::fs::remove_file(&probe);
        let got = resolve_with(|| Ok((P::RootlessSingleId, None))).expect("single");
        assert_eq!(
            got,
            ExtractIdentity::RootlessSingleId {
                uid: meta.uid(),
                gid: meta.gid()
            }
        );
    }

    /// SEC-5・CRI-2・#4764: 解決の rootful 拒否は start と同じ区分・文言のまま返し、他の失敗は区分だけ保って固定文言にする。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec5_cri2_4764_resolve_keeps_rootful_refusal_and_fixes_other_messages() {
        use fandhe_container_core::oci_runtime::ROOTFUL_REFUSED_MESSAGE;
        use fandhe_container_core::traits::{ErrorCode, TraitError};
        use fandhe_container_cri::error::CriErrorCode;
        let rootful = resolve_with(|| {
            Err(TraitError::new(
                ErrorCode::PermissionDenied,
                ROOTFUL_REFUSED_MESSAGE,
            ))
        })
        .expect_err("rootful");
        assert_eq!(rootful.code(), CriErrorCode::PermissionDenied);
        assert_eq!(
            rootful.message(),
            "the rootful privilege model is permanently refused by policy (SEC-5)"
        );
        let other = resolve_with(|| {
            Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "subordinate id file /etc/subuid is broken",
            ))
        })
        .expect_err("other");
        assert_eq!(other.code(), CriErrorCode::FailedPrecondition);
        assert_eq!(
            other.message(),
            "failed to resolve the isolation privilege for image extraction"
        );
    }
}

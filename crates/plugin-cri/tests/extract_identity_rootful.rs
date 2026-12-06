//! 展開設定の権限の解決（`resolve_extract_identity`）が uid 0 を start と同じ区分・固定文言で拒否することの結合試験
//! （CRI-2・SEC-5・#4764）。`/proc/self/status` の内容だけを注入する試験専用の入口で、非 root のまま uid 0 を与える。
//! plugin-cri は起動時にこの解決を行い、失敗すると起動しない（`docs/setup/linux.md`）。Linux 限定。

#![cfg(all(target_os = "linux", feature = "rootful-test-support"))]

use fandhe_container_core::traits::ErrorCode;
use fandhe_container_cri::error::CriErrorCode;
use fandhe_container_plugin_cri::extract_identity::resolve_extract_identity_with_status;
use fandhe_container_supervisor::start_entry::resolve_launch_privilege_with_status;

const ROOTFUL_REFUSED: &str =
    "the rootful privilege model is permanently refused by policy (SEC-5)";

fn status(uid: &str) -> String {
    format!(
        "Name:\tx\nUid:\t{uid}\nGid:\t1000\t1000\t1000\t1000\nGroups:\t\nNoNewPrivs:\t0\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n"
    )
}

/// CRI-2・SEC-5: uid のどの位置（実・実効・保存・fs）が単独で 0 でも、展開設定の解決は start の判定
/// （`privilege_for_status`）と同じ `PERMISSION_DENIED` と固定文言で失敗する（`HostRoot` へ進まない）。
#[test]
fn cri2_sec5_4764_extract_identity_refuses_rootful_like_start() {
    for uid in [
        "0\t0\t0\t0",
        "0\t1000\t1000\t1000",
        "1000\t0\t1000\t1000",
        "1000\t1000\t0\t1000",
        "1000\t1000\t1000\t0",
    ] {
        let text = status(uid);
        let start = resolve_launch_privilege_with_status(&text).expect_err(uid);
        assert_eq!(start.code(), ErrorCode::PermissionDenied, "{uid}");
        assert_eq!(start.message(), ROOTFUL_REFUSED, "{uid}");
        let err = resolve_extract_identity_with_status(&text).expect_err(uid);
        assert_eq!(err.code(), CriErrorCode::PermissionDenied, "{uid}");
        assert_eq!(err.message(), ROOTFUL_REFUSED, "{uid}");
    }
}

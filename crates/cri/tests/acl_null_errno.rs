//! 拡張 ACL の取得が errno を設定せずに `NULL` を返したとき、socket dir の準備が拒否することの結合試験
//! （SEC-4・PLUG-12・#5217）。取得の差し替えは `acl-test-support` feature の入口で、プロセス全体に効くため
//! この試験バイナリには 1 件だけ置く。macOS 限定（Linux・Windows は拡張 ACL を見ない）。
#![cfg(target_os = "macos")]

use fandhe_container_cri::acl_test_support::set_acl_null_without_errno;
use fandhe_container_cri::error::CriErrorCode;
use fandhe_container_cri::shim_v2::bootstrap::prepare_socket_dir;

#[test]
fn sec4_5217_null_acl_without_errno_rejects_socket_dir() {
    let base = std::env::temp_dir().join(format!("fc-cri-5217-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir(&base).expect("create base");
    // umask に左右されず、祖先の検査（group / other 書き込み不可）を通す。
    std::fs::set_permissions(&base, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .expect("chmod base");
    let dir = base.join("sock");
    // 陰性対照: 差し替えなしでは準備が通る。
    prepare_socket_dir(&dir).expect("prepare without substitution");

    set_acl_null_without_errno(true);
    let got = prepare_socket_dir(&dir);
    set_acl_null_without_errno(false);
    let _ = std::fs::remove_dir_all(&base);

    let err = got.expect_err("stale ENOENT with NULL must not mean no ACL");
    assert_eq!(err.code(), CriErrorCode::Internal);
    assert_eq!(err.message(), "cannot inspect the ACL of the socket dir");
}

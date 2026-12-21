//! peer 拒否の監査行の `socket_path` の上限の結合試験（ERR-4・SEC-4・PLUG-12・#4775）。
//!
//! 公開 API（`PeerAuthRejection::new`・`to_json_line`・`PEER_AUTH_SOCKET_PATH_MAX_BYTES`）だけを使い、
//! 上限を超えるパスは上限まで切り詰めて `"truncated":true` が付き、上限以下は印が付かないことを
//! 具体値で照合する。実 socket は `sockaddr_un` の上限を超えるパスを作れないため、イベントを直接作る。

use std::path::Path;

use fandhe_container_plugin::{
    PEER_AUTH_SOCKET_PATH_MAX_BYTES, PeerAuthOp, PeerAuthRejectReason, PeerAuthRejection,
    PluginErrorCode,
};

/// 期待する拒否行（キー順は `to_json_line` の固定順）。`tail` は `socket_path` の後ろに付くキー。
fn line(socket_path: &str, tail: &str) -> String {
    format!(
        "{{\"event\":\"plugin_peer_auth\",\"op\":\"connect\",\"outcome\":\"error\",\"reason\":\"peer_uid_mismatch\",\"code\":\"PERMISSION_DENIED\",\"expected_uid\":1000,\"peer_uid\":1001,\"socket_path\":\"{socket_path}\"{tail}}}"
    )
}

fn rejection(p: &Path) -> String {
    PeerAuthRejection::new(
        PeerAuthOp::Connect,
        PeerAuthRejectReason::UidMismatch,
        PluginErrorCode::PermissionDenied,
        1000,
        Some(1001),
        p,
    )
    .to_json_line()
}

/// ERR-4・SEC-4: 上限を超えるパスは上限（512 バイト）まで切り詰め、末尾に `"truncated":true` が付く。
#[test]
fn err4_sec4_peer_auth_line_truncates_long_socket_path() {
    assert_eq!(PEER_AUTH_SOCKET_PATH_MAX_BYTES, 512);
    let raw = format!("/run/{}", "b".repeat(2000));
    let kept = format!("/run/{}", "b".repeat(512 - "/run/".len()));
    assert_eq!(
        rejection(Path::new(&raw)),
        line(&kept, ",\"truncated\":true")
    );
}

/// ERR-4・SEC-4: 上限ちょうどのパスは切り詰めず、`truncated` キーも付かない。
#[test]
fn err4_sec4_peer_auth_line_keeps_socket_path_at_limit() {
    let raw = format!("/run/{}", "b".repeat(512 - "/run/".len()));
    assert_eq!(rejection(Path::new(&raw)), line(&raw, ""));
}

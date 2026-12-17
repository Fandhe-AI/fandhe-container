//! CDI の完全修飾名の解決の結合試験（GPU-1・CRI-2・REPAIR-10(d)・REPAIR-12）。
//!
//! 公開 API `resolve_cdi_devices` で、ホストの `/etc/cdi`・`/var/run/cdi` を走査する前に返る拒否を具体値で照合する
//! （走査の結果はホストに依存するため、単体試験 `cdi_resolve::tests` が一時ディレクトリで照合する）。
#![cfg(unix)]

use fandhe_container_gpu::cdi_edits::CDI_EDITS_MAX_REQUESTED_DEVICES;
use fandhe_container_gpu::cdi_resolve::{CDI_DEFAULT_SPEC_DIRS, resolve_cdi_devices};
use fandhe_container_gpu::cdi_spec::CdiSpecErrorCode;

/// GPU-1: 既定のディレクトリは上流と同じ順（後ろほど優先）。
#[test]
fn gpu1_default_spec_dirs_match_upstream_order() {
    assert_eq!(CDI_DEFAULT_SPEC_DIRS, ["/etc/cdi", "/var/run/cdi"]);
}

/// GPU-1・CRI-2: 形式の不正は走査の前に InvalidArgument。message に入力を含めない。
#[test]
fn gpu1_malformed_names_are_rejected_before_scanning() {
    for name in [
        "gpu0",
        "nvidia.com/gpu",
        "nvidia.com/gpu=",
        "/gpu=0",
        "nvidia.com/gpu=0/x",
    ] {
        let e = resolve_cdi_devices(&[name]).unwrap_err();
        assert_eq!(e.code().as_str(), "INVALID_ARGUMENT", "{name}");
        assert_eq!(
            e.message(),
            "CDI device name is not a fully qualified vendor/class=name"
        );
    }
}

/// GPU-1: 空の要求は InvalidArgument、件数・長さの超過は ResourceExhausted（どれも走査の前）。
#[test]
fn gpu1_request_limits_are_checked_before_scanning() {
    let e = resolve_cdi_devices(&[]).unwrap_err();
    assert_eq!(e.code(), CdiSpecErrorCode::InvalidArgument);
    let many = vec!["nvidia.com/gpu=0"; CDI_EDITS_MAX_REQUESTED_DEVICES + 1];
    let e = resolve_cdi_devices(&many).unwrap_err();
    assert_eq!(e.code(), CdiSpecErrorCode::ResourceExhausted);
    let long = format!("nvidia.com/gpu={}", "a".repeat(300));
    let e = resolve_cdi_devices(&[&long]).unwrap_err();
    assert_eq!(e.code(), CdiSpecErrorCode::ResourceExhausted);
}

/// ERR-1: 信頼できない spec ディレクトリの code 名は固定。
#[test]
fn err1_permission_denied_wire_name_is_fixed() {
    assert_eq!(
        CdiSpecErrorCode::PermissionDenied.as_str(),
        "PERMISSION_DENIED"
    );
    assert_eq!(
        CdiSpecErrorCode::from_name("PERMISSION_DENIED"),
        Some(CdiSpecErrorCode::PermissionDenied)
    );
}

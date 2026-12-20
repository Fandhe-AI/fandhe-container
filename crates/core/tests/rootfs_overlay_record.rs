//! overlay の rootfs の記録（契約 17）の入力の検証の結合試験（OCI-2・OCI-5）。
//!
//! 公開 API の `RootfsOverlayRecord` だけを crate の外から呼ぶ。状態ストアを使わないので OS を限定しない
//! （ストアを通す試験は Linux 限定の `oci_create_rootfs_overlay.rs`）。

use std::path::Path;

use fandhe_container_core::traits::{ErrorCode, RootfsOverlayRecord, TraitError};

fn record(lower: &str) -> Result<RootfsOverlayRecord, TraitError> {
    RootfsOverlayRecord::new(lower.into(), "ov/upper".into(), "ov/work".into())
}

/// OCI-5・#5462: lower はちょうど 4096 バイトの入力まで受け、正規化した値を返す。
#[test]
fn oci5_5462_overlay_lower_of_exactly_4096_bytes_is_accepted() {
    let plain = format!("/{}", "a".repeat(4095));
    for (input, want) in [
        (plain.clone(), plain.as_str()),
        (format!("{}s", "/".repeat(4095)), "/s"),
        (format!("{}/s", "/.".repeat(2047)), "/s"),
    ] {
        assert_eq!(input.len(), 4096);
        let rec = record(&input).expect("4096 bytes are accepted");
        assert_eq!(
            (rec.lower(), rec.upper(), rec.work()),
            (Path::new(want), Path::new("ov/upper"), Path::new("ov/work"))
        );
    }
}

/// OCI-5・#5462: 4097 バイトの入力は、正規化すると短くなるもの（`//`・`/.` の連なり）も拒む。
#[test]
fn oci5_5462_overlay_lower_over_4096_bytes_is_rejected_before_normalizing() {
    for input in [
        format!("/{}", "a".repeat(4096)),
        format!("{}s", "/".repeat(4096)),
        format!("{}//s", "/.".repeat(2047)),
    ] {
        assert_eq!(input.len(), 4097);
        let e = record(&input).expect_err("4097 bytes are rejected");
        assert_eq!(
            (e.code(), e.message()),
            (ErrorCode::InvalidArgument, "overlay lower path is too long")
        );
    }
}

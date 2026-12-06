//! 中継できないホストで起動役が成功を装わずに終えることの照合（REPAIR-3・ERR-2・WIN-1）。
//!
//! 中継できないホストの挙動のため Windows では動かさない。Windows では main の本体 `run` を
//! tests/relay.rs が偽 wsl.exe で通す。
#![cfg(not(windows))]

use std::process::Command;

#[path = "../../core/tests/support/reap.rs"]
mod reap;

#[test]
fn win1_repair3_4674_host_launcher_does_not_fake_success() {
    // 期限を過ぎたら子を kill・回収して失敗させる（REPAIR-5）。
    let out = reap::output_within(
        Command::new(env!("CARGO_BIN_EXE_fandhe-container-windows-host")).arg("create"),
        reap::reap_within(),
    )
    .expect("host launcher finishes in time");
    assert!(out.stdout.is_empty());
    let unimplemented = "{\"source\":\"host-launcher\",\"code\":\"UNIMPLEMENTED\",\"message\":\"relay to the WSL2 guest is not available on this host\"}\n";
    assert_eq!(
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).as_ref()
        ),
        (Some(8), unimplemented)
    );
}

/// WIN-1・OCI-5・ERR-2: パス・コンテナ ID の拒否は wsl.exe の解決より前に `INVALID_ARGUMENT`（終了コード 2）で、パスを載せない。
#[test]
fn win1_err2_4677_path_args_rejected_before_wsl() {
    let cases: [(&[&str], &str); 3] = [
        (
            &["--root", "C:\\state", "list"],
            "--root must be an absolute guest path starting with /",
        ),
        (
            &["create", "--bundle", "C:\\a\\CON.txt", "c1"],
            "a host path argument cannot be mapped to the WSL2 guest",
        ),
        (
            &["create", "--bundle", "C:\\b", "a/b"],
            "the container id cannot be used to name a WSL2 shared mount",
        ),
    ];
    for (argv, message) in cases {
        let out = reap::output_within(
            Command::new(env!("CARGO_BIN_EXE_fandhe-container-windows-host")).args(argv),
            reap::reap_within(),
        )
        .expect("host launcher finishes in time");
        assert!(out.stdout.is_empty());
        assert_eq!(out.status.code(), Some(2), "{argv:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!(
                "{{\"source\":\"host-launcher\",\"code\":\"INVALID_ARGUMENT\",\"message\":\"{message}\"}}\n"
            )
        );
    }
}

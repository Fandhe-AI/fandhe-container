//! 起動役のスタブが成功を装わないことの照合（REPAIR-3・ERR-2・WIN-1。中継の実装は #4674）。

use std::process::Command;

#[path = "../../core/tests/support/reap.rs"]
mod reap;

#[test]
fn win1_repair3_4672_host_launcher_stub_fails_closed() {
    // 期限を過ぎたら子を kill・回収して失敗させる（REPAIR-5）。
    let out = reap::output_within(
        Command::new(env!("CARGO_BIN_EXE_fandhe-container-windows-host")).arg("create"),
        reap::reap_within(),
    )
    .expect("host launcher finishes in time");
    assert_eq!(out.status.code(), Some(8));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "{\"source\":\"host-launcher\",\"code\":\"UNIMPLEMENTED\",\"message\":\"relay to the WSL2 guest is not implemented\"}\n"
    );
}

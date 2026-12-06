//! 起動役が distro 選択の手前で成功を装わずに終えることの照合（REPAIR-3・ERR-2・WIN-1。選択は #4676）。

use std::process::Command;

#[path = "../../core/tests/support/reap.rs"]
mod reap;

#[test]
fn win1_repair3_4674_host_launcher_stops_before_distro_selection() {
    // 期限を過ぎたら子を kill・回収して失敗させる（REPAIR-5）。
    let out = reap::output_within(
        Command::new(env!("CARGO_BIN_EXE_fandhe-container-windows-host")).arg("create"),
        reap::reap_within(),
    )
    .expect("host launcher finishes in time");
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let unimplemented = "{\"source\":\"host-launcher\",\"code\":\"UNIMPLEMENTED\",\"message\":\"relay to the WSL2 guest is not available on this host\"}\n";
    let precondition = "{\"source\":\"host-launcher\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"wsl.exe is not available. Install WSL with: wsl --install\"}\n";
    // WSL の無い Windows では wsl.exe の解決で止まる。
    let ok = (out.status.code(), stderr.as_ref()) == (Some(8), unimplemented)
        || (cfg!(windows) && (out.status.code(), stderr.as_ref()) == (Some(5), precondition));
    assert!(ok, "{:?} {stderr}", out.status.code());
}

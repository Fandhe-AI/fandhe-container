//! 起動役のスタブが成功を装わないことの照合（REPAIR-3・ERR-2・WIN-1。中継の実装は #4674）。

use std::process::Command;

#[test]
fn win1_repair3_4672_host_launcher_stub_fails_closed() {
    let out = Command::new(env!("CARGO_BIN_EXE_fandhe-container-windows-host"))
        .arg("create")
        .output()
        .expect("spawn host launcher");
    assert_eq!(out.status.code(), Some(8));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "{\"source\":\"host-launcher\",\"code\":\"UNIMPLEMENTED\",\"message\":\"relay to the WSL2 guest is not implemented\"}\n"
    );
}

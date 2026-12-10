//! `Vm::connect_vsock` の上限と期限の結合試験（MAC-4・REPAIR-5・#5239）。
//!
//! - 既定集合（3 OS）: 公開の上限の定数とエラーの code / message を具体値で照合する
//! - 実機試験（`#[ignore]`・macOS 限定）: 完了しない要求で枠が上限で止まり、停止と再起動の後の結果を
//!   公開入口で確かめる。実機の担当は #2282
//! - 締め切り後にキューで実行された要求を VZ へ出さないこと、停止・再起動で枠が戻らず上限で固定のエラーが続くこと
//!   （#5382 までの限界）は、公開 API から VZ の block の保持を作れないため、偽の VM を差し込む
//!   `src/vm/driver_tests.rs` の試験で照合する

use fandhe_container_platform_macos::vsock::{MAX_VSOCK_CONNECTS_IN_FLIGHT, VsockConnectError};

/// MAC-4・REPAIR-5・ERR-1・#5239: 枠の上限は 8 で、尽きたときのエラーの message に上限値を含む。
#[test]
fn repair5_5239_in_flight_limit_and_error() {
    assert_eq!(MAX_VSOCK_CONNECTS_IN_FLIGHT, 8);
    let in_flight = VsockConnectError::TooManyInFlight {
        limit: MAX_VSOCK_CONNECTS_IN_FLIGHT,
    };
    assert_eq!(
        in_flight.to_string(),
        "vsock.too_many_in_flight: too many vsock connections in flight (limit 8)"
    );
}

#[cfg(target_os = "macos")]
#[path = "support/common.rs"]
mod common;
#[cfg(target_os = "macos")]
#[path = "support/vm_guest.rs"]
mod vm_guest;

/// MAC-4・REPAIR-5・#5239: 実機の VM で、待ち受けの無いポートへの期限切れを上限 + 1 回続けると、
/// `TooManyInFlight` は期限切れが上限回数に達した後にしか出ず、停止後は `NotRunning`。
/// 枠は停止・再起動では戻さないため、停止前に枠が尽きていれば再起動後も `TooManyInFlight` があり得る
/// （VZ が停止で block を解放すれば戻る。どちらかは stderr の `vsock_connect: after restart` 行に残す）。
/// 停止前に枠が尽きていなければ、再起動後に拒否されない。
///
/// 実機前提（実機 macOS 13 以上・`com.apple.security.virtualization` 付き署名・ゲスト資産）。実機の担当は #2282。
/// VZ が期限切れの block を解放するか・ゲストが RST を返すか（`ConnectFailed`）は環境依存のため、結果の内訳は
/// stderr の `vsock_connect:` 行に残して #2282 で記録する。
#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires real macOS 13+ with Virtualization.framework, a codesigned test binary and guest assets; see #2282"]
fn repair5_5239_real_vm_timeouts_and_in_flight_limit() {
    use std::time::Duration;

    use common::Scratch;
    use fandhe_container_platform_macos::vm::{MIN_OP_TIMEOUT, OpTimeouts, Vm, VmState};
    use fandhe_container_platform_macos::vsock::VsockPort;
    use vm_guest::{GuestAssets, console_boot_spec};

    /// ゲストが待ち受けない想定のポート。
    const PORT: u32 = 49_999;

    let assets = GuestAssets::from_env("FANDHE_CONTAINER_MACOS_VM_KERNEL is required");
    let s = Scratch::new("vsock-connect", true);
    let log = s.dir.join("console.log");
    eprintln!("vsock_connect: console log at {}", log.display());
    let timeouts = OpTimeouts::try_new(
        Duration::from_secs(30),
        Duration::from_secs(15),
        Duration::from_secs(5),
    )
    .expect("timeouts");
    let vm = Vm::launch(&console_boot_spec(&assets, &log), timeouts)
        .unwrap_or_else(|e| panic!("launch failed: code={} message={}", e.code(), e.message()));
    assert_eq!(vm.state(), VmState::Running);
    let port = VsockPort::try_new(PORT).expect("port");

    let (mut timeout, mut failed, mut too_many) = (0usize, 0usize, 0usize);
    for _ in 0..=MAX_VSOCK_CONNECTS_IN_FLIGHT {
        match vm.connect_vsock(port, MIN_OP_TIMEOUT) {
            Err(VsockConnectError::Timeout { port: p, after }) => {
                assert_eq!((p, after), (PORT, MIN_OP_TIMEOUT));
                timeout += 1;
            }
            Err(VsockConnectError::ConnectFailed { port: p, .. }) => {
                assert_eq!(p, PORT);
                failed += 1;
            }
            Err(VsockConnectError::TooManyInFlight { limit }) => {
                assert_eq!(limit, MAX_VSOCK_CONNECTS_IN_FLIGHT);
                // 枠が尽きるには、完了しないまま期限切れになった要求が上限回数要る。
                assert!(timeout >= MAX_VSOCK_CONNECTS_IN_FLIGHT, "timeout={timeout}");
                too_many += 1;
            }
            other => panic!("unexpected result: {:?}", other.map(|_| ())),
        }
    }
    eprintln!(
        "vsock_connect: timeout={timeout} connect_failed={failed} too_many_in_flight={too_many}"
    );

    vm.shutdown().expect("shutdown");
    assert_eq!(
        vm.connect_vsock(port, MIN_OP_TIMEOUT).map(|_| ()),
        Err(VsockConnectError::NotRunning)
    );
    vm.start().expect("restart");
    match vm.connect_vsock(port, MIN_OP_TIMEOUT) {
        Err(VsockConnectError::Timeout { .. } | VsockConnectError::ConnectFailed { .. }) => {
            eprintln!("vsock_connect: after restart slots=available");
        }
        Err(VsockConnectError::TooManyInFlight { limit }) if too_many > 0 => {
            assert_eq!(limit, MAX_VSOCK_CONNECTS_IN_FLIGHT);
            eprintln!("vsock_connect: after restart slots=exhausted");
        }
        other => panic!("unexpected result after restart: {:?}", other.map(|_| ())),
    }
    vm.shutdown().expect("shutdown");
}

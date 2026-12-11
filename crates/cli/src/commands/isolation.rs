//! `create --isolation` の OS ごとの可否（CLI-1・STACK-1・MAC-4・MVM-1・WIN-1・#2283）。
//!
//! - macOS の `shared-vm` は既定（保持役への中継）と同じ経路で受ける
//! - macOS の `vm` は容量 1 の保持役へ中継する（#5437。構成は docs/design/macos-isolation-vm.md）。
//!   Linux・Windows は未実装（Linux は #5438）
//! - Linux の `shared-vm` は対象外。ただし Windows ホストからの中継（印 [`WINDOWS_HOST_RELAY_ENV`]）では
//!   WSL2 の VM が既定なので、既定と同じ意味で受ける（WIN-1・#5439。`up` の子の create は印を継ぐ）
//!
//! 受けない指定は状態ルートを作る前に `UNIMPLEMENTED` の固定文言で返す（ERR-1）。

use fandhe_container_core::traits::ErrorCode;
use fandhe_container_stack::schema::Isolation;

use crate::error::CliError;

pub(super) const MSG_UNIMPLEMENTED: &str = "isolation mode is not implemented on this platform";

/// Windows ホストの補助が `WSLENV` 経由でゲストの cli へ渡す内部用の印（値は `1`）。
///
/// 書き手は crates/platform-windows の `wsl2::WINDOWS_HOST_RELAY_ENV`（同じ名前）。偽っても `shared-vm` が
/// 既定と同じ意味になるだけで、権限の判断には使わない。
const WINDOWS_HOST_RELAY_ENV: &str = "FANDHE_CONTAINER_INTERNAL_WINDOWS_HOST_RELAY";

/// 指定が今の OS で受けられないなら `UNIMPLEMENTED` を返す。省略（各 OS の既定）は常に受ける。
pub(super) fn unwired(isolation: Option<Isolation>) -> Option<CliError> {
    let relayed = cfg!(target_os = "linux")
        && std::env::var_os(WINDOWS_HOST_RELAY_ENV).is_some_and(|v| v == "1");
    unwired_with(isolation, relayed)
}

fn unwired_with(isolation: Option<Isolation>, windows_relayed: bool) -> Option<CliError> {
    let wired = match isolation {
        None => true,
        Some(Isolation::SharedVm) => cfg!(target_os = "macos") || windows_relayed,
        Some(Isolation::Vm) => cfg!(target_os = "macos"),
    };
    (!wired).then(|| CliError::new(ErrorCode::Unimplemented, MSG_UNIMPLEMENTED))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WIN-1・CLI-1・MAC-4・#5439・#5437: 中継の印があれば `shared-vm` を受ける。`vm` は印に依らず
    /// macOS だけで受ける。
    #[test]
    fn win1_cli1_5439_windows_relay_accepts_shared_vm_only() {
        let code = |iso, relayed| unwired_with(iso, relayed).map(|e| e.code());
        let vm = (!cfg!(target_os = "macos")).then_some(ErrorCode::Unimplemented);
        for relayed in [false, true] {
            assert_eq!(code(None, relayed), None);
            assert_eq!(code(Some(Isolation::Vm), relayed), vm);
        }
        assert_eq!(code(Some(Isolation::SharedVm), true), None);
        let without = (!cfg!(target_os = "macos")).then_some(ErrorCode::Unimplemented);
        assert_eq!(code(Some(Isolation::SharedVm), false), without);
    }
}

//! `create --isolation` の OS ごとの可否（CLI-1・STACK-1・MAC-4・MVM-1・WIN-1・#2283）。
//!
//! - macOS の `shared-vm` は既定（保持役への中継）と同じ経路で受ける
//! - `vm` はどの OS も未実装（macOS は #5437・Linux は #5438）
//! - Linux の `shared-vm` は対象外。Windows はゲストの Linux の cli が判定するため、ホストの扱いは #5439
//!
//! 受けない指定は状態ルートを作る前に `UNIMPLEMENTED` の固定文言で返す（ERR-1）。

use fandhe_container_core::traits::ErrorCode;
use fandhe_container_stack::schema::Isolation;

use crate::error::CliError;

pub(super) const MSG_UNIMPLEMENTED: &str = "isolation mode is not implemented on this platform";

/// 指定が今の OS で受けられないなら `UNIMPLEMENTED` を返す。省略（各 OS の既定）は常に受ける。
pub(super) fn unwired(isolation: Option<Isolation>) -> Option<CliError> {
    let wired = match isolation {
        None => true,
        Some(Isolation::SharedVm) => cfg!(target_os = "macos"),
        Some(Isolation::Vm) => false,
    };
    (!wired).then(|| CliError::new(ErrorCode::Unimplemented, MSG_UNIMPLEMENTED))
}

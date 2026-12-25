//! `up` / `down` の named volume の結線（STACK-8・CRI-7・TASK-155・MS-12・#4950）。
//!
//! `down` はコンテナを消した後に [`detach`] で attach の記録だけを外し、ボリュームは残す。
//!
//! 未実装（REPAIR-3）: `up` でのボリュームの作成と attach。`up` は今も `volumes` を `UNIMPLEMENTED` で断る。

use std::sync::Arc;

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::state_store::FileStateStore;
use fandhe_container_core::traits::{ContainerId, TraitError};
use fandhe_container_core::volume_store::{FileVolumeStore, VolumeRoot};
use fandhe_container_stack::cli::up::ServiceContainerId;

use super::bundle::bounded_io;
use super::run::PREPARE_TIMEOUT;
use crate::error::CliError;

fn from_trait(e: &TraitError) -> CliError {
    CliError::new(e.code(), format!("{} (volumes)", e.message()))
}

/// 消したコンテナの attach の記録を外す（`down` 用）。ボリュームは残す。
///
/// - 前提: `id` の状態の記録が無い
/// - 管理ルートがまだ無ければ何も作らずに成功する
/// - 期限: [`PREPARE_TIMEOUT`]（REPAIR-5）。計測は `recorder` へ記録し、呼び出し側が出力する（REPAIR-4）
pub(in crate::commands) fn detach(
    root: VolumeRoot,
    state: &Arc<FileStateStore>,
    id: &ServiceContainerId,
    recorder: &Arc<OpRecorder>,
) -> Result<(), CliError> {
    let (state, id, recorder) = (Arc::clone(state), id.clone(), Arc::clone(recorder));
    bounded_io(PREPARE_TIMEOUT, move || {
        let run = || {
            match root.path().symlink_metadata() {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                _ => {}
            }
            FileVolumeStore::open(&root, state.as_ref(), recorder)?
                .detach_container(&ContainerId::new(id.as_str())?)?;
            Ok(())
        };
        run().map_err(|e: TraitError| from_trait(&e))
    })
}

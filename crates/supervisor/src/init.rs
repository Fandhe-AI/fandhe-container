//! 孤児コンテナの検知（SUP-8・TASK-165.4）。
//!
//! 孤児は「記録に `supervisor_pid` が残っているのに、制御ソケットに listen 側が居ない」コンテナ。supervisor は正常に
//! 終わるとき `supervisor_pid` を `None` に戻すので、残っていれば異常終了（SIGKILL 等）したと分かる。
//! 記録の pid へはシグナルを送らず、生存の判定にも使わない（pid 再利用。SEC-1）。
//! コンテナのプロセスが残っているかは見ない。終了の手順（#514）が記録済みの scope で確かめる。
//! 方式と既定のポリシーは `docs/design/init-mechanism.md`（D3）。

use std::num::NonZeroU32;
use std::path::Path;
use std::time::Instant;

use fandhe_container_core::traits::{
    ContainerId, ErrorCode, GetStateRequest, StateRecord, StateStore, TraitError,
};

/// [`detect_orphan`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OrphanCheck {
    /// 記録に `supervisor_pid` が無い（監視の開始前か、supervisor が正常に終わった後）。
    NotSupervised,
    /// 制御ソケットに listen 側が居る。
    Supervised,
    /// 孤児。`supervisor_pid` は記録値で、照合や送信先には使わない。
    Orphaned {
        /// 記録に残っていた supervisor の pid。
        supervisor_pid: NonZeroU32,
    },
}

/// コンテナ `id` が孤児かを判定する（CLI と supervisor の起動時の走査から呼ぶ。SUP-8）。
///
/// - 前提: `store` は `state_root` を開いたもの
/// - 戻り値: 制御ソケットが `Unavailable` で、その前後で記録が変わっていないときだけ `Orphaned`
/// - エラー: 記録の読み取りの失敗・接続の期限切れ（`Timeout`）・別 uid の相手はそのまま返す（孤児と決めない）。
///   判定の間に記録が書き換わったら `FailedPrecondition`（呼び出し側が読み直してやり直す）
pub fn detect_orphan(
    store: &dyn StateStore,
    state_root: &Path,
    id: &ContainerId,
    deadline: Instant,
) -> Result<OrphanCheck, TraitError> {
    let before = store.get(&GetStateRequest::new(id.clone()))?;
    if before.supervisor_pid().is_none() {
        return Ok(OrphanCheck::NotSupervised);
    }
    match crate::control::client::probe_listener(state_root, id, deadline) {
        Ok(()) => Ok(OrphanCheck::Supervised),
        Err(e) if e.code() == ErrorCode::Unavailable => {
            let after = store.get(&GetStateRequest::new(id.clone()))?;
            settle_unavailable(&before, &after)
        }
        Err(e) => Err(e),
    }
}

/// 制御ソケットが居なかったときの判定。接続の前後で記録を比べ、正常終了の直後（記録の書き換え）を孤児と取り違えない。
fn settle_unavailable(
    before: &StateRecord,
    after: &StateRecord,
) -> Result<OrphanCheck, TraitError> {
    if after.revision() != before.revision() {
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "the container state changed during the orphan check",
        ));
    }
    match after.supervisor_pid() {
        Some(supervisor_pid) => Ok(OrphanCheck::Orphaned { supervisor_pid }),
        None => Ok(OrphanCheck::NotSupervised),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_container_core::traits::{ContainerStatus, StateRevision, SupervisionState};

    fn record(rev: u64, pid: Option<u32>) -> StateRecord {
        let id = ContainerId::new("c1").unwrap();
        StateRecord::new(
            ContainerStatus::created(id, None),
            std::env::temp_dir().join("b"),
            StateRevision::from_raw(rev),
        )
        .unwrap()
        .with_supervision(SupervisionState::new(
            pid.and_then(NonZeroU32::new),
            None,
            0,
        ))
    }

    /// SUP-8: 接続の前後で記録が同じなら、残った `supervisor_pid` をそのまま孤児として返す。
    #[test]
    fn sup8_513_unchanged_record_with_pid_is_orphaned() {
        let r = record(3, Some(4242));
        assert_eq!(
            settle_unavailable(&r, &r).unwrap(),
            OrphanCheck::Orphaned {
                supervisor_pid: NonZeroU32::new(4242).unwrap()
            }
        );
    }

    /// SUP-8: 接続の間に supervisor が正常に終わって記録を書き換えたら、孤児と決めずに `FailedPrecondition`。
    #[test]
    fn sup8_513_record_rewritten_during_probe_is_not_orphaned() {
        let e = settle_unavailable(&record(3, Some(4242)), &record(4, None)).unwrap_err();
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            e.message(),
            "the container state changed during the orphan check"
        );
    }
}

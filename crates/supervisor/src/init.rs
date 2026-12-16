//! 孤児コンテナの検知（SUP-8・TASK-165.4）。
//!
//! 孤児は「記録に `supervisor_pid` が残っているのに、制御ソケットに listen 側が居ない」コンテナ。supervisor は正常に
//! 終わるとき `supervisor_pid` を `None` に戻すので、残っていれば異常終了（SIGKILL 等）したと分かる。
//! 記録の pid へはシグナルを送らず、生存の判定にも使わない（pid 再利用。SEC-1）。
//! コンテナのプロセスが残っているかは見ない。終了の手順（#514）が記録済みの scope で確かめる。
//! 方式と既定のポリシーは `docs/design/init-mechanism.md`（D3）。

use std::num::NonZeroU32;
use std::path::Path;
use std::time::{Duration, Instant};

use fandhe_container_core::traits::{
    ContainerId, ErrorCode, GetStateRequest, StateRecord, StateStore, TraitError,
};

use crate::control::client::ListenerProbe;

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
/// - 戻り値: 制御ソケットの不在（`ENOENT`・`ECONNREFUSED`）を確かめ、その前後で記録が変わっていないときだけ `Orphaned`
/// - エラー: `Err` は不在を意味しない（code が `Unavailable` でも）。記録の読み取り・状態ディレクトリの検証・接続の失敗・
///   期限切れ（`Timeout`）・別 uid の相手はそのまま返す。判定の間に記録が書き換わったら `FailedPrecondition`
/// - 副作用: 結果と所要時間を 1 行 1 JSON で stderr へ出す（REPAIR-4）
pub fn detect_orphan(
    store: &dyn StateStore,
    state_root: &Path,
    id: &ContainerId,
    deadline: Instant,
) -> Result<OrphanCheck, TraitError> {
    let started = Instant::now();
    let result = detect(store, state_root, id, deadline);
    // 満杯・書き込み失敗でも判定は返す（ログの欠落は許す。REPAIR-5）。
    let _ = crate::stderr_sink::stderr().emit(log_line(&result, started.elapsed()).into_bytes());
    result
}

fn detect(
    store: &dyn StateStore,
    state_root: &Path,
    id: &ContainerId,
    deadline: Instant,
) -> Result<OrphanCheck, TraitError> {
    let before = store.get(&GetStateRequest::new(id.clone()))?;
    if before.supervisor_pid().is_none() {
        return Ok(OrphanCheck::NotSupervised);
    }
    match crate::control::client::probe_listener(state_root, id, deadline)? {
        ListenerProbe::Present => Ok(OrphanCheck::Supervised),
        ListenerProbe::Absent => {
            let after = store.get(&GetStateRequest::new(id.clone()))?;
            settle_absent(&before, &after)
        }
    }
}

/// 判定 1 件の構造化ログ（値は固定語彙と数値だけ。id・pid は出さない）。
fn log_line(result: &Result<OrphanCheck, TraitError>, elapsed: Duration) -> String {
    let (outcome, code) = match result {
        Ok(OrphanCheck::NotSupervised) => ("not_supervised", ""),
        Ok(OrphanCheck::Supervised) => ("supervised", ""),
        Ok(OrphanCheck::Orphaned { .. }) => ("orphaned", ""),
        Err(e) => ("error", e.code().as_str()),
    };
    format!(
        "{{\"component\":\"supervisor.init\",\"operation\":\"detect_orphan\",\"result\":\"{outcome}\",\"code\":\"{code}\",\"elapsed_us\":{}}}\n",
        elapsed.as_micros()
    )
}

/// 制御ソケットが居なかったときの判定。接続の前後で記録を比べ、正常終了の直後（記録の書き換え）を孤児と取り違えない。
fn settle_absent(before: &StateRecord, after: &StateRecord) -> Result<OrphanCheck, TraitError> {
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
            settle_absent(&r, &r).unwrap(),
            OrphanCheck::Orphaned {
                supervisor_pid: NonZeroU32::new(4242).unwrap()
            }
        );
    }

    /// SUP-8: 接続の間に supervisor が正常に終わって記録を書き換えたら、孤児と決めずに `FailedPrecondition`。
    #[test]
    fn sup8_513_record_rewritten_during_probe_is_not_orphaned() {
        let e = settle_absent(&record(3, Some(4242)), &record(4, None)).unwrap_err();
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            e.message(),
            "the container state changed during the orphan check"
        );
    }

    /// REPAIR-4: 早期 return・エラーを含む結果ごとに、固定語彙の 1 行 1 JSON を出す。
    #[test]
    fn repair4_513_log_line_has_outcome_code_and_elapsed() {
        let us = Duration::from_micros(1234);
        let pid = NonZeroU32::new(7).unwrap();
        let cases = [
            (Ok(OrphanCheck::NotSupervised), "not_supervised", ""),
            (Ok(OrphanCheck::Supervised), "supervised", ""),
            (
                Ok(OrphanCheck::Orphaned {
                    supervisor_pid: pid,
                }),
                "orphaned",
                "",
            ),
            (
                Err(TraitError::new(ErrorCode::Timeout, "x")),
                "error",
                "TIMEOUT",
            ),
        ];
        for (result, outcome, code) in cases {
            assert_eq!(
                log_line(&result, us),
                format!(
                    "{{\"component\":\"supervisor.init\",\"operation\":\"detect_orphan\",\"result\":\"{outcome}\",\"code\":\"{code}\",\"elapsed_us\":1234}}\n"
                )
            );
        }
    }
}

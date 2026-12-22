//! 状態・イメージ・ネットワークの各ストアを開く段を期限つきで待つ（REPAIR-5・CLI-1・ERR-1）。
//!
//! 期限は開く段だけに付ける。開いた後の読み書きを含めない理由と残余は `docs/design/cli-store-io-deadlines.md`。

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use fandhe_container_core::traits::ErrorCode;
use fandhe_container_core::traits::types::TraitError;
use fandhe_container_supervisor::supervisor_log::{BoundedFailure, run_bounded_waiting};

/// ストアを開くのを待つ上限。ローカル FS の数回の open には十分長い（REPAIR-5）。
const STORE_OPEN_TIMEOUT: Duration = Duration::from_secs(10);

/// 期限つき実行の失敗を、枠の満杯は `RESOURCE_EXHAUSTED`、期限切れは `TIMEOUT` に写す（ERR-2）。
pub(super) fn bounded_failure(f: BoundedFailure, busy: &str, unfinished: &str) -> TraitError {
    match f {
        BoundedFailure::Busy => TraitError::new(ErrorCode::ResourceExhausted, busy),
        BoundedFailure::Unfinished => TraitError::new(ErrorCode::Timeout, unfinished),
    }
}

/// `store`（`state`・`image`・`network`）を開く `open` を期限つきの作業スレッドで行う。
///
/// - 戻り値: `open` の結果。このとき作業スレッドは join 済みで、監査の fork（単一スレッドの前提。SEC-4）へ進める
/// - エラー: 期限切れは `TIMEOUT`。作業スレッドが残るため、呼び出し元は監査の fork や core の書き込みへ進まず終わる
/// - スレッドを作れないとき（プロセス数の上限）は期限なしで開く。`stop`・`delete` で減らす操作を塞がないため
pub(super) fn open_bounded<T: Send + 'static>(
    store: &'static str,
    open: impl FnOnce() -> T + Send + 'static,
) -> Result<T, TraitError> {
    #[cfg(feature = "start-test-support")]
    let (open, timeout) = test_stall::replace(store, open);
    #[cfg(not(feature = "start-test-support"))]
    let timeout = STORE_OPEN_TIMEOUT;
    open_within(store, open, timeout)
}

fn open_within<T: Send + 'static>(
    store: &'static str,
    open: impl FnOnce() -> T + Send + 'static,
    timeout: Duration,
) -> Result<T, TraitError> {
    let pending = Arc::new(Mutex::new(Some(open)));
    let take = |p: &Mutex<Option<_>>| p.lock().unwrap_or_else(PoisonError::into_inner).take();
    let shared = Arc::clone(&pending);
    let failure = match run_bounded_waiting(move || take(&shared).map(|open| open()), timeout) {
        Ok(Some(opened)) => return Ok(opened),
        Ok(None) => BoundedFailure::Unfinished,
        Err(f) => f,
    };
    // 期限切れで `open` が残っているのは、作業スレッドが始まらなかったときだけ。
    if failure == BoundedFailure::Unfinished
        && let Some(open) = take(&pending)
    {
        return Ok(open());
    }
    Err(bounded_failure(
        failure,
        &format!("{store} store open workers are busy"),
        &format!("{store} store did not open within the deadline"),
    ))
}

/// 試験専用: 応答しない FS の代わりに、指定したストアの open を戻らない処理へ差し替える。
///
/// 環境変数を読むのはこの module だけで、製品のビルドには含まれない。feature `start-test-support` が最適化ビルドで
/// 有効になると `src/lib.rs` の `compile_error!` がビルドを止める（REPAIR-3）。
#[cfg(feature = "start-test-support")]
mod test_stall {
    use super::{Duration, STORE_OPEN_TIMEOUT};

    /// 止めるストアの名前（`state`・`image`・`network`）。
    const STALL_ENV: &str = "FANDHE_CONTAINER_TEST_STALL_STORE_OPEN";
    /// 止めたときの期限（試験を 10 秒待たせない）。
    const STALL_TIMEOUT: Duration = Duration::from_millis(300);

    pub(super) fn replace<T: 'static>(
        store: &str,
        open: impl FnOnce() -> T + Send + 'static,
    ) -> (Box<dyn FnOnce() -> T + Send>, Duration) {
        if std::env::var_os(STALL_ENV).is_some_and(|v| v == store) {
            let stalled = || -> T {
                loop {
                    std::thread::park();
                }
            };
            return (Box::new(stalled), STALL_TIMEOUT);
        }
        (Box::new(open), STORE_OPEN_TIMEOUT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REPAIR-5・ERR-2: 開けた結果はそのまま、戻らない open は `TIMEOUT` になる。
    #[test]
    fn repair5_4785_open_returns_value_or_timeout() {
        assert_eq!(open_within("state", || 7, Duration::from_secs(10)), Ok(7));
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let e = open_within(
            "image",
            move || {
                let _ = blocked.recv();
            },
            Duration::from_millis(50),
        )
        .expect_err("stalled open");
        assert_eq!(e.code(), ErrorCode::Timeout);
        assert_eq!(e.message(), "image store did not open within the deadline");
        drop(release);
    }

    /// REPAIR-5・ERR-2: 枠の満杯は、何も実行していないので `TIMEOUT` にしない。
    #[test]
    fn repair5_4785_busy_is_resource_exhausted() {
        let e = bounded_failure(BoundedFailure::Busy, "busy", "late");
        assert_eq!(e.code(), ErrorCode::ResourceExhausted);
        assert_eq!(e.message(), "busy");
    }
}

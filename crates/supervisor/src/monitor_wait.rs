//! 監視ループの 1 回の待ち（SUP-1・CORE-8・REPAIR-5・#5082）。
//!
//! Linux で起動ハンドルが `wait_event_fds` を持つときは、そのどれかか合図が来るまで眠る。ほかは周期で確認する。

#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fandhe_container_core::oci_runtime::{LaunchedProcess, ProcessExit};
use fandhe_container_core::traits::TraitError;

#[cfg(target_os = "linux")]
use crate::wake::Bell;

/// 眠っている監視ループを起こす合図。clone は同じ合図を指す。
#[derive(Debug, Clone, Default)]
pub(crate) struct MonitorBell {
    /// 監視が始まるまで（[`Self::arm`] まで）と、作れなかったときは無い。
    #[cfg(target_os = "linux")]
    slot: Arc<Mutex<Option<Arc<Bell>>>>,
}

#[cfg(target_os = "linux")]
impl MonitorBell {
    /// 合図を受け取れるようにする。知らされる内容を見る前に呼ぶ。
    pub(crate) fn arm(&self) {
        let mut slot = self.slot();
        if slot.is_none() {
            *slot = Bell::new().ok().map(Arc::new);
        }
    }

    /// 合図を出す。知らせる内容を置いた後に呼ぶ。
    pub(crate) fn ring(&self) {
        if let Some(bell) = &*self.slot() {
            bell.ring();
        }
    }

    /// [`LaunchedProcess::wait`] と同じ結果を返す。合図で起きたら `Ok(None)`。
    ///
    /// 待てないときと、fd が読めるのにコンテナの終了でないときは `interval` の周期に落とす（空回りしない）。
    pub(crate) fn wait(
        &self,
        process: &dyn LaunchedProcess,
        interval: Duration,
    ) -> Result<Option<ProcessExit>, TraitError> {
        crate::stderr_sink::retry_stderr_worker();
        let bell = self.slot().clone();
        let fds = process.wait_event_fds();
        let Some(bell) = bell.filter(|_| !fds.is_empty()) else {
            return process.wait(interval);
        };
        // 眠る前に、受け箱の要求の処理と回収を 1 回行う。
        if let Some(exit) = process.wait(Duration::ZERO)? {
            return Ok(Some(exit));
        }
        crate::stderr_sink::hand_over_stderr();
        match bell.wait(&fds, crate::run::MAX_POLL_INTERVAL) {
            Ok(0) => Ok(None),
            _ => process.wait(interval),
        }
    }

    fn slot(&self) -> MutexGuard<'_, Option<Arc<Bell>>> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// 合図で待てない OS では、周期で確認する。
#[cfg(not(target_os = "linux"))]
impl MonitorBell {
    pub(crate) fn arm(&self) {}

    pub(crate) fn ring(&self) {}

    pub(crate) fn wait(
        &self,
        process: &dyn LaunchedProcess,
        interval: Duration,
    ) -> Result<Option<ProcessExit>, TraitError> {
        crate::stderr_sink::retry_stderr_worker();
        process.wait(interval)
    }
}

//! 終わりを知らせで待てるスレッド（CORE-10・SUP-1・REPAIR-5）。
//!
//! `JoinHandle` には期限つきの join が無い。`is_finished` を一定間隔で見直すと、すぐ終わる相手でも 1 間隔ぶん
//! 眠り切るため、本体の終わりで閉じる channel を期限つきで待つ。
//! 使う所: 起動時の孤児の走査（`init`）と、seccomp の通知の 2 本（`seccomp_notify`）。

use std::io;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread::{Builder, JoinHandle};
use std::time::Duration;

/// 本体の終わりを期限つきで待てるスレッド。drop しても止まらない（`JoinHandle` と同じ）。
#[derive(Debug)]
pub(crate) struct NotifiedThread {
    handle: JoinHandle<()>,
    /// 何も届かない。本体が終わると（panic でも）送り手が閉じる。
    done: Receiver<()>,
}

impl NotifiedThread {
    pub(crate) fn spawn(name: &str, body: impl FnOnce() + Send + 'static) -> io::Result<Self> {
        let (tx, done) = channel::<()>();
        let handle = Builder::new().name(name.into()).spawn(move || {
            // 先に束縛し、`body` と、それが持つ値の破棄が済んだ後で閉じる。
            let _tx = tx;
            body();
        })?;
        Ok(Self { handle, done })
    }

    /// 本体の終わりを `limit` まで待つ。終わっていれば `true`。`false` の後も、もう一度待てる。
    pub(crate) fn finished_within(&self, limit: Duration) -> bool {
        self.done.recv_timeout(limit) == Err(RecvTimeoutError::Disconnected)
    }

    /// 回収する。[`Self::finished_within`] が `true` を返した後に呼ぶ（本体が残っていると期限なしで待つ）。
    pub(crate) fn join(self) -> std::thread::Result<()> {
        self.handle.join()
    }
}

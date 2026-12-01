//! 受付ループの peer 拒否が続いたときの上限つきバックオフ（PLUG-12・REPAIR-5・REPAIR-4）。
//!
//! 別 UID の相手が接続と切断を繰り返しても受付が空回り（busy loop）しないよう、連続拒否の回数に
//! 応じて待ちを入れる。非同期の受付 `grpc::UdsIncoming`（#2438）と、同期で `UdsListener::accept` を
//! 繰り返す常駐の受付（`UdsListener::accept_with_backoff`。呼び出し元は supervisor の VM 保持役。
//! #4684）が同じ状態機械を使う。連続回数と待ちは監査イベントの `consecutive_rejections`・
//! `backoff_ms` に載る。

use std::time::Duration;

use crate::audit::{PeerAuthObserver, PeerAuthRejection};

/// accept の I/O エラー（fd 枯渇等）の後に挟む待ち（busy loop 回避。REPAIR-5）。
pub const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(10);
/// 待たずに処理する連続 peer 拒否の件数（単発の拒否で正当な接続を遅らせない）。
pub const PEER_REJECT_BACKOFF_FREE: u32 = 3;
/// peer 拒否が [`PEER_REJECT_BACKOFF_FREE`] 件を超えた最初の待ち。
pub const PEER_REJECT_BACKOFF_BASE: Duration = Duration::from_millis(10);
/// peer 拒否のバックオフの上限。拒否の連打の最中に正当な同 UID の client が受ける追加遅延の
/// 最悪値でもある（client の接続期限の既定より十分小さい）。
pub const PEER_REJECT_BACKOFF_MAX: Duration = Duration::from_millis(500);

/// peer 拒否の連続回数と待ちを決める状態機械（PLUG-12・REPAIR-5）。
///
/// 連続拒否が [`PEER_REJECT_BACKOFF_FREE`] 件を超えたら [`PEER_REJECT_BACKOFF_BASE`] 起点で倍々に
/// 待ち、[`PEER_REJECT_BACKOFF_MAX`] で頭打ちにする。解除は「peer 照合に合格した接続の受理」だけで
/// 行う。待ち切れ（接続が来ない）では解除しない。相手が間を空けて 1 接続ずつ繰り返すと毎回解除されて
/// 抑止が効かなくなるため。受付ループの寿命の間 1 つを持ち回す。
#[derive(Debug, Default)]
pub struct PeerRejectBackoff {
    streak: u32,
}

impl PeerRejectBackoff {
    /// 拒否を 1 件数え、(連続回数, この拒否の後の待ち) を返す。演算は飽和で panic しない。
    pub(crate) fn on_rejection(&mut self) -> (u32, Duration) {
        self.streak = self.streak.saturating_add(1);
        let over = self.streak.saturating_sub(PEER_REJECT_BACKOFF_FREE);
        if over == 0 {
            return (self.streak, Duration::ZERO);
        }
        let factor = 1u32.checked_shl(over.saturating_sub(1)).unwrap_or(u32::MAX);
        let wait = PEER_REJECT_BACKOFF_BASE
            .checked_mul(factor)
            .map_or(PEER_REJECT_BACKOFF_MAX, |d| d.min(PEER_REJECT_BACKOFF_MAX));
        (self.streak, wait)
    }

    /// 合格した接続を受理したので連続回数を戻す。
    pub(crate) fn on_accepted(&mut self) {
        self.streak = 0;
    }

    /// 試験用: 現在の連続回数（`grpc::UdsIncoming` の単体試験が使う）。
    #[cfg(all(test, unix, feature = "grpc"))]
    pub(crate) fn streak(&self) -> u32 {
        self.streak
    }
}

/// 拒否の通知に連続回数と待ちを書き足して `inner` へ渡す observer（`UdsListener::accept_with_backoff` 用）。
///
/// `UdsListener::accept` は拒否 1 件で返るため、1 回の受付で呼ばれるのは高々 1 回。待ちは `wait` に
/// 残し、呼び出し側が受付から返った後に入れる（通知の中では待たない。`PeerAuthObserver` の契約）。
pub(crate) struct BackoffObserver<'a> {
    pub(crate) backoff: &'a mut PeerRejectBackoff,
    pub(crate) inner: &'a mut dyn PeerAuthObserver,
    pub(crate) wait: Duration,
}

impl PeerAuthObserver for BackoffObserver<'_> {
    fn on_rejection(&mut self, event: &PeerAuthRejection<'_>) {
        let (streak, wait) = self.backoff.on_rejection();
        self.wait = wait;
        let mut event = event.clone();
        event.consecutive_rejections = Some(streak);
        event.backoff_ms = Some(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX));
        self.inner.on_rejection(&event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PLUG-12・REPAIR-5: 待ちの表を具体値で照合する。
    #[test]
    fn plug12_peer_reject_backoff_schedule() {
        let mut b = PeerRejectBackoff::default();
        let ms = Duration::from_millis;
        let want = [
            (1, 0),
            (2, 0),
            (3, 0),
            (4, 10),
            (5, 20),
            (6, 40),
            (7, 80),
            (8, 160),
            (9, 320),
            (10, 500),
            (11, 500),
            (12, 500),
        ];
        for (n, w) in want {
            assert_eq!(b.on_rejection(), (n, ms(w)));
        }
    }

    /// PLUG-12・REPAIR-5: 回数が増えても panic せず上限の待ちになる。
    #[test]
    fn plug12_peer_reject_backoff_saturates() {
        let mut b = PeerRejectBackoff::default();
        for _ in 0..200 {
            b.on_rejection();
        }
        assert_eq!(b.on_rejection(), (201, Duration::from_millis(500)));
    }

    /// PLUG-12: 受理で連続回数が戻る。
    #[test]
    fn plug12_peer_reject_backoff_resets_on_accept() {
        let mut b = PeerRejectBackoff::default();
        for _ in 0..5 {
            b.on_rejection();
        }
        b.on_accepted();
        assert_eq!(b.on_rejection(), (1, Duration::ZERO));
    }
}

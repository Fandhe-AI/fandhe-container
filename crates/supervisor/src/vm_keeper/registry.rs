//! VM 保持役の登録簿（コンテナの参照数）と、参照数 0 の猶予タイマの状態機械（MAC-4・CORE-1）。
//!
//! 純粋なデータ構造で、時刻は呼び出し側が `Instant` で渡す（時計を注入して試験できる）。`vm_keeper::server` が
//! 要求ごとに [`Registry::register`] / [`Registry::unregister`] を呼び、受付ループの各周回で
//! [`Registry::should_exit`] を確かめる。
//!
//! 猶予は「参照数が 0 になった時点（起動直後を含む）から `grace` 経過」で、その間に登録が来れば取り消す。
//! 終了を決めた後（[`Registry::should_exit`] が真を返した後）は新規の登録を受けない（`ShuttingDown`）。
//! 失われた VM のコンテナ（起動時に読んだ所属記録の行）も上限（既定 [`MAX_CONTAINERS`]）に数える。delete（解除）で記録から
//! 外れるまで枠を占め、参照数（猶予の判定）には数えない。
//! 上限 1（オプション方式。`Registry::with_capacity`）では、解除で登録簿が空になると猶予を待たずに終了を決める。

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use fandhe_container_core::traits::ContainerId;

use super::members::Generation;

/// 1 VM あたりのコンテナ数の上限（#1906 で承認済みの 64）。
pub const MAX_CONTAINERS: usize = 64;

/// 要求を適用できなかった理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// 同じ ID が登録済み。
    AlreadyRegistered,
    /// 未登録の ID の解除。
    NotRegistered,
    /// 上限に達している。
    CapacityExceeded,
    /// 終了を決定済み。
    ShuttingDown,
}

/// [`Registry::lookup`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Membership {
    /// いまの VM に登録済み。
    Live,
    /// 失われた VM の所属記録にだけある。
    Lost,
    /// どちらにも無い。
    Unknown,
}

/// コンテナ ID の登録簿と猶予タイマ。
#[derive(Debug, Clone)]
pub struct Registry {
    ids: HashSet<ContainerId>,
    /// 失われた VM のコンテナ（ID → 所属していた世代）。
    lost: HashMap<ContainerId, Generation>,
    grace: Duration,
    capacity: usize,
    /// 参照数が 0 になった時刻。参照数が 1 以上なら `None`。
    idle_since: Option<Instant>,
    shutting_down: bool,
}

impl Registry {
    /// 空の登録簿を作る。`start` から猶予が数え始まる（誰も登録しない保持役は猶予後に終わる）。
    pub fn new(grace: Duration, start: Instant) -> Self {
        Self::with_lost(grace, start, HashMap::new())
    }

    /// 失われた VM のコンテナを持つ登録簿を作る（`members::load` の結果を渡す）。
    pub fn with_lost(
        grace: Duration,
        start: Instant,
        lost: HashMap<ContainerId, Generation>,
    ) -> Self {
        Self {
            ids: HashSet::new(),
            lost,
            grace,
            capacity: MAX_CONTAINERS,
            idle_since: Some(start),
            shutting_down: false,
        }
    }

    /// 上限を変える。
    ///
    /// - 前提: `capacity` は 1〜[`MAX_CONTAINERS`]。範囲は `KeeperConfig::with_capacity` が確かめ、その値を渡す
    ///   `server` だけが呼べるよう可視性を絞る
    pub(super) fn with_capacity(self, capacity: usize) -> Self {
        Self { capacity, ..self }
    }

    /// 現在の参照数。
    pub fn refcount(&self) -> usize {
        self.ids.len()
    }

    /// 登録する。成功すると猶予を取り消す。
    pub fn register(&mut self, id: ContainerId) -> Result<(), Reject> {
        if self.shutting_down {
            return Err(Reject::ShuttingDown);
        }
        if self.ids.contains(&id) || self.lost.contains_key(&id) {
            return Err(Reject::AlreadyRegistered);
        }
        if self.ids.len() + self.lost.len() >= self.capacity {
            return Err(Reject::CapacityExceeded);
        }
        self.ids.insert(id);
        self.idle_since = None;
        Ok(())
    }

    /// 登録を外す。失われた VM のコンテナは記録から外すだけ。参照数が 0 になったら `now` から猶予を数える。
    /// 上限 1 では、外して登録簿が空になれば終了を決める（1 コンテナ = 1 VM の VM はコンテナと一緒に止める）。
    pub fn unregister(&mut self, id: &ContainerId, now: Instant) -> Result<(), Reject> {
        if self.ids.remove(id) {
            if self.ids.is_empty() {
                self.idle_since = Some(now);
            }
        } else if self.lost.remove(id).is_none() {
            return Err(Reject::NotRegistered);
        }
        if self.capacity == 1 && self.ids.is_empty() && self.lost.is_empty() {
            self.shutting_down = true;
        }
        Ok(())
    }

    /// ID の所属を引く。
    pub fn lookup(&self, id: &ContainerId) -> Membership {
        if self.ids.contains(id) {
            Membership::Live
        } else if self.lost.contains_key(id) {
            Membership::Lost
        } else {
            Membership::Unknown
        }
    }

    /// 所属記録に書く行（失われた VM の行は当時の世代、いまの VM の行は `current`）。
    pub fn entries(&self, current: Generation) -> impl Iterator<Item = (Generation, &ContainerId)> {
        self.lost
            .iter()
            .map(|(id, g)| (*g, id))
            .chain(self.ids.iter().map(move |id| (current, id)))
    }

    /// 参照数 0 のまま猶予を過ぎていれば終了を決定して真を返す（以後の登録は `ShuttingDown`）。
    pub fn should_exit(&mut self, now: Instant) -> bool {
        if self.shutting_down {
            return true;
        }
        if let Some(since) = self.idle_since
            && now.saturating_duration_since(since) >= self.grace
        {
            self.shutting_down = true;
        }
        self.shutting_down
    }

    /// 猶予の残り。終了を決めた後と猶予を過ぎた後は `Some(ZERO)`、参照数が 1 以上なら `None`。
    pub fn remaining_grace(&self, now: Instant) -> Option<Duration> {
        if self.shutting_down {
            return Some(Duration::ZERO);
        }
        self.idle_since.map(|since| {
            self.grace
                .saturating_sub(now.saturating_duration_since(since))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(s: &str) -> ContainerId {
        ContainerId::new(s).expect("valid id")
    }

    const GRACE: Duration = Duration::from_secs(30);

    #[test]
    fn mac4_register_cancels_grace_and_counts() {
        let t0 = Instant::now();
        let mut r = Registry::new(GRACE, t0);
        assert_eq!(r.refcount(), 0);
        assert_eq!(r.remaining_grace(t0), Some(GRACE));
        r.register(id("a")).expect("register");
        assert_eq!(r.refcount(), 1);
        assert_eq!(r.remaining_grace(t0), None);
        // 参照数 1 の間は何秒経っても終了しない。
        assert!(!r.should_exit(t0 + Duration::from_secs(3600)));
    }

    #[test]
    fn mac4_unregister_to_zero_starts_grace_and_expires() {
        let t0 = Instant::now();
        let mut r = Registry::new(GRACE, t0);
        r.register(id("a")).expect("register");
        let t1 = t0 + Duration::from_secs(100);
        r.unregister(&id("a"), t1).expect("unregister");
        assert_eq!(r.refcount(), 0);
        assert_eq!(r.remaining_grace(t1), Some(GRACE));
        assert!(!r.should_exit(t1 + Duration::from_secs(29)));
        assert_eq!(
            r.remaining_grace(t1 + Duration::from_secs(29)),
            Some(Duration::from_secs(1))
        );
        assert!(r.should_exit(t1 + GRACE));
    }

    #[test]
    fn mac4_register_within_grace_prevents_exit() {
        let t0 = Instant::now();
        let mut r = Registry::new(GRACE, t0);
        r.register(id("a")).expect("register");
        let t1 = t0 + Duration::from_secs(1);
        r.unregister(&id("a"), t1).expect("unregister");
        r.register(id("b")).expect("re-register within grace");
        assert!(!r.should_exit(t1 + Duration::from_secs(60)));
    }

    #[test]
    fn mac4_initial_idle_keeper_exits_after_grace() {
        let t0 = Instant::now();
        let mut r = Registry::new(GRACE, t0);
        assert!(!r.should_exit(t0 + Duration::from_secs(29)));
        assert!(r.should_exit(t0 + GRACE));
    }

    #[test]
    fn mac4_rejects_duplicate_unknown_and_after_shutdown() {
        let t0 = Instant::now();
        let mut r = Registry::new(GRACE, t0);
        r.register(id("a")).expect("register");
        assert_eq!(r.register(id("a")), Err(Reject::AlreadyRegistered));
        assert_eq!(r.unregister(&id("zzz"), t0), Err(Reject::NotRegistered));
        r.unregister(&id("a"), t0).expect("unregister");
        assert!(r.should_exit(t0 + GRACE));
        assert_eq!(r.register(id("b")), Err(Reject::ShuttingDown));
        assert!(r.should_exit(t0));
    }

    #[test]
    fn mac4_capacity_is_bounded_at_64() {
        let t0 = Instant::now();
        let mut r = Registry::new(GRACE, t0);
        for i in 0..MAX_CONTAINERS {
            r.register(id(&format!("c{i}"))).expect("within capacity");
        }
        assert_eq!(r.refcount(), 64);
        assert_eq!(r.register(id("over")), Err(Reject::CapacityExceeded));
        assert_eq!(r.refcount(), 64);
    }

    fn lost_of(names: &[&str]) -> HashMap<ContainerId, Generation> {
        let g = Generation::random().expect("generation");
        names.iter().map(|n| (id(n), g)).collect()
    }

    #[test]
    fn mac4_2279_lost_containers_count_toward_capacity_until_deleted() {
        let t0 = Instant::now();
        let mut r = Registry::with_lost(GRACE, t0, lost_of(&["l1", "l2"]));
        assert_eq!(r.refcount(), 0);
        for i in 0..MAX_CONTAINERS - 2 {
            r.register(id(&format!("c{i}"))).expect("within capacity");
        }
        assert_eq!(r.register(id("over")), Err(Reject::CapacityExceeded));
        r.unregister(&id("l1"), t0).expect("delete lost");
        r.register(id("over"))
            .expect("freed by deleting a lost container");
        assert_eq!(r.refcount(), 63);
    }

    #[test]
    fn mac4_2279_lost_lookup_reregister_and_delete() {
        let t0 = Instant::now();
        let mut r = Registry::with_lost(GRACE, t0, lost_of(&["l1"]));
        assert_eq!(r.lookup(&id("l1")), Membership::Lost);
        assert_eq!(r.lookup(&id("x")), Membership::Unknown);
        assert_eq!(r.register(id("l1")), Err(Reject::AlreadyRegistered));
        r.register(id("a")).expect("register");
        assert_eq!(r.lookup(&id("a")), Membership::Live);
        let current = Generation::random().expect("generation");
        let mut rows: Vec<_> = r
            .entries(current)
            .map(|(g, i)| (g == current, i.as_str().to_string()))
            .collect();
        rows.sort();
        assert_eq!(
            rows,
            vec![(false, "l1".to_string()), (true, "a".to_string())]
        );
        r.unregister(&id("l1"), t0).expect("delete lost");
        assert_eq!(r.lookup(&id("l1")), Membership::Unknown);
        assert_eq!(r.unregister(&id("l1"), t0), Err(Reject::NotRegistered));
        // 失われた VM のコンテナだけなら猶予で終わる（参照数に数えない）。
        let mut idle = Registry::with_lost(GRACE, t0, lost_of(&["l2"]));
        assert!(idle.should_exit(t0 + GRACE));
    }

    /// MAC-4・#5437: 上限 1 は 2 個目を断り、解除で空になると猶予を待たずに終了を決める。起動直後の猶予は保つ。
    #[test]
    fn mac4_5437_capacity_one_exits_on_last_unregister() {
        let t0 = Instant::now();
        let mut r = Registry::new(GRACE, t0).with_capacity(1);
        assert!(!r.should_exit(t0 + Duration::from_secs(29)));
        r.register(id("a")).expect("register");
        assert_eq!(r.register(id("b")), Err(Reject::CapacityExceeded));
        assert_eq!(r.unregister(&id("zzz"), t0), Err(Reject::NotRegistered));
        assert!(!r.should_exit(t0 + Duration::from_secs(3600)));
        r.unregister(&id("a"), t0).expect("unregister");
        assert!(r.should_exit(t0));
        assert_eq!(r.register(id("b")), Err(Reject::ShuttingDown));
    }

    /// MAC-4・#5448: 終了を決めた後の猶予の残りは 0（上限 1 の最後の解除の直後も満額を返さない）。
    #[test]
    fn mac4_5448_remaining_grace_is_zero_once_exit_is_decided() {
        let t0 = Instant::now();
        let mut r = Registry::new(GRACE, t0).with_capacity(1);
        r.register(id("a")).expect("register");
        r.unregister(&id("a"), t0).expect("unregister");
        assert_eq!(r.remaining_grace(t0), Some(Duration::ZERO));
        // 既定の上限でも、猶予切れで終了を決めた後は 0 のまま。
        let mut d = Registry::new(GRACE, t0);
        assert!(d.should_exit(t0 + GRACE));
        assert_eq!(d.remaining_grace(t0 + GRACE), Some(Duration::ZERO));
    }

    /// MAC-4・#5437: 上限 1 で失われた VM のコンテナは枠を占め、delete で外すと猶予を待たずに終了を決める。
    #[test]
    fn mac4_5437_capacity_one_lost_container_holds_slot_until_deleted() {
        let t0 = Instant::now();
        let mut r = Registry::with_lost(GRACE, t0, lost_of(&["l1"])).with_capacity(1);
        assert_eq!(r.register(id("a")), Err(Reject::CapacityExceeded));
        assert!(!r.should_exit(t0));
        r.unregister(&id("l1"), t0).expect("delete lost");
        assert!(r.should_exit(t0));
    }

    /// MAC-4・#5437: 既定の上限（64）では最後の解除の後も猶予を待つ（オプション方式の即時終了が既定へ漏れない）。
    #[test]
    fn mac4_5437_default_capacity_keeps_grace_after_last_unregister() {
        let t0 = Instant::now();
        let mut r = Registry::with_lost(GRACE, t0, lost_of(&["l1"]));
        r.register(id("a")).expect("register");
        r.unregister(&id("a"), t0).expect("unregister");
        r.unregister(&id("l1"), t0).expect("delete lost");
        assert!(!r.should_exit(t0 + Duration::from_secs(29)));
        assert!(r.should_exit(t0 + GRACE));
    }
}

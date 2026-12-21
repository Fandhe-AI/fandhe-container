//! 参照の無い展開済み rootfs の回収（oci の `ImageStore::reclaim_unused_rootfs`）を plugin-cri の経路へつなぐ
//! （#5395・OCI-7・SEC-5・REPAIR-4・REPAIR-5）。
//!
//! - 呼ぶ所: `RemoveImage` で記録を外した後（[`crate::image_inventory`]。RPC を待たせない `ReclaimWorker`）と、
//!   起動時に 1 回（`main.rs`。受付を待たせない別スレッド）
//! - 消し方: 展開設定が範囲写像（`needs_userns_removal`）なら user namespace の helper へ `ReclaimEntry::dir_fd` を親として
//!   `RemovalTarget::BundleRootfs` を消させる。それ以外はこのプロセスの権限で消す。helper の無いターゲットではホスト側の
//!   削除へ縮退せず失敗にする（subuid 所有の木を部分的に消して残骸を増やさない）
//! - 権限モデルの変化: 範囲写像の行を外した後は前の木を消せず、毎回 `failed` に残す（消し方を推測で選ばない）。
//!   手順は `docs/setup/rootfs-reclaim-recovery.md`
//! - 失敗・busy: oci が `reclaim/` に残し、次の回収が拾う。ここでは 1 行のログに出すだけで、呼び出し元の結果は変えない。
//!   `RemoveImage` の後の回だけは busy なら短い間から段階的にやり直す（`reclaim_retrying_busy`）

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use fandhe_container_cri::bundle::needs_userns_removal;
use fandhe_container_oci::error::{OciError, OciErrorCode};
use fandhe_container_oci::image_management::{
    ImageStore as OciImageStore, ReclaimEntry, RootfsReclaim,
};
use fandhe_container_oci::layer::extract::ExtractOptions;

/// `RemoveImage` の後の回収の期限（kubelet の RPC の期限より十分短く）。
pub const REMOVE_IMAGE_RECLAIM_BUDGET: Duration = Duration::from_secs(30);
/// 起動時の回収の期限。
pub const STARTUP_RECLAIM_BUDGET: Duration = Duration::from_secs(120);

/// 参照の無い rootfs を回収する。期限は oci がエントリごとに確かめ、切れた後のエントリは触らず `Timeout` で `failed` に残す。
///
/// - 前提: oci の `@lock` を持っていない（ロックの順は `@reclaim-lock` ＞ `@lock`）
/// - エラー: root の再検査・列挙・sync の失敗（oci の `reclaim_unused_rootfs` と同じ）
pub fn reclaim_unused_rootfs(
    store: &OciImageStore,
    options: &ExtractOptions,
    budget: Duration,
) -> Result<RootfsReclaim, OciError> {
    reclaim_dispatch(store, options, budget, &remove_in_userns)
}

/// 展開設定で消し方を選ぶ。範囲写像なら `userns` だけを呼び、ホスト権限の削除へ縮退しない。
fn reclaim_dispatch(
    store: &OciImageStore,
    options: &ExtractOptions,
    budget: Duration,
    userns: &dyn Fn(&ReclaimEntry<'_>, Instant) -> Result<(), OciError>,
) -> Result<RootfsReclaim, OciError> {
    let deadline = Instant::now().checked_add(budget).ok_or_else(|| {
        OciError::new(OciErrorCode::InvalidArgument, "reclaim budget is too large")
    })?;
    let in_userns = needs_userns_removal(options);
    reclaim_until(store, deadline, &mut |e| {
        if in_userns {
            userns(e, deadline)
        } else {
            e.remove_rootfs_until(deadline)
        }
    })
}

fn reclaim_until(
    store: &OciImageStore,
    deadline: Instant,
    remove: &mut dyn FnMut(&ReclaimEntry<'_>) -> Result<(), OciError>,
) -> Result<RootfsReclaim, OciError> {
    store.reclaim_unused_rootfs_until(&mut |e| remove(e), deadline)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn remove_in_userns(e: &ReclaimEntry<'_>, deadline: Instant) -> Result<(), OciError> {
    remove_with(
        crate::userns_helper::remover::UsernsTreeRemover::shared().as_ref(),
        e,
        deadline,
    )
}

/// subuid 所有の木を `remover` に消させる（固定名 `rootfs`。親は退避済みエントリの fd）。
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn remove_with(
    remover: &dyn fandhe_container_cri::bundle::SubordinateTreeRemover,
    e: &ReclaimEntry<'_>,
    deadline: Instant,
) -> Result<(), OciError> {
    use fandhe_container_cri::adapter::ReleaseBudget;
    use fandhe_container_cri::bundle::RemovalTarget;
    use fandhe_container_cri::error::CriErrorCode as C;

    remover
        .remove_child_tree(
            e.dir_fd(),
            RemovalTarget::BundleRootfs,
            &ReleaseBudget::new().with_deadline(deadline),
        )
        .map_err(|err| {
            let code = match err.code() {
                C::InvalidArgument => OciErrorCode::InvalidArgument,
                C::NotFound => OciErrorCode::NotFound,
                C::FailedPrecondition => OciErrorCode::FailedPrecondition,
                C::Timeout => OciErrorCode::Timeout,
                C::Unavailable => OciErrorCode::Unavailable,
                C::PermissionDenied => OciErrorCode::PermissionDenied,
                C::ResourceExhausted => OciErrorCode::ResourceExhausted,
                _ => OciErrorCode::Internal,
            };
            OciError::new(code, "failed to remove a subordinate-owned rootfs tree")
        })
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn remove_in_userns(_: &ReclaimEntry<'_>, _: Instant) -> Result<(), OciError> {
    Err(OciError::new(
        OciErrorCode::FailedPrecondition,
        "subordinate-owned tree removal is not available",
    ))
}

/// 回収を呼んだ所（ログの `trigger`）。値は固定の列挙で、外の入力をログへ入れない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Trigger {
    Startup,
    RemoveImage,
}

impl Trigger {
    fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::RemoveImage => "remove_image",
        }
    }
}

/// 結果の構造化ログ 1 行（`event: rootfs_reclaim`。件数と最初の失敗の code だけで、パス・hex は含めない）。
/// 何もしなかったときは `None`。
pub(crate) fn outcome_line(
    trigger: Trigger,
    r: &Result<RootfsReclaim, OciError>,
) -> Option<String> {
    let trigger = trigger.as_str();
    match r {
        Err(e) => Some(format!(
            "{{\"level\":\"warn\",\"event\":\"rootfs_reclaim\",\"trigger\":\"{trigger}\",\"error\":\"{}\"}}",
            e.code().as_str()
        )),
        Ok(r) if r == &RootfsReclaim::default() => None,
        Ok(r) => {
            let warn = r.busy || !r.failed.is_empty();
            let first = r.failed.first().map_or(String::new(), |(_, c)| {
                format!(",\"first_failure\":\"{}\"", c.as_str())
            });
            Some(format!(
                "{{\"level\":\"{}\",\"event\":\"rootfs_reclaim\",\"trigger\":\"{trigger}\",\"busy\":{},\"detached\":{},\"removed\":{},\"failed\":{}{first}}}",
                if warn { "warn" } else { "info" },
                r.busy,
                r.detached.len(),
                r.removed.len(),
                r.failed.len(),
            ))
        }
    }
}

/// `RemoveImage` の後の回収が busy のとき、やり直しの前に置く間の合計の上限（起動時の回収が `@reclaim-lock` を
/// 持てる最大の長さに、期限の後の sync の分を足す）。
pub(crate) const BUSY_RETRY_DELAY: Duration =
    STARTUP_RECLAIM_BUDGET.saturating_add(Duration::from_secs(5));
/// 最初のやり直しの前の間（起動時の回収は木が少なければすぐ終わるので、短い間から始める）。
const BUSY_RETRY_FIRST: Duration = Duration::from_millis(250);
/// 1 回の間の上限（ロックが外れてから木が消えるまでの遅れの上限。busy の回は `try_lock` だけで安い）。
const BUSY_RETRY_STEP_MAX: Duration = Duration::from_secs(5);
// 0 だと間の列が 0 を出し続けて終わらない。
const _: () = assert!(!BUSY_RETRY_FIRST.is_zero() && !BUSY_RETRY_STEP_MAX.is_zero());

/// busy のやり直しの前に置く間の列。倍々で伸ばし、1 回は `BUSY_RETRY_STEP_MAX` まで、合計は `BUSY_RETRY_DELAY` ちょうど。
pub(crate) fn busy_retry_pauses() -> impl Iterator<Item = Duration> {
    let (mut left, mut next) = (BUSY_RETRY_DELAY, BUSY_RETRY_FIRST);
    std::iter::from_fn(move || {
        if left.is_zero() {
            return None;
        }
        let d = next.min(left);
        left = left.saturating_sub(d);
        next = next.saturating_mul(2).min(BUSY_RETRY_STEP_MAX);
        Some(d)
    })
}

/// 回収して最後の回の結果を stderr の構造化ログへ出す。busy なら [`busy_retry_pauses`] の間ごとに `pause` してやり直す
/// （OCI-7・REPAIR-5）。
///
/// - 理由: `RemoveImage` で外れた木を、起動時の回収と重なったために次の `RemoveImage` か再起動まで残さないため
/// - 後続の依頼: 待つ間に来た依頼は `ReclaimWorker` が 1 回分にまとめる。回収は参照の無い木をまとめて拾うので、
///   ロックが外れた後の最初のやり直し（最大 `BUSY_RETRY_STEP_MAX` 後）が後続の木も消す
/// - 間を使い切っても busy なら、そのままログに出して終える（呼び出し元の結果は変えない）
/// - 計装: busy の回も oci が `ReclaimRootfs` の成功として 1 件ずつ記録する（1 回の呼び出しで最大 30 件）
pub(crate) fn reclaim_retrying_busy(
    store: &OciImageStore,
    options: &ExtractOptions,
    budget: Duration,
    trigger: Trigger,
    pause: &dyn Fn(Duration),
) -> Result<RootfsReclaim, OciError> {
    let mut r = reclaim_unused_rootfs(store, options, budget);
    let mut pauses = busy_retry_pauses();
    while matches!(&r, Ok(o) if o.busy)
        && let Some(d) = pauses.next()
    {
        pause(d);
        r = reclaim_unused_rootfs(store, options, budget);
    }
    if let Some(line) = outcome_line(trigger, &r) {
        let _ = crate::telemetry::stderr_sink().submit(line);
    }
    r
}

/// 回収を呼び出し元の外の 1 本のスレッドで走らせる（REPAIR-5）。
///
/// 走っている間の依頼は 1 回分にまとめ、終わった直後にもう 1 回走らせる（走っている回が見落とした木を拾う）。
/// スレッドを作れなければその回は回収せず、ログ 1 行だけ出す（残りは次の回収が拾う）。
pub(crate) struct ReclaimWorker {
    state: Arc<(Mutex<WorkerState>, Condvar)>,
    job: Arc<dyn Fn() + Send + Sync>,
    trigger: Trigger,
}

#[derive(Default)]
struct WorkerState {
    running: bool,
    again: bool,
    /// 終えた回数（試験が待つ目印）。
    runs: u64,
}

impl ReclaimWorker {
    pub(crate) fn new(trigger: Trigger, job: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            state: Arc::default(),
            job: Arc::new(job),
            trigger,
        }
    }

    /// 回収を依頼してすぐ返す。
    pub(crate) fn request(&self) {
        let (m, cv) = &*self.state;
        let Ok(mut s) = m.lock() else { return };
        if s.running {
            s.again = true;
            return;
        }
        s.running = true;
        drop(s);
        let state = Arc::clone(&self.state);
        let job = Arc::clone(&self.job);
        let spawned = std::thread::Builder::new()
            .name("rootfs-reclaim".to_owned())
            .spawn(move || {
                loop {
                    // panic しても `running` を戻し、以後の依頼を止めない。
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job()));
                    let (m, cv) = &*state;
                    let Ok(mut s) = m.lock() else { return };
                    s.runs += 1;
                    if !std::mem::take(&mut s.again) {
                        s.running = false;
                        cv.notify_all();
                        return;
                    }
                }
            });
        if spawned.is_err() {
            if let Ok(mut s) = m.lock() {
                s.running = false;
                s.again = false;
                cv.notify_all();
            }
            let e = OciError::new(
                OciErrorCode::Unavailable,
                "failed to start the reclaim thread",
            );
            if let Some(line) = outcome_line(self.trigger, &Err(e)) {
                let _ = crate::telemetry::stderr_sink().submit(line);
            }
        }
    }

    /// 走っていなければすぐ、走っていれば終わるまで（最大 `timeout`）待ち、終えた回数を返す（試験用）。
    pub(crate) fn wait_idle(&self, timeout: Duration) -> u64 {
        let (m, cv) = &*self.state;
        let Ok(s) = m.lock() else { return 0 };
        cv.wait_timeout_while(s, timeout, |s| s.running)
            .map_or(0, |(s, _)| s.runs)
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::test_root::{TestRoot, test_root};

    const HEX: &str = "d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3";

    /// 排他作成した 0700 の一時ディレクトリ（共有の `temp_dir` の固定名を消して作り直さない）。
    fn root(tag: &str) -> TestRoot {
        test_root("fc-pcri-reclaim", tag)
    }

    /// manifest の無い公開済みの木を 1 つ置く。
    fn orphan(root: &Path) -> PathBuf {
        let tree = root.join("rootfs/sha256").join(HEX);
        std::fs::create_dir_all(tree.join("rootfs/etc")).expect("tree");
        std::fs::write(tree.join("rootfs/etc/f"), b"x").expect("file");
        tree
    }

    /// OCI-7・SEC-5: 範囲写像でない展開設定では、このプロセスの権限で参照の無い木を消す。
    #[test]
    fn oci7_5395_rootful_reclaim_removes_orphan_tree() {
        let t = root("rootful");
        let tree = orphan(&t);
        let store = OciImageStore::open(&t).expect("open");
        let r = reclaim_unused_rootfs(&store, &ExtractOptions::new(), REMOVE_IMAGE_RECLAIM_BUDGET)
            .expect("reclaim");
        assert_eq!(r.removed, vec![HEX.to_owned()]);
        assert_eq!(r.failed, vec![]);
        assert!(!tree.exists());
        assert!(!t.join("rootfs/reclaim").join(HEX).exists());
    }

    /// 別の回収の代わりに `@reclaim-lock` を持つ。
    fn hold_reclaim_lock(root: &Path) -> std::fs::File {
        let f =
            std::fs::File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(root.join(
                    fandhe_container_oci::image_management::IMAGE_STORE_RECLAIM_LOCK_FILE_NAME,
                ))
                .expect("open lock");
        f.try_lock().expect("hold");
        f
    }

    const MS: fn(u64) -> Duration = Duration::from_millis;

    /// REPAIR-5（#5704）: やり直しの間は 250ms から倍々で伸び、1 回は 5 秒まで、合計は `BUSY_RETRY_DELAY` ちょうど。
    #[test]
    fn repair5_5704_busy_retry_pauses_grow_and_sum_to_delay() {
        let p: Vec<Duration> = busy_retry_pauses().collect();
        assert_eq!(
            p.get(..6),
            Some(&[MS(250), MS(500), MS(1000), MS(2000), MS(4000), MS(5000)][..])
        );
        assert_eq!(p.len(), 29);
        assert_eq!(p.last(), Some(&MS(2250)));
        assert!(p.iter().all(|d| *d <= BUSY_RETRY_STEP_MAX));
        assert_eq!(p.iter().sum::<Duration>(), BUSY_RETRY_DELAY);
    }

    /// `@reclaim-lock` を持ったまま、`release_at` 回目の `pause` で手放す回収。戻り値は結果と `pause` の引数の列。
    fn reclaim_releasing_at(t: &Path, release_at: usize) -> (RootfsReclaim, Vec<Duration>) {
        let store = OciImageStore::open(t).expect("open");
        let held = Mutex::new(Some(hold_reclaim_lock(t)));
        let seen = Mutex::new(Vec::new());
        let r = reclaim_retrying_busy(
            &store,
            &ExtractOptions::new(),
            REMOVE_IMAGE_RECLAIM_BUDGET,
            Trigger::RemoveImage,
            &|d| {
                let mut seen = seen.lock().expect("seen");
                seen.push(d);
                if seen.len() == release_at {
                    drop(held.lock().expect("held").take());
                }
            },
        )
        .expect("reclaim");
        (r, seen.into_inner().expect("seen"))
    }

    /// OCI-7・REPAIR-5（#5704）: busy なら短い間から段階的にやり直し、ロックが外れた直後のやり直しで木を消して止まる。
    #[test]
    fn oci7_5704_busy_reclaim_retries_with_growing_pauses() {
        let t = root("busy-retry");
        let tree = orphan(&t);
        let (r, seen) = reclaim_releasing_at(&t, 3);
        assert_eq!(seen, vec![MS(250), MS(500), MS(1000)]);
        assert!(!r.busy);
        assert_eq!(r.removed, vec![HEX.to_owned()]);
        assert!(!tree.exists());
    }

    /// OCI-7・REPAIR-5（#5704）: ずっと busy なら間を合計 `BUSY_RETRY_DELAY` まで使って止め、busy を返して木に触れない。
    #[test]
    fn oci7_5704_busy_retry_is_bounded_by_delay() {
        let t = root("busy-bounded");
        let tree = orphan(&t);
        let (r, seen) = reclaim_releasing_at(&t, usize::MAX);
        assert_eq!(seen, busy_retry_pauses().collect::<Vec<_>>());
        assert_eq!(seen.iter().sum::<Duration>(), BUSY_RETRY_DELAY);
        assert_eq!(
            r,
            RootfsReclaim {
                busy: true,
                ..RootfsReclaim::default()
            }
        );
        assert!(tree.join("rootfs/etc/f").is_file());
    }

    /// SEC-5: 範囲写像の展開設定では helper 側の削除だけを呼び、失敗してもホスト権限で消さない。
    #[test]
    fn sec5_5395_userns_options_never_fall_back_to_host_removal() {
        use fandhe_container_oci::layer::extract::{IdMap, IdRange, OwnershipPolicy};
        let map = || {
            IdMap::new(vec![IdRange {
                container_id: 0,
                host_id: 100_000,
                count: 65_536,
            }])
            .expect("map")
        };
        let options = ExtractOptions::new().with_ownership(OwnershipPolicy::ChownInUserNamespace {
            uid: map(),
            gid: map(),
        });
        let t = root("userns-dispatch");
        orphan(&t);
        let store = OciImageStore::open(&t).expect("open");
        let called = std::cell::Cell::new(0);
        let r = reclaim_dispatch(&store, &options, REMOVE_IMAGE_RECLAIM_BUDGET, &|_, _| {
            called.set(called.get() + 1);
            Err(OciError::new(
                OciErrorCode::Unavailable,
                "helper unavailable",
            ))
        })
        .expect("reclaim");
        assert_eq!(called.get(), 1);
        assert_eq!(r.failed, vec![(HEX.to_owned(), OciErrorCode::Unavailable)]);
        assert!(
            t.join("rootfs/reclaim")
                .join(HEX)
                .join("rootfs/etc/f")
                .is_file()
        );
    }

    /// REPAIR-5: 期限が切れていれば消し始めず、`Timeout` で残して次の回収に回す。
    #[test]
    fn repair5_5395_expired_budget_keeps_entry_for_next_reclaim() {
        let t = root("expired");
        orphan(&t);
        let store = OciImageStore::open(&t).expect("open");
        let past = Instant::now();
        let mut called = 0;
        let r = reclaim_until(&store, past, &mut |_| {
            called += 1;
            Ok(())
        })
        .expect("reclaim");
        assert_eq!(called, 0);
        assert_eq!(r.removed, Vec::<String>::new());
        assert_eq!(r.failed, vec![(HEX.to_owned(), OciErrorCode::Timeout)]);
        assert!(
            t.join("rootfs/reclaim")
                .join(HEX)
                .join("rootfs/etc/f")
                .exists()
        );
        // 次の回収で消える。
        let r = reclaim_unused_rootfs(&store, &ExtractOptions::new(), REMOVE_IMAGE_RECLAIM_BUDGET)
            .expect("reclaim again");
        assert_eq!(r.removed, vec![HEX.to_owned()]);
    }

    /// REPAIR-5・#5454: 依頼は回収の終わりを待たずに返り、走っている間の依頼は 1 回分にまとまる。
    #[test]
    fn repair5_5454_worker_returns_before_job_and_coalesces_requests() {
        use std::sync::mpsc;
        const T: Duration = Duration::from_secs(30);
        let (started_tx, started) = mpsc::channel::<()>();
        let (go, go_rx) = mpsc::channel::<()>();
        let go_rx = Mutex::new(go_rx);
        let w = ReclaimWorker::new(Trigger::RemoveImage, move || {
            let _ = started_tx.send(());
            let _ = go_rx.lock().expect("lock").recv_timeout(T);
        });
        w.request();
        started.recv_timeout(T).expect("first run");
        // 1 回目は止まったまま。依頼は待たずに返り、2 件は 1 回分にまとまる。
        w.request();
        w.request();
        assert_eq!(w.wait_idle(Duration::ZERO), 0);
        go.send(()).expect("release first");
        started.recv_timeout(T).expect("second run");
        go.send(()).expect("release second");
        assert_eq!(w.wait_idle(T), 2);
        // 終わった後の依頼は新しい回として走る。
        w.request();
        started.recv_timeout(T).expect("third run");
        go.send(()).expect("release third");
        assert_eq!(w.wait_idle(T), 3);
    }

    /// REPAIR-4: ログ行は件数と最初の失敗の code だけ。何もしなければ出さない。
    #[test]
    fn repair4_5395_outcome_line_shape() {
        assert_eq!(
            outcome_line(Trigger::Startup, &Ok(RootfsReclaim::default())),
            None
        );
        let r = RootfsReclaim {
            busy: false,
            detached: vec![HEX.to_owned()],
            removed: vec![HEX.to_owned()],
            failed: vec![],
        };
        assert_eq!(
            outcome_line(Trigger::RemoveImage, &Ok(r)).as_deref(),
            Some(
                r#"{"level":"info","event":"rootfs_reclaim","trigger":"remove_image","busy":false,"detached":1,"removed":1,"failed":0}"#
            )
        );
        let r = RootfsReclaim {
            busy: false,
            detached: vec![],
            removed: vec![],
            failed: vec![(HEX.to_owned(), OciErrorCode::Timeout)],
        };
        assert_eq!(
            outcome_line(Trigger::Startup, &Ok(r)).as_deref(),
            Some(
                r#"{"level":"warn","event":"rootfs_reclaim","trigger":"startup","busy":false,"detached":0,"removed":0,"failed":1,"first_failure":"TIMEOUT"}"#
            )
        );
        let busy = RootfsReclaim {
            busy: true,
            ..RootfsReclaim::default()
        };
        assert!(
            outcome_line(Trigger::Startup, &Ok(busy))
                .expect("line")
                .contains(r#""busy":true"#)
        );
        let e = Err(OciError::new(OciErrorCode::Internal, "x"));
        assert_eq!(
            outcome_line(Trigger::Startup, &e).as_deref(),
            Some(
                r#"{"level":"warn","event":"rootfs_reclaim","trigger":"startup","error":"INTERNAL"}"#
            )
        );
    }

    /// SEC-5: 範囲写像の木は退避済みエントリの fd を親に `BundleRootfs` だけを消させ、失敗の区分を写す。
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn sec5_5395_userns_removal_passes_entry_fd_and_fixed_target() {
        use std::os::fd::{AsRawFd as _, BorrowedFd};
        use std::sync::Mutex;

        use fandhe_container_cri::adapter::ReleaseBudget;
        use fandhe_container_cri::bundle::{RemovalTarget, SubordinateTreeRemover};
        use fandhe_container_cri::error::CriError;

        #[derive(Debug, Default)]
        struct Fake(Mutex<Vec<(PathBuf, RemovalTarget, bool)>>);
        impl SubordinateTreeRemover for Fake {
            fn remove_child_tree(
                &self,
                parent: BorrowedFd<'_>,
                target: RemovalTarget,
                budget: &ReleaseBudget<'_>,
            ) -> Result<(), CriError> {
                let p = std::fs::read_link(format!("/proc/self/fd/{}", parent.as_raw_fd()))
                    .expect("fd path");
                self.0
                    .lock()
                    .expect("lock")
                    .push((p, target, budget.deadline.is_some()));
                Err(CriError::unavailable("busy"))
            }
        }

        let t = root("userns");
        orphan(&t);
        let store = OciImageStore::open(&t).expect("open");
        let fake = Fake::default();
        let deadline = Instant::now() + REMOVE_IMAGE_RECLAIM_BUDGET;
        let r = reclaim_until(&store, deadline, &mut |e| remove_with(&fake, e, deadline))
            .expect("reclaim");
        assert_eq!(r.failed, vec![(HEX.to_owned(), OciErrorCode::Unavailable)]);
        assert_eq!(
            *fake.0.lock().expect("lock"),
            vec![(
                t.join("rootfs/reclaim").join(HEX),
                RemovalTarget::BundleRootfs,
                true
            )]
        );
    }
}

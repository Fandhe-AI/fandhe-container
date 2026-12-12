//! 参照の無い展開済み rootfs の回収（oci の `ImageStore::reclaim_unused_rootfs`）を plugin-cri の経路へつなぐ
//! （#5395・OCI-7・SEC-5・REPAIR-4・REPAIR-5）。
//!
//! - 呼ぶ所: `RemoveImage` で記録を外した後（[`crate::image_inventory`]）と、起動時に 1 回（`main.rs`。受付を待たせない別スレッド）
//! - 消し方: 展開設定が範囲写像（`needs_userns_removal`）なら user namespace の helper へ `ReclaimEntry::dir_fd` を親として
//!   `RemovalTarget::BundleRootfs` を消させる。それ以外はこのプロセスの権限で消す。helper の無いターゲットではホスト側の
//!   削除へ縮退せず失敗にする（subuid 所有の木を部分的に消して残骸を増やさない）
//! - 失敗・busy: oci が `reclaim/` に残し、次の回収が拾う。ここでは 1 行のログに出すだけで、呼び出し元の結果は変えない
//! - 範囲: `RemoveImage` は oci の在庫の manifest をまだ外さない（#5424）。今消えるのは、在庫に参照の無い孤児と、
//!   CLI の `image rm`・`image prune` で manifest が外れた木だけ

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

/// 参照の無い rootfs を回収する。期限はエントリごとに確かめ、切れた後のエントリは `Timeout` で `failed` に残す。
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
    store.reclaim_unused_rootfs(&mut |e| {
        if Instant::now() >= deadline {
            return Err(OciError::new(
                OciErrorCode::Timeout,
                "rootfs reclaim budget exhausted",
            ));
        }
        remove(e)
    })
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

/// 結果の構造化ログ 1 行（`event: rootfs_reclaim`。件数と最初の失敗の code だけで、パス・hex は含めない）。
/// 何もしなかったときは `None`。
pub(crate) fn outcome_line(trigger: &str, r: &Result<RootfsReclaim, OciError>) -> Option<String> {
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

/// 回収して結果を stderr の構造化ログへ出す（呼び出し元の結果は変えない）。
pub(crate) fn reclaim_and_log(
    store: &OciImageStore,
    options: &ExtractOptions,
    budget: Duration,
    trigger: &str,
) {
    let r = reclaim_unused_rootfs(store, options, budget);
    if let Some(line) = outcome_line(trigger, &r) {
        let _ = crate::telemetry::stderr_sink().submit(line);
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;

    const HEX: &str = "d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3";

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn root(tag: &str) -> Tmp {
        use std::os::unix::fs::DirBuilderExt as _;
        let p = std::env::temp_dir().join(format!("fc-pcri-reclaim-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&p)
            .expect("mkdir");
        Tmp(std::fs::canonicalize(p).expect("canonicalize"))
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
        let tree = orphan(&t.0);
        let store = OciImageStore::open(&t.0).expect("open");
        let r = reclaim_unused_rootfs(&store, &ExtractOptions::new(), REMOVE_IMAGE_RECLAIM_BUDGET)
            .expect("reclaim");
        assert_eq!(r.removed, vec![HEX.to_owned()]);
        assert_eq!(r.failed, vec![]);
        assert!(!tree.exists());
        assert!(!t.0.join("rootfs/reclaim").join(HEX).exists());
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
        orphan(&t.0);
        let store = OciImageStore::open(&t.0).expect("open");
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
            t.0.join("rootfs/reclaim")
                .join(HEX)
                .join("rootfs/etc/f")
                .is_file()
        );
    }

    /// REPAIR-5: 期限が切れていれば消し始めず、`Timeout` で残して次の回収に回す。
    #[test]
    fn repair5_5395_expired_budget_keeps_entry_for_next_reclaim() {
        let t = root("expired");
        orphan(&t.0);
        let store = OciImageStore::open(&t.0).expect("open");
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
            t.0.join("rootfs/reclaim")
                .join(HEX)
                .join("rootfs/etc/f")
                .exists()
        );
        // 次の回収で消える。
        let r = reclaim_unused_rootfs(&store, &ExtractOptions::new(), REMOVE_IMAGE_RECLAIM_BUDGET)
            .expect("reclaim again");
        assert_eq!(r.removed, vec![HEX.to_owned()]);
    }

    /// REPAIR-4: ログ行は件数と最初の失敗の code だけ。何もしなければ出さない。
    #[test]
    fn repair4_5395_outcome_line_shape() {
        assert_eq!(outcome_line("startup", &Ok(RootfsReclaim::default())), None);
        let r = RootfsReclaim {
            busy: false,
            detached: vec![HEX.to_owned()],
            removed: vec![HEX.to_owned()],
            failed: vec![],
        };
        assert_eq!(
            outcome_line("remove_image", &Ok(r)).as_deref(),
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
            outcome_line("startup", &Ok(r)).as_deref(),
            Some(
                r#"{"level":"warn","event":"rootfs_reclaim","trigger":"startup","busy":false,"detached":0,"removed":0,"failed":1,"first_failure":"TIMEOUT"}"#
            )
        );
        let busy = RootfsReclaim {
            busy: true,
            ..RootfsReclaim::default()
        };
        assert!(
            outcome_line("startup", &Ok(busy))
                .expect("line")
                .contains(r#""busy":true"#)
        );
        let e = Err(OciError::new(OciErrorCode::Internal, "x"));
        assert_eq!(
            outcome_line("startup", &e).as_deref(),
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
        orphan(&t.0);
        let store = OciImageStore::open(&t.0).expect("open");
        let fake = Fake::default();
        let deadline = Instant::now() + REMOVE_IMAGE_RECLAIM_BUDGET;
        let r = reclaim_until(&store, deadline, &mut |e| remove_with(&fake, e, deadline))
            .expect("reclaim");
        assert_eq!(r.failed, vec![(HEX.to_owned(), OciErrorCode::Unavailable)]);
        assert_eq!(
            *fake.0.lock().expect("lock"),
            vec![(
                t.0.join("rootfs/reclaim").join(HEX),
                RemovalTarget::BundleRootfs,
                true
            )]
        );
    }
}

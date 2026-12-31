//! 接続の失敗で残った請求書の回収（`recorded::reclaim_attach_recorded_with` と `reconcile::pending`）の単体試験
//! （NET-1・SEC-1・REPAIR-4・REPAIR-5・#5834）。

use std::path::Path;

use super::pending::Kernel;
use super::*;
use crate::instrument::testing::Collect;
use crate::instrument::{NetOpKind, NetOpOutcome};
use crate::network::reconcile::pending::{UnfinishedAttach, reclaim_claimed_attach_with};
use crate::network::recorded::reclaim_attach_recorded_with;
use crate::network::{
    DeleteResource, DeleteStep, FailedAttachClaim, NetworkDeleteError, NetworkDeleteReport,
};
use crate::network_store::{NetnsIdentity, NetworkLockGuard, fail_next_syncs};

pub(super) const GENERATION: &str = "00000000000000000000000000000001";
const BRIDGE: u32 = 7;

/// 断られる呼び出しに渡す。呼ばれたら落ちる。
fn never(
    _: &RealizedRecord,
    _: &FailedAttachClaim,
    _: Option<UnfinishedAttach<'_>>,
) -> Result<NetworkDeleteReport, Box<NetworkDeleteError>> {
    panic!("the kernel must not be touched")
}

/// 請求書。netns を含むものは、[`DIR_ID`] の置き場に pin を作ったと控えている（v3）。
pub(super) fn claim(token: &str, veth: bool, netns: bool, quarantine: bool) -> FailedAttachClaim {
    let claim =
        FailedAttachClaim::for_test(name(), ep("c1"), token, GENERATION, veth, netns, quarantine);
    if netns {
        claim.with_pin_dir_for_test(DIR_ID)
    } else {
        claim
    }
}

/// c1 の veth と pin が残ったという請求書。
fn both() -> FailedAttachClaim {
    claim(TOKEN, true, true, false)
}

pub(super) type Outcome =
    Result<NetworkDeleteReport, RecordedError<Box<NetworkDeleteError>, NetworkDeleteReport>>;

/// 保存した請求書を、代役のカーネルで回収する。
pub(super) fn reclaim(guard: &NetworkLockGuard<'_>, kernel: &Kernel) -> Outcome {
    reclaim_attach_recorded_with(&host(), guard, &ep("c1"), |realized, claim, attach| {
        reclaim_claimed_attach_with(kernel, realized, claim, attach, Path::new(NETNS_DIR))
            .map_err(Box::new)
    })
}

/// `realized` と請求書 `claims` を保存したネットワークで `f` を呼ぶ。
pub(super) fn with_claims(
    tag: &str,
    claims: &[FailedAttachClaim],
    f: impl FnOnce(&NetworkLockGuard<'_>),
) {
    let t = Tmp::new(tag);
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    n.commit_realized(&realized_rec()).unwrap();
    for c in claims {
        n.save_reclaim_attach(c).unwrap();
    }
    f(&n);
}

pub(super) fn claims_of(guard: &NetworkLockGuard<'_>) -> Vec<FailedAttachClaim> {
    guard.reclaim_records().unwrap().attach
}

fn veth() -> DeleteResource {
    DeleteResource::Veth(VethNames::derive(&ep("c1")).unwrap().host().clone())
}

fn pin() -> DeleteResource {
    DeleteResource::Netns(PathBuf::from("/run/fc-test-ns/c1"))
}

/// NET-1・#5834: 請求書が挙げる資源だけを veth → pin の順に消し、請求書も消す。既に無い資源は回収済みとして扱う。
#[test]
fn net1_5834_claimed_attach_is_reclaimed_with_its_record() {
    type Case = (
        FailedAttachClaim,
        Kernel,
        Vec<DeleteResource>,
        &'static [&'static str],
    );
    let cases: [Case; 4] = [
        (
            both(),
            Kernel::crashed(Some(Some(BRIDGE)), true),
            vec![veth(), pin()],
            &["veth", "pin"],
        ),
        (
            both(),
            Kernel::crashed(None, false),
            vec![veth(), pin()],
            &["pin"],
        ),
        (
            claim(TOKEN, false, true, false),
            Kernel::crashed(Some(None), true),
            vec![pin()],
            &["pin"],
        ),
        (
            claim(TOKEN, true, false, false),
            Kernel::crashed(Some(None), true),
            vec![veth()],
            &["veth"],
        ),
    ];
    for (claim, kernel, removed, log) in cases {
        with_claims("claimed", std::slice::from_ref(&claim), |n| {
            let report = reclaim(n, &kernel).unwrap();
            assert_eq!((report.removed, report.leftover), (removed, vec![]));
            assert_eq!(*kernel.log.borrow(), log);
            // 照合した置き場を最後まで使い、開き直さない。
            assert_eq!(kernel.opened.get(), usize::from(claim.includes_netns()));
            assert!(claims_of(n).is_empty());
            let again = reclaim(n, &kernel).unwrap_err();
            assert_eq!(again.store_code(), Some(NetErrorCode::NotFound));
        });
    }
}

/// NET-1・SEC-1・#5834: 1 つでも証明できなければ、証明できた資源も請求書も残して断る。
#[test]
fn net1_5834_claimed_attach_changes_nothing_unless_all_is_proven() {
    type Prepare = fn(&Kernel);
    let keep: Prepare = |_| {};
    let cases: [(&str, FailedAttachClaim, Prepare); 9] = [
        (
            "netns pin ownership not proven (FAILED_PRECONDITION)",
            both(),
            |k| *k.pin.borrow_mut() = Some(member_token("c2")),
        ),
        ("host veth ownership not proven", both(), |k| {
            // 同じ endpoint の別の接続。
            let other = member_token("c1").replace("0001", "0002");
            *k.veth.borrow_mut() = Some((Some(other), Some(BRIDGE)));
        }),
        ("host veth is attached elsewhere", both(), |k| {
            *k.veth.borrow_mut() = Some((Some(member_token("c1")), Some(8)));
        }),
        ("host veth cannot be read (TIMEOUT)", both(), |k| {
            *k.veth.borrow_mut() = None;
            k.base.veth_err.set(Some(NetErrorCode::Timeout));
        }),
        (
            "record is from another network",
            claim(OTHER_TOKEN, true, true, false),
            keep,
        ),
        (
            "address or port rules are held",
            claim(TOKEN, true, true, true),
            keep,
        ),
        // 置き場が違えば「pin は無い」も信じない。同じファイルシステムの別のディレクトリでも同じ。
        (
            "netns directory not proven (FAILED_PRECONDITION)",
            both().with_pin_dir_for_test((DIR_ID.0, DIR_ID.1 + 1)),
            |k| *k.pin.borrow_mut() = None,
        ),
        (
            "netns directory not proven (FAILED_PRECONDITION)",
            both().with_pin_dir_for_test((DIR_ID.0 + 1, DIR_ID.1)),
            |k| *k.pin.borrow_mut() = None,
        ),
        // 置き場の印が無い古い請求書（v1）。
        (
            "record has no netns directory identity",
            FailedAttachClaim::for_test(name(), ep("c1"), TOKEN, GENERATION, true, true, false),
            |k| *k.pin.borrow_mut() = None,
        ),
    ];
    for (what, claim, prepare) in cases {
        let kernel = Kernel::crashed(Some(Some(BRIDGE)), true);
        prepare(&kernel);
        with_claims("unproven", std::slice::from_ref(&claim), |n| {
            let Err(RecordedError::Op(e)) = reclaim(n, &kernel) else {
                panic!("{what}: not refused");
            };
            assert_eq!(
                (e.step, e.error.code(), e.error.message()),
                (
                    DeleteStep::Validate,
                    NetErrorCode::FailedPrecondition,
                    format!("unfinished attach left resources: {what}; manual reclaim required")
                        .as_str()
                )
            );
            assert_eq!(e.report, NetworkDeleteReport::default(), "{what}");
            assert!(kernel.log.borrow().is_empty(), "{what}");
            assert_eq!(claims_of(n), std::slice::from_ref(&claim), "{what}");
        });
    }
}

/// NET-1・REPAIR-4・REPAIR-5・#5834: 証明の後の失敗と期限切れは請求書を残し、もう一度呼ぶと残りだけを消して収束する。
/// 証明の間に期限を過ぎたら何も消さない。
#[test]
fn net1_5834_claimed_attach_keeps_its_record_and_converges() {
    type Case = (
        Option<(&'static str, NetErrorCode)>,
        usize,
        NetErrorCode,
        DeleteStep,
        &'static [&'static str],
    );
    let cases: [Case; 4] = [
        (
            Some(("veth", NetErrorCode::Timeout)),
            usize::MAX,
            NetErrorCode::Timeout,
            DeleteStep::DeleteVeth,
            &[],
        ),
        (
            Some(("pin", NetErrorCode::PermissionDenied)),
            usize::MAX,
            NetErrorCode::PermissionDenied,
            DeleteStep::UnpinNetns,
            &["veth"],
        ),
        (None, 0, NetErrorCode::Timeout, DeleteStep::Validate, &[]),
        (
            None,
            1,
            NetErrorCode::Timeout,
            DeleteStep::UnpinNetns,
            &["veth"],
        ),
    ];
    for (fails, expires_after, code, step, done) in cases {
        let kernel = Kernel::crashed(Some(Some(BRIDGE)), true);
        kernel.fails.set(fails);
        kernel.expires_after.set(expires_after);
        with_claims("converge", &[both()], |n| {
            let Err(RecordedError::Op(e)) = reclaim(n, &kernel) else {
                panic!("{step:?}: must fail");
            };
            assert_eq!((e.error.code(), e.step), (code, step));
            assert_eq!(*kernel.log.borrow(), done, "{step:?}");
            assert_eq!(claims_of(n), [both()], "{step:?}");

            kernel.fails.set(None);
            kernel.expires_after.set(usize::MAX);
            let report = reclaim(n, &kernel).unwrap();
            assert_eq!(report.removed, [veth(), pin()], "{step:?}");
            assert_eq!(*kernel.log.borrow(), ["veth", "pin"], "{step:?}");
            assert!(claims_of(n).is_empty(), "{step:?}");
        });
    }
}

/// NET-1・REPAIR-4・#5834: 回収の間に請求書が替わっていたら、成功と報告せず、新しい請求書を残す。
#[test]
fn net1_5834_claimed_attach_reports_a_replaced_record() {
    with_claims("replaced", &[both()], |n| {
        let replaced = claim(TOKEN, true, false, false);
        let outcome = reclaim_attach_recorded_with(&host(), n, &ep("c1"), |_, claim, _| {
            assert!(n.remove_reclaim_attach_if(claim).unwrap());
            n.save_reclaim_attach(&replaced).unwrap();
            Ok::<_, Box<NetworkDeleteError>>(NetworkDeleteReport::default())
        });
        let Err(RecordedError::Uncommitted { error, .. }) = outcome else {
            panic!("must not succeed");
        };
        assert_eq!(error.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(claims_of(n), [replaced]);
    });
}

/// NET-1・REPAIR-4・#5834: 請求書を消した後の同期に失敗したら、請求書がもう無くても、同期が通るまで「無い」と答えない。
/// 資源は 1 回目に消してあるので、やり直しではカーネルを触らない。
#[test]
fn net1_5834_claimed_attach_is_not_absent_until_its_removal_is_synced() {
    let kernel = Kernel::crashed(Some(Some(BRIDGE)), true);
    with_claims("resync", &[both()], |n| {
        fail_next_syncs(2);
        let Err(RecordedError::Uncommitted { error, .. }) = reclaim(n, &kernel) else {
            panic!("the first sync must fail");
        };
        assert_eq!(error.code(), NetErrorCode::Internal);
        assert!(claims_of(n).is_empty());

        for code in [NetErrorCode::Internal, NetErrorCode::NotFound] {
            assert_eq!(reclaim(n, &kernel).unwrap_err().store_code(), Some(code));
        }
        assert_eq!(*kernel.log.borrow(), ["veth", "pin"]);
    });
}

/// NET-1・SEC-1・#5834: 別の世代・確定記録のある endpoint では、カーネル操作を始めずに断り請求書を残す。
/// 意図記録は妨げず、回収の後も残る（記録だけからの切り離しが片付ける）。
#[test]
fn net1_5834_claimed_attach_is_refused_before_the_kernel() {
    with_claims("gates", &[both()], |n| {
        let old = HostGeneration::new(
            "00000000-0000-4000-8000-000000000000",
            NetnsIdentity::new(1, 1),
        )
        .unwrap();
        let e = reclaim_attach_recorded_with(&old, n, &ep("c1"), never).unwrap_err();
        assert_eq!(e.store_code(), Some(NetErrorCode::FailedPrecondition));

        n.commit_member(&member_rec("c1", 2)).unwrap();
        let e = reclaim_attach_recorded_with(&host(), n, &ep("c1"), never).unwrap_err();
        assert_eq!(e.store_code(), Some(NetErrorCode::FailedPrecondition));
        assert_eq!(claims_of(n), [both()]);
        n.remove_member(&mid("c1")).unwrap();

        n.write_member_intent(&member_intent("c1", 2)).unwrap();
        let kernel = Kernel::crashed(Some(Some(BRIDGE)), true);
        reclaim(n, &kernel).unwrap();
        assert!(claims_of(n).is_empty());
        assert_eq!(n.member_intents().unwrap(), [member_intent("c1", 2)]);
    });
}

/// REPAIR-4・NET-1・#5834: 早い拒否・回収の失敗・請求書の削除の失敗・成功のどれでも、呼び出し 1 回につき
/// `network.attach.reclaim_recorded` が 1 件だけ記録される。
#[test]
fn repair4_5834_claimed_attach_records_every_outcome() {
    let t = Tmp::new("claim-instr");
    drop(setup(&t));
    let c = std::sync::Arc::new(Collect::default());
    let store = NetworkStore::open_with_recorder(&t.0, c.clone()).unwrap();
    let g = store.lock_global_exclusive().unwrap();
    let n = &g.lock_network(&name()).unwrap();
    n.commit_realized(&realized_rec()).unwrap();
    let mut seen = 0;
    let mut recorded = || {
        let all: Vec<NetOpOutcome> = c
            .kinds()
            .into_iter()
            .filter(|(k, _)| *k == NetOpKind::AttachReclaimRecorded)
            .map(|(_, o)| o)
            .collect();
        let new = all[seen..].to_vec();
        seen = all.len();
        new
    };
    let kernel = Kernel::crashed(Some(Some(BRIDGE)), true);
    let failure = [NetOpOutcome::Failure];

    reclaim(n, &kernel).unwrap_err();
    assert_eq!(recorded(), failure, "no claim");

    n.save_reclaim_attach(&both()).unwrap();
    let old = HostGeneration::new(
        "00000000-0000-4000-8000-000000000000",
        NetnsIdentity::new(1, 1),
    )
    .unwrap();
    reclaim_attach_recorded_with(&old, n, &ep("c1"), never).unwrap_err();
    assert_eq!(recorded(), failure, "another generation");

    n.commit_member(&member_rec("c1", 2)).unwrap();
    reclaim_attach_recorded_with(&host(), n, &ep("c1"), never).unwrap_err();
    assert_eq!(recorded(), failure, "still a member");
    n.remove_member(&mid("c1")).unwrap();

    kernel.expires_after.set(0);
    reclaim(n, &kernel).unwrap_err();
    assert_eq!(recorded(), failure, "deadline");
    kernel.expires_after.set(usize::MAX);

    let outcome = reclaim_attach_recorded_with(&host(), n, &ep("c1"), |_, claim, _| {
        assert!(n.remove_reclaim_attach_if(claim).unwrap());
        Ok::<_, Box<NetworkDeleteError>>(NetworkDeleteReport::default())
    });
    assert!(matches!(outcome, Err(RecordedError::Uncommitted { .. })));
    assert_eq!(recorded(), failure, "claim not removed");

    let held = claim(TOKEN, true, true, true);
    n.save_reclaim_attach(&held).unwrap();
    reclaim(n, &kernel).unwrap_err();
    assert_eq!(recorded(), failure, "quarantined");
    assert!(n.remove_reclaim_attach_if(&held).unwrap());

    n.save_reclaim_attach(&both()).unwrap();
    reclaim(n, &kernel).unwrap();
    assert_eq!(recorded(), [NetOpOutcome::Success], "reclaimed");
}

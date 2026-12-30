//! 再起動の前の意図記録の照合の単体試験（NET-1・SEC-1・REPAIR-4・#6093）。再起動は、別の boot ID で照合して表す。

use super::*;

/// 再起動の後の世代。
fn next_boot() -> HostGeneration {
    HostGeneration::new("11111111-1111-1111-1111-111111111111", other_host().netns()).unwrap()
}

/// 残っている印。
#[derive(Debug, Clone, Copy, PartialEq)]
enum Left {
    Create,
    Delete,
    DeleteWithRealized,
}
const ALL: [Left; 3] = [Left::Create, Left::Delete, Left::DeleteWithRealized];

/// 印と、`claim` のトークンの請求書を残す。
fn leave(n: &NetworkLockGuard<'_>, left: Left, claim: &str) {
    if left == Left::DeleteWithRealized {
        n.commit_realized(&realized_rec()).unwrap();
    }
    let op = match left {
        Left::Create => RealizedOp::Create,
        _ => RealizedOp::Delete,
    };
    n.write_realized_intent(&intent(op, TOKEN)).unwrap();
    n.save_reclaim_create(&FailedCreateClaim::for_reconcile(name(), claim, true, true).unwrap())
        .unwrap();
}

/// 記録の中身。
fn records(n: &NetworkLockGuard<'_>) -> (bool, bool, Option<String>) {
    (
        n.realized_intent().unwrap().is_some(),
        n.realized().unwrap().is_some(),
        (n.reclaim_records().unwrap().create).map(|claim| claim.token().to_owned()),
    )
}

/// 両方の不在を確かめられれば、記録だけを片付ける。請求書は印と同じトークンのものだけを消す。
#[test]
fn net1_6093_intent_of_a_previous_boot_is_cleared_when_nothing_exists() {
    for left in ALL {
        for (claim, claim_left) in [(TOKEN, None), (OTHER_TOKEN, Some(OTHER_TOKEN.to_owned()))] {
            let t = Tmp::new("reboot-clear");
            let store = setup(&t);
            let g = store.lock_global_exclusive().unwrap();
            let n = g.lock_network(&name()).unwrap();
            leave(&n, left, claim);
            let fake = Fake::absent();
            let report = reconcile_recorded_with(&next_boot(), &n, &fake).unwrap();
            let done = match left {
                Left::Create => RealizedReconcile::Discarded,
                _ => RealizedReconcile::Completed,
            };
            assert_eq!(report.realized, done, "{left:?}");
            assert_eq!(records(&n), (false, false, claim_left), "{left:?}");
            assert_eq!(fake.rollback_count(), 0, "{left:?}");
        }
    }
}

/// 実物がある・調べられないときは、自分のトークンの資源でも昇格も巻き戻しもせず、記録と請求書を残す。
#[test]
fn net1_6093_intent_of_a_previous_boot_is_kept_unless_absence_is_proven() {
    let own = || Some(TOKEN.to_owned());
    let foreign = || Some("someone-else".to_owned());
    let renamed = |links| {
        let fake = Fake::absent();
        *fake.renamed.borrow_mut() = links;
        fake
    };
    for left in ALL {
        let fakes = [
            ("both owned", Fake::owned()),
            ("bridge owned", Fake::new(Br::Alias(own()), Tb::Absent)),
            ("table owned", Fake::new(Br::Absent, Tb::Userdata(own()))),
            (
                "foreign bridge",
                Fake::new(Br::Alias(foreign()), Tb::Absent),
            ),
            (
                "foreign table",
                Fake::new(Br::Absent, Tb::Userdata(foreign())),
            ),
            (
                "bridge query failed",
                Fake::new(Br::Fail(NetErrorCode::PermissionDenied), Tb::Absent),
            ),
            (
                "table query timed out",
                Fake::new(Br::Absent, Tb::Fail(NetErrorCode::Timeout)),
            ),
            ("renamed bridge", renamed(Ok(vec![(TOKEN.into(), 7, None)]))),
            ("alias query timed out", renamed(Err(NetErrorCode::Timeout))),
        ];
        for (case, fake) in fakes {
            let t = Tmp::new("reboot-keep");
            let store = setup(&t);
            let g = store.lock_global_exclusive().unwrap();
            let n = g.lock_network(&name()).unwrap();
            leave(&n, left, TOKEN);
            let before = records(&n);
            let report = reconcile_recorded_with(&next_boot(), &n, &fake).unwrap();
            assert_eq!(
                report.realized,
                RealizedReconcile::Unresolved(Unresolved::GenerationMismatch),
                "{left:?} {case}"
            );
            assert_eq!(records(&n), before, "{left:?} {case}");
            assert_eq!(fake.rollback_count(), 0, "{left:?} {case}");
        }
    }
}

/// 不在でも、boot ID が同じで network namespace だけが違えば何も消さない。前の boot の記録でも、食い違う・請求書を
/// 読めないときは、壊れた記録の失敗にせず据え置く。
#[test]
fn net1_6093_undecidable_records_are_kept_even_when_nothing_exists() {
    let kept = RealizedReconcile::Unresolved(Unresolved::GenerationMismatch);
    for left in ALL {
        let t = Tmp::new("reboot-undecided");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        leave(&n, left, TOKEN);
        let before = records(&n);
        let run = |host| {
            reconcile_recorded_with(&host, &n, &Fake::absent())
                .unwrap()
                .realized
        };
        assert_eq!(run(other_host()), kept, "{left:?}");
        assert_eq!(records(&n), before, "{left:?}");

        let claim = t.0.join("@networks/web/pending-reclaim/create");
        let good = std::fs::read(&claim).unwrap();
        std::fs::write(&claim, "broken").unwrap();
        assert_eq!(run(next_boot()), kept, "{left:?}");
        std::fs::write(&claim, good).unwrap();
        assert_eq!(records(&n), before, "{left:?}");
    }

    // 作成の意図記録が定義の subnet と、削除の意図記録が `realized` のトークンと食い違う。
    let t = Tmp::new("reboot-subnet");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    let (subnet, gateway) = (pfx([10, 0, 1, 0], 24), pfx([10, 0, 1, 1], 24));
    let create = RealizedIntent::new(RealizedOp::Create, name(), TOKEN, subnet, gateway, host());
    n.write_realized_intent(&create.unwrap()).unwrap();
    let report = reconcile_recorded_with(&next_boot(), &n, &Fake::absent()).unwrap();
    assert_eq!(report.realized, kept);
    assert_eq!(records(&n), (true, false, None));

    let t = Tmp::new("reboot-differs");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    n.commit_realized(&realized_rec()).unwrap();
    n.write_realized_intent(&intent(RealizedOp::Delete, OTHER_TOKEN))
        .unwrap();
    let report = reconcile_recorded_with(&next_boot(), &n, &Fake::absent()).unwrap();
    assert_eq!(report.realized, kept);
    assert_eq!(records(&n), (true, true, None));
}

/// 世代は `realized` のものを先に見る。意図記録だけが今の boot でも、前の boot のネットワークを巻き戻さない。
#[test]
fn net1_6093_generation_of_realized_wins_over_the_intent() {
    let t = Tmp::new("reboot-realized");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    let rec = realized_rec();
    n.commit_realized(&rec).unwrap();
    let delete = RealizedIntent::new(
        RealizedOp::Delete,
        name(),
        TOKEN,
        rec.subnet(),
        rec.gateway(),
        next_boot(),
    );
    n.write_realized_intent(&delete.unwrap()).unwrap();
    let fake = Fake::owned();
    let report = reconcile_recorded_with(&next_boot(), &n, &fake).unwrap();
    assert_eq!(
        report.realized,
        RealizedReconcile::Unresolved(Unresolved::GenerationMismatch)
    );
    assert_eq!(records(&n), (true, true, None));
    assert_eq!(fake.rollback_count(), 0);
}

/// REPAIR-4・#6068: 片付けの途中の同期に失敗したら `Internal` で、直れば頼み直しだけで片付く。
#[test]
fn net1_6093_clearing_waits_for_the_sync_and_resumes() {
    for (left, dir) in [
        (
            Left::Create,
            &["pending-reclaim"] as &'static [&'static str],
        ),
        (Left::Create, &["web"]),
        (Left::Delete, &["web"]),
        (Left::DeleteWithRealized, &["web"]),
    ] {
        let _fault = SyncFault::on_this_thread();
        let t = Tmp::new("reboot-sync");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        leave(&n, left, TOKEN);
        fail_syncs_of_for_test(dir);
        let run = || reconcile_recorded_with(&next_boot(), &n, &Fake::absent());
        assert_eq!(code(run()), NetErrorCode::Internal, "{left:?} {dir:?}");
        fail_syncs_of_for_test(&[]);
        run().unwrap();
        assert_eq!(records(&n), (false, false, None), "{left:?} {dir:?}");
    }
}

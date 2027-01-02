//! 記録からの回収（意図記録・請求書）が、送信元の守りの表を消す順と断る条件の単体試験（NET-1・NET-5・SEC-1・#6187）。
//! 表が無いときの並びは、既存の回収の試験が見る。

use super::claimed::{claim, claims_of, reclaim, with_claims};
use super::pending::Kernel;
use super::*;
use crate::network::reconcile::pending::{UnfinishedAttach, reclaim_pending_attach_with};
use crate::network::{DeleteResource, DeleteStep, NetworkDeleteError, NetworkDeleteReport};

const BRIDGE: u32 = 7;

/// veth・pin と、`owner` の守りの表が残ったカーネル。
fn guarded(owner: Tb) -> Kernel {
    let kernel = Kernel::crashed(Some(Some(BRIDGE)), true);
    *kernel.base.guard.borrow_mut() = owner;
    kernel
}

fn own() -> Tb {
    Tb::Userdata(Some(member_token("c1")))
}

/// 意図記録（`false`）か請求書（`true`）から回収する。請求書は、成功したときだけ消える。
fn run_from(kernel: &Kernel, claimed: bool) -> Result<NetworkDeleteReport, NetworkDeleteError> {
    if !claimed {
        let attach = UnfinishedAttach {
            intent: &member_intent("c1", 2),
            sole_address: true,
        };
        return reclaim_pending_attach_with(kernel, &realized_rec(), attach);
    }
    let mut got = None;
    with_claims("guard", &[claim(TOKEN, true, true, false)], |n| {
        let outcome = reclaim(n, kernel);
        assert_eq!(claims_of(n).is_empty(), outcome.is_ok());
        got = Some(outcome.map_err(|e| match e {
            RecordedError::Op(e) => *e,
            other => panic!("{other:?}"),
        }));
    });
    got.unwrap()
}

/// 表を veth の後・pin の前に消す。veth も pin も無く、表だけが残った状態からも消す。
#[test]
fn net5_6187_recorded_reclaim_removes_the_guard_after_the_veth() {
    let host = VethNames::derive(&ep("c1")).unwrap().host().clone();
    let removed = [
        DeleteResource::Veth(host),
        DeleteResource::SourceGuard(ep("c1")),
        DeleteResource::Netns(PathBuf::from("/run/fc-test-ns/c1")),
    ];
    for claimed in [false, true] {
        let kernel = guarded(own());
        let report = run_from(&kernel, claimed).unwrap();
        assert_eq!(*kernel.log.borrow(), ["veth", "guard", "pin"]);
        assert_eq!(report.removed, removed);
        // もう一度呼ぶと、表のことは載せずに成功する。
        let again = run_from(&kernel, claimed).unwrap();
        assert!(!again.removed.contains(&removed[1]), "{again:?}");

        let kernel = Kernel::crashed(None, false);
        *kernel.base.guard.borrow_mut() = own();
        assert_eq!(run_from(&kernel, claimed).unwrap().removed, removed);
        assert_eq!(*kernel.log.borrow(), ["guard", "pin"]);
    }
}

/// 自分のものと決められない表なら、veth も pin も変えずに断る。
#[test]
fn sec1_6187_recorded_reclaim_refuses_an_unproven_guard_untouched() {
    let older = member_token("c1").replace("0001", "0002");
    for (guard, cause) in [
        (Tb::Userdata(None), "FAILED_PRECONDITION"),
        (Tb::Userdata(Some(older)), "FAILED_PRECONDITION"),
        (Tb::Fail(NetErrorCode::Timeout), "TIMEOUT"),
    ] {
        for claimed in [false, true] {
            let kernel = guarded(guard.clone());
            let e = run_from(&kernel, claimed).unwrap_err();
            assert_eq!(
                (e.step, e.code(), e.error.message()),
                (
                    DeleteStep::Validate,
                    NetErrorCode::FailedPrecondition,
                    &*format!(
                        "unfinished attach left resources: source guard ownership not proven \
                         ({cause}); manual reclaim required"
                    )
                )
            );
            assert_eq!(e.report, NetworkDeleteReport::default());
            assert!(kernel.log.borrow().is_empty());
        }
    }
}

/// 表を消せなければ pin を外さず、やり直すと表から続ける。veth を消せなければ表に触らない。
#[test]
fn sec1_6187_recorded_reclaim_stops_at_the_remaining_resource_and_converges() {
    for claimed in [false, true] {
        for (op, step, done) in [
            ("veth", DeleteStep::DeleteVeth, &[][..]),
            ("guard", DeleteStep::DeleteSourceGuard, &["veth"]),
            ("pin", DeleteStep::UnpinNetns, &["veth", "guard"]),
        ] {
            let kernel = guarded(own());
            kernel.fails.set(Some((op, NetErrorCode::Internal)));
            let e = run_from(&kernel, claimed).unwrap_err();
            assert_eq!((e.step, e.code()), (step, NetErrorCode::Internal));
            assert_eq!(*kernel.log.borrow(), done);
            assert_eq!(e.report.leftover.len(), 3 - done.len(), "{:?}", e.report);

            kernel.fails.set(None);
            run_from(&kernel, claimed).unwrap();
            assert_eq!(*kernel.log.borrow(), ["veth", "guard", "pin"]);
        }
    }
}

/// 表を読む権限が無いときは、veth があればその削除で失敗し、veth が無ければ表と pin を残して失敗する。
#[test]
fn sec1_6187_recorded_reclaim_without_the_privilege_keeps_what_remains() {
    const DENIED: NetErrorCode = NetErrorCode::PermissionDenied;
    for claimed in [false, true] {
        for (veth, op, step) in [
            (Some(Some(BRIDGE)), "veth", DeleteStep::DeleteVeth),
            (None, "guard", DeleteStep::DeleteSourceGuard),
        ] {
            let kernel = Kernel::crashed(veth, true);
            *kernel.base.guard.borrow_mut() = Tb::Fail(DENIED);
            kernel.fails.set(Some((op, DENIED)));
            let e = run_from(&kernel, claimed).unwrap_err();
            assert_eq!((e.step, e.code()), (step, DENIED));
            assert!(kernel.log.borrow().is_empty());
        }
    }
}

/// veth を消した後に期限を過ぎたら、表の削除を頼まずに止まり、やり直すと続きから片付く（REPAIR-5）。
#[test]
fn repair5_6187_claimed_reclaim_stops_before_the_guard_at_the_deadline() {
    let kernel = guarded(own());
    kernel.expires_after.set(1);
    let e = run_from(&kernel, true).unwrap_err();
    assert_eq!(
        (e.step, e.code()),
        (DeleteStep::DeleteSourceGuard, NetErrorCode::Timeout)
    );
    assert_eq!(*kernel.log.borrow(), ["veth"]);
    kernel.expires_after.set(usize::MAX);
    run_from(&kernel, true).unwrap();
    assert_eq!(*kernel.log.borrow(), ["veth", "guard", "pin"]);
}

//! アドレスと DNAT を抱えたまま残った接続の回収の単体試験（NET-1・NET-3・SEC-1・REPAIR-4・#5838）。
//!
//! `detach` と同じ順（請求書の回収 → 記録だけからの切り離し）で呼び、カーネルだけを代役にする。

use std::path::Path;

use super::claimed::{GENERATION, claim, claims_of, reclaim, with_claims};
use super::pending::Kernel;
use super::*;
use crate::network::reconcile::pending::{DnatRule, reclaim_pending_attach_with};
use crate::network::recorded::detach_member_recorded_with;
use crate::network::{
    DeleteStep, FailedAttachClaim, NetworkDeleteError, NetworkDeleteReport, PortRegistry,
};
use crate::network_store::{NetworkLockGuard, fail_next_syncs};

const BRIDGE: u32 = 7;

/// c1 の接続が、アドレス・DNAT・veth・pin を抱えて失敗したという請求書。
fn held() -> FailedAttachClaim {
    claim(TOKEN, true, true, true)
}

fn rule(last: u8, chain: &str, handle: u64) -> DnatRule {
    DnatRule {
        target: Ipv4Addr::new(10, 0, 0, last),
        chain: NftName::new(chain).unwrap(),
        handle: Some(NftRuleHandle::new(handle).unwrap()),
    }
}

/// c2 宛ての DNAT。どの場合も残る。
fn others() -> Vec<DnatRule> {
    vec![rule(3, "prerouting", 5), rule(3, "output", 6)]
}

/// c1 の veth・pin・DNAT 2 本と、c2 の DNAT が残ったカーネル。
fn leftover() -> Kernel {
    let kernel = Kernel::crashed(Some(Some(BRIDGE)), true);
    let own = [rule(2, "prerouting", 7), rule(2, "output", 8)];
    *kernel.rules.borrow_mut() = others().into_iter().chain(own).collect();
    kernel
}

type Failure = RecordedError<Box<NetworkDeleteError>, NetworkDeleteReport>;

/// `detach` の 1 回分。
fn detach(n: &NetworkLockGuard<'_>, kernel: &Kernel) -> Result<(), Failure> {
    if !claims_of(n).is_empty() {
        reclaim(n, kernel)?;
    }
    detach_member_recorded_with(
        &host(),
        n,
        &mid("c1"),
        Path::new(NETNS_DIR),
        &mut PortRegistry::new(),
        |_, _| panic!("c1 has no committed record"),
        |realized, attach| reclaim_pending_attach_with(kernel, realized, attach).map_err(Box::new),
    )
    .map(|_| ())
}

/// c1 と c2 の意図記録と、請求書 `claims` を保存したネットワークで `f` を呼ぶ。
fn with_records(tag: &str, claims: &[FailedAttachClaim], f: impl FnOnce(&NetworkLockGuard<'_>)) {
    with_claims(tag, claims, |n| {
        n.write_member_intent(&member_intent("c1", 2)).unwrap();
        n.write_member_intent(&member_intent("c2", 3)).unwrap();
        f(n);
    });
}

fn assert_reclaimed(n: &NetworkLockGuard<'_>, kernel: &Kernel, what: &str) {
    assert_eq!(*kernel.rules.borrow(), others(), "{what}");
    assert!(kernel.veth.borrow().is_none(), "{what}");
    assert!(kernel.pin.borrow().is_none(), "{what}");
    assert!(claims_of(n).is_empty(), "{what}");
    assert_eq!(
        n.member_intents().unwrap(),
        [member_intent("c2", 3)],
        "{what}"
    );
}

/// 何も消さずに `message` で断り、記録もカーネルも変わらない。
fn assert_kept(n: &NetworkLockGuard<'_>, kernel: &Kernel, message: &str) {
    let rules = kernel.rules.borrow().clone();
    let records = (claims_of(n), n.member_intents().unwrap());
    let Err(RecordedError::Op(e)) = detach(n, kernel) else {
        panic!("{message}: not refused");
    };
    assert_eq!(
        (e.step, e.error.code(), e.error.message()),
        (
            DeleteStep::Validate,
            NetErrorCode::FailedPrecondition,
            format!("unfinished attach left resources: {message}; manual reclaim required")
                .as_str()
        )
    );
    assert!(kernel.log.borrow().is_empty(), "{message}");
    assert_eq!(*kernel.rules.borrow(), rules, "{message}");
    assert_eq!(
        (claims_of(n), n.member_intents().unwrap()),
        records,
        "{message}"
    );
}

/// NET-1・NET-3・#5838: 隔離つきの請求書でも意図記録だけでも、c1 宛ての DNAT → veth → pin の順に消して記録を片付ける。
/// c2 宛ての DNAT と c2 の記録は残る。
#[test]
fn net1_5838_held_attach_is_reclaimed_with_its_port_rules() {
    for (what, claims) in [("claim", &[held()][..]), ("intent only", &[])] {
        for port_rules in [true, false] {
            let kernel = leftover();
            let mut log = vec!["veth", "pin"];
            if port_rules {
                log.insert(0, "rules");
            } else {
                *kernel.rules.borrow_mut() = others();
            }
            // 請求書の後の、記録だけからの切り離しは、既に無い pin をもう一度確かめて外す。
            log.extend(claims.iter().map(|_| "pin"));
            with_records("held", claims, |n| {
                detach(n, &kernel).unwrap();
                assert_reclaimed(n, &kernel, what);
                assert_eq!(*kernel.log.borrow(), log, "{what}");
            });
        }
    }
}

/// NET-3・#5838: veth と pin を戻せて DNAT だけが残った請求書（置き場の記録なし）も片付ける。
#[test]
fn net3_5838_claim_left_with_only_port_rules_is_reclaimed() {
    let kernel = leftover();
    *kernel.veth.borrow_mut() = None;
    *kernel.pin.borrow_mut() = None;
    with_records("rules-only", &[claim(TOKEN, false, false, true)], |n| {
        detach(n, &kernel).unwrap();
        assert_reclaimed(n, &kernel, "rules only");
        assert_eq!(kernel.log.borrow()[0], "rules");
    });
}

/// NET-1・SEC-1・#5838: 同じネットワークの意図記録が 1 件でも壊れていれば、アドレスの重なりが分からないので何も消さない。
#[test]
fn sec1_5838_broken_intent_of_another_member_keeps_a_held_claim() {
    let kernel = leftover();
    let t = Tmp::new("broken-intent");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    n.commit_realized(&realized_rec()).unwrap();
    n.save_reclaim_attach(&held()).unwrap();
    n.write_member_intent(&member_intent("c1", 2)).unwrap();
    n.write_member_intent(&member_intent("c2", 3)).unwrap();
    std::fs::write(t.0.join("@networks/web/members-intent/c2"), "broken").unwrap();
    let Err(RecordedError::Store(e)) = detach(&n, &kernel) else {
        panic!("must fail");
    };
    assert_eq!(e.code(), NetErrorCode::DataLoss);
    assert!(kernel.log.borrow().is_empty());
    assert_eq!(claims_of(&n), [held()]);
}

/// NET-1・REPAIR-4・REPAIR-5・#5838: どの段で止まっても、意図記録を残して失敗を答え、次の `detach` が続きから片付ける。
#[test]
fn net1_5838_held_attach_converges_from_every_stop() {
    use NetErrorCode::{NotFound, Timeout};
    let ops = [
        ("rules", Timeout, DeleteStep::UnpublishPorts, &[][..]),
        ("rules", NotFound, DeleteStep::UnpublishPorts, &[]),
        ("relist", Timeout, DeleteStep::UnpublishPorts, &["rules"]),
        ("veth", Timeout, DeleteStep::DeleteVeth, &["rules"]),
        ("pin", Timeout, DeleteStep::UnpinNetns, &["rules", "veth"]),
    ];
    for claims in [&[held()][..], &[]] {
        for (op, code, step, done) in ops {
            let kernel = leftover();
            kernel.fails.set(Some((op, code)));
            with_records("stop", claims, |n| {
                let Err(RecordedError::Op(e)) = detach(n, &kernel) else {
                    panic!("{op}: must fail");
                };
                assert_eq!((e.step, e.error.code()), (step, code));
                assert!(!e.report.leftover.is_empty(), "{op}");
                assert_eq!(*kernel.log.borrow(), done, "{op}");
                assert_eq!(claims_of(n), claims, "{op}");
                assert_eq!(n.member_intents().unwrap().len(), 2, "{op}");

                kernel.fails.set(None);
                detach(n, &kernel).unwrap();
                assert_reclaimed(n, &kernel, op);
            });
        }
        // 記録を消す段。資源はもう無い。
        let kernel = leftover();
        with_records("stop-records", claims, |n| {
            fail_next_syncs(1);
            let failure = detach(n, &kernel).unwrap_err();
            assert!(matches!(failure, RecordedError::Uncommitted { .. }));
            if !claims.is_empty() {
                assert_eq!(n.member_intents().unwrap().len(), 2);
                detach(n, &kernel).unwrap();
            }
            assert_reclaimed(n, &kernel, "records");
        });
    }
}

/// NET-3・SEC-1・#5838: DNAT を消した後の照会にまだ c1 宛てが見えたら、veth へ進まず失敗を答える。
#[test]
fn net3_5838_port_rules_that_come_back_stop_the_reclaim() {
    let kernel = leftover();
    let again = rule(2, "output", 9);
    *kernel.comes_back.borrow_mut() = Some(again.clone());
    with_records("back", &[held()], |n| {
        let Err(RecordedError::Op(e)) = detach(n, &kernel) else {
            panic!("must fail");
        };
        assert_eq!(e.step, DeleteStep::UnpublishPorts);
        assert_eq!(*kernel.log.borrow(), ["rules"]);
        assert!(kernel.rules.borrow().contains(&again));
        assert_eq!(claims_of(n), [held()]);

        detach(n, &kernel).unwrap();
        assert_reclaimed(n, &kernel, "back");
    });
}

/// REPAIR-5・#5838: 証明の間に期限を過ぎたら、DNAT も消さずに断る。
#[test]
fn repair5_5838_port_rules_are_kept_when_the_proof_takes_too_long() {
    for claims in [&[held()][..], &[]] {
        let kernel = leftover();
        kernel.expires_after.set(0);
        with_records("late", claims, |n| {
            let Err(RecordedError::Op(e)) = detach(n, &kernel) else {
                panic!("must fail");
            };
            assert_eq!(e.step, DeleteStep::Validate);
            assert!(kernel.log.borrow().is_empty());
            assert_eq!(kernel.rules.borrow().len(), 4);
            assert_eq!(claims_of(n), claims);
        });
    }
}

/// NET-3・SEC-1・#5838: テーブル・アドレス・ルールのどれかを自分のものと証明できなければ、請求書の有無によらず何も消さない。
#[test]
fn sec1_5838_port_rules_not_proven_keep_everything() {
    type Prepare = fn(&Kernel, &NetworkLockGuard<'_>);
    let cases: [(&str, Prepare); 9] = [
        (
            "nft table ownership not proven (FAILED_PRECONDITION)",
            |k, _| *k.base.table.borrow_mut() = Tb::Userdata(Some(OTHER_TOKEN.to_owned())),
        ),
        (
            "nft table ownership not proven (FAILED_PRECONDITION)",
            |k, _| *k.base.table.borrow_mut() = Tb::Userdata(None),
        ),
        (
            "nft table ownership not proven (FAILED_PRECONDITION)",
            |k, _| {
                *k.base.table.borrow_mut() = Tb::Absent;
            },
        ),
        ("nft table was recreated", |_, n| {
            let old = realized_rec_with_table(41);
            n.remove_realized().unwrap();
            n.commit_realized(&old).unwrap();
        }),
        ("address is used by another member", |_, n| {
            n.commit_member(&member_rec("c3", 2)).unwrap();
        }),
        ("address is used by another member", |_, n| {
            n.write_member_intent(&member_intent("c3", 2)).unwrap();
        }),
        ("port rules are not from an attach", |k, _| {
            k.rules.borrow_mut().push(rule(2, "postrouting", 9));
        }),
        ("port rules are not from an attach", |k, _| {
            k.rules.borrow_mut()[3].handle = None;
        }),
        ("port rules are not from an attach", |k, _| {
            let many = (0..127).map(|i| rule(2, "output", 100 + i));
            k.rules.borrow_mut().extend(many);
        }),
    ];
    for claims in [&[held()][..], &[]] {
        for (message, prepare) in cases {
            let kernel = leftover();
            with_records("unproven-rules", claims, |n| {
                prepare(&kernel, n);
                assert_kept(n, &kernel, message);
            });
        }
    }
}

/// NET-1・NET-3・SEC-1・#5838: 隔離つきの請求書は、同じ世代・同じ置き場の意図記録がちょうど 1 件あるときだけ回収する。
#[test]
fn sec1_5838_held_claim_needs_the_intent_of_the_same_attach() {
    let v1 = FailedAttachClaim::for_test(name(), ep("c1"), TOKEN, GENERATION, true, true, true);
    let older = member_token("c1").replace("0001", "0002");
    let older = MemberIntent::new(mid("c1"), ep("c1"), pfx([10, 0, 0, 2], 24), &older)
        .unwrap()
        .with_netns_dir(Path::new(NETNS_DIR))
        .unwrap()
        .with_netns_dir_id(DIR_ID)
        .unwrap();
    let alias = |id| {
        MemberIntent::new(
            mid(id),
            ep("c1"),
            pfx([10, 0, 0, 2], 24),
            &member_token("c1"),
        )
        .unwrap()
    };
    let elsewhere = member_intent_nodir("c1", 2)
        .with_netns_dir(Path::new("/run/fc-other-ns"))
        .unwrap()
        .with_netns_dir_id(DIR_ID)
        .unwrap();
    let cases: [(&str, FailedAttachClaim, Vec<MemberIntent>); 7] = [
        ("address or port rules are held", held(), vec![]),
        (
            "address or port rules are held",
            held(),
            vec![member_intent("c1", 2), alias("c3")],
        ),
        ("records are from different attaches", held(), vec![older]),
        (
            "record has no netns directory identity",
            v1,
            vec![member_intent("c1", 2)],
        ),
        (
            "netns directory not proven",
            held().with_pin_dir_for_test((DIR_ID.0, DIR_ID.1 + 1)),
            vec![member_intent("c1", 2)],
        ),
        ("netns directory not proven", held(), vec![elsewhere]),
        (
            "netns directory not proven",
            held(),
            vec![member_intent_nodir("c1", 2)],
        ),
    ];
    for (message, claim, intents) in cases {
        let kernel = leftover();
        with_claims("other-attach", std::slice::from_ref(&claim), |n| {
            for intent in &intents {
                n.write_member_intent(intent).unwrap();
            }
            assert_kept(n, &kernel, message);
        });
    }
}

/// NET-1・SEC-1・#5838・#6107: 置き場が動いて残った接続は、動いたままなら断り、戻した後に回収する。
#[test]
fn sec1_5838_attach_in_a_moved_directory_is_reclaimed_after_it_is_back() {
    let kernel = leftover();
    kernel.base.pin_dir_actual.set((DIR_ID.0, DIR_ID.1 + 1));
    with_records("moved", &[held()], |n| {
        assert_kept(
            n,
            &kernel,
            "netns pin ownership not proven (FAILED_PRECONDITION)",
        );
        kernel.base.pin_dir_actual.set(DIR_ID);
        detach(n, &kernel).unwrap();
        assert_reclaimed(n, &kernel, "moved back");
    });
}

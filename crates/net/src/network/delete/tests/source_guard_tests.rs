//! 切り離し・ネットワークの削除・請求書からの回収が、送信元の守りの表を消す順と断る条件の単体試験
//! （NET-1・NET-5・SEC-1・#6187）。表が無いときの並びは、既存の切り離し・削除・回収の試験が見る。

use super::*;
use crate::network::attach_claim::TEST_PIN;

/// 中の chain が残る表（2）と、chain だけ消えた表（0）。
const CHAINS: [u32; 2] = [2, 0];

fn guarded(guard: FakeGuard) -> Fake {
    Fake {
        guard: Some(guard),
        ..Fake::default()
    }
}

fn own(chains: u32) -> FakeGuard {
    FakeGuard::new(&token_of("c1"), chains)
}

fn remove_call() -> String {
    format!("remove_guard c1 {}", token_of("c1"))
}

fn guard_res() -> DeleteResource {
    DeleteResource::SourceGuard(eid("c1"))
}

/// 自分のものと決められない表と、そのとき返るコード。
fn unproven() -> Vec<(FakeGuard, NetErrorCode)> {
    let older = host_owner_token(TOKEN, &eid("c1"), OLD_GEN);
    let lookup = |code| FakeGuard {
        lookup_err: Some(code),
        ..own(2)
    };
    vec![
        (FakeGuard::new("other", 2), NetErrorCode::FailedPrecondition),
        (FakeGuard::new("other", 0), NetErrorCode::FailedPrecondition),
        (FakeGuard::new(&older, 2), NetErrorCode::FailedPrecondition),
        (lookup(NetErrorCode::Timeout), NetErrorCode::Timeout),
        (lookup(NetErrorCode::DataLoss), NetErrorCode::DataLoss),
    ]
}

/// 公開 1 件を持つ c1 を切り離す。
fn detach_c1(
    fake: &Fake,
) -> (
    Result<NetworkDeleteReport, Box<detach::ContainerDetachError<()>>>,
    StaticIpam,
    PortRegistry,
) {
    let (net, mut ipam, mut ports) = setup();
    let c1 = attached(&mut ipam, "c1");
    let port = detach_tests::published(&mut ports, "c1", 8080, 2);
    let got = detach::detach_container_with(fake, &net, c1, vec![port], &mut ipam, &mut ports);
    (got, ipam, ports)
}

/// 切り離しは、変える前に表を確かめ、veth の後・pin の前に消す。chain だけ消えた表も同じ。
#[test]
fn net5_6187_detach_removes_the_guard_after_the_veth() {
    for chains in CHAINS {
        let fake = guarded(own(chains));
        let (got, ipam, ports) = detach_c1(&fake);
        let tbl = created().table;
        assert_eq!(
            fake.calls(),
            [
                "guard_info c1".to_owned(),
                format!("table_info {}", tbl.as_str()),
                format!("delete_rules {} 2/3", tbl.as_str()),
                format!("link_attachment {}", host_of("c1").as_str()),
                "delete_link 21".to_owned(),
                remove_call(),
                "unpin_netns".to_owned(),
            ]
        );
        let report = got.unwrap();
        assert_eq!(
            report.removed[1..4],
            [
                DeleteResource::Veth(host_of("c1")),
                guard_res(),
                DeleteResource::Netns(pin("c1")),
            ]
        );
        assert!(report.leftover.is_empty(), "{report:?}");
        assert_eq!((ipam.allocated_count(), ports.len()), (0, 0));
    }
}

/// 他人の表・確かめられない表なら、切り離しは公開も veth も変えずに断り、コンテナとハンドルを返す。
#[test]
fn sec1_6187_detach_refuses_an_unproven_guard_untouched() {
    for (guard, code) in unproven() {
        let fake = guarded(guard);
        let (got, ipam, ports) = detach_c1(&fake);
        let e = got.unwrap_err();
        assert_eq!((e.code(), e.step), (code, DeleteStep::Validate));
        assert_eq!(fake.calls(), ["guard_info c1"]);
        assert!(e.retry.is_some() && e.reclaim_claim().is_none());
        assert_eq!(e.published.len(), 1);
        assert!(e.report.removed.is_empty() && e.report.leftover.is_empty());
        assert_eq!((ipam.allocated_count(), ports.len()), (1, 1));
    }
}

/// 表を消せなければ pin を外さず、アドレスを保持する。請求書は veth の取り残しとして載せる。
#[test]
fn sec1_6187_detach_keeps_the_pin_while_the_guard_remains() {
    for (code, state) in [
        (NetErrorCode::Internal, ResourceState::Present),
        (NetErrorCode::Timeout, ResourceState::Unknown),
    ] {
        let fake = guarded(FakeGuard {
            delete_err: Some(code),
            ..own(2)
        });
        let (got, ipam, ports) = detach_c1(&fake);
        let e = got.unwrap_err();
        assert_eq!((e.code(), e.step), (code, DeleteStep::DeleteSourceGuard));
        assert_eq!(fake.calls().last(), Some(&remove_call()));
        assert!(e.report.leftover.contains(&(guard_res(), state)));
        let veth = DeleteResource::Veth(host_of("c1"));
        assert!(e.report.removed.contains(&veth), "{:?}", e.report);
        assert_eq!((ipam.allocated_count(), ports.len()), (1, 0));
        let claim = e.reclaim_claim().unwrap();
        assert!(claim.includes_veth() && claim.includes_netns() && claim.includes_quarantine());
    }
}

/// veth を消せなければ、どちらの入口も表に触らない（守りの無い口を作らない）。
#[test]
fn sec1_6187_guard_is_kept_while_the_veth_remains() {
    let make = || Fake {
        veth_delete_err: Some(NetErrorCode::Internal),
        ..guarded(own(2))
    };
    let fake = make();
    let (got, ..) = detach_c1(&fake);
    assert_eq!(got.unwrap_err().step, DeleteStep::DeleteVeth);
    assert!(!fake.calls().contains(&remove_call()), "{:?}", fake.calls());

    let fake = make();
    let (net, mut ipam, mut ports) = setup();
    let c1 = attached(&mut ipam, "c1");
    let e = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
    assert_eq!(e.step, DeleteStep::DeleteVeth);
    assert!(!fake.calls().contains(&remove_call()), "{:?}", fake.calls());
}

/// 表を読む権限が無いときは、veth があれば表が無いときと同じ手順・コードで失敗し、veth が無ければ表と pin を残して失敗する。
#[test]
fn sec1_6187_without_the_privilege_the_veth_deletion_fails_as_before() {
    const DENIED: Option<NetErrorCode> = Some(NetErrorCode::PermissionDenied);
    let run = |fake: &Fake| {
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        let detached =
            detach::detach_container_with(fake, &net, c1, Vec::new(), &mut ipam, &mut ports);
        let detached = detached.map_err(|e| (e.step, e.error.code(), e.report));
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        let deleted = delete_network_with(fake, &net, vec![c1], &mut ipam, &mut ports);
        [
            detached.unwrap_err(),
            deleted
                .map_err(|e| (e.step, e.error.code(), e.report))
                .unwrap_err(),
        ]
    };
    let unreadable = || FakeGuard {
        lookup_err: DENIED,
        delete_err: DENIED,
        ..own(2)
    };
    let with_veth = |guard| Fake {
        veth_delete_err: DENIED,
        guard,
        ..Fake::default()
    };
    let failed = run(&with_veth(Some(unreadable())));
    assert_eq!(failed, run(&with_veth(None)));
    assert_eq!(failed[0].0, DeleteStep::DeleteVeth);

    let fake = Fake {
        absent_veths: vec![host_of("c1").as_str().to_owned()],
        ..guarded(unreadable())
    };
    for (step, code, report) in run(&fake) {
        assert_eq!(
            (step, code),
            (
                DeleteStep::DeleteSourceGuard,
                NetErrorCode::PermissionDenied
            )
        );
        let kept = |res| report.leftover.iter().any(|(left, _)| *left == res);
        assert!(kept(guard_res()) && kept(DeleteResource::Netns(pin("c1"))));
    }
    assert!(!fake.calls().contains(&"unpin_netns".to_owned()));
}

/// 期限が切れていれば、切り離しは表の照会も出さない（REPAIR-5）。
#[test]
fn repair5_6187_detach_past_the_deadline_sends_no_guard_request() {
    let fake = Fake {
        expire_after_calls: Some(0),
        ..guarded(own(2))
    };
    let (got, ..) = detach_c1(&fake);
    assert_eq!(got.unwrap_err().code(), NetErrorCode::Timeout);
    assert_eq!(fake.calls(), [""; 0]);
}

/// ネットワークの削除も、渡されたコンテナの表を veth の後・pin の前に消す。
#[test]
fn net5_6187_delete_network_removes_the_guard_after_the_veth() {
    for chains in CHAINS {
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        let fake = guarded(own(chains));
        let report = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap();
        let calls = fake.calls();
        let at = |call: &str| calls.iter().position(|c| c == call).unwrap();
        let veth = at("delete_link 21");
        assert!(at("guard_info c1") < veth, "{calls:?}");
        assert_eq!(
            calls[veth + 1..veth + 3],
            [remove_call(), "unpin_netns".to_owned()]
        );
        assert!(report.removed.contains(&guard_res()));
        assert!(report.leftover.is_empty(), "{report:?}");
        assert_eq!(ipam.allocated_count(), 0);
    }
}

/// 1 つでも自分のものと決められない表があれば、ネットワークの削除は何も変えず、全コンテナを返す。
#[test]
fn sec1_6187_delete_network_refuses_an_unproven_guard_untouched() {
    // c1 には自分の表、c2 には（c1 のトークンなので）他人の表に見える。
    let cases = unproven().into_iter().map(|(g, code)| (g, code, "c1"));
    let second = (own(2), NetErrorCode::FailedPrecondition, "c2");
    for (guard, code, stopped_at) in cases.chain([second]) {
        let (net, mut ipam, mut ports) = setup();
        let all = vec![attached(&mut ipam, "c1"), attached(&mut ipam, "c2")];
        let fake = guarded(guard);
        let e = delete_network_with(&fake, &net, all, &mut ipam, &mut ports).unwrap_err();
        assert_eq!((e.code(), e.step), (code, DeleteStep::Preflight));
        assert_eq!(e.retry.len(), 2);
        let calls = fake.calls();
        assert_eq!(calls.last(), Some(&format!("guard_info {stopped_at}")));
        for changing in ["delete_", "remove_", "unpin_"] {
            assert!(!calls.iter().any(|c| c.starts_with(changing)), "{calls:?}");
        }
        assert_eq!(ipam.allocated_count(), 2);
    }
}

/// 渡されていない接続の表だけが残っていれば、誰の表でも何も変えずに断る。読む権限が無いときは、表が無いときと同じ。
#[test]
fn sec1_6187_delete_network_refuses_the_guard_of_an_unpassed_endpoint() {
    let run = |guard, table_query_err| {
        let (net, mut ipam, mut ports) = setup();
        let _unpassed = attached(&mut ipam, "c1");
        let fake = Fake {
            absent_veths: vec![host_of("c1").as_str().to_owned()],
            table_query_err,
            guard,
            ..Fake::default()
        };
        let got = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports);
        let e = got.unwrap_err();
        let changed = fake.calls().iter().any(|c| c.starts_with("delete_"));
        (
            (e.step, e.code(), changed, ipam.allocated_count()),
            e.report,
        )
    };
    let owned = CHAINS.map(|chains| (own(chains), NetErrorCode::FailedPrecondition));
    for (guard, code) in owned.into_iter().chain(unproven()) {
        let (got, report) = run(Some(guard), None);
        assert_eq!(got, (DeleteStep::Preflight, code, false, 1));
        assert_eq!(report, NetworkDeleteReport::default());
    }

    const DENIED: Option<NetErrorCode> = Some(NetErrorCode::PermissionDenied);
    let unreadable = FakeGuard {
        lookup_err: DENIED,
        ..own(2)
    };
    let denied = run(Some(unreadable), DENIED);
    assert_eq!(denied, run(None, DENIED));
    assert_eq!(denied.0.0, DeleteStep::DeleteNftTable);
}

/// 表だけ残ったネットワークの削除は pin を外さずにコンテナを返し、やり直すと veth が無くても表から続ける。
#[test]
fn sec1_6187_delete_network_retries_the_remaining_guard() {
    let (net, mut ipam, mut ports) = setup();
    let c1 = attached(&mut ipam, "c1");
    let fake = guarded(FakeGuard {
        delete_err: Some(NetErrorCode::Internal),
        ..own(2)
    });
    let e = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
    assert_eq!(e.step, DeleteStep::DeleteSourceGuard);
    let left = (guard_res(), ResourceState::Present);
    assert!(e.report.leftover.contains(&left), "{:?}", e.report);
    assert!(!fake.calls().contains(&"unpin_netns".to_owned()));
    assert_eq!((e.retry.len(), ipam.allocated_count()), (1, 1));

    let fake = Fake {
        absent_veths: vec![host_of("c1").as_str().to_owned()],
        ..guarded(own(0))
    };
    let report = delete_network_with(&fake, &net, e.retry, &mut ipam, &mut ports).unwrap();
    assert!(fake.calls().contains(&remove_call()));
    assert!(report.leftover.is_empty(), "{report:?}");
    assert_eq!(ipam.allocated_count(), 0);
}

/// c1 の veth と pin を挙げた、公開 1 件の請求書。
fn recorded() -> FailedAttachClaim {
    rules_claim(true, true).with_pin_for_test(Some(TEST_PIN))
}

/// 請求書からの回収も、変える前に表を確かめ、veth の後・pin の前に消す。
#[test]
fn net5_6187_reclaim_removes_the_guard_after_the_veth() {
    let without = Fake::default();
    reclaim_failed_attach_with(&without, &recorded(), &netns_dir()).unwrap();
    for chains in CHAINS {
        let fake = guarded(own(chains));
        let report = reclaim_failed_attach_with(&fake, &recorded(), &netns_dir()).unwrap();
        // 表の照会と削除のほかは、表が無いときと同じ並び。
        let mut expected = without.calls();
        let veth = expected.iter().position(|c| c == "delete_link 21").unwrap();
        expected.insert(veth + 1, remove_call());
        expected.insert(0, "guard_info c1".to_owned());
        assert_eq!(fake.calls(), expected);
        let tail = &report.removed[report.removed.len() - 3..];
        let netns = DeleteResource::Netns(pin("c1"));
        assert_eq!(
            tail,
            [DeleteResource::Veth(host_of("c1")), guard_res(), netns]
        );
        assert!(report.leftover.is_empty(), "{report:?}");
    }
}

/// 自分のものと決められない表なら、請求書からの回収は DNAT も veth も変えずに断る。
#[test]
fn sec1_6187_reclaim_refuses_an_unproven_guard_untouched() {
    for (guard, code) in unproven() {
        let fake = guarded(guard);
        let e = reclaim_failed_attach_with(&fake, &recorded(), &netns_dir()).unwrap_err();
        assert_eq!((e.code(), e.step), (code, DeleteStep::Validate));
        assert_eq!(fake.calls(), ["guard_info c1"]);
        assert_eq!(e.report, NetworkDeleteReport::default());
    }
}

/// veth を消せなければ表に触らず、表を消せなければ pin を外さない。原因が消えれば、やり直しで収束する。
#[test]
fn sec1_6187_reclaim_stops_at_the_remaining_resource_and_converges() {
    let fake = Fake {
        veth_delete_err: Some(NetErrorCode::Internal),
        ..guarded(own(2))
    };
    let e = reclaim_failed_attach_with(&fake, &recorded(), &netns_dir()).unwrap_err();
    assert_eq!(e.step, DeleteStep::DeleteVeth);
    assert_eq!(fake.calls().last().unwrap(), "delete_link 21");

    let fake = guarded(FakeGuard {
        delete_err: Some(NetErrorCode::Timeout),
        ..own(2)
    });
    let e = reclaim_failed_attach_with(&fake, &recorded(), &netns_dir()).unwrap_err();
    assert_eq!(e.step, DeleteStep::DeleteSourceGuard);
    assert_eq!(fake.calls().last(), Some(&remove_call()));
    let netns = DeleteResource::Netns(pin("c1"));
    assert_eq!(
        e.report.leftover,
        [
            (guard_res(), ResourceState::Unknown),
            (netns, ResourceState::Unknown)
        ]
    );

    let fake = Fake {
        absent_veths: vec![host_of("c1").as_str().to_owned()],
        ..guarded(own(0))
    };
    let report = reclaim_failed_attach_with(&fake, &recorded(), &netns_dir()).unwrap();
    assert!(fake.calls().contains(&remove_call()));
    assert!(report.leftover.is_empty(), "{report:?}");
}

/// veth を挙げない請求書では、表を見ない。期限が切れていれば、照会も出さない（REPAIR-5）。
#[test]
fn repair5_6187_reclaim_asks_for_the_guard_only_when_needed() {
    let fake = guarded(FakeGuard::new("other", 2));
    let _ = reclaim_failed_attach_with(&fake, &attach_claim(false, true, false), &netns_dir());
    assert!(!fake.calls().contains(&"guard_info c1".to_owned()));

    let fake = Fake {
        expire_after_calls: Some(0),
        ..guarded(own(2))
    };
    let _ = reclaim_failed_attach_with(&fake, &recorded(), &netns_dir());
    assert!(!fake.calls().contains(&"guard_info c1".to_owned()));
}

/// 再起動の後の切り離しは、同名の表があれば、自分のトークンでも何も変えずに断る。
#[test]
fn sec1_6187_reboot_detach_refuses_any_guard() {
    let found = |guard| (guard, NetErrorCode::FailedPrecondition);
    for (guard, code) in unproven()
        .into_iter()
        .chain(CHAINS.map(|chains| found(own(chains))))
    {
        let fake = Fake {
            table_absent: true,
            absent_veths: vec![
                created().bridge.as_str().to_owned(),
                host_of("c1").as_str().to_owned(),
            ],
            pins_present: vec![pin("c1")],
            ..guarded(guard)
        };
        let dir = NetnsDirRecord::new(netns_dir(), DIR_ID);
        let claim = attach_claim(true, true, false);
        let e =
            member_after_reboot::reclaim_member_after_reboot_with(&fake, &claim, &dir).unwrap_err();
        assert_eq!((e.code(), e.step), (code, DeleteStep::Validate));
        let calls = fake.calls();
        assert_eq!(calls.last().unwrap(), "guard_info c1");
        for changing in ["delete_", "remove_", "unpin_"] {
            assert!(!calls.iter().any(|c| c.starts_with(changing)), "{calls:?}");
        }
    }
}

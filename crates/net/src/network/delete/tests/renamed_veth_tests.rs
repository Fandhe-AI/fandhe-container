//! 名前を変えられた host veth を「無い」と取り違えないことの単体試験（NET-1・SEC-1・REPAIR-4・REPAIR-5・#6069）。
//!
//! 親の `delete::tests` の fake を再利用する。自分の veth は ifindex 21、このネットワークの bridge は 7。

use super::*;

const SEVERAL: &str = "veth ownership token is on several links (ownership not proven)";
const ELSEWHERE: &str = "veth is not attached to the network bridge (ownership not proven)";
const INDEX_DIFFERS: &str = "veth carries the ownership token but its ifindex differs";
const UNCOVERED: &str =
    "endpoint still has a host veth not covered by the claim; netns pin left in place";

/// 名前 `host_of("c1")` の link が無く、`renamed` だけがある fake。
fn moved(renamed: Vec<(u32, Option<u32>, String)>) -> Fake {
    Fake {
        absent_veths: vec![host_of("c1").as_str().to_owned()],
        renamed,
        ..Fake::default()
    }
}

/// 名前 `host_of("c1")` を他人の link（ifindex 99）が使い、`renamed` もある fake。
fn replaced(renamed: Vec<(u32, Option<u32>, String)>) -> Fake {
    Fake {
        absent_veths: Vec::new(),
        veth_index: Some(99),
        veth_alias: Some(Some("someone-else".to_owned())),
        ..moved(renamed)
    }
}

fn own(index: u32, master: Option<u32>) -> (u32, Option<u32>, String) {
    (index, master, token_of("c1"))
}

/// ほかの接続・ほかの世代・別のネットワークの別名を持つ link。どれも同じ bridge にある。
fn bystanders() -> Vec<(u32, Option<u32>, String)> {
    let other =
        |token: &str, id: &str, generation: &str| host_owner_token(token, &eid(id), generation);
    vec![
        (31, Some(7), other(TOKEN, "c2", GEN)),
        (32, Some(7), other(TOKEN, "c1", OLD_GEN)),
        (33, Some(7), other("fandhe-net:db:1:0:0", "c1", GEN)),
        (34, Some(7), format!("{}0", token_of("c1"))),
    ]
}

/// 消した link の呼び出しと、pin を外す呼び出し。
fn destructive(fake: &Fake) -> Vec<String> {
    let mut calls = fake.calls();
    calls.retain(|c| c.starts_with("delete_link") || c.starts_with("unpin"));
    calls
}

type Outcome = Result<NetworkDeleteReport, (NetErrorCode, String, NetworkDeleteReport, bool)>;

/// c1 を切り離す。`Err` の最後は、請求書が veth と pin を引き続き挙げているか。
/// アドレスは、成功したときだけ解放されていることを確かめる。
fn detach_c1(fake: &Fake) -> Outcome {
    let (net, mut ipam, mut ports) = setup();
    let c1 = attached(&mut ipam, "c1");
    let result = detach::detach_container_with(fake, &net, c1, Vec::new(), &mut ipam, &mut ports);
    assert_eq!(ipam.address_of(&eid("c1")).is_none(), result.is_ok());
    result.map_err(|e| {
        let claimed = e
            .reclaim_claim()
            .is_some_and(|c| c.includes_veth() && c.includes_netns());
        (e.code(), e.message().to_owned(), e.report.clone(), claimed)
    })
}

/// 名前を変えられた自分の veth は、名前が空いていても他人に使われていても、別名で見つけて ifindex で消す。
/// ほかの link には触れない。
#[test]
fn net1_6069_detach_removes_a_renamed_veth() {
    for make in [moved, replaced] {
        let mut links = bystanders();
        links.push(own(21, Some(7)));
        let fake = make(links);
        let report = detach_c1(&fake).unwrap();
        assert!(
            report
                .removed
                .contains(&DeleteResource::Veth(host_of("c1")))
        );
        assert!(report.leftover.is_empty());
        assert_eq!(destructive(&fake), ["delete_link 21", "unpin_netns"]);
    }
}

/// 別名が一致する link が無ければ、今までどおり消失済みとして切り離しを終える。他人の link は消さない。
#[test]
fn net1_6069_detach_treats_an_unmatched_alias_as_gone() {
    for make in [moved, replaced] {
        let fake = make(bystanders());
        assert!(detach_c1(&fake).unwrap().leftover.is_empty());
        assert_eq!(destructive(&fake), ["unpin_netns"]);
    }
}

/// 自分のものと決めきれない・証明できない・一覧を読み切れないときは、何も消さず、アドレスと請求書を残して断る。
#[test]
fn net1_6069_detach_refuses_an_unproven_renamed_veth() {
    let failed = NetErrorCode::FailedPrecondition;
    let mut cases = Vec::new();
    for make in [moved, replaced] {
        cases.extend([
            (
                make(vec![own(21, Some(7)), own(22, Some(7))]),
                failed,
                SEVERAL,
            ),
            (make(vec![own(22, Some(7))]), failed, INDEX_DIFFERS),
            (make(vec![own(21, Some(8))]), failed, ELSEWHERE),
            (make(vec![own(21, None)]), failed, ELSEWHERE),
        ]);
        for code in [
            NetErrorCode::Timeout,
            NetErrorCode::FailedPrecondition,
            NetErrorCode::ResourceExhausted,
            NetErrorCode::DataLoss,
        ] {
            let mut fake = make(vec![own(21, Some(7))]);
            fake.alias_lookup_err = Some(code);
            cases.push((fake, code, "injected"));
        }
    }
    for (i, (fake, code, message)) in cases.iter().enumerate() {
        let (got, text, report, claimed) = detach_c1(fake).unwrap_err();
        assert_eq!((got, text.as_str()), (*code, *message), "case {i}");
        let veth = (DeleteResource::Veth(host_of("c1")), ResourceState::Unknown);
        assert!(report.leftover.contains(&veth), "case {i}: {report:?}");
        assert!(report.removed.is_empty() && claimed, "case {i}: {report:?}");
        assert_eq!(destructive(fake), [""; 0], "case {i}");
    }
}

/// 古い入口（請求書の回収）も、名前を変えられた自分の veth を別名で見つけて消す。一致が無ければ pin だけを外す。
#[test]
fn net1_6069_reclaim_removes_a_renamed_veth() {
    let unpin = format!("unpin_path {}", pin("c1").display());
    let mut links = bystanders();
    for expected in [
        vec![unpin.clone()],
        vec!["delete_link 21".to_owned(), unpin],
    ] {
        let fake = moved(links.clone());
        let report =
            reclaim_failed_attach_with(&fake, &attach_claim(true, true, false), &netns_dir())
                .unwrap();
        assert_eq!((report.removed.len(), report.leftover.len()), (2, 0));
        assert_eq!(destructive(&fake), expected);
        links.push(own(21, Some(7)));
    }
}

/// 古い入口も、証明できない・一覧を読み切れないときは veth と pin を残して断る。veth を挙げない請求書は、
/// 名前を変えられた veth が残るあいだ pin を外さず、veth も消さない。
#[test]
fn net1_6069_reclaim_refuses_an_unproven_renamed_veth() {
    let failed = NetErrorCode::FailedPrecondition;
    let unreadable = |code| Fake {
        alias_lookup_err: Some(code),
        ..moved(vec![own(21, Some(7))])
    };
    let two = || moved(vec![own(21, Some(7)), own(22, Some(7))]);
    let bridge_gone = Fake {
        bridge_lookup_err: Some(NetErrorCode::NotFound),
        ..moved(vec![own(21, Some(7))])
    };
    let timeout = NetErrorCode::Timeout;
    // (fake, 請求書が veth を挙げるか, コード, 文言)
    let cases = [
        (two(), true, failed, SEVERAL),
        (moved(vec![own(21, Some(8))]), true, failed, ELSEWHERE),
        (bridge_gone, true, NetErrorCode::NotFound, "injected"),
        (unreadable(timeout), true, timeout, "injected"),
        (unreadable(failed), true, failed, "injected"),
        (moved(vec![own(21, Some(7))]), false, failed, UNCOVERED),
        (two(), false, failed, SEVERAL),
        (unreadable(timeout), false, timeout, "injected"),
    ];
    for (i, (fake, veth, code, message)) in cases.iter().enumerate() {
        for identified in [true, false] {
            let mut claim = attach_claim(*veth, true, false);
            let mut want = (*code, *message);
            if !identified {
                claim = claim.with_pin_for_test(None);
                // veth を挙げなければ、veth を調べる前に置き場の控えが無いことで断る。
                if !veth {
                    want = (failed, UNPROVEN_PIN_DIR);
                }
            }
            fake.calls.borrow_mut().clear();
            let e = reclaim_failed_attach_with(fake, &claim, &netns_dir()).unwrap_err();
            assert_eq!((e.code(), e.message()), want, "case {i}");
            assert!(!e.report.leftover.is_empty(), "case {i}");
            assert_eq!(destructive(fake), [""; 0], "case {i}");
        }
    }
}

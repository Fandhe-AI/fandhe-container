//! 名前を変えられた bridge と、`delete_network` に渡されていない接続の名前を変えられた veth を「無い」と
//! 取り違えないことの単体試験（NET-1・SEC-1・REPAIR-4・REPAIR-5・#6069）。
//!
//! 親の `delete::tests` の fake を再利用する。このネットワークの bridge は ifindex 7、c1 の veth は 21。

use super::*;

const SEVERAL: &str = "bridge ownership token is on several links (ownership not proven)";
const REPLACED: &str = "bridge ifindex changed (link was replaced)";
const NOT_PASSED: &str = "a live container is attached but not passed to delete";

type Links = Vec<(u32, Option<u32>, String)>;

/// 決まった名前の bridge が無い（`NotFound`）か、他人の link になっている（`FailedPrecondition`）fake。
fn moved(named: NetErrorCode, renamed: Links) -> Fake {
    Fake {
        bridge_lookup_err: Some(named),
        renamed,
        ..Fake::default()
    }
}

const NAMED: [NetErrorCode; 2] = [NetErrorCode::NotFound, NetErrorCode::FailedPrecondition];

fn own(index: u32) -> (u32, Option<u32>, String) {
    (index, None, TOKEN.to_owned())
}

/// ほかのネットワークの bridge、前方一致だけの別名、このネットワークの接続の veth。
fn bystanders() -> Links {
    vec![
        (31, None, "fandhe-net:db:1:0:0".to_owned()),
        (32, None, format!("{TOKEN}0")),
        (33, None, TOKEN[..TOKEN.len() - 1].to_owned()),
        (34, Some(7), token_of("c9")),
    ]
}

/// 状態を変える呼び出し。
fn destructive(fake: &Fake) -> Vec<String> {
    let mut calls = fake.calls();
    calls.retain(|c| c.starts_with("delete_") || c.starts_with("unpin"));
    calls
}

fn delete_table_call() -> String {
    format!("delete_table {} handle=99", created().table.as_str())
}

/// 自分のものと決めきれない一覧と、そのときのコード・文言。`recorded` は記録した ifindex と照らす道か。
fn undecided(named: NetErrorCode, recorded: bool) -> Vec<(Fake, NetErrorCode, &'static str)> {
    let failed = NetErrorCode::FailedPrecondition;
    let mut cases = vec![(moved(named, vec![own(7), own(8)]), failed, SEVERAL)];
    if recorded {
        cases.push((moved(named, vec![own(8)]), failed, REPLACED));
    }
    for code in [
        NetErrorCode::Timeout,
        NetErrorCode::FailedPrecondition,
        NetErrorCode::ResourceExhausted,
        NetErrorCode::DataLoss,
    ] {
        let fake = Fake {
            alias_lookup_err: Some(code),
            ..moved(named, vec![own(7)])
        };
        cases.push((fake, code, "injected"));
    }
    cases
}

/// 名前を変えられた自分の bridge は、名前が空いていても他人に使われていても、渡されたコンテナの veth・テーブルの
/// 後に ifindex で消す。ほかの link には触れない。
#[test]
fn net1_6069_delete_removes_a_renamed_bridge() {
    for named in NAMED {
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        let mut links = bystanders();
        links.push(own(7));
        let fake = moved(named, links);
        let report = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap();
        assert!(report.leftover.is_empty());
        let bridge = DeleteResource::Bridge(net.bridge.clone());
        assert!(report.removed.contains(&bridge));
        assert_eq!(
            destructive(&fake),
            [
                "delete_link 21",
                "unpin_netns",
                delete_table_call().as_str(),
                "delete_link 7"
            ]
        );
        assert_eq!(ipam.allocated_count(), 0);
    }
}

/// 別名が完全に一致する link が無ければ今までどおり。名前が空いていれば消失済み、他人の link なら取り残しとして断る。
#[test]
fn net1_6069_delete_without_a_matching_alias_is_unchanged() {
    let (net, mut ipam, mut ports) = setup();
    let fake = moved(NetErrorCode::NotFound, bystanders());
    let report = delete_network_with(&fake, &net, Vec::new(), &mut ipam, &mut ports).unwrap();
    assert!(report.leftover.is_empty());
    assert_eq!(destructive(&fake), [delete_table_call()]);

    let fake = moved(NetErrorCode::FailedPrecondition, bystanders());
    let e = delete_network_with(&fake, &net, Vec::new(), &mut ipam, &mut ports).unwrap_err();
    assert_eq!(
        (e.code(), e.step),
        (NetErrorCode::FailedPrecondition, DeleteStep::DeleteBridge)
    );
    let bridge = DeleteResource::Bridge(net.bridge.clone());
    assert_eq!(e.report.leftover, [(bridge, ResourceState::Unknown)]);
    assert_eq!(destructive(&fake), [delete_table_call()]);
}

/// 決めきれなければ、コンテナ・テーブルを含めて何も消さず、渡されたハンドルを全部返して断る。
#[test]
fn net1_6069_delete_refuses_an_undecided_bridge() {
    for named in NAMED {
        for (i, (fake, code, message)) in undecided(named, true).into_iter().enumerate() {
            let (net, mut ipam, mut ports) = setup();
            let passed = vec![attached(&mut ipam, "c1"), attached(&mut ipam, "c2")];
            let e = delete_network_with(&fake, &net, passed, &mut ipam, &mut ports).unwrap_err();
            assert_eq!(
                (e.code(), e.step, e.message()),
                (code, DeleteStep::Preflight, message),
                "case {i}"
            );
            assert_eq!(e.report, NetworkDeleteReport::default(), "case {i}");
            let retry: Vec<_> = e.retry.iter().map(|c| c.endpoint.as_str()).collect();
            assert_eq!(retry, ["c1", "c2"], "case {i}");
            assert_eq!(destructive(&fake), [""; 0], "case {i}");
            assert_eq!(ipam.allocated_count(), 2, "case {i}");
        }
    }
}

/// 渡されていない接続の veth が名前を変えられて残る（世代・master は問わない）か、一覧を読み切れなければ、
/// 何も消さずに断る。bridge の名前も変えられていても同じ。
#[test]
fn net1_6069_delete_refuses_a_renamed_veth_not_passed() {
    let old = host_owner_token(TOKEN, &eid("q1"), OLD_GEN);
    let cases: [(Links, Option<NetErrorCode>); 4] = [
        (vec![(41, Some(7), token_of("q1"))], None),
        (vec![(41, None, old)], None),
        (Vec::new(), Some(NetErrorCode::Timeout)),
        (Vec::new(), Some(NetErrorCode::FailedPrecondition)),
    ];
    for (links, lookup_err) in cases {
        for bridge_renamed in [false, true] {
            let (net, mut ipam, mut ports) = setup();
            attached(&mut ipam, "q1");
            let c2 = attached(&mut ipam, "c2");
            let mut renamed = links.clone();
            renamed.push(own(7));
            let fake = Fake {
                absent_veths: vec![host_of("q1").as_str().to_owned()],
                alias_lookup_err: lookup_err,
                bridge_lookup_err: bridge_renamed.then_some(NetErrorCode::NotFound),
                renamed,
                ..Fake::default()
            };
            let e = delete_network_with(&fake, &net, vec![c2], &mut ipam, &mut ports).unwrap_err();
            assert_eq!(
                (e.code(), e.step, e.message()),
                (
                    NetErrorCode::FailedPrecondition,
                    DeleteStep::Preflight,
                    NOT_PASSED
                )
            );
            assert_eq!(e.report, NetworkDeleteReport::default());
            assert_eq!(e.retry.len(), 1);
            assert_eq!(destructive(&fake), [""; 0]);
            assert_eq!(ipam.allocated_count(), 2);
        }
    }
}

/// ほかの接続・ほかのネットワーク・前方一致だけの別名は、渡されていない接続の veth と数えない。
/// 一覧は endpoint の数によらず 1 回だけ読む。
#[test]
fn net1_6069_delete_ignores_other_aliases_for_a_gone_endpoint() {
    let (net, mut ipam, mut ports) = setup();
    attached(&mut ipam, "q1");
    attached(&mut ipam, "c3");
    let gone = ["q1", "c3"].map(|id| host_of(id).as_str().to_owned());
    let fake = Fake {
        absent_veths: gone.to_vec(),
        renamed: vec![
            (31, None, token_of("q12")),
            (
                32,
                None,
                host_owner_token(&format!("{TOKEN}0"), &eid("q1"), GEN),
            ),
            (33, None, format!("{}0", token_of("q1"))),
        ],
        ..Fake::default()
    };
    let report = delete_network_with(&fake, &net, Vec::new(), &mut ipam, &mut ports).unwrap();
    assert!(report.leftover.is_empty());
    assert_eq!(
        destructive(&fake),
        [delete_table_call().as_str(), "delete_link 7"]
    );
    let lists = fake
        .calls()
        .iter()
        .filter(|c| c.starts_with("veth_aliases"))
        .count();
    assert_eq!(lists, 1);
}

/// 作成の失敗の回収も、名前を変えられた bridge を消し、決めきれなければテーブルも消さずに断る。
#[test]
fn net1_6069_reclaim_create_handles_a_renamed_bridge() {
    for named in NAMED {
        let mut links = bystanders();
        links.push(own(9));
        let fake = moved(named, links);
        let report = reclaim_failed_create_with(&fake, &claim(true, true)).unwrap();
        assert_eq!((report.removed.len(), report.leftover.len()), (2, 0));
        assert_eq!(
            destructive(&fake),
            [delete_table_call().as_str(), "delete_link 9"]
        );

        for (fake, code, message) in undecided(named, false) {
            let e = reclaim_failed_create_with(&fake, &claim(true, true)).unwrap_err();
            assert_eq!(
                (e.code(), e.step, e.message()),
                (code, DeleteStep::Preflight, message)
            );
            assert_eq!(e.report, NetworkDeleteReport::default());
            assert_eq!(destructive(&fake), [""; 0]);
        }
    }
    let fake = moved(NetErrorCode::NotFound, bystanders());
    reclaim_failed_create_with(&fake, &claim(true, true)).unwrap();
    assert_eq!(destructive(&fake), [delete_table_call()]);
}

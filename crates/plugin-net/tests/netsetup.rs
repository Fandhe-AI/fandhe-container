//! `NetsetupNetwork`（netsetup の操作単位への写像。TASK-114.4・#460・MS-4）の振る舞い試験。
//!
//! カーネルを触らない fake の `NetsetupBackend` で、`NetworkPlugin` の契約 6〜9・12 の分岐・公開と解除・回収記録・
//! netns の事前作成と解放を具体値で照合する（PLUG-1・NET-1〜NET-4）。3 OS の既定集合で動く（root 不要）。
//! plugin-cri の `pod_network` を通す試験は `crates/plugin-cri/tests/pod_network.rs` にある。

#[path = "support/netsetup_fake.rs"]
mod netsetup_fake;

use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU16;
use std::sync::Arc;

use fandhe_container_core::traits::{
    AttachRequest, CreateNetnsRequest, CreateNetworkRequest, DeleteNetworkRequest,
    DeleteNetworkResponse, DetachRequest, ErrorCode, IpCidr, NetworkName, NetworkPlugin, Protocol,
    TraitError, UnpublishPortRequest,
};
use fandhe_container_net::netlink_route::IpPrefix;
use fandhe_container_net::network::{
    EndpointId, FailedAttachClaim, FailedCreateClaim, NetworkName as NetName, PortPublish,
};
use fandhe_container_plugin_net::netsetup::{
    AttachFailure, AttachOutcome, CreateFailure, DeleteFailure, LoadReport, MAX_NETWORKS,
    MSG_RECOVERED_NETWORK_UNTRACKED, NetsetupBackend, NetsetupNetwork, RECLAIM_DIR, ReclaimStore,
    StoredClaim,
};
use netsetup_fake::{
    DetachFail, Fake, FakeContainer, attached, cid, ip4, nname, plugin, publish_req,
    set_up_container, set_up_pod, subnet,
};

/// ネットワークを削除する。
fn tear_down_pod(
    net: &dyn NetworkPlugin,
    name: &NetworkName,
) -> Result<DeleteNetworkResponse, TraitError> {
    net.delete_network(&DeleteNetworkRequest::new(name.clone()))
}

/// 契約 6: バックエンドの作成失敗は状態を変えず、再試行できる。
#[test]
fn contract6_failed_create_keeps_no_state() {
    let (net, fake) = plugin();
    fake.0.lock().expect("lock").fail_create = true;
    let e = set_up_pod(&net, &nname("pod1"), subnet()).expect_err("fail");
    assert_eq!(e.code(), ErrorCode::Internal);
    fake.0.lock().expect("lock").fail_create = false;
    set_up_pod(&net, &nname("pod1"), subnet()).expect("retry");
}

/// 契約 7: 同名ネットワーク・同一コンテナの netns の二重作成は AlreadyExists。
#[test]
fn contract7_duplicates_are_rejected() {
    let (net, _) = plugin();
    set_up_pod(&net, &nname("a"), subnet()).expect("a");
    assert_eq!(
        set_up_pod(&net, &nname("a"), subnet())
            .expect_err("dup")
            .code(),
        ErrorCode::AlreadyExists
    );
    set_up_pod(&net, &nname("b"), subnet()).expect("b");
    net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c1")))
        .expect("netns");
    // 別ネットワークでも同じコンテナは AlreadyExists。
    let e = net
        .create_netns(&CreateNetnsRequest::new(nname("b"), cid("c1")))
        .expect_err("dup");
    assert_eq!(e.code(), ErrorCode::AlreadyExists);
}

/// 契約 8・12: attach の判定順（NotFound → NotFound → FailedPrecondition。attach 済みは最初に AlreadyExists）。
#[test]
fn contract8_12_attach_precondition_order() {
    let (net, _) = plugin();
    // ネットワーク未作成。
    let e = net
        .attach(&AttachRequest::new(nname("a"), cid("c1")))
        .expect_err("no net");
    assert_eq!(e.code(), ErrorCode::NotFound);
    set_up_pod(&net, &nname("a"), subnet()).expect("a");
    set_up_pod(&net, &nname("b"), subnet()).expect("b");
    // netns 未登録。
    let e = net
        .attach(&AttachRequest::new(nname("a"), cid("c1")))
        .expect_err("no netns");
    assert_eq!(e.code(), ErrorCode::NotFound);
    // 紐付けネットワーク不一致。
    net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c1")))
        .expect("netns");
    let e = net
        .attach(&AttachRequest::new(nname("b"), cid("c1")))
        .expect_err("mismatch");
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    // 静的アドレスは未対応。
    let req = AttachRequest::new(nname("a"), cid("c1"))
        .with_address(IpCidr::new(IpAddr::V4(Ipv4Addr::new(10, 89, 0, 9)), 24).expect("addr"));
    assert_eq!(
        net.attach(&req).expect_err("static").code(),
        ErrorCode::Unimplemented
    );
    net.attach(&AttachRequest::new(nname("a"), cid("c1")))
        .expect("attach");
    // 契約 12: attach 済みはネットワークが未作成でも最初に AlreadyExists。
    for n in ["a", "b", "ghost"] {
        let e = net
            .attach(&AttachRequest::new(nname(n), cid("c1")))
            .expect_err("again");
        assert_eq!(e.code(), ErrorCode::AlreadyExists, "network {n}");
    }
}

/// 契約 8: 未 attach の detach は記録を消して Ok、二重 detach は NotFound、attach 済みは Unimplemented。
#[test]
fn contract8_detach_behaviour() {
    let (net, fake) = plugin();
    set_up_pod(&net, &nname("a"), subnet()).expect("a");
    set_up_pod(&net, &nname("b"), subnet()).expect("b");
    net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c1")))
        .expect("netns");
    assert_eq!(
        net.detach(&DetachRequest::new(nname("b"), cid("c1")))
            .expect_err("mismatch")
            .code(),
        ErrorCode::FailedPrecondition
    );
    net.detach(&DetachRequest::new(nname("a"), cid("c1")))
        .expect("detach");
    assert_eq!(
        net.detach(&DetachRequest::new(nname("a"), cid("c1")))
            .expect_err("twice")
            .code(),
        ErrorCode::NotFound
    );
    // attach 済みの detach は backend の単体の切り離しに届き（#3062）、成功すれば記録が外れる。
    set_up_container(&net, &nname("a"), &cid("c2")).expect("c2");
    set_up_container(&net, &nname("a"), &cid("c3")).expect("c3");
    net.detach(&DetachRequest::new(nname("a"), cid("c2")))
        .expect("detach attached");
    assert_eq!(
        net.detach(&DetachRequest::new(nname("a"), cid("c2")))
            .expect_err("twice")
            .code(),
        ErrorCode::NotFound
    );
    // 削除時に渡されるのは兄弟の c3 だけ。
    tear_down_pod(&net, &nname("a")).expect("delete");
    let calls = fake.calls();
    assert!(calls.contains(&"detach a c2".to_owned()), "{calls:?}");
    assert!(!calls.contains(&"detach a c3".to_owned()), "{calls:?}");
    assert_eq!(
        calls.last().map(String::as_str),
        Some("delete_network a [c3]")
    );
}

/// NET-1・NET-3・#3062: 何も変えずに失敗した detach は attach 済みの記録を保ち、再試行で成功する。
#[test]
fn net1_detach_attached_retry_keeps_record() {
    let (net, fake) = plugin();
    set_up_pod(&net, &nname("a"), subnet()).expect("a");
    set_up_container(&net, &nname("a"), &cid("c1")).expect("c1");
    fake.0.lock().expect("lock").detach_fail = DetachFail::Retry;
    let e = net
        .detach(&DetachRequest::new(nname("a"), cid("c1")))
        .expect_err("fails");
    assert_eq!(e.message(), "detach failed");
    // 状態は変わらない（attach 済みのまま。二重 attach は AlreadyExists）。
    assert_eq!(
        net.attach(&AttachRequest::new(nname("a"), cid("c1")))
            .expect_err("still attached")
            .code(),
        ErrorCode::AlreadyExists
    );
    net.detach(&DetachRequest::new(nname("a"), cid("c1")))
        .expect("retry");
    assert_eq!(
        net.detach(&DetachRequest::new(nname("a"), cid("c1")))
            .expect_err("gone")
            .code(),
        ErrorCode::NotFound
    );
}

/// NET-1・NET-3・#3062: 取り残しつきで失敗した detach は請求書を永続化して回収待ちで保持し、次の detach の既存の
/// 回収経路で記録とファイルが消える。兄弟の c2 は影響を受けない。
#[test]
fn net1_detach_attached_leftover_is_reclaimed_by_next_detach() {
    let root = temp_state_root("detach-attached");
    let fake = Fake::default();
    let net = persistent(&root, &fake);
    set_up_pod(&net, &nname("n0"), subnet()).expect("pod");
    set_up_container(&net, &nname("n0"), &cid("c1")).expect("c1");
    set_up_container(&net, &nname("n0"), &cid("c2")).expect("c2");
    fake.0.lock().expect("lock").detach_fail = DetachFail::Leftover;
    let e = net
        .detach(&DetachRequest::new(nname("n0"), cid("c1")))
        .expect_err("leftover");
    assert_eq!(e.message(), "detach failed");
    let file = root.join(RECLAIM_DIR).join(ATTACH_DIR).join("c1.attach");
    assert_eq!(
        std::fs::read_to_string(&file).expect("record"),
        "arec:n0:c1"
    );
    // 回収待ちのネットワークへの新しい attach は拒否される（attach の取り残しと同じ）。
    assert_eq!(
        set_up_container(&net, &nname("n0"), &cid("c9"))
            .expect_err("blocked")
            .code(),
        ErrorCode::FailedPrecondition
    );
    // 兄弟は影響を受けず切り離せる。
    net.detach(&DetachRequest::new(nname("n0"), cid("c2")))
        .expect("sibling");
    // 回収に成功すると記録とファイルが消える。
    fake.0.lock().expect("lock").reclaim_attach_ok = true;
    net.detach(&DetachRequest::new(nname("n0"), cid("c1")))
        .expect("reclaimed");
    assert!(!file.exists());
    assert_eq!(
        net.detach(&DetachRequest::new(nname("n0"), cid("c1")))
            .expect_err("gone")
            .code(),
        ErrorCode::NotFound
    );
    let calls = fake.calls();
    assert!(
        calls.contains(&"reclaim_attach n0 c1".to_owned()),
        "{calls:?}"
    );
    std::fs::remove_dir_all(&root).expect("cleanup");
}

/// NET-1・#3062: 取り残しの申告も請求書も無い失敗は成功を装わず、記録を外す（回収の手掛かりが無い）。
#[test]
fn net1_detach_attached_silent_failure_drops_record() {
    let (net, fake) = plugin();
    set_up_pod(&net, &nname("a"), subnet()).expect("a");
    set_up_container(&net, &nname("a"), &cid("c1")).expect("c1");
    fake.0.lock().expect("lock").detach_fail = DetachFail::Silent;
    let e = net
        .detach(&DetachRequest::new(nname("a"), cid("c1")))
        .expect_err("fails");
    assert_eq!(e.message(), "detach failed");
    assert_eq!(
        net.detach(&DetachRequest::new(nname("a"), cid("c1")))
            .expect_err("record dropped")
            .code(),
        ErrorCode::NotFound
    );
}

/// 契約 9: 削除に失敗したらハンドルを保持し、再試行で同じハンドルが渡って成功する。
#[test]
fn contract9_failed_delete_is_retryable() {
    let (net, fake) = plugin();
    set_up_pod(&net, &nname("a"), subnet()).expect("a");
    set_up_container(&net, &nname("a"), &cid("c1")).expect("c1");
    net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c2")))
        .expect("c2 record only");
    fake.0.lock().expect("lock").fail_delete = 1;
    let e = tear_down_pod(&net, &nname("a")).expect_err("fail");
    assert_eq!(e.code(), ErrorCode::Internal);
    // 契約 9: 部分削除済みのネットワークへは、完了まで新規登録・接続を許さない。
    assert_eq!(
        net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c3")))
            .expect_err("deleting")
            .code(),
        ErrorCode::FailedPrecondition
    );
    assert_eq!(
        net.attach(&AttachRequest::new(nname("a"), cid("c2")))
            .expect_err("deleting")
            .code(),
        ErrorCode::FailedPrecondition
    );
    let resp = tear_down_pod(&net, &nname("a")).expect("retry");
    assert_eq!(
        resp,
        fandhe_container_core::traits::DeleteNetworkResponse::new()
    );
    let calls = fake.calls();
    assert_eq!(
        calls[calls.len() - 2..],
        ["delete_network a [c1]", "delete_network a [c1]"]
    );
    assert_eq!(
        tear_down_pod(&net, &nname("a")).expect_err("gone").code(),
        ErrorCode::NotFound
    );
}

/// NET-4（#2676）: attach 済みコンテナの publish_port は host_ip つきの応答を返し、バックエンドへ具体値を渡す。
#[test]
fn net4_publish_port_publishes_and_echoes_host_ip() {
    let (net, fake) = plugin();
    attached(&net, "a", "c1");
    let m = net
        .publish_port(&publish_req("a", "c1", 8080, ip4()))
        .expect("publish");
    assert_eq!(m.host_ip(), ip4());
    assert_eq!(m.host_port().get(), 8080);
    assert_eq!(m.container_port().get(), 80);
    assert_eq!(
        fake.calls().last().unwrap(),
        "publish_port a c1 192.0.2.10:8080->80"
    );
}

/// 契約 8: ネットワーク未作成と未 attach は NotFound、別ネットワークは FailedPrecondition。
#[test]
fn net4_publish_port_requires_attached_container_in_same_network() {
    let (net, fake) = plugin();
    let e = net
        .publish_port(&publish_req("a", "c1", 8080, ip4()))
        .expect_err("no network");
    assert_eq!(e.code(), ErrorCode::NotFound);
    set_up_pod(&net, &nname("a"), subnet()).expect("pod");
    net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c1")))
        .expect("netns");
    let e = net
        .publish_port(&publish_req("a", "c1", 8080, ip4()))
        .expect_err("not attached");
    assert_eq!(e.code(), ErrorCode::NotFound);
    attached(&net, "b", "c2");
    let e = net
        .publish_port(&publish_req("a", "c2", 8080, ip4()))
        .expect_err("other network");
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    assert!(!fake.calls().iter().any(|c| c.starts_with("publish_port")));
}

/// 契約 11: 別ネットワーク・別 host_ip でも同じ (host_port, protocol) は AlreadyExists。
/// delete_network の後は再公開できる。
#[test]
fn net4_publish_port_rejects_duplicate_host_port_across_networks() {
    let (net, _fake) = plugin();
    attached(&net, "a", "c1");
    attached(&net, "b", "c2");
    net.publish_port(&publish_req("a", "c1", 8080, ip4()))
        .expect("first");
    let other_ip = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)));
    let e = net
        .publish_port(&publish_req("b", "c2", 8080, other_ip))
        .expect_err("duplicate");
    assert_eq!(e.code(), ErrorCode::AlreadyExists);
    net.delete_network(&DeleteNetworkRequest::new(nname("a")))
        .expect("delete");
    net.publish_port(&publish_req("b", "c2", 8080, other_ip))
        .expect("re-publish after delete");
}

/// host_ip なしと IPv6 は Unimplemented（全アドレス公開を作らない）で、バックエンドを呼ばない。
/// 不正な host_ip（loopback）は InvalidArgument。
#[test]
fn net4_publish_port_host_ip_validation() {
    let (net, fake) = plugin();
    attached(&net, "a", "c1");
    let v6 = Some(IpAddr::V6("2001:db8::1".parse().expect("ip")));
    for ip in [None, v6] {
        let e = net
            .publish_port(&publish_req("a", "c1", 8080, ip))
            .expect_err("unimplemented");
        assert_eq!(e.code(), ErrorCode::Unimplemented);
    }
    let lo = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let e = net
        .publish_port(&publish_req("a", "c1", 8080, lo))
        .expect_err("loopback");
    assert_eq!(e.code(), ErrorCode::InvalidArgument);
    assert!(!fake.calls().iter().any(|c| c.starts_with("publish_port")));
}

/// 結果不明の失敗は Internal で、同じポートは AlreadyExists のまま残り、delete_network の後に再公開できる。
/// 確定的な失敗は受け口を残さない。
#[test]
fn net4_publish_port_unknown_result_keeps_the_listener_until_network_deleted() {
    let (net, fake) = plugin();
    attached(&net, "a", "c1");
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_publish_port = 8080;
        s.publish_unknown = false;
    }
    let e = net
        .publish_port(&publish_req("a", "c1", 8080, ip4()))
        .expect_err("definite failure");
    assert_eq!(e.code(), ErrorCode::Internal);
    fake.0.lock().expect("lock").fail_publish_port = 0;
    net.publish_port(&publish_req("a", "c1", 8080, ip4()))
        .expect("definite failure leaves no record");
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_publish_port = 8081;
        s.publish_unknown = true;
    }
    let e = net
        .publish_port(&publish_req("a", "c1", 8081, ip4()))
        .expect_err("unknown result");
    assert_eq!(e.code(), ErrorCode::Internal);
    assert!(e.message().contains("left behind"));
    fake.0.lock().expect("lock").fail_publish_port = 0;
    let e = net
        .publish_port(&publish_req("a", "c1", 8081, ip4()))
        .expect_err("kept");
    assert_eq!(e.code(), ErrorCode::AlreadyExists);
    net.delete_network(&DeleteNetworkRequest::new(nname("a")))
        .expect("delete");
    attached(&net, "a", "c1");
    net.publish_port(&publish_req("a", "c1", 8081, ip4()))
        .expect("republish");
}

/// publish_port・unpublish_port を実装しない（既定のままの）バックエンド。
#[derive(Clone, Default)]
struct NoPublish(Fake);

impl NetsetupBackend for NoPublish {
    type Network = String;
    type Container = FakeContainer;
    type FailedCreate = String;
    type FailedAttach = (String, String);
    fn create_network(
        &self,
        name: &NetName,
        gateway: IpPrefix,
    ) -> Result<String, CreateFailure<String>> {
        self.0.create_network(name, gateway)
    }
    fn attach(
        &self,
        network: &mut String,
        endpoint: &EndpointId,
    ) -> Result<AttachOutcome<FakeContainer>, AttachFailure<(String, String)>> {
        self.0.attach(network, endpoint)
    }
    fn delete_network(
        &self,
        network: &mut String,
        containers: Vec<FakeContainer>,
    ) -> Result<(), DeleteFailure<FakeContainer>> {
        self.0.delete_network(network, containers)
    }
}

/// REPAIR-3: publish_port を実装しないバックエンドは既定で Unimplemented を返し、成功を装わない。
#[test]
fn repair3_backend_without_publish_support_is_unimplemented() {
    let net = NetsetupNetwork::new(NoPublish::default());
    set_up_pod(&net, &nname("a"), subnet()).expect("pod");
    set_up_container(&net, &nname("a"), &cid("c1")).expect("container");
    let e = net
        .publish_port(&publish_req("a", "c1", 8080, ip4()))
        .expect_err("unimplemented");
    assert_eq!(e.code(), ErrorCode::Unimplemented);
}

/// 入力の検証: net の名前規則に合わない名前・IPv6・大文字の ID は InvalidArgument で、バックエンドを呼ばない。
#[test]
fn input_validation_precedes_backend() {
    let (net, fake) = plugin();
    let e = net
        .create_network(&CreateNetworkRequest::new(nname("Upper"), subnet()))
        .expect_err("upper");
    assert_eq!(e.code(), ErrorCode::InvalidArgument);
    let v6 = IpCidr::new("fd00::".parse().expect("v6"), 64).expect("cidr");
    let e = net
        .create_network(&CreateNetworkRequest::new(nname("v6"), v6))
        .expect_err("v6");
    assert_eq!(e.code(), ErrorCode::InvalidArgument);
    set_up_pod(&net, &nname("a"), subnet()).expect("a");
    let e = net
        .create_netns(&CreateNetnsRequest::new(nname("a"), cid("UPPER")))
        .expect_err("upper id");
    assert_eq!(e.code(), ErrorCode::InvalidArgument);
    assert_eq!(fake.calls(), vec!["create_network a 10.89.0.1/24"]);
}

/// ネットワーク数の上限を超えたら FailedPrecondition（信頼できない入力で状態が増え続けない）。
#[test]
fn network_count_is_bounded() {
    let (net, _) = plugin();
    for i in 0..MAX_NETWORKS {
        set_up_pod(&net, &nname(&format!("n{i}")), subnet()).expect("create");
    }
    let e = set_up_pod(&net, &nname("extra"), subnet()).expect_err("limit");
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
}

/// バックエンドが panic してロックが poisoned になっても、以後は panic せず Internal を返す。
#[test]
fn poisoned_lock_returns_internal() {
    struct Panics;
    impl NetsetupBackend for Panics {
        type Network = ();
        type Container = FakeContainer;
        type FailedCreate = ();
        type FailedAttach = ();
        fn create_network(&self, _: &NetName, _: IpPrefix) -> Result<(), CreateFailure> {
            panic!("injected");
        }
        fn attach(
            &self,
            _: &mut (),
            _: &EndpointId,
        ) -> Result<AttachOutcome<FakeContainer>, AttachFailure> {
            Err(TraitError::new(ErrorCode::Internal, "unused").into())
        }
        fn delete_network(
            &self,
            _: &mut (),
            _: Vec<FakeContainer>,
        ) -> Result<(), DeleteFailure<FakeContainer>> {
            Ok(())
        }
    }
    let p = Arc::new(NetsetupNetwork::new(Panics));
    let p2 = Arc::clone(&p);
    let joined = std::thread::spawn(move || {
        p2.create_network(&CreateNetworkRequest::new(nname("a"), subnet()))
    })
    .join();
    assert!(joined.is_err(), "backend panicked");
    let e = p
        .create_network(&CreateNetworkRequest::new(nname("b"), subnet()))
        .expect_err("poisoned");
    assert_eq!(e.code(), ErrorCode::Internal);
}

/// REPAIR-4: 入力拒否を含む公開操作の結果が共有の記録器に件数で残る。
#[test]
fn repair4_public_ops_are_recorded() {
    use fandhe_container_core::observability::OpRecorder;
    let rec = Arc::new(OpRecorder::new());
    let net = NetsetupNetwork::with_recorder(Fake::default(), Arc::clone(&rec));
    net.create_network(&CreateNetworkRequest::new(nname("pod1"), subnet()))
        .expect("create");
    // IPv6 のサブネットは入力拒否になるが失敗として記録される。
    let v6 = IpCidr::new("fd00::".parse().expect("v6"), 64).expect("cidr");
    net.create_network(&CreateNetworkRequest::new(nname("pod2"), v6))
        .expect_err("v6");
    let snap = rec.snapshot();
    let s = snap
        .iter()
        .find(|s| s.name().as_str() == "net.create_network")
        .expect("stats");
    assert_eq!((s.success(), s.failure()), (1, 1));
    // 個別解除も計測される（未 attach の解除は NotFound で失敗として記録される。NET-3・#2904）。
    net.unpublish_port(&UnpublishPortRequest::new(
        nname("pod1"),
        cid("c1"),
        NonZeroU16::new(8080).expect("port"),
        NonZeroU16::new(80).expect("port"),
        Protocol::Tcp,
    ))
    .expect_err("not attached");
    let snap = rec.snapshot();
    let s = snap
        .iter()
        .find(|s| s.name().as_str() == "net.unpublish_port")
        .expect("unpublish stats");
    assert_eq!((s.success(), s.failure()), (0, 1));
}

/// 契約 6・後始末: attach の巻き戻しで資源を取り残したら、記録を残し detach・再 attach・ネットワーク削除を拒否する。
#[test]
fn contract6_leftover_attach_keeps_record_and_blocks_cleanup() {
    let fake = Fake::default();
    let net = NetsetupNetwork::new(fake.clone());
    net.create_network(&CreateNetworkRequest::new(nname("a"), subnet()))
        .expect("net");
    net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c1")))
        .expect("netns");
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_attach = true;
        s.attach_leftover = 1;
    }
    let req = AttachRequest::new(nname("a"), cid("c1"));
    net.attach(&req).expect_err("attach fails");
    fake.0.lock().expect("lock").fail_attach = false;
    // detach は記録を消して成功を装わない。
    let e = net
        .detach(&DetachRequest::new(nname("a"), cid("c1")))
        .expect_err("detach");
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    // 再 attach は拒否する（記録は残る）。
    assert_eq!(
        net.attach(&req).expect_err("reattach").code(),
        ErrorCode::FailedPrecondition
    );
    // 取り残しのあるネットワークへは、ほかのコンテナの netns 登録も attach も拒否する（資源を増やさない）。
    assert_eq!(
        net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c2")))
            .expect_err("netns")
            .code(),
        ErrorCode::FailedPrecondition
    );
}

/// 契約 9: 取り残しのコンテナがあるネットワークは削除しない（bridge の所有証明を保つ）。
/// バックエンドを呼ばず何も解放せず、再試行しても同じ結果で、記録は残る。
#[test]
fn contract9_delete_blocked_while_unreclaimed_container_remains() {
    let fake = Fake::default();
    let net = NetsetupNetwork::new(fake.clone());
    net.create_network(&CreateNetworkRequest::new(nname("a"), subnet()))
        .expect("net");
    for c in ["c1", "c2"] {
        net.create_netns(&CreateNetnsRequest::new(nname("a"), cid(c)))
            .expect("netns");
    }
    net.attach(&AttachRequest::new(nname("a"), cid("c1")))
        .expect("attach c1");
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_attach = true;
        s.attach_leftover = 1;
    }
    net.attach(&AttachRequest::new(nname("a"), cid("c2")))
        .expect_err("attach c2 fails");
    let before = fake.calls().len();
    for _ in 0..2 {
        let e = net
            .delete_network(&DeleteNetworkRequest::new(nname("a")))
            .expect_err("delete blocked");
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(fake.calls().len(), before, "backend is not called");
    }
}

/// NET-1・CRI-7（契約 6・9）: 作成が取り残し付きで失敗したネットワークは回収待ちで残り MAX_NETWORKS に数えられ、
/// 上限で新規作成が拒否され、delete_network で回収が確認できると登録が消えて新規作成が通る。
#[test]
fn contract6_create_leftover_is_tracked_until_reclaimed() {
    let (net, fake) = plugin();
    fake.0.lock().expect("lock").fail_create = true;
    fake.0.lock().expect("lock").create_leftover = 2;
    for i in 0..MAX_NETWORKS {
        let e = set_up_pod(&net, &nname(&format!("n{i}")), subnet()).expect_err("create fails");
        assert_eq!(e.message(), "create failed");
    }
    fake.0.lock().expect("lock").fail_create = false;
    // 回収待ちが 128 件で上限に達し、取り残しの無い作成も拒否される。
    let e = set_up_pod(&net, &nname("extra"), subnet()).expect_err("limit");
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    assert_eq!(e.message(), "network limit reached");
    // 回収待ちへの接続系は拒否され、同名の再作成は AlreadyExists。
    assert_eq!(
        net.create_netns(&CreateNetnsRequest::new(nname("n0"), cid("c1")))
            .expect_err("leaked")
            .code(),
        ErrorCode::FailedPrecondition
    );
    assert_eq!(
        set_up_pod(&net, &nname("n0"), subnet())
            .expect_err("dup")
            .code(),
        ErrorCode::AlreadyExists
    );
    // 回収に失敗する間は記録を保持する。
    assert_eq!(
        net.delete_network(&DeleteNetworkRequest::new(nname("n0")))
            .expect_err("reclaim fails")
            .message(),
        "reclaim failed"
    );
    assert_eq!(
        set_up_pod(&net, &nname("extra"), subnet())
            .expect_err("still full")
            .message(),
        "network limit reached"
    );
    // 回収が確認できると登録が消え、新規作成が通る。
    fake.0.lock().expect("lock").reclaim_ok = true;
    net.delete_network(&DeleteNetworkRequest::new(nname("n0")))
        .expect("reclaimed");
    // 作成時に出した請求書がそのまま回収に渡る（失敗した 1 回と成功した 1 回）。
    let reclaims: Vec<String> = fake
        .calls()
        .into_iter()
        .filter(|c| c.starts_with("reclaim "))
        .collect();
    assert_eq!(reclaims, ["reclaim n0 claim-n0", "reclaim n0 claim-n0"]);
    // 回収した名前は再作成できる（空いた 1 枠を使う）。
    set_up_pod(&net, &nname("n0"), subnet()).expect("n0 reusable after reclaim");
}

/// 請求書が無い（所有を証明できない）取り残しは、バックエンドの回収を呼ばず手動回収を求め、記録を保持する。
#[test]
fn contract6_leak_without_claim_requires_manual_reclaim() {
    let (net, fake) = plugin();
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_create = true;
        s.create_leftover = 1;
        s.no_claim = true;
        s.reclaim_ok = true;
    }
    set_up_pod(&net, &nname("n0"), subnet()).expect_err("create fails");
    for _ in 0..2 {
        let e = net
            .delete_network(&DeleteNetworkRequest::new(nname("n0")))
            .expect_err("manual reclaim");
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert!(e.message().contains("manual reclaim required"));
    }
    assert!(!fake.calls().iter().any(|c| c.starts_with("reclaim ")));
    // 記録は保持され、再作成は AlreadyExists のまま。
    fake.0.lock().expect("lock").fail_create = false;
    assert_eq!(
        set_up_pod(&net, &nname("n0"), subnet())
            .expect_err("still tracked")
            .code(),
        ErrorCode::AlreadyExists
    );
}

/// 取り残しの無い作成失敗は従来どおり何も保持しない。
#[test]
fn contract6_create_failure_without_leftover_is_not_tracked() {
    let (net, fake) = plugin();
    fake.0.lock().expect("lock").fail_create = true;
    set_up_pod(&net, &nname("p"), subnet()).expect_err("fail");
    assert_eq!(
        net.delete_network(&DeleteNetworkRequest::new(nname("p")))
            .expect_err("none")
            .code(),
        ErrorCode::NotFound
    );
}

/// 一意な一時の状態ルート（0700）を作る。
fn temp_state_root(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "fandhe-netsetup-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&p).expect("root");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).expect("mode");
    }
    p
}

fn persistent(root: &std::path::Path, fake: &Fake) -> NetsetupNetwork<Fake> {
    let store = ReclaimStore::open(root).expect("store");
    NetsetupNetwork::with_reclaim_store(fake.clone(), store, None).expect("plugin")
}

fn leak_n0(net: &NetsetupNetwork<Fake>, fake: &Fake) {
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_create = true;
        s.create_leftover = 1;
    }
    set_up_pod(net, &nname("n0"), subnet()).expect_err("create fails");
    fake.0.lock().expect("lock").fail_create = false;
}

/// NET-1・NET-6・#2604: 作成失敗の請求書は plugin の再起動をまたいで残り、再起動後の delete_network で
/// 元と同じ請求書が回収に渡り、回収後に記録ファイルが消えて同名を再作成できる。
#[test]
fn net1_failed_create_claim_survives_plugin_restart() {
    let root = temp_state_root("restart");
    let fake = Fake::default();
    let net = persistent(&root, &fake);
    leak_n0(&net, &fake);
    let file = root.join(RECLAIM_DIR).join("n0.claim");
    assert_eq!(
        std::fs::read_to_string(&file).expect("record"),
        "rec:claim-n0"
    );
    drop(net);

    // 再起動: 同じ置き場から作り直す。
    let fake2 = Fake::default();
    let net = persistent(&root, &fake2);
    assert_eq!(
        set_up_pod(&net, &nname("n0"), subnet())
            .expect_err("tracked")
            .code(),
        ErrorCode::AlreadyExists
    );
    assert_eq!(
        net.create_netns(&CreateNetnsRequest::new(nname("n0"), cid("c1")))
            .expect_err("leaked")
            .code(),
        ErrorCode::FailedPrecondition
    );
    // 回収に失敗する間は記録が残る。
    assert_eq!(
        net.delete_network(&DeleteNetworkRequest::new(nname("n0")))
            .expect_err("reclaim fails")
            .message(),
        "reclaim failed"
    );
    assert!(file.exists());
    fake2.0.lock().expect("lock").reclaim_ok = true;
    net.delete_network(&DeleteNetworkRequest::new(nname("n0")))
        .expect("reclaimed");
    assert!(!file.exists());
    let reclaims: Vec<String> = fake2
        .calls()
        .into_iter()
        .filter(|c| c.starts_with("reclaim "))
        .collect();
    assert_eq!(reclaims, ["reclaim n0 claim-n0", "reclaim n0 claim-n0"]);
    set_up_pod(&net, &nname("n0"), subnet()).expect("reusable");
    std::fs::remove_dir_all(&root).expect("cleanup");
}

/// NET-1・NET-6・REPAIR-12: 記録ファイルの置き場・名前・中身を具体値で固定する。過去の版が書いたファイルを
/// 読み戻せ、保存は同じ場所へ同じバイト列を書く（中身は net の請求書の符号化 v1 と、pin の置き場つきの v3）。
#[test]
fn net1_reclaim_store_file_format_is_stable() {
    const CLAIM: &str =
        "fandhe-net-claim v1\nnetwork=web\ntoken=fandhe-net:web:1:2:3\nbridge=1\ntable=0\n";
    const ATTACH: &str = "fandhe-net-attach-claim v1\nnetwork=web\nendpoint=c1\ntoken=fandhe-net:web:1:2:3\ngeneration=0123456789abcdef0123456789abcdef\nveth=1\nnetns=0\npin=-\nquarantine=1\n";
    const ATTACH_V3: &str = "fandhe-net-attach-claim v3\nnetwork=web\nendpoint=c2\ntoken=fandhe-net:web:1:2:3\ngeneration=0123456789abcdef0123456789abcdef\nveth=1\nnetns=1\npin=8:12:77\nquarantine=0\npin-dir=8:9\n";
    let root = temp_state_root("format");
    let store = ReclaimStore::open(&root).expect("store");
    let claim_file = root.join(".cri/net/pending-reclaim/web.claim");
    let attach_file = root.join(".cri/net/pending-reclaim/attach/c1.attach");
    let attach_v3_file = root.join(".cri/net/pending-reclaim/attach/c2.attach");

    // 読み込み: 移設前の版が残したファイルに見立て、直接置いたファイルを読む。
    std::fs::write(&claim_file, CLAIM).expect("write claim");
    std::fs::write(&attach_file, ATTACH).expect("write attach");
    std::fs::write(&attach_v3_file, ATTACH_V3).expect("write attach v3");
    let expected = LoadReport {
        claims: vec![StoredClaim {
            name: "web".into(),
            record: Some(CLAIM.into()),
        }],
        unrecognized: 0,
        attach_claims: vec![
            StoredClaim {
                name: "c1".into(),
                record: Some(ATTACH.into()),
            },
            StoredClaim {
                name: "c2".into(),
                record: Some(ATTACH_V3.into()),
            },
        ],
        attach_unrecognized: 0,
    };
    let mut loaded = store.load().expect("load");
    loaded.attach_claims.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(loaded, expected);
    FailedCreateClaim::from_record(CLAIM).expect("net decodes the claim");
    for rec in [ATTACH, ATTACH_V3] {
        let claim = FailedAttachClaim::from_record(rec).expect("net decodes the attach claim");
        assert_eq!(claim.to_record(), rec);
    }

    // 書き込み: 消してから保存し直すと、同じファイルに同じバイト列が戻る。
    std::fs::remove_file(&claim_file).expect("rm claim");
    std::fs::remove_file(&attach_file).expect("rm attach");
    std::fs::remove_file(&attach_v3_file).expect("rm attach v3");
    store.save("web", CLAIM).expect("save");
    store.save_attach("c1", ATTACH).expect("save attach");
    store.save_attach("c2", ATTACH_V3).expect("save attach v3");
    assert_eq!(std::fs::read_to_string(&claim_file).expect("read"), CLAIM);
    assert_eq!(std::fs::read_to_string(&attach_file).expect("read"), ATTACH);
    assert_eq!(
        std::fs::read_to_string(&attach_v3_file).expect("read"),
        ATTACH_V3
    );
    std::fs::remove_dir_all(&root).expect("cleanup");
}

/// 壊れた記録（復号できない）はファイルを残し、請求書なしの手動回収として登録し、記録器の失敗件数に数える。
#[test]
fn net1_corrupt_reclaim_record_requires_manual_reclaim() {
    let root = temp_state_root("corrupt");
    let store = ReclaimStore::open(&root).expect("store");
    let file = root.join(RECLAIM_DIR).join("n0.claim");
    std::fs::write(&file, "garbage").expect("write");
    let fake = Fake::default();
    fake.0.lock().expect("lock").reclaim_ok = true;
    let recorder = Arc::new(fandhe_container_core::observability::OpRecorder::new());
    let net = NetsetupNetwork::with_reclaim_store(fake.clone(), store, Some(Arc::clone(&recorder)))
        .expect("plugin");
    let e = net
        .delete_network(&DeleteNetworkRequest::new(nname("n0")))
        .expect_err("manual");
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    assert!(e.message().contains("manual reclaim required"));
    assert!(file.exists());
    assert!(!fake.calls().iter().any(|c| c.starts_with("reclaim ")));
    let op = fandhe_container_core::observability::OpName::new("net.reclaim_store_load")
        .expect("op name");
    assert_eq!(recorder.snapshot_op(&op).expect("stats").failure(), 1);
    std::fs::remove_dir_all(&root).expect("cleanup");
}

/// 別ネットワークの記録をファイル名だけ付け替えても、復号が名前の食い違いを拒否して手動回収になる。
#[test]
fn net1_reclaim_record_for_other_network_is_rejected() {
    let root = temp_state_root("other");
    let store = ReclaimStore::open(&root).expect("store");
    std::fs::write(root.join(RECLAIM_DIR).join("n1.claim"), "rec:claim-n0").expect("write");
    let fake = Fake::default();
    fake.0.lock().expect("lock").reclaim_ok = true;
    let net = NetsetupNetwork::with_reclaim_store(fake.clone(), store, None).expect("plugin");
    let e = net
        .delete_network(&DeleteNetworkRequest::new(nname("n1")))
        .expect_err("manual");
    assert!(e.message().contains("manual reclaim required"));
    assert!(fake.calls().is_empty());
    std::fs::remove_dir_all(&root).expect("cleanup");
}

/// 符号化しないバックエンド（請求書を記録にできない）では何も書かない。
#[test]
fn net1_no_record_when_backend_does_not_encode() {
    let root = temp_state_root("noenc");
    let fake = Fake::default();
    fake.0.lock().expect("lock").no_encode = true;
    let net = persistent(&root, &fake);
    leak_n0(&net, &fake);
    assert!(!root.join(RECLAIM_DIR).join("n0.claim").exists());
    std::fs::remove_dir_all(&root).expect("cleanup");
}

/// 記録を書けないときは成功を装わず Internal を返し、メモリの記録は保持して同じプロセスでは回収できる（unix）。
#[cfg(unix)]
#[test]
fn net1_persist_failure_is_reported_and_memory_record_kept() {
    let root = temp_state_root("rofail");
    let fake = Fake::default();
    let net = persistent(&root, &fake);
    let dir = root.join(RECLAIM_DIR);
    // 権限に依存せず（root でも効く）、置き場のディレクトリを通常ファイルに差し替えて保存を必ず失敗させる。
    std::fs::remove_dir_all(&dir).expect("rm dir");
    std::fs::write(&dir, "not a directory").expect("replace by file");
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_create = true;
        s.create_leftover = 1;
    }
    let e = set_up_pod(&net, &nname("n0"), subnet()).expect_err("fails");
    assert_eq!(e.code(), ErrorCode::Internal);
    assert!(e.message().contains("could not be persisted"));
    fake.0.lock().expect("lock").reclaim_ok = true;
    // 置き場を作り直す。記録ファイルは無いので、回収の確認後の削除は冪等に成功する。
    std::fs::remove_file(&dir).expect("rm file");
    ReclaimStore::open(&root).expect("reopen");
    net.delete_network(&DeleteNetworkRequest::new(nname("n0")))
        .expect("reclaimed from memory");
    std::fs::remove_dir_all(&root).expect("cleanup");
}

/// 事前作成の netns は detach で解放される。解放に失敗したら記録を残し、再試行で成功する。
#[test]
fn net1_detach_releases_the_prepared_netns() {
    let (net, fake) = plugin();
    set_up_pod(&net, &nname("a"), subnet()).expect("a");
    net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c1")))
        .expect("netns");
    fake.0.lock().expect("lock").fail_release = 1;
    let e = net
        .detach(&DetachRequest::new(nname("a"), cid("c1")))
        .expect_err("release fails");
    assert_eq!(e.code(), ErrorCode::Internal);
    net.detach(&DetachRequest::new(nname("a"), cid("c1")))
        .expect("retry");
    assert_eq!(
        fake.netns_calls(),
        vec!["create_netns c1", "release_netns c1", "release_netns c1"]
    );
    // 記録は消えている。
    assert_eq!(
        net.detach(&DetachRequest::new(nname("a"), cid("c1")))
            .expect_err("gone")
            .code(),
        ErrorCode::NotFound
    );
}

/// delete_network は未 attach の事前作成 netns も解放する（attach 済みはバックエンドの delete に任せる）。
#[test]
fn net1_delete_network_releases_unattached_prepared_netns() {
    let (net, fake) = plugin();
    set_up_pod(&net, &nname("a"), subnet()).expect("a");
    net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c1")))
        .expect("c1");
    net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c2")))
        .expect("c2");
    net.attach(&AttachRequest::new(nname("a"), cid("c2")))
        .expect("attach c2");
    // 解放の失敗ではネットワークを消さず、再試行で完了する。
    fake.0.lock().expect("lock").fail_release = 1;
    assert_eq!(
        tear_down_pod(&net, &nname("a"))
            .expect_err("release fails")
            .code(),
        ErrorCode::Internal
    );
    // 契約 9: c1 の解放失敗で止まらず、attach 済みの c2 の解放は続ける。
    assert_eq!(fake.calls().last().unwrap(), "delete_network a [c2]");
    tear_down_pod(&net, &nname("a")).expect("retry");
    assert_eq!(
        fake.netns_calls(),
        vec![
            "create_netns c1",
            "create_netns c2",
            "release_netns c1",
            "release_netns c1"
        ]
    );
    assert_eq!(fake.calls().last().unwrap(), "delete_network a [c2]");
    assert_eq!(
        fake.calls()
            .iter()
            .filter(|c| c.starts_with("delete_network"))
            .count(),
        1
    );
}

/// 保持された netns を解放できなくても、同じネットワークの attach 済みコンテナの回収は続く（契約 9。#2675）。
#[test]
fn contract9_release_failure_does_not_stop_attached_cleanup() {
    let (net, fake) = plugin();
    set_up_pod(&net, &nname("a"), subnet()).expect("a");
    net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c1")))
        .expect("c1");
    net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c2")))
        .expect("c2");
    net.attach(&AttachRequest::new(nname("a"), cid("c2")))
        .expect("attach c2");
    fake.0.lock().expect("lock").fail_release = 5;
    let e = net
        .delete_network(&DeleteNetworkRequest::new(nname("a")))
        .expect_err("release fails");
    assert_eq!(e.code(), ErrorCode::Internal);
    assert_eq!(fake.calls().last().unwrap(), "delete_network a [c2]");
    // 失敗した c1 の記録は残り、解放できるようになれば完了する。
    fake.0.lock().expect("lock").fail_release = 0;
    net.delete_network(&DeleteNetworkRequest::new(nname("a")))
        .expect("retry");
}

/// create_netns が lo の up 失敗後の unpin にも失敗し、バックエンドがハンドルを保持したら、
/// 回収待ちで固定せず `release_netns` で回収できる（#2675）。
#[test]
fn net1_create_netns_retained_handle_is_released_by_delete() {
    let (net, fake) = plugin();
    set_up_pod(&net, &nname("a"), subnet()).expect("a");
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_create_netns = true;
        s.create_netns_leftover = 1;
        s.create_netns_retained = true;
    }
    assert!(
        net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c1")))
            .is_err()
    );
    fake.0.lock().expect("lock").fail_create_netns = false;
    // attach はできない。
    assert_eq!(
        net.attach(&AttachRequest::new(nname("a"), cid("c1")))
            .expect_err("pending release")
            .code(),
        ErrorCode::FailedPrecondition
    );
    net.delete_network(&DeleteNetworkRequest::new(nname("a")))
        .expect("released and deleted");
    assert!(fake.netns_calls().contains(&"release_netns c1".to_owned()));
}

/// attach 失敗で veth が残り（unreclaimed）かつ準備済み netns をバックエンドが保持していても、
/// detach は netns を `release_netns` で解放する。取り残しの回収待ち自体は残る（#2675・NET-1）。
#[test]
fn net1_attach_leftover_with_retained_netns_is_released_by_detach() {
    let (net, fake) = plugin();
    set_up_pod(&net, &nname("a"), subnet()).expect("a");
    net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c1")))
        .expect("netns");
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_attach = true;
        s.attach_leftover = 1;
        s.attach_retained = true;
    }
    net.attach(&AttachRequest::new(nname("a"), cid("c1")))
        .expect_err("attach fails");
    let e = net
        .detach(&DetachRequest::new(nname("a"), cid("c1")))
        .expect_err("still unreclaimed");
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    let releases = |f: &Fake| {
        f.netns_calls()
            .iter()
            .filter(|c| *c == "release_netns c1")
            .count()
    };
    assert_eq!(releases(&fake), 1);
    // 解放済みなので二度目の detach は release を繰り返さない。
    let _ = net.detach(&DetachRequest::new(nname("a"), cid("c1")));
    assert_eq!(releases(&fake), 1);
}

/// 同じ状況で delete_network も、取り残しの拒否の前に netns を解放する（pin と fd を残さない）。
#[test]
fn net1_attach_leftover_with_retained_netns_is_released_by_delete_network() {
    let (net, fake) = plugin();
    set_up_pod(&net, &nname("a"), subnet()).expect("a");
    net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c1")))
        .expect("netns");
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_attach = true;
        s.attach_leftover = 1;
        s.attach_retained = true;
    }
    net.attach(&AttachRequest::new(nname("a"), cid("c1")))
        .expect_err("attach fails");
    let e = net
        .delete_network(&DeleteNetworkRequest::new(nname("a")))
        .expect_err("blocked by unreclaimed");
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    assert_eq!(
        fake.netns_calls()
            .iter()
            .filter(|c| *c == "release_netns c1")
            .count(),
        1
    );
}

/// 請求書つきの取り残し（#2681）でも、delete_network は請求書による回収（記録を外す）より前に保持中の netns を
/// 解放する。回収が先だと記録が消え、バックエンドが保持する netns（pin・fd）に届かなくなる（#2675・NET-1）。
#[test]
fn net1_attach_leftover_with_claim_releases_retained_netns_before_reclaim() {
    let (net, fake) = plugin();
    set_up_pod(&net, &nname("a"), subnet()).expect("a");
    net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c1")))
        .expect("netns");
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_attach = true;
        s.attach_leftover = 1;
        s.attach_retained = true;
        s.attach_claim = true;
        s.reclaim_attach_ok = true;
    }
    net.attach(&AttachRequest::new(nname("a"), cid("c1")))
        .expect_err("attach fails");
    net.delete_network(&DeleteNetworkRequest::new(nname("a")))
        .expect("reclaimed and deleted");
    assert_eq!(
        fake.netns_calls(),
        vec!["create_netns c1", "release_netns c1"]
    );
    assert_eq!(
        fake.calls()
            .into_iter()
            .filter(|c| c.starts_with("reclaim_attach") || c.starts_with("delete_network"))
            .collect::<Vec<_>>(),
        vec!["reclaim_attach a c1", "delete_network a []"]
    );
}

/// 請求書による回収が成功しても、保持中の netns の解放に失敗している間はコンテナの記録を外さない。
/// delete_network は失敗を返し、再試行で解放してから記録ごと消える（pin・fd への回収経路を失わない。#2675・NET-1）。
#[test]
fn net1_reclaimed_attach_leftover_keeps_record_until_netns_released() {
    let (net, fake) = plugin();
    set_up_pod(&net, &nname("a"), subnet()).expect("a");
    net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c1")))
        .expect("netns");
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_attach = true;
        s.attach_leftover = 1;
        s.attach_retained = true;
        s.attach_claim = true;
        s.reclaim_attach_ok = true;
        // 回収前の解放と、回収後の未 attach の解放の両方を失敗させる。
        s.fail_release = 2;
    }
    net.attach(&AttachRequest::new(nname("a"), cid("c1")))
        .expect_err("attach fails");
    let e = net
        .delete_network(&DeleteNetworkRequest::new(nname("a")))
        .expect_err("release fails");
    assert_eq!(e.message(), "release failed");
    // 記録は残り、保持中の netns があるので attach は拒否される。
    assert_eq!(
        net.attach(&AttachRequest::new(nname("a"), cid("c1")))
            .expect_err("pending release")
            .code(),
        ErrorCode::FailedPrecondition
    );
    net.delete_network(&DeleteNetworkRequest::new(nname("a")))
        .expect("released on retry");
    assert_eq!(
        fake.netns_calls(),
        vec![
            "create_netns c1",
            "release_netns c1",
            "release_netns c1",
            "release_netns c1"
        ]
    );
    // 記録ごと消えている。
    assert_eq!(
        net.delete_network(&DeleteNetworkRequest::new(nname("a")))
            .expect_err("gone")
            .code(),
        ErrorCode::NotFound
    );
}

/// create_netns の失敗では記録を作らない。
#[test]
fn net1_failed_create_netns_leaves_no_record() {
    let (net, fake) = plugin();
    set_up_pod(&net, &nname("a"), subnet()).expect("a");
    fake.0.lock().expect("lock").fail_create_netns = true;
    assert!(
        net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c1")))
            .is_err()
    );
    fake.0.lock().expect("lock").fail_create_netns = false;
    net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c1")))
        .expect("retry is not AlreadyExists");
}

/// create_netns が pin を取り残したら回収待ちとして保持し、delete_network は成功を返さない（契約 6・9。#2675）。
#[test]
fn net1_create_netns_leftover_is_tracked_and_blocks_delete() {
    let (net, fake) = plugin();
    set_up_pod(&net, &nname("a"), subnet()).expect("a");
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_create_netns = true;
        s.create_netns_leftover = 1;
    }
    assert!(
        net.create_netns(&CreateNetnsRequest::new(nname("a"), cid("c1")))
            .is_err()
    );
    // 同じコンテナの再作成は記録が残るので AlreadyExists ではなく取り残しで拒否される。
    fake.0.lock().expect("lock").fail_create_netns = false;
    let e = net
        .create_netns(&CreateNetnsRequest::new(nname("a"), cid("c1")))
        .expect_err("tracked");
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    let e = net
        .delete_network(&DeleteNetworkRequest::new(nname("a")))
        .expect_err("blocked");
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
}

const ATTACH_DIR: &str = "attach";

/// attach を取り残し付き（請求書つき）で失敗させる。
fn leak_attach(net: &NetsetupNetwork<Fake>, fake: &Fake, network: &str, container: &str) {
    set_up_pod(net, &nname(network), subnet()).expect("pod");
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_attach = true;
        s.attach_leftover = 1;
        s.attach_claim = true;
    }
    set_up_container(net, &nname(network), &cid(container)).expect_err("attach fails");
    fake.0.lock().expect("lock").fail_attach = false;
}

/// NET-1・#2681: 請求書つきの attach の取り残しは、記録ファイルへ書かれ、detach の所有確認つき回収で記録ごと消え、
/// 同じ container で netns をやり直せる。回収に失敗する間は記録とファイルが残り、再試行で収束する。
#[test]
fn net1_attach_leftover_reclaimed_by_detach() {
    let root = temp_state_root("detach");
    let fake = Fake::default();
    let net = persistent(&root, &fake);
    leak_attach(&net, &fake, "n0", "c1");
    let file = root.join(RECLAIM_DIR).join(ATTACH_DIR).join("c1.attach");
    assert_eq!(
        std::fs::read_to_string(&file).expect("record"),
        "arec:n0:c1"
    );
    // 回収に失敗する間は、記録とファイルを保持してエラーを返す。
    let e = net
        .detach(&DetachRequest::new(nname("n0"), cid("c1")))
        .expect_err("reclaim fails");
    assert_eq!(e.message(), "reclaim attach failed");
    assert!(file.exists());
    fake.0.lock().expect("lock").reclaim_attach_ok = true;
    net.detach(&DetachRequest::new(nname("n0"), cid("c1")))
        .expect("reclaimed");
    assert!(!file.exists());
    let calls: Vec<String> = fake
        .calls()
        .into_iter()
        .filter(|c| c.starts_with("reclaim_attach "))
        .collect();
    assert_eq!(
        calls,
        [
            "reclaim_attach n0 c1",
            "reclaim_attach n0 c1",
            "reclaim_attach n0 c1"
        ]
    );
    // 記録が外れているので、netns をやり直せる。
    net.create_netns(&CreateNetnsRequest::new(nname("n0"), cid("c1")))
        .expect("netns again");
    std::fs::remove_dir_all(&root).expect("cleanup");
}

/// NET-1・#2681: quarantine（アドレス・ポート予約）を含む取り残しは、detach でカーネル側を回収しても成功を
/// 装わず、登録と記録を保持する（再 attach を拒否）。delete_network がネットワークごと解放して記録も消す。
#[test]
fn net1_detach_keeps_registration_while_quarantine_held() {
    let root = temp_state_root("quarantine");
    let fake = Fake::default();
    let net = persistent(&root, &fake);
    fake.0.lock().expect("lock").attach_quarantine = true;
    leak_attach(&net, &fake, "n0", "c1");
    fake.0.lock().expect("lock").reclaim_attach_ok = true;
    let file = root.join(RECLAIM_DIR).join(ATTACH_DIR).join("c1.attach");
    for _ in 0..2 {
        let e = net
            .detach(&DetachRequest::new(nname("n0"), cid("c1")))
            .expect_err("quarantine still held");
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert!(
            e.message()
                .contains("released only when the network is deleted")
        );
        assert!(file.exists());
        // 再 attach は IPAM の二重払い出しに進まず、バックエンドの attach を呼ばずに拒否される。
        let before = fake
            .calls()
            .iter()
            .filter(|c| c.starts_with("attach "))
            .count();
        let e = set_up_container(&net, &nname("n0"), &cid("c1")).expect_err("blocked while held");
        assert!(e.message().contains("unreclaimed"));
        let after = fake
            .calls()
            .iter()
            .filter(|c| c.starts_with("attach "))
            .count();
        assert_eq!(before, after);
    }
    // カーネル側の取り残しではないので、delete_network は回収待ちとして止まらず、ネットワークと一緒に片付ける。
    net.delete_network(&DeleteNetworkRequest::new(nname("n0")))
        .expect("delete releases the held quarantine");
    assert!(!file.exists());
    std::fs::remove_dir_all(&root).expect("cleanup");
}

/// NET-1・#2681: delete_network は bridge の解放より前に attach の取り残しを回収し、成功すれば通常の削除へ進む。
#[test]
fn net1_delete_network_reclaims_attach_leftover_first() {
    let root = temp_state_root("delfirst");
    let fake = Fake::default();
    let net = persistent(&root, &fake);
    leak_attach(&net, &fake, "n0", "c1");
    fake.0.lock().expect("lock").reclaim_attach_ok = true;
    // 回収は set_up_container のロールバックの detach でも 1 回走る（失敗して残った）ので、呼び出し列は後ろだけ見る。
    net.delete_network(&DeleteNetworkRequest::new(nname("n0")))
        .expect("delete");
    let calls = fake.calls();
    let tail: Vec<&str> = calls.iter().rev().take(2).map(String::as_str).collect();
    assert_eq!(tail, ["delete_network n0 []", "reclaim_attach n0 c1"]);
    assert!(
        !root
            .join(RECLAIM_DIR)
            .join(ATTACH_DIR)
            .join("c1.attach")
            .exists()
    );
    std::fs::remove_dir_all(&root).expect("cleanup");
}

/// NET-1・#2681: 再起動後は attach の記録だけから復元したネットワークとなり、delete_network が取り残しを回収して
/// 記録を消し、ネットワーク本体は手動回収と固定の文言で知らせる（成功を装わない）。2 回目は NotFound。
#[test]
fn net1_attach_leftover_survives_plugin_restart() {
    let root = temp_state_root("attrestart");
    let fake = Fake::default();
    let net = persistent(&root, &fake);
    leak_attach(&net, &fake, "n0", "c1");
    let file = root.join(RECLAIM_DIR).join(ATTACH_DIR).join("c1.attach");
    assert_eq!(
        std::fs::read_to_string(&file).expect("record"),
        "arec:n0:c1"
    );
    drop(net);

    let fake2 = Fake::default();
    let net = persistent(&root, &fake2);
    // 復元したネットワークへは資源を増やさない。
    assert_eq!(
        net.create_netns(&CreateNetnsRequest::new(nname("n0"), cid("c2")))
            .expect_err("recovered")
            .code(),
        ErrorCode::FailedPrecondition
    );
    // 回収に失敗する間は記録を保持する。
    assert_eq!(
        net.delete_network(&DeleteNetworkRequest::new(nname("n0")))
            .expect_err("reclaim fails")
            .message(),
        "reclaim attach failed"
    );
    assert!(file.exists());
    fake2.0.lock().expect("lock").reclaim_attach_ok = true;
    let e = net
        .delete_network(&DeleteNetworkRequest::new(nname("n0")))
        .expect_err("network itself needs manual reclaim");
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    assert_eq!(e.message(), MSG_RECOVERED_NETWORK_UNTRACKED);
    assert!(!file.exists());
    assert_eq!(
        net.delete_network(&DeleteNetworkRequest::new(nname("n0")))
            .expect_err("gone")
            .code(),
        ErrorCode::NotFound
    );
    // バックエンドの delete_network は呼ばれない（ハンドルが無い）。
    assert!(
        !fake2
            .calls()
            .iter()
            .any(|c| c.starts_with("delete_network"))
    );
    std::fs::remove_dir_all(&root).expect("cleanup");
}

/// NET-1・#2681: 復元したネットワークの detach も回収でき、コンテナが 0 件になればネットワークの記録も外れる。
#[test]
fn net1_recovered_network_is_forgotten_after_detach_reclaim() {
    let root = temp_state_root("attdetach");
    let fake = Fake::default();
    let net = persistent(&root, &fake);
    leak_attach(&net, &fake, "n0", "c1");
    drop(net);
    let fake2 = Fake::default();
    fake2.0.lock().expect("lock").reclaim_attach_ok = true;
    let net = persistent(&root, &fake2);
    net.detach(&DetachRequest::new(nname("n0"), cid("c1")))
        .expect("detach reclaims");
    assert_eq!(
        net.delete_network(&DeleteNetworkRequest::new(nname("n0")))
            .expect_err("forgotten")
            .code(),
        ErrorCode::NotFound
    );
    std::fs::remove_dir_all(&root).expect("cleanup");
}

/// NET-1・#2681: 壊れた attach の記録は消さず、登録せず、記録器の失敗件数に数える。
#[test]
fn net1_corrupt_attach_record_is_counted_and_kept() {
    let root = temp_state_root("attcorrupt");
    let store = ReclaimStore::open(&root).expect("store");
    let dir = root.join(RECLAIM_DIR).join(ATTACH_DIR);
    std::fs::write(dir.join("c1.attach"), "garbage").expect("write");
    std::fs::write(dir.join("c2.attach"), "arec:n0:other").expect("mismatch");
    let fake = Fake::default();
    let recorder = Arc::new(fandhe_container_core::observability::OpRecorder::new());
    let net = NetsetupNetwork::with_reclaim_store(fake.clone(), store, Some(Arc::clone(&recorder)))
        .expect("plugin");
    assert!(dir.join("c1.attach").exists() && dir.join("c2.attach").exists());
    assert_eq!(
        net.delete_network(&DeleteNetworkRequest::new(nname("n0")))
            .expect_err("not registered")
            .code(),
        ErrorCode::NotFound
    );
    let op = fandhe_container_core::observability::OpName::new("net.reclaim_store_load")
        .expect("op name");
    assert_eq!(recorder.snapshot_op(&op).expect("stats").failure(), 2);
    std::fs::remove_dir_all(&root).expect("cleanup");
}

/// NET-1・#2681: 記録を書けないときは成功を装わず、件を足した Internal を返し、メモリの記録は保持する。
#[cfg(unix)]
#[test]
fn net1_attach_persist_failure_is_reported() {
    let root = temp_state_root("attfail");
    let fake = Fake::default();
    let net = persistent(&root, &fake);
    let dir = root.join(RECLAIM_DIR).join(ATTACH_DIR);
    std::fs::remove_dir_all(&dir).expect("rm dir");
    std::fs::write(&dir, "not a directory").expect("replace by file");
    set_up_pod(&net, &nname("n0"), subnet()).expect("pod");
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_attach = true;
        s.attach_leftover = 1;
        s.attach_claim = true;
    }
    net.create_netns(&CreateNetnsRequest::new(nname("n0"), cid("c1")))
        .expect("netns");
    let e = net
        .attach(&AttachRequest::new(nname("n0"), cid("c1")))
        .expect_err("fails");
    assert_eq!(e.code(), ErrorCode::Internal);
    assert!(e.message().contains("could not be persisted"));
    // メモリの記録は保持されているので、再 attach は拒否される。
    assert_eq!(
        net.attach(&AttachRequest::new(nname("n0"), cid("c1")))
            .expect_err("kept")
            .code(),
        ErrorCode::FailedPrecondition
    );
    std::fs::remove_dir_all(&root).expect("cleanup");
}

/// NET-1・#2681: 請求書の無い取り残しは今までどおり手動回収のまま（detach・delete を拒否し、ファイルも書かない）。
#[test]
fn net1_attach_leftover_without_claim_stays_manual() {
    let root = temp_state_root("attnoclaim");
    let fake = Fake::default();
    let net = persistent(&root, &fake);
    set_up_pod(&net, &nname("n0"), subnet()).expect("pod");
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_attach = true;
        s.attach_leftover = 1;
    }
    set_up_container(&net, &nname("n0"), &cid("c1")).expect_err("attach fails");
    assert!(
        !root
            .join(RECLAIM_DIR)
            .join(ATTACH_DIR)
            .join("c1.attach")
            .exists()
    );
    fake.0.lock().expect("lock").reclaim_attach_ok = true;
    assert_eq!(
        net.detach(&DetachRequest::new(nname("n0"), cid("c1")))
            .expect_err("manual")
            .code(),
        ErrorCode::FailedPrecondition
    );
    assert_eq!(
        net.delete_network(&DeleteNetworkRequest::new(nname("n0")))
            .expect_err("blocked")
            .code(),
        ErrorCode::FailedPrecondition
    );
    assert!(!fake.calls().iter().any(|c| c.starts_with("reclaim_attach")));
    std::fs::remove_dir_all(&root).expect("cleanup");
}

/// NET-3・#2839: `unpublish_port` を実装しないバックエンドは成功を装わず `Unimplemented`（結果不明ではない）。
#[test]
fn net3_unpublish_port_defaults_to_unimplemented() {
    let fake = NoPublish::default();
    let publish = PortPublish::new(
        fandhe_container_net::network::PortProtocol::Tcp,
        "192.0.2.10".parse().expect("addr"),
        8080,
        80,
    )
    .expect("publish");
    let mut network = "web".to_owned();
    let e = fake
        .unpublish_port(&mut network, &FakeContainer("c1".to_owned()), &publish)
        .expect_err("unimplemented");
    assert_eq!(e.error.code(), ErrorCode::Unimplemented);
    assert!(!e.rules_unknown);
}

/// 個別解除で受け口が解放され、別ネットワークのコンテナが同じ受け口を公開できる（契約 11・13）。
#[test]
fn net3_unpublish_port_releases_listener_for_republish() {
    let (net, fake) = plugin();
    attached(&net, "a", "c1");
    attached(&net, "b", "c2");
    let m = net
        .publish_port(&publish_req("a", "c1", 8080, ip4()))
        .expect("publish");
    net.unpublish_port(&UnpublishPortRequest::from(&m))
        .expect("unpublish");
    assert_eq!(
        fake.calls().last().unwrap(),
        "unpublish_port a c1 192.0.2.10:8080->80"
    );
    net.publish_port(&publish_req("b", "c2", 8080, ip4()))
        .expect("republish elsewhere");
}

fn unpublish_req(network: &str, container: &str, host_port: u16) -> UnpublishPortRequest {
    UnpublishPortRequest::new(
        nname(network),
        cid(container),
        NonZeroU16::new(host_port).expect("port"),
        NonZeroU16::new(80).expect("port"),
        Protocol::Tcp,
    )
    .with_host_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
}

/// 契約 13 の判定順: ネットワーク未作成 → 未 attach → 越境 → 未公開。いずれもバックエンドを呼ばない。
#[test]
fn net3_unpublish_port_precondition_order() {
    let (net, fake) = plugin();
    let code = |net: &NetsetupNetwork<Fake>, network: &str| {
        net.unpublish_port(&unpublish_req(network, "c1", 8080))
            .expect_err("rejected")
            .code()
    };
    assert_eq!(code(&net, "a"), ErrorCode::NotFound);
    set_up_pod(&net, &nname("a"), subnet()).expect("pod");
    assert_eq!(code(&net, "a"), ErrorCode::NotFound);
    set_up_container(&net, &nname("a"), &cid("c1")).expect("container");
    set_up_pod(&net, &nname("b"), subnet()).expect("pod b");
    assert_eq!(code(&net, "b"), ErrorCode::FailedPrecondition);
    assert_eq!(code(&net, "a"), ErrorCode::NotFound);
    assert!(!fake.calls().iter().any(|c| c.starts_with("unpublish_port")));
}

/// 成功後の同じ要求は NotFound（Ok を返さない）。
#[test]
fn net3_unpublish_port_twice_is_not_found() {
    let (net, _) = plugin();
    attached(&net, "a", "c1");
    net.publish_port(&publish_req("a", "c1", 8080, ip4()))
        .expect("publish");
    net.unpublish_port(&unpublish_req("a", "c1", 8080))
        .expect("first");
    let e = net
        .unpublish_port(&unpublish_req("a", "c1", 8080))
        .expect_err("second");
    assert_eq!(e.code(), ErrorCode::NotFound);
    assert_eq!(e.message(), "published port is not recorded");
}

/// 確定的な失敗は記録を保持し、同じ要求で再試行できる。
#[test]
fn net3_unpublish_port_definite_failure_keeps_record_and_retries() {
    let (net, fake) = plugin();
    attached(&net, "a", "c1");
    net.publish_port(&publish_req("a", "c1", 8080, ip4()))
        .expect("publish");
    fake.0.lock().expect("lock").fail_unpublish_port = 8080;
    let e = net
        .unpublish_port(&unpublish_req("a", "c1", 8080))
        .expect_err("definite failure");
    assert_eq!(e.code(), ErrorCode::Internal);
    assert_eq!(e.message(), "unpublish failed");
    assert_eq!(
        net.publish_port(&publish_req("a", "c1", 8080, ip4()))
            .expect_err("still published")
            .code(),
        ErrorCode::AlreadyExists
    );
    fake.0.lock().expect("lock").fail_unpublish_port = 0;
    net.unpublish_port(&unpublish_req("a", "c1", 8080))
        .expect("retry");
    net.publish_port(&publish_req("a", "c1", 8080, ip4()))
        .expect("republish");
}

/// 結果不明の解除は Internal（left behind）で記録を保持し、delete_network の後に再公開できる。
#[test]
fn net3_unpublish_port_unknown_result_quarantines_until_delete_network() {
    let (net, fake) = plugin();
    attached(&net, "a", "c1");
    net.publish_port(&publish_req("a", "c1", 8080, ip4()))
        .expect("publish");
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_unpublish_port = 8080;
        s.unpublish_unknown = true;
    }
    let e = net
        .unpublish_port(&unpublish_req("a", "c1", 8080))
        .expect_err("unknown");
    assert_eq!(e.code(), ErrorCode::Internal);
    assert!(e.message().contains("left behind"), "{}", e.message());
    assert_eq!(
        net.publish_port(&publish_req("a", "c1", 8080, ip4()))
            .expect_err("quarantined")
            .code(),
        ErrorCode::AlreadyExists
    );
    net.delete_network(&DeleteNetworkRequest::new(nname("a")))
        .expect("delete");
    attached(&net, "a", "c1");
    net.publish_port(&publish_req("a", "c1", 8080, ip4()))
        .expect("republish after delete");
}

/// 結果不明で記録した公開は個別に解除できない（FailedPrecondition・固定文言）。バックエンドを呼ばない。
#[test]
fn net3_unpublish_port_of_unknown_publish_is_failed_precondition() {
    let (net, fake) = plugin();
    attached(&net, "a", "c1");
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_publish_port = 8080;
        s.publish_unknown = true;
    }
    net.publish_port(&publish_req("a", "c1", 8080, ip4()))
        .expect_err("unknown publish");
    let e = net
        .unpublish_port(&unpublish_req("a", "c1", 8080))
        .expect_err("not individually releasable");
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    assert_eq!(
        e.message(),
        "published port has an unknown result and is released only by delete_network"
    );
    assert!(!fake.calls().iter().any(|c| c.starts_with("unpublish_port")));
}

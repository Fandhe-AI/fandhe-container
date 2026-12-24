//! `pod_network`（CRI の Pod を `NetworkPlugin` の呼び出しへ写す層。TASK-114.4・#460・MS-4）の振る舞い試験。
//!
//! カーネルを触らない fake の `NetsetupBackend` で、PodSandbox 作成 → コンテナ作成 → PodSandbox 削除で net の操作が
//! 正しい順序で呼ばれることと、失敗時の巻き戻しを具体値で照合する（PLUG-1・CRI-2・CRI-7・NET-1〜NET-3）。
//! 3 OS の既定集合で動く（root 不要）。`NetsetupNetwork` だけを見る試験は `crates/plugin-net/tests/netsetup.rs` にある。

#[path = "../../plugin-net/tests/support/netsetup_fake.rs"]
mod netsetup_fake;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use fandhe_container_core::traits::{
    AttachRequest, CreateNetnsRequest, CreateNetworkRequest, DeleteNetworkRequest, DetachRequest,
    ErrorCode, IpCidr, NetworkPlugin, PublishPortRequest, TraitError, UnpublishPortRequest,
};
use fandhe_container_net::netlink_route::IpPrefix;
use fandhe_container_plugin_cri::netsetup::NetsetupNetwork;
use fandhe_container_plugin_cri::pod_network;
use netsetup_fake::{Fake, attached, cid, ip4, nname, plugin, publish_req, subnet};

/// 受け入れ条件 1〜3（CRI-7・NET-1〜NET-3）: Pod 作成 → コンテナ作成 → Pod 削除の呼び出し順と応答値。
#[test]
fn cri7_pod_lifecycle_calls_netsetup_in_order() {
    let (net, fake) = plugin();
    let st = pod_network::set_up_pod(&net, &nname("pod1"), subnet()).expect("set_up_pod");
    assert_eq!(st.name().as_str(), "pod1");
    assert_eq!(st.subnet(), subnet());

    let resp = pod_network::set_up_container(&net, &nname("pod1"), &cid("c1")).expect("container");
    assert_eq!(
        resp.address(),
        IpCidr::new(IpAddr::V4(Ipv4Addr::new(10, 89, 0, 2)), 24).expect("cidr")
    );
    assert_eq!(
        resp.gateway(),
        Some(IpAddr::V4(Ipv4Addr::new(10, 89, 0, 1)))
    );

    pod_network::tear_down_pod(&net, &nname("pod1")).expect("tear_down");
    assert_eq!(
        fake.calls(),
        vec![
            "create_network pod1 10.89.0.1/24",
            "attach pod1 c1",
            "delete_network pod1 [c1]",
        ]
    );
    // 削除後は同名を作り直せる（記録が消えている）。
    pod_network::set_up_pod(&net, &nname("pod1"), subnet()).expect("recreate");
}

/// 契約 6: attach 失敗後は記録を戻すので、同じコンテナの再試行が AlreadyExists で恒久失敗しない。
#[test]
fn contract6_failed_attach_allows_retry() {
    let (net, fake) = plugin();
    pod_network::set_up_pod(&net, &nname("pod1"), subnet()).expect("pod");
    fake.0.lock().expect("lock").fail_attach = true;
    let e = pod_network::set_up_container(&net, &nname("pod1"), &cid("c1")).expect_err("fail");
    assert_eq!(e.message(), "attach failed");
    fake.0.lock().expect("lock").fail_attach = false;
    pod_network::set_up_container(&net, &nname("pod1"), &cid("c1")).expect("retry");
}

/// attach も巻き戻しの detach も失敗する NetworkPlugin（契約 6・9 の握りつぶし防止の照合用）。
struct FailingRollback;

impl NetworkPlugin for FailingRollback {
    fn create_network(
        &self,
        _req: &CreateNetworkRequest,
    ) -> Result<fandhe_container_core::traits::NetworkStatus, TraitError> {
        Err(TraitError::new(ErrorCode::Internal, "unused"))
    }
    fn create_netns(
        &self,
        req: &CreateNetnsRequest,
    ) -> Result<fandhe_container_core::traits::NetnsStatus, TraitError> {
        let name = fandhe_container_core::traits::NetnsName::new("netns-x").expect("name");
        Ok(fandhe_container_core::traits::NetnsStatus::new(
            req.container().clone(),
            name,
        ))
    }
    fn attach(
        &self,
        _req: &AttachRequest,
    ) -> Result<fandhe_container_core::traits::AttachResponse, TraitError> {
        Err(TraitError::new(ErrorCode::Timeout, "attach timed out"))
    }
    fn publish_port(
        &self,
        _req: &PublishPortRequest,
    ) -> Result<fandhe_container_core::traits::PortMapping, TraitError> {
        Err(TraitError::new(ErrorCode::Internal, "unused"))
    }
    fn detach(
        &self,
        _req: &DetachRequest,
    ) -> Result<fandhe_container_core::traits::DetachResponse, TraitError> {
        Err(TraitError::new(ErrorCode::Internal, "detach broke"))
    }
    fn delete_network(
        &self,
        _req: &fandhe_container_core::traits::DeleteNetworkRequest,
    ) -> Result<fandhe_container_core::traits::DeleteNetworkResponse, TraitError> {
        Err(TraitError::new(ErrorCode::Internal, "unused"))
    }
}

/// 契約 6・9: attach 失敗後の detach も失敗したら Internal で両方のエラーを残す。
#[test]
fn set_up_container_reports_failed_rollback() {
    let e = pod_network::set_up_container(&FailingRollback, &nname("pod1"), &cid("c1"))
        .expect_err("fail");
    assert_eq!(e.code(), ErrorCode::Internal);
    assert!(e.message().contains("attach failed (") && e.message().contains("attach timed out"));
    assert!(e.message().contains("detach broke"));
    assert!(e.message().contains("may remain"));
}

// ---- sandbox 単位の netns 作成・結線（CRI-2・NET-1・PLUG-1。#2675） ----

const SB: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// set_up_sandbox: 呼び出し列は create_network → create_netns → attach（sandbox ID が名前・コンテナ ID）。
#[test]
fn set_up_sandbox_calls_in_order() {
    let (net, fake) = plugin();
    let st = pod_network::set_up_sandbox(&net, SB, subnet(), &[]).expect("set up");
    assert_eq!(st.netns.name().as_str(), SB);
    assert_eq!(st.attach.address().to_string(), "10.89.0.2/24");
    assert_eq!(
        fake.calls(),
        vec![
            format!("create_network {SB} 10.89.0.1/24"),
            format!("attach {SB} {SB}"),
        ]
    );
    assert_eq!(fake.netns_calls(), vec![format!("create_netns {SB}")]);
    pod_network::tear_down_pod(&net, &nname(SB)).expect("tear down");
    assert_eq!(
        fake.calls().last().unwrap(),
        &format!("delete_network {SB} [{SB}]")
    );
}

/// set_up_sandbox: create_netns の失敗は delete_network で戻す。
#[test]
fn set_up_sandbox_rolls_back_network_when_create_netns_fails() {
    let (net, fake) = plugin();
    fake.0.lock().expect("lock").fail_create_netns = true;
    let f = pod_network::set_up_sandbox(&net, SB, subnet(), &[]).expect_err("fail");
    assert!(f.rolled_back);
    assert_eq!(f.error.message(), "create_netns failed");
    assert_eq!(
        fake.calls(),
        vec![
            format!("create_network {SB} 10.89.0.1/24"),
            format!("delete_network {SB} []"),
        ]
    );
    // 記録が残らないので同じ sandbox を作り直せる。
    fake.0.lock().expect("lock").fail_create_netns = false;
    pod_network::set_up_sandbox(&net, SB, subnet(), &[]).expect("retry");
}

/// set_up_sandbox: create_network が取り残し付きで失敗したら rolled_back は偽（サブネット枠を返さない。CRI-2・NET-1）。
#[test]
fn set_up_sandbox_create_network_leftover_is_not_rolled_back() {
    let (net, fake) = plugin();
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_create = true;
        s.create_leftover = 2;
    }
    let f = pod_network::set_up_sandbox(&net, SB, subnet(), &[]).expect_err("fail");
    assert!(!f.rolled_back);
}

/// set_up_sandbox: attach の失敗は detach（netns の解放）→ delete_network の順に戻す。
#[test]
fn set_up_sandbox_rolls_back_in_reverse_when_attach_fails() {
    let (net, fake) = plugin();
    fake.0.lock().expect("lock").fail_attach = true;
    let f = pod_network::set_up_sandbox(&net, SB, subnet(), &[]).expect_err("fail");
    assert!(f.rolled_back);
    assert_eq!(f.error.message(), "attach failed");
    assert_eq!(
        fake.netns_calls(),
        vec![format!("create_netns {SB}"), format!("release_netns {SB}")]
    );
    assert_eq!(
        fake.calls().last().unwrap(),
        &format!("delete_network {SB} []")
    );
}

/// set_up_sandbox: 戻しも失敗したら両方を載せた Internal で、rolled_back は偽。
#[test]
fn set_up_sandbox_reports_failed_rollback() {
    let (net, fake) = plugin();
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_attach = true;
        s.fail_release = 1;
    }
    let f = pod_network::set_up_sandbox(&net, SB, subnet(), &[]).expect_err("fail");
    assert!(!f.rolled_back);
    assert_eq!(f.error.code(), ErrorCode::Internal);
    assert!(f.error.message().contains("attach failed"), "{}", f.error);
    assert!(
        f.error.message().contains("rollback detach failed"),
        "{}",
        f.error
    );
}

fn parent() -> IpCidr {
    IpCidr::new(IpAddr::V4(Ipv4Addr::new(10, 90, 0, 0)), 16).expect("parent")
}

/// サブネットの払い出し: 具体値・冪等・返却・枯渇。
#[test]
fn pod_subnet_pool_allocates_releases_and_exhausts() {
    use fandhe_container_plugin_cri::pod_network::PodSubnetPool;
    let pool = PodSubnetPool::new(parent(), 24).expect("pool");
    let a = pool.allocate("a").expect("a");
    assert_eq!(
        (a.network_address(), a.prefix_len()),
        (IpAddr::V4(Ipv4Addr::new(10, 90, 0, 0)), 24)
    );
    let b = pool.allocate("b").expect("b");
    assert_eq!(b.network_address(), IpAddr::V4(Ipv4Addr::new(10, 90, 1, 0)));
    // 冪等。
    assert_eq!(pool.allocate("a").expect("again"), a);
    assert_eq!(pool.in_use(), 2);
    // 返却した枠は再利用される。
    pool.release("a");
    assert_eq!(pool.allocate("c").expect("c"), a);
    // 枯渇。
    let small = PodSubnetPool::new(
        IpCidr::new(IpAddr::V4(Ipv4Addr::new(10, 91, 0, 0)), 23).expect("p"),
        24,
    )
    .expect("small");
    small.allocate("x").expect("x");
    small.allocate("y").expect("y");
    assert_eq!(
        small.allocate("z").expect_err("full").code(),
        ErrorCode::ResourceExhausted
    );
    // 不正な分割。
    for (len, pod) in [(16u8, 16u8), (24, 16), (16, 31), (8, 30)] {
        let p = IpCidr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), len).expect("p");
        assert_eq!(
            PodSubnetPool::new(p, pod).expect_err("bad").code(),
            ErrorCode::InvalidArgument,
            "{len}/{pod}"
        );
    }
}

fn provider_with(fake: &Fake) -> fandhe_container_plugin_cri::pod_network::NetsetupPodNetwork {
    use fandhe_container_plugin_cri::pod_network::{NetsetupPodNetwork, PodSubnetPool};
    let net: Arc<dyn NetworkPlugin> = Arc::new(NetsetupNetwork::new(fake.clone()));
    NetsetupPodNetwork::new(
        net,
        // Linux 側の置き場（PodNetns の契約により 3 OS とも `/` 区切り）。
        std::path::PathBuf::from("/state/.netns"),
        PodSubnetPool::new(parent(), 24).expect("pool"),
    )
}

/// provider: set_up は netns のパスを返し、tear_down は冪等で枠を返す。
#[test]
fn pod_network_provider_set_up_and_tear_down() {
    use fandhe_container_cri::adapter::{PodNetworkProvider, PodNetworkRequest};
    use fandhe_container_cri::runtime::v1::PodSandboxConfig;
    let fake = Fake::default();
    let provider = provider_with(&fake);
    let cfg = PodSandboxConfig::default();
    let netns = provider
        .set_up(&PodNetworkRequest::new(SB, &cfg))
        .expect("set up");
    let expected = std::path::PathBuf::from(format!("/state/.netns/{SB}"));
    assert_eq!(netns.path(), expected);
    assert_eq!(fake.calls()[0], format!("create_network {SB} 10.90.0.1/24"));
    provider.tear_down(SB).expect("tear down");
    // 冪等: 解放済み・未知は成功。
    provider.tear_down(SB).expect("again");
    provider.tear_down(&"f".repeat(64)).expect("unknown");
    // 不正な ID はエラー。
    assert!(provider.tear_down("bad_id").is_err());
}

/// provider: 保持役の netns を結線できないため、資源を作らずに `UNIMPLEMENTED` で拒否する（#2878・NET-3）。
/// `NetworkPlugin` の呼び出しは 0 件で、サブネットのリースも消費しない（後続の通常の set_up が同じ枠から始まる）。
#[test]
fn net3_pod_network_provider_rejects_holder_namespaces_without_side_effects() {
    use fandhe_container_cri::adapter::{PodNetworkProvider, PodNetworkRequest};
    use fandhe_container_cri::bundle::PodNamespacePaths;
    use fandhe_container_cri::error::CriErrorCode;
    use fandhe_container_cri::runtime::v1::PodSandboxConfig;
    let fake = Fake::default();
    let provider = provider_with(&fake);
    let cfg = PodSandboxConfig::default();
    let holder =
        PodNamespacePaths::for_holder_pid(std::num::NonZeroU32::new(4242).expect("nz")).expect("p");
    let err = provider
        .set_up(&PodNetworkRequest::new(SB, &cfg).with_holder_namespaces(&holder))
        .expect_err("holder");
    assert_eq!(err.code(), CriErrorCode::Unimplemented);
    assert!(fake.calls().is_empty(), "{:?}", fake.calls());
    assert!(fake.netns_calls().is_empty(), "{:?}", fake.netns_calls());
    provider
        .set_up(&PodNetworkRequest::new(SB, &cfg))
        .expect("plain set up after reject");
    assert_eq!(fake.calls()[0], format!("create_network {SB} 10.90.0.1/24"));
}

/// provider: 巻き戻しが完了した失敗は枠を返し、次の set_up が同じ枠から始まる。
#[test]
fn pod_network_provider_reuses_the_subnet_after_a_clean_rollback() {
    use fandhe_container_cri::adapter::{PodNetworkProvider, PodNetworkRequest};
    use fandhe_container_cri::runtime::v1::PodSandboxConfig;
    let fake = Fake::default();
    let provider = provider_with(&fake);
    let cfg = PodSandboxConfig::default();
    fake.0.lock().expect("lock").fail_attach = true;
    assert!(provider.set_up(&PodNetworkRequest::new(SB, &cfg)).is_err());
    fake.0.lock().expect("lock").fail_attach = false;
    provider
        .set_up(&PodNetworkRequest::new(SB, &cfg))
        .expect("retry");
    let creates: Vec<String> = fake
        .calls()
        .into_iter()
        .filter(|c| c.starts_with("create_network"))
        .collect();
    assert_eq!(
        creates,
        vec![
            format!("create_network {SB} 10.90.0.1/24"),
            format!("create_network {SB} 10.90.0.1/24")
        ]
    );
}

/// set_up_sandbox: 同名の稼働中ネットワークで create_network が AlreadyExists なら、戻さず rolled_back は偽
/// （稼働中のネットワークを消さない・枠を返させない。CRI-2・NET-1）。
#[test]
fn set_up_sandbox_already_exists_is_not_rolled_back() {
    let (net, fake) = plugin();
    pod_network::set_up_sandbox(&net, SB, subnet(), &[]).expect("first");
    let f = pod_network::set_up_sandbox(&net, SB, subnet(), &[]).expect_err("dup");
    assert_eq!(f.error.code(), ErrorCode::AlreadyExists);
    assert!(!f.rolled_back);
    // 稼働中のネットワークを消す呼び出しは無い。
    assert!(
        !fake.calls().iter().any(|c| c.starts_with("delete_network")),
        "{:?}",
        fake.calls()
    );
}

/// サブネットの払い出し: lease は新規払い出しと既存予約を区別する（NET-1）。
#[test]
fn pod_subnet_pool_lease_distinguishes_new_and_existing() {
    use fandhe_container_plugin_cri::pod_network::PodSubnetPool;
    let pool = PodSubnetPool::new(parent(), 24).expect("pool");
    let first = pool.lease("a").expect("a");
    assert!(first.newly_allocated);
    assert_eq!(
        first.subnet.network_address(),
        IpAddr::V4(Ipv4Addr::new(10, 90, 0, 0))
    );
    let again = pool.lease("a").expect("again");
    assert!(!again.newly_allocated);
    assert_eq!(again.subnet, first.subnet);
    assert_eq!(pool.in_use(), 1);
}

/// provider: 同じ sandbox への set_up の再呼び出しが AlreadyExists で失敗しても、稼働中のネットワークの枠を
/// 返さない。次の sandbox には別のサブネットが渡り、tear_down の成功で初めて枠が返る（CRI-2・NET-1）。
#[test]
fn pod_network_provider_duplicate_set_up_keeps_the_subnet_in_use() {
    use fandhe_container_cri::adapter::{PodNetworkProvider, PodNetworkRequest};
    use fandhe_container_cri::runtime::v1::PodSandboxConfig;
    let fake = Fake::default();
    let provider = provider_with(&fake);
    let cfg = PodSandboxConfig::default();
    let other = "b".repeat(64);
    let third = "c".repeat(64);
    provider
        .set_up(&PodNetworkRequest::new(SB, &cfg))
        .expect("first");
    let dup = provider
        .set_up(&PodNetworkRequest::new(SB, &cfg))
        .expect_err("dup");
    assert_eq!(dup.code().as_str(), "ALREADY_EXISTS");
    provider
        .set_up(&PodNetworkRequest::new(&other, &cfg))
        .expect("other");
    provider.tear_down(SB).expect("tear down");
    provider
        .set_up(&PodNetworkRequest::new(&third, &cfg))
        .expect("third");
    let creates: Vec<String> = fake
        .calls()
        .into_iter()
        .filter(|c| c.starts_with("create_network"))
        .collect();
    assert_eq!(
        creates,
        vec![
            // 二重作成は registry が backend の前で拒否するため backend の呼び出しは 1 回だけ。
            format!("create_network {SB} 10.90.0.1/24"),
            format!("create_network {other} 10.90.1.1/24"),
            // SB の tear_down で返った枠が再利用される。
            format!("create_network {third} 10.90.0.1/24"),
        ]
    );
}

/// CRI-2・SEC-1・NET-1: IP 拒否後の巻き戻し（delete_network）自体が失敗したら Internal で、枠は返さない。
#[test]
fn cri_2_net_1_netsetup_rejected_attach_ip_rollback_failure_keeps_lease() {
    use fandhe_container_cri::adapter::{PodNetworkProvider, PodNetworkRequest};
    use fandhe_container_cri::error::CriErrorCode;
    use fandhe_container_cri::runtime::v1::PodSandboxConfig;
    let fake = Fake::default();
    {
        let mut s = fake.0.lock().expect("lock");
        s.attach_address = Some(ip_prefix(127, 0, 0, 2, 8));
        s.fail_delete = 1;
    }
    let provider = provider_with(&fake);
    let cfg = PodSandboxConfig::default();
    let e = provider
        .set_up(&PodNetworkRequest::new(SB, &cfg))
        .expect_err("rejected");
    assert_eq!(e.code(), CriErrorCode::Internal);
    // 枠が返っていなければ、別 sandbox は SB と同じ 10.90.0.1/24 を受ける。保持されていれば次の枠になる。
    let other = "b".repeat(64);
    fake.0.lock().expect("lock").attach_address = None;
    provider
        .set_up(&PodNetworkRequest::new(&other, &cfg))
        .expect("other");
    assert!(
        fake.calls()
            .contains(&format!("create_network {other} 10.90.1.1/24"))
    );
}

/// `create_network` で指定の名前だけ止める NetworkPlugin（他は内側へ委譲）。並行試験用。
struct GatedNetwork {
    inner: NetsetupNetwork<Fake>,
    gated: String,
    entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl NetworkPlugin for GatedNetwork {
    fn create_network(
        &self,
        req: &CreateNetworkRequest,
    ) -> Result<fandhe_container_core::traits::NetworkStatus, TraitError> {
        if req.name().as_str() == self.gated {
            if let Some(tx) = self.entered.lock().expect("lock").take() {
                tx.send(()).expect("entered");
            }
            if let Some(rx) = self.release.lock().expect("lock").take() {
                rx.recv_timeout(std::time::Duration::from_secs(20))
                    .expect("release");
            }
        }
        self.inner.create_network(req)
    }
    fn create_netns(
        &self,
        req: &CreateNetnsRequest,
    ) -> Result<fandhe_container_core::traits::NetnsStatus, TraitError> {
        self.inner.create_netns(req)
    }
    fn attach(
        &self,
        req: &AttachRequest,
    ) -> Result<fandhe_container_core::traits::AttachResponse, TraitError> {
        self.inner.attach(req)
    }
    fn publish_port(
        &self,
        req: &PublishPortRequest,
    ) -> Result<fandhe_container_core::traits::PortMapping, TraitError> {
        self.inner.publish_port(req)
    }
    fn unpublish_port(
        &self,
        req: &UnpublishPortRequest,
    ) -> Result<fandhe_container_core::traits::UnpublishPortResponse, TraitError> {
        self.inner.unpublish_port(req)
    }
    fn detach(
        &self,
        req: &DetachRequest,
    ) -> Result<fandhe_container_core::traits::DetachResponse, TraitError> {
        self.inner.detach(req)
    }
    fn delete_network(
        &self,
        req: &DeleteNetworkRequest,
    ) -> Result<fandhe_container_core::traits::DeleteNetworkResponse, TraitError> {
        self.inner.delete_network(req)
    }
}

/// provider: 同じ sandbox の set_up 実行中の tear_down・set_up は FAILED_PRECONDITION で拒否し
/// （delete_network と枠の返却の間に作り直されて稼働中の枠を返すのを防ぐ）、別の sandbox は並行できる（NET-1）。
#[test]
fn pod_network_provider_serializes_operations_on_the_same_sandbox() {
    use fandhe_container_cri::adapter::{PodNetworkProvider, PodNetworkRequest};
    use fandhe_container_cri::runtime::v1::PodSandboxConfig;
    use fandhe_container_plugin_cri::pod_network::{NetsetupPodNetwork, PodSubnetPool};
    let fake = Fake::default();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let net: Arc<dyn NetworkPlugin> = Arc::new(GatedNetwork {
        inner: NetsetupNetwork::new(fake.clone()),
        gated: SB.to_owned(),
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(Some(release_rx)),
    });
    let provider = Arc::new(NetsetupPodNetwork::new(
        net,
        std::path::PathBuf::from("/state/.netns"),
        PodSubnetPool::new(parent(), 24).expect("pool"),
    ));
    let worker = {
        let provider = Arc::clone(&provider);
        std::thread::spawn(move || {
            let cfg = PodSandboxConfig::default();
            provider.set_up(&PodNetworkRequest::new(SB, &cfg))
        })
    };
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("set_up entered create_network");
    let cfg = PodSandboxConfig::default();
    let busy = provider.tear_down(SB).expect_err("busy tear_down");
    assert_eq!(busy.code().as_str(), "FAILED_PRECONDITION");
    let busy = provider
        .set_up(&PodNetworkRequest::new(SB, &cfg))
        .expect_err("busy set_up");
    assert_eq!(busy.code().as_str(), "FAILED_PRECONDITION");
    // 別の sandbox は止まらない。
    let other = "d".repeat(64);
    provider
        .set_up(&PodNetworkRequest::new(&other, &cfg))
        .expect("other");
    release_tx.send(()).expect("release");
    worker.join().expect("join").expect("set up");
    // 完了後は印が外れて tear_down できる。
    provider.tear_down(SB).expect("tear down");
    assert_eq!(
        fake.calls()
            .into_iter()
            .filter(|c| c.starts_with("delete_network"))
            .collect::<Vec<_>>(),
        vec![format!("delete_network {SB} [{SB}]")]
    );
}

fn pod_publish(
    host_port: i32,
    host_ip: &str,
) -> fandhe_container_cri::port_mapping::PodPortPublish {
    use fandhe_container_cri::runtime::v1::PortMapping;
    fandhe_container_cri::port_mapping::parse_port_mappings(&[PortMapping {
        protocol: 0,
        container_port: 80,
        host_port,
        host_ip: host_ip.into(),
    }])
    .expect("valid")
    .remove(0)
}

/// CRI-2・NET-4（#2676）: 呼び出し順は create_network → create_netns → attach → publish_port（公開指定ごと）。
#[test]
fn set_up_sandbox_publishes_ports_after_attach() {
    let (net, fake) = plugin();
    let ports = [
        pod_publish(8080, "192.0.2.10"),
        pod_publish(8081, "192.0.2.10"),
    ];
    pod_network::set_up_sandbox(&net, SB, subnet(), &ports).expect("set up");
    assert_eq!(
        fake.calls(),
        vec![
            format!("create_network {SB} 10.89.0.1/24"),
            format!("attach {SB} {SB}"),
            format!("publish_port {SB} {SB} 192.0.2.10:8080->80"),
            format!("publish_port {SB} {SB} 192.0.2.10:8081->80"),
        ]
    );
}

/// 2 件目の公開が失敗したら、公開済みの 1 件を個別に解除してから delete_network で戻す
/// （attach 済みの detach は呼ばない。NET-3・CRI-2・#2904）。
#[test]
fn cri2_set_up_sandbox_unpublishes_then_deletes_network_when_publish_fails() {
    let (net, fake) = plugin();
    fake.0.lock().expect("lock").fail_publish_port = 8081;
    let ports = [
        pod_publish(8080, "192.0.2.10"),
        pod_publish(8081, "192.0.2.10"),
    ];
    let f = pod_network::set_up_sandbox(&net, SB, subnet(), &ports).expect_err("fail");
    assert!(f.rolled_back);
    assert_eq!(f.error.message(), "publish failed");
    let calls = fake.calls();
    assert_eq!(
        calls[calls.len() - 4..],
        [
            format!("publish_port {SB} {SB} 192.0.2.10:8080->80"),
            format!("publish_port {SB} {SB} 192.0.2.10:8081->80"),
            format!("unpublish_port {SB} {SB} 192.0.2.10:8080->80"),
            format!("delete_network {SB} [{SB}]"),
        ]
    );
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.starts_with("delete_network"))
            .count(),
        1
    );
    // detach（netns の解放）は呼ばれていない。
    assert_eq!(fake.netns_calls(), vec![format!("create_netns {SB}")]);
    // 記録が残らないので、同じ sandbox を作り直せる。
    fake.0.lock().expect("lock").fail_publish_port = 0;
    pod_network::set_up_sandbox(&net, SB, subnet(), &ports).expect("retry");
}

/// 巻き戻しの delete_network も失敗したら rolled_back は偽で、Internal に両方の失敗を載せる。
#[test]
fn set_up_sandbox_publish_rollback_failure_is_not_rolled_back() {
    let (net, fake) = plugin();
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_publish_port = 8080;
        s.fail_delete = 1;
    }
    let ports = [pod_publish(8080, "192.0.2.10")];
    let f = pod_network::set_up_sandbox(&net, SB, subnet(), &ports).expect_err("fail");
    assert!(!f.rolled_back);
    assert_eq!(f.error.code(), ErrorCode::Internal);
    assert!(f.error.message().contains("rollback delete_network failed"));
}

/// 個別解除が失敗しても、残りの解除と delete_network を続け、rolled_back は偽。
#[test]
fn cri2_set_up_sandbox_unpublish_failure_still_deletes_network() {
    let (net, fake) = plugin();
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_publish_port = 8082;
        s.fail_unpublish_port = 8080;
    }
    let ports = [
        pod_publish(8080, "192.0.2.10"),
        pod_publish(8081, "192.0.2.10"),
        pod_publish(8082, "192.0.2.10"),
    ];
    let f = pod_network::set_up_sandbox(&net, SB, subnet(), &ports).expect_err("fail");
    assert!(!f.rolled_back);
    assert_eq!(f.error.code(), ErrorCode::Internal);
    assert!(f.error.message().contains("publish failed"), "{}", f.error);
    assert!(
        f.error.message().contains("rollback unpublish_port failed"),
        "{}",
        f.error
    );
    let calls = fake.calls();
    assert_eq!(
        calls[calls.len() - 3..],
        [
            format!("unpublish_port {SB} {SB} 192.0.2.10:8081->80"),
            format!("unpublish_port {SB} {SB} 192.0.2.10:8080->80"),
            format!("delete_network {SB} [{SB}]"),
        ]
    );
}

/// attach の失敗では公開が無いので個別解除を呼ばず、detach → delete_network の順のまま。
#[test]
fn cri2_set_up_sandbox_attach_failure_never_unpublishes() {
    let (net, fake) = plugin();
    fake.0.lock().expect("lock").fail_attach = true;
    let ports = [pod_publish(8080, "192.0.2.10")];
    let f = pod_network::set_up_sandbox(&net, SB, subnet(), &ports).expect_err("fail");
    assert!(f.rolled_back);
    let calls = fake.calls();
    assert!(!calls.iter().any(|c| c.starts_with("unpublish_port")));
    assert!(!calls.iter().any(|c| c.starts_with("publish_port")));
    assert_eq!(
        fake.netns_calls(),
        vec![format!("create_netns {SB}"), format!("release_netns {SB}")]
    );
    assert_eq!(calls.last().unwrap(), &format!("delete_network {SB} []"));
}

/// 個別解除できた受け口は、delete_network が失敗しても記録から外れ、別ネットワークで再公開できる。
#[test]
fn cri2_set_up_sandbox_unpublished_ports_are_republishable_after_failed_delete() {
    let (net, fake) = plugin();
    {
        let mut s = fake.0.lock().expect("lock");
        s.fail_publish_port = 8081;
        s.fail_delete = 1;
    }
    let ports = [
        pod_publish(8080, "192.0.2.10"),
        pod_publish(8081, "192.0.2.10"),
    ];
    let f = pod_network::set_up_sandbox(&net, SB, subnet(), &ports).expect_err("fail");
    assert!(!f.rolled_back);
    attached(&net, "other", "c9");
    net.publish_port(&publish_req("other", "c9", 8080, ip4()))
        .expect("8080 was released individually");
}

// ---- #4384: attach の割り当て IP の報告（CRI-2・NET-3）----

fn ip_prefix(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
    IpPrefix::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), len).expect("prefix")
}

fn cri_service_with(
    provider: fandhe_container_plugin_cri::pod_network::NetsetupPodNetwork,
) -> fandhe_container_cri::runtime_service::CriRuntimeService {
    fandhe_container_cri::runtime_service::CriRuntimeService::new()
        .with_pod_network(Arc::new(provider))
}

async fn run_sandbox(
    svc: &fandhe_container_cri::runtime_service::CriRuntimeService,
) -> Result<String, tonic::Status> {
    use fandhe_container_cri::runtime::v1::{
        self as v1, PodSandboxConfig, PodSandboxMetadata, runtime_service_server::RuntimeService,
    };
    RuntimeService::run_pod_sandbox(
        svc,
        tonic::Request::new(v1::RunPodSandboxRequest {
            config: Some(PodSandboxConfig {
                metadata: Some(PodSandboxMetadata {
                    name: "pod".into(),
                    uid: "uid-1".into(),
                    namespace: "ns".into(),
                    attempt: 0,
                }),
                ..Default::default()
            }),
            runtime_handler: String::new(),
        }),
    )
    .await
    .map(|r| r.into_inner().pod_sandbox_id)
}

async fn status_network(
    svc: &fandhe_container_cri::runtime_service::CriRuntimeService,
    id: &str,
) -> Option<fandhe_container_cri::runtime::v1::PodSandboxNetworkStatus> {
    use fandhe_container_cri::runtime::v1::{self as v1, runtime_service_server::RuntimeService};
    svc.pod_sandbox_status(tonic::Request::new(v1::PodSandboxStatusRequest {
        pod_sandbox_id: id.to_owned(),
        verbose: false,
    }))
    .await
    .expect("status")
    .into_inner()
    .status
    .expect("status body")
    .network
}

/// CRI-2・NET-3: attach が割り当てたアドレスが `PodSandboxStatus.network.ip` に出る（リースの 10.90.0.x ではなく
/// plugin が返した値）。
#[tokio::test]
async fn cri_2_net_3_status_reports_netsetup_attach_ip() {
    use fandhe_container_cri::runtime::v1::{self as v1, runtime_service_server::RuntimeService};
    let fake = Fake::default();
    fake.0.lock().expect("lock").attach_address = Some(ip_prefix(10, 90, 0, 7, 24));
    let svc = cri_service_with(provider_with(&fake));
    let id = run_sandbox(&svc).await.expect("run");
    let net = status_network(&svc, &id).await.expect("network");
    assert_eq!(net.ip, "10.90.0.7");
    assert!(net.additional_ips.is_empty());
    RuntimeService::stop_pod_sandbox(
        &svc,
        tonic::Request::new(v1::StopPodSandboxRequest {
            pod_sandbox_id: id.clone(),
        }),
    )
    .await
    .expect("stop");
    assert_eq!(status_network(&svc, &id).await, None);
}

/// attach の応答が別のコンテナのものなら IP を報告せず、network は空のまま（推測しない）。
struct OtherContainerAttach(NetsetupNetwork<Fake>);

impl NetworkPlugin for OtherContainerAttach {
    fn create_network(
        &self,
        r: &CreateNetworkRequest,
    ) -> Result<fandhe_container_core::traits::NetworkStatus, TraitError> {
        self.0.create_network(r)
    }
    fn create_netns(
        &self,
        r: &CreateNetnsRequest,
    ) -> Result<fandhe_container_core::traits::NetnsStatus, TraitError> {
        self.0.create_netns(r)
    }
    fn attach(
        &self,
        r: &AttachRequest,
    ) -> Result<fandhe_container_core::traits::AttachResponse, TraitError> {
        let real = self.0.attach(r)?;
        Ok(fandhe_container_core::traits::AttachResponse::new(
            real.network().clone(),
            cid(&"e".repeat(64)),
            real.address(),
            real.gateway(),
        ))
    }
    fn publish_port(
        &self,
        r: &PublishPortRequest,
    ) -> Result<fandhe_container_core::traits::PortMapping, TraitError> {
        self.0.publish_port(r)
    }
    fn unpublish_port(
        &self,
        r: &UnpublishPortRequest,
    ) -> Result<fandhe_container_core::traits::UnpublishPortResponse, TraitError> {
        self.0.unpublish_port(r)
    }
    fn detach(
        &self,
        r: &DetachRequest,
    ) -> Result<fandhe_container_core::traits::DetachResponse, TraitError> {
        self.0.detach(r)
    }
    fn delete_network(
        &self,
        r: &DeleteNetworkRequest,
    ) -> Result<fandhe_container_core::traits::DeleteNetworkResponse, TraitError> {
        self.0.delete_network(r)
    }
}

/// CRI-2・NET-3: この sandbox の応答と確認できない attach の IP は報告しない。
#[tokio::test]
async fn cri_2_net_3_status_network_empty_when_attach_reports_other_container() {
    use fandhe_container_cri::adapter::{PodNetworkProvider, PodNetworkRequest};
    use fandhe_container_cri::runtime::v1::PodSandboxConfig;
    use fandhe_container_plugin_cri::pod_network::{NetsetupPodNetwork, PodSubnetPool};
    let make = || {
        let net: Arc<dyn NetworkPlugin> =
            Arc::new(OtherContainerAttach(NetsetupNetwork::new(Fake::default())));
        NetsetupPodNetwork::new(
            net,
            std::path::PathBuf::from("/state/.netns"),
            PodSubnetPool::new(parent(), 24).expect("pool"),
        )
    };
    let cfg = PodSandboxConfig::default();
    let netns = make()
        .set_up(&PodNetworkRequest::new(SB, &cfg))
        .expect("set up");
    assert_eq!(netns.ip(), None);
    assert!(netns.additional_ips().is_empty());
    let svc = cri_service_with(make());
    let id = run_sandbox(&svc).await.expect("run");
    assert_eq!(status_network(&svc, &id).await, None);
}

/// CRI-2・SEC-1: cri が拒否する IP（loopback）は INTERNAL で失敗し、delete_network で戻して枠も返す。
#[test]
fn cri_2_sec_1_netsetup_rejected_attach_ip_fails_and_rolls_back() {
    use fandhe_container_cri::adapter::{PodNetworkProvider, PodNetworkRequest};
    use fandhe_container_cri::error::CriErrorCode;
    use fandhe_container_cri::runtime::v1::PodSandboxConfig;
    let fake = Fake::default();
    fake.0.lock().expect("lock").attach_address = Some(ip_prefix(127, 0, 0, 2, 8));
    let provider = provider_with(&fake);
    let cfg = PodSandboxConfig::default();
    let e = provider
        .set_up(&PodNetworkRequest::new(SB, &cfg))
        .expect_err("rejected");
    assert_eq!(e.code(), CriErrorCode::Internal);
    assert_eq!(
        fake.calls().last().unwrap(),
        &format!("delete_network {SB} [{SB}]")
    );
    fake.0.lock().expect("lock").attach_address = None;
    provider
        .set_up(&PodNetworkRequest::new(SB, &cfg))
        .expect("retry");
    let creates: Vec<String> = fake
        .calls()
        .into_iter()
        .filter(|c| c.starts_with("create_network"))
        .collect();
    assert_eq!(
        creates,
        vec![
            format!("create_network {SB} 10.90.0.1/24"),
            format!("create_network {SB} 10.90.0.1/24"),
        ]
    );
}

/// ERR-1・REPAIR-1・#4682: netsetup の `net_error_to_trait` は、全 `NetErrorCode` で supervisor の写像と code・message が一致する。
/// plugin-net は supervisor に依存しないため、両方に依存する本 crate で照合する。
#[test]
fn err1_net_error_to_trait_matches_supervisor_mapping() {
    use fandhe_container_net::error::{NetError, NetErrorCode};
    for code in NetErrorCode::ALL {
        let e = NetError::new(code, "fixed message");
        let actual = fandhe_container_plugin_cri::netsetup::net_error_to_trait(&e);
        let expected = fandhe_container_supervisor::net_error::net_error_to_trait_keeping_code(&e);
        assert_eq!(actual.code(), expected.code(), "{code:?}");
        assert_eq!(actual.message(), expected.message(), "{code:?}");
    }
}

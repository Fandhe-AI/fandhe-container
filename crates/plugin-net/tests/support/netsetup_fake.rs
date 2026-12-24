//! カーネルを触らない偽の `NetsetupBackend` と、`NetsetupNetwork` の試験の共有補助（NET-1・PLUG-1・REPAIR-1・REPAIR-12）。
//!
//! 取り込み方: plugin-net の結合試験は `#[path = "support/netsetup_fake.rs"]`、plugin-cri の `tests/pod_network.rs` は
//! `#[path = "../../plugin-net/tests/support/netsetup_fake.rs"]` で取り込む。複製しない。plugin-cri・cri には依存しない。

use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU16;
use std::sync::{Arc, Mutex};

use fandhe_container_core::traits::{
    AttachRequest, AttachResponse, ContainerId, CreateNetnsRequest, CreateNetworkRequest,
    DetachRequest, ErrorCode, IpCidr, NetworkName, NetworkPlugin, NetworkStatus, Protocol,
    PublishPortRequest, TraitError,
};
use fandhe_container_net::netlink_route::IpPrefix;
use fandhe_container_net::network::{EndpointId, NetworkName as NetName, PortPublish};
use fandhe_container_plugin_net::netsetup::{
    AttachFailure, AttachOutcome, CreateFailure, DeleteFailure, DetachFailure, NetsetupBackend,
    NetsetupContainer, NetsetupNetwork, PublishFailure,
};

#[derive(Debug)]
pub struct FakeContainer(pub String);

impl NetsetupContainer for FakeContainer {
    fn endpoint_id(&self) -> &str {
        &self.0
    }
}

/// `Fake::detach` の次の呼び出しの結果（1 回で `None` に戻る）。
#[derive(Default, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub enum DetachFail {
    #[default]
    None,
    /// 何も変えずに失敗し、ハンドルを返す。
    Retry,
    /// 取り残し 1 件と請求書つきで失敗する。
    Leftover,
    /// 取り残しも請求書も無いのに失敗する。
    Silent,
}

#[derive(Default)]
pub struct Script {
    /// 次の `detach` の結果。
    pub detach_fail: DetachFail,
    pub calls: Vec<String>,
    pub fail_create: bool,
    /// create 失敗時に取り残す資源の件数。
    pub create_leftover: usize,
    /// encode_claim を永続化しない（None）にするか。
    pub no_encode: bool,
    /// 次の reclaim_failed_create を成功させるか。
    pub reclaim_ok: bool,
    /// create 失敗時に回収用の請求書を出さない（所有を証明できない取り残し）か。
    pub no_claim: bool,
    pub fail_attach: bool,
    /// attach 失敗時に巻き戻しで取り残す資源の件数。
    pub attach_leftover: usize,
    /// attach 失敗時にバックエンドが準備済み netns を保持している印を立てるか。
    pub attach_retained: bool,
    /// attach の取り残しに回収用の請求書を付けるか（所有を証明できる取り残し）。
    pub attach_claim: bool,
    /// attach の請求書を永続化しない（None）にするか。
    pub no_attach_encode: bool,
    /// 次の reclaim_failed_attach を成功させるか。
    pub reclaim_attach_ok: bool,
    /// attach の請求書に quarantine（プロセス内の保持）が含まれる模型にするか。
    pub attach_quarantine: bool,
    /// 次の delete_network を失敗させ、渡されたハンドルを全部 retry に返す回数。
    pub fail_delete: u32,
    /// netns の事前作成・解放の呼び出し列（`calls` とは別に持ち、既存の期待列を変えない）。
    pub netns_calls: Vec<String>,
    /// create_netns を失敗させるか。
    pub fail_create_netns: bool,
    /// create_netns の失敗時に取り残す pin の件数。
    pub create_netns_leftover: usize,
    /// create_netns の失敗でバックエンドがハンドルを保持している印を立てるか。
    pub create_netns_retained: bool,
    /// 次の release_netns を失敗させる回数。
    pub fail_release: u32,
    /// このホストポートの publish_port を失敗させる（0 は失敗させない）。
    pub fail_publish_port: u16,
    /// 失敗させる publish_port の結果を不明（DNAT ルールが入った可能性）にするか。
    pub publish_unknown: bool,
    /// このホストポートの unpublish_port を失敗させる（0 は失敗させない）。
    pub fail_unpublish_port: u16,
    /// 失敗させる unpublish_port の結果を不明（ルールが残った可能性）にするか。
    pub unpublish_unknown: bool,
    /// `attach` が返すアドレス（`None` なら 10.89.0.2/24）。CRI-2・NET-3・#4384。
    pub attach_address: Option<IpPrefix>,
}

#[derive(Clone, Default)]
pub struct Fake(pub Arc<Mutex<Script>>);

impl Fake {
    pub fn calls(&self) -> Vec<String> {
        self.0.lock().expect("lock").calls.clone()
    }
    pub fn netns_calls(&self) -> Vec<String> {
        self.0.lock().expect("lock").netns_calls.clone()
    }
}

impl NetsetupBackend for Fake {
    type Network = String;
    type Container = FakeContainer;
    type FailedCreate = String;
    /// (ネットワーク名, endpoint)。
    type FailedAttach = (String, String);

    fn create_network(
        &self,
        name: &NetName,
        gateway: IpPrefix,
    ) -> Result<String, CreateFailure<String>> {
        let mut s = self.0.lock().expect("lock");
        s.calls.push(format!(
            "create_network {} {}/{}",
            name.as_str(),
            gateway.addr(),
            gateway.prefix_len()
        ));
        if s.fail_create {
            return Err(CreateFailure {
                error: TraitError::new(ErrorCode::Internal, "create failed"),
                leftover: s.create_leftover,
                reclaim: (!s.no_claim).then(|| format!("claim-{}", name.as_str())),
            });
        }
        Ok(name.as_str().to_owned())
    }

    fn encode_claim(&self, claim: &String) -> Option<String> {
        let s = self.0.lock().expect("lock");
        (!s.no_encode).then(|| format!("rec:{claim}"))
    }

    fn decode_claim(&self, name: &NetName, record: &str) -> Result<String, TraitError> {
        let claim = record
            .strip_prefix("rec:")
            .filter(|c| *c == format!("claim-{}", name.as_str()))
            .ok_or_else(|| TraitError::new(ErrorCode::InvalidArgument, "bad record"))?;
        Ok(claim.to_owned())
    }

    fn reclaim_failed_create(&self, name: &NetName, claim: &String) -> Result<(), TraitError> {
        let mut s = self.0.lock().expect("lock");
        s.calls.push(format!("reclaim {} {claim}", name.as_str()));
        if s.reclaim_ok {
            Ok(())
        } else {
            Err(TraitError::new(ErrorCode::Internal, "reclaim failed"))
        }
    }

    fn create_netns(
        &self,
        _network: &mut String,
        endpoint: &EndpointId,
    ) -> Result<(), AttachFailure> {
        let mut s = self.0.lock().expect("lock");
        s.netns_calls
            .push(format!("create_netns {}", endpoint.as_str()));
        if s.fail_create_netns {
            return Err(AttachFailure {
                error: TraitError::new(ErrorCode::Internal, "create_netns failed"),
                leftover: s.create_netns_leftover,
                netns_retained: s.create_netns_retained,
                reclaim: None,
            });
        }
        Ok(())
    }

    fn release_netns(&self, endpoint: &EndpointId) -> Result<(), TraitError> {
        let mut s = self.0.lock().expect("lock");
        s.netns_calls
            .push(format!("release_netns {}", endpoint.as_str()));
        if s.fail_release > 0 {
            s.fail_release -= 1;
            return Err(TraitError::new(ErrorCode::Internal, "release failed"));
        }
        Ok(())
    }

    fn encode_attach_claim(&self, claim: &(String, String)) -> Option<String> {
        let s = self.0.lock().expect("lock");
        (!s.no_attach_encode).then(|| format!("arec:{}:{}", claim.0, claim.1))
    }

    fn decode_attach_claim(
        &self,
        endpoint: &EndpointId,
        record: &str,
    ) -> Result<(NetName, (String, String)), TraitError> {
        let bad = || TraitError::new(ErrorCode::InvalidArgument, "bad record");
        let (net, ep) = record
            .strip_prefix("arec:")
            .and_then(|r| r.split_once(':'))
            .filter(|(_, ep)| *ep == endpoint.as_str())
            .ok_or_else(bad)?;
        let name = NetName::new(net).map_err(|_| bad())?;
        Ok((name, (net.to_owned(), ep.to_owned())))
    }

    fn attach_claim_quarantine_remainder(
        &self,
        claim: &(String, String),
    ) -> Option<(String, String)> {
        let s = self.0.lock().expect("lock");
        s.attach_quarantine.then(|| claim.clone())
    }

    fn reclaim_failed_attach(&self, claim: &(String, String)) -> Result<(), TraitError> {
        let mut s = self.0.lock().expect("lock");
        s.calls
            .push(format!("reclaim_attach {} {}", claim.0, claim.1));
        if s.reclaim_attach_ok {
            Ok(())
        } else {
            Err(TraitError::new(
                ErrorCode::Internal,
                "reclaim attach failed",
            ))
        }
    }

    fn attach(
        &self,
        network: &mut String,
        endpoint: &EndpointId,
    ) -> Result<AttachOutcome<FakeContainer>, AttachFailure<(String, String)>> {
        let mut s = self.0.lock().expect("lock");
        s.calls
            .push(format!("attach {network} {}", endpoint.as_str()));
        if s.fail_attach {
            return Err(AttachFailure {
                error: TraitError::new(ErrorCode::Internal, "attach failed"),
                leftover: s.attach_leftover,
                netns_retained: s.attach_retained,
                reclaim: s
                    .attach_claim
                    .then(|| (network.clone(), endpoint.as_str().to_owned())),
            });
        }
        Ok(AttachOutcome {
            container: FakeContainer(endpoint.as_str().to_owned()),
            address: s.attach_address.unwrap_or_else(|| {
                IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 89, 0, 2)), 24).expect("prefix")
            }),
        })
    }

    fn publish_port(
        &self,
        network: &mut String,
        container: &FakeContainer,
        publish: &PortPublish,
    ) -> Result<(), PublishFailure> {
        let mut s = self.0.lock().expect("lock");
        s.calls.push(format!(
            "publish_port {network} {} {}:{}->{}",
            container.0,
            publish.host_addr(),
            publish.host_port(),
            publish.container_port()
        ));
        if s.fail_publish_port == publish.host_port() {
            return Err(PublishFailure {
                error: TraitError::new(ErrorCode::Internal, "publish failed"),
                rules_unknown: s.publish_unknown,
            });
        }
        Ok(())
    }

    fn unpublish_port(
        &self,
        network: &mut String,
        container: &FakeContainer,
        publish: &PortPublish,
    ) -> Result<(), PublishFailure> {
        let mut s = self.0.lock().expect("lock");
        s.calls.push(format!(
            "unpublish_port {network} {} {}:{}->{}",
            container.0,
            publish.host_addr(),
            publish.host_port(),
            publish.container_port()
        ));
        if s.fail_unpublish_port == publish.host_port() {
            return Err(PublishFailure {
                error: TraitError::new(ErrorCode::Internal, "unpublish failed"),
                rules_unknown: s.unpublish_unknown,
            });
        }
        Ok(())
    }

    fn detach(
        &self,
        network: &mut String,
        container: FakeContainer,
    ) -> Result<(), DetachFailure<FakeContainer, (String, String)>> {
        let mut s = self.0.lock().expect("lock");
        s.calls.push(format!("detach {network} {}", container.0));
        let mode = std::mem::take(&mut s.detach_fail);
        let error = TraitError::new(ErrorCode::Internal, "detach failed");
        match mode {
            DetachFail::None => Ok(()),
            DetachFail::Retry => Err(DetachFailure {
                error,
                leftover: 0,
                retry: Some(container),
                reclaim: None,
            }),
            DetachFail::Leftover => Err(DetachFailure {
                error,
                leftover: 1,
                retry: None,
                reclaim: Some((network.clone(), container.0)),
            }),
            DetachFail::Silent => Err(DetachFailure {
                error,
                leftover: 0,
                retry: None,
                reclaim: None,
            }),
        }
    }

    fn delete_network(
        &self,
        network: &mut String,
        containers: Vec<FakeContainer>,
    ) -> Result<(), DeleteFailure<FakeContainer>> {
        let mut s = self.0.lock().expect("lock");
        let mut ids: Vec<&str> = containers.iter().map(|c| c.0.as_str()).collect();
        ids.sort_unstable();
        s.calls
            .push(format!("delete_network {network} [{}]", ids.join(",")));
        if s.fail_delete > 0 {
            s.fail_delete -= 1;
            return Err(DeleteFailure {
                error: TraitError::new(ErrorCode::Internal, "delete failed"),
                retry: containers,
            });
        }
        Ok(())
    }
}

pub fn nname(s: &str) -> NetworkName {
    NetworkName::new(s).expect("network name")
}

pub fn cid(s: &str) -> ContainerId {
    ContainerId::new(s).expect("container id")
}

pub fn subnet() -> IpCidr {
    IpCidr::new(IpAddr::V4(Ipv4Addr::new(10, 89, 0, 0)), 24).expect("subnet")
}

pub fn plugin() -> (NetsetupNetwork<Fake>, Fake) {
    let fake = Fake::default();
    (NetsetupNetwork::new(fake.clone()), fake)
}

pub fn publish_req(
    network: &str,
    container: &str,
    host_port: u16,
    ip: Option<IpAddr>,
) -> PublishPortRequest {
    let req = PublishPortRequest::new(
        nname(network),
        cid(container),
        NonZeroU16::new(host_port).expect("port"),
        NonZeroU16::new(80).expect("port"),
        Protocol::Tcp,
    );
    match ip {
        Some(ip) => req.with_host_ip(ip),
        None => req,
    }
}

pub fn ip4() -> Option<IpAddr> {
    Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
}

/// ネットワークを作る。
pub fn set_up_pod(
    net: &dyn NetworkPlugin,
    name: &NetworkName,
    subnet: IpCidr,
) -> Result<NetworkStatus, TraitError> {
    net.create_network(&CreateNetworkRequest::new(name.clone(), subnet))
}

/// netns を作って接続する。attach が失敗したら detach を 1 回呼び、その結果によらず attach のエラーを返す。
/// 呼び出し順は plugin-cri の `pod_network::set_up_container` と同じ（巻き戻しのエラーの整形はそちらの試験が見る）。
pub fn set_up_container(
    net: &dyn NetworkPlugin,
    name: &NetworkName,
    container: &ContainerId,
) -> Result<AttachResponse, TraitError> {
    net.create_netns(&CreateNetnsRequest::new(name.clone(), container.clone()))?;
    net.attach(&AttachRequest::new(name.clone(), container.clone()))
        .inspect_err(|_| {
            let _ = net.detach(&DetachRequest::new(name.clone(), container.clone()));
        })
}

/// ネットワークを作り、コンテナを 1 件 attach 済みにする。
pub fn attached(net: &NetsetupNetwork<Fake>, network: &str, container: &str) {
    set_up_pod(net, &nname(network), subnet()).expect("pod");
    set_up_container(net, &nname(network), &cid(container)).expect("container");
}

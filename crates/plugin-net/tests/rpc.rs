//! 偽の netsetup を使った RPC の受け口の結合試験（NET-1・PLUG-1・PLUG-12・ERR-1・REPAIR-12・#4723・#4724）。
//!
//! 試験が起動側として bind し、別スレッドが本番で使う部品（`UdsStream::connect`・`serve_typed_until`・
//! `NetworkRpcHandler`・`NetsetupNetwork`）で要求を処理する。待ちはすべて期限つき（REPAIR-5）。権限は要らない。
#![cfg(unix)]

#[path = "../../core/tests/support/reap.rs"]
mod reap;
mod support;

use std::io::Write as _;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use fandhe_container_core::observability::{LatencySummary, OpRecorder, OpStats};
use fandhe_container_core::oci_runtime::NetnsJoinTarget;
use fandhe_container_core::traits::{
    AttachRequest, AttachResponse, AttachedNetns, CreateNetnsRequest, CreateNetworkRequest,
    DeleteNetworkRequest, DeleteNetworkResponse, DetachRequest, DetachResponse, ErrorCode,
    NetnsName, NetnsStatus, NetworkPlugin, NetworkStatus, PortMapping, PublishPortRequest,
    TraitError,
};
use fandhe_container_net::netlink_route::IpPrefix;
use fandhe_container_net::network::{
    EndpointId, NetworkName as NetName, PortProtocol, PortPublish,
};
use fandhe_container_plugin::frame_loop::{LoopExit, serve_typed_until};
use fandhe_container_plugin::{
    JsonLinesPeerAuthObserver, NetworkAttachedBody, NetworkBody, NetworkMemberBody,
    NetworkNameBody, NetworkNetnsBody, NetworkPublishBody, NetworkRequest, NetworkResponse,
    NetworkRpcNetnsPath, NetworkRpcPortProtocol, PluginError, PluginErrorCode, RuntimeId,
    UdsStream,
};
use fandhe_container_plugin_net::netsetup::{
    AttachFailure, AttachOutcome, CreateFailure, DeleteFailure, DetachFailure, NetsetupBackend,
    NetsetupContainer, NetsetupNetwork,
};
use fandhe_container_plugin_net::rpc::{NetworkRpcHandler, RpcNetwork};
use support::{
    Host, assert_disconnected, attach, attach_container, attach_publishing, call, cidr, create,
    delete, detach, name, publish_tcp,
};

type Calls = Arc<Mutex<Vec<String>>>;

/// 呼び出しを記録するだけの netsetup。名前が `denied` の作成だけ失敗する。
struct Fake(Calls);

impl Fake {
    fn push(&self, call: String) {
        self.0.lock().expect("lock").push(call);
    }
}

struct Container(EndpointId);

impl NetsetupContainer for Container {
    fn endpoint_id(&self) -> &str {
        self.0.as_str()
    }
}

impl NetsetupBackend for Fake {
    type Network = String;
    type Container = Container;
    type FailedCreate = ();
    type FailedAttach = ();

    fn create_network(
        &self,
        name: &NetName,
        gateway: IpPrefix,
    ) -> Result<String, CreateFailure<()>> {
        let name = name.as_str();
        self.push(format!(
            "create {name} {}/{}",
            gateway.addr(),
            gateway.prefix_len()
        ));
        if name == "denied" {
            return Err(CreateFailure {
                error: TraitError::new(ErrorCode::PermissionDenied, "create failed"),
                leftover: 0,
                reclaim: None,
            });
        }
        Ok(name.to_owned())
    }

    fn attach(
        &self,
        network: &mut String,
        endpoint: &EndpointId,
    ) -> Result<AttachOutcome<Container>, AttachFailure<()>> {
        self.push(format!("attach {network} {}", endpoint.as_str()));
        Ok(AttachOutcome {
            container: Container(endpoint.clone()),
            address: IpPrefix::new("10.89.1.2".parse().expect("addr"), 24).expect("prefix"),
        })
    }

    fn detach(
        &self,
        network: &mut String,
        container: Container,
    ) -> Result<(), DetachFailure<Container, ()>> {
        self.push(format!("detach {network} {}", container.endpoint_id()));
        Ok(())
    }

    fn delete_network(
        &self,
        network: &mut String,
        _containers: Vec<Container>,
    ) -> Result<(), DeleteFailure<Container>> {
        self.push(format!("delete {network}"));
        Ok(())
    }
}

/// 記録つきの実装の代わり。接続は `NetsetupNetwork` の `create_netns` と `attach` を続けて呼んで作る。
struct FakeNetwork(NetsetupNetwork<Fake>, Fake);

impl NetworkPlugin for FakeNetwork {
    fn create_network(&self, req: &CreateNetworkRequest) -> Result<NetworkStatus, TraitError> {
        self.0.create_network(req)
    }

    fn create_netns(&self, _: &CreateNetnsRequest) -> Result<NetnsStatus, TraitError> {
        panic!("the rpc must not call create_netns");
    }

    fn attach(&self, _: &AttachRequest) -> Result<AttachResponse, TraitError> {
        panic!("the rpc must not call attach");
    }

    fn publish_port(&self, _: &PublishPortRequest) -> Result<PortMapping, TraitError> {
        panic!("the rpc must not call publish_port");
    }

    fn detach(&self, _: &DetachRequest) -> Result<DetachResponse, TraitError> {
        panic!("the rpc must not call detach");
    }

    fn delete_network(
        &self,
        req: &DeleteNetworkRequest,
    ) -> Result<DeleteNetworkResponse, TraitError> {
        self.0.delete_network(req)
    }
}

impl RpcNetwork for FakeNetwork {
    fn attach_member(
        &self,
        req: &AttachRequest,
        publishes: &[PortPublish],
    ) -> Result<AttachResponse, TraitError> {
        if !publishes.is_empty() {
            self.1.push(format!("publish {publishes:?}"));
        }
        if let Some(a) = req.address() {
            let message = format!("address {}/{}", a.addr(), a.prefix_len());
            return Err(TraitError::new(ErrorCode::Unimplemented, message));
        }
        let (network, id) = (req.network().clone(), req.container().clone());
        self.0
            .create_netns(&CreateNetnsRequest::new(network, id.clone()))?;
        let response = self.0.attach(req)?;
        if id.as_str() == "no-netns" {
            return Ok(response);
        }
        let path = format!("/state/@netns/{}", id.as_str()).into();
        let netns = AttachedNetns::new(NetnsName::new(id.as_str())?, path, 4, 4_026_532_008)?;
        Ok(response.with_netns(netns))
    }

    fn detach_member(&self, req: &DetachRequest) -> Result<DetachResponse, TraitError> {
        self.0.detach(req)
    }
}

/// 受け口を別スレッドで動かし、起動側の接続を返す。
struct Server {
    stream: Option<UdsStream>,
    calls: Calls,
    recorder: Arc<OpRecorder>,
    exit: mpsc::Receiver<Result<LoopExit, PluginError>>,
    _host: Host,
}

impl Server {
    fn start() -> Self {
        let host = Host::bind();
        let socket = host.socket();
        let calls = Calls::default();
        let backend = Fake(calls.clone());
        let log = Fake(calls.clone());
        let recorder = Arc::new(OpRecorder::new());
        let shared = recorder.clone();
        let (tx, exit) = mpsc::channel();
        std::thread::spawn(move || {
            let mut handler =
                NetworkRpcHandler::new(FakeNetwork(NetsetupNetwork::new(backend), log), shared);
            let result = UdsStream::connect(
                &socket,
                Duration::from_secs(5),
                &mut JsonLinesPeerAuthObserver::new(),
            )
            .and_then(|mut s| serve_typed_until(&mut s, &mut handler, &AtomicBool::new(false)));
            let _ = tx.send(result);
        });
        Self {
            stream: Some(host.accept()),
            calls,
            recorder,
            exit,
            _host: host,
        }
    }

    fn stream(&mut self) -> &mut UdsStream {
        self.stream.as_mut().expect("stream")
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("lock").clone()
    }

    /// 記録された操作名と（成功, 失敗）の件数。
    fn counts(&self) -> Vec<(String, u64, u64)> {
        let count = |s: &OpStats| (s.name().to_string(), s.success(), s.failure());
        self.recorder.snapshot().iter().map(count).collect()
    }

    /// 記録された操作ごとの所要時間。1 件も測っていない操作があれば失敗する。
    fn latencies(&self) -> Vec<LatencySummary> {
        let latency = |s: &OpStats| *s.latency().expect("latency");
        self.recorder.snapshot().iter().map(latency).collect()
    }

    fn exit(&self) -> Result<LoopExit, PluginError> {
        self.exit
            .recv_timeout(Duration::from_secs(30))
            .expect("loop did not exit within deadline")
    }

    /// 接続を閉じ、受信ループが正常に終わることを確かめる。
    fn close(mut self) {
        self.stream = None;
        assert_eq!(self.exit(), Ok(LoopExit::PeerClosed));
    }
}

/// NET-1・ERR-1・REPAIR-4: 1 接続の中の create → delete の往復。応答・呼び出しの順序・エラーのコードと文言・計測の件数を
/// 具体値で照合する（計測の名前は固定の語彙だけで、要求の値を含まない）。
#[test]
fn net1_4723_create_delete_roundtrip_with_fake_netsetup() {
    let mut server = Server::start();
    let created = || {
        Ok(NetworkResponse::NetworkCreated(NetworkBody {
            name: name("web"),
            subnet: cidr("10.89.1.0", 24),
        }))
    };
    let deleted = || {
        Ok(NetworkResponse::NetworkDeleted(NetworkNameBody {
            name: name("web"),
        }))
    };
    let s = server.stream();
    assert_eq!(call(s, 1, NetworkRequest::Ping), Ok(NetworkResponse::Pong));
    assert_eq!(call(s, 2, create("web", "10.89.1.0", 24)), created());
    let error = call(s, 3, create("web", "10.89.2.0", 24)).expect_err("duplicate");
    assert_eq!(error.0, PluginErrorCode::AlreadyExists, "{error:?}");
    assert_eq!(call(s, 4, delete("web")), deleted());
    let error = call(s, 5, delete("web")).expect_err("deleted");
    assert_eq!(error.0, PluginErrorCode::NotFound, "{error:?}");
    assert_eq!(
        call(s, 6, create("denied", "10.89.3.0", 24)),
        Err((PluginErrorCode::PermissionDenied, "create failed".into()))
    );
    // 失敗のあとも同じ接続で続けられ、消した名前は作り直せる。
    assert_eq!(call(s, 7, create("web", "10.89.1.0", 24)), created());
    assert_eq!(
        server.calls(),
        [
            "create web 10.89.1.1/24",
            "delete web",
            "create denied 10.89.3.1/24",
            "create web 10.89.1.1/24",
        ]
    );
    let expected = [
        ("net.rpc.create_network", 2, 2),
        ("net.rpc.create_network.ALREADY_EXISTS", 0, 1),
        ("net.rpc.create_network.PERMISSION_DENIED", 0, 1),
        ("net.rpc.delete_network", 1, 1),
        ("net.rpc.delete_network.NOT_FOUND", 0, 1),
        ("net.rpc.ping", 1, 0),
    ];
    assert_eq!(server.counts(), expected.map(|(n, s, f)| (n.into(), s, f)));
    server.close();
}

/// NET-1・ERR-1・REPAIR-4・#4724: create → attach → detach → delete の往復。応答の全欄・呼び出しの順序・計測の件数を
/// 具体値で照合する。二重の attach は `ALREADY_EXISTS`、二重の detach は `NOT_FOUND` で、どちらも netsetup を呼ばない。
#[test]
fn net1_4724_attach_detach_roundtrip_with_fake_netsetup() {
    let mut server = Server::start();
    let s = server.stream();
    let code = |r: Result<NetworkResponse, (PluginErrorCode, String)>| r.expect_err("error").0;
    // 未作成のネットワークでは、接続も切り離しも断る。
    assert_eq!(code(call(s, 1, attach("web"))), PluginErrorCode::NotFound);
    assert_eq!(code(call(s, 2, detach("web"))), PluginErrorCode::NotFound);
    // 失敗 1 件は、操作の行とエラーコードの行に同じ所要時間で載る（attach・detach の順に 2 行ずつ）。
    let latencies = server.latencies();
    assert_eq!(latencies.len(), 4);
    assert_eq!(latencies[0], latencies[1]);
    assert_eq!(latencies[2], latencies[3]);
    let s = server.stream();
    call(s, 3, create("web", "10.89.1.0", 24)).expect("create");
    let attached = || {
        Ok(NetworkResponse::Attached(NetworkAttachedBody {
            network: name("web"),
            container: RuntimeId::new("c1").expect("id"),
            address: cidr("10.89.1.2", 24),
            gateway: Some("10.89.1.1".parse().expect("addr")),
            netns: NetworkNetnsBody {
                name: name("c1"),
                path: NetworkRpcNetnsPath::new("/state/@netns/c1").expect("path"),
                dev: 4,
                ino: 4_026_532_008,
            },
        }))
    };
    let detached = || {
        Ok(NetworkResponse::Detached(NetworkMemberBody {
            network: name("web"),
            container: RuntimeId::new("c1").expect("id"),
        }))
    };
    assert_eq!(call(s, 4, attach("web")), attached());
    assert_eq!(
        code(call(s, 5, attach("web"))),
        PluginErrorCode::AlreadyExists
    );
    assert_eq!(call(s, 6, detach("web")), detached());
    assert_eq!(code(call(s, 7, detach("web"))), PluginErrorCode::NotFound);
    // 切り離した後は接続し直せる。
    assert_eq!(call(s, 8, attach("web")), attached());
    assert_eq!(call(s, 9, detach("web")), detached());
    call(s, 10, delete("web")).expect("delete");
    assert_eq!(
        server.calls(),
        [
            "create web 10.89.1.1/24",
            "attach web c1",
            "detach web c1",
            "attach web c1",
            "detach web c1",
            "delete web",
        ]
    );
    let expected = [
        ("net.rpc.attach", 2, 2),
        ("net.rpc.attach.ALREADY_EXISTS", 0, 1),
        ("net.rpc.attach.NOT_FOUND", 0, 1),
        ("net.rpc.create_network", 1, 0),
        ("net.rpc.delete_network", 1, 0),
        ("net.rpc.detach", 2, 2),
        ("net.rpc.detach.NOT_FOUND", 0, 2),
    ];
    assert_eq!(server.counts(), expected.map(|(n, s, f)| (n.into(), s, f)));
    assert_eq!(server.latencies().len(), expected.len());
    server.close();
}

/// NET-1・ERR-1・REPAIR-4・#4724: 固定アドレスは値を変えずに実装へ渡り、実装の失敗はコードと文言のまま返る。netns を載せない成功は
/// `INTERNAL` にして、参加先の分からない接続を成功と見せない。
#[test]
fn net1_4724_attach_passes_the_address_and_rejects_a_missing_netns() {
    let mut server = Server::start();
    let s = server.stream();
    call(s, 1, create("web", "10.89.1.0", 24)).expect("create");
    let mut request = attach("web");
    if let NetworkRequest::Attach(body) = &mut request {
        body.address = Some(cidr("10.89.1.9", 24));
    }
    assert_eq!(
        call(s, 2, request),
        Err((
            PluginErrorCode::Unimplemented,
            "address 10.89.1.9/24".into()
        ))
    );
    let latencies = server.latencies();
    assert_eq!(latencies.len(), 3);
    assert_eq!(latencies[0], latencies[1]);
    let s = server.stream();
    assert_eq!(
        call(s, 3, attach_container("web", "no-netns")),
        Err((PluginErrorCode::Internal, "invalid network status".into()))
    );
    let expected = [
        ("net.rpc.attach", 0, 2),
        ("net.rpc.attach.INTERNAL", 0, 1),
        ("net.rpc.attach.UNIMPLEMENTED", 0, 1),
        ("net.rpc.create_network", 1, 0),
    ];
    assert_eq!(server.counts(), expected.map(|(n, s, f)| (n.into(), s, f)));
    assert_eq!(server.latencies().len(), expected.len());
    server.close();
}

/// NET-3・SEC-1・#5838: 公開は順序も値も変えずに実装へ渡り、空の列は公開なしとして渡る。公開できないアドレスは
/// `INVALID_ARGUMENT` で実装を呼ばずに断り、接続は続く。
#[test]
fn net3_5838_attach_passes_the_published_ports() {
    let mut server = Server::start();
    let s = server.stream();
    call(s, 1, create("web", "10.89.1.0", 24)).expect("create");
    let udp = NetworkPublishBody {
        protocol: NetworkRpcPortProtocol::Udp,
        host_addr: "198.51.100.7".parse().expect("addr"),
        host_port: 65535.try_into().expect("port"),
        container_port: 53.try_into().expect("port"),
    };
    let tcp = publish_tcp("192.0.2.10", 8080);
    call(s, 2, attach_publishing("web", "c1", vec![udp, tcp])).expect("published");
    call(s, 3, attach_container("web", "c2")).expect("unpublished");
    let most: Vec<_> = (1..=64).map(|p| publish_tcp("192.0.2.10", p)).collect();
    call(s, 4, attach_publishing("web", "c3", most)).expect("64 ports");
    for (id, addr) in (5..).zip(["0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255"]) {
        assert_eq!(
            call(
                s,
                id,
                attach_publishing("web", "c4", vec![tcp, publish_tcp(addr, 80)])
            ),
            Err((
                PluginErrorCode::InvalidArgument,
                "publish address is not allowed".into()
            )),
            "{addr}"
        );
    }
    assert_eq!(call(s, 9, NetworkRequest::Ping), Ok(NetworkResponse::Pong));
    let port = |protocol, addr: &str, host, container| {
        PortPublish::new(protocol, addr.parse().expect("addr"), host, container).expect("port")
    };
    let first = [
        port(PortProtocol::Udp, "198.51.100.7", 65535, 53),
        port(PortProtocol::Tcp, "192.0.2.10", 8080, 80),
    ];
    let most: Vec<_> = (1..=64)
        .map(|p| port(PortProtocol::Tcp, "192.0.2.10", p, 80))
        .collect();
    assert_eq!(
        server.calls(),
        [
            "create web 10.89.1.1/24".to_owned(),
            format!("publish {first:?}"),
            "attach web c1".to_owned(),
            "attach web c2".to_owned(),
            format!("publish {most:?}"),
            "attach web c3".to_owned(),
        ]
    );
    server.close();
}

/// NET-1・SEC-1・#5822: attach の応答の netns のパスは DTO と core で同じ長さまで通り、DTO を通る `.`・`..` は core の型が、
/// 置き場の直下でないパスは参加指定が拒否する。
#[test]
fn net1_5822_netns_path_bounds_match_core_and_core_rejects_the_rest() {
    let root = "/run/fandhe/netns";
    let to_core = |path: &str| {
        let dto = NetworkRpcNetnsPath::new(path).map_err(|e| e.code().as_str())?;
        let name = NetnsName::new("web-1").expect("name");
        let netns = AttachedNetns::new(name, dto.as_str().into(), 4, 4_026_532_008)
            .map_err(|_| "attached")?;
        let (dev, ino) = netns.identity();
        NetnsJoinTarget::new(root.into(), netns.path().into(), dev, ino).map_err(|_| "join")
    };
    let target = to_core("/run/fandhe/netns/web-1").expect("target");
    assert_eq!(target.path().to_str(), Some("/run/fandhe/netns/web-1"));
    assert_eq!(target.identity(), (4, 4_026_532_008));

    let longest = format!("{root}/{}", "n".repeat(4096 - root.len() - 1));
    assert_eq!(longest.len(), 4096);
    assert_eq!(
        to_core(&longest).expect("longest").path().as_os_str().len(),
        4096
    );
    assert_eq!(to_core(&format!("{longest}n")), Err("INVALID_ARGUMENT"));
    for path in ["/run/fandhe/netns/../web-1", "/run/fandhe/netns/./web-1"] {
        assert_eq!(to_core(path), Err("attached"), "{path}");
    }
    for path in ["/run/fandhe/netns", "/run/fandhe/netns/a/b", "/etc/passwd"] {
        assert_eq!(to_core(path), Err("join"), "{path}");
    }
}

/// PLUG-1・REPAIR-2: 壊れたフレーム・上限超過・復号できない本体は、応答も netsetup の呼び出しもせずに切断する。
#[test]
fn plug1_4723_rejected_frames_disconnect_without_reply() {
    for (case, bytes, code) in support::rejected_frames() {
        let mut server = Server::start();
        server.stream().write_all(&bytes).expect("write");
        assert_disconnected(server.stream(), case);
        assert_eq!(server.exit().expect_err(case).code(), code, "{case}");
        assert_eq!(server.calls(), [""; 0], "{case}");
    }
}

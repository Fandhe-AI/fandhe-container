//! 偽の netsetup を使った RPC の受け口の結合試験（NET-1・PLUG-1・PLUG-12・ERR-1・REPAIR-12・#4723）。
//!
//! 試験が起動側として bind し、別スレッドが本番で使う部品（`UdsStream::connect`・`serve_typed_until`・
//! `NetworkRpcHandler`・`NetsetupNetwork`）で要求を処理する。待ちはすべて期限つき（REPAIR-5）。権限は要らない。
#![cfg(unix)]

mod support;

use std::io::Write as _;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use fandhe_container_core::observability::{OpRecorder, OpStats};
use fandhe_container_core::oci_runtime::NetnsJoinTarget;
use fandhe_container_core::traits::{AttachedNetns, ErrorCode, NetnsName, TraitError};
use fandhe_container_net::netlink_route::IpPrefix;
use fandhe_container_net::network::{EndpointId, NetworkName as NetName};
use fandhe_container_plugin::frame_loop::{LoopExit, serve_typed_until};
use fandhe_container_plugin::{
    JsonLinesPeerAuthObserver, NetworkBody, NetworkMemberBody, NetworkNameBody, NetworkRequest,
    NetworkResponse, NetworkRpcNetnsPath, PluginError, PluginErrorCode, RuntimeId, UdsStream,
};
use fandhe_container_plugin_net::netsetup::{
    AttachFailure, AttachOutcome, CreateFailure, DeleteFailure, NetsetupBackend, NetsetupContainer,
    NetsetupNetwork,
};
use fandhe_container_plugin_net::rpc::NetworkRpcHandler;
use support::{Host, assert_disconnected, attach, call, cidr, create, delete, name};

type Calls = Arc<Mutex<Vec<String>>>;

/// 呼び出しを記録するだけの netsetup。名前が `denied` の作成だけ失敗する。
struct Fake(Calls);

struct NoContainer;

impl NetsetupContainer for NoContainer {
    fn endpoint_id(&self) -> &str {
        ""
    }
}

impl NetsetupBackend for Fake {
    type Network = String;
    type Container = NoContainer;
    type FailedCreate = ();
    type FailedAttach = ();

    fn create_network(
        &self,
        name: &NetName,
        gateway: IpPrefix,
    ) -> Result<String, CreateFailure<()>> {
        let name = name.as_str();
        self.0.lock().expect("lock").push(format!(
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
        _network: &mut String,
        _endpoint: &EndpointId,
    ) -> Result<AttachOutcome<NoContainer>, AttachFailure<()>> {
        panic!("attach must not reach the backend");
    }

    fn delete_network(
        &self,
        network: &mut String,
        _containers: Vec<NoContainer>,
    ) -> Result<(), DeleteFailure<NoContainer>> {
        self.0
            .lock()
            .expect("lock")
            .push(format!("delete {network}"));
        Ok(())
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
        let recorder = Arc::new(OpRecorder::new());
        let shared = recorder.clone();
        let (tx, exit) = mpsc::channel();
        std::thread::spawn(move || {
            let mut handler = NetworkRpcHandler::new(NetsetupNetwork::new(backend), shared);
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

/// REPAIR-3・REPAIR-4: attach・detach は既存のネットワークに対しても `UNIMPLEMENTED` で、netsetup を呼ばない。
/// 断った要求も、操作とコードの両方に同じ所要時間で数える。
#[test]
fn repair3_4723_attach_and_detach_are_unimplemented() {
    let mut server = Server::start();
    let s = server.stream();
    call(s, 1, create("web", "10.89.1.0", 24)).expect("create");
    let detach = NetworkRequest::Detach(NetworkMemberBody {
        network: name("web"),
        container: RuntimeId::new("c1").expect("id"),
    });
    for (id, body) in [(2, attach("web")), (3, detach)] {
        assert_eq!(
            call(s, id, body),
            Err((
                PluginErrorCode::Unimplemented,
                "operation is not implemented".into()
            ))
        );
    }
    assert_eq!(server.calls(), ["create web 10.89.1.1/24"]);
    let expected = [
        ("net.rpc.attach", 0, 1),
        ("net.rpc.attach.UNIMPLEMENTED", 0, 1),
        ("net.rpc.create_network", 1, 0),
        ("net.rpc.detach", 0, 1),
        ("net.rpc.detach.UNIMPLEMENTED", 0, 1),
    ];
    assert_eq!(server.counts(), expected.map(|(n, s, f)| (n.into(), s, f)));
    let stats = server.recorder.snapshot();
    assert!(stats[0].latency().is_some());
    assert_eq!(stats[0].latency(), stats[1].latency());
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

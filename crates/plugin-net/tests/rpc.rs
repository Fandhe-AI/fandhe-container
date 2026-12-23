//! 偽の netsetup を使った RPC の受け口の結合試験（NET-1・PLUG-1・PLUG-12・ERR-1・REPAIR-12・#4723）。
//!
//! 試験が起動側として bind し、別スレッドが bin と同じ部品（`UdsStream::connect`・`serve_network`・
//! `NetsetupNetwork`）で要求を処理する。待ちはすべて期限つき（REPAIR-5）。権限は要らない。
#![cfg(unix)]

mod support;

use std::io::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use fandhe_container_core::traits::{ErrorCode, TraitError};
use fandhe_container_net::netlink_route::IpPrefix;
use fandhe_container_net::network::{EndpointId, NetworkName as NetName};
use fandhe_container_plugin::frame_loop::LoopExit;
use fandhe_container_plugin::{
    JsonLinesPeerAuthObserver, NetworkBody, NetworkMemberBody, NetworkNameBody, NetworkRequest,
    NetworkResponse, PluginErrorCode, RuntimeId, UdsStream,
};
use fandhe_container_plugin_net::netsetup::{
    AttachFailure, AttachOutcome, CreateFailure, DeleteFailure, NetsetupBackend, NetsetupContainer,
    NetsetupNetwork, RECLAIM_DIR, ReclaimStore, ReleaseReport,
};
use fandhe_container_plugin_net::rpc::{Served, serve_network};
use support::{Host, assert_disconnected, attach, call, cidr, create, delete, name};

type Calls = Arc<Mutex<Vec<String>>>;

/// 呼び出しを記録するだけの netsetup。失敗は名前で決まる: `denied` は作成、`stuck` は削除、
/// `leaky` は資源を取り残す作成と、同じプロセスでの回収。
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
    type FailedCreate = String;
    type FailedAttach = ();

    fn create_network(
        &self,
        name: &NetName,
        gateway: IpPrefix,
    ) -> Result<String, CreateFailure<String>> {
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
        if name == "leaky" {
            return Err(CreateFailure {
                error: TraitError::new(ErrorCode::Internal, "1 resource(s) left behind"),
                leftover: 1,
                reclaim: Some(format!("own {name}")),
            });
        }
        Ok(name.to_owned())
    }

    fn created_claim(&self, network: &String) -> Option<String> {
        Some(format!("own {network}"))
    }

    fn encode_claim(&self, claim: &String) -> Option<String> {
        Some(claim.trim_start_matches("recorded ").to_owned())
    }

    /// 記録から読んだ請求書には印を付け、作成したプロセスの請求書と見分ける。
    fn decode_claim(&self, _name: &NetName, record: &str) -> Result<String, TraitError> {
        Ok(format!("recorded {record}"))
    }

    fn reclaim_failed_create(&self, _name: &NetName, claim: &String) -> Result<(), TraitError> {
        self.0
            .lock()
            .expect("lock")
            .push(format!("reclaim {claim}"));
        if claim.starts_with("recorded ") {
            return Ok(());
        }
        Err(TraitError::new(ErrorCode::Internal, "reclaim failed"))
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
        if network == "stuck" {
            return Err(DeleteFailure {
                error: TraitError::new(ErrorCode::Internal, "delete failed"),
                retry: Vec::new(),
            });
        }
        Ok(())
    }
}

/// 受け口を別スレッドで動かし、起動側の接続を返す。
struct Server {
    stream: Option<UdsStream>,
    calls: Calls,
    served: mpsc::Receiver<Served>,
    _host: Host,
}

impl Server {
    fn start() -> Self {
        Self::start_with(None)
    }

    /// `state_root` があれば、その回収記録を読み込んで始める（bin の再起動に当たる）。
    fn start_with(state_root: Option<&Path>) -> Self {
        let store = state_root.map(|root| ReclaimStore::open(root).expect("store"));
        let host = Host::bind();
        let socket = host.socket();
        let calls = Calls::default();
        let backend = Fake(calls.clone());
        let network = match store {
            Some(store) => {
                NetsetupNetwork::with_reclaim_store(backend, store, None).expect("network")
            }
            None => NetsetupNetwork::new(backend),
        };
        let (tx, served) = mpsc::channel();
        std::thread::spawn(move || {
            let mut stream = UdsStream::connect(
                &socket,
                Duration::from_secs(5),
                &mut JsonLinesPeerAuthObserver::new(),
            )
            .expect("connect");
            let _ = tx.send(serve_network(&mut stream, network));
        });
        Self {
            stream: Some(host.accept()),
            calls,
            served,
            _host: host,
        }
    }

    fn stream(&mut self) -> &mut UdsStream {
        self.stream.as_mut().expect("stream")
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("lock").clone()
    }

    fn served(&self) -> Served {
        self.served
            .recv_timeout(Duration::from_secs(30))
            .expect("loop did not exit within deadline")
    }

    /// 接続を閉じ、受信ループが正常に終わることを確かめて、解放の結果（記録した件数, 残せなかった件数）を返す。
    fn close(&mut self) -> (usize, usize) {
        self.stream = None;
        let served = self.served();
        assert_eq!(served.exit, Ok(LoopExit::PeerClosed));
        counts(&served.released.expect("released"))
    }
}

fn counts(report: &ReleaseReport) -> (usize, usize) {
    (report.recorded, report.unrecorded)
}

/// NET-1・ERR-1: 1 接続の中の create → delete の往復。応答・呼び出しの順序・エラーのコードと文言を具体値で照合する。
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
    assert_eq!(server.close(), (0, 0));
}

/// REPAIR-3: attach・detach は既存のネットワークに対しても `UNIMPLEMENTED` で、netsetup を呼ばない。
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
    assert_eq!(server.close(), (0, 0));
}

/// PLUG-1・REPAIR-2: 壊れたフレーム・上限超過・復号できない本体は、応答も netsetup の呼び出しもせずに切断する。
#[test]
fn plug1_4723_rejected_frames_disconnect_without_reply() {
    for (case, bytes, code) in support::rejected_frames() {
        let mut server = Server::start();
        server.stream().write_all(&bytes).expect("write");
        assert_disconnected(server.stream(), case);
        assert_eq!(server.served().exit.expect_err(case).code(), code, "{case}");
        assert_eq!(server.calls(), [""; 0], "{case}");
    }
}

/// NET-1・REPAIR-3: 切断でも壊れたフレームでも、作って残っているネットワークだけを作った順の逆で解放してから終わる。
#[test]
fn net1_4723_exit_releases_remaining_networks_in_reverse_order() {
    let (_, broken, _) = support::rejected_frames().swap_remove(0);
    for last in [None, Some(broken)] {
        let mut server = Server::start();
        let s = server.stream();
        for (id, network) in [(1, "a"), (2, "b"), (3, "c")] {
            call(s, id, create(network, "10.89.1.0", 24)).expect("create");
        }
        call(s, 4, delete("b")).expect("delete");
        call(s, 5, delete("a")).expect("delete");
        call(s, 6, create("a", "10.89.1.0", 24)).expect("create again");
        call(s, 7, create("d", "10.89.1.0", 24)).expect("create");
        let before = server.calls().len();
        match last {
            None => assert_eq!(server.close(), (0, 0)),
            Some(bytes) => {
                server.stream().write_all(&bytes).expect("write");
                assert_disconnected(server.stream(), "broken frame");
                let served = server.served();
                assert_eq!(
                    served.exit.expect_err("broken").code(),
                    PluginErrorCode::DataLoss
                );
                assert_eq!(counts(&served.released.expect("released")), (0, 0));
            }
        }
        assert_eq!(
            server.calls()[before..],
            ["delete d", "delete a", "delete c"]
        );
    }
}

/// NET-1・REPAIR-3: 解放できないネットワークは請求書を状態ルートに残し、再起動した plugin の delete で回収できる。
/// 1 件の失敗でほかの解放を止めない。前の起動の回収待ちには、終了時に触れない。
#[test]
fn net1_4723_unreleased_networks_are_recorded_and_reclaimed_after_restart() {
    let root = Host::bind();
    let record = |name: &str| root.dir().join(RECLAIM_DIR).join(format!("{name}.claim"));
    let mut server = Server::start_with(Some(root.dir()));
    let s = server.stream();
    call(s, 1, create("web", "10.89.1.0", 24)).expect("create");
    call(s, 2, create("stuck", "10.89.2.0", 24)).expect("create");
    call(s, 3, create("leaky", "10.89.3.0", 24)).expect_err("create fails");
    let before = server.calls().len();
    assert!(!record("stuck").exists());
    assert_eq!(server.close(), (2, 0));
    assert_eq!(
        server.calls()[before..],
        ["reclaim own leaky", "delete stuck", "delete web"]
    );
    for name in ["stuck", "leaky"] {
        let text = std::fs::read_to_string(record(name)).expect(name);
        assert_eq!(text, format!("own {name}"));
    }
    assert!(!record("web").exists());

    let mut server = Server::start_with(Some(root.dir()));
    let error = call(server.stream(), 1, create("stuck", "10.89.2.0", 24)).expect_err("pending");
    assert_eq!(error.0, PluginErrorCode::AlreadyExists, "{error:?}");
    call(server.stream(), 2, delete("stuck")).expect("reclaimed");
    assert_eq!(server.close(), (0, 0));
    assert_eq!(server.calls(), ["reclaim recorded own stuck"]);
    assert!(!record("stuck").exists());
    assert!(record("leaky").exists());
}

/// NET-1・REPAIR-3: 置き場が無い・同名で中身の違う記録がある（別プロセスの請求書）ときは、上書きせず記録できない件数に数える。
#[test]
fn net1_4723_unrecordable_networks_are_counted() {
    let mut server = Server::start();
    call(server.stream(), 1, create("stuck", "10.89.2.0", 24)).expect("create");
    assert_eq!(server.close(), (0, 1));

    let root = Host::bind();
    let mut server = Server::start_with(Some(root.dir()));
    call(server.stream(), 1, create("stuck", "10.89.2.0", 24)).expect("create");
    let record = root.dir().join(RECLAIM_DIR).join("stuck.claim");
    std::fs::write(&record, "own other").expect("write");
    assert_eq!(server.close(), (0, 1));
    assert_eq!(std::fs::read_to_string(&record).expect("read"), "own other");
}

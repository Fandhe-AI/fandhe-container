//! plugin-net の RPC の client `net_plugin_rpc` の結合試験（NET-1・PLUG-1・PLUG-12・SEC-1・REPAIR-5・REPAIR-12・#3074）。
//!
//! この試験バイナリの複製を偽の plugin として本番と同じ経路（ハッシュの検証・都度起動・UDS）で起動し、台本どおりの応答を
//! 返させる。root もネットワークの操作も要らない。plugin が受けた要求の順と回数を、偽の plugin が残す記録で照合する。
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::ffi::OsString;
use std::fs;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU32;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use fandhe_container_core::audit_log::{AuditRecord, AuditSink};
#[cfg(target_os = "linux")]
use fandhe_container_core::capabilities::Capability;
use fandhe_container_core::observability::{OpName, OpRecorder};
use fandhe_container_core::plugin_backend::PeerAuditTarget;
use fandhe_container_core::plugin_trust::{
    HashVerifiedPluginFile, TrustedOwners, verify_plugin_dir,
};
use fandhe_container_core::state_store::{FileStateStore, StateRoot};
use fandhe_container_core::traits::{
    ContainerId, ContainerStatus, CreateStateRequest, DeleteStateRequest, DeleteStateResponse,
    ErrorCode, GetStateRequest, IpCidr, ListStateRequest, NetworkName, StateList, StateRecord,
    StateStore, TraitError, UpdateStateRequest,
};
use fandhe_container_net::network::{MAX_PORT_PUBLISHES, PortProtocol, PortPublish};
use fandhe_container_plugin::{
    ControlMessage, FRAME_HEADER_LEN, Frame, FrameHeader, JsonLinesPeerAuthObserver,
    MAX_PAYLOAD_LEN, MessageId, NetworkAttachedBody, NetworkNetnsBody, NetworkRequest,
    NetworkResponse, NetworkRpcCidr, NetworkRpcName, NetworkRpcNetnsPath, OneShotTimeout,
    PLUGIN_SOCKET_ENV, PROTOCOL_VERSION, PluginError, PluginErrorCode, RpcTimeout, RuntimeId,
    UdsStream, decode_message, encode_message,
};
use fandhe_container_supervisor::net_plugin_launch::verify_net_plugin_in_for_test;
use fandhe_container_supervisor::net_plugin_rpc::{NetPluginClient, NetPluginRpcError};
use fandhe_container_supervisor::net_plugin_start::{BridgeNetwork, LeftBehind, StartAttachment};
#[cfg(target_os = "linux")]
use fandhe_container_supervisor::privilege::{CapMask, parse_proc_status};

const FILE: &str = "fandhe-container-plugin-net";
const IO_WITHIN: Duration = Duration::from_secs(5);
/// 往復の期限を切り詰めない長さの、呼び出し側の期限。
const AMPLE: Duration = Duration::from_secs(300);
/// 台本の `slow` が、`ok` を返すまでに待つ長さ。
const SLOW: Duration = Duration::from_secs(3);
const DEV: u64 = 4;
const INO: u64 = 4_026_532_001;

/// bin の複製（書き込み fd を開いている間）と子の起動を重ねない（重なると `ETXTBSY` になりうる）。
fn spawn_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

struct NoSink;

impl AuditSink for NoSink {
    fn record(&self, _record: &AuditRecord) -> Result<(), TraitError> {
        Ok(())
    }
}

fn chmod(p: &Path, mode: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).expect("chmod");
}

/// 検証済みの偽の plugin と、短いパスに置いた状態ルート（macOS の `temp_dir()` は長く `sun_path` を超える）。
struct Fixture {
    bin: PathBuf,
    run: PathBuf,
    recorder: Arc<OpRecorder>,
    _guard: MutexGuard<'static, ()>,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let guard = spawn_lock();
        let home = if cfg!(target_os = "linux") {
            PathBuf::from(std::env::var_os("HOME").expect("HOME must be set"))
        } else {
            fs::canonicalize(std::env::temp_dir()).expect("canonicalize temp_dir")
        };
        if let Err(e) = verify_plugin_dir(&home) {
            panic!(
                "PRECONDITION FAILED: {} is not trusted: {:?}",
                home.display(),
                e.kind()
            );
        }
        let pid = std::process::id();
        let bin = home.join(format!("fc-nprb-{pid}-{tag}"));
        let short = if cfg!(target_os = "linux") {
            home
        } else {
            PathBuf::from("/private/tmp")
        };
        let f = Self {
            bin,
            run: short.join(format!("fc-npr-{pid}-{tag}")),
            recorder: Arc::new(OpRecorder::new()),
            _guard: guard,
        };
        for (d, mode) in [(&f.bin, 0o755), (&f.run, 0o700)] {
            fs::create_dir(d).expect("mkdir");
            chmod(d, mode);
        }
        fs::write(f.log(), "").expect("log");
        let exe = std::env::current_exe().expect("current_exe");
        fs::copy(exe, f.bin.join(FILE)).expect("copy exe");
        chmod(&f.bin.join(FILE), 0o755);
        f
    }

    fn state_root(&self) -> PathBuf {
        self.run.join("s")
    }

    fn log(&self) -> PathBuf {
        self.run.join("log")
    }

    fn store_at(&self, root: PathBuf) -> FileStateStore {
        FileStateStore::open(StateRoot::resolve(Some(root)).expect("root")).expect("open store")
    }

    fn plugin(&self) -> HashVerifiedPluginFile {
        let digest = verify_plugin_dir(&self.bin)
            .and_then(|d| d.verify_file(FILE.as_ref()))
            .and_then(|f| f.sha256())
            .expect("sha256");
        let list = self.bin.join("allowed-sha256sums");
        fs::write(&list, format!("{digest}  {FILE}\n")).expect("list");
        chmod(&list, 0o644);
        let owners = TrustedOwners::RootOrEffectiveUser;
        verify_net_plugin_in_for_test(&self.bin, owners, &NoSink, &self.recorder).expect("verify")
    }

    fn client_at(
        &self,
        root: PathBuf,
        timeout: Duration,
    ) -> Result<NetPluginClient, NetPluginRpcError> {
        // libtest は `--` の後をフィルタとして読む。どの試験の名前とも一致しないので、子の実行対象は変わらない。
        let args = ["fake_plugin_child", "--exact", "--nocapture", "--"];
        NetPluginClient::new_for_test(
            self.plugin(),
            &self.store_at(root),
            Arc::clone(&self.recorder),
            args.map(OsString::from).to_vec(),
            OneShotTimeout::new(timeout).expect("timeout"),
        )
    }

    /// 台本 `script`（空白区切り。1 要求で 1 語）を返す偽の plugin への client。前の要求の記録は消す。
    fn client(&self, script: &str) -> NetPluginClient {
        fs::write(self.run.join("script"), script).expect("script");
        fs::write(self.log(), "").expect("log");
        fs::write(self.run.join("targets"), "").expect("targets");
        fs::write(self.run.join("published"), "").expect("published");
        self.client_at(self.state_root(), OneShotTimeout::default().as_duration())
            .expect("client")
    }

    /// plugin が受けた要求の種類を、受けた順で返す。
    fn requests(&self) -> String {
        let log = fs::read_to_string(self.log()).expect("read log");
        log.lines().collect::<Vec<_>>().join(" ")
    }

    /// plugin が受けた接続と切り離しを、`種類 ネットワーク/コンテナ` の行にして名前の順で返す。
    fn targets(&self) -> Vec<String> {
        let log = fs::read_to_string(self.run.join("targets")).expect("read targets");
        let mut lines: Vec<_> = log.lines().map(str::to_owned).collect();
        lines.sort();
        lines
    }

    /// plugin が受けた接続の要求ごとの公開の列を、受けた順で返す。
    fn published(&self) -> Vec<String> {
        let log = fs::read_to_string(self.run.join("published")).expect("read published");
        log.lines().map(str::to_owned).collect()
    }

    /// 接続の印の置き場。
    fn marks_dir(&self) -> PathBuf {
        self.state_root().join("@plugin-net/attached")
    }

    /// 残っている印を (コンテナ ID, 中身) にして名前の順で返す。
    fn marks(&self) -> Vec<(String, String)> {
        let entries = fs::read_dir(self.marks_dir()).expect("marks");
        let mut marks: Vec<_> = entries
            .map(|e| {
                let e = e.expect("entry");
                let name = e.file_name().into_string().expect("name");
                (name, fs::read_to_string(e.path()).expect("mark"))
            })
            .collect();
        marks.sort();
        marks
    }

    /// 前の supervisor が落ちて残した印（ロックは外れている）を置く。
    fn leave_mark(&self, id: &str, network: &str) {
        fs::write(self.marks_dir().join(id), network).expect("leave a mark");
    }

    /// コンテナの記録のストア。偽の plugin が見る状態ルートとは分ける（あちらは空のままと照合する）。
    fn records(&self) -> FileStateStore {
        self.store_at(self.run.join("r"))
    }

    /// 監査へ送ろうとした拒否の件数。client は記録先なし（`Unavailable`）なので、すべて失敗に数えられる。
    fn audited(&self) -> u64 {
        let name = OpName::new("plugin_peer_audit").expect("name");
        self.recorder.snapshot_op(&name).map_or(0, |s| s.failure())
    }

    /// 記録された plugin-net の操作を (名前, 成功, 失敗) で返す。
    fn ops(&self) -> Vec<(String, u64, u64)> {
        self.recorder
            .snapshot()
            .iter()
            .filter(|s| s.name().as_str().starts_with("net_plugin_"))
            .map(|s| (s.name().as_str().to_owned(), s.success(), s.failure()))
            .collect()
    }

    fn attach(&self, script: &str) -> Result<(), NetPluginRpcError> {
        let client = self.client(script);
        client
            .attach(&net(), &app(), Some(fixed()), &[], ample())
            .map(drop)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.bin);
        let _ = fs::remove_dir_all(&self.run);
    }
}

fn net() -> NetworkName {
    NetworkName::new("front").expect("network")
}

/// 切り詰めの起きない期限。
fn ample() -> Instant {
    Instant::now() + AMPLE
}

fn app() -> ContainerId {
    ContainerId::new("app").expect("container")
}

fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 88, 0, last))
}

fn fixed() -> IpCidr {
    IpCidr::new(ip(9), 24).expect("cidr")
}

/// 要求への応答を台本の 1 語から作る。`None` は応答せずに切断する。
fn reply(word: &str, request: NetworkRequest, state_root: &str) -> Option<NetworkResponse> {
    let name = |s: &str| NetworkRpcName::new(s).expect("name");
    Some(match (word, request) {
        ("ok", NetworkRequest::CreateNetwork(b)) => NetworkResponse::NetworkCreated(b),
        ("ok", NetworkRequest::Detach(b)) => NetworkResponse::Detached(b),
        ("other", NetworkRequest::CreateNetwork(mut b)) => {
            b.name = name("other");
            NetworkResponse::NetworkCreated(b)
        }
        ("other", NetworkRequest::Detach(mut b)) => {
            b.container = RuntimeId::new("other").expect("id");
            NetworkResponse::Detached(b)
        }
        ("ok", NetworkRequest::DeleteNetwork(b)) => NetworkResponse::NetworkDeleted(b),
        ("other", NetworkRequest::DeleteNetwork(mut b)) => {
            b.name = name("other");
            NetworkResponse::NetworkDeleted(b)
        }
        ("pong", _) => NetworkResponse::Pong,
        ("close", _) => return None,
        (word, NetworkRequest::Attach(b)) => {
            let id = b.container.as_str().to_owned();
            let pin = |p: String| NetworkRpcNetnsPath::new(p).expect("path");
            let mut body = NetworkAttachedBody {
                network: b.network,
                container: b.container,
                address: b
                    .address
                    .unwrap_or(NetworkRpcCidr::new(ip(2), 24).expect("cidr")),
                gateway: Some(ip(1)),
                netns: NetworkNetnsBody {
                    name: name(&id),
                    path: pin(format!("{state_root}/@netns/{id}")),
                    dev: DEV,
                    ino: INO,
                },
            };
            match word {
                "ok" => {}
                "network" => body.network = name("other"),
                "container" => body.container = RuntimeId::new("other").expect("id"),
                "netns" => body.netns.name = name("other"),
                "tail" => body.netns.path = pin(format!("{state_root}/@netns/other")),
                "root" => body.netns.path = pin(format!("/run/other/@netns/{id}")),
                "address" => body.address = NetworkRpcCidr::new(ip(8), 24).expect("cidr"),
                other => panic!("unknown script word {other}"),
            }
            NetworkResponse::Attached(body)
        }
        (word, _) => panic!("script word {word} does not fit the request"),
    })
}

/// 正しい応答を壊したフレームの生のバイト列。台本の語が壊し方を指す（それ以外は `None`）。
fn broken(word: &str, id: MessageId, request: NetworkRequest, state_root: &str) -> Option<Vec<u8>> {
    let good = || {
        let body = reply("ok", request, state_root).expect("reply");
        encode_message(&ControlMessage::Response { id, body }).expect("encode")
    };
    let framed = |payload: Vec<u8>| Frame::new(payload).expect("frame").encode();
    Some(match word {
        "garbage" => framed(b"not json".to_vec()),
        // フレームは正しく、中の JSON が最後の 1 バイトだけ足りない。
        "cut" => {
            let mut payload = good().into_payload();
            payload.pop();
            framed(payload)
        }
        // JSON は正しく、本体のチェックサムだけが合わない。
        "flip" => {
            let mut wire = good().encode();
            *wire.last_mut().expect("checksum") ^= 1;
            wire
        }
        // フレームの最後の 1 バイトを送らずに切断する。
        "partial" => {
            let mut wire = good().encode();
            wire.pop();
            wire
        }
        "huge" => oversized_header().to_vec(),
        _ => return None,
    })
}

/// 本体の長さだけが上限を 1 バイト超えるフレームヘッダ（版とチェックサムは正しい）。
fn oversized_header() -> [u8; FRAME_HEADER_LEN] {
    let [a, b, c, d] = (MAX_PAYLOAD_LEN + 1).to_le_bytes();
    let prefix = [PROTOCOL_VERSION, a, b, c, d];
    let crc = !prefix.iter().fold(!0_u32, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0x82F6_3B78 * (crc & 1))
        })
    });
    let mut header = [0; FRAME_HEADER_LEN];
    header[..5].copy_from_slice(&prefix);
    header[5..].copy_from_slice(&crc.to_le_bytes());
    header
}

/// 偽の plugin の本体。socket を渡されたときだけ動く。
///
/// 往復の間に状態ルートを開いて一覧を取り、socket の置き場が状態のエントリに混ざらないことも確かめる。
#[test]
fn fake_plugin_child() {
    let Some(sock) = std::env::var_os(PLUGIN_SOCKET_ENV) else {
        return;
    };
    let args: Vec<String> = std::env::args().collect();
    let state_root = args
        .iter()
        .find_map(|a| a.strip_prefix("--state-root="))
        .expect("--state-root");
    let run = Path::new(state_root).parent().expect("parent");
    #[cfg(target_os = "linux")]
    fs::write(run.join("status"), own_status()).expect("status");
    let store = StateRoot::resolve(Some(state_root.into())).and_then(FileStateStore::open);
    let page = ListStateRequest::new(NonZeroU32::MIN).expect("page");
    let listed = store
        .and_then(|s| s.list(&page))
        .expect("the socket must not break the state listing");
    assert!(listed.records().is_empty());

    let mut s = UdsStream::connect(
        Path::new(&sock),
        IO_WITHIN,
        &mut JsonLinesPeerAuthObserver::new(),
    )
    .expect("connect");
    let t = RpcTimeout::new(IO_WITHIN).expect("timeout");
    let frame = s.read_frame(t).expect("read");
    let ControlMessage::Request { id, body } =
        decode_message::<NetworkRequest>(&frame).expect("decode")
    else {
        panic!("expected a request");
    };
    let log = run.join("log");
    let turn = fs::read_to_string(&log).expect("log").lines().count();
    let kind = match &body {
        NetworkRequest::CreateNetwork(_) => "create",
        NetworkRequest::Attach(_) => "attach",
        NetworkRequest::Detach(_) => "detach",
        NetworkRequest::DeleteNetwork(_) => "delete",
        NetworkRequest::Ping => "unexpected",
    };
    let mut log = fs::OpenOptions::new().append(true).open(log).expect("open");
    writeln!(log, "{kind}").expect("append");
    let target = match &body {
        NetworkRequest::CreateNetwork(b) => b.name.as_str().to_owned(),
        NetworkRequest::DeleteNetwork(b) => b.name.as_str().to_owned(),
        NetworkRequest::Attach(b) => format!("{}/{}", b.network.as_str(), b.container.as_str()),
        NetworkRequest::Detach(b) => format!("{}/{}", b.network.as_str(), b.container.as_str()),
        NetworkRequest::Ping => String::new(),
    };
    let targets = run.join("targets");
    let mut targets = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(targets)
        .expect("open");
    writeln!(targets, "{kind} {target}").expect("append");
    if let NetworkRequest::Attach(b) = &body {
        let publish = b.publish.as_slice().iter().map(|p| {
            let (proto, addr) = (p.protocol, p.host_addr);
            format!("{proto:?} {addr}:{}:{}", p.host_port, p.container_port)
        });
        let publish = publish.collect::<Vec<_>>().join(", ");
        let published = run.join("published");
        let file = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(published);
        writeln!(file.expect("open"), "{publish}").expect("append");
    }

    let script = fs::read_to_string(run.join("script")).expect("script");
    let word = script
        .split_whitespace()
        .nth(turn)
        .expect("more calls than scripted");
    let word = if word == "slow" {
        std::thread::sleep(SLOW);
        "ok"
    } else {
        word
    };
    if word == "hang" {
        // 応答しない。親が期限で切るまで待つ（子の待ちの上限は親の期限より長い）。
        let _ = s.read_frame(RpcTimeout::default());
        return;
    }
    if let Some(wire) = broken(word, id, body.clone(), state_root) {
        s.write_all(&wire).expect("write");
        return;
    }
    let message = match word.strip_prefix("err:") {
        Some(code) => ControlMessage::Error {
            id,
            error: PluginError::new(
                PluginErrorCode::ALL
                    .into_iter()
                    .find(|c| c.as_str() == code)
                    .expect("known code"),
                "secret detail from the plugin",
            ),
        },
        None => match reply(word, body, state_root) {
            Some(body) => ControlMessage::Response { id, body },
            None => return,
        },
    };
    s.write_frame(&encode_message(&message).expect("encode"), t)
        .expect("write");
}

/// NET-1・PLUG-1・REPAIR-4: 作成・接続・切り離し・削除が、それぞれ別の plugin のプロセスで通る。接続の結果は参加先と
/// アドレスになり、操作ごとに記録される。
#[test]
fn net1_3074_create_attach_detach_delete_round_trip() {
    let f = Fixture::new("ok");
    let client = f.client("ok ok ok ok ok");
    client
        .create_network(&net(), fixed(), ample())
        .expect("create");
    let got = client
        .attach(&net(), &app(), None, &[], ample())
        .expect("attach");
    let root = fs::canonicalize(f.state_root()).expect("canonicalize");
    assert_eq!(got.netns.root(), root.join("@netns"));
    assert_eq!(got.netns.path(), root.join("@netns/app"));
    assert_eq!(got.netns.identity(), (DEV, INO));
    assert_eq!(got.address, IpCidr::new(ip(2), 24).expect("cidr"));
    assert_eq!(got.gateway, Some(ip(1)));
    client.detach(&net(), &app(), ample()).expect("detach");
    let got = client
        .attach(&net(), &app(), Some(fixed()), &[], ample())
        .expect("attach");
    assert_eq!(got.address, fixed());
    client.delete_network(&net(), ample()).expect("delete");
    assert_eq!(f.requests(), "create attach detach attach delete");
    assert_eq!(
        f.ops(),
        [
            ("net_plugin_attach".to_owned(), 2, 0),
            ("net_plugin_create_network".to_owned(), 1, 0),
            ("net_plugin_delete_network".to_owned(), 1, 0),
            ("net_plugin_detach".to_owned(), 1, 0),
        ]
    );
    let base = fs::metadata(root.join("@plugin-net")).expect("socket base");
    assert_eq!(base.mode() & 0o7777, 0o700);
}

/// SEC-1: 応答の network・container・netns 名・pin のパスの末尾と置き場・固定アドレスのどれか 1 つでも要求と違えば、
/// 1 回切り離し、やり直さずに失敗する。拒否は 1 件ずつ監査へ送る（SEC-4。届いた行は `net_plugin_rpc_audit` が見る）。
#[test]
fn sec1_3074_attach_response_for_another_container_is_rejected() {
    let f = Fixture::new("match");
    let words = [
        "network",
        "container",
        "netns",
        "tail",
        "root",
        "address",
        "pong",
    ];
    for (audited, word) in (1..).zip(words) {
        let got = f.attach(&format!("{word} ok"));
        assert_eq!(got, Err(NetPluginRpcError::ProtocolViolation), "{word}");
        assert_eq!(f.requests(), "attach detach", "{word}");
        assert_eq!(f.audited(), audited, "{word}");
    }
}

/// REPAIR-5・NET-1: 応答が無いまま期限が切れたら結果不明として 1 回切り離し、やり直さない。応答の前と途中の切断と、
/// plugin が返した `TIMEOUT` などの、何が残ったか分からないコードも同じ。
#[test]
fn repair5_3074_unknown_attach_result_is_detached_once() {
    let f = Fixture::new("hang");
    fs::write(f.run.join("script"), "hang ok").expect("script");
    let client = f
        .client_at(f.state_root(), Duration::from_secs(5))
        .expect("client");
    let got = client.attach(&net(), &app(), None, &[], ample()).map(drop);
    assert_eq!(got, Err(NetPluginRpcError::TimedOut));
    assert_eq!(f.requests(), "attach detach");

    for script in ["close err:NOT_FOUND", "partial ok"] {
        let got = f.attach(script);
        assert_eq!(got, Err(NetPluginRpcError::Unavailable), "{script}");
        assert_eq!(f.requests(), "attach detach", "{script}");
    }

    for (word, code) in [
        ("TIMEOUT", ErrorCode::Timeout),
        ("UNAVAILABLE", ErrorCode::Unavailable),
        ("RESOURCE_EXHAUSTED", ErrorCode::ResourceExhausted),
    ] {
        let got = f.attach(&format!("err:{word} ok"));
        assert_eq!(got, Err(NetPluginRpcError::Rejected(code)));
        assert_eq!(f.requests(), "attach detach");
    }
    // 応答の拒否ではないので、監査へは送らない。
    assert_eq!(f.audited(), 0);
}

/// NET-1: `ALREADY_EXISTS`・`INTERNAL` は切り離してから 1 回だけやり直す。切り離しの `NOT_FOUND` は成功と同じに扱う。
#[test]
fn net1_3074_already_exists_and_internal_are_detached_and_retried_once() {
    use {ErrorCode as C, NetPluginRpcError as E};
    let cases = [
        ("err:ALREADY_EXISTS ok ok", Ok(()), "attach detach attach"),
        (
            "err:ALREADY_EXISTS err:NOT_FOUND ok",
            Ok(()),
            "attach detach attach",
        ),
        ("err:INTERNAL ok ok", Ok(()), "attach detach attach"),
        (
            "err:ALREADY_EXISTS ok err:ALREADY_EXISTS",
            Err(E::Rejected(C::AlreadyExists)),
            "attach detach attach",
        ),
        (
            "err:INTERNAL ok err:INTERNAL ok",
            Err(E::Rejected(C::Internal)),
            "attach detach attach detach",
        ),
        (
            "err:INTERNAL err:NOT_FOUND err:ALREADY_EXISTS",
            Err(E::Rejected(C::AlreadyExists)),
            "attach detach attach",
        ),
        (
            "err:ALREADY_EXISTS ok close ok",
            Err(E::Unavailable),
            "attach detach attach detach",
        ),
        (
            "err:INTERNAL ok err:INTERNAL err:INTERNAL",
            Err(E::MayRemainAttached(C::Internal)),
            "attach detach attach detach",
        ),
    ];
    let f = Fixture::new("retry");
    for (script, want, requests) in cases {
        assert_eq!(f.attach(script), want, "{script}");
        assert_eq!(f.requests(), requests, "{script}");
    }
}

/// NET-1・ERR-1: 切り離しも失敗したら、接続が残りうることが分かる別の種別で返す。code は接続の失敗のもの。
#[test]
fn net1_3074_failed_detach_reports_that_the_attachment_may_remain() {
    use {ErrorCode as C, NetPluginRpcError as E};
    let cases = [
        ("err:ALREADY_EXISTS err:INTERNAL", C::AlreadyExists),
        ("tail other", C::Internal),
        ("err:TIMEOUT err:TIMEOUT", C::Timeout),
    ];
    let f = Fixture::new("remain");
    for (script, code) in cases {
        assert_eq!(
            f.attach(script),
            Err(E::MayRemainAttached(code)),
            "{script}"
        );
        assert_eq!(f.requests(), "attach detach", "{script}");
    }
}

/// ERR-1: 何も作らずに断ったコードは、切り離しもやり直しもせずに返す。plugin の文言は出さない。
#[test]
fn err1_3074_rejections_without_side_effects_are_returned_as_is() {
    use {ErrorCode as C, NetPluginRpcError as E};
    let f = Fixture::new("reject");
    for (word, code) in [
        ("INVALID_ARGUMENT", C::InvalidArgument),
        ("NOT_FOUND", C::NotFound),
        ("PERMISSION_DENIED", C::PermissionDenied),
        ("UNIMPLEMENTED", C::Unimplemented),
    ] {
        let got = f.attach(&format!("err:{word}")).expect_err("rejected");
        assert_eq!(got, E::Rejected(code));
        let t = TraitError::from(got);
        assert_eq!(
            (t.code(), t.message()),
            (code, "network plugin rejected the request")
        );
        assert_eq!(f.requests(), "attach");
    }
}

/// NET-1・ERR-1・SEC-1・#6174: 作成を `FAILED_PRECONDITION` で断られたときだけ、公開中のアドレスを疑う固定の文を出す。
/// 作成のほかの code と、接続・切り離し・削除の同じ code は、共通の文のまま。
#[test]
fn net1_6174_only_a_refused_create_points_at_published_addresses() {
    let f = Fixture::new("refused-create");
    let told = |e: NetPluginRpcError| {
        let t = TraitError::from(e);
        (t.code(), t.message().to_owned())
    };
    let create = |word: &str| {
        let got = f
            .client(word)
            .create_network(&net(), fixed(), ample())
            .expect_err("rejected");
        assert_eq!(f.requests(), "create", "{word}");
        told(got)
    };
    let common = |code| (code, "network plugin rejected the request".to_owned());
    let refused = ErrorCode::FailedPrecondition;
    assert_eq!(
        create("err:FAILED_PRECONDITION"),
        (
            refused,
            "network plugin refused to create the network; its subnet may contain an address that a running container publishes: stop that container and start again, or see docs/setup/network-reclaim-recovery.md".to_owned()
        )
    );
    assert_eq!(create("err:TIMEOUT"), common(ErrorCode::Timeout));

    let script = "err:FAILED_PRECONDITION err:FAILED_PRECONDITION";
    assert_eq!(f.attach(script).map_err(told), Err(common(refused)));
    let detached = f
        .client("err:FAILED_PRECONDITION")
        .detach(&net(), &app(), ample());
    assert_eq!(detached.map_err(told), Err(common(refused)));
    let deleted = f
        .client("err:FAILED_PRECONDITION")
        .delete_network(&net(), ample());
    assert_eq!(deleted.map_err(told), Err(common(refused)));
}

/// NET-1: 前の接続の残り（請求書）を理由に断られたら、切り離しを 1 回だけ頼み、通ったときだけ 1 回やり直す。切り離しも
/// 断られたら、消さずに接続の失敗をそのまま返す。切り離しの結果が分からなければ、残りうることを伝える。
#[test]
fn net1_3074_leftover_of_an_earlier_attach_is_cleared_once() {
    use {ErrorCode as C, NetPluginRpcError as E};
    let rejected = Err(E::Rejected(C::FailedPrecondition));
    let cases = [
        (
            "err:FAILED_PRECONDITION ok ok",
            Ok(()),
            "attach detach attach",
        ),
        (
            "err:FAILED_PRECONDITION err:FAILED_PRECONDITION",
            rejected,
            "attach detach",
        ),
        (
            "err:FAILED_PRECONDITION err:NOT_FOUND",
            rejected,
            "attach detach",
        ),
        (
            "err:FAILED_PRECONDITION err:INTERNAL",
            Err(E::MayRemainAttached(C::FailedPrecondition)),
            "attach detach",
        ),
        (
            "err:FAILED_PRECONDITION ok err:FAILED_PRECONDITION",
            rejected,
            "attach detach attach",
        ),
        (
            "err:FAILED_PRECONDITION ok close ok",
            Err(E::Unavailable),
            "attach detach attach detach",
        ),
        (
            "err:FAILED_PRECONDITION close",
            Err(E::MayRemainAttached(C::FailedPrecondition)),
            "attach detach",
        ),
    ];
    let f = Fixture::new("leftover");
    for (script, want, requests) in cases {
        assert_eq!(f.attach(script), want, "{script}");
        assert_eq!(f.requests(), requests, "{script}");
    }
}

/// REPAIR-5・ERR-1: 期限までの残りが足りなければ plugin を起動しない。接続は 8 秒（往復 1・回収 2・切り離しの取り分け 5）、
/// 切り離しは 3 秒を要る。過ぎた期限も同じ。
#[test]
fn repair5_3074_nothing_is_launched_without_enough_time() {
    let f = Fixture::new("short");
    let client = f.client("");
    let within = |secs| Instant::now() + Duration::from_secs(secs);
    for secs in [0, 7] {
        let got = client
            .attach(&net(), &app(), None, &[], within(secs))
            .map(drop);
        let e = got.expect_err("no time to attach");
        assert_eq!(e, NetPluginRpcError::NotEnoughTime, "{secs}");
        let t = TraitError::from(e);
        assert_eq!(
            (t.code(), t.message()),
            (
                ErrorCode::Timeout,
                "not enough time left to call the network plugin"
            )
        );
    }
    for secs in [0, 2] {
        let late = Err(NetPluginRpcError::NotEnoughTime);
        let got = client.detach(&net(), &app(), within(secs));
        assert_eq!(got, late, "{secs}");
        let got = client.create_network(&net(), fixed(), within(secs));
        assert_eq!(got, late, "{secs}");
        assert_eq!(client.delete_network(&net(), within(secs)), late, "{secs}");
    }
    assert_eq!(f.requests(), "");
    assert_eq!(f.ops(), []);
}

/// REPAIR-5・NET-1: 応答しない plugin への接続は、切り離しの分を残して期限より前に切られ、残した分で切り離せる。
#[test]
fn repair5_3074_attach_leaves_time_for_the_detach() {
    let f = Fixture::new("reserve");
    let client = f.client("hang ok");
    let deadline = Instant::now() + Duration::from_secs(12);
    let got = client.attach(&net(), &app(), None, &[], deadline).map(drop);
    assert_eq!(got, Err(NetPluginRpcError::TimedOut));
    assert_eq!(f.requests(), "attach detach");
}

/// REPAIR-5・NET-1: 切り離しに時間がかかり、残りがやり直しに足りなくなったら、やり直さずに元の失敗を返す。
#[test]
fn repair5_3074_retry_is_not_started_without_enough_time() {
    let f = Fixture::new("late");
    let client = f.client("err:ALREADY_EXISTS slow");
    let deadline = Instant::now() + Duration::from_secs(8) + SLOW;
    let got = client.attach(&net(), &app(), None, &[], deadline).map(drop);
    let rejected = NetPluginRpcError::Rejected(ErrorCode::AlreadyExists);
    assert_eq!(got, Err(rejected));
    assert_eq!(f.requests(), "attach detach");
}

/// SEC-1・NET-1: 作成と切り離しの応答も、要求した対象のものかを照合する。切り離しの `NOT_FOUND` は呼び出し側へ返す。
#[test]
fn sec1_3074_create_and_detach_responses_are_checked() {
    let f = Fixture::new("echo");
    let client = f.client("other other err:NOT_FOUND");
    assert_eq!(
        client.create_network(&net(), fixed(), ample()),
        Err(NetPluginRpcError::ProtocolViolation)
    );
    assert_eq!(
        client.detach(&net(), &app(), ample()),
        Err(NetPluginRpcError::ProtocolViolation)
    );
    assert_eq!(
        client.detach(&net(), &app(), ample()),
        Err(NetPluginRpcError::Rejected(ErrorCode::NotFound))
    );
    assert_eq!(f.requests(), "create detach detach");
    assert_eq!(f.audited(), 2);
}

/// SEC-1・SEC-4・NET-1: 読めない応答（JSON でない・JSON が途中で終わる・チェックサム違い・長さの上限超過）は、どの操作でも成功に
/// しない。接続は結果不明として 1 回切り離し、ほかは 1 往復で返す。拒否は 1 件ずつ監査へ送る。
#[test]
fn sec1_3074_unreadable_responses_are_never_a_success() {
    let e = FrameHeader::from_bytes(oversized_header()).expect_err("over the limit");
    assert_eq!(e.code(), PluginErrorCode::InvalidArgument);

    let f = Fixture::new("broken");
    let violation = Err(NetPluginRpcError::ProtocolViolation);
    for (audited, word) in (1..).step_by(4).zip(["garbage", "cut", "flip", "huge"]) {
        assert_eq!(f.attach(&format!("{word} ok")), violation, "{word}");
        assert_eq!(f.requests(), "attach detach", "{word}");
        assert_eq!(f.audited(), audited, "{word}");

        let client = f.client(&format!("{word} {word} {word}"));
        assert_eq!(
            client.create_network(&net(), fixed(), ample()),
            violation,
            "{word}"
        );
        assert_eq!(client.detach(&net(), &app(), ample()), violation, "{word}");
        assert_eq!(client.delete_network(&net(), ample()), violation, "{word}");
        assert_eq!(f.requests(), "create detach delete", "{word}");
        assert_eq!(f.audited(), audited + 3, "{word}");
    }
    // 切り離しの応答も読めなければ、接続が残りうることを伝える。
    assert_eq!(
        f.attach("huge huge"),
        Err(NetPluginRpcError::MayRemainAttached(ErrorCode::Internal))
    );
    assert_eq!(f.requests(), "attach detach");
}

/// NET-1・REPAIR-5・ERR-1: 削除の失敗は、別のネットワークの応答・記録なし・メンバーの残り・期限切れ・切断を区別して返し、
/// どれもやり直さない。
#[test]
fn repair5_3074_delete_failures_are_told_apart_and_not_retried() {
    use {ErrorCode as C, NetPluginRpcError as E};
    let f = Fixture::new("delete");
    for (word, want) in [
        ("other", E::ProtocolViolation),
        ("pong", E::ProtocolViolation),
        ("err:NOT_FOUND", E::Rejected(C::NotFound)),
        (
            "err:FAILED_PRECONDITION",
            E::Rejected(C::FailedPrecondition),
        ),
        ("err:TIMEOUT", E::Rejected(C::Timeout)),
        ("close", E::Unavailable),
        ("partial", E::Unavailable),
    ] {
        assert_eq!(
            f.client(word).delete_network(&net(), ample()),
            Err(want),
            "{word}"
        );
        assert_eq!(f.requests(), "delete", "{word}");
    }
    assert_eq!(f.audited(), 2);

    fs::write(f.run.join("script"), "hang").expect("script");
    fs::write(f.log(), "").expect("log");
    let client = f
        .client_at(f.state_root(), Duration::from_secs(5))
        .expect("client");
    assert_eq!(client.delete_network(&net(), ample()), Err(E::TimedOut));
    assert_eq!(f.requests(), "delete");
}

/// PLUG-12・ERR-2: socket のパスが `sun_path` に収まらない状態ルートは、plugin を起動する前に専用の文言で断る。
/// 収まる最長（Linux 52・macOS 48 バイト）は通り、1 バイト長いと断る。
#[test]
fn plug12_3074_too_long_state_root_is_rejected_before_launch() {
    let max = if cfg!(target_os = "linux") { 52 } else { 48 };
    let f = Fixture::new("long");
    let within = OneShotTimeout::default().as_duration();
    let used = f.run.as_os_str().len() + 1;
    assert!(used < max, "PRECONDITION FAILED: HOME is too long");
    let root = |len: usize| f.run.join("r".repeat(len - used));
    f.client_at(root(max), within).expect("the longest root");
    let e = f.client_at(root(max + 1), within).map(drop).unwrap_err();
    assert_eq!(e, NetPluginRpcError::SocketPathTooLong);
    // 本番の入口も同じ検査を通る。
    let (audit, recorder) = (PeerAuditTarget::Unavailable, Arc::clone(&f.recorder));
    let long = f.store_at(root(max + 1));
    let got = NetPluginClient::new(f.plugin(), &long, audit, recorder).map(drop);
    assert_eq!(got, Err(NetPluginRpcError::SocketPathTooLong));
    let t = TraitError::from(e);
    assert_eq!(
        (t.code(), t.message()),
        (
            ErrorCode::InvalidArgument,
            "state root path is too long for the network plugin socket; use a shorter --root"
        )
    );
    assert_eq!(f.requests(), "");
}

/// PLUG-12・SEC-1: socket の置き場が symlink・他者に開いた権限なら、plugin を起動する前に断る。
#[test]
fn plug12_3074_untrusted_socket_dir_is_rejected() {
    let f = Fixture::new("dir");
    let within = OneShotTimeout::default().as_duration();
    drop(f.store_at(f.state_root()));
    let base = f.state_root().join("@plugin-net");

    let elsewhere = f.run.join("elsewhere");
    fs::create_dir(&elsewhere).expect("mkdir");
    chmod(&elsewhere, 0o700);
    symlink(&elsewhere, &base).expect("symlink");
    let e = f.client_at(f.state_root(), within).map(drop).unwrap_err();
    assert_eq!(e, NetPluginRpcError::SocketDirUnavailable);

    fs::remove_file(&base).expect("unlink");
    fs::create_dir(&base).expect("mkdir");
    chmod(&base, 0o777);
    let e = f.client_at(f.state_root(), within).map(drop).unwrap_err();
    assert_eq!(e, NetPluginRpcError::SocketDirUnavailable);
    assert_eq!(f.requests(), "");
}

/// NET-1・SEC-1・REPAIR-5: start の接続は、残り得るときだけ覚えて 1 回だけ外す。前の接続の残りで断られたときだけ手動回収の
/// 知らせを呼ぶ。切り離しの `NOT_FOUND` は成功、ほかの失敗は残り得るとして返す。印は、残り得る間だけ残る。
///
/// 作ったネットワークの削除は、接続が残っていないと分かったときにだけ 1 回頼む。「ネットワークが無い」と断られた接続は、
/// 作成からもう 1 回だけやり直す。
#[test]
fn net1_3074_start_attachment_is_detached_once_when_it_may_remain() {
    use ErrorCode::{AlreadyExists, FailedPrecondition, Internal, NotFound, Unavailable};
    let f = Fixture::new("start");
    let store = f.records();
    let mark = marks(&[("app", "front exited")]);
    // (台本, 接続の結果, 知らせ, 切り離しの結果, 削除を頼んだか, plugin が受けた要求, 印が残るか)
    for (script, attached, note, detached, deletes, requests, left) in [
        (
            "ok ok ok ok",
            None,
            None,
            None,
            true,
            "create attach detach delete",
            false,
        ),
        (
            "ok ok err:NOT_FOUND ok",
            None,
            None,
            None,
            true,
            "create attach detach delete",
            false,
        ),
        // 外せなかったら、使用中のネットワークの削除は頼まない。
        (
            "ok ok err:INTERNAL",
            None,
            None,
            Some(Internal),
            false,
            "create attach detach",
            true,
        ),
        // 結果不明の後の切り離しも失敗（`MayRemainAttached`）。巻き戻しでもう一度頼む。
        (
            "ok close err:INTERNAL ok ok",
            Some(Unavailable),
            None,
            None,
            true,
            "create attach detach detach delete",
            false,
        ),
        // client が外し終えた失敗と、何も残さない拒否では、もう切り離さず、削除だけを頼む。
        (
            "ok close ok ok",
            Some(Unavailable),
            None,
            None,
            true,
            "create attach detach delete",
            false,
        ),
        (
            "ok err:NOT_FOUND ok err:NOT_FOUND ok",
            Some(NotFound),
            None,
            None,
            true,
            "create attach create attach delete",
            false,
        ),
        // 切り離してやり直しても断られた（別のネットワークに残った接続など）。外すべき接続は作っていない。
        (
            "ok err:ALREADY_EXISTS err:NOT_FOUND err:ALREADY_EXISTS ok",
            Some(AlreadyExists),
            Some(AlreadyExists),
            None,
            true,
            "create attach detach attach delete",
            false,
        ),
        (
            "ok err:FAILED_PRECONDITION err:FAILED_PRECONDITION \
             ok err:FAILED_PRECONDITION err:FAILED_PRECONDITION err:FAILED_PRECONDITION",
            Some(FailedPrecondition),
            Some(FailedPrecondition),
            None,
            true,
            "create attach detach create attach detach delete",
            true,
        ),
    ] {
        let mut start = StartAttachment::default();
        let mut noted = vec![];
        let client = f.client(script);
        let got = start.attach(client, &store, front(), &app(), ample(), |whose, code| {
            assert_eq!(whose, LeftBehind::ThisContainer, "{script}");
            noted.push(code);
        });
        assert_eq!(got.err().map(|e| e.code()), attached, "{script}");
        assert_eq!(noted, Vec::from_iter(note), "{script}");
        let (got, deleted) = detach(&mut start);
        assert_eq!(got, detached, "{script}");
        assert_eq!(deleted, deletes.then_some(Ok(())), "{script}");
        // 覚えは 1 回で消える。
        assert_eq!(detach(&mut start), (None, None), "{script}");
        assert_eq!(f.requests(), requests, "{script}");
        assert_eq!(
            f.marks(),
            if left { mark.clone() } else { vec![] },
            "{script}"
        );
        let _ = fs::remove_file(f.marks_dir().join("app"));
    }
}

/// NET-1・REPAIR-5: 作成の「もうある」は接続へ進む。断られたか結果不明なら、接続せずにその code を返し、残ったかもしれない
/// 資源の削除を 1 回頼む。plugin を起動していなければ、削除も頼まない。
#[test]
fn net1_repair5_3074_create_results_are_told_apart() {
    use ErrorCode::{FailedPrecondition, Internal, NotFound, Timeout, Unavailable};
    let f = Fixture::new("create");
    let store = f.records();
    // (台本, start の結果, 削除の結果, 接続先つきの要求)
    for (script, code, deleted, requests) in [
        (
            "err:ALREADY_EXISTS ok ok ok",
            None,
            Some(Ok(())),
            "create attach detach delete",
        ),
        (
            "err:INTERNAL ok",
            Some(Internal),
            Some(Ok(())),
            "create delete",
        ),
        (
            "err:FAILED_PRECONDITION err:FAILED_PRECONDITION",
            Some(FailedPrecondition),
            Some(Ok(())),
            "create delete",
        ),
        (
            "err:NOT_FOUND err:NOT_FOUND",
            Some(NotFound),
            Some(Ok(())),
            "create delete",
        ),
        ("close ok", Some(Unavailable), Some(Ok(())), "create delete"),
        (
            "garbage err:INTERNAL",
            Some(Internal),
            Some(Err(Internal)),
            "create delete",
        ),
    ] {
        let (mut app, got, notes) = start(f.client(script), &store, "app", ample());
        assert_eq!((got, notes), (code, vec![]), "{script}");
        assert_eq!(detach(&mut app), (None, deleted), "{script}");
        assert_eq!(f.requests(), requests, "{script}");
        assert_eq!(f.marks(), [], "{script}");
    }
    // 接続の 9 秒を残すと、作成を始める 3 秒が無い。
    let until = Instant::now() + Duration::from_secs(11);
    let (mut app, code, notes) = start(f.client(""), &store, "app", until);
    assert_eq!((code, notes), (Some(Timeout), vec![]));
    assert_eq!(detach(&mut app), (None, None));
    assert_eq!(f.requests(), "");
    assert_eq!(f.marks(), []);
}

/// NET-1・CORE-1: 接続の直前に別の supervisor の削除が通っても、作成からの 1 回のやり直しで接続できる。やり直しの作成が
/// 失敗したら、最初の失敗を返す。
#[test]
fn net1_3074_attach_after_a_concurrent_delete_succeeds_with_one_retry() {
    let f = Fixture::new("race");
    let store = f.records();
    for (script, code, requests) in [
        (
            "err:ALREADY_EXISTS err:NOT_FOUND ok ok",
            None,
            "create attach create attach",
        ),
        (
            "ok err:FAILED_PRECONDITION err:NOT_FOUND err:ALREADY_EXISTS ok",
            None,
            "create attach detach create attach",
        ),
        (
            "ok err:NOT_FOUND err:INTERNAL",
            Some(ErrorCode::NotFound),
            "create attach create",
        ),
    ] {
        let (mut app, got, notes) = start(f.client(script), &store, "app", ample());
        assert_eq!((got, notes), (code, vec![]), "{script}");
        assert_eq!(f.requests(), requests, "{script}");
        f.client("ok ok");
        assert_eq!(detach(&mut app), (None, Some(Ok(()))), "{script}");
        assert_eq!(f.marks(), [], "{script}");
    }
}

/// NET-1・CORE-1・SEC-1: 2 つのコンテナの 1 つが終わっただけでは、plugin が削除を断り、もう 1 つの接続には触れない。
/// 断られたのは失敗にしない。最後の 1 つの終了の削除が通る。それが失敗しても切り離しは成功のままで、残ったネットワークは
/// 次の start が使い、その終了がまた消す。
#[test]
fn net1_core1_3074_network_is_deleted_by_the_last_container() {
    let f = Fixture::new("last");
    let store = f.records();
    let (mut one, code, notes) = start(f.client("ok ok"), &store, "one", ample());
    assert_eq!((code, notes), (None, vec![]));
    assert_eq!(f.targets(), ["attach front/one", "create front"]);
    let script = "err:ALREADY_EXISTS ok";
    let (mut two, code, notes) = start(f.client(script), &store, "two", ample());
    assert_eq!((code, notes), (None, vec![]));
    assert_eq!(f.targets(), ["attach front/two", "create front"]);

    f.client("ok err:FAILED_PRECONDITION");
    assert_eq!(detach(&mut one), (None, Some(Ok(()))));
    assert_eq!(f.targets(), ["delete front", "detach front/one"]);
    assert_eq!(f.marks(), marks(&[("two", "front")]));

    f.client("ok ok");
    assert_eq!(detach(&mut two), (None, Some(Ok(()))));
    assert_eq!(f.targets(), ["delete front", "detach front/two"]);
    assert_eq!(f.marks(), []);

    for (script, deleted) in [
        ("ok ok ok err:INTERNAL", Err(ErrorCode::Internal)),
        ("err:ALREADY_EXISTS ok ok ok", Ok(())),
    ] {
        let (mut next, code, notes) = start(f.client(script), &store, "next", ample());
        assert_eq!((code, notes), (None, vec![]), "{script}");
        assert_eq!(detach(&mut next), (None, Some(deleted)), "{script}");
        assert_eq!(f.requests(), "create attach detach delete", "{script}");
        assert_eq!(f.marks(), [], "{script}");
    }
}

/// NET-1・NET-3・#5838: 公開の指定は、接続の要求にそのまま載る。client の中のやり直しと、作成からのやり直しにも同じ列が載り、
/// 無ければ空のまま。要求の順と回数は公開の有無で変わらない。公開できなかった接続は成功にならず、外すべき接続も残らない。
#[test]
fn net1_net3_5838_every_attach_carries_the_published_ports() {
    use ErrorCode::{AlreadyExists, InvalidArgument};
    let f = Fixture::new("publish");
    let store = f.records();
    let port = |proto, host, container| {
        PortPublish::new(proto, [192, 0, 2, 10].into(), host, container).expect("publish")
    };
    let ports = vec![
        port(PortProtocol::Tcp, 8080, 80),
        port(PortProtocol::Udp, 53, 5353),
    ];
    let listed = "Tcp 192.0.2.10:8080:80, Udp 192.0.2.10:53:5353";
    // (台本, 接続の結果, 接続の要求の数, 後始末までに plugin が受けた要求)
    for (script, code, attaches, requests) in [
        ("ok ok ok ok", None, 1, "create attach detach delete"),
        (
            "ok err:ALREADY_EXISTS ok ok ok ok",
            None,
            2,
            "create attach detach attach detach delete",
        ),
        (
            "ok err:FAILED_PRECONDITION err:NOT_FOUND ok ok ok ok",
            None,
            2,
            "create attach detach create attach detach delete",
        ),
        // 受け口が使用中。やり直しは 1 回で、切り離しの対象は残らない。
        (
            "ok err:ALREADY_EXISTS err:NOT_FOUND err:ALREADY_EXISTS ok",
            Some(AlreadyExists),
            2,
            "create attach detach attach delete",
        ),
        (
            "ok err:INVALID_ARGUMENT ok",
            Some(InvalidArgument),
            1,
            "create attach delete",
        ),
    ] {
        for (publish, line) in [(ports.clone(), listed), (vec![], "")] {
            let network = BridgeNetwork { publish, ..front() };
            let mut start = StartAttachment::default();
            let got = start.attach(
                f.client(script),
                &store,
                network,
                &app(),
                ample(),
                |_, _| {},
            );
            assert_eq!(got.err().map(|e| e.code()), code, "{script}");
            assert_eq!(detach(&mut start), (None, Some(Ok(()))), "{script}");
            assert_eq!(f.published(), vec![line; attaches], "{script}");
            assert_eq!(f.requests(), requests, "{script}");
            assert_eq!(f.marks(), [], "{script}");
        }
    }
}

/// NET-3・REPAIR-5・#5838: 上限を超える公開は、接続を頼む plugin を起動せずに断る。上限ちょうどは通る。
#[test]
fn net3_5838_too_many_published_ports_are_refused_before_launch() {
    let f = Fixture::new("many");
    let ports = |n: usize| -> Vec<_> {
        (1..=u16::try_from(n).expect("count"))
            .map(|p| PortPublish::new(PortProtocol::Tcp, [192, 0, 2, 10].into(), p, 80))
            .collect::<Result<_, _>>()
            .expect("publish")
    };
    for (count, want, requests) in [
        (MAX_PORT_PUBLISHES, Ok(()), "attach"),
        (
            MAX_PORT_PUBLISHES + 1,
            Err(NetPluginRpcError::InvalidRequest),
            "",
        ),
    ] {
        let client = f.client("ok");
        let got = client.attach(&net(), &app(), None, &ports(count), ample());
        assert_eq!(got.map(drop), want, "{count}");
        assert_eq!(f.requests(), requests, "{count}");
    }
}

/// 印の一覧の期待値。
fn marks(want: &[(&str, &str)]) -> Vec<(String, String)> {
    want.iter()
        .map(|(id, network)| ((*id).to_owned(), (*network).to_owned()))
        .collect()
}

/// 接続先（plugin が受ける名前は `front`）。
fn front() -> BridgeNetwork {
    BridgeNetwork {
        name: net(),
        subnet: fixed(),
        publish: vec![],
    }
}

/// 覚えている接続を外す。戻り値は、切り離しの失敗の code と、削除を頼んだときの結果。
fn detach(start: &mut StartAttachment) -> (Option<ErrorCode>, Option<Result<(), ErrorCode>>) {
    let mut deleted = None;
    let got = start.detach(|_, result| deleted = Some(result));
    (got.err().map(|e| e.code()), deleted)
}

/// 記録が無いと答えるまでに [`SlowStore::DELAY`] かかる状態ストア。照会のほかは使わない。
struct SlowStore;

impl SlowStore {
    const DELAY: Duration = Duration::from_millis(1_200);

    fn refuse<T>() -> Result<T, TraitError> {
        Err(TraitError::new(ErrorCode::Unimplemented, "not used"))
    }
}

impl StateStore for SlowStore {
    fn create(&self, _: &CreateStateRequest) -> Result<StateRecord, TraitError> {
        Self::refuse()
    }
    fn update(&self, _: &UpdateStateRequest) -> Result<StateRecord, TraitError> {
        Self::refuse()
    }
    fn get(&self, _: &GetStateRequest) -> Result<StateRecord, TraitError> {
        std::thread::sleep(Self::DELAY);
        Err(TraitError::new(ErrorCode::NotFound, "no record"))
    }
    fn list(&self, _: &ListStateRequest) -> Result<StateList, TraitError> {
        Self::refuse()
    }
    fn delete(&self, _: &DeleteStateRequest) -> Result<DeleteStateResponse, TraitError> {
        Self::refuse()
    }
}

/// `id` を `front` へ接続する。戻り値は、接続の覚え・結果の code・知らせ。
fn start(
    client: NetPluginClient,
    store: &dyn StateStore,
    id: &str,
    until: Instant,
) -> (
    StartAttachment,
    Option<ErrorCode>,
    Vec<(LeftBehind, ErrorCode)>,
) {
    let (mut start, mut notes) = (StartAttachment::default(), Vec::new());
    let id = ContainerId::new(id).expect("id");
    let got = start.attach(client, store, front(), &id, until, |whose, code| {
        notes.push((whose, code));
    });
    (start, got.err().map(|e| e.code()), notes)
}

/// NET-1・CORE-1・SEC-1: 次の start は、同じネットワークの孤児（回収を確かめた印があるか、記録が無い）だけを自分の接続の
/// 前に外す。回収を確かめていないもの（記録が `Stopped` でも、起動し直しの途中で supervisor が落ちてプロセスだけが生きて
/// いることがある）・持ち主の supervisor が生きているもの・別のネットワークのものには触れない。
#[test]
fn net1_sec1_3074_next_start_reclaims_only_the_orphans() {
    let f = Fixture::new("orphans");
    let store = f.records();
    for id in ["exited", "stopped", "running", "held"] {
        let cid = ContainerId::new(id).expect("id");
        let status = match id {
            "running" => ContainerStatus::running(cid, NonZeroU32::new(4242)),
            _ => ContainerStatus::stopped(cid, Some(0)),
        };
        let bundle = f.run.join("bundle");
        store
            .create(&CreateStateRequest::new(status, bundle).expect("request"))
            .expect("record");
    }
    // 再起動のバックオフ中と同じ、記録が `Stopped` でも持ち主が生きている接続。
    let (mut held, code, notes) = start(f.client("ok ok"), &store, "held", ample());
    assert_eq!((code, notes), (None, vec![]));
    // 外さずに終わった supervisor の印は、中身を残したままロックだけが外れる。
    let (crashed, code, notes) = start(f.client("ok ok"), &store, "gone", ample());
    assert_eq!((code, notes), (None, vec![]));
    drop(crashed);
    assert_eq!(f.marks(), marks(&[("gone", "front"), ("held", "front")]));
    for (id, network) in [
        ("exited", "front exited"),
        ("stopped", "front"),
        ("running", "front"),
        ("elsewhere", "back exited"),
        ("empty", ""),
    ] {
        f.leave_mark(id, network);
    }

    let (mut app, code, notes) = start(f.client("ok ok ok ok"), &store, "app", ample());
    assert_eq!((code, notes), (None, vec![]));
    assert_eq!(f.requests(), "create detach detach attach");
    assert_eq!(
        f.targets(),
        [
            "attach front/app",
            "create front",
            "detach front/exited",
            "detach front/gone"
        ]
    );
    let kept = [
        ("elsewhere", "back exited"),
        ("held", "front"),
        ("running", "front"),
        ("stopped", "front"),
    ];
    assert_eq!(f.marks(), marks(&[&[("app", "front")], &kept[..]].concat()));

    f.client("ok ok ok ok");
    assert_eq!(detach(&mut held), (None, Some(Ok(()))));
    assert_eq!(detach(&mut app), (None, Some(Ok(()))));
    assert_eq!(f.requests(), "detach delete detach delete");
    assert_eq!(f.marks(), marks(&[kept[0], kept[2], kept[3]]));
}

/// NET-1・REPAIR-4・REPAIR-5: 孤児を外せなくても start の接続は進み、code を知らせて印を残す。その次の start が片付ける。
/// 回収の時間が無ければ孤児には触れず、時間切れを知らせる。
#[test]
fn net1_repair5_3074_failed_orphan_is_told_and_left_to_the_next_start() {
    let f = Fixture::new("orphanfail");
    let store = f.records();
    drop(start(f.client("ok ok"), &store, "gone", ample()));
    let gone = ("gone", "front");
    // 記録の照会で、回収の 4 秒のうち切り離しを始める 3 秒を使ってしまう場合と、外すのを断られる場合。
    for (script, store, code) in [
        (
            "ok ok ok ok",
            &SlowStore as &dyn StateStore,
            ErrorCode::Timeout,
        ),
        ("ok err:INTERNAL ok ok ok", &store, ErrorCode::Internal),
    ] {
        let (mut app, failed, notes) = start(f.client(script), store, "app", ample());
        assert_eq!(failed, None, "{script}");
        assert_eq!(notes, [(LeftBehind::Orphan, code)], "{script}");
        assert_eq!(f.marks(), marks(&[("app", "front"), gone]), "{script}");
        assert_eq!(detach(&mut app), (None, Some(Ok(()))), "{script}");
        assert_eq!(f.marks(), marks(&[gone]), "{script}");
    }

    let script = "ok err:NOT_FOUND ok";
    let (_app, code, notes) = start(f.client(script), &store, "app", ample());
    assert_eq!((code, notes), (None, vec![]));
    assert_eq!(f.requests(), "create detach attach");
    assert_eq!(f.marks(), marks(&[("app", "front")]));
}

/// NET-1・SEC-1: 同じ ID の前の接続が別のネットワークに残っていれば、先にそこから外す。外せなければ接続せず、印は元の
/// ネットワークを指したまま残る。外せたら、元のネットワークの削除も頼み、消せなくても接続は進む。前の supervisor が生きている間は、何も頼まずに断る。
#[test]
fn net1_sec1_3074_previous_attachment_of_the_same_id_is_settled_first() {
    let f = Fixture::new("previous");
    let store = f.records();
    drop(start(f.client("err:NOT_FOUND"), &store, "app", ample()));
    assert_eq!(f.marks(), []);
    f.leave_mark("app", "back");
    let (_, code, notes) = start(f.client("err:INTERNAL"), &store, "app", ample());
    assert_eq!(code, Some(ErrorCode::Internal));
    assert_eq!(notes, [(LeftBehind::ThisContainer, ErrorCode::Internal)]);
    assert_eq!(f.targets(), ["detach back/app"]);
    assert_eq!(f.marks(), marks(&[("app", "back")]));

    let script = "ok err:INTERNAL ok ok";
    let (mut first, code, notes) = start(f.client(script), &store, "app", ample());
    assert_eq!(code, None);
    assert_eq!(notes, [(LeftBehind::Network, ErrorCode::Internal)]);
    assert_eq!(f.requests(), "detach delete create attach");
    assert_eq!(
        f.targets(),
        [
            "attach front/app",
            "create front",
            "delete back",
            "detach back/app"
        ]
    );
    assert_eq!(f.marks(), marks(&[("app", "front")]));

    // 前の持ち主を待つ時間が過ぎている期限。
    let until = Instant::now() + Duration::from_secs(9);
    let mut second = StartAttachment::default();
    let e = second
        .attach(f.client(""), &store, front(), &app(), until, |_, _| {
            panic!("nothing is left behind")
        })
        .expect_err("the previous owner is alive");
    assert_eq!(
        (e.code(), e.message()),
        (
            ErrorCode::FailedPrecondition,
            "the previous supervisor of this container has not finished detaching its network; start it again later"
        )
    );
    assert_eq!(f.requests(), "");

    f.client("ok ok");
    assert_eq!(detach(&mut first), (None, Some(Ok(()))));
    assert_eq!(f.marks(), []);
    // 同じネットワークの前の印から始めても、動いている間は「回収を確かめた」と書かれていない。
    f.leave_mark("app", "front exited");
    let (_second, code, notes) = start(f.client("ok ok"), &store, "app", ample());
    assert_eq!((code, notes), (None, vec![]));
    assert_eq!(f.marks(), marks(&[("app", "front")]));
}

/// NET-1・SEC-1・REPAIR-4: 読めない印は、残りの手がかりとして残す。同じ ID の start は何も頼まずに断り、ほかの start は知らせて進む。
#[test]
fn net1_sec1_3074_unreadable_mark_is_kept_and_told() {
    let f = Fixture::new("badmark");
    let store = f.records();
    drop(start(f.client("err:NOT_FOUND"), &store, "app", ample()));
    let (bad, bad2) = (("bad", "front exi"), ("bad2", "front exi"));
    f.leave_mark(bad.0, bad.1);

    let (_, code, notes) = start(f.client(""), &store, "bad", ample());
    assert_eq!((code, notes), (Some(ErrorCode::Internal), vec![]));
    assert_eq!(f.requests(), "");
    assert_eq!(f.marks(), marks(&[bad]));

    // 同じ code の知らせは、印がいくつあっても 1 回だけ。
    f.leave_mark(bad2.0, bad2.1);
    let (_app, code, notes) = start(f.client("ok ok"), &store, "app", ample());
    assert_eq!(
        (code, notes),
        (None, vec![(LeftBehind::Orphan, ErrorCode::Internal)])
    );
    assert_eq!(f.targets(), ["attach front/app", "create front"]);
    assert_eq!(f.marks(), marks(&[("app", "front"), bad, bad2]));
}

/// NET-1・SEC-1・REPAIR-4・REPAIR-5: 孤児を探すのは、置き場の名前 4096 個までと 4 秒まで。ID として読めない名前も数える。
/// 打ち切ったら 1 回だけ知らせて何も消さず、この start の接続は進む。
#[test]
fn net1_repair5_3074_orphan_scan_stops_at_the_count_and_the_deadline() {
    let f = Fixture::new("orphanscan");
    let store = f.records();
    // 印の置き場は最初の接続が作る。
    drop(start(f.client("err:NOT_FOUND"), &store, "app", ample()));
    // 置いておく読めない名前の数。自分の印を足して 4096 個までは見終える。
    let mut names = 0;
    for (total, want) in [
        (0, vec![]),
        (4095, vec![]),
        (
            4097,
            vec![(LeftBehind::Orphan, ErrorCode::ResourceExhausted)],
        ),
    ] {
        for n in names..total {
            fs::write(f.marks_dir().join(format!("not an id {n}")), "front exited").expect("name");
        }
        names = total;
        let (mut app, code, notes) = start(f.client("ok ok ok ok"), &store, "app", ample());
        assert_eq!((code, notes), (None, want), "{total}");
        assert_eq!(f.targets(), ["attach front/app", "create front"], "{total}");
        assert_eq!(detach(&mut app), (None, Some(Ok(()))), "{total}");
        let left = fs::read_dir(f.marks_dir()).expect("marks").count();
        assert_eq!(left, total);
    }
    for n in 0..names {
        fs::remove_file(f.marks_dir().join(format!("not an id {n}"))).expect("name");
    }

    // 1 つ目の壊れた印の知らせの間に期限を過ぎると、2 つ目は見ない。
    let bad = [("bad", "front exi"), ("bad2", "front exi")];
    bad.iter().for_each(|(id, text)| f.leave_mark(id, text));
    let (mut app, mut notes) = (StartAttachment::default(), vec![]);
    let client = f.client("ok ok");
    let got = app.attach(client, &store, front(), &self::app(), ample(), |_, code| {
        if code == ErrorCode::Internal {
            std::thread::sleep(Duration::from_millis(4_100));
        }
        notes.push(code);
    });
    assert_eq!(got.err().map(|e| e.code()), None);
    assert_eq!(notes, [ErrorCode::Internal, ErrorCode::Timeout]);
    assert_eq!(f.marks(), marks(&[("app", "front"), bad[0], bad[1]]));
}

/// SEC-1・PLUG-12: 印の置き場が symlink・他者に開いた権限なら、何も頼まずに断る。
#[test]
fn sec1_3074_untrusted_mark_dir_is_rejected() {
    let f = Fixture::new("markdir");
    let store = f.records();
    let refused = |client| {
        let (_, code, notes) = start(client, &store, "app", ample());
        assert_eq!(notes, []);
        assert_eq!(code, Some(NetPluginRpcError::SocketDirUnavailable.code()));
        assert_eq!(f.requests(), "");
    };
    let client = f.client("");
    let elsewhere = f.run.join("elsewhere");
    fs::create_dir(&elsewhere).expect("mkdir");
    chmod(&elsewhere, 0o700);
    symlink(&elsewhere, f.marks_dir()).expect("symlink");
    refused(client);

    fs::remove_file(f.marks_dir()).expect("unlink");
    fs::create_dir(f.marks_dir()).expect("mkdir");
    chmod(&f.marks_dir(), 0o777);
    refused(f.client(""));
    assert_eq!(fs::read_dir(&elsewhere).expect("dir").count(), 0);
}

/// 呼び出したスレッドの status。
#[cfg(target_os = "linux")]
fn own_status() -> String {
    fs::read_to_string("/proc/thread-self/status").expect("status")
}

/// status の (inheritable, permitted, effective, bounding, ambient)。
#[cfg(target_os = "linux")]
fn capabilities(status: &str) -> [CapMask; 5] {
    let s = parse_proc_status(status).expect("parse");
    [
        s.inheritable,
        s.permitted,
        s.effective,
        s.bounding,
        s.ambient,
    ]
}

/// plugin に渡す集合（`CAP_NET_BIND_SERVICE` = 10・`CAP_NET_ADMIN` = 12・`CAP_SYS_ADMIN` = 21）。製品の定数を使わずに書く。
#[cfg(target_os = "linux")]
const PLUGIN_CAPS: &str = "CapInh:\t0000000000201400\nCapPrm:\t0000000000201400\n\
    CapEff:\t0000000000201400\nCapBnd:\t0000000000201400\nCapAmb:\t0000000000201400\n";

/// SEC-1・#3074: 渡す権限へ縮められなければ、plugin を起動せずに `FAILED_PRECONDITION` で断る。何も起動していないので、
/// 接続の失敗の後の切り離しもしない。
#[cfg(target_os = "linux")]
#[test]
fn sec1_3074_plugin_is_not_launched_when_capabilities_cannot_be_reduced() {
    let before = own_status();
    let held = capabilities(&before)[1].known();
    assert!(
        !held.contains(Capability::NetAdmin) || !held.contains(Capability::SysAdmin),
        "PRECONDITION FAILED: run without CAP_NET_ADMIN or CAP_SYS_ADMIN"
    );
    let f = Fixture::new("nocap");
    let client = f.client("ok ok ok").restrict_for_test(true);
    let got = client.attach(&net(), &app(), None, &[], ample()).map(drop);
    assert_eq!(got, Err(NetPluginRpcError::LaunchFailed));
    assert_eq!(
        NetPluginRpcError::LaunchFailed.code(),
        ErrorCode::FailedPrecondition
    );
    assert_eq!(
        client.create_network(&net(), fixed(), ample()),
        Err(NetPluginRpcError::LaunchFailed)
    );
    assert_eq!(f.requests(), "");
    assert!(!f.run.join("status").exists(), "the plugin must not start");
    assert_eq!(
        f.ops(),
        [
            ("net_plugin_attach".to_owned(), 0, 1),
            ("net_plugin_create_network".to_owned(), 0, 1),
        ]
    );
    assert_eq!(capabilities(&own_status()), capabilities(&before));
}

/// SEC-1・#3074（実機前提）: 起動した plugin の 5 集合は [`PLUGIN_CAPS`] ちょうど。起動した側の権限と、
/// その後に起動した別の子の権限は変わらない。
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires CAP_NET_ADMIN, CAP_SYS_ADMIN and CAP_SETPCAP (root): SEC-1, #3074"]
fn sec1_3074_plugin_gets_only_the_listed_capabilities() {
    let child = || {
        let out = std::process::Command::new("cat")
            .arg("/proc/self/status")
            .output()
            .expect("cat");
        capabilities(&String::from_utf8(out.stdout).expect("utf8"))
    };
    let (own, own_child) = (capabilities(&own_status()), child());
    for held in [own, own_child] {
        let held = held[1].known();
        for cap in [
            Capability::NetBindService,
            Capability::NetAdmin,
            Capability::SysAdmin,
            Capability::Kill,
        ] {
            assert!(held.contains(cap), "PRECONDITION FAILED: {cap:?}");
        }
    }
    let f = Fixture::new("caps");
    let status = || fs::read_to_string(f.run.join("status")).expect("plugin status");

    // 縮めなければ、ほかの子と同じ広い権限が渡る。
    let client = f.client("ok ok ok");
    client
        .create_network(&net(), fixed(), ample())
        .expect("create");
    assert_eq!(capabilities(&status()), own_child);

    let client = client.restrict_for_test(true);
    let attached = client.attach(&net(), &app(), None, &[], ample());
    attached.expect("attach");
    let got = status();
    let caps: String = got
        .lines()
        .filter(|l| l.starts_with("Cap"))
        .map(|l| format!("{l}\n"))
        .collect();
    assert_eq!(caps, PLUGIN_CAPS);
    client.detach(&net(), &app(), ample()).expect("detach");
    assert_eq!(f.requests(), "create attach detach");
    assert_eq!(capabilities(&own_status()), own);
    assert_eq!(child(), own_child);
}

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
    ContainerId, ErrorCode, IpCidr, ListStateRequest, NetworkName, StateStore as _, TraitError,
};
use fandhe_container_plugin::{
    ControlMessage, FRAME_HEADER_LEN, Frame, FrameHeader, JsonLinesPeerAuthObserver,
    MAX_PAYLOAD_LEN, MessageId, NetworkAttachedBody, NetworkNetnsBody, NetworkRequest,
    NetworkResponse, NetworkRpcCidr, NetworkRpcName, NetworkRpcNetnsPath, OneShotTimeout,
    PLUGIN_SOCKET_ENV, PROTOCOL_VERSION, PluginError, PluginErrorCode, RpcTimeout, RuntimeId,
    UdsStream, decode_message, encode_message,
};
use fandhe_container_supervisor::net_plugin_launch::verify_net_plugin_in_for_test;
use fandhe_container_supervisor::net_plugin_rpc::{NetPluginClient, NetPluginRpcError};
use fandhe_container_supervisor::net_plugin_start::StartAttachment;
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
        self.client_at(self.state_root(), OneShotTimeout::default().as_duration())
            .expect("client")
    }

    /// plugin が受けた要求の種類を、受けた順で返す。
    fn requests(&self) -> String {
        let log = fs::read_to_string(self.log()).expect("read log");
        log.lines().collect::<Vec<_>>().join(" ")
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
            .attach(&net(), &app(), Some(fixed()), ample())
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
    client.create_network(&net(), fixed()).expect("create");
    let got = client
        .attach(&net(), &app(), None, ample())
        .expect("attach");
    let root = fs::canonicalize(f.state_root()).expect("canonicalize");
    assert_eq!(got.netns.root(), root.join("@netns"));
    assert_eq!(got.netns.path(), root.join("@netns/app"));
    assert_eq!(got.netns.identity(), (DEV, INO));
    assert_eq!(got.address, IpCidr::new(ip(2), 24).expect("cidr"));
    assert_eq!(got.gateway, Some(ip(1)));
    client.detach(&net(), &app(), ample()).expect("detach");
    let got = client
        .attach(&net(), &app(), Some(fixed()), ample())
        .expect("attach");
    assert_eq!(got.address, fixed());
    client.delete_network(&net()).expect("delete");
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
    let got = client.attach(&net(), &app(), None, ample()).map(drop);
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
        let got = client.attach(&net(), &app(), None, within(secs)).map(drop);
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
        let got = client.detach(&net(), &app(), within(secs));
        assert_eq!(got, Err(NetPluginRpcError::NotEnoughTime), "{secs}");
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
    let got = client.attach(&net(), &app(), None, deadline).map(drop);
    assert_eq!(got, Err(NetPluginRpcError::TimedOut));
    assert_eq!(f.requests(), "attach detach");
}

/// REPAIR-5・NET-1: 切り離しに時間がかかり、残りがやり直しに足りなくなったら、やり直さずに元の失敗を返す。
#[test]
fn repair5_3074_retry_is_not_started_without_enough_time() {
    let f = Fixture::new("late");
    let client = f.client("err:ALREADY_EXISTS slow");
    let deadline = Instant::now() + Duration::from_secs(8) + SLOW;
    let got = client.attach(&net(), &app(), None, deadline).map(drop);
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
        client.create_network(&net(), fixed()),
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
        assert_eq!(client.create_network(&net(), fixed()), violation, "{word}");
        assert_eq!(client.detach(&net(), &app(), ample()), violation, "{word}");
        assert_eq!(client.delete_network(&net()), violation, "{word}");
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
        assert_eq!(f.client(word).delete_network(&net()), Err(want), "{word}");
        assert_eq!(f.requests(), "delete", "{word}");
    }
    assert_eq!(f.audited(), 2);

    fs::write(f.run.join("script"), "hang").expect("script");
    fs::write(f.log(), "").expect("log");
    let client = f
        .client_at(f.state_root(), Duration::from_secs(5))
        .expect("client");
    assert_eq!(client.delete_network(&net()), Err(E::TimedOut));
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
/// 知らせを呼ぶ。切り離しの `NOT_FOUND` は成功、ほかの失敗は残り得るとして返す。
#[test]
fn net1_3074_start_attachment_is_detached_once_when_it_may_remain() {
    use ErrorCode::{AlreadyExists, FailedPrecondition, Internal, NotFound, Unavailable};
    let f = Fixture::new("start");
    // (台本, 接続の結果, 知らせ, 切り離しの結果, plugin が受けた要求)
    for (script, attached, note, detached, requests) in [
        ("ok ok", None, None, None, "attach detach"),
        ("ok err:NOT_FOUND", None, None, None, "attach detach"),
        (
            "ok err:INTERNAL",
            None,
            None,
            Some(Internal),
            "attach detach",
        ),
        // 結果不明の後の切り離しも失敗（`MayRemainAttached`）。巻き戻しでもう一度頼む。
        (
            "close err:INTERNAL ok",
            Some(Unavailable),
            None,
            None,
            "attach detach detach",
        ),
        // client が外し終えた失敗と、何も残さない拒否では、もう切り離さない。
        ("close ok", Some(Unavailable), None, None, "attach detach"),
        ("err:NOT_FOUND", Some(NotFound), None, None, "attach"),
        // 切り離してやり直しても断られた（別のネットワークに残った接続など）。外すべき接続は作っていない。
        (
            "err:ALREADY_EXISTS err:NOT_FOUND err:ALREADY_EXISTS",
            Some(AlreadyExists),
            Some(AlreadyExists),
            None,
            "attach detach attach",
        ),
        (
            "err:FAILED_PRECONDITION err:FAILED_PRECONDITION",
            Some(FailedPrecondition),
            Some(FailedPrecondition),
            None,
            "attach detach",
        ),
    ] {
        let mut start = StartAttachment::default();
        let mut noted = None;
        let got = start.attach(f.client(script), net(), &app(), ample(), |code| {
            noted = Some(code);
        });
        assert_eq!(got.err().map(|e| e.code()), attached, "{script}");
        assert_eq!(noted, note, "{script}");
        let got = start.detach();
        assert_eq!(got.err().map(|e| e.code()), detached, "{script}");
        // 覚えは 1 回で消える。
        assert!(start.detach().is_ok(), "{script}");
        assert_eq!(f.requests(), requests, "{script}");
    }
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

/// plugin に渡す集合（`CAP_NET_ADMIN` = 12・`CAP_SYS_ADMIN` = 21）。製品の定数を使わずに書く。
#[cfg(target_os = "linux")]
const PLUGIN_CAPS: &str = "CapInh:\t0000000000201000\nCapPrm:\t0000000000201000\n\
    CapEff:\t0000000000201000\nCapBnd:\t0000000000201000\nCapAmb:\t0000000000201000\n";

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
    let got = client.attach(&net(), &app(), None, ample()).map(drop);
    assert_eq!(got, Err(NetPluginRpcError::LaunchFailed));
    assert_eq!(
        NetPluginRpcError::LaunchFailed.code(),
        ErrorCode::FailedPrecondition
    );
    assert_eq!(
        client.create_network(&net(), fixed()),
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

/// SEC-1・#3074（実機前提）: 起動した plugin の 5 集合は `CAP_NET_ADMIN`・`CAP_SYS_ADMIN` ちょうど。起動した側の権限と、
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
        for cap in [Capability::NetAdmin, Capability::SysAdmin, Capability::Kill] {
            assert!(held.contains(cap), "PRECONDITION FAILED: {cap:?}");
        }
    }
    let f = Fixture::new("caps");
    let status = || fs::read_to_string(f.run.join("status")).expect("plugin status");

    // 縮めなければ、ほかの子と同じ広い権限が渡る。
    let client = f.client("ok ok ok");
    client.create_network(&net(), fixed()).expect("create");
    assert_eq!(capabilities(&status()), own_child);

    let client = client.restrict_for_test(true);
    let attached = client.attach(&net(), &app(), None, ample());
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

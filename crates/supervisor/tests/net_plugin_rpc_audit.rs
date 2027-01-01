//! plugin-net の応答の拒否が、本番の入口 `NetPluginClient::new` から中継（`ControlAuditRelay`）を通り、
//! `<状態ルート>/@audit.log` へ 1 件 1 行で届くことの結合試験（SEC-4・SEC-1・NET-1・REPAIR-12・#3074）。
//!
//! 中継は単一スレッドの時点でしか作れないため独自 `main`（`harness = false`）で動かす。偽の plugin はこのバイナリの
//! 複製で、`PLUGIN_SOCKET_ENV` つきで起動されたときに応答の役になる。root もネットワークの操作も要らない。

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn main() {
    println!("net_plugin_rpc_audit: Linux and macOS only, not applicable");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn main() {
    match std::env::var_os(fandhe_container_plugin::PLUGIN_SOCKET_ENV) {
        Some(sock) => imp::plugin(sock.as_ref()),
        None => imp::run(),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod imp {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use fandhe_container_core::audit_log::{AuditRecord, AuditSink};
    use fandhe_container_core::observability::{OpName, OpRecorder};
    use fandhe_container_core::plugin_backend::{PeerAuditTarget, open_peer_audit_relay};
    use fandhe_container_core::plugin_trust::{TrustedOwners, verify_plugin_dir};
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{ContainerId, ErrorCode, NetworkName, TraitError};
    use fandhe_container_plugin::{
        ControlMessage, JsonLinesPeerAuthObserver, NetworkAttachedBody, NetworkNetnsBody,
        NetworkRequest, NetworkResponse, NetworkRpcCidr, NetworkRpcName, NetworkRpcNetnsPath,
        PluginError, PluginErrorCode, RpcTimeout, RuntimeId, UdsStream, decode_message,
        encode_message,
    };
    use fandhe_container_supervisor::net_plugin_launch::verify_net_plugin_in_for_test;
    use fandhe_container_supervisor::net_plugin_rpc::{NetPluginClient, NetPluginRpcError};

    const FILE: &str = "fandhe-container-plugin-net";
    const IO_WITHIN: Duration = Duration::from_secs(5);
    /// 往復の期限を切り詰めない長さの、呼び出し側の期限。
    const WITHIN: Duration = Duration::from_secs(300);
    /// 偽の plugin が応答に載せる、監査ログへ写してはならない値。
    const FOREIGN: &str = "intruder";

    struct NoSink;

    impl AuditSink for NoSink {
        fn record(&self, _record: &AuditRecord) -> Result<(), TraitError> {
            Ok(())
        }
    }

    struct Dir(PathBuf);

    impl Dir {
        fn new(base: &Path, name: &str, mode: u32) -> Self {
            let dir = base.join(format!("{name}-{}", std::process::id()));
            fs::create_dir(&dir).expect("mkdir");
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).expect("chmod");
            Self(dir)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub fn run() {
        // 信頼できる親を持つ場所と、`sun_path` に収まる短い場所（macOS の `temp_dir()` は長い）。
        let (home, short) = if cfg!(target_os = "linux") {
            let home = PathBuf::from(std::env::var_os("HOME").expect("HOME must be set"));
            (home.clone(), home)
        } else {
            let temp = fs::canonicalize(std::env::temp_dir()).expect("canonicalize temp_dir");
            (temp, PathBuf::from("/private/tmp"))
        };
        let run = Dir::new(&short, "fc-npra", 0o700);
        let store = StateRoot::resolve(Some(run.0.join("s"))).and_then(FileStateStore::open);
        let store = store.expect("open store");
        let root = fs::canonicalize(run.0.join("s")).expect("canonicalize");
        let audit = open_peer_audit_relay(Some(root.clone()));
        assert!(matches!(audit, PeerAuditTarget::Relay(_)), "{audit:?}");

        let bin = Dir::new(&home, "fc-nprab", 0o755);
        let exe = bin.0.join(FILE);
        fs::copy(std::env::current_exe().expect("current_exe"), &exe).expect("copy exe");
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).expect("chmod");
        let digest = verify_plugin_dir(&bin.0)
            .and_then(|d| d.verify_file(FILE.as_ref()))
            .and_then(|f| f.sha256())
            .expect("PRECONDITION FAILED: the plugin directory is not trusted");
        let list = bin.0.join("allowed-sha256sums");
        fs::write(&list, format!("{digest}  {FILE}\n")).expect("list");
        fs::set_permissions(&list, fs::Permissions::from_mode(0o644)).expect("chmod");
        let recorder = Arc::new(OpRecorder::new());
        let owners = TrustedOwners::RootOrEffectiveUser;
        let plugin = verify_net_plugin_in_for_test(&bin.0, owners, &NoSink, &recorder);
        let client = NetPluginClient::new(
            plugin.expect("verify"),
            &store,
            audit,
            Arc::clone(&recorder),
        )
        .expect("client");

        let net = NetworkName::new("front").expect("network");
        let app = ContainerId::new("app").expect("container");
        let lines = || fs::read_to_string(root.join("@audit.log")).unwrap_or_default();
        let attach_with = |client: &NetPluginClient, word: &str| {
            fs::write(run.0.join("word"), word).expect("word");
            client
                .attach(&net, &app, None, &[], Instant::now() + WITHIN)
                .map(drop)
        };

        let rejected = Err(NetPluginRpcError::Rejected(ErrorCode::NotFound));
        // 本番の構成は権限を縮める専用のスレッドを使う。縮める権限の無い環境では、起動せずに断る。どちらでも、最後の
        // `assert_single_threaded` のとおりスレッドを残さない。
        let got = attach_with(&client, "reject");
        let refused = cfg!(target_os = "linux") && got == Err(NetPluginRpcError::LaunchFailed);
        assert!(refused || got == rejected, "{got:?}");
        assert_eq!(lines(), "");

        let client = client.restrict_for_test(false);
        let attach = |word: &str| attach_with(&client, word);
        // plugin の拒否は応答の拒否ではないので、記録しない。
        assert_eq!(attach("reject"), rejected);
        assert_eq!(lines(), "");

        for (n, word) in (1..).zip(["container", "outside", "broken"]) {
            let got = attach(word);
            assert_eq!(got, Err(NetPluginRpcError::ProtocolViolation), "{word}");
            let text = lines();
            assert_eq!(text.lines().count(), n, "{word}: {text}");
            let line = text.lines().last().expect("a line");
            let dir = root.join("@plugin-net/fandhe-container");
            for part in [
                r#""layer":"plugin_peer""#,
                r#""reason":"plugin_peer_response_violation""#,
                r#""container_id":"app""#,
                &format!(r#""path":"{}""#, dir.display()),
            ] {
                assert!(line.contains(part), "{word}: {part} is not in {line}");
            }
            assert!(!line.contains(FOREIGN), "{word}: {line}");
        }
        #[cfg(target_os = "linux")]
        assert_single_threaded();
        let name = OpName::new("plugin_peer_audit").expect("name");
        let stats = recorder.snapshot_op(&name).expect("recorded");
        assert_eq!((stats.success(), stats.failure()), (3, 0));
        println!("net_plugin_rpc_audit: all scenarios passed");
    }

    /// NET-1・CORE-2: 往復はスレッドを残さない。start は接続の後に、単一スレッドを要求する launch を呼ぶ。
    /// 終わったスレッドが数から消えるまでの遅れは、start と同じ 1 秒まで待つ。
    #[cfg(target_os = "linux")]
    fn assert_single_threaded() {
        let until = Instant::now() + Duration::from_secs(1);
        loop {
            let status = fs::read_to_string("/proc/self/status").expect("status");
            let threads = status.lines().find(|l| l.starts_with("Threads:"));
            if threads == Some("Threads:\t1") {
                return;
            }
            assert!(Instant::now() < until, "{threads:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// 偽の plugin: 切り離しは要求どおりに返し、接続は `word` の指すとおりに外れた応答を返す。
    pub fn plugin(sock: &Path) {
        let root = std::env::args()
            .find_map(|a| a.strip_prefix("--state-root=").map(PathBuf::from))
            .expect("--state-root");
        let word = root.parent().expect("parent").join("word");
        let word = fs::read_to_string(word).expect("word");
        let mut s = UdsStream::connect(sock, IO_WITHIN, &mut JsonLinesPeerAuthObserver::new())
            .expect("connect");
        let t = RpcTimeout::new(IO_WITHIN).expect("timeout");
        let frame = s.read_frame(t).expect("read");
        let Ok(ControlMessage::Request { id, body }) = decode_message::<NetworkRequest>(&frame)
        else {
            panic!("expected a request");
        };
        let frame = match (body, word.as_str()) {
            (NetworkRequest::Detach(b), _) => encode_message(&ControlMessage::Response {
                id,
                body: NetworkResponse::Detached(b),
            }),
            (_, "reject") => encode_message(&ControlMessage::<NetworkResponse>::Error {
                id,
                error: PluginError::new(PluginErrorCode::NotFound, FOREIGN),
            }),
            (_, "broken") => encode_message(&ControlMessage::Response { id, body: FOREIGN }),
            (NetworkRequest::Attach(b), word) => {
                let outside = word == "outside";
                let target = if outside {
                    b.container.as_str()
                } else {
                    FOREIGN
                }
                .to_owned();
                let dir = if outside {
                    PathBuf::from("/run").join(FOREIGN)
                } else {
                    root.join("@netns")
                };
                let path = dir.join(&target);
                let path = path.to_str().expect("utf-8");
                let body = NetworkAttachedBody {
                    network: b.network,
                    container: RuntimeId::new(target.as_str()).expect("id"),
                    address: NetworkRpcCidr::new([10, 88, 0, 2].into(), 24).expect("cidr"),
                    gateway: None,
                    netns: NetworkNetnsBody {
                        name: NetworkRpcName::new(target.as_str()).expect("name"),
                        path: NetworkRpcNetnsPath::new(path).expect("path"),
                        dev: 4,
                        ino: 4_026_532_001,
                    },
                };
                encode_message(&ControlMessage::Response {
                    id,
                    body: NetworkResponse::Attached(body),
                })
            }
            (other, _) => panic!("unexpected request {other:?}"),
        };
        s.write_frame(&frame.expect("encode"), t).expect("write");
    }
}

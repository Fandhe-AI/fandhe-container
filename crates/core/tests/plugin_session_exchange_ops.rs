//! `SessionExchange` が起動 API の observer（`PluginSession::call_observed`）を `OpRecorder` へ渡し、往復 1 回に
//! つき `plugin.call_once` の記録が 1 件ずつ増えることの結合試験（PLUG-1・REPAIR-4・REPAIR-5・REPAIR-12・#4690）。
//!
//! 本試験バイナリの複製を検証済みの起動対象にした本物の都度起動のセッションで、次を具体値で照合する。
//!
//! - 成功: `ping`・`state`・`delete` の 3 往復で成功が 1 件ずつ増える（1 → 2 → 3）
//! - 失敗: plugin が応答せずに終わる往復は失敗が 1 件増える
//! - 期限切れ: 期限 [`SHORT_TIMEOUT`] のセッションで応答しない plugin への往復は `Timeout` で、失敗が 1 件増え、
//!   所要時間の最大が期限以上になる
//! - 記録の失敗: 操作名の種類数が上限に達した記録器でも往復は成功のまま返り、捨てた 1 件が数えられる
//!
//! 複製は子として `PLUGIN_SOCKET_ENV` つきで起動され、要求の種類と id で応答を変える。plugin は引数なしで
//! 起動されるため libtest では動かせず、独自 `main`（`harness = false`）にする。Linux と macOS で実行し、
//! Windows は適用外。

#[cfg(not(all(feature = "plugin", any(target_os = "linux", target_os = "macos"))))]
fn main() {
    println!(
        "plugin_session_exchange_ops: Linux and macOS with the plugin feature only, not applicable"
    );
}

#[cfg(all(feature = "plugin", any(target_os = "linux", target_os = "macos")))]
fn main() {
    if let Some(sock) = std::env::var_os(fandhe_container_plugin::PLUGIN_SOCKET_ENV) {
        imp::plugin_child(sock.into());
    } else {
        imp::run();
    }
}

#[cfg(all(feature = "plugin", any(target_os = "linux", target_os = "macos")))]
mod imp {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use fandhe_container_core::observability::{MAX_TRACKED_OPS, OpName, OpOutcome, OpRecorder};
    use fandhe_container_core::plugin_backend::{
        AuditPeerAuthObserver, FrameExchange as _, PeerAuditTarget, SessionExchange,
    };
    use fandhe_container_core::plugin_discovery::{
        DiscoveryOptions, PluginDirKind, PluginSearchDir, discover_with_options,
    };
    use fandhe_container_core::plugin_trust::{
        AllowedPluginHashes, verify_candidate, verify_plugin_dir,
    };
    use fandhe_container_plugin::{
        ControlMessage, DeleteBody, Frame, IdBody, JsonLinesPeerAuthObserver, MessageId,
        OneShotTimeout, PluginErrorCode, PluginLaunchSpec, PluginMode, PluginSession, RpcTimeout,
        RuntimeId, RuntimeRequest, RuntimeResponse, RuntimeState, StatusBody, UdsStream,
        decode_message, encode_message,
    };

    /// plugin の接続と読み書きの期限。期限切れの場面で plugin が応答を遅らせる長さでもある。
    const IO_WITHIN: Duration = Duration::from_secs(5);
    /// 期限切れの場面のセッションの期限（[`IO_WITHIN`] より短い）。
    const SHORT_TIMEOUT: Duration = Duration::from_secs(1);
    /// 往復 1 回の記録の操作名（都度起動）。
    const OP: &str = "plugin.call_once";
    /// plugin が応答せずに終わる `state` の id。
    const CLOSE_ID: &str = "closed";
    /// plugin が [`IO_WITHIN`] だけ応答を遅らせる `state` の id。
    const SLOW_ID: &str = "slow";

    /// 排他作成するディレクトリ（drop で削除）。
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(base: &Path, tag: &str, mode: u32) -> Self {
            let path = base.join(format!("fc-pseo-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::DirBuilder::new()
                .mode(mode)
                .create(&path)
                .expect("mkdir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn rid(s: &str) -> RuntimeId {
        RuntimeId::new(s).expect("runtime id")
    }

    /// plugin の役: 1 回の要求を読み、種類と id で応答する（`state` の [`CLOSE_ID`] は応答しない、
    /// [`SLOW_ID`] は [`IO_WITHIN`] 待ってから終わる）。
    pub fn plugin_child(sock: PathBuf) {
        let mut s = UdsStream::connect(&sock, IO_WITHIN, &mut JsonLinesPeerAuthObserver::new())
            .expect("connect");
        let t = RpcTimeout::new(IO_WITHIN).expect("timeout");
        let req = s.read_frame(t).expect("read request");
        let Ok(ControlMessage::Request { id, body }) = decode_message::<RuntimeRequest>(&req)
        else {
            panic!("expected a request");
        };
        let body = match body {
            RuntimeRequest::Ping => RuntimeResponse::Pong,
            RuntimeRequest::State(b) if b.id.as_str() == CLOSE_ID => return,
            RuntimeRequest::State(b) if b.id.as_str() == SLOW_ID => {
                // 応答を遅らせて core 側の期限を切らせる（core が期限切れで子を回収する）。
                std::thread::sleep(IO_WITHIN);
                return;
            }
            RuntimeRequest::State(b) => RuntimeResponse::Status(status(&b.id)),
            RuntimeRequest::Delete(b) => RuntimeResponse::Deleted(IdBody { id: b.id }),
            other => panic!("unexpected request {other:?}"),
        };
        let reply: ControlMessage<RuntimeResponse> = ControlMessage::Response { id, body };
        s.write_frame(&encode_message(&reply).expect("encode"), t)
            .expect("write response");
    }

    fn status(id: &RuntimeId) -> StatusBody {
        StatusBody {
            id: id.clone(),
            state: RuntimeState::Stopped,
            pid: None,
            exit_code: Some(0),
            instance: None,
        }
    }

    fn request(id: u64, body: RuntimeRequest) -> Frame {
        encode_message(&ControlMessage::Request {
            id: MessageId::new(id),
            body,
        })
        .expect("encode request")
    }

    fn response(id: u64, body: RuntimeResponse) -> Vec<u8> {
        let message: ControlMessage<RuntimeResponse> = ControlMessage::Response {
            id: MessageId::new(id),
            body,
        };
        encode_message(&message)
            .expect("encode response")
            .payload()
            .to_vec()
    }

    /// 本試験バイナリの複製を置いた信頼できる plugin ディレクトリと、その起動対象の組み立て。
    fn spec(plugins: &Path, sockets: &Path) -> PluginLaunchSpec {
        let dirs = [PluginSearchDir::new(
            PluginDirKind::System,
            plugins.to_path_buf(),
        )];
        let report =
            discover_with_options(&dirs, None, &DiscoveryOptions::new()).expect("discover");
        let (candidates, _) = report.into_parts();
        let file = verify_candidate(candidates.first().expect("one candidate")).expect("verify");
        let allowed = AllowedPluginHashes::from_digests([file.sha256().expect("sha256")]);
        let target = file
            .verify_hash(&allowed)
            .expect("hash")
            .into_launch_target()
            .expect("launch target");
        PluginLaunchSpec::new(target, vec![], sockets.to_path_buf()).expect("spec")
    }

    fn exchange(
        spec: &PluginLaunchSpec,
        mode: PluginMode,
        rec: &Arc<OpRecorder>,
    ) -> SessionExchange {
        let mut audit = AuditPeerAuthObserver::new(PeerAuditTarget::Unavailable, Arc::clone(rec));
        let session = PluginSession::start(spec, mode, &mut audit).expect("start");
        SessionExchange::new(session, audit, Arc::clone(rec))
    }

    /// `plugin.call_once` の (成功, 失敗)。
    fn counts(rec: &OpRecorder) -> (u64, u64) {
        rec.snapshot_op(&OpName::new(OP).expect("name"))
            .map_or((0, 0), |s| (s.success(), s.failure()))
    }

    /// PLUG-1・REPAIR-4・REPAIR-5・#4690: 往復 1 回につき記録 1 件（成功・失敗・期限切れのどれでも）。
    /// 記録の失敗は往復の結果を変えない。
    pub fn run() {
        #[cfg(target_os = "linux")]
        let base = PathBuf::from(std::env::var_os("HOME").expect("HOME must be set"));
        #[cfg(target_os = "macos")]
        let base = std::fs::canonicalize(std::env::temp_dir()).expect("canonicalize temp dir");
        assert!(verify_plugin_dir(&base).is_ok(), "untrusted fixture base");
        let plugins = TempDir::new(&base, "plugins", 0o755);
        let copy = plugins.0.join("fandhe-container-plugin-macos");
        std::fs::copy(std::env::current_exe().expect("current_exe"), &copy).expect("copy");
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let tmp = std::fs::canonicalize(std::env::temp_dir()).expect("canonicalize temp dir");
        let sockets = TempDir::new(&tmp, "sock", 0o700);
        let spec = spec(&plugins.0, &sockets.0);

        // 成功: 3 往復で成功が 1 件ずつ増える。
        let rec = Arc::new(OpRecorder::new());
        let mut x = exchange(&spec, PluginMode::one_shot(), &rec);
        let web = || IdBody { id: rid("web") };
        let pong = x.exchange(&request(1, RuntimeRequest::Ping)).expect("ping");
        assert_eq!(pong.payload(), response(1, RuntimeResponse::Pong));
        assert_eq!(counts(&rec), (1, 0));
        let state = x
            .exchange(&request(2, RuntimeRequest::State(web())))
            .expect("state");
        assert_eq!(
            state.payload(),
            response(2, RuntimeResponse::Status(status(&rid("web"))))
        );
        assert_eq!(counts(&rec), (2, 0));
        let deleted = x
            .exchange(&request(
                3,
                RuntimeRequest::Delete(DeleteBody {
                    id: rid("web"),
                    force: false,
                }),
            ))
            .expect("delete");
        assert_eq!(
            deleted.payload(),
            response(3, RuntimeResponse::Deleted(web()))
        );
        assert_eq!(counts(&rec), (3, 0));

        // 失敗: plugin が応答せずに終わると失敗が 1 件増える。
        let closed = x.exchange(&request(
            4,
            RuntimeRequest::State(IdBody { id: rid(CLOSE_ID) }),
        ));
        let code = closed.expect_err("no response").code();
        assert_ne!(code, PluginErrorCode::Timeout, "closed is not a timeout");
        assert_eq!(counts(&rec), (3, 1));
        drop(x);

        // 期限切れ: 短い期限のセッションで `Timeout` になり、失敗が 1 件増え、所要時間は期限以上。
        let mode = PluginMode::OneShot {
            timeout: OneShotTimeout::new(SHORT_TIMEOUT).expect("timeout"),
        };
        let mut slow = exchange(&spec, mode, &rec);
        let r = slow.exchange(&request(
            5,
            RuntimeRequest::State(IdBody { id: rid(SLOW_ID) }),
        ));
        assert_eq!(r.expect_err("times out").code(), PluginErrorCode::Timeout);
        assert_eq!(counts(&rec), (3, 2));
        let max = rec
            .snapshot_op(&OpName::new(OP).expect("name"))
            .and_then(|s| s.latency().map(|l| l.max()))
            .expect("latency");
        assert!(max >= SHORT_TIMEOUT, "max latency {max:?}");
        drop(slow);
        assert_eq!(rec.dropped_records(), 0);

        // 記録の失敗: 種類数の上限に達した記録器でも往復は成功のまま返り、捨てた 1 件が数えられる。
        let full = Arc::new(OpRecorder::new());
        for i in 0..MAX_TRACKED_OPS {
            let name = OpName::new(format!("filler{i}")).expect("name");
            full.record(&name, OpOutcome::Success, Duration::ZERO)
                .expect("filler");
        }
        let mut x = exchange(&spec, PluginMode::one_shot(), &full);
        let pong = x.exchange(&request(6, RuntimeRequest::Ping)).expect("ping");
        assert_eq!(pong.payload(), response(6, RuntimeResponse::Pong));
        assert_eq!(counts(&full), (0, 0));
        assert_eq!(full.dropped_records(), 1);

        println!(
            "plugin_session_exchange_ops: one record per call for success, failure and timeout ok"
        );
    }
}

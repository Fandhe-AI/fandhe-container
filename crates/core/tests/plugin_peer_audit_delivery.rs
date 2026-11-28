//! peer 認証の拒否が `AuditPeerAuthObserver` を通って本番の記録先 `<状態ルート>/@audit.log` へ 1 拒否 1 行で
//! 届くことの結合試験（PLUG-12・SEC-4・REPAIR-4・REPAIR-12・#4689）。
//!
//! 1 回の受付が出しうる件数の境界（`UDS_ACCEPT_PEER_REJECTION_LIMIT` ちょうどと + 1）を本番の
//! `FileAuditSink` で流し、行数・層・理由・socket のパスを具体値で照合する。sink の失敗は固定の操作名
//! `plugin_peer_audit` の失敗として記録器に残ることも見る。`PeerAuthRejection` は crate の外で組み立てられない
//! ため、拒否は `on_rejection` の本体 `buffer_rejection` から入れる。
//!
//! `FileAuditSink` は主経路のファイル I/O を fork した子で行うため単一スレッドの `main`（`harness = false`）で
//! 動かす（plugin_trust_audit_delivery.rs と同じ）。`record` は書き終えてから戻るので、flush の後に待たずに読む。
//! Linux と macOS で実行し、Windows は適用外。
//!
//! 実セッションの場面: 本試験バイナリの複製を検証済みの起動対象にして `PluginSession`（都度起動）を開き、
//! `SessionExchange::exchange` の 1 往復の受付に別 pid の接続（decoy）を上限ちょうど・+ 1 件ぶつける。
//! 往復の後に拒否が 1 件ずつ記録先へ書かれること（+ 1 は `PermissionDenied` で、エラーの文言に socket の
//! パスが出ないこと）を照合する。ここの記録先は記憶域の sink にする（配送は上の場面が担う）。
//!
//! 単一スレッドでない場面（#4689）: 別のスレッドが残っている間に作った observer の flush は、
//! `FileAuditSink` の主経路（単一スレッド前提）へ進まず記録をためて返し（`held`）、行は増えない。その間の
//! `SessionExchange::exchange` は plugin を起動せず（複製が起動の印のファイルを書かない）`FailedPrecondition`
//! を返す。スレッドが終わった後の往復で、ためた記録が 1 件も欠けずに書かれ、plugin が起動し、その往復の拒否 1 件も
//! 読み取りスレッドの join の直後に本番の記録先へ書かれることを照合する。
//! 複製は子として `PLUGIN_SOCKET_ENV` つきで起動され、`main` の先頭で plugin・decoy の役に分かれる。

#[cfg(not(all(feature = "plugin", any(target_os = "linux", target_os = "macos"))))]
fn main() {
    println!(
        "plugin_peer_audit_delivery: Linux and macOS with the plugin feature only, not applicable"
    );
}

#[cfg(all(feature = "plugin", any(target_os = "linux", target_os = "macos")))]
fn main() {
    if let Some(sock) = std::env::var_os(imp::DECOY_ENV) {
        imp::decoy(sock.into());
    } else if let Some(sock) = std::env::var_os(fandhe_container_plugin::PLUGIN_SOCKET_ENV) {
        imp::plugin_child(sock.into());
    } else {
        imp::run();
        let plugins = imp::plugin_fixture();
        imp::run_lingering(&plugins.0);
        imp::run_session(&plugins.0);
    }
}

#[cfg(all(feature = "plugin", any(target_os = "linux", target_os = "macos")))]
mod imp {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use fandhe_container_core::audit_log::{AuditEvent, AuditRecord, AuditSink, FileAuditSink};
    use fandhe_container_core::observability::{OpName, OpRecorder};
    use fandhe_container_core::plugin_backend::{
        AuditPeerAuthObserver, FrameExchange as _, PEER_AUDIT_OP_NAMES, PeerAuditFlush,
        SessionExchange,
    };
    use fandhe_container_core::plugin_discovery::{
        DiscoveryOptions, PluginDirKind, PluginSearchDir, discover_with_options,
    };
    use fandhe_container_core::plugin_trust::{
        AllowedPluginHashes, verify_candidate, verify_plugin_dir,
    };
    use fandhe_container_core::traits::{ErrorCode, TraitError};
    use fandhe_container_plugin::transport::UDS_ACCEPT_PEER_REJECTION_LIMIT;
    use fandhe_container_plugin::{
        Frame, JsonLinesPeerAuthObserver, PeerAuthRejectReason, PluginErrorCode, PluginLaunchSpec,
        PluginMode, PluginSession, RpcTimeout, UdsStream,
    };

    /// decoy の役で起動されたことを示す環境変数（値は socket のパス）。
    pub const DECOY_ENV: &str = "FANDHE_CONTAINER_TEST_PEER_AUDIT_DECOY";
    /// 複製の plugin が読む、decoy の件数を書いたファイル（socket のディレクトリの中）。
    const DECOYS_FILE: &str = "decoys";
    /// 複製の plugin が起動したときに書く印のファイル（socket のディレクトリの中）。
    const STARTED_FILE: &str = "started";
    /// 子・decoy の接続と読み書きの期限。
    const IO_WITHIN: Duration = Duration::from_secs(5);

    /// 排他作成する 0700 の一時ディレクトリ（drop で削除）。macOS の `/var` は symlink のため実体パスの下に作る。
    pub struct TempDir(pub PathBuf);

    impl TempDir {
        fn new() -> Self {
            let base = std::fs::canonicalize(std::env::temp_dir()).expect("canonicalize temp dir");
            for attempt in 0..16u32 {
                let path = base.join(format!("fc-ppad-{}-{attempt}", std::process::id()));
                match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => return Self(path),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => panic!("create temp dir: {e}"),
                }
            }
            panic!("could not create a unique temp dir");
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// 受けた記録をためる記録先。
    #[derive(Default)]
    struct Collect(Mutex<Vec<AuditRecord>>);

    impl AuditSink for Collect {
        fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
            self.0.lock().expect("lock").push(record.clone());
            Ok(())
        }
    }

    /// 常に失敗する記録先。
    struct FailingSink;

    impl AuditSink for FailingSink {
        fn record(&self, _: &AuditRecord) -> Result<(), TraitError> {
            Err(TraitError::new(ErrorCode::Unavailable, "sink failed"))
        }
    }

    fn audit_lines(root: &Path) -> Vec<String> {
        std::fs::read_to_string(root.join("@audit.log"))
            .map(|t| t.lines().map(str::to_owned).collect())
            .unwrap_or_default()
    }

    /// `n` 件をためて flush し、増えた行がすべて `reason` と socket のパスを持つことを確かめる。
    fn deliver(state: &Path, reason: PeerAuthRejectReason, token: &str, n: u32) {
        let socket = state.join("plugin.sock");
        let sink = FileAuditSink::open_in_state_root(Some(state.to_path_buf()))
            .expect("open the production audit sink");
        let recorder = Arc::new(OpRecorder::new());
        let mut obs = AuditPeerAuthObserver::new(Arc::new(sink), Arc::clone(&recorder));
        let before = audit_lines(state).len();
        for _ in 0..n {
            obs.buffer_rejection(reason, &socket);
        }
        assert_eq!(
            obs.flush(),
            PeerAuditFlush {
                recorded: n,
                failed: 0,
                dropped: 0,
                held: 0
            },
            "n={n}"
        );
        let lines = audit_lines(state);
        let added = lines.get(before..).expect("lines only grow");
        assert_eq!(added.len(), n as usize, "one line per rejection: {added:?}");
        let path = format!("\"path\":\"{}\"", socket.display());
        for line in added {
            assert!(line.contains("\"layer\":\"plugin_peer\""), "layer: {line}");
            assert!(
                line.contains(&format!("\"reason\":\"{token}\"")),
                "reason: {line}"
            );
            assert!(line.contains(&path), "path: {line}");
        }
        let stats = recorder
            .snapshot_op(&OpName::new("plugin_peer_audit").expect("name"))
            .expect("recorded");
        assert_eq!((stats.success(), stats.failure()), (u64::from(n), 0));
    }

    pub fn run() {
        assert_eq!(UDS_ACCEPT_PEER_REJECTION_LIMIT, 16);
        let state = TempDir::new();
        // 上限ちょうど（16 件）と上限 + 1（17 件。1 回の受付の最大）。
        deliver(
            &state.0,
            PeerAuthRejectReason::UidMismatch,
            "plugin_peer_uid_mismatch",
            UDS_ACCEPT_PEER_REJECTION_LIMIT,
        );
        deliver(
            &state.0,
            PeerAuthRejectReason::PidMismatch,
            "plugin_peer_pid_mismatch",
            UDS_ACCEPT_PEER_REJECTION_LIMIT + 1,
        );
        assert_eq!(audit_lines(&state.0).len(), 33);

        // sink の失敗は再送せず、固定の操作名の失敗として残る。
        let recorder = Arc::new(OpRecorder::new());
        let mut obs = AuditPeerAuthObserver::new(Arc::new(FailingSink), Arc::clone(&recorder));
        obs.buffer_rejection(
            PeerAuthRejectReason::UidMismatch,
            &state.0.join("plugin.sock"),
        );
        assert_eq!(
            obs.flush(),
            PeerAuditFlush {
                recorded: 0,
                failed: 1,
                dropped: 0,
                held: 0
            }
        );
        let stats = recorder
            .snapshot_op(&OpName::new(PEER_AUDIT_OP_NAMES[0]).expect("name"))
            .expect("recorded");
        assert_eq!((stats.success(), stats.failure()), (0, 1));
        println!("plugin_peer_audit_delivery: all scenarios passed");
    }

    /// 単一スレッドでない間は記録を失わずにため、plugin を起動しない。スレッドが終わった後の往復で全件を
    /// 書き、plugin が起動する（#4689）。
    pub fn run_lingering(plugins: &Path) {
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let lingering = std::thread::spawn(move || {
            let _ = wait.recv();
        });
        let state = TempDir::new();
        let socket = state.0.join("plugin.sock");
        let sink = FileAuditSink::open_in_state_root(Some(state.0.clone()))
            .expect("open the production audit sink");
        let recorder = Arc::new(OpRecorder::new());
        let mut obs = AuditPeerAuthObserver::new(Arc::new(sink), Arc::clone(&recorder));
        let n = UDS_ACCEPT_PEER_REJECTION_LIMIT + 1;
        for _ in 0..n {
            obs.buffer_rejection(PeerAuthRejectReason::PidMismatch, &socket);
        }
        let got = obs.flush();
        assert_eq!((got.recorded, got.failed, got.held), (0, 0, n), "{got:?}");
        assert_eq!(audit_lines(&state.0).len(), 0);

        // 断られた往復は plugin を起動しないため decoy も走らない。通った往復の 1 件は、読み取りスレッドの
        // join の直後に本番の記録先へ書かれる。
        let (spec, sockets) = spec_with_decoys(plugins, 1);
        let session = PluginSession::start(&spec, PluginMode::one_shot(), &mut obs).expect("start");
        let mut x = SessionExchange::new(session, obs);
        let request = Frame::new(b"ping".to_vec()).expect("frame");
        let refused = x.exchange(&request).map(|f| f.payload().to_vec());
        assert_eq!(
            refused.map_err(|e| e.code()),
            Err(PluginErrorCode::FailedPrecondition)
        );
        assert!(
            !sockets.0.join(STARTED_FILE).exists(),
            "plugin must not start"
        );
        assert_eq!(audit_lines(&state.0).len(), 0);

        drop(release);
        lingering.join().expect("join");
        // join の後の数の減算の遅れ（sec4-2480-thread-count-lag.md）で 1 回目が断られうるため、やり直す
        // （断られた回は plugin を起動しない。1 回の待ちは本番の上限まで。20 回で 1 秒）。
        let mut result = x.exchange(&request);
        for _ in 0..20 {
            match &result {
                Err(e) if e.code() == PluginErrorCode::FailedPrecondition => {}
                _ => break,
            }
            result = x.exchange(&request);
        }
        assert_eq!(
            result.map(|f| f.payload().to_vec()).map_err(|e| e.code()),
            Ok(b"ping".to_vec())
        );
        assert!(sockets.0.join(STARTED_FILE).exists(), "plugin started");
        let lines = audit_lines(&state.0);
        assert_eq!(lines.len(), n as usize + 1, "{lines:?}");
        assert!(
            lines
                .iter()
                .all(|l| l.contains("\"reason\":\"plugin_peer_pid_mismatch\"")),
            "{lines:?}"
        );
        let decoy_socket = format!("\"path\":\"{}", sockets.0.display());
        assert!(
            lines.last().is_some_and(|l| l.contains(&decoy_socket)),
            "{lines:?}"
        );
        drop(x);
        println!("plugin_peer_audit_delivery: lingering thread scenario passed");
    }

    /// decoy: 受付へ別 pid として接続し、切断されるまで待つ。
    pub fn decoy(sock: PathBuf) {
        if let Ok(mut s) =
            UdsStream::connect(&sock, IO_WITHIN, &mut JsonLinesPeerAuthObserver::new())
        {
            let _ = s.read_frame(RpcTimeout::new(IO_WITHIN).expect("timeout"));
        }
    }

    /// 複製の plugin: decoy を指定の件数だけ順に走らせてから接続し、要求をそのまま返す。
    pub fn plugin_child(sock: PathBuf) {
        let dir = sock.parent().expect("socket dir");
        std::fs::write(dir.join(STARTED_FILE), b"").expect("write started");
        let n: u32 = std::fs::read_to_string(dir.join(DECOYS_FILE))
            .expect("read decoys")
            .trim()
            .parse()
            .expect("decoys");
        let exe = std::env::current_exe().expect("current_exe");
        for _ in 0..n {
            let status = std::process::Command::new(&exe)
                .env(DECOY_ENV, &sock)
                .env_remove(fandhe_container_plugin::PLUGIN_SOCKET_ENV)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .expect("spawn decoy");
            assert!(status.success(), "decoy: {status:?}");
        }
        let Ok(mut s) = UdsStream::connect(&sock, IO_WITHIN, &mut JsonLinesPeerAuthObserver::new())
        else {
            return;
        };
        let t = RpcTimeout::new(IO_WITHIN).expect("timeout");
        if let Ok(req) = s.read_frame(t) {
            let _ = s.write_frame(&req, t);
        }
    }

    /// 信頼できる起点（Linux は `$HOME`、macOS は正規化した `temp_dir()`）の下の 0755 のディレクトリ。
    fn trusted_dir(tag: &str) -> TempDir {
        #[cfg(target_os = "linux")]
        let base = PathBuf::from(std::env::var_os("HOME").expect("HOME must be set"));
        #[cfg(target_os = "macos")]
        let base = std::fs::canonicalize(std::env::temp_dir()).expect("canonicalize temp dir");
        assert!(verify_plugin_dir(&base).is_ok(), "untrusted fixture base");
        let path = base.join(format!("fc-ppad-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&path)
            .expect("mkdir");
        TempDir(path)
    }

    /// 複製の plugin の起動対象と、decoy の件数を書いた socket のディレクトリ。
    fn spec_with_decoys(plugins: &Path, decoys: u32) -> (PluginLaunchSpec, TempDir) {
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
        let sockets = TempDir::new();
        std::fs::write(sockets.0.join(DECOYS_FILE), decoys.to_string()).expect("write decoys");
        let spec = PluginLaunchSpec::new(target, vec![], sockets.0.clone()).expect("spec");
        (spec, sockets)
    }

    /// decoy を `decoys` 件ぶつけた 1 往復を行い、往復の結果と記録された理由を返す。
    fn exchange_with_decoys(
        plugins: &Path,
        decoys: u32,
    ) -> (Result<Frame, PluginErrorCode>, Vec<String>, String) {
        let (spec, sockets) = spec_with_decoys(plugins, decoys);
        let sink = Arc::new(Collect::default());
        let recorder = Arc::new(OpRecorder::new());
        let mut obs = AuditPeerAuthObserver::new(sink.clone(), Arc::clone(&recorder));
        let session = PluginSession::start(&spec, PluginMode::one_shot(), &mut obs).expect("start");
        let mut x = SessionExchange::new(session, obs);
        let request = Frame::new(b"ping".to_vec()).expect("frame");
        let result = x.exchange(&request);
        // drop の前に読み、往復の直後に書かれたことを確かめる。
        let message = result
            .as_ref()
            .err()
            .map(ToString::to_string)
            .unwrap_or_default();
        assert!(
            !message.contains(&*sockets.0.to_string_lossy()),
            "socket path must not leak: {message}"
        );
        let reasons = sink
            .0
            .lock()
            .expect("lock")
            .iter()
            .map(|r| match r.event() {
                AuditEvent::PluginPeer { path, reason } => {
                    assert!(path.as_path().starts_with(&sockets.0), "path: {path:?}");
                    reason.as_str().to_owned()
                }
                other => panic!("unexpected event: {other:?}"),
            })
            .collect();
        drop(x);
        (result.map_err(|e| e.code()), reasons, message)
    }

    /// 本試験バイナリの複製を置いた信頼できる plugin ディレクトリ（drop で削除）。
    pub fn plugin_fixture() -> TempDir {
        let plugins = trusted_dir("plugins");
        let exe = std::env::current_exe().expect("current_exe");
        let copy = plugins.0.join("fandhe-container-plugin-macos");
        std::fs::copy(&exe, &copy).expect("copy test binary");
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        plugins
    }

    pub fn run_session(plugins: &Path) {
        let limit = UDS_ACCEPT_PEER_REJECTION_LIMIT;
        // 上限ちょうど: 16 件を拒否した後に本物の接続を受け、往復は成功する。
        let (result, reasons, _) = exchange_with_decoys(plugins, limit);
        assert_eq!(result.map(|f| f.payload().to_vec()), Ok(b"ping".to_vec()));
        assert_eq!(
            reasons,
            vec!["plugin_peer_pid_mismatch".to_owned(); limit as usize]
        );
        // 上限 + 1: 17 件目の拒否で受付が `PermissionDenied` になり、17 件すべてが記録される。
        let (result, reasons, message) = exchange_with_decoys(plugins, limit + 1);
        assert_eq!(
            result.err(),
            Some(PluginErrorCode::PermissionDenied),
            "{message}"
        );
        assert_eq!(
            reasons,
            vec!["plugin_peer_pid_mismatch".to_owned(); limit as usize + 1]
        );
        println!("plugin_peer_audit_delivery: session scenarios passed");
    }
}

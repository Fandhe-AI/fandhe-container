//! peer 認証の拒否が `AuditPeerAuthObserver` から中継（`ControlAuditRelay`）越しに本番の記録先
//! `<状態ルート>/@audit.log` へ 1 拒否 1 行で届くことの結合試験（PLUG-12・SEC-4・REPAIR-4・REPAIR-5・
//! REPAIR-12・#4689）。
//!
//! 中継は単一スレッドの時点で作る必要があるため独自 `main`（`harness = false`）の先頭で作り、その直後に別の
//! スレッドを起こして生かしたまま（親が多スレッドのまま）次を照合する。
//!
//! - 配送: 理由 4 種・上限ちょうど（16 件）・上限 + 1（17 件。1 回の受付の最大）が 1 件ずつ記録先の行になり、層・理由・
//!   socket のパスが具体値で一致する。容量を超えた分（19 件中 2 件）は欠落として数える
//! - 本物のセッション: 本試験バイナリの複製を検証済みの起動対象にして `PluginSession`（都度起動）を開き、
//!   `SessionExchange::exchange` の 1 往復の受付に別 pid の接続（decoy）を 16 件・17 件ぶつける。往復が戻った後に
//!   拒否が 1 件ずつ記録先へ書かれ、17 件は `PermissionDenied` でエラーの文言に socket のパスが出ない
//! - 期限切れ: helper を SIGSTOP した中継へ 2 件を flush すると、期限 `RECORD_WAIT_LIMIT` の 1 回分で 2 件とも失敗に
//!   数えて戻り、固定の 1 行 `PEER_AUDIT_UNDELIVERED_LINE` が stderr にちょうど 1 回出る（stderr を読むため自分を子として
//!   起動する）
//! - 詰まった stderr（#6076）: 読み手の止まった満杯の pipe を stderr にした子でも、`flush` は件数を返して戻り、
//!   pipe の中身は変わらない（単一スレッド・多スレッドの両方）。空きのある stderr では、単一スレッド（fork した子が書く）
//!   でも固定の 1 行だけがちょうど 1 回出る（多スレッドは期限切れの場面が見る）
//!
//! 複製は子として `PLUGIN_SOCKET_ENV` つきで起動され、`main` の先頭で plugin・decoy の役に分かれる。
//! Linux と macOS で実行し、Windows は適用外。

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
    } else if std::env::var_os(imp::EXPIRY_ENV).is_some() {
        imp::expiry_child();
    } else if let Some(mode) = std::env::var_os(imp::STDERR_ENV) {
        imp::stderr_child(mode == imp::THREADED);
    } else {
        imp::run();
    }
}

/// 子の期限つき実行（REPAIR-5）。期限切れは子を kill・回収して `Err` にする共有補助。
#[cfg(all(feature = "plugin", any(target_os = "linux", target_os = "macos")))]
#[path = "support/reap.rs"]
mod reap;

#[cfg(all(feature = "plugin", any(target_os = "linux", target_os = "macos")))]
mod imp {
    use std::io::{Read as _, Write as _};
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use fandhe_container_core::audit_log::{ControlAuditRelay, FileAuditSink, RECORD_WAIT_LIMIT};
    use fandhe_container_core::observability::{OpName, OpRecorder};
    use fandhe_container_core::plugin_backend::{
        AuditPeerAuthObserver, FrameExchange as _, PEER_AUDIT_UNDELIVERED_LINE, PeerAuditFlush,
        PeerAuditTarget, SessionExchange, open_peer_audit_relay,
    };
    use fandhe_container_core::plugin_discovery::{
        DiscoveryOptions, PluginDirKind, PluginSearchDir, discover_with_options,
    };
    use fandhe_container_core::plugin_trust::{
        AllowedPluginHashes, verify_candidate, verify_plugin_dir,
    };
    use fandhe_container_plugin::transport::UDS_ACCEPT_PEER_REJECTION_LIMIT;
    use fandhe_container_plugin::{
        Frame, JsonLinesPeerAuthObserver, PeerAuthRejectReason, PluginErrorCode, PluginLaunchSpec,
        PluginMode, PluginSession, RpcTimeout, UdsStream,
    };

    /// decoy の役で起動されたことを示す環境変数（値は socket のパス）。
    pub const DECOY_ENV: &str = "FANDHE_CONTAINER_TEST_PEER_AUDIT_DECOY";
    /// 期限切れの場面の子として起動されたことを示す環境変数。
    pub const EXPIRY_ENV: &str = "FANDHE_CONTAINER_TEST_PEER_AUDIT_EXPIRY";
    /// stderr の場面（空きあり・満杯）の子として起動されたことを示す環境変数（値は [`SINGLE`] か [`THREADED`]）。
    pub const STDERR_ENV: &str = "FANDHE_CONTAINER_TEST_PEER_AUDIT_STDERR";
    /// 単一スレッドのまま flush する子。
    const SINGLE: &str = "single";
    /// 別のスレッドを生かしたまま flush する子。
    pub const THREADED: &str = "threaded";
    /// 複製の plugin が読む、decoy の件数を書いたファイル（socket のディレクトリの中）。
    const DECOYS_FILE: &str = "decoys";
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

    /// 単一スレッドの今のうちに、`state` を記録先にした中継を作る。
    fn relay_in(state: &Path) -> Arc<ControlAuditRelay> {
        let sink = FileAuditSink::open_in_state_root(Some(state.to_path_buf()))
            .expect("open the production audit sink");
        Arc::new(ControlAuditRelay::spawn(sink).expect("spawn the relay while single-threaded"))
    }

    /// 呼ばれるまで生きている別スレッド（親を多スレッドにする）。戻り値の drop で終わらせる。
    fn lingering_thread() -> (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>) {
        let (release, wait) = std::sync::mpsc::channel::<()>();
        (
            release,
            std::thread::spawn(move || {
                let _ = wait.recv();
            }),
        )
    }

    fn audit_lines(root: &Path) -> Vec<String> {
        std::fs::read_to_string(root.join("@audit.log"))
            .map(|t| t.lines().map(str::to_owned).collect())
            .unwrap_or_default()
    }

    fn observer(relay: &Arc<ControlAuditRelay>) -> (AuditPeerAuthObserver, Arc<OpRecorder>) {
        let recorder = Arc::new(OpRecorder::new());
        let obs = AuditPeerAuthObserver::new(
            PeerAuditTarget::Relay(Arc::clone(relay)),
            Arc::clone(&recorder),
        );
        (obs, recorder)
    }

    /// `n` 件を積んで flush し、増えた行が `want` 件ですべて `token` と socket のパスを持つことを確かめる。
    fn deliver(
        relay: &Arc<ControlAuditRelay>,
        state: &Path,
        reason: PeerAuthRejectReason,
        token: &str,
        n: u32,
        want: PeerAuditFlush,
    ) {
        let socket = state.join("plugin.sock");
        let (mut obs, recorder) = observer(relay);
        let before = audit_lines(state).len();
        for _ in 0..n {
            obs.buffer_rejection(reason, &socket);
        }
        assert_eq!(obs.flush(), want, "n={n}");
        let lines = audit_lines(state);
        let added = lines.get(before..).expect("lines only grow");
        assert_eq!(
            added.len(),
            want.recorded as usize,
            "one line per rejection: {added:?}"
        );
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
        assert_eq!(
            (stats.success(), stats.failure()),
            (u64::from(want.recorded), 0)
        );
    }

    pub fn run() {
        assert_eq!(UDS_ACCEPT_PEER_REJECTION_LIMIT, 16);
        open_relay_wiring();
        let state = TempDir::new();
        let relay = relay_in(&state.0);
        let (release, lingering) = lingering_thread();
        let limit = UDS_ACCEPT_PEER_REJECTION_LIMIT;
        let all = |n| PeerAuditFlush {
            recorded: n,
            failed: 0,
            dropped: 0,
        };
        for (reason, token) in [
            (
                PeerAuthRejectReason::UidMismatch,
                "plugin_peer_uid_mismatch",
            ),
            (
                PeerAuthRejectReason::PidMismatch,
                "plugin_peer_pid_mismatch",
            ),
            (
                PeerAuthRejectReason::PeerUidUnavailable,
                "plugin_peer_uid_unavailable",
            ),
            (
                PeerAuthRejectReason::PeerPidUnavailable,
                "plugin_peer_pid_unavailable",
            ),
        ] {
            deliver(&relay, &state.0, reason, token, 1, all(1));
        }
        let pid = PeerAuthRejectReason::PidMismatch;
        let token = "plugin_peer_pid_mismatch";
        deliver(&relay, &state.0, pid, token, limit, all(limit));
        deliver(&relay, &state.0, pid, token, limit + 1, all(limit + 1));
        // 容量（上限 + 1）を超えた 2 件は欠落として数える。
        let over = PeerAuditFlush {
            recorded: limit + 1,
            failed: 0,
            dropped: 2,
        };
        deliver(&relay, &state.0, pid, token, limit + 3, over);
        assert_eq!(audit_lines(&state.0).len(), 4 + 16 + 17 + 17);
        println!("plugin_peer_audit_delivery: relay delivery with a lingering thread passed");

        let plugins = plugin_fixture();
        run_session(&relay, &state.0, &plugins.0);
        run_expiry();
        run_open_stderr();
        run_full_stderr(SINGLE);
        run_full_stderr(THREADED);
        drop(release);
        lingering.join().expect("join");
        println!("plugin_peer_audit_delivery: all scenarios passed");
    }

    /// cli の配線の入口 `open_peer_audit_relay`（#4705）: 使える状態ルートでは中継ができて 1 拒否が 1 行届き、
    /// 状態ルートに使えないパス（通常のファイル）と、macOS で `--root` が無いとき（既定の状態ルートが無い。
    /// #2431 案 A）は `Unavailable` になる。単一スレッドの今のうちに呼ぶ。
    fn open_relay_wiring() {
        let root = TempDir::new();
        let target = open_peer_audit_relay(Some(root.0.clone()));
        assert!(matches!(target, PeerAuditTarget::Relay(_)), "{target:?}");
        let mut obs = AuditPeerAuthObserver::new(target, Arc::new(OpRecorder::new()));
        let socket = root.0.join("plugin.sock");
        obs.buffer_rejection(PeerAuthRejectReason::UidMismatch, &socket);
        let one = PeerAuditFlush {
            recorded: 1,
            failed: 0,
            dropped: 0,
        };
        assert_eq!(obs.flush(), one);
        let lines = audit_lines(&root.0);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("plugin_peer_uid_mismatch"), "{lines:?}");

        let file = root.0.join("not-a-dir");
        std::fs::write(&file, b"").expect("write a regular file");
        let target = open_peer_audit_relay(Some(file));
        assert!(matches!(target, PeerAuditTarget::Unavailable), "{target:?}");
        #[cfg(target_os = "macos")]
        {
            let target = open_peer_audit_relay(None);
            assert!(matches!(target, PeerAuditTarget::Unavailable), "{target:?}");
        }
        println!("plugin_peer_audit_delivery: open_peer_audit_relay wiring passed");
    }

    /// 期限切れ: 自分を子として起動し、stderr の固定の 1 行と所要時間を照合する。
    fn run_expiry() {
        let mut cmd = std::process::Command::new(std::env::current_exe().expect("current_exe"));
        cmd.env(EXPIRY_ENV, "1").stdin(std::process::Stdio::null());
        let out = crate::reap::output_within(&mut cmd, crate::reap::reap_within())
            .expect("run the expiry child");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{:?}\n{stdout}\n{stderr}", out.status);
        assert!(
            stdout.contains("plugin_peer_audit_delivery: expiry child passed"),
            "{stdout}"
        );
        assert_eq!(
            stderr
                .lines()
                .filter(|l| *l == PEER_AUDIT_UNDELIVERED_LINE)
                .count(),
            1,
            "{stderr}"
        );
        println!("plugin_peer_audit_delivery: expiry scenario passed");
    }

    /// 期限切れの子: helper を SIGSTOP した中継へ 2 件を flush する。1 件目の期限切れで中継が壊れ、2 件目は
    /// 待たずに失敗するため、所要時間は `RECORD_WAIT_LIMIT` の 2 倍に届かない（期限の分け合いそのものは照合しない）。
    pub fn expiry_child() {
        let state = TempDir::new();
        let relay = relay_in(&state.0);
        let (release, lingering) = lingering_thread();
        let stopped = crate::reap::run_within(
            std::process::Command::new("kill").args(["-STOP", &relay.pid().to_string()]),
            IO_WITHIN,
        )
        .expect("run kill");
        assert!(stopped.success(), "{stopped:?}");
        let (mut obs, recorder) = observer(&relay);
        let socket = state.0.join("plugin.sock");
        obs.buffer_rejection(PeerAuthRejectReason::UidMismatch, &socket);
        obs.buffer_rejection(PeerAuthRejectReason::UidMismatch, &socket);
        let started = Instant::now();
        let got = obs.flush();
        let took = started.elapsed();
        assert_eq!(
            got,
            PeerAuditFlush {
                recorded: 0,
                failed: 2,
                dropped: 0
            }
        );
        assert!(took < RECORD_WAIT_LIMIT + RECORD_WAIT_LIMIT / 2, "{took:?}");
        assert!(audit_lines(&state.0).is_empty());
        let stats = recorder
            .snapshot_op(&OpName::new("plugin_peer_audit").expect("name"))
            .expect("recorded");
        assert_eq!((stats.success(), stats.failure()), (0, 2));
        drop(release);
        lingering.join().expect("join");
        println!(
            "plugin_peer_audit_delivery: expiry child passed took_ms={}",
            took.as_millis()
        );
    }

    /// pipe の書き込み側を（非）ブロッキングにする。std の pipe には切り替えの口が無いため、同じ fd を
    /// `UnixStream` の型に一時的に移して `FIONBIO` を呼ぶ（読み書きはしない）。
    fn set_pipe_nonblocking(w: std::io::PipeWriter, on: bool) -> std::io::PipeWriter {
        let s = std::os::unix::net::UnixStream::from(OwnedFd::from(w));
        s.set_nonblocking(on).expect("FIONBIO on a pipe");
        OwnedFd::from(s).into()
    }

    /// 1 バイトも入らなくなるまで `b'x'` で埋め、ブロッキングに戻した pipe。戻り値の件数は入れたバイト数。
    fn full_pipe() -> (std::io::PipeReader, std::io::PipeWriter, usize) {
        let (reader, writer) = std::io::pipe().expect("pipe");
        let mut writer = set_pipe_nonblocking(writer, true);
        let mut filled = 0;
        for chunk in [&[b'x'; 4096][..], b"x"] {
            loop {
                match writer.write(chunk) {
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("fill: {e}"),
                }
            }
        }
        (reader, set_pipe_nonblocking(writer, false), filled)
    }

    /// 空きのある stderr（REPAIR-4）: 単一スレッドの子が、固定の 1 行だけをちょうど 1 回出す。
    fn run_open_stderr() {
        let mut cmd = std::process::Command::new(std::env::current_exe().expect("current_exe"));
        cmd.env(STDERR_ENV, SINGLE)
            .stdin(std::process::Stdio::null());
        let out = crate::reap::output_within(&mut cmd, crate::reap::reap_within())
            .expect("run the open stderr child");
        assert!(out.status.success(), "{:?}", out.status);
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!("{PEER_AUDIT_UNDELIVERED_LINE}\n")
        );
        println!("plugin_peer_audit_delivery: open stderr scenario passed");
    }

    /// 詰まった stderr（REPAIR-5・REPAIR-4）: 満杯の pipe を stderr にした子の結果と、pipe の中身を照合する。
    /// 子が戻らなければ `run_within` が期限で kill して失敗にする。
    fn run_full_stderr(mode: &str) {
        let dir = TempDir::new();
        let stdout = dir.0.join("stdout");
        let (mut reader, writer, filled) = full_pipe();
        let mut cmd = std::process::Command::new(std::env::current_exe().expect("current_exe"));
        cmd.env(STDERR_ENV, mode)
            .stdin(std::process::Stdio::null())
            .stdout(std::fs::File::create(&stdout).expect("create stdout"))
            .stderr(writer);
        let status = crate::reap::run_within(&mut cmd, crate::reap::reap_within())
            .unwrap_or_else(|e| panic!("{mode}: flush must return with a full stderr pipe: {e}"));
        // 書き込み側の残り（`cmd` が持つ）を閉じ、読み切れるようにする。
        drop(cmd);
        assert!(status.success(), "{mode}: {status:?}");
        assert_eq!(
            std::fs::read_to_string(&stdout).expect("read stdout"),
            "recorded=0 failed=1 dropped=0 counted=1 in_time=true\n",
            "{mode}"
        );
        // 埋めた分だけが残る: 子の間ずっと満杯で、行は後からも出ない。
        let mut left = Vec::new();
        reader.read_to_end(&mut left).expect("drain");
        assert_eq!(left.len(), filled, "{mode}");
        assert!(left.iter().all(|b| *b == b'x'), "{mode}");
        println!("plugin_peer_audit_delivery: full stderr scenario passed mode={mode}");
    }

    /// stderr の場面の子: 中継の無い observer を flush し、結果を stdout の 1 行で返す（panic の文言は詰まった
    /// stderr で止まるため、照合は親がする）。`in_time` は、満杯なら最大 1.45 秒で見切り、空きがあるとき用の上限
    /// （5 秒）まで待っていないこと。
    pub fn stderr_child(threaded: bool) {
        let lingering = threaded.then(lingering_thread);
        let recorder = Arc::new(OpRecorder::new());
        let mut obs =
            AuditPeerAuthObserver::new(PeerAuditTarget::Unavailable, Arc::clone(&recorder));
        obs.buffer_rejection(PeerAuthRejectReason::UidMismatch, Path::new("/tmp/p.sock"));
        let started = Instant::now();
        let got = obs.flush();
        let in_time = started.elapsed() < Duration::from_secs(5);
        let counted = OpName::new("plugin_peer_audit")
            .ok()
            .and_then(|n| recorder.snapshot_op(&n))
            .map_or(0, |s| s.failure());
        println!(
            "recorded={} failed={} dropped={} counted={counted} in_time={in_time}",
            got.recorded, got.failed, got.dropped
        );
        drop(lingering);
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
        let n: u32 = std::fs::read_to_string(dir.join(DECOYS_FILE))
            .expect("read decoys")
            .trim()
            .parse()
            .expect("decoys");
        let exe = std::env::current_exe().expect("current_exe");
        for _ in 0..n {
            let status = crate::reap::run_within(
                std::process::Command::new(&exe)
                    .env(DECOY_ENV, &sock)
                    .env_remove(fandhe_container_plugin::PLUGIN_SOCKET_ENV)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null()),
                crate::reap::reap_within(),
            )
            .expect("run decoy");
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

    /// 本試験バイナリの複製を置いた信頼できる plugin ディレクトリ（drop で削除）。
    fn plugin_fixture() -> TempDir {
        let plugins = trusted_dir("plugins");
        let exe = std::env::current_exe().expect("current_exe");
        let copy = plugins.0.join("fandhe-container-plugin-macos");
        std::fs::copy(&exe, &copy).expect("copy test binary");
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        plugins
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

    /// decoy を `decoys` 件ぶつけた 1 往復を行い、往復が戻った直後（drop の前）に増えた記録先の行を照合する。
    fn exchange_with_decoys(
        relay: &Arc<ControlAuditRelay>,
        state: &Path,
        plugins: &Path,
        decoys: u32,
    ) -> Result<Vec<u8>, PluginErrorCode> {
        let (spec, sockets) = spec_with_decoys(plugins, decoys);
        let (mut obs, _) = observer(relay);
        let session = PluginSession::start(&spec, PluginMode::one_shot(), &mut obs).expect("start");
        let mut x = SessionExchange::new(session, obs, Arc::new(OpRecorder::new()));
        let before = audit_lines(state).len();
        let request = Frame::new(b"ping".to_vec()).expect("frame");
        let result = x.exchange(&request);
        let lines = audit_lines(state);
        let added = lines.get(before..).expect("lines only grow");
        assert_eq!(added.len(), decoys as usize, "{added:?}");
        let path = format!("\"path\":\"{}", sockets.0.display());
        for line in added {
            assert!(
                line.contains("\"reason\":\"plugin_peer_pid_mismatch\""),
                "{line}"
            );
            assert!(line.contains(&path), "{line}");
        }
        if let Err(e) = &result {
            let message = e.to_string();
            assert!(
                !message.contains(&*sockets.0.to_string_lossy()),
                "socket path must not leak: {message}"
            );
        }
        drop(x);
        result.map(|f| f.payload().to_vec()).map_err(|e| e.code())
    }

    fn run_session(relay: &Arc<ControlAuditRelay>, state: &Path, plugins: &Path) {
        let limit = UDS_ACCEPT_PEER_REJECTION_LIMIT;
        // 上限ちょうど: 16 件を拒否した後に本物の接続を受け、往復は成功する。
        assert_eq!(
            exchange_with_decoys(relay, state, plugins, limit),
            Ok(b"ping".to_vec())
        );
        // 上限 + 1: 17 件目の拒否で受付が `PermissionDenied` になり、17 件すべてが記録される。
        assert_eq!(
            exchange_with_decoys(relay, state, plugins, limit + 1),
            Err(PluginErrorCode::PermissionDenied)
        );
        println!("plugin_peer_audit_delivery: session scenarios passed");
    }
}

//! plugin-cri の `CoreLifecycleRuntime::create` の `mounts[].destination` 拒否が、中継 sink（`ControlAuditRelay`）を
//! 通って監査の記録先 `<状態ルート>/@audit.log` へ届くことの結合試験（SEC-4・OCI-4・CRI-7・REPAIR-12・#2594）。
//!
//! 背景: plugin-cri は `spawn_blocking` 等でプロセスが常に複数スレッドになり、`FileAuditSink` の fork 隔離が使えない。
//! 本番 `main.rs` は単一スレッドの間に fork した relay を `CriPluginBackends::production_with_audit_sink` で create の
//! 記録先に渡す。本試験は同じ順序（relay を fork → 別スレッドから `ContainerRuntime::create`）で、遡り・`/`・相対 `..` の
//! 3 つの destination が拒否され、`@audit.log` に mount 層・`path` なし・コンテナ ID つきで 1 件ずつ残ることを具体値で照合する。
//!
//! もう 1 つの場面では、relay の helper の `RLIMIT_NPROC` を下げて記録用の fork を `EAGAIN` にし、本番の構造化ログの出口
//! （プロセスの stderr）に `create_audit_record_failed`（#4931）と、peer 認証の拒否の `plugin_peer_audit_unavailable`（#4930）が
//! 副原因つきで出ることを照合する（REPAIR-4）。
//! 起動の前の確かめの失敗の 1 行（#5732）も同じ場面で照合する。出口は実 stderr に固定なので、自分を子として再実行して読む。
//! 同じ照合を、子の側も `RLIMIT_NPROC` に達していて出口の専用 thread を作れない場合でも行う（#4930）。
//!
//! `ControlAuditRelay::spawn` は単一スレッドの呼び出し元を要求するため `harness = false` の単一スレッド `main` で動かす。
//! root 不要で既定のテスト集合で動く。待ちはすべて期限つき（REPAIR-5）。

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("create_destination_audit_relay: Linux only, not applicable on this OS");
}

#[cfg(target_os = "linux")]
fn main() {
    if std::env::args().nth(1).as_deref() == Some(linux::FORK_AGAIN_ROLE) {
        return linux::fork_again_role();
    }
    linux::run();
    linux::fork_again_reaches_the_log(&[]);
    linux::fork_again_reaches_the_log(&[linux::NO_WRITER]);
}

#[cfg(target_os = "linux")]
#[path = "../../core/tests/support/reap.rs"]
mod reap;

#[cfg(target_os = "linux")]
#[path = "../../core/tests/support/nproc_limit.rs"]
mod nproc_limit;

#[cfg(target_os = "linux")]
mod linux {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use fandhe_container_core::audit_log::{
        AuditSink, ControlAuditRelay, FileAuditSink, PluginPeerRejection, RECORD_WAIT_LIMIT,
    };
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        ContainerId, ContainerRuntime, CreateRequest, ErrorCode, GetStateRequest, StateStore,
    };
    use fandhe_container_plugin_cri::adapter::CoreLifecycleRuntime;
    use fandhe_container_plugin_cri::audit_relay::open_failure_line;
    use fandhe_container_plugin_cri::telemetry::{PeerAuditForwarder, stderr_sink};

    /// 遡り・rootfs 全体・相対 `..`（core の `create_mount_audit_delivery` と同じ 3 ケース）。
    const DESTINATIONS: [&str; 3] = ["/../..", "/", "run/../../.."];
    const POLL_MARGIN: Duration = Duration::from_secs(5);
    /// 子の役 [`fork_again_role`] の引数。
    pub const FORK_AGAIN_ROLE: &str = "--fork-again-role";
    /// [`fork_again_role`] に、ログの出口の専用 thread を作れなくさせる指定（#4930）。
    pub const NO_WRITER: &str = "--no-writer";

    fn config(dest: &str) -> String {
        format!(
            r#"{{"ociVersion":"1.2.0","root":{{"path":"rootfs"}},
"process":{{"user":{{"uid":0,"gid":0}},"args":["/bin/echo","it"],"cwd":"/"}},
"mounts":[{{"destination":{dest:?},"type":"bind","source":"/srv/x","options":["rbind","rw"]}}]}}"#
        )
    }

    fn private_dir(path: &Path) {
        std::fs::create_dir_all(path).expect("create dir");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    }

    /// `@audit.log` を期限つきでポーリングし、`want` 行そろったら（または期限で）返す。
    fn wait_for_audit_lines(root: &Path, want: usize) -> Vec<String> {
        let log = root.join("@audit.log");
        let deadline = Instant::now() + RECORD_WAIT_LIMIT + POLL_MARGIN;
        loop {
            let lines: Vec<String> = std::fs::read_to_string(&log)
                .map(|t| t.lines().map(str::to_owned).collect())
                .unwrap_or_default();
            if lines.len() >= want || Instant::now() >= deadline {
                return lines;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn run() {
        let base: PathBuf =
            std::env::temp_dir().join(format!("fandhe-cri-2594-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        private_dir(&base);
        let root = base.join("state");
        private_dir(&root);

        // 本番 main.rs と同じ順序: スレッドを作る前に relay を fork し、記録先を確かめる。
        let store = FileStateStore::open(StateRoot::resolve(Some(root.clone())).expect("root"))
            .expect("open the state store");
        let relay = ControlAuditRelay::spawn(FileAuditSink::in_state_store(&store))
            .unwrap_or_else(|e| panic!("spawn the audit relay: {e}"));
        relay
            .probe()
            .unwrap_or_else(|e| panic!("probe the audit log: {e}"));
        let relay: Arc<dyn AuditSink> = Arc::new(relay);
        let store: Arc<dyn StateStore> = Arc::new(store);
        let runtime = Arc::new(
            CoreLifecycleRuntime::new(Arc::clone(&store))
                .with_create_audit_sink(Arc::clone(&relay)),
        );

        for (i, dest) in DESTINATIONS.into_iter().enumerate() {
            let bundle = base.join(format!("bundle-{i}"));
            std::fs::create_dir_all(bundle.join("rootfs")).expect("rootfs");
            std::fs::write(bundle.join("config.json"), config(dest)).expect("config");
            let id = ContainerId::new(format!("c{i}")).expect("container id");
            let req = CreateRequest::new(id.clone(), bundle).expect("absolute bundle");
            // 本番と同じく別スレッド（複数スレッドのプロセス）から呼ぶ。
            let rt = Arc::clone(&runtime);
            let err = std::thread::spawn(move || rt.create(&req))
                .join()
                .expect("create thread")
                .expect_err("destination must be rejected");
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{dest}");
            assert_eq!(
                store.get(&GetStateRequest::new(id)).unwrap_err().code(),
                ErrorCode::NotFound,
                "no state may remain for {dest}"
            );
        }

        let lines = wait_for_audit_lines(&root, DESTINATIONS.len());
        assert_eq!(lines.len(), DESTINATIONS.len(), "audit lines: {lines:?}");
        let pid = format!(r#""pid":{}"#, std::process::id());
        for (i, line) in lines.iter().enumerate() {
            assert!(line.contains(r#""layer":"mount""#), "{line}");
            assert!(line.contains(r#""path":null"#), "{line}");
            assert!(
                line.contains(&format!(r#""container_id":"c{i}""#)),
                "{line}"
            );
            assert!(line.contains(&pid), "{line}");
            assert!(!line.contains(r#""reason""#), "{line}");
        }

        drop(runtime);
        drop(relay);
        let _ = std::fs::remove_dir_all(&base);
        println!(
            "create_destination_audit_relay: {} destination rejections reached @audit.log",
            DESTINATIONS.len()
        );
    }

    /// 子の役: helper の `RLIMIT_NPROC` を下げた relay で destination と peer 認証の拒否を 1 件ずつ起こし、構造化ログを書き終えて終わる。
    ///
    /// この crate の試験では core の `exec-test-support` が有効と限らないため、上限は外から `prlimit` で掛ける。
    pub fn fork_again_role() {
        let base = std::env::temp_dir().join(format!("fandhe-cri-4931-{}", std::process::id()));
        let root = base.join("state");
        private_dir(&base);
        private_dir(&root);
        let store = FileStateStore::open(StateRoot::resolve(Some(root)).expect("root"))
            .expect("open the state store");
        let relay = ControlAuditRelay::spawn(FileAuditSink::in_state_store(&store))
            .expect("spawn the audit relay");
        // 応答を待ち、helper が起動し終えてから上限を下げる。
        relay.probe().expect("probe the audit log");
        let mut prlimit = super::nproc_limit::lower_nproc(relay.pid());
        let out =
            super::reap::output_within(&mut prlimit, Duration::from_secs(10)).expect("run prlimit");
        assert!(out.status.success(), "prlimit: {out:?}");
        // 起動の前の確かめが同じ上限で失敗したときに `main.rs` が出す 1 行（#5732）。
        if let Err(e) = relay.probe() {
            eprintln!("{}", open_failure_line(&e));
        }
        if std::env::args().any(|a| a == NO_WRITER) {
            start_the_sink_without_a_writer();
        }

        let bundle = base.join("bundle");
        std::fs::create_dir_all(bundle.join("rootfs")).expect("rootfs");
        std::fs::write(bundle.join("config.json"), config("/")).expect("config");
        let id = ContainerId::new("c-4931").expect("container id");
        let relay: Arc<dyn AuditSink> = Arc::new(relay);
        let err = CoreLifecycleRuntime::new(Arc::new(store))
            .with_create_audit_sink(Arc::clone(&relay))
            .create(&CreateRequest::new(id, bundle).expect("absolute bundle"))
            .expect_err("destination must be rejected");
        // 記録できなくても、返すエラーは元の拒否のまま。
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        let peer = PeerAuditForwarder::spawn(relay, 1, stderr_sink().clone())
            .expect("spawn the peer audit forwarder");
        peer.submit_rejection(
            PluginPeerRejection::PeerUidMismatch,
            Path::new("/run/p/cri.sock"),
        );
        peer.wait_idle(RECORD_WAIT_LIMIT + POLL_MARGIN);
        assert!(stderr_sink().flush(Duration::from_secs(5)), "flush stderr");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 自分の `RLIMIT_NPROC` の soft を 1 に下げている間に [`stderr_sink`] を初めて呼び、元へ戻す（peer 認証の転送は thread を要する）。
    ///
    /// 上限に達した後は自分で fork できないため、下げる・戻すは先に起こした `sh` が行う。待ちの上限は親の `output_within`。
    fn start_the_sink_without_a_writer() {
        use std::io::Read as _;
        const SCRIPT: &str = r#"old=$(prlimit --pid "$1" --nproc --output SOFT --noheadings --raw) &&
prlimit --pid "$1" --nproc=1: && echo && read -r _ && prlimit --pid "$1" --nproc="$old:""#;
        let mut sh = Command::new("sh")
            .args(["-c", SCRIPT, "sh", &std::process::id().to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("run sh");
        let mut ready = [0u8; 1];
        let stdout = sh.stdout.as_mut().expect("stdout");
        stdout.read_exact(&mut ready).expect("lower the limit");
        super::nproc_limit::assert_no_new_thread();
        let _ = stderr_sink();
        let mut stdin = sh.stdin.take().expect("stdin");
        std::io::Write::write_all(&mut stdin, b"\n").expect("ask to restore the limit");
        assert!(sh.wait().expect("wait for sh").success());
    }

    /// SEC-4・REPAIR-4・REPAIR-12・#4931: relay の失敗応答（helper の fork の `EAGAIN`）が、create の拒否の経路で
    /// `create_audit_record_failed`、peer 認証の拒否の経路で `plugin_peer_audit_unavailable`（#4930）の 1 行ずつになり、
    /// 副原因 `isolation_fork_again` を持つ。`extra` は子の役への追加の指定（[`NO_WRITER`]）。
    pub fn fork_again_reaches_the_log(extra: &[&str]) {
        super::nproc_limit::require_prlimit();
        let mut cmd = Command::new(std::env::current_exe().expect("current_exe"));
        cmd.arg(FORK_AGAIN_ROLE).args(extra);
        // 書き手の thread が無い場面は、通常ファイルの stderr へは書かない（REPAIR-5）。pipe で受ける。
        let out = super::reap::output_within_mode(
            &mut cmd,
            Duration::from_secs(60),
            1 << 20,
            super::reap::CaptureMode::Pipes,
        )
        .expect("run the fork-again role");
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{}: {text}", out.status);
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| {
                l.contains("failed to open the audit log")
                    || l.contains("create_audit_record_failed")
                    || l.contains("plugin_peer_audit_unavailable")
            })
            .collect();
        let case = if extra.is_empty() {
            "fork_again"
        } else {
            "fork_again without a log writer"
        };
        if lines.is_empty() && super::nproc_limit::skip_if_exempt(case) {
            return;
        }
        assert_eq!(
            lines,
            [
                "error: INTERNAL: failed to open the audit log (primary: isolation_fork_again)",
                r#"{"component":"plugin-cri","event":"create_audit_record_failed","outcome":"error","code":"INTERNAL","primary":"isolation_fork_again"}"#,
                r#"{"event":"plugin_peer_audit_unavailable","outcome":"error","reason":"plugin_peer_uid_mismatch","primary":"isolation_fork_again"}"#,
            ],
            "{text}"
        );
        println!(
            "create_destination_audit_relay: fork_again of the relay helper reached the log as isolation_fork_again {extra:?}"
        );
    }
}

//! supervisor の `start` の再検証（TOCTOU）で起きる `mounts[].destination` の拒否が、中継 sink
//! （`ControlAuditRelay`）を通って監査の記録先 `<状態ルート>/@audit.log` へ届くことの結合試験
//! （SEC-4・OCI-4・SUP-1・#2594・REPAIR-12）。
//!
//! 再検証の点は 2 つある。シナリオ A は手順 8（`claim_start` が呼ぶ `build_spec`）で launcher の拒否の記録先へ、
//! シナリオ B は手順 5（`prepare_cgroup` の `load_resource_limits_audited`）で supervisor の拒否の記録先へ、
//! どちらも relay 経由で記録する。B は手順 5 で拒否されれば手順 8 へ進まないので二重に記録しない（1 要求 1 行）。
//! create 後に `config.json` を書き換えて destination の遡り・`/`・相対 `..` を作る。
//! 本番の `ProductionStartDeps::prepare_cgroup` の結線は supervisor の単体試験（ソース構造）が固定する。
//!
//! もう 1 つの場面では、`RLIMIT_NPROC` を下げた helper の relay へ pasta の改ざんの疑いを配送し、構造化ログの出口に
//! `pasta_audit_unavailable` が副原因つきで出ることを照合する（REPAIR-4・NET-9・#4931）。同じ relay で、制御チャネルの別 uid の
//! 拒否の `control_audit_unavailable` と、seccomp の通知の集計 `seccomp_audit_unrecorded` も照合する（#4930）。
//! 起動の前の確かめ（`probe`）が同じ理由で失敗したときの `audit_relay_unavailable` も照合する（#5732）。
//! 自プロセスも `RLIMIT_NPROC` に達していてログの出口の専用スレッドを作れない場合は、出口がプロセスで 1 つのため自分を子として
//! 再実行して照合する（#4930）。
//!
//! `ControlAuditRelay::spawn` は単一スレッドの呼び出し元を要求するため、`harness = false` の単一スレッド `main`
//! で動かす。root 不要で既定のテスト集合で動く。待ちはすべて期限つき（REPAIR-5）。

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("start_destination_audit_relay: Linux only, not applicable on this OS");
}

#[cfg(target_os = "linux")]
fn main() {
    if std::env::args().nth(1).as_deref() == Some(linux::NO_WRITER_ROLE) {
        return linux::no_writer_role();
    }
    linux::run();
    linux::pasta_fork_again_reaches_the_log_without_a_writer();
}

// 一時領域の親を tmpfiles の flock 走査から守る共有部品（#3026・CORE-5・REPAIR-12）。
#[cfg(target_os = "linux")]
#[path = "../../core/tests/support/scratch_root.rs"]
mod scratch_root;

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
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use fandhe_container_core::audit_log::{
        AuditSink, ControlAuditRelay, ControlPeerRejection, PastaVerifyRejection, RECORD_WAIT_LIMIT,
    };
    use fandhe_container_core::observability::OpRecorder;
    use fandhe_container_core::oci_runtime::{
        LaunchMode, LaunchSpec, LaunchedProcess, ProcessLauncher, StartTimeouts, create,
        load_resource_limits_audited,
    };
    use fandhe_container_core::traits::{
        ContainerId, ContainerState, CreateRequest, ErrorCode, GetStateRequest, StartRequest,
        StateRecord, StateRevision, StateStore, TraitError,
    };
    use fandhe_container_supervisor::control::observe::ControlObserver;
    use fandhe_container_supervisor::exec::default_audit_sink;
    use fandhe_container_supervisor::seccomp_notify::{
        Notified, NotifyConfig, NotifySource, Ready, Responded, SeccompNotifyHub, SourceError,
    };
    use fandhe_container_supervisor::start_entry::{
        ProductionStartDeps, StartDeps, run_start, run_start_after_options_worker_for_test,
    };
    use fandhe_container_supervisor::state::open_default_store;
    use fandhe_container_supervisor::stderr_sink::{
        EmitOutcome, flush_stderr, install_stderr_writer,
    };

    const CONTAINER: &str = "c-2594";
    /// 遡り・rootfs 全体・相対 `..`（core の `create_mount_audit_delivery` と同じ 3 ケース）。
    const DESTINATIONS: [&str; 3] = ["/../..", "/", "run/../../.."];
    const POLL_MARGIN: Duration = Duration::from_secs(5);
    /// 子の役 [`no_writer_role`] の引数。
    pub const NO_WRITER_ROLE: &str = "--no-writer-role";

    /// 拒否の記録先に relay を返し、`launch` に到達したら数える launcher。
    struct Launcher {
        relay: Arc<dyn AuditSink>,
        launches: AtomicUsize,
    }

    impl ProcessLauncher for Launcher {
        fn launch_mode(&self) -> LaunchMode {
            LaunchMode::CallerBounded
        }

        fn rejection_audit_sink(&self) -> Option<&dyn AuditSink> {
            Some(self.relay.as_ref())
        }

        fn launch(
            &self,
            _spec: &LaunchSpec,
            _timeout: Duration,
        ) -> Result<Box<dyn LaunchedProcess>, TraitError> {
            self.launches.fetch_add(1, Ordering::SeqCst);
            Err(TraitError::new(
                ErrorCode::Internal,
                "the test launcher never launches",
            ))
        }

        fn confirm_no_process(
            &self,
            _id: &ContainerId,
            _timeout: Duration,
        ) -> Result<(), TraitError> {
            Ok(())
        }
    }

    /// `step5` が真なら `prepare_cgroup` で本番と同じ `load_resource_limits_audited` を呼ぶ。
    struct Deps {
        launcher: Arc<Launcher>,
        step5: bool,
    }

    impl StartDeps for Deps {
        fn check_launcher_available(&self) -> Result<(), TraitError> {
            Ok(())
        }
        fn prepare_cgroup(
            &mut self,
            _store: &dyn StateStore,
            observed: &StateRecord,
        ) -> Result<Option<StateRevision>, TraitError> {
            if self.step5 {
                load_resource_limits_audited(
                    observed.bundle(),
                    observed.status().id(),
                    self.launcher.relay.as_ref(),
                )?;
            }
            Ok(None)
        }
        fn build_audit_sink(&mut self) -> Result<(), TraitError> {
            Ok(())
        }
        fn build_launcher(&mut self) -> Result<Arc<dyn ProcessLauncher>, TraitError> {
            Ok(Arc::clone(&self.launcher) as Arc<dyn ProcessLauncher>)
        }
        fn recover_interrupted(
            &mut self,
            _store: &dyn StateStore,
            _id: &ContainerId,
            _timeouts: &StartTimeouts,
        ) -> Result<fandhe_container_core::oci_runtime::NoProcessEvidence, TraitError> {
            Ok(fandhe_container_core::oci_runtime::NoProcessEvidence::Unreported)
        }
        fn release_cgroup(&mut self) -> Result<(), TraitError> {
            Ok(())
        }
    }

    fn config(mounts: &str) -> String {
        format!(
            r#"{{"ociVersion":"1.2.0","root":{{"path":"rootfs"}},
"process":{{"user":{{"uid":0,"gid":0}},"args":["/bin/echo","it"],"cwd":"/"}},
"mounts":{mounts},
"linux":{{"namespaces":[{{"type":"pid"}},{{"type":"mount"}},{{"type":"user"}},{{"type":"uts"}},{{"type":"ipc"}}]}}}}"#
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
        // tmpfiles の flock 走査から守る親（#3026）。bundle・状態ルートはその子に作り、関数の最後まで保持する。
        let scratch = super::scratch_root::ScratchDir::new(
            "fandhe-sup-2594",
            std::time::Duration::from_secs(10),
        );
        let base: PathBuf = scratch.path().join("b");
        private_dir(&base);
        let bundle = base.join("bundle");
        std::fs::create_dir_all(bundle.join("rootfs")).expect("rootfs");
        let root = base.join("state");
        private_dir(&root);

        // 本番の入口と同じ順序: 単一スレッドの間に relay を fork し、記録先を確かめる。
        let relay = default_audit_sink(Some(root.clone()))
            .and_then(ControlAuditRelay::spawn)
            .unwrap_or_else(|e| panic!("spawn the audit relay: {e}"));
        relay
            .probe()
            .unwrap_or_else(|e| panic!("probe the audit log: {e}"));
        let relay: Arc<dyn AuditSink> = Arc::new(relay);
        let limited_relay = default_audit_sink(Some(root.clone()))
            .and_then(|sink| ControlAuditRelay::spawn_with_helper_nproc_soft_for_test(sink, 1))
            .unwrap_or_else(|e| panic!("spawn the limited audit relay: {e}"));
        // 本番の入口の `open_control_audit_relay` と同じ確かめ（上限が免除される環境では成功する）。
        let probe_error = limited_relay.probe().err();
        let limited: Arc<dyn AuditSink> = Arc::new(limited_relay);

        // 書き先を差し替えられるのは、最初のログ（下の `run_start`）より前だけ。
        let log = SharedBuf::default();
        install_stderr_writer(Box::new(log.clone())).expect("install the log writer");

        let store = open_default_store(Some(root.clone())).expect("open the state store");
        let id = ContainerId::new(CONTAINER).expect("container id");
        std::fs::write(bundle.join("config.json"), config("[]")).expect("write config");
        create(
            store.as_ref(),
            &OpRecorder::new(),
            &CreateRequest::new(id.clone(), bundle.clone()).expect("absolute bundle"),
        )
        .unwrap_or_else(|e| panic!("create: {e}"));

        let launcher = Arc::new(Launcher {
            relay: Arc::clone(&relay),
            launches: AtomicUsize::new(0),
        });
        let timeouts = StartTimeouts::new(
            Duration::from_millis(100),
            Duration::from_secs(1),
            Duration::from_millis(500),
        )
        .expect("timeouts");

        for step5 in [false, true] {
            for dest in DESTINATIONS {
                let mounts = format!(
                    r#"[{{"destination":{dest:?},"type":"bind","source":"/srv/x","options":["rbind","rw"]}}]"#
                );
                // create 後の書き換え（TOCTOU）。
                std::fs::write(bundle.join("config.json"), config(&mounts))
                    .expect("rewrite config");
                let mut out = Vec::new();
                // `run_start` は作業スレッドで手順を実行する（本番と同じ複数スレッドの状況）。
                let result = run_start(
                    Box::new(Deps {
                        launcher: Arc::clone(&launcher),
                        step5,
                    }),
                    &store,
                    &Arc::new(OpRecorder::new()),
                    &StartRequest::new(id.clone()),
                    &timeouts,
                    &mut out,
                );
                let report = String::from_utf8_lossy(&out);
                assert!(
                    result.is_err(),
                    "destination {dest:?} must be rejected (step5={step5}): {report}"
                );
            }
        }
        assert_eq!(launcher.launches.load(Ordering::SeqCst), 0);
        let state = store.get(&GetStateRequest::new(id.clone())).expect("state");
        assert_eq!(state.status().state(), ContainerState::Created);

        // 記録先: 要求ごとに 1 行（A の 3 行 + B の 3 行）。層は mount、path なし、理由なし。
        let want = DESTINATIONS.len() * 2;
        let lines = wait_for_audit_lines(&root, want);
        assert_eq!(lines.len(), want, "unexpected @audit.log: {lines:?}");
        for line in &lines {
            assert!(line.contains(r#""layer":"mount""#), "{line}");
            assert!(line.contains(r#""path":null"#), "{line}");
            assert!(
                line.contains(&format!(r#""container_id":"{CONTAINER}""#)),
                "{line}"
            );
            assert!(!line.contains(r#""reason""#), "{line}");
        }

        pasta_fork_again_reaches_the_log(&root, &store, id.clone(), &timeouts, &limited, &log);
        relay_callers_report_fork_again(id.clone(), &limited, &log);
        probe_fork_again_reaches_the_log(&root, &store, id, &timeouts, probe_error, &log);

        drop(relay);
        let _ = std::fs::remove_dir_all(&base);
        println!("start_destination_audit_relay: all scenarios passed");
    }

    /// 構造化ログの出口（`stderr_sink`）の書き先。
    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log buffer").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// SEC-4・NET-9・REPAIR-4・REPAIR-12・#4931: pasta の再検証の改ざんの疑いを、relay の helper の fork が `EAGAIN` で
    /// 記録できないとき、本番の deps が流すログに `pasta_audit_unavailable` が副原因 `isolation_fork_again` つきで 1 行出る。
    fn pasta_fork_again_reaches_the_log(
        root: &Path,
        store: &Arc<dyn StateStore>,
        id: ContainerId,
        timeouts: &StartTimeouts,
        limited: &Arc<dyn AuditSink>,
        log: &SharedBuf,
    ) {
        let deps = ProductionStartDeps::new(root.to_path_buf());
        let logs = deps.pasta_log_buffer();
        let worker_logs = Arc::clone(&logs);
        let result = run_start_after_options_worker_for_test(
            move || {
                worker_logs.set_tamper(PastaVerifyRejection::PermissionDenied);
                Err(TraitError::new(ErrorCode::PermissionDenied, "tampered"))
            },
            |e| Box::new(deps.with_container_options_error(e.expect("the worker fails"))),
            &logs,
            Some(limited),
            store,
            &StartRequest::new(id),
            timeouts,
            Some(Instant::now() + Duration::from_secs(30)),
            &mut Vec::new(),
        );
        assert!(result.is_err(), "the start must stay refused");
        assert_eq!(flush_stderr(Duration::from_secs(5)), EmitOutcome::Written);
        let text = String::from_utf8(log.0.lock().expect("log buffer").clone()).expect("UTF-8");
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("pasta_audit_unavailable"))
            .collect();
        if lines.is_empty() && super::nproc_limit::skip_if_exempt("fork_again") {
            return;
        }
        assert_eq!(
            lines,
            [format!(
                r#"{{"component":"supervisor","event":"pasta_audit_unavailable","container":"{CONTAINER}","code":"INTERNAL","primary":"isolation_fork_again"}}"#
            )],
            "{text}"
        );
        println!(
            "start_destination_audit_relay: fork_again of the relay helper reached the log as isolation_fork_again"
        );
    }

    /// SEC-4・REPAIR-4・REPAIR-12・#5732: 起動の前の確かめが relay の helper の fork の `EAGAIN` で失敗すると、start は
    /// 拒否され、報告の後に `audit_relay_unavailable` が副原因 `isolation_fork_again` つきで 1 行出る。
    fn probe_fork_again_reaches_the_log(
        root: &Path,
        store: &Arc<dyn StateStore>,
        id: ContainerId,
        timeouts: &StartTimeouts,
        probe_error: Option<TraitError>,
        log: &SharedBuf,
    ) {
        let Some(error) = probe_error else {
            assert!(super::nproc_limit::skip_if_exempt("fork_again of probe"));
            return;
        };
        let deps = ProductionStartDeps::new(root.to_path_buf());
        let logs = deps.pasta_log_buffer();
        logs.push_audit_relay_unavailable(&error);
        let result = run_start_after_options_worker_for_test(
            || Err(TraitError::new(ErrorCode::FailedPrecondition, "refused")),
            |e| Box::new(deps.with_container_options_error(e.expect("the worker fails"))),
            &logs,
            None,
            store,
            &StartRequest::new(id),
            timeouts,
            Some(Instant::now() + Duration::from_secs(30)),
            &mut Vec::new(),
        );
        assert!(result.is_err(), "the start must be refused");
        assert_eq!(flush_stderr(Duration::from_secs(5)), EmitOutcome::Written);
        let text = String::from_utf8(log.0.lock().expect("log buffer").clone()).expect("UTF-8");
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("audit_relay_unavailable"))
            .collect();
        assert_eq!(
            lines,
            [
                r#"{"component":"supervisor","event":"audit_relay_unavailable","code":"INTERNAL","primary":"isolation_fork_again"}"#
            ],
            "{text}"
        );
        println!("start_destination_audit_relay: fork_again of the probe reached the log");
    }

    /// 子の役: ログの書き先を自分の stderr にし、2c の作業スレッドの中で自プロセスの `RLIMIT_NPROC` も下げてから、
    /// [`pasta_fork_again_reaches_the_log`] と同じ改ざんの疑いを起こす。
    pub fn no_writer_role() {
        let scratch = super::scratch_root::ScratchDir::new("fandhe-sup-4930", POLL_MARGIN);
        let root = scratch.path().join("state");
        private_dir(&root);
        let limited: Arc<dyn AuditSink> = Arc::new(
            default_audit_sink(Some(root.clone()))
                .and_then(|sink| ControlAuditRelay::spawn_with_helper_nproc_soft_for_test(sink, 1))
                .unwrap_or_else(|e| panic!("spawn the limited audit relay: {e}")),
        );
        install_stderr_writer(Box::new(std::io::stderr())).expect("install the log writer");
        let store = open_default_store(Some(root.clone())).expect("open the state store");
        let deps = ProductionStartDeps::new(root);
        let logs = deps.pasta_log_buffer();
        let worker_logs = Arc::clone(&logs);
        let result = run_start_after_options_worker_for_test(
            move || {
                super::nproc_limit::lower_own_nproc();
                worker_logs.set_tamper(PastaVerifyRejection::PermissionDenied);
                Err(TraitError::new(ErrorCode::PermissionDenied, "tampered"))
            },
            |e| Box::new(deps.with_container_options_error(e.expect("the worker fails"))),
            &logs,
            Some(&limited),
            &store,
            &StartRequest::new(ContainerId::new(CONTAINER).expect("container id")),
            &StartTimeouts::default(),
            Some(Instant::now() + Duration::from_secs(30)),
            &mut Vec::new(),
        );
        assert!(result.is_err(), "the start must stay refused");
        flush_stderr(POLL_MARGIN);
    }

    /// SEC-4・NET-9・REPAIR-4・REPAIR-12・#4930: ログの出口の専用スレッドを作れなくても、`pasta_audit_unavailable` が
    /// 副原因 `isolation_fork_again` つきで 1 行出る。
    pub fn pasta_fork_again_reaches_the_log_without_a_writer() {
        super::nproc_limit::require_prlimit();
        let mut cmd = std::process::Command::new(std::env::current_exe().expect("current_exe"));
        cmd.arg(NO_WRITER_ROLE);
        let out = super::reap::output_within(&mut cmd, Duration::from_secs(60))
            .expect("run the no-writer role");
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{}: {text}", out.status);
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("pasta_audit_unavailable"))
            .collect();
        if lines.is_empty() && super::nproc_limit::skip_if_exempt("fork_again without a log writer")
        {
            return;
        }
        assert_eq!(
            lines,
            [format!(
                r#"{{"component":"supervisor","event":"pasta_audit_unavailable","container":"{CONTAINER}","code":"INTERNAL","primary":"isolation_fork_again"}}"#
            )],
            "{text}"
        );
        println!(
            "start_destination_audit_relay: fork_again reached the log without a log writer thread"
        );
    }

    /// 通知を 1 件だけ返し、応答が済んだら閉じる供給元。
    struct OneNotification {
        received: AtomicBool,
        answered: Arc<AtomicBool>,
    }

    impl NotifySource for OneNotification {
        type Id = ();
        fn wait(&self, _timeout: Duration) -> Result<Ready, SourceError> {
            Ok(if !self.received.load(Ordering::SeqCst) {
                Ready::Readable
            } else if self.answered.load(Ordering::SeqCst) {
                Ready::Closed
            } else {
                Ready::Idle
            })
        }
        fn receive(&self) -> Result<Option<((), Notified)>, SourceError> {
            self.received.store(true, Ordering::SeqCst);
            let notified = Notified {
                pid_in_listener_ns: 4242,
                nr: 312,
                arch: 0xC000_003E,
            };
            Ok(Some(((), notified)))
        }
        fn is_pending(&self, _id: ()) -> Result<bool, SourceError> {
            Ok(true)
        }
        fn deny_eperm(&self, _id: ()) -> Result<Responded, SourceError> {
            self.answered.store(true, Ordering::SeqCst);
            Ok(Responded::Sent)
        }
    }

    /// SEC-4・REPAIR-4・REPAIR-12・#4930: relay の helper の fork が `EAGAIN` のとき、制御チャネルの観測は
    /// `control_audit_unavailable`、seccomp の通知ループは件数つきの `seccomp_audit_unrecorded` に副原因を載せる。
    fn relay_callers_report_fork_again(
        id: ContainerId,
        limited: &Arc<dyn AuditSink>,
        log: &SharedBuf,
    ) {
        ControlObserver::new(Some(Arc::clone(limited)), Some(id.clone()))
            .record_peer_rejection(ControlPeerRejection::PeerUidMismatch);

        let hub = SeccompNotifyHub::new(Arc::clone(limited), id, NotifyConfig::default());
        let answered = Arc::new(AtomicBool::new(false));
        let source = OneNotification {
            received: AtomicBool::new(false),
            answered: Arc::clone(&answered),
        };
        hub.attach_with(source, Box::new(Some)).expect("attach");
        // `finish` の停止要求は未受信の通知を捨てるため、応答が済むまで期限つきで待ってから畳む。
        let deadline = Instant::now() + RECORD_WAIT_LIMIT + POLL_MARGIN;
        while !answered.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "the notification was not denied");
            std::thread::sleep(Duration::from_millis(5));
        }
        let counts = hub
            .finish(RECORD_WAIT_LIMIT + POLL_MARGIN)
            .expect("the hub is attached");
        assert_eq!(flush_stderr(Duration::from_secs(5)), EmitOutcome::Written);

        let text = String::from_utf8(log.0.lock().expect("log buffer").clone()).expect("UTF-8");
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| {
                l.contains("control_audit_unavailable") || l.contains("seccomp_audit_unrecorded")
            })
            .collect();
        if lines.is_empty()
            && super::nproc_limit::skip_if_exempt("fork_again of the other relay callers")
        {
            return;
        }
        assert_eq!((counts.recorded, counts.unrecorded), (0, 1));
        assert_eq!(
            lines,
            [
                r#"{"component":"supervisor","event":"control_audit_unavailable","reason":"control_peer_uid_mismatch","primary":"isolation_fork_again"}"#,
                r#"{"component":"supervisor","event":"seccomp_audit_unrecorded","count":1,"primary":"isolation_fork_again"}"#,
            ],
            "{text}"
        );
        println!(
            "start_destination_audit_relay: fork_again reached the control observer and seccomp hub logs as isolation_fork_again"
        );
    }
}

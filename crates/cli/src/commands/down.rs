//! `down`: プロジェクト定義の全サービスを依存の逆順に止める（STACK-8・SUP-9・CLI-1・#5901）。
//!
//! `commands::run` が `down --file <toml> [--project-name <n>]` を解析して [`run_down`] を呼ぶ。止める順と部分失敗の
//! 扱いは stack の `down`（`fandhe_container_stack::cli::down`）、1 件の停止は CLI 自身の `stop <id>` の子プロセス。
//!
//! - `stop` に `--signal`・`--timeout` を渡さない。create の記録（サービスごとの `stop_signal`・`stop_timeout`）が効く
//! - 対象は定義の全サービス。ID は `up` と同じ導出（`<project>.<service>`）で、ほかのプロジェクトは止めない
//! - 停止まで。コンテナとネットワークは削除しない（もう一度 `up` する前の手順は `docs/design/stack-down-wiring.md`）
//! - Linux のみ。非 Linux は `UNIMPLEMENTED`

use std::io::Write;

use super::CliExit;
use super::args::{DownArgs, GlobalArgs};

#[cfg(target_os = "linux")]
pub(super) use linux::run_down;

/// `down` の入口（非 Linux は引数の解析後に `UNIMPLEMENTED`）。
#[cfg(not(target_os = "linux"))]
pub(super) fn run_down(_: &GlobalArgs, _: &DownArgs, _: &mut dyn Write) -> CliExit {
    CliExit::Error(crate::error::CliError::new(
        fandhe_container_core::traits::ErrorCode::Unimplemented,
        "down is not supported on this platform yet",
    ))
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::{OsStr, OsString};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use fandhe_container_core::state_store::FileStateStore;
    use fandhe_container_core::traits::{ContainerState, ErrorCode, StateRecord};
    use fandhe_container_stack::cli::down::{
        DownError, DownFailure, DownReport, ServiceStopper, StopError, StopOutcome, down,
    };
    use fandhe_container_stack::cli::up::{ProjectName, ServiceContainerId};
    use fandhe_container_stack::depends_on::{DependsOnError, plan_startup};
    use fandhe_container_stack::schema::Service;

    use super::super::args::parse_stop_timeout;
    use super::super::image_refs::STOP_TIMEOUT_ANNOTATION;
    use super::super::stop_delete::DEFAULT_STOP_GRACE;
    use super::super::up::bundle::{ProjectLock, bounded_io};
    use super::super::up::launcher::run_cli_child;
    use super::super::up::observe::read_record;
    use super::super::up::run::{
        LoadedProject, PREPARE_TIMEOUT, check_service_count, child_globals, display_name, err,
        join_names, load_project, open_state, plan_failure_message, write_success,
    };
    use super::{CliExit, DownArgs, GlobalArgs, Write};

    /// 記録の猶予に足す、子の `stop` を待つ余裕。
    ///
    /// `stop` 自身の上限（猶予の後の SIGKILL の待ち・記録の読み取り・再起動の取り消し）より長く取る。
    /// plugin-windows の中継の表の `stop` の行（猶予 + 2 分）と同じ値。
    const STOP_WAIT_MARGIN: Duration = Duration::from_secs(120);

    /// 本番の [`ServiceStopper`]。CLI 自身の `stop <id>` を子プロセスで期限つきに呼ぶ。
    ///
    /// - 対象: `ServiceContainerId::derive` の ID だけ（サービス名の検証を含む。ほかのプロジェクトに届かない）
    /// - 期限: 記録の猶予（[`recorded_grace`]）+ `margin`。過ぎた子は kill して `TIMEOUT`（REPAIR-5）
    /// - 既に停止: 記録が無い。または `stop` が断った後の記録が動いていない（[`is_idle`]）
    /// - 失敗の `code`: 子の終了コードを ERR-2 の表で戻した名前
    struct ProductionServiceStopper {
        cli_exe: PathBuf,
        /// 子の CLI に前置きするグローバルオプション（`--root` 等）。
        global_args: Vec<OsString>,
        project: ProjectName,
        store: Arc<FileStateStore>,
        margin: Duration,
    }

    impl ProductionServiceStopper {
        fn read(&self, id: &ServiceContainerId) -> Result<Option<StateRecord>, StopError> {
            read_record(&self.store, id)
                .map_err(|f| StopError::new(f.code(), "container state could not be read"))
        }
    }

    impl ServiceStopper for ProductionServiceStopper {
        fn stop(&mut self, service: &str, _spec: &Service) -> Result<StopOutcome, StopError> {
            let id = ServiceContainerId::derive(&self.project, service).map_err(|_| {
                StopError::new(
                    "INVALID_ARGUMENT",
                    "service name cannot form a container id",
                )
            })?;
            let Some(record) = self.read(&id)? else {
                return Ok(StopOutcome::AlreadyStopped);
            };
            let argv = self
                .global_args
                .iter()
                .map(OsString::as_os_str)
                .chain(["stop", "--", id.as_str()].map(OsStr::new));
            let deadline = recorded_grace(&record).saturating_add(self.margin);
            let Err(failure) = run_cli_child(&self.cli_exe, argv, deadline) else {
                return Ok(StopOutcome::Stopped);
            };
            // `stop` は止めるものが無いと `FAILED_PRECONDITION`、並行する `delete` の後は `NOT_FOUND` で断る。
            // 断られた理由は子の stderr にしか無いので、記録を読み直して動いていないことを確かめる。
            if matches!(
                failure.code,
                ErrorCode::FailedPrecondition | ErrorCode::NotFound
            ) && self.read(&id)?.as_ref().is_none_or(is_idle)
            {
                return Ok(StopOutcome::AlreadyStopped);
            }
            Err(StopError::new(
                failure.code.as_str(),
                "the stop command failed",
            ))
        }
    }

    /// 記録にある停止の猶予（`create --stop-timeout`）。無い・読めないときは `stop` の既定。
    ///
    /// 読めない記録では `stop` 自身が何も送らずにすぐ断るので、既定の長さで足りる。
    fn recorded_grace(record: &StateRecord) -> Duration {
        record
            .annotations()
            .get(STOP_TIMEOUT_ANNOTATION)
            .and_then(parse_stop_timeout)
            .unwrap_or(DEFAULT_STOP_GRACE)
    }

    /// 記録が「動いていない」か（`Stopped`、または pid の無い `Created`）。
    ///
    /// 前提: `up` は `restart` を写さない（`UNIMPLEMENTED` で断る）ので、`Stopped` の記録に保留中の再起動は無い。
    fn is_idle(record: &StateRecord) -> bool {
        let status = record.status();
        match status.state() {
            ContainerState::Stopped => true,
            ContainerState::Created => status.pid().is_none(),
            _ => false,
        }
    }

    /// 計画の失敗（循環・未定義の依存先）。何も止めていない。
    fn plan_exit(e: &DependsOnError) -> CliExit {
        err(ErrorCode::InvalidArgument, plan_failure_message(e))
    }

    /// 停止の失敗を構造化エラー 1 件へ写す（ERR-1・ERR-2）。
    ///
    /// - `code`: 先頭の失敗の `code`（子の終了コード由来）。未知の名前は `INTERNAL`
    /// - `message`: 失敗したサービス名（無害化・件数を制限）と、止められた件数
    fn failure_exit(f: &DownFailure) -> CliExit {
        let code = match f.errors().first() {
            Some(DownError::Plan(e)) => return plan_exit(e),
            Some(DownError::Stop { source, .. }) => {
                ErrorCode::from_name(source.code()).unwrap_or(ErrorCode::Internal)
            }
            _ => ErrorCode::Internal,
        };
        let failed: Vec<String> = f
            .errors()
            .iter()
            .filter_map(|e| match e {
                DownError::Stop { service, .. } | DownError::Internal { service } => {
                    Some(service.clone())
                }
                _ => None,
            })
            .collect();
        err(
            code,
            format!(
                "failed to stop {} service(s): {}; stopped {} service(s)",
                failed.len(),
                join_names(&failed, ", "),
                f.stopped().len()
            ),
        )
    }

    /// 成功時の stdout（ヘッダと停止順の行。LF 固定）。
    fn render_success(project: &ProjectName, report: &DownReport) -> String {
        let mut out = String::from("SERVICE\tCONTAINER\tRESULT\n");
        for step in report.steps() {
            let id = ServiceContainerId::derive(project, step.service())
                .map_or_else(|_| "-".to_owned(), |id| display_name(id.as_str()));
            let result = match step.outcome() {
                StopOutcome::Stopped => "stopped",
                StopOutcome::AlreadyStopped => "already-stopped",
                _ => "unknown",
            };
            out.push_str(&format!(
                "{}\t{id}\t{result}\n",
                display_name(step.service())
            ));
        }
        out
    }

    /// `down` の本体。成功の表は `stdout`（`commands::run` の期限つきの書き手）へ書く。
    ///
    /// 副作用の順序: 定義の読み込みと事前検査（サービス数の上限・全サービス名がコンテナ ID になること・計画。
    /// 拒否は副作用なし）→ 状態ストアを開く → プロジェクトの排他 → 停止。
    pub(in crate::commands) fn run_down(
        global: &GlobalArgs,
        args: &DownArgs,
        stdout: &mut dyn Write,
    ) -> CliExit {
        let LoadedProject { toml, project, .. } =
            match load_project(&args.file, args.project_name.as_deref()) {
                Ok(p) => p,
                Err(e) => return e,
            };
        if let Err(e) = check_service_count(toml.services.len()) {
            return e;
        }
        // 途中まで止めてから名前で失敗しないよう、`up` の事前検査と同じ検査を全件へ先に通す。
        for name in toml.services.keys() {
            if let Err(e) = ServiceContainerId::derive(&project, name) {
                return err(ErrorCode::InvalidArgument, e.message());
            }
        }
        if let Err(e) = plan_startup(&toml.services) {
            return plan_exit(&e);
        }
        let (store, state_root) = match open_state(global) {
            Ok(v) => v,
            Err(e) => return e,
        };
        // 並行する `up` と排他する（作りかけのサービスを取りこぼさない）。停止の終わりまで保持する。
        let lock_project = project.as_str().to_owned();
        let _project_lock = match bounded_io(PREPARE_TIMEOUT, move || {
            ProjectLock::acquire(&state_root, &lock_project)
        }) {
            Ok(l) => l,
            Err(e) => return CliExit::Error(e),
        };
        let Ok(cli_exe) = std::env::current_exe() else {
            return err(
                ErrorCode::FailedPrecondition,
                "cannot resolve the cli executable path",
            );
        };
        let mut stopper = ProductionServiceStopper {
            cli_exe,
            global_args: child_globals(global),
            project,
            store,
            margin: STOP_WAIT_MARGIN,
        };
        match down(&toml.services, &mut stopper) {
            Ok(report) => write_success(stdout, &render_success(&stopper.project, &report)),
            Err(f) => failure_exit(&f),
        }
    }

    #[cfg(test)]
    mod tests {
        use std::time::Instant;

        use fandhe_container_core::state_store::StateRoot;
        use fandhe_container_core::traits::{
            Annotations, ContainerId, ContainerStatus, CreateStateRequest, StateStore as _,
            UpdateStateRequest,
        };
        use fandhe_container_stack::toml_input::parse_compose_toml;

        use super::*;

        const TOML: &str = "[services.web]\nimage = \"example/web:1\"\n[services.web.depends_on]\n\
                            db = \"started\"\n\n[services.db]\nimage = \"example/db:1\"\n";

        /// 記録の初期状態。
        #[derive(Clone, Copy)]
        enum Recorded {
            Running,
            Unstarted,
            Stopped,
        }

        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        struct Fixture {
            scratch: Scratch,
            stopper: ProductionServiceStopper,
        }

        impl Fixture {
            /// 偽の CLI（`/bin/sh <script> <引数...>`。argv を 1 行ずつログへ足してから `behavior` を実行）つきの停止役。
            fn new(tag: &str, behavior: &str, margin: Duration) -> Self {
                use std::os::unix::fs::PermissionsExt as _;
                use std::sync::atomic::{AtomicU32, Ordering};
                static N: AtomicU32 = AtomicU32::new(0);
                let dir = std::env::temp_dir().join(format!(
                    "fc-down-{tag}-{}-{}",
                    std::process::id(),
                    N.fetch_add(1, Ordering::Relaxed)
                ));
                std::fs::create_dir_all(&dir).expect("mkdir");
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                    .expect("chmod");
                let script = dir.join("fake-cli.sh");
                let log = dir.join("calls.log");
                let body = format!(
                    "#!/bin/sh\necho \"$*\" >> '{}'\n{behavior}\nexit 0\n",
                    log.display()
                );
                std::fs::write(&script, body).expect("script");
                let root = StateRoot::from_override(dir.join("state")).expect("root");
                let stopper = ProductionServiceStopper {
                    cli_exe: PathBuf::from("/bin/sh"),
                    global_args: vec![script.into_os_string(), "--root".into(), "/r".into()],
                    project: ProjectName::new("shop").expect("project"),
                    store: Arc::new(FileStateStore::open(root).expect("open")),
                    margin,
                };
                Self {
                    scratch: Scratch(dir),
                    stopper,
                }
            }

            /// `shop.<service>` の記録を作る。`grace` は `create --stop-timeout` の記録。
            fn record(&self, service: &str, state: Recorded, grace: Option<&str>) {
                let id = ContainerId::new(format!("shop.{service}")).expect("id");
                let first = match state {
                    Recorded::Running => ContainerStatus::running(id.clone(), None),
                    Recorded::Unstarted | Recorded::Stopped => {
                        ContainerStatus::created(id.clone(), None)
                    }
                };
                let bundle = self.scratch.0.join(format!("bundle-{service}"));
                std::fs::create_dir_all(&bundle).expect("bundle");
                let mut req = CreateStateRequest::new(first, bundle).expect("req");
                if let Some(secs) = grace {
                    let entry = (STOP_TIMEOUT_ANNOTATION.to_owned(), secs.to_owned());
                    req = req.with_annotations(Annotations::new([entry]).expect("annotations"));
                }
                let created = self.stopper.store.create(&req).expect("create");
                if matches!(state, Recorded::Stopped) {
                    let stopped = ContainerStatus::stopped(id, Some(0));
                    self.stopper
                        .store
                        .update(&UpdateStateRequest::new(stopped, created.revision()))
                        .expect("update");
                }
            }

            fn calls(&self) -> Vec<String> {
                std::fs::read_to_string(self.scratch.0.join("calls.log"))
                    .unwrap_or_default()
                    .lines()
                    .map(str::to_owned)
                    .collect()
            }

            fn down(&mut self) -> Result<DownReport, DownFailure> {
                let stack = parse_compose_toml(TOML).expect("toml");
                down(&stack.services, &mut self.stopper)
            }
        }

        fn outcomes(report: &DownReport) -> Vec<(&str, StopOutcome)> {
            report
                .steps()
                .iter()
                .map(|s| (s.service(), s.outcome()))
                .collect()
        }

        const LONG: Duration = Duration::from_secs(20);

        /// STACK-8・SUP-9・#5901: 依存元から順に `stop -- <project>.<service>` だけを呼ぶ（`--signal`・`--timeout` を
        /// 渡さないので、サービスごとの記録が効く）。成功の表は停止順。
        #[test]
        fn stack8_sup9_5901_stop_is_called_in_reverse_order_without_overrides() {
            let mut f = Fixture::new("order", "", LONG);
            f.record("web", Recorded::Running, Some("3"));
            f.record("db", Recorded::Running, None);
            let report = f.down().expect("down");
            assert_eq!(
                f.calls(),
                ["--root /r stop -- shop.web", "--root /r stop -- shop.db"]
            );
            assert_eq!(
                render_success(&f.stopper.project, &report),
                "SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tstopped\ndb\tshop.db\tstopped\n"
            );
        }

        /// STACK-8・#5901: 記録の無いサービスは子を呼ばずに「既に停止」。
        #[test]
        fn stack8_5901_missing_record_is_already_stopped_without_a_child() {
            // `db` 以外への呼び出しは 9 で失敗させる（`web` を呼べば down が失敗する）。
            let behavior = "case \"$*\" in *shop.db) exit 0;; esac\nexit 9";
            let mut f = Fixture::new("absent", behavior, LONG);
            f.record("db", Recorded::Unstarted, None);
            let report = f.down().expect("down");
            assert_eq!(
                outcomes(&report),
                [
                    ("web", StopOutcome::AlreadyStopped),
                    ("db", StopOutcome::Stopped)
                ]
            );
            assert_eq!(f.calls(), ["--root /r stop -- shop.db"]);
        }

        /// STACK-8・ERR-2・#5901: `stop` が `FAILED_PRECONDITION`（5）で断っても、記録が動いていなければ「既に停止」。
        /// 動いている記録では失敗のままにする。
        #[test]
        fn stack8_err2_5901_refused_stop_is_already_stopped_only_when_idle() {
            for (tag, web, db) in [
                ("idle1", Recorded::Unstarted, Recorded::Stopped),
                ("idle2", Recorded::Stopped, Recorded::Unstarted),
            ] {
                let mut f = Fixture::new(tag, "exit 5", LONG);
                f.record("web", web, None);
                f.record("db", db, None);
                let report = f.down().expect("down");
                assert_eq!(
                    render_success(&f.stopper.project, &report),
                    "SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\talready-stopped\ndb\tshop.db\talready-stopped\n"
                );
                assert_eq!(f.calls().len(), 2);
            }

            let mut f = Fixture::new("busy", "exit 5", LONG);
            f.record("web", Recorded::Running, None);
            f.record("db", Recorded::Stopped, None);
            let failure = f.down().expect_err("running container was refused");
            let CliExit::Error(e) = failure_exit(&failure) else {
                panic!("structured error expected");
            };
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(
                e.message(),
                "failed to stop 1 service(s): web; stopped 1 service(s)"
            );
        }

        /// STACK-8・ERR-1・ERR-2・#5901: 1 件の失敗で残りを止めない。`code` は先頭の失敗の子の終了コードに対応し、
        /// `message` は失敗したサービス名と止められた件数。
        #[test]
        fn stack8_err1_5901_failure_keeps_stopping_and_reports_the_first_code() {
            let behavior = "case \"$*\" in *shop.web) exit 9;; *shop.db) exit 0;; esac";
            let mut f = Fixture::new("partial", behavior, LONG);
            f.record("web", Recorded::Running, None);
            f.record("db", Recorded::Running, None);
            let failure = f.down().expect_err("web fails");
            assert_eq!(f.calls().len(), 2, "{:?}", f.calls());
            assert_eq!(
                failure.errors(),
                [DownError::Stop {
                    service: "web".to_owned(),
                    source: StopError::new("UNAVAILABLE", "the stop command failed"),
                }]
            );
            let CliExit::Error(e) = failure_exit(&failure) else {
                panic!("structured error expected");
            };
            assert_eq!(e.code(), ErrorCode::Unavailable);
            assert_eq!(
                e.message(),
                "failed to stop 1 service(s): web; stopped 1 service(s)"
            );
        }

        /// REPAIR-5・SUP-9・#5901: 子の待ちの期限は「記録の猶予 + 余裕」。過ぎた子は kill して `TIMEOUT`。
        #[test]
        fn repair5_sup9_5901_child_deadline_is_recorded_grace_plus_margin() {
            let mut f = Fixture::new("deadline", "exec sleep 30", Duration::from_millis(200));
            f.record("web", Recorded::Running, Some("1"));
            let started = Instant::now();
            let failure = f.down().expect_err("child hangs");
            let waited = started.elapsed();
            assert!(
                waited >= Duration::from_millis(1200) && waited < Duration::from_secs(15),
                "{waited:?}"
            );
            let CliExit::Error(e) = failure_exit(&failure) else {
                panic!("structured error expected");
            };
            assert_eq!(e.code(), ErrorCode::Timeout);

            let grace = |service: &str| {
                let id = ServiceContainerId::derive(&f.stopper.project, service).expect("id");
                recorded_grace(&f.stopper.read(&id).expect("read").expect("record"))
            };
            f.record("db", Recorded::Running, None);
            assert_eq!(grace("web"), Duration::from_secs(1));
            assert_eq!(grace("db"), Duration::from_secs(10));
            assert_eq!(STOP_WAIT_MARGIN, Duration::from_secs(120));
        }

        /// STACK-8・ERR-1・#5901: 計画できない定義は `INVALID_ARGUMENT`（2）で、子を呼ばない。
        #[test]
        fn stack8_err1_5901_plan_failure_is_invalid_argument() {
            let toml = "[services.a]\nimage = \"i\"\n[services.a.depends_on]\nb = \"started\"\n\n\
                        [services.b]\nimage = \"i\"\n[services.b.depends_on]\na = \"started\"\n";
            let stack = parse_compose_toml(toml).expect("toml");
            let mut f = Fixture::new("cycle", "", LONG);
            let failure = down(&stack.services, &mut f.stopper).expect_err("cycle");
            let CliExit::Error(e) = failure_exit(&failure) else {
                panic!("structured error expected");
            };
            assert_eq!(e.code(), ErrorCode::InvalidArgument);
            assert!(e.message().contains("a -> b -> a"), "{}", e.message());
            assert_eq!(f.calls(), Vec::<String>::new());
        }
    }
}

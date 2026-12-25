//! `down`: プロジェクト定義の全サービスを依存の逆順に止め、コンテナを削除する（STACK-8・SUP-9・CLI-1・#5901・#5908）。
//!
//! `commands::run` が `down --file <toml> [--project-name <n>]` を解析して [`run_down`] を呼ぶ。止める順と部分失敗の
//! 扱いは stack の `down`（`fandhe_container_stack::cli::down`）、1 件の停止と削除は CLI 自身の `stop <id>`・
//! `delete <id>` の子プロセス。
//!
//! - `stop` に `--signal`・`--timeout` を渡さない。create の記録（サービスごとの `stop_signal`・`stop_timeout`）が効く
//! - 対象は定義の全サービス。ID は `up` と同じ導出（`<project>.<service>`）で、ほかのプロジェクトには触れない
//! - 削除は戻せない。止まったコンテナの記録・ログ・rootfs（コンテナ内の書き込み）が消える。止める手前で終わる指定は無い
//! - 未実装: ネットワークの削除（#5908。`docs/design/stack-down-wiring.md`）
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
    use std::collections::BTreeMap;
    use std::ffi::{OsStr, OsString};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use fandhe_container_core::state_store::FileStateStore;
    use fandhe_container_core::traits::{ContainerState, ErrorCode, StateRecord};
    use fandhe_container_stack::cli::down::{
        DownError, DownFailure, DownStepReport, ServiceStopper, StopError, StopOutcome, down,
    };
    use fandhe_container_stack::cli::up::{ProjectName, ServiceContainerId};
    use fandhe_container_stack::depends_on::{DependsOnError, plan_startup};
    use fandhe_container_stack::schema::Service;

    use super::super::args::parse_stop_timeout;
    use super::super::image_refs::STOP_TIMEOUT_ANNOTATION;
    use super::super::image_unpack::UNPACK_DEADLINE;
    use super::super::stop_delete::DEFAULT_STOP_GRACE;
    use super::super::up::bundle::{EnvDirGuard, ProjectLock, bounded_io, rootfs_residue};
    use super::super::up::launcher::{ChildFailure, run_cli_child};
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

    /// 子の `delete` を待つ期限。
    ///
    /// 大半は rootfs の木の削除で、`delete` 自身は期限を持たない。同じ木を書く展開の期限と 30 秒（子の起動・記録の
    /// 削除）を足した、`up` の `create` の期限と同じ長さにする（REPAIR-5）。
    const DELETE_WAIT: Duration = UNPACK_DEADLINE.saturating_add(Duration::from_secs(30));

    /// 本番の [`ServiceStopper`] と、止まったコンテナの削除役。CLI 自身の `stop <id>`・`delete <id>` を子プロセスで
    /// 期限つきに呼ぶ。
    ///
    /// - 対象: `ServiceContainerId::derive` の ID だけ（サービス名の検証を含む。ほかのプロジェクトに届かない）
    /// - 期限: `stop` は記録の猶予（[`recorded_grace`]）+ `margin`、`delete` は `delete_wait`。過ぎた子は kill して
    ///   `TIMEOUT`（REPAIR-5）
    /// - 既に停止: 記録が無い。または `stop` が断った後の記録が動いていない（[`is_idle`]）
    /// - 失敗の `code`: 子の終了コードを ERR-2 の表で戻した名前
    struct ProductionServiceStopper {
        cli_exe: PathBuf,
        /// 子の CLI に前置きするグローバルオプション（`--root` 等）。
        global_args: Vec<OsString>,
        project: ProjectName,
        store: Arc<FileStateStore>,
        /// 開いた状態ストアの正規パス（bundle の置き場の根）。
        state_root: PathBuf,
        margin: Duration,
        delete_wait: Duration,
    }

    impl ProductionServiceStopper {
        fn read(&self, id: &ServiceContainerId) -> Result<Option<StateRecord>, StopError> {
            read_record(&self.store, id)
                .map_err(|f| StopError::new(f.code(), "container state could not be read"))
        }

        /// 子の `<verb> -- <id>` を `deadline` まで待つ。
        fn run(
            &self,
            verb: &str,
            id: &ServiceContainerId,
            deadline: Duration,
        ) -> Result<(), ChildFailure> {
            let argv = self
                .global_args
                .iter()
                .map(OsString::as_os_str)
                .chain([verb, "--", id.as_str()].map(OsStr::new));
            run_cli_child(&self.cli_exe, argv, deadline)
        }

        /// 止まったサービス 1 件のコンテナを削除する。`false` は消す記録が無かった。
        ///
        /// `delete` の `NOT_FOUND` は、記録の image root が無いときにも出る（記録は残る）。記録を読み直し、本当に無い
        /// ときだけ消えていた扱いにする。どちらの場合も、最後に rootfs の残りを確かめる（[`Self::refuse_residue`]）。
        fn remove(&self, service: &str) -> Result<bool, ErrorCode> {
            let id = ServiceContainerId::derive(&self.project, service)
                .map_err(|_| ErrorCode::InvalidArgument)?;
            let absent = || {
                self.read(&id)
                    .map(|record| record.is_none())
                    .map_err(|e| ErrorCode::from_name(e.code()).unwrap_or(ErrorCode::Internal))
            };
            let removed = if absent()? {
                false
            } else {
                match self.run("delete", &id, self.delete_wait) {
                    Ok(()) => true,
                    Err(f) if f.code == ErrorCode::NotFound && absent()? => false,
                    Err(f) => return Err(f.code),
                }
            };
            self.refuse_residue(&id)?;
            Ok(removed)
        }

        /// 記録が無いのに bundle の `rootfs/` が残っていれば `FAILED_PRECONDITION`（次の `up` が断る状態）。
        ///
        /// 子の `delete` は rootfs を消せなくても警告だけで 0 で終わる。中断された `create` の残りも同じ形（#5911）。
        fn refuse_residue(&self, id: &ServiceContainerId) -> Result<(), ErrorCode> {
            let (root, id) = (self.state_root.clone(), id.as_str().to_owned());
            match bounded_io(PREPARE_TIMEOUT, move || rootfs_residue(&root, &id)) {
                Ok(false) => Ok(()),
                Ok(true) => Err(ErrorCode::FailedPrecondition),
                Err(e) => Err(e.code()),
            }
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
            let deadline = recorded_grace(&record).saturating_add(self.margin);
            let Err(failure) = self.run("stop", &id, deadline) else {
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

    /// 全サービスを止めた後、止まったものを同じ順に 1 件ずつ削除する。戻り値は成功時の stdout。
    ///
    /// - 前提: プロジェクトの lock を保持している（`up` が `env/` を使っていない）
    /// - 途中で止まった `up` の `env/`（資格情報を含みうる）は、停止の成否によらず最初に消す。子の `delete` は lock を
    ///   取れず残すため（SEC-1）
    /// - どこで失敗しても残りを続ける。止められなかったサービスのコンテナは消さない（動いているかもしれない）
    /// - 削除を全件の停止の後に置くので、依存先を止め終える前に記録が欠けることはない
    fn tear_down(
        services: &BTreeMap<String, Service>,
        stopper: &mut ProductionServiceStopper,
    ) -> Result<String, CliExit> {
        for name in services.keys() {
            if let Ok(id) = ServiceContainerId::derive(&stopper.project, name) {
                EnvDirGuard::new(&stopper.state_root, id.as_str()).remove();
            }
        }
        let result = down(services, stopper);
        let (stopped, stop_failure): (&[DownStepReport], _) = match &result {
            Ok(report) => (report.steps(), None),
            Err(f) => (f.stopped(), Some(f)),
        };
        let mut table = String::from("SERVICE\tCONTAINER\tRESULT\n");
        let mut unremoved = Vec::new();
        for step in stopped {
            let service = step.service();
            let result = match stopper.remove(service) {
                Ok(true) => "removed",
                Ok(false) => "absent",
                Err(code) => {
                    unremoved.push((service.to_owned(), code));
                    continue;
                }
            };
            let id = ServiceContainerId::derive(&stopper.project, service)
                .map_or_else(|_| "-".to_owned(), |id| display_name(id.as_str()));
            table.push_str(&format!("{}\t{id}\t{result}\n", display_name(service)));
        }
        if stop_failure.is_none() && unremoved.is_empty() {
            return Ok(table);
        }
        Err(failure_exit(stop_failure, stopped.len(), &unremoved))
    }

    /// 停止と削除の失敗を構造化エラー 1 件へ写す（ERR-1・ERR-2）。
    ///
    /// - `code`: 停止 → 削除の順で先頭の失敗の `code`（子の終了コード由来）。未知の名前は `INTERNAL`
    /// - `message`: 失敗したサービス名（無害化・件数を制限）と、止められた件数。失敗の無い段の句は出さない
    fn failure_exit(
        stop: Option<&DownFailure>,
        stopped: usize,
        unremoved: &[(String, ErrorCode)],
    ) -> CliExit {
        let errors = stop.map_or(&[][..], DownFailure::errors);
        let code = match errors.first() {
            Some(DownError::Plan(e)) => return plan_exit(e),
            Some(DownError::Stop { source, .. }) => {
                ErrorCode::from_name(source.code()).unwrap_or(ErrorCode::Internal)
            }
            Some(_) => ErrorCode::Internal,
            None => unremoved.first().map_or(ErrorCode::Internal, |(_, c)| *c),
        };
        let failed: Vec<String> = errors
            .iter()
            .filter_map(|e| match e {
                DownError::Stop { service, .. } | DownError::Internal { service } => {
                    Some(service.clone())
                }
                _ => None,
            })
            .collect();
        let mut parts = Vec::new();
        if stop.is_some() {
            parts.push(format!(
                "failed to stop {} service(s): {}",
                failed.len(),
                join_names(&failed, ", ")
            ));
        }
        parts.push(format!("stopped {stopped} service(s)"));
        if !unremoved.is_empty() {
            let names: Vec<String> = unremoved.iter().map(|(name, _)| name.clone()).collect();
            parts.push(format!(
                "failed to remove {} container(s): {}",
                names.len(),
                join_names(&names, ", ")
            ));
        }
        err(code, parts.join("; "))
    }

    /// `down` の本体。成功の表は `stdout`（`commands::run` の期限つきの書き手）へ書く。
    ///
    /// 副作用の順序: 定義の読み込みと事前検査（サービス数の上限・全サービス名がコンテナ ID になること・計画。
    /// 拒否は副作用なし）→ 状態ストアを開く → プロジェクトの排他 → 残った `env/` の削除 → 停止 → コンテナの削除。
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
        // 並行する `up` と排他する（作りかけのサービスを取りこぼさない）。削除の終わりまで保持する。
        let (lock_root, lock_project) = (state_root.clone(), project.as_str().to_owned());
        let _project_lock = match bounded_io(PREPARE_TIMEOUT, move || {
            ProjectLock::acquire(&lock_root, &lock_project)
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
            state_root,
            margin: STOP_WAIT_MARGIN,
            delete_wait: DELETE_WAIT,
        };
        match tear_down(&toml.services, &mut stopper) {
            Ok(table) => write_success(stdout, &table),
            Err(e) => e,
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
                let state_root = dir.join("state");
                let root = StateRoot::from_override(state_root.clone()).expect("root");
                let stopper = ProductionServiceStopper {
                    cli_exe: PathBuf::from("/bin/sh"),
                    global_args: vec![script.into_os_string(), "--root".into(), "/r".into()],
                    project: ProjectName::new("shop").expect("project"),
                    store: Arc::new(FileStateStore::open(root).expect("open")),
                    state_root,
                    margin,
                    delete_wait: LONG,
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

            fn down(&mut self) -> Result<String, CliExit> {
                let stack = parse_compose_toml(TOML).expect("toml");
                tear_down(&stack.services, &mut self.stopper)
            }

            /// 失敗する `down` の `code` と `message`。
            fn down_err(&mut self) -> (ErrorCode, String) {
                match self.down() {
                    Err(CliExit::Error(e)) => (e.code(), e.message().to_owned()),
                    _ => panic!("structured error expected"),
                }
            }

            /// 途中で止まった `up` が残した `env/` を作り、そのパスを返す。
            fn leftover_env(&self, id: &str) -> PathBuf {
                let env = self
                    .scratch
                    .0
                    .join("state/.stack/bundles")
                    .join(id)
                    .join("env");
                std::fs::create_dir_all(&env).expect("env");
                std::fs::write(env.join("0.env"), "TOKEN=dummy\n").expect("0.env");
                env
            }
        }

        const LONG: Duration = Duration::from_secs(20);

        /// STACK-8・SUP-9・#5901・#5908: 依存元から順に全件を `stop` した後、同じ順に `delete` する。渡すのは
        /// `<project>.<service>` だけ（`--signal`・`--timeout` を渡さないので、サービスごとの記録が効く）。
        #[test]
        fn stack8_sup9_5908_all_stops_precede_deletes_in_the_same_order() {
            let mut f = Fixture::new("order", "", LONG);
            f.record("web", Recorded::Running, Some("3"));
            f.record("db", Recorded::Running, None);
            assert_eq!(
                f.down().ok().as_deref(),
                Some("SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tremoved\ndb\tshop.db\tremoved\n")
            );
            assert_eq!(
                f.calls(),
                [
                    "--root /r stop -- shop.web",
                    "--root /r stop -- shop.db",
                    "--root /r delete -- shop.web",
                    "--root /r delete -- shop.db"
                ]
            );
        }

        /// STACK-8・#5901・#5908: 記録の無いサービスは子を呼ばず `absent`。`delete` が `NOT_FOUND`（3）で断ったときは、
        /// 記録が消えていれば（並行する `delete` が先に消した）`absent`、残っていれば（記録の image root が無い）失敗。
        #[test]
        fn stack8_5908_missing_record_is_absent() {
            let mut f = Fixture::new("absent", "", LONG);
            f.record("db", Recorded::Unstarted, None);
            let table = "SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tabsent\ndb\tshop.db\tremoved\n";
            assert_eq!(f.down().ok().as_deref(), Some(table));
            assert_eq!(
                f.calls(),
                ["--root /r stop -- shop.db", "--root /r delete -- shop.db"]
            );

            let refused = "case \"$*\" in *\"delete -- shop.web\") exit 3;; esac";
            let mut f = Fixture::new("kept", refused, LONG);
            f.record("web", Recorded::Running, None);
            f.record("db", Recorded::Running, None);
            assert_eq!(
                f.down_err(),
                (
                    ErrorCode::NotFound,
                    "stopped 2 service(s); failed to remove 1 container(s): web".to_owned()
                )
            );
            let raced = "case \"$*\" in *\"delete -- shop.web\") \
                         rm -r \"${0%/*}/state/shop.web\"; exit 3;; esac";
            let mut f = Fixture::new("raced", raced, LONG);
            f.record("web", Recorded::Running, None);
            f.record("db", Recorded::Running, None);
            assert_eq!(f.down().ok().as_deref(), Some(table));
        }

        /// STACK-8・OCI-7・ERR-2・#5908・#5911: 子の `delete` が 0 で終わっても（記録が初めから無くても）、bundle の
        /// `rootfs/` が残っていれば `FAILED_PRECONDITION` で失敗し、残りのサービスは続ける。無くなれば成功する。
        #[test]
        fn stack8_oci7_5911_leftover_rootfs_is_a_failure() {
            for (tag, recorded) in [("residue", true), ("residue-norecord", false)] {
                let mut f = Fixture::new(tag, "", LONG);
                if recorded {
                    f.record("web", Recorded::Running, None);
                }
                f.record("db", Recorded::Running, None);
                let rootfs = f.scratch.0.join("state/.stack/bundles/shop.web/rootfs");
                std::fs::create_dir_all(&rootfs).expect("rootfs");
                assert_eq!(
                    f.down_err(),
                    (
                        ErrorCode::FailedPrecondition,
                        "stopped 2 service(s); failed to remove 1 container(s): web".to_owned()
                    ),
                    "{tag}"
                );
                assert_eq!(
                    f.calls().last().map(String::as_str),
                    Some("--root /r delete -- shop.db"),
                    "{tag}"
                );
                std::fs::remove_dir(&rootfs).expect("remove rootfs");
                assert!(f.down().is_ok(), "{tag}");
            }
        }

        /// STACK-8・ERR-2・#5901・#5908: `stop` が `FAILED_PRECONDITION`（5）で断っても、記録が動いていなければ
        /// 止まっている扱いで削除へ進む。動いている記録では失敗のままにし、削除しない。
        #[test]
        fn stack8_err2_5908_refused_stop_proceeds_to_delete_only_when_idle() {
            let behavior = "case \"$*\" in *\" stop \"*) exit 5;; esac";
            for (tag, web, db) in [
                ("idle1", Recorded::Unstarted, Recorded::Stopped),
                ("idle2", Recorded::Stopped, Recorded::Unstarted),
            ] {
                let mut f = Fixture::new(tag, behavior, LONG);
                f.record("web", web, None);
                f.record("db", db, None);
                assert_eq!(
                    f.down().ok().as_deref(),
                    Some(
                        "SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tremoved\ndb\tshop.db\tremoved\n"
                    )
                );
                assert_eq!(f.calls().len(), 4);
            }

            let mut f = Fixture::new("busy", behavior, LONG);
            f.record("web", Recorded::Running, None);
            f.record("db", Recorded::Stopped, None);
            assert_eq!(
                f.down_err(),
                (
                    ErrorCode::FailedPrecondition,
                    "failed to stop 1 service(s): web; stopped 1 service(s)".to_owned()
                )
            );
            assert_eq!(
                f.calls(),
                [
                    "--root /r stop -- shop.web",
                    "--root /r stop -- shop.db",
                    "--root /r delete -- shop.db"
                ]
            );
        }

        /// STACK-8・ERR-1・ERR-2・#5901・#5908: 1 件の失敗で残りを止めない。`code` は停止 → 削除の順で先頭の失敗の
        /// 子の終了コードに対応する。止められなかったサービスは削除しない。
        #[test]
        fn stack8_err1_5908_failures_keep_going_and_report_the_first_code() {
            let stops = ["--root /r stop -- shop.web", "--root /r stop -- shop.db"];
            let (del_web, del_db) = (
                "--root /r delete -- shop.web",
                "--root /r delete -- shop.db",
            );
            for (tag, behavior, code, message, deletes) in [
                (
                    "stop",
                    "case \"$*\" in *\"stop -- shop.web\") exit 9;; esac",
                    ErrorCode::Unavailable,
                    "failed to stop 1 service(s): web; stopped 1 service(s)",
                    vec![del_db],
                ),
                (
                    "delete",
                    "case \"$*\" in *\"delete -- shop.web\") exit 9;; esac",
                    ErrorCode::Unavailable,
                    "stopped 2 service(s); failed to remove 1 container(s): web",
                    vec![del_web, del_db],
                ),
                (
                    "deletes",
                    "case \"$*\" in *\"delete -- shop.web\") exit 9;; *\" delete \"*) exit 10;; esac",
                    ErrorCode::Unavailable,
                    "stopped 2 service(s); failed to remove 2 container(s): web, db",
                    vec![del_web, del_db],
                ),
                (
                    "both",
                    "case \"$*\" in *\"stop -- shop.db\") exit 9;; *\" delete \"*) exit 10;; esac",
                    ErrorCode::Unavailable,
                    "failed to stop 1 service(s): db; stopped 1 service(s); \
                     failed to remove 1 container(s): web",
                    vec![del_web],
                ),
            ] {
                let mut f = Fixture::new(tag, behavior, LONG);
                f.record("web", Recorded::Running, None);
                f.record("db", Recorded::Running, None);
                assert_eq!(f.down_err(), (code, message.to_owned()), "{tag}");
                assert_eq!(f.calls(), [&stops[..], &deletes[..]].concat(), "{tag}");
            }
        }

        /// STACK-8・SEC-1・#5908: 途中で止まった `up` の `env/`（資格情報を含みうる）は、最初に消す。記録の無い
        /// サービスと止められなかったサービスの分も消す。定義に無い ID・ほかのプロジェクトの分は触らない。
        #[test]
        fn stack8_sec1_5908_leftover_env_is_removed_before_any_child() {
            let dir_check = "[ -e \"${0%/*}/state/.stack/bundles/shop.web/env\" ] && exit 9";
            let mut f = Fixture::new("env", dir_check, LONG);
            f.record("web", Recorded::Stopped, None);
            let [web, db, extra, other] =
                ["shop.web", "shop.db", "shop.extra", "shop2.web"].map(|id| f.leftover_env(id));
            assert_eq!(
                f.down().ok().as_deref(),
                Some("SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tremoved\ndb\tshop.db\tabsent\n")
            );
            assert_eq!((web.exists(), db.exists()), (false, false));
            assert!(web.parent().is_some_and(std::path::Path::exists));
            assert!(extra.join("0.env").exists() && other.join("0.env").exists());

            let mut f = Fixture::new("envbusy", "exit 5", LONG);
            f.record("web", Recorded::Running, None);
            let web = f.leftover_env("shop.web");
            assert_eq!(f.down_err().0, ErrorCode::FailedPrecondition);
            assert!(!web.exists());
        }

        /// REPAIR-5・SUP-9・#5901・#5908: `stop` の待ちの期限は「記録の猶予 + 余裕」、`delete` は `delete_wait`。
        /// 過ぎた子は kill して `TIMEOUT`。
        #[test]
        fn repair5_sup9_5908_child_deadlines_are_bounded() {
            let mut f = Fixture::new("deadline", "exec sleep 30", Duration::from_millis(200));
            f.record("web", Recorded::Running, Some("1"));
            let started = Instant::now();
            assert_eq!(f.down_err().0, ErrorCode::Timeout);
            let waited = started.elapsed();
            assert!(
                waited >= Duration::from_millis(1200) && waited < Duration::from_secs(15),
                "{waited:?}"
            );

            let grace = |service: &str| {
                let id = ServiceContainerId::derive(&f.stopper.project, service).expect("id");
                recorded_grace(&f.stopper.read(&id).expect("read").expect("record"))
            };
            f.record("db", Recorded::Running, None);
            assert_eq!(grace("web"), Duration::from_secs(1));
            assert_eq!(grace("db"), Duration::from_secs(10));

            let behavior = "case \"$*\" in *\" delete \"*) exec sleep 30;; esac";
            let mut f = Fixture::new("deldeadline", behavior, LONG);
            f.stopper.delete_wait = Duration::from_millis(200);
            f.record("web", Recorded::Running, None);
            let started = Instant::now();
            assert_eq!(
                f.down_err(),
                (
                    ErrorCode::Timeout,
                    "stopped 2 service(s); failed to remove 1 container(s): web".to_owned()
                )
            );
            assert!(started.elapsed() < Duration::from_secs(15));

            assert_eq!(STOP_WAIT_MARGIN, Duration::from_secs(120));
            assert_eq!(DELETE_WAIT, Duration::from_secs(630));
        }

        /// STACK-8・ERR-1・#5901: 計画できない定義は `INVALID_ARGUMENT`（2）で、子を呼ばない。
        #[test]
        fn stack8_err1_5901_plan_failure_is_invalid_argument() {
            let toml = "[services.a]\nimage = \"i\"\n[services.a.depends_on]\nb = \"started\"\n\n\
                        [services.b]\nimage = \"i\"\n[services.b.depends_on]\na = \"started\"\n";
            let stack = parse_compose_toml(toml).expect("toml");
            let mut f = Fixture::new("cycle", "", LONG);
            let Err(CliExit::Error(e)) = tear_down(&stack.services, &mut f.stopper) else {
                panic!("structured error expected");
            };
            assert_eq!(e.code(), ErrorCode::InvalidArgument);
            assert!(e.message().contains("a -> b -> a"), "{}", e.message());
            assert_eq!(f.calls(), Vec::<String>::new());
        }
    }
}

//! `down`: プロジェクト定義の全サービスを依存の逆順に止め、コンテナとネットワークを削除する
//! （STACK-8・SUP-9・CLI-1・NET-6・#5901・#5908）。
//!
//! `commands::run` が `down --file <toml> [--project-name <n>] [--volumes]` を解析して [`run_down`] を呼ぶ。止める順と
//! 部分失敗の扱いは stack の `down`（`fandhe_container_stack::cli::down`）、1 件の停止と削除は CLI 自身の `stop <id>`・
//! `delete <id>` の子プロセス。
//!
//! - `stop` に `--signal`・`--timeout` を渡さない。create の記録（サービスごとの `stop_signal`・`stop_timeout`）が効く
//! - 対象は定義の全サービス。ID は `up` と同じ導出（`<project>.<service>`）で、ほかのプロジェクトには触れない
//! - 削除は戻せない。止まったコンテナの記録・ログ・rootfs（コンテナ内の書き込み）が消える。止める手前で終わる指定は無い
//! - named volume は中身ごと残し、コンテナへの attach の記録だけを外す（CRI-7）。定義から消したサービスの分も、
//!   コンテナがもう無いと確かめられれば外す（#5932）。`--volumes` を付けたときだけ、
//!   サービスが使うボリュームを最後に `volume rm <名前>` の子プロセスで消す（戻せない。使用中のものは消えない。#5921）
//! - ネットワークは、サービスが参照する `external` でない定義だけを最後に消す。使用中なら残して成功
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
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::{OsStr, OsString};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use fandhe_container_core::observability::OpRecorder;
    use fandhe_container_core::state_store::FileStateStore;
    use fandhe_container_core::traits::{ContainerState, ErrorCode, StateRecord, VolumeName};
    use fandhe_container_core::volume_store::{
        VOLUME_LOCK_TIMEOUT, VOLUME_REMOVE_TIMEOUT, VolumeRoot,
    };
    use fandhe_container_stack::cli::down::{
        DownError, DownFailure, DownStepReport, ServiceStopper, StopError, StopOutcome, down,
    };
    use fandhe_container_stack::cli::up::{ProjectName, ServiceContainerId};
    use fandhe_container_stack::depends_on::{DependsOnError, plan_startup};
    use fandhe_container_stack::schema::{ComposeToml, Service};

    use super::super::args::parse_stop_timeout;
    use super::super::create_start::{OP_LOG_ENV, export_ops};
    use super::super::image_refs::STOP_TIMEOUT_ANNOTATION;
    use super::super::image_unpack::UNPACK_DEADLINE;
    use super::super::install_privilege::resolve_install_privilege;
    use super::super::stop_delete::{DEFAULT_STOP_GRACE, warn_up_env_removal, warn_volume_detach};
    use super::super::up::bundle::{
        EnvDirGuard, ProjectLock, bounded_io, env_dirs_in_foreign_use, rootfs_residue,
    };
    use super::super::up::launcher::{ChildFailure, run_cli_child};
    use super::super::up::observe::read_record;
    use super::super::up::provision::ProductionNetworkProvisioner;
    use super::super::up::run::{
        LoadedProject, PREPARE_TIMEOUT, check_service_count, child_globals, display_name, err,
        join_names, load_project, open_state, plan_failure_message, write_success,
    };
    use super::super::up::volumes::{attached_containers, detach, detach_owned, plan};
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

    /// 子の `volume rm` を待つ期限。
    ///
    /// `volume rm` 自身の上限（ロックの待ち + 中身の削除）に、子の起動と状態ストアを開く待ちの 60 秒を足す（REPAIR-5）。
    const VOLUME_REMOVE_WAIT: Duration = VOLUME_LOCK_TIMEOUT
        .saturating_add(VOLUME_REMOVE_TIMEOUT)
        .saturating_add(Duration::from_secs(60));

    /// 本番の [`ServiceStopper`] と、止まったコンテナの削除役。CLI 自身の `stop <id>`・`delete <id>` を子プロセスで
    /// 期限つきに呼ぶ。
    ///
    /// - 対象: `ServiceContainerId::derive` の ID だけ（サービス名の検証を含む。ほかのプロジェクトに届かない）
    /// - 期限: `stop` は記録の猶予（[`recorded_grace`]）+ `margin`、`delete` は `delete_wait`、`volume rm` は
    ///   `volume_wait`。過ぎた子は kill して `TIMEOUT`（REPAIR-5）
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
        volume_wait: Duration,
        /// named volume の管理ルート。決められないとき、または応答が期限を過ぎた後は、その `code`。
        volume_root: Result<VolumeRoot, ErrorCode>,
        /// named volume の操作の計測（REPAIR-4）。
        recorder: Arc<OpRecorder>,
    }

    impl ProductionServiceStopper {
        fn read(&self, id: &ServiceContainerId) -> Result<Option<StateRecord>, StopError> {
            read_record(&self.store, id)
                .map_err(|f| StopError::new(f.code(), "container state could not be read"))
        }

        /// `id` の状態の記録が無いか。読めなければその `code`（無いとは言わない）。
        fn absent(&self, id: &ServiceContainerId) -> Result<bool, ErrorCode> {
            self.read(id)
                .map(|record| record.is_none())
                .map_err(|e| ErrorCode::from_name(e.code()).unwrap_or(ErrorCode::Internal))
        }

        /// 子の `<verb> -- <id>` を `deadline` まで待つ。
        fn run(
            &self,
            verb: &str,
            id: &ServiceContainerId,
            deadline: Duration,
        ) -> Result<(), ChildFailure> {
            self.run_args(&[verb, "--", id.as_str()], deadline)
        }

        /// 子の CLI を、グローバルオプションに `args` を続けて `deadline` まで待つ。
        fn run_args(&self, args: &[&str], deadline: Duration) -> Result<(), ChildFailure> {
            let argv = self
                .global_args
                .iter()
                .map(OsString::as_os_str)
                .chain(args.iter().map(OsStr::new));
            run_cli_child(&self.cli_exe, argv, deadline)
        }

        /// named volume 1 件を中身ごと消す（`--volumes`。戻せない）。`false` は無かった。
        ///
        /// - 使用中の判定と消し方は子の `volume rm` のもの。attach の記録が残るボリュームは `FAILED_PRECONDITION` で残る
        /// - 無いボリュームでは子を呼ばない（子の `NOT_FOUND` の行を stderr に出さない）
        /// - 期限切れの後は、残りのボリュームを待たずに `TIMEOUT` で断る（REPAIR-5）
        fn remove_volume(&mut self, name: &str) -> Result<bool, ErrorCode> {
            let root = self.volume_root.clone()?;
            let entry = VolumeName::new(name).map(|n| root.path().join(n.as_str()));
            let entry = entry.map_err(|e| e.code())?;
            let absent = bounded_io(PREPARE_TIMEOUT, move || {
                Ok(
                    matches!(entry.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
                )
            });
            let removed = absent.map_err(|e| e.code()).and_then(|absent| {
                if absent {
                    return Ok(false);
                }
                match self.run_args(&["volume", "rm", "--", name], self.volume_wait) {
                    Ok(()) => Ok(true),
                    Err(f) if f.code == ErrorCode::NotFound => Ok(false),
                    Err(f) => Err(f.code),
                }
            });
            if removed == Err(ErrorCode::Timeout) {
                self.volume_root = Err(ErrorCode::Timeout);
            }
            removed
        }

        /// 止まったサービス 1 件のコンテナを削除する。`false` は消す記録が無かった。
        ///
        /// `delete` の `NOT_FOUND` は、記録の image root が無いときにも出る（記録は残る）。記録を読み直し、本当に無い
        /// ときだけ消えていた扱いにする。どちらの場合も、最後に rootfs の残りを確かめ（[`Self::refuse_residue`]）、named volume の
        /// attach の記録を外す（ボリュームは残す。CRI-7）。
        fn remove(&mut self, service: &str, spec: Option<&Service>) -> Result<bool, ErrorCode> {
            let id = ServiceContainerId::derive(&self.project, service)
                .map_err(|_| ErrorCode::InvalidArgument)?;
            let removed = if self.absent(&id)? {
                false
            } else {
                match self.run("delete", &id, self.delete_wait) {
                    Ok(()) => true,
                    Err(f) if f.code == ErrorCode::NotFound && self.absent(&id)? => false,
                    Err(f) => return Err(f.code),
                }
            };
            self.refuse_residue(&id)?;
            // ボリュームを使わない定義では、管理ルートを開けないだけで `down` を失敗にしない。
            match self.detach(&id) {
                Err(code) if spec.is_some_and(|s| !s.volumes.is_empty()) => Err(code),
                _ => Ok(removed),
            }
        }

        /// `id` の attach の記録を外す（ボリュームは残す）。前提: `id` の状態の記録が無い。
        ///
        /// 別のホストの記録か、確かめられない記録で断られたときは、理由を警告で知らせる（結果の表と `message` には出ない。#5966）。
        fn detach(&mut self, id: &ServiceContainerId) -> Result<(), ErrorCode> {
            let root = self.volume_root.clone()?;
            let detached = detach(root, &self.store, id, &self.recorder).map_err(|e| {
                if e.code() == ErrorCode::FailedPrecondition {
                    let message = format!("{}: {}", e.message(), display_name(id.as_str()));
                    warn_volume_detach(e.code(), &message);
                }
                e.code()
            });
            self.note_volume_timeout(detached)
        }

        /// 期限切れなら、応答しない管理ルートを残りの件数だけ待たないよう、以後の操作を断る（REPAIR-5）。
        fn note_volume_timeout<T>(&mut self, result: Result<T, ErrorCode>) -> Result<T, ErrorCode> {
            if matches!(result, Err(ErrorCode::Timeout)) {
                self.volume_root = Err(ErrorCode::Timeout);
            }
            result
        }

        /// 定義に無いサービスのコンテナ（`<project>.<名前>`）が残した attach の記録を外す（CRI-7・STACK-8・SEC-1・#5932）。
        ///
        /// - 前提: プロジェクトの lock を保持している（`up` が attach と `create` の間にいない）
        /// - 外すのは、状態の記録も bundle の `rootfs/` も無く、今の状態ルートで付けた記録だと確かめられた ID だけ。定義にあるサービスは
        ///   [`Self::remove`] の判定に任せる
        /// - 一覧を読めない・確かめられない・外せないときは、残して警告を 1 行出し、`down` の結果は変えない。置き場が
        ///   無ければ黙って何もしない。一覧の上限（core の `MAX_ATTACHED_CONTAINERS`）を超えたら 1 件も外さない
        fn detach_undefined(&mut self, toml: &ComposeToml) {
            let listed = self.volume_root.clone().and_then(|root| {
                attached_containers(root, &self.store, &self.recorder).map_err(|e| e.code())
            });
            let ids = match self.note_volume_timeout(listed) {
                Ok(ids) => ids,
                Err(code) => {
                    // 置き場のパスを決められない（`HOME` が無いなど）だけなら、ボリュームも作れないので黙る。
                    if self.volume_root.is_ok() || code == ErrorCode::Timeout {
                        warn_volume_detach(code, "volume attachments could not be checked");
                    }
                    return;
                }
            };
            let prefix = format!("{}.", self.project.as_str());
            let undefined: BTreeSet<&str> = ids
                .iter()
                .filter_map(|id| id.as_str().strip_prefix(&prefix))
                .filter(|service| !toml.services.contains_key(*service))
                .collect();
            let (mut kept, mut first) = (Vec::new(), None);
            for service in undefined {
                let id = match ServiceContainerId::derive(&self.project, service) {
                    Ok(id) if id.as_str().strip_prefix(&prefix) == Some(service) => id,
                    _ => continue,
                };
                if let Err(code) = self.detach_if_gone(&id) {
                    kept.push(id.as_str().to_owned());
                    first.get_or_insert(code);
                    if code == ErrorCode::Timeout {
                        break;
                    }
                }
            }
            if let Some(code) = first {
                let kept = join_names(&kept, ", ");
                let message = format!(
                    "volume attachments of containers outside the project file were kept: {kept}; \
                     if nothing uses them, add the services back to the project file and run down"
                );
                warn_volume_detach(code, &message);
            }
        }

        /// 状態の記録があれば何もしない。記録も `rootfs/` も無ければ、今の状態ルートで付けた attach の記録を外す。
        fn detach_if_gone(&mut self, id: &ServiceContainerId) -> Result<(), ErrorCode> {
            if !self.absent(id)? {
                return Ok(());
            }
            self.refuse_residue(id)?;
            let root = self.volume_root.clone()?;
            let detached = detach_owned(root, &self.store, id, &self.recorder);
            self.note_volume_timeout(detached.map_err(|e| e.code()))
        }

        /// 記録が無いのに bundle の `rootfs/` か共有の rootfs の層が残っていれば `FAILED_PRECONDITION`（消し切れていないのに成功と言わない）。
        ///
        /// 子の `delete` は rootfs を消せなくても警告だけで 0 で終わる。中断された `create` の残りも同じ形。`down` は
        /// 消さない。`rootfs/` は次の `up --unpack` の `create` が、孤児と確かめたときだけ回収する（OCI-7・#5911）。
        fn refuse_residue(&self, id: &ServiceContainerId) -> Result<(), ErrorCode> {
            let (root, id) = (self.state_root.clone(), id.as_str().to_owned());
            match bounded_io(PREPARE_TIMEOUT, move || rootfs_residue(&root, &id)) {
                Ok(false) => Ok(()),
                Ok(true) => Err(ErrorCode::FailedPrecondition),
                Err(e) => Err(e.code()),
            }
        }

        /// 定義の全サービスの bundle の `env/` を消す（SEC-1・STACK-8）。失敗は警告だけで、`down` の結果は変えない。
        ///
        /// 別の ID の記録が使っていると確かめられた bundle の分は残し、`ALREADY_EXISTS` の警告を出す（手の
        /// `create --bundle` のものを消さない。#5949）。期限切れを含め、確かめられなければ資格情報を残さないよう消す。
        fn remove_env_dirs(&self, toml: &ComposeToml) {
            let ids: Vec<String> = toml
                .services
                .keys()
                .filter_map(|name| ServiceContainerId::derive(&self.project, name).ok())
                .map(|id| id.as_str().to_owned())
                .collect();
            let (store, root, scanned) = (
                Arc::clone(&self.store),
                self.state_root.clone(),
                ids.clone(),
            );
            let foreign = bounded_io(PREPARE_TIMEOUT, move || {
                Ok(env_dirs_in_foreign_use(&*store, &root, &scanned))
            })
            .unwrap_or_default();
            for id in &ids {
                if foreign.contains(id) {
                    warn_up_env_removal(ErrorCode::AlreadyExists);
                } else {
                    EnvDirGuard::new(&self.state_root, id).remove();
                }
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

    /// 全サービスを止めた後、止まったものを同じ順に 1 件ずつ削除し、ネットワーク、`volumes` の順に消す。戻り値は成功時の
    /// stdout。
    ///
    /// - `volumes`: 消す named volume の実体名（`--volumes` が無ければ空）
    /// - 前提: プロジェクトの lock を保持している（`up` が `env/` を使っていない）
    /// - 途中で止まった `up` の `env/`（資格情報を含みうる）は、停止の成否によらず最初に消す
    ///   （[`ProductionServiceStopper::remove_env_dirs`]）。子の `delete` は lock を取れず残すため（SEC-1）
    /// - どこで失敗しても残りを続ける。止められなかったサービスのコンテナは消さない（動いているかもしれない）
    /// - 定義に無いサービスの attach の記録は、ボリュームを消す前に外す（[`ProductionServiceStopper::detach_undefined`]）
    /// - 削除を全件の停止の後に置くので、依存先を止め終える前に記録が欠けることはない
    fn tear_down(
        toml: &ComposeToml,
        global: &GlobalArgs,
        stopper: &mut ProductionServiceStopper,
        volumes: &[String],
    ) -> Result<String, CliExit> {
        stopper.remove_env_dirs(toml);
        let result = down(&toml.services, stopper);
        let (stopped, stop_failure): (&[DownStepReport], _) = match &result {
            Ok(report) => (report.steps(), None),
            Err(f) => (f.stopped(), Some(f)),
        };
        let mut table = String::from("SERVICE\tCONTAINER\tRESULT\n");
        let mut unremoved = Vec::new();
        for step in stopped {
            let service = step.service();
            let result = match stopper.remove(service, toml.services.get(service)) {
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
        stopper.detach_undefined(toml);
        let mut kept_networks = Vec::new();
        let targets = network_targets(toml);
        if !targets.is_empty() {
            table.push_str("\nNETWORK\tRESULT\n");
        }
        let networks = ProductionNetworkProvisioner::new(global, resolve_install_privilege);
        for (name, result) in networks.remove_all(&targets) {
            match result {
                Ok(result) => table.push_str(&format!("{}\t{result}\n", display_name(&name))),
                Err(code) => kept_networks.push((name, code)),
            }
        }
        let mut kept_volumes = Vec::new();
        if !volumes.is_empty() {
            table.push_str("\nVOLUME\tRESULT\n");
        }
        for name in volumes {
            match stopper.remove_volume(name) {
                Ok(true) => table.push_str(&format!("{}\tremoved\n", display_name(name))),
                Ok(false) => table.push_str(&format!("{}\tabsent\n", display_name(name))),
                Err(code) => kept_volumes.push((name.clone(), code)),
            }
        }
        let removals = [
            ("container", &unremoved[..]),
            ("network", &kept_networks[..]),
            ("volume", &kept_volumes[..]),
        ];
        if stop_failure.is_none() && removals.iter().all(|(_, failures)| failures.is_empty()) {
            return Ok(table);
        }
        Err(failure_exit(stop_failure, stopped.len(), &removals))
    }

    /// 後始末の対象のネットワーク（名前 → `external = true` か）。`[networks]` に定義があり、サービスが参照するもの。
    ///
    /// `up` の `plan_networks` は使わない。起動しない profile のサービスの不備でも失敗し、後始末が止まるため。
    fn network_targets(toml: &ComposeToml) -> BTreeMap<String, bool> {
        toml.services
            .values()
            .flat_map(|service| &service.networks)
            .filter_map(|name| {
                let def = toml.networks.get(name)?;
                Some((name.clone(), def.external.unwrap_or(false)))
            })
            .collect()
    }

    /// 停止と削除の失敗を構造化エラー 1 件へ写す（ERR-1・ERR-2）。
    ///
    /// - `removals`: 削除の段ごとの（種類の名前・失敗した名前と `code`）。段の順に並べる
    /// - `code`: 停止 → `removals` の順で先頭の失敗の `code`。未知の名前は `INTERNAL`
    /// - `message`: 失敗したサービス名（無害化・件数を制限）と、止められた件数。失敗の無い段の句は出さない
    fn failure_exit(
        stop: Option<&DownFailure>,
        stopped: usize,
        removals: &[(&str, &[(String, ErrorCode)])],
    ) -> CliExit {
        let errors = stop.map_or(&[][..], DownFailure::errors);
        let code = match errors.first() {
            Some(DownError::Plan(e)) => return plan_exit(e),
            Some(DownError::Stop { source, .. }) => {
                ErrorCode::from_name(source.code()).unwrap_or(ErrorCode::Internal)
            }
            Some(_) => ErrorCode::Internal,
            None => removals
                .iter()
                .flat_map(|(_, failures)| failures.iter())
                .next()
                .map_or(ErrorCode::Internal, |(_, c)| *c),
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
        for (kind, failures) in removals {
            if failures.is_empty() {
                continue;
            }
            let names: Vec<String> = failures.iter().map(|(name, _)| name.clone()).collect();
            parts.push(format!(
                "failed to remove {} {kind}(s): {}",
                names.len(),
                join_names(&names, ", ")
            ));
        }
        err(code, parts.join("; "))
    }

    /// `down` の本体。成功の表は `stdout`（`commands::run` の期限つきの書き手）へ書く。
    ///
    /// 副作用の順序: 定義の読み込みと事前検査（サービス数の上限・全サービス名がコンテナ ID になること・計画・
    /// `--volumes` なら `up` と同じボリュームの計画。拒否は副作用なし）→ 状態ストアを開く → プロジェクトの排他 →
    /// 残った `env/` の削除 → 停止 → コンテナの削除 → 定義に無いサービスの attach の記録を外す → ネットワークの削除 →
    /// `--volumes` ならボリュームの削除。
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
        // 消すのは `up` が作る名前（`<project>.<名前>`）だけ。`up` が断る定義では、何も止めずに同じ理由で断る。
        let volumes: Vec<String> = if args.volumes {
            match plan(&project, &toml.services, &toml.volumes) {
                Ok(plan) => plan.required().map(str::to_owned).collect(),
                Err(e) => return CliExit::Error(e),
            }
        } else {
            Vec::new()
        };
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
            volume_wait: VOLUME_REMOVE_WAIT,
            volume_root: VolumeRoot::resolve_default().map_err(|e| e.code()),
            recorder: Arc::default(),
        };
        let result = tear_down(&toml, global, &mut stopper, &volumes);
        export_ops(&stopper.recorder, std::env::var_os(OP_LOG_ENV).as_deref());
        match result {
            Ok(table) => write_success(stdout, &table),
            Err(e) => e,
        }
    }

    #[cfg(test)]
    mod tests {
        use std::time::Instant;

        use fandhe_container_core::observability::OpName;
        use fandhe_container_core::state_store::StateRoot;
        use fandhe_container_core::traits::{
            AccessMode, Annotations, ContainerId, ContainerStatus, CreateStateRequest, GuestPath,
            StateStore as _, UpdateStateRequest, VolumeAttachRequest, VolumeCreateRequest,
            VolumeName, VolumeProvider as _, VolumeSource,
        };
        use fandhe_container_core::volume_store::FileVolumeStore;
        use fandhe_container_stack::toml_input::parse_compose_toml;
        use fandhe_container_supervisor::container_options::document::ContainerOptionsDocument;
        use fandhe_container_supervisor::container_options::store::{
            self as options_store, GENERATION_ANNOTATION,
        };

        use super::super::super::args::NetworkArgs;
        use super::super::super::install_privilege::InstallPrivilege;
        use super::super::super::network::run_network_with;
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
                    volume_wait: LONG,
                    volume_root: Ok(VolumeRoot::from_path(&dir.join("volumes")).expect("volumes")),
                    recorder: Arc::default(),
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
                self.down_with(&stack)
            }

            fn down_with(&mut self, stack: &ComposeToml) -> Result<String, CliExit> {
                self.down_volumes(stack, &[])
            }

            /// `--volumes` つきの `down`（`volumes` は消すボリュームの実体名）。
            fn down_volumes(
                &mut self,
                stack: &ComposeToml,
                volumes: &[&str],
            ) -> Result<String, CliExit> {
                let volumes: Vec<String> = volumes.iter().map(|v| (*v).to_owned()).collect();
                tear_down(stack, &self.global(), &mut self.stopper, &volumes)
            }

            fn global(&self) -> GlobalArgs {
                GlobalArgs {
                    root: Some(self.stopper.state_root.clone()),
                    ..GlobalArgs::default()
                }
            }

            /// `network <args>` を実行し、stdout を返す（`create` は `privilege` の種類の定義を作る）。
            fn network(&self, args: NetworkArgs, privilege: InstallPrivilege) -> String {
                let mut out = Vec::new();
                let exit = match privilege {
                    InstallPrivilege::Rootful => {
                        run_network_with(&self.global(), &args, &mut out, || {
                            Ok(InstallPrivilege::Rootful)
                        })
                    }
                    _ => run_network_with(&self.global(), &args, &mut out, || {
                        Ok(InstallPrivilege::Rootless)
                    }),
                };
                assert_eq!(exit.exit_code(), 0);
                String::from_utf8(out).expect("utf8")
            }

            /// ほかのプロジェクトのコンテナ `other.api` の記録。`network` があれば参照の文書も書く。無ければ文書の
            /// 欠けた記録になり、`network rm` は参照を確かめられない。
            fn other_project(&self, network: Option<&str>) {
                let id = ContainerId::new("other.api").expect("id");
                let entry = (GENERATION_ANNOTATION.to_owned(), "g1".to_owned());
                let status = ContainerStatus::created(id.clone(), None);
                let req = CreateStateRequest::new(status, self.scratch.0.join("bundle-other"))
                    .expect("req")
                    .with_annotations(Annotations::new([entry]).expect("annotations"));
                self.stopper.store.create(&req).expect("create");
                let Some(network) = network else { return };
                let pasta =
                    "20260120 2049 131074 1234567 1760000000 123456789 -5 0 0 755\n/usr/bin/pasta";
                let doc = ContainerOptionsDocument::default()
                    .with_network(Some(network.to_owned()), vec![], vec![])
                    .and_then(|d| d.with_pasta(Some(pasta.to_owned())))
                    .and_then(|d| d.with_generation("g1".to_owned()))
                    .expect("doc");
                options_store::write_new(&self.stopper.state_root, &id, &doc).expect("write doc");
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
        #[cfg_attr(
            all(target_env = "musl", target_arch = "x86_64"),
            ignore = "sys: Unsupported"
        )]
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
        #[cfg_attr(
            all(target_env = "musl", target_arch = "x86_64"),
            ignore = "sys: Unsupported"
        )]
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
        #[cfg_attr(
            all(target_env = "musl", target_arch = "x86_64"),
            ignore = "sys: Unsupported"
        )]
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

        /// STACK-8・CRI-7・REPAIR-4・#4950: 削除の後に attach の記録だけを外し、ボリュームの中身は残す。外せないときは、
        /// ボリュームを使うサービスだけを失敗にする。どちらも計測に残る。
        #[test]
        fn stack8_cri7_repair4_4950_detach_is_recorded_and_keeps_data() {
            use std::os::unix::fs::PermissionsExt as _;

            let mut f = Fixture::new("volumes", "", LONG);
            let root = f.stopper.volume_root.clone().expect("root");
            let store = FileVolumeStore::open(&root, f.stopper.store.as_ref(), Arc::default())
                .expect("store");
            let volume = VolumeName::new("shop.db").expect("volume");
            store
                .create(&VolumeCreateRequest::new(volume.clone()))
                .expect("create");
            store
                .attach(&VolumeAttachRequest::new(
                    ContainerId::new("shop.web").expect("id"),
                    VolumeSource::named(volume.clone()),
                    GuestPath::new("/data").expect("path"),
                    AccessMode::ReadWrite,
                ))
                .expect("attach");
            let kept = store.data_path(&volume).expect("data").join("kept");
            std::fs::write(&kept, "user data").expect("write");
            let attachments = || {
                std::fs::read_dir(root.path().join("shop.db/_attachments"))
                    .expect("attachments")
                    .count()
            };
            assert_eq!(attachments(), 1);

            let toml = format!("{TOML}volumes = [\"db:/data\"]\n[volumes.db]\n");
            let stack = parse_compose_toml(&toml).expect("toml");
            let table = "SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tabsent\ndb\tshop.db\tabsent\n";
            assert_eq!(f.down_with(&stack).ok().as_deref(), Some(table));
            assert_eq!(attachments(), 0);
            assert_eq!(std::fs::read(&kept).expect("kept"), b"user data");
            let ops = |f: &Fixture, name: &str| {
                let name = OpName::new(name).expect("op");
                let stats = f.stopper.recorder.snapshot_op(&name).expect("stats");
                (stats.success(), stats.failure())
            };
            assert_eq!(ops(&f, "volume_detach_container"), (2, 0));

            // 他ユーザーが書ける管理ルートは信頼しない（SEC-4）。`volumes` を持つのは db だけ。
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o777))
                .expect("chmod");
            let CliExit::Error(e) = f.down_with(&stack).expect_err("untrusted root") else {
                panic!("unexpected exit");
            };
            assert_eq!(
                (e.code(), e.message()),
                (
                    ErrorCode::PermissionDenied,
                    "stopped 2 service(s); failed to remove 1 container(s): db"
                )
            );
            assert_eq!(ops(&f, "volume_root_prepare"), (3, 3));
        }

        /// STACK-8・CRI-7・ERR-1・REPAIR-5・#5921: `--volumes` は、コンテナの後に、渡された名前を順に `volume rm -- <名前>` の
        /// 子で消す。無いボリュームは子を呼ばずに `absent`。子の失敗は最後の段の失敗として知らせ、期限切れの後は残りを待たない。
        #[test]
        #[cfg_attr(
            all(target_env = "musl", target_arch = "x86_64"),
            ignore = "sys: Unsupported"
        )]
        fn stack8_cri7_err1_5921_volumes_are_removed_last_by_volume_rm() {
            let stack = parse_compose_toml(TOML).expect("toml");
            let fixture = |tag: &str, behavior: &str, volumes: &[&str]| {
                let f = Fixture::new(tag, behavior, LONG);
                let root = f.stopper.volume_root.clone().expect("root");
                let store = FileVolumeStore::open(&root, f.stopper.store.as_ref(), Arc::default())
                    .expect("store");
                for name in volumes {
                    let name = VolumeName::new(*name).expect("volume");
                    store
                        .create(&VolumeCreateRequest::new(name))
                        .expect("create");
                }
                f
            };
            let failure = |result: Result<String, CliExit>| match result {
                Err(CliExit::Error(e)) => (e.code(), e.message().to_owned()),
                _ => panic!("structured error expected"),
            };
            let both = ["shop.cache", "shop.db"];
            let rm = |name: &str| format!("--root /r volume rm -- {name}");

            let mut f = fixture("rm-volumes", "", &["shop.db"]);
            f.record("web", Recorded::Running, None);
            let table = "SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tremoved\ndb\tshop.db\tabsent\n\n\
                         VOLUME\tRESULT\nshop.cache\tabsent\nshop.db\tremoved\n";
            assert_eq!(f.down_volumes(&stack, &both).ok().as_deref(), Some(table));
            let calls = [
                "--root /r stop -- shop.web".to_owned(),
                "--root /r delete -- shop.web".to_owned(),
                rm("shop.db"),
            ];
            assert_eq!(f.calls(), calls);

            // 子が断ったボリューム（使用中は 5）だけを失敗に数え、残りは続ける。
            let busy = "case \"$*\" in *\" shop.cache\") exit 5;; esac";
            let mut f = fixture("rm-volumes-busy", busy, &both);
            assert_eq!(
                failure(f.down_volumes(&stack, &both)),
                (
                    ErrorCode::FailedPrecondition,
                    "stopped 2 service(s); failed to remove 1 volume(s): shop.cache".to_owned()
                )
            );
            assert_eq!(f.calls(), [rm("shop.cache"), rm("shop.db")]);

            // 見た後に消えていた（子が `NOT_FOUND`）ものは `absent`。
            let gone = "case \"$*\" in *\" volume \"*) exit 3;; esac";
            let mut f = fixture("rm-volumes-gone", gone, &["shop.db"]);
            let table = "SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tabsent\ndb\tshop.db\tabsent\n\n\
                         VOLUME\tRESULT\nshop.db\tabsent\n";
            assert_eq!(
                f.down_volumes(&stack, &["shop.db"]).ok().as_deref(),
                Some(table)
            );

            let slow = "case \"$*\" in *\" volume \"*) exec sleep 30;; esac";
            let mut f = fixture("rm-volumes-slow", slow, &both);
            f.stopper.volume_wait = Duration::from_millis(200);
            let started = Instant::now();
            assert_eq!(
                failure(f.down_volumes(&stack, &both)),
                (
                    ErrorCode::Timeout,
                    "stopped 2 service(s); failed to remove 2 volume(s): shop.cache, shop.db"
                        .to_owned()
                )
            );
            assert!(started.elapsed() < Duration::from_secs(15));
            assert_eq!(f.calls(), [rm("shop.cache")]);

            // 名前にならない値では、置き場を見ず、子も呼ばない。
            let mut f = fixture("rm-volumes-name", "", &both);
            assert_eq!(
                failure(f.down_volumes(&stack, &["../shop.db"])),
                (
                    ErrorCode::InvalidArgument,
                    "stopped 2 service(s); failed to remove 1 volume(s): ../shop.db".to_owned()
                )
            );
            assert_eq!(f.calls(), Vec::<String>::new());
            assert_eq!(VOLUME_REMOVE_WAIT, Duration::from_secs(185));
        }

        /// STACK-8・CRI-7・REPAIR-5・#4950: 管理ルートがまだ無ければ何も作らずに成功する。ロックを取れずに期限が切れたら、
        /// 残りのサービスでは待ち直さない。失敗にするのは、ボリュームを使うサービスだけ。
        #[test]
        fn stack8_cri7_repair5_4950_detach_does_not_wait_twice() {
            let toml = format!("{TOML}volumes = [\"db:/data\"]\n[volumes.db]\n");
            let stack = parse_compose_toml(&toml).expect("toml");
            let mut f = Fixture::new("volumes-wait", "", LONG);
            let root = f.stopper.volume_root.clone().expect("root");
            let table = "SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tabsent\ndb\tshop.db\tabsent\n";
            assert_eq!(f.down_with(&stack).ok().as_deref(), Some(table));
            assert!(!root.path().exists());

            let store = FileVolumeStore::open(&root, f.stopper.store.as_ref(), Arc::default())
                .expect("store");
            store
                .create(&VolumeCreateRequest::new(
                    VolumeName::new("shop.db").expect("volume"),
                ))
                .expect("create");
            let held = std::fs::File::open(root.path().join("@lock")).expect("lock file");
            held.lock().expect("lock");
            let CliExit::Error(e) = f.down_with(&stack).expect_err("locked root") else {
                panic!("unexpected exit");
            };
            assert_eq!(
                (e.code(), e.message()),
                (
                    ErrorCode::Timeout,
                    "stopped 2 service(s); failed to remove 1 container(s): db"
                )
            );
            let op = OpName::new("volume_detach_container").expect("op");
            let stats = f.stopper.recorder.snapshot_op(&op).expect("stats");
            assert_eq!((stats.success(), stats.failure()), (0, 1));

            // 期限切れの後は、ボリュームを使わない定義の `down` を止めない。
            assert_eq!(f.down().ok().as_deref(), Some(table));

            // 定義に無いサービスの一覧が期限切れになっても `down` は成功し、以後のボリュームの操作だけを断る（#5932）。
            f.stopper.volume_root = Ok(root);
            let empty = parse_compose_toml("").expect("empty toml");
            assert!(f.down_with(&empty).is_ok());
            assert_eq!(
                f.stopper.volume_root.as_ref().err(),
                Some(&ErrorCode::Timeout)
            );
        }

        /// STACK-8・ERR-2・#5901・#5908: `stop` が `FAILED_PRECONDITION`（5）で断っても、記録が動いていなければ
        /// 止まっている扱いで削除へ進む。動いている記録では失敗のままにし、削除しない。
        #[test]
        #[cfg_attr(
            all(target_env = "musl", target_arch = "x86_64"),
            ignore = "sys: Unsupported"
        )]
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
        #[cfg_attr(
            all(target_env = "musl", target_arch = "x86_64"),
            ignore = "sys: Unsupported"
        )]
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
        #[cfg_attr(
            all(target_env = "musl", target_arch = "x86_64"),
            ignore = "sys: Unsupported"
        )]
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
        #[cfg_attr(
            all(target_env = "musl", target_arch = "x86_64"),
            ignore = "sys: Unsupported"
        )]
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

        const NETWORKS: &str = "[networks.app]\n[networks.shared]\n[networks.gone]\n[networks.lb]\n\
            [networks.ext]\nexternal = true\n[networks.unused]\n\
            [services.web]\nimage = \"i\"\nnetworks = [\"shared\", \"app\", \"gone\"]\n\
            [services.web.depends_on]\ndb = \"started\"\n\
            [services.db]\nimage = \"i\"\nnetworks = [\"app\", \"lb\", \"ext\", \"undefined\"]\n";

        /// STACK-8・NET-6・#5908: コンテナの後に、サービスが参照する定義を名前の昇順に消す。`external = true`・bridge・
        /// ほかのプロジェクトが使用中の定義は残して成功し、参照されない定義と、`[networks]` に無い名前には触れない。
        #[test]
        #[cfg_attr(
            all(target_env = "musl", target_arch = "x86_64"),
            ignore = "sys: Unsupported"
        )]
        fn stack8_net6_5908_networks_are_removed_unless_external_or_in_use() {
            let mut f = Fixture::new("nets", "", LONG);
            for name in ["app", "shared", "ext", "unused", "undefined"] {
                f.network(NetworkArgs::Create(name.into()), InstallPrivilege::Rootless);
            }
            f.network(NetworkArgs::Create("lb".into()), InstallPrivilege::Rootful);
            f.other_project(Some("shared"));
            f.record("web", Recorded::Running, None);
            let stack = parse_compose_toml(NETWORKS).expect("toml");
            assert_eq!(
                f.down_with(&stack).ok().as_deref(),
                Some(
                    "SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tremoved\ndb\tshop.db\tabsent\n\
                     \nNETWORK\tRESULT\napp\tremoved\next\texternal\ngone\tabsent\nlb\texternal\n\
                     shared\tin-use\n"
                )
            );
            assert_eq!(
                f.network(NetworkArgs::Ls, InstallPrivilege::Rootless),
                "NAME\tMODE\tSUBNET\next\tpasta\t-\nlb\tbridge\t10.89.0.0/24\nshared\tpasta\t-\n\
                 undefined\tpasta\t-\nunused\tpasta\t-\n"
            );
        }

        /// STACK-8・NET-6・ERR-1・#5908: 参照を確かめられない・一覧を読めないネットワークは消さずに失敗へ数え、`code` は
        /// 停止 → コンテナ → ネットワークの順で最初の失敗。コンテナの削除が失敗してもネットワークの段は行う。
        #[test]
        #[cfg_attr(
            all(target_env = "musl", target_arch = "x86_64"),
            ignore = "sys: Unsupported"
        )]
        fn stack8_net6_err1_5908_network_failures_are_reported_last() {
            let toml = "[networks.app]\n[networks.back]\n[networks.ext]\nexternal = true\n\
                        [services.web]\nimage = \"i\"\nnetworks = [\"app\", \"back\", \"ext\"]\n";
            let stack = parse_compose_toml(toml).expect("toml");
            let broken_delete = "case \"$*\" in *\" delete \"*) exit 9;; esac";
            for (tag, behavior, corrupt, code, message) in [
                (
                    "netunverified",
                    "",
                    false,
                    ErrorCode::FailedPrecondition,
                    "stopped 1 service(s); failed to remove 2 network(s): app, back",
                ),
                (
                    "netcorrupt",
                    "",
                    true,
                    ErrorCode::Internal,
                    "stopped 1 service(s); failed to remove 2 network(s): app, back",
                ),
                (
                    "netorder",
                    broken_delete,
                    false,
                    ErrorCode::Unavailable,
                    "stopped 1 service(s); failed to remove 1 container(s): web; \
                     failed to remove 2 network(s): app, back",
                ),
            ] {
                let mut f = Fixture::new(tag, behavior, LONG);
                for name in ["app", "back"] {
                    f.network(NetworkArgs::Create(name.into()), InstallPrivilege::Rootless);
                }
                f.record("web", Recorded::Running, None);
                let networks = f.stopper.state_root.join("@networks");
                if corrupt {
                    std::fs::write(networks.join("back/definition"), "garbage").expect("corrupt");
                } else {
                    f.other_project(None);
                }
                let Err(CliExit::Error(e)) = f.down_with(&stack) else {
                    panic!("structured error expected: {tag}");
                };
                assert_eq!((e.code(), e.message()), (code, message), "{tag}");
                for name in ["app", "back"] {
                    assert!(networks.join(name).join("definition").exists(), "{tag}");
                }
            }

            // 使うネットワークが external だけなら、一覧が読めなくても失敗しない。
            let mut f = Fixture::new("netext", "", LONG);
            f.network(
                NetworkArgs::Create("ext".into()),
                InstallPrivilege::Rootless,
            );
            let definition = f.stopper.state_root.join("@networks/ext/definition");
            std::fs::write(&definition, "garbage").expect("corrupt");
            let toml = "[networks.ext]\nexternal = true\n\
                        [services.web]\nimage = \"i\"\nnetworks = [\"ext\"]\n";
            assert_eq!(
                f.down_with(&parse_compose_toml(toml).expect("toml"))
                    .ok()
                    .as_deref(),
                Some(
                    "SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tabsent\n\nNETWORK\tRESULT\next\texternal\n"
                )
            );
        }

        /// STACK-8・ERR-1・#5901: 計画できない定義は `INVALID_ARGUMENT`（2）で、子を呼ばない。
        #[test]
        fn stack8_err1_5901_plan_failure_is_invalid_argument() {
            let toml = "[services.a]\nimage = \"i\"\n[services.a.depends_on]\nb = \"started\"\n\n\
                        [services.b]\nimage = \"i\"\n[services.b.depends_on]\na = \"started\"\n";
            let stack = parse_compose_toml(toml).expect("toml");
            let mut f = Fixture::new("cycle", "", LONG);
            let Err(CliExit::Error(e)) = f.down_with(&stack) else {
                panic!("structured error expected");
            };
            assert_eq!(e.code(), ErrorCode::InvalidArgument);
            assert!(e.message().contains("a -> b -> a"), "{}", e.message());
            assert_eq!(f.calls(), Vec::<String>::new());
        }
    }
}

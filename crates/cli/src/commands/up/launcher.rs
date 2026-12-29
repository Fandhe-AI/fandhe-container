//! `up` の本番 `ServiceLauncher`: bundle を用意して CLI 自身の `create` → `start` を子プロセスで呼ぶ
//! （STACK-8・SUP-1・SEC-1・REPAIR-5・TASK-155・TASK-157）。
//!
//! stack の `up()` が依存順に 1 サービスずつ [`ProductionServiceLauncher::launch`] を呼ぶ。サービスごとに (1) bundle の
//! 所有ロックの下で共有の検査をやり直し、`bundle::write_bundle` で `config.json` と `env/` を置く、(2) stack の
//! `create_argv` で `create` の argv を組む、(3) CLI 自身（`current_exe()`）を子プロセスで起動して `create` を
//! 期限つきで待つ、(4) 成功したら台帳へ記録してから `start_argv` で `start` を
//! 期限つきで待つ。状態ストアの作成・supervisor の起動は子の `create` / `start` が既存の経路で行うため、
//! `up` は同じ前提・同じ検査をそのまま継承する。
//!
//! rootfs は既定で同じイメージの下位層を共有し（`create --rootfs-overlay`）、`up --unpack` ならサービスごとに複製する
//! （OCI-2・#5999）。共有の失敗を黙って複製へ戻さず、`start` の失敗の文言で `--unpack` を案内する。
//!
//! 契約（`ServiceLauncher` の契約への対応）・子の終了コード・残余は `ProductionServiceLauncher::launch` の doc。

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fandhe_container_core::traits::{ErrorCode, StateStore};
use fandhe_container_stack::cli::up::{
    CreateArgvContext, LaunchError, LaunchRequest, LaunchedService, ServiceLauncher, create_argv,
    start_argv,
};

use super::super::image_unpack::UNPACK_DEADLINE;
use super::bundle::{EnvDirGuard, bounded_io, check_not_shared, lock_bundle, write_bundle};
use super::error_code_for_exit;
use super::inline_env::{argv_spec, write_inline_env};
use super::observe::SharedLedger;
use super::prepare::Prepared;
use crate::error::CliError;

/// `create` の期限に足す余裕（子の起動・状態ストアの作成。展開の期限は [`UNPACK_DEADLINE`]）。
const CREATE_SLACK: Duration = Duration::from_secs(30);
/// `start` の期限に足す余裕（supervisor の受信期限に対する子の後始末）。
const START_SLACK: Duration = Duration::from_secs(10);
/// 子の終了を見るポーリング間隔。
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// 本番の [`ServiceLauncher`]。
pub(super) struct ProductionServiceLauncher {
    /// 子として起動する CLI の実体（本番は `current_exe()` だけ。`PATH` 探索・環境変数による差し替えは作らない）。
    cli_exe: PathBuf,
    /// サブコマンドの前に置くグローバルオプション（`--root` 等）。
    global_args: Vec<OsString>,
    /// ユーザー定義名のネットワークに付くサービスの `create` にだけ足すグローバルオプション（pasta）。
    pasta_args: Vec<OsString>,
    image_root: PathBuf,
    /// `up --unpack`（[`CreateArgvContext::unpack`]）。
    unpack: bool,
    /// 開いた状態ストアの正規パス（bundle の置き場の根）。
    state_root: PathBuf,
    /// `state_root` の状態ストア。書く直前に、bundle がほかのコンテナに使われていないかを確かめる。
    store: Arc<dyn StateStore>,
    prepared: BTreeMap<String, Prepared>,
    ledger: SharedLedger,
    create_deadline: Duration,
    start_deadline: Duration,
}

/// launcher の構成。
pub(super) struct LauncherConfig {
    pub(super) cli_exe: PathBuf,
    pub(super) global_args: Vec<OsString>,
    pub(super) pasta_args: Vec<OsString>,
    pub(super) image_root: PathBuf,
    pub(super) unpack: bool,
    pub(super) state_root: PathBuf,
    pub(super) store: Arc<dyn StateStore>,
    pub(super) prepared: BTreeMap<String, Prepared>,
    pub(super) ledger: SharedLedger,
    pub(super) create_deadline: Duration,
    pub(super) start_deadline: Duration,
}

impl LauncherConfig {
    /// 本番の期限（`create` は展開の期限 + 30 秒、`start` は supervisor の受信期限 + 10 秒）。
    pub(super) fn production_deadlines() -> (Duration, Duration) {
        (
            UNPACK_DEADLINE.saturating_add(CREATE_SLACK),
            fandhe_container_supervisor::start_client::production_deadline()
                .saturating_add(START_SLACK),
        )
    }
}

impl ProductionServiceLauncher {
    pub(super) fn new(c: LauncherConfig) -> Self {
        Self {
            cli_exe: c.cli_exe,
            global_args: c.global_args,
            pasta_args: c.pasta_args,
            image_root: c.image_root,
            unpack: c.unpack,
            state_root: c.state_root,
            store: c.store,
            prepared: c.prepared,
            ledger: c.ledger,
            create_deadline: c.create_deadline,
            start_deadline: c.start_deadline,
        }
    }

    /// 子を起動して `deadline` まで待つ。`phase` は失敗文言の選択に使う。
    fn run_child(
        &self,
        extra_globals: &[OsString],
        argv: &[OsString],
        deadline: Duration,
        phase: Phase,
    ) -> Result<(), LaunchError> {
        let args = self.global_args.iter().chain(extra_globals).chain(argv);
        run_cli_child(&self.cli_exe, args, deadline).map_err(|f| phase.failure(f.code, f.exit))
    }
}

/// [`run_cli_child`] の失敗。
pub(in crate::commands) struct ChildFailure {
    /// 起動できない `UNAVAILABLE`・期限切れ `TIMEOUT`・待ちの失敗とシグナル終了 `INTERNAL`・非ゼロ終了は ERR-2 の表の値。
    pub(in crate::commands) code: ErrorCode,
    /// 子の非ゼロの終了コード（終了コードで終わったときだけ）。
    pub(in crate::commands) exit: Option<std::num::NonZeroU8>,
}

impl ChildFailure {
    fn of(code: ErrorCode) -> Self {
        Self { code, exit: None }
    }
}

/// CLI の子プロセスを起動し、`deadline` まで終了を待つ（`up` の `create` / `start`、`down` の `stop`。REPAIR-5）。
///
/// - 前提: `exe` は呼び出し元が決めた CLI の実体（`PATH` を探さない）
/// - 子の入出力: stdin・stdout は `/dev/null`、stderr は継承（子の構造化エラー 1 行が利用者に見える）
/// - 期限切れ: 子を kill し、回収を [`REAP_DEADLINE`] まで待って `TIMEOUT`
/// - 親の終了: Linux では `PR_SET_PDEATHSIG` で、待ち中の子も止まる
pub(in crate::commands) fn run_cli_child<I, S>(
    exe: &std::path::Path,
    args: I,
    deadline: Duration,
) -> Result<(), ChildFailure>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    // 親（この CLI）が SIGTERM・SIGHUP・SIGKILL 等で終わっても、待ち中の子が残らないようにする（REPAIR-5）。
    #[cfg(target_os = "linux")]
    crate::sys::bind_child_to_parent_lifetime(&mut cmd);
    let mut child = cmd
        .spawn()
        .map_err(|_| ChildFailure::of(ErrorCode::Unavailable))?;
    let limit = Instant::now() + deadline;
    let status: ExitStatus = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() >= limit => {
                kill_and_reap_bounded(&mut child);
                return Err(ChildFailure::of(ErrorCode::Timeout));
            }
            Ok(None) => std::thread::sleep(POLL_INTERVAL),
            Err(_) => {
                kill_and_reap_bounded(&mut child);
                return Err(ChildFailure::of(ErrorCode::Internal));
            }
        }
    };
    match status.code() {
        Some(0) => Ok(()),
        Some(n) => {
            let exit = u8::try_from(n).unwrap_or(1);
            Err(ChildFailure {
                code: error_code_for_exit(exit),
                exit: std::num::NonZeroU8::new(exit),
            })
        }
        None => Err(ChildFailure::of(ErrorCode::Internal)),
    }
}

/// bundle の書き込みに許す時間（REPAIR-5）。
const BUNDLE_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// kill 後の回収を待つ上限（REPAIR-5）。割り込み不能な I/O 待ち（D 状態）の子は kill が効かず、無期限の
/// `wait` では TIMEOUT 経路自体が止まる。
const REAP_DEADLINE: Duration = Duration::from_secs(5);

/// 子を kill し、回収を [`REAP_DEADLINE`] まで待つ。回収できなくても制御を返す（その子は CLI の終了まで残りうる）。
fn kill_and_reap_bounded(child: &mut std::process::Child) {
    let _ = child.kill();
    let limit = Instant::now() + REAP_DEADLINE;
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) if Instant::now() >= limit => return,
            Ok(None) => std::thread::sleep(POLL_INTERVAL),
        }
    }
}

/// 失敗の段（固定文言の選択）。
#[derive(Clone, Copy)]
enum Phase {
    Bundle,
    Create,
    Start,
    /// 共有の rootfs（`create --rootfs-overlay`）の `start`。
    StartShared,
}

impl Phase {
    fn failure(self, code: ErrorCode, exit: Option<std::num::NonZeroU8>) -> LaunchError {
        let message = match self {
            Phase::Bundle => "failed to prepare the service bundle",
            Phase::Create => "the create subprocess failed",
            // 段の名前は子の構造化エラーの行に出る（stderr は継承。`up` は中身を読まない）。
            Phase::StartShared if exit.is_some() => {
                "the start subprocess failed; if it failed in the prepare_rootfs stage, \
                 the state root may not support a shared rootfs: run down, then up with --unpack"
            }
            Phase::Start | Phase::StartShared => "the start subprocess failed",
        };
        let e = LaunchError::new(code.as_str(), message);
        match exit {
            Some(n) => e.with_exit_code(n),
            None => e.with_exit_code(fandhe_container_core::oci_runtime::exit_code_for(code)),
        }
    }
}

fn from_cli(e: &CliError) -> LaunchError {
    LaunchError::new(e.code_str(), "failed to prepare the service bundle")
        .with_exit_code(e.exit_code())
}

impl ServiceLauncher for ProductionServiceLauncher {
    /// 1 サービスを `create` → `start` の順に子プロセスで起動する。契約（`ServiceLauncher` の契約への対応）:
    /// - (a) サービス名は `Preparer` が `ServiceContainerId::derive` で検証済み。子へは `--` の後ろの ID 1 要素だけを渡す。
    /// - (b) create に成功した時点で [`Ledger`](super::observe::Ledger) へ記録する（前回の残骸を返さない）。
    /// - (c) 期限（REPAIR-5）: `create` は展開の期限 + 30 秒、`start` は supervisor の受信期限 + 10 秒。
    ///   超えたら子を kill して `TIMEOUT`（7）にする。待ちは `try_wait` のポーリングで、子が出力の書き込み端を
    ///   握って止まることはない（stdout は `/dev/null`、stdin も `/dev/null`）。
    /// - (d) `Service`（`env` に資格情報を含みうる）をエラー・ログに出さない。子の stderr は継承する（子の構造化
    ///   エラー 1 行がそのまま利用者に見える。子は値を出さない）。
    /// - (e) pasta: `--pasta-path` / `--pasta-path-search` は、そのサービスが **ユーザー定義名のネットワーク** に付く
    ///   ときだけ子の `create` の前置きグローバルオプションとして渡す。rootless かどうかの判定と pasta の検証は子の
    ///   `create` が行う。
    /// - (f) 親の終了: 子は Linux の `PR_SET_PDEATHSIG`（SIGKILL）を `sys::bind_child_to_parent_lifetime` で設定して起動する。
    ///   親 CLI が SIGTERM・SIGHUP・SIGKILL で終わると、待ち中の `create` / `start` の子も止まる（親がシグナルで終わる経路
    ///   は `signals` のハンドラが再送で終了させる）。停止するのは直接の子 1 段で、`start` が起動した supervisor は
    ///   別プロセスグループのため影響を受けず続く。
    ///
    /// 子の終了コードは ERR-2 の表で `ErrorCode` へ戻し、`LaunchError` に終了コードとして運ぶ（`up` の終了コードに
    /// 反映される）。シグナルで終わった子は `INTERNAL`。
    /// 残余: `create` の後に `start` が失敗しても作ったコンテナは消さない（`up` はロールバックしない。`down` の責務）。
    /// 期限で kill した `create` が展開途中の rootfs を残しうる（回収手順は `docs/design/stack-up-wiring.md`）。
    fn launch(&mut self, request: &LaunchRequest<'_>) -> Result<LaunchedService, LaunchError> {
        let service = request.service();
        let Some(p) = self.prepared.get(service) else {
            return Err(Phase::Bundle.failure(ErrorCode::Internal, None));
        };
        // bundle と生成 env ファイルの書き込み・fsync は応答しない状態ルートで無期限に止まりうるため、期限つきの作業
        // スレッドで行う（REPAIR-5）。期限切れの作業は止められないので、その間はプロジェクトのロックを手放さない。
        let (root, prepared) = (self.state_root.clone(), p.clone());
        let store = Arc::clone(&self.store);
        let target = [(service.to_owned(), p.id.as_str().to_owned())];
        let (paths, env_guard) = bounded_io(BUNDLE_WRITE_TIMEOUT, move || {
            // `up` の最初の検査の後にできた記録を、記録を作れないようにしてから見つける。ロックはこの作業の終わりに
            // 外れ、子の create が取り直す。ガードは検査の後に作る（先に作ると、断るときに相手の env/ を消す。SEC-1）。
            let _bundle_lock = lock_bundle(&root, prepared.id.as_str())?;
            check_not_shared(&*store, &root, &target)?;
            // 書く前にガードを持ち、書き込みの失敗と create の終了（成功・失敗・期限切れ）のどれでも env/ を消す（SEC-1）。
            let env_guard = EnvDirGuard::new(&root, prepared.id.as_str());
            let paths = write_bundle(&root, &prepared)?;
            // サービスの env は argv に載せず、非公開の一時 env ファイル経由で渡す（STACK-8）。
            write_inline_env(&paths.env_dir, &prepared.spec.env)?;
            Ok((paths, env_guard))
        })
        .map_err(|e| from_cli(&e))?;
        let ctx = CreateArgvContext {
            id: &p.id,
            project_dir: &paths.env_dir,
            bundle: &paths.bundle,
            image_root: &self.image_root,
            unpack: self.unpack,
        };
        let create = create_argv(&argv_spec(&p.spec), request.network(), &ctx)
            .map_err(|e| e.to_launch_error())?;
        let pasta: &[OsString] = if request.network().is_some() {
            &self.pasta_args
        } else {
            &[]
        };
        let created = self.run_child(pasta, &create, self.create_deadline, Phase::Create);
        // create は `--env-file` を読み終えており、start は env/ を使わない。
        env_guard.remove();
        created?;
        // create に成功した時点で台帳へ記録する（以後 observer / health がこのコンテナを読む）。
        self.ledger
            .try_borrow_mut()
            .map_err(|_| Phase::Create.failure(ErrorCode::Internal, None))?
            .record(service, p.id.clone());
        let phase = if self.unpack {
            Phase::Start
        } else {
            Phase::StartShared
        };
        self.run_child(&[], &start_argv(&p.id), self.start_deadline, phase)?;
        Ok(LaunchedService::new(service, p.id.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        ContainerId, ContainerStatus, CreateStateRequest, DeleteStateRequest, DeleteStateResponse,
        GetStateRequest, ListStateRequest, StateList, StateRecord, TraitError, UpdateStateRequest,
    };
    use fandhe_container_stack::cli::up::{
        NetworkProvisionError, NetworkProvisioner, NetworkRequest, ProjectName, ProvisionOutcome,
        ProvisionedNetwork, ServiceContainerId, UpClock, UpPolicy, UpProject, up,
    };
    use fandhe_container_stack::depends_on::wait::{
        DependencyObservation, DependencyObserver, ObserveError,
    };
    use fandhe_container_stack::depends_on::{HealthSource, HealthSourceError, ObservedHealth};
    use fandhe_container_stack::toml_input::parse_compose_toml;

    use super::super::observe::Ledger;

    struct Scratch(PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Self {
            use std::os::unix::fs::PermissionsExt as _;
            use std::sync::atomic::{AtomicU32, Ordering};
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "fc-up-launch-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&p).expect("mkdir");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).expect("chmod");
            Self(p)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const TOML: &str = r#"
[networks.backend]

[services.web]
image = "example/web:1"
networks = ["backend"]
[services.web.depends_on]
db = "started"

[services.db]
image = "example/db:1"
"#;

    fn prepared(project: &ProjectName, name: &str) -> Prepared {
        let svc = parse_compose_toml(TOML).expect("toml").services[name].clone();
        Prepared {
            id: ServiceContainerId::derive(project, name).expect("id"),
            spec: svc,
            args: vec!["/bin/true".to_owned()],
            cwd: "/".to_owned(),
            image_env: vec![],
            uid: 0,
            gid: 0,
            env_files: vec![],
            volumes: vec![],
        }
    }

    /// 偽の CLI: `/bin/sh <script> <引数...>` を子にする。argv を 1 行 1 回の呼び出しとしてログへ追記する。
    /// `behavior` は sh の case 文の本体（`$*` を見て exit / sleep する）。
    fn fake_cli(dir: &Scratch, behavior: &str) -> (PathBuf, PathBuf) {
        let log = dir.0.join("calls.log");
        let script = dir.0.join("fake-cli.sh");
        let body = format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\n{behavior}\nexit 0\n",
            log.display()
        );
        std::fs::write(&script, body).expect("script");
        (script, log)
    }

    struct Net;
    impl NetworkProvisioner for Net {
        fn ensure(
            &mut self,
            r: &NetworkRequest<'_>,
        ) -> Result<ProvisionedNetwork, NetworkProvisionError> {
            Ok(ProvisionedNetwork::new(r.name, ProvisionOutcome::Created))
        }
    }
    struct Obs(SharedLedger);
    impl DependencyObserver for Obs {
        fn observe(&mut self, s: &str) -> Result<DependencyObservation, ObserveError> {
            Ok(if self.0.borrow().get(s).is_some() {
                DependencyObservation::Running
            } else {
                DependencyObservation::Absent
            })
        }
    }
    struct NoHealth;
    impl HealthSource for NoHealth {
        fn observe(&mut self, _: &str) -> Result<Option<ObservedHealth>, HealthSourceError> {
            Ok(None)
        }
    }

    struct Outcome {
        result: Result<Vec<String>, (String, u8)>,
        calls: Vec<String>,
        state_root: PathBuf,
        /// `up` の後に `env/` が残っている bundle。
        env_left: Vec<PathBuf>,
    }

    fn drive(behavior: &str, create_deadline: Duration, pasta: bool) -> Outcome {
        drive_with(behavior, create_deadline, pasta, |_| {})
    }

    /// [`drive`] で、各サービスの [`Prepared`] を `customize` してから動かす。
    fn drive_with(
        behavior: &str,
        create_deadline: Duration,
        pasta: bool,
        customize: fn(&mut Prepared),
    ) -> Outcome {
        let s = Scratch::new("drive");
        let (state_root, store) = open_store(&s);
        drive_in(
            &s,
            state_root,
            store,
            behavior,
            create_deadline,
            pasta,
            customize,
        )
    }

    /// `s` の下に状態ルートを作り、その正規パスと状態ストアを返す。
    fn open_store(s: &Scratch) -> (PathBuf, Arc<FileStateStore>) {
        let root = StateRoot::from_override(s.0.join("state")).expect("root");
        let store = FileStateStore::open(root).expect("store");
        let root = store.host_state_root().expect("host root").to_path_buf();
        (root, Arc::new(store))
    }

    /// [`drive_with`] を、呼び出し側が用意した状態ルートで行う（`s` は呼び出し側が消す）。
    fn drive_in(
        s: &Scratch,
        state_root: PathBuf,
        store: Arc<dyn StateStore>,
        behavior: &str,
        create_deadline: Duration,
        pasta: bool,
        customize: fn(&mut Prepared),
    ) -> Outcome {
        let (script, log) = fake_cli(s, behavior);
        let project = ProjectName::new("shop").expect("project");
        let ledger: SharedLedger = Rc::new(RefCell::new(Ledger::default()));
        let mut prepared = BTreeMap::new();
        for n in ["web", "db"] {
            let mut p = prepared_for(&project, n);
            customize(&mut p);
            prepared.insert(n.to_owned(), p);
        }
        let mut launcher = ProductionServiceLauncher::new(LauncherConfig {
            cli_exe: PathBuf::from("/bin/sh"),
            global_args: vec![script.into_os_string(), "--root".into(), "/r".into()],
            pasta_args: if pasta {
                vec!["--pasta-path-search".into()]
            } else {
                vec![]
            },
            image_root: PathBuf::from("/imgroot"),
            unpack: false,
            state_root: state_root.clone(),
            store,
            prepared,
            ledger: ledger.clone(),
            create_deadline,
            start_deadline: Duration::from_secs(20),
        });
        let stack = parse_compose_toml(TOML).expect("toml");
        let project_in = UpProject {
            services: &stack.services,
            networks: &stack.networks,
        };
        let mut clock = UpClock::new();
        let r = up(
            &project_in,
            &mut launcher,
            &mut Net,
            &mut Obs(ledger),
            &mut NoHealth,
            &mut clock,
            &UpPolicy::default(),
        );
        let result = match r {
            Ok(rep) => Ok(rep.service_names().map(str::to_owned).collect()),
            Err(f) => Err((f.error().code().to_owned(), f.error().exit_code().get())),
        };
        let calls = std::fs::read_to_string(&log)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect();
        // state_root は、drive_with では Scratch の Drop で消えるため、確認に要る名前だけ返す。
        let env_left = std::fs::read_dir(state_root.join(".stack/bundles"))
            .expect("bundles")
            .map(|e| e.expect("entry").path().join("env"))
            .filter(|p| p.symlink_metadata().is_ok())
            .collect();
        Outcome {
            result,
            calls,
            state_root,
            env_left,
        }
    }

    fn prepared_for(project: &ProjectName, name: &str) -> Prepared {
        prepared(project, name)
    }

    /// STACK-8・SUP-1: 依存順（db → web）に `create`・`start` を子プロセスで呼び、argv の列が具体値で一致する。
    /// pasta のフラグはユーザー定義ネットワークに付く web の `create` にだけ前置される。
    #[test]
    #[cfg_attr(
        all(target_env = "musl", target_arch = "x86_64"),
        ignore = "sys: Unsupported"
    )]
    fn stack8_4638_launcher_runs_create_then_start_in_dependency_order() {
        let o = drive("", Duration::from_secs(20), true);
        assert_eq!(o.result, Ok(vec!["db".to_owned(), "web".to_owned()]));
        let b = |id: &str| {
            o.state_root
                .join(format!(".stack/bundles/{id}"))
                .display()
                .to_string()
        };
        // 先頭は偽スクリプトが受けたグローバル `--root /r`。
        assert_eq!(
            o.calls,
            vec![
                format!(
                    "--root /r create --bundle {} --image-root /imgroot --image example/db:1 --rootfs-overlay -- shop.db",
                    b("shop.db")
                ),
                "--root /r start -- shop.db".to_owned(),
                format!(
                    "--root /r --pasta-path-search create --bundle {} --image-root /imgroot --image example/web:1 --rootfs-overlay --network backend -- shop.web",
                    b("shop.web")
                ),
                "--root /r start -- shop.web".to_owned(),
            ]
        );
    }

    /// ERR-1・STACK-8・#5999: `--unpack` の案内は、共有の rootfs で `start` の子が自分で失敗したときだけ出す。
    /// 複製・期限切れ（終了コードなし）・`create` の失敗では出さない。
    #[test]
    fn err1_5999_unpack_hint_only_for_a_failed_shared_start() {
        let exit = std::num::NonZeroU8::new(5);
        for (phase, exit, hinted) in [
            (Phase::StartShared, exit, true),
            (Phase::StartShared, None, false),
            (Phase::Start, exit, false),
            (Phase::Create, exit, false),
        ] {
            let e = phase.failure(ErrorCode::FailedPrecondition, exit);
            assert_eq!(e.message().contains("--unpack"), hinted, "{}", e.message());
        }
    }

    /// ERR-2・STACK-8: 子の `create` の終了コード 3（NOT_FOUND）で以降は呼ばれず、`up` の終了コードに運ばれる。
    #[test]
    #[cfg_attr(
        all(target_env = "musl", target_arch = "x86_64"),
        ignore = "sys: Unsupported"
    )]
    fn err2_4638_child_exit_code_is_carried_and_stops_the_rest() {
        let o = drive(
            "case \"$*\" in *' create '*) exit 3;; esac",
            Duration::from_secs(20),
            false,
        );
        assert_eq!(o.result, Err(("SERVICE_LAUNCH_FAILED".to_owned(), 3)));
        assert_eq!(o.calls.len(), 1, "{:?}", o.calls);
        assert!(o.calls[0].contains("create"), "{:?}", o.calls);
    }

    /// REPAIR-5: 期限を過ぎた子は kill され、`TIMEOUT`（7）で失敗する（ハングしない）。
    #[test]
    #[cfg_attr(
        all(target_env = "musl", target_arch = "x86_64"),
        ignore = "sys: Unsupported"
    )]
    fn repair5_4638_child_past_its_deadline_is_killed_with_timeout() {
        let started = Instant::now();
        let o = drive("exec sleep 30", Duration::from_millis(300), false);
        assert_eq!(o.result, Err(("SERVICE_LAUNCH_FAILED".to_owned(), 7)));
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(o.calls.len(), 1);
    }

    /// STACK-8・SEC-1: `create` の間は `env/` があり、終わった後（成功・失敗・期限切れ）と `start` の時点では無い。
    /// `env_files` だけのサービスでも同じ。
    #[test]
    #[cfg_attr(
        all(target_env = "musl", target_arch = "x86_64"),
        ignore = "sys: Unsupported"
    )]
    fn stack8_sec1_4787_env_dir_is_gone_once_create_ends() {
        // 呼び出しのたびに、その時点で bundle にある env ファイルを 1 行で記録する。
        const SEEN: &str = r#"d=$(dirname "$0"); (cd "$d/state/.stack/bundles" && echo "env:" $(ls -d */env/* 2>/dev/null)) >> "$d/calls.log""#;
        fn files_only(p: &mut Prepared) {
            p.spec.env_files = vec!["0.env".to_owned()];
            p.env_files = vec![b"TOKEN=s3cr3t\n".to_vec()];
        }
        fn files_and_env(p: &mut Prepared) {
            files_only(p);
            p.spec.env = BTreeMap::from([("K".to_owned(), "v".to_owned())]);
        }
        let seen = |o: &Outcome| -> Vec<String> {
            let mut v = o.calls.clone();
            v.retain(|l| l.starts_with("env:"));
            v
        };
        let long = Duration::from_secs(20);

        let o = drive_with(SEEN, long, false, files_and_env);
        assert_eq!(o.result, Ok(vec!["db".to_owned(), "web".to_owned()]));
        assert_eq!(
            seen(&o),
            [
                "env: shop.db/env/0.env shop.db/env/inline.env",
                "env:",
                "env: shop.web/env/0.env shop.web/env/inline.env",
                "env:",
            ]
        );
        assert_eq!(o.env_left, Vec::<PathBuf>::new());

        for (end, deadline, exit) in [
            ("exit 3", long, 3),
            ("exec sleep 30", Duration::from_secs(3), 7),
        ] {
            let o = drive_with(&format!("{SEEN}\n{end}"), deadline, false, files_only);
            assert_eq!(
                o.result,
                Err(("SERVICE_LAUNCH_FAILED".to_owned(), exit)),
                "{end}"
            );
            assert_eq!(seen(&o), ["env: shop.db/env/0.env"], "{end}");
            assert_eq!(o.env_left, Vec::<PathBuf>::new(), "{end}");
        }
    }

    /// 一覧のたびに、`bundles` の下で所有ロックが取られている bundle を控える偽のストア（記録は 0 件）。ほかの操作は使わない。
    struct LockProbe {
        bundles: PathBuf,
        locked: std::sync::Mutex<Vec<Vec<&'static str>>>,
    }
    impl StateStore for LockProbe {
        fn create(&self, _: &CreateStateRequest) -> Result<StateRecord, TraitError> {
            unreachable!("create")
        }
        fn update(&self, _: &UpdateStateRequest) -> Result<StateRecord, TraitError> {
            unreachable!("update")
        }
        fn get(&self, _: &GetStateRequest) -> Result<StateRecord, TraitError> {
            unreachable!("get")
        }
        fn list(&self, _: &ListStateRequest) -> Result<StateList, TraitError> {
            let mut ids = vec!["shop.db", "shop.web"];
            ids.retain(|id| {
                let dir = std::fs::File::open(self.bundles.join(id)).expect("bundle");
                matches!(dir.try_lock(), Err(std::fs::TryLockError::WouldBlock))
            });
            self.locked.lock().expect("probe").push(ids);
            Ok(StateList::new(Vec::new(), None))
        }
        fn delete(&self, _: &DeleteStateRequest) -> Result<DeleteStateResponse, TraitError> {
            unreachable!("delete")
        }
    }

    /// STACK-8・SEC-1・OCI-7・#5949: `up` の最初の検査の後に別の ID の記録ができていれば、launcher は書く前に
    /// `ALREADY_EXISTS`（4）で止まる。所有ロックを取れなければ `FAILED_PRECONDITION`（5）。どちらも `create` を呼ばず、
    /// `config.json`・`env/`・`rootfs/` に触れない。記録が消えロックも空けば、同じ bundle へ書いて進む。検査はロックの保持中に行う。
    ///
    /// launcher を直接動かすので、最初の検査（`run_up` の中）は通っていない。
    #[test]
    #[cfg_attr(
        all(target_env = "musl", target_arch = "x86_64"),
        ignore = "sys: Unsupported"
    )]
    fn stack8_sec1_oci7_5949_launcher_rechecks_the_bundle_under_its_lock() {
        use std::os::unix::fs::DirBuilderExt as _;
        let s = Scratch::new("recheck");
        let (state_root, store) = open_store(&s);
        let bundle = state_root.join(".stack/bundles/shop.db");
        let files = ["config.json", "env/mine.env", "rootfs/kept"];
        for f in files {
            let f = bundle.join(f);
            // 状態ルートの配下は 0700 でないと、一覧が失敗して「確かめられない」側の 4 になる。
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(f.parent().expect("parent"))
                .expect("bundle");
            std::fs::write(f, "user data").expect("file");
        }
        let drive_on = |store: Arc<dyn StateStore>| {
            let (root, limit) = (state_root.clone(), Duration::from_secs(20));
            drive_in(&s, root, store, "", limit, false, |_| {})
        };
        let drive = || drive_on(store.clone());
        let refused = |exit: u8| {
            let o = drive();
            assert_eq!(o.result, Err(("SERVICE_LAUNCH_FAILED".to_owned(), exit)));
            assert_eq!(o.calls, Vec::<String>::new(), "{exit}");
            for f in files {
                let body = std::fs::read(bundle.join(f)).expect(f);
                assert_eq!(body, b"user data", "{exit}: {f}");
            }
        };

        let status = ContainerStatus::created(ContainerId::new("other").expect("id"), None);
        let req = CreateStateRequest::new(status, bundle.clone()).expect("request");
        store.create(&req).expect("record");
        refused(4);
        std::fs::remove_dir_all(state_root.join("other")).expect("remove the record");

        let holder = std::fs::File::open(&bundle).expect("bundle");
        holder.try_lock().expect("lock");
        refused(5);
        drop(holder);

        assert_eq!(drive().result, Ok(vec!["db".to_owned(), "web".to_owned()]));
        assert!(!bundle.join("env").exists());
        assert_ne!(
            std::fs::read(bundle.join("config.json")).expect("config"),
            b"user data"
        );

        let probe = Arc::new(LockProbe {
            bundles: state_root.join(".stack/bundles"),
            locked: std::sync::Mutex::default(),
        });
        assert!(drive_on(probe.clone()).result.is_ok());
        // `rootfs/` の有無（shop.web には無い）によらず、それぞれ自分のロックの保持中に 1 回検査される。
        assert_eq!(
            *probe.locked.lock().expect("probe"),
            [["shop.db"], ["shop.web"]]
        );
    }

    /// STACK-8・SEC-1・ERR-1: `env/` を消せないとき、`up` は成功のまま警告を 1 行ずつ出す。Drop の経路も同じ行を出す。
    ///
    /// 本物の stderr を照合するため、自分自身を子として起動し直す。
    #[test]
    #[cfg_attr(
        all(target_env = "musl", target_arch = "x86_64"),
        ignore = "sys: Unsupported"
    )]
    fn stack8_sec1_err1_4787_env_removal_failure_is_warned_and_up_succeeds() {
        const CHILD: &str = "FANDHE_TEST_4787_ENV_WARNING_CHILD";
        if std::env::var_os(CHILD).is_some() {
            // create の間に bundle を symlink へ差し替える（辿らずに拒否するので、root でも削除は失敗する）。
            let o = drive(
                r#"case "$*" in *' create '*) for l; do :; done; cd "$(dirname "$0")/state/.stack/bundles" && mv "$l" "real.$l" && ln -s "real.$l" "$l";; esac"#,
                Duration::from_secs(20),
                false,
            );
            assert_eq!(o.result, Ok(vec!["db".to_owned(), "web".to_owned()]));
            // 状態ルートが無い: Drop の後始末が失敗する。
            drop(EnvDirGuard::new(&o.state_root, "shop.web"));
            return;
        }
        let name = "commands::up::launcher::tests::stack8_sec1_err1_4787_env_removal_failure_is_warned_and_up_succeeds";
        let mut child = Command::new(std::env::current_exe().expect("exe"))
            .args(["--exact", name, "--test-threads=1", "--nocapture"])
            .env(CHILD, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("child");
        let limit = Instant::now() + Duration::from_secs(60);
        while child.try_wait().expect("try_wait").is_none() {
            if Instant::now() >= limit {
                kill_and_reap_bounded(&mut child);
                panic!("the child test did not finish in time");
            }
            std::thread::sleep(POLL_INTERVAL);
        }
        let out = child.wait_with_output().expect("output");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        let line = |code: &str| {
            format!(
                "{{\"level\":\"warn\",\"event\":\"up_env_removal_failed\",\"code\":\"{code}\",\"message\":\"service env files removal failed; leftover files may remain\"}}"
            )
        };
        let warnings: Vec<&str> = stderr.lines().filter(|l| l.starts_with('{')).collect();
        assert_eq!(
            warnings,
            [
                line("FAILED_PRECONDITION"),
                line("FAILED_PRECONDITION"),
                line("NOT_FOUND"),
            ]
        );
    }

    /// REPAIR-3: シグナルで終わった子は INTERNAL（終了コード 1）。
    #[test]
    #[cfg_attr(
        all(target_env = "musl", target_arch = "x86_64"),
        ignore = "sys: Unsupported"
    )]
    fn err2_4638_signaled_child_is_internal() {
        let o = drive("kill -KILL $$", Duration::from_secs(20), false);
        assert_eq!(o.result, Err(("SERVICE_LAUNCH_FAILED".to_owned(), 1)));
    }

    /// ERR-2・REPAIR-5: 子の終わり方ごとの写し先（成功・非ゼロ終了・起動できない・期限切れ）。
    #[test]
    #[cfg_attr(
        all(target_env = "musl", target_arch = "x86_64"),
        ignore = "sys: Unsupported"
    )]
    fn err2_repair5_5901_run_cli_child_maps_each_ending() {
        let sh = std::path::Path::new("/bin/sh");
        let long = Duration::from_secs(20);
        let ending = |r: Result<(), ChildFailure>| r.map_err(|f| (f.code, f.exit.map(|n| n.get())));
        assert_eq!(ending(run_cli_child(sh, ["-c", "exit 0"], long)), Ok(()));
        assert_eq!(
            ending(run_cli_child(sh, ["-c", "exit 5"], long)),
            Err((ErrorCode::FailedPrecondition, Some(5)))
        );
        assert_eq!(
            ending(run_cli_child(sh, ["-c", "exit 200"], long)),
            Err((ErrorCode::Internal, Some(200)))
        );
        let missing = std::path::Path::new("/nonexistent/fandhe-container");
        assert_eq!(
            ending(run_cli_child(missing, ["stop"], long)),
            Err((ErrorCode::Unavailable, None))
        );
        assert_eq!(
            ending(run_cli_child(
                sh,
                ["-c", "exec sleep 30"],
                Duration::from_millis(300)
            )),
            Err((ErrorCode::Timeout, None))
        );
    }

    /// REPAIR-5: 親の終了に追従する設定つきでも子は起動でき、通常の終了コードを返す（設定の失敗は spawn の
    /// 失敗になる）。
    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(
        all(target_env = "musl", target_arch = "x86_64"),
        ignore = "sys: Unsupported"
    )]
    fn repair5_4734_child_bound_to_parent_lifetime_still_runs() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "exit 3"]).stdin(Stdio::null());
        crate::sys::bind_child_to_parent_lifetime(&mut cmd);
        let status = cmd.status().expect("spawn");
        assert_eq!(status.code(), Some(3));
    }
}

//! `up` の実行本体（Linux）: 入力の読み取り・事前検査・stack の `up()` の呼び出し・出力（STACK-8・STACK-10・SEC-1・ERR-1・
//! REPAIR-5・TASK-155・#4638）。
//!
//! 流れは副作用の前に拒否する順（`up` module の doc）:
//! 1. `--file` を O_NONBLOCK で開き、通常ファイルであることを確かめてから stack の `read_compose_toml`（4 MiB 上限）で解析する。
//! 2. プロジェクト名（`resolve_project_name`: flag ＞ `[project].name` ＞ ディレクトリ名）、プロファイル、有効サービス、
//!    依存閉包を stack の関数で決める。サービス数は `MAX_PS_SERVICES` で上限を置く。
//! 3. 状態ストアとイメージストアを開き、全サービスを [`Preparer`] で事前検査する。同じ ID の記録が既にあれば
//!    `ALREADY_EXISTS`（再利用は未実装）。
//! 4. pasta のフラグがあるのにユーザー定義ネットワークを持つサービスが無ければ `INVALID_ARGUMENT`。
//! 5. named volume を作って attach し（計画と検査は 3 までに済ませる。CRI-7）、`up()` を呼んでネットワークの用意・bundle の作成・子プロセスの起動を行う。
//!
//! 出力: 成功時は stdout に `SERVICE\tCONTAINER\tNETWORK` と起動順の行（名前は表示用に無害化し、長さと件数を制限する。#3651）。
//! 失敗時は ERR-1 の構造化エラー 1 行（stderr の最後の行）で、`message` に該当するサービス名・ネットワーク名（[`failure_message`]）、末尾に先に起動済みのサービス名（最大 8 件）を添える（stderr へ直接書かず main の期限つき出力経路に載せる。#4734）。
//! 終了コードは `UpError::exit_code`（子の終了コードを運ぶ）を ERR-2 の表で `ErrorCode` に戻したもの。

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::state_store::FileStateStore;
use fandhe_container_core::traits::{ErrorCode, StateStore as _, TraitError};
use fandhe_container_stack::cli::up::{
    NetworkPlanError, ProjectName, UpClock, UpError, UpFailure, UpPolicy, UpProject, UpReport,
    check_up, plan_networks, resolve_project_name, up,
};
use fandhe_container_stack::cli::{MAX_PS_NAME_BYTES, MAX_PS_SERVICES, sanitize_display};
use fandhe_container_stack::depends_on::wait::DependencyWaitError;
use fandhe_container_stack::depends_on::{DependsOnError, dependency_closure};
use fandhe_container_stack::profile_filter::{
    PROFILES_ENV, resolve_active_profiles, select_enabled_services,
};
use fandhe_container_stack::schema::Service;
use fandhe_container_stack::toml_input::read_compose_toml;

use super::super::CliExit;
use super::super::args::{CreateNetworkArgs, GlobalArgs, PastaSource, UpArgs};
use super::super::create_network::check_network_options;
use super::super::create_pasta::{decide as decide_pasta, detect_install, resolve_source};
use super::super::create_start::{OP_LOG_ENV, export_ops, open_store_unbounded};
use super::super::image::{open_image_store_unbounded, record_store_ops};
use super::super::install_privilege::resolve_install_privilege;
use super::super::list_logs::store_open_failure;
use super::bundle::ProjectLock;
use super::error_code_for_exit;
use super::launcher::{LauncherConfig, ProductionServiceLauncher};
use super::observe::{Ledger, SharedLedger, StateHealth, StateObserver, read_status};
use super::prepare::{EnvReadBudget, Prepared, Preparer};
use super::provision::ProductionNetworkProvisioner;
use super::volumes;
use crate::error::CliError;

/// `O_NONBLOCK`（Linux の x86_64 / aarch64 とも 0o4000）。FIFO を開いて止まらないために使う。
const O_NONBLOCK: i32 = 0o4000;
/// 失敗の `message` に並べる名前（起動済みのサービス・循環の経路）の最大件数。
const MAX_INFO_NAMES: usize = 8;

pub(in crate::commands) fn err(code: ErrorCode, msg: impl AsRef<str>) -> CliExit {
    CliExit::Error(CliError::new(code, msg))
}

fn from_trait(e: &TraitError) -> CliExit {
    err(e.code(), e.message())
}

/// 無害化して長さを制限した表示用の名前。
pub(in crate::commands) fn display_name(s: &str) -> String {
    let mut end = s.len().min(MAX_PS_NAME_BYTES);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    sanitize_display(&s[..end])
}

/// `--file` の開く・読む・解析に許す時間（応答しない FUSE・ネットワーク FS で main が止まらないための上限。REPAIR-5）。
const PROJECT_FILE_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// 親ディレクトリの実体解決を期限つき作業スレッドで行う（応答しない FS で main が止まらない。REPAIR-5・STACK-8）。
fn canonicalize_bounded(dir: &Path) -> Result<PathBuf, CliExit> {
    use fandhe_container_supervisor::supervisor_log::{BoundedFailure, run_bounded_waiting};
    let dir = dir.to_path_buf();
    match run_bounded_waiting(
        move || std::fs::canonicalize(&dir),
        PROJECT_FILE_READ_TIMEOUT,
    ) {
        Ok(Ok(p)) => Ok(p),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(err(ErrorCode::NotFound, "project file was not found"))
        }
        Ok(Err(_)) => Err(err(
            ErrorCode::InvalidArgument,
            "project directory is not usable",
        )),
        Err(BoundedFailure::Busy) => Err(err(
            ErrorCode::ResourceExhausted,
            "project file workers are busy",
        )),
        Err(BoundedFailure::Unfinished) => Err(err(
            ErrorCode::Timeout,
            "resolving the project directory did not finish within the deadline",
        )),
    }
}

/// `--file` を期限つきの作業スレッドで読んで解析する（REPAIR-5・STACK-8）。
///
/// O_NONBLOCK は通常ファイルの読み取り時間を制限しないため、開く・読む処理ごと作業スレッドへ移し、
/// 期限切れは `TIMEOUT`、同時実行枠の満杯は `RESOURCE_EXHAUSTED` で返す（`env_file` の読み取りと同じ分類）。
fn read_project_file(file: &Path) -> Result<fandhe_container_stack::schema::ComposeToml, CliExit> {
    use fandhe_container_supervisor::supervisor_log::{BoundedFailure, run_bounded_waiting};
    let file = file.to_path_buf();
    match run_bounded_waiting(
        move || read_project_file_blocking(&file),
        PROJECT_FILE_READ_TIMEOUT,
    ) {
        Ok(result) => result,
        Err(BoundedFailure::Busy) => Err(err(
            ErrorCode::ResourceExhausted,
            "project file workers are busy",
        )),
        Err(BoundedFailure::Unfinished) => Err(err(
            ErrorCode::Timeout,
            "reading the project file did not finish within the deadline",
        )),
    }
}

/// [`read_project_file`] の本体（FIFO・デバイスで止まらない。上限は stack の入口が持つ）。ブロックし得るため作業スレッドで呼ぶ。
fn read_project_file_blocking(
    file: &Path,
) -> Result<fandhe_container_stack::schema::ComposeToml, CliExit> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(file)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => err(ErrorCode::NotFound, "project file was not found"),
            std::io::ErrorKind::PermissionDenied => {
                err(ErrorCode::PermissionDenied, "project file is not readable")
            }
            _ => err(
                ErrorCode::InvalidArgument,
                "project file could not be opened",
            ),
        })?;
    let meta = f
        .metadata()
        .map_err(|_| err(ErrorCode::Internal, "project file could not be inspected"))?;
    if !meta.is_file() {
        return Err(err(
            ErrorCode::InvalidArgument,
            "project file must be a regular file",
        ));
    }
    read_compose_toml(f).map_err(|e| err(error_code_for_exit(e.exit_code()), e.message()))
}

/// 読み込んだプロジェクト定義（[`load_project`]）。
pub(in crate::commands) struct LoadedProject {
    pub(in crate::commands) toml: fandhe_container_stack::schema::ComposeToml,
    pub(in crate::commands) project: ProjectName,
    /// `--file` の親の実体のパス（`env_files` の読み取りの起点）。
    pub(in crate::commands) project_dir: PathBuf,
}

/// `--file` を読み、プロジェクト名を決める（`up` と `down` で同じ。副作用なし。STACK-8・CLI-1・REPAIR-5）。
///
/// - 戻り値: 解析した TOML・プロジェクト名（flag ＞ `[project].name` ＞ ディレクトリ名）・親ディレクトリの実体のパス
/// - エラー: パス・ファイル・名前の不正は ERR-1 の構造化エラー（読み取りと実体解決は期限つき）
pub(in crate::commands) fn load_project(
    file: &Path,
    project_name: Option<&str>,
) -> Result<LoadedProject, CliExit> {
    let invalid = || err(ErrorCode::InvalidArgument, "project file path is invalid");
    let file: PathBuf = std::path::absolute(file).map_err(|_| invalid())?;
    let parent_dir = file.parent().map(Path::to_path_buf).ok_or_else(invalid)?;
    // `..` や symlink を解決した実体のディレクトリを起点にする（`--file ../stack.toml` でも名前の導出が壊れない。CLI-1）。
    // env_files は symlink を辿らず読むため、この実体のパスを読み取りの起点にも使う。
    let project_dir = canonicalize_bounded(&parent_dir)?;
    let toml = read_project_file(&file)?;
    let toml_name = toml.project.as_ref().and_then(|p| p.name.as_deref());
    let project = resolve_project_name(project_name, toml_name, &project_dir)
        .map_err(|e| err(ErrorCode::InvalidArgument, e.message()))?;
    Ok(LoadedProject {
        toml,
        project,
        project_dir,
    })
}

/// 状態ストアを期限つきで開き、状態ルートの正規パスと返す（`up` と `down` で同じ。REPAIR-5）。
pub(in crate::commands) fn open_state(
    global: &GlobalArgs,
) -> Result<(Arc<FileStateStore>, PathBuf), CliExit> {
    let open_global = global.clone();
    let store = match super::bundle::bounded_io(PREPARE_TIMEOUT, move || {
        Ok(open_store_unbounded(&open_global))
    }) {
        Ok(Ok(s)) => Arc::new(s),
        Ok(Err(e)) => return Err(store_open_failure(&e)),
        Err(e) => return Err(CliExit::Error(e)),
    };
    let Some(state_root) = store.host_state_root().map(Path::to_path_buf) else {
        return Err(err(ErrorCode::Internal, "state root is unavailable"));
    };
    Ok((store, state_root))
}

/// 事前検査の全体に許す時間（イメージストアの open・参照解決・config の読み取り・env_files）。
pub(in crate::commands) const PREPARE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(60);

/// 全サービスの事前検査（[`Preparer::prepare`]）を期限つきの作業スレッドで行う（REPAIR-5・STACK-8）。
///
/// サービスは名前順に 1 件ずつ検査し、最初の失敗で打ち切る。イメージストアの操作は `recorder` へ記録する（REPAIR-4）。
/// 期限切れで戻った後も作業スレッドは記録を足しうる。
fn prepare_all_bounded(
    project: &ProjectName,
    project_dir: &Path,
    image_root: &Path,
    services: &BTreeMap<String, Service>,
    recorder: &Arc<OpRecorder>,
) -> Result<Vec<(String, Prepared)>, CliError> {
    use fandhe_container_supervisor::supervisor_log::{BoundedFailure, run_bounded_waiting};
    let (project, project_dir, image_root, services) = (
        project.clone(),
        project_dir.to_path_buf(),
        image_root.to_path_buf(),
        services.clone(),
    );
    let recorder = Arc::clone(recorder);
    match run_bounded_waiting(
        move || {
            let image_store = open_image_store_unbounded(&image_root)
                .map(|s| record_store_ops(s, &recorder))
                .map_err(|e| CliError::new(e.code(), e.message()))?;
            let preparer = Preparer {
                project: &project,
                project_dir: &project_dir,
                image_root: &image_root,
                store: &image_store,
                env_budget: EnvReadBudget::new(),
            };
            services
                .iter()
                .map(|(name, spec)| Ok((name.clone(), preparer.prepare(name, spec)?)))
                .collect::<Result<Vec<_>, CliError>>()
        },
        PREPARE_TIMEOUT,
    ) {
        Ok(r) => r,
        Err(BoundedFailure::Busy) => Err(CliError::new(
            ErrorCode::ResourceExhausted,
            "preparation workers are busy",
        )),
        Err(BoundedFailure::Unfinished) => Err(CliError::new(
            ErrorCode::Timeout,
            "preparing the services did not finish within the deadline",
        )),
    }
}

/// 有効なサービスと依存閉包を決める（STACK-10・STACK-2）。
fn select_services(
    toml: &fandhe_container_stack::schema::ComposeToml,
    args: &UpArgs,
) -> Result<BTreeMap<String, Service>, CliExit> {
    let env = std::env::var_os(PROFILES_ENV);
    let active = resolve_active_profiles(
        args.profiles.iter().map(OsString::as_os_str),
        env.as_deref(),
    )
    .map_err(|e| err(error_code_for_exit(e.exit_code().get()), e.message()))?;
    let enabled = select_enabled_services(
        &toml.services,
        &active,
        args.services.iter().map(String::as_str),
    )
    .map_err(|e| err(error_code_for_exit(e.exit_code().get()), e.message()))?;
    let selected = enabled.select(&toml.services);
    let closure = dependency_closure(&selected, enabled.targets())
        .map_err(|e| err(ErrorCode::InvalidArgument, e.message()))?;
    check_service_count(closure.len())?;
    Ok(closure)
}

/// 扱うサービス数が `MAX_PS_SERVICES` を超えるなら `RESOURCE_EXHAUSTED` で断る（`up`・`down` 共通）。
pub(in crate::commands) fn check_service_count(count: usize) -> Result<(), CliExit> {
    if count > MAX_PS_SERVICES {
        return Err(err(
            ErrorCode::ResourceExhausted,
            "too many services in the project",
        ));
    }
    Ok(())
}

/// 成功時の stdout（ヘッダと起動順の行。LF 固定）。
fn render_success(report: &UpReport) -> String {
    let mut out = String::from("SERVICE\tCONTAINER\tNETWORK\n");
    for step in report.steps() {
        out.push_str(&display_name(step.launched().service()));
        out.push('\t');
        out.push_str(&display_name(step.launched().container_id()));
        out.push('\t');
        out.push_str(&step.network().map_or_else(|| "-".to_owned(), display_name));
        out.push('\n');
    }
    out
}

/// `NetworkProvisioner` の失敗の `code` 文字列を `ErrorCode` に戻す（未知は `Internal`。fail-closed の既定ではなく分類のみ）。
fn network_error_code(code: &str) -> ErrorCode {
    ErrorCode::from_name(code).unwrap_or(ErrorCode::Internal)
}

/// 名前を無害化して `sep` でつなぐ。先頭 [`MAX_INFO_NAMES`] 件だけを出し、残りは件数で示す。
pub(in crate::commands) fn join_names(names: &[String], sep: &str) -> String {
    let shown: Vec<String> = names
        .iter()
        .take(MAX_INFO_NAMES)
        .map(|n| display_name(n))
        .collect();
    let mut out = shown.join(sep);
    let more = names.len().saturating_sub(MAX_INFO_NAMES);
    if more > 0 {
        out.push_str(&format!(" (+{more} more)"));
    }
    out
}

/// 参照元と参照先の名前（`web -> db`）。
pub(super) fn name_pair(from: &str, to: &str) -> String {
    format!("{} -> {}", display_name(from), display_name(to))
}

/// 起動順の計画の失敗の文言（循環の経路・未定義の依存先の名前を無害化して添える。`up` と `down` で同じ。STACK-2・ERR-1）。
pub(in crate::commands) fn plan_failure_message(e: &DependsOnError) -> String {
    let subject = match e {
        DependsOnError::Cycle { path } => join_names(path, " -> "),
        DependsOnError::UnknownDependency {
            service,
            dependency,
        } => name_pair(service, dependency),
        _ => return e.message().to_owned(),
    };
    format!("{}: {subject}", e.message())
}

/// 失敗の固定文言に、該当するサービス名・ネットワーク名を添える（STACK-8・ERR-1・SEC-1）。
///
/// 名前は TOML 由来で untrusted のため、stack の `Display` には出ない。必ず [`display_name`] を通してここで添える。
/// 全体の長さは `CliError::new` が制限し、切れたら `truncated` を付ける。
fn failure_message(e: &UpError) -> String {
    let subject = match e {
        UpError::Launch { service, source } => {
            format!("{} ({})", display_name(service), source.message())
        }
        UpError::NetworkProvision { network, source } => {
            format!("{} ({})", display_name(network), source.message())
        }
        UpError::Plan(plan) => return plan_failure_message(plan),
        UpError::Wait(
            DependencyWaitError::WaitTimeout {
                service,
                dependency,
                ..
            }
            | DependencyWaitError::UnsupportedCondition {
                service,
                dependency,
                ..
            }
            | DependencyWaitError::Observe {
                service,
                dependency,
                ..
            },
        ) => name_pair(service, dependency),
        UpError::Network(NetworkPlanError::NotDefined { service, network }) => {
            name_pair(service, network)
        }
        UpError::Network(
            NetworkPlanError::MultipleNetworks { service: name }
            | NetworkPlanError::InvalidName { network: name }
            | NetworkPlanError::UnsupportedDriver { network: name },
        ) => display_name(name),
        _ => return e.message().to_owned(),
    };
    format!("{}: {subject}", e.message())
}

/// 失敗を構造化エラーへ写す。
fn failure_exit(f: &UpFailure) -> CliExit {
    let e = f.error();
    let code = match e {
        // ネットワーク側の失敗は `source.code()`（ERR-1 の文字列）をそのまま運ぶ。`exit_code` は常に 1 で、
        // 使うと NOT_FOUND・UNIMPLEMENTED 等が INTERNAL に潰れる（ERR-1・#4734）。未知の文字列は INTERNAL。
        UpError::NetworkProvision { source, .. } => network_error_code(source.code()),
        _ => error_code_for_exit(e.exit_code().get()),
    };
    CliExit::Error(CliError::new(
        code,
        format!("{}{}", failure_message(e), launched_suffix(f)),
    ))
}

/// 起動済みのサービス名の添え書き（空なら空文字列。件数を制限する）。
///
/// stderr へ直接 `eprintln!` せず、エラーの `message` に含めて main の期限つき出力経路で出す（満杯の pipe / socket で
/// main が止まらないため。REPAIR-5・#4734）。
fn launched_suffix(f: &UpFailure) -> String {
    if f.launched().is_empty() {
        return String::new();
    }
    format!(
        "; launched {} service(s) before the failure: {}",
        f.launched().len(),
        join_names(f.launched(), ", ")
    )
}

/// 全サービスの `ports` を、子の `create` と同じ検証関数（`check_network_options`）で副作用の前に検証する。
/// 接続先は stack の `plan_networks` の決定（サービスごとに高々 1 つ）に従う。計画自体の失敗は、先に呼ぶ
/// `check_up` が報告するため、ここでは検証しない。
fn check_ports(
    services: &BTreeMap<String, Service>,
    networks: &BTreeMap<String, fandhe_container_stack::schema::Network>,
) -> Result<(), CliError> {
    let Ok(plan) = plan_networks(services, networks) else {
        return Ok(());
    };
    for (name, spec) in services {
        if spec.ports.is_empty() {
            continue;
        }
        let args = CreateNetworkArgs {
            network: plan.attachment_for(name).map(|a| a.name().to_owned()),
            publish: spec.ports.clone(),
            ..CreateNetworkArgs::default()
        };
        check_network_options(&args, resolve_install_privilege)
            .map_err(|e| CliError::new(e.code(), e.message()))?;
    }
    Ok(())
}

/// pasta のグローバルフラグ（子の `create` の前置き）。
fn pasta_args(global: &GlobalArgs) -> Vec<OsString> {
    match &global.pasta {
        Some(PastaSource::Path(p)) => vec!["--pasta-path".into(), p.as_os_str().to_owned()],
        Some(PastaSource::PathSearch) => vec!["--pasta-path-search".into()],
        None => vec![],
    }
}

/// 子の CLI に前置きするグローバルオプション（`--root`・`--plugin-path-search`）。
pub(in crate::commands) fn child_globals(global: &GlobalArgs) -> Vec<OsString> {
    let mut v = Vec::new();
    if let Some(root) = &global.root {
        v.push("--root".into());
        v.push(root.as_os_str().to_owned());
    }
    if global.plugin_path_search {
        v.push("--plugin-path-search".into());
    }
    v
}

/// `up` の本体。成功出力は注入された書き込み先 `stdout` へ書く。`commands::run` が渡す process の stdout は期限つきの
/// 書き手（`BoundedStdout`）で、満杯の pipe / socket での無期限停止を防ぐ（REPAIR-5・#4734）。
pub(super) fn run_up(global: &GlobalArgs, args: &UpArgs, stdout: &mut dyn Write) -> CliExit {
    // 1. 入力とプロジェクト名。
    let LoadedProject {
        toml,
        project,
        project_dir,
    } = match load_project(&args.file, args.project_name.as_deref()) {
        Ok(p) => p,
        Err(e) => return e,
    };

    // 2. 有効サービス・依存閉包。
    let mut services = match select_services(&toml, args) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let volume_plan = match volumes::plan(&project, &services, &toml.volumes) {
        Ok(p) => p,
        Err(e) => return CliExit::Error(e),
    };
    // 計画に写したので外す（`create_argv` は、写す先の無いフィールドとして `volumes` を断る）。
    for spec in services.values_mut() {
        spec.volumes.clear();
    }

    // pasta フラグの整合: ユーザー定義ネットワークに付くサービスが無ければ、ストアに触れる前に拒否する。
    // 参照名の検証（予約名・未定義）は、下の `check_up` が副作用の前に行う。
    if global.pasta.is_some() && services.values().all(|s| s.networks.is_empty()) {
        return err(
            ErrorCode::InvalidArgument,
            "pasta flags require a service on a user-defined network",
        );
    }

    // pasta の未設定（ユーザー定義ネットワークがあるのに pasta のフラグが無い等）は、子の `create` と同じ判定
    // （`create_pasta::decide`）で、ネットワーク作成・サービス起動の前に拒否する（STACK-8・NET-9・#4734）。
    if services.values().any(|s| !s.networks.is_empty()) {
        let install = match detect_install() {
            Ok(i) => i,
            Err(e) => return from_trait(&e),
        };
        match decide_pasta(global.pasta.as_ref(), true, install) {
            Err(e) => return from_trait(&e),
            // 実行ファイルの存在・権限・版数も副作用の前に確かめる（子の `create` の再検証は維持する。警告の出力は子に任せる）。
            Ok(Some(source)) => {
                if let Err(e) = resolve_source(source, std::env::var_os("PATH").as_deref()) {
                    return from_trait(&e);
                }
            }
            Ok(None) => {}
        }
    }

    // 3. ストアを開き、全サービスを事前検査する。
    let (store, state_root) = match open_state(global) {
        Ok(v) => v,
        Err(e) => return e,
    };
    // イメージストアの open・参照解決・config の読み取りと env_files の読み取りは、応答しない FS で main が止まらないよう
    // 全体を期限つきの作業スレッドで行う（REPAIR-5・STACK-8）。期限切れの作業は CLI の終了で破棄される。
    let recorder = Arc::new(OpRecorder::new());
    let prepared_all = prepare_all_bounded(
        &project,
        &project_dir,
        &args.image_root,
        &services,
        &recorder,
    );
    // 子の `create` / `start` の組より前に、この時点までの写しを 1 組書く（作業スレッドの終わりは待たない。REPAIR-4・REPAIR-5）。
    export_ops(&recorder, std::env::var_os(OP_LOG_ENV).as_deref());
    let prepared_all = match prepared_all {
        Ok(v) => v,
        Err(e) => return CliExit::Error(e),
    };
    let mut prepared: BTreeMap<String, Prepared> = BTreeMap::new();
    for (name, p) in prepared_all {
        match read_status(&store, &p.id) {
            Ok(o)
                if o.state
                    != fandhe_container_stack::depends_on::wait::DependencyObservation::Absent =>
            {
                return err(
                    ErrorCode::AlreadyExists,
                    format!(
                        "a container for the service already exists ({})",
                        display_name(&name)
                    ),
                );
            }
            Ok(_) => {}
            Err(f) if f.timed_out => {
                return err(
                    ErrorCode::Timeout,
                    "container state read did not finish within the deadline",
                );
            }
            Err(f) if f.busy => {
                return err(ErrorCode::ResourceExhausted, "state read workers are busy");
            }
            Err(_) => return err(ErrorCode::Internal, "container state could not be read"),
        }
        prepared.insert(name.clone(), p);
    }

    // 3b. 起動順（循環・未定義・`completed`）とネットワークの計画を、`up()` の冒頭と同じ検査で副作用の前に確かめる（STACK-8）。
    let up_project = UpProject {
        services: &services,
        networks: &toml.networks,
    };
    if let Err(f) = check_up(&up_project) {
        return failure_exit(&f);
    }
    let cli_exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => {
            return err(
                ErrorCode::FailedPrecondition,
                "cannot resolve the cli executable path",
            );
        }
    };

    // `ports`（`--publish`）の意味検証を副作用の前に行う（構文・ユーザー定義ネットワークとの組・rootless のみ）。
    // 子の `create` が同じ検証でネットワーク作成後に拒否する事態を防ぐ（STACK-8・NET-9・SEC-1・#4734）。
    if let Err(e) = check_ports(&services, &toml.networks) {
        return CliExit::Error(e);
    }

    // 3c. named volume の bind mount も、`start` で初めて落ちないよう副作用の前に検査する（STACK-8・SEC-1）。
    let volume_root = match volumes::bind_all(
        &volume_plan,
        &mut prepared,
        &state_root,
        resolve_install_privilege,
    ) {
        Ok(r) => r,
        Err(e) => return CliExit::Error(e),
    };

    // 同じプロジェクトの並行する `up` を排他する。ロックファイルは状態ルートに `.stack` を作るため、拒否経路（事前検査）が
    // すべて済んでから取る（拒否は副作用ゼロ。STACK-8・SEC-1・#4734）。取った後に、待っていた間に別の `up` が
    // 記録を作っていないかを再確認する。create / start の完了（この関数の終わり）まで保持する。
    let lock_root = state_root.clone();
    let lock_project = project.as_str().to_owned();
    let _project_lock = match super::bundle::bounded_io(PREPARE_TIMEOUT, move || {
        ProjectLock::acquire(&lock_root, &lock_project)
    }) {
        Ok(l) => l,
        Err(e) => return CliExit::Error(e),
    };
    for (name, p) in &prepared {
        match read_status(&store, &p.id) {
            Ok(o)
                if o.state
                    != fandhe_container_stack::depends_on::wait::DependencyObservation::Absent =>
            {
                return err(
                    ErrorCode::AlreadyExists,
                    format!(
                        "a container for the service already exists ({})",
                        display_name(name)
                    ),
                );
            }
            Ok(_) => {}
            Err(f) if f.timed_out => {
                return err(
                    ErrorCode::Timeout,
                    "container state read did not finish within the deadline",
                );
            }
            Err(f) if f.busy => {
                return err(ErrorCode::ResourceExhausted, "state read workers are busy");
            }
            Err(_) => return err(ErrorCode::Internal, "container state could not be read"),
        }
    }

    // サービスの bundle を別の ID の記録が指していれば、作り直して壊す前に断る（STACK-8・SEC-1・#5949）。
    let scan_store = Arc::clone(&store);
    let scan_root = state_root.clone();
    let targets: Vec<(String, String)> = prepared
        .iter()
        .map(|(name, p)| (name.clone(), p.id.as_str().to_owned()))
        .collect();
    if let Err(e) = super::bundle::bounded_io(PREPARE_TIMEOUT, move || {
        super::bundle::check_not_shared(scan_store.as_ref(), &scan_root, &targets)
    }) {
        return CliExit::Error(e);
    }

    // 4. 副作用はここから。ボリュームは、同じ ID のコンテナが無いと確かめ終えたここで attach する。
    if let Some(root) = volume_root {
        let recorder = Arc::new(OpRecorder::new());
        let provisioned = volumes::provision(root, &mut prepared, &store, &recorder);
        export_ops(&recorder, std::env::var_os(OP_LOG_ENV).as_deref());
        if let Err(e) = provisioned {
            return CliExit::Error(e);
        }
    }
    let ledger: SharedLedger = Rc::new(std::cell::RefCell::new(Ledger::default()));
    let (create_deadline, start_deadline) = LauncherConfig::production_deadlines();
    let mut launcher = ProductionServiceLauncher::new(LauncherConfig {
        cli_exe,
        global_args: child_globals(global),
        pasta_args: pasta_args(global),
        image_root: args.image_root.clone(),
        unpack: args.unpack,
        state_root,
        store: store.clone(),
        prepared,
        ledger: Rc::clone(&ledger),
        create_deadline,
        start_deadline,
    });
    let mut provisioner = ProductionNetworkProvisioner::new(global, resolve_install_privilege);
    let mut observer = StateObserver::new(std::sync::Arc::clone(&store), Rc::clone(&ledger));
    let mut health = StateHealth::new(std::sync::Arc::clone(&store), Rc::clone(&ledger));
    let mut clock = UpClock::new();
    match up(
        &up_project,
        &mut launcher,
        &mut provisioner,
        &mut observer,
        &mut health,
        &mut clock,
        &UpPolicy::default(),
    ) {
        Ok(report) => write_success(stdout, &render_success(&report)),
        Err(f) => failure_exit(&f),
    }
}

/// 成功の表を `stdout` へ書く。書き込みの期限切れは `TIMEOUT`、ほかの失敗は `INTERNAL`（`up` と `down` で同じ）。
pub(in crate::commands) fn write_success(stdout: &mut dyn Write, out: &str) -> CliExit {
    match stdout
        .write_all(out.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => CliExit::Success,
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => CliExit::failed(ErrorCode::Timeout),
        Err(_) => CliExit::failed(ErrorCode::Internal),
    }
}

#[cfg(test)]
#[path = "../../../../stack/tests/support/evil_names.rs"]
mod evil_names;

#[cfg(test)]
mod tests {
    use super::evil_names::evil_names;
    use super::*;
    use crate::commands::CommandKind;
    use fandhe_container_stack::cli::up::{
        LaunchError, LaunchRequest, LaunchedService, NetworkProvisionError, NetworkProvisioner,
        NetworkRequest, ProvisionedNetwork, ServiceLauncher,
    };
    use fandhe_container_stack::depends_on::wait::{
        DependencyObservation, DependencyObserver, ObserveError, WaitPolicy,
    };
    use fandhe_container_stack::depends_on::{HealthSource, HealthSourceError, ObservedHealth};
    use fandhe_container_stack::schema::{DependsOnCondition, Network};

    /// CLI-2・#4638: `up` は日常操作で、`setup` を参照しない（区分の分類漏れの照合は commands の試験が担う）。
    #[test]
    fn cli2_4638_up_is_a_daily_command() {
        assert_eq!(super::super::super::Command::Up.kind(), CommandKind::Daily);
    }

    /// STACK-8・NET-9・SEC-1・#4734: `ports` の不正な構文・ネットワークなしの公開は、副作用の前の検査で
    /// `INVALID_ARGUMENT` になる（権限の解決より前に拒否されるため環境に依らない）。
    #[test]
    fn stack8_4734_check_ports_rejects_before_any_side_effect() {
        let svc = |ports: &[&str], nets: &[&str]| Service {
            image: Some("x".to_owned()),
            ports: ports.iter().map(|s| (*s).to_owned()).collect(),
            networks: nets.iter().map(|s| (*s).to_owned()).collect(),
            ..Service::default()
        };
        let defs = BTreeMap::from([(
            "n".to_owned(),
            fandhe_container_stack::schema::Network::default(),
        )]);
        // 構文不正。
        let bad = BTreeMap::from([("a".to_owned(), svc(&["not a port"], &["n"]))]);
        let e = check_ports(&bad, &defs).expect_err("syntax");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        // ネットワークなしの公開。
        let nonet = BTreeMap::from([("a".to_owned(), svc(&["8080:80"], &[]))]);
        let e = check_ports(&nonet, &defs).expect_err("no network");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        // 後ろのサービスの不正も見つける（先頭が正常でも全件を検査する）。
        let later = BTreeMap::from([
            ("a".to_owned(), svc(&[], &[])),
            ("b".to_owned(), svc(&["zzz"], &["n"])),
        ]);
        assert_eq!(
            check_ports(&later, &defs).expect_err("later").code(),
            ErrorCode::InvalidArgument
        );
        // ports なしは何も解決せず通る。
        check_ports(&BTreeMap::from([("a".to_owned(), svc(&[], &[]))]), &defs).expect("none");
    }

    /// STACK-8・SEC-1・#3651・#4638: 表示用の名前は制御文字・bidi 制御を無害化し、長さを制限する。
    #[test]
    fn stack8_4638_display_name_sanitizes_and_truncates() {
        assert_eq!(display_name("a\u{1b}[31mb"), "a\\u{1b}[31mb");
        assert_eq!(display_name("x\u{202e}y"), "x\\u{202e}y");
        let long = "あ".repeat(200);
        assert!(display_name(&long).len() <= MAX_PS_NAME_BYTES);
        assert!(display_name(&long).chars().all(|c| c == 'あ'));
    }

    /// STACK-8・#4638: 成功の出力は固定ヘッダと起動順の行。
    #[test]
    fn stack8_4638_render_success_header_only_for_empty_report() {
        assert_eq!(
            render_success(&UpReport::default()),
            "SERVICE\tCONTAINER\tNETWORK\n"
        );
    }

    /// STACK-8・SEC-1・#4638: TOML は FIFO で止まらず、通常ファイル以外・無いファイルを固定文言で拒否する。
    #[test]
    fn sec1_4638_project_file_must_be_a_regular_file() {
        let dir = std::env::temp_dir().join(format!("fc-up-run-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let missing = read_project_file(&dir.join("nope.toml"));
        assert!(matches!(missing, Err(CliExit::Error(ref e)) if e.code() == ErrorCode::NotFound));
        let as_dir = read_project_file(&dir);
        assert!(
            matches!(as_dir, Err(CliExit::Error(ref e)) if e.code() == ErrorCode::InvalidArgument)
        );
        let ok = dir.join("ok.toml");
        std::fs::write(&ok, "[services.a]\nimage = \"x\"\n").expect("write");
        assert!(read_project_file(&ok).is_ok());
        let bad = dir.join("bad.toml");
        std::fs::write(&bad, "[services.a]\nunknown = 1\n").expect("write");
        assert!(
            matches!(read_project_file(&bad), Err(CliExit::Error(ref e)) if e.code() == ErrorCode::InvalidArgument)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 偽の実行側。起動は必ず成功し、依存先の観測は `.0` を返す。ネットワークの用意と health の観測は呼ばれない前提。
    #[derive(Clone)]
    struct Fake(Result<DependencyObservation, ObserveError>);

    impl ServiceLauncher for Fake {
        fn launch(&mut self, r: &LaunchRequest<'_>) -> Result<LaunchedService, LaunchError> {
            Ok(LaunchedService::new(r.service(), "id"))
        }
    }

    impl DependencyObserver for Fake {
        fn observe(&mut self, _: &str) -> Result<DependencyObservation, ObserveError> {
            self.0.clone()
        }
    }

    impl NetworkProvisioner for Fake {
        fn ensure(
            &mut self,
            _: &NetworkRequest<'_>,
        ) -> Result<ProvisionedNetwork, NetworkProvisionError> {
            panic!("no network may be provisioned")
        }
    }

    impl HealthSource for Fake {
        fn observe(&mut self, _: &str) -> Result<Option<ObservedHealth>, HealthSourceError> {
            panic!("no health may be observed")
        }
    }

    const ABSENT: Fake = Fake(Ok(DependencyObservation::Absent));

    /// 本物の `up()` を `fake` で失敗させ、`failure_exit` が返す構造化エラーを得る。
    fn up_error(
        services: &[(String, Service)],
        net: Option<(&str, &str)>,
        fake: &Fake,
    ) -> CliError {
        let services = services.iter().cloned().collect();
        let networks = net
            .map(|(name, driver)| {
                let driver = Some(driver.to_owned());
                (
                    name.to_owned(),
                    Network {
                        driver,
                        external: None,
                    },
                )
            })
            .into_iter()
            .collect();
        let project = UpProject {
            services: &services,
            networks: &networks,
        };
        let ms = std::time::Duration::from_millis;
        let policy = UpPolicy {
            started: WaitPolicy::new(ms(1), ms(5)).expect("policy"),
            ..UpPolicy::default()
        };
        let [mut launcher, mut net, mut obs, mut health] = std::array::from_fn(|_| fake.clone());
        let mut clock = UpClock::new();
        let f = up(
            &project,
            &mut launcher,
            &mut net,
            &mut obs,
            &mut health,
            &mut clock,
            &policy,
        )
        .expect_err("up must fail");
        match failure_exit(&f) {
            CliExit::Error(e) => e,
            other => panic!("unexpected: {other:?}"),
        }
    }

    fn svc(name: &str, deps: &[(&str, DependsOnCondition)], nets: &[&str]) -> (String, Service) {
        let service = Service {
            depends_on: deps.iter().map(|(n, c)| ((*n).to_owned(), *c)).collect(),
            networks: nets.iter().map(|s| (*s).to_owned()).collect(),
            ..Service::default()
        };
        (name.to_owned(), service)
    }

    /// `evil_names` の表示形（同じ順。制御文字と bidi 制御はエスケープ、長い名前は 253 バイト）。
    fn evil_shown() -> Vec<String> {
        let controls: String = ('\u{1}'..='\u{9f}')
            .filter(|c| c.is_control())
            .map(|c| match c {
                '\t' => "\\t".to_owned(),
                '\n' => "\\n".to_owned(),
                '\r' => "\\r".to_owned(),
                c => format!("\\u{{{:x}}}", u32::from(c)),
            })
            .collect();
        vec![
            "a\\nb".to_owned(),
            "a\\u{1b}[31mb".to_owned(),
            "a\\u{202e}b".to_owned(),
            format!("a{controls}b"),
            "a".repeat(253),
        ]
    }

    /// STACK-8・STACK-2・ERR-1・SEC-1・#5766: ネットワークの計画・起動順の計画・依存待ちの失敗は、該当する名前を無害化して
    /// 添える。code と終了コードは変わらない。
    #[test]
    fn stack8_5766_failures_name_the_subject_sanitized() {
        use DependsOnCondition::{Completed, Started};
        const INVALID: (ErrorCode, u8) = (ErrorCode::InvalidArgument, 2);
        const UNSUPPORTED: (ErrorCode, u8) = (ErrorCode::Unimplemented, 8);
        let broken = Fake(Err(ObserveError::new("X", "y")));
        let (evil, shown) = (evil_names(), evil_shown());
        assert_eq!(evil.len(), shown.len());
        for (n, s) in evil.iter().zip(&shown) {
            let db = svc(n, &[], &[]);
            let started = [svc("web", &[(n, Started)], &[]), db.clone()];
            let after = format!("; launched 1 service(s) before the failure: {s}");
            let check = |e: CliError, (code, exit): (ErrorCode, u8), message: String| {
                assert_eq!(e.message(), message);
                assert_eq!((e.code(), e.exit_code().get()), (code, exit));
                assert!(!e.message_truncated());
            };
            check(
                up_error(&[svc(n, &[], &["n1", "n2"])], None, &ABSENT),
                UNSUPPORTED,
                format!("a service may join at most one network: {s}"),
            );
            check(
                up_error(&[svc(n, &[], &[n])], None, &ABSENT),
                INVALID,
                format!("service references an undefined network: {s} -> {s}"),
            );
            check(
                up_error(&[svc("web", &[], &[n])], Some((n, "bridge")), &ABSENT),
                INVALID,
                format!("network name is reserved or malformed: {s}"),
            );
            check(
                up_error(&[svc("web", &[], &["n1"])], Some(("n1", "x")), &ABSENT),
                UNSUPPORTED,
                "network driver is not supported: n1".to_owned(),
            );
            check(
                up_error(&started[..1], None, &ABSENT),
                INVALID,
                format!("depends_on references an undefined service: web -> {s}"),
            );
            check(
                up_error(&[svc("web", &[(n, Completed)], &[]), db], None, &ABSENT),
                UNSUPPORTED,
                format!("dependency condition is not supported yet: web -> {s}"),
            );
            check(
                up_error(&started, None, &ABSENT),
                (ErrorCode::Timeout, 7),
                format!("timed out waiting for a dependency condition: web -> {s}{after}"),
            );
            check(
                up_error(&started, None, &broken),
                (ErrorCode::Internal, 1),
                format!("failed to observe a dependency: web -> {s}{after}"),
            );
        }
    }

    /// `names` を順にたどって先頭へ戻る循環の失敗。
    fn cycle_error(names: &[String]) -> CliError {
        let services: Vec<_> = (0..names.len())
            .map(|i| {
                let next = names[(i + 1) % names.len()].as_str();
                svc(&names[i], &[(next, DependsOnCondition::Started)], &[])
            })
            .collect();
        up_error(&services, None, &ABSENT)
    }

    /// STACK-8・STACK-2・ERR-1・SEC-1・#5766: 循環の経路は先頭 8 件までで、残りは件数で示す。エスケープで伸びて全体の上限を
    /// 超えたら `truncated` が付き、code と終了コードは変わらない。
    #[test]
    fn stack8_5766_cycle_path_is_capped() {
        let names = |n: usize| (0..n).map(|i| format!("s{i:03}")).collect::<Vec<_>>();
        let long: Vec<String> = (0..9)
            .map(|i| format!("{i}{}", "\u{1b}".repeat(252)))
            .collect();
        let long_path: Vec<String> = (0..8)
            .map(|i| format!("{i}{}", "\\u{1b}".repeat(252)))
            .collect();
        let full = format!("depends_on contains a cycle: {}", long_path.join(" -> "));
        for (path, message, truncated) in [
            (
                names(7),
                "depends_on contains a cycle: s000 -> s001 -> s002 -> s003 -> s004 -> s005 -> s006 -> s000",
                false,
            ),
            (
                names(200),
                "depends_on contains a cycle: s000 -> s001 -> s002 -> s003 -> s004 -> s005 -> s006 -> s007 (+193 more)",
                false,
            ),
            (long, &full[..4096], true),
        ] {
            let e = cycle_error(&path);
            assert_eq!(e.message(), message);
            assert_eq!(e.message_truncated(), truncated);
            assert_eq!(e.to_json_line().contains("\"truncated\":true"), truncated);
            assert_eq!(
                (e.code(), e.exit_code().get()),
                (ErrorCode::InvalidArgument, 2)
            );
        }
    }
}

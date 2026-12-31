//! supervisor の bin を委譲 scope で起動し、結果の 1 行を期限付きで受け取るクライアント
//! （TASK-79・CLI-1・CRI-2・CORE-1・SUP-1・REPAIR-2・REPAIR-3・REPAIR-4・REPAIR-5・ERR-1・ERR-2・MS-6）。
//!
//! 呼び出し側の `start`（`commands::supervisor_start`）と plugin-cri の `CoreLifecycleRuntime::start` が共有する
//! （plugin-cri が複製しないためここに置く。REPAIR-1）。呼び出し側は特権を持たず、コンテナの子を fork しない。
//! `oci_runtime::start`（起動権の予約・launch・Running の記録）を呼ぶ層は supervisor 側にあり、呼び出し側は
//! [`crate::start_contract`] の契約どおりに supervisor を spawn して結果の 1 行
//! （`FCSUP1 OK <pid>` / `FCSUP1 ERR <CODE> <exit> <msg>`）を受け取り、終了コードへ写すだけである。
//! 呼び出し側は `start` で状態を書かない。したがって、起動や受信に失敗してもプロセスのいない Running を残す経路は無い。
//! 報告の復号は契約の型（`StartReport::decode`）に任せ、ここで書式を組まない・割らない（REPAIR-2）。
//!
//! # 契約の要点（呼び出し側の責務。詳細は `start_contract` の module doc）
//! argv・環境・stdio・プロセスグループは `start_contract` の契約どおりに `configure_common`・`configure`・`scoped_command` が
//! 組む（環境は `env_clear` の後に固定 `PATH` と `XDG_RUNTIME_DIR` だけ。stderr は null。各項目の詳細は各関数の doc）。
//!
//! # 委譲スコープでの起動（CORE-3・CORE-4・SEC-5）
//! supervisor は `systemd-run --user --scope --quiet -p Delegate=yes --`（`start_contract::USER_SCOPE_WRAPPER_ARGS`）で包み、
//! 新しい scope で一人で動かす（理由は同定数の doc）。scope の取得時間も受信期限（58.9 秒）に含まれる。
//! fail-closed（呼び出し側の cgroup の下に子 cgroup を作る案へは落とさない）の判定はすべて spawn の前に行う
//! （内訳は `resolve_with_status` の doc）。委譲が効いていない場合の判定は supervisor の `detect` / `prepare` が行い、
//! その報告を `map_received` が写す。
//!
//! # 期限と子の扱い（REPAIR-5）
//! - 受信期限は `production_deadline`（既定 58.9 秒。`TIMEOUT`・`INTERNAL` の区別は `start_contract` の `cli_receive_deadline` の doc）。
//! - supervisor は報告の後も生き続け stdout を閉じないため、EOF を待たず 1 行の受信で完了とみなす。
//! - どの枝でも子を `wait` しない。supervisor は CLI より長く生きる前提で、期限切れでも kill しない
//!   （kill すると起動権の予約や子プロセスを宙に浮かせる。後始末は supervisor の責務。利用者は `state` で確かめる）。
//!
//! # 待機中のシグナル（CLI-1・ERR-2・REPAIR-5・PLUG-7）
//! 結果待ちの間に SIGINT・SIGTERM・SIGHUP を受けたときの扱いは、現状の挙動を契約とする（Linux のみ。
//! `tests/start_signal_interrupt.rs` が具体値で固定する）。
//! - CLI: `signals` の固定ハンドラが plugin へ転送してから同じシグナルを自分へ再送し、シグナル終了する
//!   （`ExitStatus::signal()` が 2 / 15 / 1、`code()` は `None`。シェル上は 128+N）。`main` へ戻らないため stderr に
//!   構造化エラーの JSON は出ず、stdout も空で、この起動の op ログ（`FANDHE_CONTAINER_OP_LOG`）の行も書かれない（REPAIR-4 の観測の穴）。
//!   残せない理由: ハンドラは async-signal-safe な操作しか使えないが、op ログの出力は JSON の組み立て（割り当て）と
//!   symlink・ハードリンク・親の検証つきの open を伴う。後続の候補は、事前に開いた fd と固定バッファへハンドラから
//!   `write(2)` だけを行う案と、結果待ちの間だけ再送を遅らせ待機側が書いてから再送する案（#2132）。
//! - supervisor: plugin の登録表に載らず転送されない。`process_group(0)` で別グループのため、端末から前面グループへ
//!   配送される SIGINT・SIGHUP も届かない。start を続け、結果の 1 行を書くときは読み手が居らず EPIPE になる
//!   （std は SIGPIPE を無視する）が、報告の失敗を構造化ログへ出して監視・後始末を続ける。
//! - 状態: supervisor が成功すれば Running を記録し、失敗すれば自分の後始末の規則で Created へ戻す。
//!   利用者は `state`・`list` で確かめる（期限切れの `TIMEOUT` と同じ案内）。
//! - 起動時に `SIG_IGN` を継承したシグナルはハンドラが入らず無視され、待機は期限まで続く。
//! - 待機の取り消しを supervisor へ伝える経路は無い。#2058 の制御チャネルが入った後の将来課題とする。
//!
//! # 未実装・簡易実装（REPAIR-3）
//! - supervisor の fd 2 へ直接書かれるもの（core の診断・panic のメッセージ等）は保存されない（stderr が null のため捨てられる。
//!   範囲は `supervisor_log` の「未実装・残余」。`legacy_tiocsti` の警告は supervisor のログへ残る。#2008）。
//! - 親から継承した CLOEXEC の無い fd は CLI では閉じない（supervisor の bin の入口が閉じる。SEC-1）。
//! - 実機での通し確認は未実施: 特権ランチャー経由の起動（SUP-14。#538・#539）と、委譲 cgroup の準備で拒否されないか
//!   （#2062。`tests/supervisor_bin_real.rs` は実機前提）。実行ファイルの解決は `supervisor_path_beside`、ランチャーの選択は
//!   `resolve_with_status` の doc。
//! - 1 行も無いまま EOF のとき、supervisor の異常終了と systemd-run の失敗（D-Bus 接続の失敗等）を区別できない
//!   （制御チャネル #2058 の後の課題）。死んだソケットと backlog 満杯だけは `resolve` の事前の実 connect が spawn の前に
//!   止める（`docs/design/user-manager-connect-precheck.md`）。
//! - 固定候補の外にある `systemd-run` には未対応（`PATH` は探さない。理由は `crate::systemd_run`）。NixOS の store が
//!   group 書き込み可・sticky の祖先として拒否される可能性があり、実機での確認と扱いはオーナー判断待ち（#2133）。
//! - 試験専用の差し替えと、plugin-cri から使うときの前提（`XDG_RUNTIME_DIR`。#1869）は `SupervisorLaunch` の doc。

use std::ffi::OsStr;
use std::io::Read;
use std::num::NonZeroU32;
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use fandhe_container_core::audit_log::AuditCoveragePolicy;
use fandhe_container_core::oci_runtime::{
    LifecycleOp, OciRuntimeError, PodShmSource, StartTimeouts,
};
use fandhe_container_core::plugin_trust::{PluginTrustErrorKind, check_owner_and_mode};
use fandhe_container_core::traits::{ContainerId, ContainerLogPath, ErrorCode};

use crate::deadline_read::{ReadStop, read_capped_until};
use crate::launcher::{LAUNCHER_FILE_NAME, SUPERVISOR_FILE_NAME};
use crate::start_contract::{
    MAX_REPORT_LEN, StartReport, StdinOption, USER_SCOPE_WRAPPER_ARGS, cli_receive_deadline,
};
use crate::systemd_run::{
    Identity, SystemdRunRejection, identity_from_status, read_self_status, resolve_systemd_run,
    systemd_run_candidates,
};
use crate::user_scope::{
    USER_MANAGER_PROBE_TIMEOUT, UserManagerConnectError, UserManagerError,
    probe_user_manager_socket, user_manager_env,
};

/// supervisor へ渡す `PATH` の値（固定）。ランチャーの `FIXED_PATH_ENV` と同値で、呼び出し元の `PATH` は渡さない。
const SUPERVISOR_PATH_ENV: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// 時刻に足すとあふれる受信期限（`Duration::MAX` など）を丸める先（約 136 年後。実質的に期限なし）。
///
/// [`read_capped_until`] は期限の前に `until - now` を引くだけで時刻へ足さないため、丸めた期限でもあふれない。
const UNBOUNDED_WAIT: Duration = Duration::from_secs(u32::MAX as u64);

/// 結果チャネルの読み取り結果。
#[derive(Debug, PartialEq, Eq)]
enum Received {
    /// 改行まで、または `MAX_REPORT_LEN` バイトまでの読み取り（復号は呼び出し側）。
    Line(Vec<u8>),
    /// 1 バイトも来ないまま EOF。
    Eof,
    /// 読み取りの失敗。
    ReadError,
    /// 期限内に 1 行が来なかった。
    TimedOut,
}

fn start_error(code: ErrorCode, message: &str) -> OciRuntimeError {
    OciRuntimeError::new(LifecycleOp::Start, code, message)
}

/// 結果の 1 行（最大 `MAX_REPORT_LEN` バイト）を、呼び出し元のスレッドで `within` まで待って読む（REPAIR-5）。
///
/// - スレッドを作らない: supervisor の起動でプロセス数の上限に達していても、届いた報告を読める（REPAIR-4・#5740）
/// - EOF を待たない: supervisor は報告の後も生き続けうるため、1 行の受信で読み終える
/// - 前提: `out` の読み手は自分だけ（[`read_capped_until`] の契約）
/// - 期限の時刻を表せない `within`: panic せず [`UNBOUNDED_WAIT`] に丸めて待つ
fn receive_report(mut out: impl Read + AsFd, within: Duration) -> Received {
    let now = Instant::now();
    let until = now
        .checked_add(within)
        .or_else(|| now.checked_add(UNBOUNDED_WAIT))
        .unwrap_or(now);
    match read_capped_until(&mut out, MAX_REPORT_LEN as u64, until, true) {
        Ok(line) if line.is_empty() => Received::Eof,
        // 改行の無い途中までの行は、復号側が未終端として拒否する。
        Ok(line) => Received::Line(line),
        Err(ReadStop::TimedOut(_)) => Received::TimedOut,
        Err(ReadStop::Io(..)) => Received::ReadError,
    }
}

/// 1 行も無いまま EOF のときの message（supervisor の異常終了と systemd-run の失敗を区別できない。REPAIR-3）。
///
/// stderr を pipe にすれば区別できるが、supervisor の構造化ログが混ざり、CLI の終了後に EPIPE になるため採らない。
const EOF_MESSAGE: &str = "supervisor exited without reporting a start result (systemd-run may have failed to create the user scope)";

/// 受信結果を `start` の結果へ写す（ERR-1・ERR-2）。報告は untrusted として復号で検証済みの値だけを使い、
/// 壊れた報告は `INTERNAL` で fail-closed にする（利用者の引数の誤りではないため `INVALID_ARGUMENT` には写さない）。
/// 委譲が効いていない場合の判定は supervisor の `detect` / `prepare` が行い、その報告をここで写す。
/// 報告の切り詰めの印は [`OciRuntimeError::message_truncated`] へ引き継ぐ（ERR-4）。
fn map_received(received: Received) -> Result<NonZeroU32, OciRuntimeError> {
    const MALFORMED: &str = "supervisor start report is malformed";
    match received {
        Received::Line(bytes) => match StartReport::decode(&bytes) {
            Ok(StartReport::Started { pid }) => Ok(pid),
            Ok(StartReport::Failed { code, message, .. }) => {
                let e = start_error(code, message.as_str());
                Err(if message.is_truncated() {
                    e.with_message_truncated()
                } else {
                    e
                })
            }
            Err(_) => Err(start_error(ErrorCode::Internal, MALFORMED)),
        },
        Received::Eof => Err(start_error(ErrorCode::Internal, EOF_MESSAGE)),
        Received::ReadError => Err(start_error(
            ErrorCode::Internal,
            "failed to read the supervisor start result",
        )),
        Received::TimedOut => Err(start_error(
            ErrorCode::Timeout,
            "supervisor did not report a start result within the deadline; check the container state",
        )),
    }
}

/// `start` の argv に載せる任意の項目（`--audit-policy`・`--cri-log-path`・`--stdin`）。
///
/// 呼び出し側（CLI の `start`・plugin-cri）が supervisor の契約（`crate::start_contract::StartArgs`）の任意引数を
/// 渡すための入口。未指定（`None`）の項目は argv に載らず、supervisor の既定が効く。監査の方針は core のライフサイクル要求ではなく
/// CLI と supervisor の間の契約の値のため、`StartRequest` ではなくここに置く（SEC-4）。
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct StartOptions<'a> {
    /// CRI ログの書き先（plugin-cri だけが指定する。CRI-2・SUP-4）。
    pub cri_log_path: Option<&'a ContainerLogPath>,
    /// 監査の縮退の扱い（`start --audit-policy`。SEC-4）。
    pub audit_policy: Option<AuditCoveragePolicy>,
    /// init の stdin の扱い（`--stdin <open|once>`。plugin-cri だけが指定し、tty のコンテナには指定しない。
    /// SUP-7・SUP-3・CRI-6）。`None` は argv に載せず、`/dev/null` のまま。
    pub stdin: Option<StdinOption>,
    /// pod で共有する `/dev/shm` の元（`--pod-shm <dev>:<ino>:<パス>`。plugin-cri だけが指定する。
    /// supervisor は特権ランチャー経由では拒否する。CRI-2・CORE-3・SEC-1・SEC-5）。`None` は argv に載せない。
    pub pod_shm: Option<&'a PodShmSource>,
    /// pid namespace の TARGET（`--pid-target <コンテナ ID>`。plugin-cri だけが指定する。CRI-2・CORE-3・SEC-1・SEC-5）。`None` は argv に載せない。
    pub pid_target: Option<&'a ContainerId>,
    /// `--guest-cgroup`（MAC-4・CORE-3）。[`start_guest_with_options`] だけが真にする（公開の組み立て口を持たない）。
    guest_cgroup: bool,
}

impl<'a> StartOptions<'a> {
    /// すべて未指定の options。
    pub fn new() -> Self {
        Self::default()
    }

    /// CRI ログの書き先を設定する。
    pub fn with_cri_log_path(mut self, path: Option<&'a ContainerLogPath>) -> Self {
        self.cri_log_path = path;
        self
    }

    /// 監査の縮退の扱いを設定する（`None` は argv に載せない）。
    pub fn with_audit_policy(mut self, policy: Option<AuditCoveragePolicy>) -> Self {
        self.audit_policy = policy;
        self
    }

    /// init の stdin の扱いを設定する（`None` は argv に載せない。SUP-7・CRI-6）。
    pub fn with_stdin(mut self, stdin: Option<StdinOption>) -> Self {
        self.stdin = stdin;
        self
    }

    /// pod で共有する `/dev/shm` の元を設定する（`None` は argv に載せない。CRI-2。本番の呼び出し元は S3〔#4823〕の plugin-cri）。
    pub fn with_pod_shm(mut self, source: Option<&'a PodShmSource>) -> Self {
        self.pod_shm = source;
        self
    }

    /// pid namespace の TARGET を設定する（`None` は argv に載せない。CRI-2）。
    pub fn with_pid_target(mut self, target: Option<&'a ContainerId>) -> Self {
        self.pid_target = target;
        self
    }
}

/// 契約どおりの argv・stdio・環境・cwd を `cmd` に設定する（シェルも文字列連結も使わない）。
/// プロセスグループは設定しない（直接経路は [`configure`]、ランチャー経路は付けない）。
///
/// - argv: `start --root <root> [任意の項目] <id>`。`--restart` は渡さず既定の `no`。`--audit-policy` は CLI の
///   `start --audit-policy` が指定したときだけ載せ、未指定なら supervisor の既定 best-effort が効く。
///   `--cri-log-path`・`--stdin`・`--pod-shm`・`--pid-target` は plugin-cri だけが使い、`--stdin` は tty のコンテナには
///   渡さない（SEC-4・CRI-6）。
/// - 環境: `env_clear` の後に渡すのは許可リストの 2 つだけ。ここで固定の `PATH` を渡し、`XDG_RUNTIME_DIR` は `scoped_command` が足す。
///   supervisor は契約の値を環境から読まず、状態ルートは常に `--root` で受けるため、契約に反しない。cwd は `/`。
/// - stdio: stdin は null、stdout は結果の pipe、stderr は null。呼び出し側の stderr は「失敗時に 1 行の JSON」という契約のため、
///   supervisor のログを混ぜず受け手も置かない。supervisor の構造化ログは supervisor 自身が `<root>/@supervisor-logs/<id>.log*`
///   へ保存し（サイズ上限・世代ローテーションつき。`fandhe_container_supervisor::supervisor_log`。REPAIR-4）、
///   `delete` が後始末する（`stop_delete`）。
fn configure_common(cmd: &mut Command, root: &Path, opts: &StartOptions<'_>, id: &ContainerId) {
    cmd.arg("start").arg("--root").arg(root);
    // 監査の縮退の扱いは CLI が指定したときだけ載せる（SEC-4）。固定語彙の `as_str()` を argv の 1 要素として渡す。
    if let Some(policy) = opts.audit_policy {
        cmd.arg("--audit-policy").arg(policy.as_str());
    }
    // CRI ログの書き先は位置引数（ID）の前に置く（CRI-2・SUP-4）。値は検証済みの型で、argv の 1 要素として渡す。
    if let Some(path) = opts.cri_log_path {
        cmd.arg("--cri-log-path").arg(path.as_str());
    }
    // init の stdin は固定語彙（`open` / `once`）の 1 要素で渡す。tty のコンテナには呼び出し側（cri）が指定しない（D3・CRI-6）。
    if let Some(stdin) = opts.stdin {
        cmd.arg("--stdin").arg(stdin.as_str());
    }
    // pod の共有 `/dev/shm` の元は検証済みの型を `<dev>:<ino>:<パス>` の 1 要素にして渡す（CRI-2）。
    if let Some(source) = opts.pod_shm {
        cmd.arg("--pod-shm")
            .arg(crate::start_contract::pod_shm_arg(source));
    }
    // pid の TARGET は検証済みの ID を 1 要素で渡す（CRI-2）。
    if let Some(target) = opts.pid_target {
        cmd.arg("--pid-target").arg(target.as_str());
    }
    if opts.guest_cgroup {
        cmd.arg("--guest-cgroup");
    }
    cmd.arg(id.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear()
        .env("PATH", SUPERVISOR_PATH_ENV)
        .current_dir("/");
    // 試験用: 偽の cgroup ツリーを supervisor にも見せる（feature 無効のビルドでは渡さない。MAC-4・CORE-3）。
    #[cfg(feature = "cgroup-root-test-support")]
    for name in [
        "FANDHE_CONTAINER_TEST_CGROUP_ROOT",
        "FANDHE_CONTAINER_TEST_CGROUP_SELF",
    ] {
        if let Some(v) = std::env::var_os(name) {
            cmd.env(name, v);
        }
    }
}

/// 直接経路（rootless）の設定: [`configure_common`] に `process_group(0)` を足す。
/// 別のプロセスグループにして、端末の SIGINT / SIGHUP が supervisor に届かないようにする（ランチャー経路は付けない）。
fn configure(cmd: &mut Command, root: &Path, opts: &StartOptions<'_>, id: &ContainerId) {
    configure_common(cmd, root, opts, id);
    cmd.process_group(0);
}

/// CLI の実体パスと同じディレクトリの固定名から特権ランチャーの実行ファイルを決める（`PATH` 探索をしない。純関数）。
fn launcher_path_beside(cli_exe: &Path) -> Result<PathBuf, OciRuntimeError> {
    match cli_exe.parent() {
        Some(dir) if dir.is_absolute() => Ok(dir.join(LAUNCHER_FILE_NAME)),
        _ => Err(start_error(
            ErrorCode::FailedPrecondition,
            "cannot resolve the cli executable path",
        )),
    }
}

/// 隣のランチャーの有無と信頼の判定結果。
///
/// `start`（[`SupervisorLaunch::resolve_beside_with`]）と `doctor` の特権ランチャー診断（SUP-14）が
/// 同じ判定を共有するため公開する（規則を 2 か所に書かない）。
#[derive(Debug, PartialEq, Eq)]
pub enum LauncherPresence {
    /// 無い（rootless のインストール）。
    Absent,
    /// 実体が通常ファイル・実行可能・所有者が root か `euid`・group/other 書き込み不可。
    Trusted(TrustedLauncher),
    /// 在るが信頼条件を満たさない、または読めない（fail-closed。直接経路へ落とさない）。
    Untrusted(LauncherUntrustedReason),
}

/// 信頼できると判定したランチャー（symlink 解決後の実体）の情報。
///
/// `start` は `path` だけを使う。`owner_uid`・`mode` は doctor が setuid root の代替を判定するために使う。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedLauncher {
    /// symlink を解決した実体のパス。
    pub path: PathBuf,
    /// 実体の所有者 uid。
    pub owner_uid: u32,
    /// 実体の `st_mode`（種別ビットを含む）。
    pub mode: u32,
}

/// ランチャーが信頼できない理由（機械可読。doctor の `state` に写す。パス・uid は載せない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LauncherUntrustedReason {
    /// 通常ファイルではない（ディレクトリ等）。
    NotRegularFile,
    /// 実行ビットが無い。
    NoExecuteBit,
    /// 所有者が root でも `euid` でもない。
    FileOwner,
    /// group または other が書き込める。
    FileMode,
    /// 解決できない（リンク切れ・ループ・権限エラー等。エントリ自体は在る）。
    Unresolvable,
    /// 解決後の属性を読めない。
    Unreadable,
}

/// CLI の実体パス `cli_exe` の隣のランチャーを分類する（`start` と `doctor` の共通入口。`PATH` 探索なし）。
///
/// `cli_exe` が絶対パスの親を持たない場合は `FAILED_PRECONDITION`。
pub fn classify_launcher_beside(
    cli_exe: &Path,
    euid: u32,
) -> Result<LauncherPresence, OciRuntimeError> {
    Ok(classify_launcher(&launcher_path_beside(cli_exe)?, euid))
}

/// `path` のランチャーを分類する。祖先は辿らない（特権側の信頼チェーンはランチャーが自分で検証する）。
fn classify_launcher(path: &Path, euid: u32) -> LauncherPresence {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let real = match std::fs::canonicalize(path) {
        Ok(p) => p,
        // 解決失敗でもディレクトリエントリ自体が在る（リンク切れ・ループ・権限エラー等）なら不存在とみなさない
        // （SUP-14: 在るが信頼できないランチャーは fail-closed。直接経路へ黙って落とさない）。
        Err(_) => {
            return match std::fs::symlink_metadata(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => LauncherPresence::Absent,
                _ => LauncherPresence::Untrusted(LauncherUntrustedReason::Unresolvable),
            };
        }
    };
    let Ok(meta) = std::fs::metadata(&real) else {
        return LauncherPresence::Untrusted(LauncherUntrustedReason::Unreadable);
    };
    let mode = meta.permissions().mode();
    if !meta.is_file() {
        return LauncherPresence::Untrusted(LauncherUntrustedReason::NotRegularFile);
    }
    if mode & 0o111 == 0 {
        return LauncherPresence::Untrusted(LauncherUntrustedReason::NoExecuteBit);
    }
    if let Err(e) = check_owner_and_mode(meta.uid(), mode, euid) {
        return LauncherPresence::Untrusted(match e {
            PluginTrustErrorKind::UntrustedOwner => LauncherUntrustedReason::FileOwner,
            _ => LauncherUntrustedReason::FileMode,
        });
    }
    LauncherPresence::Trusted(TrustedLauncher {
        path: real,
        owner_uid: meta.uid(),
        mode,
    })
}

/// 試験用の注入は拒否を足すだけにする（SEC-5・PLUG-11）。注入の本文が `privilege_gate` で拒否・失敗になるなら
/// その本文を返して同じ拒否にする。通るなら実の status（`real`）を返し、ランチャー・user マネージャのソケットの
/// 所有者検査に使う実効 uid を実プロセスから取る（注入で信頼の基準を変えない）。
#[cfg(feature = "start-status-test-support")]
fn injected_or_real_status(
    injected: Option<String>,
    real: impl FnOnce() -> Option<String>,
) -> Option<String> {
    if privilege_gate(injected.as_deref()).is_err() {
        injected
    } else {
        real()
    }
}

/// CLI の実体パスと同じディレクトリの固定名から supervisor の実行ファイルを決める（`PATH` 探索をしない。純関数）。
///
/// `PATH`・環境変数・引数による上書きは作らない。`PATH` 上の symlink から起動されても、Linux の `current_exe()` は
/// `/proc/self/exe` の解決結果（実体のパス）を返すため、実体のディレクトリを見る（配布手順は CLI を launcher・
/// supervisor と同じディレクトリに置く。SUP-14）。同一ユーザーで起動するため CLI と supervisor の間に権限の境界は無く、
/// 実行ファイルの所有者・権限の fd 経由の検証は特権経路のランチャーの責務とする。
fn supervisor_path_beside(cli_exe: &Path) -> Result<PathBuf, OciRuntimeError> {
    match cli_exe.parent() {
        Some(dir) if dir.is_absolute() => Ok(dir.join(SUPERVISOR_FILE_NAME)),
        _ => Err(start_error(
            ErrorCode::FailedPrecondition,
            "cannot resolve the cli executable path",
        )),
    }
}

/// 設定済みの `cmd` を spawn し、結果の 1 行を `receive_within` まで待って `start` の結果へ写す。
///
/// 戻りの `Child` はテストが回収するためのもの。本番の呼び出し側は `wait` せずに drop する（supervisor は
/// CLI より長く生きる。drop は kill しない）。1 行も来ないまま EOF の枝だけ、既に終了した子を 1 回 `try_wait` で回収する
/// （ECHILD 等の失敗は無視する）。
#[cfg(test)]
fn launch_and_receive(
    cmd: Command,
    receive_within: Duration,
) -> (Result<NonZeroU32, OciRuntimeError>, Option<Child>) {
    let (result, child, _) = launch_and_receive_ex(cmd, receive_within);
    (result, child)
}

/// [`launch_and_receive`] に「受信期限が切れたか」を加えたもの。
///
/// 3 つ目の値が `true` のときだけ、supervisor が報告を出さないまま期限を過ぎた。このとき `Child` は結果の
/// pipe の読み端を持ったまま返る（常駐する plugin-cri では、追跡をやめるまで閉じない）。kill はしない（supervisor は
/// 起動権の予約・子プロセス・cgroup を回収中かもしれず、後始末が失われる。CORE-2）。
/// supervisor が `TIMEOUT` を報告した場合（報告を受信できた）は `false` で、supervisor は後始末の途中にいる（SUP-1・REPAIR-5）。
fn launch_and_receive_ex(
    mut cmd: Command,
    receive_within: Duration,
) -> (Result<NonZeroU32, OciRuntimeError>, Option<Child>, bool) {
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let err = if e.kind() == std::io::ErrorKind::NotFound {
                start_error(
                    ErrorCode::FailedPrecondition,
                    "systemd-run is not installed; starting a container requires a systemd user manager",
                )
            } else {
                start_error(
                    ErrorCode::Internal,
                    &format!("failed to spawn the supervisor: {}", e.kind()),
                )
            };
            return (Err(err), None, false);
        }
    };
    let Some(mut stdout) = child.stdout.take() else {
        return (
            Err(start_error(
                ErrorCode::Internal,
                "failed to read the supervisor start result",
            )),
            Some(child),
            false,
        );
    };
    let received = receive_report(&mut stdout, receive_within);
    if received == Received::Eof {
        let _ = child.try_wait();
    }
    let expired = received == Received::TimedOut;
    if expired {
        // 読み端を閉じると、期限の後の supervisor の報告が EPIPE になる。`Child` を持つ間は開けておく。
        child.stdout = Some(stdout);
    }
    (map_received(received), Some(child), expired)
}

/// CLI の受信期限（既定 58.9 秒。supervisor の内部上限 56.9 秒（手順 8 の見込み 39.45 秒〔監査配送 11.45 秒を含む〕+ cgroup 準備 6 秒 + 記録経路の確認 11.45 秒。`result_deadline` 参照） + 受信の猶予 2 秒。REPAIR-5）。
pub fn production_deadline() -> Duration {
    cli_receive_deadline(&StartTimeouts::default())
}

/// rootful 判定と euid の取得（SEC-5）。real / effective / saved / fs の uid のどれかが 0 なら
/// supervisor の `privilege_for_status` と同じ文で `PERMISSION_DENIED`、読めない・壊れた入力は `FAILED_PRECONDITION`。
fn privilege_gate(status_text: Option<&str>) -> Result<u32, OciRuntimeError> {
    match status_text.map(identity_from_status) {
        Some(Identity::Rootless { euid }) => Ok(euid),
        Some(Identity::Rootful) => Err(start_error(
            ErrorCode::PermissionDenied,
            fandhe_container_core::oci_runtime::ROOTFUL_REFUSED_MESSAGE,
        )),
        Some(Identity::Unreadable) | None => Err(start_error(
            ErrorCode::FailedPrecondition,
            "process status is unreadable",
        )),
    }
}

/// systemd-run の解決失敗を `start` の固定文言へ写す（値〔パス〕は載せない）。
fn systemd_run_error(rejection: SystemdRunRejection) -> OciRuntimeError {
    match rejection {
        SystemdRunRejection::NotFound => start_error(
            ErrorCode::FailedPrecondition,
            "systemd-run is not installed; starting a container requires a systemd user manager",
        ),
        _ => start_error(
            ErrorCode::FailedPrecondition,
            "systemd-run is not a trusted executable (must be a regular file owned by root or the current user, not writable by group or others)",
        ),
    }
}

/// user マネージャへ届かない理由を `start` の結果へ写す。
fn user_manager_error(e: UserManagerError) -> OciRuntimeError {
    start_error(ErrorCode::FailedPrecondition, e.message())
}

/// 事前の実 connect の結果を `start` の結果へ写す（#2448 の決定。CORE-3・REPAIR-5）。
///
/// `Refused`（死んだソケット）と `TimedOut`（backlog 満杯。systemd-run も詰まり受信期限を食う）は止め、
/// `Unsupported`・`Failed` は通して systemd-run に任せる。文言は値を載せない固定の英語。
fn user_manager_connect_result(
    r: Result<(), UserManagerConnectError>,
) -> Result<(), OciRuntimeError> {
    match r {
        Ok(()) | Err(UserManagerConnectError::Unsupported | UserManagerConnectError::Failed) => {
            Ok(())
        }
        Err(e @ (UserManagerConnectError::Refused | UserManagerConnectError::TimedOut)) => {
            Err(start_error(ErrorCode::FailedPrecondition, e.message()))
        }
    }
}

/// 本番の systemd-run の解決（固定候補だけ。試験専用の差し替えは呼び出し側の責務で、ここには無い）。
pub fn locate_systemd_run(euid: u32) -> Result<PathBuf, OciRuntimeError> {
    let candidates = systemd_run_candidates();
    let refs: Vec<&Path> = candidates.iter().map(PathBuf::as_path).collect();
    resolve_systemd_run(&refs, euid, Path::new("/")).map_err(systemd_run_error)
}

/// systemd-run で包んだ起動コマンドを組む（シェルも文字列連結も使わない）。内側の設定は [`configure_common`]。
///
/// `launcher` が `Some` のときは supervisor の代わりに特権ランチャーを包む（argv は同じ。ランチャーが検証して転送する）。
/// この経路では `process_group(0)` を付けない: 付けると子がプロセスグループのリーダーになり、ランチャーの入口の
/// `setsid` が `EPERM` で拒否される。systemd-run は同じプロセスで exec するため、ランチャーは CLI の
/// グループの非リーダーのまま `setsid` に成功する。stdio は pty を渡さない（null / pipe / null）。
///
/// systemd-run は scope の登録後に同じプロセスで `execvpe` する（`man systemd-run`・systemd の `src/run/run.c`）ため、
/// 渡した環境もそのまま supervisor のものになり、呼び出し側は scope に居残らない。`XDG_RUNTIME_DIR` は systemd-run が
/// user マネージャへ接続するために渡す。`DBUS_SESSION_BUS_ADDRESS` は渡さない（sd-bus のアドレスは `unixexec:` 等で
/// 任意プログラムの起動や接続先の付け替えができ、user マネージャの直結ソケット `$XDG_RUNTIME_DIR/systemd/private` だけで足りる）。
fn scoped_command(
    systemd_run: &Path,
    launcher: Option<&Path>,
    supervisor: &Path,
    root: &Path,
    opts: &StartOptions<'_>,
    id: &ContainerId,
    xdg: &OsStr,
) -> Command {
    let mut cmd = Command::new(systemd_run);
    cmd.args(USER_SCOPE_WRAPPER_ARGS);
    match launcher {
        Some(launcher) => {
            cmd.arg(launcher);
            configure_common(&mut cmd, root, opts, id);
        }
        None => {
            cmd.arg(supervisor);
            configure(&mut cmd, root, opts, id);
        }
    }
    cmd.env("XDG_RUNTIME_DIR", xdg);
    cmd
}

/// 解決済みの起動依存（systemd-run・supervisor の実行ファイル・`XDG_RUNTIME_DIR`）。
///
/// 本番は [`SupervisorLaunch::resolve_beside`]（または試験専用の差し替えつきの [`SupervisorLaunch::resolve_beside_with`]）で
/// 組む。環境変数・引数・RPC から読む経路は作らない（PLUG-11 と同じ方針。設計判断 D11）。[`SupervisorLaunch::new`] は
/// 結合試験が偽の systemd-run・supervisor を注入するための入口で、製品コードは呼ばない。
///
/// CLI の試験専用 feature `start-test-support` のときだけ、環境変数 `FANDHE_CONTAINER_TEST_SYSTEMD_RUN`（絶対パス）で
/// systemd-run の解決を差し替えられる。この差し替えは CLI 側（`SupervisorLaunch::resolve_beside_with` に渡す関数）にあり、
/// このモジュールと plugin-cri には環境変数を読むコードが存在しない（plugin-cri の試験は `SupervisorLaunch::new` で注入する）。
///
/// plugin-cri から使うときの前提: `XDG_RUNTIME_DIR` が plugin の環境に必要（将来の plugin proxy が `env_clear` すると
/// `FAILED_PRECONDITION` になる。#1869）。実行ファイルは plugin の実体と同じディレクトリに置く。
#[derive(Debug, Clone)]
pub struct SupervisorLaunch {
    systemd_run: PathBuf,
    supervisor: PathBuf,
    /// `Some` なら特権ランチャー経由（rootful のインストール）。`None` は直接経路（rootless）。
    launcher: Option<PathBuf>,
    xdg_runtime_dir: std::ffi::OsString,
}

impl SupervisorLaunch {
    /// 解決済みの値から組む（試験の注入用。検査はしない）。
    pub fn new(
        systemd_run: PathBuf,
        supervisor: PathBuf,
        xdg_runtime_dir: std::ffi::OsString,
    ) -> Self {
        Self {
            systemd_run,
            supervisor,
            launcher: None,
            xdg_runtime_dir,
        }
    }

    /// [`Self::new`] のランチャー経由版（試験の注入用。検査はしない。製品コードは呼ばない）。
    pub fn new_via_launcher(
        systemd_run: PathBuf,
        launcher: PathBuf,
        supervisor: PathBuf,
        xdg_runtime_dir: std::ffi::OsString,
    ) -> Self {
        Self {
            systemd_run,
            supervisor,
            launcher: Some(launcher),
            xdg_runtime_dir,
        }
    }

    /// 特権ランチャー経由の起動か（試験・診断用）。
    pub fn uses_launcher(&self) -> bool {
        self.launcher.is_some()
    }

    /// 実行ファイルの実体パス `exe` と同じディレクトリの固定名から supervisor を決め、本番の検査で解決する。
    ///
    /// 検査（supervisor の実在・rootful・systemd-run・user マネージャ）はすべて spawn の前に行い、失敗は案 B へ落とさず返す。
    pub fn resolve_beside(exe: &Path) -> Result<Self, OciRuntimeError> {
        Self::resolve_beside_with(exe, locate_systemd_run)
    }

    /// [`Self::resolve_beside`] の systemd-run の解決だけを差し替えられる版（CLI の試験専用 feature 用）。
    pub fn resolve_beside_with(
        exe: &Path,
        locate: impl FnOnce(u32) -> Result<PathBuf, OciRuntimeError>,
    ) -> Result<Self, OciRuntimeError> {
        Self::resolve_with_status(exe, locate, read_self_status)
    }

    /// [`Self::resolve_beside`] の `/proc/self/status` の読み取りだけを差し替えられる版（試験専用 feature `start-status-test-support`。
    /// rootful 拒否（SEC-5）の経路を非 root で通すため。systemd-run の解決も差し替えられる
    /// （CLI の試験専用 feature `start-test-support` と同じ入口を渡す）。
    #[cfg(feature = "start-status-test-support")]
    pub fn resolve_beside_with_status(
        exe: &Path,
        locate: impl FnOnce(u32) -> Result<PathBuf, OciRuntimeError>,
        read_status: impl FnOnce() -> Option<String>,
    ) -> Result<Self, OciRuntimeError> {
        Self::resolve_with_status(exe, locate, || {
            injected_or_real_status(read_status(), read_self_status)
        })
    }

    /// spawn の前の検査をすべて行って起動依存を解決する（呼び出し側の cgroup の下に子 cgroup を作る案へは落とさない）。
    ///
    /// - supervisor の実行ファイルが無い: `FAILED_PRECONDITION`。
    /// - rootful（`/proc/self/status` の uid のどれかが 0）: `PERMISSION_DENIED`（supervisor の判定と同じ文。恒久拒否の決定）。
    /// - `systemd-run` が固定候補（`/usr/sbin`・`/usr/bin`・`/sbin`・`/bin`・NixOS の `/run/current-system/sw/bin`。`PATH` 探索は
    ///   しない）に無い、または実体が root か実効 UID 所有の通常ファイルで group / other 書き込み不可（祖先ディレクトリも同様。
    ///   PLUG-11 と同じ判定関数）でない: `FAILED_PRECONDITION`。探索と信頼の基準・TOCTOU の扱い（fd 経由の検証は特権ランチャー
    ///   〔#1719〕の責務）・NixOS の既知の限界は `crate::systemd_run`。
    /// - `XDG_RUNTIME_DIR` が絶対パスでない、または `systemd/private` が euid 所有のソケットでない（symlink は辿らない）:
    ///   `FAILED_PRECONDITION`（user マネージャに届かない）。
    /// - `systemd/private` への実 connect（期限 1 秒）が拒否された・期限を過ぎた: `FAILED_PRECONDITION`。試せなかった・
    ///   その他の失敗は通す（`user_manager_connect_result`）。
    ///
    /// 特権ランチャーの選択（SUP-14）: 非 root で、CLI の実体と同じディレクトリに固定名 `fandhe-container-launcher`
    /// があれば rootful のインストールとみなし、`systemd-run ... -- <launcher> start --root <root> <id>` で起動する
    /// （`process_group(0)` は付けない。ランチャーの `setsid` が `EPERM` になるため。stdio に pty は渡さない）。無ければ
    /// 直接経路。在るが通常ファイル・実行可能・所有者 root か euid・g/o 書き込み不可でなければ `FAILED_PRECONDITION` で止め、
    /// 直接経路へ黙って落とさない。uid 0 の起動はランチャーの前提（呼び出し元は非 root）に反し、`RootfulHostRoot` は
    /// spawn 前に意図して `PERMISSION_DENIED` で拒否する。
    fn resolve_with_status(
        exe: &Path,
        locate: impl FnOnce(u32) -> Result<PathBuf, OciRuntimeError>,
        read_status: impl FnOnce() -> Option<String>,
    ) -> Result<Self, OciRuntimeError> {
        let program = supervisor_path_beside(exe)?;
        if !std::fs::metadata(&program).is_ok_and(|m| m.is_file()) {
            return Err(start_error(
                ErrorCode::FailedPrecondition,
                "supervisor executable is not installed",
            ));
        }
        let euid = privilege_gate(read_status().as_deref())?;
        // rootful のインストールは CLI の隣にランチャーがあること。在るのに信頼できなければ直接経路へ落とさず止める。
        let launcher = match classify_launcher_beside(exe, euid)? {
            LauncherPresence::Absent => None,
            LauncherPresence::Trusted(t) => Some(t.path),
            LauncherPresence::Untrusted(_) => {
                return Err(start_error(
                    ErrorCode::FailedPrecondition,
                    "privileged launcher is not a trusted executable (must be a regular file owned by root or the current user, not writable by group or others)",
                ));
            }
        };
        let systemd_run = locate(euid)?;
        let xdg = user_manager_env(std::env::var_os("XDG_RUNTIME_DIR").as_deref(), euid)
            .map_err(user_manager_error)?;
        // spawn の前で受信期限の外にあるため、独自の期限（1 秒）で止める。
        user_manager_connect_result(probe_user_manager_socket(
            &xdg,
            std::time::Instant::now() + USER_MANAGER_PROBE_TIMEOUT,
        ))?;
        Ok(Self {
            systemd_run,
            supervisor: program,
            launcher,
            xdg_runtime_dir: xdg,
        })
    }
}

/// 解決済みの `launch` で supervisor を委譲 scope で起動し、pid か構造化エラーを `within` まで待って受け取る。
///
/// `root` は `StateRoot::resolve` で解決した絶対パス。`id` は `ContainerId::new` で検証済みの値。戻りの `Child` は
/// 呼び出し側が回収・手放しを決めるためのもの（`wait` も kill もここでは行わない。supervisor は呼び出し元より長く生きる）。
/// CLI は即座に drop する。常駐する plugin-cri は終了済みの子を `try_wait` で回収する（ゾンビを溜めない。設計判断 D7）。
pub fn start_with(
    launch: &SupervisorLaunch,
    root: &Path,
    id: &ContainerId,
    within: Duration,
) -> (Result<NonZeroU32, OciRuntimeError>, Option<Child>) {
    start_with_cri_log(launch, root, None, id, within)
}

/// [`start_with`] に CRI ログの書き先（`--cri-log-path`。CRI-2・SUP-4）を足したもの。`None` は同じ挙動。
///
/// 常駐する plugin-cri の StartContainer が、cri が結合・検証した `log_directory/log_path` を渡す。supervisor 側で
/// 再検証され、特権ランチャー経由（ambient capability あり）では fail-closed で拒否される（`crate::start_entry` の doc）。
pub fn start_with_cri_log(
    launch: &SupervisorLaunch,
    root: &Path,
    cri_log_path: Option<&ContainerLogPath>,
    id: &ContainerId,
    within: Duration,
) -> (Result<NonZeroU32, OciRuntimeError>, Option<Child>) {
    start_with_options(
        launch,
        root,
        &StartOptions::new().with_cri_log_path(cri_log_path),
        id,
        within,
    )
}

/// [`start_with`] に任意の argv 項目（[`StartOptions`]）を足したもの。CLI の `start --audit-policy`（SEC-4）が使う。
pub fn start_with_options(
    launch: &SupervisorLaunch,
    root: &Path,
    opts: &StartOptions<'_>,
    id: &ContainerId,
    within: Duration,
) -> (Result<NonZeroU32, OciRuntimeError>, Option<Child>) {
    let cmd = scoped_command(
        &launch.systemd_run,
        launch.launcher.as_deref(),
        &launch.supervisor,
        root,
        opts,
        id,
        &launch.xdg_runtime_dir,
    );
    let (result, child, _) = launch_and_receive_ex(cmd, within);
    (result, child)
}

/// ゲスト向けモード（MAC-4・CORE-3）の起動依存。systemd-run・特権ランチャー・user マネージャを使わない。
///
/// macOS のゲスト VM 内の CLI だけが使う（guest-init が CLI を [`fandhe_container_core::cgroups::GUEST_CLI_CGROUP`] へ入れて非特権で起動する）。
/// 設計は `docs/design/macos-shared-vm.md`「ゲスト内の cgroup 委譲と supervisor の起動」。
#[derive(Debug, Clone)]
pub struct GuestSupervisorLaunch {
    supervisor: PathBuf,
}

impl GuestSupervisorLaunch {
    /// `exe` の隣の supervisor を、ゲスト向けの検査で解決する。
    ///
    /// - supervisor の実行ファイルが無い: `FAILED_PRECONDITION`
    /// - rootful: [`SupervisorLaunch::resolve_beside`] と同じ `privilege_gate` で拒否
    /// - 自分の cgroup が [`fandhe_container_core::cgroups::GUEST_CLI_CGROUP`] でない（通常のホスト・読めない）: `FAILED_PRECONDITION`
    pub fn resolve_beside(exe: &Path) -> Result<Self, OciRuntimeError> {
        Self::resolve_with(exe, read_self_status, || {
            matches!(
                fandhe_container_core::cgroups::guest_cli_placement(),
                Ok(fandhe_container_core::cgroups::GuestCliPlacement::GuestCli)
            )
        })
    }

    fn resolve_with(
        exe: &Path,
        read_status: impl FnOnce() -> Option<String>,
        in_guest_cli: impl FnOnce() -> bool,
    ) -> Result<Self, OciRuntimeError> {
        let supervisor = supervisor_path_beside(exe)?;
        if !std::fs::metadata(&supervisor).is_ok_and(|m| m.is_file()) {
            return Err(start_error(
                ErrorCode::FailedPrecondition,
                "supervisor executable is not installed",
            ));
        }
        privilege_gate(read_status().as_deref())?;
        if !in_guest_cli() {
            return Err(start_error(
                ErrorCode::FailedPrecondition,
                GUEST_MODE_OUTSIDE_GUEST_MESSAGE,
            ));
        }
        Ok(Self { supervisor })
    }
}

/// ゲスト向けモードを guest-init の CLI 用 cgroup の外で使ったときの固定文言。
pub const GUEST_MODE_OUTSIDE_GUEST_MESSAGE: &str =
    "guest cgroup mode is only available to the cli inside the guest vm";

/// ゲスト向けモードで supervisor を直接 spawn し（`--guest-cgroup` つき）、結果を `within` まで待つ。
///
/// supervisor は自分をコンテナごとのスコープの退避リーフへ移してから cgroup を準備する（`start_entry`）。
/// 戻りの扱いは [`start_with`] と同じ。
/// 失敗では supervisor の終了を待ち、配置の記録前に残したスコープを回収する。回収できなければ元の失敗の
/// `code` のまま、`message` の後ろに `; cleanup also failed: <固定文言>` を足して残ったことを返す。
pub fn start_guest_with_options(
    launch: &GuestSupervisorLaunch,
    root: &Path,
    opts: &StartOptions<'_>,
    id: &ContainerId,
    within: Duration,
) -> (Result<NonZeroU32, OciRuntimeError>, Option<Child>) {
    let (result, child, _) = launch_and_receive_ex(guest_command(launch, root, opts, id), within);
    reclaim_after_failed_guest_start(result, child, GUEST_SCOPE_RECLAIM_WAIT, || {
        fandhe_container_core::cgroups::reclaim_unrecorded_guest_container_scope(
            id,
            GUEST_SCOPE_RECLAIM_WAIT,
        )
        .map(|_| ())
        .map_err(|e| e.message().to_owned())
    })
}

/// 失敗した起動の supervisor の終了と、スコープの `fc-runtime` が空になるのを待つ上限（REPAIR-5）。
const GUEST_SCOPE_RECLAIM_WAIT: Duration = Duration::from_secs(5);

/// supervisor が期限内に終わらず、スコープを回収しなかったときの固定文言。
const GUEST_SCOPE_KEPT_RUNNING: &str = "guest container scope kept: supervisor has not exited";

/// 起動が失敗したら、supervisor が `wait` 内に終わったときだけ `reclaim` を呼ぶ（MAC-4・CORE-3）。
///
/// - 成功: 何もしない（supervisor は CLI より長く生きる）
/// - spawn 自体の失敗（`child` が `None`）: supervisor は無いので回収も文言の追加もしない
/// - 期限内に終わらない: 回収しない（遅れて配置を記録しうるため）。スコープが残ったことを元の失敗へ足す
/// - `reclaim` の失敗（期限切れ・rmdir の失敗）: その固定文言を元の失敗へ足す。`code` は元の失敗のまま
fn reclaim_after_failed_guest_start(
    result: Result<NonZeroU32, OciRuntimeError>,
    mut child: Option<Child>,
    wait: Duration,
    reclaim: impl FnOnce() -> Result<(), String>,
) -> (Result<NonZeroU32, OciRuntimeError>, Option<Child>) {
    let Err(e) = result else {
        return (result, child);
    };
    let Some(c) = child.as_mut() else {
        return (Err(e), None);
    };
    let kept = if exited_within(c, wait) {
        reclaim().err()
    } else {
        Some(GUEST_SCOPE_KEPT_RUNNING.to_owned())
    };
    let e = match kept {
        Some(kept) => OciRuntimeError::new(
            e.op(),
            e.code(),
            format!("{}; cleanup also failed: {kept}", e.message()),
        ),
        None => e,
    };
    (Err(e), child)
}

/// `child` が `limit` 内に終わったか（回収済みも真）。
fn exited_within(child: &mut Child, limit: Duration) -> bool {
    let end = std::time::Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {}
            Err(_) => return false,
        }
        let now = std::time::Instant::now();
        if now >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20).min(end - now));
    }
}

/// [`start_guest_with_options`] の command（直接経路の [`configure`] に `--guest-cgroup` を足したもの）。
fn guest_command(
    launch: &GuestSupervisorLaunch,
    root: &Path,
    opts: &StartOptions<'_>,
    id: &ContainerId,
) -> Command {
    let opts = StartOptions {
        guest_cgroup: true,
        ..*opts
    };
    let mut cmd = Command::new(&launch.supervisor);
    configure(&mut cmd, root, &opts, id);
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_container_core::observability::OpRecorder;
    use fandhe_container_core::oci_runtime::{OCI_EXIT_TIMEOUT, create};
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        ContainerState, CreateRequest, GetStateRequest, StateRecord, StateStore,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// SEC-5・PLUG-11: 注入が拒否・失敗なら注入の本文で拒否し、通るなら実の status を使う（所有者検査の基準の
    /// 実効 uid を注入で変えない）。
    #[cfg(feature = "start-status-test-support")]
    #[test]
    fn sec5_4709_injected_status_only_adds_rejection() {
        let st = |uid: &str| {
            format!(
                "Name:\tx\nUid:\t{uid}\nGid:\t1000\t1000\t1000\t1000\nGroups:\t\nNoNewPrivs:\t0\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n"
            )
        };
        let real = st("1000\t1000\t1000\t1000");
        for uid in ["0\t0\t0\t0", "1000\t0\t1000\t1000", "1000\t1000\t1000\t0"] {
            let injected = st(uid);
            let got = injected_or_real_status(Some(injected.clone()), || {
                panic!("the real status must not be needed when the injection is refused")
            });
            assert_eq!(got.as_deref(), Some(injected.as_str()), "{uid}");
        }
        assert_eq!(
            injected_or_real_status(None, || panic!("an unreadable injection is refused")),
            None
        );
        // 実効 uid の違う非 root を注入しても、使うのは実の本文（所有者検査の基準は実プロセスの euid）。
        let got =
            injected_or_real_status(Some(st("4242\t4242\t4242\t4242")), || Some(real.clone()));
        assert_eq!(got.as_deref(), Some(real.as_str()));
        assert_eq!(privilege_gate(got.as_deref()).ok(), Some(1000));
    }

    /// テスト用の一意な一時ディレクトリ（Drop で削除）。
    struct TmpDir(
        PathBuf,
        #[allow(dead_code)] crate::scratch_root::ScratchDir, // 保持が目的（drop で親を消す）
    );

    impl TmpDir {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicUsize = AtomicUsize::new(0);
            let n = SEQ.fetch_add(1, Ordering::SeqCst);
            let scratch =
                crate::scratch_root::ScratchDir::new("fc-sup", std::time::Duration::from_secs(10));
            let p = scratch.path().join(format!("{tag}-{n}"));
            std::fs::create_dir(&p).expect("mkdir");
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700))
                    .expect("chmod");
            }
            Self(p, scratch)
        }
    }

    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// 状態ストアに Created のレコードを 1 件用意した環境。
    struct Fixture {
        _dir: TmpDir,
        root: PathBuf,
        store: FileStateStore,
        id: ContainerId,
        before: StateRecord,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let dir = TmpDir::new(tag);
            let bundle = dir.0.join("bundle");
            std::fs::create_dir_all(bundle.join("rootfs")).expect("rootfs");
            std::fs::write(
                bundle.join("config.json"),
                r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/echo","it"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#,
            )
            .expect("config");
            let root = dir.0.join("state");
            let store = FileStateStore::open(StateRoot::from_override(root.clone()).expect("root"))
                .expect("open");
            let id = ContainerId::new("c1").expect("id");
            let req = CreateRequest::new(id.clone(), bundle).expect("req");
            create(&store, &OpRecorder::new(), &req).expect("create");
            let before = store.get(&GetStateRequest::new(id.clone())).expect("get");
            Self {
                _dir: dir,
                root,
                store,
                id,
                before,
            }
        }

        /// 状態が Created・pid なし・revision 不変のままであること（CLI は start で状態を書かない）。
        fn assert_state_untouched(&self) {
            let after = self
                .store
                .get(&GetStateRequest::new(self.id.clone()))
                .expect("get");
            assert_eq!(after.status().state(), ContainerState::Created);
            assert_eq!(after.status().pid(), None);
            assert_eq!(after.revision(), self.before.revision());
        }

        /// `/bin/sh -c <script>` を契約の引数つきで組む（ファイルを書いて exec しないため ETXTBSY を避けられる）。
        fn fake(&self, script: &str) -> Command {
            let mut cmd = Command::new("/bin/sh");
            cmd.arg("-c").arg(script).arg("fake-supervisor");
            configure(&mut cmd, &self.root, &StartOptions::new(), &self.id);
            cmd
        }
    }

    /// 回収を伴う後始末（子を kill して wait する）。
    fn reap(child: Option<Child>) {
        if let Some(mut c) = child {
            let _ = c.kill();
            // REPAIR-5: 回収も有限の猶予（5 秒）で打ち切る（超過時は回収を諦める）。
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                match c.try_wait() {
                    Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                    _ => break,
                }
            }
        }
    }

    const ARGV_CHECK: &str = r#"[ "$1" = start ] && [ "$2" = --root ] && [ "$4" = c1 ] || { printf 'FCSUP1 ERR INTERNAL 1 badargs\n'; exit 0; }; "#;

    /// SUP-1・CLI-1: OK の報告を受けて pid を返し、wait せずに戻る。argv は契約どおりで、状態は CLI が書かない。
    #[test]
    fn sup1_cli1_receives_started_report() {
        let fx = Fixture::new("ok");
        let script = format!("{ARGV_CHECK}printf 'FCSUP1 OK 4242\\n'; exec sleep 5");
        let t = Instant::now();
        let (result, child) = launch_and_receive(fx.fake(&script), Duration::from_secs(10));
        let elapsed = t.elapsed();
        reap(child);
        assert_eq!(result.expect("started").get(), 4242);
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        fx.assert_state_untouched();
    }

    /// ERR-2・CLI-1: ERR の報告は code・exit_code・message をそのまま写し、op は start。状態は不変。
    #[test]
    fn err2_cli_maps_failed_report() {
        let fx = Fixture::new("err");
        let script = "printf 'FCSUP1 ERR UNIMPLEMENTED 8 production process launcher is not available yet\\n'";
        let (result, child) = launch_and_receive(fx.fake(script), Duration::from_secs(10));
        reap(child);
        let e = result.expect_err("failed");
        assert_eq!(e.code(), ErrorCode::Unimplemented);
        assert_eq!(e.exit_code().get(), 8);
        assert_eq!(e.op(), LifecycleOp::Start);
        assert_eq!(
            e.message(),
            "production process launcher is not available yet"
        );
        fx.assert_state_untouched();
    }

    /// ERR-4・ERR-1（#4767）: 報告の切り詰めの印は `OciRuntimeError` に引き継がれ、`message` には残らない。印が無ければ立たない。
    #[test]
    fn err4_4767_cli_carries_the_truncated_mark() {
        let fx = Fixture::new("err-truncated");
        for (mark, truncated) in [("[truncated] ", true), ("", false)] {
            let script = format!("printf 'FCSUP1 ERR UNAVAILABLE 9 {mark}launch failed\\n'");
            let (result, child) = launch_and_receive(fx.fake(&script), Duration::from_secs(10));
            reap(child);
            let e = result.expect_err("failed");
            assert_eq!(
                (e.code(), e.message(), e.message_truncated()),
                (ErrorCode::Unavailable, "launch failed", truncated)
            );
        }
    }

    /// CORE-2・REPAIR-5: 報告された TIMEOUT は受信期限切れではない（呼び出し側が kill しない判断に使う）。
    #[test]
    fn core2_reported_timeout_is_not_receive_expiry() {
        let fx = Fixture::new("reported-timeout");
        let script = "printf 'FCSUP1 ERR TIMEOUT 7 launch timed out\\n'; exec sleep 5";
        let (result, child, expired) =
            launch_and_receive_ex(fx.fake(script), Duration::from_secs(10));
        reap(child);
        assert_eq!(result.expect_err("timeout").code(), ErrorCode::Timeout);
        assert!(!expired);
    }

    /// CORE-2・REPAIR-5: 報告が来ないまま期限を過ぎたときだけ expired が true。
    #[test]
    fn core2_receive_expiry_is_flagged() {
        let fx = Fixture::new("expiry-flag");
        let (result, child, expired) =
            launch_and_receive_ex(fx.fake("exec sleep 5"), Duration::from_millis(300));
        reap(child);
        assert_eq!(result.expect_err("timeout").code(), ErrorCode::Timeout);
        assert!(expired);
    }

    /// SUP-1・REPAIR-5（#5740）: 期限切れの後も読み端は `Child` が持ち続け、supervisor が遅れて書く報告は失敗しない。
    #[test]
    fn sup1_5740_expired_receive_keeps_the_channel_open() {
        let fx = Fixture::new("late-report");
        let go = fx.root.join("go");
        let script = format!(
            "until [ -e '{}' ]; do sleep 0.01; done; printf 'FCSUP1 OK 4242\\n'",
            go.display()
        );
        let (_, child, expired) = launch_and_receive_ex(fx.fake(&script), Duration::ZERO);
        let mut child = child.expect("child");
        assert!(expired);
        std::fs::write(&go, b"").expect("let the supervisor report");
        let status = crate::reap::wait_within(&mut child, Duration::from_secs(30)).expect("wait");
        assert_eq!(status.code(), Some(0), "{status}");
        let out = child.stdout.take().expect("the read end is kept");
        assert_eq!(
            receive_report(out, Duration::ZERO),
            Received::Line(b"FCSUP1 OK 4242\n".to_vec())
        );
    }

    /// REPAIR-5（#5740）: 報告が届いていれば、期限の残りが 0 で書き手が開いたままでも読める（届いた後は待たない）。
    #[test]
    fn repair5_5740_arrived_report_needs_no_wait() {
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        std::io::Write::write_all(&mut writer, b"FCSUP1 OK 4242\n").expect("write");
        assert_eq!(
            receive_report(reader, Duration::ZERO),
            Received::Line(b"FCSUP1 OK 4242\n".to_vec())
        );
        drop(writer);
    }

    /// REPAIR-5（#5740）: 時刻に足すとあふれる期限でも panic せず、後から届く報告を待って読む。
    #[test]
    fn repair5_5740_unrepresentable_deadline_still_receives_the_report() {
        assert_eq!(Instant::now().checked_add(Duration::MAX), None);
        let fx = Fixture::new("max-deadline");
        let script = "sleep 0.05; printf 'FCSUP1 OK 4242\\n'";
        let (result, child, expired) = launch_and_receive_ex(fx.fake(script), Duration::MAX);
        reap(child);
        assert_eq!(result.expect("started").get(), 4242);
        assert!(!expired);
    }

    /// REPAIR-5: 期限内に報告が無ければ TIMEOUT（結果不明）。supervisor は kill されず、状態は不変。
    #[test]
    fn repair5_cli_times_out_without_report() {
        let fx = Fixture::new("timeout");
        let t = Instant::now();
        let (result, child) =
            launch_and_receive(fx.fake("exec sleep 5"), Duration::from_millis(300));
        let elapsed = t.elapsed();
        let mut child = child.expect("child");
        let alive = child.try_wait().expect("try_wait").is_none();
        reap(Some(child));
        let e = result.expect_err("timeout");
        assert_eq!(e.code(), ErrorCode::Timeout);
        assert_eq!(e.exit_code(), OCI_EXIT_TIMEOUT);
        assert_eq!(e.exit_code().get(), 7);
        assert!(alive, "supervisor must not be killed on timeout");
        assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        fx.assert_state_untouched();
    }

    /// SUP-1: 1 行も無いまま EOF なら INTERNAL（supervisor が報告の前に落ちた）。
    #[test]
    fn sup1_cli_internal_on_eof() {
        let fx = Fixture::new("eof");
        let (result, child) = launch_and_receive(fx.fake("exit 0"), Duration::from_secs(10));
        reap(child);
        let e = result.expect_err("eof");
        assert_eq!(e.code(), ErrorCode::Internal);
        assert_eq!(e.message(), EOF_MESSAGE);
        fx.assert_state_untouched();
    }

    /// REPAIR-2: 壊れた報告（接頭辞違い・pid 0）は INVALID_ARGUMENT ではなく INTERNAL に写す。
    #[test]
    fn repair2_cli_internal_on_malformed_report() {
        for body in ["garbage", "FCSUP1 OK 0"] {
            let fx = Fixture::new("malformed");
            let script = format!("printf '{body}\\n'; exec sleep 5");
            let (result, child) = launch_and_receive(fx.fake(&script), Duration::from_secs(10));
            reap(child);
            let e = result.expect_err("malformed");
            assert_eq!(e.code(), ErrorCode::Internal, "{body}");
            assert_eq!(e.exit_code().get(), 1, "{body}");
            assert_eq!(e.message(), "supervisor start report is malformed");
            fx.assert_state_untouched();
        }
    }

    /// REPAIR-5: 改行の無い出力は上限（640 バイト）で打ち切って INTERNAL にし、期限まで待たない。
    #[test]
    fn repair5_cli_report_read_is_bounded() {
        let fx = Fixture::new("bounded");
        let script = "head -c 1024 /dev/zero | tr '\\0' x; exec sleep 5";
        let t = Instant::now();
        let (result, child) = launch_and_receive(fx.fake(script), Duration::from_secs(10));
        let elapsed = t.elapsed();
        reap(child);
        let e = result.expect_err("bounded");
        assert_eq!(e.code(), ErrorCode::Internal);
        assert_eq!(e.message(), "supervisor start report is malformed");
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        fx.assert_state_untouched();
    }

    /// [`repair4_5740_report_is_read_at_the_process_limit`] の子の役を選ぶ環境変数（値は偽の supervisor の出力）。
    const LIMITED_READER_ENV: &str = "FANDHE_TEST_5740_REPORT";

    /// 子の役: 偽の supervisor を起動した後に自プロセスの `RLIMIT_NPROC` を下げ、報告を読んだ結果を 1 行で出す。
    /// 環境変数が無い通常の実行では何もしない。
    #[test]
    fn repair4_5740_limited_reader_role() {
        let Ok(report) = std::env::var(LIMITED_READER_ENV) else {
            return;
        };
        let fx = Fixture::new("limited-reader");
        let mut child = fx
            .fake(&format!("printf '{report}\\n'; exec sleep 30"))
            .spawn()
            .expect("spawn the fake supervisor");
        crate::nproc_limit::lower_own_nproc();
        let out = child.stdout.take().expect("stdout");
        let result = map_received(receive_report(out, Duration::from_secs(10)));
        reap(Some(child));
        match result {
            Ok(pid) => println!("\nresult pid={pid}"),
            Err(e) => println!("\nresult code={:?} message={}", e.code(), e.message()),
        }
    }

    /// REPAIR-4・REPAIR-5・ERR-1・SUP-1（#5740）: supervisor の起動後に呼び出し元がスレッドを 1 本も作れなくても、
    /// 届いた報告（成功・失敗）をそのまま受け取る。上限が免除される環境（root 等）では起こせないため適用外。
    #[test]
    fn repair4_5740_report_is_read_at_the_process_limit() {
        if crate::nproc_limit::skip_if_exempt("repair4_5740_report_is_read_at_the_process_limit") {
            return;
        }
        crate::nproc_limit::require_prlimit();
        for (report, expected) in [
            ("FCSUP1 OK 4242", "result pid=4242"),
            (
                "FCSUP1 ERR INTERNAL 1 failed to spawn the log prepare worker",
                "result code=Internal message=failed to spawn the log prepare worker",
            ),
        ] {
            let mut cmd = Command::new(std::env::current_exe().expect("current_exe"));
            cmd.args(["--exact", "--nocapture"])
                .arg("start_client::tests::repair4_5740_limited_reader_role")
                .env(LIMITED_READER_ENV, report);
            let out = crate::reap::output_within(&mut cmd, Duration::from_secs(60))
                .expect("run the limited reader");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let lines: Vec<&str> = stdout
                .lines()
                .filter(|l| l.starts_with("result "))
                .collect();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(lines, [expected], "{}: {stdout}{stderr}", out.status);
            assert!(out.status.success(), "{}: {stdout}{stderr}", out.status);
        }
    }

    /// ERR-2: 実行ファイルが無ければ FAILED_PRECONDITION（5）で、状態は不変。
    #[test]
    fn err2_cli_spawn_not_installed() {
        let fx = Fixture::new("noexe");
        let mut cmd = Command::new(fx.root.join("no-such-supervisor"));
        configure(&mut cmd, &fx.root, &StartOptions::new(), &fx.id);
        let (result, child) = launch_and_receive(cmd, Duration::from_secs(10));
        assert!(child.is_none());
        let e = result.expect_err("not installed");
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(e.exit_code().get(), 5);
        assert_eq!(
            e.message(),
            "systemd-run is not installed; starting a container requires a systemd user manager"
        );
        fx.assert_state_untouched();
    }

    /// SUP-1: 実行ファイルは CLI の実体の隣の固定名で、相対パス・親の無いパスは拒否する。
    #[test]
    fn sup1_supervisor_path_beside() {
        assert_eq!(
            supervisor_path_beside(Path::new("/opt/x/fandhe-container")).expect("path"),
            PathBuf::from("/opt/x/fandhe-container-supervisor")
        );
        for bad in ["fandhe-container", "rel/fandhe-container", "/", ""] {
            let e = supervisor_path_beside(Path::new(bad)).expect_err(bad);
            assert_eq!(e.code(), ErrorCode::FailedPrecondition, "{bad}");
            assert_eq!(e.message(), "cannot resolve the cli executable path");
        }
    }

    /// REPAIR-5: 本番の受信期限は 58.9 秒。
    #[test]
    fn repair5_production_deadline_is_58_9s() {
        assert_eq!(production_deadline(), Duration::from_millis(58_900));
    }

    /// 契約: stdout 以外は null、環境は PATH だけ、cwd は `/`、argv は契約の順。
    #[test]
    fn sup1_configure_follows_contract() {
        let id = ContainerId::new("c1").expect("id");
        let mut cmd = Command::new("/bin/true");
        configure(&mut cmd, Path::new("/r"), &StartOptions::new(), &id);
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, ["start", "--root", "/r", "c1"]);
        let envs: Vec<_> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(
            envs,
            [("PATH".to_string(), Some(SUPERVISOR_PATH_ENV.to_string()))]
        );
        assert_eq!(cmd.get_current_dir(), Some(Path::new("/")));
    }

    /// MAC-4・CORE-3: 既定の options は `--guest-cgroup` を載せず（通常の経路で誤って有効にならない）、ゲスト向けの
    /// command だけが ID の直前に載せる。ゲスト向けは systemd-run を介さず supervisor を直接起動する。
    #[test]
    fn mac4_4659_guest_flag_only_on_the_guest_command() {
        let id = ContainerId::new("c1").expect("id");
        let args_of = |cmd: &Command| -> Vec<String> {
            cmd.get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect()
        };
        let opts = StartOptions::new().with_audit_policy(Some(AuditCoveragePolicy::Strict));
        let mut plain = Command::new("/bin/true");
        configure(&mut plain, Path::new("/r"), &opts, &id);
        assert_eq!(
            args_of(&plain),
            ["start", "--root", "/r", "--audit-policy", "strict", "c1"]
        );
        let scoped = scoped_command(
            Path::new("/usr/bin/systemd-run"),
            None,
            Path::new("/x/fandhe-container-supervisor"),
            Path::new("/r"),
            &opts,
            &id,
            OsStr::new("/run/user/1000"),
        );
        assert!(!args_of(&scoped).iter().any(|a| a == "--guest-cgroup"));
        let launch = GuestSupervisorLaunch {
            supervisor: PathBuf::from("/x/fandhe-container-supervisor"),
        };
        let guest = guest_command(&launch, Path::new("/r"), &opts, &id);
        assert_eq!(guest.get_program(), "/x/fandhe-container-supervisor");
        assert_eq!(
            args_of(&guest),
            [
                "start",
                "--root",
                "/r",
                "--audit-policy",
                "strict",
                "--guest-cgroup",
                "c1"
            ]
        );
        assert_eq!(guest.get_current_dir(), Some(Path::new("/")));
    }

    /// MAC-4・CORE-3・SEC-5: ゲスト向けの解決は、supervisor の実在・rootful の拒否・CLI 用 cgroup の確認を通る。
    /// 通常のホスト（CLI 用 cgroup の外）では固定文言の FAILED_PRECONDITION で止まる。
    #[test]
    fn mac4_4659_guest_resolve_rejects_outside_the_guest() {
        let dir = TmpDir::new("guest-resolve");
        let exe = dir.0.join("fandhe-container");
        let rootless = || Some(status_with_uid("1000\t1000\t1000\t1000"));
        let missing = GuestSupervisorLaunch::resolve_with(&exe, rootless, || true)
            .expect_err("no supervisor");
        assert_eq!(missing.code(), ErrorCode::FailedPrecondition);
        assert_eq!(missing.message(), "supervisor executable is not installed");
        std::fs::write(dir.0.join(SUPERVISOR_FILE_NAME), b"").expect("supervisor");
        let outside = GuestSupervisorLaunch::resolve_with(&exe, rootless, || false)
            .expect_err("outside the guest");
        assert_eq!(outside.code(), ErrorCode::FailedPrecondition);
        assert_eq!(outside.message(), GUEST_MODE_OUTSIDE_GUEST_MESSAGE);
        let rootful = GuestSupervisorLaunch::resolve_with(
            &exe,
            || Some(status_with_uid("0\t0\t0\t0")),
            || panic!("the cgroup must not be checked for a rootful caller"),
        )
        .expect_err("rootful");
        assert_eq!(rootful.code(), ErrorCode::PermissionDenied);
        let ok = GuestSupervisorLaunch::resolve_with(&exe, rootless, || true).expect("guest");
        assert_eq!(ok.supervisor, dir.0.join(SUPERVISOR_FILE_NAME));
    }

    /// MAC-4・CORE-3: spawn 自体の失敗では回収せず、元のエラーをそのまま返す。
    #[test]
    fn mac4_5265_spawn_failure_keeps_the_original_error() {
        let mut called = false;
        let (r, c) = reclaim_after_failed_guest_start(
            Err(start_error(
                ErrorCode::Internal,
                "failed to spawn supervisor",
            )),
            None,
            Duration::from_secs(1),
            || {
                called = true;
                Ok(())
            },
        );
        assert!(c.is_none());
        assert!(!called);
        let e = r.expect_err("spawn failure");
        assert_eq!(
            (e.code(), e.message()),
            (ErrorCode::Internal, "failed to spawn supervisor")
        );
    }

    /// MAC-4・CORE-3: 失敗した起動は supervisor の終了後にスコープを回収し、成功では回収しない。回収の失敗と、
    /// 終わらない子でスコープを残したことは、元の失敗の code のまま message に足して返す。
    #[test]
    fn mac4_4659_failed_guest_start_reclaims_the_scope() {
        let failed = || {
            Err(start_error(
                ErrorCode::FailedPrecondition,
                "audit sink is unavailable",
            ))
        };
        let run = |result, child: Child, wait, reclaimed: Result<(), String>| {
            let mut called = false;
            let (r, c) = reclaim_after_failed_guest_start(result, Some(child), wait, || {
                called = true;
                reclaimed
            });
            if let Some(mut c) = c {
                let _ = c.kill();
                let _ = c.wait();
            }
            (r.map_err(|e| (e.code(), e.message().to_owned())), called)
        };
        let exits = || {
            Command::new("/bin/sh")
                .args(["-c", "exit 1"])
                .spawn()
                .unwrap()
        };
        let stays = || {
            Command::new("/bin/sh")
                .args(["-c", "exec sleep 30"])
                .spawn()
                .unwrap()
        };
        let long = Duration::from_secs(10);
        let original = (
            ErrorCode::FailedPrecondition,
            "audit sink is unavailable".to_owned(),
        );
        assert_eq!(
            run(failed(), exits(), long, Ok(())),
            (Err(original.clone()), true)
        );
        let pid = NonZeroU32::new(1).unwrap();
        assert_eq!(run(Ok(pid), exits(), long, Ok(())), (Ok(pid), false));
        assert_eq!(
            run(
                failed(),
                exits(),
                long,
                Err("guest container scope kept: supervisor has not exited".to_owned())
            ),
            (
                Err((
                    ErrorCode::FailedPrecondition,
                    "audit sink is unavailable; cleanup also failed: \
                     guest container scope kept: supervisor has not exited"
                        .to_owned()
                )),
                true
            )
        );
        assert_eq!(
            run(
                failed(),
                exits(),
                long,
                Err("failed to remove the guest container scope".to_owned())
            ),
            (
                Err((
                    ErrorCode::FailedPrecondition,
                    "audit sink is unavailable; cleanup also failed: \
                     failed to remove the guest container scope"
                        .to_owned()
                )),
                true
            )
        );
        assert_eq!(
            run(failed(), stays(), Duration::ZERO, Ok(())),
            (
                Err((
                    ErrorCode::FailedPrecondition,
                    "audit sink is unavailable; cleanup also failed: \
                     guest container scope kept: supervisor has not exited"
                        .to_owned()
                )),
                false
            )
        );
    }

    /// 擬似の `/proc/self/status`（uid の 4 つ組だけ可変）。
    fn status_with_uid(uid: &str) -> String {
        format!(
            "Name:\tx\nUid:\t{uid}\nGid:\t1000\t1000\t1000\t1000\nGroups:\t\nNoNewPrivs:\t0\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n"
        )
    }

    /// SEC-5・CLI-1: rootful（どの位置の uid が 0 でも）は PERMISSION_DENIED で拒否し、壊れた入力は FAILED_PRECONDITION。
    #[test]
    fn sec5_cli_rootful_is_permission_denied() {
        assert_eq!(
            privilege_gate(Some(&status_with_uid("1000\t1000\t1000\t1000"))).expect("rootless"),
            1000
        );
        for uid in [
            "0\t1000\t1000\t1000",
            "1000\t0\t1000\t1000",
            "1000\t1000\t0\t1000",
            "1000\t1000\t1000\t0",
        ] {
            let e = privilege_gate(Some(&status_with_uid(uid))).expect_err(uid);
            assert_eq!(e.code(), ErrorCode::PermissionDenied, "{uid}");
            assert_eq!(e.exit_code().get(), 6, "{uid}");
            assert_eq!(
                e.message(),
                "the rootful privilege model is permanently refused by policy (SEC-5)"
            );
        }
        for bad in [Some(""), Some("garbage"), None] {
            let e = privilege_gate(bad).expect_err("bad");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(e.message(), "process status is unreadable");
        }
    }

    /// SUP-14: ランチャー経路の argv・環境・cwd（プログラムは systemd-run、supervisor の代わりにランチャーを包む）。
    #[test]
    fn sup14_scoped_command_via_launcher_argv_env_cwd() {
        let id = ContainerId::new("c1").expect("id");
        let cmd = scoped_command(
            Path::new("/usr/bin/systemd-run"),
            Some(Path::new("/opt/x/fandhe-container-launcher")),
            Path::new("/opt/x/fandhe-container-supervisor"),
            Path::new("/r"),
            &StartOptions::new(),
            &id,
            OsStr::new("/run/user/1000"),
        );
        assert_eq!(cmd.get_program(), "/usr/bin/systemd-run");
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            [
                "--user",
                "--scope",
                "--quiet",
                "-p",
                "Delegate=yes",
                "--",
                "/opt/x/fandhe-container-launcher",
                "start",
                "--root",
                "/r",
                "c1"
            ]
        );
        let mut envs: Vec<_> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        envs.sort();
        assert_eq!(
            envs,
            [
                ("PATH".to_string(), Some(SUPERVISOR_PATH_ENV.to_string())),
                (
                    "XDG_RUNTIME_DIR".to_string(),
                    Some("/run/user/1000".to_string())
                ),
            ]
        );
        assert_eq!(cmd.get_current_dir(), Some(Path::new("/")));
    }

    /// SUP-14: ランチャーのパスは CLI の実体と同じディレクトリの固定名。相対パス・親なしは拒否する。
    #[test]
    fn sup14_launcher_path_beside() {
        assert_eq!(LAUNCHER_FILE_NAME, "fandhe-container-launcher");
        assert_eq!(
            launcher_path_beside(Path::new("/opt/x/fandhe-container")).expect("ok"),
            PathBuf::from("/opt/x/fandhe-container-launcher")
        );
        for bad in ["fandhe-container", "/", ""] {
            assert!(launcher_path_beside(Path::new(bad)).is_err(), "{bad}");
        }
    }

    /// SUP-14: ランチャーの分類。無い / 信頼できる / 信頼できない（g+w・o+w・実行ビット無し・ディレクトリ・他人所有）。
    #[test]
    fn sup14_classify_launcher() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = TmpDir::new("classify");
        let euid = std::fs::metadata(&dir.0).expect("meta").uid();
        let path = dir.0.join("fandhe-container-launcher");
        assert_eq!(classify_launcher(&path, euid), LauncherPresence::Absent);

        std::fs::write(&path, b"#!/bin/sh\n").expect("write");
        let real = std::fs::canonicalize(&path).expect("canon");
        for (mode, want) in [
            (0o755, None),
            (0o4755, None),
            (0o775, Some(LauncherUntrustedReason::FileMode)),
            (0o757, Some(LauncherUntrustedReason::FileMode)),
            (0o644, Some(LauncherUntrustedReason::NoExecuteBit)),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
            let want = match want {
                None => LauncherPresence::Trusted(TrustedLauncher {
                    path: real.clone(),
                    owner_uid: euid,
                    mode: 0o100000 | mode,
                }),
                Some(r) => LauncherPresence::Untrusted(r),
            };
            assert_eq!(classify_launcher(&path, euid), want, "mode {mode:o}");
        }
        // 所有者が root でも euid でもない場合（euid を別の値にして擬似的に表す）。
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        if euid != 0 {
            assert_eq!(
                classify_launcher(&path, euid.wrapping_add(1)),
                LauncherPresence::Untrusted(LauncherUntrustedReason::FileOwner)
            );
        }
        // リンク切れの symlink はエントリが在るので Untrusted（Absent にしない）。
        let dangling = dir.0.join("dangling-launcher");
        std::os::unix::fs::symlink(dir.0.join("no-such-target"), &dangling).expect("symlink");
        assert_eq!(
            classify_launcher(&dangling, euid),
            LauncherPresence::Untrusted(LauncherUntrustedReason::Unresolvable)
        );
        // ディレクトリは通常ファイルではない。
        let sub = dir.0.join("d");
        std::fs::create_dir(&sub).expect("mkdir");
        assert_eq!(
            classify_launcher(&sub, euid),
            LauncherPresence::Untrusted(LauncherUntrustedReason::NotRegularFile)
        );
    }

    /// CRI-2・SUP-4: CRI ログの書き先は `--cri-log-path <絶対パス>` として ID の前に載り、直接経路でもランチャー経路でも同じ。
    #[test]
    fn cri2_scoped_command_carries_cri_log_path() {
        let id = ContainerId::new("c1").expect("id");
        let lp = ContainerLogPath::new("/l/c/0.log").expect("log path");
        for launcher in [None, Some(Path::new("/opt/x/fandhe-container-launcher"))] {
            let cmd = scoped_command(
                Path::new("/usr/bin/systemd-run"),
                launcher,
                Path::new("/opt/x/fandhe-container-supervisor"),
                Path::new("/r"),
                &StartOptions::new().with_cri_log_path(Some(&lp)),
                &id,
                OsStr::new("/run/user/1000"),
            );
            let args: Vec<_> = cmd
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            assert_eq!(
                args[7..],
                [
                    "start",
                    "--root",
                    "/r",
                    "--cri-log-path",
                    "/l/c/0.log",
                    "c1"
                ]
            );
        }
    }

    /// CRI-6・SUP-7: `--stdin <open|once>` は `--cri-log-path` の後・ID の前に載り、契約の `StartArgs::parse` で受理される。
    #[test]
    fn cri6_scoped_command_carries_stdin() {
        use crate::start_contract::StartArgs;
        let id = ContainerId::new("c1").expect("id");
        let lp = ContainerLogPath::new("/l/c/0.log").expect("log path");
        for launcher in [None, Some(Path::new("/opt/x/fandhe-container-launcher"))] {
            let args_of = |opts: &StartOptions<'_>| -> Vec<String> {
                scoped_command(
                    Path::new("/usr/bin/systemd-run"),
                    launcher,
                    Path::new("/opt/x/fandhe-container-supervisor"),
                    Path::new("/r"),
                    opts,
                    &id,
                    OsStr::new("/run/user/1000"),
                )
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect()
            };
            let open = StartOptions::new().with_stdin(Some(StdinOption::Open));
            assert_eq!(
                args_of(&open)[7..],
                ["start", "--root", "/r", "--stdin", "open", "c1"]
            );
            let once = StartOptions::new().with_stdin(Some(StdinOption::Once));
            assert_eq!(
                args_of(&once)[7..],
                ["start", "--root", "/r", "--stdin", "once", "c1"]
            );
            let with_log = once.with_cri_log_path(Some(&lp));
            let a = args_of(&with_log);
            assert_eq!(
                a[7..],
                [
                    "start",
                    "--root",
                    "/r",
                    "--cri-log-path",
                    "/l/c/0.log",
                    "--stdin",
                    "once",
                    "c1"
                ]
            );
            let parsed =
                StartArgs::parse(a[7..].iter().map(std::ffi::OsString::from)).expect("contract");
            assert_eq!(parsed.stdin, Some(StdinOption::Once));
            let none = args_of(&StartOptions::new().with_stdin(None));
            assert!(!none.iter().any(|x| x == "--stdin"));
        }
    }

    /// CRI-2・CORE-3: `--pod-shm <dev>:<ino>:<パス>` は `--stdin` の後・ID の前に載り、契約の `StartArgs::parse` で
    /// 同じ値に戻る。未指定は載らない。
    #[test]
    fn cri2_4822_scoped_command_carries_pod_shm() {
        use crate::start_contract::StartArgs;
        let id = ContainerId::new("c1").expect("id");
        let source = PodShmSource::new(PathBuf::from("/proc/1234/ns/mnt"), 48, 2).expect("source");
        for launcher in [None, Some(Path::new("/opt/x/fandhe-container-launcher"))] {
            let args_of = |opts: &StartOptions<'_>| -> Vec<String> {
                scoped_command(
                    Path::new("/usr/bin/systemd-run"),
                    launcher,
                    Path::new("/opt/x/fandhe-container-supervisor"),
                    Path::new("/r"),
                    opts,
                    &id,
                    OsStr::new("/run/user/1000"),
                )
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect()
            };
            let with = StartOptions::new()
                .with_stdin(Some(StdinOption::Once))
                .with_pod_shm(Some(&source));
            let a = args_of(&with);
            assert_eq!(
                a[7..],
                [
                    "start",
                    "--root",
                    "/r",
                    "--stdin",
                    "once",
                    "--pod-shm",
                    "48:2:/proc/1234/ns/mnt",
                    "c1"
                ]
            );
            let parsed =
                StartArgs::parse(a[7..].iter().map(std::ffi::OsString::from)).expect("contract");
            assert_eq!(parsed.pod_shm, Some(source.clone()));
            let none = args_of(&StartOptions::new().with_pod_shm(None));
            assert!(!none.iter().any(|x| x == "--pod-shm"));
        }
    }

    /// CRI-2・CORE-3: `--pid-target <id>` は `--pod-shm` の後・ID の前に載り、`StartArgs::parse` で往復し、
    /// 全オプションでも MAX_ARGS に収まる。未指定は載らない。
    #[test]
    fn cri2_4820_scoped_command_carries_pid_target() {
        use crate::start_contract::{MAX_ARGS, StartArgs};
        let id = ContainerId::new("c1").expect("id");
        let target = ContainerId::new("t1").expect("id");
        let lp = ContainerLogPath::new("/l/c/0.log").expect("log path");
        let source = PodShmSource::new(PathBuf::from("/proc/1234/ns/mnt"), 48, 2).expect("source");
        for launcher in [None, Some(Path::new("/opt/x/fandhe-container-launcher"))] {
            let args_of = |opts: &StartOptions<'_>| -> Vec<String> {
                scoped_command(
                    Path::new("/usr/bin/systemd-run"),
                    launcher,
                    Path::new("/opt/x/fandhe-container-supervisor"),
                    Path::new("/r"),
                    opts,
                    &id,
                    OsStr::new("/run/user/1000"),
                )
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect()
            };
            let a = args_of(&StartOptions::new().with_pid_target(Some(&target)));
            assert_eq!(
                a[7..],
                ["start", "--root", "/r", "--pid-target", "t1", "c1"]
            );
            let parsed =
                StartArgs::parse(a[7..].iter().map(std::ffi::OsString::from)).expect("contract");
            assert_eq!(parsed.pid_target, Some(target.clone()));
            let all = StartOptions::new()
                .with_audit_policy(Some(AuditCoveragePolicy::Strict))
                .with_cri_log_path(Some(&lp))
                .with_stdin(Some(StdinOption::Once))
                .with_pod_shm(Some(&source))
                .with_pid_target(Some(&target));
            let a = args_of(&all);
            assert_eq!(a[7..].len(), 14);
            assert!(a[7..].len() <= MAX_ARGS);
            let pos = |s: &str| a.iter().position(|x| x == s).expect(s);
            assert_eq!(pos("--pid-target"), pos("--pod-shm") + 2);
            assert_eq!(pos("--pid-target") + 2, a.len() - 1);
            let parsed =
                StartArgs::parse(a[7..].iter().map(std::ffi::OsString::from)).expect("contract");
            assert_eq!(parsed.pid_target, Some(target.clone()));
            assert!(
                !args_of(&StartOptions::new())
                    .iter()
                    .any(|x| x == "--pid-target")
            );
        }
    }

    /// CORE-3・SUP-1: systemd-run で包んだ argv・環境・cwd は固定（環境は PATH と XDG_RUNTIME_DIR だけ）。
    #[test]
    fn core3_sup1_scoped_command_argv_env_cwd() {
        let id = ContainerId::new("c1").expect("id");
        let cmd = scoped_command(
            Path::new("/usr/bin/systemd-run"),
            None,
            Path::new("/opt/x/fandhe-container-supervisor"),
            Path::new("/r"),
            &StartOptions::new(),
            &id,
            OsStr::new("/run/user/1000"),
        );
        assert_eq!(cmd.get_program(), "/usr/bin/systemd-run");
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            [
                "--user",
                "--scope",
                "--quiet",
                "-p",
                "Delegate=yes",
                "--",
                "/opt/x/fandhe-container-supervisor",
                "start",
                "--root",
                "/r",
                "c1"
            ]
        );
        let mut envs: Vec<_> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        envs.sort();
        assert_eq!(
            envs,
            [
                ("PATH".to_string(), Some(SUPERVISOR_PATH_ENV.to_string())),
                (
                    "XDG_RUNTIME_DIR".to_string(),
                    Some("/run/user/1000".to_string())
                )
            ]
        );
        assert_eq!(cmd.get_current_dir(), Some(Path::new("/")));
    }

    /// SEC-4: `--audit-policy` は `--root` の直後・ID の前に載り、直接経路でもランチャー経路でも同じ。
    /// 組み立てた argv は契約の復号（`StartArgs::parse`）で元の方針に戻る（REPAIR-12）。
    #[test]
    fn sec4_scoped_command_carries_audit_policy() {
        use crate::start_contract::StartArgs;
        let id = ContainerId::new("c1").expect("id");
        let lp = ContainerLogPath::new("/l/c/0.log").expect("log path");
        for launcher in [None, Some(Path::new("/opt/x/fandhe-container-launcher"))] {
            let args_of = |opts: &StartOptions<'_>| -> Vec<String> {
                let cmd = scoped_command(
                    Path::new("/usr/bin/systemd-run"),
                    launcher,
                    Path::new("/opt/x/fandhe-container-supervisor"),
                    Path::new("/r"),
                    opts,
                    &id,
                    OsStr::new("/run/user/1000"),
                );
                cmd.get_args()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect()
            };
            let strict = StartOptions::new().with_audit_policy(Some(AuditCoveragePolicy::Strict));
            let a = args_of(&strict);
            assert_eq!(
                a[7..],
                ["start", "--root", "/r", "--audit-policy", "strict", "c1"]
            );
            let parsed =
                StartArgs::parse(a[7..].iter().map(std::ffi::OsString::from)).expect("contract");
            assert_eq!(parsed.audit_policy, AuditCoveragePolicy::Strict);
            let best = StartOptions::new().with_audit_policy(Some(AuditCoveragePolicy::BestEffort));
            assert_eq!(
                args_of(&best)[7..],
                [
                    "start",
                    "--root",
                    "/r",
                    "--audit-policy",
                    "best-effort",
                    "c1"
                ]
            );
            assert_eq!(
                args_of(&StartOptions::new())[7..],
                ["start", "--root", "/r", "c1"]
            );
            let both = strict.with_cri_log_path(Some(&lp));
            let a = args_of(&both);
            assert_eq!(
                a[7..],
                [
                    "start",
                    "--root",
                    "/r",
                    "--audit-policy",
                    "strict",
                    "--cri-log-path",
                    "/l/c/0.log",
                    "c1"
                ]
            );
            let parsed =
                StartArgs::parse(a[7..].iter().map(std::ffi::OsString::from)).expect("contract");
            assert_eq!(parsed.audit_policy, AuditCoveragePolicy::Strict);
        }
    }

    /// CLI-1・CORE-3: systemd-run の解決失敗は 2 つの固定文言へ写り、パスを載せない。
    #[test]
    fn cli1_systemd_run_error_messages() {
        const NOT_INSTALLED: &str =
            "systemd-run is not installed; starting a container requires a systemd user manager";
        const UNTRUSTED: &str = "systemd-run is not a trusted executable (must be a regular file owned by root or the current user, not writable by group or others)";
        let e = systemd_run_error(SystemdRunRejection::NotFound);
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(e.message(), NOT_INSTALLED);
        for r in [
            SystemdRunRejection::Unreadable,
            SystemdRunRejection::NotRegularFile,
            SystemdRunRejection::NoExecuteBit,
            SystemdRunRejection::UntrustedOwner { ancestor: false },
            SystemdRunRejection::UntrustedOwner { ancestor: true },
            SystemdRunRejection::GroupOrOtherWritable { ancestor: false },
            SystemdRunRejection::GroupOrOtherWritable { ancestor: true },
        ] {
            let e = systemd_run_error(r);
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(e.message(), UNTRUSTED, "{r:?}");
        }
    }

    /// CLI-1・CORE-3: user マネージャに届かない理由は FAILED_PRECONDITION と共通の固定文言へ写る。
    #[test]
    fn cli1_user_manager_error_messages() {
        let e = user_manager_error(UserManagerError::RuntimeDirUnset);
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            e.message(),
            "XDG_RUNTIME_DIR is not set to an absolute path; the systemd user manager is not reachable"
        );
        let e = user_manager_error(UserManagerError::Unreachable);
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            e.message(),
            "systemd user manager is not reachable (no private socket under XDG_RUNTIME_DIR)"
        );
    }

    /// CORE-3・REPAIR-5（#2448）: 実 connect の Refused・TimedOut は FAILED_PRECONDITION の固定文言、
    /// 成功・Unsupported・Failed は通す。
    #[test]
    fn core3_repair5_user_manager_connect_result_mapping() {
        for e in [
            UserManagerConnectError::Refused,
            UserManagerConnectError::TimedOut,
        ] {
            let err = user_manager_connect_result(Err(e)).expect_err("stop");
            assert_eq!(err.code(), ErrorCode::FailedPrecondition);
            assert_eq!(err.message(), e.message());
        }
        assert_eq!(
            user_manager_connect_result(Err(UserManagerConnectError::Refused))
                .expect_err("stop")
                .message(),
            "systemd user manager socket exists but nothing is listening on it (stale socket)"
        );
        for r in [
            Ok(()),
            Err(UserManagerConnectError::Unsupported),
            Err(UserManagerConnectError::Failed),
        ] {
            assert!(user_manager_connect_result(r).is_ok(), "{r:?}");
        }
    }
}

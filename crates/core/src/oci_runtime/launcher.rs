//! 本番の `ProcessLauncher`(`ProductionLauncher`。TASK-29。CORE-1・CORE-2・CORE-5・SEC-1・SEC-4・SEC-5・OCI-6・REPAIR-2・REPAIR-3・REPAIR-5)。
//!
//! `start` が検証した [`LaunchSpec`] から、中間プロセス経由で PID 1 を起動する(`exec::spawn_container_via_intermediate`)。
//! この型は薄く、起動順序の固定と `ExecError` から `TraitError` への固定文言への写像だけを持つ。実体は `exec` 側。
//! 呼び出し元は supervisor の起動入口と restart ループ(`launch` のたびに新しいステージ列を作る)。構築は supervisor が、
//! 権限モデル・監査 sink・cgroup 参加の源を渡して 1 回行う。
//!
//! # 起動の順序(固定。いずれの拒否も fork より前で、副作用は無い)
//!
//! 1. 権限モデルの検査(`RootfulHostRoot` は方針による意図した恒久拒否で `PermissionDenied`。#2241・
//!    `docs/design/rootful-host-root.md`。`RootlessSubordinateIds` の写像の解決は構築時に済み、ホスト ID 0 を含む・
//!    helper が無い構成は構築が拒否する。CORE-6・SEC-5)
//! 2. cgroup 要件の検査(要件ありで参加の源が無ければ `FailedPrecondition`。CORE-3)
//! 3. 呼び出しプロセスが単一スレッドであることの確認(`FailedPrecondition`。CORE-1)
//! 4. Landlock の ruleset(**必須**。ABI 6 未満は `FailedPrecondition` で拒否し、縮退しない。CORE-5)と、
//!    launch 時の分離の記録の作成(作れなければ `Internal` で拒否。成功時は `LaunchedProcess::launch_isolation` で返し、
//!    start / restart が `state.json` へ書く。SUP-6)
//! 5. ステージ列(`with_landlock` は型上 `Option` を取らず、Landlock 無しの列を作れない。参加の源があれば起動のたびに
//!    `CgroupJoin` を作って登録する)
//! 6. 既定 tmpfs(`/dev/shm`)の構築と、bind mount の宛先との重なりの検査(`InvalidArgument`。拒否は監査 sink へ記録。SEC-4)
//! 7. 分離計画・状態 pipe・中間プロセスの起動(`exec` 側)
//!
//! exec は `StagePipeline::run_then` が作る `LaunchReady`(制限適用の証跡。Landlock を含む)が無ければ通らない。
//! この型は証跡を作る手段を増やさず、既存の `run_child` の `require_restriction_evidence` に任せる(SEC-1・CORE-5)。
//!
//! 細目は次の doc に置く(未実装・残余もそこに書く。REPAIR-3)。
//! - スレッドモデルと時間上限: `Inner::launch`。起動台帳と `confirm_no_process`: `LaunchRecord`・`Inner::confirm_no_process`
//! - 別プロセスの残存: `Inner::confirm_no_process_recorded`。mapper と helper の回収: `LaunchOps::rescan`
//! - 権限モデル・起動オプション・端末・netns: `ProductionLauncherBuilder` の各メソッドと `check_*` 関数
//! - bind・`/sys`・pod の namespace join・pod の共有 `/dev/shm`・`process.cwd` と `process.user`: `Inner::launch_checked`・`check_user_mapped`

#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
#[cfg(target_os = "linux")]
use std::time::Instant;

#[cfg(target_os = "linux")]
use super::bind_mounts::{BindMountSet, audit_bind_mount_error};
#[cfg(target_os = "linux")]
use super::cgroup_requirement::{CgroupJoinMeans, launch_after_cgroup_check};
#[cfg(target_os = "linux")]
use super::config::NamespaceKind;
use super::launch::{LaunchMode, LaunchSpec, LaunchedProcess, NoProcessEvidence, ProcessLauncher};
#[cfg(target_os = "linux")]
use super::launch_options::{LaunchIpcMode, LaunchOptions, LaunchStdinMode};
#[cfg(target_os = "linux")]
use super::network_mode::EffectiveNetwork;
use super::network_mode::LaunchNetworkMode;
#[cfg(target_os = "linux")]
use super::resources::LinuxResourceLimits;
#[cfg(target_os = "linux")]
use super::sysfs_mount::SysfsMountSpec;
use crate::audit_log::AuditSink;
#[cfg(target_os = "linux")]
use crate::audit_log::AuditedRejection;
#[cfg(target_os = "linux")]
use crate::cgroups::{CgroupError, CgroupJoin, RecordedCgroupOutcome};
#[cfg(target_os = "linux")]
use crate::dev_mounts::ImplicitDevMounts;
#[cfg(target_os = "linux")]
use crate::exec::{
    ChildStdio, ChildSubreaper, ConfigPaths, ContainerChild, Entrypoint, ExecError, Hostname,
    IntermediatePlan, IntermediateSpec, IsolationConfig, IsolationPrivilege, IsolationStage,
    LaunchAudit, LaunchTag, Namespace, NamespaceSet, NormalizedGroups, PrePivotSetup,
    PreparedLaunchFailure, Rescan, StageKind, StagePipeline, SysctlPlan, plan,
    plan_rootless_subordinate, rescan_unreported_init, spawn_container_via_intermediate,
};
#[cfg(target_os = "linux")]
use crate::injected_files::InjectedFileSet;
#[cfg(target_os = "linux")]
use crate::landlock::LandlockRuleset;
#[cfg(target_os = "linux")]
use crate::launch_isolation::RootIdentity;
#[cfg(target_os = "linux")]
use crate::rootless::{
    DEFAULT_HELPER_TIMEOUT, HelperPaths, IdMapSet, IdMapWriter, SubIdOwner, load_subordinate_ids,
    rootless_mapping,
};
#[cfg(target_os = "linux")]
use crate::tmpfs::TmpfsMountSet;
use crate::traits::{CgroupPlacement, ContainerId, ErrorCode, TraitError};

/// 起動台帳の上限(異なるコンテナ ID の件数。無制限の確保を避ける。`Pending` は捨てないため、`Pending` だけで
/// 満杯なら新しい ID の launch を拒否する)。
#[cfg(target_os = "linux")]
pub(super) const LEDGER_MAX_ENTRIES: usize = 64;

/// launch が失敗し、起動したプロセスの消滅を期限内に確かめられなかったときに、失敗の文言へ足す固定の接尾辞
/// (機械可読な判定は [`ProcessLauncher::last_launch_may_have_left_process`])。
#[cfg(target_os = "linux")]
pub(super) const UNCONFIRMED_SUFFIX: &str =
    "; removal of the launched processes could not be confirmed";

/// overlay の launch が `/` の識別子を返さないときの拒否の文言の前半（OCI-2・#5467）。
/// [`ProcessLauncher::launch`] は `reject_child_with` 経由で返し、末尾に ` and was terminated`（回収済み）か
/// [`UNCONFIRMED_SUFFIX`] が付く。
#[cfg(target_os = "linux")]
const OVERLAY_NO_ROOT_IDENTITY: &str = "the rootfs overlay launch did not report the root identity";

/// 成功した launch の直後の検査で拒否した子(pidfd 無し)を回収する待ちの固定上限(REPAIR-5)。
#[cfg(target_os = "linux")]
const POST_SPAWN_REAP_TIMEOUT: Duration = Duration::from_secs(5);

/// `Pending` の ID への再 launch の前に、再回収を試みる待ちの固定上限(REPAIR-5)。
#[cfg(target_os = "linux")]
const RELAUNCH_SETTLE_TIMEOUT: Duration = Duration::from_secs(5);

/// `confirm_no_process` の待ちに許す最大値(`Instant` の加算オーバーフローを避ける丸め)。
#[cfg(target_os = "linux")]
const CONFIRM_TIMEOUT_MAX: Duration = Duration::from_secs(24 * 60 * 60);

/// 本番の [`ProcessLauncher`]。構築は [`ProductionLauncher::builder`]。
///
/// Linux 以外では構築できない(`build` が `Unimplemented`)。型だけを 3 OS に置くのは、上位の crate が
/// `cfg` を持たずに型名を参照できるようにするため(CLI-1)。
pub struct ProductionLauncher {
    #[cfg(target_os = "linux")]
    inner: Inner,
    /// Linux 以外では構築できないことを型で表す(値を持たない型)。
    #[cfg(not(target_os = "linux"))]
    never: std::convert::Infallible,
}

impl std::fmt::Debug for ProductionLauncher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProductionLauncher").finish_non_exhaustive()
    }
}

/// [`ProductionLauncher`] の構築器。
///
/// 必須は `privilege` と `audit_sink`(Linux)。`cgroup_join_source` は任意で、無ければ cgroup 要件のある
/// config の起動は fork 前に拒否される。
#[derive(Default)]
pub struct ProductionLauncherBuilder {
    #[cfg(target_os = "linux")]
    privilege: Option<IsolationPrivilege>,
    #[cfg(target_os = "linux")]
    audit_sink: Option<Arc<dyn AuditSink>>,
    #[cfg(target_os = "linux")]
    exit_audit_sink: Option<Arc<dyn AuditSink>>,
    #[cfg(target_os = "linux")]
    rejection_audit_sink: Option<Arc<dyn AuditSink>>,
    #[cfg(target_os = "linux")]
    cgroup_join_source: Option<JoinSource>,
    #[cfg(target_os = "linux")]
    subordinate_ids: Option<SubordinateIdSource>,
    #[cfg(target_os = "linux")]
    applied_resources: Option<LinuxResourceLimits>,
    #[cfg(target_os = "linux")]
    launch_options: Option<LaunchOptions>,
    #[cfg(target_os = "linux")]
    seccomp_delivery: crate::seccomp::ErrnoDelivery,
    #[cfg(target_os = "linux")]
    audit_policy: crate::audit_log::AuditCoveragePolicy,
    /// `Attachable` の起動で同期点の中で呼ぶ準備処理(NET-9・CORE-6・#1939)。
    #[cfg(target_os = "linux")]
    netns_attach_hook: Option<Arc<dyn super::NetnsAttachHook>>,
    /// init が pivot 前の段で呼ぶ処理(CDI の hook。GPU-2・#5573)。
    #[cfg(target_os = "linux")]
    pre_pivot_hook: Option<Arc<dyn super::PrePivotHook>>,
    /// 上の処理の計測を起動元へ返す口(REPAIR-4・#5573)。
    #[cfg(target_os = "linux")]
    pre_pivot_report: Option<Arc<super::PrePivotReport>>,
    /// 端末つき起動(`process.terminal: true`)の opt-in(CRI-6・SEC-1・CORE-5・#4070)。既定は偽。
    #[cfg(target_os = "linux")]
    terminal_support: bool,
    /// 試験用: netns の素性の照合の基準を差し替える(dev, ino)。拒否の場面を実機で作るための差し込み口で、本番ビルドには無い。
    #[cfg(all(target_os = "linux", feature = "exec-test-support"))]
    netns_baseline_override: Option<(u64, u64)>,
}

impl std::fmt::Debug for ProductionLauncherBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProductionLauncherBuilder")
            .finish_non_exhaustive()
    }
}

/// 起動のたびに `CgroupJoin` を作る源(`CgroupJoin` は `Clone` でなく、ステージ列へ move されるため、
/// restart の再 launch で使い回せるよう「再構築できる源」で持つ)。
#[cfg(target_os = "linux")]
type JoinSource = Box<dyn Fn() -> Result<CgroupJoin, CgroupError> + Send + Sync>;

impl ProductionLauncher {
    /// 構築器を作る。
    pub fn builder() -> ProductionLauncherBuilder {
        ProductionLauncherBuilder::default()
    }
}

#[cfg(target_os = "linux")]
impl ProductionLauncherBuilder {
    /// 分離の権限モデル。`RootlessSingleId` と `RootlessSubordinateIds`(要 [`Self::subordinate_ids`])を扱う。
    /// `RootfulHostRoot` は Linux の [`Self::build`] が `PermissionDenied` で意図して拒否し、launcher は得られない
    /// (権限モデルと監査 sink の欠落の検査の後、ペアリング検査より前。CORE-7・CORE-9・SEC-5)。
    ///
    /// 未実装ではなく、`docs/design/rootful-host-root.md` の決定(#2241。D1 A・D2 A)どおりの恒久拒否(start が user namespace を
    /// 必須とするため、start を通る構成では到達しない。権限昇格は特権ランチャー〔SUP-14〕で足りる)。exec の
    /// `plan_rootful_host_root`・`isolate_rootful_host_root` は結合試験・計測用の下位 API(D3 A-1)で、この launcher からは呼ばれない。
    /// 監査(SEC-4)には記録しない。
    #[must_use]
    pub fn privilege(mut self, privilege: IsolationPrivilege) -> Self {
        self.privilege = Some(privilege);
        self
    }

    /// `RootlessSubordinateIds` の写像の入力元(subuid / subgid と helper)。`RootlessSubordinateIds` では必須、
    /// それ以外の権限モデルで渡すと `build` が拒否する(取り違えを黙って無視しない。CORE-6・SEC-5・#2009)。
    #[must_use]
    pub fn subordinate_ids(mut self, source: SubordinateIdSource) -> Self {
        self.subordinate_ids = Some(source);
        self
    }

    /// pivot 前段の違反を記録する監査 sink(SEC-4)。core は自分では作らず、呼び出し側が渡す。
    #[must_use]
    pub fn audit_sink(mut self, sink: Arc<dyn AuditSink>) -> Self {
        self.audit_sink = Some(sink);
        self
    }

    /// 回収点(`ContainerChildProcess::wait` / `terminate`)が出す補助の `exit_signal` 監査(SIGSYS 終了)だけの
    /// 記録先(任意。SEC-4・ESC-06)。未指定なら [`Self::audit_sink`] を使う。
    ///
    /// 回収点は supervisor の監視スレッドなど複数スレッドのプロセスから呼ばれ、`FileAuditSink` の fork 隔離が使えない
    /// (rootless では代替経路も失敗する)。supervisor は単一スレッドの間に作った `ControlAuditRelay` をここへ渡す。
    /// launch の時点の記録(監査網羅の縮退・pre-pivot の違反)は単一スレッドで出るため `audit_sink` のままで、
    /// relay は閉じた表の理由つきの `Mount` しか運べず（それ以外の理由つきは `InvalidArgument`）、`audit_sink` 全体の差し替えには使わない。
    /// start の検証(bind・sysfs)の拒否の記録先は [`Self::rejection_audit_sink`]。
    #[must_use]
    pub fn exit_audit_sink(mut self, sink: Arc<dyn AuditSink>) -> Self {
        self.exit_audit_sink = Some(sink);
        self
    }

    /// start の設定検証(`claim_start` の bind mount の元・sysfs の拒否)が出す mount 層の拒否だけの記録先
    /// (任意。SEC-4)。未指定なら [`Self::audit_sink`] を使う。
    ///
    /// この検証は start の作業スレッド(入口スレッドが待つ間のため複数スレッド)で走り、`FileAuditSink` の fork 隔離が
    /// 使えない(rootless では代替経路も失敗して拒否が残らない)。supervisor は単一スレッドの間に作った
    /// `ControlAuditRelay`(理由なしの `Mount` と、rootfs の固定の違反の閉じた表の理由つき `Mount` を運べる)をここへ渡す。
    /// launch の時点の記録(監査網羅の縮退・
    /// pre-pivot の違反)は単一スレッドで出るので `audit_sink` のまま。
    #[must_use]
    pub fn rejection_audit_sink(mut self, sink: Arc<dyn AuditSink>) -> Self {
        self.rejection_audit_sink = Some(sink);
        self
    }

    /// start の cgroup 連鎖(手順 5)で制限ファイルへ書いた `linux.resources` の値(#2019・CORE-3・SEC-1)。
    ///
    /// launch は fork の前に `spec.config()` の `linux.resources` とこの値の一致を確かめ、食い違えば
    /// `FailedPrecondition` で拒否する(手順 5 と手順 8 の間に `config.json` が書き換えられても、書いた値と違う
    /// 制限のまま起動しない)。`linux.resources` が無い config では渡さない(`None` どうしが一致)。
    #[must_use]
    pub fn applied_resource_limits(mut self, applied: Option<LinuxResourceLimits>) -> Self {
        self.applied_resources = applied;
        self
    }

    /// 起動オプション(`--ipc`・`--shm-size`・`--tmpfs`・secrets / configs。SUP-12・CORE-5・#2625)。
    ///
    /// 呼び出し元は supervisor の start 経路(`ContainerOptions::launch_options` の結果)。launcher は launch のたびに
    /// (restart の再 launch を含む)同じ指定を使う。未指定なら既定の `/dev/shm`(64 MiB)1 件・注入なし・
    /// 専用の IPC namespace。`LaunchIpcMode::Host` だけが IPC namespace を外す緩和で、`config.json` からは外せない(SEC-1)。
    ///
    /// - 載せるもの: tmpfs・注入ファイル・IPC・rlimit(16 種へ補完して `Rlimits` 段と状態記録へ)・env の上書き。`--read-only`
    ///   (`root_readonly`)は config の `root.readonly` と OR を 1 回だけ取り、mount の RDONLY・Landlock の root 規則・分離の記録へ
    ///   同じ実効値を渡す。
    /// - `Host`: IPC namespace を作らず `/dev/shm` を載せず、Landlock の暗黙マウントを `WithoutShm` にする。
    ///   `reject_protected_paths_over_implicit_dev` は常に全暗黙マウントで判定するため、`WithoutShm` でも `/dev/shm` 上の
    ///   保護パス指定を拒否する(厳しい側。fail-closed)。
    /// - 範囲写像の holder が継承するメモリから secret を外す方式(封印 memfd)は `InjectedContent` の doc を参照。
    /// - stdin: `LaunchOptions::stdin` が `Pipe` のときだけ spawn が pipe を作り、読み取り側を init の fd 0、書き込み側を
    ///   `LaunchedProcess::take_stdin` で返す(既定の `Null` は `/dev/null`。SUP-7・CRI-6・SEC-1)。
    /// - CLI からの受け渡し: `--ulimit`・`--env`・`--ipc`・`--shm-size`・`--tmpfs`・`--read-only` は渡る。
    ///   注入ファイル(secrets / configs)を渡すフラグは未提供。
    #[must_use]
    pub fn launch_options(mut self, options: LaunchOptions) -> Self {
        self.launch_options = Some(options);
        self
    }

    /// ERRNO 側の拒否の届け方(SEC-4)。既定は [`crate::seccomp::ErrnoDelivery::Errno`](通知なし。listener を
    /// 受け取っても応答者がいなくてよい)。`UserNotif` は **launch で得た listener に応答する者がいる呼び出し元だけ**が
    /// 指定する(supervisor の start 経路が `LaunchedProcess::take_seccomp_listener` で受け取って応答する)。
    /// 応答者がいないまま指定すると、拒否対象の syscall が listener を閉じるまで止まる(閉じれば `ENOSYS`)。
    /// 既存の exec 経路(`exec/reapply.rs`)と送り手の無い経路は常に ERRNO のまま(exec の本番経路は `UserNotif` を指定し、
    /// 応答するのは exec の親)。
    #[must_use]
    pub fn seccomp_errno_delivery(mut self, delivery: crate::seccomp::ErrnoDelivery) -> Self {
        self.seccomp_delivery = delivery;
        self
    }

    /// 試験用: exec 直前の netns の素性の照合で、supervisor の netns の代わりに使う基準 `(dev, ino)` を差し替える
    /// (`network_mode=host` の拒否の場面を実機で作るため。NET-6・SEC-1・#3206)。`exec-test-support` feature の下のみ
    /// 存在し、本番ビルドからは差し替えられない。
    #[cfg(feature = "exec-test-support")]
    #[must_use]
    pub fn netns_baseline_override_for_test(mut self, dev: u64, ino: u64) -> Self {
        self.netns_baseline_override = Some((dev, ino));
        self
    }

    /// `LaunchNetworkMode::Attachable` の起動で、exec 直前の同期点の中で呼ぶ準備処理(NET-9・CORE-6・SEC-1・REPAIR-5・#1939)。
    ///
    /// 呼び出し元は supervisor の start 経路(holder の保持と pasta の起動を行うフックを注入する)。
    /// `Attachable` の起動オプションと対で渡す: `Attachable` なのに無い、`Attachable` でないのにある、`Attachable` が
    /// rootless 以外の権限モデルである、のいずれも `build` が fork の前に拒否する(取り違えを黙って無視しない)。
    /// restart の再 launch でも同じフックを使う。契約は [`super::NetnsAttachHook`] を参照。
    ///
    /// `Host`・`Loopback`・`Attachable` は exec 直前の同期点を通す(`exec::netns_sync`)。`Attachable`(rootless の pasta 構成)は
    /// netns と user namespace の fd を子が C へこの順で渡し、フックが成功したときだけ C が合図を送る。
    /// フックの失敗・期限切れでは子を exec させずに回収する。
    #[must_use]
    pub fn netns_attach_hook(mut self, hook: Arc<dyn super::NetnsAttachHook>) -> Self {
        self.netns_attach_hook = Some(hook);
        self
    }

    /// init が pivot 前の段（`mount_binds` の後・`readonly_paths` の前）で呼ぶ処理（CDI の `createContainer` hook。GPU-2・#5573）。
    ///
    /// restart の再 launch でも同じ処理を launch のたびに呼ぶ。契約は [`super::PrePivotHook`] を参照。
    #[must_use]
    pub fn pre_pivot_hook(mut self, hook: Arc<dyn super::PrePivotHook>) -> Self {
        self.pre_pivot_hook = Some(hook);
        self
    }

    /// `pre_pivot_hook` の計測を、launch のたびに（失敗・期限切れでも）起動元へ写す口。hook の実装と同じものを渡す（REPAIR-4・#5573）。
    #[must_use]
    pub fn pre_pivot_report(mut self, report: Arc<super::PrePivotReport>) -> Self {
        self.pre_pivot_report = Some(report);
        self
    }

    /// 端末つき起動(`process.terminal: true`)を受ける opt-in(CRI-6・SEC-1・CORE-5・#4070)。
    ///
    /// 有効にすると、`start` が `process.terminal: true` を拒否せず、PID 1 がコンテナの devpts から pty を割り当てて
    /// slave を fd 0〜2 と制御端末にし、master を [`LaunchedProcess::take_pty_master`] で呼び出し側(supervisor)へ返す。
    /// 既定は無効(`Unimplemented`)。master を保持して捕捉する側(supervisor)は、これを有効にする launcher を組み立てるときに
    /// 対で扱う責務を負う。master の受信の位置は `exec::launch_intermediate` を参照。
    ///
    /// 割り当てと slave の `/dev/console` への bind は、bind の `open_tree`・`move_mount` が seccomp の拒否集合にあり
    /// `CAP_SYS_ADMIN` も要るため、pivot 後・制限(ステージ列)の **前**に行う(runc と同じ位置)。
    /// `process.user` が 0/0 以外なら slave の所有者を補正する。
    #[must_use]
    pub fn with_terminal_support(mut self) -> Self {
        #[cfg(target_os = "linux")]
        {
            self.terminal_support = true;
        }
        self
    }

    /// 監査の網羅を満たせない環境(カーネル監査頼みの層の縮退)への方針(SEC-4・#2027)。既定は
    /// [`crate::audit_log::AuditCoveragePolicy::BestEffort`](警告して起動を続け、縮退を `launchIsolation` と監査記録に残す)。
    /// `Strict` は縮退(調べられなかった場合を含む)を fork の前に `FailedPrecondition` で拒否する(opt-in)。
    #[must_use]
    pub fn audit_coverage_policy(mut self, policy: crate::audit_log::AuditCoveragePolicy) -> Self {
        self.audit_policy = policy;
        self
    }

    /// 起動のたびに cgroup 参加フックを作る源(`ContainerCgroup::join_hook` を呼ぶクロージャ等。CORE-3)。
    #[must_use]
    pub fn cgroup_join_source(
        mut self,
        source: impl Fn() -> Result<CgroupJoin, CgroupError> + Send + Sync + 'static,
    ) -> Self {
        self.cgroup_join_source = Some(Box::new(source));
        self
    }
}

impl ProductionLauncherBuilder {
    /// launcher を作る。呼び出しプロセスを child subreaper にし(失敗なら `Err`)、その証跡を保持する
    /// (再親付けされた PID 1 を pid 指定で回収するため。CORE-1)。
    ///
    /// Linux 以外は常に `Unimplemented`。Linux の検査順: 必須値(権限モデル → 監査 sink)の欠落が `InvalidArgument`、
    /// 次に `RootfulHostRoot` が `PermissionDenied`(恒久拒否。SEC-5)、その後に注入・ペアリング・写像の検査。
    /// いずれも subreaper 化より前で、拒否は副作用を残さない。
    pub fn build(self) -> Result<ProductionLauncher, TraitError> {
        #[cfg(target_os = "linux")]
        {
            let missing = |what: &'static str| TraitError::new(ErrorCode::InvalidArgument, what);
            let privilege = self
                .privilege
                .ok_or_else(|| missing("the launcher requires an isolation privilege model"))?;
            let audit_sink = self
                .audit_sink
                .ok_or_else(|| missing("the launcher requires an audit sink"))?;
            // rootful の恒久拒否は、ペアリング検査(Attachable / JoinPinned との組)より前に、同じ code・文言で返す(#2241)。
            if privilege == IsolationPrivilege::RootfulHostRoot {
                return Err(rootful_refused());
            }
            // 写像の解決と検証・注入との併用の拒否は subreaper 化(プロセス属性の変更)より前に行い、
            // 拒否で副作用を残さない(失敗した build の後に孤児を回収し続けない)。
            if let Some(options) = &self.launch_options {
                refuse_inject_with_subordinate(privilege, options)?;
            }
            check_attach_hook_pairing(
                privilege,
                self.launch_options.as_ref(),
                self.netns_attach_hook.is_some(),
            )?;
            check_netns_join_pairing(privilege, self.launch_options.as_ref())?;
            let subordinate = resolve_privilege(
                privilege,
                self.subordinate_ids,
                crate::sys::effective_uid(),
                crate::sys::effective_gid(),
            )?;
            let subreaper = ChildSubreaper::enable().map_err(|e| {
                TraitError::new(
                    e.code,
                    "failed to become a child subreaper for the launcher",
                )
            })?;
            let mut inner = Inner::new(
                Box::new(RealOps { subreaper }),
                privilege,
                subordinate,
                audit_sink,
                self.cgroup_join_source,
            );
            inner.applied_resources = self.applied_resources;
            inner.launch_options = self.launch_options;
            inner.seccomp_delivery = self.seccomp_delivery;
            inner.audit_policy = self.audit_policy;
            inner.exit_audit_sink = self.exit_audit_sink;
            inner.netns_attach_hook = self.netns_attach_hook;
            inner.pre_pivot_hook = self.pre_pivot_hook;
            inner.pre_pivot_report = self.pre_pivot_report;
            inner.terminal_support = self.terminal_support;
            inner.rejection_audit_sink = self.rejection_audit_sink;
            #[cfg(feature = "exec-test-support")]
            {
                inner.netns_baseline_override = self.netns_baseline_override;
            }
            Ok(ProductionLauncher { inner })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(TraitError::new(
                ErrorCode::Unimplemented,
                "production launcher requires Linux",
            ))
        }
    }
}

/// CDI のデバイスノードと権限モデルの組を launch の冒頭(fork の前・副作用なし)で検査する(GPU-2・CORE-6・SEC-5)。
///
/// 起動オプションのノードは rootless の申告で検証済み(`LaunchOptions::with_cdi_device_nodes`)で、spawn も常に
/// rootless を申告する。rootless 以外の権限モデルとの組は、rootful の恒久拒否(#2241)より前に `FailedPrecondition` で拒否し、
/// rootful を許す日にも init(`/dev` の作成)まで遅らせない。
#[cfg(target_os = "linux")]
fn check_cdi_privilege(
    privilege: IsolationPrivilege,
    options: Option<&LaunchOptions>,
) -> Result<(), TraitError> {
    let has_nodes = options.is_some_and(|o| !o.cdi_device_nodes().is_empty());
    if has_nodes
        && !matches!(
            privilege,
            IsolationPrivilege::RootlessSingleId | IsolationPrivilege::RootlessSubordinateIds
        )
    {
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            crate::exec::ROOTFUL_CDI_MESSAGE,
        ));
    }
    Ok(())
}

/// `RootfulHostRoot` の恒久拒否(#2241 の決定 D1 A・D2 A。SEC-5)。`build` の先頭と `launch` の先頭、
/// ペアリング検査の rootful 分岐が同じ code・固定文言(値を含まない)で返す。監査(SEC-4)には記録しない。
/// 例外: CDI のノードがある `launch` は、先に [`check_cdi_privilege`] が `FailedPrecondition` で返す。
#[cfg(target_os = "linux")]
fn rootful_refused() -> TraitError {
    TraitError::new(ErrorCode::PermissionDenied, super::ROOTFUL_REFUSED_MESSAGE)
}

/// `Attachable` の起動オプションと、`NetnsAttachHook` と、権限モデルの組を `build` で検査する(fork の前・副作用なし。
/// NET-9・CORE-6・SEC-1)。
///
/// - `Attachable` でフックが無い: `InvalidArgument`
/// - フックがあるのに `Attachable` でない: `InvalidArgument`(取り違えを黙って無視しない)
/// - `Attachable` が rootful: `PermissionDenied`(`build` の先頭で拒否済みのためここには到達しない多重防御)
#[cfg(target_os = "linux")]
fn check_attach_hook_pairing(
    privilege: IsolationPrivilege,
    options: Option<&LaunchOptions>,
    has_hook: bool,
) -> Result<(), TraitError> {
    let attachable = options.is_some_and(|o| o.network() == LaunchNetworkMode::Attachable);
    if attachable && !has_hook {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "the attachable network mode requires a netns attach hook",
        ));
    }
    if !attachable && has_hook {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "a netns attach hook is only valid for the attachable network mode",
        ));
    }
    if attachable
        && !matches!(
            privilege,
            IsolationPrivilege::RootlessSingleId | IsolationPrivilege::RootlessSubordinateIds
        )
    {
        return Err(rootful_refused());
    }
    Ok(())
}

/// `JoinPinned` の起動オプションと参加先と、権限モデルの組を `build` で検査する(fork の前・副作用なし。
/// D12・NET-1・SEC-1・CORE-3)。
///
/// - `JoinPinned` で参加先が無い: `InvalidArgument`(予約の後で渡す印〔`LaunchOptions::with_deferred_netns_join`〕があれば通す。
///   渡し忘れは `ClaimedNetnsStart::launch` が断る。#3074)
/// - 参加先があるのに `JoinPinned` でない: `InvalidArgument`(取り違えを黙って無視しない)
/// - `JoinPinned` が rootless の 2 種(特権ランチャー経由で ambient に `CAP_SYS_ADMIN` を持つ非 root を含む)以外の権限モデル:
///   `PermissionDenied`(rootful は `build` の先頭で拒否済みのため、ここには到達しない多重防御)
///
/// 参加先(`LaunchOptions::with_netns_join`)は start が置き場の fd 起点で 1 回だけ開いて固定し(`PinnedNetnsJoin`。素性・所有者
/// 〔init〕を検証、受理と拒否は層 `netns_join` で監査)、`LaunchSpec::pinned_netns` に載る。中間プロセス I は **user namespace を
/// 作る前に** `exec::join_pinned_netns` で `setns(CLONE_NEWNET)` する(順序が逆だと init 所有の netns に対する `CAP_SYS_ADMIN` を
/// 持てず `EPERM`)。分離の集合に `Net` は入れない。exec 直前の同期点(D8)は pin 時の素性との一致を期待する。
/// pod の join との併用は拒否する。供給側は supervisor の `net_plugin_rpc`(start への結線は未実装。REPAIR-3・#3074)。
#[cfg(target_os = "linux")]
fn check_netns_join_pairing(
    privilege: IsolationPrivilege,
    options: Option<&LaunchOptions>,
) -> Result<(), TraitError> {
    let pinned = options.is_some_and(|o| o.network() == LaunchNetworkMode::JoinPinned);
    let has_target = options.is_some_and(|o| o.netns_join().is_some());
    let deferred = options.is_some_and(LaunchOptions::netns_join_deferred);
    if pinned && !has_target && !deferred {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "the pinned network join mode requires a join target",
        ));
    }
    if !pinned && has_target {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "a network join target is only valid for the pinned network join mode",
        ));
    }
    if pinned
        && !matches!(
            privilege,
            IsolationPrivilege::RootlessSingleId | IsolationPrivilege::RootlessSubordinateIds
        )
    {
        return Err(rootful_refused());
    }
    Ok(())
}

/// exec 直前の netns の素性の同期点の要求を、起動モードと実効の扱いの組から決める(NET-6・SEC-1。
/// `docs/design/network-wiring.md` D8)。
///
/// `Host` かつ `HostShared` は基準と同じ、`Loopback` / `Attachable` かつ `NewLoopback` は基準と異なる(`Attachable` は
/// netns と user namespace の 2 本を渡す。NET-9)。`FromConfig`(既定・CRI の経路)は、実効が `PodJoined`
/// (pod の netns へ join)のときだけ、pin 時に固定した netns の素性との一致を期待して通す(`pinned`。
/// `setns` は固定した fd で行うため通常は一致する。D8 の多重防御)。`HostShared`・`NewLoopback` の `FromConfig` は
/// 通さない(D7: 既定を変えても CRI の経路の挙動を変えない)。
/// 上の組以外は start の突き合わせ(`reconcile_network`)と食い違う不整合で、fork の前に `Internal` で拒否する。
/// `baseline` は試験用の差し替え(通常は `None`で、launch の入口で C が自分の netns から取る)。
#[cfg(target_os = "linux")]
fn netns_sync_request(
    mode: LaunchNetworkMode,
    effective: EffectiveNetwork,
    baseline: Option<crate::exec::NetnsIdentity>,
    pinned: Option<crate::exec::NetnsIdentity>,
) -> Result<Option<crate::exec::NetnsSyncRequest>, TraitError> {
    use crate::exec::{NetnsExpectation, NetnsHandover, NetnsSyncRequest};
    // pod の netns へ join する起動は、基準に pin した netns の素性を渡して一致を期待する(試験用の差し替えは使わない)。
    let (baseline, (expectation, handover)) = match (mode, effective) {
        (LaunchNetworkMode::FromConfig, EffectiveNetwork::PodJoined) => match pinned {
            Some(pinned) => (
                Some(pinned),
                (NetnsExpectation::SameAsBaseline, NetnsHandover::NetOnly),
            ),
            None => {
                return Err(TraitError::new(
                    ErrorCode::Internal,
                    "the pod network join has no pinned network namespace",
                ));
            }
        },
        // init 所有の pin 済み netns へ参加する起動は、pin 時に固定した素性との一致を期待して通す(D8 の多重防御。
        // `setns` は固定した fd で行うため通常は一致する。NET-1・SEC-1・#3069)。
        (LaunchNetworkMode::JoinPinned, EffectiveNetwork::PinnedJoined) => match pinned {
            Some(pinned) => (
                Some(pinned),
                (NetnsExpectation::SameAsBaseline, NetnsHandover::NetOnly),
            ),
            None => {
                return Err(TraitError::new(
                    ErrorCode::Internal,
                    "the pinned network join has no pinned network namespace",
                ));
            }
        },
        (LaunchNetworkMode::FromConfig, _) => return Ok(None),
        (_, mode_effective) => (baseline, plain_netns_expectation(mode, mode_effective)?),
    };
    Ok(Some(NetnsSyncRequest {
        expectation,
        baseline,
        handover,
    }))
}

/// `Host`・`Loopback`・`Attachable` の同期点の期待(`netns_sync_request` の表の残り)。組が不整合なら `Internal`。
#[cfg(target_os = "linux")]
fn plain_netns_expectation(
    mode: LaunchNetworkMode,
    effective: EffectiveNetwork,
) -> Result<(crate::exec::NetnsExpectation, crate::exec::NetnsHandover), TraitError> {
    use crate::exec::{NetnsExpectation, NetnsHandover};
    let (expectation, handover) = match (mode, effective) {
        (LaunchNetworkMode::Host, EffectiveNetwork::HostShared) => {
            (NetnsExpectation::SameAsBaseline, NetnsHandover::NetOnly)
        }
        (LaunchNetworkMode::Loopback, EffectiveNetwork::NewLoopback) => (
            NetnsExpectation::DiffersFromBaseline,
            NetnsHandover::NetOnly,
        ),
        (LaunchNetworkMode::Attachable, EffectiveNetwork::NewLoopback) => (
            NetnsExpectation::DiffersFromBaseline,
            NetnsHandover::NetAndUser,
        ),
        _ => {
            return Err(TraitError::new(
                ErrorCode::Internal,
                "the network mode does not match the reconciled network namespace plan",
            ));
        }
    };
    Ok((expectation, handover))
}

/// 利用者指定の tmpfs と注入ディレクトリ(いずれも pivot 前段で載せる tmpfs)が、config の
/// `linux.readonlyPaths` の厳密な子孫のとき拒否する(fail-closed。SEC-2・CORE-5・#2625)。
///
/// `apply_readonly_paths` は readonlyPaths のマウント上端だけを読み取り専用にし、子マウント（`/sys` を除く）は
/// 検査しないため、`readonlyPaths=["/data"]` の配下に書き込み可能な tmpfs `/data/cache` を置くと書き込み可能のまま残る。
/// 同一の宛先は上端が読み取り専用になるため対象外。fork 前に呼び、子を作らず拒否する。
#[cfg(target_os = "linux")]
fn check_tmpfs_against_readonly_paths(
    readonly: &[crate::path_masks::ProtectedPath],
    tmpfs: &TmpfsMountSet,
    inject: Option<&InjectedFileSet>,
) -> Result<(), TraitError> {
    use crate::injected_files::within;
    let inside = |dest: &str| readonly.iter().any(|r| within(dest, r.as_str()));
    let tmpfs_hit = tmpfs
        .mounts()
        .iter()
        .any(|t| inside(t.destination.as_str()));
    let inject_hit = inject.is_some_and(|i| i.groups().iter().any(|g| inside(g.directory)));
    if tmpfs_hit || inject_hit {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "a tmpfs mount or injected file directory lies under a read-only path",
        ));
    }
    Ok(())
}

/// rootless(`RootlessSubordinateIds`・`RootlessSingleId`)と、呼び出し元のメモリにある注入内容の併用を拒否する(fail-closed)。
///
/// ID 写像の holder は中間プロセスのメモリを fork で継承し、`run_userns_holder` で dumpable になるため、
/// Yama=0 では同一 UID の別プロセスから継承したメモリを読める(単一 ID も、non-dumpable の I は holder 経由で
/// 写像を書く。`exec::isolate`)。注入内容が封印 memfd
/// (`InjectedContent::from_file`)にあれば内容はユーザー空間のメモリに載らず holder も fd を持たないので通す。
/// `InjectedContent::from_bytes` の内容(呼び出し元のヒープに残る)だけを拒否する(#2628・SEC-1・SEC-5・CORE-6・
/// SUP-12。方式は `docs/design/rootless-id-map-holder.md`)。`build` と launch の両方で呼ぶ(builder の呼び出し順で迂回させない)。
#[cfg(target_os = "linux")]
fn refuse_inject_with_subordinate(
    privilege: IsolationPrivilege,
    options: &LaunchOptions,
) -> Result<(), TraitError> {
    if matches!(
        privilege,
        IsolationPrivilege::RootlessSubordinateIds | IsolationPrivilege::RootlessSingleId
    ) && options
        .inject()
        .files()
        .iter()
        .any(|f| f.content().is_caller_memory())
    {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "injected file content held in process memory cannot be combined with a rootless privilege model",
        ));
    }
    Ok(())
}

/// `RootlessSubordinateIds` の写像の入力元(`/etc/subuid`・`/etc/subgid` と `newuidmap` / `newgidmap` のパス。
/// CORE-6・SEC-5)。
///
/// 呼び出し元は supervisor(結線済み。#2243。選ぶ条件と名前の取得は supervisor の start 経路)。パスはすべて絶対パスで、
/// `PATH` は探索しない。所有者の名前は呼び出し側(supervisor の `id_model`)が `/etc/passwd`、無ければ NSS(`getent`)で
/// 解決して渡す(ライブラリは `$USER` を読まず NSS も使わない)。一般的な `/etc/subuid` はユーザー名で書かれるため、
/// 名前を渡さないと数値の uid の行しか一致しない。
/// 範囲の読み取りと helper の検証は [`ProductionLauncherBuilder::build`] が行う。
///
/// 範囲写像の入力元はこの `/etc/subuid`・`/etc/subgid` と `newuidmap` / `newgidmap` だけ。config の `linux.uidMappings` /
/// `gidMappings` は `start` が拒否する(受けないことは決定済み。`docs/design/config-id-mappings.md`)。
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct SubordinateIdSource {
    owner_name: Option<String>,
    subuid: PathBuf,
    subgid: PathBuf,
    newuidmap: PathBuf,
    newgidmap: PathBuf,
    helper_timeout: Duration,
}

#[cfg(target_os = "linux")]
impl SubordinateIdSource {
    /// 既定の位置(`/etc/subuid`・`/etc/subgid`・`/usr/bin/newuidmap`・`/usr/bin/newgidmap`・
    /// `DEFAULT_HELPER_TIMEOUT`)を使う。`owner_name` は `/etc/subuid` の第 1 フィールドと照合する起動ユーザー名。
    pub fn system(owner_name: Option<String>) -> Result<Self, TraitError> {
        Self::with_paths(
            owner_name,
            Path::new("/etc/subuid"),
            Path::new("/etc/subgid"),
            Path::new("/usr/bin/newuidmap"),
            Path::new("/usr/bin/newgidmap"),
            DEFAULT_HELPER_TIMEOUT,
        )
    }

    /// 範囲写像の解決(`resolve_id_maps`)だけに使う入力元を、subuid / subgid のパスだけ指定して作る。
    ///
    /// helper のパスとタイムアウトは既定のまま。呼び出し元は supervisor の `id_model`(start と pull の展開が同じ
    /// 解決を共有する。#2389・SEC-5・CORE-6)と試験。パスの検証は `with_paths` と同じ。
    pub fn with_id_files(
        owner_name: Option<String>,
        subuid: &Path,
        subgid: &Path,
    ) -> Result<Self, TraitError> {
        Self::with_paths(
            owner_name,
            subuid,
            subgid,
            Path::new("/usr/bin/newuidmap"),
            Path::new("/usr/bin/newgidmap"),
            DEFAULT_HELPER_TIMEOUT,
        )
    }

    /// 起動する利用者の `uid` / `gid` について、範囲写像(コンテナ 0 → 自 ID、1.. → subordinate 範囲)を組み立てる。
    ///
    /// start の本番 launcher(`resolve_privilege`)と、pull 時の展開の所有者(cli の `image_ownership`。
    /// `ChownMapped` / `ChownInUserNamespace` に渡す写像。#2389)が同じこの関数を呼ぶ。所有者の解決を
    /// 別々に持たないための唯一の入口で、副作用は無い(helper の検証は含まない)。
    ///
    /// 拒否: `uid` / `gid` が 0(`PermissionDenied`。SEC-5)、範囲が 0 件(`FailedPrecondition`。単一 ID へ
    /// 黙って縮退しない)、ホスト ID 0 を含む範囲(`PermissionDenied`)、読み取り・解析の失敗。
    /// 文言は固定の英語で、パス・errno・ユーザー名を含めない。
    pub fn resolve_id_maps(&self, uid: u32, gid: u32) -> Result<SubordinateIdMaps, TraitError> {
        let fail = |code: ErrorCode| {
            TraitError::new(
                code,
                "failed to resolve the subordinate id mapping for the launcher",
            )
        };
        if uid == 0 || gid == 0 {
            return Err(TraitError::new(
                ErrorCode::PermissionDenied,
                "refusing to map the host root identity",
            ));
        }
        let owner = SubIdOwner::new(uid, self.owner_name.clone()).map_err(|e| fail(e.code))?;
        let uid_ranges = load_subordinate_ids(&self.subuid, &owner).map_err(|e| fail(e.code))?;
        let gid_ranges = load_subordinate_ids(&self.subgid, &owner).map_err(|e| fail(e.code))?;
        if uid_ranges.is_empty() || gid_ranges.is_empty() {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "no subordinate id range is assigned to the launching user",
            ));
        }
        Ok(SubordinateIdMaps {
            uid: rootless_mapping(uid, &uid_ranges).map_err(|e| fail(e.code))?,
            gid: rootless_mapping(gid, &gid_ranges).map_err(|e| fail(e.code))?,
        })
    }

    /// 明示パスで作る(試験・別配置向け)。パスは絶対パスのみ、`helper_timeout` は 1..=60 秒、名前は
    /// `[A-Za-z0-9._-]`・32 文字以内。違反は `InvalidArgument`(副作用なし)。
    pub fn with_paths(
        owner_name: Option<String>,
        subuid: &Path,
        subgid: &Path,
        newuidmap: &Path,
        newgidmap: &Path,
        helper_timeout: Duration,
    ) -> Result<Self, TraitError> {
        let invalid = |what: &'static str| Err(TraitError::new(ErrorCode::InvalidArgument, what));
        if SubIdOwner::new(0, owner_name.clone()).is_err() {
            return invalid("the subordinate id owner name is invalid");
        }
        if ![subuid, subgid, newuidmap, newgidmap]
            .iter()
            .all(|p| p.is_absolute())
        {
            return invalid("the subordinate id source paths must be absolute");
        }
        if helper_timeout < Duration::from_secs(1) || helper_timeout > Duration::from_secs(60) {
            return invalid("the id map helper timeout must be within 1..=60 seconds");
        }
        Ok(Self {
            owner_name,
            subuid: subuid.to_path_buf(),
            subgid: subgid.to_path_buf(),
            newuidmap: newuidmap.to_path_buf(),
            newgidmap: newgidmap.to_path_buf(),
            helper_timeout,
        })
    }
}

/// `SubordinateIdSource::resolve_id_maps` の結果(uid 側と gid 側の写像)。
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct SubordinateIdMaps {
    uid: IdMapSet,
    gid: IdMapSet,
}

#[cfg(target_os = "linux")]
impl SubordinateIdMaps {
    /// uid の写像。
    pub fn uid(&self) -> &IdMapSet {
        &self.uid
    }

    /// gid の写像。
    pub fn gid(&self) -> &IdMapSet {
        &self.gid
    }
}

/// subuid 所有の rootfs の木を userns の中で消すための入力(`SubordinateIdSource::removal_inputs`。#2540)。
#[cfg(target_os = "linux")]
pub(super) struct RemovalInputs {
    /// uid の範囲写像(コンテナ 0 → 自 euid、1.. → subordinate 範囲)。
    pub(super) uid: IdMapSet,
    /// gid の範囲写像。
    pub(super) gid: IdMapSet,
    /// 写像の書き込み経路(`newuidmap` / `newgidmap`)。
    pub(super) writer: IdMapWriter,
    /// helper の応答の期限。
    pub(super) timeout: Duration,
}

#[cfg(target_os = "linux")]
impl SubordinateIdSource {
    /// image rootfs の削除(userns の中で subuid 所有の木を消す。`oci_runtime::image_rootfs`。SEC-5・#2540)に
    /// 使う写像・書き込み経路・期限を解決する。副作用は無い。start の本番 launcher と同じ解決
    /// ([`Self::resolve_id_maps`]・`HelperPaths::new`)を共有し、所有者の解決を別々に持たない。
    ///
    /// 拒否の分類と文言は [`Self::resolve_id_maps`] と同じ(パス・errno・ユーザー名を含めない)。
    pub(super) fn removal_inputs(&self, euid: u32, egid: u32) -> Result<RemovalInputs, TraitError> {
        let maps = self.resolve_id_maps(euid, egid)?;
        let helper = HelperPaths::new(&self.newuidmap, &self.newgidmap).map_err(|e| {
            TraitError::new(
                e.code,
                "failed to resolve the subordinate id mapping for the launcher",
            )
        })?;
        Ok(RemovalInputs {
            uid: maps.uid,
            gid: maps.gid,
            writer: IdMapWriter::Helper(helper),
            timeout: self.helper_timeout,
        })
    }
}

/// 構築時に解決・検証済みの範囲写像(`Inner` が保持し、起動のたびに `plan_rootless_subordinate` へ渡す)。
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub(super) struct SubordinateIds {
    pub(super) uid: IdMapSet,
    pub(super) gid: IdMapSet,
    pub(super) writer: IdMapWriter,
    pub(super) timeout: Duration,
}

/// 権限モデルと写像の入力元の整合を検査し、`RootlessSubordinateIds` なら写像を解決する(副作用なし。
/// `build` が subreaper 化の前に呼ぶ。`euid` / `egid` を引数に取りテスト可能にした純関数)。
///
/// 拒否: 入力元が無い・不要な権限モデルで渡された(`InvalidArgument`)、euid / egid が 0(`PermissionDenied`。
/// SEC-5)、範囲が 0 件(`FailedPrecondition`。単一 ID へ黙って縮退しない)、ホスト ID 0 を含む範囲
/// (`PermissionDenied`。`IdMapSet::new`)、subuid / subgid の読み取り・解析の失敗、helper の検証の失敗。
/// 文言は固定の英語で、パス・errno・ユーザー名を含めない。
#[cfg(target_os = "linux")]
pub(super) fn resolve_privilege(
    privilege: IsolationPrivilege,
    source: Option<SubordinateIdSource>,
    euid: u32,
    egid: u32,
) -> Result<Option<SubordinateIds>, TraitError> {
    let fail = |code: ErrorCode| {
        TraitError::new(
            code,
            "failed to resolve the subordinate id mapping for the launcher",
        )
    };
    match (privilege, source) {
        (IsolationPrivilege::RootlessSubordinateIds, Some(source)) => {
            // 範囲の読み取りと写像の組み立ては pull 時の展開と共有する(#2389)。
            let SubordinateIdMaps { uid, gid } = source.resolve_id_maps(euid, egid)?;
            let helper =
                HelperPaths::new(&source.newuidmap, &source.newgidmap).map_err(|e| fail(e.code))?;
            Ok(Some(SubordinateIds {
                uid,
                gid,
                writer: IdMapWriter::Helper(helper),
                timeout: source.helper_timeout,
            }))
        }
        (IsolationPrivilege::RootlessSubordinateIds, None) => Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "the subordinate id privilege model requires a subordinate id source",
        )),
        (_, Some(_)) => Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "a subordinate id source is only valid for the subordinate id privilege model",
        )),
        (_, None) => Ok(None),
    }
}

impl ProcessLauncher for ProductionLauncher {
    /// fork は単一スレッドの呼び出しを要求するため、start は呼び出しスレッドで直接 `launch` を呼ぶ(REPAIR-5)。
    fn launch_mode(&self) -> LaunchMode {
        LaunchMode::SelfBounded
    }

    /// 端末つき起動の opt-in（`with_terminal_support`。CRI-6・SEC-1）。
    fn supports_terminal(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.inner.terminal_support
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self.never {}
        }
    }

    /// 起動オプションの network モード(start が予約前に config と突き合わせる。NET-6・SEC-1)。
    /// launch で使う値と同じ `launch_options` から取る(未指定は `FromConfig`)。
    fn network_mode(&self) -> LaunchNetworkMode {
        #[cfg(target_os = "linux")]
        {
            self.inner
                .launch_options
                .as_ref()
                .map_or(LaunchNetworkMode::FromConfig, LaunchOptions::network)
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self.never {}
        }
    }

    /// 起動オプションの `JoinPinned` の参加先(start が開いて fd に固定する。D12・NET-1・SEC-1・#3069)。
    /// `network_mode` と同じ `launch_options` から取る。
    fn netns_join_target(&self) -> Option<&super::NetnsJoinTarget> {
        #[cfg(target_os = "linux")]
        {
            self.inner
                .launch_options
                .as_ref()
                .and_then(LaunchOptions::netns_join)
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self.never {}
        }
    }

    /// 起動オプションの pod の共有 `/dev/shm` の元(start が開いて fd に固定する。CRI-2・CORE-3・SEC-1・SEC-5・#4822)。
    /// `network_mode` と同じ `launch_options` から取る。
    fn pod_shm_source(&self) -> Option<&super::PodShmSource> {
        #[cfg(target_os = "linux")]
        {
            self.inner
                .launch_options
                .as_ref()
                .and_then(LaunchOptions::pod_shm)
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self.never {}
        }
    }

    /// 起動オプションの CDI の mounts(start が `mounts[]` の後ろへ足す。GPU-2・SEC-1)。`launch_options` から取る。
    fn cdi_mounts(&self) -> &[super::config::OciMount] {
        #[cfg(target_os = "linux")]
        {
            self.inner
                .launch_options
                .as_ref()
                .map_or(&[], LaunchOptions::cdi_mounts)
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self.never {}
        }
    }

    /// 起動オプションの pid namespace の TARGET(start が参加先の fd として使う。CRI-2・CORE-3・SEC-1・SEC-5・#4819)。
    /// `network_mode` と同じ `launch_options` から取る。
    fn pid_target(&self) -> Option<&super::PinnedPidTarget> {
        #[cfg(target_os = "linux")]
        {
            self.inner
                .launch_options
                .as_ref()
                .and_then(LaunchOptions::pid_target)
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self.never {}
        }
    }

    /// 暗黙の供給済みマウントの供給(start が `mounts[]` の該当項目を許可表で照合する。OCI-4・SEC-1・#4717)。
    /// 起動オプションは launch と同じ `launch_options`(未指定は既定)、devpts の `gid=` は spawn と同じ gid の写像
    /// (範囲写像の gid か、egid の単一 ID)から devpts の作成と同じ規則で求める。求められなければ `None`(何も受けない)。
    fn implicit_mount_supply(&self) -> Option<super::ImplicitSupply> {
        #[cfg(target_os = "linux")]
        {
            let default_options;
            let options = match &self.inner.launch_options {
                Some(options) => options,
                None => {
                    default_options = LaunchOptions::try_default().ok()?;
                    &default_options
                }
            };
            let single_gid;
            let gid_map = match &self.inner.subordinate {
                Some(ids) => &ids.gid,
                None => {
                    single_gid =
                        crate::rootless::single_id_mapping(crate::sys::effective_gid()).ok()?;
                    &single_gid
                }
            };
            let gid = crate::exec::devpts_gid(crate::exec::DevptsGidSource::Rootless(gid_map));
            Some(super::ImplicitSupply::for_launch(
                options,
                gid == crate::sys::DevptsGid::Tty,
            ))
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self.never {}
        }
    }

    /// start が設定の検証で拒否したときの記録先を貸す(SEC-4)。`rejection_audit_sink` の指定があればそれ、
    /// 無ければ launcher の監査 sink。
    fn rejection_audit_sink(&self) -> Option<&dyn AuditSink> {
        #[cfg(target_os = "linux")]
        {
            Some(
                self.inner
                    .rejection_audit_sink
                    .as_ref()
                    .unwrap_or(&self.inner.audit_sink)
                    .as_ref(),
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self.never {}
        }
    }

    /// 直近の `launch` の失敗で、回収できなかった子が残っている可能性があるか(CORE-2)。
    fn last_launch_may_have_left_process(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.inner.left_process.load(Ordering::SeqCst)
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self.never {}
        }
    }

    fn launch(
        &self,
        spec: &LaunchSpec,
        timeout: Duration,
    ) -> Result<Box<dyn LaunchedProcess>, TraitError> {
        #[cfg(target_os = "linux")]
        {
            self.inner.launch(spec, timeout)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (spec, timeout);
            match self.never {}
        }
    }

    /// この launcher が起動した範囲で、`id` の起動が生存プロセスを残していないことを確認する(CORE-2・REPAIR-5。
    /// #1817)。台帳に無い ID・ハンドルを渡し済みの ID は確証できないため `FailedPrecondition`(fail-closed)。
    fn confirm_no_process(&self, id: &ContainerId, timeout: Duration) -> Result<(), TraitError> {
        #[cfg(target_os = "linux")]
        {
            self.inner.confirm_no_process(id, timeout)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (id, timeout);
            match self.never {}
        }
    }

    /// 台帳に無い ID(別プロセスで起動した残存)を、状態記録の cgroup の配置から確かめる(CORE-2・SEC-1。#2011)。
    /// 台帳にある ID は [`Self::confirm_no_process`] と同じ判定で、`recorded` は使わない。
    fn confirm_no_process_recorded(
        &self,
        id: &ContainerId,
        recorded: Option<&CgroupPlacement>,
        timeout: Duration,
    ) -> Result<(), TraitError> {
        #[cfg(target_os = "linux")]
        {
            self.inner
                .confirm_no_process_recorded(id, recorded, timeout)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (id, recorded, timeout);
            match self.never {}
        }
    }

    /// [`Self::confirm_no_process_recorded`] の内訳つき版(#2245・REPAIR-4)。
    fn confirm_no_process_recorded_detailed(
        &self,
        id: &ContainerId,
        recorded: Option<&CgroupPlacement>,
        timeout: Duration,
    ) -> Result<NoProcessEvidence, TraitError> {
        #[cfg(target_os = "linux")]
        {
            self.inner
                .confirm_no_process_recorded_detailed(id, recorded, timeout)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (id, recorded, timeout);
            match self.never {}
        }
    }
}

#[cfg(target_os = "linux")]
use crate::audit_log::AUDIT_COVERAGE_RECORD_FAILED_LINE;

/// 起動の実体(fork・Landlock の検出・スレッド数の観測)を差し替えられる継ぎ目(単体テストが順序と拒否を
/// フォーク無し・ABI 非依存で照合できるようにする)。本番の実装は [`RealOps`]。
#[cfg(target_os = "linux")]
trait LaunchOps: Send + Sync {
    /// 呼び出しプロセスのスレッドが 1 つか(fork の前提)。
    fn is_single_threaded(&self) -> bool;
    /// `config` から Landlock の ruleset を作る(ABI 検出を含む。6 未満は拒否)。
    ///
    /// `user_tmpfs` は利用者指定の tmpfs(暗黙の `/dev/shm` を除く。`mounts[]` とは別枠で `RuleOrigin::UserTmpfs` になる)。
    /// `implicit` は暗黙の `/dev` 系マウントのルールの含め方(起動オプションの tmpfs 集合から導く。SUP-12)。
    /// `binds` は start が検証した bind の集合(`spec.bind_mounts()`)。書き込み可能な root の下の `ro` の bind は、
    /// これと一致するときだけ Landlock のルール生成が受ける(CORE-5)。
    fn landlock_ruleset(
        &self,
        config: &super::config::OciConfig,
        user_tmpfs: &[super::config::OciMount],
        implicit: ImplicitDevMounts,
        binds: &super::bind_mounts::BindMountSet,
    ) -> Result<LandlockRuleset, ExecError>;
    /// pin 済みの rootfs の `(st_dev, st_ino)`（launch 時の分離の記録の `/`。fstat できなければ `None`。
    /// SUP-6・#2007）。
    fn root_identity(&self, rootfs: &super::launch::RootfsDir) -> Option<RootIdentity>;
    /// 起動ユーザーの実効 `(uid, gid)`(単一 ID 写像のホスト側 ID。分離の記録の `idMapping` の元。CORE-6・#2388)。
    fn effective_ids(&self) -> (u32, u32);
    /// カーネル監査まわりの観測値(procfs。読めない項目は `None`。SEC-4・#2027)。
    fn kernel_audit_probe(&self) -> crate::audit_log::KernelAuditProbe;
    /// 縮退の警告 1 行(構造化ログ。固定語彙のみ)を出す。launch の単一スレッド要求のため `log_event` 系は使えない。
    fn emit_warning(&self, line: &str);
    /// 中間プロセス経由で PID 1 を起動する。
    fn spawn(&self, input: SpawnInput<'_>) -> Result<Spawned, Box<PreparedLaunchFailure>>;
    /// 報告前に失われた PID 1 を、起動識別子で `/proc` から探して回収する(`confirm_no_process` が、中間プロセスの
    /// 回収後に呼ぶ。fork はしない。待ちは見つけた子ごとに `reap_timeout` まで)。
    ///
    /// mapper は I が fork 前に設定した `LaunchTag` を継承するため、I が期限で殺されて C へ再親付けされても
    /// 探索対象になる。I は範囲写像の失敗時に mapper を kill せず `R` を報告し、C が I の回収後に同じ探索で回収する。
    /// mapper が起動する `newuidmap` / `newgidmap`(helper)は exec で `comm` が識別子でなくなるため、mapper は
    /// 自分のセッションを作り、識別子を持つプロセスを SIGSTOP で止めて(またはゾンビのまま回収せずに)錨とし、
    /// 「親が錨」か「セッション ID が錨」の子孫を列挙して kill してから錨を kill・回収し、再親付けされた子孫も
    /// 回収する(helper を残して終了していても帰属を失わない。CORE-2)。
    /// 停止の確認・列挙に失敗した場合は錨を回収せずに `scan_incomplete` となり、台帳は `Pending` のまま残る
    /// (fail-closed)。
    /// 残余: 契約外の回収者(`waitpid(-1)` 等)が錨を回収した場合は帰属を失う(`ContainerChild` の「唯一の回収者」の
    /// 前提の外)。
    fn rescan(&self, tag: &LaunchTag, reap_timeout: Duration) -> Rescan;
    /// 記録された cgroup の配置のコンテナ cgroup に、プロセスが居ないことを確かめる(居れば止める。`deadline`
    /// まで待つ。別プロセスの残存の確認。#2011)。本番は `cgroups::ensure_no_process_in_recorded`。失敗は code のみ。
    fn ensure_no_process_in_recorded(
        &self,
        id: &ContainerId,
        placement: &CgroupPlacement,
        deadline: Instant,
    ) -> Result<RecordedCgroupOutcome, ErrorCode>;
}

/// [`LaunchOps::spawn`] へ渡す、fork 前に launcher が確定した値。
#[cfg(target_os = "linux")]
struct SpawnInput<'a> {
    isolation: IsolationConfig,
    spec: &'a LaunchSpec,
    entry: &'a Entrypoint,
    stages: StagePipeline,
    audit: LaunchAudit<'a>,
    timeout: Duration,
    /// pivot 前段で載せる tmpfs(既定の `/dev/shm` か起動オプション由来の集合)。launcher が fork 前に確定し、
    /// bind との重なりも検査済み。
    tmpfs: &'a TmpfsMountSet,
    /// 注入するファイル(secrets / configs。空なら `None`。SUP-12・#2625)。bind との重なりは検査済み。
    inject: Option<&'a InjectedFileSet>,
    /// 管理ルートの `/etc/hosts`・`/etc/resolv.conf` の bind(`LaunchOptions::etc_files` が空なら `None`)。fork 前に
    /// `EtcFileMounts::verify` で検証し、bind・tmpfs・注入との重なりも検査済み(NET-12・#1872)。
    etc_files: Option<&'a crate::exec::EtcFileMounts>,
    /// 適用する bind mount の集合(空なら `None`。#1915)。
    binds: Option<&'a BindMountSet>,
    /// 供給する `/sys` の sysfs(無ければ `None`。#2020)。
    sysfs: Option<&'a SysfsMountSpec>,
    /// 実効の名前空間と照合済みの sysctl の適用計画(`linux.sysctl` が空なら `None`。#2670)。
    sysctls: Option<&'a SysctlPlan<'a>>,
    /// 範囲写像で起動するときの解決済み写像(`None` なら単一 ID 写像。CORE-6・#2009)。
    subordinate: Option<&'a SubordinateIds>,
    /// `root.readonly` の実効値（config と `--read-only` の OR。Landlock・分離の記録と同じ値。#2828）。
    root_readonly: bool,
    /// exec 直前の netns の素性の同期点(`Host` と `Loopback` の起動だけ `Some`。`FromConfig` は `None`。NET-6・SEC-1・#3206)。
    netns_sync: Option<crate::exec::NetnsSyncRequest>,
    /// `Attachable` の同期点で呼ぶ準備処理(他のモードは `None`。NET-9・CORE-6・#1939)。
    netns_attach: Option<&'a dyn super::NetnsAttachHook>,
    /// init の stdin の扱い(`LaunchOptions::stdin`。`Pipe` のときだけ spawn が stdin の pipe を作る。launch のたびに
    /// 新しい pipe で、restart の再 launch も同じ。SUP-7・CRI-6・SEC-1・#4069)。
    stdin: LaunchStdinMode,
    /// rootless でホストから bind する CDI のデバイスノード(`LaunchOptions::cdi_device_nodes`。空なら載せない。GPU-2・CORE-6)。
    cdi_nodes: &'a [crate::sys::cdi_device_node::CdiDeviceNodeRequest],
    /// pivot 前の段で init が呼ぶ処理(`ProductionLauncherBuilder::pre_pivot_hook`。GPU-2・#5573)。
    pre_pivot_hook: Option<&'a dyn super::PrePivotHook>,
}

/// 起動した PID 1 と、stdout / stderr の読み取り側(と、`Pipe` のときの stdin の書き込み側)。
#[cfg(target_os = "linux")]
struct Spawned {
    child: ContainerChild,
    stdout: std::io::PipeReader,
    stderr: std::io::PipeReader,
    /// init の stdin の書き込み側(`SpawnInput::stdin` が `Pipe` のときだけ `Some`。#4069)。
    stdin: Option<std::io::PipeWriter>,
    /// PID 1 から受け取った seccomp の listener(SEC-4・#2024)。本番の入口は必ず `Some`。偽の launcher は `None`。
    listener: Option<crate::exec::SeccompListener>,
    /// 子が返した Mount 由来のルールの launch 時の識別子(`(ルール位置, 識別子)`。SEC-1・SEC-4・#3201)。本番の入口は
    /// 必ず `Some`(空もあり得る)。`None` は識別子を持たない偽の launcher だけで、分離の記録は識別子なしのまま残る。
    mount_identities: Option<Vec<(usize, crate::launch_isolation::RecordedMountIdentity)>>,
    /// overlay の rootfs で照合済みの pivot 後の `/` の識別子（OCI-2・SUP-6・#5467）。`Some` なら分離の記録の root を
    /// 差し替える。overlay なしは `None` で、fork 前に rootfs の fd から取った値のまま。
    root_identity: Option<crate::launch_isolation::RootIdentity>,
    /// PID 1 から受け取った init の pty の master(端末つき起動の本番の入口は必ず `Some`。CRI-6・SEC-1・#4070)。
    pty_master: Option<crate::exec::PtyMaster>,
    /// init の回収の要約のホストの端(`--init` の本番の入口だけ `Some`。SUP-8)。
    init_report: Option<std::fs::File>,
}

/// コンテナ ID ごとの起動結果(起動台帳の 1 件。CORE-2・REPAIR-5)。
///
/// launch の失敗は、起動した全プロセス(中間プロセス I と PID 1)の消滅を確かめられたかを台帳
/// (上限 `LEDGER_MAX_ENTRIES` 件)に残す。期限内に確かめられなかった事実は、launch の `TraitError` の固定の接尾辞
/// (`UNCONFIRMED_SUFFIX`)と
/// `ProcessLauncher::last_launch_may_have_left_process` で伝える。
#[cfg(target_os = "linux")]
#[derive(Debug)]
enum LaunchRecord {
    /// 失敗した launch で、起動した全プロセスの消滅を確かめ済み。
    Clean,
    /// 消滅を確かめられていない。
    Pending(Pending),
    /// 別スレッドが `Pending` を台帳から取り出して再回収中(台帳の Mutex は待ちの間保持しない。REPAIR-5・CORE-1)。
    /// 結果は呼び出し元が書き戻す。確かめ済みとは扱わず、捨てない。
    Settling,
    /// launch 成功。ハンドルの所有者は呼び出し側(start / supervisor)で、launcher は確証できない。
    /// 値は launch ごとの世代。そのハンドルの `terminate` が成功したら、同じ世代の項目だけを `Clean` へ進める
    /// (ハンドルの drop でも同じ世代だけを、回収済みなら `Clean`、未回収なら `Pending` へ進める。#3432)
    /// (回収の証跡を台帳へ引き継ぐ。再 launch 後の古いハンドルが新しい項目を書き換えない。CORE-2)。
    Handed(u64),
}

/// 消滅を確かめられていない起動の残り(握りつぶさない。CORE-2)。
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
struct Pending {
    /// 回収できなかった子。順序は中間プロセス → PID 1(PID 1 は中間プロセスの回収後でないと C の子にならず、
    /// `waitpid` が `ECHILD` になるため、この順で再回収する)。
    children: Vec<Arc<ContainerChild>>,
    /// 報告前の PID 1 の再探索が要る起動識別子。
    rescans: Vec<LaunchTag>,
}

/// 台帳への登録(`admit`)が拒否された理由。
#[cfg(target_os = "linux")]
enum AdmitError {
    /// 同じ ID に確かめられていない起動が残っている(位置)。
    Pending(usize),
    /// 同じ ID の `Pending` を別スレッドが再回収中。
    Settling,
    /// `Pending` だけで台帳が満杯。
    Full,
}

/// 起動台帳。件数に上限があり、`Pending` は捨てない(捨てると残存を見失う)。プロセス内のメモリのみで、
/// 再起動をまたがない(別プロセスの残存は記録済みの cgroup で確かめる)。
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
struct Ledger {
    /// 古い順。
    entries: Vec<(ContainerId, LaunchRecord)>,
}

#[cfg(target_os = "linux")]
impl Ledger {
    fn position(&self, id: &ContainerId) -> Option<usize> {
        self.entries.iter().position(|(k, _)| k == id)
    }

    /// `Handed(generation)` のハンドルが drop されたとき、その子を台帳へ戻す(CORE-2・NET-9・REPAIR-5・#3432)。
    ///
    /// - 同じ世代の `Handed`: 回収済みなら `Clean`、未回収なら `Pending`(後続の確認が kill・回収する)
    /// - 項目が無い(`Handed` は満杯時に追い出される): 未回収なら `Pending` を入れる。回収済みなら何もしない
    /// - それ以外(別の世代の `Handed`・`Clean`・`Pending`・`Settling`)には触れない。再 launch が新しい項目を
    ///   作った後に古いハンドルが drop されても、新しい項目を書き換えない
    ///
    /// drop はシグナルも待ちも伴わず、kill と回収は後続の `confirm_no_process` と再 launch の `admit` が期限つきで行う
    /// (`terminate` に失敗した pasta ラッパーが捨てたハンドルでも、確認つき回復が `Handed` で詰まらない)。
    /// 生存中のハンドルを捨てると後続の確認・再 launch がその子を止める(所有者のいない子を残したまま二重に
    /// 起動しないための意図した挙動)。記録済みの cgroup で確かめる経路へ回す案は、台帳優先(#2011)と矛盾し、
    /// `recorded` が無い構成で詰まりが残るため採らなかった。
    ///
    /// 残余: 再 launch の後に古い世代のハンドルを未回収のまま drop した子と、launcher がハンドルより先に drop された
    /// 場合の子は戻せない。契約外の回収者に回収された子(`Lost`)は確かめようがなく `Pending` のまま残る(fail-closed)。
    /// `Pending` は追い出されないため、生存中のハンドルを大量に捨てると `LEDGER_MAX_ENTRIES` に達して新しい launch が
    /// 拒否される。
    fn take_back_dropped(
        &mut self,
        id: &ContainerId,
        generation: u64,
        child: Arc<ContainerChild>,
        reaped: bool,
    ) {
        let pending = |child| {
            LaunchRecord::Pending(Pending {
                children: vec![child],
                rescans: Vec::new(),
            })
        };
        match self.position(id) {
            Some(i) => {
                if let Some((_, record)) = self.entries.get_mut(i)
                    && matches!(record, LaunchRecord::Handed(g) if *g == generation)
                {
                    *record = if reaped {
                        LaunchRecord::Clean
                    } else {
                        pending(child)
                    };
                }
            }
            None if !reaped => self.set(id, pending(child)),
            None => {}
        }
    }

    fn has_pending(&self) -> bool {
        self.entries
            .iter()
            .any(|(_, r)| matches!(r, LaunchRecord::Pending(_) | LaunchRecord::Settling))
    }

    /// 古い順に、`Pending` でない最初の項目を捨てる(捨てられたか)。
    fn evict_oldest_settled(&mut self) -> bool {
        match self
            .entries
            .iter()
            .position(|(_, r)| !matches!(r, LaunchRecord::Pending(_) | LaunchRecord::Settling))
        {
            Some(i) => {
                self.entries.remove(i);
                true
            }
            None => false,
        }
    }

    /// launch の前に、台帳へ記録できる状態かを確かめる(`Pending` が残る ID・満杯は拒否)。
    fn admit(&mut self, id: &ContainerId) -> Result<(), AdmitError> {
        match self.position(id) {
            Some(i) => match self.entries.get(i) {
                Some((_, LaunchRecord::Pending(_))) => Err(AdmitError::Pending(i)),
                Some((_, LaunchRecord::Settling)) => Err(AdmitError::Settling),
                _ => Ok(()),
            },
            None if self.entries.len() < LEDGER_MAX_ENTRIES => Ok(()),
            None if self.evict_oldest_settled() => Ok(()),
            None => Err(AdmitError::Full),
        }
    }

    /// 結果を記録する。`Pending` は必ず残し、それ以外は満杯なら古い確定済みを捨てる(捨てられなければ記録しない)。
    fn set(&mut self, id: &ContainerId, record: LaunchRecord) {
        if let Some(i) = self.position(id) {
            if let Some(slot) = self.entries.get_mut(i) {
                slot.1 = record;
            }
            return;
        }
        let is_pending = matches!(record, LaunchRecord::Pending(_));
        if self.entries.len() >= LEDGER_MAX_ENTRIES && !self.evict_oldest_settled() && !is_pending {
            return;
        }
        self.entries.push((id.clone(), record));
    }
}

/// `process.user.additionalGids` が user namespace の gid 写像に含まれることを fork の前に確かめる(純関数。
/// 副作用なし。OCI-1・SEC-5・CORE-6・#2667)。
///
/// 空なら常に `Ok`。`RootlessSingleId` の写像は `setgroups` を `deny` にするため、非空の指定は適用できず
/// 黙って落とさずに拒否する。`RootlessSubordinateIds` は全 gid が `gid_map` に含まれる場合だけ許す
/// (写像外の gid は子の `setgroups` が `EINVAL` になり構造化されない)。メッセージは固定文言で、値を含めない(ERR-1)。
/// 適用は `check_user_mapped` と同じ削減段が `setgroups(list)` で行い、読み戻す。
#[cfg(target_os = "linux")]
fn check_additional_gids_mapped(
    privilege: IsolationPrivilege,
    gid_map: Option<&IdMapSet>,
    gids: &[u32],
) -> Result<(), TraitError> {
    if gids.is_empty() {
        return Ok(());
    }
    match (privilege, gid_map) {
        (IsolationPrivilege::RootlessSubordinateIds, Some(g)) => {
            if gids.iter().all(|gid| g.host_id_of(*gid).is_some()) {
                Ok(())
            } else {
                Err(TraitError::new(
                    ErrorCode::FailedPrecondition,
                    "process.user.additionalGids is not mapped in the user namespace (SEC-5)",
                ))
            }
        }
        _ => Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "process.user.additionalGids requires a subordinate id mapping (SEC-5)",
        )),
    }
}

/// `process.user` の (uid, gid) が user namespace の写像に含まれることを fork の前に確かめる(純関数。副作用なし。
/// OCI-1・SEC-5)。
///
/// 写像の外の id で `setresuid` すると子で `EINVAL` になり構造化されないため、ここで `FailedPrecondition` の
/// 固定文言にする。`RootlessSingleId` は 0 だけが写る(0/0 以外は拒否)。`RootlessSubordinateIds` は
/// `ranges`(uid の写像, gid の写像)が対象の id を含む場合だけ許す。`RootfulHostRoot` は launcher が別途拒否する。
/// 照合した uid・gid は capability 削減段が既存の資格情報の切り替えで適用する。名前形式の `User` の解決は未対応。
/// `process.cwd`(OCI-1・TASK-29)は子が pivot 直後に fd 起点・symlink 非追従で適用する(symlink を含む cwd は追従せず拒否。
/// Docker/runc と異なる)。
#[cfg(target_os = "linux")]
fn check_user_mapped(
    privilege: IsolationPrivilege,
    ranges: Option<(&IdMapSet, &IdMapSet)>,
    (uid, gid): (u32, u32),
) -> Result<(), TraitError> {
    let mapped = match (privilege, ranges) {
        (IsolationPrivilege::RootlessSubordinateIds, Some((u, g))) => {
            u.host_id_of(uid).is_some() && g.host_id_of(gid).is_some()
        }
        _ => uid == 0 && gid == 0,
    };
    if mapped {
        Ok(())
    } else {
        Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "process.user is not mapped in the user namespace (SEC-5)",
        ))
    }
}

/// launch が使う ID 写像の記録を作る(純関数。副作用なし。CORE-6・SEC-5・REPAIR-4・#2388)。
///
/// `RootlessSubordinateIds` は構築時に解決済みの uid / gid 写像、`RootlessSingleId` は起動ユーザーの実効 ID を
/// コンテナ内 0 の 1 件へ写す写像(spawn の計画と同じ内容)。ホスト ID 0 の単一 ID は spawn の計画と同じ code・
/// 文言で拒否する(fail-closed)。範囲写像で `subordinate` が無い・`RootfulHostRoot` は `check_privilege` が先に拒否する
/// ため、ここへ来たら内部不整合として拒否する。
#[cfg(target_os = "linux")]
fn recorded_id_mapping(
    privilege: IsolationPrivilege,
    subordinate: Option<&SubordinateIds>,
    euid: u32,
    egid: u32,
) -> Result<crate::launch_isolation::RecordedIdMapping, TraitError> {
    use crate::launch_isolation::{
        RecordedIdExtent, RecordedIdMapping, RecordedIdModel, id_extents_of,
    };
    let refuse = |_| {
        TraitError::new(
            ErrorCode::PermissionDenied,
            "refusing to map the host root identity",
        )
    };
    let (model, uid, gid) = match (privilege, subordinate) {
        (IsolationPrivilege::RootlessSingleId, _) => {
            let one = |host_id| {
                vec![RecordedIdExtent {
                    container_id: 0,
                    host_id,
                    size: 1,
                }]
            };
            (RecordedIdModel::Single, one(euid), one(egid))
        }
        (IsolationPrivilege::RootlessSubordinateIds, Some(ids)) => (
            RecordedIdModel::Subordinate,
            id_extents_of(&ids.uid),
            id_extents_of(&ids.gid),
        ),
        _ => {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "the id mapping cannot be recorded for the privilege model",
            ));
        }
    };
    RecordedIdMapping::new(model, uid, gid).map_err(refuse)
}

/// Linux の launcher 本体(拒否の判定・順序・写像・起動台帳)。
#[cfg(target_os = "linux")]
struct Inner {
    ops: Box<dyn LaunchOps>,
    privilege: IsolationPrivilege,
    /// `RootlessSubordinateIds` のときだけ `Some`(`resolve_privilege` が保証する)。
    subordinate: Option<SubordinateIds>,
    audit_sink: Arc<dyn AuditSink>,
    /// 回収点の `exit_signal` 監査だけの記録先(`ProductionLauncherBuilder::exit_audit_sink`。#2236)。`None` なら `audit_sink`。
    exit_audit_sink: Option<Arc<dyn AuditSink>>,
    /// start の検証(bind・sysfs)の拒否だけの記録先(`ProductionLauncherBuilder::rejection_audit_sink`。#2481)。`None` なら `audit_sink`。
    rejection_audit_sink: Option<Arc<dyn AuditSink>>,
    cgroup_join_source: Option<JoinSource>,
    /// cgroup 連鎖で書いた `linux.resources`(`ProductionLauncherBuilder::applied_resource_limits`)。
    applied_resources: Option<LinuxResourceLimits>,
    /// 起動オプション(`ProductionLauncherBuilder::launch_options`。`None` は既定。SUP-12)。
    launch_options: Option<LaunchOptions>,
    /// ERRNO 側の拒否の届け方(`ProductionLauncherBuilder::seccomp_errno_delivery`。既定 `Errno`。SEC-4・#2025)。
    seccomp_delivery: crate::seccomp::ErrnoDelivery,
    /// 監査の網羅を満たせない環境への方針(`ProductionLauncherBuilder::audit_coverage_policy`。既定 `BestEffort`。SEC-4・#2027)。
    audit_policy: crate::audit_log::AuditCoveragePolicy,
    /// `Attachable` の同期点で呼ぶ準備処理(`ProductionLauncherBuilder::netns_attach_hook`。NET-9・#1939)。
    netns_attach_hook: Option<Arc<dyn super::NetnsAttachHook>>,
    /// pivot 前の段で init が呼ぶ処理(`ProductionLauncherBuilder::pre_pivot_hook`。GPU-2・#5573)。
    pre_pivot_hook: Option<Arc<dyn super::PrePivotHook>>,
    /// `pre_pivot_hook` の計測を写す口(`ProductionLauncherBuilder::pre_pivot_report`。REPAIR-4・#5573)。
    pre_pivot_report: Option<Arc<super::PrePivotReport>>,
    /// 端末つき起動の opt-in(`ProductionLauncherBuilder::with_terminal_support`。CRI-6・#4070)。
    terminal_support: bool,
    /// 試験用の netns 基準の差し替え(`ProductionLauncherBuilder::netns_baseline_override_for_test`。#3206)。
    #[cfg(feature = "exec-test-support")]
    netns_baseline_override: Option<(u64, u64)>,
    /// ハンドルの回収通知（`ContainerChildProcess::with_reap_notice`）と共有するため `Arc`。
    ledger: Arc<Mutex<Ledger>>,
    /// `Handed` の世代の採番。
    next_generation: std::sync::atomic::AtomicU64,
    /// 直近の `launch` が失敗し、子が残っている可能性があるか(回収に失敗した子がある、または報告前の PID 1 の
    /// 探索ができなかった。CORE-2)。`launch` の入口で偽に戻す。
    left_process: AtomicBool,
}

#[cfg(target_os = "linux")]
impl Inner {
    fn new(
        ops: Box<dyn LaunchOps>,
        privilege: IsolationPrivilege,
        subordinate: Option<SubordinateIds>,
        audit_sink: Arc<dyn AuditSink>,
        cgroup_join_source: Option<JoinSource>,
    ) -> Self {
        Self {
            ops,
            privilege,
            subordinate,
            audit_sink,
            exit_audit_sink: None,
            rejection_audit_sink: None,
            cgroup_join_source,
            applied_resources: None,
            launch_options: None,
            seccomp_delivery: crate::seccomp::ErrnoDelivery::Errno,
            audit_policy: crate::audit_log::AuditCoveragePolicy::BestEffort,
            netns_attach_hook: None,
            pre_pivot_hook: None,
            pre_pivot_report: None,
            terminal_support: false,
            #[cfg(feature = "exec-test-support")]
            netns_baseline_override: None,
            ledger: Arc::new(Mutex::new(Ledger::default())),
            next_generation: std::sync::atomic::AtomicU64::new(0),
            left_process: AtomicBool::new(false),
        }
    }

    /// 試験用の基準の差し替え(本番ビルドでは常に `None`)。
    fn netns_baseline_override(&self) -> Option<crate::exec::NetnsIdentity> {
        #[cfg(feature = "exec-test-support")]
        {
            self.netns_baseline_override
                .map(|(dev, ino)| crate::exec::NetnsIdentity::from_parts_for_test(dev, ino))
        }
        #[cfg(not(feature = "exec-test-support"))]
        {
            None
        }
    }

    /// 回収点の `exit_signal` 監査の記録先。指定が無ければ launcher の `audit_sink`（#2236）。
    fn exit_audit_sink(&self) -> Arc<dyn AuditSink> {
        Arc::clone(self.exit_audit_sink.as_ref().unwrap_or(&self.audit_sink))
    }

    fn ledger(&self) -> std::sync::MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 起動の入口。呼び出しスレッドで直接呼ぶ(REPAIR-5・CORE-1)。
    ///
    /// - スレッド: fork は呼び出しプロセスが単一スレッドであることを要求するため、start は別スレッドを作らず
    ///   直接呼ぶ(`launch_mode` は `SelfBounded`)。複数スレッドの呼び出しは副作用なしで `FailedPrecondition`。
    ///   supervisor は準備の作業スレッドを `join` してから入口スレッドで呼ぶ。restart の再 launch は常駐スレッドを
    ///   止めてから呼び、残っていれば拒否する(`RelaunchFailed`・fail-closed)。
    /// - 時間: 上限は `timeout` から導く単一の期限(中間プロセスの報告・pivot 前段の状態)と、失敗後の後始末の
    ///   固定上限で、戻りは `timeout` ＋後始末の上限以内。
    /// - `RootlessSubordinateIds`: 中間プロセス I が `newuidmap` / `newgidmap` の応答を最大 `2 × helper_timeout + 1` 秒待つため、
    ///   `timeout` がこれより短いと C が I を SIGKILL して起動は失敗する(fail-closed)。
    ///   mapper の fork は stdio を flush しない版を使う(I は C のバッファの複製で、flush は二重出力と無期限の待ちを
    ///   招くため)。
    fn launch(
        &self,
        spec: &LaunchSpec,
        timeout: Duration,
    ) -> Result<Box<dyn LaunchedProcess>, TraitError> {
        self.left_process.store(false, Ordering::SeqCst);
        check_cdi_privilege(self.privilege, self.launch_options.as_ref())?;
        self.check_privilege()?;
        // 端末つきの spec は opt-in 済みの launcher だけが受ける。`start` が `supports_terminal` で先に断るが、ラッパーの
        // 転送漏れ・別経路から届いた spec を fork の前（副作用なし）に断る多重防御（fail-closed。CRI-6・SEC-1・#4070）。
        if spec.terminal() && !self.terminal_support {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "the launcher has not opted in to terminal support",
            ));
        }
        check_user_mapped(
            self.privilege,
            self.subordinate.as_ref().map(|s| (&s.uid, &s.gid)),
            spec.user(),
        )?;
        check_additional_gids_mapped(
            self.privilege,
            self.subordinate.as_ref().map(|s| &s.gid),
            spec.additional_gids(),
        )?;
        let means = if self.cgroup_join_source.is_some() {
            CgroupJoinMeans::Provided
        } else {
            CgroupJoinMeans::Absent
        };
        launch_after_cgroup_check(spec.cgroup_requirement(), means, || {
            self.check_applied_resources(spec)?;
            self.launch_checked(spec, timeout)
        })
    }

    /// 制限ファイルへ書いた `linux.resources` と、これから起動する `spec` の config の値の一致を確かめる
    /// (fork の前。#2019・CORE-3・SEC-1)。片方だけ指定がある場合も不一致として拒否する。
    /// メッセージは固定文言で、値を含めない(ERR-1)。
    fn check_applied_resources(&self, spec: &LaunchSpec) -> Result<(), TraitError> {
        if spec.config().linux_resources() == self.applied_resources.as_ref() {
            return Ok(());
        }
        Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "the cgroup limits applied before start do not match config.json",
        ))
    }

    /// 権限モデルの検査。未対応のモデルは fork より前に拒否する(権限を黙って広げない。SEC-5)。
    fn check_privilege(&self) -> Result<(), TraitError> {
        match self.privilege {
            IsolationPrivilege::RootlessSingleId => Ok(()),
            // 写像は構築時に解決済み。無ければ構築の不整合として拒否する(fail-closed)。
            IsolationPrivilege::RootlessSubordinateIds if self.subordinate.is_some() => Ok(()),
            IsolationPrivilege::RootfulHostRoot => Err(rootful_refused()),
            IsolationPrivilege::RootlessSubordinateIds => Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "the subordinate id privilege model requires a subordinate id source",
            )),
        }
    }

    /// 検査済みの起動。入力の食い違いは fork の前に拒否し、期限は入口で 1 回だけ取る(REPAIR-5・SEC-4)。
    ///
    /// - bind mount(`LaunchSpec::bind_mounts`): fork 前に tmpfs・注入ディレクトリとの重なりを検査して `PrePivotSetup.binds` へ渡し、
    ///   restart の再 launch でも同じ集合を使う。`ro` の bind は、Landlock のルール生成へ検証済みの集合を渡すため root が
    ///   書き込み可能でも受ける(書き込みの禁止は載せた bind の VFS の読み取り専用属性が担い、Landlock の側は
    ///   `ShadowBacking::ReadOnlyBind` として記録するだけ。CORE-5)。`root.readonly=true` なら記録も要らず `ro` で適用される。
    /// - `/sys`(`LaunchSpec::sysfs_mount`): `PrePivotSetup.sysfs` へ渡し、restart の再 launch でも同じ指定を使う。方式(新しい sysfs
    ///   か、ホストの `/sys` の読み取り専用 rbind か)は pivot 前段が user namespace から事前に決める。start 経路は user
    ///   namespace を必須とするため、実際には rbind になる。
    /// - pod の namespace への join(CRI-2・CORE-3・SEC-1・SEC-5): `LaunchSpec::namespace_join`(start が fd に固定し、親子関係・
    ///   作成者 uid・種別を検証済み)があると、中間プロセスは user と ipc の namespace を作らずに `setns` で参加し
    ///   (`exec::isolate_join`)、参加先の `/proc/self/{uid,gid}_map` が権限モデルの期待する写像と完全一致することを
    ///   確かめてから、参加しない残り(pid・mount・uts)を `unshare` する。`--ipc=host` との併用は `InvalidArgument`。
    ///   pid namespace へ参加する起動(`NamespaceJoin::pid_identity`)は、pin 時の素性が起動オプションの `pid_target` と
    ///   一致し対象が生きていることを fork の前に確かめ(restart の再 launch のたびに)、素性を分離の記録(`with_pod_pid_ns`)
    ///   へ残す。init はその素性を PID 1 の証跡の代わりに照合する。
    /// - pod の共有 `/dev/shm`(`LaunchOptions::with_pod_shm`): start が固定した `pinned_pod_shm` と起動オプションの有無・素性が
    ///   食い違えば `FailedPrecondition`(ラッパーの転送漏れで共有が黙って外れない)。あれば子へ渡す tmpfs 集合から既定の
    ///   `/dev/shm` の件だけを除く(init が保持役の tmpfs の複製を載せる。`exec::pod_shm`)。Landlock の暗黙規則・bind との
    ///   重なりの検査は元の集合のまま。本番の指定元(cri・plugin-cri)の配線は #4823。
    fn launch_checked(
        &self,
        spec: &LaunchSpec,
        timeout: Duration,
    ) -> Result<Box<dyn LaunchedProcess>, TraitError> {
        // 期限は入口で 1 回だけ取り、以降のすべての待ち(再回収・監査配送・spawn)をここから導く(REPAIR-5・SEC-4)。
        // 上限なしの `Instant + Duration` は `Duration::MAX` 等で panic するため、確認系と同じ上限で丸めて `checked_add` する。
        let deadline = Instant::now()
            .checked_add(timeout.min(CONFIRM_TIMEOUT_MAX))
            .ok_or_else(|| {
                TraitError::new(ErrorCode::InvalidArgument, "launch timeout is out of range")
            })?;
        let id = spec.container_id();
        self.admit(id)?;
        if !self.ops.is_single_threaded() {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "launch requires a single-threaded process",
            ));
        }
        // 起動オプション(未指定なら既定の `/dev/shm` 1 件・注入なし・専用 IPC)。暗黙の `/dev` 系の Landlock ルールは
        // 実際に載せる tmpfs 集合から導き、実マウントとの食い違いを作らない(SUP-12・CORE-5・#2625)。
        let default_options;
        let options = match &self.launch_options {
            Some(options) => options,
            None => {
                default_options = LaunchOptions::try_default()?;
                &default_options
            }
        };
        // network: spec は start が `launch_options` と同じモードで突き合わせ済みのはず。ラッパーが `network_mode` を
        // 転送しないと `FromConfig` で判定され、`Loopback` 指定がホスト共有へ黙って縮退する(fail-closed。NET-6・SEC-1・#3058)。
        if spec.network_mode() != options.network() {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "the launch spec was reconciled with a different network mode",
            ));
        }
        // 参加先の素性: ラッパーが `netns_join_target` を転送しないと、参加先を持つ launcher でも予約の後の固定
        // (`claim_start_awaiting_netns`)を通り、別の netns を固定できてしまう(取り違えの防止。NET-1・SEC-1・#3074)。
        #[cfg(target_os = "linux")]
        if let (Some(pinned), Some(target)) = (spec.pinned_netns(), options.netns_join()) {
            let (dev, ino) = target.identity();
            if pinned.identity() != crate::exec::NetnsIdentity::from_parts(dev, ino) {
                return Err(TraitError::new(
                    ErrorCode::FailedPrecondition,
                    "the launch spec was pinned with a different network namespace identity",
                ));
            }
        }
        // pod の共有 `/dev/shm`: spec の固定と自身の起動オプションは対でしか成り立たない。ラッパーが `pod_shm_source` を転送
        // しないと start が固定せず、pod の共有が既定のコンテナごとの tmpfs へ黙って縮退する(fail-closed。CRI-2・SEC-1・#4822)。
        if spec.pinned_pod_shm().is_some() != options.pod_shm().is_some() {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "the launch spec was reconciled with a different pod shm source",
            ));
        }
        // 有無だけでなく素性も照合する: start が固定した期待 `(dev, ino)` と自身の起動オプションの指定が違えば、
        // 別の保持役の指定で固定された spec を使い回している（多重防御。CRI-2・SEC-1・#4822）。
        if let (Some(pinned), Some(source)) = (spec.pinned_pod_shm(), options.pod_shm())
            && pinned.expected() != source.identity()
        {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "the launch spec was pinned with a different pod shm identity",
            ));
        }
        // pid namespace の TARGET: start が固定した参加先の素性と自身の起動オプションの対象は同じでなければならない(ラッパーが
        // `pid_target` を転送しないと start が固定せず、TARGET が自分の新しい pid ns へ黙って縮退する。fail-closed)。restart の
        // 再 launch のたびに、対象が終了済みなら fork の前に拒否する(対象の再起動には追従しない。再解決しない。#4819)。
        #[cfg(target_os = "linux")]
        if let Some(target) = options.pid_target() {
            let pinned = spec
                .namespace_join()
                .and_then(|join| join.pid_identity())
                .map(|id| id.parts());
            if pinned != Some(target.identity()) {
                return Err(TraitError::new(
                    ErrorCode::FailedPrecondition,
                    "the launch spec was reconciled with a different pid namespace target",
                ));
            }
            target.ensure_alive()?;
        }
        // CDI の mounts: start は `mounts[]` の末尾へ足す。末尾が起動オプションと一致しなければ、ラッパーが `cdi_mounts` を
        // 転送せず start が足していない。要求した mount を黙って落として起動しない(GPU-2・SEC-1。fail-closed)。
        if !spec.config().mounts().ends_with(options.cdi_mounts()) {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "the launch spec does not carry the CDI mounts of the launch options",
            ));
        }
        // 端末つき起動と stdin Pipe の併用は拒否する。pty 割り当て後に fd 0 が slave へ置き換わるため、取り出した書き込み端は
        // 接続先のない pipe になり EPIPE で init に届かない。fork の前(副作用なし)に断る(CRI-6・SUP-7・SEC-1)。
        // tty の入力は pty の master 側(`take_pty_master`)へ書く。
        if spec.terminal() && options.stdin() == LaunchStdinMode::Pipe {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "stdin pipe cannot be combined with a terminal; write to the pty master instead",
            ));
        }
        // `--init` は新しい pid ns の PID 1 であることに頼る（init の終了でカーネルが残りの子孫を止める）。既存の pid ns
        // （TARGET・pod の共有）へ参加すると PID 1 にならず、init の終了後も子孫が残るため fork の前に断る（SUP-8・SEC-1）。
        #[cfg(target_os = "linux")]
        if options.init()
            && spec
                .namespace_join()
                .and_then(|j| j.pid_identity())
                .is_some()
        {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "init cannot be combined with joining an existing pid namespace",
            ));
        }
        // ID 写像の holder は fork でメモリを継承し dumpable になるため、呼び出し元のメモリにある注入内容は拒否する(#2628)。
        refuse_inject_with_subordinate(self.privilege, options)?;
        // 実効の tmpfs 集合を 1 回だけ確定する(Landlock の暗黙規則・利用者 tmpfs・bind との重なりの検査・子へ渡す集合は、
        // すべてこの集合から導く。#4888・CRI-2・OCI-4・SEC-1・CORE-5)。`/dev/shm` を bind mount で受ける起動(許可リストの宛先。
        // containerd v2.4.2 と同じ)は、暗黙の `/dev/shm` の tmpfs を載せない: 既定と同値の件を 1 つだけ除く。既定と違う定義
        // (`--shm-size`・`--tmpfs /dev/shm`)と配下の tmpfs は残し、下の重なりの検査が `OverlapsTmpfs` で(監査つきで)拒否する。
        // pod の共有 `/dev/shm` との併用は、既定の件を残すことで同じ `OverlapsTmpfs` になる(新しい拒否文言は作らない)。
        // `--ipc=host`(`/dev/shm` の件が無い)はそのまま。この検査は Landlock の ruleset 生成より前に行う(ruleset 側の
        // `ImplicitMountConflict` より先に、重なりを示す拒否文言で落とす)。
        let bind_shm_effective_owned;
        let tmpfs: &crate::tmpfs::TmpfsMountSet = if spec.pinned_pod_shm().is_none()
            && spec
                .bind_mounts()
                .mounts()
                .iter()
                .any(|b| b.destination().as_str() == crate::tmpfs::DEV_SHM_PATH)
        {
            bind_shm_effective_owned = options.tmpfs().without_default_dev_shm_lenient()?;
            &bind_shm_effective_owned
        } else {
            options.tmpfs()
        };
        // tmpfs と注入を fork 前に確定し、bind の宛先との重なりをここで検査する(三者の集合が揃う場所)。
        let inject = (!options.inject().is_empty()).then(|| options.inject());
        let binds = (!spec.bind_mounts().is_empty()).then(|| spec.bind_mounts());
        if let Some(binds) = binds
            && let Err(err) = binds
                .check_against_tmpfs(tmpfs)
                .and_then(|()| match inject {
                    Some(inject) => binds.check_against_injected(inject),
                    None => Ok(()),
                })
        {
            let (code, message) = (err.code(), err.message());
            let _ = audit_bind_mount_error(
                err,
                spec.config().mounts(),
                Some(id),
                self.audit_sink.as_ref(),
            );
            return Err(TraitError::new(code, message));
        }
        // Landlock は必須。ABI 不足・生成失敗は起動を拒否し、Landlock 無しで続けない(CORE-5)。
        // 利用者指定の tmpfs(暗黙の `/dev/shm` を除く)は `mounts[]` とは別枠で Landlock のルールにも載せる。載せないと
        // 読み取り専用 root 配下の `--tmpfs /run` が EACCES になる。`ro` の tmpfs はルール生成側が除外する
        // (SUP-12)。
        let user_tmpfs: Vec<super::config::OciMount> = tmpfs
            .mounts()
            .iter()
            .filter(|m| m.destination.as_str() != crate::tmpfs::DEV_SHM_PATH)
            .map(super::config::OciMount::from_user_tmpfs)
            .collect();
        // `root.readonly` の実効値は config と `--read-only` の OR を 1 回だけ計算し、Landlock の root 規則・分離の記録・
        // pivot 後の mount の RDONLY の 3 つへ同じ値を渡す(食い違うと mount だけ ro で Landlock が rw のままになる。
        // 狭める方向のみ。CLI-1・SUP-12・CORE-5・SEC-1・#2828)。
        let effective_root_readonly = spec.config().root().readonly() || options.root_readonly();
        let landlock_config: std::borrow::Cow<'_, super::config::OciConfig> =
            if effective_root_readonly && !spec.config().root().readonly() {
                std::borrow::Cow::Owned(spec.config().with_root_readonly_forced())
            } else {
                std::borrow::Cow::Borrowed(spec.config())
            };
        let ruleset = self
            .ops
            .landlock_ruleset(
                &landlock_config,
                &user_tmpfs,
                crate::dev_mounts::ImplicitDevMounts::for_tmpfs_set(tmpfs),
                // `--read-only` で config を複製しても `mounts()` は同じなので、bind の `index` はずれない。
                spec.bind_mounts(),
            )
            .map_err(|e| to_trait_error(&e))?;
        // 分離の記録は `with_landlock` へ渡す ruleset そのものと pin 済み rootfs の fstat から、fork の前に作る
        // (入力を 1 つに保つ。作れなければ子を作らず拒否する。fail-closed。SUP-6・CORE-5・SEC-1・#2007)。
        let isolation_record = crate::exec::launch_isolation_from_ruleset(
            &ruleset,
            self.ops.root_identity(spec.rootfs_dir()),
        )
        .map_err(|e| to_trait_error(&e))?;
        // 監査の網羅(カーネル監査頼みの層)を評価し、厳格モードの縮退は子を作る前に拒否する(SEC-4・#2027)。
        let isolation_record = self.assess_audit_coverage(id, isolation_record, deadline)?;
        // 実際に使う ID 写像のモデルと範囲を記録へ添える(inspect の `idMapping`。観測専用。作れなければ fork 前に拒否。
        // CORE-6・SEC-5・REPAIR-4・#2388)。
        let (euid, egid) = self.ops.effective_ids();
        let isolation_record = isolation_record.with_id_mapping(recorded_id_mapping(
            self.privilege,
            self.subordinate.as_ref(),
            euid,
            egid,
        )?);
        // `process.capabilities` の drop を解釈した許可集合（OCI 既定の部分集合）。launch の削減段へ渡し、同じ値を
        // 分離の記録へ添えて exec の再適用が launch より広い集合を与えないようにする(SEC-1・CRI-2)。
        // 起動オプションの `--cap-drop` はここで重ねる(CLI-1)。狭めた同じ値を段と記録の両方へ渡す。
        // `--cap-add` は drop の後に config.json 由来の集合の中でだけ戻す(超える要素は拒否。CLI-1・SEC-1)。
        let base = spec.config().capabilities();
        let capabilities = base
            .without(options.capability_drop())
            .readd_within(options.capability_add(), base)
            .map_err(|_| {
                TraitError::new(
                    ErrorCode::PermissionDenied,
                    "cap-add exceeds the capabilities granted by config.json",
                )
            })?;
        let mut isolation_record = isolation_record
            .with_capabilities(capabilities)
            .with_root_readonly(effective_root_readonly);
        // pod の pid ns へ参加する起動は、その素性を記録に残す（exec の対象の固定が launch pidfd の経路でだけ照合する。
        // #4813）。
        if let Some((dev, ino)) = spec
            .namespace_join()
            .and_then(|join| join.pid_identity())
            .map(|id| id.parts())
        {
            isolation_record = isolation_record.with_pod_pid_ns(dev, ino);
        }
        let (uid, gid) = spec.user();
        // 補助グループの正規化(確保・整列・重複除去)は fork の前に済ませる(#2770)。
        let additional_gids =
            NormalizedGroups::new(spec.additional_gids()).map_err(|e| to_trait_error(&e))?;
        let mut stages = StagePipeline::new()
            .with_seccomp_delivery(self.seccomp_delivery)
            .with_process_ids(uid, gid)
            .with_supplementary_groups(additional_gids)
            .with_capabilities(capabilities)
            .with_landlock(ruleset)
            .map_err(|e| to_trait_error(&e))?;
        if let Some(source) = &self.cgroup_join_source {
            let join = source().map_err(|_| {
                TraitError::new(
                    ErrorCode::FailedPrecondition,
                    "failed to prepare the cgroup join for the container",
                )
            })?;
            stages = stages
                .with_hook(StageKind::CgroupJoin, join)
                .map_err(|e| to_trait_error(&e))?;
        }
        // `--ulimit` の指定を 16 種へ補完し、`Rlimits` 段と `state.json` の記録の両方へ同じ集合を渡す(exec の再適用が
        // launch と一致する。fork 前に 1 回だけ読む。SUP-12・SEC-1・#2713)。
        let launch_rlimits = crate::exec::launch_rlimits_from_self(options.rlimits())
            .map_err(|e| to_trait_error(&e))?;
        stages = stages
            .with_rlimits(launch_rlimits.clone())
            .map_err(|e| to_trait_error(&e))?;
        if options.init() {
            stages = stages.with_init_process();
        }
        let merged_env = options.merged_env(spec.env());
        let entry = entrypoint_of(spec, &merged_env)?;
        let isolation = isolation_config_of(spec, options.ipc())?;
        // `linux.sysctl` は子が実際に作る名前空間と照合してから子へ渡す(`--ipc=host` で IPC namespace を外した構成で
        // ホストの IPC の値を書かせない。計画は照合を通らないと作れない型。CRI-2・CORE-3・SEC-1・#2670)。
        let sysctls =
            SysctlPlan::new(spec.config().sysctls(), isolation.namespaces).map_err(|_| {
                TraitError::new(
                    ErrorCode::InvalidArgument,
                    "linux.sysctl requires a namespace the container does not have",
                )
            })?;
        // tmpfs と注入は上で確定済み(bind の宛先との重なりも検査済み)。ここでは tmpfs の config の保護パスとの重なりだけを見る。
        // 子の `run_pre_pivot` の検査は多重防御として残す。CORE-5・SUP-12。
        // pod の共有 `/dev/shm` を載せる起動は、既定の `/dev/shm` の tmpfs の件だけを子の集合から除く(init が複製を載せる)。
        // 重なりの検査・Landlock の暗黙規則・利用者 tmpfs は元の集合のまま(暗黙の `/dev/shm` の規則は `All` のまま)。
        // 既定と違う定義・`--ipc=host`・配下の tmpfs は `without_default_dev_shm` が `InvalidArgument` で拒否する。
        // 宛先 `/dev/shm` の bind との併用は上で `OverlapsTmpfs` で拒否済みで、
        // 子の `check_no_bind_at_dev_shm` が多重防御として再検査する。
        let child_tmpfs_owned;
        let child_tmpfs = if spec.pinned_pod_shm().is_some() {
            child_tmpfs_owned = tmpfs.without_default_dev_shm()?;
            &child_tmpfs_owned
        } else {
            tmpfs
        };
        check_tmpfs_against_readonly_paths(spec.config().readonly_paths(), tmpfs, inject)?;
        // 管理ルートの `/etc/hosts`・`/etc/resolv.conf`(指定時のみ)。宛先の重なりを検査し(bind との重なりは他の bind の
        // 拒否と同じく監査 sink へ記録する)、元を fork 前に fd で検証する。restart の再 launch でも毎回やり直す
        // (NET-12・SEC-1・REPAIR-5・#1872)。
        let etc_mounts = if options.etc_files().is_empty() {
            None
        } else {
            if let Some(binds) = binds
                && let Err(err) = binds.check_against_etc_files(options.etc_files())
            {
                let (code, message) = (err.code(), err.message());
                let _ = audit_bind_mount_error(
                    err,
                    spec.config().mounts(),
                    Some(id),
                    self.audit_sink.as_ref(),
                );
                return Err(TraitError::new(code, message));
            }
            crate::etc_files::check_etc_overlaps(options.etc_files(), tmpfs, inject, None)?;
            let Some(state_root) = spec.state_root() else {
                return Err(TraitError::new(
                    ErrorCode::FailedPrecondition,
                    "container etc files require a state store root",
                ));
            };
            Some(
                crate::exec::EtcFileMounts::verify(
                    state_root,
                    id,
                    options.etc_files(),
                    effective_root_readonly,
                )
                .map_err(|e| to_trait_error(&e))?,
            )
        };
        let audit = LaunchAudit {
            sink: self.audit_sink.as_ref(),
            container: Some(id),
        };
        // 入口の期限までの残りを spawn に渡す。尽きていれば子を作らず拒否する(fail-closed)。
        let timeout = deadline.saturating_duration_since(Instant::now());
        if timeout.is_zero() {
            return Err(TraitError::new(
                ErrorCode::Timeout,
                "container launch did not complete within the timeout",
            ));
        }
        // exec 直前の netns の素性の同期点の要求を fork の前に確定する。モードと実効の扱いの組が不整合なら拒否する
        // (突き合わせ済みの start の結果と食い違う多重防御。NET-6・SEC-1・#3206)。
        let netns_sync = netns_sync_request(
            options.network(),
            spec.network(),
            self.netns_baseline_override(),
            spec.namespace_join()
                .and_then(|j| j.net_identity())
                .or_else(|| spec.pinned_netns().map(|p| p.identity())),
        )?;
        // `Attachable` はフックが要る。無いまま fork して合図を送れない子を作らない(build の組の検査の多重防御。fail-closed)。
        if netns_sync.is_some_and(|r| r.handover == crate::exec::NetnsHandover::NetAndUser)
            && self.netns_attach_hook.is_none()
        {
            return Err(TraitError::new(
                ErrorCode::Internal,
                "the attachable network mode has no attach hook",
            ));
        }
        // 単一スレッドを確かめた後なので、開いてから読むまでに別の launch は割り込まない(pipe は launch ごとに別)。
        if let Some(report) = &self.pre_pivot_report {
            report.begin();
        }
        let spawned = self
            .ops
            .spawn(SpawnInput {
                isolation,
                spec,
                entry: &entry,
                stages,
                audit,
                timeout,
                tmpfs: child_tmpfs,
                inject,
                etc_files: etc_mounts.as_ref(),
                binds,
                sysfs: spec.sysfs_mount(),
                sysctls: sysctls.as_ref(),
                subordinate: self.subordinate.as_ref(),
                root_readonly: effective_root_readonly,
                netns_sync,
                netns_attach: self.netns_attach_hook.as_deref(),
                stdin: options.stdin(),
                cdi_nodes: options.cdi_device_nodes(),
                pre_pivot_hook: self.pre_pivot_hook.as_deref(),
            })
            .map_err(|failure| self.absorb_failure(id, *failure));
        if let Some(report) = &self.pre_pivot_report {
            report.collect();
        }
        let spawned = spawned?;
        let Spawned {
            child,
            stdout,
            stderr,
            stdin,
            listener,
            mount_identities,
            root_identity,
            pty_master,
            init_report,
        } = spawned;
        // pid 0 は実在する子ではない(`kill(0)` は自プロセスグループへ届くため、触らずに拒否する)。
        if child.pid() == 0 {
            return Err(TraitError::new(
                ErrorCode::Internal,
                "the launched process id is invalid",
            ));
        }
        // pidfd 無しの子は使わない(pid 再利用で別のプロセスを止めない・exec の入口が pidfd を必須にしている。
        // fail-closed)。drop では kill されないため、ここで回収する。
        if child.pidfd().is_none() {
            return Err(self.reject_unusable_child(id, child));
        }
        // 子が返した Mount 由来のルールの識別子を分離の記録へ添える(exec の再適用の照合の元。start の Running 更新と
        // restart の Running(新 pid)更新が `state.json` へ書く。SEC-1・SEC-4・#3201)。添えられない(不整合)なら、
        // 識別子なしの記録で走らせず PID 1 を回収して拒否する(握りつぶさない。CORE-2)。
        let isolation_record = match mount_identities {
            Some(entries) => match isolation_record.with_mount_identities(entries) {
                Ok(record) => record,
                Err(e) => {
                    return Err(self.reject_child_with(
                        id,
                        child,
                        ErrorCode::Internal,
                        e.message(),
                    ));
                }
            },
            None => isolation_record,
        };
        // overlay の rootfs は pivot 後の `/` の識別子が要る（fork 前の rootfs の fd の値は overlay の下の空の宛先を
        // 指し、exec の照合を常に外す）。返らなければ記録を作らず PID 1 を回収して拒否する（fail-closed。#5467）。
        let isolation_record = match (root_identity, spec.rootfs_overlay()) {
            (Some(root), _) => isolation_record.with_root(root),
            (None, None) => isolation_record,
            (None, Some(_)) => {
                // 文言は reject_child_with が後ろへ " and was terminated" などを足した形で返る。
                return Err(self.reject_child_with(
                    id,
                    child,
                    ErrorCode::Internal,
                    OVERLAY_NO_ROOT_IDENTITY,
                ));
            }
        };
        let generation = self.next_generation.fetch_add(1, Ordering::SeqCst);
        // ハンドルの terminate が成功した（PID 1 の消滅を回収で確かめた）ら、同じ世代の Handed を Clean へ進める。
        // 遅れて成功した状態更新の後始末が confirm_no_process で回収済みを確かめられるようにする（CORE-2）。
        let ledger = Arc::downgrade(&self.ledger);
        let owner = id.clone();
        // ハンドルを drop したときの引き継ぎ用(#3432)。上の回収通知とは別の所有権を持たせる。
        let drop_ledger = Arc::downgrade(&self.ledger);
        let drop_owner = id.clone();
        let process = super::launch::ContainerChildProcess::new(child)?
            .with_output(stdout, stderr)
            .with_stdin(stdin)
            .with_seccomp_listener(listener)
            .with_pty_master(pty_master)
            .with_init_report(init_report)
            .with_launch_isolation(isolation_record)
            .with_launch_rlimits(launch_rlimits)
            .with_exit_audit(self.exit_audit_sink(), id.clone())
            .with_reap_notice(Box::new(move || {
                let Some(ledger) = ledger.upgrade() else {
                    return;
                };
                let mut ledger = ledger.lock().unwrap_or_else(PoisonError::into_inner);
                let slot = ledger
                    .position(&owner)
                    .and_then(|i| ledger.entries.get_mut(i));
                if let Some((_, record)) = slot
                    && matches!(record, LaunchRecord::Handed(g) if *g == generation)
                {
                    *record = LaunchRecord::Clean;
                }
            }))
            .with_drop_notice(Box::new(move |child, reaped| {
                let Some(ledger) = drop_ledger.upgrade() else {
                    return;
                };
                let mut ledger = ledger.lock().unwrap_or_else(PoisonError::into_inner);
                ledger.take_back_dropped(&drop_owner, generation, child, reaped);
            }));
        self.ledger().set(id, LaunchRecord::Handed(generation));
        Ok(Box::new(process))
    }

    /// 監査の網羅を評価する(fork の前。SEC-4・#2027)。
    ///
    /// 1. 観測値と Landlock の記録から [`crate::audit_log::assess`] で 2 層を評価する
    /// 2. 厳格モードで縮退(不明を含む)なら `FailedPrecondition` で拒否する(副作用なし)
    /// 3. 縮退していれば警告 1 行と監査記録(層 `audit_coverage`)を 1 件出す。記録先へ書けなくても
    ///    既定のモードでは起動の可否を変えず、固定語彙の診断行だけを出す
    /// 4. 評価結果を分離の記録に添える(`state.json` の `launchIsolation` と inspect の元)
    fn assess_audit_coverage(
        &self,
        id: &ContainerId,
        record: crate::launch_isolation::LaunchIsolationRecord,
        deadline: Instant,
    ) -> Result<crate::launch_isolation::LaunchIsolationRecord, TraitError> {
        let coverage =
            crate::audit_log::assess(&self.ops.kernel_audit_probe(), record.landlock().audit());
        coverage.enforce(self.audit_policy)?;
        if let Some(line) = coverage.log_line() {
            self.ops.emit_warning(&line);
        }
        let mut record_failed = false;
        if let Some(event) = coverage.degraded_event() {
            // 同期配送の待ちも launch の入口の期限へ絞る。尽きたときは記録できなかった扱い(警告のみ)にし、
            // 続く spawn 直前の残り時間の確認で `Timeout` として拒否する(REPAIR-5・SEC-4)。
            let delivery = crate::audit_log::mount::deliver_until(
                event,
                Some(id),
                self.audit_sink.as_ref(),
                Some(deadline),
            );
            if !matches!(delivery, crate::audit_log::AuditDelivery::Recorded) {
                // fd 2 は socket 構成向けに残す。同じ事実を評価値にも載せ、supervisor が
                // `@supervisor-logs` へ出し直す(SEC-4・REPAIR-4・#2468)。
                self.ops.emit_warning(AUDIT_COVERAGE_RECORD_FAILED_LINE);
                record_failed = true;
            }
        }
        let record = record.with_audit_coverage(self.audit_policy, coverage);
        if record_failed {
            // 縮退を評価済みなので Err にはならない。万一でも起動の可否は変えず記録をそのまま返す。
            return Ok(record
                .clone()
                .with_audit_coverage_record_failed()
                .unwrap_or(record));
        }
        Ok(record)
    }

    /// launch の前に、同じ ID の確かめられていない起動を再回収する。確かめられなければ fork 前に拒否する
    /// (二重起動の防止。CORE-2)。台帳が `Pending` だけで満杯のときも拒否する(子は作らない)。
    fn admit(&self, id: &ContainerId) -> Result<(), TraitError> {
        let mut ledger = self.ledger();
        match ledger.admit(id) {
            Ok(()) => Ok(()),
            Err(AdmitError::Full) => Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "too many launches are awaiting confirmation that no process remains",
            )),
            Err(AdmitError::Settling) => Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                format!(
                    "a previous launch of this container is being confirmed{UNCONFIRMED_SUFFIX}"
                ),
            )),
            Err(AdmitError::Pending(i)) => {
                // 台帳から取り出し、Mutex を解放してから再回収する(他コンテナの launch を待たせない)。
                let Some(mut pending) = Self::take_pending_at(&mut ledger, i) else {
                    return Err(TraitError::new(
                        ErrorCode::FailedPrecondition,
                        format!(
                            "a previous launch of this container is unconfirmed{UNCONFIRMED_SUFFIX}"
                        ),
                    ));
                };
                drop(ledger);
                let deadline = Instant::now() + RELAUNCH_SETTLE_TIMEOUT;
                let settled = self.settle(&mut pending, deadline).is_ok();
                if settled {
                    self.ledger().set(id, LaunchRecord::Clean);
                    Ok(())
                } else {
                    self.ledger().set(id, LaunchRecord::Pending(pending));
                    self.left_process.store(true, Ordering::SeqCst);
                    Err(TraitError::new(
                        ErrorCode::FailedPrecondition,
                        format!(
                            "a previous launch of this container is unconfirmed{UNCONFIRMED_SUFFIX}"
                        ),
                    ))
                }
            }
        }
    }

    /// 位置 `i` の `Pending` を取り出し、記録を `Settling` に置き換える(`Pending` でなければ `None`)。
    fn take_pending_at(ledger: &mut Ledger, i: usize) -> Option<Pending> {
        let slot = ledger.entries.get_mut(i)?;
        if !matches!(slot.1, LaunchRecord::Pending(_)) {
            return None;
        }
        match std::mem::replace(&mut slot.1, LaunchRecord::Settling) {
            LaunchRecord::Pending(p) => Some(p),
            other => {
                slot.1 = other;
                None
            }
        }
    }

    /// pidfd の無い子を回収して拒否する(回収できなければ台帳に `Pending` で残す)。
    fn reject_unusable_child(&self, id: &ContainerId, child: ContainerChild) -> TraitError {
        self.reject_child_with(
            id,
            child,
            ErrorCode::FailedPrecondition,
            "the launched process has no pidfd",
        )
    }

    /// 使えない子(`what` が理由の固定文言)を回収して `code` で拒否する。回収できなければ台帳に `Pending` で残し、
    /// 文言に未確認の注記を足す(握りつぶさない。CORE-2)。
    fn reject_child_with(
        &self,
        id: &ContainerId,
        child: ContainerChild,
        code: ErrorCode,
        what: &str,
    ) -> TraitError {
        match child.kill_and_reap(POST_SPAWN_REAP_TIMEOUT) {
            Ok(_) => {
                self.ledger().set(id, LaunchRecord::Clean);
                TraitError::new(code, format!("{what} and was terminated"))
            }
            Err(_) => {
                self.left_process.store(true, Ordering::SeqCst);
                self.ledger().set(
                    id,
                    LaunchRecord::Pending(Pending {
                        children: vec![Arc::new(child)],
                        rescans: Vec::new(),
                    }),
                );
                TraitError::new(code, format!("{what}{UNCONFIRMED_SUFFIX}"))
            }
        }
    }

    /// 起動失敗を `TraitError` へ写し、回収を確かめられなかった子と再探索は台帳へ残す(握りつぶさない。CORE-2)。
    fn absorb_failure(&self, id: &ContainerId, failure: PreparedLaunchFailure) -> TraitError {
        let PreparedLaunchFailure {
            rejection,
            unreaped,
            reap_error,
            rescans,
        } = failure;
        let AuditedRejection { error, .. } = rejection;
        // 回収できなかった子、報告前の PID 1 の探索の未完了、または探索自体の失敗は、プロセスが残る可能性を
        // 表す(CORE-2)。
        let unconfirmed = !unreaped.is_empty() || reap_error.is_some() || !rescans.is_empty();
        if unconfirmed {
            self.left_process.store(true, Ordering::SeqCst);
            self.ledger().set(
                id,
                LaunchRecord::Pending(Pending {
                    children: unreaped.into_iter().map(Arc::new).collect(),
                    rescans,
                }),
            );
        } else {
            self.ledger().set(id, LaunchRecord::Clean);
        }
        launch_error(&error, unconfirmed)
    }

    /// `pending` の残りを期限内に再回収・再探索する。すべて消えたら `Ok`。確かめられなければ `Err`(`Timeout`
    /// または `Internal`)で、残りは `pending` に残る(再試行できる)。fork はしない(別スレッドから呼ばれ得る)。
    fn settle(&self, pending: &mut Pending, deadline: Instant) -> Result<(), ErrorCode> {
        let remaining = || deadline.saturating_duration_since(Instant::now());
        let mut failed = false;
        let mut kept = Vec::new();
        // 中間プロセス → PID 1 の順(積まれた順)で回収する。
        for child in std::mem::take(&mut pending.children) {
            if child.kill_and_reap(remaining()).is_err() {
                failed = true;
                kept.push(child);
            }
        }
        pending.children = kept;
        // 中間プロセスを含む全員を回収できた後でなければ、報告前の PID 1 は C へ再親付けされず見つからない。
        if !failed {
            for tag in std::mem::take(&mut pending.rescans) {
                let found = self.ops.rescan(&tag, remaining());
                if found.scan_incomplete {
                    pending.rescans.push(tag);
                }
                if found.error.is_some() {
                    failed = true;
                }
                pending
                    .children
                    .extend(found.unreaped.into_iter().map(Arc::new));
            }
        }
        if !failed {
            return Ok(());
        }
        Err(if Instant::now() >= deadline {
            ErrorCode::Timeout
        } else {
            ErrorCode::Internal
        })
    }

    /// 台帳にある ID は台帳で判定し、台帳に無い ID だけ記録済みの cgroup で確かめる(CORE-2・SEC-1)。
    ///
    /// 台帳に無い ID は、このプロセスでは launch を始めていない(回復は `StartReservation` と `BundleLock` で
    /// launch と排他される)ので、残存は別プロセス(クラッシュした supervisor)が起動したものである。`recorded` が
    /// 無ければ `FailedPrecondition`。cgroup の問い合わせの失敗は code だけを保った固定文言にする
    /// (パス・errno を載せない)。待ちは `timeout`(上限つき)から作る単一の期限で打ち切る(REPAIR-5)。
    /// 成功の内訳は [`Self::confirm_no_process_recorded_detailed`] が返す(回復の構造化ログへ載せる。REPAIR-4)。
    /// 本メソッドは内訳を捨てるだけで、判定の経路は detailed に 1 本化している。
    ///
    /// `recover_interrupted_start` が渡す状態記録の cgroup の配置(`StateRecord::cgroup`)から、コンテナ cgroup `fc-<id>@<instance>` を
    /// `cgroups::ensure_no_process_in_recorded` で特定する(ID だけからパスを組み立てない。照合の規則は
    /// `RecordedCgroupScope::open` と同じ)。cgroup が無ければ(空でない cgroup は消えないので)居ない、空なら居ない、
    /// 居れば `cgroup.kill` で止めて期限内に `populated 0` を確かめて `Ok`。配置が無い・スコープを検証できない・
    /// 読めない・`cgroup.kill` が無い・期限切れは `Ok` にしない(fail-closed)。
    fn confirm_no_process_recorded(
        &self,
        id: &ContainerId,
        recorded: Option<&CgroupPlacement>,
        timeout: Duration,
    ) -> Result<(), TraitError> {
        self.confirm_no_process_recorded_detailed(id, recorded, timeout)
            .map(|_| ())
    }

    /// 台帳にある ID は台帳で判定し(`LaunchLedger`)、台帳に無い ID だけ記録済みの cgroup で確かめる
    /// (`RecordedCgroup`)。
    fn confirm_no_process_recorded_detailed(
        &self,
        id: &ContainerId,
        recorded: Option<&CgroupPlacement>,
        timeout: Duration,
    ) -> Result<NoProcessEvidence, TraitError> {
        let in_ledger = self.ledger().position(id).is_some();
        let Some(placement) = recorded.filter(|_| !in_ledger) else {
            return self
                .confirm_no_process(id, timeout)
                .map(|()| NoProcessEvidence::LaunchLedger);
        };
        let deadline = Instant::now() + timeout.min(CONFIRM_TIMEOUT_MAX);
        match self
            .ops
            .ensure_no_process_in_recorded(id, placement, deadline)
        {
            Ok(outcome) => Ok(NoProcessEvidence::RecordedCgroup(outcome)),
            Err(ErrorCode::Timeout) => Err(TraitError::new(
                ErrorCode::Timeout,
                "timed out confirming that no process remains in the recorded cgroup",
            )),
            Err(code) => Err(TraitError::new(
                code,
                "could not confirm that no process remains in the recorded cgroup",
            )),
        }
    }

    /// `id` の起動が、この launcher が起動した範囲で生存プロセスを残していないことを確認する(CORE-2・REPAIR-5)。
    ///
    /// - `Ok`: 台帳が `Clean` のときだけ。回収前の `Handed`・確かめられない `Pending` は `Ok` にしない。
    /// - `Pending`: 期限内に再回収(I → PID 1 の順。PID 1 は I の回収後でないと C の子にならない)と再探索を試みる。
    ///   待ちの間は `Pending` を台帳から取り出し(記録は `Settling`)、台帳の Mutex を解放するため、
    ///   他コンテナの launch は待たされない。
    /// - エラー: 台帳に無い ID は `FailedPrecondition`(別プロセスの残存は `confirm_no_process_recorded` が確かめる)。
    ///   同じ ID への並行な確認・launch は拒否する。`Pending` の ID への再 launch は、
    ///   再回収を試みても確かめられなければ fork 前に拒否する。
    /// - 残余: 記録が無い場合と、コンテナ内のプロセスが cgroup の外へ移った場合(検出できない。delete と同じ限界)。
    ///   成功の内訳は `confirm_no_process_recorded_detailed` が返す(REPAIR-4)。
    fn confirm_no_process(&self, id: &ContainerId, timeout: Duration) -> Result<(), TraitError> {
        let deadline = Instant::now() + timeout.min(CONFIRM_TIMEOUT_MAX);
        // Pending を台帳から取り出して Mutex を解放してから待つ(待ちの間、他コンテナの launch を止めない)。
        let mut pending = {
            let mut ledger = self.ledger();
            let Some(i) = ledger.position(id) else {
                return Err(TraitError::new(
                    ErrorCode::FailedPrecondition,
                    "the launcher has no launch record for this container; cannot confirm",
                ));
            };
            match ledger.entries.get(i) {
                Some((_, LaunchRecord::Clean)) => return Ok(()),
                Some((_, LaunchRecord::Settling)) => {
                    return Err(TraitError::new(
                        ErrorCode::FailedPrecondition,
                        "another confirmation for this container is in progress",
                    ));
                }
                Some((_, LaunchRecord::Pending(_))) => {}
                Some((_, LaunchRecord::Handed(_))) | None => {
                    return Err(TraitError::new(
                        ErrorCode::FailedPrecondition,
                        "the launched process is owned by its handle holder; cannot confirm",
                    ));
                }
            }
            match Self::take_pending_at(&mut ledger, i) {
                Some(p) => p,
                None => {
                    return Err(TraitError::new(
                        ErrorCode::Internal,
                        "could not confirm that no launched process remains",
                    ));
                }
            }
        };
        let settled = self.settle(&mut pending, deadline);
        match settled {
            Ok(()) => {
                let mut ledger = self.ledger();
                ledger.set(id, LaunchRecord::Clean);
                if !ledger.has_pending() {
                    self.left_process.store(false, Ordering::SeqCst);
                }
                Ok(())
            }
            Err(code) => {
                self.ledger().set(id, LaunchRecord::Pending(pending));
                Err(match code {
                    ErrorCode::Timeout => TraitError::new(
                        ErrorCode::Timeout,
                        "timed out confirming that no launched process remains",
                    ),
                    code => {
                        TraitError::new(code, "could not confirm that no launched process remains")
                    }
                })
            }
        }
    }
}

/// 起動失敗の `ExecError` を固定文言の `TraitError` へ写す。`unconfirmed` なら、起動したプロセスの消滅を確かめられ
/// なかった事実を固定の接尾辞で足す(パス・errno・pid は載せない)。
#[cfg(target_os = "linux")]
fn launch_error(e: &ExecError, unconfirmed: bool) -> TraitError {
    let mut error = to_trait_error(e);
    if unconfirmed {
        error = TraitError::new(e.code, format!("{}{UNCONFIRMED_SUFFIX}", error.message()));
    }
    error
}
/// `ExecError` を固定文言の `TraitError` へ写す(パス・errno・env の値を含めない。セキュリティ規約)。
#[cfg(target_os = "linux")]
fn to_trait_error(e: &ExecError) -> TraitError {
    let message = match e.code {
        ErrorCode::Timeout => "container launch did not complete within the timeout".to_owned(),
        _ => format!("container launch failed in the {} stage", e.stage.as_str()),
    };
    TraitError::new(e.code, message)
}

/// `process.args` から exec するエントリポイントを作る(シェルを介さず配列のまま渡す。インジェクション防止)。
#[cfg(target_os = "linux")]
fn entrypoint_of(spec: &LaunchSpec, env: &[String]) -> Result<Entrypoint, TraitError> {
    let first = spec.args().first().ok_or_else(|| {
        TraitError::new(ErrorCode::InvalidArgument, "process.args must not be empty")
    })?;
    // `/` で始まれば絶対パス。`/` を含まない名前は pivot 後に `process.env` の `PATH` で解決する(OCI-1。
    // runtime-spec は `args[0]` を `execvp` の file と同じ意味とする)。`/` を含む相対パスは `PATH` を引かず、
    // pivot と cwd の適用後に cwd 起点で解決する(OCI-1・OCI-4。`..` は `cwd_relative` が拒否)。
    let built = if first.starts_with('/') {
        Entrypoint::new(first, spec.args(), env)
    } else if first.contains('/') {
        Entrypoint::cwd_relative(first, spec.args(), env)
    } else {
        Entrypoint::search_path(first, spec.args(), env)
    };
    built.map_err(|e| to_trait_error(&e))
}

/// `LaunchSpec` の namespace・hostname から分離の設定を作る(`start` が検証済み。未対応の種別は拒否)。
#[cfg(target_os = "linux")]
fn isolation_config_of(
    spec: &LaunchSpec,
    ipc: LaunchIpcMode,
) -> Result<IsolationConfig, TraitError> {
    // pod の ipc namespace へ join する起動と `--ipc=host` は同時に成り立たない(join を黙って捨てると、指定より
    // 弱い分離になる。fail-closed。CRI-2・CORE-3・SEC-1。#2674)。
    if spec.namespace_join().is_some() && ipc == LaunchIpcMode::Host {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "a pod namespace join cannot be combined with --ipc=host",
        ));
    }
    // Loopback の netns は pod の join と組み合わせない。`isolate_join` が `Net` を unshare すると、pod の中で共有されない
    // netns で黙って動くため(fail-closed。NET-6・CRI-2・SEC-1)。
    if spec.namespace_join().is_some() && spec.network() == EffectiveNetwork::NewLoopback {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "a pod namespace join cannot be combined with the loopback network mode",
        ));
    }
    // pod の netns へ join する(`PodJoined`)ことと、`NamespaceJoin` が net の fd を持つことは対で成り立つ。食い違いは
    // start との不整合で、黙って別の netns で動かさない(fail-closed。NET-3・SEC-1・#2872)。
    let join_has_net = spec.namespace_join().is_some_and(|j| j.has_net());
    if (spec.network() == EffectiveNetwork::PodJoined) != join_has_net {
        return Err(TraitError::new(
            ErrorCode::Internal,
            "the pod network join does not match the pinned namespaces",
        ));
    }
    // init 所有の pin 済み netns へ参加する(`PinnedJoined`)ことと、`PinnedNetnsJoin` の fd を持つことは対で成り立つ。
    // 食い違いは start との不整合で、黙って別の netns で動かさない(fail-closed。NET-1・SEC-1・#3069)。
    if (spec.network() == EffectiveNetwork::PinnedJoined) != spec.pinned_netns().is_some() {
        return Err(TraitError::new(
            ErrorCode::Internal,
            "the pinned network join does not match the pinned namespace",
        ));
    }
    // 別の入口どうし(pod の join と pinned の join)は併用しない(pod の user namespace へ参加した後は init 所有の
    // netns へ参加できない。多重防御。NET-1・SEC-1・#3069)。
    if spec.network() == EffectiveNetwork::PinnedJoined && spec.namespace_join().is_some() {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "a pod namespace join cannot be combined with a pinned network namespace join",
        ));
    }
    // join する起動でも `User`・`Ipc` は集合に含める(計画の検証〔user namespace 必須・権限モデルの写像〕を通すため)。
    // 実際には作らず、中間プロセスが `NamespaceJoin` の fd へ参加する(`exec::isolate_join`)。
    let mut namespaces = NamespaceSet::empty();
    for kind in spec.namespaces() {
        let ns = match kind {
            // `--ipc=host` のときだけ IPC namespace を作らない(config.json からは外せない。SEC-1・SUP-12・#2625)。
            NamespaceKind::Ipc if ipc == LaunchIpcMode::Host => continue,
            // `Host`(path 無しの network エントリ)は start が `HostShared` と判定済み。新しい netns は作らない(NET-6・#3058)。
            NamespaceKind::Network if spec.network() == EffectiveNetwork::HostShared => continue,
            // path 無しの network エントリで実効が `PinnedJoined` なら、作らない(中間プロセスが user namespace の作成前に
            // 固定した fd へ参加する。`Net` を集合に入れると unshare で別の netns を作ってしまう。NET-1・#3069)。
            NamespaceKind::Network if spec.network() == EffectiveNetwork::PinnedJoined => continue,
            // path 付きの network エントリで実効が `PodJoined` なら、集合には含めるが作らない(中間プロセスが
            // `NamespaceJoin` の fd へ参加する。`User`・`Ipc` と同じ)。
            // path 無しの network エントリで実効が `NewLoopback` なら、新しい netns を作る(中間プロセスが `lo` を up にする。
            // NET-6)。
            NamespaceKind::Network => Namespace::Net,
            NamespaceKind::Pid => Namespace::Pid,
            NamespaceKind::Mount => Namespace::Mount,
            NamespaceKind::Uts => Namespace::Uts,
            NamespaceKind::Ipc => Namespace::Ipc,
            NamespaceKind::User => Namespace::User,
            _ => {
                return Err(TraitError::new(
                    ErrorCode::Unimplemented,
                    "the namespace kind is not supported by the launcher",
                ));
            }
        };
        namespaces = namespaces.with(ns);
    }
    // config に network エントリが無くても、実効が `NewLoopback`(CLI の既定の `none`)なら netns を作る。落とすと最も
    // 一般的な起動でホストの netns のまま動く(NET-6・SEC-1・#3064)。
    if spec.network() == EffectiveNetwork::NewLoopback {
        namespaces = namespaces.with(Namespace::Net);
    }
    let hostname = spec
        .hostname()
        .map(Hostname::new)
        .transpose()
        .map_err(|e| to_trait_error(&e))?;
    Ok(IsolationConfig {
        namespaces,
        hostname,
    })
}

/// 本番の実体(既存の `exec` の公開関数への薄い委譲)。
#[cfg(target_os = "linux")]
struct RealOps {
    /// 呼び出しプロセスが child subreaper であることの証跡(構築時に 1 回)。
    subreaper: ChildSubreaper,
}

#[cfg(target_os = "linux")]
impl LaunchOps for RealOps {
    fn is_single_threaded(&self) -> bool {
        crate::sys::self_is_single_threaded()
    }

    fn landlock_ruleset(
        &self,
        config: &super::config::OciConfig,
        user_tmpfs: &[super::config::OciMount],
        implicit: ImplicitDevMounts,
        binds: &super::bind_mounts::BindMountSet,
    ) -> Result<LandlockRuleset, ExecError> {
        let ruleset = crate::exec::landlock_ruleset_from_config_with_dev(
            config, user_tmpfs, implicit, binds,
        )?;
        // ABI 7 未満ではカーネル監査へ拒否を残せない。縮退を構造化ログに出して続行する（SEC-4）。
        // 縮退の拒否(厳格モード)と 3 か所への表示は `Inner::assess_audit_coverage`。送れなくても起動の可否は変えない。
        if let Some(line) = ruleset.audit_mode().log_line() {
            let _ = crate::exec::emit_diagnostic_line(&line);
        }
        Ok(ruleset)
    }

    fn root_identity(&self, rootfs: &super::launch::RootfsDir) -> Option<RootIdentity> {
        RootIdentity::of_dir_fd(rootfs.as_fd())
    }

    fn effective_ids(&self) -> (u32, u32) {
        (crate::sys::effective_uid(), crate::sys::effective_gid())
    }

    fn kernel_audit_probe(&self) -> crate::audit_log::KernelAuditProbe {
        crate::audit_log::KernelAuditProbe::read_host()
    }

    fn emit_warning(&self, line: &str) {
        // 送れなくても起動の可否は変えない(警告は縮退の表示であって判定ではない)。
        let _ = crate::exec::emit_diagnostic_line(line);
    }

    fn spawn(&self, input: SpawnInput<'_>) -> Result<Spawned, Box<PreparedLaunchFailure>> {
        let not_started = |e: ExecError| {
            Box::new(PreparedLaunchFailure::clean(
                AuditedRejection::not_applicable(e),
            ))
        };
        // euid 0 の写像は計画の段階で拒否される(`HostRootIdentityMapping`。SEC-5)。
        // 単一 ID は自 egid をコンテナ内 0 へ写す写像、範囲写像は解決済みの subuid / subgid 写像(CORE-6)。
        // どちらも devpts の gid= の決定元になる gid 写像を併せて得る。
        // `rslave` の bind を求める起動だけ、中間プロセス側の `/` を slave にして master 関係を残す(OCI-4・CRI-2)。
        let host_slave = input.spec.bind_mounts().has_host_slave();
        let single_plan;
        let single_gid;
        let subordinate_plan;
        let (isolation_plan, gid_map): (IntermediatePlan<'_>, &IdMapSet) = match input.subordinate {
            None => {
                single_plan = plan(&input.isolation)
                    .map_err(|e| plan_rejected(e, input.audit))?
                    .with_host_slave_root(host_slave);
                // 計画が euid / egid 0 を拒否した後に作る。
                single_gid = crate::rootless::single_id_mapping(crate::sys::effective_gid())
                    .map_err(|_| {
                        not_started(ExecError::new(
                            ErrorCode::PermissionDenied,
                            IsolationStage::UserNamespaceMap,
                            "refusing to map the host root identity",
                        ))
                    })?;
                (IntermediatePlan::SingleId(&single_plan), &single_gid)
            }
            Some(ids) => {
                subordinate_plan = plan_rootless_subordinate(
                    &input.isolation,
                    ids.uid.clone(),
                    ids.gid.clone(),
                    ids.writer.clone(),
                    ids.timeout,
                )
                .map_err(|e| plan_rejected(e, input.audit))?
                .with_host_slave_root(host_slave);
                (
                    IntermediatePlan::Subordinate(&subordinate_plan),
                    subordinate_plan.gid_map(),
                )
            }
        };
        // `Pipe` のときだけ stdin の pipe を作る(読み取り側は子の fd 0、書き込み側は `take_stdin` で返す。#4069)。
        let (stdio, stdin, stdout, stderr) = match input.stdin {
            LaunchStdinMode::Pipe => {
                let (stdio, w, out, err) = ChildStdio::pipes_with_stdin().map_err(not_started)?;
                (stdio, Some(w), out, err)
            }
            LaunchStdinMode::Null => {
                let (stdio, out, err) = ChildStdio::pipes().map_err(not_started)?;
                (stdio, None, out, err)
            }
        };
        let setup = PrePivotSetup {
            devices: crate::exec::DevptsGidSource::Rootless(gid_map),
            cdi_nodes: input.cdi_nodes,
            pre_pivot_hook: input.pre_pivot_hook,
            tmpfs: Some(input.tmpfs),
            // pod の共有 `/dev/shm`(固定済みの保持役の mount namespace の fd と期待する tmpfs の素性。CRI-2・#4822)。
            pod_shm: input
                .spec
                .pinned_pod_shm()
                .map(|p| crate::exec::PodShmSetup::new(p.mnt_ns_fd(), p.expected())),
            inject: input.inject,
            etc_files: input.etc_files,
            binds: input.binds,
            sysfs: input.sysfs,
            sysctls: input.sysctls,
            pinned_rootfs: Some(input.spec.rootfs_dir().as_fd()),
            // 共有下位層の overlay（start が固定・検査した 3 層。子が establish の後に開き直して照合する。OCI-2・#5395）。
            // RealOps は Linux 限定で、`paths`・`fds` も Linux 限定の impl にある（非 Linux はこの経路をビルドしない）。
            rootfs_overlay: input.spec.rootfs_overlay().map(|o| {
                let ([lower, upper, work], [lower_fd, upper_fd, work_fd]) = (o.paths(), o.fds());
                crate::exec::RootfsOverlaySetup {
                    layers: crate::exec::OverlayLayerPaths { lower, upper, work },
                    lower: lower_fd,
                    upper: upper_fd,
                    work: work_fd,
                }
            }),
            config_paths: ConfigPaths {
                readonly: input.spec.config().readonly_paths(),
                masked: input.spec.config().masked_paths(),
            },
            status: None,
            working_dir: Some(input.spec.working_dir()),
            // config の `root.readonly` と `--read-only` の OR（launcher が 1 回だけ計算した実効値。外す・緩める入口ではない）。
            root_readonly: input.root_readonly,
            // pod の pid ns へ参加する init は、pin 時の素性で PID 1 の証跡の代わりに照合する（#4812）。
            joined_pid_ns: input
                .spec
                .namespace_join()
                .and_then(|join| join.pid_identity()),
        };
        let launched = spawn_container_via_intermediate(
            IntermediateSpec {
                plan: isolation_plan,
                join: input.spec.namespace_join(),
                pinned_net: input.spec.pinned_netns(),
                rootfs: input.spec.rootfs(),
                entry: input.entry,
                setup,
                netns_sync: input.netns_sync,
                netns_attach: input.netns_attach,
                terminal: input.spec.terminal(),
            },
            input.stages,
            stdio,
            &self.subreaper,
            input.audit,
            input.timeout,
        )?;
        Ok(Spawned {
            child: launched.child,
            stdout,
            stderr,
            stdin,
            listener: launched.listener,
            mount_identities: Some(launched.mount_identities),
            root_identity: launched.root_identity,
            pty_master: launched.pty_master,
            init_report: launched.init_report,
        })
    }

    fn rescan(&self, tag: &LaunchTag, reap_timeout: Duration) -> Rescan {
        rescan_unreported_init(tag, &self.subreaper, reap_timeout)
    }

    fn ensure_no_process_in_recorded(
        &self,
        id: &ContainerId,
        placement: &CgroupPlacement,
        deadline: Instant,
    ) -> Result<RecordedCgroupOutcome, ErrorCode> {
        // 失敗は code だけを残す(メッセージ・パスは呼び出し側で固定文言に置き換えるため捨てる)。
        crate::cgroups::ensure_no_process_in_recorded(id, placement, deadline).map_err(|e| e.code)
    }
}

/// 計画の拒否 `e` を、親の監査へ 1 件記録した起動失敗にする(SEC-1・SEC-4・#2130)。
///
/// `spawn` の `plan()` / `plan_rootless_subordinate()` の失敗だけが使う。fork 前の拒否のため回収する子は無い
/// (`clean`)。違反なしのエラー・`PlanRejected` 以外は記録せず `not_applicable`。
#[cfg(target_os = "linux")]
fn plan_rejected(e: ExecError, audit: LaunchAudit<'_>) -> Box<PreparedLaunchFailure> {
    Box::new(PreparedLaunchFailure::clean(
        crate::exec::record_launch_plan_rejection(e, audit.container, audit.sink),
    ))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::audit_log::AuditRecord;
    use crate::cgroups::CgroupJoin;
    use crate::oci_runtime::parse_config_bytes;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

    /// SEC-4・CORE-5・ERR-1・#2716: `R` の後の `execveat` の失敗（`Exec` 段）は、errno の分類を `code` に、固定文言を
    /// `message` に写す（パス・errno を含めない）。supervisor / CLI / CRI はこの `code` で表示を決める。
    #[test]
    fn sec4_2716_execveat_failure_maps_to_fixed_message_with_errno_class() {
        for code in [
            ErrorCode::NotFound,
            ErrorCode::PermissionDenied,
            ErrorCode::InvalidArgument,
        ] {
            let e = ExecError::new(
                code,
                IsolationStage::Exec,
                "the entrypoint execveat failed in the container child",
            );
            let t = launch_error(&e, false);
            assert_eq!(t.code(), code);
            assert_eq!(t.message(), "container launch failed in the exec stage");
        }
    }

    /// ERR-1・ERR-4・#3118: 全段で `to_trait_error` の文言が `as_str` の snake_case 語彙に完全一致し、
    /// 大文字（`{:?}` の変種名）を含まない。`Timeout` は段に依らない固定文言。
    #[test]
    fn err1_err4_3118_launch_failure_message_uses_snake_case_stage_for_all_stages() {
        for stage in IsolationStage::ALL {
            let e = ExecError::new(ErrorCode::Internal, stage, "detail");
            let t = to_trait_error(&e);
            assert_eq!(
                t.message(),
                format!("container launch failed in the {} stage", stage.as_str())
            );
            assert!(!t.message().chars().any(|c| c.is_ascii_uppercase()));
            let timeout = to_trait_error(&ExecError::new(ErrorCode::Timeout, stage, "detail"));
            assert_eq!(
                timeout.message(),
                "container launch did not complete within the timeout"
            );
        }
    }

    struct NullSink;

    impl AuditSink for NullSink {
        fn record(&self, _record: &AuditRecord) -> Result<(), TraitError> {
            Ok(())
        }
    }

    /// 失敗した spawn が返す、回収できなかった子の種類。
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Unreaped {
        /// 無し(回収済み)。
        None,
        /// 存在しない pid(`kill_and_reap` が常に失敗する)。
        Dead,
        /// 実在する子(再回収で回収できる)。
        Live,
    }

    /// 失敗する spawn の注入(`rescans` は返す再探索の識別子の個数)。
    #[derive(Clone, Copy)]
    struct FailSpawn {
        code: ErrorCode,
        unreaped: Unreaped,
        rescans: usize,
    }

    /// 実在する子(`sleep`)のハンドル。pidfd を持ち、`kill_and_reap` で回収できる。
    // 回収は返したハンドルの `kill_and_reap` / `terminate` が行う(std の `Child` は使わない)。
    #[allow(clippy::zombie_processes)]
    fn live_child() -> ContainerChild {
        let child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        std::mem::forget(child);
        ContainerChild::from_pid_for_test(pid)
    }

    /// spawn に渡った (bind の宛先列, 既定 tmpfs の宛先列)。
    type SeenSpawn = (Option<Vec<String>>, Vec<String>);

    /// spawn に渡った (注入の宛先列, namespace に IPC があるか)。
    type SeenOptions = (Option<Vec<String>>, bool);

    /// 偽の実体が返す実効 uid / gid(試験を実行ユーザーに依存させない)。
    const FAKE_EUID: u32 = 1000;
    const FAKE_EGID: u32 = 1001;

    /// 呼び出しの記録と注入ができる偽の実体。
    struct FakeOps {
        events: Arc<Mutex<Vec<String>>>,
        single_threaded: bool,
        /// Landlock の検出を差し替える(`None` なら ABI 6 相当で成功)。
        abi: Option<u32>,
        spawn_calls: AtomicUsize,
        fail_spawn: Option<FailSpawn>,
        /// 成功する spawn が返す子を、pidfd の無い偽 pid にするか。
        child_without_pidfd: bool,
        /// 成功する spawn が返した子の pid(0 なら未起動)。
        last_pid: Arc<AtomicU32>,
        /// `rescan` が順に返す結果(尽きたら「残っていない」)。
        rescan_results: Mutex<VecDeque<Rescan>>,
        /// ステージ列を偽のカーネル上で実行して証跡を記録するか(cgroup 参加の段を含む列は実行しない)。
        run_stages: bool,
        /// spawn に渡った bind mount の宛先列と既定 tmpfs の宛先列の記録(spawn ごとに 1 件。bind 無しは `None`)。
        seen: Arc<Mutex<Vec<SeenSpawn>>>,
        /// spawn に渡った起動オプション由来の値(注入の宛先列・namespace に IPC があるか。SUP-12・#2625)。
        seen_options: Arc<Mutex<Vec<SeenOptions>>>,
        /// spawn に渡った stdin の扱い(launch ごとに 1 件。#4069)。
        seen_stdin: Arc<Mutex<Vec<LaunchStdinMode>>>,
        /// spawn に渡った CDI のノードの宛先列(launch ごとに 1 件。GPU-2)。
        seen_cdi: Arc<Mutex<Vec<Vec<String>>>>,
        /// spawn に pivot 前の hook が渡ったか(launch ごとに 1 件。GPU-2)。
        seen_hook: Arc<Mutex<Vec<bool>>>,
        /// spawn に渡った entrypoint の env(launch ごとに 1 件。#2713)。
        seen_env: Arc<Mutex<Vec<Vec<String>>>>,
        /// `landlock_ruleset` に渡った暗黙マウントの含め方(launch ごとに 1 件)。
        seen_implicit: Arc<Mutex<Vec<ImplicitDevMounts>>>,
        /// `root_identity` が `None`(rootfs を fstat できない)を返すか。
        fail_root_identity: bool,
        /// `ensure_no_process_in_recorded` が順に返す結果(尽きたら `AlreadyAbsent`)と、受け取った配置の記録(#2011)。
        recorded_script: Mutex<VecDeque<Result<RecordedCgroupOutcome, ErrorCode>>>,
        recorded_calls: Arc<Mutex<Vec<(ContainerId, CgroupPlacement)>>>,
        /// `kernel_audit_probe` が返す観測値(既定は否定する証拠なし)。
        probe: crate::audit_log::KernelAuditProbe,
        /// `emit_warning` に渡った縮退の警告行(順序の照合に使う `events` とは分ける。#2027)。
        warnings: Arc<Mutex<Vec<String>>>,
        /// 成功する spawn が試験用の pty の master を返すか(端末つき起動の模擬。CRI-6・#4070)。
        give_pty_master: bool,
        /// 成功する spawn が返す照合済みの `/` の識別子（overlay の模擬。#5467）。
        give_root_identity: Option<crate::launch_isolation::RootIdentity>,
    }

    impl FakeOps {
        fn new(events: &Arc<Mutex<Vec<String>>>) -> Self {
            Self {
                events: Arc::clone(events),
                single_threaded: true,
                abi: None,
                spawn_calls: AtomicUsize::new(0),
                fail_spawn: None,
                child_without_pidfd: false,
                last_pid: Arc::new(AtomicU32::new(0)),
                rescan_results: Mutex::new(VecDeque::new()),
                run_stages: true,
                seen: Arc::new(Mutex::new(Vec::new())),
                seen_options: Arc::new(Mutex::new(Vec::new())),
                seen_stdin: Arc::new(Mutex::new(Vec::new())),
                seen_cdi: Arc::new(Mutex::new(Vec::new())),
                seen_hook: Arc::new(Mutex::new(Vec::new())),
                seen_env: Arc::new(Mutex::new(Vec::new())),
                seen_implicit: Arc::new(Mutex::new(Vec::new())),
                fail_root_identity: false,
                recorded_script: Mutex::new(VecDeque::new()),
                recorded_calls: Arc::new(Mutex::new(Vec::new())),
                probe: crate::audit_log::KernelAuditProbe::all_clear(),
                warnings: Arc::new(Mutex::new(Vec::new())),
                give_pty_master: false,
                give_root_identity: None,
            }
        }
    }

    fn push(events: &Arc<Mutex<Vec<String>>>, s: impl Into<String>) {
        events.lock().unwrap().push(s.into());
    }

    impl LaunchOps for FakeOps {
        fn is_single_threaded(&self) -> bool {
            push(&self.events, "threads");
            self.single_threaded
        }

        fn landlock_ruleset(
            &self,
            config: &super::super::config::OciConfig,
            user_tmpfs: &[super::super::config::OciMount],
            implicit: ImplicitDevMounts,
            binds: &super::super::bind_mounts::BindMountSet,
        ) -> Result<LandlockRuleset, ExecError> {
            push(&self.events, "landlock");
            self.seen_implicit.lock().unwrap().push(implicit);
            let detected = crate::landlock::evaluate_abi(self.abi.unwrap_or(6));
            crate::exec::ruleset_from_detection_with_dev(
                detected, config, user_tmpfs, implicit, binds,
            )
        }

        fn effective_ids(&self) -> (u32, u32) {
            (FAKE_EUID, FAKE_EGID)
        }

        fn kernel_audit_probe(&self) -> crate::audit_log::KernelAuditProbe {
            self.probe.clone()
        }

        fn emit_warning(&self, line: &str) {
            self.warnings.lock().unwrap().push(line.to_owned());
        }

        fn root_identity(&self, rootfs: &super::super::launch::RootfsDir) -> Option<RootIdentity> {
            push(&self.events, "root_identity");
            if self.fail_root_identity {
                return None;
            }
            RootIdentity::of_dir_fd(rootfs.as_fd())
        }

        fn spawn(&self, input: SpawnInput<'_>) -> Result<Spawned, Box<PreparedLaunchFailure>> {
            self.spawn_calls.fetch_add(1, Ordering::SeqCst);
            self.seen.lock().unwrap().push((
                input.binds.map(|b| {
                    b.mounts()
                        .iter()
                        .map(|m| m.destination().as_str().to_owned())
                        .collect()
                }),
                input
                    .tmpfs
                    .mounts()
                    .iter()
                    .map(|m| m.destination.as_str().to_owned())
                    .collect(),
            ));
            self.seen_stdin.lock().unwrap().push(input.stdin);
            self.seen_hook
                .lock()
                .unwrap()
                .push(input.pre_pivot_hook.is_some());
            self.seen_cdi.lock().unwrap().push(
                input
                    .cdi_nodes
                    .iter()
                    .map(|n| n.path().to_owned())
                    .collect(),
            );
            self.seen_env
                .lock()
                .unwrap()
                .push(input.entry.env_for_test());
            self.seen_options.lock().unwrap().push((
                input.inject.map(|set| {
                    set.files()
                        .iter()
                        .map(|f| f.destination().as_str().to_owned())
                        .collect()
                }),
                input.isolation.namespaces.contains(Namespace::Ipc),
            ));
            // 範囲写像で起動する場合だけ、渡された写像の内容を記録する(単一 ID の起動の記録は増やさない)。
            if let Some(ids) = input.subordinate {
                push(
                    &self.events,
                    format!(
                        "ids uid=[{}] gid=[{}] timeout={}s",
                        ids.uid.to_map_content().trim_end().replace('\n', ";"),
                        ids.gid.to_map_content().trim_end().replace('\n', ";"),
                        ids.timeout.as_secs()
                    ),
                );
            }
            push(&self.events, format!("spawn {:?}", input.stages));
            // 偽のカーネル上でステージ列を実行し、制限適用の証跡(`LaunchReady`)がそろうかを記録する。
            if self.run_stages {
                let evidence = input.stages.run_then(|_, _, ev| {
                    Ok(ev
                        .map(|_| "ready".to_owned())
                        .unwrap_or_else(|e| format!("missing {:?}", e.missing())))
                });
                push(&self.events, format!("evidence {}", evidence.unwrap()));
            }
            if let Some(fail) = self.fail_spawn {
                let unreaped = match fail.unreaped {
                    Unreaped::None => Vec::new(),
                    Unreaped::Dead => vec![ContainerChild::from_pid_for_test(2_000_001)],
                    Unreaped::Live => vec![live_child()],
                };
                return Err(Box::new(PreparedLaunchFailure {
                    rejection: AuditedRejection::not_applicable(ExecError::new(
                        fail.code,
                        IsolationStage::Spawn,
                        "/secret/path errno 13",
                    )),
                    reap_error: (fail.unreaped != Unreaped::None).then(|| {
                        ExecError::new(ErrorCode::Timeout, IsolationStage::Wait, "reap failed")
                    }),
                    unreaped,
                    rescans: (0..fail.rescans).map(|_| LaunchTag::fresh()).collect(),
                }));
            }
            let (stdout, _w1) = std::io::pipe().unwrap();
            let (stderr, _w2) = std::io::pipe().unwrap();
            // `Pipe` のときは書き込み側を返す(読み取り側は偽の子が持たないため、試験は書き込みの成否を使わない)。
            let stdin = match input.stdin {
                LaunchStdinMode::Pipe => Some(std::io::pipe().unwrap().1),
                LaunchStdinMode::Null => None,
            };
            let child = if self.child_without_pidfd {
                ContainerChild::from_pid_for_test(2_000_002)
            } else {
                live_child()
            };
            self.last_pid.store(child.pid(), Ordering::SeqCst);
            Ok(Spawned {
                child,
                stdout,
                stderr,
                stdin,
                listener: None,
                mount_identities: None,
                root_identity: self.give_root_identity,
                pty_master: self.give_pty_master.then(|| {
                    crate::exec::open_host_pty_for_test(crate::exec::WindowSize::new(0, 0))
                        .expect("host pty")
                        .0
                }),
                init_report: None,
            })
        }

        fn ensure_no_process_in_recorded(
            &self,
            id: &ContainerId,
            placement: &CgroupPlacement,
            _deadline: Instant,
        ) -> Result<RecordedCgroupOutcome, ErrorCode> {
            push(&self.events, "ensure-recorded");
            self.recorded_calls
                .lock()
                .unwrap()
                .push((id.clone(), placement.clone()));
            self.recorded_script
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(RecordedCgroupOutcome::AlreadyAbsent))
        }

        fn rescan(&self, _tag: &LaunchTag, _reap_timeout: Duration) -> Rescan {
            push(&self.events, "rescan");
            self.rescan_results
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_default()
        }
    }

    fn launcher(
        ops: FakeOps,
        privilege: IsolationPrivilege,
        join: Option<JoinSource>,
    ) -> ProductionLauncher {
        launcher_with(ops, privilege, None, join)
    }

    fn launcher_with(
        ops: FakeOps,
        privilege: IsolationPrivilege,
        subordinate: Option<SubordinateIds>,
        join: Option<JoinSource>,
    ) -> ProductionLauncher {
        ProductionLauncher {
            inner: Inner::new(
                Box::new(ops),
                privilege,
                subordinate,
                Arc::new(NullSink),
                join,
            ),
        }
    }

    /// bundle ディレクトリを作って `LaunchSpec` を直接組み立てる(`start` は cgroup 要件ありの config を
    /// 先に拒否するため、要件の有無を試験で選べるよう `LaunchSpec::new` を使う)。
    fn spec_for(name: &str, linux_extra: serde_json::Value) -> LaunchSpec {
        spec_with_mounts(name, linux_extra, serde_json::json!([]))
    }

    /// `spec_for` に `mounts[]` を足したもの。bind の集合は `start` と同じく `config.mounts()` から作る。
    fn spec_with_mounts(
        name: &str,
        linux_extra: serde_json::Value,
        mounts: serde_json::Value,
    ) -> LaunchSpec {
        spec_with_process(
            name,
            linux_extra,
            mounts,
            &["/bin/echo", "hi"],
            &["PATH=/bin"],
        )
    }

    /// `spec_with_mounts` の `process.args` / `process.env` を選べる版。
    fn spec_with_process(
        name: &str,
        linux_extra: serde_json::Value,
        mounts: serde_json::Value,
        args: &[&str],
        env: &[&str],
    ) -> LaunchSpec {
        spec_with_process_user(name, linux_extra, mounts, args, env, (0, 0))
    }

    /// `process.user` が `user`(uid, gid)の `LaunchSpec`。権限モデルの拒否と user 写像の照合の順序を
    /// 確かめるため(#2397・SEC-5)。
    fn spec_with_user(name: &str, user: (u32, u32)) -> LaunchSpec {
        spec_with_process_user(
            name,
            serde_json::json!({}),
            serde_json::json!([]),
            &["/bin/echo", "hi"],
            &["PATH=/bin"],
            user,
        )
    }

    /// 最も内側の組み立て。config の `process.user` と `LaunchSpec` の user を同じ値にそろえる。
    fn spec_with_process_user(
        name: &str,
        linux_extra: serde_json::Value,
        mounts: serde_json::Value,
        args: &[&str],
        env: &[&str],
        user: (u32, u32),
    ) -> LaunchSpec {
        spec_with_root_readonly(name, false, linux_extra, mounts, args, env, user)
    }

    /// `root.readonly` を選べる組み立て。`start` は `root.readonly=true` を受けるため、
    /// `start` を通しても同じ spec になる。Landlock のルールが読み取り専用 root でどうなるかの単体照合に使う。
    fn spec_with_root_readonly(
        name: &str,
        root_readonly: bool,
        linux_extra: serde_json::Value,
        mounts: serde_json::Value,
        args: &[&str],
        env: &[&str],
        user: (u32, u32),
    ) -> LaunchSpec {
        use super::super::cgroup_requirement::CgroupRequirement;
        use super::super::launch::RootfsDir;
        use crate::traits::ContainerId;
        // pid だけの名前を先に消さず、排他作成の `ScratchDir` の子を使う。fd で pin した後は関数の終わりで消える
        // （REPAIR-12）。
        let (_scratch, dir) =
            crate::test_support::scratch_child(&format!("fandhe-launcher-{name}"), "d");
        std::fs::create_dir_all(dir.join("rootfs")).unwrap();
        let mut linux = serde_json::json!({"namespaces": [
            {"type": "pid"}, {"type": "mount"}, {"type": "user"}, {"type": "uts"}, {"type": "ipc"}
        ]});
        if let (Some(l), Some(e)) = (linux.as_object_mut(), linux_extra.as_object()) {
            for (k, v) in e {
                l.insert(k.clone(), v.clone());
            }
        }
        let cfg = serde_json::json!({
            "ociVersion": "1.2.0",
            "root": {"path": "rootfs", "readonly": root_readonly},
            "hostname": "box",
            "process": {"user": {"uid": user.0, "gid": user.1}, "args": ["/bin/echo", "hi"],
                        "env": ["PATH=/bin"], "cwd": "/"},
            "mounts": mounts,
            "linux": linux
        });
        let config = parse_config_bytes(&serde_json::to_vec(&cfg).unwrap()).unwrap();
        let rootfs = dir.join("rootfs");
        let rootfs_dir = RootfsDir::pin(&dir, &rootfs).expect("pin");
        let namespaces = config.namespaces().iter().map(|n| n.kind()).collect();
        // start と同じく、既定の起動（単一写像）の供給で暗黙の項目を受けてから bind の集合を作る（#4717）。
        let accepted = super::super::implicit_mounts::check_implicit_mounts(
            config.mounts(),
            Some(super::super::ImplicitSupply::for_launch(
                &LaunchOptions::try_default().expect("default options"),
                false,
            )),
        )
        .expect("accepted implicit mounts");
        let binds = super::super::bind_mounts::BindMountSet::from_mounts_accepting(
            config.mounts(),
            &accepted,
        )
        .expect("valid binds");
        LaunchSpec::new(
            rootfs,
            rootfs_dir,
            args.iter().map(|a| (*a).to_owned()).collect(),
            env.iter().map(|e| (*e).to_owned()).collect(),
            Some("box".to_owned()),
            namespaces,
            CgroupRequirement::of_config(&config),
            Arc::new(config),
            ContainerId::new(name).unwrap(),
            binds,
            super::super::working_dir::ContainerWorkingDir::root(),
            user,
        )
    }

    /// OCI-1: `entrypoint_of` は名前だけの `args[0]` を `PATH` 探索の対象にし、絶対パスはそのまま、
    /// `PATH` が無い名前と `..` を含む相対パスは `InvalidArgument` で拒否し、`/` を含む相対パスは cwd 起点の
    /// 解決の対象にする。
    #[test]
    fn oci1_entrypoint_of_bare_name_search_and_rejections() {
        let ok = |args: &[&str], env: &[&str]| {
            let spec = spec_with_process(
                "ep",
                serde_json::json!({}),
                serde_json::json!([]),
                args,
                env,
            );
            entrypoint_of(&spec, spec.env())
        };
        let e = ok(
            &["docker-entrypoint.sh", "redis-server"],
            &["PATH=/usr/local/bin:/bin"],
        )
        .expect("bare name with PATH");
        assert_eq!(e.path(), std::path::Path::new("docker-entrypoint.sh"));
        let e = ok(&["/bin/sh"], &[]).expect("absolute path");
        assert_eq!(e.path(), std::path::Path::new("/bin/sh"));
        let e = ok(&["bin/app", "x"], &[]).expect("relative path with slash");
        assert_eq!(e.path(), std::path::Path::new("bin/app"));
        let e = ok(&["./entrypoint.sh"], &[]).expect("dot-relative path");
        assert_eq!(e.path(), std::path::Path::new("./entrypoint.sh"));
        for (args, env) in [
            (&["docker-entrypoint.sh"][..], &["HOME=/"][..]),
            (&["../x"][..], &["PATH=/bin"][..]),
            (&["a/../x"][..], &[][..]),
            (&["bin/"][..], &[][..]),
        ] {
            let err = ok(args, env).expect_err("rejected");
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{args:?}");
        }
    }

    /// OCI-1・SEC-5: 単一 ID 写像は 0/0 だけを許し、範囲写像は uid・gid の両方が写像内の場合だけ許す(境界値を具体値で確認)。
    #[test]
    fn oci1_check_user_mapped_boundaries() {
        use crate::exec::IdMapping;
        use crate::rootless::IdMapSet;
        let map = |host| {
            IdMapSet::new(vec![
                IdMapping {
                    container_id: 0,
                    host_id: 1000,
                    count: 1,
                },
                IdMapping {
                    container_id: 1,
                    host_id: host,
                    count: 65535,
                },
            ])
            .unwrap()
        };
        let (uid_map, gid_map) = (map(100_000), map(200_000));
        let single = IsolationPrivilege::RootlessSingleId;
        let sub = IsolationPrivilege::RootlessSubordinateIds;
        let r = Some((&uid_map, &gid_map));
        assert!(check_user_mapped(single, None, (0, 0)).is_ok());
        for ids in [(1000, 1000), (0, 1), (1, 0)] {
            let e = check_user_mapped(single, None, ids).unwrap_err();
            assert_eq!(e.code(), ErrorCode::FailedPrecondition, "{ids:?}");
            assert_eq!(
                e.message(),
                "process.user is not mapped in the user namespace (SEC-5)"
            );
        }
        for ok in [(0, 0), (1, 1), (1000, 1000), (65535, 65535)] {
            assert!(check_user_mapped(sub, r, ok).is_ok(), "{ok:?}");
        }
        for bad in [(65536, 1), (1, 65536), (65536, 65536), (u32::MAX, 0)] {
            assert!(check_user_mapped(sub, r, bad).is_err(), "{bad:?}");
        }
    }

    /// OCI-1・SEC-5・CORE-6（#2667）: 補助グループは範囲写像で全件が gid 写像内なら許し、1 件でも外れれば拒否する。
    /// 単一 ID 写像では非空を固定文言で拒否し、空は常に許す。
    #[test]
    fn oci1_check_additional_gids_mapped_boundaries() {
        use crate::exec::IdMapping;
        use crate::rootless::IdMapSet;
        let gid_map = IdMapSet::new(vec![
            IdMapping {
                container_id: 0,
                host_id: 1000,
                count: 1,
            },
            IdMapping {
                container_id: 1,
                host_id: 200_000,
                count: 65535,
            },
        ])
        .unwrap();
        let single = IsolationPrivilege::RootlessSingleId;
        let sub = IsolationPrivilege::RootlessSubordinateIds;
        assert!(check_additional_gids_mapped(single, None, &[]).is_ok());
        assert!(check_additional_gids_mapped(sub, Some(&gid_map), &[]).is_ok());
        assert!(check_additional_gids_mapped(sub, Some(&gid_map), &[0, 1, 65535]).is_ok());
        for bad in [&[65536][..], &[1, 65536], &[u32::MAX]] {
            let e = check_additional_gids_mapped(sub, Some(&gid_map), bad).unwrap_err();
            assert_eq!(e.code(), ErrorCode::FailedPrecondition, "{bad:?}");
            assert_eq!(
                e.message(),
                "process.user.additionalGids is not mapped in the user namespace (SEC-5)"
            );
        }
        for gids in [&[0][..], &[5, 6]] {
            let e = check_additional_gids_mapped(single, None, gids).unwrap_err();
            assert_eq!(e.code(), ErrorCode::FailedPrecondition, "{gids:?}");
            assert_eq!(
                e.message(),
                "process.user.additionalGids requires a subordinate id mapping (SEC-5)"
            );
        }
    }

    fn events() -> Arc<Mutex<Vec<String>>> {
        Arc::new(Mutex::new(Vec::new()))
    }

    fn rootless() -> IsolationPrivilege {
        IsolationPrivilege::RootlessSingleId
    }

    /// SUP-8(#511): `--init` の指定だけがステージ列を自前の最小 init にする(既定は exec する PID 1 のまま)。
    #[test]
    fn sup8_511_init_option_reaches_the_pipeline() {
        for init in [false, true] {
            let spec = spec_for("init", serde_json::json!({}));
            let ev = events();
            let mut l = launcher(FakeOps::new(&ev), rootless(), None);
            l.inner.launch_options =
                Some(options_with(&[], true, &[], LaunchIpcMode::Private).with_init(init));
            let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
            p.terminate(Duration::from_secs(5)).expect("terminate");
            let log = ev.lock().unwrap().clone();
            let spawn = log.iter().find(|e| e.starts_with("spawn ")).expect("spawn");
            assert!(spawn.contains(&format!("init_process: {init}")), "{spawn}");
        }
    }

    /// CORE-5・SEC-1: 順序は 単一スレッド確認 → Landlock → spawn で、ステージ列に Landlock の ruleset が必ず入る。
    #[test]
    fn core5_landlock_ruleset_is_always_in_the_pipeline_and_ordered() {
        let spec = spec_for("order", serde_json::json!({}));
        let ev = events();
        let ops = FakeOps::new(&ev);
        let pid_of = Arc::clone(&ops.last_pid);
        let l = launcher(ops, rootless(), None);
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        assert_eq!(p.pid().get(), pid_of.load(Ordering::SeqCst));
        p.terminate(Duration::from_secs(5)).expect("terminate");
        let log = ev.lock().unwrap().clone();
        assert_eq!(log.len(), 5, "{log:?}");
        assert_eq!(&log[..3], ["threads", "landlock", "root_identity"]);
        assert_eq!(log[4], "evidence ready");
        assert!(log[3].starts_with("spawn StagePipeline"), "{}", log[3]);
        assert!(log[3].contains(r#"landlock: "ruleset""#), "{}", log[3]);
        assert!(!log[3].contains("custom_hook"), "{}", log[3]);
    }

    /// SEC-1・CORE-5: Landlock を欠くステージ列では制限適用の証跡がそろわず(exec に進めない)、launcher の
    /// 列(上の試験)ではそろう。証跡は `run_then` だけが作り、launcher は作る手段を増やさない。
    #[test]
    fn sec1_pipeline_without_landlock_never_yields_launch_ready() {
        let evidence = StagePipeline::new().run_then(|_, _, ev| {
            Ok(ev
                .map(|_| "ready".to_owned())
                .unwrap_or_else(|e| format!("missing {:?}", e.missing())))
        });
        assert_eq!(evidence.unwrap(), "missing [Landlock]");
    }

    /// CORE-5: ABI 6 未満は `FailedPrecondition` で起動を拒否し、spawn を呼ばない(縮退しない)。
    #[test]
    fn core5_abi_too_old_refuses_without_spawning() {
        let spec = spec_for("abi", serde_json::json!({}));
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.abi = Some(5);
        let l = launcher(ops, rootless(), None);
        let err = l
            .launch(&spec, Duration::from_secs(1))
            .err()
            .expect("refused");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "container launch failed in the landlock stage"
        );
        assert!(
            !ev.lock().unwrap().iter().any(|e| e.starts_with("spawn")),
            "must not spawn"
        );
    }

    /// SUP-6・CORE-5(#2007): 成功した launch は、適用する ruleset と同じ内容の分離の記録を返し、記録の作成は fork より前。
    #[test]
    fn sup6_launch_isolation_is_recorded_from_the_same_ruleset() {
        use crate::launch_isolation::{RecordedTarget, RootIdentity};
        let spec = spec_for("iso-record", serde_json::json!({}));
        let ev = events();
        let l = launcher(FakeOps::new(&ev), rootless(), None);
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        let record = p.launch_isolation().expect("record").clone();
        let want_root = RootIdentity::of_dir_fd(spec.rootfs_dir().as_fd()).expect("fstat");
        assert_eq!(record.root(), want_root);
        let ruleset =
            crate::exec::ruleset_from_detection(crate::landlock::evaluate_abi(6), spec.config())
                .expect("ruleset");
        let expected = crate::launch_isolation::LaunchIsolationRecord::new(want_root, &ruleset)
            .expect("expected record");
        // 監査の網羅の評価結果(#2027)は同じ観測値から導かれる値を添える。
        let coverage = crate::audit_log::assess(
            &crate::audit_log::KernelAuditProbe::all_clear(),
            expected.landlock().audit(),
        );
        let expected = expected
            .with_audit_coverage(crate::audit_log::AuditCoveragePolicy::BestEffort, coverage)
            .with_id_mapping(
                recorded_id_mapping(rootless(), None, FAKE_EUID, FAKE_EGID).expect("id mapping"),
            )
            .with_capabilities(crate::capabilities::ContainerCapabilities::oci_default())
            .with_root_readonly(false);
        assert!(
            record == expected,
            "record must come from the applied ruleset"
        );
        let targets: Vec<&str> = record
            .landlock()
            .rules()
            .iter()
            .map(|r| r.target().as_str())
            .collect();
        assert_eq!(record.root_readonly(), Some(false));
        assert_eq!(targets.first().copied(), Some("/"));
        assert!(matches!(
            record.landlock().rules().first().map(|r| r.target()),
            Some(RecordedTarget::Root)
        ));
        let events = ev.lock().unwrap().clone();
        let pos = |name: &str| events.iter().position(|e| e.starts_with(name)).expect(name);
        assert!(pos("landlock") < pos("root_identity"));
        assert!(pos("root_identity") < pos("spawn"));
        p.terminate(Duration::from_secs(5)).expect("terminate");
    }

    /// SUP-6・CORE-5(#2829): `root.readonly=true` の start では分離の記録の `root_readonly` が `Some(true)`、
    /// 既定（書き込み可能）では `Some(false)` になる。
    #[test]
    fn sup6_core5_2829_readonly_root_is_recorded() {
        for (ro, want) in [(true, Some(true)), (false, Some(false))] {
            let spec = spec_with_root_readonly(
                "iso-record-ro",
                ro,
                serde_json::json!({}),
                serde_json::json!([]),
                &["/bin/echo", "hi"],
                &["PATH=/bin"],
                (0, 0),
            );
            let l = launcher(FakeOps::new(&events()), rootless(), None);
            let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
            assert_eq!(p.launch_isolation().expect("record").root_readonly(), want);
            p.terminate(Duration::from_secs(5)).expect("terminate");
        }
    }

    /// SUP-6・OCI-4: bind mount の分も同じ ruleset から記録に入る。
    #[test]
    fn oci4_sup6_launch_isolation_includes_bind_mounts() {
        use crate::launch_isolation::RecordedTarget;
        let spec = spec_with_mounts("iso-binds", serde_json::json!({}), bind_mounts_json());
        let ev = events();
        let l = launcher(FakeOps::new(&ev), rootless(), None);
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        let record = p.launch_isolation().expect("record");
        let mounts: Vec<(String, usize)> = record
            .landlock()
            .rules()
            .iter()
            .filter_map(|r| match r.target() {
                RecordedTarget::Mount { destination, index } => {
                    Some((destination.as_str().to_owned(), *index))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            mounts,
            vec![("/data".to_owned(), 0), ("/cache".to_owned(), 1)]
        );
        p.terminate(Duration::from_secs(5)).expect("terminate");
    }

    /// CORE-5・OCI-4(#1917): `ro` の bind は、launcher が `spec.bind_mounts()` を Landlock のルール生成へ渡すため、
    /// 書き込み可能な root でも fork 前に拒否されず、記録に `/data` の Mount 由来のルールが入る。
    #[test]
    fn core5_1917_launch_accepts_readonly_bind_under_writable_root() {
        use crate::launch_isolation::RecordedTarget;
        let mounts = serde_json::json!([
            {"destination": "/data", "type": "bind", "source": "/srv/data", "options": ["bind", "ro"]}
        ]);
        let spec = spec_with_mounts("ro-bind", serde_json::json!({}), mounts);
        let ev = events();
        let l = launcher(FakeOps::new(&ev), rootless(), None);
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        let record = p.launch_isolation().expect("record");
        let mounts: Vec<(String, usize)> = record
            .landlock()
            .rules()
            .iter()
            .filter_map(|r| match r.target() {
                RecordedTarget::Mount { destination, index } => {
                    Some((destination.as_str().to_owned(), *index))
                }
                _ => None,
            })
            .collect();
        assert_eq!(mounts, vec![("/data".to_owned(), 0)]);
        p.terminate(Duration::from_secs(5)).expect("terminate");
    }

    /// SEC-1・SUP-6(#2007): 記録を作れない(rootfs を fstat できない)なら fork せずに `Internal` で拒否する。
    #[test]
    fn sec1_launch_isolation_failure_refuses_before_fork() {
        let spec = spec_for("iso-fail", serde_json::json!({}));
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.fail_root_identity = true;
        let l = launcher(ops, rootless(), None);
        let err = l
            .launch(&spec, Duration::from_secs(1))
            .err()
            .expect("refused");
        assert_eq!(err.code(), ErrorCode::Internal);
        assert_eq!(
            err.message(),
            "container launch failed in the validate stage"
        );
        assert!(
            !ev.lock().unwrap().iter().any(|e| e.starts_with("spawn")),
            "must not spawn"
        );
        assert!(!l.last_launch_may_have_left_process());
    }

    /// 縮退した環境を模す観測値(`kill_process` が `actions_logged` に無い)。ABI 6 の Landlock と合わせて 2 層とも縮退する。
    fn degraded_probe() -> crate::audit_log::KernelAuditProbe {
        let mut p = crate::audit_log::KernelAuditProbe::all_clear();
        p.actions_logged = Some("kill_thread trap errno".to_owned());
        p
    }

    fn audit_launcher(
        ops: FakeOps,
        policy: crate::audit_log::AuditCoveragePolicy,
        sink: Arc<crate::audit_log::mount::tests::VecSink>,
    ) -> ProductionLauncher {
        let mut inner = Inner::new(Box::new(ops), rootless(), None, sink, None);
        inner.audit_policy = policy;
        ProductionLauncher { inner }
    }

    const DEGRADED_LINE: &str = r#"{"component":"core.audit","operation":"audit_coverage","outcome":"degraded","seccomp_kill":"seccomp_kill_not_logged","landlock":"landlock_audit_abi_too_old"}"#;

    /// SEC-4・#2027: 既定のモード(BestEffort)では、縮退していても警告して起動を続け、縮退を分離の記録と監査記録に残す。
    #[test]
    fn sec4_2027_best_effort_degraded_launches_with_warning() {
        use crate::audit_log::{
            AuditCoveragePolicy, AuditLayer, DegradeReason, KernelAuditLayerStatus,
        };
        let spec = spec_for("cov-best", serde_json::json!({}));
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.probe = degraded_probe();
        let warnings = Arc::clone(&ops.warnings);
        let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(false));
        let l = audit_launcher(ops, AuditCoveragePolicy::BestEffort, Arc::clone(&sink));
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launched");
        let record = p.launch_isolation().expect("record").clone();
        match record.audit_coverage() {
            crate::launch_isolation::RecordedAuditCoverage::Evaluated { policy, coverage } => {
                assert_eq!(policy, AuditCoveragePolicy::BestEffort);
                assert_eq!(
                    coverage.seccomp_kill(),
                    KernelAuditLayerStatus::Degraded(DegradeReason::SeccompKillNotLogged)
                );
                assert_eq!(
                    coverage.landlock(),
                    KernelAuditLayerStatus::Degraded(DegradeReason::LandlockAuditAbiTooOld)
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        let events = ev.lock().unwrap();
        assert_eq!(events.iter().filter(|e| e.starts_with("spawn")).count(), 1);
        assert_eq!(*warnings.lock().unwrap(), vec![DEGRADED_LINE.to_owned()]);
        // 記録に成功した縮退では記録失敗を載せない(#2468)。
        assert_eq!(
            record.audit_coverage_record(),
            crate::launch_isolation::AuditCoverageRecordOutcome::NotFailed
        );
        let recs = sink.records.lock().unwrap();
        let cov: Vec<_> = recs
            .iter()
            .filter(|r| r.layer() == AuditLayer::AuditCoverage)
            .collect();
        assert_eq!(cov.len(), 1);
        let (s, ll) = cov[0].coverage_reasons().expect("reasons");
        assert_eq!(s.map(|r| r.as_str()), Some("seccomp_kill_not_logged"));
        assert_eq!(ll.map(|r| r.as_str()), Some("landlock_audit_abi_too_old"));
    }

    /// SEC-4・#2027: 厳格モードでは縮退を fork の前に `FailedPrecondition` で拒否し、記録も警告も出さない。
    /// 対照として、全項目が揃っていれば厳格モードでも起動できる。
    #[test]
    fn sec4_2027_strict_degraded_refuses_before_fork() {
        use crate::audit_log::AuditCoveragePolicy;
        let spec = spec_for("cov-strict", serde_json::json!({}));
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.probe = degraded_probe();
        let warnings = Arc::clone(&ops.warnings);
        let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(false));
        let l = audit_launcher(ops, AuditCoveragePolicy::Strict, Arc::clone(&sink));
        let err = l
            .launch(&spec, Duration::from_secs(1))
            .err()
            .expect("refused");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "audit coverage is degraded and the strict audit policy refuses to start"
        );
        assert!(!ev.lock().unwrap().iter().any(|e| e.starts_with("spawn")));
        assert!(sink.records.lock().unwrap().is_empty());
        assert!(warnings.lock().unwrap().is_empty());
        assert!(!l.last_launch_may_have_left_process());

        // 対照: ABI 7 と否定する証拠の無い観測値なら、厳格モードでも起動し、縮退の記録は出ない。
        let spec = spec_for("cov-strict-ok", serde_json::json!({}));
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.abi = Some(7);
        let warnings = Arc::clone(&ops.warnings);
        let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(false));
        let l = audit_launcher(ops, AuditCoveragePolicy::Strict, Arc::clone(&sink));
        l.launch(&spec, Duration::from_secs(1)).expect("launched");
        assert!(sink.records.lock().unwrap().is_empty());
        assert!(warnings.lock().unwrap().is_empty());
    }

    /// SEC-4・#2027: 既定のモードでは、縮退の監査記録を書けなくても起動の可否を変えず、固定語彙の診断行だけを出す。
    #[test]
    fn sec4_2027_best_effort_record_failure_still_launches() {
        let spec = spec_for("cov-sinkfail", serde_json::json!({}));
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.probe = degraded_probe();
        let warnings = Arc::clone(&ops.warnings);
        let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(true));
        let l = audit_launcher(ops, crate::audit_log::AuditCoveragePolicy::BestEffort, sink);
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launched");
        assert_eq!(
            *warnings.lock().unwrap(),
            vec![
                DEGRADED_LINE.to_owned(),
                AUDIT_COVERAGE_RECORD_FAILED_LINE.to_owned()
            ]
        );
        // SEC-4・REPAIR-4(#2468): 記録できなかった事実が評価値にも載る(supervisor が出し直す元)。
        assert_eq!(
            p.launch_isolation().unwrap().audit_coverage_record(),
            crate::launch_isolation::AuditCoverageRecordOutcome::Failed
        );
    }

    /// 期限まで眠ってから `Timeout` を返す遅い sink。`record`(期限を知らない経路)は期限と無関係に長く眠る。
    struct SlowSink {
        record_calls: AtomicUsize,
    }

    impl AuditSink for SlowSink {
        fn record(&self, _record: &AuditRecord) -> Result<(), TraitError> {
            self.record_calls.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_secs(5));
            Ok(())
        }

        fn record_until(&self, _record: &AuditRecord, deadline: Instant) -> Result<(), TraitError> {
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
            Err(TraitError::new(ErrorCode::Timeout, "slow sink timed out"))
        }
    }

    /// SEC-4・REPAIR-5: 上限のない `Duration::MAX` を渡しても期限の算出で panic せず、上限で丸めた期限で起動が完了する。
    #[test]
    fn sec4_repair5_launch_with_max_timeout_does_not_panic() {
        let spec = spec_for("cov-maxtimeout", serde_json::json!({}));
        let ev = events();
        let sink = Arc::new(crate::audit_log::mount::tests::VecSink::new(false));
        let l = audit_launcher(
            FakeOps::new(&ev),
            crate::audit_log::AuditCoveragePolicy::BestEffort,
            sink,
        );
        let p = l.launch(&spec, Duration::MAX).expect("launched");
        p.terminate(Duration::from_secs(5)).expect("terminate");
        assert_eq!(
            ev.lock()
                .unwrap()
                .iter()
                .filter(|e| e.starts_with("spawn"))
                .count(),
            1
        );
    }

    /// SEC-4・REPAIR-5: 縮退の監査配送が遅くても、launch 全体が引数 timeout の近傍内に `Timeout` で返り、
    /// 配送の待ちが入口の期限の外へ出ず、子(spawn)も作られない。
    #[test]
    fn sec4_repair5_slow_audit_delivery_stays_within_launch_timeout() {
        let spec = spec_for("cov-slow", serde_json::json!({}));
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.probe = degraded_probe();
        let sink = Arc::new(SlowSink {
            record_calls: AtomicUsize::new(0),
        });
        let mut inner = Inner::new(
            Box::new(ops),
            rootless(),
            None,
            Arc::clone(&sink) as _,
            None,
        );
        inner.audit_policy = crate::audit_log::AuditCoveragePolicy::BestEffort;
        let l = ProductionLauncher { inner };
        let started = Instant::now();
        let err = l
            .launch(&spec, Duration::from_millis(300))
            .err()
            .expect("timed out");
        let elapsed = started.elapsed();
        assert_eq!(err.code(), ErrorCode::Timeout);
        assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
        assert_eq!(sink.record_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            ev.lock()
                .unwrap()
                .iter()
                .filter(|e| e.starts_with("spawn"))
                .count(),
            0
        );
    }

    /// CORE-3: cgroup 要件ありで参加の源が無ければ、スレッド確認・Landlock・fork より前に拒否する。
    #[test]
    fn core3_cgroup_requirement_without_join_source_refuses_before_anything() {
        let spec = spec_for("cgroup", serde_json::json!({"resources": {}}));
        assert!(spec.cgroup_requirement().is_required());
        let ev = events();
        let l = launcher(FakeOps::new(&ev), rootless(), None);
        let err = l
            .launch(&spec, Duration::from_secs(1))
            .err()
            .expect("refused");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "the config requires a cgroup (linux.resources) but no cgroup join was provided; refusing to launch without limits"
        );
        assert!(
            ev.lock().unwrap().is_empty(),
            "nothing must run before the refusal"
        );
    }

    fn dummy_join_source() -> JoinSource {
        Box::new(|| {
            let fd = std::fs::File::open("/").unwrap();
            Ok(CgroupJoin::from_dir_for_test(
                crate::cgroups::CgroupName::new(&crate::traits::ContainerId::new("c").unwrap())
                    .unwrap(),
                std::os::fd::OwnedFd::from(fd),
            ))
        })
    }

    /// #2019・CORE-3・SEC-1: cgroup 連鎖で書いた `linux.resources` と config の値が食い違えば(書いていない場合・
    /// 値が違う場合・config に無いのに書いた場合)、スレッド確認・Landlock・fork より前に拒否する。一致すれば進む。
    #[test]
    fn core3_applied_resource_limits_must_match_config_before_anything() {
        let resources = serde_json::json!({"resources": {"memory": {"limit": 67108864}}});
        let spec = spec_for("applied-res", resources.clone());
        let other = spec_for(
            "applied-res-other",
            serde_json::json!({"resources": {"memory": {"limit": 134217728}}}),
        );
        let plain = spec_for("applied-res-plain", serde_json::json!({}));
        let applied = |s: &LaunchSpec| s.config().linux_resources().cloned();
        for (label, spec, applied_value) in [
            ("not applied", &spec, None),
            ("different value", &spec, applied(&other)),
            ("applied but not in config", &plain, applied(&spec)),
        ] {
            let ev = events();
            let mut l = launcher(FakeOps::new(&ev), rootless(), Some(dummy_join_source()));
            l.inner.applied_resources = applied_value;
            let err = l
                .launch(spec, Duration::from_secs(1))
                .err()
                .unwrap_or_else(|| panic!("{label}: must be refused"));
            assert_eq!(err.code(), ErrorCode::FailedPrecondition, "{label}");
            assert_eq!(
                err.message(),
                "the cgroup limits applied before start do not match config.json",
                "{label}"
            );
            assert!(ev.lock().unwrap().is_empty(), "{label}: nothing may run");
        }
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.run_stages = false;
        let mut l = launcher(ops, rootless(), Some(dummy_join_source()));
        l.inner.applied_resources = applied(&spec);
        l.launch(&spec, Duration::from_secs(1))
            .expect("matching limits launch")
            .terminate(Duration::from_secs(5))
            .expect("terminate");
    }

    /// CORE-3: 参加の源は launch のたびに 1 回呼ばれ(restart で再利用できる)、ステージ列へ登録される。
    #[test]
    fn core3_join_source_is_called_once_per_launch() {
        let spec = spec_for("join", serde_json::json!({}));
        let ev = events();
        let calls = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        let source: JoinSource = Box::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
            let fd = std::fs::File::open("/").unwrap();
            Ok(CgroupJoin::from_dir_for_test(
                crate::cgroups::CgroupName::new(&crate::traits::ContainerId::new("c").unwrap())
                    .unwrap(),
                std::os::fd::OwnedFd::from(fd),
            ))
        });
        let mut ops = FakeOps::new(&ev);
        ops.run_stages = false;
        let l = launcher(ops, rootless(), Some(source));
        l.launch(&spec, Duration::from_secs(1))
            .expect("first")
            .terminate(Duration::from_secs(5))
            .expect("terminate first");
        l.launch(&spec, Duration::from_secs(1))
            .expect("second")
            .terminate(Duration::from_secs(5))
            .expect("terminate second");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let log = ev.lock().unwrap().clone();
        let spawns: Vec<_> = log.iter().filter(|e| e.starts_with("spawn")).collect();
        assert_eq!(spawns.len(), 2);
        for s in spawns {
            assert!(s.contains("cgroup_join: true"), "{s}");
        }
    }

    /// CORE-1: 複数スレッドの呼び出しは副作用なしで `FailedPrecondition`(Landlock も spawn も呼ばない)。
    #[test]
    fn core1_multithreaded_caller_is_refused_without_side_effects() {
        let spec = spec_for("threads", serde_json::json!({}));
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.single_threaded = false;
        let l = launcher(ops, rootless(), None);
        let err = l
            .launch(&spec, Duration::from_secs(1))
            .err()
            .expect("refused");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(err.message(), "launch requires a single-threaded process");
        assert_eq!(ev.lock().unwrap().as_slice(), ["threads"]);
    }

    /// SEC-5・CORE-6(#4709): `RootfulHostRoot` は方針による恒久拒否で `PermissionDenied`。何も呼ばずに拒否する。
    #[test]
    fn sec5_rootful_privilege_model_is_refused_before_fork() {
        let spec = spec_for("priv", serde_json::json!({}));
        let ev = events();
        let l = launcher(FakeOps::new(&ev), IsolationPrivilege::RootfulHostRoot, None);
        let err = l
            .launch(&spec, Duration::from_secs(1))
            .err()
            .expect("refused");
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert_eq!(
            err.message(),
            "the rootful privilege model is permanently refused by policy (SEC-5)"
        );
        assert!(ev.lock().unwrap().is_empty());
    }

    /// SEC-5・CORE-6(#2397): `RootfulHostRoot` の拒否(`PermissionDenied`)は `process.user` の照合より先に返る。
    /// `RootfulHostRoot` は uid/gid が (0, 0) なら照合を通るため、写像の外の (1000, 1000) で順序を区別する。
    /// 対照として `RootlessSingleId` は同じ spec を user 照合で拒否する(選んだ uid が実際に照合で落ちる証拠)。
    #[test]
    fn sec5_core6_rootful_refusal_precedes_user_mapping_check() {
        let spec = spec_with_user("priv-user", (1000, 1000));

        let ev = events();
        let l = launcher(FakeOps::new(&ev), IsolationPrivilege::RootfulHostRoot, None);
        let err = l
            .launch(&spec, Duration::from_secs(1))
            .err()
            .expect("refused");
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert_eq!(
            err.message(),
            "the rootful privilege model is permanently refused by policy (SEC-5)"
        );
        assert_ne!(
            err.message(),
            "process.user is not mapped in the user namespace (SEC-5)"
        );
        assert!(ev.lock().unwrap().is_empty());

        let ev = events();
        let l = launcher(
            FakeOps::new(&ev),
            IsolationPrivilege::RootlessSingleId,
            None,
        );
        let err = l
            .launch(&spec, Duration::from_secs(1))
            .err()
            .expect("refused");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "process.user is not mapped in the user namespace (SEC-5)"
        );
        assert!(ev.lock().unwrap().is_empty());
    }

    /// CORE-6・SEC-5(#2009): 写像の無い `RootlessSubordinateIds` は(構築を迂回しても)何も呼ばずに拒否する。
    #[test]
    fn core6_subordinate_privilege_without_mapping_is_refused_before_fork() {
        let spec = spec_for("priv-sub", serde_json::json!({}));
        let ev = events();
        let l = launcher(
            FakeOps::new(&ev),
            IsolationPrivilege::RootlessSubordinateIds,
            None,
        );
        let err = l
            .launch(&spec, Duration::from_secs(1))
            .err()
            .expect("refused");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "the subordinate id privilege model requires a subordinate id source"
        );
        assert!(ev.lock().unwrap().is_empty());
    }

    /// 試験用の subuid / subgid と helper(root 所有の実在ファイルで代用)の入力元を作る。
    ///
    /// 入力元のファイルは遅延して読まれるため、guard を返して試験の終わりまで保つ（#3434・REPAIR-12）。
    fn source_in(
        name: &str,
        subuid: &str,
        subgid: &str,
        helper: &str,
    ) -> (crate::scratch_root::ScratchDir, SubordinateIdSource) {
        let (scratch, dir) =
            crate::test_support::scratch_child(&format!("fandhe-subids-{name}"), "d");
        std::fs::write(dir.join("subuid"), subuid).unwrap();
        std::fs::write(dir.join("subgid"), subgid).unwrap();
        let source = SubordinateIdSource::with_paths(
            Some("tester".to_owned()),
            &dir.join("subuid"),
            &dir.join("subgid"),
            Path::new(helper),
            Path::new(helper),
            Duration::from_secs(5),
        )
        .unwrap();
        (scratch, source)
    }

    /// root 所有で祖先も root のみ書き込み可の実在の通常ファイル(`HelperPaths` の検証を通す代用)。
    /// symlink は検証が拒否するため、候補から実体のあるものを選ぶ。1 つも無ければ panic する(skip しない)。
    fn helper_stand_in() -> &'static str {
        use std::os::unix::fs::MetadataExt as _;
        [
            "/usr/bin/newuidmap",
            "/usr/bin/gnutrue",
            "/usr/bin/true",
            "/usr/bin/dash",
            "/usr/bin/bash",
            "/usr/bin/su",
            "/usr/bin/passwd",
        ]
        .into_iter()
        .find(|p| {
            std::fs::symlink_metadata(p)
                .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0)
        })
        .expect("a root-owned regular file under /usr/bin is required by this test")
    }

    /// SEC-5(#2009): ホスト ID 0 を含む範囲は、構築(副作用なし)で `PermissionDenied` になる。
    #[test]
    fn sec5_subordinate_ids_reject_host_root_range_before_fork() {
        let (_scratch, src) = source_in(
            "hostroot",
            "tester:0:65536\n",
            "tester:100000:65536\n",
            helper_stand_in(),
        );
        let err = resolve_privilege(
            IsolationPrivilege::RootlessSubordinateIds,
            Some(src),
            1000,
            1000,
        )
        .expect_err("host id 0 range is refused");
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert_eq!(
            err.message(),
            "failed to resolve the subordinate id mapping for the launcher"
        );
    }

    /// CORE-6(#2009): helper が無ければ構築が拒否し、文言にパスを含めない。
    #[test]
    fn core6_subordinate_ids_reject_missing_helper_before_fork() {
        let (_scratch, src) = source_in(
            "nohelper",
            "tester:100000:65536\n",
            "tester:100000:65536\n",
            "/nonexistent-fandhe-dir/newuidmap",
        );
        let err = resolve_privilege(
            IsolationPrivilege::RootlessSubordinateIds,
            Some(src),
            1000,
            1000,
        )
        .expect_err("missing helper is refused");
        assert_eq!(err.code(), ErrorCode::NotFound);
        assert_eq!(
            err.message(),
            "failed to resolve the subordinate id mapping for the launcher"
        );
        assert!(!err.message().contains("nonexistent"));
    }

    /// CORE-6・SEC-5(#2009): 範囲が 0 件・euid 0・入力元の欠落と取り違えは、単一 ID へ縮退せず拒否する。
    #[test]
    fn core6_subordinate_ids_reject_empty_range_root_and_mismatched_source() {
        let sub = IsolationPrivilege::RootlessSubordinateIds;
        let (_scratch, misc) = source_in(
            "misc",
            "other:100000:65536\n",
            "tester:100000:65536\n",
            helper_stand_in(),
        );
        let src = || misc.clone();
        let e = resolve_privilege(sub, Some(src()), 1000, 1000).expect_err("empty");
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        let e = resolve_privilege(sub, Some(src()), 0, 1000).expect_err("root");
        assert_eq!(e.code(), ErrorCode::PermissionDenied);
        assert_eq!(e.message(), "refusing to map the host root identity");
        let e = resolve_privilege(sub, None, 1000, 1000).expect_err("missing source");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        let e = resolve_privilege(rootless(), Some(src()), 1000, 1000).expect_err("unneeded");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert!(
            resolve_privilege(rootless(), None, 1000, 1000)
                .unwrap()
                .is_none()
        );
    }

    /// CORE-6・SEC-5(#2389): `resolve_privilege` が返す写像は `resolve_id_maps` の結果と同じ行になる(具体値)。
    #[test]
    fn core6_resolve_id_maps_matches_resolve_privilege() {
        let (_scratch, src) = source_in(
            "idmaps",
            "tester:100000:65536\n",
            "tester:200000:65536\n",
            helper_stand_in(),
        );
        let maps = src.resolve_id_maps(1000, 1001).expect("maps");
        let rows = |s: &IdMapSet| {
            s.entries()
                .iter()
                .map(|m| (m.container_id, m.host_id, m.count))
                .collect::<Vec<_>>()
        };
        assert_eq!(rows(maps.uid()), vec![(0, 1000, 1), (1, 100000, 65536)]);
        assert_eq!(rows(maps.gid()), vec![(0, 1001, 1), (1, 200000, 65536)]);
        let ids = resolve_privilege(
            IsolationPrivilege::RootlessSubordinateIds,
            Some(src),
            1000,
            1001,
        )
        .expect("resolved")
        .expect("some");
        assert_eq!(rows(&ids.uid), rows(maps.uid()));
        assert_eq!(rows(&ids.gid), rows(maps.gid()));
        let e = SubordinateIdSource::with_id_files(
            Some("tester".to_owned()),
            Path::new("/nonexistent-fandhe-dir/subuid"),
            Path::new("/nonexistent-fandhe-dir/subgid"),
        )
        .expect("source")
        .resolve_id_maps(0, 1000)
        .expect_err("root");
        assert_eq!(e.code(), ErrorCode::PermissionDenied);
    }

    /// CORE-6(#2009): 入力元の相対パス・不正な名前・範囲外の timeout は構築前に `InvalidArgument`。
    #[test]
    fn core6_subordinate_source_validates_inputs() {
        let abs = Path::new("/etc/subuid");
        let t = Duration::from_secs(5);
        let name = Some("tester".to_owned());
        for e in [
            SubordinateIdSource::with_paths(name.clone(), Path::new("subuid"), abs, abs, abs, t),
            SubordinateIdSource::with_paths(Some("a:b".to_owned()), abs, abs, abs, abs, t),
            SubordinateIdSource::with_paths(name.clone(), abs, abs, abs, abs, Duration::ZERO),
            SubordinateIdSource::with_paths(name, abs, abs, abs, abs, Duration::from_secs(61)),
        ] {
            assert_eq!(e.expect_err("invalid").code(), ErrorCode::InvalidArgument);
        }
    }

    /// CORE-6(#2009): 範囲写像の launch は `Unimplemented` にならず、spawn へコンテナ 0 → 自 ID・コンテナ 1 以上
    /// → subuid の範囲の具体的な写像が渡る(順序は 単一スレッド確認 → Landlock → spawn)。
    #[test]
    fn core6_subordinate_ids_launch_reaches_spawn_with_ranged_maps() {
        let (_scratch, src) = source_in(
            "launch",
            "tester:100000:65536\n",
            "tester:200000:65536\n",
            helper_stand_in(),
        );
        let ids = resolve_privilege(
            IsolationPrivilege::RootlessSubordinateIds,
            Some(src),
            1000,
            1001,
        )
        .expect("resolved")
        .expect("some");
        let spec = spec_for("subordinate-launch", serde_json::json!({}));
        let ev = events();
        let l = launcher_with(
            FakeOps::new(&ev),
            IsolationPrivilege::RootlessSubordinateIds,
            Some(ids),
            None,
        );
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        // CORE-6・REPAIR-4(#2388): 分離の記録へ、範囲写像のモデルと範囲が具体値で残る。
        let mapping = p
            .launch_isolation()
            .and_then(|r| r.id_mapping())
            .expect("id mapping record")
            .clone();
        assert_eq!(mapping.model().as_str(), "subordinate");
        let ext = |c, h, n| crate::launch_isolation::RecordedIdExtent {
            container_id: c,
            host_id: h,
            size: n,
        };
        assert_eq!(mapping.uid(), [ext(0, 1000, 1), ext(1, 100_000, 65_536)]);
        assert_eq!(mapping.gid(), [ext(0, 1001, 1), ext(1, 200_000, 65_536)]);
        p.terminate(Duration::from_secs(5)).expect("terminate");
        let log = ev.lock().unwrap().clone();
        assert_eq!(log.len(), 6, "{log:?}");
        assert_eq!(&log[..3], ["threads", "landlock", "root_identity"]);
        assert_eq!(
            log[3],
            "ids uid=[0 1000 1;1 100000 65536] gid=[0 1001 1;1 200000 65536] timeout=5s"
        );
        assert!(log[4].starts_with("spawn StagePipeline"), "{}", log[4]);
        assert_eq!(log[5], "evidence ready");
    }

    /// CORE-6・REPAIR-4(#2388): 単一 ID の launch は、実効 ID をコンテナ内 0 の 1 件へ写す記録を残す。
    #[test]
    fn core6_single_id_launch_records_one_to_one_mapping() {
        let spec = spec_for("single-record", serde_json::json!({}));
        let ev = events();
        let l = launcher(FakeOps::new(&ev), rootless(), None);
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        let mapping = p
            .launch_isolation()
            .and_then(|r| r.id_mapping())
            .expect("id mapping record")
            .clone();
        let ext = |h| crate::launch_isolation::RecordedIdExtent {
            container_id: 0,
            host_id: h,
            size: 1,
        };
        assert_eq!(mapping.model().as_str(), "single");
        assert_eq!(mapping.uid(), [ext(FAKE_EUID)]);
        assert_eq!(mapping.gid(), [ext(FAKE_EGID)]);
        p.terminate(Duration::from_secs(5)).expect("terminate");
    }

    /// SEC-5・CORE-6(#2388): ホスト root の単一 ID は記録を作れず、spawn の計画と同じ code・文言で拒否する。
    #[test]
    fn sec5_core6_single_id_record_refuses_host_root() {
        for (u, g) in [(0, 1000), (1000, 0)] {
            let e = recorded_id_mapping(IsolationPrivilege::RootlessSingleId, None, u, g)
                .expect_err("host root");
            assert_eq!(e.code(), ErrorCode::PermissionDenied);
            assert_eq!(e.message(), "refusing to map the host root identity");
        }
        // 範囲写像なのに写像が無い・rootful は記録を作らない(fail-closed)。
        for p in [
            IsolationPrivilege::RootlessSubordinateIds,
            IsolationPrivilege::RootfulHostRoot,
        ] {
            let e = recorded_id_mapping(p, None, 1000, 1000).expect_err("no record");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        }
    }

    /// REPAIR-5: launcher は `SelfBounded` を宣言する。
    #[test]
    fn repair5_launch_mode_is_self_bounded() {
        let ev = events();
        let l = launcher(FakeOps::new(&ev), rootless(), None);
        assert_eq!(l.launch_mode(), LaunchMode::SelfBounded);
    }

    fn fail(code: ErrorCode, unreaped: Unreaped, rescans: usize) -> Option<FailSpawn> {
        Some(FailSpawn {
            code,
            unreaped,
            rescans,
        })
    }

    fn launch_err(l: &ProductionLauncher, spec: &LaunchSpec) -> TraitError {
        l.launch(spec, Duration::from_secs(1))
            .err()
            .expect("launch must fail")
    }

    const CLEAN_MESSAGE: &str = "container launch failed in the spawn stage";

    /// セキュリティ規約・CORE-2: 失敗の文言は固定で、パス・errno を含めない。子が残らない失敗には接尾辞を付けず、
    /// 起動予約を保持させず、`confirm_no_process` が `Ok` になる(消滅を確かめ済み)。
    #[test]
    fn core2_clean_failure_has_no_suffix_and_is_confirmed() {
        let spec = spec_for("clean", serde_json::json!({}));
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.fail_spawn = fail(ErrorCode::PermissionDenied, Unreaped::None, 0);
        let l = launcher(ops, rootless(), None);
        let err = launch_err(&l, &spec);
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert_eq!(err.message(), CLEAN_MESSAGE);
        assert!(!l.last_launch_may_have_left_process());
        l.confirm_no_process(spec.container_id(), Duration::from_secs(1))
            .expect("clean");
    }

    /// CORE-2・REPAIR-5: 回収できなかった子がある失敗は、固定の接尾辞つきの文言で返り(`Timeout` はコードを保つ)、
    /// start へ「子が残り得る」と伝える。`confirm_no_process` は確かめられない間 `Ok` にせず、再試行できる。
    #[test]
    fn core2_unreaped_child_is_reported_and_not_confirmed() {
        let spec = spec_for("leave", serde_json::json!({}));
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.fail_spawn = fail(ErrorCode::Timeout, Unreaped::Dead, 0);
        let l = launcher(ops, rootless(), None);
        assert!(!l.last_launch_may_have_left_process());
        let err = launch_err(&l, &spec);
        assert_eq!(err.code(), ErrorCode::Timeout);
        assert_eq!(
            err.message(),
            "container launch did not complete within the timeout; removal of the launched processes could not be confirmed"
        );
        assert!(l.last_launch_may_have_left_process());
        // 確かめられない間は何度呼んでも `Ok` にならない(状態は `Pending` のまま)。
        let started = Instant::now();
        for _ in 0..2 {
            let err = l
                .confirm_no_process(spec.container_id(), Duration::from_millis(200))
                .expect_err("cannot confirm");
            assert_eq!(err.code(), ErrorCode::Internal);
            assert_eq!(
                err.message(),
                "could not confirm that no launched process remains"
            );
        }
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(l.last_launch_may_have_left_process());
    }

    /// CORE-2・REPAIR-5: 実在する子を回収できなかった失敗は、`confirm_no_process` が期限内に kill・回収して `Ok` に
    /// する。`Ok` の後は子が `/proc` に残らず、起動予約を保持させる印も戻る。
    #[test]
    fn core2_confirm_reaps_a_live_unreaped_child() {
        let spec = spec_for("reap", serde_json::json!({}));
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.fail_spawn = fail(ErrorCode::Internal, Unreaped::Live, 0);
        let l = launcher(ops, rootless(), None);
        let err = launch_err(&l, &spec);
        assert!(err.message().ends_with(UNCONFIRMED_SUFFIX), "{err:?}");
        let pid = match &l.inner.ledger().entries[0].1 {
            LaunchRecord::Pending(p) => p.children[0].pid(),
            other => panic!("unexpected record {other:?}"),
        };
        assert!(l.last_launch_may_have_left_process());
        l.confirm_no_process(spec.container_id(), Duration::from_secs(5))
            .expect("reaped");
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "the child {pid} must be reaped"
        );
        assert!(!l.last_launch_may_have_left_process());
        // 確定済み(`Clean`)なので、もう一度呼んでも `Ok`。
        l.confirm_no_process(spec.container_id(), Duration::from_secs(1))
            .expect("still clean");
    }

    /// CORE-2: 報告前の PID 1 の再探索が要る失敗は、子を回収できても探索が済むまで `Ok` にならない。探索は子の回収が
    /// 済んでから行い(回収できない間は呼ばない)、探索が未完了を返す間は `Pending` のまま、完了すれば `Ok`。
    #[test]
    fn core2_confirm_rescans_after_children_are_reaped() {
        let spec = spec_for("rescan", serde_json::json!({}));
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.fail_spawn = fail(ErrorCode::Timeout, Unreaped::Live, 1);
        ops.rescan_results.lock().unwrap().push_back(Rescan {
            unreaped: Vec::new(),
            error: Some(ExecError::new(
                ErrorCode::Internal,
                IsolationStage::Wait,
                "cannot scan",
            )),
            scan_incomplete: true,
        });
        let l = launcher(ops, rootless(), None);
        launch_err(&l, &spec);
        // 1 回目: 子は回収できるが、探索が未完了を返す。
        let err = l
            .confirm_no_process(spec.container_id(), Duration::from_secs(5))
            .expect_err("scan incomplete");
        assert_eq!(err.code(), ErrorCode::Internal);
        // 2 回目: 子は回収済みで、探索が完了する。
        l.confirm_no_process(spec.container_id(), Duration::from_secs(5))
            .expect("rescanned");
        assert_eq!(
            ev.lock().unwrap().iter().filter(|e| *e == "rescan").count(),
            2
        );
    }

    /// CORE-2: 回収できない子が残る間は、再探索を呼ばない(中間プロセスを回収できないと PID 1 は C の子にならない)。
    #[test]
    fn core2_confirm_does_not_rescan_while_a_child_cannot_be_reaped() {
        let spec = spec_for("norescan", serde_json::json!({}));
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.fail_spawn = fail(ErrorCode::Timeout, Unreaped::Dead, 1);
        let l = launcher(ops, rootless(), None);
        launch_err(&l, &spec);
        l.confirm_no_process(spec.container_id(), Duration::from_millis(200))
            .expect_err("cannot reap");
        assert!(!ev.lock().unwrap().iter().any(|e| e == "rescan"));
    }

    /// CORE-2・SEC-1: 台帳に無い ID(別プロセスで起動した残存を含む)と、ハンドルを渡し済みの ID は確証できないため、
    /// `Ok` にせず `FailedPrecondition`(fail-closed)。
    #[test]
    fn core2_confirm_refuses_unknown_and_handed_ids() {
        let spec = spec_for("handed", serde_json::json!({}));
        let ev = events();
        let l = launcher(FakeOps::new(&ev), rootless(), None);
        let err = l
            .confirm_no_process(spec.container_id(), Duration::from_secs(1))
            .expect_err("unknown");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "the launcher has no launch record for this container; cannot confirm"
        );
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        let err = l
            .confirm_no_process(spec.container_id(), Duration::from_secs(1))
            .expect_err("handed");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "the launched process is owned by its handle holder; cannot confirm"
        );
        p.terminate(Duration::from_secs(5)).expect("terminate");
    }

    fn placement() -> CgroupPlacement {
        CgroupPlacement::new(
            crate::traits::CgroupScope::new("/user.slice/x.scope").expect("scope"),
            crate::traits::StateRevision::from_raw(5),
        )
    }

    /// CORE-2(#2011): 台帳に無い ID は、記録された配置が無ければ `FailedPrecondition` で、cgroup の
    /// 継ぎ目を呼ばない。ID だけからパスを組み立てない。
    #[test]
    fn core2_issue2011_unknown_id_without_record_is_refused() {
        let ev = events();
        let ops = FakeOps::new(&ev);
        let calls = Arc::clone(&ops.recorded_calls);
        let l = launcher(ops, rootless(), None);
        let id = ContainerId::new("nr").unwrap();
        let err = l
            .confirm_no_process_recorded(&id, None, Duration::from_secs(1))
            .expect_err("no record");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert!(calls.lock().unwrap().is_empty());
    }

    /// CORE-2(#2011): 台帳に無い ID は、`AlreadyAbsent`・`WasEmpty`・`Killed` のいずれでも `Ok` で、記録された配置を
    /// そのまま継ぎ目へ渡す。
    #[test]
    fn core2_issue2011_unknown_id_is_confirmed_through_recorded_cgroup() {
        for outcome in [
            RecordedCgroupOutcome::AlreadyAbsent,
            RecordedCgroupOutcome::WasEmpty,
            RecordedCgroupOutcome::Killed,
        ] {
            let ev = events();
            let ops = FakeOps::new(&ev);
            ops.recorded_script.lock().unwrap().push_back(Ok(outcome));
            let calls = Arc::clone(&ops.recorded_calls);
            let l = launcher(ops, rootless(), None);
            let id = ContainerId::new("ok").unwrap();
            let p = placement();
            l.confirm_no_process_recorded(&id, Some(&p), Duration::from_secs(1))
                .unwrap_or_else(|e| panic!("{outcome:?}: {e:?}"));
            assert_eq!(calls.lock().unwrap().clone(), vec![(id, p)]);
        }
    }

    /// CORE-2・OCI-6・REPAIR-4(#2245): 内訳つきの確認は、3 種の結果をそのまま `RecordedCgroup` で返す。
    #[test]
    fn core2_2245_detailed_confirmation_reports_each_recorded_outcome() {
        for outcome in [
            RecordedCgroupOutcome::AlreadyAbsent,
            RecordedCgroupOutcome::WasEmpty,
            RecordedCgroupOutcome::Killed,
        ] {
            let ev = events();
            let ops = FakeOps::new(&ev);
            ops.recorded_script.lock().unwrap().push_back(Ok(outcome));
            let l = launcher(ops, rootless(), None);
            let id = ContainerId::new("dt").unwrap();
            let got = l
                .confirm_no_process_recorded_detailed(
                    &id,
                    Some(&placement()),
                    Duration::from_secs(1),
                )
                .unwrap_or_else(|e| panic!("{outcome:?}: {e:?}"));
            assert_eq!(got, NoProcessEvidence::RecordedCgroup(outcome));
        }
    }

    /// CORE-2・SEC-1・REPAIR-5(#2011): cgroup を検証・読み取りできない失敗は `Ok` にならず code を保つ。
    /// 文言は固定で、期限切れは `Timeout`。
    #[test]
    fn core2_issue2011_cgroup_failures_are_not_confirmed() {
        for code in [
            ErrorCode::PermissionDenied,
            ErrorCode::FailedPrecondition,
            ErrorCode::Internal,
            ErrorCode::Unimplemented,
            ErrorCode::Timeout,
        ] {
            let ev = events();
            let ops = FakeOps::new(&ev);
            ops.recorded_script.lock().unwrap().push_back(Err(code));
            let l = launcher(ops, rootless(), None);
            let id = ContainerId::new("ng").unwrap();
            let err = l
                .confirm_no_process_recorded(&id, Some(&placement()), Duration::from_secs(1))
                .expect_err("must not confirm");
            assert_eq!(err.code(), code);
            let expected = if code == ErrorCode::Timeout {
                "timed out confirming that no process remains in the recorded cgroup"
            } else {
                "could not confirm that no process remains in the recorded cgroup"
            };
            assert_eq!(err.message(), expected);
        }
    }

    /// CORE-2(#2011): 台帳にある ID は記録された配置があっても台帳で判定する。`Handed` は拒否のまま
    /// (cgroup の継ぎ目を呼ばない)、`Clean` は継ぎ目を呼ばずに `Ok`。
    #[test]
    fn core2_issue2011_ledger_takes_precedence_over_recorded_cgroup() {
        let spec = spec_for("ledger-first", serde_json::json!({}));
        let ev = events();
        let ops = FakeOps::new(&ev);
        let calls = Arc::clone(&ops.recorded_calls);
        let l = launcher(ops, rootless(), None);
        let _handle = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        let err = l
            .confirm_no_process_recorded(
                spec.container_id(),
                Some(&placement()),
                Duration::from_secs(1),
            )
            .expect_err("handed");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert!(calls.lock().unwrap().is_empty());

        let spec2 = spec_for("ledger-clean", serde_json::json!({}));
        let mut ops2 = FakeOps::new(&events());
        ops2.fail_spawn = Some(FailSpawn {
            code: ErrorCode::Internal,
            unreaped: Unreaped::None,
            rescans: 0,
        });
        let calls2 = Arc::clone(&ops2.recorded_calls);
        let l2 = launcher(ops2, rootless(), None);
        assert!(l2.launch(&spec2, Duration::from_secs(1)).is_err());
        l2.confirm_no_process_recorded(
            spec2.container_id(),
            Some(&placement()),
            Duration::from_secs(1),
        )
        .expect("clean");
        assert!(calls2.lock().unwrap().is_empty());
    }

    /// CORE-2・#1819: ハンドルの `terminate` が成功すると回収の証跡が台帳へ引き継がれ、`confirm_no_process` が
    /// `Ok` になる。再 launch 後の古いハンドルの terminate は新しい項目を `Clean` にしない(世代照合)。
    #[test]
    fn core2_terminate_of_handed_process_makes_confirm_ok() {
        let spec = spec_for("handed-reaped", serde_json::json!({}));
        let ev = events();
        let l = launcher(FakeOps::new(&ev), rootless(), None);
        let first = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        assert!(
            l.confirm_no_process(spec.container_id(), Duration::from_secs(1))
                .is_err()
        );
        // 同じ ID を再 launch すると世代が進む。古いハンドルの回収は新しい項目に影響しない。
        let second = l.launch(&spec, Duration::from_secs(1)).expect("relaunch");
        first.terminate(Duration::from_secs(5)).expect("terminate");
        assert_eq!(
            l.confirm_no_process(spec.container_id(), Duration::from_secs(1))
                .expect_err("stale handle must not confirm")
                .code(),
            ErrorCode::FailedPrecondition
        );
        second.terminate(Duration::from_secs(5)).expect("terminate");
        l.confirm_no_process(spec.container_id(), Duration::from_secs(1))
            .expect("confirm after reap");
    }

    /// 子の `/proc/<pid>` が無い(回収済み)ことの確認。
    fn proc_gone(pid: u32) -> bool {
        !std::path::Path::new(&format!("/proc/{pid}")).exists()
    }

    /// CORE-2・NET-9・REPAIR-5・#3432: `terminate` に失敗した(または呼ばれなかった)まま未回収のハンドルを
    /// drop しても、同じ launcher の `confirm_no_process` が子を kill・回収して `Ok` になる(`Handed` で詰まらない)。
    #[test]
    fn core2_issue3432_confirm_succeeds_after_unreaped_handle_is_dropped() {
        let spec = spec_for("dropped-live", serde_json::json!({}));
        let ev = events();
        let l = launcher(FakeOps::new(&ev), rootless(), None);
        let handle = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        let pid = handle.pid().get();
        // 子が生きたままハンドルを捨てる(terminate が失敗した pasta ラッパーと同じ状態)。
        drop(handle);
        assert!(!proc_gone(pid), "drop must not kill or reap the child");
        l.confirm_no_process(spec.container_id(), Duration::from_secs(5))
            .expect("confirm after drop");
        assert!(proc_gone(pid), "confirm must reap the dropped child");
        l.confirm_no_process(spec.container_id(), Duration::from_secs(1))
            .expect("second confirm sees Clean");
    }

    /// 台帳に ID がある限り、記録済みの配置があっても台帳で判定する(cgroup の継ぎ目は呼ばない)。
    #[test]
    fn core2_issue3432_recorded_confirm_uses_ledger_after_drop() {
        let spec = spec_for("dropped-recorded", serde_json::json!({}));
        let ev = events();
        let ops = FakeOps::new(&ev);
        let calls = Arc::clone(&ops.recorded_calls);
        let l = launcher(ops, rootless(), None);
        let handle = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        let pid = handle.pid().get();
        drop(handle);
        l.confirm_no_process_recorded(
            spec.container_id(),
            Some(&placement()),
            Duration::from_secs(5),
        )
        .expect("confirm after drop");
        assert!(proc_gone(pid));
        assert!(
            calls.lock().unwrap().is_empty(),
            "the recorded-cgroup seam must not be used"
        );
    }

    /// #3432: terminate を期限 0 で呼んだ(成否は問わない)後に drop しても、確認は `Ok` になる。
    #[test]
    fn core2_issue3432_confirm_succeeds_after_failed_terminate_and_drop() {
        let spec = spec_for("dropped-after-terminate", serde_json::json!({}));
        let ev = events();
        let l = launcher(FakeOps::new(&ev), rootless(), None);
        let handle = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        let pid = handle.pid().get();
        let _ = handle.terminate(Duration::ZERO);
        drop(handle);
        l.confirm_no_process(spec.container_id(), Duration::from_secs(5))
            .expect("confirm after failed terminate and drop");
        assert!(proc_gone(pid));
    }

    /// #3432: 回収済みのハンドルを drop すると台帳は `Clean` へ進む(これまでは `Handed` のまま残った)。
    #[test]
    fn core2_issue3432_reaped_handle_drop_makes_ledger_clean() {
        let spec = spec_for("dropped-reaped", serde_json::json!({}));
        let ev = events();
        let l = launcher(FakeOps::new(&ev), rootless(), None);
        let handle = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        handle
            .signal(
                crate::traits::Signal::SIGKILL,
                Instant::now() + Duration::from_secs(5),
            )
            .expect("kill");
        assert_eq!(
            handle.wait(Duration::from_secs(5)).expect("wait"),
            Some(crate::oci_runtime::ProcessExit::Signaled(9))
        );
        drop(handle);
        l.confirm_no_process(spec.container_id(), Duration::from_secs(1))
            .expect("confirm after reaped drop");
    }

    /// #3432: 世代の照合。古いハンドルの drop は、再 launch が作った新しい `Handed` を書き換えない。
    #[test]
    fn core2_issue3432_stale_handle_drop_does_not_touch_newer_record() {
        let spec = spec_for("dropped-stale", serde_json::json!({}));
        let ev = events();
        let l = launcher(FakeOps::new(&ev), rootless(), None);
        let first = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        let first_pid = first.pid().get();
        let second = l.launch(&spec, Duration::from_secs(1)).expect("relaunch");
        drop(first);
        let err = l
            .confirm_no_process(spec.container_id(), Duration::from_secs(1))
            .expect_err("newer handed record must not be confirmed");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "the launched process is owned by its handle holder; cannot confirm"
        );
        second.terminate(Duration::from_secs(5)).expect("terminate");
        l.confirm_no_process(spec.container_id(), Duration::from_secs(1))
            .expect("confirm after second reaped");
        // 世代違いで台帳へ戻せなかった古い子は残る(doc の残余)。試験の後始末として直接止める。
        let reaper = ContainerChild::from_pid_for_test(first_pid);
        let _ = reaper.kill_and_reap(Duration::from_secs(5));
        assert!(proc_gone(first_pid));
    }

    /// CORE-2: 確かめられていない起動が残る ID への再 launch は、spawn を呼ばずに拒否する(二重起動の防止)。
    /// 子を回収できるようになれば(`Live`)再回収して通る。
    #[test]
    fn core2_relaunch_is_refused_while_the_previous_launch_is_unconfirmed() {
        let spec = spec_for("relaunch", serde_json::json!({}));
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.fail_spawn = fail(ErrorCode::Timeout, Unreaped::Dead, 0);
        let l = launcher(ops, rootless(), None);
        launch_err(&l, &spec);
        let err = launch_err(&l, &spec);
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "a previous launch of this container is unconfirmed; removal of the launched processes could not be confirmed"
        );
        assert!(l.last_launch_may_have_left_process());
        let spawns = ev
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with("spawn"))
            .count();
        assert_eq!(spawns, 1, "the second launch must not reach spawn");

        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.fail_spawn = fail(ErrorCode::Timeout, Unreaped::Live, 0);
        let l = launcher(ops, rootless(), None);
        launch_err(&l, &spec);
        // 再回収できるので、2 回目は(同じ失敗の注入で)spawn まで進む。
        launch_err(&l, &spec);
        let spawns = ev
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with("spawn"))
            .count();
        assert_eq!(spawns, 2);
        // 2 回目の失敗が積んだ子も回収する(試験が子を残さない)。
        l.confirm_no_process(spec.container_id(), Duration::from_secs(5))
            .expect("reaped");
    }

    /// SEC-1・CORE-1: pidfd の無い子は使わない。回収できなければ台帳に残して接尾辞つきで拒否し、pid 0 は
    /// 触らずに拒否する(`kill(0)` は自プロセスグループへ届くため)。
    #[test]
    fn sec1_child_without_pidfd_is_refused_and_kept() {
        let spec = spec_for("nopidfd", serde_json::json!({}));
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.child_without_pidfd = true;
        let l = launcher(ops, rootless(), None);
        let err = launch_err(&l, &spec);
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "the launched process has no pidfd; removal of the launched processes could not be confirmed"
        );
        assert!(l.last_launch_may_have_left_process());
        l.confirm_no_process(spec.container_id(), Duration::from_millis(200))
            .expect_err("cannot confirm");
    }

    /// 台帳: 件数に上限があり、確定済みは古い順に捨て、`Pending` は捨てない。`Pending` だけで満杯なら新しい ID を
    /// 拒否する。
    #[test]
    fn ledger_is_bounded_and_never_drops_pending() {
        use crate::traits::ContainerId;
        let id = |n: usize| ContainerId::new(format!("c{n}")).unwrap();
        let mut ledger = Ledger::default();
        for n in 0..LEDGER_MAX_ENTRIES {
            ledger.set(&id(n), LaunchRecord::Clean);
        }
        assert_eq!(ledger.entries.len(), LEDGER_MAX_ENTRIES);
        assert!(ledger.admit(&id(1000)).is_ok());
        assert_eq!(ledger.entries.len(), LEDGER_MAX_ENTRIES - 1);
        assert!(ledger.position(&id(0)).is_none(), "oldest is evicted first");

        let mut ledger = Ledger::default();
        for n in 0..LEDGER_MAX_ENTRIES {
            ledger.set(&id(n), LaunchRecord::Pending(Pending::default()));
        }
        assert!(matches!(ledger.admit(&id(1000)), Err(AdmitError::Full)));
        assert!(matches!(ledger.admit(&id(3)), Err(AdmitError::Pending(3))));
        // `Pending` は満杯でも記録される(残存を見失わない)。
        ledger.set(&id(1000), LaunchRecord::Pending(Pending::default()));
        assert_eq!(ledger.entries.len(), LEDGER_MAX_ENTRIES + 1);
        // 確定済みは満杯なら記録しない。
        ledger.set(&id(2000), LaunchRecord::Clean);
        assert!(ledger.position(&id(2000)).is_none());
    }
    /// 構築: 必須値の欠落は `InvalidArgument`(固定文言)。
    #[test]
    fn builder_requires_privilege_and_audit_sink() {
        let e = ProductionLauncher::builder().build().expect_err("missing");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            e.message(),
            "the launcher requires an isolation privilege model"
        );
        let e = ProductionLauncher::builder()
            .privilege(rootless())
            .build()
            .expect_err("missing");
        assert_eq!(e.message(), "the launcher requires an audit sink");
    }

    fn bind_mounts_json() -> serde_json::Value {
        serde_json::json!([
            {"destination": "/data", "type": "bind", "source": "/srv/data", "options": ["rbind", "noexec"]},
            {"destination": "/cache", "type": "bind", "source": "/srv/cache", "options": ["bind", "rw"]}
        ])
    }

    /// OCI-4・SEC-1(#1915): bind 付きの spec は、launcher が spawn へ同じ宛先列を渡す(空なら `None`)。
    /// 既定 tmpfs は `/dev/shm` を含む。restart 相当の 2 回目の launch でも同じ集合が渡る。
    #[test]
    fn oci4_launch_passes_bind_mounts_to_spawn_on_every_launch() {
        let spec = spec_with_mounts("binds", serde_json::json!({}), bind_mounts_json());
        let ev = events();
        let ops = FakeOps::new(&ev);
        let seen = Arc::clone(&ops.seen);
        let l = launcher(ops, rootless(), None);
        for _ in 0..2 {
            let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
            p.terminate(Duration::from_secs(5)).expect("terminate");
        }
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2);
        for (binds, tmpfs) in &seen {
            assert_eq!(
                binds.as_deref(),
                Some(["/data".to_owned(), "/cache".to_owned()].as_slice())
            );
            assert_eq!(tmpfs, &["/dev/shm".to_owned()]);
        }
    }

    /// OCI-4(#1915): bind が無い spec では `binds` は `None`。
    #[test]
    fn oci4_launch_passes_no_binds_when_mounts_are_empty() {
        let spec = spec_for("nobinds", serde_json::json!({}));
        let ev = events();
        let ops = FakeOps::new(&ev);
        let seen = Arc::clone(&ops.seen);
        let l = launcher(ops, rootless(), None);
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        p.terminate(Duration::from_secs(5)).expect("terminate");
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![(None, vec!["/dev/shm".to_owned()])]
        );
    }

    fn options_with(
        tmpfs_dests: &[&str],
        shm: bool,
        inject: &[(&str, &[u8])],
        ipc: LaunchIpcMode,
    ) -> LaunchOptions {
        use crate::injected_files::{InjectedContent, InjectedFileMode, InjectedFileSpec};
        use crate::tmpfs::TmpfsMountSpec;
        let mut tmpfs = TmpfsMountSet::new();
        if shm {
            tmpfs.ensure_default_dev_shm().expect("shm");
        }
        for d in tmpfs_dests {
            tmpfs
                .push(TmpfsMountSpec::new(d, None).expect("spec"))
                .expect("push");
        }
        let mut set = InjectedFileSet::new();
        for (dest, bytes) in inject {
            set.push(
                InjectedFileSpec::new(
                    dest,
                    InjectedContent::from_bytes(bytes.to_vec()).expect("content"),
                    InjectedFileMode::new(0o444).expect("mode"),
                )
                .expect("file"),
            )
            .expect("push");
        }
        LaunchOptions::new(tmpfs, set, ipc).expect("options")
    }

    /// 封印 memfd の注入内容 1 件だけを持つ起動オプション(#2628)。
    fn options_sealed(bytes: &[u8]) -> LaunchOptions {
        options_sealed_at("/etc/secret-token", bytes)
    }

    /// [`options_sealed`] の宛先を指定する版。
    fn options_sealed_at(dest: &str, bytes: &[u8]) -> LaunchOptions {
        options_sealed_with(&[], true, dest, bytes, LaunchIpcMode::Private)
    }

    /// [`options_with`] の注入 1 件を封印 memfd にした版(rootless は呼び出し元メモリの注入を拒否するため)。
    fn options_sealed_with(
        tmpfs_dests: &[&str],
        shm: bool,
        dest: &str,
        bytes: &[u8],
        ipc: LaunchIpcMode,
    ) -> LaunchOptions {
        use crate::injected_files::{InjectedContent, InjectedFileMode, InjectedFileSpec};
        use std::io::Write as _;
        let (_scratch, dir) = crate::test_support::scratch_child("fandhe-sealed-opts", "d");
        let path = dir.join("secret");
        std::fs::File::create(&path)
            .and_then(|mut f| f.write_all(bytes))
            .expect("write");
        let file = std::fs::File::open(&path).expect("open");
        let content = InjectedContent::from_file(&file).expect("sealed");
        assert!(!content.is_caller_memory());
        let mut set = InjectedFileSet::new();
        set.push(InjectedFileSpec::new(dest, content, InjectedFileMode::DEFAULT).expect("file"))
            .expect("push");
        let mut tmpfs = TmpfsMountSet::new();
        if shm {
            tmpfs.ensure_default_dev_shm().expect("shm");
        }
        for d in tmpfs_dests {
            tmpfs
                .push(crate::tmpfs::TmpfsMountSpec::new(d, None).expect("spec"))
                .expect("push");
        }
        LaunchOptions::new(tmpfs, set, ipc).expect("options")
    }

    /// SUP-12・CORE-5(#2625): 起動オプション未指定は既定(`/dev/shm` のみ・注入なし・IPC あり・All)。
    #[test]
    fn sup12_default_launch_keeps_current_behavior() {
        let spec = spec_for("opts-default", serde_json::json!({}));
        let ops = FakeOps::new(&events());
        let (opts, implicit) = (
            Arc::clone(&ops.seen_options),
            Arc::clone(&ops.seen_implicit),
        );
        let l = launcher(ops, rootless(), None);
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        p.terminate(Duration::from_secs(5)).expect("terminate");
        assert_eq!(opts.lock().unwrap().clone(), vec![(None, true)]);
        assert_eq!(
            implicit.lock().unwrap().clone(),
            vec![ImplicitDevMounts::All]
        );
    }

    /// SUP-12・CORE-5・SEC-1(#2625): `--ipc=host` + `--tmpfs /run` + 注入。IPC namespace を外し、tmpfs は
    /// 指定どおり(`/dev/shm` なし)、Landlock は `WithoutShm`。他の namespace は保つ。再 launch でも同じ。
    #[test]
    fn sup12_host_ipc_options_reach_spawn_and_landlock_on_every_launch() {
        let spec = spec_for("opts-host", serde_json::json!({}));
        let ops = FakeOps::new(&events());
        let (seen, opts, implicit) = (
            Arc::clone(&ops.seen),
            Arc::clone(&ops.seen_options),
            Arc::clone(&ops.seen_implicit),
        );
        let mut l = launcher(ops, rootless(), None);
        l.inner.launch_options = Some(options_sealed_with(
            &["/run"],
            false,
            "/etc/secret-token",
            b"v",
            LaunchIpcMode::Host,
        ));
        for _ in 0..2 {
            let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
            p.terminate(Duration::from_secs(5)).expect("terminate");
        }
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![(None, vec!["/run".to_owned()]); 2]
        );
        assert_eq!(
            opts.lock().unwrap().clone(),
            vec![(Some(vec!["/etc/secret-token".to_owned()]), false); 2]
        );
        assert_eq!(
            implicit.lock().unwrap().clone(),
            vec![ImplicitDevMounts::WithoutShm; 2]
        );
    }

    /// SUP-12・CLI-1(#2713): `--ulimit nofile=1024:2048` は 16 種へ補完されて `launch_rlimits` に残り、
    /// `--env` の上書きは `process.env` の位置を保って重なり、新しいキーは末尾へ付く。
    #[test]
    fn sup12_ulimit_and_env_options_reach_spawn_and_record() {
        use crate::rlimits::{Rlimit, RlimitKind, Rlimits};
        let spec = spec_for("opts-env", serde_json::json!({}));
        let ops = FakeOps::new(&events());
        let seen_env = Arc::clone(&ops.seen_env);
        let mut l = launcher(ops, rootless(), None);
        let specified = Rlimits::new(vec![
            Rlimit::new(RlimitKind::Nofile, 1024, 2048).expect("rlimit"),
        ])
        .expect("rlimits");
        let base = options_with(&[], true, &[], LaunchIpcMode::Private);
        let base_env = spec.env().to_vec();
        let first_key = base_env
            .first()
            .and_then(|e| e.split_once('=').map(|(k, _)| k.to_owned()));
        let mut overrides = vec!["FANDHE_NEW=3".to_owned()];
        if let Some(k) = &first_key {
            overrides.insert(0, format!("{k}=overridden"));
        }
        l.inner.launch_options = Some(
            base.with_rlimits(specified)
                .with_env(overrides.clone())
                .expect("env"),
        );
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        let recorded = p.launch_rlimits().expect("rlimits recorded").clone();
        assert!(recorded.is_complete());
        let nofile = recorded
            .iter()
            .find(|r| r.kind() == RlimitKind::Nofile)
            .expect("nofile");
        assert_eq!((nofile.soft(), nofile.hard()), (1024, 2048));
        let mut expected = base_env.clone();
        if first_key.is_some() {
            expected[0] = overrides[0].clone();
        }
        expected.push("FANDHE_NEW=3".to_owned());
        assert_eq!(seen_env.lock().unwrap().clone(), vec![expected]);
        p.terminate(Duration::from_secs(5)).expect("terminate");
    }

    /// CLI-1・SEC-1(#2775): `--cap-drop` は config.json 由来の許可集合から除かれ、分離の記録に狭めた値が残る。
    #[test]
    fn cli1_cap_drop_option_narrows_the_recorded_capabilities() {
        use crate::capabilities::{Capability, parse_drop_list};
        let spec = spec_for("opts-capdrop", serde_json::json!({}));
        let ops = FakeOps::new(&events());
        let mut l = launcher(ops, rootless(), None);
        let base = options_with(&[], true, &[], LaunchIpcMode::Private);
        l.inner.launch_options = Some(
            base.with_capability_drop(parse_drop_list(&["chown", "CAP_NET_RAW"]).expect("drop")),
        );
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        let caps = p
            .launch_isolation()
            .expect("record")
            .capabilities()
            .expect("capabilities recorded");
        assert_eq!(caps.iter().count(), 12);
        assert!(!caps.bounding().contains(Capability::Chown));
        assert!(!caps.bounding().contains(Capability::NetRaw));
        assert!(caps.bounding().contains(Capability::Kill));
        p.terminate(Duration::from_secs(5)).expect("terminate");
    }

    /// CLI-1・SEC-1(#4794): `--cap-drop ALL --cap-add NET_BIND_SERVICE` は分離の記録に 1 個だけを残す。
    #[test]
    fn cli1_sec1_4794_cap_add_readds_after_drop_in_the_record() {
        use crate::capabilities::{Capability, parse_drop_list};
        let spec = spec_for("opts-capadd", serde_json::json!({}));
        let ops = FakeOps::new(&events());
        let mut l = launcher(ops, rootless(), None);
        let base = options_with(&[], true, &[], LaunchIpcMode::Private);
        l.inner.launch_options = Some(
            base.with_capability_drop(parse_drop_list(&["ALL"]).expect("drop"))
                .with_capability_add(parse_drop_list(&["NET_BIND_SERVICE"]).expect("add")),
        );
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        let caps = p
            .launch_isolation()
            .expect("record")
            .capabilities()
            .expect("capabilities recorded");
        assert_eq!(
            caps.iter().collect::<Vec<_>>(),
            vec![Capability::NetBindService]
        );
        p.terminate(Duration::from_secs(5)).expect("terminate");
    }

    /// CLI-1・SUP-12・CORE-5・SEC-1(#2828): `--read-only` は config の `root.readonly` と OR で効き、Landlock の root 規則
    /// (書き込みビットなし)と分離の記録の実効値へ同じ値が載る。option が無ければ config に従い、config が true なら
    /// option が無くても true のまま(緩める経路は無い)。
    #[test]
    fn cli1_core5_read_only_option_makes_recorded_root_rule_read_only() {
        use crate::launch_isolation::RecordedTarget;
        // (config の readonly, option, 期待する実効値)
        for (cfg_ro, opt, want) in [
            (false, true, true),
            (false, false, false),
            (true, false, true),
            (true, true, true),
        ] {
            let spec = spec_with_root_readonly(
                "opts-read-only",
                cfg_ro,
                serde_json::json!({}),
                serde_json::json!([]),
                &["/bin/echo", "hi"],
                &["PATH=/bin"],
                (0, 0),
            );
            let mut l = launcher(FakeOps::new(&events()), rootless(), None);
            l.inner.launch_options =
                Some(options_with(&[], true, &[], LaunchIpcMode::Private).with_root_readonly(opt));
            let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
            let record = p.launch_isolation().expect("record");
            assert_eq!(record.root_readonly(), Some(want));
            let root = record
                .landlock()
                .rules()
                .iter()
                .find(|r| matches!(r.target(), RecordedTarget::Root))
                .expect("root rule");
            let write = crate::landlock::AccessFs::WRITE.bits();
            if want {
                assert_eq!(root.allowed(), 0x000D);
            } else {
                assert_eq!(root.allowed() & write, write);
            }
            p.terminate(Duration::from_secs(5)).expect("terminate");
        }
    }

    /// NET-6・SEC-1(#3206): 同期点の要求はモードと実効の組で決まる。Host は基準と同じ、Loopback は基準と異なる、
    /// `FromConfig` は通さず、不整合な組は fork の前に `Internal` で拒否する。
    #[test]
    fn net6_sec1_3206_netns_sync_request_follows_mode_and_effective_network() {
        use crate::exec::NetnsExpectation;
        let req = |m, e| netns_sync_request(m, e, None, None);
        assert_eq!(
            req(LaunchNetworkMode::Host, EffectiveNetwork::HostShared)
                .unwrap()
                .map(|r| r.expectation),
            Some(NetnsExpectation::SameAsBaseline)
        );
        assert_eq!(
            req(LaunchNetworkMode::Loopback, EffectiveNetwork::NewLoopback)
                .unwrap()
                .map(|r| r.expectation),
            Some(NetnsExpectation::DiffersFromBaseline)
        );
        // NET-9(#1939): Attachable も基準と異なる新しい netns で、netns と user namespace の 2 本を渡す。
        let attachable = req(LaunchNetworkMode::Attachable, EffectiveNetwork::NewLoopback)
            .unwrap()
            .expect("attachable passes the sync point");
        assert_eq!(
            attachable.expectation,
            NetnsExpectation::DiffersFromBaseline
        );
        assert_eq!(attachable.handover, crate::exec::NetnsHandover::NetAndUser);
        let loopback = req(LaunchNetworkMode::Loopback, EffectiveNetwork::NewLoopback)
            .unwrap()
            .expect("loopback passes the sync point");
        assert_eq!(loopback.handover, crate::exec::NetnsHandover::NetOnly);
        for e in [EffectiveNetwork::HostShared, EffectiveNetwork::NewLoopback] {
            assert!(req(LaunchNetworkMode::FromConfig, e).unwrap().is_none());
        }
        for (m, e) in [
            (LaunchNetworkMode::Host, EffectiveNetwork::NewLoopback),
            (LaunchNetworkMode::Loopback, EffectiveNetwork::HostShared),
            (LaunchNetworkMode::Attachable, EffectiveNetwork::HostShared),
        ] {
            let err = req(m, e).unwrap_err();
            assert_eq!(err.code(), ErrorCode::Internal);
            assert_eq!(
                err.message(),
                "the network mode does not match the reconciled network namespace plan"
            );
        }
    }

    /// NET-3・CORE-3・SEC-1(#2872): pod の netns へ join する起動(`FromConfig` かつ `PodJoined`)は、pin 時に固定した
    /// netns の素性との一致(`SameAsBaseline` の基準が pinned)を期待して同期点を通す。pinned が無い・他モードとの組は
    /// fork の前に `Internal`。
    #[test]
    fn net3_2872_pod_joined_sync_request_expects_the_pinned_identity() {
        use crate::exec::{NetnsExpectation, NetnsHandover, NetnsIdentity};
        let pinned = NetnsIdentity::from_parts(7, 4_026_531_840);
        let request = netns_sync_request(
            LaunchNetworkMode::FromConfig,
            EffectiveNetwork::PodJoined,
            // 試験用の差し替えがあっても join では使わない。
            Some(NetnsIdentity::from_parts(1, 1)),
            Some(pinned),
        )
        .unwrap()
        .expect("a pod join passes the sync point");
        assert_eq!(request.expectation, NetnsExpectation::SameAsBaseline);
        assert_eq!(request.handover, NetnsHandover::NetOnly);
        assert_eq!(request.baseline, Some(pinned));
        let err = netns_sync_request(
            LaunchNetworkMode::FromConfig,
            EffectiveNetwork::PodJoined,
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal);
        assert_eq!(
            err.message(),
            "the pod network join has no pinned network namespace"
        );
        for m in [
            LaunchNetworkMode::Host,
            LaunchNetworkMode::Loopback,
            LaunchNetworkMode::Attachable,
        ] {
            let err =
                netns_sync_request(m, EffectiveNetwork::PodJoined, None, Some(pinned)).unwrap_err();
            assert_eq!(err.code(), ErrorCode::Internal);
            assert_eq!(
                err.message(),
                "the network mode does not match the reconciled network namespace plan"
            );
        }
    }

    /// NET-3・CORE-3・SEC-1(#2872): 分離の集合に、`PodJoined` かつ join が net の fd を持つときだけ `Net` が入る(作らず
    /// 参加する型)。`PodJoined` なのに join に net が無い・join に net があるのに `PodJoined` でないのは `Internal`。
    #[test]
    fn net3_2872_pod_joined_isolation_config_requires_a_matching_net_join() {
        let open =
            || -> std::os::fd::OwnedFd { std::fs::File::open("/dev/null").expect("open").into() };
        let joined = spec_for("pod-net", net_namespaces())
            .with_namespace_join(Some(super::super::NamespaceJoin::for_test_with_net(
                open(),
                open(),
                open(),
            )))
            .with_network(
                super::super::EffectiveNetwork::PodJoined,
                LaunchNetworkMode::FromConfig,
            );
        let cfg = isolation_config_of(&joined, LaunchIpcMode::Private).expect("config");
        assert!(cfg.namespaces.contains(Namespace::Net));
        assert!(cfg.namespaces.contains(Namespace::User));
        let no_net_fd = spec_for("pod-net-no-fd", net_namespaces())
            .with_namespace_join(Some(super::super::NamespaceJoin::for_test(open(), open())))
            .with_network(
                super::super::EffectiveNetwork::PodJoined,
                LaunchNetworkMode::FromConfig,
            );
        let net_fd_but_host =
            spec_for("pod-net-host", serde_json::json!({})).with_namespace_join(Some(
                super::super::NamespaceJoin::for_test_with_net(open(), open(), open()),
            ));
        for spec in [no_net_fd, net_fd_but_host] {
            let Err(err) = isolation_config_of(&spec, LaunchIpcMode::Private) else {
                panic!("must be rejected");
            };
            assert_eq!(err.code(), ErrorCode::Internal);
            assert_eq!(
                err.message(),
                "the pod network join does not match the pinned namespaces"
            );
        }
    }

    /// NET-1・SEC-1・CORE-3(#3069): `JoinPinned` かつ `PinnedJoined` は、pin 時に固定した素性との一致
    /// (`SameAsBaseline`・`NetOnly`)を期待して同期点を通す。pinned が無い・他の組は fork の前に `Internal`。
    #[test]
    fn net1_3069_pinned_joined_sync_request_expects_the_pinned_identity() {
        use crate::exec::{NetnsExpectation, NetnsHandover, NetnsIdentity};
        let pinned = NetnsIdentity::from_parts(5, 4_026_532_008);
        let request = netns_sync_request(
            LaunchNetworkMode::JoinPinned,
            EffectiveNetwork::PinnedJoined,
            Some(NetnsIdentity::from_parts(1, 1)),
            Some(pinned),
        )
        .unwrap()
        .expect("a pinned join passes the sync point");
        assert_eq!(request.expectation, NetnsExpectation::SameAsBaseline);
        assert_eq!(request.handover, NetnsHandover::NetOnly);
        assert_eq!(request.baseline, Some(pinned));
        let err = netns_sync_request(
            LaunchNetworkMode::JoinPinned,
            EffectiveNetwork::PinnedJoined,
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal);
        assert_eq!(
            err.message(),
            "the pinned network join has no pinned network namespace"
        );
        for (m, e) in [
            (LaunchNetworkMode::JoinPinned, EffectiveNetwork::NewLoopback),
            (LaunchNetworkMode::JoinPinned, EffectiveNetwork::HostShared),
            (LaunchNetworkMode::Host, EffectiveNetwork::PinnedJoined),
            (
                LaunchNetworkMode::Attachable,
                EffectiveNetwork::PinnedJoined,
            ),
        ] {
            let err = netns_sync_request(m, e, None, Some(pinned)).unwrap_err();
            assert_eq!(err.code(), ErrorCode::Internal);
            assert_eq!(
                err.message(),
                "the network mode does not match the reconciled network namespace plan"
            );
        }
    }

    /// NET-1・SEC-1・CORE-3(#3069): `PinnedJoined` の分離の集合に `Net` は入らない(config に network エントリがあっても。
    /// 入れると unshare で別の netns を作る)。fd の有無との食い違い・pod の join との併用は fail-closed。
    #[test]
    fn net1_3069_pinned_joined_isolation_config_never_creates_a_net() {
        let open =
            || -> std::os::fd::OwnedFd { std::fs::File::open("/dev/null").expect("open").into() };
        for ns in [net_namespaces(), serde_json::json!({})] {
            let spec = spec_for("pinned-net", ns)
                .with_pinned_netns(Some(super::super::PinnedNetnsJoin::for_test(open())))
                .with_network(
                    super::super::EffectiveNetwork::PinnedJoined,
                    LaunchNetworkMode::JoinPinned,
                );
            let cfg = isolation_config_of(&spec, LaunchIpcMode::Private).expect("config");
            assert!(!cfg.namespaces.contains(Namespace::Net));
            assert!(cfg.namespaces.contains(Namespace::User));
        }
        let no_fd = spec_for("pinned-net-no-fd", net_namespaces()).with_network(
            super::super::EffectiveNetwork::PinnedJoined,
            LaunchNetworkMode::JoinPinned,
        );
        let fd_but_not_joined = spec_for("pinned-net-host", serde_json::json!({}))
            .with_pinned_netns(Some(super::super::PinnedNetnsJoin::for_test(open())));
        for spec in [no_fd, fd_but_not_joined] {
            let Err(err) = isolation_config_of(&spec, LaunchIpcMode::Private) else {
                panic!("must be rejected");
            };
            assert_eq!(err.code(), ErrorCode::Internal);
            assert_eq!(
                err.message(),
                "the pinned network join does not match the pinned namespace"
            );
        }
        let with_pod = spec_for("pinned-net-pod", net_namespaces())
            .with_pinned_netns(Some(super::super::PinnedNetnsJoin::for_test(open())))
            .with_namespace_join(Some(super::super::NamespaceJoin::for_test(open(), open())))
            .with_network(
                super::super::EffectiveNetwork::PinnedJoined,
                LaunchNetworkMode::JoinPinned,
            );
        let Err(err) = isolation_config_of(&with_pod, LaunchIpcMode::Private) else {
            panic!("must be rejected");
        };
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "a pod namespace join cannot be combined with a pinned network namespace join"
        );
    }

    /// NET-1・SEC-1・CORE-3(#3069): `build` の組の検査。`JoinPinned` で参加先が無い・参加先だけ・rootful の `JoinPinned` は
    /// fork の前に固定文言で拒否し、rootless の組・どちらも無い組は通る。
    #[test]
    fn net1_3069_netns_join_pairing_is_checked_before_fork() {
        let target = super::super::NetnsJoinTarget::new(
            "/run/n".into(),
            "/run/n/web".into(),
            5,
            4_026_532_008,
        )
        .expect("target");
        let joined = options_with(&[], true, &[], LaunchIpcMode::Private).with_netns_join(target);
        // モードだけ `JoinPinned`(参加先なし)は `with_network` で作る。
        let mode_only = options_with(&[], true, &[], LaunchIpcMode::Private)
            .with_network(LaunchNetworkMode::JoinPinned);
        let plain = options_with(&[], true, &[], LaunchIpcMode::Private);
        // 参加先を予約の後で渡す印つき(#3074)は、参加先なしでも通る。
        let deferred =
            options_with(&[], true, &[], LaunchIpcMode::Private).with_deferred_netns_join();
        for p in [
            IsolationPrivilege::RootlessSingleId,
            IsolationPrivilege::RootlessSubordinateIds,
        ] {
            assert!(check_netns_join_pairing(p, Some(&deferred)).is_ok());
            let e = check_netns_join_pairing(p, Some(&mode_only)).unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument);
            assert_eq!(
                e.message(),
                "the pinned network join mode requires a join target"
            );
            assert!(check_netns_join_pairing(p, Some(&joined)).is_ok());
            assert!(check_netns_join_pairing(p, Some(&plain)).is_ok());
            assert!(check_netns_join_pairing(p, None).is_ok());
        }
        for options in [&joined, &deferred] {
            let e = check_netns_join_pairing(IsolationPrivilege::RootfulHostRoot, Some(options))
                .unwrap_err();
            assert_eq!(e.code(), ErrorCode::PermissionDenied);
            assert_eq!(
                e.message(),
                "the rootful privilege model is permanently refused by policy (SEC-5)"
            );
        }
        assert!(
            check_netns_join_pairing(IsolationPrivilege::RootfulHostRoot, Some(&plain)).is_ok()
        );
    }

    /// SEC-5・CORE-6(#4709): `build` は rootful を、`Attachable`+フックと `JoinPinned`+参加先のどちらの組でも、
    /// ペアリング検査(`Unimplemented` 等の別の拒否)より先に `PermissionDenied`・固定文言で拒否する。
    /// 拒否は subreaper 化より前なので、プロセス属性を変えずに単体で確かめられる。
    #[test]
    fn sec5_4709_build_refuses_rootful_before_pairing_checks() {
        const MSG: &str = "the rootful privilege model is permanently refused by policy (SEC-5)";
        let attachable = options_with(&[], true, &[], LaunchIpcMode::Private)
            .with_network(LaunchNetworkMode::Attachable);
        let target = super::super::NetnsJoinTarget::new(
            "/run/n".into(),
            "/run/n/web".into(),
            5,
            4_026_532_008,
        )
        .expect("target");
        let joined = options_with(&[], true, &[], LaunchIpcMode::Private).with_netns_join(target);
        // ペアリング検査が先なら `InvalidArgument` になる組（フックの無い `Attachable`・参加先の無い `JoinPinned`）も
        // 含め、rootful の検査がペアリング検査より前にあることを code の違いで区別する（REPAIR-12）。
        let attachable_without_hook = options_with(&[], true, &[], LaunchIpcMode::Private)
            .with_network(LaunchNetworkMode::Attachable);
        let join_without_target = options_with(&[], true, &[], LaunchIpcMode::Private)
            .with_network(LaunchNetworkMode::JoinPinned);
        let builders = [
            ProductionLauncher::builder()
                .launch_options(attachable)
                .netns_attach_hook(Arc::new(NoopAttachHook)),
            ProductionLauncher::builder().launch_options(joined),
            ProductionLauncher::builder().launch_options(attachable_without_hook),
            ProductionLauncher::builder().launch_options(join_without_target),
        ];
        for b in builders {
            let e = b
                .privilege(IsolationPrivilege::RootfulHostRoot)
                .audit_sink(Arc::new(NullSink))
                .build()
                .expect_err("rootful must be refused");
            assert_eq!(e.code(), ErrorCode::PermissionDenied);
            assert_eq!(e.message(), MSG);
        }
    }

    /// CRI-2・CORE-3・SEC-1(#2674): pod の namespace への join と `--ipc=host` は併用できず、spawn の前に
    /// `InvalidArgument` で拒否する(join を黙って捨てて弱い分離で起動しない)。
    #[test]
    fn cri2_pod_join_with_host_ipc_is_rejected_before_spawn() {
        let open =
            || -> std::os::fd::OwnedFd { std::fs::File::open("/dev/null").expect("open").into() };
        let spec = spec_for("opts-join-host", serde_json::json!({}))
            .with_namespace_join(Some(super::super::NamespaceJoin::for_test(open(), open())));
        let ops = FakeOps::new(&events());
        let mut l = launcher(ops, rootless(), None);
        l.inner.launch_options = Some(options_with(&[], false, &[], LaunchIpcMode::Host));
        let Err(err) = l.launch(&spec, Duration::from_secs(1)) else {
            panic!("must be rejected");
        };
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    fn net_namespaces() -> serde_json::Value {
        serde_json::json!({"namespaces": [
            {"type": "pid"}, {"type": "mount"}, {"type": "user"}, {"type": "uts"}, {"type": "ipc"},
            {"type": "network"}
        ]})
    }

    /// NET-6・SEC-1(#3058): `Host` で突き合わせ済みの spec は network namespace を作らず、launch が通る。
    #[test]
    fn net6_host_mode_skips_the_network_namespace() {
        let spec = spec_for("net-host", net_namespaces()).with_network(
            super::super::EffectiveNetwork::HostShared,
            LaunchNetworkMode::Host,
        );
        let mut l = launcher(FakeOps::new(&events()), rootless(), None);
        l.inner.launch_options = Some(
            options_with(&[], true, &[], LaunchIpcMode::Private)
                .with_network(LaunchNetworkMode::Host),
        );
        assert_eq!(l.network_mode(), LaunchNetworkMode::Host);
        isolation_config_of(&spec, LaunchIpcMode::Private).expect("network entry is skipped");
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        p.terminate(Duration::from_secs(5)).expect("terminate");
    }

    /// NET-6(#3064): `Loopback` は fork 前に拒否されず spawn まで届く。config に network エントリが無くても
    /// 分離の集合に `Net` が入る(エントリ無し・path 無しの両方)。`HostShared` では入らない。
    #[test]
    fn net6_loopback_mode_reaches_spawn_and_adds_net() {
        let spec = spec_for("net-loop", serde_json::json!({})).with_network(
            super::super::EffectiveNetwork::NewLoopback,
            LaunchNetworkMode::Loopback,
        );
        let cfg = isolation_config_of(&spec, LaunchIpcMode::Private).expect("config");
        assert!(cfg.namespaces.contains(Namespace::Net));
        let host = spec_for("net-host", serde_json::json!({}));
        let cfg = isolation_config_of(&host, LaunchIpcMode::Private).expect("config");
        assert!(!cfg.namespaces.contains(Namespace::Net));
        let ev = events();
        let mut l = launcher(FakeOps::new(&ev), rootless(), None);
        l.inner.launch_options = Some(
            options_with(&[], true, &[], LaunchIpcMode::Private)
                .with_network(LaunchNetworkMode::Loopback),
        );
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        p.terminate(Duration::from_secs(5)).expect("terminate");
        assert!(ev.lock().unwrap().iter().any(|e| e.starts_with("spawn")));
    }

    /// NET-6(#3064): path 無しの network エントリ + `NewLoopback` でも `Net` が集合に入る。
    /// pod の join との組は spawn の前に `InvalidArgument`(固定文言)。
    #[test]
    fn net6_loopback_with_entry_adds_net_and_rejects_pod_join() {
        let spec = spec_for("net-loop-entry", net_namespaces()).with_network(
            super::super::EffectiveNetwork::NewLoopback,
            LaunchNetworkMode::Loopback,
        );
        let cfg = isolation_config_of(&spec, LaunchIpcMode::Private).expect("config");
        assert!(cfg.namespaces.contains(Namespace::Net));
        let open =
            || -> std::os::fd::OwnedFd { std::fs::File::open("/dev/null").expect("open").into() };
        let joined =
            spec.with_namespace_join(Some(super::super::NamespaceJoin::for_test(open(), open())));
        let err = isolation_config_of(&joined, LaunchIpcMode::Private).expect_err("rejected");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "a pod namespace join cannot be combined with the loopback network mode"
        );
    }

    /// 何もしないフック(組の検査と launch の配線の試験用)。
    struct NoopAttachHook;

    impl super::super::NetnsAttachHook for NoopAttachHook {
        fn attach(
            &self,
            _namespaces: super::super::AttachableNamespaces,
            _deadline: Instant,
        ) -> Result<(), TraitError> {
            Ok(())
        }
    }

    /// NET-9・CORE-6・SEC-1(#1939): `build` の組の検査。`Attachable` でフック無し・フックだけ・rootful の `Attachable` は
    /// fork の前に固定文言で拒否し、rootless の `Attachable` とフックの組・どちらも無い組は通る。
    #[test]
    fn net9_core6_1939_attach_hook_pairing_is_checked_before_fork() {
        let attachable = options_with(&[], true, &[], LaunchIpcMode::Private)
            .with_network(LaunchNetworkMode::Attachable);
        let loopback = options_with(&[], true, &[], LaunchIpcMode::Private)
            .with_network(LaunchNetworkMode::Loopback);
        let rootless_models = [
            IsolationPrivilege::RootlessSingleId,
            IsolationPrivilege::RootlessSubordinateIds,
        ];
        for p in rootless_models {
            let e = check_attach_hook_pairing(p, Some(&attachable), false).unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument);
            assert_eq!(
                e.message(),
                "the attachable network mode requires a netns attach hook"
            );
            let e = check_attach_hook_pairing(p, Some(&loopback), true).unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument);
            assert_eq!(
                e.message(),
                "a netns attach hook is only valid for the attachable network mode"
            );
            let e = check_attach_hook_pairing(p, None, true).unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument);
            assert!(check_attach_hook_pairing(p, Some(&attachable), true).is_ok());
            assert!(check_attach_hook_pairing(p, Some(&loopback), false).is_ok());
            assert!(check_attach_hook_pairing(p, None, false).is_ok());
        }
        let e =
            check_attach_hook_pairing(IsolationPrivilege::RootfulHostRoot, Some(&attachable), true)
                .unwrap_err();
        assert_eq!(e.code(), ErrorCode::PermissionDenied);
        assert_eq!(
            e.message(),
            "the rootful privilege model is permanently refused by policy (SEC-5)"
        );
        // rootful の Attachable 以外の挙動は変えない(この検査は通す)。
        assert!(
            check_attach_hook_pairing(IsolationPrivilege::RootfulHostRoot, Some(&loopback), false)
                .is_ok()
        );
    }

    /// NET-9・CORE-6(#1939): `Attachable` は分離の集合に `Net` を足し(エントリ無し)、pod の join との組は
    /// spawn の前に固定文言で拒否する。
    #[test]
    fn net9_attachable_adds_net_and_rejects_pod_join() {
        let spec = spec_for("net-attach", serde_json::json!({})).with_network(
            super::super::EffectiveNetwork::NewLoopback,
            LaunchNetworkMode::Attachable,
        );
        let cfg = isolation_config_of(&spec, LaunchIpcMode::Private).expect("config");
        assert!(cfg.namespaces.contains(Namespace::Net));
        let open =
            || -> std::os::fd::OwnedFd { std::fs::File::open("/dev/null").expect("open").into() };
        let joined =
            spec.with_namespace_join(Some(super::super::NamespaceJoin::for_test(open(), open())));
        let err = isolation_config_of(&joined, LaunchIpcMode::Private).expect_err("rejected");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "a pod namespace join cannot be combined with the loopback network mode"
        );
    }

    /// NET-9・SEC-1(#1939): `Attachable` の launch は、フックが無ければ spawn の前に `Internal` で拒否し(多重防御)、
    /// フックがあれば spawn まで届く。
    #[test]
    fn net9_sec1_1939_attachable_launch_requires_the_hook_before_spawn() {
        let spec = spec_for("net-attach-launch", serde_json::json!({})).with_network(
            super::super::EffectiveNetwork::NewLoopback,
            LaunchNetworkMode::Attachable,
        );
        let ev = events();
        let mut l = launcher(FakeOps::new(&ev), rootless(), None);
        l.inner.launch_options = Some(
            options_with(&[], true, &[], LaunchIpcMode::Private)
                .with_network(LaunchNetworkMode::Attachable),
        );
        let err = l
            .launch(&spec, Duration::from_secs(1))
            .err()
            .expect("refused");
        assert_eq!(err.code(), ErrorCode::Internal);
        assert_eq!(
            err.message(),
            "the attachable network mode has no attach hook"
        );
        assert!(!ev.lock().unwrap().iter().any(|e| e.starts_with("spawn")));
        l.inner.netns_attach_hook = Some(Arc::new(NoopAttachHook));
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        p.terminate(Duration::from_secs(5)).expect("terminate");
        assert!(ev.lock().unwrap().iter().any(|e| e.starts_with("spawn")));
    }

    /// SEC-1(#3058): spec のモードと launcher のモードが食い違う(ラッパーの転送漏れ等)なら `FailedPrecondition`。
    #[test]
    fn sec1_network_mode_mismatch_is_refused_before_spawn() {
        let spec = spec_for("net-mismatch", serde_json::json!({}));
        let ev = events();
        let mut l = launcher(FakeOps::new(&ev), rootless(), None);
        l.inner.launch_options = Some(
            options_with(&[], true, &[], LaunchIpcMode::Private)
                .with_network(LaunchNetworkMode::Loopback),
        );
        let err = l
            .launch(&spec, Duration::from_secs(1))
            .err()
            .expect("refused");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "the launch spec was reconciled with a different network mode"
        );
        assert!(!ev.lock().unwrap().iter().any(|e| e.starts_with("spawn")));
    }

    /// NET-1・SEC-1（#3074）: 固定した netns の素性が起動オプションの参加先と違えば、spawn の前に `FailedPrecondition`。
    /// 同じ素性か、参加先を後で渡す印つきなら spawn まで進む。
    #[cfg(target_os = "linux")]
    #[test]
    fn net1_sec1_3074_pinned_netns_identity_mismatch_is_refused_before_spawn() {
        use std::os::unix::fs::MetadataExt;
        let file = std::fs::File::open("/dev/null").expect("open");
        let meta = file.metadata().expect("metadata");
        let fd = std::os::fd::OwnedFd::from(file);
        let join = |ino: u64| {
            let target = super::super::NetnsJoinTarget::new(
                "/run/n".into(),
                "/run/n/web".into(),
                meta.dev(),
                ino,
            )
            .expect("target");
            options_with(&[], true, &[], LaunchIpcMode::Private).with_netns_join(target)
        };
        let deferred =
            options_with(&[], true, &[], LaunchIpcMode::Private).with_deferred_netns_join();
        for (name, options, refused) in [
            ("other", join(meta.ino() + 1), true),
            ("same", join(meta.ino()), false),
            ("deferred", deferred, false),
        ] {
            let pinned = super::super::PinnedNetnsJoin::for_test(fd.try_clone().expect("clone"));
            let spec = spec_for("netns-identity", net_namespaces())
                .with_pinned_netns(Some(pinned))
                .with_network(
                    super::super::EffectiveNetwork::PinnedJoined,
                    LaunchNetworkMode::JoinPinned,
                );
            let ev = events();
            let mut l = launcher(FakeOps::new(&ev), rootless(), None);
            l.inner.launch_options = Some(options);
            let got = l.launch(&spec, Duration::from_secs(1));
            if refused {
                let err = got.err().expect("refused");
                assert_eq!(err.code(), ErrorCode::FailedPrecondition, "{name}");
                assert_eq!(
                    err.message(),
                    "the launch spec was pinned with a different network namespace identity"
                );
            }
            let spawned = ev.lock().unwrap().iter().any(|e| e.starts_with("spawn"));
            assert_eq!(spawned, !refused, "{name}");
        }
    }

    /// pod の共有 `/dev/shm` の元（試験用。`/proc/1234/ns/mnt` で素性 48:2）。
    fn pod_shm_source() -> super::super::PodShmSource {
        super::super::PodShmSource::new(std::path::PathBuf::from("/proc/1234/ns/mnt"), 48, 2)
            .expect("source")
    }

    /// 検証を通さずに固定した体の pod の共有 `/dev/shm`（実 fd は `/dev/null`。素性は 48:2）。
    fn pinned_pod_shm() -> super::super::PinnedPodShm {
        let fd = std::os::fd::OwnedFd::from(std::fs::File::open("/dev/null").expect("open"));
        super::super::PinnedPodShm::for_test(fd, (48, 2))
    }

    /// CRI-2・CORE-3・SEC-1（#4822）: pod の共有 `/dev/shm` ありの launch は、子へ渡す tmpfs 集合から既定の `/dev/shm` だけを
    /// 除く（他の件は残る）。Landlock の暗黙規則は元の集合から導いたまま（`/dev/shm` を含む `All`）。
    /// なしは元の集合のまま
    /// `["/dev/shm"]`（`oci4_launch_passes_no_binds_when_mounts_are_empty`）。restart 相当の 2 回目も同じ。
    #[test]
    fn cri2_4822_pod_shm_removes_only_the_default_dev_shm_from_the_child_tmpfs() {
        let options = options_with(&["/run"], true, &[], LaunchIpcMode::Private)
            .with_pod_shm(pod_shm_source())
            .expect("options");
        assert_eq!(
            options.implicit_dev_mounts(),
            crate::dev_mounts::ImplicitDevMounts::All
        );
        let spec = spec_for("pod-shm-trim", serde_json::json!({}))
            .with_pinned_pod_shm(Some(pinned_pod_shm()));
        let ev = events();
        let ops = FakeOps::new(&ev);
        let seen = Arc::clone(&ops.seen);
        let mut l = launcher(ops, rootless(), None);
        l.inner.launch_options = Some(options);
        for _ in 0..2 {
            let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
            p.terminate(Duration::from_secs(5)).expect("terminate");
        }
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![(None, vec!["/run".to_owned()]); 2]
        );
    }

    /// CRI-2・SEC-1（#4822）: spec の固定と起動オプションの pod shm は対でしか成り立たない。ラッパーの転送漏れ（options あり・
    /// spec なし）も、逆（options なし・spec あり）も、spawn の前に `FailedPrecondition`。
    #[test]
    fn cri2_4822_pod_shm_pairing_mismatch_is_refused_before_spawn() {
        let with_options = options_with(&[], true, &[], LaunchIpcMode::Private)
            .with_pod_shm(pod_shm_source())
            .expect("options");
        let without_options = options_with(&[], true, &[], LaunchIpcMode::Private);
        let cases = [
            (
                "pod-shm-lost",
                spec_for("pod-shm-lost", serde_json::json!({})),
                with_options,
            ),
            (
                "pod-shm-extra",
                spec_for("pod-shm-extra", serde_json::json!({}))
                    .with_pinned_pod_shm(Some(pinned_pod_shm())),
                without_options,
            ),
        ];
        for (name, spec, options) in cases {
            let ev = events();
            let mut l = launcher(FakeOps::new(&ev), rootless(), None);
            l.inner.launch_options = Some(options);
            let err = l.launch(&spec, Duration::from_secs(1)).err().expect(name);
            assert_eq!(err.code(), ErrorCode::FailedPrecondition, "{name}");
            assert_eq!(
                err.message(),
                "the launch spec was reconciled with a different pod shm source",
                "{name}"
            );
            assert!(!ev.lock().unwrap().iter().any(|e| e.starts_with("spawn")));
        }
    }

    /// CRI-2・SEC-1（#4822）: 固定した期待の素性と起動オプションの pod shm の素性が違えば、spawn の前に `FailedPrecondition`。
    #[test]
    fn cri2_4822_pod_shm_identity_mismatch_is_refused_before_spawn() {
        // 起動オプション側は 48:2、固定側は 48:3。
        let options = options_with(&[], true, &[], LaunchIpcMode::Private)
            .with_pod_shm(pod_shm_source())
            .expect("options");
        let fd = std::os::fd::OwnedFd::from(std::fs::File::open("/dev/null").expect("open"));
        let pinned = super::super::PinnedPodShm::for_test(fd, (48, 3));
        let spec =
            spec_for("pod-shm-identity", serde_json::json!({})).with_pinned_pod_shm(Some(pinned));
        let ev = events();
        let mut l = launcher(FakeOps::new(&ev), rootless(), None);
        l.inner.launch_options = Some(options);
        let err = l
            .launch(&spec, Duration::from_secs(1))
            .err()
            .expect("refused");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "the launch spec was pinned with a different pod shm identity"
        );
        assert!(!ev.lock().unwrap().iter().any(|e| e.starts_with("spawn")));
    }

    /// GPU-2・SEC-1: 起動オプションの CDI の mounts が spec の `mounts[]` の末尾に無ければ(ラッパーが転送せず start が足して
    /// いない)、spawn の前に `FailedPrecondition`。同じ指定が末尾にあれば spawn まで進む。
    #[test]
    fn gpu2_cdi_mounts_missing_from_spec_are_refused_before_spawn() {
        let cdi = super::super::config::OciMount::bind(
            "/opt/cdi",
            std::path::Path::new("/usr/lib/cdi"),
            vec!["bind".into(), "ro".into()],
        )
        .expect("cdi mount");
        let options = options_with(&[], true, &[], LaunchIpcMode::Private)
            .with_cdi_mounts(vec![cdi])
            .expect("options");
        let ev = events();
        let mut l = launcher(FakeOps::new(&ev), rootless(), None);
        l.inner.launch_options = Some(options);
        let err = l
            .launch(
                &spec_for("cdi-missing", serde_json::json!({})),
                Duration::from_secs(1),
            )
            .err()
            .expect("refused");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "the launch spec does not carry the CDI mounts of the launch options"
        );
        assert!(!ev.lock().unwrap().iter().any(|e| e.starts_with("spawn")));

        let carried = spec_with_mounts(
            "cdi-carried",
            serde_json::json!({}),
            serde_json::json!([{"destination": "/opt/cdi", "type": "bind",
                                "source": "/usr/lib/cdi", "options": ["bind", "ro"]}]),
        );
        l.launch(&carried, Duration::from_secs(1))
            .expect("launched");
        assert!(ev.lock().unwrap().iter().any(|e| e.starts_with("spawn")));
    }

    /// 対象の代わりの実プロセス（pidfd の生死だけを使う。#4819）。
    fn pid_target_child(wait: bool) -> (std::process::Child, std::os::fd::OwnedFd) {
        let mut child = std::process::Command::new(if wait { "true" } else { "sleep" })
            .args(if wait { vec![] } else { vec!["60"] })
            .spawn()
            .expect("spawn");
        let pidfd = crate::sys::pidfd_open(child.id()).expect("pidfd");
        if wait {
            child.wait().expect("wait");
        }
        (child, pidfd)
    }

    /// `/dev/null` の複製（素性は (dev, ino) が `/dev/null` のもの）。
    fn null_fd() -> std::os::fd::OwnedFd {
        std::fs::File::open("/dev/null").expect("open").into()
    }

    /// `/dev/null` の (dev, ino)。
    fn null_identity() -> (u64, u64) {
        use std::os::unix::fs::MetadataExt as _;
        let m = std::fs::metadata("/dev/null").expect("stat");
        (m.dev(), m.ino())
    }

    /// CRI-2・CORE-3・SEC-1・SEC-5（#4819）: pid の TARGET の launch の対の検査。spec が固定していない（ラッパーの転送漏れ）・
    /// 素性が違う場合は `FailedPrecondition` の固定文言、対象が終了済みなら "has exited"。いずれも spawn の前。
    #[test]
    fn cri2_4819_pid_target_pairing_and_liveness_are_refused_before_spawn() {
        let identity = null_identity();
        let (mut live, live_fd) = pid_target_child(false);
        let (_gone, gone_fd) = pid_target_child(true);
        let target = |fd, id| super::super::PinnedPidTarget::for_test(fd, null_fd(), id);
        let join =
            || super::super::NamespaceJoin::for_test_with_pid(null_fd(), null_fd(), null_fd());
        let cases = [
            (
                "lost",
                spec_for("pid-target-lost", serde_json::json!({})),
                target(live_fd.try_clone().expect("dup"), identity),
                "the launch spec was reconciled with a different pid namespace target",
            ),
            (
                "identity",
                spec_for("pid-target-identity", serde_json::json!({}))
                    .with_namespace_join(Some(join())),
                target(
                    live_fd.try_clone().expect("dup"),
                    (identity.0, identity.1 + 1),
                ),
                "the launch spec was reconciled with a different pid namespace target",
            ),
            (
                "exited",
                spec_for("pid-target-exited", serde_json::json!({}))
                    .with_namespace_join(Some(join())),
                target(gone_fd, identity),
                "the pid namespace target has exited",
            ),
        ];
        for (name, spec, target, message) in cases {
            let ev = events();
            let mut l = launcher(FakeOps::new(&ev), rootless(), None);
            l.inner.launch_options =
                Some(options_with(&[], true, &[], LaunchIpcMode::Private).with_pid_target(target));
            let err = l.launch(&spec, Duration::from_secs(1)).err().expect(name);
            assert_eq!(err.code(), ErrorCode::FailedPrecondition, "{name}");
            assert_eq!(err.message(), message, "{name}");
            assert!(!ev.lock().unwrap().iter().any(|e| e.starts_with("spawn")));
        }
        let _ = live.kill();
        let _ = live.wait();
    }

    /// SUP-8・SEC-1: `--init` と既存の pid ns への参加（pod の共有・TARGET）の併用は spawn の前に `InvalidArgument`。
    #[test]
    fn sup8_511_init_with_joined_pid_namespace_is_refused_before_spawn() {
        let (mut live, live_fd) = pid_target_child(false);
        let join =
            || super::super::NamespaceJoin::for_test_with_pid(null_fd(), null_fd(), null_fd());
        let base = || options_with(&[], true, &[], LaunchIpcMode::Private).with_init(true);
        let target = super::super::PinnedPidTarget::for_test(live_fd, null_fd(), null_identity());
        for (name, options) in [("pod", base()), ("target", base().with_pid_target(target))] {
            let spec =
                spec_for("init-pid-join", serde_json::json!({})).with_namespace_join(Some(join()));
            let ev = events();
            let mut l = launcher(FakeOps::new(&ev), rootless(), None);
            l.inner.launch_options = Some(options);
            let err = l.launch(&spec, Duration::from_secs(1)).err().expect(name);
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{name}");
            assert_eq!(
                err.message(),
                "init cannot be combined with joining an existing pid namespace",
                "{name}"
            );
            assert!(!ev.lock().unwrap().iter().any(|e| e.starts_with("spawn")));
        }
        let _ = live.kill();
        let _ = live.wait();
    }

    /// `mounts[]` に `/dev/shm`（ディレクトリ）と `/dev/termination-log`（ファイル）の bind を持つ spec 用の JSON（#4888）。
    fn dev_bind_json(dests: &[&str]) -> serde_json::Value {
        serde_json::Value::Array(
            dests
                .iter()
                .map(|d| {
                    serde_json::json!({
                        "destination": d, "type": "bind", "source": "/srv/host-dev", "options": ["rbind"]
                    })
                })
                .collect(),
        )
    }

    /// CRI-2・OCI-4・SEC-1・CORE-5（#4888）: `/dev/shm` の bind は暗黙の `/dev/shm` の tmpfs を載せない。子へ渡す tmpfs は空で、
    /// Landlock の暗黙規則は `WithoutShm`（`/dev/shm` の規則は bind 側の `Mount{index}` が担う）。restart 相当の 2 回目も同じ。
    #[test]
    fn cri2_4888_bind_dev_shm_drops_the_implicit_tmpfs_and_uses_without_shm() {
        let spec = spec_with_mounts(
            "bind-shm",
            serde_json::json!({}),
            dev_bind_json(&["/dev/shm"]),
        );
        let ops = FakeOps::new(&events());
        let (seen, implicit) = (Arc::clone(&ops.seen), Arc::clone(&ops.seen_implicit));
        let l = launcher(ops, rootless(), None);
        for _ in 0..2 {
            let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
            p.terminate(Duration::from_secs(5)).expect("terminate");
        }
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![(Some(vec!["/dev/shm".to_owned()]), Vec::<String>::new()); 2]
        );
        assert_eq!(
            implicit.lock().unwrap().clone(),
            vec![ImplicitDevMounts::WithoutShm; 2]
        );
    }

    /// CRI-2・OCI-4・SEC-1（#4888）: `/dev/termination-log` だけの bind は暗黙の `/dev/shm` を保つ（tmpfs は `["/dev/shm"]`・`All`）。
    #[test]
    fn cri2_4888_bind_termination_log_keeps_the_implicit_dev_shm() {
        let spec = spec_with_mounts(
            "bind-term",
            serde_json::json!({}),
            dev_bind_json(&["/dev/termination-log"]),
        );
        let ops = FakeOps::new(&events());
        let (seen, implicit) = (Arc::clone(&ops.seen), Arc::clone(&ops.seen_implicit));
        let l = launcher(ops, rootless(), None);
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        p.terminate(Duration::from_secs(5)).expect("terminate");
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![(
                Some(vec!["/dev/termination-log".to_owned()]),
                vec!["/dev/shm".to_owned()]
            )]
        );
        assert_eq!(
            implicit.lock().unwrap().clone(),
            vec![ImplicitDevMounts::All]
        );
    }

    /// CRI-2・OCI-4・SEC-1（#4888）: `--ipc=host` と `/dev/shm` の bind の併用は通る（tmpfs なし・`WithoutShm`）。
    #[test]
    fn cri2_4888_host_ipc_with_bind_dev_shm_is_accepted() {
        let spec = spec_with_mounts(
            "bind-shm-host",
            serde_json::json!({}),
            dev_bind_json(&["/dev/shm"]),
        );
        let ops = FakeOps::new(&events());
        let (seen, implicit) = (Arc::clone(&ops.seen), Arc::clone(&ops.seen_implicit));
        let mut l = launcher(ops, rootless(), None);
        l.inner.launch_options = Some(options_with(&[], false, &[], LaunchIpcMode::Host));
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        p.terminate(Duration::from_secs(5)).expect("terminate");
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![(Some(vec!["/dev/shm".to_owned()]), Vec::<String>::new())]
        );
        assert_eq!(
            implicit.lock().unwrap().clone(),
            vec![ImplicitDevMounts::WithoutShm]
        );
    }

    /// CRI-2・OCI-4・SEC-1・SEC-4（#4888）: `/dev/shm` の bind と、既定と違う `/dev/shm` の tmpfs（`--shm-size`）・配下の tmpfs・
    /// pod の共有 `/dev/shm` の併用は、`OverlapsTmpfs` の固定文言で `InvalidArgument`。Landlock の ruleset 生成・spawn より前
    /// （`landlock`・`spawn` のイベントなし）に、監査の `Mount` 記録が宛先つきで 1 件残る。
    #[test]
    fn cri2_4888_bind_dev_shm_conflicts_are_refused_with_an_audit_record_before_landlock() {
        use crate::tmpfs::{TmpfsMountSpec, TmpfsSize};
        let sized = {
            let mut t = TmpfsMountSet::new();
            t.push(
                TmpfsMountSpec::dev_shm(TmpfsSize::from_bytes(1 << 20).expect("size"))
                    .expect("shm"),
            )
            .expect("push");
            LaunchOptions::new(t, InjectedFileSet::new(), LaunchIpcMode::Private).expect("options")
        };
        let sub = options_with(&["/dev/shm/sub"], true, &[], LaunchIpcMode::Private);
        let pod = options_with(&[], true, &[], LaunchIpcMode::Private)
            .with_pod_shm(pod_shm_source())
            .expect("options");
        let cases = [
            ("shm-size", sized, false),
            ("under-shm", sub, false),
            ("pod-shm", pod, true),
        ];
        for (name, options, pinned) in cases {
            let mut spec = spec_with_mounts(
                &format!("bind-shm-{name}"),
                serde_json::json!({}),
                dev_bind_json(&["/dev/shm"]),
            );
            if pinned {
                spec = spec.with_pinned_pod_shm(Some(pinned_pod_shm()));
            }
            let ev = events();
            let sink = Arc::new(CollectSink {
                records: std::sync::Mutex::new(Vec::new()),
                fail: false,
            });
            let mut l = ProductionLauncher {
                inner: Inner::new(
                    Box::new(FakeOps::new(&ev)),
                    rootless(),
                    None,
                    Arc::clone(&sink) as Arc<dyn AuditSink>,
                    None,
                ),
            };
            l.inner.launch_options = Some(options);
            let err = l.launch(&spec, Duration::from_secs(1)).err().expect(name);
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{name}");
            assert_eq!(
                err.message(),
                "mounts[0]: bind mount destination overlaps a tmpfs mount",
                "{name}"
            );
            let events = ev.lock().unwrap().clone();
            assert!(
                !events
                    .iter()
                    .any(|e| e == "landlock" || e.starts_with("spawn")),
                "{name}: {events:?}"
            );
            let records = sink.records.lock().unwrap();
            assert_eq!(records.len(), 1, "{name}");
            let line = format!("{:?}", records[0]);
            assert!(line.contains("/dev/shm"), "{name}: {line}");
            assert!(!line.contains("host-dev"), "{name}: {line}");
        }
    }

    /// OCI-4・CORE-5・SEC-1・SEC-4（#4718）: start が許可表で受けた暗黙の項目（runc の既定の `/proc`・`/dev`・
    /// `/dev/pts`・`/dev/shm`）は Landlock の段で拒否されずに spawn する。記録した Landlock の規則と監査の記録は
    /// `mounts[]` が空の spec と同一（受けた項目で権利が広がらない）。
    #[test]
    fn oci4_4718_accepted_implicit_mounts_pass_landlock_with_identical_rules() {
        let launch_rules = |name: &str, mounts: serde_json::Value| {
            let spec = spec_with_mounts(name, serde_json::json!({}), mounts);
            assert!(spec.bind_mounts().is_empty());
            let ev = events();
            let sink = Arc::new(CollectSink {
                records: std::sync::Mutex::new(Vec::new()),
                fail: false,
            });
            let l = ProductionLauncher {
                inner: Inner::new(
                    Box::new(FakeOps::new(&ev)),
                    rootless(),
                    None,
                    Arc::clone(&sink) as Arc<dyn AuditSink>,
                    None,
                ),
            };
            let p = l.launch(&spec, Duration::from_secs(1)).expect("launched");
            let events = ev.lock().unwrap().clone();
            assert_eq!(
                events.iter().filter(|e| e.starts_with("spawn")).count(),
                1,
                "{name}: {events:?}"
            );
            // 監査の記録（環境の Landlock ABI による縮退など）も暗黙分だけの起動と同じで、mount の拒否は増えない。
            let audited: Vec<_> = sink
                .records
                .lock()
                .unwrap()
                .iter()
                .map(|r| format!("{:?}", r.event()))
                .collect();
            (
                p.launch_isolation().expect("record").landlock().clone(),
                audited,
            )
        };
        // 既定の起動は tty の gid を写さないため、`/dev/pts` は `gid=5` を持たない形（#4717 の許可表）。
        let runc = launch_rules(
            "implicit-accepted",
            serde_json::json!([
                {"destination": "/proc", "type": "proc", "source": "proc"},
                {"destination": "/dev", "type": "tmpfs", "source": "tmpfs",
                 "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]},
                {"destination": "/dev/pts", "type": "devpts", "source": "devpts",
                 "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"]},
                {"destination": "/dev/shm", "type": "tmpfs", "source": "shm",
                 "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"]}
            ]),
        );
        let empty = launch_rules("implicit-empty", serde_json::json!([]));
        // root と暗黙の `/dev`・`/dev/pts`・`/dev/shm` の 4 本だけ。
        assert_eq!(empty.0.rules().len(), 4);
        assert_eq!(runc, empty);
    }

    /// 端末つき config の spec（`start` が `with_terminal(true)` を載せたもの相当）。
    fn terminal_spec(name: &str) -> LaunchSpec {
        spec_for(name, serde_json::json!({})).with_terminal(true)
    }

    /// CRI-6(#4070): builder の既定は端末対応なし。`with_terminal_support` で有効になる。
    #[test]
    fn cri6_4070_builder_terminal_support_defaults_off() {
        let l = launcher(FakeOps::new(&events()), rootless(), None);
        assert!(!l.supports_terminal());
        let mut l = l;
        l.inner.terminal_support = true;
        assert!(l.supports_terminal());
    }

    /// CRI-6・SEC-1(#4070): opt-in の無い launcher は端末つきの spec を fork の前に `FailedPrecondition` で断る(多重防御)。
    #[test]
    fn cri6_4070_launch_rejects_terminal_spec_without_opt_in() {
        let ev = events();
        let l = launcher(FakeOps::new(&ev), rootless(), None);
        let err = l
            .launch(&terminal_spec("tty-no-opt-in"), Duration::from_secs(1))
            .err()
            .expect("refused");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "the launcher has not opted in to terminal support"
        );
        assert!(!ev.lock().unwrap().iter().any(|e| e.starts_with("spawn")));
    }

    /// CRI-6・SUP-7・SEC-1: 端末つき spec と stdin Pipe の併用は fork の前に `InvalidArgument` で断る。
    #[test]
    fn cri6_4069_launch_rejects_terminal_with_stdin_pipe() {
        let ev = events();
        let mut l = launcher(FakeOps::new(&ev), rootless(), None);
        l.inner.terminal_support = true;
        l.inner.launch_options = Some(
            LaunchOptions::try_default()
                .expect("default")
                .with_stdin(LaunchStdinMode::Pipe),
        );
        let err = l
            .launch(&terminal_spec("tty-stdin-pipe"), Duration::from_secs(1))
            .err()
            .expect("refused");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "stdin pipe cannot be combined with a terminal; write to the pty master instead"
        );
        assert!(!ev.lock().unwrap().iter().any(|e| e.starts_with("spawn")));
    }

    /// OCI-2・SUP-6・#5467: spawn が照合済みの `/` の識別子を返したら、分離の記録の root はその値になる
    /// （返さなければ rootfs の fd の値のまま。`sup6_launch_isolation_is_recorded_from_the_same_ruleset`）。
    #[test]
    fn oci2_5467_launch_records_the_verified_overlay_root() {
        let root = crate::launch_isolation::RootIdentity::new(0x42, 7);
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.give_root_identity = Some(root);
        let l = launcher(ops, rootless(), None);
        let spec = spec_for("overlay-root", serde_json::json!({}))
            .with_rootfs_overlay(Some(overlay_pins("root")));
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        assert_eq!(p.launch_isolation().expect("record").root(), root);
    }

    /// OCI-2・SUP-6(#5467): overlay の仕様で spawn が `/` の識別子を返さなければ、fork 前の rootfs の fd の値で
    /// 記録せず、PID 1 を回収して `Internal` で拒否する（fail-closed）。
    #[test]
    fn oci2_5467_overlay_launch_without_root_identity_is_refused() {
        let ev = events();
        let l = launcher(FakeOps::new(&ev), rootless(), None);
        let spec = spec_for("overlay-no-root", serde_json::json!({}))
            .with_rootfs_overlay(Some(overlay_pins("no-root")));
        let err = l
            .launch(&spec, Duration::from_secs(1))
            .err()
            .expect("refused");
        // reject_child_with が前半の文言へ回収済みの接尾辞を足す。
        assert_eq!(
            err.message(),
            "the rootfs overlay launch did not report the root identity and was terminated"
        );
        assert_eq!(
            (err.code(), err.message()),
            (
                ErrorCode::Internal,
                format!("{OVERLAY_NO_ROOT_IDENTITY} and was terminated").as_str()
            )
        );
    }

    /// SUP-3・OCI-2・SEC-1(#5468): overlay の仕様の再 launch のロックは bundle の所有ロックで、他が持つ間は拒み、
    /// drop で外れる。overlay なしの仕様は bundle に触れない。
    #[test]
    fn sup3_oci2_5468_relaunch_lock_excludes_other_bundle_holders() {
        use super::super::launch::BundleLock;
        let (_scratch, dir) =
            crate::test_support::scratch_child("fandhe-launcher-ov-relaunch-lock", "d");
        let plain = spec_for("relaunch-plain", serde_json::json!({}));
        let overlay = plain
            .clone()
            .with_rootfs_overlay(Some(overlay_pins_in(&dir)));
        let bundle = dir.join("b");
        let busy = (
            ErrorCode::FailedPrecondition,
            "container start is in progress in another process",
        );

        let held = overlay.lock_for_relaunch(Duration::ZERO).expect("free");
        let err = BundleLock::acquire(&bundle).expect_err("held by the relaunch");
        assert_eq!((err.code(), err.message()), busy);
        drop(held);

        let other = BundleLock::acquire(&bundle).expect("released on drop");
        let err = overlay
            .lock_for_relaunch(Duration::ZERO)
            .expect_err("held by a start");
        assert_eq!((err.code(), err.message()), busy);
        assert_eq!(
            err.detail(),
            Some(crate::traits::ErrorDetail::BundleLockBusy)
        );
        let _plain = plain.lock_for_relaunch(Duration::ZERO).expect("no lock");
        // 待ちの間に放されれば取れる。
        let holder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(other);
        });
        let _again = overlay
            .lock_for_relaunch(Duration::from_secs(10))
            .expect("released while waiting");
        holder.join().expect("holder");
    }

    /// OCI-2(#5395): 固定した 3 層は絶対パス（upper・work は bundle を前置）と、それぞれの実体の fd を返す。
    #[test]
    fn oci2_5395_overlay_pins_expose_paths_and_fds() {
        use std::os::unix::fs::MetadataExt as _;
        let (_scratch, dir) = crate::test_support::scratch_child("fandhe-launcher-ov-paths", "d");
        let pins = overlay_pins_in(&dir);
        let want = [
            dir.join("lower"),
            dir.join("b/ov/upper"),
            dir.join("b/ov/work"),
        ];
        assert_eq!(pins.paths(), [&*want[0], &*want[1], &*want[2]]);
        for (fd, path) in pins.fds().into_iter().zip(&want) {
            let pinned = std::fs::File::from(fd.try_clone_to_owned().unwrap())
                .metadata()
                .unwrap();
            let actual = std::fs::metadata(path).unwrap();
            assert_eq!((pinned.dev(), pinned.ino()), (actual.dev(), actual.ino()));
        }
        assert_eq!(pins.clone(), pins);
        assert_ne!(overlay_pins_in(&dir), pins);
    }

    /// overlay の 3 層を一時ディレクトリで固定する（lower は bundle の外、upper・work は bundle の中。#5395）。
    fn overlay_pins(name: &str) -> super::super::rootfs_overlay_pin::RootfsOverlayPins {
        let (_scratch, dir) =
            crate::test_support::scratch_child(&format!("fandhe-launcher-ov-{name}"), "d");
        overlay_pins_in(&dir)
    }

    fn overlay_pins_in(dir: &Path) -> super::super::rootfs_overlay_pin::RootfsOverlayPins {
        let bundle = dir.join("b");
        for d in ["b/rootfs", "b/ov/upper", "b/ov/work", "lower"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        let rootfs =
            super::super::launch::RootfsDir::pin(&bundle, &bundle.join("rootfs")).expect("pin");
        let record = crate::traits::RootfsOverlayRecord::new(
            dir.join("lower"),
            "ov/upper".into(),
            "ov/work".into(),
        )
        .expect("record");
        super::super::rootfs_overlay_pin::pin_rootfs_overlay(&bundle, &rootfs, &record)
            .expect("pins")
    }

    /// CRI-6(#4070): opt-in 済みの launcher は子が返した pty の master をハンドルに持たせ、1 回だけ取り出せる。
    #[test]
    fn cri6_4070_launch_hands_pty_master_to_the_handle() {
        let ev = events();
        let mut ops = FakeOps::new(&ev);
        ops.give_pty_master = true;
        let mut l = launcher(ops, rootless(), None);
        l.inner.terminal_support = true;
        let p = l
            .launch(&terminal_spec("tty-opt-in"), Duration::from_secs(1))
            .expect("launch");
        assert!(p.take_pty_master().is_some());
        assert!(p.take_pty_master().is_none());
        p.terminate(Duration::from_secs(5)).expect("terminate");
    }

    /// NET-6(#3058): 起動オプション未指定の `network_mode` は `FromConfig`。
    #[test]
    fn net6_default_network_mode_is_from_config() {
        let l = launcher(FakeOps::new(&events()), rootless(), None);
        assert_eq!(l.network_mode(), LaunchNetworkMode::FromConfig);
    }

    /// SUP-12・CORE-5(#2625): 利用者指定の tmpfs(`/run`)は Landlock のルールと分離の記録にも書き込み可能で載る。
    #[test]
    fn sup12_user_tmpfs_is_writable_in_landlock_rules_and_record() {
        use crate::launch_isolation::RecordedTarget;
        let spec = spec_for("opts-landlock-tmpfs", serde_json::json!({}));
        let mut l = launcher(FakeOps::new(&events()), rootless(), None);
        l.inner.launch_options = Some(options_with(&["/run"], true, &[], LaunchIpcMode::Private));
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        let record = p.launch_isolation().expect("record");
        let rules: Vec<(String, u64)> = record
            .landlock()
            .rules()
            .iter()
            .filter_map(|r| match r.target() {
                RecordedTarget::Tmpfs { destination } => {
                    Some((destination.as_str().to_owned(), r.allowed()))
                }
                _ => None,
            })
            .collect();
        let run = rules.iter().find(|(d, _)| d == "/run").expect("/run rule");
        let write = crate::landlock::AccessFs::WRITE.bits();
        assert_eq!(run.1 & write, write);
        assert!(rules.iter().all(|(d, _)| d != "/dev/shm"));
        p.terminate(Duration::from_secs(5)).expect("terminate");
    }

    /// SUP-12・CORE-5・SEC-2(#2714): 読み取り専用 root では、分離の記録で WRITE を持つ宛先が利用者 tmpfs(`/run`)と
    /// 暗黙の `/dev` 系だけになり、root は READ(0x000D)のまま。`--ipc=host` では `/dev/shm` が外れる。
    #[test]
    fn sup12_readonly_root_user_tmpfs_is_writable_only_at_destination() {
        use crate::launch_isolation::RecordedTarget;
        let write = crate::landlock::AccessFs::WRITE.bits();
        for (shm, ipc, want) in [
            (
                true,
                LaunchIpcMode::Private,
                vec!["/dev", "/dev/pts", "/dev/shm", "/run"],
            ),
            (false, LaunchIpcMode::Host, vec!["/dev", "/dev/pts", "/run"]),
        ] {
            let spec = spec_with_root_readonly(
                "opts-ro-root-tmpfs",
                true,
                serde_json::json!({}),
                serde_json::json!([]),
                &["/bin/echo", "hi"],
                &["PATH=/bin"],
                (0, 0),
            );
            let mut l = launcher(FakeOps::new(&events()), rootless(), None);
            l.inner.launch_options = Some(options_with(&["/run"], shm, &[], ipc));
            let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
            let record = p.launch_isolation().expect("record");
            let rules = record.landlock().rules();
            let root = rules
                .iter()
                .find(|r| matches!(r.target(), RecordedTarget::Root))
                .expect("root rule");
            assert_eq!(root.allowed(), 0x000D);
            let run = rules
                .iter()
                .find(|r| {
                    matches!(r.target(), RecordedTarget::Tmpfs { destination }
                        if destination.as_str() == "/run")
                })
                .expect("/run rule");
            assert_eq!(run.allowed() & write, write);
            let mut writable: Vec<&str> = rules
                .iter()
                .filter(|r| r.allowed() & write != 0)
                .map(|r| r.target().as_str())
                .collect();
            writable.sort();
            assert_eq!(writable, want);
            p.terminate(Duration::from_secs(5)).expect("terminate");
        }
    }

    /// SUP-12・CORE-5(#2625): `ro` の利用者 tmpfs は書き込み可能な root の下でも起動でき、Landlock のルールには載らない。
    #[test]
    fn sup12_read_only_user_tmpfs_launches_without_a_landlock_rule() {
        use crate::launch_isolation::RecordedTarget;
        let spec = spec_for("opts-landlock-ro-tmpfs", serde_json::json!({}));
        let mut l = launcher(FakeOps::new(&events()), rootless(), None);
        let mut opts = options_with(&["/ro"], true, &[], LaunchIpcMode::Private);
        let mut tmpfs = TmpfsMountSet::new();
        for m in opts.tmpfs().mounts() {
            let mut m = m.clone();
            m.read_only = m.destination.as_str() == "/ro";
            tmpfs.push(m).expect("push");
        }
        opts = LaunchOptions::new(tmpfs, InjectedFileSet::new(), LaunchIpcMode::Private)
            .expect("options");
        l.inner.launch_options = Some(opts);
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        let record = p.launch_isolation().expect("record");
        let tmpfs_rules = record
            .landlock()
            .rules()
            .iter()
            .filter(|r| matches!(r.target(), RecordedTarget::Tmpfs { .. }))
            .count();
        assert_eq!(tmpfs_rules, 0);
        p.terminate(Duration::from_secs(5)).expect("terminate");
    }

    /// GPU-2・CORE-6: 起動オプションの CDI のノードは要求の順のまま launch ごとに spawn へ渡る(再 launch も同じ)。既定は空。
    #[test]
    fn gpu2_core6_launch_passes_cdi_nodes_to_spawn() {
        let spec = spec_for("cdi-opt", serde_json::json!({}));
        let ops = FakeOps::new(&events());
        let seen = Arc::clone(&ops.seen_cdi);
        let mut l = launcher(ops, rootless(), None);
        l.launch(&spec, Duration::from_secs(1))
            .expect("default")
            .terminate(Duration::from_secs(5))
            .expect("terminate");

        let node = |path| crate::exec::CdiDeviceNodeSpec {
            path,
            host_path: path,
            kind: crate::exec::CdiNodeKind::Char,
            major: 195,
            minor: 0,
            file_mode: None,
            uid: None,
            gid: None,
            permissions: None,
        };
        let map = crate::rootless::single_id_mapping(1000).expect("map");
        l.inner.launch_options = Some(
            LaunchOptions::try_default()
                .expect("default")
                .with_cdi_device_nodes(
                    &[node("/dev/fc-b"), node("/dev/dri/fc-a")],
                    crate::exec::DevptsGidSource::Rootless(&map),
                )
                .expect("cdi"),
        );
        for _ in 0..2 {
            l.launch(&spec, Duration::from_secs(1))
                .expect("cdi launch")
                .terminate(Duration::from_secs(5))
                .expect("terminate");
        }
        let want = vec!["/dev/fc-b".to_owned(), "/dev/dri/fc-a".to_owned()];
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![vec![], want.clone(), want]
        );
    }

    struct NoopPrePivotHook;

    impl super::super::PrePivotHook for NoopPrePivotHook {
        fn run(&self, _rootfs: &std::path::Path) -> Result<(), TraitError> {
            Ok(())
        }
    }

    /// GPU-2・#5573: builder で注入した pivot 前の hook は launch ごとに spawn へ渡る(再 launch も同じ)。未指定なら渡らない。
    #[test]
    fn gpu2_5573_launch_passes_pre_pivot_hook_to_spawn() {
        let spec = spec_for("cdi-hook", serde_json::json!({}));
        let ops = FakeOps::new(&events());
        let seen = Arc::clone(&ops.seen_hook);
        let mut l = launcher(ops, rootless(), None);
        l.launch(&spec, Duration::from_secs(1))
            .expect("no hook")
            .terminate(Duration::from_secs(5))
            .expect("terminate");
        l.inner.pre_pivot_hook = Some(Arc::new(NoopPrePivotHook));
        for _ in 0..2 {
            l.launch(&spec, Duration::from_secs(1))
                .expect("hook launch")
                .terminate(Duration::from_secs(5))
                .expect("terminate");
        }
        assert_eq!(seen.lock().unwrap().clone(), vec![false, true, true]);
        let built = ProductionLauncher::builder()
            .pre_pivot_hook(Arc::new(NoopPrePivotHook))
            .privilege(IsolationPrivilege::RootlessSingleId)
            .audit_sink(Arc::new(NullSink))
            .build()
            .expect("build");
        assert!(built.inner.pre_pivot_hook.is_some());
    }

    /// GPU-2・SEC-5: CDI のノードがあれば rootless の 2 種だけを通し、ノードが無ければ権限モデルを問わない。
    #[test]
    fn gpu2_sec5_cdi_privilege_pairing() {
        let map = crate::rootless::single_id_mapping(1000).expect("map");
        let node = crate::exec::CdiDeviceNodeSpec {
            path: "/dev/fc-a",
            host_path: "/dev/fc-a",
            kind: crate::exec::CdiNodeKind::Char,
            major: 195,
            minor: 0,
            file_mode: None,
            uid: None,
            gid: None,
            permissions: None,
        };
        let plain = LaunchOptions::try_default().expect("default");
        let cdi = plain
            .clone()
            .with_cdi_device_nodes(&[node], crate::exec::DevptsGidSource::Rootless(&map))
            .expect("cdi");
        for privilege in [
            IsolationPrivilege::RootlessSingleId,
            IsolationPrivilege::RootlessSubordinateIds,
            IsolationPrivilege::RootfulHostRoot,
        ] {
            assert!(check_cdi_privilege(privilege, None).is_ok());
            assert!(check_cdi_privilege(privilege, Some(&plain)).is_ok());
            let with_nodes = check_cdi_privilege(privilege, Some(&cdi)).map_err(|e| e.code());
            let want = if privilege == IsolationPrivilege::RootfulHostRoot {
                Err(ErrorCode::FailedPrecondition)
            } else {
                Ok(())
            };
            assert_eq!(with_nodes, want, "{privilege:?}");
        }
    }

    /// GPU-2・CORE-6・SEC-5: rootless 以外の権限モデルで CDI のノードがあれば、launch の冒頭で spawn の前に
    /// `FailedPrecondition`(rootful の恒久拒否の `PermissionDenied` より先)。ノードが無ければ従来どおりの拒否。
    #[test]
    fn gpu2_sec5_rootful_launch_with_cdi_nodes_fails_before_spawn() {
        let spec = spec_for("cdi-rootful", serde_json::json!({}));
        let ops = FakeOps::new(&events());
        let seen = Arc::clone(&ops.seen_cdi);
        let mut l = launcher(ops, IsolationPrivilege::RootfulHostRoot, None);
        let plain = l
            .launch(&spec, Duration::from_secs(1))
            .err()
            .expect("rootful");
        assert_eq!(plain.code(), ErrorCode::PermissionDenied);

        let map = crate::rootless::single_id_mapping(1000).expect("map");
        let node = crate::exec::CdiDeviceNodeSpec {
            path: "/dev/fc-a",
            host_path: "/dev/fc-a",
            kind: crate::exec::CdiNodeKind::Char,
            major: 195,
            minor: 0,
            file_mode: None,
            uid: None,
            gid: None,
            permissions: None,
        };
        l.inner.launch_options = Some(
            LaunchOptions::try_default()
                .expect("default")
                .with_cdi_device_nodes(&[node], crate::exec::DevptsGidSource::Rootless(&map))
                .expect("cdi"),
        );
        let err = l
            .launch(&spec, Duration::from_secs(1))
            .err()
            .expect("rootful cdi");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "CDI device nodes are bound from the host only in rootless mode"
        );
        assert!(seen.lock().unwrap().is_empty());
    }

    /// SUP-7・CRI-6(#4069): 既定の launch は spawn に `Null` を渡し `take_stdin` が `None`。`Pipe` の launch は
    /// `Pipe` を渡し、`take_stdin` が 1 回だけ `Some`。再 launch はそれぞれ別の書き込み端(別の pipe)を返す。
    #[test]
    fn sup7_cri6_4069_launch_opens_stdin_only_when_requested() {
        use std::os::fd::AsFd as _;
        let spec = spec_for("stdin-opt", serde_json::json!({}));
        let ops = FakeOps::new(&events());
        let seen = Arc::clone(&ops.seen_stdin);
        let mut l = launcher(ops, rootless(), None);

        let p = l.launch(&spec, Duration::from_secs(1)).expect("default");
        assert!(p.take_stdin().is_none());
        p.terminate(Duration::from_secs(5)).expect("terminate");

        l.inner.launch_options = Some(
            LaunchOptions::try_default()
                .expect("default")
                .with_stdin(LaunchStdinMode::Pipe),
        );
        let ino = |s: &crate::oci_runtime::ContainerStdin| {
            std::fs::read_link(format!(
                "/proc/self/fd/{}",
                std::os::fd::AsRawFd::as_raw_fd(&s.as_fd())
            ))
            .expect("link")
        };
        let first = l.launch(&spec, Duration::from_secs(1)).expect("pipe 1");
        let a = first.take_stdin().expect("first take");
        assert!(first.take_stdin().is_none());
        let second = l.launch(&spec, Duration::from_secs(1)).expect("pipe 2");
        let b = second.take_stdin().expect("second launch");
        assert_ne!(ino(&a), ino(&b));
        first.terminate(Duration::from_secs(5)).expect("terminate");
        second.terminate(Duration::from_secs(5)).expect("terminate");
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![
                LaunchStdinMode::Null,
                LaunchStdinMode::Pipe,
                LaunchStdinMode::Pipe
            ]
        );
    }

    /// SUP-12(#2625): `/dev/shm` と `/run` を指定順で渡し、IPC namespace は保つ。
    #[test]
    fn sup12_private_ipc_tmpfs_set_is_passed_in_order() {
        let spec = spec_for("opts-private", serde_json::json!({}));
        let ops = FakeOps::new(&events());
        let (seen, opts) = (Arc::clone(&ops.seen), Arc::clone(&ops.seen_options));
        let mut l = launcher(ops, rootless(), None);
        l.inner.launch_options = Some(options_with(&["/run"], true, &[], LaunchIpcMode::Private));
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launch");
        p.terminate(Duration::from_secs(5)).expect("terminate");
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![(None, vec!["/dev/shm".to_owned(), "/run".to_owned()])]
        );
        assert_eq!(opts.lock().unwrap().clone(), vec![(None, true)]);
    }

    /// SUP-12・CORE-5(#2625): bind が利用者 tmpfs・注入ディレクトリと重なるときは spawn の前に拒否する。
    #[test]
    fn sup12_bind_overlapping_user_tmpfs_or_injected_is_rejected_before_spawn() {
        let binds = |dest: &str| {
            serde_json::json!([
                {"destination": dest, "type": "bind", "source": "/srv/data", "options": ["rbind"]}
            ])
        };
        let cases: [(&str, LaunchOptions); 2] = [
            (
                "/run/cache",
                options_with(&["/run"], true, &[], LaunchIpcMode::Private),
            ),
            ("/run/secrets", options_sealed_at("/run/secrets/db", b"v")),
        ];
        for (i, (dest, options)) in cases.into_iter().enumerate() {
            let spec = spec_with_mounts(
                &format!("opts-overlap-{i}"),
                serde_json::json!({}),
                binds(dest),
            );
            let ops = FakeOps::new(&events());
            let mut l = launcher(ops, rootless(), None);
            l.inner.launch_options = Some(options);
            let err = l
                .launch(&spec, Duration::from_secs(1))
                .map(|_| ())
                .expect_err("rejected");
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{dest}");
        }
    }

    /// NET-12・SEC-1(#1872): `etc_files` の指定は、状態ルートが無い・生成物が無い・`/etc` の bind と重なる構成を
    /// spawn の前に拒否し、生成済みなら通る。指定しない launch は変わらない(A6)。
    #[test]
    fn net12_etc_files_are_verified_before_spawn() {
        use crate::etc_files::{EtcFileKind, EtcFileSelection, create_etc_files};
        let sel = EtcFileSelection::default()
            .with(EtcFileKind::Hosts)
            .with(EtcFileKind::ResolvConf);
        let with_etc = || {
            LaunchOptions::try_default()
                .expect("default")
                .with_etc_files(sel)
                .expect("etc files")
        };
        let launch = |spec: &LaunchSpec, options: LaunchOptions| {
            let ev = events();
            let mut l = launcher(FakeOps::new(&ev), rootless(), None);
            l.inner.launch_options = Some(options);
            let r = l.launch(spec, Duration::from_secs(1));
            let spawned = ev
                .lock()
                .unwrap()
                .iter()
                .filter(|e| e.starts_with("spawn "))
                .count();
            (r, spawned)
        };

        // 状態ルートが無い。
        let spec = spec_for("etc-no-root", serde_json::json!({}));
        let (r, spawned) = launch(&spec, with_etc());
        let err = r.map(|_| ()).expect_err("no state root");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(spawned, 0);

        // 状態ルートはあるが生成していない。
        let dir = crate::test_support::TestTempDir::new("etc-launch").expect("tmp");
        let spec = spec_for("etc-missing", serde_json::json!({}))
            .with_state_root(Some(dir.path().to_path_buf()));
        let (r, spawned) = launch(&spec, with_etc());
        let err = r.map(|_| ()).expect_err("not created");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(spawned, 0);

        // `/etc` の bind と重なる。
        let spec = spec_with_mounts(
            "etc-bind",
            serde_json::json!({}),
            serde_json::json!([
                {"destination": "/etc", "type": "bind", "source": "/srv/data", "options": ["rbind"]}
            ]),
        )
        .with_state_root(Some(dir.path().to_path_buf()));
        let (r, spawned) = launch(&spec, with_etc());
        let err = r.map(|_| ()).expect_err("overlap");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(spawned, 0);

        // 生成済みなら通る。
        let spec = spec_for("etc-ok", serde_json::json!({}))
            .with_state_root(Some(dir.path().to_path_buf()));
        create_etc_files(dir.path(), spec.container_id(), sel).expect("create");
        let (r, spawned) = launch(&spec, with_etc());
        let p = r.expect("launched");
        assert_eq!(spawned, 1);
        p.terminate(Duration::from_secs(5)).expect("terminate");

        // 指定しない launch は状態ルートの有無に関わらず変わらない。
        let spec = spec_for("etc-none", serde_json::json!({}));
        let (r, spawned) = launch(&spec, LaunchOptions::try_default().expect("default"));
        let p = r.expect("launched without etc files");
        assert_eq!(spawned, 1);
        p.terminate(Duration::from_secs(5)).expect("terminate");
    }

    /// SEC-2・CORE-5(#2625): readonlyPaths の厳密な子孫への tmpfs・注入ディレクトリは spawn の前に拒否する。
    /// 同一の宛先と無関係な宛先(`/datax`)は通る。
    #[test]
    fn sec2_tmpfs_under_readonly_path_is_rejected_before_spawn() {
        let linux = serde_json::json!({"readonlyPaths": ["/data"]});
        let rejected: [(&str, LaunchOptions); 2] = [
            (
                "tmpfs",
                options_with(&["/data/cache"], true, &[], LaunchIpcMode::Private),
            ),
            (
                "inject",
                // rootless はメモリ上の注入内容を先に拒否するため、readonly の検査へ届く封印 memfd にする。
                options_sealed_at("/data/sec/db", b"v"),
            ),
        ];
        for (name, options) in rejected {
            let spec = spec_for(&format!("opts-ro-{name}"), linux.clone());
            let mut l = launcher(FakeOps::new(&events()), rootless(), None);
            l.inner.launch_options = Some(options);
            let err = l
                .launch(&spec, Duration::from_secs(1))
                .map(|_| ())
                .expect_err("rejected");
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{name}");
        }
        for dest in ["/data", "/datax"] {
            let spec = spec_for("opts-ro-ok", linux.clone());
            let mut l = launcher(FakeOps::new(&events()), rootless(), None);
            l.inner.launch_options = Some(options_with(&[dest], true, &[], LaunchIpcMode::Private));
            let p = l.launch(&spec, Duration::from_secs(1)).expect(dest);
            p.terminate(Duration::from_secs(5)).expect("terminate");
        }
    }

    /// SEC-1・SEC-5・CORE-6(#2628): 範囲写像と、呼び出し元のメモリにある注入内容の併用は launch で fork 前に拒否する。
    #[test]
    fn sec1_subordinate_privilege_with_inject_is_refused_before_fork() {
        let spec = spec_for("opts-sub-inject", serde_json::json!({}));
        let ev = events();
        let (_scratch, src) = source_in(
            "inject-refused",
            "tester:100000:65536\n",
            "tester:200000:65536\n",
            helper_stand_in(),
        );
        let ids = resolve_privilege(
            IsolationPrivilege::RootlessSubordinateIds,
            Some(src),
            1000,
            1001,
        )
        .expect("resolved")
        .expect("some");
        let mut l = launcher_with(
            FakeOps::new(&ev),
            IsolationPrivilege::RootlessSubordinateIds,
            Some(ids),
            None,
        );
        l.inner.launch_options = Some(options_with(
            &["/run"],
            false,
            &[("/etc/secret-token", b"v")],
            LaunchIpcMode::Host,
        ));
        let err = l
            .launch(&spec, Duration::from_secs(1))
            .err()
            .expect("refused");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "injected file content held in process memory cannot be combined with a rootless privilege model"
        );
        assert!(
            !ev.lock()
                .unwrap()
                .iter()
                .any(|e| e.starts_with("spawn") || e.starts_with("landlock")),
            "{:?}",
            ev.lock().unwrap()
        );
    }

    /// OCI-4・SEC-1（#4717）: 供給は launch と同じ起動オプション（未指定は既定）と gid の写像から求める。
    /// egid の単一写像はコンテナ内 gid 5 を写さず devpts の `gid=` を省き、範囲写像は写す。`--ipc=host` は `/dev/shm` なし。
    #[test]
    fn oci4_sec1_4717_supply_follows_launch_options_and_gid_mapping() {
        use super::super::ImplicitSupply;
        let ev = events();
        let default = LaunchOptions::try_default().expect("default options");
        let mut l = launcher(FakeOps::new(&ev), rootless(), None);
        assert_eq!(
            l.implicit_mount_supply(),
            Some(ImplicitSupply::for_launch(&default, false))
        );
        let host = options_with(&[], false, &[], LaunchIpcMode::Host);
        l.inner.launch_options = Some(host.clone());
        let host_supply = l.implicit_mount_supply();
        assert_eq!(host_supply, Some(ImplicitSupply::for_launch(&host, false)));
        assert_ne!(
            host_supply,
            Some(ImplicitSupply::for_launch(&default, false))
        );

        let (_scratch, src) = source_in(
            "supply-subordinate",
            "tester:100000:65536\n",
            "tester:200000:65536\n",
            helper_stand_in(),
        );
        let ids = resolve_privilege(
            IsolationPrivilege::RootlessSubordinateIds,
            Some(src),
            1000,
            1001,
        )
        .expect("resolved")
        .expect("some");
        let l = launcher_with(
            FakeOps::new(&ev),
            IsolationPrivilege::RootlessSubordinateIds,
            Some(ids),
            None,
        );
        assert_eq!(
            l.implicit_mount_supply(),
            Some(ImplicitSupply::for_launch(&default, true))
        );
    }

    /// CRI-2・CORE-3・SEC-1(#2670): IPC 系の sysctl は、`--ipc=host`(IPC namespace を外す)と併用すると fork の前に
    /// `InvalidArgument` で拒否する(ホストの IPC の値を書かせない)。専用の IPC namespace なら起動できる。
    #[test]
    fn cri2_ipc_sysctl_with_host_ipc_is_refused_before_fork() {
        let linux = serde_json::json!({"sysctl": {"kernel.shmmax": "16384"}});
        let spec = spec_for("sysctl-host-ipc", linux.clone());
        let ev = events();
        let mut l = launcher(FakeOps::new(&ev), rootless(), None);
        l.inner.launch_options = Some(options_with(&["/run"], false, &[], LaunchIpcMode::Host));
        let err = l
            .launch(&spec, Duration::from_secs(1))
            .err()
            .expect("refused");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "linux.sysctl requires a namespace the container does not have"
        );
        assert!(
            !ev.lock().unwrap().iter().any(|e| e.starts_with("spawn")),
            "{:?}",
            ev.lock().unwrap()
        );

        let spec = spec_for("sysctl-private-ipc", linux);
        let mut l = launcher(FakeOps::new(&events()), rootless(), None);
        l.inner.launch_options = Some(options_with(&[], true, &[], LaunchIpcMode::Private));
        let p = l.launch(&spec, Duration::from_secs(1)).expect("launched");
        p.terminate(Duration::from_secs(5)).expect("terminate");
    }

    /// SEC-1・CORE-6(#2628・#5395): 判定関数は rootless + 呼び出し元のメモリの注入内容を拒否し、注入なし・
    /// 封印 memfd の注入は通す。単一 ID も holder を経るため同じく拒否する。
    #[test]
    fn sec1_refuse_inject_with_subordinate_only_rejects_the_combination() {
        let with = options_with(&[], true, &[("/etc/t", b"v")], LaunchIpcMode::Private);
        let without = options_with(&[], true, &[], LaunchIpcMode::Private);
        let sealed = options_sealed(b"sealed-secret-value");
        assert!(
            refuse_inject_with_subordinate(IsolationPrivilege::RootlessSubordinateIds, &sealed)
                .is_ok()
        );
        assert!(
            refuse_inject_with_subordinate(IsolationPrivilege::RootlessSubordinateIds, &with)
                .is_err()
        );
        assert!(
            refuse_inject_with_subordinate(IsolationPrivilege::RootlessSubordinateIds, &without)
                .is_ok()
        );
        assert!(
            refuse_inject_with_subordinate(IsolationPrivilege::RootlessSingleId, &with).is_err()
        );
        assert!(
            refuse_inject_with_subordinate(IsolationPrivilege::RootlessSingleId, &sealed).is_ok()
        );
    }

    /// SEC-4(#1915): `rejection_audit_sink` は構築時の sink を返す。
    #[test]
    fn sec4_rejection_audit_sink_is_the_launcher_sink() {
        let l = launcher(FakeOps::new(&events()), rootless(), None);
        assert!(l.rejection_audit_sink().is_some());
    }

    /// SEC-4・ESC-06(#2236): `exit_audit_sink` 指定時は回収点の記録先だけが差し替わり、`rejection_audit_sink` は
    /// launcher の `audit_sink` のまま。未指定なら回収点も `audit_sink`。
    #[test]
    fn sec4_2236_exit_audit_sink_overrides_only_the_reap_point() {
        let mut l = launcher(FakeOps::new(&events()), rootless(), None);
        let main = Arc::clone(&l.inner.audit_sink);
        assert!(Arc::ptr_eq(&l.inner.exit_audit_sink(), &main));
        let relay: Arc<dyn AuditSink> = Arc::new(NullSink);
        l.inner.exit_audit_sink = Some(Arc::clone(&relay));
        assert!(Arc::ptr_eq(&l.inner.exit_audit_sink(), &relay));
        assert!(!Arc::ptr_eq(&l.inner.exit_audit_sink(), &main));
        let rej = l.rejection_audit_sink().expect("sink");
        assert!(std::ptr::addr_eq(rej, Arc::as_ptr(&main)));
    }

    /// SEC-4・#2481: `rejection_audit_sink` 指定時は start の検証の拒否の記録先だけが差し替わり、
    /// 回収点と launch の時点の `audit_sink` は変わらない。
    #[test]
    fn sec4_2481_rejection_audit_sink_overrides_only_the_rejection_point() {
        let mut l = launcher(FakeOps::new(&events()), rootless(), None);
        let main = Arc::clone(&l.inner.audit_sink);
        let relay: Arc<dyn AuditSink> = Arc::new(NullSink);
        l.inner.rejection_audit_sink = Some(Arc::clone(&relay));
        let rej = l.rejection_audit_sink().expect("sink");
        assert!(std::ptr::addr_eq(rej, Arc::as_ptr(&relay)));
        assert!(!std::ptr::addr_eq(rej, Arc::as_ptr(&main)));
        assert!(Arc::ptr_eq(&l.inner.audit_sink, &main));
        assert!(Arc::ptr_eq(&l.inner.exit_audit_sink(), &main));
    }

    /// 記録を溜める試験用 sink(`fail` なら記録に失敗する)。
    struct CollectSink {
        records: std::sync::Mutex<Vec<AuditRecord>>,
        fail: bool,
    }

    impl AuditSink for CollectSink {
        fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
            if self.fail {
                return Err(TraitError::new(ErrorCode::Internal, "sink failed"));
            }
            self.records.lock().expect("lock").push(record.clone());
            Ok(())
        }
    }

    /// SEC-1・SEC-4・#2130: 計画の拒否(名前空間が空)は、層 `mount`・パスなし・理由コード `no_namespaces`・
    /// 段 `validate`・container_id つきで 1 件記録され、返す `ExecError` は元のまま。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec4_2130_plan_rejection_is_recorded_once() {
        use crate::audit_log::{AuditDelivery, AuditLayer};
        let id = ContainerId::new("c2130").expect("id");
        let config = crate::exec::IsolationConfig {
            namespaces: crate::exec::NamespaceSet::empty(),
            hostname: None,
        };
        let original = plan(&config).expect_err("empty namespaces are rejected");
        let sink = CollectSink {
            records: std::sync::Mutex::new(Vec::new()),
            fail: false,
        };
        let audit = LaunchAudit {
            sink: &sink,
            container: Some(&id),
        };
        let failure = plan_rejected(original.clone(), audit);
        assert_eq!(failure.rejection.delivery, AuditDelivery::Recorded);
        assert_eq!(failure.rejection.error, original);
        assert!(failure.unreaped.is_empty());
        let recs = sink.records.lock().expect("lock");
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].layer(), AuditLayer::Mount);
        assert_eq!(recs[0].path(), None);
        assert_eq!(recs[0].reason().map(|r| r.as_str()), Some("no_namespaces"));
        assert_eq!(recs[0].container_id().map(|c| c.as_str()), Some("c2130"));
        assert_eq!(recs[0].stage().map(|s| s.as_str()), Some("validate"));
    }

    /// SEC-4・#2130: 記録先が失敗しても拒否は覆らず、失敗は `SinkFailed` として残る(黙って捨てない)。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec4_2130_plan_rejection_survives_sink_failure() {
        use crate::audit_log::AuditDelivery;
        let config = crate::exec::IsolationConfig {
            namespaces: crate::exec::NamespaceSet::empty(),
            hostname: None,
        };
        let original = plan(&config).expect_err("rejected");
        let sink = CollectSink {
            records: std::sync::Mutex::new(Vec::new()),
            fail: true,
        };
        let failure = plan_rejected(
            original.clone(),
            LaunchAudit {
                sink: &sink,
                container: None,
            },
        );
        assert!(matches!(
            failure.rejection.delivery,
            AuditDelivery::SinkFailed(_)
        ));
        assert_eq!(failure.rejection.error, original);
    }

    /// SEC-4・#2130: 違反でないエラー(システムエラー)は記録せず `NotApplicable`。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec4_2130_non_violation_plan_error_is_not_recorded() {
        use crate::audit_log::AuditDelivery;
        let sink = CollectSink {
            records: std::sync::Mutex::new(Vec::new()),
            fail: false,
        };
        let e = ExecError::new(ErrorCode::Internal, IsolationStage::Validate, "boom");
        let failure = plan_rejected(
            e,
            LaunchAudit {
                sink: &sink,
                container: None,
            },
        );
        assert_eq!(failure.rejection.delivery, AuditDelivery::NotApplicable);
        assert!(sink.records.lock().expect("lock").is_empty());
    }

    /// 全 OS 共通の型: `parse_config_bytes` を使う他の試験と同様に config が `LaunchSpec` まで載ること。
    #[test]
    fn launch_spec_carries_config_and_container_id() {
        let spec = spec_for("carry", serde_json::json!({}));
        assert_eq!(spec.container_id().as_str(), "carry");
        assert_eq!(spec.config().hostname(), Some("box"));
    }
}

#[cfg(all(test, not(target_os = "linux")))]
mod non_linux_tests {
    use super::*;

    /// CLI-1: Linux 以外では構築が常に `Unimplemented`(固定文言)で、型は 3 OS に存在する。
    #[test]
    fn cli1_build_is_unimplemented_off_linux() {
        let e = ProductionLauncher::builder()
            .build()
            .expect_err("unsupported");
        assert_eq!(e.code(), ErrorCode::Unimplemented);
        assert_eq!(e.message(), "production launcher requires Linux");
    }
}

//! plugin-cri の本番の pod namespace 保持役 provider（Linux のみ。CRI-2・CORE-1・CORE-3・SEC-1・SEC-5・PLUG-11・REPAIR-5。
//! 設計は `docs/design/pod-namespace-holder.md`）。
//!
//! `fandhe-container-cri` の `PodNamespaceHolderProvider`（注入点）の本番実装 [`ProductionPodHolder`]。
//! `CriPluginBackends::runtime_service`（`crate::adapter`）が Linux・非 root の本番構成で差し、`CriRuntimeService` の `RunPodSandbox` が `spawn`、
//! `StopPodSandbox`・`RemovePodSandbox` が `release`、Status・List・`CreateContainer` が `liveness` を呼ぶ。保持役の本体は supervisor の bin
//! の `pod-holder` モード（`fandhe_container_supervisor::pod_holder`）で、本 provider はそれを子プロセスとして起動し READY を受ける側。
//!
//! 信頼境界: bin は plugin-cri の実体と同じディレクトリの固定名（[`holder_executable_beside`]）で、
//! `PATH`・環境変数・引数による上書きは作らない（PLUG-11。検証と exec は `open_trusted_executable` の doc。fail-closed）。
//! 子の回収・追跡上限・解放順などの契約と、未実装・簡易実装（REPAIR-3）は [`ProductionPodHolder`] の doc。

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use fandhe_container_core::exec::Hostname;
use fandhe_container_core::traits::types::{ErrorCode, TraitError};
use fandhe_container_cri::adapter::{
    HolderIdentity, NamespaceIdentity, PodHolder, PodHolderLiveness, PodHolderRequest,
    PodNamespaceHolderProvider, ProcessStartObservation,
};
use fandhe_container_cri::error::CriError;
use fandhe_container_net::dns_helper::identity::read_start_time;
use fandhe_container_net::error::NetErrorCode;
use fandhe_container_supervisor::pod_holder::{
    NsId, POD_HOLDER_HOSTNAME, POD_HOLDER_SHARE_PID, POD_HOLDER_SUBCOMMAND, PodHolderReady,
    READY_TIMEOUT, holder_executable_beside, read_ready,
};

use crate::sys::child_exit_observed;

/// 追跡する保持役の子の上限（`MAX_TRACKED_SUPERVISORS` に倣う。kubelet の既定 maxPods は 110）。
pub const MAX_TRACKED_POD_HOLDERS: usize = 1024;

/// SIGKILL の後に回収を待つ上限。`spawn` の READY の期限と `release` の期限は、この分を残して打ち切る。
pub const POD_HOLDER_KILL_REAP_WAIT: Duration = Duration::from_millis(500);

/// 待ちの刻み。
const POLL_STEP: Duration = Duration::from_millis(10);

const MSG_TOO_MANY: &str = "too many pod holders are tracked";
const MSG_ROOTFUL: &str = fandhe_container_core::oci_runtime::ROOTFUL_REFUSED_MESSAGE;
const MSG_CREDENTIALS: &str = "cannot determine the plugin process credentials";
/// supervisor の bin の検査に落ちたときの固定文言（保持役・netns-dial・stream-exec・直接起動で共通。パス・uid を含めない）。
pub(crate) const MSG_UNTRUSTED_EXE: &str = "supervisor executable is not trusted or not readable";
/// `sys::O_NONBLOCK` が無い組で bin の open を拒否するときの固定文言（パス・errno・アーキ名を含めない。REPAIR-4）。
pub(crate) const MSG_NONBLOCK_UNSUPPORTED: &str =
    "supervisor executable cannot be opened without blocking on this platform";
/// plugin の実体の親が解決できないときの固定文言。
pub(crate) const MSG_UNRESOLVED_EXE: &str = "cannot resolve the supervisor executable path";
const MSG_DUPLICATE: &str = "a pod holder already exists for this sandbox";
const MSG_PID_MISMATCH: &str = "the pod holder reported an unexpected process";
const MSG_IDENTITY_UNAVAILABLE: &str = "the pod holder identity cannot be recorded";
const MSG_OBSERVE_FAILED: &str = "failed to observe the recorded pod holder";
const MSG_NS_MISMATCH: &str = "the pod holder namespaces do not match the report";
const MSG_PID_NS_MISMATCH: &str =
    "the pod holder pid namespace does not match the requested sharing";
const MSG_UTS_MISMATCH: &str = "the pod holder uts namespace does not match the requested hostname";
/// sandbox の hostname が保持役（core の `Hostname::new`）の規則に合わない（#4611。値を載せない）。
const MSG_INVALID_HOSTNAME: &str = "the pod sandbox hostname is not valid for the pod holder";
const MSG_SHM_IS_HOST: &str = "the pod holder shm is not a private tmpfs";
const MSG_SPAWN_FAILED: &str = "failed to start the pod holder";
const MSG_POISONED: &str = "pod holder table is unavailable";
const MSG_RELEASE_TIMEOUT: &str = "timed out releasing the pod holder";
const MSG_UNKNOWN: &str = "no pod holder is tracked for this sandbox";
const MSG_LIVENESS: &str = "failed to observe the pod holder";
/// 保持役が無い・解放中・終了済み・pid 不一致（#4483。`UNAVAILABLE` の固定文）。
const MSG_NS_HOLDER_UNAVAILABLE: &str = "the pod holder is not available for this sandbox";
/// 保持役の namespace の open・fstat の失敗（#4483）。
const MSG_NS_OPEN_FAILED: &str = "the pod holder namespaces cannot be opened";
/// 開いた namespace の (dev, ino) が READY の記録と違う（#4483）。
const MSG_NS_IDENTITY_MISMATCH: &str =
    "the pod holder namespaces do not match the recorded identity";

/// 保持役として exec する対象の決め方。
#[derive(Debug, Clone)]
enum ExeSource {
    /// 本番: spawn のたびに `current_exe()` の隣の固定名を解決する。
    Beside,
    /// 試験専用の差し替え（実行ファイルと、`pod-holder` の前に置く引数）。root の拒否と ns の照合は行わない。
    #[cfg(any(test, feature = "pod-holder-test-support"))]
    Fixed {
        program: PathBuf,
        prefix_args: Vec<String>,
        verify_namespaces: bool,
    },
}

/// 起動と READY の検証を終えた保持役（子・stdin・検証済みの READY・cri へ返す [`PodHolder`]）。
type StartedHolder = (Child, ChildStdin, PodHolderReady, PodHolder);

/// 追跡中の保持役 1 件。
struct HolderEntry {
    child: Child,
    /// 閉じると保持役が EOF で終わる。`release` が `take` して drop する。
    stdin: Option<ChildStdin>,
    /// READY で受け `verify_ready` を通した内容（pid・user / ipc / net の素性）。`open_pod_namespaces` が開いた fd の
    /// 照合に使う（#4483・SEC-5・SEC-1）。
    ready: PodHolderReady,
}

/// 保持役の user・net namespace の fd と、READY 時に記録した素性（#4483・SEC-5・SEC-1）。
/// `ProductionPodHolder::open_pod_namespaces` が、開いた fd の (dev, ino) を記録と照合してから返す。
#[derive(Debug)]
pub struct PodNamespaceFds {
    user: OwnedFd,
    net: OwnedFd,
    user_id: NsId,
    net_id: NsId,
}

impl PodNamespaceFds {
    /// user namespace の fd。
    pub fn user(&self) -> BorrowedFd<'_> {
        self.user.as_fd()
    }

    /// net namespace の fd。
    pub fn net(&self) -> BorrowedFd<'_> {
        self.net.as_fd()
    }

    /// READY が記録し、fd と一致を確認済みの user namespace の素性。
    pub fn user_id(&self) -> NsId {
        self.user_id
    }

    /// READY が記録し、fd と一致を確認済みの net namespace の素性。
    pub fn net_id(&self) -> NsId {
        self.net_id
    }

    /// 試験専用: 任意の fd と素性から組む（`PodNamespaceSource` の偽実装用）。
    #[cfg(test)]
    pub(crate) fn for_test(user: OwnedFd, net: OwnedFd, user_id: NsId, net_id: NsId) -> Self {
        Self {
            user,
            net,
            user_id,
            net_id,
        }
    }

    /// (user, net) の fd を取り出す（helper へ SCM_RIGHTS で渡す側が所有する）。
    pub fn into_fds(self) -> (OwnedFd, OwnedFd) {
        (self.user, self.net)
    }
}

/// 検証済みの supervisor の bin（fd を保つガード。spawn が終わるまで保持する。PLUG-11）。
pub(crate) struct VerifiedSupervisorExe {
    file: File,
}

impl VerifiedSupervisorExe {
    /// 検証した fd を `/proc/self/fd/N` として exec する Command（検証後のパス再解決を避ける）。
    pub(crate) fn command(&self) -> Command {
        Command::new(self.exec_path())
    }

    /// 検証した fd の `/proc/self/fd/N`（呼び出し側は exec が終わるまでこのガードを保持する）。
    pub(crate) fn exec_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }
}

/// plugin-cri の実体の隣の固定名の supervisor の bin を解決・検査する。保持役の起動、netns-dial helper
/// （#4484）・stream-exec helper の起動、supervisor の直接起動が同じ検査を共有する（`PATH`・環境変数・引数による上書きは作らない。PLUG-11）。
pub(crate) fn open_supervisor_beside() -> Result<VerifiedSupervisorExe, TraitError> {
    let exe = std::env::current_exe().map_err(|_| {
        TraitError::new(
            ErrorCode::FailedPrecondition,
            "cannot resolve the plugin executable path",
        )
    })?;
    let euid = current_euid().map_err(|()| {
        TraitError::new(
            ErrorCode::FailedPrecondition,
            "cannot determine the plugin process credentials",
        )
    })?;
    open_supervisor_beside_at(&exe, euid)
}

/// [`open_supervisor_beside`] の本体（試験で exe と euid を注入する）。
pub(crate) fn open_supervisor_beside_at(
    exe: &Path,
    euid: u32,
) -> Result<VerifiedSupervisorExe, TraitError> {
    let program = holder_executable_beside(exe)
        .map_err(|_| TraitError::new(ErrorCode::FailedPrecondition, MSG_UNRESOLVED_EXE))?;
    check_ancestors_trust(&program, euid)?;
    let file = open_trusted_executable(&program, euid)?;
    Ok(VerifiedSupervisorExe { file })
}

#[derive(Default)]
struct Table {
    entries: HashMap<String, HolderEntry>,
    /// 起動途中の sandbox ID（同時の二重起動と上限の数に含める）。
    spawning: HashSet<String>,
    /// SIGKILL の後も回収を確認できなかった子（sandbox ID 付き。上限に数え、`release` と次の `spawn` で回収を試みる）。
    orphans: HashMap<String, Child>,
}

/// 本番の保持役 provider。注入口は `CriPluginBackends`（`crate::adapter`）。
///
/// - 子は sandbox の記録が残る間 `wait`（回収）しない。pid を zombie のままでも保って再利用を防ぐ（SEC-5）。生存は
///   [`crate::sys::child_exit_observed`]（`waitid(WNOWAIT)`）で見て、回収は `release` が終了を確かめた後に限る。
/// - 追跡する子は [`MAX_TRACKED_POD_HOLDERS`] 件まで（起動途中・回収できなかった子を含む。1 件あたり
///   stdin のパイプ 1 本の fd を保つ）。超えたら `RESOURCE_EXHAUSTED`。
///   起動失敗で SIGKILL 後も回収を確認できなかった子は sandbox ID 付きで保持し、`spawn` は [`CriError::with_resource_retained`]
///   付きの `Err` を返す（`release` が回収を再試行する）。
/// - 解放は stdin を閉じる → 期限つきで待つ → SIGKILL → 回収の順。READY・解放・回収の待ちはすべて期限つきで、
///   ロックはブロックしない syscall の間だけ保つ。エラー文言は固定の英文でパス・pid・errno を含めない（REPAIR-4）。
///
/// 未実装・簡易実装（REPAIR-3）:
/// - uts: sandbox の hostname が空でなければ `--hostname` で渡し、READY の uts を `/proc/<pid>/ns/uts` と照合して素性に載せる
///   （記録ファイルには書かない。再採用した記録の素性は uts を持たない）。ipc を join するコンテナは、cri が素性の uts から作る
///   path で保持役の uts へ join し、config の hostname を出さない。
/// - `open_pod_namespaces` の契約はその関数の doc。pod ネットワークの本番 provider（rootless の pasta）は未実装（#2879）。
///   保持役の pid から作る `PodNamespacePaths`（user・ipc の join と netns）は bundle へ配線済み。
/// - 素性（pid・starttime・user / ipc / net / uts の dev:ino）は READY の検証後に集めて `PodHolder::from_identity`
///   で返し（starttime を読めなければ fail-closed で子を回収して失敗）、記録ファイルへの書き込みは cri が行う。
///   再起動後に再採用した記録の保持役は `observe_process_start`（`/proc/<pid>/stat` の読み取りだけ）
///   で終了済みを確かめるに留め、再採用はしない。rootful（uid 0）は `PERMISSION_DENIED` で恒久的に拒否する。
pub struct ProductionPodHolder {
    exe: ExeSource,
    limit: usize,
    table: Mutex<Table>,
}

impl std::fmt::Debug for ProductionPodHolder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProductionPodHolder")
            .finish_non_exhaustive()
    }
}

impl ProductionPodHolder {
    /// 本番の provider（bin は plugin-cri の実体の隣の固定名。上限は [`MAX_TRACKED_POD_HOLDERS`]）。
    pub fn production() -> Self {
        Self {
            exe: ExeSource::Beside,
            limit: MAX_TRACKED_POD_HOLDERS,
            table: Mutex::new(Table::default()),
        }
    }

    /// 試験専用: 実行ファイルと上限を差し替える。`program` は `prefix_args` と `pod-holder` の順で引数を受ける。
    /// `verify_namespaces` が偽なら READY 後の `/proc/<pid>/ns/*` の照合を行わない（偽の保持役用）。
    #[cfg(any(test, feature = "pod-holder-test-support"))]
    pub fn with_fixed_program(
        program: PathBuf,
        prefix_args: Vec<String>,
        verify_namespaces: bool,
        limit: usize,
    ) -> Self {
        Self {
            exe: ExeSource::Fixed {
                program,
                prefix_args,
                verify_namespaces,
            },
            limit,
            table: Mutex::new(Table::default()),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, Table>, TraitError> {
        self.table
            .lock()
            .map_err(|_| TraitError::new(ErrorCode::Internal, MSG_POISONED))
    }

    fn rootful_guard(&self) -> Result<(), TraitError> {
        self.rootful_guard_with(current_euid)
    }

    /// [`Self::rootful_guard`] の本体。euid の取得を注入できる（試験で 0・非 0・取得失敗を固定値で通す。SEC-5・#4709）。
    fn rootful_guard_with(&self, euid: impl FnOnce() -> Result<u32, ()>) -> Result<(), TraitError> {
        if !matches!(self.exe, ExeSource::Beside) {
            return Ok(());
        }
        rootful_refusal(euid())
    }

    /// 起動する Command を決め、bin を検査する。本番は検証済みの fd を返し、Command はその fd を
    /// `/proc/self/fd/N` として exec する（呼び出し側は spawn が終わるまで返された `File` を保つ）。
    fn resolve_command(&self) -> Result<(Command, Option<VerifiedSupervisorExe>), TraitError> {
        match &self.exe {
            ExeSource::Beside => {
                let verified = open_supervisor_beside()?;
                let cmd = verified.command();
                Ok((cmd, Some(verified)))
            }
            #[cfg(any(test, feature = "pod-holder-test-support"))]
            ExeSource::Fixed {
                program,
                prefix_args,
                ..
            } => {
                let mut c = Command::new(program);
                c.args(prefix_args);
                Ok((c, None))
            }
        }
    }

    fn verify_namespaces(&self) -> bool {
        match &self.exe {
            ExeSource::Beside => true,
            #[cfg(any(test, feature = "pod-holder-test-support"))]
            ExeSource::Fixed {
                verify_namespaces, ..
            } => *verify_namespaces,
        }
    }

    /// 子を起動して READY を検証する。失敗時は子を SIGKILL して回収を試み、回収できなかった子を返す。
    ///
    /// `share_pid` が真（sandbox の pid が `POD`）なら保持役に `--share-pid` を渡し、pod の pid ns と pod-init を作らせる。`hostname`
    /// があれば `--hostname <name>` を続けて渡し、pod の uts を作らせる（argv の順は保持役の段 1 の固定順。
    /// シェルは通さない）。
    fn start_child(
        &self,
        ready_timeout: Duration,
        share_pid: bool,
        hostname: Option<&Hostname>,
    ) -> Result<StartedHolder, (TraitError, Option<Child>)> {
        let (mut cmd, exe_fd) = self.resolve_command().map_err(|e| (e, None))?;
        cmd.arg(POD_HOLDER_SUBCOMMAND);
        if share_pid {
            cmd.arg(POD_HOLDER_SHARE_PID);
        }
        if let Some(h) = hostname {
            cmd.arg(POD_HOLDER_HOSTNAME).arg(h.as_str());
        }
        cmd.env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let spawned = cmd.spawn();
        // 子は exec 済み（または失敗）なので、検証済み fd はここで閉じてよい。
        drop(exe_fd);
        let mut child = spawned.map_err(|_| {
            (
                TraitError::new(ErrorCode::Unavailable, MSG_SPAWN_FAILED),
                None,
            )
        })?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let left = kill_and_reap(child);
            return Err((TraitError::new(ErrorCode::Internal, MSG_SPAWN_FAILED), left));
        };
        let wait = ready_timeout
            .saturating_sub(POD_HOLDER_KILL_REAP_WAIT)
            .min(READY_TIMEOUT);
        let ready = match read_ready(stdout.as_fd(), Instant::now() + wait) {
            Ok(r) => r,
            Err(e) => {
                drop(stdin);
                return Err((e, kill_and_reap(child)));
            }
        };
        drop(stdout);
        if let Err(e) = self.verify_ready(&child, &ready, share_pid, hostname.is_some()) {
            drop(stdin);
            return Err((e, kill_and_reap(child)));
        }
        // 素性は検証した READY と /proc の starttime から集める（子はまだ回収していないので pid は固定される。R11・#2940）。
        let holder = match self.collect_holder(&ready) {
            Ok(h) => h,
            Err(e) => {
                drop(stdin);
                return Err((e, kill_and_reap(child)));
            }
        };
        Ok((child, stdin, ready, holder))
    }

    /// 検証済みの READY から [`PodHolder`] を作る。照合が有効な構成（本番）では starttime を読んで素性つきにし、読めなければ
    /// 失敗（fail-closed）。照合が無効な試験用の構成は素性なし（記録では `holder=-`）。
    fn collect_holder(&self, ready: &PodHolderReady) -> Result<PodHolder, TraitError> {
        let pid = std::num::NonZeroU32::new(ready.pid())
            .ok_or_else(|| TraitError::new(ErrorCode::Internal, MSG_PID_MISMATCH))?;
        if !self.verify_namespaces() {
            return Ok(PodHolder::new(pid));
        }
        let start = read_start_time(ready.pid()).map_err(|_| {
            TraitError::new(ErrorCode::FailedPrecondition, MSG_IDENTITY_UNAVAILABLE)
        })?;
        holder_from_ready(ready, start)
    }

    /// READY の pid が spawn した子と一致し、`/proc/<pid>/ns/{user,ipc,net,mnt}` の素性が READY と一致することを確かめる。pid ns は、
    /// 求めたとき（`share_pid`）にだけ READY にあり、`/proc/<pid>/ns/pid_for_children` と一致すること。
    /// 求めたのに無い・求めないのにある・素性が違うときは `MSG_PID_NS_MISMATCH`。uts も同じ形で、hostname
    /// を渡したとき（`want_uts`）にだけ READY にあり、`/proc/<pid>/ns/uts` と一致すること（違えば `MSG_UTS_MISMATCH`）。この stat は
    /// ptrace のアクセス検査を通るため、再 exec で non-dumpable を保つ前提の直接の確認にもなる。
    fn verify_ready(
        &self,
        child: &Child,
        ready: &PodHolderReady,
        share_pid: bool,
        want_uts: bool,
    ) -> Result<(), TraitError> {
        if ready.pid() != child.id() {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                MSG_PID_MISMATCH,
            ));
        }
        let pid_ns_mismatch =
            || TraitError::new(ErrorCode::FailedPrecondition, MSG_PID_NS_MISMATCH);
        if ready.pid_ns().is_some() != share_pid {
            return Err(pid_ns_mismatch());
        }
        if ready.uts().is_some() != want_uts {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                MSG_UTS_MISMATCH,
            ));
        }
        if !self.verify_namespaces() {
            return Ok(());
        }
        for (name, want) in [
            ("user", ready.user()),
            ("ipc", ready.ipc()),
            ("net", ready.net()),
            ("mnt", ready.mnt()),
        ] {
            let path = format!("/proc/{}/ns/{name}", ready.pid());
            let got = std::fs::metadata(path)
                .map_err(|_| TraitError::new(ErrorCode::FailedPrecondition, MSG_NS_MISMATCH))?;
            if (NsId {
                dev: got.dev(),
                ino: got.ino(),
            }) != want
            {
                return Err(TraitError::new(
                    ErrorCode::FailedPrecondition,
                    MSG_NS_MISMATCH,
                ));
            }
        }
        if let Some(want) = ready.pid_ns() {
            let got = std::fs::metadata(format!("/proc/{}/ns/pid_for_children", ready.pid()))
                .map_err(|_| pid_ns_mismatch())?;
            if (NsId {
                dev: got.dev(),
                ino: got.ino(),
            }) != want
            {
                return Err(pid_ns_mismatch());
            }
        }
        if let Some(want) = ready.uts() {
            let got = std::fs::metadata(format!("/proc/{}/ns/uts", ready.pid()))
                .ok()
                .map(|m| NsId {
                    dev: m.dev(),
                    ino: m.ino(),
                });
            check_uts_identity(want, got)?;
        }
        // 保持役の mnt ns は自分の mnt ns の複製なので、自分の `/dev/shm` が「ホストの tmpfs」の比較対象になる。
        // READY の shm がそれと同じ superblock（dev）なら pod の tmpfs ではない（#4823。init の照合は素性の一致までで、
        // READY の値自体がホストの tmpfs を指す場合を弾けない）。
        check_shm_is_private(
            ready.shm(),
            std::fs::metadata("/dev/shm").ok().map(|m| m.dev()),
        )
    }

    /// `Err` の第 2 要素は、SIGKILL の後も回収を確認できない子が `orphans` に残った（資源が残りうる）こと。
    fn spawn_inner(&self, req: &PodHolderRequest<'_>) -> Result<PodHolder, (TraitError, bool)> {
        self.rootful_guard().map_err(|e| (e, false))?;
        let hostname = pod_hostname(&req.config.hostname).map_err(|e| (e, false))?;
        let id = req.sandbox_id.to_owned();
        {
            let mut t = self.lock().map_err(|e| (e, false))?;
            if t.entries.contains_key(&id) || t.spawning.contains(&id) {
                return Err((
                    TraitError::new(ErrorCode::AlreadyExists, MSG_DUPLICATE),
                    false,
                ));
            }
            if t.orphans.contains_key(&id) {
                return Err((
                    TraitError::new(ErrorCode::AlreadyExists, MSG_DUPLICATE),
                    false,
                ));
            }
            t.orphans.retain(|_, c| matches!(c.try_wait(), Ok(None)));
            if t.entries.len() + t.spawning.len() + t.orphans.len() >= self.limit {
                return Err((
                    TraitError::new(ErrorCode::ResourceExhausted, MSG_TOO_MANY),
                    false,
                ));
            }
            t.spawning.insert(id.clone());
        }
        let started =
            self.start_child(req.ready_timeout(), req.shares_pod_pid(), hostname.as_ref());
        let mut t = self.lock().map_err(|e| (e, false))?;
        t.spawning.remove(&id);
        match started {
            Ok((child, stdin, ready, holder)) => {
                let Some(_) = std::num::NonZeroU32::new(child.id()) else {
                    drop(stdin);
                    if let Some(left) = kill_and_reap(child) {
                        t.orphans.insert(id, left);
                        return Err((TraitError::new(ErrorCode::Internal, MSG_PID_MISMATCH), true));
                    }
                    return Err((
                        TraitError::new(ErrorCode::Internal, MSG_PID_MISMATCH),
                        false,
                    ));
                };
                t.entries.insert(
                    id,
                    HolderEntry {
                        child,
                        stdin: Some(stdin),
                        ready,
                    },
                );
                Ok(holder)
            }
            Err((e, left)) => {
                let retained = left.is_some();
                if let Some(c) = left {
                    t.orphans.insert(id, c);
                }
                Err((e, retained))
            }
        }
    }

    /// `until` まで、`id` の子の終了を回収せずに待つ。終了していれば（または追跡が無ければ）`true`。
    fn wait_exited_until(&self, id: &str, until: Instant) -> Result<bool, TraitError> {
        loop {
            {
                let t = self.lock()?;
                let Some(e) = t.entries.get(id) else {
                    return Ok(true);
                };
                let pid = std::num::NonZeroU32::new(e.child.id())
                    .ok_or_else(|| TraitError::new(ErrorCode::Internal, MSG_LIVENESS))?;
                match child_exit_observed(pid) {
                    Ok(true) => return Ok(true),
                    Ok(false) => {}
                    Err(_) => return Err(TraitError::new(ErrorCode::Internal, MSG_LIVENESS)),
                }
            }
            let now = Instant::now();
            if now >= until {
                return Ok(false);
            }
            std::thread::sleep(POLL_STEP.min(until - now));
        }
    }

    /// 起動失敗で回収できなかった子（`orphans`）を、`deadline` まで SIGKILL と回収で再試行する。回収できたか、
    /// 追跡が無ければ `Ok`。回収できなければ `Timeout`（子は `orphans` に残り、再試行できる）。
    fn reap_orphan_until(&self, sandbox_id: &str, deadline: Instant) -> Result<(), TraitError> {
        loop {
            {
                let mut t = self.lock()?;
                let Some(c) = t.orphans.get_mut(sandbox_id) else {
                    return Ok(());
                };
                let _ = c.kill();
                // 状態を取れない子（既に回収済み等）はこれ以上できないので追跡から外す。
                if !matches!(c.try_wait(), Ok(None)) {
                    t.orphans.remove(sandbox_id);
                    return Ok(());
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(TraitError::new(ErrorCode::Timeout, MSG_RELEASE_TIMEOUT));
            }
            std::thread::sleep(POLL_STEP.min(deadline - now));
        }
    }

    fn release_inner(&self, sandbox_id: &str, timeout: Duration) -> Result<(), TraitError> {
        let deadline = Instant::now() + timeout;
        {
            let mut t = self.lock()?;
            if !t.entries.contains_key(sandbox_id) {
                drop(t);
                return self.reap_orphan_until(sandbox_id, deadline);
            }
            let Some(e) = t.entries.get_mut(sandbox_id) else {
                return Ok(());
            };
            // 閉じて EOF を届ける（保持役は EOF で 0 終了する）。
            drop(e.stdin.take());
        }
        let soft = deadline - POD_HOLDER_KILL_REAP_WAIT.min(timeout / 2);
        if !self.wait_exited_until(sandbox_id, soft)? {
            if let Some(e) = self.lock()?.entries.get_mut(sandbox_id) {
                let _ = e.child.kill();
            }
            if !self.wait_exited_until(sandbox_id, deadline)? {
                return Err(TraitError::new(ErrorCode::Timeout, MSG_RELEASE_TIMEOUT));
            }
        }
        // 終了を確かめた後に限り回収する（既に終了しているので待たない）。
        let mut t = self.lock()?;
        if let Some(mut e) = t.entries.remove(sandbox_id) {
            let _ = e.child.wait();
        }
        Ok(())
    }

    fn liveness_inner(&self, sandbox_id: &str) -> Result<PodHolderLiveness, TraitError> {
        let t = self.lock()?;
        let e = t
            .entries
            .get(sandbox_id)
            .ok_or_else(|| TraitError::new(ErrorCode::NotFound, MSG_UNKNOWN))?;
        let pid = std::num::NonZeroU32::new(e.child.id())
            .ok_or_else(|| TraitError::new(ErrorCode::Internal, MSG_LIVENESS))?;
        match child_exit_observed(pid) {
            Ok(false) => Ok(PodHolderLiveness::Alive),
            Ok(true) => Ok(PodHolderLiveness::Exited),
            Err(_) => Err(TraitError::new(ErrorCode::Internal, MSG_LIVENESS)),
        }
    }

    /// sandbox の保持役の `/proc/<pid>/ns/{user,net}` を開き、READY の `NsId` と照合して返す（SEC-5・SEC-1。呼び出し元は
    /// `PodNetnsDialer`）。
    ///
    /// 1 回のロック区間で、非ブロッキングの syscall（`waitid(WNOHANG)`・nsfs の open・fstat）だけを使う。照合はパスでは
    /// なく開いた fd に対して行う。表に無い・解放中・終了済み・不一致・open の失敗はすべて `UNAVAILABLE` で fail-closed
    /// にし、host の namespace へは縮退しない。子は回収しない（pid の再利用を避ける。回収は同じロックの中の `release`）。
    pub fn open_pod_namespaces(&self, sandbox_id: &str) -> Result<PodNamespaceFds, TraitError> {
        self.open_pod_namespaces_at(sandbox_id, Path::new("/proc"))
    }

    /// [`Self::open_pod_namespaces`] の本体。`proc_root` を `/proc` 以外にできるのは試験だけ。
    fn open_pod_namespaces_at(
        &self,
        sandbox_id: &str,
        proc_root: &Path,
    ) -> Result<PodNamespaceFds, TraitError> {
        let unavailable = || TraitError::new(ErrorCode::Unavailable, MSG_NS_HOLDER_UNAVAILABLE);
        let t = self.lock()?;
        let e = t.entries.get(sandbox_id).ok_or_else(unavailable)?;
        if e.stdin.is_none() {
            return Err(unavailable());
        }
        let pid = std::num::NonZeroU32::new(e.child.id())
            .filter(|p| p.get() == e.ready.pid())
            .ok_or_else(unavailable)?;
        if !matches!(child_exit_observed(pid), Ok(false)) {
            return Err(unavailable());
        }
        let ns_dir = proc_root.join(pid.get().to_string()).join("ns");
        let open = |name: &str| -> Result<(File, NsId), TraitError> {
            let failed = || TraitError::new(ErrorCode::Unavailable, MSG_NS_OPEN_FAILED);
            let f = File::open(ns_dir.join(name)).map_err(|_| failed())?;
            let m = f.metadata().map_err(|_| failed())?;
            Ok((
                f,
                NsId {
                    dev: m.dev(),
                    ino: m.ino(),
                },
            ))
        };
        let (user, user_id) = open("user")?;
        let (net, net_id) = open("net")?;
        if user_id != e.ready.user() || net_id != e.ready.net() {
            return Err(TraitError::new(
                ErrorCode::Unavailable,
                MSG_NS_IDENTITY_MISMATCH,
            ));
        }
        // open と照合の間に終わった場合の多層防御。
        if !matches!(child_exit_observed(pid), Ok(false)) {
            return Err(unavailable());
        }
        Ok(PodNamespaceFds {
            user: user.into(),
            net: net.into(),
            user_id,
            net_id,
        })
    }

    /// 試験専用: 起動済みの子を表に入れる。
    #[cfg(test)]
    fn insert_for_test(
        &self,
        id: &str,
        child: Child,
        stdin: Option<ChildStdin>,
        ready: PodHolderReady,
    ) {
        self.table.lock().unwrap().entries.insert(
            id.to_owned(),
            HolderEntry {
                child,
                stdin,
                ready,
            },
        );
    }
}

impl PodNamespaceHolderProvider for ProductionPodHolder {
    fn spawn(&self, req: &PodHolderRequest<'_>) -> Result<PodHolder, CriError> {
        self.spawn_inner(req).map_err(|(e, retained)| {
            let err = CriError::from(&e);
            if retained {
                err.with_resource_retained()
            } else {
                err
            }
        })
    }

    fn release(&self, sandbox_id: &str, timeout: Duration) -> Result<(), CriError> {
        self.release_inner(sandbox_id, timeout)
            .map_err(|e| CriError::from(&e))
    }

    fn liveness(&self, sandbox_id: &str) -> Result<PodHolderLiveness, CriError> {
        self.liveness_inner(sandbox_id)
            .map_err(|e| CriError::from(&e))
    }

    /// 再採用した記録の pid の `/proc/<pid>/stat` の starttime を読むだけ（R11・#2940・SEC-5）。pidfd・シグナル・回収・
    /// `/proc/<pid>/ns/*` の参照をせず、自分の表（`table`）も見ない。`NotFound` は `Absent`。
    fn observe_process_start(&self, pid: u32) -> Result<ProcessStartObservation, CriError> {
        match read_start_time(pid) {
            Ok(start_time_ticks) => Ok(ProcessStartObservation::Present { start_time_ticks }),
            Err(e) if e.code() == NetErrorCode::NotFound => Ok(ProcessStartObservation::Absent),
            Err(_) => Err(CriError::from(&TraitError::new(
                ErrorCode::Internal,
                MSG_OBSERVE_FAILED,
            ))),
        }
    }
}

/// READY の shm が plugin-cri 自身の `/dev/shm` と同じ dev なら拒否する純関数（`own_dev` が `None`＝stat できないときも
/// 拒否。fail-closed）。CRI-2・SEC-1・#4823。
fn check_shm_is_private(shm: NsId, own_dev: Option<u64>) -> Result<(), TraitError> {
    match own_dev {
        Some(dev) if dev != shm.dev => Ok(()),
        _ => Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            MSG_SHM_IS_HOST,
        )),
    }
}

/// sandbox の hostname を保持役へ渡す形にする（#4611・CRI-2・SEC-5）。空は `None`（`--hostname` を渡さず uts を作らない。
/// cri の `check_hostname` が空を「hostname なし」とする扱いに揃える）。空でなければ保持役と同じ core の `Hostname::new`
/// で検査し、通らなければ保持役を起動せずに `INVALID_ARGUMENT`（固定文言。値を載せない）。cri の `check_hostname` より
/// 厳しいが、通らない名前はコンテナの hostname としても core が拒否するため、拒否が早まるだけ。
fn pod_hostname(raw: &str) -> Result<Option<Hostname>, TraitError> {
    if raw.is_empty() {
        return Ok(None);
    }
    Hostname::new(raw)
        .map(Some)
        .map_err(|_| TraitError::new(ErrorCode::InvalidArgument, MSG_INVALID_HOSTNAME))
}

/// READY の uts と観測した `/proc/<pid>/ns/uts` の素性（stat できなければ `None`）を照合する純関数（#4611。不一致・観測
/// できないときは `MSG_UTS_MISMATCH` で fail-closed）。
fn check_uts_identity(reported: NsId, observed: Option<NsId>) -> Result<(), TraitError> {
    if observed == Some(reported) {
        Ok(())
    } else {
        Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            MSG_UTS_MISMATCH,
        ))
    }
}

/// READY と starttime から素性つきの [`PodHolder`] を作る（`HolderIdentity::new` が不変条件を再検証する）。
fn holder_from_ready(
    ready: &PodHolderReady,
    start_time_ticks: u64,
) -> Result<PodHolder, TraitError> {
    let ns = |id: NsId| NamespaceIdentity {
        dev: id.dev,
        ino: id.ino,
    };
    let unavailable = |_| TraitError::new(ErrorCode::FailedPrecondition, MSG_IDENTITY_UNAVAILABLE);
    let mut identity = HolderIdentity::new(
        ready.pid(),
        start_time_ticks,
        ns(ready.user()),
        ns(ready.ipc()),
        ns(ready.net()),
        ns(ready.shm()),
    )
    .map_err(unavailable)?;
    // READY の shm（pod の `/dev/shm` の tmpfs）は素性に載せ、Start が `--pod-shm` の指定元にする。pid を共有する sandbox は pod の pid ns
    // の素性も記録に残す（再採用の照合）。
    if let Some(pid_ns) = ready.pid_ns() {
        identity = identity.with_pid_ns(ns(pid_ns)).map_err(unavailable)?;
    }
    // hostname を渡した sandbox は pod の uts の素性も残す（cri が uts の path を出すかの判断材料）。
    if let Some(uts) = ready.uts() {
        identity = identity.with_uts(ns(uts)).map_err(unavailable)?;
    }
    Ok(PodHolder::from_identity(identity))
}

/// SIGKILL を送り、[`POD_HOLDER_KILL_REAP_WAIT`] まで回収を待つ。回収できなければ子を返す（呼び出し側が orphan として数える）。
pub(crate) fn kill_and_reap(mut child: Child) -> Option<Child> {
    let _ = child.kill();
    let until = Instant::now() + POD_HOLDER_KILL_REAP_WAIT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return None,
            Ok(None) => {}
            // 既に回収済み等で状態を取れない子は、これ以上できない。
            Err(_) => return None,
        }
        let now = Instant::now();
        if now >= until {
            return Some(child);
        }
        std::thread::sleep(POLL_STEP.min(until - now));
    }
}

/// bin を一度だけ開き、開いた fd に対して検査する（検査と exec の間でパスが差し替わっても、検証した実体を使う。PLUG-11）。
/// 通常ファイル・所有者が root か `euid`・group / other に書き込み不可・読み取り専用で開ける、を満たすときだけ返す。
/// 読み取り可を要するのは、保持役が `would_dump` で自分の実体を開き直すため。
/// 祖先ディレクトリも同じ所有者・書き込み条件で確かめる（fail-closed）。
/// 起動は検証した fd を `/proc/self/fd/N` として exec し、検証後のパス再解決による差し替え（TOCTOU）を避ける。
/// `resolve_command` から呼ばれ、`O_NONBLOCK` の値は `sys` の 1 か所の宣言を使う（MVM-4・REPAIR-1・#4441）。
fn open_trusted_executable(path: &Path, euid: u32) -> Result<File, TraitError> {
    open_trusted_executable_with(path, euid, crate::sys::O_NONBLOCK)
}

/// `open_trusted_executable` の本体。`nonblock` を注入できるのは、`None` の組の拒否を x86_64 でも試験するため。
fn open_trusted_executable_with(
    path: &Path,
    euid: u32,
    nonblock: Option<i32>,
) -> Result<File, TraitError> {
    let bad = || TraitError::new(ErrorCode::FailedPrecondition, MSG_UNTRUSTED_EXE);
    // `sys::O_NONBLOCK` が `None` の組（Linux の x86_64・aarch64 以外）では、O_NONBLOCK なしで開くと書き手の居ない
    // FIFO の open が無期限に戻らないため（REPAIR-5）、open せず `FAILED_PRECONDITION` と固定文言で拒否する
    // （fail-closed）。値の宣言は `sys` の 1 か所に寄せる（MVM-4・REPAIR-1・#4441）。
    let Some(flag) = nonblock else {
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            MSG_NONBLOCK_UNSUPPORTED,
        ));
    };
    // 保持役は自分の実体を開き直すため、読めない bin では成り立たない（`would_dump` の MAY_READ の代理）。
    // FIFO 等で open が無期限にブロックしないよう `sys::O_NONBLOCK` で開き、同じ fd の種別を fstat で検証する（REPAIR-5）。
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flag)
        .open(path)
        .map_err(|_| bad())?;
    let meta = file.metadata().map_err(|_| bad())?;
    if !meta.is_file() || !(meta.uid() == 0 || meta.uid() == euid) || meta.mode() & 0o022 != 0 {
        return Err(bad());
    }
    Ok(file)
}

/// bin の祖先ディレクトリの検査: すべて所有者が root か `euid`で group / other に書き込み不可（別ユーザーが
/// 祖先を書き換えて bin を差し替えられないこと。PLUG-11）。symlink は辿った先を見る。
pub(crate) fn check_ancestors_trust(path: &Path, euid: u32) -> Result<(), TraitError> {
    let bad = || TraitError::new(ErrorCode::FailedPrecondition, MSG_UNTRUSTED_EXE);
    let real = std::fs::canonicalize(path).map_err(|_| bad())?;
    for dir in real.ancestors().skip(1) {
        let meta = std::fs::metadata(dir).map_err(|_| bad())?;
        // sticky ビットつきで root 所有の祖先（`/tmp` 等）は、他者が自分の所有でない子を改名・削除できない
        // ため許容する。直下の子は次の反復で所有者検査を受ける。
        let sticky_root = meta.uid() == 0 && meta.mode() & 0o1000 != 0;
        if !meta.is_dir() || !(meta.uid() == 0 || meta.uid() == euid) {
            return Err(bad());
        }
        if meta.mode() & 0o022 != 0 && !sticky_root {
            return Err(bad());
        }
    }
    Ok(())
}

/// 実効 uid（`/proc/self/status`）。uid（real・effective・saved・fs）のどれかが 0 なら 0 を返す。読めなければ `Err`。
pub(crate) fn current_euid() -> Result<u32, ()> {
    use std::io::Read as _;
    let mut text = String::new();
    std::fs::File::open("/proc/self/status")
        .and_then(|f| f.take(64 * 1024).read_to_string(&mut text))
        .map_err(|_| ())?;
    euid_from_status(&text)
}

/// [`current_euid`] の判定（`/proc/<pid>/status` の内容から）。rootful の判定は start と同じ `UidSet::root_check`（SEC-5）。
fn euid_from_status(text: &str) -> Result<u32, ()> {
    use fandhe_container_supervisor::privilege::{RootUidCheck, parse_proc_status};
    let snap = parse_proc_status(text).map_err(|_| ())?;
    if matches!(snap.uid.root_check(), RootUidCheck::Root { .. }) {
        return Ok(0);
    }
    Ok(snap.uid.effective)
}

/// rootful の拒否。euid 0 は start と同じ `PERMISSION_DENIED`・`ROOTFUL_REFUSED_MESSAGE`、取得失敗は `FAILED_PRECONDITION`。
fn rootful_refusal(euid: Result<u32, ()>) -> Result<(), TraitError> {
    match euid {
        Ok(0) => Err(TraitError::new(ErrorCode::PermissionDenied, MSG_ROOTFUL)),
        Ok(_) => Ok(()),
        Err(()) => Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            MSG_CREDENTIALS,
        )),
    }
}

/// plugin の起動時の rootful の拒否（SEC-5・CRI-2）。
///
/// - 前提: 監査 relay の fork・状態ルート・インスタンスロック・op-stats の置き先より前に呼ぶ（uid 0 で何も作らない）
/// - エラー: `rootful_refusal` と同じ区分と固定文言
/// - 試験専用 feature `rootful-test-support` では、環境変数 `FANDHE_CONTAINER_TEST_SELF_STATUS` のファイルを
///   `/proc/self/status` の代わりに読む（非 root のまま uid 0 を与えるため）
pub fn refuse_rootful_process() -> Result<(), TraitError> {
    #[cfg(feature = "rootful-test-support")]
    if let Some(path) = std::env::var_os("FANDHE_CONTAINER_TEST_SELF_STATUS") {
        let euid = std::fs::read_to_string(path)
            .map_err(|_| ())
            .and_then(|text| euid_from_status(&text));
        return rootful_refusal(euid);
    }
    rootful_refusal(current_euid())
}

/// 保持役 provider を注入するか（Linux の本番構成）。`current_euid` が 0（uid のどれかが 0）と確定したときだけ
/// 注入しない（rootful は恒久拒否。#4709）。読めない場合は注入し、provider の `spawn` の検査が fail-closed で落とす。
pub fn should_inject_pod_holder<E>(euid: Result<u32, E>) -> bool {
    !matches!(euid, Ok(0))
}

/// 現在のプロセスについて [`should_inject_pod_holder`] の入力を得る。
pub(crate) fn inject_for_current_process() -> bool {
    should_inject_pod_holder(current_euid())
}

#[cfg(test)]
mod tests;
/// supervisor の bin の検査を試験する共通の足場（stream-exec helper の起動と supervisor の直接起動の単体試験が使う。#4499）。
#[cfg(test)]
pub(crate) mod bin_fixture {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::time::{Duration, Instant};

    use fandhe_container_core::traits::ErrorCode;
    use fandhe_container_supervisor::pod_holder::holder_executable_beside;

    /// fixture が起動する子プロセス（cp・chmod・mkfifo）の待ちの期限（REPAIR-5）。
    const BIN_FIXTURE_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
    /// 期限切れで kill した後に回収を待つ猶予。
    const BIN_FIXTURE_REAP_GRACE: Duration = Duration::from_secs(5);
    const BIN_FIXTURE_POLL: Duration = Duration::from_millis(10);

    /// 子を `timeout` まで待つ。期限切れなら kill して猶予の間回収を試み、理由つきの Err を返す（REPAIR-5・CRI-6）。
    fn wait_child_until(
        child: &mut Child,
        timeout: Duration,
        label: &str,
    ) -> Result<ExitStatus, String> {
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(st)) => return Ok(st),
                Ok(None) => {}
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.try_wait();
                    return Err(format!("{label}: try_wait failed: {e}"));
                }
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let grace = Instant::now() + BIN_FIXTURE_REAP_GRACE;
                let mut reaped = false;
                while Instant::now() < grace {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        reaped = true;
                        break;
                    }
                    std::thread::sleep(BIN_FIXTURE_POLL);
                }
                return Err(format!(
                    "{label} timed out after {timeout:?} (REPAIR-5); reaped={reaped}"
                ));
            }
            std::thread::sleep(BIN_FIXTURE_POLL);
        }
    }

    /// 一時ディレクトリ（0755）と、その中の plugin の実体のパス・隣の supervisor のパス。
    pub(crate) struct BinFixture {
        pub(crate) dir: PathBuf,
        pub(crate) exe: PathBuf,
        pub(crate) sup: PathBuf,
        /// 排他作成（残骸を消さず別名へ退避）したディレクトリの所有。Drop で自分の分だけ消す（#4499）。
        _guard: crate::test_root::TestRoot,
    }

    impl BinFixture {
        pub(crate) fn new(tag: &str) -> Self {
            let guard = crate::test_root::test_root("fc-bin4499", tag);
            let dir: PathBuf = guard.to_path_buf();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
            let exe = dir.join("plugin");
            let sup = holder_executable_beside(&exe).expect("beside");
            Self {
                dir,
                exe,
                sup,
                _guard: guard,
            }
        }

        /// 隣の固定名へ ELF（`true`）の複製を `mode` で置く（`/proc/self/fd/N` の exec は `#!` を実行できないため ELF）。
        ///
        /// 複製と chmod は子プロセスで行い、試験のプロセスに配置先への書き込み用 fd を一切開かない。並列の試験が fork
        /// すると、子は exec までその fd の複製を持ち、直後の検証済み fd の exec が `ETXTBSY` で失敗するため（手本は
        /// `install_fake_exe`）。なお `place_fifo` は書き込み用 fd を開かないため対象外。
        pub(crate) fn place_elf(&self, mode: u32) {
            let src = std::fs::canonicalize("/usr/bin/true").expect("true");
            let _ = std::fs::remove_file(&self.sup);
            let mut child = Command::new("/bin/sh")
                .arg("-c")
                .arg("cp -- \"$1\" \"$2\" && chmod \"$3\" \"$2\"")
                .arg("place-elf")
                .arg(&src)
                .arg(&self.sup)
                .arg(format!("{mode:o}"))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn place-elf");
            let status = wait_child_until(&mut child, BIN_FIXTURE_WAIT_TIMEOUT, "place-elf")
                .unwrap_or_else(|msg| panic!("{msg}"));
            assert!(status.success(), "place-elf failed: {status:?}");
            let meta = std::fs::symlink_metadata(&self.sup).expect("stat");
            assert!(meta.is_file());
            assert_eq!(meta.permissions().mode() & 0o7777, mode);
        }

        /// 隣の固定名へ FIFO（open がブロックし得る種別）を置く。`mkfifo` の待ちは期限つき（REPAIR-5・#4559）。
        pub(crate) fn place_fifo(&self) {
            let _ = std::fs::remove_file(&self.sup);
            let mut child = Command::new("mkfifo")
                .arg(&self.sup)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn mkfifo");
            let status = wait_child_until(&mut child, BIN_FIXTURE_WAIT_TIMEOUT, "mkfifo")
                .unwrap_or_else(|msg| panic!("{msg}"));
            assert!(status.success(), "mkfifo failed: {status:?}");
            std::fs::set_permissions(&self.sup, std::fs::Permissions::from_mode(0o755))
                .expect("chmod");
        }

        pub(crate) fn set_dir_mode(&self, mode: u32) {
            std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(mode))
                .expect("chmod");
        }

        /// 祖先（一時ディレクトリの上位）が検査を通る環境か。通らない環境では成功系を要求しない。
        pub(crate) fn ancestors_ok(&self, euid: u32) -> bool {
            super::check_ancestors_trust(&self.sup, euid).is_ok()
        }
    }

    /// 拒否の区分と固定文言を照合する。
    pub(crate) fn assert_untrusted(code: ErrorCode, msg: &str) {
        assert_eq!(code, ErrorCode::FailedPrecondition);
        assert_eq!(msg, super::MSG_UNTRUSTED_EXE);
    }

    /// REPAIR-5・CRI-6・#4559: 止まった子は期限で kill・回収され、理由つきの Err になる。
    #[test]
    fn repair5_4559_bin_fixture_wait_times_out_and_reaps_stuck_child() {
        use std::os::unix::process::ExitStatusExt as _;
        let mut child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let start = Instant::now();
        let err = wait_child_until(&mut child, Duration::from_millis(200), "sleep")
            .expect_err("must time out");
        let elapsed = start.elapsed();
        assert!(err.contains("sleep timed out"), "{err}");
        assert!(err.contains("REPAIR-5"), "{err}");
        assert!(err.contains("reaped=true"), "{err}");
        assert!(elapsed >= Duration::from_millis(200), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
        let st = child.try_wait().expect("try_wait").expect("already reaped");
        assert_eq!(st.signal(), Some(9));
    }

    /// REPAIR-5・CRI-6・#4559: 期限内に終わる子の終了コードはそのまま返る。
    #[test]
    fn repair5_4559_bin_fixture_wait_returns_exit_status_within_deadline() {
        for (cmd, code) in [("true", 0), ("false", 1)] {
            let mut child = Command::new(cmd).spawn().expect("spawn");
            let st = wait_child_until(&mut child, Duration::from_secs(30), cmd).expect("ok");
            assert_eq!(st.code(), Some(code), "{cmd}");
        }
    }
}

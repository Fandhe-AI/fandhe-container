//! ゲスト VM 内のコンテナごとの委譲スコープ `/fandhe/containers/fc-<id>`（MAC-4・CORE-3）。
//!
//! 設計は `docs/design/macos-shared-vm.md`「ゲスト内の cgroup 委譲と supervisor の起動」。
//! - 前提: guest-init が `/fandhe/containers` を作り、ゲストの利用者へ委譲済み
//! - 起動: supervisor が spawn 直後（単一スレッドのうち）に [`enter_guest_container_scope`] で自分をスコープの
//!   退避リーフ `fc-runtime` へ移す。以後は `DelegatedCgroup::detect_pre_evacuated` がスコープを委譲スコープとして扱う
//! - 回収: [`remove_guest_container_scope`] が (1) supervisor の終了確認 → (2) コンテナ cgroup → (3) `fc-runtime`
//!   → (4) スコープ の順に消す。(1)〜(3) が残る間は (4) をせず、`code`・固定文言の `message` で失敗する
//! - `unsafe` は持たず、syscall は既存の `crate::sys` のラッパー経由

use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd as _, OwnedFd};
use std::time::Duration;

use super::{
    CGROUP_DIR_MODE, CONTAINER_PREFIX, CgroupError, CgroupName, CgroupStep, EVACUATION_LEAF,
    NAME_MAX, PROCS_LIMIT, cstring, exec_kill::wait_unpopulated, io_error, open_cgroup_dir,
    open_cgroup_root, parse_procs, read_iface, read_self_cgroup, remove_verified_at, sys_error,
    verify_delegated_scope,
};
use crate::oci_runtime::CgroupRemoval;
use crate::sys::{self, SysError};
use crate::traits::{CgroupPlacement, CgroupScope, ContainerId, ErrorCode, TraitError};

/// `/sys/fs/cgroup` 起点のスコープの親（guest-init の `fandhe/containers`）。
const GUEST_PARENT: [&str; 2] = ["fandhe", "containers"];

/// ゲストのスコープの名前 `fc-<id>`。
///
/// [`CgroupName::new`] と違い ID `runtime` も受ける。スコープは `containers/` の直下で、退避リーフ
/// `containers/fc-<id>/fc-runtime` とは階層が違うため衝突しない。上限は同じ 255 バイト。
fn guest_scope_name(id: &ContainerId) -> Result<CgroupName, CgroupError> {
    let name = format!("{CONTAINER_PREFIX}{}", id.as_str());
    if name.len() > NAME_MAX {
        return Err(CgroupError::new(
            ErrorCode::InvalidArgument,
            CgroupStep::CreateChild,
            "cgroup name exceeds 255 bytes",
        ));
    }
    Ok(CgroupName(name))
}

/// コンテナ `id` のゲストのスコープ（`/fandhe/containers/fc-<id>`）。名前の規則は `guest_scope_name`。
pub fn guest_container_scope(id: &ContainerId) -> Result<CgroupScope, TraitError> {
    let name = guest_scope_name(id).map_err(|e| TraitError::new(e.code, e.message))?;
    CgroupScope::new(&format!(
        "/{}/{}/{}",
        GUEST_PARENT[0],
        GUEST_PARENT[1],
        name.as_str()
    ))
}

/// ゲスト内 CLI の cgroup（guest-init が CLI を入れる `/fandhe/cli`）。
pub const GUEST_CLI_CGROUP: &str = "/fandhe/cli";

/// 自プロセスの cgroup の位置づけ（[`guest_cli_placement`] の結果）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GuestCliPlacement {
    /// guest-init が CLI を入れる [`GUEST_CLI_CGROUP`] にいる。
    GuestCli,
    /// それ以外（通常のホスト・ゲストの別の cgroup）。
    Elsewhere,
}

/// 自プロセスの cgroup が [`GUEST_CLI_CGROUP`] か。ゲスト向けモードを通常のホストで使わせない検査に使う。
pub fn guest_cli_placement() -> Result<GuestCliPlacement, CgroupError> {
    Ok(if read_self_cgroup()?.display() == GUEST_CLI_CGROUP {
        GuestCliPlacement::GuestCli
    } else {
        GuestCliPlacement::Elsewhere
    })
}

/// ゲストのスコープ `fc-<id>` と退避リーフ `fc-runtime` を作り（既存なら使う）、自プロセスをリーフへ移して
/// `/proc/self/cgroup` で確かめる。
///
/// - 前提: 単一スレッドで呼ぶ（`cgroup.procs` への書き込みはスレッドグループごと移す）
/// - 理由: スコープで controller を有効にした後はスコープ直下へ移せない（no internal process）。最初から
///   リーフに置けば、前回の supervisor が有効化の後に落ちていても入れる（`detect_pre_evacuated` と対）
/// - エラー: 作成・移動・確認のどれかの失敗。移動の後の確認の失敗では元へ戻さない（呼び出し元は起動を止める）
pub fn enter_guest_container_scope(id: &ContainerId) -> Result<(), CgroupError> {
    let name = guest_scope_name(id)?;
    let parent = open_guest_parent()?;
    let scope = mkdir_open(&parent, name.as_str())?;
    let leaf = mkdir_open(&scope, EVACUATION_LEAF)?;
    let step = CgroupStep::Evacuate;
    let procs = cstring(step, "cgroup.procs")?;
    let wfd =
        sys::open_write_at(leaf.as_fd(), &procs).map_err(|e| sys_error(step, "cgroup.procs", e))?;
    File::from(wfd)
        .write_all(std::process::id().to_string().as_bytes())
        .map_err(|e| io_error(step, "cgroup.procs", &e))?;
    let want = guest_container_scope(id)
        .map_err(|e| CgroupError::new(e.code(), CgroupStep::VerifyEvacuation, e.message()))?;
    if read_self_cgroup()?.display() != format!("{}/{EVACUATION_LEAF}", want.as_str()) {
        return Err(CgroupError::precondition(
            CgroupStep::VerifyEvacuation,
            "own cgroup is not the guest runtime leaf after the move",
        ));
    }
    Ok(())
}

/// `dir` の下に `name` を作り（既存なら使う）、`O_NOFOLLOW` で開く。
fn mkdir_open(dir: &OwnedFd, name: &str) -> Result<OwnedFd, CgroupError> {
    let step = CgroupStep::CreateChild;
    let c = cstring(step, name)?;
    match sys::mkdir_at(dir.as_fd(), &c, CGROUP_DIR_MODE) {
        Ok(()) => {}
        Err(SysError::Os(e)) if e == sys::EEXIST => {}
        Err(e) => return Err(sys_error(step, name, e)),
    }
    open_cgroup_dir(CgroupStep::Evacuate, dir.as_fd(), name)
}

/// 記録の配置がゲストのスコープのコンテナ cgroup を、決まった順序で回収する（モジュール doc の (1)〜(4)）。
///
/// - 前提: `placement` のスコープが [`guest_container_scope`] と一致する（違えば何もせず `FailedPrecondition`）
/// - `remove_container`: (2) の実体（記録の配置のコンテナ cgroup を消す。`remove_recorded` を渡す）
/// - 戻り値: スコープが無ければ `NotPresent`（(2) も呼ばない）。消し終えたら `Removed`
/// - エラー: (1) は `supervisor_wait` を過ぎたら `Timeout`。失敗した段より後は行わない
pub fn remove_guest_container_scope<F>(
    id: &ContainerId,
    placement: &CgroupPlacement,
    supervisor_wait: Duration,
    remove_container: F,
) -> Result<CgroupRemoval, TraitError>
where
    F: FnOnce() -> Result<CgroupRemoval, TraitError>,
{
    if *placement.scope() != guest_container_scope(id)? {
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "recorded cgroup scope is not the guest container scope",
        ));
    }
    let name = guest_scope_name(id).map_err(|e| TraitError::new(e.code, "invalid container id"))?;
    let Some(ops) = FdGuestScope::open(&name).map_err(|e| kept(e.code, Stage::Open))? else {
        return Ok(CgroupRemoval::NotPresent);
    };
    reclaim_in_order(&ops, supervisor_wait, remove_container)
}

/// 配置を記録する前に失敗した起動の、ゲストのスコープを回収する（MAC-4・CORE-3）。
///
/// - 前提: そのコンテナの supervisor は終了済み（呼び出し元が子の終了を確かめる）
/// - 順序: スコープ全体が空になるのを待ち、(1)・(3)・(4) は [`remove_guest_container_scope`] と同じ。(2) は消さない
/// - 安全: 配置を記録済みのコンテナ cgroup が残れば (4) の rmdir が失敗し、スコープは delete の回収へ残る
/// - 戻り値: スコープが無ければ `NotPresent`、消し終えたら `Removed`
pub fn reclaim_unrecorded_guest_container_scope(
    id: &ContainerId,
    supervisor_wait: Duration,
) -> Result<CgroupRemoval, TraitError> {
    let name = guest_scope_name(id).map_err(|e| TraitError::new(e.code, "invalid container id"))?;
    let Some(ops) = FdGuestScope::open(&name).map_err(|e| kept(e.code, Stage::Open))? else {
        return Ok(CgroupRemoval::NotPresent);
    };
    // supervisor が fork した監査の helper は supervisor の後に終わりうる。スコープ全体が空になるまで待つ。
    wait_unpopulated(ops.scope.as_fd(), supervisor_wait)
        .map_err(|e| kept(e.code, Stage::Supervisor))?;
    reclaim_in_order(&ops, supervisor_wait, || Ok(CgroupRemoval::NotPresent))
}

/// 回収の段。失敗の固定文言を決める。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Open,
    Supervisor,
    RuntimeLeaf,
    Scope,
}

/// 段 `stage` の失敗を、スコープを残した旨の固定文言で返す（パス・errno を含めない）。
fn kept(code: ErrorCode, stage: Stage) -> TraitError {
    let message = match stage {
        Stage::Open => "guest container scope kept: failed to open it",
        Stage::Supervisor => "guest container scope kept: supervisor has not exited",
        Stage::RuntimeLeaf => "guest container scope kept: failed to remove the runtime leaf",
        Stage::Scope => "failed to remove the guest container scope",
    };
    TraitError::new(code, message)
}

/// 回収の各段の操作（試験で順序を確かめる継ぎ目）。
trait GuestScopeOps {
    /// (1) スコープ直下にプロセスが無く、`fc-runtime` が空になるまで待つ（無ければ即座に成功）。
    fn wait_runtime_exit(&self, timeout: Duration) -> Result<(), CgroupError>;
    /// (3) `fc-runtime` を消す（無ければ何もしない）。
    fn remove_runtime_leaf(&self) -> Result<(), CgroupError>;
    /// (4) スコープを消す。
    fn remove_scope(&self) -> Result<(), CgroupError>;
}

/// (1)〜(4) を順に行い、失敗した段で止める。
fn reclaim_in_order<O, F>(
    ops: &O,
    supervisor_wait: Duration,
    remove_container: F,
) -> Result<CgroupRemoval, TraitError>
where
    O: GuestScopeOps,
    F: FnOnce() -> Result<CgroupRemoval, TraitError>,
{
    ops.wait_runtime_exit(supervisor_wait)
        .map_err(|e| kept(e.code, Stage::Supervisor))?;
    remove_container()?;
    ops.remove_runtime_leaf()
        .map_err(|e| kept(e.code, Stage::RuntimeLeaf))?;
    ops.remove_scope().map_err(|e| kept(e.code, Stage::Scope))?;
    Ok(CgroupRemoval::Removed)
}

/// fd で開いたスコープとその親（本番の [`GuestScopeOps`]）。
struct FdGuestScope {
    parent: OwnedFd,
    name: CgroupName,
    scope: OwnedFd,
    leaf: Option<OwnedFd>,
}

impl FdGuestScope {
    /// 親・スコープ・`fc-runtime` を開く。スコープが無ければ `None`。スコープは委譲の規則で検証する。
    fn open(name: &CgroupName) -> Result<Option<Self>, CgroupError> {
        let parent = open_guest_parent()?;
        let scope = match open_cgroup_dir(CgroupStep::OpenRoot, parent.as_fd(), name.as_str()) {
            Ok(fd) => fd,
            Err(e) if e.code == ErrorCode::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        verify_delegated_scope(&scope, false, sys::effective_uid())?;
        let leaf = match open_cgroup_dir(CgroupStep::OpenRoot, scope.as_fd(), EVACUATION_LEAF) {
            Ok(fd) => Some(fd),
            Err(e) if e.code == ErrorCode::NotFound => None,
            Err(e) => return Err(e),
        };
        Ok(Some(Self {
            parent,
            name: name.clone(),
            scope,
            leaf,
        }))
    }
}

impl GuestScopeOps for FdGuestScope {
    fn wait_runtime_exit(&self, timeout: Duration) -> Result<(), CgroupError> {
        // スコープ直下にプロセスが残る（想定外の配置）なら、空の `fc-runtime` だけを見て通さない。
        let step = CgroupStep::Cleanup;
        let procs = read_iface(step, self.scope.as_fd(), "cgroup.procs", PROCS_LIMIT)?;
        if !parse_procs(step, &procs)?.is_empty() {
            return Err(CgroupError::precondition(
                step,
                "guest container scope still has processes",
            ));
        }
        match &self.leaf {
            Some(leaf) => wait_unpopulated(leaf.as_fd(), timeout),
            None => Ok(()),
        }
    }

    fn remove_runtime_leaf(&self) -> Result<(), CgroupError> {
        match &self.leaf {
            Some(leaf) => remove_verified_at(self.scope.as_fd(), EVACUATION_LEAF, leaf.as_fd()),
            None => Ok(()),
        }
    }

    fn remove_scope(&self) -> Result<(), CgroupError> {
        remove_verified_at(self.parent.as_fd(), self.name.as_str(), self.scope.as_fd())
    }
}

/// `/sys/fs/cgroup/fandhe/containers` を 1 要素ずつ `O_NOFOLLOW` で開く。
fn open_guest_parent() -> Result<OwnedFd, CgroupError> {
    let mut cur = open_cgroup_root()?;
    for comp in GUEST_PARENT {
        cur = open_cgroup_dir(CgroupStep::OpenRoot, cur.as_fd(), comp)?;
    }
    Ok(cur)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// 呼ばれた段を記録し、指定の段だけ失敗させる偽物。
    struct Fake {
        calls: RefCell<Vec<&'static str>>,
        fail: Option<&'static str>,
    }

    impl Fake {
        fn failing(fail: Option<&'static str>) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                fail,
            }
        }

        fn step(&self, name: &'static str, code: ErrorCode) -> Result<(), CgroupError> {
            self.calls.borrow_mut().push(name);
            if self.fail == Some(name) {
                return Err(CgroupError::new(code, CgroupStep::Cleanup, "fake"));
            }
            Ok(())
        }
    }

    impl GuestScopeOps for Fake {
        fn wait_runtime_exit(&self, _: Duration) -> Result<(), CgroupError> {
            self.step("supervisor", ErrorCode::Timeout)
        }
        fn remove_runtime_leaf(&self) -> Result<(), CgroupError> {
            self.step("runtime", ErrorCode::FailedPrecondition)
        }
        fn remove_scope(&self) -> Result<(), CgroupError> {
            self.step("scope", ErrorCode::FailedPrecondition)
        }
    }

    fn run(
        fake: &Fake,
        container: Result<CgroupRemoval, TraitError>,
    ) -> Result<CgroupRemoval, TraitError> {
        reclaim_in_order(fake, Duration::from_secs(1), || {
            fake.calls.borrow_mut().push("container");
            container
        })
    }

    /// MAC-4・CORE-3: 回収は (1) supervisor → (2) コンテナ → (3) fc-runtime → (4) スコープ の順。
    #[test]
    fn mac4_4659_reclaims_in_the_designed_order() {
        let fake = Fake::failing(None);
        assert_eq!(
            run(&fake, Ok(CgroupRemoval::Removed)).unwrap(),
            CgroupRemoval::Removed
        );
        assert_eq!(
            *fake.calls.borrow(),
            ["supervisor", "container", "runtime", "scope"]
        );
    }

    /// MAC-4・CORE-3: (1)〜(3) のどれかが残れば、それより後（特に (4)）をせず code と固定文言で失敗する。
    #[test]
    fn mac4_4659_keeps_the_scope_while_an_earlier_stage_remains() {
        let cases: [(Option<&str>, &[&str], ErrorCode, &str); 3] = [
            (
                Some("supervisor"),
                &["supervisor"],
                ErrorCode::Timeout,
                "guest container scope kept: supervisor has not exited",
            ),
            (
                None,
                &["supervisor", "container"],
                ErrorCode::FailedPrecondition,
                "container cgroup is not empty or changed; retry",
            ),
            (
                Some("runtime"),
                &["supervisor", "container", "runtime"],
                ErrorCode::FailedPrecondition,
                "guest container scope kept: failed to remove the runtime leaf",
            ),
        ];
        for (fail, calls, code, message) in cases {
            let fake = Fake::failing(fail);
            let container = if fail.is_none() {
                Err(TraitError::new(
                    ErrorCode::FailedPrecondition,
                    "container cgroup is not empty or changed; retry",
                ))
            } else {
                Ok(CgroupRemoval::Removed)
            };
            let err = run(&fake, container).unwrap_err();
            assert_eq!(*fake.calls.borrow(), calls);
            assert_eq!(err.code(), code);
            assert_eq!(err.message(), message);
        }
    }

    /// MAC-4: (4) の失敗も固定文言で返す。
    #[test]
    fn mac4_4659_scope_removal_failure_is_structured() {
        let fake = Fake::failing(Some("scope"));
        let err = run(&fake, Ok(CgroupRemoval::NotPresent)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(err.message(), "failed to remove the guest container scope");
    }

    /// MAC-4・CORE-3: 試験を走らせるホスト（guest-init の外）では CLI 用 cgroup の判定が偽になる。
    #[test]
    fn mac4_4659_host_process_is_not_in_the_guest_cli_cgroup() {
        assert_eq!(
            guest_cli_placement().ok(),
            Some(GuestCliPlacement::Elsewhere)
        );
    }

    /// MAC-4・CORE-3: 記録前の失敗の回収は、ゲストの cgroup が無いホストでは何も消さず構造化エラーで止まる。
    #[test]
    fn mac4_4659_unrecorded_reclaim_on_a_host_touches_nothing() {
        let id = ContainerId::new("c1".to_owned()).unwrap();
        let err = reclaim_unrecorded_guest_container_scope(&id, Duration::ZERO).unwrap_err();
        assert_eq!(
            err.message(),
            "guest container scope kept: failed to open it"
        );
    }

    /// MAC-4・CORE-3: create が受ける ID `runtime` もゲストのスコープを持つ（退避リーフとは階層が違う）。
    #[test]
    fn mac4_4659_runtime_id_has_a_guest_scope() {
        let id = ContainerId::new("runtime".to_owned()).unwrap();
        assert_eq!(
            guest_container_scope(&id).unwrap().as_str(),
            "/fandhe/containers/fc-runtime"
        );
        assert_eq!(guest_scope_name(&id).unwrap().as_str(), "fc-runtime");
        let over = ContainerId::new("a".repeat(253)).unwrap();
        assert_eq!(
            guest_scope_name(&over).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }

    /// MAC-4: スコープは `/fandhe/containers/fc-<id>`。記録が別のスコープなら何もせず拒否する。
    #[test]
    fn mac4_4659_scope_path_and_mismatch_is_rejected() {
        let id = ContainerId::new("c1".to_owned()).unwrap();
        assert_eq!(
            guest_container_scope(&id).unwrap().as_str(),
            "/fandhe/containers/fc-c1"
        );
        let other = CgroupPlacement::new(
            CgroupScope::new("/user.slice/x.scope").unwrap(),
            crate::traits::StateRevision::from_raw(1),
        );
        let err = remove_guest_container_scope(&id, &other, Duration::ZERO, || {
            panic!("must not remove the container cgroup")
        })
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "recorded cgroup scope is not the guest container scope"
        );
    }
}

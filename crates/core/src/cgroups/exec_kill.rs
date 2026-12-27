//! exec 用の子 cgroup の作成・参加・`cgroup.kill` による停止・削除の fd 操作（SUP-6・SUP-4・TASK-163 追補・MS-9）。
//!
//! exec のコマンドは、実行後に親死亡シグナルを `prctl` で解除でき、二重 fork
//! した子孫には親死亡シグナルが引き継がれない。そこで exec ごとにコンテナ cgroup の直下へ子
//! cgroup（`exec-<nonce>`）を作り、コマンドだけをそこへ入れて、停止は `cgroup.kill` で子孫ごと行う（CORE-4: cgroup v2
//! のみ）。呼び出し元は `exec::cgroup_join`（安全 API）。`unsafe` は持たず、syscall は `crate::sys` の既存ラッパー経由。
//!
//! - 作成は検証済みのコンテナ cgroup のディレクトリ fd 相対（`mkdirat`。パスの再解決なし。SEC-1）。同名が既にあれば
//!   `AlreadyExists` で失敗し、既存の cgroup を採用しない。作成直後に cgroup2・（非 root なら）所有者が euid・`cgroup.procs`
//!   が空であることを確認し、`cgroup.procs` と `cgroup.kill` の書き込み fd を確保する。`cgroup.kill`（Linux 5.14
//!   以降）が開けなければ作成を巻き戻して拒否する（fail-closed。親死亡シグナルだけへ縮退しない）
//! - **書き込み fd は制限の再適用の前に確保する**: exec 専用プロセスは再適用後に Landlock が掛かり、cgroupfs への `open` /
//!   `rmdir` はできない。開いた後の fd への `write`（`cgroup.kill` へ `1`・`cgroup.procs` へ `0`）は Landlock の対象外のため、worker
//!   は保持 fd で停止できる。**削除（`rmdir`）は制限の掛かっていない呼び出しプロセスが
//!   名前から開き直して行う**（[`remove_exec_child_cgroup_at`]。冪等）
//! - 参加は子（fork 直後・`exec` 前）が `cgroup.procs` へ `0`（書き手自身）を書く。
//!   子孫が存在する前に入るため競合がない。この cgroup に controller は有効化しない（内部プロセス禁止規則: 親は pid1
//!   を直接持つため `cgroup.subtree_control` は空のまま）。親 cgroup の `memory.max`・`pids.max` 等は階層的に子孫へ掛かる
//! - 削除は `cgroup.kill` → `cgroup.events` の `populated 0` を上限時間つきで待つ → 保持 fd と同一性を確認して
//!   `rmdir`（`remove_verified_at`）。カーネル応答は上限付きで読み、`unwrap` / 添字アクセスは使わない
//! - **残骸の掃除**（SUP-6・OCI-6・CORE-4）: 呼び出しプロセスが `SIGKILL` された・後始末が上限を超えた・kill
//!   に失敗した場合に残った `exec-*` を、検証済みのコンテナ cgroup の fd を起点に [`sweep_exec_children_at`] が掃除する。
//!   時機ごとの対象は `SweepMode` の doc、列挙の安全性（SEC-1・REPAIR-5）は `sweep_exec_children_at` の doc
//! - 名前指定の `rmdir` は同一性確認と削除の間の差し替えを原理的に塞げない（`DelegatedCgroup` と同じ限界。
//!   削除後に保持 fd 経由で消えたことを確認する）

use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::time::{Duration, Instant};

use super::{
    CgroupError, CgroupStep, PROCS_LIMIT, cstring, io_error, open_cgroup_dir, owner_uid,
    parse_procs, read_iface, removal_confirmed, remove_verified_at, sys_error, validate_component,
};
use crate::observability::{OpName, OpOutcome, OpRecorder};
use crate::sys;
use crate::traits::ErrorCode;

/// `cgroup.events` の読み取り上限（数行の小さなファイル）。
pub(super) const EVENTS_LIMIT: u64 = 4096;

/// 子 cgroup 名の最大長（`exec-<pid>-<連番>` は十分に収まる）。
///
/// stream-exec の wire（supervisor `stream_exec::wire` の `Started` の固定長の名前欄）がこの値を参照する。
pub const NAME_MAX_LEN: usize = 64;

/// 空になるまでの待機の再読み取り間隔。
const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// exec 用の子 cgroup 名を検証する（`exec-` 接頭辞・`[a-z0-9-]`・長さ上限）。
///
/// コンテナ用の `fc-` 接頭辞と衝突しないため、`Pid1Target` の cgroup 完全一致照合と干渉しない。
pub(crate) fn validate_exec_child_name(name: &str) -> Result<(), CgroupError> {
    let step = CgroupStep::CreateChild;
    validate_component(step, name)?;
    let ok = name.len() <= NAME_MAX_LEN
        && name.starts_with("exec-")
        && name.len() > "exec-".len()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !ok {
        return Err(CgroupError::precondition(
            step,
            "exec child cgroup name is not valid",
        ));
    }
    Ok(())
}

/// `cgroup.events` の `populated` を解析する（`1` は子孫を含めてプロセスが居る）。
///
/// 行が無い・値が `0` / `1` 以外は `FailedPrecondition`（カーネル応答の異常。fail-closed）。
pub(crate) fn parse_populated(text: &str) -> Result<bool, CgroupError> {
    let step = CgroupStep::Cleanup;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("populated ") {
            return match value.trim() {
                "0" => Ok(false),
                "1" => Ok(true),
                _ => Err(CgroupError::precondition(
                    step,
                    "cgroup.events has an unexpected populated value",
                )),
            };
        }
    }
    Err(CgroupError::precondition(
        step,
        "cgroup.events has no populated line",
    ))
}

/// `dir` の `cgroup.events` が `populated 0` になるまで `timeout` を上限に待つ（REPAIR-5）。
///
/// 上限を過ぎても空にならなければ `Timeout`。
pub(super) fn wait_unpopulated(
    dir: std::os::fd::BorrowedFd<'_>,
    timeout: Duration,
) -> Result<(), CgroupError> {
    let step = CgroupStep::Cleanup;
    let start = Instant::now();
    loop {
        if !parse_populated(&read_iface(step, dir, "cgroup.events", EVENTS_LIMIT)?)? {
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(CgroupError::new(
                ErrorCode::Timeout,
                step,
                "exec child cgroup still has processes after cgroup.kill",
            ));
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// 非 root のとき、`fd` の所有者が euid であることを確認する（他主体が作った同名の cgroup を採用しない）。
fn require_owned_by_euid(
    step: CgroupStep,
    fd: std::os::fd::BorrowedFd<'_>,
) -> Result<(), CgroupError> {
    let euid = sys::effective_uid();
    if euid == 0 {
        return Ok(());
    }
    let dup = fd
        .try_clone_to_owned()
        .map_err(|e| io_error(step, "dup exec child cgroup", &e))?;
    if owner_uid(step, dup, "stat exec child cgroup")? != euid {
        return Err(CgroupError::new(
            ErrorCode::PermissionDenied,
            step,
            "exec child cgroup is not owned by the effective user",
        ));
    }
    Ok(())
}

/// `cgroup.kill` へ `1` を書く（子孫ごと SIGKILL。冪等）。
pub(super) fn write_kill(kill_w: &File) -> Result<(), CgroupError> {
    let mut w = kill_w;
    w.write_all(b"1")
        .map_err(|e| io_error(CgroupStep::Cleanup, "cgroup.kill", &e))
}

/// 作成済みの exec 用の子 cgroup の fd 一式（書き込み fd は制限の再適用前に確保済み）。
///
/// すべて `O_CLOEXEC`。コマンドの `execve` 前に子が `close_range` で閉じる（コンテナへ渡さない）。
pub(crate) struct ExecChildCgroupFds {
    procs_w: File,
    kill_w: File,
}

impl std::fmt::Debug for ExecChildCgroupFds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecChildCgroupFds").finish_non_exhaustive()
    }
}

impl ExecChildCgroupFds {
    /// コンテナ cgroup `parent` の直下に `name` の子 cgroup を作り、書き込み fd を確保する。
    ///
    /// 契約はモジュール doc。失敗時は作成した cgroup を巻き戻す（巻き戻せなければ呼び出し側の名前指定の削除が拾う）。
    pub(crate) fn create(
        parent: std::os::fd::BorrowedFd<'_>,
        name: &str,
    ) -> Result<Self, CgroupError> {
        let step = CgroupStep::CreateChild;
        validate_exec_child_name(name)?;
        let c = cstring(step, name)?;
        sys::mkdir_at(parent, &c, 0o755)
            .map_err(|e| sys_error(step, "mkdir exec child cgroup", e))?;
        Self::open_created(parent, name).inspect_err(|_| {
            let _ = sys::remove_dir_at(parent, &c);
        })
    }

    fn open_created(parent: std::os::fd::BorrowedFd<'_>, name: &str) -> Result<Self, CgroupError> {
        let step = CgroupStep::CreateChild;
        let dir: OwnedFd = open_cgroup_dir(step, parent, name)?;
        require_owned_by_euid(step, dir.as_fd())?;
        let procs = read_iface(step, dir.as_fd(), "cgroup.procs", PROCS_LIMIT)?;
        if !parse_procs(step, &procs)?.is_empty() {
            return Err(CgroupError::precondition(
                step,
                "exec child cgroup is not empty right after creation",
            ));
        }
        Self::from_dir(dir)
    }

    fn from_dir(dir: OwnedFd) -> Result<Self, CgroupError> {
        let step = CgroupStep::CreateChild;
        let procs = cstring(step, "cgroup.procs")?;
        let kill = cstring(step, "cgroup.kill")?;
        let procs_w = sys::open_write_at(dir.as_fd(), &procs)
            .map_err(|e| sys_error(step, "cgroup.procs", e))?;
        let kill_w = sys::open_write_at(dir.as_fd(), &kill).map_err(|e| match e {
            sys::SysError::Os(errno) if errno == sys::ENOENT => CgroupError::new(
                ErrorCode::Unimplemented,
                step,
                "cgroup.kill is not available (Linux 5.14 or later is required)",
            ),
            other => sys_error(step, "cgroup.kill", other),
        })?;
        Ok(Self {
            procs_w: File::from(procs_w),
            kill_w: File::from(kill_w),
        })
    }

    /// テスト用: 通常のディレクトリ fd（`cgroup.procs` / `cgroup.kill` を置いたもの）から組み立てる。
    #[cfg(test)]
    pub(crate) fn from_dir_for_test(dir: OwnedFd) -> Result<Self, CgroupError> {
        Self::from_dir(dir)
    }

    /// `cgroup.kill` へ `1` を書き、この cgroup の全プロセス（子孫を含む）を `SIGKILL` する。冪等。
    pub(crate) fn kill(&self) -> Result<(), CgroupError> {
        write_kill(&self.kill_w)
    }

    /// 呼び出しプロセス（fork した子）自身をこの cgroup へ移す（`cgroup.procs` へ `0`）。
    ///
    /// 書き手の PID namespace に依存しない。失敗時は所属が変わっていないため、呼び出し側は実行せず終了する。
    pub(crate) fn join_self(&self) -> Result<(), CgroupError> {
        let mut w = &self.procs_w;
        w.write_all(b"0")
            .map_err(|e| io_error(CgroupStep::JoinContainer, "cgroup.procs", &e))
    }
}

/// [`remove_exec_child_cgroup_at`] の結果（将来拡張できる構造）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExecChildRemoval {
    /// 停止して削除した。
    Removed,
    /// 既に存在しなかった（冪等。worker が作る前に失敗した場合など）。
    Absent,
}

/// コンテナ cgroup `container` 直下の `name` を `cgroup.kill` で停止して削除する（冪等）。
///
/// 制限の掛かっていない呼び出しプロセスが、記録から導いたコンテナ cgroup を開き直して呼ぶ。存在しなければ
/// `Absent`。`timeout` は空になるまでの待機の上限（REPAIR-5）。
pub(crate) fn remove_exec_child_cgroup_at(
    container: std::os::fd::BorrowedFd<'_>,
    name: &str,
    timeout: Duration,
) -> Result<ExecChildRemoval, CgroupError> {
    let step = CgroupStep::Cleanup;
    validate_exec_child_name(name)?;
    let entry = match open_cgroup_dir(step, container, name) {
        Ok(fd) => fd,
        Err(e) if e.code == ErrorCode::NotFound => return Ok(ExecChildRemoval::Absent),
        Err(e) => return Err(e),
    };
    require_owned_by_euid(step, entry.as_fd())?;
    kill_wait_remove(container, name, entry.as_fd(), timeout)
}

/// 開いて所有者確認まで済んだ `entry` を `cgroup.kill` で停止し、空になるまで `timeout` を上限に待って、
/// 同一性確認つきで削除する（[`remove_exec_child_cgroup_at`] と delete 前の掃除が共用する）。
fn kill_wait_remove(
    container: std::os::fd::BorrowedFd<'_>,
    name: &str,
    entry: std::os::fd::BorrowedFd<'_>,
    timeout: Duration,
) -> Result<ExecChildRemoval, CgroupError> {
    let step = CgroupStep::Cleanup;
    let kill = cstring(step, "cgroup.kill")?;
    let kill_w = sys::open_write_at(entry, &kill).map_err(|e| sys_error(step, "cgroup.kill", e))?;
    write_kill(&File::from(kill_w))?;
    wait_unpopulated(entry, timeout)?;
    match remove_verified_at(container, name, entry) {
        Ok(()) => Ok(ExecChildRemoval::Removed),
        Err(e) if e.code == ErrorCode::NotFound => Ok(ExecChildRemoval::Absent),
        Err(e) => Err(e),
    }
}

/// exec 用の子 cgroup の有無（[`exec_child_presence_at`] の結果）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExecChildPresence {
    /// 名前のディレクトリが無い。
    Absent,
    /// 名前のディレクトリがある（プロセスが残っているか、回収の途中）。
    Present,
}

/// コンテナ cgroup `container` 直下に `name` のディレクトリがあるかを **読み取り専用** で調べる（CRI-5・SEC-1）。
///
/// `cgroup.kill`・`rmdir`・`cgroup.procs` への書き込みは一切しない。名前は helper の pid と連番で作られ、
/// helper の回収後に別の helper が同じ名前を作りうるため、ここで kill すると別の exec を止めかねない。
/// 読むだけなら再利用で起きるのは「まだある」と見える安全側の誤りだけになる。cgroup v2 のディレクトリは
/// プロセスが残る間 `rmdir` できないため、不在は「そこにいたプロセスが全て消えた」証拠になる。
/// 名前は検証してから開く（`exec-` 接頭辞・`[a-z0-9-]`・1 要素）。非 root は所有者が euid であることも確かめる。
pub(crate) fn exec_child_presence_at(
    container: std::os::fd::BorrowedFd<'_>,
    name: &str,
) -> Result<ExecChildPresence, CgroupError> {
    let step = CgroupStep::Cleanup;
    validate_exec_child_name(name)?;
    let entry = match open_cgroup_dir(step, container, name) {
        Ok(fd) => fd,
        Err(e) if e.code == ErrorCode::NotFound => return Ok(ExecChildPresence::Absent),
        Err(e) => return Err(e),
    };
    require_owned_by_euid(step, entry.as_fd())?;
    Ok(ExecChildPresence::Present)
}

/// 掃除で読むディレクトリエントリ総数の上限（cgroup のインターフェースファイルも数えるため大きめ。REPAIR-5）。
pub(crate) const EXEC_SWEEP_SCAN_LIMIT: usize = 4096;

/// 1 回の掃除で処理する候補（検証を通った名前）数の上限（REPAIR-5）。
pub(crate) const EXEC_SWEEP_CANDIDATE_LIMIT: usize = 256;

/// delete 前の掃除全体で 1 つ持つ、`populated 0` を待つ期限（子ごとに積み重ねない。REPAIR-5）。
///
/// 公開しているのは、plugin-cri が `delete` の待ちの上限（状態ロックの待ち 3 回分 + この値）を具体値で照合するため
/// （`oci_runtime::delete` の module doc「待ちの上限」。CRI-2・REPAIR-5）。
pub const EXEC_SWEEP_DELETE_TIMEOUT: Duration = Duration::from_secs(5);

/// 掃除の方式。時機ごとに対象が違う。
///
/// - `KillAll`（delete 前）: コンテナが停止済みなので、直下の `exec-*` すべてに `cgroup.kill` → `populated 0` を全体で 1
///   つの期限つきで待つ → 同一性確認つきで `rmdir`。停止済みであることは呼び出し側の状態判定に頼らず、
///   先にコンテナ cgroup 自身の `cgroup.procs` が空であることを確かめ、空でなければ何も kill せず `FailedPrecondition`
///   で返す（OCI-6・CORE-2）
/// - `UnpopulatedOnly`（exec 開始時）: 並行する別の exec を壊さないよう `cgroup.kill` を一切書かず、
///   プロセスの居ない残骸だけを消す（プロセスの居るものは delete 前に回収される。割り切り）。さらに名前の pid
///   の持ち主が生きているものにも触れない（作成から `join_self` までの空の間の並行 exec を守る）。
///   判定できないときは触れない
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SweepMode {
    /// delete 前: すべての `exec-*` を `cgroup.kill` で止めて消す。コンテナ cgroup 自身の `cgroup.procs` が
    /// 空（停止済み）であることを先に確かめ、空でなければ何も kill せず `FailedPrecondition`。
    KillAll,
    /// exec 開始時: `cgroup.kill` を書かず、持ち主が居ない空の `exec-*` だけを消す。
    UnpopulatedOnly,
}

/// [`sweep_exec_children_at`] の結果（将来拡張できる構造）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ExecChildSweep {
    /// 削除した数。
    pub(crate) removed: usize,
    /// プロセスが居る・削除の直前に参加された等で残した数（`UnpopulatedOnly` のみ）。
    pub(crate) left_populated: usize,
    /// 名前の pid の持ち主が生きている、または判定できず残した数（`UnpopulatedOnly` のみ）。
    pub(crate) left_owner_alive: usize,
    /// 検証・停止・削除に失敗した数。
    pub(crate) failed: usize,
    /// 件数の上限で打ち切った。
    pub(crate) truncated: bool,
    /// 最初の失敗の `code`（`Timeout` が 1 件でもあればそれを優先）。
    pub(crate) first_error: Option<ErrorCode>,
}

/// 掃除で 1 件の `exec-*` をどう扱ったか（[`ExecChildSweep`] の件数の単位。REPAIR-4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildDisposition {
    /// 削除した。
    Removed,
    /// 既に無かった（並行して削除された）。どの件数にも数えない。
    Absent,
    /// プロセスが居る、または削除の直前に参加された（`rmdir` をカーネルが `EBUSY` / `ENOTEMPTY` で拒否）ので残した。
    LeftPopulated,
    /// 名前の pid の持ち主が生きている、または判定できず残した。
    LeftOwnerAlive,
    /// 検証・停止・削除に失敗した（同一性不一致〔差し替えの検出〕を含む）。値は失敗の `code`。
    Failed(ErrorCode),
}

impl ExecChildSweep {
    /// 1 件分の扱いを件数へ反映する。
    fn apply(&mut self, d: ChildDisposition) {
        match d {
            ChildDisposition::Removed => self.removed += 1,
            ChildDisposition::Absent => {}
            ChildDisposition::LeftPopulated => self.left_populated += 1,
            ChildDisposition::LeftOwnerAlive => self.left_owner_alive += 1,
            ChildDisposition::Failed(code) => {
                self.failed += 1;
                if self.first_error.is_none() || code == ErrorCode::Timeout {
                    self.first_error = Some(code);
                }
            }
        }
    }
}

/// `container` 直下の `exec-*` の名前を列挙する。戻り値の bool は上限で打ち切ったか。
///
/// 名前だけを使う（`file_type` には頼らない）。[`validate_exec_child_name`] を通る UTF-8 の名前だけを、
/// ソートして返す。
fn list_exec_child_names(
    container: std::os::fd::BorrowedFd<'_>,
) -> Result<(Vec<String>, bool), CgroupError> {
    let step = CgroupStep::Cleanup;
    let path = format!("/proc/thread-self/fd/{}", container.as_raw_fd());
    let entries =
        std::fs::read_dir(path).map_err(|e| io_error(step, "list container cgroup", &e))?;
    let mut names = Vec::new();
    let mut truncated = false;
    for (scanned, entry) in entries.enumerate() {
        if scanned >= EXEC_SWEEP_SCAN_LIMIT {
            truncated = true;
            break;
        }
        let entry = entry.map_err(|e| io_error(step, "list container cgroup", &e))?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if validate_exec_child_name(name).is_err() {
            continue;
        }
        if names.len() >= EXEC_SWEEP_CANDIDATE_LIMIT {
            truncated = true;
            break;
        }
        names.push(name.to_owned());
    }
    names.sort();
    Ok((names, truncated))
}

/// `KillAll` の前提: コンテナ cgroup 自身の `cgroup.procs` が空であること（OCI-6・CORE-2・SUP-6）。
///
/// 空でなければ pid1 または exec の worker が居る（稼働中）ので、`exec-*` に `cgroup.kill` を書かず
/// `FailedPrecondition` を返す。呼び出し側（`oci_runtime::delete` の状態判定）が停止済みを確かめていても、
/// それを通らない呼び出し元（force delete 等）が増えたときに稼働中の exec コマンドを止めないための多層防御。
/// 確認と `cgroup.kill` の間に参加される競合は塞げない（停止済みのコンテナには参加する主体が居ない前提）。
fn require_container_stopped(container: std::os::fd::BorrowedFd<'_>) -> Result<(), CgroupError> {
    let step = CgroupStep::Cleanup;
    let procs = read_iface(step, container, "cgroup.procs", PROCS_LIMIT)?;
    if !parse_procs(step, &procs)?.is_empty() {
        return Err(CgroupError::precondition(
            step,
            "container cgroup still has processes; exec child cgroups are left untouched",
        ));
    }
    Ok(())
}

/// 列挙の `NotFound` を、コンテナ cgroup が削除済み（`removed`）なら残骸 0 件として扱う（OCI-6）。
///
/// 並行する delete 等がコンテナ cgroup を先に消した場合、配下に残骸は無い。エラーにせず 0 件とし、続く判定
/// （delete では `remove_child` の `NotFound` → `NotPresent`）に任せて冪等性を揃える。なお glibc の `readdir` は
/// 削除済みディレクトリの `getdents64` の `ENOENT` を終端として扱うため、その場合は列挙自体が 0 件で返る。
/// `NotFound` 以外のエラーと、削除済みを確かめられない `NotFound` はそのまま返す（fail-closed）。
fn listing_or_removed(
    listed: Result<(Vec<String>, bool), CgroupError>,
    removed: impl FnOnce() -> bool,
) -> Result<(Vec<String>, bool), CgroupError> {
    match listed {
        Err(e) if e.code == ErrorCode::NotFound && removed() => Ok((Vec::new(), false)),
        other => other,
    }
}

/// 保持 fd のコンテナ cgroup が削除済みか（保持 fd 起点の `cgroup.events` の lookup が `ENOENT`。
/// `remove_verified_at` の削除確認と同じ根拠）。列挙の `NotFound` が `/proc` の不在等によるものなら、
/// cgroupfs では `cgroup.events` が開けるので `false` になり、列挙のエラーをそのまま返す（fail-closed）。
fn container_removed(container: std::os::fd::BorrowedFd<'_>) -> bool {
    let Ok(events) = cstring(CgroupStep::Cleanup, "cgroup.events") else {
        return false;
    };
    matches!(sys::open_read_at(container, &events), Err(e) if removal_confirmed(&e))
}

/// `exec-<pid>-<seq>` の厳密な形から pid を取り出す。形式外・`0`・`i32::MAX` 超は `None`。
fn owner_pid_of(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("exec-")?;
    let (pid, seq) = rest.split_once('-')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(pid) || !digits(seq) || seq.parse::<u64>().is_err() {
        return None;
    }
    let pid: u32 = pid.parse().ok()?;
    (pid != 0 && i32::try_from(pid).is_ok()).then_some(pid)
}

/// 子 cgroup の持ち主の状態。
enum OwnerState {
    /// 持ち主（または pid を再利用したプロセス）が居る。
    Alive,
    /// 持ち主は居ない（自プロセスの過去の残骸・形式外の名前を含む）。
    Gone,
    /// 判定できない（`pidfd_open` が使えない等）。安全側で触れない。
    Unknown,
}

fn owner_state(name: &str) -> OwnerState {
    let Some(pid) = owner_pid_of(name) else {
        return OwnerState::Gone;
    };
    // 呼び出しプロセスは単一スレッドの exec 専用プロセスで、並行する自分の exec は無い。自分の pid の
    // 子 cgroup は過去の残骸とみなす。
    if pid == std::process::id() {
        return OwnerState::Gone;
    }
    match sys::pidfd_open(pid) {
        Ok(_) => OwnerState::Alive,
        Err(sys::SysError::Os(errno)) if errno == sys::ESRCH => OwnerState::Gone,
        Err(_) => OwnerState::Unknown,
    }
}

/// `container` 直下の `exec-*` を `mode` に従って掃除する（時機ごとの対象は `SweepMode` の doc）。
///
/// 列挙は `/proc/thread-self/fd/<N>` の `read_dir`（`sys` に `getdents64` ラッパーを足さず新しい `unsafe` を増やさないため）。
/// **列挙から使うのは名前だけ**で、名前ごとに [`validate_exec_child_name`]・コンテナ fd 相対の `O_NOFOLLOW|O_DIRECTORY`
/// open・cgroup2 検証・所有者検証を必ず通すため、列挙結果が偽装されても触れる先はコンテナ fd
/// 直下の検証済みの実体に限られる（SEC-1）。総エントリ数と候補数に上限を設け、超過は `truncated`
/// で返す（REPAIR-5）。
///
/// 列挙に失敗したときだけ `Err`（コンテナ cgroup が並行して削除済みなら `Err` にせず 0 件。OCI-6）。
/// 個々の失敗は結果の `failed` / `first_error` に数えて次へ進む。`deadline` は `KillAll` の待機の全体の期限（`UnpopulatedOnly`
/// では使わない）。
///
/// `recorder` があれば、掃除 1 回の成否・レイテンシ・打ち切りと、子 cgroup 1 件ごとの件数（`removed` /
/// `left_*` / `failed`）を `SweepOpNames` の操作名で記録する（REPAIR-4）。delete 前の掃除は `oci_runtime::delete`
/// に注入された記録器を受け、CLI が `export_json_lines` で書き出す。exec 開始時は記録器を持たず `None` を渡し、
/// 件数は戻り値（supervisor の `ExecOutcome::stale_exec_cgroups`）で返す。
pub(crate) fn sweep_exec_children_at(
    container: std::os::fd::BorrowedFd<'_>,
    mode: SweepMode,
    deadline: Instant,
    recorder: Option<&OpRecorder>,
) -> Result<ExecChildSweep, CgroupError> {
    let started = Instant::now();
    let result = sweep_exec_children_inner(container, mode, deadline, recorder);
    if let Some(recorder) = recorder {
        record_sweep(recorder, mode, &result, started.elapsed());
    }
    result
}

/// 掃除の方式ごとの記録先の操作名（REPAIR-4）。`OpName` の許容文字だけで作る固定文字列。
///
/// `KillAll` は持ち主・`populated` で残す判定を持たないため、`left_*` の操作には記録されない（方式によらず
/// 同じ形の名前の組を持つのは、件数の型 [`ExecChildSweep`] と対応させるため）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SweepOpNames {
    /// 掃除 1 回の成否とレイテンシ。
    sweep: &'static str,
    /// 件数上限で打ち切った回数（失敗として数える）。
    cut: &'static str,
    /// 子 cgroup 1 件ごとの結果。success が `removed`、failure が `failed` の件数（レイテンシは 1 件分）。
    child: &'static str,
    /// `left_populated` の件数（success に数える。残すのは失敗ではないため）。
    left_populated: &'static str,
    /// `left_owner_alive` の件数（同上）。
    left_owner_alive: &'static str,
}

/// `KillAll` の掃除の記録先の名前。
const KILL_ALL_SWEEP_NAMES: SweepOpNames = SweepOpNames {
    sweep: "exec_cgroup_sweep_kill_all",
    cut: "exec_cgroup_sweep_kill_all_cut",
    child: "exec_cgroup_sweep_kill_all_child",
    left_populated: "exec_cgroup_sweep_kill_all_left_populated",
    left_owner_alive: "exec_cgroup_sweep_kill_all_left_owner_alive",
};

/// `UnpopulatedOnly` の掃除の記録先の名前。
const UNPOPULATED_SWEEP_NAMES: SweepOpNames = SweepOpNames {
    sweep: "exec_cgroup_sweep_unpopulated",
    cut: "exec_cgroup_sweep_unpopulated_cut",
    child: "exec_cgroup_sweep_unpopulated_child",
    left_populated: "exec_cgroup_sweep_unpopulated_left_populated",
    left_owner_alive: "exec_cgroup_sweep_unpopulated_left_owner_alive",
};

/// exec 用子 cgroup の掃除が、注入された `OpRecorder` へ書きうる操作名の全部（REPAIR-4・CRI-6）。
/// delete の前の掃除（`remove_with_recorder` 経由）が書く名前で、記録箇所の定数（`SweepOpNames`）から組む。
/// `KillAll` は `left_*` を実際には記録しないが同じ形の名前の組を持つため含める（最悪数としては安全側）。
/// 上限 `observability::MAX_TRACKED_OPS` の余裕を数える利用者（plugin-cri の試験）のために公開する。
pub const EXEC_CGROUP_SWEEP_OP_NAMES: [&str; 10] = [
    KILL_ALL_SWEEP_NAMES.sweep,
    KILL_ALL_SWEEP_NAMES.cut,
    KILL_ALL_SWEEP_NAMES.child,
    KILL_ALL_SWEEP_NAMES.left_populated,
    KILL_ALL_SWEEP_NAMES.left_owner_alive,
    UNPOPULATED_SWEEP_NAMES.sweep,
    UNPOPULATED_SWEEP_NAMES.cut,
    UNPOPULATED_SWEEP_NAMES.child,
    UNPOPULATED_SWEEP_NAMES.left_populated,
    UNPOPULATED_SWEEP_NAMES.left_owner_alive,
];

fn sweep_op_names(mode: SweepMode) -> SweepOpNames {
    match mode {
        SweepMode::KillAll => KILL_ALL_SWEEP_NAMES,
        SweepMode::UnpopulatedOnly => UNPOPULATED_SWEEP_NAMES,
    }
}

/// 掃除の成否とレイテンシを、呼び出し元から注入された `recorder` へ記録する（全終了経路。
/// 列挙失敗の `Err`・個別の失敗・件数上限の打ち切りは失敗として数える。打ち切りは別名の操作にも数える）。
/// 記録の失敗（名前上限・カウンタ飽和）は掃除の結果に影響させない。
fn record_sweep(
    recorder: &OpRecorder,
    mode: SweepMode,
    result: &Result<ExecChildSweep, CgroupError>,
    elapsed: Duration,
) {
    let names = sweep_op_names(mode);
    let ok = matches!(result, Ok(v) if v.failed == 0 && !v.truncated);
    let outcome = if ok {
        OpOutcome::Success
    } else {
        OpOutcome::Failure
    };
    record_named(recorder, names.sweep, outcome, elapsed);
    if matches!(result, Ok(v) if v.truncated) {
        record_named(recorder, names.cut, OpOutcome::Failure, elapsed);
    }
}

/// 子 cgroup 1 件の扱いを件数として記録する（`removed` / `left_*` / `failed` を `export_json_lines` の
/// 行から読めるようにする。REPAIR-4）。`Absent` はどの件数にも数えないため記録しない。
fn record_child(recorder: &OpRecorder, mode: SweepMode, d: ChildDisposition, elapsed: Duration) {
    let names = sweep_op_names(mode);
    let (name, outcome) = match d {
        ChildDisposition::Removed => (names.child, OpOutcome::Success),
        ChildDisposition::Failed(_) => (names.child, OpOutcome::Failure),
        ChildDisposition::LeftPopulated => (names.left_populated, OpOutcome::Success),
        ChildDisposition::LeftOwnerAlive => (names.left_owner_alive, OpOutcome::Success),
        ChildDisposition::Absent => return,
    };
    record_named(recorder, name, outcome, elapsed);
}

fn record_named(recorder: &OpRecorder, name: &str, outcome: OpOutcome, elapsed: Duration) {
    if let Ok(n) = OpName::new(name) {
        let _ = recorder.record(&n, outcome, elapsed);
    }
}

fn sweep_exec_children_inner(
    container: std::os::fd::BorrowedFd<'_>,
    mode: SweepMode,
    deadline: Instant,
    recorder: Option<&OpRecorder>,
) -> Result<ExecChildSweep, CgroupError> {
    if mode == SweepMode::KillAll
        && let Err(e) = require_container_stopped(container)
    {
        // 並行して削除された（途中を含む）なら掃除するものは無い（OCI-6）。途中は `cgroup.events` をまだ開けることがあるため
        // `container_removed` では確かめない。何も止めずに戻り、プロセスが残っていれば続く `rmdir` をカーネルが拒否する。
        if e.code == ErrorCode::NotFound {
            return Ok(ExecChildSweep::default());
        }
        return Err(e);
    }
    let (names, truncated) = listing_or_removed(list_exec_child_names(container), || {
        container_removed(container)
    })?;
    let mut out = ExecChildSweep {
        truncated,
        ..ExecChildSweep::default()
    };
    for name in &names {
        let child_started = Instant::now();
        let d = sweep_one(container, name, mode, deadline);
        out.apply(d);
        if let Some(recorder) = recorder {
            record_child(recorder, mode, d, child_started.elapsed());
        }
    }
    Ok(out)
}

/// 1 件分の掃除。開いて所有者を確かめてから、`mode` に従って止めて消す・空なら消す・残す。
fn sweep_one(
    container: std::os::fd::BorrowedFd<'_>,
    name: &str,
    mode: SweepMode,
    deadline: Instant,
) -> ChildDisposition {
    let step = CgroupStep::Cleanup;
    let entry = match open_cgroup_dir(step, container, name) {
        Ok(fd) => fd,
        // 並行して削除された。
        Err(e) if e.code == ErrorCode::NotFound => return ChildDisposition::Absent,
        Err(e) => return ChildDisposition::Failed(e.code),
    };
    if let Err(e) = require_owned_by_euid(step, entry.as_fd()) {
        return ChildDisposition::Failed(e.code);
    }
    match mode {
        SweepMode::KillAll => {
            let left = deadline.saturating_duration_since(Instant::now());
            match kill_wait_remove(container, name, entry.as_fd(), left) {
                Ok(ExecChildRemoval::Removed) => ChildDisposition::Removed,
                Ok(ExecChildRemoval::Absent) => ChildDisposition::Absent,
                // 開いた後に並行して削除された。残っていれば続く親の `rmdir` をカーネルが拒否する（OCI-6）。
                Err(e) if e.code == ErrorCode::NotFound => ChildDisposition::Absent,
                Err(e) => ChildDisposition::Failed(e.code),
            }
        }
        SweepMode::UnpopulatedOnly => sweep_one_unpopulated(container, name, &entry),
    }
}

/// `UnpopulatedOnly` の 1 件分。持ち主が居ない空の子 cgroup だけを消し、それ以外は残す。
fn sweep_one_unpopulated(
    container: std::os::fd::BorrowedFd<'_>,
    name: &str,
    entry: &OwnedFd,
) -> ChildDisposition {
    let step = CgroupStep::Cleanup;
    if !matches!(owner_state(name), OwnerState::Gone) {
        return ChildDisposition::LeftOwnerAlive;
    }
    let populated = read_iface(step, entry.as_fd(), "cgroup.events", EVENTS_LIMIT)
        .and_then(|text| parse_populated(&text));
    match populated {
        Ok(true) => ChildDisposition::LeftPopulated,
        Ok(false) => {
            classify_unpopulated_removal(remove_verified_at(container, name, entry.as_fd()))
        }
        Err(e) => ChildDisposition::Failed(e.code),
    }
}

/// 空と読んだ後の `remove_verified_at` の結果を分類する（REPAIR-4・SUP-6）。
///
/// 「使用中で残す」のは、読んでから削除するまでの間に参加されてカーネルが `rmdir` を `EBUSY` / `ENOTEMPTY` で
/// 拒否した場合（`Cleanup` 段の `FailedPrecondition`）だけ。同一性不一致（`VerifyIdentity` 段。差し替えの検出）
/// を含むそれ以外は失敗に数える（差し替えを `left_populated` に紛れさせず、観測できるようにする）。
fn classify_unpopulated_removal(result: Result<(), CgroupError>) -> ChildDisposition {
    match result {
        Ok(()) => ChildDisposition::Removed,
        Err(e) if e.code == ErrorCode::NotFound => ChildDisposition::Absent,
        Err(e) if e.code == ErrorCode::FailedPrecondition && e.step == CgroupStep::Cleanup => {
            ChildDisposition::LeftPopulated
        }
        Err(e) => ChildDisposition::Failed(e.code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REPAIR-4・CRI-6: 公開一覧は具体値で固定し、実際に記録される名前の集合と一致する。
    #[test]
    fn repair4_4409_exec_cgroup_sweep_op_names_match_recorded_names() {
        assert_eq!(
            EXEC_CGROUP_SWEEP_OP_NAMES,
            [
                "exec_cgroup_sweep_kill_all",
                "exec_cgroup_sweep_kill_all_cut",
                "exec_cgroup_sweep_kill_all_child",
                "exec_cgroup_sweep_kill_all_left_populated",
                "exec_cgroup_sweep_kill_all_left_owner_alive",
                "exec_cgroup_sweep_unpopulated",
                "exec_cgroup_sweep_unpopulated_cut",
                "exec_cgroup_sweep_unpopulated_child",
                "exec_cgroup_sweep_unpopulated_left_populated",
                "exec_cgroup_sweep_unpopulated_left_owner_alive",
            ]
        );
        let rec = OpRecorder::new();
        for mode in [SweepMode::KillAll, SweepMode::UnpopulatedOnly] {
            for d in [
                ChildDisposition::Removed,
                ChildDisposition::LeftPopulated,
                ChildDisposition::LeftOwnerAlive,
                ChildDisposition::Failed(ErrorCode::Internal),
            ] {
                record_child(&rec, mode, d, Duration::from_millis(1));
            }
            let truncated = Ok(ExecChildSweep {
                truncated: true,
                ..ExecChildSweep::default()
            });
            record_sweep(&rec, mode, &truncated, Duration::from_millis(1));
        }
        let mut recorded: Vec<String> = rec
            .snapshot()
            .iter()
            .map(|s| s.name().to_string())
            .collect();
        recorded.sort();
        let mut listed: Vec<String> = EXEC_CGROUP_SWEEP_OP_NAMES
            .iter()
            .map(|n| n.to_string())
            .collect();
        listed.sort();
        assert_eq!(recorded, listed);
    }

    fn tmp(label: &str) -> (crate::scratch_root::ScratchDir, std::path::PathBuf) {
        // pid だけの名前を先に消さず、排他作成の `ScratchDir` の子を使う（REPAIR-12）。
        crate::test_support::scratch_child(&format!("fandhe-execkill-{label}"), "d")
    }

    /// SUP-6・TASK-163 追補: 子 cgroup 名は `exec-` 接頭辞と `[a-z0-9-]` だけを通す。
    #[test]
    fn sup6_exec_child_name_validation() {
        for ok in ["exec-1-2", "exec-12345-0"] {
            assert!(validate_exec_child_name(ok).is_ok(), "{ok}");
        }
        let long = format!("exec-{}", "1".repeat(NAME_MAX_LEN));
        for bad in [
            "",
            "exec-",
            "exec",
            "fc-c1@7",
            "exec-A",
            "exec-1/2",
            "exec-..",
            "exec-1\0",
            "exec_1",
            long.as_str(),
        ] {
            let err = validate_exec_child_name(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::FailedPrecondition, "{bad:?}");
        }
    }

    /// CRI-5・SEC-1: 無い名前は `Absent`、不正な名前は検証で拒否する（どちらも書き込みをしない）。
    #[test]
    fn cri5_4221_presence_absent_and_invalid_name() {
        let (_scratch, d) = tmp("presence");
        let fd = OwnedFd::from(File::open(&d).unwrap());
        assert_eq!(
            exec_child_presence_at(fd.as_fd(), "exec-4242-0").unwrap(),
            ExecChildPresence::Absent
        );
        for bad in ["", "exec-", "fc-c1@7", "exec-A", "exec-1/2", "exec-.."] {
            assert_eq!(
                exec_child_presence_at(fd.as_fd(), bad).unwrap_err().code,
                ErrorCode::FailedPrecondition,
                "{bad:?}"
            );
        }
        assert_eq!(NAME_MAX_LEN, 64);
    }

    /// SUP-6・TASK-163 追補: `populated` の解析は具体値で照合し、異常な応答は拒否する。
    #[test]
    fn sup6_parse_populated_concrete_values() {
        assert!(parse_populated("populated 1\nfrozen 0\n").unwrap());
        assert!(!parse_populated("populated 0\nfrozen 0\n").unwrap());
        assert!(!parse_populated("frozen 0\npopulated 0\n").unwrap());
        for bad in [
            "",
            "frozen 0\n",
            "populated 2\n",
            "populated\n",
            "populated x\n",
        ] {
            assert_eq!(
                parse_populated(bad).unwrap_err().code,
                ErrorCode::FailedPrecondition,
                "{bad:?}"
            );
        }
    }

    /// SUP-6・TASK-163 追補: `cgroup.kill` へ `1`、`cgroup.procs` へ `0` が書かれる。
    #[test]
    fn sup6_kill_and_join_write_expected_bytes() {
        let (_scratch, d) = tmp("write");
        std::fs::write(d.join("cgroup.procs"), "").unwrap();
        std::fs::write(d.join("cgroup.kill"), "").unwrap();
        let fds =
            ExecChildCgroupFds::from_dir_for_test(OwnedFd::from(File::open(&d).unwrap())).unwrap();
        fds.join_self().unwrap();
        fds.kill().unwrap();
        assert_eq!(
            std::fs::read_to_string(d.join("cgroup.procs")).unwrap(),
            "0"
        );
        assert_eq!(std::fs::read_to_string(d.join("cgroup.kill")).unwrap(), "1");
    }

    /// SUP-6・TASK-163 追補: `cgroup.kill` が無い（Linux 5.14 未満）構成は `Unimplemented` で拒否する（fail-closed）。
    #[test]
    fn sup6_missing_cgroup_kill_is_unimplemented() {
        let (_scratch, d) = tmp("nokill");
        std::fs::write(d.join("cgroup.procs"), "").unwrap();
        let err = ExecChildCgroupFds::from_dir_for_test(OwnedFd::from(File::open(&d).unwrap()))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Unimplemented);
    }

    /// SUP-6: 持ち主 pid の解析は `exec-<u32>-<u64>` の厳密な形だけを通す。
    #[test]
    fn sup6_owner_pid_of_parses_only_strict_form() {
        assert_eq!(owner_pid_of("exec-123-4"), Some(123));
        assert_eq!(owner_pid_of("exec-2147483647-0"), Some(2_147_483_647));
        for bad in [
            "exec-stale",
            "exec-0x1-2",
            "exec-123",
            "exec--1",
            "exec-1-",
            "exec-0-1",
            "exec-4294967296-0",
            "exec-2147483648-0",
            "fc-1-1",
        ] {
            assert_eq!(owner_pid_of(bad), None, "{bad}");
        }
    }

    /// 列挙の試験用に、検証を通る名前・通らない名前・symlink・通常ファイルを混在させる。
    fn mixed_dir(label: &str) -> (crate::scratch_root::ScratchDir, std::path::PathBuf) {
        let (_scratch, d) = tmp(label);
        for dir in ["exec-1-1", "exec_1", "fc-x@1", "exec-..", "exec-A"] {
            std::fs::create_dir(d.join(dir)).unwrap();
        }
        std::fs::write(d.join("cgroup.procs"), "").unwrap();
        std::fs::write(d.join("exec-2-2"), "").unwrap();
        std::os::unix::fs::symlink(d.join("exec-1-1"), d.join("exec-3-3")).unwrap();
        (_scratch, d)
    }

    /// SUP-6: 列挙は名前の検証を通ったものだけを返す（`exec-` で始まらない・不正文字は除く）。
    #[test]
    fn sup6_list_exec_child_names_returns_only_valid_names() {
        let (_scratch, d) = mixed_dir("list");
        let fd = OwnedFd::from(File::open(&d).unwrap());
        let (names, truncated) = list_exec_child_names(fd.as_fd()).unwrap();
        assert_eq!(names, ["exec-1-1", "exec-2-2", "exec-3-3"]);
        assert!(!truncated);
    }

    /// SUP-6・SEC-1: 名前の検証を通っても cgroup2 でない・symlink・通常ファイルには触れず、
    /// すべて残して失敗に数える（`KillAll` は他の entry も含めて何も消さない）。
    #[test]
    fn sup6_sweep_does_not_touch_non_cgroup_entries() {
        for mode in [SweepMode::KillAll, SweepMode::UnpopulatedOnly] {
            let (_scratch, d) = mixed_dir("sweepmix");
            let fd = OwnedFd::from(File::open(&d).unwrap());
            let deadline = Instant::now() + Duration::from_millis(50);
            let recorder = OpRecorder::new();
            let out = sweep_exec_children_at(fd.as_fd(), mode, deadline, Some(&recorder)).unwrap();
            assert_eq!(out.removed, 0, "{mode:?}");
            assert_eq!(out.failed, 3, "{mode:?}");
            assert!(out.first_error.is_some(), "{mode:?}");
            // REPAIR-4: 注入した記録器に、掃除 1 回の失敗と子 cgroup ごとの失敗件数（3）が載る。
            let names = sweep_op_names(mode);
            let op = |n: &str| recorder.snapshot_op(&OpName::new(n).unwrap());
            let sweep = op(names.sweep).unwrap();
            assert_eq!((sweep.success(), sweep.failure()), (0, 1), "{mode:?}");
            assert!(sweep.latency().is_some(), "{mode:?}");
            let child = op(names.child).unwrap();
            assert_eq!((child.success(), child.failure()), (0, 3), "{mode:?}");
            for absent in [names.cut, names.left_populated, names.left_owner_alive] {
                assert!(op(absent).is_none(), "{absent} ({mode:?})");
            }
            for kept in [
                "exec-1-1",
                "exec_1",
                "fc-x@1",
                "exec-..",
                "exec-A",
                "cgroup.procs",
                "exec-2-2",
                "exec-3-3",
            ] {
                assert!(
                    d.join(kept).symlink_metadata().is_ok(),
                    "{kept} must remain ({mode:?})"
                );
            }
        }
    }

    /// REPAIR-4: 子 cgroup 1 件ごとの扱いが件数として記録される（`removed` / `failed` は `*_child` の
    /// success / failure、`left_*` はそれぞれの操作の success。`Absent` は数えない）。掃除 1 回の打ち切りは
    /// `*_cut` の failure に、操作名は方式ごとに分かれる。
    #[test]
    fn repair4_sweep_counts_are_recorded_per_child() {
        let recorder = OpRecorder::new();
        let ms = Duration::from_millis(1);
        for d in [
            ChildDisposition::Removed,
            ChildDisposition::Removed,
            ChildDisposition::Failed(ErrorCode::Timeout),
            ChildDisposition::LeftPopulated,
            ChildDisposition::LeftOwnerAlive,
            ChildDisposition::LeftOwnerAlive,
            ChildDisposition::Absent,
        ] {
            record_child(&recorder, SweepMode::UnpopulatedOnly, d, ms);
        }
        let truncated = ExecChildSweep {
            removed: 2,
            truncated: true,
            ..ExecChildSweep::default()
        };
        record_sweep(&recorder, SweepMode::KillAll, &Ok(truncated), ms);
        let counts = |n: &str| {
            let s = recorder.snapshot_op(&OpName::new(n).unwrap()).unwrap();
            (s.success(), s.failure())
        };
        assert_eq!(counts("exec_cgroup_sweep_unpopulated_child"), (2, 1));
        assert_eq!(
            counts("exec_cgroup_sweep_unpopulated_left_populated"),
            (1, 0)
        );
        assert_eq!(
            counts("exec_cgroup_sweep_unpopulated_left_owner_alive"),
            (2, 0)
        );
        assert_eq!(counts("exec_cgroup_sweep_kill_all"), (0, 1));
        assert_eq!(counts("exec_cgroup_sweep_kill_all_cut"), (0, 1));
        assert_eq!(recorder.snapshot().len(), 5);
        assert_eq!(recorder.dropped_records(), 0);
    }

    /// SUP-6・REPAIR-5: 候補が上限を超えたら上限件数までを返し、打ち切りを示す。
    #[test]
    fn sup6_list_exec_child_names_truncates_at_limit() {
        let (_scratch, d) = tmp("trunc");
        for n in 0..=EXEC_SWEEP_CANDIDATE_LIMIT {
            std::fs::create_dir(d.join(format!("exec-{n}-0"))).unwrap();
        }
        let fd = OwnedFd::from(File::open(&d).unwrap());
        let (names, truncated) = list_exec_child_names(fd.as_fd()).unwrap();
        assert_eq!(names.len(), EXEC_SWEEP_CANDIDATE_LIMIT);
        assert!(truncated);
    }

    /// REPAIR-4・SUP-6: 空と読んだ後の削除結果の分類。カーネルの `EBUSY` / `ENOTEMPTY`（`Cleanup` 段の
    /// `FailedPrecondition`）だけを使用中として残し、同一性不一致（差し替えの検出）は失敗に数える。
    #[test]
    fn repair4_unpopulated_removal_counts_identity_mismatch_as_failure() {
        let busy = CgroupError::precondition(CgroupStep::Cleanup, "exec-1-1: errno 16");
        let mismatch = crate::cgroups::identity_mismatch_error();
        assert_eq!(mismatch.code, ErrorCode::FailedPrecondition);
        assert_eq!(mismatch.step, CgroupStep::VerifyIdentity);
        let replaced = CgroupError::new(ErrorCode::Internal, CgroupStep::Cleanup, "replaced");
        let gone = CgroupError::new(ErrorCode::NotFound, CgroupStep::Cleanup, "gone");
        let cases = [
            (Ok(()), ChildDisposition::Removed),
            (Err(gone), ChildDisposition::Absent),
            (Err(busy), ChildDisposition::LeftPopulated),
            (
                Err(mismatch),
                ChildDisposition::Failed(ErrorCode::FailedPrecondition),
            ),
            (Err(replaced), ChildDisposition::Failed(ErrorCode::Internal)),
        ];
        let mut out = ExecChildSweep::default();
        for (result, want) in cases {
            let got = classify_unpopulated_removal(result);
            assert_eq!(got, want);
            out.apply(got);
        }
        assert_eq!(
            out,
            ExecChildSweep {
                removed: 1,
                left_populated: 1,
                left_owner_alive: 0,
                failed: 2,
                truncated: false,
                first_error: Some(ErrorCode::FailedPrecondition),
            }
        );
    }

    /// OCI-6: 列挙の `NotFound` は、コンテナ cgroup が削除済みのときだけ残骸 0 件として扱う。
    /// 削除済みを確かめられない `NotFound` と他のエラーはそのまま返す。
    #[test]
    fn oci6_listing_not_found_of_removed_container_is_zero_children() {
        let not_found = || CgroupError::new(ErrorCode::NotFound, CgroupStep::Cleanup, "gone");
        assert_eq!(
            listing_or_removed(Err(not_found()), || true).unwrap(),
            (Vec::<String>::new(), false)
        );
        assert_eq!(
            listing_or_removed(Err(not_found()), || false)
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );
        let denied = CgroupError::new(ErrorCode::PermissionDenied, CgroupStep::Cleanup, "x");
        assert_eq!(
            listing_or_removed(Err(denied), || true).unwrap_err().code,
            ErrorCode::PermissionDenied
        );
        let listed = (vec!["exec-1-1".to_owned()], true);
        assert_eq!(
            listing_or_removed(Ok(listed.clone()), || true).unwrap(),
            listed
        );
    }

    /// OCI-6: 保持 fd のコンテナ cgroup が並行して消された場合、掃除はエラーにせず残骸 0 件を返す。
    #[test]
    fn oci6_sweep_of_removed_container_reports_zero_stale_children() {
        for mode in [SweepMode::KillAll, SweepMode::UnpopulatedOnly] {
            let (_scratch, d) = tmp("gone");
            std::fs::create_dir(d.join("exec-1-1")).unwrap();
            let fd = OwnedFd::from(File::open(&d).unwrap());
            std::fs::remove_dir_all(&d).unwrap();
            assert!(container_removed(fd.as_fd()), "{mode:?}");
            let deadline = Instant::now() + Duration::from_millis(50);
            let out = sweep_exec_children_at(fd.as_fd(), mode, deadline, None).unwrap();
            assert_eq!(out, ExecChildSweep::default(), "{mode:?}");
        }
    }

    /// OCI-6・#5993: 削除の途中（`cgroup.procs` は消え、`cgroup.events` はまだ開ける）でも、delete 前の掃除は残骸 0 件を返す。
    #[test]
    fn oci6_5993_kill_all_treats_container_being_removed_as_zero_children() {
        let (_scratch, d) = tmp("removing");
        std::fs::write(d.join("cgroup.events"), "populated 0\n").unwrap();
        let fd = OwnedFd::from(File::open(&d).unwrap());
        assert!(!container_removed(fd.as_fd()));
        let deadline = Instant::now() + Duration::from_millis(50);
        let out = sweep_exec_children_at(fd.as_fd(), SweepMode::KillAll, deadline, None).unwrap();
        assert_eq!(out, ExecChildSweep::default());
    }

    /// OCI-6: 生きているコンテナ cgroup（`cgroup.events` が開ける）は削除済みとみなさない。
    #[test]
    fn oci6_live_container_is_not_treated_as_removed() {
        let (_scratch, d) = tmp("live");
        std::fs::write(d.join("cgroup.events"), "populated 0\n").unwrap();
        let fd = OwnedFd::from(File::open(&d).unwrap());
        assert!(!container_removed(fd.as_fd()));
    }

    /// CORE-2・OCI-6: `UnpopulatedOnly` は populated な `exec-*` に `cgroup.kill` を書かず残す
    /// （回復後の再開が破壊的停止をしない契約の土台）。
    #[test]
    fn core2_2245_unpopulated_only_never_writes_cgroup_kill() {
        let (_scratch, d) = tmp("nokill");
        std::fs::write(d.join("cgroup.procs"), "").unwrap();
        let child = d.join("exec-1-1");
        std::fs::create_dir(&child).unwrap();
        std::fs::write(child.join("cgroup.events"), "populated 1\n").unwrap();
        let fd = OwnedFd::from(File::open(&d).unwrap());
        let deadline = Instant::now() + Duration::from_millis(50);
        let out =
            sweep_exec_children_at(fd.as_fd(), SweepMode::UnpopulatedOnly, deadline, None).unwrap();
        assert_eq!(out.removed, 0);
        assert_eq!(out.left_populated + out.left_owner_alive + out.failed, 1);
        assert!(!child.join("cgroup.kill").exists());
        assert!(child.is_dir());
    }

    /// OCI-6・CORE-2・SUP-6: `KillAll` はコンテナ cgroup 自身の `cgroup.procs` が空でなければ何も
    /// kill・削除せず `FailedPrecondition` を返す。空なら掃除へ進む（ここでは tmpfs の子が cgroup2 検証で失敗 1）。
    /// `UnpopulatedOnly` はこの前提を持たない。
    #[test]
    fn oci6_kill_all_refuses_while_container_cgroup_has_processes() {
        let (_scratch, d) = tmp("running");
        std::fs::write(d.join("cgroup.procs"), "4242\n").unwrap();
        std::fs::create_dir(d.join("exec-1-1")).unwrap();
        let fd = OwnedFd::from(File::open(&d).unwrap());
        let deadline = Instant::now() + Duration::from_millis(50);
        let err =
            sweep_exec_children_at(fd.as_fd(), SweepMode::KillAll, deadline, None).unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(err.step, CgroupStep::Cleanup);
        assert_eq!(
            err.message,
            "container cgroup still has processes; exec child cgroups are left untouched"
        );
        assert!(d.join("exec-1-1").is_dir());
        let unpopulated =
            sweep_exec_children_at(fd.as_fd(), SweepMode::UnpopulatedOnly, deadline, None).unwrap();
        assert_eq!(unpopulated.failed, 1);

        std::fs::write(d.join("cgroup.procs"), "").unwrap();
        let stopped =
            sweep_exec_children_at(fd.as_fd(), SweepMode::KillAll, deadline, None).unwrap();
        assert_eq!(stopped.removed, 0);
        assert_eq!(stopped.failed, 1);
        assert_eq!(stopped.first_error, Some(ErrorCode::FailedPrecondition));
        assert!(d.join("exec-1-1").is_dir());
    }

    /// SUP-6・TASK-163 追補: 存在しない子 cgroup の後始末は `Absent`（冪等）。cgroup2 でない場所の同名
    /// ディレクトリは cgroup2 検証で拒否し、消さない。
    #[test]
    fn sup6_remove_rejects_non_cgroup2_directory() {
        let (_scratch, d) = tmp("remove");
        std::fs::create_dir(d.join("exec-1-1")).unwrap();
        let parent = OwnedFd::from(File::open(&d).unwrap());
        let err =
            remove_exec_child_cgroup_at(parent.as_fd(), "exec-1-1", Duration::from_millis(10))
                .unwrap_err();
        assert_eq!(err.step, CgroupStep::VerifyCgroup2);
        assert!(d.join("exec-1-1").exists());
        let absent =
            remove_exec_child_cgroup_at(parent.as_fd(), "exec-1-2", Duration::from_millis(10));
        assert_eq!(absent.unwrap(), ExecChildRemoval::Absent);
    }
}

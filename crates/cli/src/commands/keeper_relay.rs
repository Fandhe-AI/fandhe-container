//! macOS の `create`・`start`・`stop`・`kill`・`state`・`delete` を VM 保持役（`<--root>/@vm-keeper`）へ中継する（設計 4.4 の B。MAC-4・CLI-1）。
//!
//! - 経路: `--isolation vm` の ID は vm 用ディレクトリの下の容量 1 の保持役へ（構成は docs/design/macos-isolation-vm.md）
//! - 手順: 要求の検証 → plugin の検証と死活確認 → 保持役の起動か確認 → 中継 → 応答の ID・種別・状態の照合
//! - create: 所属の登録 → bundle の配置（`keeper_bundle`）→ 起動しない中継。片付けは作られていないと確かな
//!   失敗だけで、ほかは bundle と登録を残す（[`create_cleanup`]）
//! - delete: 中継の成功か plugin の `NOT_FOUND` を見てから bundle を消し、登録を外す（[`delete_relayed`]）。
//!   create が残した物もここで回収する
//! - 再送: 要求を受けていないと確かな `RelayError::NotSent` だけ、起動の確認から 1 回やり直す。`Unknown`・`Replied` は再送しない
//! - 計測（REPAIR-4）: 起動の確認は `vm_keeper_ensure`、中継は試行ごとに `vm_keeper_relay.<種類>.<結果>`、
//!   create は `vm_keeper_register`・`vm_keeper_bundle_copy[.<大きさ>]`・`vm_keeper_create_cleanup.<段>`、delete は `vm_keeper_delete_cleanup.<段>`、
//!   state は `vm_keeper_membership`、stop は `vm_keeper_stop.<結果>`、コマンド全体を 1 件。
//!   照合に外れた試行は `mismatch` の失敗。要求の中身・ID は記録しない
//! - 期限（REPAIR-5）: 1 試行は起動の確認 10 秒と中継 15 秒、最大 2 試行。登録・解除・state の所属の照会は各 5 秒。stop は猶予と SIGKILL の後の
//!   待ちを足した分で有界（[`stop_relayed`]）。create・delete は同じ ID のロックを最大 60 秒待つ（[`IdLock`]）。
//!   vm の create は数の上限のロックも最大 60 秒待つ（[`claim_vm_dir`]）。
//!   実 VM で未計測（#5322）
//! - state: 起動しない中継と所属の照会から OCI state を 1 行出す（[`state_relayed`]）。本体 [`run_with`] は unix で組み、
//!   偽の保持役で試す
//! - 設計: docs/design/macos-shared-vm.md「3 本目の記録（create と所属の登録）」「3 本目の記録（delete と回収）」
//!   「3 本目の記録（state）」

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fandhe_container_core::observability::{OpName, OpOutcome, OpRecorder};
use fandhe_container_core::oci_runtime::{LifecycleOp, OciRuntimeError};
use fandhe_container_core::state_store::{FileStateStore, StateRoot};
use fandhe_container_core::traits::{
    ContainerId, ContainerState, ContainerStatus, ErrorCode, KillTarget, StateRecord,
    StateRevision, TraitError,
};
use fandhe_container_plugin::runtime_rpc::{
    CreateBody, DeleteBody, IdBody, KillBody, RuntimeAnnotations, RuntimeBundle, RuntimeId,
    RuntimeKillTarget, RuntimeRequest, RuntimeResponse, RuntimeSignal, RuntimeState, StatusBody,
};
use fandhe_container_stack::schema::Isolation;
use fandhe_container_supervisor::vm_keeper::client::{
    ENSURE_RUNNING_TIMEOUT_DEFAULT, KeeperClient, RELAY_BUDGET, RelayError, spawn_keeper,
};
use fandhe_container_supervisor::vm_keeper::lock::KeeperLock;
use fandhe_container_supervisor::vm_keeper::protocol::{NOT_RELAYED, Reason, relay_kind};
use fandhe_container_supervisor::vm_keeper::{KEEPER_IDLE_GRACE, VM_STOP_DEADLINE};

use super::CliExit;
use super::args::{
    CreateArgs, CreateOptionArgs, DeleteArgs, GlobalArgs, KillArgs, StartArgs, StateArgs, StopArgs,
};
use super::create_start::{
    build_audit_policy, build_create_request, build_start_request, export_ops,
};
use super::keeper_bundle;
use super::stop_delete::{build_delete_request, build_kill_request, build_stop_request};

/// 状態ルートの下の保持役の基準ディレクトリ名（`ContainerId` に使えない `@` で始め、状態ストアの一覧に混ざらない）。
const KEEPER_DIR_NAME: &str = "@vm-keeper";
/// CLI の実体と同じディレクトリに置く保持役の実行ファイル名（`PATH` は探さない）。
#[cfg(target_os = "macos")]
const KEEPER_FILE_NAME: &str = "fandhe-container-vm-keeper";
/// 中継の試行回数の上限（初回 + `NotSent` のやり直し 1 回）。
const RELAY_ATTEMPTS: u32 = 2;
/// 保持役の基準ディレクトリの下の、ID ごとのロックの置き場（保持役の使う名前と重ならない）。
const ID_LOCKS_DIR_NAME: &str = "cli-id-locks";
/// ID のロックの待ちの上限。既定の経路の相手の delete の有界な所要（中継 2 試行 50 秒 + 解除 5 秒）を覆う。
/// create の複製は時間で有界でなく、vm 経路の delete は保持役の終了の待ち（[`KEEPER_EXIT_WAIT`]）の分だけ長いため、
/// その間は `TIMEOUT` で返る。
const ID_LOCK_WAIT: Duration = Duration::from_secs(60);
/// ID のロックの取り直しの間隔。
const ID_LOCK_POLL: Duration = Duration::from_millis(5);
/// ID のロックの待ちの期限切れの文言。
const ID_LOCK_BUSY: &str = "another operation on this container is still in progress";

/// 状態ルートの下の、1 コンテナ = 1 VM の保持役の基準ディレクトリを並べる置き場（`--isolation vm`。#5437）。
const VM_DIRS_NAME: &str = "@vm-keeper-vm";
/// vm 用ディレクトリに置く元の ID のファイル名（名前は ID の hash の先頭なので、開くたびに照合する）。
const VM_ID_FILE_NAME: &str = "container-id";
/// [`VM_ID_FILE_NAME`] を書き終えるまでの一時名（[`write_vm_id`]）。
const VM_ID_TMP_NAME: &str = "container-id.tmp";
/// vm 用ディレクトリの置き場の所有者が違うときの文言。
const VM_DIRS_OWNER: &str = "@vm-keeper-vm in the state root must be owned by the current user; change its owner or use another --root";
/// vm 用ディレクトリの置き場を group / other が読み書きできるときの文言。
const VM_DIRS_MODE: &str = "@vm-keeper-vm in the state root must not be accessible by group or others; run chmod 700 on it";
/// vm 用ディレクトリの名前に使う ID の sha256 の hex の桁数。
const VM_DIR_NAME_LEN: usize = 16;
/// vm 用ディレクトリの ID が要求の ID と合わない・読めないときの文言。
const VM_ID_MISMATCH: &str = "the vm directory does not belong to this container";
/// vm 経路の保持役の容量（1 コンテナ = 1 VM）。
const VM_CAPACITY: usize = 1;
/// 1 つの状態ルートの下に同時に置ける vm 用ディレクトリの数（= `--isolation vm` の VM の数の上限）。
///
/// VM の既定のメモリ 1 GiB で割り当てが最大 16 GiB に収まり、OS の上限（`kern.hv.max_address_spaces`。M 系の Mac で 128）
/// にも余裕がある控えめな値。実 VM では未計測。
const VM_LIMIT: usize = 16;
/// [`VM_LIMIT`] に達したときの文言。
const VM_LIMIT_REACHED: &str = "too many containers with --isolation vm; delete one and retry";
/// 数えてから作るまでを直列にする [`IdLock`] の名前（`ContainerId` に使えない `@` で始め、ID のロックと重ならない）。
const VM_CREATE_LOCK_NAME: &str = "@vm-create";
/// [`VM_CREATE_LOCK_NAME`] の待ちの期限切れの文言。
const VM_CREATE_BUSY: &str = "another create with --isolation vm is still in progress";
/// vm 経路の delete が保持役の終了（ロックの解放）を待つ上限。登録の無い保持役の猶予・実行中の中継・VM の停止を覆う。
const KEEPER_EXIT_WAIT: Duration = Duration::from_secs(
    KEEPER_IDLE_GRACE.as_secs() + RELAY_BUDGET.as_secs() + VM_STOP_DEADLINE.as_secs() + 5,
);
/// [`KEEPER_EXIT_WAIT`] の期限切れの文言（vm 用ディレクトリは残る）。
const KEEPER_DID_NOT_STOP: &str = "the vm keeper did not stop in time; the vm directory was kept";
/// vm 用ディレクトリを消せなかったときの文言。
const VM_DIR_NOT_REMOVED: &str = "the vm directory could not be removed";

/// 中継の後に期待する応答の状態。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// start: 稼働中だけ受ける（plugin-macos の start は成功で running を返す）。
    Running,
    /// kill・state: 形の正しい状態ならどれでも受ける（plugin が観測した値）。
    AnyState,
    /// create: 作成済みだけ受ける（plugin-macos の create は成功で created を返す）。
    Created,
    /// delete: 同じ ID の `Deleted` だけ受ける（状態を持たない応答）。
    Deleted,
}

/// 本番入口の macOS の `start`（成功時は何も出さない。OCI の start 互換）。
#[cfg(target_os = "macos")]
pub(super) fn run_start(global: &GlobalArgs, args: &StartArgs) -> CliExit {
    let r = run(global, "start", || start_request(args), single(|_| Ok(())));
    lifecycle_exit(LifecycleOp::Start, r)
}

/// 本番入口の macOS の `kill`（成功時は何も出さない。シグナルの語彙は Linux と同じ固定表）。
#[cfg(target_os = "macos")]
pub(super) fn run_kill(global: &GlobalArgs, args: &KillArgs) -> CliExit {
    let r = run(global, "kill", || kill_request(args), single(|_| Ok(())));
    lifecycle_exit(LifecycleOp::Kill, r)
}

/// 本番入口の macOS の `stop`（成功時は何も出さない）。
#[cfg(target_os = "macos")]
pub(super) fn run_stop(global: &GlobalArgs, args: &StopArgs) -> CliExit {
    let r = run(
        global,
        "stop",
        || stop_request(args),
        |k, rec, (id, signal, grace)| stop_relayed(k, rec, (id, signal), stop_timing(grace)),
    );
    lifecycle_exit(LifecycleOp::Stop, r)
}

/// 本番入口の macOS の `state`（成功は OCI state の 1 行。失敗は Linux の state と同じ op なしの `cli_error`）。
#[cfg(target_os = "macos")]
pub(super) fn run_state(global: &GlobalArgs, args: &StateArgs, stdout: &mut dyn Write) -> CliExit {
    state_exit(run(
        global,
        "state",
        || state_request(args),
        |k, rec, req| state_relayed(k, rec, req, stdout),
    ))
}

/// 本番入口の macOS の `create`（成功時は何も出さない）。手順は [`create_relayed`]、回収は [`run_delete`]。
#[cfg(target_os = "macos")]
pub(super) fn run_create(global: &GlobalArgs, args: &CreateArgs) -> CliExit {
    let r = run(
        global,
        "create",
        || create_plan(global, args),
        create_relayed,
    );
    lifecycle_exit(LifecycleOp::Create, r)
}

/// 本番入口の macOS の `delete`（成功時は何も出さない）。手順は [`delete_relayed`]。
#[cfg(target_os = "macos")]
pub(super) fn run_delete(global: &GlobalArgs, args: &DeleteArgs) -> CliExit {
    let r = run(global, "delete", || delete_request(args), delete_relayed);
    lifecycle_exit(LifecycleOp::Delete, r)
}

/// 保持役の socket が無い（接続の `NOT_FOUND`）ことの文言。コンテナの `NOT_FOUND` と取り違えないよう `UNAVAILABLE` で返す。
const KEEPER_NOT_RUNNING: &str = "the vm keeper is not running";

/// 保持役の経路の delete は `--image-root` を受けない（create がイメージを受けず、外す参照が無い）。
const DELETE_IMAGE_ROOT_UNSUPPORTED: &str =
    "delete --image-root is not supported through the vm keeper yet";

/// delete の片付けが bundle の削除で止まったときの添え文（登録も残る）。
const CLEANUP_LEFT_BOTH: &str = "cleanup left the placed bundle and the registration behind";

/// delete の片付けが登録の解除で止まったときの添え文。
const CLEANUP_LEFT_REGISTRATION: &str = "cleanup left the registration behind";

/// delete の要求（ID は Linux の delete と同じ検査を先に通し、`--image-root` の指定は後で `UNIMPLEMENTED`）。
fn delete_request(args: &DeleteArgs) -> Result<(ContainerId, RuntimeRequest), TraitError> {
    let req = build_delete_request(args)?;
    if args.image_root.is_some() {
        return Err(TraitError::new(
            ErrorCode::Unimplemented,
            DELETE_IMAGE_ROOT_UNSUPPORTED,
        ));
    }
    let body = DeleteBody {
        id: runtime_id(req.id().as_str())?,
        force: req.force(),
    };
    Ok((req.id().clone(), RuntimeRequest::Delete(body)))
}

/// delete を中継し、plugin がコンテナを持たないと確かめてから bundle を消し、登録を外す。vm 経路は続けて
/// 保持役の終了を待ち、vm 用ディレクトリを消す（[`delete_vm`]）。
///
/// - 片付けへ進む: 中継の成功か、plugin の `NOT_FOUND`（create の失敗・保持役の入れ替わりで残った物の回収）。
///   ほかの失敗（`Unknown`・照合の外れを含む）は何も消さずに返す
/// - 排他: 同じ ID の操作とは [`IdLock`] で直列にする（並行する delete が新しい世代を消さない。取るのは [`run_with`]）。
///   ロックは経路によらず `<状態ルート>/@vm-keeper` の下の 1 つだけ
/// - 戻り値: 既定の経路は、plugin の `NOT_FOUND` で消す物も無ければその `NOT_FOUND`
#[cfg(target_os = "macos")]
fn delete_relayed(
    keeper: &Keeper,
    recorder: &OpRecorder,
    req: (ContainerId, RuntimeRequest),
) -> Result<(), Failed> {
    delete_with(keeper, recorder, req, KEEPER_EXIT_WAIT)
}

/// [`delete_relayed`] の本体（vm 経路の保持役の終了の待ちの上限だけを引数で受ける。試験は短くする）。
fn delete_with(
    keeper: &Keeper,
    recorder: &OpRecorder,
    (id, req): (ContainerId, RuntimeRequest),
    exit_wait: Duration,
) -> Result<(), Failed> {
    if keeper.vm {
        return delete_vm(keeper, recorder, &id, &req, exit_wait);
    }
    match delete_in_keeper(keeper, recorder, &id, &req, Spawn::Yes)? {
        Some(e) => Err(Failed::Replied(e)),
        None => Ok(()),
    }
}

/// vm 経路の delete。保持役のロックで生死を見て、居れば中継と片付けの後にロックの解放（終了）を待ち、vm 用
/// ディレクトリを消す。
///
/// - 居ない: ロックを持ったままディレクトリを消す（VM も plugin も無い。保持役の起動はロックで断られる）
/// - 居る: 起動しない中継（`Spawn::No`）→ bundle の削除 → 登録の解除（容量 1 の保持役は VM を止めて終わる）→
///   [`KEEPER_EXIT_WAIT`] まで待つ。plugin の `NOT_FOUND` は回収として進む
/// - エラー: 待ちの期限切れは `TIMEOUT`（[`KEEPER_DID_NOT_STOP`]）でディレクトリを残す。もう一度の delete
///   （`--force` を含む）が、終わった保持役の残りを同じ手順で片付ける
/// - 記録: 既定の経路の段に加えて `vm_keeper_delete_cleanup.<wait_exit|remove_vm_dir>`
fn delete_vm(
    keeper: &Keeper,
    recorder: &OpRecorder,
    id: &ContainerId,
    req: &RuntimeRequest,
    exit_wait: Duration,
) -> Result<(), Failed> {
    remove_vm_when_stopped(
        keeper,
        recorder,
        "vm_keeper_delete_cleanup",
        exit_wait,
        || delete_in_keeper(keeper, recorder, id, req, Spawn::No).map(|_| ()),
    )
}

/// vm 経路の保持役の終了を待って vm 用ディレクトリを消す（delete と、何も残さなかった create の失敗で共通）。
///
/// - 居ない（ロックが取れる）: ロックを持ったまま消す。保持役の起動はロックで断られる
/// - 居る: `before_wait` の後、`exit_wait` までロックの解放（終了）を待つ。期限切れは `TIMEOUT`
///   （[`KEEPER_DID_NOT_STOP`]）でディレクトリを残す
/// - 記録: `<stage>.wait_exit`（待ったときだけ）・`<stage>.remove_vm_dir`
fn remove_vm_when_stopped(
    keeper: &Keeper,
    recorder: &OpRecorder,
    stage: &str,
    exit_wait: Duration,
    before_wait: impl FnOnce() -> Result<(), Failed>,
) -> Result<(), Failed> {
    let runtime = keeper.runtime_dir()?;
    let held = match KeeperLock::try_acquire(runtime) {
        Ok(lock) => lock,
        Err(e) if e.code() == ErrorCode::FailedPrecondition => {
            before_wait()?;
            let started = Instant::now();
            let waited = KeeperLock::acquire_within(runtime, exit_wait).map_err(|e| {
                if e.code() == ErrorCode::Timeout {
                    TraitError::new(ErrorCode::Timeout, KEEPER_DID_NOT_STOP)
                } else {
                    e
                }
            });
            record(
                recorder,
                &format!("{stage}.wait_exit"),
                waited.is_ok(),
                started.elapsed(),
            );
            waited.map_err(Failed::Relay)?
        }
        Err(e) => return Err(Failed::Relay(e)),
    };
    let started = Instant::now();
    let removed = remove_vm_dir(&keeper.base);
    record(
        recorder,
        &format!("{stage}.remove_vm_dir"),
        removed.is_ok(),
        started.elapsed(),
    );
    drop(held);
    removed.map_err(Failed::Relay)
}

/// vm 用ディレクトリを消す。ID のファイルは最後に消し、途中で止まっても次の delete が同じ経路で片付けられるようにする
/// （ID を消した後の失敗は、delete に限り欠落を許す [`check_vm_id`] で拾う）。
/// symlink は辿らない（`remove_dir_all` も中の symlink を辿らない）。
fn remove_vm_dir(dir: &Path) -> Result<(), TraitError> {
    let failed = || TraitError::new(ErrorCode::Internal, VM_DIR_NOT_REMOVED);
    for entry in std::fs::read_dir(dir).map_err(|_| failed())? {
        let entry = entry.map_err(|_| failed())?;
        if entry.file_name() == VM_ID_FILE_NAME {
            continue;
        }
        let path = entry.path();
        let removed = match entry.file_type() {
            Ok(t) if t.is_dir() => std::fs::remove_dir_all(&path),
            Ok(_) => std::fs::remove_file(&path),
            Err(e) => Err(e),
        };
        removed.map_err(|_| failed())?;
    }
    match std::fs::remove_file(dir.join(VM_ID_FILE_NAME)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(failed()),
        _ => {}
    }
    std::fs::remove_dir(dir).map_err(|_| failed())
}

/// delete の中継と、bundle の削除・登録の解除（既定の経路と vm 経路で共通）。
///
/// - 順序: bundle → 登録。登録が ID の排他を持つので、bundle が消えるまで同じ ID の create を通さない
/// - 戻り値: plugin の `NOT_FOUND` で、消した bundle も外した登録も無ければその `NOT_FOUND`（ほかは `None`）
/// - エラー: 片付けの失敗はその段のエラーに残した物を添える
/// - 記録: `vm_keeper_delete_cleanup.<remove|unregister>`、進まなければ `.kept.<relay|replied|unsure>`（失敗）
fn delete_in_keeper(
    keeper: &Keeper,
    recorder: &OpRecorder,
    id: &ContainerId,
    req: &RuntimeRequest,
    spawn: Spawn,
) -> Result<Option<TraitError>, Failed> {
    let relayed = Instant::now();
    let missing = match keeper.relay(req, Expect::Deleted, recorder, spawn) {
        Ok(_) => None,
        // 保持役自身は `NOT_FOUND` を答えない（`NOT_RELAYED` は別の code）ので、plugin の答え。
        Err(Failed::Replied(e)) if e.code() == ErrorCode::NotFound => Some(e),
        Err(failed) => {
            let why = match failed {
                Failed::Replied(_) => "replied",
                Failed::Unsure(_) => "unsure",
                Failed::Setup(_) | Failed::Relay(_) => "relay",
            };
            let name = format!("vm_keeper_delete_cleanup.kept.{why}");
            record(recorder, &name, false, relayed.elapsed());
            return Err(failed);
        }
    };
    let started = Instant::now();
    let removed = keeper_bundle::remove_placed(keeper.client.share_root(), id);
    record(
        recorder,
        "vm_keeper_delete_cleanup.remove",
        removed.is_ok(),
        started.elapsed(),
    );
    let removed = removed.map_err(|e| append(Failed::Relay(e), CLEANUP_LEFT_BOTH))?;
    let started = Instant::now();
    let unregistered = match keeper.client.unregister(id) {
        Ok(r) if r.reason == Reason::NotRegistered => Ok(false),
        Ok(r) => r.into_result().map(|()| true),
        Err(e) => Err(keeper_gone(e)),
    };
    record(
        recorder,
        "vm_keeper_delete_cleanup.unregister",
        unregistered.is_ok(),
        started.elapsed(),
    );
    let unregistered =
        unregistered.map_err(|e| append(Failed::Relay(e), CLEANUP_LEFT_REGISTRATION))?;
    Ok(missing.filter(|_| !removed && !unregistered))
}

/// create の中継の材料（検証済みの ID と、読んだ bundle）。
#[derive(Debug)]
struct CreatePlan {
    id: ContainerId,
    source: keeper_bundle::Source,
    /// `--isolation vm`（容量 1 の保持役で作る）か。
    vm: bool,
}

/// create の要求を検証し、bundle を読む（保持役・共有ルートには触らない）。
///
/// - 形式の不正はすべて `INVALID_ARGUMENT` を先に返す: ID・`--label`・bundle のパス（`build_create_request`）→
///   ネットワーク系 → 起動オプション → pasta の順
/// - 保持役の経路で運べない指定（`--label` を含む起動オプション・`--image`・pasta）は黙って捨てず、形式の検査の後で
///   `UNIMPLEMENTED`。plugin-macos の create は annotations をゲストへ渡さないため、`--label` も受けない
/// - bundle を読むのは最後（`keeper_bundle::read_source`）
fn create_plan(global: &GlobalArgs, args: &CreateArgs) -> Result<CreatePlan, TraitError> {
    let req = build_create_request(args)?;
    // `-p` の権限モデルは解決しない。どの解決でも下の判定で `UNIMPLEMENTED` になり、解決の `UNIMPLEMENTED` が
    // 起動オプションの形式の不正より先に出るのを避けるため。
    let named = super::create_network::check_network_options(&args.options.network, || {
        Ok(super::install_privilege::InstallPrivilege::Rootless)
    })?;
    // `-p` の形式は上で検査済み。`with_publish` は pasta の記録を要し、記録なしの文書では正しい `-p` も
    // 断られるため、`-p` を除いた指定で文書の形式だけを確かめる。
    let mut rest = args.options.clone();
    rest.network.publish.clear();
    super::create_options::document_of(&rest, None)?;
    super::create_pasta::decide(
        global.pasta.as_ref(),
        named.is_some(),
        super::create_pasta::detect_install()?,
    )?;
    if args.image.is_some() || global.pasta.is_some() || args.options != CreateOptionArgs::default()
    {
        return Err(TraitError::new(
            ErrorCode::Unimplemented,
            "create through the vm keeper does not accept startup options yet",
        ));
    }
    let source = keeper_bundle::read_source(req.bundle())?;
    Ok(CreatePlan {
        id: req.id().clone(),
        source,
        vm: args.isolation == Some(Isolation::Vm),
    })
}

/// create を保持役へ中継する。順序は 所属の登録 → bundle の配置 → 中継（設計書「3 本目の記録」）。
///
/// - 排他: 呼び出し元（[`run_with`]）が [`IdLock`] を持つ
/// - 大文字小文字だけ違う ID の置き場との衝突（IO-5）と登録の失敗は、何も片付けずに返す（他の create の物を消さない）
/// - 中継は起動しない（`Spawn::No`）。起動し直した保持役は前の世代の登録を `Lost` で読み、Create を
///   `MSG_CREATE_NOT_REGISTERED` で断る（vm_keeper の `create_unregistered`）。起こしても VM の起動の費用だけで作れない
/// - 配置・中継の失敗の片付けは [`create_cleanup`] が判定する
/// - 記録: 登録を `vm_keeper_register`、複製を `vm_keeper_bundle_copy`（大きさは [`copy_size`]）、片付けを段ごとに
#[cfg(target_os = "macos")]
fn create_relayed(keeper: &Keeper, recorder: &OpRecorder, plan: CreatePlan) -> Result<(), Failed> {
    create_with(keeper, recorder, plan, KEEPER_EXIT_WAIT)
}

/// `create_relayed` の本体（vm 経路の片付けで保持役の終了を待つ上限だけを引数で受ける。試験は短くする）。
///
/// この create が作った vm 用ディレクトリは、失敗で何も残さなかったときだけ保持役の終了を待って消す
/// （段は `vm_keeper_create_cleanup`）。消せなければ元の失敗に添えて残し、delete が片付ける。
/// 登録が失敗したら、届いたかもしれない登録が保持役を残さないよう、待つ前に解除を 1 回送る（時間は待ちの上限から引き、
/// 失敗は元の失敗を変えない）。他の create の登録を消しうる、既定の保持役と既に在った vm 用ディレクトリへは送らない。
fn create_with(
    keeper: &Keeper,
    recorder: &OpRecorder,
    plan: CreatePlan,
    exit_wait: Duration,
) -> Result<(), Failed> {
    let id = plan.id.clone();
    let (failed, left) = match create_body(keeper, recorder, plan) {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    if !keeper.made_vm || left == Left::Kept {
        return Err(failed);
    }
    let started = Instant::now();
    if left == Left::MaybeRegistered {
        let sent = keeper.client.unregister(&id);
        record(
            recorder,
            "vm_keeper_create_cleanup.unregister",
            sent.is_ok_and(|r| matches!(r.reason, Reason::Ok | Reason::NotRegistered)),
            started.elapsed(),
        );
    }
    match remove_vm_when_stopped(
        keeper,
        recorder,
        "vm_keeper_create_cleanup",
        exit_wait.saturating_sub(started.elapsed()),
        || Ok(()),
    ) {
        Ok(()) => Err(failed),
        Err(_) => Err(append(failed, "the vm directory was kept for delete")),
    }
}

/// create の失敗が保持役と共有ルートに残した物。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Left {
    /// 何も残していない。
    Nothing,
    /// bundle は無い。登録が失敗し、登録されたかは分からない。
    MaybeRegistered,
    /// bundle か登録が残る（delete が片付ける）。
    Kept,
}

/// create の中継の手順。失敗は（元の失敗, 残した物）で返す。
///
/// 起動の確認の後に socket が消えた登録は、コンテナの不在と読ませないよう `UNAVAILABLE`（[`keeper_gone`]。#5636）。
/// 起動の確認の失敗と、保持役の答え（`into_result` の失敗）の code は変えないので、答えを code に写す前に通す。
fn create_body(
    keeper: &Keeper,
    recorder: &OpRecorder,
    plan: CreatePlan,
) -> Result<(), (Failed, Left)> {
    let clean = |e: TraitError| (Failed::Relay(e), Left::Nothing);
    ensure_keeper(keeper, recorder).map_err(clean)?;
    keeper_bundle::check_case_free(keeper.client.share_root(), &plan.id).map_err(clean)?;
    let started = Instant::now();
    let registered = keeper
        .client
        .register(&plan.id)
        .map_err(keeper_gone)
        .and_then(|r| r.into_result());
    record(
        recorder,
        "vm_keeper_register",
        registered.is_ok(),
        started.elapsed(),
    );
    registered.map_err(|e| (Failed::Relay(e), Left::MaybeRegistered))?;
    let dir = match keeper_bundle::create_dir(keeper.client.share_root(), &plan.id) {
        Ok(dir) => dir,
        Err(e) => {
            return Err(create_cleanup(
                keeper,
                recorder,
                &plan.id,
                None,
                Failed::Relay(e),
            ));
        }
    };
    let started = Instant::now();
    let filled = keeper_bundle::fill(&dir, &plan.source);
    let copied = started.elapsed();
    record(recorder, "vm_keeper_bundle_copy", filled.is_ok(), copied);
    if let Ok(bytes) = filled {
        record(recorder, copy_size(bytes), true, copied);
    }
    let relayed = filled.map_err(Failed::Relay).and_then(|_| {
        let bundle = dir
            .to_str()
            .and_then(|p| RuntimeBundle::new(p).ok())
            .ok_or_else(|| Failed::Relay(unencodable()))?;
        let req = RuntimeRequest::Create(CreateBody {
            id: runtime_id(plan.id.as_str()).map_err(Failed::Relay)?,
            bundle,
            annotations: RuntimeAnnotations::default(),
            instance: None,
        });
        keeper.relay(&req, Expect::Created, recorder, Spawn::No)
    });
    match relayed {
        Ok(_) => Ok(()),
        Err(e) => Err(create_cleanup(keeper, recorder, &plan.id, Some(&dir), e)),
    }
}

/// 複製した大きさの区分の op 名（op_stats は件数と時間しか持たないため、大きさは区分ごとの件数で見る）。
fn copy_size(bytes: u64) -> &'static str {
    const MIB: u64 = 1 << 20;
    match bytes {
        b if b <= MIB => "vm_keeper_bundle_copy.le_1mib",
        b if b <= 16 * MIB => "vm_keeper_bundle_copy.le_16mib",
        b if b <= 256 * MIB => "vm_keeper_bundle_copy.le_256mib",
        b if b <= 4096 * MIB => "vm_keeper_bundle_copy.le_4gib",
        _ => "vm_keeper_bundle_copy.gt_4gib",
    }
}

/// create の失敗の後始末。VM とコンテナが作られていないと確かな失敗（[`nothing_created`]）だけ、置いた bundle
/// （あれば）を消してから登録を外す。ほかは delete で片付けるよう両方を残す。
///
/// - 記録: 片付けは段ごとに `vm_keeper_create_cleanup.remove`（bundle があるときだけ）・`.unregister`、
///   残したら `vm_keeper_create_cleanup.kept.<replied|unsure>`（失敗）
/// - 戻り値: 元の失敗（code は変えない）と、残した物。残したものがあれば文言に固定文言で添える
fn create_cleanup(
    keeper: &Keeper,
    recorder: &OpRecorder,
    id: &ContainerId,
    dir: Option<&Path>,
    failed: Failed,
) -> (Failed, Left) {
    if !nothing_created(&failed) {
        let why = if matches!(failed, Failed::Replied(_)) {
            "replied"
        } else {
            "unsure"
        };
        record(
            recorder,
            &format!("vm_keeper_create_cleanup.kept.{why}"),
            false,
            Duration::ZERO,
        );
        return (
            append(
                failed,
                "the bundle and the registration were kept for delete",
            ),
            Left::Kept,
        );
    }
    let removed = dir.is_none_or(|d| {
        let started = Instant::now();
        let ok = keeper_bundle::remove(d).is_ok();
        record(
            recorder,
            "vm_keeper_create_cleanup.remove",
            ok,
            started.elapsed(),
        );
        ok
    });
    let started = Instant::now();
    let unregistered = keeper
        .client
        .unregister(id)
        .and_then(|r| r.into_result())
        .is_ok();
    record(
        recorder,
        "vm_keeper_create_cleanup.unregister",
        unregistered,
        started.elapsed(),
    );
    let left = match (removed, unregistered) {
        (true, true) => return (failed, Left::Nothing),
        (false, true) => "the placed bundle",
        (true, false) => "the registration",
        (false, false) => "the placed bundle and the registration",
    };
    (
        append(failed, &format!("cleanup left {left} behind")),
        Left::Kept,
    )
}

/// create の失敗が、VM とコンテナを作っていないと確かか。
///
/// - 確か: 保持役へ Create を届けていない（[`Failed::Setup`]・[`Failed::Relay`]。`NotSent` を含む）か、
///   保持役が plugin へ渡さずに断った（文言が [`NOT_RELAYED`] の一つ）
/// - 不確か: plugin の失敗の答え（core が文言を code だけにするため、launch の前の拒否と区別できない）と
///   [`Failed::Unsure`]
fn nothing_created(failed: &Failed) -> bool {
    match failed {
        Failed::Setup(_) | Failed::Relay(_) => true,
        Failed::Replied(e) => NOT_RELAYED.contains(&e.message()),
        Failed::Unsure(_) => false,
    }
}

/// 失敗の文言に `; <note>` を添える（code・detail は保つ）。
fn append(failed: Failed, note: &str) -> Failed {
    failed.map(|e| {
        let added = TraitError::new(e.code(), format!("{}; {note}", e.message()));
        match e.detail() {
            Some(d) => added.with_detail(d),
            None => added,
        }
    })
}

/// 要求の構築から中継までを通し、計測を書き出す。要求が不正なら状態ルートも保持役も触らない。
#[cfg(target_os = "macos")]
fn run<T>(
    global: &GlobalArgs,
    op_name: &str,
    build: impl FnOnce() -> Result<T, TraitError>,
    body: impl FnOnce(&Keeper, &OpRecorder, T) -> Result<(), Failed>,
) -> Result<(), Failed>
where
    T: RouteId,
{
    run_with(
        global,
        op_name,
        build,
        body,
        super::plugin_backend::check_backend,
        keeper_exe,
        std::env::var_os(super::create_start::OP_LOG_ENV).as_deref(),
        ID_LOCK_WAIT,
    )
}

/// [`run`] の本体。plugin の検証・保持役の実行ファイルの解決・op ログの書き出し先だけを引数で受ける（試験は偽の保持役の
/// socket で通す。plugin の検証は plugin_backend の試験が受け持つ）。`body` は保持役の窓口と構築済みの要求を受け、
/// 中継の全体を行う（その失敗がコマンドの失敗）。
///
/// 経路: 要求の ID の vm 用ディレクトリ（[`vm_dir`]）が在れば、その下の保持役（容量 1）へ中継する。無ければ
/// `<状態ルート>/@vm-keeper` の既定の保持役。vm 用ディレクトリは置かれた ID と照合し、違えば断る（[`check_vm_id`]）。
///
/// - 排他: ID を持つ要求は `@vm-keeper` を検証してから [`IdLock`] を取り（待ちの上限は `id_lock_wait`）、その後で
///   経路の判定・ID の照合・vm 用ディレクトリの作成をする。vm 経路と create・delete は `body` の終わりまで持つ
///   （vm 用ディレクトリの作成・削除と同じ ID の操作を直列にする）。既定の経路のほかの操作は経路を決めたら放す
/// - create: `--isolation vm` は vm 用ディレクトリを作って容量 1 の保持役へ、省略・`shared-vm` は既定の保持役へ。
///   同じ ID がもう一方の経路に在れば `ALREADY_EXISTS`（[`other_isolation`]）で何も作らない。既定の経路は bundle と
///   所属記録（保持役を起動せずに読む）のどちらかに在れば在るとみなす。vm の数の上限は重なりの照合の後に見る
///   （[`claim_vm_dir`]）。大文字小文字だけ違う ID も、経路によらず
///   `ALREADY_EXISTS`（[`keeper_bundle::case_variant_exists`]。既定の経路どうしは [`create_body`] が照合する。IO-5）
#[expect(
    clippy::too_many_arguments,
    reason = "試験が差し替える口を引数で受ける"
)]
fn run_with<T: RouteId>(
    global: &GlobalArgs,
    op_name: &str,
    build: impl FnOnce() -> Result<T, TraitError>,
    body: impl FnOnce(&Keeper, &OpRecorder, T) -> Result<(), Failed>,
    check_backend: impl FnOnce(&GlobalArgs) -> Result<(), TraitError>,
    keeper_exe: impl FnOnce() -> Result<PathBuf, TraitError>,
    op_log: Option<&std::ffi::OsStr>,
    id_lock_wait: Duration,
) -> Result<(), Failed> {
    let started = Instant::now();
    let recorder = OpRecorder::new();
    let result = build()
        .and_then(|req| {
            check_backend(global)?;
            let locks = keeper_base(global)?;
            // [`IdLock`] の置き場（自 UID の所有・group / other が書けない・symlink でない）を経路によらず確かめる。
            let default_client = KeeperClient::new(&locks)?;
            let id_lock = req
                .route_id()
                .map(|id| IdLock::acquire(&locks, id, id_lock_wait))
                .transpose()?;
            if req.create_vm() == Some(true) {
                check_vm_dirs(&locks)?;
            }
            let mut vm = match req.route_id() {
                Some(id) => vm_dir(&locks, id)?,
                None => None,
            };
            // 照合を先にし、他の ID のディレクトリの下に何も作らない。
            if let (Some(id), Some(dir)) = (req.route_id(), &vm) {
                check_vm_id(dir, id, op_name == "delete")?;
            }
            let exe = keeper_exe()?;
            if let (Some(_), Some(id)) = (req.create_vm(), req.route_id()) {
                check_vm_case_free(&locks, id)?;
            }
            // 同じ ID を 2 つの経路に作らない（経路を選ぶのは vm 用ディレクトリの有無だけのため）。
            let mut made_vm = false;
            match (req.create_vm(), req.route_id(), &vm) {
                (Some(false), _, Some(_)) => return Err(other_isolation()),
                (Some(true), Some(id), None) => {
                    let id = ContainerId::new(id)?;
                    // 登録だけが残った ID（既定の delete の片付けの失敗）も既定の経路に在るとみなす。記録を読めなければ断る。
                    if keeper_bundle::placed(default_client.share_root(), &id)?
                        || default_client.recorded(&id)?.is_recorded()
                    {
                        return Err(other_isolation());
                    }
                    if default_client.recorded_case_variant(&id)?.is_recorded() {
                        return Err(keeper_bundle::case_variant_exists());
                    }
                    vm = Some(claim_vm_dir(&locks, id.as_str(), id_lock_wait)?);
                    made_vm = true;
                }
                _ => {}
            }
            let client = match &vm {
                Some(dir) => KeeperClient::new(dir).inspect_err(|_| {
                    if made_vm {
                        let _ = remove_vm_dir(dir);
                    }
                })?,
                None => default_client,
            };
            let id_lock =
                id_lock.filter(|_| vm.is_some() || matches!(op_name, "delete" | "create"));
            Ok((
                req,
                Keeper {
                    base: vm.clone().unwrap_or(locks),
                    vm: vm.is_some(),
                    made_vm,
                    client,
                    exe,
                    _id_lock: id_lock,
                },
            ))
        })
        .map_err(Failed::Setup)
        .and_then(|(req, keeper)| body(&keeper, &recorder, req));
    record(&recorder, op_name, result.is_ok(), started.elapsed());
    export_ops(&recorder, op_log);
    result
}

/// 1 要求を中継して `finish` へ渡す（start・kill の `body`）。`finish` の失敗もコマンドの失敗に数える。
fn single(
    finish: impl FnOnce(ContainerStatus) -> Result<(), TraitError>,
) -> impl FnOnce(&Keeper, &OpRecorder, (RuntimeRequest, Expect)) -> Result<(), Failed> {
    move |keeper, recorder, (req, expect)| {
        let status = keeper.relay(&req, expect, recorder, Spawn::Yes)?;
        finish(status).map_err(Failed::Relay)
    }
}

/// 同じ ID の create・delete をプロセスをまたいで直列にするロック（`<基準ディレクトリ>/cli-id-locks/<小文字の ID>` の flock）。
///
/// - 範囲: [`run_with`] の「排他」のとおり（create・delete と vm 経路は `body` の終わりまで）。持つのは
///   1 つだけで、保持役はこのロックを取らないため、待ちは輪にならない（持つ間の保持役との通信はそれぞれ期限つき）
/// - 信頼: 置き場は `KeeperClient::new` が確かめた 0700 の `@vm-keeper` の下（経路によらない。同じ UID の CLI だけが
///   触る）。vm 用ディレクトリの外に置き、delete の削除で消えない
/// - 解放: drop で明示 unlock。プロセスの終了でもカーネルが外す。起動役の子は exec で fd（O_CLOEXEC）を閉じる
/// - 大文字小文字だけが違う ID は、FS が区別するかによらず同じファイルを共有する（create の大文字小文字の照合と
///   作成の間に、もう一方の create を割り込ませない。IO-5）
// ponytail: ロックファイルは消さない（ID ごとに 0 バイトが残る）。消すなら unlink 後に取り直したファイルとの照合が要る。
struct IdLock(std::fs::File);

impl IdLock {
    /// `wait` まで取得を繰り返す。
    ///
    /// - エラー: 期限切れは `TIMEOUT`（[`ID_LOCK_BUSY`]）。置き場を作れない・開けない・種別の違いは `INTERNAL`
    fn acquire(base: &Path, id: &str, wait: Duration) -> Result<Self, TraitError> {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        let internal = || {
            TraitError::new(
                ErrorCode::Internal,
                "the container lock in the vm keeper directory could not be opened",
            )
        };
        let dir = base.join(ID_LOCKS_DIR_NAME);
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(internal()),
        }
        if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            return Err(internal());
        }
        // 非ブロッキングで開き、FIFO 等への差し替えで open が止まらないようにする（REPAIR-5）。
        // symlink は辿らない（差し替えられた先のファイルを掴まない）。
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(keeper_bundle::O_NONBLOCK | keeper_bundle::O_NOFOLLOW)
            .open(dir.join(id.to_ascii_lowercase()))
            .map_err(|_| internal())?;
        if !file.metadata().is_ok_and(|m| m.is_file()) {
            return Err(internal());
        }
        let deadline = Instant::now().checked_add(wait).ok_or_else(internal)?;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self(file)),
                Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(ID_LOCK_POLL);
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err(TraitError::new(ErrorCode::Timeout, ID_LOCK_BUSY));
                }
                Err(std::fs::TryLockError::Error(_)) => return Err(internal()),
            }
        }
    }
}

impl Drop for IdLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// 保持役の窓口（基準ディレクトリ・クライアント・起動に使う実行ファイル）。
struct Keeper {
    /// 保持役の基準ディレクトリ（既定の経路は `<状態ルート>/@vm-keeper`、vm 経路は vm 用ディレクトリ）。
    base: PathBuf,
    /// vm 経路（容量 1 の保持役で起動し、delete で vm 用ディレクトリを消す）か。
    vm: bool,
    /// この create が vm 用ディレクトリを作ったか（何も作らずに失敗したら消す。[`create_with`]）。
    made_vm: bool,
    client: KeeperClient,
    exe: PathBuf,
    /// 操作の終わりまで持つ [`IdLock`]（[`run_with`] の「排他」）。
    _id_lock: Option<IdLock>,
}

/// 経路を選ぶ ID を要求から取り出す（`None` は既定の経路）。
trait RouteId {
    fn route_id(&self) -> Option<&str>;

    /// create の経路の指定（`Some(true)` は `--isolation vm`）。create 以外は `None`。
    fn create_vm(&self) -> Option<bool> {
        None
    }
}

impl RouteId for (RuntimeRequest, Expect) {
    fn route_id(&self) -> Option<&str> {
        request_id(&self.0).map(RuntimeId::as_str)
    }
}

impl RouteId for (RuntimeId, RuntimeSignal, Duration) {
    fn route_id(&self) -> Option<&str> {
        Some(self.0.as_str())
    }
}

impl RouteId for (ContainerId, RuntimeRequest) {
    fn route_id(&self) -> Option<&str> {
        Some(self.0.as_str())
    }
}

impl RouteId for CreatePlan {
    fn route_id(&self) -> Option<&str> {
        Some(self.id.as_str())
    }

    fn create_vm(&self) -> Option<bool> {
        Some(self.vm)
    }
}

/// ID の vm 用ディレクトリ `<状態ルート>/@vm-keeper-vm/<ID の sha256 の先頭 16 桁>`。無ければ `None`。
///
/// - 前提: `locks` は [`keeper_base`] の戻り値（親が状態ルート）。呼び出し側が ID の [`IdLock`] を持つ
/// - エラー: 置き場・vm 用ディレクトリがディレクトリでない（symlink を含む）・調べられないは `INTERNAL`
fn vm_dir(locks: &Path, id: &str) -> Result<Option<PathBuf>, TraitError> {
    let internal = || {
        TraitError::new(
            ErrorCode::Internal,
            "the vm directory could not be inspected",
        )
    };
    let digest = super::image_refs::sha256_hex(id.as_bytes());
    let name = digest.get(..VM_DIR_NAME_LEN).ok_or_else(internal)?;
    let dirs = locks.parent().ok_or_else(internal)?.join(VM_DIRS_NAME);
    // 置き場も symlink を辿らない（差し替え先の下の vm 用ディレクトリを使わない）。
    match std::fs::symlink_metadata(&dirs) {
        Ok(m) if m.is_dir() => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        _ => return Err(internal()),
    }
    let dir = dirs.join(name);
    match std::fs::symlink_metadata(&dir) {
        Ok(m) if m.is_dir() => Ok(Some(dir)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err(internal()),
    }
}

/// vm 用ディレクトリに置かれた ID（`container-id`）が `id` とバイト一致することを確かめる（名前の衝突・取り違えを断る）。
///
/// - 前提: `missing_ok` は delete だけ（ID を消した後の rmdir の失敗・作成途中の残りを片付けられるようにする）
/// - 空のファイルは欠落と同じに扱う（どの ID の物でもない。直接書いていた版の作成途中のクラッシュの残り）。
///   途中まで書かれた中身は、別の ID と見分けられないので不一致
/// - エラー: 不一致・欠落（`missing_ok` でなければ）・通常ファイルでないは `FAILED_PRECONDITION`（[`VM_ID_MISMATCH`]）
fn check_vm_id(dir: &Path, id: &str, missing_ok: bool) -> Result<(), TraitError> {
    let mismatch = || TraitError::new(ErrorCode::FailedPrecondition, VM_ID_MISMATCH);
    let got = match read_vm_id(dir, id.len()) {
        Ok(got) => got,
        Err(e) if missing_ok && e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(mismatch()),
    };
    if got == id.as_bytes() || (missing_ok && got.is_empty()) {
        Ok(())
    } else {
        Err(mismatch())
    }
}

/// vm 用ディレクトリに置かれた ID を `len` + 1 バイトまで読む（`len` より長い ID を前方一致で取り違えない）。
///
/// 非ブロッキングで開き、symlink を辿らない（FIFO 等への差し替えで止まらない。REPAIR-5）。通常ファイルでなければ失敗。
fn read_vm_id(dir: &Path, len: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(keeper_bundle::O_NONBLOCK | keeper_bundle::O_NOFOLLOW)
        .open(dir.join(VM_ID_FILE_NAME))?;
    if !file.metadata()?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let limit = u64::try_from(len).map_or(u64::MAX, |n| n.saturating_add(1));
    let mut got = Vec::new();
    file.take(limit).read_to_end(&mut got)?;
    Ok(got)
}

/// `id` と大文字小文字だけ違う ID の vm 用ディレクトリが無いことを確かめる（IO-5。どちらの経路の create も作る前に呼ぶ）。
///
/// - 前提: 呼び出し側が [`IdLock`]（大文字小文字だけ違う ID で共有）を持ち、[`vm_dir`] が置き場を確かめた後
/// - 数えない物: ID が無い・途中まで（ID は保持役の起動より前に置くので、コンテナも無い）・読めない・ディレクトリの名前と
///   合わない（持ち主が分からない）項目。後の 2 つは見落としになりうるが、関係の無い ID の create を断らない方を取る
/// - エラー: 当たれば `ALREADY_EXISTS`、置き場を読めなければ `INTERNAL`
// ponytail: vm 用ディレクトリを全件読む（O(コンテナ数)）。数が問題になったら小文字の ID から引ける名前を足す。
fn check_vm_case_free(locks: &Path, id: &str) -> Result<(), TraitError> {
    let internal = || {
        TraitError::new(
            ErrorCode::Internal,
            "the vm directory could not be inspected",
        )
    };
    let dirs = locks.parent().ok_or_else(internal)?.join(VM_DIRS_NAME);
    let entries = match std::fs::read_dir(dirs) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(internal()),
    };
    for entry in entries {
        let dir = entry.map_err(|_| internal())?.path();
        let Ok(other) = read_vm_id(&dir, id.len()) else {
            continue;
        };
        if keeper_bundle::differs_only_in_case(&other, id)
            && std::str::from_utf8(&other)
                .is_ok_and(|other| matches!(vm_dir(locks, other), Ok(Some(d)) if d == dir))
        {
            return Err(keeper_bundle::case_variant_exists());
        }
    }
    Ok(())
}

/// vm 用ディレクトリの数が [`VM_LIMIT`] に満たないときだけ `id` の分を作る（別の ID の同時の create でも超えない）。
///
/// - 前提: [`make_vm_dir`] と同じ
/// - ロック: 順は常に ID → [`VM_CREATE_LOCK_NAME`] で、待ちは輪にならない。数えて作る間だけ持ち、保持役の起動の前に放す。
///   delete は数を減らすだけで上限を超えさせないので取らない
/// - エラー: 上限は `RESOURCE_EXHAUSTED`（[`VM_LIMIT_REACHED`]）、`wait` の期限切れは `TIMEOUT`。どちらも何も作らない
fn claim_vm_dir(locks: &Path, id: &str, wait: Duration) -> Result<PathBuf, TraitError> {
    let _lock = IdLock::acquire(locks, VM_CREATE_LOCK_NAME, wait).map_err(|e| {
        if e.code() == ErrorCode::Timeout {
            TraitError::new(ErrorCode::Timeout, VM_CREATE_BUSY)
        } else {
            e
        }
    })?;
    if count_vm_dirs(locks)? >= VM_LIMIT {
        return Err(TraitError::new(
            ErrorCode::ResourceExhausted,
            VM_LIMIT_REACHED,
        ));
    }
    make_vm_dir(locks, id)
}

/// 置き場 `@vm-keeper-vm` の直下のディレクトリの数。
///
/// vm 経路の保持役は必ず先に vm 用ディレクトリを持つので、VM の数を下回らない。保持役が落ちた残りと作成途中の残りも、
/// delete が消すまで 1 つに数える（生死を見ると起動・終了との競合で少なく数えうる）。種別が分からない項目も数える。
fn count_vm_dirs(locks: &Path) -> Result<usize, TraitError> {
    let internal = || {
        TraitError::new(
            ErrorCode::Internal,
            "the vm directory could not be inspected",
        )
    };
    let dirs = locks.parent().ok_or_else(internal)?.join(VM_DIRS_NAME);
    let entries = match std::fs::read_dir(dirs) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(_) => return Err(internal()),
    };
    let mut count = 0;
    for entry in entries {
        let kind = entry.map_err(|_| internal())?.file_type();
        count += usize::from(kind.map_or(true, |t| t.is_dir()));
    }
    Ok(count)
}

/// `id` の vm 用ディレクトリを 0700 で作り、ID のファイル（0600）を置く。
///
/// - 前提: 呼び出し側が ID の [`IdLock`] を持ち、[`check_vm_dirs`] を通し、[`vm_dir`] が `None` を返した後
/// - エラー: 作れない・既に在るは `INTERNAL`。ID のファイルを置けなければ、作ったディレクトリを空のときだけ消す
///   （自分が置いていない物を消さない）
fn make_vm_dir(locks: &Path, id: &str) -> Result<PathBuf, TraitError> {
    use std::os::unix::fs::DirBuilderExt as _;
    let internal = || TraitError::new(ErrorCode::Internal, "the vm directory could not be created");
    let digest = super::image_refs::sha256_hex(id.as_bytes());
    let name = digest.get(..VM_DIR_NAME_LEN).ok_or_else(internal)?;
    let dirs = locks.parent().ok_or_else(internal)?.join(VM_DIRS_NAME);
    match std::fs::DirBuilder::new().mode(0o700).create(&dirs) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(internal()),
    }
    if !std::fs::symlink_metadata(&dirs).is_ok_and(|m| m.is_dir()) {
        return Err(internal());
    }
    let dir = dirs.join(name);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|_| internal())?;
    if write_vm_id(&dir, id, publish_vm_id).is_err() {
        let _ = std::fs::remove_dir(&dir);
        return Err(internal());
    }
    Ok(dir)
}

/// 在る置き場 `@vm-keeper-vm` の所有者と mode を確かめる（SEC-1。コンテナの一覧を他のユーザーに開かない）。
///
/// - 前提: `locks` は `KeeperClient::new` が自 UID の所有と確かめた `@vm-keeper`。親の状態ルートも自 UID・0700 なので、
///   検査の後に他のユーザーが差し替えることはない
/// - 呼ぶのは vm の create だけ（在るコンテナの stop・delete を塞がない）。無い・ディレクトリでない置き場は
///   [`vm_dir`] と [`make_vm_dir`] に任せる
/// - エラー: 違反は `PERMISSION_DENIED`（`KeeperClient::new` の置き場の検査と同じ code）、調べられなければ `INTERNAL`
fn check_vm_dirs(locks: &Path) -> Result<(), TraitError> {
    use std::os::unix::fs::MetadataExt as _;
    let internal = || {
        TraitError::new(
            ErrorCode::Internal,
            "the vm directory could not be inspected",
        )
    };
    let dirs = locks.parent().ok_or_else(internal)?.join(VM_DIRS_NAME);
    let own = std::fs::symlink_metadata(locks).map_err(|_| internal())?;
    match std::fs::symlink_metadata(dirs) {
        Ok(m) if m.is_dir() => vm_dirs_private(m.uid(), own.uid(), m.mode()),
        _ => Ok(()),
    }
}

/// [`check_vm_dirs`] の判定（所有者が `own_uid` で、group / other の権限が無い）。
fn vm_dirs_private(uid: u32, own_uid: u32, mode: u32) -> Result<(), TraitError> {
    let denied = |m| Err(TraitError::new(ErrorCode::PermissionDenied, m));
    if uid != own_uid {
        return denied(VM_DIRS_OWNER);
    }
    if mode & 0o077 != 0 {
        return denied(VM_DIRS_MODE);
    }
    Ok(())
}

/// 書き終えた一時名に正式な名を付ける。既に在れば失敗する（`rename` と違い、別の ID のファイルを上書きしない）。
fn publish_vm_id(tmp: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::hard_link(tmp, to)
}

/// vm 用ディレクトリ `dir` に ID のファイル（0600）を、書き終えた中身だけが正式な名に現れるように置く。
///
/// - 一時名に書いて fsync し、`publish`（本番は [`publish_vm_id`]）で正式な名を付け、一時名を消す
/// - 途中のクラッシュの残り: 一時名だけなら ID の欠落と同じで delete が消す。両方の名が残れば正式な名が有効で、
///   一時名は delete がディレクトリごと消す
/// - ディレクトリは fsync しない（電源断で名が失われても ID の欠落になるだけ）
fn write_vm_id(
    dir: &Path,
    id: &str,
    publish: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let tmp = dir.join(VM_ID_TMP_NAME);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(keeper_bundle::O_NOFOLLOW)
        .open(&tmp)?;
    let placed = file
        .write_all(id.as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| publish(&tmp, &dir.join(VM_ID_FILE_NAME)));
    let _ = std::fs::remove_file(&tmp);
    placed
}

/// 同じ ID が既定の経路と `--isolation vm` の経路の一方に在るのに、もう一方で create したときの `ALREADY_EXISTS`。
fn other_isolation() -> TraitError {
    TraitError::new(
        ErrorCode::AlreadyExists,
        "the container already exists with another isolation mode",
    )
}

/// 中継の前に保持役を起動するか。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Spawn {
    /// 起動の確認（いなければ起動）をしてから中継する。
    Yes,
    /// 起動しない。保持役が居なければ `NotSent` の失敗になる（create・state・stop の照会と SIGKILL）。
    /// start・kill・delete は `Yes`: 新しい保持役は Create 以外を登録で断らず、plugin の答え（無ければ `NOT_FOUND`）を返す。
    No,
}

impl Keeper {
    /// 保持役のロックの置き場（socket と同じディレクトリ）。
    fn runtime_dir(&self) -> Result<&Path, Failed> {
        self.client.socket_path().parent().ok_or_else(|| {
            Failed::Relay(TraitError::new(
                ErrorCode::Internal,
                "the vm keeper runtime directory is unknown",
            ))
        })
    }

    /// 1 要求を中継し、照合済みの状態を返す（`NotSent` だけ 1 回やり直す。[`relay_with_retry`]）。
    /// 最後の試行で保持役・plugin が失敗を答えたら [`Failed::Replied`]、結果が不明か応答が合わなければ
    /// [`Failed::Unsure`]、ほかの失敗は [`Failed::Relay`]。
    /// 中継の接続の `NOT_FOUND`（保持役の socket が無い。`Spawn::Yes` の起動の確認の後に消えた場合を含む）は、
    /// コンテナの不在と読ませないよう `UNAVAILABLE`（[`keeper_gone`]）。次の 2 つの `NOT_FOUND` は読み替えない:
    /// - 起動の確認の失敗: 起動した保持役が終了コード 3 で終わった（文言が保持役の終了を示す）
    /// - plugin の答え: コンテナが無い（[`Failed::Replied`]。delete の片付けへ進む判定に使う）
    fn relay(
        &self,
        req: &RuntimeRequest,
        expect: Expect,
        recorder: &OpRecorder,
        spawn: Spawn,
    ) -> Result<ContainerStatus, Failed> {
        let (mut replied, mut unsure) = (false, false);
        relay_with_retry(
            req,
            expect,
            recorder,
            || match spawn {
                Spawn::Yes => ensure_keeper(self, recorder),
                Spawn::No => Ok(()),
            },
            |r| {
                let out = self.client.relay(r).map_err(|e| match e {
                    RelayError::NotSent(e) => RelayError::NotSent(keeper_gone(e)),
                    other => other,
                });
                replied = matches!(out, Err(RelayError::Replied(_)));
                // 応答を受けた（`Ok`）のに失敗で終わるのは照合の外れだけ。
                unsure = matches!(out, Ok(_) | Err(RelayError::Unknown(_)));
                out
            },
        )
        .map_err(|e| {
            if replied {
                Failed::Replied(e)
            } else if unsure {
                Failed::Unsure(e)
            } else {
                Failed::Relay(e)
            }
        })
    }
}

/// [`run_with`] の失敗と、それが起きた段（state の固定文言の選び分けに使う）。
#[derive(Debug)]
enum Failed {
    /// 保持役へ触れる前（要求・plugin・状態ルート・保持役の実行ファイルの検証）。
    Setup(TraitError),
    /// 起動の確認・中継の通信・応答の照合・`finish`（plugin が答えていない失敗）。
    Relay(TraitError),
    /// 最後の試行で保持役・plugin が失敗を答えた（`RelayError::Replied`）。
    Replied(TraitError),
    /// 最後の試行の結果が不明（`RelayError::Unknown`）か、応答が要求に合わない。plugin が実行したかもしれない。
    Unsure(TraitError),
}

impl Failed {
    fn map(self, f: impl FnOnce(TraitError) -> TraitError) -> Self {
        match self {
            Self::Setup(e) => Self::Setup(f(e)),
            Self::Relay(e) => Self::Relay(f(e)),
            Self::Replied(e) => Self::Replied(f(e)),
            Self::Unsure(e) => Self::Unsure(f(e)),
        }
    }

    fn into_error(self) -> TraitError {
        match self {
            Self::Setup(e) | Self::Relay(e) | Self::Replied(e) | Self::Unsure(e) => e,
        }
    }
}

/// create・start・kill・delete の終了コード（core の `OciRuntimeError` の op つきの形）。
fn lifecycle_exit(op: LifecycleOp, r: Result<(), Failed>) -> CliExit {
    match r {
        Ok(()) => CliExit::Success,
        Err(e) => CliExit::Runtime(OciRuntimeError::from_trait_error(op, e.into_error())),
    }
}

/// state の終了コード。Linux の state と同じ op なしの `cli_error` で、文言は固定表だけ（保持役・plugin の文言は出さない）。
/// - 保持役へ触れる前: 状態ストアを開く段の写し方（`store_open_failure`）。保持役の実行ファイルの不在だけは CLI 自身の
///   固定文言のまま出す
/// - plugin の答え: code の固定文言（`NOT_FOUND` は `container not found`）
/// - 通信・起動の確認の `NOT_FOUND`: コンテナの不在と読ませないよう `UNAVAILABLE`
fn state_exit(r: Result<(), Failed>) -> CliExit {
    match r {
        Ok(()) => CliExit::Success,
        Err(Failed::Setup(e)) if e.message() == KEEPER_NOT_INSTALLED => {
            CliExit::Error(crate::error::CliError::new(e.code(), KEEPER_NOT_INSTALLED))
        }
        Err(Failed::Setup(e)) => super::list_logs::store_open_failure(&e),
        Err(Failed::Replied(e)) => CliExit::failed(e.code()),
        Err(Failed::Relay(e) | Failed::Unsure(e)) if e.code() == ErrorCode::NotFound => {
            CliExit::failed(ErrorCode::Unavailable)
        }
        Err(Failed::Relay(e) | Failed::Unsure(e)) => CliExit::failed(e.code()),
    }
}

/// 保持役の実行ファイルが CLI の隣に無い（`keeper_exe` の失敗。state でもこの固定文言を出す）。
const KEEPER_NOT_INSTALLED: &str = "the vm keeper executable is not installed next to the cli";

/// state の本体: 所属を照会し、起動しない中継で状態を得て、OCI state を 1 行書く。
///
/// - 保持役を起動しない（読み取りで VM を起こさない）。居なければ `UNAVAILABLE`（固定文言は `unavailable`）
/// - 所属の登録が無ければ中継せず `NOT_FOUND`。登録はバイト一致で、大文字小文字だけ違う ID は別物
/// - bundle は create が置いた `<共有ルート>/<ID>`、annotations は空（create が `--label` を断る）
/// - pid は出さない。plugin の pid はゲスト内の値で、ホストの pid ではない
/// - [`IdLock`] を取らない。登録も bundle も変えず、長い複製の間 create・delete と待たせ合わないため。
///   途中の create・delete は plugin か所属の `NOT_FOUND` になり、知らないコンテナの bundle を出さない
fn state_relayed(
    keeper: &Keeper,
    recorder: &OpRecorder,
    (id, req): (ContainerId, RuntimeRequest),
    out: &mut dyn Write,
) -> Result<(), Failed> {
    let started = Instant::now();
    // 接続先の socket が無い `NOT_FOUND` は `Failed::Relay` で、[`state_exit`] が `UNAVAILABLE` に写す。
    let member = match keeper.client.state(&id) {
        Ok(r) => r.into_result().map_err(Failed::Replied),
        Err(e) => Err(Failed::Relay(e)),
    };
    record(
        recorder,
        "vm_keeper_membership",
        member.is_ok(),
        started.elapsed(),
    );
    member?;
    let status = keeper.relay(&req, Expect::AnyState, recorder, Spawn::No)?;
    let status = match status.state() {
        ContainerState::Created => ContainerStatus::created(id.clone(), None),
        ContainerState::Running => ContainerStatus::running(id.clone(), None),
        _ => status,
    };
    let bundle = keeper.client.share_root().join(id.as_str());
    // revision は OCI state に出ない（記録の版を持たないので 1 を置く）。
    let report = StateRecord::new(status, bundle, StateRevision::from_raw(1))
        .and_then(|r| fandhe_container_supervisor::inspect::InspectReport::from_record(&r))
        .map_err(Failed::Relay)?;
    report
        .write_oci_state_json(out)
        .and_then(|()| out.flush())
        .map_err(|_| Failed::Relay(TraitError::new(ErrorCode::Internal, STATE_WRITE_FAILED)))
}

/// state の 1 行を書けなかった（stdout の失敗）。
const STATE_WRITE_FAILED: &str = "the container state could not be written";

/// start の要求。`--audit-policy` は保持役の経路で運べないため、指定があれば黙って捨てず `UNIMPLEMENTED` で止める。
fn start_request(args: &StartArgs) -> Result<(RuntimeRequest, Expect), TraitError> {
    let req = build_start_request(args)?;
    if build_audit_policy(args)?.is_some() {
        return Err(TraitError::new(
            ErrorCode::Unimplemented,
            "start --audit-policy is not supported through the vm keeper yet",
        ));
    }
    let id = runtime_id(req.id().as_str())?;
    Ok((RuntimeRequest::Start(IdBody { id }), Expect::Running))
}

/// kill の要求（core の proxy の kill と同じ写し方）。
fn kill_request(args: &KillArgs) -> Result<(RuntimeRequest, Expect), TraitError> {
    let req = build_kill_request(args)?;
    let target = match req.target() {
        KillTarget::Init => RuntimeKillTarget::Init,
        KillTarget::AllProcesses => RuntimeKillTarget::AllProcesses,
        _ => return Err(unencodable()),
    };
    let body = KillBody {
        id: runtime_id(req.id().as_str())?,
        signal: RuntimeSignal::new(req.signal().as_u8()).map_err(|_| unencodable())?,
        target,
        stop_intent: req.stop_intent(),
    };
    Ok((RuntimeRequest::Kill(body), Expect::AnyState))
}

/// stop の時間。猶予は最初のシグナルの応答から数える。実 VM で未計測（#5322）。
#[derive(Debug, Clone, Copy)]
struct StopTiming {
    /// 最初のシグナルから SIGKILL へ移るまで。
    grace: Duration,
    /// SIGKILL の後に停止を待つ上限。過ぎたら `TIMEOUT` で失敗する。
    kill_wait: Duration,
    /// state の照会の間隔。
    interval: Duration,
}

/// 本番の stop の時間（猶予は `--timeout`、SIGKILL の後の待ちは Linux の stop と同じ）。照会の間隔は core の proxy の
/// stop と同じ 100 ミリ秒。
#[cfg(target_os = "macos")]
fn stop_timing(grace: Duration) -> StopTiming {
    StopTiming {
        grace,
        kill_wait: fandhe_container_supervisor::graceful_stop::STOP_KILL_WAIT,
        interval: Duration::from_millis(100),
    }
}

/// stop の要求（ID・シグナル・猶予は Linux の stop と同じ検査・語彙・既定）。
fn stop_request(args: &StopArgs) -> Result<(RuntimeId, RuntimeSignal, Duration), TraitError> {
    let req = build_stop_request(args)?;
    Ok((
        runtime_id(req.id().as_str())?,
        RuntimeSignal::new(req.signal().as_u8()).map_err(|_| unencodable())?,
        req.grace(),
    ))
}

/// stop を保持役への kill・state の往復で組む（core の proxy の stop と同じ分け方。plugin の stop RPC は
/// SIGKILL・猶予 0 しか受けないため使わない）。
///
/// 1. 停止の意図つきの kill（指定のシグナル）を起動の確認つきで送る。失敗はそのまま返す（停止済みは
///    plugin の `FAILED_PRECONDITION`。Linux の stop と同じ）
/// 2. 猶予まで state を照会し、stopped になれば成功
/// 3. 猶予を過ぎたら意図つきの SIGKILL を送る（`FAILED_PRECONDITION` は直前に止まったとみなして次へ）
/// 4. `kill_wait` まで照会し、stopped にならなければ `TIMEOUT` で失敗する
///
/// - 2〜4 は保持役を起動しない。途中で保持役が居なくなれば `NotSent` の失敗（`UNAVAILABLE`）で返し、停止を
///   確かめられないので成功にしない。照会の失敗（`Unknown`・`Replied` を含む）も SIGKILL へ移らずそのまま返す
/// - 上限: 各往復の期限（起動の確認 10 秒・中継 15 秒、各 2 試行まで）と猶予・`kill_wait` の和で有界
/// - 記録: 結果を `vm_keeper_stop.<stopped_in_grace|stopped_after_kill|timed_out|failed>` で 1 件
fn stop_relayed(
    keeper: &Keeper,
    recorder: &OpRecorder,
    (id, signal): (RuntimeId, RuntimeSignal),
    timing: StopTiming,
) -> Result<(), Failed> {
    let started = Instant::now();
    let result = stop_steps(keeper, recorder, &id, signal, timing);
    let label = match &result {
        Ok(label) => *label,
        Err(Failed::Relay(e)) if e.message() == STOP_TIMED_OUT => "timed_out",
        Err(_) => "failed",
    };
    let name = format!("vm_keeper_stop.{label}");
    record(recorder, &name, result.is_ok(), started.elapsed());
    result.map(|_| ())
}

/// SIGKILL の後も `kill_wait` の内に止まらなかった（`TIMEOUT`）。
const STOP_TIMED_OUT: &str = "the container did not stop after SIGKILL";

/// [`stop_relayed`] の手順。成功は記録の名前（止まった段）を返す。
fn stop_steps(
    keeper: &Keeper,
    recorder: &OpRecorder,
    id: &RuntimeId,
    signal: RuntimeSignal,
    timing: StopTiming,
) -> Result<&'static str, Failed> {
    let kill = |signal| {
        RuntimeRequest::Kill(KillBody {
            id: id.clone(),
            signal,
            target: RuntimeKillTarget::Init,
            stop_intent: true,
        })
    };
    let state = RuntimeRequest::State(IdBody { id: id.clone() });
    let any = Expect::AnyState;
    let first = keeper.relay(&kill(signal), any, recorder, Spawn::Yes)?;
    if first.state() == ContainerState::Stopped
        || wait_stopped(keeper, &state, recorder, timing.grace, timing.interval)?
    {
        return Ok("stopped_in_grace");
    }
    let sigkill = RuntimeSignal::new(9).map_err(|_| Failed::Relay(unencodable()))?;
    match keeper.relay(&kill(sigkill), any, recorder, Spawn::No) {
        Ok(_) => {}
        Err(Failed::Replied(e)) if e.code() == ErrorCode::FailedPrecondition => {}
        Err(e) => return Err(e),
    }
    if wait_stopped(keeper, &state, recorder, timing.kill_wait, timing.interval)? {
        return Ok("stopped_after_kill");
    }
    Err(Failed::Relay(TraitError::new(
        ErrorCode::Timeout,
        STOP_TIMED_OUT,
    )))
}

/// `limit` まで `interval` ごとに state を照会し（保持役は起動しない）、stopped を見たら `true`、期限を過ぎたら
/// `false`。少なくとも 1 回は照会する。照会の失敗はそのまま返す。
fn wait_stopped(
    keeper: &Keeper,
    state: &RuntimeRequest,
    recorder: &OpRecorder,
    limit: Duration,
    interval: Duration,
) -> Result<bool, Failed> {
    let deadline = Instant::now() + limit;
    loop {
        let status = keeper.relay(state, Expect::AnyState, recorder, Spawn::No)?;
        if status.state() == ContainerState::Stopped {
            return Ok(true);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        std::thread::sleep(interval.min(left));
    }
}

/// state の要求（ID は Linux の state と同じ `ContainerId` の検査を先に通す）。
fn state_request(args: &StateArgs) -> Result<(ContainerId, RuntimeRequest), TraitError> {
    let id = ContainerId::new(args.id.as_str())?;
    let body = IdBody {
        id: runtime_id(id.as_str())?,
    };
    Ok((id, RuntimeRequest::State(body)))
}

fn runtime_id(id: &str) -> Result<RuntimeId, TraitError> {
    RuntimeId::new(id).map_err(|_| unencodable())
}

fn unencodable() -> TraitError {
    TraitError::new(
        ErrorCode::InvalidArgument,
        "request cannot be encoded for the plugin backend",
    )
}

/// 保持役の基準ディレクトリ `<状態ルート>/@vm-keeper` を 0700 で用意する（既存はそのまま使う）。
///
/// - 状態ルートは `FileStateStore::open` で作成・検証する（所有者・権限・symlink。SEC-1）
/// - 基準ディレクトリ自体の所有者・権限・symlink の検証は `KeeperClient::new` が行う（ここでは作るだけ）
fn keeper_base(global: &GlobalArgs) -> Result<PathBuf, TraitError> {
    use std::os::unix::fs::DirBuilderExt;
    let root = StateRoot::resolve(global.root.clone())?;
    drop(FileStateStore::open(root.clone())?);
    let base = root.path().join(KEEPER_DIR_NAME);
    match std::fs::DirBuilder::new().mode(0o700).create(&base) {
        Ok(()) => Ok(base),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(base),
        Err(_) => Err(TraitError::new(
            ErrorCode::Internal,
            "the vm keeper directory could not be created",
        )),
    }
}

/// CLI の実体と同じディレクトリの保持役の実行ファイル（`PATH`・環境変数による上書きは作らない。supervisor と同じ規則）。
/// 無ければ `FAILED_PRECONDITION`。
#[cfg(target_os = "macos")]
fn keeper_exe() -> Result<PathBuf, TraitError> {
    let precondition = || {
        TraitError::new(
            ErrorCode::FailedPrecondition,
            "cannot resolve the cli executable path",
        )
    };
    let exe = std::env::current_exe().map_err(|_| precondition())?;
    let path = match exe.parent() {
        Some(dir) if dir.is_absolute() => dir.join(KEEPER_FILE_NAME),
        _ => return Err(precondition()),
    };
    // 起動の失敗（errno の無い `INTERNAL`）と見分けるための事前確認。判定の正は起動そのもの。
    if !path.is_file() {
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            KEEPER_NOT_INSTALLED,
        ));
    }
    Ok(path)
}

/// 保持役が応答するまで確かめ、いなければ起動する（期限は既定の 10 秒）。結果と所要時間を記録する。
/// 起動した子は待たずに手放す（保持役は CLI より長く生きる。drop は kill しない）。vm 経路は容量 1 で起動する
/// （最後の登録の解除で VM を止めて終わる）。
fn ensure_keeper(keeper: &Keeper, recorder: &OpRecorder) -> Result<(), TraitError> {
    let started = Instant::now();
    let capacity = keeper.vm.then_some(VM_CAPACITY);
    let result = keeper
        .client
        .ensure_running(
            || spawn_keeper(&keeper.exe, &keeper.base, capacity),
            ENSURE_RUNNING_TIMEOUT_DEFAULT,
        )
        .map(|_| ());
    record(
        recorder,
        "vm_keeper_ensure",
        result.is_ok(),
        started.elapsed(),
    );
    result
}

/// 起動の確認と中継を、`NotSent` のときだけ最大 [`RELAY_ATTEMPTS`] 回まで行う。
///
/// - 戻り値: 応答が要求と一致したときだけ、その状態を `Ok` で返す
/// - エラー: 起動の確認の失敗はそのまま。中継の失敗は [`relay_failure`] で写す。応答の不一致は `Internal`
/// - 記録: 試行ごとに `vm_keeper_relay.<種類>.<結果>` を 1 件。応答の不一致は `mismatch` の失敗で、`ok` に数えない
fn relay_with_retry(
    req: &RuntimeRequest,
    expect: Expect,
    recorder: &OpRecorder,
    mut ensure: impl FnMut() -> Result<(), TraitError>,
    mut relay: impl FnMut(&RuntimeRequest) -> Result<RuntimeResponse, RelayError>,
) -> Result<ContainerStatus, TraitError> {
    let mut attempt = 1;
    loop {
        ensure()?;
        let started = Instant::now();
        let outcome = relay(req).map(|resp| check_reply(req, expect, resp));
        let label = match &outcome {
            Ok(Ok(_)) => "ok",
            Ok(Err(_)) => "mismatch",
            Err(RelayError::NotSent(_)) => "not_sent",
            Err(RelayError::Unknown(_)) => "unknown",
            Err(RelayError::Replied(_)) => "replied",
        };
        let name = format!("vm_keeper_relay.{}.{label}", relay_kind(req));
        record(
            recorder,
            &name,
            matches!(outcome, Ok(Ok(_))),
            started.elapsed(),
        );
        match outcome {
            Ok(checked) => return checked,
            Err(RelayError::NotSent(_)) if attempt < RELAY_ATTEMPTS => attempt += 1,
            Err(e) => return Err(relay_failure(e)),
        }
    }
}

/// 保持役への要求を送る前の失敗のうち、接続の `NOT_FOUND`（保持役の socket が無い）を `UNAVAILABLE` に読み替える。
/// ほかの失敗は変えない。
///
/// 通すのは [`RelayError::NotSent`] と、登録・解除（`KeeperClient::register`・`unregister`）の `Err` だけ。登録・解除の
/// `Err` の `NOT_FOUND` は接続でしか起きず（書き始めた後の失敗は別の code）、要求は適用されていない。起動の確認の失敗や
/// 保持役・plugin の答えの `NOT_FOUND` と混ざらないよう、code だけが残る後段でなく結果を受けた所で通す。
fn keeper_gone(e: TraitError) -> TraitError {
    if e.code() == ErrorCode::NotFound {
        TraitError::new(ErrorCode::Unavailable, KEEPER_NOT_RUNNING)
    } else {
        e
    }
}

/// 中継の失敗を CLI のエラーへ写す。`Unknown` は実行されたかもしれないことを文言で示す（code は保つ）。
fn relay_failure(e: RelayError) -> TraitError {
    match e {
        RelayError::NotSent(e) | RelayError::Replied(e) => e,
        RelayError::Unknown(e) => TraitError::new(
            e.code(),
            format!(
                "the vm keeper relay outcome is unknown; the request may have been executed: {}",
                e.message()
            ),
        ),
    }
}

/// 応答が要求と同じ ID の状態（delete は `Deleted`）で、期待する状態と矛盾しないことを確かめ、core の状態へ写す（種別は `relay` が照合済み）。
fn check_reply(
    req: &RuntimeRequest,
    expect: Expect,
    resp: RuntimeResponse,
) -> Result<ContainerStatus, TraitError> {
    let want = request_id(req).ok_or_else(mismatch)?;
    match resp {
        RuntimeResponse::Status(body) if body.id.as_str() == want.as_str() => {
            status_from_body(body, expect).ok_or_else(mismatch)
        }
        // delete の応答は状態を持たない。呼び出し側は返す値を使わない。
        RuntimeResponse::Deleted(IdBody { id })
            if expect == Expect::Deleted && id.as_str() == want.as_str() =>
        {
            ContainerId::new(id.as_str())
                .map(|id| ContainerStatus::stopped(id, None))
                .map_err(|_| mismatch())
        }
        _ => Err(mismatch()),
    }
}

/// 中継する要求のコンテナ ID（ID を持たない種別は `None`）。
fn request_id(req: &RuntimeRequest) -> Option<&RuntimeId> {
    match req {
        RuntimeRequest::Create(CreateBody { id, .. })
        | RuntimeRequest::Start(IdBody { id })
        | RuntimeRequest::State(IdBody { id })
        | RuntimeRequest::Kill(KillBody { id, .. })
        | RuntimeRequest::Delete(DeleteBody { id, .. }) => Some(id),
        _ => None,
    }
}

/// 状態と pid・終了コードの組を core の proxy の照合（`status_from_body`）と同じ形で写す。表せない組・期待に
/// 合わない状態は `None`。`instance` は CLI の出力に使わないため写さない。
fn status_from_body(body: StatusBody, expect: Expect) -> Option<ContainerStatus> {
    let id = ContainerId::new(body.id.as_str()).ok()?;
    let status = match (body.state, body.pid, body.exit_code) {
        (RuntimeState::Creating, None, None) => ContainerStatus::creating(id),
        (RuntimeState::Created, pid, None) => ContainerStatus::created(id, pid),
        (RuntimeState::Running, pid, None) => ContainerStatus::running(id, pid),
        (RuntimeState::Stopped, None, code) => ContainerStatus::stopped(id, code),
        _ => return None,
    };
    let expected = match expect {
        Expect::AnyState => true,
        Expect::Running => body.state == RuntimeState::Running,
        Expect::Created => body.state == RuntimeState::Created,
        Expect::Deleted => false,
    };
    expected.then_some(status)
}

fn mismatch() -> TraitError {
    TraitError::new(
        ErrorCode::Internal,
        "the vm keeper relay reply does not match the request",
    )
}

fn record(recorder: &OpRecorder, name: &str, ok: bool, elapsed: Duration) {
    if let Ok(name) = OpName::new(name) {
        let outcome = if ok {
            OpOutcome::Success
        } else {
            OpOutcome::Failure
        };
        let _ = recorder.record(&name, outcome, elapsed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rid(s: &str) -> RuntimeId {
        RuntimeId::new(s).expect("id")
    }

    fn start(id: &str) -> RuntimeRequest {
        RuntimeRequest::Start(IdBody { id: rid(id) })
    }

    fn status(id: &str, state: RuntimeState, exit_code: Option<i32>) -> RuntimeResponse {
        RuntimeResponse::Status(StatusBody {
            id: rid(id),
            state,
            pid: None,
            exit_code,
            instance: Some(1),
        })
    }

    fn err(code: ErrorCode) -> TraitError {
        TraitError::new(code, "boom")
    }

    /// 記録された操作名を名前順に返す（名前ごとの成功・失敗の件数つき）。
    fn names(recorder: &OpRecorder) -> Vec<(String, u64, u64)> {
        let mut v: Vec<_> = recorder
            .snapshot()
            .iter()
            .map(|s| (s.name().as_str().to_owned(), s.success(), s.failure()))
            .collect();
        v.sort();
        v
    }

    /// 複製の大きさの区分は上端を含む（MAC-4・REPAIR-4）。
    #[test]
    fn mac4_5412_copy_size_buckets() {
        const MIB: u64 = 1 << 20;
        let got = [0, MIB, MIB + 1, 256 * MIB, 4096 * MIB, 4096 * MIB + 1].map(copy_size);
        assert_eq!(
            got.map(|n| n.trim_start_matches("vm_keeper_bundle_copy.")),
            [
                "le_1mib",
                "le_1mib",
                "le_16mib",
                "le_256mib",
                "le_4gib",
                "gt_4gib"
            ]
        );
    }

    /// `NotSent` だけ起動の確認から 1 回やり直し、2 回目の成功で `Ok` になる（MAC-4・REPAIR-5）。
    #[test]
    fn mac4_2281_not_sent_retries_once_from_ensure() {
        let recorder = OpRecorder::new();
        let mut ensures = 0;
        let mut replies = vec![
            Ok(status("c1", RuntimeState::Running, None)),
            Err(RelayError::NotSent(err(ErrorCode::Unavailable))),
        ];
        let r = relay_with_retry(
            &start("c1"),
            Expect::Running,
            &recorder,
            || {
                ensures += 1;
                Ok(())
            },
            |_| replies.pop().expect("reply"),
        );
        assert_eq!(r.map(|s| s.state()), Ok(ContainerState::Running));
        assert_eq!(ensures, 2);
        assert_eq!(
            names(&recorder),
            [
                ("vm_keeper_relay.start.not_sent".to_owned(), 0, 1),
                ("vm_keeper_relay.start.ok".to_owned(), 1, 0),
            ]
        );
    }

    /// `NotSent` が 2 回続いたら 3 回目を送らず、最後の失敗をそのまま返す。
    #[test]
    fn mac4_2281_not_sent_twice_stops_after_two_attempts() {
        let recorder = OpRecorder::new();
        let mut calls = 0;
        let r = relay_with_retry(
            &start("c1"),
            Expect::Running,
            &recorder,
            || Ok(()),
            |_| {
                calls += 1;
                Err(RelayError::NotSent(err(ErrorCode::Unavailable)))
            },
        );
        assert_eq!(r.map_err(|e| e.code()), Err(ErrorCode::Unavailable));
        assert_eq!(calls, 2);
    }

    /// `Unknown`・`Replied` は再送しない（実行済みかもしれない要求を二度実行しない）。`Unknown` は code を保ち、
    /// 実行の可能性を文言で示す。
    #[test]
    fn mac4_2281_unknown_and_replied_are_not_retried() {
        for (e, want_msg) in [
            (
                RelayError::Unknown(err(ErrorCode::Timeout)),
                "the vm keeper relay outcome is unknown; the request may have been executed: boom",
            ),
            (RelayError::Replied(err(ErrorCode::NotFound)), "boom"),
        ] {
            let code = e.error().code();
            let recorder = OpRecorder::new();
            let mut slot = Some(e);
            let mut calls = 0;
            let r = relay_with_retry(
                &start("c1"),
                Expect::Running,
                &recorder,
                || Ok(()),
                |_| {
                    calls += 1;
                    Err(slot.take().expect("one call"))
                },
            );
            let got = r.expect_err("failure");
            assert_eq!((got.code(), got.message()), (code, want_msg));
            assert_eq!(calls, 1);
        }
    }

    /// 起動の確認が失敗したら中継しない（記録は中継の分を足さない）。
    #[test]
    fn mac4_2281_ensure_failure_skips_relay() {
        let recorder = OpRecorder::new();
        let r = relay_with_retry(
            &start("c1"),
            Expect::Running,
            &recorder,
            || Err(err(ErrorCode::PermissionDenied)),
            |_| panic!("relay must not run"),
        );
        assert_eq!(r.map_err(|e| e.code()), Err(ErrorCode::PermissionDenied));
        assert!(names(&recorder).is_empty());
    }

    /// 別 ID・期待と違う状態・形の壊れた状態・別種別の応答は成功にしない（`INTERNAL`）。
    #[test]
    fn mac4_2281_reply_must_match_id_and_state() {
        let kill = RuntimeRequest::Kill(KillBody {
            id: rid("c1"),
            signal: RuntimeSignal::new(15).expect("sig"),
            target: RuntimeKillTarget::Init,
            stop_intent: false,
        });
        let check = |req: &RuntimeRequest, expect, resp| {
            check_reply(req, expect, resp)
                .map(drop)
                .map_err(|e| (e.code(), e.message().to_owned()))
        };
        let bad = Err((
            ErrorCode::Internal,
            "the vm keeper relay reply does not match the request".to_owned(),
        ));
        assert_eq!(
            check(
                &start("c1"),
                Expect::Running,
                status("c1", RuntimeState::Running, None)
            ),
            Ok(())
        );
        assert_eq!(
            check(
                &start("c1"),
                Expect::Running,
                status("c2", RuntimeState::Running, None)
            ),
            bad
        );
        assert_eq!(
            check(
                &start("c1"),
                Expect::Running,
                status("c1", RuntimeState::Created, None)
            ),
            bad
        );
        assert_eq!(
            check(
                &start("c1"),
                Expect::Running,
                status("c1", RuntimeState::Running, Some(0))
            ),
            bad
        );
        assert_eq!(
            check(&start("c1"), Expect::Running, RuntimeResponse::Pong),
            bad
        );
        assert_eq!(
            check(
                &kill,
                Expect::AnyState,
                status("c1", RuntimeState::Stopped, Some(143))
            ),
            Ok(())
        );
        assert_eq!(
            check(
                &kill,
                Expect::AnyState,
                status("c1", RuntimeState::Creating, Some(1))
            ),
            bad
        );
    }

    /// 要求と食い違う応答は `mismatch` の失敗で記録し、`ok` の成功に数えない（MAC-4・REPAIR-4）。
    #[test]
    fn mac4_2281_mismatched_reply_is_recorded_as_failure() {
        let recorder = OpRecorder::new();
        let r = relay_with_retry(
            &start("c1"),
            Expect::Running,
            &recorder,
            || Ok(()),
            |_| Ok(status("c2", RuntimeState::Running, None)),
        );
        assert_eq!(r.map_err(|e| e.code()), Err(ErrorCode::Internal));
        assert_eq!(
            names(&recorder),
            [("vm_keeper_relay.start.mismatch".to_owned(), 0, 1)]
        );
    }

    /// start の要求: `--audit-policy` は語彙外なら `INVALID_ARGUMENT`、語彙内でも保持役の経路で運べないため
    /// `UNIMPLEMENTED`（黙って捨てない）。指定なしは start と稼働中の期待（MAC-4・SEC-4・CLI-1）。
    #[test]
    fn mac4_2281_start_request_rejects_audit_policy() {
        let build = |policy: Option<&str>| {
            start_request(&StartArgs {
                id: "c1".to_owned(),
                audit_policy: policy.map(str::to_owned),
            })
            .map_err(|e| (e.code(), e.message().to_owned()))
        };
        assert_eq!(
            build(Some("bogus")).map_err(|e| e.0),
            Err(ErrorCode::InvalidArgument)
        );
        for policy in ["best-effort", "strict"] {
            assert_eq!(
                build(Some(policy)),
                Err((
                    ErrorCode::Unimplemented,
                    "start --audit-policy is not supported through the vm keeper yet".to_owned()
                )),
                "{policy}"
            );
        }
        assert_eq!(build(None), Ok((start("c1"), Expect::Running)));
    }

    /// kill の要求: シグナルは Linux と同じ固定表（省略は SIGTERM）、送り先は init、停止の意図なし、
    /// 応答はどの状態でも受ける。不正なシグナルは `INVALID_ARGUMENT`（MAC-4・CLI-1）。
    #[test]
    fn mac4_2281_kill_request_maps_signal_and_target() {
        let build = |signal: Option<&str>| {
            kill_request(&KillArgs {
                id: "c1".to_owned(),
                signal: signal.map(str::to_owned),
            })
        };
        for (signal, want) in [(None, 15), (Some("KILL"), 9), (Some("SIGUSR1"), 10)] {
            let body = KillBody {
                id: rid("c1"),
                signal: RuntimeSignal::new(want).expect("sig"),
                target: RuntimeKillTarget::Init,
                stop_intent: false,
            };
            assert_eq!(
                build(signal),
                Ok((RuntimeRequest::Kill(body), Expect::AnyState)),
                "{signal:?}"
            );
        }
        assert_eq!(
            build(Some("BOGUS")).map_err(|e| e.code()),
            Err(ErrorCode::InvalidArgument)
        );
    }

    /// stop の要求は Linux の stop と同じ検査・語彙で、既定は SIGTERM・猶予 10 秒（MAC-4・CLI-1・SUP-9）。
    #[test]
    fn mac4_cli1_2281_stop_request_maps_signal() {
        let build_with = |id: &str, signal: Option<&str>, timeout: Option<u64>| {
            stop_request(&StopArgs {
                id: id.to_owned(),
                signal: signal.map(str::to_owned),
                timeout: timeout.map(Duration::from_secs),
            })
        };
        let build = |id: &str, signal: Option<&str>| build_with(id, signal, None);
        let want = |n, grace| {
            let signal = RuntimeSignal::new(n).expect("sig");
            Ok((rid("c1"), signal, Duration::from_secs(grace)))
        };
        for (signal, n) in [(None, 15), (Some("KILL"), 9), (Some("SIGINT"), 2)] {
            assert_eq!(build("c1", signal), want(n, 10), "{signal:?}");
        }
        for grace in [0, 86_280] {
            assert_eq!(build_with("c1", None, Some(grace)), want(15, grace));
        }
        for (id, signal) in [("c1", Some("BOGUS")), ("../c1", None)] {
            assert_eq!(
                build(id, signal).map_err(|e| e.code()),
                Err(ErrorCode::InvalidArgument),
                "{id} {signal:?}"
            );
        }
    }

    /// state の応答は 4 つの形だけを core の状態へ写し（pid・終了コードを保つ）、別 ID・表せない組は `INTERNAL`
    /// （保持役から得られない値を作らない。MAC-4・CLI-1）。
    #[test]
    fn mac4_cli1_2281_state_reply_maps_to_core_status() {
        let req = RuntimeRequest::State(IdBody { id: rid("c1") });
        let reply = |id: &str, state, pid: Option<u32>, exit_code| {
            RuntimeResponse::Status(StatusBody {
                id: rid(id),
                state,
                pid: pid.and_then(std::num::NonZeroU32::new),
                exit_code,
                instance: None,
            })
        };
        let got = |resp| {
            check_reply(&req, Expect::AnyState, resp)
                .map(|s| (s.state(), s.pid().map(|p| p.get()), s.exit_code()))
                .map_err(|e| e.code())
        };
        for (state, pid, code, want) in [
            (RuntimeState::Creating, None, None, ContainerState::Creating),
            (
                RuntimeState::Created,
                Some(7),
                None,
                ContainerState::Created,
            ),
            (
                RuntimeState::Running,
                Some(42),
                None,
                ContainerState::Running,
            ),
            (RuntimeState::Running, None, None, ContainerState::Running),
            (
                RuntimeState::Stopped,
                None,
                Some(137),
                ContainerState::Stopped,
            ),
            (RuntimeState::Stopped, None, None, ContainerState::Stopped),
        ] {
            assert_eq!(got(reply("c1", state, pid, code)), Ok((want, pid, code)));
        }
        assert_eq!(
            got(reply("c2", RuntimeState::Running, Some(42), None)),
            Err(ErrorCode::Internal)
        );
        assert_eq!(
            got(reply("c1", RuntimeState::Stopped, Some(42), Some(0))),
            Err(ErrorCode::Internal)
        );
        assert_eq!(
            got(reply("c1", RuntimeState::Creating, Some(1), None)),
            Err(ErrorCode::Internal)
        );
    }

    /// state の要求: ID は `ContainerId` の検査を通したものだけを、所属の照会と `State` の中継に使う（CLI-1）。
    #[test]
    fn mac4_cli1_2281_state_request_checks_id() {
        let build =
            |id: &str| state_request(&StateArgs { id: id.to_owned() }).map_err(|e| e.code());
        assert_eq!(
            build("c1"),
            Ok((
                ContainerId::new("c1").expect("id"),
                RuntimeRequest::State(IdBody { id: rid("c1") })
            ))
        );
        assert_eq!(build("../x").map(drop), Err(ErrorCode::InvalidArgument));
    }

    /// state の失敗は固定文言の `cli_error`（op なし）で、保持役・plugin の文言を出さない。`NOT_FOUND` は、保持役へ触れる前
    /// なら状態ルートの親の不在、plugin の答えならコンテナの不在、通信の失敗なら `UNAVAILABLE` と読ませる（CLI-1・ERR-1）。
    #[test]
    fn mac4_cli1_2281_state_failure_uses_fixed_messages() {
        let line = |f| match state_exit(Err(f)) {
            CliExit::Error(e) => (e.code(), e.message().to_owned()),
            other => panic!("state failure must be cli_error: {other:?}"),
        };
        let leaky = |code| TraitError::new(code, "/secret/path c1");
        assert_eq!(
            line(Failed::Replied(leaky(ErrorCode::NotFound))),
            (ErrorCode::NotFound, "container not found".to_owned())
        );
        assert_eq!(
            line(Failed::Relay(leaky(ErrorCode::NotFound))),
            (ErrorCode::Unavailable, "unavailable".to_owned())
        );
        assert_eq!(
            line(Failed::Setup(TraitError::new(
                ErrorCode::FailedPrecondition,
                KEEPER_NOT_INSTALLED
            ))),
            (
                ErrorCode::FailedPrecondition,
                KEEPER_NOT_INSTALLED.to_owned()
            )
        );
        assert_eq!(
            line(Failed::Relay(leaky(ErrorCode::Timeout))),
            (ErrorCode::Timeout, "operation timed out".to_owned())
        );
        let (code, msg) = line(Failed::Setup(leaky(ErrorCode::NotFound)));
        assert_eq!(code, ErrorCode::NotFound);
        assert_ne!(msg, "container not found");
        assert!(!msg.contains("secret"), "{msg}");
    }

    /// CLI の引数から本番の手順（[`run_with`]）を、`<--root>/@vm-keeper` の偽の保持役まで通す試験
    /// （MAC-4・CLI-1・REPAIR-5・REPAIR-12）。
    ///
    /// - 差し替えるのは plugin の検証（信頼済みの plugin-macos が要る。検証は plugin_backend の試験が受け持つ）と、
    ///   保持役の実行ファイル（印のファイルを書いて終了コード 5 で終わる sh。5 はロック競合の負けで、窓口は待ち続ける）
    /// - 状態ルート・保持役の基準ディレクトリ・窓口・中継・応答の照合は本番と同じ
    /// - socket は sun_path の上限（macOS は 104 バイト）に収めるため `/tmp` 直下に置く
    mod keeper_socket {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread::JoinHandle;

        use fandhe_container_plugin::{Frame, JsonLinesPeerAuthObserver, RpcTimeout, UdsListener};
        use fandhe_container_supervisor::vm_keeper::protocol::{
            MSG_CREATE_NOT_REGISTERED, Reason, Request, Response, encode_relay_reply,
        };

        use super::super::super::args::{
            parse_create, parse_delete, parse_global, parse_kill, parse_start, parse_state,
            parse_stop,
        };
        use super::*;
        use crate::test_root::{TestRoot, test_root_at};

        /// 偽の保持役の振る舞い。
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Mode {
            /// status に `Ok`、中継に要求と同じ ID の状態を返す。
            Answer,
            /// n 回目の status に答える前に listener を閉じて socket を消す（直後の中継は接続できず `NotSent`）。
            /// 起動役の印を見てから同じパスへ bind し直し、以後は `Answer`。
            GoneAtStatus(u32),
            /// status に答える前に毎回 listener を閉じて socket を消す。起動役の印が消えた回数に届くまで
            /// bind し直さないので、起動の確認は毎回通り、中継は 2 試行とも接続できない。
            GoneAtEveryStatus,
            /// 登録をこの理由で断る（ほかは `Answer`）。
            RegisterRefused(Reason),
            /// 登録を受けた後、答えずに閉じる（登録されたか分からない）。`unregister_too` なら解除も受けるだけで、
            /// 答えも終わりもしない（保持役のロックを放さない）。
            RegisterUnanswered { unregister_too: bool },
            /// create の中継に `FAILED_PRECONDITION` の失敗をこの文言で返す（`Replied`）。plugin は作っていないので
            /// delete には `NOT_FOUND` を返す。`unregister_fails` なら登録の解除に `NotRegistered` を返す（片付けの失敗）。
            CreateRefused {
                message: &'static str,
                unregister_fails: bool,
            },
            /// 登録に答えた直後に listener を閉じて socket を消し、bind し直さない（登録の後の保持役の入れ替わり）。
            GoneAfterRegister,
            /// 中継を読んだ後、応答せずに閉じる（`Unknown`）。
            Hangup,
            /// delete の中継にこの code の失敗を `plugin backend call failed with <CODE>` の形で返す（`Replied`）。
            DeleteRefused(ErrorCode, &'static str),
            /// stop の相手。kill に稼働中、state に n 回まで稼働中・以後は停止済みを返す。
            StopAfterStates(u32),
            /// stop の相手。kill に稼働中、state に SIGKILL を受けるまで稼働中・以後は停止済みを返す。
            StopOnSigkill,
            /// stop の相手。kill に稼働中、state・create に別 ID の状態を返す（応答の食い違い）。
            StateOfOther,
            /// stop の相手。kill に稼働中を返した直後に listener を閉じて socket を消し、bind し直さない。
            GoneAfterKill,
            /// delete に答えた直後に listener を閉じて socket を消し、bind し直さない（登録の解除が届かない）。
            GoneAfterDelete,
            /// state に、同じ ID へ最後に届いた create・start・kill の状態を返す（無いか delete の後は `NOT_FOUND`）。
            Lifecycle,
        }

        struct FakeKeeper {
            stop: Arc<AtomicBool>,
            thread: Option<JoinHandle<Served>>,
        }

        /// 偽の保持役が受けた要求（中継の中身と、登録・登録の解除を、それぞれ受けた順に）。
        #[derive(Debug, Default)]
        struct Served {
            relays: Vec<RuntimeRequest>,
            registry: Vec<Request>,
            /// 登録・解除・Create・Delete を受けた時点で、その ID の [`IdLock`] が握られていたか（受けた順）。
            held: Vec<bool>,
        }

        impl FakeKeeper {
            /// `base` は CLI の [`IdLock`] の置き場の基準（`keeper_base`）。`lock` は保持役のロックで、
            /// 登録の解除を受けたら放す（容量 1 の保持役の終了の代わり）。
            fn start(
                socket: PathBuf,
                marker: PathBuf,
                mode: Mode,
                base: PathBuf,
                lock: Option<KeeperLock>,
            ) -> Self {
                let _ = std::fs::remove_file(&socket);
                let listener = UdsListener::bind(&socket).expect("bind");
                let stop = Arc::new(AtomicBool::new(false));
                let flag = Arc::clone(&stop);
                let thread = std::thread::spawn(move || {
                    serve(listener, &socket, &marker, &base, mode, &flag, lock)
                });
                Self {
                    stop,
                    thread: Some(thread),
                }
            }

            /// 止めて、受けた中継の要求を受けた順に返す。
            fn finish(self) -> Vec<RuntimeRequest> {
                self.finish_all().relays
            }

            /// 止めて、受けた要求をすべて返す。
            fn finish_all(mut self) -> Served {
                self.stop.store(true, Ordering::SeqCst);
                let thread = self.thread.take().expect("thread");
                thread.join().expect("fake keeper")
            }
        }

        impl Drop for FakeKeeper {
            fn drop(&mut self) {
                self.stop.store(true, Ordering::SeqCst);
            }
        }

        /// 1 接続 1 要求で答える。受け付けの待ちを短く刻み、止める印を見て抜ける（有界）。
        fn serve(
            listener: UdsListener,
            socket: &Path,
            marker: &Path,
            base: &Path,
            mode: Mode,
            stop: &AtomicBool,
            mut lock: Option<KeeperLock>,
        ) -> Served {
            let io = RpcTimeout::new(Duration::from_secs(5)).expect("timeout");
            let mut listener = Some(listener);
            let mut statuses = 0u32;
            // status で消えた回数。起動役の印がこの行数に届いたら bind し直す。
            let mut gone = 0;
            let spawned = || std::fs::read_to_string(marker).map_or(0, |s| s.lines().count());
            let mut gone_for_good = false;
            let mut got = Vec::new();
            let mut registry = Vec::new();
            let mut registered = std::collections::HashSet::new();
            let mut held = Vec::new();
            // 同じ ID のロックを待ち 0 で試し、取れなければ（`TIMEOUT`）握られている。
            let probe = |id: &str| matches!(IdLock::acquire(base, id, Duration::ZERO), Err(e) if e.code() == ErrorCode::Timeout);
            while !stop.load(Ordering::SeqCst) {
                let Some(l) = listener.as_ref() else {
                    if !gone_for_good && spawned() >= gone {
                        listener = Some(UdsListener::bind(socket).expect("rebind"));
                    } else {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    continue;
                };
                let accepted = l.accept(
                    Duration::from_millis(50),
                    &mut JsonLinesPeerAuthObserver::new(),
                );
                let Ok(mut s) = accepted else { continue };
                let Ok(frame) = s.read_frame(io) else {
                    continue;
                };
                let reply = match Request::decode(frame.payload()).expect("request") {
                    Request::Status => {
                        statuses += 1;
                        if mode == Mode::GoneAtStatus(statuses) || mode == Mode::GoneAtEveryStatus {
                            gone += 1;
                            listener = None;
                            let _ = std::fs::remove_file(socket);
                        }
                        Response {
                            reason: Reason::Ok,
                            refcount: 0,
                            keeper_pid: std::process::id(),
                        }
                        .encode()
                    }
                    Request::Relay(r) => {
                        match &r.request {
                            RuntimeRequest::Create(CreateBody { id, .. })
                            | RuntimeRequest::Delete(DeleteBody { id, .. }) => {
                                held.push(probe(id.as_str()));
                            }
                            _ => {}
                        }
                        got.push(r.request.clone());
                        if mode == Mode::Hangup {
                            continue;
                        }
                        let gone = match r.request {
                            RuntimeRequest::Kill(_) => mode == Mode::GoneAfterKill,
                            RuntimeRequest::Delete(_) => mode == Mode::GoneAfterDelete,
                            _ => false,
                        };
                        if gone {
                            // 応答を書く前に消す（受け付け済みの接続は残るので、次の接続だけが失敗する）。
                            gone_for_good = true;
                            listener = None;
                            let _ = std::fs::remove_file(socket);
                        }
                        let reply = match (mode, &r.request) {
                            (Mode::CreateRefused { message, .. }, RuntimeRequest::Create(_)) => {
                                Err(TraitError::new(ErrorCode::FailedPrecondition, message))
                            }
                            (Mode::CreateRefused { .. }, RuntimeRequest::Delete(_)) => {
                                Err(TraitError::new(ErrorCode::NotFound, PLUGIN_NOT_FOUND))
                            }
                            (Mode::DeleteRefused(code, message), RuntimeRequest::Delete(_)) => {
                                Err(TraitError::new(code, message))
                            }
                            (Mode::Lifecycle, RuntimeRequest::State(IdBody { id })) => {
                                lifecycle_state(&got, id)
                            }
                            _ => Ok(answer(mode, &got)),
                        };
                        encode_relay_reply(r.id, &reply).expect("encode")
                    }
                    req @ (Request::Register(_) | Request::Unregister(_)) => {
                        if let Request::Register(id) | Request::Unregister(id) = &req {
                            held.push(probe(id.as_str()));
                        }
                        let unanswered = match (mode, &req) {
                            (Mode::RegisterUnanswered { .. }, Request::Register(_)) => true,
                            (Mode::RegisterUnanswered { unregister_too }, _) => unregister_too,
                            _ => false,
                        };
                        if matches!(req, Request::Unregister(_)) && !unanswered {
                            drop(lock.take());
                        }
                        let known = match &req {
                            Request::Register(id) => !registered.insert(id.clone()),
                            Request::Unregister(id) => registered.remove(id),
                            _ => unreachable!(),
                        };
                        let reason = match (mode, &req) {
                            (Mode::RegisterRefused(reason), Request::Register(_)) => reason,
                            (
                                Mode::CreateRefused {
                                    unregister_fails: true,
                                    ..
                                },
                                Request::Unregister(_),
                            ) => Reason::NotRegistered,
                            (_, Request::Unregister(_)) if !known => Reason::NotRegistered,
                            _ => Reason::Ok,
                        };
                        if mode == Mode::GoneAfterRegister && matches!(req, Request::Register(_)) {
                            gone_for_good = true;
                            listener = None;
                            let _ = std::fs::remove_file(socket);
                        }
                        registry.push(req);
                        if unanswered {
                            continue;
                        }
                        Response {
                            reason,
                            refcount: 1,
                            keeper_pid: std::process::id(),
                        }
                        .encode()
                    }
                    Request::State(id) => {
                        let reason = if registered.contains(&id) {
                            Reason::Ok
                        } else {
                            Reason::NotRegistered
                        };
                        registry.push(Request::State(id));
                        Response {
                            reason,
                            refcount: 1,
                            keeper_pid: std::process::id(),
                        }
                        .encode()
                    }
                };
                s.write_frame(&Frame::new(reply).expect("frame"), io)
                    .expect("write");
            }
            Served {
                relays: got,
                registry,
                held,
            }
        }

        /// 受けた最後の要求（`got` の末尾）への応答。既定では start・state に稼働中（pid 42）、kill に停止済み、
        /// create に作成済み（pid なし）を返す（plugin-macos の応答の形）。stop の相手の振る舞いは [`Mode`] のとおり。
        fn answer(mode: Mode, got: &[RuntimeRequest]) -> RuntimeResponse {
            let req = got.last().expect("request");
            let stop_mode = matches!(
                mode,
                Mode::StopAfterStates(_)
                    | Mode::StopOnSigkill
                    | Mode::StateOfOther
                    | Mode::GoneAfterKill
            );
            if let RuntimeRequest::Delete(DeleteBody { id, .. }) = req {
                if mode == Mode::StateOfOther {
                    return RuntimeResponse::Deleted(IdBody { id: rid("other") });
                }
                return RuntimeResponse::Deleted(IdBody { id: id.clone() });
            }
            if let RuntimeRequest::Create(CreateBody { id, .. }) = req {
                let id = if mode == Mode::StateOfOther {
                    rid("other")
                } else {
                    id.clone()
                };
                return RuntimeResponse::Status(StatusBody {
                    id,
                    state: RuntimeState::Created,
                    pid: None,
                    exit_code: None,
                    instance: Some(1),
                });
            }
            let (id, stopped) = match req {
                RuntimeRequest::Start(IdBody { id }) => (id.clone(), false),
                RuntimeRequest::Kill(KillBody { id, .. }) => (id.clone(), !stop_mode),
                RuntimeRequest::State(IdBody { id }) => match mode {
                    Mode::StopAfterStates(n) => {
                        let states = got
                            .iter()
                            .filter(|r| matches!(r, RuntimeRequest::State(_)))
                            .count();
                        (id.clone(), states > usize::try_from(n).expect("n"))
                    }
                    Mode::StopOnSigkill => {
                        let killed = got
                            .iter()
                            .any(|r| matches!(r, RuntimeRequest::Kill(k) if k.signal.get() == 9));
                        (id.clone(), killed)
                    }
                    Mode::StateOfOther => (rid("other"), false),
                    _ => (id.clone(), false),
                },
                other => panic!("unexpected relay {other:?}"),
            };
            let (state, pid, exit_code) = if stopped {
                (RuntimeState::Stopped, None, Some(137))
            } else {
                (RuntimeState::Running, std::num::NonZeroU32::new(42), None)
            };
            RuntimeResponse::Status(StatusBody {
                id,
                state,
                pid,
                exit_code,
                instance: Some(1),
            })
        }

        /// [`Mode::Lifecycle`] の state の応答（`got` の末尾がこの要求）。
        fn lifecycle_state(
            got: &[RuntimeRequest],
            id: &RuntimeId,
        ) -> Result<RuntimeResponse, TraitError> {
            for r in got.iter().rev() {
                let (state, pid, exit_code) = match r {
                    RuntimeRequest::Create(CreateBody { id: i, .. }) if i == id => {
                        (RuntimeState::Created, None, None)
                    }
                    RuntimeRequest::Start(IdBody { id: i }) if i == id => {
                        (RuntimeState::Running, std::num::NonZeroU32::new(42), None)
                    }
                    RuntimeRequest::Kill(KillBody { id: i, .. }) if i == id => {
                        (RuntimeState::Stopped, None, Some(137))
                    }
                    RuntimeRequest::Delete(DeleteBody { id: i, .. }) if i == id => break,
                    _ => continue,
                };
                return Ok(RuntimeResponse::Status(StatusBody {
                    id: id.clone(),
                    state,
                    pid,
                    exit_code,
                    instance: Some(1),
                }));
            }
            Err(TraitError::new(ErrorCode::NotFound, PLUGIN_NOT_FOUND))
        }

        struct Scene {
            dir: TestRoot,
            exe: PathBuf,
            /// `stop` の時間（既定は猶予・SIGKILL の後の待ちとも 30 秒、照会の間隔 10 ミリ秒）。
            stop: StopTiming,
            /// vm 経路の delete が保持役の終了を待つ上限（既定は本番と同じ [`KEEPER_EXIT_WAIT`]）。
            exit_wait: Duration,
            /// [`IdLock`] の待ちの上限（既定は本番と同じ [`ID_LOCK_WAIT`]）。
            id_wait: Duration,
        }

        impl Scene {
            fn new(tag: &str) -> Self {
                use std::os::unix::fs::PermissionsExt as _;
                let dir = test_root_at(PathBuf::from(format!(
                    "/tmp/fkr-{}-{tag}",
                    std::process::id()
                )));
                let exe = dir.join("keeper.sh");
                let script = "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$0.args\"\necho x >> \"$0.spawned\"\nexit 5\n";
                std::fs::write(&exe, script).expect("script");
                std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700))
                    .expect("chmod");
                let stop = StopTiming {
                    grace: Duration::from_secs(30),
                    kill_wait: Duration::from_secs(30),
                    interval: Duration::from_millis(10),
                };
                Self {
                    dir,
                    exe,
                    stop,
                    exit_wait: KEEPER_EXIT_WAIT,
                    id_wait: ID_LOCK_WAIT,
                }
            }

            /// 起動役が最後に受けた引数（1 行 1 引数）。
            fn spawn_args(&self) -> String {
                std::fs::read_to_string(self.dir.join("keeper.sh.args")).expect("args")
            }

            /// `--isolation vm` の create を別スレッドで走らせ、作られた vm 用ディレクトリに偽の保持役を置いて通す
            /// （起動役は終了コード 5 で終わり、CLI は保持役の応答を期限まで待つ）。
            fn vm_create(&self, argv: &[&str], mode: Mode, hold: bool) -> (CliExit, FakeKeeper) {
                let dir = self.vm_dir_path("c1");
                std::thread::scope(|s| {
                    let creating = s.spawn(|| self.run(argv));
                    let deadline = Instant::now() + Duration::from_secs(10);
                    while !self.marker().exists() {
                        assert!(Instant::now() < deadline, "the vm keeper was not spawned");
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    let keeper = self.vm_keeper(&dir, mode, hold);
                    (creating.join().expect("create thread"), keeper)
                })
            }

            /// `id` の vm 用ディレクトリを 0700 で作り、`owner` を ID のファイルに書く（本番は `--isolation vm` の create が作る）。
            fn vm_dir(&self, id: &str, owner: Option<&str>) -> PathBuf {
                use std::os::unix::fs::DirBuilderExt as _;
                let (global, _) = self.global(&[]);
                let locks = keeper_base(&global).expect("keeper base");
                let digest = super::super::super::image_refs::sha256_hex(id.as_bytes());
                let dir = self.dir.join("s").join(VM_DIRS_NAME).join(&digest[..16]);
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .recursive(true)
                    .create(&dir)
                    .expect("vm dir");
                if let Some(owner) = owner {
                    std::fs::write(dir.join(VM_ID_FILE_NAME), owner).expect("id file");
                }
                assert_eq!(vm_dir(&locks, id).expect("vm dir"), Some(dir.clone()));
                dir
            }

            /// vm 用ディレクトリ `dir` の偽の保持役（`hold` なら保持役のロックを持ち、登録の解除で放す）。共有ルートも作る。
            fn vm_keeper(&self, dir: &Path, mode: Mode, hold: bool) -> FakeKeeper {
                let (global, _) = self.global(&[]);
                let locks = keeper_base(&global).expect("keeper base");
                use std::os::unix::fs::DirBuilderExt as _;
                let client = KeeperClient::new(dir).expect("client");
                // 共有ルートは本番の保持役が起動時に作る。
                let _ = std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(client.share_root());
                let runtime = client.socket_path().parent().expect("runtime dir");
                let lock = hold.then(|| KeeperLock::try_acquire(runtime).expect("keeper lock"));
                FakeKeeper::start(
                    client.socket_path().to_path_buf(),
                    self.marker(),
                    mode,
                    locks,
                    lock,
                )
            }

            /// `id` の vm 用ディレクトリの位置（作らない）。
            fn vm_dir_path(&self, id: &str) -> PathBuf {
                let digest = super::super::super::image_refs::sha256_hex(id.as_bytes());
                self.dir.join("s").join(VM_DIRS_NAME).join(&digest[..16])
            }

            /// 起動役が呼ばれた印（試験の実行ファイルが呼ばれるたびに 1 行足す）。
            fn marker(&self) -> PathBuf {
                self.dir.join("keeper.sh.spawned")
            }

            fn global(&self, rest: &[&str]) -> (GlobalArgs, Vec<std::ffi::OsString>) {
                let mut argv = vec!["--root".into(), self.dir.join("s").into_os_string()];
                argv.extend(rest.iter().map(Into::into));
                parse_global(argv).expect("global args")
            }

            /// op ログの書き出し先（[`Scene::run`] が毎回渡す）。
            fn op_log(&self) -> PathBuf {
                self.dir.join("ops.jsonl")
            }

            /// [`Scene::run_out`] の終了コードだけを返す。
            fn run(&self, argv: &[&str]) -> CliExit {
                self.run_out(argv).0
            }

            /// `create` / `start` / `stop` / `kill` / `state` / `delete` の引数を解析し、本番の手順で中継する
            /// （終了コードの写し方は本番の入口と同じ）。stdout に書いた内容も返す。
            fn run_out(&self, argv: &[&str]) -> (CliExit, String) {
                let mut out = Vec::new();
                let (global, rest) = self.global(argv);
                let (cmd, args) = rest.split_first().expect("command");
                let args = args.to_vec();
                let exe = || Ok(self.exe.clone());
                let backend = |_: &GlobalArgs| Ok(());
                let none = |_| Ok(());
                let log = self.op_log();
                let log = Some(log.as_os_str());
                let w = self.id_wait;
                let exit = match cmd.to_str() {
                    Some("start") => {
                        let a = parse_start(args).expect("start args");
                        let build = || start_request(&a);
                        let r =
                            run_with(&global, "start", build, single(none), backend, exe, log, w);
                        lifecycle_exit(LifecycleOp::Start, r)
                    }
                    Some("stop") => {
                        let a = parse_stop(args).expect("stop args");
                        let build = || stop_request(&a);
                        let body = |k: &Keeper, rec: &OpRecorder, (id, signal, _)| {
                            stop_relayed(k, rec, (id, signal), self.stop)
                        };
                        let r = run_with(&global, "stop", build, body, backend, exe, log, w);
                        lifecycle_exit(LifecycleOp::Stop, r)
                    }
                    Some("kill") => {
                        let a = parse_kill(args).expect("kill args");
                        let build = || kill_request(&a);
                        let r =
                            run_with(&global, "kill", build, single(none), backend, exe, log, w);
                        lifecycle_exit(LifecycleOp::Kill, r)
                    }
                    Some("state") => {
                        let a = parse_state(args).expect("state args");
                        let build = || state_request(&a);
                        let body = |k: &Keeper, rec: &OpRecorder, req| {
                            state_relayed(k, rec, req, &mut out)
                        };
                        let r = run_with(&global, "state", build, body, backend, exe, log, w);
                        state_exit(r)
                    }
                    Some("delete") => {
                        let a = parse_delete(args).expect("delete args");
                        let build = || delete_request(&a);
                        let body = |k: &Keeper, rec: &OpRecorder, req| {
                            delete_with(k, rec, req, self.exit_wait)
                        };
                        let r = run_with(&global, "delete", build, body, backend, exe, log, w);
                        lifecycle_exit(LifecycleOp::Delete, r)
                    }
                    Some("create") => {
                        let a = parse_create(args).expect("create args");
                        let build = || create_plan(&global, &a);
                        let body = |k: &Keeper, rec: &OpRecorder, plan| {
                            create_with(k, rec, plan, self.exit_wait)
                        };
                        let r = run_with(&global, "create", build, body, backend, exe, log, w);
                        lifecycle_exit(LifecycleOp::Create, r)
                    }
                    other => panic!("unexpected command {other:?}"),
                };
                (exit, String::from_utf8(out).expect("utf-8"))
            }

            /// op ログの `op_stats` の行を `"<op>",success,failure,count` の形で並べる（時間の値は落とす）。
            fn ops(&self) -> Vec<String> {
                let log = std::fs::read_to_string(self.op_log()).expect("op log");
                log.lines()
                    .filter_map(|l| l.strip_prefix("{\"event\":\"op_stats\",\"op\":"))
                    .filter_map(|l| l.split_once(",\"min_us\":").map(|(head, _)| head))
                    .map(|l| {
                        l.replace("\"success\":", "")
                            .replace("\"failure\":", "")
                            .replace("\"count\":", "")
                    })
                    .collect()
            }

            fn keeper(&self, mode: Mode) -> FakeKeeper {
                let (global, _) = self.global(&[]);
                let base = keeper_base(&global).expect("keeper base");
                let client = KeeperClient::new(&base).expect("client");
                FakeKeeper::start(
                    client.socket_path().to_path_buf(),
                    self.marker(),
                    mode,
                    base,
                    None,
                )
            }

            /// 保持役の共有ルート（本番は保持役が起動時に 0700 で作る。偽の保持役は作らないので試験が作る）。
            fn share(&self) -> PathBuf {
                use std::os::unix::fs::DirBuilderExt as _;
                let (global, _) = self.global(&[]);
                let base = keeper_base(&global).expect("keeper base");
                let share = KeeperClient::new(&base)
                    .expect("client")
                    .share_root()
                    .to_path_buf();
                if !share.exists() {
                    std::fs::DirBuilder::new()
                        .mode(0o700)
                        .create(&share)
                        .expect("share");
                }
                share
            }

            /// `<dir>/b` に bundle を作る（config.json は `config`、rootfs は空のディレクトリ）。
            fn bundle(&self, config: &str) -> PathBuf {
                let b = self.dir.join("b");
                std::fs::create_dir_all(b.join("rootfs")).expect("rootfs");
                std::fs::write(b.join("config.json"), config).expect("config");
                b
            }
        }

        const CONFIG: &str = r#"{"ociVersion":"1.2.0","root":{"path":"rootfs","readonly":true},"process":{"user":{"uid":0,"gid":0},"args":["/bin/true"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"}]}}"#;

        fn kill_body(signal: u8) -> RuntimeRequest {
            RuntimeRequest::Kill(KillBody {
                id: rid("c1"),
                signal: RuntimeSignal::new(signal).expect("sig"),
                target: RuntimeKillTarget::Init,
                stop_intent: false,
            })
        }

        /// stop が送る停止の意図つきの kill。
        fn stop_kill(signal: u8) -> RuntimeRequest {
            RuntimeRequest::Kill(KillBody {
                id: rid("c1"),
                signal: RuntimeSignal::new(signal).expect("sig"),
                target: RuntimeKillTarget::Init,
                stop_intent: true,
            })
        }

        fn state_of(id: &str) -> RuntimeRequest {
            RuntimeRequest::State(IdBody { id: rid(id) })
        }

        /// 猶予の内に止まれば SIGKILL を送らず成功する。指定のシグナルを停止の意図つきで送り、state を止まるまで
        /// 照会する。op ログは中継の試行ごとの結果と `vm_keeper_stop.stopped_in_grace` を残す（MAC-4・CLI-1）。
        #[test]
        fn mac4_cli1_2281_stop_within_grace() {
            let scene = Scene::new("stopok");
            let keeper = scene.keeper(Mode::StopAfterStates(2));
            let exit = scene.run(&["stop", "c1", "--signal", "INT"]);
            assert!(matches!(exit, CliExit::Success), "{exit:?}");
            let state = state_of("c1");
            assert_eq!(
                keeper.finish(),
                [stop_kill(2), state_of("c1"), state_of("c1"), state]
            );
            assert_eq!(
                scene.ops(),
                [
                    "\"stop\",1,0,1",
                    "\"vm_keeper_ensure\",1,0,1",
                    "\"vm_keeper_relay.kill.ok\",1,0,1",
                    "\"vm_keeper_relay.state.ok\",3,0,3",
                    "\"vm_keeper_stop.stopped_in_grace\",1,0,1",
                ]
            );
        }

        /// 猶予を過ぎたら停止の意図つきの SIGKILL を送り、止まるのを確かめて成功する（猶予 0 で時間に頼らない）。
        #[test]
        fn mac4_cli1_2281_stop_escalates_to_sigkill() {
            let mut scene = Scene::new("stopkill");
            scene.stop.grace = Duration::ZERO;
            let keeper = scene.keeper(Mode::StopOnSigkill);
            let exit = scene.run(&["stop", "c1"]);
            assert!(matches!(exit, CliExit::Success), "{exit:?}");
            assert_eq!(
                keeper.finish(),
                [stop_kill(15), state_of("c1"), stop_kill(9), state_of("c1")]
            );
            assert_eq!(
                scene.ops(),
                [
                    "\"stop\",1,0,1",
                    "\"vm_keeper_ensure\",1,0,1",
                    "\"vm_keeper_relay.kill.ok\",2,0,2",
                    "\"vm_keeper_relay.state.ok\",2,0,2",
                    "\"vm_keeper_stop.stopped_after_kill\",1,0,1",
                ]
            );
        }

        /// SIGKILL の後も止まらなければ成功にせず `TIMEOUT` で失敗する（待ち 0 で時間に頼らない）。
        #[test]
        fn mac4_cli1_2281_stop_timeout_after_sigkill_fails() {
            let mut scene = Scene::new("stopto");
            scene.stop.grace = Duration::ZERO;
            scene.stop.kill_wait = Duration::ZERO;
            let keeper = scene.keeper(Mode::StopAfterStates(u32::MAX));
            let exit = scene.run(&["stop", "c1"]);
            assert_eq!(
                keeper.finish(),
                [stop_kill(15), state_of("c1"), stop_kill(9), state_of("c1")]
            );
            let CliExit::Runtime(e) = exit else {
                panic!("a container that did not stop must fail: {exit:?}");
            };
            assert_eq!(
                (e.op(), e.code(), e.message()),
                (LifecycleOp::Stop, ErrorCode::Timeout, STOP_TIMED_OUT)
            );
            assert_eq!(
                scene.ops(),
                [
                    "\"stop\",0,1,1",
                    "\"vm_keeper_ensure\",1,0,1",
                    "\"vm_keeper_relay.kill.ok\",2,0,2",
                    "\"vm_keeper_relay.state.ok\",2,0,2",
                    "\"vm_keeper_stop.timed_out\",0,1,1",
                ]
            );
        }

        /// 照会の応答が別 ID なら、止まったと読まず SIGKILL も送らずに `INTERNAL` で失敗する。
        #[test]
        fn mac4_cli1_2281_stop_mismatched_state_fails() {
            let scene = Scene::new("stopmis");
            let keeper = scene.keeper(Mode::StateOfOther);
            let exit = scene.run(&["stop", "c1"]);
            assert_eq!(keeper.finish(), [stop_kill(15), state_of("c1")]);
            let CliExit::Runtime(e) = exit else {
                panic!("a mismatched reply must fail: {exit:?}");
            };
            assert_eq!((e.op(), e.code()), (LifecycleOp::Stop, ErrorCode::Internal));
            assert_eq!(
                scene.ops(),
                [
                    "\"stop\",0,1,1",
                    "\"vm_keeper_ensure\",1,0,1",
                    "\"vm_keeper_relay.kill.ok\",1,0,1",
                    "\"vm_keeper_relay.state.mismatch\",0,1,1",
                    "\"vm_keeper_stop.failed\",0,1,1",
                ]
            );
        }

        /// 照会の途中で保持役が居なくなれば起動し直さず（起動役を呼ばない）、止まったと確かめられないので
        /// `UNAVAILABLE` で失敗する。照会は `NotSent` の 1 回のやり直しまで。
        #[test]
        fn mac4_cli1_2281_stop_keeper_gone_midway_fails() {
            let scene = Scene::new("stopgone");
            let keeper = scene.keeper(Mode::GoneAfterKill);
            let exit = scene.run(&["stop", "c1"]);
            assert_eq!(keeper.finish(), [stop_kill(15)]);
            assert!(!scene.marker().exists(), "the keeper must not be spawned");
            let CliExit::Runtime(e) = exit else {
                panic!("a stop that lost the keeper must fail: {exit:?}");
            };
            assert_eq!(
                (e.op(), e.code()),
                (LifecycleOp::Stop, ErrorCode::Unavailable)
            );
            assert_eq!(
                scene.ops(),
                [
                    "\"stop\",0,1,1",
                    "\"vm_keeper_ensure\",1,0,1",
                    "\"vm_keeper_relay.kill.ok\",1,0,1",
                    "\"vm_keeper_relay.state.not_sent\",0,2,2",
                    "\"vm_keeper_stop.failed\",0,1,1",
                ]
            );
        }

        /// start と kill が 1 回ずつ保持役へ届き、成功（出力なし・終了コード 0）で終わる。起動役は呼ばない
        /// （実行ファイルを置かないので、呼べば起動が同期で失敗して成功にならない）。
        #[test]
        fn mac4_cli1_2281_start_and_kill_reach_the_keeper() {
            let mut scene = Scene::new("ok");
            scene.exe = scene.dir.join("absent");
            let keeper = scene.keeper(Mode::Answer);
            assert!(matches!(scene.run(&["start", "c1"]), CliExit::Success));
            assert!(matches!(
                scene.run(&["kill", "c1", "KILL"]),
                CliExit::Success
            ));
            assert_eq!(keeper.finish(), [start("c1"), kill_body(9)]);
        }

        /// 所属の登録が無い ID の state は中継も起動もせず `NOT_FOUND`（MAC-4・CLI-1）。
        #[test]
        fn mac4_cli1_2281_state_unregistered_is_not_found() {
            let mut scene = Scene::new("stunreg");
            scene.exe = scene.dir.join("absent");
            let keeper = scene.keeper(Mode::Answer);
            let (exit, out) = scene.run_out(&["state", "c1"]);
            let served = keeper.finish_all();
            assert!(served.relays.is_empty(), "{:?}", served.relays);
            assert_eq!(served.registry, [Request::State(cid("c1"))]);
            assert!(!scene.marker().exists(), "state must not spawn the keeper");
            assert_eq!(out, "");
            let CliExit::Error(e) = exit else {
                panic!("an unregistered id must fail: {exit:?}");
            };
            assert_eq!(
                (e.code(), e.message()),
                (ErrorCode::NotFound, "container not found")
            );
            assert_eq!(
                scene.ops(),
                ["\"state\",0,1,1", "\"vm_keeper_membership\",0,1,1"]
            );
        }

        /// 保持役が居なければ起動せず（起動役を呼ばない）`UNAVAILABLE`（MAC-4・CLI-1）。
        #[test]
        fn mac4_cli1_2281_state_without_keeper_is_unavailable() {
            let scene = Scene::new("stnokp");
            let (exit, out) = scene.run_out(&["state", "c1"]);
            assert!(!scene.marker().exists(), "state must not spawn the keeper");
            assert_eq!(out, "");
            let CliExit::Error(e) = exit else {
                panic!("state without the keeper must fail: {exit:?}");
            };
            assert_eq!(
                (e.code(), e.message()),
                (ErrorCode::Unavailable, "unavailable")
            );
        }

        /// create→start→stop→delete の各段の後の state が OCI state の 1 行（created・running・stopped）を出し、
        /// delete の後と大文字小文字だけ違う ID は `NOT_FOUND`（MAC-4・CLI-1）。pid は出さない（ゲスト内の値）。
        #[test]
        fn mac4_cli1_2281_lifecycle_states_through_delete() {
            let scene = Scene::new("stlife");
            let share = scene.share();
            let b = scene.bundle(CONFIG);
            let keeper = scene.keeper(Mode::Lifecycle);
            let placed = share.join("c1");
            let line = |status: &str| {
                format!(
                    "{{\"ociVersion\":\"1.3.0\",\"id\":\"c1\",\"status\":\"{status}\",\"bundle\":\"{}\",\"annotations\":{{}}}}\n",
                    placed.display()
                )
            };
            let ok = |argv: &[&str]| {
                let exit = scene.run(argv);
                assert!(matches!(exit, CliExit::Success), "{argv:?}: {exit:?}");
            };
            let state_ok = |want: &str| {
                let (exit, out) = scene.run_out(&["state", "c1"]);
                assert!(matches!(exit, CliExit::Success), "{exit:?}");
                assert_eq!(out, line(want));
            };
            let not_found = |id: &str| {
                let (exit, out) = scene.run_out(&["state", id]);
                assert_eq!(out, "");
                let CliExit::Error(e) = exit else {
                    panic!("{id} must not be found: {exit:?}");
                };
                assert_eq!(
                    (e.code(), e.message()),
                    (ErrorCode::NotFound, "container not found")
                );
            };
            ok(&["create", "--bundle", b.to_str().expect("utf-8"), "c1"]);
            state_ok("created");
            ok(&["start", "c1"]);
            state_ok("running");
            not_found("C1");
            ok(&["stop", "c1"]);
            state_ok("stopped");
            ok(&["delete", "c1"]);
            not_found("c1");
            let served = keeper.finish_all();
            assert_eq!(
                served.relays,
                [
                    create_body(&placed),
                    state_of("c1"),
                    start("c1"),
                    state_of("c1"),
                    stop_kill(15),
                    state_of("c1"),
                    delete_body(false),
                ]
            );
            assert_eq!(
                served.registry,
                [
                    Request::Register(cid("c1")),
                    Request::State(cid("c1")),
                    Request::State(cid("c1")),
                    Request::State(cid("C1")),
                    Request::State(cid("c1")),
                    Request::Unregister(cid("c1")),
                    Request::State(cid("c1")),
                ]
            );
        }

        /// state の中継の応答が無い（`Unknown`）ときは再送せず、固定文言で失敗する。
        #[test]
        fn mac4_cli1_2281_state_unknown_is_not_resent() {
            let scene = Scene::new("stunk");
            let keeper = scene.keeper(Mode::Hangup);
            let (global, _) = scene.global(&[]);
            let base = keeper_base(&global).expect("keeper base");
            let client = KeeperClient::new(&base).expect("client");
            client.register(&cid("c1")).expect("register");
            let exit = scene.run(&["state", "c1"]);
            assert_eq!(
                keeper.finish(),
                [RuntimeRequest::State(IdBody { id: rid("c1") })]
            );
            let CliExit::Error(e) = exit else {
                panic!("unknown relay must fail: {exit:?}");
            };
            assert_eq!(
                (e.code(), e.message()),
                (ErrorCode::Unavailable, "unavailable")
            );
        }

        /// 中継が `NotSent` なら起動の確認（起動役の呼び出しを含む）からやり直し、要求は 1 回だけ届く。
        #[test]
        fn mac4_cli1_2281_not_sent_retries_through_spawn() {
            let scene = Scene::new("retry");
            let keeper = scene.keeper(Mode::GoneAtStatus(1));
            assert!(matches!(scene.run(&["kill", "c1"]), CliExit::Success));
            assert_eq!(keeper.finish(), [kill_body(15)]);
            let spawned = std::fs::read_to_string(scene.marker()).expect("marker");
            assert_eq!(spawned, "x\n", "the keeper must be spawned once");
        }

        /// 起動の確認の後に socket が 2 試行とも消えたら、start・kill・delete は `UNAVAILABLE`（コンテナの
        /// `NOT_FOUND`〔終了コード 3〕と読ませない）。delete は bundle も登録も残す（MAC-4・CLI-1・#5415）。
        #[test]
        fn mac4_cli1_5415_socket_gone_after_ensure_is_unavailable() {
            for (argv, op, kind) in [
                (&["start", "c1"][..], LifecycleOp::Start, "start"),
                (&["kill", "c1"], LifecycleOp::Kill, "kill"),
                (&["delete", "c1"], LifecycleOp::Delete, "delete"),
            ] {
                let scene = Scene::new(&format!("gone{kind}"));
                let placed = scene.share().join("c1");
                std::fs::create_dir(&placed).expect("placed");
                let keeper = scene.keeper(Mode::GoneAtEveryStatus);
                let exit = scene.run(argv);
                let served = keeper.finish_all();
                assert!(served.relays.is_empty(), "{kind}: {:?}", served.relays);
                assert!(served.registry.is_empty(), "{kind}: {:?}", served.registry);
                assert!(placed.exists(), "{kind}");
                let CliExit::Runtime(e) = exit else {
                    panic!("{kind} without the socket must fail: {exit:?}");
                };
                assert_eq!(
                    (e.op(), e.code(), e.message()),
                    (op, ErrorCode::Unavailable, KEEPER_NOT_RUNNING)
                );
                let ops = scene.ops();
                for want in [
                    "\"vm_keeper_ensure\",2,0,2".to_owned(),
                    format!("\"vm_keeper_relay.{kind}.not_sent\",0,2,2"),
                ] {
                    assert!(ops.contains(&want), "{kind}: {ops:?}");
                }
            }
        }

        /// 起動の確認の `NOT_FOUND`（起動した保持役が終了コード 3 で終わった）は読み替えず、文言ごとそのまま返す。
        /// 1 試行目の中継が socket の消失で `NotSent` になった後の、2 試行目の起動の確認でも同じ（#5415）。
        #[test]
        fn mac4_cli1_5415_ensure_not_found_is_kept() {
            for (tag, mode, attempts) in [
                ("ens1", None, "\"vm_keeper_ensure\",0,1,1"),
                (
                    "ens2",
                    Some(Mode::GoneAtStatus(1)),
                    "\"vm_keeper_ensure\",1,1,2",
                ),
            ] {
                let scene = Scene::new(tag);
                // 印を残さないので、偽の保持役は bind し直さない。
                std::fs::write(&scene.exe, "#!/bin/sh\nexit 3\n").expect("script");
                let keeper = mode.map(|m| scene.keeper(m));
                let exit = scene.run(&["start", "c1"]);
                if let Some(k) = keeper {
                    assert!(k.finish().is_empty(), "{tag}");
                }
                let CliExit::Runtime(e) = exit else {
                    panic!("{tag}: a keeper that cannot start must fail: {exit:?}");
                };
                assert_eq!(
                    (e.code(), e.message()),
                    (
                        ErrorCode::NotFound,
                        "the vm keeper exited before becoming ready (exit=3)"
                    ),
                    "{tag}"
                );
                let ops = scene.ops();
                assert!(ops.iter().any(|o| o == attempts), "{tag}: {ops:?}");
            }
        }

        /// 置いた位置の bundle を指す `c1` の create の要求（annotations は空）。
        fn create_body(bundle: &Path) -> RuntimeRequest {
            RuntimeRequest::Create(CreateBody {
                id: rid("c1"),
                bundle: RuntimeBundle::new(bundle.to_str().expect("utf-8")).expect("bundle"),
                annotations: RuntimeAnnotations::default(),
                instance: None,
            })
        }

        fn mode_of(path: &Path) -> u32 {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::symlink_metadata(path)
                .expect("lstat")
                .permissions()
                .mode()
                & 0o7777
        }

        /// 所属を登録してから bundle を共有ルートへ置き、置いた位置で create を中継して成功する（MAC-4・CLI-1）。
        /// 置いた物は config.json が同じバイト列（0644）、rootfs の通常ファイルは中身と権限（setuid は落とす）、
        /// symlink は辿らず同じ先で写る。
        /// 起動の確認は登録の前の 1 回だけ（中継は起動しない）。
        #[test]
        fn mac4_cli1_2281_create_registers_places_and_relays() {
            use std::os::unix::fs::PermissionsExt as _;
            let scene = Scene::new("create");
            let share = scene.share();
            let b = scene.bundle(CONFIG);
            std::fs::create_dir(b.join("rootfs/bin")).expect("bin");
            std::fs::write(b.join("rootfs/bin/tool"), "tool").expect("tool");
            std::fs::set_permissions(
                b.join("rootfs/bin/tool"),
                std::fs::Permissions::from_mode(0o4755),
            )
            .expect("chmod");
            std::os::unix::fs::symlink("/etc/passwd", b.join("rootfs/link")).expect("symlink");
            let keeper = scene.keeper(Mode::Answer);
            let b_arg = b.to_str().expect("utf-8");
            let exit = scene.run(&["create", "--bundle", b_arg, "c1"]);
            assert!(matches!(exit, CliExit::Success), "{exit:?}");
            let placed = share.join("c1");
            let served = keeper.finish_all();
            assert_eq!(served.relays, [create_body(&placed)]);
            assert_eq!(served.registry, [Request::Register(cid("c1"))]);
            let config = std::fs::read(placed.join("config.json")).expect("config");
            assert_eq!(config, CONFIG.as_bytes());
            let tool = placed.join("rootfs/bin/tool");
            assert_eq!(std::fs::read_to_string(&tool).expect("tool"), "tool");
            assert_eq!(
                [placed.as_path(), &placed.join("config.json"), &tool].map(mode_of),
                [0o755, 0o644, 0o755]
            );
            assert_eq!(
                std::fs::read_link(placed.join("rootfs/link")).expect("link"),
                Path::new("/etc/passwd")
            );
            assert_eq!(
                scene.ops(),
                [
                    "\"create\",1,0,1",
                    "\"vm_keeper_bundle_copy\",1,0,1",
                    "\"vm_keeper_bundle_copy.le_1mib\",1,0,1",
                    "\"vm_keeper_ensure\",1,0,1",
                    "\"vm_keeper_register\",1,0,1",
                    "\"vm_keeper_relay.create.ok\",1,0,1",
                ]
            );
        }

        /// 登録が衝突したら（別の create が同じ ID を持つ）、置かず・中継せず・登録も外さずに `ALREADY_EXISTS`。
        #[test]
        fn mac4_cli1_2281_create_register_conflict_touches_nothing() {
            let scene = Scene::new("crtaken");
            let share = scene.share();
            let b = scene.bundle(CONFIG);
            let keeper = scene.keeper(Mode::RegisterRefused(Reason::AlreadyRegistered));
            let exit = scene.run(&["create", "--bundle", b.to_str().expect("utf-8"), "c1"]);
            let served = keeper.finish_all();
            assert!(served.relays.is_empty(), "{:?}", served.relays);
            assert_eq!(served.registry, [Request::Register(cid("c1"))]);
            assert!(!share.join("c1").exists());
            let CliExit::Runtime(e) = exit else {
                panic!("a taken id must fail: {exit:?}");
            };
            assert_eq!(
                (e.op(), e.code()),
                (LifecycleOp::Create, ErrorCode::AlreadyExists)
            );
        }

        /// 起動の確認の後に socket が消えて create の登録が接続できなければ、`UNAVAILABLE`（コンテナの `NOT_FOUND`
        /// 〔終了コード 3〕と読ませない）で、bundle も登録も残さない（MAC-4・CLI-1・#5636）。
        #[test]
        fn mac4_cli1_5636_create_register_socket_gone_is_unavailable() {
            let scene = Scene::new("crgone");
            let share = scene.share();
            let b = scene.bundle(CONFIG);
            let keeper = scene.keeper(Mode::GoneAtEveryStatus);
            let exit = scene.run(&["create", "--bundle", b.to_str().expect("utf-8"), "c1"]);
            let served = keeper.finish_all();
            assert!(served.relays.is_empty(), "{:?}", served.relays);
            assert!(served.registry.is_empty(), "{:?}", served.registry);
            assert!(!share.join("c1").exists(), "no bundle is placed");
            let CliExit::Runtime(e) = exit else {
                panic!("create without the socket must fail: {exit:?}");
            };
            assert_eq!(
                (e.op(), e.code(), e.message()),
                (
                    LifecycleOp::Create,
                    ErrorCode::Unavailable,
                    KEEPER_NOT_RUNNING
                )
            );
            assert_eq!(
                scene.ops(),
                [
                    "\"create\",0,1,1",
                    "\"vm_keeper_ensure\",1,0,1",
                    "\"vm_keeper_register\",0,1,1",
                ]
            );
        }

        /// create の `NOT_FOUND` のうち、起動の確認の失敗（起動した保持役が終了コード 3 で終わった）と、登録への
        /// 保持役の答えは読み替えず、文言ごとそのまま返す（#5636）。
        #[test]
        fn mac4_cli1_5636_create_other_not_found_is_kept() {
            let refused = Mode::RegisterRefused(Reason::NotRegistered);
            for (tag, mode, message) in [
                (
                    "crens",
                    None,
                    "the vm keeper exited before becoming ready (exit=3)",
                ),
                ("crans", Some(refused), "vm keeper container not registered"),
            ] {
                let scene = Scene::new(tag);
                std::fs::write(&scene.exe, "#!/bin/sh\nexit 3\n").expect("script");
                let share = scene.share();
                let b = scene.bundle(CONFIG);
                let keeper = mode.map(|m| scene.keeper(m));
                let exit = scene.run(&["create", "--bundle", b.to_str().expect("utf-8"), "c1"]);
                if let Some(k) = keeper {
                    assert_eq!(k.finish_all().registry, [Request::Register(cid("c1"))]);
                }
                assert!(!share.join("c1").exists(), "{tag}");
                let CliExit::Runtime(e) = exit else {
                    panic!("{tag}: create must fail: {exit:?}");
                };
                assert_eq!((e.code(), e.message()), (ErrorCode::NotFound, message));
            }
        }

        /// 共有ルートに大文字小文字だけ違う置き場（`web`）があれば、`Web` の create は登録の前に `ALREADY_EXISTS`
        /// で止まり、`web` に触れない（IO-5・MAC-4）。
        #[test]
        fn io5_mac4_5412_create_case_variant_is_refused_before_register() {
            let scene = Scene::new("crcase");
            let share = scene.share();
            std::fs::create_dir(share.join("web")).expect("web");
            std::fs::write(share.join("web/keep"), "x").expect("keep");
            let b = scene.bundle(CONFIG);
            let keeper = scene.keeper(Mode::Answer);
            let exit = scene.run(&["create", "--bundle", b.to_str().expect("utf-8"), "Web"]);
            let served = keeper.finish_all();
            assert!(served.relays.is_empty(), "{:?}", served.relays);
            assert!(served.registry.is_empty(), "{:?}", served.registry);
            assert!(share.join("web/keep").exists(), "web is kept");
            let CliExit::Runtime(e) = exit else {
                panic!("a case variant must fail: {exit:?}");
            };
            assert_eq!(e.code(), ErrorCode::AlreadyExists);
        }

        /// 置き先が既にあれば、それを消さずに登録だけ外して `ALREADY_EXISTS`（中継しない）。
        #[test]
        fn mac4_cli1_2281_create_existing_place_is_kept() {
            let scene = Scene::new("crplace");
            let share = scene.share();
            std::fs::create_dir(share.join("c1")).expect("stale");
            std::fs::write(share.join("c1/keep"), "x").expect("keep");
            let b = scene.bundle(CONFIG);
            let keeper = scene.keeper(Mode::Answer);
            let exit = scene.run(&["create", "--bundle", b.to_str().expect("utf-8"), "c1"]);
            let served = keeper.finish_all();
            assert!(served.relays.is_empty(), "{:?}", served.relays);
            assert_eq!(
                served.registry,
                [Request::Register(cid("c1")), Request::Unregister(cid("c1"))]
            );
            assert!(
                share.join("c1/keep").exists(),
                "the existing place must be kept"
            );
            let CliExit::Runtime(e) = exit else {
                panic!("an existing place must fail: {exit:?}");
            };
            assert_eq!(e.code(), ErrorCode::AlreadyExists);
        }

        /// plugin が create を失敗で答えたら（`Replied`）、launch の前か後かを区別できないので bundle も登録も残し、
        /// 残したことを記録と文言で示す（codex P1・MAC-4・REPAIR-4）。
        #[test]
        fn mac4_cli1_2281_create_plugin_refusal_keeps_bundle_and_registration() {
            let scene = Scene::new("crref");
            let share = scene.share();
            let b = scene.bundle(CONFIG);
            let keeper = scene.keeper(Mode::CreateRefused {
                message: "plugin backend call failed with FAILED_PRECONDITION",
                unregister_fails: false,
            });
            let exit = scene.run(&["create", "--bundle", b.to_str().expect("utf-8"), "c1"]);
            let served = keeper.finish_all();
            assert_eq!(served.relays.len(), 1, "{:?}", served.relays);
            assert_eq!(served.registry, [Request::Register(cid("c1"))]);
            assert!(share.join("c1/config.json").exists(), "the bundle is kept");
            let CliExit::Runtime(e) = exit else {
                panic!("a refused create must fail: {exit:?}");
            };
            assert_eq!(
                (e.code(), e.message()),
                (
                    ErrorCode::FailedPrecondition,
                    "plugin backend call failed with FAILED_PRECONDITION; \
                     the bundle and the registration were kept for delete"
                )
            );
            assert_eq!(
                scene.ops(),
                [
                    "\"create\",0,1,1",
                    "\"vm_keeper_bundle_copy\",1,0,1",
                    "\"vm_keeper_bundle_copy.le_1mib\",1,0,1",
                    "\"vm_keeper_create_cleanup.kept.replied\",0,1,1",
                    "\"vm_keeper_ensure\",1,0,1",
                    "\"vm_keeper_register\",1,0,1",
                    "\"vm_keeper_relay.create.replied\",0,1,1",
                ]
            );
        }

        /// 保持役が plugin へ渡さずに断ったら（`NOT_RELAYED` の文言）、作られていないので bundle を消してから
        /// 登録を外し、保持役の失敗を返す（MAC-4）。
        #[test]
        fn mac4_cli1_2281_create_keeper_refusal_cleans_up() {
            for (i, message) in NOT_RELAYED.into_iter().enumerate() {
                let scene = Scene::new(&format!("crkr{i}"));
                let share = scene.share();
                let b = scene.bundle(CONFIG);
                let keeper = scene.keeper(Mode::CreateRefused {
                    message,
                    unregister_fails: false,
                });
                let exit = scene.run(&["create", "--bundle", b.to_str().expect("utf-8"), "c1"]);
                let served = keeper.finish_all();
                assert_eq!(served.relays.len(), 1, "{message}");
                assert_eq!(
                    served.registry,
                    [Request::Register(cid("c1")), Request::Unregister(cid("c1"))],
                    "{message}"
                );
                assert!(!share.join("c1").exists(), "{message}");
                let CliExit::Runtime(e) = exit else {
                    panic!("a refused create must fail: {exit:?}");
                };
                assert_eq!(
                    (e.code(), e.message()),
                    (ErrorCode::FailedPrecondition, message)
                );
                assert_eq!(
                    scene.ops(),
                    [
                        "\"create\",0,1,1",
                        "\"vm_keeper_bundle_copy\",1,0,1",
                        "\"vm_keeper_bundle_copy.le_1mib\",1,0,1",
                        "\"vm_keeper_create_cleanup.remove\",1,0,1",
                        "\"vm_keeper_create_cleanup.unregister\",1,0,1",
                        "\"vm_keeper_ensure\",1,0,1",
                        "\"vm_keeper_register\",1,0,1",
                        "\"vm_keeper_relay.create.replied\",0,1,1",
                    ],
                    "{message}"
                );
            }
        }

        /// 片付けで登録を外せなければ（別の CLI が起こした新しい保持役に登録が無い）、段ごとの記録に失敗が残り、
        /// 元の code のまま残したものを文言で知らせる。
        #[test]
        fn mac4_cli1_2281_create_cleanup_failure_is_reported() {
            let scene = Scene::new("crclf");
            let share = scene.share();
            let b = scene.bundle(CONFIG);
            let keeper = scene.keeper(Mode::CreateRefused {
                message: MSG_CREATE_NOT_REGISTERED,
                unregister_fails: true,
            });
            let exit = scene.run(&["create", "--bundle", b.to_str().expect("utf-8"), "c1"]);
            let served = keeper.finish_all();
            assert_eq!(
                served.registry,
                [Request::Register(cid("c1")), Request::Unregister(cid("c1"))]
            );
            assert!(!share.join("c1").exists(), "the bundle is still removed");
            let CliExit::Runtime(e) = exit else {
                panic!("a refused create must fail: {exit:?}");
            };
            assert_eq!(
                (e.code(), e.message()),
                (
                    ErrorCode::FailedPrecondition,
                    &*format!(
                        "the container is not registered with this vm keeper; \
                         {CLEANUP_LEFT_REGISTRATION}"
                    )
                )
            );
            assert_eq!(
                scene.ops(),
                [
                    "\"create\",0,1,1",
                    "\"vm_keeper_bundle_copy\",1,0,1",
                    "\"vm_keeper_bundle_copy.le_1mib\",1,0,1",
                    "\"vm_keeper_create_cleanup.remove\",1,0,1",
                    "\"vm_keeper_create_cleanup.unregister\",0,1,1",
                    "\"vm_keeper_ensure\",1,0,1",
                    "\"vm_keeper_register\",1,0,1",
                    "\"vm_keeper_relay.create.replied\",0,1,1",
                ]
            );
        }

        /// 中継の結果が分からない（`Unknown`）か応答が合わないなら、作られたかもしれないので bundle も登録も残す。
        #[test]
        fn mac4_cli1_2281_create_unsure_keeps_bundle_and_registration() {
            for (tag, mode, code) in [
                ("crunk", Mode::Hangup, ErrorCode::Unavailable),
                ("crmis", Mode::StateOfOther, ErrorCode::Internal),
            ] {
                let scene = Scene::new(tag);
                let share = scene.share();
                let b = scene.bundle(CONFIG);
                let keeper = scene.keeper(mode);
                let exit = scene.run(&["create", "--bundle", b.to_str().expect("utf-8"), "c1"]);
                let served = keeper.finish_all();
                assert_eq!(served.relays.len(), 1, "{mode:?}");
                assert_eq!(served.registry, [Request::Register(cid("c1"))], "{mode:?}");
                assert!(share.join("c1/config.json").exists(), "{mode:?}");
                let CliExit::Runtime(e) = exit else {
                    panic!("an unsure create must fail: {exit:?}");
                };
                assert_eq!(e.code(), code, "{mode:?}");
                assert!(
                    e.message()
                        .ends_with("; the bundle and the registration were kept for delete"),
                    "{mode:?}: {}",
                    e.message()
                );
                assert!(
                    scene
                        .ops()
                        .contains(&"\"vm_keeper_create_cleanup.kept.unsure\",0,1,1".to_owned()),
                    "{mode:?}"
                );
            }
        }

        /// 登録の後に保持役が居なくなったら、起動し直して Create を届けることはせず（`Spawn::No`）、
        /// 届けていないので bundle を消す。登録は保持役が居ないので外せず、文言で知らせる（antigravity P1・MAC-4）。
        #[test]
        fn mac4_cli1_2281_create_keeper_gone_after_register_is_not_relayed() {
            let scene = Scene::new("crgone");
            let share = scene.share();
            let b = scene.bundle(CONFIG);
            let keeper = scene.keeper(Mode::GoneAfterRegister);
            let exit = scene.run(&["create", "--bundle", b.to_str().expect("utf-8"), "c1"]);
            let served = keeper.finish_all();
            assert!(served.relays.is_empty(), "{:?}", served.relays);
            assert_eq!(served.registry, [Request::Register(cid("c1"))]);
            assert!(!share.join("c1").exists(), "the placed bundle is removed");
            assert!(!scene.marker().exists(), "the keeper must not be spawned");
            let CliExit::Runtime(e) = exit else {
                panic!("a create without the keeper must fail: {exit:?}");
            };
            assert_eq!(
                (e.code(), e.message()),
                (
                    ErrorCode::Unavailable,
                    &*format!("{KEEPER_NOT_RUNNING}; {CLEANUP_LEFT_REGISTRATION}")
                )
            );
        }

        /// bundle・起動オプションの検証で止まる要求と運べない指定は、保持役に触れず（登録も置き場所も作らず）失敗する。
        #[test]
        fn mac4_cli1_2281_create_rejected_before_the_keeper() {
            let scene = Scene::new("crbad");
            let share = scene.share();
            let b = scene.bundle(&CONFIG.replace("\"rootfs\"", "\"../rootfs\""));
            let b = b.to_str().expect("utf-8");
            let keeper = scene.keeper(Mode::Answer);
            let cases: [(&[&str], ErrorCode); 9] = [
                (&["create", "--bundle", b, "c1"], ErrorCode::InvalidArgument),
                (
                    &["create", "--bundle", b, "--ulimit", "bogus", "c1"],
                    ErrorCode::InvalidArgument,
                ),
                (
                    &["create", "--bundle", b, "--env", "A=1", "c1"],
                    ErrorCode::Unimplemented,
                ),
                (
                    &["create", "--bundle", b, "--label", "a=b", "c1"],
                    ErrorCode::Unimplemented,
                ),
                // 形式の不正は運べない指定と組でも INVALID_ARGUMENT（ID・label・bundle・ネットワーク・起動オプション）。
                (
                    &[
                        "create", "--bundle", b, "--label", "=v", "--env", "A=1", "c1",
                    ],
                    ErrorCode::InvalidArgument,
                ),
                (
                    &["create", "--bundle", b, "--label", "a=b", "bad/id"],
                    ErrorCode::InvalidArgument,
                ),
                (
                    &["create", "--bundle", "relative", "--label", "a=b", "c1"],
                    ErrorCode::InvalidArgument,
                ),
                (
                    &[
                        "create",
                        "--bundle",
                        b,
                        "--network",
                        "bridge",
                        "--env",
                        "A=1",
                        "c1",
                    ],
                    ErrorCode::InvalidArgument,
                ),
                (
                    &[
                        "create",
                        "--bundle",
                        b,
                        "--network",
                        "net1",
                        "-p",
                        "8080:80",
                        "--ulimit",
                        "bogus",
                        "c1",
                    ],
                    ErrorCode::InvalidArgument,
                ),
            ];
            for (argv, code) in cases {
                let CliExit::Runtime(e) = scene.run(argv) else {
                    panic!("{argv:?} must fail");
                };
                assert_eq!(e.code(), code, "{argv:?}");
            }
            // 正しい `-p` は文書の形式の検査で断られず、pasta の判定の UNIMPLEMENTED で止まる。Linux の判定は
            // インストールの種別で変わり、本番の経路も macOS だけのため macOS で照合する。
            #[cfg(target_os = "macos")]
            {
                let argv = [
                    "create",
                    "--bundle",
                    b,
                    "--network",
                    "net1",
                    "-p",
                    "8080:80",
                    "c1",
                ];
                let CliExit::Runtime(e) = scene.run(&argv) else {
                    panic!("{argv:?} must fail");
                };
                assert_eq!(
                    (e.code(), e.message()),
                    (
                        ErrorCode::Unimplemented,
                        crate::commands::create_network::PLATFORM_MESSAGE
                    )
                );
            }
            let served = keeper.finish_all();
            assert!(
                served.relays.is_empty() && served.registry.is_empty(),
                "{served:?}"
            );
            assert!(!share.join("c1").exists());
        }

        /// plugin が持たない ID の delete（`deleted` ではない応答）。
        const PLUGIN_NOT_FOUND: &str = "plugin backend call failed with NOT_FOUND";

        fn delete_body(force: bool) -> RuntimeRequest {
            RuntimeRequest::Delete(DeleteBody {
                id: rid("c1"),
                force,
            })
        }

        /// create した物を delete すると、中継の成功の後に bundle を消し、登録を外す（MAC-4・CLI-1）。
        /// `--force` はそのまま運ぶ。
        #[test]
        fn mac4_cli1_2281_delete_removes_bundle_then_registration() {
            let scene = Scene::new("del");
            let share = scene.share();
            let b = scene.bundle(CONFIG);
            let keeper = scene.keeper(Mode::Answer);
            let b_arg = b.to_str().expect("utf-8");
            let exit = scene.run(&["create", "--bundle", b_arg, "c1"]);
            assert!(matches!(exit, CliExit::Success), "{exit:?}");
            let exit = scene.run(&["delete", "--force", "c1"]);
            assert!(matches!(exit, CliExit::Success), "{exit:?}");
            let served = keeper.finish_all();
            assert_eq!(
                served.relays,
                [create_body(&share.join("c1")), delete_body(true)]
            );
            assert_eq!(
                served.registry,
                [Request::Register(cid("c1")), Request::Unregister(cid("c1"))]
            );
            assert!(!share.join("c1").exists(), "the bundle is removed");
            assert_eq!(
                scene.ops(),
                [
                    "\"create\",1,0,1",
                    "\"vm_keeper_bundle_copy\",1,0,1",
                    "\"vm_keeper_bundle_copy.le_1mib\",1,0,1",
                    "\"vm_keeper_ensure\",1,0,1",
                    "\"vm_keeper_register\",1,0,1",
                    "\"vm_keeper_relay.create.ok\",1,0,1",
                    "\"delete\",1,0,1",
                    "\"vm_keeper_delete_cleanup.remove\",1,0,1",
                    "\"vm_keeper_delete_cleanup.unregister\",1,0,1",
                    "\"vm_keeper_ensure\",1,0,1",
                    "\"vm_keeper_relay.delete.ok\",1,0,1",
                ]
            );
        }

        /// [`IdLock`] は同じ ID だけを排他し、握られていれば待ち 0 で `TIMEOUT`、外れれば待ち手が取れる（MAC-4）。
        /// 置き場の FIFO は開くときに止まらず `INTERNAL`（REPAIR-5）、symlink は辿らず `INTERNAL`。
        #[test]
        fn mac4_cli1_2281_id_lock_excludes_the_same_id_only() {
            let dir = test_root_at(PathBuf::from(format!(
                "/tmp/fkr-{}-idlk",
                std::process::id()
            )));
            let base = dir.join("b");
            std::fs::create_dir(&base).expect("base");
            let held = IdLock::acquire(&base, "c1", Duration::ZERO).expect("first");
            let busy = IdLock::acquire(&base, "c1", Duration::ZERO).map(|_| ());
            assert!(
                matches!(&busy, Err(e) if (e.code(), e.message()) == (ErrorCode::Timeout, ID_LOCK_BUSY)),
                "{busy:?}"
            );
            IdLock::acquire(&base, "c2", Duration::ZERO).expect("another id");
            let (tx, rx) = std::sync::mpsc::channel();
            let waiter = {
                let base = base.clone();
                std::thread::spawn(move || {
                    tx.send(()).expect("send");
                    IdLock::acquire(&base, "c1", ID_LOCK_WAIT).map(|_| ())
                })
            };
            rx.recv().expect("waiter started");
            drop(held);
            assert!(
                waiter.join().expect("join").is_ok(),
                "the waiter gets the lock"
            );
            let fifo = base.join(ID_LOCKS_DIR_NAME).join("c3");
            let made = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo");
            assert!(made.success());
            let e = IdLock::acquire(&base, "c3", ID_LOCK_WAIT)
                .map(|_| ())
                .expect_err("fifo");
            assert_eq!(e.code(), ErrorCode::Internal);
            let target = dir.join("target");
            std::fs::write(&target, "keep").expect("target");
            std::os::unix::fs::symlink(&target, base.join(ID_LOCKS_DIR_NAME).join("c4"))
                .expect("symlink");
            let e = IdLock::acquire(&base, "c4", ID_LOCK_WAIT)
                .map(|_| ())
                .expect_err("symlink");
            assert_eq!(e.code(), ErrorCode::Internal);
            assert_eq!(std::fs::read_to_string(&target).expect("target"), "keep");
        }

        /// create・delete は保持役とのやり取りのすべてを同じ ID の [`IdLock`] を持ったまま行う（MAC-4・CLI-1）。
        /// delete 2 本の後の create は新しい世代の bundle と登録を残す（2 本目の delete は何も消さない）。
        #[test]
        fn mac4_cli1_2281_create_and_delete_hold_the_id_lock() {
            let scene = Scene::new("idlock");
            let share = scene.share();
            let b = scene.bundle(CONFIG);
            let keeper = scene.keeper(Mode::Answer);
            let b_arg = b.to_str().expect("utf-8");
            for argv in [
                &["create", "--bundle", b_arg, "c1"][..],
                &["delete", "c1"],
                &["delete", "c1"],
                &["create", "--bundle", b_arg, "c1"],
            ] {
                let exit = scene.run(argv);
                assert!(matches!(exit, CliExit::Success), "{argv:?}: {exit:?}");
            }
            let served = keeper.finish_all();
            assert_eq!(
                served.registry,
                [
                    Request::Register(cid("c1")),
                    Request::Unregister(cid("c1")),
                    Request::Unregister(cid("c1")),
                    Request::Register(cid("c1")),
                ]
            );
            assert_eq!(served.relays.len(), 4);
            assert_eq!(
                served.held, [true; 8],
                "every keeper call runs under the id lock"
            );
            let config = std::fs::read(share.join("c1/config.json")).expect("new generation");
            assert_eq!(config, CONFIG.as_bytes());
        }

        /// create が plugin の失敗で残した bundle と登録は、plugin の `NOT_FOUND` を見た delete が回収する（MAC-4）。
        #[test]
        fn mac4_cli1_2281_delete_reclaims_what_a_refused_create_kept() {
            let scene = Scene::new("delrec");
            let share = scene.share();
            let b = scene.bundle(CONFIG);
            let keeper = scene.keeper(Mode::CreateRefused {
                message: "plugin backend call failed with FAILED_PRECONDITION",
                unregister_fails: false,
            });
            let exit = scene.run(&["create", "--bundle", b.to_str().expect("utf-8"), "c1"]);
            assert!(matches!(exit, CliExit::Runtime(_)), "{exit:?}");
            assert!(share.join("c1/config.json").exists(), "create kept it");
            let exit = scene.run(&["delete", "c1"]);
            assert!(matches!(exit, CliExit::Success), "{exit:?}");
            let served = keeper.finish_all();
            assert_eq!(served.relays.last(), Some(&delete_body(false)));
            assert_eq!(
                served.registry,
                [Request::Register(cid("c1")), Request::Unregister(cid("c1"))]
            );
            assert!(!share.join("c1").exists(), "the kept bundle is reclaimed");
            let ops = scene.ops();
            assert!(
                ops.contains(&"\"vm_keeper_relay.delete.replied\",0,1,1".to_owned())
                    && ops.contains(&"\"vm_keeper_delete_cleanup.remove\",1,0,1".to_owned())
                    && ops.contains(&"\"delete\",1,0,1".to_owned()),
                "{ops:?}"
            );
        }

        /// plugin も bundle も登録も持たない ID の delete は、片付けを試した後に plugin の `NOT_FOUND` を返す。
        #[test]
        fn mac4_cli1_2281_delete_of_nothing_is_not_found() {
            let scene = Scene::new("delnf");
            scene.share();
            let keeper = scene.keeper(Mode::DeleteRefused(ErrorCode::NotFound, PLUGIN_NOT_FOUND));
            let exit = scene.run(&["delete", "c1"]);
            let served = keeper.finish_all();
            assert_eq!(served.relays, [delete_body(false)]);
            assert_eq!(served.registry, [Request::Unregister(cid("c1"))]);
            let CliExit::Runtime(e) = exit else {
                panic!("a missing container must fail: {exit:?}");
            };
            assert_eq!(
                (e.op(), e.code(), e.message()),
                (LifecycleOp::Delete, ErrorCode::NotFound, PLUGIN_NOT_FOUND)
            );
        }

        /// plugin がほかの失敗で答えた・保持役が渡さずに断った（`Replied`）、結果が分からない・応答が合わない
        /// （`Unknown`・照合の外れ）なら、再送せず、bundle も登録も残して失敗を返す。
        #[test]
        fn mac4_cli1_2281_delete_failure_keeps_bundle_and_registration() {
            let cases = [
                (
                    "delref",
                    Mode::DeleteRefused(
                        ErrorCode::FailedPrecondition,
                        "plugin backend call failed with FAILED_PRECONDITION",
                    ),
                    ErrorCode::FailedPrecondition,
                    "replied",
                ),
                (
                    "delkr",
                    Mode::DeleteRefused(ErrorCode::FailedPrecondition, NOT_RELAYED[0]),
                    ErrorCode::FailedPrecondition,
                    "replied",
                ),
                ("delunk", Mode::Hangup, ErrorCode::Unavailable, "unsure"),
                ("delmis", Mode::StateOfOther, ErrorCode::Internal, "unsure"),
            ];
            for (tag, mode, code, why) in cases {
                let scene = Scene::new(tag);
                let share = scene.share();
                std::fs::create_dir(share.join("c1")).expect("placed");
                let keeper = scene.keeper(mode);
                let exit = scene.run(&["delete", "c1"]);
                let served = keeper.finish_all();
                assert_eq!(served.relays, [delete_body(false)], "{mode:?}");
                assert!(
                    served.registry.is_empty(),
                    "{mode:?}: {:?}",
                    served.registry
                );
                assert!(share.join("c1").exists(), "{mode:?}");
                let CliExit::Runtime(e) = exit else {
                    panic!("a failed delete must fail: {exit:?}");
                };
                assert_eq!((e.op(), e.code()), (LifecycleOp::Delete, code), "{mode:?}");
                let kept = format!("\"vm_keeper_delete_cleanup.kept.{why}\",0,1,1");
                assert!(scene.ops().contains(&kept), "{mode:?}: {:?}", scene.ops());
            }
        }

        /// 中継が `NotSent` なら起動の確認からやり直し（`Spawn::Yes`）、delete は 1 回だけ届く。
        #[test]
        fn mac4_cli1_2281_delete_not_sent_retries_through_spawn() {
            let scene = Scene::new("delretry");
            scene.share();
            let keeper = scene.keeper(Mode::GoneAtStatus(1));
            let exit = scene.run(&["delete", "c1"]);
            assert!(matches!(exit, CliExit::Success), "{exit:?}");
            assert_eq!(keeper.finish(), [delete_body(false)]);
            let spawned = std::fs::read_to_string(scene.marker()).expect("marker");
            assert_eq!(spawned, "x\n", "the keeper must be spawned once");
        }

        /// 片付けの段が失敗したら、その段の失敗に残した物を添えて返し、段ごとの記録に残す。
        /// bundle を消せなければ登録を外さない。
        #[test]
        fn mac4_cli1_2281_delete_cleanup_failure_is_reported() {
            let scene = Scene::new("delclf");
            let share = scene.share();
            let elsewhere = scene.dir.join("elsewhere");
            std::fs::rename(&share, &elsewhere).expect("move share");
            std::os::unix::fs::symlink(&elsewhere, &share).expect("symlink share");
            std::fs::create_dir(elsewhere.join("c1")).expect("placed");
            let keeper = scene.keeper(Mode::Answer);
            let exit = scene.run(&["delete", "c1"]);
            let served = keeper.finish_all();
            assert!(served.registry.is_empty(), "{:?}", served.registry);
            assert!(
                elsewhere.join("c1").exists(),
                "nothing is removed through a link"
            );
            let CliExit::Runtime(e) = exit else {
                panic!("a failed cleanup must fail: {exit:?}");
            };
            assert_eq!(
                (e.code(), e.message()),
                (
                    ErrorCode::FailedPrecondition,
                    &*format!("the vm share root is not a plain directory; {CLEANUP_LEFT_BOTH}")
                )
            );
            assert!(
                scene
                    .ops()
                    .contains(&"\"vm_keeper_delete_cleanup.remove\",0,1,1".to_owned())
            );

            let scene = Scene::new("delclu");
            let share = scene.share();
            std::fs::create_dir(share.join("c1")).expect("placed");
            let keeper = scene.keeper(Mode::GoneAfterDelete);
            let exit = scene.run(&["delete", "c1"]);
            keeper.finish_all();
            assert!(!share.join("c1").exists(), "the bundle is still removed");
            let CliExit::Runtime(e) = exit else {
                panic!("a failed cleanup must fail: {exit:?}");
            };
            assert_eq!(
                (e.code(), e.message()),
                (
                    ErrorCode::Unavailable,
                    &*format!("{KEEPER_NOT_RUNNING}; {CLEANUP_LEFT_REGISTRATION}")
                )
            );
            assert!(
                scene
                    .ops()
                    .contains(&"\"vm_keeper_delete_cleanup.unregister\",0,1,1".to_owned())
            );
        }

        /// ID の不正は `INVALID_ARGUMENT` を、運べない `--image-root` はその後に `UNIMPLEMENTED` を、保持役に触れずに返す。
        #[test]
        fn mac4_cli1_2281_delete_rejected_before_the_keeper() {
            let scene = Scene::new("delbad");
            let keeper = scene.keeper(Mode::Answer);
            let cases: [(&[&str], ErrorCode); 3] = [
                (&["delete", "bad/id"], ErrorCode::InvalidArgument),
                (
                    &["delete", "--image-root", "/x", "bad/id"],
                    ErrorCode::InvalidArgument,
                ),
                (
                    &["delete", "--image-root", "/x", "c1"],
                    ErrorCode::Unimplemented,
                ),
            ];
            for (argv, code) in cases {
                let CliExit::Runtime(e) = scene.run(argv) else {
                    panic!("{argv:?} must fail");
                };
                assert_eq!((e.op(), e.code()), (LifecycleOp::Delete, code), "{argv:?}");
                if code == ErrorCode::Unimplemented {
                    assert_eq!(e.message(), DELETE_IMAGE_ROOT_UNSUPPORTED);
                }
            }
            let served = keeper.finish_all();
            assert!(
                served.relays.is_empty() && served.registry.is_empty(),
                "{served:?}"
            );
        }

        /// delete の応答は同じ ID の `Deleted` だけを受け、状態の応答は照合に外れる。
        #[test]
        fn mac4_2281_delete_reply_must_be_deleted_of_the_same_id() {
            let req = delete_body(false);
            let deleted = |id| RuntimeResponse::Deleted(IdBody { id: rid(id) });
            assert!(check_reply(&req, Expect::Deleted, deleted("c1")).is_ok());
            assert!(check_reply(&req, Expect::Deleted, deleted("c2")).is_err());
            assert!(
                check_reply(
                    &req,
                    Expect::Deleted,
                    status("c1", RuntimeState::Stopped, None)
                )
                .is_err()
            );
            assert!(check_reply(&start("c1"), Expect::Running, deleted("c1")).is_err());
        }

        fn cid(id: &str) -> ContainerId {
            ContainerId::new(id).expect("id")
        }

        /// 応答の無い中継（`Unknown`）はやり直さず、実行されたかもしれないことを示して失敗する。
        #[test]
        fn mac4_cli1_2281_unknown_is_not_reexecuted() {
            let scene = Scene::new("unknown");
            let keeper = scene.keeper(Mode::Hangup);
            let exit = scene.run(&["start", "c1"]);
            assert_eq!(keeper.finish(), [start("c1")]);
            let CliExit::Runtime(e) = exit else {
                panic!("unknown relay must fail: {exit:?}");
            };
            assert_eq!(e.op(), LifecycleOp::Start);
            assert!(
                e.message().starts_with(
                    "the vm keeper relay outcome is unknown; the request may have been executed: "
                ),
                "{}",
                e.message()
            );
        }

        /// vm 用ディレクトリの名前は ID の sha256 の先頭 16 桁で、状態ルートの `@vm-keeper-vm` の下（MAC-4・#5437）。
        /// 無ければ既定の経路（`None`）、ディレクトリでない（symlink を含む）なら `INTERNAL`。
        #[test]
        fn mac4_5437_vm_dir_is_named_by_id_digest() {
            let scene = Scene::new("vmname");
            let (global, _) = scene.global(&[]);
            let locks = keeper_base(&global).expect("keeper base");
            assert_eq!(vm_dir(&locks, "c1").expect("absent"), None);
            let dir = scene.vm_dir("c1", Some("c1"));
            assert_eq!(
                dir,
                scene.dir.join("s/@vm-keeper-vm/d0f631ca1ddba8db"),
                "sha256(c1) = d0f631ca1ddba8db..."
            );
            let other = scene.dir.join("s").join(VM_DIRS_NAME).join("other");
            std::fs::create_dir(&other).expect("other");
            let c2 = super::super::super::image_refs::sha256_hex(b"c2");
            std::os::unix::fs::symlink(&other, other.with_file_name(&c2[..16])).expect("symlink");
            let e = vm_dir(&locks, "c2").expect_err("symlink");
            assert_eq!(e.code(), ErrorCode::Internal);
        }

        /// vm 用ディレクトリがあれば、その下の保持役へ中継し、既定の保持役には触れない（MAC-4・#5437）。
        #[test]
        fn mac4_5437_vm_dir_routes_to_its_keeper() {
            let scene = Scene::new("vmroute");
            let default = scene.keeper(Mode::Answer);
            let dir = scene.vm_dir("c1", Some("c1"));
            let vm = scene.vm_keeper(&dir, Mode::Answer, false);
            assert!(matches!(scene.run(&["start", "c1"]), CliExit::Success));
            assert_eq!(
                vm.finish(),
                [RuntimeRequest::Start(IdBody { id: rid("c1") })]
            );
            assert_eq!(default.finish(), []);
            assert!(!scene.marker().exists(), "no keeper is spawned");
        }

        /// vm 経路で保持役を起動するときは容量 1 を渡す。既定の経路は `--capacity` を渡さない（MAC-4・#5437）。
        #[test]
        fn mac4_5437_vm_keeper_is_spawned_with_capacity_one() {
            let scene = Scene::new("vmcap");
            let dir = scene.vm_dir("c1", Some("c1"));
            let vm = scene.vm_keeper(&dir, Mode::GoneAtStatus(1), false);
            assert!(matches!(scene.run(&["kill", "c1"]), CliExit::Success));
            assert_eq!(vm.finish(), [kill_body(15)]);
            let want = format!("--base\n{}\n--capacity\n1\n", dir.display());
            assert_eq!(scene.spawn_args(), want);

            let scene = Scene::new("defcap");
            let keeper = scene.keeper(Mode::GoneAtStatus(1));
            assert!(matches!(scene.run(&["kill", "c1"]), CliExit::Success));
            assert_eq!(keeper.finish(), [kill_body(15)]);
            let base = scene.dir.join("s").join(KEEPER_DIR_NAME);
            assert_eq!(scene.spawn_args(), format!("--base\n{}\n", base.display()));
        }

        /// vm 用ディレクトリの ID が違う・無いなら `FAILED_PRECONDITION` で断り、中継しない（MAC-4・#5437）。
        #[test]
        fn mac4_5437_vm_dir_of_another_id_is_refused() {
            for (tag, owner) in [
                ("vmother", Some("c2")),
                ("vmnoid", None),
                ("vmlong", Some("c1x")),
            ] {
                let scene = Scene::new(tag);
                let dir = scene.vm_dir("c1", owner);
                let vm = scene.vm_keeper(&dir, Mode::Answer, false);
                let exit = scene.run(&["kill", "c1"]);
                let CliExit::Runtime(e) = exit else {
                    panic!("{tag}: a foreign vm directory must be refused: {exit:?}");
                };
                assert_eq!(
                    (e.op(), e.code(), e.message()),
                    (
                        LifecycleOp::Kill,
                        ErrorCode::FailedPrecondition,
                        VM_ID_MISMATCH
                    ),
                    "{tag}"
                );
                assert_eq!(vm.finish(), [], "{tag}");
                assert!(dir.exists(), "{tag}");
            }
        }

        /// 保持役が居なければ、delete は中継せずに vm 用ディレクトリを消す（`@vm-keeper-vm` は残す。MAC-4・#5437）。
        #[test]
        fn mac4_5437_vm_delete_without_keeper_removes_the_dir() {
            let scene = Scene::new("vmdel0");
            let dir = scene.vm_dir("c1", Some("c1"));
            std::fs::create_dir_all(dir.join("vm-default-share/c1/rootfs")).expect("leftover");
            std::fs::write(dir.join("console.log"), "log").expect("leftover");
            let exit = scene.run(&["delete", "c1"]);
            assert!(matches!(exit, CliExit::Success), "{exit:?}");
            assert!(!dir.exists(), "the vm directory is removed");
            assert!(dir.parent().expect("parent").is_dir());
            assert!(!scene.marker().exists(), "no keeper is spawned");
            assert_eq!(
                scene.ops(),
                [
                    "\"delete\",1,0,1",
                    "\"vm_keeper_delete_cleanup.remove_vm_dir\",1,0,1",
                ]
            );
        }

        /// ID のファイルが無い vm 用ディレクトリ（消す途中の rmdir の失敗の残り）は、delete だけが片付ける（MAC-4・#5437）。
        /// ほかのコマンドは断り、何も作らない。
        #[test]
        fn mac4_5437_vm_dir_without_id_is_removed_only_by_delete() {
            let scene = Scene::new("vmdel3");
            let dir = scene.vm_dir("c1", None);
            for op in ["start", "state", "kill"] {
                let exit = scene.run(&[op, "c1"]);
                assert!(!matches!(exit, CliExit::Success), "{op}: {exit:?}");
                let names: Vec<_> = std::fs::read_dir(&dir)
                    .expect("read vm dir")
                    .map(|e| e.expect("entry").file_name())
                    .collect();
                assert!(names.is_empty(), "{op}: nothing is created: {names:?}");
            }
            let exit = scene.run(&["delete", "c1"]);
            assert!(matches!(exit, CliExit::Success), "{exit:?}");
            assert!(!dir.exists(), "the vm directory is removed");
            assert!(!scene.marker().exists(), "no keeper is spawned");
        }

        /// 保持役が居れば、起動しない中継・登録の解除の後に保持役の終了（ロックの解放）を待ってから消す（MAC-4・#5437）。
        #[test]
        fn mac4_5437_vm_delete_waits_for_the_keeper_to_exit() {
            let scene = Scene::new("vmdel1");
            let dir = scene.vm_dir("c1", Some("c1"));
            let vm = scene.vm_keeper(&dir, Mode::Answer, true);
            let exit = scene.run(&["delete", "c1"]);
            assert!(matches!(exit, CliExit::Success), "{exit:?}");
            let served = vm.finish_all();
            assert_eq!(served.relays, [delete_body(false)]);
            assert_eq!(served.registry, [Request::Unregister(cid("c1"))]);
            assert!(!dir.exists(), "the vm directory is removed");
            assert!(!scene.marker().exists(), "no keeper is spawned");
            assert_eq!(
                scene.ops(),
                [
                    "\"delete\",1,0,1",
                    "\"vm_keeper_delete_cleanup.remove\",1,0,1",
                    "\"vm_keeper_delete_cleanup.remove_vm_dir\",1,0,1",
                    "\"vm_keeper_delete_cleanup.unregister\",1,0,1",
                    "\"vm_keeper_delete_cleanup.wait_exit\",1,0,1",
                    "\"vm_keeper_relay.delete.ok\",1,0,1",
                ]
            );
        }

        /// 保持役が期限までに終わらなければ `TIMEOUT` でディレクトリを残し、終わった後の delete（`--force`）が
        /// 中継せずに片付ける（MAC-4・#5437）。
        #[test]
        fn mac4_5437_vm_delete_keeps_the_dir_until_the_keeper_exits() {
            let mut scene = Scene::new("vmdel2");
            scene.exit_wait = Duration::from_millis(50);
            let dir = scene.vm_dir("c1", Some("c1"));
            let vm = scene.vm_keeper(&dir, Mode::Answer, false);
            let runtime = KeeperClient::new(&dir)
                .expect("client")
                .socket_path()
                .parent()
                .expect("runtime")
                .to_path_buf();
            let alive = KeeperLock::try_acquire(&runtime).expect("keeper lock");
            let exit = scene.run(&["delete", "c1"]);
            let CliExit::Runtime(e) = exit else {
                panic!("a keeper that did not stop must fail: {exit:?}");
            };
            assert_eq!(
                (e.op(), e.code(), e.message()),
                (LifecycleOp::Delete, ErrorCode::Timeout, KEEPER_DID_NOT_STOP)
            );
            assert!(
                dir.join(VM_ID_FILE_NAME).is_file(),
                "the vm directory is kept"
            );
            let served = vm.finish_all();
            assert_eq!(served.relays, [delete_body(false)]);
            assert_eq!(served.registry, [Request::Unregister(cid("c1"))]);
            drop(alive);
            let vm = scene.vm_keeper(&dir, Mode::Answer, false);
            let exit = scene.run(&["delete", "--force", "c1"]);
            assert!(matches!(exit, CliExit::Success), "{exit:?}");
            assert!(!dir.exists(), "the second delete removes the vm directory");
            assert_eq!(vm.finish(), [], "the second delete does not relay");
        }

        /// ID のロックを他が持つ間は、vm 経路の操作が経路の判定・vm 用ディレクトリの下の作成より前に `TIMEOUT` で
        /// 返る（並行する delete・start が片付け中のディレクトリに触らない。MAC-4・#5437）。
        #[test]
        fn mac4_5437_vm_ops_take_the_id_lock_before_the_vm_dir() {
            let mut scene = Scene::new("vmlk1");
            scene.id_wait = Duration::from_millis(50);
            let dir = scene.vm_dir("c1", Some("c1"));
            let (global, _) = scene.global(&[]);
            let locks = keeper_base(&global).expect("keeper base");
            let held = IdLock::acquire(&locks, "c1", Duration::ZERO).expect("id lock");
            for argv in [
                &["kill", "c1", "KILL"][..],
                &["start", "c1"],
                &["delete", "c1"],
            ] {
                let exit = scene.run(argv);
                let CliExit::Runtime(e) = exit else {
                    panic!("{argv:?} must wait for the id lock: {exit:?}");
                };
                assert_eq!((e.code(), e.message()), (ErrorCode::Timeout, ID_LOCK_BUSY));
            }
            drop(held);
            let names: Vec<_> = std::fs::read_dir(&dir)
                .expect("vm dir")
                .map(|e| e.expect("entry").file_name())
                .collect();
            assert_eq!(names, [VM_ID_FILE_NAME], "nothing is created in the vm dir");
            assert!(!scene.marker().exists(), "no keeper is spawned");
        }

        /// vm 経路の delete は片付けの終わりまで ID のロックを持ち、その間の start・create（両経路）は保持役を
        /// 起こさず `TIMEOUT` で返る（MAC-4・#5437）。
        #[test]
        fn mac4_5437_vm_start_waits_for_the_delete_to_clean_up() {
            let mut scene = Scene::new("vmlk2");
            let b = scene.bundle(CONFIG);
            let b_arg = b.to_str().expect("utf-8");
            scene.exit_wait = Duration::from_secs(30);
            scene.id_wait = Duration::from_millis(500);
            let dir = scene.vm_dir("c1", Some("c1"));
            let vm = scene.vm_keeper(&dir, Mode::Answer, false);
            let runtime = KeeperClient::new(&dir)
                .expect("client")
                .socket_path()
                .parent()
                .expect("runtime")
                .to_path_buf();
            let alive = KeeperLock::try_acquire(&runtime).expect("keeper lock");
            let (global, _) = scene.global(&[]);
            let locks = keeper_base(&global).expect("keeper base");
            let scene = &scene;
            let deleted = std::thread::scope(|s| {
                let deleting = s.spawn(|| scene.run(&["delete", "c1"]));
                // delete が ID のロックを取る（保持役の終了の待ちに入る）まで待つ。
                let deadline = Instant::now() + Duration::from_secs(10);
                while IdLock::acquire(&locks, "c1", Duration::ZERO).is_ok() {
                    assert!(Instant::now() < deadline, "delete did not take the id lock");
                    std::thread::sleep(Duration::from_millis(1));
                }
                for argv in [
                    &["start", "c1"][..],
                    &["create", "--isolation", "vm", "--bundle", b_arg, "c1"],
                    &["create", "--bundle", b_arg, "c1"],
                ] {
                    let exit = scene.run(argv);
                    let CliExit::Runtime(e) = exit else {
                        panic!("{argv:?} during the delete must wait: {exit:?}");
                    };
                    assert_eq!((e.code(), e.message()), (ErrorCode::Timeout, ID_LOCK_BUSY));
                }
                drop(alive);
                deleting.join().expect("delete thread")
            });
            assert!(matches!(deleted, CliExit::Success), "{deleted:?}");
            assert!(!dir.exists(), "the vm directory is removed");
            assert!(!scene.marker().exists(), "no keeper is spawned");
            let served = vm.finish_all();
            assert_eq!(
                served.relays,
                [delete_body(false)],
                "start and create are not relayed"
            );
        }

        /// vm 経路でも ID のロックの置き場 `@vm-keeper` を既定の経路と同じく確かめ、group が書ける・symlink なら何も
        /// 触らずに断る（MAC-4・#5437）。
        #[test]
        fn mac4_5437_vm_route_checks_the_id_lock_dir() {
            use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
            let cases = [
                (
                    "vmlk3",
                    false,
                    "vm keeper transport: runtime directory base must not be writable by group or other",
                ),
                (
                    "vmlk4",
                    true,
                    "vm keeper transport: runtime directory base is not a plain directory",
                ),
            ];
            for (tag, symlink, message) in cases {
                let scene = Scene::new(tag);
                let dir = scene.vm_dir("c1", Some("c1"));
                let locks = scene.dir.join("s").join(KEEPER_DIR_NAME);
                let lock_dir = if symlink {
                    let real = scene.dir.join("real-keeper");
                    std::fs::DirBuilder::new()
                        .mode(0o700)
                        .create(&real)
                        .expect("real dir");
                    std::fs::remove_dir_all(&locks).expect("remove");
                    std::os::unix::fs::symlink(&real, &locks).expect("symlink");
                    real.join(ID_LOCKS_DIR_NAME)
                } else {
                    std::fs::set_permissions(&locks, std::fs::Permissions::from_mode(0o770))
                        .expect("chmod");
                    locks.join(ID_LOCKS_DIR_NAME)
                };
                let exit = scene.run(&["delete", "c1"]);
                let CliExit::Runtime(e) = exit else {
                    panic!("{tag}: an unsafe @vm-keeper must be refused: {exit:?}");
                };
                assert_eq!(
                    (e.code(), e.message()),
                    (ErrorCode::PermissionDenied, message),
                    "{tag}"
                );
                assert!(
                    dir.join(VM_ID_FILE_NAME).is_file(),
                    "{tag}: the vm dir is kept"
                );
                assert!(!lock_dir.exists(), "{tag}: no id lock is created");
            }
        }

        /// `--isolation vm` の create は vm 用ディレクトリ（0700）と ID のファイル（0600）を作り、容量 1 の保持役を
        /// 起こして、その共有ルートへ置いた bundle で作る。delete までの各段は ID のロックの下で行う（MAC-4・#5437）。
        #[test]
        fn mac4_5437_vm_create_makes_its_dir_and_keeper() {
            let scene = Scene::new("vmcr1");
            let b = scene.bundle(CONFIG);
            let b_arg = b.to_str().expect("utf-8");
            let argv = ["create", "--isolation", "vm", "--bundle", b_arg, "c1"];
            let (exit, vm) = scene.vm_create(&argv, Mode::Answer, true);
            assert!(matches!(exit, CliExit::Success), "{exit:?}");
            let dir = scene.vm_dir_path("c1");
            assert_eq!(
                [dir.as_path(), &dir.join(VM_ID_FILE_NAME)].map(mode_of),
                [0o700, 0o600]
            );
            assert_eq!(
                std::fs::read_to_string(dir.join(VM_ID_FILE_NAME)).expect("id"),
                "c1"
            );
            let want = format!("--base\n{}\n--capacity\n1\n", dir.display());
            assert_eq!(scene.spawn_args(), want);
            assert!(matches!(scene.run(&["start", "c1"]), CliExit::Success));
            assert!(matches!(scene.run(&["delete", "c1"]), CliExit::Success));
            assert!(!dir.exists(), "delete removes the vm directory");
            let share = KeeperClient::new(scene.dir.join("s").join(KEEPER_DIR_NAME).as_path())
                .expect("client")
                .share_root()
                .to_path_buf();
            assert!(!share.join("c1").exists(), "the default keeper is not used");
            let served = vm.finish_all();
            assert_eq!(served.relays.len(), 3, "{:?}", served.relays);
            assert_eq!(
                served.registry,
                [Request::Register(cid("c1")), Request::Unregister(cid("c1"))]
            );
            assert_eq!(served.held, [true; 4], "create and delete hold the id lock");
        }

        /// 同じ ID がもう一方の経路に在れば、create は何も作らず `ALREADY_EXISTS` で断る（MAC-4・#5437）。
        #[test]
        fn mac4_5437_create_refuses_the_other_isolation() {
            let refused = |exit: CliExit| {
                let CliExit::Runtime(e) = exit else {
                    panic!("a mixed isolation must be refused: {exit:?}");
                };
                assert_eq!(
                    (e.op(), e.code(), e.message()),
                    (
                        LifecycleOp::Create,
                        ErrorCode::AlreadyExists,
                        other_isolation().message()
                    )
                );
            };
            let scene = Scene::new("vmmix1");
            let share = scene.share();
            let b = scene.bundle(CONFIG);
            let b_arg = b.to_str().expect("utf-8");
            let keeper = scene.keeper(Mode::Answer);
            let exit = scene.run(&["create", "--bundle", b_arg, "c1"]);
            assert!(matches!(exit, CliExit::Success), "{exit:?}");
            refused(scene.run(&["create", "--isolation", "vm", "--bundle", b_arg, "c1"]));
            assert!(!scene.dir.join("s").join(VM_DIRS_NAME).exists());
            assert!(share.join("c1").is_dir(), "the default container is kept");
            assert_eq!(keeper.finish_all().registry, [Request::Register(cid("c1"))]);

            let scene = Scene::new("vmmix2");
            let share = scene.share();
            let b = scene.bundle(CONFIG);
            let b_arg = b.to_str().expect("utf-8");
            let dir = scene.vm_dir("c1", Some("c1"));
            for argv in [
                &["create", "--bundle", b_arg, "c1"][..],
                &[
                    "create",
                    "--isolation",
                    "shared-vm",
                    "--bundle",
                    b_arg,
                    "c1",
                ],
            ] {
                refused(scene.run(argv));
            }
            assert!(!share.join("c1").exists());
            assert!(
                dir.join(VM_ID_FILE_NAME).is_file(),
                "the vm directory is kept"
            );
            assert!(!scene.marker().exists(), "no keeper is spawned");
        }

        /// 既定の保持役の所属記録に登録だけが残った ID（bundle は無い）への vm の create は、保持役を起こさず
        /// `ALREADY_EXISTS` で断る。記録を読めなければ `FAILED_PRECONDITION` で断る（MAC-4・#5437）。
        #[test]
        fn mac4_5437_vm_create_refuses_an_id_left_registered_by_default() {
            use fandhe_container_supervisor::vm_keeper::members::{self, Generation};
            use std::os::unix::fs::PermissionsExt as _;
            let scene = Scene::new("vmmix3");
            let record = scene.share().parent().expect("keeper dir").to_path_buf();
            let generation = Generation::random().expect("generation");
            members::store(&record, [(generation, &cid("c1"))].into_iter()).expect("store");
            let b = scene.bundle(CONFIG);
            let b_arg = b.to_str().expect("utf-8");
            let argv = ["create", "--isolation", "vm", "--bundle", b_arg, "c1"];
            let CliExit::Runtime(e) = scene.run(&argv) else {
                panic!("an id left registered must be refused");
            };
            assert_eq!(
                (e.op(), e.code(), e.message()),
                (
                    LifecycleOp::Create,
                    ErrorCode::AlreadyExists,
                    other_isolation().message()
                )
            );
            assert!(!scene.dir.join("s").join(VM_DIRS_NAME).exists());
            assert!(!scene.marker().exists(), "no keeper is spawned");

            let file = std::fs::read_dir(&record)
                .expect("keeper dir")
                .map(|e| e.expect("entry").path())
                .find(|p| p.extension().is_some_and(|x| x == "members"))
                .expect("members file");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("chmod");
            let CliExit::Runtime(e) = scene.run(&argv) else {
                panic!("an unreadable record must be refused");
            };
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert!(!scene.dir.join("s").join(VM_DIRS_NAME).exists());
            assert!(!scene.marker().exists(), "no keeper is spawned");
        }

        /// vm の create が何も作らずに失敗したら、保持役の終了を確かめて vm 用ディレクトリを消す。plugin の失敗の答え
        /// （作ったか不確か）なら bundle・登録とともに残し、delete が片付ける（MAC-4・#5437）。
        #[test]
        fn mac4_5437_vm_create_failure_removes_only_an_empty_dir() {
            let scene = Scene::new("vmcr2");
            let b = scene.bundle(CONFIG);
            let b_arg = b.to_str().expect("utf-8");
            let argv = ["create", "--isolation", "vm", "--bundle", b_arg, "c1"];
            let mode = Mode::CreateRefused {
                message: MSG_CREATE_NOT_REGISTERED,
                unregister_fails: false,
            };
            let (exit, vm) = scene.vm_create(&argv, mode, true);
            let CliExit::Runtime(e) = exit else {
                panic!("a refused create must fail: {exit:?}");
            };
            assert_eq!(
                (e.code(), e.message()),
                (ErrorCode::FailedPrecondition, MSG_CREATE_NOT_REGISTERED)
            );
            assert!(
                !scene.vm_dir_path("c1").exists(),
                "the vm directory is removed"
            );
            // 偽の保持役は登録の解除で終わる（ロックを放す）ので、待たずに消す。
            let op = "\"vm_keeper_create_cleanup.remove_vm_dir\",1,0,1";
            assert!(scene.ops().iter().any(|o| o == op));
            vm.finish_all();

            let scene = Scene::new("vmcr3");
            let b = scene.bundle(CONFIG);
            let b_arg = b.to_str().expect("utf-8");
            let argv = ["create", "--isolation", "vm", "--bundle", b_arg, "c1"];
            let mode = Mode::CreateRefused {
                message: "plugin backend call failed with FAILED_PRECONDITION",
                unregister_fails: false,
            };
            let (exit, vm) = scene.vm_create(&argv, mode, true);
            assert!(!matches!(exit, CliExit::Success), "{exit:?}");
            let dir = scene.vm_dir_path("c1");
            assert!(
                dir.join(VM_ID_FILE_NAME).is_file(),
                "the vm directory is kept"
            );
            assert_eq!(vm.finish_all().registry, [Request::Register(cid("c1"))]);
            let vm = scene.vm_keeper(&dir, Mode::Answer, true);
            assert!(matches!(scene.run(&["delete", "c1"]), CliExit::Success));
            assert!(!dir.exists(), "delete removes the vm directory");
            assert_eq!(vm.finish_all().registry, [Request::Unregister(cid("c1"))]);
        }

        /// 登録の結果が分からない失敗では、この create が作った vm 用ディレクトリの保持役へだけ登録の解除を送り、保持役が
        /// 終われば消す。返すのは元の登録の失敗で、解除も失敗したら vm 用ディレクトリを残したことだけを添える。既に在った
        /// vm 用ディレクトリと既定の保持役へは送らない（他の create の登録を消しうる。MAC-4・REPAIR-5・#5451）。
        #[test]
        fn mac4_5451_vm_create_unregisters_after_an_unknown_registration() {
            let unanswered = |unregister_too| Mode::RegisterUnanswered { unregister_too };
            let (register, unregister) =
                (Request::Register(cid("c1")), Request::Unregister(cid("c1")));
            let failed = |exit: CliExit| {
                let CliExit::Runtime(e) = exit else {
                    panic!("an unanswered registration must fail: {exit:?}");
                };
                assert_eq!(
                    (e.op(), e.code()),
                    (LifecycleOp::Create, ErrorCode::Unavailable)
                );
                e.message().to_string()
            };
            let run = |tag: &str, isolation: &str, mode, old_dir: bool, exit_wait| {
                let mut scene = Scene::new(tag);
                scene.exit_wait = exit_wait;
                let b = scene.bundle(CONFIG);
                let b_arg = b.to_str().expect("utf-8");
                let argv = ["create", "--isolation", isolation, "--bundle", b_arg, "c1"];
                let (exit, keeper) = if isolation == "shared-vm" {
                    scene.share();
                    let keeper = scene.keeper(mode);
                    (scene.run(&argv), keeper)
                } else if old_dir {
                    let keeper = scene.vm_keeper(&scene.vm_dir("c1", Some("c1")), mode, true);
                    (scene.run(&argv), keeper)
                } else {
                    scene.vm_create(&argv, mode, true)
                };
                (failed(exit), keeper.finish_all().registry, scene)
            };
            let long = Duration::from_secs(10);
            // 既定の経路の失敗の文言（元の登録の失敗）を基準に、vm 経路の文言を照合する。
            let (original, sent, _) = run("unk1", "shared-vm", unanswered(false), false, long);
            let only = std::slice::from_ref(&register);
            assert_eq!(sent, only, "the default keeper is shared");

            let (message, sent, scene) = run("unk2", "vm", unanswered(false), true, long);
            assert_eq!((message, sent), (original.clone(), vec![register.clone()]));
            assert!(scene.vm_dir_path("c1").is_dir(), "an existing dir is kept");

            let (message, sent, scene) = run("unk3", "vm", unanswered(false), false, long);
            let both = vec![register, unregister];
            assert_eq!((message, &sent), (original.clone(), &both));
            assert!(!scene.vm_dir_path("c1").exists(), "the vm dir is removed");
            let op = "\"vm_keeper_create_cleanup.unregister\",1,0,1";
            assert!(scene.ops().iter().any(|o| o == op), "{:?}", scene.ops());

            let short = Duration::from_millis(20);
            let (message, sent, scene) = run("unk4", "vm", unanswered(true), false, short);
            let kept = format!("{original}; the vm directory was kept for delete");
            assert_eq!((message, sent), (kept, both));
            assert!(scene.vm_dir_path("c1").is_dir(), "the vm dir is kept");
        }

        /// 大文字小文字だけ違う ID がどちらの経路に在っても、create は既定の経路どうしと同じ `ALREADY_EXISTS` で断り、
        /// 何も作らず保持役も起こさない。既定の経路は bundle だけ・登録だけでも在るとみなす（IO-5・MAC-4・#5451）。
        #[test]
        fn io5_mac4_5451_create_refuses_a_case_variant_across_isolations() {
            use fandhe_container_supervisor::vm_keeper::members::{self, Generation};
            let refused = |scene: &Scene, isolation: &str| {
                let b = scene.bundle(CONFIG);
                let b_arg = b.to_str().expect("utf-8");
                let argv = ["create", "--isolation", isolation, "--bundle", b_arg, "Web"];
                let CliExit::Runtime(e) = scene.run(&argv) else {
                    panic!("{isolation}: a case variant must be refused");
                };
                assert_eq!(
                    (e.op(), e.code(), e.message()),
                    (
                        LifecycleOp::Create,
                        ErrorCode::AlreadyExists,
                        // どこで当たっても正しい、場所を言わない文言（#5648）。
                        "a container id differing only in case is already in use"
                    ),
                    "{isolation}"
                );
                assert!(!scene.vm_dir_path("Web").exists(), "{isolation}");
                assert!(
                    !scene.marker().exists(),
                    "{isolation}: no keeper is spawned"
                );
            };

            let scene = Scene::new("cvbundle");
            std::fs::create_dir(scene.share().join("web")).expect("web");
            refused(&scene, "vm");

            let scene = Scene::new("cvrecord");
            let record = scene.share().parent().expect("keeper dir").to_path_buf();
            let generation = Generation::random().expect("generation");
            members::store(&record, [(generation, &cid("web"))].into_iter()).expect("store");
            refused(&scene, "vm");

            for isolation in ["shared-vm", "vm"] {
                let scene = Scene::new(&format!("cvdir{}", isolation.len()));
                let web = scene.vm_dir("web", Some("web"));
                refused(&scene, isolation);
                assert!(web.join(VM_ID_FILE_NAME).is_file(), "web is kept");
            }
        }

        /// 前の版で並べて作った、大文字小文字だけ違う ID の kill・delete は、それぞれの経路と保持役へだけ届く（照合は create
        /// だけが行う。IO-5・MAC-4・#5451）。
        #[test]
        fn io5_mac4_5451_existing_case_variants_stay_usable() {
            let ok = |scene: &Scene, argv: &[&str]| {
                let exit = scene.run(argv);
                assert!(matches!(exit, CliExit::Success), "{argv:?}: {exit:?}");
            };
            for other in ["vm", "shared-vm"] {
                let scene = Scene::new(&format!("cvold{}", other.len()));
                let dir = scene.vm_dir("Web", Some("Web"));
                let upper = scene.vm_keeper(&dir, Mode::Answer, true);
                let (kept, lower) = if other == "vm" {
                    let web = scene.vm_dir("web", Some("web"));
                    let keeper = scene.vm_keeper(&web, Mode::Answer, true);
                    (web, keeper)
                } else {
                    let web = scene.share().join("web");
                    std::fs::create_dir(&web).expect("web");
                    (web, scene.keeper(Mode::Answer))
                };
                ok(&scene, &["kill", "Web", "KILL"]);
                ok(&scene, &["delete", "Web"]);
                assert!(!dir.exists() && kept.is_dir(), "{other}: only Web is gone");
                ok(&scene, &["delete", "web"]);
                assert!(!kept.exists(), "{other}: web is gone");
                for (keeper, id) in [(upper, "Web"), (lower, "web")] {
                    let sent = keeper.finish_all().registry;
                    assert_eq!(sent, [Request::Unregister(cid(id))], "{other}");
                }
            }
        }

        /// vm 用ディレクトリの照合は、ID が無い・途中まで・通常ファイルでない・名前と合わない項目を数えず、関係の無い ID
        /// と綴りまで同じ ID を断らない（IO-5・#5451）。
        #[test]
        fn io5_5451_case_check_skips_unusable_vm_dirs() {
            let scene = Scene::new("cvskip");
            let (global, _) = scene.global(&[]);
            let locks = keeper_base(&global).expect("keeper base");
            check_vm_case_free(&locks, "Web").expect("no vm dirs");
            scene.vm_dir("none", None);
            scene.vm_dir("empty", Some(""));
            scene.vm_dir("part", Some("we"));
            scene.vm_dir("moved", Some("web"));
            let id_dir = scene.vm_dir("dirid", None).join(VM_ID_FILE_NAME);
            std::fs::create_dir(id_dir).expect("a directory as the id");
            let dirs = scene.dir.join("s").join(VM_DIRS_NAME);
            std::fs::write(dirs.join("file"), "web").expect("stray file");
            check_vm_case_free(&locks, "Web").expect("nothing usable is named web");
            scene.vm_dir("web", Some("web"));
            for id in ["web", "webs", "We"] {
                check_vm_case_free(&locks, id).expect(id);
            }
            let e = check_vm_case_free(&locks, "WEB").expect_err("web is in use");
            assert_eq!(e.code(), ErrorCode::AlreadyExists);
        }

        /// 大文字小文字だけ違う ID は、FS が区別するかによらず同じロックファイルで直列になる（IO-5・#5451）。
        #[test]
        fn io5_5451_case_variants_share_the_id_lock() {
            let scene = Scene::new("cvlock");
            let (global, _) = scene.global(&[]);
            let locks = keeper_base(&global).expect("keeper base");
            let _held = IdLock::acquire(&locks, "Web", Duration::ZERO).expect("free");
            let e = IdLock::acquire(&locks, "web", Duration::ZERO)
                .err()
                .expect("busy");
            assert_eq!((e.code(), e.message()), (ErrorCode::Timeout, ID_LOCK_BUSY));
            // 区別しない FS では名前が違っても上は通るので、1 つの綴りに決まることを名前で見る。
            let names: Vec<_> = std::fs::read_dir(locks.join(ID_LOCKS_DIR_NAME))
                .expect("locks")
                .map(|e| e.expect("entry").file_name())
                .collect();
            assert_eq!(names, ["web"]);
        }

        /// 置き場 `@vm-keeper-vm` を group / other が使えるなら、vm の create は `PERMISSION_DENIED` で断り、何も作らない。
        /// vm 用ディレクトリが既に在る ID も同じ。読めるだけの置き場では delete を断らない。書ける置き場（sticky なし）は
        /// `KeeperClient::new` の検査が delete も断る（MAC-4・SEC-1・#5451）。
        #[test]
        fn mac4_sec1_5451_vm_create_refuses_an_open_vm_dirs() {
            use std::os::unix::fs::PermissionsExt as _;
            let scene = Scene::new("vmopen");
            let b = scene.bundle(CONFIG);
            let b_arg = b.to_str().expect("utf-8");
            let old = scene.vm_dir("old", Some("old"));
            let dirs = old.parent().expect("parent");
            let chmod = |mode| {
                std::fs::set_permissions(dirs, std::fs::Permissions::from_mode(mode))
                    .expect("chmod");
            };
            for mode in [0o710, 0o701, 0o1777, 0o770, 0o755] {
                chmod(mode);
                for id in ["c1", "old"] {
                    let exit = scene.run(&["create", "--isolation", "vm", "--bundle", b_arg, id]);
                    let CliExit::Runtime(e) = exit else {
                        panic!("{mode:o}: an open @vm-keeper-vm must be refused: {exit:?}");
                    };
                    assert_eq!(
                        (e.op(), e.code(), e.message()),
                        (
                            LifecycleOp::Create,
                            ErrorCode::PermissionDenied,
                            VM_DIRS_MODE
                        ),
                        "{mode:o} {id}"
                    );
                }
                assert!(!scene.vm_dir_path("c1").exists(), "{mode:o}");
                assert!(!scene.marker().exists(), "{mode:o}: no keeper is spawned");
            }
            chmod(0o770);
            let exit = scene.run(&["delete", "old"]);
            let CliExit::Runtime(e) = exit else {
                panic!("a writable @vm-keeper-vm must be refused: {exit:?}");
            };
            assert_eq!(e.code(), ErrorCode::PermissionDenied);
            assert!(old.exists());
            chmod(0o755);
            assert!(matches!(scene.run(&["delete", "old"]), CliExit::Success));
            assert!(!old.exists(), "a readable place does not block delete");
        }

        /// 置き場の判定: 自分の所有で group / other に開いていなければ通し、所有者の違いを先に断る（SEC-1・#5451）。
        /// 既に在る 0700 の置き場へは 2 つ目の ID も作れる。
        #[test]
        fn mac4_sec1_5451_vm_dirs_owner_and_mode() {
            for mode in [0o40700, 0o40500, 0o42700] {
                vm_dirs_private(501, 501, mode).expect("private");
            }
            for (uid, mode, want) in [
                (502, 0o40700, VM_DIRS_OWNER),
                (0, 0o40755, VM_DIRS_OWNER),
                (501, 0o40740, VM_DIRS_MODE),
                (501, 0o40702, VM_DIRS_MODE),
            ] {
                let e = vm_dirs_private(uid, 501, mode).expect_err("refused");
                assert_eq!((e.code(), e.message()), (ErrorCode::PermissionDenied, want));
            }
            let scene = Scene::new("vmtwo");
            let (global, _) = scene.global(&[]);
            let locks = keeper_base(&global).expect("keeper base");
            for id in ["c1", "c2"] {
                check_vm_dirs(&locks).expect("absent or made by the cli");
                let dir = make_vm_dir(&locks, id).expect("vm dir");
                assert_eq!(mode_of(dir.parent().expect("parent")), 0o700);
                check_vm_id(&dir, id, false).expect("own id");
                let names: Vec<_> = std::fs::read_dir(&dir)
                    .expect("read vm dir")
                    .map(|e| e.expect("entry").file_name())
                    .collect();
                assert_eq!(names, [VM_ID_FILE_NAME], "no temporary name is left");
            }
        }

        /// ID のファイルは書き終えてから正式な名に現れ、既に在る別の ID のファイルを上書きも削除もしない（MAC-4・#5451）。
        #[test]
        fn mac4_5451_vm_id_is_published_whole_and_never_replaces() {
            let scene = Scene::new("vmidpub");
            let dir = scene.vm_dir("c1", None);
            let (tmp, to) = (dir.join(VM_ID_TMP_NAME), dir.join(VM_ID_FILE_NAME));
            let e = write_vm_id(&dir, "c1", |from, dest| {
                assert_eq!((from, dest), (tmp.as_path(), to.as_path()));
                assert_eq!(std::fs::read_to_string(from).expect("whole id"), "c1");
                assert!(!dest.exists(), "the name appears only when published");
                Err(std::io::Error::other("stopped before publishing"))
            })
            .expect_err("not published");
            assert_eq!(e.kind(), std::io::ErrorKind::Other);
            assert!(!tmp.exists() && !to.exists());

            std::fs::write(&to, "c2").expect("another id");
            let e = write_vm_id(&dir, "c1", publish_vm_id).expect_err("taken");
            assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
            assert_eq!(std::fs::read_to_string(&to).expect("kept"), "c2");
            assert!(!tmp.exists());
        }

        /// 作成途中のクラッシュの残り（空の ID のファイル・一時名だけ）は delete だけが片付ける。途中まで書かれた ID は
        /// 別の ID と見分けられないので delete も断って残す（MAC-4・#5451）。
        #[test]
        fn mac4_5451_vm_delete_reclaims_an_unfinished_id() {
            for (tag, name, body, reclaimed) in [
                ("vmid0", VM_ID_FILE_NAME, "", true),
                ("vmidtmp", VM_ID_TMP_NAME, "c", true),
                ("vmidpart", VM_ID_FILE_NAME, "c", false),
            ] {
                let scene = Scene::new(tag);
                let dir = scene.vm_dir("c1", None);
                std::fs::write(dir.join(name), body).expect("leftover");
                let refused = |exit: CliExit| {
                    let CliExit::Runtime(e) = exit else {
                        panic!("{tag}: must be refused: {exit:?}");
                    };
                    assert_eq!(
                        (e.code(), e.message()),
                        (ErrorCode::FailedPrecondition, VM_ID_MISMATCH),
                        "{tag}"
                    );
                    let left = std::fs::read_to_string(dir.join(name)).expect("kept");
                    assert_eq!(left, body, "{tag}");
                };
                refused(scene.run(&["start", "c1"]));
                let exit = scene.run(&["delete", "c1"]);
                if reclaimed {
                    assert!(matches!(exit, CliExit::Success), "{tag}: {exit:?}");
                    assert!(!dir.exists(), "{tag}: the vm directory is removed");
                } else {
                    refused(exit);
                }
                assert!(!scene.marker().exists(), "{tag}: no keeper is spawned");
            }
        }

        /// 上限の 1 つ手前まで vm 用ディレクトリを置く（`v0`〜。保持役は居ない）。
        fn fill_vm_dirs(scene: &Scene) {
            for i in 0..VM_LIMIT - 1 {
                let id = format!("v{i}");
                scene.vm_dir(&id, Some(&id));
            }
        }

        /// 置き場の直下の項目の数（ファイルを含む）。
        fn vm_entries(scene: &Scene) -> usize {
            std::fs::read_dir(scene.dir.join("s").join(VM_DIRS_NAME))
                .expect("vm dirs")
                .count()
        }

        /// 失敗した create の code と文言。
        fn create_error(exit: CliExit) -> (ErrorCode, String) {
            let CliExit::Runtime(e) = exit else {
                panic!("create must fail: {exit:?}");
            };
            assert_eq!(e.op(), LifecycleOp::Create);
            (e.code(), e.message().to_string())
        }

        /// vm 用ディレクトリが 16 個（作成途中の残りを含む。ファイルは数えない）なら vm の create は
        /// `RESOURCE_EXHAUSTED` で何も作らない。ID の重なりの答えが先で、既定の経路は断らず数えもしない。
        /// 1 つ delete すれば作れる（MAC-4・#5450）。
        #[test]
        fn mac4_5450_vm_create_stops_at_the_limit() {
            assert_eq!(VM_LIMIT, 16);
            let scene = Scene::new("vmlim1");
            let b = scene.bundle(CONFIG);
            let b_arg = b.to_str().expect("utf-8");
            let vm = |id| scene.run(&["create", "--isolation", "vm", "--bundle", b_arg, id]);
            fill_vm_dirs(&scene);
            scene.vm_dir("unfinished", None);
            std::fs::write(scene.dir.join("s").join(VM_DIRS_NAME).join("file"), "").expect("file");

            assert_eq!(
                create_error(vm("c1")),
                (
                    ErrorCode::ResourceExhausted,
                    "too many containers with --isolation vm; delete one and retry".to_string()
                )
            );
            assert!(!scene.vm_dir_path("c1").exists());
            assert_eq!(vm_entries(&scene), VM_LIMIT + 1);
            assert_eq!(create_error(vm("V0")).0, ErrorCode::AlreadyExists);
            assert!(!scene.marker().exists(), "no keeper is spawned");

            scene.share();
            let keeper = scene.keeper(Mode::Answer);
            let exit = scene.run(&["create", "--bundle", b_arg, "d1"]);
            assert!(matches!(exit, CliExit::Success), "{exit:?}");
            assert_eq!(keeper.finish_all().registry, [Request::Register(cid("d1"))]);

            assert!(matches!(scene.run(&["delete", "v0"]), CliExit::Success));
            let _ = std::fs::remove_file(scene.marker());
            let argv = ["create", "--isolation", "vm", "--bundle", b_arg, "c1"];
            let (exit, keeper) = scene.vm_create(&argv, Mode::Answer, true);
            assert!(matches!(exit, CliExit::Success), "{exit:?}");
            keeper.finish_all();
            assert_eq!(create_error(vm("c2")).0, ErrorCode::ResourceExhausted);
        }

        /// 残り 1 枠へ別々の ID の create を同時に通すと、1 つだけが vm 用ディレクトリを作り、ほかは
        /// `RESOURCE_EXHAUSTED`（MAC-4・#5450）。保持役の起動の手前（`body`）で止め、ディレクトリを残す。
        #[test]
        fn mac4_5450_concurrent_vm_creates_do_not_exceed_the_limit() {
            const CREATES: usize = 8;
            let scene = Arc::new(Scene::new("vmlim2"));
            let b = scene.bundle(CONFIG);
            fill_vm_dirs(&scene);
            let start = Arc::new(std::sync::Barrier::new(CREATES));
            let (tx, rx) = std::sync::mpsc::channel();
            for i in 0..CREATES {
                let (scene, start, tx, b) = (
                    Arc::clone(&scene),
                    Arc::clone(&start),
                    tx.clone(),
                    b.clone(),
                );
                std::thread::spawn(move || {
                    let id = format!("c{i}");
                    let b_arg = b.to_str().expect("utf-8");
                    let (global, _) = scene.global(&[]);
                    let argv = ["--isolation", "vm", "--bundle", b_arg, &id];
                    let args =
                        parse_create(argv.iter().map(Into::into).collect()).expect("create args");
                    start.wait();
                    let made = run_with(
                        &global,
                        "create",
                        || create_plan(&global, &args),
                        |_, _, _| Ok(()),
                        |_| Ok(()),
                        || Ok(scene.exe.clone()),
                        None,
                        ID_LOCK_WAIT,
                    );
                    let _ = tx.send(made.map_err(|e| e.into_error().code()));
                });
            }
            drop(tx);
            // スレッドは join せず結果を期限つきで受ける（止まれば試験の失敗。REPAIR-5）。
            let deadline = Instant::now() + Duration::from_secs(60);
            let results: Vec<_> = (0..CREATES)
                .map(|_| {
                    rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
                        .expect("every create must finish in time")
                })
                .collect();
            let made = results.iter().filter(|r| r.is_ok()).count();
            let refused = results
                .iter()
                .filter(|r| **r == Err(ErrorCode::ResourceExhausted))
                .count();
            assert_eq!((made, refused), (1, CREATES - 1), "{results:?}");
            assert_eq!(vm_entries(&scene), VM_LIMIT);
        }

        /// 数の上限のロックが握られている間、vm の create は待ちの期限で `TIMEOUT` になり何も作らない。delete は
        /// このロックを取らずに通る（MAC-4・REPAIR-5・#5450）。
        #[test]
        fn mac4_5450_vm_create_waits_for_the_count_lock_and_delete_does_not() {
            let mut scene = Scene::new("vmlim3");
            scene.id_wait = Duration::from_millis(20);
            let b = scene.bundle(CONFIG);
            let b_arg = b.to_str().expect("utf-8");
            let old = scene.vm_dir("old", Some("old"));
            let (global, _) = scene.global(&[]);
            let locks = keeper_base(&global).expect("keeper base");
            let _held = IdLock::acquire(&locks, "@vm-create", Duration::ZERO).expect("free");
            assert_eq!(
                create_error(scene.run(&["create", "--isolation", "vm", "--bundle", b_arg, "c1"])),
                (
                    ErrorCode::Timeout,
                    "another create with --isolation vm is still in progress".to_string()
                )
            );
            assert!(!scene.vm_dir_path("c1").exists());
            assert!(!scene.marker().exists(), "no keeper is spawned");
            assert!(matches!(scene.run(&["delete", "old"]), CliExit::Success));
            assert!(!old.exists());
        }

        /// 保持役が起動できずに失敗した vm の create は vm 用ディレクトリを消し、残り 1 枠を使い切らない（MAC-4・#5450）。
        #[test]
        fn mac4_5450_failed_vm_create_gives_its_slot_back() {
            let scene = Scene::new("vmlim4");
            std::fs::write(&scene.exe, "#!/bin/sh\nexit 3\n").expect("script");
            let b = scene.bundle(CONFIG);
            let b_arg = b.to_str().expect("utf-8");
            fill_vm_dirs(&scene);
            for id in ["c1", "c2"] {
                assert_eq!(
                    create_error(scene.run(&[
                        "create",
                        "--isolation",
                        "vm",
                        "--bundle",
                        b_arg,
                        id
                    ])),
                    (
                        ErrorCode::NotFound,
                        "the vm keeper exited before becoming ready (exit=3)".to_string()
                    )
                );
                assert!(!scene.vm_dir_path(id).exists(), "{id}");
                assert_eq!(vm_entries(&scene), VM_LIMIT - 1);
            }
        }

        /// vm 用ディレクトリの置き場 `@vm-keeper-vm` が symlink なら辿らずに `INTERNAL` で断り、無ければ既定の経路
        /// （MAC-4・#5437）。
        #[test]
        fn mac4_5437_vm_dirs_symlink_is_refused() {
            use std::os::unix::fs::DirBuilderExt as _;
            let scene = Scene::new("vmlk5");
            let (global, _) = scene.global(&[]);
            let locks = keeper_base(&global).expect("keeper base");
            assert_eq!(vm_dir(&locks, "c1").expect("no vm dirs"), None);
            let real = scene.dir.join("real-vm");
            let digest = super::super::super::image_refs::sha256_hex(b"c1");
            std::fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(real.join(&digest[..16]))
                .expect("real vm dir");
            std::os::unix::fs::symlink(&real, scene.dir.join("s").join(VM_DIRS_NAME))
                .expect("symlink");
            let e = vm_dir(&locks, "c1").expect_err("a symlinked @vm-keeper-vm");
            assert_eq!(e.code(), ErrorCode::Internal);
        }
    }
}

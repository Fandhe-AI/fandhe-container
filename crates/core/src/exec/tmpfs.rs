//! rootfs 配下への tmpfs マウント（SUP-12・TASK-169.2・MS-9。`--shm-size` / `--tmpfs`）。
//!
//! # 役割と呼び出し文脈
//!
//! supervisor の `container_options` が解析した [`TmpfsMountSet`] を、`crate::exec` の最小実行フローの
//! 「[`prepare_rootfs`](super::prepare_rootfs) の後・[`pivot_root`](super::pivot_root) の前」で実マウントする。`/dev/shm` を含む
//! 場合は [`create_default_devices`](super::create_default_devices) の後に呼び、その結果（[`DeviceReport`]）を渡す。
//! `create_default_devices` が rootfs の `dev` に専用の tmpfs を載せるため、先に `/dev/shm` を載せると `dev` の tmpfs に覆い
//! 隠される。この順序は `check_dev_order` が証跡で強制する。
//!
//! ```text
//! prepare_rootfs -> create_default_devices（dev に tmpfs → ノード → symlink → pts に devpts → ptmx）-> DeviceReport
//!   -> mount_tmpfs(&isolation, &prepared, Some(&report), &set) -> pivot_root
//! ```
//!
//! # 契約
//!
//! - **`/dev` 配下の順序の証跡**: `/dev` 配下の宛先（既定の `/dev/shm` 等）を含む集合は、同じ rootfs に対する
//!   `create_default_devices` の結果を要求し、rootfs の `dev` が今もその tmpfs のルート（`st_dev`・`st_ino`）であることを
//!   確かめてから何かを作る。証跡なし・別の rootfs の結果・`dev` の差し替えは `FailedPrecondition` で拒否する
//! - **既定の `/dev/shm`**: `--shm-size` 未指定時の既定 64 MiB は集合側（`TmpfsMountSet::ensure_default_dev_shm`）が足す。本段は
//!   既定の件と利用者指定の件を区別せず、同じ検証・後始末を通す
//! - **fd 起点**: [`PreparedRootfs`] の新しい mount top の fd から、正規化済みのマウント先を 1 要素ずつ
//!   `O_PATH|O_DIRECTORY|O_NOFOLLOW` で辿る。存在しない要素は 0755（umask に依らない）で作り、同じ方法で開き直す。symlink・非ディレクトリは
//!   `path_symlink_or_not_directory` の違反記録付きで拒否する（rootfs の外へマウントしない）。マウント先は検証済みの fd
//!   のまま新マウント API へ渡し（`move_mount(2)` の空パス + fd 指定）、`mount(2)`・パス文字列（`/proc/thread-self/fd/N` を
//!   含む）・`data` 文字列を使わない
//! - **ホストへ伝播させない**: マウント直前に対象マウントが shared propagation でないことを確認する
//! - **移動検査**: fd 固定後にマウント先（または祖先）が改名・移動・削除されていないことを、マウント直前に fd
//!   の現在の位置で確かめる（`mount_proc` と同じ `fd_still_at`。`target_moved` の違反記録付きで拒否）。移動後の実体へ
//!   マウントして rootfs 内の別の場所を覆わないようにする
//! - **フラグ・オプション**: `nosuid`・`nodev` は常に付与し外せない。`mode`・`size`・`ro` は型付きフィールドから
//!   `fsconfig(2)` へキー単位で渡し（値は整数から生成）、利用者文字列は渡さない。`fsmount(2)` が返す fd が自分の
//!   マウントを一意に指す
//! - **対応カーネル**: Linux 5.2 以降（`fsopen`・`fsconfig`・`fsmount`・`move_mount`）。未対応（`ENOSYS`）は `mount(2)` へ
//!   縮退せず、`unimplemented` で拒否する（fail-closed）
//! - **事後条件**: マウント後に同じ要素を開き直し（作成はしない）、`statfs` が tmpfs であること、マウント前に
//!   固定した fd とは別のマウントであること、さらに **自分のマウント（`fsmount` の fd）と同じマウント ID**
//!   であることを確かめる（fail-closed。固定後に名前の位置が差し替えられていれば検出する）
//! - **エラー message**: マウント先を message に入れるときは、違反記録（`ViolationSubject`）と同じ
//!   エスケープ（Cc・Cf・Zl・Zp の文字・`\\`）と切り詰め（256 文字）を通す（ログ注入の防止）
//! - **失敗時の後始末**: rootfs はホスト上のディレクトリの bind mount のため、自動作成した
//!   マウント先ディレクトリはプロセスを破棄しても残る。失敗時は、この呼び出しでマウントした tmpfs を逆順に
//!   `umount2(MNT_DETACH)` で外し、この呼び出しの `mkdirat` が成功した要素だけを逆順に `unlinkat(AT_REMOVEDIR)` で削除する
//!   （空ディレクトリしか消えないため、既存の内容は消さない）。後始末は最善努力で、元の
//!   エラー（code・stage・violation）を保って返す。fd 固定後に第三者が改名した要素は追跡しない。呼び出し後も
//!   プロセスは破棄する（`crate::exec` のモジュール doc の契約）。自分のマウントは付け替え直後に fd を
//!   保持するため、事後検証に通らなかった件も外せる。umount は fd を直接指す syscall が無いため `/proc/thread-self/fd/N`
//!   経由になり、`/proc` が見えない等で **umount に失敗したら黙らず**、元のエラーの message に
//!   `; cleanup failed: umount2(<dest>) failed: <reason>` を併記する（失敗するとマウント先ディレクトリの削除も `EBUSY` で
//!   残るため、成功を装わない。REPAIR-4）。ディレクトリ削除の失敗は併記せず打ち切る（umount が成功していれば
//!   残るのは自分で作った空ディレクトリだけのため）
//! - **同一スレッド**: `MountIsolation::establish` と同じスレッドで呼ぶ
//!
//! # 呼び出し元と未対応（REPAIR-3: 実装済みを装わない）
//!
//! 本番 launcher・CLI からの `--shm-size`・`--tmpfs` の配線（TASK-79・TASK-169）は実装済み。OCI `mounts[]` の bind 以外の種類は
//! 拒否のまま（bind は `mount_binds`、sysfs は `exec::mount_sysfs` が担う。TASK-29 追補）。暗黙の供給済み項目に一致する
//! tmpfs は start が読み飛ばすだけで、ここでは載せ直さない（#2347 の A-2）。
//!
//! # 単体テストの安全策
//!
//! 新マウント API は `cfg(test)` では dry-run に差し替わる（`mount_tmpfs_syscall`）。実機での挙動は結合試験
//! `tests/tmpfs_mount.rs`（`-- --ignored`）で確認する。マウントの失敗は `tests::MOUNT_FAIL` で注入できる（SEC-2・REPAIR-12）。

use std::ffi::{CString, OsStr};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::path::PathBuf;

use crate::sys::{self, SysError};
use crate::tmpfs::{TmpfsMountSet, TmpfsMountSpec};
use crate::traits::types::ErrorCode;

use super::bind_mounts::create_dir_proven;
use super::devices::DevMountIdentity;
use super::{
    DeviceReport, ExecError, IsolationStage, MountIsolation, PreparedRootfs, ViolationReason,
    ViolationSubject, fd_still_at, mount_is_shared, open_error,
};

/// 結合試験専用の入口 [`mount_tmpfs_with_attach_hook`] が、検査後・付け替え前に呼ぶ処理の型。
type AttachHook<'a> = &'a dyn Fn();

const STAGE: IsolationStage = IsolationStage::MountTmpfs;

/// 作成するマウント先ディレクトリのモード。
pub(super) const DIR_MODE: u32 = 0o755;

/// 適用した tmpfs 1 件の結果。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TmpfsMountOutcome {
    /// コンテナ内のマウント先（正規化済み）。
    pub destination: String,
    /// 指定したサイズ（バイト）。`None` はカーネル既定。
    pub size: Option<u64>,
    /// 読み取り専用でマウントしたか。
    pub read_only: bool,
    /// 実行を許したか（偽なら `noexec`）。
    pub exec: bool,
}

/// [`mount_tmpfs`] の成功結果（将来の拡張に備えた非網羅の構造体）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TmpfsReport {
    /// 指定順に適用した結果。
    pub mounts: Vec<TmpfsMountOutcome>,
}

/// `set` の tmpfs を rootfs（`prepared` の新しい mount top）配下へ指定順にマウントする。
///
/// [`MountIsolation`] の証跡が現在の状態と一致しなければ副作用なしに拒否する（fail-closed）。
/// `devices` は同じ rootfs に対する [`create_default_devices`](super::create_default_devices) の結果で、
/// `set` に `/dev` 配下の宛先（既定の `/dev/shm` 等）があるときは必須になる（`check_dev_order`）。
/// 詳細な契約はモジュール doc を参照。
pub fn mount_tmpfs(
    isolation: &MountIsolation,
    prepared: &PreparedRootfs,
    devices: Option<&DeviceReport>,
    set: &TmpfsMountSet,
) -> Result<TmpfsReport, ExecError> {
    isolation.verify_caller(STAGE)?;
    check_dev_order(prepared.new_root(), set, devices)?;
    mount_tmpfs_at(
        prepared.new_root(),
        set,
        &|dir| mount_is_shared(dir, STAGE),
        &|| {},
    )
}

/// 結合試験専用: [`mount_tmpfs`] と同じ検査・マウントを行い、各件の「移動検査の後・付け替えの直前」で `hook`
/// を呼ぶ（SUP-12・TASK-169 追補。検査後にマウント先を差し替えられても別の場所へ載らないことを、
/// 実マウントで決定的に照合するため）。検証は緩めず、検査後に任意処理を挟むだけ。`exec-test-support`
/// feature を付けたビルドにだけ存在し、通常の利用者は呼ばない。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn mount_tmpfs_with_attach_hook(
    isolation: &MountIsolation,
    prepared: &PreparedRootfs,
    devices: Option<&DeviceReport>,
    set: &TmpfsMountSet,
    hook: &dyn Fn(),
) -> Result<TmpfsReport, ExecError> {
    isolation.verify_caller(STAGE)?;
    check_dev_order(prepared.new_root(), set, devices)?;
    mount_tmpfs_at(
        prepared.new_root(),
        set,
        &|dir| mount_is_shared(dir, STAGE),
        hook,
    )
}

/// 結合試験専用: `check_dev_order` だけを省いて [`mount_tmpfs`] と同じ検査・マウントを行う。結合試験 `tests/tmpfs_mount.rs`
/// は rootless でも `create_default_devices` に依存しない構成（素の `dev` ディレクトリ）で動かすため、その上で既定の
/// `/dev/shm` の実マウント（フラグ・サイズ・モード）を照合するのに使う。本番の起動順（`create_default_devices` →
/// `mount_tmpfs`）の代わりにはならない。`exec-test-support` feature を付けたビルドにだけ存在し、通常の利用者は呼ばない。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn mount_tmpfs_over_bare_dev_for_test(
    isolation: &MountIsolation,
    prepared: &PreparedRootfs,
    set: &TmpfsMountSet,
) -> Result<TmpfsReport, ExecError> {
    isolation.verify_caller(STAGE)?;
    mount_tmpfs_at(
        prepared.new_root(),
        set,
        &|dir| mount_is_shared(dir, STAGE),
        &|| {},
    )
}

/// `/dev` 配下の宛先を載せる順序の検査（SUP-12・CORE-1）。副作用は持たない。
///
/// `create_default_devices` は rootfs の `dev` に専用の tmpfs を載せるため、それより先に `/dev/shm` 等を載せると、
/// ホスト側の rootfs に `dev/shm` を作ってそこへ tmpfs を載せた後で `/dev` の tmpfs に覆い隠され、ホストに空の
/// ディレクトリが残り、コンテナから `/dev/shm` が消える。これを順序の証跡で防ぐ: `set` に `/dev` 配下の宛先が
/// あるときは、`devices`（同じ rootfs に対する `create_default_devices` の結果）を要求し、rootfs の `dev` が今も
/// その呼び出しが載せた tmpfs のルート（[`DeviceReport`] に記録した `st_dev`・`st_ino`）であることを確かめる。
/// `devices` が無い・別の rootfs の結果・`dev` が差し替えられた／重ねて覆われた場合は `FailedPrecondition` で
/// 拒否する（fail-closed）。`/dev` 配下の宛先が無い集合では `devices` を見ない。
pub(super) fn check_dev_order(
    root: BorrowedFd<'_>,
    set: &TmpfsMountSet,
    devices: Option<&DeviceReport>,
) -> Result<(), ExecError> {
    let under_dev = set
        .mounts()
        .iter()
        .any(|m| m.destination.as_str().starts_with("/dev/"));
    if !under_dev {
        return Ok(());
    }
    check_dev_evidence(
        root,
        devices,
        STAGE,
        "tmpfs mounts under /dev require create_default_devices to run first on the same rootfs",
    )
}

/// `/dev` 配下へ載せる段の順序の証跡の検査の本体（[`check_dev_order`] と bind の段〔`exec::mount_binds`〕が共有）。
///
/// `devices` が無ければ `missing` を、別の rootfs の結果・`dev` の差し替え／重ね覆いは固定文言で `FailedPrecondition` にする。
pub(super) fn check_dev_evidence(
    root: BorrowedFd<'_>,
    devices: Option<&DeviceReport>,
    stage: IsolationStage,
    missing: &str,
) -> Result<(), ExecError> {
    let order_error = |msg: &str| ExecError::new(ErrorCode::FailedPrecondition, stage, msg);
    let Some(devices) = devices else {
        return Err(order_error(missing));
    };
    let dev = sys::open_dir_path_nofollow(Some(root), c"dev").map_err(|_| {
        order_error("the rootfs /dev is not the tmpfs mounted by create_default_devices")
    })?;
    if DevMountIdentity::of(&dev, stage)? != devices.dev_mount {
        return Err(order_error(
            "the rootfs /dev is not the tmpfs mounted by create_default_devices",
        ));
    }
    Ok(())
}

/// [`mount_tmpfs`] の証跡検証後の本体。`root` は rootfs（新しい mount top）の fd、`is_shared` は
/// マウント先が shared propagation かの判定（単体テストは host の mountinfo に依存しないよう差し替える）。
/// `before_attach` は移動検査の後・付け替えの直前に呼ぶ（本番は空。結合試験専用の入口だけが差し込む）。
fn mount_tmpfs_at(
    root: BorrowedFd<'_>,
    set: &TmpfsMountSet,
    is_shared: &dyn Fn(&OwnedFd) -> Result<bool, ExecError>,
    before_attach: AttachHook<'_>,
) -> Result<TmpfsReport, ExecError> {
    let rootfs = root_display(root);
    // 件数は `TmpfsMountSet`（`TMPFS_MAX_MOUNTS` 以下）で上限が決まっている。
    let mut mounts = Vec::with_capacity(set.mounts().len());
    let mut applied: Vec<Applied<'_>> = Vec::with_capacity(set.mounts().len());
    for spec in set.mounts() {
        let mut state = Applied {
            names: spec
                .destination
                .as_str()
                .split('/')
                .filter(|e| !e.is_empty())
                .map(OsStr::new)
                .collect(),
            created: Vec::new(),
            mounted: None,
        };
        let result = apply_one(root, &rootfs, spec, &mut state, is_shared, before_attach);
        applied.push(state);
        if let Err(e) = result {
            let failures = roll_back(root, &rootfs, &applied);
            return Err(with_rollback_failures(e, &failures));
        }
        mounts.push(TmpfsMountOutcome {
            destination: spec.destination.as_str().to_owned(),
            size: spec.size.map(|s| s.bytes()),
            read_only: spec.read_only,
            exec: spec.exec,
        });
    }
    Ok(TmpfsReport { mounts })
}

/// 1 件の適用で rootfs・mount namespace に加えた変更の記録（失敗時の [`roll_back`] が使う）。
pub(super) struct Applied<'a> {
    /// マウント先の要素列（正規化済み）。
    pub(super) names: Vec<&'a OsStr>,
    /// この呼び出しの `mkdirat` が成功した要素の添字（昇順。既存・競合で先に作られた要素は含めない）。
    pub(super) created: Vec<usize>,
    /// 付け替えた「自分のマウントのルート」を指す fd（`fsmount` の戻り値。付け替え直後に保持し、事後検証に
    /// 通らなくても失敗時の後始末が外せる。付け替え前は `None`）。
    pub(super) mounted: Option<OwnedFd>,
}

/// 後始末で umount に失敗した 1 件（宛先の表示形と失敗理由）。元のエラーへの併記に使う。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RollbackFailure {
    /// [`display_destination`] を通した宛先（エスケープ・切り詰め済み）。
    pub(super) destination: String,
    /// 失敗理由。
    pub(super) error: SysError,
}

/// 後始末の umount 失敗を、元のエラーの message に併記する（`code`・`stage`・`violation` は保つ）。
///
/// 件数は集合側の上限で抑えられている。失敗が無ければ `err` をそのまま返す。
pub(super) fn with_rollback_failures(
    mut err: ExecError,
    failures: &[RollbackFailure],
) -> ExecError {
    for f in failures {
        err.message.push_str(&format!(
            "; cleanup failed: umount2({}) failed: {}",
            f.destination,
            super::describe(f.error)
        ));
    }
    err
}

/// 失敗時の後始末（最善努力）。新しい順に、マウントした tmpfs を外してから、作成した要素を深い順に消す。
///
/// 解除するのは、付け替え時に得た自分のマウントの fd が指すマウントだけで、名前から開き直した先は
/// 解除しない（適用後に名前の位置が差し替わっていても、別のマウントを外さない）。作成した要素は `root` から名前で辿り
/// （symlink は辿らない）、`unlinkat(AT_REMOVEDIR)` は空ディレクトリしか消さないため既存の内容は壊さない。
/// 途中で失敗した件はそこで打ち切り、残りの件は続ける。
///
/// umount の失敗は戻り値で返し、呼び出し元が [`with_rollback_failures`] で元のエラーに併記する（黙って捨てない。
/// fd を直接指す umount が無く `/proc/thread-self/fd/N` 経由のため、`/proc` が見えないと失敗する）。
/// ディレクトリ削除の失敗は返さない。
pub(super) fn roll_back(
    root: BorrowedFd<'_>,
    rootfs: &std::path::Path,
    applied: &[Applied<'_>],
) -> Vec<RollbackFailure> {
    use std::os::unix::ffi::OsStrExt as _;
    let mut failures = Vec::new();
    for state in applied.iter().rev() {
        if let Some(dir) = &state.mounted {
            let destination = display_destination(&format!(
                "/{}",
                state
                    .names
                    .iter()
                    .map(|n| n.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/")
            ));
            let result = CString::new(format!("/proc/thread-self/fd/{}", dir.as_raw_fd()))
                .map_err(|_| SysError::Os(sys::EINVAL))
                .and_then(|target| umount_tmpfs_syscall(&target));
            if let Err(error) = result {
                failures.push(RollbackFailure { destination, error });
            }
        }
        for &index in state.created.iter().rev() {
            let (Some(name), Some(prefix)) = (state.names.get(index), state.names.get(..index))
            else {
                break;
            };
            let Ok(c_name) = CString::new(name.as_bytes()) else {
                break;
            };
            let parent_fd = if prefix.is_empty() {
                None
            } else {
                match open_chain(root, rootfs, prefix, None) {
                    Ok(fd) => Some(fd),
                    Err(_) => break,
                }
            };
            let parent = parent_fd.as_ref().map_or(root, |f| f.as_fd());
            if sys::remove_dir_at(parent, &c_name).is_err() {
                break;
            }
        }
    }
    failures
}

fn apply_one(
    root: BorrowedFd<'_>,
    rootfs: &std::path::Path,
    spec: &TmpfsMountSpec,
    state: &mut Applied<'_>,
    is_shared: &dyn Fn(&OwnedFd) -> Result<bool, ExecError>,
    before_attach: AttachHook<'_>,
) -> Result<(), ExecError> {
    let names = state.names.clone();
    let dir = open_chain(root, rootfs, &names, Some(&mut state.created))?;
    let subject = names.iter().fold(rootfs.to_path_buf(), |p, n| p.join(n));
    if is_shared(&dir)? {
        return Err(ExecError::from_violation_at(
            ViolationReason::TargetOnSharedMount,
            Some(&subject),
            STAGE,
        ));
    }
    // fd 固定後に別プロセスがマウント先（または祖先）を改名・移動・削除していれば拒否する
    // （`mount_proc_at_dir` と同じ検査）。この確認から付け替えまでに移動された場合も、付け替えは固定した fd
    // （検証済みの実体）にしか載らず rootfs の別の場所を覆わない。マウントは呼び出しスレッド専用の
    // mount namespace に閉じ、事後条件（`verify_mounted`）が名前の位置に自分のマウントが無いことを検出して
    // 失敗させ、後始末が自分のマウントを fd で外す。
    if !fd_still_at(&dir, &subject) {
        return Err(ExecError::from_violation_at(
            ViolationReason::TargetMoved,
            Some(&subject),
            STAGE,
        ));
    }
    before_attach();
    let create = sys::TmpfsCreate {
        mode: spec.mode.bits(),
        size: spec.size.map(|s| s.bytes()),
        flags: sys::TmpfsMountFlags {
            read_only: spec.read_only,
            exec: spec.exec,
        },
    };
    // 付け替え直後に自分のマウントの fd を保持する（事後検証に通らなくても後始末が外せる）。
    let mount_fd = mount_tmpfs_syscall(dir.as_fd(), create)
        .map_err(|e| tmpfs_mount_error(e, spec.destination.as_str()))?;
    let mount_fd = &*state.mounted.insert(mount_fd);
    verify_mounted(
        root,
        rootfs,
        &names,
        spec.destination.as_str(),
        &dir,
        mount_fd,
    )
}

/// 新マウント API の失敗をエラーにする。`Unsupported`（`ENOSYS`・対応外アーキテクチャ）は縮退せず
/// `unimplemented` で拒否する（Linux 5.2 以降が必要。SUP-12・TASK-169 追補）。
pub(super) fn tmpfs_mount_error(e: SysError, destination: &str) -> ExecError {
    if matches!(e, SysError::Unsupported) {
        return ExecError::new(
            ErrorCode::Unimplemented,
            STAGE,
            "tmpfs mount requires the new mount API (fsopen, fsconfig, fsmount, move_mount; Linux 5.2 or later)",
        );
    }
    ExecError::from_sys(
        e,
        STAGE,
        &format!("mount(tmpfs on {})", display_destination(destination)),
    )
}

/// 自分が作ったマウント先のディレクトリの mode を、umask に依らず [`DIR_MODE`] に固定する（`mkdirat` の mode は
/// umask で削られ、0077 だとコンテナ内の root 以外が途中の親を辿れない）。名前でなく、開いた fd の実体に当てる。
/// 既に 0755 なら何もしない（chmod を拒む FS で、umask が緩いときに動いていた起動を落とさない）。
pub(super) fn fix_dir_mode(dir: BorrowedFd<'_>) -> Result<(), SysError> {
    use std::os::unix::fs::MetadataExt as _;
    #[cfg(test)]
    if let Some(e) = tests::CHMOD_FAIL.with(|f| f.take()) {
        return Err(e);
    }
    let meta = dir
        .try_clone_to_owned()
        .and_then(|fd| std::fs::File::from(fd).metadata());
    if meta.is_ok_and(|m| m.mode() & 0o777 == DIR_MODE) {
        return Ok(());
    }
    sys::chmod_pinned(dir, DIR_MODE)
}

/// `parent` に無いディレクトリ `name` を作り、自分が作ったときだけ `record` を呼ぶ（SUP-12・SEC-1）。
///
/// 自分の実体と証明できた fd は `Some`（mode は umask に依らず [`DIR_MODE`]。[`create_dir_proven`]）。競合で先に作られたら `None`。
/// `renameat2` の `RENAME_NOREPLACE` に未対応の FS だけは `mkdirat` に戻して `None` を返す。開き直した実体を自分のものと
/// 証明できず、差し替えられた別のディレクトリを緩めうるため、mode は固定しない（umask で削られたまま残る。0077 なら 0700）。
fn create_component(
    parent: BorrowedFd<'_>,
    name: &CString,
    record: impl FnOnce(),
) -> Result<Option<OwnedFd>, ExecError> {
    let e = match create_dir_proven(parent, name) {
        Ok(Some((fd, _, leftover))) => {
            // 消し残しをエラーにする前に記録する（配置済みの実体を後始末が消せるように）。
            record();
            return match leftover {
                None => Ok(Some(fd)),
                Some(detail) => Err(ExecError::new(
                    ErrorCode::FailedPrecondition,
                    STAGE,
                    format!("rmdir(mount target) failed: {detail}"),
                )),
            };
        }
        Ok(None) => return Ok(None),
        Err(e) => e,
    };
    if e.place_unsupported() {
        match sys::mkdir_at(parent, name, DIR_MODE) {
            Ok(()) => record(),
            Err(SysError::Os(sys::EEXIST)) => {}
            Err(e) => return Err(ExecError::from_sys(e, STAGE, "mkdirat(mount target)")),
        }
        #[cfg(test)]
        tests::race("created");
        return Ok(None);
    }
    let what = match e.what {
        "mkdir" => "mkdirat",
        other => other,
    };
    let code = e.errno.map_or(ErrorCode::FailedPrecondition, |errno| {
        ExecError::from_sys(errno, STAGE, what).code
    });
    Err(ExecError::new(
        code,
        STAGE,
        format!("{what}(mount target) failed: {}", e.detail()),
    ))
}

/// `root` から `names` を 1 要素ずつ `O_PATH|O_DIRECTORY|O_NOFOLLOW` で開く。
///
/// - `created` が `Some`: 無い要素を [`create_component`] で作り、作った要素の添字を追記する。失敗しても作った分は
///   残り、呼び出し側が添字で消す。既存・競合で先に作られた要素は追記せず、mode も変えない
/// - `created` が `None`: 作らずに `path_missing` の違反記録付きで拒否する（事後検証・後始末。副作用を持たせない）
pub(super) fn open_chain(
    root: BorrowedFd<'_>,
    rootfs: &std::path::Path,
    names: &[&OsStr],
    mut created: Option<&mut Vec<usize>>,
) -> Result<OwnedFd, ExecError> {
    use std::os::unix::ffi::OsStrExt as _;
    let mut cur: Option<OwnedFd> = None;
    for (index, name) in names.iter().enumerate() {
        let c = CString::new(name.as_bytes()).map_err(|_| {
            ExecError::from_violation_at(ViolationReason::PathContainsNul, Some(rootfs), STAGE)
        })?;
        let parent = cur.as_ref().map_or(root, |f| f.as_fd());
        let next = match sys::open_dir_path_nofollow(Some(parent), &c) {
            Ok(fd) => fd,
            Err(SysError::Os(sys::ENOENT)) if created.is_some() => {
                let record = || {
                    if let Some(list) = created.as_deref_mut() {
                        list.push(index);
                    }
                };
                match create_component(parent, &c, record)? {
                    Some(fd) => fd,
                    // 名前で開き直して種別（symlink・非ディレクトリ）を検証する。自分の実体とは限らないので mode は触らない。
                    None => sys::open_dir_path_nofollow(Some(parent), &c)
                        .map_err(|e| open_error(e, true, rootfs, names).at_stage(STAGE))?,
                }
            }
            Err(e) => return Err(open_error(e, true, rootfs, names).at_stage(STAGE)),
        };
        cur = Some(next);
    }
    cur.ok_or_else(|| {
        ExecError::new(
            ErrorCode::InvalidArgument,
            STAGE,
            "tmpfs mount destination is empty",
        )
    })
}

/// マウント後に同じ要素を名前で開き直し、それが「マウント前に固定した `before` とは別のマウントに属する
/// tmpfs」で、かつ「自分のマウント（`mount_fd`）」そのものであることを確かめる。
///
/// 観測は cfg で差し替わる [`observe_mount`] を介すだけで、`cfg(test)` の分岐は持たない（判定本体
/// [`check_new_tmpfs`] は単体で試験する）。`mount_fd` は呼び出し側が先に `Applied::mounted` へ保持して
/// おり、検証に失敗しても [`roll_back`] が外せる。
pub(super) fn verify_mounted(
    root: BorrowedFd<'_>,
    rootfs: &std::path::Path,
    names: &[&OsStr],
    destination: &str,
    before: &OwnedFd,
    mount_fd: &OwnedFd,
) -> Result<(), ExecError> {
    let after = open_chain(root, rootfs, names, None)?;
    let observed = observe_mount(before, &after, mount_fd)?;
    check_new_tmpfs(observed, destination, STAGE)
}

/// マウント前後の fd の観測値（[`check_new_tmpfs`] の入力）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MountObservation {
    /// 開き直した fd の `statfs.f_type`。
    pub(super) magic: i64,
    /// マウント前に固定した fd が属するマウントの ID。
    pub(super) before_mnt_id: u64,
    /// 開き直した fd が属するマウントの ID。
    pub(super) after_mnt_id: u64,
    /// 自分のマウント（`fsmount` の fd）の ID。
    pub(super) own_mnt_id: u64,
}

#[cfg(not(test))]
fn observe_mount(
    before: &OwnedFd,
    after: &OwnedFd,
    own: &OwnedFd,
) -> Result<MountObservation, ExecError> {
    Ok(MountObservation {
        magic: sys::fs_type(after.as_fd())
            .map_err(|e| ExecError::from_sys(e, STAGE, "fstatfs(tmpfs mount target)"))?,
        before_mnt_id: super::fd_mount_id(before, STAGE)?,
        after_mnt_id: super::fd_mount_id(after, STAGE)?,
        own_mnt_id: super::fd_mount_id(own, STAGE)?,
    })
}

/// dry-run: 実マウントが無いため「別マウントの tmpfs で自分のマウント」を観測したことにする（実機の検証は結合試験で行う）。
#[cfg(test)]
fn observe_mount(
    _before: &OwnedFd,
    _after: &OwnedFd,
    _own: &OwnedFd,
) -> Result<MountObservation, ExecError> {
    Ok(MountObservation {
        magic: sys::TMPFS_MAGIC,
        before_mnt_id: 1,
        after_mnt_id: 2,
        own_mnt_id: 2,
    })
}

/// エラー message に入れるマウント先の表示形。違反記録と同じ `ViolationSubject` のエスケープ（Cc・Cf・Zl・Zp の文字・
/// `\\` を `char::escape_default` 形式へ）と切り詰め（`VIOLATION_SUBJECT_MAX_CHARS` 文字）を通す。
/// マウント先は NUL と `\\` 以外の制御文字（改行・ESC 等）を含み得るため、そのまま入れるとログ注入になる。
pub(super) fn display_destination(destination: &str) -> String {
    ViolationSubject::from_path(std::path::Path::new(destination))
        .as_str()
        .to_owned()
}

/// 事後条件の判定（純関数）。開き直した先が tmpfs で、マウント前とは別のマウントで、かつ自分のマウントで
/// なければ拒否する（rootfs 自体が tmpfs の場合に、マウントが名前の位置に無いのを tmpfs と誤認しないため。
/// 別の tmpfs が名前の位置に差し込まれていても、自分のマウントでなければ通さない）。
///
/// `stage` は失敗を報告する段。`/dev` の tmpfs を載せる `create_default_devices` も同じ判定を
/// 段 `CreateDevices` で再利用する。
pub(super) fn check_new_tmpfs(
    observed: MountObservation,
    destination: &str,
    stage: IsolationStage,
) -> Result<(), ExecError> {
    check_new_mount(observed, sys::TMPFS_MAGIC, "tmpfs", destination, stage)
}

/// [`check_new_tmpfs`] の fs 種別を引数にした共通本体。`expected_magic` は期待する `statfs.f_type`、
/// `fs_label` は message に出す fs 名。`/dev/pts` の devpts（`DEVPTS_MAGIC`）も同じ 3 点判定を
/// 段 `CreateDevices` で再利用する。message の書式は fs 名以外 tmpfs 版と同一。
pub(super) fn check_new_mount(
    observed: MountObservation,
    expected_magic: i64,
    fs_label: &str,
    destination: &str,
    stage: IsolationStage,
) -> Result<(), ExecError> {
    let destination = display_destination(destination);
    if observed.magic != expected_magic {
        return Err(ExecError::new(
            ErrorCode::FailedPrecondition,
            stage,
            format!("the mount at {destination} is not {fs_label} after mount"),
        ));
    }
    if observed.after_mnt_id == observed.before_mnt_id {
        return Err(ExecError::new(
            ErrorCode::FailedPrecondition,
            stage,
            format!("no new mount is present at {destination} after mount"),
        ));
    }
    if observed.after_mnt_id != observed.own_mnt_id {
        return Err(ExecError::new(
            ErrorCode::FailedPrecondition,
            stage,
            format!("the mount at {destination} is not the mount created by this call"),
        ));
    }
    Ok(())
}

/// 違反記録の対象表示用に rootfs の実パスを得る（取れなければ固定文字列）。
pub(super) fn root_display(root: BorrowedFd<'_>) -> PathBuf {
    std::fs::read_link(format!("/proc/thread-self/fd/{}", root.as_raw_fd()))
        .unwrap_or_else(|_| PathBuf::from("<rootfs>"))
}

#[cfg(not(test))]
pub(super) fn mount_tmpfs_syscall(
    target_dir: BorrowedFd<'_>,
    create: sys::TmpfsCreate,
) -> Result<OwnedFd, SysError> {
    sys::mount_tmpfs_on(target_dir, create)
}

/// dry-run: 新マウント API を呼ばず、(付け替え先の fd が指す実体・attr フラグ・`mode`/`size` の表記) を記録し、
/// 付け替え先の fd の複製を「自分のマウント」として返す（実機の挙動は結合試験で確かめる）。
/// `tests::MOUNT_FAIL` に積んだ失敗は、記録の前に 1 回だけ返す（マウント失敗の注入口。SEC-2・
/// REPAIR-12。失敗したマウントは `CALLS` に載らない）。
#[cfg(test)]
pub(super) fn mount_tmpfs_syscall(
    target_dir: BorrowedFd<'_>,
    create: sys::TmpfsCreate,
) -> Result<OwnedFd, SysError> {
    if let Some(e) = tests::MOUNT_FAIL.with(|f| f.take()) {
        return Err(e);
    }
    let resolved = std::fs::read_link(format!("/proc/thread-self/fd/{}", target_dir.as_raw_fd()))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut options = format!("mode={:04o}", create.mode);
    if let Some(size) = create.size {
        options.push_str(&format!(",size={size}"));
    }
    tests::CALLS.with(|c| {
        c.borrow_mut()
            .push((resolved, u64::from(create.flags.attr_bits()), options))
    });
    target_dir
        .try_clone_to_owned()
        .map_err(|_| SysError::Os(sys::EBADF))
}

#[cfg(not(test))]
fn umount_tmpfs_syscall(target: &std::ffi::CStr) -> Result<(), SysError> {
    sys::umount_detach_at(target)
}

/// dry-run: `umount2(2)` を呼ばず、解決した対象を記録する。
#[cfg(test)]
fn umount_tmpfs_syscall(target: &std::ffi::CStr) -> Result<(), SysError> {
    if let Some(e) = tests::UMOUNT_FAIL.with(|f| f.take()) {
        return Err(e);
    }
    let resolved = std::fs::read_link(target.to_string_lossy().as_ref())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    tests::UMOUNTS.with(|c| c.borrow_mut().push(resolved));
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::symlink;

    thread_local! {
        pub(in crate::exec) static CALLS: std::cell::RefCell<Vec<(String, u64, String)>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    thread_local! {
        pub(in crate::exec) static UMOUNTS: std::cell::RefCell<Vec<String>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    thread_local! {
        /// 次の `mount_tmpfs_syscall` に返させる失敗（tmpfs マウント失敗の注入用。1 回で消える。
        /// SEC-2・REPAIR-12）。
        pub(in crate::exec) static MOUNT_FAIL: std::cell::Cell<Option<SysError>> =
            const { std::cell::Cell::new(None) };
    }

    thread_local! {
        /// 次の `umount_tmpfs_syscall` に返させる失敗（後始末の失敗の注入用）。
        pub(in crate::exec) static UMOUNT_FAIL: std::cell::Cell<Option<SysError>> =
            const { std::cell::Cell::new(None) };
    }

    thread_local! {
        /// 次の `fix_dir_mode` に返させる失敗（mode の固定の失敗の注入用。1 回で消える）。
        pub(in crate::exec) static CHMOD_FAIL: std::cell::Cell<Option<SysError>> =
            const { std::cell::Cell::new(None) };
    }

    thread_local! {
        /// `create_dir_proven` の配置（`renameat2`）に返させる失敗（未対応の FS の注入用。`None` に戻すまで続く）。
        pub(in crate::exec) static RENAME_FAIL: std::cell::Cell<Option<SysError>> =
            const { std::cell::Cell::new(None) };
    }

    type Racer = (&'static str, Box<dyn FnOnce()>);
    thread_local! {
        /// 指定した時点で 1 回だけ動く、親へ書ける他者の操作。
        static RACER: std::cell::RefCell<Option<Racer>> = const { std::cell::RefCell::new(None) };
    }

    /// 時点 `at` を待つ他者がいれば動かす。`before place` は配置の直前、`created` は名前が現れた直後。
    pub(in crate::exec) fn race(at: &str) {
        let racer = RACER.with(|r| r.borrow_mut().take_if(|(when, _)| *when == at));
        if let Some((_, act)) = racer {
            act();
        }
    }

    fn set_racer(at: &'static str, act: impl FnOnce() + 'static) {
        RACER.with(|r| *r.borrow_mut() = Some((at, Box::new(act))));
    }

    fn racer_ran() -> bool {
        RACER.with(|r| r.borrow().is_none())
    }

    /// 試験 `name` を umask 0077 の子プロセスで実行し直す。親では子の成功を確かめて `true`、子の中では `false`。
    /// umask はプロセス全体に効くため、並行する試験のある自分の umask は変えない。
    pub(in crate::exec) fn reran_with_umask_077(name: &str) -> bool {
        const MARK: &str = "FANDHE_UMASK_077_CHILD";
        if std::env::var_os(MARK).is_some() {
            return false;
        }
        let scratch = crate::scratch_root::ScratchDir::new(
            "fandhe-umask",
            std::time::Duration::from_secs(10),
        );
        let log = scratch.path().join("child.log");
        let file = std::fs::File::create(&log).expect("log");
        let mut child = std::process::Command::new("sh")
            .args(["-c", "umask 077; exec \"$0\" \"$@\""])
            .arg(std::env::current_exe().expect("current exe"))
            .args(["--exact", name, "--test-threads=1"])
            .env(MARK, "1")
            .stdin(std::process::Stdio::null())
            .stdout(file.try_clone().expect("dup"))
            .stderr(file)
            .spawn()
            .expect("spawn");
        // 相手の終了待ちには期限を設ける（REPAIR-5）。`exec` で置き換わるため、止める相手は試験バイナリ自身。
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let status = loop {
            if let Some(st) = child.try_wait().expect("try_wait") {
                break Some(st);
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let output = std::fs::read_to_string(&log).unwrap_or_default();
        // 名前の誤りで 0 件の成功になっていないことも確かめる。
        assert!(
            status.is_some_and(|st| st.success()) && output.contains("1 passed"),
            "{status:?}\n{output}"
        );
        true
    }

    /// `path` の mode（種別を除く）。
    pub(in crate::exec) fn mode_of(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(path).expect("metadata").mode() & 0o7777
    }

    pub(in crate::exec) fn set_mode(path: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    pub(in crate::exec) fn take_umounts() -> Vec<String> {
        UMOUNTS.with(|c| std::mem::take(&mut *c.borrow_mut()))
    }

    pub(in crate::exec) fn take_calls() -> Vec<(String, u64, String)> {
        CALLS.with(|c| std::mem::take(&mut *c.borrow_mut()))
    }

    /// 排他作成した `ScratchDir` の子（REPAIR-12）。
    pub(in crate::exec) struct Tmp(
        pub(in crate::exec) PathBuf,
        #[allow(dead_code)] // drop で後始末するための guard（#3434・REPAIR-12）。
        crate::scratch_root::ScratchDir,
    );
    impl Tmp {
        pub(in crate::exec) fn new(tag: &str) -> Self {
            let scratch = crate::scratch_root::ScratchDir::new(
                &format!("fandhe-tmpfs-{tag}"),
                std::time::Duration::from_secs(10),
            );
            let p = std::fs::canonicalize(scratch.path())
                .expect("tmp")
                .join("d");
            std::fs::create_dir(&p).expect("mkdir");
            Self(p, scratch)
        }
        pub(in crate::exec) fn fd(&self) -> OwnedFd {
            sys::open_dir_path_nofollow(
                None,
                &CString::new(self.0.to_str().expect("utf8")).expect("c"),
            )
            .expect("open")
        }
    }
    fn set(specs: &[(&str, Option<u64>)]) -> TmpfsMountSet {
        let mut s = TmpfsMountSet::new();
        for (d, size) in specs {
            let size = size.map(|b| crate::tmpfs::TmpfsSize::from_bytes(b).expect("size"));
            s.push(TmpfsMountSpec::new(d, size).expect("spec"))
                .expect("push");
        }
        s
    }

    fn not_shared(_: &OwnedFd) -> Result<bool, ExecError> {
        Ok(false)
    }

    /// SUP-12・TASK-169.2: 指定順に適用し、フラグ・data が具体値で一致し、先を自動作成する。
    #[test]
    fn sup12_task169_2_applies_in_order_and_creates_targets() {
        let tmp = Tmp::new("order");
        let _ = take_calls();
        let fd = tmp.fd();
        let s = set(&[("/dev/shm", Some(65536)), ("/scratch/a", None)]);
        let report = mount_tmpfs_at(fd.as_fd(), &s, &not_shared, &|| {}).expect("mount");
        let calls = take_calls();
        let nosuid_nodev_noexec = 2 | 4 | 8;
        assert_eq!(
            calls,
            vec![
                (
                    tmp.0.join("dev/shm").to_string_lossy().into_owned(),
                    nosuid_nodev_noexec,
                    "mode=1777,size=65536".to_owned()
                ),
                (
                    tmp.0.join("scratch/a").to_string_lossy().into_owned(),
                    nosuid_nodev_noexec,
                    "mode=1777".to_owned()
                ),
            ]
        );
        assert!(tmp.0.join("dev/shm").is_dir());
        assert!(tmp.0.join("scratch/a").is_dir());
        assert_eq!(report.mounts.len(), 2);
        assert_eq!(report.mounts[0].destination, "/dev/shm");
        assert_eq!(report.mounts[0].size, Some(65536));
        assert_eq!(report.mounts[1].size, None);
    }

    /// SUP-12・TASK-29 追補: 既定の `/dev/shm`（64 MiB）も利用者指定と同じ検証経路で適用される。
    #[test]
    fn sup12_task29_default_dev_shm_goes_through_same_path() {
        let tmp = Tmp::new("defshm");
        let _ = take_calls();
        let fd = tmp.fd();
        let mut s = TmpfsMountSet::new();
        s.ensure_default_dev_shm().expect("default");
        let report = mount_tmpfs_at(fd.as_fd(), &s, &not_shared, &|| {}).expect("mount");
        assert_eq!(
            take_calls(),
            vec![(
                tmp.0.join("dev/shm").to_string_lossy().into_owned(),
                2 | 4 | 8,
                "mode=1777,size=67108864".to_owned()
            )]
        );
        assert_eq!(report.mounts[0].destination, "/dev/shm");
        assert_eq!(report.mounts[0].size, Some(67_108_864));
        assert!(!report.mounts[0].read_only);
        assert!(!report.mounts[0].exec);
    }

    /// SUP-12・TASK-169.2: 途中要素が symlink なら rootfs の外へ出さず違反記録付きで拒否する。
    #[test]
    fn sup12_task169_2_rejects_symlink_component() {
        let tmp = Tmp::new("symlink");
        let _ = take_calls();
        std::fs::create_dir_all(tmp.0.join("outside")).expect("outside");
        symlink(tmp.0.join("outside"), tmp.0.join("link")).expect("symlink");
        let fd = tmp.fd();
        let err = mount_tmpfs_at(fd.as_fd(), &set(&[("/link/x", None)]), &not_shared, &|| {})
            .expect_err("symlink");
        assert_eq!(err.stage, IsolationStage::MountTmpfs);
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert_eq!(
            err.violation.as_ref().map(|v| v.reason),
            Some(ViolationReason::PathSymlinkOrNotDirectory)
        );
        assert!(take_calls().is_empty());
        assert!(!tmp.0.join("outside/x").exists());
    }

    /// SUP-12・TASK-169.2: shared propagation 上では mount せずに拒否する。
    #[test]
    fn sup12_task169_2_rejects_shared_mount() {
        let tmp = Tmp::new("shared");
        let _ = take_calls();
        let fd = tmp.fd();
        let err = mount_tmpfs_at(fd.as_fd(), &set(&[("/run", None)]), &|_| Ok(true), &|| {})
            .expect_err("shared");
        assert_eq!(err.stage, IsolationStage::MountTmpfs);
        assert_eq!(
            err.violation.as_ref().map(|v| v.reason),
            Some(ViolationReason::TargetOnSharedMount)
        );
        assert!(take_calls().is_empty());
        // マウント前に拒否した件も、自動作成したマウント先を残さない（外す対象は無い）。
        assert!(!tmp.0.join("run").exists());
        assert_eq!(take_umounts(), Vec::<String>::new());
    }

    /// SUP-12・TASK-169.2: fd 固定後にマウント先が改名されたら、移動後の実体へ mount せず
    /// `target_moved` の違反記録付きで拒否する（propagation 判定の差し込み点で改名して窓を再現する）。
    #[test]
    fn sup12_task169_2_rejects_target_moved_after_pin() {
        let tmp = Tmp::new("moved");
        let _ = take_calls();
        let fd = tmp.fd();
        let (from, to) = (tmp.0.join("run"), tmp.0.join("elsewhere"));
        let err = mount_tmpfs_at(
            fd.as_fd(),
            &set(&[("/run", None)]),
            &|_| {
                std::fs::rename(&from, &to).expect("rename");
                Ok(false)
            },
            &|| {},
        )
        .expect_err("moved");
        assert_eq!(err.stage, IsolationStage::MountTmpfs);
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(
            err.violation.as_ref().map(|v| v.reason),
            Some(ViolationReason::TargetMoved)
        );
        assert_eq!(take_calls(), Vec::new());
    }

    /// SUP-12・TASK-169.2: 事後検証の開き直しは無い要素を作らず `path_missing` で拒否する。
    #[test]
    fn sup12_task169_2_reject_mode_does_not_create_missing() {
        let tmp = Tmp::new("nocreate");
        let fd = tmp.fd();
        let names = [OsStr::new("a"), OsStr::new("b")];
        let err = open_chain(fd.as_fd(), &tmp.0, &names, None).expect_err("missing");
        assert_eq!(err.stage, IsolationStage::MountTmpfs);
        assert_eq!(
            err.violation.as_ref().map(|v| v.reason),
            Some(ViolationReason::PathMissing)
        );
        assert!(!tmp.0.join("a").exists());
        std::fs::create_dir(tmp.0.join("a")).expect("pre-existing a");
        let mut created = Vec::new();
        open_chain(fd.as_fd(), &tmp.0, &names, Some(&mut created)).expect("create");
        assert!(tmp.0.join("a/b").is_dir());
        // 既存の `a` は含めず、自分で作った `b`（添字 1）だけを記録する。
        assert_eq!(created, vec![1]);
    }

    /// SUP-12・TASK-169.2: 後続の件が失敗したら、先にマウントした tmpfs を外し、自動作成した
    /// ディレクトリだけを消す（既存ディレクトリと中身は残す）。
    #[test]
    fn sup12_task169_2_failure_rolls_back_mounts_and_created_dirs() {
        let tmp = Tmp::new("rollback");
        let _ = (take_calls(), take_umounts());
        std::fs::create_dir_all(tmp.0.join("pre")).expect("pre");
        std::fs::write(tmp.0.join("pre/keep"), b"x").expect("keep");
        std::fs::create_dir_all(tmp.0.join("outside")).expect("outside");
        symlink(tmp.0.join("outside"), tmp.0.join("link")).expect("symlink");
        let fd = tmp.fd();
        let s = set(&[("/scratch/a", None), ("/pre/new", None), ("/link/x", None)]);
        let err = mount_tmpfs_at(fd.as_fd(), &s, &not_shared, &|| {}).expect_err("third fails");
        assert_eq!(
            err.violation.as_ref().map(|v| v.reason),
            Some(ViolationReason::PathSymlinkOrNotDirectory)
        );
        assert_eq!(take_calls().len(), 2);
        // 新しい順に外す。
        assert_eq!(
            take_umounts(),
            vec![
                tmp.0.join("pre/new").to_string_lossy().into_owned(),
                tmp.0.join("scratch/a").to_string_lossy().into_owned(),
            ]
        );
        assert!(!tmp.0.join("scratch").exists());
        assert!(!tmp.0.join("pre/new").exists());
        assert_eq!(std::fs::read(tmp.0.join("pre/keep")).expect("keep"), b"x");
        assert!(tmp.0.join("outside").is_dir());
    }

    /// SUP-12・TASK-169.2: 読み取り専用・exec 許可のフラグが反映される。
    #[test]
    fn sup12_task169_2_flags_reflect_spec() {
        let tmp = Tmp::new("flags");
        let _ = take_calls();
        let fd = tmp.fd();
        let mut s = TmpfsMountSet::new();
        let mut spec = TmpfsMountSpec::new("/ro", None).expect("spec");
        spec.read_only = true;
        spec.exec = true;
        s.push(spec).expect("push");
        mount_tmpfs_at(fd.as_fd(), &s, &not_shared, &|| {}).expect("mount");
        // MOUNT_ATTR_RDONLY(1)|NOSUID(2)|NODEV(4)、noexec なし。
        assert_eq!(take_calls().first().map(|c| c.1), Some(1 | 2 | 4));
    }

    /// SUP-12・TASK-169 追補: 検査の後・付け替えの直前に名前の位置が差し替えられても、付け替えは
    /// 固定した実体（改名後の `elsewhere`）に対して行われ、新しく作られた同名の `run` へは行われない。
    #[test]
    fn sup12_task169_attaches_to_the_pinned_entry_not_the_name() {
        let tmp = Tmp::new("pinned");
        let _ = (take_calls(), take_umounts());
        let fd = tmp.fd();
        let (from, to) = (tmp.0.join("run"), tmp.0.join("elsewhere"));
        mount_tmpfs_at(fd.as_fd(), &set(&[("/run", None)]), &not_shared, &|| {
            std::fs::rename(&from, &to).expect("rename");
            std::fs::create_dir(&from).expect("replacement");
        })
        .expect("mount");
        let calls = take_calls();
        assert_eq!(
            calls.iter().map(|c| c.0.clone()).collect::<Vec<_>>(),
            vec![to.to_string_lossy().into_owned()]
        );
        assert_ne!(calls[0].0, from.to_string_lossy());
    }

    /// SUP-12・TASK-169 追補: 付け替え後に名前の位置が自分のマウントでなければ拒否する。
    #[test]
    fn sup12_task169_post_condition_requires_own_mount() {
        let obs = MountObservation {
            magic: 0x0102_1994,
            before_mnt_id: 30,
            after_mnt_id: 31,
            own_mnt_id: 32,
        };
        let err = check_new_tmpfs(obs, "/run", STAGE).expect_err("other tmpfs");
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(err.stage, IsolationStage::MountTmpfs);
        assert_eq!(
            err.message,
            "the mount at /run is not the mount created by this call"
        );
    }

    /// CORE-1・SEC-1: 共通本体 `check_new_mount` は期待 magic と fs 名を引数に取り、3 分岐の message
    /// が devpts 用の表記になる（tmpfs 版と書式は同一）。
    #[test]
    fn core1_1656_check_new_mount_reports_devpts_messages() {
        let obs = |magic, before_mnt_id, after_mnt_id, own_mnt_id| MountObservation {
            magic,
            before_mnt_id,
            after_mnt_id,
            own_mnt_id,
        };
        let stage = IsolationStage::CreateDevices;
        let check = |o| check_new_mount(o, sys::DEVPTS_MAGIC, "devpts", "/dev/pts", stage);
        assert!(check(obs(sys::DEVPTS_MAGIC, 1, 2, 2)).is_ok());
        for (o, msg) in [
            (
                obs(sys::TMPFS_MAGIC, 1, 2, 2),
                "the mount at /dev/pts is not devpts after mount",
            ),
            (
                obs(sys::DEVPTS_MAGIC, 2, 2, 2),
                "no new mount is present at /dev/pts after mount",
            ),
            (
                obs(sys::DEVPTS_MAGIC, 1, 2, 3),
                "the mount at /dev/pts is not the mount created by this call",
            ),
        ] {
            let err = check(o).unwrap_err();
            assert_eq!(err.code, ErrorCode::FailedPrecondition);
            assert_eq!(err.stage, stage);
            assert_eq!(err.message, msg);
        }
    }

    /// SUP-12・TASK-169 追補: 未対応カーネル（`ENOSYS` 由来の `Unsupported`）は縮退せず
    /// `unimplemented` で拒否する。
    #[test]
    fn sup12_task169_unsupported_kernel_is_rejected_as_unimplemented() {
        let err = tmpfs_mount_error(SysError::Unsupported, "/run");
        assert_eq!(err.code, ErrorCode::Unimplemented);
        assert_eq!(err.stage, IsolationStage::MountTmpfs);
        assert!(err.message.contains("Linux 5.2 or later"));
    }

    /// SUP-12・TASK-169.2: 事後条件は「マウント前とは別のマウントに属する tmpfs」だけを通す。
    #[test]
    fn sup12_task169_2_post_condition_requires_new_tmpfs_mount() {
        let obs = |magic, before_mnt_id, after_mnt_id| MountObservation {
            magic,
            before_mnt_id,
            after_mnt_id,
            own_mnt_id: after_mnt_id,
        };
        assert_eq!(
            check_new_tmpfs(obs(0x0102_1994, 30, 31), "/run", STAGE),
            Ok(())
        );
        let err = check_new_tmpfs(obs(0xEF53, 30, 31), "/run", STAGE).expect_err("ext4");
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(err.stage, IsolationStage::MountTmpfs);
        assert_eq!(err.message, "the mount at /run is not tmpfs after mount");
        // rootfs 自体が tmpfs でも、同じマウントのままなら新しいマウントは無い。
        let err = check_new_tmpfs(obs(0x0102_1994, 30, 30), "/run", STAGE).expect_err("same mount");
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(err.message, "no new mount is present at /run after mount");
    }

    /// SUP-12・TASK-169.2・SEC-4: message に入れるマウント先は制御文字をエスケープし 256 文字で切り詰める。
    #[test]
    fn sup12_task169_2_destination_in_messages_is_escaped_and_bounded() {
        assert_eq!(
            display_destination("/a\nINJECTED\u{1b}[31m\r/b"),
            "/a\\nINJECTED\\u{1b}[31m\\r/b"
        );
        let long = format!("/{}", "x".repeat(400));
        assert_eq!(display_destination(&long), format!("/{}", "x".repeat(255)));
        let err = check_new_tmpfs(
            MountObservation {
                magic: 0xEF53,
                before_mnt_id: 1,
                after_mnt_id: 2,
                own_mnt_id: 2,
            },
            "/run\nlevel=error msg=forged",
            STAGE,
        )
        .expect_err("not tmpfs");
        assert_eq!(
            err.message,
            "the mount at /run\\nlevel=error msg=forged is not tmpfs after mount"
        );
    }

    /// SUP-12・TASK-169.2: 後始末は検証済みの fd が指すマウントだけを外し、適用後に名前の位置が
    /// 差し替わっていても、名前から開き直した先は外さない。
    #[test]
    fn sup12_task169_2_roll_back_unmounts_only_the_verified_fd() {
        let tmp = Tmp::new("rbfd");
        let _ = take_umounts();
        std::fs::create_dir_all(tmp.0.join("ours")).expect("ours");
        let fd = tmp.fd();
        let ours = open_chain(fd.as_fd(), &tmp.0, &[OsStr::new("ours")], None).expect("open");
        // 適用後に名前 `ours` が別の実体へ差し替わった状況。
        std::fs::rename(tmp.0.join("ours"), tmp.0.join("moved")).expect("rename");
        std::fs::create_dir_all(tmp.0.join("ours")).expect("replacement");
        let applied = [
            Applied {
                names: vec![OsStr::new("ours")],
                created: Vec::new(),
                mounted: Some(ours),
            },
            // 事後検証に通っていない件は外さない。
            Applied {
                names: vec![OsStr::new("unverified")],
                created: Vec::new(),
                mounted: None,
            },
        ];
        assert!(roll_back(fd.as_fd(), &tmp.0, &applied).is_empty());
        assert_eq!(
            take_umounts(),
            vec![tmp.0.join("moved").to_string_lossy().into_owned()]
        );
        assert!(tmp.0.join("ours").is_dir());
    }

    /// REPAIR-4・SUP-12・TASK-169: 後始末の umount 失敗は黙って捨てず、元のエラー（code・stage・
    /// violation）を保ったまま message に併記する。
    #[test]
    fn repair4_sup12_task169_roll_back_failure_is_appended_to_original_error() {
        let tmp = Tmp::new("rbfail");
        let _ = take_umounts();
        std::fs::create_dir_all(tmp.0.join("outside")).expect("outside");
        symlink(tmp.0.join("outside"), tmp.0.join("link")).expect("symlink");
        let fd = tmp.fd();
        let s = set(&[("/scratch/a", None), ("/link/x", None)]);
        let plain = mount_tmpfs_at(fd.as_fd(), &s, &not_shared, &|| {}).expect_err("symlink");
        // 先頭の後始末で作った scratch は消えているので、同じ条件でもう一度、umount を失敗させて実行する。
        assert!(!plain.message.contains("cleanup failed"));
        UMOUNT_FAIL.with(|f| f.set(Some(SysError::Os(sys::EPERM))));
        let err = mount_tmpfs_at(fd.as_fd(), &s, &not_shared, &|| {}).expect_err("symlink");
        UMOUNT_FAIL.with(|f| f.set(None));
        assert_eq!(err.stage, IsolationStage::MountTmpfs);
        assert_eq!(err.code, plain.code);
        assert_eq!(
            err.violation.as_ref().map(|v| v.reason),
            Some(ViolationReason::PathSymlinkOrNotDirectory)
        );
        assert_eq!(
            err.message,
            format!(
                "{}; cleanup failed: umount2(/scratch/a) failed: Operation not permitted (os error 1)",
                plain.message
            )
        );
    }

    /// SEC-2・REPAIR-12: 注入したマウント失敗は、失敗した件を記録せず、先にマウントした分だけを
    /// 外して自動作成した先を消し、errno 由来の code と message を返す。
    #[test]
    fn sec2_repair12_2248_injected_mount_failure_rolls_back_earlier_mounts() {
        let tmp = Tmp::new("mountfail");
        let _ = take_calls();
        let _ = take_umounts();
        let fd = tmp.fd();
        let s = set(&[("/scratch/a", None), ("/scratch/b", None)]);
        let count = std::cell::Cell::new(0usize);
        let hook = || {
            count.set(count.get() + 1);
            if count.get() == 2 {
                MOUNT_FAIL.with(|f| f.set(Some(SysError::Os(sys::EPERM))));
            }
        };
        let err = mount_tmpfs_at(fd.as_fd(), &s, &not_shared, &hook).expect_err("mount fail");
        MOUNT_FAIL.with(|f| f.set(None));
        assert_eq!(err.stage, IsolationStage::MountTmpfs);
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert!(err.violation.is_none());
        assert_eq!(
            err.message,
            "mount(tmpfs on /scratch/b) failed: Operation not permitted (os error 1)"
        );
        assert_eq!(take_calls().len(), 1);
        assert_eq!(
            take_umounts(),
            vec![tmp.0.join("scratch/a").to_string_lossy().into_owned()]
        );
        assert!(!tmp.0.join("scratch").exists());
    }

    /// REPAIR-4: 併記する宛先は違反記録と同じエスケープを通す（ログ注入の防止）。
    #[test]
    fn repair4_roll_back_failure_destination_is_escaped() {
        let tmp = Tmp::new("rbesc");
        let _ = take_umounts();
        std::fs::create_dir_all(tmp.0.join("ours")).expect("ours");
        let fd = tmp.fd();
        let ours = open_chain(fd.as_fd(), &tmp.0, &[OsStr::new("ours")], None).expect("open");
        let applied = [Applied {
            names: vec![OsStr::new("a\nlevel=error"), OsStr::new("b")],
            created: Vec::new(),
            mounted: Some(ours),
        }];
        UMOUNT_FAIL.with(|f| f.set(Some(SysError::Unsupported)));
        let failures = roll_back(fd.as_fd(), &tmp.0, &applied);
        UMOUNT_FAIL.with(|f| f.set(None));
        assert_eq!(
            failures,
            vec![RollbackFailure {
                destination: "/a\\nlevel=error/b".to_owned(),
                error: SysError::Unsupported,
            }]
        );
        let err = with_rollback_failures(
            ExecError::new(ErrorCode::Internal, STAGE, "orig"),
            &failures,
        );
        assert_eq!(
            err.message,
            "orig; cleanup failed: umount2(/a\\nlevel=error/b) failed: not supported by the kernel or the target architecture"
        );
    }

    /// SUP-12・SEC-1: umask 0077 でも、作った親とマウント先は 0755 になり、既にあったディレクトリの mode は変えない。
    #[test]
    fn sup12_sec1_5613_created_dirs_are_0755_under_umask_077() {
        if reran_with_umask_077(
            "exec::tmpfs::tests::sup12_sec1_5613_created_dirs_are_0755_under_umask_077",
        ) {
            return;
        }
        let tmp = Tmp::new("umask");
        let pre = tmp.0.join("pre");
        std::fs::create_dir(&pre).expect("pre");
        assert_eq!(mode_of(&pre), 0o700, "umask 0077 is in effect");
        set_mode(&pre, 0o711);
        let fd = tmp.fd();
        let s = set(&[("/pre/a/b", None), ("/x", None)]);
        mount_tmpfs_at(fd.as_fd(), &s, &not_shared, &|| {}).expect("mount");
        assert_eq!(mode_of(&pre), 0o711);
        for made in ["pre/a", "pre/a/b", "x"] {
            assert_eq!(mode_of(&tmp.0.join(made)), 0o755, "{made}");
        }
    }

    /// SEC-1: 開く試みと作成の間に他者が先に作ったディレクトリは、mode を変えず、後始末の対象にも入れない。
    #[test]
    fn sec1_5613_dir_created_by_a_racer_keeps_its_mode() {
        let tmp = Tmp::new("mkdirrace");
        let fd = tmp.fd();
        let mut created = Vec::new();
        let theirs = tmp.0.join("theirs");
        set_racer("before place", move || {
            std::fs::create_dir(&theirs).expect("racer mkdir");
            set_mode(&theirs, 0o700);
        });
        let names = [OsStr::new("theirs"), OsStr::new("ours")];
        open_chain(fd.as_fd(), &tmp.0, &names, Some(&mut created)).expect("open");
        assert!(racer_ran());
        assert_eq!(created, vec![1]);
        assert_eq!(mode_of(&tmp.0.join("theirs")), 0o700);
        assert_eq!(mode_of(&tmp.0.join("theirs/ours")), 0o755);
        assert_eq!(entries(&tmp.0), ["theirs"]);
    }

    /// `dir` の中の名前（並べ替え済み。ステージングの消し残しもここに出る）。
    fn entries(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// SEC-1: 作った直後に、親へ書ける者が同じ名前へ別の 0700 のディレクトリを置いても、その mode は変えない。
    /// `renameat2` に未対応の FS で `mkdirat` に戻したときも同じ。
    #[test]
    fn sec1_5613_swapped_in_dir_keeps_its_mode() {
        for (rename_fail, ours) in [(None, 0o755), (Some(SysError::Os(sys::EINVAL)), 0o700)] {
            let tmp = Tmp::new("swap");
            let root = tmp.0.clone();
            std::fs::create_dir(root.join("victim")).expect("victim");
            set_mode(&root.join("victim"), 0o700);
            let victim_ino = ino_of(&root.join("victim"));
            set_racer("created", {
                let root = root.clone();
                move || {
                    // 戻した経路では自分の実体も 0700 にし、mode を固定しないことが見えるようにする。
                    if ours == 0o700 {
                        set_mode(&root.join("d"), ours);
                    }
                    std::fs::rename(root.join("d"), root.join("moved")).expect("move away");
                    std::fs::rename(root.join("victim"), root.join("d")).expect("swap in");
                }
            });
            let fd = tmp.fd();
            let mut created = Vec::new();
            RENAME_FAIL.with(|f| f.set(rename_fail));
            let opened = open_chain(fd.as_fd(), &root, &[OsStr::new("d")], Some(&mut created));
            RENAME_FAIL.with(|f| f.set(None));
            opened.expect("open");
            assert!(racer_ran(), "{rename_fail:?}");
            assert_eq!(created, vec![0], "{rename_fail:?}");
            assert_eq!(ino_of(&root.join("d")), victim_ino);
            assert_eq!(mode_of(&root.join("d")), 0o700, "{rename_fail:?}");
            assert_eq!(mode_of(&root.join("moved")), ours, "{rename_fail:?}");
            assert_eq!(entries(&root), ["d", "moved"]);
        }
    }

    fn ino_of(path: &std::path::Path) -> u64 {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(path).expect("metadata").ino()
    }

    /// SUP-12・SEC-1: `renameat2` に未対応の FS でも起動は通り、作ったものの mode は umask で削られたまま変えない。
    /// 作った分は記録され、後始末で消える。
    #[test]
    fn sup12_sec1_5613_unsupported_rename_falls_back_without_chmod() {
        if reran_with_umask_077(
            "exec::tmpfs::tests::sup12_sec1_5613_unsupported_rename_falls_back_without_chmod",
        ) {
            return;
        }
        for errno in [sys::EINVAL, sys::ENOSYS, sys::EOPNOTSUPP] {
            let tmp = Tmp::new("norename");
            let pre = tmp.0.join("pre");
            std::fs::create_dir(&pre).expect("pre");
            set_mode(&pre, 0o711);
            symlink(&pre, tmp.0.join("link")).expect("symlink");
            let fd = tmp.fd();
            RENAME_FAIL.with(|f| f.set(Some(SysError::Os(errno))));
            let mounted =
                mount_tmpfs_at(fd.as_fd(), &set(&[("/pre/a/b", None)]), &not_shared, &|| {});
            let failed = mount_tmpfs_at(
                fd.as_fd(),
                &set(&[("/gone/x", None), ("/link/x", None)]),
                &not_shared,
                &|| {},
            );
            RENAME_FAIL.with(|f| f.set(None));
            mounted.expect("mount");
            assert_eq!(mode_of(&pre), 0o711);
            assert_eq!(mode_of(&pre.join("a")), 0o700, "errno {errno}");
            assert_eq!(mode_of(&pre.join("a/b")), 0o700, "errno {errno}");
            assert_eq!(entries(&pre), ["a"]);
            assert_eq!(entries(&pre.join("a")), ["b"]);
            failed.expect_err("second entry");
            assert_eq!(entries(&tmp.0), ["link", "pre"], "errno {errno}");
        }
    }

    /// SEC-1・REPAIR-4: 未対応と分からない配置の失敗は `mkdirat` に戻さずに返し、何も残さない。
    #[test]
    fn sec1_repair4_5613_other_rename_failure_is_returned() {
        let tmp = Tmp::new("renamefail");
        let fd = tmp.fd();
        let mut created = Vec::new();
        RENAME_FAIL.with(|f| f.set(Some(SysError::Os(sys::EPERM))));
        let opened = open_chain(fd.as_fd(), &tmp.0, &[OsStr::new("d")], Some(&mut created));
        RENAME_FAIL.with(|f| f.set(None));
        let err = opened.expect_err("rename fails");
        assert_eq!(err.stage, IsolationStage::MountTmpfs);
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert_eq!(
            err.message,
            "rename(mount target) failed: Operation not permitted (os error 1)"
        );
        assert_eq!(created, Vec::<usize>::new());
        assert_eq!(entries(&tmp.0), Vec::<String>::new());
    }

    /// SEC-1・REPAIR-4: mode の固定に失敗したら、作ったディレクトリだけを消し、既存のものは mode も中身も残す。
    #[test]
    fn sec1_repair4_5613_mode_failure_removes_only_created_dirs() {
        let tmp = Tmp::new("chmodfail");
        let _ = take_calls();
        let pre = tmp.0.join("pre");
        std::fs::create_dir(&pre).expect("pre");
        set_mode(&pre, 0o711);
        let fd = tmp.fd();
        CHMOD_FAIL.with(|f| f.set(Some(SysError::Os(sys::EPERM))));
        let err = mount_tmpfs_at(fd.as_fd(), &set(&[("/pre/a/b", None)]), &not_shared, &|| {})
            .expect_err("chmod fails");
        assert_eq!(err.stage, IsolationStage::MountTmpfs);
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert_eq!(
            err.message,
            "chmod(mount target) failed: Operation not permitted (os error 1)"
        );
        assert_eq!(take_calls(), Vec::new());
        assert_eq!(std::fs::read_dir(&pre).expect("read_dir").count(), 0);
        assert_eq!(mode_of(&pre), 0o711);
    }
}

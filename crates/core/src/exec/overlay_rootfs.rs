//! 共有下位層の overlay を rootfs のパスへ組み立てる（OCI-2・SEC-1・SEC-5・#5395）。
//!
//! 呼び出し順は `MountIsolation::establish` → [`mount_overlay_rootfs`] → `prepare_overlay_rootfs` → `pivot_root`（同じスレッド）。
//! 層の fd はすべてここで開く（establish の前に開いた fd は別の mount namespace のマウントを指し、overlay が `EINVAL` で拒む）。
//! 組み立て後の rootfs は `prepare_overlay_rootfs` が通常どおり自己 bind・`nodev`・procfs を載せる。
//!
//! 同じ upper を使う overlay の superblock が残っていれば（ns の fd・渡された fd・切り離したマウント）、組み立てる前に
//! 拒む（[`wait_upper_free`]）。`index=off` のマウント自体は警告だけで通るため（docs/design/shared-rootfs-overlay.md
//! 「restart の窓」。#5468）。
//!
//! 残る穴（REPAIR-3）:
//! - 2 つの組み立てが同時に進むと、どちらも使用中の検査を通りうる。カーネルの印は持ち主を区別しないので、そうして
//!   並んだ overlay の片方が消えると、残りが生きていても空きに見える。並べないことは呼び出し側が守る（start と
//!   restart の再 launch は `BundleLock` を launch の間持つ）
//! - work だけを共有する別の overlay は見つけない。upper と work は対で作り、対のまま渡す

use std::ffi::{CStr, OsString};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant};

use super::rootfs::{check_no_external_hardlinks, check_pinned_rootfs_place, validate_rootfs_path};
use super::{ExecError, IsolationStage, MountIsolation, ViolationReason, fd_mount_id, pin_rootfs};
use crate::sys::{self, MountFlags, OverlayLayers, OverlayMountFlags, OverlayUpperUse};

const STAGE: IsolationStage = IsolationStage::PrepareRootfs;

/// 前の overlay の superblock が消えるのを待つ上限。最後の参照が外れてから消えるまでの遅れだけを吸収する
/// （restart の再 launch は失敗すると再試行されない。SUP-3・REPAIR-5）。
/// 子が待つ間も親の launch の期限（既定は start・restart とも 10 秒）は進むので、それより十分短くする。
const UPPER_FREE_TIMEOUT: Duration = Duration::from_secs(1);
const UPPER_FREE_POLL: Duration = Duration::from_millis(50);

/// overlay の 3 層の絶対パス。work は upper と同じ FS 上の専用ディレクトリ（ほかの overlay と共有しない）。
#[derive(Clone, Copy)]
pub(crate) struct OverlayLayerPaths<'a> {
    pub(crate) lower: &'a Path,
    pub(crate) upper: &'a Path,
    pub(crate) work: &'a Path,
}

/// 呼び出し側が検証の時点で固定した層と rootfs（空の宛先）の fd。
///
/// establish の後にパスから開き直した実体と `(st_dev, st_ino)` を照合し、検証後の差し替えを拒む
/// （fd そのものは establish の前の mount namespace を指すため、overlay へは渡せない）。
#[derive(Clone, Copy)]
pub(crate) struct OverlayPins<'a> {
    pub(crate) lower: BorrowedFd<'a>,
    pub(crate) upper: BorrowedFd<'a>,
    pub(crate) work: BorrowedFd<'a>,
    pub(crate) target: BorrowedFd<'a>,
}

/// 載せた overlay の fd の組（どちらも establish の後の mount namespace で開いた O_PATH）。
#[derive(Debug)]
pub(crate) struct MountedOverlay {
    /// overlay の top。`prepare_rootfs` の後の実体の照合（`verify_pinned`）の基準にする。
    pub(crate) top: OwnedFd,
    /// overlay に覆われた宛先。mnt_id は namespace ごとに違うため、bind の段の照合はこの fd で行う（#5395）。
    pub(crate) covered: OwnedFd,
}

impl MountedOverlay {
    /// `dir` が載せた overlay の top と同じマウントの同じ実体か（top の fd が生きている間、mount ID は再利用されない）。
    pub(super) fn is_top(&self, dir: &OwnedFd) -> Result<bool, ExecError> {
        Ok(fd_mount_id(dir, STAGE)? == fd_mount_id(&self.top, STAGE)?
            && fd_identity(dir.as_fd())? == fd_identity(self.top.as_fd())?)
    }
}

/// `rootfs`（空のディレクトリ）の上へ、`layers` の overlay を載せる。
///
/// - 前提: `isolation` を作ったスレッドで、`prepare_rootfs` の前に呼ぶ。`/` は establish で再帰 private 済み
/// - 前提: lower は展開済みの木で、書き換えない。upper・work は呼び出し側が所有者・権限を決めて作ったもの
/// - 戻り値: 載せた overlay の top と覆われた宛先の fd（[`MountedOverlay`]）
/// - エラー: 検査の拒否は理由つき（`ViolationReason::ROOTFS_OVERLAY_REASONS`。すり替えは `PermissionDenied`）。
///   層の外へつながるハードリンクは `RootfsHasExternalHardlink`（CORE-1）。
///   宛先が shared・固定後に移動した場合は `prepare_rootfs` と同じ理由（[`check_pinned_rootfs_place`]）。
///   syscall の失敗は errno のまま返し縮退しない。
///   接続の後に失敗した場合はマウントが残る（プロセスごと破棄する契約。`crate::exec` のモジュール doc）
pub(crate) fn mount_overlay_rootfs(
    isolation: &MountIsolation,
    rootfs: &Path,
    layers: &OverlayLayerPaths<'_>,
    pins: &OverlayPins<'_>,
) -> Result<MountedOverlay, ExecError> {
    isolation.verify_caller(STAGE)?;
    mount_overlay_rootfs_verified(rootfs, layers, pins)
}

/// [`mount_overlay_rootfs`] の証跡検証後の本体（実機前提の試験が直接呼ぶ）。
fn mount_overlay_rootfs_verified(
    rootfs: &Path,
    layers: &OverlayLayerPaths<'_>,
    pins: &OverlayPins<'_>,
) -> Result<MountedOverlay, ExecError> {
    mount_overlay_rootfs_with_probe(rootfs, layers, pins, sys::probe_overlay_upper)
}

/// [`mount_overlay_rootfs_verified`] の本体。`probe` は使用中の検査（lower・upper を受ける。試験だけが差し替える）。
fn mount_overlay_rootfs_with_probe(
    rootfs: &Path,
    layers: &OverlayLayerPaths<'_>,
    pins: &OverlayPins<'_>,
    probe: impl Fn(BorrowedFd<'_>, BorrowedFd<'_>) -> Result<OverlayUpperUse, sys::SysError>,
) -> Result<MountedOverlay, ExecError> {
    for p in [rootfs, layers.lower, layers.upper, layers.work] {
        validate_rootfs_path(p)?;
    }
    // pin_rootfs は既定の段（MountProc）で返すので、この段へ付け替える（ERR-1・SEC-4）。
    let pin = |p: &Path| {
        pin_rootfs(p)
            .map(|pinned| pinned.dir)
            .map_err(|e| e.at_stage(STAGE))
    };
    let lower = pin(layers.lower)?;
    let upper = pin(layers.upper)?;
    let work = pin(layers.work)?;
    let target = pin(rootfs)?;
    for (opened, pinned) in [
        (&lower, pins.lower),
        (&upper, pins.upper),
        (&work, pins.work),
        (&target, pins.target),
    ] {
        if fd_identity(opened.as_fd())? != fd_identity(pinned)? {
            return Err(rejected(ViolationReason::RootfsOverlayLayerChanged));
        }
    }
    // 副作用（upper の試し書き・カーネルが作る `work/work`・マウント）の前に拒む。この後の移動は、載せた後に
    // 名前から開き直す所（`pin(rootfs)` と `check_mounted_top`）が拒む。
    check_pinned_rootfs_place(&target, rootfs)?;
    check_upper_fs(sys::fs_type(upper.as_fd()).map_err(|e| sys_err(e, "fstatfs(upper)"))?)?;
    let probe = || probe(lower.as_fd(), upper.as_fd());
    wait_upper_free(probe, UPPER_FREE_TIMEOUT)?;
    // 合成ビューでは、lower のリンクの片方を copy-up・削除しただけで名前が `st_nlink` より減り、外部リンクに見える。
    // 層の実体ごとに走査する（CORE-1・#5468）。
    check_layer_hardlinks(&lower, &upper, rootfs, layer_view)?;

    check_upper_user_xattr(&upper)?;
    check_work_entries(&dir_entry_names(&work)?)?;
    let flags = overlay_flags(
        sys::mount_flags(lower.as_fd()).map_err(|e| sys_err(e, "fstatfs(lower)"))?,
        sys::mount_flags(upper.as_fd()).map_err(|e| sys_err(e, "fstatfs(upper)"))?,
    )?;

    let mnt = sys::new_detached_overlay(
        &OverlayLayers {
            lower: lower.as_fd(),
            upper: upper.as_fd(),
            work: work.as_fd(),
        },
        flags,
    )
    .map_err(|e| sys_err(e, "fsmount(overlay)"))?;
    // 自分の overlay が使用中と見えて初めて、作る前の「空き」を信じられる。
    check_upper_held(probe().map_err(|e| sys_err(e, "fsconfig(overlay in-use probe)"))?)?;
    sys::move_mount_empty_path(mnt.as_fd(), target.as_fd())
        .map_err(|e| sys_err(e, "move_mount(overlay)"))?;

    // 名前から開き直し、載せた overlay（fsmount の fd と同じマウント）に着地したことと属性を確かめる
    // （prepare_rootfs も同じ名前で開く）。
    let top = pin(rootfs)?;
    check_mounted_top(
        fd_mount_id(&top, STAGE)? == fd_mount_id(&mnt, STAGE)?,
        sys::fs_type(top.as_fd()).map_err(|e| sys_err(e, "fstatfs(rootfs)"))?,
        sys::mount_flags(top.as_fd()).map_err(|e| sys_err(e, "fstatfs(rootfs)"))?,
        flags,
    )?;
    Ok(MountedOverlay {
        top,
        covered: target,
    })
}

/// upper を使う overlay が無くなるまで、`timeout` を上限に待つ（SEC-1・SUP-3・#5468）。
///
/// 上限を過ぎても使用中なら `RootfsOverlayUpperInUse` で拒む。検査の失敗は待たずにそのまま返す。
fn wait_upper_free(
    probe: impl Fn() -> Result<OverlayUpperUse, sys::SysError>,
    timeout: Duration,
) -> Result<(), ExecError> {
    let deadline = Instant::now() + timeout;
    loop {
        match probe().map_err(|e| sys_err(e, "fsconfig(overlay in-use probe)"))? {
            OverlayUpperUse::Free => return Ok(()),
            OverlayUpperUse::InUse if Instant::now() >= deadline => {
                return Err(rejected(ViolationReason::RootfsOverlayUpperInUse));
            }
            OverlayUpperUse::InUse => std::thread::sleep(UPPER_FREE_POLL),
        }
    }
}

/// 自分の overlay を作った後の upper が、使用中と報告されることを確かめる。
///
/// 報告されないカーネル・FS では [`wait_upper_free`] の「空き」も信じられないので拒む。
fn check_upper_held(upper: OverlayUpperUse) -> Result<(), ExecError> {
    match upper {
        OverlayUpperUse::InUse => Ok(()),
        OverlayUpperUse::Free => Err(rejected(ViolationReason::RootfsOverlayUpperUseUndetectable)),
    }
}

/// lower と upper の実体に、層の外へつながるハードリンクが無いことを確かめる（CORE-1・#5468）。
///
/// `view` は走査する木を返す（本番は [`layer_view`]。単体試験は特権が要らない fd の複製を渡す）。
fn check_layer_hardlinks(
    lower: &OwnedFd,
    upper: &OwnedFd,
    rootfs: &Path,
    view: impl Fn(&OwnedFd) -> Result<OwnedFd, ExecError>,
) -> Result<(), ExecError> {
    check_no_external_hardlinks(&view(lower)?, rootfs, false)?;
    check_no_external_hardlinks(&view(upper)?, rootfs, true)
}

/// overlay が見せるのと同じ、配下のマウントを含まない層の木（切り離した複製）。
///
/// overlay は層のマウントを子マウント抜きで使うため、層の中のマウントに覆われた名前もコンテナから見える。
/// 開いた fd のまま走査すると、覆われた側の外部リンクを見落とす（SEC-1）。ロックされた子マウントがあれば
/// カーネルが `EINVAL` で拒む。
fn layer_view(layer: &OwnedFd) -> Result<OwnedFd, ExecError> {
    let dup = layer
        .try_clone()
        .map_err(|e| ExecError::from_io(&e, STAGE, "dup(overlay layer)"))?;
    let src = sys::verify_bind_source_fd(dup).map_err(|e| match e {
        sys::BindSourceError::Sys(e) => sys_err(e, "fstat(overlay layer)"),
        // 層は `pin_rootfs` がディレクトリとして開いているので、ここへは来ない。
        sys::BindSourceError::NotDirOrRegular { .. } => {
            sys_err(sys::SysError::Os(sys::ENOTDIR), "fstat(overlay layer)")
        }
    })?;
    sys::open_tree_clone_bind(&src, sys::MountTreeScope::MountOnly)
        .map_err(|e| sys_err(e, "open_tree(overlay layer)"))
}

/// fd の `(st_dev, st_ino)`（mount namespace をまたいでも同じ実体なら一致する）。
fn fd_identity(fd: BorrowedFd<'_>) -> Result<(u64, u64), ExecError> {
    use std::os::unix::fs::MetadataExt as _;
    let io = |e: std::io::Error| ExecError::from_io(&e, STAGE, "fstat(overlay layer)");
    let meta = std::fs::File::from(fd.try_clone_to_owned().map_err(io)?)
        .metadata()
        .map_err(io)?;
    Ok((meta.dev(), meta.ino()))
}

fn sys_err(e: sys::SysError, what: &str) -> ExecError {
    ExecError::from_sys(e, STAGE, what)
}

/// 検査の拒否。理由つきにして、子の状態 pipe から親の監査へ届ける（`launch_status::launch_violation`。SEC-4）。
fn rejected(reason: ViolationReason) -> ExecError {
    ExecError::from_violation_at(reason, None, STAGE)
}

/// upper が overlayfs 上なら拒否する（カーネルは `EINVAL` を返すだけで理由が分からないため、先に明示する）。
fn check_upper_fs(upper_fs_type: i64) -> Result<(), ExecError> {
    if upper_fs_type == sys::OVERLAYFS_SUPER_MAGIC {
        return Err(rejected(ViolationReason::RootfsOverlayUpperOnOverlayfs));
    }
    Ok(())
}

/// upper の試し書きに使う属性名（自分が作ったときだけ直後に消す。消せなければエラーで返す）。
const XATTR_PROBE: &CStr = c"user.fandhe.overlay-probe";

/// upper の FS が `user.*` xattr を書けることを試し書きで確かめる（work は同じ FS なので upper で足りる）。
/// 非対応でもカーネルは警告だけで rw の overlay を作り、opaque・redirect が効かず下位層のディレクトリの
/// 削除と作り直しが壊れるため、マウントの前に拒む（`userxattr`。OCI-2・SEC-5）。
/// - 同名の属性が既にある（`EEXIST`）: 触らず（消さず）合格にする。FS が `user.*` を保存できる証拠で、
///   前回の検査が消す前に止まった残りでも、毎回の失敗にしない。他者の属性を消さないため、作成だけで書く
fn check_upper_user_xattr(upper: &OwnedFd) -> Result<(), ExecError> {
    // pin の fd は O_PATH で xattr を書けないので、同じ inode を開き直す（ディレクトリは pin_rootfs が確認済み）。
    let dir =
        sys::reopen_pinned_read_nonblock(upper.as_fd()).map_err(|e| sys_err(e, "open(upper)"))?;
    match sys::create_user_xattr(dir.as_fd(), XATTR_PROBE, b"1") {
        Ok(()) => {}
        Err(sys::SysError::Os(sys::EEXIST)) => return Ok(()),
        Err(e) => return Err(xattr_probe_error(e)),
    }
    // 作成は原子的で、失敗なら何も残らない。ここで消せなければ残るので、成功扱いにせずエラーで返す。
    sys::remove_user_xattr(dir.as_fd(), XATTR_PROBE)
        .map_err(|e| sys_err(e, "fremovexattr(upper probe)"))
}

/// 試し書きの失敗の写し。非対応（`EOPNOTSUPP`）は理由つきの拒否、ほかは errno のまま。
fn xattr_probe_error(e: sys::SysError) -> ExecError {
    if e == sys::SysError::Os(sys::EOPNOTSUPP) {
        return rejected(ViolationReason::RootfsOverlayUpperNoUserXattr);
    }
    sys_err(e, "fsetxattr(upper probe)")
}

/// work は空か、前回の overlay が作った `work` だけを持つこと（カーネルが作り直す）。ほかの中身は、
/// 別用途のディレクトリを渡した誤りとして拒否する（カーネルは `work/` 以外を消さないが共有の兆候）。
fn check_work_entries(names: &[OsString]) -> Result<(), ExecError> {
    if names.iter().any(|n| n != "work") {
        return Err(rejected(ViolationReason::RootfsOverlayWorkNotEmpty));
    }
    Ok(())
}

/// work の直下の名前（最初の 2 件まで。`check_work_entries` の判定にはそれで足りる）。
fn dir_entry_names(dir: &OwnedFd) -> Result<Vec<OsString>, ExecError> {
    let read = |e: std::io::Error| ExecError::from_io(&e, STAGE, "readdir(overlay work)");
    let entries =
        std::fs::read_dir(format!("/proc/thread-self/fd/{}", dir.as_raw_fd())).map_err(read)?;
    let mut names = Vec::new();
    for entry in entries.take(2) {
        names.push(entry.map_err(read)?.file_name());
    }
    Ok(names)
}

/// overlay の `nosuid`・`noexec` は lower と upper の OR（層のマウントの属性は overlay に引き継がれない。SEC-1）。
fn overlay_flags(lower: MountFlags, upper: MountFlags) -> Result<OverlayMountFlags, ExecError> {
    if !lower.is_valid() || !upper.is_valid() {
        return Err(rejected(ViolationReason::RootfsOverlayLayerFlagsUntrusted));
    }
    Ok(OverlayMountFlags {
        nosuid: lower.is_nosuid() || upper.is_nosuid(),
        noexec: lower.is_noexec() || upper.is_noexec(),
    })
}

/// 接続後の事後条件: 作った overlay に着地し、`nodev` と求めた `nosuid`・`noexec` を持ち、読み取り専用でない。
/// work の中に `work/` を作れないと、カーネルはエラーを返さず読み取り専用の overlay を作るため、ここで拒否する。
fn check_mounted_top(
    landed: bool,
    fs_type: i64,
    flags: MountFlags,
    want: OverlayMountFlags,
) -> Result<(), ExecError> {
    let attrs_ok = flags.is_valid()
        && flags.is_nodev()
        && (!want.nosuid || flags.is_nosuid())
        && (!want.noexec || flags.is_noexec());
    if flags.is_valid() && flags.is_read_only() {
        return Err(rejected(ViolationReason::RootfsOverlayReadOnly));
    }
    if !landed || fs_type != sys::OVERLAYFS_SUPER_MAGIC || !attrs_ok {
        return Err(rejected(ViolationReason::RootfsOverlayTopMismatch));
    }
    Ok(())
}

/// 試験専用: overlay の 9 つの拒否を本番の検査関数で作る（並びは `ViolationReason::ROOTFS_OVERLAY_REASONS`。SEC-4）。
///
/// - 前提: `scratch` は空の書き込める絶対パスのディレクトリ。すり替えはその配下の実ディレクトリで作る
/// - 戻り値: 各検査の結果（`Ok` は拒否されなかったこと。判定は呼び出し側）
/// - エラー: 準備（ディレクトリの作成・固定）の失敗
#[cfg(any(test, feature = "exec-test-support"))]
pub(super) fn overlay_rejections_for_test(
    scratch: &Path,
) -> Result<Vec<Result<(), ExecError>>, ExecError> {
    const VALID: i64 = 0x20;
    const NODEV: i64 = 0x4;
    const RDONLY: i64 = 0x1;
    let flags = MountFlags::from_bits;
    let dir = |name: &str| {
        let p = scratch.join(name);
        std::fs::create_dir(&p)
            .map_err(|e| ExecError::from_io(&e, STAGE, "create a test layer"))?;
        Ok::<_, ExecError>(p)
    };
    let (lower, upper, work, rootfs, other) = (
        dir("lower")?,
        dir("upper")?,
        dir("work")?,
        dir("rootfs")?,
        dir("other")?,
    );
    let pin = |p: &Path| pin_rootfs(p).map(|pinned| pinned.dir);
    // 検証の後に lower を別の実ディレクトリへ差し替えた状態（固定した fd と開き直した実体が食い違う）。
    let (swapped, upper_fd, work_fd, target) =
        (pin(&other)?, pin(&upper)?, pin(&work)?, pin(&rootfs)?);
    let swap = mount_overlay_rootfs_verified(
        &rootfs,
        &OverlayLayerPaths {
            lower: &lower,
            upper: &upper,
            work: &work,
        },
        &OverlayPins {
            lower: swapped.as_fd(),
            upper: upper_fd.as_fd(),
            work: work_fd.as_fd(),
            target: target.as_fd(),
        },
    );
    let want = OverlayMountFlags {
        nosuid: false,
        noexec: false,
    };
    let top = VALID | NODEV;
    let magic = sys::OVERLAYFS_SUPER_MAGIC;
    Ok(vec![
        swap.map(drop),
        check_upper_fs(magic),
        Err(xattr_probe_error(sys::SysError::Os(sys::EOPNOTSUPP))),
        check_work_entries(&[OsString::from("x")]),
        overlay_flags(flags(0), flags(VALID)).map(drop),
        check_mounted_top(true, magic, flags(top | RDONLY), want),
        check_mounted_top(false, magic, flags(top), want),
        wait_upper_free(|| Ok(OverlayUpperUse::InUse), Duration::ZERO),
        check_upper_held(OverlayUpperUse::Free),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::types::ErrorCode;

    /// 拒否の理由コード（理由なしなら `None`。親の監査へ届くかの判定に使う）。
    fn reason(err: &ExecError) -> Option<&'static str> {
        err.violation.as_ref().map(|v| v.reason.as_str())
    }

    const VALID: i64 = 0x20;
    const NODEV: i64 = 0x4;
    const NOEXEC: i64 = 0x8;
    const NOSUID: i64 = 0x2;
    const OVERLAY: i64 = 0x794c_7630;
    const RDONLY: i64 = 0x1;

    fn flags(bits: i64) -> MountFlags {
        MountFlags::from_bits(bits)
    }

    /// SEC-1: overlay の nosuid・noexec は lower と upper の OR（片方だけの属性も落とさない）。
    #[test]
    fn sec1_5395_overlay_flags_are_lower_or_upper() {
        let cases = [
            (VALID, VALID, false, false),
            (VALID | NOEXEC, VALID, false, true),
            (VALID, VALID | NOEXEC, false, true),
            (VALID | NOSUID, VALID, true, false),
            (VALID, VALID | NOSUID | NOEXEC, true, true),
        ];
        for (lower, upper, nosuid, noexec) in cases {
            let got = overlay_flags(flags(lower), flags(upper)).unwrap();
            assert_eq!(
                (got.nosuid, got.noexec),
                (nosuid, noexec),
                "{lower:#x} {upper:#x}"
            );
        }
    }

    /// SEC-1: ST_VALID の無い値からは属性を決めない（fail-closed）。
    #[test]
    fn sec1_5395_overlay_flags_reject_invalid_statfs() {
        for (lower, upper) in [(NOEXEC, VALID), (VALID, NOSUID)] {
            let err = overlay_flags(flags(lower), flags(upper)).unwrap_err();
            assert_eq!(err.code, ErrorCode::FailedPrecondition);
            assert_eq!(reason(&err), Some("rootfs_overlay_layer_flags_untrusted"));
        }
    }

    /// OCI-2: upper が overlayfs 上なら、カーネルの EINVAL の前に明示のエラーで拒否する。
    #[test]
    fn oci2_5395_upper_on_overlayfs_is_rejected() {
        let err = check_upper_fs(OVERLAY).unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(reason(&err), Some("rootfs_overlay_upper_on_overlayfs"));
        assert!(err.message.contains("upper"), "{}", err.message);
        // tmpfs（0x01021994）・ext4（0xef53）は通す。
        check_upper_fs(0x0102_1994).unwrap();
        check_upper_fs(0xef53).unwrap();
    }

    /// OCI-2: work は空か、カーネルの `work` だけ。ほかの中身は共有の兆候として拒否する。
    #[test]
    fn oci2_5395_work_must_be_empty_or_kernel_work() {
        let names = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
        check_work_entries(&names(&[])).unwrap();
        check_work_entries(&names(&["work"])).unwrap();
        for bad in [&["x"][..], &["work", "index"], &["index"]] {
            let err = check_work_entries(&names(bad)).unwrap_err();
            assert_eq!(err.code, ErrorCode::FailedPrecondition, "{bad:?}");
            assert_eq!(reason(&err), Some("rootfs_overlay_work_not_empty"));
        }
    }

    /// SEC-1: 接続後の rootfs は新しいマウントの overlayfs で、nodev と求めた属性を持つ。
    #[test]
    fn sec1_5395_mounted_top_postcondition() {
        let want = OverlayMountFlags {
            nosuid: true,
            noexec: true,
        };
        let all = VALID | NODEV | NOSUID | NOEXEC;
        check_mounted_top(true, OVERLAY, flags(all), want).unwrap();
        let bad = [
            (false, OVERLAY, all),          // 作った overlay に着地していない
            (true, 0xef53, all),            // overlay でない
            (true, OVERLAY, all & !NODEV),  // nodev が無い
            (true, OVERLAY, all & !NOSUID), // nosuid が落ちた
            (true, OVERLAY, all & !NOEXEC), // noexec が落ちた
            (true, OVERLAY, all & !VALID),  // statfs を信用できない
            (true, OVERLAY, all | RDONLY),  // work を作れず読み取り専用になった
        ];
        for (landed, fs, bits) in bad {
            let err = check_mounted_top(landed, fs, flags(bits), want).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::FailedPrecondition,
                "{landed} {fs:#x} {bits:#x}"
            );
            let want_reason = if bits & RDONLY != 0 {
                "rootfs_overlay_read_only"
            } else {
                "rootfs_overlay_top_mismatch"
            };
            assert_eq!(
                reason(&err),
                Some(want_reason),
                "{landed} {fs:#x} {bits:#x}"
            );
        }
        let ro = check_mounted_top(true, OVERLAY, flags(all | RDONLY), want).unwrap_err();
        assert!(ro.message.contains("read-only"), "{}", ro.message);
        // 求めていない属性が付いていても通す（層より強い分には安全側）。
        let none = OverlayMountFlags {
            nosuid: false,
            noexec: false,
        };
        check_mounted_top(true, OVERLAY, flags(all), none).unwrap();
    }

    /// ERR-1・SEC-4: 層や rootfs を固定できない失敗は PrepareRootfs の段で返す（MountProc にしない）。
    #[test]
    fn err1_5395_pin_failure_is_reported_at_prepare_rootfs() {
        let missing = Path::new("/nonexistent-5395");
        // 検査を通る実在のディレクトリ（`/` は host root として先に拒否される）。
        let dir = Path::new("/tmp");
        for (rootfs, lower) in [(dir, missing), (missing, dir)] {
            let layers = OverlayLayerPaths {
                lower,
                upper: dir,
                work: dir,
            };
            let tmp = std::fs::File::open(dir).unwrap();
            let pins = OverlayPins {
                lower: tmp.as_fd(),
                upper: tmp.as_fd(),
                work: tmp.as_fd(),
                target: tmp.as_fd(),
            };
            let err = mount_overlay_rootfs_verified(rootfs, &layers, &pins).unwrap_err();
            assert_eq!(err.stage, IsolationStage::PrepareRootfs, "{err:?}");
            let v = err.violation.as_ref().expect("violation record");
            assert_eq!(v.reason.as_str(), "rootfs_missing");
        }
    }

    /// OCI-2: xattr の試し書きの非対応は理由の分かる FailedPrecondition、ほかの errno はそのまま写す。
    #[test]
    fn oci2_5395_xattr_probe_error_mapping() {
        let err = xattr_probe_error(sys::SysError::Os(sys::EOPNOTSUPP));
        assert_eq!(err.code, ErrorCode::FailedPrecondition, "{err:?}");
        assert_eq!(reason(&err), Some("rootfs_overlay_upper_no_user_xattr"));
        assert_eq!(err.stage, IsolationStage::PrepareRootfs);
        assert_eq!(
            err.message,
            "the overlay upper filesystem does not support user.* extended attributes"
        );
        let err = xattr_probe_error(sys::SysError::Os(sys::EACCES));
        assert_eq!(err.code, ErrorCode::PermissionDenied, "{err:?}");
        assert!(
            err.message.starts_with("fsetxattr(upper probe) failed"),
            "{err:?}"
        );
        assert_eq!(reason(&err), None);
    }

    /// OCI-2・SEC-5: 対応する FS では試し書きが通り、属性は残らない。`user.` 以外の名前はラッパーが拒む。
    /// 一時領域の FS が `user.*` xattr に対応すること（ext4・Linux 6.6 以降の tmpfs）を前提にする。
    #[test]
    fn oci2_5395_upper_xattr_probe_leaves_no_attribute() {
        let scratch = crate::scratch_root::ScratchDir::new(
            "fandhe-overlay-xattr",
            std::time::Duration::from_secs(10),
        );
        let pinned = pin_rootfs(scratch.path()).unwrap().dir;
        check_upper_user_xattr(&pinned).unwrap();
        let dir = sys::reopen_pinned_read_nonblock(pinned.as_fd()).unwrap();
        assert_eq!(
            sys::remove_user_xattr(dir.as_fd(), XATTR_PROBE),
            Err(sys::SysError::Os(libc::ENODATA))
        );
        assert_eq!(
            sys::create_user_xattr(dir.as_fd(), c"trusted.fandhe-probe", b"1"),
            Err(sys::SysError::Os(sys::EINVAL))
        );
        assert_eq!(
            sys::remove_user_xattr(dir.as_fd(), c"security.fandhe-probe"),
            Err(sys::SysError::Os(sys::EINVAL))
        );
    }

    /// OCI-2・SEC-5: 同名の属性が既にあれば、検査は合格し、その属性を上書きも削除もしない。
    #[test]
    fn oci2_5395_upper_xattr_probe_keeps_existing_attribute() {
        let scratch = crate::scratch_root::ScratchDir::new(
            "fandhe-overlay-xattr-existing",
            std::time::Duration::from_secs(10),
        );
        let pinned = pin_rootfs(scratch.path()).unwrap().dir;
        let dir = sys::reopen_pinned_read_nonblock(pinned.as_fd()).unwrap();
        sys::create_user_xattr(dir.as_fd(), XATTR_PROBE, b"other").unwrap();
        check_upper_user_xattr(&pinned).unwrap();
        // 作成だけのため、残っていれば 2 回目の作成は EEXIST、消せば 1 回で消える（置き換え・削除の否定）。
        assert_eq!(
            sys::create_user_xattr(dir.as_fd(), XATTR_PROBE, b"1"),
            Err(sys::SysError::Os(sys::EEXIST))
        );
        assert_eq!(sys::remove_user_xattr(dir.as_fd(), XATTR_PROBE), Ok(()));
        assert_eq!(
            sys::remove_user_xattr(dir.as_fd(), XATTR_PROBE),
            Err(sys::SysError::Os(libc::ENODATA))
        );
    }

    /// CORE-1: establish の証跡と一致しない呼び出し（PID 1 でない）は、層を開く前に拒否する。
    #[test]
    fn core1_5395_overlay_rejects_caller_that_is_not_pid1() {
        let iso = MountIsolation {
            mnt_ns: super::super::thread_ns_link("mnt").unwrap(),
            pid_ns: super::super::thread_ns_link("pid").unwrap(),
            init_pid_ns: super::super::InitPidNamespace::Own,
            host_slave_clones: Default::default(),
            _not_send: std::marker::PhantomData,
        };
        let p = Path::new("/nonexistent-5395");
        let layers = OverlayLayerPaths {
            lower: p,
            upper: p,
            work: p,
        };
        let root = std::fs::File::open("/").unwrap();
        let pins = OverlayPins {
            lower: root.as_fd(),
            upper: root.as_fd(),
            work: root.as_fd(),
            target: root.as_fd(),
        };
        let err = mount_overlay_rootfs(&iso, p, &layers, &pins).unwrap_err();
        assert_eq!(err.stage, IsolationStage::PrepareRootfs);
        let v = err.violation.as_ref().expect("violation record");
        assert_eq!(
            (v.kind.as_str(), v.reason.as_str()),
            ("evidence_mismatch", "evidence_caller_not_pid1")
        );
    }

    /// 外側から内側へ作業ディレクトリを渡す環境変数名（試験専用）。
    const DIR_ENV: &str = "FANDHE_OVERLAY_ROOTFS_DIR";

    /// OCI-2・SEC-1・SEC-5: 新しい user + mount namespace の中で overlay を rootfs に組み立て、
    /// 属性の OR・読み書き・upper の overlayfs と work の中身の拒否を実マウントで照合する。
    /// 前提: 一時ディレクトリが overlayfs 上に無いこと。ホストのマウントは変えない。
    #[cfg(all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    #[ignore = "real-machine test: needs Linux 6.6+ (user xattrs on tmpfs), util-linux unshare and mount, and unprivileged user namespaces. OCI-2/SEC-1/SEC-5"]
    fn sec1_5395_overlay_rootfs_real() {
        const INNER_ENV: &str = "FANDHE_OVERLAY_ROOTFS_INNER";
        if std::env::var_os(INNER_ENV).is_some() {
            overlay_rootfs_real_inner();
            return;
        }
        let scratch = crate::scratch_root::ScratchDir::new(
            "fandhe-overlay-rootfs",
            std::time::Duration::from_secs(10),
        );
        let mut child = std::process::Command::new("unshare")
            .args([
                "--user",
                "--map-root-user",
                "--mount",
                "--propagation",
                "private",
            ])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "exec::overlay_rootfs::tests::sec1_5395_overlay_rootfs_real",
                "--ignored",
                "--no-capture",
                "--test-threads=1",
            ])
            .env(INNER_ENV, "1")
            .env(DIR_ENV, scratch.path())
            .spawn()
            .expect("spawn unshare (util-linux required)");
        // 相手の終了待ちには必ず期限を設ける（REPAIR-5）。
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let status = loop {
            if let Some(st) = child.try_wait().unwrap() {
                break st;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                // 回収も期限つき（SIGKILL 後の 5 秒）。
                for _ in 0..100 {
                    if child.try_wait().unwrap().is_some() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                panic!("inner overlay rootfs test timed out after 60s");
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        assert!(
            status.success(),
            "inner overlay rootfs test failed: {status:?}"
        );
        // 内側が 0 件実行で終わっても成功にしない。
        assert!(
            scratch.path().join("inner-ok").exists(),
            "inner overlay rootfs test did not run"
        );
        println!(
            "ok: sec1_5395_overlay_rootfs_real noexec from lower, copy-up, xattr probe removed, upper on overlayfs, dirty work and upper without user xattr rejected, delete kept while mounted or across a bind mount and removed after umount, reused upper with copied-up link and whiteouts mounted, external hard links in layers rejected, upper of a live overlay rejected"
        );
    }

    /// [`sec1_5395_overlay_rootfs_real`] の内側（新しい user + mount namespace の中）。
    #[cfg(all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn overlay_rootfs_real_inner() {
        use std::ffi::CString;
        let parent = std::path::PathBuf::from(std::env::var_os(DIR_ENV).expect("dir env"));
        let mk = |n: &str| {
            let p = parent.join(n);
            std::fs::create_dir_all(&p).unwrap();
            p
        };
        let open = |p: &Path| {
            sys::open_dir_path_nofollow(None, &CString::new(p.to_str().unwrap()).unwrap()).unwrap()
        };
        // 層と宛先を固定した fd（本番は fork の前に呼び出し側が固定する）。
        let pin_all = |l: &Path, u: &Path, w: &Path, r: &Path| [open(l), open(u), open(w), open(r)];
        fn pins(f: &[OwnedFd; 4]) -> OverlayPins<'_> {
            OverlayPins {
                lower: f[0].as_fd(),
                upper: f[1].as_fd(),
                work: f[2].as_fd(),
                target: f[3].as_fd(),
            }
        }
        let tmpfs = |p: &Path, exec: bool| {
            sys::mount_tmpfs_on(
                open(p).as_fd(),
                sys::TmpfsCreate {
                    mode: 0o755,
                    size: Some(16 << 20),
                    flags: sys::TmpfsMountFlags {
                        read_only: false,
                        exec,
                    },
                },
            )
            .unwrap()
        };
        // A: lower は noexec の tmpfs、upper・work は exec の tmpfs。overlay は noexec（OR）かつ nosuid。
        let (lower_fs, upper_fs) = (mk("lower"), mk("upperfs"));
        drop(tmpfs(&lower_fs, false));
        drop(tmpfs(&upper_fs, true));
        std::fs::write(lower_fs.join("a"), "lower").unwrap();
        let (upper, work, root) = (mk("upperfs/upper"), mk("upperfs/work"), mk("root"));
        let layers = OverlayLayerPaths {
            lower: &lower_fs,
            upper: &upper,
            work: &work,
        };
        let fds = pin_all(&lower_fs, &upper, &work, &root);
        let top = mount_overlay_rootfs_verified(&root, &layers, &pins(&fds))
            .unwrap()
            .top;
        assert_eq!(
            fd_identity(top.as_fd()).unwrap(),
            fd_identity(open(&root).as_fd()).unwrap()
        );
        assert_eq!(
            sys::fs_type(top.as_fd()).unwrap(),
            sys::OVERLAYFS_SUPER_MAGIC
        );
        let f = sys::mount_flags(top.as_fd()).unwrap();
        assert!(f.is_noexec() && f.is_nosuid() && f.is_nodev(), "{f:?}");
        assert_eq!(std::fs::read_to_string(root.join("a")).unwrap(), "lower");
        std::fs::write(root.join("a"), "changed").unwrap();
        assert_eq!(std::fs::read_to_string(upper.join("a")).unwrap(), "changed");
        assert_eq!(
            std::fs::read_to_string(lower_fs.join("a")).unwrap(),
            "lower"
        );
        // 試し書きの属性は upper に残らない。
        let upper_rd = sys::reopen_pinned_read_nonblock(open(&upper).as_fd()).unwrap();
        assert_eq!(
            sys::remove_user_xattr(upper_rd.as_fd(), XATTR_PROBE),
            Err(sys::SysError::Os(libc::ENODATA))
        );

        // B: upper が overlayfs（A の rootfs）の中なら、マウントの前に拒否する。
        let (upper_b, work_b, root_b) = (mk("root/up"), mk("root/wk"), mk("root_b"));
        let err = mount_overlay_rootfs_verified(
            &root_b,
            &OverlayLayerPaths {
                lower: &lower_fs,
                upper: &upper_b,
                work: &work_b,
            },
            &pins(&pin_all(&lower_fs, &upper_b, &work_b, &root_b)),
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition, "{err:?}");
        assert!(err.message.contains("upper"), "{err:?}");

        // C: work に別の中身があればマウントの前に拒否し、宛先は overlay にならない。
        let (upper_c, work_c, root_c) = (mk("upperfs/upper_c"), mk("upperfs/work_c"), mk("root_c"));
        std::fs::write(work_c.join("stray"), "x").unwrap();
        let err = mount_overlay_rootfs_verified(
            &root_c,
            &OverlayLayerPaths {
                lower: &lower_fs,
                upper: &upper_c,
                work: &work_c,
            },
            &pins(&pin_all(&lower_fs, &upper_c, &work_c, &root_c)),
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition, "{err:?}");
        assert_ne!(
            sys::fs_type(open(&root_c).as_fd()).unwrap(),
            sys::OVERLAYFS_SUPER_MAGIC
        );

        // D: upper の FS が user.* xattr に非対応（ramfs）なら、マウントの前に明示エラーで拒否する。
        let (ram, root_d) = (mk("ramfs"), mk("root_d"));
        let st = std::process::Command::new("mount")
            .args(["-t", "ramfs", "ramfs"])
            .arg(&ram)
            .status()
            .expect("spawn mount (util-linux required)");
        assert!(st.success(), "mount ramfs: {st:?}");
        let (upper_d, work_d) = (mk("ramfs/upper"), mk("ramfs/work"));
        let err = mount_overlay_rootfs_verified(
            &root_d,
            &OverlayLayerPaths {
                lower: &lower_fs,
                upper: &upper_d,
                work: &work_d,
            },
            &pins(&pin_all(&lower_fs, &upper_d, &work_d, &root_d)),
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition, "{err:?}");
        assert!(
            err.message.contains("user.* extended attributes"),
            "{err:?}"
        );
        assert_ne!(
            sys::fs_type(open(&root_d).as_fd()).unwrap(),
            sys::OVERLAYFS_SUPER_MAGIC
        );

        // E: 固定した層・宛先のどれか 1 つでも開き直した実体と違えば（検証後の差し替え）、マウントの前に拒否する。
        let stray = mk("upperfs/stray");
        for slot in 0..4 {
            let (upper_e, work_e, root_e) = (
                mk(&format!("upperfs/upper_e{slot}")),
                mk(&format!("upperfs/work_e{slot}")),
                mk(&format!("root_e{slot}")),
            );
            let mut fds = pin_all(&lower_fs, &upper_e, &work_e, &root_e);
            fds[slot] = open(&stray);
            let err = mount_overlay_rootfs_verified(
                &root_e,
                &OverlayLayerPaths {
                    lower: &lower_fs,
                    upper: &upper_e,
                    work: &work_e,
                },
                &pins(&fds),
            )
            .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::PermissionDenied,
                "slot {slot}: {err:?}"
            );
            assert_eq!(err.message, "rootfs overlay layer changed after validation");
            assert_eq!(reason(&err), Some("rootfs_overlay_layer_changed"));
            assert_ne!(
                sys::fs_type(open(&root_e).as_fd()).unwrap(),
                sys::OVERLAYFS_SUPER_MAGIC
            );
        }

        // F: delete の後始末（#5395 の単位 6）。overlay が載ったままの rootfs では何も消さずに止め、
        // umount の後はカーネルが作った `work/work` を含めて rootfs・upper・work を消し、lower は残す。
        let bundle_f = mk("upperfs/bundle_f");
        std::fs::write(
            bundle_f.join("config.json"),
            r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/true"],"cwd":"/"}}"#,
        )
        .unwrap();
        let (upper_f, work_f, root_f) = (
            mk("upperfs/bundle_f/.fandhe-overlay/upper"),
            mk("upperfs/bundle_f/.fandhe-overlay/work"),
            mk("upperfs/bundle_f/rootfs"),
        );
        // 印のトークンと upper・work の (dev, ino) の証跡を `ov` に置き、記録へ載せる（rootfs の欄の無い旧い形）。
        let owned = |ov: &Path| {
            use std::os::unix::fs::MetadataExt as _;
            const TOKEN: &str = "0123456789abcdef0123456789abcdef";
            std::fs::write(ov.join(".fandhe-overlay-owner"), format!("{TOKEN}\n")).unwrap();
            let id = |leaf: &str| {
                let m = std::fs::metadata(ov.join(leaf)).unwrap();
                (m.dev(), m.ino())
            };
            let owner =
                crate::traits::RootfsOverlayOwner::new(TOKEN.to_owned(), id("upper"), id("work"))
                    .unwrap();
            crate::traits::RootfsOverlayRecord::new(
                lower_fs.clone(),
                ".fandhe-overlay/upper".into(),
                ".fandhe-overlay/work".into(),
            )
            .unwrap()
            .with_owner(owner)
        };
        let old_f = owned(&bundle_f.join(".fandhe-overlay"));
        // 今の create と同じ形。rootfs は overlay を載せる前の値。
        let rec_f = {
            use std::os::unix::fs::MetadataExt as _;
            let m = std::fs::metadata(&root_f).unwrap();
            let owner = old_f.owner().unwrap().clone();
            let owner = owner.with_rootfs_identity((m.dev(), m.ino())).unwrap();
            old_f.clone().with_owner(owner)
        };
        let layers_f = OverlayLayerPaths {
            lower: &lower_fs,
            upper: &upper_f,
            work: &work_f,
        };
        let fds = pin_all(&lower_fs, &upper_f, &work_f, &root_f);
        drop(mount_overlay_rootfs_verified(&root_f, &layers_f, &pins(&fds)).unwrap());
        drop(fds);
        std::fs::write(root_f.join("f"), "x").unwrap();
        for rec in [&old_f, &rec_f] {
            let err = crate::oci_runtime::remove_overlay_dirs_in(&bundle_f, rec).unwrap_err();
            assert_eq!(err.code(), ErrorCode::FailedPrecondition, "{err:?}");
        }
        assert!(
            upper_f.join("f").is_file(),
            "upper must be kept while mounted"
        );
        assert!(
            work_f.join("work").exists(),
            "kernel work dir must be kept while mounted"
        );
        let st = std::process::Command::new("umount")
            .arg(&root_f)
            .status()
            .expect("spawn umount (util-linux required)");
        assert!(st.success(), "umount overlay: {st:?}");
        assert!(crate::oci_runtime::remove_overlay_dirs_in(&bundle_f, &rec_f).unwrap());
        for p in [
            &root_f,
            &upper_f,
            &work_f,
            &bundle_f.join(".fandhe-overlay"),
        ] {
            assert!(
                std::fs::symlink_metadata(p).is_err(),
                "{p:?} must be removed"
            );
        }
        assert!(bundle_f.join("config.json").is_file());
        assert_eq!(
            std::fs::read_to_string(lower_fs.join("a")).unwrap(),
            "lower"
        );

        // F2: `.fandhe-overlay` が bundle の外の木の bind mount なら、upper・work を消さずに止める。
        let bundle_g = mk("upperfs/bundle_g");
        std::fs::copy(bundle_f.join("config.json"), bundle_g.join("config.json")).unwrap();
        mk("upperfs/bundle_g/rootfs");
        let outside = mk("upperfs/outside/upper");
        mk("upperfs/outside/work");
        std::fs::write(outside.join("keep"), "outside").unwrap();
        // 証跡は外の木に合わせ、照合を通した先の「中間の要素が別マウント」で止まることを見る。
        let rec_g = owned(&parent.join("upperfs/outside"));
        let ov_g = mk("upperfs/bundle_g/.fandhe-overlay");
        let st = std::process::Command::new("mount")
            .arg("--bind")
            .arg(parent.join("upperfs/outside"))
            .arg(&ov_g)
            .status()
            .expect("spawn mount (util-linux required)");
        assert!(st.success(), "bind mount: {st:?}");
        let err = crate::oci_runtime::remove_overlay_dirs_in(&bundle_g, &rec_g).unwrap_err();
        assert_eq!(err.code(), ErrorCode::FailedPrecondition, "{err:?}");
        assert!(
            std::fs::symlink_metadata(bundle_g.join("rootfs")).is_err(),
            "the owner check must pass and stop at the layer removal"
        );
        assert_eq!(
            std::fs::read_to_string(outside.join("keep")).unwrap(),
            "outside"
        );

        // G: 宛先が shared なマウントの上なら、upper・work に何も作らず（カーネルの `work/work` を含む）拒否する。
        let shared_fs = mk("shared");
        drop(tmpfs(&shared_fs, true));
        let st = std::process::Command::new("mount")
            .arg("--make-shared")
            .arg(&shared_fs)
            .status()
            .expect("spawn mount (util-linux required)");
        assert!(st.success(), "mount --make-shared: {st:?}");
        let (upper_h, work_h, root_h) = (
            mk("upperfs/upper_h"),
            mk("upperfs/work_h"),
            mk("shared/root"),
        );
        let err = mount_overlay_rootfs_verified(
            &root_h,
            &OverlayLayerPaths {
                lower: &lower_fs,
                upper: &upper_h,
                work: &work_h,
            },
            &pins(&pin_all(&lower_fs, &upper_h, &work_h, &root_h)),
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition, "{err:?}");
        assert_eq!(reason(&err), Some("rootfs_on_shared_mount"));
        for dir in [&upper_h, &work_h, &root_h] {
            assert_eq!(std::fs::read_dir(dir).unwrap().count(), 0, "{dir:?}");
        }
        assert_ne!(
            sys::fs_type(open(&root_h).as_fd()).unwrap(),
            sys::OVERLAYFS_SUPER_MAGIC
        );

        // H: lower のリンクの片方を copy-up し、別の 2 件を消した（whiteout）upper を使い直しても載せられる（#5468）。
        let lower_i = mk("upperfs/lower_i");
        for n in ["a", "c", "d"] {
            std::fs::write(lower_i.join(n), n).unwrap();
        }
        std::fs::hard_link(lower_i.join("a"), lower_i.join("b")).unwrap();
        let (upper_i, work_i, root_i) = (mk("upperfs/upper_i"), mk("upperfs/work_i"), mk("root_i"));
        let layers_i = OverlayLayerPaths {
            lower: &lower_i,
            upper: &upper_i,
            work: &work_i,
        };
        let mount_i = || {
            let fds = pin_all(&lower_i, &upper_i, &work_i, &root_i);
            mount_overlay_rootfs_verified(&root_i, &layers_i, &pins(&fds))
        };
        let umount_i = || {
            let st = std::process::Command::new("umount")
                .arg(&root_i)
                .status()
                .expect("spawn umount (util-linux required)");
            assert!(st.success(), "umount overlay: {st:?}");
        };
        let nlink = |p: &Path| {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::symlink_metadata(p).unwrap().nlink()
        };
        drop(mount_i().unwrap());
        std::fs::write(root_i.join("a"), "changed").unwrap();
        for n in ["c", "d"] {
            std::fs::remove_file(root_i.join(n)).unwrap();
        }
        umount_i();
        // whiteout のリンクの共有（カーネル依存）が無ければ、除外の確かめにならない。
        assert!(
            nlink(&upper_i.join("c")) > 1,
            "whiteouts must share an inode"
        );
        let again = mount_i().unwrap();
        // 合成ビューの b は `st_nlink` 2 で名前は 1 つ（合成ビューを走査すると外部リンクに見える形）。
        assert_eq!(nlink(&root_i.join("b")), 2);
        assert_eq!(
            std::fs::read_to_string(root_i.join("a")).unwrap(),
            "changed"
        );
        let reopened = pin_rootfs(&root_i).unwrap().dir;
        assert!(again.is_top(&reopened).unwrap());
        assert_eq!(
            check_no_external_hardlinks(&reopened, &root_i, false)
                .map_err(|e| reason(&e))
                .unwrap_err(),
            Some("rootfs_has_external_hardlink")
        );
        drop((again, reopened));
        umount_i();
        // I: マウントから外れても fd が残る間は、同じ upper の組み立てを拒む。fd を閉じれば載せられる（#5468）。
        let held = mount_i().unwrap();
        let st = std::process::Command::new("umount")
            .arg("--lazy")
            .arg(&root_i)
            .status()
            .expect("spawn umount (util-linux required)");
        assert!(st.success(), "umount --lazy: {st:?}");
        let err = mount_i().unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition, "{err:?}");
        assert_eq!(reason(&err), Some("rootfs_overlay_upper_in_use"));
        assert_ne!(
            sys::fs_type(open(&root_i).as_fd()).unwrap(),
            sys::OVERLAYFS_SUPER_MAGIC
        );
        drop(held);
        drop(mount_i().unwrap());
        umount_i();
        let fds = pin_all(&lower_i, &upper_i, &work_i, &root_i);
        // 作った後も「空き」のままの検査（印が効かないカーネル・FS の代わり）では、載せずに拒む。
        let err = mount_overlay_rootfs_with_probe(&root_i, &layers_i, &pins(&fds), |_, _| {
            Ok(OverlayUpperUse::Free)
        })
        .unwrap_err();
        assert_eq!(
            reason(&err),
            Some("rootfs_overlay_upper_use_undetectable"),
            "{err:?}"
        );
        assert_ne!(
            sys::fs_type(open(&root_i).as_fd()).unwrap(),
            sys::OVERLAYFS_SUPER_MAGIC
        );
        // 待つ間に作られた外部リンクも拒む（ハードリンクの走査は待ちの後）。
        let late = parent.join("upperfs/late");
        std::fs::write(&late, "late").unwrap();
        let err = mount_overlay_rootfs_with_probe(&root_i, &layers_i, &pins(&fds), |_, _| {
            std::fs::hard_link(&late, upper_i.join("late")).unwrap();
            Ok(OverlayUpperUse::Free)
        })
        .unwrap_err();
        assert_eq!(
            reason(&err),
            Some("rootfs_has_external_hardlink"),
            "{err:?}"
        );
        std::fs::remove_file(upper_i.join("late")).unwrap();
        // 層の外へのハードリンクは、upper・lower のどちらでもマウントの前に拒否する。
        let secret = parent.join("upperfs/secret");
        std::fs::write(&secret, "secret").unwrap();
        for layer in [&upper_i, &lower_i] {
            std::fs::hard_link(&secret, layer.join("leak")).unwrap();
            let err = mount_i().unwrap_err();
            assert_eq!(reason(&err), Some("rootfs_has_external_hardlink"));
            assert_ne!(
                sys::fs_type(open(&root_i).as_fd()).unwrap(),
                sys::OVERLAYFS_SUPER_MAGIC
            );
            std::fs::remove_file(layer.join("leak")).unwrap();
        }
        // 層の中のマウントに覆われた外部リンクも、overlay からは見えるので拒否する。
        for layer in [&upper_i, &lower_i] {
            let sub = layer.join("sub");
            std::fs::create_dir(&sub).unwrap();
            std::fs::hard_link(&secret, sub.join("leak")).unwrap();
            let st = std::process::Command::new("mount")
                .args(["-t", "tmpfs", "tmpfs"])
                .arg(&sub)
                .status()
                .expect("spawn mount (util-linux required)");
            assert!(st.success(), "mount over the link: {st:?}");
            assert_eq!(std::fs::read_dir(&sub).unwrap().count(), 0);
            let err = mount_i().unwrap_err();
            assert_eq!(reason(&err), Some("rootfs_has_external_hardlink"));
            let st = std::process::Command::new("umount")
                .arg(&sub)
                .status()
                .expect("spawn umount (util-linux required)");
            assert!(st.success(), "umount: {st:?}");
            std::fs::remove_dir_all(&sub).unwrap();
        }

        std::fs::write(parent.join("inner-ok"), "").unwrap();
    }

    /// SEC-1・OCI-2: 名前から開き直した層が固定した層と違えば、マウントの前に `PermissionDenied` で拒む。
    #[test]
    fn sec1_5395_pins_mismatch_is_rejected_before_mount() {
        let scratch = crate::scratch_root::ScratchDir::new(
            "fandhe-overlay-pins",
            std::time::Duration::from_secs(10),
        );
        let dir = |name: &str| {
            let p = scratch.path().join(name);
            std::fs::create_dir(&p).unwrap();
            p
        };
        let (lower, upper, work, rootfs, other) = (
            dir("lower"),
            dir("upper"),
            dir("work"),
            dir("rootfs"),
            dir("other"),
        );
        let pin = |p: &Path| pin_rootfs(p).unwrap().dir;
        let fds = [pin(&lower), pin(&upper), pin(&work), pin(&rootfs)];
        let swapped = pin(&other);
        let layers = OverlayLayerPaths {
            lower: &lower,
            upper: &upper,
            work: &work,
        };
        for i in 0..fds.len() {
            let fd = |j: usize| {
                if i == j {
                    swapped.as_fd()
                } else {
                    fds[j].as_fd()
                }
            };
            let pins = OverlayPins {
                lower: fd(0),
                upper: fd(1),
                work: fd(2),
                target: fd(3),
            };
            let err = mount_overlay_rootfs_verified(&rootfs, &layers, &pins).unwrap_err();
            assert_eq!(err.code, ErrorCode::PermissionDenied, "layer {i}");
            assert_eq!(err.message, "rootfs overlay layer changed after validation");
            assert_eq!(reason(&err), Some("rootfs_overlay_layer_changed"));
        }
        assert_eq!(std::fs::read_dir(&upper).unwrap().count(), 0);
    }

    /// SEC-1・SEC-4: 宛先が shared なら、work の中身の検査より先に `prepare_rootfs` と同じ理由で拒み、子の状態 pipe を
    /// 経て親の監査に残る。実際の shared なマウントでの拒否は `sec1_5395_overlay_rootfs_real` の場面 G が見る。
    #[test]
    fn sec1_5458_shared_target_is_rejected_before_mount() {
        use crate::audit_log::AuditDelivery;
        use crate::audit_log::mount::tests::VecSink;
        use crate::exec::launch_status::{LaunchAudit, PrePivotStep, relay_failure_for_test};

        let scratch = crate::scratch_root::ScratchDir::new(
            "fandhe-overlay-shared",
            std::time::Duration::from_secs(10),
        );
        let dirs = ["lower", "upper", "work", "rootfs"].map(|name| {
            let p = scratch.path().join(name);
            std::fs::create_dir(&p).unwrap();
            p
        });
        let [lower, upper, work, rootfs] = &dirs;
        let fds = dirs.each_ref().map(|p| pin_rootfs(p).unwrap().dir);
        // work の検査でも拒まれる状態にして、宛先の検査が先に走ることを理由で見分ける。
        std::fs::write(work.join("stray"), "x").unwrap();
        let _shared = crate::exec::tests::override_shared(true);
        let err = mount_overlay_rootfs_verified(
            rootfs,
            &OverlayLayerPaths { lower, upper, work },
            &OverlayPins {
                lower: fds[0].as_fd(),
                upper: fds[1].as_fd(),
                work: fds[2].as_fd(),
                target: fds[3].as_fd(),
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(err.stage, STAGE);
        assert_eq!(reason(&err), Some("rootfs_on_shared_mount"));
        for (dir, want) in [(upper, 0), (work, 1), (rootfs, 0)] {
            assert_eq!(std::fs::read_dir(dir).unwrap().count(), want, "{dir:?}");
        }

        let sink = VecSink::new(false);
        let out = relay_failure_for_test(
            PrePivotStep::PrepareRootfs,
            &err,
            LaunchAudit {
                sink: &sink,
                container: None,
            },
        )
        .expect_err("rejected");
        assert_eq!(out.delivery, AuditDelivery::Recorded);
        let recs = sink.snapshot();
        assert_eq!(recs.len(), 1);
        assert_eq!(
            recs[0].reason().map(|r| r.as_str()),
            Some("rootfs_on_shared_mount")
        );
    }

    /// SEC-1・SUP-3: 使用中なら空くまで待ち、上限で拒む。検査の失敗は待たずに errno のまま返す。
    #[test]
    fn sec1_5468_wait_upper_free_polls_until_free_or_timeout() {
        assert!(UPPER_FREE_TIMEOUT * 5 <= crate::oci_runtime::StartTimeouts::DEFAULT_LAUNCH);
        let calls = std::cell::Cell::new(0);
        let count = || calls.replace(calls.get() + 1);
        let long = Duration::from_secs(60);
        wait_upper_free(
            || {
                Ok(if count() < 2 {
                    OverlayUpperUse::InUse
                } else {
                    OverlayUpperUse::Free
                })
            },
            long,
        )
        .unwrap();
        assert_eq!(calls.replace(0), 3);

        let err = wait_upper_free(|| Ok(OverlayUpperUse::InUse), Duration::ZERO).unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(reason(&err), Some("rootfs_overlay_upper_in_use"));

        let err = wait_upper_free(
            || {
                count();
                Err(sys::SysError::Os(sys::EPERM))
            },
            long,
        )
        .unwrap_err();
        assert_eq!((err.code, calls.get()), (ErrorCode::PermissionDenied, 1));
    }

    /// CORE-1・SEC-4: lower・upper のどちらでも層の外へのハードリンクを拒み、親の監査に残る。層の中で完結する
    /// リンクは通す。マウントの前に走ることと覆われたリンクは `sec1_5395_overlay_rootfs_real` の場面 H が見る。
    #[test]
    fn core1_5468_external_hardlink_in_either_layer_is_rejected() {
        use crate::audit_log::AuditDelivery;
        use crate::audit_log::mount::tests::VecSink;
        use crate::exec::launch_status::{LaunchAudit, PrePivotStep, relay_failure_for_test};

        let scratch = crate::scratch_root::ScratchDir::new(
            "fandhe-overlay-hardlink",
            std::time::Duration::from_secs(10),
        );
        let dirs = ["lower", "upper", "rootfs"].map(|name| {
            let p = scratch.path().join(name);
            std::fs::create_dir(&p).unwrap();
            p
        });
        let [lower, upper, rootfs] = &dirs;
        let (lower_fd, upper_fd) = (
            pin_rootfs(lower).unwrap().dir,
            pin_rootfs(upper).unwrap().dir,
        );
        let check =
            || check_layer_hardlinks(&lower_fd, &upper_fd, rootfs, |d| Ok(d.try_clone().unwrap()));
        let secret = scratch.path().join("secret");
        std::fs::write(&secret, "secret").unwrap();
        for layer in [lower, upper] {
            std::fs::write(layer.join("a"), "a").unwrap();
            std::fs::hard_link(layer.join("a"), layer.join("b")).unwrap();
        }
        check().expect("links closed inside each layer");

        for layer in [lower, upper] {
            std::fs::hard_link(&secret, layer.join("leak")).unwrap();
            let err = check().unwrap_err();
            std::fs::remove_file(layer.join("leak")).unwrap();
            assert_eq!(err.stage, STAGE);
            assert_eq!(reason(&err), Some("rootfs_has_external_hardlink"));
            let sink = VecSink::new(false);
            let out = relay_failure_for_test(
                PrePivotStep::PrepareRootfs,
                &err,
                LaunchAudit {
                    sink: &sink,
                    container: None,
                },
            )
            .expect_err("rejected");
            assert_eq!(out.delivery, AuditDelivery::Recorded);
            let recs = sink.snapshot();
            assert_eq!(recs.len(), 1);
            assert_eq!(
                recs[0].reason().map(|r| r.as_str()),
                Some("rootfs_has_external_hardlink")
            );
        }
    }

    /// SEC-4・OCI-2: overlay の拒否は全理由とも、子の状態 pipe の往復を経て親で層 `mount` の記録 1 件
    /// （パスなし・段 `prepare_rootfs`）になる。理由なしの拒否は記録されない（`NotApplicable`）ため、この照合で塞ぐ。
    #[test]
    fn sec4_5395_overlay_rejections_reach_the_parent_audit() {
        use crate::audit_log::mount::tests::VecSink;
        use crate::audit_log::{AuditDelivery, AuditLayer};
        use crate::exec::launch_status::{LaunchAudit, PrePivotStep, relay_failure_for_test};
        use crate::traits::ContainerId;

        let scratch = crate::scratch_root::ScratchDir::new(
            "fandhe-overlay-audit",
            std::time::Duration::from_secs(10),
        );
        let errors: Vec<ExecError> = overlay_rejections_for_test(scratch.path())
            .expect("prepare")
            .into_iter()
            .map(|r| r.expect_err("rejected"))
            .collect();

        let id = ContainerId::new("c1").expect("id");
        let mut seen = Vec::new();
        for err in &errors {
            let sink = VecSink::new(false);
            let out = relay_failure_for_test(
                PrePivotStep::PrepareRootfs,
                err,
                LaunchAudit {
                    sink: &sink,
                    container: Some(&id),
                },
            )
            .expect_err("rejected");
            assert_eq!(out.delivery, AuditDelivery::Recorded, "{err:?}");
            assert_eq!(
                (out.error.code, &out.error.message),
                (err.code, &err.message)
            );
            let recs = sink.snapshot();
            assert_eq!(recs.len(), 1, "{err:?}");
            assert_eq!(recs[0].layer(), AuditLayer::Mount);
            assert_eq!(recs[0].path(), None);
            assert_eq!(recs[0].container_id().map(ContainerId::as_str), Some("c1"));
            assert_eq!(recs[0].stage().map(|s| s.as_str()), Some("prepare_rootfs"));
            seen.push(
                recs[0]
                    .reason()
                    .map(|r| r.as_str().to_string())
                    .expect("reason"),
            );
        }
        let all: Vec<String> = ViolationReason::ROOTFS_OVERLAY_REASONS
            .iter()
            .map(|r| r.as_str().to_string())
            .collect();
        assert_eq!(seen, all);
    }
}

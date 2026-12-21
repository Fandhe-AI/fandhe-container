//! overlay の rootfs の 3 層を start で固定し、層どうしの重なりと bundle の外への逸脱を拒否する（OCI-2・SEC-1・#5395）。
//!
//! - 固定: lower は `/` から、upper・work は bundle から、1 要素ずつリンク非追従で開く（`exec::open_dir_beneath`）
//! - 監査: 層の経路の symlink・不在（`path_*`）と配置の拒否（`rootfs_overlay_*`）の理由を `RootfsPinError` で
//!   運び、start が記録する
//! - 重なり: 固定した fd から `..` を辿った祖先の `(st_dev, st_ino)` で判定する（字面ではなく実体）
//! - bundle の差し替え: rootfs と層は別々に `/` から辿る。間に bundle が別物になれば rootfs の祖先に今の bundle が
//!   無いので拒む（配下の bind mount は `..` が載せた先の親へ出るため通る）
//! - 残り: lower を bind の別名で別の場所に見せた重なりは `..` では見えない。カーネルの overlay の重なり検査が
//!   最後の砦になる
//! - 判定後の rename: `Layout::check` はやり直さない。子が establish の後に各層を絶対パスからリンク非追従で開き直し、
//!   `(st_dev, st_ino)` が固定と一致した fd だけを fsconfig へ渡す（`exec::overlay_rootfs`）。symlink の無い固定の
//!   文字列で親は 1 つのため、同じパスに同じ inode があれば祖先の関係は固定時と変わらない

use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::sync::Arc;

#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use super::launch::{BundleLock, RootfsDir, RootfsPinError};
use crate::traits::{ErrorCode, RootfsOverlayRecord, TraitError};

/// 固定した overlay の 3 層（lower・upper・work の fd と、子が開き直す絶対パス）。Linux 以外では作れない。
///
/// - clone は fd を共有し、同一性（`PartialEq`）は fd の同一性で見る（`RootfsDir` と同じ）
/// - fd は establish 前の mount namespace のもので overlay に渡せない。子は開き直して照合する（モジュール doc）
#[derive(Debug, Clone)]
pub(crate) struct RootfsOverlayPins {
    #[cfg(target_os = "linux")]
    fds: [Arc<OwnedFd>; 3],
    /// 固定した bundle（O_PATH）。再 launch が所有ロックを掛ける実体。
    #[cfg(target_os = "linux")]
    bundle: Arc<OwnedFd>,
    #[cfg(target_os = "linux")]
    paths: [PathBuf; 3],
    /// 固定時に fd から `..` を辿った鎖（先頭が層、末尾が `/`）。bind の元の照合が使う。
    #[cfg(target_os = "linux")]
    chains: [Ancestry; 3],
    /// Linux 以外では構築できないことを型で表す。
    #[cfg(not(target_os = "linux"))]
    never: std::convert::Infallible,
}

impl PartialEq for RootfsOverlayPins {
    fn eq(&self, other: &Self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.fds
                .iter()
                .zip(&other.fds)
                .all(|(a, b)| Arc::ptr_eq(a, b))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = other;
            match self.never {}
        }
    }
}

impl Eq for RootfsOverlayPins {}

#[cfg(target_os = "linux")]
impl RootfsOverlayPins {
    /// lower・upper・work の絶対パス（upper・work は bundle を前置した値）。
    pub(crate) fn paths(&self) -> [&Path; 3] {
        let [lower, upper, work] = &self.paths;
        [lower, upper, work]
    }

    /// lower・upper・work の固定した fd（O_PATH）。
    pub(crate) fn fds(&self) -> [BorrowedFd<'_>; 3] {
        let [lower, upper, work] = &self.fds;
        [lower.as_fd(), upper.as_fd(), work.as_fd()]
    }
}

/// bind の元の照合に使う層の実体（絶対パス・固定時の鎖・固定した fd の mount ID）。
pub(crate) type LayerIdentity<'a> = (&'a Path, &'a [(u64, u64)], Option<u64>);

impl RootfsOverlayPins {
    /// upper・work を持つ bundle の所有ロックを待たずに取る（固定した実体に掛ける。CORE-2・OCI-2）。
    pub(super) fn lock_bundle(&self) -> Result<BundleLock, TraitError> {
        #[cfg(target_os = "linux")]
        {
            BundleLock::acquire_dir(self.bundle.as_fd())
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self.never {}
        }
    }

    /// lower・upper・work の実体。mount ID を読めない層は `None` を持つ（呼び出し側が fail-closed にする）。
    /// Linux 以外では値が無い（`never`）。
    pub(crate) fn layer_identities(&self) -> [LayerIdentity<'_>; 3] {
        #[cfg(target_os = "linux")]
        {
            let mnt =
                |i: usize| super::mountinfo_identity::read_fd_mnt_id(self.fds[i].as_fd()).ok();
            let [lower, upper, work] = self.paths();
            let [cl, cu, cw] = &self.chains;
            [(lower, cl, mnt(0)), (upper, cu, mnt(1)), (work, cw, mnt(2))]
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self.never {}
        }
    }
}

/// `record` の 3 層を固定し、`rootfs`（固定済みの宛先）と合わせて配置を検査する。
///
/// - 前提: `bundle` は絶対パス。lower の最上位は実効 uid が検索できること（鎖を lower の fd から引く）。展開器は
///   最上位を 0700・コンテナ 0 の写像先の所有にし、rootless の写像はコンテナ 0 を起動者の uid に写すので満たす
/// - エラー: 層の経路に symlink・非ディレクトリ・不在があれば `InvalidArgument`（理由つき）、重なり・
///   bundle の外（`rootfs` を含む）は `InvalidArgument`、I/O の失敗は `Internal`。Linux 以外は `Unimplemented`
#[cfg(target_os = "linux")]
pub(super) fn pin_rootfs_overlay(
    bundle: &Path,
    rootfs: &RootfsDir,
    record: &RootfsOverlayRecord,
) -> Result<RootfsOverlayPins, RootfsPinError> {
    use crate::exec::ViolationReason;
    use std::ffi::OsStr;
    use std::path::Component;

    // 記録は Normal 要素だけに正規化済み。それ以外が来たら落とさず拒む。
    fn names(rel: &Path) -> Result<Vec<&OsStr>, TraitError> {
        rel.components()
            .map(|c| match c {
                Component::Normal(n) => Ok(n),
                _ => Err(invalid(
                    "rootfs overlay upper and work must be inside the bundle",
                )),
            })
            .collect()
    }
    let open = |base: &Path, rel: &[&OsStr]| {
        crate::exec::open_dir_beneath(base, rel).map_err(|e| {
            let error =
                invalid("rootfs overlay layer must be a directory reachable without symlinks");
            match e.violation.as_ref().map(|v| v.reason) {
                // 運ぶのは `MOUNT_REASONS`（control_relay）にある 2 理由だけ。`base` 自体の理由（`rootfs_*`）は
                // 層を rootfs と誤読させるため運ばない。
                Some(
                    reason @ (ViolationReason::PathSymlinkOrNotDirectory
                    | ViolationReason::PathMissing),
                ) => RootfsPinError::with_violation(error, Some(reason)),
                Some(_) => error.into(),
                None => TraitError::new(e.code, "failed to pin the rootfs overlay layers").into(),
            }
        })
    };
    let bundle_fd = open(bundle, &[])?;
    let lower = open(Path::new("/"), &names(lower_rel(record.lower())?)?)?;
    let upper = open(bundle, &names(record.upper())?)?;
    let work = open(bundle, &names(record.work())?)?;
    let layout = Layout {
        bundle: identity(bundle_fd.as_fd())?,
        lower: ancestry(lower.as_fd())?,
        upper: ancestry(upper.as_fd())?,
        work: ancestry(work.as_fd())?,
        rootfs: ancestry(rootfs.as_fd())?,
    };
    layout.check().map_err(|e| {
        let reason = match e {
            LayoutError::Overlap => ViolationReason::RootfsOverlayLayersOverlap,
            LayoutError::Outside | LayoutError::RootfsOutside => {
                ViolationReason::RootfsOverlayLayerOutsideBundle
            }
        };
        RootfsPinError::with_violation(invalid(e.message()), Some(reason))
    })?;
    let Layout {
        lower: lower_chain,
        upper: upper_chain,
        work: work_chain,
        ..
    } = layout;
    Ok(RootfsOverlayPins {
        fds: [Arc::new(lower), Arc::new(upper), Arc::new(work)],
        bundle: Arc::new(bundle_fd),
        paths: [
            record.lower().to_path_buf(),
            bundle.join(record.upper()),
            bundle.join(record.work()),
        ],
        chains: [lower_chain, upper_chain, work_chain],
    })
}

/// lower（絶対パス）の `/` からの相対。理由（`path_*`）を `/` 起点で取るために使う。
#[cfg(target_os = "linux")]
fn lower_rel(lower: &Path) -> Result<&Path, TraitError> {
    lower
        .strip_prefix("/")
        .map_err(|_| invalid("rootfs overlay lower must be an absolute path"))
}

/// Linux 以外は層を fd で固定できないため起動しない（fail-closed）。
#[cfg(not(target_os = "linux"))]
pub(super) fn pin_rootfs_overlay(
    _bundle: &Path,
    _rootfs: &RootfsDir,
    _record: &RootfsOverlayRecord,
) -> Result<RootfsOverlayPins, RootfsPinError> {
    Err(RootfsPinError::without_violation(TraitError::new(
        ErrorCode::Unimplemented,
        "rootfs overlay requires Linux",
    )))
}

#[cfg(any(target_os = "linux", test))]
type Identity = (u64, u64);

/// 自分から `/` までの実体（先頭が自分）。
#[cfg(any(target_os = "linux", test))]
type Ancestry = Vec<Identity>;

/// 配置の検査の入力（I/O なし）。
#[cfg(any(target_os = "linux", test))]
struct Layout {
    bundle: Identity,
    lower: Ancestry,
    upper: Ancestry,
    work: Ancestry,
    rootfs: Ancestry,
}

/// 配置の拒否の種類（start が監査の理由へ写す）。
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LayoutError {
    Overlap,
    Outside,
    RootfsOutside,
}

#[cfg(target_os = "linux")]
impl LayoutError {
    fn message(self) -> &'static str {
        match self {
            Self::Overlap => "rootfs overlay layers must not overlap",
            Self::Outside => "rootfs overlay upper and work must be inside the bundle",
            Self::RootfsOutside => "rootfs must be inside the bundle",
        }
    }
}

#[cfg(any(target_os = "linux", test))]
impl Layout {
    /// どの 2 層も同じでも祖先と子孫でもなく、upper・work・rootfs が bundle の真下の木にあること。
    fn check(&self) -> Result<(), LayoutError> {
        let layers = [&self.lower, &self.upper, &self.work, &self.rootfs];
        for (i, a) in layers.iter().enumerate() {
            for (j, b) in layers.iter().enumerate() {
                if i != j && a.first().is_some_and(|id| b.contains(id)) {
                    return Err(LayoutError::Overlap);
                }
            }
        }
        for (chain, outside) in [
            (&self.upper, LayoutError::Outside),
            (&self.work, LayoutError::Outside),
            (&self.rootfs, LayoutError::RootfsOutside),
        ] {
            if !chain.iter().skip(1).any(|id| *id == self.bundle) {
                return Err(outside);
            }
        }
        Ok(())
    }
}

/// 祖先を辿る上限（PATH_MAX の要素数を超える深さは拒否する）。
#[cfg(target_os = "linux")]
const MAX_DEPTH: usize = 4096;

/// `fd` から `..` をリンク非追従で辿り、`/`（`..` が自分を指す）までの実体を集める。
#[cfg(target_os = "linux")]
fn ancestry(fd: BorrowedFd<'_>) -> Result<Ancestry, TraitError> {
    let mut chain = vec![identity(fd)?];
    let mut cur = crate::sys::open_dir_path_nofollow(Some(fd), c"..").map_err(|_| internal())?;
    while chain.len() <= MAX_DEPTH {
        let id = identity(cur.as_fd())?;
        if chain.last() == Some(&id) {
            return Ok(chain);
        }
        chain.push(id);
        cur =
            crate::sys::open_dir_path_nofollow(Some(cur.as_fd()), c"..").map_err(|_| internal())?;
    }
    Err(invalid("rootfs overlay layer path is too deep"))
}

#[cfg(target_os = "linux")]
fn identity(fd: BorrowedFd<'_>) -> Result<Identity, TraitError> {
    use std::os::unix::fs::MetadataExt as _;
    let file = std::fs::File::from(fd.try_clone_to_owned().map_err(|_| internal())?);
    let m = file.metadata().map_err(|_| internal())?;
    Ok((m.dev(), m.ino()))
}

#[cfg(target_os = "linux")]
fn invalid(message: &'static str) -> TraitError {
    TraitError::new(ErrorCode::InvalidArgument, message)
}

#[cfg(target_os = "linux")]
fn internal() -> TraitError {
    TraitError::new(
        ErrorCode::Internal,
        "failed to pin the rootfs overlay layers",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `/`=1, bundle=2, rootfs=3, upper の親=4, upper=5, work=6, lower=10 の正しい配置。
    fn good() -> Layout {
        Layout {
            bundle: (0, 2),
            lower: vec![(0, 10), (0, 1)],
            upper: vec![(0, 5), (0, 4), (0, 2), (0, 1)],
            work: vec![(0, 6), (0, 4), (0, 2), (0, 1)],
            rootfs: vec![(0, 3), (0, 2), (0, 1)],
        }
    }

    fn message(layout: &Layout) -> Option<LayoutError> {
        layout.check().err()
    }

    const OVERLAP: LayoutError = LayoutError::Overlap;
    const OUTSIDE: LayoutError = LayoutError::Outside;

    type Case = (&'static str, fn(&mut Layout), LayoutError);

    /// OCI-2・SEC-1: 重ならず upper・work が bundle 内なら受ける。
    #[test]
    fn oci2_5395_layout_accepts_disjoint_layers() {
        assert_eq!(message(&good()), None);
    }

    /// OCI-2・SEC-1(#5472): rootfs は bundle の直下でも深い所でも受け、祖先に bundle が無ければ拒む。
    #[test]
    fn oci2_5472_layout_requires_rootfs_inside_bundle() {
        let mut l = good();
        l.rootfs = vec![(0, 3), (0, 8), (0, 7), (0, 2), (0, 1)];
        assert_eq!(message(&l), None);
        l.rootfs = vec![(0, 3), (0, 9), (0, 1)];
        assert_eq!(message(&l), Some(LayoutError::RootfsOutside));
    }

    /// OCI-2・SEC-1・SEC-4(#5472): 実ディレクトリで、rootfs の固定の後に bundle が別物になれば拒み、そのままなら通す。
    /// lower の最上位は展開器と同じ 0700。
    #[cfg(target_os = "linux")]
    #[test]
    fn oci2_5472_pin_rejects_bundle_replaced_after_rootfs_pin() {
        use std::os::unix::fs::PermissionsExt as _;
        let (_scratch, dir) = crate::test_support::scratch_child("fandhe-ov-5472", "d");
        let (bundle, lower) = (dir.join("b"), dir.join("lower"));
        std::fs::create_dir(&lower).unwrap();
        std::fs::set_permissions(&lower, std::fs::Permissions::from_mode(0o700)).unwrap();
        let populate = || {
            for d in ["rootfs", "deep/er/rootfs", "ov/upper", "ov/work"] {
                std::fs::create_dir_all(bundle.join(d)).unwrap();
            }
        };
        populate();
        let record = RootfsOverlayRecord::new(lower, "ov/upper".into(), "ov/work".into()).unwrap();
        let pinned = ["rootfs", "deep/er/rootfs"]
            .map(|rel| RootfsDir::pin(&bundle, &bundle.join(rel)).expect(rel));
        for rootfs in &pinned {
            pin_rootfs_overlay(&bundle, rootfs, &record).expect("same bundle");
        }
        std::fs::rename(&bundle, dir.join("old")).unwrap();
        populate();
        for rootfs in &pinned {
            let err = pin_rootfs_overlay(&bundle, rootfs, &record).expect_err("replaced bundle");
            assert_eq!(
                err.violation(),
                Some(crate::exec::ViolationReason::RootfsOverlayLayerOutsideBundle)
            );
            let err = err.into_error();
            assert_eq!(err.code(), ErrorCode::InvalidArgument);
            assert_eq!(err.message(), "rootfs must be inside the bundle");
        }
    }

    /// OCI-2・SEC-1: 同じ実体・祖先と子孫・bundle の外・bundle そのものを拒否する。
    #[test]
    fn oci2_5395_layout_rejects_overlap_and_escape() {
        let cases: [Case; 6] = [
            ("upper is rootfs", |l| l.upper = l.rootfs.clone(), OVERLAP),
            (
                "rootfs inside upper",
                |l| l.rootfs = vec![(0, 7), (0, 5), (0, 4), (0, 2), (0, 1)],
                OVERLAP,
            ),
            (
                "lower inside upper",
                |l| l.lower = vec![(0, 8), (0, 5), (0, 4), (0, 2), (0, 1)],
                OVERLAP,
            ),
            (
                "work is lower ancestor",
                |l| l.lower = vec![(0, 10), (0, 6), (0, 4), (0, 2), (0, 1)],
                OVERLAP,
            ),
            (
                "upper outside bundle",
                |l| l.upper = vec![(0, 5), (0, 1)],
                OUTSIDE,
            ),
            ("work is bundle", |l| l.work = vec![(0, 2), (0, 1)], OVERLAP),
        ];
        for (name, mutate, want) in cases {
            let mut l = good();
            mutate(&mut l);
            assert_eq!(message(&l), Some(want), "{name}");
        }
    }
}

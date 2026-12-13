//! overlay の rootfs 用に、bundle へ空の rootfs と `.fandhe-overlay/{upper,work}` を作る・戻す（OCI-2・SEC-1・#5395）。
//!
//! - 前提: 呼び出し元が bundle のロック（`BundleLock`）を作成から状態作成・巻き戻しまで保持する
//! - 作成・削除はロックが固定した bundle の fd からの、リンク非追従の 1 要素ずつの操作に限る（途中の要素を
//!   symlink へ差し替えられても bundle の外を作らない・消さない）
//! - 巻き戻しは作った実体（dev・ino）と一致し、空のものだけを消す
//! - 作成世代の証跡: `.fandhe-overlay` の直下に印（トークン）を置き、トークンと upper・work の (dev, ino) を記録へ
//!   載せる（`RootfsOverlayOwner`）。印は upper・work の外でコンテナから見えない
//! - delete はまだ層を消さない（単位 6・未実装）。入れる削除は、この証跡と照合できた層だけを消す

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

use super::image_rootfs::{ImageRootfsPrivilege, RecordedRootfsRemoval};
use super::launch::BundleLock;
use crate::traits::{ErrorCode, RootfsOverlayOwner, RootfsOverlayRecord, TraitError};

/// upper・work の親（`root.path` と重ねない予約名）。
const OVERLAY_DIR: &str = ".fandhe-overlay";

/// bundle 直下の名前 1 つの `root.path` と、lower から状態の記録を作る。
///
/// `root.path` を名前 1 つに限るのは、upper・work と重ならないことを字面で保てるため。違反は `InvalidArgument`。
pub(super) fn overlay_plan<'p>(
    root_path: &'p Path,
    lower: &Path,
) -> Result<(&'p OsStr, RootfsOverlayRecord), TraitError> {
    let mut parts = root_path.components();
    let name = match (parts.next(), parts.next()) {
        (Some(Component::Normal(n)), None) if n != OVERLAY_DIR => n,
        _ => {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "rootfs overlay requires root.path to be a single directory name in the bundle",
            ));
        }
    };
    let rel = |leaf: &str| PathBuf::from(OVERLAY_DIR).join(leaf);
    let record = RootfsOverlayRecord::new(lower.to_path_buf(), rel("upper"), rel("work"))?;
    Ok((name, record))
}

#[cfg(target_os = "linux")]
pub(super) use imp::BundleOverlayDirs;

/// delete で overlay のコンテナの rootfs・upper・work を消す（OCI-2・SEC-1・#5395）。
///
/// - 前提: `lock` を後始末の終わりまで保持し、コンテナのプロセスは無い（delete が cgroup と状態を消した後）
/// - 順序: config の `root.path`（名前 1 つ）を `rmdir` → upper・work の木 → 空の `.fandhe-overlay`
/// - rootfs が空でない・マウントポイント・symlink なら何も消さず `FailedPrecondition`（fail-closed）
/// - 消すのはロックした bundle の fd の下だけ。lower が bundle の下に解決されるなら何も消さない
/// - 戻り値: 1 つでも消せば `Removed`、どれも無ければ `NotPresent`
#[cfg(target_os = "linux")]
pub(super) fn remove_overlay_dirs(
    lock: &BundleLock,
    rec: &RootfsOverlayRecord,
    privilege: &ImageRootfsPrivilege,
    deadline: Option<std::time::Instant>,
) -> Result<RecordedRootfsRemoval, TraitError> {
    imp::remove_overlay_dirs(lock, rec, privilege, deadline)
}

/// 試験用: bundle をロックして [`remove_overlay_dirs`] を呼ぶ。戻り値は 1 つでも消したか。
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn remove_overlay_dirs_in(
    bundle: &Path,
    rec: &RootfsOverlayRecord,
) -> Result<bool, TraitError> {
    let lock = BundleLock::acquire_resolved(bundle)?;
    let r = remove_overlay_dirs(&lock, rec, &ImageRootfsPrivilege::HostEffectiveIds, None)?;
    Ok(matches!(r, RecordedRootfsRemoval::Removed))
}

/// Linux 以外は bundle のロックを取れず、ここへ来ない（来ても消さない）。
#[cfg(not(target_os = "linux"))]
pub(super) fn remove_overlay_dirs(
    _lock: &BundleLock,
    _rec: &RootfsOverlayRecord,
    _privilege: &ImageRootfsPrivilege,
    _deadline: Option<std::time::Instant>,
) -> Result<RecordedRootfsRemoval, TraitError> {
    Err(TraitError::new(
        ErrorCode::Unimplemented,
        "rootfs overlay requires Linux",
    ))
}

/// Linux 以外は bundle を fd で固定できないため作らない（`create` が `Unimplemented`。fail-closed）。
#[cfg(not(target_os = "linux"))]
pub(super) struct BundleOverlayDirs(std::convert::Infallible);

#[cfg(not(target_os = "linux"))]
impl BundleOverlayDirs {
    pub(super) fn create(_lock: &BundleLock, _rootfs_name: &OsStr) -> Result<Self, TraitError> {
        Err(TraitError::new(
            ErrorCode::Unimplemented,
            "rootfs overlay requires Linux",
        ))
    }

    pub(super) fn is_rootfs(&self, _rootfs: &Path) -> bool {
        match self.0 {}
    }

    pub(super) fn owner(&self) -> Option<&RootfsOverlayOwner> {
        match self.0 {}
    }

    pub(super) fn rollback(self) {
        match self.0 {}
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::ffi::{CStr, CString, OsStr};
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    use super::{
        BundleLock, ErrorCode, ImageRootfsPrivilege, OVERLAY_DIR, RecordedRootfsRemoval,
        RootfsOverlayOwner, RootfsOverlayRecord, TraitError, overlay_plan,
    };
    use crate::oci_runtime::config::load_config;
    use crate::oci_runtime::image_rootfs::{new_owner_token, remove_bundle_relative_tree_until};
    use crate::sys::{self, SysError};

    /// `.fandhe-overlay` の直下の印のファイル名（中身はトークン 1 行。0400）。
    pub(in crate::oci_runtime) const OWNER_FILE: &str = ".fandhe-overlay-owner";

    pub(super) fn remove_overlay_dirs(
        lock: &BundleLock,
        rec: &RootfsOverlayRecord,
        privilege: &ImageRootfsPrivilege,
        deadline: Option<std::time::Instant>,
    ) -> Result<RecordedRootfsRemoval, TraitError> {
        use std::os::fd::AsRawFd;
        let bundle = lock.dir_fd();
        // config はロックした実体の下を読む（bundle の経路の差し替えを辿らない）。
        let config_path = format!("/proc/self/fd/{}/config.json", bundle.as_raw_fd());
        let config = load_config(Path::new(&config_path)).map_err(|_| {
            TraitError::new(
                ErrorCode::InvalidArgument,
                "bundle config is unreadable; rootfs overlay directories were kept",
            )
        })?;
        let (name, _) = overlay_plan(config.root().path(), rec.lower())?;
        // lower が bundle の下に解決されるなら、upper・work の木が共有の木を含みうるので何も消さない。
        let bundle_real = std::fs::read_link(format!("/proc/self/fd/{}", bundle.as_raw_fd()))
            .map_err(|_| kept("bundle path is unreadable"))?;
        match std::fs::canonicalize(rec.lower()) {
            Ok(l) if !l.starts_with(&bundle_real) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(kept("overlay lower is inside the bundle or unresolvable")),
        }
        let mut removed = false;
        // rmdir は symlink を辿らず、空でない・マウントポイントなら失敗する。ここで止め、upper・work に触れない。
        match sys::remove_dir_at(bundle, &c_os(name)?) {
            Ok(()) => removed = true,
            Err(SysError::Os(n)) if n == sys::ENOENT => {}
            Err(_) => return Err(kept("overlay rootfs is not an empty directory")),
        }
        // upper・work の実体は記録と照合しない。`.fandhe-overlay` は core の予約名で、消すのは bundle と同じ
        // マウントの中だけのため、差し替えられた木も bundle に書ける者が bundle の中へ置いたものに限られる。
        for layer in [rec.upper(), rec.work()] {
            match remove_bundle_relative_tree_until(bundle, layer, privilege, deadline)? {
                RecordedRootfsRemoval::Removed => removed = true,
                RecordedRootfsRemoval::NotPresent => {}
            }
        }
        let in_overlay_dir = |p: &Path| p.parent() == Some(Path::new(OVERLAY_DIR));
        if in_overlay_dir(rec.upper()) && in_overlay_dir(rec.work()) {
            match sys::remove_dir_at(bundle, &c_name(OVERLAY_DIR)?) {
                Ok(()) => removed = true,
                Err(SysError::Os(n)) if n == sys::ENOENT => {}
                Err(_) => return Err(kept("overlay directory is not empty")),
            }
        }
        Ok(if removed {
            RecordedRootfsRemoval::Removed
        } else {
            RecordedRootfsRemoval::NotPresent
        })
    }

    fn c_os(s: &OsStr) -> Result<CString, TraitError> {
        CString::new(s.as_bytes())
            .map_err(|_| TraitError::new(ErrorCode::InvalidArgument, "root.path contains NUL"))
    }

    fn kept(what: &str) -> TraitError {
        TraitError::new(
            ErrorCode::FailedPrecondition,
            format!("{what}; rootfs overlay directories were kept"),
        )
    }

    /// 作った 1 件（親の fd・名前・作成直後の実体）。
    struct Created {
        parent: OwnedFd,
        name: CString,
        identity: (u64, u64),
    }

    /// 作ったディレクトリ（作成順）。drop は何も消さない（残す側。消すのは [`Self::rollback`] だけ）。
    pub(in crate::oci_runtime) struct BundleOverlayDirs {
        created: Vec<Created>,
        /// 印を排他作成できた `.fandhe-overlay` の fd と印の実体（巻き戻しはこの実体のときだけ印を消す）。
        marked: Option<(OwnedFd, (u64, u64))>,
        owner: Option<RootfsOverlayOwner>,
    }

    impl BundleOverlayDirs {
        /// ロックした bundle に `rootfs_name`（0755）と `.fandhe-overlay`（0700）・`upper`（0755）・`work`（0700）を排他作成する。
        ///
        /// - エラー: 既存は `AlreadyExists`、それ以外は `Internal`。失敗時は作った分を戻してから返す
        pub(in crate::oci_runtime) fn create(
            lock: &BundleLock,
            rootfs_name: &OsStr,
        ) -> Result<Self, TraitError> {
            let mut dirs = Self {
                created: Vec::new(),
                marked: None,
                owner: None,
            };
            match dirs.create_all(lock.dir_fd(), rootfs_name) {
                Ok(()) => Ok(dirs),
                Err(e) => {
                    dirs.rollback();
                    Err(e)
                }
            }
        }

        fn create_all(
            &mut self,
            bundle: BorrowedFd<'_>,
            rootfs_name: &OsStr,
        ) -> Result<(), TraitError> {
            let rootfs = CString::new(rootfs_name.as_bytes()).map_err(|_| {
                TraitError::new(ErrorCode::InvalidArgument, "root.path contains NUL")
            })?;
            let parent = c_name(OVERLAY_DIR)?;
            self.make(bundle, &rootfs, 0o755)?;
            self.make(bundle, &parent, 0o700)?;
            // 作った実体を fd で固定し、upper・work はその fd から作る（名前の差し替えを辿らない）。
            let pinned = sys::open_dir_path_nofollow(Some(bundle), &parent).map_err(internal)?;
            if self.created.last().map(|c| c.identity) != Some(fd_identity(pinned.as_fd())?) {
                return Err(changed());
            }
            self.make(pinned.as_fd(), &c_name("upper")?, 0o755)?;
            self.make(pinned.as_fd(), &c_name("work")?, 0o700)?;
            let (Some(upper), Some(work)) = (self.created.get(2), self.created.get(3)) else {
                return Err(changed());
            };
            let (upper, work) = (upper.identity, work.identity);
            let token = new_owner_token()?;
            let owner = RootfsOverlayOwner::new(token, upper, work)?;
            let file = create_owner_file(pinned.as_fd())?;
            // 書き込みの失敗でも作りかけの印を巻き戻しが消せるよう、作れた実体を先に残す。
            let id = file.metadata().map_err(|_| marker_error())?;
            self.marked = Some((pinned, (id.dev(), id.ino())));
            write_owner_token(file, owner.token())?;
            self.owner = Some(owner);
            Ok(())
        }

        /// 作成世代の証跡（作成に成功したときだけ `Some`）。
        pub(in crate::oci_runtime) fn owner(&self) -> Option<&RootfsOverlayOwner> {
            self.owner.as_ref()
        }

        fn make(
            &mut self,
            parent: BorrowedFd<'_>,
            name: &CStr,
            mode: u32,
        ) -> Result<(), TraitError> {
            sys::mkdir_at(parent, name, mode).map_err(|e| match e {
                SysError::Os(n) if n == sys::EEXIST => TraitError::new(
                    ErrorCode::AlreadyExists,
                    "rootfs overlay directories already exist in the bundle",
                ),
                e => internal(e),
            })?;
            // 実体を読めなければ記録しない（巻き戻しの対象から外し、残す側に倒す）。
            let identity = identity_at(parent, name)?;
            let parent = parent.try_clone_to_owned().map_err(|_| {
                TraitError::new(
                    ErrorCode::Internal,
                    "failed to create rootfs overlay directories",
                )
            })?;
            self.created.push(Created {
                parent,
                name: name.to_owned(),
                identity,
            });
            Ok(())
        }

        /// `rootfs` が作った rootfs の実体か（検証済みの経路が差し替えられていないことの確認）。
        pub(in crate::oci_runtime) fn is_rootfs(&self, rootfs: &Path) -> bool {
            match (self.created.first(), std::fs::symlink_metadata(rootfs)) {
                (Some(c), Ok(m)) => m.is_dir() && c.identity == (m.dev(), m.ino()),
                _ => false,
            }
        }

        /// 作った逆順に、作った実体のままのものだけを消す（中身があれば `rmdir` が失敗し、残す）。
        pub(in crate::oci_runtime) fn rollback(self) {
            if let (Some((dir, id)), Ok(name)) = (&self.marked, c_name(OWNER_FILE))
                && owner_file_identity(dir.as_fd()) == Some(*id)
            {
                let _ = sys::remove_file_at(dir.as_fd(), &name);
            }
            for c in self.created.iter().rev() {
                if identity_at(c.parent.as_fd(), &c.name).ok() == Some(c.identity) {
                    let _ = sys::remove_dir_at(c.parent.as_fd(), &c.name);
                }
            }
        }
    }

    fn owner_file_path(dir: BorrowedFd<'_>) -> String {
        use std::os::fd::AsRawFd;
        format!("/proc/self/fd/{}/{OWNER_FILE}", dir.as_raw_fd())
    }

    /// 固定した `.fandhe-overlay` の直下へ印を排他作成する（リンク非追従・0400）。
    fn create_owner_file(dir: BorrowedFd<'_>) -> Result<std::fs::File, TraitError> {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .custom_flags(sys::O_NOFOLLOW)
            .open(owner_file_path(dir))
            .map_err(|_| marker_error())
    }

    fn write_owner_token(mut file: std::fs::File, token: &str) -> Result<(), TraitError> {
        use std::io::Write;
        file.write_all(format!("{token}\n").as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|_| marker_error())
    }

    /// 印の名前が今指す実体（リンクは辿らない）。
    fn owner_file_identity(dir: BorrowedFd<'_>) -> Option<(u64, u64)> {
        let m = std::fs::symlink_metadata(owner_file_path(dir)).ok()?;
        m.is_file().then(|| (m.dev(), m.ino()))
    }

    fn marker_error() -> TraitError {
        TraitError::new(
            ErrorCode::Internal,
            "failed to write rootfs overlay owner marker",
        )
    }

    fn c_name(s: &str) -> Result<CString, TraitError> {
        CString::new(s).map_err(|_| internal(SysError::Os(sys::EINVAL)))
    }

    /// `parent` 直下の `name` をリンク非追従で開き、ディレクトリの (dev, ino) を返す。
    fn identity_at(parent: BorrowedFd<'_>, name: &CStr) -> Result<(u64, u64), TraitError> {
        let fd = sys::open_dir_path_nofollow(Some(parent), name).map_err(|e| match e {
            SysError::Os(n) if n == sys::ENOTDIR || n == sys::ELOOP => changed(),
            e => internal(e),
        })?;
        fd_identity(fd.as_fd())
    }

    fn fd_identity(fd: BorrowedFd<'_>) -> Result<(u64, u64), TraitError> {
        let file = std::fs::File::from(fd.try_clone_to_owned().map_err(|_| changed())?);
        let m = file.metadata().map_err(|_| changed())?;
        Ok((m.dev(), m.ino()))
    }

    fn internal(_: SysError) -> TraitError {
        TraitError::new(
            ErrorCode::Internal,
            "failed to create rootfs overlay directories",
        )
    }

    fn changed() -> TraitError {
        TraitError::new(
            ErrorCode::InvalidArgument,
            "rootfs overlay directories changed while preparing",
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// SEC-1: 巻き戻しは排他作成できた印の実体だけを消し、同じ名前の別の実体は残す。
        #[test]
        fn sec1_5395_rollback_removes_only_created_marker() {
            let dir = std::env::temp_dir().join(format!("bo-mark-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).expect("dir");
            let open = || {
                sys::open_dir_path_nofollow(None, &c_name(dir.to_str().unwrap()).unwrap()).unwrap()
            };
            let marker = dir.join(OWNER_FILE);
            std::fs::write(&marker, b"other\n").expect("other");
            let other = std::fs::metadata(&marker).unwrap();
            let rollback = |id| {
                let dirs = BundleOverlayDirs {
                    created: Vec::new(),
                    marked: Some((open(), id)),
                    owner: None,
                };
                dirs.rollback();
            };
            rollback((other.dev(), other.ino() + 1));
            assert_eq!(std::fs::read(&marker).expect("kept"), b"other\n");
            rollback((other.dev(), other.ino()));
            assert!(!marker.exists());
            std::fs::remove_dir(&dir).expect("cleanup");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// OCI-2: `root.path` は bundle 直下の名前 1 つ（予約名を除く）だけを受け、記録は予約名の下の upper・work。
    #[test]
    fn oci2_5395_overlay_plan_accepts_single_name_only() {
        let lower = Path::new("/images/rootfs/sha256/ab/rootfs");
        let (name, rec) = overlay_plan(Path::new("rootfs"), lower).expect("plan");
        assert_eq!(name, OsStr::new("rootfs"));
        assert_eq!(rec.upper(), Path::new(".fandhe-overlay/upper"));
        assert_eq!(rec.lower(), lower);
        for bad in ["a/b", "/abs", ".fandhe-overlay", "..", ""] {
            let e = overlay_plan(Path::new(bad), lower).expect_err(bad);
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{bad}");
        }
        assert_eq!(
            overlay_plan(Path::new("rootfs"), Path::new("rel"))
                .expect_err("relative lower")
                .code(),
            ErrorCode::InvalidArgument
        );
    }

    #[cfg(target_os = "linux")]
    fn bundle_with_overlay(
        lower_in_bundle: bool,
    ) -> (crate::scratch_root::ScratchDir, PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt as _;
        let (scratch, dir) = crate::test_support::scratch_child("fandhe-overlay-rm", "t");
        let bundle = dir.join("bundle");
        let lower = if lower_in_bundle {
            bundle.join(".fandhe-overlay/upper/shared")
        } else {
            dir.join("lower")
        };
        for d in [
            "rootfs",
            ".fandhe-overlay/upper/etc",
            ".fandhe-overlay/work/work",
        ] {
            std::fs::create_dir_all(bundle.join(d)).unwrap();
        }
        std::fs::create_dir_all(&lower).unwrap();
        std::fs::write(lower.join("marker"), "lower").unwrap();
        std::fs::write(bundle.join(".fandhe-overlay/upper/etc/f"), "x").unwrap();
        // カーネルが作る work/work はモード 0。
        let work_work = bundle.join(".fandhe-overlay/work/work");
        std::fs::set_permissions(&work_work, std::fs::Permissions::from_mode(0o0)).unwrap();
        std::fs::write(
            bundle.join("config.json"),
            r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/true"],"cwd":"/"}}"#,
        )
        .unwrap();
        (scratch, bundle, lower)
    }

    /// OCI-2・SEC-1: 空の rootfs と upper・work（モード 0 の work/work を含む）を消し、lower と config は残す。
    #[cfg(target_os = "linux")]
    #[test]
    fn oci2_sec1_5395_remove_overlay_dirs_removes_layers_and_keeps_lower() {
        let (_s, bundle, lower) = bundle_with_overlay(false);
        let (_, rec) = overlay_plan(Path::new("rootfs"), &lower).unwrap();
        assert!(remove_overlay_dirs_in(&bundle, &rec).unwrap());
        for p in ["rootfs", ".fandhe-overlay"] {
            assert!(
                std::fs::symlink_metadata(bundle.join(p)).is_err(),
                "{p} must be removed"
            );
        }
        assert!(bundle.join("config.json").is_file());
        assert_eq!(
            std::fs::read_to_string(lower.join("marker")).unwrap(),
            "lower"
        );
        // 2 回目は何も無い。
        assert!(!remove_overlay_dirs_in(&bundle, &rec).unwrap());
    }

    /// SEC-1: lower が bundle の下に解決されるなら何も消さず `FailedPrecondition`。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_5395_remove_overlay_dirs_keeps_all_when_lower_is_inside_bundle() {
        let (_s, bundle, lower) = bundle_with_overlay(true);
        let (_, rec) = overlay_plan(Path::new("rootfs"), &lower).unwrap();
        let e = remove_overlay_dirs_in(&bundle, &rec).unwrap_err();
        assert_eq!(e.code(), ErrorCode::FailedPrecondition, "{e:?}");
        assert!(bundle.join("rootfs").is_dir());
        assert_eq!(
            std::fs::read_to_string(lower.join("marker")).unwrap(),
            "lower"
        );
        // 後始末の guard が消せるよう work/work のモードを戻す。
        use std::os::unix::fs::PermissionsExt as _;
        let ww = bundle.join(".fandhe-overlay/work/work");
        std::fs::set_permissions(ww, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

//! overlay の rootfs 用に、bundle へ空の rootfs と `.fandhe-overlay/{upper,work}` を作る・戻す（OCI-2・SEC-1・#5395）。
//!
//! - 前提: 呼び出し元が bundle のロック（`BundleLock`）を作成から状態作成・巻き戻しまで保持する
//! - 作成・削除はロックが固定した bundle の fd からの、リンク非追従の 1 要素ずつの操作に限る（途中の要素を
//!   symlink へ差し替えられても bundle の外を作らない・消さない）
//! - 巻き戻しは作った実体（dev・ino）と一致し、空のものだけを消す
//! - 作成世代の証跡: `.fandhe-overlay` の直下に印（トークン）を置き、トークンと upper・work・rootfs の (dev, ino) を
//!   記録へ載せる（`RootfsOverlayOwner`）。印は upper・work の外でコンテナから見えない
//! - delete（`remove_overlay_dirs`）はこの証跡と照合できた層・rootfs だけを消す

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

use super::image_rootfs::{ImageRootfsPrivilege, RecordedRootfsRemoval};
use super::launch::BundleLock;
use crate::traits::{ErrorCode, RootfsOverlayOwner, RootfsOverlayRecord, TraitError};

/// upper・work の親（`root.path` と重ねない予約名）。CLI は、消し切れなかった残りを見つけるのに使う。
pub const OVERLAY_DIR: &str = ".fandhe-overlay";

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
/// - 前提: overlay を載せたコンテナの mount namespace も残っていない。ほかの mount namespace のマウントはここから
///   見えず、残っていても止められない（残り得る場合は `docs/design/shared-rootfs-overlay.md`「所有と削除」）
/// - 照合: 記録の証跡（印のトークンと upper・work・rootfs の (dev, ino)）と合わなければ何も消さない。証跡の無い記録も同じ。
///   create の後に `root.path` を別のディレクトリへ書き換えても、そこは消さない。rootfs の値だけが無い旧い記録は、
///   rootfs を照合せずに消す（理由は同じ設計書の「作成世代の証跡」）
/// - 残る隙: rootfs の照合から `rmdir` までの差し替えは見分けられない。bundle へ書ける者は信頼する（消えるのは空のものだけ）
/// - 順序: config の `root.path`（名前 1 つ）を `rmdir` → upper・work の木 → 印 → 空の `.fandhe-overlay`
/// - rootfs が空でない・マウントポイント・symlink、lower が bundle の下なら何も消さず `FailedPrecondition`
/// - rootfs の `rmdir` の後に木の削除で止まる（途中のマウント・権限）と、一部が消えた状態で `Kept` になる
/// - 期限: 入口と最初の削除の直前で `deadline` を確かめ、過ぎていれば何も消さず `Timeout`（REPAIR-5）。木の削除中に
///   過ぎた場合は、一部が消えた状態で `Timeout`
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
        ensure_before_deadline(deadline)?;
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
        let rootfs = c_os(name)?;
        let Some((overlay, owner)) = verify_owner(bundle, rec, &rootfs)? else {
            // 証跡の置き場が無い。rootfs も無ければ消し終えた後で、あれば照合できないので残す。
            return match sys::open_path_nofollow_at(bundle, &rootfs) {
                Err(SysError::Os(n)) if n == sys::ENOENT => Ok(RecordedRootfsRemoval::NotPresent),
                _ => Err(kept("overlay owner marker is missing")),
            };
        };
        // 照合の I/O の間に過ぎた期限も、最初の削除の前で止める。
        ensure_before_deadline(deadline)?;
        let mut removed = false;
        // rmdir は symlink を辿らず、空でない・マウントポイントなら失敗する。ここで止め、upper・work に触れない。
        match sys::remove_dir_at(bundle, &rootfs) {
            Ok(()) => removed = true,
            Err(SysError::Os(n)) if n == sys::ENOENT => {}
            Err(_) => return Err(kept("overlay rootfs is not an empty directory")),
        }
        let layers = [
            (rec.upper(), owner.upper_identity()),
            (rec.work(), owner.work_identity()),
        ];
        for (layer, id) in layers {
            match remove_bundle_relative_tree_until(bundle, layer, id, privilege, deadline)? {
                RecordedRootfsRemoval::Removed => removed = true,
                RecordedRootfsRemoval::NotPresent => {}
            }
        }
        match sys::remove_file_at(overlay.as_fd(), &c_name(OWNER_FILE)?) {
            Ok(()) => removed = true,
            Err(SysError::Os(n)) if n == sys::ENOENT => {}
            Err(_) => return Err(kept("overlay owner marker could not be removed")),
        }
        match sys::remove_dir_at(bundle, &c_name(OVERLAY_DIR)?) {
            Ok(()) => removed = true,
            Err(SysError::Os(n)) if n == sys::ENOENT => {}
            Err(_) => return Err(kept("overlay directory is not empty")),
        }
        Ok(if removed {
            RecordedRootfsRemoval::Removed
        } else {
            RecordedRootfsRemoval::NotPresent
        })
    }

    /// 消す前に、`.fandhe-overlay` の印と upper・work・bundle 直下の `rootfs` が記録の作成世代のものかを確かめる（SEC-1）。
    ///
    /// - 戻り値: 照合した `.fandhe-overlay` の fd と証跡。`.fandhe-overlay` が無ければ `None`
    /// - エラー: 証跡の無い記録（旧い記録・呼び出し側が用意した upper・work）・印の不一致・層や rootfs の差し替えは
    ///   `FailedPrecondition`（何も消していない）。無いものは消さないので照合しない
    fn verify_owner<'a>(
        bundle: BorrowedFd<'_>,
        rec: &'a RootfsOverlayRecord,
        rootfs: &CStr,
    ) -> Result<Option<(OwnedFd, &'a RootfsOverlayOwner)>, TraitError> {
        let owner = rec
            .owner()
            .ok_or_else(|| kept("overlay record has no owner evidence"))?;
        let at = |leaf| Path::new(OVERLAY_DIR).join(leaf);
        if rec.upper() != at("upper") || rec.work() != at("work") {
            return Err(kept("overlay layers are not in the reserved directory"));
        }
        let overlay = match sys::open_dir_path_nofollow(Some(bundle), &c_name(OVERLAY_DIR)?) {
            Ok(fd) => fd,
            Err(SysError::Os(n)) if n == sys::ENOENT => return Ok(None),
            Err(_) => return Err(kept("overlay directory is not a directory")),
        };
        if read_owner_token(overlay.as_fd()).as_deref() != Some(owner.token()) {
            return Err(kept("overlay owner marker does not match the record"));
        }
        let same_or_absent =
            |parent: BorrowedFd<'_>, name: &CStr, id| match sys::open_dir_path_nofollow(
                Some(parent),
                name,
            ) {
                Ok(fd) => fd_identity(fd.as_fd()).ok() == Some(id),
                Err(e) => matches!(e, SysError::Os(n) if n == sys::ENOENT),
            };
        if !same_or_absent(overlay.as_fd(), c"upper", owner.upper_identity())
            || !same_or_absent(overlay.as_fd(), c"work", owner.work_identity())
        {
            return Err(kept(
                "overlay layer is not the one created for this container",
            ));
        }
        // 記録は overlay を載せる前の下のディレクトリの値。マウントが残っていなければ、今の名前も同じ実体を指す。
        if owner
            .rootfs_identity()
            .is_some_and(|id| !same_or_absent(bundle, rootfs, id))
        {
            return Err(kept(
                "overlay rootfs is not the one created for this container",
            ));
        }
        Ok(Some((overlay, owner)))
    }

    /// 印のトークン（通常ファイル・リンク非追従・`token\n` の形のときだけ）。
    fn read_owner_token(dir: BorrowedFd<'_>) -> Option<String> {
        use std::io::Read;
        // FIFO に差し替えられても open で止まらないよう非ブロッキングで開く（REPAIR-5）。
        let name = c_name(OWNER_FILE).ok()?;
        let file = std::fs::File::from(sys::open_read_nonblock_at(dir, &name).ok()?);
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        let mut text = String::new();
        file.take(64).read_to_string(&mut text).ok()?;
        text.strip_suffix('\n').map(str::to_owned)
    }

    fn c_os(s: &OsStr) -> Result<CString, TraitError> {
        CString::new(s.as_bytes())
            .map_err(|_| TraitError::new(ErrorCode::InvalidArgument, "root.path contains NUL"))
    }

    fn ensure_before_deadline(deadline: Option<std::time::Instant>) -> Result<(), TraitError> {
        match deadline {
            Some(d) if std::time::Instant::now() >= d => Err(TraitError::new(
                ErrorCode::Timeout,
                "delete deadline passed; rootfs overlay directories were kept",
            )),
            _ => Ok(()),
        }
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
            // upper・work は固定した fd から作る（名前の差し替えを辿らない）。
            let pinned = self.make(bundle, &parent, 0o700)?;
            self.make(pinned.as_fd(), &c_name("upper")?, 0o755)?;
            self.make(pinned.as_fd(), &c_name("work")?, 0o700)?;
            // 作った順（rootfs・親・upper・work）の、mkdir 直後に読んだ実体。overlay はまだ載っていない。
            let [rootfs, _, upper, work] = self.created.as_slice() else {
                return Err(changed());
            };
            let owner = RootfsOverlayOwner::new(new_owner_token()?, upper.identity, work.identity)?
                .with_rootfs_identity(rootfs.identity)?;
            let file = create_owner_file(pinned.as_fd())?;
            // 書き込みの失敗でも作りかけの印を巻き戻しが消せるよう、作れた実体を先に残す。
            let id = file.metadata().map_err(|_| marker_error())?;
            let (dir, _) = self.marked.insert((pinned, (id.dev(), id.ino())));
            write_owner_token(file, owner.token())?;
            sync_dir(dir.as_fd())?;
            self.owner = Some(owner);
            Ok(())
        }

        /// 作成世代の証跡（作成に成功したときだけ `Some`）。
        pub(in crate::oci_runtime) fn owner(&self) -> Option<&RootfsOverlayOwner> {
            self.owner.as_ref()
        }

        /// `name` を排他作成して記録し、mode を umask に依らず `mode` に固定した fd を返す。既にあれば触らない。
        fn make(
            &mut self,
            parent: BorrowedFd<'_>,
            name: &CStr,
            mode: u32,
        ) -> Result<OwnedFd, TraitError> {
            sys::mkdir_at(parent, name, mode).map_err(|e| match e {
                SysError::Os(n) if n == sys::EEXIST => TraitError::new(
                    ErrorCode::AlreadyExists,
                    "rootfs overlay directories already exist in the bundle",
                ),
                e => internal(e),
            })?;
            self.adopt(parent, name, mode)
        }

        /// 作った直後の `name` を巻き戻しの対象に記録し、mode を固定する（[`pin_created`]）。
        fn adopt(
            &mut self,
            parent: BorrowedFd<'_>,
            name: &CStr,
            mode: u32,
        ) -> Result<OwnedFd, TraitError> {
            // 実体を読めなければ記録しない（巻き戻しの対象から外し、残す側に倒す）。
            let identity = identity_at(parent, name)?;
            let owned_parent = parent.try_clone_to_owned().map_err(|_| {
                TraitError::new(
                    ErrorCode::Internal,
                    "failed to create rootfs overlay directories",
                )
            })?;
            // 固定に失敗しても巻き戻しが消せるよう、先に記録する。
            self.created.push(Created {
                parent: owned_parent,
                name: name.to_owned(),
                identity,
            });
            pin_created(parent, name, Some(identity), mode)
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

    /// 作ったディレクトリ `name` をリンク非追従で固定し、mode を umask に依らず `mode` にする。
    ///
    /// - 理由: umask 0077 だと upper の mode を継ぐコンテナの `/` を root 以外が辿れず、所有者の読み取りを落とす
    ///   umask だと一般ユーザーの create（[`sync_dir`]）や start が開けない
    /// - エラー: `created`（作成直後に読んだ実体）と違えば、mode を変えずに拒否する（名前でなく固定した実体で
    ///   変える。SEC-1）
    /// - 前提: mkdir から実体を読むまでの差し替えは見分けられない。bundle へ書ける者は信頼する
    fn pin_created(
        parent: BorrowedFd<'_>,
        name: &CStr,
        created: Option<(u64, u64)>,
        mode: u32,
    ) -> Result<OwnedFd, TraitError> {
        let pinned = sys::open_dir_path_nofollow(Some(parent), name).map_err(internal)?;
        if created != Some(fd_identity(pinned.as_fd())?) {
            return Err(changed());
        }
        sys::chmod_pinned(pinned.as_fd(), mode).map_err(internal)?;
        Ok(pinned)
    }

    /// 固定した `.fandhe-overlay` の直下へ印を排他作成する（リンク非追従）。mode は umask を受けるので、
    /// [`write_owner_token`] が 0400 に固定する。
    fn create_owner_file(dir: BorrowedFd<'_>) -> Result<std::fs::File, TraitError> {
        sys::create_file_excl_at(dir, &c_name(OWNER_FILE)?, 0o400)
            .map(std::fs::File::from)
            .map_err(|_| marker_error())
    }

    /// 印の mode を umask に依らず 0400 に固定（`fchmod`）し、トークンを書いて sync する。
    fn write_owner_token(mut file: std::fs::File, token: &str) -> Result<(), TraitError> {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o400))
            .and_then(|()| file.write_all(format!("{token}\n").as_bytes()))
            .and_then(|()| file.sync_all())
            .map_err(|_| marker_error())
    }

    /// 印の名前を永続化する（クラッシュ後に記録だけが残り、delete が照合できなくなるのを防ぐ）。
    /// `dir` は `O_PATH` で fsync できないため、同じ実体を読み取りで開き直す。
    fn sync_dir(dir: BorrowedFd<'_>) -> Result<(), TraitError> {
        let fd = sys::open_read_at(dir, c".").map_err(|_| marker_error())?;
        std::fs::File::from(fd)
            .sync_all()
            .map_err(|_| marker_error())
    }

    /// 印の名前が今指す実体（リンクは辿らない）。`O_PATH` で開くので、FIFO でも止まらない。
    fn owner_file_identity(dir: BorrowedFd<'_>) -> Option<(u64, u64)> {
        let fd = sys::open_path_nofollow_at(dir, &c_name(OWNER_FILE).ok()?).ok()?;
        let m = std::fs::File::from(fd).metadata().ok()?;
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

        /// SEC-1: 印の mode は、作成時に umask で削られていても 0400 に固定する（umask はプロセス全体に効くので
        /// 変えず、削られた後の mode 0 の印で確かめる）。
        #[test]
        fn sec1_5489_owner_marker_mode_is_fixed_regardless_of_umask() {
            let (_s, dir) = crate::test_support::scratch_child("bo-mode", "t");
            let fd = sys::open_dir_path_nofollow(None, &c_name(dir.to_str().unwrap()).unwrap());
            let name = c_name(OWNER_FILE).unwrap();
            let file = sys::create_file_excl_at(fd.unwrap().as_fd(), &name, 0).expect("marker");
            write_owner_token(std::fs::File::from(file), "token").expect("write");
            let mode = std::fs::metadata(dir.join(OWNER_FILE)).unwrap().mode();
            assert_eq!(mode & 0o7777, 0o400);
        }

        /// OCI-2・SEC-1: umask で読み取りを削られた `.fandhe-overlay`（0300）でも、固定した実体の mode を 0700 に
        /// 戻して sync まで通る。作成時と違う実体の mode は変えない（umask は変えず、削られた後の mode で確かめる。
        /// root は権限の確かめを受けないので、sync の失敗は一般ユーザーでだけ見える）。
        #[test]
        fn oci2_5489_created_dir_mode_is_fixed_before_sync() {
            use std::os::unix::fs::PermissionsExt;
            let (_s, dir) = crate::test_support::scratch_child("bo-dirmode", "t");
            let sub = dir.join("d");
            std::fs::create_dir(&sub).expect("dir");
            std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o300)).expect("0300");
            let stat = || std::fs::metadata(&sub).unwrap();
            let (dev, ino) = (stat().dev(), stat().ino());
            let parent =
                sys::open_dir_path_nofollow(None, &c_name(dir.to_str().unwrap()).unwrap()).unwrap();
            let pin = |id| pin_created(parent.as_fd(), c"d", Some(id), 0o700);

            let err = pin((dev, ino + 1)).unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument);
            assert_eq!(stat().mode() & 0o7777, 0o300);

            let pinned = pin((dev, ino)).expect("pin");
            sync_dir(pinned.as_fd()).expect("sync");
            assert_eq!(stat().mode() & 0o7777, 0o700);
        }

        /// OCI-2・SEC-1: 作った直後に umask で削られた mode（0077・0500・0700 相当）から始めても、rootfs・upper は
        /// 0755、work は 0700 に固定し、どれも巻き戻しの対象に残す。
        #[test]
        fn oci2_5611_shaved_dir_modes_are_fixed_and_rolled_back() {
            use std::os::unix::fs::PermissionsExt;
            let (_s, dir) = crate::test_support::scratch_child("bo-shaved", "t");
            let parent =
                sys::open_dir_path_nofollow(None, &c_name(dir.to_str().unwrap()).unwrap()).unwrap();
            let mut dirs = BundleOverlayDirs {
                created: Vec::new(),
                marked: None,
                owner: None,
            };
            for (name, shaved, want) in [
                ("rootfs", 0o700, 0o755),
                ("upper", 0o255, 0o755),
                ("work", 0o000, 0o700),
            ] {
                let sub = dir.join(name);
                std::fs::create_dir(&sub).expect("dir");
                std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(shaved)).unwrap();
                dirs.adopt(parent.as_fd(), &c_name(name).unwrap(), want)
                    .expect(name);
                let mode = std::fs::metadata(&sub).unwrap().mode();
                assert_eq!(mode & 0o7777, want, "{name}");
            }
            dirs.rollback();
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        }

        /// SEC-1: 既にあったディレクトリは `AlreadyExists` で拒否し、mode を変えず、消さない。先に作った rootfs は戻す。
        #[test]
        fn sec1_5611_existing_dir_mode_is_untouched() {
            use std::os::unix::fs::PermissionsExt;
            for existing in ["rootfs", OVERLAY_DIR] {
                let (_s, bundle) = crate::test_support::scratch_child("bo-exist", "t");
                let sub = bundle.join(existing);
                std::fs::create_dir(&sub).expect("dir");
                std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o711)).unwrap();
                let lock = BundleLock::acquire(&bundle).expect("lock");
                let err = BundleOverlayDirs::create(&lock, OsStr::new("rootfs"))
                    .err()
                    .expect(existing);
                assert_eq!(err.code(), ErrorCode::AlreadyExists, "{existing}");
                let mode = std::fs::metadata(&sub).unwrap().mode();
                assert_eq!(mode & 0o7777, 0o711, "{existing}");
                let left: Vec<_> = std::fs::read_dir(&bundle)
                    .unwrap()
                    .map(|e| e.unwrap().file_name())
                    .collect();
                assert_eq!(left, [OsStr::new(existing)]);
            }
        }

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

    /// 試験用の作成世代の証跡（印を書き、upper・work の今の実体を記録へ付ける）。
    #[cfg(target_os = "linux")]
    fn owned_plan(bundle: &Path, lower: &Path) -> RootfsOverlayRecord {
        use std::os::unix::fs::MetadataExt as _;
        const TOKEN: &str = "0123456789abcdef0123456789abcdef";
        std::fs::write(
            bundle.join(".fandhe-overlay/.fandhe-overlay-owner"),
            format!("{TOKEN}\n"),
        )
        .unwrap();
        let id = |leaf: &str| {
            let m = std::fs::metadata(bundle.join(".fandhe-overlay").join(leaf)).unwrap();
            (m.dev(), m.ino())
        };
        let m = std::fs::metadata(bundle.join("rootfs")).unwrap();
        let owner = RootfsOverlayOwner::new(TOKEN.to_owned(), id("upper"), id("work"))
            .and_then(|o| o.with_rootfs_identity((m.dev(), m.ino())))
            .unwrap();
        let (_, rec) = overlay_plan(Path::new("rootfs"), lower).unwrap();
        rec.with_owner(owner)
    }

    /// 後始末の guard が消せるよう work/work のモードを戻す。
    #[cfg(target_os = "linux")]
    fn restore_work_work(bundle: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        let ww = bundle.join(".fandhe-overlay/work/work");
        let _ = std::fs::set_permissions(ww, std::fs::Permissions::from_mode(0o700));
    }

    /// OCI-2・SEC-1: 証跡が合えば、空の rootfs と upper・work（モード 0 の work/work を含む）・印を消し、
    /// lower と config は残す。
    #[cfg(target_os = "linux")]
    #[test]
    fn oci2_sec1_5395_remove_overlay_dirs_removes_layers_and_keeps_lower() {
        let (_s, bundle, lower) = bundle_with_overlay(false);
        let rec = owned_plan(&bundle, &lower);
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

    /// REPAIR-5・OCI-2: 期限を過ぎて呼ばれたら、rootfs も含め何も消さず `Timeout`。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair5_5487_remove_overlay_dirs_keeps_all_when_deadline_already_passed() {
        let (_s, bundle, lower) = bundle_with_overlay(false);
        let rec = owned_plan(&bundle, &lower);
        let lock = BundleLock::acquire_resolved(&bundle).unwrap();
        let e = remove_overlay_dirs(
            &lock,
            &rec,
            &ImageRootfsPrivilege::HostEffectiveIds,
            Some(std::time::Instant::now()),
        )
        .expect_err("deadline");
        assert_eq!(e.code(), ErrorCode::Timeout, "{e:?}");
        for p in [
            "rootfs",
            ".fandhe-overlay/upper/etc/f",
            ".fandhe-overlay/work/work",
            ".fandhe-overlay/.fandhe-overlay-owner",
        ] {
            assert!(bundle.join(p).exists(), "{p} must be kept");
        }
        restore_work_work(&bundle);
    }

    /// SEC-1: lower が bundle の下に解決されるなら何も消さず `FailedPrecondition`。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_5395_remove_overlay_dirs_keeps_all_when_lower_is_inside_bundle() {
        let (_s, bundle, lower) = bundle_with_overlay(true);
        let rec = owned_plan(&bundle, &lower);
        let e = remove_overlay_dirs_in(&bundle, &rec).unwrap_err();
        assert_eq!(e.code(), ErrorCode::FailedPrecondition, "{e:?}");
        assert!(bundle.join("rootfs").is_dir());
        assert_eq!(
            std::fs::read_to_string(lower.join("marker")).unwrap(),
            "lower"
        );
        restore_work_work(&bundle);
    }

    /// SEC-1: 証跡の無い記録・印のトークン違い・upper や rootfs の差し替えでは、rootfs も含め何も消さない。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_5395_remove_overlay_dirs_keeps_all_unless_owner_matches() {
        type Tamper = fn(&Path, RootfsOverlayRecord, &Path) -> RootfsOverlayRecord;
        let cases: [(&str, Tamper, &str); 4] = [
            (
                "no owner",
                |_, _, l| overlay_plan(Path::new("rootfs"), l).unwrap().1,
                "no owner evidence",
            ),
            (
                "token",
                |b, r, _| {
                    let m = b.join(".fandhe-overlay/.fandhe-overlay-owner");
                    std::fs::write(m, "ffffffffffffffffffffffffffffffff\n").unwrap();
                    r
                },
                "marker does not match",
            ),
            (
                "upper",
                |b, r, _| {
                    let ov = b.join(".fandhe-overlay");
                    std::fs::rename(ov.join("upper"), ov.join("upper.old")).unwrap();
                    std::fs::create_dir(ov.join("upper")).unwrap();
                    r
                },
                "layer is not the one created",
            ),
            (
                "rootfs",
                |b, r, _| {
                    std::fs::rename(b.join("rootfs"), b.join("rootfs.old")).unwrap();
                    std::fs::create_dir(b.join("rootfs")).unwrap();
                    r
                },
                "rootfs is not the one created",
            ),
        ];
        for (case, tamper, msg) in cases {
            let (_s, bundle, lower) = bundle_with_overlay(false);
            let rec = owned_plan(&bundle, &lower);
            let rec = tamper(&bundle, rec, &lower);
            let e = remove_overlay_dirs_in(&bundle, &rec).unwrap_err();
            assert_eq!(e.code(), ErrorCode::FailedPrecondition, "{case}: {e:?}");
            assert!(e.message().contains(msg), "{case}: {e:?}");
            assert!(bundle.join("rootfs").is_dir(), "{case}");
            assert!(bundle.join(".fandhe-overlay/work/work").exists(), "{case}");
            restore_work_work(&bundle);
        }
    }
}

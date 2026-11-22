//! 暗黙の固定集合（`/dev`・`/dev/pts`・`/dev/shm`）の唯一の定義（CORE-1・CORE-5・SEC-1・TASK-29 追補・#1657）。
//!
//! # 役割
//!
//! オーナー判断（2026-10-10・#1609）で、これら 3 つは `config.json` の `mounts[]` に関係なく
//! ランタイムが常に載せるマウントになった。マウント先・fs 種別・属性（`nosuid` / `nodev` / `noexec` /
//! 読み取り専用）をここに 1 か所で持ち、実マウント側と Landlock 側が同じ定義を参照して食い違わないようにする。
//! OS に依存しない純粋な型だけを置く（`landlock`・`exec`・`sys` は Linux 限定のため、そちらへ置くと
//! `tmpfs` が参照できず 3 OS のビルドが壊れる）。
//!
//! # 参照元
//!
//! - `crate::tmpfs`: `/dev/shm` の既定の仕様（`read_only`・`exec`）を [`ImplicitDevMount::attrs`] から設定する
//! - `crate::exec`（`devices`）: `/dev`・`/dev/pts` の事後検証で [`ImplicitDevMount::destination`] を使う。
//!   fsmount の属性ビットは `sys` が固定で持ち、`sys` の単体テストが本定義との一致を照合する
//! - `crate::oci_runtime::start`: `linux.readonlyPaths` / `maskedPaths` が暗黙のマウント先と同じか祖先を指す config を
//!   fork 前に拒否する（#2015）
//! - `crate::landlock`: [`ImplicitDevMounts`] に従い、実マウントの属性から導いた最小の権利でルールを足す
//!
//! # `/dev/shm` を載せない構成（#1672 事後監査 P2）
//!
//! `--ipc=host` では `/dev/shm` の tmpfs を載せない（ホストの `/dev/shm` は、`mounts[]` の bind
//! `/dev/shm` で利用者が明示したときだけ載る。許可リストの宛先で、手書き bundle〔CLI・stack〕からも通る。#4888・
//! `docs/design/dev-default-mounts.md` 3.4）。`/dev/shm` を bind で受ける起動も、暗黙の tmpfs を載せないため同じ
//! `WithoutShm` になる（launcher が実効の tmpfs 集合から選ぶ）。その構成で `/dev/shm` のルールを入れると、適用時にパスが無く
//! 起動を拒否する。そのため [`ImplicitDevMounts::WithoutShm`] を用意し、実際に載せる tmpfs の集合から
//! [`ImplicitDevMounts::for_tmpfs_set`] で選ぶ（supervisor の `ContainerOptions::implicit_dev_mounts`）。
//! どの variant でも、適用時に各パスが期待する fs の独立したマウントであることを `crate::landlock` が確かめる
//! （載っていなければ `landlock_implicit_mount_missing` / `_mismatch` の `FailedPrecondition` で拒否する）。
//!
//! # 読み取り専用の root との関係（#1672 事後監査 P2・CORE-5）
//!
//! `/dev` は書き込みと実行が可能な tmpfs（runc・Docker と同じ）で、Landlock でも `WRITE` を許す。そのため
//! `root.readonly=true` で `mounts[]` が空でも、`/dev`（と `/dev/shm`）には書き込める。「読み取り専用の root で
//! `mounts[]` が空なら書き込めるパスが無い」という #1657 以前の性質は成り立たない。

/// 暗黙に載るマウント 1 件。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImplicitDevMount {
    /// `/dev`（専用の tmpfs。#1652・#1653）。
    Dev,
    /// `/dev/pts`（独立した devpts。#1656）。
    DevPts,
    /// `/dev/shm`（tmpfs。#1654）。
    DevShm,
}

/// 暗黙マウントの属性。実マウントのフラグと 1 対 1 に対応する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImplicitMountAttrs {
    /// 読み取り専用か。
    pub read_only: bool,
    /// `nosuid` か。
    pub nosuid: bool,
    /// `nodev` か。
    pub nodev: bool,
    /// `noexec` か。
    pub noexec: bool,
}

/// `/dev` の tmpfs のモード（`sys::DevTmpfsCreate` と `mounts[]` の許可表〔`oci_runtime::implicit_mounts`〕が共有する唯一の定義。
/// OS に依存しない。#1653・#4714）。
pub(crate) const DEV_TMPFS_MODE: u32 = 0o755;
/// `/dev` の tmpfs の大きさ（バイト。64 MiB。runc の `size=65536k` と同じ）。
pub(crate) const DEV_TMPFS_SIZE_BYTES: u64 = 64 * 1024 * 1024;
/// devpts の pty スレーブのモード（`mode=`。`sys::DevptsCreate` と許可表が共有する。#1656・#4714）。
pub(crate) const DEVPTS_MODE: u32 = 0o620;
/// devpts の `/dev/pts/ptmx` のモード（`ptmxmode=`）。
pub(crate) const DEVPTS_PTMXMODE: u32 = 0o666;

/// devpts の `gid=` の指定（#1663 事後監査 P3。SEC-1・SEC-5）。
///
/// runc と同じ tty グループ（5）を渡すか、`gid` のキー自体を渡さない（カーネル既定。rootless で gid 5 が
/// 写像されていないとき）かの 2 通りに型で限り、crate 内からも任意の gid を渡せないようにする。devpts の作成
/// （`sys::DevptsCreate`）と `mounts[]` の許可表（`oci_runtime::implicit_mounts`）が共有する（OS に依存しない。#4714）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(target_os = "linux"),
    allow(
        dead_code,
        reason = "only the Linux devpts and the mounts[] allowlist use it"
    )
)]
pub(crate) enum DevptsGid {
    /// `gid=5`（tty グループ）。
    Tty,
    /// `gid` のキーを渡さない。
    Omitted,
}

#[cfg_attr(
    not(target_os = "linux"),
    allow(
        dead_code,
        reason = "only the Linux devpts and the mounts[] allowlist use it"
    )
)]
impl DevptsGid {
    /// tty グループの gid（runc の既定と同じ。設計ドラフト `dev-default-mounts.md` 3.3）。
    pub(crate) const TTY_GID: u32 = 5;

    /// `gid=` に渡す値（`Omitted` は `None`）。
    pub(crate) const fn value(self) -> Option<u32> {
        match self {
            Self::Tty => Some(Self::TTY_GID),
            Self::Omitted => None,
        }
    }
}

/// 暗黙マウントの件数（Landlock のルール本数の上限計算に使う）。
pub const IMPLICIT_DEV_MOUNT_COUNT: usize = ImplicitDevMount::ALL.len();

impl ImplicitDevMount {
    /// 全件（マウント順: `/dev` → `/dev/pts` → `/dev/shm`）。
    pub const ALL: [ImplicitDevMount; 3] = [Self::Dev, Self::DevPts, Self::DevShm];

    /// コンテナ内のマウント先。
    pub const fn destination(self) -> &'static str {
        match self {
            Self::Dev => "/dev",
            Self::DevPts => "/dev/pts",
            Self::DevShm => crate::tmpfs::DEV_SHM_PATH,
        }
    }

    /// fs 種別。
    pub const fn fs_type(self) -> &'static str {
        match self {
            Self::Dev | Self::DevShm => "tmpfs",
            Self::DevPts => "devpts",
        }
    }

    /// 実マウントの属性。
    ///
    /// `/dev` は runc 方式（`nosuid` + `strictatime`）で `nodev`・`noexec` を付けない（#1652・#1653）。
    /// `/dev/pts` は pty のスレーブを開くため `nodev` を付けない（#1656）。
    pub const fn attrs(self) -> ImplicitMountAttrs {
        match self {
            Self::Dev => ImplicitMountAttrs {
                read_only: false,
                nosuid: true,
                nodev: false,
                noexec: false,
            },
            Self::DevPts => ImplicitMountAttrs {
                read_only: false,
                nosuid: true,
                nodev: false,
                noexec: true,
            },
            Self::DevShm => ImplicitMountAttrs {
                read_only: false,
                nosuid: true,
                nodev: true,
                noexec: true,
            },
        }
    }
}

/// 暗黙マウントを Landlock のルールに含めるか。
///
/// `None` は rootfs にこれらのマウントが無い経路（専用の `/dev` を載せない最小入口 `spawn_container`。配線しないと #2700 で決定。本番では使われず、
/// 本番の launcher は起動オプションの tmpfs 集合から [`ImplicitDevMounts::for_tmpfs_set`] で選ぶ。`--ipc=host` の `WithoutShm` は
/// `LaunchOptions` 経由で結線済み。SUP-12・#2625）向けで、
/// ルールが減るだけで権利は広がらない（緩む方向には働かない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImplicitDevMounts {
    /// 3 件すべて。
    All,
    /// `/dev` と `/dev/pts` だけ（`/dev/shm` を載せない `--ipc=host` 等の構成。#1672 事後監査 P2）。
    WithoutShm,
    /// 含めない。
    None,
}

/// [`ImplicitDevMounts::WithoutShm`] の対象（マウント順）。
const WITHOUT_SHM: [ImplicitDevMount; 2] = [ImplicitDevMount::Dev, ImplicitDevMount::DevPts];

impl ImplicitDevMounts {
    /// 対象のマウント。
    pub fn entries(self) -> &'static [ImplicitDevMount] {
        match self {
            Self::All => &ImplicitDevMount::ALL,
            Self::WithoutShm => &WITHOUT_SHM,
            Self::None => &[],
        }
    }

    /// 実際に載せる tmpfs の集合から選ぶ（`/dev`・`/dev/pts` は常に載る暗黙の固定集合）。`set` に `/dev/shm` の
    /// 件（既定 64 MiB か利用者指定）があれば [`ImplicitDevMounts::All`]、無ければ（`--ipc=host`）
    /// [`ImplicitDevMounts::WithoutShm`]。
    pub fn for_tmpfs_set(set: &crate::tmpfs::TmpfsMountSet) -> Self {
        let has_shm = set
            .mounts()
            .iter()
            .any(|m| m.destination.as_str() == ImplicitDevMount::DevShm.destination());
        if has_shm { Self::All } else { Self::WithoutShm }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CORE-5: マウント先・fs 種別・属性の具体値。
    #[test]
    fn core5_implicit_dev_mount_table() {
        let t = [
            (
                ImplicitDevMount::Dev,
                "/dev",
                "tmpfs",
                (false, true, false, false),
            ),
            (
                ImplicitDevMount::DevPts,
                "/dev/pts",
                "devpts",
                (false, true, false, true),
            ),
            (
                ImplicitDevMount::DevShm,
                "/dev/shm",
                "tmpfs",
                (false, true, true, true),
            ),
        ];
        for (m, dest, fs, (ro, nosuid, nodev, noexec)) in t {
            assert_eq!(m.destination(), dest);
            assert_eq!(m.fs_type(), fs);
            let a = m.attrs();
            assert_eq!(
                (a.read_only, a.nosuid, a.nodev, a.noexec),
                (ro, nosuid, nodev, noexec),
                "{dest}"
            );
        }
        assert_eq!(ImplicitDevMount::ALL.len(), 3);
        assert_eq!(IMPLICIT_DEV_MOUNT_COUNT, 3);
        assert_eq!(ImplicitDevMounts::All.entries(), &ImplicitDevMount::ALL);
        assert_eq!(
            ImplicitDevMounts::WithoutShm.entries(),
            &[ImplicitDevMount::Dev, ImplicitDevMount::DevPts]
        );
        assert!(ImplicitDevMounts::None.entries().is_empty());
    }

    /// SUP-12・CORE-5（#1672 事後監査 P2）: `/dev/shm` を含む集合は `All`、含まない集合（`--ipc=host`）は
    /// `WithoutShm`。`/dev/shm` 配下だけの件（`/dev/shm/sub`）では `/dev/shm` 自体は載らないため `WithoutShm`。
    #[test]
    fn sup12_core5_implicit_dev_mounts_follow_the_tmpfs_set() {
        use crate::tmpfs::{TmpfsMountSet, TmpfsMountSpec};
        let mut default_shm = TmpfsMountSet::new();
        default_shm.ensure_default_dev_shm().expect("default shm");
        assert_eq!(
            ImplicitDevMounts::for_tmpfs_set(&default_shm),
            ImplicitDevMounts::All
        );
        let mut user_shm = TmpfsMountSet::new();
        user_shm
            .push(TmpfsMountSpec::new("/dev/shm", None).expect("spec"))
            .expect("push");
        assert_eq!(
            ImplicitDevMounts::for_tmpfs_set(&user_shm),
            ImplicitDevMounts::All
        );
        assert_eq!(
            ImplicitDevMounts::for_tmpfs_set(&TmpfsMountSet::new()),
            ImplicitDevMounts::WithoutShm
        );
        let mut sub_only = TmpfsMountSet::new();
        sub_only
            .push(TmpfsMountSpec::new("/dev/shm/sub", None).expect("spec"))
            .expect("push");
        assert_eq!(
            ImplicitDevMounts::for_tmpfs_set(&sub_only),
            ImplicitDevMounts::WithoutShm
        );
    }
}

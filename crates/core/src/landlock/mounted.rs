//! pivot 前段が載せたマウントの識別子の記録と、Landlock の適用時の照合入力（CORE-5・SEC-1・SEC-4）。
//!
//! # 役割
//!
//! Landlock のルールのパスは、適用の段（pivot 後・exec 前）でコンテナの `/` から辿って開く。ruleset は fork 前に
//! 親が `config.json` から作るため、辿り着いた先が pivot 前段で実際に載せたマウントのルートかどうかは、記録が
//! 無ければ確かめられない。本モジュールは、pivot 前段（`exec/process.rs` の `RealPrePivotOps`）が各段の成功直後に
//! 残すマウントの識別子（[`MountIdentity`]）の集合 [`MountedTargets`] と、`apply` が照合の有無を選ぶ
//! [`MountCheck`] を定義する。
//!
//! # 呼び出し文脈・契約
//!
//! - 記録: `RealPrePivotOps` が `create_default_devices`・`mount_tmpfs`・`inject_files`・`mount_etc_files`・`mount_binds` の成功直後に
//!   [`MountedTargets::push`] する。段の順に並ぶ（同じキーが複数あれば後勝ち。後から載せたものが上になる）
//! - 受け渡し: `run_child_then` が `StagePipeline::with_mounted_targets` で Landlock 段へ渡す（pivot で `mnt_id` と
//!   `(st_dev, st_ino)` は変わらない。`PivotReport.new_root_mnt_id` の pivot 後の再照合が先例）
//! - 照合: `apply` が、ルールの対象として開いた fd（開き直さない）を同じ方法で観測し、記録と 3 つとも一致する
//!   ことを要求する。1 つのマウントの中でディレクトリの inode に対応する dentry は 1 つで、単一ファイルの bind は
//!   マウントのルートしか持たないため、`mnt_id` と `(st_dev, st_ino)` が一致すればその fd はそのマウントのルート。
//!   `mnt_id` はマウントが外れた後に再利用されうるので、`(st_dev, st_ino)` も照合して取り違えを防ぐ
//! - 記録が引けない・観測できない・値が違うときはどれも `landlock_restrict_self` の前に拒否する（fail-closed）
//!
//! # 現状の範囲（REPAIR-3）
//!
//! - exec の再適用（SUP-6）は、`state.json` に永続化した launch 時の識別子（`RecordedMountIdentity`）を
//!   [`MountedTargets::from_recorded`] で組み直して [`MountCheck::Recorded`] で照合する。識別子の無い旧記録は
//!   exec の入口が `FailedPrecondition` で拒否するため、[`MountCheck::NotRecorded`] に落ちない。
//!   マウント ID は restart で変わるが、restart は Running(新 pid) の更新で記録を新しい識別子へ置き換える（契約 12）
//! - 読み取り専用の記録（`MountedTarget::read_only`）は bind の段の事後検証済みの値だけを持ち、exec
//!   の再適用も永続化した値で照合する
//! - 注入（`Inject`）・管理ルートの `/etc` ファイル（`EtcFile`）・CDI のノードと中間ディレクトリ（`CdiDevice*`）の宛先には Landlock のルールが無く、
//!   識別子の記録だけを残す。照合の対象は暗黙の `/dev` 系 3 本・bind・利用者 tmpfs のルールだけ
//! - `STATX_MNT_ID_UNIQUE`（64 ビット・再利用されない ID）は使わない。`mnt_id` の再利用による取り違えは
//!   `(st_dev, st_ino)` の照合で防げており、一意性は restart をまたいで残らないため永続化した記録の強化にもならない。
//!   使うには `statx` のラッパーを `sys` に新しい `unsafe` として足し（ユーザー承認が要る）、カーネル 6.8 未満では
//!   fdinfo へ縮退する分岐も要る。必要になったら、その承認を得たうえで改めて採否を決める

use crate::dev_mounts::ImplicitDevMount;

use super::rules::RuleOrigin;

/// 記録できるマウントの上限。各段が記録しうる件数の上限の合算で、入力の検証を通った起動は上限で落ちない。
///
/// 入力の段で事前に数えて拒否せず、上限を合算に合わせた: 各段の件数は入力の検証が既に抑えており、合算は確保の
/// 上限として十分小さい（数千件）。段の上限を変えれば本値も追従する。`push` の上限検査は多重防御として残す（GPU-2・CORE-5）。
/// - CDI: ノード 1 件につき、ノードと作った中間ディレクトリで高々 `/dev` からの深さの件数（`/dev/a/…/h` は 7 ＋ 1）
pub(crate) const MAX_MOUNTED_TARGETS: usize =
    // 専用 `/dev` の段（`/dev` と `/dev/pts`）
    2
    + crate::exec::MAX_CDI_NODES * crate::sys::cdi_device_node::MAX_DEPTH
    + crate::tmpfs::TMPFS_MAX_MOUNTS
    // pod の共有 `/dev/shm`（既定の `/dev/shm` の tmpfs の代わりだが、数え分けずに足す）
    + 1
    // 注入ディレクトリはファイルの親ディレクトリで、ファイルの件数を超えない
    + crate::injected_files::INJECTED_MAX_FILES
    + crate::etc_files::EtcFileKind::ALL.len()
    + crate::oci_runtime::CONFIG_MAX_MOUNTS;

/// マウントのルートの識別子（`/proc/thread-self/fdinfo/N` の `mnt_id` と、`fstat` の `st_dev`・`st_ino`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MountIdentity {
    /// fd が属するマウントの ID。
    pub(crate) mnt_id: u64,
    /// ルートの `st_dev`。
    pub(crate) dev: u64,
    /// ルートの `st_ino`。
    pub(crate) ino: u64,
}

/// 記録したマウントを載せた段。ルールの由来（[`RuleOrigin`]）から型付きのキーで引くために持つ
/// （パス文字列の正規化の食い違いを避ける）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum MountedBy {
    /// 専用 `/dev` の段（`/dev` の tmpfs と `/dev/pts` の devpts）。
    DefaultDevices(ImplicitDevMount),
    /// tmpfs の段（既定の `/dev/shm` を含む）。
    Tmpfs,
    /// ファイル注入の段（注入ディレクトリの tmpfs）。
    Inject,
    /// 管理ルートの `/etc/hosts`・`/etc/resolv.conf` の bind mount の段（識別子の記録のみ。Landlock のルールは作らない。NET-12）。
    /// ファイルの bind mount はアクセス時のパス探索がマウント点（rootfs 側の `/etc/hosts`）を経て rootfs の root ルールへ届くため、
    /// 実効の権利は root と同じで、`/sys` の sysfs（`build_path_rules_with_dev` の `/sys` の項）と同じ理由で個別のルールを要さない。
    EtcFile,
    /// rootless でホストから bind した CDI のデバイスノード（識別子の記録のみ。ルールは `/dev` の項が担う。GPU-2・CORE-6）。
    CdiDeviceNode,
    /// CDI のノードのために `/dev` の tmpfs の中へ作った中間ディレクトリ（マウントではない。識別子の記録のみ。GPU-2）。
    CdiDeviceDir,
    /// bind mount の段。`index` は `mounts[]` 内の位置（`RuleOrigin::Mount` と同じ番号）。
    Bind {
        /// `mounts[]` 内の位置。
        index: usize,
    },
}

/// 記録 1 件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MountedTarget {
    /// 載せた段。
    pub(crate) by: MountedBy,
    /// コンテナ内のマウント先（正規化済み）。
    pub(crate) destination: String,
    /// 載せた直後に観測した識別子。
    pub(crate) identity: MountIdentity,
    /// 載せたマウントが読み取り専用か（bind は事後検証済みの値。それ以外の段は `false`。CORE-5）。
    /// 検証済みの `ro` の bind に頼るルール（`requires_read_only_mount`）の適用時の照合に使う。
    pub(crate) read_only: bool,
}

/// pivot 前段が載せたマウントの記録（段の順）。既定値は空で、空のまま Mount 由来のルールがあれば照合は拒否する。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MountedTargets(Vec<MountedTarget>);

/// 上限を超えた（記録できない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MountedTargetsFull;

impl MountedTargets {
    /// 空の記録。
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// 1 件足す。上限（[`MAX_MOUNTED_TARGETS`]）を超える場合は足さずに `Err`。
    pub(crate) fn push(&mut self, target: MountedTarget) -> Result<(), MountedTargetsFull> {
        if self.0.len() >= MAX_MOUNTED_TARGETS {
            return Err(MountedTargetsFull);
        }
        self.0.push(target);
        Ok(())
    }

    /// 分離の記録（`state.json` の `launch_isolation`）に残した launch 時の識別子から、exec の再適用が照合に使う
    /// 記録を組み直す（SEC-1・SEC-4）。
    ///
    /// [`Self::target_for`] の引き方と鏡写しにする: 暗黙の `/dev`・`/dev/pts` は専用 `/dev` の段、`/dev/shm` は
    /// **tmpfs の段**（宛先 `/dev/shm`。`DefaultDevices` にしない）、`Mount` は bind の段の同じ `index`、利用者 tmpfs は
    /// tmpfs の段の同じ宛先。識別子の無い規則（`Root`・旧記録）は載せない。
    pub(crate) fn from_recorded(
        recorded: &crate::launch_isolation::RecordedLandlock,
    ) -> Result<Self, MountedTargetsFull> {
        use crate::launch_isolation::RecordedTarget;
        let mut out = Self::new();
        for rule in recorded.rules() {
            let Some(id) = rule.mount() else { continue };
            let (by, destination) = match rule.target() {
                RecordedTarget::Root => continue,
                RecordedTarget::Implicit(ImplicitDevMount::DevShm) => {
                    (MountedBy::Tmpfs, ImplicitDevMount::DevShm.destination())
                }
                RecordedTarget::Implicit(m) => (MountedBy::DefaultDevices(*m), m.destination()),
                RecordedTarget::Mount { destination, index } => {
                    (MountedBy::Bind { index: *index }, destination.as_str())
                }
                RecordedTarget::Tmpfs { destination } => (MountedBy::Tmpfs, destination.as_str()),
            };
            out.push(MountedTarget {
                by,
                destination: destination.to_string(),
                identity: MountIdentity {
                    mnt_id: id.mnt_id(),
                    dev: id.dev(),
                    ino: id.ino(),
                },
                read_only: id.read_only(),
            })?;
        }
        Ok(out)
    }

    /// 件数。
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// 全件（段の順）。
    #[cfg(test)]
    pub(crate) fn targets(&self) -> &[MountedTarget] {
        &self.0
    }

    /// ルールの由来から、期待する識別子を引く（同じキーが複数あれば後勝ち）。`Root` は対象外で `None`。
    ///
    /// - `Implicit{Dev|DevPts}` は専用 `/dev` の段、`Implicit{DevShm}` は tmpfs の段で宛先が `/dev/shm` の件
    /// - `Mount{index}` は bind の段の同じ `index`
    /// - `UserTmpfs` は tmpfs の段で宛先がルールの宛先（`destination`）と一致する件（SUP-12）
    pub(crate) fn expected_for(
        &self,
        origin: &RuleOrigin,
        destination: &str,
    ) -> Option<&MountIdentity> {
        self.target_for(origin, destination).map(|t| &t.identity)
    }

    /// [`Self::expected_for`] と同じ引き方で、記録 1 件（`read_only` を含む）を返す。
    pub(crate) fn target_for(
        &self,
        origin: &RuleOrigin,
        destination: &str,
    ) -> Option<&MountedTarget> {
        self.0.iter().rev().find(|t| match origin {
            RuleOrigin::Implicit {
                mount: ImplicitDevMount::DevShm,
            } => {
                t.by == MountedBy::Tmpfs && t.destination == ImplicitDevMount::DevShm.destination()
            }
            RuleOrigin::Implicit { mount } => t.by == MountedBy::DefaultDevices(*mount),
            RuleOrigin::Mount { index } => t.by == MountedBy::Bind { index: *index },
            RuleOrigin::UserTmpfs => t.by == MountedBy::Tmpfs && t.destination == destination,
            _ => false,
        })
    }
}

/// `apply` が Mount 由来のルールをどう確かめるか。
#[derive(Debug, Clone, Copy)]
pub(crate) enum MountCheck<'a> {
    /// launch 経路。pivot 前段が記録した識別子と照合する。ルールが Mount 由来で記録が引けなければ拒否する。
    Recorded(&'a MountedTargets),
    /// launch 時の記録を照合に使えない経路（結合試験専用の観測関数。exec の再適用は `Recorded`）。
    /// 暗黙のマウントの fs 種別・独立性の確認は行い、識別子の照合はしない（弱めない。REPAIR-3 の例外。
    /// launch の入口〔`StagePipeline`〕はこの variant を構築しない）。
    NotRecorded,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GPU-2・CORE-5: 上限は各段の上限の合算（`/dev` 2・CDI 128×8・tmpfs 64・pod の `/dev/shm` 1・注入 64・`/etc` 2・bind 1024）。
    #[test]
    fn gpu2_core5_max_mounted_targets_is_the_sum_of_stage_limits() {
        assert_eq!(MAX_MOUNTED_TARGETS, 2 + 128 * 8 + 64 + 1 + 64 + 2 + 1024);
    }

    const ID: MountIdentity = MountIdentity {
        mnt_id: 1,
        dev: 2,
        ino: 3,
    };

    fn target(by: MountedBy, destination: &str, mnt_id: u64) -> MountedTarget {
        MountedTarget {
            by,
            destination: destination.to_string(),
            identity: MountIdentity { mnt_id, ..ID },
            read_only: false,
        }
    }

    /// CORE-5: 型付きのキーで引き、同じキーは後勝ち。`/dev/shm` は tmpfs の段の宛先で引く。
    #[test]
    fn core5_2071_mounted_targets_lookup_is_typed_and_last_wins() {
        let mut m = MountedTargets::new();
        for t in [
            target(MountedBy::DefaultDevices(ImplicitDevMount::Dev), "/dev", 10),
            target(
                MountedBy::DefaultDevices(ImplicitDevMount::DevPts),
                "/dev/pts",
                11,
            ),
            target(MountedBy::Tmpfs, "/run", 12),
            target(MountedBy::Tmpfs, "/dev/shm", 13),
            target(MountedBy::Bind { index: 0 }, "/a", 14),
            target(MountedBy::Bind { index: 0 }, "/a", 15),
            target(MountedBy::Bind { index: 1 }, "/b", 16),
        ] {
            m.push(t).expect("capacity");
        }
        let id = |o: RuleOrigin| m.expected_for(&o, "").map(|i| i.mnt_id);
        let tmpfs = |d: &str| m.expected_for(&RuleOrigin::UserTmpfs, d).map(|i| i.mnt_id);
        assert_eq!(
            id(RuleOrigin::Implicit {
                mount: ImplicitDevMount::Dev
            }),
            Some(10)
        );
        assert_eq!(
            id(RuleOrigin::Implicit {
                mount: ImplicitDevMount::DevPts
            }),
            Some(11)
        );
        assert_eq!(
            id(RuleOrigin::Implicit {
                mount: ImplicitDevMount::DevShm
            }),
            Some(13)
        );
        assert_eq!(id(RuleOrigin::Mount { index: 0 }), Some(15));
        assert_eq!(id(RuleOrigin::Mount { index: 1 }), Some(16));
        assert_eq!(id(RuleOrigin::Mount { index: 2 }), None);
        assert_eq!(id(RuleOrigin::Root), None);
        // 利用者 tmpfs は tmpfs の段の同じ宛先で引く(bind の段は拾わない)。
        assert_eq!(tmpfs("/run"), Some(12));
        assert_eq!(tmpfs("/a"), None);
        assert_eq!(m.len(), 7);
        assert_eq!(m.targets().len(), 7);
    }

    /// CRI-2・CORE-5・SEC-1: `/dev/shm` を bind で受けた起動の記録は `Bind{index}` が `/dev/shm` を引き、tmpfs の段の
    /// `/dev/shm`（暗黙分）は無い。暗黙の `DevShm` の規則は `WithoutShm` で作らないため、引きは `None` のまま（照合は規則の
    /// 由来が `Mount` のものだけ）。
    #[test]
    fn cri2_4888_bind_dev_shm_is_found_by_index_not_by_the_implicit_shm() {
        let mut m = MountedTargets::new();
        m.push(target(MountedBy::Bind { index: 0 }, "/dev/shm", 20))
            .expect("capacity");
        m.push(target(
            MountedBy::Bind { index: 1 },
            "/dev/termination-log",
            21,
        ))
        .expect("capacity");
        let id = |o: RuleOrigin| m.expected_for(&o, "").map(|i| i.mnt_id);
        assert_eq!(id(RuleOrigin::Mount { index: 0 }), Some(20));
        assert_eq!(id(RuleOrigin::Mount { index: 1 }), Some(21));
        assert_eq!(
            id(RuleOrigin::Implicit {
                mount: ImplicitDevMount::DevShm
            }),
            None
        );
    }

    /// CORE-5: 上限を超える件数は記録しない。
    #[test]
    fn core5_2071_mounted_targets_rejects_over_capacity() {
        let mut m = MountedTargets::new();
        for _ in 0..MAX_MOUNTED_TARGETS {
            m.push(target(MountedBy::Inject, "/x", 1))
                .expect("capacity");
        }
        assert_eq!(
            m.push(target(MountedBy::Inject, "/x", 1)),
            Err(MountedTargetsFull)
        );
        assert_eq!(m.len(), MAX_MOUNTED_TARGETS);
    }
}

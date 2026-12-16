//! GPU 付きコンテナ向けの Landlock ルール生成（GPU-3・TASK-128.1・MS-10）。syscall は行わない純粋関数。
//!
//! - 入力: [`resolve_device_nodes`](crate::cdi_apply::resolve_device_nodes) が検証した deviceNodes（`/dev/` 配下の正規形）
//! - 出力: gpu 独自の型（[`GpuLandlockRules`]）。gpu は core に依存しないため、core の `LandlockRuleset` への写しと
//!   適用は後の本が担う（写し先の前提は [`GpuLandlockRules`] の doc）
//! - moby 既定 seccomp プロファイルの移植データは [`moby_default`]（TASK-128.2。帰属は同ファイルの先頭）
//! - syscall 名から x86_64・aarch64 の番号への解決は [`syscall_nr`]（TASK-128.3。出典は同ファイルの先頭）
//! - 規則の選別と cBPF の組み立ては [`seccomp_filter`]（TASK-128.3）
//! - 未実装（REPAIR-3）: `/proc` の最小書き込み許可（TASK-128.4）、フィルタの適用

pub mod moby_default;
pub mod seccomp_filter;
pub mod syscall_nr;

use crate::cdi_apply::{DeviceNodeKind, ResolvedDeviceNode};

/// deviceNodes に与える Landlock の fs 権利の集合（GPU-3）。
///
/// 名前は core の `AccessFs` の同名の定数に 1 対 1 で写す。ビットの値は自前で、uapi の値ではない
/// （写すときは名前で対応づけ、ビット値をそのまま渡さない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceAccess(u8);

impl DeviceAccess {
    /// `LANDLOCK_ACCESS_FS_READ_FILE` に写す。
    pub const READ_FILE: Self = Self(1 << 0);
    /// `LANDLOCK_ACCESS_FS_WRITE_FILE` に写す。
    pub const WRITE_FILE: Self = Self(1 << 1);
    /// `LANDLOCK_ACCESS_FS_IOCTL_DEV`（ABI 5+）に写す。
    pub const IOCTL_DEV: Self = Self(1 << 2);

    /// `other` のすべての権利を含むか。
    pub fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// 和集合。
    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// deviceNode 1 件分の許可ルール（対象はディレクトリでないデバイスファイル）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeviceRule {
    /// コンテナ内の絶対パス（`/dev/...`。pivot_root 後に開く）。
    pub path: String,
    /// 許可する権利。
    pub allowed: DeviceAccess,
}

/// deviceNodes から生成した Landlock の規則（GPU-3）。
///
/// 写し先（core）が守ること:
/// - [`Self::handled_access_fs`] の権利を ruleset の handled に必ず含める。`IOCTL_DEV` が handled に無いと
///   ioctl は Landlock の制御外になり、どのファイルにも許される（PoC-14 で見つかった落とし穴）
/// - Landlock は加算的で、祖先のルールより狭められない。`/dev` の祖先ルールが `IOCTL_DEV` を与えたままだと
///   ここの個別ルールは意味を持たないため、GPU 付きでは `/dev` の祖先ルールから `IOCTL_DEV` を外す
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct GpuLandlockRules {
    handled_access_fs: DeviceAccess,
    rules: Vec<DeviceRule>,
}

impl GpuLandlockRules {
    /// ruleset の handled に含めるべき権利。deviceNodes が空でも常に `IOCTL_DEV` を含む。
    pub fn handled_access_fs(&self) -> DeviceAccess {
        self.handled_access_fs
    }

    /// deviceNodes の順のルール。
    pub fn rules(&self) -> &[DeviceRule] {
        &self.rules
    }
}

/// 検証済みの deviceNodes から GPU 用の Landlock 規則を作る（GPU-3・TASK-128.1）。
///
/// - 権利: キャラクタ・ブロックデバイスは読み書きと `IOCTL_DEV`、FIFO は読み書きだけ（ioctl の対象でない）
/// - CDI の `permissions`（r / w / m）は cgroup device（TASK-129）が担い、ここでは狭めない
/// - 件数は `resolve_device_nodes` が `CDI_APPLY_MAX_DEVICE_NODES` 以下に抑えている
pub fn landlock_rules_for_device_nodes(nodes: &[ResolvedDeviceNode]) -> GpuLandlockRules {
    build(nodes.iter().map(|n| (n.dev_relative_path(), n.kind())))
}

fn build<'a>(nodes: impl Iterator<Item = (&'a [String], DeviceNodeKind)>) -> GpuLandlockRules {
    let rw = DeviceAccess::READ_FILE.union(DeviceAccess::WRITE_FILE);
    let rules = nodes
        .map(|(path, kind)| DeviceRule {
            path: format!("/dev/{}", path.join("/")),
            allowed: match kind {
                DeviceNodeKind::Char | DeviceNodeKind::Block => rw.union(DeviceAccess::IOCTL_DEV),
                DeviceNodeKind::Fifo => rw,
            },
        })
        .collect();
    GpuLandlockRules {
        handled_access_fs: rw.union(DeviceAccess::IOCTL_DEV),
        rules,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    fn rules_of(nodes: &[(Vec<String>, DeviceNodeKind)]) -> GpuLandlockRules {
        build(nodes.iter().map(|(path, kind)| (path.as_slice(), *kind)))
    }

    /// GPU-3: handled には deviceNodes の有無に関わらず常に IOCTL_DEV が入る（受け入れ条件）。
    #[test]
    fn gpu3_handled_always_contains_ioctl_dev() {
        let all = DeviceAccess::READ_FILE
            .union(DeviceAccess::WRITE_FILE)
            .union(DeviceAccess::IOCTL_DEV);
        let empty = rules_of(&[]);
        assert_eq!(empty.handled_access_fs(), all);
        assert!(empty.rules().is_empty());
        let fifo_only = rules_of(&[(p(&["fifo"]), DeviceNodeKind::Fifo)]);
        assert_eq!(fifo_only.handled_access_fs(), all);
    }

    /// GPU-3: キャラクタ・ブロックデバイスは読み書きと IOCTL_DEV、FIFO は読み書きだけ。パスと順序は入力どおり。
    #[test]
    fn gpu3_rules_follow_device_nodes() {
        let rw = DeviceAccess::READ_FILE.union(DeviceAccess::WRITE_FILE);
        let rwi = rw.union(DeviceAccess::IOCTL_DEV);
        let r = rules_of(&[
            (p(&["nvidia0"]), DeviceNodeKind::Char),
            (p(&["nvidia-uvm"]), DeviceNodeKind::Char),
            (p(&["dri", "card0"]), DeviceNodeKind::Char),
            (p(&["nvme0n1"]), DeviceNodeKind::Block),
            (p(&["fifo"]), DeviceNodeKind::Fifo),
        ]);
        let got: Vec<(&str, DeviceAccess)> = r
            .rules()
            .iter()
            .map(|d| (d.path.as_str(), d.allowed))
            .collect();
        assert_eq!(
            got,
            [
                ("/dev/nvidia0", rwi),
                ("/dev/nvidia-uvm", rwi),
                ("/dev/dri/card0", rwi),
                ("/dev/nvme0n1", rwi),
                ("/dev/fifo", rw),
            ]
        );
    }
}

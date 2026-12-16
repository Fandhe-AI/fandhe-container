//! CDI `deviceNodes` から cgroup v2 のデバイス許可リスト（`BPF_CGROUP_DEVICE` 用）を作る（TASK-129.1・GPU-4・MS-10）。
//!
//! gpu は core に依存しない（依存の追加は承認事項）ため、許可リストは gpu の独自の型で返す。core の
//! `cgroups::device::DeviceRule` への写しと cgroup へのアタッチは TASK-129.3（#562）で行う。
//!
//! 規則にするノード（出典: cncf-tags/container-device-interface v1.1.1 の `pkg/cdi/container-edits.go` L113-121、
//! runc v1.2.4 の `specconv/spec_linux.go` `stringToCgroupDeviceRune`・`cgroups/devices/devicefilter.go` `appendRule`）:
//! - `c`（ホストから補った `c` を含む）は char、`b` は block の規則。block も上流どおり許す（major:minor の完全一致）
//! - `u`（unbuffered char）は規則にしない。上流は `b` `c` だけを規則にし、runc も `u` を cgroup の種別に取らない。
//!   ノードは作られるが既定の拒否で開けない（黙って char として許さない。fail-closed）
//! - `p`（FIFO）はデバイス cgroup の対象外で、規則にしない
//! - `permissions` は省略・空なら `rwm`、`none` なら権限なし。権限なしは既定で拒否の許可リストに何も足さないので
//!   出力から除く（上流は空アクセスの規則を足すが効果は同じ）
//!
//! 同じ major:minor の重複はまとめない（許可は和集合）。core の組み立て（`DeviceProgram::with_extra_rules`）には
//! 命令数の上限から来る件数の上限（値は core の doc）があり、超えると `InvalidArgument` で起動しない（fail-closed）。
//! `CDI_APPLY_MAX_DEVICE_NODES` はその件数より大きいため、上限に届くことがある。

use crate::cdi_apply::{CdiApplyError, CdiApplyErrorCode, DeviceNodeKind, ResolvedDeviceNode};

/// 規則のデバイス種別（`BPF_DEVCG_DEV_*` に対応する）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CgroupDeviceType {
    /// キャラクタデバイス（`BPF_DEVCG_DEV_CHAR`）。
    Char,
    /// ブロックデバイス（`BPF_DEVCG_DEV_BLOCK`）。
    Block,
}

/// 許可するアクセス（`r` / `w` / `m` のビット集合）。ビット値は `BPF_DEVCG_ACC_*` で、core の `DeviceAccess` と同じ。
///
/// 出典: `include/uapi/linux/bpf.h`（`BPF_DEVCG_ACC_MKNOD` = 1・`_READ` = 2・`_WRITE` = 4）。
/// Linux 6.12 の uapi で値を確認。libc 0.2.189 に無いため照合は置かない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupDeviceAccess(u8);

impl CgroupDeviceAccess {
    /// 権限なし（`none`）。
    pub const NONE: Self = Self(0);
    /// `mknod`（`BPF_DEVCG_ACC_MKNOD`）。
    pub const MKNOD: Self = Self(1);
    /// 読み取り（`BPF_DEVCG_ACC_READ`）。
    pub const READ: Self = Self(2);
    /// 書き込み（`BPF_DEVCG_ACC_WRITE`）。
    pub const WRITE: Self = Self(4);
    /// `rwm`。
    pub const RWM: Self = Self(7);

    /// ビット値。
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// 権限が 1 つも無いか。
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// `deviceNodes[].permissions` を解く。省略・空は `rwm`、`none` は権限なし、ほかは `r` `w` `m` だけの文字列
/// （重複・順序は問わない。上流 `DeviceNode.Validate`）。それ以外は `InvalidArgument`。
/// 解析層（`cdi_spec`）も形式を検査するが、解析を通らずに作られた `DeviceNode` に備えてここでも拒否する。
pub(crate) fn parse_permissions(p: Option<&str>) -> Result<CgroupDeviceAccess, CdiApplyError> {
    match p {
        None | Some("") => Ok(CgroupDeviceAccess::RWM),
        Some("none") => Ok(CgroupDeviceAccess::NONE),
        Some(s) => s.bytes().try_fold(CgroupDeviceAccess::NONE, |acc, b| {
            let bit = match b {
                b'r' => CgroupDeviceAccess::READ,
                b'w' => CgroupDeviceAccess::WRITE,
                b'm' => CgroupDeviceAccess::MKNOD,
                _ => {
                    return Err(CdiApplyError::new(
                        CdiApplyErrorCode::InvalidArgument,
                        "device node permissions must be empty, none, or a combination of r, w, m",
                    ));
                }
            };
            Ok(CgroupDeviceAccess(acc.0 | bit.0))
        }),
    }
}

/// 許可規則 1 件（種別・major・minor の完全一致）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupDeviceRule {
    ty: CgroupDeviceType,
    major: u32,
    minor: u32,
    access: CgroupDeviceAccess,
}

impl CgroupDeviceRule {
    /// 種別。
    pub const fn ty(&self) -> CgroupDeviceType {
        self.ty
    }
    /// メジャー番号。
    pub const fn major(&self) -> u32 {
        self.major
    }
    /// マイナー番号。
    pub const fn minor(&self) -> u32 {
        self.minor
    }
    /// 許可するアクセス（空にはならない）。
    pub const fn access(&self) -> CgroupDeviceAccess {
        self.access
    }
}

/// 解決済みの `deviceNodes`（`resolve_device_nodes` の結果）から許可リストを作る。規則にするノードの条件は
/// モジュール doc を参照。順序は入力の順を保つ。
pub fn device_allow_list(nodes: &[ResolvedDeviceNode]) -> Vec<CgroupDeviceRule> {
    nodes
        .iter()
        .filter_map(|n| {
            let access = n.cgroup_access().filter(|a| !a.is_empty())?;
            let ty = match n.kind() {
                DeviceNodeKind::Char => CgroupDeviceType::Char,
                DeviceNodeKind::Block => CgroupDeviceType::Block,
                DeviceNodeKind::Fifo => return None,
            };
            Some(CgroupDeviceRule {
                ty,
                major: n.major(),
                minor: n.minor(),
                access,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cdi_apply::resolve_device_nodes_with_lookup_error;
    use crate::cdi_spec::DeviceNode;

    fn node(path: &str, ty: &str, major: i64, minor: i64, perm: Option<&str>) -> DeviceNode {
        DeviceNode {
            path: path.to_owned(),
            host_path: None,
            r#type: Some(ty.to_owned()),
            major: Some(major),
            minor: Some(minor),
            file_mode: None,
            permissions: perm.map(str::to_owned),
            uid: None,
            gid: None,
        }
    }

    /// GPU-4: 許可リストの種別・major・minor が deviceNodes と一致し、permissions が反映される。
    #[test]
    fn gpu4_allow_list_matches_device_nodes() {
        let nodes = [
            node("/dev/nvidia0", "c", 195, 0, None),
            node("/dev/nvidiactl", "c", 195, 255, Some("")),
            node("/dev/nvidia-uvm", "c", 510, 0, Some("rw")),
            node("/dev/sdx", "b", 8, 16, Some("mr")),
        ];
        let resolved = resolve_device_nodes_with_lookup_error(&nodes).unwrap();
        let got: Vec<_> = device_allow_list(&resolved)
            .iter()
            .map(|r| (r.ty(), r.major(), r.minor(), r.access().bits()))
            .collect();
        use CgroupDeviceType::{Block, Char};
        assert_eq!(
            got,
            [
                (Char, 195, 0, 7),
                (Char, 195, 255, 7),
                (Char, 510, 0, 2 | 4),
                (Block, 8, 16, 2 | 1),
            ]
        );
    }

    /// GPU-4: `u`・`p`・`none` は規則にしない（上流 container-edits.go L113-121・runc の cgroup 種別）。
    #[test]
    fn gpu4_allow_list_skips_unbuffered_fifo_and_none() {
        let nodes = [
            node("/dev/u0", "u", 240, 1, None),
            node("/dev/p0", "p", 0, 0, None),
            node("/dev/n0", "c", 241, 2, Some("none")),
            node("/dev/c0", "c", 242, 3, Some("w")),
        ];
        let resolved = resolve_device_nodes_with_lookup_error(&nodes).unwrap();
        let got: Vec<_> = device_allow_list(&resolved)
            .iter()
            .map(|r| (r.major(), r.minor(), r.access()))
            .collect();
        assert_eq!(got, [(242, 3, CgroupDeviceAccess::WRITE)]);
    }

    /// GPU-4・SEC-1: 解析を通らない不正な permissions は解決の段で拒否する。
    #[test]
    fn gpu4_invalid_permissions_rejected() {
        for p in ["x", "rwx", "None", " r", "rw\0"] {
            let e = resolve_device_nodes_with_lookup_error(&[node("/dev/c", "c", 1, 3, Some(p))])
                .unwrap_err();
            assert_eq!(e.code(), CdiApplyErrorCode::InvalidArgument, "{p:?}");
        }
        assert_eq!(parse_permissions(Some("mmr")).unwrap().bits(), 3);
    }
}

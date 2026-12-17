//! CDI `deviceNodes` の供給を、rootless の申告で `mknod` とホストのノードの bind へ振り分ける
//! （方式 A。`docs/design/cdi-rootless-device-nodes.md`。GPU-2・SEC-5・CORE-6）。
//!
//! - 申告は core の [`DevptsGidSource`]。呼び出し側は core の `/dev` の作成に渡すのと同じ値を渡す
//! - `mknodat` の `EPERM` を見て bind へ切り替えない（`create_device_nodes` は `PermissionDenied` を返す）
//! - bind 側では種別・`permissions`・`fileMode`・`uid`・`gid`・マウントの照合（Q2〜Q5）をここでせず、core の
//!   `create_default_devices_with_cdi` の検証型の結果をそのまま返させる。`fileMode`・`uid`・`gid`・`permissions` は
//!   spec の指定を補わずに写す。種別・major・minor は解決済みの値（spec の省略はホストの `lstat` で補ってある）
//! - 起動オプションへは supervisor の `CdiStartPlan::apply_to_launch_options` が載せる。名前の入力は未接続（#2774・REPAIR-3）

// core への依存は crates/gpu/Cargo.toml の Linux 限定の既存の依存（#5537。gpu -> core の一方向）を使う。
// 本モジュールのために Cargo.toml は変えていない。
use super::{DeviceNodeKind, ResolvedDeviceNode};
use fandhe_container_core::exec::{CdiDeviceNodeSpec, CdiNodeKind, DevptsGidSource};

/// 振り分けの結果。
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum DeviceNodeSupply<'a> {
    /// rootful: コンテナの `/dev` のルート fd に `create_device_nodes` で `mknodat` する。
    Mknod(&'a [ResolvedDeviceNode]),
    /// rootless: core の `create_default_devices_with_cdi` へ渡す（要求の順を保つ）。
    BindFromHost(Vec<CdiDeviceNodeSpec<'a>>),
}

/// 申告で供給方式を決める。`Rootful` だけが `mknod` で、ほかは core の bind の入口へ渡す
/// （core が申告を再び判定し、bind でない申告は `FailedPrecondition` で拒む）。
pub fn device_node_supply<'a>(
    source: DevptsGidSource<'_>,
    nodes: &'a [ResolvedDeviceNode],
) -> DeviceNodeSupply<'a> {
    match source {
        DevptsGidSource::Rootful => DeviceNodeSupply::Mknod(nodes),
        _ => DeviceNodeSupply::BindFromHost(nodes.iter().map(to_cdi_spec).collect()),
    }
}

/// core の入力へ写す。`file_mode` は spec の指定だけを渡す（ホストで補った値を渡すと照合が常に一致する）。
fn to_cdi_spec(n: &ResolvedDeviceNode) -> CdiDeviceNodeSpec<'_> {
    CdiDeviceNodeSpec {
        path: n.container_path(),
        host_path: n.host_path(),
        kind: match n.kind() {
            DeviceNodeKind::Char => CdiNodeKind::Char,
            DeviceNodeKind::Block => CdiNodeKind::Block,
            DeviceNodeKind::Fifo => CdiNodeKind::Fifo,
        },
        major: n.major(),
        minor: n.minor(),
        file_mode: n.file_mode(),
        uid: n.uid(),
        gid: n.gid(),
        permissions: n.permissions(),
    }
}

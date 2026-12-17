//! CDI `deviceNodes` の供給の振り分け（`device_node_supply`）の結合試験（GPU-2・SEC-5・CORE-6。方式 A）。
//!
//! 申告だけで `mknod` と core の bind の入口を分けること、bind 側では Q2〜Q5 の照合をせず spec の指定を
//! そのまま core の入力へ写すことを照合する。ホストに無いパスと完全指定の spec を使い、ホストの状態に依らない。
#![cfg(target_os = "linux")]

use fandhe_container_core::exec::{CdiDeviceNodeSpec, CdiNodeKind, DevptsGidSource};
use fandhe_container_core::rootless::single_id_mapping;
use fandhe_container_gpu::cdi_apply::{
    DeviceNodeSupply, ResolvedDeviceNode, device_node_supply, resolve_device_nodes,
};
use fandhe_container_gpu::cdi_spec::DeviceNode;

/// ホストに無いパス（`lstat` が `NotFound` になり、完全指定の値だけで解決される）。
const ABSENT: &str = "/dev/fc-gpu-it-supply-absent";

fn node(path: &str, ty: &str, major: i64, minor: i64) -> DeviceNode {
    DeviceNode {
        path: path.to_owned(),
        host_path: None,
        r#type: Some(ty.to_owned()),
        major: Some(major),
        minor: Some(minor),
        file_mode: None,
        permissions: None,
        uid: None,
        gid: None,
    }
}

fn bind_specs<'a>(nodes: &'a [ResolvedDeviceNode]) -> Vec<CdiDeviceNodeSpec<'a>> {
    let map = single_id_mapping(1000).expect("single id mapping");
    match device_node_supply(DevptsGidSource::Rootless(&map), nodes) {
        DeviceNodeSupply::BindFromHost(specs) => specs,
        other => panic!("rootless must route to the host bind, got {other:?}"),
    }
}

type SpecValues<'a> = (
    &'a str,
    &'a str,
    CdiNodeKind,
    u32,
    u32,
    Option<u32>,
    Option<u32>,
    Option<u32>,
    Option<&'a str>,
);

fn values<'a>(s: &CdiDeviceNodeSpec<'a>) -> SpecValues<'a> {
    (
        s.path,
        s.host_path,
        s.kind,
        s.major,
        s.minor,
        s.file_mode,
        s.uid,
        s.gid,
        s.permissions,
    )
}

/// GPU-2・SEC-5: rootless の申告は bind の入口へ写し、順・パス・番号・指定を補わずに渡す。
/// `hostPath` の省略は `path`、`fileMode` の省略は `None`（ホストで補った `mode` は渡さない）、`permissions` の空は `None`。
#[test]
fn gpu2_sec5_rootless_routes_to_host_bind_with_spec_values() {
    let mut card = node(&format!("{ABSENT}/dri/card0"), "c", 226, 0);
    card.host_path = Some(format!("{ABSENT}/host-card0"));
    card.file_mode = Some(0o660);
    card.uid = Some(0);
    card.gid = Some(44);
    card.permissions = Some("rw".to_owned());
    let mut ctl = node(&format!("{ABSENT}-ctl"), "u", 195, 255);
    ctl.permissions = Some(String::new());
    let resolved = resolve_device_nodes(&[card, ctl]).expect("fully specified nodes resolve");
    assert_eq!(resolved[1].mode(), 0o666, "gpu still fills mode for mknod");

    let specs = bind_specs(&resolved);
    let card_path = format!("{ABSENT}/dri/card0");
    let card_host = format!("{ABSENT}/host-card0");
    let ctl_path = format!("{ABSENT}-ctl");
    assert_eq!(specs.len(), 2);
    assert_eq!(
        values(&specs[0]),
        (
            card_path.as_str(),
            card_host.as_str(),
            CdiNodeKind::Char,
            226,
            0,
            Some(0o660),
            Some(0),
            Some(44),
            Some("rw"),
        )
    );
    assert_eq!(
        values(&specs[1]),
        (
            ctl_path.as_str(),
            ctl_path.as_str(),
            CdiNodeKind::Char,
            195,
            255,
            None,
            None,
            None,
            None,
        )
    );
}

/// GPU-2・SEC-5: bind 側では種別（Q2）・`permissions`（Q4）・`fileMode` などの照合をせず、core へそのまま渡す
/// （拒否は core の検証型の結果になる）。ブロック・FIFO・`r`・`none` も落とさず写る。
#[test]
fn gpu2_sec5_rootless_leaves_q2_q4_rejection_to_core() {
    let block = node(&format!("{ABSENT}-blk"), "b", 8, 0);
    let fifo = node(&format!("{ABSENT}-fifo"), "p", 0, 0);
    let mut read_only = node(&format!("{ABSENT}-ro"), "c", 1, 3);
    read_only.permissions = Some("r".to_owned());
    let mut none = node(&format!("{ABSENT}-none"), "c", 1, 5);
    none.permissions = Some("none".to_owned());
    let resolved = resolve_device_nodes(&[block, fifo, read_only, none]).expect("resolve");

    let specs = bind_specs(&resolved);
    let got: Vec<_> = specs
        .iter()
        .map(|s| (s.kind, s.major, s.minor, s.permissions))
        .collect();
    assert_eq!(
        got,
        vec![
            (CdiNodeKind::Block, 8, 0, None),
            (CdiNodeKind::Fifo, 0, 0, None),
            (CdiNodeKind::Char, 1, 3, Some("r")),
            (CdiNodeKind::Char, 1, 5, Some("none")),
        ]
    );
}

/// GPU-2: rootful の申告だけが `mknod`（`create_device_nodes`）へ行き、解決済みのノードをそのまま渡す。
/// rootless はノードが 0 件でも bind 側で、`mknod` の `EPERM` を見て経路を変える分岐は無い。
#[test]
fn gpu2_rootful_routes_to_mknod_and_rootless_never_does() {
    let resolved = resolve_device_nodes(&[node(ABSENT, "c", 195, 0)]).expect("resolve");
    match device_node_supply(DevptsGidSource::Rootful, &resolved) {
        DeviceNodeSupply::Mknod(nodes) => {
            assert!(std::ptr::eq(nodes, resolved.as_slice()));
        }
        other => panic!("rootful must route to mknod, got {other:?}"),
    }
    assert!(bind_specs(&[]).is_empty());
}

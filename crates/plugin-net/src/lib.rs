//! rootful の CLI 経路の `NetworkPlugin` 実装の置き場所（NET-1・PLUG-1・SUP-14。`docs/design/network-wiring.md` D13）。
//!
//! - 役割: bridge・veth・nftables を操作する netsetup を持ち、本 crate の bin と plugin-cri が共有する
//! - 境界: netlink・nftables の操作そのものは `fandhe-container-net`、参照カウントと起動の駆動は supervisor（#3074）が持つ
//! - 依存の向き: plugin-cri → 本 crate の一方向。本 crate は plugin-cri・supervisor に依存しない
//! - 未実装（REPAIR-3）: 公開項目はまだ無い。netsetup は #4681・#4682 で plugin-cri から移す

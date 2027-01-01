//! rootful の CLI 経路の `NetworkPlugin` 実装の置き場所（NET-1・PLUG-1・SUP-14。`docs/design/network-wiring.md` D13）。
//!
//! - 役割: bin が使う記録つきの実装（`recorded`。Linux 限定）と、plugin-cri と共有する [`netsetup`] を持つ
//! - 境界: netlink・nftables の操作そのものは `fandhe-container-net`、参照カウントと起動の駆動は supervisor（#3074）が持つ
//! - 依存の向き: plugin-cri → 本 crate の一方向。本 crate は plugin-cri・supervisor に依存しない
//! - bin は [`rpc`] で要求を受け、`recorded` で作成・削除・接続・切り離しを行い、peer 認証の拒否を [`peer_audit`] でパスを除いて出す
//! - 未実装（REPAIR-3）: supervisor の start からの呼び出し（#3074）

#[cfg(target_os = "linux")]
mod dns_start;
#[cfg(target_os = "linux")]
mod dns_stop;
mod flock_release;

pub mod netsetup;
pub mod peer_audit;
#[cfg(target_os = "linux")]
pub mod recorded;
pub mod rpc;

// pid と連番だけの名前の一時ディレクトリを残骸に強くする共有部品（REPAIR-12・#3435）。試験専用で製品・rlib に影響しない。
#[cfg(test)]
#[path = "../../oci/tests/support/test_root.rs"]
mod test_root;

// flock_release の複製間で本体の振る舞いを同じ試験ケースで照合する共有部品（REPAIR-1・OCI-5・CORE-2・#4566・#4532）。
// 試験専用で製品・rlib に影響しない。flock の OFD 単位の意味論を見るため unix に限る。
#[cfg(all(test, unix))]
#[path = "../../core/tests/support/flock_release_cases.rs"]
mod flock_release_cases;
#[cfg(all(test, unix))]
#[path = "../../core/tests/support/flock_release_with_cases.rs"]
mod flock_release_with_cases;

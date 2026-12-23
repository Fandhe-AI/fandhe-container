//! rootful の CLI 経路の `NetworkPlugin` 実装の置き場所（NET-1・PLUG-1・SUP-14。`docs/design/network-wiring.md` D13）。
//!
//! - 役割: bridge・veth・nftables を操作する netsetup を持ち、本 crate の bin と plugin-cri が共有する
//! - 境界: netlink・nftables の操作そのものは `fandhe-container-net`、参照カウントと起動の駆動は supervisor（#3074）が持つ
//! - 依存の向き: plugin-cri → 本 crate の一方向。本 crate は plugin-cri・supervisor に依存しない
//! - 未実装（REPAIR-3）: netsetup の本体はまだ plugin-cri にある（#4682 で移す）。本 crate の bin は [`netsetup`] を使っていない

mod flock_release;

/// netsetup のうち、回収記録の置き場と件数の上限（NET-1）。
pub mod netsetup {
    mod reclaim_store;

    pub use reclaim_store::{LoadReport, RECLAIM_DIR, ReclaimStore, StoredClaim};

    /// 1 つの plugin プロセスが保持するネットワークの上限（信頼できない入力で状態が増え続けないようにする）。
    pub const MAX_NETWORKS: usize = 128;
    /// 1 つのネットワークが保持するコンテナの上限。
    pub const MAX_CONTAINERS_PER_NETWORK: usize = 256;
}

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

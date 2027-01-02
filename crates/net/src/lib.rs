//! fandhe-container-net: netlink・nftables・bridge/veth/netns・DNS ヘルパー・host/none モード・ポート公開。
//!
//! 実装済み（G10。TASK-136〜148・TASK-185〜186）。詳細は各モジュールの `//!`:
//! - netlink: コーデックと共通エラー型（`netlink`・`error`。TASK-136.1・NET-11）、`NETLINK_ROUTE` ソケットと seq 採番・
//!   ACK 判定・期限つき往復・link 作成 / 設定（`netlink_route`。Linux のみ。TASK-136.2〜136.3）、静的 address / route（TASK-136.4）。
//! - nftables: バッチフレーミング・NEWTABLE / NEWCHAIN / DELTABLE・送信と ACK 判定・チェイン policy 照会
//!   （`nftables_batch`。送信は Linux のみ。TASK-137.1〜137.3・TASK-148.1・NET-10）、ルールの expr コーデック・NEWRULE / DELRULE
//!   （`nftables_rules`。TASK-138.1〜138.3）。GETRULE dump によるハンドル再照会は未実装（ルールハンドルは NEWRULE の
//!   `NLM_F_ECHO` 応答から取得済み。公開の個別解除は `network::unpublish_container_port`。NET-3・#2839）。
//! - 計装連携点（`instrument`。REPAIR-4）。ネットワーク作成・コンテナ接続（`netns` は Linux のみ・静的 IPAM `network::ipam::StaticIpam`）・
//!   ポート公開の DNAT 一括投入・削除・作成失敗で取り残した資源の所有確認つき回収（`network`。TASK-139.1〜139.4・NET-1）。
//!   `create_network` は専用テーブルの `postrouting` へ masquerade（`ip saddr <subnet> oifname != <bridge>`）も投入する
//!   （`network::masquerade`。NET-1・NET-11。host の `ip_forward` は変更しない）。
//! - モード: none（`lo` のみの netns。`network_mode::none`。NET-6・TASK-143.2）、host（ホスト netns 共有の検証と排他的な
//!   モード選択。`network_mode`。TASK-143.1）。
//! - DNS（`dns_helper`）: 起動・UDP 待受・A 応答・REFUSED（管理外名）・コンテナ名レジストリ（TASK-141.1〜141.2。ヘルパープロセスへの
//!   外部からの登録経路は未実装）、参照カウントによるオンデマンド起動・終了（`refcount`。プロセス内のみ。NET-7・TASK-144.1）、
//!   `--dns` 上流転送（`upstream`。プロセス内のみで、登録経路・製品入口への接続は未実装〔REPAIR-3〕。NET-12・TASK-185.3）。
//! - `--add-host` / `--dns`: 入力検証・hosts 追記（Linux 限定）・host/none の `resolv.conf` 反映と none の loopback 制限
//!   （`add_host_dns`・`add_host_dns::resolv_conf`。NET-12・TASK-185.1〜185.4）。軽量運用の hosts 静的注入・名前解決方式の選択・
//!   `--dns` 直接書き込み（`etc_hosts`。NET-8・TASK-146.1〜146.2。動的更新は未実装〔REPAIR-3〕）。
//! - pasta（rootless のユーザー定義ネットワークの外部ヘルパー）: バイナリの探索と検証（絶対パス・所有者・権限・版数・opt-in の
//!   `PATH` 探索）とポート公開指定の変換（`pasta`。NET-9・PLUG-11）。
//! - 状態・helper: ネットワーク定義ストアとメンバー記録（`network_store`・`network::recorded`。Linux のみ。NET-6・NET-1・NET-7。
//!   残った意図記録のカーネル照合は後続）、pasta 構成の netns holder（`netns_holder`。NET-9・CORE-6。supervisor の振り分けと
//!   launch への組み込みは後続）、POD の PortForward の netns-dial helper（`netns_dial`。CRI-6・REPAIR-2）。
//!
//! pasta の起動・監視・回収は supervisor（core 側）が `crates/net` の関数で行う。DNS ヘルパー（NET-5）は
//! plugin 側の `NetworkPlugin` の実装が起動する（PLUG-1 の区分。`docs/design/rootless-network.md` 12 章）。

// 試験専用の故障注入（attach の巻き戻しを失敗させる入口）を製品のリリースビルドへ入れない。最適化ビルド
// （`debug_assertions` が無効）で有効になっていたらコンパイルを止める（NET-1・REPAIR-3）。
#[cfg(all(feature = "attach-fault-test-support", not(debug_assertions)))]
compile_error!(
    "the `attach-fault-test-support` feature exposes test-only fault injection and must not be enabled in release builds"
);

// 試験専用の入口（anchor より上の所有者・権限の検査を省く `verify_pasta_binary_below`）を製品のリリースビルドへ
// 入れない。最適化ビルドで有効になっていたらコンパイルを止める（NET-9・PLUG-11）。
#[cfg(all(feature = "pasta-test-support", not(debug_assertions)))]
compile_error!(
    "the `pasta-test-support` feature skips ancestor trust checks and must not be enabled in release builds"
);

// 試験専用の入口（holder へ任意のバイト列・fd を送る `send_raw_for_test`）を製品のリリースビルドへ入れない
// （NET-9・REPAIR-2）。
#[cfg(all(feature = "netns-holder-test-support", not(debug_assertions)))]
compile_error!(
    "the `netns-holder-test-support` feature exposes raw frame injection and must not be enabled in release builds"
);

// 試験専用の入口（netns-dial helper へ任意のバイト列・fd を送る `netns_dial::test_support`）を製品のリリースビルドへ
// 入れない（CRI-6・NET-3・SEC-1）。
#[cfg(all(feature = "netns-dial-test-support", not(debug_assertions)))]
compile_error!(
    "the `netns-dial-test-support` feature exposes raw frame injection and must not be enabled in release builds"
);

// dns-helper の後始末・回収の期限を短縮する入口と、送信元の証明なしに上流への転送を動かす入口
// （`SourceVerified::for_test`・`HostResolver::fixed_for_test`）。どちらも試験専用（NET-5・NET-12・SEC-1・REPAIR-5）。
#[cfg(all(feature = "dns-helper-test-support", not(debug_assertions)))]
compile_error!(
    "the `dns-helper-test-support` feature shortens dns helper cleanup and recovery deadlines, forges the source verification proof for dns forwarding, and must not be enabled in release builds"
);

/// uapi 定数を `libc` と `const` 評価で照合するマクロ（Linux の試験ビルド限定。MVM-4・REPAIR-12）。
///
/// `crates/core/src/sys.rs` の同名マクロの複製（crate をまたいで共有できないため。方式は
/// `docs/design/ffi-libc-check.md`）。両辺の型を引数で明記し、`libc` 側の型が将来変わったときは E0308 で
/// 表に出る。比較は `as i128` で行い、64 bit 以下の整数同士では値を切り詰めない。食い違いは宣言を直す別
/// issue とし、試験側を宣言に合わせて通さない。関数は呼ばず `unsafe` を使わない。各モジュールの
/// `libc_abi`（宣言の隣）から使うため、`pub mod` 列より前に置く（`macro_rules` はテキスト順にしか見えない）。
#[cfg(all(test, target_os = "linux"))]
macro_rules! libc_const_eq {
    ($name:ident, $own_ty:ty, $lib_ty:ty) => {
        libc_const_eq!(super::$name, $own_ty, libc::$name, $lib_ty)
    };
    ($own:expr, $own_ty:ty, $lib:expr, $lib_ty:ty) => {{
        const OWN: $own_ty = $own;
        const LIB: $lib_ty = $lib;
        assert!(
            OWN as i128 == LIB as i128,
            concat!("libc mismatch: ", stringify!($own))
        );
    }};
}

pub mod add_host_dns;
pub mod dns_helper;
pub mod error;
pub mod etc_hosts;
/// flock を drop で明示 unlock する RAII。
mod flock_release;
pub mod instrument;
pub mod netlink;
pub mod netlink_route;
#[cfg(target_os = "linux")]
pub mod netns;
pub mod netns_dial;
#[cfg(target_os = "linux")]
mod netns_helper;
pub mod netns_holder;
pub mod network;
pub mod network_mode;
pub mod network_store;
pub mod nftables_batch;
pub mod nftables_rules;
pub mod pasta;
#[cfg(target_os = "linux")]
mod sys;

// pid だけの名前の一時ディレクトリを残骸に強くする共有部品（oci の結合試験の補助を取り込む。
// REPAIR-12）。試験専用で製品・rlib に影響しない。
#[cfg(test)]
#[path = "../../oci/tests/support/test_root.rs"]
mod test_root;
// flock_release の複製間で本体の振る舞いを同じ試験ケースで照合する共有部品（REPAIR-1・OCI-5・CORE-2）。
// 試験専用で製品・rlib に影響しない。flock の OFD 単位の意味論を見るため unix に限る。
#[cfg(all(test, unix))]
#[path = "../../core/tests/support/flock_release_cases.rs"]
mod flock_release_cases;
#[cfg(all(test, unix))]
#[path = "../../core/tests/support/flock_release_with_cases.rs"]
mod flock_release_with_cases;

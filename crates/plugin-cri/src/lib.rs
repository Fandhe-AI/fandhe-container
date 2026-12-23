//! fandhe-container-plugin-cri: CRI サーバー plugin バイナリ（`fandhe-container-cri` の実装を別プロセス化）。
//!
//! - 入口: 起動引数の解析と終了コードの規則は [`startup`]、実装の組み立て口は [`adapter`]（TASK-114.2）。
//! - サーバー: `server` が `--socket <PATH>` の UDS 上で `RuntimeService` を gRPC サーブする（unix のみ。TASK-114.3.1・PLUG-1・PLUG-2）。
//!   接続の向きは `docs/design/plugin-backend-wiring.md` 4.9 のとおり、plugin-cri がサーバー、core 側が `connect_uds_channel` で接続する。
//! - `ImageService` は同じ UDS・listener でサーブし、`PullImage` の在庫を `CreateContainer` のタグ解決と共有する（CRI-3）。在庫はプロセス内だけで、再起動でタグの対応は失われる（キャッシュは残る）。
//! - 未実装（REPAIR-3）: 既定 socket パスの解決と lifecycle からの起動（#459）、在庫の永続化（TASK-183・#2315・#2380）。
//!   start / kill / stop と cgroup remover は supervisor 経由（`supervised`。Linux のみ）で、本番の `BundleProvider` とともに結線済み。
//!   `CreateContainer` はタグ・digest・image ID を受ける。
//! - crictl の通しの pod.json は、core が pod の network namespace の join を受けるまでホストの namespace（NODE）を指定する
//!   （`docs/verification/crictl-smoke.md`・#442）。
//! - 試験: Container 系 4 RPC の UDS＋gRPC 越しの到達は `tests/container_grpc.rs`、PLUG-12 の別 UID 拒否は `tests/integration.rs`。
//! - インスタンス排他は [`instance_lock`]（`<状態ルート>/.cri/@instance.lock`。起動時に取りプロセスの間持つ。CRI-2・CORE-1）。
//! - SIGTERM・SIGINT の正常停止（受付停止・実行中 RPC の期限つき待ち・socket 削除・ロック解放）は `shutdown`・`sys`・`main.rs`（CRI-1・REPAIR-5）。
//!   契約は `docs/design/cri-record-readoption.md`「停止の契約」。SIGHUP は対象外。
//! - ストリーミング（`Exec`・`Attach`・`PortForward`）は `streaming` が loopback で起動し `with_streaming` で注入する（CRI-6・REPAIR-5）。
//!   結線済み: Attach（Linux は `streaming::supervisor_attach`。非 Linux は読み取り専用の `streaming::log_attach`）、NODE の pod の PortForward、
//!   Exec（Linux のみ。`streaming::exec_launcher`。名前の `argv[0]` はコンテナの `PATH` で解決する）。POD の PortForward は Linux・非 root で保持役を注入した構成だけ。
//!   それ以外は `UNIMPLEMENTED`。
//! - shim v2 バイナリ `containerd-shim-fandhe-container-v2`（`src/bin/containerd_shim_v2.rs`）も本 crate が持つ（CRI-5・CRI-7・TASK-62.6）。
//!   本番の `ContainerRuntime` が本 crate にしか無く cri から本 crate への依存は禁止のため。登録簿の組み立ては [`shim`]。
//! - op-stats のスナップショットファイルを安全に開いて原子的に置き換える部品は [`snapshot_file`]（CRI-6・REPAIR-4・SEC-1。`telemetry::OpStatsFileSink` が使い、`--op-stats-file` で結線済み）。
//! - user namespace の中で展開・削除する再 exec helper の入口は [`userns_helper`]（隠し引数 `__extract-in-userns`。blob の fd は `SCM_RIGHTS` で渡す。
//!   SEC-5・OCI-1・CORE-6・REPAIR-5。設計は `docs/design/userns-extract-helper.md`）。
//!
//! PLUG-1 区分は plugin（crate-naming.md）。

// `op-stats-test-support` は op-stats の書き出し周期を環境変数で短くする試験専用の入口を有効にする feature で、製品のバイナリに
// 含める理由がない。最適化ビルドで有効になっていたらコンパイルを止める（#4340・CRI-6・REPAIR-3。cli の `logs-test-support` と同じ方式）。
#[cfg(all(feature = "op-stats-test-support", not(debug_assertions)))]
compile_error!(
    "the `op-stats-test-support` feature lets the op-stats export interval be overridden by an environment variable and must not be enabled in release builds"
);

// `pod-holder-test-support` は保持役 provider の実行ファイルを差し替える試験専用の入口と、既定の集合の試験が保持役の注入を
// 止める環境変数 `FANDHE_CONTAINER_TEST_POD_HOLDER=off` を有効にする feature で、製品のバイナリに含める理由がない。
// 最適化ビルドで有効になっていたらコンパイルを止める（H6・#2877・CRI-2・REPAIR-3。`op-stats-test-support` と同じ方式）。
#[cfg(all(feature = "pod-holder-test-support", not(debug_assertions)))]
compile_error!(
    "the `pod-holder-test-support` feature lets the pod holder injection and executable be overridden and must not be enabled in release builds"
);

// `userns-helper-test-support` は userns helper が試験専用の `--no-join` を受ける口と、起動役の実行ファイル差し替えを有効にする
// feature で、製品のバイナリに含める理由がない。最適化ビルドで有効になっていたらコンパイルを止める
// （#4795・SEC-5・REPAIR-3。`pod-holder-test-support` と同じ方式）。
#[cfg(all(feature = "userns-helper-test-support", not(debug_assertions)))]
compile_error!(
    "the `userns-helper-test-support` feature lets the userns helper skip joining and its executable be overridden and must not be enabled in release builds"
);

// `rootful-test-support` は本番の start 経路へ `/proc/self/status` を注入する試験専用の入口を有効にする feature で、製品のバイナリに
// 含める理由がない。最適化ビルドで有効になっていたらコンパイルを止める（SEC-5・#4709・REPAIR-3。`userns-helper-test-support` と同じ方式）。
#[cfg(all(feature = "rootful-test-support", not(debug_assertions)))]
compile_error!(
    "the `rootful-test-support` feature lets the process status be injected into the start path and must not be enabled in release builds"
);

pub mod adapter;
#[cfg(target_os = "linux")]
pub mod audit_relay;
#[cfg(target_os = "linux")]
mod cdi_options;
#[cfg(unix)]
pub mod extract_identity;
mod flock_release;
#[cfg(unix)]
pub mod image_inventory;
#[cfg(target_os = "linux")]
pub mod image_ownership;
#[cfg(unix)]
pub(crate) mod image_refs;
pub mod instance_lock;
/// netsetup の実体は plugin-net の lib が持つ（D13-1・NET-1・#4682）。本 crate の公開パスを保つための再公開。
pub use fandhe_container_plugin_net::netsetup;
#[cfg(unix)]
pub mod orphan_bundles;
#[cfg(target_os = "linux")]
pub mod pod_holder;
pub mod pod_network;
#[cfg(unix)]
pub mod record_readoption;
#[cfg(unix)]
pub mod rootfs_reclaim;
#[cfg(unix)]
pub mod server;
pub mod shim;
#[cfg(unix)]
pub mod shutdown;
pub mod snapshot_file;
pub mod startup;
#[cfg(unix)]
pub mod streaming;
#[cfg(target_os = "linux")]
pub mod supervised;
#[cfg(unix)]
pub mod sys;
pub mod task_exec;
pub mod telemetry;
pub mod userns_helper;

// pid と連番だけの名前の一時ディレクトリを残骸に強くする共有部品（oci の結合試験の補助を取り込む。
// REPAIR-12・#3435）。試験専用で製品・rlib に影響しない。
#[cfg(test)]
#[path = "../../oci/tests/support/test_root.rs"]
mod test_root;

// 展開の所有者の写像を cli と plugin-cri で同じ fixture と照合する共有部品（SEC-5・OCI-1・REPAIR-1・#4798）。
// 試験専用で製品・rlib に影響しない。
#[cfg(all(test, target_os = "linux"))]
#[path = "../../core/tests/support/image_ownership_cases.rs"]
mod image_ownership_cases;

// flock_release の複製間で本体の振る舞いを同じ試験ケースで照合する共有部品（REPAIR-1・OCI-5・CORE-2・#4566・#4532）。
// 試験専用で製品・rlib に影響しない。flock の OFD 単位の意味論を見るため unix に限る。
#[cfg(all(test, unix))]
#[path = "../../core/tests/support/flock_release_cases.rs"]
mod flock_release_cases;
#[cfg(all(test, unix))]
#[path = "../../core/tests/support/flock_release_with_cases.rs"]
mod flock_release_with_cases;

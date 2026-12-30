//! fandhe-container-supervisor: コンテナごとの軽量監視プロセス（restart・healthcheck・exec・logs・stats）。
//!
//! 常駐デーモンを持たない設計（CORE-1・D-19）の実装主体で、コンテナ 1 つにつき 1 プロセスで監視する（SUP-1）。
//! PLUG-1 区分は core（plugin 境界〔PLUG-2〕を経由せず実行層コアの一部。crate-naming.md）。
//! core への一方向依存は導入済み（TASK-157.3）で、`StateStore` は core の既定実装を使い、
//! 2 つ目の実装は持たない（決定 6）。
//! 本体は G12（TASK-157〜171）。雛形は TASK-1.3・TASK-157.1（#235）・REPAIR-1。未配線・未実装の範囲は REPAIR-3 に従い
//! 各モジュールの doc に書く。
//!
//! 主なモジュールと担当の TASK（詳細は各モジュールの冒頭）:
//! - 状態・監視: [`state`]（TASK-157.2・TASK-157.3・TASK-157.9 書き込み排他）・[`run`]（TASK-157.4・TASK-159.1 終了検知）・
//!   [`restart`]（TASK-157.5・TASK-159.2・TASK-159.3 `restart_count`）。stop の意図の伝達は SUP-9（猶予停止の共有部品は [`graceful_stop`]）。結合テストは TASK-157.8。
//!   本番 launcher による再 launch の実機での成立は未実装（実機前提の通し試験は `tests/supervisor_bin_real.rs`）。
//! - healthcheck（SUP-4）: [`health`]（TASK-157.6）・[`healthcheck`]（TASK-161.1 定義パース・TASK-161.2 周期実行・
//!   TASK-161.3 `health` の反映。TASK-161）。CLI が定義を文書へ書く処理は未実装（REPAIR-3）。
//! - logs（SUP-7）: [`logs`]（TASK-157.7 捕捉・TASK-164.1 行単位捕捉・TASK-164.2 ローテーション・TASK-164.3 フラッシュ制御・
//!   TASK-164.4 大規模検証〔stdout・stderr 混在は未実装〕・TASK-164 追補 の削除〔CRI-2〕・TASK-79 追補 の読み出し。CLI-1）と
//!   `supervisor_log`（TASK-79 追補。REPAIR-4）。
//! - `exec`（SUP-6。TASK-163.1 pid1 特定・setns・TASK-163.2 cgroup join・TASK-163.3 seccomp / Landlock・TASK-163.4 fork・execve）。
//! - [`inspect`]（SUP-11。TASK-168.1・TASK-168.2）・[`stats`]（SUP-10。TASK-167.1・TASK-167.2 JSON Lines。CLI 配線は未実装）。
//! - [`container_options`]（SUP-12。TASK-169.1 ulimit・TASK-169.2 shm / tmpfs・TASK-169.3 `--ipc`・TASK-169.4 env・
//!   TASK-169.4.2 secrets / configs・TASK-169.5.1 label・TASK-169.5.2 同時指定の結合テスト。結線の範囲は同モジュールの doc）。
//! - 入口と特権: [`start_entry`]・[`start_contract`]・`id_model`（TASK-157 追補。CORE-6・SEC-5。実機確認は #1621）、
//!   [`privilege`]（TASK-171.1.2・TASK-171.1.3）、[`launcher`]（TASK-171 追補。hash / 署名照合は v0.1 ではしない決定〔#2661〕。実機検証〔#538・#539〕は未実施）。
//! - [`net_plugin_launch`]（plugin-net の起動前の検証。#4725。PLUG-11・SUP-14）・`net_plugin_rpc`（その RPC の client。feature `net-plugin`。
//!   NET-1・PLUG-1）・`net_plugin_start`（start でのネットワークの作成と接続、失敗・最後の終了・孤児の回収での切り離し、使われなくなったネットワークの削除。同 feature）・
//!   `net_attach_mark`（接続ごとの印。同 feature）。
//! - [`control`]（TASK-157 追補・TASK-63.3 の kind 9。SUP-4・REPAIR-2・SEC-1）・`attach_io`（TASK-63.3。CRI-6・SUP-3）・
//!   `user_scope`（CORE-3・CORE-4）・`vm_keeper`（TASK-191。plugin-macos を常駐させ VM の喪失を検出する。CLI は macOS の start・kill を中継する〔#2281〕。MAC-4・PLUG-12）。

// `exec-test-support` は試験専用の入口（期待 cgroup パスを呼び出し側から受け取る対象特定・`execveat` を伴わない
// 観測・worker 機構の直接呼び出し）を公開する feature で、リリースビルドで有効にすると SEC-1 の同一性照合を
// 迂回できる。最適化ビルド（`debug_assertions` が無効）で有効になっていたらコンパイルを止める
// （SUP-6・SEC-1・REPAIR-3・TASK-163 追補・#1460。テスト・clippy は dev プロファイルのため影響しない）。
#[cfg(all(feature = "exec-test-support", not(debug_assertions)))]
compile_error!(
    "the `exec-test-support` feature exposes test-only exec entry points and must not be enabled in release builds"
);

// `start-status-test-support` は `/proc/self/status` の読み取りだけを差し替える試験専用の入口（rootful 拒否の経路を非 root で通す）を
// 有効にする feature で、製品のバイナリに含める理由がない。最適化ビルドで有効になっていたらコンパイルを止める（SEC-5・#4709・REPAIR-3）。
#[cfg(all(feature = "start-status-test-support", not(debug_assertions)))]
compile_error!(
    "the `start-status-test-support` feature lets the process status read be replaced in the start path and must not be enabled in release builds"
);

// `cgroup-root-test-support` は cgroup ルートの差し替えの環境変数を spawn する supervisor へ渡す（MAC-4・CORE-3）。
#[cfg(all(feature = "cgroup-root-test-support", not(debug_assertions)))]
compile_error!(
    "the `cgroup-root-test-support` feature passes the test cgroup root to the supervisor and must not be enabled in release builds"
);

#[cfg(target_os = "linux")]
pub mod attach_io;
#[cfg(target_os = "linux")]
pub mod audit_relay;
#[cfg(target_os = "linux")]
pub mod cdi_start;
pub mod cgroup_remover;
pub mod container_options;
pub mod control;
#[cfg(target_os = "linux")]
mod deadline_read;
mod deadline_store;
#[cfg(target_os = "linux")]
pub mod exec;
#[cfg(target_os = "linux")]
pub mod extract_credentials;
mod flock_release;
pub mod graceful_stop;
pub mod health;
pub mod healthcheck;
#[cfg(any(target_os = "linux", test))]
pub mod id_model;
pub mod init;
pub mod inspect;
pub mod launcher;
#[cfg(any(target_os = "linux", test))]
pub mod launcher_probe;
pub mod log_pipeline;
pub mod logs;
mod monitor_wait;
#[cfg(all(any(target_os = "linux", target_os = "macos"), feature = "net-plugin"))]
mod net_attach_mark;
pub mod net_error;
pub mod net_plugin_launch;
#[cfg(all(any(target_os = "linux", target_os = "macos"), feature = "net-plugin"))]
pub mod net_plugin_rpc;
#[cfg(all(any(target_os = "linux", target_os = "macos"), feature = "net-plugin"))]
pub mod net_plugin_start;
pub mod netns_dial;
#[cfg(target_os = "linux")]
pub mod netns_holder;
mod notified_thread;
#[cfg(target_os = "linux")]
pub mod pasta_attach;
mod pid_share;
pub mod pod_holder;
pub mod privilege;
pub mod restart;
pub mod run;
pub mod seccomp_notify;
#[cfg(target_os = "linux")]
pub mod start_client;
pub mod start_contract;
pub mod start_entry;
pub mod state;
pub mod stats;
pub mod stderr_sink;
#[cfg(target_os = "linux")]
pub mod stream_exec;
pub mod supervisor_log;
#[cfg(any(windows, target_os = "linux"))]
mod sys;
#[cfg(target_os = "linux")]
pub mod systemd_run;
mod thread_settle;
pub mod user_db;
#[cfg(target_os = "linux")]
pub mod user_scope;
#[cfg(all(unix, feature = "vm-keeper"))]
pub mod vm_keeper;
#[cfg(target_os = "linux")]
mod wake;

// 単体試験の一時領域の親を tmpfiles の flock 走査から守る共有部品（#3141・CORE-5・REPAIR-12）。
// 利用者が unix の試験だけのため unix の試験ビルドだけで取り込む。試験専用で製品・rlib に影響しない。
#[cfg(all(test, unix))]
#[path = "../../core/tests/support/scratch_root.rs"]
mod scratch_root;

// 試験が起こした子プロセスを期限つきで待ち・回収する共有部品（REPAIR-5・REPAIR-12）。
// 利用者が Linux 限定のため Linux の試験ビルドだけで取り込む。試験専用で製品・rlib に影響しない。
#[cfg(all(test, target_os = "linux"))]
#[path = "../../core/tests/support/reap.rs"]
mod reap;

// `RLIMIT_NPROC` の上限に達した状態を root なしで作る共有部品（REPAIR-4・REPAIR-12）。Linux の試験ビルドだけで取り込む。
#[cfg(all(test, target_os = "linux"))]
#[path = "../../core/tests/support/nproc_limit.rs"]
mod nproc_limit;

// pid と連番だけの名前の一時ディレクトリを残骸に強くする共有部品（oci の結合試験の補助を取り込む。
// REPAIR-12・#3435）。試験専用で製品・rlib に影響しない。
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

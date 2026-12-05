//! fandhe-container-benches: crate をまたぐベンチ（TASK-113）と基準値（TASK-88・REPAIR-8）を置く crate。
//!
//! `publish = false`（crate-naming.md 決定 7）。ベンチ本体は該当 TASK で追加する。
//! `[[bench]]` は `benches/benches/*.rs` の自動発見に任せる配置とする（TASK-113.1 で決定）。
//! `plugin_boundary` モジュールは代表操作 A の計測ロジック（TASK-113.1・PLUG-5）。
//! `plugin_boundary_list_images` モジュールは代表操作 B（イメージ一覧）の計測ロジック（TASK-113.2・PLUG-5）。
//! `delta_p50` モジュールは Δp50 と CORE-10 比の算出（TASK-113.3・PLUG-5・CORE-10）。
//! `small_files` モジュールは小ファイル多数の files/s 計測ロジック（TASK-189・IO-6・IO-7・REPAIR-8）。
//! 2 経路 wire / server-api があり、ゲートは wire。
//! `startup_latency` モジュールはコンテナ起動レイテンシ p95 の計測ロジック（TASK-190・REPAIR-8・CORE-10）。
//! 実機前提で CI のゲート対象外。
//! `macos_cold_start` モジュールは macOS の cold start 上乗せ回帰確認（TASK-113.4・PLUG-6・MAC-2）。
//!
//! `benches/regression_placeholder.rs`（TASK-86.3・REPAIR-7 第 4 段階）はプレースホルダベンチで、
//! 決定的な固定値を出力するだけの stub である。CI のベンチ回帰ゲート（REPAIR-8）を暫定的に稼働させるためのもの。
//! plugin 境界ベンチ（代表操作 A・B）は Δp50 metric の出力と `scripts/check-bench-regression.sh` の fixture 判定
//! まで接続済みで、`make bench-check` が実行する（`BENCH_STAGED_NAMES`）が、`benches/baseline.json` には未登録のため
//! 比較対象外（常時比較は実測基準値の確定を待つ。TASK-88.h1・TASK-113.h1）。

pub mod delta_p50;
pub mod macos_cold_start;
pub mod plugin_boundary;
pub mod plugin_boundary_list_images;
pub mod small_files;
pub mod startup_latency;
#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod sys;

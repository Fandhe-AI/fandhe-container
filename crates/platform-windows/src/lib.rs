//! fandhe-container-platform-windows: Windows WSL2 経由（virtiofs opt-in）の実装。
//!
//! Windows で Linux コンテナを動かす主経路は WSL2 経由とし（WIN-1）、`.wslconfig` の
//! `virtiofs=true` を opt-in として既定運用に含める（WIN-2）。
//!
//! 構成:
//! - `error`（構造化エラー型）・`wslconfig`（`.wslconfig` の読み書き）・`instrument`（操作の成否と所要時間の
//!   記録先。REPAIR-4）: TASK-67.2。
//! - `wsl2`: WSL2 検出・バージョン確認（TASK-67.3）、virtiofs 共有マウントと起動前の検証シーケンス（TASK-67.4）、
//!   9P フォールバックと警告・エラー型の統合（TASK-67.5・WIN-2・ERR-1）。ゲスト内ランタイムの常駐起動は TASK-116。
//!   実機での fstype・オプション確認は #353（TASK-22。`win1_win2_shared_mount_on_real_wsl2` を virtiofs と 9p で実行）。
//! - `sys`: `unsafe` を閉じ込める FFI の薄いラッパー。Windows は `wsl.exe` のパス解決・Job Object・`wslconfig` 置換時の
//!   アクセス制御の複製と検査に、unix は `wslconfig` 置換時の拡張 ACL の検出に使う。
//!
//! cfg 方針: `wsl2` は 3 OS の CI でテストできるよう全 OS でビルドし、`wsl.exe` のパス解決（Windows 以外は
//! `UNIMPLEMENTED`）と Job Object（`wsl2::run`）だけを `cfg(windows)` で分岐する。`.wslconfig` のテキスト処理・エラー型も全 OS。
//!
//! 実行時は Windows ホストの起動役 `fandhe-container-plugin-windows`（#4672）が本 crate を使う。
//! PLUG-1 区分は plugin 境界の外側（バックエンド実装ライブラリ。crate-naming.md）。

pub mod error;
pub mod instrument;
#[cfg(any(unix, windows))]
mod sys;
pub mod wsl2;
pub mod wslconfig;

// 先に消してから作る試験補助を排他作成へ揃えるための共有部品（oci の結合試験の補助。REPAIR-12）。
// 試験専用で製品・rlib に影響しない。
#[cfg(test)]
#[path = "../../oci/tests/support/test_root.rs"]
mod test_root;

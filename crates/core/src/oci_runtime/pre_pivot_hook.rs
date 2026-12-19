//! init が pivot の前に呼ぶ、呼び出し側の処理の口（CDI の `createContainer` hook。GPU-2・SEC-5）。
//!
//! core は gpu を知らない（`core → gpu` の依存を足さない）。実装を持つ supervisor が
//! `ProductionLauncherBuilder::pre_pivot_hook` で注入する（供給元の supervisor の配線はまだ無い。#5573）。段の位置は `exec::process` の `run_pre_pivot_with_console`。

use std::path::Path;

use crate::traits::types::TraitError;

/// init の pivot 前の段（`mount_binds` の後・`readonly_paths` の前）で呼ぶ処理。
///
/// - 前提: init（コンテナの user・mount・pid ほかの namespace の中。ホストの root ではない）の単一スレッドから、
///   ワークロードの seccomp・Landlock より前に、launch のたびに 1 回呼ばれる（restart の再 launch を含む）。
///   スレッドを作らない。実装が持つ fd は fork で init へ受け継がれ、exec の前に init が閉じる
/// - cgroup: 参加の源（`cgroup_join_source`）がある起動では、init は先にコンテナの cgroup へ入る。実装が起こす子も
///   その中に生まれ、資源の上限が掛かる。参加に失敗したら呼ばれない（CORE-3）
/// - `rootfs`: init の mount namespace から見た rootfs のパス（自己 bind・proc・bind mount を載せ終えた状態）
/// - エラー: `code` だけが親へ届き、`message` は core の固定文言（段 `cdi_hooks`）に置き換わる。`pivot_root` へ進まない
/// - 計測: init のメモリの記録は起動元へ届かない。成否と所要時間は [`super::PrePivotReport`] で返す（REPAIR-4）
/// - 時間: launch の期限を越えると、親が init を kill する（init が PID 1 なら子も止まる。REPAIR-5）。pod の pid
///   namespace を共有すると子は残るため、supervisor が start の失敗の後始末でコンテナの cgroup ごと止める
pub trait PrePivotHook: Send + Sync {
    /// 処理を行う。
    fn run(&self, rootfs: &Path) -> Result<(), TraitError>;
}

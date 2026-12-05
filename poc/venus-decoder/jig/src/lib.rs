//! 試験治具 VMM と自前 venus デコーダをつなぐ capset アダプタ（GPU-6・TASK-172.4）。
//!
//! 役割: 治具 VMM が受けた virtio-gpu ctrl 要求のうち ctrl 要求（capset クエリ・`GET_DISPLAY_INFO`・`CTX_CREATE` / `CTX_DESTROY`）を
//! 復号して `fandhe_container_plugin_macos::gpu::venus` へ渡し、応答を ctrl 形式に符号化して構造化ログを 1 行出す。
//! 呼び出し元は `session`（vhost-user のセッションと ctrl キューの応答ループ。Linux 限定）。
//! TASK-175 の製品版 ctrl 枠とは別物の PoC 実装で、製品 crate はこのパッケージに依存しない。
//!
//! 構成（詳細は各モジュールの doc）:
//! - `vhost_user`: メッセージ codec・fd の受け渡し（`SCM_RIGHTS`）・ゲストメモリの mmap（後二者は Linux 限定）
//! - `virtqueue`: split virtqueue（記述子チェーンの走査と used への書き戻し。トランスポートに依存しない）
//! - `session`: セッションと ctrl キューの応答ループ（kick / call・used への書き戻し・共有メモリの `SHMEM_MAP` / `SHMEM_UNMAP`）
//! - `adapter` / `resource`: blob リソースの資源表と `SUBMIT_3D` の最小応答
//! - `launch` と bin `venus-jig`: 起動入口（UDS の bind・期限つき accept・接続元 UID の検証 PLUG-12・ログのファイル出力。Linux 限定）
//! - `recording` / `ring_record`: 受理した `SUBMIT_3D` の本体（`--record`）と、`CreateRingMESA` で作られたリングの差分（kind 1）の記録。
//!   リングは `unsafe` を足さず memfd を `read_exact_at` で読み、reply・extra・間接 cs の shmem は記録しない
//! - `verify` と bin の `--verify-record`: 記録ファイル（FCVNSREC）を実ファイルに対して検証する（3 OS）
//!
//! 未実装（実装済みを装わない。REPAIR-3）: cursorq の処理、`observe::snapshot_lines` の定期出力（終了時の集計出力は実装済み）と
//! virtqueue 個別の観測カウンタ、`SUBMIT_3D` の dispatch（TASK-177.x）、実機での疎通（F3・#725）。

// unsafe の配置制約（#1517 の個別承認の条件）: crate 全体で unsafe を禁止し、syscall の薄いラッパーを置く `sys`
// だけで許可する。モジュールごとの deny にしないのは、新しく足したモジュールが既定で unsafe を許してしまうため。
#![deny(unsafe_code)]

pub mod adapter;
pub mod ctrl;
pub mod device;
#[cfg(target_os = "linux")]
pub mod launch;
pub mod log;
pub mod recording;
pub mod resource;
pub mod ring_record;
#[cfg(target_os = "linux")]
pub mod session;
pub mod verify;
pub mod vhost_user;
pub mod virtqueue;

/// syscall の薄いラッパー。`unsafe` はここにだけ置く（Linux 限定）。
// 理由: `sys` は #1517 の個別承認 U1〜U11 の unsafe（syscall・fd 所有・mmap・境界検査後のコピー・peer credential の
// 取得）を持つ唯一のモジュールで、この allow はオーナーが承認条件として指定した配置（U1〜U8:
// https://github.com/Fandhe-AI/fandhe-container/issues/1517#issuecomment-6074351741 、U9・U10 と lint 構成:
// https://github.com/Fandhe-AI/fandhe-container/issues/1517#issuecomment-6075711404 、U11〔追認〕:
// https://github.com/Fandhe-AI/fandhe-container/issues/1517#issuecomment-6092697332 ）。各 unsafe ブロックには
// `// SAFETY:` を付け、`unsafe fn` を外へ公開しない。外部入力の検証は `sys` の外の safe コードと `sys` の境界検査で行う。
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod sys;

#[cfg(test)]
mod tests;

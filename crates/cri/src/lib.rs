//! fandhe-container-cri: CRI 実装ライブラリ（Runtime/ImageService・shim v2・streaming）。雛形は TASK-1.3・REPAIR-1・TASK-56.1（CRI-3）。
//!
//! - RPC: `runtime_service` の `RunPodSandbox`・`StopPodSandbox`・`RemovePodSandbox`・`PodSandboxStatus`・`ListPodSandbox`・
//!   `CreateContainer`・`StartContainer`・`StopContainer`・`RemoveContainer`（TASK-57.1〜57.3・58.1・58.2・CRI-1）と、
//!   `image_service` の `ListImages`・`ImageStatus`・`PullImage`（TASK-61.1・TASK-61.2・TASK-61.3・CRI-4。取り込み手順は `image_pull`）のみ。他の RPC は `Unimplemented`。
//! - `adapter`: `ContainerRuntime` 呼び出しアダプタ（TASK-59.1・CRI-2・CRI-7）。`CriRuntimeService::with_runtime` で注入したときだけ、
//!   `CreateContainer`・`StartContainer`（TASK-59.2）と `StopContainer`・`RemoveContainer`・`StopPodSandbox`・`RemovePodSandbox`（TASK-59.3）へ接続する。
//!   全ライフサイクルの結合試験は TASK-59.4（`tests/adapter_integration.rs`）。状態管理はメモリ上のスタブ（TASK-59 で置換。REPAIR-3）。
//! - `bundle`: CRI の設定から OCI bundle（`config.json` と bundle の寿命）を作る層。`error`: 統一エラー型（ERR-3・TASK-97.1・TASK-97.2）。
//! - `shim_v2`: ttrpc サーバーの骨格と空の Task サービスと Create / Start（TASK-62.1・TASK-62.2・CRI-5・MS-7。ワイヤー形式は自作）。
//! - `streaming`: `Exec`・`Attach`・`PortForward` の基盤と URL 発行（TASK-63.1・CRI-6）。`CriRuntimeService::with_streaming` で注入したときだけ、
//!   結線済みの種別の URL を返す（未結線の種別は `UNIMPLEMENTED`。REPAIR-3・#3753）。
//! - `instrument`: RPC の結果と所要時間の記録先（REPAIR-4・TASK-108。core の記録器への接続は plugin-cri）。
//!
//! 本体は G4（TASK-56〜63）で実装する。実行時は `fandhe-container-plugin-cri`（TASK-114）が本 crate を別プロセスとして動かす。PLUG-1 区分は plugin 境界の外側
//! （バックエンド実装ライブラリ。crate-naming.md）。proto は `proto/api.proto`（TASK-56.2）。`build.rs`（TASK-56.3）が `OUT_DIR/runtime.v1.rs` へ生成し、
//! [`runtime::v1`] で取り込む（TASK-56.4。型の整合は `tests/generated_build_check.rs` で照合）。

pub mod adapter;
pub mod bundle;
pub mod error;
#[cfg(unix)]
mod flock_release;
pub mod image_pull;
pub mod image_service;
pub mod instrument;
pub mod port_mapping;
pub mod runtime_service;
pub mod shim_v2;
pub mod stop_signal;
pub mod streaming;
#[cfg(unix)]
mod sys;

/// 試験専用の入口（`acl-test-support` feature のビルドだけ。既定のビルドの公開 API には無い）。
#[cfg(all(feature = "acl-test-support", target_os = "macos"))]
pub mod acl_test_support {
    /// 真にすると、拡張 ACL の検査の取得が「古い `ENOENT` を残したまま errno を設定せずに `NULL`」を返す
    /// （#5217・SEC-4）。プロセス全体に効くため、使う結合試験はこの 1 件だけの試験バイナリに置く。
    pub fn set_acl_null_without_errno(on: bool) {
        crate::sys::ACL_NULL_WITHOUT_ERRNO.store(on, std::sync::atomic::Ordering::SeqCst);
    }
}

/// cri-api の proto package `runtime` に対応するモジュール階層（CRI-3・TASK-56.4）。
pub mod runtime {
    /// `runtime.v1` の生成コード（`RuntimeService` / `ImageService` のサーバー・クライアントとメッセージ型）。
    ///
    /// `build.rs` が無改変の `proto/api.proto` から生成した `OUT_DIR/runtime.v1.rs` を取り込む。
    /// proto 由来の doc コメントが rustdoc / clippy の lint に触れるため、この生成コードに限り該当 lint を許可する
    /// （crate 全体へは広げない）。後続の TASK-57 以降と `fandhe-container-plugin-cri`（TASK-108。組み立て口は `adapter`・TASK-114.2）が使う。
    #[allow(
        clippy::doc_overindented_list_items,
        clippy::doc_lazy_continuation,
        rustdoc::bare_urls,
        rustdoc::invalid_html_tags
    )]
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/runtime.v1.rs"));
    }
}

// 先に消してから作る試験補助を排他作成へ揃えるための共有部品（oci の結合試験の補助を取り込む。
// REPAIR-12・#3506）。試験専用で製品・rlib に影響しない。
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

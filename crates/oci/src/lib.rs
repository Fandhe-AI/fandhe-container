//! fandhe-container-oci: OCI イメージ管理（pull・キャッシュ・`image ls`/`rm`/`tag`）。PLUG-1 区分は core（crate-naming.md）。
//!
//! - レジストリクライアント（TASK-51.1・OCI-1・MS-4）: 構造化エラー型（`error`。ERR-1）、
//!   イメージ参照の検証と正規化（`reference`）、URL の組み立てと TLS 設定済み HTTP `Agent`（`registry`・`tls`）。
//!   匿名トークン取得（TASK-51.2）、manifest 取得と platform 解決（`manifest`。TASK-51.3）、
//!   blob のストリーミング取得（TASK-51.4）。書き込み先は `PullSession::open_staged_blob` が
//!   検査済み root の fd 起点で開いた `StagedBlobWriter` で、パスは受け取らない。
//! - 認証（`auth`。OCI-3）: Basic（TASK-54.1）・資格情報つき Bearer（TASK-54.2）・自動選択の
//!   `RegistryClient::authenticate`（TASK-54.3）。トークンのキャッシュ・再取得と OAuth2 の POST フローは未実装。
//! - 検証前の値: `fetch_blob` の blob と `fetch_manifest` の manifest は digest 未検証。
//!   blob は `PullSession::verify_staged_blob`（TASK-52.1）で検証し、manifest 本文の digest 突合は未実装。
//! - レイヤー（`layer`・`whiteout`。TASK-52・OCI-2・SEC-5）: gzip 展開（TASK-52.2。展開後サイズの上限は必須）と、
//!   `layer::VerifiedLayerBlob` だけを受ける tar 展開（TASK-52.3）・複数レイヤーの重ね合わせ（TASK-52.4）・
//!   whiteout 適用（TASK-53.1・TASK-53.2・TASK-53.3）・別表記の衝突の拒否（IO-5）。契約は `layer::extract` のモジュール doc。
//! - レイヤーの mediaType: 受理集合は `layer::LAYER_MEDIA_TYPES` の表から導出する（#2311）。展開は 6 種、pull は
//!   `application/vnd.oci.image.layer.v1.tar+gzip`・`application/vnd.docker.image.rootfs.diff.tar.gzip` の 2 種のみ
//!   （暫定の決定・オーナー確認待ち）。それ以外（zstd は #2029 で保留中）は blob 取得前に `Unimplemented` で拒否する。
//! - ローカルイメージ管理（`image_management`。TASK-183・OCI-7）: 参照テーブルと登録・解除・カウント（TASK-183.1）、
//!   `ImageStore` の排他区間（TASK-183.2）、`image ls`/`system df` の集計（TASK-183.3）、`image tag`（TASK-183.4）、
//!   `image rm`（TASK-183.5・TASK-183.6）、`image prune`（TASK-183.7）、pull のリースとステージング（TASK-183.9）、
//!   公開と失敗時のロールバック（`PullSession`。TASK-183.10）、クラッシュで残った pull の回収 GC
//!   （`ImageStore::recover_stale_pulls`。TASK-183.11.2。起動時の配線は未実装）。
//! - `sys`: unix の `geteuid(2)` の薄いラッパー（OCI-7・SEC-1）と、Linux の x86_64 / aarch64 限定の fd 起点操作 `at`。

pub mod auth;
pub mod config;
pub mod error;
mod flock_release;
pub mod image_management;
pub mod instrument;
pub mod layer;
pub mod manifest;
pub mod reference;
pub mod registry;
#[cfg(unix)]
mod sys;
mod tls;
mod whiteout;

// 先に消してから作る試験補助を排他作成へ揃えるための共有部品（自 crate の結合試験の補助を取り込む。
// REPAIR-12）。試験専用で製品・rlib に影響しない。
#[cfg(test)]
#[path = "../tests/support/test_root.rs"]
mod test_root;
// flock_release の複製間で本体の振る舞いを同じ試験ケースで照合する共有部品（REPAIR-1・OCI-5・CORE-2）。
// 試験専用で製品・rlib に影響しない。flock の OFD 単位の意味論を見るため unix に限る。
#[cfg(all(test, unix))]
#[path = "../../core/tests/support/flock_release_cases.rs"]
mod flock_release_cases;
#[cfg(all(test, unix))]
#[path = "../../core/tests/support/flock_release_with_cases.rs"]
mod flock_release_with_cases;

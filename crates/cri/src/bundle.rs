//! CRI の設定から OCI bundle を作る層（CRI-1・CRI-2・ERR-3・OCI-4・SEC-1・SEC-5・REPAIR-2・REPAIR-3・TASK-60）。
//!
//! - [`spec`]: `PodSandboxConfig` と `ContainerConfig` から `config.json` への純粋な変換と入力検証
//!   （[`build_runtime_config`]）。ファイルシステムに触れない。
//! - [`provider`]: bundle ディレクトリの作成・`config.json` の書き込み・解放を担う [`SpecBundleProvider`]
//!   （[`crate::adapter::BundleProvider`] の汎用実装）と、`rootfs/` の用意の注入点 [`RootfsSource`]。
//!
//! - [`image_rootfs`]: 本番の [`RootfsSource`] [`ImageRootfsSource`]（pull 済みイメージを bundle の `rootfs/` へ再展開し、
//!   イメージ config の Entrypoint・Cmd・Env・WorkingDir・User を [`ImageDefaults`] で返す）。
//! - [`tree_remover`]: 範囲写像で展開した subuid 所有の木を再 exec helper の削除モードで消す注入点
//!   （`SubordinateTreeRemover`・`needs_userns_removal`。SEC-5・OCI-7・CORE-6）。
//! - [`layer_extractor`]: 範囲写像の展開（pull の `unpack/` と create の `rootfs/`）を再 exec helper の展開モードで行う注入点
//!   （`SubordinateLayerExtractor`。SEC-5・OCI-1・CORE-6）。
//! - [`resolv_conf`]: `dns_config` の検証と resolv.conf の内容の生成（純粋関数）。
//!
//! **未実装・簡易実装（REPAIR-3）**: タグ・digest 参照の解決（plugin-cri は `ImageService` をサーブしていない）、
//! イメージの User の名前解決、overlay による rootfs の用意は未実装で、詳細は [`image_rootfs`] の doc。
//! start・kill・stop の本番結線は #2434。crictl の `runp`→`create`→`start` の実機確認（#442）が最後まで通るには
//! タグ解決（`container.json` がタグのため）と #2434 も要る。

pub mod image_rootfs;
pub mod layer_extractor;
pub mod provider;
pub mod resolv_conf;
pub mod spec;
pub mod tree_remover;

pub use image_rootfs::{DEFAULT_ROOTFS_DEADLINE, ImageExtractConfig, ImageRootfsSource};
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use layer_extractor::SubordinateLayerExtractor;
pub use provider::{
    BundleDir, BundleListing, RootfsSource, SpecBundleProvider, UserResolveRequest,
};
pub(crate) use spec::check_device_requests;
pub use spec::{
    AppliedUser, BundleFiles, ImageDefaults, PodNamespacePaths, ResolvedImage, RuntimeConfigJson,
    build_runtime_config, build_runtime_config_with_files,
    build_runtime_config_with_files_and_pod_namespaces,
    build_runtime_config_with_files_and_pod_netns, build_runtime_config_with_files_and_pods,
    build_runtime_config_with_pod_namespaces, build_runtime_config_with_pod_netns,
    resolve_log_path, validate_config, validate_config_with_pod_namespaces,
    validate_config_with_pods,
};
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use tree_remover::SubordinateTreeRemover;
pub use tree_remover::{RemovalTarget, needs_userns_removal};

//! OCI Runtime ライフサイクル（TASK-29・CORE-2・OCI-4）の置き場。
//!
//! bundle の `config.json` を型として読み込む `config`（TASK-29.1.1）と、
//! `mounts[].destination` の正規化・トラバーサル拒否 `mount_destination`（TASK-29.1.2）、
//! プロセス未起動の状態初期化 `create`（TASK-29.2）が実装済み。
//! `start`（TASK-29.3）も実装済みで、起動は依存注入する `ProcessLauncher` に委ねる。本番 launcher
//! `ProductionLauncher`（`launcher.rs`。Linux。#1816）は実装済みで、`confirm_no_process`（#1817）は launcher 自身が
//! 起動した範囲の確認まで実装済み（別プロセスで起動した残存の確認は未対応）。supervisor の start 経路は呼び出しスレッドでの直接 launch へ再構成済み（#1819）。restart の再 launch は supervisor が呼び出しスレッドで直接行う（#2043）。
//! 実プロセスで通す実機前提の結合試験は `tests/production_launcher.rs`（#1818。`-- --ignored`。実機での実行結果の記録は #1621）。
//! `kill`（TASK-30.1。送信は依存注入する `ProcessSignaler` に委ね、本番実装は supervisor〔TASK-157〕待ち）
//! も実装済み。`delete`（TASK-30.2・TASK-30.3）は cgroup（依存注入する `ContainerCgroupRemover`。Linux の
//! 本番実装は `cgroups::DelegatedCgroup`）と `StateStore` のレコード（状態ファイル）を削除する。OCI-7 の
//! 参照登録・解除は `create_with_image` / `delete_releasing_image_ref`（TASK-183.8.1。依存注入する
//! `ContainerImageRefs` 経由）が担い、本番のアダプタは cli の `StoreImageRefs`（#2315）で CLI から配線済み、plugin 経由の配線は未実装である
//! （REPAIR-3: 実装済みを装わない）。イメージのレイヤーを rootfs へ展開する依存注入口 `ImageRootfsUnpacker`
//! （#2342）も同様で、`create_with_image` が展開先の作成・展開・失敗時の後始末を担い、作った rootfs は状態に記録して delete が状態削除の後に消す（#2378）。本番の展開器は cli の `image_unpack`（`create --unpack`。#2377）にあり、CRI・plugin 経由の配線は未実装である（#2791）。モジュールは
//! `cfg(target_os)` を付けず 3 OS でビルドされる（CLI-1）。
//! create / start / kill / delete は依存注入された `OpRecorder` へ固定の操作名（`create`・`start`・`kill`・
//! `delete`）で成功 / 失敗と所要時間を記録する（REPAIR-4・TASK-84.4。delete は TASK-30.2 で同じ
//! `record_op` パターンにより計装）。
//! 失敗を表すエラー型 `OciRuntimeError` と終了コード対応表 `exit_code_for`（ERR-2・TASK-96.1）は定義済み。
//! create / start / kill / delete の失敗は `OciRuntimeError` で返し、標準エラー向け 1 行 JSON は `write_json_line` で
//! 出せる（TASK-96.2・TASK-96.3）。実 stderr への書き出しとプロセス終了は CLI 側（TASK-79・TASK-95）の
//! 責務で未結線である（REPAIR-3）。
//! launcher が fork 前に cgroup 要件を検査する関数 `require_cgroup_join`（#1814・CORE-3）も置く。
//! `mounts[]` の bind mount の指定を検証済みの型へ変換する `bind_mounts`（#1911）は型と検証で、適用の段は `exec` に実装済み
//! （#1912〜#1914）、`start` と本番 launcher へも結線済み（#1915。検証済みの集合は `LaunchSpec::bind_mounts` で渡る）。
//! bind 以外の種類の `mounts[]` は未対応で `start` が拒否する（REPAIR-3）。
//! 例外は start の rootfs 固定（`RootfsDir::pin`。`exec::open_dir_beneath` を使う。検証後の差し替えの違反は
//! `RootfsPinError` で運び、exec の経路が監査ログの層 `mount` へ記録する。start の経路は `build_spec` が launcher の拒否の記録先へ記録する。#2623・#1702）と
//! `ContainerChildProcess` で、`launch.rs` 内に `cfg(target_os = "linux")` で局所化している。Linux 以外の
//! start は rootfs を固定できないため、起動前に `Unimplemented` で拒否する（fail-closed）。

mod bind_mounts;
mod cgroup_requirement;
mod config;
mod create;
mod delete;
mod error;
mod image_refs;
mod image_rootfs;
mod implicit_mounts;
mod kill;
mod launch;
mod launch_options;
mod launcher;
mod mount_destination;
pub(crate) mod mountinfo_identity;
mod namespace_join;
#[cfg(target_os = "linux")]
mod netns_attach;
mod network_mode;
#[cfg(target_os = "linux")]
pub(crate) mod pod_holder;
mod resources;
mod start;
mod sysfs_mount;
mod working_dir;

/// `RootfulHostRoot`（uid 0）の恒久拒否の固定文言（#2241 の決定 D1 A・D2 A・SEC-5・#4709）。code は
/// `PermissionDenied`。launcher・保持役・supervisor の `privilege_for_status`・共有クライアントの `privilege_gate` が
/// 同じ文言を返すよう、この定義だけを使う（値を含めない）。
pub const ROOTFUL_REFUSED_MESSAGE: &str =
    "the rootful privilege model is permanently refused by policy (SEC-5)";

/// ライフサイクル操作（create・start・kill・delete と派生の `create_with_image`・`delete_releasing_image_ref` 等）が、
/// 注入された `OpRecorder` へ書く固定の操作名の全部（REPAIR-4・CRI-6）。
/// 記録箇所の定数から組むため二重管理にならない。記録器の名前の上限 `observability::MAX_TRACKED_OPS` の余裕を
/// 数える利用者（plugin-cri の試験）のために公開する。delete は Linux で cgroup の掃除の名前
/// （`cgroups::EXEC_CGROUP_SWEEP_OP_NAMES`）も書くが、Linux 限定のため別の一覧に分ける。
/// 名前を足すときは記録箇所の定数を作ってここへ足す。
pub const LIFECYCLE_OP_NAMES: &[&str] = &[
    create::CREATE_OP_NAME,
    start::START_OP_NAME,
    kill::KILL_OP_NAME,
    delete::DELETE_OP_NAME,
    create::IMAGE_REF_REGISTER_OP_NAME,
    create::IMAGE_REF_ROLLBACK_OP_NAME,
    create::IMAGE_REF_BIND_OP_NAME,
    create::IMAGE_ROOTFS_UNPACK_OP_NAME,
    create::IMAGE_ROOTFS_CLEANUP_OP_NAME,
    delete::IMAGE_ROOTFS_REMOVE_OP_NAME,
    delete::IMAGE_REF_RELEASE_OP_NAME,
    delete::IMAGE_REF_LOOKUP_OP_NAME,
    image_rootfs::IMAGE_ROOTFS_ORPHAN_REAP_OP_NAME,
    image_rootfs::REAP_KEPT_UNVERIFIED_OP_NAME,
    image_rootfs::REAP_FAILED_OP_NAME,
    image_rootfs::REAP_TRUNCATED_OP_NAME,
    image_rootfs::REAP_SCAN_FAILED_OP_NAME,
    image_rootfs::IMAGE_ROOTFS_REAP_OP_NAME,
];

#[cfg(target_os = "linux")]
pub(crate) use bind_mounts::ProtectedFsRoot;
pub use bind_mounts::{
    BindMountError, BindMountErrorKind, BindMountSet, BindMountSpec, BindPropagation,
    DevBindSourceKind, audit_bind_mount_error, dev_bind_allowlist_kind,
    is_reserved_bind_destination,
};
pub use cgroup_requirement::{
    CgroupJoinMeans, CgroupRequirement, launch_after_cgroup_check, require_cgroup_join,
};
pub use config::{
    CONFIG_MAX_ADDITIONAL_GIDS, CONFIG_MAX_ARGS, CONFIG_MAX_BYTES, CONFIG_MAX_ENV,
    CONFIG_MAX_HOSTNAME_BYTES, CONFIG_MAX_ID_MAPPINGS, CONFIG_MAX_MASKED_PATHS,
    CONFIG_MAX_MOUNT_OPTIONS, CONFIG_MAX_MOUNTS, CONFIG_MAX_NAMESPACES,
    CONFIG_MAX_OCI_VERSION_BYTES, CONFIG_MAX_PATH_BYTES, CONFIG_MAX_READONLY_PATHS,
    CONFIG_MAX_STRING_BYTES, CONFIG_MAX_THROTTLE_DEVICES, NamespaceKind, OciConfig, OciConfigError,
    OciConfigErrorKind, OciIdMapping, OciMount, OciNamespace, OciProcess, OciRoot, OciUser,
    OciVersion, UnappliedField, load_config, parse_config_bytes,
};
pub use create::{
    create, create_audited, create_with_image, create_with_image_audited, load_resource_limits,
    load_resource_limits_audited,
};
pub use delete::{
    CgroupRemoval, ContainerCgroupRemover, DeleteOptions, delete, delete_releasing_image_ref,
    delete_releasing_image_ref_with_options, delete_with_options,
};
pub use error::{
    LifecycleOp, OCI_ERROR_MESSAGE_MAX_BYTES, OCI_EXIT_ALREADY_EXISTS,
    OCI_EXIT_FAILED_PRECONDITION, OCI_EXIT_INTERNAL, OCI_EXIT_INVALID_ARGUMENT, OCI_EXIT_NOT_FOUND,
    OCI_EXIT_PERMISSION_DENIED, OCI_EXIT_TIMEOUT, OCI_EXIT_UNAVAILABLE, OCI_EXIT_UNIMPLEMENTED,
    OciRuntimeError, exit_code_for,
};
pub use image_refs::{
    ContainerImage, ContainerImageRefs, ImageManifestDigest, ImageRefGeneration,
    ImageRefRegistration, ImageRefRelease,
};
pub use image_rootfs::{
    ImageRootfsPrivilege, ImageRootfsUnpacked, ImageRootfsUnpacker, ReapOptions,
    StagingReclamation, UnverifiedReason, reap_stale_unpacks, reap_stale_unpacks_with,
};
pub use implicit_mounts::ImplicitSupply;
#[cfg(target_os = "linux")]
pub(crate) use implicit_mounts::ImplicitTarget;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use implicit_mounts::check_implicit_mounts;
pub use kill::{KillTimeout, ProcessSignaler, kill};
#[cfg(target_os = "linux")]
pub use launch::ContainerChildProcess;
#[cfg(target_os = "linux")]
pub use launch::ContainerStdin;
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use launch::pin_bundle_rootfs_with_swap_for_test;
pub use launch::{
    ContainerOutput, LaunchMode, LaunchSpec, LaunchedProcess, NoProcessEvidence, ProcessExit,
    ProcessLauncher, RecordedCgroupOutcome, RootfsDir, RootfsPinError, START_TIMEOUT_MAX,
    StartTimeouts, pin_bundle_rootfs, pin_bundle_rootfs_audited,
};
pub use launch_options::{LaunchIpcMode, LaunchOptions, LaunchStdinMode};
pub use launcher::{ProductionLauncher, ProductionLauncherBuilder};
#[cfg(target_os = "linux")]
pub use launcher::{SubordinateIdMaps, SubordinateIdSource};
pub use mount_destination::{MountDestination, audit_mount_config_error};
pub use namespace_join::{
    NamespaceJoin, NetnsJoinTarget, PinnedNetnsJoin, PinnedPidTarget, PinnedPodShm, PodShmSource,
};
#[cfg(target_os = "linux")]
pub use netns_attach::{AttachableNamespaces, NetnsAttachHook};
pub use network_mode::{EffectiveNetwork, LaunchNetworkMode};
#[cfg(target_os = "linux")]
pub use pod_holder::{
    NamespaceIdentity, PodHolderNamespaces, PodHolderWake, PodInit, PodRoot, PodRootAttrs, PodShm,
    create_pod_root, establish_pod_namespaces, mount_pod_shm, root_entry_count, spawn_pod_init,
};
pub use resources::{ByteLimit, CgroupsPath, IoThrottle, LinuxResourceLimits};
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use start::claim_start_with_pin_swap_for_test;
pub use start::{
    ClaimedStart, LAUNCHER_REPLY_GRACE, RecoveredStart, StartedContainer, claim_start,
    launch_claimed, recover_interrupted_start, recover_interrupted_start_reported, start,
    take_unreaped_processes,
};
#[cfg(target_os = "linux")]
pub(crate) use sysfs_mount::OciMountKind;
pub use sysfs_mount::{
    SysfsMountError, SysfsMountErrorKind, SysfsMountSpec, audit_sysfs_mount_error,
};
pub use working_dir::ContainerWorkingDir;

#[cfg(test)]
mod lifecycle_op_names_tests {
    use super::LIFECYCLE_OP_NAMES;
    use crate::observability::OpName;

    /// REPAIR-4・CRI-6（#4409）: 公開一覧は具体値で固定し、名前を足すと本試験の更新が要る。
    #[test]
    fn repair4_4409_lifecycle_op_names_are_exactly_the_recorded_names() {
        assert_eq!(
            LIFECYCLE_OP_NAMES,
            &[
                "create",
                "start",
                "kill",
                "delete",
                "image_ref_register",
                "image_ref_rollback",
                "image_ref_bind",
                "image_rootfs_unpack",
                "image_rootfs_cleanup",
                "image_rootfs_remove",
                "image_ref_release",
                "image_ref_lookup",
                "image_rootfs_orphan_reap",
                "image_rootfs_reap_kept_unverified",
                "image_rootfs_reap_failed",
                "image_rootfs_reap_truncated",
                "image_rootfs_reap_scan_failed",
                "image_rootfs_reap",
            ]
        );
        let unique: std::collections::BTreeSet<_> = LIFECYCLE_OP_NAMES.iter().collect();
        assert_eq!(unique.len(), 18);
        for n in LIFECYCLE_OP_NAMES {
            assert!(OpName::new(*n).is_ok(), "{n}");
        }
    }
}

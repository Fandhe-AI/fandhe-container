//! 実行層の最小実行フロー（CORE-1・TASK-27・MS-2）を担うモジュール。
//!
//! namespace 分離（[`isolate`]・[`mount_proc`]。TASK-27.2）、`pivot_root` による rootfs 切替（[`prepare_rootfs`]・[`pivot_root`]。
//! TASK-27.3）、基本デバイスノード作成（[`create_default_devices`]。TASK-27.6）、fork / exec による
//! 子プロセス起動（`spawn_container`・[`exec_entrypoint`]。TASK-27.4.1）、順序固定のステージ列の枠（[`StagePipeline`]。
//! TASK-27.4.2。`exec/stages.rs`）まで実装済み。`PR_SET_NO_NEW_PRIVS`（TASK-27.4.3。`exec/no_new_privs.rs`）・capability
//! 削減（TASK-37.2）・seccomp（TASK-38.3）は組み込みの固定ステージで、cgroup 参加は `cgroups::CgroupJoin`（TASK-32.4）が
//! `StageHook` として実装済み（登録は呼び出し側）。exec 経路（SUP-6）の制限の再適用は [`prepare_exec_restrictions`] /
//! [`reapply_restrictions`]（TASK-163.3・TASK-163.4。`exec/reapply.rs`。`setns` の後に使えるよう status fd と rootfs の固定を事前に
//! 保持する二段階 API。参加後の対象束縛と `/` を照合してから、rlimit・capability 削減・`NO_NEW_PRIVS`・Landlock・seccomp を
//! launch と同じ順で適用する）。稼働中コンテナでのコマンド実行は、再適用の完了の証跡 [`ExecReady`] だけを受け
//! 取る [`spawn_exec_command`]（`exec/exec_command.rs`。fork → `close_range` → `execveat`。TASK-163.4）が担う。本番 launcher からの
//! 結線は実装済み（`oci_runtime::ProductionLauncher`）。
//!
//! # 目指すフロー（Linux 専用）
//!
//! 1. namespace 分離（PID / mount / UTS / IPC / user。TASK-27.2。**実装済み**）
//! 2. `pivot_root` による rootfs 切替と旧 root の後始末（TASK-27.3。**実装済み**。[`prepare_rootfs`]〔自己 bind と rootfs
//!    配下への `/proc` マウント〕→ [`pivot_root`]）
//! 3. rootfs の `dev` への専用 tmpfs・基本デバイスノード 6 種・default symlink 4 本・`/dev/pts` の独立した devpts・`/dev/ptmx` の
//!    作成（TASK-27.6。**実装済み**。[`create_default_devices`] を [`prepare_rootfs`] の後・[`pivot_root`] の前に呼ぶ。rootful は
//!    `mknod`、rootless はホストの `/dev/<名前>` の bind で供給する）。続けて、読み取り専用にするパスの
//!    固定集合（`/proc` 配下の 5 件と `/sys`。SEC-2）を、`setup` の有無によらず [`pivot_root`] の前に常に適用する
//!    （`process::run_pre_pivot` の `readonly_paths` 段。定義は [`crate::path_masks`]、適用は `exec::path_masks`。
//!    `/sys` 配下の個別項目は未実装）。その直後に、覆うパスの固定集合（`/proc` 配下の 10 件。SEC-2）を
//!    `masked_paths` 段が適用する（適用は `exec::masked_paths`。検証済みの `/dev/null` が要るため `setup` 指定時のみで、`setup` なしの
//!    最小構成は適用しない）。検証済みの bind mount（`config.json` の `mounts[]` の bind。CORE-1・SEC-1・TASK-29 追補）は
//!    [`mount_binds`]（`exec/bind_mounts.rs`。`inject_files` の後・`readonly_paths` の前）が、マウント元の固定・属性・
//!    付け替え・事後検証を fd 起点で行う
//! 4. 順序固定のステージ列: cgroup 参加 → capability 削減 → `PR_SET_NO_NEW_PRIVS` → Landlock → seccomp（[`StagePipeline`] が
//!    [`StageKind::ORDER`] の固定順でフックを呼ぶ。`NO_NEW_PRIVS`・capability の絞り込み `apply_default_capabilities`（crate
//!    内限定。SEC-1・TASK-37.1）・seccomp の適用 `apply_default_seccomp`（crate 内限定。CORE-5・TASK-38.2）は差し替え不可の組み
//!    込み段で、seccomp は exec 直前に適用する。Landlock は `StagePipeline::with_landlock`（TASK-39.4）、cgroup 参加は
//!    `cgroups::CgroupJoin` を呼び出し側が登録する。rootless: TASK-40）。制限適用の証跡は型付きトークン
//!    `LaunchReady`（`run_then` だけが作る）で、Landlock を含む全段の成功時にだけ exec へ進む（Landlock 無しの
//!    パイプラインは拒否される）。`NO_NEW_PRIVS` を Landlock / seccomp より前に固定する順序は fail-closed の前提で、
//!    後続実装はこの順序を崩さない
//! 5. `fork` / `exec`（TASK-27.4.1。**最小構成のみ実装済み**。`spawn_container` が分離済みの親から子を fork し、子が
//!    `establish` → [`prepare_rootfs`] → [`pivot_root`] → [`exec_entrypoint`] を行う。上の第 3・4
//!    段〔デバイスノード・ステージ列・`NO_NEW_PRIVS`〕のうち Landlock を載せない**この最小構成（`spawn_container`）は
//!    `LaunchReady` が作られず exec を許可せず、ステージ列を通さない [`exec_entrypoint`] は rootful・rootless を問わず常に
//!    `PermissionDenied` で exec を拒否する**（SEC-1・CORE-5。fail-closed）。親子間の同期・構造化エラーパイプも未実装で、
//!    子の失敗は終了コードと stderr で伝える〔TASK-29/30 で扱う〕）
//!
//! # 前提・契約
//!
//! - 本モジュールは `#[cfg(target_os = "linux")]` でモジュールごとビルド対象から外れる。macOS / Windows ではコンテナは
//!   ゲスト VM（Linux）内で実行されるため、ホスト側から直接呼ぶ経路は存在しない（非 Linux ビルドの確認は TASK-27.5）
//! - syscall を呼ぶ `unsafe` は `crate::sys` に閉じ込め、本ファイルには置かない
//! - 製品コードの呼び出し元は本番 launcher（`ProductionLauncher`。`spawn_container_via_intermediate`）で、fork 段の最小入口
//!   `spawn_container` は結合試験だけが呼び、専用の `/dev` を載せない
//! - 常駐デーモンを前提にしない（CORE-1・D-19）
//! - 分離違反の試行を拒否したエラーは `ExecError::violation` に構造化された違反記録（[`IsolationViolation`]:
//!   種別・理由コード・ビヘイビア ID・対象）を持つ。**記録の経路のみ**で、マウント層の監査レコード化は
//!   [`audit_mount_violation`]（TASK-41.4）、exec の対象の拒否の監査レコード化（層 `exec_target`）は
//!   [`audit_exec_violation`]・[`record_exec_target_rejection`]、エントリポイント検証の拒否（層 `entrypoint`）は
//!   [`audit_entrypoint_violation`]・[`record_entrypoint_rejection`]、supervisor の exec の worker の経路の拒否（層 `exec_target`、または
//!   種別 `rootfs_pivot` の `rootfs_is_host_root` を層 `mount` のパスなし）は [`record_exec_worker_rejection_at`] が担う（段つき）。
//!   ファイルへの保存は `audit_log::AuditFileWriter`（本番 sink は `FileAuditSink`。CLI の create / start / exec が
//!   配線する。REPAIR-3）。システムエラーには付かない
//!
//! # namespace 分離の契約（[`isolate`]・[`isolate_rootful_host_root`]）
//!
//! - 分離は検証済みの計画を型で受け取る。既定は [`plan`] → [`isolate`]（user namespace 必須・非 root 起動。SEC-5）。
//!   ホスト root のまま動く rootful 分離は [`plan_rootful_host_root`] → [`isolate_rootful_host_root`] という別経路で（本番経路は
//!   呼ばない。結合試験・計測用）、計画の型（[`IsolationPlan`] / [`RootfulHostRootPlan`]）が異なるため既定経路が rootful
//!   へ暗黙に落ちることはない
//! - シングルスレッドのプロセスから呼ぶこと（マルチスレッドからの `CLONE_NEWUSER` は `EINVAL` になり、
//!   `FailedPrecondition` で返す）
//! - `unshare(CLONE_NEWPID)` は呼び出し元自身を移動させず、**次に生成する子が PID 1** になる。その PID 1 側で
//!   [`MountIsolation::establish`]（PID 1・入れ子の PID namespace の実行時検証と、PID 1 自身による新しい mount namespace の作成）
//!   を通し、[`mount_proc`] を呼んで初めて `/proc` からホストのプロセスが見えなくなる。証跡は呼び出し側の申告に
//!   依存しない（fail-closed）
//! - 途中で失敗しても namespace を元へ戻す手段はない。呼び出し元はそのプロセスを破棄する（長寿命の
//!   ホストプロセスで呼ばない）。`pivot_root` 段（[`prepare_rootfs`]・[`pivot_root`]）も同じ
//! - rootfs の切替は `establish` → [`prepare_rootfs`] → [`pivot_root`] の順で、`/proc` は
//!   **pivot 前に rootfs 配下へマウントする**（[`PreparedRootfs`] がその証。詳細は `rootfs` の doc）
//! - 既定経路（[`isolate`]）の user namespace は自 euid / egid を コンテナ内 0 へ写す単一 ID 写像のみ。euid 0 での自 ID
//!   写像はコンテナ root がホスト root に写るため拒否する（SEC-5）
//! - subuid 範囲の写像は別経路 [`plan_rootless_subordinate`] → [`isolate_rootless_subordinate`]（TASK-40.2・CORE-6。**実装済み**）が
//!   担う。呼び出したプロセス自身を分離する契約は [`isolate`] と同じで、写像だけを fork した mapper（外側の user
//!   namespace に残る）が [`crate::rootless`] で書く。rootless 経路で root 権限を要する操作をどう回避・代替するかの
//!   対応表は [`crate::rootless`] のモジュール doc を参照。`mknod` によるデバイスノード作成は代替せず、
//!   [`create_default_devices`] がホストの `/dev/<名前>` を fd 起点で bind して供給する

use std::ffi::{CString, OsStr};
use std::fmt;
use std::io::Write as _;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path};
use std::time::Duration;

use crate::rootless::{
    self, IdMapReport, IdMapSet, IdMapWriter, MapperReply, RootlessError, WriterKind,
};
use crate::sys::{self, NsFlag, SysError};
use crate::traits::types::ErrorCode;

mod bind_mounts;
mod capabilities;
mod cgroup_join;
mod container_env;
mod device_probe;
mod devices;
mod diagnostic;
mod entrypoint_mode;
mod etc_mounts;
mod exec_command;
mod init_reaper;
mod init_report;
mod inject;
mod interpreter;
mod landlock;
mod launch_intermediate;
mod launch_status;
mod masked_paths;
mod netns_sync;
mod no_new_privs;
mod overlay_layers;
mod overlay_rootfs;
mod path_lookup;
mod path_masks;
mod pod_shm;
mod process;
mod pty;
mod reapply;
mod rlimits;
mod rootfs;
mod sealed_copy;
mod seccomp;
mod seccomp_listener;
mod setns;
mod stages;
mod subreaper;
mod sysctls;
mod sysfs;
mod tmpfs;
mod violation;
#[cfg(test)]
mod violation_scan;

/// 結合試験 `tests/cdi_device_node_request.rs` 専用の再公開（CORE-6・SEC-5。通常の利用者は呼ばない。詳細は定義側）。
/// `exec-test-support` feature を付けたビルドにだけ存在する。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use crate::sys::cdi_device_node::{CdiDeviceNodeError, check_cdi_device_node_for_test};
/// [`create_default_devices_with_cdi`] の入力（rootless の CDI `deviceNodes`。GPU-2・CORE-6）。
pub use crate::sys::cdi_device_node::{CdiDeviceNodeSpec, CdiNodeKind};
/// 結合試験専用の再公開（TASK-29 追補。通常の利用者は呼ばない。詳細は定義側）。
/// `exec-test-support` feature を付けたビルドにだけ存在する。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use bind_mounts::mount_binds_with_attach_hook;
pub use bind_mounts::{BindMountOutcome, BindMountReport, BindSourceType, mount_binds};
pub(crate) use capabilities::NormalizedGroups;
pub use capabilities::{CapabilityReport, ProcessIds, SupplementaryGroups};
/// 結合試験 `tests/exec_child_setup.rs`・supervisor の `tests/exec_setns_join.rs` 専用の再公開
/// （SUP-6・TASK-163 追補。通常の利用者は呼ばない。詳細は定義側）。
#[cfg(all(feature = "exec-test-support", not(test)))]
#[doc(hidden)]
pub use capabilities::{
    apply_join_credentials_for_test, apply_join_user_for_test, clear_supplementary_groups_for_test,
};
pub use cgroup_join::{
    ExecCgroupJoin, ExecCgroupJoinReport, ExecCgroupName, ExecCgroupPresence, ExecCgroupRemoval,
    ExecCgroupSweep, ExecChildCgroup, exec_child_cgroup_presence, join_cgroup, prepare_cgroup_join,
    remove_exec_child_cgroup, sweep_stale_exec_child_cgroups,
};
#[cfg(feature = "exec-test-support")]
pub use cgroup_join::{
    exec_child_cgroup_presence_in, remove_exec_child_cgroup_in, sweep_stale_exec_child_cgroups_in,
};
pub use container_env::{ContainerEnv, ExecCommand};
/// 結合試験 `tests/device_cgroup_layers.rs` 専用の再公開（SEC-1・TASK-32 追補。通常の利用者は呼ばない。
/// 詳細は定義側）。`exec-test-support` feature を付けたビルドにだけ存在する。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use device_probe::{PtySlaveProbe, make_char_device_for_test, open_pty_slave_for_test};
/// 結合試験 `tests/cdi_device_node_request.rs` 専用の再公開（GPU-2・SEC-1。通常の利用者は呼ばない。詳細は定義側）。
/// `exec-test-support` feature を付けたビルドにだけ存在する。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use devices::check_cdi_device_node_requests_for_test;
pub use devices::{
    CdiDeviceNodeOutcome, DeviceLinkOutcome, DeviceLinkStatus, DeviceNodeOutcome, DeviceNodeStatus,
    DeviceReport, DevptsDirStatus, DevptsGidSource, DevptsOutcome, create_default_devices,
    create_default_devices_with_cdi,
};
pub(crate) use devices::{MAX_CDI_NODES, ROOTFUL_CDI_MESSAGE, devpts_gid, validate_cdi_specs};
/// 待たない診断ログ出力の再公開（止まった stderr で呼び出し側を止めない）。
pub use diagnostic::{
    DiagnosticDelivery, DiagnosticDropReason, MAX_DIAGNOSTIC_LINE, emit_diagnostic_line,
    emit_diagnostic_line_to,
};
/// 封印した複製の上限（結合試験が上限超過を再現するための再公開。TASK-163 追補）。
pub use entrypoint_mode::{EntrypointExecMode, IntegrityLsm, PathBoundLsm, SealedCopyUnavailable};
pub use etc_mounts::{EtcFileMounts, EtcFileOutcome, EtcFilesReport, mount_etc_files};
pub use exec_command::{
    ExecChild, ExecWorkerProof, PidfdSignalDelivery, send_signal_via_pidfd, spawn_exec_command,
    spawn_exec_command_with_stdio, spawn_exec_worker, spawn_exec_worker_with_listener,
    spawn_exec_worker_with_listener_and_pty,
};
/// 結合試験 `tests/init_reaper.rs` 専用の再公開（SUP-8・TASK-165.2。通常の利用者は呼ばない。詳細は定義側）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use init_reaper::{reap_as_init_for_test, run_as_init_for_test};
pub(crate) use init_report::log_host_report;
#[cfg(test)]
pub(crate) use init_report::report_channel;
/// 結合試験 `tests/init_report.rs` 専用の再公開（SUP-8・TASK-165.2。通常の利用者は呼ばない。詳細は定義側）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use init_report::{
    init_report_channel_for_test, read_init_report_for_test, write_init_report_for_test,
};
pub use inject::{InjectReport, InjectedDirectoryOutcome, InjectedFileOutcome, inject_files};
pub use landlock::launch_isolation_from_bundle;
/// 結合試験 `tests/landlock.rs` 専用の再公開（CORE-5・TASK-39.5。通常の利用者は呼ばない。詳細は定義側）。
#[doc(hidden)]
pub use landlock::{
    LANDLOCK_PROBE_CONTENT_MISMATCH, LandlockAccessKind, LandlockAccessObservation,
    LandlockAccessProbe, observe_landlock_path_access,
};
/// 本番 launcher（`oci_runtime::ProductionLauncher`）だけが使う crate 内の再公開。
pub(crate) use landlock::{landlock_ruleset_from_config_with_dev, launch_isolation_from_ruleset};
#[cfg(test)]
pub(crate) use landlock::{ruleset_from_detection, ruleset_from_detection_with_dev};
pub(crate) use launch_intermediate::{
    IntermediatePlan, IntermediateSpec, LaunchTag, Rescan, rescan_unreported_init,
    spawn_container_via_intermediate,
};
/// 結合試験 `tests/production_launcher.rs`（#6022）と `tests/rootfs_overlay_mount.rs`（OCI-2・SEC-1・#5467）専用の
/// 再公開（通常の利用者は呼ばない）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use launch_intermediate::{fork_into_cgroup_for_test, receive_overlay_root_for_test};
pub(crate) use launch_status::LaunchAudit;
/// 結合試験 `tests/launch_userns_audit.rs` 専用の再公開（SEC-4。entrypoint 系の違反の往復。通常の利用者は呼ばない）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use launch_status::relay_entrypoint_violation_for_test;
/// 結合試験 `tests/launch_userns_audit.rs` 専用の再公開（SEC-4。`R` の後の `execveat` の失敗の往復。
/// 通常の利用者は呼ばない）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use launch_status::relay_exec_returned_for_test;
/// 結合試験 `tests/launch_landlock_audit.rs` 専用の再公開（SEC-1・SEC-4・CORE-5。通常の利用者は呼ばない）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use launch_status::relay_landlock_failure_for_test;
/// 結合試験 `tests/launch_userns_audit.rs` 専用の再公開（SEC-4・SEC-5・REPAIR-10。通常の利用者は呼ばない）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use launch_status::relay_mount_binds_failure_for_test;
/// 結合試験 `tests/rootfs_overlay_audit.rs` 専用の再公開（SEC-4・OCI-2・#5395。通常の利用者は呼ばない）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use launch_status::relay_rootfs_overlay_rejections_for_test;
/// netns の素性の照合（NET-6・SEC-1）。launcher と `launch_intermediate` が使う crate 内の再公開。
pub(crate) use netns_sync::{NetnsExpectation, NetnsHandover, NetnsIdentity, NetnsSyncRequest};
pub(crate) use overlay_rootfs::OverlayLayerPaths;
pub(crate) use pod_shm::PodShmSetup;
/// 試験専用の再公開（`oci_runtime::namespace_join` の実機前提試験が本番の複製の関数を直接呼ぶ）。
#[cfg(test)]
pub(crate) use pod_shm::clone_from_holder;
/// 結合試験 `tests/init_reaper.rs` 専用の再公開（REPAIR-5・SUP-8。通常の利用者は呼ばない。詳細は定義側）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use process::fork_init_exec_for_test;
/// 結合試験 `tests/fork_exec_isolation.rs` 専用の再公開（CORE-5・SEC-1・REPAIR-12。通常の利用者は呼ばない。詳細は定義側）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use process::spawn_container_with_stages_and_devices;
/// 結合試験 `tests/legacy_tiocsti_launch.rs` 専用の再公開（CORE-5・SEC-1・REPAIR-12。通常の利用者は呼ばない）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use process::spawn_container_with_stages_reporting_for_test;
pub use process::{
    ChildExit, ChildStdio, ContainerChild, ENTRYPOINT_MAX_ARGS, ENTRYPOINT_MAX_ENV,
    ENTRYPOINT_MAX_STRING_BYTES, ENTRYPOINT_MAX_TOTAL_BYTES, EXIT_EXEC_NOT_EXECUTABLE,
    EXIT_EXEC_NOT_FOUND, EXIT_SETUP_FAILED, Entrypoint, ExecChildStep, ExecExit,
    LaunchPidfdUnavailable, SignalDelivery, exec_entrypoint,
};
pub(crate) use process::{
    ConfigPaths, PrePivotSetup, PreparedLaunchFailure, RootfsOverlaySetup, wait_exit_until,
};
/// 結合試験 `tests/exec_child_setup.rs` 専用の再公開（SUP-6・TASK-163 追補。通常の利用者は呼ばない。詳細は定義側）。
#[cfg(all(feature = "exec-test-support", not(test)))]
#[doc(hidden)]
pub use process::{
    EXEC_FD_HEAD_BYTES, ExecChildSetupObservation, ExecChildSetupReport, ExecFdReport,
    observe_exec_child_setup, observe_exec_child_setup_pinned, observe_exec_child_setup_with,
    observe_exec_child_setup_with_fsize, observe_exec_child_setup_with_stdio,
};
pub use process::{LegacyTiocstiReport, report_legacy_tiocsti_to};
/// 結合試験 `tests/exec_child_setup.rs`・`tests/fork_exec_isolation.rs` 専用の再公開（SEC-1・CORE-1・TASK-27.4.1。
/// 通常の利用者は呼ばない。詳細は定義側）。
#[cfg(all(feature = "exec-test-support", not(test)))]
#[doc(hidden)]
pub use process::{StandardFd, close_standard_fds_for_test};
/// supervisor の `SETUP_VIOLATIONS` との突き合わせ試験専用の再公開（SEC-4・SUP-6。通常の利用者は呼ばない）。
#[doc(hidden)]
pub use process::{exec_child_steps, exec_child_violation_reasons};
/// 最小入口の再公開（結合試験専用。製品コードの呼び出し元は無く、本番の起動は launcher の `spawn_container_via_intermediate`。
/// release ビルドでは `exec-test-support` を有効にできないため製品バイナリからは呼べない。REPAIR-3・CORE-2）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use process::{spawn_container, spawn_container_with_stages};
/// 結合試験 `tests/escape_suite.rs` 専用の再公開（SEC-2・TASK-42.1。通常の利用者は呼ばない。詳細は定義側）。
#[cfg(feature = "escape-probe")]
#[doc(hidden)]
pub use process::{
    spawn_container_probe, spawn_container_probe_with_config_paths,
    spawn_container_probe_with_devices, spawn_container_probe_with_rootfs_overlay,
    spawn_container_probe_with_seccomp_listener, spawn_container_probe_with_sysfs,
    spawn_container_probe_with_tmpfs_and_config_paths,
};
/// 結合試験専用（ホストの `/dev/ptmx` から割り当てる。コンテナの devpts ではない）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use pty::open_host_pty_for_test;
/// exec の pty の型（SUP-6・SEC-1・CRI-6）。契約はモジュール doc。
pub use pty::{ExecPtyReceiver, ExecPtySender, PtyMaster, PtyReceipt, PtySlave, WindowSize};
/// 結合試験 `tests/exec_setns_join.rs` 専用の再公開（SEC-5・CORE-6。通常の利用者は呼ばない。詳細は定義側）。
#[cfg(all(feature = "exec-test-support", not(test)))]
#[doc(hidden)]
pub use reapply::exec_user_check_for_test;
/// supervisor の結合試験 `tests/exec_audit.rs` 専用の再公開（SEC-4・SEC-1 の事後監査。通常の利用者は
/// 呼ばない。詳細は定義側）。`exec-test-support` feature を付けたビルドにだけ存在する。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use reapply::reject_own_root_for_test;
/// 結合試験 `tests/exec_setns_join.rs` 専用の再公開（SEC-1。通常の利用者は呼ばない。詳細は定義側）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use reapply::verify_joined_root_for_test;
pub use reapply::{
    ExecReady, ExecRestrictionReport, ExecRestrictions, UnappliedExecRestriction,
    prepare_exec_restrictions, reapply_restrictions,
};
/// 結合試験 `tests/exec_restrictions_reapply.rs` 専用の再公開（SUP-6・TASK-163.3。通常の利用者は呼ばない。詳細は定義側）。
/// `exec-test-support` feature を付けたビルドにだけ存在する（TASK-163 追補）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use reapply::{
    ExecReapplyObservation, ObservedMountRecording, observe_exec_restriction_reapply,
    observe_exec_restriction_reapply_recorded,
};
pub use rlimits::launch_rlimits_from_self;
pub use rootfs::{PivotReport, PreparedRootfs, pivot_root, prepare_rootfs};
pub use sealed_copy::MAX_SEALED_COPY_BYTES;
pub use seccomp::SeccompReport;
/// 結合試験 `tests/escape_suite.rs` の ESC-03 と supervisor の `supervisor_bin_real` のシナリオ E 専用の再公開
/// （SEC-2・SEC-4・TASK-42.2。通常の利用者は呼ばない。詳細は定義側）。
#[cfg(any(feature = "escape-probe", feature = "exec-test-support"))]
#[doc(hidden)]
pub use seccomp::escape_probe_mount;
/// 結合試験 `tests/escape_suite.rs` 専用の再公開（SEC-2・TASK-42.3。通常の利用者は呼ばない。詳細は定義側）。
#[cfg(feature = "escape-probe")]
#[doc(hidden)]
pub use seccomp::{EscapeSyscallProbe, probe_escape_syscall};
/// 結合試験 `tests/seccomp_enforcement.rs` 専用の再公開（通常の利用者は呼ばない。詳細は定義側）。`unsafe` を `sys` の外へ出さないための観測専用の入口。
#[doc(hidden)]
pub use seccomp::{
    KilledSyscall, SeccompEnforcementObservation, observe_default_seccomp_enforcement,
    observe_default_seccomp_kill,
};
#[doc(hidden)]
pub use seccomp::{ProbeOutcome, SeccompProbeRecord};
/// 結合試験 `tests/seccomp.rs`・`tests/production_launcher.rs` 専用の再公開（CORE-5・ESC-06。通常の利用者は呼ばない。
/// 詳細は定義側）。
#[cfg(feature = "escape-probe")]
#[doc(hidden)]
pub use seccomp::{probe_denied_syscalls_for_test, probe_kcmp_self_for_test};
pub use seccomp_listener::{
    DenyOutcome, ExecListenerReceiver, ExecListenerSender, ListenerReadiness, ListenerReceipt,
    NotificationId, SeccompListener, SeccompNotification,
};
#[cfg(feature = "exec-test-support")]
pub use seccomp_listener::{UserNotifProbe, kcmp_self_errno_for_test, user_notif_probe_for_test};
#[cfg(feature = "exec-test-support")]
pub use seccomp_listener::{
    apply_exec_seccomp_listener_for_test, hand_over_non_listener_for_test, open_socket_ids_for_test,
};
pub(crate) use sysctls::SysctlPlan;
/// 試験用プローブが `SIGTERM` で終わるときの終了コード（[`exit_on_sigterm_for_test`] のハンドラが使う）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub const SIGTERM_HANDLER_EXIT_CODE_FOR_TEST: i32 = sys::SIGTERM_HANDLER_EXIT_CODE;

/// 自プロセスの `SIGTERM` を「`_exit(43)` だけ」のハンドラで受けるようにする(試験専用)。
///
/// コンテナ内の PID 1 は `SIG_DFL` のシグナルを受けないため、`supervisor_bin_real` のプローブが、制御チャネルから
/// 届く SIGTERM を実際に受けて停止する経路の照合に使う(SUP-4・CORE-2・REPAIR-3)。単一スレッドのプローブからだけ呼ぶ。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn exit_on_sigterm_for_test() -> Result<(), String> {
    sys::exit_on_sigterm_for_test().map_err(|e| format!("{e:?}"))
}
pub use setns::{JoinNamespace, NamespaceJoinReport, Pid1Target, join_namespaces};
pub use stages::{StageHook, StageKind, StagePipeline, StageReport, StageStatus};
pub use subreaper::ChildSubreaper;
/// 結合試験 `tests/sysfs_mount.rs` の `ro-clear` シナリオ専用の再公開（SEC-2・SEC-1。通常の利用者は呼ばない。
/// 詳細は定義側）。
#[cfg(feature = "escape-probe")]
#[doc(hidden)]
pub use sysfs::probe_clear_sysfs_readonly_for_test;
pub use sysfs::{SysfsReport, SysfsSource, mount_sysfs, select_sysfs_source};
pub use tmpfs::{TmpfsMountOutcome, TmpfsReport, mount_tmpfs};
/// 結合試験 `tests/tmpfs_mount.rs` 専用の再公開（SUP-12・TASK-169 追補。通常の利用者は呼ばない。
/// 詳細は定義側）。
/// `exec-test-support` feature を付けたビルドにだけ存在する。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub use tmpfs::{mount_tmpfs_over_bare_dev_for_test, mount_tmpfs_with_attach_hook};

/// 結合試験 `tests/sanitize_integration.rs` 専用の入口: パス検証の拒否（対象パス付きの違反記録）を
/// 作る（SEC-4・TASK-96.1・REPAIR-12。通常の利用者は呼ばない）。
///
/// 実際の拒否は `mount_proc` 等が特権（mount namespace の分離）を要する経路でしか得られないため、
/// それらが拒否時に通るのと同じ `ExecError::from_violation` を公開する。`exec-test-support` feature
/// を付けたビルドにだけ存在する。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn path_violation_error_for_test(reason: ViolationReason, subject: &Path) -> ExecError {
    ExecError::from_violation(reason, Some(subject))
}

/// 結合試験 `tests/cdi_device_node_request.rs` 専用の入口: CDI のノードを `host_dev` 起点で辿って照合し、
/// 通れば非再帰の複製を作る（CORE-6・SEC-5・SEC-4。通常の利用者は呼ばない）。
/// - 戻り値: 内側の `Result` が複製の結果（root 以外は `EPERM`）
/// - エラー: ホストのノードの不一致には `cdi_device_node_unexpected` の違反（対象は検証済みの `path`）を添える。
///   要求の誤り・システムエラーには添えない
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn open_cdi_host_node_for_test(
    spec: &sys::cdi_device_node::CdiDeviceNodeSpec<'_>,
    host_dev: std::os::fd::BorrowedFd<'_>,
) -> Result<
    std::io::Result<OwnedFd>,
    (
        sys::cdi_device_node::CdiDeviceNodeError,
        Option<Box<IsolationViolation>>,
    ),
> {
    use sys::cdi_device_node::{CdiDeviceNodeError as E, CdiDeviceNodeRequest};
    let req = CdiDeviceNodeRequest::new(spec).map_err(|e| (e, None))?;
    let node = sys::cdi_device_node::open_verified_cdi_host_node(host_dev, &req).map_err(|e| {
        let unexpected = matches!(
            e,
            E::NotCharDevice { .. }
                | E::UnexpectedRdev { .. }
                | E::ModeMismatch { .. }
                | E::UidMismatch { .. }
                | E::GidMismatch { .. }
                | E::MountMismatch { .. }
        );
        let v = unexpected.then(|| {
            Box::new(IsolationViolation::new(
                ViolationReason::CdiDeviceNodeUnexpected,
                Some(Path::new(req.path())),
            ))
        });
        (e, v)
    })?;
    Ok(
        sys::cdi_device_node::open_tree_clone_cdi(&node).map_err(|e| match e {
            SysError::Os(n) => std::io::Error::from_raw_os_error(n),
            _ => std::io::ErrorKind::Unsupported.into(),
        }),
    )
}

/// 結合試験 `tests/unshare_isolation.rs` 専用の入口: 呼び出しプロセスを non-dumpable にする
/// (`PR_SET_DUMPABLE` = 0。`isolate_rootless_subordinate` が呼び出しプロセスを dumpable にしないことの確認用。
/// CORE-6・SEC-5。通常の利用者は呼ばない)。`exec-test-support` feature を付けたビルドにだけ存在する。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn set_non_dumpable_for_test() -> Result<(), ExecError> {
    sys::set_non_dumpable()
        .map_err(|e| ExecError::from_sys(e, IsolationStage::UserNamespaceMap, "PR_SET_DUMPABLE"))
}

/// 結合試験専用の入口: 呼び出しプロセスの `PR_GET_DUMPABLE` が 0(non-dumpable)かどうか。
/// 読めなければ `None`。`exec-test-support` feature を付けたビルドにだけ存在する。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn is_non_dumpable_for_test() -> Option<bool> {
    sys::is_dumpable().ok().map(|d| !d)
}

pub use violation::{
    IsolationViolation, VIOLATION_SUBJECT_MAX_CHARS, ViolationKind, ViolationReason,
    ViolationSubject,
};

/// マウント層の分離違反を監査レコードとして記録する（SEC-4・CORE-1・TASK-41.4）。
///
/// `err.violation` が `MountTarget` / `SharedPropagation` / `RootfsPivot` / `ProtectedPathApply`
/// （読み取り専用化・覆いの適用失敗）のときだけ `Mount` レコードを 1 件 `sink` へ渡す（時刻・PID は呼び出し時点。
/// 理由コード＝違反の `as_str()` つき）。システムエラー・それ以外の種別は記録せず `NotApplicable`。
/// `err` は常にそのまま返り、記録の失敗で拒否は覆らない（fail-closed）。
///
/// launch 経路（fork 後の子）は sink に触らない。子が失敗した段と理由を状態 pipe で親へ返し、親が
/// [`record_launch_mount_rejection`] で記録する。その親側の入口は実装済みで、本番 launcher
/// （`oci_runtime::ProductionLauncher`）が呼ぶ。supervisor の start 経路も結線済みで、`default_audit_sink` の sink を
/// 本番 launcher の `audit_sink` へ渡す（SEC-4）。ファイル永続化は `audit_log::AuditFileWriter` で実装済み。
///
/// 引数 `container` は記録の `container_id` に載せる検証済みのコンテナ ID で、ID が無い呼び出し側は
/// `None` を渡す（ワイヤーでは null）。記録の `pid` は記録を行ったプロセスのもので、違反したプロセスや
/// pid1 ではない。
pub fn audit_mount_violation(
    err: ExecError,
    container: Option<&crate::traits::ContainerId>,
    sink: &dyn crate::audit_log::AuditSink,
) -> crate::audit_log::AuditedRejection<ExecError> {
    let event = err
        .violation
        .as_ref()
        .and_then(IsolationViolation::mount_audit_event);
    match event {
        Some(event) => {
            let delivery = crate::audit_log::mount::deliver_with_stage_until(
                event,
                container,
                Some(err.stage.into()),
                sink,
                None,
            );
            crate::audit_log::AuditedRejection {
                error: err,
                delivery,
            }
        }
        None => crate::audit_log::AuditedRejection::not_applicable(err),
    }
}

/// exec の対象の違反を `ExecTarget` 監査レコードとして記録する（SEC-4・SUP-6・TASK-163 追補）。
///
/// `err.violation` が種別 `ExecTarget` のときだけ 1 件 `sink` へ渡す。それ以外（マウント層の違反・
/// システムエラー）は `NotApplicable`。`err` は常にそのまま返り、記録の失敗で拒否は覆らない（fail-closed）。
/// プロセス内で `ExecError` を直接扱う呼び出し側向けで、supervisor の通しの入口は
/// [`record_exec_worker_rejection`] を使う。
///
/// 引数 `container` は記録の `container_id` に載せる検証済みのコンテナ ID で、ID が無い呼び出し側は
/// `None` を渡す（ワイヤーでは null）。記録の `pid` は記録を行ったプロセスのもので、違反したプロセスや
/// pid1 ではない。
pub fn audit_exec_violation(
    err: ExecError,
    container: Option<&crate::traits::ContainerId>,
    sink: &dyn crate::audit_log::AuditSink,
) -> crate::audit_log::AuditedRejection<ExecError> {
    let event = err
        .violation
        .as_ref()
        .and_then(IsolationViolation::exec_audit_event);
    match event {
        Some(event) => {
            let delivery = crate::audit_log::mount::deliver_with_stage_until(
                event,
                container,
                Some(err.stage.into()),
                sink,
                None,
            );
            crate::audit_log::AuditedRejection {
                error: err,
                delivery,
            }
        }
        None => crate::audit_log::AuditedRejection::not_applicable(err),
    }
}

/// 理由コードだけを持つ呼び出し側（supervisor が worker の結果行を復号した親プロセス）向けに、
/// exec の対象の拒否 `error` を 1 件記録して返す（SEC-4・SUP-6・TASK-163 追補）。
///
/// `reason` が exec 対象の理由でなければ記録せず `NotApplicable`。時刻と PID は呼び出したプロセスのもの。
/// 記録の成否で `error` は変わらない（fail-closed）。
///
/// 引数 `container` は記録の `container_id` に載せる検証済みのコンテナ ID で、ID が無い呼び出し側は
/// `None` を渡す（ワイヤーでは null）。記録の `pid` は記録を行ったプロセスのもので、違反したプロセスや
/// pid1 ではない。
pub fn record_exec_target_rejection<E>(
    error: E,
    reason: ViolationReason,
    container: Option<&crate::traits::ContainerId>,
    sink: &dyn crate::audit_log::AuditSink,
) -> crate::audit_log::AuditedRejection<E> {
    match reason.exec_target_audit_event() {
        Some(event) => {
            let delivery = crate::audit_log::mount::deliver(event, container, sink);
            crate::audit_log::AuditedRejection { error, delivery }
        }
        None => crate::audit_log::AuditedRejection::not_applicable(error),
    }
}

/// 理由コードだけを持つ呼び出し側（supervisor が worker の `err` 行を復号した親プロセス）向けに、worker の経路の
/// 拒否 `error` を 1 件記録して返す（SEC-4・SUP-6・SEC-1）。
///
/// `reason` は `ViolationReason::EXEC_WORKER_REASONS` で引き直した値を渡す。種別 `exec_target` は層 `exec_target`
/// （[`record_exec_target_rejection`] と同じレコード）、種別 `rootfs_pivot`（`rootfs_is_host_root`）は
/// [`audit_mount_violation`] と同じ写像で層 `mount` のパスなし・理由コードつきのレコードにする（`ViolationReason::exec_worker_audit_event`）。
/// 種別 `mount_target`（bundle の rootfs の固定が検証後の差し替えで拒否した `path_symlink_or_not_directory`・`path_missing`）
/// も同じ。
/// 一覧外の理由は記録せず `NotApplicable`。時刻と PID は呼び出したプロセスのもの。記録の成否で `error` は
/// 変わらない（fail-closed）。
///
/// 引数 `container` は記録の `container_id` に載せる検証済みのコンテナ ID で、ID が無い呼び出し側は
/// `None` を渡す（ワイヤーでは null）。記録の `pid` は記録を行ったプロセスのもので、違反したプロセスや
/// pid1 ではない。
///
/// 段は載せない版。段を持つ呼び出し側は [`record_exec_worker_rejection_at`] を使う。
pub fn record_exec_worker_rejection<E>(
    error: E,
    reason: ViolationReason,
    container: Option<&crate::traits::ContainerId>,
    sink: &dyn crate::audit_log::AuditSink,
) -> crate::audit_log::AuditedRejection<E> {
    record_exec_worker_rejection_at(error, reason, None, container, sink)
}

/// [`record_exec_worker_rejection`] に拒否した段 `stage` を載せる版（SEC-4・ERR-4・SUP-6）。
///
/// 呼び出し元は supervisor の exec の親（`audit_worker_result`）で、worker の `err` 行の段の欄を
/// [`IsolationStage::from_token`] で引き直した値を渡す。段は worker が `ExecError::stage` から運んだもので
/// （bundle の rootfs の固定の拒否だけは呼び出した段 `Validate`）、理由から段を引く表は使わない
/// （`from_violation_at` が上書きする段と食い違い誤るため）。`stage` が `None`（段を運べなかった）のときは
/// 段を載せない（推測で捏造しない）。それ以外は [`record_exec_worker_rejection`] と同じ。
pub fn record_exec_worker_rejection_at<E>(
    error: E,
    reason: ViolationReason,
    stage: Option<IsolationStage>,
    container: Option<&crate::traits::ContainerId>,
    sink: &dyn crate::audit_log::AuditSink,
) -> crate::audit_log::AuditedRejection<E> {
    match reason.exec_worker_audit_event() {
        Some(event) => {
            let delivery = crate::audit_log::mount::deliver_with_stage_until(
                event,
                container,
                stage.map(Into::into),
                sink,
                None,
            );
            crate::audit_log::AuditedRejection { error, delivery }
        }
        None => crate::audit_log::AuditedRejection::not_applicable(error),
    }
}

/// launch 経路の pivot 前段で子が失敗した理由を、親が `Mount` 監査レコードとして 1 件記録して返す
/// （SEC-4・CORE-1・TASK-29 追補）。
///
/// 呼び出し元は、子が状態 pipe で運んだ失敗を復号した親プロセス（`launch_status` の判定。
/// 本番 launcher〔`ProductionLauncher`〕が `spawn_container_via_intermediate` を通して呼ぶ）。
/// `reason` は `ViolationReason::from_launch_token` で引き直した値を渡す。種別 `mount_target`・
/// `shared_propagation`・`rootfs_pivot` と、bind mount の段の user namespace 由来の 2 理由
/// （`user_namespace_required`・`host_root_identity_mapping`。SEC-5）だけが、層 `mount` の
/// パスなし・理由コードつきのレコードになり（[`audit_mount_violation`] と同じ写像）、段 `readonly_paths`・`masked_paths` の
/// 保護の適用失敗（`readonly_path_apply_failed`・`masked_path_apply_failed`。SEC-2・SEC-4）も同じ形で記録し、
/// `establish_precondition`・`evidence_mismatch` は記録せず
/// `NotApplicable`。時刻と PID は記録を行った親プロセスのもの（違反した子ではない）。パスは載らない。
/// 記録の成否で `error` は変わらない（fail-closed）。
pub fn record_launch_mount_rejection<E>(
    error: E,
    reason: ViolationReason,
    container: Option<&crate::traits::ContainerId>,
    sink: &dyn crate::audit_log::AuditSink,
) -> crate::audit_log::AuditedRejection<E> {
    record_launch_mount_rejection_at(error, reason, None, container, sink)
}

/// [`record_launch_mount_rejection`] に拒否した段を足した版（SEC-4・ERR-4）。
///
/// 呼び出し元: `launch_status::resolve_pre_pivot_status`。親が組み立てた `ExecError::stage` の段を
/// 記録の `stage` に載せる（経路検査の拒否は理由が汎用トークンのため、段でどの保護の失敗かが分かる）。
/// 公開版は段を持たない呼び出し側向けに `None` で委ねる。
pub(crate) fn record_launch_mount_rejection_at<E>(
    error: E,
    reason: ViolationReason,
    stage: Option<IsolationStage>,
    container: Option<&crate::traits::ContainerId>,
    sink: &dyn crate::audit_log::AuditSink,
) -> crate::audit_log::AuditedRejection<E> {
    match reason.launch_mount_audit_event() {
        Some(event) => {
            let delivery = crate::audit_log::mount::deliver_with_stage_until(
                event,
                container,
                stage.map(Into::into),
                sink,
                None,
            );
            crate::audit_log::AuditedRejection { error, delivery }
        }
        None => crate::audit_log::AuditedRejection::not_applicable(error),
    }
}

/// launcher の `plan()` / `plan_rootless_subordinate()` が子を fork する前に拒否した計画の違反（種別 `PlanRejected`。
/// `no_namespaces`・`user_namespace_required`・`host_root_identity_mapping` 等）を、層 `mount` のパスなし・理由コードつきの
/// レコードとして 1 件記録して返す（SEC-1・SEC-4）。
///
/// 呼び出し元は本番 launcher（`oci_runtime::ProductionLauncher` の `spawn`）だけで、`plan` の呼び出しはそこの 1 か所に
/// 限る（二重記録を避けるため、共有の写像 `mount_layer_audit_event` は `PlanRejected` を記録しないまま専用の
/// `launch_plan_audit_event` を使う）。`PlanRejected` 以外・違反なしのエラーは記録せず `NotApplicable`。時刻と PID は
/// 記録を行った親のもの。記録の成否で `error` は変わらない（fail-closed）。
pub(crate) fn record_launch_plan_rejection(
    error: ExecError,
    container: Option<&crate::traits::ContainerId>,
    sink: &dyn crate::audit_log::AuditSink,
) -> crate::audit_log::AuditedRejection<ExecError> {
    let event = error
        .violation
        .as_ref()
        .and_then(|v| v.reason.launch_plan_audit_event());
    match event {
        Some(event) => {
            let delivery = crate::audit_log::mount::deliver_with_stage_until(
                event,
                container,
                Some(error.stage.into()),
                sink,
                None,
            );
            crate::audit_log::AuditedRejection { error, delivery }
        }
        None => crate::audit_log::AuditedRejection::not_applicable(error),
    }
}

/// エントリポイント検証の違反を `Entrypoint` 監査レコードとして記録する（SEC-4・SUP-6・SEC-1・TASK-163 追補）。
///
/// `err.violation` が種別 `Entrypoint` のときだけ 1 件 `sink` へ渡す。それ以外（マウント層・exec 対象の違反・
/// システムエラー）は `NotApplicable`。`err` は常にそのまま返り、記録の失敗で拒否は覆らない（fail-closed）。
/// `ExecError` を直接扱う launch 側の入口で、理由コードだけを持つ supervisor の親プロセスは
/// [`record_entrypoint_rejection`] を使う。本番 launcher の launch 経路は配線済み（`launch_intermediate` が
/// 状態 pipe の exec 前の 2 行目〔`R`/`E`〕から違反を引き直し、親〔C〕でこの関数を呼んで 1 拒否 1 件を記録する）。
/// 未配線なのは、状態 pipe を持たない経路（`spawn_container` 系の子。製品コードからの呼び出し元が無いため
/// 配線しない。製品の入口を足すときは状態 pipe 付きの経路を通すこと）。`R` の後の `execveat` 自体の失敗は
/// `X` 行で起動失敗になるが、違反ではないため記録しない。TASK-29 / TASK-157 系。
///
/// 引数 `container` は記録の `container_id` に載せる検証済みのコンテナ ID で、ID が無い呼び出し側は
/// `None` を渡す（ワイヤーでは null）。記録の `pid` は記録を行ったプロセスのもので、違反したプロセスや
/// pid1 ではない。
pub fn audit_entrypoint_violation(
    err: ExecError,
    container: Option<&crate::traits::ContainerId>,
    sink: &dyn crate::audit_log::AuditSink,
) -> crate::audit_log::AuditedRejection<ExecError> {
    let event = err
        .violation
        .as_ref()
        .and_then(IsolationViolation::entrypoint_audit_event);
    match event {
        Some(event) => {
            let delivery = crate::audit_log::mount::deliver_with_stage_until(
                event,
                container,
                Some(err.stage.into()),
                sink,
                None,
            );
            crate::audit_log::AuditedRejection {
                error: err,
                delivery,
            }
        }
        None => crate::audit_log::AuditedRejection::not_applicable(err),
    }
}

/// 理由コードだけを持つ呼び出し側（supervisor が worker の結果行を復号した親プロセス）向けに、
/// エントリポイント検証の拒否 `error` を 1 件記録して返す（SEC-4・SUP-6・SEC-1・TASK-163 追補）。
///
/// `reason` がエントリポイント検証の理由でなければ記録せず `NotApplicable`。時刻と PID は呼び出した
/// プロセスのもの。記録の成否で `error` は変わらない（fail-closed）。
///
/// 引数 `container` は記録の `container_id` に載せる検証済みのコンテナ ID で、ID が無い呼び出し側は
/// `None` を渡す（ワイヤーでは null）。記録の `pid` は記録を行ったプロセスのもので、違反したプロセスや
/// pid1 ではない。
pub fn record_entrypoint_rejection<E>(
    error: E,
    reason: ViolationReason,
    container: Option<&crate::traits::ContainerId>,
    sink: &dyn crate::audit_log::AuditSink,
) -> crate::audit_log::AuditedRejection<E> {
    record_entrypoint_rejection_at(error, reason, None, container, sink)
}

/// [`record_entrypoint_rejection`] に拒否した段 `stage` を載せる版（SEC-4・ERR-4・SUP-6）。
///
/// 呼び出し元は supervisor の exec の親（`audit_worker_result`）で、worker の結果行で既に届いている
/// `ExecChildStep` を `ExecChildStep::stage` で写して渡す。launch 側の同じ違反が `IsolationStage::Exec`
/// 固定で `stage:"exec"` と記録されるのと、語彙が揃う。`stage` が `None`（子が段を報告できなかった）の
/// ときは段を載せない（推測で捏造しない）。それ以外は [`record_entrypoint_rejection`] と同じ。
pub fn record_entrypoint_rejection_at<E>(
    error: E,
    reason: ViolationReason,
    stage: Option<IsolationStage>,
    container: Option<&crate::traits::ContainerId>,
    sink: &dyn crate::audit_log::AuditSink,
) -> crate::audit_log::AuditedRejection<E> {
    match reason.entrypoint_audit_event() {
        Some(event) => {
            let delivery = crate::audit_log::mount::deliver_with_stage_until(
                event,
                container,
                stage.map(Into::into),
                sink,
                None,
            );
            crate::audit_log::AuditedRejection { error, delivery }
        }
        None => crate::audit_log::AuditedRejection::not_applicable(error),
    }
}

/// 分離対象の namespace 種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Namespace {
    /// PID namespace（次に生成する子が PID 1 になる）。
    Pid,
    /// mount namespace。
    Mount,
    /// UTS namespace（hostname）。
    Uts,
    /// IPC namespace。
    Ipc,
    /// user namespace。
    User,
    /// network namespace（Loopback モードと Attachable モード。新しい netns に入り `lo` だけを up にする。NET-6・NET-9・CORE-6）。
    Net,
}

impl Namespace {
    const ALL: [Namespace; 6] = [
        Namespace::Pid,
        Namespace::Mount,
        Namespace::Uts,
        Namespace::Ipc,
        Namespace::User,
        Namespace::Net,
    ];

    fn flag(self) -> NsFlag {
        match self {
            Self::Pid => NsFlag::Pid,
            Self::Mount => NsFlag::Mount,
            Self::Uts => NsFlag::Uts,
            Self::Ipc => NsFlag::Ipc,
            Self::User => NsFlag::User,
            Self::Net => NsFlag::Net,
        }
    }

    fn index(self) -> u8 {
        match self {
            Self::Pid => 0,
            Self::Mount => 1,
            Self::Uts => 2,
            Self::Ipc => 3,
            Self::User => 4,
            Self::Net => 5,
        }
    }
}

/// [`Namespace`] の集合（生のビット値は公開しない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NamespaceSet(u8);

impl NamespaceSet {
    /// 空集合。
    pub fn empty() -> Self {
        Self(0)
    }

    /// 6 種すべて（`Net` を含む）。
    pub fn all() -> Self {
        Namespace::ALL
            .iter()
            .fold(Self::empty(), |s, ns| s.with(*ns))
    }

    /// `ns` を加えた集合を返す。
    pub fn with(mut self, ns: Namespace) -> Self {
        self.0 |= 1 << ns.index();
        self
    }

    /// `ns` を除いた集合を返す（[`Self::with`] の対）。
    pub fn without(mut self, ns: Namespace) -> Self {
        self.0 &= !(1 << ns.index());
        self
    }

    /// `ns` を含むか。
    pub fn contains(&self, ns: Namespace) -> bool {
        self.0 & (1 << ns.index()) != 0
    }

    /// 空か。
    pub fn is_empty(&self) -> bool {
        self.0 == 0
    }

    fn flags(&self) -> Vec<NsFlag> {
        Namespace::ALL
            .iter()
            .filter(|ns| self.contains(**ns))
            .map(|ns| ns.flag())
            .collect()
    }
}

/// `HOST_NAME_MAX`（Linux は 64 バイト）。
const HOSTNAME_MAX_LEN: usize = 64;
/// DNS ラベル長の上限。
const HOSTNAME_LABEL_MAX_LEN: usize = 63;

/// 検証済みの hostname。外部入力（将来の OCI `config.json`）由来を想定し、生成は
/// [`Hostname::new`] のみ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hostname(String);

impl Hostname {
    /// 検証して作る。拒否条件（`InvalidArgument`）: 空・64 バイト超・`[A-Za-z0-9-.]` 以外
    /// （NUL 含む）・空ラベル・63 バイト超ラベル・先頭 / 末尾ハイフンのラベル。
    pub fn new(value: impl Into<String>) -> Result<Self, ExecError> {
        let value = value.into();
        let bad = |msg: &str| {
            ExecError::new(
                ErrorCode::InvalidArgument,
                IsolationStage::Validate,
                format!("invalid hostname: {msg}"),
            )
        };
        if value.is_empty() {
            return Err(bad("must not be empty"));
        }
        if value.len() > HOSTNAME_MAX_LEN {
            return Err(bad("must be at most 64 bytes"));
        }
        if !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return Err(bad("must match [A-Za-z0-9-.]"));
        }
        for label in value.split('.') {
            if label.is_empty() || label.len() > HOSTNAME_LABEL_MAX_LEN {
                return Err(bad("labels must be 1 to 63 bytes"));
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(bad("labels must not start or end with '-'"));
            }
        }
        Ok(Self(value))
    }

    /// 検証済み文字列。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `uid_map` / `gid_map` の 1 行（`container_id host_id count`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdMapping {
    /// コンテナ内の先頭 ID。
    pub container_id: u32,
    /// ホスト側の先頭 ID。
    pub host_id: u32,
    /// 写像する ID 数。
    pub count: u32,
}

impl IdMapping {
    /// カーネルが受け付ける書式（改行終端の 1 行）。
    pub fn to_map_line(&self) -> String {
        format!("{} {} {}\n", self.container_id, self.host_id, self.count)
    }

    /// 自 ID をコンテナ内 0 へ写す単一 ID 写像。
    fn single(host_id: u32) -> Self {
        Self {
            container_id: 0,
            host_id,
            count: 1,
        }
    }
}

/// 分離の設定。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationConfig {
    /// 分離する namespace。
    pub namespaces: NamespaceSet,
    /// コンテナの hostname（指定時は `Uts` が必須）。
    pub hostname: Option<Hostname>,
}

/// 失敗した段（ERR-1 の機械可読な文脈）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IsolationStage {
    /// 設定・前提の検証。
    Validate,
    /// `unshare(2)`。
    Unshare,
    /// `/proc/self/setgroups` への `deny` 書き込み。
    SetGroups,
    /// `/proc/self/uid_map` への書き込み。
    UidMap,
    /// `/proc/self/gid_map` への書き込み。
    GidMap,
    /// `/` の propagation を private にする `mount(2)`。
    MountPrivate,
    /// `sethostname(2)`。
    SetHostname,
    /// procfs のマウント。
    MountProc,
    /// pivot_root の準備（rootfs の検証・自己 bind・rootfs 配下への procfs マウント）。
    PrepareRootfs,
    /// `pivot_root(2)` による rootfs 切替と旧 root の切り離し。
    PivotRoot,
    /// 子プロセスの `fork(2)`。
    Spawn,
    /// rootless の UID/GID 写像の設定（mapper との同期・書き込み・読み戻し。TASK-40.2）。
    UserNamespaceMap,
    /// exec 直前の検証（証跡・エントリポイント・fd・シグナル状態）と `execve(2)`。
    Exec,
    /// 子の終了待ち（`waitpid(2)`）と、期限超過時の `kill(2)`。
    Wait,
    /// rootfs 配下の `dev` への専用 tmpfs のマウントと、基本デバイスノード・default symlink の作成
    /// （`mknodat(2)`・`symlink(2)`）、`/dev/pts` の devpts のマウントと `/dev/ptmx` の symlink の作成。
    CreateDevices,
    /// cgroup 参加ステージ（TASK-32。ステージ列の第 1 段）。
    CgroupJoin,
    /// rlimit 適用ステージ（SUP-12・TASK-169.1。ステージ列の第 2 段。組み込み段）。
    Rlimits,
    /// capability 削減ステージ（TASK-37。ステージ列の第 3 段）。
    CapabilityDrop,
    /// `PR_SET_NO_NEW_PRIVS` ステージ（TASK-27.4.3。ステージ列の第 4 段）。
    NoNewPrivs,
    /// Landlock ステージ（TASK-39。ステージ列の第 5 段）。
    Landlock,
    /// seccomp ステージ（TASK-38。ステージ列の第 6 段。組み込み段）。
    Seccomp,
    /// 稼働中コンテナの pid1 の特定と `setns(2)` による namespace 参加（SUP-6・TASK-163.1）。
    SetNs,
    /// rootfs 配下への tmpfs マウント（SUP-12・TASK-169.2。`--shm-size` / `--tmpfs`）。
    MountTmpfs,
    /// secrets / configs の注入（専用 tmpfs への書き込みと read-only 化。SUP-12・TASK-169.4.2）。
    InjectFiles,
    /// 読み取り専用にするパスの固定集合の適用（`/proc` 配下の 5 件と `/sys`。SEC-2・TASK-29 追補）。
    MountReadonlyPaths,
    /// 覆うパスの固定集合の適用（`/proc` 配下の 10 件。SEC-2・TASK-29 追補）。
    MountMaskedPaths,
    /// 検証済みの bind mount（`mounts[]` の bind。fd 起点で rootfs へ適用する段。CORE-1・SEC-1・TASK-29 追補）。
    MountBinds,
    /// `/sys` への読み取り専用の sysfs の供給（`mounts[]` の sysfs。新しい sysfs または再帰 ro の rbind。SEC-2・OCI-4）。
    MountSysfs,
    /// pivot 後の作業ディレクトリへの `chdir`（`process.cwd`。fd 起点で 1 要素ずつ symlink 非追従に辿る。OCI-1・TASK-29）。
    WorkingDir,
    /// namespaced な sysctl の適用（`linux.sysctl`。`rootfs/proc/sys` へ fd 起点で書く。CRI-2・CORE-3・SEC-1）。
    ApplySysctls,
    /// pivot 直後の rootfs の読み取り専用化（`root.readonly=true`。`mount_setattr(MOUNT_ATTR_RDONLY)`。CORE-5・SEC-1）。
    RootReadOnly,
    /// 管理ルートに生成した `/etc/hosts`・`/etc/resolv.conf` の rootfs への bind mount（NET-12・SEC-1・TASK-185 追補）。
    MountEtcFiles,
    /// 新しい network namespace の `lo` を up にする `ioctl(SIOCSIFFLAGS)`（NET-6・CORE-6）。
    LoopbackUp,
    /// entrypoint の exec 直前の同期点での network namespace の素性の照合（子が自分の `/proc/thread-self/ns/net` を
    /// `SCM_RIGHTS` で渡し、親が (dev, ino) を期待と比べる。NET-6・SEC-1・SEC-4。`network-wiring.md` D8）。
    NetnsVerify,
    /// 同期点の中で呼び出し側の準備処理（`NetnsAttachHook`。pasta 構成の holder 保持と外部ヘルパー〔pasta〕の起動）が
    /// 失敗・期限切れになった段（NET-9・CORE-6・SEC-1・REPAIR-5）。照合の失敗〔`NetnsVerify`〕と見分けるための段。
    NetnsAttach,
}

impl IsolationStage {
    /// トークンから静的な値へ引き直す（`ALL` と `as_str` の照合。未知・綴り違い〔Debug 綴り等〕は `None`）。
    ///
    /// 呼び出し元: supervisor の exec の親が worker の `err` 行の段の欄を復号するとき。外部（worker の pipe）から
    /// 届いた文字列を静的トークンへ変える唯一の入口で、記録へは引き直した静的値だけを入れる（SEC-4）。
    pub fn from_token(token: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == token)
    }

    /// 全変種（監査の `stage` 語彙との機械照合用。変種を足したら必ずここと `as_str` を更新する）。
    pub const ALL: [Self; 35] = [
        Self::Validate,
        Self::Unshare,
        Self::SetGroups,
        Self::UidMap,
        Self::GidMap,
        Self::MountPrivate,
        Self::SetHostname,
        Self::MountProc,
        Self::PrepareRootfs,
        Self::PivotRoot,
        Self::Spawn,
        Self::UserNamespaceMap,
        Self::Exec,
        Self::Wait,
        Self::CreateDevices,
        Self::CgroupJoin,
        Self::Rlimits,
        Self::CapabilityDrop,
        Self::NoNewPrivs,
        Self::Landlock,
        Self::Seccomp,
        Self::SetNs,
        Self::MountTmpfs,
        Self::InjectFiles,
        Self::MountReadonlyPaths,
        Self::MountMaskedPaths,
        Self::MountBinds,
        Self::MountSysfs,
        Self::WorkingDir,
        Self::ApplySysctls,
        Self::RootReadOnly,
        Self::MountEtcFiles,
        Self::LoopbackUp,
        Self::NetnsVerify,
        Self::NetnsAttach,
    ];

    /// 監査レコードの `stage` キーの値（変種名の snake_case の固定語彙。SEC-4・ERR-4）。
    ///
    /// 呼び出し元: `AuditStage` への写像（`From<IsolationStage>`）と `ExecError` の `Display`（子の stderr の診断行の
    /// `at <段>`）。外部入力は混ざらない静的トークン。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Validate => "validate",
            Self::Unshare => "unshare",
            Self::SetGroups => "set_groups",
            Self::UidMap => "uid_map",
            Self::GidMap => "gid_map",
            Self::MountPrivate => "mount_private",
            Self::SetHostname => "set_hostname",
            Self::MountProc => "mount_proc",
            Self::PrepareRootfs => "prepare_rootfs",
            Self::PivotRoot => "pivot_root",
            Self::Spawn => "spawn",
            Self::UserNamespaceMap => "user_namespace_map",
            Self::Exec => "exec",
            Self::Wait => "wait",
            Self::CreateDevices => "create_devices",
            Self::CgroupJoin => "cgroup_join",
            Self::Rlimits => "rlimits",
            Self::CapabilityDrop => "capability_drop",
            Self::NoNewPrivs => "no_new_privs",
            Self::Landlock => "landlock",
            Self::Seccomp => "seccomp",
            Self::SetNs => "set_ns",
            Self::MountTmpfs => "mount_tmpfs",
            Self::InjectFiles => "inject_files",
            Self::MountReadonlyPaths => "mount_readonly_paths",
            Self::MountMaskedPaths => "mount_masked_paths",
            Self::MountBinds => "mount_binds",
            Self::MountEtcFiles => "mount_etc_files",
            Self::MountSysfs => "mount_sysfs",
            Self::WorkingDir => "working_dir",
            Self::ApplySysctls => "apply_sysctls",
            Self::RootReadOnly => "root_read_only",
            Self::LoopbackUp => "loopback_up",
            Self::NetnsVerify => "netns_verify",
            Self::NetnsAttach => "netns_attach",
        }
    }
}

impl From<IsolationStage> for crate::audit_log::AuditStage {
    /// 監査の段トークンを作る唯一の経路（`ExecError::stage` と同じ語彙。SEC-4・ERR-4）。
    fn from(stage: IsolationStage) -> Self {
        Self::new(stage.as_str())
    }
}

/// 実行層の構造化エラー（`code` は `traits::types::ErrorCode` を再利用）。
///
/// 分離違反の試行を拒否した場合は `violation` に構造化された違反記録が入り、システム
/// エラー（syscall 失敗・procfs の読み取り失敗等）では `None`。区別の定義と、記録の保存経路の
/// 現状（ファイル書き込みは実装済み・本番経路への配線は未実装）は [`IsolationViolation`] を参照（SEC-4）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExecError {
    /// 機械可読な分類。
    pub code: ErrorCode,
    /// 失敗した段。
    pub stage: IsolationStage,
    /// 英語のメッセージ。
    pub message: String,
    /// 分離違反の記録（違反による拒否のときだけ `Some`）。
    pub violation: Option<IsolationViolation>,
}

impl ExecError {
    /// 違反ではない失敗（システムエラー・入力書式エラー）を作る。crate 内の本番 launcher（`oci_runtime`）と
    /// その試験からも使う。
    pub(crate) fn new(code: ErrorCode, stage: IsolationStage, message: impl Into<String>) -> Self {
        Self {
            code,
            stage,
            message: message.into(),
            violation: None,
        }
    }

    /// 分離違反の拒否を作る。`code`・`stage`・`message` は理由から決まり、`subject` は
    /// 呼び出し側が渡したパス（パス検証の拒否のときだけ）。
    fn from_violation(reason: ViolationReason, subject: Option<&Path>) -> Self {
        Self {
            code: reason.error_code(),
            stage: reason.stage(),
            message: reason.message().to_string(),
            violation: Some(IsolationViolation::new(reason, subject)),
        }
    }

    /// [`Self::from_violation`] の段を明示する版。理由から決まる段（`ViolationReason::stage`。
    /// 共通のパス理由は `MountProc` に写る）ではなく、呼び出した段（rootfs 切替など）を記録する。
    fn from_violation_at(
        reason: ViolationReason,
        subject: Option<&Path>,
        stage: IsolationStage,
    ) -> Self {
        Self {
            stage,
            ..Self::from_violation(reason, subject)
        }
    }

    /// 違反を持たない失敗にだけ、保護の適用失敗の違反を付ける（SEC-4・SEC-2）。
    ///
    /// `code`・`stage`・`message` は変えない（errno 由来の分類、たとえば古いカーネルの `Unimplemented` を保つ）。
    /// 既に対象の検査の違反（`target_moved` 等）を持つエラーは上書きしない。`readonly_paths`・`masked_paths`
    /// の適用側（対象を固定して検査を通った後の操作）が、保護を載せる区間の失敗にだけ掛ける。
    fn or_violation(mut self, reason: ViolationReason, subject: Option<&Path>) -> Self {
        if self.violation.is_none() {
            self.violation = Some(IsolationViolation::new(reason, subject));
        }
        self
    }

    /// 失敗した段だけを差し替える（共有ヘルパが返した `MountProc` 段のエラーを、呼び出した段へ
    /// 付け替えるために使う。ERR-1 の段情報を呼び出し元の文脈に合わせる）。
    fn at_stage(mut self, stage: IsolationStage) -> Self {
        self.stage = stage;
        self
    }

    fn from_sys(err: SysError, stage: IsolationStage, what: &str) -> Self {
        let code = errno_to_code(err);
        Self::new(code, stage, format!("{what} failed: {}", describe(err)))
    }

    /// rootless 側のエラーを写す。`code` は保ち、段は `UserNamespaceMap`、message に rootless 側の
    /// 段名を含める（ERR-1 の機械可読な文脈を失わない）。
    fn from_rootless(err: RootlessError) -> Self {
        Self::new(
            err.code,
            IsolationStage::UserNamespaceMap,
            format!("{}: {}", err.stage.as_str(), err.message),
        )
    }

    /// cgroup 参加の失敗（`CgroupError`）を変換する。`code` を保持し、段は `CgroupJoin`、
    /// message に失敗した `CgroupStep` を `as_str` の語彙で載せる（TASK-32.4。`stages.rs` の `CgroupJoin`
    /// 実装から呼ぶ。Debug の CamelCase を出さない。ERR-4）。
    fn from_cgroup(err: crate::cgroups::CgroupError) -> Self {
        Self::new(
            err.code,
            IsolationStage::CgroupJoin,
            format!("{}: {}", err.step.as_str(), err.message),
        )
    }

    fn from_io(err: &std::io::Error, stage: IsolationStage, what: &str) -> Self {
        let sys_err = SysError::Os(err.raw_os_error().unwrap_or(0));
        let code = errno_to_code(sys_err);
        Self::new(code, stage, format!("{what} failed: {err}"))
    }
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at {}: {}",
            self.code.as_str(),
            self.stage.as_str(),
            self.message
        )?;
        if let Some(v) = &self.violation {
            write!(
                f,
                " (violation: {}/{}, {})",
                v.kind.as_str(),
                v.reason.as_str(),
                v.behavior_id
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for ExecError {}

fn describe(err: SysError) -> String {
    match err {
        SysError::Unsupported => {
            "not supported by the kernel or the target architecture".to_string()
        }
        SysError::MultiThreaded => {
            "the process is multi-threaded or its thread count is unknown; refusing to fork"
                .to_string()
        }
        SysError::Os(errno) => std::io::Error::from_raw_os_error(errno).to_string(),
    }
}

/// [`SysError`] を `ErrorCode` に写す。`EPERM`/`EACCES` → `PermissionDenied`、
/// `EINVAL`（例: マルチスレッドからの `CLONE_NEWUSER`）→ `FailedPrecondition`、
/// `MultiThreaded`（fork 前のシングルスレッド確認の失敗）→ `FailedPrecondition`、
/// `Unsupported`（対応外 arch、または新マウント API の `ENOSYS`〔古いカーネル〕。経路の一覧は
/// [`SysError::Unsupported`] の doc）→ `Unimplemented`、その他の errno（新マウント API 以外の
/// `ENOSYS` を含む）→ `Internal`。
fn errno_to_code(err: SysError) -> ErrorCode {
    match err {
        SysError::Unsupported => ErrorCode::Unimplemented,
        SysError::MultiThreaded => ErrorCode::FailedPrecondition,
        SysError::Os(e) if e == sys::EPERM || e == sys::EACCES => ErrorCode::PermissionDenied,
        SysError::Os(e) if e == sys::EINVAL => ErrorCode::FailedPrecondition,
        SysError::Os(_) => ErrorCode::Internal,
    }
}

/// 分離がどの権限モデルで行われたか（[`IsolationReport::privilege`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IsolationPrivilege {
    /// 既定経路（[`isolate`]）。非 root の自 ID をコンテナ内 0 へ写す user namespace 付き。
    RootlessSingleId,
    /// rootful 経路（[`isolate_rootful_host_root`]）。user namespace なしでホスト root 権限を
    /// 保ったまま分離した。
    RootfulHostRoot,
    /// [`isolate_rootless_subordinate`]。非 root の起動ユーザーで、コンテナ root を自 ID、残りを
    /// subuid / subgid 範囲へ写す user namespace 付き（CORE-6・SEC-5）。
    RootlessSubordinateIds,
}

/// [`isolate`] / [`isolate_rootful_host_root`] の成功結果（将来拡張できる構造化された戻り値）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationReport {
    /// どの権限モデルで分離したか。
    pub privilege: IsolationPrivilege,
    /// 分離した namespace。
    pub namespaces: NamespaceSet,
    /// 設定した hostname。
    pub hostname: Option<Hostname>,
    /// 書き込んだ uid 写像（`User` を含む場合のみ）。
    pub uid_mapping: Option<IdMapping>,
    /// 書き込んだ gid 写像（`User` を含む場合のみ）。
    pub gid_mapping: Option<IdMapping>,
}

/// [`mount_proc`] を呼べる状態（新しい PID namespace の PID 1 で、そのスレッドだけが属する
/// 新しい mount namespace にいる）を、PID 1 自身が作って確かめた証跡（CORE-1）。前提を
/// 満たさない呼び出しは fail-closed で拒否し、`ExecError::violation` に違反記録を載せる
/// （SEC-4 の記録経路。ファイル保存・本番経路への sink の配線とも実装済み。REPAIR-3）。
///
/// 生成は [`MountIsolation::establish`] のみで、呼び出し側の申告では作れない。証跡は作成時の
/// mount namespace・PID namespace に束縛され、[`mount_proc`] は呼び出し直前に「PID 1 である
/// こと」「呼び出しスレッドの両 namespace が証跡と一致すること」を再検証する。
///
/// 持ち出し対策として `Clone` を実装せず、`!Send` にしている（mount namespace は
/// `unshare(CLONE_NEWNS)` を呼んだスレッドだけが移るため、別スレッドへ渡すと前提が崩れる）。
/// 別スレッドへは渡せない。下の `compile_fail` doctest は失敗の理由を確かめないため、`!Send` 以外の理由
/// （名前の誤り等）でも通る。`exec` は Linux 限定で、非 Linux では常に通る（`!Send` の実質的な確認は Linux のみ）。
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<fandhe_container_core::exec::MountIsolation>();
/// ```
///
/// procfs を再マウントした後は `/proc/thread-self` が新しい procfs を指すが、namespace の
/// 識別子（`mnt:[inode]` 等）は procfs に依存しないため、[`prepare_rootfs`]（rootfs 配下への
/// procfs マウント）と [`pivot_root`] は同じ証跡を使い回す。pivot 後の `/proc` は、pivot 前に
/// rootfs 配下へマウント済みのものがそのまま `/proc` になる（pivot 後に新規マウントはしない。
/// rootless では旧 root を切り離した後に完全に見える procfs が無く、新規マウントが拒否されるため）。
#[derive(Debug, PartialEq, Eq)]
pub struct MountIsolation {
    /// 作成した mount namespace（`/proc/thread-self/ns/mnt` のリンク先 `mnt:[inode]`）。
    mnt_ns: String,
    /// 作成時の PID namespace（`/proc/thread-self/ns/pid`）。procfs はマウントした
    /// プロセス自身の PID namespace（`ns/pid`）を映すため、子向けの `pid_for_children`
    /// ではなくこちらを束縛する。
    pid_ns: String,
    /// init の PID namespace の種別（自分で作った ns の PID 1 か、pod の pid ns へ参加した init か）。
    init_pid_ns: InitPidNamespace,
    /// `rslave` の bind について、`/` の再帰 private 化の前に複製した元（`establish_with` が作り、`mount_binds` が取り出す。
    /// 無ければ空。OCI-4・CRI-2）。
    host_slave_clones: bind_mounts::HostSlaveClones,
    /// `!Send`・`!Sync` にするための印（生ポインタは Send / Sync でない）。
    _not_send: std::marker::PhantomData<*const ()>,
}

/// 初期 PID namespace の inode 番号（`include/uapi/linux/nsfs.h` の `enum init_ns_ino` の
/// `PID_NS_INIT_INO`）。初期 namespace の inode は uapi で予約された固定値で、アーキテクチャに
/// 依存しない。
const PID_NS_INIT_INO: u64 = 0xEFFF_FFFC;

/// 初期 user namespace の inode 番号（同じ `enum init_ns_ino` の `USER_NS_INIT_INO`。[`PID_NS_INIT_INO`] の
/// 1 つ上）。bind mount の適用段が、user namespace の外（init）で呼ばれていないことの確認に使う
/// （`exec/bind_mounts.rs`・SEC-5）。
const USER_NS_INIT_INO: u64 = 0xEFFF_FFFD;

/// PID namespace の素性（nsfs の `(st_dev, st_ino)`。CRI-2・CORE-3・SEC-1・SEC-5）。
///
/// pod の pid ns への参加では、launch が `NamespaceJoin::pin` で固定した fd から取り、init の
/// [`MountIsolation::establish`] と証跡の再検証が `/proc/thread-self/ns/pid` の素性と照合する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PidNsIdentity {
    dev: u64,
    ino: u64,
}

impl PidNsIdentity {
    /// `(st_dev, st_ino)` から作る（`NamespaceJoin` が pin 時に取った値を渡す）。
    pub(crate) fn from_parts(dev: u64, ino: u64) -> Self {
        Self { dev, ino }
    }

    /// `(st_dev, st_ino)`（launch の記録に残す値）。
    pub(crate) fn parts(self) -> (u64, u64) {
        (self.dev, self.ino)
    }

    /// 呼び出しスレッドの PID namespace の素性（`/proc/thread-self/ns/pid` を辿った nsfs の inode）。
    /// `std::fs::metadata` はヒープを確保しないため、多スレッドの試験から fork した子でも呼べる。
    fn of_current_thread() -> std::io::Result<Self> {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::metadata("/proc/thread-self/ns/pid")?;
        Ok(Self::from_parts(meta.dev(), meta.ino()))
    }
}

/// init の PID namespace の種別（[`MountIsolation`] の証跡の一部）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InitPidNamespace {
    /// 自分で作った新しい PID namespace の PID 1。`getpid() == 1` と `NSpid` 末尾 1 を要する。
    Own,
    /// pod の pid ns へ参加した init。`setns(CLONE_NEWPID)` の後に fork した子のため PID 1 とは限らない。
    /// 値は launch で固定した pod の pid ns の素性で、`getpid() != 1` を許すのは現在の素性がこれと一致するときだけ。
    Joined(PidNsIdentity),
}

/// `/proc/self/status` の `NSpid:` 行の末尾要素（最も内側の PID namespace での PID）。
fn nspid_innermost(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("NSpid:"))
        .and_then(|rest| rest.split_whitespace().last())
        .and_then(|v| v.parse().ok())
}

/// `/proc/self/status` の `Threads:` 行（スレッドグループのスレッド数）。
pub(crate) fn status_threads(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Threads:"))
        .and_then(|v| v.trim().parse().ok())
}

/// 適用前後の単一スレッド検査（`Threads: 1`）が読む `status` の取得元（SUP-6・TASK-163.3）。
///
/// 通常は呼び出しプロセスの `/proc/self/status`（[`ProcSelf`](Self::ProcSelf)）。exec 経路では
/// `setns(CLONE_NEWNS)` の後に `/proc` がコンテナ側の procfs になり、自プロセスを `/proc/self` で
/// 解決できないため、`setns` の前に開いた fd を保持して読む（[`PreOpened`](Self::PreOpened)。
/// `cgroups::ExecJoinFds` が `/proc/self/cgroup` を事前に開くのと同じ理由）。
/// 取得元を替えても「適用の前後で `Threads: 1`」という検査自体は弱めない。
#[derive(Debug)]
pub(crate) enum ThreadCountSource {
    /// `/proc/self/status` をそのつど開く（launch 経路）。
    ProcSelf,
    /// 事前に開いた `/proc/self/status` の fd。開いたプロセス自身のスレッド数を返す。
    PreOpened(std::fs::File),
}

/// `status` 1 回分の読み取り上限（本物は数 KiB。無制限確保を避ける。REPAIR-5 の入力上限方針）。
/// 超過は切り詰めずに読み取り失敗として扱う（`setns::read_bounded_from`）。
const STATUS_READ_LIMIT: u64 = 64 * 1024;

impl ThreadCountSource {
    /// 現在のスレッド数。読めない・パースできない場合は `None`（呼び出し側は適用を拒否する）。
    pub(crate) fn count(&mut self) -> Option<u64> {
        use std::io::{Seek as _, SeekFrom};
        match self {
            ThreadCountSource::ProcSelf => {
                let status = sys::read_self_status().ok()?;
                status_threads(&status)
            }
            ThreadCountSource::PreOpened(file) => {
                // procfs のファイルは read のたびに再生成される。先頭へ戻して読み直す。
                // 上限を超える内容は切り詰めずに失敗させる（途中で切れた内容から判定しない。fail-closed）。
                file.seek(SeekFrom::Start(0)).ok()?;
                let status =
                    setns::read_bounded_from(std::io::Read::by_ref(file), STATUS_READ_LIMIT)
                        .ok()?;
                status_threads(&status)
            }
        }
    }
}

/// [`MountIsolation::establish`] の前提（副作用の前に判定するテスト可能な純関数）。
/// `pid` は `getpid()`、`status` は `/proc/self/status` の内容、`pid_ns` は呼び出し
/// スレッドの PID namespace の素性、`kind` は init の種別。
///
/// - [`InitPidNamespace::Own`]: PID が 1 で、`NSpid` の末尾要素も 1
/// - [`InitPidNamespace::Joined`]: `pid_ns` が launch で固定した pod の pid ns の素性と一致する（PID は問わない。
///   一致しなければ `EstablishJoinedPidNamespaceMismatch`）
/// - PID namespace が初期 namespace でない（inode が `PID_NS_INIT_INO` でない）。`NSpid` の
///   要素数は参照している procfs の PID namespace を起点にした表示で、その PID namespace 内で
///   マウントされた procfs を見ると入れ子でも 1 段になるため、入れ子の判定には使わない。
///   初期 PID namespace でなければ、その PID 1 がマウントする procfs には
///   その namespace と子孫のプロセスしか見えない
/// - `Threads:` が 1（シングルスレッド）。`unshare(CLONE_NEWNS)` は呼んだスレッドだけを移すため、
///   他のスレッドが古い mount namespace に残り、後続の `pivot_root`・exec が別
///   スレッドで行われるとホストの procfs・ファイルシステムが見えてしまう
fn check_establish_preconditions(
    pid: u32,
    status: &str,
    pid_ns: PidNsIdentity,
    kind: InitPidNamespace,
) -> Result<(), ViolationReason> {
    match kind {
        InitPidNamespace::Own => {
            if pid != 1 {
                return Err(ViolationReason::EstablishNotPid1);
            }
            if nspid_innermost(status) != Some(1) {
                return Err(ViolationReason::EstablishNspidNotPid1);
            }
        }
        InitPidNamespace::Joined(expected) => {
            if pid_ns != expected {
                return Err(ViolationReason::EstablishJoinedPidNamespaceMismatch);
            }
        }
    }
    if pid_ns.ino == PID_NS_INIT_INO {
        return Err(ViolationReason::EstablishNotNestedPidNamespace);
    }
    if status_threads(status) != Some(1) {
        return Err(ViolationReason::EstablishMultiThreaded);
    }
    Ok(())
}

/// 呼び出しスレッドの namespace リンク（`/proc/thread-self/ns/<kind>`）を読む。
///
/// `unshare(CLONE_NEWNS)` はマルチスレッドのプロセスでは呼んだスレッドだけを移すため、
/// スレッドグループの代表を指す `/proc/self` ではなく `/proc/thread-self` を使う。
fn thread_ns_link(kind: &str) -> std::io::Result<String> {
    std::fs::read_link(Path::new("/proc/thread-self/ns").join(kind))
        .map(|l| l.to_string_lossy().into_owned())
}

/// [`MountIsolation::establish`] の mount namespace 判定（テスト可能な純関数）。
/// `unshare(CLONE_NEWNS)` の前後でリンク先が変わっていなければ拒否する。
fn check_fresh_mount_ns(before: &str, after: &str) -> Result<(), ViolationReason> {
    if before == after {
        return Err(ViolationReason::EstablishMountNamespaceNotFresh);
    }
    Ok(())
}

/// [`mount_proc`] 直前の証跡の再検証（テスト可能な純関数）。`pid` は `getpid()`、
/// `mnt_ns` / `pid_ns` は呼び出しスレッドの現在のリンク先、`pid_ns_identity` は現在の PID namespace の素性。
///
/// 証跡が [`InitPidNamespace::Joined`] なら PID 1 を求めず、現在の素性が launch で固定した pod の pid ns と一致することを
/// 求める。
fn check_evidence(
    evidence: &MountIsolation,
    pid: u32,
    mnt_ns: &str,
    pid_ns: &str,
    pid_ns_identity: PidNsIdentity,
) -> Result<(), ViolationReason> {
    match evidence.init_pid_ns {
        InitPidNamespace::Own if pid != 1 => {
            return Err(ViolationReason::EvidenceCallerNotPid1);
        }
        InitPidNamespace::Joined(expected) if pid_ns_identity != expected => {
            return Err(ViolationReason::EvidencePidNamespaceMismatch);
        }
        _ => {}
    }
    if mnt_ns != evidence.mnt_ns {
        return Err(ViolationReason::EvidenceMountNamespaceMismatch);
    }
    if pid_ns != evidence.pid_ns {
        return Err(ViolationReason::EvidencePidNamespaceMismatch);
    }
    Ok(())
}

impl MountIsolation {
    /// 新しい PID namespace の PID 1 が、自分だけの mount namespace を作って証跡を得る。
    ///
    /// 手順（前提検証はすべて副作用の前に行う）:
    ///
    /// 1. PID が 1（`getpid()` と `NSpid` の末尾要素の両方）で、PID namespace が初期
    ///    namespace でなく（`ns/pid` の inode で判定）、かつシングルスレッド（`Threads: 1`）。
    ///    満たさなければ副作用なしで `FailedPrecondition`
    ///    （判定は `check_establish_preconditions`）。pod の pid ns へ参加した init（`establish_with` の
    ///    `joined_pid_ns`）は PID 1 の代わりに素性の一致を求める
    /// 2. 呼び出しスレッドを `unshare(CLONE_NEWNS)` で新しい mount namespace へ移し、`/` を
    ///    再帰 private にする（コピーされたマウントの shared peer から切り離し、以後のマウントを
    ///    外へ伝播させない）。ただし `establish_with` に `rslave` の bind があれば、private 化の前にその元を複製する
    /// 3. `unshare` の前後で `/proc/thread-self/ns/mnt` が変わったことを確かめ、作成直後の
    ///    mount namespace と PID namespace を証跡に記録する
    ///
    /// この mount namespace の所属は作成直後は呼び出しスレッドだけであり、他プロセスとの
    /// 共有がないことを他プロセスの情報（`/proc/1/ns/mnt` 等）を読まずに自分で保証する。
    /// rootless でも user namespace 内の CAP_SYS_ADMIN で実行でき、比較を省く分岐は持たない。
    ///
    /// 手順 2 以降の失敗は namespace を戻せない（モジュール doc の「失敗時はプロセスを破棄」の
    /// 契約に従う）。
    ///
    /// **スレッド数の確認に競合がない理由**: `Threads: 1` のとき、プロセス内のスレッドは
    /// establish を実行中の呼び出しスレッドだけであり、スレッドを生成できる主体は他に
    /// 存在しない（スレッドは同じプロセスのスレッドからしか生成されない）。したがって確認から
    /// `unshare(CLONE_NEWNS)` までの間に古い mount namespace に残るスレッドは生じず、以後に
    /// 生成するスレッドは新しい mount namespace を引き継ぐ。
    ///
    /// **同一スレッドの契約**: 返った証跡は同じスレッドで [`mount_proc`] に渡し、以後の
    /// [`prepare_rootfs`]・[`pivot_root`]・exec も同じスレッドで行う。新しい mount namespace に
    /// 移るのは呼んだスレッドだけのため、前提としてシングルスレッドであることを確かめている
    /// （establish 後に作ったスレッドは新しい mount namespace を引き継ぐ）。
    pub fn establish() -> Result<Self, ExecError> {
        Self::establish_with(None, None)
    }

    /// [`Self::establish`] の本体。`binds` に `rslave` の bind があれば、`unshare(CLONE_NEWNS)` の直後・`/` の再帰 private 化の前に、
    /// その元を固定してホスト側が shared か slave であることを確かめ、複製する（OCI-4・CRI-2・SEC-1）。
    ///
    /// 再帰 private 化は接続済みの木の `master` 関係をすべて消すため、`rslave` は private 化の前に複製しておかないと表現できない
    /// （複製は匿名 namespace にあり、private 化の対象にならない）。`/` 自体は再帰 private のままで、複製を `mount_binds` が
    /// 付け替えるまでの間も、ホストへの伝播は起きない（slave は受けるだけ）。元がホスト側で private なら、rootfs に触れる前に
    /// `FAILED_PRECONDITION` で失敗する。`binds` が `None` か `rslave` を含まなければ [`Self::establish`] と同じ。
    ///
    /// `joined_pid_ns` は pod の pid ns へ参加した init のときだけ `Some`（launch が `NamespaceJoin` に固定した素性）で、
    /// そのときは PID 1 の代わりに `/proc/thread-self/ns/pid` の素性の一致を求める（初期 pid ns でないこと・単一スレッドは保つ）。
    pub(crate) fn establish_with(
        binds: Option<&crate::oci_runtime::BindMountSet>,
        joined_pid_ns: Option<PidNsIdentity>,
    ) -> Result<Self, ExecError> {
        let fail = |msg: &str| {
            ExecError::new(
                ErrorCode::FailedPrecondition,
                IsolationStage::MountProc,
                msg,
            )
        };
        let violation = |r: ViolationReason| ExecError::from_violation(r, None);
        let pid = std::process::id();
        let kind = joined_pid_ns.map_or(InitPidNamespace::Own, InitPidNamespace::Joined);
        if kind == InitPidNamespace::Own && pid != 1 {
            // /proc を読む前に拒否する（PID 1 でないことは getpid だけで確定する）。
            return Err(violation(ViolationReason::EstablishNotPid1));
        }
        let status = sys::read_self_status()
            .map_err(|_| fail("cannot read /proc/self/status to verify the PID namespace"))?;
        let pid_ns_identity = PidNsIdentity::of_current_thread()
            .map_err(|_| fail("cannot read or parse /proc/thread-self/ns/pid"))?;
        check_establish_preconditions(pid, &status, pid_ns_identity, kind).map_err(violation)?;
        let before =
            thread_ns_link("mnt").map_err(|_| fail("cannot read /proc/thread-self/ns/mnt"))?;
        sys::unshare_namespaces(&[NsFlag::Mount])
            .map_err(|e| ExecError::from_sys(e, IsolationStage::Unshare, "unshare(CLONE_NEWNS)"))?;
        let host_slave_clones = match binds {
            Some(set) if set.has_host_slave() => bind_mounts::clone_host_slave_sources(set)?,
            _ => bind_mounts::HostSlaveClones::default(),
        };
        sys::mount_root_private_recursive().map_err(|e| {
            ExecError::from_sys(e, IsolationStage::MountPrivate, "mount(MS_PRIVATE)")
        })?;
        let mnt_ns =
            thread_ns_link("mnt").map_err(|_| fail("cannot read /proc/thread-self/ns/mnt"))?;
        check_fresh_mount_ns(&before, &mnt_ns).map_err(violation)?;
        let pid_ns =
            thread_ns_link("pid").map_err(|_| fail("cannot read /proc/thread-self/ns/pid"))?;
        Ok(Self {
            mnt_ns,
            pid_ns,
            init_pid_ns: kind,
            host_slave_clones,
            _not_send: std::marker::PhantomData,
        })
    }

    /// `establish_with` が複製した `rslave` の元の置き場（`mount_binds` が取り出す）。
    fn host_slave_clones(&self) -> &bind_mounts::HostSlaveClones {
        &self.host_slave_clones
    }

    /// 呼び出し元の現在の状態（PID・スレッドの mount / PID namespace）が証跡と一致するか。
    ///
    /// `stage` は失敗を記録する段（`mount_proc` は `MountProc`、rootfs 切替は `PrepareRootfs` /
    /// `PivotRoot`）。
    pub(crate) fn verify_caller(&self, stage: IsolationStage) -> Result<(), ExecError> {
        let fail = |msg: &str| ExecError::new(ErrorCode::FailedPrecondition, stage, msg);
        let mnt_ns =
            thread_ns_link("mnt").map_err(|_| fail("cannot read /proc/thread-self/ns/mnt"))?;
        let pid_ns =
            thread_ns_link("pid").map_err(|_| fail("cannot read /proc/thread-self/ns/pid"))?;
        let pid_ns_identity = PidNsIdentity::of_current_thread()
            .map_err(|_| fail("cannot read /proc/thread-self/ns/pid"))?;
        check_evidence(self, std::process::id(), &mnt_ns, &pid_ns, pid_ns_identity)
            .map_err(|r| ExecError::from_violation_at(r, None, stage))?;
        if matches!(self.init_pid_ns, InitPidNamespace::Joined(_)) {
            // 参加した init は PID 1 でない（素性の一致は `check_evidence` が確かめた）。
            return Ok(());
        }
        // getpid に加え、procfs 側の NSpid 末尾も 1 であることを確かめる（procfs を再マウント
        // した後も NSpid の末尾は最も内側の namespace の PID）。
        let status = sys::read_self_status()
            .map_err(|_| fail("cannot read /proc/self/status to verify the PID"))?;
        if nspid_innermost(&status) != Some(1) {
            return Err(ExecError::from_violation_at(
                ViolationReason::EvidenceNspidNotPid1,
                None,
                stage,
            ));
        }
        Ok(())
    }
}

/// 既定経路（rootless）の検証済み計画。[`plan`] だけが作り、[`isolate`] だけが受け取る。
///
/// user namespace を必ず含み、非 root の自 euid / egid をコンテナ内 0 へ写す単一 ID 写像を
/// 持つ（SEC-5。subuid 範囲の写像は [`plan_rootless_subordinate`]〔TASK-40.2〕が扱う）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationPlan {
    namespaces: NamespaceSet,
    hostname: Option<Hostname>,
    uid_mapping: IdMapping,
    gid_mapping: IdMapping,
    /// `Mount` を含むときの `/` の再帰的な伝播（既定は private。`rslave` の bind を求める起動だけ slave）。
    root_propagation: sys::RootPropagation,
}

impl IsolationPlan {
    /// `rslave` の bind mount を求める起動のとき、`/` を `MS_REC|MS_SLAVE` にする（既定は `MS_REC|MS_PRIVATE`）。
    ///
    /// ホストの peer group との master 関係を、PID 1 側の `MountIsolation::establish_with` が元を複製するまで残すための
    /// 選択で、外へは伝播しない（slave は受けるだけ）。launcher が `BindMountSet::has_host_slave` で決める（OCI-4・CRI-2・SEC-1）。
    pub(crate) fn with_host_slave_root(mut self, enabled: bool) -> Self {
        self.root_propagation = root_propagation_of(enabled);
        self
    }
}

/// `rslave` を求めるかから `/` の伝播を決める。
const fn root_propagation_of(host_slave: bool) -> sys::RootPropagation {
    if host_slave {
        sys::RootPropagation::Slave
    } else {
        sys::RootPropagation::Private
    }
}

/// rootful 経路の検証済み計画。[`plan_rootful_host_root`] だけが作り、
/// [`isolate_rootful_host_root`] だけが受け取る。
///
/// **権限条件**: sudo 等で euid 0 として起動し、user namespace を作らずに**ホストの root 権限を
/// 保ったまま**分離する。コンテナ内 root はホスト root そのものであり、SEC-5（非 root 起動時に
/// コンテナ内 root をホストの非特権 UID へ写す）の保護は受けない。
///
/// 本番の launcher と supervisor はこの権限モデルを意図して恒久的に `PermissionDenied` で拒否する（決定 D1 A・D2 A。
/// `docs/design/rootful-host-root.md`）。この経路は本番経路から呼ばれず、結合試験・計測（CORE-7・CORE-9）用の下位 API として残す（D3 A-1）。
///
/// **用途**: CORE-7・CORE-9 の rootful 分離（spec 上、poc14-x86-host の PoC-14・15・17 で実機実証済みの
/// 構成）。root 起動でもコンテナ内 root を非特権 UID へ写す構成は未実装（TASK-40.2 の
/// [`plan_rootless_subordinate`] は非 root 起動に限る）で、それまでの暫定経路ではなく明示的に選ぶ別経路として分けている。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootfulHostRootPlan {
    namespaces: NamespaceSet,
    hostname: Option<Hostname>,
}

/// 既定・rootful に共通する設定の検証（副作用なしの純関数）。
///
/// - namespace が空、または hostname 指定なのに `Uts` が無い場合は `InvalidArgument`
///   （ホストの hostname を書き換える経路を作らない）
/// - `Pid` を含み `Mount` を含まない場合は `InvalidArgument`（PID 1 が外側と mount
///   namespace を共有した状態から始まる構成を作らない。[`MountIsolation::establish`] が
///   PID 1 自身で mount namespace を分けることとの二重の防御）
fn validate_common(config: &IsolationConfig) -> Result<(), ExecError> {
    let violation = |r: ViolationReason| Err(ExecError::from_violation(r, None));
    if config.namespaces.is_empty() {
        return violation(ViolationReason::NoNamespaces);
    }
    if config.hostname.is_some() && !config.namespaces.contains(Namespace::Uts) {
        return violation(ViolationReason::HostnameWithoutUts);
    }
    if config.namespaces.contains(Namespace::Pid) && !config.namespaces.contains(Namespace::Mount) {
        return violation(ViolationReason::PidWithoutMount);
    }
    Ok(())
}

/// [`plan`] の本体（euid / egid を引数に取りテスト可能にした純関数）。
fn plan_for(config: &IsolationConfig, euid: u32, egid: u32) -> Result<IsolationPlan, ExecError> {
    validate_common(config)?;
    if !config.namespaces.contains(Namespace::User) {
        return Err(ExecError::from_violation(
            ViolationReason::UserNamespaceRequired,
            None,
        ));
    }
    if euid == 0 || egid == 0 {
        return Err(ExecError::from_violation(
            ViolationReason::HostRootIdentityMapping,
            None,
        ));
    }
    Ok(IsolationPlan {
        namespaces: config.namespaces,
        hostname: config.hostname.clone(),
        uid_mapping: IdMapping::single(euid),
        gid_mapping: IdMapping::single(egid),
        root_propagation: sys::RootPropagation::Private,
    })
}

/// [`plan_rootful_host_root`] の本体（euid を引数に取りテスト可能にした純関数）。
fn plan_rootful_for(config: &IsolationConfig, euid: u32) -> Result<RootfulHostRootPlan, ExecError> {
    validate_common(config)?;
    if config.namespaces.contains(Namespace::User) {
        return Err(ExecError::from_violation(
            ViolationReason::RootfulWithUserNamespace,
            None,
        ));
    }
    if euid != 0 {
        return Err(ExecError::from_violation(
            ViolationReason::RootfulRequiresRoot,
            None,
        ));
    }
    Ok(RootfulHostRootPlan {
        namespaces: config.namespaces,
        hostname: config.hostname.clone(),
    })
}

/// 既定経路の計画を作る（副作用なし）。拒否条件は共通検証（空・hostname に Uts なし・Pid に
/// Mount なし）に加え、`User` を含まない場合は `InvalidArgument`、euid / egid が 0 の場合は
/// `FailedPrecondition`（SEC-5）。
pub fn plan(config: &IsolationConfig) -> Result<IsolationPlan, ExecError> {
    plan_for(config, sys::effective_uid(), sys::effective_gid())
}

/// rootful 経路の計画を作る（副作用なし）。用途と権限条件は [`RootfulHostRootPlan`] を参照。
/// 共通検証に加え、`User` を含む場合は `InvalidArgument`、euid が 0 でない場合は
/// `FailedPrecondition`。
pub fn plan_rootful_host_root(config: &IsolationConfig) -> Result<RootfulHostRootPlan, ExecError> {
    plan_rootful_for(config, sys::effective_uid())
}

/// `/proc/self/<name>` へ内容を 1 回の write で書く（カーネルは map を 1 回しか受け付けない）。
fn write_proc_self(name: &str, content: &str, stage: IsolationStage) -> Result<(), ExecError> {
    let path = Path::new("/proc/self").join(name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|e| ExecError::from_io(&e, stage, name))?;
    file.write_all(content.as_bytes())
        .map_err(|e| ExecError::from_io(&e, stage, name))
}

/// 既定経路の計画に従い、呼び出しプロセスを namespace 分離する（CORE-1・SEC-5）。
///
/// 処理順: 実行 ID の再検証 → `unshare` を全フラグで 1 回 → `setgroups` deny・`uid_map`・
/// `gid_map` → （`Mount`）`/` を再帰 private 化 → （`Uts` かつ hostname）`sethostname`。
/// 契約はモジュール doc（シングルスレッド・PID 1 は次の子・失敗時はプロセス破棄）を参照。
///
/// 呼び出し元が non-dumpable（または判定できない）なら、`/proc/self/{setgroups,uid_map,gid_map}` が root 所有になり自分では
/// 書けない（`EACCES`）。そのときは範囲写像と同じ holder 経路で同じ 1 行を Direct で書く（呼び出し元は
/// non-dumpable のまま。契約は [`isolate_rootless_subordinate`]。CORE-6・SEC-5）。
pub fn isolate(plan: &IsolationPlan) -> Result<IsolationReport, ExecError> {
    isolate_with(plan, MapperCaller::Standalone)
}

/// [`isolate`] の本番 launcher の中間プロセス I 用（holder 経路の fork で stdio を flush しない）。
pub(crate) fn isolate_no_flush(plan: &IsolationPlan) -> Result<IsolationReport, ExecError> {
    isolate_with(plan, MapperCaller::Launcher)
}

fn isolate_with(plan: &IsolationPlan, caller: MapperCaller) -> Result<IsolationReport, ExecError> {
    // unshare 後の euid / egid は overflow id になるため、先に取得する。計画作成後に
    // setuid 等で ID が変わっていれば写像がずれるため、副作用の前に拒否する。
    let (euid, egid) = (sys::effective_uid(), sys::effective_gid());
    if euid != plan.uid_mapping.host_id || egid != plan.gid_mapping.host_id {
        return Err(ExecError::from_violation(
            ViolationReason::IdentityChanged,
            None,
        ));
    }
    // 判定できないときも holder 経路へ倒す（holder 経路は dumpable の呼び出し元でも同じ結果になる）。
    if !matches!(sys::is_dumpable(), Ok(true)) {
        let single = |m: IdMapping| IdMapSet::new(vec![m]).map_err(ExecError::from_rootless);
        let via_holder = SubordinateIsolationPlan {
            namespaces: plan.namespaces,
            hostname: plan.hostname.clone(),
            uid: single(plan.uid_mapping)?,
            gid: single(plan.gid_mapping)?,
            writer: IdMapWriter::Direct,
            timeout: rootless::DEFAULT_HELPER_TIMEOUT,
            euid,
            egid,
            root_propagation: plan.root_propagation,
        };
        isolate_rootless_subordinate_with(&via_holder, caller)?;
    } else {
        unshare_and_configure(
            plan.namespaces,
            plan.hostname.as_ref(),
            Some((plan.uid_mapping, plan.gid_mapping)),
            plan.root_propagation,
        )?;
    }
    Ok(IsolationReport {
        privilege: IsolationPrivilege::RootlessSingleId,
        namespaces: plan.namespaces,
        hostname: plan.hostname.clone(),
        uid_mapping: Some(plan.uid_mapping),
        gid_mapping: Some(plan.gid_mapping),
    })
}

/// rootful 経路の計画に従い、ホスト root 権限を保ったまま namespace 分離する（CORE-1・
/// CORE-7・CORE-9）。用途と権限条件は [`RootfulHostRootPlan`] を参照。
///
/// 処理順: euid 0 の再検証 → `unshare` を全フラグで 1 回 → （`Mount`）`/` を再帰 private 化
/// → （`Uts` かつ hostname）`sethostname`。user namespace は作らない。
pub fn isolate_rootful_host_root(plan: &RootfulHostRootPlan) -> Result<IsolationReport, ExecError> {
    if sys::effective_uid() != 0 {
        return Err(ExecError::from_violation(
            ViolationReason::RootfulRequiresRoot,
            None,
        ));
    }
    unshare_and_configure(
        plan.namespaces,
        plan.hostname.as_ref(),
        None,
        sys::RootPropagation::Private,
    )?;
    Ok(IsolationReport {
        privilege: IsolationPrivilege::RootfulHostRoot,
        namespaces: plan.namespaces,
        hostname: plan.hostname.clone(),
        uid_mapping: None,
        gid_mapping: None,
    })
}

/// 範囲写像付き rootless 経路の検証済み計画。[`plan_rootless_subordinate`] だけが作り、
/// [`isolate_rootless_subordinate`] だけが受け取る（CORE-6・SEC-5・TASK-40.2）。
///
/// user namespace を必ず含み、非 root の起動ユーザー（euid / egid）がコンテナ内 0 に写る
/// `/etc/subuid`・`/etc/subgid` 由来の範囲写像を持つ。ホスト root 起動・コンテナ 0 が起動ユーザー以外へ
/// 写る構成は計画の段階で拒否する。フィールドは非公開（検証を経ない組み立てを防ぐ）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubordinateIsolationPlan {
    namespaces: NamespaceSet,
    hostname: Option<Hostname>,
    uid: IdMapSet,
    gid: IdMapSet,
    writer: IdMapWriter,
    timeout: Duration,
    euid: u32,
    egid: u32,
    /// `Mount` を含むときの `/` の再帰的な伝播（[`IsolationPlan`] の同名の項目と同じ）。
    root_propagation: sys::RootPropagation,
}

impl SubordinateIsolationPlan {
    /// [`IsolationPlan::with_host_slave_root`] と同じ（範囲写像の経路）。
    pub(crate) fn with_host_slave_root(mut self, enabled: bool) -> Self {
        self.root_propagation = root_propagation_of(enabled);
        self
    }
}

/// [`isolate_rootless_subordinate`] の成功結果。[`IsolationReport`] は拡張できない型のため、
/// 別の型で包む（既存 API を壊さない）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootlessIsolationReport {
    /// 分離の結果（`privilege` は `RootlessSubordinateIds`。`uid_mapping` / `gid_mapping` はコンテナ 0 の行）。
    pub isolation: IsolationReport,
    /// 書き込み・読み戻し検証が済んだ UID/GID 写像の全体。
    pub id_maps: IdMapReport,
}

/// mapper の終了を待つ上限（応答受領後なので短い。REPAIR-5）。
const MAPPER_REAP_TIMEOUT: Duration = Duration::from_secs(5);

/// [`plan_rootless_subordinate`] の本体（euid / egid を引数に取りテスト可能にした純関数）。
///
/// 拒否条件: 共通検証（[`validate_common`]）・`User` 無し（`UserNamespaceRequired`）・euid / egid が 0
/// （`HostRootIdentityMapping`）・コンテナ 0 が起動ユーザー以外へ写る（`InvalidArgument`。
/// `rootless_mapping` の形に限る fail-closed）・`timeout` が `1..=60` 秒の外（`InvalidArgument`）。
fn plan_subordinate_for(
    config: &IsolationConfig,
    uid: IdMapSet,
    gid: IdMapSet,
    writer: IdMapWriter,
    timeout: Duration,
    euid: u32,
    egid: u32,
) -> Result<SubordinateIsolationPlan, ExecError> {
    validate_common(config)?;
    if !config.namespaces.contains(Namespace::User) {
        return Err(ExecError::from_violation(
            ViolationReason::UserNamespaceRequired,
            None,
        ));
    }
    if euid == 0 || egid == 0 {
        return Err(ExecError::from_violation(
            ViolationReason::HostRootIdentityMapping,
            None,
        ));
    }
    let invalid =
        |msg: &str| ExecError::new(ErrorCode::InvalidArgument, IsolationStage::Validate, msg);
    if uid.host_id_of(0) != Some(euid) || gid.host_id_of(0) != Some(egid) {
        return Err(invalid(
            "container root must map to the launching user's euid/egid",
        ));
    }
    if timeout < Duration::from_secs(1) || timeout > Duration::from_secs(60) {
        return Err(invalid("id map timeout must be within 1..=60 seconds"));
    }
    // 非特権（euid != 0。上で保証済み）の Direct は自 euid/egid への単一行のみ書ける。
    // 違反を mapper 側の拒否（CLONE_NEWUSER 実行後）まで持ち越さず、副作用前に弾く。
    if matches!(writer, IdMapWriter::Direct)
        && crate::rootless::check_direct_allowed(&uid, &gid, euid, egid).is_err()
    {
        return Err(invalid(
            "direct id map writer allows only a single mapping to the caller's own euid/egid; use the helper writer",
        ));
    }
    Ok(SubordinateIsolationPlan {
        namespaces: config.namespaces,
        hostname: config.hostname.clone(),
        uid,
        gid,
        writer,
        timeout,
        euid,
        egid,
        root_propagation: sys::RootPropagation::Private,
    })
}

/// 範囲写像付き rootless 経路の計画を作る（副作用なし。CORE-6・SEC-5・TASK-40.2）。
///
/// `uid` / `gid` は [`crate::rootless::rootless_mapping`] 等で作った検証済み写像、`writer` は
/// [`IdMapWriter::Direct`]（自 ID の単一行のみ）か [`IdMapWriter::Helper`]（範囲写像）。
/// 拒否条件: 共通検証・`User` 必須・非 root 起動・コンテナ 0 は起動ユーザーへ写すこと・
/// `timeout` は `1..=60` 秒。
pub fn plan_rootless_subordinate(
    config: &IsolationConfig,
    uid: IdMapSet,
    gid: IdMapSet,
    writer: IdMapWriter,
    timeout: Duration,
) -> Result<SubordinateIsolationPlan, ExecError> {
    plan_subordinate_for(
        config,
        uid,
        gid,
        writer,
        timeout,
        sys::effective_uid(),
        sys::effective_gid(),
    )
}

/// 中間プロセス I が、pod の user・ipc(と任意で network・uts・pid)namespace へ join して残りを分離する(CRI-2・CORE-3・NET-3・
/// SEC-1・SEC-5)。
///
/// 本番 launcher の中間プロセス(`launch_intermediate`)だけが、`NamespaceJoin` があるときに [`isolate`] /
/// [`isolate_rootless_subordinate`] の代わりに呼ぶ。`plan` は通常どおり検証済みの計画(`User`・`Ipc` を含む。
/// 権限モデルの写像と hostname を持つ)で、join では `User`・`Ipc` を作らず参加する。
///
/// 処理順: 実行 ID の再検証 → `setns(user)` → `setns(ipc)` → `setns(net)`(join に net があるとき。pod の userns が所有する
/// netns への参加で、`lo` は触らない〔保持役の責務〕) → `setns(uts)`(join に uts があるとき。hostname は保持役のものを
/// 共有し、ここでは付けない) → `setns(pid)`(join に pid があるとき。以後に fork する init だけが
/// 入る) → `/proc/self/{uid,gid}_map` を読み直し、計画の期待する
/// 写像と **完全一致** することを確かめる(不一致は `FailedPrecondition`。コンテナ内 root をホストの非特権 UID へ
/// 写す SEC-5 と `process.user` の照合の前提を、参加先の userns でも保つ) → 残りの namespace(pid・mount・uts。
/// 参加済みの pid・uts は除く)を `unshare` → `/` を再帰 private 化 → hostname(uts に参加したときは付けない)。
///
/// 前提: 単一スレッドで `fs_struct` を共有しない fork 子から呼ぶ(`setns(CLONE_NEWUSER)` の条件。満たさなければ
/// カーネルが `EINVAL`)。mapper・holder・`newuidmap` は使わない(写像は参加先に書き込み済み)。失敗したら
/// プロセスを破棄すること([`isolate`] と同じ)。
pub(crate) fn isolate_join(
    plan: IntermediatePlan<'_>,
    join: &crate::oci_runtime::NamespaceJoin,
) -> Result<(), ExecError> {
    let (euid, egid) = (sys::effective_uid(), sys::effective_gid());
    let (identity_ok, namespaces, hostname, uid, gid, root_propagation): (
        _,
        _,
        _,
        Vec<IdMapping>,
        Vec<IdMapping>,
        _,
    ) = match plan {
        IntermediatePlan::SingleId(p) => (
            euid == p.uid_mapping.host_id && egid == p.gid_mapping.host_id,
            p.namespaces,
            p.hostname.as_ref(),
            vec![p.uid_mapping],
            vec![p.gid_mapping],
            p.root_propagation,
        ),
        IntermediatePlan::Subordinate(p) => (
            euid == p.euid && egid == p.egid,
            p.namespaces,
            p.hostname.as_ref(),
            p.uid.entries().to_vec(),
            p.gid.entries().to_vec(),
            p.root_propagation,
        ),
    };
    if !identity_ok {
        return Err(ExecError::from_violation(
            ViolationReason::IdentityChanged,
            None,
        ));
    }
    // 呼び出し元が non-dumpable だった場合は、参加後も保つ(範囲写像の経路と同じ。資格情報の更新で dumpable が変わる環境でも
    // 戻す方向にだけ動かす。同じ uid のホスト側プロセスが ptrace・`/proc/<pid>/fd` で触れる窓を作らない)。
    let was_non_dumpable = matches!(sys::is_dumpable(), Ok(false));
    sys::setns_fd(join.user_fd(), NsFlag::User)
        .map_err(|e| ExecError::from_sys(e, IsolationStage::SetNs, "setns(user)"))?;
    if was_non_dumpable {
        sys::set_non_dumpable().map_err(|e| {
            ExecError::from_sys(e, IsolationStage::UserNamespaceMap, "PR_SET_DUMPABLE")
        })?;
    }
    sys::setns_fd(join.ipc_fd(), NsFlag::Ipc)
        .map_err(|e| ExecError::from_sys(e, IsolationStage::SetNs, "setns(ipc)"))?;
    let net_joined = if let Some(net) = join.net_fd() {
        sys::setns_fd(net, NsFlag::Net)
            .map_err(|e| ExecError::from_sys(e, IsolationStage::SetNs, "setns(net)"))?;
        true
    } else {
        false
    };
    // uts に参加したら hostname は付けない（付けると pod の他のコンテナの hostname まで書き換わる）。
    // start の `NamespaceJoin::paths_of` が併用を `InvalidArgument` で拒否済みで、ここは多重防御。
    let uts_joined = if let Some(uts) = join.uts_fd() {
        if hostname.is_some() {
            return Err(ExecError::new(
                ErrorCode::InvalidArgument,
                IsolationStage::SetNs,
                "hostname cannot be combined with a uts namespace join",
            ));
        }
        sys::setns_fd(uts, NsFlag::Uts)
            .map_err(|e| ExecError::from_sys(e, IsolationStage::SetNs, "setns(uts)"))?;
        true
    } else {
        false
    };
    // pid は最後に参加する。`setns(CLONE_NEWPID)` は呼び出し元自身を移さず、以後に fork する子（init）だけを
    // 参加先へ入れる（`unshare(CLONE_NEWPID)` と同じく `pid_for_children` が変わる）。
    let pid_joined = if let Some(pid) = join.pid_fd() {
        sys::setns_fd(pid, NsFlag::Pid)
            .map_err(|e| ExecError::from_sys(e, IsolationStage::SetNs, "setns(pid)"))?;
        true
    } else {
        false
    };
    verify_joined_id_maps(
        |kind| {
            let target = rootless::TargetPid::new(std::process::id())?;
            rootless::read_id_map_of(&rootless::ProcHandle::open(target)?, kind)
        },
        &uid,
        &gid,
    )?;
    let mut rest = namespaces.without(Namespace::User).without(Namespace::Ipc);
    if net_joined {
        rest = rest.without(Namespace::Net);
    }
    if pid_joined {
        rest = rest.without(Namespace::Pid);
    }
    if uts_joined {
        rest = rest.without(Namespace::Uts);
    }
    if !rest.is_empty() {
        unshare_and_configure(rest, hostname, None, root_propagation)?;
    }
    Ok(())
}

/// init user namespace 所有の pin 済み netns（固定済みの fd）へ、**user namespace を作る前に** `setns(CLONE_NEWNET)` で
/// 参加する（D12。NET-1・SEC-1・CORE-3）。
///
/// カーネルは参加先の netns を所有する user namespace（init）と呼び出し側の現在の user namespace の両方で `CAP_SYS_ADMIN`
/// を要求するため、コンテナの user namespace を作った後では `EPERM` になる。呼び出し元（中間プロセス I の `isolate`）は、
/// user namespace の作成・参加より前に本関数を呼ぶ。`CAP_SYS_ADMIN` を持たない構成（権限不足）は `EPERM` で
/// `PermissionDenied` となり、fail-closed に起動が失敗する。参加の直後に `/proc/thread-self/ns/net` の (dev, ino) が
/// `expected`（pin 時に固定した素性）と一致することを確かめる（取り違えの多重防御）。
///
/// 前提: 単一スレッドの fork 子から呼ぶ（`setns` は呼び出しスレッドの所属を変える）。失敗したらプロセスを破棄すること。
pub(crate) fn join_pinned_netns(
    fd: std::os::fd::BorrowedFd<'_>,
    expected: NetnsIdentity,
) -> Result<(), ExecError> {
    sys::setns_fd(fd, NsFlag::Net)
        .map_err(|e| ExecError::from_sys(e, IsolationStage::SetNs, "setns(pinned net)"))?;
    let joined = netns_sync::capture_baseline()?;
    if joined != expected {
        return Err(ExecError::new(
            ErrorCode::FailedPrecondition,
            IsolationStage::SetNs,
            "the joined network namespace does not match the pinned one",
        ));
    }
    Ok(())
}

/// 参加した user namespace の写像(`read` が返す `/proc/self/{uid,gid}_map` の内容)が、計画の期待値と完全一致する
/// ことを確かめる(SEC-5。pod の userns が別の権限モデル・別の範囲で作られていれば起動しない)。
fn verify_joined_id_maps(
    read: impl Fn(rootless::IdKind) -> Result<Vec<IdMapping>, RootlessError>,
    uid: &[IdMapping],
    gid: &[IdMapping],
) -> Result<(), ExecError> {
    for (kind, expected) in [(rootless::IdKind::Uid, uid), (rootless::IdKind::Gid, gid)] {
        let got = read(kind).map_err(|e| {
            ExecError::new(
                e.code,
                IsolationStage::UserNamespaceMap,
                "read the joined id map",
            )
        })?;
        if got != expected {
            return Err(ExecError::new(
                ErrorCode::FailedPrecondition,
                IsolationStage::UserNamespaceMap,
                "the pod user namespace id mapping does not match the expected mapping",
            ));
        }
    }
    Ok(())
}

/// 呼び出し元が `sys::fork_single_threaded` で fork した子 `pid` を、期限つきで待って回収する(REPAIR-5)。
///
/// `oci_runtime::image_rootfs` が subuid 所有の木を userns の中で消す子の回収に使う(SEC-5)。
/// 期限を超えたら未回収に限り `SIGKILL` して回収し `Timeout`。`ContainerChild` の構築は `exec` の外へ
/// 公開しない(任意の pid からハンドルを作れる入口を増やさない)ため、この関数が窓口になる。
pub(crate) fn wait_forked_child(pid: u32, timeout: Duration) -> Result<ChildExit, ExecError> {
    ContainerChild::spawned(pid).wait_timeout(timeout)
}

/// 同期チャネルの入出力エラーを写す（タイムアウトは `Timeout`、その他は `Internal`）。
fn sync_io_error(e: &std::io::Error, what: &str) -> ExecError {
    let code = match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => ErrorCode::Timeout,
        _ => ErrorCode::Internal,
    };
    ExecError::new(
        code,
        IsolationStage::UserNamespaceMap,
        format!("{what} failed: {e}"),
    )
}

/// 範囲写像付き rootless 経路の計画に従い、呼び出しプロセスを namespace 分離する（CORE-6・SEC-5）。
///
/// 処理順: 実行 ID の再検証 → 同期チャネルと holder(使い捨ての専用プロセス)の fork → holder が
/// `CLONE_NEWUSER` して dumpable になり READY を返す → mapper を fork(外側の user namespace に残る)→ mapper へ
/// go → mapper が **holder の pid** の `uid_map` / `gid_map` を書く（`newuidmap` / `newgidmap` 経由は
/// setuid ヘルパーで root 権限を代替）→ 応答（固定 3 バイト）を上限付き・タイムアウト付きで受領 →
/// 呼び出しプロセスが holder の pidfd で `setns(CLONE_NEWUSER)` して参加 → user namespace 内で uid / gid が 0 で、
/// holder と同じ namespace であることを確認 → holder へ release → holder と mapper を回収 →
/// 残りの namespace を分離（[`isolate`] と同じく `Mount` を含むときだけ `/` を再帰 private 化・hostname）。
///
/// 呼び出しプロセス自身は dumpable に **ならない**(写像の対象を holder に分けたため。同一 uid のホスト側
/// プロセスが ptrace・`/proc/<pid>/fd` で呼び出しプロセスの fd・制御フローに触れる窓がない。
/// `docs/design/rootless-id-map-holder.md`)。呼び出し元が non-dumpable ならその状態を保つ。
///
/// 契約:
/// - **機密をメモリに置いたまま呼ばないこと(CORE-6・SEC-5)**: holder は exec しない fork で、呼び出し時点の
///   メモリの COW 複製を持つ。`unshare` から release までの holder は dumpable なので、同じ uid のホスト側
///   プロセスが ptrace・`/proc/<holder>/mem` で読める。pidfd 経由の `setns` が対象の dumpable を要する
///   (`ptrace_may_access`。Linux v6.12 で確認)ため、window は release まで縮められない。棚卸しと残課題
///   (注入ファイルの secret 内容)は `docs/design/rootless-id-map-holder.md` §4
/// - 書き手が [`IdMapWriter::Helper`] のときは Linux 6.9 以降(pidfd のプロセスグループ送信)が要る。holder の期限切れ後に
///   helper が pid の再利用先へ書く残余を閉じる kill の手段が無い環境では、fork の前に副作用なしで
///   `FailedPrecondition` にする(CORE-6・SEC-5。fail-closed)。Direct は検査しない。本番の起動は Landlock
///   ABI 6(Linux 6.12 以降)を要求するため、launcher 経路では実質の制約は増えない
/// - シングルスレッドから呼ぶこと（holder・mapper の fork と `setns(CLONE_NEWUSER)` の制約。マルチスレッドは
///   副作用なしで `FailedPrecondition`）
/// - 失敗したプロセスは破棄すること（写像は write-once で戻せない。[`isolate`] と同じ）。holder と mapper は
///   どの失敗経路でも kill して回収する（ゾンビを残さない）。ただし holder の回収は、mapper と helper を
///   グループごと止めた後に限る（helper は holder を pid の数値で受け取るため）。止めたと言えない場合は
///   holder を kill だけして回収せず、ゾンビとして pid を保つ（CORE-6・SEC-5。fail-closed）
/// - holder・mapper は親の死を EOF で検知できない場合があるため、待ちは read タイムアウトで止める
///   （holder は `PDEATHSIG` を持たず、helper を含む全員の終了〔socket の EOF〕か期限で終わる。REPAIR-5）
pub fn isolate_rootless_subordinate(
    plan: &SubordinateIsolationPlan,
) -> Result<RootlessIsolationReport, ExecError> {
    isolate_rootless_subordinate_with(plan, MapperCaller::Standalone)
}

/// [`isolate_rootless_subordinate_with`] の呼び出し元の種類(holder・mapper の fork 前の flush と、失敗時の
/// mapper の扱いを決める。CORE-2・CORE-6・REPAIR-5)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MapperCaller {
    /// 公開 API([`isolate_rootless_subordinate`])。fork 前に stdio を flush し、失敗時は mapper を kill・回収する。
    Standalone,
    /// 本番 launcher の中間プロセス I(`isolate_rootless_subordinate_no_flush`)。flush せず、失敗時も mapper を
    /// kill・回収しない(呼び出し元の C が識別子の再探索で mapper と helper をまとめて回収する)。
    Launcher,
}

/// `caller` に応じた fork(Standalone は stdio を flush、Launcher は flush しない)。
fn fork_for<F: FnOnce() -> i32>(caller: MapperCaller, f: F) -> Result<u32, ExecError> {
    match caller {
        MapperCaller::Standalone => sys::fork_single_threaded(f, EXIT_SETUP_FAILED),
        MapperCaller::Launcher => sys::fork_single_threaded_no_flush(f, EXIT_SETUP_FAILED),
    }
    .map_err(|e| ExecError::from_sys(e, IsolationStage::Spawn, "fork"))
}

/// holder の release 待ちの余裕(holder が I の期限より先に諦めないための上乗せ)。
const HOLDER_SLACK: Duration = Duration::from_secs(5);

/// [`isolate_rootless_subordinate`] の本体。`caller` で fork 前の flush と失敗時の mapper の扱いを切り替える。
///
/// 本番 launcher の中間プロセス I は、C の stdio バッファを flush せずに複製した子である。I が flush すると
/// C の未出力分が二重に出て、flush が止まると期限も効かない(REPAIR-5)ため、launcher 経路は flush しない
/// (`isolate_rootless_subordinate_no_flush`)。holder・mapper は `_exit` で終わり stdout に書かないので、省いても
/// 二重出力は起きない(CORE-6)。
///
/// I は mapper の fork 直後(go の前)に holder へ mapper の pid を送る。holder は期限切れのとき、自分が終わる前に
/// mapper のセッション(helper を含む)を止めて pid の再利用の残余を閉じる(`rootless::holder_await_release`)。
/// holder は user namespace を作って保持するだけの使い捨てプロセスで、dumpable にするのは holder だけである
/// (`newuidmap` / `newgidmap` は対象の `/proc/<pid>` の所有者を検査し、non-dumpable な対象を拒否するため。
/// [`crate::rootless::run_userns_holder`])。holder は I の `comm`(起動識別子)を引き継ぐ。I が報告せずに死んだ場合も、
/// holder は helper を含む全員の終了(socket の EOF。`PDEATHSIG` は持たない)か期限で終わり、残っても C の
/// 識別子の再探索(`rescan_unreported_init`)が回収する(CORE-2)。
///
/// mapper は fork 直後に `setsid(2)` で自分のセッション(ID = mapper の pid)を作ってから写像に進む。mapper が
/// 起動する `newuidmap` / `newgidmap`(helper)はセッションを継承するため、mapper が helper を残して終了しても、
/// 未回収の mapper(ゾンビ)の pid を ID に持つセッションとして helper を特定できる(C の再探索の帰属の根拠。
/// CORE-2)。`setsid` に失敗した mapper は応答せずに終了する(helper を作らない。fail-closed)。
fn isolate_rootless_subordinate_with(
    plan: &SubordinateIsolationPlan,
    caller: MapperCaller,
) -> Result<RootlessIsolationReport, ExecError> {
    let (euid, egid) = (sys::effective_uid(), sys::effective_gid());
    if euid != plan.euid || egid != plan.egid {
        return Err(ExecError::from_violation(
            ViolationReason::IdentityChanged,
            None,
        ));
    }
    // helper を起動する前に、期限切れ後の kill の手段(pidfd のグループ送信。Linux 6.9 以降)があることを確かめる。
    // 無ければ holder の pid の再利用先へ helper が書く残余を閉じられないため、fork 前に拒否する。
    rootless::require_group_kill_for_helper(matches!(plan.writer, IdMapWriter::Helper(_)), || {
        let pidfd = sys::pidfd_open(std::process::id())?;
        sys::pidfd_group_signal_probe(std::os::fd::AsFd::as_fd(&pidfd))
    })
    .map_err(|e| ExecError::new(e.code, IsolationStage::UserNamespaceMap, e.message))?;
    let io_err = |e: &std::io::Error, what: &str| {
        ExecError::from_io(e, IsolationStage::UserNamespaceMap, what)
    };
    let (mut holder_sock, holder_end) =
        std::os::unix::net::UnixStream::pair().map_err(|e| io_err(&e, "socketpair"))?;
    let (mut mapper_sock, mapper_end) =
        std::os::unix::net::UnixStream::pair().map_err(|e| io_err(&e, "socketpair"))?;
    let parent_pid = std::process::id();
    let timeout = plan.timeout;

    // holder: 最初の fork(マルチスレッドはここで `FailedPrecondition`)。
    let release_wait = timeout * 3 + HOLDER_SLACK;
    let holder_pid = fork_for(caller, move || {
        // 診断は fork 後の子の中で作った unbuffered の stderr へ出す(バッファ付きは `_exit` で失われる)。
        rootless::run_userns_holder(
            parent_pid,
            holder_end,
            timeout,
            release_wait,
            MAPPER_REAP_TIMEOUT,
            &mut rootless::NonBlockingDiag(std::io::stderr()),
        )
    })?;
    // holder を fork した後は、どの失敗も下の回収の分岐を通す(`?` で早期 return すると holder・mapper が
    // ゾンビで残る。`ContainerChild` は drop で回収しない。CORE-2)。
    let holder = ContainerChild::spawned(holder_pid);
    let mut mapper: Option<ContainerChild> = None;

    let handshake = rootless_handshake(
        plan,
        caller,
        &holder,
        &mut holder_sock,
        &mut mapper_sock,
        mapper_end,
        &mut mapper,
    );
    drop(mapper_sock);
    drop(holder_sock);
    match handshake {
        // 応答(Ok)は mapper が helper を回収し終えた後にだけ届くため、ここで mapper を kill しても helper は残らない。
        Ok(()) => reap_after_handshake(&holder, mapper.as_ref(), |c, t| c.wait_timeout(t))?,
        Err(e) => {
            // helper(`newuidmap` / `newgidmap`)は holder を pid の数値で受け取る(shadow 4.13 は `fd:N` を受けない)。
            // holder を回収すると pid が解放されて再利用され得るため、helper がもう `/proc/<pid>` を開いて
            // 書けないことを確かめてから回収する(CORE-6・SEC-5)。mapper が居なければ helper も居ない。
            let helpers_stopped = mapper.as_ref().is_none_or(stop_mapper_and_helpers);
            if helpers_stopped {
                // holder は helper を持たず I の子として必ず回収できる。
                let _ = holder.kill_and_reap(MAPPER_REAP_TIMEOUT);
            } else {
                // helper を止めたと言えない間は holder を回収しない(止めるだけで、ゾンビの間は pid が保たれる)。
                // 公開 API ではゾンビが呼び出しプロセスの終了まで残り、launcher では I の終了で C へ再親付けされ、
                // C の識別子の再探索が helper の停止を確かめてから回収する(`rescan_unreported_init`。CORE-2)。
                let _ = holder.kill_keep_unreaped();
            }
            if let Some(m) = mapper {
                match caller {
                    // 公開 API: mapper を回収する(helper を止められなかった場合も、mapper 自身はゾンビで残さない)。
                    // 回収自体の失敗は元のエラーを優先する。
                    MapperCaller::Standalone => {
                        let _ = m.kill_and_reap(MAPPER_REAP_TIMEOUT);
                    }
                    // launcher の I: mapper を回収しない。止めた helper は mapper の死で C へ再親付けされ、識別子
                    // (`LaunchTag`)を持たない。未回収の mapper(ゾンビ)の pid が helper のセッション ID として帰属の
                    // 錨になり、`R` を受けた C が I の回収後に識別子で再探索して helper と mapper を回収する
                    // (`launch_intermediate`。CORE-2)。
                    MapperCaller::Launcher => drop(m),
                }
            }
            return Err(e);
        }
    }

    let rest = plan.namespaces.without(Namespace::User);
    if !rest.is_empty() {
        unshare_and_configure(rest, plan.hostname.as_ref(), None, plan.root_propagation)?;
    }
    let container_root = |host_id| IdMapping {
        container_id: 0,
        host_id,
        count: 1,
    };
    Ok(RootlessIsolationReport {
        isolation: IsolationReport {
            privilege: IsolationPrivilege::RootlessSubordinateIds,
            namespaces: plan.namespaces,
            hostname: plan.hostname.clone(),
            uid_mapping: Some(container_root(plan.euid)),
            gid_mapping: Some(container_root(plan.egid)),
        },
        id_maps: IdMapReport {
            uid: plan.uid.clone(),
            gid: plan.gid.clone(),
            writer: match plan.writer {
                IdMapWriter::Direct => WriterKind::Direct,
                IdMapWriter::Helper(_) => WriterKind::Helper,
            },
        },
    })
}

/// 握手が成功した後の holder・mapper の回収(CORE-6・SEC-5・REPAIR-5)。
///
/// [`isolate_rootless_subordinate_with`] の成功経路から呼ばれる。`wait` は本番では `ContainerChild::wait_timeout`
/// で、試験が失敗を注入する継ぎ目でもある。`wait_timeout` は期限切れなら自分で SIGKILL して回収するが、waitpid
/// の失敗・kill の失敗・SIGKILL 後も回収できなかった場合は子が残り得るため、待ちが Err になった子には
/// `kill_and_reap`(冪等。回収済みなら記録を返すだけ)で回収を試み直す。
///
/// 成功の応答は mapper が helper を回収し終えた後にだけ届くため、成功経路で mapper を kill・回収しても helper は
/// 残らず、launcher 経路でも安全である。「mapper を回収せず C の再探索に任せる」契約は失敗経路だけのもの。
/// 片方の待ちが失敗しても、もう片方の回収は試みる。戻り値のエラーは holder を優先する。
fn reap_after_handshake(
    holder: &ContainerChild,
    mapper: Option<&ContainerChild>,
    wait: impl Fn(&ContainerChild, Duration) -> Result<ChildExit, ExecError>,
) -> Result<(), ExecError> {
    let settle = |child: &ContainerChild| {
        let r = wait(child, MAPPER_REAP_TIMEOUT);
        if r.is_err() {
            // 回収の再試行(best-effort)。元のエラーを優先するため結果は捨てる。
            let _ = child.kill_and_reap(MAPPER_REAP_TIMEOUT);
        }
        r
    };
    let holder_exit = settle(holder);
    let mapper_exit = mapper.map(settle);
    holder_exit?;
    if let Some(r) = mapper_exit {
        r?;
    }
    Ok(())
}

/// 失敗の後始末で、mapper と、mapper が起動した helper(`newuidmap` / `newgidmap`)を止める(CORE-6・SEC-5)。
///
/// 1. mapper 自身へ `SIGKILL`(回収しない。未回収の子なので pid と、それを ID に持つプロセスグループは再利用されない)。
///    送達後の mapper は新しい helper を fork できない(fork は保留中の致死シグナルで失敗する)
/// 2. mapper のプロセスグループ(mapper が写像の前に `setsid` で作り、helper が継承する)へ `SIGKILL`。`ESRCH`
///    (グループが無い)は、mapper が `setsid` の前に止まった(helper を作っていない)ことを意味する
/// 3. mapper のセッションの全員(helper を含む)が終了した(ゾンビか、回収されて消えた)ことを期限つきで確かめる。
///    `SIGKILL` は送達と終了が同時でなく、実行中の syscall は `kill(2)` が戻った後も完了し得るため、終了を確かめて
///    から holder を回収する(以後 helper が `/proc/<holder の pid>` を開くことはない)
///
/// helper が止まったと言えるときだけ `true`。`false` なら呼び出し側は holder を回収しない(fail-closed)。
fn stop_mapper_and_helpers(mapper: &ContainerChild) -> bool {
    if !mapper.kill_keep_unreaped() {
        return false;
    }
    match sys::kill_process_group(mapper.pid(), sys::Signal::Kill) {
        Ok(()) => launch_intermediate::session_members_exited(mapper.pid(), MAPPER_REAP_TIMEOUT),
        Err(sys::SysError::Os(e)) if e == sys::ESRCH => true,
        Err(_) => false,
    }
}

/// 本番 launcher の中間プロセスが使う [`isolate_rootless_subordinate`](holder・mapper の fork 前に stdio を
/// flush しない。REPAIR-5・CORE-6)。
///
/// 公開版との違い: 失敗時に mapper を kill・回収しない。mapper(と helper)の回収は、`R` の報告を受けた C が
/// 中間プロセスの回収後に起動識別子の再探索(`rescan_unreported_init`)で行う(CORE-2)。holder は I の子として
/// どちらの版でも I が回収する。呼び出し元は、識別子を `comm` に設定した中間プロセスで、失敗を報告して終了すること。
/// 呼び出しプロセスは終始 dumpable にならない。
pub(crate) fn isolate_rootless_subordinate_no_flush(
    plan: &SubordinateIsolationPlan,
) -> Result<RootlessIsolationReport, ExecError> {
    isolate_rootless_subordinate_with(plan, MapperCaller::Launcher)
}

impl SubordinateIsolationPlan {
    /// 計画の gid 写像(本番 launcher が devpts の `gid=` の決定元として使う)。
    pub(crate) fn gid_map(&self) -> &IdMapSet {
        &self.gid
    }
}

/// `/proc/<pid>/ns/user`(`None` なら自プロセス)の同一性 (dev, ino)。
fn user_ns_identity(pid: Option<u32>) -> Result<(u64, u64), ExecError> {
    use std::os::unix::fs::MetadataExt as _;
    let path = match pid {
        Some(p) => format!("/proc/{p}/ns/user"),
        None => "/proc/self/ns/user".to_string(),
    };
    std::fs::metadata(&path)
        .map(|m| (m.dev(), m.ino()))
        .map_err(|e| {
            ExecError::from_io(&e, IsolationStage::UserNamespaceMap, "stat user namespace")
        })
}

/// [`isolate_rootless_subordinate`] の親側（holder の READY → mapper の fork → go → 応答 → holder の
/// user namespace へ `setns` → 自己検証 → holder へ release）。
///
/// 失敗時の holder・mapper の回収は呼び出し元が行う。途中で失敗しても回収できるよう、fork 済みの mapper は
/// `mapper` へ入れてから先へ進む。
///
/// `fs.suid_dumpable=1` のホストでも、`setns(CLONE_NEWUSER)` の `commit_creds` は呼び出しプロセスの dumpable を
/// 書き換えない(id が変わらず、参加先は呼び出し元の uid が所有する子 user namespace のため `cred_cap_issubset`
/// が真。Linux v6.12 `kernel/cred.c` で確認)。参加後の `set_non_dumpable` は多層防御として残す。
fn rootless_handshake(
    plan: &SubordinateIsolationPlan,
    caller: MapperCaller,
    holder: &ContainerChild,
    holder_sock: &mut std::os::unix::net::UnixStream,
    mapper_sock: &mut std::os::unix::net::UnixStream,
    mapper_end: std::os::unix::net::UnixStream,
    mapper: &mut Option<ContainerChild>,
) -> Result<(), ExecError> {
    use std::io::Read as _;

    let parent_pid = std::process::id();
    // 1. holder が user namespace を作って dumpable になるのを待つ(固定長・期限つき)。
    holder_sock
        .set_read_timeout(Some(plan.timeout))
        .map_err(|e| sync_io_error(&e, "set read timeout"))?;
    let mut buf = [0u8; rootless::MAPPER_REPLY_LEN];
    holder_sock
        .read_exact(&mut buf)
        .map_err(|e| sync_io_error(&e, "read the userns holder reply"))?;
    match MapperReply::decode(&buf).map_err(ExecError::from_rootless)? {
        MapperReply::Ok => {}
        MapperReply::Failed { code, stage } => {
            return Err(ExecError::new(
                code,
                IsolationStage::Unshare,
                format!("userns holder failed at {}", stage.as_str()),
            ));
        }
    }

    // 2. mapper(外側の user namespace に残る)を fork する。
    let (uid, gid, writer, timeout) = (
        plan.uid.clone(),
        plan.gid.clone(),
        plan.writer.clone(),
        plan.timeout,
    );
    let holder_pid = holder.pid();
    let mut mapper_end = Some(mapper_end);
    // holder の socket の相手側の複製を mapper に持たせ、mapper は各 helper の stdin へ複製を渡す。holder は全員が閉じる
    // (EOF)まで終了しないため、helper の実行中に holder の pid は解放されない(helper は pid の数値で受け取る。
    // `rootless::run_userns_holder`・CORE-6・SEC-5)。親の複製はクロージャと共に親側で閉じる。
    let mut keepalive = Some(std::os::fd::OwnedFd::from(
        holder_sock
            .try_clone()
            .map_err(|e| sync_io_error(&e, "duplicate the userns holder socket"))?,
    ));
    let mapper_pid = fork_for(caller, move || {
        let (Some(sock), Some(keepalive)) = (mapper_end.take(), keepalive.take()) else {
            return EXIT_SETUP_FAILED;
        };
        // helper の帰属を mapper の終了後も保つため、写像の前に自分のセッションを作る(上の doc。CORE-2)。
        if sys::new_session().is_err() {
            return EXIT_SETUP_FAILED;
        }
        // 診断は fork 後の子の中で作った unbuffered の stderr へ出す(バッファ付きは `_exit` で失われる)。
        rootless::run_id_map_mapper(
            &rootless::MapperRequest {
                target: holder_pid,
                expected_parent: parent_pid,
                uid: &uid,
                gid: &gid,
                writer: &writer,
                timeout,
            },
            sock,
            Some(keepalive),
            &mut rootless::NonBlockingDiag(std::io::stderr()),
        )
    })?;
    *mapper = Some(ContainerChild::spawned(mapper_pid));

    // holder へ mapper の pid を渡す(go の前)。holder は期限切れのとき、自分が終わる前に mapper の
    // セッション(helper を含む)を止めて pid の再利用を防ぐ。helper はまだ存在しないので、書けなければ失敗にする。
    holder_sock
        .set_write_timeout(Some(plan.timeout))
        .map_err(|e| sync_io_error(&e, "set write timeout"))?;
    let mapper_pid_frame = rootless::MapperPid::new(mapper_pid)
        .map(|p| rootless::HolderControl::MapperPid(p).encode())
        .map_err(ExecError::from_rootless)?;
    holder_sock
        .write_all(&mapper_pid_frame)
        .map_err(|e| sync_io_error(&e, "send the mapper pid to the userns holder"))?;
    // holder が錨を確保した応答を期限つきで待つ。write_all の成功はフレームが socket に入っただけで、holder が
    // 錨を開けた保証にならない。受けるまで go を送らない(helper を起動させない。CORE-6・SEC-5)。
    holder_sock
        .set_read_timeout(Some(plan.timeout))
        .map_err(|e| sync_io_error(&e, "set read timeout"))?;
    let mut anchor_buf = [0u8; rootless::MAPPER_REPLY_LEN];
    holder_sock
        .read_exact(&mut anchor_buf)
        .map_err(|e| sync_io_error(&e, "read the userns holder anchor reply"))?;
    match MapperReply::decode(&anchor_buf).map_err(ExecError::from_rootless)? {
        MapperReply::Ok => {}
        MapperReply::Failed { code, stage } => {
            return Err(ExecError::new(
                code,
                IsolationStage::UserNamespaceMap,
                format!(
                    "userns holder could not anchor the mapper at {}",
                    stage.as_str()
                ),
            ));
        }
    }

    // 3. 参加先の同一性を、参加する前(元の namespace から)に記録する。
    let before = user_ns_identity(None)?;
    let holder_ns = user_ns_identity(Some(holder_pid))?;
    if holder_ns == before {
        return Err(ExecError::new(
            ErrorCode::Internal,
            IsolationStage::UserNamespaceMap,
            "the userns holder did not create a new user namespace",
        ));
    }

    // 4. go → 応答(Helper は uid / gid で 2 回実行するため、応答待ちの上限は 2 × timeout + 1s)。
    mapper_sock
        .set_write_timeout(Some(plan.timeout))
        .map_err(|e| sync_io_error(&e, "set write timeout"))?;
    mapper_sock
        .write_all(&[rootless::MAPPER_GO])
        .map_err(|e| sync_io_error(&e, "send go signal to the id map mapper"))?;
    mapper_sock
        .set_read_timeout(Some(plan.timeout * 2 + Duration::from_secs(1)))
        .map_err(|e| sync_io_error(&e, "set read timeout"))?;
    let mut buf = [0u8; rootless::MAPPER_REPLY_LEN];
    mapper_sock
        .read_exact(&mut buf)
        .map_err(|e| sync_io_error(&e, "read the id map mapper reply"))?;
    match MapperReply::decode(&buf).map_err(ExecError::from_rootless)? {
        MapperReply::Ok => {}
        MapperReply::Failed { code, stage } => {
            return Err(ExecError::new(
                code,
                IsolationStage::UserNamespaceMap,
                format!("id map mapper failed at {}", stage.as_str()),
            ));
        }
    }

    // 5. holder の user namespace へ参加する。呼び出し元が non-dumpable だった場合は、参加後も保つ
    //    (資格情報の更新で dumpable が変わる環境があっても、戻す方向にだけ動かす)。
    let was_non_dumpable = matches!(sys::is_dumpable(), Ok(false));
    let pidfd = holder.pidfd().ok_or_else(|| {
        ExecError::new(
            ErrorCode::FailedPrecondition,
            IsolationStage::UserNamespaceMap,
            "pidfd of the userns holder is unavailable (Linux 5.3+ required)",
        )
    })?;
    sys::setns_pidfd(pidfd, &[NsFlag::User])
        .map_err(|e| ExecError::from_sys(e, IsolationStage::Unshare, "setns(CLONE_NEWUSER)"))?;
    if was_non_dumpable {
        sys::set_non_dumpable().map_err(|e| {
            ExecError::from_sys(e, IsolationStage::UserNamespaceMap, "PR_SET_DUMPABLE")
        })?;
    }
    // 写像の照合は mapper 側（親の user namespace の外側）が `apply_id_maps_to` の読み戻しで済ませ、
    // Ok 応答はその検証通過を意味する。分離先の namespace から /proc/self/{uid,gid}_map を読むと
    // lower ID が読み手基準（opener の user namespace）で表示され、外側の ID と直接比較できない
    // ため、ここでは比較せず、holder と同じ namespace に入ったことと、namespace 内で uid / gid が 0 に
    // なったことだけを確かめる(fail-closed)。
    if user_ns_identity(None)? != holder_ns {
        return Err(ExecError::new(
            ErrorCode::Internal,
            IsolationStage::UserNamespaceMap,
            "the joined user namespace is not the userns holder's",
        ));
    }
    if sys::effective_uid() != 0 || sys::effective_gid() != 0 {
        return Err(ExecError::new(
            ErrorCode::Internal,
            IsolationStage::UserNamespaceMap,
            "uid/gid inside the user namespace is not 0 after mapping",
        ));
    }

    // 6. 参加が済んだので holder を解放する(best effort。応答しなくても呼び出し元が回収する)。
    let _ = holder_sock.set_write_timeout(Some(plan.timeout));
    let _ = holder_sock.write_all(&rootless::HolderControl::Release.encode());
    Ok(())
}

/// 両経路に共通する副作用部（検証済みの計画からだけ呼ぶ）。
fn unshare_and_configure(
    namespaces: NamespaceSet,
    hostname: Option<&Hostname>,
    mappings: Option<(IdMapping, IdMapping)>,
    root_propagation: sys::RootPropagation,
) -> Result<(), ExecError> {
    sys::unshare_namespaces(&namespaces.flags())
        .map_err(|e| ExecError::from_sys(e, IsolationStage::Unshare, "unshare"))?;

    if let Some((uid, gid)) = mappings {
        // 非特権の gid_map 書き込みには setgroups の deny が先に必要。
        write_proc_self("setgroups", "deny", IsolationStage::SetGroups)?;
        write_proc_self("uid_map", &uid.to_map_line(), IsolationStage::UidMap)?;
        write_proc_self("gid_map", &gid.to_map_line(), IsolationStage::GidMap)?;
    }

    // Loopback モード（NET-6）: 新しい netns は `lo` が down で生まれ、down のままだと自己宛て配送が
    // 落ちる。netns を所有する user namespace の全 capability が使える今のうちに up にする。
    // 範囲写像の経路では holder の user namespace へ `setns` した後の `rest` の unshare で来るため、この 1 か所で
    // 両経路を満たす。pin はしない（netns は PID 1 と一緒に消える）。
    if namespaces.contains(Namespace::Net) {
        sys::set_loopback_up().map_err(|e| {
            ExecError::from_sys(
                e,
                IsolationStage::LoopbackUp,
                "bring the loopback interface up",
            )
        })?;
    }

    if namespaces.contains(Namespace::Mount) {
        sys::mount_root_recursive(root_propagation).map_err(|e| {
            let what = match root_propagation {
                sys::RootPropagation::Private => "mount(MS_PRIVATE)",
                sys::RootPropagation::Slave => "mount(MS_SLAVE)",
            };
            ExecError::from_sys(e, IsolationStage::MountPrivate, what)
        })?;
    }

    if let Some(hostname) = hostname {
        sys::set_hostname(hostname.as_str().as_bytes())
            .map_err(|e| ExecError::from_sys(e, IsolationStage::SetHostname, "sethostname"))?;
    }
    Ok(())
}

/// `rootfs` 配下の `target` に procfs をマウントする。新しい PID namespace の PID 1 側で呼ぶ。
///
/// pivot_root を行う場合は、pivot 前に [`prepare_rootfs`] が rootfs 配下へ procfs をマウントする
/// ため、通常は本関数を pivot の前後で追加に呼ぶ必要はない（pivot 後に `mount_proc(&iso, "/",
/// "/proc")` を呼ぶことは、pivot 前に rootfs/proc をマウント済みなら可能だが、rootless では
/// 旧 root を切り離した後の新規 procfs マウントは拒否され得る）。
///
/// launch 経路の pivot 後に呼んではならない。`readonly_paths`・`masked_paths` が pivot 前に載せた読み取り専用化と
/// 覆いを新しい procfs が覆い隠し、保護が効かなくなる（SEC-2・ESC-04）。本番経路は呼ばず、呼び出し元は
/// 結合試験だけである。コンテナ内からは seccomp の mount 拒否と `CAP_SYS_ADMIN` の除去でマウントできない。
///
/// マウント前に次をすべて検証し、1 つでも満たさなければ副作用なしで拒否する（fail-closed。
/// security.md「rootfs の外へ書き込める経路を作らない」）。
///
/// - 呼び出し側が [`MountIsolation::establish`] で得た証跡を提示し、呼び出し直前の状態が
///   証跡と一致する（PID 1 であること・呼び出しスレッドの mount / PID namespace が作成時と
///   同じこと）。証跡を受け取った親・PID 1 が fork した子・別スレッドからの呼び出しは拒否する
/// - `rootfs` / `target` は絶対パスで NUL・`..` を含まず、`target` は `rootfs` より下の専用ディレクトリ
///   （`target == rootfs` は拒否）
/// - `/` から `rootfs` までを `openat(O_PATH|O_DIRECTORY|O_NOFOLLOW)` で 1 要素ずつ辿って rootfs を
///   fd で固定し（rootfs 自体・祖先に symlink・非ディレクトリがあれば拒否）、続けて**その rootfs の
///   fd を起点に** `target` の残りの要素を同様に辿る（`open_dir_beneath`）。パスを別の操作で
///   解決し直さないため、検証後に祖先を改名・差し替えられても、固定した rootfs の外へは出ない
///   （TOCTOU の防止）。マウントは `/proc/thread-self/fd/N` 経由で同じ実体に対して行う。
///   O_PATH のため祖先に要るのは search（実行）権限だけで、user namespace 内から読み取り不可・
///   実行可のホスト側ディレクトリを辿れる
/// - 固定した fd が属するマウント（`/proc/thread-self/fdinfo/N` の `mnt_id`）の propagation が
///   `shared` でない（mount namespace 分離済みで `MS_PRIVATE` 化されていること。shared の
///   ままではマウントがホストへ伝播する）。パス文字列ではなく fd で判定し、検証と実マウント
///   の対象を一致させる
pub fn mount_proc(
    isolation: &MountIsolation,
    rootfs: &Path,
    target: &Path,
) -> Result<(), ExecError> {
    isolation.verify_caller(IsolationStage::MountProc)?;
    mount_proc_verified(rootfs, target)
}

/// [`mount_proc`] の証跡検証後の本体（パス検証 → fd 固定 → propagation 検査 → マウント）。
/// 証跡を取らないため、単体テストは証跡を偽造せずにパス検証を直接確かめられる（最終段の
/// `mount(2)` はテストビルドでは dry-run）。
fn mount_proc_verified(rootfs: &Path, target: &Path) -> Result<(), ExecError> {
    let violation = |r: ViolationReason, p: &Path| ExecError::from_violation(r, Some(p));
    for p in [rootfs, target] {
        if !p.is_absolute() {
            return Err(violation(ViolationReason::PathNotAbsolute, p));
        }
        if p.as_os_str().as_bytes().contains(&0) {
            return Err(violation(ViolationReason::PathContainsNul, p));
        }
        if p.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(violation(ViolationReason::PathParentComponent, p));
        }
    }
    let rel = target
        .strip_prefix(rootfs)
        .map_err(|_| violation(ViolationReason::TargetOutsideRootfs, target))?;
    // rootfs 自体をマウント先にすると rootfs 全体を procfs で覆えるため、専用の下位ディレクトリを要求する。
    let names: Vec<&OsStr> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n),
            _ => None,
        })
        .collect();
    if names.is_empty() {
        return Err(violation(ViolationReason::TargetIsRootfs, target));
    }
    // `/` から rootfs まで 1 要素ずつ開いて rootfs を fd で固定し、その fd を起点に target を
    // 辿る（検証と使用を同じ解決で行い、別の操作でパスを解決し直さない = TOCTOU の防止）。
    // 以後の判定・マウントはこの fd 経由でのみ行う。
    let dir = open_dir_beneath(rootfs, &names)?;
    mount_proc_at_dir(&dir, target, IsolationStage::MountProc)
}

/// 固定済みの `dir`（マウント先ディレクトリの O_PATH fd）へ procfs をマウントする共通の後半
/// （propagation 検査 → 移動検査 → `/proc/thread-self/fd/N` 経由のマウント）。
///
/// [`mount_proc_verified`] と `rootfs` の `prepare_rootfs`（新しい mount top 起点で開いた
/// `rootfs/proc`）が共有する。`target` は fd が今指しているはずのパス（移動検査と違反記録の
/// 対象。呼び出し側が渡したパスのみ）、`stage` は失敗を記録する段。
fn mount_proc_at_dir(dir: &OwnedFd, target: &Path, stage: IsolationStage) -> Result<(), ExecError> {
    let violation = |r: ViolationReason, p: &Path| ExecError::from_violation_at(r, Some(p), stage);
    if mount_is_shared(dir, stage)? {
        return Err(violation(ViolationReason::TargetOnSharedMount, target));
    }
    // fd 固定後に別プロセスがマウント先（または祖先）を改名・移動していないかを、マウント
    // 直前に fd の現在の位置で確かめ、移動・削除されていれば拒否する。
    // 残る窓（この確認から mount(2) まで）で移動された場合も、マウントは establish が作った
    // 呼び出しスレッド専用の mount namespace（shared でないことを上で確認済み）に閉じ、
    // ホストや外側の namespace へは伝播しない。rootfs の外に残るマウントは
    // pivot_root で旧ルートごと切り離される。
    if !fd_still_at(dir, target) {
        return Err(violation(ViolationReason::TargetMoved, target));
    }
    // fd が指す実体へマウントする（`/proc/thread-self/fd/N` は fd の dentry へ解決される）。
    // `establish` は呼び出しスレッドだけを新しい mount namespace へ移すため、パス解決・
    // mountinfo の参照はスレッドグループの代表（`/proc/self`）ではなく呼び出しスレッドで行う。
    // 数値だけから組む文字列のため NUL は含まれ得ない（失敗は内部エラー扱い）。
    let c_target =
        CString::new(format!("/proc/thread-self/fd/{}", dir.as_raw_fd())).map_err(|_| {
            ExecError::new(
                ErrorCode::Internal,
                stage,
                "failed to build the fd path of the proc mount target",
            )
        })?;
    mount_proc_syscall(&c_target).map_err(|e| ExecError::from_sys(e, stage, "mount(proc)"))
}

/// [`mount_proc`] の最終段（`mount(2)`）。本番ビルドでは [`sys::mount_proc_at`] を呼ぶ。
#[cfg(not(test))]
fn mount_proc_syscall(target: &std::ffi::CStr) -> Result<(), SysError> {
    sys::mount_proc_at(target)
}

/// テストビルドの dry-run 差し込み点。`mount(2)` を呼ばず、渡されたマウント先をスレッド
/// ローカルに記録するだけにする。単体テストは証跡の検証を経ない `mount_proc_verified` を
/// 直接呼ぶため、将来パス検証が後退しても root 実行のテストからホストへ `mount(2)` が
/// 届かないことを cfg で構造的に保証する。
#[cfg(test)]
fn mount_proc_syscall(target: &std::ffi::CStr) -> Result<(), SysError> {
    tests::DRY_RUN_MOUNTS.with(|m| m.borrow_mut().push(target.to_string_lossy().into_owned()));
    Ok(())
}

/// `/` から `rootfs`（絶対パス）の各要素を 1 要素ずつ `O_PATH|O_DIRECTORY|O_NOFOLLOW` で開いて
/// rootfs を fd で固定し、続けてその fd を起点に `names` を同様に開き、最後の要素の fd を返す
/// （副作用なし）。
///
/// [`mount_proc`] のマウント先固定と、`oci_runtime` の start が bundle 配下の rootfs を固定する
/// `RootfsDir::pin`（TASK-29.3。`rootfs` に bundle、`names` に bundle から rootfs までの要素を渡す）に
/// 使う。各要素は直前の fd を起点に開くため、途中の要素を
/// symlink へ差し替えても、祖先を改名しても、辿る実体は固定した rootfs の中に留まる。O_PATH は
/// 読み取り権限を要求しないため、実行権限のみの祖先（`CLONE_NEWUSER` 後のホスト所有
/// ディレクトリ等）も辿れる。
/// `RootfsDir::pin` は `PathSymlinkOrNotDirectory`・`PathMissing` の違反だけを `RootfsPinError` で運び、
/// exec の経路が層 `mount` に記録する。
///
/// 拒否は違反記録付きの `InvalidArgument`:
/// - rootfs 側（対象は `rootfs`）: symlink・非ディレクトリ → `RootfsSymlinkOrNotDirectory`、
///   不在 → `RootfsMissing`
/// - rootfs より下（対象は `rootfs` と `names` を連結したマウント先）: symlink・非ディレクトリ
///   → `PathSymlinkOrNotDirectory`、不在 → `PathMissing`、NUL → `PathContainsNul`
///
/// search 権限不足（`PermissionDenied`）等のその他の errno はシステムエラー（違反記録なし）。
pub(crate) fn open_dir_beneath(rootfs: &Path, names: &[&OsStr]) -> Result<OwnedFd, ExecError> {
    let mut cur = pin_rootfs(rootfs)?.dir;
    // 2 段目: 固定した rootfs の fd を起点にマウント先を辿る。
    for name in names {
        let c = c_name(rootfs, names, name, true)?;
        cur = sys::open_dir_path_nofollow(Some(cur.as_fd()), &c)
            .map_err(|e| open_error(e, true, rootfs, names))?;
    }
    Ok(cur)
}

/// pivot_root 直後の `/` を起点に、`wd` を 1 要素ずつ symlink 非追従で辿って作業ディレクトリへ移る
/// （`process.cwd` の適用。OCI-1・TASK-29・SEC-1）。
///
/// `process::run_pre_pivot` が `pivot_root` の直後・ステージ列の前に呼ぶ。手順:
///
/// 1. `/` を開き、マウント ID が `report.new_root_mnt_id`（pivot が作った新 root）と一致することを確かめる
/// 2. `wd` の各要素を、直前の fd を起点に `O_PATH|O_DIRECTORY|O_NOFOLLOW` で開く（`/proc/self/fd/N` などの
///    magic link も symlink なので拒否される。継承 fd 経由の脱出を作らない）
/// 3. 最後の fd へ `fchdir` する
///
/// `Root` は何もしない（pivot_root が cwd を根にしている）。2 の契約と errno の写像は [`open_working_dir`]。
pub(crate) fn enter_working_dir(
    report: &PivotReport,
    wd: &crate::oci_runtime::ContainerWorkingDir,
) -> Result<(), ExecError> {
    const STAGE: IsolationStage = IsolationStage::WorkingDir;
    if wd.is_root() {
        return Ok(());
    }
    let root = sys::open_dir_path_nofollow(None, c"/")
        .map_err(|e| working_dir_error(e, "cannot open the container root"))?;
    if fd_mount_id(&root, STAGE)? != report.new_root_mnt_id {
        return Err(ExecError::new(
            ErrorCode::FailedPrecondition,
            STAGE,
            "/ is not the root prepared by pivot_root",
        ));
    }
    let dir = open_working_dir(root.as_fd(), wd)?;
    change_to_working_dir(dir.as_ref().unwrap_or(&root).as_fd())
}

/// 照合済みの `root` から `wd` を 1 要素ずつ symlink 非追従で開く（launch と exec の共用。OCI-1・SUP-6・SEC-1）。
///
/// - 前提: `root` は呼び出し側がコンテナの `/` と照合した fd
/// - 戻り値: 作業ディレクトリの fd。`wd` が根なら `None`（`root` をそのまま使う）
/// - エラー（段 `WorkingDir`）: 不在は `NotFound`、非ディレクトリ・symlink は `InvalidArgument`（Docker / runc と異なり
///   追従しない。REPAIR-3）、`EACCES`・`EPERM` は `PermissionDenied`、その他は `Internal`。message にパス・errno を含めない
pub(crate) fn open_working_dir(
    root: BorrowedFd<'_>,
    wd: &crate::oci_runtime::ContainerWorkingDir,
) -> Result<Option<OwnedFd>, ExecError> {
    let mut cur: Option<OwnedFd> = None;
    for name in wd.components() {
        let c = CString::new(name.as_bytes()).map_err(|_| {
            ExecError::new(
                ErrorCode::InvalidArgument,
                IsolationStage::WorkingDir,
                "the working directory contains an invalid component",
            )
        })?;
        let parent = cur.as_ref().map_or(root, |fd| fd.as_fd());
        let next = sys::open_dir_path_nofollow(Some(parent), &c).map_err(|e| {
            working_dir_error(
                e,
                "the working directory is missing, not a directory, or a symlink",
            )
        })?;
        cur = Some(next);
    }
    Ok(cur)
}

/// [`open_working_dir`] が開いた fd へ cwd を移す。
pub(crate) fn change_to_working_dir(dir: BorrowedFd<'_>) -> Result<(), ExecError> {
    sys::change_dir_fd(dir)
        .map_err(|e| working_dir_error(e, "cannot change to the working directory"))
}

/// 作業ディレクトリの段の errno を写す（契約は [`open_working_dir`]）。
fn working_dir_error(e: SysError, what: &'static str) -> ExecError {
    let code = match e {
        SysError::Os(sys::ENOENT) => ErrorCode::NotFound,
        SysError::Os(sys::ENOTDIR) | SysError::Os(sys::ELOOP) => ErrorCode::InvalidArgument,
        other => errno_to_code(other),
    };
    ExecError::new(code, IsolationStage::WorkingDir, what)
}

/// [`make_root_read_only`] の結果。将来の拡張（ステージ列・監査ログ）に備えて非網羅の構造体にする。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) struct RootReadOnlyReport {
    /// `/` のマウントが `ST_RDONLY` であることを `fstatfs(2)` で事後検証済みか。成功時は常に真。
    pub(crate) verified_read_only: bool,
    /// 属性を足しただけで `nodev`が落ちていないことを同じ `fstatfs(2)` で確認済みか。成功時は常に真。
    pub(crate) nodev_kept: bool,
}

/// `root.readonly=true` の適用: pivot 直後の `/`（新 root の mount top）を読み取り専用にする
/// （OCI の `root.readonly`。CORE-5・SEC-1・SUP-12）。
///
/// `process::run_pre_pivot` が `pivot_root` の直後・`enter_working_dir` の前に、`PrePivotSetup::root_readonly`
/// が真のときだけ呼ぶ（pivot 前の段は rootfs へ書き込むため、これらより後でなければならない）。ステージ列
/// （capability 削減・Landlock・seccomp）より前に走るので、既定の seccomp が拒否する `mount_setattr(2)` を
/// 許可する必要はない。手順:
///
/// 1. `/` を `O_PATH|O_NOFOLLOW` で開き、マウント ID が `report.new_root_mnt_id` と一致することを確かめる
/// 2. その fd へ `mount_setattr(MOUNT_ATTR_RDONLY)` を非再帰で足す。`MS_REMOUNT|MS_BIND` ではなく属性の
///    追加だけにするのは、`nodev`を言い直さずに済み、user namespace 内でロックされた
///    `nosuid`/`nodev`/`noexec` を落とそうとして `EPERM` になる事態を避けるため（rootless でも成り立つ）
/// 3. `fstatfs(2)` で `ST_RDONLY` と `ST_NODEV` の両方が立っていることを事後検証する
///
/// 非再帰のため `/proc`・`/dev` 系・tmpfs・注入・bind・保護パスの各マウントは自分の属性のまま（OCI の意味論）。
/// `ENOSYS`（5.12 未満）を含むあらゆる失敗は fail-closed で起動を失敗させ、`mount(2)` への縮退や
/// 「ro なしで起動」の分岐は作らない。エラーの message は固定文言でパス・errno を含めない。
pub(crate) fn make_root_read_only(report: &PivotReport) -> Result<RootReadOnlyReport, ExecError> {
    const STAGE: IsolationStage = IsolationStage::RootReadOnly;
    let root = sys::open_dir_path_nofollow(None, c"/")
        .map_err(|e| ExecError::from_sys(e, STAGE, "openat(/)"))?;
    if fd_mount_id(&root, STAGE)? != report.new_root_mnt_id {
        return Err(ExecError::new(
            ErrorCode::FailedPrecondition,
            STAGE,
            "/ is not the root prepared by pivot_root",
        ));
    }
    root_read_only_syscall(root.as_fd())
        .map_err(|e| ExecError::from_sys(e, STAGE, "mount_setattr(MOUNT_ATTR_RDONLY)"))?;
    // dry-run（`cfg(test)`）では実マウントが無く、ホストの `/` の属性で結果が揺れるため検証しない。
    if !cfg!(test) {
        let flags = sys::mount_flags(root.as_fd())
            .map_err(|e| ExecError::from_sys(e, STAGE, "fstatfs(/)"))?;
        check_root_read_only_flags(flags)?;
    }
    Ok(RootReadOnlyReport {
        verified_read_only: true,
        nodev_kept: true,
    })
}

/// 読み取り専用化の事後検証（純関数。fail-closed）。`ST_RDONLY` と `ST_NODEV` の両方が要る
/// （`ST_VALID` が無い値は判定不能として拒否）。
fn check_root_read_only_flags(flags: sys::MountFlags) -> Result<(), ExecError> {
    const STAGE: IsolationStage = IsolationStage::RootReadOnly;
    if !flags.is_valid() {
        return Err(ExecError::new(
            ErrorCode::Internal,
            STAGE,
            "cannot verify the root mount flags",
        ));
    }
    if !flags.is_read_only() {
        return Err(ExecError::new(
            ErrorCode::FailedPrecondition,
            STAGE,
            "the root mount is not read-only after mount_setattr",
        ));
    }
    if !flags.is_nodev() {
        return Err(ExecError::new(
            ErrorCode::FailedPrecondition,
            STAGE,
            "the root mount lost nodev while becoming read-only",
        ));
    }
    Ok(())
}

/// `/` の mount top を fd 起点で読み取り専用にする。本番ビルドでは [`sys::set_mount_read_only`]。
#[cfg(not(test))]
fn root_read_only_syscall(root: std::os::fd::BorrowedFd<'_>) -> Result<(), SysError> {
    sys::set_mount_read_only(root)
}

/// dry-run: `mount_setattr(2)` を呼ばず、呼ばれた回数と本番と同じ引数の組を記録する。
#[cfg(test)]
fn root_read_only_syscall(_root: std::os::fd::BorrowedFd<'_>) -> Result<(), SysError> {
    ROOT_READ_ONLY_CALLS.with(|c| c.borrow_mut().push(sys::read_only_call_params()));
    Ok(())
}

/// dry-run が記録する `mount_setattr(2)` の引数の組（[`sys::read_only_call_params`] と同形）。
#[cfg(test)]
type ReadOnlyCallParams = (u64, u64, u64, u64, u32, usize);

#[cfg(test)]
thread_local! {
    static ROOT_READ_ONLY_CALLS: std::cell::RefCell<Vec<ReadOnlyCallParams>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// [`pin_rootfs`] の結果。
struct PinnedRootfs {
    /// rootfs の親ディレクトリの fd（rootfs が `/` のときは `None`）。bind mount 後に同じ
    /// 親・同じ名前から開き直して新しい mount top を得るために保持する。
    parent: Option<OwnedFd>,
    /// rootfs の末尾要素名（`parent` があるときだけ `Some`）。
    leaf: Option<CString>,
    /// 固定した rootfs 自体の fd。
    dir: OwnedFd,
}

/// `/` から `rootfs` までを 1 要素ずつ開いて固定する（[`open_dir_beneath`] の 1 段目）。
/// 親 fd と末尾要素名も返す（`prepare_rootfs` が bind 後の開き直しに使う）。拒否の分類は
/// [`open_dir_beneath`] の rootfs 側と同じ。
fn pin_rootfs(rootfs: &Path) -> Result<PinnedRootfs, ExecError> {
    let mut cur =
        sys::open_dir_path_nofollow(None, c"/").map_err(|e| open_error(e, false, rootfs, &[]))?;
    let mut parent = None;
    let mut leaf = None;
    for c in rootfs.components() {
        let name = match c {
            Component::Normal(n) => n,
            Component::RootDir | Component::CurDir => continue,
            // 呼び出し側で `..`・相対パスを拒否済み。ここへ来たら構成の誤りとして拒否する。
            Component::ParentDir | Component::Prefix(_) => {
                return Err(ExecError::from_violation(
                    ViolationReason::PathParentComponent,
                    Some(rootfs),
                ));
            }
        };
        let c = c_name(rootfs, &[], name, false)?;
        let next = sys::open_dir_path_nofollow(Some(cur.as_fd()), &c)
            .map_err(|e| open_error(e, false, rootfs, &[]))?;
        parent = Some(std::mem::replace(&mut cur, next));
        leaf = Some(c);
    }
    Ok(PinnedRootfs {
        parent,
        leaf,
        dir: cur,
    })
}

/// `openat` の失敗を違反記録付きの拒否（またはシステムエラー）へ写す。`below_rootfs` は
/// rootfs より下の要素の失敗か。対象は rootfs 側なら `rootfs`、下なら `rootfs` に `names` を
/// 連結したパス。
fn open_error(e: SysError, below_rootfs: bool, rootfs: &Path, names: &[&OsStr]) -> ExecError {
    let (not_dir, missing) = if below_rootfs {
        (
            ViolationReason::PathSymlinkOrNotDirectory,
            ViolationReason::PathMissing,
        )
    } else {
        (
            ViolationReason::RootfsSymlinkOrNotDirectory,
            ViolationReason::RootfsMissing,
        )
    };
    let violation = |r: ViolationReason| {
        let subject = subject_path(rootfs, names, below_rootfs);
        ExecError::from_violation(r, Some(&subject))
    };
    match e {
        // O_DIRECTORY|O_NOFOLLOW では symlink も ENOTDIR になる。ELOOP は念のため残す。
        SysError::Os(sys::ELOOP) | SysError::Os(sys::ENOTDIR) => violation(not_dir),
        SysError::Os(sys::ENOENT) => violation(missing),
        other => ExecError::from_sys(other, IsolationStage::MountProc, "openat"),
    }
}

/// 違反記録の対象パス（rootfs 側の失敗は `rootfs`、下の失敗は `rootfs` に `names` を連結したもの）。
fn subject_path(rootfs: &Path, names: &[&OsStr], below_rootfs: bool) -> std::path::PathBuf {
    if below_rootfs {
        names.iter().fold(rootfs.to_path_buf(), |p, n| p.join(n))
    } else {
        rootfs.to_path_buf()
    }
}

/// 要素名を NUL 終端文字列にする。NUL を含めば違反記録付きで拒否する。
fn c_name(
    rootfs: &Path,
    names: &[&OsStr],
    name: &OsStr,
    below_rootfs: bool,
) -> Result<CString, ExecError> {
    CString::new(name.as_bytes()).map_err(|_| {
        let subject = subject_path(rootfs, names, below_rootfs);
        ExecError::from_violation(ViolationReason::PathContainsNul, Some(&subject))
    })
}

/// `dir` の現在の位置（`/proc/thread-self/fd/N` のリンク先）が `expected` と要素単位で一致
/// するか。移動・削除（リンク先に ` (deleted)` が付く）・読み取り失敗はいずれも不一致とする。
fn fd_still_at(dir: &OwnedFd, expected: &Path) -> bool {
    std::fs::read_link(format!("/proc/thread-self/fd/{}", dir.as_raw_fd()))
        .is_ok_and(|now| now.components().eq(expected.components()))
}

/// `dir` が属するマウントが shared propagation か判定する。fdinfo の `mnt_id` と
/// 呼び出しスレッドの `/proc/thread-self/mountinfo` の先頭フィールド（mount ID）を
/// 突き合わせる（`/proc/self/mountinfo` はスレッドグループの代表の mount namespace を映し、
/// `establish` 後の別スレッドでは一致しないため）。読み取り・解析
/// できない場合は安全側（エラー）に倒す。
/// 失敗は `stage` の段として返す（proc マウントは `MountProc`、rootfs 切替は `PrepareRootfs`）。
///
/// `cfg(test)` では `tests::DRY_RUN_SHARED` に値があればそれを返す（既定の `None` は実際に読む）。実行環境
/// （CI の ubuntu は shared）に依らず `rootfs::prepare_rootfs` の bind 以降の経路を照合するため。
fn mount_is_shared(dir: &OwnedFd, stage: IsolationStage) -> Result<bool, ExecError> {
    #[cfg(test)]
    if let Some(shared) = tests::DRY_RUN_SHARED.with(std::cell::Cell::get) {
        return Ok(shared);
    }
    let mnt_id = fd_mount_id(dir, stage)?;
    let info = read_thread_mountinfo(stage)?;
    mount_is_shared_in(&info, mnt_id).map_err(|e| e.at_stage(stage))
}

/// `dir` が属するマウントの ID（`/proc/thread-self/fdinfo/N` の `mnt_id`）。読めなければ
/// システムエラー（fail-closed）。
fn fd_mount_id(dir: &OwnedFd, stage: IsolationStage) -> Result<u64, ExecError> {
    use crate::oci_runtime::mountinfo_identity::{FdinfoMountIdError, read_fd_mnt_id};
    read_fd_mnt_id(dir.as_fd()).map_err(|e| {
        let msg = match e {
            FdinfoMountIdError::Read(_) | FdinfoMountIdError::TooLarge => {
                "cannot read fdinfo of the pinned directory"
            }
            _ => "no mnt_id in fdinfo of the pinned directory",
        };
        mountinfo_error(msg).at_stage(stage)
    })
}

/// 呼び出しスレッドの mount namespace の mountinfo（`/proc/self/mountinfo` はスレッドグループの
/// 代表の namespace を映すため使わない）。
fn read_thread_mountinfo(stage: IsolationStage) -> Result<String, ExecError> {
    use crate::oci_runtime::mountinfo_identity::{MountinfoReadError, read_mountinfo_bounded};
    // 上限つきで読む（巨大な mountinfo による無制限確保を避ける。超過は fail-closed）。
    read_mountinfo_bounded("/proc/thread-self/mountinfo").map_err(|e| {
        let msg = match e {
            MountinfoReadError::TooLarge => {
                "/proc/thread-self/mountinfo exceeds the size limit; cannot verify mount propagation"
            }
            MountinfoReadError::Unreadable => {
                "cannot read /proc/thread-self/mountinfo to verify mount propagation"
            }
        };
        mountinfo_error(msg).at_stage(stage)
    })
}

fn mountinfo_error(msg: &str) -> ExecError {
    ExecError::new(
        ErrorCode::FailedPrecondition,
        IsolationStage::MountProc,
        msg,
    )
}

/// mountinfo の 1 行に必須の固定フィールド数（`id parent major:minor root mount_point options`）。
const MOUNTINFO_FIXED_FIELDS: usize = 6;
/// 区切り `-` の後ろの必須フィールド数（`fstype source super_options`）。
const MOUNTINFO_TAIL_FIELDS: usize = 3;

/// `mnt_id` のマウントが read-only（mountinfo の per-mount options に `ro`）か判定する純関数。
/// `inject_files` が read-only 化の事後検証に使う（SUP-12・TASK-169.4.2）。書式に反する行・
/// 該当行なし・複数行はエラー（fail-closed。`mount_is_shared_in` と同じ姿勢）。
fn mount_is_read_only_in(info: &str, mnt_id: u64) -> Result<bool, ExecError> {
    let malformed = || mountinfo_error("malformed line in /proc/thread-self/mountinfo");
    let mut found: Option<bool> = None;
    for line in info.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let id: u64 = fields
            .first()
            .and_then(|f| f.parse().ok())
            .ok_or_else(malformed)?;
        if id != mnt_id {
            continue;
        }
        if found.is_some() {
            return Err(mountinfo_error(
                "duplicate mount ID in /proc/thread-self/mountinfo",
            ));
        }
        let options = fields.get(5).ok_or_else(malformed)?;
        found = Some(options.split(',').any(|o| o == "ro"));
    }
    found.ok_or_else(|| mountinfo_error("no mount entry found for the injected files mount"))
}

/// [`mount_is_shared`] の解析部（テスト可能な純関数）。先頭フィールド（mount ID）が
/// `mnt_id` の行の optional fields に `shared:` があるかを返す。書式に反する行は 1 行でも
/// あれば候補行かどうかに関わらずエラーにする（fail-closed。壊れた行を黙って飛ばして
/// 非 shared と誤判定しない）。該当行が無い・同じ mount ID の行が複数ある場合もエラー。
fn mount_is_shared_in(info: &str, mnt_id: u64) -> Result<bool, ExecError> {
    let malformed = || mountinfo_error("malformed line in /proc/thread-self/mountinfo");
    let mut found: Option<bool> = None;
    for line in info.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        // optional fields（0 個以上）の終端 `-` を、固定フィールドの後ろから探す。
        let sep = fields
            .iter()
            .skip(MOUNTINFO_FIXED_FIELDS)
            .position(|f| *f == "-")
            .map(|i| i + MOUNTINFO_FIXED_FIELDS)
            .ok_or_else(malformed)?;
        if fields.len() < sep + 1 + MOUNTINFO_TAIL_FIELDS {
            return Err(malformed());
        }
        let id: u64 = fields
            .first()
            .and_then(|f| f.parse().ok())
            .ok_or_else(malformed)?;
        if id != mnt_id {
            continue;
        }
        if found.is_some() {
            return Err(mountinfo_error(
                "duplicate mount ID in /proc/thread-self/mountinfo",
            ));
        }
        let shared = fields
            .get(MOUNTINFO_FIXED_FIELDS..sep)
            .ok_or_else(malformed)?
            .iter()
            .any(|f| f.starts_with("shared:"));
        found = Some(shared);
    }
    found.ok_or_else(|| mountinfo_error("no mount entry found for proc mount target"))
}

#[cfg(test)]
mod tests {
    /// SEC-4・ERR-4: `IsolationStage::from_token` は `as_str` と往復し、綴り違い（Debug 綴り・空・空白つき）は拒否する。
    #[test]
    fn sec4_err4_isolation_stage_from_token_round_trips() {
        for stage in IsolationStage::ALL {
            assert_eq!(IsolationStage::from_token(stage.as_str()), Some(stage));
        }
        for bad in ["", "Exec", "SetNs", "exec ", " exec", "bogus", "set-ns"] {
            assert_eq!(IsolationStage::from_token(bad), None, "{bad:?}");
        }
    }

    use super::*;
    use std::path::PathBuf;

    /// 全変種を列挙する序数（変種を足すとコンパイルエラーになり、`ALL` の更新漏れを防ぐ）。
    fn stage_ordinal(s: IsolationStage) -> usize {
        match s {
            IsolationStage::Validate => 0,
            IsolationStage::Unshare => 1,
            IsolationStage::SetGroups => 2,
            IsolationStage::UidMap => 3,
            IsolationStage::GidMap => 4,
            IsolationStage::MountPrivate => 5,
            IsolationStage::SetHostname => 6,
            IsolationStage::MountProc => 7,
            IsolationStage::PrepareRootfs => 8,
            IsolationStage::PivotRoot => 9,
            IsolationStage::Spawn => 10,
            IsolationStage::UserNamespaceMap => 11,
            IsolationStage::Exec => 12,
            IsolationStage::Wait => 13,
            IsolationStage::CreateDevices => 14,
            IsolationStage::CgroupJoin => 15,
            IsolationStage::Rlimits => 16,
            IsolationStage::CapabilityDrop => 17,
            IsolationStage::NoNewPrivs => 18,
            IsolationStage::Landlock => 19,
            IsolationStage::Seccomp => 20,
            IsolationStage::SetNs => 21,
            IsolationStage::MountTmpfs => 22,
            IsolationStage::InjectFiles => 23,
            IsolationStage::MountReadonlyPaths => 24,
            IsolationStage::MountMaskedPaths => 25,
            IsolationStage::MountBinds => 26,
            IsolationStage::MountSysfs => 27,
            IsolationStage::WorkingDir => 28,
            IsolationStage::ApplySysctls => 29,
            IsolationStage::RootReadOnly => 30,
            IsolationStage::MountEtcFiles => 31,
            IsolationStage::LoopbackUp => 32,
            IsolationStage::NetnsVerify => 33,
            IsolationStage::NetnsAttach => 34,
        }
    }

    /// SEC-4・ERR-4: 監査の `stage` 語彙は `IsolationStage` と一致し、全変種を網羅して一意な `[a-z_]` のトークンになる。
    #[test]
    fn sec4_err4_3121_stage_vocabulary_matches_isolation_stage() {
        let mut seen = std::collections::BTreeSet::new();
        for (i, s) in IsolationStage::ALL.into_iter().enumerate() {
            assert_eq!(stage_ordinal(s), i);
            let token = crate::audit_log::AuditStage::from(s).as_str();
            assert_eq!(token, s.as_str());
            assert!(
                !token.is_empty() && token.bytes().all(|b| b == b'_' || b.is_ascii_lowercase())
            );
            assert!(seen.insert(token), "duplicate {token}");
        }
        assert_eq!(IsolationStage::ALL.len(), 35);
        assert_eq!(IsolationStage::NetnsAttach.as_str(), "netns_attach");
        assert_eq!(
            IsolationStage::MountReadonlyPaths.as_str(),
            "mount_readonly_paths"
        );
        assert_eq!(
            IsolationStage::MountMaskedPaths.as_str(),
            "mount_masked_paths"
        );
    }

    /// SEC-4・ERR-4: 違反を記録する公開入口は、返す `ExecError::stage` と同じ段を記録に載せる。
    #[test]
    fn sec4_err4_3121_violation_audits_carry_error_stage() {
        use crate::audit_log::mount::tests::VecSink;
        let sink = VecSink::new(false);
        let err = ExecError::from_violation_at(
            ViolationReason::RootfsIsHostRoot,
            None,
            IsolationStage::PivotRoot,
        );
        let out = audit_mount_violation(err, None, &sink);
        assert_eq!(out.delivery, crate::audit_log::AuditDelivery::Recorded);
        let recs = sink.snapshot();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].stage().map(|s| s.as_str()), Some("pivot_root"));
    }

    fn pivot_report_with(mnt_id: u64) -> PivotReport {
        PivotReport {
            new_root_mnt_id: mnt_id,
            old_root_detached: true,
            proc_mounted: true,
            rootfs_nodev: true,
        }
    }

    /// CORE-5・SEC-1: `/` のマウント ID が pivot の結果と食い違えば、属性を足す前に拒否する。
    #[test]
    fn core5_sec1_make_root_read_only_rejects_foreign_root_before_syscall() {
        let root = sys::open_dir_path_nofollow(None, c"/").expect("open /");
        let real = fd_mount_id(&root, IsolationStage::RootReadOnly).expect("mnt_id");
        ROOT_READ_ONLY_CALLS.with(|c| c.borrow_mut().clear());
        let err = make_root_read_only(&pivot_report_with(real.wrapping_add(1))).unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(err.stage, IsolationStage::RootReadOnly);
        assert_eq!(err.message, "/ is not the root prepared by pivot_root");
        assert!(ROOT_READ_ONLY_CALLS.with(|c| c.borrow().is_empty()));
    }

    /// CORE-5・SEC-1: 一致すれば `mount_setattr` を属性の追加のみ（`attr_clr=0`・非再帰）で 1 回だけ呼ぶ。
    #[test]
    fn core5_sec1_make_root_read_only_adds_the_attribute_once() {
        let root = sys::open_dir_path_nofollow(None, c"/").expect("open /");
        let real = fd_mount_id(&root, IsolationStage::RootReadOnly).expect("mnt_id");
        ROOT_READ_ONLY_CALLS.with(|c| c.borrow_mut().clear());
        let report = make_root_read_only(&pivot_report_with(real)).expect("read-only");
        assert!(report.verified_read_only && report.nodev_kept);
        let calls = ROOT_READ_ONLY_CALLS.with(|c| c.borrow().clone());
        assert_eq!(calls, [sys::read_only_call_params()]);
        let (attr_set, attr_clr, ..) = calls[0];
        assert_eq!((attr_set, attr_clr), (1, 0));
    }

    /// SEC-1: 事後検証は `ST_VALID`・`ST_RDONLY`・`ST_NODEV` の全部を要求する（fail-closed）。
    #[test]
    fn sec1_root_read_only_flags_require_rdonly_and_nodev() {
        const VALID: i64 = 0x20;
        const RDONLY: i64 = 0x1;
        const NODEV: i64 = 0x4;
        let check = |bits| check_root_read_only_flags(sys::MountFlags::from_bits(bits));
        assert!(check(VALID | RDONLY | NODEV).is_ok());
        let no_ro = check(VALID | NODEV).unwrap_err();
        assert_eq!(no_ro.code, ErrorCode::FailedPrecondition);
        assert_eq!(
            no_ro.message,
            "the root mount is not read-only after mount_setattr"
        );
        let no_dev = check(VALID | RDONLY).unwrap_err();
        assert_eq!(
            no_dev.message,
            "the root mount lost nodev while becoming read-only"
        );
        let invalid = check(RDONLY | NODEV).unwrap_err();
        assert_eq!(invalid.code, ErrorCode::Internal);
    }

    /// SEC-5・CORE-3: 参加した user namespace の写像は、計画の期待値と完全一致するときだけ受ける。
    #[test]
    fn sec5_joined_id_maps_must_match_the_plan_exactly() {
        let single = |host| IdMapping {
            container_id: 0,
            host_id: host,
            count: 1,
        };
        let read_ok = |kind: rootless::IdKind| {
            rootless::parse_id_map(match kind {
                rootless::IdKind::Uid => b"         0       1000          1\n",
                rootless::IdKind::Gid => b"         0       1001          1\n",
            })
        };
        verify_joined_id_maps(read_ok, &[single(1000)], &[single(1001)]).expect("exact match");
        // uid が違う・gid が違う・行が足りない / 余る はいずれも FailedPrecondition。
        for (uid, gid) in [
            (vec![single(1002)], vec![single(1001)]),
            (vec![single(1000)], vec![single(1000)]),
            (
                vec![
                    single(1000),
                    IdMapping {
                        container_id: 1,
                        host_id: 100_000,
                        count: 65_536,
                    },
                ],
                vec![single(1001)],
            ),
            (vec![], vec![single(1001)]),
        ] {
            let err = verify_joined_id_maps(read_ok, &uid, &gid).expect_err("mismatch");
            assert_eq!(err.code, ErrorCode::FailedPrecondition);
            assert_eq!(err.stage, IsolationStage::UserNamespaceMap);
        }
        // 範囲写像(subuid)の複数行も順序つきで一致を要する。
        let range = [
            single(1000),
            IdMapping {
                container_id: 1,
                host_id: 100_000,
                count: 65_536,
            },
        ];
        let read_range =
            |_: rootless::IdKind| rootless::parse_id_map(b"0 1000 1\n1 100000 65536\n");
        verify_joined_id_maps(read_range, &range, &range).expect("range match");
        // 読み取りの失敗はそのままエラー(通過させない)。
        let failing = |_: rootless::IdKind| rootless::parse_id_map(b"x y z");
        assert!(verify_joined_id_maps(failing, &range, &range).is_err());
    }

    fn cfg(namespaces: NamespaceSet, hostname: Option<&str>) -> IsolationConfig {
        IsolationConfig {
            namespaces,
            hostname: hostname.map(|h| Hostname::new(h).unwrap()),
        }
    }

    fn timeout_err() -> ExecError {
        ExecError::new(
            ErrorCode::Timeout,
            IsolationStage::UserNamespaceMap,
            "injected wait failure",
        )
    }

    /// CORE-6・REPAIR-5: 成功経路の待ちが失敗しても、子を kill して回収する(ゾンビを残さない)。
    #[test]
    #[allow(clippy::zombie_processes)]
    fn core6_repair5_reap_after_handshake_kills_when_wait_fails() {
        let holder_proc = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mapper_proc = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let holder = ContainerChild::spawned(holder_proc.id());
        let mapper = ContainerChild::spawned(mapper_proc.id());
        // holder の待ちだけ失敗させる。mapper は本物の待ちが無いので kill の有無で照合する。
        let holder_pid = holder.pid();
        let err = reap_after_handshake(&holder, Some(&mapper), |c, _| {
            if c.pid() == holder_pid {
                Err(timeout_err())
            } else {
                Err(ExecError::new(
                    ErrorCode::Internal,
                    IsolationStage::UserNamespaceMap,
                    "injected mapper failure",
                ))
            }
        })
        .unwrap_err();
        // holder のエラーを優先する。
        assert_eq!(err.code, ErrorCode::Timeout);
        // どちらも SIGKILL(9)で回収済み(冪等な再呼び出しが記録を返す)。
        assert_eq!(
            holder.kill_and_reap(Duration::from_secs(1)).unwrap(),
            ChildExit::Signaled(9)
        );
        assert_eq!(
            mapper.kill_and_reap(Duration::from_secs(1)).unwrap(),
            ChildExit::Signaled(9)
        );
        assert!(!std::path::Path::new(&format!("/proc/{}", holder_pid)).exists());
    }

    /// CORE-6・REPAIR-5: 待ちが成功する子は kill されない(終了コードがそのまま残る)。
    #[test]
    fn core6_repair5_reap_after_handshake_leaves_clean_exit() {
        let mut p = std::process::Command::new("true").spawn().unwrap();
        let holder = ContainerChild::spawned(p.id());
        reap_after_handshake(&holder, None, |c, t| c.wait_timeout(t)).unwrap();
        assert_eq!(
            holder.kill_and_reap(Duration::from_secs(1)).unwrap(),
            ChildExit::Exited(0)
        );
        let _ = p.try_wait();
    }

    /// CORE-6・SEC-5・SEC-1: non-dumpable の呼び出し元に対する公開 API は、拒否もせず dumpable にも
    /// しない(写像の対象を holder に分けたため。「non-dumpable なら fork 前に拒否」は不要)。
    /// 環境(AppArmor 等)で分離自体が失敗しても、呼び出しの後に non-dumpable のままで、失敗理由が
    /// 「non-dumpable」でないことを確かめる(成功時の挙動は結合試験 `unshare_isolation` が具体値で照合する)。
    /// `PR_SET_DUMPABLE` はプロセス単位でテストの他の試験に残るため、自分自身を再実行した使い捨てプロセスの中で確かめる。
    #[test]
    fn core6_sec5_standalone_keeps_non_dumpable_caller() {
        const MARK: &str = "FANDHE_TEST_NON_DUMPABLE_CHILD";
        if std::env::var_os(MARK).is_some() {
            assert_eq!(sys::set_non_dumpable(), Ok(()));
            let plan = plan_rootless_subordinate(
                &cfg(NamespaceSet::empty().with(Namespace::User), None),
                crate::rootless::single_id_mapping(sys::effective_uid()).unwrap(),
                crate::rootless::single_id_mapping(sys::effective_gid()).unwrap(),
                IdMapWriter::Direct,
                Duration::from_secs(5),
            )
            .unwrap();
            if let Err(err) = isolate_rootless_subordinate(&plan) {
                assert!(!err.to_string().contains("non-dumpable"), "{err}");
            }
            // 成否によらず、呼び出しプロセスの保護は外れていない。
            assert_eq!(sys::is_dumpable(), Ok(false));
            return;
        }
        // 期限なしの `output()` は子が止まると試験ごと止まる(REPAIR-5)。出力は一時ファイルへ向け、期限つきで待つ。
        let scratch = crate::scratch_root::ScratchDir::new(
            "fandhe-nondumpable",
            std::time::Duration::from_secs(10),
        );
        let log = scratch.path().join("child.log");
        let file = std::fs::File::create(&log).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "exec::tests::core6_sec5_standalone_keeps_non_dumpable_caller",
                "--no-capture",
                "--test-threads=1",
            ])
            .env(MARK, "1")
            .stdin(std::process::Stdio::null())
            .stdout(file.try_clone().unwrap())
            .stderr(file)
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(st) = child.try_wait().unwrap() {
                break Some(st);
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let output = std::fs::read_to_string(&log).unwrap_or_default();
        let status = status.unwrap_or_else(|| panic!("child timed out (killed)\n{output}"));
        assert!(status.success(), "{output}");
    }

    /// CORE-1: 6 種の集合と単体の所属判定。
    #[test]
    fn core1_namespace_set_membership() {
        let all = NamespaceSet::all();
        assert!(Namespace::ALL.iter().all(|ns| all.contains(*ns)));
        let only_uts = NamespaceSet::empty().with(Namespace::Uts);
        assert!(only_uts.contains(Namespace::Uts));
        assert!(!only_uts.contains(Namespace::Pid));
        assert!(NamespaceSet::empty().is_empty());
        // 単体フラグの合成値（sys の具体値と一致）
        let bits = all.flags().iter().fold(0i32, |a, f| a | f.bits());
        assert_eq!(bits, 0x7C02_0000);
    }

    /// CORE-1: hostname の受理例。
    #[test]
    fn core1_hostname_accepts_valid() {
        assert_eq!(
            Hostname::new("fandhe-probe").unwrap().as_str(),
            "fandhe-probe"
        );
        assert_eq!(Hostname::new("a.b-c").unwrap().as_str(), "a.b-c");
        assert!(Hostname::new("a".repeat(63)).is_ok());
    }

    /// CORE-1: hostname の拒否例はすべて `InvalidArgument`。
    #[test]
    fn core1_hostname_rejects_invalid() {
        let too_long = "a".repeat(65);
        let long_label = "a".repeat(64);
        for bad in [
            "",
            "a_b",
            "-a",
            "a-",
            "a..b",
            "a.",
            ".a",
            "a\0b",
            too_long.as_str(),
            long_label.as_str(),
            "日本",
        ] {
            let err = Hostname::new(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument, "input: {bad:?}");
            assert_eq!(err.stage, IsolationStage::Validate);
        }
    }

    /// CORE-1: uid_map / gid_map の書式。
    #[test]
    fn core1_id_mapping_line_format() {
        assert_eq!(IdMapping::single(1000).to_map_line(), "0 1000 1\n");
    }

    /// CORE-1: 空集合は拒否。
    #[test]
    fn core1_plan_rejects_empty_namespaces() {
        let err = plan_for(&cfg(NamespaceSet::empty(), None), 1000, 1000).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        let err = plan_rootful_for(&cfg(NamespaceSet::empty(), None), 0).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }

    /// CORE-1: UTS 無しの hostname はホストの hostname を書き換え得るため拒否。
    #[test]
    fn core1_plan_rejects_hostname_without_uts() {
        let ns = NamespaceSet::empty()
            .with(Namespace::Pid)
            .with(Namespace::Mount);
        let err = plan_for(&cfg(ns.with(Namespace::User), Some("x")), 1000, 1000).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert_eq!(err.stage, IsolationStage::Validate);
        assert_eq!(err.message, "hostname requires the UTS namespace");
        let err = plan_rootful_for(&cfg(ns, Some("x")), 0).unwrap_err();
        assert_eq!(err.message, "hostname requires the UTS namespace");
    }

    /// SEC-5: root（euid 0 / egid 0）の自 ID 写像は拒否。
    #[test]
    fn sec5_plan_rejects_root_identity_mapping() {
        for (u, g) in [(0, 1000), (1000, 0), (0, 0)] {
            let err = plan_for(&cfg(NamespaceSet::all(), None), u, g).unwrap_err();
            assert_eq!(err.code, ErrorCode::FailedPrecondition, "({u},{g})");
        }
    }

    /// Pid あり・Mount なしは両経路とも拒否し、Mount を加えれば通る。
    #[test]
    fn core1_plan_rejects_pid_without_mount() {
        let pid_only = NamespaceSet::empty()
            .with(Namespace::Pid)
            .with(Namespace::Uts);
        let err = plan_rootful_for(&cfg(pid_only, None), 0).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert_eq!(err.stage, IsolationStage::Validate);
        assert_eq!(
            err.message,
            "the PID namespace requires the mount namespace"
        );
        let err = plan_for(&cfg(pid_only.with(Namespace::User), None), 1000, 1000).unwrap_err();
        assert_eq!(
            err.message,
            "the PID namespace requires the mount namespace"
        );
        assert!(plan_rootful_for(&cfg(pid_only.with(Namespace::Mount), None), 0).is_ok());
    }

    /// SEC-5: 拒否文言は弱い分離ではなく subuid / subgid 写像へ案内する。
    #[test]
    fn sec5_rejection_message_points_to_subordinate_ids() {
        let err = plan_for(&cfg(NamespaceSet::all(), None), 0, 0).unwrap_err();
        assert!(err.message.contains("/etc/subuid"), "{}", err.message);
        assert!(err.message.contains("TASK-40"), "{}", err.message);
        assert!(!err.message.contains("rootful"), "{}", err.message);
    }

    /// SEC-5: 既定経路は非 root の自 ID を 0 へ写す単一写像を計画する。
    #[test]
    fn sec5_plan_maps_unprivileged_ids_to_zero() {
        let p = plan_for(&cfg(NamespaceSet::all(), Some("h")), 1000, 1001).unwrap();
        assert_eq!(p.uid_mapping.to_map_line(), "0 1000 1\n");
        assert_eq!(p.gid_mapping.to_map_line(), "0 1001 1\n");
        assert_eq!(p.namespaces, NamespaceSet::all());
        assert_eq!(p.hostname.as_ref().map(Hostname::as_str), Some("h"));
    }

    /// CORE-7・CORE-9: rootful 経路は euid 0 で User なしの構成を計画する。
    #[test]
    fn rootful_plan_accepts_root_without_user() {
        let rootful = NamespaceSet::empty()
            .with(Namespace::Pid)
            .with(Namespace::Mount)
            .with(Namespace::Uts)
            .with(Namespace::Ipc);
        let p = plan_rootful_for(&cfg(rootful, Some("h")), 0).unwrap();
        assert_eq!(
            p,
            RootfulHostRootPlan {
                namespaces: rootful,
                hostname: Some(Hostname::new("h").unwrap()),
            }
        );
    }

    /// 既定経路は User を含まない構成を拒否する（root でも非 root でも）。
    #[test]
    fn default_plan_requires_user_namespace() {
        let no_user = NamespaceSet::empty()
            .with(Namespace::Pid)
            .with(Namespace::Mount)
            .with(Namespace::Uts)
            .with(Namespace::Ipc);
        for (u, g) in [(1000, 1000), (0, 0)] {
            let err = plan_for(&cfg(no_user, None), u, g).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument, "({u},{g})");
            assert_eq!(err.stage, IsolationStage::Validate);
            assert_eq!(
                err.message,
                "the user namespace is required to map container root to an unprivileged host ID"
            );
        }
    }

    /// rootful 経路は euid が 0 でなければ拒否する。
    #[test]
    fn rootful_plan_requires_euid_zero() {
        let rootful = NamespaceSet::empty()
            .with(Namespace::Pid)
            .with(Namespace::Mount);
        for euid in [1, 1000, u32::MAX] {
            let err = plan_rootful_for(&cfg(rootful, None), euid).unwrap_err();
            assert_eq!(err.code, ErrorCode::FailedPrecondition, "euid {euid}");
            assert_eq!(err.stage, IsolationStage::Validate);
            assert_eq!(err.message, "the rootful host-root plan requires euid 0");
        }
    }

    /// rootful 経路は User を含められない（euid 0 でも拒否）。
    #[test]
    fn rootful_plan_rejects_user_namespace() {
        let err = plan_rootful_for(&cfg(NamespaceSet::all(), None), 0).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert_eq!(err.stage, IsolationStage::Validate);
        assert_eq!(
            err.message,
            "the rootful host-root plan must not include the user namespace"
        );
    }

    /// 既定経路の isolate は、計画作成時と実行 ID が変わっていれば副作用なしで拒否する。
    #[test]
    fn isolate_rejects_plan_for_other_ids() {
        let (euid, egid) = (sys::effective_uid(), sys::effective_gid());
        let other = |id: u32| if id == 4242 { 4243 } else { 4242 };
        let p = plan_for(&cfg(NamespaceSet::all(), None), other(euid), other(egid)).unwrap();
        let err = isolate(&p).unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(err.stage, IsolationStage::Validate);
        assert_eq!(
            err.message,
            "effective uid/gid changed after the plan was created"
        );
    }

    /// OCI-4・CRI-2: `/` の伝播は既定が private で、`rslave` の bind を求める起動だけ slave にできる。
    #[test]
    fn oci4_plan_root_propagation_defaults_to_private_and_opts_into_slave() {
        let p = plan_for(&cfg(NamespaceSet::all(), None), 4242, 4242).unwrap();
        assert_eq!(p.root_propagation, sys::RootPropagation::Private);
        let slave = p.clone().with_host_slave_root(true);
        assert_eq!(slave.root_propagation, sys::RootPropagation::Slave);
        assert_eq!(
            slave.with_host_slave_root(false).root_propagation,
            sys::RootPropagation::Private
        );
        assert_eq!(root_propagation_of(true), sys::RootPropagation::Slave);
        assert_eq!(root_propagation_of(false), sys::RootPropagation::Private);
    }

    const STATUS_PID1: &str = "Name:\tx\nNSpid:\t4321\t1\nThreads:\t1\n";

    /// 試験用の nsfs の dev（実値の代わり）。
    const NSFS_DEV: u64 = 4;

    fn pid_ns(ino: u64) -> PidNsIdentity {
        PidNsIdentity::from_parts(NSFS_DEV, ino)
    }

    /// establish の前提（PID 1・NSpid 末尾 1・入れ子・シングルスレッド）。
    #[test]
    fn establish_preconditions() {
        const NESTED: u64 = 4_026_532_001;
        let own = InitPidNamespace::Own;
        assert_eq!(
            check_establish_preconditions(1, STATUS_PID1, pid_ns(NESTED), own),
            Ok(())
        );
        // PID namespace 内でマウントした procfs を見ていて NSpid が 1 段でも、初期 PID
        // namespace でなければ受け付ける（NSpid の要素数に依存しない）。
        assert_eq!(
            check_establish_preconditions(1, "NSpid:\t1\nThreads:\t1\n", pid_ns(NESTED), own),
            Ok(())
        );
        let cases: [(u32, &str, u64, ViolationReason); 5] = [
            (7, STATUS_PID1, NESTED, ViolationReason::EstablishNotPid1),
            (
                1,
                "NSpid:\t4321\t7\nThreads:\t1\n",
                NESTED,
                ViolationReason::EstablishNspidNotPid1,
            ),
            // 初期 PID namespace の PID 1（ホストの init）。
            (
                1,
                "NSpid:\t1\nThreads:\t1\n",
                PID_NS_INIT_INO,
                ViolationReason::EstablishNotNestedPidNamespace,
            ),
            (
                1,
                "NSpid:\t4321\t1\nThreads:\t2\n",
                NESTED,
                ViolationReason::EstablishMultiThreaded,
            ),
            (
                1,
                "NSpid:\t4321\t1\n",
                NESTED,
                ViolationReason::EstablishMultiThreaded,
            ),
        ];
        for (pid, status, ino, want) in cases {
            assert_eq!(
                check_establish_preconditions(pid, status, pid_ns(ino), own),
                Err(want),
                "{status:?} {ino}"
            );
        }
    }

    /// CRI-2・CORE-3・SEC-1・SEC-5: pod の pid ns へ参加した init は PID 1 でなくても、素性が launch で固定した
    /// ものと一致すれば通る。素性の不一致・初期 pid ns・複数スレッドはそれぞれ固定の理由で拒否する。
    #[test]
    fn cri2_core3_4812_joined_pid_ns_init_preconditions() {
        const POD: u64 = 4_026_532_777;
        let joined = InitPidNamespace::Joined(pid_ns(POD));
        let status = "Name:\tx\nNSpid:\t4321\t7\nThreads:\t1\n";
        assert_eq!(
            check_establish_preconditions(7, status, pid_ns(POD), joined),
            Ok(())
        );
        // 参加先が空で、fork した init が PID 1 になった場合も素性で判定する。
        assert_eq!(
            check_establish_preconditions(1, STATUS_PID1, pid_ns(POD), joined),
            Ok(())
        );
        // 別の pid ns（同じ ino でも dev が違えば別物）。
        for current in [
            pid_ns(POD + 1),
            PidNsIdentity::from_parts(NSFS_DEV + 1, POD),
        ] {
            assert_eq!(
                check_establish_preconditions(7, status, current, joined),
                Err(ViolationReason::EstablishJoinedPidNamespaceMismatch),
                "{current:?}"
            );
        }
        // 固定した素性が初期 pid ns を指していても受けない（pin が拒否する構成の多重防御）。
        let init = pid_ns(PID_NS_INIT_INO);
        assert_eq!(
            check_establish_preconditions(7, status, init, InitPidNamespace::Joined(init)),
            Err(ViolationReason::EstablishNotNestedPidNamespace)
        );
        assert_eq!(
            check_establish_preconditions(7, "NSpid:\t4321\t7\nThreads:\t2\n", pid_ns(POD), joined),
            Err(ViolationReason::EstablishMultiThreaded)
        );
        assert_eq!(
            ViolationReason::EstablishJoinedPidNamespaceMismatch.message(),
            "the joined PID namespace does not match the pod PID namespace pinned at launch"
        );
    }

    /// `Threads:`・`NSpid` 末尾の解析。
    #[test]
    fn status_fields_parsing() {
        assert_eq!(status_threads("Threads:\t12\n"), Some(12));
        assert_eq!(status_threads("Threads:\tx\n"), None);
        assert_eq!(status_threads("Name:\tx\n"), None);
        assert_eq!(nspid_innermost("NSpid:\t4321\t55\t1\n"), Some(1));
        assert_eq!(nspid_innermost("NSpid:\t4321\n"), Some(4321));
        assert_eq!(nspid_innermost("NSpid:\n"), None);
        // 実プロセスの status でも取れる（libtest はマルチスレッド）。
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        assert!(status_threads(&status).is_some_and(|n| n >= 1));
        assert_eq!(
            nspid_innermost(&status),
            Some(std::process::id()),
            "innermost NSpid equals getpid"
        );
    }

    /// errno 写像の具体値。`Unsupported` に写らない `ENOSYS`（新マウント API 以外）は `Internal` のまま、
    /// `MultiThreaded` は `FailedPrecondition`（`errno_to_code` の doc の写像。REPAIR-12）。
    #[test]
    fn errno_maps_to_error_code() {
        assert_eq!(
            errno_to_code(SysError::Os(sys::ENOSYS)),
            ErrorCode::Internal
        );
        assert_eq!(
            errno_to_code(SysError::MultiThreaded),
            ErrorCode::FailedPrecondition
        );
        assert_eq!(
            errno_to_code(SysError::Os(sys::EPERM)),
            ErrorCode::PermissionDenied
        );
        assert_eq!(
            errno_to_code(SysError::Os(sys::EACCES)),
            ErrorCode::PermissionDenied
        );
        assert_eq!(
            errno_to_code(SysError::Os(sys::EINVAL)),
            ErrorCode::FailedPrecondition
        );
        assert_eq!(errno_to_code(SysError::Os(2)), ErrorCode::Internal);
        assert_eq!(
            errno_to_code(SysError::Unsupported),
            ErrorCode::Unimplemented
        );
    }

    thread_local! {
        /// dry-run の `mount_proc_syscall` が記録したマウント先（テストスレッドごと）。
        pub(super) static DRY_RUN_MOUNTS: std::cell::RefCell<Vec<String>> =
            const { std::cell::RefCell::new(Vec::new()) };
        /// `mount_is_shared` に返させる値（テストスレッドごと。`None` は実際の propagation を読む）。
        pub(super) static DRY_RUN_SHARED: std::cell::Cell<Option<bool>> =
            const { std::cell::Cell::new(None) };
    }

    /// [`DRY_RUN_SHARED`] の差し込み値を保持するガード。スコープを抜けると（panic で巻き戻る場合も）
    /// 必ず `None` へ戻し、同じテストスレッドの後続テストへ差し込み値を残さない（REPAIR-12）。
    /// `rootfs::tests::prepare_with_shared` が使う。
    #[must_use = "the override is cleared when the guard is dropped"]
    pub(super) struct SharedOverride(());

    impl Drop for SharedOverride {
        fn drop(&mut self) {
            DRY_RUN_SHARED.with(|s| s.set(None));
        }
    }

    /// `mount_is_shared` の判定を `shared` に固定し、戻すためのガードを返す。
    pub(super) fn override_shared(shared: bool) -> SharedOverride {
        DRY_RUN_SHARED.with(|s| s.set(Some(shared)));
        SharedOverride(())
    }

    /// REPAIR-12・CORE-1: 差し込み値はガードの drop で戻る。正常に
    /// スコープを抜けた場合も、panic で巻き戻った場合も `None` になる（後続テストへ漏れない）。
    #[test]
    fn repair12_shared_override_is_cleared_on_drop_and_panic() {
        DRY_RUN_SHARED.with(|s| s.set(None));
        {
            let _guard = override_shared(false);
            assert_eq!(DRY_RUN_SHARED.with(std::cell::Cell::get), Some(false));
        }
        assert_eq!(DRY_RUN_SHARED.with(std::cell::Cell::get), None);

        let caught = std::panic::catch_unwind(|| {
            let _guard = override_shared(true);
            assert_eq!(DRY_RUN_SHARED.with(std::cell::Cell::get), Some(true));
            panic!("injected panic while the override is held");
        });
        assert!(caught.is_err());
        assert_eq!(DRY_RUN_SHARED.with(std::cell::Cell::get), None);
    }

    /// dry-run の記録を取り出して空にする。libtest のワーカースレッドが再利用されても、
    /// 前のテストの記録が後続のテストへ漏れないよう、照合は必ずこの関数で取り出して行う。
    pub(super) fn take_dry_run_mounts() -> Vec<String> {
        DRY_RUN_MOUNTS.with(|m| std::mem::take(&mut *m.borrow_mut()))
    }

    /// dry-run の記録を消費せずに件数だけ返す（`rootfs` の nodev の順序照合用）。
    pub(super) fn peek_dry_run_mounts_len() -> usize {
        DRY_RUN_MOUNTS.with(|m| m.borrow().len())
    }

    /// パス検証は相対パス・NUL を副作用なしで拒否する。
    #[test]
    fn mount_proc_rejects_bad_targets() {
        let rel = mount_proc_verified(Path::new("/"), Path::new("proc")).unwrap_err();
        assert_eq!(rel.code, ErrorCode::InvalidArgument);
        assert_eq!(rel.stage, IsolationStage::MountProc);
        let nul = mount_proc_verified(Path::new("/"), Path::new("/pr\0oc")).unwrap_err();
        assert_eq!(nul.code, ErrorCode::InvalidArgument);
    }

    /// テストプロセスは PID 1 ではないため、証跡の作成は副作用なしで拒否される
    /// （CORE-1・fail-closed）。
    #[test]
    fn establish_rejects_non_pid1() {
        let before = thread_ns_link("mnt").unwrap();
        let err = MountIsolation::establish().unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(err.stage, IsolationStage::MountProc);
        assert!(err.message.starts_with("not PID 1"), "{}", err.message);
        // unshare 前に拒否しており、スレッドの mount namespace は変わらない。
        assert_eq!(thread_ns_link("mnt").unwrap(), before);
    }

    fn evidence(mnt_ns: &str, pid_ns: &str) -> MountIsolation {
        evidence_of(mnt_ns, pid_ns, InitPidNamespace::Own)
    }

    fn evidence_of(mnt_ns: &str, pid_ns: &str, init_pid_ns: InitPidNamespace) -> MountIsolation {
        MountIsolation {
            mnt_ns: mnt_ns.to_string(),
            pid_ns: pid_ns.to_string(),
            init_pid_ns,
            host_slave_clones: Default::default(),
            _not_send: std::marker::PhantomData,
        }
    }

    /// CORE-1: 証跡の再検証は PID 1・mount ns・PID ns のすべての一致を要求する。
    #[test]
    fn check_evidence_requires_pid1_and_both_namespaces() {
        let e = evidence("mnt:[10]", "pid:[20]");
        let id = pid_ns(20);
        assert_eq!(check_evidence(&e, 1, "mnt:[10]", "pid:[20]", id), Ok(()));
        // 証跡を受け取った親や PID 1 が fork した子（PID が 1 でない）。
        assert_eq!(
            check_evidence(&e, 42, "mnt:[10]", "pid:[20]", id),
            Err(ViolationReason::EvidenceCallerNotPid1)
        );
        // 別の mount namespace（別スレッド・親）。
        assert_eq!(
            check_evidence(&e, 1, "mnt:[11]", "pid:[20]", id),
            Err(ViolationReason::EvidenceMountNamespaceMismatch)
        );
        // 同じ mount namespace だが別の PID namespace（procfs が別の PID 集合を映す）。
        assert_eq!(
            check_evidence(&e, 1, "mnt:[10]", "pid:[21]", pid_ns(21)),
            Err(ViolationReason::EvidencePidNamespaceMismatch)
        );
    }

    /// CRI-2・SEC-1: 参加した init の証跡は PID 1 を求めず、現在の素性が固定した pod の pid ns と一致することと、
    /// mount ns・PID ns のリンクの一致を求める。
    #[test]
    fn cri2_sec1_4812_joined_evidence_checks_pinned_identity() {
        let pod = pid_ns(20);
        let e = evidence_of("mnt:[10]", "pid:[20]", InitPidNamespace::Joined(pod));
        assert_eq!(check_evidence(&e, 42, "mnt:[10]", "pid:[20]", pod), Ok(()));
        assert_eq!(
            check_evidence(&e, 42, "mnt:[10]", "pid:[20]", pid_ns(21)),
            Err(ViolationReason::EvidencePidNamespaceMismatch)
        );
        assert_eq!(
            check_evidence(&e, 42, "mnt:[11]", "pid:[20]", pod),
            Err(ViolationReason::EvidenceMountNamespaceMismatch)
        );
        assert_eq!(
            check_evidence(&e, 42, "mnt:[10]", "pid:[21]", pod),
            Err(ViolationReason::EvidencePidNamespaceMismatch)
        );
    }

    /// CORE-1: unshare の前後で mount ns が変わらなければ拒否する。
    #[test]
    fn check_fresh_mount_ns_rejects_unchanged_namespace() {
        assert_eq!(check_fresh_mount_ns("mnt:[1]", "mnt:[2]"), Ok(()));
        assert_eq!(
            check_fresh_mount_ns("mnt:[1]", "mnt:[1]"),
            Err(ViolationReason::EstablishMountNamespaceNotFresh)
        );
    }

    /// 現在のスレッドの値で作った証跡でも、PID 1 でなければ mount_proc は副作用なしで拒否し、
    /// dry-run の mount にも到達しない。
    #[test]
    fn mount_proc_rejects_caller_that_is_not_pid1() {
        take_dry_run_mounts();
        let e = evidence(
            &thread_ns_link("mnt").unwrap(),
            &thread_ns_link("pid").unwrap(),
        );
        let err = mount_proc(&e, Path::new("/"), Path::new("/proc")).unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(err.stage, IsolationStage::MountProc);
        assert_eq!(
            err.message,
            "mount_proc must be called by PID 1 of the isolated PID namespace"
        );
        assert_eq!(take_dry_run_mounts(), Vec::<String>::new());
    }

    /// 初期 user namespace の inode の具体値（`include/uapi/linux/nsfs.h`。SEC-5）。
    #[test]
    fn user_ns_init_ino_is_reserved_value() {
        assert_eq!(USER_NS_INIT_INO, 4_026_531_837);
        assert_eq!(USER_NS_INIT_INO, PID_NS_INIT_INO + 1);
    }

    /// 初期 PID namespace の inode の具体値と、`ns/pid` の素性の inode がリンク先 `pid:[inode]` と一致すること。
    #[test]
    fn pid_ns_identity_of_current_thread() {
        assert_eq!(PID_NS_INIT_INO, 4_026_531_836);
        let id = PidNsIdentity::of_current_thread().unwrap();
        assert_eq!(thread_ns_link("pid").unwrap(), format!("pid:[{}]", id.ino));
    }

    const MI_SHARED: &str = "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n";
    const MI_PRIVATE: &str = "30 22 0:5 / /proc rw - proc proc rw\n";

    /// mountinfo の shared 判定は mount ID で行い、パスの前後関係に依存しない。
    #[test]
    fn mountinfo_detects_shared_and_private_by_mount_id() {
        let both = format!("{MI_SHARED}{MI_PRIVATE}");
        assert!(mount_is_shared_in(&both, 22).unwrap());
        assert!(!mount_is_shared_in(&both, 30).unwrap());
        // optional fields が複数（master: 等）でも shared: を見つける。
        let multi = "40 22 0:6 / /x rw master:3 shared:7 - tmpfs t rw\n";
        assert!(mount_is_shared_in(multi, 40).unwrap());
    }

    /// 書式に反する行（区切り `-` 欠落・フィールド不足・末尾欠落・数値でない ID）・
    /// 該当なし・ID 重複はエラー。
    #[test]
    fn mountinfo_rejects_malformed_lines() {
        for bad in [
            "22 1 8:1 / / rw,relatime\n",
            "22 1 8:1 /\n",
            "22 1 8:1 / / rw,relatime shared:1 - ext4\n",
            "22 1 8:1 / / rw,relatime -\n",
            "\n",
            "x 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
            // 候補でない行が壊れていても黙って飛ばさない。
            "23 1 8:1 / /other rw\n22 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
            // 該当する mount ID が無い。
            "23 1 8:1 / /other rw - ext4 /dev/sda1 rw\n",
            // 同じ mount ID が 2 行。
            "22 1 8:1 / / rw - ext4 a rw\n22 1 8:1 / /b rw - ext4 b rw\n",
        ] {
            let err = mount_is_shared_in(bad, 22).unwrap_err();
            assert_eq!(err.code, ErrorCode::FailedPrecondition, "input: {bad:?}");
            assert_eq!(err.stage, IsolationStage::MountProc);
        }
    }

    /// テスト用の一時ディレクトリ（`chmod` で絞ったディレクトリを戻してから削除する）。
    /// `TMPDIR` に symlink があると rootfs の正規化検査が先に失敗して各ケースが意図と
    /// 違う理由で通るため、正規化したパスを起点にする。
    ///
    /// 根は排他作成した `ScratchDir` の子にする（REPAIR-12）。
    /// `Drop` は権限を戻してから消し、その後 guard が親を消す。
    struct TempTree {
        base: std::path::PathBuf,
        restore: Vec<std::path::PathBuf>,
        #[allow(dead_code)] // drop で後始末するための guard（#3434・REPAIR-12）。
        scratch: crate::scratch_root::ScratchDir,
    }

    impl TempTree {
        fn new(label: &str) -> Self {
            let scratch = crate::scratch_root::ScratchDir::new(
                &format!("fandhe-exec-{label}"),
                std::time::Duration::from_secs(10),
            );
            let base = std::fs::canonicalize(scratch.path()).unwrap().join("d");
            std::fs::create_dir(&base).unwrap();
            Self {
                base,
                restore: Vec::new(),
                scratch,
            }
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt as _;
            for p in &self.restore {
                let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
            }
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    /// `..`・rootfs 外・symlink・非ディレクトリのターゲットは、それぞれ意図した理由で
    /// 副作用なしに拒否する（mount(2) へは到達しない）。
    #[test]
    fn mount_proc_rejects_escape_paths() {
        take_dry_run_mounts();
        let t = TempTree::new("escape");
        let root = t.base.join("root");
        std::fs::create_dir_all(root.join("real")).unwrap();
        std::fs::write(root.join("file"), b"").unwrap();
        std::os::unix::fs::symlink("/", root.join("link")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("dirlink")).unwrap();
        let not_dir = "must be directories, not symlinks";
        let cases = [
            (root.join("real/../real"), "must not contain '..'"),
            (t.base.join("outside"), "must be under rootfs"),
            (root.join("link"), not_dir),
            (root.join("dirlink"), not_dir),
            (root.join("link/proc"), not_dir),
            (root.join("file"), not_dir),
            (root.join("missing"), "must exist"),
            (root.clone(), "not rootfs itself"),
        ];
        for (target, want) in &cases {
            let err = mount_proc_verified(&root, target).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument, "{target:?}");
            assert_eq!(err.stage, IsolationStage::MountProc, "{target:?}");
            assert!(err.message.contains(want), "{target:?}: {}", err.message);
        }
        assert_eq!(take_dry_run_mounts(), Vec::<String>::new());
        // rootfs 自体が symlink（実体は base/root）の場合は拒否する。
        let alias = t.base.join("alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        let err = mount_proc_verified(&alias, &alias.join("real")).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument, "rootfs symlink");
        assert!(
            err.message
                .contains("rootfs and its ancestors must be directories"),
            "{}",
            err.message
        );
    }

    /// 実行権限のみ（0o100）の `xonly` の下に `root/proc` を作り、`xonly` のパスと合わせて返す。
    fn execute_only_ancestor(label: &str) -> (TempTree, PathBuf) {
        use std::os::unix::fs::PermissionsExt as _;
        let mut t = TempTree::new(label);
        let xonly = t.base.join("xonly");
        std::fs::create_dir_all(xonly.join("root/proc")).unwrap();
        std::fs::set_permissions(&xonly, std::fs::Permissions::from_mode(0o100)).unwrap();
        t.restore.push(xonly.clone());
        (t, xonly)
    }

    /// CORE-1: rootfs の祖先に実行権限のみ（読み取り不可）の
    /// ディレクトリがあっても、マウント先まで辿って fd を固定できる。mount(2) を呼ばない
    /// 走査部だけを検証する（uid 0 で実行されてもホストにマウントしないため）。uid 0 では DAC を
    /// 迂回するが、走査と fd の参照先の照合は uid によらず行う。
    #[test]
    fn open_dir_beneath_traverses_execute_only_ancestor() {
        let (_t, xonly) = execute_only_ancestor("xonly");
        let root = xonly.join("root");
        let fd = open_dir_beneath(&root, &[OsStr::new("proc")]).unwrap();
        assert_eq!(
            std::fs::read_link(format!("/proc/thread-self/fd/{}", fd.as_raw_fd())).unwrap(),
            root.join("proc")
        );
    }

    /// CORE-1: 上の試験の前提。読み取りで開く方式では実行権限のみの祖先を開けない（修正前の失敗条件）。
    /// uid 0 では権限が効かず確かめられないので、別の試験にして適用外と記録する（#5958）。
    #[test]
    fn core1_execute_only_ancestor_is_not_readable() {
        if crate::test_support::skip_if_uid0(
            "core1_execute_only_ancestor_is_not_readable",
            "uid 0 can read execute-only directories",
        ) {
            return;
        }
        let (_t, xonly) = execute_only_ancestor("xonly-read");
        let err = std::fs::read_dir(&xonly).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }

    /// 走査の途中に symlink があれば、実体がディレクトリでも拒否する（パス差し替え対策）。
    #[test]
    fn open_dir_beneath_rejects_symlink_component() {
        let t = TempTree::new("beneath-link");
        let root = t.base.join("root");
        std::fs::create_dir_all(root.join("real/proc")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
        let err = open_dir_beneath(&root, &[OsStr::new("link"), OsStr::new("proc")]).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert_eq!(err.stage, IsolationStage::MountProc);
    }

    /// 走査で固定した `/` の fd の mnt_id は、mountinfo で最後に現れる（最上位の）
    /// マウントポイント `/` の mount ID と一致し、その行の shared 判定を返す。
    #[test]
    fn sup12_task169_4_2_mount_is_read_only_in_parses_per_mount_options() {
        let info = "30 20 0:25 / /a ro,nosuid,nodev,noexec - tmpfs tmpfs rw,size=64k\n\
                    31 20 0:26 / /b rw,nosuid,nodev,noexec shared:3 - tmpfs tmpfs ro\n";
        assert!(mount_is_read_only_in(info, 30).expect("30"));
        // super block 側の `ro`（末尾）ではなく per-mount options を見る。
        assert!(!mount_is_read_only_in(info, 31).expect("31"));
        assert!(mount_is_read_only_in(info, 99).is_err());
        assert!(mount_is_read_only_in("x y z\n", 30).is_err());
        assert!(mount_is_read_only_in("30 20 0:25 / /a\n", 30).is_err());
        assert!(
            mount_is_read_only_in(
                "30 20 0:25 / /a ro - tmpfs t r\n30 1 0:1 / /b rw - tmpfs t r\n",
                30
            )
            .is_err()
        );
    }

    #[test]
    fn mount_is_shared_uses_mount_id_of_fd() {
        let fd = open_dir_beneath(Path::new("/"), &[]).unwrap();
        let mnt_id = crate::oci_runtime::mountinfo_identity::read_fd_mnt_id(fd.as_fd()).unwrap();
        let info = std::fs::read_to_string("/proc/thread-self/mountinfo").unwrap();
        let root_line = info
            .lines()
            .rev()
            .find(|l| l.split(' ').nth(4) == Some("/"))
            .unwrap();
        let id: u64 = root_line.split(' ').next().unwrap().parse().unwrap();
        assert_eq!(mnt_id, id);
        let want = root_line
            .split(" - ")
            .next()
            .unwrap()
            .split(' ')
            .skip(6)
            .any(|f| f.starts_with("shared:"));
        assert_eq!(
            mount_is_shared(&fd, IsolationStage::MountProc).unwrap(),
            want
        );
    }

    /// 違反記録の中身を具体値で取り出す（種別名・理由コード・ビヘイビア ID・対象）。
    fn violation_of(err: &ExecError) -> (&'static str, &'static str, &'static str, Option<String>) {
        let v = err.violation.as_ref().expect("violation record");
        (
            v.kind.as_str(),
            v.reason.as_str(),
            v.behavior_id,
            v.subject.as_ref().map(|s| s.as_str().to_string()),
        )
    }

    /// SEC-4（記録経路）: plan / plan_rootful_host_root / isolate の各拒否に違反記録が付く。
    #[test]
    fn sec4_plan_rejections_carry_violation_records() {
        let pm = NamespaceSet::empty()
            .with(Namespace::Pid)
            .with(Namespace::Mount);
        let pid_only = NamespaceSet::empty().with(Namespace::Pid);
        let cases: [(Result<(), ExecError>, &str, &str); 7] = [
            (
                plan_for(&cfg(NamespaceSet::empty(), None), 1000, 1000).map(drop),
                "no_namespaces",
                "CORE-1",
            ),
            (
                plan_for(&cfg(pm.with(Namespace::User), Some("h")), 1000, 1000).map(drop),
                "hostname_without_uts",
                "CORE-1",
            ),
            (
                plan_rootful_for(&cfg(pid_only, None), 0).map(drop),
                "pid_without_mount",
                "CORE-1",
            ),
            (
                plan_for(&cfg(pm, None), 1000, 1000).map(drop),
                "user_namespace_required",
                "SEC-5",
            ),
            (
                plan_for(&cfg(NamespaceSet::all(), None), 0, 1000).map(drop),
                "host_root_identity_mapping",
                "SEC-5",
            ),
            (
                plan_rootful_for(&cfg(NamespaceSet::all(), None), 0).map(drop),
                "rootful_with_user_namespace",
                "CORE-1",
            ),
            (
                plan_rootful_for(&cfg(pm, None), 1000).map(drop),
                "rootful_requires_root",
                "CORE-1",
            ),
        ];
        for (result, reason, id) in cases {
            let err = result.unwrap_err();
            assert_eq!(err.stage, IsolationStage::Validate, "{reason}");
            assert_eq!(
                violation_of(&err),
                ("plan_rejected", reason, id, None),
                "{reason}"
            );
        }
        // isolate の実行 ID 再検証（unshare 前に拒否）。
        let (euid, egid) = (sys::effective_uid(), sys::effective_gid());
        let other = |id: u32| if id == 4242 { 4243 } else { 4242 };
        let p = plan_for(&cfg(NamespaceSet::all(), None), other(euid), other(egid)).unwrap();
        let err = isolate(&p).unwrap_err();
        assert_eq!(
            violation_of(&err),
            ("plan_rejected", "identity_changed", "SEC-5", None)
        );
        assert!(
            err.to_string()
                .ends_with("(violation: plan_rejected/identity_changed, SEC-5)")
        );
    }

    /// ERR-4・REPAIR-4: `ExecError` の `Display` は段を `IsolationStage::as_str` の語彙で出す。
    #[test]
    fn err4_3209_exec_error_display_uses_as_str_vocabulary() {
        let e = ExecError::new(ErrorCode::NotFound, IsolationStage::MountReadonlyPaths, "x");
        assert_eq!(e.to_string(), "NOT_FOUND at mount_readonly_paths: x");
        for stage in IsolationStage::ALL {
            let e = ExecError::new(ErrorCode::Internal, stage, "m");
            assert_eq!(
                e.to_string(),
                format!("INTERNAL at {}: m", stage.as_str()),
                "{stage:?}"
            );
        }
    }

    /// SEC-4（記録経路）: establish の前提違反と証跡不一致に違反記録が付く（対象なし。
    /// namespace の識別子は記録しない）。
    #[test]
    fn sec4_establish_and_evidence_rejections_carry_violation_records() {
        let err = MountIsolation::establish().unwrap_err();
        assert_eq!(
            violation_of(&err),
            (
                "establish_precondition",
                "establish_not_pid1",
                "CORE-1",
                None
            )
        );
        let e = evidence(
            &thread_ns_link("mnt").unwrap(),
            &thread_ns_link("pid").unwrap(),
        );
        let err = mount_proc(&e, Path::new("/"), Path::new("/proc")).unwrap_err();
        assert_eq!(
            violation_of(&err),
            (
                "evidence_mismatch",
                "evidence_caller_not_pid1",
                "CORE-1",
                None
            )
        );
        assert!(!err.to_string().contains("mnt:["), "{err}");
    }

    /// SEC-4（記録経路）: mount_proc のパス検証の各拒否に、理由コードと対象パスが付く。
    #[test]
    fn sec4_mount_path_rejections_carry_violation_records() {
        take_dry_run_mounts();
        let t = TempTree::new("sec4-path");
        let root = t.base.join("root");
        std::fs::create_dir_all(root.join("real")).unwrap();
        std::fs::write(root.join("file"), b"").unwrap();
        std::os::unix::fs::symlink("/", root.join("link")).unwrap();
        let alias = t.base.join("alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        let s = |p: &Path| Some(p.to_str().unwrap().to_string());
        let dotdot = root.join("real/../real");
        let cases = [
            (
                root.clone(),
                dotdot.clone(),
                "path_parent_component",
                s(&dotdot),
            ),
            (
                root.clone(),
                t.base.join("outside"),
                "target_outside_rootfs",
                s(&t.base.join("outside")),
            ),
            (
                root.clone(),
                root.join("link/proc"),
                "path_symlink_or_not_directory",
                s(&root.join("link/proc")),
            ),
            (
                root.clone(),
                root.join("file"),
                "path_symlink_or_not_directory",
                s(&root.join("file")),
            ),
            (
                root.clone(),
                root.join("missing"),
                "path_missing",
                s(&root.join("missing")),
            ),
            (root.clone(), root.clone(), "target_is_rootfs", s(&root)),
            (
                alias.clone(),
                alias.join("real"),
                "rootfs_symlink_or_not_directory",
                s(&alias),
            ),
            (
                t.base.join("nope"),
                t.base.join("nope/proc"),
                "rootfs_missing",
                s(&t.base.join("nope")),
            ),
            (
                PathBuf::from("/"),
                PathBuf::from("proc"),
                "path_not_absolute",
                Some("proc".to_string()),
            ),
            (
                PathBuf::from("/"),
                PathBuf::from("/pr\0oc"),
                "path_contains_nul",
                Some("/pr\\u{0}oc".to_string()),
            ),
        ];
        for (rootfs, target, reason, subject) in cases {
            let err = mount_proc_verified(&rootfs, &target).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument, "{reason}");
            assert_eq!(
                violation_of(&err),
                ("mount_target", reason, "CORE-1", subject),
                "{reason}"
            );
        }
        assert_eq!(take_dry_run_mounts(), Vec::<String>::new());
    }

    /// SEC-4（記録経路）: shared 伝播上のマウント先は違反記録付きで拒否し、shared でなければ
    /// dry-run の mount まで進む（実行環境の propagation に応じてどちらかを具体値で照合する）。
    #[test]
    fn sec4_shared_propagation_carries_violation_record() {
        take_dry_run_mounts();
        let t = TempTree::new("sec4-shared");
        let root = t.base.join("root");
        std::fs::create_dir_all(root.join("proc")).unwrap();
        let target = root.join("proc");
        let dir = open_dir_beneath(&root, &[OsStr::new("proc")]).unwrap();
        let shared = mount_is_shared(&dir, IsolationStage::MountProc).unwrap();
        drop(dir);
        let result = mount_proc_verified(&root, &target);
        if shared {
            let err = result.unwrap_err();
            assert_eq!(err.code, ErrorCode::FailedPrecondition);
            assert_eq!(
                violation_of(&err),
                (
                    "shared_propagation",
                    "target_on_shared_mount",
                    "CORE-1",
                    Some(target.to_str().unwrap().to_string())
                )
            );
            assert_eq!(take_dry_run_mounts(), Vec::<String>::new());
        } else {
            assert_eq!(result, Ok(()));
            let m = take_dry_run_mounts();
            assert_eq!(m.len(), 1);
            assert!(
                m.first()
                    .is_some_and(|t| t.starts_with("/proc/thread-self/fd/")),
                "{m:?}"
            );
        }
    }

    /// SEC-4: システムエラー（syscall 失敗・mountinfo の書式不正）と hostname の
    /// 書式エラーには違反記録を付けない。
    #[test]
    fn sec4_system_errors_have_no_violation_record() {
        let enomem = ExecError::from_sys(SysError::Os(12), IsolationStage::Unshare, "unshare");
        assert_eq!(enomem.code, ErrorCode::Internal);
        assert_eq!(enomem.violation, None);
        let err = mount_is_shared_in("22 1 8:1 / / rw\n", 22).unwrap_err();
        assert_eq!(err.violation, None);
        assert_eq!(Hostname::new("a_b").unwrap_err().violation, None);
    }

    /// SEC-4: search 権限の無い祖先は、走査・rootfs の正規化とも権限不足のシステムエラーで、違反記録を付けない。
    /// uid 0 では権限が効かず確かめられないので、別の試験にして適用外と記録する（#5958）。
    #[test]
    fn sec4_permission_denied_ancestor_has_no_violation_record() {
        use std::os::unix::fs::PermissionsExt as _;
        if crate::test_support::skip_if_uid0(
            "sec4_permission_denied_ancestor_has_no_violation_record",
            "uid 0 can search mode 0o000 directories",
        ) {
            return;
        }
        let mut t = TempTree::new("sec4-eacces");
        let locked = t.base.join("locked");
        std::fs::create_dir_all(locked.join("root/proc")).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        t.restore.push(locked.clone());
        let err = open_dir_beneath(&locked.join("root"), &[OsStr::new("proc")]).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert_eq!(err.violation, None);
        let err = mount_proc_verified(&locked.join("root"), &locked.join("root/proc")).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert_eq!(err.violation, None);
    }

    /// rootfs の検証後の差し替え: rootfs 自体・祖先の symlink や非ディレクトリは
    /// rootfs を fd で固定する段で拒否し、対象は rootfs のパスになる。rootfs より下の拒否とは
    /// 理由コードで区別する。
    #[test]
    fn open_dir_beneath_pins_rootfs_before_target() {
        let t = TempTree::new("pin-rootfs");
        let root = t.base.join("root");
        std::fs::create_dir_all(root.join("proc")).unwrap();
        std::fs::write(t.base.join("file"), b"").unwrap();
        std::os::unix::fs::symlink(&t.base, t.base.join("up")).unwrap();
        let s = |p: &Path| Some(p.to_str().unwrap().to_string());
        let proc = [OsStr::new("proc")];
        for (rootfs, reason) in [
            // rootfs の祖先が symlink（実体は同じ root）。
            (t.base.join("up/root"), "rootfs_symlink_or_not_directory"),
            // rootfs が通常ファイル。
            (t.base.join("file"), "rootfs_symlink_or_not_directory"),
            (t.base.join("absent"), "rootfs_missing"),
        ] {
            let err = open_dir_beneath(&rootfs, &proc).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument, "{rootfs:?}");
            assert_eq!(
                violation_of(&err),
                ("mount_target", reason, "CORE-1", s(&rootfs)),
                "{rootfs:?}"
            );
        }
        // 固定した fd は rootfs を改名しても同じ実体（改名後の rootfs 配下）を指し続ける。
        let fd = open_dir_beneath(&root, &proc).unwrap();
        let moved = t.base.join("moved");
        std::fs::rename(&root, &moved).unwrap();
        assert_eq!(
            std::fs::read_link(format!("/proc/thread-self/fd/{}", fd.as_raw_fd())).unwrap(),
            moved.join("proc")
        );
    }

    /// 固定後のマウント先の移動: fd の現在の位置が target と一致するときだけ
    /// 真で、改名・移動・削除の後は偽になる。
    #[test]
    fn fd_still_at_detects_moved_or_removed_target() {
        let t = TempTree::new("moved-target");
        let root = t.base.join("root");
        std::fs::create_dir_all(root.join("proc")).unwrap();
        std::fs::create_dir_all(root.join("gone")).unwrap();
        let proc = root.join("proc");
        let fd = open_dir_beneath(&root, &[OsStr::new("proc")]).unwrap();
        assert!(fd_still_at(&fd, &proc));
        // `.` を含む表記でも同じ位置と判定する（`Path::components` は先頭以外の `.` を
        // 正規化で取り除くため、絶対パスでは `.` による誤検出はない）。
        assert!(fd_still_at(&fd, &root.join("./proc/.")));
        assert!(fd_still_at(&fd, &t.base.join("./root/./proc")));
        // rootfs の外へ移動。
        let outside = t.base.join("outside");
        std::fs::rename(&proc, &outside).unwrap();
        assert!(!fd_still_at(&fd, &proc));
        assert!(fd_still_at(&fd, &outside));
        // 削除（リンク先に " (deleted)" が付く）。
        let gone = root.join("gone");
        let fd = open_dir_beneath(&root, &[OsStr::new("gone")]).unwrap();
        std::fs::remove_dir(&gone).unwrap();
        assert!(!fd_still_at(&fd, &gone));
    }

    /// SEC-4（記録経路）: 移動の拒否に付く違反記録の具体値。
    #[test]
    fn target_moved_violation_metadata() {
        let err = ExecError::from_violation(ViolationReason::TargetMoved, Some(Path::new("/r/p")));
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(err.stage, IsolationStage::MountProc);
        assert_eq!(
            err.message,
            "mount target was moved or removed after validation"
        );
        assert_eq!(
            violation_of(&err),
            (
                "mount_target",
                "target_moved",
                "CORE-1",
                Some("/r/p".to_string())
            )
        );
    }

    fn sub_maps(euid: u32, egid: u32) -> (IdMapSet, IdMapSet) {
        let r = rootless::SubordinateRange::new(100_000, 65_536).unwrap();
        (
            rootless::rootless_mapping(euid, &[r]).unwrap(),
            rootless::rootless_mapping(egid, &[r]).unwrap(),
        )
    }

    /// `Direct` writer が許す形（自 ID への単一行）の写像。
    fn single_maps(euid: u32, egid: u32) -> (IdMapSet, IdMapSet) {
        (
            rootless::single_id_mapping(euid).unwrap(),
            rootless::single_id_mapping(egid).unwrap(),
        )
    }

    /// CORE-6・SEC-5（TASK-40.2）: 非特権の `Direct` writer と範囲写像（複数行）の組み合わせは、
    /// 副作用の前に計画段階で `InvalidArgument` として拒否する。
    #[test]
    fn core6_sec5_subordinate_plan_rejects_direct_with_range_mapping() {
        let (u, g) = sub_maps(1000, 1000);
        let err = plan_subordinate_for(
            &cfg(NamespaceSet::all(), None),
            u,
            g,
            IdMapWriter::Direct,
            Duration::from_secs(5),
            1000,
            1000,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert_eq!(err.stage, IsolationStage::Validate);
    }

    fn sub_plan(
        ns: NamespaceSet,
        euid: u32,
        egid: u32,
        timeout_secs: u64,
    ) -> Result<SubordinateIsolationPlan, ExecError> {
        let (u, g) = single_maps(1000, 1000);
        plan_subordinate_for(
            &cfg(ns, None),
            u,
            g,
            IdMapWriter::Direct,
            Duration::from_secs(timeout_secs),
            euid,
            egid,
        )
    }

    /// CORE-6・SEC-5（TASK-40.2）: 正常系は計画の各値がそのまま保たれる。
    #[test]
    fn core6_sec5_subordinate_plan_keeps_values() {
        let plan = sub_plan(NamespaceSet::all(), 1000, 1000, 5).unwrap();
        let (u, g) = single_maps(1000, 1000);
        assert_eq!(plan.namespaces, NamespaceSet::all());
        assert_eq!((plan.euid, plan.egid), (1000, 1000));
        assert_eq!(plan.uid, u);
        assert_eq!(plan.gid, g);
        assert_eq!(plan.timeout, Duration::from_secs(5));
        assert_eq!(plan.writer, IdMapWriter::Direct);
        assert!(sub_plan(NamespaceSet::all(), 1000, 1000, 1).is_ok());
        assert!(sub_plan(NamespaceSet::all(), 1000, 1000, 60).is_ok());
    }

    /// CORE-6・SEC-5（TASK-40.2）: user namespace 無しは違反記録付きで拒否する。
    #[test]
    fn core6_sec5_subordinate_plan_requires_user_namespace() {
        let ns = NamespaceSet::empty()
            .with(Namespace::Pid)
            .with(Namespace::Mount);
        let err = sub_plan(ns, 1000, 1000, 5).unwrap_err();
        assert_eq!(violation_of(&err).1, "user_namespace_required", "{err}");
    }

    /// CORE-6・SEC-5（TASK-40.2）: euid / egid が 0 の起動は拒否する。
    #[test]
    fn core6_sec5_subordinate_plan_rejects_host_root() {
        for (u, g) in [(0, 1000), (1000, 0), (0, 0)] {
            let err = sub_plan(NamespaceSet::all(), u, g, 5).unwrap_err();
            assert_eq!(violation_of(&err).1, "host_root_identity_mapping");
        }
    }

    /// CORE-6・SEC-5（TASK-40.2）: コンテナ 0 が起動ユーザー以外へ写る構成は `InvalidArgument`。
    #[test]
    fn core6_sec5_subordinate_plan_rejects_foreign_container_root() {
        let err = sub_plan(NamespaceSet::all(), 1001, 1000, 5).unwrap_err();
        assert_eq!(
            (err.code, err.stage),
            (ErrorCode::InvalidArgument, IsolationStage::Validate)
        );
        let err = sub_plan(NamespaceSet::all(), 1000, 1001, 5).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }

    /// CORE-6（TASK-40.2）: timeout は 1..=60 秒の外を副作用の前に拒否する。
    #[test]
    fn core6_subordinate_plan_rejects_timeout_out_of_range() {
        for secs in [0, 61] {
            let err = sub_plan(NamespaceSet::all(), 1000, 1000, secs).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument, "{secs}s");
        }
    }

    /// CORE-6（TASK-40.2）: `without` は対象だけを除く。
    #[test]
    fn core6_namespace_set_without_removes_only_target() {
        let s = NamespaceSet::all().without(Namespace::User);
        assert!(!s.contains(Namespace::User));
        for ns in [
            Namespace::Pid,
            Namespace::Mount,
            Namespace::Uts,
            Namespace::Ipc,
        ] {
            assert!(s.contains(ns));
        }
        assert_eq!(
            NamespaceSet::empty()
                .with(Namespace::User)
                .without(Namespace::User),
            NamespaceSet::empty()
        );
    }

    /// CORE-3（TASK-32.4）・ERR-4: cgroup 参加の失敗は `code` を保ち、段は `CgroupJoin`、
    /// message に cgroup 側の段名を `CgroupStep::as_str` の語彙で含む。
    #[test]
    fn core3_task32_4_exec_error_from_cgroup_keeps_code_and_names_stage() {
        use crate::cgroups::{CgroupError, CgroupStep};
        let e = ExecError::from_cgroup(CgroupError::new_for_test(
            ErrorCode::PermissionDenied,
            CgroupStep::JoinContainer,
            "denied",
        ));
        assert_eq!(e.code, ErrorCode::PermissionDenied);
        assert_eq!(e.stage, IsolationStage::CgroupJoin);
        assert_eq!(e.message, "join_container: denied");
        assert!(e.violation.is_none());
        let e = ExecError::from_cgroup(CgroupError::new_for_test(
            ErrorCode::NotFound,
            CgroupStep::VerifyIdentity,
            "gone",
        ));
        assert_eq!(e.message, "verify_identity: gone");
        for step in CgroupStep::ALL {
            let e =
                ExecError::from_cgroup(CgroupError::new_for_test(ErrorCode::Internal, step, "m"));
            assert_eq!(e.message, format!("{}: m", step.as_str()), "{step:?}");
        }
    }

    /// CORE-6（TASK-40.2）: rootless の失敗は `code` を保ち、段は `UserNamespaceMap`、message に
    /// rootless 側の段名を含む。
    #[test]
    fn core6_exec_error_from_rootless_keeps_code_and_names_stage() {
        let e = ExecError::from_rootless(RootlessError {
            code: ErrorCode::PermissionDenied,
            stage: rootless::RootlessStage::UidMap,
            message: "denied".to_string(),
        });
        assert_eq!(e.code, ErrorCode::PermissionDenied);
        assert_eq!(e.stage, IsolationStage::UserNamespaceMap);
        assert_eq!(e.message, "uid_map: denied");
        assert!(e.violation.is_none());
    }

    /// CORE-6（TASK-40.2）: 計画作成後に実行 ID が変わっていれば副作用の前に拒否する
    /// （現在の euid と異なる値を持つ計画を直接作る）。libtest はマルチスレッドだが、ID 再検証は
    /// fork より前なので fork 段まで進まない。
    #[test]
    fn core6_isolate_subordinate_rejects_changed_identity() {
        let other = sys::effective_uid().wrapping_add(1).max(1);
        let (u, g) = single_maps(other, other);
        let mut plan = plan_subordinate_for(
            &cfg(NamespaceSet::all(), None),
            u,
            g,
            IdMapWriter::Direct,
            Duration::from_secs(1),
            other,
            other,
        )
        .unwrap();
        plan.egid = other;
        let err = isolate_rootless_subordinate(&plan).unwrap_err();
        assert_eq!(violation_of(&err).1, "identity_changed");
    }

    /// CORE-6（TASK-40.2）: マルチスレッドからは fork 段で副作用なしに `FailedPrecondition` で拒否される
    /// （handshake の実動作は結合試験 `rootless_launch` で確認する）。保護用のスレッドを明示的に立て、
    /// 単一スレッド実行でも実際に fork / unshare へ進まないようにする。root（euid 0）では計画の段階で
    /// `host_root_identity_mapping` で拒否されることを照合する。
    #[test]
    fn core6_isolate_subordinate_refuses_multithreaded_caller() {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let guard = std::thread::spawn(move || {
            let _ = rx.recv();
        });
        let (euid, egid) = (sys::effective_uid(), sys::effective_gid());
        let (u, g) = single_maps(euid, egid);
        let planned = plan_subordinate_for(
            &cfg(NamespaceSet::all(), None),
            u,
            g,
            IdMapWriter::Direct,
            Duration::from_secs(1),
            euid,
            egid,
        );
        if euid == 0 || egid == 0 {
            let err = planned.unwrap_err();
            assert_eq!(violation_of(&err).1, "host_root_identity_mapping");
        } else {
            let err = isolate_rootless_subordinate(&planned.unwrap()).unwrap_err();
            assert_eq!(
                (err.code, err.stage),
                (ErrorCode::FailedPrecondition, IsolationStage::Spawn)
            );
        }
        tx.send(()).unwrap();
        guard.join().unwrap();
    }
}

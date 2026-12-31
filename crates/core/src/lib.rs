//! fandhe-container-core: 実行層（namespace・cgroups v2・seccomp/Landlock・rootless・ログ・状態管理）。
//!
//! # 役割
//!
//! コンテナを起動・分離する実行層（CORE-1・TASK-27）と、拡張点トレイト定義
//! （`traits`。TASK-4・CRI-7・MS-0）を担う。`StateStore` トレイトとファイルベースの
//! 既定実装も本 crate に置く（TASK-31・OCI-5・決定 6）。PLUG-1 区分は core
//! （crate-naming.md）。中央の常駐デーモンは持たない（CORE-1・D-19）。
//!
//! # 責務境界・依存方向
//!
//! - `core` は `io` に依存する想定（`VolumeProvider` のデータパス）。`io` は core に依存しない
//! - `supervisor` は core に依存する（`StateStore` 既定実装を core に一本化。決定 6）
//! - `ContainerRuntime`・`NetworkPlugin` の実装は別プロセス＋UDS の plugin 側に置く（PLUG-1）。
//!   plugin の追加で core を変更しない（PLUG-4）
//! - `plugin` feature 有効時のみ `fandhe-container-plugin`（境界基盤）に依存する（既定で有効。PLUG-3・
//!   TASK-111.1）。無効化は `--no-default-features`
//! - `cri`・`platform-*`・`microvm`・`plugin-*` には依存しない
//!
//! # モジュール構成
//!
//! - `traits`: 拡張点トレイト（TASK-4 系）
//! - `sanitize`: 表示を乱す文字（Cc・Cf・Zl・Zp）の判定と有界追記の共通実装（cli も利用。ERR-2・SEC-4・TASK-96.1）
//! - `exec`: 最小実行フロー（Linux 限定）。namespace 分離（TASK-27.2）・rootfs 切替（TASK-27.3）・
//!   基本デバイスノード（TASK-27.6。`exec/devices.rs`。段の型 `ExecError`・`MountIsolation` の検証が
//!   `exec` の非公開項目のため `exec` 配下に置く）・子プロセス起動（TASK-27.4.1）・ステージ列（TASK-27.4.2）・
//!   sysfs の読み取り専用供給（SEC-2）・稼働中コンテナへの exec（SUP-6・TASK-163.1〜163.4。
//!   実コンテナへの通し試験は実機前提で、CI では実行していない）。
//!   ステージ列の固定ステージは `NO_NEW_PRIVS`（TASK-27.4.3）と capability 削減（TASK-37.2）のみで、
//!   Landlock は `with_landlock` で差し込み可能。exec は user namespace への参加が未実装で、
//!   対象が別の user namespace にいれば拒否する。cgroup 参加は未実装。
//!   非 Linux ではビルド対象外のため本 doc からはリンクしない
//! - `audit_log`: 分離違反の監査レコード型 `AuditRecord` 等（SEC-4・TASK-41.1。OS 非依存）。記録ヘルパ（TASK-41.4）・seccomp
//!   フック（TASK-41.2）・Landlock のフック（TASK-41.3）・ローカルファイル書き込み主経路（TASK-41.5.1）・
//!   exec の対象の拒否の記録ヘルパ（層 `exec_target`）・主経路失敗時のカーネル監査フォールバック `KernelAuditFallback`・
//!   両者を束ねる本番 sink `FileAuditSink`（supervisor の exec への構築入口あり）は実装済み。
//!   未実装: 配送経路（TRAP / USER_NOTIF / カーネル監査）、ワークロードプロセスが受けた Landlock 拒否の捕捉、
//!   `FileAuditSink` のその他の本番経路への配線
//! - `capabilities`: capability 集合の型・OCI 既定集合（SEC-1・TASK-37.1。OS 非依存）。適用関数は `exec/capabilities.rs`（Linux
//!   限定）に置く（段の型 `ExecError` の非公開コンストラクタと errno 分類を再利用するため）
//! - `observability`: メトリクス集計型 `OpStats`（TASK-84.1）・記録 API `OpRecorder`（TASK-84.2）・JSON Lines 出力（TASK-84.3）・
//!   create / start / kill の計装（TASK-84.4。delete は TASK-30.2）・io 向け連携点（TASK-84.5。io 側に定義）。REPAIR-4
//! - `landlock`: ABI 検出（TASK-39.1）・パスルール生成（TASK-39.2）・ruleset 適用（TASK-39.3）・ステージ列への組み込み口
//!   `StagePipeline::with_landlock`（TASK-39.4）。Linux 限定・CORE-5。制限適用の証跡は `LaunchReady`。本番 launcher
//!   からも呼ばれる（実プロセスでの確認は `tests/production_launcher.rs`）
//! - `legacy_tiocsti`: 起動時に `dev.tty.legacy_tiocsti` を読み、`1` のときだけ警告の構造化ログを
//!   1 行出す（観測のみで起動は止めない。CORE-5・SEC-1・REPAIR-4。OS 非依存）。呼び出し元は
//!   `exec::spawn_container_with_stages`（結合試験専用・`exec-test-support`）と本番 launcher の入口
//!   `exec::spawn_container_via_intermediate`
//! - `logging`: JSON Lines 共通ログ型 `LogLine` 等と書き出し口（TASK-98.1・ERR-4。OS 非依存）。cli の stderr 行は serde
//!   を持たない呼び出し側向けの `LogFields` 経由
//! - `rlimits`: rlimit（`process.rlimits`・`--ulimit`）の検証済み型（SUP-12・TASK-169.1。OS 非依存）。適用は
//!   `exec::StagePipeline::with_rlimits`（Linux 限定）で、OCI config からの結線は未実装（REPAIR-3）
//! - `rootless`: user namespace の UID/GID 写像の設定・読み戻し検証（Linux 限定。CORE-6・SEC-5・TASK-40.1）。
//!   検証済み写像型・subuid/subgid 解析・`Direct` / `newuidmap` 経由の書き込みと、起動フローへの組み込み
//!   `exec::isolate_rootless_subordinate`（TASK-40.2）は実装済み。
//!   本番 launcher は構築時に `SubordinateIdSource` から subuid / subgid の範囲と `newuidmap` / `newgidmap` の絶対パスを
//!   解決・検証し、ホスト ID 0 を含む構成と helper 欠落を fork 前に拒否する。起動ごとにまず mapper を fork し、
//!   その後に中間プロセスが user namespace を unshare する。mapper は外側の user namespace に残り、helper で写像を書いて
//!   読み戻し、応答後に中間プロセスが PID 1 を fork する。
//!   責務境界は、`rootless` が写像の検証・書き込み・読み戻し、`exec` が計画・unshare・mapper の fork と失敗時の回収、
//!   launcher が権限モデルの検査と構築時の解決。
//!   supervisor が `RootlessSubordinateIds` を選ぶ経路は未結線（#2243）、`RootfulHostRoot` は意図した恒久拒否（`PermissionDenied`）。
//!   config 指定の `linux.uidMappings` は start が `InvalidArgument` で拒否する（`docs/design/config-id-mappings.md`）。
//!   ファイル所有者検証（TASK-40.3）は未実装
//! - `seccomp`: 禁止 syscall の一覧 `DeniedSyscall` と x86_64 / aarch64 別の番号テーブル・BPF 構築・フィルタ適用・
//!   起動フローへの組み込み（CORE-5・TASK-38.1.1・TASK-38.1.2・TASK-38.2・TASK-38.3。OS 非依存で syscall を持たない）
//! - `container_usage`: `system df` 向けのコンテナ（bundle・rootfs）使用容量の読み取り専用計測（OCI-7・TASK-183。OS 非依存で
//!   `std` のみ。oci へは依存せず呼び出し側が合成する）
//! - `sys`: syscall・FFI の薄いラッパー（Linux 限定・非公開。`unsafe` の事前承認範囲）
//! - `oci_runtime`: OCI Runtime のライフサイクル。`config.json` の型・パーサ（TASK-29.1.1）と create（TASK-29.2）は OS 非依存、
//!   start（TASK-29.3）・kill（TASK-30.1）・delete（TASK-30.2・TASK-30.3）。
//!   起動は `ProcessLauncher`（本番 launcher `ProductionLauncher` は Linux）、送信は `ProcessSignaler`、cgroup 削除は
//!   `ContainerCgroupRemover` の依存注入で、kill の本番実装は supervisor 待ち。OCI-7 の参照解除は TASK-183 で未実装。
//!   restart の再 launch は supervisor が常駐スレッドを止めて呼び出しスレッドで直接行う（core のコードは変えず
//!   `Threads: 1` の検査も弱めない）。エラー型 `OciRuntimeError`（ERR-2・TASK-96.1）は 4 操作へ結線済みで、`write_json_line` で
//!   stderr 向け 1 行を出せる（TASK-96.2・TASK-96.3）。実 stderr 出力・終了は CLI 側で未実装
//! - `tmpfs`: tmpfs マウントの検証済み仕様型（`--shm-size` / `--tmpfs`。SUP-12・TASK-169.2）。OS 非依存で、Linux 限定の適用は
//!   `exec::mount_tmpfs`。暗黙の既定 `/dev/shm`（64 MiB）は `TmpfsMountSet::ensure_default_dev_shm`。launcher・CLI
//!   への配線は未実装（REPAIR-3）
//! - `injected_files`: secrets / configs 注入の検証済み仕様型（SUP-12・TASK-169.4.2）。OS 非依存で、Linux 限定の適用は
//!   `exec::inject_files`（専用 tmpfs へ書き込み後に read-only 化）。配線は未実装（REPAIR-3）
//! - `state_store`: ファイルベース `StateStore`（TASK-31.1・OCI-5。fsync・残骸掃除は TASK-31.2、結合テストは TASK-31.3）。
//!   3 OS でコンパイルされるが使えるのは Linux・macOS で、Windows ホストの `FileStateStore::open` は設計上の恒久拒否
//!   （`FailedPrecondition`。状態はゲスト内の Linux パスに置く。fail-closed）。
//!   CLI と supervisor の書き込み排他（`@lock`＋期限つき `try_lock`＋revision による楽観的排他）の検証・明文化は TASK-157.9
//! - `trusted_dir`: 自分だけが触れるディレクトリの所有者・モード・symlink・祖先・拡張 ACL の検査（`state_store`・`volume_store` が使う。OCI-5・SEC-4）
//! - `volume_store`: ディレクトリで管理する named volume の `VolumeProvider` 既定実装（Linux 限定。CRI-7・#4950）
//! - `cgroups`: 委譲 cgroup v2 の検出・コンテナ用子 cgroup 作成・自プロセス退避の検証・controller 有効化・
//!   `memory.max` / `memory.swap.max` / `cpu.max` 設定（Linux 限定。TASK-32.1・TASK-32.2・TASK-32.3・CORE-3）。
//!   fork 後の子の `cgroup.procs` 参加フック `CgroupJoin`（TASK-32.4）と本番 launcher 側の受け口
//!   （`ProductionLauncher` の `cgroup_join_source`）は実装済みで、start 経路の supervisor が供給する（`start_entry.rs`）。
//!   デバイス cgroup は eBPF 命令列の組み立て（`device`）とロード・アタッチ・事後検証（`device_policy`）まで実装済み
//! - `plugin`: `plugin` feature 配下の境界基盤型の再エクスポートと、照合済み fd から起動対象を作る変換
//!   `HashVerifiedPluginFile::into_launch_target`（PLUG-3・TASK-111.1・PLUG-11）。本番で起動対象を作るのは
//!   `plugin_backend::open_backend_runtime`（cli の macOS 経路）と `open_backend_resident`（macOS の VM 保持役）だけ
//! - `plugin_backend`: バックエンド plugin とのランタイム RPC のセッション（`MessageId` の採番・応答の検証・違反時の
//!   `DataLoss` とセッションの破棄・`OpRecorder` への記録〔REPAIR-4〕）、`PluginErrorCode` から `ErrorCode` への写像（固定文言。
//!   PLUG-1・PLUG-12・REPAIR-5・ERR-1）、proxy `PluginContainerRuntime`（start は段階 1 の `FailedPrecondition`）と `PluginSession` の包み
//!   `SessionExchange`、発見 → 検証 → 起動 → proxy の入口 `open_backend_runtime`（都度起動・固定文言の `BackendOpenError`。W4）と常駐の `open_backend_resident`（MAC-4）
//! - `plugin_discovery`: 管理ディレクトリ（system / user）からの plugin 候補探索（TASK-109.1・PLUG-4・PLUG-11）と `PATH` 探索の
//!   opt-in・警告ログ（TASK-109.2）、同名重複を解決する候補レジストリ（TASK-109.3）。OS 非依存。候補は未検証で、
//!   opt-in の CLI フラグ配線（TASK-79）・信頼性検証（TASK-122）は未実装
//! - `plugin_trust`: plugin 候補の所有者・モード・symlink 実体解決・sha256 許可済みハッシュ検証・
//!   検証方式の切替点（TASK-122.1〜122.4・PLUG-11）。既定はハッシュ一覧で、
//!   署名検証は未実装のため指定時は拒否する。fd 経由の fstat・ハッシュ計算で判定し検証済み fd を返す。
//!   macOS は拡張 ACL を含めて実装済み、Windows は常に拒否。拒否の構造化エラーと `PluginTrust` 監査レコード化は
//!   TASK-122.5。レジストリ・本番 sink `FileAuditSink` への配線は未実装
//! - `systemd_run`: `systemd-run` の固定候補からの解決と、所有者・モード・祖先の検証（PLUG-11・CORE-3。Linux 限定）
//!
//! # プラットフォーム対応（TASK-27.5・CORE-1）
//!
//! - `exec`・`sys`（`sys.rs`）は `lib.rs` の `#[cfg(target_os = "linux")]` でビルド対象から外れ、`sys.rs` も内側の `#![cfg]`
//!   で二重に隔離している。macOS には別ファイル `sys/macos.rs`（`state_store` 用の実効 UID・`O_NOFOLLOW | O_NONBLOCK`・
//!   拡張 ACL の検出〔OCI-5〕と、`plugin_trust` 向けの symlink 非追従の fd 相対 open・fd の実体パス取得・fd の拡張 ACL 検出
//!   〔`plugin_fs`。PLUG-11〕のみ）を `#[cfg(target_os = "macos")]` で取り込み、
//!   Linux の宣言は macOS に漏らさない。`traits` は OS 非依存で 3 OS に公開される
//! - `sys` の `extern "C"` 宣言と `unsafe` は glibc / musl の型幅・syscall 番号を前提とするため、前提の成り立たない macOS /
//!   Windows でコンパイル・リンクさせない（安全上の理由での隔離）
//! - 新しい Linux 専用コードは `exec` / `sys` 配下に置く。それ以外に置く場合は `cfg(target_os = "linux")`
//!   で局所化する（CLI-1）
//! - 非 Linux ビルドの保証は CI の macOS / Windows ネイティブ runner でのビルド・clippy `-D warnings` が担う（3 OS 一級対応）
//!
//! 詳細・実装状況と未実装の部分は各モジュール先頭の doc に明記する
//! （REPAIR-3: 実装済みを装わず、未実装であることも隠さない）。

// `exec-test-support` は試験専用の入口（期待 cgroup パスを呼び出し側から受け取る対象特定・`execveat` を伴わない
// 観測・worker 機構の直接呼び出し）を公開する feature で、リリースビルドで有効にすると SEC-1 の同一性照合を
// 迂回できる。最適化ビルド（`debug_assertions` が無効）で有効になっていたらコンパイルを止める
// （SUP-6・SEC-1・REPAIR-3・TASK-163 追補。テスト・clippy は dev プロファイルのため影響しない）。
#[cfg(all(feature = "exec-test-support", not(debug_assertions)))]
compile_error!(
    "the `exec-test-support` feature exposes test-only exec entry points and must not be enabled in release builds"
);

// `cgroup-root-test-support` は cgroup ルートの確認（cgroup2・`/proc/self/cgroup`）を環境変数で迂回できるため、
// リリースビルドでは止める（CORE-3・SEC-1）。
#[cfg(all(feature = "cgroup-root-test-support", not(debug_assertions)))]
compile_error!(
    "the `cgroup-root-test-support` feature redirects the cgroup root to a test tree and must not be enabled in release builds"
);

pub mod audit_log;
pub mod capabilities;
#[cfg(target_os = "linux")]
pub mod cgroups;
pub mod container_usage;
pub mod dev_mounts;
pub mod etc_files;
#[cfg(target_os = "linux")]
pub mod exec;
mod flock_release;
pub mod injected_files;
#[cfg(target_os = "linux")]
pub mod landlock;
pub mod launch_isolation;
pub mod legacy_tiocsti;
pub mod logging;
pub mod observability;
pub mod oci_runtime;
pub mod open_flags;
pub mod path_masks;
#[cfg(feature = "plugin")]
pub mod plugin;
#[cfg(feature = "plugin")]
pub mod plugin_backend;
pub mod plugin_discovery;
pub mod plugin_trust;
pub mod rlimits;
#[cfg(target_os = "linux")]
pub mod rootless;
pub mod sanitize;
pub mod seccomp;
pub mod state_store;
#[cfg(target_os = "linux")]
mod sys;
pub mod sysctl;
#[cfg(target_os = "linux")]
pub mod systemd_run;
// macOS 向けの `sys` は別ファイル（Linux の宣言を macOS へ漏らさない。OCI-5）。
#[cfg(target_os = "macos")]
#[path = "sys/macos.rs"]
mod sys;
#[cfg(test)]
mod test_support;
// 単体試験の一時領域を残骸・tmpfiles の flock 走査から守る共有部品（REPAIR-12）。
// 試験専用で製品・rlib に影響しない。3 OS の試験（`oci_runtime::config` 等）から使う。
#[cfg(test)]
#[path = "../tests/support/scratch_root.rs"]
mod scratch_root;
// 単体試験の短い一時ディレクトリ（0700 の排他作成。REPAIR-12）。socket を置く `plugin_backend::runtime_proxy` の試験が使う。
#[cfg(all(
    test,
    feature = "plugin",
    any(target_os = "linux", target_os = "macos")
))]
#[path = "../../oci/tests/support/test_root.rs"]
mod test_root;
// 試験が起こした子プロセスを期限つきで待ち・回収する共有部品（REPAIR-5・REPAIR-12・#3306）。同じ試験が使う。
#[cfg(all(
    test,
    feature = "plugin",
    any(target_os = "linux", target_os = "macos")
))]
#[path = "../tests/support/reap.rs"]
mod reap;
// flock_release の複製間で本体の振る舞いを同じ試験ケースで照合する共有部品（REPAIR-1・OCI-5・CORE-2）。
// 試験専用で製品・rlib に影響しない。flock の OFD 単位の意味論を見るため unix に限る。
#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/support/flock_release_cases.rs"]
mod flock_release_cases;
#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/support/flock_release_with_cases.rs"]
mod flock_release_with_cases;
pub mod tmpfs;
pub mod traits;
mod trusted_dir;
#[cfg(target_os = "linux")]
pub mod volume_store;

/// 非 Linux ビルドの確認（CORE-1・TASK-27.5）。
///
/// 本当のガードは macOS / Windows runner でのコンパイル（clippy `-D warnings`）そのものである。
/// 本テストは OS 非依存の公開面（`traits`）が 3 OS で到達可能であることを具体値で照合した記録。
#[cfg(test)]
mod platform_tests {
    use crate::traits::{ContainerId, ErrorCode};

    #[test]
    fn core1_task27_5_traits_surface_is_os_neutral() {
        let id = ContainerId::new("abc").expect("valid container id");
        assert_eq!(id.as_str(), "abc");
        assert_eq!(ErrorCode::Unimplemented.as_str(), "UNIMPLEMENTED");
    }
}

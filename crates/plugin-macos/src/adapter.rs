//! `ContainerRuntime` アダプタ: core からの型つきの要求を `fandhe-container-platform-macos`
//! の VM 起動へ委譲し、失敗を plugin のエラーフレームへ写す（TASK-115.3。
//! PLUG-1・MAC-1・ERR-1・REPAIR-2・REPAIR-3・REPAIR-5・REPAIR-12）。設計は docs/design/plugin-backend-wiring.md 4.3。
//!
//! 呼び出し元: `main.rs` が [`MacosRuntimeAdapter`] を [`crate::frame_loop::serve_typed_until`] の
//! `TypedRequestHandler` として渡す。フレームと本体（[`RuntimeRequest`] / [`RuntimeResponse`]）の復号・符号化は
//! 共有の受信ループが担い、本モジュールは「要求 → platform-macos の関数呼び出し → 応答 / [`PluginError`]」だけを担う。
//! VM 操作は [`MacosBackend`] 越しにし、実 VM を起動できない 3 OS の CI でも偽実装でテストできるようにする。
//!
//! # 操作と契約（詳細は各関数の doc）
//! - create は VM を起動し、ゲスト内 CLI の `create` を vsock で中継する。start・stop・kill・delete・state は同名の
//!   操作を中継する（MAC-4・#2281）。VM を止めて登録を外すのは delete だけ。`Ping`（TASK-115.5）は `Pong`
//! - 中継の失敗の扱いは操作ごとに決め、ホストの登録とゲストの状態をずらさない（docs/design/macos-shared-vm.md）
//! - bundle は共有ルート（[`MacosRuntimeAdapter::with_shares`]）の配下に限り、VM へは bundle と各 bind ソースの
//!   ディレクトリだけを共有する。bind ソースは `config.json` の中でゲスト側のパスへ書き換える（SEC-4・#2281）
//! - 保持役は `--share-root`・`--console-log-dir` つきで plugin を常駐させる
//! - VM の寿命は本アダプタが持つ（1 コンテナ = 1 VM。保持役との起動契約は後続）
//! - エラーは `to_plugin_error` が唯一の変換箇所。要求由来の値は固定文言にして反射しない（ERR-1）
//! - ファイルシステムに触れる処理は作業スレッドへ隔離して期限つきで待つ。期限超過は `TIMEOUT`、作業枠が
//!   埋まっていれば `UNAVAILABLE`。create の VM 起動の期限超過は VM が作られ得るため停止未確認（`LaunchFailed`）。
//!   start の中継が失敗したら、アダプタが送る前に止めたもの以外は VM を止めて登録を外す（REPAIR-3・REPAIR-5）
//! - 停止未確認の VM は登録に残る。同時実行上限に算入され、停止できないまま残れば `plugin.cleanup` の `remaining` に出る（REPAIR-3）
//! - 未実装: コンソールログの削除（delete 時）・ディレクトリでない bind と書き込める bind（`UNIMPLEMENTED`）・
//!   rootfs ブロックデバイス・CPU / メモリ指定。MAC-4 の既定方式（常駐 VM 共用 + 軽量プロセス分離）は未実装（TASK-191）。状態はプロセス内メモリのみ
//! - 実機未確認: 期限超過で残った作業スレッドが Virtualization.framework の呼び出し中にプロセスが終了した場合の挙動

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fandhe_container_platform_macos::config::{
    ConfigError, ConsoleLogPath, DeviceConfigSpec, SerialConsoleSink, VmConfigSpec,
};
use fandhe_container_platform_macos::error::{GuestMountError, PlatformError, VmError};
use fandhe_container_platform_macos::guest_mount::{GUEST_MOUNT_BASE, GuestMountPoint};
use fandhe_container_platform_macos::virtiofs::{
    MAX_VIRTIOFS_SHARES, ShareAccess, SharedDirectoryPath, SharedRootBind, VirtiofsIoError,
    VirtiofsShareSpec, VirtiofsSharesSpec, VirtiofsTag,
};
use fandhe_container_platform_macos::vm::GRACEFUL_POLL_INTERVAL;
use fandhe_container_plugin::{
    CreateBody, DeleteBody, IdBody, KillBody, PluginError, PluginErrorCode, RuntimeId,
    RuntimeKillTarget, RuntimeRequest, RuntimeResponse, RuntimeState, StatusBody, StopBody,
};
use serde::Deserialize;
use serde::de::{self, Deserializer, SeqAccess, Visitor};

use fandhe_container_guest_init::frame::ExitStatus;

use crate::frame_loop::TypedRequestHandler;
use crate::isolate::{self, IsolateError, Workers};

/// ゲストカーネルの固定の配置（4.3）。
pub const GUEST_KERNEL_PATH: &str = "/usr/local/libexec/fandhe-container/guest/Image";
/// ゲスト initrd の固定の配置（`make guest-initrd-build` の出力を置く先。4.3）。
pub const GUEST_INITRD_PATH: &str = "/usr/local/libexec/fandhe-container/guest/initrd.img";
/// ゲストの固定の cmdline（4.3。コンソールは既存の決まりどおり hvc0）。
pub const GUEST_CMDLINE: &str = "console=hvc0";

/// `config.json` の大きさの上限（core の `oci_runtime::config::CONFIG_MAX_BYTES` と同じ値。plugin は core に
/// 依存しないため写す）。
pub const CONFIG_MAX_BYTES: u64 = 4 << 20;
/// `mounts[]` の件数の上限（core の `CONFIG_MAX_MOUNTS` と同じ値）。
pub const CONFIG_MAX_MOUNTS: usize = 1024;
/// 1 項目の `options` の件数の上限（core の `CONFIG_MAX_MOUNT_OPTIONS` と同じ値）。
pub const CONFIG_MAX_MOUNT_OPTIONS: usize = 64;
/// ゲスト側が自分で用意する `mounts[]` の type（ホスト側では共有せず通す。4.3）。
pub const GUEST_PROVIDED_MOUNT_TYPES: [&str; 6] =
    ["proc", "sysfs", "tmpfs", "devpts", "mqueue", "cgroup"];

/// bundle の `config.json` の bind の件数の上限（bundle の共有 1 件と合わせて `MAX_VIRTIOFS_SHARES` 件）。
pub const MAX_BIND_MOUNTS: usize = MAX_VIRTIOFS_SHARES - 1;
/// bind のソースを書き換えた `config.json` を置く前の一時ファイル名（bundle の中）。
const CONFIG_REWRITE_TMP: &str = ".config.json.fandhe-rewrite";
/// 登録できるコンテナ数の上限（無制限確保の防止）。
pub const MAX_CONTAINERS: usize = 64;

/// core 側 plugin RPC・都度起動の合計期限（10 秒）に収めるための `start` 完了待ち（REPAIR-5・TASK-115.3）。
pub const LAUNCH_START_TIMEOUT: Duration = Duration::from_secs(3);
/// 同 `stop` 完了待ち。停止はゲスト mount 待ちの失敗後始末と終了時停止でも使う。
pub const LAUNCH_STOP_TIMEOUT: Duration = Duration::from_secs(2);
/// `stop` 操作の協調停止の猶予（ゲストが電源断するのを待つ上限。MAC-4・TASK-191）。超えたら破壊的な
/// 停止（[`LAUNCH_STOP_TIMEOUT`] の期限つき）へ切り替える。停止要求の発行（状態照会の期限
/// [`LAUNCH_STATE_QUERY_TIMEOUT`]）+ 猶予 + 強制停止が、10 秒の RPC 期限に収まる固定値で、ゲスト init の最悪
/// （約 4 秒）より長い。`Vm::shutdown` の既定 30 秒は共用 VM の経路（G14・#2281）で使う。
pub const PLUGIN_STOP_GRACE: Duration = Duration::from_secs(5);
// 要求の発行 + 猶予 + 強制停止 + Stopping の追加待ちの最悪が、10 秒の RPC 期限に 1 秒以上の余裕を残して収まる。
const _: () = assert!(
    LAUNCH_STATE_QUERY_TIMEOUT.as_millis()
        + PLUGIN_STOP_GRACE.as_millis()
        + LAUNCH_STOP_TIMEOUT.as_millis()
        // Stopping で強制停止を拒否された後の追加待ち（`Vm::shutdown` は状態照会の期限に絞る）
        + LAUNCH_STATE_QUERY_TIMEOUT.as_millis()
        <= 9_000
);
/// 同 状態照会の応答待ち。
pub const LAUNCH_STATE_QUERY_TIMEOUT: Duration = Duration::from_secs(1);
/// 同 ゲスト内 virtiofs mount 報告の待機。共有走査（[`SHARE_SCAN_TIMEOUT`] 1 秒）・start（3 秒）と合わせた
/// `Vm::launch` の最大所要は 7 秒で、10 秒の RPC・都度起動の合計期限に 3 秒の余裕（plugin プロセスの起動・
/// UDS 接続・フレーム送受信の分）を残す。各段階は固定配分で、合計がこの上限を超えない。
pub const LAUNCH_GUEST_MOUNT_TIMEOUT: Duration = Duration::from_secs(3);
/// create の `Vm::launch` 全体を作業スレッドで待つ上限。各段階（走査 1 秒・start 3 秒・ゲスト mount 3 秒）の
/// 合計と同じ 7 秒で、段階ごとの期限で打ち切れない OS 呼び出しのブロックもここで打ち切る（REPAIR-5）。
pub const LAUNCH_TOTAL_TIMEOUT: Duration = Duration::from_secs(7);
/// create の検証全体（`config.json` の読み取り・kernel・initrd の検証）を作業スレッドで待つ上限（REPAIR-5）。
/// 10 秒の RPC 期限に 7 秒の余裕を残す。
pub const CREATE_VALIDATION_TIMEOUT: Duration = Duration::from_secs(3);
/// create の `Vm::launch` が構成構築時に行う共有ディレクトリ配下の走査の期限（`OpTimeouts::with_share_scan`。
/// REPAIR-5・MAC-1）。共有は bundle のディレクトリだけに絞るため、走査も bundle の下に限る。
pub const SHARE_SCAN_TIMEOUT: Duration = Duration::from_secs(1);
/// 接続終了後の一括停止に使う総予算。core の `ResidentPlugin` は接続を閉じて 5 秒の猶予後に
/// 強制終了するため、それより短くして `plugin.cleanup` の報告まで完了させる（REPAIR-5）。
pub const SHUTDOWN_BUDGET: Duration = Duration::from_secs(4);
/// 一括停止の待ちを強制停止の予約より早く切り上げる余裕。sleep・状態照会が上限を超えて戻っても、
/// 強制停止を飛ばさないため（超過がこの値の 2 倍までなら呼ぶ。予算の超過はこの値まで。REPAIR-5）。
const FORCE_HANDOFF_MARGIN: Duration = Duration::from_millis(250);

/// ゲスト内 CLI の中継の vsock ポート（guest-init の受け口と同じ値。MAC-4）。
pub const GUEST_RELAY_PORT: u32 = 1024;
/// 中継するゲスト内 CLI の状態ルート（`--root`。create と start で同じ値。MAC-4・OCI-5）。
///
/// ゲストの CLI は `env_clear` の UID 1000 で動くため既定（`XDG_RUNTIME_DIR`）を解決できず、明示する。
/// 値は guest-init が起動時に用意するディレクトリ（`/run` の tmpfs の下・1000:1000・0700。#5309）の定数
/// `run_dir::STATE_ROOT` をそのまま使い、両側で食い違わない。
pub const GUEST_STATE_ROOT: &str = fandhe_container_guest_init::run_dir::STATE_ROOT;
/// 中継の接続を待つ上限。
pub const RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// ゲストへ渡す CLI の期限の上限。
pub const RELAY_MAX_DEADLINE: Duration = Duration::from_secs(5);
/// ゲストの期限の後に応答を待つ余裕（`relay_client::REPLY_MARGIN` と同じ値）。
pub const RELAY_REPLY_MARGIN: Duration = Duration::from_secs(3);
#[cfg(unix)]
const _: () =
    assert!(RELAY_REPLY_MARGIN.as_millis() == crate::relay_client::REPLY_MARGIN.as_millis());
/// 1 回の操作に使える時間。core の 10 秒の RPC 期限に 1 秒の余裕を残す（REPAIR-5）。
pub const OP_BUDGET: Duration = Duration::from_secs(9);
/// create がゲストの `create` に最低限渡す期限。
pub const RELAY_MIN_DEADLINE: Duration = Duration::from_secs(1);
// create の予算の配分（REPAIR-5）: 検証と launch は、中継（接続・最短の期限・応答の余裕）と失敗時の停止の分を
// 先に引いた残りで待つ。実 VM の停止（`LAUNCH_STOP_TIMEOUT`）でも launch に 2 秒が残る。
const _: () = assert!(
    LAUNCH_STOP_TIMEOUT.as_millis()
        + RELAY_CONNECT_TIMEOUT.as_millis()
        + RELAY_MIN_DEADLINE.as_millis()
        + RELAY_REPLY_MARGIN.as_millis()
        + 2_000
        <= OP_BUDGET.as_millis()
);
/// 中継の記録の語彙: 接続できなかった。
const RELAY_CONNECT_FAILED: &str = "connect-failed";
/// 中継の記録の語彙: 予算が残らず中継しなかった。
const RELAY_NO_TIME: &str = "no-time";

const MSG_UNSUPPORTED_HOST: &str = "Virtualization.framework is only available on macOS";
const MSG_CONFIG_REJECTED: &str = "VM configuration was rejected";
const MSG_VIRTIOFS_IO_FAILED: &str = "virtiofs I/O operation failed";
const MSG_PLATFORM_FAILED: &str = "platform operation failed";
const MSG_VALIDATION_TIMEOUT: &str = "request validation did not finish in time";
const MSG_LAUNCH_TIMEOUT: &str = "VM launch did not finish in time";
const MSG_WORKERS_BUSY: &str = "too many operations are blocked on the host file system";
const MSG_WORKER_FAILED: &str = "isolated operation failed";
const MSG_NO_SHARES: &str = "no shared directories are configured for bundles";
const MSG_BUNDLE_NOT_SHARED: &str = "bundle is not under a shared directory";
const MSG_NO_CONSOLE_LOG_DIR: &str = "no console log directory is configured";
const MSG_BIND_SOURCE_REJECTED: &str =
    "bind mount source must be an existing directory under a shared directory without symlinks";
const MSG_BIND_NOT_DIRECTORY: &str =
    "bind mounts of non-directories are not supported on macOS yet";
const MSG_BIND_WRITABLE: &str = "writable bind mounts are not supported on macOS yet";
const MSG_TOO_MANY_BINDS: &str = "too many bind mounts for the macOS VM";
const MSG_CONFIG_REWRITE_FAILED: &str = "bundle config.json could not be rewritten";
const MSG_GUEST_COMMAND_FAILED: &str = "guest runtime command failed";
const MSG_RELAY_TIMEOUT: &str = "guest runtime command did not finish in time";
const MSG_RELAY_UNAVAILABLE: &str = "guest runtime is unavailable";
const MSG_RELAY_FAILED: &str = "guest runtime relay failed";
const MSG_MOUNT_TYPE_UNSUPPORTED: &str = "mount type is not supported";
const MSG_CONFIG_UNREADABLE: &str = "bundle config.json could not be read";
const MSG_CONFIG_TOO_LARGE: &str = "bundle config.json is too large";
const MSG_CONFIG_INVALID: &str = "bundle config.json is not valid";
const MSG_ROOT_WRITABLE: &str = "writable root filesystems are not supported on macOS yet";
const MSG_ROOT_ABSOLUTE: &str = "absolute root paths are not supported on macOS yet";
const MSG_ROOT_OUTSIDE: &str = "root path must stay inside the bundle";
const MSG_CONSOLE_LOG_DIR_FAILED: &str = "console log directory could not be prepared";
const MSG_CONSOLE_DIR_UNSAFE: &str = "console log directory of the container is not a directory owned by the plugin user with mode 0700";
const MSG_ID_CASE_COLLISION: &str = "container id differs only in case from an existing container";
const MSG_KILL_ALL_UNSUPPORTED: &str = "killing all processes is not supported on macOS yet";
/// stop で受ける唯一のシグナル（ゲスト〔Linux〕の SIGKILL の番号。ゲスト内 CLI へそのまま渡す）。
const SIGKILL: u8 = 9;
const MSG_STOP_UNSUPPORTED: &str =
    "only SIGKILL with no grace period is supported for stop on macOS yet";
const MSG_GUEST_STATE_INVALID: &str = "guest state output is not valid";

/// platform-macos への委譲境界。実機は [`PlatformBackend`]、テストは偽実装。
pub trait MacosBackend {
    /// 起動済み VM のハンドル。drop で資源を手放す。
    type Handle;
    /// VM を構築して起動する（失敗時の後始末は実装側が担う）。待ちは `within`（と実装の上限）を超えない。
    fn launch(&self, spec: &VmConfigSpec, within: Duration) -> Result<Self::Handle, BackendError>;
    /// 期限つきで VM を停止する（破壊的な停止）。
    fn stop(&self, handle: &Self::Handle) -> Result<(), BackendError>;
    /// [`MacosBackend::stop`] が 1 回に最大で待つ時間。一括停止の予算配分に使う。
    fn stop_timeout(&self) -> Duration;
    /// ゲストへ協調停止を要求し、止まるのを待たずに返す（`stop_all` が要求を並べてから待つ。MAC-4）。
    /// 既定は要求できない扱いで、`stop_all` はその VM を破壊的な停止で止める。
    fn request_stop(&self, _handle: &Self::Handle) -> StopRequest {
        StopRequest::Refused
    }
    /// `within` を上限に状態を照会する。既定は照会できない扱い（`stop_all` はその VM を強制停止へ回す）。
    fn poll_stopped(&self, _handle: &Self::Handle, _within: Duration) -> StopPoll {
        StopPoll::QueryFailed
    }
    /// [`MacosBackend::request_stop`] と [`MacosBackend::poll_stopped`] が 1 回に最大で待つ時間（既定 0）。
    fn request_timeout(&self) -> Duration {
        Duration::ZERO
    }
    /// ゲスト内 CLI を vsock の中継で 1 回実行し、記録と stdout を返す（MAC-4）。`deadline` はゲストへ渡す期限。
    /// 待ちは [`RELAY_CONNECT_TIMEOUT`] + `deadline` + [`RELAY_REPLY_MARGIN`] を超えない。stdout は
    /// 終了状態を受け取れたときだけ中身を持つ（state の応答に使う）。
    fn relay(
        &self,
        handle: &Self::Handle,
        deadline: Duration,
        argv: &[&[u8]],
    ) -> (RelayReport, Vec<u8>);
}

/// 1 回の中継の記録（REPAIR-4）。stdout・stderr は持たない（要求由来の値を反射しない。ERR-1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayReport {
    /// ゲストの CLI の終了状態、または失敗の語彙（`relay_client::RelayError::code`・`connect-failed`・`no-time`）。
    pub outcome: Result<ExitStatus, &'static str>,
    /// 中継の所要時間（接続を含む）。
    pub elapsed: Duration,
}

/// [`MacosBackend::request_stop`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopRequest {
    /// 要求の前に既に止まっていた。
    AlreadyStopped,
    /// 要求した（止まったかは [`MacosBackend::poll_stopped`] で確かめる）。
    Requested,
    /// 要求できなかった・失敗した・期限内に決着しなかった。
    Refused,
}

/// [`MacosBackend::poll_stopped`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StopPoll {
    /// 停止済み（`Stopped`）。
    Stopped,
    /// まだ止まっていない（電源断の途中の `Stopping` を含む）。
    NotStopped,
    /// 期限内に状態を照会できなかった。`stop_all` はその VM を待たずに強制停止へ回す。
    QueryFailed,
}

/// [`MacosBackend`] の失敗。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BackendError {
    /// platform-macos が返したエラー。
    Platform(PlatformError),
    /// 非 macOS ビルド。Virtualization.framework を呼べない（fail-closed）。
    UnsupportedHost,
    /// 起動全体の期限（`after`）内に `launch` が終わらなかった。作業スレッドは起動を続け得るため、
    /// VM が作られた可能性がある（期限後に完成した VM は drop の停止要求へ回るが、完了は確認できない）。
    LaunchTimedOut { after: Duration },
    /// `launch` を開始しなかった（作業スレッドの上限・作業スレッドの起動失敗）。VM は作られていない。
    /// `busy` は上限に達していた場合 true。
    LaunchNotStarted { busy: bool },
}

impl BackendError {
    /// VM が既に停止済み（`Stopped`）で停止操作が `InvalidState` になった場合 true。
    ///
    /// ゲスト側のシャットダウン後は再試行しても同じ理由で失敗し解放できなくなるため、呼び出し側は
    /// 停止済みとして登録を外す（TASK-115.3・MAC-1）。停止完了を確認できるのは `Stopped` だけで、
    /// `Error` を含む他の状態は停止を確認できないため false（登録を残し、`stop` は失敗、`stop_all` は
    /// `remaining` に数える。停止未確認を成功扱いしない。REPAIR-3）。`Error` の VM が `Stopped` へ
    /// 遷移した後の `stop` 再試行で登録が外れる。遷移するかは実機未確認。
    fn is_already_halted(&self) -> bool {
        use fandhe_container_platform_macos::vm::VmState;
        matches!(
            self,
            BackendError::Platform(PlatformError::Vm(VmError::InvalidState {
                state: VmState::Stopped,
                ..
            }))
        )
    }

    /// 停止操作が `Stopping`（電源断の途中）で拒否された場合 true。`stop_all` は `Stopped` を待つ。
    fn is_stopping(&self) -> bool {
        use fandhe_container_platform_macos::vm::VmState;
        matches!(
            self,
            BackendError::Platform(PlatformError::Vm(VmError::InvalidState {
                state: VmState::Stopping,
                ..
            }))
        )
    }
}

impl BackendError {
    /// 失敗した `launch` が VM（Virtualization.framework のインスタンス）を作った可能性がある場合 true。
    ///
    /// 非 macOS の `UnsupportedHost`・VM 構成の構築失敗（`PlatformError::Config`）・VM 生成前に確定する
    /// `VirtualizationUnsupported` / `InvalidConfiguration` / `InvalidTimeout` は VM が存在しないので false。
    /// 起動・停止・mount 待ちの失敗や未知の分類は停止を確認できないため true（fail-closed。REPAIR-3）。
    fn vm_may_exist(&self) -> bool {
        match self {
            BackendError::UnsupportedHost => false,
            BackendError::LaunchNotStarted { .. } => false,
            BackendError::LaunchTimedOut { .. } => true,
            BackendError::Platform(PlatformError::Config(_)) => false,
            BackendError::Platform(PlatformError::Vm(
                VmError::VirtualizationUnsupported
                | VmError::InvalidConfiguration { .. }
                | VmError::InvalidTimeout { .. }
                // 取り消しは VM の開始要求より前にだけ起き、生成済みの VM は未開始のまま破棄されている。
                | VmError::Cancelled { .. },
            )) => false,
            BackendError::Platform(_) => true,
        }
    }
}

impl From<PlatformError> for BackendError {
    fn from(e: PlatformError) -> Self {
        BackendError::Platform(e)
    }
}

/// 実バックエンド。macOS では `Vm::launch` / `Vm::stop` へ委譲し、他 OS では常に `UnsupportedHost`。
///
/// `launch` は [`crate::isolate`] の作業スレッドで実行する。`workers` はその生存数（複製は計数を共有する）。
#[derive(Debug, Default, Clone)]
pub struct PlatformBackend {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    workers: Workers,
}

#[cfg(target_os = "macos")]
impl MacosBackend for PlatformBackend {
    type Handle = fandhe_container_platform_macos::vm::Vm;

    fn launch(&self, spec: &VmConfigSpec, within: Duration) -> Result<Self::Handle, BackendError> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use fandhe_container_platform_macos::vm::{OpTimeouts, Vm};
        // 値は固定で範囲内だが、失敗しても panic せず構造化エラーへ写す。
        let timeouts = OpTimeouts::try_new(
            LAUNCH_START_TIMEOUT,
            LAUNCH_STOP_TIMEOUT,
            LAUNCH_STATE_QUERY_TIMEOUT,
        )
        .and_then(|t| t.with_guest_mount(LAUNCH_GUEST_MOUNT_TIMEOUT))
        .and_then(|t| t.with_share_scan(SHARE_SCAN_TIMEOUT))
        .and_then(|t| t.with_graceful_stop(PLUGIN_STOP_GRACE))
        .map_err(PlatformError::Vm)?;
        // 構成構築のファイルシステム操作は取り消せないため、起動全体を作業スレッドへ隔離して期限つきで待つ。
        // 期限後に完成した `Vm` は受け手が無く作業スレッド側で drop され、停止要求が走る（REPAIR-5）。
        let spec = spec.clone();
        // 期限超過時に立てる取り消しフラグ。作業スレッドは VM の生成前・開始要求前に確認して起動を中止する
        // （応答後に VM が共有つきで起動するのを避ける。OS 呼び出し中・開始要求の後は取り消せない）。
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let wait = within.min(LAUNCH_TOTAL_TIMEOUT);
        match isolate::run(&self.workers, wait, move || {
            Vm::launch_cancellable(&spec, timeouts, &worker_cancel)
        }) {
            Ok(launched) => Ok(launched?),
            Err(IsolateError::Timeout { after }) => {
                cancel.store(true, Ordering::SeqCst);
                Err(BackendError::LaunchTimedOut { after })
            }
            Err(IsolateError::Busy) => Err(BackendError::LaunchNotStarted { busy: true }),
            // 作業スレッドを起動できなかった場合は起動を始めていない（VM なし）。
            Err(IsolateError::SpawnFailed) => Err(BackendError::LaunchNotStarted { busy: false }),
            // 起動を始めた作業スレッドが結果を返さずに終わった場合、VM が作られたかを確かめられない（fail-closed）。
            Err(IsolateError::Died) => Err(BackendError::LaunchTimedOut { after: wait }),
        }
    }

    fn stop_timeout(&self) -> Duration {
        LAUNCH_STOP_TIMEOUT
    }

    fn stop(&self, handle: &Self::Handle) -> Result<(), BackendError> {
        handle.stop().map_err(|e| PlatformError::Vm(e).into())
    }

    fn request_stop(&self, handle: &Self::Handle) -> StopRequest {
        use fandhe_container_platform_macos::vm::RequestOutcome;
        match handle.request_stop() {
            RequestOutcome::AlreadyStopped => StopRequest::AlreadyStopped,
            RequestOutcome::Requested => StopRequest::Requested,
            _ => StopRequest::Refused,
        }
    }

    fn poll_stopped(&self, handle: &Self::Handle, within: Duration) -> StopPoll {
        use fandhe_container_platform_macos::vm::VmState;
        match handle.state_within(within) {
            Some(VmState::Stopped) => StopPoll::Stopped,
            Some(_) => StopPoll::NotStopped,
            None => StopPoll::QueryFailed,
        }
    }

    fn request_timeout(&self) -> Duration {
        LAUNCH_STATE_QUERY_TIMEOUT
    }

    fn relay(
        &self,
        handle: &Self::Handle,
        deadline: Duration,
        argv: &[&[u8]],
    ) -> (RelayReport, Vec<u8>) {
        use fandhe_container_platform_macos::vsock::VsockPort;
        let started = Instant::now();
        let conn = VsockPort::try_new(GUEST_RELAY_PORT)
            .and_then(|port| handle.connect_vsock(port, RELAY_CONNECT_TIMEOUT));
        let (outcome, stdout) = match conn {
            Ok(stream) => {
                let conn = std::os::unix::net::UnixStream::from(stream.into_owned_fd());
                let (report, stdout) =
                    report_from_run(crate::relay_client::run(&conn, deadline, argv));
                (report.outcome, stdout)
            }
            Err(_) => (Err(RELAY_CONNECT_FAILED), Vec::new()),
        };
        let report = RelayReport {
            outcome,
            elapsed: started.elapsed(),
        };
        (report, stdout)
    }
}

/// 非 macOS 用の構築不能なハンドル型（起動が成功しないことを型で表す）。
#[cfg(not(target_os = "macos"))]
#[derive(Debug)]
pub enum NoVm {}

#[cfg(not(target_os = "macos"))]
impl MacosBackend for PlatformBackend {
    type Handle = NoVm;

    fn launch(
        &self,
        _spec: &VmConfigSpec,
        _within: Duration,
    ) -> Result<Self::Handle, BackendError> {
        Err(BackendError::UnsupportedHost)
    }

    fn stop(&self, handle: &Self::Handle) -> Result<(), BackendError> {
        match *handle {}
    }

    fn stop_timeout(&self) -> Duration {
        LAUNCH_STOP_TIMEOUT
    }

    fn request_timeout(&self) -> Duration {
        LAUNCH_STATE_QUERY_TIMEOUT
    }

    fn relay(
        &self,
        handle: &Self::Handle,
        _deadline: Duration,
        _argv: &[&[u8]],
    ) -> (RelayReport, Vec<u8>) {
        match *handle {}
    }
}

/// `relay_client::run` の記録を [`RelayReport`] と stdout へ写す（stderr は捨てる。ERR-1）。
#[cfg(all(unix, any(target_os = "macos", test)))]
fn report_from_run(run: crate::relay_client::RelayRun) -> (RelayReport, Vec<u8>) {
    let (outcome, stdout) = match run.result {
        Ok(o) => (Ok(o.status), o.stdout),
        Err(e) => (Err(e.code()), Vec::new()),
    };
    let report = RelayReport {
        outcome,
        elapsed: run.elapsed,
    };
    (report, stdout)
}

enum State<H> {
    /// VM は起動済みで、ゲストの create が成功した。
    Created(H),
    /// VM の起動、または失敗後の停止を確認できなかった。`Vm` の drop による停止要求は非同期で完了を待てない
    /// ため、`start` と `stop` による登録解除（同じ ID の再 `create`）を拒否し、VM の重複起動を防ぐ（REPAIR-3）。
    /// 登録は plugin プロセス終了まで残る。
    LaunchFailed,
    /// ゲストの start が成功した。
    Running(H),
}

struct Entry<H> {
    state: State<H>,
    /// status 応答で返すインスタンス識別子（create の要求の値か、本 plugin が割り当てた値）。
    instance: u64,
}

/// VM がどの経路で止まったか（`plugin.op` の `stop_route` と `plugin.cleanup` の件数の語彙。REPAIR-4・MAC-4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopRoute {
    /// 停止の前に既に止まっていた。
    AlreadyStopped,
    /// ゲストが協調停止の要求を受けて猶予内に自ら止まった。
    Graceful,
    /// 破壊的な停止で止めた（協調停止の猶予切れ・要求できなかった場合を含む）。
    Forced,
}

impl StopRoute {
    /// 構造化ログの値（固定の語彙。`Debug` の綴りは出さない）。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AlreadyStopped => "already_stopped",
            Self::Graceful => "graceful",
            Self::Forced => "forced",
        }
    }
}

/// [`MacosRuntimeAdapter::stop_all`] の結果（件数のみ。秘匿情報を含めない）。
///
/// `graceful`・`forced`・`already_stopped` は `stopped` の経路ごとの内訳で、和は `stopped` に等しい。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopAllSummary {
    /// 停止に成功した実行中 VM の数。
    pub stopped: usize,
    /// 停止に失敗して残った実行中 VM と、起動失敗後に停止を確認できない VM の数。
    pub remaining: usize,
    /// `stopped` のうち協調停止で止まった数（[`StopRoute::Graceful`]）。
    pub graceful: usize,
    /// `stopped` のうち破壊的な停止で止めた数（[`StopRoute::Forced`]）。
    pub forced: usize,
    /// `stopped` のうち既に止まっていた数（[`StopRoute::AlreadyStopped`]）。
    pub already_stopped: usize,
}

impl StopAllSummary {
    /// `plugin.cleanup` の 1 行 JSON。項目は `event`・`stopped`・`remaining`・`graceful`・`forced`・
    /// `already_stopped` の順で、値は固定の識別子と数値のみ（`main.rs` が stderr へ出す。REPAIR-4）。
    pub fn to_json_line(&self) -> String {
        format!(
            "{{\"event\":\"plugin.cleanup\",\"stopped\":{},\"remaining\":{},\"graceful\":{},\"forced\":{},\"already_stopped\":{}}}",
            self.stopped, self.remaining, self.graceful, self.forced, self.already_stopped
        )
    }

    fn count(&mut self, route: StopRoute) {
        self.stopped += 1;
        match route {
            StopRoute::Graceful => self.graceful += 1,
            StopRoute::Forced => self.forced += 1,
            StopRoute::AlreadyStopped => self.already_stopped += 1,
        }
    }
}

/// 1 回の操作の計測結果（REPAIR-4）。入力値（id・パス・cmdline）は含めず、固定の列挙名と数値のみ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpEvent {
    /// 操作名（`create` / `start` / `stop` / `kill` / `delete` / `state` のいずれか。`Ping` は計測しない）。
    pub op: &'static str,
    /// 失敗時のエラーコード名（成功は `None`）。
    pub error_code: Option<&'static str>,
    /// この操作の所要時間（マイクロ秒）。
    pub latency_us: u64,
    /// この操作種別の累計成功数。
    pub ok_total: u64,
    /// この操作種別の累計失敗数。
    pub err_total: u64,
    /// 成功した `delete` で VM が止まった経路（他の操作・失敗では `None`）。
    pub stop_route: Option<StopRoute>,
    /// ゲストへの中継の記録（中継しなかった操作では `None`）。
    pub relay: Option<RelayReport>,
}

impl OpEvent {
    /// 構造化ログ 1 行分の JSON（固定の識別子と数値のみで、エスケープ不要）。
    ///
    /// 項目は `event`・`op`・`result`・`code`（失敗時のみ）・`latency_us`・`ok_total`・`err_total`・
    /// `stop_route`（[`StopRoute::as_str`]。値があるときのみ）・中継の記録（`relay`・`relay_exit` または
    /// `relay_signal`・`relay_us`。中継したときのみ）の順。
    pub fn to_json_line(&self) -> String {
        let result = if self.error_code.is_some() {
            "err"
        } else {
            "ok"
        };
        let code = self
            .error_code
            .map_or_else(String::new, |c| format!(",\"code\":\"{c}\""));
        let route = self.stop_route.map_or_else(String::new, |r| {
            format!(",\"stop_route\":\"{}\"", r.as_str())
        });
        let relay = self.relay.map_or_else(String::new, |r| {
            let outcome = match r.outcome {
                Ok(ExitStatus::Code(n)) => format!("\"exit\",\"relay_exit\":{n}"),
                Ok(ExitStatus::Signal(n)) => format!("\"signal\",\"relay_signal\":{n}"),
                Err(c) => format!("\"{c}\""),
            };
            let us = u64::try_from(r.elapsed.as_micros()).unwrap_or(u64::MAX);
            format!(",\"relay\":{outcome},\"relay_us\":{us}")
        });
        format!(
            "{{\"event\":\"plugin.op\",\"op\":\"{}\",\"result\":\"{result}\"{code},\"latency_us\":{},\"ok_total\":{},\"err_total\":{}{route}{relay}}}",
            self.op, self.latency_us, self.ok_total, self.err_total
        )
    }
}

/// 操作種別ごとの累計 [成功, 失敗]（create / start / stop / kill / delete / state の順）。
type OpCounts = [[u64; 2]; 6];

/// VM を [`MacosBackend`] で起動・停止し、コンテナの操作をゲスト内 CLI へ中継する要求ハンドラ。
pub struct MacosRuntimeAdapter<B: MacosBackend> {
    backend: B,
    entries: BTreeMap<String, Entry<B::Handle>>,
    counts: OpCounts,
    sink: Box<dyn FnMut(&OpEvent)>,
    /// ゲストカーネルの配置（既定 [`GUEST_KERNEL_PATH`]）。
    guest_kernel: PathBuf,
    /// ゲスト initrd の配置（既定 [`GUEST_INITRD_PATH`]）。
    guest_initrd: PathBuf,
    /// 要求に instance が無いとき次に割り当てる値。
    next_instance: u64,
    /// create の検証全体を待つ上限（既定 [`CREATE_VALIDATION_TIMEOUT`]。テストだけが差し替える）。
    create_validation_timeout: Duration,
    /// create の検証を隔離する作業スレッドの生存数。
    workers: Workers,
    /// bundle を置く共有ルート（既定は空で、create は断る）。
    shares: VirtiofsSharesSpec,
    /// VM のシリアルコンソールのログを置くディレクトリ（既定は無く、create は断る）。
    console_log_dir: Option<PathBuf>,
    /// 1 回の操作の予算（既定 [`OP_BUDGET`]。テストだけが差し替える）。
    op_budget: Duration,
    /// 処理中の操作の中継の記録（`handle` が計測イベントへ移す）。
    last_relay: Option<RelayReport>,
    /// テスト専用: 次の create を、検証の後・`config.json` の書き換えの前で、送信側が閉じるまで作業スレッド内で止める
    /// （応答しない OS 呼び出しの代役）。
    #[cfg(test)]
    validation_gate: Option<std::sync::mpsc::Receiver<()>>,
    /// テスト専用: bundle を `/` 始まりの要求値からこのディレクトリ配下へ読み替える（`RuntimeBundle` は `/` 始まりを
    /// 要求し、Windows の一時ディレクトリを表せないため。状態管理の試験を全 OS で回す）。
    #[cfg(test)]
    bundle_root: Option<PathBuf>,
}

impl<B: MacosBackend> MacosRuntimeAdapter<B> {
    /// 空の登録簿で作る。
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            entries: BTreeMap::new(),
            counts: [[0; 2]; 6],
            sink: Box::new(|_| {}),
            guest_kernel: PathBuf::from(GUEST_KERNEL_PATH),
            guest_initrd: PathBuf::from(GUEST_INITRD_PATH),
            next_instance: 1,
            create_validation_timeout: CREATE_VALIDATION_TIMEOUT,
            workers: Workers::default(),
            shares: VirtiofsSharesSpec::default(),
            console_log_dir: None,
            op_budget: OP_BUDGET,
            last_relay: None,
            #[cfg(test)]
            validation_gate: None,
            #[cfg(test)]
            bundle_root: None,
        }
    }

    /// 操作ごとの計測イベントの出力先を設定する（既定は捨てる。`main.rs` が stderr の JSON 行へ出す。REPAIR-4）。
    #[must_use]
    pub fn with_op_sink(mut self, sink: impl FnMut(&OpEvent) + 'static) -> Self {
        self.sink = Box::new(sink);
        self
    }

    /// ゲストカーネル・initrd の配置を差し替える（既定は [`GUEST_KERNEL_PATH`]・[`GUEST_INITRD_PATH`]。
    /// 試験と実機確認の `real_vm` が使う）。create の検証で実在を確かめる。
    #[must_use]
    pub fn with_guest_boot(
        mut self,
        kernel: impl Into<PathBuf>,
        initrd: impl Into<PathBuf>,
    ) -> Self {
        self.guest_kernel = kernel.into();
        self.guest_initrd = initrd.into();
        self
    }

    /// bundle を置く共有ルートを設定する（MAC-4）。
    ///
    /// ゲスト側マウント先（`with_guest_mount`）を持つ共有だけが対象。既定値は無く、空なら create は
    /// `FAILED_PRECONDITION` で断り VM を作らない（fail-closed）。
    #[must_use]
    pub fn with_shares(mut self, shares: VirtiofsSharesSpec) -> Self {
        self.shares = shares;
        self
    }

    /// VM のシリアルコンソールのログを置くディレクトリを設定する（MAC-1・MAC-4）。
    ///
    /// ゲストの mount 報告はコンソールで届くため、共有つきの VM に必須。ログは `<dir>/<id>/console.log`
    /// （ファイル名の長さを ID に依らせない。`<id>` は create が 0700 で作る）。
    /// 既定値は無く、未設定なら create は `FAILED_PRECONDITION` で断り VM を作らない（fail-closed）。
    #[must_use]
    pub fn with_console_log_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.console_log_dir = Some(dir.into());
        self
    }

    /// [`SHUTDOWN_BUDGET`] 内で [`Self::stop_all_within`] を行う。
    ///
    /// `Vm` の `Drop` は停止を要求するだけで待たないため、接続終了時に `main.rs` が明示的に呼ぶ。
    pub fn stop_all(&mut self) -> StopAllSummary {
        self.stop_all_within(SHUTDOWN_BUDGET)
    }

    /// 実行中の VM を総予算 `budget` 内で止め、止まった分を登録簿から外す（MAC-4・REPAIR-5）。
    ///
    /// 1. 各 VM へ協調停止を要求する（待たない）。要求できない VM は強制停止へ回す
    /// 2. 未停止の VM の強制停止分（1 台 [`MacosBackend::stop_timeout`]）と切り替えの余裕を残した時間だけ、停止を待つ
    ///    （[`PLUGIN_STOP_GRACE`] が上限）
    /// 3. 止まらない VM・照会できない VM だけを 1 台ずつ強制停止する。電源断の途中（`Stopping`）で断られたら
    ///    その VM の予約の範囲で `Stopped` を待つ
    ///
    /// 予算に収まらない VM・停止を確認できない VM（`LaunchFailed` を含む）は `remaining` に数えて登録に残す
    /// （呼び出し側が `plugin.cleanup` と終了コードで報告する。REPAIR-3）。
    pub fn stop_all_within(&mut self, budget: Duration) -> StopAllSummary {
        struct Target<'a, H> {
            id: &'a str,
            handle: &'a H,
            requested: bool,
            query_failed: bool,
            route: Option<StopRoute>,
        }
        let started = Instant::now();
        // 表現範囲を超える予算は期限なしとして扱う（panic させない）。
        let deadline = started.checked_add(budget);
        let per_stop = self.backend.stop_timeout();
        let per_request = self.backend.request_timeout();
        let left = || deadline.map(|d| d.saturating_duration_since(Instant::now()));
        let fits = |need: Duration| left().is_none_or(|l| l >= need);
        // `n` 台分の強制停止の時間。
        let reserve = |n: usize| per_stop.saturating_mul(u32::try_from(n).unwrap_or(u32::MAX));
        let mut summary = StopAllSummary {
            stopped: 0,
            remaining: 0,
            graceful: 0,
            forced: 0,
            already_stopped: 0,
        };
        let backend = &self.backend;
        let mut released: Vec<String> = Vec::new();
        let mut targets: Vec<Target<'_, B::Handle>> = Vec::new();
        for (id, entry) in &self.entries {
            match &entry.state {
                State::LaunchFailed => summary.remaining += 1,
                State::Created(handle) | State::Running(handle) => {
                    let mut t = Target {
                        id,
                        handle,
                        requested: false,
                        query_failed: false,
                        route: None,
                    };
                    // 停止を確かめた VM（`AlreadyStopped`）は強制停止しないため予約に数えない。
                    let pending = reserve(targets.iter().filter(|t| t.route.is_none()).count() + 1);
                    if fits(pending.saturating_add(per_request)) {
                        match backend.request_stop(handle) {
                            StopRequest::AlreadyStopped => {
                                t.route = Some(StopRoute::AlreadyStopped)
                            }
                            StopRequest::Requested => t.requested = true,
                            StopRequest::Refused => {}
                        }
                    } else if !fits(pending) {
                        summary.remaining += 1;
                        continue;
                    }
                    targets.push(t);
                }
            }
        }
        // 要求済みで、まだ止まっておらず照会もできている VM（待つ対象）。
        let waiting =
            |t: &Target<'_, B::Handle>| t.requested && !t.query_failed && t.route.is_none();
        let unstopped =
            |ts: &[Target<'_, B::Handle>]| ts.iter().filter(|t| t.route.is_none()).count();
        // 未停止の VM の強制停止分と、強制停止へ移る余裕を残した、待てる時間。
        let slack = |n: usize| {
            let by_grace = PLUGIN_STOP_GRACE.saturating_sub(started.elapsed());
            left().map_or(by_grace, |l| {
                l.saturating_sub(reserve(n).saturating_add(FORCE_HANDOFF_MARGIN))
                    .min(by_grace)
            })
        };
        'wait: while targets.iter().any(waiting) {
            for i in 0..targets.len() {
                let n = unstopped(&targets);
                let Some(t) = targets.get_mut(i) else { break };
                if !waiting(t) {
                    continue;
                }
                let s = slack(n);
                if s.is_zero() {
                    break 'wait;
                }
                match backend.poll_stopped(t.handle, per_request.min(s)) {
                    StopPoll::Stopped => t.route = Some(StopRoute::Graceful),
                    StopPoll::QueryFailed => t.query_failed = true,
                    StopPoll::NotStopped => {}
                }
            }
            let s = slack(unstopped(&targets));
            if s.is_zero() {
                break;
            }
            if targets.iter().any(waiting) {
                std::thread::sleep(GRACEFUL_POLL_INTERVAL.min(s));
            }
        }
        for i in 0..targets.len() {
            let later = targets
                .get(i + 1..)
                .map_or(0, |rest| rest.iter().filter(|t| t.route.is_none()).count());
            let Some(t) = targets.get_mut(i) else { break };
            // 待ちの遅れ（sleep・照会の超過）は FORCE_HANDOFF_MARGIN まで許して強制停止を呼ぶ。
            if t.route.is_none() && fits(per_stop.saturating_sub(FORCE_HANDOFF_MARGIN)) {
                t.route = match backend.stop(t.handle) {
                    Ok(()) => Some(StopRoute::Forced),
                    // 要求した VM が強制停止の前に止まっていたら、遅れて協調停止で止まったものとして数える。
                    Err(e) if e.is_already_halted() && t.requested => Some(StopRoute::Graceful),
                    Err(e) if e.is_already_halted() => Some(StopRoute::AlreadyStopped),
                    // 電源断の途中。後の VM の強制停止分を残した時間だけ `Stopped` を待つ（`Vm::shutdown` と同じ）。
                    Err(e) if e.is_stopping() => {
                        // 待ちはこの VM の強制停止の予約（`per_stop`）までで、後の VM の予約は残す。
                        let settle = Instant::now().checked_add(per_stop);
                        let within = || {
                            let own = settle
                                .map_or(per_stop, |d| d.saturating_duration_since(Instant::now()));
                            left().map_or(own, |l| own.min(l.saturating_sub(reserve(later))))
                        };
                        let mut route = None;
                        while !within().is_zero() {
                            match backend.poll_stopped(t.handle, per_request.min(within())) {
                                StopPoll::Stopped if t.requested => {
                                    route = Some(StopRoute::Graceful)
                                }
                                StopPoll::Stopped => route = Some(StopRoute::AlreadyStopped),
                                // 照会の失敗も止まっていない扱いで、予約の範囲で照会を続ける（`Vm::shutdown` と同じ）。
                                StopPoll::NotStopped | StopPoll::QueryFailed => {
                                    std::thread::sleep(GRACEFUL_POLL_INTERVAL.min(within()));
                                    continue;
                                }
                            }
                            break;
                        }
                        route
                    }
                    Err(_) => None,
                };
            }
            match t.route {
                Some(route) => {
                    summary.count(route);
                    released.push(t.id.to_string());
                }
                None => summary.remaining += 1,
            }
        }
        for id in released {
            self.entries.remove(&id);
        }
        summary
    }

    /// 同時に実行できる VM 数の上限。[`SHUTDOWN_BUDGET`] を 1 台の最悪の所要（要求の発行
    /// [`MacosBackend::request_timeout`] + 強制停止 [`MacosBackend::stop_timeout`]）で割った数から 1 台分の
    /// 処理余裕を引いた数（最低 1。所要が 0 なら制限しない。実機の 1 秒 + 2 秒では 1）。
    /// 協調停止の待ちは全台で共有するため 1 台分には数えない。余裕は、先の VM が最悪の所要を使っても
    /// 最後の VM の強制停止の時間が残るようにするため（REPAIR-5）。登録はすべて VM を持つか停止未確認
    /// （`LaunchFailed`）で算入され、超える `create` は `FAILED_PRECONDITION` になる（REPAIR-3）。
    fn max_running(&self) -> usize {
        let per_vm = self
            .backend
            .request_timeout()
            .saturating_add(self.backend.stop_timeout())
            .as_millis();
        if per_vm == 0 {
            return usize::MAX;
        }
        usize::try_from(SHUTDOWN_BUDGET.as_millis() / per_vm)
            .unwrap_or(usize::MAX)
            .saturating_sub(1)
            .max(1)
    }

    /// bundle を検証して VM を起動し、ゲスト内 CLI の `create` を中継する（MAC-4）。
    ///
    /// - 前提: bundle が共有ルート（[`Self::with_shares`]）の配下にあり、ゲストへはゲスト側のパスを渡す。共有か
    ///   コンソールログの置き場が無ければ `FAILED_PRECONDITION`、配下に無ければ `INVALID_ARGUMENT`（VM は作らない）
    /// - ID: 登録中の ID と大文字小文字だけが違えば `ALREADY_EXISTS`。ログのディレクトリ `<id>` が 0700・
    ///   自分の所有でなければ `FAILED_PRECONDITION`（IO-5）
    /// - instance: 要求に値があればそれを、`null` なら 1 から順に割り当てた値を、以後の status 応答で返す
    /// - 期限: `OP_BUDGET` の残りから、中継（接続・最短の期限・応答の余裕）と停止の分を先に引き、検証
    ///   （`CREATE_VALIDATION_TIMEOUT` まで）と launch はその残りで待つ。残らなければ VM を作らず `TIMEOUT`。
    ///   作業枠が埋まっていれば `UNAVAILABLE`（REPAIR-5）
    /// - 中継が失敗したら VM を止めて登録しない。停止を確かめられなければ `LaunchFailed` で残す（REPAIR-3）
    fn create(
        &mut self,
        body: CreateBody,
        started: Instant,
    ) -> Result<RuntimeResponse, PluginError> {
        let CreateBody {
            id,
            bundle,
            instance,
            ..
        } = body;
        if self.entries.contains_key(id.as_str()) {
            return Err(PluginError::new(
                PluginErrorCode::AlreadyExists,
                "container already exists",
            ));
        }
        // ID はコンソールログのディレクトリ名になる。macOS の既定の APFS は大文字小文字を区別しないため、
        // 大文字小文字だけが違う登録中の ID とは同じディレクトリを共有してしまう（IO-5）。ASCII で大文字を
        // 区別できる符号化は 255 バイトの ID で NAME_MAX を超えるため、create で断る（理由は macos-shared-vm.md）。
        if self
            .entries
            .keys()
            .any(|k| k.eq_ignore_ascii_case(id.as_str()))
        {
            return Err(PluginError::new(
                PluginErrorCode::AlreadyExists,
                MSG_ID_CASE_COLLISION,
            ));
        }
        if self.entries.len() >= MAX_CONTAINERS {
            return Err(PluginError::new(
                PluginErrorCode::FailedPrecondition,
                "too many containers",
            ));
        }
        if self.entries.len() >= self.max_running() {
            return Err(PluginError::new(
                PluginErrorCode::FailedPrecondition,
                "too many running VMs",
            ));
        }
        if self.shares.shares().iter().all(|s| s.guest_mount.is_none()) {
            return Err(PluginError::new(
                PluginErrorCode::FailedPrecondition,
                MSG_NO_SHARES,
            ));
        }
        let Some(console_log) = &self.console_log_dir else {
            return Err(PluginError::new(
                PluginErrorCode::FailedPrecondition,
                MSG_NO_CONSOLE_LOG_DIR,
            ));
        };
        // RuntimeId は `[A-Za-z0-9._-]`・255 バイトまでに限り `.`・`..` を拒むため、1 つのパス成分に使える。
        // ファイル名を固定にし、世代の接尾辞を足しても NAME_MAX を超えないようにする。
        let console_dir = console_log.join(id.as_str());
        let console_log = console_dir.join("console.log");
        // 中継と失敗時の停止の分を先に取り、残りで検証と launch を待つ。
        let tail = self
            .backend
            .stop_timeout()
            .saturating_add(RELAY_CONNECT_TIMEOUT)
            .saturating_add(RELAY_MIN_DEADLINE)
            .saturating_add(RELAY_REPLY_MARGIN);
        let left = |started: Instant| {
            self.op_budget
                .saturating_sub(started.elapsed())
                .saturating_sub(tail)
        };
        let launch_timeout = || PluginError::new(PluginErrorCode::Timeout, MSG_LAUNCH_TIMEOUT);
        let validation = self.create_validation_timeout.min(left(started));
        if validation.is_zero() {
            return Err(launch_timeout());
        }
        // 以降はホストのファイルシステムに触れる。取り消せない呼び出しで要求処理を止めないよう作業スレッドへ
        // 隔離し、期限を過ぎたら結果を待たない。残った作業の副作用はログ用の空ディレクトリと、bind を書き換えた
        // `config.json` だけ（REPAIR-5）。
        let bundle = PathBuf::from(bundle.as_str());
        #[cfg(test)]
        let bundle = match &self.bundle_root {
            Some(root) => root.join(bundle.strip_prefix("/").unwrap_or(&bundle)),
            None => bundle,
        };
        let (kernel, initrd) = (self.guest_kernel.clone(), self.guest_initrd.clone());
        let shares = self.shares.clone();
        #[cfg(test)]
        let gate = self.validation_gate.take();
        let (spec, guest_bundle) = isolate::run(&self.workers, validation, move || {
            let plan = plan_bundle(&shares, &bundle)?;
            prepare_console_dir(&console_dir)?;
            let spec = build_spec(&kernel, &initrd, plan.shares, &console_log)?;
            #[cfg(test)]
            if let Some(gate) = gate {
                let _ = gate.recv();
            }
            // 検証が全部済んでから書く（検証で断る create は bundle を変えない）。launch 以降で失敗しても書き換えは
            // 戻さないため、bundle は create 1 回限り（CLI は create ごとに複製し直す）。
            if let Some(config) = &plan.config {
                write_bundle_config(&bundle, config, &plan.read)?;
            }
            Ok::<_, PluginError>((spec, plan.guest_bundle))
        })
        .map_err(|e| match e {
            IsolateError::Timeout { .. } => {
                PluginError::new(PluginErrorCode::Timeout, MSG_VALIDATION_TIMEOUT)
            }
            IsolateError::Busy => PluginError::new(PluginErrorCode::Unavailable, MSG_WORKERS_BUSY),
            IsolateError::SpawnFailed | IsolateError::Died => {
                PluginError::new(PluginErrorCode::Internal, MSG_WORKER_FAILED)
            }
        })??;
        let instance = instance.unwrap_or_else(|| {
            let assigned = self.next_instance;
            self.next_instance = self.next_instance.saturating_add(1);
            assigned
        });
        // VM が作られ得た失敗は LaunchFailed で残し、同じ ID の再 create を断る（停止は非同期で確認できず、
        // VM が重複し得る。後始末は backend.launch が担う。REPAIR-3）。
        let within = left(started);
        if within.is_zero() {
            return Err(launch_timeout());
        }
        let handle = match self.backend.launch(&spec, within) {
            Ok(handle) => handle,
            Err(e) => {
                if e.vm_may_exist() {
                    self.insert(&id, State::LaunchFailed, instance);
                }
                return Err(backend_to_plugin(&e));
            }
        };
        let argv = guest_argv(
            GuestCommand::Create {
                bundle: &guest_bundle,
            },
            &id,
        );
        let reserve = self.backend.stop_timeout();
        if let Err(e) = self.relay(&handle, started, reserve, &argv) {
            let state = match self.backend.stop(&handle) {
                Ok(()) => None,
                Err(stop) if stop.is_already_halted() => None,
                Err(_) => Some(State::LaunchFailed),
            };
            if let Some(state) = state {
                self.insert(&id, state, instance);
            }
            return Err(e);
        }
        self.insert(&id, State::Created(handle), instance);
        Ok(status(id, RuntimeState::Created, instance))
    }

    fn insert(&mut self, id: &RuntimeId, state: State<B::Handle>, instance: u64) {
        self.entries
            .insert(id.as_str().to_string(), Entry { state, instance });
    }

    /// 残りの予算から期限を決めてゲストへ中継し、記録を残す（REPAIR-4・REPAIR-5）。
    ///
    /// `reserve` は中継の後に要る時間（失敗時の VM の停止など）。予算が残らなければ中継せず `TIMEOUT`。
    fn relay(
        &mut self,
        handle: &B::Handle,
        started: Instant,
        reserve: Duration,
        argv: &[&[u8]],
    ) -> Result<(), PluginError> {
        let (report, _) = relay_within(
            &self.backend,
            self.op_budget,
            handle,
            started,
            reserve,
            argv,
        );
        self.last_relay = Some(report);
        relay_to_plugin(report.outcome)
    }

    /// ゲスト内 CLI の `start` を中継する（MAC-4）。
    ///
    /// - 前提: `created`。ほかは `FAILED_PRECONDITION`
    /// - 失敗: [`relay_not_sent`] の 2 通りだけ `created` のまま残す。ほかの失敗（0 以外の終了コードを含む）は
    ///   create の中継の失敗と同じく VM を止めて登録を外し、止まったか分からなければ `LaunchFailed` で残す
    ///   （REPAIR-3）
    fn start(&mut self, body: IdBody, started: Instant) -> Result<RuntimeResponse, PluginError> {
        let entry = self.entries.get(body.id.as_str()).ok_or_else(not_found)?;
        let State::Created(handle) = &entry.state else {
            return Err(PluginError::new(
                PluginErrorCode::FailedPrecondition,
                "container is not in the created state",
            ));
        };
        let argv = guest_argv(GuestCommand::Start, &body.id);
        let (report, _) = relay_within(
            &self.backend,
            self.op_budget,
            handle,
            started,
            self.backend.stop_timeout(),
            &argv,
        );
        self.last_relay = Some(report);
        if let Err(e) = relay_to_plugin(report.outcome) {
            if !relay_not_sent(report.outcome) {
                let halted = match self.backend.stop(handle) {
                    Ok(()) => true,
                    Err(stop) => stop.is_already_halted(),
                };
                if halted {
                    self.entries.remove(body.id.as_str());
                } else if let Some(entry) = self.entries.get_mut(body.id.as_str()) {
                    entry.state = State::LaunchFailed;
                }
            }
            return Err(e);
        }
        let instance = entry.instance;
        if let Some(entry) = self.entries.get_mut(body.id.as_str())
            && let State::Created(h) = std::mem::replace(&mut entry.state, State::LaunchFailed)
        {
            entry.state = State::Running(h);
        }
        Ok(status(body.id, RuntimeState::Running, instance))
    }

    /// 登録済みの VM のゲスト内 CLI へ `cmd` を中継する（stop・kill・delete・state の共通部。MAC-4）。
    ///
    /// - 戻り値: 中継の stdout と、ホストの登録の状態（`created` / `running`）・instance
    /// - エラー: 未登録は `NOT_FOUND`、停止未確認は `FAILED_PRECONDITION`、中継の失敗は [`relay_to_plugin`]
    /// - 登録は変えない（変えるのは呼び出し元）
    fn relay_to_entry(
        &mut self,
        id: &RuntimeId,
        started: Instant,
        reserve: Duration,
        cmd: GuestCommand<'_>,
    ) -> Result<(Vec<u8>, RuntimeState, u64), PluginError> {
        let entry = self.entries.get(id.as_str()).ok_or_else(not_found)?;
        let (handle, known) = match &entry.state {
            State::Created(h) => (h, RuntimeState::Created),
            State::Running(h) => (h, RuntimeState::Running),
            State::LaunchFailed => return Err(launch_unconfirmed()),
        };
        let argv = guest_argv(cmd, id);
        let (report, stdout) = relay_within(
            &self.backend,
            self.op_budget,
            handle,
            started,
            reserve,
            &argv,
        );
        self.last_relay = Some(report);
        relay_to_plugin(report.outcome)?;
        Ok((stdout, known, entry.instance))
    }

    /// ゲスト内 CLI の `stop --signal <n>` を中継する。VM は止めず、登録も変えない（MAC-4）。
    ///
    /// - 応答: ホストの登録の状態の Status。ゲストでの停止は待たない（core は State で確かめる）
    /// - SIGKILL・猶予 0 以外は中継の前に `UNIMPLEMENTED`。ゲストの stop は猶予も SIGKILL への切り替えも
    ///   持たず、2 回の中継で組むと途中の失敗の扱いが増えるため（REPAIR-3）
    /// - 失敗: 登録を変えない。stop は VM に触れないので、期限切れ・切断の後もホストとゲストはずれない
    fn stop(&mut self, body: StopBody, started: Instant) -> Result<RuntimeResponse, PluginError> {
        if body.signal.get() != SIGKILL || body.grace_ms.get() != 0 {
            return Err(PluginError::new(
                PluginErrorCode::Unimplemented,
                MSG_STOP_UNSUPPORTED,
            ));
        }
        let signal = body.signal.get().to_string();
        let cmd = GuestCommand::Stop { signal: &signal };
        let (_, known, instance) = self.relay_to_entry(&body.id, started, Duration::ZERO, cmd)?;
        Ok(status(body.id, known, instance))
    }

    /// シグナルをゲストへ中継する（MAC-4）。`stop_intent` なら `stop --signal`、それ以外は `kill`。
    ///
    /// - 応答: ホストの登録の状態の Status。ゲストでの停止は待たない（core は State で確かめる）
    /// - 失敗: VM と登録を変えない。kill は VM に触れないので、期限切れ・切断の後もホストとゲストはずれない
    /// - `AllProcesses` は中継の前に `UNIMPLEMENTED`（ゲスト内 CLI に全プロセス宛ての kill が無い）
    fn kill(&mut self, body: KillBody, started: Instant) -> Result<RuntimeResponse, PluginError> {
        if body.target == RuntimeKillTarget::AllProcesses {
            return Err(PluginError::new(
                PluginErrorCode::Unimplemented,
                MSG_KILL_ALL_UNSUPPORTED,
            ));
        }
        let signal = body.signal.get().to_string();
        let cmd = if body.stop_intent {
            GuestCommand::Stop { signal: &signal }
        } else {
            GuestCommand::Kill { signal: &signal }
        };
        let (_, known, instance) = self.relay_to_entry(&body.id, started, Duration::ZERO, cmd)?;
        Ok(status(body.id, known, instance))
    }

    /// ゲストの `delete` を中継し、VM を止めて登録を外す（MAC-4）。戻り値の [`StopRoute`] は VM の止まり方。
    ///
    /// - `force`: 中継せずに VM を止める。ゲストの状態ルートは VM の tmpfs にあり、VM と一緒に消える
    /// - 中継の失敗: VM と登録を残す。断られた delete でコンテナを止めず、終了コードからは未実行と言えないため
    /// - ゲストの `NOT_FOUND`: ゲストに消すものが無いので VM を止めて登録を外す。期限切れ・切断の後の再試行が
    ///   ここに来て、ホストとゲストがそろう
    /// - VM の停止の失敗: 登録を残す。再試行（`force` でも可）で止める
    fn delete(
        &mut self,
        body: DeleteBody,
        started: Instant,
    ) -> Result<(RuntimeResponse, StopRoute), PluginError> {
        if !body.force {
            let reserve = self.backend.stop_timeout();
            // 未登録の NOT_FOUND は下の登録の取得で同じ NOT_FOUND になる。
            match self.relay_to_entry(&body.id, started, reserve, GuestCommand::Delete) {
                Err(e) if e.code() != PluginErrorCode::NotFound => return Err(e),
                _ => {}
            }
        }
        let entry = self.entries.get(body.id.as_str()).ok_or_else(not_found)?;
        let route = match &entry.state {
            State::Created(h) | State::Running(h) => match self.backend.stop(h) {
                Ok(()) => StopRoute::Forced,
                Err(e) if e.is_already_halted() => StopRoute::AlreadyStopped,
                Err(e) => return Err(backend_to_plugin(&e)),
            },
            State::LaunchFailed => return Err(launch_unconfirmed()),
        };
        self.entries.remove(body.id.as_str());
        Ok((RuntimeResponse::Deleted(IdBody { id: body.id }), route))
    }

    /// ゲストの `state` を中継し、その状態を返す（MAC-4）。登録は変えない。
    ///
    /// - pid は返さない（ゲストの pid はホストの pid ではない）。終了コードも返さない
    /// - ゲストの出力が読めない・知らない状態は `INTERNAL`（固定文言。出力は反射しない。ERR-1）
    fn state(&mut self, body: IdBody, started: Instant) -> Result<RuntimeResponse, PluginError> {
        let (stdout, _, instance) =
            self.relay_to_entry(&body.id, started, Duration::ZERO, GuestCommand::State)?;
        let state = parse_guest_state(&stdout)
            .ok_or_else(|| PluginError::new(PluginErrorCode::Internal, MSG_GUEST_STATE_INVALID))?;
        Ok(status(body.id, state, instance))
    }
}

impl<B: MacosBackend> TypedRequestHandler for MacosRuntimeAdapter<B> {
    type Request = RuntimeRequest;
    type Response = RuntimeResponse;

    fn handle(&mut self, request: RuntimeRequest) -> Result<RuntimeResponse, PluginError> {
        let started = Instant::now();
        let mut stop_route = None;
        self.last_relay = None;
        let (idx, op, result) = match request {
            // ヘルスチェックは登録簿・バックエンド・ファイルシステム・計測に触れず即応答する（TASK-115.5）。
            // フレームループは単一スレッドで順次処理するため、先行要求の処理中は完了後に応答する。
            RuntimeRequest::Ping => return Ok(RuntimeResponse::Pong),
            RuntimeRequest::Create(body) => (0, "create", self.create(body, started)),
            RuntimeRequest::Start(body) => (1, "start", self.start(body, started)),
            RuntimeRequest::Stop(body) => (2, "stop", self.stop(body, started)),
            RuntimeRequest::Kill(body) => (3, "kill", self.kill(body, started)),
            RuntimeRequest::Delete(body) => {
                let result = self.delete(body, started).map(|(response, route)| {
                    stop_route = Some(route);
                    response
                });
                (4, "delete", result)
            }
            RuntimeRequest::State(body) => (5, "state", self.state(body, started)),
        };
        let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let slot = usize::from(result.is_err());
        if let Some(c) = self.counts.get_mut(idx).and_then(|c| c.get_mut(slot)) {
            *c = c.saturating_add(1);
        }
        let [ok_total, err_total] = self.counts.get(idx).copied().unwrap_or([0; 2]);
        let event = OpEvent {
            op,
            error_code: result.as_ref().err().map(|e| e.code().as_str()),
            latency_us,
            ok_total,
            err_total,
            stop_route,
            relay: self.last_relay.take(),
        };
        (self.sink)(&event);
        result
    }
}

/// pid・終了コードを持たない状態応答（VM の中のプロセスはまだ観測できない。REPAIR-3）。
fn status(id: RuntimeId, state: RuntimeState, instance: u64) -> RuntimeResponse {
    RuntimeResponse::Status(StatusBody {
        id,
        state,
        pid: None,
        exit_code: None,
        instance: Some(instance),
    })
}

fn invalid(msg: &str) -> PluginError {
    PluginError::new(PluginErrorCode::InvalidArgument, msg)
}

fn not_found() -> PluginError {
    PluginError::new(PluginErrorCode::NotFound, "container not found")
}

fn launch_unconfirmed() -> PluginError {
    PluginError::new(
        PluginErrorCode::FailedPrecondition,
        "previous launch failed and VM shutdown is unconfirmed",
    )
}

/// 中継するゲスト内 CLI のサブコマンド。
#[derive(Clone, Copy)]
enum GuestCommand<'a> {
    /// `create --bundle <ゲスト側のパス>`。
    Create { bundle: &'a str },
    /// `start`（グローバルの `--guest-cgroup` を付け、systemd を使わない起動にする）。
    Start,
    /// `stop --signal <番号>`（停止の意図を立てる）。
    Stop { signal: &'a str },
    /// `kill <id> <番号>`（意図を立てない。シグナルは ID の後ろの位置引数）。
    Kill { signal: &'a str },
    /// `delete`（`--force` は付けない。force の delete は中継しない）。
    Delete,
    /// `state`（状態を 1 行の JSON で stdout へ出す）。
    State,
}

/// ゲスト内 CLI へ渡す argv を組む（中継する argv の組み立てはここだけ。MAC-4・CLI-1）。
///
/// - 先頭に [`GUEST_STATE_ROOT`] の `--root` を置き、どの操作も同じ状態ルートを使う
/// - ID の直前に `--` を置き、`-` で始まる ID をオプションと取り違えさせない（`RuntimeId` は `-` 始まりを受ける）
fn guest_argv<'a>(cmd: GuestCommand<'a>, id: &'a RuntimeId) -> Vec<&'a [u8]> {
    let mut argv: Vec<&[u8]> = vec![b"--root", GUEST_STATE_ROOT.as_bytes()];
    let mut tail = None;
    match cmd {
        GuestCommand::Create { bundle } => {
            argv.extend([b"create".as_slice(), b"--bundle", bundle.as_bytes()]);
        }
        GuestCommand::Start => argv.extend([b"--guest-cgroup".as_slice(), b"start"]),
        GuestCommand::Stop { signal } => {
            argv.extend([b"stop".as_slice(), b"--signal", signal.as_bytes()]);
        }
        GuestCommand::Kill { signal } => {
            argv.push(b"kill");
            tail = Some(signal.as_bytes());
        }
        GuestCommand::Delete => argv.push(b"delete"),
        GuestCommand::State => argv.push(b"state"),
    }
    argv.extend([b"--".as_slice(), id.as_str().as_bytes()]);
    argv.extend(tail);
    argv
}

/// ゲスト内 CLI の `state` の出力の 1 行 JSON から状態を読む。読めない・知らない状態は `None`（MAC-4）。
fn parse_guest_state(stdout: &[u8]) -> Option<RuntimeState> {
    #[derive(Deserialize)]
    struct GuestState {
        status: String,
    }
    let parsed: GuestState = serde_json::from_slice(stdout).ok()?;
    match parsed.status.as_str() {
        "creating" => Some(RuntimeState::Creating),
        "created" => Some(RuntimeState::Created),
        "running" => Some(RuntimeState::Running),
        "stopped" => Some(RuntimeState::Stopped),
        _ => None,
    }
}

/// 残りの予算から期限を決めてゲストへ中継する。予算が残らなければ中継せず `no-time` と空の stdout を返す（REPAIR-5）。
///
/// 期限は `budget` - 経過 - 接続 - 応答の余裕 - `reserve`（中継の後に要る時間）で、[`RELAY_MAX_DEADLINE`] まで。
fn relay_within<B: MacosBackend>(
    backend: &B,
    budget: Duration,
    handle: &B::Handle,
    started: Instant,
    reserve: Duration,
    argv: &[&[u8]],
) -> (RelayReport, Vec<u8>) {
    let deadline = budget
        .saturating_sub(started.elapsed())
        .saturating_sub(
            RELAY_CONNECT_TIMEOUT
                .saturating_add(RELAY_REPLY_MARGIN)
                .saturating_add(reserve),
        )
        .min(RELAY_MAX_DEADLINE);
    if deadline < Duration::from_millis(1) {
        let report = RelayReport {
            outcome: Err(RELAY_NO_TIME),
            elapsed: Duration::ZERO,
        };
        return (report, Vec::new());
    }
    backend.relay(handle, deadline, argv)
}

/// 中継の失敗のうち、アダプタが Args を送る前に止めたと分かるもの（REPAIR-3）。
///
/// - `no-time`: [`relay_within`] が予算の残りなしで返す。`connect-failed`: [`PlatformBackend`] の relay が
///   接続できずに返す。接続が無いので Args は届かず、guest-init は Args を 1 枚読み切るまで CLI を起動しない
/// - 0 以外の終了コードは含めない。ゲストの start は回収に失敗しても元のコードを保ち、ホストはゲストの文言を
///   見ないため、回収できたかをコードから見分けられない。`invalid-request` も根拠を持たないため含めない
fn relay_not_sent(outcome: Result<ExitStatus, &'static str>) -> bool {
    matches!(outcome, Err(RELAY_NO_TIME | RELAY_CONNECT_FAILED))
}

/// ゲストの終了コード 1〜10 を ERR-2 の語彙へ戻す表（添字 = 終了コード - 1）。
const GUEST_EXIT_TO_PLUGIN: [PluginErrorCode; 10] = [
    PluginErrorCode::Internal,
    PluginErrorCode::InvalidArgument,
    PluginErrorCode::NotFound,
    PluginErrorCode::AlreadyExists,
    PluginErrorCode::FailedPrecondition,
    PluginErrorCode::PermissionDenied,
    PluginErrorCode::Timeout,
    PluginErrorCode::Unimplemented,
    PluginErrorCode::Unavailable,
    PluginErrorCode::ResourceExhausted,
];

/// 中継の結果を plugin のエラーへ写す。固定文言のみで、ゲストの stderr は反射しない（ERR-1）。
fn relay_to_plugin(outcome: Result<ExitStatus, &'static str>) -> Result<(), PluginError> {
    let (code, msg) = match outcome {
        Ok(ExitStatus::Code(0)) => return Ok(()),
        Ok(ExitStatus::Code(n)) => (
            usize::from(n)
                .checked_sub(1)
                .and_then(|i| GUEST_EXIT_TO_PLUGIN.get(i).copied())
                .unwrap_or(PluginErrorCode::Internal),
            MSG_GUEST_COMMAND_FAILED,
        ),
        Ok(ExitStatus::Signal(_)) => (PluginErrorCode::Internal, MSG_GUEST_COMMAND_FAILED),
        Err("timeout" | "rejected-timeout" | RELAY_NO_TIME) => {
            (PluginErrorCode::Timeout, MSG_RELAY_TIMEOUT)
        }
        Err("closed" | "io" | "rejected-spawn" | RELAY_CONNECT_FAILED) => {
            (PluginErrorCode::Unavailable, MSG_RELAY_UNAVAILABLE)
        }
        Err(_) => (PluginErrorCode::Internal, MSG_RELAY_FAILED),
    };
    Err(PluginError::new(code, msg))
}

/// ID ごとのコンソールログのディレクトリを 0700 で作る。既にあれば使う（同じ ID の再 create）。
///
/// 作った後・既にあった場合とも、symlink でないディレクトリで、unix では所有者が自プロセスの実効 uid・
/// 権限が 0700 であることを確かめ、違えば `FAILED_PRECONDITION`（固定文言）で断る。作り直しも権限の
/// 変更もしない（他者が置いたものに触れない。MAC-1）。
fn prepare_console_dir(dir: &Path) -> Result<(), PluginError> {
    #[cfg(unix)]
    let builder = {
        let mut b = std::fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b
    };
    #[cfg(not(unix))]
    let builder = std::fs::DirBuilder::new();
    let failed = || PluginError::new(PluginErrorCode::Internal, MSG_CONSOLE_LOG_DIR_FAILED);
    match builder.create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(failed()),
    }
    let meta = std::fs::symlink_metadata(dir).map_err(|_| failed())?;
    #[cfg(unix)]
    let ok = {
        use std::os::unix::fs::MetadataExt;
        console_dir_ok(
            meta.file_type().is_dir(),
            meta.uid(),
            meta.mode(),
            fandhe_container_platform_macos::effective_uid(),
        )
    };
    #[cfg(not(unix))]
    let ok = meta.file_type().is_dir();
    if !ok {
        return Err(PluginError::new(
            PluginErrorCode::FailedPrecondition,
            MSG_CONSOLE_DIR_UNSAFE,
        ));
    }
    Ok(())
}

/// ID ごとのディレクトリの条件: ディレクトリ・所有者が `euid`・rwx の権限ビットがちょうど 0700
/// （setgid の親から継ぐ特殊ビットは見ない）。
#[cfg(unix)]
fn console_dir_ok(is_dir: bool, uid: u32, mode: u32, euid: u32) -> bool {
    is_dir && uid == euid && mode & 0o777 == 0o700
}

/// 固定の kernel・initrd・cmdline に共有とシリアルコンソールを付けた VM 構成を組み立てて検証する。
///
/// ファイルの実在は `from_parts` が、共有の mount 報告を受ける経路（コンソールと `console=hvc0`）は
/// `guest_mount_plan` が確かめる（launch の前に断る。MAC-1）。
fn build_spec(
    kernel: &Path,
    initrd: &Path,
    shares: VirtiofsSharesSpec,
    console_log: &Path,
) -> Result<VmConfigSpec, PluginError> {
    let console = ConsoleLogPath::try_new(console_log).map_err(config_to_plugin)?;
    let devices = DeviceConfigSpec::try_new(Vec::new(), Some(SerialConsoleSink::LogFile(console)))
        .map_err(config_to_plugin)?;
    let spec = VmConfigSpec::from_parts(kernel, Some(initrd), GUEST_CMDLINE)
        .map_err(config_to_plugin)?
        .with_shared_directories(shares)
        .with_devices(devices)
        .map_err(config_to_plugin)?;
    spec.effective_cmdline().map_err(config_to_plugin)?;
    spec.guest_mount_plan().map_err(config_to_plugin)?;
    Ok(spec)
}

/// create で VM へ渡す共有と、ゲスト側の bundle のパスと、bind のソースを書き換えた `config.json`。
struct BundlePlan {
    shares: VirtiofsSharesSpec,
    guest_bundle: String,
    /// bind が無ければ `None`（`config.json` に触れない）。
    config: Option<Vec<u8>>,
    /// 読んだ `config.json` の metadata（書き換えで同じファイルか・権限を見る）。
    read: std::fs::Metadata,
}

/// bundle と `config.json` を検証し、VM へ渡す共有と bind のソースの書き換えを決める（MAC-1・MAC-4・SEC-4）。
///
/// - 共有: bundle のディレクトリ（bundle を含む共有ルートのタグ・アクセス権・マウント先のまま）と、bind ごとにソースの
///   ディレクトリだけ（[`bind_share`]）。共有ルートの他の場所は見せない
/// - `mounts[]`: `GUEST_PROVIDED_MOUNT_TYPES` は通す。bind（`type` が `bind`、または `options` に `bind` / `rbind`）は
///   ソースをゲスト側のパスへ書き換える。それ以外の `type`・`type` なしは `UNIMPLEMENTED`
/// - `root`: 無い・`..` を含めば `INVALID_ARGUMENT`。絶対の `path`・`readonly` が true でなければ `UNIMPLEMENTED`
///   （書き込み層と `path` の書き換えは別 issue）。相対の `path` はゲストで bundle からの相対として解決される
/// - 順序: `INVALID_ARGUMENT` の検査を全部済ませてから `UNIMPLEMENTED` を返す。文言は固定で入力値を含めない（ERR-1）
/// - 上限: 大きさ・件数は core の `oci_runtime::config` と同じ値。bind は [`MAX_BIND_MOUNTS`] 件まで
fn plan_bundle(roots: &VirtiofsSharesSpec, bundle: &Path) -> Result<BundlePlan, PluginError> {
    let not_shared = || invalid(MSG_BUNDLE_NOT_SHARED);
    let SharedRootBind {
        root,
        relative: own,
    } = roots
        .resolve_bind_source(bundle)
        .map_err(|_| not_shared())?;
    let mount = root.guest_mount.clone().ok_or_else(not_shared)?;
    let guest_bundle = mount.as_str().to_string();
    let host_dir = SharedDirectoryPath::try_new(bundle).map_err(|_| not_shared())?;
    let mut shares = vec![
        VirtiofsShareSpec::new(root.tag.clone(), host_dir, root.access).with_guest_mount(mount),
    ];
    let (buf, config, read) = read_bundle_config(bundle)?;
    let bundle_root = config.root.ok_or_else(|| invalid(MSG_CONFIG_INVALID))?;
    // OCI の path はゲスト（Linux）のパスのため、ホストの `Path` ではなく `/` 区切りの文字列で見る。
    if bundle_root.path.is_empty() {
        return Err(invalid(MSG_CONFIG_INVALID));
    }
    if bundle_root.path.split('/').any(|c| c == "..") {
        return Err(invalid(MSG_ROOT_OUTSIDE));
    }
    let scan = config.mounts;
    if scan.binds.len() > MAX_BIND_MOUNTS {
        return Err(invalid(MSG_TOO_MANY_BINDS));
    }
    let unimplemented = |msg| PluginError::new(PluginErrorCode::Unimplemented, msg);
    let mut deferred = scan
        .unsupported
        .then(|| unimplemented(MSG_MOUNT_TYPE_UNSUPPORTED));
    let mut rewrites = Vec::with_capacity(scan.binds.len());
    for (n, bind) in scan.binds.iter().enumerate() {
        match bind_share(roots, root, &own, bind, n) {
            Ok((share, guest)) => {
                shares.push(share);
                rewrites.push((bind.index, guest));
            }
            Err(e) if e.code() == PluginErrorCode::Unimplemented => {
                deferred.get_or_insert(e);
            }
            Err(e) => return Err(e),
        }
    }
    if bundle_root.path.starts_with('/') {
        deferred.get_or_insert(unimplemented(MSG_ROOT_ABSOLUTE));
    }
    if !bundle_root.readonly {
        deferred.get_or_insert(unimplemented(MSG_ROOT_WRITABLE));
    }
    if let Some(e) = deferred {
        return Err(e);
    }
    // タグ・マウント先が共有ルートと重なる構成は起動の設定の誤りとして断る（文言は固定）。
    let shares = VirtiofsSharesSpec::try_new(shares).map_err(config_to_plugin)?;
    let config = if rewrites.is_empty() {
        None
    } else {
        Some(rewrite_bind_sources(&buf, &rewrites)?)
    };
    Ok(BundlePlan {
        shares,
        guest_bundle,
        config,
        read,
    })
}

/// bind 1 件のソースを確かめ、ソースのディレクトリだけを `<GUEST_MOUNT_BASE>/bind-<n>` へ見せる共有と、その
/// ゲスト側のパスを返す（MAC-4・SEC-4）。
///
/// - `INVALID_ARGUMENT`: ソースが無い・共有ルートの配下に無い（`resolve_bind_source`。`..`・symlink・大文字小文字の
///   違う綴り・長さの超過を含む）・bundle と同じ共有ルートにあって自分の bundle の外（他のコンテナの bundle を見せない）
/// - `UNIMPLEMENTED`: ディレクトリでない・`ro` なしの bind（書き込める bind は書き込み層と合わせて別 issue）
/// - 共有は共有ルートのアクセス権によらず読み取り専用
fn bind_share(
    roots: &VirtiofsSharesSpec,
    bundle_root: &VirtiofsShareSpec,
    own: &Path,
    bind: &BindMount,
    n: usize,
) -> Result<(VirtiofsShareSpec, String), PluginError> {
    let rejected = || invalid(MSG_BIND_SOURCE_REJECTED);
    let source = Path::new(bind.source.as_deref().ok_or_else(rejected)?);
    let SharedRootBind { root, relative } =
        roots.resolve_bind_source(source).map_err(|_| rejected())?;
    // タグは try_new で一意のため、同じタグなら同じ共有ルート。配下の判定は要素単位で大文字小文字を区別する。
    if root.tag == bundle_root.tag && !relative.starts_with(own) {
        return Err(rejected());
    }
    let host_dir = match SharedDirectoryPath::try_new(source) {
        Ok(dir) => dir,
        Err(ConfigError::SharedDirNotDirectory { .. }) => {
            return Err(PluginError::new(
                PluginErrorCode::Unimplemented,
                MSG_BIND_NOT_DIRECTORY,
            ));
        }
        Err(_) => return Err(rejected()),
    };
    if !bind.readonly {
        return Err(PluginError::new(
            PluginErrorCode::Unimplemented,
            MSG_BIND_WRITABLE,
        ));
    }
    let name = format!("bind-{n}");
    let guest = format!("{GUEST_MOUNT_BASE}/{name}");
    let tag = VirtiofsTag::try_new(&name).map_err(|_| rejected())?;
    let mount = GuestMountPoint::try_new(&guest).map_err(|_| rejected())?;
    Ok((
        VirtiofsShareSpec::new(tag, host_dir, ShareAccess::ReadOnly).with_guest_mount(mount),
        guest,
    ))
}

/// `mounts[index].source` を順にゲスト側のパスへ置き換えた `config.json` を返す（他の欄はそのまま）。
fn rewrite_bind_sources(buf: &[u8], rewrites: &[(usize, String)]) -> Result<Vec<u8>, PluginError> {
    let bad = || invalid(MSG_CONFIG_INVALID);
    let mut config: serde_json::Value = serde_json::from_slice(buf).map_err(|_| bad())?;
    let mounts = config
        .get_mut("mounts")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or_else(bad)?;
    for (index, guest) in rewrites {
        let mount = mounts
            .get_mut(*index)
            .and_then(serde_json::Value::as_object_mut)
            .ok_or_else(bad)?;
        mount.insert("source".into(), serde_json::Value::String(guest.clone()));
    }
    let out = serde_json::to_vec(&config).map_err(|_| bad())?;
    if u64::try_from(out.len()).map_or(true, |n| n > CONFIG_MAX_BYTES) {
        return Err(invalid(MSG_CONFIG_TOO_LARGE));
    }
    Ok(out)
}

/// 書き換えた `config.json` を bundle の中の一時ファイルから rename で置く（MAC-4・SEC-4）。
///
/// - 失敗: `INTERNAL`。rename の前に失敗すれば元の `config.json` が残り、作った一時ファイルは消す
/// - 一時ファイル: 既にあれば上書きしない（`create_new`。symlink も辿らない）。権限は [`create_rewrite_tmp`]
/// - 置き換えは、`read`（検証で読んだ `config.json`）と同じファイルが今もそのパスにあるときだけ。期限切れの古い
///   作業が、作り直した後の bundle を古い内容で上書きしない（理由: docs/design/macos-shared-vm.md「④ の記録」）
fn write_bundle_config(
    bundle: &Path,
    config: &[u8],
    read: &std::fs::Metadata,
) -> Result<(), PluginError> {
    let failed = || PluginError::new(PluginErrorCode::Internal, MSG_CONFIG_REWRITE_FAILED);
    let original = bundle.join("config.json");
    let tmp = bundle.join(CONFIG_REWRITE_TMP);
    let mut file = create_rewrite_tmp(&tmp, read).map_err(|_| failed())?;
    let mine = file.metadata();
    let placed = file.write_all(config).and_then(|()| {
        drop(file);
        let now = std::fs::symlink_metadata(&original)?;
        if !same_file(read, &now) {
            return Err(std::io::Error::other("config.json was replaced"));
        }
        std::fs::rename(&tmp, &original)
    });
    if placed.is_err() {
        // 自分の作った一時ファイルだけを消す（bundle が作り直されていれば、同じ名前は新しい作業のもの）。
        let ours = mine.and_then(|m| Ok(same_file(&m, &std::fs::symlink_metadata(&tmp)?)));
        if ours.unwrap_or(false) {
            let _ = std::fs::remove_file(&tmp);
        }
        return Err(failed());
    }
    Ok(())
}

/// 書き換え用の一時ファイルを新しく作る（SEC-4）。
///
/// unix は作る時点で `read` の権限ビット（umask でさらに狭まりうる）を渡し、元の `config.json`（`process.env` を
/// 含みうる）より広い時点を作らない。Windows は親の ACL を継ぐ（保持役は macOS だけで、Windows の create は
/// launch で `UNIMPLEMENTED` になる）。
fn create_rewrite_tmp(tmp: &Path, read: &std::fs::Metadata) -> std::io::Result<std::fs::File> {
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        open.mode(read.permissions().mode() & 0o777);
    }
    #[cfg(not(unix))]
    let _ = read;
    open.open(tmp)
}

/// bundle の `config.json` を上限つきで読み、バイト列・本 plugin が読む欄・開いたファイルの metadata を返す（MAC-1・SEC-4）。
///
/// symlink・通常ファイル以外は開かず、開いた後に同じファイルか（unix は dev / inode）を確かめる。開く前の
/// 差し替えで FIFO を掴んだ場合の待ちは、呼び出し側の [`CREATE_VALIDATION_TIMEOUT`] が打ち切る。
fn read_bundle_config(
    bundle: &Path,
) -> Result<(Vec<u8>, BundleConfig, std::fs::Metadata), PluginError> {
    let path = bundle.join("config.json");
    let unreadable = || invalid(MSG_CONFIG_UNREADABLE);
    let before = std::fs::symlink_metadata(&path).map_err(|_| unreadable())?;
    if !before.file_type().is_file() {
        return Err(unreadable());
    }
    if before.len() > CONFIG_MAX_BYTES {
        return Err(invalid(MSG_CONFIG_TOO_LARGE));
    }
    let file = std::fs::File::open(&path).map_err(|_| unreadable())?;
    let opened = file.metadata().map_err(|_| unreadable())?;
    if !opened.is_file() || !same_file(&before, &opened) {
        return Err(unreadable());
    }
    let mut buf = Vec::new();
    file.take(CONFIG_MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| unreadable())?;
    if u64::try_from(buf.len()).map_or(true, |n| n > CONFIG_MAX_BYTES) {
        return Err(invalid(MSG_CONFIG_TOO_LARGE));
    }
    let config: BundleConfig =
        serde_json::from_slice(&buf).map_err(|_| invalid(MSG_CONFIG_INVALID))?;
    Ok((buf, config, opened))
}

#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

// Windows では dev / inode を std で取れない。macOS 専用の plugin で、他 OS の create は検証の後の start が
// `UNIMPLEMENTED` になるため、ここでは種類の再確認（呼び出し側の `is_file`）だけにする。
#[cfg(not(unix))]
fn same_file(_: &std::fs::Metadata, _: &std::fs::Metadata) -> bool {
    true
}

/// `config.json` のうち本 plugin が読む欄（他の欄は読み飛ばす）。
#[derive(Deserialize)]
struct BundleConfig {
    #[serde(default)]
    mounts: MountsScan,
    #[serde(default)]
    root: Option<BundleRoot>,
}

/// `config.json` の `root`。
#[derive(Deserialize)]
struct BundleRoot {
    path: String,
    #[serde(default)]
    readonly: bool,
}

/// `mounts[]` の分類の結果。bind だけを保持し、[`MAX_BIND_MOUNTS`] + 1 件で貯めるのをやめる。
#[derive(Default)]
struct MountsScan {
    /// 項目の通し番号（次の項目の添字）。
    seen: usize,
    /// ゲストが用意する種類でも bind でもない項目があった。
    unsupported: bool,
    binds: Vec<BindMount>,
}

/// bind の 1 項目（`mounts[index]`）。
struct BindMount {
    index: usize,
    source: Option<String>,
    /// `options` の最後の `ro` / `rw`（無ければ false）。
    readonly: bool,
}

/// `mounts[]` の 1 項目のうち分類に使う欄。
#[derive(Deserialize)]
struct BundleMount {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    options: MountOptions,
}

/// `options` のうち分類に使うもの。件数を上限で打ち切る。
#[derive(Default)]
struct MountOptions {
    bind: bool,
    readonly: bool,
}

impl MountsScan {
    fn push(&mut self, mount: BundleMount) {
        let index = self.seen;
        self.seen += 1;
        let kind = mount.kind.as_deref();
        if mount.options.bind || kind == Some("bind") {
            if self.binds.len() <= MAX_BIND_MOUNTS {
                self.binds.push(BindMount {
                    index,
                    source: mount.source,
                    readonly: mount.options.readonly,
                });
            }
        } else if !kind.is_some_and(|k| GUEST_PROVIDED_MOUNT_TYPES.contains(&k)) {
            self.unsupported = true;
        }
    }
}
/// 配列を 1 要素ずつ読み、`max` 件を超えたら打ち切る（要素を貯めない。無制限確保の防止）。
fn fold_capped<'de, A, T, Acc>(
    mut seq: A,
    max: usize,
    mut acc: Acc,
    mut f: impl FnMut(&mut Acc, T),
) -> Result<Acc, A::Error>
where
    A: SeqAccess<'de>,
    T: Deserialize<'de>,
{
    let mut count = 0usize;
    while let Some(item) = seq.next_element::<T>()? {
        count += 1;
        if count > max {
            return Err(de::Error::custom("too many items"));
        }
        f(&mut acc, item);
    }
    Ok(acc)
}

impl<'de> Deserialize<'de> for MountsScan {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = MountsScan;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array of mounts")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<MountsScan, A::Error> {
                fold_capped(
                    seq,
                    CONFIG_MAX_MOUNTS,
                    MountsScan::default(),
                    MountsScan::push,
                )
            }
        }
        d.deserialize_seq(V)
    }
}

impl<'de> Deserialize<'de> for MountOptions {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = MountOptions;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array of mount options")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<MountOptions, A::Error> {
                fold_capped(
                    seq,
                    CONFIG_MAX_MOUNT_OPTIONS,
                    MountOptions::default(),
                    |o, opt: String| match opt.as_str() {
                        "bind" | "rbind" => o.bind = true,
                        "ro" => o.readonly = true,
                        "rw" => o.readonly = false,
                        _ => {}
                    },
                )
            }
        }
        d.deserialize_seq(V)
    }
}

fn config_to_plugin(e: ConfigError) -> PluginError {
    to_plugin_error(&PlatformError::Config(e))
}

/// `BackendError` を plugin のエラーへ写す。固定文言のみで要求由来の値を含めない（`Platform` は `to_plugin_error`）。
///
/// `UnsupportedHost` は `UNIMPLEMENTED`・`LaunchTimedOut` は `TIMEOUT`・`LaunchNotStarted` は `UNAVAILABLE`。
fn backend_to_plugin(e: &BackendError) -> PluginError {
    match e {
        BackendError::Platform(p) => to_plugin_error(p),
        BackendError::UnsupportedHost => {
            PluginError::new(PluginErrorCode::Unimplemented, MSG_UNSUPPORTED_HOST)
        }
        BackendError::LaunchTimedOut { .. } => {
            PluginError::new(PluginErrorCode::Timeout, MSG_LAUNCH_TIMEOUT)
        }
        BackendError::LaunchNotStarted { busy: true } => {
            PluginError::new(PluginErrorCode::Unavailable, MSG_WORKERS_BUSY)
        }
        BackendError::LaunchNotStarted { busy: false } => {
            PluginError::new(PluginErrorCode::Unavailable, MSG_WORKER_FAILED)
        }
    }
}

/// `VirtiofsIoError::Protocol` の `virtiofs_io.*` コードから `PluginErrorCode` への写像表（ERR-1・REPAIR-1）。
///
/// `IoErrorCode` の全 variant を明示する（`virtiofs_io.internal` も含む）。`resource_exhausted` は既存の
/// ワイヤー互換のため `FailedPrecondition` へ据え置く。表に無い将来分は `Internal`（fail-closed）。
const VIRTIOFS_IO_TO_PLUGIN: [(&str, PluginErrorCode); 8] = [
    (
        "virtiofs_io.invalid_argument",
        PluginErrorCode::InvalidArgument,
    ),
    ("virtiofs_io.timeout", PluginErrorCode::Timeout),
    ("virtiofs_io.unavailable", PluginErrorCode::Unavailable),
    ("virtiofs_io.unimplemented", PluginErrorCode::Unimplemented),
    ("virtiofs_io.internal", PluginErrorCode::Internal),
    ("virtiofs_io.data_loss", PluginErrorCode::DataLoss),
    (
        "virtiofs_io.resource_exhausted",
        PluginErrorCode::FailedPrecondition,
    ),
    ("virtiofs_io.already_exists", PluginErrorCode::AlreadyExists),
];

/// platform-macos のエラーを plugin のエラーフレーム用へ変換する唯一の箇所（ERR-1）。
///
/// - 対応: 本体の `match` のとおり。将来追加される分類を含む未知の分類は `INTERNAL`（fail-closed）
/// - `VirtiofsIo` の `ConnectionLost`・`ReconnectFailed`: 未永続化 write があれば `DATA_LOSS`、なければ `UNAVAILABLE`
/// - message: 先頭に元の `code()` を付ける（core が元の分類を区別できる）
/// - 固定文言: `Config`・`GuestMount`・`VirtiofsIo` と未知の分類は `message()` が要求由来のパス・共有タグ・相手由来の本文を
///   含み得るため使わない（入力の反射防止）。`message()` を載せるのは `Vm` 系だけ（操作名・VM 状態・期限・NSError の domain / code）
pub fn to_plugin_error(e: &PlatformError) -> PluginError {
    use PluginErrorCode as C;
    let (code, detail): (C, String) = match e {
        PlatformError::Config(c) => {
            let code = match c {
                ConfigError::PathIo { .. }
                | ConfigError::UrlConversion { .. }
                | ConfigError::DiskAttachment { .. }
                | ConfigError::ConsoleLogOpen { .. }
                | ConfigError::ConsoleLogWriter { .. }
                | ConfigError::ConsoleLogRotation { .. }
                | ConfigError::ConsoleLogRemove { .. } => C::Internal,
                ConfigError::ConsoleLogNotOwned { .. }
                | ConfigError::ConsoleLogInsecureMode { .. }
                | ConfigError::ConsoleLogParentWorldWritable { .. } => C::PermissionDenied,
                ConfigError::ConsoleLogInUse { .. } => C::FailedPrecondition,
                ConfigError::SharedDirScanTimeout { .. } => C::Timeout,
                _ => C::InvalidArgument,
            };
            // message() は要求由来のパスを埋め込むため使わない。
            (code, MSG_CONFIG_REJECTED.to_string())
        }
        PlatformError::Vm(v) => {
            let code = match v {
                VmError::VirtualizationUnsupported
                | VmError::InvalidConfiguration { .. }
                | VmError::InvalidState { .. } => C::FailedPrecondition,
                VmError::InvalidTimeout { .. } => C::InvalidArgument,
                VmError::Timeout { .. } | VmError::Cancelled { .. } => C::Timeout,
                VmError::CallbackLost { .. } => C::Unavailable,
                _ => C::Internal,
            };
            (code, e.message())
        }
        PlatformError::GuestMount(g) => {
            // message() は Failed / Timeout / InvalidReport が要求由来の共有タグ・報告内容を埋め込むため
            // 使わない。詳細は入力値を含まないコード（`guest_mount.*`）で伝え、本文は固定文言にする。
            let (code, detail) = match g {
                GuestMountError::Timeout { .. } => {
                    (C::Timeout, "guest did not report mount results in time")
                }
                GuestMountError::VmStopped { .. } => (
                    C::Unavailable,
                    "virtual machine stopped before guest mounts completed",
                ),
                GuestMountError::ReportChannelClosed => (
                    C::Unavailable,
                    "console reader ended before guest mounts completed",
                ),
                GuestMountError::Failed { .. } => {
                    (C::Internal, "guest failed to mount a virtiofs share")
                }
                GuestMountError::InvalidReport { .. } => {
                    (C::Internal, "invalid guest mount report")
                }
                _ => (C::Internal, "guest mount failed"),
            };
            (code, detail.to_string())
        }
        PlatformError::VirtiofsIo(v) => {
            let code = match v {
                VirtiofsIoError::Protocol { .. } => VIRTIOFS_IO_TO_PLUGIN
                    .iter()
                    .find(|(name, _)| *name == e.code())
                    .map_or(C::Internal, |(_, pc)| *pc),
                VirtiofsIoError::ReadOnlyShare { .. } => C::FailedPrecondition,
                VirtiofsIoError::InFlightLimitTooSmall { .. }
                | VirtiofsIoError::InvalidReconnectPolicy { .. } => C::InvalidArgument,
                VirtiofsIoError::ConnectionLost {
                    unflushed_writes, ..
                }
                | VirtiofsIoError::ReconnectFailed {
                    unflushed_writes, ..
                } => {
                    if *unflushed_writes > 0 {
                        C::DataLoss
                    } else {
                        C::Unavailable
                    }
                }
                _ => C::Internal,
            };
            // message() は ReadOnlyShare が要求由来の共有タグ、Protocol・ConnectionLost・ReconnectFailed が
            // 相手（ゲスト側サーバ）由来の本文を埋め込むため使わない。分類は `virtiofs_io.*` のコードで伝える。
            (code, MSG_VIRTIOFS_IO_FAILED.to_string())
        }
        // 将来追加される分類は fail-closed で INTERNAL にし、内容の分からない message() は載せない。
        _ => (C::Internal, MSG_PLATFORM_FAILED.to_string()),
    };
    PluginError::new(code, format!("{}: {}", e.code(), detail))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::rc::Rc;
    use std::time::Duration;

    use fandhe_container_io::{IoError, IoErrorCode};
    use fandhe_container_platform_macos::error::VmOp;
    use fandhe_container_platform_macos::virtiofs::{VirtiofsIoOp, VirtiofsTag};
    use fandhe_container_platform_macos::vm::VmState;

    use super::*;

    /// launch に渡された構成のうち試験が見るもの（kernel・initrd・実効 cmdline・共有のホスト側）。
    type Launched = (PathBuf, Option<PathBuf>, String, Vec<PathBuf>);
    /// launch の呼び出し時刻・`within`・`guest_mount_plan` の結果・シリアルコンソールのログのパス。
    type LaunchCall = (
        Instant,
        Duration,
        Result<Option<Vec<String>>, ConfigError>,
        Option<PathBuf>,
    );

    #[derive(Default)]
    struct Calls {
        launched: Vec<Launched>,
        /// 予算と構成の照合用。
        launch_calls: Vec<LaunchCall>,
        /// 中継の呼び出し時刻。
        relay_at: Vec<Instant>,
        /// 設定されていれば launch がこの失敗を返す（`PlatformError` を要求どおりに写すかの照合用）。
        launch_error: Option<PlatformError>,
        stopped: Vec<u32>,
        fail_launch: bool,
        /// VM 生成前に確定する失敗（非 macOS 相当）を返す。
        unsupported_launch: bool,
        fail_stop: bool,
        halted_stop: bool,
        /// 停止要求を VM の `Error` 状態で拒否する（停止未確認）。
        error_stop: bool,
        /// 停止要求を電源断の途中（`Stopping`）で拒否する。
        stopping_stop: bool,
        /// 設定されていれば `request_stop` がこれを返す。
        request: Option<StopRequest>,
        /// `poll_stopped` が先頭から返す結果（空なら `QueryFailed`）。
        polls: std::collections::VecDeque<StopPoll>,
        stop_timeout: Duration,
        request_timeout: Duration,
        next: u32,
        /// 中継された argv（UTF-8 に直した値）。
        relayed: Vec<Vec<String>>,
        /// 中継に渡された期限。
        relay_deadlines: Vec<Duration>,
        /// 中継が先頭から返す結果（空なら終了コード 0）。
        relay_replies: std::collections::VecDeque<Result<ExitStatus, &'static str>>,
        /// 終了コードを受けた中継が返す stdout（空なら空）。
        relay_stdout: Vec<u8>,
    }

    #[derive(Clone, Default)]
    struct Fake(Rc<RefCell<Calls>>);

    impl MacosBackend for Fake {
        type Handle = u32;
        fn launch(&self, spec: &VmConfigSpec, within: Duration) -> Result<u32, BackendError> {
            let mut c = self.0.borrow_mut();
            let console = match spec.devices.serial_console() {
                Some(SerialConsoleSink::LogFile(log)) => Some(log.as_path().to_path_buf()),
                _ => None,
            };
            c.launch_calls
                .push((Instant::now(), within, spec.guest_mount_plan(), console));
            if c.unsupported_launch {
                return Err(BackendError::UnsupportedHost);
            }
            if c.fail_launch {
                return Err(BackendError::Platform(PlatformError::Vm(
                    VmError::StartFailed {
                        domain: "d".into(),
                        code: 1,
                    },
                )));
            }
            if let Some(e) = c.launch_error.take() {
                return Err(BackendError::Platform(e));
            }
            c.launched.push((
                spec.kernel.as_path().to_path_buf(),
                spec.initrd.as_ref().map(|i| i.as_path().to_path_buf()),
                spec.effective_cmdline()
                    .expect("cmdline")
                    .as_str()
                    .to_string(),
                spec.shares
                    .shares()
                    .iter()
                    .map(|s| s.host_dir.as_path().to_path_buf())
                    .collect(),
            ));
            c.next += 1;
            Ok(c.next)
        }
        fn stop_timeout(&self) -> Duration {
            self.0.borrow().stop_timeout
        }
        fn request_timeout(&self) -> Duration {
            self.0.borrow().request_timeout
        }
        fn request_stop(&self, _h: &u32) -> StopRequest {
            self.0.borrow().request.unwrap_or(StopRequest::Refused)
        }
        fn poll_stopped(&self, _h: &u32, _within: Duration) -> StopPoll {
            self.0
                .borrow_mut()
                .polls
                .pop_front()
                .unwrap_or(StopPoll::QueryFailed)
        }
        fn stop(&self, h: &u32) -> Result<(), BackendError> {
            let mut c = self.0.borrow_mut();
            if c.halted_stop {
                return Err(BackendError::Platform(PlatformError::Vm(
                    VmError::InvalidState {
                        op: VmOp::Stop,
                        state: VmState::Stopped,
                    },
                )));
            }
            if c.stopping_stop {
                return Err(BackendError::Platform(PlatformError::Vm(
                    VmError::InvalidState {
                        op: VmOp::Stop,
                        state: VmState::Stopping,
                    },
                )));
            }
            if c.error_stop {
                return Err(BackendError::Platform(PlatformError::Vm(
                    VmError::InvalidState {
                        op: VmOp::Stop,
                        state: VmState::Error,
                    },
                )));
            }
            if c.fail_stop {
                return Err(BackendError::UnsupportedHost);
            }
            c.stopped.push(*h);
            Ok(())
        }
        fn relay(&self, _h: &u32, deadline: Duration, argv: &[&[u8]]) -> (RelayReport, Vec<u8>) {
            let mut c = self.0.borrow_mut();
            c.relayed.push(
                argv.iter()
                    .map(|a| String::from_utf8_lossy(a).into_owned())
                    .collect(),
            );
            c.relay_deadlines.push(deadline);
            c.relay_at.push(Instant::now());
            let outcome = c
                .relay_replies
                .pop_front()
                .unwrap_or(Ok(ExitStatus::Code(0)));
            let stdout = if outcome.is_ok() {
                c.relay_stdout.clone()
            } else {
                Vec::new()
            };
            let report = RelayReport {
                outcome,
                elapsed: Duration::from_micros(7),
            };
            (report, stdout)
        }
    }

    /// 試験用ディレクトリ。既存の名前は消さず・辿らず排他作成（unix は 0700）し、Drop で自分が作った
    /// パスだけを消す（共有部品 `test_root`。REPAIR-12）。Deref 先は正規化済みのパス。
    struct TmpDir {
        canon: PathBuf,
        #[allow(dead_code)] // Drop で消す所有者。`raw` は unix の試験だけが使う
        root: crate::test_root::TestRoot,
    }

    impl std::ops::Deref for TmpDir {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.canon
        }
    }

    impl AsRef<Path> for TmpDir {
        fn as_ref(&self) -> &Path {
            &self.canon
        }
    }

    /// `p` を第 1 候補に排他作成する。既にあれば別名になるため、返り値のパスを使う。
    fn tmp_dir_at(p: PathBuf) -> TmpDir {
        let root = crate::test_root::test_root_at(p);
        let canon = root.canonicalize().expect("canon");
        TmpDir { canon, root }
    }

    fn tmp_dir(name: &str) -> TmpDir {
        tmp_dir_at(std::env::temp_dir().join(format!("fc-adapter-{}-{name}", std::process::id())))
    }

    /// MAC-1・REPAIR-12(#3506): 前回の残骸（同名のディレクトリと古い kernel）があっても `tmp_dir_at` は
    /// 消さず、別名の空のディレクトリを返す。残骸は無傷で残り、drop で新しい方だけが消える。
    #[test]
    fn mac1_repair12_3506_tmp_dir_leaves_stale_residue_untouched() {
        let parent = tmp_dir("stale-parent");
        let stale = parent.join("stale");
        std::fs::create_dir_all(stale.join("old")).expect("stale dir");
        std::fs::write(stale.join("vmlinuz"), b"old").expect("stale file");
        let new_path = {
            let d = tmp_dir_at(stale.clone());
            assert_ne!(&*d, stale.as_path());
            assert_eq!(d.parent(), Some(&*parent));
            assert_eq!(std::fs::read_dir(&d).expect("read_dir").count(), 0);
            d.to_path_buf()
        };
        assert!(!new_path.exists());
        assert!(stale.join("old").is_dir());
        assert_eq!(std::fs::read(stale.join("vmlinuz")).expect("read"), b"old");
    }

    /// MAC-1・REPAIR-12(#3506): 残骸の symlink（実在ディレクトリ・宛先なし）を辿らない。
    #[cfg(unix)]
    #[test]
    fn mac1_repair12_3506_tmp_dir_does_not_follow_symlink_residue() {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        let parent = tmp_dir("symlink-parent");
        let victim = parent.join("victim");
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&victim)
            .expect("victim");
        std::fs::write(victim.join("keep"), b"keep").expect("keep");
        let link = parent.join("link");
        std::os::unix::fs::symlink(&victim, &link).expect("symlink");
        let target = parent.join("nowhere");
        let dangling = parent.join("dangling");
        std::os::unix::fs::symlink(&target, &dangling).expect("dangling");

        let d1 = tmp_dir_at(link.clone());
        let d2 = tmp_dir_at(dangling.clone());
        assert_ne!(&*d1, link.as_path());
        assert_ne!(&*d2, dangling.as_path());
        assert_eq!(std::fs::read_dir(&d1).expect("read_dir").count(), 0);
        assert_eq!(std::fs::read_dir(&victim).expect("victim").count(), 1);
        assert_eq!(std::fs::read(victim.join("keep")).expect("keep"), b"keep");
        assert_eq!(
            std::fs::metadata(&victim)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert!(!target.exists());
    }

    /// 型つき要求の試験（PLUG-1・MAC-1・#4691）。bundle は `/` で始まる絶対パスに限る（`RuntimeBundle`）ため、
    /// 試験専用の `bundle_root` で一時ディレクトリ配下へ読み替えて全 OS で回す。symlink を使う検証だけ unix に限る。
    mod typed {
        use fandhe_container_plugin::{
            DeleteBody, KillBody, RuntimeAnnotations, RuntimeBundle, RuntimeKillTarget,
            RuntimeSignal, StopGraceMillis,
        };

        use super::*;

        /// 普通の bundle の `config.json`（ゲスト側が用意する種類だけ・未知の欄つき）。
        const PLAIN: &str = r#"{"ociVersion":"1.2.0","process":{"args":["sh"]},
            "root":{"path":"rootfs","readonly":true},
            "mounts":[{"destination":"/proc","type":"proc","source":"proc"}]}"#;

        /// 読み取り専用の相対 rootfs を指す `root`（create が通る形）。
        const ROOT_RO: &str = r#""root":{"path":"rootfs","readonly":true}"#;

        /// 試験用のゲストカーネル・initrd・bundle を置いたディレクトリ。
        struct Fixture {
            dir: TmpDir,
            kernel: PathBuf,
            initrd: PathBuf,
            bundle: RuntimeBundle,
        }

        fn fixture(name: &str) -> Fixture {
            let dir = tmp_dir(name);
            let kernel = dir.join("Image");
            let initrd = dir.join("initrd.img");
            std::fs::write(&kernel, b"k").expect("kernel");
            std::fs::write(&initrd, b"i").expect("initrd");
            let bundle = bundle_with(&dir, "bundle", PLAIN);
            Fixture {
                dir,
                kernel,
                initrd,
                bundle,
            }
        }

        /// `dir/name/config.json` に `config` を書いた bundle。
        fn bundle_with(dir: &Path, name: &str, config: &str) -> RuntimeBundle {
            let b = dir.join(name);
            std::fs::create_dir_all(&b).expect("bundle dir");
            std::fs::write(b.join("config.json"), config).expect("config.json");
            rel_bundle(name)
        }

        /// 要求に載せる bundle（`/name`）。アダプタは `bundle_root`（[`Fixture::dir`]）配下へ読み替える。
        fn rel_bundle(name: &str) -> RuntimeBundle {
            RuntimeBundle::new(format!("/{name}")).expect("bundle")
        }

        /// 試験の共有ルートのゲスト側マウント先。
        const GUEST_ROOT: &str = "/mnt/fandhe/b";

        /// `fx.dir` を [`GUEST_ROOT`] へ読み取り専用で写す共有。
        fn shares_of(dir: &Path) -> VirtiofsSharesSpec {
            shares_with(dir, ShareAccess::ReadOnly)
        }

        fn shares_with(dir: &Path, access: ShareAccess) -> VirtiofsSharesSpec {
            use fandhe_container_platform_macos::guest_mount::GuestMountPoint;
            let share = VirtiofsShareSpec::new(
                VirtiofsTag::try_new("b").expect("tag"),
                SharedDirectoryPath::try_new(dir).expect("host dir"),
                access,
            )
            .with_guest_mount(GuestMountPoint::try_new(GUEST_ROOT).expect("mount"));
            VirtiofsSharesSpec::try_new(vec![share]).expect("shares")
        }

        /// 偽バックエンドと、bundle を `fx.dir` 配下へ読み替え、`fx.dir` を共有するアダプタ。
        fn adapter_with(
            fx: &Fixture,
            kernel: impl Into<PathBuf>,
        ) -> (MacosRuntimeAdapter<Fake>, Fake) {
            let f = Fake::default();
            let console = fx.dir.join("console");
            std::fs::create_dir_all(&console).expect("console dir");
            let mut a = MacosRuntimeAdapter::new(f.clone())
                .with_guest_boot(kernel, &fx.initrd)
                .with_shares(shares_of(&fx.dir))
                .with_console_log_dir(console);
            a.bundle_root = Some(fx.dir.to_path_buf());
            (a, f)
        }

        fn adapter(fx: &Fixture) -> (MacosRuntimeAdapter<Fake>, Fake) {
            adapter_with(fx, &fx.kernel)
        }

        fn rid(id: &str) -> RuntimeId {
            RuntimeId::new(id).expect("id")
        }

        fn create(id: &str, bundle: &RuntimeBundle, instance: Option<u64>) -> RuntimeRequest {
            RuntimeRequest::Create(CreateBody {
                id: rid(id),
                bundle: bundle.clone(),
                annotations: RuntimeAnnotations::default(),
                instance,
            })
        }

        fn start(id: &str) -> RuntimeRequest {
            RuntimeRequest::Start(IdBody { id: rid(id) })
        }

        fn stop(id: &str) -> RuntimeRequest {
            RuntimeRequest::Stop(StopBody {
                id: rid(id),
                signal: RuntimeSignal::new(SIGKILL).expect("signal"),
                grace_ms: StopGraceMillis::new(0).expect("grace"),
            })
        }

        fn st(id: &str, state: RuntimeState, instance: u64) -> RuntimeResponse {
            status(rid(id), state, instance)
        }

        fn create_ok(a: &mut MacosRuntimeAdapter<Fake>, id: &str, b: &RuntimeBundle) {
            let r = a.handle(create(id, b, None)).expect("create");
            assert!(
                matches!(&r, RuntimeResponse::Status(s) if s.state == RuntimeState::Created),
                "{r:?}"
            );
        }

        fn ok(a: &mut MacosRuntimeAdapter<Fake>, req: RuntimeRequest) {
            a.handle(req).expect("must succeed");
        }

        fn err_of(r: Result<RuntimeResponse, PluginError>) -> (PluginErrorCode, String) {
            let e = r.expect_err("must fail");
            (e.code(), e.message().to_string())
        }

        /// PLUG-1・MAC-4・#2281: create が固定の kernel・initrd・cmdline と共有で launch を 1 回呼んでゲストの
        /// create を、start・stop・delete が同名の操作を中継する。VM は delete で止める。応答は instance を保つ。
        #[test]
        fn plug1_mac1_4691_create_start_stop_status() {
            let fx = fixture("flow");
            let (mut a, f) = adapter(&fx);
            assert_eq!(
                a.handle(create("c1", &fx.bundle, None)).expect("create"),
                st("c1", RuntimeState::Created, 1)
            );
            assert_eq!(
                f.0.borrow().launched,
                vec![(
                    fx.kernel.clone(),
                    Some(fx.initrd.clone()),
                    format!("{GUEST_CMDLINE} fandhe.virtiofs=b:/mnt/fandhe/b:ro"),
                    // 共有ルート（`fx.dir`）ではなく bundle だけを渡す。
                    vec![fx.dir.join("bundle")]
                )]
            );
            assert_eq!(
                a.handle(start("c1")).expect("start"),
                st("c1", RuntimeState::Running, 1)
            );
            assert_eq!(f.0.borrow().launched.len(), 1);
            assert_eq!(
                f.0.borrow().relayed,
                vec![
                    vec![
                        "--root",
                        GUEST_STATE_ROOT,
                        "create",
                        "--bundle",
                        "/mnt/fandhe/b",
                        "--",
                        "c1"
                    ],
                    vec![
                        "--root",
                        GUEST_STATE_ROOT,
                        "--guest-cgroup",
                        "start",
                        "--",
                        "c1"
                    ],
                ]
            );
            // stop はゲストへ中継するだけで VM を止めない。delete が VM を止めて登録を外す。
            assert_eq!(
                a.handle(stop("c1")).expect("stop"),
                st("c1", RuntimeState::Running, 1)
            );
            assert!(f.0.borrow().stopped.is_empty());
            assert_eq!(
                a.handle(delete("c1", false)).expect("delete"),
                RuntimeResponse::Deleted(IdBody { id: rid("c1") })
            );
            assert_eq!(f.0.borrow().stopped, vec![1]);
            assert_eq!(
                f.0.borrow().relayed[2..],
                [
                    vec![
                        "--root",
                        GUEST_STATE_ROOT,
                        "stop",
                        "--signal",
                        "9",
                        "--",
                        "c1"
                    ],
                    vec!["--root", GUEST_STATE_ROOT, "delete", "--", "c1"],
                ]
            );
            assert_eq!(
                err_of(a.handle(start("c1"))),
                (PluginErrorCode::NotFound, "container not found".to_string())
            );
        }

        /// MAC-4・CLI-1・OCI-5・#2281: `-` で始まる ID は `--` の後に置かれ、create と start は同じ状態ルートを
        /// 先頭に渡す（start だけ `--guest-cgroup` を足す）。
        #[test]
        fn mac4_2281_relay_argv_shares_root_and_separates_dash_id() {
            let fx = fixture("dash-id");
            let (mut a, f) = adapter(&fx);
            a.handle(create("-c", &fx.bundle, None)).expect("create");
            a.handle(start("-c")).expect("start");
            let relayed = f.0.borrow().relayed.clone();
            assert_eq!(
                relayed,
                vec![
                    vec![
                        "--root",
                        "/run/fandhe-container",
                        "create",
                        "--bundle",
                        "/mnt/fandhe/b",
                        "--",
                        "-c"
                    ],
                    vec![
                        "--root",
                        "/run/fandhe-container",
                        "--guest-cgroup",
                        "start",
                        "--",
                        "-c"
                    ],
                ]
            );
            assert_eq!(relayed[0][..2], relayed[1][..2]);
        }

        /// REPAIR-5・MAC-4・#2281: 中継の期限は操作の予算から接続・応答の余裕・後始末の分を引いた値で、
        /// 予算が残らなければ中継せず `TIMEOUT`（登録は `created` のまま）。
        #[test]
        fn repair5_mac4_2281_relay_deadline_from_budget() {
            let fx = fixture("deadline");
            let (mut a, f) = adapter(&fx);
            f.0.borrow_mut().stop_timeout = LAUNCH_STOP_TIMEOUT;
            create_ok(&mut a, "a", &fx.bundle);
            ok(&mut a, start("a"));
            let d = f.0.borrow().relay_deadlines.clone();
            assert_eq!(d.len(), 2);
            // create・start とも 9s - 接続 1s - 余裕 3s - 停止 2s（経過の分だけ短い）。
            for d in &d {
                assert!(
                    *d <= Duration::from_secs(3) && *d > Duration::from_millis(2_500),
                    "{d:?}"
                );
            }
            // 実 VM の停止時間では同時に 1 台までのため、2 台目は停止時間 0 で作る。
            f.0.borrow_mut().stop_timeout = Duration::ZERO;
            create_ok(&mut a, "b", &fx.bundle);
            a.op_budget = RELAY_CONNECT_TIMEOUT + RELAY_REPLY_MARGIN;
            assert_eq!(
                err_of(a.handle(start("b"))),
                (PluginErrorCode::Timeout, MSG_RELAY_TIMEOUT.to_string())
            );
            assert_eq!(f.0.borrow().relayed.len(), 3);
            a.op_budget = OP_BUDGET;
            ok(&mut a, start("b"));
        }

        /// MAC-4・SEC-4・#2281: 共有ルートが無い・bundle が共有の外なら VM を作らずに断り、登録しない。
        #[test]
        fn mac4_sec4_2281_create_requires_shared_bundle() {
            let fx = fixture("noshare");
            let (mut a, f) = adapter(&fx);
            a.shares = VirtiofsSharesSpec::default();
            assert_eq!(
                err_of(a.handle(create("a", &fx.bundle, None))),
                (
                    PluginErrorCode::FailedPrecondition,
                    MSG_NO_SHARES.to_string()
                )
            );
            let sub = fx.dir.join("sub");
            std::fs::create_dir(&sub).expect("sub");
            a.shares = shares_of(&sub);
            assert_eq!(
                err_of(a.handle(create("a", &fx.bundle, None))),
                (
                    PluginErrorCode::InvalidArgument,
                    MSG_BUNDLE_NOT_SHARED.to_string()
                )
            );
            assert!(f.0.borrow().launched.is_empty());
            assert_eq!(err_of(a.handle(start("a"))).0, PluginErrorCode::NotFound);
        }

        /// `fx.dir/name` に `rootfs`・`data`（ディレクトリ）・`file`（通常ファイル）を作り、`mounts` を持つ
        /// bundle を置く。bind のソースに使うホストのパスを返す。
        fn bind_bundle(fx: &Fixture, name: &str, mounts: &str) -> RuntimeBundle {
            let dir = fx.dir.join(name);
            for sub in ["rootfs", "data", "logs"] {
                std::fs::create_dir_all(dir.join(sub)).expect("subdir");
            }
            std::fs::write(dir.join("file"), b"f").expect("file");
            bundle_with(
                &fx.dir,
                name,
                &format!(r#"{{{ROOT_RO},"mounts":{mounts}}}"#),
            )
        }

        /// `"type":"bind"` と `options` を持つ bind 1 項目の JSON。`source` は JSON の文字列として埋める
        /// （Windows のパスの `\` を含めて正しくエスケープする）。
        fn bind_json(source: &str, options: &str) -> String {
            let source = serde_json::to_string(source).expect("json");
            format!(r#"{{"destination":"/d","type":"bind","source":{source},"options":{options}}}"#)
        }

        /// `fx.dir` に `/` 区切りの `rel` を要素ごとに足したパス（Windows の `\\?\` 形でも区切りを保つ）。
        fn host_path(fx: &Fixture, rel: &str) -> PathBuf {
            rel.split('/')
                .filter(|c| !c.is_empty())
                .fold(fx.dir.to_path_buf(), |p, c| p.join(c))
        }

        fn host(fx: &Fixture, rel: &str) -> String {
            host_path(fx, rel).to_str().expect("utf-8").to_string()
        }

        /// MAC-4・SEC-4・#2281: 自分の bundle の配下のディレクトリを bind のソースにすると、ソースだけを
        /// `bind-<n>` の共有として足し、`config.json` のソースをゲスト側のパスへ書き換えてから launch する。
        /// 書き換えた `config.json` にホストのパスは残らず、他の欄と bind 以外の項目はそのまま。
        #[test]
        fn mac4_sec4_2281_bind_source_rewritten_to_guest_path() {
            let fx = fixture("bindok");
            let mounts = format!(
                r#"[{},{{"destination":"/proc","type":"proc","source":"proc"}},{}]"#,
                bind_json(&host(&fx, "bound/data"), r#"["rbind","ro"]"#),
                bind_json(&host(&fx, "bound/logs"), r#"["rw","ro"]"#),
            );
            let b = bind_bundle(&fx, "bound", &mounts);
            let (mut a, f) = adapter(&fx);
            create_ok(&mut a, "c", &b);
            let c = f.0.borrow();
            assert_eq!(
                c.launched[0].3,
                vec![
                    host_path(&fx, "bound"),
                    host_path(&fx, "bound/data"),
                    host_path(&fx, "bound/logs")
                ]
            );
            for want in [
                "fandhe.virtiofs=b:/mnt/fandhe/b:ro",
                "fandhe.virtiofs=bind-0:/mnt/fandhe/bind-0:ro",
                "fandhe.virtiofs=bind-1:/mnt/fandhe/bind-1:ro",
            ] {
                assert!(
                    c.launched[0].2.contains(want),
                    "{} / {want}",
                    c.launched[0].2
                );
            }
            let raw = std::fs::read_to_string(fx.dir.join("bound/config.json")).expect("config");
            assert!(!raw.contains("bound"), "{raw}");
            let v: serde_json::Value = serde_json::from_str(&raw).expect("json");
            assert_eq!(v["mounts"][0]["source"], "/mnt/fandhe/bind-0");
            assert_eq!(
                v["mounts"][0]["options"],
                serde_json::json!(["rbind", "ro"])
            );
            assert_eq!(v["mounts"][1]["source"], "proc");
            assert_eq!(v["mounts"][2]["source"], "/mnt/fandhe/bind-1");
            assert_eq!(
                v["root"],
                serde_json::json!({"path": "rootfs", "readonly": true})
            );
            assert!(!fx.dir.join("bound").join(CONFIG_REWRITE_TMP).exists());
            assert_eq!(c.relayed[0][2..5], ["create", "--bundle", GUEST_ROOT]);
        }

        /// MAC-4・SEC-4・#2281: 共有ルートの外・`..`・symlink を経由・大文字小文字の違う綴り・他の bundle・
        /// 共有ルートそのもの・ソースなし・相対・実在しない・長さの超過は、固定文言の `INVALID_ARGUMENT` で
        /// 断る。VM を作らず、`config.json` も書き換えない（ホストのパスをゲストへ渡さない）。
        #[test]
        fn mac4_sec4_2281_bind_source_outside_rejected() {
            let fx = fixture("bindbad");
            let outside = tmp_dir("bindbad-outside");
            std::fs::create_dir_all(fx.dir.join("other/data")).expect("other");
            let (mut a, f) = adapter(&fx);
            let to_s = |p: &Path| p.to_str().expect("utf-8").to_string();
            let upper_root = {
                let root = fx.dir.file_name().expect("name").to_str().expect("utf-8");
                fx.dir.with_file_name(root.to_uppercase())
            };
            // 自分の bundle（`name`）からの相対で組む拒否の場面。
            let cases = |name: &str| -> Vec<String> {
                let sources = [
                    to_s(&outside),
                    to_s(&host_path(&fx, name).join("..").join("other").join("data")),
                    host(&fx, &format!("{name}/link")),
                    host(&fx, &format!("{name}/link/x")),
                    host(&fx, &format!("{}/data", name.to_uppercase())),
                    to_s(&upper_root.join(name).join("data")),
                    host(&fx, "other/data"),
                    host(&fx, ""),
                    host(&fx, &format!("{name}/nope")),
                    format!("{name}/data"),
                    format!("/{}", "a".repeat(5000)),
                ];
                let mut v: Vec<String> = sources
                    .iter()
                    .map(|s| format!("[{}]", bind_json(s, r#"["ro"]"#)))
                    .collect();
                v.push(r#"[{"destination":"/d","type":"bind","options":["ro"]}]"#.into());
                v.push(r#"[{"destination":"/d","source":null,"options":["rbind","ro"]}]"#.into());
                v
            };
            let want = (
                PluginErrorCode::InvalidArgument,
                MSG_BIND_SOURCE_REJECTED.to_string(),
            );
            for i in 0..cases("x").len() {
                let name = format!("bound{i}");
                let mounts = cases(&name).swap_remove(i);
                let b = bind_bundle(&fx, &name, &mounts);
                #[cfg(unix)]
                std::os::unix::fs::symlink(
                    fx.dir.join(&name).join("data"),
                    fx.dir.join(&name).join("link"),
                )
                .expect("symlink");
                let before = std::fs::read(fx.dir.join(&name).join("config.json")).expect("read");
                assert_eq!(err_of(a.handle(create("c", &b, None))), want, "{mounts}");
                let after = std::fs::read(fx.dir.join(&name).join("config.json")).expect("read");
                assert_eq!(before, after, "{mounts}");
            }
            assert!(f.0.borrow().launch_calls.is_empty());
        }

        /// MAC-4・SEC-4・#2281: ディレクトリでないソースと、読み取り専用の共有ルートから `ro` なし（最後が
        /// `rw` を含む）の bind は `UNIMPLEMENTED`。どの組み合わせでも `INVALID_ARGUMENT` を先に返し、
        /// 断る create は `config.json` を変えない。
        #[test]
        fn mac4_sec4_2281_bind_invalid_before_unimplemented() {
            let fx = fixture("bindorder");
            let (mut a, f) = adapter(&fx);
            let file = (
                PluginErrorCode::Unimplemented,
                MSG_BIND_NOT_DIRECTORY.to_string(),
            );
            let writable = (
                PluginErrorCode::Unimplemented,
                MSG_BIND_WRITABLE.to_string(),
            );
            let kind = (
                PluginErrorCode::Unimplemented,
                MSG_MOUNT_TYPE_UNSUPPORTED.to_string(),
            );
            let bad = (
                PluginErrorCode::InvalidArgument,
                MSG_BIND_SOURCE_REJECTED.to_string(),
            );
            // `None` は overlay、`@` で始まるソースは自分の bundle からの相対。
            const OVERLAY: Option<(&str, &str)> = None;
            let bind = |src, opts| Some((src, opts));
            for (i, (items, want)) in [
                (vec![bind("@file", r#"["ro"]"#)], &file),
                (vec![bind("@data", "[]")], &writable),
                (vec![bind("@data", r#"["ro","rw"]"#)], &writable),
                (vec![OVERLAY, bind("@data", r#"["ro"]"#)], &kind),
                (vec![bind("@data", "[]"), OVERLAY], &kind),
                (vec![OVERLAY, bind("/SECRET", r#"["ro"]"#)], &bad),
                (
                    vec![bind("@file", r#"["ro"]"#), bind("@nope", r#"["ro"]"#)],
                    &bad,
                ),
            ]
            .into_iter()
            .enumerate()
            {
                let name = format!("o{i}");
                let items: Vec<String> = items
                    .into_iter()
                    .map(|item| match item {
                        None => r#"{"destination":"/e","type":"overlay"}"#.to_string(),
                        Some((src, opts)) => match src.strip_prefix('@') {
                            Some(rel) => bind_json(&host(&fx, &format!("{name}/{rel}")), opts),
                            None => bind_json(src, opts),
                        },
                    })
                    .collect();
                let mounts = format!("[{}]", items.join(","));
                let b = bind_bundle(&fx, &name, &mounts);
                let before = std::fs::read(fx.dir.join(&name).join("config.json")).expect("read");
                assert_eq!(&err_of(a.handle(create("c", &b, None))), want, "{mounts}");
                let after = std::fs::read(fx.dir.join(&name).join("config.json")).expect("read");
                assert_eq!(before, after, "{mounts}");
            }
            // 書き込み可の root と不正な bind では、bind の `INVALID_ARGUMENT` が先。
            let name = "rootrw";
            bind_bundle(&fx, name, "[]");
            let config = format!(
                r#"{{"root":{{"path":"rootfs"}},"mounts":[{}]}}"#,
                bind_json("/SECRET", r#"["ro"]"#)
            );
            let b = bundle_with(&fx.dir, name, &config);
            assert_eq!(err_of(a.handle(create("c", &b, None))), bad);
            assert!(f.0.borrow().launch_calls.is_empty());
        }

        /// MAC-4・SEC-4・#2281: 共有ルートが書き込み可でも、`ro` の無い bind は `UNIMPLEMENTED` で断り、
        /// `ro` の bind の共有は読み取り専用になる。
        #[test]
        fn mac4_sec4_2281_bind_share_read_only_under_writable_root() {
            let fx = fixture("bindrw");
            let (a, f) = adapter(&fx);
            let mut a = a.with_shares(shares_with(&fx.dir, ShareAccess::ReadWrite));
            let rw = format!("[{}]", bind_json(&host(&fx, "rw/data"), "[]"));
            let b = bind_bundle(&fx, "rw", &rw);
            assert_eq!(
                err_of(a.handle(create("c", &b, None))),
                (
                    PluginErrorCode::Unimplemented,
                    MSG_BIND_WRITABLE.to_string()
                )
            );
            assert!(f.0.borrow().launch_calls.is_empty());
            let ro = format!("[{}]", bind_json(&host(&fx, "ro/data"), r#"["ro"]"#));
            let b = bind_bundle(&fx, "ro", &ro);
            create_ok(&mut a, "c", &b);
            let cmdline = &f.0.borrow().launched[0].2;
            assert!(
                cmdline.contains("fandhe.virtiofs=b:/mnt/fandhe/b:rw"),
                "{cmdline}"
            );
            assert!(
                cmdline.contains("fandhe.virtiofs=bind-0:/mnt/fandhe/bind-0:ro"),
                "{cmdline}"
            );
        }

        /// MAC-4・SEC-4・#2281: 書き換えた `config.json` は元の権限ビットを引き継ぐ（広げない）。
        #[cfg(unix)]
        #[test]
        fn mac4_sec4_2281_config_rewrite_keeps_mode() {
            use std::os::unix::fs::PermissionsExt;
            let fx = fixture("bindmode");
            let (mut a, _f) = adapter(&fx);
            let mounts = format!("[{}]", bind_json(&host(&fx, "p/data"), r#"["ro"]"#));
            let b = bind_bundle(&fx, "p", &mounts);
            let config = fx.dir.join("p/config.json");
            std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600))
                .expect("chmod");
            create_ok(&mut a, "c", &b);
            let meta = std::fs::metadata(&config).expect("meta");
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            assert!(
                std::fs::read_to_string(&config)
                    .expect("read")
                    .contains("/mnt/fandhe/bind-0")
            );
        }

        /// SEC-4・MAC-4・#2281: 書き換えの一時ファイルは作った時点から元の `config.json` の権限より広くない。
        /// umask はプロセス全体に効くため、この試験だけを `umask 022` の子プロセスで起動し直して見る。
        #[cfg(unix)]
        #[test]
        fn sec4_mac4_2281_rewrite_tmp_is_narrow_from_creation() {
            use std::os::unix::fs::PermissionsExt;
            const CHILD: &str = "FANDHE_CONTAINER_TEST_REWRITE_TMP_UMASK";
            const NAME: &str =
                "adapter::tests::typed::sec4_mac4_2281_rewrite_tmp_is_narrow_from_creation";
            if std::env::var_os(CHILD).is_none() {
                let out = std::process::Command::new("/bin/sh")
                    .args(["-c", r#"umask 022 && exec "$0" --exact "$1" --nocapture"#])
                    .arg(std::env::current_exe().expect("exe"))
                    .arg(NAME)
                    .env(CHILD, "1")
                    .output()
                    .expect("spawn");
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(out.status.success(), "{stdout}{stderr}");
                assert!(stdout.contains("1 passed"), "{stdout}");
                return;
            }
            let fx = fixture("tmpmode");
            let mode = |p: &Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
            // 対照: この子プロセスの umask が 022 であること（既定の権限で作ると 0o644）。
            let plain = fx.dir.join("plain");
            drop(std::fs::File::create(&plain).expect("plain"));
            assert_eq!(mode(&plain), 0o644);
            let config = fx.dir.join("config.json");
            std::fs::write(&config, b"{}").expect("config");
            std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600))
                .expect("chmod");
            let read = std::fs::symlink_metadata(&config).expect("meta");
            let tmp = fx.dir.join(CONFIG_REWRITE_TMP);
            let _file = create_rewrite_tmp(&tmp, &read).expect("tmp");
            assert_eq!(mode(&tmp), 0o600);
        }

        /// MAC-4・SEC-4・REPAIR-5・#2281: 期限切れで残った古い create の作業は、同じ ID・同じパスで作り直した
        /// bundle の `config.json` を上書きしない（読んだファイルと別のファイルなら書かずに失敗する）。
        /// Windows は同じファイルかを std で見られず対象外（`same_file`）。
        #[cfg(unix)]
        #[test]
        fn mac4_sec4_2281_stale_rewrite_keeps_recreated_bundle() {
            let fx = fixture("bindstale");
            let (mut a, _f) = adapter(&fx);
            a.create_validation_timeout = Duration::from_millis(20);
            let mounts = format!("[{}]", bind_json(&host(&fx, "s/data"), r#"["ro"]"#));
            let b = bind_bundle(&fx, "s", &mounts);
            let (release, gate) = std::sync::mpsc::channel::<()>();
            a.validation_gate = Some(gate);
            assert_eq!(
                err_of(a.handle(create("c", &b, None))),
                (PluginErrorCode::Timeout, MSG_VALIDATION_TIMEOUT.to_string())
            );
            assert_eq!(
                err_of(a.handle(delete("c", false))).0,
                PluginErrorCode::NotFound
            );
            let dir = fx.dir.join("s");
            std::fs::remove_dir_all(&dir).expect("remove");
            bind_bundle(&fx, "s", &mounts);
            let fresh = std::fs::read(dir.join("config.json")).expect("fresh");
            drop(release);
            for _ in 0..500 {
                if a.workers.live() == 0 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(a.workers.live(), 0);
            assert_eq!(std::fs::read(dir.join("config.json")).expect("read"), fresh);
            assert!(!dir.join(CONFIG_REWRITE_TMP).exists());
        }

        /// MAC-4・REPAIR-5・#2281: bind は `MAX_BIND_MOUNTS` 件まで（bundle の共有と合わせて
        /// `MAX_VIRTIOFS_SHARES` 件）。超えたら固定文言の `INVALID_ARGUMENT`。同じディレクトリを別の bind に
        /// 使うのは通す。
        #[test]
        fn mac4_repair5_2281_bind_count_limit() {
            let fx = fixture("bindmax");
            let (mut a, f) = adapter(&fx);
            assert_eq!(MAX_BIND_MOUNTS, 7);
            for (n, want) in [(MAX_BIND_MOUNTS, None), (MAX_BIND_MOUNTS + 1, Some(()))] {
                let name = format!("m{n}");
                let one = bind_json(&host(&fx, &format!("{name}/data")), r#"["ro"]"#);
                let mounts = format!("[{}]", vec![one; n].join(","));
                let b = bind_bundle(&fx, &name, &mounts);
                match want {
                    None => create_ok(&mut a, &name, &b),
                    Some(()) => assert_eq!(
                        err_of(a.handle(create(&name, &b, None))),
                        (
                            PluginErrorCode::InvalidArgument,
                            MSG_TOO_MANY_BINDS.to_string()
                        )
                    ),
                }
            }
            let shares: Vec<usize> = f.0.borrow().launched.iter().map(|l| l.3.len()).collect();
            assert_eq!(shares, vec![MAX_VIRTIOFS_SHARES]);
        }

        /// MAC-4・REPAIR-3・#2281: 書き換えた `config.json` を置けなければ `INTERNAL` で断り、VM を作らない。
        /// 元の `config.json` と、自分が作っていない一時ファイルはそのまま残す。
        #[test]
        fn mac4_repair3_2281_config_rewrite_failure_keeps_original() {
            let fx = fixture("bindwrite");
            let (mut a, f) = adapter(&fx);
            let mounts = format!("[{}]", bind_json(&host(&fx, "w/data"), r#"["ro"]"#));
            let b = bind_bundle(&fx, "w", &mounts);
            let tmp = fx.dir.join("w").join(CONFIG_REWRITE_TMP);
            std::fs::write(&tmp, b"stale").expect("stale tmp");
            let before = std::fs::read(fx.dir.join("w/config.json")).expect("read");
            assert_eq!(
                err_of(a.handle(create("c", &b, None))),
                (
                    PluginErrorCode::Internal,
                    MSG_CONFIG_REWRITE_FAILED.to_string()
                )
            );
            assert_eq!(
                std::fs::read(fx.dir.join("w/config.json")).expect("read"),
                before
            );
            assert_eq!(std::fs::read(&tmp).expect("tmp"), b"stale");
            assert!(f.0.borrow().launch_calls.is_empty());
            assert_eq!(err_of(a.handle(start("c"))).0, PluginErrorCode::NotFound);
        }

        /// REPAIR-5・MAC-4・#2281: create は中継と停止の分を先に取り、残りを launch へ渡す。launch が
        /// 渡された時間を使い切っても中継に最短の期限が残る。予算が後ろの分しか無ければ launch しない。
        #[test]
        fn repair5_mac4_2281_create_budget_fits_worst_case() {
            let fx = fixture("budget");
            let (mut a, f) = adapter(&fx);
            f.0.borrow_mut().stop_timeout = LAUNCH_STOP_TIMEOUT;
            let tail = LAUNCH_STOP_TIMEOUT
                + RELAY_CONNECT_TIMEOUT
                + RELAY_MIN_DEADLINE
                + RELAY_REPLY_MARGIN;
            let t0 = Instant::now();
            create_ok(&mut a, "a", &fx.bundle);
            let slack = t0.elapsed();
            let (launch_at, within) = {
                let c = f.0.borrow();
                assert_eq!(c.launch_calls.len(), 1);
                (c.launch_calls[0].0, c.launch_calls[0].1)
            };
            // launch が within を使い切った最悪の場合も、中継（最短の期限）と停止が予算に収まる。
            assert!(within + tail <= OP_BUDGET, "{within:?}");
            assert!(
                (launch_at - t0) + within + tail <= OP_BUDGET + slack,
                "{within:?} {slack:?}"
            );
            assert!(within + slack >= OP_BUDGET - tail, "{within:?} {slack:?}");
            let (relay_at, d) = {
                let c = f.0.borrow();
                (c.relay_at[0], c.relay_deadlines[0])
            };
            assert!(
                (relay_at - t0)
                    + RELAY_CONNECT_TIMEOUT
                    + d
                    + RELAY_REPLY_MARGIN
                    + LAUNCH_STOP_TIMEOUT
                    <= OP_BUDGET + slack,
                "{d:?} {slack:?}"
            );
            // 実 VM の停止時間では同時に 1 台までのため、2 台目は停止時間 0 で後ろの分だけの予算にする。
            f.0.borrow_mut().stop_timeout = Duration::ZERO;
            a.op_budget = tail - LAUNCH_STOP_TIMEOUT;
            assert_eq!(
                err_of(a.handle(create("b", &fx.bundle, None))),
                (PluginErrorCode::Timeout, MSG_LAUNCH_TIMEOUT.to_string())
            );
            assert_eq!(f.0.borrow().launch_calls.len(), 1);
            assert_eq!(err_of(a.handle(start("b"))).0, PluginErrorCode::NotFound);
        }

        /// MAC-4・MAC-1・#2281: create の構成はシリアルコンソールを持ち、ゲストのマウント計画が作れる。
        /// コンソールログの置き場所が無ければ VM を作らずに断る。
        #[test]
        fn mac4_2281_create_spec_has_console() {
            let fx = fixture("console");
            let (mut a, f) = adapter(&fx);
            create_ok(&mut a, "a", &fx.bundle);
            {
                let c = f.0.borrow();
                let plan = c.launch_calls[0].2.as_ref().expect("guest mount plan");
                assert_eq!(plan, &Some(vec!["b".to_string()]));
                assert_eq!(
                    c.launch_calls[0].3,
                    Some(fx.dir.join("console").join("a").join("console.log"))
                );
            }
            a.console_log_dir = None;
            assert_eq!(
                err_of(a.handle(create("b", &fx.bundle, None))),
                (
                    PluginErrorCode::FailedPrecondition,
                    MSG_NO_CONSOLE_LOG_DIR.to_string()
                )
            );
            assert_eq!(f.0.borrow().launch_calls.len(), 1);
        }

        /// MAC-1・MAC-4・#2281: コンソールログは `<置き場所>/<id>/console.log` で、255 バイトの ID でも
        /// ログの名前で断られない。ID のディレクトリは 0700 で作られ、既にあればそれを使う。
        #[test]
        fn mac1_mac4_2281_console_log_dir_per_id() {
            let fx = fixture("longid");
            let (mut a, f) = adapter(&fx);
            let id = "a".repeat(fandhe_container_plugin::RUNTIME_ID_MAX_BYTES);
            create_ok(&mut a, &id, &fx.bundle);
            assert_eq!(f.0.borrow().launch_calls.len(), 1);
            let dir = fx.dir.join("console").join(&id);
            let meta = std::fs::symlink_metadata(&dir).expect("console dir");
            assert!(meta.is_dir());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                assert_eq!(meta.permissions().mode() & 0o777, 0o700);
            }
            // 既にある ID のディレクトリ（前回の create の残り。所有者が自分で 0700）はそのまま使う。
            let again = fx.dir.join("console").join("again");
            std::fs::create_dir(&again).expect("existing dir");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&again, std::fs::Permissions::from_mode(0o700))
                    .expect("chmod");
            }
            create_ok(&mut a, "again", &fx.bundle);
            assert_eq!(f.0.borrow().launch_calls.len(), 2);
        }

        /// IO-5・MAC-1・#5319: 大文字小文字だけが違う ID は、大文字小文字を区別しないファイルシステムで
        /// 同じログのディレクトリになるため create で断り、登録も起動もしない。
        #[test]
        fn io5_5319_ids_differing_only_in_case_are_rejected() {
            let fx = fixture("case");
            let (mut a, f) = adapter(&fx);
            create_ok(&mut a, "web", &fx.bundle);
            assert_eq!(
                err_of(a.handle(create("Web", &fx.bundle, None))),
                (
                    PluginErrorCode::AlreadyExists,
                    MSG_ID_CASE_COLLISION.to_string()
                )
            );
            assert_eq!(err_of(a.handle(start("Web"))).0, PluginErrorCode::NotFound);
            // 起動は最初の create の 1 回だけ（断った create は VM を起動しない）。
            assert_eq!(f.0.borrow().launch_calls.len(), 1);
            // 大文字小文字以外も違う ID は通る。
            create_ok(&mut a, "web2", &fx.bundle);
        }

        /// MAC-1・#5319: 既にある ID のディレクトリが 0700 でない・symlink なら、作り直さず権限も変えずに
        /// `FAILED_PRECONDITION` で断り、登録もしない。
        #[cfg(unix)]
        #[test]
        fn mac1_5319_existing_console_dir_must_be_private() {
            use std::os::unix::fs::PermissionsExt as _;
            let fx = fixture("private");
            let (mut a, f) = adapter(&fx);
            let console = fx.dir.join("console");
            let loose = console.join("loose");
            std::fs::create_dir(&loose).expect("dir");
            std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755))
                .expect("chmod");
            let target = fx.dir.join("elsewhere");
            std::fs::create_dir(&target).expect("dir");
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700))
                .expect("chmod");
            std::os::unix::fs::symlink(&target, console.join("linked")).expect("symlink");
            for id in ["loose", "linked"] {
                assert_eq!(
                    err_of(a.handle(create(id, &fx.bundle, None))),
                    (
                        PluginErrorCode::FailedPrecondition,
                        MSG_CONSOLE_DIR_UNSAFE.to_string()
                    )
                );
                assert_eq!(err_of(a.handle(start(id))).0, PluginErrorCode::NotFound);
            }
            let mode = std::fs::symlink_metadata(&loose)
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o755);
            assert!(
                std::fs::symlink_metadata(console.join("linked"))
                    .expect("meta")
                    .file_type()
                    .is_symlink()
            );
            assert!(f.0.borrow().launch_calls.is_empty());
        }

        /// MAC-1・#5319: 所有者が実効 uid と違うディレクトリは断る（実ファイルでは作れないため判定だけを照合）。
        #[cfg(unix)]
        #[test]
        fn mac1_5319_console_dir_owner_must_match_euid() {
            assert!(console_dir_ok(true, 501, 0o40700, 501));
            assert!(!console_dir_ok(true, 0, 0o40700, 501));
            assert!(!console_dir_ok(false, 501, 0o120700, 501));
            assert!(!console_dir_ok(true, 501, 0o40750, 501));
            assert!(console_dir_ok(true, 501, 0o42700, 501));
            assert!(!console_dir_ok(true, 501, 0o40600, 501));
        }

        /// MAC-1・#2281: 起動後に置き場所が消えると、ID のディレクトリを作れず create は固定文言の
        /// `INTERNAL` で断られ、登録もしない。
        #[test]
        fn mac1_2281_console_dir_failure_is_internal_and_unregistered() {
            let fx = fixture("gone");
            let (mut a, f) = adapter(&fx);
            std::fs::remove_dir(fx.dir.join("console")).expect("remove console dir");
            assert_eq!(
                err_of(a.handle(create("a", &fx.bundle, None))),
                (
                    PluginErrorCode::Internal,
                    MSG_CONSOLE_LOG_DIR_FAILED.to_string()
                )
            );
            assert_eq!(err_of(a.handle(start("a"))).0, PluginErrorCode::NotFound);
            assert!(f.0.borrow().launch_calls.is_empty());
        }

        /// MAC-4・SEC-1・#2281: `root` は読み取り専用で bundle からの相対だけを受ける。書き込める・絶対は
        /// `UNIMPLEMENTED`、`..` で外へ出る・無い・空は `INVALID_ARGUMENT` で断り、VM を作らない。
        #[test]
        fn mac4_sec1_2281_bundle_root_checked() {
            let fx = fixture("root");
            let (mut a, f) = adapter(&fx);
            let unimpl = |m: &str| (PluginErrorCode::Unimplemented, m.to_string());
            let inval = |m: &str| (PluginErrorCode::InvalidArgument, m.to_string());
            let cases = [
                (r#"{"path":"rootfs"}"#, unimpl(MSG_ROOT_WRITABLE)),
                (
                    r#"{"path":"rootfs","readonly":false}"#,
                    unimpl(MSG_ROOT_WRITABLE),
                ),
                (
                    r#"{"path":"/rootfs","readonly":true}"#,
                    unimpl(MSG_ROOT_ABSOLUTE),
                ),
                (r#"{"path":"..","readonly":true}"#, inval(MSG_ROOT_OUTSIDE)),
                (
                    r#"{"path":"rootfs/../../x","readonly":true}"#,
                    inval(MSG_ROOT_OUTSIDE),
                ),
                (r#"{"path":"","readonly":true}"#, inval(MSG_CONFIG_INVALID)),
                (r#"{"readonly":true}"#, inval(MSG_CONFIG_INVALID)),
            ];
            for (i, (root, want)) in cases.iter().enumerate() {
                let b = bundle_with(&fx.dir, &format!("r{i}"), &format!(r#"{{"root":{root}}}"#));
                assert_eq!(&err_of(a.handle(create("c", &b, None))), want, "{root}");
            }
            let b = bundle_with(&fx.dir, "noroot", r#"{"ociVersion":"1.2.0"}"#);
            assert_eq!(
                err_of(a.handle(create("c", &b, None))),
                inval(MSG_CONFIG_INVALID)
            );
            assert!(f.0.borrow().launch_calls.is_empty());
            let b = bundle_with(
                &fx.dir,
                "nested",
                r#"{"root":{"path":"./a/rootfs","readonly":true}}"#,
            );
            create_ok(&mut a, "c", &b);
        }

        /// REPAIR-4・MAC-4・#2281: 中継の結果と所要時間は成功・終了コード・シグナル・中継の失敗・予算切れの
        /// どの経路でも `plugin.op` に載る。
        #[test]
        fn repair4_mac4_2281_relay_recorded_on_every_path() {
            let fx = fixture("relaylog");
            let events: Rc<RefCell<Vec<OpEvent>>> = Rc::default();
            let sink = Rc::clone(&events);
            let (a, f) = adapter(&fx);
            let mut a = a.with_op_sink(move |e| sink.borrow_mut().push(e.clone()));
            let cases: [(Result<ExitStatus, &'static str>, PluginErrorCode, &str); 5] = [
                (
                    Ok(ExitStatus::Code(5)),
                    PluginErrorCode::FailedPrecondition,
                    MSG_GUEST_COMMAND_FAILED,
                ),
                (
                    Ok(ExitStatus::Signal(9)),
                    PluginErrorCode::Internal,
                    MSG_GUEST_COMMAND_FAILED,
                ),
                (Err("timeout"), PluginErrorCode::Timeout, MSG_RELAY_TIMEOUT),
                (
                    Err(RELAY_CONNECT_FAILED),
                    PluginErrorCode::Unavailable,
                    MSG_RELAY_UNAVAILABLE,
                ),
                (Err("protocol"), PluginErrorCode::Internal, MSG_RELAY_FAILED),
            ];
            // 中継の失敗は登録を外し得るため、場合ごとに別の ID で作る。
            for (i, (reply, code, msg)) in cases.into_iter().enumerate() {
                let id = format!("c{i}");
                create_ok(&mut a, &id, &fx.bundle);
                f.0.borrow_mut().relay_replies.push_back(reply);
                assert_eq!(err_of(a.handle(start(&id))), (code, msg.to_string()));
            }
            create_ok(&mut a, "a", &fx.bundle);
            a.op_budget = Duration::ZERO;
            assert_eq!(err_of(a.handle(start("a"))).0, PluginErrorCode::Timeout);
            a.op_budget = OP_BUDGET;
            ok(&mut a, start("a"));
            let us = Duration::from_micros(7);
            let starts: Vec<OpEvent> = events
                .borrow()
                .iter()
                .filter(|e| e.op == "start")
                .cloned()
                .collect();
            let relays: Vec<_> = starts.iter().map(|e| e.relay).collect();
            assert_eq!(
                relays,
                vec![
                    Some(RelayReport {
                        outcome: Ok(ExitStatus::Code(5)),
                        elapsed: us
                    }),
                    Some(RelayReport {
                        outcome: Ok(ExitStatus::Signal(9)),
                        elapsed: us
                    }),
                    Some(RelayReport {
                        outcome: Err("timeout"),
                        elapsed: us
                    }),
                    Some(RelayReport {
                        outcome: Err(RELAY_CONNECT_FAILED),
                        elapsed: us
                    }),
                    Some(RelayReport {
                        outcome: Err("protocol"),
                        elapsed: us
                    }),
                    Some(RelayReport {
                        outcome: Err(RELAY_NO_TIME),
                        elapsed: Duration::ZERO
                    }),
                    Some(RelayReport {
                        outcome: Ok(ExitStatus::Code(0)),
                        elapsed: us
                    }),
                ]
            );
            let lines: Vec<String> = starts.iter().map(OpEvent::to_json_line).collect();
            assert!(
                lines[0].ends_with(r#","relay":"exit","relay_exit":5,"relay_us":7}"#),
                "{}",
                lines[0]
            );
            assert!(
                lines[1].ends_with(r#","relay":"signal","relay_signal":9,"relay_us":7}"#),
                "{}",
                lines[1]
            );
            assert!(
                lines[5].ends_with(r#","relay":"no-time","relay_us":0}"#),
                "{}",
                lines[5]
            );
            ok(&mut a, delete("a", true));
            assert_eq!(events.borrow().last().map(|e| e.relay), Some(None));
        }

        /// REPAIR-3・MAC-4・#2281: ゲストの create が失敗したら VM を止め、止まれば登録せず、止まったか
        /// 分からなければ起動失敗として残して同じ ID の再 create を断る。
        #[test]
        fn repair3_mac4_2281_create_relay_failure_stops_vm() {
            let fx = fixture("relayfail");
            let (mut a, f) = adapter(&fx);
            f.0.borrow_mut().relay_replies.push_back(Err("closed"));
            assert_eq!(
                err_of(a.handle(create("a", &fx.bundle, None))),
                (
                    PluginErrorCode::Unavailable,
                    MSG_RELAY_UNAVAILABLE.to_string()
                )
            );
            assert_eq!(f.0.borrow().stopped, vec![1]);
            create_ok(&mut a, "a", &fx.bundle);
            {
                let mut c = f.0.borrow_mut();
                c.relay_replies.push_back(Ok(ExitStatus::Code(4)));
                c.fail_stop = true;
            }
            assert_eq!(
                err_of(a.handle(create("b", &fx.bundle, None))),
                (
                    PluginErrorCode::AlreadyExists,
                    MSG_GUEST_COMMAND_FAILED.to_string()
                )
            );
            f.0.borrow_mut().fail_stop = false;
            assert_eq!(
                err_of(a.handle(create("b", &fx.bundle, None))).0,
                PluginErrorCode::AlreadyExists
            );
            assert_eq!(f.0.borrow().launched.len(), 3);
        }

        /// REPAIR-3・MAC-4・#2281: start の中継が失敗したら（0 以外の終了コード・期限切れ）VM を止めて登録を外し、
        /// 止まったか分からなければ起動失敗として残す。
        #[test]
        fn repair3_mac4_2281_start_unknown_outcome_stops_vm() {
            let fx = fixture("startunk");
            let (mut a, f) = adapter(&fx);
            create_ok(&mut a, "a", &fx.bundle);
            f.0.borrow_mut()
                .relay_replies
                .push_back(Ok(ExitStatus::Code(5)));
            assert_eq!(
                err_of(a.handle(start("a"))).0,
                PluginErrorCode::FailedPrecondition
            );
            assert_eq!(f.0.borrow().stopped, vec![1]);
            assert_eq!(err_of(a.handle(start("a"))).0, PluginErrorCode::NotFound);
            create_ok(&mut a, "t", &fx.bundle);
            f.0.borrow_mut().relay_replies.push_back(Err("timeout"));
            assert_eq!(
                err_of(a.handle(start("t"))),
                (PluginErrorCode::Timeout, MSG_RELAY_TIMEOUT.to_string())
            );
            assert_eq!(f.0.borrow().stopped, vec![1, 2]);
            assert_eq!(err_of(a.handle(start("t"))).0, PluginErrorCode::NotFound);
            create_ok(&mut a, "b", &fx.bundle);
            {
                let mut c = f.0.borrow_mut();
                c.relay_replies.push_back(Err("closed"));
                c.fail_stop = true;
            }
            assert_eq!(err_of(a.handle(start("b"))).0, PluginErrorCode::Unavailable);
            f.0.borrow_mut().fail_stop = false;
            assert_eq!(
                err_of(a.handle(start("b"))).0,
                PluginErrorCode::FailedPrecondition
            );
            assert_eq!(
                err_of(a.handle(create("b", &fx.bundle, None))).0,
                PluginErrorCode::AlreadyExists
            );
            assert_eq!(f.0.borrow().stopped, vec![1, 2]);
        }

        /// REPAIR-3・MAC-4・#2281: アダプタが送る前に止めたと分かる 2 通り以外の start の中継の失敗は、
        /// 終了コード・シグナル・ゲストの拒否・切断を問わず VM を止めて登録を外し、同じ ID で作り直せる。
        #[test]
        fn repair3_mac4_2281_start_relay_failures_stop_vm() {
            let fx = fixture("startall");
            let (mut a, f) = adapter(&fx);
            let mut replies: Vec<Result<ExitStatus, &'static str>> = (1..=11)
                .chain([255])
                .map(|n| Ok(ExitStatus::Code(n)))
                .collect();
            replies.push(Ok(ExitStatus::Signal(9)));
            replies.extend(
                [
                    "timeout",
                    "rejected-timeout",
                    "rejected-spawn",
                    "rejected-frame",
                    "closed",
                    "io",
                    "protocol",
                    "output-too-large",
                    "invalid-request",
                ]
                .map(Err),
            );
            for (i, reply) in replies.into_iter().enumerate() {
                let id = format!("s{i}");
                create_ok(&mut a, &id, &fx.bundle);
                f.0.borrow_mut().relay_replies.push_back(reply);
                assert!(a.handle(start(&id)).is_err(), "{reply:?}");
                assert_eq!(f.0.borrow().stopped.len(), i + 1, "{reply:?}");
                assert_eq!(
                    err_of(a.handle(start(&id))).0,
                    PluginErrorCode::NotFound,
                    "{reply:?}"
                );
                create_ok(&mut a, &id, &fx.bundle);
                ok(&mut a, start(&id));
            }
        }

        /// REPAIR-3・MAC-4・#2281: 予算の残りなし（`no-time`）と接続失敗（`connect-failed`）は Args が届いて
        /// いないため VM を止めず、`created` のまま次の start が通る。
        #[test]
        fn repair3_mac4_2281_start_not_sent_keeps_created() {
            let fx = fixture("startkeep");
            let (mut a, f) = adapter(&fx);
            create_ok(&mut a, "a", &fx.bundle);
            a.op_budget = Duration::ZERO;
            assert_eq!(
                err_of(a.handle(start("a"))),
                (PluginErrorCode::Timeout, MSG_RELAY_TIMEOUT.to_string())
            );
            // 予算切れでは中継を呼ばない（中継は create の 1 回だけ）。
            assert_eq!(f.0.borrow().relayed.len(), 1);
            a.op_budget = OP_BUDGET;
            f.0.borrow_mut()
                .relay_replies
                .push_back(Err(RELAY_CONNECT_FAILED));
            assert_eq!(
                err_of(a.handle(start("a"))),
                (
                    PluginErrorCode::Unavailable,
                    MSG_RELAY_UNAVAILABLE.to_string()
                )
            );
            assert!(f.0.borrow().stopped.is_empty());
            ok(&mut a, start("a"));
        }

        /// ERR-2・MAC-4・#2281: ゲストの終了コード 1〜10 は ERR-2 の語彙へ戻り、表の外は INTERNAL。
        #[test]
        fn err2_mac4_2281_guest_exit_codes_map_back() {
            let code = |n: u8| relay_to_plugin(Ok(ExitStatus::Code(n))).map_err(|e| e.code());
            assert_eq!(code(0), Ok(()));
            let mapped: Vec<_> = (1..=11).map(|n| code(n).expect_err("fail")).collect();
            let mut want = GUEST_EXIT_TO_PLUGIN.to_vec();
            want.push(PluginErrorCode::Internal);
            assert_eq!(mapped, want);
            for (c, want) in [
                ("rejected-timeout", PluginErrorCode::Timeout),
                ("io", PluginErrorCode::Unavailable),
                ("rejected-spawn", PluginErrorCode::Unavailable),
                ("output-too-large", PluginErrorCode::Internal),
            ] {
                assert_eq!(
                    relay_to_plugin(Err(c)).map_err(|e| e.code()),
                    Err(want),
                    "{c}"
                );
            }
        }

        /// REPAIR-4・#2281: relay_client の記録は終了状態または失敗の語彙と経過時間のまま写る。
        #[cfg(unix)]
        #[test]
        fn repair4_2281_report_from_run_keeps_code_and_elapsed() {
            use crate::relay_client::{RelayError, RelayOutput, RelayRun};
            let elapsed = Duration::from_millis(12);
            let ok_run = RelayRun {
                result: Ok(RelayOutput {
                    status: ExitStatus::Code(3),
                    stdout: b"out".to_vec(),
                    stderr: Vec::new(),
                }),
                elapsed,
                stdin_eof_error: None,
            };
            assert_eq!(
                report_from_run(ok_run),
                (
                    RelayReport {
                        outcome: Ok(ExitStatus::Code(3)),
                        elapsed
                    },
                    b"out".to_vec()
                )
            );
            let err_run = RelayRun {
                result: Err(RelayError::Closed),
                elapsed,
                stdin_eof_error: None,
            };
            assert_eq!(
                report_from_run(err_run),
                (
                    RelayReport {
                        outcome: Err("closed"),
                        elapsed
                    },
                    Vec::new()
                )
            );
        }

        /// PLUG-1・#4691（契約 16）: 要求の instance はそのまま返し、`null` なら 1 から順に割り当てる。
        #[test]
        fn plug1_4691_instance_kept_or_assigned() {
            let fx = fixture("instance");
            let (mut a, _f) = adapter(&fx);
            assert_eq!(
                a.handle(create("a", &fx.bundle, Some(42))).expect("a"),
                st("a", RuntimeState::Created, 42)
            );
            assert_eq!(
                a.handle(create("b", &fx.bundle, None)).expect("b"),
                st("b", RuntimeState::Created, 1)
            );
            assert_eq!(
                a.handle(create("c", &fx.bundle, None)).expect("c"),
                st("c", RuntimeState::Created, 2)
            );
            assert_eq!(
                a.handle(start("a")).expect("start"),
                st("a", RuntimeState::Running, 42)
            );
            assert_eq!(
                a.handle(stop("b")).expect("stop"),
                st("b", RuntimeState::Created, 1)
            );
        }

        /// TASK-115.3・PLUG-1: 状態遷移・重複・上限・未登録のエラーコード。
        #[test]
        fn task115_3_plug1_state_errors() {
            let fx = fixture("state");
            let (mut a, _f) = adapter(&fx);
            create_ok(&mut a, "a", &fx.bundle);
            assert_eq!(
                err_of(a.handle(create("a", &fx.bundle, None))),
                (
                    PluginErrorCode::AlreadyExists,
                    "container already exists".to_string()
                )
            );
            assert_eq!(err_of(a.handle(stop("zz"))).0, PluginErrorCode::NotFound);
            ok(&mut a, start("a"));
            assert_eq!(
                err_of(a.handle(start("a"))),
                (
                    PluginErrorCode::FailedPrecondition,
                    "container is not in the created state".to_string()
                )
            );
            for i in 1..MAX_CONTAINERS {
                create_ok(&mut a, &format!("n{i}"), &fx.bundle);
            }
            assert_eq!(
                err_of(a.handle(create("over", &fx.bundle, None))),
                (
                    PluginErrorCode::FailedPrecondition,
                    "too many containers".to_string()
                )
            );
        }

        fn kill(
            id: &str,
            signal: u8,
            target: RuntimeKillTarget,
            stop_intent: bool,
        ) -> RuntimeRequest {
            RuntimeRequest::Kill(KillBody {
                id: rid(id),
                signal: RuntimeSignal::new(signal).expect("signal"),
                target,
                stop_intent,
            })
        }

        fn delete(id: &str, force: bool) -> RuntimeRequest {
            RuntimeRequest::Delete(DeleteBody { id: rid(id), force })
        }

        fn state(id: &str) -> RuntimeRequest {
            RuntimeRequest::State(IdBody { id: rid(id) })
        }

        fn guest(args: &[&str]) -> Vec<String> {
            let mut v = vec!["--root".to_string(), GUEST_STATE_ROOT.to_string()];
            v.extend(args.iter().map(|s| (*s).to_string()));
            v
        }

        /// MAC-4・PLUG-1・#2281: stop・kill・state は argv を組んでゲストへ中継し、VM を止めず登録の状態を返す。
        /// stop はどのシグナルも中継し猶予は渡さない。`stop_intent` の kill は stop として中継する。
        #[test]
        fn mac4_plug1_2281_stop_kill_state_relay_argv() {
            let fx = fixture("relay-argv");
            let (mut a, f) = adapter(&fx);
            create_ok(&mut a, "a", &fx.bundle);
            let stop_with = |signal: u8, grace: u64| {
                RuntimeRequest::Stop(StopBody {
                    id: rid("a"),
                    signal: RuntimeSignal::new(signal).expect("signal"),
                    grace_ms: StopGraceMillis::new(grace).expect("grace"),
                })
            };
            assert_eq!(
                a.handle(stop_with(9, 0)).expect("stop"),
                st("a", RuntimeState::Created, 1)
            );
            ok(&mut a, start("a"));
            assert_eq!(
                a.handle(kill("a", 2, RuntimeKillTarget::Init, false))
                    .expect("kill"),
                st("a", RuntimeState::Running, 1)
            );
            assert_eq!(
                a.handle(kill("a", 15, RuntimeKillTarget::Init, true))
                    .expect("kill"),
                st("a", RuntimeState::Running, 1)
            );
            f.0.borrow_mut().relay_stdout =
                br#"{"ociVersion":"1.2.0","id":"a","status":"stopped","pid":0}"#.to_vec();
            assert_eq!(
                a.handle(state("a")).expect("state"),
                st("a", RuntimeState::Stopped, 1)
            );
            let c = f.0.borrow();
            assert_eq!(
                c.relayed[1..],
                [
                    guest(&["stop", "--signal", "9", "--", "a"]),
                    guest(&["--guest-cgroup", "start", "--", "a"]),
                    guest(&["kill", "--", "a", "2"]),
                    guest(&["stop", "--signal", "15", "--", "a"]),
                    guest(&["state", "--", "a"]),
                ]
            );
            assert!(c.stopped.is_empty());
        }

        /// MAC-4・ERR-1・#2281: ゲストの state の出力を読み、知らない状態・読めない出力は `INTERNAL` の固定文言。
        #[test]
        fn mac4_err1_2281_state_parses_guest_status() {
            let fx = fixture("state-parse");
            let (mut a, f) = adapter(&fx);
            create_ok(&mut a, "a", &fx.bundle);
            for (out, want) in [
                (r#"{"status":"creating"}"#, RuntimeState::Creating),
                (r#"{"status":"created","pid":3}"#, RuntimeState::Created),
                (r#"{"status":"running"}"#, RuntimeState::Running),
                (r#"{"status":"stopped"}"#, RuntimeState::Stopped),
            ] {
                f.0.borrow_mut().relay_stdout = out.as_bytes().to_vec();
                assert_eq!(
                    a.handle(state("a")).expect("state"),
                    st("a", want, 1),
                    "{out}"
                );
            }
            for out in [r#"{"status":"paused"}"#, "", "not json", r#"{"id":"a"}"#] {
                f.0.borrow_mut().relay_stdout = out.as_bytes().to_vec();
                assert_eq!(
                    err_of(a.handle(state("a"))),
                    (
                        PluginErrorCode::Internal,
                        MSG_GUEST_STATE_INVALID.to_string()
                    ),
                    "{out:?}"
                );
            }
            assert!(f.0.borrow().stopped.is_empty());
        }

        /// MAC-4・#2281: 全プロセス宛ての kill と猶予つきの stop は中継の前に `UNIMPLEMENTED`。未登録の stop・kill・delete・state は
        /// 中継の前に `NOT_FOUND`。停止未確認の登録は中継の前に `FAILED_PRECONDITION`。
        #[test]
        fn mac4_2281_refusals_before_relay() {
            let fx = fixture("refuse");
            let (mut a, f) = adapter(&fx);
            create_ok(&mut a, "a", &fx.bundle);
            let before = f.0.borrow().relayed.len();
            assert_eq!(
                err_of(a.handle(kill("a", 9, RuntimeKillTarget::AllProcesses, false))),
                (
                    PluginErrorCode::Unimplemented,
                    MSG_KILL_ALL_UNSUPPORTED.to_string()
                )
            );
            for (signal, grace) in [(15, 0), (15, 5_000), (9, 5_000)] {
                let req = RuntimeRequest::Stop(StopBody {
                    id: rid("a"),
                    signal: RuntimeSignal::new(signal).expect("signal"),
                    grace_ms: StopGraceMillis::new(grace).expect("grace"),
                });
                assert_eq!(
                    err_of(a.handle(req)),
                    (
                        PluginErrorCode::Unimplemented,
                        MSG_STOP_UNSUPPORTED.to_string()
                    ),
                    "signal={signal} grace={grace}"
                );
            }
            for req in [
                stop("x"),
                kill("x", 9, RuntimeKillTarget::Init, false),
                delete("x", false),
                delete("x", true),
                state("x"),
            ] {
                assert_eq!(
                    err_of(a.handle(req)),
                    (PluginErrorCode::NotFound, "container not found".to_string())
                );
            }
            f.0.borrow_mut().fail_launch = true;
            err_of(a.handle(create("b", &fx.bundle, None)));
            for req in [
                stop("b"),
                kill("b", 9, RuntimeKillTarget::Init, false),
                delete("b", false),
                delete("b", true),
                state("b"),
            ] {
                assert_eq!(
                    err_of(a.handle(req)),
                    (
                        PluginErrorCode::FailedPrecondition,
                        "previous launch failed and VM shutdown is unconfirmed".to_string()
                    )
                );
            }
            assert_eq!(f.0.borrow().relayed.len(), before);
            assert!(f.0.borrow().stopped.is_empty());
        }

        /// MAC-4・REPAIR-3・#2281: stop・kill・state・delete の中継の失敗は VM を止めず登録を残す（終了コードからは
        /// 未実行と言えない。delete の `NOT_FOUND` は収束の別試験）。後の state は同じ登録へ中継でき、force の
        /// delete は中継せずに VM を止めて登録を外す。
        #[test]
        fn mac4_repair3_2281_relay_failure_keeps_vm_and_entry() {
            let fx = fixture("relay-fail");
            let (mut a, f) = adapter(&fx);
            create_ok(&mut a, "a", &fx.bundle);
            ok(&mut a, start("a"));
            let cases = [
                (Ok(ExitStatus::Code(2)), PluginErrorCode::InvalidArgument),
                (Ok(ExitStatus::Code(3)), PluginErrorCode::NotFound),
                (Ok(ExitStatus::Code(5)), PluginErrorCode::FailedPrecondition),
                (Err("timeout"), PluginErrorCode::Timeout),
                (Err("closed"), PluginErrorCode::Unavailable),
                (Err("rejected-spawn"), PluginErrorCode::Unavailable),
                (Ok(ExitStatus::Signal(9)), PluginErrorCode::Internal),
            ];
            for (reply, code) in cases {
                let mut reqs = vec![
                    stop("a"),
                    kill("a", 9, RuntimeKillTarget::Init, false),
                    state("a"),
                ];
                if code != PluginErrorCode::NotFound {
                    reqs.push(delete("a", false));
                }
                for req in reqs {
                    f.0.borrow_mut().relay_replies.push_back(reply);
                    assert_eq!(err_of(a.handle(req.clone())).0, code, "{reply:?} {req:?}");
                }
            }
            assert!(f.0.borrow().stopped.is_empty());
            f.0.borrow_mut().relay_stdout = br#"{"status":"running"}"#.to_vec();
            assert_eq!(
                a.handle(state("a")).expect("state"),
                st("a", RuntimeState::Running, 1)
            );
            let relayed = f.0.borrow().relayed.len();
            assert_eq!(
                a.handle(delete("a", true)).expect("delete"),
                RuntimeResponse::Deleted(IdBody { id: rid("a") })
            );
            assert_eq!(f.0.borrow().relayed.len(), relayed);
            assert_eq!(f.0.borrow().stopped, vec![1]);
            assert_eq!(err_of(a.handle(state("a"))).0, PluginErrorCode::NotFound);
        }

        /// MAC-4・REPAIR-3・#2281: delete の中継の後に VM を止められなければ登録を残し、force の delete で
        /// 再試行できる。止まっていた VM は already_stopped として登録を外す。
        #[test]
        fn mac4_repair3_2281_delete_stop_failure_keeps_entry() {
            let fx = fixture("delete-stop-fail");
            let (mut a, f) = adapter(&fx);
            create_ok(&mut a, "a", &fx.bundle);
            create_ok(&mut a, "b", &fx.bundle);
            f.0.borrow_mut().error_stop = true;
            assert_eq!(
                err_of(a.handle(delete("a", false))),
                (
                    PluginErrorCode::FailedPrecondition,
                    "vm.invalid_state: cannot stop the virtual machine in state Error".to_string()
                )
            );
            assert_eq!(a.stop_all().remaining, 2);
            f.0.borrow_mut().error_stop = false;
            let relayed = f.0.borrow().relayed.len();
            ok(&mut a, delete("a", true));
            assert_eq!(f.0.borrow().relayed.len(), relayed);
            assert_eq!(f.0.borrow().stopped, vec![1]);
            f.0.borrow_mut().halted_stop = true;
            assert_eq!(
                a.handle(delete("b", false)).expect("delete"),
                RuntimeResponse::Deleted(IdBody { id: rid("b") })
            );
            assert_eq!(
                f.0.borrow().relayed.last().cloned(),
                Some(guest(&["delete", "--", "b"]))
            );
            assert_eq!(a.stop_all().remaining, 0);
        }

        /// MAC-4・REPAIR-3・#2281: delete の中継が期限切れで終わり、ゲストでは消えていた場合、再試行の delete は
        /// ゲストの NOT_FOUND（終了コード 3）を受けて VM を止め、登録を外す。
        #[test]
        fn mac4_repair3_2281_delete_retry_after_guest_removed_converges() {
            let fx = fixture("delete-retry");
            let (mut a, f) = adapter(&fx);
            create_ok(&mut a, "a", &fx.bundle);
            f.0.borrow_mut().relay_replies.push_back(Err("timeout"));
            assert_eq!(
                err_of(a.handle(delete("a", false))).0,
                PluginErrorCode::Timeout
            );
            assert!(f.0.borrow().stopped.is_empty());
            f.0.borrow_mut()
                .relay_replies
                .push_back(Ok(ExitStatus::Code(3)));
            assert_eq!(
                a.handle(delete("a", false)).expect("delete"),
                RuntimeResponse::Deleted(IdBody { id: rid("a") })
            );
            assert_eq!(f.0.borrow().stopped, vec![1]);
            assert_eq!(
                err_of(a.handle(delete("a", false))),
                (PluginErrorCode::NotFound, "container not found".to_string())
            );
            assert_eq!(f.0.borrow().relayed.len(), 3);
        }

        /// TASK-115.5・REPAIR-4: ping は pong を返し、launch / stop を呼ばず、計測イベントも出さず、
        /// VM 実行中・起動失敗登録ありでも応答する。
        #[test]
        fn task115_5_repair4_ping_touches_nothing() {
            let fx = fixture("ping");
            let events: Rc<RefCell<Vec<OpEvent>>> = Rc::default();
            let sink = Rc::clone(&events);
            let (a, f) = adapter(&fx);
            let mut a = a.with_op_sink(move |e| sink.borrow_mut().push(e.clone()));
            create_ok(&mut a, "a", &fx.bundle);
            ok(&mut a, start("a"));
            f.0.borrow_mut().fail_launch = true;
            err_of(a.handle(create("b", &fx.bundle, None)));
            let before = events.borrow().len();
            let (launched, stopped) = {
                let c = f.0.borrow();
                (c.launched.len(), c.stopped.len())
            };
            for _ in 0..3 {
                assert_eq!(
                    a.handle(RuntimeRequest::Ping).expect("ping"),
                    RuntimeResponse::Pong
                );
            }
            assert_eq!(events.borrow().len(), before);
            let c = f.0.borrow();
            assert_eq!((c.launched.len(), c.stopped.len()), (launched, stopped));
        }

        /// MAC-1・SEC-4・#4691: ゲスト側が用意する種類（proc・sysfs・tmpfs・devpts・mqueue・cgroup）と
        /// `mounts` なし・空配列は通す（launch には設定した共有ルートだけが渡る）。
        #[test]
        fn mac1_4691_guest_provided_mounts_pass_without_shares() {
            let fx = fixture("guest-kinds");
            let (mut a, f) = adapter(&fx);
            // 定数に誤った種類が足されたら気づけるよう、決定（4.3「W7 の決定」）の 6 種をリテラルで固定する。
            assert_eq!(
                GUEST_PROVIDED_MOUNT_TYPES,
                ["proc", "sysfs", "tmpfs", "devpts", "mqueue", "cgroup"]
            );
            let all: Vec<String> = GUEST_PROVIDED_MOUNT_TYPES
                .iter()
                .map(|t| {
                    format!(
                        r#"{{"destination":"/x","type":"{t}","source":"{t}","options":["nosuid","nodev"]}}"#
                    )
                })
                .collect();
            let configs = [
                format!(r#"{{{ROOT_RO},"mounts":[{}]}}"#, all.join(",")),
                format!(r#"{{{ROOT_RO},"mounts":[]}}"#),
                format!(r#"{{{ROOT_RO},"ociVersion":"1.2.0"}}"#),
            ];
            for (i, config) in configs.iter().enumerate() {
                let b = bundle_with(&fx.dir, &format!("b{i}"), config);
                let id = format!("c{i}");
                create_ok(&mut a, &id, &b);
                ok(&mut a, start(&id));
            }
            let shares: Vec<usize> = f.0.borrow().launched.iter().map(|l| l.3.len()).collect();
            assert_eq!(shares, vec![1, 1, 1]);
        }

        /// MAC-1・SEC-4・#4691: 知らない種類・種類なしは固定文言の `UNIMPLEMENTED` で断り、登録しない（黙って
        /// 通さない）。bind（種類 `bind` か、種類によらず `bind` / `rbind` の option）で共有ルートの外を指すものは
        /// `INVALID_ARGUMENT`（#2281）。入力値を反射しない。
        #[test]
        fn mac1_sec4_4691_bind_and_unknown_mounts_rejected() {
            let fx = fixture("reject");
            let (mut a, f) = adapter(&fx);
            let bind = (
                PluginErrorCode::InvalidArgument,
                MSG_BIND_SOURCE_REJECTED.to_string(),
            );
            let kind = (
                PluginErrorCode::Unimplemented,
                MSG_MOUNT_TYPE_UNSUPPORTED.to_string(),
            );
            let cases = [
                (
                    r#"[{"destination":"/d","type":"bind","source":"/SECRET"}]"#,
                    &bind,
                ),
                (
                    r#"[{"destination":"/d","type":"tmpfs","options":["ro","rbind"]}]"#,
                    &bind,
                ),
                (
                    r#"[{"destination":"/d","source":"/SECRET","options":["bind"]}]"#,
                    &bind,
                ),
                (r#"[{"destination":"/d","type":"SECRETFS"}]"#, &kind),
                (r#"[{"destination":"/d","source":"/SECRET"}]"#, &kind),
                // 大文字小文字は区別し、cgroup2・空文字・null は知らない種類として断る。
                (r#"[{"destination":"/d","type":"cgroup2"}]"#, &kind),
                (r#"[{"destination":"/d","type":"Bind"}]"#, &kind),
                (r#"[{"destination":"/d","type":"PROC"}]"#, &kind),
                (r#"[{"destination":"/d","type":""}]"#, &kind),
                (r#"[{"destination":"/d","type":null}]"#, &kind),
                (
                    r#"[{"destination":"/p","type":"proc"},{"destination":"/d","type":"bind"},
                       {"destination":"/e","type":"overlay"}]"#,
                    &bind,
                ),
                (
                    r#"[{"destination":"/e","type":"overlay"},{"destination":"/d","type":"bind"}]"#,
                    &bind,
                ),
            ];
            for (i, (mounts, want)) in cases.iter().enumerate() {
                let b = bundle_with(
                    &fx.dir,
                    &format!("b{i}"),
                    &format!(r#"{{{ROOT_RO},"mounts":{mounts}}}"#),
                );
                assert_eq!(&err_of(a.handle(create("c", &b, None))), *want, "{mounts}");
                assert_eq!(err_of(a.handle(start("c"))).0, PluginErrorCode::NotFound);
            }
            assert!(f.0.borrow().launched.is_empty());
        }

        /// MAC-1・SEC-4・REPAIR-5・#4691: `config.json` が無い・symlink・ディレクトリ・上限超え・不正な JSON・
        /// 件数の上限超えは固定文言の `INVALID_ARGUMENT` で断る。上限ちょうどは通す。
        #[test]
        fn mac1_sec4_4691_config_json_rejected() {
            let fx = fixture("config");
            let (mut a, _f) = adapter(&fx);
            let unreadable = (
                PluginErrorCode::InvalidArgument,
                MSG_CONFIG_UNREADABLE.to_string(),
            );
            let invalid_json = (
                PluginErrorCode::InvalidArgument,
                MSG_CONFIG_INVALID.to_string(),
            );
            let try_create = |a: &mut MacosRuntimeAdapter<Fake>, b: &RuntimeBundle| {
                a.handle(create("c", b, None))
            };

            std::fs::create_dir_all(fx.dir.join("missing")).expect("dir");
            assert_eq!(
                err_of(try_create(&mut a, &rel_bundle("missing"))),
                unreadable
            );

            // symlink の作成は Windows で特権が要るため unix だけで確かめる。
            #[cfg(unix)]
            {
                let linked = fx.dir.join("linked");
                std::fs::create_dir_all(&linked).expect("dir");
                let target = fx.dir.join("bundle").join("config.json");
                std::os::unix::fs::symlink(&target, linked.join("config.json")).expect("symlink");
                assert_eq!(
                    err_of(try_create(&mut a, &rel_bundle("linked"))),
                    unreadable
                );
            }

            std::fs::create_dir_all(fx.dir.join("dircfg").join("config.json")).expect("dir");
            assert_eq!(
                err_of(try_create(&mut a, &rel_bundle("dircfg"))),
                unreadable
            );

            let big = bundle_with(&fx.dir, "big", "{}");
            let big_file = std::fs::OpenOptions::new()
                .write(true)
                .open(fx.dir.join("big").join("config.json"))
                .expect("open");
            big_file.set_len(CONFIG_MAX_BYTES + 1).expect("set_len");
            assert_eq!(
                err_of(try_create(&mut a, &big)),
                (
                    PluginErrorCode::InvalidArgument,
                    MSG_CONFIG_TOO_LARGE.to_string()
                )
            );

            let item = r#"{"destination":"/p","type":"proc"}"#;
            let mounts = |n: usize| format!(r#"{{"mounts":[{}]}}"#, vec![item; n].join(","));
            let opts = |n: usize| {
                format!(
                    r#"{{"mounts":[{{"type":"tmpfs","options":[{}]}}]}}"#,
                    vec![r#""ro""#; n].join(",")
                )
            };
            for (name, config) in [
                ("bad-json", "{SECRET".to_string()),
                ("not-array", r#"{"mounts":{"type":"proc"}}"#.to_string()),
                ("type-not-string", r#"{"mounts":[{"type":1}]}"#.to_string()),
                ("too-many-mounts", mounts(CONFIG_MAX_MOUNTS + 1)),
                ("too-many-options", opts(CONFIG_MAX_MOUNT_OPTIONS + 1)),
            ] {
                let b = bundle_with(&fx.dir, name, &config);
                assert_eq!(err_of(try_create(&mut a, &b)), invalid_json, "{name}");
            }
            for (i, config) in [mounts(CONFIG_MAX_MOUNTS), opts(CONFIG_MAX_MOUNT_OPTIONS)]
                .iter()
                .enumerate()
            {
                let config = config.replacen('{', &format!("{{{ROOT_RO},"), 1);
                let b = bundle_with(&fx.dir, &format!("at-limit-{i}"), &config);
                create_ok(&mut a, &format!("ok{i}"), &b);
            }
        }

        /// TASK-115.3・REPAIR-3: create の launch 失敗後は start・stop による登録解除・同 ID の再 create を
        /// 拒否する（VM 重複防止）。
        #[test]
        fn task115_3_repair3_launch_failure_blocks_restart() {
            let fx = fixture("launchfail");
            let (mut a, f) = adapter(&fx);
            f.0.borrow_mut().fail_launch = true;
            let (c, m) = err_of(a.handle(create("a", &fx.bundle, None)));
            assert_eq!(c, PluginErrorCode::Internal);
            assert!(m.starts_with("vm.start_failed: "), "{m}");
            f.0.borrow_mut().fail_launch = false;
            assert_eq!(
                err_of(a.handle(start("a"))),
                (
                    PluginErrorCode::FailedPrecondition,
                    "container is not in the created state".to_string()
                )
            );
            assert!(f.0.borrow().launched.is_empty());
            assert_eq!(
                err_of(a.handle(stop("a"))),
                (
                    PluginErrorCode::FailedPrecondition,
                    "previous launch failed and VM shutdown is unconfirmed".to_string()
                )
            );
            assert_eq!(
                err_of(a.handle(create("a", &fx.bundle, None))).0,
                PluginErrorCode::AlreadyExists
            );
            assert!(f.0.borrow().stopped.is_empty());
            assert_eq!(
                a.stop_all(),
                StopAllSummary {
                    stopped: 0,
                    remaining: 1,
                    graceful: 0,
                    forced: 0,
                    already_stopped: 0,
                }
            );
            // 登録は残るため再度数える。
            assert_eq!(a.stop_all().remaining, 1);
        }

        /// TASK-115.3・REPAIR-4: 操作ごとに成功・失敗の累計とレイテンシを入力値抜きで出力する。
        #[test]
        fn task115_3_repair4_op_events_count_without_inputs() {
            let fx = fixture("opevents");
            let events: Rc<RefCell<Vec<OpEvent>>> = Rc::default();
            let sink = Rc::clone(&events);
            let (a, _f) = adapter(&fx);
            let mut a = a.with_op_sink(move |e| sink.borrow_mut().push(e.clone()));
            create_ok(&mut a, "SECRETID", &fx.bundle);
            ok(&mut a, start("SECRETID"));
            err_of(a.handle(start("SECRETID")));
            ok(&mut a, delete("SECRETID", false));
            let unknown = bundle_with(
                &fx.dir,
                "unknown",
                &format!(r#"{{{ROOT_RO},"mounts":[{{"type":"SECRETFS"}}]}}"#),
            );
            err_of(a.handle(create("SECRETID", &unknown, None)));
            let ev = events.borrow();
            let ops: Vec<_> = ev.iter().map(|e| (e.op, e.error_code)).collect();
            assert_eq!(
                ops,
                vec![
                    ("create", None),
                    ("start", None),
                    ("start", Some("FAILED_PRECONDITION")),
                    ("delete", None),
                    ("create", Some("UNIMPLEMENTED")),
                ]
            );
            assert_eq!((ev[2].ok_total, ev[2].err_total), (1, 1));
            let line = ev[2].to_json_line();
            assert!(
                line.starts_with("{\"event\":\"plugin.op\",\"op\":\"start\",\"result\":\"err\"")
            );
            assert!(line.contains("\"code\":\"FAILED_PRECONDITION\""), "{line}");
            assert!(!line.contains("SECRETID"));
        }

        /// REPAIR-4・MAC-4（#4769）: 停止経路の語彙は固定の綴り。
        #[test]
        fn repair4_mac4_4769_stop_route_vocabulary() {
            assert_eq!(
                [
                    StopRoute::AlreadyStopped,
                    StopRoute::Graceful,
                    StopRoute::Forced
                ]
                .map(StopRoute::as_str),
                ["already_stopped", "graceful", "forced"]
            );
        }

        /// REPAIR-4・MAC-4・PLUG-1（#4769・#2281）: delete の `plugin.op` 行は VM の止まり方を中継の項目の前に足し、
        /// 失敗では足さない。stop の行は経路を持たない（VM を止めない）。
        #[test]
        fn repair4_mac4_plug1_2281_delete_op_event_line_carries_route() {
            let fx = fixture("stoproute");
            let events: Rc<RefCell<Vec<OpEvent>>> = Rc::default();
            let sink = Rc::clone(&events);
            let (a, f) = adapter(&fx);
            let mut a = a.with_op_sink(move |e| sink.borrow_mut().push(e.clone()));
            for id in ["f", "h", "c", "e"] {
                create_ok(&mut a, id, &fx.bundle);
            }
            ok(&mut a, start("f"));
            ok(&mut a, stop("f"));
            ok(&mut a, delete("f", false));
            f.0.borrow_mut().halted_stop = true;
            ok(&mut a, delete("h", false));
            f.0.borrow_mut().halted_stop = false;
            ok(&mut a, delete("c", true));
            f.0.borrow_mut().fail_stop = true;
            err_of(a.handle(delete("e", true)));
            let lines: Vec<_> = events
                .borrow()
                .iter()
                .filter(|e| e.op == "stop" || e.op == "delete")
                .map(|e| {
                    OpEvent {
                        latency_us: 0,
                        relay: e.relay.map(|r| RelayReport {
                            elapsed: Duration::ZERO,
                            ..r
                        }),
                        ..e.clone()
                    }
                    .to_json_line()
                })
                .collect();
            let head = "{\"event\":\"plugin.op\",\"op\":";
            let relay = ",\"relay\":\"exit\",\"relay_exit\":0,\"relay_us\":0";
            assert_eq!(
                lines,
                [
                    format!(
                        "{head}\"stop\",\"result\":\"ok\",\"latency_us\":0,\"ok_total\":1,\"err_total\":0{relay}}}"
                    ),
                    format!(
                        "{head}\"delete\",\"result\":\"ok\",\"latency_us\":0,\"ok_total\":1,\"err_total\":0,\"stop_route\":\"forced\"{relay}}}"
                    ),
                    format!(
                        "{head}\"delete\",\"result\":\"ok\",\"latency_us\":0,\"ok_total\":2,\"err_total\":0,\"stop_route\":\"already_stopped\"{relay}}}"
                    ),
                    format!(
                        "{head}\"delete\",\"result\":\"ok\",\"latency_us\":0,\"ok_total\":3,\"err_total\":0,\"stop_route\":\"forced\"}}"
                    ),
                    format!(
                        "{head}\"delete\",\"result\":\"err\",\"code\":\"UNIMPLEMENTED\",\"latency_us\":0,\"ok_total\":3,\"err_total\":1}}"
                    ),
                ]
            );
        }

        /// REPAIR-4・MAC-4（#4769）: `plugin.cleanup` 行は既存の `stopped`・`remaining` の後に経路ごとの
        /// 件数を足し、既に止まっていた VM は `already_stopped` に数える。
        #[test]
        fn repair4_mac4_4769_stop_all_cleanup_line_counts_routes() {
            let fx = fixture("cleanup");
            let (mut a, f) = adapter(&fx);
            create_ok(&mut a, "a", &fx.bundle);
            ok(&mut a, start("a"));
            f.0.borrow_mut().halted_stop = true;
            let s = a.stop_all();
            assert_eq!(
                s.to_json_line(),
                "{\"event\":\"plugin.cleanup\",\"stopped\":1,\"remaining\":0,\"graceful\":0,\"forced\":0,\"already_stopped\":1}"
            );
            assert_eq!(
                StopAllSummary {
                    stopped: 3,
                    remaining: 2,
                    graceful: 1,
                    forced: 1,
                    already_stopped: 1,
                }
                .to_json_line(),
                "{\"event\":\"plugin.cleanup\",\"stopped\":3,\"remaining\":2,\"graceful\":1,\"forced\":1,\"already_stopped\":1}"
            );
        }

        /// TASK-115.3・REPAIR-5: VM 数は終了予算内に全件停止できる数に制限され、create が超える分を断る。
        /// 起動失敗後の停止未確認 VM（LaunchFailed）も上限に算入する。
        #[test]
        fn task115_3_repair5_running_cap_fits_shutdown_budget() {
            let fx = fixture("cap");
            let too_many = (
                PluginErrorCode::FailedPrecondition,
                "too many running VMs".to_string(),
            );
            let (mut a, f) = adapter(&fx);
            f.0.borrow_mut().stop_timeout = Duration::from_secs(2);
            create_ok(&mut a, "a", &fx.bundle);
            assert_eq!(err_of(a.handle(create("b", &fx.bundle, None))), too_many);
            assert_eq!(f.0.borrow().launched.len(), 1);
            assert_eq!(
                a.stop_all(),
                StopAllSummary {
                    stopped: 1,
                    remaining: 0,
                    graceful: 0,
                    forced: 1,
                    already_stopped: 0,
                }
            );
            f.0.borrow_mut().fail_launch = true;
            err_of(a.handle(create("b", &fx.bundle, None)));
            f.0.borrow_mut().fail_launch = false;
            assert_eq!(err_of(a.handle(create("c", &fx.bundle, None))), too_many);
        }

        /// TASK-115.3・REPAIR-3: VM 生成前に確定した create の失敗は登録を残さず、同じ ID で作り直せる。
        /// start 前の VM も delete で止めて登録を外せる。
        #[test]
        fn task115_3_repair3_pre_vm_failure_keeps_created() {
            let fx = fixture("prevm");
            let (mut a, f) = adapter(&fx);
            f.0.borrow_mut().unsupported_launch = true;
            assert_eq!(
                err_of(a.handle(create("a", &fx.bundle, None))),
                (
                    PluginErrorCode::Unimplemented,
                    MSG_UNSUPPORTED_HOST.to_string()
                )
            );
            f.0.borrow_mut().unsupported_launch = false;
            assert_eq!(err_of(a.handle(start("a"))).0, PluginErrorCode::NotFound);
            create_ok(&mut a, "a", &fx.bundle);
            assert_eq!(
                a.handle(delete("a", false)).expect("delete created"),
                RuntimeResponse::Deleted(IdBody { id: rid("a") })
            );
            assert_eq!(f.0.borrow().stopped, vec![1]);
            create_ok(&mut a, "a", &fx.bundle);
        }

        /// TASK-115.3・REPAIR-5: create の検証が戻らなくても要求処理は期限で `TIMEOUT` を返して登録せず、
        /// 戻らない検証が上限まで溜まったら新しい検証を開始せず `UNAVAILABLE` で拒否する。検証が戻れば
        /// 再び通る。
        #[test]
        fn task115_3_repair5_blocked_create_validation_times_out() {
            let fx = fixture("blocked-validation");
            let (mut a, _f) = adapter(&fx);
            assert_eq!(a.create_validation_timeout, Duration::from_secs(3));
            a.create_validation_timeout = Duration::from_millis(20);
            let mut releases = Vec::new();
            for _ in 0..isolate::MAX_WORKERS {
                let (release, gate) = std::sync::mpsc::channel::<()>();
                releases.push(release);
                a.validation_gate = Some(gate);
                assert_eq!(
                    err_of(a.handle(create("a", &fx.bundle, None))),
                    (PluginErrorCode::Timeout, MSG_VALIDATION_TIMEOUT.to_string())
                );
            }
            assert_eq!(a.workers.live(), isolate::MAX_WORKERS);
            assert_eq!(
                err_of(a.handle(create("a", &fx.bundle, None))),
                (PluginErrorCode::Unavailable, MSG_WORKERS_BUSY.to_string())
            );
            assert_eq!(err_of(a.handle(start("a"))).0, PluginErrorCode::NotFound);
            drop(releases);
            for _ in 0..500 {
                if a.workers.live() == 0 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(a.workers.live(), 0);
            a.create_validation_timeout = CREATE_VALIDATION_TIMEOUT;
            create_ok(&mut a, "a", &fx.bundle);
        }

        /// TASK-115.3・MAC-1・#4691: 固定の kernel が無い create は `config.path_not_found` で断り、
        /// パスを message に含めない。
        #[test]
        fn task115_3_mac1_missing_guest_kernel_does_not_leak_path() {
            let fx = fixture("no-kernel");
            let (mut a, _f) = adapter_with(&fx, fx.dir.join("SECRETPATH-Image"));
            assert_eq!(
                err_of(a.handle(create("a", &fx.bundle, None))),
                (
                    PluginErrorCode::InvalidArgument,
                    "config.path_not_found: VM configuration was rejected".to_string()
                )
            );
        }

        /// TASK-115.3・REPAIR-3: delete の VM の停止の失敗は登録を残す。停止済み VM の InvalidState は停止成功
        /// として登録を外す。
        #[test]
        fn task115_3_mac1_stop_failure_and_already_halted() {
            let fx = fixture("retry");
            let (mut a, f) = adapter(&fx);
            for id in ["a", "b"] {
                create_ok(&mut a, id, &fx.bundle);
                ok(&mut a, start(id));
            }
            f.0.borrow_mut().fail_stop = true;
            assert_eq!(
                err_of(a.handle(delete("a", false))),
                (
                    PluginErrorCode::Unimplemented,
                    MSG_UNSUPPORTED_HOST.to_string()
                )
            );
            f.0.borrow_mut().fail_stop = false;
            ok(&mut a, delete("a", true));
            f.0.borrow_mut().halted_stop = true;
            assert_eq!(
                a.handle(delete("b", false)).expect("delete"),
                RuntimeResponse::Deleted(IdBody { id: rid("b") })
            );
            assert_eq!(
                a.stop_all(),
                StopAllSummary {
                    stopped: 0,
                    remaining: 0,
                    graceful: 0,
                    forced: 0,
                    already_stopped: 0,
                }
            );
        }

        /// TASK-115.3・REPAIR-3: `Error` 状態で停止要求が拒否された VM は停止未確認として登録を残し、
        /// `delete` は失敗、`stop_all` は `remaining` に数える。`Stopped` を確認できた再試行で登録が外れる。
        #[test]
        fn task115_3_repair3_error_state_stop_is_not_confirmed() {
            let fx = fixture("error-state");
            let (mut a, f) = adapter(&fx);
            create_ok(&mut a, "a", &fx.bundle);
            ok(&mut a, start("a"));
            f.0.borrow_mut().error_stop = true;
            assert_eq!(
                err_of(a.handle(delete("a", true))),
                (
                    PluginErrorCode::FailedPrecondition,
                    "vm.invalid_state: cannot stop the virtual machine in state Error".to_string()
                )
            );
            assert_eq!(a.stop_all().remaining, 1);
            f.0.borrow_mut().error_stop = false;
            f.0.borrow_mut().halted_stop = true;
            assert_eq!(
                a.handle(delete("a", true)).expect("delete"),
                RuntimeResponse::Deleted(IdBody { id: rid("a") })
            );
            assert_eq!(a.stop_all().remaining, 0);
        }

        /// MAC-4・REPAIR-5（#5242）: `Stopping` で強制停止を断られた後の待ちは、照会の失敗 1 回で抜けず
        /// 予約の範囲で照会を続け、後から `Stopped` を確かめた要求済みの VM を graceful に数える。
        #[test]
        fn mac4_repair5_5242_stopping_wait_continues_after_query_failed() {
            let fx = fixture("stopping-query-failed");
            let (mut a, f) = adapter(&fx);
            create_ok(&mut a, "a", &fx.bundle);
            ok(&mut a, start("a"));
            {
                let mut c = f.0.borrow_mut();
                c.stop_timeout = Duration::from_secs(1);
                c.request = Some(StopRequest::Requested);
                c.stopping_stop = true;
                // 協調停止の待ちで 1 回、Stopping の後の待ちで 1 回照会に失敗してから止まる。
                c.polls = [
                    StopPoll::QueryFailed,
                    StopPoll::QueryFailed,
                    StopPoll::Stopped,
                ]
                .into();
            }
            assert_eq!(
                a.stop_all(),
                StopAllSummary {
                    stopped: 1,
                    remaining: 0,
                    graceful: 1,
                    forced: 0,
                    already_stopped: 0,
                }
            );
            assert!(f.0.borrow().polls.is_empty());
        }

        /// TASK-115.3・PLUG-1・REPAIR-5・MAC-4: stop_all は VM を持つ登録を破壊的な停止で数え、失敗分は残す。
        /// 予算が 1 回の停止待ちに満たなければ試さず remaining に数え、表現範囲を超える予算でも panic しない。
        #[test]
        fn task115_3_plug1_stop_all_counts_and_budget() {
            let fx = fixture("stopall");
            let (mut a, f) = adapter(&fx);
            f.0.borrow_mut().stop_timeout = Duration::from_secs(1);
            for id in ["a", "b", "c"] {
                create_ok(&mut a, id, &fx.bundle);
            }
            ok(&mut a, start("a"));
            ok(&mut a, start("b"));
            f.0.borrow_mut().fail_stop = true;
            assert_eq!(
                a.stop_all(),
                StopAllSummary {
                    stopped: 0,
                    remaining: 3,
                    graceful: 0,
                    forced: 0,
                    already_stopped: 0,
                }
            );
            f.0.borrow_mut().fail_stop = false;
            assert_eq!(
                a.stop_all_within(Duration::from_millis(500)),
                StopAllSummary {
                    stopped: 0,
                    remaining: 3,
                    graceful: 0,
                    forced: 0,
                    already_stopped: 0,
                }
            );
            assert_eq!(
                a.stop_all_within(Duration::MAX),
                StopAllSummary {
                    stopped: 3,
                    remaining: 0,
                    graceful: 0,
                    forced: 3,
                    already_stopped: 0,
                }
            );
            assert_eq!(f.0.borrow().stopped, vec![1, 2, 3]);
            assert_eq!(PLUGIN_STOP_GRACE, Duration::from_secs(5));
            assert!(
                LAUNCH_STATE_QUERY_TIMEOUT * 2 + PLUGIN_STOP_GRACE + LAUNCH_STOP_TIMEOUT
                    < Duration::from_secs(10)
            );
        }

        /// MAC-4・REPAIR-5（#4770）: `max_running` は `SHUTDOWN_BUDGET` を 1 台の最悪の所要（要求の発行 +
        /// 強制停止）で割った数から 1 台を引いた数。実機の値（1 秒 + 2 秒）では 1 で、その 1 台の所要は予算に収まる。
        #[test]
        fn mac4_repair5_4770_max_running_counts_request_and_forced_stop() {
            let real = MacosRuntimeAdapter::new(PlatformBackend::default());
            assert_eq!(real.backend.request_timeout(), Duration::from_secs(1));
            assert_eq!(real.backend.stop_timeout(), Duration::from_secs(2));
            assert_eq!(real.max_running(), 1);
            assert!(LAUNCH_STATE_QUERY_TIMEOUT + LAUNCH_STOP_TIMEOUT <= SHUTDOWN_BUDGET);
            let fx = fixture("max-running");
            let (a, f) = adapter(&fx);
            let cases = [
                (100, 100, 19), // 4000 / 200 - 1
                (0, 1_000, 3),  // 4000 / 1000 - 1
                (1_000, 1_000, 1),
                (0, 5_000, 1), // 0 台にはしない
            ];
            for (request, stop, want) in cases {
                f.0.borrow_mut().request_timeout = Duration::from_millis(request);
                f.0.borrow_mut().stop_timeout = Duration::from_millis(stop);
                assert_eq!(a.max_running(), want, "request={request} stop={stop}");
            }
            f.0.borrow_mut().request_timeout = Duration::ZERO;
            f.0.borrow_mut().stop_timeout = Duration::ZERO;
            assert_eq!(a.max_running(), usize::MAX);
        }

        /// TASK-115.3・REPAIR-3: 非 macOS の実バックエンドは UNIMPLEMENTED で成功を装わない。
        #[cfg(not(target_os = "macos"))]
        #[test]
        fn task115_3_repair3_platform_backend_is_unsupported_off_macos() {
            let fx = fixture("unsupported");
            let console = fx.dir.join("console");
            std::fs::create_dir_all(&console).expect("console dir");
            let mut a = MacosRuntimeAdapter::new(PlatformBackend::default())
                .with_guest_boot(&fx.kernel, &fx.initrd)
                .with_shares(shares_of(&fx.dir))
                .with_console_log_dir(console);
            a.bundle_root = Some(fx.dir.to_path_buf());
            assert_eq!(
                err_of(a.handle(create("a", &fx.bundle, None))),
                (
                    PluginErrorCode::Unimplemented,
                    MSG_UNSUPPORTED_HOST.to_string()
                )
            );
            assert_eq!(err_of(a.handle(start("a"))).0, PluginErrorCode::NotFound);
        }
    }

    /// TASK-115.3・REPAIR-3: VM が作られ得た失敗と生成前に確定する失敗の判別。
    #[test]
    fn task115_3_repair3_vm_may_exist_classification() {
        let vm = |e| BackendError::Platform(PlatformError::Vm(e));
        assert!(!BackendError::UnsupportedHost.vm_may_exist());
        assert!(!vm(VmError::VirtualizationUnsupported).vm_may_exist());
        assert!(
            !vm(VmError::InvalidConfiguration {
                domain: "d".into(),
                code: 1
            })
            .vm_may_exist()
        );
        assert!(
            vm(VmError::StartFailed {
                domain: "d".into(),
                code: 1
            })
            .vm_may_exist()
        );
        assert!(
            vm(VmError::Timeout {
                op: VmOp::Start,
                after: Duration::from_secs(1)
            })
            .vm_may_exist()
        );
        assert!(
            BackendError::Platform(PlatformError::GuestMount(
                GuestMountError::ReportChannelClosed
            ))
            .vm_may_exist()
        );
    }

    /// TASK-115.3・MAC-1: guest mount のエラーは要求由来の共有タグを message に含めない。
    #[test]
    fn task115_3_mac1_guest_mount_message_has_no_tag() {
        let gm = |e| PlatformError::GuestMount(e);
        for e in [
            GuestMountError::Timeout {
                after: Duration::from_secs(60),
                pending: vec!["SECRETTAG".into()],
            },
            GuestMountError::Failed {
                tag: "SECRETTAG".into(),
                errno: 5,
            },
            GuestMountError::InvalidReport {
                reason: "SECRETTAG".into(),
            },
        ] {
            let (_, m) = pe(gm(e));
            assert!(!m.contains("SECRETTAG"), "{m}");
        }
        assert_eq!(
            pe(gm(GuestMountError::Timeout {
                after: Duration::from_secs(60),
                pending: vec!["t".into()]
            })),
            (
                PluginErrorCode::Timeout,
                "guest_mount.timeout: guest did not report mount results in time".to_string()
            )
        );
    }

    /// TASK-115.3・REPAIR-5・REPAIR-3: 起動全体の期限超過は `TIMEOUT` で VM が作られ得る失敗（停止未確認）、
    /// 起動を開始しなかった失敗は `UNAVAILABLE` で VM なしとして扱う。
    #[test]
    fn task115_3_repair5_launch_isolation_errors_map() {
        let timed_out = BackendError::LaunchTimedOut {
            after: LAUNCH_TOTAL_TIMEOUT,
        };
        assert!(timed_out.vm_may_exist());
        let p = backend_to_plugin(&timed_out);
        assert_eq!(
            (p.code(), p.message()),
            (PluginErrorCode::Timeout, "VM launch did not finish in time")
        );
        for (busy, msg) in [
            (
                true,
                "too many operations are blocked on the host file system",
            ),
            (false, "isolated operation failed"),
        ] {
            let e = BackendError::LaunchNotStarted { busy };
            assert!(!e.vm_may_exist());
            let p = backend_to_plugin(&e);
            assert_eq!((p.code(), p.message()), (PluginErrorCode::Unavailable, msg));
        }
    }

    /// TASK-115.3・REPAIR-5: 起動の取り消しは `TIMEOUT` へ写し、VM が残らない失敗として扱う。
    #[test]
    fn task115_3_repair5_cancelled_launch_maps_to_timeout() {
        for before in ["create", "start"] {
            let e = PlatformError::Vm(VmError::Cancelled { before });
            let p = to_plugin_error(&e);
            assert_eq!(
                (p.code(), p.message().to_string()),
                (
                    PluginErrorCode::Timeout,
                    format!("vm.cancelled: virtual machine launch was cancelled before {before}")
                )
            );
            assert!(!BackendError::Platform(e).vm_may_exist());
        }
    }

    /// TASK-115.3・REPAIR-5: 走査期限の超過は `TIMEOUT` へ写し、VM を作らない失敗として扱う。
    #[test]
    fn task115_3_repair5_scan_timeout_maps_to_timeout() {
        let e = PlatformError::Config(ConfigError::SharedDirScanTimeout {
            after: Duration::from_secs(2),
        });
        let p = to_plugin_error(&e);
        assert_eq!(
            (p.code(), p.message()),
            (
                PluginErrorCode::Timeout,
                "config.shared_dir_scan_timeout: VM configuration was rejected"
            )
        );
        assert!(!BackendError::Platform(e).vm_may_exist());
    }

    /// TASK-115.3・REPAIR-5: 起動・終了の待機は core の RPC 期限 10 秒・終了猶予 5 秒に収まる。
    #[test]
    fn task115_3_repair5_timeouts_fit_core_deadlines() {
        let launch = LAUNCH_START_TIMEOUT + LAUNCH_GUEST_MOUNT_TIMEOUT + SHARE_SCAN_TIMEOUT;
        // 走査 1 秒＋start 3 秒＋ゲスト mount 3 秒。RPC 期限 10 秒に 3 秒の余裕を残す。
        assert_eq!(SHARE_SCAN_TIMEOUT, Duration::from_secs(1));
        assert_eq!(LAUNCH_START_TIMEOUT, Duration::from_secs(3));
        assert_eq!(LAUNCH_GUEST_MOUNT_TIMEOUT, Duration::from_secs(3));
        assert_eq!(launch, Duration::from_secs(7));
        assert_eq!(Duration::from_secs(10) - launch, Duration::from_secs(3));
        // 起動全体の待ち上限は段階の合計と同じで、段階の期限で打ち切れないブロックもこの時間で打ち切る。
        assert_eq!(LAUNCH_TOTAL_TIMEOUT, launch);
        assert_eq!(CREATE_VALIDATION_TIMEOUT, Duration::from_secs(3));
        assert!(SHARE_SCAN_TIMEOUT < CREATE_VALIDATION_TIMEOUT);
        assert_eq!(SHUTDOWN_BUDGET, Duration::from_secs(4));
        assert!(SHUTDOWN_BUDGET < Duration::from_secs(5));
        assert!(LAUNCH_STOP_TIMEOUT <= SHUTDOWN_BUDGET);
    }

    fn pe(e: PlatformError) -> (PluginErrorCode, String) {
        let p = to_plugin_error(&e);
        (p.code(), p.message().to_string())
    }

    /// TASK-115.3・ERR-1: エラー対応表の各行を具体値で照合する。
    #[test]
    fn task115_3_err1_mapping_table() {
        use PluginErrorCode as C;
        let p = || PathBuf::from("/x");
        let cfg = |e| PlatformError::Config(e);
        assert_eq!(pe(cfg(ConfigError::InvalidCpuCount)).0, C::InvalidArgument);
        // MAC-4・#2280: 共有ルート外・symlink 経由の bind ソースは INVALID_ARGUMENT。
        for e in [
            ConfigError::BindSourceOutsideSharedRoots { path: p() },
            ConfigError::BindSourceSymlink { path: p() },
            ConfigError::BindSourceNotNormalized { path: p() },
        ] {
            assert_eq!(pe(cfg(e)).0, C::InvalidArgument);
        }
        assert_eq!(
            pe(cfg(ConfigError::PathIo {
                field: fandhe_container_platform_macos::config::ConfigField::Kernel,
                kind: std::io::ErrorKind::Other
            }))
            .0,
            C::Internal
        );
        assert_eq!(
            pe(cfg(ConfigError::ConsoleLogParentWorldWritable {
                path: p()
            })),
            (
                C::PermissionDenied,
                "config.console_log_parent_world_writable: VM configuration was rejected"
                    .to_string()
            )
        );
        assert_eq!(
            pe(cfg(ConfigError::ConsoleLogInUse { path: p() })).0,
            C::FailedPrecondition
        );
        let k = std::io::ErrorKind::PermissionDenied;
        assert_eq!(
            pe(cfg(ConfigError::ConsoleLogRotation { kind: k })),
            (
                C::Internal,
                "config.console_log_rotation: VM configuration was rejected".to_string()
            )
        );
        assert_eq!(
            pe(cfg(ConfigError::ConsoleLogRemove { kind: k })).0,
            C::Internal
        );
        assert_eq!(
            pe(cfg(ConfigError::ConsoleLogNameTooLong {
                len: 256,
                max: 255
            }))
            .0,
            C::InvalidArgument
        );
        let vm = |e| PlatformError::Vm(e);
        let d = || "dom".to_string();
        assert_eq!(
            pe(vm(VmError::VirtualizationUnsupported)).0,
            C::FailedPrecondition
        );
        assert_eq!(
            pe(vm(VmError::InvalidConfiguration {
                domain: d(),
                code: 1
            }))
            .0,
            C::FailedPrecondition
        );
        assert_eq!(
            pe(vm(VmError::InvalidState {
                op: VmOp::Start,
                state: VmState::Running
            }))
            .0,
            C::FailedPrecondition
        );
        assert_eq!(
            pe(vm(VmError::InvalidTimeout {
                field: "start",
                requested: Duration::ZERO,
                min: Duration::from_millis(100),
                max: Duration::from_secs(600)
            }))
            .0,
            C::InvalidArgument
        );
        assert_eq!(
            pe(vm(VmError::StopFailed {
                domain: d(),
                code: 2
            })),
            (
                C::Internal,
                "vm.stop_failed: virtual machine failed to stop (dom, code 2)".to_string()
            )
        );
        assert_eq!(
            pe(vm(VmError::Timeout {
                op: VmOp::Start,
                after: Duration::from_secs(30)
            })),
            (
                C::Timeout,
                "vm.timeout: start did not complete within 30s".to_string()
            )
        );
        assert_eq!(
            pe(vm(VmError::CallbackLost { op: VmOp::Stop })).0,
            C::Unavailable
        );
        let gm = |e| PlatformError::GuestMount(e);
        assert_eq!(
            pe(gm(GuestMountError::Timeout {
                after: Duration::from_secs(60),
                pending: vec![]
            }))
            .0,
            C::Timeout
        );
        assert_eq!(
            pe(gm(GuestMountError::VmStopped {
                state: VmState::Stopped
            }))
            .0,
            C::Unavailable
        );
        assert_eq!(
            pe(gm(GuestMountError::ReportChannelClosed)).0,
            C::Unavailable
        );
        assert_eq!(
            pe(gm(GuestMountError::Failed {
                tag: "t".into(),
                errno: 5
            }))
            .0,
            C::Internal
        );
        assert_eq!(
            pe(gm(GuestMountError::InvalidReport { reason: "r".into() })).0,
            C::Internal
        );
    }

    /// REPAIR-1・ERR-1: `IoErrorCode::ALL` の各要素が表の期待どおりの `PluginErrorCode` へ写る
    /// （期待表の件数が `ALL` と一致し、`Internal` も表から引かれる）。
    #[test]
    fn err1_virtiofs_io_table_covers_io_error_code_all() {
        use PluginErrorCode as C;
        let expected = [
            (IoErrorCode::InvalidArgument, C::InvalidArgument),
            (IoErrorCode::Timeout, C::Timeout),
            (IoErrorCode::Unavailable, C::Unavailable),
            (IoErrorCode::Unimplemented, C::Unimplemented),
            (IoErrorCode::Internal, C::Internal),
            (IoErrorCode::DataLoss, C::DataLoss),
            (IoErrorCode::ResourceExhausted, C::FailedPrecondition),
            (IoErrorCode::AlreadyExists, C::AlreadyExists),
        ];
        assert_eq!(expected.len(), IoErrorCode::ALL.len());
        assert_eq!(VIRTIOFS_IO_TO_PLUGIN.len(), IoErrorCode::ALL.len());
        for (i, (io_code, plugin_code)) in expected.into_iter().enumerate() {
            assert_eq!(IoErrorCode::ALL[i], io_code);
            let e = PlatformError::VirtiofsIo(VirtiofsIoError::Protocol {
                op: VirtiofsIoOp::Write,
                source: IoError::new(io_code, "x"),
            });
            assert_eq!(pe(e).0, plugin_code, "{io_code:?}");
        }
    }

    /// TASK-115.3・ERR-1・IO-2: virtiofs I/O エラーの対応（データ喪失の可能性を区別する）。
    #[test]
    fn task115_3_err1_virtiofs_io_mapping() {
        use PluginErrorCode as C;
        let io = |c| IoError::new(c, "x");
        let proto = |c| {
            PlatformError::VirtiofsIo(VirtiofsIoError::Protocol {
                op: VirtiofsIoOp::Write,
                source: io(c),
            })
        };
        assert_eq!(pe(proto(IoErrorCode::Timeout)).0, C::Timeout);
        assert_eq!(pe(proto(IoErrorCode::Unavailable)).0, C::Unavailable);
        assert_eq!(pe(proto(IoErrorCode::DataLoss)).0, C::DataLoss);
        assert_eq!(pe(proto(IoErrorCode::AlreadyExists)).0, C::AlreadyExists);
        assert_eq!(
            pe(proto(IoErrorCode::ResourceExhausted)),
            (
                C::FailedPrecondition,
                "virtiofs_io.resource_exhausted: virtiofs I/O operation failed".to_string()
            )
        );
        // 相手由来の本文（IoError の message）を応答へ載せない。
        let peer = PlatformError::VirtiofsIo(VirtiofsIoError::Protocol {
            op: VirtiofsIoOp::Write,
            source: IoError::new(IoErrorCode::Timeout, "PEERTEXT"),
        });
        assert_eq!(
            pe(peer),
            (
                C::Timeout,
                "virtiofs_io.timeout: virtiofs I/O operation failed".to_string()
            )
        );
        let lost = |n| {
            PlatformError::VirtiofsIo(VirtiofsIoError::ConnectionLost {
                op: VirtiofsIoOp::Write,
                unflushed_writes: n,
                reconnected: false,
                source: io(IoErrorCode::Unavailable),
            })
        };
        assert_eq!(pe(lost(3)).0, C::DataLoss);
        assert_eq!(pe(lost(0)).0, C::Unavailable);
        let failed = PlatformError::VirtiofsIo(VirtiofsIoError::ReconnectFailed {
            attempts: 3,
            unflushed_writes: 1,
            source: io(IoErrorCode::Unavailable),
        });
        assert_eq!(pe(failed).0, C::DataLoss);
        assert_eq!(
            pe(PlatformError::VirtiofsIo(
                VirtiofsIoError::InFlightLimitTooSmall { limit: 1 }
            ))
            .0,
            C::InvalidArgument
        );
        assert_eq!(
            pe(PlatformError::VirtiofsIo(
                VirtiofsIoError::InvalidReconnectPolicy { field: "f" }
            ))
            .0,
            C::InvalidArgument
        );
        assert_eq!(
            pe(PlatformError::VirtiofsIo(VirtiofsIoError::UnexpectedAck {
                op: VirtiofsIoOp::Flush
            }))
            .0,
            C::Internal
        );
        // 要求由来の共有タグを応答へ載せない。
        let tag = VirtiofsTag::try_new("SECRETTAG").expect("tag");
        assert_eq!(
            pe(PlatformError::VirtiofsIo(VirtiofsIoError::ReadOnlyShare {
                tag
            })),
            (
                C::FailedPrecondition,
                "virtiofs_io.read_only_share: virtiofs I/O operation failed".to_string()
            )
        );
    }
}

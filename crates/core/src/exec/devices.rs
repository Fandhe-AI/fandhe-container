//! コンテナ起動時の `/dev` 用 tmpfs のマウントと、基本デバイスノード 6 種・default symlink 4 本・`/dev/pts` の
//! devpts・`/dev/ptmx` の作成（CORE-1・CORE-6・SEC-1・SEC-5・TASK-27.6・TASK-29 追補・MS-2）。
//!
//! `docker export` 由来の rootfs には `/dev/null` 等が無く、無いとプログラムが異常終了する（PoC-15 で `iperf3 -s` が
//! SIGSEGV）。OCI の default devices（`null`・`zero`・`full`・`random`・`urandom`・`tty`）を、CDI の deviceNodes（TASK-127）
//! とは独立した常設の責務として作る。作成先は rootfs の `dev` ではなく、`dev` に載せる専用の tmpfs（runc 方式。
//! `docs/design/dev-default-mounts.md` 3.1）で、ノードがホスト側に残らず、イメージ同梱の `dev` 配下は覆い隠される。
//! 覆い隠す効果は `dev` 配下に限り、rootfs の他の部分のデバイスノードは `prepare_rootfs` が rootful・rootless
//! を問わず自己 bind に付ける `nodev` で開けない。この `nodev` は rootfs の mount top 1 枚だけに掛かり、
//! 後から載せる `/dev` の tmpfs・devpts・rootless の bind には及ばない（汎用のデバイス cgroup は #1677。SEC-1）。tmpfs
//! は `sys::mount_dev_tmpfs_on`（0755・64 MiB・`nosuid|strictatime`。`nodev`・`noexec` なし）で載せる。default symlink 4 本（`dev/fd`
//! → `/proc/self/fd`、`dev/stdin`・`dev/stdout`・`dev/stderr` → `/proc/self/fd/{0,1,2}`）も同じルート fd 起点で作る（無いと
//! `exec` 前検査の `verify_script_fd_path` が新 root の `/dev/fd/N` を解決できず、シェバン付きスクリプトを拒否する）。
//! 参照先は pivot 後のコンテナ内で解決され、作成時にホスト側では辿らない。`/dev/pts` は毎回新しい独立
//! instance の devpts で、ホストの pty は見えない。`/dev/ptmx` は `pts/ptmx` への相対 symlink（runc の `setupPtmx` と同じ。
//! ただし既存エントリは unlink しない）。
//!
//! 呼び出しは同じスレッドで「`prepare_rootfs` -> `create_default_devices` -> `mount_tmpfs`（`/dev` 配下の宛先へは `DeviceReport`
//! を順序の証跡として渡す）/ `inject_files` -> `pivot_root`」の順。`prepare_rootfs` の `check_no_submounts`
//! は準備時点の検査で、本モジュールが載せた tmpfs は `pivot_root` を越えて新 root の `/dev` になるため、
//! ノード作成は「準備の後・切替の前」に置く。
//!
//! ```text
//! prepare_rootfs(&isolation, rootfs) -> PreparedRootfs
//!   -> create_default_devices(&isolation, &prepared) -> DeviceReport   // 本モジュール
//!        （dev に tmpfs → ノード 6 種 → symlink 4 本 → pts に devpts → ptmx の symlink）
//!   -> [/dev/shm は `mount_tmpfs` が集合（既定 64 MiB を含む。#1654）から載せる。`/dev` 配下の宛先には
//!       `DeviceReport` を順序の証跡として渡す（#1669 事後監査 P2）]
//!   -> mount_tmpfs(.., Some(&report), ..) / inject_files
//!   -> pivot_root(&isolation, prepared)
//! ```
//!
//! # 契約
//!
//! - fd 起点: mount top の fd から `dev` を `O_PATH|O_NOFOLLOW|O_DIRECTORY` で開き（無ければ作る）、tmpfs を載せる。
//!   以後の作成（`mknodat`・`symlink`）は載せたマウントのルート fd 起点で、パス文字列を連結せず、開き直した
//!   fd は事後検証専用。`dev` が symlink・非ディレクトリなら `path_symlink_or_not_directory` の違反記録付きで、
//!   何もマウントせず拒否する（rootfs の外へ作らない）。
//! - 伝播と移動: マウント直前に `dev` が shared propagation でないこと・fd
//!   固定後に改名・移動・削除されていないことを確かめ、違反は `target_on_shared_mount`・`target_moved`
//!   の記録付きで拒否する（`mount_tmpfs` と同じ）。
//! - 事後条件: `dev` を開き直し（作成はしない）、tmpfs であること・マウント前の fd
//!   とは別のマウントであること・自分のマウントそのものであることを確かめる（fail-closed。`mount_tmpfs`
//!   と同じ判定）。
//! - カーネル: Linux 5.2 以降の新マウント API。未対応（`ENOSYS`）は `mount(2)` へ縮退せず
//!   `Unimplemented`（段 `CreateDevices`）で拒否する。
//! - `EEXIST`: 新しい tmpfs は空で、mount namespace は呼び出しスレッド専用のため通常は起きず、結果はすべて
//!   `Created` になる。それでも起きた場合（`/proc/<pid>/root` 経由で第三者が書き込んだ等）は、
//!   既存が文字デバイス・`rdev`・モード 0666 まで完全一致のときだけ [`DeviceNodeStatus::AlreadyPresent`]、それ以外は
//!   `FailedPrecondition`（段 `CreateDevices`）で拒否する（一律に拒否へ倒さず、従来の検証を弱めない）。
//! - モード補正: `mknodat` のモードは umask で削られるため、作成に成功したノードだけを `O_PATH|O_NOFOLLOW`
//!   で開き直し、文字デバイス・`rdev` の一致を検証した fd に対して magic link 経由で 0666
//!   に補正する（作成直後の差し替えで別 inode の権限を変えない）。
//! - symlink・`ptmx`: ノード 6 種の後、マウントのルート fd の magic link 起点で `symlink(2)`
//!   する（最終要素は辿らない）。`ptmx` は devpts のマウント後に同じ方式で作る。`EEXIST` は `readlink(2)`
//!   の結果が期待する参照先と 1 バイトも違わず一致するときだけ [`DeviceLinkStatus::AlreadyPresent`]、
//!   別の参照先・通常ファイル・ディレクトリ・デバイスノードは上書きも unlink もせず `FailedPrecondition`（段
//!   `CreateDevices`）で拒否する。
//! - 供給方式は [`DevptsGidSource`] の申告で決める。`Rootful` は `mknodat(2)`、`Rootless` はホストのノードの
//!   bind（CORE-6・SEC-5。固定表の 6 名と検証済みの CDI のノード。詳細は `bind_host_devices`）。`mknod` の `EPERM`
//!   を見て経路を切り替えない。rootful の `EPERM` は `PermissionDenied`（段 `CreateDevices`）のまま拒否し、rootless の bind
//!   へ縮退しない。
//! - `/dev/pts`: `pts` を 0755 で作り、`O_PATH|O_NOFOLLOW|O_DIRECTORY` で固定した fd にだけ devpts
//!   を載せる（`sys::mount_devpts_on`。`mode=620`・`ptmxmode=666`・`max=61`・`nosuid|noexec` は固定）。`nodev` は付けない（pty
//!   のスレーブと `ptmx` は文字デバイスで、`nodev` では開けない。devpts の中に置けるのはカーネルが作る pty
//!   ノードだけで、利用者が任意のデバイスを作る経路は無い）。`pts` が
//!   symlink・非ディレクトリなら違反記録付きで何もマウントせず拒否する。マウント後は tmpfs と同じ 3
//!   点（devpts であること・別マウントであること・自分のマウントそのものであること）で事後検証する。
//! - `gid=`: rootful は常に 5、rootless は検証済みの gid の写像でコンテナ内 gid 5 が写像されているときだけ 5、
//!   いなければ渡さない。省いたときは固定語彙の 1 行を待たない出力経路（`exec::diagnostic` の表。AF_UNIX の
//!   socket 以外では捨てる）で出し、[`DevptsOutcome::gid`] も `None` になる。
//!   申告がずれても緩む方向には働かない（rootless で `Rootful` を渡せばカーネルが `EINVAL` で拒否し、rootful で
//!   `Rootless` を渡せば `gid=` が付かないだけ）。
//! - 失敗時: この呼び出しが載せたマウントを fd 経由で `umount2(MNT_DETACH)`
//!   で外し（名前から開き直した先は外さない）、この呼び出しが作った `ptmx`（参照先が一致するときだけ）
//!   ・`pts`（同じ inode のときだけ）・`dev` を消す（`unlinkat(AT_REMOVEDIR)`
//!   は空ディレクトリしか消えないため既存の内容は壊さない）。順序は devpts → `ptmx` → `pts` → rootless の
//!   bind（作成の逆順に外し、外した後に名前が作った空ファイルと同じ inode のときだけ空ファイルを消す）→
//!   `/dev` の tmpfs → `dev`。tmpfs ごと外すのでノードは残らない。後始末は最善努力で、
//!   失敗しても元のエラーを返す。呼び出し後もプロセスは破棄する（`crate::exec` のモジュール doc の契約）。
//! - 1 プロセス 1 回: 同じ [`PreparedRootfs`] に 2 回呼ぶと tmpfs が重なる（2 回目は新しい tmpfs 上で再び `Created`
//!   になり、rootfs の外へは書かない）。重ね掛けの検出（拒否）は行わない。
//!   同じスレッドで呼ぶ（`MountIsolation::establish` と同じ）。
//!
//! # 未対応（REPAIR-3: 実装済みを装わない）
//!
//! - rootless の bind を実機で通した記録。rootless 経路は dry-run
//!   の単体テストで呼び出し列・拒否・後始末を照合しており、実マウントでの確認（非特権 user namespace・Linux
//!   5.2 以降）は結合試験 `tests/default_devices.rs`（人間担当・`-- --ignored`）が担う。
//! - `/dev/console` は本モジュールでは作らない。`process.terminal: true` の init の pty の slave は、opt-in した launcher
//!   だけが pivot 後・ステージ列の前に `exec::pty::bind_console` で `/dev/console` へ bind する（terminal 無効では
//!   `/dev/console` は無い。設計ドラフト 3.5）。
//!
//! # 単体テストの安全策
//!
//! `mknodat(2)`・tmpfs のマウント・解除・マウント観測は `cfg(test)` では dry-run に差し替わる（`mknod_syscall`・
//! `mount_dev_tmpfs_syscall`・`mount_devpts_syscall`・`umount_dev_syscall`・`observe_dev_mount`・`observe_pts_mount`）。rootless の bind も
//! `open_tree`・`move_mount`・bind 後の再確認（`open_tree_syscall`・`move_mount_syscall`・`observe_bound_node`）が dry-run になり、
//! ホストの `/dev` は一時ディレクトリへ差し替えられる（`open_host_dev_syscall`）。
//! ホストのノードの検証（`sys::verify_device_node_fd`）と空ファイルの作成・削除は実ファイルシステムで行う。root
//! で `cargo test` を実行してもホストへ実ノードやマウントを作らない。symlink
//! は特権不要で一時ディレクトリ内にしか作られないため dry-run にせず実ファイルシステムで照合する。
//! 実機での挙動は結合試験 `tests/default_devices.rs`（`-- --ignored`）で確認する。

use std::ffi::{CStr, CString, OsStr};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use crate::dev_mounts::ImplicitDevMount;
use crate::rootless::IdMapSet;
use crate::sys::cdi_device_node::{
    CdiDeviceNodeError, CdiDeviceNodeRequest, CdiDeviceNodeSpec, VerifiedCdiDeviceNodeFd,
};
use crate::sys::{self, SysError};
use crate::traits::types::ErrorCode;

use super::tmpfs::{MountObservation, check_new_mount, check_new_tmpfs};
use super::{
    ExecError, IsolationStage, MountIsolation, PreparedRootfs, ViolationReason, fd_still_at,
    mount_is_shared, open_error,
};

const STAGE: IsolationStage = IsolationStage::CreateDevices;

/// 作成する 1 種のデバイスノードの定義。
struct DefaultDevice {
    /// `dev` 直下の名前（`/` を含まない静的な 1 要素）。
    name: &'static CStr,
    major: u32,
    minor: u32,
    mode: u32,
    /// rootless の bind で照合に使う `sys` の固定表の対応する列挙子（`major`/`minor` と一致する。試験で照合）。
    node: sys::HostDeviceNode,
}

/// OCI Runtime Spec の default devices（文字デバイス・モード 0666）。CDI の deviceNodes は
/// 別責務（TASK-127）で、ここへ任意の major/minor を受け付ける経路は作らない。
const DEFAULT_DEVICES: [DefaultDevice; 6] = [
    DefaultDevice {
        name: c"null",
        major: 1,
        minor: 3,
        mode: 0o666,
        node: sys::HostDeviceNode::Null,
    },
    DefaultDevice {
        name: c"zero",
        major: 1,
        minor: 5,
        mode: 0o666,
        node: sys::HostDeviceNode::Zero,
    },
    DefaultDevice {
        name: c"full",
        major: 1,
        minor: 7,
        mode: 0o666,
        node: sys::HostDeviceNode::Full,
    },
    DefaultDevice {
        name: c"random",
        major: 1,
        minor: 8,
        mode: 0o666,
        node: sys::HostDeviceNode::Random,
    },
    DefaultDevice {
        name: c"urandom",
        major: 1,
        minor: 9,
        mode: 0o666,
        node: sys::HostDeviceNode::Urandom,
    },
    DefaultDevice {
        name: c"tty",
        major: 5,
        minor: 0,
        mode: 0o666,
        node: sys::HostDeviceNode::Tty,
    },
];

/// 作成する 1 本の default symlink の定義。
struct DefaultLink {
    /// `dev` 直下の名前（`/` を含まない静的な 1 要素）。
    name: &'static CStr,
    /// 期待する参照先（pivot 後のコンテナ内で解決される絶対パス）。
    target: &'static str,
}

/// OCI Runtime Spec の default symlink。任意の名前・参照先を受け付ける経路は作らない。
const DEFAULT_LINKS: [DefaultLink; 4] = [
    DefaultLink {
        name: c"fd",
        target: "/proc/self/fd",
    },
    DefaultLink {
        name: c"stdin",
        target: "/proc/self/fd/0",
    },
    DefaultLink {
        name: c"stdout",
        target: "/proc/self/fd/1",
    },
    DefaultLink {
        name: c"stderr",
        target: "/proc/self/fd/2",
    },
];

/// `/dev/ptmx` → `pts/ptmx` の symlink（OCI Runtime Spec の Default Filesystems。#1656）。`DEFAULT_LINKS` に
/// 入れないのは、参照先の `pts/ptmx` が devpts のマウント後でないと意味を持たず、作成順が後になるため。
/// 参照先は相対パスで、pivot 後のコンテナ内で解決される（作成時にホスト側では辿らない）。
const PTMX_LINK: DefaultLink = DefaultLink {
    name: c"ptmx",
    target: "pts/ptmx",
};

/// devpts の `gid=` に渡す tty グループ（runc の既定と同じ。設計ドラフト `dev-default-mounts.md` 3.3）。
const DEVPTS_GID: u32 = sys::DevptsGid::TTY_GID;

/// devpts の `gid=` と基本デバイスノードの供給方式を決めるための権限モデルの入力（CORE-6・SEC-5）。
///
/// `Rootful` は基本デバイスを `mknodat(2)` で作り、`Rootless` はホストのノードを bind で供給する
/// （`DeviceSupply`）。`mknod` の `EPERM` を見て経路を切り替える方式にはせず、この申告で明示的に決める。
///
/// 呼び出し元（本番 launcher〔`oci_runtime::launcher`〕。rootless は検証済みの写像から `Rootless(gid_map)` を渡す。`Rootful`
/// は本番では使わず、launcher は `RootfulHostRoot` を `PermissionDenied` で拒否する）が、
/// すでに検証済みの写像を渡す。子（PID 1）側で `/proc/self/gid_map` を独自に解析し直さない。
/// 申告が実態とずれた場合も緩む方向には働かない: rootless で `Rootful` を渡すと `gid=5` が写像されずカーネルが
/// `EINVAL` で拒否し（fail-closed）、rootful で `Rootless` を渡すと `gid=` が付かないだけで権限は広がらない。
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum DevptsGidSource<'a> {
    /// rootful（`isolate_rootful_host_root`）。常に gid 5 を渡す。
    Rootful,
    /// rootless。検証済みの gid の写像（単一 ID 経路は `rootless::single_id_mapping(egid)`、範囲写像の経路は
    /// その gid の集合）。コンテナ内 gid 5 が写像されているときだけ gid 5 を渡し、いなければ `gid=` を渡さない。
    Rootless(&'a IdMapSet),
}

/// devpts の `gid=` の決定（純粋関数）。rootful は `Tty`（5）、rootless は gid 5 が写像されていれば `Tty`、
/// されていなければ `Omitted`（`gid=` のキー自体を渡さない）。結果は [`sys::DevptsGid`] の 2 通りに限られ、任意の
/// gid を作る経路は無い。start の `mounts[]` の許可表の `gid=` も、launcher が本関数で同じ値を求めて照合する。
pub(crate) fn devpts_gid(source: DevptsGidSource<'_>) -> sys::DevptsGid {
    let mapped = match source {
        DevptsGidSource::Rootful => true,
        DevptsGidSource::Rootless(gid_map) => gid_map.host_id_of(DEVPTS_GID).is_some(),
    };
    if mapped {
        sys::DevptsGid::Tty
    } else {
        sys::DevptsGid::Omitted
    }
}

/// `gid=` を省いたときに出す構造化ログの 1 行（固定の語彙と数値だけ。利用者の値・パスは含めない）。
pub(super) fn devpts_gid_omitted_log_line() -> &'static str {
    r#"{"event":"devpts_gid_omitted","container_gid":5,"reason":"rootless_gid_unmapped"}"#
}

#[cfg(not(test))]
fn emit_devpts_gid_omitted() {
    // 待たない出力経路（`exec::diagnostic`）で 1 回だけ出す。stderr が満杯の pipe でも止まらず、AF_UNIX の socket
    // 以外へは書かずに捨てる（#1697・REPAIR-5）。結果を返す先が無い子（PID 1）の側であり、診断用のログのため
    // 失敗・破棄でコンテナの起動を止めない。省略した事実は `DevptsOutcome::gid` でも観測できる。
    let _ = super::emit_diagnostic_line(devpts_gid_omitted_log_line());
}

/// dry-run: 標準エラーへは出さず、出力した事実を記録する。
#[cfg(test)]
fn emit_devpts_gid_omitted() {
    tests::EVENTS.with(|e| e.borrow_mut().push(tests::Event::GidOmittedLog));
}

/// 1 symlink の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviceLinkStatus {
    /// 今回作成した。
    Created,
    /// 既に存在し、参照先が期待と完全一致すると検証済みのため何も変更していない。
    AlreadyPresent,
}

/// [`create_default_devices`] が処理した 1 本の symlink の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeviceLinkOutcome {
    /// `dev` 直下の名前。
    pub name: &'static str,
    /// 期待する参照先。
    pub target: &'static str,
    /// 作成したか、既存だったか。
    pub status: DeviceLinkStatus,
}

/// 1 ノードの結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviceNodeStatus {
    /// 今回作成した。
    Created,
    /// 既に存在し、文字デバイス・`rdev`・モードが期待どおりと検証済みのため何も変更していない。
    AlreadyPresent,
    /// rootless 経路で、ホストの `/dev/<名前>` を `open_tree(2)` + `move_mount(2)` で bind して供給した
    /// （#1660。CORE-6・SEC-5）。ホストのノードの所有者ではないためモードの補正はせず、
    /// [`DeviceNodeOutcome::mode`] は固定表の期待値で強制していない。
    BoundFromHost,
}

/// [`create_default_devices`] が処理した 1 ノードの結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeviceNodeOutcome {
    /// `dev` 直下の名前。
    pub name: &'static str,
    /// 主デバイス番号。
    pub major: u32,
    /// 副デバイス番号。
    pub minor: u32,
    /// 期待するモード（下位 12 ビット）。
    pub mode: u32,
    /// 作成したか、既存だったか。
    pub status: DeviceNodeStatus,
}

/// `/dev/pts` ディレクトリの結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DevptsDirStatus {
    /// 今回作成した（新しい tmpfs 上では通常これ）。
    Created,
    /// 既に存在していた（種別はディレクトリと検証済みで、その上に devpts を載せた）。
    AlreadyPresent,
}

/// `/dev/pts`（devpts の独立 instance）と `/dev/ptmx` の結果（#1656。CORE-1・SEC-1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DevptsOutcome {
    /// devpts の `gid=` に渡した値。`None` は `gid=` を渡さなかった（rootless で gid 5 が未写像）ことを表す。
    pub gid: Option<u32>,
    /// `/dev/pts` ディレクトリを作成したか、既存だったか。
    pub pts_dir: DevptsDirStatus,
    /// `/dev/ptmx` → `pts/ptmx` の symlink の結果。
    pub ptmx: DeviceLinkOutcome,
}

/// [`create_default_devices`] の成功結果（将来の拡張に備えた非網羅の構造体）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeviceReport {
    /// 6 種の結果（定義順: null・zero・full・random・urandom・tty）。
    pub nodes: Vec<DeviceNodeOutcome>,
    /// default symlink 4 本の結果（定義順: fd・stdin・stdout・stderr。#1297）。
    pub links: Vec<DeviceLinkOutcome>,
    /// `/dev/pts` の devpts と `/dev/ptmx` の結果（#1656）。
    pub devpts: DevptsOutcome,
    /// rootless でホストから bind した CDI の `deviceNodes`（要求の順。[`create_default_devices_with_cdi`]）。
    pub cdi_nodes: Vec<CdiDeviceNodeOutcome>,
    /// 載せた `/dev` の tmpfs のルートの識別情報。`mount_tmpfs` が `/dev` 配下の宛先（`/dev/shm` 等）を載せる前に、
    /// rootfs の `dev` が今もこのマウントであることを確かめる証跡に使う（SUP-12・CORE-1）。
    /// crate の外からは読めず、`DeviceReport` 自体も `non_exhaustive` のため crate の外では作れない。
    pub(super) dev_mount: DevMountIdentity,
}

/// [`create_default_devices_with_cdi`] が bind した CDI の 1 ノードの結果（GPU-2・CORE-6）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CdiDeviceNodeOutcome {
    /// コンテナ内のパス（字句検証済み）。
    pub path: String,
    /// 主デバイス番号（ホストのノードと照合済み）。
    pub major: u32,
    /// 副デバイス番号（ホストのノードと照合済み）。
    pub minor: u32,
    /// 常に [`DeviceNodeStatus::BoundFromHost`]（モード・所有者はホストのノードのまま）。
    pub status: DeviceNodeStatus,
}

/// CDI の `deviceNodes` の件数の上限（要求の検証の前に確かめ、無制限の確保を防ぐ）。
pub(crate) const MAX_CDI_NODES: usize = 128;

/// CDI のノードの宛先の先頭の要素に使えない `dev` 直下の名前のうち、固定表に無いもの（devpts と、後の段が載せる宛先）。
///
/// 後の段の宛先には `mounts[]` の bind の許可リスト（`oci_runtime::dev_bind_allowlist_kind`）を含める。重なると bind が
/// ノードを覆い、黙って見えなくなる（GPU-2・CORE-5）。
const RESERVED_DEV_NAMES: [&str; 6] =
    ["ptmx", "pts", "shm", "mqueue", "console", "termination-log"];

/// マウントのルートを指す fd の識別情報（`st_dev`・`st_ino`）。tmpfs は instance ごとに別の `st_dev` を持つため、
/// 同じ値の `dev` は同じ tmpfs のルートを指す。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DevMountIdentity {
    pub(super) dev: u64,
    pub(super) ino: u64,
}

impl DevMountIdentity {
    /// `fd` の `fstat` から作る（`O_PATH` fd でも取れる。fd は消費しない）。
    pub(super) fn of(fd: &OwnedFd, stage: IsolationStage) -> Result<Self, ExecError> {
        let dup = fd
            .try_clone()
            .map_err(|e| ExecError::from_io(&e, stage, "dup"))?;
        let meta = std::fs::File::from(dup)
            .metadata()
            .map_err(|e| ExecError::from_io(&e, stage, "fstat(/dev mount)"))?;
        Ok(Self {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
}

/// rootfs の `dev` に専用の tmpfs を載せ、その上へ基本デバイスノード 6 種・default symlink 4 本・
/// `/dev/pts` の devpts（独立 instance）・`/dev/ptmx` の symlink を作る。
///
/// [`prepare_rootfs`](super::prepare_rootfs) の後、[`pivot_root`](super::pivot_root) の前に呼ぶ。
/// [`MountIsolation`] の証跡が現在の状態と一致しなければ副作用なしに拒否する（fail-closed）。
/// `gid_source` は devpts の `gid=` の決定に使う（[`DevptsGidSource`]）。
/// 詳細な契約はモジュール doc を参照。
pub fn create_default_devices(
    isolation: &MountIsolation,
    prepared: &PreparedRootfs,
    gid_source: DevptsGidSource<'_>,
) -> Result<DeviceReport, ExecError> {
    create_default_devices_with_null_source(isolation, prepared, gid_source, &[])
        .map(|(report, _)| report)
}

/// [`create_default_devices`] に加え、rootless で CDI の `deviceNodes` をホストのノードの bind で供給する
/// （方式 A。`docs/design/cdi-rootless-device-nodes.md`。CORE-6・SEC-5・GPU-2）。
///
/// - 前提: `gid_source` が [`DevptsGidSource::Rootless`]。`cdi_nodes` は gpu の `resolve_device_nodes` を通った値
/// - 順序: 基本 6 種の bind の直後に、同じホストの `/dev` の fd で 1 件ずつ照合 → 空ファイル → 複製 → 接続 → 再確認
/// - 宛先: `/dev` の下位ディレクトリ（`/dev/dri/card0` など）は、tmpfs のルート fd 起点で 1 要素ずつ作る
///   （`O_NOFOLLOW` で開き直し、symlink を辿らない）。既にある名前は、この呼び出しが作ったディレクトリだけを使う
/// - エラー: 要求の誤り（件数・種別・`permissions`・パス・先頭の要素が既定の名前・要求同士の重複や入れ子）は何も載せずに
///   `InvalidArgument`、rootful は `FailedPrecondition`。照合の不一致は `cdi_device_node_unexpected` の違反つき
///   （`cdi_node_error`）。後始末は bind を逆順に外し、この呼び出しが作った空ディレクトリを逆順に消す
pub fn create_default_devices_with_cdi(
    isolation: &MountIsolation,
    prepared: &PreparedRootfs,
    gid_source: DevptsGidSource<'_>,
    cdi_nodes: &[CdiDeviceNodeSpec<'_>],
) -> Result<DeviceReport, ExecError> {
    isolation.verify_caller(STAGE)?;
    let cdi = cdi_requests(gid_source, cdi_nodes)?;
    create_default_devices_at_with_null(
        prepared.new_root(),
        &|dir| mount_is_shared(dir, STAGE),
        gid_source,
        &cdi,
    )
    .map(|(report, _)| report)
}

/// 結合試験 `tests/cdi_device_node_request.rs` 専用の入口（GPU-2・SEC-1。通常の利用者は呼ばない）。
/// `cdi_nodes` を [`create_default_devices_with_cdi`] がマウントの前に行うのと同じ規則で検証する（何も作らない）。
/// - 戻り値: 検証済みのコンテナ側パス（要求の順）
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn check_cdi_device_node_requests_for_test(
    gid_source: DevptsGidSource<'_>,
    cdi_nodes: &[CdiDeviceNodeSpec<'_>],
) -> Result<Vec<String>, ExecError> {
    let requests = cdi_requests(gid_source, cdi_nodes)?;
    Ok(requests.iter().map(|r| r.path().to_owned()).collect())
}

/// CDI の要求を検証する（純粋関数。マウントの前に全件を確かめる）。
fn cdi_requests(
    source: DevptsGidSource<'_>,
    specs: &[CdiDeviceNodeSpec<'_>],
) -> Result<Vec<CdiDeviceNodeRequest>, ExecError> {
    if specs.is_empty() {
        return Ok(Vec::new());
    }
    if device_supply(source) != DeviceSupply::BindFromHost {
        return Err(rootful_cdi_error());
    }
    validate_cdi_specs(specs)
}

/// CDI の要求の全件の検証（件数・各要求・既定の名前との衝突・重複・入れ子。純粋関数）。
/// 起動オプション（`LaunchOptions::with_cdi_device_nodes`）も同じ規則で検証する。
/// rootful の拒否は呼び出し側か `/dev` の作成（`populate_dev`）が担う。
pub(crate) fn validate_cdi_specs(
    specs: &[CdiDeviceNodeSpec<'_>],
) -> Result<Vec<CdiDeviceNodeRequest>, ExecError> {
    if specs.len() > MAX_CDI_NODES {
        return Err(ExecError::new(
            ErrorCode::InvalidArgument,
            STAGE,
            format!("too many CDI device nodes (at most {MAX_CDI_NODES})"),
        ));
    }
    let reserved = DEFAULT_DEVICES
        .iter()
        .map(|d| d.name)
        .chain(DEFAULT_LINKS.iter().map(|l| l.name));
    let mut seen: Vec<String> = Vec::with_capacity(specs.len());
    specs
        .iter()
        .map(|spec| {
            let req = CdiDeviceNodeRequest::new(spec).map_err(|e| cdi_node_error(e, ""))?;
            let name = req.dev_relative_path();
            // `/dev/pts/x`・`/dev/fd/x` のように、既定のエントリの下へ置く要求も拒否する。
            let first = name.split('/').next().unwrap_or(name);
            if RESERVED_DEV_NAMES.contains(&first)
                || reserved.clone().any(|r| r.to_bytes() == first.as_bytes())
            {
                return Err(ExecError::new(
                    ErrorCode::InvalidArgument,
                    STAGE,
                    format!(
                        "the CDI device node {} collides with a default /dev entry",
                        req.path()
                    ),
                ));
            }
            if seen.iter().any(|n| n == name) {
                return Err(ExecError::new(
                    ErrorCode::InvalidArgument,
                    STAGE,
                    format!("the CDI device node {} is requested twice", req.path()),
                ));
            }
            // ノードの下に別のノードを置く要求（`/dev/a` と `/dev/a/b`）は、ディレクトリとノードが同じ名前になる。
            let nested = |outer: &str, inner: &str| {
                inner
                    .strip_prefix(outer)
                    .is_some_and(|rest| rest.starts_with('/'))
            };
            if seen.iter().any(|n| nested(n, name) || nested(name, n)) {
                return Err(ExecError::new(
                    ErrorCode::InvalidArgument,
                    STAGE,
                    format!(
                        "the CDI device node {} is nested with another CDI device node",
                        req.path()
                    ),
                ));
            }
            seen.push(name.to_owned());
            Ok(req)
        })
        .collect()
}

/// rootless 以外で CDI のノードを求めたときの固定文言(`/dev` の作成と launcher の launch の冒頭が共有する)。
pub(crate) const ROOTFUL_CDI_MESSAGE: &str =
    "CDI device nodes are bound from the host only in rootless mode";

fn rootful_cdi_error() -> ExecError {
    ExecError::new(ErrorCode::FailedPrecondition, STAGE, ROOTFUL_CDI_MESSAGE)
}

/// CDI の要求・照合の失敗をエラーにする。`path` は検証済みの [`CdiDeviceNodeRequest::path`]（要求の誤りでは使わない）。
///
/// ホストのノードの不一致だけを違反として記録する。辿りの OS エラー（不在・途中の symlink の `ENOTDIR` 等）は
/// 違反にしない: ホストの `/dev` は root 所有の devtmpfs で、コンテナ内のプロセスからは変えられないため。
fn cdi_node_error(e: CdiDeviceNodeError, path: &str) -> ExecError {
    use CdiDeviceNodeError as E;
    let invalid = |what: &str| {
        ExecError::new(
            ErrorCode::InvalidArgument,
            STAGE,
            format!("the CDI device node request is invalid: {what}"),
        )
    };
    match e {
        E::NotCharKind => invalid("only character devices can be bound in rootless mode"),
        E::PermissionsNotReadWrite => invalid("permissions must be rw or rwm"),
        E::InvalidPath { host: false } => invalid("path"),
        E::InvalidPath { host: true } => invalid("hostPath"),
        E::NotCharDevice { .. }
        | E::UnexpectedRdev { .. }
        | E::ModeMismatch { .. }
        | E::UidMismatch { .. }
        | E::GidMismatch { .. }
        | E::MountMismatch { .. } => ExecError::from_violation_at(
            ViolationReason::CdiDeviceNodeUnexpected,
            Some(Path::new(path)),
            STAGE,
        ),
        E::MountIdUnreadable => ExecError::new(
            ErrorCode::FailedPrecondition,
            STAGE,
            "the mount ID of the host CDI device node is unreadable",
        ),
        E::Sys(SysError::Unsupported) => ExecError::new(
            ErrorCode::Unimplemented,
            STAGE,
            "the rootless device bind is not supported on this platform",
        ),
        E::Sys(SysError::Os(sys::ENOENT)) => ExecError::new(
            ErrorCode::NotFound,
            STAGE,
            format!("the host node for the CDI device node {path} does not exist"),
        ),
        E::Sys(e) => ExecError::from_sys(e, STAGE, &format!("openat(host node for {path})")),
    }
}

/// 検証済みの `/dev/null`（載せた `/dev` の tmpfs の上のノードを、`O_PATH|O_NOFOLLOW` で fd 起点に開いて `fstat` で
/// 文字デバイス 1:3 と確かめた fd）。`masked_paths` 段がファイルを覆う（`/dev/null` を載せる）ときの複製元になる
/// （SEC-2・TASK-29 追補・#1851）。
///
/// ホストの `/dev/null` をパスで開き直さないために、`create_default_devices` が作った（または bind した）
/// コンテナ側のノードから得る。crate 内限定で、公開の [`DeviceReport`] には持たせない（fd を載せられない）。
#[derive(Debug)]
pub(super) struct NullNodeSource(pub(super) sys::VerifiedDeviceNodeFd);

/// [`create_default_devices`] と同じ処理に加え、検証済みの `/dev/null` の fd を返す（`run_pre_pivot` の
/// `masked_paths` 段が使う。公開 API のシグネチャは変えない）。
///
/// `cdi` は起動オプションが [`validate_cdi_specs`] で検証済みの CDI の要求（空なら基本 6 種だけ。GPU-2・CORE-6）。
pub(super) fn create_default_devices_with_null_source(
    isolation: &MountIsolation,
    prepared: &PreparedRootfs,
    gid_source: DevptsGidSource<'_>,
    cdi: &[CdiDeviceNodeRequest],
) -> Result<(DeviceReport, NullNodeSource), ExecError> {
    isolation.verify_caller(STAGE)?;
    create_default_devices_at_with_null(
        prepared.new_root(),
        &|dir| mount_is_shared(dir, STAGE),
        gid_source,
        cdi,
    )
}

/// この呼び出しが rootfs・mount namespace に加えた変更の記録（失敗時の [`roll_back_dev`] が使う）。
struct DevState {
    /// この呼び出しの `mkdirat` が成功して作った `dev` を指す fd（既存・競合で先に作られた `dev` は `None`）。
    /// 後始末で名前 `dev` が今も同じ inode を指すか（dev・ino）を確かめる識別情報として使う（差し替え対策）。
    created_dev: Option<OwnedFd>,
    /// 載せた「自分のマウントのルート」を指す fd（付け替え直後に保持し、事後検証に通らなくても外せる）。
    mounted: Option<OwnedFd>,
    /// `/dev/pts` と `/dev/ptmx` の変更記録（`mounted` を借りたまま更新できるよう別の構造体に分ける）。
    pts: PtsState,
    /// rootless 経路でこの呼び出しが加えたデバイスノードの bind の記録（作成順。後始末は逆順に外す。#1660）。
    binds: Vec<BoundNode>,
    /// CDI のノードの宛先のためにこの呼び出しが作ったディレクトリ（作成順。後始末は bind を外した後に逆順に消す）。
    dirs: Vec<CreatedDir>,
}

/// CDI のノードの宛先のためにこの呼び出しの `mkdirat` が作った 1 ディレクトリ（[`roll_back_dev`] が使う。GPU-2）。
struct CreatedDir {
    /// `dev` からの相対パス（検証済みの CDI のパスの先頭部分。後続の要求が同じディレクトリを使うための照合に使う）。
    path: String,
    /// 親の [`DevState::dirs`] の添字（`None` は `/dev` の tmpfs のルート）。
    parent: Option<usize>,
    /// 親の中の名前（1 要素）。
    name: CString,
    /// 作成直後に `O_PATH|O_DIRECTORY|O_NOFOLLOW` で開いた fd。子の作成の起点と、後始末の同一 inode の照合に使う。
    fd: OwnedFd,
}

/// rootless 経路の 1 ノードの bind でこの呼び出しが加えた変更の記録（失敗時の [`roll_back_dev`] が使う。#1660）。
struct BoundNode {
    /// 置いたディレクトリ（[`DevState::dirs`] の添字。`None` は `/dev` の tmpfs のルート）。
    dir: Option<usize>,
    /// ディレクトリの中の名前（基本 6 種の固定表の名前か、検証済みの CDI のノードの末端の名前）。
    name: CString,
    /// この呼び出しの `O_EXCL` 作成が成功して得た空ファイルを指す fd（作成直後に保持する）。後始末で名前が今も
    /// 同じ inode を指すか（dev・ino）を確かめる識別情報として使う（差し替え対策）。
    target: Option<OwnedFd>,
    /// `move_mount` が成功した後の、載せたマウントを指す fd。未接続の複製は drop でカーネルが破棄するため、
    /// 成功してから記録する。
    mounted: Option<OwnedFd>,
}

/// 基本デバイスノードの供給方式（[`DevptsGidSource`] の申告から [`device_supply`] が決める。#1660）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeviceSupply {
    /// `mknodat(2)` で作る（rootful）。
    Mknod,
    /// ホストの `/dev/<名前>` を fd 起点で bind する（rootless）。
    BindFromHost,
}

/// 供給方式の決定（純粋関数）。申告が実態とずれても権限は広がらない: rootless なのに `Rootful` なら
/// `mknodat` が `EPERM` で拒否され、rootful なのに `Rootless` なら固定表と `rdev` を検証したホストの
/// 同じ 6 ノードを bind するだけ。
fn device_supply(source: DevptsGidSource<'_>) -> DeviceSupply {
    match source {
        DevptsGidSource::Rootful => DeviceSupply::Mknod,
        DevptsGidSource::Rootless(_) => DeviceSupply::BindFromHost,
    }
}

/// [`mount_pts`] がこの呼び出しで加えた変更の記録（失敗時の [`roll_back_dev`] が使う）。
#[derive(Default)]
struct PtsState {
    /// この呼び出しの `mkdirat` が成功して作った `pts` を指す fd（既存の `pts` は `None`）。後始末で名前 `pts` が
    /// 今も同じ inode かを確かめる識別情報（差し替え対策）。
    created: Option<OwnedFd>,
    /// 載せた devpts のマウントのルートを指す fd（付け替え直後に保持し、事後検証に通らなくても外せる）。
    mounted: Option<OwnedFd>,
    /// この呼び出しが `ptmx` の symlink を作ったか（`EEXIST` の既存を受け入れた場合は偽。消さない）。
    ptmx_created: bool,
}

/// [`create_default_devices`] の証跡検証後の本体。`root` は rootfs（新しい mount top）の fd、`is_shared` は
/// `dev` が shared propagation かの判定（単体テストはホストの mountinfo に依存しないよう差し替える）。
/// 単体テストは証跡を偽造せず一時ディレクトリの fd を直接渡す。失敗時は後始末をしてから元のエラーを返す。
#[cfg(test)]
fn create_default_devices_at(
    root: BorrowedFd<'_>,
    is_shared: &dyn Fn(&OwnedFd) -> Result<bool, ExecError>,
    gid_source: DevptsGidSource<'_>,
) -> Result<DeviceReport, ExecError> {
    create_default_devices_at_with_null(root, is_shared, gid_source, &[]).map(|(report, _)| report)
}

/// [`create_default_devices_at`] に検証済みの `/dev/null` の fd を返させた版（本体）。
fn create_default_devices_at_with_null(
    root: BorrowedFd<'_>,
    is_shared: &dyn Fn(&OwnedFd) -> Result<bool, ExecError>,
    gid_source: DevptsGidSource<'_>,
    cdi: &[CdiDeviceNodeRequest],
) -> Result<(DeviceReport, NullNodeSource), ExecError> {
    let rootfs = root_display(root);
    let mut state = DevState {
        created_dev: None,
        mounted: None,
        pts: PtsState::default(),
        binds: Vec::new(),
        dirs: Vec::new(),
    };
    let gid = devpts_gid(gid_source);
    let supply = device_supply(gid_source);
    let result = populate_dev(root, &rootfs, is_shared, gid, supply, cdi, &mut state);
    if result.is_err() {
        roll_back_dev(root, &state);
    }
    result
}

/// `dev` の固定・tmpfs のマウント・事後検証・ノードと symlink の作成。変更は `state` に記録する。
fn populate_dev(
    root: BorrowedFd<'_>,
    rootfs: &Path,
    is_shared: &dyn Fn(&OwnedFd) -> Result<bool, ExecError>,
    gid: sys::DevptsGid,
    supply: DeviceSupply,
    cdi: &[CdiDeviceNodeRequest],
    state: &mut DevState,
) -> Result<(DeviceReport, NullNodeSource), ExecError> {
    let (opened, created) = open_dev_dir(root, rootfs)?;
    // 作成した `dev` の fd は複製せず所有権ごと `state` へ移す（複製の失敗で記録漏れが起きないように）。
    // 以降の処理はこの fd を借りて使い、どの失敗経路でも後始末が識別情報を参照できる。
    let local;
    let dev: &OwnedFd = if created {
        &*state.created_dev.insert(opened)
    } else {
        local = opened;
        &local
    };
    // shared propagation でないこと・移動していないことを確かめた fd だけが付け替え先の型になる。
    let target = target::DevMountTarget::check(dev, &rootfs.join("dev"), is_shared)?;
    // 付け替え直後に自分のマウントの fd を保持する（事後検証に通らなくても後始末が外せる）。
    let mount_fd =
        mount_dev_tmpfs_syscall(target, sys::DevTmpfsCreate::new()).map_err(dev_mount_error)?;
    let mount_fd = &*state.mounted.insert(mount_fd);
    // 事後検証専用の開き直し（作成の起点にはしない）。
    let after = sys::open_dir_path_nofollow(Some(root), c"dev")
        .map_err(|e| open_error(e, true, rootfs, &[OsStr::new("dev")]).at_stage(STAGE))?;
    let observed = observe_dev_mount(dev, &after, mount_fd)?;
    check_new_tmpfs(observed, ImplicitDevMount::Dev.destination(), STAGE)?;
    let dev_mount = DevMountIdentity::of(mount_fd, STAGE)?;

    let mount = mount_fd.as_fd();
    let mut nodes = Vec::with_capacity(DEFAULT_DEVICES.len());
    let mut cdi_nodes = Vec::new();
    match supply {
        DeviceSupply::Mknod => {
            if !cdi.is_empty() {
                return Err(rootful_cdi_error());
            }
            for d in &DEFAULT_DEVICES {
                let status = match mknod_syscall(mount, d) {
                    Ok(()) => {
                        finalize_node(mount, d)?;
                        DeviceNodeStatus::Created
                    }
                    Err(SysError::Os(sys::EEXIST)) => {
                        verify_existing_node(mount, d)?;
                        DeviceNodeStatus::AlreadyPresent
                    }
                    Err(e) => {
                        return Err(ExecError::from_sys(
                            e,
                            STAGE,
                            &format!("mknodat({})", d.name.to_string_lossy()),
                        ));
                    }
                };
                nodes.push(node_outcome(d, status));
            }
        }
        DeviceSupply::BindFromHost => {
            cdi_nodes = bind_host_devices(mount, cdi, &mut state.binds, &mut state.dirs)?;
            for d in &DEFAULT_DEVICES {
                nodes.push(node_outcome(d, DeviceNodeStatus::BoundFromHost));
            }
        }
    }
    let mut links = Vec::with_capacity(DEFAULT_LINKS.len());
    for l in &DEFAULT_LINKS {
        let status = create_link(mount, l)?;
        links.push(DeviceLinkOutcome {
            name: l.name.to_str().unwrap_or("?"),
            target: l.target,
            status,
        });
    }
    let devpts = mount_pts(mount, rootfs, gid, &mut state.pts)?;
    let null = open_null_source(mount)?;
    Ok((
        DeviceReport {
            nodes,
            links,
            devpts,
            cdi_nodes,
            dev_mount,
        },
        null,
    ))
}

/// 載せた `/dev` の tmpfs のルート fd 起点で `null` を `O_PATH|O_NOFOLLOW` に開き、`fstat` で文字デバイス 1:3 と
/// 確かめる。差し替えられて別ノードになっていれば違反記録つきで拒否する（`masked_paths` 段の複製元。#1851）。
#[cfg(not(test))]
fn open_null_source(mount: BorrowedFd<'_>) -> Result<NullNodeSource, ExecError> {
    let d = null_device()?;
    let fd = sys::open_path_nofollow(mount, d.name)
        .map_err(|e| ExecError::from_sys(e, STAGE, "openat(dev/null)"))?;
    verify_null_source(fd, d)
}

/// dry-run: `mknodat` が実ノードを作らないため、ホストの `/dev/null` を検証して返す（単体テスト専用。実機の挙動は
/// 結合試験 `masked_paths` で確かめる）。
#[cfg(test)]
fn open_null_source(_mount: BorrowedFd<'_>) -> Result<NullNodeSource, ExecError> {
    let d = null_device()?;
    let file = std::fs::File::open("/dev/null")
        .map_err(|e| ExecError::from_io(&e, STAGE, "open(/dev/null)"))?;
    verify_null_source(OwnedFd::from(file), d)
}

/// 固定表の `null`。表の並びが崩れたら内部エラーにする。
fn null_device() -> Result<&'static DefaultDevice, ExecError> {
    DEFAULT_DEVICES
        .iter()
        .find(|d| d.node == sys::HostDeviceNode::Null)
        .ok_or_else(|| ExecError::new(ErrorCode::Internal, STAGE, "the null device is not defined"))
}

fn verify_null_source(fd: OwnedFd, d: &DefaultDevice) -> Result<NullNodeSource, ExecError> {
    sys::verify_device_node_fd(fd, d.node)
        .map(NullNodeSource)
        .map_err(|e| host_node_error(e, d))
}

/// 1 ノードの結果の組み立て。
fn node_outcome(d: &DefaultDevice, status: DeviceNodeStatus) -> DeviceNodeOutcome {
    DeviceNodeOutcome {
        name: d.name.to_str().unwrap_or("?"),
        major: d.major,
        minor: d.minor,
        mode: d.mode,
        status,
    }
}

/// bind 元（ホストの `/dev/<名前>`）の表示パス。違反記録の対象に使う（固定表の名前だけ）。
fn host_node_path(d: &DefaultDevice) -> PathBuf {
    Path::new("/dev").join(d.name.to_string_lossy().as_ref())
}

/// rootless 経路: ホストの基本デバイス 6 種を、`/dev` の tmpfs 上の空ファイルへ fd 起点で bind する
/// （`docs/design/dev-default-mounts.md` 3.6。CORE-6・SEC-5）。
///
/// ホストの `/dev` は `MountIsolation::establish` の `unshare(CLONE_NEWNS)` の後・`pivot_root` の前に開く（`open_tree` の `check_mnt`
/// が、fd のマウントが呼び出しスレッドの mount namespace に属することを要求するため。`sys::open_tree_clone` の doc）。
/// bind 元は固定表の名前と、`CdiDeviceNodeRequest` で検証した CDI のノードだけ（照合は sys の
/// `open_verified_cdi_host_node`）。`open_tree`・`move_mount` は seccomp の適用前に呼ぶ（既定の拒否集合に含まれるため）。
///
/// 6 種それぞれについて、(1) ホストの `/dev` の fd 起点で `<名前>` を `O_PATH|O_NOFOLLOW` で開き、(2) その fd の `fstat`
/// で文字デバイスと `rdev`（固定表の major/minor）を確かめ（不一致は `host_device_node_unexpected` の違反記録付きで
/// bind せず拒否する。種別 `mount_target`・層 Mount にホスト側の `/dev/<名前>` を記録）、(3) tmpfs のルート fd
/// 起点でモード 0 の空ファイルを `O_CREAT|O_EXCL|O_NOFOLLOW` で作って（`EEXIST` は受け入れず拒否し、
/// 既存のエントリは消さない）`O_PATH` で固定し、作成時の fd との同一 inode を照合し、(4) 検証した fd を
/// `open_tree(2)` で複製して `move_mount(2)` で空ファイルの上へ載せ、(5) 載せた後に名前を `O_PATH|O_NOFOLLOW`
/// で開き直して文字デバイス・`rdev`・自分のマウントであることを再確認する（不一致は違反なしの
/// `FailedPrecondition`。rootful の作成直後の検証と同じ扱い）。結果は [`DeviceNodeStatus::BoundFromHost`]。`AT_RECURSIVE`
/// は付けずホスト側の子マウントを持ち込まない。`nosuid`・`noexec`・`nodev`
/// は付与しない（ルートが文字デバイス 1 個で守る対象が無く、`nodev` はノードを使えなくする。
/// `sys::open_tree_clone` の doc）。`open_tree`・`move_mount` の `ENOSYS` は `mount(2)` の `MS_BIND` へ縮退せず `Unimplemented`（段
/// `CreateDevices`。Linux 5.2 以降が必要）で拒否する。user namespace が載せた tmpfs 上の `mknod` は仮にできても `nodev`
/// 相当で開けないと考えられる一方、bind はホストの devtmpfs の superblock を保つため開けるはずだが、
/// カーネルのソース（`may_open_dev`・`alloc_super`）での確認は本実装では行っておらず、実機での `/dev/null`
/// への書き込みと `/dev/zero` の読み出しの結合試験（`default_devices`）が裏付ける（未確認）。
///
/// 続けて同じホストの `/dev` の fd で CDI のノード（`cdi`）を [`bind_cdi_node`] で bind する（GPU-2）。
fn bind_host_devices(
    mount: BorrowedFd<'_>,
    cdi: &[CdiDeviceNodeRequest],
    binds: &mut Vec<BoundNode>,
    dirs: &mut Vec<CreatedDir>,
) -> Result<Vec<CdiDeviceNodeOutcome>, ExecError> {
    let host_dev =
        open_host_dev_syscall().map_err(|e| ExecError::from_sys(e, STAGE, "open(host /dev)"))?;
    for d in &DEFAULT_DEVICES {
        bind_one(host_dev.as_fd(), mount, d, binds)?;
    }
    cdi.iter()
        .map(|req| bind_cdi_node(host_dev.as_fd(), mount, req, binds, dirs))
        .collect()
}

/// 1 ノードの bind: ホストのノードを開いて検証 → [`attach_bind`]。
fn bind_one(
    host_dev: BorrowedFd<'_>,
    mount: BorrowedFd<'_>,
    d: &'static DefaultDevice,
    binds: &mut Vec<BoundNode>,
) -> Result<(), ExecError> {
    let name = d.name.to_string_lossy();
    // 検証した fd そのものを複製する（開き直さない）。不一致は bind せずに拒否する。
    let host_fd = open_host_node_syscall(host_dev, d)
        .map_err(|e| ExecError::from_sys(e, STAGE, &format!("openat(host /dev/{name})")))?;
    let verified = verify_host_node(host_fd, d).map_err(|e| host_node_error(e, d))?;
    let at = BindAt {
        dir: mount,
        dir_index: None,
        name: d.name,
        shown: &name,
    };
    attach_bind(at, (d.major, d.minor), binds, || {
        open_tree_syscall(&verified, d.name)
    })
}

/// CDI の 1 ノードの bind: ホストの `/dev` の fd 起点で辿って照合（Q2〜Q5）→ 宛先の親ディレクトリ
/// （[`ensure_cdi_dirs`]）→ [`attach_bind`]。照合した fd を複製し、パスを開き直さない。
fn bind_cdi_node(
    host_dev: BorrowedFd<'_>,
    mount: BorrowedFd<'_>,
    req: &CdiDeviceNodeRequest,
    binds: &mut Vec<BoundNode>,
    dirs: &mut Vec<CreatedDir>,
) -> Result<CdiDeviceNodeOutcome, ExecError> {
    let verified =
        verify_cdi_host_node(host_dev, req).map_err(|e| cdi_node_error(e, req.path()))?;
    let rel = req.dev_relative_path();
    let (dir_index, leaf) = ensure_cdi_dirs(mount, rel, dirs)?;
    let name = cdi_name(leaf)?;
    let dir = match dir_index {
        Some(i) => dirs.get(i).map(|d| d.fd.as_fd()).ok_or_else(|| {
            ExecError::new(
                ErrorCode::Internal,
                STAGE,
                "the CDI directory record is missing",
            )
        })?,
        None => mount,
    };
    let (major, minor) = req.device_number();
    let at = BindAt {
        dir,
        dir_index,
        name: &name,
        shown: rel,
    };
    attach_bind(at, (major, minor), binds, || {
        open_tree_cdi_syscall(&verified, &name)
    })?;
    Ok(CdiDeviceNodeOutcome {
        path: req.path().to_owned(),
        major,
        minor,
        status: DeviceNodeStatus::BoundFromHost,
    })
}

/// 字句検証済みの要素を `CString` にする（印字可能な ASCII に限っているため NUL は含まない）。
fn cdi_name(component: &str) -> Result<CString, ExecError> {
    CString::new(component).map_err(|_| {
        ExecError::new(
            ErrorCode::Internal,
            STAGE,
            "the CDI device node name has a NUL",
        )
    })
}

/// `rel`（`dev` からの相対パス）の親ディレクトリを、tmpfs のルート `mount` から 1 要素ずつ用意する（GPU-2・SEC-1）。
///
/// - 戻り値: 親の [`DevState::dirs`] の添字（`/dev` 直下なら `None`）と末端の名前
/// - 既にこの呼び出しが作ったディレクトリは記録の fd から辿る（名前から開き直さない）。それ以外の既存の名前は
///   `EEXIST` を受け入れずに拒否する（`cdi_requests` が既定の名前と入れ子を先に拒否するため、通常は起きない）
/// - 作ったディレクトリは `O_PATH|O_DIRECTORY|O_NOFOLLOW` で開き直して `dirs` に記録する（symlink を辿らない）
fn ensure_cdi_dirs<'r>(
    mount: BorrowedFd<'_>,
    rel: &'r str,
    dirs: &mut Vec<CreatedDir>,
) -> Result<(Option<usize>, &'r str), ExecError> {
    let Some((parents, leaf)) = rel.rsplit_once('/') else {
        return Ok((None, rel));
    };
    let mut parent: Option<usize> = None;
    let mut end = 0;
    for component in parents.split('/') {
        end += component.len();
        let path = parents.get(..end).unwrap_or(parents);
        end += 1;
        if let Some(i) = dirs.iter().position(|d| d.path == path) {
            parent = Some(i);
            continue;
        }
        let at = match parent {
            Some(i) => dirs.get(i).map(|d| d.fd.as_fd()).ok_or_else(|| {
                ExecError::new(
                    ErrorCode::Internal,
                    STAGE,
                    "the CDI directory record is missing",
                )
            })?,
            None => mount,
        };
        let name = cdi_name(component)?;
        match mkdir_cdi_dir(at, &name, path) {
            Ok(()) => {}
            Err(SysError::Os(sys::EEXIST)) => {
                return Err(ExecError::new(
                    ErrorCode::FailedPrecondition,
                    STAGE,
                    format!("the CDI device node directory dev/{path} already exists"),
                ));
            }
            Err(e) => {
                return Err(ExecError::from_sys(
                    e,
                    STAGE,
                    &format!("mkdirat(dev/{path})"),
                ));
            }
        }
        let fd = match sys::open_dir_path_nofollow(Some(at), &name) {
            Ok(fd) => fd,
            Err(e) => {
                // 識別用の fd が無く後始末に渡せないため、作った空ディレクトリだけをここで消す（`mount_pts` と同じ）。
                let _ = sys::remove_dir_at(at, &name);
                return Err(ExecError::from_sys(
                    e,
                    STAGE,
                    &format!("openat(dev/{path})"),
                ));
            }
        };
        // `mkdirat` のモードは umask で削られるため、記録した後に 0755 へ固定する（失敗は後始末が消す）。
        dirs.push(CreatedDir {
            path: path.to_owned(),
            parent,
            name,
            fd,
        });
        parent = Some(dirs.len() - 1);
        if let Some(d) = dirs.last() {
            sys::chmod_pinned(d.fd.as_fd(), CDI_DIR_MODE)
                .map_err(|e| ExecError::from_sys(e, STAGE, &format!("chmod(dev/{path})")))?;
        }
    }
    Ok((parent, leaf))
}

/// CDI のノードの宛先の中間ディレクトリのモード（中のノードを誰でも辿れるように。ノード自体の権限はホストのまま）。
const CDI_DIR_MODE: u32 = 0o755;

/// CDI のノードの宛先の親ディレクトリを 0755 で作る。`cfg(test)` でも実ファイルシステムに作り、作成の事実を記録する。
fn mkdir_cdi_dir(at: BorrowedFd<'_>, name: &CStr, path: &str) -> Result<(), SysError> {
    #[cfg(test)]
    tests::EVENTS.with(|e| {
        e.borrow_mut().push(tests::Event::MkdirCdi {
            path: path.to_owned(),
        })
    });
    #[cfg(not(test))]
    let _ = path;
    sys::mkdir_at(at, name, CDI_DIR_MODE)
}

/// [`attach_bind`] の宛先（置くディレクトリの fd と記録用の添字、その中の名前、エラー文言に使う `dev` からのパス）。
struct BindAt<'a> {
    dir: BorrowedFd<'a>,
    dir_index: Option<usize>,
    name: &'a CStr,
    shown: &'a str,
}

/// 検証済みのノードを載せる: 空ファイルを作って固定 → `tree` で複製 → 接続 → 再確認。
/// 変更は作成の直後から `binds` に記録し、どこで失敗しても [`roll_back_dev`] が外せる。
fn attach_bind(
    at: BindAt<'_>,
    device: (u32, u32),
    binds: &mut Vec<BoundNode>,
    tree: impl FnOnce() -> Result<OwnedFd, SysError>,
) -> Result<(), ExecError> {
    let BindAt {
        dir,
        dir_index,
        name,
        shown,
    } = at;
    // 空ファイルを `O_EXCL` で作り、作成の fd を識別情報として直ちに記録する。
    let created = match create_bind_target(dir, name) {
        Ok(fd) => fd,
        Err(SysError::Os(sys::EEXIST)) => {
            return Err(ExecError::new(
                ErrorCode::FailedPrecondition,
                STAGE,
                format!("the bind target dev/{shown} already exists"),
            ));
        }
        Err(e) => {
            return Err(ExecError::from_sys(
                e,
                STAGE,
                &format!("openat(create dev/{shown})"),
            ));
        }
    };
    binds.push(BoundNode {
        dir: dir_index,
        name: name.to_owned(),
        target: Some(created),
        mounted: None,
    });
    let target = sys::open_path_nofollow(dir, name)
        .map_err(|e| ExecError::from_sys(e, STAGE, &format!("openat(bind target dev/{shown})")))?;
    // 作成と開き直しの間の差し替えを同一 inode の照合で塞ぐ。
    let same = binds
        .last()
        .and_then(|b| b.target.as_ref())
        .and_then(fd_identity)
        .is_some_and(|id| fd_identity(&target) == Some(id));
    if !same {
        return Err(ExecError::new(
            ErrorCode::FailedPrecondition,
            STAGE,
            format!("the bind target dev/{shown} was replaced right after creation"),
        ));
    }

    // 複製して空ファイルの上へ載せる。接続に成功してから fd を記録する。
    let tree = tree().map_err(|e| bind_api_error(e, "open_tree", shown))?;
    move_mount_syscall(tree.as_fd(), target.as_fd(), name)
        .map_err(|e| bind_api_error(e, "move_mount", shown))?;
    let Some(record) = binds.last_mut() else {
        return Ok(());
    };
    let own = &*record.mounted.insert(tree);

    // 載せた後に名前を開き直し、文字デバイス・`rdev`・自分のマウントであることを再確認する。
    let observed = observe_bound_node(dir, name, shown, device, own)?;
    check_bound_node(observed, shown, device)
}

/// ホストのノードの種別と `rdev` の照合は `sys::verify_device_node_fd`（fd の `fstat`）で行う。
#[cfg(not(test))]
fn verify_host_node(
    fd: OwnedFd,
    d: &DefaultDevice,
) -> Result<sys::VerifiedDeviceNodeFd, sys::DeviceNodeError> {
    sys::verify_device_node_fd(fd, d.node)
}

/// dry-run: 照合の事実を記録し、`VERIFY_SCRIPT` に積んだ拒否を先頭から返せる（非特権では `null` の位置に
/// 別 `rdev` のデバイスを置けないため）。積んでいなければ実際の照合を行う。
#[cfg(test)]
fn verify_host_node(
    fd: OwnedFd,
    d: &DefaultDevice,
) -> Result<sys::VerifiedDeviceNodeFd, sys::DeviceNodeError> {
    tests::EVENTS.with(|e| {
        e.borrow_mut().push(tests::Event::VerifyHostNode {
            name: d.name.to_string_lossy().into_owned(),
        })
    });
    let scripted = tests::VERIFY_SCRIPT.with(|s| {
        let mut s = s.borrow_mut();
        if s.is_empty() {
            None
        } else {
            Some(s.remove(0))
        }
    });
    if let Some(e) = scripted {
        return Err(e);
    }
    sys::verify_device_node_fd(fd, d.node)
}

#[cfg(not(test))]
fn verify_cdi_host_node(
    host_dev: BorrowedFd<'_>,
    req: &CdiDeviceNodeRequest,
) -> Result<VerifiedCdiDeviceNodeFd, CdiDeviceNodeError> {
    sys::cdi_device_node::open_verified_cdi_host_node(host_dev, req)
}

/// dry-run でも照合は実際に行う（`HOST_DEV_SCRIPT` が無ければ実 `/dev`）。照合の事実だけを記録する。
#[cfg(test)]
fn verify_cdi_host_node(
    host_dev: BorrowedFd<'_>,
    req: &CdiDeviceNodeRequest,
) -> Result<VerifiedCdiDeviceNodeFd, CdiDeviceNodeError> {
    tests::EVENTS.with(|e| {
        e.borrow_mut().push(tests::Event::VerifyHostNode {
            name: req.dev_relative_path().to_owned(),
        })
    });
    sys::cdi_device_node::open_verified_cdi_host_node(host_dev, req)
}

/// ホスト側ノードの検証失敗をエラーにする。文字デバイスでない・`rdev` 違いは bind 元の不正として違反記録つきで
/// 拒否し（種別 `mount_target`。層 Mount にホスト側のパスを記録）、その他は `fstat` の失敗として写す。
fn host_node_error(e: sys::DeviceNodeError, d: &DefaultDevice) -> ExecError {
    match e {
        sys::DeviceNodeError::NotCharDevice { .. }
        | sys::DeviceNodeError::UnexpectedRdev { .. } => ExecError::from_violation_at(
            ViolationReason::HostDeviceNodeUnexpected,
            Some(&host_node_path(d)),
            STAGE,
        ),
        sys::DeviceNodeError::Sys(SysError::Unsupported) => ExecError::new(
            ErrorCode::Unimplemented,
            STAGE,
            "the rootless device bind is not supported on this platform",
        ),
        sys::DeviceNodeError::Sys(e) => ExecError::from_sys(
            e,
            STAGE,
            &format!("fstat(host /dev/{})", d.name.to_string_lossy()),
        ),
    }
}

/// `open_tree`・`move_mount` の失敗をエラーにする。`Unsupported`（`ENOSYS`）は `mount(2)` の `MS_BIND` へ
/// 縮退せず `Unimplemented`（Linux 5.2 以降が必要）で拒否する。
fn bind_api_error(e: SysError, op: &str, name: &str) -> ExecError {
    if matches!(e, SysError::Unsupported) {
        return ExecError::new(
            ErrorCode::Unimplemented,
            STAGE,
            "the rootless device bind requires the new mount API (open_tree, move_mount; Linux 5.2 or later)",
        );
    }
    ExecError::from_sys(e, STAGE, &format!("{op}(dev/{name})"))
}

/// bind 後に名前を開き直して観測した値（[`check_bound_node`] の入力）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BoundObservation {
    /// 開き直した fd が文字デバイスか。
    is_char: bool,
    /// 開き直した fd の `rdev`。
    rdev: u64,
    /// 自分のマウント（`open_tree` の fd）のマウント ID。
    own_mnt_id: u64,
    /// 開き直した fd が属するマウントの ID。
    after_mnt_id: u64,
}

/// bind 後の再確認（純粋関数）。文字デバイス・`rdev` 一致・自分のマウントのときだけ通る。違反記録なしの
/// `FailedPrecondition` で拒否する（rootful の [`check_created_node`] と同じ扱い。名前の差し替えの兆候）。
fn check_bound_node(
    o: BoundObservation,
    name: &str,
    (major, minor): (u32, u32),
) -> Result<(), ExecError> {
    if !o.is_char || o.rdev != sys::makedev(major, minor) {
        return Err(ExecError::new(
            ErrorCode::FailedPrecondition,
            STAGE,
            format!("the bound device node {name} does not match {major}:{minor} after bind"),
        ));
    }
    if o.after_mnt_id != o.own_mnt_id {
        return Err(ExecError::new(
            ErrorCode::FailedPrecondition,
            STAGE,
            format!("the bound device node {name} is not the mount created by this call"),
        ));
    }
    Ok(())
}

/// `fd` の識別情報（`st_dev`・`st_ino`）。取得できなければ `None`。
fn fd_identity(fd: &OwnedFd) -> Option<(u64, u64)> {
    let meta = std::fs::File::from(fd.try_clone().ok()?).metadata().ok()?;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(test))]
fn observe_bound_node(
    dir: BorrowedFd<'_>,
    name: &CStr,
    shown: &str,
    _device: (u32, u32),
    own: &OwnedFd,
) -> Result<BoundObservation, ExecError> {
    let after = sys::open_path_nofollow(dir, name)
        .map_err(|e| ExecError::from_sys(e, STAGE, &format!("openat(bound dev/{shown})")))?;
    let meta = std::fs::File::from(
        after
            .try_clone()
            .map_err(|e| ExecError::from_io(&e, STAGE, "dup"))?,
    )
    .metadata()
    .map_err(|e| ExecError::from_io(&e, STAGE, "fstat(bound device node)"))?;
    Ok(BoundObservation {
        is_char: meta.file_type().is_char_device(),
        rdev: meta.rdev(),
        own_mnt_id: super::fd_mount_id(own, STAGE)?,
        after_mnt_id: super::fd_mount_id(&after, STAGE)?,
    })
}

/// dry-run: 実際の開き直しは省き（何も載っていないため）、再確認の事実を記録する。既定は「文字デバイスで
/// `rdev` 一致・自分のマウント」を観測したことにし、`OBSERVE_BOUND_SCRIPT` で異常値を差し込める。
#[cfg(test)]
fn observe_bound_node(
    _dir: BorrowedFd<'_>,
    name: &CStr,
    _shown: &str,
    (major, minor): (u32, u32),
    _own: &OwnedFd,
) -> Result<BoundObservation, ExecError> {
    tests::EVENTS.with(|e| {
        e.borrow_mut().push(tests::Event::RecheckBound {
            name: name.to_string_lossy().into_owned(),
        })
    });
    let scripted = tests::OBSERVE_BOUND_SCRIPT.with(|s| {
        let mut s = s.borrow_mut();
        if s.is_empty() {
            None
        } else {
            Some(s.remove(0))
        }
    });
    Ok(scripted.unwrap_or(BoundObservation {
        is_char: true,
        rdev: sys::makedev(major, minor),
        own_mnt_id: 2,
        after_mnt_id: 2,
    }))
}

#[cfg(not(test))]
fn open_host_dev_syscall() -> Result<OwnedFd, SysError> {
    sys::open_dir_path_nofollow(None, c"/dev")
}

/// dry-run: `HOST_DEV_SCRIPT` に積んだ一時ディレクトリを「ホストの `/dev`」として開く（無ければ実 `/dev` を
/// `O_PATH` で開くだけで副作用はない）。
#[cfg(test)]
fn open_host_dev_syscall() -> Result<OwnedFd, SysError> {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = tests::HOST_DEV_SCRIPT.with(|s| s.borrow().clone());
    match dir {
        Some(p) => {
            let c =
                CString::new(p.as_os_str().as_bytes()).map_err(|_| SysError::Os(sys::EINVAL))?;
            sys::open_dir_path_nofollow(None, &c)
        }
        None => sys::open_dir_path_nofollow(None, c"/dev"),
    }
}

/// ホストの `/dev` 直下の名前を `O_PATH|O_NOFOLLOW` で開く（種別は問わない。検証は [`verify_host_node`]）。
fn open_host_node_syscall(
    host_dev: BorrowedFd<'_>,
    d: &DefaultDevice,
) -> Result<OwnedFd, SysError> {
    #[cfg(test)]
    tests::EVENTS.with(|e| {
        e.borrow_mut().push(tests::Event::OpenHostNode {
            name: d.name.to_string_lossy().into_owned(),
        })
    });
    sys::open_path_nofollow(host_dev, d.name)
}

/// bind 先の空ファイルをモード 0・`O_EXCL|O_NOFOLLOW` で作る。`cfg(test)` でも実ファイルシステム
/// （一時ディレクトリ）に作り、順序の照合のため作成の事実を記録する。
fn create_bind_target(mount: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, SysError> {
    #[cfg(test)]
    tests::EVENTS.with(|e| {
        e.borrow_mut().push(tests::Event::CreateBindTarget {
            name: name.to_string_lossy().into_owned(),
        })
    });
    sys::create_file_excl_at(mount, name, 0)
}

#[cfg(not(test))]
fn open_tree_syscall(node: &sys::VerifiedDeviceNodeFd, _name: &CStr) -> Result<OwnedFd, SysError> {
    sys::open_tree_clone(node)
}

#[cfg(not(test))]
fn open_tree_cdi_syscall(
    node: &VerifiedCdiDeviceNodeFd,
    _name: &CStr,
) -> Result<OwnedFd, SysError> {
    sys::cdi_device_node::open_tree_clone_cdi(node)
}

/// dry-run: 新マウント API を呼ばず、複製の代わりに検証済みの fd の複製を返す。`OPEN_TREE_SCRIPT` に積んだ失敗を
/// 先頭から返せる。
#[cfg(test)]
fn open_tree_syscall(node: &impl std::os::fd::AsFd, name: &CStr) -> Result<OwnedFd, SysError> {
    let scripted = tests::OPEN_TREE_SCRIPT.with(|s| {
        let mut s = s.borrow_mut();
        if s.is_empty() {
            None
        } else {
            Some(s.remove(0))
        }
    });
    tests::EVENTS.with(|e| {
        e.borrow_mut().push(tests::Event::OpenTree {
            name: name.to_string_lossy().into_owned(),
        })
    });
    if let Some(Err(e)) = scripted {
        return Err(e);
    }
    node.as_fd()
        .try_clone_to_owned()
        .map_err(|_| SysError::Os(sys::EBADF))
}

/// dry-run は基本 6 種と同じ（照合済みの fd の複製を返す）。
#[cfg(test)]
use open_tree_syscall as open_tree_cdi_syscall;

#[cfg(not(test))]
fn move_mount_syscall(
    from: BorrowedFd<'_>,
    to: BorrowedFd<'_>,
    _name: &CStr,
) -> Result<(), SysError> {
    sys::move_mount_empty_path(from, to)
}

/// dry-run: 新マウント API を呼ばず記録する。`MOVE_MOUNT_SCRIPT` に積んだ失敗を先頭から返せる。
#[cfg(test)]
fn move_mount_syscall(
    _from: BorrowedFd<'_>,
    _to: BorrowedFd<'_>,
    name: &CStr,
) -> Result<(), SysError> {
    tests::EVENTS.with(|e| {
        e.borrow_mut().push(tests::Event::MoveMount {
            name: name.to_string_lossy().into_owned(),
        })
    });
    let scripted = tests::MOVE_MOUNT_SCRIPT.with(|s| {
        let mut s = s.borrow_mut();
        if s.is_empty() {
            None
        } else {
            Some(s.remove(0))
        }
    });
    scripted.unwrap_or(Ok(()))
}

/// `/dev` 用の nodev なし tmpfs の付け替え先（SEC-1・CORE-1）。
///
/// `sys::mount_dev_tmpfs_on` は付け替え先を任意の `BorrowedFd` で受けるため、型で固定しているのは作成
/// パラメータ（[`sys::DevTmpfsCreate`]）だけで、crate 内の別の箇所から利用者の `--tmpfs` の行き先などへ
/// nodev なしの tmpfs を載せる誤配線を防げない。そこで本モジュールの呼び出しを、検証を通った `dev` の fd
/// を表す [`target::DevMountTarget`] でしか渡せないようにする。フィールドは子モジュールに閉じているため、
/// 本モジュールの他の箇所からもリテラルでは作れず、[`target::DevMountTarget::check`] を通すしかない。
/// `sys::mount_dev_tmpfs_on` の呼び出しが本モジュールの 1 か所だけであることは、単体テスト
/// `sec1_core1_dev_tmpfs_mount_has_single_call_site` がソースを走査して機械的に確かめる。
mod target {
    use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
    use std::path::Path;

    use super::{ExecError, STAGE, ViolationReason, fd_still_at};

    /// 検証済みの rootfs 直下の `dev` を指す `O_PATH` fd の借用。
    pub(super) struct DevMountTarget<'a> {
        fd: BorrowedFd<'a>,
    }

    impl<'a> DevMountTarget<'a> {
        /// `dev`（`open_dev_dir` が rootfs の root fd 起点に `O_PATH|O_NOFOLLOW|O_DIRECTORY` で固定した fd）が
        /// shared propagation でなく、固定後に改名・移動・削除されていないことを確かめて包む。違反は
        /// `target_on_shared_mount`・`target_moved` の記録付きで拒否する（`mount_tmpfs` と同じ判定）。
        pub(super) fn check(
            dev: &'a OwnedFd,
            subject: &Path,
            is_shared: &dyn Fn(&OwnedFd) -> Result<bool, ExecError>,
        ) -> Result<Self, ExecError> {
            if is_shared(dev)? {
                return Err(ExecError::from_violation_at(
                    ViolationReason::TargetOnSharedMount,
                    Some(subject),
                    STAGE,
                ));
            }
            // fd 固定後に別プロセスが `dev`（または祖先）を改名・移動・削除していれば拒否する。
            if !fd_still_at(dev, subject) {
                return Err(ExecError::from_violation_at(
                    ViolationReason::TargetMoved,
                    Some(subject),
                    STAGE,
                ));
            }
            Ok(Self { fd: dev.as_fd() })
        }

        /// 付け替え先の fd。
        pub(super) fn fd(&self) -> BorrowedFd<'a> {
            self.fd
        }
    }
}

/// `/dev` の tmpfs のルート fd 起点で `pts` を作り、独立した devpts を載せ、事後検証してから
/// `ptmx` → `pts/ptmx` の symlink を作る（#1656。CORE-1・SEC-1）。変更は `state` に記録する。
///
/// `pts` は `O_PATH|O_NOFOLLOW|O_DIRECTORY` で固定した fd にだけ載せ、パス文字列を連結して mount API へ渡さない。
/// 名前から開き直した fd は事後検証専用。devpts は毎回新しい instance なのでホストの pty は見えない。
fn mount_pts(
    mount: BorrowedFd<'_>,
    rootfs: &Path,
    gid: sys::DevptsGid,
    state: &mut PtsState,
) -> Result<DevptsOutcome, ExecError> {
    let names = [OsStr::new("dev"), OsStr::new("pts")];
    let created = match mkdir_pts(mount) {
        Ok(()) => true,
        // 新しい tmpfs 上では通常起きない。先に作られていても自分が作った扱いにせず、開き直しで種別を検証する。
        Err(SysError::Os(sys::EEXIST)) => false,
        Err(e) => return Err(ExecError::from_sys(e, STAGE, "mkdirat(dev/pts)")),
    };
    let opened = match sys::open_dir_path_nofollow(Some(mount), c"pts") {
        Ok(fd) => fd,
        Err(e) => {
            // 開き直し失敗は識別用の fd が得られないため後始末に渡せない。ここで空ディレクトリだけを消す。
            if created {
                let _ = sys::remove_dir_at(mount, c"pts");
            }
            return Err(open_error(e, true, rootfs, &names).at_stage(STAGE));
        }
    };
    let local;
    let pts: &OwnedFd = if created {
        &*state.created.insert(opened)
    } else {
        local = opened;
        &local
    };
    let pts_mount =
        mount_devpts_syscall(pts.as_fd(), sys::DevptsCreate { gid }).map_err(devpts_mount_error)?;
    let pts_mount = &*state.mounted.insert(pts_mount);
    // 事後検証専用の開き直し（作成の起点にはしない）。
    let after = sys::open_dir_path_nofollow(Some(mount), c"pts")
        .map_err(|e| open_error(e, true, rootfs, &names).at_stage(STAGE))?;
    let observed = observe_pts_mount(pts, &after, pts_mount)?;
    check_new_mount(
        observed,
        sys::DEVPTS_MAGIC,
        ImplicitDevMount::DevPts.fs_type(),
        ImplicitDevMount::DevPts.destination(),
        STAGE,
    )?;

    let ptmx_status = create_link(mount, &PTMX_LINK)?;
    if ptmx_status == DeviceLinkStatus::Created {
        state.ptmx_created = true;
    }
    if gid == sys::DevptsGid::Omitted {
        emit_devpts_gid_omitted();
    }
    Ok(DevptsOutcome {
        gid: gid.value(),
        pts_dir: if created {
            DevptsDirStatus::Created
        } else {
            DevptsDirStatus::AlreadyPresent
        },
        ptmx: DeviceLinkOutcome {
            name: "ptmx",
            target: PTMX_LINK.target,
            status: ptmx_status,
        },
    })
}

/// `pts` ディレクトリを 0755 で作る。`cfg(test)` でも実ファイルシステム（一時ディレクトリ）に作り、
/// 順序の照合のため作成の事実を記録する。
fn mkdir_pts(mount: BorrowedFd<'_>) -> Result<(), SysError> {
    #[cfg(test)]
    tests::EVENTS.with(|e| {
        e.borrow_mut().push(tests::Event::Mkdir {
            dirfd: mount.as_raw_fd(),
            name: "pts".to_owned(),
        })
    });
    sys::mkdir_at(mount, c"pts", 0o755)
}

/// devpts の新マウント API の失敗をエラーにする。`Unsupported` は `mount(2)` へ縮退せず `Unimplemented`。
fn devpts_mount_error(e: SysError) -> ExecError {
    if matches!(e, SysError::Unsupported) {
        return ExecError::new(
            ErrorCode::Unimplemented,
            STAGE,
            "the /dev/pts devpts mount requires the new mount API (fsopen, fsconfig, fsmount, move_mount; Linux 5.2 or later)",
        );
    }
    ExecError::from_sys(e, STAGE, "mount(devpts on /dev/pts)")
}

/// 新マウント API の失敗をエラーにする。`Unsupported`（`ENOSYS`・対応外アーキテクチャ）は縮退せず
/// `Unimplemented` で拒否する（Linux 5.2 以降が必要）。
fn dev_mount_error(e: SysError) -> ExecError {
    if matches!(e, SysError::Unsupported) {
        return ExecError::new(
            ErrorCode::Unimplemented,
            STAGE,
            "the /dev tmpfs mount requires the new mount API (fsopen, fsconfig, fsmount, move_mount; Linux 5.2 or later)",
        );
    }
    ExecError::from_sys(e, STAGE, "mount(tmpfs on /dev)")
}

/// 失敗時の後始末（最善努力）。新しく作ったものから順に、devpts のマウント → `ptmx` → `pts` → bind →
/// CDI の宛先のディレクトリ → `/dev` の tmpfs → `dev` を片付ける。
///
/// 外すのは付け替え時に得た自分のマウントの fd が指すマウントだけで、名前から開き直した先は外さない。
/// `unlinkat(AT_REMOVEDIR)` は空ディレクトリしか消さないため既存の内容は壊さない。`ptmx` は自分が作り、かつ
/// 参照先が今も `pts/ptmx` のときだけ消す（差し替えられていれば残す）。`pts` と `dev` は名前が作成時と同じ
/// inode を指すときだけ消す。
fn roll_back_dev(root: BorrowedFd<'_>, state: &DevState) {
    if let Some(pts_mount) = &state.pts.mounted
        && let Ok(target) = CString::new(format!("/proc/thread-self/fd/{}", pts_mount.as_raw_fd()))
    {
        let _ = umount_dev_syscall(&target);
    }
    if let Some(mount) = &state.mounted {
        if state.pts.ptmx_created {
            let path = fd_magic_path(mount.as_raw_fd()).join("ptmx");
            let is_ours = std::fs::read_link(&path)
                .is_ok_and(|t| t.as_os_str() == OsStr::new(PTMX_LINK.target));
            if is_ours {
                // `remove_file` は最後の要素を辿らず symlink 自身を消す。
                let _ = std::fs::remove_file(&path);
            }
        }
        if let Some(created) = &state.pts.created
            && name_is_same_inode(mount.as_fd(), c"pts", created, |d, n| {
                sys::open_dir_path_nofollow(Some(d), n)
            })
        {
            let _ = sys::remove_dir_at(mount.as_fd(), c"pts");
        }
        // rootless の bind は作成の逆順に外し、外した後に名前が自分の作った空ファイルのままのときだけ消す
        // （外せなかった場合、名前はデバイスを指すため同一 inode にならず消さない）。
        let dir_of = move |i: Option<usize>| {
            i.and_then(|i| state.dirs.get(i))
                .map_or(mount.as_fd(), |d| d.fd.as_fd())
        };
        for b in state.binds.iter().rev() {
            if let Some(m) = &b.mounted
                && let Ok(target) = CString::new(format!("/proc/thread-self/fd/{}", m.as_raw_fd()))
            {
                let _ = umount_dev_syscall(&target);
            }
            if let Some(created) = &b.target
                && name_is_same_inode(dir_of(b.dir), &b.name, created, |d, n| {
                    sys::open_path_nofollow(d, n)
                })
            {
                remove_bind_target(dir_of(b.dir), &b.name);
            }
        }
        // CDI の宛先のために作ったディレクトリは、bind をすべて外した後に深い方（作成の逆順）から消す。
        // 名前が作成時と同じ inode を指すときだけ消し、`AT_REMOVEDIR` は空でなければ消さない。
        for d in state.dirs.iter().rev() {
            let parent = dir_of(d.parent);
            if name_is_same_inode(parent, &d.name, &d.fd, |p, n| {
                sys::open_dir_path_nofollow(Some(p), n)
            }) {
                remove_cdi_dir(parent, &d.name, &d.path);
            }
        }
        if let Ok(target) = CString::new(format!("/proc/thread-self/fd/{}", mount.as_raw_fd())) {
            let _ = umount_dev_syscall(&target);
        }
    }
    // 名前 `dev` が作成時と同じ inode を指すと確認できたときだけ消す。差し替え・移動・確認不能は残す
    // （fail-closed。別プロセスが置いた別ディレクトリを消さない）。
    if let Some(created) = &state.created_dev
        && name_is_same_inode(root, c"dev", created, |d, n| {
            sys::open_dir_path_nofollow(Some(d), n)
        })
    {
        let _ = sys::remove_dir_at(root, c"dev");
    }
}

/// `dir` 直下の名前 `name` を `open` で固定し、`created` と同じ inode（st_dev・st_ino）を指すか。
/// 開けない・取得できない場合は偽。`open` は種別に応じた開き方（ディレクトリは `O_DIRECTORY` 付き、空ファイルは
/// 付けない）を呼び出し側が選ぶ。
fn name_is_same_inode(
    dir: BorrowedFd<'_>,
    name: &CStr,
    created: &OwnedFd,
    open: impl Fn(BorrowedFd<'_>, &CStr) -> Result<OwnedFd, SysError>,
) -> bool {
    let Ok(now) = open(dir, name) else {
        return false;
    };
    matches!((fd_identity(created), fd_identity(&now)), (Some(a), Some(b)) if a == b)
}

/// 後始末で、この呼び出しが作った空ファイルを消す（同一 inode と確認済みの名前だけ。`remove_file` は
/// 最後の要素を辿らない）。`cfg(test)` では順序の照合のため削除の事実を記録する。
fn remove_bind_target(dir: BorrowedFd<'_>, name: &CStr) {
    #[cfg(test)]
    tests::EVENTS.with(|e| {
        e.borrow_mut().push(tests::Event::RemoveBindTarget {
            name: name.to_string_lossy().into_owned(),
        })
    });
    let path = fd_magic_path(dir.as_raw_fd()).join(name.to_string_lossy().as_ref());
    let _ = std::fs::remove_file(path);
}

/// 後始末で、CDI の宛先のためにこの呼び出しが作った空ディレクトリを消す（同一 inode と確認済みの名前だけ）。
/// `cfg(test)` では順序の照合のため削除の事実を記録する。
fn remove_cdi_dir(parent: BorrowedFd<'_>, name: &CStr, path: &str) {
    #[cfg(test)]
    tests::EVENTS.with(|e| {
        e.borrow_mut().push(tests::Event::RemoveCdiDir {
            path: path.to_owned(),
        })
    });
    #[cfg(not(test))]
    let _ = path;
    let _ = sys::remove_dir_at(parent, name);
}

/// マウントのルート fd の magic link を起点に symlink 1 本を作る。`symlink(2)` は最終要素を辿らないため、
/// 既存の悪性 symlink 経由で rootfs の外へ作らない。`EEXIST` は参照先を検証する。
fn create_link(dev: BorrowedFd<'_>, l: &DefaultLink) -> Result<DeviceLinkStatus, ExecError> {
    let name = l.name.to_string_lossy();
    let path = fd_magic_path(dev.as_raw_fd()).join(&*name);
    #[cfg(test)]
    tests::EVENTS.with(|e| {
        e.borrow_mut().push(tests::Event::Symlink {
            dirfd: dev.as_raw_fd(),
            name: name.to_string(),
            target: l.target.to_owned(),
        })
    });
    match std::os::unix::fs::symlink(l.target, &path) {
        Ok(()) => Ok(DeviceLinkStatus::Created),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = match std::fs::read_link(&path) {
                Ok(t) => Some(t),
                // symlink でない（EINVAL）。
                Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => None,
                Err(e) => {
                    return Err(ExecError::from_io(
                        &e,
                        STAGE,
                        &format!("readlink(dev/{name})"),
                    ));
                }
            };
            check_existing_link(existing.as_deref(), l)?;
            Ok(DeviceLinkStatus::AlreadyPresent)
        }
        Err(e) => Err(ExecError::from_io(
            &e,
            STAGE,
            &format!("symlinkat(dev/{name})"),
        )),
    }
}

/// 既存 symlink の検証本体（純粋関数）。`existing` は `readlink` の結果（symlink でなければ `None`）。
/// 参照先が期待とバイト列で完全一致のときだけ通る（正規化しない）。
fn check_existing_link(existing: Option<&Path>, l: &DefaultLink) -> Result<(), ExecError> {
    if existing.is_some_and(|t| t.as_os_str() == OsStr::new(l.target)) {
        return Ok(());
    }
    Err(ExecError::new(
        ErrorCode::FailedPrecondition,
        STAGE,
        format!(
            "the existing entry dev/{} is not a symlink to {}",
            l.name.to_string_lossy(),
            l.target
        ),
    ))
}

/// 違反記録の対象表示用に rootfs の実パスを得る（取れなければ固定文字列）。
fn root_display(root: BorrowedFd<'_>) -> PathBuf {
    std::fs::read_link(fd_magic_path(root.as_raw_fd()))
        .unwrap_or_else(|_| PathBuf::from("<rootfs>"))
}

fn fd_magic_path(fd: i32) -> PathBuf {
    PathBuf::from(format!("/proc/thread-self/fd/{fd}"))
}

/// `root` 直下の `dev` を `O_PATH|O_NOFOLLOW|O_DIRECTORY` で開く。無ければ rootfs 配下に作って開き直し、
/// 自分で作ったときだけ戻り値の第 2 要素を真にする。symlink・非ディレクトリは違反記録付きで拒否する
/// （rootfs の外へ作らない）。
fn open_dev_dir(root: BorrowedFd<'_>, rootfs: &Path) -> Result<(OwnedFd, bool), ExecError> {
    let names = [OsStr::new("dev")];
    let open = || sys::open_dir_path_nofollow(Some(root), c"dev");
    match open() {
        Ok(fd) => Ok((fd, false)),
        Err(SysError::Os(sys::ENOENT)) => {
            // `mkdirat` は最終要素の symlink を辿らない。競合で先に作られた（EEXIST）場合は自分が作った
            // 扱いにせず、開き直しで種別を検証する。
            let created = match sys::mkdir_at(root, c"dev", 0o755) {
                Ok(()) => true,
                Err(SysError::Os(sys::EEXIST)) => false,
                Err(e) => return Err(ExecError::from_sys(e, STAGE, "mkdirat(dev)")),
            };
            match open() {
                Ok(fd) => Ok((fd, created)),
                Err(e) => {
                    // 作成直後の開き直し失敗は識別用の fd が得られないため、呼び出し元の後始末に
                    // 渡せない。ここで空ディレクトリだけを消す（`AT_REMOVEDIR` は空でない dev・symlink を
                    // 消さない）。ホスト側 rootfs に作成物を残さない。
                    if created {
                        let _ = sys::remove_dir_at(root, c"dev");
                    }
                    Err(open_error(e, true, rootfs, &names).at_stage(STAGE))
                }
            }
        }
        Err(e) => Err(open_error(e, true, rootfs, &names).at_stage(STAGE)),
    }
}

/// 作成に成功したノードを検証し、モードを補正する。`cfg(test)` の dry-run ではノードが実在しない
/// ため呼び出しを省く（検証ロジックは [`check_created_node`] を単体で試験する）。
fn finalize_node(dev: BorrowedFd<'_>, d: &DefaultDevice) -> Result<(), ExecError> {
    if cfg!(test) {
        return Ok(());
    }
    let fd = sys::open_path_nofollow(dev, d.name)
        .map_err(|e| ExecError::from_sys(e, STAGE, "openat(device node)"))?;
    let dup = fd
        .try_clone()
        .map_err(|e| ExecError::from_io(&e, STAGE, "dup"))?;
    let meta = std::fs::File::from(dup)
        .metadata()
        .map_err(|e| ExecError::from_io(&e, STAGE, "fstat(device node)"))?;
    check_created_node(meta.file_type().is_char_device(), meta.rdev(), d)?;
    // 検証した inode を指す fd の magic link 経由で chmod する（名前は再解決しない）。
    std::fs::set_permissions(
        fd_magic_path(fd.as_raw_fd()),
        std::fs::Permissions::from_mode(d.mode),
    )
    .map_err(|e| ExecError::from_io(&e, STAGE, "chmod(device node)"))
}

/// `EEXIST` で見つかった既存エントリを fd 起点で検証する。種別・`rdev`・モードが期待と一致しなければ
/// 拒否する（変更はしない）。symlink は `O_NOFOLLOW|O_PATH` で開いた fd が symlink 自身を指すため
/// 文字デバイスでないとして拒否される。
fn verify_existing_node(dev: BorrowedFd<'_>, d: &DefaultDevice) -> Result<(), ExecError> {
    let fd = sys::open_path_nofollow(dev, d.name)
        .map_err(|e| ExecError::from_sys(e, STAGE, "openat(existing device node)"))?;
    let meta = std::fs::File::from(
        fd.try_clone()
            .map_err(|e| ExecError::from_io(&e, STAGE, "dup"))?,
    )
    .metadata()
    .map_err(|e| ExecError::from_io(&e, STAGE, "fstat(existing device node)"))?;
    check_existing_node(
        meta.file_type().is_char_device(),
        meta.rdev(),
        meta.mode() & 0o7777,
        d,
    )
}

/// 既存ノードの検証本体（純粋関数）。文字デバイスかつ `rdev`・モードが期待と完全一致のときだけ通る。
fn check_existing_node(
    is_char: bool,
    rdev: u64,
    mode: u32,
    d: &DefaultDevice,
) -> Result<(), ExecError> {
    if is_char && rdev == sys::makedev(d.major, d.minor) && mode == d.mode {
        return Ok(());
    }
    Err(ExecError::new(
        ErrorCode::FailedPrecondition,
        STAGE,
        format!(
            "the existing entry dev/{} is not the expected character device {}:{} with mode {:o}",
            d.name.to_string_lossy(),
            d.major,
            d.minor,
            d.mode
        ),
    ))
}

/// 作成直後のノードが自分の作った文字デバイス（期待する `rdev`）であることの検証。一致しなければ
/// 作成直後に名前が差し替えられたとみなして拒否する（別 inode のモードを変えない）。
fn check_created_node(is_char: bool, rdev: u64, d: &DefaultDevice) -> Result<(), ExecError> {
    if is_char && rdev == sys::makedev(d.major, d.minor) {
        return Ok(());
    }
    Err(ExecError::new(
        ErrorCode::FailedPrecondition,
        STAGE,
        format!(
            "the device node {} was replaced right after creation",
            d.name.to_string_lossy()
        ),
    ))
}

#[cfg(not(test))]
fn mknod_syscall(dir: BorrowedFd<'_>, d: &DefaultDevice) -> Result<(), SysError> {
    sys::make_char_device(dir, d.name, d.mode, d.major, d.minor)
}

/// dry-run: 呼び出しを記録し、`MKNOD_SCRIPT` に積んだ結果を先頭から返す（空なら `Ok`）。
#[cfg(test)]
fn mknod_syscall(dir: BorrowedFd<'_>, d: &DefaultDevice) -> Result<(), SysError> {
    tests::EVENTS.with(|e| {
        e.borrow_mut().push(tests::Event::Mknod {
            dirfd: dir.as_raw_fd(),
            name: d.name.to_string_lossy().into_owned(),
            major: d.major,
            minor: d.minor,
            mode: d.mode,
        })
    });
    tests::MKNOD_SCRIPT.with(|s| {
        let mut s = s.borrow_mut();
        if s.is_empty() { Ok(()) } else { s.remove(0) }
    })
}

#[cfg(not(test))]
fn mount_dev_tmpfs_syscall(
    target: target::DevMountTarget<'_>,
    create: sys::DevTmpfsCreate,
) -> Result<OwnedFd, SysError> {
    sys::mount_dev_tmpfs_on(target.fd(), create)
}

/// dry-run: 新マウント API を呼ばず、(付け替え先の実体・固定パラメータ・返す fd) を記録し、付け替え先の
/// fd の複製を「自分のマウント」として返す。`MOUNT_SCRIPT` に積んだ失敗を先に返せる。
#[cfg(test)]
fn mount_dev_tmpfs_syscall(
    target: target::DevMountTarget<'_>,
    create: sys::DevTmpfsCreate,
) -> Result<OwnedFd, SysError> {
    let target_dir = target.fd();
    let scripted = tests::MOUNT_SCRIPT.with(|s| s.borrow_mut().take());
    if let Some(e) = scripted {
        return Err(e);
    }
    let resolved = std::fs::read_link(fd_magic_path(target_dir.as_raw_fd()))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let fd = target_dir
        .try_clone_to_owned()
        .map_err(|_| SysError::Os(sys::EBADF))?;
    tests::EVENTS.with(|e| {
        e.borrow_mut().push(tests::Event::MountDev {
            target: resolved,
            attr_bits: create.attr_bits(),
            mode: create.mode(),
            size_bytes: create.size_bytes(),
            fd: fd.as_raw_fd(),
        })
    });
    Ok(fd)
}

#[cfg(not(test))]
fn umount_dev_syscall(target: &CStr) -> Result<(), SysError> {
    sys::umount_detach_at(target)
}

/// dry-run: `umount2(2)` を呼ばず、解決した対象を記録する。
#[cfg(test)]
fn umount_dev_syscall(target: &CStr) -> Result<(), SysError> {
    let resolved = std::fs::read_link(target.to_string_lossy().as_ref())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    tests::EVENTS.with(|e| e.borrow_mut().push(tests::Event::Umount(resolved)));
    Ok(())
}

#[cfg(not(test))]
fn observe_dev_mount(
    before: &OwnedFd,
    after: &OwnedFd,
    own: &OwnedFd,
) -> Result<MountObservation, ExecError> {
    Ok(MountObservation {
        magic: sys::fs_type(after.as_fd())
            .map_err(|e| ExecError::from_sys(e, STAGE, "fstatfs(/dev)"))?,
        before_mnt_id: super::fd_mount_id(before, STAGE)?,
        after_mnt_id: super::fd_mount_id(after, STAGE)?,
        own_mnt_id: super::fd_mount_id(own, STAGE)?,
    })
}

/// dry-run: 既定は「別マウントの tmpfs で自分のマウント」を観測したことにする。`OBSERVE_SCRIPT` で異常値を
/// 差し込める（実機の検証は結合試験で行う）。
#[cfg(test)]
fn observe_dev_mount(
    _before: &OwnedFd,
    _after: &OwnedFd,
    _own: &OwnedFd,
) -> Result<MountObservation, ExecError> {
    Ok(tests::OBSERVE_SCRIPT
        .with(|s| s.borrow_mut().take())
        .unwrap_or(MountObservation {
            magic: sys::TMPFS_MAGIC,
            before_mnt_id: 1,
            after_mnt_id: 2,
            own_mnt_id: 2,
        }))
}

#[cfg(not(test))]
fn mount_devpts_syscall(
    target_dir: BorrowedFd<'_>,
    create: sys::DevptsCreate,
) -> Result<OwnedFd, SysError> {
    sys::mount_devpts_on(target_dir, create)
}

/// dry-run: 新マウント API を呼ばず、(付け替え先の実体・`gid`・attr フラグ・返す fd) を記録し、付け替え先の
/// fd の複製を「自分のマウント」として返す。`DEVPTS_MOUNT_SCRIPT` に積んだ失敗を先に返せる。
#[cfg(test)]
fn mount_devpts_syscall(
    target_dir: BorrowedFd<'_>,
    create: sys::DevptsCreate,
) -> Result<OwnedFd, SysError> {
    let scripted = tests::DEVPTS_MOUNT_SCRIPT.with(|s| s.borrow_mut().take());
    if let Some(e) = scripted {
        return Err(e);
    }
    let resolved = std::fs::read_link(fd_magic_path(target_dir.as_raw_fd()))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let fd = target_dir
        .try_clone_to_owned()
        .map_err(|_| SysError::Os(sys::EBADF))?;
    tests::EVENTS.with(|e| {
        e.borrow_mut().push(tests::Event::MountDevpts {
            target: resolved,
            gid: create.gid.value(),
            attr_bits: create.attr_bits(),
            fd: fd.as_raw_fd(),
        })
    });
    Ok(fd)
}

#[cfg(not(test))]
fn observe_pts_mount(
    before: &OwnedFd,
    after: &OwnedFd,
    own: &OwnedFd,
) -> Result<MountObservation, ExecError> {
    Ok(MountObservation {
        magic: sys::fs_type(after.as_fd())
            .map_err(|e| ExecError::from_sys(e, STAGE, "fstatfs(/dev/pts)"))?,
        before_mnt_id: super::fd_mount_id(before, STAGE)?,
        after_mnt_id: super::fd_mount_id(after, STAGE)?,
        own_mnt_id: super::fd_mount_id(own, STAGE)?,
    })
}

/// dry-run: 既定は「別マウントの devpts で自分のマウント」を観測したことにする。`OBSERVE_PTS_SCRIPT` で異常値を
/// 差し込める（実機の検証は結合試験で行う）。
#[cfg(test)]
fn observe_pts_mount(
    _before: &OwnedFd,
    _after: &OwnedFd,
    _own: &OwnedFd,
) -> Result<MountObservation, ExecError> {
    Ok(tests::OBSERVE_PTS_SCRIPT
        .with(|s| s.borrow_mut().take())
        .unwrap_or(MountObservation {
            magic: sys::DEVPTS_MAGIC,
            before_mnt_id: 1,
            after_mnt_id: 2,
            own_mnt_id: 2,
        }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    type Call = (String, u32, u32, u32);

    /// dry-run が順序つきで記録する 1 件の副作用（テストスレッドごと）。
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum Event {
        /// tmpfs のマウント（`target` は付け替え先の解決パス、`fd` は返したマウント fd の raw 値）。
        MountDev {
            target: String,
            attr_bits: u32,
            mode: u32,
            size_bytes: u64,
            fd: i32,
        },
        Mknod {
            dirfd: i32,
            name: String,
            major: u32,
            minor: u32,
            mode: u32,
        },
        Symlink {
            dirfd: i32,
            name: String,
            target: String,
        },
        /// `mkdirat`（`pts`。`dev` の作成は記録しない）。
        Mkdir { dirfd: i32, name: String },
        /// devpts のマウント（`target` は付け替え先の解決パス、`fd` は返したマウント fd の raw 値）。
        MountDevpts {
            target: String,
            gid: Option<u32>,
            attr_bits: u32,
            fd: i32,
        },
        /// `gid=` を省いたときの構造化ログの出力。
        GidOmittedLog,
        /// `umount2(MNT_DETACH)`（解決した対象パス）。
        Umount(String),
        /// rootless 経路: ホストの `/dev/<名前>` を `O_PATH|O_NOFOLLOW` で開いた。
        OpenHostNode { name: String },
        /// rootless 経路: 開いたホストのノードを fd の `fstat` で照合した。
        VerifyHostNode { name: String },
        /// rootless 経路: bind 先の空ファイルを `O_EXCL` で作った。
        CreateBindTarget { name: String },
        /// rootless 経路: `open_tree` でホストのノードを複製した。
        OpenTree { name: String },
        /// rootless 経路: `move_mount` で空ファイルの上へ載せた。
        MoveMount { name: String },
        /// rootless 経路: 載せた後に名前を開き直して再確認した。
        RecheckBound { name: String },
        /// 後始末でこの呼び出しが作った空ファイルを消した。
        RemoveBindTarget { name: String },
        /// rootless 経路: CDI のノードの宛先の親ディレクトリを作った（`dev` からのパス）。
        MkdirCdi { path: String },
        /// 後始末で CDI の宛先のためにこの呼び出しが作った空ディレクトリを消した（`dev` からのパス）。
        RemoveCdiDir { path: String },
    }

    thread_local! {
        pub(super) static EVENTS: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) };
        /// dry-run の mknod が次に返す結果（先頭から消費。空なら `Ok`）。
        pub(super) static MKNOD_SCRIPT: RefCell<Vec<Result<(), SysError>>> =
            const { RefCell::new(Vec::new()) };
        /// dry-run のマウントが次に返す失敗（消費される）。
        pub(super) static MOUNT_SCRIPT: RefCell<Option<SysError>> = const { RefCell::new(None) };
        /// dry-run の事後観測が次に返す値（消費される。無ければ正常値）。
        pub(super) static OBSERVE_SCRIPT: RefCell<Option<MountObservation>> =
            const { RefCell::new(None) };
        /// dry-run の devpts マウントが次に返す失敗（消費される）。
        pub(super) static DEVPTS_MOUNT_SCRIPT: RefCell<Option<SysError>> =
            const { RefCell::new(None) };
        /// dry-run の devpts 事後観測が次に返す値（消費される。無ければ正常値）。
        pub(super) static OBSERVE_PTS_SCRIPT: RefCell<Option<MountObservation>> =
            const { RefCell::new(None) };
        /// ホストの `/dev` として開く一時ディレクトリ（`None` なら実 `/dev` を開く）。
        pub(super) static HOST_DEV_SCRIPT: RefCell<Option<PathBuf>> =
            const { RefCell::new(None) };
        /// ホストのノードの照合が次に返す拒否（先頭から消費。空なら実際の照合）。
        pub(super) static VERIFY_SCRIPT: RefCell<Vec<sys::DeviceNodeError>> =
            const { RefCell::new(Vec::new()) };
        /// `open_tree` が次に返す結果（先頭から消費。空なら `Ok`）。
        pub(super) static OPEN_TREE_SCRIPT: RefCell<Vec<Result<(), SysError>>> =
            const { RefCell::new(Vec::new()) };
        /// `move_mount` が次に返す結果（先頭から消費。空なら `Ok`）。
        pub(super) static MOVE_MOUNT_SCRIPT: RefCell<Vec<Result<(), SysError>>> =
            const { RefCell::new(Vec::new()) };
        /// bind 後の再確認が次に観測する値（先頭から消費。空なら正常値）。
        pub(super) static OBSERVE_BOUND_SCRIPT: RefCell<Vec<BoundObservation>> =
            const { RefCell::new(Vec::new()) };
    }

    /// 記録とスクリプトをすべて消し、記録済みの `mknodat` 呼び出しを返す。
    fn take_calls() -> Vec<Call> {
        MKNOD_SCRIPT.with(|s| s.borrow_mut().clear());
        MOUNT_SCRIPT.with(|s| *s.borrow_mut() = None);
        OBSERVE_SCRIPT.with(|s| *s.borrow_mut() = None);
        DEVPTS_MOUNT_SCRIPT.with(|s| *s.borrow_mut() = None);
        OBSERVE_PTS_SCRIPT.with(|s| *s.borrow_mut() = None);
        HOST_DEV_SCRIPT.with(|s| *s.borrow_mut() = None);
        VERIFY_SCRIPT.with(|s| s.borrow_mut().clear());
        OPEN_TREE_SCRIPT.with(|s| s.borrow_mut().clear());
        MOVE_MOUNT_SCRIPT.with(|s| s.borrow_mut().clear());
        OBSERVE_BOUND_SCRIPT.with(|s| s.borrow_mut().clear());
        take_events()
            .into_iter()
            .filter_map(|e| match e {
                Event::Mknod {
                    name,
                    major,
                    minor,
                    mode,
                    ..
                } => Some((name, major, minor, mode)),
                _ => None,
            })
            .collect()
    }

    fn take_events() -> Vec<Event> {
        EVENTS.with(|c| std::mem::take(&mut *c.borrow_mut()))
    }

    fn run_at(root: BorrowedFd<'_>) -> Result<DeviceReport, ExecError> {
        create_default_devices_at(root, &|_| Ok(false), DevptsGidSource::Rootful)
    }

    /// `.0` は guard と同じパス（`t.0.join(..)` 用）。削除は guard の drop が行う（#1298）。
    struct Tmp(
        PathBuf,
        #[allow(dead_code)] crate::test_support::TestTempDir,
    );

    impl Tmp {
        fn new(label: &str) -> Self {
            let guard = crate::test_support::TestTempDir::new(&format!("devices-{label}"))
                .expect("create exclusive temp dir");
            Self(guard.path().to_path_buf(), guard)
        }
    }

    fn open_root(path: &Path) -> OwnedFd {
        use std::os::unix::ffi::OsStrExt as _;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        sys::open_dir_path_nofollow(None, &c).unwrap()
    }

    /// CORE-1: 作成対象は OCI default devices の 6 種で、major/minor/モードが具体値と一致する。
    #[test]
    fn core1_default_device_table_is_exact() {
        let got: Vec<_> = DEFAULT_DEVICES
            .iter()
            .map(|d| (d.name.to_str().unwrap(), d.major, d.minor, d.mode))
            .collect();
        assert_eq!(
            got,
            vec![
                ("null", 1, 3, 0o666),
                ("zero", 1, 5, 0o666),
                ("full", 1, 7, 0o666),
                ("random", 1, 8, 0o666),
                ("urandom", 1, 9, 0o666),
                ("tty", 5, 0, 0o666),
            ]
        );
    }

    /// CORE-1・#1297: default symlink は OCI の 4 本で、名前は `dev` 直下の 1 要素。
    #[test]
    fn core1_default_link_table_is_exact() {
        let got: Vec<_> = DEFAULT_LINKS
            .iter()
            .map(|l| (l.name.to_str().unwrap(), l.target))
            .collect();
        assert_eq!(
            got,
            vec![
                ("fd", "/proc/self/fd"),
                ("stdin", "/proc/self/fd/0"),
                ("stdout", "/proc/self/fd/1"),
                ("stderr", "/proc/self/fd/2"),
            ]
        );
        for l in &DEFAULT_LINKS {
            let n = l.name.to_str().unwrap();
            assert!(!n.contains('/') && n != "." && n != "..", "{n}");
        }
    }

    /// CORE-1・#1297: `dev` の無い rootfs に symlink 4 本が期待する参照先で作られる。
    #[test]
    fn core1_devices_create_default_links() {
        take_calls();
        let t = Tmp::new("links");
        let report = run_at(open_root(&t.0).as_fd()).unwrap();
        assert_eq!(report.links.len(), 4);
        for (o, (n, tg)) in report.links.iter().zip([
            ("fd", "/proc/self/fd"),
            ("stdin", "/proc/self/fd/0"),
            ("stdout", "/proc/self/fd/1"),
            ("stderr", "/proc/self/fd/2"),
        ]) {
            assert_eq!(
                (o.name, o.target, o.status),
                (n, tg, DeviceLinkStatus::Created)
            );
            let p = t.0.join("dev").join(n);
            assert!(
                std::fs::symlink_metadata(&p)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(std::fs::read_link(&p).unwrap(), PathBuf::from(tg));
        }
        take_calls();
    }

    /// CORE-1・#1297: 期待どおりの既存 symlink は `AlreadyPresent` で受け入れ、変更しない。
    #[test]
    fn core1_devices_links_already_present_are_accepted() {
        take_calls();
        let t = Tmp::new("links-present");
        std::fs::create_dir(t.0.join("dev")).unwrap();
        for l in &DEFAULT_LINKS {
            let n = l.name.to_str().unwrap();
            std::os::unix::fs::symlink(l.target, t.0.join("dev").join(n)).unwrap();
        }
        let report = run_at(open_root(&t.0).as_fd()).unwrap();
        assert!(
            report
                .links
                .iter()
                .all(|o| o.status == DeviceLinkStatus::AlreadyPresent)
        );
        assert_eq!(
            std::fs::read_link(t.0.join("dev/stdout")).unwrap(),
            PathBuf::from("/proc/self/fd/1")
        );
        take_calls();
    }

    /// CORE-1・#1297: 別の参照先・末尾 `/` 違い・外へ向かう相対参照は上書きせず拒否し、辿らない。
    #[test]
    fn core1_devices_link_with_other_target_is_rejected() {
        for (label, target) in [
            ("other", "/proc/1/fd"),
            ("slash", "/proc/self/fd/"),
            ("escape", "../../outside"),
        ] {
            take_calls();
            let t = Tmp::new(&format!("link-{label}"));
            let outside = t.0.join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            let rootfs = t.0.join("root");
            std::fs::create_dir_all(rootfs.join("dev")).unwrap();
            std::os::unix::fs::symlink(target, rootfs.join("dev/fd")).unwrap();
            let err = run_at(open_root(&rootfs).as_fd()).unwrap_err();
            assert_eq!(err.code, ErrorCode::FailedPrecondition);
            assert_eq!(err.stage, IsolationStage::CreateDevices);
            assert_eq!(
                err.message,
                "the existing entry dev/fd is not a symlink to /proc/self/fd"
            );
            assert_eq!(
                std::fs::read_link(rootfs.join("dev/fd")).unwrap(),
                PathBuf::from(target)
            );
            assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
            take_calls();
        }
    }

    /// CORE-1・#1297: 既存エントリが通常ファイル・ディレクトリなら拒否し、内容を変えない。
    #[test]
    fn core1_devices_link_non_symlink_is_rejected() {
        take_calls();
        let t = Tmp::new("link-file");
        std::fs::create_dir_all(t.0.join("dev/fd")).unwrap();
        let err = run_at(open_root(&t.0).as_fd()).unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert!(t.0.join("dev/fd").is_dir());
        std::fs::remove_dir(t.0.join("dev/fd")).unwrap();
        std::fs::write(t.0.join("dev/stdin"), b"keep").unwrap();
        let err = run_at(open_root(&t.0).as_fd()).unwrap_err();
        assert_eq!(
            err.message,
            "the existing entry dev/stdin is not a symlink to /proc/self/fd/0"
        );
        assert_eq!(std::fs::read(t.0.join("dev/stdin")).unwrap(), b"keep");
        take_calls();
    }

    /// CORE-1: `dev` が無ければ rootfs 配下に作り、6 種すべてを `dev` fd 起点の 1 要素名で作る。
    #[test]
    fn core1_devices_create_missing_dev_dir() {
        take_calls();
        let t = Tmp::new("missing");
        let root = open_root(&t.0);
        let report = run_at(root.as_fd()).unwrap();
        assert!(t.0.join("dev").is_dir());
        assert_eq!(report.nodes.len(), 6);
        assert_eq!(report.links.len(), 4);
        assert!(
            report
                .nodes
                .iter()
                .all(|n| n.status == DeviceNodeStatus::Created)
        );
        let want: Vec<Call> = vec![
            ("null".into(), 1, 3, 0o666),
            ("zero".into(), 1, 5, 0o666),
            ("full".into(), 1, 7, 0o666),
            ("random".into(), 1, 8, 0o666),
            ("urandom".into(), 1, 9, 0o666),
            ("tty".into(), 5, 0, 0o666),
        ];
        assert_eq!(take_calls(), want);
    }

    /// CORE-1: `dev` がホスト側ディレクトリへの symlink なら違反記録付きで拒否し、mknod は 0 回。
    #[test]
    fn core1_devices_reject_symlinked_dev() {
        take_calls();
        let t = Tmp::new("symlink");
        let outside = t.0.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let rootfs = t.0.join("root");
        std::fs::create_dir_all(&rootfs).unwrap();
        std::os::unix::fs::symlink(&outside, rootfs.join("dev")).unwrap();
        let err = run_at(open_root(&rootfs).as_fd()).unwrap_err();
        assert_eq!(err.stage, IsolationStage::CreateDevices);
        let v = err.violation.as_ref().expect("violation record");
        assert_eq!(v.reason.as_str(), "path_symlink_or_not_directory");
        assert_eq!(v.behavior_id, "CORE-1");
        assert_eq!(
            v.subject.as_ref().map(|s| s.as_str().to_string()),
            Some(format!("{}/dev", rootfs.display()))
        );
        assert_eq!(take_calls(), Vec::<Call>::new());
        // dev 検証で失敗するため symlink 作成には進まず、外には 1 本も作られない。
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
    }

    /// CORE-1: `dev` が通常ファイルでも同様に拒否する。
    #[test]
    fn core1_devices_reject_dev_regular_file() {
        take_calls();
        let t = Tmp::new("file");
        std::fs::write(t.0.join("dev"), b"x").unwrap();
        let err = run_at(open_root(&t.0).as_fd()).unwrap_err();
        assert_eq!(err.stage, IsolationStage::CreateDevices);
        assert_eq!(
            err.violation.as_ref().unwrap().reason.as_str(),
            "path_symlink_or_not_directory"
        );
        assert_eq!(take_calls(), Vec::<Call>::new());
    }

    /// CORE-1: `EEXIST` の既存エントリが通常ファイルなら拒否し、内容を変えない。
    #[test]
    fn core1_devices_eexist_regular_file_is_rejected() {
        take_calls();
        let t = Tmp::new("eexist");
        std::fs::create_dir(t.0.join("dev")).unwrap();
        std::fs::write(t.0.join("dev/null"), b"keep").unwrap();
        MKNOD_SCRIPT.with(|s| *s.borrow_mut() = vec![Err(SysError::Os(sys::EEXIST))]);
        let err = run_at(open_root(&t.0).as_fd()).unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(err.stage, IsolationStage::CreateDevices);
        assert_eq!(std::fs::read(t.0.join("dev/null")).unwrap(), b"keep");
        assert_eq!(take_calls().len(), 1);
    }

    /// CORE-1: `EEXIST` の既存エントリが symlink でも（辿らず）拒否する。
    #[test]
    fn core1_devices_eexist_symlink_is_rejected() {
        take_calls();
        let t = Tmp::new("eexist-link");
        std::fs::create_dir(t.0.join("dev")).unwrap();
        std::os::unix::fs::symlink("/dev/null", t.0.join("dev/null")).unwrap();
        MKNOD_SCRIPT.with(|s| *s.borrow_mut() = vec![Err(SysError::Os(sys::EEXIST))]);
        let err = run_at(open_root(&t.0).as_fd()).unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        take_calls();
    }

    /// CORE-1: 既存ノード検証は、文字デバイス・`rdev`・モード 0666 がすべて一致したときだけ通る。
    #[test]
    fn core1_devices_existing_node_check_is_exact() {
        let d = &DEFAULT_DEVICES[0];
        assert!(check_existing_node(true, 0x103, 0o666, d).is_ok());
        for (is_char, rdev, mode) in [
            (false, 0x103, 0o666),
            (true, 0x105, 0o666),
            (true, 0x103, 0o600),
        ] {
            let err = check_existing_node(is_char, rdev, mode, d).unwrap_err();
            assert_eq!(err.code, ErrorCode::FailedPrecondition);
            assert_eq!(err.stage, IsolationStage::CreateDevices);
            assert_eq!(
                err.message,
                "the existing entry dev/null is not the expected character device 1:3 with mode 666"
            );
        }
    }

    /// CORE-1: rootful の `mknod` が `EPERM` なら `PermissionDenied`（段 `CreateDevices`）で fail-closed
    /// （rootless 経路へは縮退しない。rootless は #1660 で bind 供給になった）。
    #[test]
    fn core1_devices_eperm_fails_closed() {
        take_calls();
        let t = Tmp::new("eperm");
        MKNOD_SCRIPT.with(|s| *s.borrow_mut() = vec![Err(SysError::Os(sys::EPERM))]);
        let err = run_at(open_root(&t.0).as_fd()).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert_eq!(err.stage, IsolationStage::CreateDevices);
        assert!(err.violation.is_none());
        assert_eq!(take_calls().len(), 1);
    }

    /// CORE-1: 作成直後の検証は、文字デバイスかつ `rdev` 一致のときだけ通る。
    #[test]
    fn core1_devices_verify_rejects_swapped_node() {
        let d = &DEFAULT_DEVICES[0];
        assert!(check_created_node(true, 0x103, d).is_ok());
        for (is_char, rdev) in [(false, 0x103), (true, 0x105)] {
            let err = check_created_node(is_char, rdev, d).unwrap_err();
            assert_eq!(err.code, ErrorCode::FailedPrecondition);
            assert_eq!(err.stage, IsolationStage::CreateDevices);
            assert_eq!(
                err.message,
                "the device node null was replaced right after creation"
            );
        }
    }

    fn count<F: Fn(&Event) -> bool>(events: &[Event], f: F) -> usize {
        events.iter().filter(|e| f(e)).count()
    }

    /// CORE-1・SEC-1・#1653: `dev` に tmpfs を載せてからノード 6 種・symlink 4 本を、マウントのルート fd
    /// 起点で作る（`dev` を開いた fd や名前の開き直しではない）。
    #[test]
    fn core1_1653_dev_tmpfs_then_nodes_then_links_from_mount_fd() {
        take_calls();
        let t = Tmp::new("order");
        let report = run_at(open_root(&t.0).as_fd()).unwrap();
        let events = take_events();
        let Some(Event::MountDev {
            target,
            attr_bits,
            mode,
            size_bytes,
            fd,
        }) = events.first().cloned()
        else {
            panic!("first event must be the tmpfs mount: {events:?}");
        };
        assert_eq!(target, format!("{}/dev", t.0.display()));
        assert_eq!(attr_bits, 0x22);
        assert_eq!(mode, 0o755);
        assert_eq!(size_bytes, 67_108_864);
        let names: Vec<_> = events
            .iter()
            .skip(1)
            .map(|e| match e {
                Event::Mknod { dirfd, name, .. } => (*dirfd, format!("mknod {name}")),
                Event::Symlink {
                    dirfd,
                    name,
                    target,
                } => (*dirfd, format!("symlink {name} {target}")),
                Event::Mkdir { dirfd, name } => (*dirfd, format!("mkdir {name}")),
                // devpts のマウントは dirfd を持たない（付け替え先の実体は専用のテストで照合する）ため、
                // ここでは順序だけを見る。
                Event::MountDevpts { .. } => (fd, "mount devpts".to_owned()),
                other => panic!("unexpected event {other:?}"),
            })
            .collect();
        assert_eq!(
            names.iter().map(|(_, n)| n.as_str()).collect::<Vec<_>>(),
            vec![
                "mknod null",
                "mknod zero",
                "mknod full",
                "mknod random",
                "mknod urandom",
                "mknod tty",
                "symlink fd /proc/self/fd",
                "symlink stdin /proc/self/fd/0",
                "symlink stdout /proc/self/fd/1",
                "symlink stderr /proc/self/fd/2",
                "mkdir pts",
                "mount devpts",
                "symlink ptmx pts/ptmx",
            ]
        );
        assert!(names.iter().all(|(d, _)| *d == fd), "dirfd must be {fd}");
        assert_eq!(count(&events, |e| matches!(e, Event::Umount(_))), 0);
        assert!(
            report
                .nodes
                .iter()
                .all(|n| n.status == DeviceNodeStatus::Created)
        );
        assert!(
            report
                .links
                .iter()
                .all(|l| l.status == DeviceLinkStatus::Created)
        );
    }

    /// CORE-1・#1653: `dev` が symlink・通常ファイルなら何もマウントせず拒否する。
    #[test]
    fn core1_1653_symlinked_or_file_dev_is_rejected_without_mount() {
        for as_symlink in [true, false] {
            take_calls();
            let t = Tmp::new("reject");
            let outside = t.0.join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            let rootfs = t.0.join("root");
            std::fs::create_dir_all(&rootfs).unwrap();
            if as_symlink {
                std::os::unix::fs::symlink(&outside, rootfs.join("dev")).unwrap();
            } else {
                std::fs::write(rootfs.join("dev"), b"keep").unwrap();
            }
            let err = run_at(open_root(&rootfs).as_fd()).unwrap_err();
            assert_eq!(err.stage, IsolationStage::CreateDevices);
            let v = err.violation.as_ref().expect("violation record");
            assert_eq!(v.reason.as_str(), "path_symlink_or_not_directory");
            assert_eq!(v.behavior_id, "CORE-1");
            assert_eq!(take_events(), Vec::<Event>::new());
            assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
            if !as_symlink {
                assert_eq!(std::fs::read(rootfs.join("dev")).unwrap(), b"keep");
            }
        }
    }

    /// CORE-1・#1653: マウント後にノード作成が失敗したら自分のマウントを外し、自分で作った `dev` を消す。
    #[test]
    fn core1_1653_failure_after_mount_unmounts_and_removes_created_dev() {
        take_calls();
        let t = Tmp::new("rollback");
        MKNOD_SCRIPT.with(|s| {
            *s.borrow_mut() = vec![Ok(()), Ok(()), Err(SysError::Os(sys::EPERM))];
        });
        let err = run_at(open_root(&t.0).as_fd()).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert_eq!(err.stage, IsolationStage::CreateDevices);
        let events = take_events();
        assert_eq!(
            events.last(),
            Some(&Event::Umount(format!("{}/dev", t.0.display())))
        );
        assert_eq!(count(&events, |e| matches!(e, Event::Umount(_))), 1);
        assert!(!t.0.join("dev").exists());
        take_calls();
    }

    /// CORE-1・#1653: 作成後に `dev` が別ディレクトリへ差し替えられたら、後始末は差し替え後を消さず残す。
    #[test]
    fn core1_1653_rollback_keeps_swapped_dev() {
        let t = Tmp::new("swapped");
        std::fs::create_dir(t.0.join("dev")).unwrap();
        let root = open_root(&t.0);
        let created = sys::open_dir_path_nofollow(Some(root.as_fd()), c"dev").unwrap();
        let state = DevState {
            created_dev: Some(created),
            mounted: None,
            pts: PtsState::default(),
            binds: Vec::new(),
            dirs: Vec::new(),
        };
        std::fs::rename(t.0.join("dev"), t.0.join("dev-moved")).unwrap();
        std::fs::create_dir(t.0.join("dev")).unwrap();
        roll_back_dev(root.as_fd(), &state);
        assert!(t.0.join("dev").is_dir());
        assert!(t.0.join("dev-moved").is_dir());
    }

    /// CORE-1・#1653: `dev` が作成時と同じ inode のままなら後始末で消す。
    #[test]
    fn core1_1653_rollback_removes_same_dev() {
        let t = Tmp::new("same");
        std::fs::create_dir(t.0.join("dev")).unwrap();
        let root = open_root(&t.0);
        let created = sys::open_dir_path_nofollow(Some(root.as_fd()), c"dev").unwrap();
        let state = DevState {
            created_dev: Some(created),
            mounted: None,
            pts: PtsState::default(),
            binds: Vec::new(),
            dirs: Vec::new(),
        };
        roll_back_dev(root.as_fd(), &state);
        assert!(!t.0.join("dev").exists());
    }

    /// CORE-1・#1653: 既存の `dev`（内容あり）は、失敗してもマウントを外すだけで消さない。
    #[test]
    fn core1_1653_failure_keeps_preexisting_dev() {
        take_calls();
        let t = Tmp::new("keep");
        std::fs::create_dir(t.0.join("dev")).unwrap();
        std::fs::write(t.0.join("dev/keep"), b"data").unwrap();
        MKNOD_SCRIPT.with(|s| *s.borrow_mut() = vec![Err(SysError::Os(sys::EPERM))]);
        run_at(open_root(&t.0).as_fd()).unwrap_err();
        let events = take_events();
        assert_eq!(count(&events, |e| matches!(e, Event::Umount(_))), 1);
        assert_eq!(std::fs::read(t.0.join("dev/keep")).unwrap(), b"data");
        take_calls();
    }

    /// CORE-1・SEC-1・#1653: 事後検証（tmpfs でない・自分のマウントでない）に通らなければ拒否して巻き戻す。
    #[test]
    fn core1_1653_post_verification_failure_rolls_back() {
        for (obs, msg) in [
            (
                MountObservation {
                    magic: 0xEF53,
                    before_mnt_id: 1,
                    after_mnt_id: 2,
                    own_mnt_id: 2,
                },
                "the mount at /dev is not tmpfs after mount",
            ),
            (
                MountObservation {
                    magic: sys::TMPFS_MAGIC,
                    before_mnt_id: 1,
                    after_mnt_id: 2,
                    own_mnt_id: 3,
                },
                "the mount at /dev is not the mount created by this call",
            ),
        ] {
            take_calls();
            let t = Tmp::new("postverify");
            OBSERVE_SCRIPT.with(|s| *s.borrow_mut() = Some(obs));
            let err = run_at(open_root(&t.0).as_fd()).unwrap_err();
            assert_eq!(err.code, ErrorCode::FailedPrecondition);
            assert_eq!(err.stage, IsolationStage::CreateDevices);
            assert_eq!(err.message, msg);
            let events = take_events();
            assert_eq!(count(&events, |e| matches!(e, Event::Mknod { .. })), 0);
            assert_eq!(count(&events, |e| matches!(e, Event::Umount(_))), 1);
            assert!(!t.0.join("dev").exists());
        }
    }

    /// CORE-1・#1653: 新マウント API 未対応は `Unimplemented` で拒否し、マウントしていないので外さない。
    #[test]
    fn core1_1653_mount_unsupported_is_unimplemented() {
        take_calls();
        let t = Tmp::new("unsupported");
        MOUNT_SCRIPT.with(|s| *s.borrow_mut() = Some(SysError::Unsupported));
        let err = run_at(open_root(&t.0).as_fd()).unwrap_err();
        assert_eq!(err.code, ErrorCode::Unimplemented);
        assert_eq!(err.stage, IsolationStage::CreateDevices);
        assert_eq!(take_events(), Vec::<Event>::new());
        assert!(!t.0.join("dev").exists());
        take_calls();
    }

    /// CORE-1・#1653: shared な `dev`・固定後に改名された `dev` はマウント前に拒否する。
    #[test]
    fn core1_1653_shared_or_moved_dev_is_rejected_before_mount() {
        take_calls();
        let t = Tmp::new("shared");
        let err = create_default_devices_at(
            open_root(&t.0).as_fd(),
            &|_| Ok(true),
            DevptsGidSource::Rootful,
        )
        .unwrap_err();
        assert_eq!(
            err.violation.as_ref().unwrap().reason.as_str(),
            "target_on_shared_mount"
        );
        assert_eq!(take_events(), Vec::<Event>::new());
        assert!(!t.0.join("dev").exists());

        let t = Tmp::new("moved");
        let dev = t.0.join("dev");
        let moved = t.0.join("dev-moved");
        let err = create_default_devices_at(
            open_root(&t.0).as_fd(),
            &|_| {
                std::fs::rename(&dev, &moved).unwrap();
                Ok(false)
            },
            DevptsGidSource::Rootful,
        )
        .unwrap_err();
        assert_eq!(
            err.violation.as_ref().unwrap().reason.as_str(),
            "target_moved"
        );
        assert_eq!(take_events(), Vec::<Event>::new());
        take_calls();
    }

    /// CORE-1・SEC-5・#1656: devpts の `gid=` の決定（rootful は 5、rootless は gid 5 が写像されたときだけ 5）。
    #[test]
    fn core1_sec5_1656_devpts_gid_decision_is_exact() {
        use crate::exec::IdMapping;
        let map = |entries: Vec<(u32, u32, u32)>| {
            IdMapSet::new(
                entries
                    .into_iter()
                    .map(|(container_id, host_id, count)| IdMapping {
                        container_id,
                        host_id,
                        count,
                    })
                    .collect(),
            )
            .unwrap()
        };
        assert_eq!(devpts_gid(DevptsGidSource::Rootful), sys::DevptsGid::Tty);
        // 範囲写像でコンテナ 1..65537 が写る → 5 は写像される。
        let ranged = map(vec![(0, 1000, 1), (1, 100_000, 65_536)]);
        assert_eq!(
            devpts_gid(DevptsGidSource::Rootless(&ranged)),
            sys::DevptsGid::Tty
        );
        // 単一 ID の写像（コンテナ 0 のみ）→ 5 は写像されない。
        let single = crate::rootless::single_id_mapping(1000).unwrap();
        assert_eq!(
            devpts_gid(DevptsGidSource::Rootless(&single)),
            sys::DevptsGid::Omitted
        );
        // 境界: 1..=4 までなら 5 は範囲外、5 だけを別行で写せば範囲内。
        let short = map(vec![(0, 1000, 1), (1, 100_000, 4)]);
        assert_eq!(
            devpts_gid(DevptsGidSource::Rootless(&short)),
            sys::DevptsGid::Omitted
        );
        let only5 = map(vec![(0, 1000, 1), (5, 200_005, 1)]);
        assert_eq!(
            devpts_gid(DevptsGidSource::Rootless(&only5)),
            sys::DevptsGid::Tty
        );
    }

    /// CORE-1・#1656: `gid=` を省いたときの構造化ログはバイト単位で固定（固定の語彙と数値だけ）。
    #[test]
    fn core1_1656_gid_omitted_log_line_is_exact() {
        assert_eq!(
            devpts_gid_omitted_log_line(),
            "{\"event\":\"devpts_gid_omitted\",\"container_gid\":5,\"reason\":\"rootless_gid_unmapped\"}"
        );
    }

    /// CORE-1・SEC-1・OCI-4・#1656: tmpfs → ノード → symlink の後に `pts` を作り、devpts を載せ、
    /// 最後に `ptmx` → `pts/ptmx` を `/dev` のマウント fd 起点で作る。
    #[test]
    fn core1_oci4_1656_order_mkdir_pts_then_devpts_then_ptmx() {
        take_calls();
        let t = Tmp::new("pts-order");
        let report = run_at(open_root(&t.0).as_fd()).unwrap();
        let events = take_events();
        let Some(Event::MountDev { fd, .. }) = events.first().cloned() else {
            panic!("first event must be the tmpfs mount: {events:?}");
        };
        let tail = &events[events.len() - 3..];
        assert_eq!(
            tail[0],
            Event::Mkdir {
                dirfd: fd,
                name: "pts".into()
            }
        );
        let Event::MountDevpts {
            target,
            gid,
            attr_bits,
            ..
        } = tail[1].clone()
        else {
            panic!("devpts mount must follow mkdir: {tail:?}");
        };
        assert_eq!(target, format!("{}/dev/pts", t.0.display()));
        assert_eq!(gid, Some(5));
        assert_eq!(attr_bits, 0xA);
        assert_eq!(
            tail[2],
            Event::Symlink {
                dirfd: fd,
                name: "ptmx".into(),
                target: "pts/ptmx".into()
            }
        );
        assert_eq!(count(&events, |e| matches!(e, Event::Umount(_))), 0);
        assert_eq!(count(&events, |e| matches!(e, Event::GidOmittedLog)), 0);
        assert_eq!(report.devpts.gid, Some(5));
        assert_eq!(report.devpts.pts_dir, DevptsDirStatus::Created);
        assert_eq!(report.devpts.ptmx.name, "ptmx");
        assert_eq!(report.devpts.ptmx.target, "pts/ptmx");
        assert_eq!(report.devpts.ptmx.status, DeviceLinkStatus::Created);
        assert_eq!(
            std::fs::read_link(t.0.join("dev/ptmx")).unwrap(),
            PathBuf::from("pts/ptmx")
        );
        assert!(t.0.join("dev/pts").is_dir());
    }

    /// CORE-1・SEC-5・#1656: gid 5 が写像されない rootless では `gid=` を渡さず、構造化ログを 1 件出す。
    #[test]
    fn core1_sec5_1656_unmapped_gid_omits_gid_and_logs_once() {
        take_calls();
        let t = Tmp::new("pts-nogid");
        let single = crate::rootless::single_id_mapping(1000).unwrap();
        let report = create_default_devices_at(
            open_root(&t.0).as_fd(),
            &|_| Ok(false),
            DevptsGidSource::Rootless(&single),
        )
        .unwrap();
        let events = take_events();
        assert_eq!(report.devpts.gid, None);
        let gids: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                Event::MountDevpts { gid, .. } => Some(*gid),
                _ => None,
            })
            .collect();
        assert_eq!(gids, vec![None]);
        assert_eq!(count(&events, |e| matches!(e, Event::GidOmittedLog)), 1);
    }

    /// CORE-1・SEC-1・#1656: 既存の `ptmx` が別の参照先・通常ファイルなら上書きも unlink もせず拒否し、
    /// 載せた devpts と作った `pts` だけを巻き戻す。
    #[test]
    fn core1_1656_existing_ptmx_other_target_or_file_is_rejected() {
        for (label, kind) in [("abs", 0), ("escape", 1), ("file", 2)] {
            take_calls();
            let t = Tmp::new(&format!("ptmx-{label}"));
            let outside = t.0.join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            let rootfs = t.0.join("root");
            std::fs::create_dir_all(rootfs.join("dev")).unwrap();
            let ptmx = rootfs.join("dev/ptmx");
            match kind {
                0 => std::os::unix::fs::symlink("/dev/pts/ptmx", &ptmx).unwrap(),
                1 => std::os::unix::fs::symlink("../outside", &ptmx).unwrap(),
                _ => std::fs::write(&ptmx, b"keep").unwrap(),
            }
            let err = run_at(open_root(&rootfs).as_fd()).unwrap_err();
            assert_eq!(err.code, ErrorCode::FailedPrecondition);
            assert_eq!(err.stage, IsolationStage::CreateDevices);
            assert_eq!(
                err.message,
                "the existing entry dev/ptmx is not a symlink to pts/ptmx"
            );
            match kind {
                0 => assert_eq!(
                    std::fs::read_link(&ptmx).unwrap(),
                    PathBuf::from("/dev/pts/ptmx")
                ),
                1 => assert_eq!(
                    std::fs::read_link(&ptmx).unwrap(),
                    PathBuf::from("../outside")
                ),
                _ => assert_eq!(std::fs::read(&ptmx).unwrap(), b"keep"),
            }
            assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
            let events = take_events();
            let umounts: Vec<_> = events
                .iter()
                .filter_map(|e| match e {
                    Event::Umount(p) => Some(p.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(
                umounts,
                vec![
                    format!("{}/dev/pts", rootfs.display()),
                    format!("{}/dev", rootfs.display())
                ]
            );
            // 自分が作った `pts` は消え、既存の `ptmx` は残る。
            assert!(!rootfs.join("dev/pts").exists());
        }
    }

    /// CORE-1・#1656: 期待どおりの既存 `ptmx` は `AlreadyPresent` で受け入れ、作成扱いにしない。
    #[test]
    fn core1_1656_existing_ptmx_exact_is_accepted() {
        take_calls();
        let t = Tmp::new("ptmx-present");
        std::fs::create_dir(t.0.join("dev")).unwrap();
        std::os::unix::fs::symlink("pts/ptmx", t.0.join("dev/ptmx")).unwrap();
        let report = run_at(open_root(&t.0).as_fd()).unwrap();
        assert_eq!(report.devpts.ptmx.status, DeviceLinkStatus::AlreadyPresent);
        take_calls();
    }

    /// CORE-1・SEC-1・#1656: devpts の事後検証（devpts でない）に通らなければ拒否し、devpts → `pts` →
    /// `/dev` の順で巻き戻す。無関係な既存エントリは残す。
    #[test]
    fn core1_1656_post_verification_failure_rolls_back_only_created() {
        take_calls();
        let t = Tmp::new("pts-postverify");
        std::fs::create_dir(t.0.join("dev")).unwrap();
        std::fs::write(t.0.join("dev/keep"), b"data").unwrap();
        OBSERVE_PTS_SCRIPT.with(|s| {
            *s.borrow_mut() = Some(MountObservation {
                magic: sys::TMPFS_MAGIC,
                before_mnt_id: 1,
                after_mnt_id: 2,
                own_mnt_id: 2,
            })
        });
        let err = run_at(open_root(&t.0).as_fd()).unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(err.stage, IsolationStage::CreateDevices);
        assert_eq!(
            err.message,
            "the mount at /dev/pts is not devpts after mount"
        );
        let events = take_events();
        assert_eq!(
            events[events.len() - 2..],
            [
                Event::Umount(format!("{}/dev/pts", t.0.display())),
                Event::Umount(format!("{}/dev", t.0.display())),
            ]
        );
        assert!(!t.0.join("dev/pts").exists());
        assert!(!t.0.join("dev/ptmx").exists());
        assert_eq!(std::fs::read(t.0.join("dev/keep")).unwrap(), b"data");
    }

    /// CORE-1・#1656: devpts の新マウント API 未対応は `Unimplemented`。作った `pts` は消え、devpts は
    /// 載っていないので外さない（`/dev` の tmpfs だけ外す）。
    #[test]
    fn core1_1656_devpts_unsupported_is_unimplemented() {
        take_calls();
        let t = Tmp::new("pts-unsupported");
        DEVPTS_MOUNT_SCRIPT.with(|s| *s.borrow_mut() = Some(SysError::Unsupported));
        let err = run_at(open_root(&t.0).as_fd()).unwrap_err();
        assert_eq!(err.code, ErrorCode::Unimplemented);
        assert_eq!(err.stage, IsolationStage::CreateDevices);
        let events = take_events();
        assert_eq!(
            events
                .iter()
                .filter_map(|e| match e {
                    Event::Umount(p) => Some(p.clone()),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            vec![format!("{}/dev", t.0.display())]
        );
        // `pts` は消える。`dev` 自体は dry-run で実体のある symlink 4 本が残るため消えない（実機では tmpfs ごと外れる）。
        assert!(!t.0.join("dev/pts").exists());
        take_calls();
    }

    /// CORE-1・SEC-1・#1656: 既存の `pts` が外側への symlink なら違反記録付きで拒否し、devpts を載せず、
    /// 外側に何も作らない。
    #[test]
    fn core1_1656_symlinked_pts_is_rejected() {
        take_calls();
        let t = Tmp::new("pts-symlink");
        let outside = t.0.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let rootfs = t.0.join("root");
        std::fs::create_dir_all(rootfs.join("dev")).unwrap();
        std::os::unix::fs::symlink(&outside, rootfs.join("dev/pts")).unwrap();
        let err = run_at(open_root(&rootfs).as_fd()).unwrap_err();
        assert_eq!(err.stage, IsolationStage::CreateDevices);
        assert_eq!(
            err.violation.as_ref().unwrap().reason.as_str(),
            "path_symlink_or_not_directory"
        );
        let events = take_events();
        assert_eq!(
            count(&events, |e| matches!(e, Event::MountDevpts { .. })),
            0
        );
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
        assert!(
            std::fs::symlink_metadata(rootfs.join("dev/pts"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    /// CORE-1・#1656: `ptmx` 作成後の失敗でも、自分が作った `ptmx` と `pts` は消え、既存の内容は残る。
    /// 差し替えられた `ptmx`（参照先が違う）は消さない。
    #[test]
    fn core1_1656_rollback_removes_created_ptmx_and_pts_only() {
        for swapped in [false, true] {
            let t = Tmp::new(&format!("pts-rollback-{swapped}"));
            std::fs::create_dir(t.0.join("dev")).unwrap();
            std::fs::write(t.0.join("dev/keep"), b"data").unwrap();
            let root = open_root(&t.0);
            let dev = sys::open_dir_path_nofollow(Some(root.as_fd()), c"dev").unwrap();
            sys::mkdir_at(dev.as_fd(), c"pts", 0o755).unwrap();
            let pts = sys::open_dir_path_nofollow(Some(dev.as_fd()), c"pts").unwrap();
            let target = if swapped { "elsewhere" } else { "pts/ptmx" };
            std::os::unix::fs::symlink(target, t.0.join("dev/ptmx")).unwrap();
            let state = DevState {
                created_dev: None,
                mounted: Some(dev),
                pts: PtsState {
                    created: Some(pts),
                    mounted: None,
                    ptmx_created: true,
                },
                binds: Vec::new(),
                dirs: Vec::new(),
            };
            roll_back_dev(root.as_fd(), &state);
            assert!(!t.0.join("dev/pts").exists());
            assert_eq!(std::fs::read(t.0.join("dev/keep")).unwrap(), b"data");
            assert_eq!(
                std::fs::symlink_metadata(t.0.join("dev/ptmx")).is_ok(),
                swapped,
                "swapped ptmx must be kept"
            );
            take_events();
        }
    }

    /// SUP-12・CORE-1: `/dev` 配下の宛先（既定の `/dev/shm`）を載せるには、同じ rootfs に
    /// 対する `create_default_devices` の結果を要求し、rootfs の `dev` が今もその tmpfs のルートであることを
    /// 確かめる。証跡なし・差し替え・不在・別の rootfs の結果は、何も作らずに `FailedPrecondition` で拒否する。
    #[test]
    fn sup12_core1_dev_shm_requires_device_report_of_same_dev() {
        use super::super::tmpfs::check_dev_order;
        use crate::tmpfs::{TmpfsMountSet, TmpfsMountSpec};
        let missing = "tmpfs mounts under /dev require create_default_devices to run first on the same rootfs";
        let mismatch = "the rootfs /dev is not the tmpfs mounted by create_default_devices";
        let expect_rejected = |e: ExecError, message: &str| {
            assert_eq!(e.code, ErrorCode::FailedPrecondition);
            assert_eq!(e.stage, IsolationStage::MountTmpfs);
            assert_eq!(e.message, message);
            assert!(e.violation.is_none());
        };
        let mut shm = TmpfsMountSet::new();
        shm.ensure_default_dev_shm().expect("default /dev/shm");
        let mut scratch = TmpfsMountSet::new();
        scratch
            .push(TmpfsMountSpec::new("/scratch", None).expect("spec"))
            .expect("push");

        let t = Tmp::new("order-evidence");
        let root = open_root(&t.0);
        // `/dev` 配下の宛先が無い集合は証跡を見ない。
        check_dev_order(root.as_fd(), &scratch, None).expect("no /dev destination");
        check_dev_order(root.as_fd(), &TmpfsMountSet::new(), None).expect("empty set");
        // 証跡なしは何も作らずに拒否する。
        expect_rejected(
            check_dev_order(root.as_fd(), &shm, None).expect_err("no evidence"),
            missing,
        );
        assert!(!t.0.join("dev").exists());

        let report = run_at(root.as_fd()).expect("default devices");
        take_events();
        check_dev_order(root.as_fd(), &shm, Some(&report)).expect("same /dev");

        // 別の rootfs の結果は通さない。
        let other = Tmp::new("order-evidence-other");
        let other_root = open_root(&other.0);
        let other_report = run_at(other_root.as_fd()).expect("other default devices");
        take_events();
        expect_rejected(
            check_dev_order(root.as_fd(), &shm, Some(&other_report)).expect_err("other rootfs"),
            mismatch,
        );

        // `dev` を差し替えたら通さない（逆順の配線・重ね掛けで覆われた場合も同じ判定になる）。
        std::fs::rename(t.0.join("dev"), t.0.join("dev-old")).unwrap();
        std::fs::create_dir(t.0.join("dev")).unwrap();
        expect_rejected(
            check_dev_order(root.as_fd(), &shm, Some(&report)).expect_err("replaced /dev"),
            mismatch,
        );
        // `dev` が無ければ通さない。
        std::fs::remove_dir(t.0.join("dev")).unwrap();
        expect_rejected(
            check_dev_order(root.as_fd(), &shm, Some(&report)).expect_err("missing /dev"),
            mismatch,
        );
    }

    /// crate の `src` 配下の `.rs` を再帰的に集め、`(src からの相対パス, 内容)` を返す（ソース走査の試験用）。
    fn crate_sources() -> Vec<(String, String)> {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stack = vec![src.clone()];
        let mut out = Vec::new();
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("read src dir") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let rel = path
                        .strip_prefix(&src)
                        .expect("under src")
                        .to_string_lossy()
                        .replace('\\', "/");
                    out.push((rel, std::fs::read_to_string(&path).expect("read source")));
                }
            }
        }
        out.sort();
        out
    }

    /// SEC-1・CORE-1: nodev なしの tmpfs を載せる `sys::mount_dev_tmpfs_on` の呼び出しは
    /// 本モジュールの 1 か所（[`target::DevMountTarget`] を受ける `mount_dev_tmpfs_syscall`）だけで、固定パラメータ
    /// `DevTmpfsCreate::new` も本モジュールと `sys` の単体テストからしか作られない。crate 内の別の箇所から
    /// 利用者の `--tmpfs` の行き先などへ nodev なしの tmpfs を載せる誤配線を、ソースの走査で機械的に検出する
    /// （Rust の可視性は兄弟モジュールへの限定を表せないため。plugin の `sys.rs` のソース照合と同じ方式）。
    #[test]
    fn sec1_core1_dev_tmpfs_mount_has_single_call_site() {
        // 走査する語を分割して書き、本試験の行自体が一致しないようにする。
        let call = concat!("mount_dev_tmpfs", "_on(");
        let create = concat!("DevTmpfsCreate", "::new()");
        let mut calls = Vec::new();
        let mut creates = Vec::new();
        for (rel, text) in crate_sources() {
            for line in text.lines() {
                let code = line.trim_start();
                if code.starts_with("//") {
                    continue;
                }
                if code.contains(call) {
                    calls.push((rel.clone(), code.to_owned()));
                }
                if code.contains(create) && !creates.contains(&rel) {
                    creates.push(rel.clone());
                }
            }
        }
        assert_eq!(
            calls,
            vec![
                (
                    "exec/devices.rs".to_owned(),
                    format!("sys::{call}target.fd(), create)")
                ),
                ("sys.rs".to_owned(), format!("pub(crate) fn {call}")),
            ]
        );
        assert_eq!(
            creates,
            vec!["exec/devices.rs".to_owned(), "sys.rs".to_owned()]
        );
    }

    /// SEC-1・CORE-6（#1676・#1660）: rootfs の `nodev`（`sys::set_mount_nodev`）の呼び出しは
    /// `exec/rootfs.rs` の `nodev_syscall` の 1 か所だけで、`mount_setattr(2)` の syscall 番号を使うのも `sys` だけ。
    /// 本モジュールの `/dev` の tmpfs・devpts・rootless の bind（ホストのノードの複製）へ `nodev` を掛ける経路が
    /// 無いことを、ソースの走査で機械的に確かめる（`nodev` が及ぶとノードを開けなくなる）。
    #[test]
    fn sec1_core6_rootfs_nodev_has_single_call_site() {
        // 走査する語を分割して書き、本試験の行自体が一致しないようにする。
        let call = concat!("set_mount", "_nodev(");
        let number = concat!("SYS_MOUNT", "_SETATTR");
        let mut calls = Vec::new();
        let mut numbers = Vec::new();
        for (rel, text) in crate_sources() {
            for line in text.lines() {
                let code = line.trim_start();
                if code.starts_with("//") {
                    continue;
                }
                if code.contains(call) {
                    calls.push((rel.clone(), code.to_owned()));
                }
                if code.contains(number) && !numbers.contains(&rel) {
                    numbers.push(rel.clone());
                }
            }
        }
        assert_eq!(
            calls,
            vec![
                (
                    "exec/rootfs.rs".to_owned(),
                    format!("sys::{call}mount_top)")
                ),
                (
                    "sys.rs".to_owned(),
                    format!(
                        "pub(crate) fn {call}mount_top: BorrowedFd<'_>) -> Result<(), SysError> {{"
                    )
                ),
            ]
        );
        assert_eq!(numbers, vec!["sys.rs".to_owned()]);
    }

    // ---- rootless 経路: ホストのノードの bind（#1660。CORE-6・SEC-5・CORE-1）----

    /// rootless の呼び出し（単一 ID 写像。gid 5 は未写像）。
    fn run_rootless_at(root: BorrowedFd<'_>) -> Result<DeviceReport, ExecError> {
        let map = crate::rootless::single_id_mapping(1000).unwrap();
        create_default_devices_at(root, &|_| Ok(false), DevptsGidSource::Rootless(&map))
    }

    const NODE_NAMES: [&str; 6] = ["null", "zero", "full", "random", "urandom", "tty"];

    /// 出来事の列から rootless 経路の bind 系だけを `<種別> <名前>` で取り出す。
    fn bind_trace(events: &[Event]) -> Vec<String> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::OpenHostNode { name } => Some(format!("open-host {name}")),
                Event::VerifyHostNode { name } => Some(format!("verify {name}")),
                Event::CreateBindTarget { name } => Some(format!("create {name}")),
                Event::OpenTree { name } => Some(format!("open-tree {name}")),
                Event::MoveMount { name } => Some(format!("move-mount {name}")),
                Event::RecheckBound { name } => Some(format!("recheck {name}")),
                Event::RemoveBindTarget { name } => Some(format!("remove {name}")),
                Event::MkdirCdi { path } => Some(format!("mkdir {path}")),
                Event::RemoveCdiDir { path } => Some(format!("rmdir {path}")),
                _ => None,
            })
            .collect()
    }

    /// CORE-6・SEC-5・#1660: rootless は 6 種それぞれを「開く → 検証 → 空ファイル作成 → 複製 → 接続 → 再確認」の
    /// 順で bind し、`mknodat` は呼ばない。報告はすべて `BoundFromHost`。symlink 4 本と devpts は rootful と同じ。
    #[test]
    fn core6_sec5_1660_rootless_binds_six_nodes_in_order() {
        take_calls();
        let t = Tmp::new("bind-order");
        let report = run_rootless_at(open_root(&t.0).as_fd()).unwrap();
        let events = take_events();
        let mut expected = Vec::new();
        for n in NODE_NAMES {
            for step in [
                "open-host",
                "verify",
                "create",
                "open-tree",
                "move-mount",
                "recheck",
            ] {
                expected.push(format!("{step} {n}"));
            }
        }
        assert_eq!(bind_trace(&events), expected);
        assert_eq!(count(&events, |e| matches!(e, Event::Mknod { .. })), 0);
        assert_eq!(count(&events, |e| matches!(e, Event::Umount(_))), 0);
        assert_eq!(report.nodes.len(), 6);
        for (n, name) in report.nodes.iter().zip(NODE_NAMES) {
            assert_eq!(n.name, name);
            assert_eq!(n.status, DeviceNodeStatus::BoundFromHost);
            assert_eq!(n.mode, 0o666);
        }
        // symlink 4 本・devpts・ptmx は rootful と同じ（gid 5 は未写像のため `gid=` なし）。
        let links: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                Event::Symlink { name, target, .. } => Some((name.as_str(), target.as_str())),
                _ => None,
            })
            .collect();
        assert_eq!(
            links,
            vec![
                ("fd", "/proc/self/fd"),
                ("stdin", "/proc/self/fd/0"),
                ("stdout", "/proc/self/fd/1"),
                ("stderr", "/proc/self/fd/2"),
                ("ptmx", "pts/ptmx"),
            ]
        );
        assert_eq!(report.devpts.gid, None);
        // bind 先の空ファイルが tmpfs 上（dry-run では `dev` ディレクトリ）に実在する。
        for n in NODE_NAMES {
            let meta = std::fs::symlink_metadata(t.0.join("dev").join(n)).unwrap();
            assert!(meta.file_type().is_file(), "{n}");
            assert_eq!(meta.len(), 0, "{n}");
            assert_eq!(meta.mode() & 0o777, 0, "{n}");
        }
        take_calls();
    }

    /// CORE-1・#1660: rootful は従来どおり `mknodat` で作り、bind 系の出来事を一切起こさない。
    #[test]
    fn core1_1660_rootful_keeps_mknod_path() {
        take_calls();
        let t = Tmp::new("rootful-path");
        let report = run_at(open_root(&t.0).as_fd()).unwrap();
        let events = take_events();
        assert_eq!(count(&events, |e| matches!(e, Event::Mknod { .. })), 6);
        assert_eq!(bind_trace(&events), Vec::<String>::new());
        assert!(
            report
                .nodes
                .iter()
                .all(|n| n.status == DeviceNodeStatus::Created)
        );
        take_calls();
    }

    /// CORE-6・SEC-5・#1660: 供給方式は申告から明示的に決まり、`mknod` の失敗では切り替わらない。
    #[test]
    fn core6_1660_device_supply_follows_declared_model() {
        let map = crate::rootless::single_id_mapping(1000).unwrap();
        assert_eq!(device_supply(DevptsGidSource::Rootful), DeviceSupply::Mknod);
        assert_eq!(
            device_supply(DevptsGidSource::Rootless(&map)),
            DeviceSupply::BindFromHost
        );
        // rootful の `EPERM` は rootless 経路へ縮退せず、bind 系の出来事も起きない。
        take_calls();
        let t = Tmp::new("no-fallback");
        MKNOD_SCRIPT.with(|s| *s.borrow_mut() = vec![Err(SysError::Os(sys::EPERM))]);
        let err = run_at(open_root(&t.0).as_fd()).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert_eq!(bind_trace(&take_events()), Vec::<String>::new());
        take_calls();
    }

    /// 期待と違うホストのノードを `null` の位置に置いた rootless の実行結果（出来事と拒否）を返す。
    fn run_with_bad_host_null(label: &str, setup: impl Fn(&Path)) -> (Vec<Event>, ExecError) {
        take_calls();
        let host = Tmp::new(&format!("host-{label}"));
        setup(&host.0);
        HOST_DEV_SCRIPT.with(|s| *s.borrow_mut() = Some(host.0.clone()));
        let t = Tmp::new(&format!("bind-reject-{label}"));
        let err = run_rootless_at(open_root(&t.0).as_fd()).unwrap_err();
        let events = take_events();
        take_calls();
        assert!(
            !t.0.join("dev").exists(),
            "{label}: created dev must be removed"
        );
        (events, err)
    }

    fn assert_host_node_rejected(label: &str, events: &[Event], err: &ExecError) {
        assert_eq!(err.code, ErrorCode::FailedPrecondition, "{label}");
        assert_eq!(err.stage, IsolationStage::CreateDevices, "{label}");
        let v = err.violation.as_ref().expect("violation record");
        assert_eq!(v.reason.as_str(), "host_device_node_unexpected", "{label}");
        assert_eq!(v.behavior_id, "SEC-5", "{label}");
        assert_eq!(
            v.audit_path().map(|p| p.as_path()),
            Some(Path::new("/dev/null")),
            "{label}"
        );
        assert_eq!(
            bind_trace(events),
            vec!["open-host null".to_owned(), "verify null".to_owned()],
            "{label}: nothing may be created or bound"
        );
        // 載せた tmpfs だけが外れる。
        assert_eq!(
            count(events, |e| matches!(e, Event::Umount(_))),
            1,
            "{label}"
        );
    }

    /// SEC-5・#1660: ホスト側の `null` が通常ファイル・実 `/dev/null` への symlink（辿らない）・`rdev` 違いなら、
    /// 違反つきで拒否し、空ファイルも bind も作らない。
    #[test]
    fn core6_sec5_1660_host_node_unexpected_is_rejected_without_bind() {
        let (events, err) = run_with_bad_host_null("regular", |dir| {
            std::fs::write(dir.join("null"), b"not a device").unwrap();
        });
        assert_host_node_rejected("regular", &events, &err);

        let (events, err) = run_with_bad_host_null("symlink", |dir| {
            std::os::unix::fs::symlink("/dev/null", dir.join("null")).unwrap();
        });
        assert_host_node_rejected("symlink", &events, &err);

        // `rdev` 違い（1:5）。非特権ではノードを作れないため、照合の拒否を差し込む。
        take_calls();
        VERIFY_SCRIPT.with(|s| {
            *s.borrow_mut() = vec![sys::DeviceNodeError::UnexpectedRdev {
                actual: sys::makedev(1, 5),
                expected: sys::makedev(1, 3),
            }]
        });
        let t = Tmp::new("bind-reject-rdev");
        let err = run_rootless_at(open_root(&t.0).as_fd()).unwrap_err();
        let events = take_events();
        assert_host_node_rejected("rdev", &events, &err);
        take_calls();
    }

    /// 照合以外の失敗の写し方: `fstat` の失敗は違反なしの OS エラー、未対応は `Unimplemented`。
    #[test]
    fn core6_sec5_1660_host_node_error_mapping_is_exact() {
        let d = &DEFAULT_DEVICES[1];
        let err = host_node_error(sys::DeviceNodeError::Sys(SysError::Os(sys::EBADF)), d);
        assert!(err.violation.is_none());
        assert_eq!(err.stage, IsolationStage::CreateDevices);
        assert!(
            err.message.starts_with("fstat(host /dev/zero) failed"),
            "{}",
            err.message
        );
        let err = host_node_error(sys::DeviceNodeError::Sys(SysError::Unsupported), d);
        assert_eq!(err.code, ErrorCode::Unimplemented);
        let err = host_node_error(sys::DeviceNodeError::NotCharDevice { mode: 0o100_644 }, d);
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        let v = err.violation.as_ref().expect("violation record");
        assert_eq!(
            v.audit_path().map(|p| p.as_path()),
            Some(Path::new("/dev/zero"))
        );
    }

    /// CORE-1・#1660: 4 番目（random）の `move_mount` が失敗したら、接続済みの bind を逆順に外し、
    /// 作った 4 つの空ファイルだけを消し、tmpfs と `dev` も片付ける。
    #[test]
    fn core6_sec5_1660_failure_midway_detaches_binds_and_removes_created_targets() {
        take_calls();
        let t = Tmp::new("bind-midway");
        MOVE_MOUNT_SCRIPT.with(|s| {
            *s.borrow_mut() = vec![Ok(()), Ok(()), Ok(()), Err(SysError::Os(sys::EINVAL))];
        });
        let err = run_rootless_at(open_root(&t.0).as_fd()).unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(err.stage, IsolationStage::CreateDevices);
        assert!(
            err.message.starts_with("move_mount(dev/random) failed"),
            "{}",
            err.message
        );
        let events = take_events();
        // 逆順: random（未接続。空ファイルだけ消す）→ full → zero → null（外してから消す）→ tmpfs。
        let tail: Vec<String> = events
            .iter()
            .skip_while(|e| !matches!(e, Event::MoveMount { name } if name == "random"))
            .skip(1)
            .map(|e| match e {
                Event::RemoveBindTarget { name } => format!("remove {name}"),
                Event::Umount(p) => {
                    let leaf = Path::new(p)
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .into_owned();
                    format!("umount {leaf}")
                }
                other => panic!("unexpected event {other:?}"),
            })
            .collect();
        assert_eq!(
            tail,
            vec![
                "remove random",
                "umount full",
                "remove full",
                "umount zero",
                "remove zero",
                "umount null",
                "remove null",
                "umount dev",
            ]
        );
        assert!(!t.0.join("dev").exists());
        take_calls();
    }

    /// CORE-1・SEC-1・#1660: 名前が既に存在する（`EEXIST`）ときは受け入れず拒否し、既存のエントリは消さない。
    /// この呼び出しが作った空ファイルだけが消える。
    #[test]
    fn core6_sec5_1660_existing_bind_target_is_rejected_and_kept() {
        take_calls();
        let t = Tmp::new("bind-eexist");
        std::fs::create_dir(t.0.join("dev")).unwrap();
        std::fs::write(t.0.join("dev/urandom"), b"keep").unwrap();
        let err = run_rootless_at(open_root(&t.0).as_fd()).unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(err.stage, IsolationStage::CreateDevices);
        assert!(err.violation.is_none());
        assert_eq!(err.message, "the bind target dev/urandom already exists");
        let events = take_events();
        let removed: Vec<_> = bind_trace(&events)
            .into_iter()
            .filter(|l| l.starts_with("remove "))
            .collect();
        assert_eq!(
            removed,
            vec!["remove random", "remove full", "remove zero", "remove null"]
        );
        for n in ["null", "zero", "full", "random"] {
            assert!(!t.0.join("dev").join(n).exists(), "{n}");
        }
        assert_eq!(std::fs::read(t.0.join("dev/urandom")).unwrap(), b"keep");
        take_calls();
    }

    /// CORE-1・#1660: 新マウント API が無い（`ENOSYS`）カーネルでは `Unimplemented` で拒否し、`mknodat` 等へ縮退しない。
    #[test]
    fn core6_sec5_1660_bind_api_unsupported_is_unimplemented() {
        for open_tree_fails in [true, false] {
            take_calls();
            let t = Tmp::new("bind-enosys");
            if open_tree_fails {
                OPEN_TREE_SCRIPT.with(|s| *s.borrow_mut() = vec![Err(SysError::Unsupported)]);
            } else {
                MOVE_MOUNT_SCRIPT.with(|s| *s.borrow_mut() = vec![Err(SysError::Unsupported)]);
            }
            let err = run_rootless_at(open_root(&t.0).as_fd()).unwrap_err();
            assert_eq!(err.code, ErrorCode::Unimplemented);
            assert_eq!(err.stage, IsolationStage::CreateDevices);
            assert_eq!(
                err.message,
                "the rootless device bind requires the new mount API (open_tree, move_mount; Linux 5.2 or later)"
            );
            assert!(err.violation.is_none());
            let events = take_events();
            assert_eq!(count(&events, |e| matches!(e, Event::Mknod { .. })), 0);
            assert!(!t.0.join("dev").exists());
            take_calls();
        }
    }

    /// SEC-5・#1660: bind 後の再確認（文字デバイスでない・`rdev` 違い・別マウント）で拒否して巻き戻す。
    #[test]
    fn core6_sec5_1660_post_bind_recheck_mismatch_rolls_back() {
        let ok = BoundObservation {
            is_char: true,
            rdev: sys::makedev(1, 3),
            own_mnt_id: 7,
            after_mnt_id: 7,
        };
        for (obs, msg) in [
            (
                BoundObservation {
                    is_char: false,
                    ..ok
                },
                "the bound device node null does not match 1:3 after bind",
            ),
            (
                BoundObservation {
                    rdev: sys::makedev(1, 5),
                    ..ok
                },
                "the bound device node null does not match 1:3 after bind",
            ),
            (
                BoundObservation {
                    after_mnt_id: 8,
                    ..ok
                },
                "the bound device node null is not the mount created by this call",
            ),
        ] {
            take_calls();
            OBSERVE_BOUND_SCRIPT.with(|s| *s.borrow_mut() = vec![obs]);
            let t = Tmp::new("bind-recheck");
            let err = run_rootless_at(open_root(&t.0).as_fd()).unwrap_err();
            assert_eq!(err.code, ErrorCode::FailedPrecondition);
            assert_eq!(err.stage, IsolationStage::CreateDevices);
            assert!(err.violation.is_none());
            assert_eq!(err.message, msg);
            let events = take_events();
            assert_eq!(
                bind_trace(&events).last().map(String::as_str),
                Some("remove null")
            );
            assert_eq!(count(&events, |e| matches!(e, Event::Umount(_))), 2);
            assert!(!t.0.join("dev").exists());
            take_calls();
        }
        assert!(check_bound_node(ok, "null", (1, 3)).is_ok());
    }

    /// 後始末は、名前が差し替えられていたら（作った空ファイルと別 inode）消さない。
    #[test]
    fn core6_sec5_1660_rollback_keeps_swapped_bind_target() {
        take_calls();
        let t = Tmp::new("bind-swapped");
        std::fs::create_dir(t.0.join("dev")).unwrap();
        let root = open_root(&t.0);
        let dev = sys::open_dir_path_nofollow(Some(root.as_fd()), c"dev").unwrap();
        let created = sys::create_file_excl_at(dev.as_fd(), c"null", 0).unwrap();
        std::fs::rename(t.0.join("dev/null"), t.0.join("dev/null-moved")).unwrap();
        std::fs::write(t.0.join("dev/null"), b"other").unwrap();
        let state = DevState {
            created_dev: None,
            mounted: Some(dev),
            pts: PtsState::default(),
            binds: vec![BoundNode {
                dir: None,
                name: DEFAULT_DEVICES[0].name.to_owned(),
                target: Some(created),
                mounted: None,
            }],
            dirs: Vec::new(),
        };
        roll_back_dev(root.as_fd(), &state);
        assert_eq!(std::fs::read(t.0.join("dev/null")).unwrap(), b"other");
        assert!(t.0.join("dev/null-moved").exists());
        take_calls();
    }

    /// CORE-6・SEC-1（TASK-29 追補・#1659）: rootless の bind（#1660）で検証に使う `sys::HostDeviceNode` の固定表は、
    /// 作成対象の `DEFAULT_DEVICES` と順序込みで同じ `(major, minor)` の集合である。`sys` は上位層に依存しないため
    /// 表を 2 か所に持ち、どちらかだけを変えた（任意の major/minor を足した）ときにここで落とす。
    #[test]
    fn core6_sec1_host_device_node_table_matches_default_devices() {
        let defaults: Vec<(u32, u32)> =
            DEFAULT_DEVICES.iter().map(|d| (d.major, d.minor)).collect();
        let allowed: Vec<(u32, u32)> = sys::HostDeviceNode::ALL
            .iter()
            .map(|n| n.major_minor())
            .collect();
        assert_eq!(
            allowed,
            vec![(1, 3), (1, 5), (1, 7), (1, 8), (1, 9), (5, 0)]
        );
        assert_eq!(defaults, allowed);
    }

    // ---- rootless 経路: CDI の deviceNodes の bind（方式 A。GPU-2・CORE-6・SEC-5）----

    /// ホストの `/dev/null`（c 1:3）を `/dev/cdi-null` として要求する。
    fn cdi_null(path: &str) -> CdiDeviceNodeSpec<'_> {
        CdiDeviceNodeSpec {
            path,
            host_path: "/dev/null",
            kind: crate::sys::cdi_device_node::CdiNodeKind::Char,
            major: 1,
            minor: 3,
            file_mode: None,
            uid: None,
            gid: None,
            permissions: Some("rwm"),
        }
    }

    /// [`create_default_devices_with_cdi`] の証跡検証の後の本体（rootless は単一 ID 写像）。
    fn run_cdi_at(
        root: BorrowedFd<'_>,
        rootful: bool,
        specs: &[CdiDeviceNodeSpec<'_>],
    ) -> Result<DeviceReport, ExecError> {
        let map = crate::rootless::single_id_mapping(1000).unwrap();
        let source = if rootful {
            DevptsGidSource::Rootful
        } else {
            DevptsGidSource::Rootless(&map)
        };
        let cdi = cdi_requests(source, specs)?;
        create_default_devices_at_with_null(root, &|_| Ok(false), source, &cdi).map(|(r, _)| r)
    }

    /// GPU-2・CORE-6: CDI のノードは基本 6 種の後に、照合 → 空ファイル → 複製 → 接続 → 再確認の順で bind する。
    #[test]
    fn gpu2_core6_cdi_node_is_bound_after_default_nodes() {
        take_calls();
        let t = Tmp::new("cdi-order");
        let report =
            run_cdi_at(open_root(&t.0).as_fd(), false, &[cdi_null("/dev/cdi-null")]).unwrap();
        let trace = bind_trace(&take_events());
        assert_eq!(trace.len(), 6 * 6 + 5);
        assert_eq!(
            trace[36..],
            [
                "verify cdi-null",
                "create cdi-null",
                "open-tree cdi-null",
                "move-mount cdi-null",
                "recheck cdi-null",
            ]
        );
        assert_eq!(
            report.cdi_nodes,
            vec![CdiDeviceNodeOutcome {
                path: "/dev/cdi-null".to_owned(),
                major: 1,
                minor: 3,
                status: DeviceNodeStatus::BoundFromHost,
            }]
        );
        assert_eq!(report.nodes.len(), 6);
        take_calls();
    }

    /// GPU-2・SEC-1（Q2・Q4）: 要求の誤り・rootful・入れ子・既定の名前との衝突は、何もマウントせずに拒否する。
    #[test]
    fn gpu2_sec1_cdi_request_errors_are_rejected_before_mount() {
        let block = CdiDeviceNodeSpec {
            kind: crate::sys::cdi_device_node::CdiNodeKind::Block,
            ..cdi_null("/dev/sda")
        };
        let ro = CdiDeviceNodeSpec {
            permissions: Some("r"),
            ..cdi_null("/dev/cdi-null")
        };
        let too_many = vec![cdi_null("/dev/cdi-null"); MAX_CDI_NODES + 1];
        let cases: Vec<(bool, Vec<CdiDeviceNodeSpec<'_>>, ErrorCode, &str)> = vec![
            (
                true,
                vec![cdi_null("/dev/cdi-null")],
                ErrorCode::FailedPrecondition,
                "CDI device nodes are bound from the host only in rootless mode",
            ),
            (
                false,
                too_many,
                ErrorCode::InvalidArgument,
                "too many CDI device nodes (at most 128)",
            ),
            (
                false,
                vec![block],
                ErrorCode::InvalidArgument,
                "the CDI device node request is invalid: only character devices can be bound in rootless mode",
            ),
            (
                false,
                vec![ro],
                ErrorCode::InvalidArgument,
                "the CDI device node request is invalid: permissions must be rw or rwm",
            ),
            (
                false,
                vec![cdi_null("/dev/../null")],
                ErrorCode::InvalidArgument,
                "the CDI device node request is invalid: path",
            ),
            (
                false,
                vec![cdi_null("/dev/dri"), cdi_null("/dev/dri/card0")],
                ErrorCode::InvalidArgument,
                "the CDI device node /dev/dri/card0 is nested with another CDI device node",
            ),
            (
                false,
                vec![cdi_null("/dev/dri/card0"), cdi_null("/dev/dri")],
                ErrorCode::InvalidArgument,
                "the CDI device node /dev/dri is nested with another CDI device node",
            ),
            (
                false,
                vec![cdi_null("/dev/cdi-null"), cdi_null("/dev/cdi-null")],
                ErrorCode::InvalidArgument,
                "the CDI device node /dev/cdi-null is requested twice",
            ),
        ];
        for (rootful, specs, code, message) in cases {
            take_calls();
            let t = Tmp::new("cdi-request");
            let err = run_cdi_at(open_root(&t.0).as_fd(), rootful, &specs).unwrap_err();
            assert_eq!((err.code, err.message.as_str()), (code, message));
            assert!(err.violation.is_none());
            assert!(take_events().is_empty(), "{message}");
            assert!(!t.0.join("dev").exists());
        }
        let names = DEFAULT_DEVICES
            .iter()
            .map(|d| d.name.to_str().unwrap())
            .chain(DEFAULT_LINKS.iter().map(|l| l.name.to_str().unwrap()))
            .chain(RESERVED_DEV_NAMES);
        // 既定の名前そのものも、その下（先頭の要素が既定の名前）も拒否する。
        for name in names {
            for path in [format!("/dev/{name}"), format!("/dev/{name}/x")] {
                let t = Tmp::new("cdi-reserved");
                let err =
                    run_cdi_at(open_root(&t.0).as_fd(), false, &[cdi_null(&path)]).unwrap_err();
                assert_eq!(err.code, ErrorCode::InvalidArgument);
                assert_eq!(
                    err.message,
                    format!("the CDI device node {path} collides with a default /dev entry")
                );
                assert!(take_events().is_empty(), "{path}");
            }
        }
        take_calls();
    }

    /// GPU-2・CORE-5: `mounts[]` の bind の許可リストの宛先（`/dev` 直下）は CDI のノードの予約名に含まれる。
    #[test]
    fn gpu2_core5_bind_allowlist_destinations_are_reserved() {
        for name in ["termination-log", "shm"] {
            let dest = format!("/dev/{name}");
            assert!(
                crate::oci_runtime::dev_bind_allowlist_kind(&dest).is_some(),
                "{dest}"
            );
            assert!(RESERVED_DEV_NAMES.contains(&name), "{dest}");
        }
    }

    /// GPU-2・SEC-4（Q6）: ホストのノードの不一致は bind せず、検証済みのコンテナ側パスで違反を記録し、
    /// 基本 6 種の bind も逆順に片付ける。
    #[test]
    fn gpu2_sec4_cdi_host_mismatch_is_a_violation_and_rolls_back() {
        take_calls();
        let t = Tmp::new("cdi-mismatch");
        let spec = CdiDeviceNodeSpec {
            minor: 5,
            ..cdi_null("/dev/cdi-null")
        };
        let err = run_cdi_at(open_root(&t.0).as_fd(), false, &[spec]).unwrap_err();
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(err.stage, IsolationStage::CreateDevices);
        let v = err.violation.as_ref().expect("violation record");
        assert_eq!(v.reason, ViolationReason::CdiDeviceNodeUnexpected);
        assert_eq!(
            v.audit_path().map(|p| p.as_path()),
            Some(Path::new("/dev/cdi-null"))
        );
        let trace = bind_trace(&take_events());
        assert_eq!(trace[36], "verify cdi-null");
        assert_eq!(trace[37], "remove tty");
        assert!(!trace.iter().any(|e| e == "create cdi-null"));
        assert!(!t.0.join("dev").exists());
        take_calls();
    }

    /// CORE-1・GPU-2: 2 件目の CDI のノードの `move_mount` が失敗したら、その空ファイルから載せ済みの 1 件目・
    /// 基本 6 種まで逆順に片付ける。
    #[test]
    fn gpu2_core1_cdi_bind_failure_rolls_back_in_reverse() {
        take_calls();
        let t = Tmp::new("cdi-midway");
        MOVE_MOUNT_SCRIPT.with(|s| {
            let mut v = vec![Ok(()); 7];
            v.push(Err(SysError::Os(sys::EINVAL)));
            *s.borrow_mut() = v;
        });
        let specs = [cdi_null("/dev/cdi-a"), cdi_null("/dev/cdi-b")];
        let err = run_cdi_at(open_root(&t.0).as_fd(), false, &specs).unwrap_err();
        assert!(
            err.message.starts_with("move_mount(dev/cdi-b) failed"),
            "{}",
            err.message
        );
        let trace = bind_trace(&take_events());
        assert_eq!(
            trace[trace.len() - 8..],
            [
                "remove cdi-b",
                "remove cdi-a",
                "remove tty",
                "remove urandom",
                "remove random",
                "remove full",
                "remove zero",
                "remove null"
            ]
        );
        assert!(!t.0.join("dev").exists());
        take_calls();
    }

    /// 照合以外の失敗の写し方: 不在は `NotFound`、mount ID を読めないのは `FailedPrecondition`、未対応は
    /// `Unimplemented`。いずれも違反にしない。
    #[test]
    fn gpu2_cdi_node_error_mapping_is_exact() {
        let cases = [
            (
                CdiDeviceNodeError::Sys(SysError::Os(sys::ENOENT)),
                ErrorCode::NotFound,
                "the host node for the CDI device node /dev/x does not exist",
            ),
            (
                CdiDeviceNodeError::MountIdUnreadable,
                ErrorCode::FailedPrecondition,
                "the mount ID of the host CDI device node is unreadable",
            ),
            (
                CdiDeviceNodeError::Sys(SysError::Unsupported),
                ErrorCode::Unimplemented,
                "the rootless device bind is not supported on this platform",
            ),
            (
                CdiDeviceNodeError::InvalidPath { host: true },
                ErrorCode::InvalidArgument,
                "the CDI device node request is invalid: hostPath",
            ),
        ];
        for (e, code, message) in cases {
            let err = cdi_node_error(e, "/dev/x");
            assert_eq!((err.code, err.message.as_str()), (code, message));
            assert!(err.violation.is_none());
        }
    }

    /// GPU-2・CORE-6: 下位ディレクトリの宛先は親から 1 要素ずつ作り、同じ呼び出しが作ったディレクトリは作り直さずに使う。
    #[test]
    fn gpu2_core6_cdi_nodes_below_subdirectories_are_bound() {
        take_calls();
        let t = Tmp::new("cdi-subdir");
        let specs = [
            cdi_null("/dev/cdi/a/null1"),
            cdi_null("/dev/cdi/a/null2"),
            cdi_null("/dev/cdi/b"),
        ];
        let report = run_cdi_at(open_root(&t.0).as_fd(), false, &specs).unwrap();
        let trace = bind_trace(&take_events());
        assert_eq!(
            trace[36..],
            [
                "verify cdi/a/null1",
                "mkdir cdi",
                "mkdir cdi/a",
                "create null1",
                "open-tree null1",
                "move-mount null1",
                "recheck null1",
                "verify cdi/a/null2",
                "create null2",
                "open-tree null2",
                "move-mount null2",
                "recheck null2",
                "verify cdi/b",
                "create b",
                "open-tree b",
                "move-mount b",
                "recheck b",
            ]
        );
        let paths: Vec<_> = report.cdi_nodes.iter().map(|n| n.path.as_str()).collect();
        assert_eq!(
            paths,
            ["/dev/cdi/a/null1", "/dev/cdi/a/null2", "/dev/cdi/b"]
        );
        let a = std::fs::symlink_metadata(t.0.join("dev/cdi/a")).unwrap();
        assert!(a.is_dir());
        assert_eq!(a.mode() & 0o7777, 0o755);
        assert!(t.0.join("dev/cdi/a/null2").is_file());
        take_calls();
    }

    /// CORE-1・GPU-2: 下位ディレクトリの宛先の途中で失敗したら、bind をすべて外してから、この呼び出しが作った
    /// ディレクトリを深い方から消す。
    #[test]
    fn gpu2_core1_cdi_subdir_failure_removes_created_dirs_in_reverse() {
        take_calls();
        let t = Tmp::new("cdi-subdir-midway");
        MOVE_MOUNT_SCRIPT.with(|s| {
            let mut v = vec![Ok(()); 7];
            v.push(Err(SysError::Os(sys::EINVAL)));
            *s.borrow_mut() = v;
        });
        let specs = [cdi_null("/dev/cdi/a/null1"), cdi_null("/dev/cdi/b/null2")];
        let err = run_cdi_at(open_root(&t.0).as_fd(), false, &specs).unwrap_err();
        assert!(
            err.message
                .starts_with("move_mount(dev/cdi/b/null2) failed"),
            "{}",
            err.message
        );
        let trace = bind_trace(&take_events());
        assert_eq!(
            trace[trace.len() - 11..],
            [
                "remove null2",
                "remove null1",
                "remove tty",
                "remove urandom",
                "remove random",
                "remove full",
                "remove zero",
                "remove null",
                "rmdir cdi/b",
                "rmdir cdi/a",
                "rmdir cdi",
            ]
        );
        assert!(!t.0.join("dev").exists());
        take_calls();
    }

    /// SEC-1・GPU-2: 宛先の途中の名前が既にあれば、symlink を辿らず、既存のディレクトリも使わずに拒否する。
    #[test]
    fn gpu2_sec1_cdi_existing_subdir_or_symlink_is_rejected() {
        let outside = Tmp::new("cdi-outside");
        for existing in ["symlink", "dir"] {
            take_calls();
            let t = Tmp::new("cdi-existing");
            std::fs::create_dir(t.0.join("dev")).unwrap();
            if existing == "symlink" {
                std::os::unix::fs::symlink(&outside.0, t.0.join("dev/cdi")).unwrap();
            } else {
                std::fs::create_dir(t.0.join("dev/cdi")).unwrap();
            }
            let err = run_cdi_at(
                open_root(&t.0).as_fd(),
                false,
                &[cdi_null("/dev/cdi/cdi-null")],
            )
            .unwrap_err();
            assert_eq!(
                (err.code, err.message.as_str()),
                (
                    ErrorCode::FailedPrecondition,
                    "the CDI device node directory dev/cdi already exists"
                ),
                "{existing}"
            );
            let trace = bind_trace(&take_events());
            assert!(!trace.iter().any(|e| e == "create cdi-null"), "{existing}");
            assert!(!trace.iter().any(|e| e.starts_with("rmdir")), "{existing}");
            assert_eq!(std::fs::read_dir(&outside.0).unwrap().count(), 0);
            let kept = std::fs::symlink_metadata(t.0.join("dev/cdi")).unwrap();
            assert_eq!(kept.file_type().is_symlink(), existing == "symlink");
        }
        take_calls();
    }

    /// CORE-1・GPU-2: 後始末は、作成時と別の inode に差し替えられたディレクトリを消さない。
    #[test]
    fn gpu2_core1_cdi_dir_rollback_keeps_replaced_dir() {
        let t = Tmp::new("cdi-dir-swap");
        let root = open_root(&t.0);
        std::fs::create_dir_all(t.0.join("dev/cdi")).unwrap();
        let dev = sys::open_dir_path_nofollow(Some(root.as_fd()), c"dev").unwrap();
        let created = sys::open_dir_path_nofollow(Some(dev.as_fd()), c"cdi").unwrap();
        std::fs::rename(t.0.join("dev/cdi"), t.0.join("moved")).unwrap();
        std::fs::create_dir(t.0.join("dev/cdi")).unwrap();
        let state = DevState {
            created_dev: None,
            mounted: Some(dev),
            pts: PtsState::default(),
            binds: Vec::new(),
            dirs: vec![CreatedDir {
                path: "cdi".to_owned(),
                parent: None,
                name: c"cdi".to_owned(),
                fd: created,
            }],
        };
        take_calls();
        roll_back_dev(root.as_fd(), &state);
        assert!(t.0.join("dev/cdi").is_dir());
        assert!(!bind_trace(&take_events()).iter().any(|e| e == "rmdir cdi"));
        take_calls();
    }
}

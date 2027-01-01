//! コンテナ用 network namespace の作成と pin（TASK-139.2.1・NET-1・MS-8）。
//!
//! `crate::network::attach_container` が veth の peer 側を入れる netns を用意するための下請け（PoC-15 `netsetup` の
//! `netns-create` 相当）。runtime が名前（pin パス）で join でき、`network::delete_network`（TASK-139.4）が同じパスから
//! 解放できるよう、netns をファイルへ bind マウントして固定（pin）する（`ip netns add` と同じ方式）。
//!
//! # 方式
//! 呼び出しスレッドの netns は変えない。使い捨ての OS スレッドが `unshare(CLONE_NEWNET)` →
//! `/proc/thread-self/ns/net` を open → pin 先ファイルへ bind マウントを行って終了する（`CLONE_NEWNET` はマルチ
//! スレッドのプロセスでも合法で影響はそのスレッドだけ。`setns` は使わず `unsafe` も増えない）。同じスレッドで、その netns に
//! 束縛された `NETLINK_ROUTE` ソケットの fd も開いて返す（netns の中の address / route を操作する唯一の手段。TASK-139.3）。
//! 結果は `Mutex` + `Condvar` の受け渡し口で返し、待ちは期限つき（REPAIR-5）。期限切れ後に完了したスレッドは、受け渡し口が
//! `Abandoned` であることをロック下で確認し、自分で pin のアンマウントとファイル削除を行って回収する。
//!
//! # 安全性の設計（P0。パストラバーサル・symlink・マウント伝播）
//! - pin 先: 呼び出し側が渡す絶対パスのディレクトリ直下の、検証済み `EndpointId`（`/` を含まず `.` 始まりでない）を
//!   ファイル名にした通常ファイル（`Path::join` のみで組み立てる）。ディレクトリより上位の経路の検証は呼び出し側の責務。
//! - ディレクトリ: symlink でない・group / other に書き込み不可・実効 UID の所有、のすべてを満たさなければ拒否する
//!   （fail-closed）。検査したディレクトリは開いた fd で固定し、pin ファイルの作成・伝播検査・後始末は
//!   `/proc/self/fd/<dirfd>/<名前>` 経由で同じ実体に対して行う（検査後に祖先のパスが差し替えられても作用しない）。
//! - pin ファイル: `create_new`（`O_EXCL`）で作り、既存物（他者のファイル・symlink）は上書きも削除もしない。bind マウントの
//!   対象は作成直後に保持した fd の `/proc/self/fd/<n>` で指定し、作成から mount までのパス差し替えを塞ぐ。fd は `O_CLOEXEC`。
//! - マウント伝播: 置き場を含むマウントが `shared` なら拒否する（fail-closed。pin が peer の mount namespace へ伝播し、unpin 後も
//!   netns が生き残りうるため）。呼び出し側は先に [`make_dir_private`] を呼ぶか、置き場を private（または slave）にしておく。
//!   `ip netns add` のような `MS_SHARED` の自己 bind はしない。判定は置き場を開いた fd の mount ID
//!   （fdinfo の `mnt_id`）で `/proc/self/mountinfo` の行を引いて行い（隠れたマウントを取り違えない）、判定できなければ拒否する。
//! - 解除: pin のマウント判定も pin を開いた fd の mount ID で mountinfo の行を引き（パス照合はしない）、引けなければ
//!   umount・unlink の前に拒否する。`unpin` が失敗したら `ContainerNetns` を呼び出し側へ返す（再試行可能）。
//!   `unpin_path` は本プロセスが作成して未解除の pin（`PINS` と `.owned/<endpoint>` を照合できるもの。`find_record`）だけを対象にし、記録の無い
//!   ファイル・マウントは形が同じでも削除・アンマウントしない（fail-closed）。
//! - 再起動後の残置 pin: 置き場の `.owned/<endpoint>` の永続の所有記録（`owner_record`）と、attach の取り残しの請求書に控えた
//!   識別子（`unpin_path_expecting`）の両方に一致し、カーネルの実状態（nsfs の inode は umount の前、pin ファイルの inode と
//!   形は unlink の前）も一致したときだけ解除できる。識別子を持たない `unpin_path` は再起動後の pin を扱わない。
//!
//! # 権限
//! `unshare(CLONE_NEWNET)` と `mount` / `umount2` に `CAP_SYS_ADMIN` が必要。本 crate は権限を上げない。

#![cfg(target_os = "linux")]

use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use crate::dns_helper::identity::read_boot_id;
use crate::error::{NetError, NetErrorCode};
use crate::instrument::NetOpRecorder;
use crate::netlink_route::{NetlinkRouteSocket, classify_errno};
use crate::network::attach_claim::{CreatedPin, PinIdentity, UNPROVEN_PIN_DIR};
use crate::network::delete::PinCheckError;
use crate::network::{EndpointId, NetnsFailure, ResourceState, UnpinFailure};
use crate::network_store::token_is_sane;
use crate::sys::{self, SysError};

mod owner_record;
mod private_dir;
use owner_record::{OwnedDir, OwnerRecord};
pub use private_dir::make_dir_private;

/// `ns` ファイルの絶対パス。`unshare` したスレッド自身の netns を指す。
const THREAD_NS_PATH: &CStr = c"/proc/thread-self/ns/net";

/// pin 済みのコンテナ用 netns。
///
/// `fd` を保持している間と pin のマウントが残っている間、netns は生き続ける。`fd` は
/// `LinkSet::move_to_netns`（`IFLA_NET_NS_FD`）の移動先指定に使う。解放は
/// `crate::network` のロールバック、または `network::delete_network`（TASK-139.4）が `unpin` で行う。
#[derive(Debug)]
pub struct ContainerNetns {
    fd: OwnedFd,
    pin: Box<Path>,
    /// 作成時に控えた pin と置き場の識別子。`pin` のパスが別の実体を指しても変わらない（NET-1・SEC-1）。
    /// `pin` とともに `Box` なのは、ハンドルを載せる失敗の型を小さく保つため（`clippy::result_large_err`）。
    created: Box<CreatedPin>,
    /// この netns に束縛された route ソケット。接続処理の終わりに [`release_route_socket`]
    /// で閉じる（コンテナごとに fd を常駐させない。CORE-9）。
    route: Option<NetlinkRouteSocket>,
}

impl ContainerNetns {
    /// netns を指す ns ファイルの fd（借用）。
    pub fn fd(&self) -> BorrowedFd<'_> {
        use std::os::fd::AsFd as _;
        self.fd.as_fd()
    }

    /// pin 先のパス（runtime が join に使う）。
    pub fn pin_path(&self) -> &Path {
        &self.pin
    }

    /// 作成時に控えた pin と置き場の識別子（取り残しの請求書に載せる。NET-1）。
    pub(crate) fn created_pin(&self) -> &CreatedPin {
        &self.created
    }

    /// netns の中で動く route ソケット（接続処理の途中だけ存在する）。解放済みなら `None`。
    pub(crate) fn route_socket(&self) -> Option<&NetlinkRouteSocket> {
        self.route.as_ref()
    }

    /// route ソケットを閉じる（接続処理の成功時に呼ぶ。pin と ns の fd は保持したまま）。
    pub(crate) fn release_route_socket(&mut self) {
        self.route = None;
    }
}

fn sys_error(call: &str, e: SysError) -> NetError {
    match e {
        SysError::Os(errno) => NetError::new(
            classify_errno(errno),
            format!("{call} failed: errno {errno}"),
        ),
        SysError::Unsupported => NetError::new(
            NetErrorCode::Unimplemented,
            format!("{call}: unsupported architecture"),
        ),
        SysError::BadSenderAddress | SysError::BadLocalAddress => {
            NetError::new(NetErrorCode::Internal, format!("{call}: unexpected error"))
        }
    }
}

fn io_error(call: &str, e: &io::Error) -> NetError {
    match e.raw_os_error() {
        Some(errno) => NetError::new(
            classify_errno(errno),
            format!("{call} failed: errno {errno}"),
        ),
        None => NetError::new(NetErrorCode::Internal, format!("{call} failed")),
    }
}

/// netns 置き場ディレクトリの属性検査（OS 呼び出しを含まない純粋関数。単体テスト用に分離）。
///
/// - `is_dir`: `symlink_metadata` の結果がディレクトリ（symlink はディレクトリ扱いにならない）
/// - `mode`: `st_mode`。group / other 書き込み可なら拒否
/// - `owner` / `euid`: 所有者が実効 UID でなければ拒否
fn check_base_dir_attrs(is_dir: bool, mode: u32, owner: u32, euid: u32) -> Result<(), NetError> {
    if !is_dir {
        return Err(NetError::new(
            NetErrorCode::FailedPrecondition,
            "netns directory must be a real directory (not a symlink)",
        ));
    }
    if mode & 0o022 != 0 {
        return Err(NetError::new(
            NetErrorCode::FailedPrecondition,
            "netns directory must not be group or other writable",
        ));
    }
    if owner != euid {
        return Err(NetError::new(
            NetErrorCode::FailedPrecondition,
            "netns directory must be owned by the effective user",
        ));
    }
    Ok(())
}

fn check_base_dir(base: &Path) -> Result<(), NetError> {
    if !base.is_absolute() {
        return Err(NetError::new(
            NetErrorCode::InvalidArgument,
            "netns directory must be an absolute path",
        ));
    }
    let meta = fs::symlink_metadata(base).map_err(|e| io_error("stat netns directory", &e))?;
    check_base_dir_attrs(
        meta.file_type().is_dir(),
        meta.mode(),
        meta.uid(),
        sys::effective_uid(),
    )
}

/// 使い捨てスレッドの本体。`unshare` → ns を open → 保持中の fd 経由で pin 先へ bind マウント。
/// bind マウントが最後の副作用なので、`Err` のときは pin のマウントは作られていない。
fn unshare_and_pin(target: &CStr) -> Result<(OwnedFd, FileId, OwnedFd), NetError> {
    // 影響は当スレッドの netns だけ。このスレッドは戻り値を返したら終了する。
    sys::unshare_net().map_err(|e| sys_error("unshare", e))?;
    // 新 netns に束縛された route ソケットを、bind マウント（最後の副作用）より前に開く。
    // 失敗しても pin のマウントは作られていない。
    let sock = sys::open_route_socket().map_err(|e| sys_error("socket", e))?;
    let ns = File::open("/proc/thread-self/ns/net").map_err(|e| io_error("open thread ns", &e))?;
    // pin のマウント越しに見える inode は netns 自身のものになる。所有証明用に控える（`PINS`）。
    let ns_id = ns
        .metadata()
        .map(|m| file_id(&m))
        .map_err(|e| io_error("stat thread ns", &e))?;
    sys::bind_mount(THREAD_NS_PATH, target).map_err(|e| sys_error("mount", e))?;
    Ok((OwnedFd::from(ns), ns_id, sock))
}

/// [`mount_option_by_id`] の判定結果。option の有無と、判定できない理由を区別する（将来の理由追加に備え列挙型にする）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MountOptionState {
    /// 該当マウントの per-mount options に指定の option がある。
    Present,
    /// 該当マウントはあるが、指定の option は無い。
    Absent,
    /// 指定の mount ID の行が mountinfo に無い。
    MountNotFound,
    /// 該当の行が壊れている（`-` 区切りや options 欄が無い）か、同じ mount ID の行が複数ある。
    MalformedEntry,
}

/// `/proc/self/fdinfo/<fd>` の読み込み上限（無制限確保の防止。通常は数百バイト）。
const MAX_FDINFO_READ: u64 = 64 * 1024;

/// `mountinfo`（`/proc/self/mountinfo` の生バイト列）上で、mount ID（1 番目の欄）が `mount_id` の行の
/// per-mount options（6 番目の欄。例 `rw,nosuid,nodev`）に `option` が完全一致のトークンとして含まれるかを返す。
/// `-` の後ろの super options は見ない（`nosuid` はマウントごとのフラグのため）。
///
/// cli の `doctor` のランチャー診断が、ランチャーの実体が `nosuid` マウント上にあるか（setuid と file capability が
/// 効かないか）を調べるために呼ぶ（SUP-14・CORE-6）。`mount_id` は開いたファイルの fd から
/// [`file_mount_id`] で得る。パスの最長一致で選ぶと、祖先への重ねマウントや `mount --move` で隠れた古い子
/// マウントの行を選んでしまい、行の順序も重ねた順と一致しないため、実体の mount ID で行を引く。
/// マウントポイント等のパス欄は比べないため、非 UTF-8 の名前があっても置換せずにそのまま扱える。
/// 該当の行が無い・壊れている・同じ ID の行が複数ある場合は理由つきの判定不能（`Present` / `Absent` 以外）で返す。
/// 呼び出し側は fail-closed に扱う。OS 呼び出しを含まない純粋関数。
pub fn mount_option_by_id(mountinfo: &[u8], mount_id: u64, option: &str) -> MountOptionState {
    let fields = match mount_entry_by_id(mountinfo, mount_id) {
        Ok(fields) => fields,
        Err(MountLookupError::MountNotFound) => return MountOptionState::MountNotFound,
        Err(_) => return MountOptionState::MalformedEntry,
    };
    let Some(opts) = fields.get(5) else {
        return MountOptionState::MalformedEntry;
    };
    if opts.split(|b| *b == b',').any(|t| t == option.as_bytes()) {
        MountOptionState::Present
    } else {
        MountOptionState::Absent
    }
}

/// mountinfo の行を mount ID で引けなかった理由（[`mount_fstype_by_id`] の失敗。将来の理由追加に備え列挙型にする）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MountLookupError {
    /// 指定の mount ID の行が mountinfo に無い。
    MountNotFound,
    /// 該当の行が壊れている（`-` 区切りが無い・欄が欠けている）か、同じ mount ID の行が複数ある。
    MalformedEntry,
}

/// `mountinfo` の生バイト列から mount ID（1 番目の欄）が `mount_id` の行を空白区切りの欄で返す
/// （OS 呼び出しを含まない純粋関数）。[`mount_option_by_id`]・[`mount_fstype_by_id`]・伝播検査
/// （`check_propagation`）・pin のマウント判定（`pin_mount_state`）が共有する行の選び方で、パス欄を比べないため非 UTF-8 の名前も置換せずに扱える。
/// 6 番目の欄より後に `-` 区切りが無い行・同じ ID の行が複数ある場合は `MalformedEntry`、行が無ければ
/// `MountNotFound`（呼び出し側は fail-closed に扱う）。
fn mount_entry_by_id(mountinfo: &[u8], mount_id: u64) -> Result<Vec<&[u8]>, MountLookupError> {
    let mut found: Option<Vec<&[u8]>> = None;
    for line in mountinfo.split(|b| *b == b'\n') {
        let fields: Vec<&[u8]> = line
            .split(|b| *b == b' ' || *b == b'\t')
            .filter(|f| !f.is_empty())
            .collect();
        let id = fields
            .first()
            .and_then(|f| std::str::from_utf8(f).ok())
            .and_then(|f| f.parse::<u64>().ok());
        if id != Some(mount_id) {
            continue;
        }
        if found.is_some() {
            return Err(MountLookupError::MalformedEntry);
        }
        found = Some(fields);
    }
    let fields = found.ok_or(MountLookupError::MountNotFound)?;
    if !fields.iter().skip(6).any(|f| *f == b"-") {
        return Err(MountLookupError::MalformedEntry);
    }
    Ok(fields)
}

/// `mountinfo` 上で mount ID が `mount_id` の行のファイルシステム種別（`-` の次の欄。例 `proc`）を返す。
///
/// cli の `doctor` が `/proc/sys/net`・`/proc/net` を開いた fd の mount ID（[`file_mount_id`]）でこれを呼び、
/// procfs 上にあることを確かめる（NET-10・TASK-148.1）。パスの最長一致では祖先への重ねマウントや
/// `mount --move` で隠れた古い子マウントの行を選びうるため、実体の mount ID で引く。
/// 行が無い・壊れている・重複・種別欄が無い／UTF-8 でない場合は `Err`（呼び出し側は fail-closed）。
/// OS 呼び出しを含まない純粋関数。
pub fn mount_fstype_by_id(mountinfo: &[u8], mount_id: u64) -> Result<String, MountLookupError> {
    let fields = mount_entry_by_id(mountinfo, mount_id)?;
    let sep = fields
        .iter()
        .position(|f| *f == b"-")
        .ok_or(MountLookupError::MalformedEntry)?;
    fields
        .get(sep + 1)
        .and_then(|f| std::str::from_utf8(f).ok())
        .map(str::to_string)
        .ok_or(MountLookupError::MalformedEntry)
}

/// fdinfo から mount ID を読めなかった理由（[`read_fdinfo_mount_id`] の失敗）。
///
/// 呼び出し側（`add_host_dns::hosts_file` は理由ごとの message に写す）が理由を型で区別できるように
/// する。io::Error の文字列から理由を読み戻さない（REPAIR-1）。
/// `Missing`・`Duplicate`・`Invalid` の判定は core の `mountinfo_identity` の同名の型と揃える
/// （SEC-1・NET-1・REPAIR-2。実装は共有しない。判断は `docs/design/fdinfo-mnt-id-parsing.md` で、
/// 一致は共有 fixture の `repair1_net_fdinfo_mnt_id_shared_cases` が機械照合する）。
#[derive(Debug)]
pub(crate) enum FdinfoMountIdError {
    /// `/proc/self/fdinfo/<fd>` を開けない・読めない（元の io::Error を保つ）。
    Read(io::Error),
    /// 読み込み上限（`MAX_FDINFO_READ`）を超えた。
    TooLarge,
    /// 行頭が `mnt_id:` の行が無い。
    Missing,
    /// 行頭が `mnt_id:` の行が 2 つ以上ある（値が同じでも拒否する。fail-closed）。
    Duplicate,
    /// `mnt_id:` の値が `u64` として解釈できない（空・非数値・負数・桁あふれ・UTF-8 でない）。
    Invalid,
}

/// fdinfo の `mnt_id:` 行を読む crate 内で唯一の実装（REPAIR-1）。
///
/// 呼び出し元は [`file_mount_id`]（cli の `doctor`・SUP-14）と
/// `add_host_dns::hosts_file::verify_same_mount`（NET-12・P0）。読めない・上限超過・行が無い・
/// 重複する・値が不正な場合はすべてエラーで、呼び出し側は fail-closed で扱う。読み込みは上限つき。
pub(crate) fn read_fdinfo_mount_id(file: &File) -> Result<u64, FdinfoMountIdError> {
    let f = File::open(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))
        .map_err(FdinfoMountIdError::Read)?;
    parse_fdinfo_mnt_id(&read_fdinfo_bounded(f)?)
}

/// `r` を [`MAX_FDINFO_READ`] までだけ読む。超過は切り捨てず `TooLarge`（fail-closed。確保量は上限 + 1 で頭打ち）。
///
/// core・gpu の `read_fdinfo_bounded` と同じ形に分けた純関数で、共有 fixture の照合試験
/// （`repair1_net_fdinfo_mnt_id_shared_cases`）が `Cursor` で呼ぶ。
fn read_fdinfo_bounded(r: impl std::io::Read) -> Result<Vec<u8>, FdinfoMountIdError> {
    use std::io::Read as _;
    let mut buf = Vec::new();
    r.take(MAX_FDINFO_READ + 1)
        .read_to_end(&mut buf)
        .map_err(FdinfoMountIdError::Read)?;
    if u64::try_from(buf.len()).map_or(true, |n| n > MAX_FDINFO_READ) {
        return Err(FdinfoMountIdError::TooLarge);
    }
    Ok(buf)
}

/// 開いたファイルが属するマウントの ID（mountinfo の 1 番目の欄と同じ値）を `/proc/self/fdinfo/<fd>` の
/// `mnt_id:` 行から読む（Linux 3.15 以降）。読めない・上限超過・行が無い・重複する・値が不正な場合はエラー。
///
/// cli の `doctor` が [`mount_option_by_id`] に渡す ID を得るために呼ぶ（SUP-14）。
/// 実体は `read_fdinfo_mount_id` で、ここは `io::Error` に写す薄い包み。
pub fn file_mount_id(file: &File) -> io::Result<u64> {
    read_fdinfo_mount_id(file).map_err(|e| match e {
        FdinfoMountIdError::Read(e) => e,
        FdinfoMountIdError::TooLarge => {
            io::Error::new(io::ErrorKind::InvalidData, "fdinfo is too large")
        }
        FdinfoMountIdError::Missing => {
            io::Error::new(io::ErrorKind::InvalidData, "mount id is missing in fdinfo")
        }
        FdinfoMountIdError::Duplicate => io::Error::new(
            io::ErrorKind::InvalidData,
            "mount id appears more than once in fdinfo",
        ),
        FdinfoMountIdError::Invalid => io::Error::new(
            io::ErrorKind::InvalidData,
            "mount id in fdinfo is not a valid number",
        ),
    })
}

/// `/proc/self/fdinfo/<fd>` の本文から `mnt_id:` 行の値を取り出す（OS 呼び出しを含まない純粋関数）。
///
/// 行頭が `mnt_id:` の行だけを対象にし、無ければ `Missing`、2 つ以上あれば値の正否や同値かに関わらず
/// `Duplicate`、値が `u64` でなければ `Invalid`（core の判定と同じ。SEC-1・NET-1・REPAIR-2）。
/// `pos:`・`flags:` 等の他の行は無視する。
fn parse_fdinfo_mnt_id(text: &[u8]) -> Result<u64, FdinfoMountIdError> {
    let mut found: Option<&[u8]> = None;
    for value in text
        .split(|b| *b == b'\n')
        .filter_map(|l| l.strip_prefix(b"mnt_id:"))
    {
        if found.is_some() {
            return Err(FdinfoMountIdError::Duplicate);
        }
        found = Some(value);
    }
    let value = found.ok_or(FdinfoMountIdError::Missing)?;
    std::str::from_utf8(value)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .ok_or(FdinfoMountIdError::Invalid)
}

/// `mountinfo`（生バイト列）上で mount ID が `mount_id` のマウントの伝播が `shared` なら拒否する
/// （OS 呼び出しを含まない純粋関数。単体テスト用に分離）。
///
/// 行はパスの最長一致ではなく、置き場ディレクトリを開いた fd の mount ID で引く。祖先への重ねマウントや
/// `mount --move` で隠れた古い子マウントの行を選んで shared のマウント上に pin を作る事故を防ぐ。
/// 行が無い・壊れている・重複している場合は拒否する（fail-closed。`Internal`）。
fn check_propagation(mountinfo: &[u8], mount_id: u64) -> Result<(), NetError> {
    let fields = match mount_entry_by_id(mountinfo, mount_id) {
        Ok(fields) => fields,
        Err(MountLookupError::MountNotFound) => {
            return Err(NetError::new(
                NetErrorCode::Internal,
                "mount of netns directory not found in mountinfo",
            ));
        }
        Err(_) => {
            return Err(NetError::new(
                NetErrorCode::Internal,
                "mount of netns directory is malformed or duplicated in mountinfo",
            ));
        }
    };
    let shared = fields
        .iter()
        .skip(6)
        .take_while(|f| **f != b"-")
        .any(|f| f.starts_with(b"shared:"));
    if shared {
        Err(NetError::new(
            NetErrorCode::FailedPrecondition,
            "netns directory must not be on a shared mount (make it private first)",
        ))
    } else {
        Ok(())
    }
}

/// `/proc/self/mountinfo` の読み込み上限（無制限確保の防止。cli の doctor と同じ 4 MiB）。
const MAX_MOUNTINFO_READ: u64 = 4 * 1024 * 1024;

/// 固定済みの置き場ディレクトリの伝播を検査する。
///
/// 開いた fd（`PinDir::file`）の mount ID（fdinfo の `mnt_id`）で mountinfo の行を引く。pin の bind 元は
/// この fd 経由で作ったファイルのため同じマウントに属し、fd がマウントを保持する間 ID は変わらない
/// （lazy umount 等で mountinfo から外れていれば `MountNotFound` で拒否される）。
/// mountinfo は上限つきで生バイトのまま読み、上限超過は拒否する。
fn check_dir_propagation(dir: &PinDir) -> Result<(), NetError> {
    let id =
        file_mount_id(&dir.file).map_err(|e| io_error("read fdinfo of netns directory", &e))?;
    let raw = read_mountinfo()?;
    check_propagation(&raw, id)
}

/// `/proc/self/mountinfo` を上限つき（[`MAX_MOUNTINFO_READ`]）で生バイトのまま読む。上限超過は拒否する。
///
/// 呼び出し元は [`check_dir_propagation`]（置き場の伝播検査）と [`unpin_in_dir`]（pin のマウント判定）。
fn read_mountinfo() -> Result<Vec<u8>, NetError> {
    use std::io::Read as _;
    let mut raw = Vec::new();
    fs::File::open("/proc/self/mountinfo")
        .and_then(|f| f.take(MAX_MOUNTINFO_READ + 1).read_to_end(&mut raw))
        .map_err(|e| io_error("read mountinfo", &e))?;
    if u64::try_from(raw.len()).map_or(true, |n| n > MAX_MOUNTINFO_READ) {
        return Err(NetError::new(
            NetErrorCode::Internal,
            "mountinfo is too large",
        ));
    }
    Ok(raw)
}

/// 作った pin ファイルを消す（消せたら `PINS` の記録も外す）。失敗は `Present`（残っていると分かる）で報告する。
///
/// 削除の直前にパスの実体が作成時の `fid` であることを照合し、別の実体へ差し替わっていれば消さない
/// （`Unknown`。作成した pin の所在が分からないため）。記録の無いものを消さない点は `unpin_path` と同じ。
fn remove_pin_file(pin: &Path, fid: FileId) -> Option<ResourceState> {
    match fs::symlink_metadata(pin) {
        Ok(m) if file_id(&m) == fid => {}
        Ok(_) => return Some(ResourceState::Unknown),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            forget_pin(fid);
            return None;
        }
        Err(_) => return Some(ResourceState::Present),
    }
    match fs::remove_file(pin) {
        Ok(()) => {
            forget_pin(fid);
            None
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            forget_pin(fid);
            None
        }
        Err(_) => Some(ResourceState::Present),
    }
}

/// [`remove_pin_file`] に加え、消せた（または既に無かった）ときは永続の所有記録 `.owned/<name>` も、
/// 中身が自分の世代（pin ファイルの識別子と連番）と一致するときだけ消す。新しい世代の記録は消さない。
fn remove_pin_file_in(dir: &PinDir, name: &std::ffi::OsStr, fid: FileId) -> Option<ResourceState> {
    let rec = lookup_pin(fid);
    let left = remove_pin_file(&dir.entry(name), fid);
    if left.is_none() {
        forget_ledger(dir, name, rec);
    }
    left
}

/// 永続の所有記録を、`rec`（メモリの記録から控えた自分の世代）と一致するときだけ消す。失敗は無視する
/// （pin の無い古い記録は無害で、次の作成が上書きする）。
fn forget_ledger(dir: &PinDir, name: &std::ffi::OsStr, rec: Option<PinRecord>) {
    let (Some(rec), Some(n)) = (rec, name.to_str()) else {
        return;
    };
    if let Ok(owned) = OwnedDir::open(dir, false) {
        owned.remove_if_matches(n, rec.file, rec.serial);
    }
}

/// `base` 直下に `id` 名の pin を作り、新しい netns をそこへ固定する。
///
/// 成功時は `ContainerNetns`（fd と pin パス）と、検査して開いた置き場ディレクトリの識別子
/// (st_dev, st_ino) を返す。識別子は接続処理が IPAM へ記録し、ネットワーク削除
/// （`network::delete_network`。TASK-139.4）が置き場の差し替えの検出に使う（[`pin_exists_in`]）。失敗時は自分が作ったファイルだけを片付け、
/// 時間切れ等で mount の有無が不明なら削除せず `leftover = Some(Unknown)` で報告する。`timeout` は
/// 使い捨てスレッドの完了待ちの期限（REPAIR-5）。時間切れ後もスレッドは裏で完走しうる。
///
/// 置き場ディレクトリは検査時に開いた fd で固定し（[`open_pin_dir`]）、pin ファイルの作成・伝播検査・
/// 失敗時や時間切れ後の後始末はすべて `/proc/self/fd/<dirfd>/<名前>` 経由で同じ実体に対して行う。
/// 検査後に `base` やその祖先が差し替えられても、検査していない場所に pin を作ったり消したりしない。
///
/// `owner_token` は pin を作る接続の所有トークン（意図記録と同じ値）。所有記録に載せ、[`unpin_owned_in`] が
/// 照合する。接続に属さない netns（none モード・事前作成）は `None`。
pub(crate) fn create_pinned(
    base: &Path,
    id: &EndpointId,
    owner_token: Option<&str>,
    timeout: Duration,
    recorder: &Arc<dyn NetOpRecorder>,
) -> Result<(ContainerNetns, FileId), NetnsFailure> {
    let fail = |error: NetError, leftover: Option<ResourceState>| NetnsFailure { error, leftover };
    if owner_token.is_some_and(|t| !token_is_sane(t)) {
        return Err(fail(
            NetError::new(
                NetErrorCode::InvalidArgument,
                "netns owner token is invalid",
            ),
            None,
        ));
    }
    let dir = Arc::new(open_pin_dir(base).map_err(|e| fail(e, None))?);
    let name = std::ffi::OsStr::new(id.as_str());
    // 呼び出し側へ返す pin パス（runtime の join・`unpin_path` に使う名前）。
    let pin = base.join(name);
    // 本関数内の操作に使う、固定したディレクトリ経由のパス。
    let via = dir.entry(name);
    // 永続の所有記録の置き場。何かを作る前に開き、使えなければ何も作らずに失敗する。
    let owned = OwnedDir::open(&dir, true).map_err(|e| fail(e, None))?;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(&via)
        .map_err(|e| fail(io_error("create netns pin file", &e), None))?;
    // 作成した実体の識別子を記録する。`unpin_path` が「本モジュールが作った pin」だけを対象にする根拠で、
    // 以降の失敗時の削除（`remove_pin_file`）も、この識別子と一致する実体だけを消す。
    let fid = match file.metadata() {
        Ok(m) => file_id(&m),
        Err(e) => {
            // 識別子を取れないので照合つきの削除ができない。消さずに残置として報告する（fail-closed）。
            return Err(fail(
                io_error("stat netns pin file", &e),
                Some(ResourceState::Present),
            ));
        }
    };
    register_pin(fid, dir.id);
    // 作成時の mode は umask で削られうる（例: umask 0777 → 0000）。`check_pin_file_attrs` が要求する
    // 厳密な 0o400 にするため、保持した fd（fchmod）で明示設定する。パスは再解決しない。
    if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o400)) {
        return Err(fail(
            io_error("chmod netns pin file", &e),
            remove_pin_file_in(&dir, name, fid),
        ));
    }
    // 永続の所有記録を、netns を固定する前に置く（`ns=-`）。完了後に `ns` つきで置き換える。
    // 記録できなければ pin を作らずに失敗する（再起動後に照合できない pin を作らない）。
    let serial = lookup_pin(fid).map_or(0, |r| r.serial);
    let write_ledger = |ns: Option<FileId>| {
        owned.replace(
            id.as_str(),
            &OwnerRecord {
                endpoint: id.as_str().to_owned(),
                file: fid,
                ns,
                serial,
                token: owner_token.map(str::to_owned),
            },
        )
    };
    if let Err(e) = write_ledger(None) {
        return Err(fail(e, remove_pin_file_in(&dir, name, fid)));
    }
    let target = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd())).map_err(|_| {
        fail(
            NetError::new(NetErrorCode::Internal, "invalid pin target"),
            remove_pin_file_in(&dir, name, fid),
        )
    })?;

    // 伝播検査は pin ファイルの作成後に行う（既存物への `AlreadyExists` を先に返すため）。
    // 拒否したら自分が作ったファイルだけ消す。
    if let Err(e) = check_dir_propagation(&dir) {
        return Err(fail(e, remove_pin_file_in(&dir, name, fid)));
    }
    let via_c = CString::new(via.as_os_str().as_bytes()).map_err(|_| {
        fail(
            NetError::new(NetErrorCode::InvalidArgument, "netns path contains NUL"),
            remove_pin_file_in(&dir, name, fid),
        )
    })?;

    let handoff: Arc<Handoff> = Arc::new((Mutex::new(Slot::Pending), Condvar::new()));
    let worker_handoff = Arc::clone(&handoff);
    let worker_via = via.clone();
    let worker_name = name.to_owned();
    // ワーカーが後始末を担う間も `/proc/self/fd/<dirfd>` を有効に保つ。
    let worker_dir = Arc::clone(&dir);
    // 時間切れ後もワーカーが完走するまで `unpin_path` を拒否させる（unlink との競合防止）。
    let inflight = InflightGuard::new(fid);
    let spawned = thread::Builder::new()
        .name("fandhe-netns".to_owned())
        .spawn(move || {
            // `file` を握ったまま mount することで、`/proc/self/fd/<n>` が差し替え不能な対象を指す。
            let _hold = file;
            let dir = worker_dir;
            let inflight = inflight;
            let result = unshare_and_pin(&target).map(|(fd, ns_id, sock)| {
                #[cfg(feature = "attach-fault-test-support")]
                write_ns_to_stale_record(ns_id);
                set_pin_ns(fid, ns_id);
                (fd, sock)
            });
            let (lock, cv) = &*worker_handoff;
            let mut slot = lock.lock().unwrap_or_else(PoisonError::into_inner);
            if matches!(*slot, Slot::Abandoned) {
                // 呼び出し側は期限切れで見切り済み。完了した副作用はこのスレッドが回収する。
                drop(slot);
                reclaim_abandoned(&dir, &worker_name, &via_c, &worker_via, fid, result.is_ok());
                drop(inflight);
            } else {
                drop(inflight);
                *slot = Slot::Done(result);
                cv.notify_one();
            }
        });
    if spawned.is_err() {
        return Err(fail(
            NetError::new(
                NetErrorCode::ResourceExhausted,
                "failed to spawn netns thread",
            ),
            remove_pin_file_in(&dir, name, fid),
        ));
    }

    let (lock, cv) = &*handoff;
    let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
    let (mut guard, _) = cv
        .wait_timeout_while(guard, timeout, |s| matches!(s, Slot::Pending))
        .unwrap_or_else(PoisonError::into_inner);
    // 未完了なら、ロックを握ったまま `Abandoned` にして回収をスレッドへ引き継ぐ（完了との競合を防ぐ）。
    match std::mem::replace(&mut *guard, Slot::Abandoned) {
        Slot::Done(Ok((fd, sock))) => {
            // bind 以降は呼び出し側スレッドで行う（bind は socket 作成時の netns を引き継ぐ）。
            // 完全な所有記録（`ns` つき）へ置き換えてからハンドルを作る。置けなければ pin を解除して失敗する
            // （生きている pin の所有記録は常に完全、という不変条件を保つ）。
            let ns = lookup_pin(fid).and_then(|r| r.ns);
            let route = match ns {
                Some(_) => write_ledger(ns),
                None => Err(NetError::new(
                    NetErrorCode::Internal,
                    "netns identity was not recorded",
                )),
            }
            .and_then(|()| NetlinkRouteSocket::from_unbound_route_fd(sock, Arc::clone(recorder)));
            match route {
                Ok(route) => Ok((
                    ContainerNetns {
                        fd,
                        pin: pin.into_boxed_path(),
                        created: Box::new(CreatedPin {
                            id: PinIdentity {
                                dev: fid.0,
                                ino: fid.1,
                                serial,
                            },
                            dir: dir.id,
                            boot: read_boot_id().ok(),
                        }),
                        route: Some(route),
                    },
                    dir.id,
                )),
                Err(error) => {
                    // pin は mount 済み。ハンドルを作れないので、ここで pin を解除して片付ける。
                    drop(fd);
                    drop(guard);
                    // `base` を再解決せず、固定済みの `dir` 経由で所有照合・解除する。
                    let leftover = match unpin_in_dir(&dir, name, None, MountPolicy::Unmount) {
                        Ok(()) => None,
                        Err(_) => Some(ResourceState::Present),
                    };
                    Err(fail(error, leftover))
                }
            }
        }
        Slot::Done(Err(error)) => Err(fail(error, remove_pin_file_in(&dir, name, fid))),
        Slot::Pending => Err(fail(
            NetError::new(NetErrorCode::Timeout, "timed out creating netns"),
            Some(ResourceState::Unknown),
        )),
        Slot::Abandoned => Err(fail(
            NetError::new(NetErrorCode::Internal, "netns handoff in unexpected state"),
            Some(ResourceState::Unknown),
        )),
    }
}

/// 使い捨てスレッドから呼び出し側への結果の受け渡し状態。
enum Slot {
    /// スレッドが未完了。
    Pending,
    /// スレッドが完了し、結果を置いた。
    Done(Result<(OwnedFd, OwnedFd), NetError>),
    /// 呼び出し側が期限切れで見切った。以後の後始末は完了時のスレッドが担う。
    Abandoned,
}

type Handoff = (Mutex<Slot>, Condvar);

/// 見切られた後に完了したスレッドが、自分の副作用を戻す。`mounted` なら pin をアンマウントし、
/// アンマウントできた（またはマウントが無かった）場合だけ自分が `create_new` で作った pin ファイルを
/// 削除する。アンマウントに失敗したら pin ファイルを残す（呼び出し側へ報告済みの pin パスから
/// `unpin_path` で再試行できるようにするため。ファイルを消すとマウントが名前を失ってリークする）。
/// 失敗しても報告先は無い（時間切れ時点で `Unknown` を返済み）。
///
/// `via_c` / `via` は固定した置き場ディレクトリ経由のパス（`/proc/self/fd/<dirfd>/<名前>`）。呼び出し側の
/// ワーカーがディレクトリの fd を保持している間だけ有効。
fn reclaim_abandoned(
    dir: &PinDir,
    name: &std::ffi::OsStr,
    via_c: &CStr,
    via: &Path,
    fid: FileId,
    mounted: bool,
) {
    if mounted && sys::unmount_detach(via_c).is_err() {
        return;
    }
    let rec = lookup_pin(fid);
    if remove_pin_file(via, fid).is_none() {
        forget_ledger(dir, name, rec);
    }
}

/// pin を外す（`umount2(MNT_DETACH)` → ファイル削除）。fd を drop し参照が尽きれば、カーネルが
/// netns と中に残った peer veth を破棄する。ロールバックと、`network::delete_network`（TASK-139.4）が共用する。
///
/// 失敗時は `ns`（fd と pin パス）を [`UnpinFailure`] に入れて返し、呼び出し側が再試行できる。
/// 再試行しても、アンマウント済みやファイル削除済みの途中状態から続行できる。検証は [`unpin_path`] と同じ。
///
/// 加えて、パスの指す置き場が pin を作ったときの実体であることを照合する。置き場が動いた・差し替わった・
/// 開けないときは、pin が無く見えても `Ok`（外した）とせずに断る（pin は動いた先に残りうる。NET-1・SEC-1）。
pub(crate) fn unpin(ns: ContainerNetns) -> Result<(), UnpinFailure<ContainerNetns>> {
    let result = split_pin_path(&ns.pin).and_then(|(parent, name)| {
        let dir = open_recorded_pin_dir(parent, ns.created.dir).map_err(|e| match e.code() {
            // `NotFound` のまま返すと、呼び出し側が「もう無い」（片付け済み）と読む。
            NetErrorCode::NotFound => NetError::new(
                NetErrorCode::FailedPrecondition,
                "netns directory used at attach is missing",
            ),
            _ => e,
        })?;
        unpin_in_dir(&dir, name, None, MountPolicy::Unmount)
    });
    match result {
        Ok(()) => Ok(()),
        Err(error) => Err(UnpinFailure { error, netns: ns }),
    }
}

/// pin パスだけから netns の pin を解除する（`ContainerNetns` を手放した後の再試行用）。
///
/// ロールバックで `unpin` が失敗するとマウントとファイルだけが残る。接続失敗の報告
/// （`AttachRollbackReport::leftover`）の pin パスを同じプロセス内で渡すと、アンマウントとファイル削除をやり直せる
/// （所有記録は解除に成功するまで残る）。すでに消えている（`ENOENT`）場合は成功扱い（冪等）。
/// 置き場の識別子を受け取らないので、置き場が動いた後の成功は、pin が外れた証明にならない（請求書で回収する）。
///
/// 任意ファイルの削除・他者の pin の解除を防ぐため（P0）、次のすべてを満たす pin だけを対象にする（fail-closed）。
/// - 絶対パスで、親ディレクトリが置き場の検証（symlink でない・group / other 書き込み不可・実効 UID 所有）に通る。
///   親は開いた fd で固定し、以降は `/proc/self/fd/<dirfd>/<名前>` 経由で操作する（検査後に差し替えられない）
/// - 本プロセスの `create_pinned` が作って未解除の pin で、作成時に控えた「pin ファイルの (dev, ino)」（未マウント時）または
///   「固定した netns の (dev, ino)」（nsfs マウント中）に、操作の直前に stat し直した現在の実体が一致する。その作成は、
///   置き場の所有記録 `.owned/<名前>` の `file`・`serial` とも一致する（番号は使い回されうる。所有記録を読めないときに外せるのは
///   未マウントの pin ファイルだけ。`find_record`）。記録が無い pin
///   （作成プロセスの終了後・再起動後の残置）は、マウントの有無に関わらず umount・削除の前に `FailedPrecondition` で拒否する
///   （形だけでは本モジュールが作った pin と証明できず、任意の空ファイルの削除や同一 UID の別プロセスの netns の破棄に
///   つながるため）。プロセスをまたぐ清掃は `unpin_path_expecting`（請求書の識別子と置き場の `.owned/<名前>` の
///   所有記録の三者照合）だけが扱い、識別子を持たない本関数は扱わない（連番で世代を固定できないため）
/// - pin を開いた fd の mount ID が置き場と同じ（未マウント）か、その ID の mountinfo の行が `nsfs` である
/// - アンマウント後の実体が、作成時の pin ファイル（上記 inode）かつ本モジュールが作った形
///   （実効 UID 所有・mode `0o400`・サイズ 0 の通常ファイル）
/// - `create_pinned` の時間切れ後も裏で動作中のワーカーが居る pin ではない（完了まで `FailedPrecondition` で拒否する。
///   unlink が先行すると名前の無い netns マウントがリークするため。完了後に再試行すれば回収済みか解除できる）
///
/// 残る隙間: 親ディレクトリ内の最終要素の差し替えは、同ディレクトリへ書ける実効 UID 本人にしかできず、stat から
/// umount / unlink までの数命令の間に限られる。
pub fn unpin_path(pin: &Path) -> Result<(), NetError> {
    unpin_path_checked(pin, None, MountPolicy::Unmount)
}

/// 現在の pin の識別子と、それを作った置き場の識別子（本プロセスの作成記録）を返す。記録が無い・pin が
/// 無いときは `None`。何も変更しない。attach の取り残しの請求書が、どの接続世代の pin を指すかを固定する
/// ために使う（NET-1）。置き場は作成時に開いた fd の値で、`pin` の親からは採り直さない（SEC-1）。
pub(crate) fn pin_identity(pin: &Path) -> Result<Option<CreatedPin>, NetError> {
    let m = match fs::symlink_metadata(pin) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_error("stat netns pin", &e)),
    };
    Ok(lookup_pin(file_id(&m)).map(|r| CreatedPin {
        id: PinIdentity {
            dev: r.file.0,
            ino: r.file.1,
            serial: r.serial,
        },
        dir: r.dir,
        // 記録は本プロセスが作った pin だけなので、今の boot ID が作成時の boot ID になる。
        boot: read_boot_id().ok(),
    }))
}

/// [`unpin_path`] に加え、現在の pin が `expected`（請求書に控えた識別子）と同じ作成のものであることを、
/// 解除の直前に所有記録と照合する。別世代の pin（同じ名前に作り直されたもの）は `FailedPrecondition` で
/// 拒否し何も解除しない（NET-1）。
///
/// `dir_id` は pin を作った置き場の識別子。`pin` の親が別の実体なら、pin の有無に依らず拒否する。一致すれば、pin が
/// 既に無くても成功（冪等）。`None`（識別子を控えていない請求書）では、pin が無いことを解除済みと数えず拒否する。
pub(crate) fn unpin_path_expecting(
    pin: &Path,
    dir_id: Option<FileId>,
    expected: PinIdentity,
) -> Result<(), NetError> {
    let (parent, name) = split_pin_path(pin)?;
    let dir = match dir_id {
        Some(id) => open_recorded_pin_dir(parent, id)?,
        None => {
            let dir = open_pin_dir(parent)?;
            match fs::symlink_metadata(dir.entry(name)) {
                Ok(_) => dir,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(NetError::new(
                        NetErrorCode::FailedPrecondition,
                        UNPROVEN_PIN_DIR,
                    ));
                }
                Err(e) => return Err(io_error("stat netns pin", &e)),
            }
        }
    };
    unpin_in_dir(&dir, name, Some(expected), MountPolicy::Unmount)
}

/// [`unpin_path_expecting`] と同じ照合に加え、マウントが 1 つでもあれば umount せずに拒否する
/// （ホストの再起動をまたぐ記録だけの detach 用。NET-1・SEC-1）。
///
/// 前の boot の nsfs マウントは再起動で残らないので、マウントが見えるなら今の boot の別の利用者のものである。
/// nsfs の inode 番号は boot をまたいで再利用されうるため、識別子の照合だけで umount させない。
/// 消せるのは、未マウントで、所有記録と請求書の識別子が一致する空の pin ファイルだけ。
pub(crate) fn unpin_stale_path_expecting(
    pin: &Path,
    expected: PinIdentity,
) -> Result<(), NetError> {
    unpin_path_checked(pin, Some(expected), MountPolicy::Refuse)
}

/// 意図記録か請求書だけが残った接続の pin を外す（NET-1・SEC-1・#5833）。
///
/// - 前提: `dir` は記録した識別子と照合して開いた置き場（[`open_recorded_pin_dir`]）、`token` は記録の世代つきの
///   所有トークン。稼働中の接続の pin も証明に通るので、排他ロック・確定記録が無いこと・コンテナが動いていないことは呼び出し元が確かめる
/// - 外す条件: 所有記録のトークンが `token`、記録の識別子がカーネルの実体と一致
/// - 戻り値: 外した、または pin が既に無ければ `Ok`
/// - エラー: 1 つでも証明できなければ何も変えない。トークンの無い所有記録（v1）も証明できない扱い。マウントの
///   下の pin ファイルは umount 後にしか確かめられず、違えばファイルと記録を残して失敗する
///
/// 呼び出し元は `network::reconcile::pending`。
pub(crate) fn unpin_owned_in(dir: &PinDir, id: &EndpointId, token: &str) -> Result<(), NetError> {
    unpin_owned_checked(dir, id, token, MountPolicy::Unmount)
}

/// [`unpin_owned_in`] が外せる pin か、または pin が無いことを確かめる。何も変えない。
/// ほかの資源（host veth）を消す前に、pin の所有も証明できることを確かめるために使う。マウントの下のファイルと
/// umount の成否は確かめられないので、`Ok` の後でも [`unpin_owned_in`] は失敗しうる。
pub(crate) fn prove_owned_in(dir: &PinDir, id: &EndpointId, token: &str) -> Result<(), NetError> {
    unpin_owned_checked(dir, id, token, MountPolicy::ProveOnly)
}

fn unpin_owned_checked(
    dir: &PinDir,
    id: &EndpointId,
    token: &str,
    policy: MountPolicy,
) -> Result<(), NetError> {
    let name = std::ffi::OsStr::new(id.as_str());
    match fs::symlink_metadata(dir.entry(name)) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_error("stat netns pin", &e)),
    }
    let ledger = OwnedDir::open(dir, false)?.read(id.as_str())?;
    if ledger.token.as_deref() != Some(token) {
        return Err(NetError::new(
            NetErrorCode::FailedPrecondition,
            "netns pin is not owned by this attach",
        ));
    }
    // 照合した記録の識別子に固定する。以後に作り直された pin は `unpin_in_dir` が拒否する。
    let expected = PinIdentity {
        dev: ledger.file.0,
        ino: ledger.file.1,
        serial: ledger.serial,
    };
    unpin_in_dir(dir, name, Some(expected), policy)
}

/// pin にマウントがあったときの扱い。
#[derive(Clone, Copy, PartialEq, Eq)]
enum MountPolicy {
    /// 所有を証明できれば umount してから消す（通常の解除）。
    Unmount,
    /// マウントがあれば umount の前に拒否する（前の boot の残骸の回収）。
    Refuse,
    /// 所有の証明だけを行い、umount も削除もしない。
    ProveOnly,
}

/// pin の絶対パスを置き場と名前に分ける。
fn split_pin_path(pin: &Path) -> Result<(&Path, &std::ffi::OsStr), NetError> {
    let bad = |msg| NetError::new(NetErrorCode::InvalidArgument, msg);
    if !pin.is_absolute() {
        return Err(bad("netns pin path must be absolute"));
    }
    match (pin.parent(), pin.file_name()) {
        (Some(parent), Some(name)) => Ok((parent, name)),
        _ => Err(bad("netns pin path must name a file")),
    }
}

fn unpin_path_checked(
    pin: &Path,
    expected: Option<PinIdentity>,
    policy: MountPolicy,
) -> Result<(), NetError> {
    let (parent, name) = split_pin_path(pin)?;
    match fs::symlink_metadata(pin) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_error("stat netns pin", &e)),
    }
    let dir = open_pin_dir(parent)?;
    unpin_in_dir(&dir, name, expected, policy)
}

/// 固定済みの置き場ディレクトリ `dir` 配下の `name` の pin を解除する（[`unpin_path`] の本体）。
///
/// `create_pinned` の失敗時後始末は、パスを再解決せず自分が固定した `dir` を渡してここへ来る
/// （検査後に `base` やその祖先が差し替えられても、検査していない場所の pin を扱わない）。
/// 所有照合・解除の条件は [`unpin_path`] と同じ。
fn unpin_in_dir(
    dir: &PinDir,
    name: &std::ffi::OsStr,
    expected: Option<PinIdentity>,
    policy: MountPolicy,
) -> Result<(), NetError> {
    let via = dir.entry(name);
    let euid = sys::effective_uid();

    // 固定済みの dirfd からの相対で pin を O_PATH|O_NOFOLLOW で開き、inode と mount ID を同じ fd から取る
    // （パス文字列での照合をしない）。O_PATH のため FIFO・デバイスでも副作用が無い。
    let c_name = CString::new(name.as_bytes())
        .map_err(|_| NetError::new(NetErrorCode::InvalidArgument, "netns pin name contains NUL"))?;
    let pin_file = match sys::open_path_nofollow_at(dir.file.as_fd(), &c_name) {
        Ok(fd) => File::from(fd),
        Err(SysError::Os(e)) if e == sys::ENOENT => return Ok(()),
        Err(e) => return Err(sys_error("open netns pin", e)),
    };
    let pin_meta = pin_file
        .metadata()
        .map_err(|e| io_error("stat netns pin", &e))?;
    let current = if pin_meta.file_type().is_file() {
        file_id(&pin_meta)
    } else {
        return Err(NetError::new(
            NetErrorCode::FailedPrecondition,
            "netns pin path is not a regular file",
        ));
    };
    let pin_mnt_id =
        file_mount_id(&pin_file).map_err(|e| io_error("read fdinfo of netns pin", &e))?;
    let dir_mnt_id =
        file_mount_id(&dir.file).map_err(|e| io_error("read fdinfo of netns directory", &e))?;
    let record = find_record(dir, name, current, expected.is_some())?;
    // 請求書に控えた識別子があれば、現在の pin が同じ作成のものでなければ何も解除しない（別世代の pin を守る）。
    if let Some(want) = expected {
        let same = record.is_some_and(|r| {
            r.file.0 == want.dev && r.file.1 == want.ino && r.serial == want.serial
        });
        if !same {
            return Err(NetError::new(
                NetErrorCode::FailedPrecondition,
                "netns pin is not the one this claim was issued for",
            ));
        }
    }
    // 動作中ワーカーの pin は、どの経路のパスで指定されても実体（作成時の識別子）で判定して拒否する。
    if inflight_contains(current) || record.is_some_and(|r| inflight_contains(r.file)) {
        return Err(NetError::new(
            NetErrorCode::FailedPrecondition,
            "netns pin creation is still in progress; retry later",
        ));
    }
    let raw = read_mountinfo()?;
    let state = pin_mount_state(&raw, pin_mnt_id, dir_mnt_id).map_err(|e| match e {
        MountLookupError::MountNotFound => NetError::new(
            NetErrorCode::Internal,
            "mount of netns pin not found in mountinfo",
        ),
        _ => NetError::new(
            NetErrorCode::Internal,
            "mount of netns pin is malformed or duplicated in mountinfo",
        ),
    })?;
    if policy == MountPolicy::Refuse && state != PinMount::None {
        return Err(NetError::new(
            NetErrorCode::FailedPrecondition,
            "netns pin is mounted in this boot",
        ));
    }
    // アンマウント後に現れるべき pin ファイルの識別子。
    let expected_file: Option<FileId> = match state {
        PinMount::None => {
            // 記録の無いファイルは、形（実効 UID 所有・0o400・空）が pin と同じでも削除しない（fail-closed）。
            // 形だけでは本モジュールが作った pin と証明できず、呼び出し側が指定した任意の空ファイルを
            // 消しうるため。記録が netns 側（`r.ns`）とだけ一致する場合（マウントが無いのに nsfs の inode が
            // 見える）も、作成した状態ではないので拒否する。
            let Some(r) = record else {
                return Err(not_our_pin());
            };
            if r.file != current {
                return Err(not_our_pin());
            }
            Some(current)
        }
        PinMount::Nsfs => {
            // 所有を証明できない nsfs マウントは umount 前に拒否する（fail-closed）。umount すると
            // 後続の検査で拒否しても名前空間は既に切り離されており、同一 UID の別プロセスの pin を
            // 破棄しうる。`record` は所有記録と照合済みで、ここでは nsfs の inode を照合する。
            let Some(r) = record else {
                return Err(not_our_pin());
            };
            if Some(current) != r.ns {
                return Err(not_our_pin());
            }
            if policy == MountPolicy::ProveOnly {
                return Ok(());
            }
            let c_via = CString::new(via.as_os_str().as_bytes()).map_err(|_| {
                NetError::new(NetErrorCode::InvalidArgument, "netns path contains NUL")
            })?;
            // 直前に再照合する（stat からの間に別の実体へ差し替わっていれば解除しない）。
            match fs::symlink_metadata(&via) {
                Ok(m) if file_id(&m) == current => {}
                Ok(_) => return Err(not_our_pin()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    forget_pin(r.file);
                    forget_ledger(dir, name, Some(r));
                    return Ok(());
                }
                Err(e) => return Err(io_error("stat netns pin", &e)),
            }
            match sys::unmount_detach(&c_via) {
                Ok(()) => {}
                // 並行して外れた場合。実体の検査は下で行う。
                Err(SysError::Os(e)) if e == sys::EINVAL || e == sys::ENOENT => {}
                Err(e) => return Err(sys_error("umount", e)),
            }
            Some(r.file)
        }
        PinMount::Other => {
            return Err(NetError::new(
                NetErrorCode::FailedPrecondition,
                "netns pin path is mounted but not as a netns",
            ));
        }
    };
    // アンマウント後の実体が作成時の pin ファイルであることを再検査する（重ねマウントが残っていれば
    // nsfs の inode になり、差し替えられていれば別 inode になり、いずれも拒否される）。
    let final_id = match fs::symlink_metadata(&via) {
        Ok(m) => {
            let id = file_id(&m);
            match expected_file {
                Some(e) if id != e => return Err(not_our_pin()),
                _ => {}
            }
            check_pin_file_attrs(m.file_type().is_file(), m.mode(), m.uid(), m.len(), euid)?;
            id
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if policy == MountPolicy::ProveOnly {
                return Ok(());
            }
            if let Some(r) = record {
                forget_pin(r.file);
                forget_ledger(dir, name, Some(r));
            }
            return Ok(());
        }
        Err(e) => return Err(io_error("stat netns pin", &e)),
    };
    if policy == MountPolicy::ProveOnly {
        return Ok(());
    }
    match fs::remove_file(&via) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_error("remove netns pin file", &e)),
    }
    if let Some(r) = record {
        forget_pin(r.file);
        forget_ledger(dir, name, Some(r));
    }
    forget_pin(final_id);
    Ok(())
}

/// `name` の pin を作った記録を返す（NET-1・SEC-1・#6065）。証明できる記録が無ければ `None` か `Err`。何も変えない。
///
/// - 番号（`current`）だけでは決めない。消えた pin の記録がメモリに残り、同じ番号を別のプロセスの pin が引きうる。
///   名前に結びつく所有記録 `.owned/<name>` を読み、`file` と `serial` が同じ作成のメモリの記録を使う
/// - メモリに無い作成（別のプロセス・再起動前）は、`claimed`（呼び出し元が請求書の識別子と照合する）のときだけ所有記録から返す
/// - 所有記録が読めなければ、返すのは未マウントの pin ファイル自身の記録だけ（最初の所有記録を書く前に失敗した残り）。
///   マウント中の pin は、作った本人のものでも番号だけでは証明できないので断る（手動回収）
fn find_record(
    dir: &PinDir,
    name: &std::ffi::OsStr,
    current: FileId,
    claimed: bool,
) -> Result<Option<PinRecord>, NetError> {
    let ledger = name
        .to_str()
        .ok_or_else(not_our_pin)
        .and_then(|n| OwnedDir::open(dir, false)?.read(n));
    match ledger {
        Ok(l) => Ok(lookup_pin(l.file)
            .filter(|r| r.file == l.file && r.serial == l.serial)
            .or_else(|| {
                claimed.then_some(PinRecord {
                    file: l.file,
                    ns: l.ns,
                    serial: l.serial,
                    dir: dir.id,
                })
            })),
        Err(e) => match lookup_pin(current) {
            Some(r) if r.file == current => Ok(Some(r)),
            None if !claimed => Ok(None),
            _ => Err(e),
        },
    }
}

fn not_our_pin() -> NetError {
    NetError::new(
        NetErrorCode::FailedPrecondition,
        "path is not a netns pin created by this process",
    )
}

/// ファイルの識別子 (st_dev, st_ino)。
type FileId = (u64, u64);

fn file_id(m: &fs::Metadata) -> FileId {
    (m.dev(), m.ino())
}

/// `create_pinned` が作った pin の記録。`file` は pin ファイル自身、`ns` はマウント後に見える netns の識別子。
#[derive(Clone, Copy)]
struct PinRecord {
    file: FileId,
    ns: Option<FileId>,
    /// 作成ごとに払い出す連番（プロセス内で単調増加）。inode 番号は解除後に再利用されうるため、
    /// 同じ名前に作り直された別世代の pin を区別する（請求書の `PinIdentity`。NET-1）。
    serial: u64,
    /// pin を作った置き場。`create_pinned` が開いて固定した [`PinDir`] の識別子。
    dir: FileId,
}

/// pin の作成の連番の払い出し元（直前に払い出した値）。
static PIN_SERIAL: AtomicU64 = AtomicU64::new(0);

/// 作成の連番を払い出す。プロセス内で単調増加し、現在時刻（UNIX epoch からの ns）を下限にするため、
/// 再起動後の値は前のプロセスの値より大きくなる（請求書・永続の所有記録の連番が再起動をまたいで
/// 衝突しない）。時計が戻った場合に限り衝突しうるが、照合は dev:ino の一致も要るため、
/// 実害には複数の偶然の一致が必要になる（残余リスクとして `docs/design/network-reclaim-persistence.md` に記す）。
fn next_pin_serial() -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or(0);
    let prev = PIN_SERIAL
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |p| {
            Some(p.saturating_add(1).max(now))
        })
        .unwrap_or(0);
    prev.saturating_add(1).max(now)
}

/// 本プロセスが作成して未解除の pin。`unpin_path` が所有の証明に使う（形の検査だけでは足りないため）。
static PINS: Mutex<Vec<PinRecord>> = Mutex::new(Vec::new());

fn register_pin(file: FileId, dir: FileId) {
    let mut v = PINS.lock().unwrap_or_else(PoisonError::into_inner);
    v.retain(|r| r.file != file);
    let serial = next_pin_serial();
    v.push(PinRecord {
        file,
        ns: None,
        serial,
        dir,
    });
}

/// `file` の記録に、固定した netns の識別子 `ns` を書き、同じ `ns` を持つほかの記録からは外す（NET-1・SEC-1・#6061）。
///
/// - 前提: `ns` は `file` のために新しく作った netns で、呼び出し元がその fd を握っている。カーネルは生きている
///   netns の番号を使い回さないので、ほかの記録の `ns` は消えた netns を指す
/// - 前提: `file` は先に [`register_pin`] で記録してある（記録が無いと、ほかの記録から外すだけになる）
/// - 外すのは `ns` だけ。umount 済みで pin ファイルが残った記録は、`file` で引いて解除をやり直せる
fn set_pin_ns(file: FileId, ns: FileId) {
    let mut v = PINS.lock().unwrap_or_else(PoisonError::into_inner);
    for r in v.iter_mut().filter(|r| r.ns == Some(ns)) {
        r.ns = None;
    }
    if let Some(r) = v.iter_mut().find(|r| r.file == file) {
        r.ns = Some(ns);
    }
}

/// 試験専用: 次に作る netns の番号を書き込む、古い pin の記録（[`reuse_next_netns_id_for_test`] が置き、1 回で空になる）。
#[cfg(feature = "attach-fault-test-support")]
static STALE_RECORD: Mutex<Option<FileId>> = Mutex::new(None);

/// 試験専用: 次に作る pin の netns が、古い pin `old` と同じ番号を引いた状態を作る（NET-1・SEC-1・#6061）。
///
/// - 前提: `old` は本プロセスが作り、umount 済みで pin ファイルが残っている
/// - 呼び出し元: 結合試験 `netns_pin_reuse_privileged` だけ。書くのは `old` の記録で、照合と解除には手を入れない
/// - エラー: `old` の記録が無ければ `FailedPrecondition`
#[cfg(feature = "attach-fault-test-support")]
pub fn reuse_next_netns_id_for_test(old: &Path) -> Result<(), NetError> {
    let m = fs::symlink_metadata(old).map_err(|e| io_error("stat netns pin", &e))?;
    let id = file_id(&m);
    if lookup_pin(id).is_none_or(|r| r.file != id) {
        return Err(not_our_pin());
    }
    *STALE_RECORD.lock().unwrap_or_else(PoisonError::into_inner) = Some(id);
    Ok(())
}

/// 試験専用: 既にある pin `other`（別のプロセスが作ったもの）の netns が、古い pin `old` と同じ番号を引いた状態を作る
/// （NET-1・SEC-1・#6065）。前提・エラー・書く範囲は [`reuse_next_netns_id_for_test`] と同じ。
#[cfg(feature = "attach-fault-test-support")]
pub fn reuse_netns_id_of_for_test(old: &Path, other: &Path) -> Result<(), NetError> {
    let m = fs::symlink_metadata(other).map_err(|e| io_error("stat netns pin", &e))?;
    reuse_next_netns_id_for_test(old)?;
    write_ns_to_stale_record(file_id(&m));
    Ok(())
}

#[cfg(feature = "attach-fault-test-support")]
fn write_ns_to_stale_record(ns: FileId) {
    let old = STALE_RECORD
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    let mut v = PINS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(r) = v.iter_mut().find(|r| Some(r.file) == old) {
        r.ns = Some(ns);
    }
}

/// 試験専用: 次の pin を作り終えた直後に 1 回だけ呼ぶ処理（[`run_after_next_pin_for_test`] が置く）。
#[cfg(feature = "attach-fault-test-support")]
static AFTER_PIN: Mutex<Option<Box<dyn FnOnce() + Send>>> = Mutex::new(None);

/// 試験専用: 次に作る pin のマウントと所有記録がそろった直後、接続が次の段へ進む前に `hook` を 1 回呼ぶ
/// （接続の途中で置き場が動いた状態を作る。NET-1・SEC-1・#6107）。
///
/// - 呼び出し元: plugin-net の結合試験 `bin_linux` だけ。照合と解除には手を入れない
#[cfg(feature = "attach-fault-test-support")]
pub fn run_after_next_pin_for_test(hook: impl FnOnce() + Send + 'static) {
    *AFTER_PIN.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(hook));
}

#[cfg(feature = "attach-fault-test-support")]
pub(crate) fn run_after_pin_hook() {
    let hook = AFTER_PIN
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(hook) = hook {
        hook();
    }
}

fn forget_pin(file: FileId) {
    PINS.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .retain(|r| r.file != file);
}

fn lookup_pin(id: FileId) -> Option<PinRecord> {
    PINS.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .find(|r| r.file == id || r.ns == Some(id))
        .copied()
}

/// 開いて固定した pin 置き場ディレクトリ。
pub(crate) struct PinDir {
    /// 開いたままにして `/proc/self/fd/<n>` を有効に保つ。
    file: File,
    /// 開いた実体の識別子 (st_dev, st_ino)。
    id: FileId,
}

impl PinDir {
    /// 固定したディレクトリ配下の `name` を指すパス。親のパスが後で差し替えられても同じディレクトリを指す。
    fn entry(&self, name: &std::ffi::OsStr) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd())).join(name)
    }
}

/// 親ディレクトリを検査して開く。パスの検査（symlink でない・書き込み権限・所有者）と、開いた fd の
/// 実体（同じ dev / ino）を突き合わせ、検査と使用の間の差し替えを塞ぐ。
fn open_pin_dir(parent: &Path) -> Result<PinDir, NetError> {
    check_base_dir(parent)?;
    let file = File::open(parent).map_err(|e| io_error("open netns directory", &e))?;
    let opened = file
        .metadata()
        .map_err(|e| io_error("stat netns directory", &e))?;
    let named = fs::symlink_metadata(parent).map_err(|e| io_error("stat netns directory", &e))?;
    if file_id(&opened) != file_id(&named) {
        return Err(NetError::new(
            NetErrorCode::FailedPrecondition,
            "netns directory changed while being opened",
        ));
    }
    check_base_dir_attrs(
        opened.file_type().is_dir(),
        opened.mode(),
        opened.uid(),
        sys::effective_uid(),
    )?;
    Ok(PinDir {
        file,
        id: file_id(&opened),
    })
}

/// [`open_pin_dir`] に加え、開いた実体が記録した識別子 `dir_id` と同じことを確かめる（差し替えの拒否）。
pub(crate) fn open_recorded_pin_dir(dir: &Path, dir_id: FileId) -> Result<PinDir, NetError> {
    let pinned = open_pin_dir(dir)?;
    if pinned.id != dir_id {
        return Err(NetError::new(
            NetErrorCode::FailedPrecondition,
            "netns directory differs from the one used at attach",
        ));
    }
    Ok(pinned)
}

/// 接続時に記録した置き場 `dir`（識別子 `dir_id`）の直下に `id` 名の pin が残っているかを返す
/// （`network::delete_network` の preflight。TASK-139.4・NET-1）。何も変更しない。
///
/// 置き場は作成時と同じ検査（[`open_pin_dir`]。symlink でない・group / other 書き込み不可・実効 UID 所有）を
/// 通して fd で固定し、その識別子が `dir_id` と一致することを確かめてから、固定した fd 経由で pin を
/// `lstat` する。置き場が消えた・移動した・別のディレクトリに差し替わった・権限が緩められた場合は、
/// 接続時の置き場と証明できないので [`PinCheckError::Dir`]（残存 pin を見落とさないため、呼び出し側は
/// 何も変更せずに拒否する）。pin の有無そのものを判定できない場合は [`PinCheckError::Pin`]。
pub(crate) fn pin_exists_in(
    dir: &Path,
    dir_id: (u64, u64),
    id: &EndpointId,
) -> Result<bool, PinCheckError> {
    let pinned = open_recorded_pin_dir(dir, dir_id).map_err(PinCheckError::Dir)?;
    match fs::symlink_metadata(pinned.entry(std::ffi::OsStr::new(id.as_str()))) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(PinCheckError::Pin(io_error("stat netns pin", &e))),
    }
}
/// 置き場 `dir` を [`open_pin_dir`] と同じ検査で開き、その識別子 (st_dev, st_ino) を返す。何も変更しない。
/// attach の意図記録が接続前の置き場の同一性を控え、後の照合（`network::reconcile`）が置き場の移動・
/// 差し替えを見分けるために使う（NET-1・SEC-1）。検査に通らない・開けない場合は `None`。
pub(crate) fn pin_dir_identity(dir: &Path) -> Option<(u64, u64)> {
    open_pin_dir(dir).ok().map(|p| p.id)
}

/// 固定設定の置き場 `dir` の直下に `id` 名の pin が無いことを確かめる（attach の取り残しの回収用）。
///
/// 置き場は作成時と同じ検査（[`open_pin_dir`]）を通して fd で固定し、固定した fd 経由で `lstat` する。
/// 不存在（`NotFound`）だけが `Ok(true)`、存在すれば `Ok(false)`、置き場を検査できない・判定できない場合は
/// `Err`（不存在を証明できないので呼び出し側は何も変更しない）。何も変更しない。
/// `dir_id` があれば、置き場がその実体でないときも `Err`。
pub(crate) fn pin_absent_in(
    dir: &Path,
    dir_id: Option<FileId>,
    id: &EndpointId,
) -> Result<bool, NetError> {
    let pinned = match dir_id {
        Some(dir_id) => open_recorded_pin_dir(dir, dir_id)?,
        None => open_pin_dir(dir)?,
    };
    match fs::symlink_metadata(pinned.entry(std::ffi::OsStr::new(id.as_str()))) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(io_error("stat netns pin", &e)),
    }
}

/// pin ファイルの実体検査（OS 呼び出しを含まない純粋関数）。`create_pinned` が作る形
/// （通常ファイル・実効 UID 所有・mode `0o400`・空）だけを許す。
fn check_pin_file_attrs(
    is_file: bool,
    mode: u32,
    owner: u32,
    len: u64,
    euid: u32,
) -> Result<(), NetError> {
    if is_file && mode & 0o7777 == 0o400 && owner == euid && len == 0 {
        Ok(())
    } else {
        Err(NetError::new(
            NetErrorCode::FailedPrecondition,
            "path is not a netns pin created by this crate",
        ))
    }
}

/// pin を開いた fd が属するマウントの状態。
#[derive(Debug, PartialEq, Eq)]
enum PinMount {
    /// 置き場と同じマウントに属する（pin の上に何もマウントされていない）。
    None,
    /// pin を開いた fd のマウント（最上位）が `nsfs`（netns の bind マウント）。
    Nsfs,
    /// pin を開いた fd のマウント（最上位）が `nsfs` 以外。
    Other,
}

/// pin を開いた fd の mount ID から pin のマウント状態を判定する（OS 呼び出しを含まない純粋関数）。
///
/// `unpin_in_dir` から呼ばれる（NET-1・SEC-1）。パス照合ではなく、fd の mount ID（`pin_mnt_id`）で
/// mountinfo の行を引き、その fstype が `nsfs` かで決める。同じパスへ重ねたマウントや隠れた古いマウントが
/// あっても、fd が実際に属するマウントだけを見る。`pin_mnt_id == dir_mnt_id`（置き場と同じマウント）なら
/// 未マウントとして mountinfo を引かない。行が無い・壊れている・重複は `Err`（呼び出し側は umount・unlink
/// の前に拒否する。fail-closed）。
fn pin_mount_state(
    mountinfo: &[u8],
    pin_mnt_id: u64,
    dir_mnt_id: u64,
) -> Result<PinMount, MountLookupError> {
    if pin_mnt_id == dir_mnt_id {
        return Ok(PinMount::None);
    }
    Ok(if mount_fstype_by_id(mountinfo, pin_mnt_id)? == "nsfs" {
        PinMount::Nsfs
    } else {
        PinMount::Other
    })
}

/// `create_pinned` の使い捨てスレッドが動作中の pin ファイルの識別子 (dev, ino)（時間切れ後も含む）。
/// `unpin_path` が動作中のワーカーと競合して unlink しないよう参照する。パスではなく実体で持つのは、
/// 同じ pin を別の経路のパス（祖先の symlink 等）で指定されても取りこぼさないため。
static INFLIGHT: Mutex<Vec<FileId>> = Mutex::new(Vec::new());

fn inflight_contains(file: FileId) -> bool {
    INFLIGHT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(&file)
}

/// 動作中ワーカーの登録。drop で登録を外す（スレッド起動失敗でクロージャが破棄された場合も外れる）。
struct InflightGuard(FileId);

impl InflightGuard {
    fn new(file: FileId) -> Self {
        INFLIGHT
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(file);
        Self(file)
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        let mut v = INFLIGHT.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(i) = v.iter().position(|p| *p == self.0) {
            v.swap_remove(i);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn noop_recorder() -> Arc<dyn NetOpRecorder> {
        Arc::new(crate::instrument::NoopNetOpRecorder)
    }

    /// NET-1・TASK-139.2.1: 置き場ディレクトリ検査の具体的な合否。
    #[test]
    fn net1_base_dir_attr_checks() {
        assert!(check_base_dir_attrs(true, 0o040_755, 1000, 1000).is_ok());
        assert!(check_base_dir_attrs(true, 0o040_700, 0, 0).is_ok());
        for (is_dir, mode, owner, what) in [
            (false, 0o040_755, 1000, "not a real directory"),
            (true, 0o040_775, 1000, "group writable"),
            (true, 0o040_757, 1000, "other writable"),
            (true, 0o040_755, 1001, "other owner"),
        ] {
            let e = check_base_dir_attrs(is_dir, mode, owner, 1000).unwrap_err();
            assert_eq!(e.code(), NetErrorCode::FailedPrecondition, "{what}");
        }
    }

    /// NET-1: `unpin_path` は相対パスを拒否し、存在しない pin は成功（冪等）、ディレクトリは拒否する。
    #[test]
    fn net1_unpin_path_guards_and_idempotence() {
        let e = unpin_path(Path::new("relative/pin")).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        let missing = std::env::temp_dir().join("fandhe-net-unpin-missing-pin-xyz");
        assert!(unpin_path(&missing).is_ok());
        let e = unpin_path(&std::env::temp_dir()).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
    }

    /// NET-1: 通常ファイル（pin でないもの）は未マウントでも削除しない（P0: 任意ファイル削除の防止）。
    #[test]
    fn net1_unpin_path_keeps_foreign_regular_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("foreign");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let f = dir.join("precious");
        fs::write(&f, b"data").unwrap();
        let e = unpin_path(&f).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(fs::read(&f).unwrap(), b"data");
        // 置き場として不適切（group / other 書き込み可）なディレクトリ配下は、形が pin でも拒否する。
        let pin = dir.join("pinlike");
        fs::write(&pin, b"").unwrap();
        fs::set_permissions(&pin, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        let e = unpin_path(&pin).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert!(pin.exists());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_file(&f).unwrap();
        fs::remove_file(&pin).unwrap();
        fs::remove_dir(&dir).unwrap();
    }

    /// NET-1: 本 crate が作る形の空の pin ファイル（未マウントの残骸）は解除できる。
    #[test]
    fn net1_unpin_path_removes_leftover_pin_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("leftover");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let pin = dir.join("web-1");
        make_registered_pin(&pin);
        unpin_path(&pin).unwrap();
        assert!(!pin.exists());
        fs::remove_dir(&dir).unwrap();
    }

    /// 本モジュールが作った形の空ファイルを作り、`create_pinned` と同様に所有記録へ登録する。
    fn make_registered_pin(pin: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        fs::write(pin, b"").unwrap();
        fs::set_permissions(pin, fs::Permissions::from_mode(0o400)).unwrap();
        register_pin(
            file_id(&fs::symlink_metadata(pin).unwrap()),
            open_pin_dir(pin.parent().unwrap()).unwrap().id,
        );
    }

    /// NET-1・P0: 形（0400・空・実効 UID 所有の通常ファイル）が pin と異なるファイルは、記録が無くても消さない。
    #[test]
    fn net1_unpin_path_keeps_non_pin_shaped_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("shaped");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let pin = dir.join("not-a-pin");
        fs::write(&pin, b"data").unwrap();
        fs::set_permissions(&pin, fs::Permissions::from_mode(0o600)).unwrap();
        let e = unpin_path(&pin).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert!(pin.exists());
        fs::remove_file(&pin).unwrap();
        fs::remove_dir(&dir).unwrap();
    }

    /// NET-1・P0: 所有記録の無いファイルは、置き場検証と形の検査（実効 UID 所有・0o400・空の通常ファイル）を
    /// 通っても削除しない（作成プロセスの終了後の残置を含む。プロセスをまたぐ清掃は永続の所有記録と請求書の
    /// 識別子を要する `unpin_path_expecting` だけが扱う）。
    #[test]
    fn net1_unpin_path_rejects_pin_shaped_file_without_record() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("norecord");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let pin = dir.join("web-1");
        fs::write(&pin, b"").unwrap();
        fs::set_permissions(&pin, fs::Permissions::from_mode(0o400)).unwrap();
        let e = unpin_path(&pin).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(
            e.message(),
            "path is not a netns pin created by this process"
        );
        assert!(pin.exists());
        // 同じ実体を記録した後なら解除できる（拒否の理由が記録の有無だけであることの確認）。
        register_pin(
            file_id(&fs::symlink_metadata(&pin).unwrap()),
            open_pin_dir(&dir).unwrap().id,
        );
        unpin_path(&pin).unwrap();
        assert!(!pin.exists());
        fs::remove_dir(&dir).unwrap();
    }

    /// NET-1・P0: 記録済みの pin の名前へ、記録の無い同じ形のファイルが差し替わったら削除しない。
    #[test]
    fn net1_unpin_path_rejects_unrecorded_replacement() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("replaced");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let pin = dir.join("web-1");
        make_registered_pin(&pin);
        let recorded = file_id(&fs::symlink_metadata(&pin).unwrap());
        // 旧ファイルを別名で残し（inode 番号の再利用を防ぐ）、記録の無い同形ファイルを被せる。
        let kept = dir.join("kept");
        fs::rename(&pin, &kept).unwrap();
        fs::write(&pin, b"").unwrap();
        fs::set_permissions(&pin, fs::Permissions::from_mode(0o400)).unwrap();
        let e = unpin_path(&pin).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert!(pin.exists());
        forget_pin(recorded);
        fs::remove_file(&pin).unwrap();
        fs::remove_file(&kept).unwrap();
        fs::remove_dir(&dir).unwrap();
    }

    /// `create_pinned` と同じ手順（pin ファイルの作成 → メモリの記録 → 永続の所有記録）で、未マウントの pin を作る。
    /// 実 netns を作らないため `ns` は `None`（非 root の試験用）。請求書に控える識別子を返す。
    fn make_ledgered_pin(base: &Path, name: &str) -> PinIdentity {
        make_pin_with_token(base, name, None)
    }

    /// NET-1・SEC-1・#5834: 置き場の識別子は pin を作った時の値で、いま見えるパスの親からは採り直さない。
    /// 別の置き場から同じ pin が見えても、作った置き場の識別子が返る。
    #[test]
    fn net1_5834_pin_identity_returns_the_directory_used_at_creation() {
        let (made, other) = (scratch_dir("dir-made"), scratch_dir("dir-other"));
        for d in [&made, &other] {
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let made_id = open_pin_dir(&made).unwrap().id;
        assert_ne!(made_id, open_pin_dir(&other).unwrap().id);
        let id = make_ledgered_pin(&made, "web-1");
        fs::hard_link(made.join("web-1"), other.join("web-1")).unwrap();
        for d in [&made, &other] {
            let got = pin_identity(&d.join("web-1")).unwrap();
            let boot = Some(read_boot_id().unwrap());
            assert_eq!(
                got,
                Some(CreatedPin {
                    id,
                    dir: made_id,
                    boot
                })
            );
        }
        assert_eq!(pin_identity(&made.join("web-2")), Ok(None));
        forget_pin((id.dev, id.ino));
        fs::remove_dir_all(&made).unwrap();
        fs::remove_dir_all(&other).unwrap();
    }

    /// NET-1・SEC-1・#6107: 置き場が動いた・差し替わった・消えたときは、pin が見えなくても外したと答えずに断る。
    /// 元へ戻せば外せ、同じ置き場なら既に無い pin も成功する（冪等）。
    #[test]
    fn net1_6107_unpin_refuses_a_moved_directory() {
        let (base, moved) = (scratch_dir("unpin-moved"), scratch_dir("unpin-moved-to"));
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let id = make_ledgered_pin(&base, "web-1");
        let handle = || ContainerNetns {
            fd: File::open("/dev/null").unwrap().into(),
            pin: base.join("web-1").into_boxed_path(),
            created: Box::new(CreatedPin {
                id,
                dir: lookup_pin((id.dev, id.ino)).map_or((0, 0), |r| r.dir),
                boot: None,
            }),
            route: None,
        };
        let (first, again) = (handle(), handle());

        fs::rename(&base, &moved).unwrap();
        let UnpinFailure { error, netns } = unpin(first).unwrap_err();
        assert_eq!(error.code(), NetErrorCode::FailedPrecondition, "{error:?}");
        assert_eq!(error.message(), "netns directory used at attach is missing");
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let UnpinFailure { error, netns } = unpin(netns).unwrap_err();
        assert_eq!(error.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(
            error.message(),
            "netns directory differs from the one used at attach"
        );
        assert!(moved.join("web-1").exists() && moved.join(".owned/web-1").exists());

        fs::remove_dir(&base).unwrap();
        fs::rename(&moved, &base).unwrap();
        unpin(netns).unwrap();
        assert!(!base.join("web-1").exists() && !base.join(".owned/web-1").exists());
        unpin(again).unwrap();
        cleanup_scratch(&base);
    }

    /// [`make_ledgered_pin`] の所有記録に、接続の所有トークンを載せたもの。
    fn make_pin_with_token(base: &Path, name: &str, token: Option<&str>) -> PinIdentity {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = open_pin_dir(base).unwrap();
        let owned = OwnedDir::open(&dir, true).unwrap();
        let pin = base.join(name);
        fs::write(&pin, b"").unwrap();
        fs::set_permissions(&pin, fs::Permissions::from_mode(0o400)).unwrap();
        let fid = file_id(&fs::symlink_metadata(&pin).unwrap());
        register_pin(fid, dir.id);
        let serial = lookup_pin(fid).unwrap().serial;
        owned
            .replace(
                name,
                &OwnerRecord {
                    endpoint: name.to_owned(),
                    file: fid,
                    ns: None,
                    serial,
                    token: token.map(str::to_owned),
                },
            )
            .unwrap();
        PinIdentity {
            dev: fid.0,
            ino: fid.1,
            serial,
        }
    }

    /// NET-1・SEC-1・REPAIR-4・#6061: 消えた netns の識別子が新しい netns に使い回されても、新しい pin の記録が
    /// 返る。古い記録は pin ファイルの識別子では引け（umount 済みの残りの解除のやり直し）、別の netns の記録は変わらない。
    #[test]
    fn net1_6061_reused_netns_id_resolves_to_the_new_pin() {
        // 実在しない dev を使い、並行する他の試験の記録と重ならないようにする。
        let id = |ino: u64| (u64::MAX - 6061, ino);
        let (old, new, other, dir) = (id(1), id(2), id(3), id(4));
        let (reused_ns, other_ns) = (id(5), id(6));
        for (file, ns) in [(old, reused_ns), (other, other_ns), (new, reused_ns)] {
            register_pin(file, dir);
            set_pin_ns(file, ns);
        }
        let got = |key| lookup_pin(key).map(|r| (r.file, r.ns));
        assert_eq!(got(reused_ns), Some((new, Some(reused_ns))));
        assert_eq!(got(new), Some((new, Some(reused_ns))));
        assert_eq!(got(old), Some((old, None)));
        assert_eq!(got(other_ns), Some((other, Some(other_ns))));
        for file in [old, new, other] {
            forget_pin(file);
        }
    }

    /// NET-1・SEC-1・REPAIR-4・#6065: 別のプロセスの pin が、このプロセスに残る古い記録と同じ番号を引いても、
    /// 識別子なしの解除は何も変えずに断り、古い請求書でも断り、正しい請求書と正しいトークンでは外せる。
    /// 非 root で作れる、pin ファイルの番号の側で確かめる。netns の番号の側は結合試験 `netns_pin_reuse_privileged`。
    #[test]
    fn net1_6065_stale_record_does_not_stand_in_for_a_foreign_pin() {
        let base = scratch_dir("stale-foreign");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let (pin, ledger) = (base.join("web-1"), ledger_path(&base, "web-1"));
        let dir = open_recorded_pin_dir(&base, pin_dir_id_of(&base)).unwrap();
        let id = EndpointId::new("web-1").unwrap();
        // 別のプロセスの pin を作り、同じ番号を持つ別の作成の記録だけをメモリに残す。古い記録の識別子を返す。
        let foreign_pin = || {
            let want = make_pin_with_token(&base, "web-1", Some(TOKEN));
            let file = (want.dev, want.ino);
            register_pin(file, dir.id);
            let serial = lookup_pin(file).unwrap().serial;
            assert_ne!(serial, want.serial);
            (want, PinIdentity { serial, ..want })
        };

        let (want, stale) = foreign_pin();
        let before = fs::read(&ledger).unwrap();
        for (r, message) in [
            (
                unpin_path(&pin),
                "path is not a netns pin created by this process",
            ),
            (
                unpin_path_expecting(&pin, None, stale),
                "netns pin is not the one this claim was issued for",
            ),
        ] {
            let e = r.unwrap_err();
            assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
            assert_eq!(e.message(), message);
            assert!(pin.exists());
            assert_eq!(fs::read(&ledger).unwrap(), before);
        }
        unpin_path_expecting(&pin, None, want).unwrap();
        assert!(!pin.exists() && !ledger.exists());

        foreign_pin();
        prove_owned_in(&dir, &id, TOKEN).unwrap();
        assert!(pin.exists());
        unpin_owned_in(&dir, &id, TOKEN).unwrap();
        assert!(!pin.exists() && !ledger.exists());
        cleanup_scratch(&base);
    }

    /// 再起動の模擬: その pin のメモリの記録だけを外す（`PINS` 全体は並行する他の試験のため消さない）。
    fn simulate_restart(pin: &Path) {
        forget_pin(file_id(&fs::symlink_metadata(pin).unwrap()));
    }

    fn ledger_path(base: &Path, name: &str) -> PathBuf {
        base.join(".owned").join(name)
    }

    fn cleanup_scratch(base: &Path) {
        let _ = fs::remove_dir_all(base);
    }

    /// NET-1・REPAIR-3: 再起動後（メモリの記録なし）でも、永続の所有記録と請求書の識別子が一致する
    /// pin は外せる。pin ファイルと所有記録の両方が消える。
    #[test]
    fn net1_unpin_expecting_cross_process_removes_recorded_pin() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = scratch_dir("xproc-ok");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let want = make_ledgered_pin(&base, "web-1");
        let pin = base.join("web-1");
        simulate_restart(&pin);
        unpin_path_expecting(&pin, None, want).unwrap();
        assert!(!pin.exists());
        assert!(!ledger_path(&base, "web-1").exists());
        cleanup_scratch(&base);
    }

    const TOKEN: &str = "fandhe-net:web:1/ep/web-1/g/0a";
    /// 同じ endpoint の別の世代の接続。
    const OTHER_TOKEN: &str = "fandhe-net:web:1/ep/web-1/g/0b";

    /// NET-1・SEC-1・#5833: 所有記録のトークンが意図記録と一致する pin は、作成プロセスの終了後も外せる。
    /// 証明だけの確認は何も変えない。pin が無ければどちらも成功する。
    #[test]
    fn net1_5833_unpin_owned_removes_pin_of_the_same_attach() {
        let base = scratch_dir("owned-ok");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let id = EndpointId::new("web-1").unwrap();
        let dir = open_recorded_pin_dir(&base, pin_dir_id_of(&base)).unwrap();
        make_pin_with_token(&base, "web-1", Some(TOKEN));
        let (pin, ledger) = (base.join("web-1"), ledger_path(&base, "web-1"));
        simulate_restart(&pin);
        let before = fs::read(&ledger).unwrap();
        prove_owned_in(&dir, &id, TOKEN).unwrap();
        assert!(pin.exists());
        assert_eq!(fs::read(&ledger).unwrap(), before);
        unpin_owned_in(&dir, &id, TOKEN).unwrap();
        assert!(!pin.exists());
        assert!(!ledger.exists());
        prove_owned_in(&dir, &id, TOKEN).unwrap();
        unpin_owned_in(&dir, &id, TOKEN).unwrap();
        cleanup_scratch(&base);
    }

    /// NET-1・SEC-1・#5833: 証明の要素が 1 つでも欠ければ、証明も解除も拒否し、pin と所有記録を残す。
    #[test]
    fn net1_5833_unpin_owned_keeps_anything_unproven() {
        let base = scratch_dir("owned-bad");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let (id, dir_id) = (EndpointId::new("web-1").unwrap(), pin_dir_id_of(&base));
        let (pin, ledger) = (base.join("web-1"), ledger_path(&base, "web-1"));
        let rejected = |dir_id: FileId, token: &str, message: &str, what: &str| {
            let before = fs::read(&ledger).ok();
            for f in [prove_owned_in, unpin_owned_in] {
                let e = open_recorded_pin_dir(&base, dir_id)
                    .and_then(|dir| f(&dir, &id, token))
                    .unwrap_err();
                assert_eq!(e.code(), NetErrorCode::FailedPrecondition, "{what}");
                assert_eq!(e.message(), message, "{what}");
                assert!(pin.exists(), "{what}");
                assert_eq!(fs::read(&ledger).ok(), before, "{what}");
            }
        };
        let not_owned = "netns pin is not owned by this attach";
        // トークンの無い記録（旧いバイナリ・none モード・事前作成）。同じプロセスが作った直後でも証明できない。
        make_ledgered_pin(&base, "web-1");
        rejected(dir_id, TOKEN, not_owned, "v1 record in process");
        simulate_restart(&pin);
        rejected(dir_id, TOKEN, not_owned, "v1 record");
        fs::remove_file(&pin).unwrap();
        // 同じ名前で作り直した、別の世代の接続の pin。
        make_pin_with_token(&base, "web-1", Some(OTHER_TOKEN));
        simulate_restart(&pin);
        rejected(dir_id, TOKEN, not_owned, "other generation");
        // 置き場の差し替え（識別子の不一致）。
        rejected(
            (dir_id.0, dir_id.1 + 1),
            OTHER_TOKEN,
            "netns directory differs from the one used at attach",
            "replaced directory",
        );
        // トークンは一致するが、pin の実体が記録と違う（退避した記録の実体は残るので inode は再利用されない）。
        fs::rename(&pin, base.join("moved")).unwrap();
        fs::write(&pin, b"").unwrap();
        fs::set_permissions(&pin, fs::Permissions::from_mode(0o400)).unwrap();
        rejected(
            dir_id,
            OTHER_TOKEN,
            "path is not a netns pin created by this process",
            "replaced pin file",
        );
        // 所有記録の欠落。
        fs::remove_file(&ledger).unwrap();
        rejected(
            dir_id,
            OTHER_TOKEN,
            "netns pin has no valid ownership record",
            "missing record",
        );
        cleanup_scratch(&base);
    }

    /// NET-1・SEC-1・#5834: 証明から解除までの間に、同じパスが別のディレクトリへ差し替わっても、証明した置き場の
    /// pin を外し、差し替わった先には触れない。
    #[test]
    fn net1_5834_unpin_owned_stays_in_the_proven_directory() {
        let (base, moved) = (scratch_dir("owned-held"), scratch_dir("owned-moved"));
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let id = EndpointId::new("web-1").unwrap();
        make_pin_with_token(&base, "web-1", Some(TOKEN));
        let dir = open_recorded_pin_dir(&base, pin_dir_id_of(&base)).unwrap();
        prove_owned_in(&dir, &id, TOKEN).unwrap();

        fs::rename(&base, &moved).unwrap();
        fs::create_dir(&base).unwrap();
        fs::write(base.join("web-1"), b"other").unwrap();
        unpin_owned_in(&dir, &id, TOKEN).unwrap();
        assert!(!moved.join("web-1").exists());
        assert!(!ledger_path(&moved, "web-1").exists());
        assert_eq!(fs::read(base.join("web-1")).unwrap(), b"other");
        cleanup_scratch(&base);
        cleanup_scratch(&moved);
    }

    /// NET-1・SEC-1・#5833: 記録に載せられない所有トークンは、置き場に何も作る前に拒否する。
    #[test]
    fn net1_5833_create_pinned_rejects_invalid_token_before_creating() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = scratch_dir("bad-token");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let id = EndpointId::new("web-1").unwrap();
        let long = "a".repeat(257);
        for token in ["", " ", "a b", "a\nb", "a\tb", "\u{3042}", &long] {
            let t = Duration::from_secs(1);
            let e = create_pinned(&base, &id, Some(token), t, &noop_recorder()).unwrap_err();
            assert_eq!(e.error.code(), NetErrorCode::InvalidArgument, "{token:?}");
            assert_eq!(e.error.message(), "netns owner token is invalid");
            assert_eq!(e.leftover, None, "{token:?}");
            assert_eq!(fs::read_dir(&base).unwrap().count(), 0, "{token:?}");
        }
        cleanup_scratch(&base);
    }

    /// NET-1・SEC-1: 再起動後の回収用の解除は、未マウントで所有記録と識別子が一致する空の pin だけを消し、
    /// pin ファイルと所有記録の両方が無くなる。無ければ冪等に成功する。
    #[test]
    fn net1_3412_unpin_stale_removes_unmounted_recorded_pin() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = scratch_dir("stale-ok");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let want = make_ledgered_pin(&base, "web-1");
        let pin = base.join("web-1");
        simulate_restart(&pin);
        unpin_stale_path_expecting(&pin, want).unwrap();
        assert!(!pin.exists());
        assert!(!ledger_path(&base, "web-1").exists());
        unpin_stale_path_expecting(&pin, want).unwrap();
        cleanup_scratch(&base);
    }

    /// NET-1・SEC-1: 識別子が違う（別世代）・所有記録が無い pin は消さずに拒否する。
    #[test]
    fn net1_3412_unpin_stale_refuses_foreign_or_unrecorded_pin() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = scratch_dir("stale-bad");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let want = make_ledgered_pin(&base, "web-1");
        let pin = base.join("web-1");
        simulate_restart(&pin);
        let other = PinIdentity {
            serial: want.serial + 1,
            ..want
        };
        let e = unpin_stale_path_expecting(&pin, other).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(
            e.message(),
            "netns pin is not the one this claim was issued for"
        );
        assert!(pin.exists());
        fs::remove_file(ledger_path(&base, "web-1")).unwrap();
        let e = unpin_stale_path_expecting(&pin, want).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(e.message(), "netns pin has no valid ownership record");
        assert!(pin.exists());
        cleanup_scratch(&base);
    }

    /// NET-1・REPAIR-3: 所有記録が無い・壊れている・symlink・mode 違反なら、何も外さずに拒否する。
    #[test]
    fn net1_unpin_expecting_cross_process_rejects_missing_or_invalid_record() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let base = scratch_dir("xproc-bad");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let want = make_ledgered_pin(&base, "web-1");
        let pin = base.join("web-1");
        simulate_restart(&pin);
        let ledger = ledger_path(&base, "web-1");
        let good = fs::read(&ledger).unwrap();
        let expect_rejected = |what: &str| {
            let e = unpin_path_expecting(&pin, None, want).unwrap_err();
            assert_eq!(e.code(), NetErrorCode::FailedPrecondition, "{what}");
            assert_eq!(
                e.message(),
                "netns pin has no valid ownership record",
                "{what}"
            );
            assert!(pin.exists(), "{what}");
        };
        // 壊れた中身
        fs::write(&ledger, b"garbage\n").unwrap();
        expect_rejected("garbage");
        // mode 違反
        fs::write(&ledger, &good).unwrap();
        fs::set_permissions(&ledger, fs::Permissions::from_mode(0o644)).unwrap();
        expect_rejected("mode 0644");
        // symlink
        fs::remove_file(&ledger).unwrap();
        let other = base.join("other-record");
        fs::write(&other, &good).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&other, &ledger).unwrap();
        expect_rejected("symlink");
        // 欠落
        fs::remove_file(&ledger).unwrap();
        expect_rejected("missing");
        // 置き場ごと欠落
        fs::remove_file(&other).unwrap();
        fs::remove_dir(base.join(".owned")).unwrap();
        expect_rejected("missing dir");
        cleanup_scratch(&base);
    }

    /// NET-1・REPAIR-3: 請求書の識別子（serial・ino・dev のどれか 1 つ）が記録と違えば拒否し、何も外さない。
    #[test]
    fn net1_unpin_expecting_cross_process_rejects_identity_mismatch() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = scratch_dir("xproc-mismatch");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let want = make_ledgered_pin(&base, "web-1");
        let pin = base.join("web-1");
        simulate_restart(&pin);
        for (what, bad) in [
            (
                "serial",
                PinIdentity {
                    serial: want.serial + 1,
                    ..want
                },
            ),
            (
                "ino",
                PinIdentity {
                    ino: want.ino + 1,
                    ..want
                },
            ),
            (
                "dev",
                PinIdentity {
                    dev: want.dev + 1,
                    ..want
                },
            ),
        ] {
            let e = unpin_path_expecting(&pin, None, bad).unwrap_err();
            assert_eq!(e.code(), NetErrorCode::FailedPrecondition, "{what}");
            assert_eq!(
                e.message(),
                "netns pin is not the one this claim was issued for",
                "{what}"
            );
            assert!(pin.exists(), "{what}");
            assert!(ledger_path(&base, "web-1").exists(), "{what}");
        }
        unpin_path_expecting(&pin, None, want).unwrap();
        cleanup_scratch(&base);
    }

    /// NET-1・REPAIR-3（AC3）: 手動回収のあと同じ名前に作り直された新しい pin を、古い請求書では外さない。
    #[test]
    fn net1_unpin_expecting_rejects_recreated_pin() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = scratch_dir("xproc-recreated");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let pin = base.join("web-1");
        let id1 = make_ledgered_pin(&base, "web-1");
        simulate_restart(&pin);
        // 手動回収（pin だけ消す。所有記録は残る）→ 同じ名前に作り直す（新しい連番の記録が上書きする）。
        fs::remove_file(&pin).unwrap();
        let id2 = make_ledgered_pin(&base, "web-1");
        assert_ne!(id1.serial, id2.serial);
        let rejected = |id: PinIdentity, what: &str| {
            let e = unpin_path_expecting(&pin, None, id).unwrap_err();
            assert_eq!(e.code(), NetErrorCode::FailedPrecondition, "{what}");
            assert_eq!(
                e.message(),
                "netns pin is not the one this claim was issued for",
                "{what}"
            );
            assert!(pin.exists(), "{what}");
        };
        // 同じプロセス内（メモリの記録あり）でも古い請求書は拒否される。
        rejected(id1, "in-process");
        // 再起動後（所有記録との照合）でも拒否される。dev・ino が同じで連番だけ古い識別子も同様。
        simulate_restart(&pin);
        rejected(id1, "after restart");
        rejected(
            PinIdentity {
                dev: id2.dev,
                ino: id2.ino,
                serial: id1.serial,
            },
            "same inode, old serial",
        );
        unpin_path_expecting(&pin, None, id2).unwrap();
        assert!(!pin.exists());
        cleanup_scratch(&base);
    }

    /// NET-1・REPAIR-3: 識別子を持たない `unpin_path` は、所有記録があっても再起動後の pin を外さない。
    #[test]
    fn net1_unpin_path_ignores_ledger_after_restart() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = scratch_dir("xproc-noexpect");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        make_ledgered_pin(&base, "web-1");
        let pin = base.join("web-1");
        simulate_restart(&pin);
        let e = unpin_path(&pin).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert!(pin.exists());
        cleanup_scratch(&base);
    }

    /// NET-1・REPAIR-3: 作成の連番は単調増加し、現在時刻（ns）を下限にする（再起動後に衝突しない）。
    #[test]
    fn net1_next_pin_serial_is_monotonic_and_time_based() {
        let start = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_nanos()).unwrap())
            .unwrap();
        let a = next_pin_serial();
        let b = next_pin_serial();
        let c = next_pin_serial();
        assert!(a >= start, "a={a} start={start}");
        assert!(b > a && c > b, "a={a} b={b} c={c}");
    }

    /// NET-1: 作成時の識別子と異なる実体へ差し替わった pin ファイルは、失敗時の後始末でも削除しない。
    #[test]
    fn net1_remove_pin_file_checks_identity() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("rmid");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let pin = dir.join("web-1");
        make_registered_pin(&pin);
        let fid = file_id(&fs::symlink_metadata(&pin).unwrap());
        let kept = dir.join("kept");
        fs::rename(&pin, &kept).unwrap();
        fs::write(&pin, b"other").unwrap();
        assert_eq!(remove_pin_file(&pin, fid), Some(ResourceState::Unknown));
        assert_eq!(fs::read(&pin).unwrap(), b"other");
        // 元の実体に戻せば消せ、記録も外れる。
        fs::remove_file(&pin).unwrap();
        fs::rename(&kept, &pin).unwrap();
        assert_eq!(remove_pin_file(&pin, fid), None);
        assert!(!pin.exists());
        assert!(lookup_pin(fid).is_none());
        // 既に無ければ成功扱い（冪等）。
        assert_eq!(remove_pin_file(&pin, fid), None);
        fs::remove_dir(&dir).unwrap();
    }

    /// NET-1: 別 inode に差し替わった pin は、現在の実体の記録で判定する（記録が無ければ拒否）。
    #[test]
    fn net1_unpin_path_judges_swapped_file_by_current_inode() {
        let dir = scratch_dir("swapped");
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let pin = dir.join("web-1");
        make_registered_pin(&pin);
        let recorded = file_id(&fs::symlink_metadata(&pin).unwrap());
        // 同じ inode 番号が再利用されないよう、旧ファイルを残したまま別ファイルを rename で被せる。
        let other = dir.join("other");
        make_registered_pin(&other);
        let other_id = file_id(&fs::symlink_metadata(&other).unwrap());
        fs::rename(&other, &pin).unwrap();
        // 差し替え後の実体は別の記録（other_id）を持つが、記録された本来の pin（recorded）ではない。
        // 記録は他にも残っている状態でも、現在の実体の記録と照合して扱う。
        forget_pin(recorded);
        unpin_path(&pin).unwrap();
        assert!(!pin.exists());
        forget_pin(other_id);
        fs::remove_dir(&dir).unwrap();
    }

    /// NET-1: 動作中ワーカーの pin は unlink せず拒否する（ワーカー完了後は通常どおり扱える）。
    #[test]
    fn net1_unpin_path_rejects_inflight_pin() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("inflight");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let pin = dir.join("web-1");
        make_registered_pin(&pin);
        let guard = InflightGuard::new(file_id(&fs::symlink_metadata(&pin).unwrap()));
        let e = unpin_path(&pin).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert!(pin.exists());
        drop(guard);
        unpin_path(&pin).unwrap();
        assert!(!pin.exists());
        fs::remove_dir(&dir).unwrap();
    }

    /// NET-1: pin ファイル実体検査の具体的な合否。
    #[test]
    fn net1_pin_file_attr_checks() {
        assert!(check_pin_file_attrs(true, 0o100_400, 1000, 0, 1000).is_ok());
        for (is_file, mode, owner, len, what) in [
            (false, 0o040_400, 1000, 0, "not a file"),
            (true, 0o100_444, 1000, 0, "nsfs-like mode"),
            (true, 0o100_400, 0, 0, "other owner"),
            (true, 0o100_400, 1000, 4, "non-empty"),
        ] {
            let e = check_pin_file_attrs(is_file, mode, owner, len, 1000).unwrap_err();
            assert_eq!(e.code(), NetErrorCode::FailedPrecondition, "{what}");
        }
    }

    /// NET-1: pin を開いた fd の mount ID でマウント状態を判定する。
    #[test]
    fn net1_pin_mount_state_from_mountinfo() {
        let info = b"\
50 30 0:4 net:[4026531992] /run/ns/a rw shared:9 - nsfs nsfs rw
51 30 0:30 / /run/ns/b rw - tmpfs tmpfs rw
";
        assert_eq!(pin_mount_state(info, 50, 30), Ok(PinMount::Nsfs));
        assert_eq!(pin_mount_state(info, 51, 30), Ok(PinMount::Other));
        assert_eq!(pin_mount_state(info, 30, 30), Ok(PinMount::None));
        assert_eq!(
            pin_mount_state(info, 99, 30),
            Err(MountLookupError::MountNotFound)
        );
        let dup = b"\
50 30 0:4 net:[1] /run/ns/a rw - nsfs nsfs rw
50 30 0:4 net:[1] /run/ns/a rw - nsfs nsfs rw
";
        assert_eq!(
            pin_mount_state(dup, 50, 30),
            Err(MountLookupError::MalformedEntry)
        );
    }

    /// NET-1: 同じパスに重ねたマウントでも fd の ID で引き、行の順序に依らない。
    #[test]
    fn net1_pin_mount_state_stacked_same_path() {
        let nsfs = "52 30 0:4 net:[4026531993] /run/ns/c rw - nsfs nsfs rw\n";
        let tmpfs = "53 52 0:30 / /run/ns/c rw - tmpfs tmpfs rw\n";
        for info in [format!("{nsfs}{tmpfs}"), format!("{tmpfs}{nsfs}")] {
            let b = info.as_bytes();
            assert_eq!(pin_mount_state(b, 53, 30), Ok(PinMount::Other));
            assert_eq!(pin_mount_state(b, 52, 30), Ok(PinMount::Nsfs));
        }
    }

    /// NET-1: 隠れた古い nsfs マウントが同じパス文字列で残っていても取り違えない。
    #[test]
    fn net1_pin_mount_state_hidden_mount() {
        let info = b"\
30 22 0:25 / /run rw - tmpfs tmpfs rw
41 30 0:4 net:[4026531992] /run/ns/a rw - nsfs nsfs rw
60 22 0:50 / /run rw - tmpfs tmpfs rw
61 60 0:51 / /run/ns/a rw - tmpfs tmpfs rw
";
        assert_eq!(pin_mount_state(info, 41, 30), Ok(PinMount::Nsfs));
        assert_eq!(pin_mount_state(info, 61, 60), Ok(PinMount::Other));
        assert_eq!(pin_mount_state(info, 60, 60), Ok(PinMount::None));
    }

    /// NET-1: 実 fd（O_PATH）から mount ID が読め、未マウントの通常ファイルは `None` になる。
    #[test]
    fn net1_pin_mount_state_real_fd_unmounted() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = scratch_dir("pinstate");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(base.join("p"), b"").unwrap();
        let dir = open_pin_dir(&base).expect("open pin dir");
        let c = CString::new("p").unwrap();
        let fd = sys::open_path_nofollow_at(dir.file.as_fd(), &c).expect("open pin");
        let pin = File::from(fd);
        let pin_id = file_mount_id(&pin).expect("pin mount id");
        let dir_id = file_mount_id(&dir.file).expect("dir mount id");
        assert_eq!(pin_id, dir_id);
        let info = read_mountinfo().expect("mountinfo");
        assert_eq!(pin_mount_state(&info, pin_id, dir_id), Ok(PinMount::None));
        let _ = fs::remove_dir_all(&base);
    }

    /// NET-1: 相対パスは受け付けない。
    #[test]
    fn net1_relative_base_dir_is_rejected() {
        let e = check_base_dir(Path::new("relative/dir")).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
    }

    const MOUNTINFO: &str = "\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
30 22 0:25 / /run rw,nosuid shared:2 - tmpfs tmpfs rw
41 30 0:40 / /run/priv rw master:3 - tmpfs tmpfs rw
42 30 0:41 / /run/with\\040space rw - tmpfs tmpfs rw
43 41 0:42 / /run/priv/slave rw shared:7 master:3 - tmpfs tmpfs rw
";

    /// NET-1: 置き場を含むマウントの伝播判定を mount ID で行う（shared 拒否・private / slave 許可）。
    #[test]
    fn net1_propagation_check_by_mount_id() {
        let code = |id: u64| check_propagation(MOUNTINFO.as_bytes(), id).map_err(|e| e.code());
        assert_eq!(code(22), Err(NetErrorCode::FailedPrecondition));
        assert_eq!(code(30), Err(NetErrorCode::FailedPrecondition));
        assert_eq!(code(41), Ok(()));
        assert_eq!(code(42), Ok(()));
        assert_eq!(code(43), Err(NetErrorCode::FailedPrecondition));
    }

    /// NET-1: 祖先への重ねマウントで隠れた子マウントの行を、パス上の位置で取り違えない。
    #[test]
    fn net1_propagation_check_does_not_pick_hidden_mount() {
        // 41 は /run/netns の隠れた private な古い子、60 は後から /run に重ねた shared。
        let info = b"\
22 1 8:1 / / rw shared:1 - ext4 /dev/sda1 rw
41 30 0:40 / /run/netns rw - tmpfs tmpfs rw
60 22 0:50 / /run rw shared:9 - tmpfs tmpfs rw
";
        let code = |i: &[u8], id: u64| check_propagation(i, id).map_err(|e| e.code());
        assert_eq!(code(info, 60), Err(NetErrorCode::FailedPrecondition));
        assert_eq!(code(info, 41), Ok(()));
        // 逆: 隠れた子が shared、fd 側の ID が private。行順を入れ替えても結果は変わらない。
        let rev = b"\
60 22 0:50 / /run rw - tmpfs tmpfs rw
41 30 0:40 / /run/netns rw shared:3 - tmpfs tmpfs rw
";
        assert_eq!(code(rev, 60), Ok(()));
        assert_eq!(code(rev, 41), Err(NetErrorCode::FailedPrecondition));
    }

    /// NET-1: 行が無い・重複・壊れている場合は拒否する（fail-closed）。
    #[test]
    fn net1_propagation_check_rejects_unknown_mount() {
        let dup = b"1 0 0:1 / / rw - tmpfs t rw\n1 0 0:2 / /a rw - tmpfs t rw\n";
        let nosep = b"1 0 0:1 / / rw shared:1\n";
        for (info, id) in [(&b""[..], 1), (&dup[..], 1), (&nosep[..], 1), (&dup[..], 9)] {
            let e = check_propagation(info, id).unwrap_err();
            assert_eq!(e.code(), NetErrorCode::Internal);
        }
    }

    /// NET-10・TASK-148.1: mount ID で行を引いた fstype（欠け・重複・不在は理由つきの Err）。
    #[test]
    fn net10_mount_fstype_by_id() {
        let info = b"\
22 1 8:1 / / rw - ext4 /dev/sda1 rw
24 22 0:22 / /proc rw,nosuid - proc proc rw
30 24 0:30 / /proc/sys rw - tmpfs tmpfs rw
31 22 0:31 / /\xff\xfe rw - tmpfs tmpfs rw
32 22 0:32 / /broken rw
33 22 0:33 / /dup rw - proc proc rw
33 22 0:34 / /dup2 rw - tmpfs tmpfs rw
34 22 0:35 / /nofs rw -
";
        assert_eq!(mount_fstype_by_id(info, 24).as_deref(), Ok("proc"));
        assert_eq!(mount_fstype_by_id(info, 30).as_deref(), Ok("tmpfs"));
        assert_eq!(mount_fstype_by_id(info, 31).as_deref(), Ok("tmpfs"));
        assert_eq!(
            mount_fstype_by_id(info, 32),
            Err(MountLookupError::MalformedEntry)
        );
        assert_eq!(
            mount_fstype_by_id(info, 33),
            Err(MountLookupError::MalformedEntry)
        );
        assert_eq!(
            mount_fstype_by_id(info, 34),
            Err(MountLookupError::MalformedEntry)
        );
        assert_eq!(
            mount_fstype_by_id(info, 99),
            Err(MountLookupError::MountNotFound)
        );
    }

    /// SUP-14: mount ID で行を引き、per-mount options のトークン完全一致で判定する（super options は
    /// 見ない・行順や重ねマウントに依らない・非 UTF-8 のパス欄も置換せずに扱う）。
    #[test]
    fn sup14_mount_option_by_id() {
        let info: &[u8] = b"\
22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw,nosuid
27 22 0:24 / /opt rw,nosuid,relatime - tmpfs tmpfs rw
26 22 0:23 / /opt/fc rw,relatime - tmpfs tmpfs rw
30 22 0:27 / /sp\\040ace rw,nosuid - tmpfs tmpfs rw
31 22 0:28 / /part rw,nosuidx - tmpfs tmpfs rw
32 22 0:29 / /broken rw,nosuid
33 22 0:30 / /\xff\xfe rw,nosuid,nodev - tmpfs tmpfs rw
34 22 0:31 / /x rw - tmpfs tmpfs rw
34 22 0:32 / /y rw,nosuid - tmpfs tmpfs rw
";
        let has = |id: u64| mount_option_by_id(info, id, "nosuid");
        // `/` の super options にだけ nosuid がある場合は Absent。
        assert_eq!(has(22), MountOptionState::Absent);
        assert_eq!(has(27), MountOptionState::Present);
        // 行順・パスの包含関係に関わらず ID の行を見る（隠れた古い /opt/fc の行でも ID で引けばその行）。
        assert_eq!(has(26), MountOptionState::Absent);
        assert_eq!(has(30), MountOptionState::Present);
        assert_eq!(has(31), MountOptionState::Absent);
        assert_eq!(has(32), MountOptionState::MalformedEntry);
        assert_eq!(has(33), MountOptionState::Present);
        // 同じ ID の行が複数あれば判定不能（fail-closed）。
        assert_eq!(has(34), MountOptionState::MalformedEntry);
        assert_eq!(has(99), MountOptionState::MountNotFound);
        assert_eq!(
            mount_option_by_id(b"", 22, "nosuid"),
            MountOptionState::MountNotFound
        );
        // 非 UTF-8 の行が別にあっても他の行の判定に影響しない。
        assert_eq!(
            mount_option_by_id(
                b"9 1 0:1 / /\xff rw - tmpfs t rw\n10 1 0:2 / /a rw,nosuid - tmpfs t rw\n",
                10,
                "nosuid"
            ),
            MountOptionState::Present
        );
    }

    /// REPAIR-1・SEC-1: core の fixture（`crates/core/testdata/fdinfo_mnt_id_cases.txt`）の全事例で、解析結果が期待と一致する。UTF-8 でない本文の差だけ `net=` で上書きできる。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair1_net_fdinfo_mnt_id_shared_cases() {
        use std::io::Cursor;
        const CASES: &str = include_str!("../../core/testdata/fdinfo_mnt_id_cases.txt");

        fn hex(s: &str) -> Vec<u8> {
            if s == "-" {
                return Vec::new();
            }
            assert!(s.len().is_multiple_of(2), "odd hex: {s}");
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
                .collect()
        }

        let classify = |bytes: &[u8]| -> String {
            match read_fdinfo_bounded(Cursor::new(bytes)).and_then(|t| parse_fdinfo_mnt_id(&t)) {
                Ok(n) => format!("ok:{n}"),
                Err(FdinfoMountIdError::Read(_)) => "read".into(),
                Err(FdinfoMountIdError::TooLarge) => "too_large".into(),
                Err(FdinfoMountIdError::Missing) => "missing".into(),
                Err(FdinfoMountIdError::Duplicate) => "duplicate".into(),
                Err(FdinfoMountIdError::Invalid) => "invalid".into(),
            }
        };
        let mut max_bytes = None;
        let mut seen = std::collections::BTreeSet::new();
        let mut count = 0usize;
        for line in CASES
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f[0] == "max_bytes" {
                max_bytes = Some(f[1].parse::<u64>().expect("max_bytes"));
                continue;
            }
            let bytes = hex(f[1]);
            let shared = f[2];
            let over = f
                .get(3)
                .map(|o| o.strip_prefix("net=").expect("net= prefix"));
            let want = over.unwrap_or(shared);
            // net= の上書きは「UTF-8 でない本文」の差の事例（0x80 以上のバイトを含む入力）にだけ許す。
            assert!(
                over.is_none() || bytes.iter().any(|b| *b >= 0x80),
                "{}: net= is only for non-UTF-8 cases",
                f[0]
            );
            let got = classify(&bytes);
            assert_eq!(
                got,
                want,
                "case {}: input {:?}",
                f[0],
                String::from_utf8_lossy(&bytes)
            );
            seen.insert(shared.split(':').next().unwrap().to_string());
            count += 1;
        }
        assert!(count >= 16, "fixture is too small: {count}");
        for k in ["ok", "missing", "duplicate", "invalid", "read"] {
            assert!(seen.contains(k), "fixture has no {k} case");
        }
        let max = max_bytes.expect("max_bytes line");
        assert_eq!(max, MAX_FDINFO_READ, "limit constant differs from fixture");
        let n = usize::try_from(max).unwrap();
        assert_eq!(classify(&vec![b'a'; n]), "missing");
        assert_eq!(classify(&vec![b'a'; n + 1]), "too_large");
    }

    /// NET-12・TASK-185.2・REPAIR-1（P0）: fdinfo の `mnt_id:` 行だけを数値で取り出し、無い・壊れた値は拒否する。
    #[test]
    fn net12_parse_fdinfo_mnt_id_ignores_other_lines_and_rejects_invalid() {
        let text = b"pos:\t0\nflags:\t02102002\nmnt_id:\t39\nino:\t5\n\
                    lock:\t1: FLOCK  ADVISORY  WRITE 1234 00:2a:5 0 EOF\n";
        assert_eq!(parse_fdinfo_mnt_id(text).ok(), Some(39));
        assert!(matches!(
            parse_fdinfo_mnt_id(b"pos:\t0\nflags:\t0100000\n"),
            Err(FdinfoMountIdError::Missing)
        ));
        assert!(matches!(
            parse_fdinfo_mnt_id(b"mnt_id:\tabc\n"),
            Err(FdinfoMountIdError::Invalid)
        ));
        assert!(matches!(
            parse_fdinfo_mnt_id(b"mnt_id:\t-1\n"),
            Err(FdinfoMountIdError::Invalid)
        ));
        assert!(matches!(
            parse_fdinfo_mnt_id(b""),
            Err(FdinfoMountIdError::Missing)
        ));
    }

    /// SUP-14: fdinfo の `mnt_id:` 行の取り出し。
    #[test]
    fn sup14_parse_fdinfo_mnt_id() {
        assert_eq!(
            parse_fdinfo_mnt_id(b"pos:\t0\nflags:\t02100000\nmnt_id:\t27\nino:\t5\n").ok(),
            Some(27)
        );
        assert!(matches!(
            parse_fdinfo_mnt_id(b"pos:\t0\nflags:\t0\n"),
            Err(FdinfoMountIdError::Missing)
        ));
        assert!(matches!(
            parse_fdinfo_mnt_id(b"mnt_id:\tx\n"),
            Err(FdinfoMountIdError::Invalid)
        ));
        assert!(matches!(
            parse_fdinfo_mnt_id(b""),
            Err(FdinfoMountIdError::Missing)
        ));
    }

    /// SEC-1・NET-1・REPAIR-2: core の `repair1_parse_fdinfo_mnt_id_cases` と同じ表で、
    /// 重複・欠落・不正値の拒否と正常値を具体値で照合する。
    #[test]
    fn sec1_net1_parse_fdinfo_mnt_id_rejects_duplicate_missing_invalid() {
        #[derive(Clone, Copy, Debug)]
        enum Want {
            Ok(u64),
            Missing,
            Duplicate,
            Invalid,
        }
        let cases: [(&[u8], Want); 13] = [
            (
                b"pos:\t0\nflags:\t012600000\nmnt_id:\t52\nino:\t1\n",
                Want::Ok(52),
            ),
            (b"fanotify mnt_id:\t9\nmnt_id:\t7\n", Want::Ok(7)),
            (b"mnt_id:\t18446744073709551615\n", Want::Ok(u64::MAX)),
            (b"pos:\t0\nflags:\t0\n", Want::Missing),
            (b"", Want::Missing),
            (b"mnt_id:\t52\nmnt_id:\t53\n", Want::Duplicate),
            (b"mnt_id:\t52\nmnt_id:\t52\n", Want::Duplicate),
            (b"mnt_id:\tx\nmnt_id:\t7\n", Want::Duplicate),
            (b"mnt_id:\tx\n", Want::Invalid),
            (b"mnt_id:\t-1\n", Want::Invalid),
            (b"mnt_id:\t\n", Want::Invalid),
            (b"mnt_id:\t18446744073709551616\n", Want::Invalid),
            (b"mnt_id:\t\xff\n", Want::Invalid),
        ];
        for (text, want) in cases {
            let got = parse_fdinfo_mnt_id(text);
            let ok = match (&got, want) {
                (Ok(n), Want::Ok(w)) => *n == w,
                (Err(FdinfoMountIdError::Missing), Want::Missing)
                | (Err(FdinfoMountIdError::Duplicate), Want::Duplicate)
                | (Err(FdinfoMountIdError::Invalid), Want::Invalid) => true,
                _ => false,
            };
            assert!(ok, "input {text:?}: got {got:?}, want {want:?}");
        }
    }

    /// SUP-14: 実ファイルの fd から得た mount ID が、`/proc/self/mountinfo` に 1 行だけある。
    #[test]
    fn sup14_file_mount_id_is_listed_in_mountinfo() {
        let file = File::open("/proc/self/exe").expect("open exe");
        let id = file_mount_id(&file).expect("mount id");
        let info = fs::read("/proc/self/mountinfo").expect("mountinfo");
        assert!(
            matches!(
                mount_option_by_id(&info, id, "nosuid"),
                MountOptionState::Present | MountOptionState::Absent
            ),
            "mount id {id} not resolvable"
        );
    }

    /// NET-1: 実際に開いた置き場の fd から mount ID を引き、独立した判定と結果が一致する。
    #[test]
    fn net1_check_dir_propagation_resolves_real_mount() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = scratch_dir("propid");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let dir = open_pin_dir(&base).expect("open pin dir");
        let id = file_mount_id(&dir.file).expect("mount id");
        let info = fs::read("/proc/self/mountinfo").expect("mountinfo");
        let fields = mount_entry_by_id(&info, id).expect("single mount line");
        let shared = fields
            .iter()
            .skip(6)
            .take_while(|f| **f != b"-")
            .any(|f| f.starts_with(b"shared:"));
        let got = check_dir_propagation(&dir).map_err(|e| e.code());
        let want = if shared {
            Err(NetErrorCode::FailedPrecondition)
        } else {
            Ok(())
        };
        assert_eq!(got, want);
        let _ = fs::remove_dir_all(&base);
    }

    /// 実機前提（root）の別プロセス試験の子役: 環境変数で指定された置き場に実 netns を pin し、識別子を
    /// 標準出力へ出して終了する（pin は解除しない）。環境変数が無ければ何もしない（親役から起動されたときだけ働く）。
    #[test]
    #[ignore = "real-machine child role of net1_xproc_nsfs_pin_cleanup (needs root)"]
    fn net1_xproc_child_create_pin() {
        let (Ok(base), Ok(name)) = (
            std::env::var("FANDHE_NETNS_XPROC_BASE"),
            std::env::var("FANDHE_NETNS_XPROC_NAME"),
        ) else {
            return;
        };
        let id = EndpointId::new(&name).unwrap();
        let (_ns, _dir_id) = create_pinned(
            Path::new(&base),
            &id,
            None,
            Duration::from_secs(10),
            &noop_recorder(),
        )
        .unwrap_or_else(|f| panic!("create_pinned failed: {}", f.error.message()));
        // 第 2 戻り値は置き場ディレクトリの識別子で PINS に無い。pin ファイルの識別子を取り直す。
        let pin = Path::new(&base).join(&name);
        let ident = pin_identity(&pin)
            .unwrap_or_else(|e| panic!("pin_identity failed: {}", e.message()))
            .unwrap_or_else(|| panic!("pin {} is not registered", pin.display()))
            .id;
        println!("XPROC_IDENT {} {} {}", ident.dev, ident.ino, ident.serial);
    }

    /// 子の終了と stdout / stderr の収集に期限を設ける（REPAIR-5）。超過したら kill して回収し panic する。
    /// `Command::output()` は子の終了と EOF を無期限に待つため試験では使わない。
    pub(crate) fn output_bounded(
        cmd: &mut std::process::Command,
        limit: Duration,
    ) -> std::process::Output {
        // kill 後に子の回収（try_wait）を待つ猶予。超過したら回収を諦めて失敗にする（REPAIR-5）。
        const REAP_GRACE: Duration = Duration::from_secs(5);
        use std::io::Read as _;
        use std::process::Stdio;
        use std::sync::mpsc;
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, rx) = mpsc::channel::<(bool, Vec<u8>)>();
        let out_pipe = child.stdout.take().unwrap();
        let err_pipe = child.stderr.take().unwrap();
        let t1 = tx.clone();
        std::thread::spawn(move || {
            let mut p = out_pipe;
            let mut b = Vec::new();
            let _ = p.read_to_end(&mut b);
            let _ = t1.send((true, b));
        });
        std::thread::spawn(move || {
            let mut p = err_pipe;
            let mut b = Vec::new();
            let _ = p.read_to_end(&mut b);
            let _ = tx.send((false, b));
        });
        let deadline = std::time::Instant::now() + limit;
        let status = loop {
            if let Some(st) = child.try_wait().unwrap() {
                break st;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                // SIGKILL は終了完了を保証しない（割り込み不能な I/O 待ち等）ため、回収にも期限を設ける。
                let reap_deadline = std::time::Instant::now() + REAP_GRACE;
                loop {
                    match child.try_wait() {
                        Ok(Some(_)) => {
                            panic!("child did not exit within {limit:?}; killed and reaped")
                        }
                        Ok(None) if std::time::Instant::now() < reap_deadline => {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        _ => panic!(
                            "child did not exit within {limit:?}; kill sent but not reaped within {REAP_GRACE:?}"
                        ),
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        for _ in 0..2 {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match rx.recv_timeout(left.max(Duration::from_secs(1))) {
                Ok((true, b)) => stdout = b,
                Ok((false, b)) => stderr = b,
                Err(_) => panic!("child output not closed within {limit:?}"),
            }
        }
        std::process::Output {
            status,
            stdout,
            stderr,
        }
    }

    /// 子役を別プロセスで起動し、出力された識別子を返す。子が終了してから返る。
    /// 子の終了・出力の収集・強制終了後の回収にはすべて期限がある（REPAIR-5。`output_bounded`）。
    fn spawn_pin_creator(base: &Path, name: &str) -> PinIdentity {
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--ignored",
            "--exact",
            "--no-capture",
            "--test-threads=1",
            "netns::tests::net1_xproc_child_create_pin",
        ])
        .env("FANDHE_NETNS_XPROC_BASE", base)
        .env("FANDHE_NETNS_XPROC_NAME", name);
        let out = output_bounded(&mut cmd, Duration::from_secs(60));
        assert!(out.status.success(), "child failed: {out:?}");
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text
            .lines()
            // 子も libtest で動き、`--no-capture` では同じ行の先頭に試験名が出るため、行の途中でも拾う。
            .find_map(|l| l.split_once("XPROC_IDENT ").map(|(_, v)| v))
            .expect("child must print XPROC_IDENT");
        let v: Vec<u64> = line.split(' ').map(|x| x.parse().unwrap()).collect();
        PinIdentity {
            dev: v[0],
            ino: v[1],
            serial: v[2],
        }
    }

    /// NET-1・REPAIR-3（実機前提・root）: pin を作ったプロセスが終了した後、別プロセス（本プロセス）が
    /// 永続の所有記録を読み、nsfs の識別子・umount 後のファイルを照合して回収できる。別世代の識別子では
    /// 何も解除しない。実行: `cargo test -p fandhe-container-net --lib -- --ignored net1_xproc_nsfs_pin_cleanup`
    #[test]
    #[ignore = "needs root (mount of nsfs); NET-1・#2824. See AGENTS.md real-machine tests"]
    fn net1_xproc_nsfs_pin_cleanup() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = scratch_dir("xproc-nsfs");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let pin = base.join("web-1");
        let base_mnt = file_mount_id(&File::open(&base).unwrap()).unwrap();

        // 1 世代目: 作成プロセスは終了済み。本プロセスのメモリには記録が無い。
        let old = spawn_pin_creator(&base, "web-1");
        assert!(lookup_pin((old.dev, old.ino)).is_none());
        assert_ne!(file_mount_id(&File::open(&pin).unwrap()).unwrap(), base_mnt);
        assert!(ledger_path(&base, "web-1").exists());
        // 識別子なしの unpin_path は再起動後の pin を扱わない。
        let e = unpin_path(&pin).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert!(pin.exists());
        unpin_path_expecting(&pin, None, old).unwrap();
        assert!(!pin.exists());
        assert!(!ledger_path(&base, "web-1").exists());

        // 2 世代目: 同じ名前の別世代。古い識別子では解除せず、正しい識別子なら解除する。
        let new = spawn_pin_creator(&base, "web-1");
        assert_ne!(new.serial, old.serial);
        let e = unpin_path_expecting(&pin, None, old).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert!(pin.exists());
        assert_ne!(file_mount_id(&File::open(&pin).unwrap()).unwrap(), base_mnt);
        unpin_path_expecting(&pin, None, new).unwrap();
        assert!(!pin.exists());
        cleanup_scratch(&base);
    }

    /// 毎回変わる名前の一時ディレクトリを作る（既にあれば失敗する。消すのは呼び出し側）。
    pub(crate) fn scratch_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fandhe-netns-test-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir(&dir).unwrap();
        dir
    }

    /// NET-1: symlink の置き場ディレクトリは実体が正当でも拒否する。
    #[test]
    fn net1_symlinked_base_dir_is_rejected() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let real = scratch_dir("real");
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        let link = real.with_extension("link");
        symlink(&real, &link).unwrap();
        let e = check_base_dir(&link).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert!(check_base_dir(&real).is_ok());
        fs::remove_file(&link).unwrap();
        fs::remove_dir(&real).unwrap();
    }

    /// NET-1: `create_pinned` は置き場を fd で固定する前の検査（`open_pin_dir`）で、symlink の置き場を
    /// 拒否し、リンク先の実ディレクトリには何も作らない（mount へ進まない権限不要の経路）。
    #[test]
    fn net1_create_pinned_rejects_symlinked_base_without_side_effects() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let real = scratch_dir("cp-real");
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        let link = real.with_extension("link");
        symlink(&real, &link).unwrap();
        let id = EndpointId::new("web-1").unwrap();
        let f =
            create_pinned(&link, &id, None, Duration::from_secs(1), &noop_recorder()).unwrap_err();
        assert_eq!(f.error.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(f.leftover, None);
        assert_eq!(fs::read_dir(&real).unwrap().count(), 0);
        fs::remove_file(&link).unwrap();
        fs::remove_dir(&real).unwrap();
    }

    /// NET-1: group / other 書き込み可の実ディレクトリは拒否する。
    #[test]
    fn net1_world_writable_base_dir_is_rejected() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("ww");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        let e = check_base_dir(&dir).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        fs::remove_dir(&dir).unwrap();
    }

    /// NET-1: 既存の pin 先（他者のファイルの可能性）は上書きも削除もせず AlreadyExists で拒否する。
    /// 権限不要で検証できる経路（`create_new` の段階で失敗し、mount には進まない）。
    #[test]
    fn net1_existing_pin_file_is_kept() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("exists");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let id = EndpointId::new("web-1").unwrap();
        let pin = dir.join("web-1");
        fs::write(&pin, b"keep").unwrap();
        let f =
            create_pinned(&dir, &id, None, Duration::from_secs(1), &noop_recorder()).unwrap_err();
        assert_eq!(f.error.code(), NetErrorCode::AlreadyExists);
        assert_eq!(f.leftover, None);
        assert_eq!(fs::read(&pin).unwrap(), b"keep");
        // 所有記録の置き場（空）だけは先に作られる。記録は書かれない。
        assert_eq!(fs::read_dir(dir.join(".owned")).unwrap().count(), 0);
        fs::remove_dir(dir.join(".owned")).unwrap();
        fs::remove_file(&pin).unwrap();
        fs::remove_dir(&dir).unwrap();
    }

    fn pin_dir_id_of(dir: &Path) -> FileId {
        file_id(&fs::symlink_metadata(dir).unwrap())
    }

    /// NET-1・TASK-139.4: 記録どおりの置き場では、pin の有無を固定した fd 経由で返す（何も変更しない）。
    #[test]
    fn net1_pin_exists_in_reports_presence_in_recorded_dir() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("pe-ok");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let id = EndpointId::new("web-1").unwrap();
        let rec = pin_dir_id_of(&dir);
        assert!(matches!(pin_exists_in(&dir, rec, &id), Ok(false)));
        fs::write(dir.join("web-1"), b"").unwrap();
        assert!(matches!(pin_exists_in(&dir, rec, &id), Ok(true)));
        assert_eq!(fs::read(dir.join("web-1")).unwrap(), b"");
        fs::remove_file(dir.join("web-1")).unwrap();
        fs::remove_dir(&dir).unwrap();
    }

    /// NET-1・TASK-139.4・P1: 同じパスでも接続時と別のディレクトリ（差し替え・移動後の空ディレクトリ）なら、
    /// pin の有無を答えず `Dir`（`FailedPrecondition`）で拒否する。元の置き場の pin は残る。
    #[test]
    fn net1_pin_exists_in_rejects_replaced_dir() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("pe-swap");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let id = EndpointId::new("web-1").unwrap();
        let rec = pin_dir_id_of(&dir);
        fs::write(dir.join("web-1"), b"").unwrap();
        // pin を含む置き場を移動し、同じパスに空のディレクトリを作る。
        let moved = dir.with_extension("moved");
        fs::rename(&dir, &moved).unwrap();
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        match pin_exists_in(&dir, rec, &id) {
            Err(PinCheckError::Dir(e)) => {
                assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
                assert_eq!(
                    e.message(),
                    "netns directory differs from the one used at attach"
                );
            }
            other => panic!("expected Dir error, got {other:?}"),
        }
        // 置き場が消えている場合も `Dir`（`NotFound`）。
        fs::remove_dir(&dir).unwrap();
        match pin_exists_in(&dir, rec, &id) {
            Err(PinCheckError::Dir(e)) => assert_eq!(e.code(), NetErrorCode::NotFound),
            other => panic!("expected Dir error, got {other:?}"),
        }
        assert!(moved.join("web-1").exists());
        fs::remove_file(moved.join("web-1")).unwrap();
        fs::remove_dir(&moved).unwrap();
    }

    /// NET-1・TASK-139.4: 置き場の権限が緩められた（group / other 書き込み可）場合も、作成時の検査を
    /// 満たさないので `Dir`（`FailedPrecondition`）で拒否する。
    #[test]
    fn net1_pin_exists_in_rejects_relaxed_dir() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("pe-ww");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let id = EndpointId::new("web-1").unwrap();
        let rec = pin_dir_id_of(&dir);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        match pin_exists_in(&dir, rec, &id) {
            Err(PinCheckError::Dir(e)) => assert_eq!(e.code(), NetErrorCode::FailedPrecondition),
            other => panic!("expected Dir error, got {other:?}"),
        }
        fs::remove_dir(&dir).unwrap();
    }
}

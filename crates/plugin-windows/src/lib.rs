//! Windows ホストの起動役 `fandhe-container-windows-host` の補助（plugin 境界の外。PLUG-1・WIN-1・#2230 の D2）。
//!
//! - 本体: [`run`]（main と結合試験 `tests/relay.rs` が同じ処理を通る。WSL の操作は [`Wsl`] で渡す）
//! - 中継: ゲスト内 CLI の固定パス・サブコマンドごとの期限・終了コードの写し（WIN-1・ERR-2・REPAIR-5）
//! - 前処理: WSL2 の検出・既定の distro の選択・`.wslconfig` の読み取り（WIN-1・REPAIR-5）
//! - 版の照合: ゲスト内 CLI の `--version` が起動役の版と一致するか（[`check_guest_version`]。WIN-1・CLI-1）
//! - 記録: platform-windows の計測・警告を stderr へ 1 行 JSON で出す（REPAIR-4・WIN-2）
//! - 割り込み: Ctrl+C・Ctrl+Break を受けても終了せず、猶予の後に回収する（WIN-1・ERR-2・REPAIR-5）
//! - パス: ホストのパスを取る引数の表・検証と `/mnt/fandhe/<MountName>` への置き換え（[`map_path_args`]。
//!   WIN-1・SEC-1・IO-5・設計 5 節）
//! - 共有: `create` の前に準備し、失敗したら解除する。`delete` の後にコンテナ ID で回収する（[`run`]。WIN-1・WIN-2・
//!   REPAIR-5・設計 5 節・論点 4）

use std::ffi::OsString;
use std::io::Write;
use std::sync::atomic::AtomicBool;
#[cfg(windows)]
use std::sync::atomic::Ordering;
use std::time::Duration;

use fandhe_container_platform_windows::error::{WinError, WinErrorCode};
use fandhe_container_platform_windows::instrument::{
    WinOpKind, WinOpOutcome, WinOpRecorder, WinOpSample, WinWarning, record_win_op,
};
use fandhe_container_platform_windows::wsl2::{
    self, DEFAULT_WSL_TIMEOUT, DistroName, GuestOutput, HostDir, LaunchRequest, MAX_RELAY_TIMEOUT,
    MSG_OWNER_LOCK_BUSY, MountError, MountName, OWNER_LOCK_TIMEOUT, OwnerId, OwnerLock,
    PreparedLaunch, RelayInterrupt, SharedMount, Wsl2Status,
};
use fandhe_container_platform_windows::wslconfig::{self, WslConfig};

#[cfg(windows)]
mod sys;

/// ゲスト内 CLI の固定の絶対パス（docs/setup/linux.md の配置。WIN-1）。
pub const GUEST_CLI: &str = "/usr/local/libexec/fandhe-container/fandhe-container";

/// 値を 1 つ取る CLI のグローバルオプション（crates/cli の `parse_global` と揃える）。
const GLOBAL_WITH_VALUE: [&str; 2] = ["--root", "--pasta-path"];

/// CLI が受ける停止の猶予の上限（秒。crates/stack の同名の定数と揃える）。2 分を足しても [`MAX_RELAY_TIMEOUT`] に収まる。
const STOP_MAX_TIMEOUT_SECS: u64 = 24 * 60 * 60 - 120;

/// サブコマンドごとの中継の期限（REPAIR-5）。どれも有限。
///
/// - `exec`・`logs`・`up`・`down`: 対話・追従・長時間のため表の最大 [`MAX_RELAY_TIMEOUT`]（24 時間）。`down` は
///   サービスごとの `stop`（猶予 + 2 分）を順に待つ
/// - `image`・`create`: pull を伴いうるため 15 分。`start`・`kill`・`delete`: 2 分
/// - `stop`: `--timeout` の猶予 + 2 分（上限は [`MAX_RELAY_TIMEOUT`]）。値の検証はゲスト側に任せ、読めない値は 0 とみなす。
///   省いたときの猶予は `create --stop-timeout` の記録で決まり、中継からは見えないので `STOP_MAX_TIMEOUT_SECS` とみなす。
///   止まらないことはゲスト側の `stop` が猶予の後に見つける（SUP-9）
/// - それ以外・不明・サブコマンドなし: 60 秒
pub fn relay_deadline(args: &[OsString]) -> Duration {
    let mut it = args.iter();
    let sub = loop {
        match it.next().and_then(|a| a.to_str()) {
            Some(a) if GLOBAL_WITH_VALUE.contains(&a) => {
                it.next();
            }
            Some(a) if a.starts_with("--") => {}
            other => break other,
        }
    };
    match sub {
        Some("exec" | "logs" | "up" | "down") => MAX_RELAY_TIMEOUT,
        Some("image" | "create") => Duration::from_secs(15 * 60),
        Some("stop") => {
            let grace = if it.any(|a| a == "--timeout") {
                it.next()
                    .and_then(|v| v.to_str()?.parse().ok())
                    .unwrap_or(0)
            } else {
                STOP_MAX_TIMEOUT_SECS
            };
            Duration::from_secs(grace)
                .saturating_add(Duration::from_secs(120))
                .min(MAX_RELAY_TIMEOUT)
        }
        Some("start" | "kill" | "delete") => Duration::from_secs(120),
        _ => Duration::from_secs(60),
    }
}

/// 中継中に Ctrl+C・Ctrl+Break を受けた印（WIN-1）。コンソールの制御ハンドラが立てる。
///
/// 書き込むのは制御ハンドラと試験だけ。一度立てたら下ろさない（中継は最初の 1 回だけ見る）。
pub static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// 割り込みを受けてから `wsl.exe` の終了を待つ猶予（REPAIR-5）。過ぎたら Job で回収して `TIMEOUT`（7）。
pub const INTERRUPT_GRACE: Duration = Duration::from_secs(10);

/// Ctrl+C・Ctrl+Break を [`INTERRUPTED`] で受ける処理を登録し、中継へ渡す割り込みを返す（WIN-1・ERR-2）。
///
/// - 起動役は終了しない。同じコンソールの `wsl.exe` も同じイベントを受け、ゲストへ届けるのに任せる
///   （ゲストの SIGINT になるかは未確認。#4688）
/// - 閉じる・ログオフ・シャットダウンは既定の処理に任せる（起動役が終わると Job が閉じ、子孫も終わる）
/// - Windows 以外は登録しない（起動役は Windows 専用。3 OS の試験のため割り込みだけを返す）
/// - エラー: 登録の失敗は `Internal`（猶予なしで終わる経路を黙って残さない）
pub fn install_interrupt_relay() -> Result<RelayInterrupt<'static>, WinErrorCode> {
    #[cfg(windows)]
    sys::add_console_ctrl_handler().map_err(|_| WinErrorCode::Internal)?;
    Ok(RelayInterrupt::new(&INTERRUPTED, INTERRUPT_GRACE))
}

/// 制御イベントを受ける。Ctrl+C・Ctrl+Break だけ印を立てて真（処理済み）を返す。
#[cfg(windows)]
fn on_console_ctrl(ctrl_type: u32) -> bool {
    let ours = matches!(ctrl_type, sys::CTRL_C_EVENT | sys::CTRL_BREAK_EVENT);
    if ours {
        INTERRUPTED.store(true, Ordering::SeqCst);
    }
    ours
}

/// `create` の値を取るオプション（crates/cli の `parse_create`・`repeatable_option` と揃える）。
/// 値を `--bundle` と取り違えないために使う。ずれは試験 `cli1_5254_value_option_tables_match_cli` が見つける。
const CREATE_WITH_VALUE: [&str; 21] = [
    "--bundle",
    "--image-root",
    "--image",
    "--network",
    "--ipc",
    "--shm-size",
    "--ulimit",
    "--env",
    "-e",
    "--env-file",
    "--label",
    "--tmpfs",
    "--cap-drop",
    "--cap-add",
    "--add-host",
    "--dns",
    "--publish",
    "-p",
    "--isolation",
    "--stop-signal",
    "--stop-timeout",
];

/// ホストのパスを取る引数の表（サブコマンド・オプション。設計 5 節）。ほかの引数は手を加えずに渡し、
/// Windows のパスらしく見えても変換しない。
const HOST_PATH_ARGS: [(&str, &str); 1] = [("create", "--bundle")];

/// [`check_path_args`] の拒否理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathArgError {
    /// `--root` の値がゲストの絶対パス（`/` で始まる）でない、または値が無い。
    RootNotGuestPath,
    /// 表の引数の値が [`HostDir::parse`] を通らない、または値が無い。
    HostPathUnmappable,
    /// 共有名を決めるコンテナ ID が無い、または [`OwnerId::parse`] を通らない。
    ContainerIdUnmappable,
}

impl PathArgError {
    /// 出力用の固定の英文（パスを載せない）。
    pub fn message(self) -> &'static str {
        match self {
            Self::RootNotGuestPath => "--root must be an absolute guest path starting with /",
            Self::HostPathUnmappable => "a host path argument cannot be mapped to the WSL2 guest",
            Self::ContainerIdUnmappable => {
                "the container id cannot be used to name a WSL2 shared mount"
            }
        }
    }
}

/// パスを取る引数を `wsl.exe` の起動前に検証する（WIN-1・SEC-1・IO-5・OCI-5）。
///
/// - `--root` はゲストの絶対パス（`/` で始まる）だけ。状態はゲスト内に置くため、ドライブレターのパスは拒否する
/// - 見るのはサブコマンドより前の `--root <値>` だけ。`--root=<値>` とサブコマンドの後ろの `--root` は cli が
///   使い方エラーにするので、手を加えずに渡す（cli の試験 `cli1_5254_root_is_accepted_only_before_subcommand`）
/// - 表（`HOST_PATH_ARGS`。現状は `create --bundle` だけ）の引数の値は [`HostDir::parse`] を通るものだけ
///
/// 戻り値は表の引数の値の位置（`args` の添字）。拒否は [`PathArgError`] で、呼び出し側が
/// `INVALID_ARGUMENT`（終了コード 2）として出す。
pub fn check_path_args(args: &[OsString]) -> Result<Vec<usize>, PathArgError> {
    scan_path_args(args).map(|s| s.found)
}

/// [`map_path_args`] の結果: ゲストへ渡す引数と、起動役が共有するマウント。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathMapping {
    /// 表の引数の値を `/mnt/fandhe/<MountName>` に置き換えた引数。ほかは元のまま。
    pub args: Vec<OsString>,
    /// 共有するマウント（表の引数が無ければ空）。
    pub mounts: Vec<SharedMount>,
    /// 共有の所有者（`create` の状態ルートとコンテナ ID の鍵。[`OwnerId::scoped`]）。`mounts` が空なら `None`。
    pub owner: Option<OwnerId>,
}

/// パスを取る引数を検証し、ゲストのパスへ置き換える（WIN-1・SEC-1・IO-5・設計 5 節）。
///
/// - 共有名は `create` の所有者の鍵（`--root` とコンテナ ID。[`OwnerId::scoped`]）から [`MountName::for_container`] で決める
/// - 拒否は [`check_path_args`] と同じに加え、表の引数があるのに ID が無い・形が違うときの
///   [`PathArgError::ContainerIdUnmappable`]
pub fn map_path_args(args: &[OsString]) -> Result<PathMapping, PathArgError> {
    map_path_args_in(args, None)
}

/// [`map_path_args`] の所有者の鍵の状態ルートを `state_root`（ゲストの実効の状態ルート。`None` なら `--root` の字面）にしたもの。
pub fn map_path_args_in(
    args: &[OsString],
    state_root: Option<&str>,
) -> Result<PathMapping, PathArgError> {
    let Scan {
        root,
        found: at,
        id_at,
        ..
    } = scan_path_args(args)?;
    let root = state_root.or(root);
    let mut out = args.to_vec();
    let mut mounts = Vec::new();
    if at.is_empty() {
        return Ok(PathMapping {
            args: out,
            mounts,
            owner: None,
        });
    }
    let id = id_at
        .and_then(|i| args.get(i))
        .and_then(|a| a.to_str())
        .and_then(|a| OwnerId::parse(a).ok())
        .ok_or(PathArgError::ContainerIdUnmappable)?;
    // ponytail: 共有名は ID ごとに 1 つ。表の引数が 2 つ目を要するようになったら名前に引数ごとの区別を足す。
    let [i] = at[..] else {
        return Err(PathArgError::HostPathUnmappable);
    };
    let host = args
        .get(i)
        .and_then(|v| v.to_str())
        .and_then(|v| HostDir::parse(v).ok())
        .ok_or(PathArgError::HostPathUnmappable)?;
    let id = OwnerId::scoped(root, &id);
    let mount = SharedMount::new(host, MountName::for_container(&id), false);
    if let Some(slot) = out.get_mut(i) {
        *slot = mount.guest_path().into();
    }
    mounts.push(mount);
    Ok(PathMapping {
        args: out,
        mounts,
        owner: Some(id),
    })
}

/// `delete` の共有の回収の手がかり（[`delete_target`]）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteTarget<'a> {
    /// `create` と同じ形の所有者の鍵（[`OwnerId::scoped`]）。
    pub owner: OwnerId,
    /// 同じ状態ルートでコンテナの有無を問う `[--root <R>] state -- <id>`。
    pub state_args: Vec<&'a str>,
}

/// `delete` の回収の手がかり。`delete` でない・ID が無い・形が違うときは `None`。
///
/// 所有者の鍵の状態ルートは `state_root`（ゲストの実効の状態ルート。`None` なら `--root` の字面）。
pub fn delete_target<'a>(
    args: &'a [OsString],
    state_root: Option<&str>,
) -> Option<DeleteTarget<'a>> {
    let scan = scan_path_args(args).ok()?;
    if scan.sub != Some("delete") {
        return None;
    }
    let (id, state_args) = state_query(args, &scan)?;
    Some(DeleteTarget {
        owner: OwnerId::scoped(state_root.or(scan.root), &id),
        state_args,
    })
}

/// コンテナ ID と、同じ状態ルートでその有無を問う `[--root <R>] state -- <id>`。ID が無い・形が違えば `None`。
fn state_query<'a>(args: &'a [OsString], scan: &Scan<'a>) -> Option<(OwnerId, Vec<&'a str>)> {
    let raw = args.get(scan.id_at?)?.to_str()?;
    let id = OwnerId::parse(raw).ok()?;
    let mut q = scan.root.map_or_else(Vec::new, |r| vec!["--root", r]);
    // `-` 始まりの ID をゲストがオプションと読まないよう `--` の後に置く。
    q.extend(["state", "--", raw]);
    Some((id, q))
}

/// サブコマンド・`--root` の値・表の引数の値の位置・コンテナ ID（最初の位置引数）の位置。
struct Scan<'a> {
    sub: Option<&'a str>,
    root: Option<&'a str>,
    found: Vec<usize>,
    id_at: Option<usize>,
}

fn scan_path_args(args: &[OsString]) -> Result<Scan<'_>, PathArgError> {
    let mut i = 0;
    let mut root = None;
    let sub = loop {
        let Some(a) = args.get(i) else { break None };
        i += 1;
        match a.to_str() {
            Some("--root") => {
                let v = args.get(i).and_then(|v| v.to_str());
                if !v.is_some_and(|v| v.starts_with('/')) {
                    return Err(PathArgError::RootNotGuestPath);
                }
                root = v;
                i += 1;
            }
            Some(a) if GLOBAL_WITH_VALUE.contains(&a) => i += 1,
            Some(a) if a.starts_with("--") => {}
            other => break other,
        }
    };
    let mut found = Vec::new();
    let mut id = None;
    let Some(sub) = sub else {
        return Ok(Scan {
            sub: None,
            root,
            found,
            id_at: id,
        });
    };
    while let Some(a) = args.get(i) {
        // 非 UTF-8 は cli と同じく位置引数とみなし、後ろの引数の検査を続ける。
        let Some(a) = a.to_str() else {
            id = id.or(Some(i));
            i += 1;
            continue;
        };
        if a == "--" {
            id = id.or((i + 1 < args.len()).then_some(i + 1));
            break;
        }
        if !a.starts_with('-') {
            id = id.or(Some(i));
        }
        if HOST_PATH_ARGS.contains(&(sub, a)) {
            let v = args.get(i + 1).and_then(|v| v.to_str());
            if v.and_then(|v| HostDir::parse(v).ok()).is_none() {
                return Err(PathArgError::HostPathUnmappable);
            }
            found.push(i + 1);
        }
        let takes_value = (sub == "create" && CREATE_WITH_VALUE.contains(&a))
            || (sub == "delete" && a == "--image-root");
        i += if takes_value { 2 } else { 1 };
    }
    Ok(Scan {
        sub: Some(sub),
        root,
        found,
        id_at: id,
    })
}

/// 引数の拒否を stderr へ 1 行 JSON で出し、`INVALID_ARGUMENT` の終了コード 2 を返す（ERR-2）。
pub fn fail_invalid(message: &'static str) -> u8 {
    stderr_line(&failure_line("INVALID_ARGUMENT", message));
    2
}

/// ERR-2 の終了コード・コード名・固定の英文（ホストのパスや wsl.exe の出力は載せない）。
fn failure(code: WinErrorCode) -> (u8, &'static str, &'static str) {
    match code {
        WinErrorCode::InvalidArgument => (
            2,
            "INVALID_ARGUMENT",
            "arguments must be non-empty printable ASCII without spaces or double quotes",
        ),
        WinErrorCode::NotFound | WinErrorCode::FailedPrecondition => (
            5,
            "FAILED_PRECONDITION",
            "wsl.exe is not available. Install WSL with: wsl --install",
        ),
        WinErrorCode::PermissionDenied => (6, "PERMISSION_DENIED", "access to wsl.exe was denied"),
        WinErrorCode::Timeout => (
            7,
            "TIMEOUT",
            "the WSL2 guest command did not finish before the deadline",
        ),
        WinErrorCode::Unimplemented => (
            8,
            "UNIMPLEMENTED",
            "relay to the WSL2 guest is not available on this host",
        ),
        WinErrorCode::ResourceExhausted => (
            10,
            "RESOURCE_EXHAUSTED",
            "resources to run wsl.exe are exhausted",
        ),
        _ => (1, "INTERNAL", "the host launcher failed to run wsl.exe"),
    }
}

/// 起動役の失敗を stderr へ 1 行 JSON で出し、終了コードを返す（ERR-2）。
pub fn fail(code: WinErrorCode) -> u8 {
    let (exit, name, message) = failure(code);
    emit(exit, name, message)
}

fn failure_line(code: &str, message: &str) -> String {
    format!("{{\"source\":\"host-launcher\",\"code\":\"{code}\",\"message\":\"{message}\"}}")
}

/// 中継の結果を起動役の終了コードへ写す（ERR-2・WIN-1）。
///
/// - ゲストの終了コード 0〜255 はそのまま返す
/// - それ以外（シグナル・範囲外）は `UNAVAILABLE`（9）。エラーは [`fail`] の表で写す
pub fn finish(result: Result<Option<i32>, WinError>) -> u8 {
    match result {
        Ok(Some(code)) => match u8::try_from(code) {
            Ok(c) => c,
            Err(_) => unavailable(),
        },
        Ok(None) => unavailable(),
        Err(e) => fail(e.code()),
    }
}

fn unavailable() -> u8 {
    emit(
        9,
        "UNAVAILABLE",
        "the WSL2 guest exit status could not be relayed",
    )
}

/// 前処理の検出（`wsl.exe` 2 回）の合計期限（REPAIR-5）。
pub const PREFLIGHT_TIMEOUT: Duration = DEFAULT_WSL_TIMEOUT;

const NO_DEFAULT_WSL2: &str = "the default WSL distribution is not a usable WSL2 distribution. \
Install one with: wsl --install, then select it with: wsl --set-default <name>";
const DETECT_FAILED: &str = "WSL2 could not be detected. Install or enable WSL with: wsl --install, \
then update it with: wsl --update";
const DETECT_TIMEOUT: &str = "WSL2 detection did not finish before the deadline";
const BAD_WSLCONFIG: &str = ".wslconfig in the user profile could not be read. Fix or remove it";

/// 既定の distro が WSL2 かつ起動可能（Running / Stopped）なら、その名前を返す（WIN-1）。
///
/// 既定でない distro へは落とさない。明示的に選ぶ手段は将来の論点（#2230 の 8 節）。
pub fn select_distro(status: &Wsl2Status) -> Option<DistroName> {
    let d = status.distros.iter().find(|d| d.is_default)?;
    if !d.is_usable_wsl2() {
        return None;
    }
    DistroName::parse(&d.name).ok()
}

/// 起動役の前処理。検出の結果から中継先の distro を選び、続けて `.wslconfig` を読む（WIN-1・WIN-2）。
///
/// - 前提: `probe` は合計期限 [`PREFLIGHT_TIMEOUT`] の検出（distro の判定を含まない）。成否と所要時間を
///   `recorder` へ `wsl2.detect` として 1 件記録する（REPAIR-4）。`wslconfig` は選択の成功後にだけ呼ぶ
/// - エラー: 固定の英文の 1 行を stderr へ出し、終了コードを返す（ERR-2）。検出の失敗（出力を解けない
///   を含む）・distro の不適合・`.wslconfig` が読めない（symlink・上限超過・解析不能）はそれぞれ別の
///   文言の `FAILED_PRECONDITION`（5）
/// - virtiofs の有無は見ない。既定の方針は 9P へ降格して続け、警告はマウント後の観測で出すため（WIN-2）
pub fn preflight(
    probe: impl FnOnce() -> Result<Wsl2Status, WinError>,
    wslconfig: impl FnOnce() -> Result<Option<WslConfig>, WinError>,
    recorder: &dyn WinOpRecorder,
) -> Result<DistroName, u8> {
    let status =
        record_win_op(recorder, WinOpKind::Wsl2Detect, probe).map_err(|e| match e.code() {
            WinErrorCode::NotFound | WinErrorCode::FailedPrecondition | WinErrorCode::DataLoss => {
                emit(5, "FAILED_PRECONDITION", DETECT_FAILED)
            }
            WinErrorCode::Timeout => emit(7, "TIMEOUT", DETECT_TIMEOUT),
            code => fail(code),
        })?;
    let distro =
        select_distro(&status).ok_or_else(|| emit(5, "FAILED_PRECONDITION", NO_DEFAULT_WSL2))?;
    wslconfig().map_err(|_| emit(5, "FAILED_PRECONDITION", BAD_WSLCONFIG))?;
    Ok(distro)
}

/// 版の照合の期限（REPAIR-5）。最初の `--exec` はゲスト VM のコールドスタートを含むため検出より長くとる。
pub const VERSION_CHECK_TIMEOUT: Duration = Duration::from_secs(30);

const GUEST_VERSION_MISMATCH: &str = "the fandhe-container CLI in the WSL2 guest does not match this host launcher. \
Install the same version of fandhe-container in the WSL2 guest";
const GUEST_VERSION_UNKNOWN_BUILD: &str = "the build of the WSL2 guest CLI or of this host launcher is unknown, \
so they cannot be confirmed to match. Use binaries built from the same commit";
const GUEST_VERSION_TIMEOUT: &str =
    "the WSL2 guest CLI version check did not finish before the deadline";

/// ゲスト内 CLI に期待する版（WIN-1・CLI-1）。`Display` は crates/cli の `VersionInfo` と同じ 1 行の形。
///
/// `build` は build.rs が埋めた 16 進のビルド識別子で、無ければ `None`（`unknown` と出る）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestVersion {
    version: &'static str,
    build: Option<&'static str>,
}

impl GuestVersion {
    /// この起動役のビルド時の版とビルド識別子。
    pub fn host() -> Self {
        Self::new(
            env!("CARGO_PKG_VERSION"),
            option_env!("FANDHE_CONTAINER_BUILD_ID"),
        )
    }

    fn new(version: &'static str, build: Option<&'static str>) -> Self {
        let build = build.filter(|b| !b.is_empty() && b.bytes().all(|c| c.is_ascii_hexdigit()));
        Self { version, build }
    }
}

impl std::fmt::Display for GuestVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{{\"name\":\"fandhe-container\",\"version\":\"{}\",\"build\":\"{}\"}}",
            self.version,
            self.build.unwrap_or("unknown")
        )
    }
}

/// 版の照合が通らなかった理由。
enum VersionFailure {
    Mismatch,
    UnknownBuild,
    Query(WinError),
}

/// ゲスト内 CLI の版を問い合わせ、`expected` と照合する（WIN-1・CLI-1・ERR-2・REPAIR-4）。
///
/// - 一致: ゲストが終了コード 0 で `expected` と同じ 1 行（改行つき）を答えたときだけ
/// - 記録: 成否と所要時間を `recorder` へ `wsl2.version_check` として 1 件
/// - エラー: 不一致・形の崩れ・上限超過と、どちらかのビルド識別子が不明は別々の文言の `FAILED_PRECONDITION`（5）。
///   期限切れは `TIMEOUT`（7）。ホストが不明なら問い合わせない。文言は固定で、ゲストの出力もパスも載せない
pub fn check_guest_version(
    query: impl FnOnce() -> Result<GuestOutput, WinError>,
    expected: GuestVersion,
    recorder: &dyn WinOpRecorder,
) -> Result<(), u8> {
    let unknown = GuestVersion {
        build: None,
        ..expected
    };
    let result = record_win_op(recorder, WinOpKind::Wsl2VersionCheck, || {
        if expected.build.is_none() {
            return Err(VersionFailure::UnknownBuild);
        }
        let out = query().map_err(VersionFailure::Query)?;
        match (out.code, out.stdout) {
            (Some(0), s) if s == format!("{expected}\n").as_bytes() => Ok(()),
            (Some(0), s) if s == format!("{unknown}\n").as_bytes() => {
                Err(VersionFailure::UnknownBuild)
            }
            _ => Err(VersionFailure::Mismatch),
        }
    });
    result.map_err(|f| match f {
        VersionFailure::Mismatch => emit(5, "FAILED_PRECONDITION", GUEST_VERSION_MISMATCH),
        VersionFailure::UnknownBuild => emit(5, "FAILED_PRECONDITION", GUEST_VERSION_UNKNOWN_BUILD),
        VersionFailure::Query(e) => match e.code() {
            WinErrorCode::Timeout => emit(7, "TIMEOUT", GUEST_VERSION_TIMEOUT),
            WinErrorCode::ResourceExhausted => {
                emit(5, "FAILED_PRECONDITION", GUEST_VERSION_MISMATCH)
            }
            code => fail(code),
        },
    })
}

/// 起動役が使う WSL の操作。本番は [`SystemWsl`]、結合試験 `tests/relay.rs` は偽 `wsl.exe` へ向けた実装を渡す。
pub trait Wsl {
    /// 中継に使う `wsl.exe` があることを確かめる。
    fn resolve(&self) -> Result<(), WinError>;
    /// 合計期限 `timeout` の検出（distro の適否の判定を含まない）。
    fn probe(&self, timeout: Duration) -> Result<Wsl2Status, WinError>;
    /// 利用者の `.wslconfig` を読む（無ければ `Ok(None)`）。
    fn wslconfig(&self) -> Result<Option<WslConfig>, WinError>;
    /// `distro` のゲスト内 `guest` へ `args` を渡し、終了コードと stdout を期限 `timeout` で回収する。
    fn guest_query(
        &self,
        distro: &DistroName,
        guest: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<GuestOutput, WinError>;
    /// `distro` のゲスト内 `guest` へ `args` を期限 `timeout` で中継し、ゲストの終了コードを返す。
    /// `interrupt` の印が立ったら、猶予の後に回収する。
    fn relay(
        &self,
        distro: &DistroName,
        guest: &str,
        args: &[OsString],
        timeout: Duration,
        interrupt: Option<RelayInterrupt<'_>>,
    ) -> Result<Option<i32>, WinError>;
    /// 所有者ごとのホスト側ロックの保持（本番は [`OwnerLock`]。drop で外す）。
    type Lock;
    /// 所有者 `owner` のロックを期限 `timeout` まで待って取る。期限切れは `TIMEOUT`。
    fn lock_owner(&self, owner: &OwnerId, timeout: Duration) -> Result<Self::Lock, WinError>;
    /// 準備済みの共有（本番は外から組み立てられない [`PreparedLaunch`]）。
    type Prepared;
    /// 共有を準備する（WSL2 の再検出を含めて合計 `2 * timeout` 以内）。
    fn prepare(&self, req: &LaunchRequest, timeout: Duration)
    -> Result<Self::Prepared, MountError>;
    /// [`Wsl::prepare`] の共有を期限 `timeout` で解除する。
    fn release(&self, prepared: &Self::Prepared, timeout: Duration) -> Result<(), MountError>;
    /// 所有者 `owner` の共有をゲスト内の記録から検証つきで回収する（期限 `timeout`）。
    fn release_container(
        &self,
        distro: &DistroName,
        owner: &OwnerId,
        timeout: Duration,
    ) -> Result<(), MountError>;
}

/// 本物の `wsl.exe`（システムディレクトリ）と `%USERPROFILE%\.wslconfig` を使う [`Wsl`]。
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemWsl;

impl Wsl for SystemWsl {
    fn resolve(&self) -> Result<(), WinError> {
        wsl2::wsl_exe_path().map(drop)
    }

    fn probe(&self, timeout: Duration) -> Result<Wsl2Status, WinError> {
        wsl2::probe(timeout)
    }

    fn wslconfig(&self) -> Result<Option<WslConfig>, WinError> {
        wslconfig::load_with_recorder(&wslconfig::default_path()?, &StderrJsonRecorder)
    }

    fn guest_query(
        &self,
        distro: &DistroName,
        guest: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<GuestOutput, WinError> {
        wsl2::query_guest(distro, guest, args, timeout)
    }

    fn relay(
        &self,
        distro: &DistroName,
        guest: &str,
        args: &[OsString],
        timeout: Duration,
        interrupt: Option<RelayInterrupt<'_>>,
    ) -> Result<Option<i32>, WinError> {
        wsl2::exec_in_guest_with_recorder(
            distro,
            guest,
            args,
            timeout,
            interrupt,
            &StderrJsonRecorder,
        )
    }

    type Lock = OwnerLock;

    fn lock_owner(&self, owner: &OwnerId, timeout: Duration) -> Result<OwnerLock, WinError> {
        wsl2::lock_owner_with_recorder(owner, timeout, &StderrJsonRecorder)
    }

    type Prepared = PreparedLaunch;

    fn prepare(
        &self,
        req: &LaunchRequest,
        timeout: Duration,
    ) -> Result<PreparedLaunch, MountError> {
        wsl2::prepare_virtiofs_launch_with_recorder(req, timeout, &StderrJsonRecorder)
    }

    fn release(&self, prepared: &PreparedLaunch, timeout: Duration) -> Result<(), MountError> {
        wsl2::release_virtiofs_launch_with_recorder(prepared, timeout, &StderrJsonRecorder)
    }

    fn release_container(
        &self,
        distro: &DistroName,
        owner: &OwnerId,
        timeout: Duration,
    ) -> Result<(), MountError> {
        wsl2::release_container_mounts_with_recorder(distro, owner, timeout, &StderrJsonRecorder)
            .map(|_| ())
    }
}

/// 共有の準備・解除・回収それぞれの期限（REPAIR-5）。準備は再検出を含めて最大 2 倍。
pub const SHARE_TIMEOUT: Duration = Duration::from_secs(30);

/// ゲスト内 CLI の `NOT_FOUND` の終了コード（ERR-2）。`delete` ではイメージストアの欠落でも返りうる。
const GUEST_NOT_FOUND: i32 = 3;

/// ゲスト内 CLI が確定して返す ERR-2 の終了コードの範囲（シグナル・`wsl.exe` の異常終了と分ける）。
const GUEST_ERR2: std::ops::RangeInclusive<i32> = 1..=10;

/// 起動役の本体（main は [`SystemWsl`] を渡すだけ。WIN-1・WIN-2・ERR-2・REPAIR-5）。
///
/// 引数の検証（[`map_path_args`]）・`wsl.exe` の確認・前処理（[`preflight`]）・版の照合（[`check_guest_version`]）の後に、
/// Ctrl+C の受け口（[`install_interrupt_relay`]）を登録して [`GUEST_CLI`] へ中継し、終了コードを返す。
/// 断りの順番は docs/design/windows-execution-layout.md 7 節。失敗は固定の英文の 1 行 JSON を stderr へ出す。
/// - 共有つきの `create` と `delete`: 版の照合の後に実効の状態ルートを問い合わせ、その答えを所有者キーに使う。
///   問い合わせが失敗したら共有に触れずに断る（#5283）
/// - 同じ所有者の「準備 → create」「delete → 回収」は、所有者キーが決まった直後に取るホスト側ロック
///   （[`OWNER_LOCK_TIMEOUT`]）で直列にする。期限内に取れなければ共有に触れずに断る
/// - 共有つきの `create`: 準備してから置き換えた引数を中継し、ゲストが ERR-2 のコード（1〜10）で終わり、
///   Ctrl+C も受けておらず、同じ状態ルートの `state` が `NOT_FOUND` のときだけその場で解除する。
///   ほか（中継の失敗・シグナル・割り込み・コンテナが残る・問い合わせが不確か）は残し `delete` で回収する
/// - `delete`: ゲストが 0 で終わったか、`NOT_FOUND` で終わり同じ状態ルートの `state` も `NOT_FOUND` のときだけ回収する
/// - 解除・回収の失敗はその構造化エラーの終了コードと固定の英文で返す
pub fn run(args: &[OsString], wsl: &impl Wsl) -> u8 {
    if let Err(e) = wsl2::validate_relay_args(args) {
        return fail(e.code());
    }
    // パスを取る引数は wsl.exe を起動する前に検証する（設計 5 節）。
    let mapping = match map_path_args(args) {
        Ok(m) => m,
        Err(e) => return fail_invalid(e.message()),
    };
    if let Err(e) = wsl.resolve() {
        return fail(e.code());
    }
    let distro = match preflight(
        || wsl.probe(PREFLIGHT_TIMEOUT),
        || wsl.wslconfig(),
        &StderrJsonRecorder,
    ) {
        Ok(d) => d,
        Err(exit) => return exit,
    };
    if let Err(exit) = check_guest_version(
        || wsl.guest_query(&distro, GUEST_CLI, &["--version"], VERSION_CHECK_TIMEOUT),
        GuestVersion::host(),
        &StderrJsonRecorder,
    ) {
        return exit;
    }
    // 所有者の鍵はゲストの実効の状態ルートで決める（`--root` の省略と明示を同じ鍵にする）。
    // 問い合わせが通らなければ共有に触らず、中継もしない。
    let state_root = if mapping.owner.is_some() || delete_target(args, None).is_some() {
        match query_state_root(wsl, &distro, args) {
            Ok(r) => Some(r),
            Err(exit) => return exit,
        }
    } else {
        None
    };
    let mapping = match map_path_args_in(args, state_root.as_deref()) {
        Ok(m) => m,
        Err(e) => return fail_invalid(e.message()),
    };
    // 中継・解除・回収が終わるまで持つ（return で drop して外す）。
    let lock_key = mapping
        .owner
        .clone()
        .or_else(|| delete_target(args, state_root.as_deref()).map(|t| t.owner));
    let _lock = match lock_key.map(|o| wsl.lock_owner(&o, OWNER_LOCK_TIMEOUT)) {
        Some(Err(e)) => return fail_lock(&e),
        held => held,
    };
    // 準備の途中の Ctrl+C で起動役が止まらないよう、受け口は準備より前に登録する。
    let interrupt = match install_interrupt_relay() {
        Ok(i) => i,
        Err(code) => return fail(code),
    };
    let deadline = relay_deadline(args);
    let Some(owner) = mapping.owner else {
        let result = wsl.relay(&distro, GUEST_CLI, args, deadline, Some(interrupt));
        if let (Some(t), Ok(Some(code))) = (delete_target(args, state_root.as_deref()), &result)
            && (*code == 0
                || *code == GUEST_NOT_FOUND && container_absent(wsl, &distro, &t.state_args))
            && let Err(e) = wsl.release_container(&distro, &t.owner, SHARE_TIMEOUT)
        {
            return fail_share(&e, SHARE_RECLAIM_FAILED);
        }
        return finish(result);
    };
    let req = match LaunchRequest::new(distro.clone(), mapping.mounts) {
        Ok(r) => r.with_owner(owner),
        Err(e) => return fail(e.code()),
    };
    let prepared = match wsl.prepare(&req, SHARE_TIMEOUT) {
        Ok(p) => p,
        Err(e) => return fail_share(&e, SHARE_PREPARE_FAILED),
    };
    let result = wsl.relay(&distro, GUEST_CLI, &mapping.args, deadline, Some(interrupt));
    // ゲストの create は状態を書いた後でも失敗を返しうるので、コンテナが無いと確かめてから外す。
    if matches!(result, Ok(Some(c)) if GUEST_ERR2.contains(&c))
        && !INTERRUPTED.load(std::sync::atomic::Ordering::SeqCst)
        && scan_path_args(args)
            .ok()
            .and_then(|s| state_query(args, &s))
            .is_some_and(|(_, q)| container_absent(wsl, &distro, &q))
        && let Err(e) = wsl.release(&prepared, SHARE_TIMEOUT)
    {
        return fail_share(&e, SHARE_RELEASE_FAILED);
    }
    finish(result)
}

/// 同じ状態ルートの `state`（`state_args`）が `NOT_FOUND` を返した（コンテナが無いと確かめた）か。
/// 問い合わせの失敗・期限切れ・ほかの答えは偽。
fn container_absent(wsl: &impl Wsl, distro: &DistroName, state_args: &[&str]) -> bool {
    matches!(
        wsl.guest_query(distro, GUEST_CLI, state_args, SHARE_TIMEOUT),
        Ok(GuestOutput {
            code: Some(GUEST_NOT_FOUND),
            ..
        })
    )
}

/// ゲスト内 CLI に `[--root <R>] system state-root` を問い、実効の状態ルートを返す（WIN-1・OCI-5・CLI-1）。
///
/// - 戻り値: 終了コード 0 で、`/` で始まり制御文字を含まないパスと改行 1 つだけの答え
/// - エラー: 期限切れは `TIMEOUT`（7）、ほか（ゲストの失敗・形の崩れ・上限超過）は `FAILED_PRECONDITION`（5）。
///   文言は固定で、ゲストの出力は載せない
fn query_state_root(wsl: &impl Wsl, distro: &DistroName, args: &[OsString]) -> Result<String, u8> {
    let mut q = scan_path_args(args)
        .ok()
        .and_then(|s| s.root)
        .map_or_else(Vec::new, |r| vec!["--root", r]);
    q.extend(["system", "state-root"]);
    let out = wsl
        .guest_query(distro, GUEST_CLI, &q, STATE_ROOT_TIMEOUT)
        .map_err(|e| match e.code() {
            WinErrorCode::Timeout => emit(7, "TIMEOUT", STATE_ROOT_TIMED_OUT),
            _ => emit(5, "FAILED_PRECONDITION", STATE_ROOT_UNKNOWN),
        })?;
    let root = (out.code == Some(0))
        .then_some(out.stdout)
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| s.strip_suffix('\n').map(str::to_owned))
        .filter(|r| r.starts_with('/') && !r.chars().any(char::is_control));
    root.ok_or_else(|| emit(5, "FAILED_PRECONDITION", STATE_ROOT_UNKNOWN))
}

/// 状態ルートの問い合わせの期限（REPAIR-5）。版の照合の直後で VM は起動済み。
const STATE_ROOT_TIMEOUT: Duration = Duration::from_secs(30);
const STATE_ROOT_UNKNOWN: &str = "the state root of the WSL2 guest CLI could not be determined";
const STATE_ROOT_TIMED_OUT: &str =
    "the WSL2 guest CLI state root query did not finish before the deadline";

const SHARE_PREPARE_FAILED: &str = "the WSL2 shared mount could not be prepared";
const SHARE_RELEASE_FAILED: &str =
    "the WSL2 shared mount could not be released. Delete the container to reclaim it";
const SHARE_LOCK_FAILED: &str = "the host lock of the WSL2 shared mounts could not be taken";
const SHARE_RECLAIM_FAILED: &str = "the WSL2 shared mounts of the container could not be reclaimed";

/// 共有の失敗を ERR-2 の終了コードと固定の英文で出す（`MountError` の文言は `wsl.exe` の出力を含みうるので載せない）。
fn fail_share(e: &MountError, message: &'static str) -> u8 {
    let (exit, name, _) = failure(e.code());
    emit(exit, name, message)
}

/// ロックの失敗を ERR-2 の終了コードと固定の英文で出す（期限切れは [`MSG_OWNER_LOCK_BUSY`]）。
fn fail_lock(e: &WinError) -> u8 {
    let (exit, name, _) = failure(e.code());
    let message = if e.code() == WinErrorCode::Timeout {
        MSG_OWNER_LOCK_BUSY
    } else {
        SHARE_LOCK_FAILED
    };
    emit(exit, name, message)
}

fn emit(exit: u8, code: &str, message: &str) -> u8 {
    stderr_line(&failure_line(code, message));
    exit
}

/// 操作サンプルの JSON 1 行を組み立てる（列挙名・固定文言・数値のみ）。
pub fn op_line(sample: &WinOpSample) -> String {
    let outcome = match sample.outcome() {
        WinOpOutcome::Success => "success",
        WinOpOutcome::Failure => "failure",
        _ => "unknown",
    };
    format!(
        "{{\"event\":\"win.op\",\"kind\":\"{}\",\"outcome\":\"{outcome}\",\"latency_us\":{}}}",
        sample.kind().as_str(),
        sample.latency().as_micros()
    )
}

/// 警告の JSON 1 行を組み立てる（`level: warn`。固定文言のみ）。
pub fn warning_line(w: &WinWarning) -> String {
    format!(
        "{{\"level\":\"warn\",\"event\":\"win.warning\",\"code\":\"{}\",\"message\":\"{}\"}}",
        w.code().as_str(),
        w.message()
    )
}

/// stderr へ 1 行書く。書き込みの失敗は無視し、panic しない。
///
/// 記録先がマウント準備・解除の途中で panic すると、準備済みマウントの所有情報を失うため（WIN-2）。
pub fn stderr_line(line: &str) {
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}

/// platform-windows の計測・警告を stderr へ 1 行 JSON で出す記録先。有界時間・非 panic の契約を満たす。
#[derive(Debug, Default, Clone, Copy)]
pub struct StderrJsonRecorder;

impl WinOpRecorder for StderrJsonRecorder {
    fn record_win_op(&self, sample: &WinOpSample) {
        stderr_line(&op_line(sample));
    }

    fn record_win_warning(&self, warning: &WinWarning) {
        stderr_line(&warning_line(warning));
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use std::sync::Mutex;

    use fandhe_container_platform_windows::instrument::WinWarningCode;
    use fandhe_container_platform_windows::wsl2::test_support;

    use super::*;

    fn args(a: &[&str]) -> Vec<OsString> {
        a.iter().map(OsString::from).collect()
    }

    #[test]
    fn win1_repair5_4674_relay_deadline_table() {
        let m = Duration::from_secs;
        let day = m(24 * 60 * 60);
        assert_eq!(relay_deadline(&args(&["exec", "c", "sh"])), day);
        assert_eq!(relay_deadline(&args(&["logs", "c"])), day);
        assert_eq!(relay_deadline(&args(&["--root", "exec", "up"])), day);
        assert_eq!(relay_deadline(&args(&["down", "--file", "s.toml"])), day);
        assert_eq!(relay_deadline(&args(&["create", "c"])), m(900));
        assert_eq!(
            relay_deadline(&args(&["--plugin-path-search", "image", "ls"])),
            m(900)
        );
        assert_eq!(
            relay_deadline(&args(&["--root", "/r", "kill", "c"])),
            m(120)
        );
        // `--timeout` の無い stop は、create に記録した猶予が CLI の上限（86280 秒）でも 2 分が残る。
        assert_eq!(relay_deadline(&args(&["stop", "c"])), m(86_400));
        assert_eq!(
            relay_deadline(&args(&["stop", "--signal", "INT", "c"])),
            m(86_400)
        );
        // plugin-windows は stack に依存しないため定数の複製を持つ。字面で一致を確かめる。
        assert!(
            include_str!("../../stack/src/schema.rs")
                .contains("const STOP_MAX_TIMEOUT_SECS: u64 = 24 * 60 * 60 - 120;")
        );
        // stop は猶予 + 2 分（値なし・0・長い猶予・CLI の上限の 86280 秒でも 2 分が残る・ゲストが断る 86400・読めない値）。
        assert_eq!(relay_deadline(&args(&["stop", "c", "--timeout"])), m(120));
        let stop = |t: &str| relay_deadline(&args(&["--root", "/r", "stop", "--timeout", t, "c"]));
        assert_eq!(stop("0"), m(120));
        assert_eq!(stop("3600"), m(3720));
        assert_eq!(stop("86280"), m(86_400));
        assert_eq!(stop("86400"), m(86_400));
        assert_eq!(stop("-1"), m(120));
        assert_eq!(
            relay_deadline(&args(&["stop", "c", "--timeout", "600"])),
            m(720)
        );
        assert_eq!(relay_deadline(&args(&["list"])), m(60));
        assert_eq!(relay_deadline(&args(&["unknown"])), m(60));
        assert_eq!(relay_deadline(&args(&[])), m(60));
    }

    /// WIN-1・SEC-1・OCI-5: `--root` はゲストの絶対パスだけ、表の `create --bundle` は HostDir の規則だけ受ける。
    #[test]
    fn win1_sec1_4677_check_path_args() {
        let ok = |a: &[&str]| check_path_args(&args(a));
        assert_eq!(
            PathArgError::RootNotGuestPath.message(),
            "--root must be an absolute guest path starting with /"
        );
        assert_eq!(
            PathArgError::HostPathUnmappable.message(),
            "a host path argument cannot be mapped to the WSL2 guest"
        );
        assert_eq!(ok(&["--root", "/var/lib/f", "list"]), Ok(vec![]));
        assert_eq!(
            ok(&["--root", "C:\\state", "list"]),
            Err(PathArgError::RootNotGuestPath)
        );
        assert_eq!(
            ok(&["--root", "c:/state", "list"]),
            Err(PathArgError::RootNotGuestPath)
        );
        assert_eq!(
            ok(&["--root", "state", "list"]),
            Err(PathArgError::RootNotGuestPath)
        );
        assert_eq!(ok(&["--root"]), Err(PathArgError::RootNotGuestPath));
        assert_eq!(ok(&["create", "--bundle", "C:\\b", "c1"]), Ok(vec![2]));
        assert_eq!(
            ok(&[
                "--root", "/r", "create", "--env", "A=1", "--bundle", "D:\\x\\y", "c1"
            ]),
            Ok(vec![6])
        );
        for bad in [
            "C:\\",
            "\\\\srv\\s\\b",
            "C:\\a\\..\\b",
            "C:\\NUL.txt",
            "/guest/b",
        ] {
            assert_eq!(
                ok(&["create", "--bundle", bad, "c1"]),
                Err(PathArgError::HostPathUnmappable),
                "{bad}"
            );
        }
        let long = format!("C:\\{}", "a".repeat(258));
        assert_eq!(
            ok(&["create", "--bundle", &long, "c1"]),
            Err(PathArgError::HostPathUnmappable)
        );
        assert_eq!(
            ok(&["create", "--bundle"]),
            Err(PathArgError::HostPathUnmappable)
        );
        // 表の外・他のオプションの値・`--` の後は手を加えない。
        assert_eq!(ok(&["exec", "c1", "--bundle", "x"]), Ok(vec![]));
        assert_eq!(
            ok(&["create", "--label", "--bundle", "--bundle", "C:\\b", "c"]),
            Ok(vec![4])
        );
        assert_eq!(
            ok(&["create", "--bundle", "C:\\b", "--", "--bundle", "x"]),
            Ok(vec![2])
        );
        assert_eq!(
            ok(&["create", "--env-file", "C:\\", "--bundle", "C:\\b", "c"]),
            Ok(vec![4])
        );
    }

    /// WIN-1・SEC-1: cli が使い方エラーにする `--root` の形は検査せず、手を加えずに渡す（ゲストの cli が拒否する）。
    #[test]
    fn win1_sec1_5254_unaccepted_root_forms_pass_through() {
        for a in [
            &["--root=/r", "list"][..],
            &["--root=C:\\state", "list"],
            &["list", "--root", "C:\\state"],
            &["list", "--root=C:\\state"],
            &["exec", "c1", "/bin/x", "--root", "C:\\state"],
        ] {
            assert_eq!(check_path_args(&args(a)), Ok(vec![]), "{a:?}");
            assert_eq!(map_path_args(&args(a)).unwrap().args, args(a), "{a:?}");
        }
    }

    /// WIN-1・SEC-1: 途中に非 UTF-8 の引数があっても、後ろの `--bundle` まで検査する。ID の位置にあれば ID として断る。
    #[test]
    fn win1_sec1_5254_scan_continues_after_non_utf8() {
        let with = |a: &[&str]| {
            let mut v = args(a);
            v.insert(1, non_utf8());
            v
        };
        assert_eq!(
            check_path_args(&with(&["create", "--bundle", "/guest/b", "c1"])),
            Err(PathArgError::HostPathUnmappable)
        );
        let good = with(&["create", "--bundle", "C:\\b", "c1"]);
        assert_eq!(check_path_args(&good), Ok(vec![3]));
        assert_eq!(
            map_path_args(&good),
            Err(PathArgError::ContainerIdUnmappable)
        );
        // 値の位置の非 UTF-8 は読み飛ばすだけで、ID と取り違えない。
        let mut value = args(&["create", "--env-file", "x", "--bundle", "C:\\b", "c1"]);
        value[2] = non_utf8();
        assert_eq!(check_path_args(&value), Ok(vec![4]));
        assert_eq!(map_path_args(&value).unwrap().mounts.len(), 1);
    }

    fn non_utf8() -> OsString {
        #[cfg(unix)]
        return std::os::unix::ffi::OsStringExt::from_vec(vec![b'a', 0xff]);
        #[cfg(windows)]
        return std::os::windows::ffi::OsStringExt::from_wide(&[0x61, 0xD800]);
    }

    /// cli の `name` の本体から、値を取るオプションの文字列を拾う。
    ///
    /// 字下げなしの `}` までを本体とし、`else if` で分けた枝のうち `it.next().ok_or` を含むものを「値を取る」とみなす
    /// （`every` なら全部の枝）。書き方が変わって拾えなくなれば表と合わず、試験が落ちる。
    /// 限界: 新しいオプションだけを別の関数や `if` の連なりの外で読む形で足すと拾えない。
    fn cli_value_options(name: &str, every: bool) -> Vec<String> {
        let src = include_str!("../../cli/src/commands/args.rs");
        let (_, body) = src.split_once(&format!("fn {name}(")).expect(name);
        let (body, _) = body.split_once("\n}\n").expect(name);
        let body: String = body
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .flat_map(str::split_whitespace)
            .collect();
        let mut found: Vec<String> = body
            .split("elseif")
            .filter(|arm| every || arm.contains("it.next().ok_or"))
            .flat_map(|arm| arm.split('"').skip(1).step_by(2))
            // `--isolation=` は値を続けて書く形で、次の引数を取らない。
            .filter(|s| s.starts_with('-') && !s.ends_with('='))
            .map(str::to_owned)
            .collect();
        found.sort();
        found.dedup();
        found
    }

    /// CLI-1・WIN-1・REPAIR-12: 値を取るオプションの表が cli の解析と一致する（cli に増えたら落ちる）。
    ///
    /// plugin-windows は cli に依存しないため、cli のソースの字面と突き合わせる。
    #[test]
    fn cli1_5254_value_option_tables_match_cli() {
        let sorted = |t: &[&str]| {
            let mut v: Vec<String> = t.iter().map(|&s| s.to_owned()).collect();
            v.sort();
            v
        };
        let mut create = cli_value_options("parse_create", false);
        create.extend(cli_value_options("repeatable_option", true));
        create.sort();
        assert_eq!(create, sorted(&CREATE_WITH_VALUE));
        assert_eq!(
            cli_value_options("parse_global", false),
            sorted(&GLOBAL_WITH_VALUE)
        );
        assert_eq!(
            cli_value_options("parse_delete", false),
            sorted(&["--image-root"])
        );
    }

    #[test]
    fn win1_sec1_4677_map_path_args() {
        let map = |a: &[&str]| map_path_args(&args(a));
        assert_eq!(
            PathArgError::ContainerIdUnmappable.message(),
            "the container id cannot be used to name a WSL2 shared mount"
        );
        let m = map(&["--root", "/r", "create", "--bundle", "C:\\b", "c1"]).unwrap();
        assert_eq!(
            m.args,
            args(&[
                "--root",
                "/r",
                "create",
                "--bundle",
                "/mnt/fandhe/b-fa8d1540bde9c130824686975a2543dc",
                "c1"
            ])
        );
        assert_eq!(m.mounts.len(), 1);
        assert_eq!(
            m.mounts[0].name.as_str(),
            "b-fa8d1540bde9c130824686975a2543dc"
        );
        // `--isolation` の値を ID と取り違えない（CLI-1・WIN-1・#2283）。
        let iso = map(&[
            "--root",
            "/r",
            "create",
            "--isolation",
            "vm",
            "--bundle",
            "C:\\b",
            "c1",
        ])
        .unwrap();
        assert_eq!(iso.mounts, m.mounts);
        // ID が `--` の後・値を取らないオプションの後でも同じ名前になる。
        let tail = map(&[
            "--root",
            "/r",
            "create",
            "--read-only",
            "--bundle",
            "C:\\b",
            "--",
            "c1",
        ])
        .unwrap();
        assert_eq!(tail.mounts, m.mounts);
        // 状態ルートが違えば同じ ID でも別の所有者・共有名になる。
        let name = |a: &[&str]| map(a).unwrap().mounts[0].name.as_str().to_owned();
        assert_eq!(
            name(&["create", "--bundle", "C:\\b", "c1"]),
            "b-685f923c261c4087df9c721f2005d6e3"
        );
        assert_eq!(
            name(&["--root", "/r2", "create", "--bundle", "C:\\b", "c1"]),
            "b-0691a40007ddd352547dded472b0a21f"
        );
        // 表の引数が無ければ何も変えない。ID の形も見ない。
        let plain = args(&["create", "..", "--env", "A=1"]);
        assert_eq!(
            map(&["create", "..", "--env", "A=1"]).unwrap(),
            PathMapping {
                args: plain,
                mounts: vec![],
                owner: None
            }
        );
        assert_eq!(
            m.owner.as_ref().map(OwnerId::as_str),
            Some("8f0364dc79bcf2b7eb988f0800f40592c4f5b3cbc3a9b75261b745211c7cd595")
        );
        for bad in [
            &["create", "--bundle", "C:\\b"][..],
            &["create", "--bundle", "C:\\b", ".."],
            &["create", "--bundle", "C:\\b", "a/b"],
            &["create", "--bundle", "C:\\b", "--"],
        ] {
            assert_eq!(
                map(bad),
                Err(PathArgError::ContainerIdUnmappable),
                "{bad:?}"
            );
        }
        assert_eq!(
            map(&["create", "--bundle", "C:\\b", "--bundle", "C:\\c", "c1"]),
            Err(PathArgError::HostPathUnmappable)
        );
        assert_eq!(
            map(&["create", "--bundle", "/x", "c1"]),
            Err(PathArgError::HostPathUnmappable)
        );
    }

    /// WIN-1: `delete` の ID と `--root` から `create` と同じ所有者の鍵を作り、同じ状態ルートの `state` を問う
    /// （`--image-root` の値・他のサブコマンドは取らない）。
    #[test]
    fn win1_4679_delete_target() {
        let target = |a: &[&str]| {
            delete_target(&args(a), None).map(|t| {
                let state: Vec<String> = t.state_args.iter().map(|&s| s.to_owned()).collect();
                (t.owner.as_str().to_owned(), state)
            })
        };
        let state = |a: &[&str]| a.iter().map(|&s| s.to_owned()).collect::<Vec<_>>();
        assert_eq!(
            target(&["delete", "c1"]),
            Some((
                "2f125dbbf456d3eb13b398d879103738689f6b238cf617b534ba849b36140b92".into(),
                state(&["state", "--", "c1"])
            ))
        );
        assert_eq!(
            target(&[
                "--root",
                "/r",
                "delete",
                "--force",
                "--image-root",
                "/i",
                "c1"
            ]),
            Some((
                "8f0364dc79bcf2b7eb988f0800f40592c4f5b3cbc3a9b75261b745211c7cd595".into(),
                state(&["--root", "/r", "state", "--", "c1"])
            ))
        );
        assert_eq!(target(&["start", "c1"]), None);
        assert_eq!(target(&["delete"]), None);
        assert_eq!(target(&["delete", ".."]), None);
    }

    #[test]
    fn err2_4674_failure_codes() {
        let table = [
            (WinErrorCode::InvalidArgument, 2),
            (WinErrorCode::NotFound, 5),
            (WinErrorCode::FailedPrecondition, 5),
            (WinErrorCode::PermissionDenied, 6),
            (WinErrorCode::Timeout, 7),
            (WinErrorCode::Unimplemented, 8),
            (WinErrorCode::ResourceExhausted, 10),
            (WinErrorCode::DataLoss, 1),
            (WinErrorCode::Internal, 1),
        ];
        for (code, exit) in table {
            assert_eq!(failure(code).0, exit, "{code:?}");
        }
        assert_eq!(finish(Ok(Some(0))), 0);
        assert_eq!(finish(Ok(Some(255))), 255);
        assert_eq!(finish(Ok(Some(256))), 9);
        assert_eq!(finish(Ok(Some(-1))), 9);
        assert_eq!(finish(Ok(None)), 9);
    }

    /// WIN-1・#4680: Ctrl+C・Ctrl+Break だけを処理済みにして印を立てる。閉じる等は既定の処理へ回す。
    #[cfg(windows)]
    #[test]
    fn win1_4680_console_ctrl_raises_interrupt_only_for_ctrl_c_and_break() {
        use std::sync::atomic::Ordering;
        use windows_sys::Win32::System::Console::{
            CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT,
            CTRL_SHUTDOWN_EVENT,
        };

        let _g = INTERRUPT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for other in [CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT] {
            assert_eq!(sys::console_ctrl(other), 0, "{other}");
        }
        assert!(!INTERRUPTED.load(Ordering::SeqCst));
        for ev in [CTRL_C_EVENT, CTRL_BREAK_EVENT] {
            INTERRUPTED.store(false, Ordering::SeqCst);
            assert_eq!(sys::console_ctrl(ev), 1, "{ev}");
            assert!(INTERRUPTED.load(Ordering::SeqCst), "{ev}");
        }
        INTERRUPTED.store(false, Ordering::SeqCst);
        assert!(install_interrupt_relay().is_ok());
    }

    const LIST: &str = "  NAME      STATE      VERSION\r\n  Legacy    Running    1\r\n  Debian    Running    2\r\n* Ubuntu    Stopped    2\r\n";

    fn status(list: &str) -> Wsl2Status {
        test_support::status_from_list(list).unwrap()
    }

    #[derive(Default)]
    struct Samples(Mutex<Vec<(WinOpKind, WinOpOutcome)>>);

    impl WinOpRecorder for Samples {
        fn record_win_op(&self, s: &WinOpSample) {
            self.0.lock().unwrap().push((s.kind(), s.outcome()));
        }

        fn record_win_warning(&self, _: &WinWarning) {}
    }

    /// WIN-1: 既定の distro だけを選ぶ。既定が WSL1・起動できない状態・既定なしは選ばない。
    #[test]
    fn win1_4676_select_distro_takes_only_usable_default() {
        let name = select_distro(&status(LIST)).map(|d| d.as_str().to_owned());
        assert_eq!(name.as_deref(), Some("Ubuntu"));
        let head = "  NAME      STATE      VERSION\r\n";
        for rows in [
            "* Legacy    Running    1\r\n  Ubuntu    Running    2\r\n",
            "* Ubuntu    Installing    2\r\n",
            "  Ubuntu    Running    2\r\n",
            "",
        ] {
            assert_eq!(
                select_distro(&status(&format!("{head}{rows}"))),
                None,
                "{rows}"
            );
        }
    }

    /// WIN-1・CLI-1・ERR-2・REPAIR-4（#4683）: 一致だけ通し、どちらかのビルド識別子が不明なら同じ版でも断る。
    /// 毎回 `wsl2.version_check` を 1 件記録する。
    #[test]
    fn win1_cli1_4683_guest_version_line_and_check() {
        assert!(GuestVersion::host().build.is_some_and(|b| b.len() >= 7));
        let known = GuestVersion::new("0.0.0", Some("ab12"));
        let unknown = GuestVersion::new("0.0.0", Some("zz"));
        let text = |v: GuestVersion| format!("{v}\n");
        assert_eq!(
            text(unknown),
            "{\"name\":\"fandhe-container\",\"version\":\"0.0.0\",\"build\":\"unknown\"}\n"
        );
        let out = |code, stdout: &str| {
            Ok(GuestOutput {
                code,
                stdout: stdout.as_bytes().to_vec(),
            })
        };
        let check = |r: Result<GuestOutput, WinError>, expected| {
            let rec = Samples::default();
            let v = check_guest_version(|| r, expected, &rec);
            let outcome = [WinOpOutcome::Failure, WinOpOutcome::Success][usize::from(v.is_ok())];
            assert_eq!(
                rec.0.into_inner().unwrap(),
                [(WinOpKind::Wsl2VersionCheck, outcome)]
            );
            v
        };
        assert_eq!(check(out(Some(0), &text(known)), known), Ok(()));
        let err = |c| Err(WinError::new(c, "x"));
        let other = text(GuestVersion::new("0.0.1", Some("ab12")));
        let cases: [(Result<GuestOutput, WinError>, GuestVersion, u8); 11] = [
            // 版・ビルドの違い・形の崩れ・0 以外の終了・終了コードなし・上限超過は 5。
            (out(Some(0), &other), known, 5),
            (out(Some(0), &text(known).replace("ab12", "cd")), known, 5),
            (out(Some(0), text(known).trim_end()), known, 5),
            (out(Some(0), &format!("{}x\n", text(known))), known, 5),
            (out(Some(2), &text(known)), known, 5),
            (out(None, &text(known)), known, 5),
            (err(WinErrorCode::ResourceExhausted), known, 5),
            // ビルド識別子が不明なら、同じ表記でも断る（手元ビルドどうしの取り違えを防ぐ）。
            (out(Some(0), &text(unknown)), unknown, 5),
            (out(Some(0), &text(unknown)), known, 5),
            (err(WinErrorCode::Timeout), known, 7),
            (err(WinErrorCode::PermissionDenied), known, 6),
        ];
        for (i, (r, expected, exit)) in cases.into_iter().enumerate() {
            assert_eq!(check(r, expected), Err(exit), "case {i}");
        }
    }

    /// WIN-1・REPAIR-4・ERR-2: 検出の失敗は 5 / 7 で、`.wslconfig` を読まない。検出を 1 件記録する。
    #[test]
    fn win1_repair4_4676_preflight_exit_codes_and_detect_sample() {
        let err = |c| WinError::new(c, "x");
        let cases: [(Result<Wsl2Status, WinError>, u8); 6] = [
            (Err(err(WinErrorCode::NotFound)), 5),
            (Err(err(WinErrorCode::FailedPrecondition)), 5),
            // 出力を解けない（版の差など）も検出の失敗。
            (Err(err(WinErrorCode::DataLoss)), 5),
            (Err(err(WinErrorCode::Timeout)), 7),
            (Err(err(WinErrorCode::PermissionDenied)), 6),
            (Err(err(WinErrorCode::Internal)), 1),
        ];
        for (probe, exit) in cases {
            let rec = Samples::default();
            let read = std::cell::Cell::new(false);
            let r = preflight(
                || probe,
                || {
                    read.set(true);
                    Ok(None)
                },
                &rec,
            );
            assert_eq!(r, Err(exit));
            assert!(!read.get());
            assert_eq!(
                *rec.0.lock().unwrap(),
                [(WinOpKind::Wsl2Detect, WinOpOutcome::Failure)]
            );
        }
        // 検出は成功・既定が使えない: 5 で、`.wslconfig` を読まない。
        let rec = Samples::default();
        let unusable = "  NAME      STATE      VERSION\r\n* Ubuntu    Installing    2\r\n";
        let r = preflight(|| Ok(status(unusable)), || panic!("read"), &rec);
        assert_eq!(r, Err(5));
        assert_eq!(
            *rec.0.lock().unwrap(),
            [(WinOpKind::Wsl2Detect, WinOpOutcome::Success)]
        );
        // `.wslconfig` が読めなければ 5、読めれば既定の distro。
        let bad = || Err(err(WinErrorCode::DataLoss));
        assert_eq!(preflight(|| Ok(status(LIST)), bad, &rec), Err(5));
        let r = preflight(|| Ok(status(LIST)), || Ok(None), &rec);
        assert_eq!(r.map(|d| d.as_str().to_owned()), Ok("Ubuntu".to_owned()));
    }

    /// [`INTERRUPTED`] を触る試験を直列にする。
    static INTERRUPT_LOCK: Mutex<()> = Mutex::new(());

    /// 共有の準備・解除・回収の呼び出しを記録する偽の WSL2（中継の結果は `relay`、`state` の答え（終了コードか失敗）は
    /// `state`、`system state-root` の答えは `root`、中継中の Ctrl+C は `interrupt` で決める）。
    /// 偽 Wsl が `system state-root` に返す答え（終了コードと stdout）か、問い合わせの失敗。
    type RootAnswer = Result<(Option<i32>, &'static [u8]), WinErrorCode>;

    struct ShareWsl {
        relay: Result<Option<i32>, WinErrorCode>,
        state: Result<Option<i32>, WinErrorCode>,
        root: RootAnswer,
        interrupt: bool,
        prepare: Option<WinErrorCode>,
        release: Option<WinErrorCode>,
        /// 保持中のロックの所有者キー（[`HeldLock`] の drop で外れる）。
        held: std::sync::Arc<Mutex<Vec<String>>>,
        calls: Mutex<Vec<String>>,
    }

    /// 偽 Wsl のロックの保持。drop で `held` から外す。
    struct HeldLock(std::sync::Arc<Mutex<Vec<String>>>, String);

    impl Drop for HeldLock {
        fn drop(&mut self) {
            self.0.lock().unwrap().retain(|k| *k != self.1);
        }
    }

    impl ShareWsl {
        fn new(relay: Result<Option<i32>, WinErrorCode>) -> Self {
            Self {
                relay,
                state: Ok(Some(3)),
                root: Ok((Some(0), b"/s\n")),
                interrupt: false,
                prepare: None,
                release: None,
                held: std::sync::Arc::default(),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn log(&self, line: String) {
            self.calls.lock().unwrap().push(line);
        }

        fn run(&self, a: &[&str]) -> (u8, Vec<String>) {
            let _g = INTERRUPT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let exit = run(&args(a), self);
            INTERRUPTED.store(false, std::sync::atomic::Ordering::SeqCst);
            (exit, std::mem::take(&mut *self.calls.lock().unwrap()))
        }
    }

    fn mount_err(code: Option<WinErrorCode>) -> Result<(), MountError> {
        code.map_or(Ok(()), |c| Err(WinError::new(c, "share failed").into()))
    }

    impl Wsl for ShareWsl {
        fn resolve(&self) -> Result<(), WinError> {
            Ok(())
        }

        fn probe(&self, _: Duration) -> Result<Wsl2Status, WinError> {
            Ok(status(LIST))
        }

        fn wslconfig(&self) -> Result<Option<WslConfig>, WinError> {
            Ok(None)
        }

        fn guest_query(
            &self,
            _: &DistroName,
            _: &str,
            a: &[&str],
            _: Duration,
        ) -> Result<GuestOutput, WinError> {
            if a == ["--version"] {
                return Ok(GuestOutput {
                    code: Some(0),
                    stdout: format!("{}\n", GuestVersion::host()).into_bytes(),
                });
            }
            self.log(format!("query {}", a.join(" ")));
            if a.ends_with(&["system", "state-root"]) {
                let (code, out) = self.root.map_err(|c| WinError::new(c, "query failed"))?;
                return Ok(GuestOutput {
                    code,
                    stdout: out.into(),
                });
            }
            // ゲストの `state` と同じく、`--` の前の `-` 始まりはオプションとして断る（終了コード 2）。
            let id = a.iter().skip_while(|&&x| x != "state").nth(1);
            if id.is_some_and(|x| x.starts_with('-') && *x != "--") {
                return Ok(GuestOutput {
                    code: Some(2),
                    stdout: Vec::new(),
                });
            }
            Ok(GuestOutput {
                code: self.state.map_err(|c| WinError::new(c, "query failed"))?,
                stdout: Vec::new(),
            })
        }

        fn relay(
            &self,
            _: &DistroName,
            _: &str,
            a: &[OsString],
            _: Duration,
            _: Option<RelayInterrupt<'_>>,
        ) -> Result<Option<i32>, WinError> {
            let a: Vec<_> = a.iter().map(|s| s.to_string_lossy()).collect();
            self.log(format!("relay {}", a.join(" ")));
            if self.interrupt {
                INTERRUPTED.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            self.relay.map_err(|c| WinError::new(c, "relay failed"))
        }

        type Lock = HeldLock;

        /// 保持中なら待たずに `TIMEOUT`（期限の待ちそのものは platform-windows の owner_lock の試験）。
        fn lock_owner(&self, o: &OwnerId, t: Duration) -> Result<HeldLock, WinError> {
            assert_eq!(t, OWNER_LOCK_TIMEOUT);
            self.log(format!("lock {}", o.as_str()));
            let mut held = self.held.lock().unwrap();
            if held.iter().any(|k| k == o.as_str()) {
                return Err(WinError::new(WinErrorCode::Timeout, MSG_OWNER_LOCK_BUSY));
            }
            held.push(o.as_str().to_owned());
            Ok(HeldLock(self.held.clone(), o.as_str().to_owned()))
        }

        type Prepared = String;

        fn prepare(&self, req: &LaunchRequest, t: Duration) -> Result<String, MountError> {
            assert_eq!(t, SHARE_TIMEOUT);
            let own = req.owner().map(|o| o.as_str().to_owned());
            assert!(
                own.is_some_and(|o| self.held.lock().unwrap().contains(&o)),
                "prepare without the lock"
            );
            let names: Vec<_> = req.mounts().iter().map(|m| m.name.as_str()).collect();
            let line = format!(
                "prepare {} {} {}",
                req.distro().as_str(),
                req.owner().map_or("-", OwnerId::as_str),
                names.join(",")
            );
            self.log(line.clone());
            mount_err(self.prepare).map(|()| line)
        }

        fn release(&self, p: &String, t: Duration) -> Result<(), MountError> {
            assert_eq!(t, SHARE_TIMEOUT);
            self.log(format!("release <{p}>"));
            mount_err(self.release)
        }

        fn release_container(
            &self,
            d: &DistroName,
            o: &OwnerId,
            t: Duration,
        ) -> Result<(), MountError> {
            assert_eq!(t, SHARE_TIMEOUT);
            assert!(self.held.lock().unwrap().iter().any(|k| k == o.as_str()));
            self.log(format!("release_container {} {}", d.as_str(), o.as_str()));
            mount_err(self.release)
        }
    }

    const CREATE: [&str; 4] = ["create", "--bundle", "C:\\b", "c1"];
    /// 偽のゲストが答える実効の状態ルート `/s` と `c1` の所有者の鍵・共有名。
    const PREPARED: &str = "prepare Ubuntu 7734b86a3e5863f7cb515bc0961d676098c2a66608f40e3355a5b90cdf0ce1c3 b-04359abd9ee3bc30718262c45135e54a";
    const RELAYED: &str = "relay create --bundle /mnt/fandhe/b-04359abd9ee3bc30718262c45135e54a c1";
    const RECLAIMED: &str =
        "release_container Ubuntu 7734b86a3e5863f7cb515bc0961d676098c2a66608f40e3355a5b90cdf0ce1c3";
    const ROOT_Q: &str = "query system state-root";
    const LOCKED: &str = "lock 7734b86a3e5863f7cb515bc0961d676098c2a66608f40e3355a5b90cdf0ce1c3";

    /// WIN-1・REPAIR-5: 共有つきの `create` は準備してから置き換えた引数を中継し、ゲストが ERR-2 のコードで
    /// 終わり同じ状態ルートの `state` が `NOT_FOUND` のときだけ解除する。シグナル・割り込み・コンテナが残る・
    /// 問い合わせが不確かなら残す（`delete` で回収）。準備・解除の失敗は ERR-2 の終了コード。
    #[test]
    fn win1_repair5_4679_create_prepares_and_releases_on_failure() {
        let released = format!("release <{PREPARED}>");
        let queried = "query state -- c1".to_owned();
        assert_eq!(
            ShareWsl::new(Ok(Some(0))).run(&CREATE),
            (
                0,
                vec![
                    ROOT_Q.into(),
                    LOCKED.into(),
                    PREPARED.into(),
                    RELAYED.into()
                ]
            )
        );
        assert_eq!(
            ShareWsl::new(Ok(Some(1))).run(&CREATE),
            (
                1,
                vec![
                    ROOT_Q.into(),
                    LOCKED.into(),
                    PREPARED.into(),
                    RELAYED.into(),
                    queried.clone(),
                    released.clone()
                ]
            )
        );
        // 状態を書いた後の失敗（コンテナが残る）と、問い合わせの失敗・期限切れ・不確かな答えでは外さない。
        for state in [
            Ok(Some(0)),
            Ok(Some(1)),
            Ok(None),
            Err(WinErrorCode::Timeout),
        ] {
            let mut w = ShareWsl::new(Ok(Some(1)));
            w.state = state;
            assert_eq!(
                w.run(&CREATE),
                (
                    1,
                    vec![
                        ROOT_Q.into(),
                        LOCKED.into(),
                        PREPARED.into(),
                        RELAYED.into(),
                        queried.clone()
                    ]
                )
            );
        }
        for (relay, exit) in [
            (Ok(None), 9),
            (Err(WinErrorCode::Timeout), 7),
            (Ok(Some(130)), 130),
            (Ok(Some(11)), 11),
        ] {
            assert_eq!(
                ShareWsl::new(relay).run(&CREATE),
                (
                    exit,
                    vec![
                        ROOT_Q.into(),
                        LOCKED.into(),
                        PREPARED.into(),
                        RELAYED.into()
                    ]
                )
            );
        }
        let mut w = ShareWsl::new(Ok(Some(1)));
        w.interrupt = true;
        assert_eq!(
            w.run(&CREATE),
            (
                1,
                vec![
                    ROOT_Q.into(),
                    LOCKED.into(),
                    PREPARED.into(),
                    RELAYED.into()
                ]
            )
        );
        let mut w = ShareWsl::new(Ok(Some(0)));
        w.prepare = Some(WinErrorCode::FailedPrecondition);
        assert_eq!(
            w.run(&CREATE),
            (5, vec![ROOT_Q.into(), LOCKED.into(), PREPARED.into()])
        );
        let mut w = ShareWsl::new(Ok(Some(1)));
        w.release = Some(WinErrorCode::Timeout);
        assert_eq!(
            w.run(&CREATE),
            (
                7,
                vec![
                    ROOT_Q.into(),
                    LOCKED.into(),
                    PREPARED.into(),
                    RELAYED.into(),
                    queried,
                    released
                ]
            )
        );
    }

    /// WIN-1・REPAIR-5: `delete` はゲストが 0 で終わったか、`NOT_FOUND`（3）で終わり同じ状態ルートの `state` も
    /// `NOT_FOUND` のときだけ共有を回収する。他のサブコマンドは準備も回収もしない。
    /// 回収の失敗（改ざんなど）は FAILED_PRECONDITION（5）。
    #[test]
    fn win1_repair5_4679_delete_releases_container_mounts() {
        let del = ["delete", "--force", "--image-root", "/i", "c1"];
        let relayed = "relay delete --force --image-root /i c1".to_owned();
        let queried = "query state -- c1".to_owned();
        let reclaimed = RECLAIMED.to_owned();
        let rq = ROOT_Q.to_owned();
        assert_eq!(
            ShareWsl::new(Ok(Some(0))).run(&del),
            (
                0,
                vec![
                    rq.clone(),
                    LOCKED.into(),
                    relayed.clone(),
                    reclaimed.clone()
                ]
            )
        );
        assert_eq!(
            ShareWsl::new(Ok(Some(3))).run(&del),
            (
                3,
                vec![
                    rq.clone(),
                    LOCKED.into(),
                    relayed.clone(),
                    queried.clone(),
                    reclaimed.clone()
                ]
            )
        );
        // `delete` の NOT_FOUND でも、コンテナが残る・問い合わせが不確かなら回収しない。
        for state in [
            Ok(Some(0)),
            Ok(Some(1)),
            Ok(None),
            Err(WinErrorCode::Timeout),
        ] {
            let mut w = ShareWsl::new(Ok(Some(3)));
            w.state = state;
            assert_eq!(
                w.run(&del),
                (
                    3,
                    vec![rq.clone(), LOCKED.into(), relayed.clone(), queried.clone()]
                )
            );
        }
        for relay in [Ok(Some(1)), Ok(None), Err(WinErrorCode::Timeout)] {
            assert_eq!(
                ShareWsl::new(relay).run(&del).1,
                vec![rq.clone(), LOCKED.into(), relayed.clone()]
            );
        }
        let mut w = ShareWsl::new(Ok(Some(0)));
        w.release = Some(WinErrorCode::FailedPrecondition);
        assert_eq!(
            w.run(&del),
            (5, vec![rq, LOCKED.into(), relayed, reclaimed])
        );
        assert_eq!(
            ShareWsl::new(Ok(Some(0))).run(&["start", "c1"]),
            (0, vec!["relay start c1".to_owned()])
        );
    }

    /// WIN-1・REPAIR-5: `-` 始まりの ID でも `state -- <id>` で問うので、create の失敗で解除し、
    /// delete の `NOT_FOUND` で回収する（`--` が無いとゲストはオプションと読み 2 で断る）。
    #[test]
    fn win1_repair5_5275_dash_id_state_query_uses_separator() {
        let (exit, calls) =
            ShareWsl::new(Ok(Some(1))).run(&["create", "--bundle", "C:\\b", "--", "-c1"]);
        assert_eq!(exit, 1);
        assert_eq!(calls.get(4).map(String::as_str), Some("query state -- -c1"));
        assert!(
            calls
                .get(5)
                .is_some_and(|c| c.starts_with("release <prepare "))
        );
        assert_eq!(calls.len(), 6);
        let (exit, calls) = ShareWsl::new(Ok(Some(3))).run(&["delete", "--", "-c1"]);
        assert_eq!(exit, 3);
        assert_eq!(calls.get(3).map(String::as_str), Some("query state -- -c1"));
        assert!(
            calls
                .get(4)
                .is_some_and(|c| c.starts_with("release_container Ubuntu "))
        );
        assert_eq!(calls.len(), 5);
    }

    /// WIN-1・OCI-5: 所有者の鍵はゲストの実効の状態ルートで決まる。`--root` を省略した `create` の共有は、
    /// 同じ実効ルートを明示した `delete` で外れる（問い合わせには利用者の `--root` を付ける）。
    #[test]
    fn win1_oci5_5283_root_omitted_and_explicit_share_one_owner() {
        let (exit, created) = ShareWsl::new(Ok(Some(0))).run(&CREATE);
        assert_eq!(exit, 0);
        assert_eq!(created[2], PREPARED);
        let (exit, deleted) = ShareWsl::new(Ok(Some(0))).run(&["--root", "/s/", "delete", "c1"]);
        assert_eq!(
            (exit, deleted),
            (
                0,
                vec![
                    "query --root /s/ system state-root".to_owned(),
                    LOCKED.to_owned(),
                    "relay --root /s/ delete c1".to_owned(),
                    RECLAIMED.to_owned()
                ]
            )
        );
    }

    /// WIN-1・REPAIR-5: 状態ルートの問い合わせが通らなければ、共有に触らず中継もしない。
    /// 期限切れは TIMEOUT（7）、ほかは FAILED_PRECONDITION（5）。
    #[test]
    fn win1_repair5_5283_state_root_failure_leaves_shares() {
        let fails: [(RootAnswer, u8); 11] = [
            (Err(WinErrorCode::Timeout), 7),
            (Err(WinErrorCode::ResourceExhausted), 5),
            (Err(WinErrorCode::Internal), 5),
            (Ok((Some(5), b"/s\n")), 5),
            (Ok((None, b"/s\n")), 5),
            (Ok((Some(0), b"/s")), 5),
            (Ok((Some(0), b"s\n")), 5),
            (Ok((Some(0), b"/s\n\n")), 5),
            (Ok((Some(0), b"/a\tb\n")), 5),
            (Ok((Some(0), b"\n")), 5),
            (Ok((Some(0), b"/s\xff\n")), 5),
        ];
        for (root, exit) in fails {
            for a in [&CREATE[..], &["delete", "--force", "c1"]] {
                let mut w = ShareWsl::new(Ok(Some(0)));
                w.root = root;
                assert_eq!(w.run(a), (exit, vec![ROOT_Q.to_owned()]), "{root:?} {a:?}");
            }
        }
        // 共有の無い create・delete 以外は問い合わせない。
        assert_eq!(
            ShareWsl::new(Ok(Some(0))).run(&["create", "c1"]),
            (0, vec!["relay create c1".to_owned()])
        );
    }

    /// WIN-1・REPAIR-5: 同じ所有者のロックを別の起動役が持つ間、`create`・`delete` は期限切れ（7）で断り、
    /// 共有の準備・中継・回収をしない。保持が外れれば取り直して進み、`run` の終わりで外す。
    #[test]
    fn win1_repair5_4679_owner_lock_serializes_runs() {
        let w = ShareWsl::new(Ok(Some(0)));
        let owner = OwnerId::scoped(Some("/s"), &OwnerId::parse("c1").expect("id"));
        let other = w.lock_owner(&owner, OWNER_LOCK_TIMEOUT).expect("held");
        w.calls.lock().unwrap().clear();
        for a in [&CREATE[..], &["delete", "--force", "c1"]] {
            assert_eq!(
                w.run(a),
                (7, vec![ROOT_Q.to_owned(), LOCKED.to_owned()]),
                "{a:?}"
            );
        }
        // 別の所有者は待たない。
        assert_eq!(w.run(&["create", "--bundle", "C:\\b", "c2"]).0, 0);
        drop(other);
        assert_eq!(
            w.run(&CREATE),
            (
                0,
                vec![
                    ROOT_Q.into(),
                    LOCKED.into(),
                    PREPARED.into(),
                    RELAYED.into()
                ]
            )
        );
        assert_eq!(w.run(&["delete", "c1"]).0, 0);
        assert!(w.held.lock().unwrap().is_empty());
        // ロック以外の失敗は固定の英文の失敗コードで断る。
        assert_eq!(
            fail_lock(&WinError::new(WinErrorCode::FailedPrecondition, "x")),
            5
        );
    }

    #[test]
    fn task116_3_repair4_recorder_lines_are_stable() {
        let sample = WinOpSample::new(
            WinOpKind::Wsl2MountShared,
            WinOpOutcome::Success,
            Duration::from_micros(1500),
        );
        assert_eq!(
            op_line(&sample),
            "{\"event\":\"win.op\",\"kind\":\"wsl2.mount_shared\",\"outcome\":\"success\",\"latency_us\":1500}"
        );
        let w = WinWarning::new(WinWarningCode::VirtiofsNotEnabled);
        let line = warning_line(&w);
        assert!(line.starts_with(
            "{\"level\":\"warn\",\"event\":\"win.warning\",\"code\":\"VIRTIOFS_NOT_ENABLED\",\"message\":\""
        ));
        assert!(line.ends_with("\"}"));
    }
}

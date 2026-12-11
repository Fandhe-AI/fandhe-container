//! WSL2 の検出・バージョン確認ラッパー（TASK-67.3。WIN-1・WIN-2・ERR-1・REPAIR-5）。
//!
//! `wsl.exe --version` と `wsl.exe -l -v` を起動し、WSL2 が使えるか・どのディストリがあるか・WSL / カーネル /
//! Windows のバージョンを構造化した型で返す。WSL2 経由が MVP の主経路（WIN-1）のため、後続の virtiofs マウント・
//! 起動（TASK-67.4・WIN-2）や 9P フォールバック（TASK-67.5）が最初に呼ぶ前提確認になる。
//! 実行時は Windows ホストの起動役 `fandhe-container-plugin-windows`（#4672）から呼ばれる。
//!
//! 構成:
//! - `parse`: バイト列のデコードと出力解析（純粋関数。3 OS でユニットテストする）
//! - `run`: タイムアウトと出力量上限つきの外部プロセス実行器（REPAIR-5。Job Object の部分だけ `cfg(windows)`）
//! - `mount`: virtiofs 共有マウントと起動前の検証シーケンス（TASK-67.4）
//! - 本ファイル: 公開 API・エラー型・`wsl.exe` のパス解決（`cfg(windows)` で分岐する）
//!
//! 安全性: シェルを介さず固定の引数配列で起動し、`PATH` 探索はしない（`GetSystemDirectoryW` が返すシステム
//! ディレクトリ配下の `wsl.exe` の絶対パスのみ）。出力は untrusted として扱い、不明な形式は fail-closed で `Err`。
//! 管理者権限を要する WSL の有効化はせず、手順の案内だけを返す。
//!
//! エラー型は crate 共通の `error` モジュールの `WinError` / `WinErrorCode`（TASK-67.5。`Wsl2Error` / `Wsl2ErrorCode`
//! は互換の別名）。実機の `wsl.exe` の出力形式・終了コードの確認は受け入れ条件に無く、追跡は #3137（REPAIR-3。
//! #353・#1629 の実機試験が `detect` を通す範囲で得られる）。

mod mount;
mod owner_lock;
mod parse;
mod run;

pub use mount::{
    DistroName, GUEST_MOUNT_BASE, HostDir, LaunchRequest, Launched, MAX_DISTRO_NAME_LEN,
    MAX_HOST_DIR_LEN, MAX_MOUNT_NAME_LEN, MAX_OWNER_ID_LEN, MAX_SHARED_MOUNTS,
    MAX_UNRELEASED_MOUNTS, MountError, MountName, OwnerId, PreparedLaunch, PreparedMount,
    RecoveryReport, SharedMount, SharedTransport, TransportPolicy,
    launch_cancellable_with_recorder, launch_with, launch_with_recorder, prepare_virtiofs_launch,
    prepare_virtiofs_launch_with_recorder, release_container_mounts,
    release_container_mounts_with_recorder, release_virtiofs_launch,
    release_virtiofs_launch_with_recorder,
};
pub use owner_lock::{
    MSG_OWNER_LOCK_BUSY, OWNER_LOCK_TIMEOUT, OwnerLock, lock_owner, lock_owner_with_recorder,
};

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::instrument::{NoopWinOpRecorder, WinOpKind, WinOpRecorder, record_win_op};

/// 外部プロセス待ちの既定タイムアウト。WSL のコールドスタートを見込んで 10 秒とする（REPAIR-5）。
pub const DEFAULT_WSL_TIMEOUT: Duration = Duration::from_secs(10);
/// 指定できるタイムアウトの下限（これ未満の値は `INVALID_ARGUMENT`）。
pub const MIN_WSL_TIMEOUT: Duration = Duration::from_millis(1);
/// 指定できるタイムアウトの上限（これを超える値は `INVALID_ARGUMENT`）。
pub const MAX_WSL_TIMEOUT: Duration = Duration::from_secs(300);
/// `wsl.exe` の出力（stdout・stderr それぞれ）の上限バイト数。超えたら kill して拒否する。
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;
/// 受け付けるディストリ件数の上限。
pub const MAX_DISTROS: usize = 256;

/// WSL2 が使えない場合に添える有効化手順の案内（英語。ERR-1）。
const ENABLE_GUIDE: &str = "Run 'wsl --install' (or enable the \"Virtual Machine Platform\" and \"Windows Subsystem for Linux\" features), reboot, then run 'wsl --set-default-version 2'";

/// WSL2 操作の構造化エラー型は crate 共通の [`WinError`](crate::error::WinError) の別名（ERR-1・TASK-67.5）。
///
/// `message` に生の出力は載せない。載せるのはサニタイズ済み（128 バイト以下の印字可能 ASCII）の抜粋だけ。
pub use crate::error::{WinError as Wsl2Error, WinErrorCode as Wsl2ErrorCode};

/// `wsl.exe --version` の結果。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WslVersionInfo {
    /// WSL 本体のバージョン（例: `2.1.5.0`）。
    pub wsl_version: String,
    /// WSL2 カーネルのバージョン（例: `5.15.146.1-2`）。
    pub kernel_version: String,
    /// Windows のバージョン（出力にあれば。例: `10.0.22631.3296`）。
    pub windows_version: Option<String>,
}

/// ディストリの状態。ローカライズされた未知の語は `Other` に入れる。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DistroState {
    /// 実行中。
    Running,
    /// 停止中。
    Stopped,
    /// インストール中。
    Installing,
    /// アンインストール中。
    Uninstalling,
    /// 変換中（WSL1 と WSL2 の相互変換）。
    Converting,
    /// 上記以外（サニタイズ済み・32 文字以下）。
    Other(String),
}

/// ディストリの WSL バージョン。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslMajorVersion {
    /// WSL1。
    V1,
    /// WSL2。
    V2,
}

/// `wsl.exe -l -v` の 1 行分。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WslDistro {
    /// ディストリ名。
    pub name: String,
    /// 状態。
    pub state: DistroState,
    /// WSL バージョン。
    pub version: WslMajorVersion,
    /// 既定のディストリか。
    pub is_default: bool,
}

impl WslDistro {
    /// WSL2 で、かつ起動可能な状態（Running / Stopped）か。
    pub fn is_usable_wsl2(&self) -> bool {
        self.version == WslMajorVersion::V2
            && matches!(self.state, DistroState::Running | DistroState::Stopped)
    }
}

/// `detect`・`probe` の結果。`detect` の結果に限り、起動可能な WSL2 のディストリが 1 件以上ある。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Wsl2Status {
    /// バージョン情報。
    pub version: WslVersionInfo,
    /// 全ディストリ（WSL1 を含む）。
    pub distros: Vec<WslDistro>,
}

impl Wsl2Status {
    /// 起動可能な状態（実行中または停止中）の WSL2 ディストリが 1 件以上あるか。
    ///
    /// Installing / Uninstalling / Converting や未知の状態のみの場合は false（fail-closed）。
    pub fn has_wsl2_distro(&self) -> bool {
        self.distros.iter().any(WslDistro::is_usable_wsl2)
    }
}

/// `wsl.exe --version` を実行してバージョン情報を返す。
///
/// 引数（`timeout`）の検証を `wsl.exe` の探索より先に行う（環境によらず `INVALID_ARGUMENT`）。
pub fn query_version(timeout: Duration) -> Result<WslVersionInfo, Wsl2Error> {
    check_timeout(timeout)?;
    query_version_with_program(&wsl_exe_path()?, timeout)
}

/// `wsl.exe -l -v` を実行してディストリ一覧を返す（0 件なら空の一覧）。
///
/// 引数（`timeout`）の検証を `wsl.exe` の探索より先に行う（環境によらず `INVALID_ARGUMENT`）。
pub fn list_distros(timeout: Duration) -> Result<Vec<WslDistro>, Wsl2Error> {
    check_timeout(timeout)?;
    list_distros_with_program(&wsl_exe_path()?, timeout)
}

/// WSL2 が使えるかを確認し、バージョンとディストリ一覧を返す。
///
/// WSL が無効、または WSL2 のディストリが 1 件もない場合は有効化手順つきの
/// `FAILED_PRECONDITION` を返す（WIN-1）。`timeout` は検出全体（2 回の `wsl.exe` 呼び出し）で共有する
/// 合計期限（REPAIR-5）。
pub fn detect(timeout: Duration) -> Result<Wsl2Status, Wsl2Error> {
    check_timeout(timeout)?;
    detect_with_program(&wsl_exe_path()?, timeout)
}

/// [`detect`] から WSL2 の distro の有無の判定を除いたもの。エラーは検出の失敗だけを表す（WIN-1）。
///
/// distro の適否を呼び出し元が自分の基準で判定するときに使う（期限の扱いは [`detect`] と同じ）。
pub fn probe(timeout: Duration) -> Result<Wsl2Status, Wsl2Error> {
    check_timeout(timeout)?;
    probe_with_program(&wsl_exe_path()?, timeout)
}

/// 実行するプログラムを差し替えられる `detect`（テスト用）。
pub(crate) fn detect_with_program(
    program: &Path,
    timeout: Duration,
) -> Result<Wsl2Status, Wsl2Error> {
    let Wsl2Status { version, distros } = probe_with_program(program, timeout)?;
    evaluate(version, distros)
}

pub(crate) fn probe_with_program(
    program: &Path,
    timeout: Duration,
) -> Result<Wsl2Status, Wsl2Error> {
    check_timeout(timeout)?;
    // `timeout` は検出全体の合計期限（2 回の wsl.exe 呼び出しで共有する。REPAIR-5）。
    let deadline = Instant::now() + timeout;
    let version = query_version_with_program(program, timeout)?;
    let distros = list_distros_with_program(program, remaining_until(deadline)?)?;
    Ok(Wsl2Status { version, distros })
}

/// `deadline` までの残り時間を返す。[`MIN_WSL_TIMEOUT`] 未満なら `Timeout`（合計期限の超過。REPAIR-5）。
pub(crate) fn remaining_until(deadline: Instant) -> Result<Duration, Wsl2Error> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left < MIN_WSL_TIMEOUT {
        return Err(Wsl2Error::new(
            Wsl2ErrorCode::Timeout,
            "wsl.exe did not finish before the deadline",
        ));
    }
    Ok(left)
}

/// 実行するプログラムを差し替えられる `query_version`（テスト用）。
pub(crate) fn query_version_with_program(
    program: &Path,
    timeout: Duration,
) -> Result<WslVersionInfo, Wsl2Error> {
    check_timeout(timeout)?;
    let out = run::run_capture(
        program,
        &["--version"],
        &[("WSL_UTF8", "1")],
        timeout,
        MAX_OUTPUT_BYTES,
    )?;
    interpret_version(&out)
}

/// 実行するプログラムを差し替えられる `list_distros`（テスト用）。
pub(crate) fn list_distros_with_program(
    program: &Path,
    timeout: Duration,
) -> Result<Vec<WslDistro>, Wsl2Error> {
    check_timeout(timeout)?;
    let out = run::run_capture(
        program,
        &["-l", "-v"],
        &[("WSL_UTF8", "1")],
        timeout,
        MAX_OUTPUT_BYTES,
    )?;
    interpret_list(&out)
}

/// ゲストへ渡す引数 1 つの上限バイト数（WIN-1）。
pub const MAX_RELAY_ARG_LEN: usize = 4096;

/// ゲストへ渡す引数の個数の上限（WIN-1）。
pub const MAX_RELAY_ARGS: usize = 256;

/// 中継の期限の上限（REPAIR-5）。長く動くコマンドにもこの有限の期限を付ける。
pub const MAX_RELAY_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// 中継中の割り込み（Ctrl+C・Ctrl+Break）の印と猶予（WIN-1・REPAIR-5・ERR-2）。
///
/// 印が立ったら、中継の期限を「気づいた時点 + 猶予」まで縮める（元の期限より延ばさない）。
/// 起動役は自分では終了せず、`wsl.exe` がゲストへ割り込みを届けて終わるのを猶予の間だけ待つ。
#[derive(Debug, Clone, Copy)]
pub struct RelayInterrupt<'a> {
    flag: &'a AtomicBool,
    grace: Duration,
}

impl<'a> RelayInterrupt<'a> {
    /// `flag` が立ったら `grace` だけ待つ割り込みを作る。
    pub const fn new(flag: &'a AtomicBool, grace: Duration) -> Self {
        Self { flag, grace }
    }

    fn is_raised(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    fn grace(&self) -> Duration {
        self.grace
    }
}

/// `CreateProcessW` のコマンドラインの上限（終端の NUL を含む UTF-16 の文字数）。
const MAX_COMMAND_LINE: usize = 32767;

/// ゲストの cli へ「Windows ホストからの中継」と知らせる内部用の印（値は `1`。WIN-1・#5439）。
///
/// 読み手は crates/cli の `commands/isolation.rs`（`shared-vm` を既定と同じ意味で受ける）。権限の判断には使わない。
pub const WINDOWS_HOST_RELAY_ENV: &str = "FANDHE_CONTAINER_INTERNAL_WINDOWS_HOST_RELAY";

/// 印を足した `WSLENV`。既存の値は前に残す（`/u`: Win32 から WSL を起動するときだけ渡す）。
fn relay_wslenv(existing: Option<&OsStr>) -> OsString {
    let mut v = OsString::new();
    if let Some(e) = existing.filter(|e| !e.is_empty()) {
        v.push(e);
        v.push(":");
    }
    v.push(WINDOWS_HOST_RELAY_ENV);
    v.push("/u");
    v
}

/// ゲストへ中継する引数を検証し、`&str` の列で返す（WIN-1・ERR-1）。
///
/// - 受けるのは空でない ASCII の可視文字（0x21〜0x7E）のうち `"` を除いたものだけ
/// - 理由: 空白・引用符・非 ASCII は MSVC のコマンドライン往復を実機で確かめるまで fail-closed（#4688）。
///   NUL も含めて拒否する
/// - エラー: `INVALID_ARGUMENT`（固定の英文。引数の中身は載せない）
pub fn validate_relay_args(args: &[OsString]) -> Result<Vec<&str>, Wsl2Error> {
    if args.len() > MAX_RELAY_ARGS {
        return Err(Wsl2Error::new(
            Wsl2ErrorCode::InvalidArgument,
            "too many arguments for the WSL2 guest",
        ));
    }
    args.iter()
        .map(|a| {
            a.to_str().filter(|s| relay_arg_ok(s)).ok_or_else(|| {
                Wsl2Error::new(
                    Wsl2ErrorCode::InvalidArgument,
                    "arguments must be non-empty printable ASCII without spaces or double quotes",
                )
            })
        })
        .collect()
}

fn relay_arg_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_RELAY_ARG_LEN
        && s.bytes().all(|b| (0x21..=0x7E).contains(&b) && b != b'"')
}

/// 起動するコマンドラインの UTF-16 の長さ（終端の NUL を含む）。
///
/// std の `Command` が Windows で組む規則（Rust 1.100.0 の `library/std/src/sys/process/windows.rs` の
/// `make_command_line` と `library/std/src/sys/args/windows.rs` の `append_arg`）と同じに数える。
/// プログラムは常に引用符で囲み、エスケープしない。
/// 引数は空か空白・タブを含むときだけ引用符で囲み、`"` は直前の `\` を倍にして `\"` にし、
/// 囲んだときは末尾の `\` も倍にする。ディストリ名は `"`・`\`・空白を含めるため、一律の見積もりでは足りない。
fn command_line_len(program: &Path, argv: &[&str]) -> usize {
    let prog = program.to_string_lossy().encode_utf16().count() + 2;
    argv.iter()
        .map(|a| 1 + quoted_arg_len(a))
        .fold(prog + 1, usize::saturating_add)
}

/// 起動前に [`MAX_COMMAND_LINE`] を超えないことを確かめる（超えたら `INVALID_ARGUMENT`。起動しない）。
fn check_command_line(program: &Path, argv: &[&str]) -> Result<(), Wsl2Error> {
    if command_line_len(program, argv) > MAX_COMMAND_LINE {
        return Err(Wsl2Error::new(
            Wsl2ErrorCode::InvalidArgument,
            "arguments exceed the Windows command line limit",
        ));
    }
    Ok(())
}

fn quoted_arg_len(a: &str) -> usize {
    let quote = a.is_empty() || a.contains([' ', '\t']);
    let (mut n, mut backslashes) = (0usize, 0usize);
    for c in a.chars() {
        if c == '\\' {
            backslashes += 1;
        } else {
            if c == '"' {
                n += backslashes + 1;
            }
            backslashes = 0;
        }
        n += c.len_utf16();
    }
    if quote {
        n += backslashes + 2;
    }
    n
}

/// `wsl.exe -d <distro> --exec <guest_exe> <args...>` を標準入出力の継承で実行する（WIN-1・REPAIR-5）。
///
/// - 前提: `guest_exe` はゲストの絶対パス（`/` 始まり・[`validate_relay_args`] と同じ文字）
/// - 戻り値: ゲスト側の終了コード（`wsl.exe` が返したもの）
/// - エラー: 引数・コマンドライン長・`timeout`（1ms〜[`MAX_RELAY_TIMEOUT`]）の不正は `INVALID_ARGUMENT`、
///   期限切れは子孫を回収して `TIMEOUT`
/// - 割り込みの猶予は持たない（[`exec_in_guest_with_recorder`] で [`RelayInterrupt`] を渡す）
/// - ゲストへ [`WINDOWS_HOST_RELAY_ENV`] を `WSLENV` 経由で渡す
pub fn exec_in_guest(
    distro: &DistroName,
    guest_exe: &str,
    args: &[OsString],
    timeout: Duration,
) -> Result<Option<i32>, Wsl2Error> {
    exec_in_guest_with_recorder(distro, guest_exe, args, timeout, None, &NoopWinOpRecorder)
}

/// [`exec_in_guest`] の計装版（結果と所要時間を [`WinOpKind::Wsl2GuestRelay`] として 1 件記録する。REPAIR-4）。
///
/// ゲストが 0 以外で終わっても中継は成功として記録する。引数の中身は記録しない。
/// `interrupt` を渡すと、その印が立ってから猶予を過ぎたところで子孫を回収して `TIMEOUT` で返す。
pub fn exec_in_guest_with_recorder(
    distro: &DistroName,
    guest_exe: &str,
    args: &[OsString],
    timeout: Duration,
    interrupt: Option<RelayInterrupt<'_>>,
    recorder: &dyn WinOpRecorder,
) -> Result<Option<i32>, Wsl2Error> {
    relay_recorded(
        wsl_exe_path(),
        distro,
        guest_exe,
        args,
        timeout,
        interrupt,
        recorder,
    )
}

fn relay_recorded(
    program: Result<PathBuf, Wsl2Error>,
    distro: &DistroName,
    guest_exe: &str,
    args: &[OsString],
    timeout: Duration,
    interrupt: Option<RelayInterrupt<'_>>,
    recorder: &dyn WinOpRecorder,
) -> Result<Option<i32>, Wsl2Error> {
    record_win_op(recorder, WinOpKind::Wsl2GuestRelay, || {
        exec_in_guest_with_program(&program?, distro, guest_exe, args, timeout, interrupt)
    })
}

pub(crate) fn exec_in_guest_with_program(
    program: &Path,
    distro: &DistroName,
    guest_exe: &str,
    args: &[OsString],
    timeout: Duration,
    interrupt: Option<RelayInterrupt<'_>>,
) -> Result<Option<i32>, Wsl2Error> {
    if !(MIN_WSL_TIMEOUT..=MAX_RELAY_TIMEOUT).contains(&timeout) {
        return Err(Wsl2Error::new(
            Wsl2ErrorCode::InvalidArgument,
            "relay timeout must be between 1ms and 24h",
        ));
    }
    if !guest_exe.starts_with('/') || !relay_arg_ok(guest_exe) {
        return Err(Wsl2Error::new(
            Wsl2ErrorCode::InvalidArgument,
            "guest executable must be an absolute path",
        ));
    }
    let args = validate_relay_args(args)?;
    let mut argv = vec!["-d", distro.as_str(), "--exec", guest_exe];
    argv.extend(args);
    check_command_line(program, &argv)?;
    let wslenv = relay_wslenv(std::env::var_os("WSLENV").as_deref());
    let envs = [
        (OsStr::new(WINDOWS_HOST_RELAY_ENV), OsStr::new("1")),
        (OsStr::new("WSLENV"), wslenv.as_os_str()),
    ];
    run::run_inherit(program, &argv, &envs, timeout, interrupt)
}

/// [`query_guest`] の stdout・stderr の上限バイト数（REPAIR-5）。
pub const MAX_GUEST_VERSION_BYTES: usize = 4 * 1024;

/// ゲスト内コマンドの終了コードと stdout（[`query_guest`] の結果）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestOutput {
    /// ゲスト側の終了コード（`wsl.exe` が返したもの）。
    pub code: Option<i32>,
    /// stdout（[`MAX_GUEST_VERSION_BYTES`] 以下）。
    pub stdout: Vec<u8>,
}

/// `wsl.exe -d <distro> --exec <guest_exe> --version` の出力を回収する（[`query_guest`] の `--version`）。
pub fn query_guest_version(
    distro: &DistroName,
    guest_exe: &str,
    timeout: Duration,
) -> Result<GuestOutput, Wsl2Error> {
    query_guest(distro, guest_exe, &["--version"], timeout)
}

/// `wsl.exe -d <distro> --exec <guest_exe> <args...>` の出力を回収する（WIN-1・CLI-1・REPAIR-5）。
///
/// - 前提: `guest_exe`・`args` は [`exec_in_guest`] と同じ形（絶対パス・[`validate_relay_args`] の文字）
/// - エラー: `timeout`（1ms〜[`MAX_WSL_TIMEOUT`]）・パス・引数の不正は `INVALID_ARGUMENT`、期限切れは `TIMEOUT`、
///   stdout・stderr が [`MAX_GUEST_VERSION_BYTES`] を超えたら `RESOURCE_EXHAUSTED`（どちらも子孫を回収済み）
pub fn query_guest(
    distro: &DistroName,
    guest_exe: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<GuestOutput, Wsl2Error> {
    check_timeout(timeout)?;
    query_guest_with_program(&wsl_exe_path()?, distro, guest_exe, args, timeout)
}

pub(crate) fn query_guest_with_program(
    program: &Path,
    distro: &DistroName,
    guest_exe: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<GuestOutput, Wsl2Error> {
    check_timeout(timeout)?;
    if !guest_exe.starts_with('/') || !relay_arg_ok(guest_exe) {
        return Err(Wsl2Error::new(
            Wsl2ErrorCode::InvalidArgument,
            "guest executable must be an absolute path",
        ));
    }
    if args.len() > MAX_RELAY_ARGS || !args.iter().all(|a| relay_arg_ok(a)) {
        return Err(Wsl2Error::new(
            Wsl2ErrorCode::InvalidArgument,
            "arguments must be non-empty printable ASCII without spaces or double quotes",
        ));
    }
    let mut argv = vec!["-d", distro.as_str(), "--exec", guest_exe];
    argv.extend_from_slice(args);
    check_command_line(program, &argv)?;
    let out = run::run_capture(
        program,
        &argv,
        &[("WSL_UTF8", "1")],
        timeout,
        MAX_GUEST_VERSION_BYTES,
    )?;
    Ok(GuestOutput {
        code: out.code,
        stdout: out.stdout,
    })
}

/// テスト専用: 実行するプログラムを差し替えて公開 API と同じ処理（起動・出力解析・エラー変換）を行う。
///
/// feature `wsl2-test-support` でのみ公開する（結合試験 `tests/wsl2_detect.rs`・`tests/wsl2_mount.rs` が
/// 偽の `wsl.exe` を渡す。REPAIR-12）。本番では有効にしない（任意のプログラムを `wsl.exe` として起動できるため。
/// 本番の経路は `GetSystemDirectoryW` 配下の絶対パスのみ。WIN-1）。
#[cfg(feature = "wsl2-test-support")]
pub mod test_support {
    use std::path::Path;
    use std::time::Duration;

    use super::{
        DistroName, LaunchRequest, Launched, MountError, OwnerId, PreparedLaunch, RecoveryReport,
        Wsl2Error, Wsl2Status, WslDistro, WslVersionInfo,
    };
    use crate::wslconfig::VirtiofsState;

    /// `program` を `wsl.exe` とみなす [`super::exec_in_guest_with_recorder`]（結合試験は plugin-windows の
    /// `tests/relay.rs`）。
    pub fn exec_in_guest_with_program(
        program: &Path,
        distro: &DistroName,
        guest_exe: &str,
        args: &[std::ffi::OsString],
        timeout: Duration,
        interrupt: Option<super::RelayInterrupt<'_>>,
        recorder: &dyn crate::instrument::WinOpRecorder,
    ) -> Result<Option<i32>, Wsl2Error> {
        super::relay_recorded(
            Ok(program.to_path_buf()),
            distro,
            guest_exe,
            args,
            timeout,
            interrupt,
            recorder,
        )
    }

    /// `program` を `wsl.exe` とみなす [`super::query_guest`]。
    pub fn query_guest_with_program(
        program: &Path,
        distro: &DistroName,
        guest_exe: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<super::GuestOutput, Wsl2Error> {
        super::query_guest_with_program(program, distro, guest_exe, args, timeout)
    }

    /// `program` を `wsl.exe` とみなす [`super::query_version`]。
    pub fn query_version_with_program(
        program: &Path,
        timeout: Duration,
    ) -> Result<WslVersionInfo, Wsl2Error> {
        super::query_version_with_program(program, timeout)
    }

    /// `program` を `wsl.exe` とみなす [`super::list_distros`]。
    pub fn list_distros_with_program(
        program: &Path,
        timeout: Duration,
    ) -> Result<Vec<WslDistro>, Wsl2Error> {
        super::list_distros_with_program(program, timeout)
    }

    /// `program` を `wsl.exe` とみなす [`super::detect`]。
    pub fn detect_with_program(program: &Path, timeout: Duration) -> Result<Wsl2Status, Wsl2Error> {
        super::detect_with_program(program, timeout)
    }

    /// `program` を `wsl.exe` とみなす [`super::probe`]。
    pub fn probe_with_program(program: &Path, timeout: Duration) -> Result<Wsl2Status, Wsl2Error> {
        super::probe_with_program(program, timeout)
    }

    /// `wsl.exe -l -v` の出力から [`super::probe`] の結果を作る（版は固定値。distro の判定は含まない）。
    pub fn status_from_list(list: &str) -> Result<Wsl2Status, Wsl2Error> {
        let version = WslVersionInfo {
            wsl_version: "2.1.5.0".into(),
            kernel_version: "5.15.146.1-2".into(),
            windows_version: None,
        };
        let distros = super::parse::parse_distros(list)?;
        Ok(Wsl2Status { version, distros })
    }

    /// `program` を `wsl.exe` とみなし、`.wslconfig` の virtiofs 状態を `virtiofs` で与える
    /// [`super::prepare_virtiofs_launch`]（結合試験 `tests/wsl2_mount.rs`。TASK-67.4・WIN-2）。
    pub fn prepare_virtiofs_launch_with_program(
        program: &Path,
        virtiofs: VirtiofsState,
        req: &LaunchRequest,
        timeout: Duration,
    ) -> Result<PreparedLaunch, MountError> {
        super::mount::prepare_with_program(program, virtiofs, req, timeout)
    }

    /// `program` を `wsl.exe` とみなす [`super::release_virtiofs_launch`]。
    pub fn release_virtiofs_launch_with_program(
        program: &Path,
        prepared: &PreparedLaunch,
        timeout: Duration,
    ) -> Result<(), MountError> {
        super::mount::release_with_program(program, prepared, timeout)
    }

    /// `program` を `wsl.exe` とみなす [`super::release_container_mounts`]（別プロセスからの回収。結合試験
    /// `tests/wsl2_mount.rs`。WIN-2・PLUG-7）。
    pub fn release_container_mounts_with_program(
        program: &Path,
        distro: &DistroName,
        owner: &OwnerId,
        timeout: Duration,
    ) -> Result<RecoveryReport, MountError> {
        super::mount::recover_with_program(program, distro, owner, timeout)
    }

    /// `program` を `wsl.exe` とみなし、`.wslconfig` の virtiofs 状態を `virtiofs` で与える [`super::launch_with`]。
    pub fn launch_with_program<T>(
        program: &Path,
        virtiofs: VirtiofsState,
        req: &LaunchRequest,
        timeout: Duration,
        start: impl FnOnce(&PreparedLaunch) -> Result<T, Wsl2Error>,
    ) -> Result<Launched<T>, MountError> {
        super::mount::launch_with_program(program, virtiofs, req, timeout, start)
    }
}

/// `timeout` が [`MIN_WSL_TIMEOUT`]〜[`MAX_WSL_TIMEOUT`]（両端を含む）にあるか検証する（REPAIR-5・ERR-1）。
fn check_timeout(timeout: Duration) -> Result<(), Wsl2Error> {
    if !(MIN_WSL_TIMEOUT..=MAX_WSL_TIMEOUT).contains(&timeout) {
        return Err(Wsl2Error::new(
            Wsl2ErrorCode::InvalidArgument,
            "timeout must be between 1ms and 300s",
        ));
    }
    Ok(())
}

fn not_enabled_error() -> Wsl2Error {
    Wsl2Error::new(
        Wsl2ErrorCode::FailedPrecondition,
        format!("WSL2 is not enabled. {ENABLE_GUIDE}"),
    )
}

/// `--version` の実行結果を解釈する。
///
/// 正常終了でもバージョンとして読めない（形式不明の DATA_LOSS）出力が WSL 無効・アクセス拒否の識別子を
/// 含むなら、解析エラーではなく対応する構造化エラーを返す（[`interpret_list`] と同じ扱い。ERR-1）。
/// 上限超過（RESOURCE_EXHAUSTED）など DATA_LOSS 以外の解析エラーは識別子で上書きしない。
fn interpret_version(out: &run::Captured) -> Result<WslVersionInfo, Wsl2Error> {
    if !out.success {
        return Err(failure_error(out, "wsl.exe --version failed"));
    }
    parse::decode_output(&out.stdout)
        .and_then(|t| parse::parse_version(&t))
        .map_err(|parse_err| {
            if parse_err.code() != Wsl2ErrorCode::DataLoss {
                return parse_err;
            }
            match parse::classify_failure(out) {
                parse::Failure::WslDisabled | parse::Failure::PermissionDenied => {
                    failure_error(out, "wsl.exe --version failed")
                }
                _ => parse_err,
            }
        })
}

/// `-l -v` の実行結果を解釈する。
///
/// 正常終了なら、まず一覧（ヘッダーと各行）として解析し、解析できればそれを返す（ディストリ名が
/// エラー識別子と同じ文字列でも、正常な一覧を失敗扱いにしない）。一覧として読めない場合に限り
/// 失敗出力として分類する: ディストリ 0 件の専用識別子だけなら空の一覧（0 件の案内文を終了コード 0 で
/// 返す環境がある）、WSL 無効・アクセス拒否なら対応する構造化エラー、それ以外は解析エラー（DATA_LOSS）。
/// 分類は形式不明の解析エラー（DATA_LOSS）に限り、上限超過（RESOURCE_EXHAUSTED）等はそのまま返す。
/// 非ゼロ終了は、0 件の識別子だけなら空の一覧、それ以外は [`failure_error`]（ERR-1）。
fn interpret_list(out: &run::Captured) -> Result<Vec<WslDistro>, Wsl2Error> {
    if out.success {
        let parse_err =
            match parse::decode_output(&out.stdout).and_then(|t| parse::parse_distros(&t)) {
                Ok(distros) => return Ok(distros),
                Err(e) => e,
            };
        if parse_err.code() != Wsl2ErrorCode::DataLoss {
            return Err(parse_err);
        }
        return match parse::classify_failure(out) {
            parse::Failure::NoDistro => Ok(Vec::new()),
            parse::Failure::WslDisabled | parse::Failure::PermissionDenied => {
                Err(failure_error(out, "wsl.exe -l -v failed"))
            }
            parse::Failure::Unknown => Err(parse_err),
        };
    }
    if matches!(parse::classify_failure(out), parse::Failure::NoDistro) {
        return Ok(Vec::new());
    }
    Err(failure_error(out, "wsl.exe -l -v failed"))
}

/// 失敗出力（主に非ゼロ終了）を、既知トークンで分類したエラーへ写す。
fn failure_error(out: &run::Captured, context: &str) -> Wsl2Error {
    match parse::classify_failure(out) {
        parse::Failure::WslDisabled => not_enabled_error(),
        parse::Failure::PermissionDenied => Wsl2Error::new(
            Wsl2ErrorCode::PermissionDenied,
            format!(
                "{context}: access denied (exit code {}). Output: {}",
                exit_code_str(out),
                parse::excerpt(out)
            ),
        ),
        _ => Wsl2Error::new(
            Wsl2ErrorCode::FailedPrecondition,
            format!(
                "{context} (exit code {}); the inbox wsl.exe may be too old, try 'wsl --update'. Output: {}",
                exit_code_str(out),
                parse::excerpt(out)
            ),
        ),
    }
}

/// エラーメッセージ用の終了コード表記（終了コードがなければ `none`）。
fn exit_code_str(out: &run::Captured) -> String {
    out.code
        .map_or_else(|| "none".to_string(), |c| c.to_string())
}

/// バージョンとディストリ一覧から WSL2 の利用可否を判定する（純粋関数）。
fn evaluate(version: WslVersionInfo, distros: Vec<WslDistro>) -> Result<Wsl2Status, Wsl2Error> {
    let status = Wsl2Status { version, distros };
    if !status.has_wsl2_distro() {
        return Err(Wsl2Error::new(
            Wsl2ErrorCode::FailedPrecondition,
            format!("no usable WSL2 distribution is available. {ENABLE_GUIDE}"),
        ));
    }
    Ok(status)
}

/// `wsl.exe` の絶対パスを `GetSystemDirectoryW` が返すシステムディレクトリから解決する（`PATH` 探索はしない）。
///
/// 環境変数 `SystemRoot` は起動元が任意に差し替えられるため使わない（任意ディレクトリの
/// `wsl.exe` 実行を防ぐ）。64bit ターゲット前提（32bit プロセスでは WOW64 リダイレクトで
/// System32 の見え方が変わる）。
#[cfg(windows)]
pub fn wsl_exe_path() -> Result<PathBuf, Wsl2Error> {
    let Some(dir) = crate::sys::system_directory() else {
        return Err(Wsl2Error::new(
            Wsl2ErrorCode::Internal,
            "failed to query the Windows system directory",
        ));
    };
    let path = dir.join("wsl.exe");
    if !path.is_file() {
        return Err(Wsl2Error::new(
            Wsl2ErrorCode::NotFound,
            format!("wsl.exe was not found. WSL is not installed. {ENABLE_GUIDE}"),
        ));
    }
    Ok(path)
}

/// Windows 以外では WSL2 を検出できない（fail-closed）。
#[cfg(not(windows))]
pub fn wsl_exe_path() -> Result<PathBuf, Wsl2Error> {
    Err(Wsl2Error::new(
        Wsl2ErrorCode::Unimplemented,
        "WSL2 detection is only supported on Windows",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WIN-1・#5439: 印は既存の `WSLENV` の後ろに `/u` つきで足す。空・未設定なら印だけ。
    #[test]
    fn win1_5439_relay_wslenv_keeps_existing_entries() {
        let mark = format!("{WINDOWS_HOST_RELAY_ENV}/u");
        assert_eq!(relay_wslenv(None), OsString::from(&mark));
        assert_eq!(relay_wslenv(Some(OsStr::new(""))), OsString::from(&mark));
        assert_eq!(
            relay_wslenv(Some(OsStr::new("FOO/p:BAR"))),
            OsString::from(format!("FOO/p:BAR:{mark}"))
        );
    }

    /// WIN-1・ERR-1: 引用符・バックスラッシュ・空白・空の引数は std のエスケープ後の長さで数える。
    #[test]
    fn command_line_len_counts_escapes() {
        // "p" a\"b c\\\\\" "x y\\" "" ab と NUL
        let argv = ["a\"b", "c\\\\\"", "x y\\", "", "ab"];
        assert_eq!(
            command_line_len(Path::new("p"), &argv),
            3 + 5 + 8 + 8 + 3 + 3 + 1
        );
    }

    /// WIN-1・ERR-1: 中継・問い合わせとも 32767 字ちょうどは長さで拒否せず、1 字超えると INVALID_ARGUMENT
    /// （ディストリ名に `"` を含む）。
    #[test]
    fn command_line_limit_boundary_with_escaped_distro() {
        let program = Path::new("/nonexistent/wsl.exe");
        let distro = DistroName::parse(&"\"".repeat(MAX_DISTRO_NAME_LEN)).unwrap();
        // "/nonexistent/wsl.exe"(22) -d(3) \"×128(257) --exec(7) /g(3) NUL(1)
        let base = 22 + 3 + 257 + 7 + 3 + 1;
        assert_eq!(
            command_line_len(program, &["-d", distro.as_str(), "--exec", "/g"]),
            base
        );
        let fill = |total: usize| -> Vec<OsString> {
            let rem = total - base;
            let n = rem.div_ceil(MAX_RELAY_ARG_LEN + 1);
            (0..n)
                .map(|i| "a".repeat(rem / n - 1 + usize::from(i < rem % n)).into())
                .collect()
        };
        let too_long = "arguments exceed the Windows command line limit";
        let at = exec_in_guest_with_program(
            program,
            &distro,
            "/g",
            &fill(MAX_COMMAND_LINE),
            Duration::from_secs(1),
            None,
        );
        assert!(!matches!(&at, Err(e) if e.message() == too_long), "{at:?}");
        let e = exec_in_guest_with_program(
            program,
            &distro,
            "/g",
            &fill(MAX_COMMAND_LINE + 1),
            Duration::from_secs(1),
            None,
        )
        .unwrap_err();
        assert_eq!(e.code(), Wsl2ErrorCode::InvalidArgument);
        assert_eq!(e.message(), too_long);
        // 出力を回収する問い合わせも同じ上限で、起動の前に断る。
        let query = |total: usize| {
            let owned: Vec<String> = fill(total)
                .into_iter()
                .map(|a| a.into_string().unwrap())
                .collect();
            let args: Vec<&str> = owned.iter().map(String::as_str).collect();
            query_guest_with_program(program, &distro, "/g", &args, Duration::from_secs(1))
        };
        let at = query(MAX_COMMAND_LINE);
        assert!(!matches!(&at, Err(e) if e.message() == too_long), "{at:?}");
        let e = query(MAX_COMMAND_LINE + 1).unwrap_err();
        assert_eq!(e.code(), Wsl2ErrorCode::InvalidArgument);
        assert_eq!(e.message(), too_long);
    }

    fn ver() -> WslVersionInfo {
        WslVersionInfo {
            wsl_version: "2.1.5.0".into(),
            kernel_version: "5.15.146.1-2".into(),
            windows_version: None,
        }
    }

    fn distro(version: WslMajorVersion) -> WslDistro {
        WslDistro {
            name: "Ubuntu".into(),
            state: DistroState::Running,
            version,
            is_default: true,
        }
    }

    /// WIN-1・ERR-1: WSL2 のディストリがなければ案内つきの FAILED_PRECONDITION。
    #[test]
    fn evaluate_requires_v2_distro() {
        let e = evaluate(ver(), vec![distro(WslMajorVersion::V1)]).unwrap_err();
        assert_eq!(e.code(), Wsl2ErrorCode::FailedPrecondition);
        assert!(e.message().contains("wsl --install"), "{}", e.message());
        let e = evaluate(ver(), vec![]).unwrap_err();
        assert_eq!(e.code(), Wsl2ErrorCode::FailedPrecondition);
        let s = evaluate(ver(), vec![distro(WslMajorVersion::V2)]).unwrap();
        assert!(s.has_wsl2_distro());
        assert_eq!(s.distros.len(), 1);
    }

    /// WIN-1: 起動可能でない状態（Installing 等）の V2 のみなら失敗し、Stopped は成功する。
    #[test]
    fn evaluate_requires_usable_state() {
        for st in [
            DistroState::Installing,
            DistroState::Uninstalling,
            DistroState::Converting,
            DistroState::Other("Foo".into()),
        ] {
            let mut d = distro(WslMajorVersion::V2);
            d.state = st;
            let e = evaluate(ver(), vec![d]).unwrap_err();
            assert_eq!(e.code(), Wsl2ErrorCode::FailedPrecondition);
        }
        let mut d = distro(WslMajorVersion::V2);
        d.state = DistroState::Stopped;
        assert!(evaluate(ver(), vec![d]).is_ok());
    }

    /// WIN-1: 0 件の識別子は終了コード 0 でも空の一覧になり、他の失敗識別子の併記は失敗のまま。
    #[test]
    fn interpret_list_no_distro_on_success() {
        let cap = |success: bool, out: &str| run::Captured {
            success,
            code: Some(if success { 0 } else { 1 }),
            stdout: out.as_bytes().to_vec(),
            stderr: Vec::new(),
        };
        let msg = "Wsl/Service/WSL_E_DEFAULT_DISTRO_NOT_FOUND";
        assert_eq!(interpret_list(&cap(true, msg)).unwrap(), Vec::new());
        assert_eq!(interpret_list(&cap(false, msg)).unwrap(), Vec::new());
        let mixed = format!("{msg}\nE_ACCESSDENIED 0x80070005");
        assert!(interpret_list(&cap(true, &mixed)).is_err());
        // HRESULT を伴わない別の識別子の併記も失敗のまま（空の一覧にしない。ERR-1）。
        let denied = format!("{msg}\nError code: Wsl/Service/E_ACCESSDENIED");
        let e = interpret_list(&cap(false, &denied)).unwrap_err();
        assert_eq!(e.code(), Wsl2ErrorCode::PermissionDenied);
        assert!(interpret_list(&cap(true, &denied)).is_err());
    }

    /// WIN-1・ERR-1: 正常終了の一覧は先に解析するので、エラー識別子と同じ名前のディストリも一覧に
    /// 残る。正常終了でも一覧として読めない出力のアクセス拒否・無効は構造化エラーになる。
    #[test]
    fn success_list_is_parsed_before_classification() {
        let cap = |out: &str| run::Captured {
            success: true,
            code: Some(0),
            stdout: out.as_bytes().to_vec(),
            stderr: Vec::new(),
        };
        let list = "  NAME                              STATE      VERSION\n* WSL_E_DEFAULT_DISTRO_NOT_FOUND    Running    2\n";
        let d = interpret_list(&cap(list)).unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].name, "WSL_E_DEFAULT_DISTRO_NOT_FOUND");
        assert_eq!(d[0].state, DistroState::Running);
        assert!(d[0].is_usable_wsl2());

        let denied = "Error code: Wsl/Service/E_ACCESSDENIED\n";
        let e = interpret_list(&cap(denied)).unwrap_err();
        assert_eq!(e.code(), Wsl2ErrorCode::PermissionDenied);
        assert_eq!(
            e.message(),
            "wsl.exe -l -v failed: access denied (exit code 0). Output: Error code: Wsl/Service/E_ACCESSDENIED "
        );
        let e = interpret_version(&cap(denied)).unwrap_err();
        assert_eq!(e.code(), Wsl2ErrorCode::PermissionDenied);
        let disabled = "Error code: Wsl/WSL_E_WSL_OPTIONAL_COMPONENT_REQUIRED\n";
        let e = interpret_list(&cap(disabled)).unwrap_err();
        assert_eq!(e.code(), Wsl2ErrorCode::FailedPrecondition);
        assert!(e.message().contains("wsl --install"));
        // 識別子のない未知の出力は解析エラーのまま。
        let e = interpret_list(&cap("hello\n")).unwrap_err();
        assert_eq!(e.code(), Wsl2ErrorCode::DataLoss);
    }

    /// ERR-1・REPAIR-5: 正常終了の出力が上限超過（行長 1024 バイト超）なら、無効・アクセス拒否・0 件の
    /// 識別子を含んでいても RESOURCE_EXHAUSTED のまま返す（識別子による再分類は DATA_LOSS に限る）。
    #[test]
    fn resource_exhausted_is_not_reclassified() {
        let cap = |out: String| run::Captured {
            success: true,
            code: Some(0),
            stdout: out.into_bytes(),
            stderr: Vec::new(),
        };
        let long = "x".repeat(1025);
        for id in [
            "Wsl/WSL_E_WSL_OPTIONAL_COMPONENT_REQUIRED",
            "Wsl/Service/E_ACCESSDENIED",
            "Wsl/WSL_E_DEFAULT_DISTRO_NOT_FOUND",
        ] {
            let out = cap(format!("{long}\nError code: {id}\n"));
            let e = interpret_list(&out).unwrap_err();
            assert_eq!(e.code(), Wsl2ErrorCode::ResourceExhausted, "{id}");
            assert_eq!(e.message(), "output line exceeded the length limit");
            let e = interpret_version(&out).unwrap_err();
            assert_eq!(e.code(), Wsl2ErrorCode::ResourceExhausted, "{id}");
        }
    }

    /// ERR-1: 起動後に WSL が返したアクセス拒否は、起動時の権限不足と同じ PERMISSION_DENIED になる。
    #[test]
    fn access_denied_is_permission_denied() {
        let out = run::Captured {
            success: false,
            code: Some(-1),
            stdout: Vec::new(),
            stderr: b"Access is denied.\r\nError code: Wsl/Service/E_ACCESSDENIED\r\n".to_vec(),
        };
        let e = interpret_version(&out).unwrap_err();
        assert_eq!(e.code(), Wsl2ErrorCode::PermissionDenied);
        assert_eq!(
            e.message(),
            "wsl.exe --version failed: access denied (exit code -1). Output: Access is denied. Error code: Wsl/Service/E_ACCESSDENIED "
        );
        let e = interpret_list(&out).unwrap_err();
        assert_eq!(e.code(), Wsl2ErrorCode::PermissionDenied);
        assert!(
            e.message()
                .starts_with("wsl.exe -l -v failed: access denied (exit code -1).")
        );
    }

    /// REPAIR-5・ERR-1: 0 や過大なタイムアウトは INVALID_ARGUMENT。
    #[test]
    fn invalid_timeout_rejected() {
        let p = Path::new("unused");
        for t in [
            Duration::ZERO,
            Duration::from_micros(1),
            Duration::from_nanos(999_999),
            Duration::from_secs(300) + Duration::from_nanos(1),
            Duration::from_secs(301),
        ] {
            let e = query_version_with_program(p, t).unwrap_err();
            assert_eq!(e.code(), Wsl2ErrorCode::InvalidArgument, "{t:?}");
            assert_eq!(e.message(), "timeout must be between 1ms and 300s");
            let e = list_distros_with_program(p, t).unwrap_err();
            assert_eq!(e.code(), Wsl2ErrorCode::InvalidArgument, "{t:?}");
        }
        // 両端（1ms・300s）は受け付ける。
        assert_eq!(check_timeout(Duration::from_millis(1)), Ok(()));
        assert_eq!(check_timeout(Duration::from_secs(300)), Ok(()));
        assert_eq!(MIN_WSL_TIMEOUT, Duration::from_millis(1));
    }

    /// WIN-1: 存在しないプログラムは NOT_FOUND（案内つき）。
    #[test]
    fn missing_program_is_not_found() {
        let p = Path::new("/nonexistent/fandhe/wsl-does-not-exist");
        let e = query_version_with_program(p, Duration::from_secs(5)).unwrap_err();
        assert_eq!(e.code(), Wsl2ErrorCode::NotFound);
        assert!(e.message().contains("wsl --install"));
    }

    /// Windows 以外では UNIMPLEMENTED。
    #[cfg(not(windows))]
    #[test]
    fn non_windows_is_unimplemented() {
        assert_eq!(
            detect(DEFAULT_WSL_TIMEOUT).unwrap_err().code(),
            Wsl2ErrorCode::Unimplemented
        );
    }

    /// ERR-1: code 文字列と Display の具体値。
    #[test]
    fn error_display() {
        let e = Wsl2Error::new(Wsl2ErrorCode::Timeout, "slow");
        assert_eq!(e.to_string(), "TIMEOUT: slow");
        assert_eq!(Wsl2ErrorCode::DataLoss.as_str(), "DATA_LOSS");
    }
}

//! 起動引数の解析と socket パスの解決（TASK-115.1・#385・MAC-1・PLUG-1）。
//!
//! 呼び出し元は `main.rs` のみ。解決順は 1) `--socket <PATH>`（`--socket=<PATH>` 可）、
//! 2) 環境変数 `PLUGIN_SOCKET_ENV`（core の起動経路が設定する既存契約）、
//! 3) 既定 `RuntimeDir::from_env()` 配下の [`DEFAULT_SOCKET_NAME`]。
//!
//! 本モジュールは socket を開かない（bind も connect もしない）。解決したパスは検証済みの絶対パスで、
//! `main.rs` が `UdsStream::connect`（core が bind 済みの listener へ接続する既存契約）に使う。`sun_path` 長は既定パスを
//! `RuntimeDir::socket_path`、明示パスを本モジュールの `validate_explicit` が検証する。
//! 明示パスの配置ディレクトリの検証（所有者・権限・symlink。PLUG-12）は bind 側（core の `UdsListener::bind`）、
//! 接続時の server peer 検証は `UdsStream::connect` の責務である（TASK-115.4・#388）。
//!
//! `--share-root`・`--console-log-dir`（MAC-4・#2281）は create が使う共有ルートとコンソールログの置き場所で、
//! 既定値を持たない。ここでは形（絶対・`..` なし・NUL なし）だけを確かめる。実在の検査は `main.rs` が
//! 接続の前に [`share_spec`] と [`check_console_log_dir`] で行う（誤りは終了コード 2）。
//!
//! 引数・環境変数は untrusted な外部入力として扱い、件数・合計バイト数を上限検証する。
//! エラーメッセージへ入力値は転記しない（固定文言。ログ行の偽装・情報漏えいの防止）。

use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

use fandhe_container_platform_macos::guest_mount::GuestMountPoint;
use fandhe_container_platform_macos::virtiofs::{
    ShareAccess, SharedDirectoryPath, VirtiofsShareSpec, VirtiofsSharesSpec, VirtiofsTag,
};
use fandhe_container_plugin::{
    PLUGIN_ARGS_MAX_BYTES, PLUGIN_ARGS_MAX_COUNT, PLUGIN_SOCKET_ENV, PluginError, PluginErrorCode,
    RuntimeDir,
};

/// socket パスを明示する起動フラグ。
pub const SOCKET_FLAG: &str = "--socket";

/// 共有ルートを指定する起動フラグ（MAC-4）。
pub const SHARE_ROOT_FLAG: &str = "--share-root";

/// コンソールログの置き場所を指定する起動フラグ（MAC-1・MAC-4）。
pub const CONSOLE_LOG_DIR_FLAG: &str = "--console-log-dir";

/// 共有ルートの virtiofs タグ。
pub const SHARE_ROOT_TAG: &str = "bundles";

/// 共有ルートのゲスト側の置き場所（`/mnt/fandhe/<タグ>`）。
pub const SHARE_ROOT_GUEST_MOUNT: &str = "/mnt/fandhe/bundles";

/// 既定の socket 名（暫定・spec 未規定。`PLUGIN_SOCKET_ENV` と同じく spec 確定時に見直す）。
pub const DEFAULT_SOCKET_NAME: &str = "plugin-macos.sock";

/// socket パスの出所。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketPathSource {
    /// 起動引数 `--socket`。
    Argument,
    /// 環境変数 `PLUGIN_SOCKET_ENV`。
    Environment,
    /// runtime directory 既定。
    RuntimeDirDefault,
}

impl SocketPathSource {
    /// 構造化ログ用の固定文字列。
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Argument => "argument",
            Self::Environment => "environment",
            Self::RuntimeDirDefault => "runtime_dir_default",
        }
    }
}

/// 解決済みの起動設定。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupConfig {
    socket_path: PathBuf,
    source: SocketPathSource,
    share_root: Option<PathBuf>,
    console_log_dir: Option<PathBuf>,
}

impl StartupConfig {
    /// 検証済みの socket 絶対パス。
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// パスの出所。
    pub fn source(&self) -> SocketPathSource {
        self.source
    }

    /// `--share-root` の値（形だけ検証済み）。
    pub fn share_root(&self) -> Option<&Path> {
        self.share_root.as_deref()
    }

    /// `--console-log-dir` の値（形だけ検証済み）。
    pub fn console_log_dir(&self) -> Option<&Path> {
        self.console_log_dir.as_deref()
    }
}

/// 解析済みの起動引数。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StartupArgs {
    /// `--socket` の値（未検証。検証は [`resolve_socket_path`]）。
    pub socket: Option<PathBuf>,
    /// `--share-root` の値（未検証。検証は [`resolve_socket_path`]）。
    pub share_root: Option<PathBuf>,
    /// `--console-log-dir` の値（未検証。検証は [`resolve_socket_path`]）。
    pub console_log_dir: Option<PathBuf>,
}

/// 引数解析の結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// `--help`。
    Help,
    /// 通常起動。
    Run(StartupArgs),
}

/// [`run`] の正常終了の種別（TASK-115.2 で `Ready` を追加）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunOutcome {
    /// 使用法の表示を要求された（呼び出し側が [`usage`] を出す）。
    HelpPrinted,
    /// 起動設定を解決できた。呼び出し側（`main.rs`）が socket へ接続して
    /// `frame_loop::serve_typed_until` を駆動する（本モジュールは socket を開かない）。
    Ready(StartupConfig),
}

fn invalid(msg: &str) -> PluginError {
    PluginError::new(PluginErrorCode::InvalidArgument, msg)
}

/// 使用法の文字列。
pub fn usage() -> &'static str {
    "usage: fandhe-container-plugin-macos [--socket <ABSOLUTE_PATH>] [--share-root <ABSOLUTE_DIR>] \
     [--console-log-dir <ABSOLUTE_DIR>] [--help]\n"
}

/// 値を取る起動フラグ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flag {
    Socket,
    ShareRoot,
    ConsoleLogDir,
}

impl Flag {
    const ALL: [Self; 3] = [Self::Socket, Self::ShareRoot, Self::ConsoleLogDir];

    fn name(self) -> &'static str {
        match self {
            Self::Socket => SOCKET_FLAG,
            Self::ShareRoot => SHARE_ROOT_FLAG,
            Self::ConsoleLogDir => CONSOLE_LOG_DIR_FLAG,
        }
    }

    /// 重複・空値・欠落の固定文言（入力値を含めない）。
    fn messages(self) -> [&'static str; 3] {
        match self {
            Self::Socket => [
                "duplicate --socket",
                "empty value for --socket",
                "missing value for --socket",
            ],
            Self::ShareRoot => [
                "duplicate --share-root",
                "empty value for --share-root",
                "missing value for --share-root",
            ],
            Self::ConsoleLogDir => [
                "duplicate --console-log-dir",
                "empty value for --console-log-dir",
                "missing value for --console-log-dir",
            ],
        }
    }

    fn slot(self, a: &mut StartupArgs) -> &mut Option<PathBuf> {
        match self {
            Self::Socket => &mut a.socket,
            Self::ShareRoot => &mut a.share_root,
            Self::ConsoleLogDir => &mut a.console_log_dir,
        }
    }
}

/// 起動引数（`argv[0]` を除く）を解析する。
///
/// 件数・合計バイト数を `PLUGIN_ARGS_MAX_*` で上限検証し、未知フラグ・位置引数・
/// 値つきフラグの重複・値の欠落・空値は `InvalidArgument`。
pub fn parse_args<I: IntoIterator<Item = OsString>>(args: I) -> Result<Invocation, PluginError> {
    let mut count = 0usize;
    let mut total = 0usize;
    let mut parsed = StartupArgs::default();
    let mut help = false;
    let mut pending: Option<Flag> = None;
    for arg in args {
        count += 1;
        total = total.saturating_add(arg.len());
        if count > PLUGIN_ARGS_MAX_COUNT || total > PLUGIN_ARGS_MAX_BYTES {
            return Err(invalid("too many or too long arguments"));
        }
        if let Some(flag) = pending.take() {
            set_value(&mut parsed, flag, arg.as_os_str())?;
            continue;
        }
        if arg == OsStr::new("--help") {
            help = true;
        } else if let Some(flag) = Flag::ALL.into_iter().find(|f| arg == OsStr::new(f.name())) {
            pending = Some(flag);
        } else if let Some((flag, v)) = Flag::ALL
            .into_iter()
            .find_map(|f| strip_value_prefix(&arg, f.name()).map(|v| (f, v)))
        {
            set_value(&mut parsed, flag, v)?;
        } else {
            return Err(invalid("unknown argument"));
        }
    }
    if let Some(flag) = pending {
        return Err(invalid(flag.messages()[2]));
    }
    if help {
        return Ok(Invocation::Help);
    }
    Ok(Invocation::Run(parsed))
}

/// `<flag>=<PATH>` 形式の値部分を取り出す。
///
/// unix ではパスが任意のバイト列のため `OsStr` のバイト列で接頭辞を判定し、非 UTF-8 の値も
/// 空白区切り形式と同様に受理する。非 unix は `to_str` で判定する（Windows の
/// 孤立サロゲートを含む値は受理しない。現状 Windows は serving 未対応のため許容）。
fn strip_value_prefix<'a>(arg: &'a OsStr, flag: &str) -> Option<&'a OsStr> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        arg.as_bytes()
            .strip_prefix(flag.as_bytes())
            .and_then(|rest| rest.strip_prefix(b"="))
            .map(OsStr::from_bytes)
    }
    #[cfg(not(unix))]
    {
        arg.to_str()
            .and_then(|s| s.strip_prefix(flag))
            .and_then(|rest| rest.strip_prefix('='))
            .map(OsStr::new)
    }
}

fn set_value(args: &mut StartupArgs, flag: Flag, value: &OsStr) -> Result<(), PluginError> {
    let [duplicate, empty, _] = flag.messages();
    let slot = flag.slot(args);
    if slot.is_some() {
        return Err(invalid(duplicate));
    }
    if value.is_empty() {
        return Err(invalid(empty));
    }
    *slot = Some(PathBuf::from(value));
    Ok(())
}

/// `sockaddr_un.sun_path` の容量（終端 NUL を含むバイト数）。Linux は 108。
/// `fandhe_container_plugin` 内の同名検証（`RuntimeDir::socket_path` が使う）と同じ値で、
/// 同 crate では非公開のためここに持つ（PLUG-2）。
#[cfg(target_os = "linux")]
const SUN_PATH_CAPACITY: usize = 108;
/// macOS・BSD 系は 104。
#[cfg(all(unix, not(target_os = "linux")))]
const SUN_PATH_CAPACITY: usize = 104;

/// `path` が `sun_path` に収まる（終端 NUL を残せる）ことを確認する。非 unix は UDS 長制限なし。
fn check_sun_path_len(path: &Path) -> Result<(), PluginError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if path.as_os_str().as_bytes().len() >= SUN_PATH_CAPACITY {
            return Err(invalid("socket path is too long"));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// 明示パス（引数・環境変数）の検証: 絶対パス・`..` なし・`sun_path` 長以内（PLUG-2）。
fn validate_explicit(path: PathBuf) -> Result<PathBuf, PluginError> {
    let path = validate_shape(
        path,
        [
            "socket path must not contain NUL",
            "socket path must be absolute",
            "socket path must not contain '..'",
        ],
    )?;
    check_sun_path_len(&path)?;
    Ok(path)
}

/// 形の検証: NUL なし・絶対・`..` なし。文言は `msgs` の順（固定文言で入力値を含めない）。
fn validate_shape(path: PathBuf, msgs: [&'static str; 3]) -> Result<PathBuf, PluginError> {
    // NUL を含むパスは OS へ渡せず後段で初めて失敗するため、ここで拒否する。
    // NUL は UTF-8 でも 1 バイトのまま保たれるため lossy 変換で全 OS 共通に検出できる。
    if path.as_os_str().to_string_lossy().contains('\0') {
        return Err(invalid(msgs[0]));
    }
    if !path.is_absolute() {
        return Err(invalid(msgs[1]));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(invalid(msgs[2]));
    }
    Ok(path)
}

/// `--share-root`・`--console-log-dir` の形を検証する（未指定は `None` のまま）。
fn validate_dirs(args: &StartupArgs) -> Result<(Option<PathBuf>, Option<PathBuf>), PluginError> {
    let share_root = args
        .share_root
        .clone()
        .map(|p| {
            validate_shape(
                p,
                [
                    "share root must not contain NUL",
                    "share root must be absolute",
                    "share root must not contain '..'",
                ],
            )
        })
        .transpose()?;
    let console_log_dir = args
        .console_log_dir
        .clone()
        .map(|p| {
            validate_shape(
                p,
                [
                    "console log directory must not contain NUL",
                    "console log directory must be absolute",
                    "console log directory must not contain '..'",
                ],
            )
        })
        .transpose()?;
    Ok((share_root, console_log_dir))
}

/// 共有ルート 1 件の読み取り専用の共有を作る（タグ [`SHARE_ROOT_TAG`]・ゲスト側 [`SHARE_ROOT_GUEST_MOUNT`]）。
///
/// 実在・ディレクトリ・symlink 非経由の検査は `SharedDirectoryPath::try_new` に任せる。失敗は固定文言の
/// `InvalidArgument`（パスを含めない）。
pub fn share_spec(root: &Path) -> Result<VirtiofsSharesSpec, PluginError> {
    let bad = |_| invalid("share root is not a usable directory");
    let share = VirtiofsShareSpec::new(
        VirtiofsTag::try_new(SHARE_ROOT_TAG).map_err(bad)?,
        SharedDirectoryPath::try_new(root).map_err(bad)?,
        ShareAccess::ReadOnly,
    )
    .with_guest_mount(GuestMountPoint::try_new(SHARE_ROOT_GUEST_MOUNT).map_err(bad)?);
    VirtiofsSharesSpec::try_new(vec![share]).map_err(bad)
}

/// コンソールログの置き場所が create で使える状態かを確かめる（MAC-1・#5318）。
///
/// 条件: UTF-8・`.` の要素なし（`SharedDirectoryPath::try_new` と同じく `/` と `\` で区切って見る）・
/// 末尾の区切りを除いたパスが実在するディレクトリ（symlink でない）・unix では所有者が自プロセスの実効 uid で
/// group / other が書けない（`ConsoleLogPath` の親とファイルの検査と同じ基準）。
/// 末尾の `/` を除いてから `symlink_metadata` を呼ぶのは、付いたままだと symlink を辿ってしまうため
/// （`/.` は `.` の要素として先に断る）。
///
/// 起動時に断るのは、create のたびに失敗し続ける設定のまま待ち受けないため。
/// 失敗は固定文言の `InvalidArgument`（パスを含めない）。
pub fn check_console_log_dir(dir: &Path) -> Result<(), PluginError> {
    let Some(text) = dir.to_str() else {
        return Err(invalid("console log directory must be UTF-8"));
    };
    if text.split(['/', '\\']).any(|s| s == ".") {
        return Err(invalid("console log directory must not contain '.'"));
    }
    let trimmed: PathBuf = dir.components().collect();
    let meta = match std::fs::symlink_metadata(&trimmed) {
        Ok(m) if m.file_type().is_dir() => m,
        _ => return Err(invalid("console log directory is not a usable directory")),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        console_log_dir_owner_ok(
            meta.uid(),
            meta.mode(),
            fandhe_container_platform_macos::effective_uid(),
        )?;
    }
    #[cfg(not(unix))]
    let _ = meta;
    Ok(())
}

/// 所有者が `euid` で、group / other の書き込みビットが無いこと（起動時の置き場所の検査）。
#[cfg(unix)]
fn console_log_dir_owner_ok(uid: u32, mode: u32, euid: u32) -> Result<(), PluginError> {
    if uid != euid || mode & 0o022 != 0 {
        return Err(invalid(
            "console log directory must be owned by the plugin user and not writable by group or others",
        ));
    }
    Ok(())
}

/// socket パスを引数 → 環境変数 → 既定の順で解決する。
///
/// 環境と既定を注入できるのはユニットテストでプロセス環境を書き換えないため。
/// 環境変数が設定済みで空の場合は fail-closed で `InvalidArgument`（core が設定した値の
/// 破損を既定パスへ黙って倒さない）。既定側のエラーは握りつぶさずそのまま返す。
pub fn resolve_socket_path(
    args: &StartupArgs,
    env_socket: Option<&OsStr>,
    default: impl FnOnce() -> Result<PathBuf, PluginError>,
) -> Result<StartupConfig, PluginError> {
    let (share_root, console_log_dir) = validate_dirs(args)?;
    let config = |socket_path, source| StartupConfig {
        socket_path,
        source,
        share_root,
        console_log_dir,
    };
    if let Some(p) = &args.socket {
        return Ok(config(
            validate_explicit(p.clone())?,
            SocketPathSource::Argument,
        ));
    }
    if let Some(v) = env_socket {
        if v.len() > PLUGIN_ARGS_MAX_BYTES {
            return Err(invalid("socket path from environment is too long"));
        }
        if v.is_empty() {
            return Err(invalid("empty socket path in environment"));
        }
        return Ok(config(
            validate_explicit(PathBuf::from(v))?,
            SocketPathSource::Environment,
        ));
    }
    Ok(config(default()?, SocketPathSource::RuntimeDirDefault))
}

/// 既定の socket パス（runtime directory を検証・作成する副作用あり。非 unix は `Unimplemented`）。
pub fn default_socket_path() -> Result<PathBuf, PluginError> {
    RuntimeDir::from_env()?.socket_path(DEFAULT_SOCKET_NAME)
}

/// 起動処理本体。
///
/// `--help` は `HelpPrinted`、通常起動はパス解決に成功すると `Ready` を返す。接続と送受信ループは
/// 呼び出し側（`main.rs`・`frame_loop`。TASK-115.2）の責務で、ここでは socket を開かない。
pub fn run<I: IntoIterator<Item = OsString>>(args: I) -> Result<RunOutcome, PluginError> {
    match parse_args(args)? {
        Invocation::Help => Ok(RunOutcome::HelpPrinted),
        Invocation::Run(a) => {
            let env = std::env::var_os(PLUGIN_SOCKET_ENV);
            let config = resolve_socket_path(&a, env.as_deref(), default_socket_path)?;
            Ok(RunOutcome::Ready(config))
        }
    }
}

#[cfg(test)]
mod tests {
    //! PLUG-1・MAC-1・TASK-115.1 の受け入れ条件（AC-2）を具体値で照合する。
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }
    fn abs(name: &str) -> PathBuf {
        std::env::temp_dir().join("dir").join(name)
    }
    fn no_default() -> Result<PathBuf, PluginError> {
        Err(PluginError::new(PluginErrorCode::Internal, "unused"))
    }
    fn parse_run(v: Vec<OsString>) -> StartupArgs {
        match parse_args(v).unwrap() {
            Invocation::Run(a) => a,
            Invocation::Help => panic!("unexpected help"),
        }
    }
    fn code<T: std::fmt::Debug>(r: Result<T, PluginError>) -> PluginErrorCode {
        r.unwrap_err().code()
    }

    #[test]
    fn socket_flag_space_form() {
        let p = abs("a.sock");
        let a = parse_run(vec![OsString::from("--socket"), p.clone().into_os_string()]);
        let c = resolve_socket_path(&a, None, no_default).unwrap();
        assert_eq!(c.socket_path(), p.as_path());
        assert_eq!(c.source(), SocketPathSource::Argument);
    }

    #[test]
    fn socket_flag_equals_form() {
        let p = abs("a.sock");
        let mut s = OsString::from("--socket=");
        s.push(p.as_os_str());
        let a = parse_run(vec![s]);
        let c = resolve_socket_path(&a, None, no_default).unwrap();
        assert_eq!(c.socket_path(), p.as_path());
    }

    #[test]
    fn env_used_when_no_argument() {
        let p = abs("e.sock");
        let c =
            resolve_socket_path(&StartupArgs::default(), Some(p.as_os_str()), no_default).unwrap();
        assert_eq!(c.socket_path(), p.as_path());
        assert_eq!(c.source(), SocketPathSource::Environment);
    }

    #[test]
    fn argument_wins_over_env() {
        let a = StartupArgs {
            socket: Some(abs("a.sock")),
            ..Default::default()
        };
        let e = abs("e.sock");
        let c = resolve_socket_path(&a, Some(e.as_os_str()), no_default).unwrap();
        assert_eq!(c.socket_path(), abs("a.sock").as_path());
        assert_eq!(c.source(), SocketPathSource::Argument);
    }

    #[test]
    fn default_used_when_nothing_given() {
        let d = abs(DEFAULT_SOCKET_NAME);
        let d2 = d.clone();
        let c = resolve_socket_path(&StartupArgs::default(), None, move || Ok(d2)).unwrap();
        assert_eq!(c.socket_path(), d.as_path());
        assert_eq!(c.source(), SocketPathSource::RuntimeDirDefault);
    }

    #[test]
    fn relative_and_parent_paths_rejected() {
        let rel = StartupArgs {
            socket: Some(PathBuf::from("rel.sock")),
            ..Default::default()
        };
        assert_eq!(
            code(resolve_socket_path(&rel, None, no_default)),
            PluginErrorCode::InvalidArgument
        );
        let dd = StartupArgs {
            socket: Some(abs("x").join("..").join("a.sock")),
            ..Default::default()
        };
        assert_eq!(
            code(resolve_socket_path(&dd, None, no_default)),
            PluginErrorCode::InvalidArgument
        );
        let env = OsString::from("rel.sock");
        assert_eq!(
            code(resolve_socket_path(
                &StartupArgs::default(),
                Some(env.as_os_str()),
                no_default
            )),
            PluginErrorCode::InvalidArgument
        );
        assert_eq!(
            code(resolve_socket_path(
                &StartupArgs::default(),
                Some(OsStr::new("")),
                no_default
            )),
            PluginErrorCode::InvalidArgument
        );
    }

    #[test]
    fn malformed_arguments_rejected() {
        for v in [
            os(&["--socket"]),
            os(&["--socket="]),
            os(&["--socket", ""]),
            os(&["--socket", "/a", "--socket", "/b"]),
            os(&["--bogus"]),
            os(&["positional"]),
        ] {
            assert_eq!(code(parse_args(v)), PluginErrorCode::InvalidArgument);
        }
    }

    #[test]
    fn argument_limits_enforced() {
        let many = vec![OsString::from("--help"); PLUGIN_ARGS_MAX_COUNT + 1];
        assert_eq!(code(parse_args(many)), PluginErrorCode::InvalidArgument);
        let long = vec![OsString::from("a".repeat(PLUGIN_ARGS_MAX_BYTES + 1))];
        assert_eq!(code(parse_args(long)), PluginErrorCode::InvalidArgument);
    }

    #[cfg(unix)]
    fn path_of_len(n: usize) -> PathBuf {
        let mut s = String::from("/");
        s.push_str(&"a".repeat(n - 1));
        PathBuf::from(s)
    }

    /// PLUG-2: NUL を含む明示パス（引数・環境変数）は `InvalidArgument` で拒否する。
    #[test]
    fn explicit_path_with_nul_is_rejected() {
        let mut p = abs("a.sock").into_os_string();
        p.push("\0x");
        let a = StartupArgs {
            socket: Some(PathBuf::from(p.clone())),
            ..Default::default()
        };
        assert_eq!(
            code(resolve_socket_path(&a, None, no_default)),
            PluginErrorCode::InvalidArgument
        );
        assert_eq!(
            code(resolve_socket_path(
                &StartupArgs::default(),
                Some(p.as_os_str()),
                no_default
            )),
            PluginErrorCode::InvalidArgument
        );
    }

    /// PLUG-2: 明示パスも `sun_path` 容量 - 1 は許可し、容量ちょうどは拒否する。
    #[cfg(unix)]
    #[test]
    fn explicit_path_sun_path_boundary() {
        let ok = path_of_len(SUN_PATH_CAPACITY - 1);
        let a = StartupArgs {
            socket: Some(ok.clone()),
            ..Default::default()
        };
        assert_eq!(
            resolve_socket_path(&a, None, no_default)
                .unwrap()
                .socket_path(),
            ok.as_path()
        );
        let long = path_of_len(SUN_PATH_CAPACITY);
        let a = StartupArgs {
            socket: Some(long.clone()),
            ..Default::default()
        };
        assert_eq!(
            code(resolve_socket_path(&a, None, no_default)),
            PluginErrorCode::InvalidArgument
        );
        assert_eq!(
            code(resolve_socket_path(
                &StartupArgs::default(),
                Some(long.as_os_str()),
                no_default
            )),
            PluginErrorCode::InvalidArgument
        );
    }

    /// 非 UTF-8 のパスは `--socket=` 形式でも空白区切り形式と同様に受理する。
    #[cfg(unix)]
    #[test]
    fn socket_flag_equals_form_accepts_non_utf8() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let value = b"/tmp/\xff\xfe.sock".to_vec();
        let mut eq = b"--socket=".to_vec();
        eq.extend_from_slice(&value);
        let a = parse_run(vec![OsString::from_vec(eq)]);
        let b = parse_run(vec![
            OsString::from("--socket"),
            OsString::from_vec(value.clone()),
        ]);
        assert_eq!(a, b);
        assert_eq!(
            a.socket.as_deref().map(|p| p.as_os_str().as_bytes()),
            Some(value.as_slice())
        );
    }

    #[test]
    fn help_is_recognized() {
        assert_eq!(parse_args(os(&["--help"])).unwrap(), Invocation::Help);
        assert!(usage().contains("--socket"));
        assert!(usage().contains("--share-root"));
        assert!(usage().contains("--console-log-dir"));
    }

    /// MAC-4: `--share-root`・`--console-log-dir` は両形式で受け、検証済みの値を返す。
    #[test]
    fn mac4_dir_flags_accepted_in_both_forms() {
        let r = abs("share");
        let l = abs("logs");
        let mut eq = OsString::from("--console-log-dir=");
        eq.push(l.as_os_str());
        let a = parse_run(vec![
            OsString::from("--share-root"),
            r.clone().into_os_string(),
            eq,
        ]);
        let c = resolve_socket_path(&a, None, || Ok(abs("d.sock"))).unwrap();
        assert_eq!(c.share_root(), Some(r.as_path()));
        assert_eq!(c.console_log_dir(), Some(l.as_path()));
        let c = resolve_socket_path(&StartupArgs::default(), None, || Ok(abs("d.sock"))).unwrap();
        assert_eq!((c.share_root(), c.console_log_dir()), (None, None));
    }

    /// MAC-4: 重複・空・欠落・相対・`..`・NUL を固定文言で断る（入力値を含めない）。
    #[test]
    fn mac4_dir_flags_rejected_with_fixed_messages() {
        let msg = |r: Result<Invocation, PluginError>| r.unwrap_err().message().to_owned();
        for (flag, name) in [
            ("--share-root", "share root"),
            ("--console-log-dir", "console log directory"),
        ] {
            assert_eq!(
                msg(parse_args(os(&[flag, "/a", flag, "/b"]))),
                format!("duplicate {flag}")
            );
            assert_eq!(
                msg(parse_args(os(&[&format!("{flag}=")]))),
                format!("empty value for {flag}")
            );
            assert_eq!(
                msg(parse_args(os(&[flag]))),
                format!("missing value for {flag}")
            );
            let mut nul = abs("x").into_os_string();
            nul.push("\0y");
            for (value, want) in [
                (OsString::from("rel"), format!("{name} must be absolute")),
                (
                    abs("x").join("..").join("y").into_os_string(),
                    format!("{name} must not contain '..'"),
                ),
                (nul, format!("{name} must not contain NUL")),
            ] {
                let a = parse_run(vec![OsString::from(flag), value]);
                let e = resolve_socket_path(&a, None, || Ok(abs("d.sock"))).unwrap_err();
                assert_eq!(e.code(), PluginErrorCode::InvalidArgument);
                assert_eq!(e.message(), want);
            }
        }
    }

    /// MAC-4: 共有ルートは 1 件・読み取り専用・`/mnt/fandhe/bundles` の共有になる。無いパスは固定文言で断る。
    #[test]
    fn mac4_share_spec_is_single_read_only_share() {
        let dir = std::env::temp_dir().join(format!("fc-startup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.canonicalize().unwrap();
        let spec = share_spec(&root);
        std::fs::remove_dir(&dir).unwrap();
        let spec = spec.unwrap();
        let [s] = spec.shares() else {
            panic!("want exactly one share");
        };
        assert_eq!(s.tag.as_str(), SHARE_ROOT_TAG);
        assert_eq!(s.host_dir.as_path(), root.as_path());
        assert_eq!(s.access, ShareAccess::ReadOnly);
        assert_eq!(
            s.guest_mount.as_ref().map(|m| m.as_str()),
            Some(SHARE_ROOT_GUEST_MOUNT)
        );
        let e = share_spec(&root.join("missing")).unwrap_err();
        assert_eq!(e.code(), PluginErrorCode::InvalidArgument);
        assert_eq!(e.message(), "share root is not a usable directory");
    }

    /// MAC-1・#5318: 置き場所はディレクトリだけを受け、無いパス・ファイル・symlink を固定文言で断る。
    #[test]
    fn mac1_5318_console_log_dir_must_be_real_directory() {
        let dir = std::env::temp_dir().join(format!("fc-startup-log-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        let file = dir.join("file");
        std::fs::write(&file, b"").unwrap();
        let link = dir.join("link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        let ok = check_console_log_dir(&dir);
        let bad: Vec<_> = [dir.join("missing"), file, link]
            .iter()
            .map(|p| check_console_log_dir(p))
            .collect();
        std::fs::remove_dir_all(&dir).unwrap();
        ok.unwrap();
        for e in bad {
            let e = e.unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::InvalidArgument);
            assert_eq!(
                e.message(),
                "console log directory is not a usable directory"
            );
        }
    }

    /// 末尾の `/`・`/.` で symlink を辿らない・`.` の要素・非 UTF-8・所有者と権限を断る（MAC-1・#5319 の指摘）。
    #[cfg(unix)]
    #[test]
    fn mac1_5319_console_log_dir_rejects_trailing_dot_non_utf8_and_loose_mode() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("fc-startup-log2-{}", std::process::id()));
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&real, PermissionsExt::from_mode(0o700)).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let wide = dir.join("wide");
        std::fs::create_dir(&wide).unwrap();
        std::fs::set_permissions(&wide, PermissionsExt::from_mode(0o777)).unwrap();
        let group = dir.join("group");
        std::fs::create_dir(&group).unwrap();
        std::fs::set_permissions(&group, PermissionsExt::from_mode(0o775)).unwrap();
        let with_slash = PathBuf::from(format!("{}/", real.display()));
        let link_slash = PathBuf::from(format!("{}/", link.display()));
        let link_dot = PathBuf::from(format!("{}/.", link.display()));
        let mid_dot = dir.join(".").join("real");
        let non_utf8 = dir.join(OsStr::from_bytes(b"\xff"));
        let ok_plain = check_console_log_dir(&real);
        let ok_slash = check_console_log_dir(&with_slash);
        let got: Vec<_> = [&link_slash, &link_dot, &mid_dot, &non_utf8, &wide, &group]
            .iter()
            .map(|p| check_console_log_dir(p).map_err(|e| (e.code(), e.message().to_owned())))
            .collect();
        std::fs::remove_dir_all(&dir).unwrap();
        ok_plain.unwrap();
        ok_slash.unwrap();
        let inv = PluginErrorCode::InvalidArgument;
        let loose = "console log directory must be owned by the plugin user and not writable by group or others";
        let want = [
            "console log directory is not a usable directory",
            "console log directory must not contain '.'",
            "console log directory must not contain '.'",
            "console log directory must be UTF-8",
            loose,
            loose,
        ];
        for (g, w) in got.into_iter().zip(want) {
            assert_eq!(g, Err((inv, w.to_owned())));
        }
    }

    /// 所有者が実効 uid と違えば断る（実ファイルでは作れないため判定だけを照合。MAC-1・#5319）。
    #[cfg(unix)]
    #[test]
    fn mac1_5319_console_log_dir_owner_must_match_euid() {
        assert!(console_log_dir_owner_ok(501, 0o40700, 501).is_ok());
        assert!(console_log_dir_owner_ok(501, 0o40755, 501).is_ok());
        let e = console_log_dir_owner_ok(0, 0o40700, 501).unwrap_err();
        assert_eq!(e.code(), PluginErrorCode::InvalidArgument);
        assert_eq!(
            e.message(),
            "console log directory must be owned by the plugin user and not writable by group or others"
        );
        assert!(console_log_dir_owner_ok(501, 0o40720, 501).is_err());
        assert!(console_log_dir_owner_ok(501, 0o40702, 501).is_err());
    }

    #[test]
    fn default_error_propagates() {
        let r = resolve_socket_path(&StartupArgs::default(), None, || {
            Err(PluginError::new(PluginErrorCode::Unimplemented, "x"))
        });
        assert_eq!(code(r), PluginErrorCode::Unimplemented);
    }
}

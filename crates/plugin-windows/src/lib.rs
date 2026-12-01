//! fandhe-container-plugin-windows: Windows バックエンド plugin バイナリ（`fandhe-container-platform-windows` の実装を別プロセス化）。
//!
//! 本 crate は lib（起動設定の解決ロジック。本ファイル）と bin（`src/main.rs`。薄い入口）で構成する。
//! バイナリ名 `fandhe-container-plugin-windows` は発見規約の接頭辞に一致する（PLUG-4・PLUG-11）。
//! Windows ホストでは plugin の発見をしない（#1539）。起動経路は windows-execution-layout.md（#1862。2026-11-13 に #2230 で承認）で
//! 決まった: cli が隣の補助の実行ファイルを固定名で起動して中継し（D1）、本 crate はその補助へ作り替える（D2。#4672）。
//! core の入口（docs/design/plugin-backend-wiring.md 4.9）は本 crate を起動しない。
//! 既存契約では socket の絶対パスは `env_clear()` 後に環境変数 [`PLUGIN_SOCKET_ENV`] のみで渡る。
//!
//! # 未実装範囲（REPAIR-3）
//! 起動設定の解決は TASK-116.1（#392）、UDS 接続後のフレーム送受信ループは TASK-116.2（#393）で実装し、本体は #3776 で共有 crate `fandhe-container-plugin::frame_loop` へ移した（[`frame_loop`] は再 export と停止方針の固定のみ）。
//! `ContainerRuntime` アダプタ（#394。[`adapter`]）は create / start / stop を platform-windows へ委譲済みで、
//! ゲスト内ランタイム起動・kill / delete / state・型つき本体は未実装。
//! SIGTERM でのグレースフルシャットダウン（[`sys`]・`frame_loop::serve_until`）と `ping` 応答（[`adapter`]）は実装済み（TASK-116.5・#396）。
//! SIGKILL・猶予超過・Windows ホスト上の終了要求ではマウント残留の余地があり、ゲスト内ランタイムの停止は未実装。実バックエンドは Windows ホスト上で `wsl.exe` を起動して WSL2 を操作する（WIN-1。[`adapter`] 参照）。
//! plugin 境界機構の UDS は現状 unix 限定のため、Windows ホスト上の UDS 経路は #2230 の D2 で廃止を決めた（作り替えは #4672）。
//! 非 unix ビルドでは既定パス解決が `Unimplemented`、非 Windows ビルドでは create が `Unimplemented` となり fail-closed になる。
//!
//! # 暫定契約（spec 未規定）
//! 引数構文 `--socket <path>` / `--socket=<path>` と既定 socket 名 [`DEFAULT_SOCKET_NAME`] は本リポ独自の暫定値。
//! 接続方向は既存契約（core が bind し plugin が connect）の connect 側を #393 で実装した。
//! #395（TASK-116.4）で、plugin 側 bind（listen モード）は導入せず connect 側を維持すると確定した。
//! plugin の接続経路は peer 認証つき `UdsStream::connect`（接続直後に server の peer UID を照合し、不一致は
//! 1 バイトも送らず切断。PLUG-12）のみで、迂回する起動フラグ・環境変数は設けない。bind 側の保護（0700 配置
//! ディレクトリ・stale 判定・accept 時の peer 検証）は core 側 `UdsListener` が担う。discovery 登録は
//! バイナリ名（`fandhe-container-plugin-*`。#392）で満たし、UDS 上の登録 RPC は spec 未規定のため設けない。
//!
//! 対応 ID: TASK-116・PLUG-1・PLUG-4・PLUG-11・PLUG-12・WIN-1・REPAIR-3。

pub mod adapter;
pub mod frame_loop;
pub mod sys;

use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

pub use fandhe_container_plugin::PLUGIN_SOCKET_ENV;
use fandhe_container_plugin::{
    PLUGIN_ARGS_MAX_BYTES, PLUGIN_ARGS_MAX_COUNT, PluginError, PluginErrorCode, RuntimeDir,
};

/// socket パスを指定する起動引数名（暫定構文）。
pub const SOCKET_ARG: &str = "--socket";

/// 既定の socket ファイル名（暫定。spec は plugin 個別の名前を規定していない）。
pub const DEFAULT_SOCKET_NAME: &str = "plugin-windows.sock";

/// socket パスの決定元。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SocketSource {
    /// 起動引数 `--socket`。
    Arg,
    /// 環境変数 [`PLUGIN_SOCKET_ENV`]。
    Env,
    /// 検証済み runtime directory 下の既定名。
    Default,
}

impl SocketSource {
    /// 構造化出力用の機械可読名。
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Arg => "arg",
            Self::Env => "env",
            Self::Default => "default",
        }
    }
}

/// 解決済みの起動設定。bind / connect 前の値であり、`sun_path` 長・配置ディレクトリの
/// 所有者 / 権限・symlink の bind 側検証は core 側 `UdsListener::bind`、接続時の server peer 検証は
/// `UdsStream::connect` の責務（TASK-116.4・#395。ここでは二重実装しない）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StartupConfig {
    socket_path: PathBuf,
    socket_source: SocketSource,
}

impl StartupConfig {
    /// 解決された socket パス。
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// socket パスの決定元。
    pub fn socket_source(&self) -> SocketSource {
        self.socket_source
    }
}

fn invalid(msg: &str) -> PluginError {
    PluginError::new(PluginErrorCode::InvalidArgument, msg)
}

/// 外部入力のパスを検証する（絶対パス・`..` なし・NUL なし・空でない）。メッセージに入力値を含めない。
fn validate_path(value: &OsStr) -> Result<PathBuf, PluginError> {
    if value.is_empty() {
        return Err(invalid("socket path is empty"));
    }
    // NUL を含むパスは UDS の sockaddr_un.sun_path として有効なパスにならない（切り詰め・bind 失敗の原因）。
    // NUL は有効な UTF-8 のため lossy 変換でも保持され、unix / 非 unix の双方で判定できる。
    if value.to_string_lossy().contains('\0') {
        return Err(invalid("socket path must not contain NUL"));
    }
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(invalid("socket path must be absolute"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(invalid("socket path must not contain parent components"));
    }
    Ok(path)
}

/// 起動引数（プログラム名を除く）・環境変数値・既定パス取得関数から起動設定を解決する。
///
/// 優先順位は `--socket` ＞ 環境変数 ＞ 既定。`default_path` は引数・環境変数が無い場合に限り
/// 遅延して呼ぶ（`RuntimeDir::from_env` がディレクトリ作成・残骸掃除の副作用を持つため）。
/// argv / env は untrusted: 件数・合計バイト数の上限（親の spawn 経路と同値）、未知引数・重複・
/// 値欠落・相対パス・`..`・NUL を `InvalidArgument` で拒否する。空の環境変数は未設定扱い。
pub fn resolve_startup<I, F>(
    args: I,
    env_socket: Option<OsString>,
    default_path: F,
) -> Result<StartupConfig, PluginError>
where
    I: IntoIterator<Item = OsString>,
    F: FnOnce() -> Result<PathBuf, PluginError>,
{
    let mut count = 0usize;
    let mut bytes = 0usize;
    let mut from_arg: Option<OsString> = None;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let value = if arg == OsStr::new(SOCKET_ARG) {
            let v = iter.next().ok_or_else(|| invalid("missing socket value"))?;
            count += 2;
            bytes = bytes.saturating_add(arg.len()).saturating_add(v.len());
            v
        } else if let Some(v) = strip_eq_form(&arg) {
            count += 1;
            bytes = bytes.saturating_add(arg.len());
            v
        } else {
            return Err(invalid("unknown argument"));
        };
        if count > PLUGIN_ARGS_MAX_COUNT || bytes > PLUGIN_ARGS_MAX_BYTES {
            return Err(invalid("too many or too large arguments"));
        }
        if from_arg.replace(value).is_some() {
            return Err(invalid("duplicate socket argument"));
        }
    }

    if let Some(v) = from_arg {
        return Ok(StartupConfig {
            socket_path: validate_path(&v)?,
            socket_source: SocketSource::Arg,
        });
    }
    if let Some(v) = env_socket.filter(|v| !v.is_empty()) {
        // 環境変数も untrusted。引数と同じ上限で格納前に拒否する（無制限の長さを保持させない）。
        if v.len() > PLUGIN_ARGS_MAX_BYTES {
            return Err(invalid("socket environment value too large"));
        }
        return Ok(StartupConfig {
            socket_path: validate_path(&v)?,
            socket_source: SocketSource::Env,
        });
    }
    Ok(StartupConfig {
        socket_path: default_path()?,
        socket_source: SocketSource::Default,
    })
}

/// `--socket=<path>` 形式の値部分を返す。接頭辞のみを OS 文字列として判定し、値は `OsString` のまま返す
/// （非 UTF-8 パスを `--socket <path>` 形式と同様に受理するため）。
fn strip_eq_form(arg: &OsStr) -> Option<OsString> {
    let prefix = format!("{SOCKET_ARG}=");
    let prefix = prefix.as_bytes();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let rest = arg.as_bytes().strip_prefix(prefix)?;
        Some(OsString::from_vec(rest.to_vec()))
    }
    #[cfg(not(unix))]
    {
        // 非 unix ではパスを UTF-8（WTF-8）として扱い、UTF-8 に変換できる範囲のみ受理する。
        let s = arg.to_str()?;
        let rest = s.as_bytes().strip_prefix(prefix)?;
        Some(OsString::from(std::str::from_utf8(rest).ok()?))
    }
}

/// 既定 socket パス（検証済み runtime directory 直下。`/tmp` へは落とさない。PLUG-12）。
pub fn default_socket_path() -> Result<PathBuf, PluginError> {
    RuntimeDir::from_env()?.socket_path(DEFAULT_SOCKET_NAME)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn os(s: &str) -> OsString {
        OsString::from(s)
    }

    #[cfg(unix)]
    const ABS: &str = "/run/user/1000/a.sock";
    #[cfg(not(unix))]
    const ABS: &str = "C:\\run\\a.sock";

    fn no_default() -> Result<PathBuf, PluginError> {
        panic!("default must not be called")
    }

    fn code(r: Result<StartupConfig, PluginError>) -> PluginErrorCode {
        match r {
            Err(e) => e.code(),
            Ok(_) => panic!("expected error"),
        }
    }

    #[test]
    fn plug1_arg_both_forms() {
        let c = resolve_startup([os("--socket"), os(ABS)], None, no_default).unwrap();
        assert_eq!(c.socket_path(), Path::new(ABS));
        assert_eq!(c.socket_source(), SocketSource::Arg);
        let c = resolve_startup([os(&format!("--socket={ABS}"))], None, no_default).unwrap();
        assert_eq!(c.socket_path(), Path::new(ABS));
        assert_eq!(c.socket_source(), SocketSource::Arg);
    }

    #[test]
    fn plug1_env_only_and_arg_wins() {
        let c = resolve_startup([], Some(os(ABS)), no_default).unwrap();
        assert_eq!(c.socket_source(), SocketSource::Env);
        let other = if cfg!(unix) {
            "/x/b.sock"
        } else {
            "C:\\x\\b.sock"
        };
        let c = resolve_startup([os("--socket"), os(other)], Some(os(ABS)), no_default).unwrap();
        assert_eq!(c.socket_path(), Path::new(other));
        assert_eq!(c.socket_source(), SocketSource::Arg);
    }

    #[test]
    fn plug1_rejects_nul_in_arg_and_env() {
        let nul = format!("{ABS}\0x");
        assert_eq!(
            code(resolve_startup(
                [os("--socket"), os(&nul)],
                None,
                no_default
            )),
            PluginErrorCode::InvalidArgument
        );
        assert_eq!(
            code(resolve_startup(
                [os(&format!("--socket={nul}"))],
                None,
                no_default
            )),
            PluginErrorCode::InvalidArgument
        );
        assert_eq!(
            code(resolve_startup([], Some(os(&nul)), no_default)),
            PluginErrorCode::InvalidArgument
        );
    }

    #[test]
    fn plug1_default_is_lazy() {
        let calls = Cell::new(0);
        let d = || {
            calls.set(calls.get() + 1);
            Ok(PathBuf::from("/d/plugin-windows.sock"))
        };
        let c = resolve_startup([], Some(os("")), d).unwrap();
        assert_eq!(c.socket_source(), SocketSource::Default);
        assert_eq!(c.socket_path(), Path::new("/d/plugin-windows.sock"));
        assert_eq!(calls.get(), 1);
        let calls0 = Cell::new(0);
        let d0 = || {
            calls0.set(1);
            Ok(PathBuf::new())
        };
        resolve_startup([], Some(os(ABS)), d0).unwrap();
        assert_eq!(calls0.get(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn plug1_eq_form_accepts_non_utf8_path() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let mut raw = b"--socket=/run/x/".to_vec();
        raw.extend_from_slice(&[0xff, 0xfe]);
        let c = resolve_startup([OsString::from_vec(raw)], None, no_default).unwrap();
        assert_eq!(c.socket_path().as_os_str().as_bytes(), b"/run/x/\xff\xfe");
        assert_eq!(c.socket_source(), SocketSource::Arg);
    }

    #[test]
    fn plug12_default_error_propagates() {
        let r = resolve_startup([], None, || {
            Err(PluginError::new(PluginErrorCode::Unimplemented, "x"))
        });
        assert_eq!(code(r), PluginErrorCode::Unimplemented);
    }

    #[test]
    fn plug12_rejects_invalid_inputs() {
        let cases: Vec<Vec<OsString>> = vec![
            vec![os("--socket"), os("rel/a.sock")],
            vec![os("--socket"), os("/a/../b.sock")],
            vec![os("--socket"), os("")],
            vec![os("--socket=")],
            vec![os("--socket")],
            vec![os("--bogus")],
            vec![os("--socket"), os(ABS), os("--socket"), os(ABS)],
            (0..=PLUGIN_ARGS_MAX_COUNT).map(|_| os("--bogus")).collect(),
            vec![
                os("--socket"),
                os(&format!("/{}", "a".repeat(PLUGIN_ARGS_MAX_BYTES))),
            ],
        ];
        for args in cases {
            assert_eq!(
                code(resolve_startup(args, None, no_default)),
                PluginErrorCode::InvalidArgument
            );
        }
        assert_eq!(
            code(resolve_startup([], Some(os("rel.sock")), no_default)),
            PluginErrorCode::InvalidArgument
        );
        // 環境変数値にも長さ上限を適用する（上限ちょうどは受理、超過は拒否）。
        let big = format!("/{}", "a".repeat(PLUGIN_ARGS_MAX_BYTES));
        assert_eq!(
            code(resolve_startup([], Some(os(&big)), no_default)),
            PluginErrorCode::InvalidArgument
        );
    }

    #[test]
    fn plug12_error_message_has_no_input_value() {
        let e =
            resolve_startup([os("--socket"), os("secret-rel/x")], None, no_default).unwrap_err();
        assert_eq!(e.message(), "socket path must be absolute");
    }
}

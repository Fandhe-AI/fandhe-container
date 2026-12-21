//! 管理ディレクトリ・`PATH`（opt-in）からの plugin 候補探索（TASK-109.1・TASK-109.2・PLUG-4・PLUG-11・MS-3）。
//!
//! # 役割と呼び出し元
//!
//! core が plugin バイナリを発見・登録する機構（TASK-109）の入口。既定の管理ディレクトリ
//! （system / user）を走査し、`fandhe-container-plugin-*` の命名規約に合うファイルを **候補**
//! として列挙するだけを担う（`PATH` 探索の opt-in と警告ログを含む。TASK-109.2）。
//! レジストリ（同名候補の優先順位・登録。TASK-109.3。[`registry`] 子モジュール）と信頼性検証
//! （TASK-122・PLUG-11）が戻り値を入力に使う。`fandhe-container-plugin`（境界機構）には依存しない。
//!
//! # 契約
//!
//! - 返す [`PluginCandidate`] は **未検証** である。所有者・権限ビット・許可済みハッシュの照合は
//!   行っておらず、このまま実行・登録してはならない（PLUG-11。検証は TASK-122。所有者・モードは
//!   [`crate::plugin_trust`]〔TASK-122.1〕が担う）
//! - 走査から検証・登録までの間にファイルは差し替わり得る（TOCTOU）。登録側は検証時に
//!   再 stat・ハッシュ照合する前提で、本モジュールの結果を信頼の根拠にしない
//! - symlink は辿らず [`PluginFileKind::Symlink`] として記録する。実体への検証は TASK-122 の責務。
//!   ファイルの中身は読まず、実行ビットも見ない
//! - `PATH` は既定で探索しない。環境変数 [`PATH_SEARCH_ENV`]`=1` または呼び出し側が渡す
//!   [`PathSearchPolicy::Enabled`] の opt-in があるときだけ探索し、`PATH` 上で見つけた候補 1 件
//!   ごとに警告ログ 1 行を出す（[`PathSearchWarning`]）。**`PATH` 由来の候補は登録しない**
//!   （#2231 の決定 (7)。登録側は [`DiscoveryReport::registry_without_path`] でレジストリを作り、
//!   `PluginDirKind::Path` の候補を除く。警告は報告に残る。残った候補はスコープごとの一覧
//!   〔[`ScopedAllowlists`]〕で照合する。設計は `docs/design/plugin-hash-allowlist.md`）。
//!   CLI は macOS・Windows で `--plugin-path-search` のとき `PathSearchPolicy::Enabled` を
//!   [`DiscoveryOptions`] 経由で渡す（TASK-79・REPAIR-3）
//! - 探索先ディレクトリが存在しない場合はエラーにせず候補なしとする。それ以外の I/O エラーは
//!   握りつぶさず返す（fail-closed）。system と user に同名があれば両方返し、優先順位・重複解決は
//!   [`registry`] の責務（レジストリ自体は origin を区別しない）
//! - 許可済みハッシュ一覧の既定の置き場所（[`default_allowlist_paths`]。I2）は各探索先の直下の
//!   [`ALLOWLIST_FILE_NAME`]。固定パスのみで上書きの経路は無い（#2231 の決定 (1)・(3)）
//!
//! # 対応 OS
//!
//! - Linux: system は `/usr/libexec/fandhe-container/plugins`、user は XDG Base Directory の
//!   `<XDG_DATA_HOME>/fandhe-container/plugins`、未設定なら
//!   `<HOME>/.local/share/fandhe-container/plugins`
//! - macOS（#1539 のオーナー判断）: system は `/usr/local/libexec/fandhe-container/plugins`、
//!   user は絶対パスの `XDG_DATA_HOME` があれば `<XDG_DATA_HOME>/fandhe-container/plugins`、無ければ絶対パスの
//!   `HOME` から `<HOME>/Library/Application Support/fandhe-container/plugins`。信頼性検証は実装済み
//!   （所有者・モード・全祖先・symlink 実体・拡張 ACL。`plugin_trust`）。`/usr/local` がグループ書き込み可の環境
//!   （古い Homebrew 等）では祖先検査で `GroupOrOtherWritable` により拒否される。実機での権限の実態は未確認で、
//!   確認先は #1628 の環境。PLUG-11 の macOS の規則は #1539 の決定で spec に入っている
//! - Windows（#1415）: Windows ホストでは plugin の発見も信頼性検証も行わないため空の
//!   探索先一覧を返す（エラーにしない。PLUG-11）
//!
//! 走査関数自体は 3 OS で動く。

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use crate::logging::{LogEvent, LogLevel, LogLine, encode_json_line};
use crate::oci_runtime::OCI_ERROR_MESSAGE_MAX_BYTES;
use crate::sanitize::sanitize_display_bounded;

use crate::traits::{ErrorCode, TraitError};

mod admission;
pub mod registry;

pub use admission::ScopedAllowlists;
pub use registry::{
    MAX_REGISTRY_ENTRIES, PluginRegistry, RegistrationOutcome, RegistrationStatus,
    ShadowedCandidate,
};

/// plugin 実行ファイル名の接頭辞（PLUG-11 の命名規約）。
pub const PLUGIN_NAME_PREFIX: &str = "fandhe-container-plugin-";

/// 1 ディレクトリあたりの走査エントリ数の上限。超過は fail-closed で拒否する（無制限走査の防止）。
pub const MAX_SCANNED_ENTRIES_PER_DIR: usize = 4096;

/// `PATH` 探索時の 1 ディレクトリあたりの走査エントリ数の上限（`/usr/bin` 等は管理ディレクトリ用の
/// 上限を超え得るため別に設ける）。超過は fail-closed で拒否する。
pub const MAX_SCANNED_ENTRIES_PER_PATH_DIR: usize = 65536;

/// 探索全体（管理ディレクトリ + `PATH`）で保持する候補数の上限。超過は切り捨てず fail-closed で
/// 拒否する（多数のディレクトリに名前一致ファイルを置かれた場合の無制限なメモリ確保・警告複製を防ぐ）。
///
/// レジストリの容量 [`MAX_REGISTRY_ENTRIES`] 以下でなければならない（下の const アサートで固定。
/// 発見結果を全件 `PluginRegistry::from_candidates` へ渡しても容量超過に到達しない前提。PLUG-11・REPAIR-12）。
pub const MAX_TOTAL_CANDIDATES: usize = 4096;

// 候補 1 件はレジストリで登録 1 件か shadowed 1 件にしかならず、`PATH` 由来も候補列に残る。
// 候補総数の上限がレジストリ容量を超えると、発見は成功しても登録で `FailedPrecondition` になるため、
// どちらか片方だけの変更をビルドで検出する。
const _: () = assert!(MAX_TOTAL_CANDIDATES <= MAX_REGISTRY_ENTRIES);

/// 発見の走査・レジストリの作成が既定の探索先で返しうるコード（PLUG-11）。
///
/// 読めない探索先は `PermissionDenied`、上限超過は `FailedPrecondition`、その他は `Internal`。
/// core の `BackendOpenError::discovery_failed` が保ち、cli はこの集合で発見の失敗を逆引きする。
/// 走査のソースとの一致は `plug11_5002_discovery_codes_match_scan_sources` が照合する。
pub const DISCOVERY_FAILED_CODES: [ErrorCode; 3] = [
    ErrorCode::PermissionDenied,
    ErrorCode::FailedPrecondition,
    ErrorCode::Internal,
];

/// `PATH` から採用するディレクトリ数の上限。超過は切り捨てず fail-closed で拒否する。
pub const MAX_PATH_SEARCH_DIRS: usize = 256;

/// `PATH` 探索を opt-in する環境変数名。値が厳密に `1` のときだけ有効（PLUG-11）。
pub const PATH_SEARCH_ENV: &str = "FANDHE_CONTAINER_PLUGIN_PATH_SEARCH";

/// `PATH` 候補の警告行 `code` フィールド値（機械可読。ERR 系の流儀）。
pub const PATH_WARNING_CODE: &str = "PLUGIN_PATH_CANDIDATE";

/// `PATH` 候補の警告行 `message` フィールド値（英語固定。名前一致のみでは登録しない旨を明記）。
pub const PATH_WARNING_MESSAGE: &str = "plugin candidate found via PATH search; a name match on PATH alone is not registered (trust verification required)";

/// plugin 名（接頭辞を除いた部分）の最大バイト数。
const MAX_PLUGIN_NAME_LEN: usize = 64;

/// 探索元の区分。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PluginDirKind {
    /// システム全体の管理ディレクトリ。
    System,
    /// ユーザー単位の管理ディレクトリ。
    User,
    /// `PATH` 由来（opt-in 時のみ）。警告を出すだけで登録しない（PLUG-11・#2231 の決定 (7)。
    /// [`DiscoveryReport::registry_without_path`] が除く。モジュール doc の契約を参照）。
    Path,
}

/// `PATH` 探索の可否（bool を避け将来の拡張に備える）。既定は [`PathSearchPolicy::Disabled`]。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PathSearchPolicy {
    /// `PATH` を探索しない（既定）。
    #[default]
    Disabled,
    /// `PATH` を探索し、発見ごとに警告を出す。
    Enabled,
}

impl PathSearchPolicy {
    /// 環境変数値から方針を決める純粋関数。厳密に `1` のときだけ `Enabled`。
    /// 未設定・空・`0`・`true`・前後空白付き・非 UTF-8 などはすべて `Disabled`（fail-closed）。
    pub fn from_env_value(value: Option<&OsStr>) -> Self {
        if value == Some(OsStr::new("1")) {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }

    /// [`PATH_SEARCH_ENV`] を読んで方針を決める。
    pub fn from_env() -> Self {
        Self::from_env_value(std::env::var_os(PATH_SEARCH_ENV).as_deref())
    }
}

/// 探索対象ディレクトリ 1 件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginSearchDir {
    kind: PluginDirKind,
    path: PathBuf,
}

impl PluginSearchDir {
    /// 区分とパスから探索先を作る。
    pub fn new(kind: PluginDirKind, path: PathBuf) -> Self {
        Self { kind, path }
    }

    /// 探索元の区分を返す。
    pub fn kind(&self) -> PluginDirKind {
        self.kind
    }

    /// 探索先のパスを返す。
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// 候補ファイルの種別（`symlink_metadata` 相当。リンクは辿らない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginFileKind {
    /// 通常ファイル。
    File,
    /// シンボリックリンク（リンク先は未解決・未検証）。
    Symlink,
}

/// 命名規約に合う plugin 候補（未検証。モジュール doc の契約を参照）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginCandidate {
    name: String,
    path: PathBuf,
    origin: PluginDirKind,
    file_kind: PluginFileKind,
}

impl PluginCandidate {
    /// 接頭辞（と実行ファイル拡張子）を除いた plugin 名を返す。
    pub fn name(&self) -> &str {
        &self.name
    }

    /// 候補ファイルのパス（探索ディレクトリ + ファイル名）を返す。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 発見元の区分を返す。
    pub fn origin(&self) -> PluginDirKind {
        self.origin
    }

    /// 候補の種別を返す。
    pub fn file_kind(&self) -> PluginFileKind {
        self.file_kind
    }
}

/// ファイル名が命名規約に合えば plugin 名を返す純粋関数。
///
/// `exe_suffix` が空でなければ末尾から除去する（Windows の `.exe`。無ければ除外）。名前部分は
/// 1〜64 バイトの ASCII 英小文字・数字・ハイフンで、先頭と末尾がハイフンでないものに限る。
/// 区切り文字や `..` を含み得ないため、パス連結に使っても外へ出られない。
fn plugin_name_from_file_name<'a>(file_name: &'a str, exe_suffix: &str) -> Option<&'a str> {
    let stem = if exe_suffix.is_empty() {
        file_name
    } else {
        file_name.strip_suffix(exe_suffix)?
    };
    let name = stem.strip_prefix(PLUGIN_NAME_PREFIX)?;
    if name.is_empty() || name.len() > MAX_PLUGIN_NAME_LEN {
        return None;
    }
    if name.starts_with('-') || name.ends_with('-') {
        return None;
    }
    let valid = name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    valid.then_some(name)
}

/// 環境値から既定探索先を組み立てる純粋関数（`default_search_dirs` が環境値を渡す）。
///
/// 相対パスの環境値は採用しない（カレントディレクトリ依存の探索を作らない）。
#[cfg(target_os = "linux")]
fn resolve_default_dirs(
    xdg_data_home: Option<OsString>,
    home: Option<OsString>,
) -> Vec<PluginSearchDir> {
    let mut dirs = vec![PluginSearchDir::new(
        PluginDirKind::System,
        Path::new("/usr/libexec")
            .join("fandhe-container")
            .join("plugins"),
    )];
    let absolute = |v: Option<OsString>| v.map(PathBuf::from).filter(|p| p.is_absolute());
    let data_home =
        absolute(xdg_data_home).or_else(|| absolute(home).map(|h| h.join(".local").join("share")));
    if let Some(base) = data_home {
        dirs.push(PluginSearchDir::new(
            PluginDirKind::User,
            base.join("fandhe-container").join("plugins"),
        ));
    }
    dirs
}

/// macOS の既定探索先を組み立てる純粋関数（PLUG-11。#1539 の決定）。
///
/// `resolve_default_dirs`（macOS 版）から呼ばれる。試験で Linux・Windows でも具体値を照合できるよう
/// `test` でもコンパイルする。user の基点は `XDG_DATA_HOME` を優先する。相対パス・
/// 空文字の環境値は採用しない（カレントディレクトリ依存の探索を作らない）。
#[cfg(any(target_os = "macos", test))]
fn resolve_default_dirs_macos(
    xdg_data_home: Option<OsString>,
    home: Option<OsString>,
) -> Vec<PluginSearchDir> {
    let mut dirs = vec![PluginSearchDir::new(
        PluginDirKind::System,
        Path::new("/usr/local/libexec")
            .join("fandhe-container")
            .join("plugins"),
    )];
    let absolute = |v: Option<OsString>| v.map(PathBuf::from).filter(|p| p.is_absolute());
    let data_home = absolute(xdg_data_home)
        .or_else(|| absolute(home).map(|h| h.join("Library").join("Application Support")));
    if let Some(base) = data_home {
        dirs.push(PluginSearchDir::new(
            PluginDirKind::User,
            base.join("fandhe-container").join("plugins"),
        ));
    }
    dirs
}

/// macOS の既定探索先（`resolve_default_dirs_macos` へ委ねる。PLUG-11）。
#[cfg(target_os = "macos")]
fn resolve_default_dirs(
    xdg_data_home: Option<OsString>,
    home: Option<OsString>,
) -> Vec<PluginSearchDir> {
    resolve_default_dirs_macos(xdg_data_home, home)
}

/// Windows ホストでは plugin の発見も信頼性検証も行わないため空を返す（PLUG-11）。
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn resolve_default_dirs(
    _xdg_data_home: Option<OsString>,
    _home: Option<OsString>,
) -> Vec<PluginSearchDir> {
    Vec::new()
}

/// 既定の管理ディレクトリ一覧（system → user の順）を返す。
pub fn default_search_dirs() -> Vec<PluginSearchDir> {
    resolve_default_dirs(std::env::var_os("XDG_DATA_HOME"), std::env::var_os("HOME"))
}

/// 許可済みハッシュ一覧のファイル名（PLUG-11・#2231 の決定 (1)）。探索先ごとに 1 つ置く。
///
/// 名前に `fandhe-container-plugin-` の接頭辞が無いので、同じディレクトリの走査で候補にならない。
pub const ALLOWLIST_FILE_NAME: &str = "allowed-sha256sums";

/// スコープ（system / user）1 つ分の許可済みハッシュ一覧の既定の置き場所（PLUG-11）。
///
/// 一覧の読み込み（I3）は `verify_plugin_dir(dir())?.verify_file(file_name())` で検証済み fd を
/// 得る想定で、ディレクトリとファイル名を分けて持つ。パスは [`default_allowlist_paths`] だけが作り、
/// 呼び出し側の入力で差し替える経路を持たない（#2231 の決定 (3)）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginAllowlistPath {
    kind: PluginDirKind,
    dir: PathBuf,
}

impl PluginAllowlistPath {
    /// 一覧が属するスコープ。照合はスコープ対応（system の候補は system の一覧。#2231 の決定 (2)）。
    pub fn kind(&self) -> PluginDirKind {
        self.kind
    }

    /// 一覧を置くディレクトリ（同じスコープの探索先と同じ）。
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// 一覧のファイル名（[`ALLOWLIST_FILE_NAME`]）。
    pub fn file_name(&self) -> &'static OsStr {
        OsStr::new(ALLOWLIST_FILE_NAME)
    }

    /// 一覧ファイルのパス（`dir()` と `file_name()` の連結。表示・試験用で、読み込みには使わない）。
    pub fn path(&self) -> PathBuf {
        self.dir.join(ALLOWLIST_FILE_NAME)
    }
}

/// 探索先から一覧の置き場所を作る（探索先と同じ解決をそのまま使う。#2231 の決定 (1)）。
fn allowlist_paths_for(dirs: Vec<PluginSearchDir>) -> Vec<PluginAllowlistPath> {
    dirs.into_iter()
        .map(|d| PluginAllowlistPath {
            kind: d.kind,
            dir: d.path,
        })
        .collect()
}

/// 既定の許可済みハッシュ一覧の置き場所（system → user の順）を返す（PLUG-11）。
///
/// [`default_search_dirs`] の各探索先の直下の [`ALLOWLIST_FILE_NAME`]。user の基準は探索先と同じく
/// `XDG_DATA_HOME` / `HOME` だけで、一覧の場所を変えるフラグ・環境変数・`--root` は無い（#2231 の決定 (3)）。
/// Windows・その他は探索先が空なので空を返す。ファイルの有無は見ない。
pub fn default_allowlist_paths() -> Vec<PluginAllowlistPath> {
    allowlist_paths_for(default_search_dirs())
}

/// 指定ディレクトリを走査して命名規約に合う候補を列挙する。
///
/// 結果は (origin: System → User, name 昇順) に整列する。存在しないディレクトリは候補なし。
/// それ以外の I/O エラー・走査上限・候補総数上限（[`MAX_TOTAL_CANDIDATES`]）超過は `Err`（fail-closed）。
///
/// `PluginDirKind::Path` の探索先は受け付けず `Err(InvalidArgument)`（PLUG-11。`PATH` 探索は
/// opt-in 経路の [`discover_with_options`] が内部で生成した探索先だけを走査する）。
pub fn discover_candidates(dirs: &[PluginSearchDir]) -> Result<Vec<PluginCandidate>, TraitError> {
    reject_path_kind(dirs)?;
    let mut found = Vec::new();
    for dir in dirs {
        scan_dir(dir, MAX_SCANNED_ENTRIES_PER_DIR, &mut found)?;
    }
    found.sort_by(|a, b| (a.origin, &a.name, &a.path).cmp(&(b.origin, &b.name, &b.path)));
    Ok(found)
}

/// 管理ディレクトリ引数に `PATH` 区分が混入していたら拒否する（PLUG-11。opt-in と警告の迂回防止）。
fn reject_path_kind(dirs: &[PluginSearchDir]) -> Result<(), TraitError> {
    if dirs.iter().any(|d| d.kind == PluginDirKind::Path) {
        return Err(TraitError::new(
            ErrorCode::InvalidArgument,
            "PATH-kind search directory is not accepted as a managed directory",
        ));
    }
    Ok(())
}

/// 既定の管理ディレクトリを走査する（`discover_candidates(&default_search_dirs())`）。
pub fn discover_default_candidates() -> Result<Vec<PluginCandidate>, TraitError> {
    discover_candidates(&default_search_dirs())
}

fn io_error(e: &std::io::Error, message: &'static str) -> TraitError {
    let code = if e.kind() == ErrorKind::PermissionDenied {
        ErrorCode::PermissionDenied
    } else {
        ErrorCode::Internal
    };
    TraitError::new(code, message)
}

/// `max_entries` は走査上限。`Path` 区分のときだけ「ディレクトリでない」要素も候補なしとして skip する
/// （`PATH` には通常ファイルが混ざり得る。管理ディレクトリの既存挙動は変えない）。
fn scan_dir(
    dir: &PluginSearchDir,
    max_entries: usize,
    out: &mut Vec<PluginCandidate>,
) -> Result<(), TraitError> {
    let entries = match fs::read_dir(dir.path()) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) if e.kind() == ErrorKind::NotADirectory && dir.kind() == PluginDirKind::Path => {
            return Ok(());
        }
        Err(e) => return Err(io_error(&e, "failed to read plugin directory")),
    };
    for (scanned, entry) in entries.enumerate() {
        if scanned >= max_entries {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "too many entries in plugin directory",
            ));
        }
        let entry = entry.map_err(|e| io_error(&e, "failed to read plugin directory entry"))?;
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        let Some(name) = plugin_name_from_file_name(file_name, std::env::consts::EXE_SUFFIX) else {
            continue;
        };
        let file_type = entry
            .file_type()
            .map_err(|e| io_error(&e, "failed to read plugin entry type"))?;
        let file_kind = if file_type.is_symlink() {
            PluginFileKind::Symlink
        } else if file_type.is_file() {
            PluginFileKind::File
        } else {
            continue;
        };
        if out.len() >= MAX_TOTAL_CANDIDATES {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "too many plugin candidates",
            ));
        }
        out.push(PluginCandidate {
            name: name.to_owned(),
            path: dir.path().join(file_name),
            origin: dir.kind(),
            file_kind,
        });
    }
    Ok(())
}

/// `PATH` 値を探索先へ分割する純粋関数。空要素・相対パス（カレントディレクトリ依存）は採用せず、
/// 重複は初出のみ残す。採用数が [`MAX_PATH_SEARCH_DIRS`] を超えたら `Err`。`None` は空。
fn resolve_path_search_dirs(
    path_value: Option<&OsStr>,
) -> Result<Vec<PluginSearchDir>, TraitError> {
    let mut dirs: Vec<PluginSearchDir> = Vec::new();
    let Some(value) = path_value else {
        return Ok(dirs);
    };
    for p in std::env::split_paths(value) {
        if !p.is_absolute() || dirs.iter().any(|d| d.path == p) {
            continue;
        }
        if dirs.len() >= MAX_PATH_SEARCH_DIRS {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "too many directories in PATH",
            ));
        }
        dirs.push(PluginSearchDir::new(PluginDirKind::Path, p));
    }
    Ok(dirs)
}

/// 探索オプション（将来拡張できるよう構造体にする）。既定は `PATH` 探索なし。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DiscoveryOptions {
    path_search: PathSearchPolicy,
}

impl DiscoveryOptions {
    /// 既定（`PATH` 探索なし）のオプションを作る。
    pub fn new() -> Self {
        Self::default()
    }

    /// `PATH` 探索の方針を設定する（CLI フラグ・環境変数の解決結果を渡す。配線は TASK-79）。
    pub fn with_path_search(mut self, policy: PathSearchPolicy) -> Self {
        self.path_search = policy;
        self
    }

    /// `PATH` 探索の方針を返す。
    pub fn path_search(&self) -> PathSearchPolicy {
        self.path_search
    }
}

/// `PATH` 上で見つかった候補 1 件に対する警告（名前一致のみでは登録しない旨を伝える）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathSearchWarning {
    name: String,
    path: PathBuf,
}

impl PathSearchWarning {
    /// 試験専用: 任意の名前・パスで警告を組む（ERR-4 の横断照合が、敵対的なパスを
    /// 実際の書き出し口 [`Self::write_line`] へ通すため。製品の rlib には入らない）。
    #[cfg(test)]
    pub(crate) fn for_test(name: &str, path: PathBuf) -> Self {
        Self {
            name: name.to_owned(),
            path,
        }
    }

    /// 候補の plugin 名を返す。
    pub fn name(&self) -> &str {
        &self.name
    }

    /// 候補のパスを返す。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 共通ログ型 [`LogLine`]（level `warn`・event `plugin_path_candidate`）の JSON Lines 1 行
    /// （末尾 `\n`）で書き出す。キー順は `level` → `event` → `code` → `message` → `name` → `path`。
    /// `path` は表示を乱す文字（制御・書式・行区切り）を空白へ置換し 4096 バイトで打ち切ってから
    /// エスケープするため、改行・双方向制御による行の偽造や表示順の偽装、無制限の出力を防ぐ
    /// （ERR-1・PLUG-11・SEC-4）。打ち切ったときだけ本体の末尾に `"truncated":true` が付く
    /// （打ち切らない行にはキーを出さない。REPAIR-4）。`name` は
    /// `plugin_name_from_file_name` が 64 バイト以下の `[a-z0-9-]` に限るためサニタイズしない。
    /// 行長は `path` が 4096 バイトすべて `"`・`\` でもエスケープ後に約 8 KiB で、
    /// `MAX_LOG_LINE_BYTES`（32 KiB）に収まる。符号化できなければ何も書かず `InvalidData` を返す。
    /// 書き込みは `write_all` 1 回で、行が途中で切れる窓を狭める。
    pub fn write_line(&self, out: &mut dyn Write) -> std::io::Result<()> {
        let path =
            sanitize_display_bounded(&self.path.to_string_lossy(), OCI_ERROR_MESSAGE_MAX_BYTES);
        let body = PathWarningBody {
            code: PATH_WARNING_CODE,
            message: PATH_WARNING_MESSAGE,
            name: &self.name,
            path: path.as_str(),
            truncated: path.is_truncated(),
        };
        let bytes =
            encode_json_line(&LogLine::new(PATH_WARNING_EVENT, &body).with_level(LogLevel::Warn))
                .map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e))?;
        out.write_all(&bytes)
    }
}

/// 警告行のイベント名。規則に合わなければ const 評価でコンパイルが失敗し、実行時には panic しない。
const PATH_WARNING_EVENT: LogEvent = match LogEvent::from_static("plugin_path_candidate") {
    Some(e) => e,
    None => panic!("invalid log event name"),
};

/// `skip_serializing_if` 用。打ち切らない行には `truncated` を出さない。
fn is_false(b: &bool) -> bool {
    !*b
}

/// 警告行の本体（`LogLine` が `level`・`event` の後ろへ平坦に埋め込む）。宣言順が出力のキー順で、
/// `level`・`event` は封筒の予約キーのため持たない。
#[derive(serde::Serialize)]
struct PathWarningBody<'a> {
    code: &'static str,
    message: &'static str,
    name: &'a str,
    path: &'a str,
    #[serde(skip_serializing_if = "is_false")]
    truncated: bool,
}

/// 探索結果（候補と `PATH` 警告）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryReport {
    candidates: Vec<PluginCandidate>,
    path_warnings: Vec<PathSearchWarning>,
}

impl DiscoveryReport {
    /// 整列済みの候補（未検証）を返す。
    pub fn candidates(&self) -> &[PluginCandidate] {
        &self.candidates
    }

    /// `PATH` 由来の候補ごとの警告を返す（`Disabled` では常に空）。
    pub fn path_warnings(&self) -> &[PathSearchWarning] {
        &self.path_warnings
    }

    /// 候補と `PATH` 警告を組で取り出す（PLUG-11）。
    ///
    /// 警告を捨てて候補だけを返す API は、「候補 1 件につき警告 1 件」の契約を呼び出し側が
    /// 無言で破れるため提供しない。警告は [`write_path_warnings`] 等で必ず出力すること。
    pub fn into_parts(self) -> (Vec<PluginCandidate>, Vec<PathSearchWarning>) {
        (self.candidates, self.path_warnings)
    }
}

/// 管理ディレクトリに加え、opt-in 時のみ `path_value`（`PATH` 環境変数値）も走査する。
///
/// `Disabled` では `path_value` を解釈も走査もしない。`Enabled` では `PATH` 由来の候補
/// （`origin == Path`）1 件につき警告を 1 件作る。名前一致のみでは登録しない（TASK-122）。
pub fn discover_with_options(
    managed_dirs: &[PluginSearchDir],
    path_value: Option<&OsStr>,
    options: &DiscoveryOptions,
) -> Result<DiscoveryReport, TraitError> {
    reject_path_kind(managed_dirs)?;
    let mut found = Vec::new();
    for dir in managed_dirs {
        scan_dir(dir, MAX_SCANNED_ENTRIES_PER_DIR, &mut found)?;
    }
    if options.path_search == PathSearchPolicy::Enabled {
        for dir in resolve_path_search_dirs(path_value)? {
            scan_dir(&dir, MAX_SCANNED_ENTRIES_PER_PATH_DIR, &mut found)?;
        }
    }
    found.sort_by(|a, b| (a.origin, &a.name, &a.path).cmp(&(b.origin, &b.name, &b.path)));
    let path_warnings = found
        .iter()
        .filter(|c| c.origin == PluginDirKind::Path)
        .map(|c| PathSearchWarning {
            name: c.name.clone(),
            path: c.path.clone(),
        })
        .collect();
    Ok(DiscoveryReport {
        candidates: found,
        path_warnings,
    })
}

/// 明示オプションと環境変数値から実効の `PATH` 探索方針を決める純粋関数（PLUG-11）。
///
/// どちらか一方でも `Enabled` なら `Enabled`（opt-in の和。どちらも未指定なら `Disabled`）。
/// 環境変数側は [`PathSearchPolicy::from_env_value`] の厳密解釈（`1` のみ）に従う。
fn effective_path_search(
    options: &DiscoveryOptions,
    env_value: Option<&OsStr>,
) -> PathSearchPolicy {
    if options.path_search == PathSearchPolicy::Enabled
        || PathSearchPolicy::from_env_value(env_value) == PathSearchPolicy::Enabled
    {
        PathSearchPolicy::Enabled
    } else {
        PathSearchPolicy::Disabled
    }
}

/// 既定の管理ディレクトリと、実効方針が `Enabled` のときだけ `PATH` 環境変数を使って探索する。
///
/// 実効方針は `options` の明示指定と環境変数 [`PATH_SEARCH_ENV`]`=1` の opt-in の和
/// （`effective_path_search`）。`Disabled` では `PATH` 環境変数を読まない。
pub fn discover_default_with_options(
    options: &DiscoveryOptions,
) -> Result<DiscoveryReport, TraitError> {
    let env_value = std::env::var_os(PATH_SEARCH_ENV);
    discover_default_with_env(
        options,
        env_value.as_deref(),
        &default_search_dirs(),
        |dir_var| std::env::var_os(dir_var),
    )
}

/// 環境依存の入力（環境変数値・管理ディレクトリ・`PATH` 取得関数）を注入できる本体。
/// テストから実環境を変更せずに環境変数 opt-in の経路を検証するために分離している。
fn discover_default_with_env(
    options: &DiscoveryOptions,
    env_value: Option<&OsStr>,
    managed_dirs: &[PluginSearchDir],
    get_var: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<DiscoveryReport, TraitError> {
    let effective =
        DiscoveryOptions::new().with_path_search(effective_path_search(options, env_value));
    let path_value = match effective.path_search {
        PathSearchPolicy::Enabled => get_var("PATH"),
        PathSearchPolicy::Disabled => None,
    };
    discover_with_options(managed_dirs, path_value.as_deref(), &effective)
}

/// `PATH` 警告を 1 件 1 行で書く。呼び出し側（CLI 等）が stderr を渡す（core は直接書かない）。
/// 警告は候補ごとに 1 行ずつ、エラー行より先に出す。opt-in 時は先行する警告行があり、エラー行は
/// 最終行になる（呼び出し側が警告を先に書き、エラー行を最後に書く契約。ERR-1・PLUG-11）。
pub fn write_path_warnings(report: &DiscoveryReport, out: &mut dyn Write) -> std::io::Result<()> {
    report
        .path_warnings
        .iter()
        .try_for_each(|w| w.write_line(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PLUG-11・#5002: 走査とレジストリのソース（試験と定数自身を除く）が作るコードの集合が
    /// [`DISCOVERY_FAILED_CODES`] と一致する。`InvalidArgument` は `PATH` 区分の管理ディレクトリの拒否
    /// （`reject_path_kind`）だけで、既定の探索先は `PATH` 区分を含まないため入口からは届かない（下で確かめる）。
    #[test]
    fn plug11_5002_discovery_codes_match_scan_sources() {
        let sources = [
            include_str!("plugin_discovery.rs"),
            include_str!("plugin_discovery/registry.rs"),
        ];
        let mut found = std::collections::BTreeSet::new();
        for src in sources {
            let mut body = src
                .split("\n#[cfg(test)]\nmod tests")
                .next()
                .unwrap()
                .to_owned();
            if let Some(start) = body.find("pub const DISCOVERY_FAILED_CODES") {
                let end = start + body[start..].find("];").unwrap();
                body.replace_range(start..end, "");
            }
            for line in body.lines().filter(|l| !l.trim_start().starts_with("//")) {
                for rest in line.split("ErrorCode::").skip(1) {
                    let name: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric())
                        .collect();
                    found.insert(name);
                }
            }
        }
        assert!(found.remove("InvalidArgument"), "{found:?}");
        let want: std::collections::BTreeSet<String> = DISCOVERY_FAILED_CODES
            .iter()
            .map(|c| format!("{c:?}"))
            .collect();
        assert_eq!(found, want);
        assert!(
            default_search_dirs()
                .iter()
                .all(|d| d.kind() != PluginDirKind::Path)
        );
    }

    /// ERR-1・PLUG-11: PATH 警告の `path` は表示を乱す文字を空白へ置換し 4096 バイトで打ち切る。
    #[test]
    fn plug11_err1_path_warning_sanitizes_and_bounds_path() {
        let w = PathSearchWarning {
            name: "cri".to_string(),
            path: PathBuf::from(format!(
                "/x\u{202E}y\u{0007}z\u{200B}\u{2028}/{}",
                "a".repeat(5000)
            )),
        };
        let mut buf = Vec::new();
        w.write_line(&mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert_eq!(text.matches('\n').count(), 1);
        let v: serde_json::Value = serde_json::from_str(text.trim_end()).unwrap();
        let path = v["path"].as_str().unwrap();
        assert!(path.starts_with("/x y z  /aaa"), "{path}");
        assert_eq!(path.len(), 4096);
        assert_eq!(v["level"], "warn");
        assert_eq!(v["event"], "plugin_path_candidate");
        assert_eq!(v["truncated"], true);
        assert_eq!(v["code"], PATH_WARNING_CODE);
        assert_eq!(v["name"], "cri");
    }

    fn line_of(path: &str) -> String {
        let w = PathSearchWarning {
            name: "cri".to_owned(),
            path: PathBuf::from(path),
        };
        let mut buf = Vec::new();
        w.write_line(&mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    }

    /// ERR-4・ERR-1: 打ち切らない行の厳密バイト列（`truncated` は出ない）。
    #[test]
    fn err4_3119_path_warning_exact_bytes() {
        assert_eq!(
            line_of("/p/fandhe-container-plugin-cri"),
            format!(
                "{{\"level\":\"warn\",\"event\":\"plugin_path_candidate\",\"code\":\"PLUGIN_PATH_CANDIDATE\",\"message\":\"{PATH_WARNING_MESSAGE}\",\"name\":\"cri\",\"path\":\"/p/fandhe-container-plugin-cri\"}}\n"
            )
        );
    }

    /// ERR-4・REPAIR-4: 打ち切った行は本体の末尾に `"truncated":true` が付く。
    #[test]
    fn err4_3119_path_warning_truncated_exact_bytes() {
        let long = format!("/{}", "a".repeat(5000));
        assert_eq!(
            line_of(&long),
            format!(
                "{{\"level\":\"warn\",\"event\":\"plugin_path_candidate\",\"code\":\"PLUGIN_PATH_CANDIDATE\",\"message\":\"{PATH_WARNING_MESSAGE}\",\"name\":\"cri\",\"path\":\"/{}\",\"truncated\":true}}\n",
                "a".repeat(4095)
            )
        );
    }

    /// ERR-4・SEC-4: `"`・`\` だけの最悪ケースでも行長の上限に収まり 1 行で書ける。
    #[test]
    fn err4_3119_path_warning_worst_case_escape_fits() {
        let text = line_of(&format!("/{}", "\"\\".repeat(3000)));
        assert_eq!(text.matches('\n').count(), 1);
        assert!(text.len() < 32 * 1024, "{}", text.len());
        let v: serde_json::Value = serde_json::from_str(text.trim_end()).unwrap();
        assert_eq!(v["path"].as_str().unwrap().len(), 4096);
        assert_eq!(v["truncated"], true);
    }

    /// ERR-4: 本体は封筒の予約キー `level`・`event` を持たない。
    #[test]
    fn err4_3119_body_has_no_reserved_keys() {
        let body = PathWarningBody {
            code: PATH_WARNING_CODE,
            message: PATH_WARNING_MESSAGE,
            name: "cri",
            path: "/p",
            truncated: true,
        };
        let v = serde_json::to_value(&body).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["code", "message", "name", "path", "truncated"]);
        assert_eq!(PATH_WARNING_EVENT.as_str(), "plugin_path_candidate");
    }

    #[test]
    fn plug11_name_filter_accepts_and_rejects() {
        let p = PLUGIN_NAME_PREFIX;
        fn f(n: &str) -> Option<&str> {
            plugin_name_from_file_name(n, "")
        }
        assert_eq!(f("fandhe-container-plugin-mcp"), Some("mcp"));
        assert_eq!(f("fandhe-container-plugin-cri-2"), Some("cri-2"));
        assert_eq!(f(p), None);
        assert_eq!(f("fandhe-container-pluginx"), None);
        assert_eq!(f("fandhe-container-plugin-MCP"), None);
        assert_eq!(f("fandhe-container-plugin-.."), None);
        assert_eq!(f("fandhe-container-plugin-a/b"), None);
        assert_eq!(f("fandhe-container-plugin-a\\b"), None);
        assert_eq!(f("fandhe-container-plugin--a"), None);
        assert_eq!(f("fandhe-container-plugin-a-"), None);
        assert_eq!(f("fandhe-container-plugin-a.b"), None);
        let long_ok = format!("{p}{}", "a".repeat(64));
        let long_ng = format!("{p}{}", "a".repeat(65));
        assert_eq!(f(&long_ok), Some("a".repeat(64).as_str()));
        assert_eq!(f(&long_ng), None);
        assert_eq!(
            plugin_name_from_file_name("fandhe-container-plugin-mcp.exe", ".exe"),
            Some("mcp")
        );
        assert_eq!(
            plugin_name_from_file_name("fandhe-container-plugin-mcp", ".exe"),
            None
        );
    }

    fn dirs_of(v: Vec<PluginSearchDir>) -> Vec<(PluginDirKind, PathBuf)> {
        v.into_iter().map(|d| (d.kind, d.path)).collect()
    }

    #[cfg(target_os = "linux")]
    fn system() -> (PluginDirKind, PathBuf) {
        (
            PluginDirKind::System,
            PathBuf::from("/usr/libexec/fandhe-container/plugins"),
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn plug11_default_dirs_use_xdg_data_home() {
        let got = resolve_default_dirs(Some("/xdg".into()), Some("/home/u".into()));
        assert_eq!(
            dirs_of(got),
            vec![
                system(),
                (
                    PluginDirKind::User,
                    PathBuf::from("/xdg/fandhe-container/plugins")
                )
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn plug11_default_dirs_fall_back_to_home() {
        for xdg in [None, Some(OsString::new()), Some("relative".into())] {
            let got = resolve_default_dirs(xdg, Some("/home/u".into()));
            assert_eq!(
                dirs_of(got),
                vec![
                    system(),
                    (
                        PluginDirKind::User,
                        PathBuf::from("/home/u/.local/share/fandhe-container/plugins")
                    )
                ]
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn plug11_default_dirs_skip_user_when_env_unusable() {
        for home in [None, Some(OsString::new()), Some("rel".into())] {
            let got = resolve_default_dirs(None, home);
            assert_eq!(dirs_of(got), vec![system()]);
        }
    }

    fn macos_system() -> (PluginDirKind, PathBuf) {
        (
            PluginDirKind::System,
            PathBuf::from("/usr/local/libexec/fandhe-container/plugins"),
        )
    }

    /// 絶対パスの判定が OS で異なる（Windows はドライブ無しの `/xxx` を相対扱いにする）ため unix に限る。
    #[cfg(unix)]
    #[test]
    fn plug11_macos_default_dirs_use_xdg_data_home() {
        let got = resolve_default_dirs_macos(Some("/xdg".into()), Some("/Users/u".into()));
        assert_eq!(
            dirs_of(got),
            vec![
                macos_system(),
                (
                    PluginDirKind::User,
                    PathBuf::from("/xdg/fandhe-container/plugins")
                )
            ]
        );
    }

    /// 絶対パスの判定が OS で異なる（Windows はドライブ無しの `/xxx` を相対扱いにする）ため unix に限る。
    #[cfg(unix)]
    #[test]
    fn plug11_macos_default_dirs_fall_back_to_home() {
        for xdg in [None, Some(OsString::new()), Some("relative".into())] {
            let got = resolve_default_dirs_macos(xdg, Some("/Users/u".into()));
            assert_eq!(
                dirs_of(got),
                vec![
                    macos_system(),
                    (
                        PluginDirKind::User,
                        PathBuf::from(
                            "/Users/u/Library/Application Support/fandhe-container/plugins"
                        )
                    )
                ]
            );
        }
    }

    #[test]
    fn plug11_macos_default_dirs_skip_user_when_env_unusable() {
        for home in [None, Some(OsString::new()), Some("rel".into())] {
            let got = resolve_default_dirs_macos(None, home);
            assert_eq!(dirs_of(got), vec![macos_system()]);
        }
        let got = resolve_default_dirs_macos(Some("rel-xdg".into()), Some("rel-home".into()));
        assert_eq!(dirs_of(got), vec![macos_system()]);
    }

    /// macOS では `resolve_default_dirs` が macOS 版へ委ねる（main の platform-ci と dispatch の
    /// macOS leg でだけ走る）。
    #[cfg(target_os = "macos")]
    #[test]
    fn plug11_default_dirs_on_macos_delegate_to_macos_resolver() {
        let got = resolve_default_dirs(Some("/xdg".into()), Some("/Users/u".into()));
        assert_eq!(
            dirs_of(got),
            vec![
                macos_system(),
                (
                    PluginDirKind::User,
                    PathBuf::from("/xdg/fandhe-container/plugins")
                )
            ]
        );
    }

    /// Windows ホストでは plugin を発見しないため空（PLUG-11）。PR の CI では走らず、
    /// main の platform-ci と dispatch の Windows leg で走る。
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn plug11_default_dirs_are_empty_on_windows() {
        assert_eq!(
            dirs_of(resolve_default_dirs(Some("/xdg".into()), Some("/h".into()))),
            vec![]
        );
    }

    fn allowlists_of(v: Vec<PluginSearchDir>) -> Vec<(PluginDirKind, PathBuf)> {
        allowlist_paths_for(v)
            .into_iter()
            .map(|a| {
                // 読み込み側（I3）が使う dir と file_name の組がパスと食い違わないこと
                assert_eq!(a.dir().join(a.file_name()), a.path());
                (a.kind(), a.path())
            })
            .collect()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn plug11_4669_linux_allowlist_paths() {
        let sys = (
            PluginDirKind::System,
            PathBuf::from("/usr/libexec/fandhe-container/plugins/allowed-sha256sums"),
        );
        assert_eq!(
            allowlists_of(resolve_default_dirs(
                Some("/xdg".into()),
                Some("/home/u".into())
            )),
            vec![
                sys.clone(),
                (
                    PluginDirKind::User,
                    PathBuf::from("/xdg/fandhe-container/plugins/allowed-sha256sums")
                )
            ]
        );
        assert_eq!(
            allowlists_of(resolve_default_dirs(None, Some("/home/u".into()))),
            vec![
                sys.clone(),
                (
                    PluginDirKind::User,
                    PathBuf::from(
                        "/home/u/.local/share/fandhe-container/plugins/allowed-sha256sums"
                    )
                )
            ]
        );
        assert_eq!(allowlists_of(resolve_default_dirs(None, None)), vec![sys]);
    }

    /// 絶対パスの判定が OS で異なる（Windows はドライブ無しの `/xxx` を相対扱いにする）ため unix に限る。
    #[cfg(unix)]
    #[test]
    fn plug11_4669_macos_allowlist_paths() {
        let sys = (
            PluginDirKind::System,
            PathBuf::from("/usr/local/libexec/fandhe-container/plugins/allowed-sha256sums"),
        );
        assert_eq!(
            allowlists_of(resolve_default_dirs_macos(
                Some("/xdg".into()),
                Some("/Users/u".into())
            )),
            vec![
                sys.clone(),
                (
                    PluginDirKind::User,
                    PathBuf::from("/xdg/fandhe-container/plugins/allowed-sha256sums")
                )
            ]
        );
        assert_eq!(
            allowlists_of(resolve_default_dirs_macos(None, Some("/Users/u".into()))),
            vec![
                sys.clone(),
                (
                    PluginDirKind::User,
                    PathBuf::from(
                        "/Users/u/Library/Application Support/fandhe-container/plugins/allowed-sha256sums"
                    )
                )
            ]
        );
        assert_eq!(
            allowlists_of(resolve_default_dirs_macos(None, None)),
            vec![sys]
        );
    }

    /// Windows・その他は一覧の置き場所も空（PLUG-11）。main の platform-ci の Windows leg で走る。
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn plug11_4669_allowlist_paths_are_empty_on_windows() {
        assert_eq!(
            allowlists_of(resolve_default_dirs(Some("/xdg".into()), Some("/h".into()))),
            vec![]
        );
    }

    /// 本番の入口は探索先と同じ解決だけを使い、一覧用の上書きの経路を持たない（#2231 の決定 (3)）。
    #[test]
    fn plug11_4669_default_allowlist_paths_follow_search_dirs() {
        let want: Vec<(PluginDirKind, PathBuf)> = default_search_dirs()
            .into_iter()
            .map(|d| (d.kind, d.path.join(ALLOWLIST_FILE_NAME)))
            .collect();
        let got: Vec<(PluginDirKind, PathBuf)> = default_allowlist_paths()
            .into_iter()
            .map(|a| (a.kind(), a.path()))
            .collect();
        assert_eq!(got, want);
        // 一覧のファイル名は発見の命名規約に合わず、候補にならない
        assert_eq!(
            plugin_name_from_file_name(ALLOWLIST_FILE_NAME, std::env::consts::EXE_SUFFIX),
            None
        );
    }

    #[test]
    fn plug11_env_opt_in_enables_path_search_in_default_api() {
        use std::ffi::OsString;
        let (_scratch, tmp) = crate::test_support::scratch_child("fc-plug11-env", "d");
        let fixture = format!(
            "fandhe-container-plugin-envtest{}",
            std::env::consts::EXE_SUFFIX
        );
        std::fs::write(tmp.join(fixture), b"").unwrap();
        let path = OsString::from(tmp.as_os_str());
        let get = |k: &str| (k == "PATH").then(|| path.clone());
        let opts = DiscoveryOptions::default();

        // 環境変数 `1` なら明示オプションが Disabled でも PATH を探索する
        let r = discover_default_with_env(&opts, Some(OsStr::new("1")), &[], get).unwrap();
        assert_eq!(r.candidates().len(), 1);
        assert_eq!(r.path_warnings().len(), 1);
        // 未設定・`0` は探索しない（fail-closed）
        for v in [None, Some(OsStr::new("0")), Some(OsStr::new("true"))] {
            let r = discover_default_with_env(&opts, v, &[], get).unwrap();
            assert!(r.candidates().is_empty());
        }
        // 明示オプション Enabled は環境変数なしでも探索する
        let on = DiscoveryOptions::new().with_path_search(PathSearchPolicy::Enabled);
        let r = discover_default_with_env(&on, None, &[], get).unwrap();
        assert_eq!(r.candidates().len(), 1);
    }

    #[test]
    fn plug11_path_search_policy_parses_only_exact_one() {
        for v in [
            None,
            Some(""),
            Some("0"),
            Some("true"),
            Some("yes"),
            Some(" 1"),
            Some("1 "),
            Some("11"),
        ] {
            assert_eq!(
                PathSearchPolicy::from_env_value(v.map(OsStr::new)),
                PathSearchPolicy::Disabled,
                "{v:?}"
            );
        }
        assert_eq!(
            PathSearchPolicy::from_env_value(Some(OsStr::new("1"))),
            PathSearchPolicy::Enabled
        );
        assert_eq!(PathSearchPolicy::default(), PathSearchPolicy::Disabled);
    }

    #[test]
    fn plug11_path_dirs_skip_empty_and_relative_and_dedupe() {
        let a = std::env::temp_dir().join("fandhe-a");
        let b = std::env::temp_dir().join("fandhe-b");
        let joined = std::env::join_paths([
            a.clone(),
            PathBuf::new(),
            PathBuf::from("rel"),
            b.clone(),
            a.clone(),
        ])
        .unwrap();
        let got = resolve_path_search_dirs(Some(&joined)).unwrap();
        let got: Vec<_> = got.into_iter().map(|d| (d.kind, d.path)).collect();
        assert_eq!(
            got,
            vec![(PluginDirKind::Path, a), (PluginDirKind::Path, b)]
        );
        assert!(resolve_path_search_dirs(None).unwrap().is_empty());
    }

    #[test]
    fn plug11_path_dirs_reject_too_many_entries() {
        let base = std::env::temp_dir();
        let mk =
            |n: usize| std::env::join_paths((0..n).map(|i| base.join(format!("d{i}")))).unwrap();
        let ok = resolve_path_search_dirs(Some(&mk(256))).unwrap();
        assert_eq!(ok.len(), 256);
        let err = resolve_path_search_dirs(Some(&mk(257))).unwrap_err();
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
    }

    #[test]
    fn plug11_path_kind_dir_is_rejected_as_managed_dir() {
        let dirs = vec![PluginSearchDir::new(
            PluginDirKind::Path,
            std::env::temp_dir(),
        )];
        let err = discover_candidates(&dirs).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        let err = discover_with_options(&dirs, None, &DiscoveryOptions::new()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn plug11_total_candidates_are_capped() {
        // 排他作成の `ScratchDir` の子を使う（REPAIR-12）。
        let (_scratch, root) = crate::test_support::scratch_child("fandhe-cap", "d");
        let mut out = Vec::new();
        let dir = PluginSearchDir::new(PluginDirKind::Path, root.clone());
        let ext = std::env::consts::EXE_SUFFIX;
        for i in 0..MAX_TOTAL_CANDIDATES + 1 {
            fs::write(root.join(format!("{PLUGIN_NAME_PREFIX}p{i}{ext}")), b"").unwrap();
        }
        // 総数上限を 1 超える数のファイルがある場合は fail-closed。
        let err = scan_dir(&dir, MAX_SCANNED_ENTRIES_PER_PATH_DIR, &mut out).unwrap_err();
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(out.len(), MAX_TOTAL_CANDIDATES);
    }

    #[test]
    fn plug11_path_warning_is_single_line_and_states_no_registration() {
        let w = PathSearchWarning {
            name: "cri".to_owned(),
            path: PathBuf::from("/x\ny/fandhe-container-plugin-cri"),
        };
        let mut buf = Vec::new();
        w.write_line(&mut buf).unwrap();
        assert_eq!(buf.iter().filter(|&&b| b == b'\n').count(), 1);
        assert_eq!(buf.last(), Some(&b'\n'));
        let v: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert_eq!(v["level"], "warn");
        assert_eq!(v["event"], "plugin_path_candidate");
        assert!(v.get("truncated").is_none());
        assert_eq!(v["code"], "PLUGIN_PATH_CANDIDATE");
        assert_eq!(v["name"], "cri");
        assert!(v["message"].as_str().unwrap().contains("not registered"));
    }
}

//! OCI Runtime Spec の `config.json` の型定義と、外部入力として安全なパーサ（TASK-29.1.1・CORE-2・OCI-4）。
//!
//! bundle の `config.json` を検証済みの [`OciConfig`] に変換する。TASK-29.2（create）が `load_config` を呼び、結果を
//! `exec::Entrypoint` や rootfs / mount のセットアップへ渡す。`start` が `mounts[]` の bind を検証して launcher へ渡す
//! （bind 以外の種類の適用は未実装）。`mounts[].destination` は TASK-29.1.2 で正規化済み。
//! rootfs 内 symlink の解決は create 側（TASK-29.2）の担当で、本モジュールでは行わない。bind の宛先は適用の段
//! （`exec::mount_binds`）が fd 起点で辿る。
//!
//! # 型設計（REPAIR-2）
//! - 2 層構成: 非公開の raw 層（`#[derive(Deserialize)]`）で JSON を受け、検証を通過した値だけを公開型に詰める。
//!   公開型のフィールドは非公開で、生成経路はパース関数のみ
//! - 未知のプロパティは OCI の拡張性規則に従い無視する。既知フィールドの重複キー・必須欠落・型不一致・`null` は
//!   拒否する（全体の規則と例外は `parse_config_bytes` の doc）
//!
//! # 未解釈のセクション（REPAIR-3・fail-closed の判断材料）
//! パースの成功は「形式が正しく上限内である」ことだけを意味し、「そのまま実行してよい」ことは意味しない。
//! 本パーサが解釈しないプロパティは、値を読み飛ばして指定の有無を [`UnappliedField`] として保持し、
//! [`OciConfig::unapplied_fields`] で返す（黙って破棄しない）。TASK-29.2 の `create` は一覧が空でない config を
//! `Unimplemented` で拒否する（fail-closed）。対象の一覧は [`UnappliedField`] の doc。
//!
//! - `linux.maskedPaths` / `readonlyPaths`（SEC-2）は解釈済みで、固定集合に追加するだけ（詳細は `OciConfig::masked_paths` の doc）
//! - `process.args` は 1 件以上であることだけを検証する。`args[0]` の実行可能性と `PATH`・相対パスの解決は
//!   `exec::Entrypoint` の担当（OCI-1・OCI-4）
//! - 入力上限（DoS 防止）: 読み込み前に [`CONFIG_MAX_BYTES`] でバイト長を制限し、件数・長さの超過で中断する
//! - エラーの秘密情報非漏洩: serde_json のエラー文字列は入力値を含むため保持・出力しない
//!   （[`OciConfigError`] は分類・位置・固定文言・自前のフィールド名だけを持つ）

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};

use super::mount_destination::MountDestination;
use super::resources::{ByteLimit, CgroupsPath, IoThrottle, LinuxResourceLimits};
use crate::capabilities::{Capability, CapabilitySet, ContainerCapabilities};
use crate::path_masks::ProtectedPath;
use crate::sysctl::{
    SYSCTL_MAX_ENTRIES, SYSCTL_MAX_KEY_BYTES, SYSCTL_MAX_VALUE_BYTES, SysctlError, SysctlKey,
    SysctlSet, SysctlValue,
};
use crate::traits::ErrorCode;

/// `config.json` 全体の最大バイト長（4 MiB）。`args` / `env` の合計上限（1 MiB。
/// `exec::ENTRYPOINT_MAX_TOTAL_BYTES`）に JSON エスケープ分とその他フィールドの余裕を加えた値。
/// 合計上限そのもの（実行パスを含む）は本モジュールでは検証せず、`exec::Entrypoint::new` が担う。
pub const CONFIG_MAX_BYTES: usize = 4 << 20;
/// `process.args` の最大件数（`exec::ENTRYPOINT_MAX_ARGS` と同値）。
pub const CONFIG_MAX_ARGS: usize = 4096;
/// `process.env` の最大件数（`exec::ENTRYPOINT_MAX_ENV` と同値）。
pub const CONFIG_MAX_ENV: usize = 4096;
/// `process.capabilities` の各集合の最大件数（既知の capability は 41 個。重複を許すため余裕を持たせる）。
pub const CONFIG_MAX_CAPABILITIES: usize = 64;
/// `process.capabilities` の名前 1 件の最大バイト数（最長の `CAP_CHECKPOINT_RESTORE` は 22）。
pub const CONFIG_MAX_CAPABILITY_NAME_BYTES: usize = 32;
/// `args` / `env` の 1 要素の最大バイト長（NUL 終端を含まない。131071）。
///
/// `exec::ENTRYPOINT_MAX_STRING_BYTES`（Linux の `MAX_ARG_STRLEN` = 131072）は NUL 終端を含めた
/// 上限なので、文字列長としてはその 1 バイト手前が上限になる。同値にすると上限ちょうどの要素が
/// パースを通っても `Entrypoint::new` で拒否されるため、NUL の 1 バイトを差し引いて揃える。
pub const CONFIG_MAX_STRING_BYTES: usize = 131_071;
/// パス文字列の最大バイト長（`PATH_MAX` 相当）。
pub const CONFIG_MAX_PATH_BYTES: usize = 4096;
/// `mounts` の最大件数。
pub const CONFIG_MAX_MOUNTS: usize = 1024;
/// `linux.maskedPaths` の最大件数（moby / containerd の既定は 14 件。1 件ごとに pivot 前に fd の open とマウントが
/// 走るため、`mounts` より小さく抑えて起動時間の暴走を防ぐ）。
pub const CONFIG_MAX_MASKED_PATHS: usize = 256;
/// `linux.readonlyPaths` の最大件数（moby / containerd の既定は 5 件。理由は [`CONFIG_MAX_MASKED_PATHS`] と同じ）。
pub const CONFIG_MAX_READONLY_PATHS: usize = 256;
/// `mounts[].options` の最大件数。
pub const CONFIG_MAX_MOUNT_OPTIONS: usize = 64;
/// `process.user.additionalGids` の最大件数（`NGROUPS_MAX` 相当）。
pub const CONFIG_MAX_ADDITIONAL_GIDS: usize = 65_536;
/// `linux.namespaces` の最大件数（種別は 8 種のため余裕を持たせた値）。
pub const CONFIG_MAX_NAMESPACES: usize = 16;
/// `linux.uidMappings` / `gidMappings` の最大件数（カーネルの上限 340）。
pub const CONFIG_MAX_ID_MAPPINGS: usize = 340;
/// `ociVersion` の最大バイト長。
pub const CONFIG_MAX_OCI_VERSION_BYTES: usize = 64;
/// `hostname` の最大バイト長（`HOST_NAME_MAX` 相当）。
pub const CONFIG_MAX_HOSTNAME_BYTES: usize = 64;
/// `linux.resources.blockIO.throttle*Device` 1 リストあたりの最大件数（1 件ごとに `io.max` へ書くため抑える）。
pub const CONFIG_MAX_THROTTLE_DEVICES: usize = 64;
/// マウント種別（`mounts[].type`）の最大バイト長。
const MOUNT_TYPE_MAX_BYTES: usize = 256;

/// 上限超過を serde のエラー文字列で運ぶための目印。`classify` 側で復元する。
const LIMIT_TAG: &str = "fandhe-limit";

// ---------------------------------------------------------------------------
// エラー型
// ---------------------------------------------------------------------------

/// [`OciConfigError`] の分類。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OciConfigErrorKind {
    /// JSON の構文エラー（再帰深さ超過を含む）。
    Syntax,
    /// 構文は正しいが、必須欠落・型不一致・未知の列挙値・重複キーがある。
    Data,
    /// JSON が途中で終わっている。
    Eof,
    /// 入力が [`CONFIG_MAX_BYTES`] を超える。
    TooLarge,
    /// 配列の件数または文字列の長さが上限を超える。
    LimitExceeded {
        /// 上限超過したフィールド（例: `process.args`）。
        field: String,
        /// 超えた上限値（件数またはバイト長）。
        limit: usize,
    },
    /// 値が意味的に不正（空・相対パス・非対応バージョン等）。
    Invalid {
        /// 不正なフィールド。
        field: &'static str,
    },
    /// ファイルの読み込みに失敗した。
    Io,
}

/// `config.json` の読み込み・検証エラー（ERR-1: 機械可読な `code` / `message`）。
///
/// 入力値は保持しない（モジュール doc の「エラーの秘密情報非漏洩」参照）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciConfigError {
    code: ErrorCode,
    kind: OciConfigErrorKind,
    line: Option<usize>,
    column: Option<usize>,
    message: String,
}

impl OciConfigError {
    fn new(code: ErrorCode, kind: OciConfigErrorKind, message: impl Into<String>) -> Self {
        Self {
            code,
            kind,
            line: None,
            column: None,
            message: message.into(),
        }
    }

    pub(super) fn invalid(field: &'static str) -> Self {
        Self::new(
            ErrorCode::InvalidArgument,
            OciConfigErrorKind::Invalid { field },
            format!("config.json has an invalid value for `{field}`"),
        )
    }

    fn from_json(err: &serde_json::Error) -> Self {
        use serde_json::error::Category;
        let (kind, message) = match err.classify() {
            Category::Syntax => (
                OciConfigErrorKind::Syntax,
                "config.json is not valid JSON".to_owned(),
            ),
            Category::Eof => (
                OciConfigErrorKind::Eof,
                "config.json ended unexpectedly".to_owned(),
            ),
            Category::Io => (
                OciConfigErrorKind::Io,
                "failed to read config.json".to_owned(),
            ),
            Category::Data => match parse_limit_marker(&err.to_string()) {
                Some((field, limit)) => {
                    let message = format!("config.json exceeds the limit of {limit} for `{field}`");
                    (
                        OciConfigErrorKind::LimitExceeded {
                            field: field.to_owned(),
                            limit,
                        },
                        message,
                    )
                }
                None => (
                    OciConfigErrorKind::Data,
                    "config.json has a missing field, a type mismatch, or an invalid value"
                        .to_owned(),
                ),
            },
        };
        let mut out = Self::new(ErrorCode::InvalidArgument, kind, message);
        if err.line() > 0 {
            out.line = Some(err.line());
            out.column = Some(err.column());
        }
        out
    }

    /// ファイル操作の失敗を分類する。
    ///
    /// 同じ入力に 3 OS で同じ `code` を返すため、途中の要素が通常ファイルのパス
    /// （`<file>/config.json`）は `NotFound` に揃える。Linux / macOS は `ENOTDIR`
    /// （`NotADirectory`）、Windows は `ERROR_PATH_NOT_FOUND`（`NotFound`）を返すため。
    fn from_io(err: &io::Error) -> Self {
        let code = match err.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => ErrorCode::NotFound,
            io::ErrorKind::PermissionDenied => ErrorCode::PermissionDenied,
            _ => ErrorCode::Internal,
        };
        Self::new(code, OciConfigErrorKind::Io, "failed to read config.json")
    }

    /// 通常ファイルでない `config.json`（ディレクトリ・FIFO・デバイス等）。open 前の `stat` と
    /// open 後の `fstat` のどちらで判明しても、全 OS でこの 1 か所の分類
    /// （`InvalidArgument` / `Invalid { field: "config.json" }`）に揃える。
    fn not_regular_file() -> Self {
        Self::invalid("config.json")
    }

    fn too_large() -> Self {
        Self::new(
            ErrorCode::InvalidArgument,
            OciConfigErrorKind::TooLarge,
            format!("config.json exceeds {CONFIG_MAX_BYTES} bytes"),
        )
    }

    /// 機械可読なエラーコード。
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// エラーの分類。
    pub fn kind(&self) -> &OciConfigErrorKind {
        &self.kind
    }

    /// JSON 上の行番号（1 始まり。JSON パーサ由来のエラーのみ）。
    pub fn line(&self) -> Option<usize> {
        self.line
    }

    /// JSON 上の桁番号（1 始まり。JSON パーサ由来のエラーのみ）。
    pub fn column(&self) -> Option<usize> {
        self.column
    }

    /// 固定文言のメッセージ（入力値を含まない）。
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for OciConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)?;
        if let (Some(line), Some(column)) = (self.line, self.column) {
            write!(f, " (line {line}, column {column})")?;
        }
        Ok(())
    }
}

impl Error for OciConfigError {}

/// serde のエラー文字列から上限超過の目印を取り出す。
///
/// 入力値由来の文字列（unknown variant / invalid type のメッセージ等）による偽装を防ぐため、
/// メッセージ全体が `LIMIT_TAG|<field>|<n>` の形で始まり、かつ `field` が既知の `LIMIT_TABLE` に
/// あるものだけを採用する。返す上限値は表側の値で、メッセージ中の数値は使わない。
fn parse_limit_marker(text: &str) -> Option<(&'static str, usize)> {
    let rest = text.strip_prefix(LIMIT_TAG)?.strip_prefix('|')?;
    let field = rest.split('|').next()?;
    LIMIT_TABLE
        .iter()
        .find(|(name, _)| *name == field)
        .map(|(name, max)| (*name, *max))
}

// ---------------------------------------------------------------------------
// 上限付きデシリアライズ
// ---------------------------------------------------------------------------

/// フィールドごとの上限を型で運ぶマーカー。
trait Limit {
    const FIELD: &'static str;
    const MAX: usize;
}

fn limit_error<L: Limit, E: de::Error>() -> E {
    E::custom(format_args!("{LIMIT_TAG}|{}|{}", L::FIELD, L::MAX))
}

macro_rules! limits {
    ($($name:ident => ($field:literal, $max:expr)),* $(,)?) => {$(
        struct $name;
        impl Limit for $name {
            const FIELD: &'static str = $field;
            const MAX: usize = $max;
        }
    )*

        /// 既知の上限（フィールド名と上限値）。`parse_limit_marker` の照合表。
        const LIMIT_TABLE: &[(&str, usize)] = &[$(($field, $max)),*];
    };
}

limits! {
    OciVersionLimit => ("ociVersion", CONFIG_MAX_OCI_VERSION_BYTES),
    RootPathLimit => ("root.path", CONFIG_MAX_PATH_BYTES),
    ArgsLimit => ("process.args", CONFIG_MAX_ARGS),
    ArgLimit => ("process.args[]", CONFIG_MAX_STRING_BYTES),
    EnvLimit => ("process.env", CONFIG_MAX_ENV),
    EnvItemLimit => ("process.env[]", CONFIG_MAX_STRING_BYTES),
    CwdLimit => ("process.cwd", CONFIG_MAX_PATH_BYTES),
    GidsLimit => ("process.user.additionalGids", CONFIG_MAX_ADDITIONAL_GIDS),
    CapsLimit => ("process.capabilities.*", CONFIG_MAX_CAPABILITIES),
    CapNameLimit => ("process.capabilities.*[]", CONFIG_MAX_CAPABILITY_NAME_BYTES),
    HostnameLimit => ("hostname", CONFIG_MAX_HOSTNAME_BYTES),
    MountsLimit => ("mounts", CONFIG_MAX_MOUNTS),
    MountDestLimit => ("mounts[].destination", CONFIG_MAX_PATH_BYTES),
    MountSourceLimit => ("mounts[].source", CONFIG_MAX_PATH_BYTES),
    MountTypeLimit => ("mounts[].type", MOUNT_TYPE_MAX_BYTES),
    MountOptionsLimit => ("mounts[].options", CONFIG_MAX_MOUNT_OPTIONS),
    MountOptionLimit => ("mounts[].options[]", CONFIG_MAX_PATH_BYTES),
    NamespacesLimit => ("linux.namespaces", CONFIG_MAX_NAMESPACES),
    NamespacePathLimit => ("linux.namespaces[].path", CONFIG_MAX_PATH_BYTES),
    UidMappingsLimit => ("linux.uidMappings", CONFIG_MAX_ID_MAPPINGS),
    GidMappingsLimit => ("linux.gidMappings", CONFIG_MAX_ID_MAPPINGS),
    MaskedPathsLimit => ("linux.maskedPaths", CONFIG_MAX_MASKED_PATHS),
    MaskedPathLimit => ("linux.maskedPaths[]", CONFIG_MAX_PATH_BYTES),
    ReadonlyPathsLimit => ("linux.readonlyPaths", CONFIG_MAX_READONLY_PATHS),
    ReadonlyPathLimit => ("linux.readonlyPaths[]", CONFIG_MAX_PATH_BYTES),
    CgroupsPathLimit => ("linux.cgroupsPath", CONFIG_MAX_PATH_BYTES),
    SysctlsLimit => ("linux.sysctl", SYSCTL_MAX_ENTRIES),
    SysctlKeyLimit => ("linux.sysctl{key}", SYSCTL_MAX_KEY_BYTES),
    SysctlValueLimit => ("linux.sysctl{value}", SYSCTL_MAX_VALUE_BYTES),
    ThrottleReadBpsLimit => (
        "linux.resources.blockIO.throttleReadBpsDevice",
        CONFIG_MAX_THROTTLE_DEVICES
    ),
    ThrottleWriteBpsLimit => (
        "linux.resources.blockIO.throttleWriteBpsDevice",
        CONFIG_MAX_THROTTLE_DEVICES
    ),
    ThrottleReadIopsLimit => (
        "linux.resources.blockIO.throttleReadIOPSDevice",
        CONFIG_MAX_THROTTLE_DEVICES
    ),
    ThrottleWriteIopsLimit => (
        "linux.resources.blockIO.throttleWriteIOPSDevice",
        CONFIG_MAX_THROTTLE_DEVICES
    ),
}

/// 件数上限付きの配列。`L::MAX` 件を読んだ後に次の要素があれば、その要素を型 `T` として
/// デシリアライズ（確保）せずに中断する。
struct Bounded<T, L>(Vec<T>, PhantomData<L>);

impl<'de, T: Deserialize<'de>, L: Limit> Deserialize<'de> for Bounded<T, L> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SeqVisitor<T, L>(PhantomData<(T, L)>);

        impl<'de, T: Deserialize<'de>, L: Limit> Visitor<'de> for SeqVisitor<T, L> {
            type Value = Bounded<T, L>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                // size_hint は使わない（入力由来の値で事前確保しない）。
                let mut items = Vec::new();
                loop {
                    if items.len() >= L::MAX {
                        // 上限に達したら次の要素は `IgnoredAny` で読み飛ばし（値を確保しない）、
                        // 有無だけで判定する。上限超過の要素を `T` として組み立てないため、その
                        // 要素が巨大な文字列・object でも確保は発生しない。
                        return match seq.next_element::<de::IgnoredAny>()? {
                            Some(_) => Err(limit_error::<L, A::Error>()),
                            None => Ok(Bounded(items, PhantomData)),
                        };
                    }
                    match seq.next_element::<T>()? {
                        Some(item) => items.push(item),
                        None => return Ok(Bounded(items, PhantomData)),
                    }
                }
            }
        }

        deserializer.deserialize_seq(SeqVisitor(PhantomData))
    }
}

/// バイト長上限付きの文字列。上限を超える文字列は `String` へコピー（確保）せずに拒否する。
///
/// エスケープを含まない文字列は入力バッファから借用して長さを判定する。エスケープを含む文字列は
/// serde_json が内部の作業バッファへ展開してから渡すため、その一時確保は判定より前に起きるが、
/// 大きさは入力全体の上限（[`CONFIG_MAX_BYTES`]）で抑えられ、作業バッファは再利用される。
struct BoundedStr<L>(String, PhantomData<L>);

impl<'de, L: Limit> Deserialize<'de> for BoundedStr<L> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrVisitor<L>(PhantomData<L>);

        impl<L: Limit> Visitor<'_> for StrVisitor<L> {
            type Value = BoundedStr<L>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v.len() > L::MAX {
                    return Err(limit_error::<L, E>());
                }
                Ok(BoundedStr(v.to_owned(), PhantomData))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                if v.len() > L::MAX {
                    return Err(limit_error::<L, E>());
                }
                Ok(BoundedStr(v, PhantomData))
            }
        }

        deserializer.deserialize_str(StrVisitor(PhantomData))
    }
}

/// 件数・キー長・値長に上限を持つ `linux.sysctl`（キー順は入力順。重複の検出は `SysctlSet` への変換で行う）。
///
/// 件数は次の要素を `IgnoredAny` で読み飛ばして判定し、上限超過の要素を確保しない（`Bounded` と同じ流儀。
/// 入力由来の値で事前確保しない）。値は文字列のみ受け、`null`・数値は型不一致で拒否する。
struct RawSysctls(Vec<(String, String)>);

impl<'de> Deserialize<'de> for RawSysctls {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MapVisitor;

        impl<'de> Visitor<'de> for MapVisitor {
            type Value = RawSysctls;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object of strings")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                loop {
                    if items.len() >= SysctlsLimit::MAX {
                        return match map.next_key::<de::IgnoredAny>()? {
                            Some(_) => Err(limit_error::<SysctlsLimit, A::Error>()),
                            None => Ok(RawSysctls(items)),
                        };
                    }
                    match map.next_key::<BoundedStr<SysctlKeyLimit>>()? {
                        Some(key) => {
                            let value = map.next_value::<BoundedStr<SysctlValueLimit>>()?;
                            items.push((key.0, value.0));
                        }
                        None => return Ok(RawSysctls(items)),
                    }
                }
            }
        }

        deserializer.deserialize_map(MapVisitor)
    }
}

/// `linux.sysctl` を検証済みの [`SysctlSet`] へ変える。文法違反・重複・名前空間を持たないキーは
/// `InvalidArgument`、UTS 系は `Unimplemented`（hostname 欄との競合と domainname の未適用。fail-closed）。
fn convert_sysctls(raw: Option<RawSysctls>) -> Result<SysctlSet, OciConfigError> {
    let mut set = SysctlSet::new();
    for (key, value) in raw.map(|r| r.0).unwrap_or_default() {
        let key = SysctlKey::parse(&key).map_err(sysctl_error)?;
        let value = SysctlValue::parse(&value).map_err(sysctl_error)?;
        set.insert(key, value).map_err(sysctl_error)?;
    }
    Ok(set)
}

fn sysctl_error(err: SysctlError) -> OciConfigError {
    match err {
        SysctlError::Uts => OciConfigError::new(
            ErrorCode::Unimplemented,
            OciConfigErrorKind::Invalid {
                field: "linux.sysctl",
            },
            "config.json linux.sysctl names a UTS namespace key, which is not supported",
        ),
        _ => OciConfigError::invalid("linux.sysctl"),
    }
}

fn strings<L: Limit, I: Limit>(list: Option<Bounded<BoundedStr<I>, L>>) -> Vec<String> {
    list.map(|b| b.0.into_iter().map(|s| s.0).collect())
        .unwrap_or_default()
}

/// 省略可能な既知フィールドを「省略」と「`null`」で区別して読む（OCI-4）。
///
/// `#[serde(default, deserialize_with = "present")]` と組み合わせ、キーが無い場合だけ `None` にする。
/// キーがある場合は `deserialize_option` を経由せず中身の型で直接読むため、`null` は中身の型
/// （object / array / string）に対する型不一致として serde_json が拒否し、`Data` エラーになる。
///
/// 根拠: OCI Runtime Spec の JSON Schema（`schema/config-schema.json`・`defs.json`・
/// `config-linux.json`・`defs-linux.json`）は、本パーサが解釈するフィールドのいずれにも `null` 型を
/// 許しておらず（object / array / string / boolean / uint32 のみ）、`null` が「省略」や「既定値」の
/// 意味を持つフィールドは無い。`null` を省略扱いすると、例えば `linux: null` の誤りが黙って
/// 「namespace・ID マッピング無し」に変わるため、fail-closed に拒否する。
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// JSON の object だけを受ける struct の読み込み（OCI-4）。
///
/// serde が derive した struct の実装は、serde_json では配列も「フィールドを宣言順に並べたもの」と
/// して受理する（例: `"root": ["rootfs", true]`・`"linux": []`）。OCI の JSON Schema でこれらは
/// `object` 型なので、map として読んでから中身を derive 実装へ渡し、配列・`null`・スカラーは
/// 型不一致（`Data`）として拒否する。重複キー検出・未知プロパティの無視・再帰上限は derive 実装と
/// serde_json の挙動のまま変わらない。raw 層の struct はトップレベルも含めて必ずこれで包む。
struct Obj<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Obj<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjVisitor<T> {
            type Value = Obj<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(map)).map(Obj)
            }
        }

        deserializer.deserialize_map(ObjVisitor(PhantomData))
    }
}

macro_rules! unapplied_fields {
    ($($variant:ident => $path:literal),* $(,)?) => {
        /// OCI Runtime Spec が定義するが本パーサが解釈・適用しないプロパティ（指定の有無のみ保持）。
        ///
        /// [`OciConfig::unapplied_fields`] が返す。値は保持しない（読み飛ばす）。TASK-29.2 が
        /// fail-closed の判断（拒否 / 最小権限で起動）に使う。モジュール doc「未解釈のセクション」参照。
        ///
        /// 本パーサが解釈しない主なもの: `process.capabilities` の `inheritable` / `ambient` と OCI 既定の部分集合でない指定
        /// （drop だけを解釈済み）、`process.noNewPrivileges`・`process.rlimits`（SEC-1・TASK-27.4.3 系）、`linux.seccomp`（CORE-5・
        /// TASK-38）、`linux.resources` のうち setter が無い項目（memory / cpu / pids / blockIO の weight・throttle は解釈済みで、
        /// `resources.rs` の型に正規化する）、`mounts[].uidMappings` / `gidMappings`、`hooks` 等。一覧は `schema/config-schema.json`・
        /// `defs.json`・`config-linux.json` が定義するプロパティから、解釈済みのものと `annotations`（任意のメタデータで、
        /// ランタイムの挙動を変えない）を除いたもの。
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum UnappliedField {
            $(
                #[doc = concat!("`", $path, "` が指定されている。")]
                $variant,
            )*
        }

        impl UnappliedField {
            /// JSON 上のパス（例: `linux.seccomp`。配列要素は `mounts[].uidMappings` の形）。
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $path,)*
                }
            }
        }

        /// 全種別（宣言順）。テストでの網羅照合に使う。
        #[cfg(test)]
        const UNAPPLIED_FIELDS: &[UnappliedField] = &[$(UnappliedField::$variant),*];
    };
}

unapplied_fields! {
    Hooks => "hooks",
    Domainname => "domainname",
    Solaris => "solaris",
    Windows => "windows",
    Vm => "vm",
    Zos => "zos",
    Freebsd => "freebsd",
    ProcessCommandLine => "process.commandLine",
    ProcessConsoleSize => "process.consoleSize",
    ProcessCapabilities => "process.capabilities",
    ProcessApparmorProfile => "process.apparmorProfile",
    ProcessOomScoreAdj => "process.oomScoreAdj",
    ProcessSelinuxLabel => "process.selinuxLabel",
    ProcessIoPriority => "process.ioPriority",
    ProcessNoNewPrivileges => "process.noNewPrivileges",
    ProcessScheduler => "process.scheduler",
    ProcessRlimits => "process.rlimits",
    ProcessExecCpuAffinity => "process.execCPUAffinity",
    ProcessUserUmask => "process.user.umask",
    ProcessUserUsername => "process.user.username",
    MountUidMappings => "mounts[].uidMappings",
    MountGidMappings => "mounts[].gidMappings",
    LinuxDevices => "linux.devices",
    LinuxNetDevices => "linux.netDevices",
    LinuxResourcesMemoryReservation => "linux.resources.memory.reservation",
    LinuxResourcesMemoryKernel => "linux.resources.memory.kernel",
    LinuxResourcesMemoryKernelTcp => "linux.resources.memory.kernelTCP",
    LinuxResourcesMemorySwappiness => "linux.resources.memory.swappiness",
    LinuxResourcesMemoryDisableOomKiller => "linux.resources.memory.disableOOMKiller",
    LinuxResourcesMemoryUseHierarchy => "linux.resources.memory.useHierarchy",
    LinuxResourcesMemoryCheckBeforeUpdate => "linux.resources.memory.checkBeforeUpdate",
    LinuxResourcesCpuShares => "linux.resources.cpu.shares",
    LinuxResourcesCpuCpus => "linux.resources.cpu.cpus",
    LinuxResourcesCpuMems => "linux.resources.cpu.mems",
    LinuxResourcesCpuRealtimeRuntime => "linux.resources.cpu.realtimeRuntime",
    LinuxResourcesCpuRealtimePeriod => "linux.resources.cpu.realtimePeriod",
    LinuxResourcesCpuBurst => "linux.resources.cpu.burst",
    LinuxResourcesCpuIdle => "linux.resources.cpu.idle",
    LinuxResourcesBlockIoLeafWeight => "linux.resources.blockIO.leafWeight",
    LinuxResourcesBlockIoWeightDevice => "linux.resources.blockIO.weightDevice",
    LinuxResourcesBlockIoLeafWeightDevice => "linux.resources.blockIO.leafWeightDevice",
    LinuxResourcesHugepageLimits => "linux.resources.hugepageLimits",
    LinuxResourcesNetwork => "linux.resources.network",
    LinuxResourcesRdma => "linux.resources.rdma",
    LinuxResourcesUnified => "linux.resources.unified",
    LinuxResourcesDevices => "linux.resources.devices",
    LinuxRootfsPropagation => "linux.rootfsPropagation",
    LinuxSeccomp => "linux.seccomp",
    LinuxMountLabel => "linux.mountLabel",
    LinuxIntelRdt => "linux.intelRdt",
    LinuxMemoryPolicy => "linux.memoryPolicy",
    LinuxPersonality => "linux.personality",
    LinuxTimeOffsets => "linux.timeOffsets",
}

/// 解釈しない既知プロパティの「指定の有無」だけを記録するマーカー。
///
/// `#[serde(default)]` で省略時は `false`。キーがあれば値を `IgnoredAny` で読み飛ばし（確保しない。
/// ネストも反復処理で辿る）、`true` にする。値を解釈しないため `null` を含むどの値でも「指定あり」と
/// みなす（fail-closed 側に倒す）。キーの重複は既知フィールドとして serde の重複検出で拒否される。
#[derive(Clone, Copy, Default)]
struct Seen(bool);

impl<'de> Deserialize<'de> for Seen {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        de::IgnoredAny::deserialize(deserializer).map(|_| Seen(true))
    }
}

// ---------------------------------------------------------------------------
// raw 層（非公開。JSON の形をそのまま受ける）
//
// 省略可能な既知フィールドは必ず `#[serde(default, deserialize_with = "present")]` を付ける
// （`null` を省略として受理しないため）。`#[serde(default)] bool` は serde_json が `null` を
// 型不一致として拒否するため `present` を要しない。struct 型のフィールド・配列要素は `Obj` で包み
// （配列を struct として受理しないため）、列挙値は文字列として読む（`RawNamespaceKind`）。
// 解釈しない既知プロパティは `#[serde(default)] Seen` で指定の有無だけを記録する（`UnappliedField`）。
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawConfig {
    oci_version: BoundedStr<OciVersionLimit>,
    root: Obj<RawRoot>,
    #[serde(default, deserialize_with = "present")]
    process: Option<Obj<RawProcess>>,
    #[serde(default, deserialize_with = "present")]
    hostname: Option<BoundedStr<HostnameLimit>>,
    #[serde(default, deserialize_with = "present")]
    mounts: Option<Bounded<Obj<RawMount>, MountsLimit>>,
    #[serde(default, deserialize_with = "present")]
    linux: Option<Obj<RawLinux>>,
    #[serde(default)]
    hooks: Seen,
    #[serde(default)]
    domainname: Seen,
    #[serde(default)]
    solaris: Seen,
    #[serde(default)]
    windows: Seen,
    #[serde(default)]
    vm: Seen,
    #[serde(default)]
    zos: Seen,
    #[serde(default)]
    freebsd: Seen,
}

#[derive(Deserialize)]
struct RawRoot {
    path: BoundedStr<RootPathLimit>,
    #[serde(default)]
    readonly: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawProcess {
    #[serde(default)]
    terminal: bool,
    user: Obj<RawUser>,
    args: Bounded<BoundedStr<ArgLimit>, ArgsLimit>,
    #[serde(default, deserialize_with = "present")]
    env: Option<Bounded<BoundedStr<EnvItemLimit>, EnvLimit>>,
    cwd: BoundedStr<CwdLimit>,
    #[serde(default)]
    command_line: Seen,
    #[serde(default)]
    console_size: Seen,
    #[serde(default, deserialize_with = "present")]
    capabilities: Option<Obj<RawCapabilities>>,
    #[serde(default)]
    apparmor_profile: Seen,
    #[serde(default)]
    oom_score_adj: Seen,
    #[serde(default)]
    selinux_label: Seen,
    #[serde(default)]
    io_priority: Seen,
    #[serde(default)]
    no_new_privileges: Seen,
    #[serde(default)]
    scheduler: Seen,
    #[serde(default)]
    rlimits: Seen,
    #[serde(default, rename = "execCPUAffinity")]
    exec_cpu_affinity: Seen,
}

/// `process.capabilities`（OCI Runtime Spec の 5 集合。未知キーは fail-closed に拒否する）。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCapabilities {
    #[serde(default, deserialize_with = "present")]
    bounding: Option<Bounded<BoundedStr<CapNameLimit>, CapsLimit>>,
    #[serde(default, deserialize_with = "present")]
    effective: Option<Bounded<BoundedStr<CapNameLimit>, CapsLimit>>,
    #[serde(default, deserialize_with = "present")]
    inheritable: Option<Bounded<BoundedStr<CapNameLimit>, CapsLimit>>,
    #[serde(default, deserialize_with = "present")]
    permitted: Option<Bounded<BoundedStr<CapNameLimit>, CapsLimit>>,
    #[serde(default, deserialize_with = "present")]
    ambient: Option<Bounded<BoundedStr<CapNameLimit>, CapsLimit>>,
}

type RawCapList = Option<Bounded<BoundedStr<CapNameLimit>, CapsLimit>>;

/// 名前の配列を集合へ変換する。未知名・`CAP_` なし・小文字は `InvalidArgument`（値は載せない）。
/// キーが無い配列は空集合（runc の nil と同じ）。重複は集合として吸収する。
fn parse_cap_list(list: &RawCapList) -> Result<CapabilitySet, OciConfigError> {
    let mut set = CapabilitySet::empty();
    for name in list.iter().flat_map(|b| b.0.iter()) {
        let cap = Capability::from_name(&name.0)
            .ok_or_else(|| OciConfigError::invalid("process.capabilities"))?;
        set = set.with(cap);
    }
    Ok(set)
}

/// `process.capabilities` を許可集合へ解釈する（SEC-1・CRI-2）。
///
/// 返す真偽値は「解釈できなかった指定がある」（`UnappliedField::ProcessCapabilities` を記録する）。
/// 解釈済みにするのは、bounding / permitted / effective の 3 集合が互いに等しく、かつ OCI 既定集合の
/// 部分集合（drop だけ）の場合に限る。`inheritable` / `ambient` が空でない指定、集合ごとに違う指定、
/// 既定外を含む指定（add）は未適用として拒否側へ倒す。オブジェクトが無ければ OCI 既定集合。
fn convert_capabilities(
    raw: Option<&Obj<RawCapabilities>>,
) -> Result<(ContainerCapabilities, bool), OciConfigError> {
    let Some(Obj(c)) = raw else {
        return Ok((ContainerCapabilities::oci_default(), false));
    };
    let bounding = parse_cap_list(&c.bounding)?;
    let effective = parse_cap_list(&c.effective)?;
    let permitted = parse_cap_list(&c.permitted)?;
    let inheritable = parse_cap_list(&c.inheritable)?;
    let ambient = parse_cap_list(&c.ambient)?;
    let uniform = bounding == effective && bounding == permitted;
    let extra = !inheritable.is_empty() || !ambient.is_empty();
    match ContainerCapabilities::restrict(bounding) {
        Ok(caps) if uniform && !extra => Ok((caps, false)),
        _ => Ok((ContainerCapabilities::oci_default(), true)),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawUser {
    uid: u32,
    gid: u32,
    #[serde(default, deserialize_with = "present")]
    additional_gids: Option<Bounded<u32, GidsLimit>>,
    #[serde(default)]
    umask: Seen,
    #[serde(default)]
    username: Seen,
}

#[derive(Deserialize)]
struct RawMount {
    destination: BoundedStr<MountDestLimit>,
    #[serde(default, rename = "type", deserialize_with = "present")]
    fs_type: Option<BoundedStr<MountTypeLimit>>,
    #[serde(default, deserialize_with = "present")]
    source: Option<BoundedStr<MountSourceLimit>>,
    #[serde(default, deserialize_with = "present")]
    options: Option<Bounded<BoundedStr<MountOptionLimit>, MountOptionsLimit>>,
    #[serde(default, rename = "uidMappings")]
    uid_mappings: Seen,
    #[serde(default, rename = "gidMappings")]
    gid_mappings: Seen,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLinux {
    #[serde(default, deserialize_with = "present")]
    namespaces: Option<Bounded<Obj<RawNamespace>, NamespacesLimit>>,
    #[serde(default, deserialize_with = "present")]
    uid_mappings: Option<Bounded<Obj<RawIdMapping>, UidMappingsLimit>>,
    #[serde(default, deserialize_with = "present")]
    gid_mappings: Option<Bounded<Obj<RawIdMapping>, GidMappingsLimit>>,
    #[serde(default)]
    devices: Seen,
    #[serde(default)]
    net_devices: Seen,
    #[serde(default, deserialize_with = "present")]
    resources: Option<Obj<RawResources>>,
    #[serde(default, deserialize_with = "present")]
    cgroups_path: Option<BoundedStr<CgroupsPathLimit>>,
    #[serde(default)]
    rootfs_propagation: Seen,
    #[serde(default)]
    seccomp: Seen,
    #[serde(default, deserialize_with = "present")]
    sysctl: Option<RawSysctls>,
    #[serde(default, deserialize_with = "present")]
    masked_paths: Option<Bounded<BoundedStr<MaskedPathLimit>, MaskedPathsLimit>>,
    #[serde(default, deserialize_with = "present")]
    readonly_paths: Option<Bounded<BoundedStr<ReadonlyPathLimit>, ReadonlyPathsLimit>>,
    #[serde(default)]
    mount_label: Seen,
    #[serde(default)]
    intel_rdt: Seen,
    #[serde(default)]
    memory_policy: Seen,
    #[serde(default)]
    personality: Seen,
    #[serde(default)]
    time_offsets: Seen,
}

/// `linux.resources`（CORE-3・CORE-4）。cgroup v2 で表せて setter がある項目だけを解釈し、
/// 残りの既知項目は [`UnappliedField`] に記録して `create` / `start` が拒否する。
///
/// 未知のキーは OCI の拡張性規則（無視）に従わず、`deny_unknown_fields` で `Data` として拒否する。新しい版の
/// spec にある制限を黙って落とすと、指定より弱い資源制限で起動する経路になるため（SEC-1・fail-closed）。
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawResources {
    #[serde(default, deserialize_with = "present")]
    memory: Option<Obj<RawMemory>>,
    #[serde(default, deserialize_with = "present")]
    cpu: Option<Obj<RawCpu>>,
    #[serde(default, deserialize_with = "present")]
    pids: Option<Obj<RawPids>>,
    #[serde(default, rename = "blockIO", deserialize_with = "present")]
    block_io: Option<Obj<RawBlockIo>>,
    #[serde(default)]
    hugepage_limits: Seen,
    #[serde(default)]
    network: Seen,
    #[serde(default)]
    rdma: Seen,
    #[serde(default)]
    unified: Seen,
    #[serde(default)]
    devices: Seen,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMemory {
    #[serde(default, deserialize_with = "present")]
    limit: Option<i64>,
    #[serde(default, deserialize_with = "present")]
    swap: Option<i64>,
    #[serde(default)]
    reservation: Seen,
    #[serde(default)]
    kernel: Seen,
    #[serde(default, rename = "kernelTCP")]
    kernel_tcp: Seen,
    #[serde(default)]
    swappiness: Seen,
    #[serde(default, rename = "disableOOMKiller")]
    disable_oom_killer: Seen,
    #[serde(default, rename = "useHierarchy")]
    use_hierarchy: Seen,
    #[serde(default, rename = "checkBeforeUpdate")]
    check_before_update: Seen,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCpu {
    #[serde(default, deserialize_with = "present")]
    quota: Option<i64>,
    #[serde(default, deserialize_with = "present")]
    period: Option<u64>,
    #[serde(default)]
    shares: Seen,
    #[serde(default)]
    cpus: Seen,
    #[serde(default)]
    mems: Seen,
    #[serde(default, rename = "realtimeRuntime")]
    realtime_runtime: Seen,
    #[serde(default, rename = "realtimePeriod")]
    realtime_period: Seen,
    #[serde(default)]
    burst: Seen,
    #[serde(default)]
    idle: Seen,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPids {
    #[serde(default, deserialize_with = "present")]
    limit: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawBlockIo {
    #[serde(default, deserialize_with = "present")]
    weight: Option<u16>,
    #[serde(default, deserialize_with = "present")]
    throttle_read_bps_device: Option<Bounded<Obj<RawThrottleDevice>, ThrottleReadBpsLimit>>,
    #[serde(default, deserialize_with = "present")]
    throttle_write_bps_device: Option<Bounded<Obj<RawThrottleDevice>, ThrottleWriteBpsLimit>>,
    #[serde(
        default,
        rename = "throttleReadIOPSDevice",
        deserialize_with = "present"
    )]
    throttle_read_iops_device: Option<Bounded<Obj<RawThrottleDevice>, ThrottleReadIopsLimit>>,
    #[serde(
        default,
        rename = "throttleWriteIOPSDevice",
        deserialize_with = "present"
    )]
    throttle_write_iops_device: Option<Bounded<Obj<RawThrottleDevice>, ThrottleWriteIopsLimit>>,
    #[serde(default)]
    leaf_weight: Seen,
    #[serde(default)]
    weight_device: Seen,
    #[serde(default)]
    leaf_weight_device: Seen,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawThrottleDevice {
    major: i64,
    minor: i64,
    rate: u64,
}

#[derive(Deserialize)]
struct RawNamespace {
    #[serde(rename = "type")]
    kind: RawNamespaceKind,
    #[serde(default, deserialize_with = "present")]
    path: Option<BoundedStr<NamespacePathLimit>>,
}

/// OCI Runtime Spec が定める `linux.namespaces[].type` の値（OCI-4）。
const NAMESPACE_TYPES: &[&str] = &[
    "pid", "network", "mount", "ipc", "uts", "user", "cgroup", "time",
];

/// `linux.namespaces[].type` を文字列として読む。
///
/// derive した unit variant の enum は、serde_json では文字列以外（`null`・数値・配列等）を
/// `ExpectedSomeValue`（`Syntax`）に分類するため、構文は正しい JSON の型不一致が「構文エラー」に
/// なる。文字列として読めば型不一致は `invalid type`、未知の値は `unknown variant` となり、
/// どちらも他フィールドと同じ `Data` に揃う。文字列は借用で照合し、確保しない。
struct RawNamespaceKind(NamespaceKind);

impl<'de> Deserialize<'de> for RawNamespaceKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KindVisitor;

        impl Visitor<'_> for KindVisitor {
            type Value = RawNamespaceKind;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a namespace type string")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let kind = match v {
                    "pid" => NamespaceKind::Pid,
                    "network" => NamespaceKind::Network,
                    "mount" => NamespaceKind::Mount,
                    "ipc" => NamespaceKind::Ipc,
                    "uts" => NamespaceKind::Uts,
                    "user" => NamespaceKind::User,
                    "cgroup" => NamespaceKind::Cgroup,
                    "time" => NamespaceKind::Time,
                    _ => return Err(E::unknown_variant(v, NAMESPACE_TYPES)),
                };
                Ok(RawNamespaceKind(kind))
            }
        }

        deserializer.deserialize_str(KindVisitor)
    }
}

#[derive(Deserialize)]
struct RawIdMapping {
    #[serde(rename = "containerID")]
    container_id: u32,
    #[serde(rename = "hostID")]
    host_id: u32,
    size: u32,
}

// ---------------------------------------------------------------------------
// 公開型（検証済み）
// ---------------------------------------------------------------------------

/// SemVer 2.0.0 の識別子列（`.` 区切り・各要素は非空の `[0-9A-Za-z-]`）か判定する。
/// `numeric_no_leading_zero` が真なら、数字のみの要素の先頭ゼロを拒否する（pre-release 用）。
fn is_semver_identifiers(text: &str, numeric_no_leading_zero: bool) -> bool {
    !text.is_empty()
        && text.split('.').all(|id| {
            !id.is_empty()
                && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !(numeric_no_leading_zero
                    && id.len() > 1
                    && id.starts_with('0')
                    && id.bytes().all(|b| b.is_ascii_digit()))
        })
}

/// `1.MINOR.PATCH[-prerelease][+build]` の構文か判定する（OCI Runtime Spec の `ociVersion` は
/// SemVer 2.0.0。OCI-4）。`1.foo`・`1..2`・`1.0` 等は拒否する。
fn is_oci_1x_semver(value: &str) -> bool {
    let (rest, build) = match value.split_once('+') {
        Some((r, b)) => (r, Some(b)),
        None => (value, None),
    };
    if build.is_some_and(|b| !is_semver_identifiers(b, false)) {
        return false;
    }
    let (core, pre) = match rest.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (rest, None),
    };
    if pre.is_some_and(|p| !is_semver_identifiers(p, true)) {
        return false;
    }
    let mut parts = core.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let numeric = |t: &str| {
        !t.is_empty()
            && t.bytes().all(|b| b.is_ascii_digit())
            && (t.len() == 1 || !t.starts_with('0'))
    };
    major == "1" && numeric(minor) && numeric(patch)
}

/// 検証済みの OCI Runtime Spec バージョン（`1.x` 系のみ受理）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciVersion(String);

impl OciVersion {
    fn parse(value: String) -> Result<Self, OciConfigError> {
        if is_oci_1x_semver(&value) {
            Ok(Self(value))
        } else {
            Err(OciConfigError::invalid("ociVersion"))
        }
    }

    /// バージョン文字列（例: `1.2.0`）。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `root`（コンテナの rootfs）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OciRoot {
    path: PathBuf,
    readonly: bool,
}

impl OciRoot {
    /// rootfs のパス（bundle からの相対または絶対。解決は create 側の責務）。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// rootfs を読み取り専用にするか。
    pub fn readonly(&self) -> bool {
        self.readonly
    }
}

/// `process.user`。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OciUser {
    uid: u32,
    gid: u32,
    additional_gids: Vec<u32>,
}

impl OciUser {
    /// コンテナ内の UID。
    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// コンテナ内の GID。
    pub fn gid(&self) -> u32 {
        self.gid
    }

    /// 補助グループ ID。
    pub fn additional_gids(&self) -> &[u32] {
        &self.additional_gids
    }
}

/// `process`。`args` は 1 件以上、`cwd` は `/` 始まりであることを検証済み。
///
/// `env` の `KEY=VALUE` 形式・NUL 検査と、実行パスを含む合計長の上限は `exec::Entrypoint::new` が
/// 担う（ここでは件数と 1 要素の長さのみ）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OciProcess {
    terminal: bool,
    user: OciUser,
    args: Vec<String>,
    env: Vec<String>,
    cwd: PathBuf,
}

impl OciProcess {
    /// 端末を割り当てるか。
    pub fn terminal(&self) -> bool {
        self.terminal
    }

    /// 実行ユーザー。
    pub fn user(&self) -> &OciUser {
        &self.user
    }

    /// 実行するコマンドと引数（1 件以上）。
    ///
    /// 検証は件数だけで、`args[0]` の空文字・実行可能性の検証は `exec::Entrypoint` 側の担当。名前だけの `args[0]` を
    /// `process.env` の `PATH` で解決するのも exec 側（pivot 後の子。OCI-1）。`/` を含む相対パスも exec 側が pivot と
    /// `process.cwd` の適用後に cwd 起点で解決する（`..` は拒否。OCI-1・OCI-4）。
    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// 環境変数（未検証の `KEY=VALUE` 文字列）。
    pub fn env(&self) -> &[String] {
        &self.env
    }

    /// 作業ディレクトリ（コンテナ内の絶対パス）。
    pub fn cwd(&self) -> &Path {
        &self.cwd
    }
}

/// `mounts[]` の 1 件。
///
/// `destination` は TASK-29.1.2 で正規化・トラバーサル拒否済み（`MountDestination`）。symlink 解決は create 側の担当。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OciMount {
    destination: MountDestination,
    fs_type: Option<String>,
    source: Option<PathBuf>,
    options: Vec<String>,
}

impl OciMount {
    /// 正規化済みのマウント先（コンテナ内の `/` 始まりパス。CORE-2・OCI-4）。
    pub fn destination(&self) -> &Path {
        self.destination.as_path()
    }

    /// 利用者指定の tmpfs(検証済み)を Landlock のルール生成へ渡すための `mounts[]` 相当の 1 件にする
    /// (SUP-12・CORE-5)。`nosuid`・`nodev` を常に付け、`ro` / `rw`・`noexec` は型付きの属性から導く。
    #[cfg(target_os = "linux")]
    pub(crate) fn from_user_tmpfs(spec: &crate::tmpfs::TmpfsMountSpec) -> Self {
        let mut options = vec![
            if spec.read_only { "ro" } else { "rw" }.to_owned(),
            "nosuid".to_owned(),
            "nodev".to_owned(),
        ];
        if !spec.exec {
            options.push("noexec".to_owned());
        }
        Self {
            destination: spec.destination.clone(),
            fs_type: Some("tmpfs".to_owned()),
            source: None,
            options,
        }
    }

    /// 起動オプションで足す bind の 1 件を作る（CDI の mounts。GPU-2・SEC-1）。
    ///
    /// start が `config.json` の `mounts[]` の後ろへ足し、種類・オプション・元・宛先を同じ規則で検証する（`OciConfig::with_appended_mounts`）。
    /// - エラー: 宛先が `mounts[].destination` の字句規則に反すれば `InvalidArgument`（固定文言。値を含まない）
    pub fn bind(
        destination: &str,
        source: &Path,
        options: Vec<String>,
    ) -> Result<Self, OciConfigError> {
        Ok(Self {
            destination: MountDestination::parse(destination)?,
            fs_type: Some("bind".to_owned()),
            source: Some(source.to_path_buf()),
            options,
        })
    }

    /// 検証済みのマウント先型。
    pub fn mount_destination(&self) -> &MountDestination {
        &self.destination
    }

    /// rootfs（ホスト基準の絶対パス）配下のマウント先を返す。字句上の保証のみ（`MountDestination::resolve_in`）。
    pub fn destination_in(&self, rootfs: &Path) -> Result<PathBuf, OciConfigError> {
        self.destination.resolve_in(rootfs)
    }

    /// ファイルシステム種別。
    pub fn fs_type(&self) -> Option<&str> {
        self.fs_type.as_deref()
    }

    /// マウント元。
    pub fn source(&self) -> Option<&Path> {
        self.source.as_deref()
    }

    /// マウントオプション。
    pub fn options(&self) -> &[String] {
        &self.options
    }
}

/// `linux.namespaces[].type`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NamespaceKind {
    /// PID namespace。
    Pid,
    /// ネットワーク namespace。
    Network,
    /// マウント namespace。
    Mount,
    /// IPC namespace。
    Ipc,
    /// UTS namespace。
    Uts,
    /// ユーザー namespace。
    User,
    /// cgroup namespace。
    Cgroup,
    /// 時刻 namespace。
    Time,
}

/// `linux.namespaces[]` の 1 件。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OciNamespace {
    kind: NamespaceKind,
    path: Option<PathBuf>,
}

impl OciNamespace {
    /// namespace の種別。
    pub fn kind(&self) -> NamespaceKind {
        self.kind
    }

    /// 既存 namespace に参加する場合のパス。
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

/// `linux.uidMappings` / `gidMappings` の 1 件。`size` は 1 以上を検証済み。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct OciIdMapping {
    container_id: u32,
    host_id: u32,
    size: u32,
}

impl OciIdMapping {
    /// コンテナ側の開始 ID。
    pub fn container_id(&self) -> u32 {
        self.container_id
    }

    /// ホスト側の開始 ID。
    pub fn host_id(&self) -> u32 {
        self.host_id
    }

    /// 範囲の長さ。
    pub fn size(&self) -> u32 {
        self.size
    }
}

/// 検証済みの `config.json`。生成経路は [`load_config`] / [`parse_config_bytes`] のみ。
///
/// 「形式が正しく上限内」であることを示すだけで、実行してよいことは示さない。解釈しない指定は
/// [`OciConfig::unapplied_fields`] に残る。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OciConfig {
    oci_version: OciVersion,
    root: OciRoot,
    process: Option<OciProcess>,
    hostname: Option<String>,
    mounts: Vec<OciMount>,
    namespaces: Vec<OciNamespace>,
    uid_mappings: Vec<OciIdMapping>,
    gid_mappings: Vec<OciIdMapping>,
    masked_paths: Vec<ProtectedPath>,
    readonly_paths: Vec<ProtectedPath>,
    sysctls: SysctlSet,
    resources: Option<LinuxResourceLimits>,
    cgroups_path: Option<CgroupsPath>,
    capabilities: ContainerCapabilities,
    unapplied: Vec<UnappliedField>,
}

impl OciConfig {
    /// `root.readonly` を true にした複製を返す(狭める方向だけ。`readonly:true` を false に戻す経路は無い)。
    ///
    /// 呼び出し元は launcher の `Inner::launch`。起動オプションの `--read-only`(CLI-1・SUP-12)があるとき、
    /// Landlock の root 規則・分離の記録・mount の RDONLY が同じ実効値になるよう、この複製を Landlock 側へ渡す。
    #[cfg(target_os = "linux")]
    pub(crate) fn with_root_readonly_forced(&self) -> Self {
        let mut forced = self.clone();
        forced.root.readonly = true;
        forced
    }

    /// 指定されているが本パーサが解釈・適用しないプロパティ（[`UnappliedField`] の宣言順・重複なし）。
    ///
    /// 空でない場合、その指定は `OciConfig` のどのアクセサにも反映されていない。create（TASK-29.2）は
    /// これを確認せずに起動してはならず、実際に `Unimplemented` で拒否する（fail-closed。SEC-1・CORE-5）。
    pub fn unapplied_fields(&self) -> &[UnappliedField] {
        &self.unapplied
    }

    /// `process.capabilities` から解釈した許可集合（無指定は OCI 既定集合。OCI 既定の部分集合、つまり
    /// drop だけを受ける。add・`inheritable`・`ambient` は [`UnappliedField::ProcessCapabilities`]
    /// として拒否側へ倒すため、ここには反映されない。SEC-1・CRI-2）。
    pub fn capabilities(&self) -> ContainerCapabilities {
        self.capabilities
    }

    /// `linux.maskedPaths`（検証済み。固定集合に**追加**する指定で、固定集合を外す・緩める手段ではない。
    /// 適用は pivot 前の `masked_paths` 段。SEC-2・TASK-29 追補）。
    ///
    /// 要素は絶対パス必須で、`..`・NUL・バックスラッシュ・`/` のみ・空文字を拒否し、連続 `/`・`.` 要素・末尾 `/`
    /// を正規化する（[`ProtectedPath`]。`mounts[].destination` と規則を共有するが相対パスは拒否）。件数は
    /// [`CONFIG_MAX_MASKED_PATHS`] / [`CONFIG_MAX_READONLY_PATHS`]、1 要素は [`CONFIG_MAX_PATH_BYTES`] 以下。指定は固定集合
    /// （`crate::path_masks`）に追加されるだけで、空配列・省略でも固定集合は適用される（外す・
    /// 緩める手段は無い）。存在しないパス（ENOENT）は runc と同様に飛ばし、
    /// 存在するのに適用できなければ起動を止める（OCI Runtime Spec は存在しない場合を規定しない）。経路の途中に
    /// symlink・非ディレクトリがあれば runc と違い拒否する（rootfs 内の symlink を辿らない）。
    pub fn masked_paths(&self) -> &[ProtectedPath] {
        &self.masked_paths
    }

    /// `linux.readonlyPaths`（検証済み。固定集合に**追加**する指定。適用は pivot 前の `readonly_paths` 段。
    /// SEC-2・TASK-29 追補）。
    pub fn readonly_paths(&self) -> &[ProtectedPath] {
        &self.readonly_paths
    }

    /// `linux.sysctl`（検証済み。namespaced のキー〔IPC 系・net 系〕だけ。適用は pivot 前の `apply_sysctls` 段で、
    /// 要る名前空間との整合は start と launcher が確かめる。CRI-2・CORE-3・SEC-1）。
    pub fn sysctls(&self) -> &SysctlSet {
        &self.sysctls
    }

    /// `linux.resources`（解釈済みの項目のみ。キーが無ければ `None`、`{}` は全項目 `None` の `Some`。
    /// cgroup v2 への反映は start の cgroup 連鎖が行う。CORE-3・CORE-4）。
    pub fn linux_resources(&self) -> Option<&LinuxResourceLimits> {
        self.resources.as_ref()
    }

    /// `linux.cgroupsPath`（値は配置に使わない方針で、指定があれば create / start が拒否する）。
    pub fn cgroups_path(&self) -> Option<&CgroupsPath> {
        self.cgroups_path.as_ref()
    }

    /// `ociVersion`。
    pub fn oci_version(&self) -> &OciVersion {
        &self.oci_version
    }

    /// `root`。
    pub fn root(&self) -> &OciRoot {
        &self.root
    }

    /// `process`（省略可。TASK-29.2 の `create` は `None` を拒否する）。
    pub fn process(&self) -> Option<&OciProcess> {
        self.process.as_ref()
    }

    /// `hostname`（形式の検証は `exec::Hostname` 側で行う）。
    pub fn hostname(&self) -> Option<&str> {
        self.hostname.as_deref()
    }

    /// `mounts`。
    pub fn mounts(&self) -> &[OciMount] {
        &self.mounts
    }

    /// 起動オプションの bind（CDI の mounts）を `mounts[]` の後ろへ足す（GPU-2・SEC-1）。start が検証の前に呼び、以後の検査・
    /// 監査・Landlock の規則は `config.json` の項目と同じに扱う。
    /// - エラー: 合計が [`CONFIG_MAX_MOUNTS`] を超えれば `ResourceExhausted`
    pub(crate) fn with_appended_mounts(
        mut self,
        extra: &[OciMount],
    ) -> Result<Self, crate::traits::TraitError> {
        if self.mounts.len().saturating_add(extra.len()) > CONFIG_MAX_MOUNTS {
            return Err(crate::traits::TraitError::new(
                ErrorCode::ResourceExhausted,
                "config.json mounts and launch option mounts exceed the mount limit",
            ));
        }
        self.mounts.extend_from_slice(extra);
        Ok(self)
    }

    /// `linux.namespaces`。
    pub fn namespaces(&self) -> &[OciNamespace] {
        &self.namespaces
    }

    /// `linux.uidMappings`。
    pub fn uid_mappings(&self) -> &[OciIdMapping] {
        &self.uid_mappings
    }

    /// `linux.gidMappings`。
    pub fn gid_mappings(&self) -> &[OciIdMapping] {
        &self.gid_mappings
    }
}

// ---------------------------------------------------------------------------
// 検証（raw 層 → 公開型）
// ---------------------------------------------------------------------------

/// パス文字列の共通検証（空・NUL を拒否）。
fn checked_path(value: String, field: &'static str) -> Result<PathBuf, OciConfigError> {
    if value.is_empty() || value.contains('\0') {
        return Err(OciConfigError::invalid(field));
    }
    Ok(PathBuf::from(value))
}

fn convert_mappings<L: Limit>(
    list: Option<Bounded<Obj<RawIdMapping>, L>>,
    field: &'static str,
) -> Result<Vec<OciIdMapping>, OciConfigError> {
    list.map(|b| b.0)
        .unwrap_or_default()
        .into_iter()
        .map(|Obj(m)| {
            // 範囲の排他的終端（先頭 ID + size）が 2^32 以下であることを container 側・host 側の双方で
            // 検証する。u64 に広げて比較し、u32::MAX 単独の範囲（終端がちょうど 2^32）も受理する。
            let fits = |start: u32| u64::from(start) + u64::from(m.size) <= 1u64 << 32;
            if m.size == 0 || !fits(m.container_id) || !fits(m.host_id) {
                return Err(OciConfigError::invalid(field));
            }
            Ok(OciIdMapping {
                container_id: m.container_id,
                host_id: m.host_id,
                size: m.size,
            })
        })
        .collect()
}

fn convert_process(raw: RawProcess) -> Result<OciProcess, OciConfigError> {
    let args = strings(Some(raw.args));
    if args.is_empty() {
        return Err(OciConfigError::invalid("process.args"));
    }
    // コンテナ内パスは Linux 表記なので、ホスト OS の `is_absolute` ではなく先頭 `/` で判定する。
    if !raw.cwd.0.starts_with('/') {
        return Err(OciConfigError::invalid("process.cwd"));
    }
    let cwd = checked_path(raw.cwd.0, "process.cwd")?;
    Ok(OciProcess {
        terminal: raw.terminal,
        user: OciUser {
            uid: raw.user.0.uid,
            gid: raw.user.0.gid,
            additional_gids: raw.user.0.additional_gids.map(|b| b.0).unwrap_or_default(),
        },
        args,
        env: strings(raw.env),
        cwd,
    })
}

fn convert_mount(raw: RawMount) -> Result<OciMount, OciConfigError> {
    Ok(OciMount {
        destination: MountDestination::parse(&raw.destination.0)?,
        fs_type: raw.fs_type.map(|s| s.0),
        source: raw
            .source
            .map(|s| checked_path(s.0, "mounts[].source"))
            .transpose()?,
        options: strings(raw.options),
    })
}

/// `linux.maskedPaths` / `linux.readonlyPaths` を検証済みの型へ変換する（絶対パス必須）。
fn convert_protected_paths<L: Limit>(
    list: Option<Bounded<BoundedStr<L>, impl Limit>>,
    field: &'static str,
) -> Result<Vec<ProtectedPath>, OciConfigError> {
    list.map(|b| b.0)
        .unwrap_or_default()
        .into_iter()
        .map(|s| {
            ProtectedPath::parse(&s.0, CONFIG_MAX_PATH_BYTES)
                .ok_or_else(|| OciConfigError::invalid(field))
        })
        .collect()
}

/// `linux.resources` の未対応の既知項目の指定の有無を記録する（`UnappliedField`）。
fn mark_resources(r: &RawResources, mark: &mut impl FnMut(Seen, UnappliedField)) {
    mark(
        r.hugepage_limits,
        UnappliedField::LinuxResourcesHugepageLimits,
    );
    mark(r.network, UnappliedField::LinuxResourcesNetwork);
    mark(r.rdma, UnappliedField::LinuxResourcesRdma);
    mark(r.unified, UnappliedField::LinuxResourcesUnified);
    mark(r.devices, UnappliedField::LinuxResourcesDevices);
    if let Some(Obj(m)) = &r.memory {
        mark(
            m.reservation,
            UnappliedField::LinuxResourcesMemoryReservation,
        );
        mark(m.kernel, UnappliedField::LinuxResourcesMemoryKernel);
        mark(m.kernel_tcp, UnappliedField::LinuxResourcesMemoryKernelTcp);
        mark(m.swappiness, UnappliedField::LinuxResourcesMemorySwappiness);
        mark(
            m.disable_oom_killer,
            UnappliedField::LinuxResourcesMemoryDisableOomKiller,
        );
        mark(
            m.use_hierarchy,
            UnappliedField::LinuxResourcesMemoryUseHierarchy,
        );
        mark(
            m.check_before_update,
            UnappliedField::LinuxResourcesMemoryCheckBeforeUpdate,
        );
    }
    if let Some(Obj(c)) = &r.cpu {
        mark(c.shares, UnappliedField::LinuxResourcesCpuShares);
        mark(c.cpus, UnappliedField::LinuxResourcesCpuCpus);
        mark(c.mems, UnappliedField::LinuxResourcesCpuMems);
        mark(
            c.realtime_runtime,
            UnappliedField::LinuxResourcesCpuRealtimeRuntime,
        );
        mark(
            c.realtime_period,
            UnappliedField::LinuxResourcesCpuRealtimePeriod,
        );
        mark(c.burst, UnappliedField::LinuxResourcesCpuBurst);
        mark(c.idle, UnappliedField::LinuxResourcesCpuIdle);
    }
    if let Some(Obj(b)) = &r.block_io {
        mark(
            b.leaf_weight,
            UnappliedField::LinuxResourcesBlockIoLeafWeight,
        );
        mark(
            b.weight_device,
            UnappliedField::LinuxResourcesBlockIoWeightDevice,
        );
        mark(
            b.leaf_weight_device,
            UnappliedField::LinuxResourcesBlockIoLeafWeightDevice,
        );
    }
}

/// 1 つの throttle リストを `(major, minor)` ごとの表へ詰める。同じリスト内の重複デバイス・不正な番号・
/// 範囲外の rate（`0`・`u64::MAX`）は `Invalid`（`field` はリストのキー名）。
fn merge_throttles<L: Limit>(
    list: Option<Bounded<Obj<RawThrottleDevice>, L>>,
    field: &'static str,
    table: &mut BTreeMap<(u32, u32), IoThrottle>,
    set: impl Fn(&mut IoThrottle, u64),
) -> Result<(), OciConfigError> {
    let mut seen = BTreeSet::new();
    for Obj(d) in list.map(|b| b.0).unwrap_or_default() {
        let major = u32::try_from(d.major).map_err(|_| OciConfigError::invalid(field))?;
        let minor = u32::try_from(d.minor).map_err(|_| OciConfigError::invalid(field))?;
        if d.rate == 0 || d.rate == u64::MAX || !seen.insert((major, minor)) {
            return Err(OciConfigError::invalid(field));
        }
        set(
            table
                .entry((major, minor))
                .or_insert_with(|| IoThrottle::new(major, minor)),
            d.rate,
        );
    }
    Ok(())
}

/// `linux.resources` を検証済みの [`LinuxResourceLimits`] に正規化する（#2019。規則は `resources.rs` の doc）。
fn convert_resources(raw: RawResources) -> Result<LinuxResourceLimits, OciConfigError> {
    let mut out = LinuxResourceLimits::default();
    if let Some(Obj(m)) = raw.memory {
        out.memory_max = match m.limit {
            None => None,
            Some(-1) => Some(ByteLimit::Max),
            Some(n) if n > 0 => Some(ByteLimit::Bytes(n.unsigned_abs())),
            Some(_) => return Err(OciConfigError::invalid("linux.resources.memory.limit")),
        };
        out.memory_swap_max = match (m.swap, out.memory_max) {
            (None, _) => None,
            (Some(-1), _) => Some(ByteLimit::Max),
            // OCI の swap は「メモリ + swap」の合計。cgroup v2 の `memory.swap.max` は swap 単体なので差を書く。
            (Some(total), Some(ByteLimit::Bytes(limit)))
                if total > 0 && total.unsigned_abs() >= limit =>
            {
                Some(ByteLimit::Bytes(total.unsigned_abs() - limit))
            }
            (Some(_), _) => return Err(OciConfigError::invalid("linux.resources.memory.swap")),
        };
    }
    if let Some(Obj(c)) = raw.cpu {
        if let Some(q) = c.quota
            && q != -1
            && q <= 0
        {
            return Err(OciConfigError::invalid("linux.resources.cpu.quota"));
        }
        out.cpu_quota = c.quota;
        out.cpu_period = c.period;
    }
    if let Some(Obj(p)) = raw.pids {
        if let Some(l) = p.limit
            && l != -1
            && l <= 0
        {
            return Err(OciConfigError::invalid("linux.resources.pids.limit"));
        }
        out.pids_limit = p.limit;
    }
    if let Some(Obj(b)) = raw.block_io {
        out.blkio_weight = b.weight;
        let mut table = BTreeMap::new();
        merge_throttles(
            b.throttle_read_bps_device,
            "linux.resources.blockIO.throttleReadBpsDevice",
            &mut table,
            |t, r| t.rbps = Some(r),
        )?;
        merge_throttles(
            b.throttle_write_bps_device,
            "linux.resources.blockIO.throttleWriteBpsDevice",
            &mut table,
            |t, r| t.wbps = Some(r),
        )?;
        merge_throttles(
            b.throttle_read_iops_device,
            "linux.resources.blockIO.throttleReadIOPSDevice",
            &mut table,
            |t, r| t.riops = Some(r),
        )?;
        merge_throttles(
            b.throttle_write_iops_device,
            "linux.resources.blockIO.throttleWriteIOPSDevice",
            &mut table,
            |t, r| t.wiops = Some(r),
        )?;
        out.io_throttles = table.into_values().collect();
    }
    Ok(out)
}

impl RawConfig {
    fn validate(self) -> Result<OciConfig, OciConfigError> {
        let oci_version = OciVersion::parse(self.oci_version.0)?;
        let root = OciRoot {
            path: checked_path(self.root.0.path.0, "root.path")?,
            readonly: self.root.0.readonly,
        };
        let (capabilities, caps_unapplied) = match &self.process {
            Some(Obj(p)) => convert_capabilities(p.capabilities.as_ref())?,
            None => (ContainerCapabilities::oci_default(), false),
        };
        let mut unapplied = Vec::new();
        if caps_unapplied {
            unapplied.push(UnappliedField::ProcessCapabilities);
        }
        let mut mark = |seen: Seen, field: UnappliedField| {
            if seen.0 {
                unapplied.push(field);
            }
        };
        mark(self.hooks, UnappliedField::Hooks);
        mark(self.domainname, UnappliedField::Domainname);
        mark(self.solaris, UnappliedField::Solaris);
        mark(self.windows, UnappliedField::Windows);
        mark(self.vm, UnappliedField::Vm);
        mark(self.zos, UnappliedField::Zos);
        mark(self.freebsd, UnappliedField::Freebsd);
        if let Some(Obj(p)) = &self.process {
            mark(p.command_line, UnappliedField::ProcessCommandLine);
            mark(p.console_size, UnappliedField::ProcessConsoleSize);
            mark(p.apparmor_profile, UnappliedField::ProcessApparmorProfile);
            mark(p.oom_score_adj, UnappliedField::ProcessOomScoreAdj);
            mark(p.selinux_label, UnappliedField::ProcessSelinuxLabel);
            mark(p.io_priority, UnappliedField::ProcessIoPriority);
            mark(p.no_new_privileges, UnappliedField::ProcessNoNewPrivileges);
            mark(p.scheduler, UnappliedField::ProcessScheduler);
            mark(p.rlimits, UnappliedField::ProcessRlimits);
            mark(p.exec_cpu_affinity, UnappliedField::ProcessExecCpuAffinity);
            mark(p.user.0.umask, UnappliedField::ProcessUserUmask);
            mark(p.user.0.username, UnappliedField::ProcessUserUsername);
        }
        for Obj(m) in self.mounts.iter().flat_map(|b| b.0.iter()) {
            mark(m.uid_mappings, UnappliedField::MountUidMappings);
            mark(m.gid_mappings, UnappliedField::MountGidMappings);
        }
        if let Some(Obj(l)) = &self.linux {
            mark(l.devices, UnappliedField::LinuxDevices);
            mark(l.net_devices, UnappliedField::LinuxNetDevices);
            if let Some(Obj(r)) = &l.resources {
                mark_resources(r, &mut mark);
            }
            mark(l.rootfs_propagation, UnappliedField::LinuxRootfsPropagation);
            mark(l.seccomp, UnappliedField::LinuxSeccomp);
            mark(l.mount_label, UnappliedField::LinuxMountLabel);
            mark(l.intel_rdt, UnappliedField::LinuxIntelRdt);
            mark(l.memory_policy, UnappliedField::LinuxMemoryPolicy);
            mark(l.personality, UnappliedField::LinuxPersonality);
            mark(l.time_offsets, UnappliedField::LinuxTimeOffsets);
        }
        // mounts[] は要素ごとに記録するため重複し得る。宣言順に並べて重複を除く（最大でも種別数）。
        unapplied.sort_unstable();
        unapplied.dedup();

        let process = self.process.map(|Obj(p)| convert_process(p)).transpose()?;
        let mounts = self
            .mounts
            .map(|b| b.0)
            .unwrap_or_default()
            .into_iter()
            .map(|Obj(m)| convert_mount(m))
            .collect::<Result<Vec<_>, _>>()?;

        let (mut namespaces, mut uid_mappings, mut gid_mappings) =
            (Vec::new(), Vec::new(), Vec::new());
        let (mut masked_paths, mut readonly_paths) = (Vec::new(), Vec::new());
        let mut sysctls = SysctlSet::new();
        let (mut resources, mut cgroups_path) = (None, None);
        if let Some(Obj(linux)) = self.linux {
            for Obj(ns) in linux.namespaces.map(|b| b.0).unwrap_or_default() {
                namespaces.push(OciNamespace {
                    kind: ns.kind.0,
                    path: ns
                        .path
                        .map(|p| checked_path(p.0, "linux.namespaces[].path"))
                        .transpose()?,
                });
            }
            uid_mappings = convert_mappings(linux.uid_mappings, "linux.uidMappings")?;
            gid_mappings = convert_mappings(linux.gid_mappings, "linux.gidMappings")?;
            resources = linux
                .resources
                .map(|Obj(r)| convert_resources(r))
                .transpose()?;
            cgroups_path = linux
                .cgroups_path
                .map(|p| {
                    if p.0.is_empty() || p.0.contains('\0') {
                        return Err(OciConfigError::invalid("linux.cgroupsPath"));
                    }
                    Ok(CgroupsPath(p.0))
                })
                .transpose()?;
            masked_paths = convert_protected_paths(linux.masked_paths, "linux.maskedPaths[]")?;
            readonly_paths =
                convert_protected_paths(linux.readonly_paths, "linux.readonlyPaths[]")?;
            sysctls = convert_sysctls(linux.sysctl)?;
        }

        Ok(OciConfig {
            oci_version,
            root,
            process,
            hostname: self.hostname.map(|h| h.0),
            mounts,
            namespaces,
            uid_mappings,
            gid_mappings,
            masked_paths,
            readonly_paths,
            sysctls,
            resources,
            cgroups_path,
            capabilities,
            unapplied,
        })
    }
}

// ---------------------------------------------------------------------------
// 公開関数
// ---------------------------------------------------------------------------

/// メモリ上の `config.json` をパースして検証する。
///
/// `bytes` が [`CONFIG_MAX_BYTES`] を超える場合は解析せず `TooLarge` を返す。
///
/// 未知のプロパティの扱い（OCI-4・REPAIR-2）:
/// - OCI Runtime Spec の拡張性規則に従い、未知のプロパティはエラーにせず無視する。例外は `linux.resources` とその下の
///   object で、新しい版の制限を黙って落とさないよう未知のキーを `Data` で拒否する（SEC-1）
/// - 既知フィールドの重複キー・必須欠落・型不一致・未知の namespace type はエラーにする。
///   既知フィールドの省略はキーが無い場合に限り、キーがあって値が `null` のものは省略とみなさず型不一致
///   （`Data`）として拒否する（OCI の JSON Schema に `null` を許すフィールドが無いため。根拠は `present`）
/// - object 型のフィールドに配列を書く位置指定（serde の derive が既定で受理する形）と、列挙値（namespace
///   type）の型不一致も同様に `Data` として拒否する
/// - 未知プロパティ（読み飛ばす対象）内の重複キーは検出せず受理する（無視する値であり、
///   解釈結果に影響しないため。既知フィールドの重複は serde の重複検出で拒否される）
///
/// 入力上限（DoS 防止）: デシリアライズ中は配列の件数と文字列の長さを上限超過の時点で中断し、
/// 上限を超えた要素は型として組み立てない（件数分のアロケーションをしない。エスケープ展開用の serde_json
/// の作業バッファは入力全体の上限で抑える）。ネスト深さは serde_json 既定の再帰上限（128）に任せる。
pub fn parse_config_bytes(bytes: &[u8]) -> Result<OciConfig, OciConfigError> {
    if bytes.len() > CONFIG_MAX_BYTES {
        return Err(OciConfigError::too_large());
    }
    let Obj(raw) = serde_json::from_slice::<Obj<RawConfig>>(bytes)
        .map_err(|e| OciConfigError::from_json(&e))?;
    raw.validate()
}

/// `O_NONBLOCK`（`open(2)` フラグ）を値で持つ環境の条件。
///
/// Linux は `0o4000` を使うアーキテクチャ（x86 / x86_64 / arm / aarch64 / riscv / powerpc / s390x /
/// loongarch64）、BSD 系（macOS・iOS・FreeBSD・NetBSD・OpenBSD・DragonFly）は `0x4`。
/// mips・sparc 等は値が異なるためここに含めず、`O_NONBLOCK` 無しで開く（事前 `stat` のみで防ぐ）。
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
const O_NONBLOCK: i32 = 0o4000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
const O_NONBLOCK: i32 = 0x4;

/// 事前 `stat` で通常ファイルと確認済みのパスを開く（REPAIR-5）。
///
/// 種別の確認そのものは呼び出し側（[`load_config`]）が全 OS 共通で行う（open 前の `stat` と open 後の
/// `fstat`）。ここでは `O_NONBLOCK` を指定できる環境に限り非ブロッキングで開き、`stat` 後に FIFO へ
/// 差し替えられても `open` が戻るようにする（差し替えは open 後の `fstat` で検出する）。それ以外の
/// 環境（Windows・mips / sparc の Linux 等）は通常の open で、Windows には POSIX の FIFO が無く、
/// その他は `stat` 後の差し替えによる競合窓が残るが、事前 `stat` の fail-closed な拒否で通常経路の
/// 無期限ブロックは防ぐ。
fn open_checked_candidate(path: &Path) -> io::Result<File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "s390x",
                target_arch = "loongarch64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NONBLOCK);
    }
    opts.open(path)
}

/// ファイルから `config.json` を読み込んで検証する（TASK-29.2 の create が bundle から呼ぶ想定）。
///
/// 通常ファイル以外（ディレクトリ・FIFO・デバイス等）は読み込みが無期限にブロックし得るため拒否する
/// （REPAIR-5）。種別は open 前の `stat`（全 OS。ブロックし得る open の前に拒否する）と open 後の
/// `fstat`（`stat` 後の差し替え対策）の 2 回確認し、どちらで判明しても同じエラー
/// （`InvalidArgument` / `Invalid { field: "config.json" }`）を返す（OS による種別の食い違いを作らない）。
/// サイズは `metadata` で先に拒否するが、それを信用せず読み込み量も [`CONFIG_MAX_BYTES`] + 1 で
/// 打ち切る（読み込み中にファイルが伸びる場合への対処）。
pub fn load_config(path: &Path) -> Result<OciConfig, OciConfigError> {
    let pre = std::fs::metadata(path).map_err(|e| OciConfigError::from_io(&e))?;
    if !pre.is_file() {
        return Err(OciConfigError::not_regular_file());
    }
    let file = open_checked_candidate(path).map_err(|e| OciConfigError::from_io(&e))?;
    let meta = file.metadata().map_err(|e| OciConfigError::from_io(&e))?;
    if !meta.is_file() {
        return Err(OciConfigError::not_regular_file());
    }
    let len = meta.len();
    if len > CONFIG_MAX_BYTES as u64 {
        return Err(OciConfigError::too_large());
    }
    let capacity = usize::try_from(len).unwrap_or(0).min(CONFIG_MAX_BYTES);
    let mut buf = Vec::with_capacity(capacity);
    file.take(CONFIG_MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| OciConfigError::from_io(&e))?;
    parse_config_bytes(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn base() -> Value {
        json!({
            "ociVersion": "1.2.0",
            "root": {"path": "rootfs", "readonly": true},
            "process": {
                "terminal": false,
                "user": {"uid": 1000, "gid": 100, "additionalGids": [5, 6]},
                "args": ["/bin/sh", "-c", "true"],
                "env": ["PATH=/bin"],
                "cwd": "/work"
            },
            "hostname": "box",
            "mounts": [
                {"destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid"]}
            ],
            "linux": {
                "namespaces": [{"type": "pid"}, {"type": "network", "path": "/run/netns/a"}],
                "uidMappings": [{"containerID": 0, "hostID": 1000, "size": 1}],
                "gidMappings": [{"containerID": 0, "hostID": 100, "size": 1}]
            }
        })
    }

    fn parse(v: &Value) -> Result<OciConfig, OciConfigError> {
        parse_config_bytes(&serde_json::to_vec(v).expect("serialize"))
    }

    fn err_of(v: &Value) -> OciConfigError {
        parse(v).expect_err("expected an error")
    }

    /// `path`（キー名または配列の添字文字列の列）が指す値への可変参照。
    fn value_at<'a>(v: &'a mut Value, path: &[&str]) -> &'a mut Value {
        let mut cur = v;
        for key in path {
            cur = match key.parse::<usize>() {
                Ok(i) => &mut cur[i],
                Err(_) => &mut cur[*key],
            };
        }
        cur
    }

    #[test]
    fn oci4_valid_config_is_parsed_with_concrete_values() {
        let cfg = parse(&base()).expect("valid");
        assert_eq!(cfg.oci_version().as_str(), "1.2.0");
        assert_eq!(cfg.root().path(), Path::new("rootfs"));
        assert!(cfg.root().readonly());
        let p = cfg.process().expect("process");
        assert_eq!(p.args(), ["/bin/sh", "-c", "true"]);
        assert_eq!(p.env(), ["PATH=/bin"]);
        assert_eq!(p.cwd(), Path::new("/work"));
        assert_eq!((p.user().uid(), p.user().gid()), (1000, 100));
        assert_eq!(p.user().additional_gids(), [5, 6]);
        assert_eq!(cfg.hostname(), Some("box"));
        assert_eq!(cfg.mounts().len(), 1);
        assert_eq!(cfg.mounts()[0].destination(), Path::new("/proc"));
        assert_eq!(cfg.mounts()[0].fs_type(), Some("proc"));
        assert_eq!(cfg.mounts()[0].options(), ["nosuid"]);
        assert_eq!(cfg.namespaces()[0].kind(), NamespaceKind::Pid);
        assert_eq!(cfg.namespaces()[1].path(), Some(Path::new("/run/netns/a")));
        assert_eq!(cfg.uid_mappings()[0].host_id(), 1000);
        assert_eq!(cfg.gid_mappings()[0].size(), 1);
    }

    #[test]
    fn oci4_minimal_config_without_optional_sections() {
        let cfg = parse(&json!({"ociVersion": "1.0.0", "root": {"path": "/r"}})).expect("valid");
        assert!(cfg.process().is_none());
        assert!(cfg.mounts().is_empty());
        assert!(!cfg.root().readonly());
    }

    #[test]
    fn oci4_missing_required_fields_are_data_errors() {
        let removals: [&[&str]; 6] = [
            &["ociVersion"],
            &["root", "path"],
            &["process", "args"],
            &["process", "cwd"],
            &["process", "user", "uid"],
            &["mounts", "0", "destination"],
        ];
        for path in removals {
            let mut v = base();
            let mut cur = &mut v;
            for key in &path[..path.len() - 1] {
                cur = match key.parse::<usize>() {
                    Ok(i) => &mut cur[i],
                    Err(_) => &mut cur[*key],
                };
            }
            cur.as_object_mut()
                .expect("object")
                .remove(path[path.len() - 1]);
            let e = err_of(&v);
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{path:?}");
            assert_eq!(*e.kind(), OciConfigErrorKind::Data, "{path:?}");
        }
    }

    #[test]
    fn oci4_type_mismatch_is_data_error() {
        let mut v = base();
        v["process"]["user"]["uid"] = json!("1000");
        assert_eq!(*err_of(&v).kind(), OciConfigErrorKind::Data);
        let mut v = base();
        v["process"]["args"] = json!({"a": 1});
        assert_eq!(*err_of(&v).kind(), OciConfigErrorKind::Data);
        let mut v = base();
        v["process"]["user"]["uid"] = json!(-1);
        assert_eq!(*err_of(&v).kind(), OciConfigErrorKind::Data);
    }

    #[test]
    fn oci4_semantic_violations_are_invalid() {
        let mut v = base();
        v["process"]["args"] = json!([]);
        assert_eq!(
            *err_of(&v).kind(),
            OciConfigErrorKind::Invalid {
                field: "process.args"
            }
        );
        let mut v = base();
        v["process"]["cwd"] = json!("work");
        assert_eq!(
            *err_of(&v).kind(),
            OciConfigErrorKind::Invalid {
                field: "process.cwd"
            }
        );
        let mut v = base();
        v["root"]["path"] = json!("");
        assert_eq!(
            *err_of(&v).kind(),
            OciConfigErrorKind::Invalid { field: "root.path" }
        );
        let mut v = base();
        v["mounts"][0]["destination"] = json!("");
        assert_eq!(
            *err_of(&v).kind(),
            OciConfigErrorKind::Invalid {
                field: "mounts[].destination"
            }
        );
        let mut v = base();
        v["linux"]["uidMappings"][0]["size"] = json!(0);
        assert_eq!(
            *err_of(&v).kind(),
            OciConfigErrorKind::Invalid {
                field: "linux.uidMappings"
            }
        );
    }

    #[test]
    fn oci4_oci_version_accepts_semver_suffixes() {
        for ok in [
            "1.0.0",
            "1.2.0",
            "1.0.2-dev",
            "1.1.0-rc.1+build.5",
            "1.0.0+x",
        ] {
            let mut v = base();
            v["ociVersion"] = json!(ok);
            parse(&v).unwrap_or_else(|e| panic!("{ok:?}: {e:?}"));
        }
    }

    #[test]
    fn oci4_id_mapping_range_end_must_fit_u32() {
        for (field, key) in [
            ("linux.uidMappings", "uidMappings"),
            ("linux.gidMappings", "gidMappings"),
        ] {
            for m in [
                json!({"containerID": 4294967295u32, "hostID": 0, "size": 2}),
                json!({"containerID": 0, "hostID": 4294967295u32, "size": 2}),
            ] {
                let mut v = base();
                v["linux"][key] = json!([m]);
                assert_eq!(*err_of(&v).kind(), OciConfigErrorKind::Invalid { field },);
            }
            let mut v = base();
            v["linux"][key] = json!([{"containerID": 4294967294u32, "hostID": 0, "size": 1}]);
            parse(&v).expect("end fits");
        }
    }

    /// `dir` の下に書き手のいない FIFO `config.json` を作り、ブロックせず非通常ファイルとして拒否されることを照合する。
    /// 一時領域の確保は呼び出し側（`ScratchDir` の子）が担う。
    #[cfg(unix)]
    fn fifo_config_rejected_in(dir: &std::path::Path) {
        let fifo = dir.join("config.json");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(status.success(), "mkfifo failed: {status:?}");
        let e = load_config(&fifo).expect_err("fifo");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            *e.kind(),
            OciConfigErrorKind::Invalid {
                field: "config.json"
            }
        );
    }

    /// 書き手のいない FIFO でブロックせず、非通常ファイルとして拒否する（REPAIR-5・ERR-1）。
    /// Linux / macOS の双方で実行する（`mkfifo` の失敗は skip せずテスト失敗にする）。
    /// 一時領域は pid だけの名前にせず `ScratchDir` の下に置く（残骸との衝突を避ける。REPAIR-12）。
    #[cfg(unix)]
    #[test]
    fn repair5_load_config_rejects_fifo_without_blocking() {
        let scratch = crate::scratch_root::ScratchDir::new(
            "fandhe-oci-fifo",
            std::time::Duration::from_secs(10),
        );
        fifo_config_rejected_in(scratch.path());
    }

    /// 旧方式の pid だけの名前の残骸（FIFO）が残っていても、`ScratchDir` 上の FIFO 試験が通る（REPAIR-12）。
    /// 残骸は排他作成できた場合だけ自分で消す（既にあれば本物の残骸として使い、消さない）。
    #[cfg(unix)]
    #[test]
    fn repair12_3373_fifo_config_test_survives_legacy_residue() {
        let legacy = std::env::temp_dir().join(format!("fandhe-oci-fifo-{}", std::process::id()));
        let created = std::fs::create_dir(&legacy).is_ok();
        let status = std::process::Command::new("mkfifo")
            .arg(legacy.join("config.json"))
            .status()
            .expect("run mkfifo");
        // 本物の残骸なら FIFO が既にあるため失敗してよい。ここでは存在だけを要求する。
        let _ = status;
        assert!(
            std::fs::symlink_metadata(legacy.join("config.json")).is_ok(),
            "legacy residue must exist"
        );
        struct Cleanup(std::path::PathBuf, bool);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if self.1 {
                    let _ = std::fs::remove_dir_all(&self.0);
                }
            }
        }
        let _cleanup = Cleanup(legacy.clone(), created);

        let scratch = crate::scratch_root::ScratchDir::new(
            "fandhe-oci-fifo",
            std::time::Duration::from_secs(10),
        );
        assert_ne!(scratch.path(), legacy.as_path());
        fifo_config_rejected_in(scratch.path());
    }

    /// 既知フィールドが存在して `null` の場合は省略とみなさず `Data` で拒否する（OCI-4）。
    /// 省略可能な既知フィールド 13 件・`bool` 2 件・必須フィールド・配列要素のすべてを照合する。
    #[test]
    fn oci4_null_in_known_fields_is_data_error() {
        const OPTIONAL: [&[&str]; 13] = [
            &["process"],
            &["hostname"],
            &["mounts"],
            &["linux"],
            &["process", "env"],
            &["process", "user", "additionalGids"],
            &["mounts", "0", "type"],
            &["mounts", "0", "source"],
            &["mounts", "0", "options"],
            &["linux", "namespaces"],
            &["linux", "uidMappings"],
            &["linux", "gidMappings"],
            &["linux", "namespaces", "1", "path"],
        ];
        const DEFAULT_BOOL: [&[&str]; 2] = [&["root", "readonly"], &["process", "terminal"]];
        const REQUIRED: [&[&str]; 12] = [
            &["ociVersion"],
            &["root"],
            &["root", "path"],
            &["process", "user"],
            &["process", "user", "uid"],
            &["process", "args"],
            &["process", "args", "0"],
            &["process", "cwd"],
            &["mounts", "0"],
            &["mounts", "0", "destination"],
            &["linux", "namespaces", "0", "type"],
            &["linux", "uidMappings", "0", "size"],
        ];
        for path in OPTIONAL.iter().chain(&DEFAULT_BOOL).chain(&REQUIRED) {
            let mut v = base();
            *value_at(&mut v, path) = Value::Null;
            let e = err_of(&v);
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{path:?}");
            assert_eq!(*e.kind(), OciConfigErrorKind::Data, "{path:?}");
        }
        // 省略（キー自体が無い）は受理する。
        for path in OPTIONAL.iter().chain(&DEFAULT_BOOL) {
            let mut v = base();
            let (last, parent) = path.split_last().expect("non-empty path");
            value_at(&mut v, parent)
                .as_object_mut()
                .expect("object")
                .remove(*last);
            parse(&v).unwrap_or_else(|e| panic!("{path:?}: {e:?}"));
        }
    }

    /// 非通常ファイル（ディレクトリ）は 3 OS で同じ分類になる（ERR-1・REPAIR-5）。
    #[test]
    fn err1_directory_config_is_invalid_on_all_os() {
        let scratch = crate::scratch_root::ScratchDir::new(
            "fandhe-oci-dir",
            std::time::Duration::from_secs(10),
        );
        let target = scratch.path().join("config.json");
        std::fs::create_dir_all(&target).expect("mkdir");
        let e = load_config(&target).expect_err("directory");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            *e.kind(),
            OciConfigErrorKind::Invalid {
                field: "config.json"
            }
        );
        assert_eq!(
            e.message(),
            "config.json has an invalid value for `config.json`"
        );
    }

    /// 途中の要素が通常ファイルのパス（`<file>/config.json`）は 3 OS で `NotFound` になる（ERR-1）。
    #[test]
    fn err1_path_through_regular_file_is_not_found_on_all_os() {
        let scratch = crate::scratch_root::ScratchDir::new(
            "fandhe-oci-notdir",
            std::time::Duration::from_secs(10),
        );
        let file = scratch.path().join("bundle");
        std::fs::write(&file, b"{}").expect("write");
        let e = load_config(&file.join("config.json")).expect_err("not a directory");
        assert_eq!(e.code(), ErrorCode::NotFound);
        assert_eq!(*e.kind(), OciConfigErrorKind::Io);
    }

    #[test]
    fn oci4_oci_version_must_be_1x() {
        for bad in [
            "2.0.0", "", "1.", "1.0 0", "1.foo", "1..2", "1.0", "1.0.", "1.0.0-", "1.0.0+",
            "1.0.x", "1.0.0-01",
        ] {
            let mut v = base();
            v["ociVersion"] = json!(bad);
            assert_eq!(
                *err_of(&v).kind(),
                OciConfigErrorKind::Invalid {
                    field: "ociVersion"
                },
                "{bad:?}"
            );
        }
    }

    #[test]
    fn oci4_unknown_namespace_type_is_rejected() {
        let mut v = base();
        v["linux"]["namespaces"] = json!([{"type": "bogus"}]);
        assert_eq!(*err_of(&v).kind(), OciConfigErrorKind::Data);
    }

    /// object 型の既知フィールドに配列を書いても、宣言順の位置指定として受理しない（OCI-4）。
    #[test]
    fn oci4_array_in_place_of_object_is_data_error() {
        let cases: [(&[&str], Value); 7] = [
            (&["root"], json!(["rootfs", true])),
            (
                &["process"],
                json!([false, {"uid": 0, "gid": 0}, ["/bin/sh"], [], "/"]),
            ),
            (&["process", "user"], json!([0, 0])),
            (&["mounts", "0"], json!(["/proc"])),
            (&["linux"], json!([])),
            (&["linux", "namespaces", "0"], json!(["pid"])),
            (&["linux", "uidMappings", "0"], json!([0, 1000, 1])),
        ];
        for (path, wrong) in cases {
            let mut v = base();
            *value_at(&mut v, path) = wrong;
            let e = err_of(&v);
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{path:?}");
            assert_eq!(*e.kind(), OciConfigErrorKind::Data, "{path:?}");
        }
        let e = parse_config_bytes(br#"["1.0.0", {"path": "r"}]"#).expect_err("top-level array");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert_eq!(*e.kind(), OciConfigErrorKind::Data);
    }

    /// OCI Runtime Spec の namespace 種別 8 種を読み分ける（OCI-4）。
    #[test]
    fn oci4_all_namespace_types_are_parsed() {
        let expected = [
            ("pid", NamespaceKind::Pid),
            ("network", NamespaceKind::Network),
            ("mount", NamespaceKind::Mount),
            ("ipc", NamespaceKind::Ipc),
            ("uts", NamespaceKind::Uts),
            ("user", NamespaceKind::User),
            ("cgroup", NamespaceKind::Cgroup),
            ("time", NamespaceKind::Time),
        ];
        assert_eq!(NAMESPACE_TYPES.len(), expected.len());
        let mut v = base();
        v["linux"]["namespaces"] = Value::Array(
            expected
                .iter()
                .map(|(name, _)| json!({"type": name}))
                .collect(),
        );
        let cfg = parse(&v).expect("valid");
        let kinds: Vec<NamespaceKind> = cfg.namespaces().iter().map(OciNamespace::kind).collect();
        assert_eq!(kinds, expected.map(|(_, k)| k));
        for (name, _) in expected {
            assert!(NAMESPACE_TYPES.contains(&name), "{name}");
        }
    }

    /// 構文は正しい JSON の型不一致は、どの既知フィールドでも `Syntax` ではなく `Data` になる
    /// （OCI-4。`linux.namespaces[].type` のような列挙値も含む）。
    #[test]
    fn oci4_type_mismatch_in_every_known_field_is_data() {
        let cases: [(&[&str], Value); 23] = [
            (&["ociVersion"], json!(1)),
            (&["root"], json!("r")),
            (&["root", "path"], json!(1)),
            (&["root", "readonly"], json!("yes")),
            (&["process"], json!([])),
            (&["process", "terminal"], json!(0)),
            (&["process", "user"], json!(1)),
            (&["process", "user", "gid"], json!(true)),
            (&["process", "user", "additionalGids"], json!({})),
            (&["process", "args", "0"], json!(1)),
            (&["process", "env"], json!("PATH=/bin")),
            (&["process", "cwd"], json!([])),
            (&["hostname"], json!(1)),
            (&["mounts"], json!({})),
            (&["mounts", "0", "destination"], json!(1)),
            (&["mounts", "0", "type"], json!(1)),
            (&["mounts", "0", "source"], json!([])),
            (&["mounts", "0", "options"], json!("nosuid")),
            (&["linux"], json!([])),
            (&["linux", "namespaces", "0", "type"], json!(1)),
            (&["linux", "namespaces", "1", "path"], json!(1)),
            (&["linux", "uidMappings"], json!({})),
            (&["linux", "gidMappings", "0", "hostID"], json!("100")),
        ];
        for (path, wrong) in cases {
            let mut v = base();
            *value_at(&mut v, path) = wrong;
            let e = err_of(&v);
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{path:?}");
            assert_eq!(*e.kind(), OciConfigErrorKind::Data, "{path:?}");
        }
    }

    #[test]
    fn oci4_unknown_fields_are_ignored() {
        let mut v = base();
        v["annotations"] = json!({"a": "b"});
        v["x-vendor"] = json!({"k": [1, 2]});
        v["linux"]["seccomp"] = json!({"defaultAction": "SCMP_ACT_ERRNO"});
        v["process"]["capabilities"] = json!({"bounding": ["CAP_KILL"]});
        let cfg = parse(&v).expect("valid");
        // 解釈しない既知プロパティは黙って破棄せず記録する。`annotations` と未知のプロパティは記録しない。
        assert_eq!(
            cfg.unapplied_fields(),
            [
                UnappliedField::ProcessCapabilities,
                UnappliedField::LinuxSeccomp
            ]
        );
    }

    /// OCI 既知だが解釈しないプロパティは、種別ごとに指定の有無を記録する（SEC-1・CORE-5・OCI-4）。
    /// 値が `null` でも「指定あり」とみなす（fail-closed 側。型付きで解釈する `process.capabilities` を除く）。未指定なら空。
    #[test]
    fn sec1_each_unapplied_field_is_reported() {
        assert_eq!(UNAPPLIED_FIELDS.len(), 53);
        let none: [UnappliedField; 0] = [];
        assert_eq!(parse(&base()).expect("valid").unapplied_fields(), none);
        for &field in UNAPPLIED_FIELDS {
            let path = field.as_str().replace("mounts[]", "mounts.0");
            let keys: Vec<&str> = path.split('.').collect();
            let (last, parent) = keys.split_last().expect("non-empty path");
            // `process.capabilities` だけは型付きで解釈する（`null`・未知キーは `Data`）。拒否側になる指定
            // （集合ごとに違う・`inheritable` あり）で未適用の記録を確かめる。
            let values = if field == UnappliedField::ProcessCapabilities {
                vec![
                    json!({"bounding": ["CAP_KILL"]}),
                    json!({"bounding": [], "effective": [], "permitted": [], "inheritable": ["CAP_KILL"]}),
                ]
            } else {
                vec![json!({"any": [1]}), Value::Null]
            };
            for value in values {
                let mut v = base();
                // `linux.resources.memory` のように base に無い中間 object は作る。
                for depth in 1..=parent.len() {
                    let slot = value_at(&mut v, &parent[..depth]);
                    if slot.is_null() {
                        *slot = json!({});
                    }
                }
                value_at(&mut v, parent)
                    .as_object_mut()
                    .expect("object")
                    .insert((*last).to_owned(), value);
                let cfg = parse(&v).unwrap_or_else(|e| panic!("{path}: {e:?}"));
                assert_eq!(cfg.unapplied_fields(), [field], "{path}");
            }
        }
    }

    fn caps_cfg(caps: Value) -> Result<OciConfig, OciConfigError> {
        let mut v = base();
        v["process"]["capabilities"] = caps;
        parse(&v)
    }

    fn names(c: ContainerCapabilities) -> Vec<&'static str> {
        c.iter().map(Capability::as_str).collect()
    }

    fn default_names() -> Vec<&'static str> {
        crate::capabilities::OCI_DEFAULT_CAPABILITIES
            .iter()
            .map(|c| c.as_str())
            .collect()
    }

    /// SEC-1・CRI-2・#2666: 無指定は OCI 既定 14 個、既定の部分集合（drop）は解釈済みで未適用に残らない。
    #[test]
    fn sec1_cri2_capabilities_drop_is_interpreted() {
        let cfg = parse(&base()).expect("valid");
        assert!(cfg.capabilities().is_default());
        assert_eq!(cfg.capabilities().iter().count(), 14);
        let none: [UnappliedField; 0] = [];
        // 3 集合とも既定から CAP_NET_RAW を除いた 13 個（重複は集合として吸収する）。
        let set: Vec<&str> = default_names()
            .into_iter()
            .filter(|c| *c != "CAP_NET_RAW")
            .collect();
        let mut dup = set.clone();
        dup.push("CAP_KILL");
        let cfg = caps_cfg(json!({"bounding": dup, "effective": set, "permitted": set})).unwrap();
        assert_eq!(cfg.unapplied_fields(), none);
        assert_eq!(
            names(cfg.capabilities()),
            [
                "CAP_CHOWN",
                "CAP_DAC_OVERRIDE",
                "CAP_FOWNER",
                "CAP_FSETID",
                "CAP_KILL",
                "CAP_SETGID",
                "CAP_SETUID",
                "CAP_SETPCAP",
                "CAP_NET_BIND_SERVICE",
                "CAP_SYS_CHROOT",
                "CAP_MKNOD",
                "CAP_AUDIT_WRITE",
                "CAP_SETFCAP"
            ]
        );
        // 空配列 3 つは全 drop。キーが無い配列は空集合（`{}` も全 drop）。
        let all_drop = caps_cfg(json!({"bounding": [], "effective": [], "permitted": []})).unwrap();
        assert_eq!(all_drop.unapplied_fields(), none);
        assert!(all_drop.capabilities().iter().next().is_none());
        assert!(
            caps_cfg(json!({}))
                .unwrap()
                .capabilities()
                .iter()
                .next()
                .is_none()
        );
    }

    /// SEC-1・CRI-2・#2666: add（既定外）・集合ごとの違い・`inheritable` / `ambient` は未適用として拒否側に倒す。
    #[test]
    fn sec1_cri2_capabilities_non_drop_is_unapplied() {
        let d = default_names();
        let mut wide = d.clone();
        wide.push("CAP_SYS_ADMIN");
        for caps in [
            json!({"bounding": wide, "effective": wide, "permitted": wide}),
            json!({"bounding": d, "effective": ["CAP_KILL"], "permitted": d}),
            json!({"bounding": d, "effective": d, "permitted": d, "inheritable": ["CAP_KILL"]}),
            json!({"bounding": d, "effective": d, "permitted": d, "ambient": ["CAP_KILL"]}),
        ] {
            let cfg = caps_cfg(caps.clone()).unwrap();
            assert_eq!(
                cfg.unapplied_fields(),
                [UnappliedField::ProcessCapabilities],
                "{caps}"
            );
        }
        // 空の inheritable / ambient は指定なしと同じ。
        let cfg = caps_cfg(json!({
            "bounding": d, "effective": d, "permitted": d, "inheritable": [], "ambient": []
        }))
        .unwrap();
        assert!(cfg.unapplied_fields().is_empty());
    }

    /// SEC-1・CRI-2・#2666: 未知名・小文字・接頭辞なし・`null`・未知キー・件数超過・名前の長さ超過は拒否する。
    #[test]
    fn sec1_cri2_capabilities_invalid_inputs_are_rejected() {
        for caps in [
            json!({"bounding": ["CAP_NOPE"]}),
            json!({"bounding": ["cap_kill"]}),
            json!({"bounding": ["KILL"]}),
            json!({"bounding": [1]}),
            json!({"bounding": null}),
            json!({"unknown": []}),
            Value::Null,
            json!([]),
            json!({"bounding": vec!["CAP_KILL"; CONFIG_MAX_CAPABILITIES + 1]}),
            json!({"bounding": ["CAP_".to_owned() + &"A".repeat(CONFIG_MAX_CAPABILITY_NAME_BYTES)]}),
        ] {
            let e = caps_cfg(caps.clone()).unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{caps}");
        }
        // 件数の上限ちょうどは受理する。
        assert!(caps_cfg(json!({"bounding": vec!["CAP_KILL"; CONFIG_MAX_CAPABILITIES]})).is_ok());
    }

    /// SEC-2・OCI-4: `maskedPaths` / `readonlyPaths` は解釈済みで、未適用に残らない。
    #[test]
    fn sec2_masked_and_readonly_paths_are_interpreted() {
        let mut v = base();
        v["linux"] = json!({
            "maskedPaths": ["/proc//kcore/", "/a/./b"],
            "readonlyPaths": ["/proc/sys"],
        });
        let cfg = parse(&v).expect("valid");
        let masked: Vec<&str> = cfg.masked_paths().iter().map(|p| p.as_str()).collect();
        let ro: Vec<&str> = cfg.readonly_paths().iter().map(|p| p.as_str()).collect();
        assert_eq!(masked, ["/proc/kcore", "/a/b"]);
        assert_eq!(ro, ["/proc/sys"]);
        let none: [UnappliedField; 0] = [];
        assert_eq!(cfg.unapplied_fields(), none);
        // 他の未適用プロパティと併記しても、残るのはそちらだけ。
        v["linux"]["seccomp"] = json!({"defaultAction": "SCMP_ACT_ERRNO"});
        assert_eq!(
            parse(&v).expect("valid").unapplied_fields(),
            [UnappliedField::LinuxSeccomp]
        );
        // 空配列・省略は空（固定集合は実行層が常に適用する）。
        v["linux"] = json!({"maskedPaths": []});
        assert!(parse(&v).expect("valid").masked_paths().is_empty());
        assert!(parse(&base()).expect("valid").readonly_paths().is_empty());
    }

    fn with_resources(resources: Value) -> Value {
        let mut v = base();
        v["linux"]["resources"] = resources;
        v
    }

    /// CORE-3: 受理する項目は具体値に正規化され、未適用に残らない。swap は合計表現から差へ変換する。
    #[test]
    fn core3_resources_are_interpreted_into_concrete_values() {
        let cfg = parse(&with_resources(json!({
            "memory": {"limit": 67108864, "swap": 134217728},
            "cpu": {"quota": 50000},
            "pids": {"limit": -1},
            "blockIO": {
                "weight": 500,
                "throttleReadBpsDevice": [
                    {"major": 8, "minor": 16, "rate": 1048576},
                    {"major": 8, "minor": 0, "rate": 2097152}
                ],
                "throttleWriteBpsDevice": [{"major": 8, "minor": 0, "rate": 4096}],
                "throttleReadIOPSDevice": [{"major": 8, "minor": 0, "rate": 100}],
                "throttleWriteIOPSDevice": [{"major": 8, "minor": 16, "rate": 200}]
            }
        })))
        .expect("valid");
        let none: [UnappliedField; 0] = [];
        assert_eq!(cfg.unapplied_fields(), none);
        let r = cfg.linux_resources().expect("resources");
        assert_eq!(r.memory_max(), Some(ByteLimit::Bytes(67_108_864)));
        assert_eq!(r.memory_swap_max(), Some(ByteLimit::Bytes(67_108_864)));
        assert_eq!((r.cpu_quota(), r.cpu_period()), (Some(50_000), None));
        assert_eq!(r.pids_limit(), Some(-1));
        assert_eq!(r.blkio_weight(), Some(500));
        let t = r.io_throttles();
        assert_eq!(t.len(), 2);
        assert_eq!((t[0].major(), t[0].minor()), (8, 0));
        assert_eq!(
            (t[0].rbps(), t[0].wbps(), t[0].riops(), t[0].wiops()),
            (Some(2_097_152), Some(4096), Some(100), None)
        );
        assert_eq!((t[1].major(), t[1].minor()), (8, 16));
        assert_eq!(
            (t[1].rbps(), t[1].wbps(), t[1].riops(), t[1].wiops()),
            (Some(1_048_576), None, None, Some(200))
        );
        // swap の特殊値と、`{}`（指定ありで全項目なし）。
        let cfg = parse(&with_resources(
            json!({"memory": {"limit": 1048576, "swap": -1}}),
        ))
        .expect("valid");
        let r = cfg.linux_resources().expect("resources");
        assert_eq!(r.memory_swap_max(), Some(ByteLimit::Max));
        let cfg = parse(&with_resources(json!({"memory": {"limit": -1}}))).expect("valid");
        assert_eq!(
            cfg.linux_resources().expect("resources").memory_max(),
            Some(ByteLimit::Max)
        );
        let cfg = parse(&with_resources(
            json!({"memory": {"limit": 4096, "swap": 4096}}),
        ))
        .expect("valid");
        assert_eq!(
            cfg.linux_resources().expect("resources").memory_swap_max(),
            Some(ByteLimit::Bytes(0))
        );
        let cfg = parse(&with_resources(json!({}))).expect("valid");
        assert_eq!(cfg.linux_resources(), Some(&LinuxResourceLimits::default()));
        assert_eq!(parse(&base()).expect("valid").linux_resources(), None);
    }

    /// SEC-1: 意味的に不正な値は `Invalid`（固定のキー名つき）で拒否する。
    #[test]
    fn sec1_resources_reject_invalid_values() {
        let dup = json!([
            {"major": 8, "minor": 0, "rate": 1},
            {"major": 8, "minor": 0, "rate": 2}
        ]);
        for (resources, field) in [
            (
                json!({"memory": {"limit": 0}}),
                "linux.resources.memory.limit",
            ),
            (
                json!({"memory": {"limit": -2}}),
                "linux.resources.memory.limit",
            ),
            (
                json!({"memory": {"swap": 1048576}}),
                "linux.resources.memory.swap",
            ),
            (
                json!({"memory": {"limit": -1, "swap": 1048576}}),
                "linux.resources.memory.swap",
            ),
            (
                json!({"memory": {"limit": 2048, "swap": 1024}}),
                "linux.resources.memory.swap",
            ),
            (
                json!({"memory": {"limit": 2048, "swap": 0}}),
                "linux.resources.memory.swap",
            ),
            (json!({"cpu": {"quota": 0}}), "linux.resources.cpu.quota"),
            (json!({"cpu": {"quota": -5}}), "linux.resources.cpu.quota"),
            (json!({"pids": {"limit": 0}}), "linux.resources.pids.limit"),
            (json!({"pids": {"limit": -2}}), "linux.resources.pids.limit"),
            (
                json!({"blockIO": {"throttleReadBpsDevice": dup}}),
                "linux.resources.blockIO.throttleReadBpsDevice",
            ),
            (
                json!({"blockIO": {"throttleWriteBpsDevice": [{"major": -1, "minor": 0, "rate": 1}]}}),
                "linux.resources.blockIO.throttleWriteBpsDevice",
            ),
            (
                json!({"blockIO": {"throttleReadIOPSDevice": [{"major": 8, "minor": 0, "rate": 0}]}}),
                "linux.resources.blockIO.throttleReadIOPSDevice",
            ),
            (
                json!({"blockIO": {"throttleWriteIOPSDevice": [{"major": 8, "minor": 0, "rate": u64::MAX}]}}),
                "linux.resources.blockIO.throttleWriteIOPSDevice",
            ),
        ] {
            let e = err_of(&with_resources(resources));
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{field}");
            assert_eq!(e.kind(), &OciConfigErrorKind::Invalid { field }, "{field}");
            assert_eq!(
                e.message(),
                format!("config.json has an invalid value for `{field}`")
            );
        }
    }

    /// SEC-1: 未知のキー・`null`・型不一致は `Data`、throttle の件数超過は `LimitExceeded`。
    /// 入力値もキー名もメッセージに出さない。
    #[test]
    fn sec1_resources_reject_unknown_keys_null_and_oversized_lists() {
        for resources in [
            json!({"someFutureLimit": 1}),
            json!({"memory": {"someFutureLimit": 1}}),
            json!({"cpu": {"quotas": 1}}),
            json!({"pids": {"max": 1}}),
            json!({"blockIO": {"weights": 1}}),
            json!({"blockIO": {"throttleReadBpsDevice": [{"major": 8, "minor": 0, "rate": 1, "x": 1}]}}),
            json!({"memory": null}),
            json!({"memory": {"limit": null}}),
            json!({"memory": {"limit": "1"}}),
            json!({"memory": []}),
        ] {
            let e = err_of(&with_resources(resources.clone()));
            assert_eq!(e.kind(), &OciConfigErrorKind::Data, "{resources}");
            assert_eq!(
                e.message(),
                "config.json has a missing field, a type mismatch, or an invalid value"
            );
        }
        let many: Vec<Value> = (0..=CONFIG_MAX_THROTTLE_DEVICES)
            .map(|i| json!({"major": 8, "minor": i, "rate": 1}))
            .collect();
        let e = err_of(&with_resources(
            json!({"blockIO": {"throttleReadBpsDevice": many}}),
        ));
        assert_eq!(
            e.kind(),
            &OciConfigErrorKind::LimitExceeded {
                field: "linux.resources.blockIO.throttleReadBpsDevice".to_owned(),
                limit: CONFIG_MAX_THROTTLE_DEVICES,
            }
        );
    }

    /// SEC-1: setter が無い既知の項目は未適用として記録される（create / start が拒否する）。
    #[test]
    fn sec1_resources_unsupported_known_keys_are_unapplied() {
        let cfg = parse(&with_resources(json!({
            "memory": {"limit": 1048576, "reservation": 1024},
            "cpu": {"shares": 512},
            "hugepageLimits": [{"pageSize": "2MB", "limit": 1}]
        })))
        .expect("valid");
        assert_eq!(
            cfg.unapplied_fields(),
            [
                UnappliedField::LinuxResourcesMemoryReservation,
                UnappliedField::LinuxResourcesCpuShares,
                UnappliedField::LinuxResourcesHugepageLimits
            ]
        );
        assert_eq!(
            UnappliedField::LinuxResourcesHugepageLimits.as_str(),
            "linux.resources.hugepageLimits"
        );
    }

    /// #2019: `linux.cgroupsPath` は型で保持する。空・NUL・長すぎる値は拒否する。
    #[test]
    fn core3_cgroups_path_is_kept_as_a_typed_value() {
        let mut v = base();
        v["linux"]["cgroupsPath"] = json!("/machine.slice/x");
        let cfg = parse(&v).expect("valid");
        assert_eq!(
            cfg.cgroups_path().map(|p| p.as_str()),
            Some("/machine.slice/x")
        );
        let none: [UnappliedField; 0] = [];
        assert_eq!(cfg.unapplied_fields(), none);
        assert!(parse(&base()).expect("valid").cgroups_path().is_none());
        for bad in [json!(""), json!("a\0b")] {
            v["linux"]["cgroupsPath"] = bad;
            assert_eq!(
                err_of(&v).kind(),
                &OciConfigErrorKind::Invalid {
                    field: "linux.cgroupsPath"
                }
            );
        }
        v["linux"]["cgroupsPath"] = json!("a".repeat(CONFIG_MAX_PATH_BYTES + 1));
        assert!(matches!(
            err_of(&v).kind(),
            OciConfigErrorKind::LimitExceeded { field, .. } if field == "linux.cgroupsPath"
        ));
    }

    /// OCI-4: 不正な要素は `Invalid`（フィールド名つき）で拒否する。
    #[test]
    fn oci4_masked_and_readonly_paths_reject_invalid_elements() {
        for (key, field) in [
            ("maskedPaths", "linux.maskedPaths[]"),
            ("readonlyPaths", "linux.readonlyPaths[]"),
        ] {
            for bad in [
                "proc/kcore",
                "/proc/../etc",
                "/..",
                "/a\0b",
                "/",
                "",
                "/a\\b",
            ] {
                let mut v = base();
                v["linux"] = json!({ key: ["/ok", bad] });
                let err = parse(&v).expect_err(bad);
                assert_eq!(err.code(), ErrorCode::InvalidArgument, "{bad:?}");
                assert!(
                    matches!(err.kind(), OciConfigErrorKind::Invalid { field: f } if *f == field),
                    "{bad:?}: {err:?}"
                );
            }
            // 非配列・null・非文字列要素は型不一致（Data）。
            for bad in [json!("/a"), Value::Null, json!([1])] {
                let mut v = base();
                v["linux"] = json!({ key: bad });
                let err = parse(&v).expect_err("type");
                assert!(matches!(err.kind(), OciConfigErrorKind::Data), "{err:?}");
            }
        }
    }

    /// OCI-4: 件数・長さの上限の境界（ちょうどは受理、超過は `LimitExceeded`）。
    #[test]
    fn oci4_masked_and_readonly_paths_limits() {
        for (key, count_field, item_field, max) in [
            (
                "maskedPaths",
                "linux.maskedPaths",
                "linux.maskedPaths[]",
                CONFIG_MAX_MASKED_PATHS,
            ),
            (
                "readonlyPaths",
                "linux.readonlyPaths",
                "linux.readonlyPaths[]",
                CONFIG_MAX_READONLY_PATHS,
            ),
        ] {
            let mut v = base();
            v["linux"] = json!({ key: vec!["/a"; max] });
            assert!(parse(&v).is_ok(), "{key} at limit");
            v["linux"] = json!({ key: vec!["/a"; max + 1] });
            let err = parse(&v).expect_err("count");
            assert!(
                matches!(err.kind(), OciConfigErrorKind::LimitExceeded { field, limit }
                    if *field == count_field && *limit == max),
                "{err:?}"
            );
            v["linux"] = json!({ key: [format!("/{}", "a".repeat(CONFIG_MAX_PATH_BYTES - 1))] });
            assert!(parse(&v).is_ok(), "{key} item at limit");
            v["linux"] = json!({ key: [format!("/{}", "a".repeat(CONFIG_MAX_PATH_BYTES))] });
            let err = parse(&v).expect_err("len");
            assert!(
                matches!(err.kind(), OciConfigErrorKind::LimitExceeded { field, limit }
                    if *field == item_field && *limit == CONFIG_MAX_PATH_BYTES),
                "{err:?}"
            );
        }
    }

    /// CRI-2・CORE-3: namespaced な `linux.sysctl` は解釈済みで、未適用に残らない。
    #[test]
    fn cri2_sysctl_namespaced_keys_are_interpreted() {
        let mut v = base();
        v["linux"] = json!({"sysctl": {
            "kernel.shmmax": "68719476736",
            "kernel.sem": "250 32000 32 128",
            "fs.mqueue.msg_max": "20"
        }});
        let cfg = parse(&v).expect("valid");
        let none: [UnappliedField; 0] = [];
        assert_eq!(cfg.unapplied_fields(), none);
        let got: Vec<(&str, &str)> = cfg
            .sysctls()
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("fs.mqueue.msg_max", "20"),
                ("kernel.sem", "250 32000 32 128"),
                ("kernel.shmmax", "68719476736"),
            ]
        );
        assert!(parse(&base()).expect("valid").sysctls().is_empty());
    }

    /// CRI-2・SEC-1: 名前空間を持たない・文法違反・値の型不一致は `InvalidArgument`、UTS 系は `Unimplemented`。
    #[test]
    fn cri2_sysctl_rejections() {
        for (sysctl, code) in [
            (json!({"kernel.panic": "1"}), ErrorCode::InvalidArgument),
            (json!({"kernel/shmmax": "1"}), ErrorCode::InvalidArgument),
            (json!({"kernel.shmmax": ""}), ErrorCode::InvalidArgument),
            (json!({"kernel.shmmax": "1\n2"}), ErrorCode::InvalidArgument),
            (json!({"kernel.shmmax": 1}), ErrorCode::InvalidArgument),
            (json!({"kernel.shmmax": null}), ErrorCode::InvalidArgument),
            (json!(["kernel.shmmax"]), ErrorCode::InvalidArgument),
            (json!({"kernel.hostname": "x"}), ErrorCode::Unimplemented),
            (json!({"kernel.domainname": "x"}), ErrorCode::Unimplemented),
        ] {
            let mut v = base();
            v["linux"] = json!({"sysctl": sysctl.clone()});
            let err = err_of(&v);
            assert_eq!(err.code(), code, "{sysctl}: {err:?}");
            assert!(!err.message().contains("shmmax"), "{}", err.message());
        }
        // null は省略として受理しない。
        let mut v = base();
        v["linux"] = json!({"sysctl": null});
        assert!(parse(&v).is_err());
    }

    /// CRI-2: 重複キーは拒否し、件数・キー長・値長の上限はちょうどが受理、超過は `LimitExceeded`。
    #[test]
    fn cri2_sysctl_duplicates_and_limits() {
        let dup = br#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"linux":{"sysctl":{"kernel.shmmax":"1","kernel.shmmax":"2"}}}"#;
        assert!(parse_config_bytes(dup).is_err());

        let entries = |n: usize| {
            (0..n)
                .map(|i| (format!("net.k{i}"), json!("1")))
                .collect::<serde_json::Map<_, _>>()
        };
        let mut v = base();
        v["linux"] = json!({"sysctl": entries(SYSCTL_MAX_ENTRIES)});
        // net.* の文法は通る（start が名前空間の整合を検査する）。
        assert_eq!(
            parse(&v).expect("at limit").sysctls().len(),
            SYSCTL_MAX_ENTRIES
        );
        v["linux"] = json!({"sysctl": entries(SYSCTL_MAX_ENTRIES + 1)});
        let err = err_of(&v);
        assert!(
            matches!(err.kind(), OciConfigErrorKind::LimitExceeded { field, limit }
                if *field == "linux.sysctl" && *limit == SYSCTL_MAX_ENTRIES),
            "{err:?}"
        );
        v["linux"] = json!({"sysctl": {"net.a": "1".repeat(SYSCTL_MAX_VALUE_BYTES + 1)}});
        let err = err_of(&v);
        assert!(
            matches!(err.kind(), OciConfigErrorKind::LimitExceeded { field, limit }
                if *field == "linux.sysctl{value}" && *limit == SYSCTL_MAX_VALUE_BYTES),
            "{err:?}"
        );
        let long_key = format!("net.{}", "a".repeat(SYSCTL_MAX_KEY_BYTES));
        v["linux"] = json!({"sysctl": {long_key: "1"}});
        let err = err_of(&v);
        assert!(
            matches!(err.kind(), OciConfigErrorKind::LimitExceeded { field, .. }
                if *field == "linux.sysctl{key}"),
            "{err:?}"
        );
    }

    /// `as_str` は JSON 上のパスで、種別ごとに一意（SEC-1）。
    #[test]
    fn sec1_unapplied_field_paths_are_unique() {
        let mut paths: Vec<&str> = UNAPPLIED_FIELDS.iter().map(|f| f.as_str()).collect();
        paths.sort_unstable();
        paths.dedup();
        assert_eq!(paths.len(), UNAPPLIED_FIELDS.len());
        assert_eq!(UnappliedField::LinuxSeccomp.as_str(), "linux.seccomp");
        assert_eq!(
            UnappliedField::ProcessExecCpuAffinity.as_str(),
            "process.execCPUAffinity"
        );
    }

    /// 複数の mounts が同じ未解釈プロパティを持っても 1 件にまとめ、宣言順に並べる（SEC-1）。
    #[test]
    fn sec1_unapplied_fields_are_deduplicated_in_declaration_order() {
        let mut v = base();
        v["mounts"] = json!([
            {"destination": "/a", "gidMappings": [], "uidMappings": []},
            {"destination": "/b", "uidMappings": []}
        ]);
        v["linux"]["seccomp"] = json!({});
        v["hooks"] = json!({});
        let cfg = parse(&v).expect("valid");
        assert_eq!(
            cfg.unapplied_fields(),
            [
                UnappliedField::Hooks,
                UnappliedField::MountUidMappings,
                UnappliedField::MountGidMappings,
                UnappliedField::LinuxSeccomp
            ]
        );
    }

    /// 未解釈の既知プロパティも既知フィールドとして重複キーを拒否する（OCI-4）。
    #[test]
    fn oci4_duplicate_unapplied_field_is_rejected() {
        let text =
            br#"{"ociVersion":"1.0.0","root":{"path":"r"},"linux":{"seccomp":{},"seccomp":{}}}"#;
        let e = parse_config_bytes(text).expect_err("dup");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert_eq!(*e.kind(), OciConfigErrorKind::Data);
    }

    #[test]
    fn oci4_array_count_limits_at_boundary() {
        let mut v = base();
        v["process"]["args"] = json!(vec!["a"; CONFIG_MAX_ARGS]);
        assert_eq!(
            parse(&v)
                .expect("at limit")
                .process()
                .expect("p")
                .args()
                .len(),
            4096
        );
        v["process"]["args"] = json!(vec!["a"; CONFIG_MAX_ARGS + 1]);
        assert_eq!(
            *err_of(&v).kind(),
            OciConfigErrorKind::LimitExceeded {
                field: "process.args".to_owned(),
                limit: 4096
            }
        );

        let mut v = base();
        v["mounts"] = json!(vec![json!({"destination": "/a"}); CONFIG_MAX_MOUNTS + 1]);
        assert_eq!(
            *err_of(&v).kind(),
            OciConfigErrorKind::LimitExceeded {
                field: "mounts".to_owned(),
                limit: 1024
            }
        );

        let mut v = base();
        v["linux"]["namespaces"] = json!(vec![json!({"type": "pid"}); CONFIG_MAX_NAMESPACES + 1]);
        assert_eq!(
            *err_of(&v).kind(),
            OciConfigErrorKind::LimitExceeded {
                field: "linux.namespaces".to_owned(),
                limit: 16
            }
        );

        let mut v = base();
        v["linux"]["gidMappings"] = json!(vec![
            json!({"containerID": 0, "hostID": 0, "size": 1});
            CONFIG_MAX_ID_MAPPINGS + 1
        ]);
        assert_eq!(
            *err_of(&v).kind(),
            OciConfigErrorKind::LimitExceeded {
                field: "linux.gidMappings".to_owned(),
                limit: 340
            }
        );
    }

    /// GPU-2: 起動オプションの bind は `mounts[]` の後ろへ足され、合計が上限を超えれば `ResourceExhausted`。
    #[test]
    fn gpu2_with_appended_mounts_appends_within_the_limit() {
        let mut v = base();
        v["mounts"] =
            json!([{"destination": "/a", "type": "bind", "source": "/a", "options": ["bind"]}]);
        let extra = OciMount::bind("/b", Path::new("/b"), vec!["bind".into()]).expect("mount");
        let c = parse(&v)
            .expect("config")
            .with_appended_mounts(std::slice::from_ref(&extra))
            .expect("appended");
        let dests: Vec<&Path> = c.mounts().iter().map(OciMount::destination).collect();
        assert_eq!(dests, [Path::new("/a"), Path::new("/b")]);
        assert_eq!(c.mounts().get(1), Some(&extra));
        let full = vec![extra; CONFIG_MAX_MOUNTS];
        let err = c.with_appended_mounts(&full).expect_err("over the limit");
        assert_eq!(err.code(), ErrorCode::ResourceExhausted);
    }

    /// 上限件数を超えた要素は型として組み立てずに件数超過で拒否する（OCI-4）。
    /// 超過要素を型不一致の値・1 要素上限を超える文字列にしても、要素の検証（`Data`・
    /// `process.args[]`）ではなく件数超過（`process.args` / `mounts`）になることで、
    /// 超過要素をデシリアライズしていないことを照合する。
    #[test]
    fn oci4_element_beyond_count_limit_is_not_deserialized() {
        for extra in [json!(1), json!("a".repeat(CONFIG_MAX_STRING_BYTES + 1))] {
            let mut args = vec![json!("a"); CONFIG_MAX_ARGS];
            args.push(extra);
            let mut v = base();
            v["process"]["args"] = Value::Array(args);
            assert_eq!(
                *err_of(&v).kind(),
                OciConfigErrorKind::LimitExceeded {
                    field: "process.args".to_owned(),
                    limit: 4096
                }
            );
        }
        let mut mounts = vec![json!({"destination": "/a"}); CONFIG_MAX_MOUNTS];
        mounts.push(json!({"destination": null, "options": 7}));
        let mut v = base();
        v["mounts"] = Value::Array(mounts);
        assert_eq!(
            *err_of(&v).kind(),
            OciConfigErrorKind::LimitExceeded {
                field: "mounts".to_owned(),
                limit: 1024
            }
        );
    }

    #[test]
    fn oci4_string_length_limits() {
        let mut v = base();
        v["process"]["args"] = json!(["a".repeat(CONFIG_MAX_STRING_BYTES + 1)]);
        assert_eq!(
            *err_of(&v).kind(),
            OciConfigErrorKind::LimitExceeded {
                field: "process.args[]".to_owned(),
                limit: CONFIG_MAX_STRING_BYTES
            }
        );
        let mut v = base();
        v["hostname"] = json!("h".repeat(CONFIG_MAX_HOSTNAME_BYTES + 1));
        assert_eq!(
            *err_of(&v).kind(),
            OciConfigErrorKind::LimitExceeded {
                field: "hostname".to_owned(),
                limit: 64
            }
        );
        let mut v = base();
        v["process"]["cwd"] = json!(format!("/{}", "d".repeat(CONFIG_MAX_PATH_BYTES)));
        assert_eq!(
            *err_of(&v).kind(),
            OciConfigErrorKind::LimitExceeded {
                field: "process.cwd".to_owned(),
                limit: 4096
            }
        );
    }

    #[test]
    fn oci4_total_bytes_limit() {
        let big = vec![b' '; CONFIG_MAX_BYTES + 1];
        let e = parse_config_bytes(&big).expect_err("too large");
        assert_eq!(*e.kind(), OciConfigErrorKind::TooLarge);
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn oci4_duplicate_key_is_rejected() {
        let text = br#"{"ociVersion":"1.0.0","ociVersion":"1.0.1","root":{"path":"r"}}"#;
        assert_eq!(
            *parse_config_bytes(text).expect_err("dup").kind(),
            OciConfigErrorKind::Data
        );
    }

    #[test]
    fn oci4_duplicate_key_in_unknown_property_is_ignored() {
        let text = br#"{"ociVersion":"1.0.0","root":{"path":"r"},"x":1,"x":2}"#;
        assert!(parse_config_bytes(text).is_ok());
    }

    #[test]
    fn oci4_id_mapping_at_u32_max_is_accepted() {
        let text = br#"{"ociVersion":"1.0.0","root":{"path":"r"},"linux":{"uidMappings":[{"containerID":4294967295,"hostID":4294967295,"size":1}]}}"#;
        assert!(parse_config_bytes(text).is_ok());
        let bad = br#"{"ociVersion":"1.0.0","root":{"path":"r"},"linux":{"uidMappings":[{"containerID":4294967295,"hostID":0,"size":2}]}}"#;
        assert!(parse_config_bytes(bad).is_err());
    }

    #[test]
    fn oci4_deep_nesting_is_bounded_without_panic() {
        let depth = 200;
        let nested = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        // 型付きフィールド内の深いネスト（型不一致）は深く辿る前に拒否される。
        let text = format!(
            r#"{{"ociVersion":"1.0.0","root":{{"path":"r"}},"process":{{"user":{{"uid":0,"gid":0}},"args":{nested},"cwd":"/"}}}}"#
        );
        let e = parse_config_bytes(text.as_bytes()).expect_err("deep");
        assert_eq!(*e.kind(), OciConfigErrorKind::Data);
        // 未知フィールドの読み飛ばしは反復処理でスタックを消費せず、コストは入力バイト上限で抑えられる。
        let text = format!(r#"{{"ociVersion":"1.0.0","root":{{"path":"r"}},"x":{nested}}}"#);
        assert!(parse_config_bytes(text.as_bytes()).is_ok());
    }

    #[test]
    fn oci4_syntax_errors_carry_position() {
        let e = parse_config_bytes(b"{\"ociVersion\": }").expect_err("syntax");
        assert_eq!(*e.kind(), OciConfigErrorKind::Syntax);
        assert_eq!((e.line(), e.column()), (Some(1), Some(16)));
        let e = parse_config_bytes(b"{\"ociVersion\":").expect_err("eof");
        assert_eq!(*e.kind(), OciConfigErrorKind::Eof);
        let e = parse_config_bytes(b"").expect_err("empty");
        assert_eq!(*e.kind(), OciConfigErrorKind::Eof);
    }

    #[test]
    fn oci4_error_does_not_leak_input_values() {
        let mut v = base();
        v["process"]["env"] = json!(["TOKEN=dummy-secret"]);
        v["process"]["user"]["uid"] = json!("dummy-secret");
        let e = err_of(&v);
        assert!(!e.to_string().contains("dummy-secret"));
        assert!(!format!("{e:?}").contains("dummy-secret"));
        let mut v = base();
        v["linux"]["namespaces"] = json!([{"type": "dummy-secret"}]);
        let e = err_of(&v);
        assert!(!e.to_string().contains("dummy-secret"));
        assert!(!format!("{e:?}").contains("dummy-secret"));
    }

    #[test]
    fn oci4_limit_marker_in_input_value_is_not_spoofed() {
        let mut v = base();
        v["linux"]["namespaces"] = json!([{"type": "fandhe-limit|X|7"}]);
        let e = err_of(&v);
        assert_eq!(*e.kind(), OciConfigErrorKind::Data);
        assert!(!e.to_string().contains("fandhe-limit"));
        assert!(!format!("{e:?}").contains("fandhe-limit"));
        assert_eq!(parse_limit_marker("fandhe-limit|X|7"), None);
        assert_eq!(
            parse_limit_marker("unknown variant `fandhe-limit|hostname|7`"),
            None
        );
        assert_eq!(
            parse_limit_marker("fandhe-limit|hostname|999"),
            Some(("hostname", CONFIG_MAX_HOSTNAME_BYTES))
        );
    }

    #[cfg(unix)]
    #[test]
    fn oci4_load_config_rejects_non_regular_file() {
        let e = load_config(Path::new("/dev/null")).expect_err("not a file");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            *e.kind(),
            OciConfigErrorKind::Invalid {
                field: "config.json"
            }
        );
    }

    #[test]
    fn oci4_load_config_reads_file_and_reports_errors() {
        let scratch = crate::scratch_root::ScratchDir::new(
            "fandhe-oci-config",
            std::time::Duration::from_secs(10),
        );
        let dir = scratch.path().to_path_buf();

        let ok = dir.join("config.json");
        std::fs::write(&ok, serde_json::to_vec(&base()).expect("ser")).expect("write");
        assert_eq!(
            load_config(&ok).expect("load").oci_version().as_str(),
            "1.2.0"
        );

        let big = dir.join("big.json");
        std::fs::write(&big, vec![b' '; CONFIG_MAX_BYTES + 1]).expect("write");
        assert_eq!(
            *load_config(&big).expect_err("big").kind(),
            OciConfigErrorKind::TooLarge
        );

        let missing = load_config(&dir.join("missing.json")).expect_err("missing");
        assert_eq!(missing.code(), ErrorCode::NotFound);
        assert_eq!(*missing.kind(), OciConfigErrorKind::Io);
    }

    /// `args` / `env` の 1 要素は上限ちょうどを受理し、1 バイト超過を拒否する（OCI-4・CORE-2）。
    #[test]
    fn oci4_string_item_limit_boundary() {
        let arg = "a".repeat(CONFIG_MAX_STRING_BYTES);
        let env = format!("K={}", "v".repeat(CONFIG_MAX_STRING_BYTES - 2));
        let mut v = base();
        v["process"]["args"] = json!([arg]);
        v["process"]["env"] = json!([env]);
        let cfg = parse(&v).expect("at limit");
        let p = cfg.process().expect("process");
        assert_eq!(p.args()[0].len(), 131_071);
        assert_eq!(p.env()[0].len(), 131_071);

        let mut v = base();
        v["process"]["env"] = json!([format!("K={}", "v".repeat(CONFIG_MAX_STRING_BYTES - 1))]);
        assert_eq!(
            *err_of(&v).kind(),
            OciConfigErrorKind::LimitExceeded {
                field: "process.env[]".to_owned(),
                limit: 131_071
            }
        );
    }

    /// パーサが上限ちょうどで受理した `args` / `env` を `exec::Entrypoint::new` もそのまま受理する
    /// （パースを通った値が後段の 1 要素上限で拒否されない。CORE-2）。
    #[cfg(target_os = "linux")]
    #[test]
    fn core2_parsed_items_at_limit_are_accepted_by_entrypoint() {
        let mut v = base();
        v["process"]["args"] = json!(["a".repeat(CONFIG_MAX_STRING_BYTES)]);
        v["process"]["env"] = json!([format!("K={}", "v".repeat(CONFIG_MAX_STRING_BYTES - 2))]);
        let cfg = parse(&v).expect("at limit");
        let p = cfg.process().expect("process");
        let ep = crate::exec::Entrypoint::new("/bin/app", p.args(), p.env())
            .expect("entrypoint accepts parsed values at the limit");
        assert_eq!(ep.path(), Path::new("/bin/app"));
    }

    /// `exec::Entrypoint` の上限との対応を照合し、片方だけ変更されるドリフトを防ぐ
    /// （1 要素の上限は Entrypoint 側が NUL 込みのため、こちらは 1 バイト小さい）。
    #[cfg(target_os = "linux")]
    #[test]
    fn core2_limits_match_exec_entrypoint_limits() {
        use crate::exec::{ENTRYPOINT_MAX_ARGS, ENTRYPOINT_MAX_ENV, ENTRYPOINT_MAX_STRING_BYTES};
        assert_eq!(CONFIG_MAX_ARGS, ENTRYPOINT_MAX_ARGS);
        assert_eq!(CONFIG_MAX_ENV, ENTRYPOINT_MAX_ENV);
        assert_eq!(CONFIG_MAX_STRING_BYTES + 1, ENTRYPOINT_MAX_STRING_BYTES);
    }
}

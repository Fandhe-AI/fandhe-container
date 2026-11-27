//! 許可済みハッシュ一覧を検証済みの fd から読む（PLUG-11・CORE-1・SEC-1・#4670・I3）。
//!
//! # 役割と呼び出し元
//!
//! 一覧ファイル（`plugin_discovery::default_allowlist_paths` が返す各スコープの `allowed-sha256sums`）は
//! plugin の信頼の根のため、plugin バイナリと同じ `verify_plugin_dir(dir)?.verify_file(name)` で所有者・
//! モード・全祖先・symlink（最終要素は実体）を検証し、得た fd だけから読む（パスを開き直さない。
//! `docs/design/plugin-hash-allowlist.md` 3.3・(4)）。呼び出し元は登録前の照合（I4・#4671）で、
//! 呼び出しごとに読み、キャッシュを持たない（(8)・CORE-1）。
//!
//! # 結果の分類（(5)(6)）
//!
//! - 無い（探索先・祖先・ファイルのどれかが `ENOENT`。[`PluginTrustErrorKind::NotFound`]）:
//!   [`LoadedAllowlist::Missing`]。空の一覧（全件拒否）として扱い、reason `allowlist_missing` で区別する
//! - 信頼できない・読めない・上限超過・構文エラー: [`AllowlistLoadError`] で止める。黙って空にしない
//!   （改ざんが「登録なし」に見えないようにする）。分類（[`AllowlistLoadErrorKind`]）ごとに別の reason を持つ
//!
//! # 検証方式（(9)）
//!
//! MVP は `Sha256Allowlist` 固定で、方式名を受け取る入力（設定・フラグ・一覧内の宣言）は無い。一覧の行は
//! 64 桁 hex かコメントだけで、方式名などそれ以外の行は構文エラーで止まる（部分採用しない）。

use std::fmt;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::plugin_discovery::PluginAllowlistPath;

use super::{
    AllowedHashesParseErrorKind, AllowedPluginHashes, MAX_ALLOWLIST_BYTES, PluginTrustError,
    PluginTrustErrorKind, VerifiedPluginFile, verify_plugin_dir,
};

/// 一覧 1 つの読み込み結果（「無い」だけが空の一覧になる。(5)）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadedAllowlist {
    /// 検証済み fd から読めた（中身が空の一覧も含む。空は全件拒否）。
    Present(AllowedPluginHashes),
    /// 一覧が無い。全件拒否の空として扱う。
    Missing,
}

impl LoadedAllowlist {
    /// 「無い」の reason（ログ用の安定トークン）。読めたときは `None`。
    pub fn reason(&self) -> Option<&'static str> {
        match self {
            Self::Present(_) => None,
            Self::Missing => Some("allowlist_missing"),
        }
    }

    /// 照合に使う一覧（`Missing` は空＝全件拒否）。
    pub fn into_hashes(self) -> AllowedPluginHashes {
        match self {
            Self::Present(h) => h,
            Self::Missing => AllowedPluginHashes::default(),
        }
    }
}

/// 一覧の読み込みを止めた理由の分類（(6)）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AllowlistLoadErrorKind {
    /// 一覧・探索先・祖先の検証で拒否された（所有者・モード・ACL・種別・symlink・open / fstat の失敗）。
    /// 中身は `verify_plugin_dir` / `verify_file` の拒否理由（`NotFound` は [`LoadedAllowlist::Missing`] になり、ここに来ない）。
    Untrusted(PluginTrustErrorKind),
    /// 検証後の fd の読み取りが失敗した。
    ReadFailed,
    /// [`MAX_ALLOWLIST_BYTES`] を超える（`MAX_ALLOWLIST_BYTES + 1` バイト読んだ時点で止める）。
    TooLarge,
    /// 構文エラー（不正な行・件数超過・非 UTF-8）。
    Malformed(AllowedHashesParseErrorKind),
}

/// 一覧の読み込みの失敗。分類とパスを持つ。`Display` はパスを含めない固定の英語文言。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistLoadError {
    kind: AllowlistLoadErrorKind,
    path: PathBuf,
}

impl AllowlistLoadError {
    /// 分類。
    pub fn kind(&self) -> AllowlistLoadErrorKind {
        self.kind
    }

    /// 対象のパス（拒否された要素。表示・試験用で、開き直しに使わない）。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 到達する分類ごとに一意な安定トークン（小文字 snake_case。`allowlist_` 接頭辞で plugin 本体の拒否と区別する）。
    pub fn reason(&self) -> &'static str {
        use PluginTrustErrorKind as T;
        match self.kind {
            AllowlistLoadErrorKind::Untrusted(k) => match k {
                T::UntrustedOwner => "allowlist_untrusted_owner",
                T::GroupOrOtherWritable => "allowlist_group_or_other_writable",
                T::ExtendedAcl => "allowlist_extended_acl",
                T::NotRegularFile => "allowlist_not_regular_file",
                T::NotDirectory => "allowlist_not_directory",
                T::InvalidPath => "allowlist_invalid_path",
                T::Io => "allowlist_unreadable",
                T::SymlinkLoop => "allowlist_symlink_loop",
                T::Unsupported => "allowlist_unsupported",
                // verify_plugin_dir / verify_file はこれらを返さない（NotFound は Missing）。来ても信頼しない。
                T::NotFound
                | T::HashMismatch
                | T::TooLarge
                | T::VerificationMethodNotImplemented => "allowlist_untrusted",
            },
            AllowlistLoadErrorKind::ReadFailed => "allowlist_read_failed",
            AllowlistLoadErrorKind::TooLarge => "allowlist_too_large",
            AllowlistLoadErrorKind::Malformed(k) => match k {
                AllowedHashesParseErrorKind::InvalidDigest => "allowlist_invalid_digest",
                AllowedHashesParseErrorKind::TooManyEntries => "allowlist_too_many_entries",
                AllowedHashesParseErrorKind::NotUtf8 => "allowlist_not_utf8",
                // from_verified は TooLarge へ写すため来ない。来ても上限超過として扱う。
                AllowedHashesParseErrorKind::TooLarge => "allowlist_too_large",
            },
        }
    }
}

impl AllowlistLoadError {
    /// 検証の拒否を写す。`NotFound` を [`LoadedAllowlist::Missing`] へ分けた後だけ呼ぶ（公開の `From` にしない。
    /// `?` で写すと「無い」がエラーに化けるため）。
    fn untrusted(e: &PluginTrustError) -> Self {
        Self {
            kind: AllowlistLoadErrorKind::Untrusted(e.kind()),
            path: e.path().to_path_buf(),
        }
    }
}

impl fmt::Display for AllowlistLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "plugin hash allowlist is untrusted or malformed ({})",
            self.reason()
        )
    }
}

impl std::error::Error for AllowlistLoadError {}

/// `r` から `MAX_ALLOWLIST_BYTES + 1` バイトまで読む。上限を超えたら `None`（それ以上は読まない）。
fn read_bounded<R: Read>(r: R) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    // usize → u64 は 64 bit 未満の環境でも 1 MiB + 1 で収まる。
    r.take(MAX_ALLOWLIST_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    Ok((buf.len() <= MAX_ALLOWLIST_BYTES).then_some(buf))
}

impl AllowedPluginHashes {
    /// 検証済みの一覧ファイルの fd を先頭から読み、解析する（本番の生成経路。PLUG-11・#4670）。
    ///
    /// パスを取らず、`file` が保持する fd だけを読む（開き直さない。(4)）。読む量は
    /// `MAX_ALLOWLIST_BYTES + 1` で止め、超えたら [`AllowlistLoadErrorKind::TooLarge`]。
    /// 読めない・構文エラーも空にせずエラーで返す（(6)）。
    pub fn from_verified(file: VerifiedPluginFile) -> Result<Self, AllowlistLoadError> {
        let err = |kind| AllowlistLoadError {
            kind,
            path: file.path().to_path_buf(),
        };
        let mut f = file.file();
        f.seek(SeekFrom::Start(0))
            .map_err(|_| err(AllowlistLoadErrorKind::ReadFailed))?;
        let bytes = read_bounded(f)
            .map_err(|_| err(AllowlistLoadErrorKind::ReadFailed))?
            .ok_or_else(|| err(AllowlistLoadErrorKind::TooLarge))?;
        Self::parse(&bytes).map_err(|e| {
            err(match e.kind() {
                // 読む量で先に止めるため届かない。届いても上限超過の分類に揃える。
                AllowedHashesParseErrorKind::TooLarge => AllowlistLoadErrorKind::TooLarge,
                k => AllowlistLoadErrorKind::Malformed(k),
            })
        })
    }
}

/// スコープ 1 つ分の一覧を、その都度検証して読む（キャッシュしない。(8)・CORE-1）。
///
/// `verify_plugin_dir(at.dir())?.verify_file(at.file_name())` の拒否のうち、探索先・祖先・ファイルの
/// どれかが無い（`NotFound`）ときだけ [`LoadedAllowlist::Missing`] を返す。それ以外の拒否は
/// [`AllowlistLoadErrorKind::Untrusted`]。`at.path()` は使わない（表示・試験用）。
pub fn load_allowlist(at: &PluginAllowlistPath) -> Result<LoadedAllowlist, AllowlistLoadError> {
    match verify_plugin_dir(at.dir()).and_then(|d| d.verify_file(at.file_name())) {
        Ok(v) => AllowedPluginHashes::from_verified(v).map(LoadedAllowlist::Present),
        Err(e) if e.kind() == PluginTrustErrorKind::NotFound => Ok(LoadedAllowlist::Missing),
        Err(e) => Err(AllowlistLoadError::untrusted(&e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin_trust::TrustTarget;

    /// PLUG-11・#4670: 読む量は上限 + 1 で止まる（終わらない入力でも返る）。
    #[test]
    fn plug11_4670_read_stops_at_limit_plus_one() {
        assert_eq!(read_bounded(std::io::repeat(b'#')).unwrap(), None);
        let exact = vec![b'#'; MAX_ALLOWLIST_BYTES];
        assert_eq!(
            read_bounded(exact.as_slice()).unwrap().map(|b| b.len()),
            Some(MAX_ALLOWLIST_BYTES)
        );
        let over = vec![b'#'; MAX_ALLOWLIST_BYTES + 1];
        assert_eq!(read_bounded(over.as_slice()).unwrap(), None);
    }

    /// PLUG-11・#4670: 検証の拒否の分類と reason（他 UID 所有・書き込み可・open 失敗）。無いは Missing のみ。
    #[test]
    fn plug11_4670_trust_rejections_keep_kind_and_reason() {
        let p = Path::new("/x/allowed-sha256sums");
        for (k, reason) in [
            (
                PluginTrustErrorKind::UntrustedOwner,
                "allowlist_untrusted_owner",
            ),
            (
                PluginTrustErrorKind::GroupOrOtherWritable,
                "allowlist_group_or_other_writable",
            ),
            (PluginTrustErrorKind::Io, "allowlist_unreadable"),
            (
                PluginTrustErrorKind::NotDirectory,
                "allowlist_not_directory",
            ),
        ] {
            let e: AllowlistLoadError =
                AllowlistLoadError::untrusted(&PluginTrustError::new(k, TrustTarget::File, p));
            assert_eq!(e.kind(), AllowlistLoadErrorKind::Untrusted(k));
            assert_eq!(e.reason(), reason);
            assert_eq!(e.path(), p);
            assert_eq!(
                e.to_string(),
                format!("plugin hash allowlist is untrusted or malformed ({reason})")
            );
        }
        assert_eq!(LoadedAllowlist::Missing.reason(), Some("allowlist_missing"));
        assert!(LoadedAllowlist::Missing.into_hashes().is_empty());
    }

    /// PLUG-11・#4670: 検証後の fd が読めないときは空にせず ReadFailed で止まる（書き込み専用 fd で再現）。
    #[cfg(unix)]
    #[test]
    fn plug11_4670_unreadable_fd_is_read_failed() {
        use std::sync::Mutex;
        let dir = std::env::temp_dir().join(format!("fandhe-allowlist-rf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("allowed-sha256sums");
        std::fs::write(&path, b"").unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let v = VerifiedPluginFile {
            file,
            hash_lock: Mutex::new(()),
            owner_uid: 0,
            mode: 0,
            resolved_path: path.clone(),
            path: path.clone(),
        };
        let res = AllowedPluginHashes::from_verified(v);
        let _ = std::fs::remove_dir_all(&dir);
        let e = res.expect_err("must not be empty");
        assert_eq!(e.kind(), AllowlistLoadErrorKind::ReadFailed);
        assert_eq!(e.reason(), "allowlist_read_failed");
        assert_eq!(e.path(), path);
    }
}

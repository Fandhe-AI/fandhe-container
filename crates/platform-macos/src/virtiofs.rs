//! virtiofs 共有（`VZVirtioFileSystemDeviceConfiguration` 相当）の検証型（MAC-1・TASK-65.1）。
//!
//! ホストのディレクトリ・共有タグ・アクセス権を「壊れた値を表現できない」型にし、[`VirtiofsSharesSpec`] として
//! `config::VmConfigSpec` へ載せる。OS 非依存層（全 OS でビルドし 3 OS CI でテストする）で、
//! Virtualization.framework 呼び出し（`VZSingleDirectoryShare` への変換）は
//! `config::build_vz_configuration` が `sys` 経由で行う。不正値は panic ではなく [`ConfigError`] で返す。
//!
//! 呼び出し文脈: `config::build_vz_configuration` が共有ごとにデバイス構成を組み立てる。ゲスト内の mount
//! 指定（`guest_mount`。TASK-65.3）は任意で、指示・報告の契約は `guest_mount` モジュールにある（タグが
//! 指示トークンの一部になるため文字種を絞っている）。I/O 共有プロトコルへのクライアント接続は
//! `io_client`（TASK-65.2）、切断時の再接続は `reconnect`（TASK-65.5）。キャッシュポリシーは VZ に設定項目がなく扱わない。
//!
//! 信頼前提: 共有ディレクトリの検証（symlink 非経由・実在ディレクトリ）から VM 起動までの間にパスが差し
//! 替えられる TOCTOU は検査できない。呼び出し側が実体パスを渡し、共有ディレクトリの祖先を他者が書き換えられ
//! ないことを前提とする（`config` のコンソールログと同じ流儀）。

use std::path::{Path, PathBuf};

use crate::config::{ConfigError, ConfigField, check_absolute_utf8};
use crate::guest_mount::GuestMountPoint;

mod io_client;
pub use io_client::{
    DEFAULT_VIRTIOFS_IO_ACK_TIMEOUT_SECS, DEFAULT_VIRTIOFS_IO_FLUSH_ACK_TIMEOUT_SECS,
    DEFAULT_VIRTIOFS_IO_SEND_TIMEOUT_SECS, FlushReport, MIN_IN_FLIGHT_LIMIT, VirtiofsIoClient,
    VirtiofsIoError, VirtiofsIoOp, VirtiofsIoTimeouts, WriteReport,
};

mod reconnect;
pub use reconnect::{
    DEFAULT_VIRTIOFS_RECONNECT_ATTEMPTS, DEFAULT_VIRTIOFS_RECONNECT_CONNECT_TIMEOUT_SECS,
    DEFAULT_VIRTIOFS_RECONNECT_INTERVAL_MILLIS, MAX_RECONNECT_ATTEMPTS, MAX_RECONNECT_INTERVAL,
    ReconnectPolicy, ReconnectingVirtiofsIoClient, VirtiofsConnector,
};

/// virtiofs 共有の最大件数（無制限確保の防止。`MAX_BLOCK_DEVICES` に合わせる）。
pub const MAX_VIRTIOFS_SHARES: usize = 8;

/// bind ソースのパス全体の最大バイト数（Linux の `PATH_MAX`。MAC-4・#2280）。
pub const MAX_BIND_SOURCE_BYTES: usize = 4096;

/// bind ソースのパス要素の最大バイト数（Linux の `NAME_MAX`。MAC-4・#2280）。
pub const MAX_BIND_SOURCE_ELEMENT_BYTES: usize = 255;

/// 共有タグの最大バイト数（VZ は 36 バイト未満を要求する）。
pub const MAX_VIRTIOFS_TAG_BYTES: usize = 35;

/// 共有タグ。ゲストの mount 引数になるため ASCII 英数字と `.` `_` `-` に限る（fail-closed）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtiofsTag(String);

impl VirtiofsTag {
    /// 空・35 バイト超・許可外文字を拒否して生成する。
    pub fn try_new(tag: &str) -> Result<Self, ConfigError> {
        if tag.is_empty() {
            return Err(ConfigError::VirtiofsTagEmpty);
        }
        if tag.len() > MAX_VIRTIOFS_TAG_BYTES {
            return Err(ConfigError::VirtiofsTagTooLong {
                len: tag.len(),
                max: MAX_VIRTIOFS_TAG_BYTES,
            });
        }
        if let Some(index) = tag
            .bytes()
            .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
        {
            return Err(ConfigError::VirtiofsTagInvalidChar { index });
        }
        Ok(Self(tag.to_string()))
    }

    /// タグ文字列。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 共有するホストディレクトリ。実在し、パス要素に symlink を含まない正規化済みの絶対パスのみ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedDirectoryPath(PathBuf);

impl SharedDirectoryPath {
    /// 絶対・UTF-8・NUL なし・`.`/`..` なし・`/` 以外・実在ディレクトリ・symlink 非経由を検証する。
    ///
    /// ゲストへ公開されるホスト範囲を、呼び出し側が明示した実ディレクトリに限定するための検証（パス
    /// トラバーサル対策）。macOS の `/tmp`・`/var` のような祖先の symlink も拒否するため、呼び出し側が
    /// 実体パスへ正規化して渡す。
    ///
    /// 共有ディレクトリが VM 自身の起動入力（kernel・initrd・ディスクイメージ・コンソールログ）を含むかは
    /// 本型では検査しない。保護入力の包含検査（ReadWrite のみ）と共有範囲外経路の検査（ReadOnly・ReadWrite 共通）は
    /// `VmConfigSpec::check_share_conflicts` が行い、
    /// `config::build_vz_configuration` が VZ 呼び出しの前に実施する（MAC-1・TASK-65.1）。
    pub fn try_new(path: &Path) -> Result<Self, ConfigError> {
        const FIELD: ConfigField = ConfigField::SharedDirectory;
        check_absolute_utf8(FIELD, path)?;
        if has_dot_segment(path) {
            return Err(ConfigError::SharedDirNotNormalized {
                path: path.to_path_buf(),
            });
        }
        if path.parent().is_none() {
            return Err(ConfigError::SharedDirIsRoot);
        }
        let meta = std::fs::metadata(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ConfigError::PathNotFound {
                    field: FIELD,
                    path: path.to_path_buf(),
                }
            } else {
                ConfigError::PathIo {
                    field: FIELD,
                    kind: e.kind(),
                }
            }
        })?;
        if !meta.is_dir() {
            return Err(ConfigError::SharedDirNotDirectory {
                path: path.to_path_buf(),
            });
        }
        if let Some(link) = first_symlink(FIELD, path)? {
            return Err(ConfigError::SharedDirSymlink { path: link });
        }
        Ok(Self(path.to_path_buf()))
    }

    /// 検証済みのパス。
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

/// パスに `.` / `..` の要素があるか（`/` と `\\` の両方で区切る）。UTF-8 でないパスは `false`（呼び出し側が先に拒否する）。
fn has_dot_segment(path: &Path) -> bool {
    path.to_str()
        .is_some_and(|s| s.split(['/', '\\']).any(|seg| seg == "." || seg == ".."))
}

/// 実在する `path` の要素（ルートを除く）にある最初の symlink を返す。無ければ `None`。
///
/// 各要素は末尾の区切りを除いて lstat する（`a/link/` の lstat はリンク先を見るため）。unix では実体パスとの要素単位の一致も確かめ、食い違えば `path` 自身を返す（大文字小文字だけの差は許す。IO-5）。
/// 判定に要る stat・canonicalize の失敗は [`ConfigError::PathIo`]（fail-closed）。
fn first_symlink(field: ConfigField, path: &Path) -> Result<Option<PathBuf>, ConfigError> {
    let mut prefix = PathBuf::new();
    for c in path.components() {
        prefix.push(c);
        if prefix.file_name().is_none() {
            continue;
        }
        let m = std::fs::symlink_metadata(&prefix).map_err(|e| ConfigError::PathIo {
            field,
            kind: e.kind(),
        })?;
        if m.file_type().is_symlink() {
            return Ok(Some(prefix));
        }
    }
    // 補強: 実体パスとの一致（Windows の `\\?\` 接頭辞は一致しないため unix のみ）。
    #[cfg(unix)]
    {
        let real = std::fs::canonicalize(path).map_err(|e| ConfigError::PathIo {
            field,
            kind: e.kind(),
        })?;
        if !components_eq(&real, path, false) && !components_eq(&real, path, true) {
            return Ok(Some(path.to_path_buf()));
        }
    }
    Ok(None)
}

/// 2 つのパスが要素単位で等しいか（末尾スラッシュ・重複セパレータは `components` が吸収する）。
/// `ignore_case` なら大文字小文字を区別しない（IO-5）。
#[cfg(unix)]
fn components_eq(a: &Path, b: &Path, ignore_case: bool) -> bool {
    let mut ia = a.components();
    let mut ib = b.components();
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) => {
                let same = if ignore_case {
                    x.as_os_str().to_string_lossy().to_lowercase()
                        == y.as_os_str().to_string_lossy().to_lowercase()
                } else {
                    x == y
                };
                if !same {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// `inner` が `dir` 自身またはその配下か（要素単位・大文字小文字非区別で判定。IO-5）。
///
/// 共有ディレクトリと保護入力（kernel・initrd・ディスクイメージ・コンソールログ）の包含検査用で、
/// 大小のみ異なる綴りも包含とみなす（fail-closed）。
pub(crate) fn path_is_within(inner: &Path, dir: &Path) -> bool {
    let lower = |p: &Path| -> Vec<String> {
        p.components()
            .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
            .collect()
    };
    let (i, d) = (lower(inner), lower(dir));
    i.len() >= d.len() && i.iter().zip(d.iter()).all(|(a, b)| a == b)
}

/// 共有のアクセス権。bool にせず、読み書きは明示指定のみ（最小権限）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShareAccess {
    /// 読み取り専用（既定）。
    #[default]
    ReadOnly,
    /// 読み書き。
    ReadWrite,
}

impl ShareAccess {
    /// VZ の `readOnly` 引数へ写す。
    pub fn is_read_only(self) -> bool {
        matches!(self, ShareAccess::ReadOnly)
    }
}

/// 1 つの virtiofs 共有（タグ・ホストディレクトリ・アクセス権）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtiofsShareSpec {
    /// 共有タグ。
    pub tag: VirtiofsTag,
    /// ホストのディレクトリ。
    pub host_dir: SharedDirectoryPath,
    /// アクセス権。
    pub access: ShareAccess,
    /// ゲスト内の mount point（TASK-65.3）。`None` ならデバイスだけ見せ、ゲストでの mount は指示しない。
    pub guest_mount: Option<GuestMountPoint>,
}

impl VirtiofsShareSpec {
    /// 検証済みの 3 要素から生成する。
    pub fn new(tag: VirtiofsTag, host_dir: SharedDirectoryPath, access: ShareAccess) -> Self {
        Self {
            tag,
            host_dir,
            access,
            guest_mount: None,
        }
    }

    /// ゲスト内 mount point を指定する（TASK-65.3）。起動時にゲストが自動で mount し、結果を報告する。
    pub fn with_guest_mount(mut self, mount_point: GuestMountPoint) -> Self {
        self.guest_mount = Some(mount_point);
        self
    }
}

/// 共有ルートの配下にあると確かめた bind ソース（MAC-4・#2280）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedRootBind<'a> {
    /// ソースを含む共有ルート。
    pub root: &'a VirtiofsShareSpec,
    /// 共有ルートからの相対パス（ルート自身なら空）。
    pub relative: PathBuf,
}

/// virtiofs 共有の集合（既定は空）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VirtiofsSharesSpec {
    shares: Vec<VirtiofsShareSpec>,
}

impl VirtiofsSharesSpec {
    /// 件数上限とタグ重複（大文字小文字非区別）を検証して生成する。同一ディレクトリを別タグで共有するのは許可。
    pub fn try_new(shares: Vec<VirtiofsShareSpec>) -> Result<Self, ConfigError> {
        if shares.len() > MAX_VIRTIOFS_SHARES {
            return Err(ConfigError::TooManyVirtiofsShares {
                count: shares.len(),
                max: MAX_VIRTIOFS_SHARES,
            });
        }
        for (i, share) in shares.iter().enumerate() {
            if shares
                .iter()
                .skip(i + 1)
                .any(|o| o.tag.as_str().eq_ignore_ascii_case(share.tag.as_str()))
            {
                return Err(ConfigError::DuplicateVirtiofsTag {
                    tag: share.tag.as_str().to_string(),
                });
            }
            // 同一または入れ子の mount point はマウント順への依存と上書きを生むため拒否する（TASK-65.3）。
            if let Some(mp) = &share.guest_mount
                && shares
                    .iter()
                    .skip(i + 1)
                    .filter_map(|o| o.guest_mount.as_ref())
                    .any(|o| mp.overlaps(o))
            {
                return Err(ConfigError::DuplicateGuestMountPoint {
                    path: mp.as_str().to_string(),
                });
            }
        }
        Ok(Self { shares })
    }

    /// 共有群。
    pub fn shares(&self) -> &[VirtiofsShareSpec] {
        &self.shares
    }

    /// `source` を bind ソースとして検証し、含む共有ルートと相対パスを返す（MAC-4・#2280）。
    ///
    /// - 共有ルート: ゲスト mount 指定のある共有。配下の判定は要素単位で大文字小文字を区別する（fail-closed）
    /// - エラー: 長さの超過・`.`/`..`・どのルートの配下でもない（実体パスでも確かめる）・実在しない・symlink を経由する。
    ///   stat・canonicalize の失敗も拒否
    /// - 前提: 検証から bind までの差し替え（TOCTOU）は検査しない（モジュール冒頭の信頼前提と同じ）
    pub fn resolve_bind_source(&self, source: &Path) -> Result<SharedRootBind<'_>, ConfigError> {
        const FIELD: ConfigField = ConfigField::BindSource;
        check_absolute_utf8(FIELD, source)?;
        let len = source.as_os_str().len();
        if len > MAX_BIND_SOURCE_BYTES {
            return Err(ConfigError::BindSourceTooLong {
                len,
                max: MAX_BIND_SOURCE_BYTES,
            });
        }
        if let Some(len) = source
            .components()
            .map(|c| c.as_os_str().len())
            .find(|&n| n > MAX_BIND_SOURCE_ELEMENT_BYTES)
        {
            return Err(ConfigError::BindSourceElementTooLong {
                len,
                max: MAX_BIND_SOURCE_ELEMENT_BYTES,
            });
        }
        if has_dot_segment(source) {
            return Err(ConfigError::BindSourceNotNormalized {
                path: source.to_path_buf(),
            });
        }
        let Some((root, relative)) = self
            .shares
            .iter()
            .filter(|s| s.guest_mount.is_some())
            .find_map(|s| {
                source
                    .strip_prefix(s.host_dir.as_path())
                    .ok()
                    .map(|r| (s, r.to_path_buf()))
            })
        else {
            return Err(ConfigError::BindSourceOutsideSharedRoots {
                path: source.to_path_buf(),
            });
        };
        if let Err(e) = std::fs::symlink_metadata(source) {
            return Err(if e.kind() == std::io::ErrorKind::NotFound {
                ConfigError::PathNotFound {
                    field: FIELD,
                    path: source.to_path_buf(),
                }
            } else {
                ConfigError::PathIo {
                    field: FIELD,
                    kind: e.kind(),
                }
            });
        }
        if let Some(link) = first_symlink(FIELD, source)? {
            return Err(ConfigError::BindSourceSymlink { path: link });
        }
        // 実体どうしを大小を区別して比べる（大小を区別する FS で大小違いの綴りのルート外を受理しない）。
        let real = |p: &Path| {
            std::fs::canonicalize(p).map_err(|e| ConfigError::PathIo {
                field: FIELD,
                kind: e.kind(),
            })
        };
        if !real(source)?.starts_with(real(root.host_dir.as_path())?) {
            return Err(ConfigError::BindSourceOutsideSharedRoots {
                path: source.to_path_buf(),
            });
        }
        Ok(SharedRootBind { root, relative })
    }

    /// ゲスト mount 指定のある共有の tag（ゲストからの報告を待つ対象。TASK-65.3）。
    pub fn guest_mount_tags(&self) -> Vec<String> {
        self.shares
            .iter()
            .filter(|s| s.guest_mount.is_some())
            .map(|s| s.tag.as_str().to_string())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// テスト専用の一時ディレクトリ。macOS の `/var` は `/private/var` への symlink のため、作成直後に実体化する。
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let raw = std::env::temp_dir().join(format!(
                "fandhe-macos-virtiofs-{tag}-{}",
                std::process::id()
            ));
            // 前回の残骸があれば消してから作る（REPAIR-12・#3375）。
            let _ = std::fs::remove_dir_all(&raw);
            std::fs::create_dir_all(&raw).expect("create temp dir");
            Self(std::fs::canonicalize(&raw).expect("canonicalize temp dir"))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn code<T: std::fmt::Debug>(r: Result<T, ConfigError>) -> &'static str {
        r.expect_err("expected an error").code()
    }

    /// MAC-1・TASK-65.1: タグの境界値と文字種。
    #[test]
    fn tag_validation() {
        assert_eq!(code(VirtiofsTag::try_new("")), "config.virtiofs_tag_empty");
        let ok = "a".repeat(35);
        assert_eq!(VirtiofsTag::try_new(&ok).unwrap().as_str(), ok);
        let long = "a".repeat(36);
        assert_eq!(
            VirtiofsTag::try_new(&long),
            Err(ConfigError::VirtiofsTagTooLong { len: 36, max: 35 })
        );
        assert_eq!(
            VirtiofsTag::try_new("a b"),
            Err(ConfigError::VirtiofsTagInvalidChar { index: 1 })
        );
        assert_eq!(
            VirtiofsTag::try_new("ab;"),
            Err(ConfigError::VirtiofsTagInvalidChar { index: 2 })
        );
        assert_eq!(
            VirtiofsTag::try_new("é"),
            Err(ConfigError::VirtiofsTagInvalidChar { index: 0 })
        );
        assert_eq!(
            VirtiofsTag::try_new("a\nb"),
            Err(ConfigError::VirtiofsTagInvalidChar { index: 1 })
        );
        assert_eq!(
            VirtiofsTag::try_new("data-1.v_2").unwrap().as_str(),
            "data-1.v_2"
        );
    }

    /// MAC-1・TASK-65.1: 正常な実ディレクトリは受理される。
    #[test]
    fn accepts_real_directory() {
        let t = TempDir::new("ok");
        let p = SharedDirectoryPath::try_new(&t.0).unwrap();
        assert_eq!(p.as_path(), t.0.as_path());
    }

    /// MAC-1・TASK-65.1: 存在しない・ファイル・相対・`..`・ルートを拒否する。
    #[test]
    fn rejects_invalid_paths() {
        let t = TempDir::new("bad");
        let missing = t.0.join("missing");
        assert_eq!(
            SharedDirectoryPath::try_new(&missing),
            Err(ConfigError::PathNotFound {
                field: ConfigField::SharedDirectory,
                path: missing.clone()
            })
        );
        let file = t.0.join("f");
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(
            code(SharedDirectoryPath::try_new(&file)),
            "config.shared_dir_not_directory"
        );
        assert_eq!(
            code(SharedDirectoryPath::try_new(Path::new("rel/dir"))),
            "config.path_not_absolute"
        );
        // verbatim パス（Windows の `\\?\`）では `join("..")` が親へ正規化されてしまうため、文字列で組み立てる。
        let sep = std::path::MAIN_SEPARATOR;
        let dotdot = PathBuf::from(format!(
            "{}{sep}..{sep}{}",
            t.0.parent().unwrap().to_str().unwrap(),
            t.0.file_name().unwrap().to_str().unwrap()
        ));
        assert_eq!(
            code(SharedDirectoryPath::try_new(&dotdot)),
            "config.shared_dir_not_normalized"
        );
        let root = t.0.ancestors().last().unwrap().to_path_buf();
        assert_eq!(
            code(SharedDirectoryPath::try_new(&root)),
            "config.shared_dir_is_root"
        );
    }

    /// MAC-1・TASK-65.1: 最終要素・途中要素の symlink を拒否する。
    #[cfg(unix)]
    #[test]
    fn rejects_symlink_components() {
        let t = TempDir::new("link");
        let real = t.0.join("real");
        std::fs::create_dir_all(real.join("sub")).unwrap();
        let link = t.0.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(
            SharedDirectoryPath::try_new(&link),
            Err(ConfigError::SharedDirSymlink { path: link.clone() })
        );
        assert_eq!(
            SharedDirectoryPath::try_new(&link.join("sub")),
            Err(ConfigError::SharedDirSymlink { path: link })
        );
    }

    /// MAC-1・TASK-65.1: アクセス権の既定は読み取り専用。
    #[test]
    fn access_defaults_to_read_only() {
        assert_eq!(ShareAccess::default(), ShareAccess::ReadOnly);
        assert!(ShareAccess::ReadOnly.is_read_only());
        assert!(!ShareAccess::ReadWrite.is_read_only());
    }

    fn share(tag: &str, dir: &Path, access: ShareAccess) -> VirtiofsShareSpec {
        VirtiofsShareSpec::new(
            VirtiofsTag::try_new(tag).unwrap(),
            SharedDirectoryPath::try_new(dir).unwrap(),
            access,
        )
    }

    /// MAC-1・TASK-65.1: 集合の検証（重複タグ・件数上限・同一ディレクトリ別タグ・空）。
    #[test]
    fn shares_set_validation() {
        let t = TempDir::new("set");
        assert!(
            VirtiofsSharesSpec::try_new(vec![])
                .unwrap()
                .shares()
                .is_empty()
        );
        assert_eq!(
            VirtiofsSharesSpec::try_new(vec![
                share("Data", &t.0, ShareAccess::ReadOnly),
                share("data", &t.0, ShareAccess::ReadOnly),
            ]),
            Err(ConfigError::DuplicateVirtiofsTag {
                tag: "Data".to_string()
            })
        );
        let nine: Vec<_> = (0..9)
            .map(|i| share(&format!("t{i}"), &t.0, ShareAccess::ReadOnly))
            .collect();
        assert_eq!(
            VirtiofsSharesSpec::try_new(nine),
            Err(ConfigError::TooManyVirtiofsShares { count: 9, max: 8 })
        );
        let ok = VirtiofsSharesSpec::try_new(vec![
            share("a", &t.0, ShareAccess::ReadOnly),
            share("b", &t.0, ShareAccess::ReadWrite),
        ])
        .unwrap();
        assert_eq!(ok.shares().len(), 2);
    }

    /// MAC-1・TASK-65.1: 末尾スラッシュ・重複セパレータは symlink と誤判定しない。
    #[cfg(unix)]
    #[test]
    fn accepts_trailing_and_duplicate_separators() {
        let t = TempDir::new("sep");
        let s = t.0.to_str().unwrap();
        let trailing = PathBuf::from(format!("{s}/"));
        assert!(SharedDirectoryPath::try_new(&trailing).is_ok());
        let dup = PathBuf::from(s.replacen("/fandhe-macos", "//fandhe-macos", 1));
        assert!(SharedDirectoryPath::try_new(&dup).is_ok());
    }

    /// ゲスト mount 指定つきの共有ルート（`/mnt/fandhe/<tag>`）。
    fn shared_root(tag: &str, dir: &Path) -> VirtiofsShareSpec {
        share(tag, dir, ShareAccess::ReadWrite).with_guest_mount(
            GuestMountPoint::try_new(&format!("/mnt/fandhe/{tag}")).expect("guest mount"),
        )
    }

    /// Windows の verbatim パスでも `..` を残すため文字列で組み立てる。
    fn raw_join(base: &Path, rest: &[&str]) -> PathBuf {
        let sep = std::path::MAIN_SEPARATOR.to_string();
        PathBuf::from(format!(
            "{}{sep}{}",
            base.to_str().unwrap(),
            rest.join(&sep)
        ))
    }

    /// MAC-4・#2280: 共有ルート配下の bind ソースを受理し、含むルートと相対パスを返す。
    #[test]
    fn bind_source_under_shared_root_is_accepted() {
        let t = TempDir::new("bind-ok");
        let a = t.0.join("a");
        let b = t.0.join("b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(b.join("sub")).unwrap();
        std::fs::write(b.join("sub").join("f"), b"x").unwrap();
        let spec = VirtiofsSharesSpec::try_new(vec![shared_root("ra", &a), shared_root("rb", &b)])
            .unwrap();
        let r = spec.resolve_bind_source(&b.join("sub").join("f")).unwrap();
        assert_eq!(r.root.tag.as_str(), "rb");
        assert_eq!(r.relative, Path::new("sub").join("f"));
        let r = spec.resolve_bind_source(&a).unwrap();
        assert_eq!(r.root.tag.as_str(), "ra");
        assert_eq!(r.relative, PathBuf::new());
    }

    /// MAC-4・#2280: ルート外・ゲスト mount の無い共有・接頭辞だけ一致する兄弟・大小違いの綴り・ルート 0 件を拒否する。
    #[test]
    fn bind_source_outside_shared_roots_is_rejected() {
        let t = TempDir::new("bind-out");
        let root = t.0.join("Root");
        let plain = t.0.join("plain");
        let sibling = t.0.join("Root2");
        for d in [&root, &plain, &sibling] {
            std::fs::create_dir_all(d).unwrap();
        }
        let spec = VirtiofsSharesSpec::try_new(vec![
            shared_root("r", &root),
            share("p", &plain, ShareAccess::ReadWrite),
        ])
        .unwrap();
        for outside in [t.0.clone(), plain.clone(), sibling, t.0.join("root")] {
            assert_eq!(
                spec.resolve_bind_source(&outside),
                Err(ConfigError::BindSourceOutsideSharedRoots { path: outside })
            );
        }
        let empty = VirtiofsSharesSpec::default();
        assert_eq!(
            code(empty.resolve_bind_source(&root)),
            "config.bind_source_outside_shared_roots"
        );
    }

    /// MAC-4・#2280: `..`・`.`・相対・実在しないソースを拒否する。
    #[test]
    fn bind_source_rejects_dot_relative_and_missing() {
        let t = TempDir::new("bind-dot");
        let root = t.0.join("r");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        let spec = VirtiofsSharesSpec::try_new(vec![shared_root("r", &root)]).unwrap();
        for p in [
            raw_join(&root, &["sub", "..", "sub"]),
            raw_join(&root, &["..", "r"]),
            raw_join(&root, &[".", "sub"]),
        ] {
            assert_eq!(
                spec.resolve_bind_source(&p),
                Err(ConfigError::BindSourceNotNormalized { path: p.clone() })
            );
        }
        assert_eq!(
            code(spec.resolve_bind_source(Path::new("r/sub"))),
            "config.path_not_absolute"
        );
        let missing = root.join("missing");
        assert_eq!(
            spec.resolve_bind_source(&missing),
            Err(ConfigError::PathNotFound {
                field: ConfigField::BindSource,
                path: missing
            })
        );
    }

    /// MAC-4・#2280: パス全体 4096 バイト・要素 255 バイトの上限（境界の値は長さの検査を通る）。
    #[test]
    fn bind_source_length_limits() {
        let t = TempDir::new("bind-len");
        let root = t.0.join("r");
        std::fs::create_dir_all(&root).unwrap();
        let spec = VirtiofsSharesSpec::try_new(vec![shared_root("r", &root)]).unwrap();
        assert_eq!(
            spec.resolve_bind_source(&root.join("a".repeat(256))),
            Err(ConfigError::BindSourceElementTooLong { len: 256, max: 255 })
        );
        assert_eq!(
            code(spec.resolve_bind_source(&root.join("a".repeat(255)))),
            "config.path_not_found"
        );
        // 区切り 1 バイトと pad 1 バイト以上が残る長さまで伸ばす（pad は 1..=101）。
        assert!(root.as_os_str().len() + 2 <= MAX_BIND_SOURCE_BYTES);
        let mut long = root.clone();
        while long.as_os_str().len() + 101 + 2 <= MAX_BIND_SOURCE_BYTES {
            long.push("b".repeat(100));
        }
        let pad = MAX_BIND_SOURCE_BYTES - long.as_os_str().len() - 1;
        assert!((1..=101).contains(&pad));
        let exact = long.join("c".repeat(pad));
        assert_eq!(exact.as_os_str().len(), MAX_BIND_SOURCE_BYTES);
        assert!(!matches!(
            spec.resolve_bind_source(&exact),
            Err(ConfigError::BindSourceTooLong { .. })
        ));
        let over = long.join("c".repeat(pad + 1));
        assert_eq!(
            spec.resolve_bind_source(&over),
            Err(ConfigError::BindSourceTooLong {
                len: MAX_BIND_SOURCE_BYTES + 1,
                max: MAX_BIND_SOURCE_BYTES
            })
        );
    }

    /// MAC-4・#2280: ルート内を指す symlink・symlink 経由のファイル・宙に浮いた symlink・ルート外を指す symlink を拒否する。
    #[cfg(unix)]
    #[test]
    fn bind_source_rejects_symlinks() {
        let t = TempDir::new("bind-link");
        let root = t.0.join("r");
        let outside = t.0.join("outside");
        std::fs::create_dir_all(root.join("real")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("real").join("f"), b"x").unwrap();
        let inner = root.join("inner");
        let dangling = root.join("dangling");
        let escape = root.join("escape");
        std::os::unix::fs::symlink(root.join("real"), &inner).unwrap();
        std::os::unix::fs::symlink(root.join("nowhere"), &dangling).unwrap();
        std::os::unix::fs::symlink(&outside, &escape).unwrap();
        let spec = VirtiofsSharesSpec::try_new(vec![shared_root("r", &root)]).unwrap();
        for (source, link) in [
            (inner.clone(), inner.clone()),
            (inner.join("f"), inner.clone()),
            (dangling.clone(), dangling.clone()),
            (escape.clone(), escape.clone()),
        ] {
            assert_eq!(
                spec.resolve_bind_source(&source),
                Err(ConfigError::BindSourceSymlink { path: link })
            );
        }
        assert!(
            spec.resolve_bind_source(&root.join("real").join("f"))
                .is_ok()
        );
    }

    /// MAC-4・#2280: 末尾 `/` 付きのソースでも最終要素の symlink を拒否する（lstat が末尾 `/` でリンク先を見ない）。
    /// 大小を区別する FS では、大小違いの綴りのルート外を指す symlink（`share/sub` → `Share/sub`）も拒否する。
    #[cfg(unix)]
    #[test]
    fn bind_source_rejects_trailing_separator_symlinks() {
        let t = TempDir::new("bind-trail");
        let root = t.0.join("share");
        let outside = t.0.join("outside");
        std::fs::create_dir_all(root.join("real")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let inner = root.join("inner");
        let escape = root.join("escape");
        std::os::unix::fs::symlink(root.join("real"), &inner).unwrap();
        std::os::unix::fs::symlink(&outside, &escape).unwrap();
        let spec = VirtiofsSharesSpec::try_new(vec![shared_root("r", &root)]).unwrap();
        let trailing = |p: &Path| PathBuf::from(format!("{}/", p.to_str().unwrap()));
        for link in [inner, escape] {
            assert_eq!(
                spec.resolve_bind_source(&trailing(&link)),
                Err(ConfigError::BindSourceSymlink { path: link })
            );
        }
        // 大小を無視する FS では `Share` が `share` と同じ実体になり、この形は作れない。
        if std::fs::create_dir(t.0.join("Share")).is_ok() {
            std::fs::create_dir_all(t.0.join("Share").join("sub")).unwrap();
            let sub = root.join("sub");
            std::os::unix::fs::symlink(t.0.join("Share").join("sub"), &sub).unwrap();
            assert_eq!(
                spec.resolve_bind_source(&trailing(&sub)),
                Err(ConfigError::BindSourceSymlink { path: sub })
            );
        }
    }

    /// MAC-4・#2280: 共有ルートは `MAX_VIRTIOFS_SHARES` 件まで構成でき、最後のルートの配下も解決できる。超えたら拒否する。
    #[test]
    fn shared_roots_limit() {
        let t = TempDir::new("bind-max");
        let roots: Vec<_> = (0..=MAX_VIRTIOFS_SHARES)
            .map(|i| {
                let d = t.0.join(format!("r{i}"));
                std::fs::create_dir_all(&d).unwrap();
                shared_root(&format!("r{i}"), &d)
            })
            .collect();
        let spec = VirtiofsSharesSpec::try_new(roots[..MAX_VIRTIOFS_SHARES].to_vec()).unwrap();
        let last = t.0.join(format!("r{}", MAX_VIRTIOFS_SHARES - 1));
        assert_eq!(
            spec.resolve_bind_source(&last).unwrap().root.tag.as_str(),
            format!("r{}", MAX_VIRTIOFS_SHARES - 1)
        );
        assert_eq!(
            VirtiofsSharesSpec::try_new(roots),
            Err(ConfigError::TooManyVirtiofsShares { count: 9, max: 8 })
        );
    }

    /// MAC-1・TASK-65.1: 包含判定は要素単位・大文字小文字非区別。
    #[test]
    fn path_within_is_component_wise() {
        let d = Path::new("/a/Share");
        assert!(path_is_within(Path::new("/a/share/k"), d));
        assert!(path_is_within(Path::new("/a/Share"), d));
        assert!(!path_is_within(Path::new("/a/share2/k"), d));
        assert!(!path_is_within(Path::new("/a"), d));
    }
}

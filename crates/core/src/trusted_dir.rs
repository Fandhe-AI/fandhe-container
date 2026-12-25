//! 自分だけが触れるディレクトリの信頼検査（OCI-5・SEC-4・SEC-5・PLUG-1）。
//!
//! 所有者・モード・symlink・祖先・macOS の拡張 ACL を検査する。`state_store` の状態ルートと `volume_store` の管理ルートが使う。
//! エラーの文言は [`TrustedDirs`] の呼び名だけが変わり、検査の内容は呼び出し元で変えられない。
//!
//! - 対象は、本 crate だけが触る管理用のディレクトリに限る（コンテナが所有者やモードを変えうる場所には使わない）
//! - Linux・macOS 以外では所有者を（Windows ではモードも）検査しない。呼び出し元が先に拒否する
//! - 制約（未実装。REPAIR-3）: 検査はパス基点で、検査と使用の間の TOCTOU は閉じない。閉じるにはディレクトリ fd を
//!   基点に `openat` 系で操作する必要がある。現状は「正規パスの固定＋祖先の権限検査」による緩和にとどまる

use std::fs;
use std::path::{Path, PathBuf};

use crate::traits::{ErrorCode, TraitError};

/// 検査の対象の呼び名（エラーの文言に入る。ホストのパスは載せない）。
#[derive(Debug, Clone, Copy)]
pub(crate) struct TrustedDirs {
    /// ルート自身（例: `state root`）。
    pub(crate) root: &'static str,
    /// ルートの下のディレクトリ（例: `state directory`）。
    pub(crate) dir: &'static str,
    /// ルートの下のファイル（例: `state entry`）。ACL を読めないときの文言では、祖先・ルートもこの名で呼ぶ。
    pub(crate) entry: &'static str,
}

fn denied(message: String) -> TraitError {
    TraitError::new(ErrorCode::PermissionDenied, message)
}

fn internal(message: String) -> TraitError {
    TraitError::new(ErrorCode::Internal, message)
}

/// 所有者が `allowed` のどれかであることを確かめる。`who` は文言に入れる許可先の呼び名。
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn verify_owner(uid: u32, allowed: &[u32], noun: &str, who: &str) -> Result<(), TraitError> {
    if allowed.contains(&uid) {
        return Ok(());
    }
    Err(denied(format!("{noun} must be owned by {who}")))
}

/// 0700（unix）でディレクトリを作る builder。`let mut` が OS ごとに不要になる警告を避けるため
/// 関数に切り出している。
pub(crate) fn private_dir_builder() -> fs::DirBuilder {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
}

impl TrustedDirs {
    /// ルートを検査し、親の symlink を解決した正規パスを返す。以降の操作はこのパスで行う。
    ///
    /// - 順: ルート自身 → 親の正規化 → 祖先（正規化した後のパスに対して）
    /// - `path` の末尾の `/`・`/.` は落とす（残すと最終要素の symlink を辿り、検査をすり抜ける）
    pub(crate) fn resolve_root(&self, path: &Path) -> Result<PathBuf, TraitError> {
        let path: PathBuf = path.components().collect();
        self.verify_root(&path)?;
        let root = self.canonical_root(&path)?;
        self.verify_ancestors(&root)?;
        Ok(root)
    }

    /// 最終要素を除く親パスを正規化して結合し直す（最終要素は symlink でないこと検査済み）。
    fn canonical_root(&self, path: &Path) -> Result<PathBuf, TraitError> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                format!("{} must have a parent directory", self.root),
            ));
        };
        let parent = fs::canonicalize(parent)
            .map_err(|_| internal(format!("failed to resolve the {} parent", self.root)))?;
        Ok(parent.join(name))
    }

    /// 祖先ディレクトリが第三者にすり替えられないか検査する。
    ///
    /// 各祖先は、group / other 書き込み不可（sticky ビット付きは許可。`/tmp` 等）であり、root か現在のユーザーの
    /// 所有でなければ（macOS は拡張 ACL があっても）`PermissionDenied`。`root` 自身は見ない。正規パスを渡すこと。
    pub(crate) fn verify_ancestors(&self, root: &Path) -> Result<(), TraitError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            for ancestor in root.ancestors().skip(1) {
                let meta = fs::metadata(ancestor).map_err(|_| {
                    internal(format!(
                        "failed to inspect an ancestor of the {}",
                        self.root
                    ))
                })?;
                let mode = meta.mode();
                if mode & 0o022 != 0 && mode & 0o1000 == 0 {
                    return Err(denied(format!(
                        "ancestor of the {} must not be writable by group or others",
                        self.root
                    )));
                }
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                verify_owner(
                    meta.uid(),
                    &[0, crate::sys::effective_uid()],
                    &format!("ancestor of the {}", self.root),
                    "root or the current user",
                )?;
                self.reject_extended_acl(ancestor, &format!("ancestor of the {}", self.root))?;
            }
        }
        #[cfg(not(unix))]
        let _ = root;
        Ok(())
    }

    /// ルートが信頼できるか検査する（symlink・種別・所有者・権限ビット）。
    ///
    /// 既存のルートも新規作成時と同じ 0700 に限る（group / other の権限ビットが 1 つでもあれば拒否）。
    /// 読み取り・実行ビットだけでも、他ユーザーが配下の名前を列挙できてしまうため（OCI-5 の配置）。
    fn verify_root(&self, path: &Path) -> Result<(), TraitError> {
        let meta = fs::symlink_metadata(path)
            .map_err(|_| internal(format!("failed to inspect the {}", self.root)))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(denied(format!(
                "{} must be a directory and not a symlink",
                self.root
            )));
        }
        self.verify_private(&meta, path, self.root)
    }

    /// ルートの下のディレクトリが第三者に改変されないか検査する（残存ディレクトリの再利用・読み取りの前に呼ぶ）。
    ///
    /// - 前提: `meta` は `path` の `symlink_metadata` で、ディレクトリであることを確かめてある
    /// - エラー: 0700 でない・所有者が現在のユーザーでない・拡張 ACL がある（macOS）なら `PermissionDenied`
    pub(crate) fn verify_dir(&self, meta: &fs::Metadata, path: &Path) -> Result<(), TraitError> {
        self.verify_private(meta, path, self.dir)
    }

    /// 権限ビット → 所有者 → 拡張 ACL の順に、現在のユーザーだけが触れることを確かめる。
    fn verify_private(
        &self,
        meta: &fs::Metadata,
        path: &Path,
        noun: &'static str,
    ) -> Result<(), TraitError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.mode() & 0o077 != 0 {
                return Err(denied(format!(
                    "{noun} must not be accessible by group or others"
                )));
            }
            // 所有者検査は euid を取れる Linux・macOS のみ。
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            verify_owner(
                meta.uid(),
                &[crate::sys::effective_uid()],
                noun,
                "the current user",
            )?;
        }
        #[cfg(not(unix))]
        let _ = meta;
        self.reject_extended_acl(path, noun)
    }

    /// ルートの下のファイルが symlink なら拒否する。
    ///
    /// symlink と分かったときだけ拒む（無い・調べられない・ほかの種別は受ける）。これだけでは守りにならないので、
    /// 呼び出し元は `O_NOFOLLOW` で開くか、リンク自体を置き換える `rename` と組み合わせる。
    pub(crate) fn reject_symlink(&self, path: &Path) -> Result<(), TraitError> {
        match fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_symlink() => {
                Err(denied(format!("{} must not be a symlink", self.entry)))
            }
            _ => Ok(()),
        }
    }

    /// macOS の拡張 ACL（mode bits を迂回して他者に書き込みを許せる）が `path` に付いていたら拒否する。
    ///
    /// - 中身は解釈しない（付いているだけで拒否。fail-closed）。symlink は辿らない
    /// - 制約: 既定で deny の ACL が付いた場所（ホームディレクトリ等）の下にはルートを置けない
    /// - ファイル単位の ACL は見ない。ACL の無い 0700 のディレクトリの下に本 crate が作るため継承は無く、
    ///   後から付けられるのは所有者（自分）と root に限られる
    #[cfg(target_os = "macos")]
    fn reject_extended_acl(&self, path: &Path, noun: &str) -> Result<(), TraitError> {
        match crate::sys::has_extended_acl(path) {
            Ok(false) => Ok(()),
            Ok(true) => Err(denied(format!("{noun} must not have an extended ACL"))),
            Err(_) => Err(internal(format!(
                "failed to inspect the ACL of a {}",
                self.entry
            ))),
        }
    }

    /// macOS 以外では拡張 ACL の検査は不要（Linux は mode bits と所有者で判定する）。
    #[cfg(not(target_os = "macos"))]
    fn reject_extended_acl(&self, _path: &Path, _noun: &str) -> Result<(), TraitError> {
        Ok(())
    }
}

/// 状態ルートを通しては確かめにくい分岐の試験（SEC-4・REPAIR-12・#4950）。ほかは `state_store` の試験が見る。
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    const DIRS: TrustedDirs = TrustedDirs {
        root: "state root",
        dir: "state directory",
        entry: "state entry",
    };

    #[test]
    fn sec4_4950_owner_mismatch_is_denied_with_fixed_messages() {
        let (noun, who) = ("ancestor of the state root", "root or the current user");
        assert!(verify_owner(0, &[0, 1000], noun, who).is_ok());
        assert!(verify_owner(1000, &[0, 1000], noun, who).is_ok());
        let e = verify_owner(1001, &[0, 1000], noun, who).unwrap_err();
        assert_eq!(e.code().as_str(), "PERMISSION_DENIED");
        assert_eq!(
            e.message(),
            "ancestor of the state root must be owned by root or the current user"
        );
        let e = verify_owner(0, &[1000], DIRS.root, "the current user").unwrap_err();
        assert_eq!(e.message(), "state root must be owned by the current user");
    }

    /// `lstat("link/")` はリンク先を返すので、末尾の `/` を落とさないと symlink を見逃す。
    #[test]
    fn sec4_4950_trailing_slash_does_not_hide_a_symlink() {
        let guard = crate::scratch_root::ScratchDir::new(
            "fandhe-trusted-dir-slash",
            std::time::Duration::from_secs(10),
        );
        let base = fs::canonicalize(guard.path()).expect("temp dir");
        let real = base.join("real");
        fs::create_dir(&real).expect("mkdir");
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).expect("chmod");
        symlink(&real, base.join("link")).expect("symlink");
        assert_eq!(DIRS.resolve_root(&real.join("")).expect("real"), real);
        for tail in ["", "."] {
            let e = DIRS
                .resolve_root(&base.join("link").join(tail))
                .unwrap_err();
            assert_eq!(e.code().as_str(), "PERMISSION_DENIED");
            assert_eq!(
                e.message(),
                "state root must be a directory and not a symlink"
            );
        }
    }
}

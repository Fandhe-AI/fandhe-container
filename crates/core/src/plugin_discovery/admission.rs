//! 登録前の採否: `PATH` 由来の候補の除外とスコープ対応の照合（PLUG-11・CORE-1・I4）。
//!
//! # 役割と呼び出し元
//!
//! 発見（[`super::discover_with_options`]）の結果から plugin を選び、許可済みハッシュ一覧で検証する前段を
//! 担う。呼び出し元は CLI の `plugin_backend`（一覧の読み込みの配線は I5）と、「発見 → 検証 → 起動」の
//! 共通入口（W4）。除外とスコープ対応の照合はここだけが担い、W4 は呼ぶだけ
//! （`docs/design/plugin-hash-allowlist.md` 6 章の C1）。
//!
//! # 決定（#2231。同文書 4 章 (1)〜(13) をオーナー承認済み）
//!
//! - (7) [`PluginDirKind::Path`] の候補は登録前に除く（[`DiscoveryReport::registry_without_path`]）。
//!   警告は [`DiscoveryReport`] に残り、呼び出し側が [`super::write_path_warnings`] 等で出力する
//! - (2) system の候補は system の一覧、user の候補は user の一覧だけで照合する（和集合にしない。
//!   [`ScopedAllowlists::verify_audited`]）。`PATH` 由来の候補が渡されても空の一覧で拒否する
//! - (5)(6) 一覧が無いスコープは空（全件拒否・reason `allowlist_missing`）。読めない・信頼できない・
//!   不正な一覧は [`AllowlistLoadError`] で止める（黙って空にしない）
//! - (8) 呼び出しごとに読み、キャッシュしない（CORE-1。[`ScopedAllowlists::load_default`] を毎回呼ぶ）

use crate::audit_log::{AuditSink, AuditedRejection};
use crate::observability::OpRecorder;
use crate::plugin_trust::{
    AllowlistLoadError, HashVerifiedPluginFile, LoadedAllowlist, PluginTrustError,
    PluginVerificationMethod, TrustedOwners, load_allowlist_owned_by,
    verify_candidate_audited_owned_by,
};
use crate::traits::TraitError;

use super::{
    DiscoveryReport, PluginAllowlistPath, PluginCandidate, PluginDirKind, PluginRegistry,
    PluginSearchDir, allowlist_paths_for, default_allowlist_paths,
};

impl DiscoveryReport {
    /// `PATH` 由来の候補を除いた候補だけでレジストリを作る（#2231 の決定 (7)）。
    ///
    /// `&self` を取るので警告は報告に残る。`PATH` の候補は管理ディレクトリの同名を shadow しない
    /// （除いた後に登録するため [`PluginRegistry::shadowed`] にも出ない）。登録の失敗（件数上限など）は
    /// [`PluginRegistry::from_candidates`] の `Err` をそのまま返す。
    pub fn registry_without_path(&self) -> Result<PluginRegistry, TraitError> {
        PluginRegistry::from_candidates(
            self.candidates
                .iter()
                .filter(|c| c.origin != PluginDirKind::Path)
                .cloned(),
        )
    }
}

/// スコープごとに読んだ許可済みハッシュ一覧（system と user。`PATH` のスコープは無い。(2)）。
///
/// 一覧の置き場所を解決できなかったスコープ（user の `XDG_DATA_HOME`・`HOME` が無い等）は
/// [`LoadedAllowlist::Missing`]（全件拒否）として持つ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedAllowlists {
    /// 許す所有者。一覧の読み込みと候補の検証で同じ範囲を使う。
    owners: TrustedOwners,
    system: LoadedAllowlist,
    user: LoadedAllowlist,
}

impl ScopedAllowlists {
    /// 既定の置き場所（[`default_allowlist_paths`]。上書きの経路は無い。(3)）の一覧を、その都度検証して読む。
    ///
    /// どれか 1 つでも [`AllowlistLoadError`] なら残りを使わず `Err` で止める（登録を止める。(6)）。
    /// `recorder` へは [`crate::plugin_trust::load_allowlist`] が一覧 1 つごとに
    /// [`crate::plugin_trust::ALLOWLIST_LOAD_OP_NAMES`] の名前で記録する（REPAIR-4）。
    pub fn load_default(recorder: &OpRecorder) -> Result<Self, AllowlistLoadError> {
        Self::load_from(
            &default_allowlist_paths(),
            TrustedOwners::RootOrEffectiveUser,
            recorder,
        )
    }

    /// 指定した探索先（system / user）の直下の一覧を読む。検証・分類・記録は [`Self::load_default`] と同じ。
    ///
    /// 一時ディレクトリを渡す試験のためのもの（#2231 の決定 (3)）。本番で既定以外のパス・外部入力のパスを渡さない。
    pub fn load_in(
        dirs: Vec<PluginSearchDir>,
        recorder: &OpRecorder,
    ) -> Result<Self, AllowlistLoadError> {
        Self::load_in_owned_by(dirs, TrustedOwners::RootOrEffectiveUser, recorder)
    }

    /// 許す所有者を指定する [`Self::load_in`]。[`Self::verify_audited`] も同じ範囲で候補を検証する。
    ///
    /// 本番で使うのは、特権を引き継ぐ plugin を既定の system の探索先から選ぶ supervisor の `net_plugin_launch`
    /// （[`TrustedOwners::RootOnly`]）だけ。パスの制約は [`Self::load_in`] と同じ。
    pub fn load_in_owned_by(
        dirs: Vec<PluginSearchDir>,
        owners: TrustedOwners,
        recorder: &OpRecorder,
    ) -> Result<Self, AllowlistLoadError> {
        Self::load_from(&allowlist_paths_for(dirs), owners, recorder)
    }

    /// [`Self::load_default`] の本体。`paths` はスコープごとに高々 1 つ（試験は一時ディレクトリを渡す）。
    fn load_from(
        paths: &[PluginAllowlistPath],
        owners: TrustedOwners,
        recorder: &OpRecorder,
    ) -> Result<Self, AllowlistLoadError> {
        let mut loaded = Self {
            owners,
            system: LoadedAllowlist::Missing,
            user: LoadedAllowlist::Missing,
        };
        for at in paths {
            let list = load_allowlist_owned_by(at, owners, recorder)?;
            match at.kind() {
                PluginDirKind::System => loaded.system = list,
                PluginDirKind::User => loaded.user = list,
                // 一覧の置き場所は管理ディレクトリだけから作られ、`PATH` のスコープは無い。
                PluginDirKind::Path => {}
            }
        }
        Ok(loaded)
    }

    /// スコープの一覧を返す。`PATH` は一覧を持たないので `None`。
    pub fn for_scope(&self, kind: PluginDirKind) -> Option<&LoadedAllowlist> {
        match kind {
            PluginDirKind::System => Some(&self.system),
            PluginDirKind::User => Some(&self.user),
            PluginDirKind::Path => None,
        }
    }

    /// `candidate` を自分のスコープ（`origin`）の一覧だけで検証し、拒否を `sink` へ 1 件記録する（(2)）。
    ///
    /// 所有者・モード・祖先・symlink の検証と sha256 の照合は [`crate::plugin_trust::verify_candidate_audited`] のまま。
    /// 他のスコープの一覧は見ないので、user の一覧に載ったハッシュで system の候補は通らない（逆も同じ）。
    /// `PATH` 由来・一覧が無いスコープの候補は空の一覧で照合するので、所有者・モードの検証を通っても
    /// `HashMismatch` で拒否する（所有者・モードの拒否はその種別のまま）。一覧が無いこと（`allowlist_missing`）は
    /// 戻り値・監査に出ないため、区別して出す呼び出し元は [`Self::for_scope`] の `reason` を引く（(5)(10)）。
    pub fn verify_audited(
        &self,
        candidate: &PluginCandidate,
        sink: &dyn AuditSink,
    ) -> Result<HashVerifiedPluginFile, AuditedRejection<PluginTrustError>> {
        let hashes = self
            .for_scope(candidate.origin)
            .cloned()
            .map(LoadedAllowlist::into_hashes)
            .unwrap_or_default();
        verify_candidate_audited_owned_by(
            candidate,
            self.owners,
            &PluginVerificationMethod::Sha256Allowlist(hashes),
            sink,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::plugin_discovery::{PathSearchWarning, PluginFileKind};

    fn candidate(name: &str, origin: PluginDirKind) -> PluginCandidate {
        PluginCandidate {
            name: name.to_owned(),
            path: PathBuf::from(format!("/d/{origin:?}/fandhe-container-plugin-{name}")),
            origin,
            file_kind: PluginFileKind::File,
        }
    }

    /// PLUG-11 (7): `PATH` 由来は登録前に除かれ、同名でも shadow に出ない。警告は報告に残る。
    #[test]
    fn plug11_4671_path_candidates_are_dropped_before_registration() {
        let report = DiscoveryReport {
            candidates: vec![
                candidate("a", PluginDirKind::System),
                candidate("b", PluginDirKind::User),
                candidate("a", PluginDirKind::Path),
                candidate("c", PluginDirKind::Path),
            ],
            path_warnings: vec![
                PathSearchWarning::for_test("a", PathBuf::from("/p/fandhe-container-plugin-a")),
                PathSearchWarning::for_test("c", PathBuf::from("/p/fandhe-container-plugin-c")),
            ],
        };
        let reg = report.registry_without_path().expect("registry");
        let got: Vec<_> = reg.iter().map(|c| (c.name(), c.origin())).collect();
        assert_eq!(
            got,
            [("a", PluginDirKind::System), ("b", PluginDirKind::User)]
        );
        assert_eq!(reg.shadowed().len(), 0);
        let warned: Vec<_> = report.path_warnings().iter().map(|w| w.name()).collect();
        assert_eq!(warned, ["a", "c"]);
    }

    /// 実ファイルの試験（所有者・モード・祖先の検証を通る一時ディレクトリが要る）。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    mod fs_tests {
        use std::fs;
        use std::os::unix::fs::PermissionsExt as _;
        use std::path::{Path, PathBuf};

        use sha2::{Digest as _, Sha256};

        use super::super::*;
        use crate::audit_log::mount::tests::VecSink;
        use crate::plugin_discovery::{
            ALLOWLIST_FILE_NAME, PluginSearchDir, allowlist_paths_for, discover_candidates,
        };
        use crate::plugin_trust::{
            ALLOWLIST_LOAD_OP_NAMES, AllowlistLoadErrorKind, PluginTrustErrorKind, Sha256Digest,
            verify_plugin_dir,
        };

        const NAME: &str = "fandhe-container-plugin-demo";

        /// system・user の探索先を持つ一時ディレクトリ（終了時に削除）。
        struct Tmp(PathBuf);

        impl Tmp {
            /// 信頼できる起点の下に作る（Linux は `$HOME`、macOS は正規化した `temp_dir()`）。
            fn new(tag: &str) -> Self {
                #[cfg(target_os = "linux")]
                let base = PathBuf::from(std::env::var_os("HOME").expect("HOME"));
                #[cfg(target_os = "macos")]
                let base = fs::canonicalize(std::env::temp_dir()).expect("canonicalize temp_dir");
                if let Err(e) = verify_plugin_dir(&base) {
                    panic!("base {} is not trusted: {:?}", base.display(), e.kind());
                }
                let root = base.join(format!("fandhe-admission-{}-{tag}", std::process::id()));
                let _ = fs::remove_dir_all(&root);
                let t = Self(root);
                for d in [
                    t.0.clone(),
                    t.dir(PluginDirKind::System),
                    t.dir(PluginDirKind::User),
                ] {
                    fs::create_dir(&d).expect("mkdir");
                    chmod(&d, 0o755);
                }
                t
            }

            fn dir(&self, kind: PluginDirKind) -> PathBuf {
                self.0.join(format!("{kind:?}"))
            }

            fn dirs(&self) -> Vec<PluginSearchDir> {
                [PluginDirKind::System, PluginDirKind::User]
                    .map(|k| PluginSearchDir::new(k, self.dir(k)))
                    .to_vec()
            }

            fn paths(&self) -> Vec<PluginAllowlistPath> {
                allowlist_paths_for(self.dirs())
            }

            fn write(&self, p: &Path, body: &[u8], mode: u32) {
                fs::write(p, body).expect("write");
                chmod(p, mode);
            }

            /// `kind` の一覧に `bodies` の sha256 を 1 行ずつ書く（0o644）。
            fn write_list(&self, kind: PluginDirKind, bodies: &[&[u8]]) {
                let lines: String = bodies.iter().map(|b| format!("{}\n", hex(b))).collect();
                self.write(
                    &self.dir(kind).join(ALLOWLIST_FILE_NAME),
                    lines.as_bytes(),
                    0o644,
                );
            }
        }

        impl Drop for Tmp {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        fn chmod(p: &Path, mode: u32) {
            fs::set_permissions(p, fs::Permissions::from_mode(mode)).expect("chmod");
        }

        fn digest(body: &[u8]) -> Sha256Digest {
            Sha256Digest::from_bytes(Sha256::digest(body).into())
        }

        fn hex(body: &[u8]) -> String {
            digest(body)
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        }

        fn check(
            lists: &ScopedAllowlists,
            c: &PluginCandidate,
            sink: &VecSink,
        ) -> Result<Sha256Digest, PluginTrustErrorKind> {
            lists
                .verify_audited(c, sink)
                .map(|v| *v.digest())
                .map_err(|r| r.error.kind())
        }

        /// PLUG-11 (2): 候補は自分のスコープの一覧だけで照合する。他スコープの一覧に載ったハッシュでは
        /// 通らず（user の一覧で system の候補を通せない。逆も同じ）、`PATH` 由来は system の一覧に同じ
        /// ハッシュがあっても通らない。拒否は 1 件ずつ監査に残る。
        #[test]
        fn plug11_4671_each_scope_matches_only_its_own_list() {
            let t = Tmp::new("scope");
            let (sys_body, usr_body): (&[u8], &[u8]) = (b"system-plugin", b"user-plugin");
            t.write(&t.dir(PluginDirKind::System).join(NAME), sys_body, 0o755);
            t.write(&t.dir(PluginDirKind::User).join(NAME), usr_body, 0o755);
            let found = discover_candidates(&t.dirs()).expect("discover");
            let [sys_c, usr_c] = found.as_slice() else {
                panic!("expected 2 candidates: {found:?}");
            };
            assert_eq!(
                (sys_c.origin(), usr_c.origin()),
                (PluginDirKind::System, PluginDirKind::User)
            );
            let path_c = PluginCandidate {
                origin: PluginDirKind::Path,
                ..sys_c.clone()
            };
            let recorder = OpRecorder::new();
            let sink = VecSink::new(false);

            t.write_list(PluginDirKind::System, &[usr_body]);
            t.write_list(PluginDirKind::User, &[sys_body]);
            let crossed = ScopedAllowlists::load_from(
                &t.paths(),
                TrustedOwners::RootOrEffectiveUser,
                &recorder,
            )
            .expect("load");
            assert_eq!(
                check(&crossed, sys_c, &sink),
                Err(PluginTrustErrorKind::HashMismatch)
            );
            assert_eq!(
                check(&crossed, usr_c, &sink),
                Err(PluginTrustErrorKind::HashMismatch)
            );

            t.write_list(PluginDirKind::System, &[sys_body]);
            t.write_list(PluginDirKind::User, &[usr_body]);
            let own = ScopedAllowlists::load_from(
                &t.paths(),
                TrustedOwners::RootOrEffectiveUser,
                &recorder,
            )
            .expect("load");
            assert_eq!(check(&own, sys_c, &sink), Ok(digest(sys_body)));
            assert_eq!(check(&own, usr_c, &sink), Ok(digest(usr_body)));
            assert_eq!(
                check(&own, &path_c, &sink),
                Err(PluginTrustErrorKind::HashMismatch)
            );
            assert_eq!(sink.records.lock().expect("records").len(), 3);
        }

        /// PLUG-11 (5)(6): 無いスコープ（置き場所を解決できないスコープを含む）は空で全件拒否、
        /// 信頼できない一覧は他のスコープが読めても `Err` で止まる。記録する操作名は公開一覧のものだけ（REPAIR-4）。
        #[test]
        fn plug11_4671_missing_rejects_all_and_untrusted_stops() {
            let t = Tmp::new("missing");
            let usr_body: &[u8] = b"user-plugin";
            t.write(&t.dir(PluginDirKind::User).join(NAME), usr_body, 0o755);
            let found = discover_candidates(&t.dirs()).expect("discover");
            let [usr_c] = found.as_slice() else {
                panic!("expected 1 candidate: {found:?}");
            };
            let recorder = OpRecorder::new();
            let sink = VecSink::new(false);

            let lists = ScopedAllowlists::load_from(
                &t.paths(),
                TrustedOwners::RootOrEffectiveUser,
                &recorder,
            )
            .expect("load");
            for k in [PluginDirKind::System, PluginDirKind::User] {
                assert_eq!(
                    lists.for_scope(k).and_then(LoadedAllowlist::reason),
                    Some("allowlist_missing")
                );
            }
            assert_eq!(lists.for_scope(PluginDirKind::Path), None);
            assert_eq!(
                check(&lists, usr_c, &sink),
                Err(PluginTrustErrorKind::HashMismatch)
            );

            // user の置き場所を解決できない（system だけ渡す）ときも、user の候補は全件拒否。
            t.write_list(PluginDirKind::System, &[usr_body]);
            let no_user = ScopedAllowlists::load_from(
                &t.paths()[..1],
                TrustedOwners::RootOrEffectiveUser,
                &recorder,
            )
            .expect("load");
            assert_eq!(
                no_user.for_scope(PluginDirKind::User),
                Some(&LoadedAllowlist::Missing)
            );
            assert_eq!(
                check(&no_user, usr_c, &sink),
                Err(PluginTrustErrorKind::HashMismatch)
            );

            t.write_list(PluginDirKind::User, &[usr_body]);
            chmod(&t.dir(PluginDirKind::User).join(ALLOWLIST_FILE_NAME), 0o664);
            let err = ScopedAllowlists::load_from(
                &t.paths(),
                TrustedOwners::RootOrEffectiveUser,
                &recorder,
            )
            .expect_err("untrusted");
            assert_eq!(
                err.kind(),
                AllowlistLoadErrorKind::Untrusted(PluginTrustErrorKind::GroupOrOtherWritable)
            );
            assert_eq!(err.reason(), "allowlist_group_or_other_writable");

            let mut names: Vec<String> = recorder
                .snapshot()
                .iter()
                .map(|s| s.name().as_str().to_owned())
                .collect();
            names.sort();
            assert_eq!(names, ALLOWLIST_LOAD_OP_NAMES);
        }
    }
}

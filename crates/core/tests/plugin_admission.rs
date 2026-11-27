//! 登録前の `PATH` 除外とスコープごとの一覧での照合の結合試験（PLUG-11・#4671・REPAIR-12）。
//!
//! 公開 API（`default_search_dirs`・`discover_with_options`・`DiscoveryReport::registry_without_path`・
//! `ScopedAllowlists::load_default` / `verify_audited`）だけを使う。`PATH` 上の候補のハッシュを利用者の
//! 一覧に載せても登録・照合で通らないこと、管理ディレクトリの候補は自分のスコープの一覧で通ることを
//! 具体値で照合する。`default_*` は `XDG_DATA_HOME` を読むため、親の試験がこの試験バイナリ自身を環境を
//! 差し替えた子として起動し（`set_var` を使わない）、子の出力行を照合する。システムスコープの候補は環境依存の
//! ため置かない（system と user の取り違えはインラインの単体試験で見る。他 UID・root の実ファイルは I7）。
//! ただし `load_default` は system の一覧も読むので、ホストの system の探索先かその祖先が信頼できない
//! （例: group 書き込み可の `/usr/local`）と登録が止まる。その場合は子が `load-error` の行に reason と
//! パスを出し、照合の差分で前提不成立と分かるようにする（緩めて通さない）。
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use fandhe_container_core::audit_log::{AuditRecord, AuditSink};
use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::plugin_discovery::{
    DiscoveryOptions, PathSearchPolicy, PluginDirKind, ScopedAllowlists, default_search_dirs,
    discover_with_options,
};
use fandhe_container_core::plugin_trust::verify_plugin_dir;
use fandhe_container_core::traits::TraitError;
use sha2::{Digest as _, Sha256};

/// 子の期限つき実行（REPAIR-5）。期限切れは子を kill・回収して `Err` にする共有補助。
#[path = "support/reap.rs"]
mod reap;

/// 子 1 回の期限。小さなファイルを数個読むだけで通常は 1 秒未満。
const CHILD_WITHIN: Duration = Duration::from_secs(30);
/// 子として起動されたことを示す環境変数。
const CHILD_MARKER: &str = "FANDHE_CONTAINER_TEST_PLUGIN_ADMISSION_CHILD";

/// plugin 名（接頭辞 `fandhe-container-plugin-` を除いた部分。`name()` が返す値）。
const DEMO: &str = "demo";
const PATH_ONLY: &str = "pathonly";
/// ファイル名の接頭辞。
const PREFIX: &str = "fandhe-container-plugin-";

/// 件数だけ数える監査の記録先。
struct CountSink(AtomicUsize);

impl AuditSink for CountSink {
    fn record(&self, _record: &AuditRecord) -> Result<(), TraitError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// 子の本体: 利用者スコープと `PATH` を探索し、登録・照合の結果を `RESULT` 行で出す。
#[test]
fn plug11_4671_admission_child() {
    if std::env::var_os(CHILD_MARKER).is_none() {
        return;
    }
    let dirs: Vec<_> = default_search_dirs()
        .into_iter()
        .filter(|d| d.kind() == PluginDirKind::User)
        .collect();
    let path = std::env::var_os("PATH");
    let options = DiscoveryOptions::new().with_path_search(PathSearchPolicy::Enabled);
    let report = discover_with_options(&dirs, path.as_deref(), &options).expect("discover");
    for c in report.candidates() {
        println!("RESULT candidate {} {:?}", c.name(), c.origin());
    }
    for w in report.path_warnings() {
        println!("RESULT warning {}", w.name());
    }
    let registry = report.registry_without_path().expect("registry");
    let lists = match ScopedAllowlists::load_default(&OpRecorder::new()) {
        Ok(l) => l,
        Err(e) => {
            println!(
                "RESULT load-error reason={} path={}",
                e.reason(),
                e.path().display()
            );
            return;
        }
    };
    let sink = CountSink(AtomicUsize::new(0));
    for c in registry.iter() {
        println!("RESULT registered {} {:?}", c.name(), c.origin());
    }
    // 登録されなかった候補も、照合に回したら自分のスコープ（PATH は一覧なし）で拒否されることを見る。
    for c in report.candidates() {
        match lists.verify_audited(c, &sink) {
            Ok(v) => println!(
                "RESULT verify {} {:?} ok {}",
                c.name(),
                c.origin(),
                v.digest()
            ),
            Err(r) => println!(
                "RESULT verify {} {:?} rejected {:?}",
                c.name(),
                c.origin(),
                r.error.kind()
            ),
        }
    }
    println!("RESULT audit {}", sink.0.load(Ordering::SeqCst));
}

/// 利用者の探索先（`<root>/xdg/fandhe-container/plugins`）と `PATH` 用の `<root>/bin` を持つ一時ディレクトリ。
struct Fixture {
    root: PathBuf,
}

impl Fixture {
    /// 信頼できる起点の下に作る（Linux は `$HOME`、macOS は正規化した `temp_dir()`。#1865）。
    fn new(tag: &str) -> Self {
        #[cfg(target_os = "linux")]
        let base = PathBuf::from(std::env::var_os("HOME").expect("HOME must be set"));
        #[cfg(target_os = "macos")]
        let base = fs::canonicalize(std::env::temp_dir()).expect("canonicalize temp_dir");
        if let Err(e) = verify_plugin_dir(&base) {
            panic!(
                "fixture base {} is not trusted: {:?}",
                base.display(),
                e.kind()
            );
        }
        let root = base.join(format!("fandhe-admission-it-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let f = Self { root };
        for d in [
            f.root.clone(),
            f.root.join("xdg"),
            f.root.join("xdg/fandhe-container"),
            f.user_dir(),
            f.bin(),
        ] {
            fs::create_dir(&d).expect("mkdir");
            chmod(&d, 0o755);
        }
        f
    }

    fn user_dir(&self) -> PathBuf {
        self.root.join("xdg/fandhe-container/plugins")
    }

    fn bin(&self) -> PathBuf {
        self.root.join("bin")
    }

    /// 実行可能なファイルを 0o755 で書き、内容の sha256（小文字 hex）を返す。
    fn plugin(&self, dir: &Path, name: &str, body: &[u8]) -> String {
        let p = dir.join(format!("{PREFIX}{name}"));
        fs::write(&p, body).expect("write plugin");
        chmod(&p, 0o755);
        Sha256::digest(body)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn write_list(&self, hashes: &[&str]) {
        let p = self.user_dir().join("allowed-sha256sums");
        fs::write(&p, hashes.join("\n") + "\n").expect("write list");
        chmod(&p, 0o644);
    }

    /// 環境を `XDG_DATA_HOME` と `PATH` だけにした子を起動し、`RESULT ` の行を返す。
    fn run(&self) -> Vec<String> {
        let exe = std::env::current_exe().expect("current_exe");
        let mut cmd = std::process::Command::new(exe);
        cmd.args([
            "--exact",
            "plug11_4671_admission_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env_clear()
        .env(CHILD_MARKER, "1")
        .env("XDG_DATA_HOME", self.root.join("xdg"))
        .env("PATH", self.bin());
        let out =
            reap::output_within(&mut cmd, CHILD_WITHIN).unwrap_or_else(|e| panic!("child: {e}"));
        assert!(
            out.status.success(),
            "child failed: {:?} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .expect("utf8 stdout")
            .lines()
            // libtest の `test <名前> ... ` の後に同じ行で続くことがあるため行頭に限らない
            .filter_map(|l| l.split_once("RESULT ").map(|(_, r)| r.to_owned()))
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn chmod(p: &Path, mode: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).expect("chmod");
}

/// PLUG-11・#4671: `PATH` の候補は警告を残して登録前に除かれ、ハッシュを利用者の一覧に載せても通らない。
/// 利用者の探索先の候補は利用者の一覧で通る。
#[test]
fn plug11_4671_path_candidates_are_excluded_and_user_scope_admits() {
    let f = Fixture::new("admit");
    let user = f.plugin(&f.user_dir(), DEMO, b"#!/bin/sh\necho user\n");
    let path_demo = f.plugin(&f.bin(), DEMO, b"#!/bin/sh\necho path\n");
    let path_only = f.plugin(&f.bin(), PATH_ONLY, b"#!/bin/sh\necho only\n");
    f.write_list(&[&user, &path_demo, &path_only]);
    assert_eq!(
        f.run(),
        vec![
            format!("candidate {DEMO} User"),
            format!("candidate {DEMO} Path"),
            format!("candidate {PATH_ONLY} Path"),
            format!("warning {DEMO}"),
            format!("warning {PATH_ONLY}"),
            format!("registered {DEMO} User"),
            format!("verify {DEMO} User ok {user}"),
            format!("verify {DEMO} Path rejected HashMismatch"),
            format!("verify {PATH_ONLY} Path rejected HashMismatch"),
            "audit 2".to_owned(),
        ]
    );
}

/// PLUG-11・#4671: 利用者の一覧が無ければ（`Missing`）、利用者の候補も空の一覧で拒否する。
#[test]
fn plug11_4671_missing_user_list_rejects_user_candidate() {
    let f = Fixture::new("missing");
    f.plugin(&f.user_dir(), DEMO, b"#!/bin/sh\necho user\n");
    assert_eq!(
        f.run(),
        vec![
            format!("candidate {DEMO} User"),
            format!("registered {DEMO} User"),
            format!("verify {DEMO} User rejected HashMismatch"),
            "audit 1".to_owned(),
        ]
    );
}

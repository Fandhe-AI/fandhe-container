//! 発見 → 検証 → 起動 → proxy の入口 `open_backend_runtime` の結合試験（PLUG-11・SEC-4・REPAIR-4・
//! REPAIR-12・#4684）。
//!
//! 公開 API だけを使う。`PATH` 上の候補はハッシュを一覧に載せても起動対象にならないこと、管理ディレクトリの
//! 未許可の候補は監査 1 件で拒否されること、許可済みの候補は proxy まで開けて記録器に成功 1 件が残ることを
//! 具体値で照合する。失敗の文言に一時ディレクトリのパスと plugin 名が出ないことも見る。入口は
//! `XDG_DATA_HOME`・`PATH`・`XDG_RUNTIME_DIR` を読むため、親の試験がこの試験バイナリ自身を環境を差し替えた
//! 子として起動し（`set_var` を使わない）、子の `RESULT` 行を照合する。都度起動のため起動の時点では spawn
//! しない（実 plugin との往復は plugin_backend_probe_real.rs で見る）。
//!
//! 前提: `load_default` は system の一覧も読むので、ホストの system の探索先かその祖先が信頼できないと
//! `allowlist_unavailable` になり、照合の差分で前提不成立と分かる（緩めて通さない。plugin_admission.rs と同じ）。
#![cfg(all(feature = "plugin", any(target_os = "linux", target_os = "macos")))]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use fandhe_container_core::audit_log::{AuditRecord, AuditSink};
use fandhe_container_core::observability::{OpName, OpRecorder};
use fandhe_container_core::plugin_backend::{
    BACKEND_OPEN_OP_NAMES, BACKEND_PROBE_OP_NAME, BackendKind, BackendLaunchArgs,
    BackendOpenOptions, PeerAuditTarget, open_backend_runtime, probe_backend_runtime,
};
use fandhe_container_core::plugin_discovery::{DiscoveryOptions, PathSearchPolicy};
use fandhe_container_core::plugin_trust::verify_plugin_dir;
use fandhe_container_core::traits::TraitError;
use sha2::{Digest as _, Sha256};

/// 子の期限つき実行（REPAIR-5）。期限切れは子を kill・回収して `Err` にする共有補助。
#[path = "support/reap.rs"]
mod reap;

/// 子 1 回の期限。小さなファイルを数個読むだけで通常は 1 秒未満。
const CHILD_WITHIN: Duration = Duration::from_secs(30);
/// 子として起動されたことを示す環境変数。
const CHILD_MARKER: &str = "FANDHE_CONTAINER_TEST_PLUGIN_BACKEND_OPEN_CHILD";
/// 子が入口の後に probe（最初の往復）も行うことを示す環境変数。
const PROBE_ENV: &str = "FANDHE_CONTAINER_TEST_PLUGIN_BACKEND_OPEN_PROBE";
/// 子が文言に含まれないことを確かめる文字列（fixture の root）。
const ROOT_ENV: &str = "FANDHE_CONTAINER_TEST_PLUGIN_BACKEND_OPEN_ROOT";
/// 開くバックエンドのファイル名。
const FILE: &str = "fandhe-container-plugin-macos";

/// 件数だけ数える監査の記録先。
struct CountSink(AtomicUsize);

impl AuditSink for CountSink {
    fn record(&self, _record: &AuditRecord) -> Result<(), TraitError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// 子の本体: 入口を 1 回呼び（[`PROBE_ENV`] があれば続けて probe も）、結果・監査件数・`PATH` 警告の有無・
/// 記録器の件数を `RESULT` 行で出す。
#[test]
fn plug11_4684_open_child() {
    if std::env::var_os(CHILD_MARKER).is_none() {
        return;
    }
    let root = std::env::var(ROOT_ENV).expect("root");
    let sink = CountSink(AtomicUsize::new(0));
    let recorder = Arc::new(OpRecorder::new());
    let mut warnings = Vec::new();
    let result = open_backend_runtime(
        BackendKind::Macos,
        BackendOpenOptions {
            discovery: DiscoveryOptions::new().with_path_search(PathSearchPolicy::Enabled),
            warnings: &mut warnings,
            sink: &sink,
            peer_audit: PeerAuditTarget::Unavailable,
            recorder: Arc::clone(&recorder),
            launch_args: BackendLaunchArgs::default(),
        },
    );
    let result = match result {
        Ok(runtime) if std::env::var_os(PROBE_ENV).is_some() => {
            let probed = probe_backend_runtime(&runtime, &recorder);
            let stats = recorder
                .snapshot_op(&OpName::new(BACKEND_PROBE_OP_NAME).expect("name"))
                .expect("recorded");
            println!(
                "RESULT probe success={} failure={}",
                stats.success(),
                stats.failure()
            );
            probed.map(|()| runtime)
        }
        other => other,
    };
    match &result {
        Ok(_) => println!("RESULT ok"),
        Err(e) => {
            let m = e.to_string();
            println!("RESULT err {:?} {:?}", e.kind(), e.code());
            println!(
                "RESULT message-leaks {}",
                m.contains(&root) || m.contains("macos") || m.contains('/')
            );
        }
    }
    println!("RESULT audit {}", sink.0.load(Ordering::SeqCst));
    println!("RESULT path-warning {}", !warnings.is_empty());
    let stats = recorder
        .snapshot_op(&OpName::new("plugin_backend_open").expect("name"))
        .expect("recorded");
    println!(
        "RESULT open success={} failure={}",
        stats.success(),
        stats.failure()
    );
    // 失敗の内訳（所要時間 0 の失敗 1 件）は 1 種別だけに残る。
    for n in BACKEND_OPEN_OP_NAMES.iter().skip(1) {
        if let Some(s) = recorder.snapshot_op(&OpName::new(*n).expect("name"))
            && s.failure() > 0
        {
            println!("RESULT breakdown {n} {}", s.failure());
        }
    }
}

/// 利用者の探索先（`<root>/xdg/fandhe-container/plugins`）・`PATH` 用の `<root>/bin`・runtime directory の
/// 基底 `run` を持つ一時ディレクトリ。
struct Fixture {
    root: PathBuf,
    /// runtime directory の基底（0700）。Linux は `<root>/run`。macOS は `temp_dir()` の下だと都度起動の
    /// socket パスが `sun_path`（104 バイト）を超え往復が `LaunchFailed` になるため、短い `/private/tmp` の下に置く。
    run: PathBuf,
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
        let root = base.join(format!("fandhe-open-it-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        #[cfg(target_os = "linux")]
        let run = root.join("run");
        #[cfg(target_os = "macos")]
        let run =
            PathBuf::from("/private/tmp").join(format!("fandhe-oit-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&run);
        let f = Self { root, run };
        for d in [
            f.root.clone(),
            f.root.join("xdg"),
            f.root.join("xdg/fandhe-container"),
            f.user_dir(),
            f.bin(),
            f.run.clone(),
        ] {
            fs::create_dir(&d).expect("mkdir");
            chmod(&d, 0o755);
        }
        chmod(&f.run, 0o700);
        f
    }

    fn user_dir(&self) -> PathBuf {
        self.root.join("xdg/fandhe-container/plugins")
    }

    fn bin(&self) -> PathBuf {
        self.root.join("bin")
    }

    /// 実行可能なファイルを 0o755 で書き、内容の sha256（小文字 hex）を返す。`#!` で始めない
    /// （起動対象の変換がスクリプトを拒否するため）。
    fn plugin(&self, dir: &Path, body: &[u8]) -> String {
        let p = dir.join(FILE);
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

    /// 環境を `XDG_DATA_HOME`・`PATH`・`XDG_RUNTIME_DIR` だけにした子を起動し、`RESULT ` の行を返す。
    fn run(&self) -> Vec<String> {
        self.run_with(&self.run, false)
    }

    /// [`Self::run`] の `XDG_RUNTIME_DIR` を `run` に差し替え、`probe` なら入口の後に probe も行わせたもの。
    fn run_with(&self, run: &Path, probe: bool) -> Vec<String> {
        let exe = std::env::current_exe().expect("current_exe");
        let mut cmd = std::process::Command::new(exe);
        cmd.args([
            "--exact",
            "plug11_4684_open_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env_clear()
        .env(CHILD_MARKER, "1")
        .env(ROOT_ENV, &self.root)
        .env("XDG_DATA_HOME", self.root.join("xdg"))
        .env("XDG_RUNTIME_DIR", run)
        .env("PATH", self.bin());
        if probe {
            cmd.env(PROBE_ENV, "1");
        }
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
        let _ = fs::remove_dir_all(&self.run);
    }
}

fn chmod(p: &Path, mode: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).expect("chmod");
}

/// PLUG-11・#4684: `PATH` にだけある候補は、ハッシュを一覧に載せても起動対象にならず `NotInstalled`。
/// 照合に回らないので監査は 0 件で、`PATH` 警告は残る。
#[test]
fn plug11_4684_path_only_candidate_is_never_launched() {
    let f = Fixture::new("path");
    let h = f.plugin(&f.bin(), b"payload-path");
    f.write_list(&[&h]);
    assert_eq!(
        f.run(),
        vec![
            "err NotInstalled FailedPrecondition".to_owned(),
            "message-leaks false".to_owned(),
            "audit 0".to_owned(),
            "path-warning true".to_owned(),
            "open success=0 failure=1".to_owned(),
            "breakdown plugin_backend_open_not_installed 1".to_owned(),
        ]
    );
}

/// PLUG-11・SEC-4・#4684: 管理ディレクトリの未許可の候補は監査 1 件で拒否し、同名の許可済み `PATH` 候補へ
/// フォールバックしない。文言にパス・plugin 名が出ない。
#[test]
fn plug11_4684_untrusted_user_candidate_is_rejected_without_fallback() {
    let f = Fixture::new("untrusted");
    f.plugin(&f.user_dir(), b"payload-user");
    let path = f.plugin(&f.bin(), b"payload-path");
    f.write_list(&[&path]);
    assert_eq!(
        f.run(),
        vec![
            "err Untrusted PermissionDenied".to_owned(),
            "message-leaks false".to_owned(),
            "audit 1".to_owned(),
            "path-warning true".to_owned(),
            "open success=0 failure=1".to_owned(),
            "breakdown plugin_backend_open_untrusted 1".to_owned(),
        ]
    );
}

/// PLUG-11・#4684: 不正な一覧は空の一覧として進まず `AllowlistUnavailable` で止まる（fail-closed）。
#[test]
fn plug11_4684_invalid_allowlist_stops_open() {
    let f = Fixture::new("badlist");
    f.plugin(&f.user_dir(), b"payload-user");
    f.write_list(&["not-a-sha256"]);
    assert_eq!(
        f.run(),
        vec![
            "err AllowlistUnavailable FailedPrecondition".to_owned(),
            "message-leaks false".to_owned(),
            "audit 0".to_owned(),
            "path-warning false".to_owned(),
            "open success=0 failure=1".to_owned(),
            "breakdown plugin_backend_open_allowlist_unavailable 1".to_owned(),
        ]
    );
}

/// PLUG-11・#4684: 許可済みでも `#!` スクリプトは起動対象にせず `LaunchFailed`（パス起動へ縮退しない）。
#[test]
fn plug11_4684_trusted_script_is_not_launched() {
    let f = Fixture::new("script");
    let h = f.plugin(&f.user_dir(), b"#!/bin/sh\necho user\n");
    f.write_list(&[&h]);
    assert_eq!(
        f.run(),
        vec![
            "err LaunchFailed Unavailable".to_owned(),
            "message-leaks false".to_owned(),
            "audit 0".to_owned(),
            "path-warning false".to_owned(),
            "open success=0 failure=1".to_owned(),
            "breakdown plugin_backend_open_launch_failed 1".to_owned(),
        ]
    );
}

/// PLUG-1・PLUG-11・REPAIR-4・#4684: 許可済みの候補は proxy まで開け、記録器に成功 1 件が残る。
/// 実 plugin との往復は plugin_backend_probe_real.rs で見る（ここの payload は実行できない）。
#[test]
fn plug1_4684_trusted_user_candidate_opens_runtime() {
    let f = Fixture::new("ok");
    let h = f.plugin(&f.user_dir(), b"payload-user");
    f.write_list(&[&h]);
    assert_eq!(
        f.run(),
        vec![
            "ok".to_owned(),
            "audit 0".to_owned(),
            "path-warning false".to_owned(),
            "open success=1 failure=0".to_owned(),
        ]
    );
}

/// PLUG-11・REPAIR-4・#4705: 都度起動の socket パスが `sun_path`（Linux 108・macOS 104 バイト）に収まらない
/// runtime directory では、入口は開け、最初の往復（probe）が bind・spawn の前に `LaunchFailed`（`Unavailable`。
/// cli の終了コード 9）で止まる。フレームの違反の `ProtocolViolation`（`Internal`）には化けない。
/// 収まる長さで往復が通ることは plugin_backend_probe_real.rs が見る。
#[test]
fn plug11_4705_too_long_socket_path_is_launch_failure() {
    let f = Fixture::new("sunpath");
    let h = f.plugin(&f.user_dir(), b"payload-user");
    f.write_list(&[&h]);
    // 基底だけで 100 バイトにし、`/fandhe-container/oneshot-...sock` を足すと必ず超える長さにする。
    let base = f.run.clone();
    let pad = 100usize.saturating_sub(base.as_os_str().len() + 1).max(1);
    let run = base.join("r".repeat(pad));
    fs::create_dir(&run).expect("mkdir long run");
    chmod(&run, 0o700);
    assert_eq!(
        f.run_with(&run, true),
        vec![
            "probe success=0 failure=1".to_owned(),
            "err LaunchFailed Unavailable".to_owned(),
            "message-leaks false".to_owned(),
            "audit 0".to_owned(),
            "path-warning false".to_owned(),
            "open success=1 failure=0".to_owned(),
            "breakdown plugin_backend_open_launch_failed 1".to_owned(),
        ]
    );
}

/// PLUG-11・SEC-4・#4705: 候補のスコープに一覧が無いときは、一覧が読めない場合（`AllowlistUnavailable`）とも
/// 一覧に載っていない場合（`Untrusted`）とも分けて `AllowlistMissing` で止まる。拒否の監査は 1 件残る。
#[test]
fn plug11_4705_missing_allowlist_is_distinguished() {
    let f = Fixture::new("nolist");
    f.plugin(&f.user_dir(), b"payload-user");
    assert_eq!(
        f.run(),
        vec![
            "err AllowlistMissing FailedPrecondition".to_owned(),
            "message-leaks false".to_owned(),
            "audit 1".to_owned(),
            "path-warning false".to_owned(),
            "open success=0 failure=1".to_owned(),
            "breakdown plugin_backend_open_allowlist_missing 1".to_owned(),
        ]
    );
}

/// PLUG-11・REPAIR-4・#4705: 探索先が読めないときは `DiscoveryFailed` で止まり、コードは走査の
/// `PermissionDenied` を保つ（cli の終了コード 6。発見の原因を内部エラーに潰さない）。文言は固定。
#[test]
fn plug11_4705_unreadable_plugin_dir_keeps_permission_denied() {
    let f = Fixture::new("unreadable");
    chmod(&f.user_dir(), 0o000);
    let lines = f.run();
    chmod(&f.user_dir(), 0o700);
    assert_eq!(
        lines,
        vec![
            "err DiscoveryFailed PermissionDenied".to_owned(),
            "message-leaks false".to_owned(),
            "audit 0".to_owned(),
            "path-warning false".to_owned(),
            "open success=0 failure=1".to_owned(),
            "breakdown plugin_backend_open_discovery_failed 1".to_owned(),
        ]
    );
}

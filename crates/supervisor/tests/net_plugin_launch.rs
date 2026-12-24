//! plugin-net の起動前の検証 `net_plugin_launch` の結合試験（PLUG-11・SEC-4・SUP-14・REPAIR-12・#4725）。
//!
//! 一時ディレクトリを system の探索先として渡し、偽の bin で許可・拒否を具体値で照合する。root は要らない。
//! - 起動: この試験バイナリの複製を偽の plugin とし、検証済み fd から起動して `ping` を 1 往復させる
//! - 所有者: 試験の利用者が持つ実ファイルを使い、既定の範囲では通り、本番の `RootOnly` では拒否されることを見る
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fandhe_container_core::audit_log::{AuditRecord, AuditSink};
use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::plugin_trust::{
    HashVerifiedPluginFile, TrustedOwners, verify_plugin_dir,
};
use fandhe_container_core::traits::{ErrorCode, TraitError};
use fandhe_container_plugin::{
    ControlMessage, JsonLinesPeerAuthObserver, MessageId, OneShotTimeout, PLUGIN_SOCKET_ENV,
    PluginLaunchSpec, RpcTimeout, RuntimeRequest, RuntimeResponse, UdsStream, call_once,
    decode_message, encode_message,
};
use fandhe_container_supervisor::net_plugin_launch::{
    NetPluginVerifyError, verify_net_plugin, verify_net_plugin_in_for_test,
};

/// 子の期限つき実行（REPAIR-5）。
#[path = "../../core/tests/support/reap.rs"]
mod reap;

const FILE: &str = "fandhe-container-plugin-net";
const LIST: &str = "allowed-sha256sums";
/// 環境を読まないことを確かめる子へ、system の探索先を渡す環境変数。
const CHILD_ENV: &str = "FANDHE_CONTAINER_TEST_NET_PLUGIN_LAUNCH_CHILD";
const CHILD_WITHIN: Duration = Duration::from_secs(30);
const IO_WITHIN: Duration = Duration::from_secs(5);

/// bin の複製（書き込み fd を開いている間）と子の起動を重ねない。重なると複製の実行が `ETXTBSY` になりうる。
fn spawn_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

struct CountSink(AtomicUsize);

impl AuditSink for CountSink {
    fn record(&self, _record: &AuditRecord) -> Result<(), TraitError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// system の探索先 `plugins`・利用者の置き場 `user`・`bin`・socket 用の `run` を持つ一時ディレクトリ。
struct Fixture {
    root: PathBuf,
    /// socket の置き場（0700）。macOS の `temp_dir()` は長く `sun_path` を超えるため `/private/tmp` の下に置く。
    run: PathBuf,
}

impl Fixture {
    /// 信頼できる起点の下に作る（Linux は `$HOME`、macOS は正規化した `temp_dir()`。#1865）。
    fn new(tag: &str) -> Self {
        let base = if cfg!(target_os = "linux") {
            PathBuf::from(std::env::var_os("HOME").expect("HOME must be set"))
        } else {
            fs::canonicalize(std::env::temp_dir()).expect("canonicalize temp_dir")
        };
        if let Err(e) = verify_plugin_dir(&base) {
            panic!(
                "PRECONDITION FAILED: fixture base {} is not trusted: {:?}",
                base.display(),
                e.kind()
            );
        }
        let name = format!("fc-npl-{}-{tag}", std::process::id());
        let root = base.join(&name);
        let run = if cfg!(target_os = "linux") {
            root.join("run")
        } else {
            Path::new("/private/tmp").join(&name)
        };
        let f = Self { root, run };
        let user = f.root.join("xdg/fandhe-container/plugins");
        for d in [&f.plugins(), &user, &f.bin(), &f.run] {
            fs::create_dir_all(d).expect("mkdir");
        }
        for d in [
            &f.root,
            &f.plugins(),
            &f.root.join("xdg"),
            &f.root.join("xdg/fandhe-container"),
            &user,
            &f.bin(),
        ] {
            chmod(d, 0o755);
        }
        chmod(&f.run, 0o700);
        f
    }

    fn plugins(&self) -> PathBuf {
        self.root.join("plugins")
    }

    fn bin(&self) -> PathBuf {
        self.root.join("bin")
    }

    /// `dir` に偽の plugin を 0o755 で書き、sha256（小文字 hex）を返す。
    fn plugin(&self, dir: &Path, body: &[u8]) -> String {
        fs::write(dir.join(FILE), body).expect("write plugin");
        chmod(&dir.join(FILE), 0o755);
        sha256(dir, FILE)
    }

    fn write_list(&self, dir: &Path, body: &str) {
        fs::write(dir.join(LIST), body).expect("write list");
        chmod(&dir.join(LIST), 0o644);
    }

    /// 検証の結果と、監査へ記録された件数。
    fn verify(&self) -> (Result<HashVerifiedPluginFile, NetPluginVerifyError>, usize) {
        self.verify_owned_by(TrustedOwners::RootOrEffectiveUser)
    }

    fn verify_owned_by(
        &self,
        owners: TrustedOwners,
    ) -> (Result<HashVerifiedPluginFile, NetPluginVerifyError>, usize) {
        let sink = CountSink(AtomicUsize::new(0));
        let r = verify_net_plugin_in_for_test(&self.plugins(), owners, &sink, &OpRecorder::new());
        (r, sink.0.load(Ordering::SeqCst))
    }

    /// `want`・監査の件数・固定のコードと文言で拒否され、文言にパスと plugin のファイル名が出ないこと。
    fn assert_rejected(&self, want: (NetPluginVerifyError, usize), code: ErrorCode, message: &str) {
        let (r, audited) = self.verify();
        let e = r.map(drop).expect_err("must be rejected");
        assert_eq!((e, audited), want);
        let t = TraitError::from(e);
        assert_eq!((t.code(), t.message()), (code, message));
        for banned in ["/", "plugin-net", LIST] {
            assert!(!message.contains(banned), "{message}");
        }
    }

    fn assert_untrusted(&self) {
        self.assert_rejected(
            (NetPluginVerifyError::Untrusted, 1),
            ErrorCode::PermissionDenied,
            "network plugin is not trusted",
        );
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

fn sha256(dir: &Path, name: &str) -> String {
    verify_plugin_dir(dir)
        .and_then(|d| d.verify_file(name.as_ref()))
        .and_then(|f| f.sha256())
        .expect("sha256")
        .to_string()
}

/// 偽の plugin の本体: `ping` の要求に同じ id の `pong` を返す。socket を渡されたときだけ動く。
#[test]
fn fake_plugin_child() {
    let Some(sock) = std::env::var_os(PLUGIN_SOCKET_ENV) else {
        return;
    };
    let mut s = UdsStream::connect(
        Path::new(&sock),
        IO_WITHIN,
        &mut JsonLinesPeerAuthObserver::new(),
    )
    .expect("connect");
    let t = RpcTimeout::new(IO_WITHIN).expect("timeout");
    let req = s.read_frame(t).expect("read");
    let ControlMessage::Request {
        id,
        body: RuntimeRequest::Ping,
    } = decode_message::<RuntimeRequest>(&req).expect("decode")
    else {
        panic!("expected a ping request");
    };
    let reply = ControlMessage::Response {
        id,
        body: RuntimeResponse::Pong,
    };
    s.write_frame(&encode_message(&reply).expect("encode"), t)
        .expect("write");
}

/// PLUG-11: 一覧に載ったハッシュの bin は、検証済み fd から起動でき `ping` が往復する。Linux では検証の後に同じ
/// パスのファイルを差し替え、それでも検証した実体が起動されること（パスを開き直さない）も見る。
#[test]
fn plug11_4725_listed_plugin_is_launched_from_the_verified_fd() {
    let _guard = spawn_lock();
    let f = Fixture::new("ok");
    let exe = std::env::current_exe().expect("current_exe");
    let digest = f.plugin(&f.plugins(), &fs::read(exe).expect("read exe"));
    f.write_list(&f.plugins(), &format!("{digest}  {FILE}\n"));

    let (verified, audited) = f.verify();
    let target = verified
        .expect("verified")
        .into_launch_target()
        .expect("launch target");
    assert_eq!(audited, 0);

    if cfg!(target_os = "linux") {
        let other = f.plugins().join("replacement");
        fs::write(&other, b"not an executable").expect("write replacement");
        chmod(&other, 0o755);
        fs::rename(&other, f.plugins().join(FILE)).expect("replace");
    }

    let args = ["fake_plugin_child", "--exact", "--nocapture"]
        .map(OsString::from)
        .to_vec();
    let spec = PluginLaunchSpec::new(target, args, f.run.clone()).expect("spec");
    let request = ControlMessage::Request {
        id: MessageId::new(7),
        body: RuntimeRequest::Ping,
    };
    let outcome = call_once(
        &spec,
        &encode_message(&request).expect("encode"),
        OneShotTimeout::default(),
        &mut JsonLinesPeerAuthObserver::new(),
    )
    .expect("call_once");
    assert_eq!(
        decode_message::<RuntimeResponse>(outcome.response()).expect("decode"),
        ControlMessage::Response {
            id: MessageId::new(7),
            body: RuntimeResponse::Pong,
        }
    );
}

/// PLUG-11・SEC-4: 載っていない bin・載せた後に書き換えた bin は、監査 1 件を残して拒否する。
#[test]
fn plug11_4725_unlisted_or_modified_plugin_is_rejected() {
    let f = Fixture::new("hash");
    let digest = f.plugin(&f.plugins(), b"original");
    f.write_list(&f.plugins(), &format!("{}\n", "0".repeat(64)));
    f.assert_untrusted();

    f.write_list(&f.plugins(), &format!("{digest}\n"));
    assert!(f.verify().0.is_ok());
    f.plugin(&f.plugins(), b"modified");
    f.assert_untrusted();
}

/// PLUG-11: ハッシュが一覧にあっても、group / other 書き込み可の bin・その bin への symlink・group 書き込み可の
/// 探索先は拒否する。
#[test]
fn plug11_4725_writable_plugin_or_dir_is_rejected() {
    let f = Fixture::new("mode");
    let digest = f.plugin(&f.plugins(), b"body");
    f.write_list(&f.plugins(), &format!("{digest}\n"));
    let bin = f.plugins().join(FILE);
    for mode in [0o775, 0o757] {
        chmod(&bin, mode);
        f.assert_untrusted();
    }

    fs::rename(&bin, f.bin().join(FILE)).expect("move");
    symlink(f.bin().join(FILE), &bin).expect("symlink");
    f.assert_untrusted();
    chmod(&f.bin().join(FILE), 0o755);
    assert!(f.verify().0.is_ok());

    // 探索先が信頼できないと一覧も信頼できないので、候補の検証より先に一覧の不備で止まる。
    chmod(&f.plugins(), 0o775);
    f.assert_rejected(
        (NetPluginVerifyError::AllowlistUntrustedOrMalformed, 0),
        ErrorCode::PermissionDenied,
        "plugin hash allowlist is untrusted or malformed",
    );
}

/// PLUG-11・SEC-1: 本番の範囲（`RootOnly`）では、ハッシュが載っていても利用者が持つ一覧・探索先を信頼しない。
/// bin と symlink の実体の拒否は core の `plug11_4725_root_only_rejects_files_owned_by_the_runner` で見る。
#[test]
fn plug11_4725_runner_owned_files_are_rejected_for_the_privileged_launch() {
    let f = Fixture::new("owner");
    let digest = f.plugin(&f.plugins(), b"body");
    f.write_list(&f.plugins(), &format!("{digest}\n"));
    let owner = fs::metadata(f.plugins()).expect("metadata").uid();
    assert_ne!(
        owner, 0,
        "PRECONDITION FAILED: run this test as a non-root user"
    );
    assert!(f.verify().0.is_ok());
    let (r, audited) = f.verify_owned_by(TrustedOwners::RootOnly);
    assert_eq!(
        (r.map(drop), audited),
        (Err(NetPluginVerifyError::AllowlistUntrustedOrMalformed), 0)
    );
}

/// PLUG-11・ERR-1: 探索先を走査できないときは、走査のコードを保って止まる。
#[test]
fn plug11_4725_unscannable_dir_keeps_the_scan_code() {
    let f = Fixture::new("scan");
    fs::remove_dir(f.plugins()).expect("rmdir");
    fs::write(f.plugins(), b"not a directory").expect("write");
    f.assert_rejected(
        (
            NetPluginVerifyError::DiscoveryFailed(ErrorCode::Internal),
            0,
        ),
        ErrorCode::Internal,
        "network plugin discovery failed",
    );
    fs::remove_file(f.plugins()).expect("rm");
    fs::create_dir(f.plugins()).expect("mkdir");
    chmod(&f.plugins(), 0o000);
    f.assert_rejected(
        (
            NetPluginVerifyError::DiscoveryFailed(ErrorCode::PermissionDenied),
            0,
        ),
        ErrorCode::PermissionDenied,
        "network plugin discovery failed",
    );
    chmod(&f.plugins(), 0o755);
}

/// PLUG-11・ERR-1: 一覧が無い・不正・信頼できない・plugin が無い、を別のエラーで返す。
#[test]
fn plug11_4725_missing_and_malformed_allowlists_are_distinct() {
    let f = Fixture::new("list");
    f.assert_rejected(
        (NetPluginVerifyError::NotInstalled, 0),
        ErrorCode::FailedPrecondition,
        "network plugin is not installed",
    );
    let digest = f.plugin(&f.plugins(), b"body");
    f.assert_rejected(
        (NetPluginVerifyError::AllowlistMissing, 1),
        ErrorCode::FailedPrecondition,
        "plugin hash allowlist is missing",
    );
    let malformed = |f: &Fixture| {
        f.assert_rejected(
            (NetPluginVerifyError::AllowlistUntrustedOrMalformed, 0),
            ErrorCode::PermissionDenied,
            "plugin hash allowlist is untrusted or malformed",
        );
    };
    f.write_list(&f.plugins(), "not-a-digest\n");
    malformed(&f);
    f.write_list(&f.plugins(), &format!("{digest}\n"));
    chmod(&f.plugins().join(LIST), 0o666);
    malformed(&f);
}

/// [`plug11_4725_path_and_user_candidates_are_never_used`] の子。
#[test]
fn env_child() {
    let Some(dir) = std::env::var_os(CHILD_ENV) else {
        return;
    };
    let sink = CountSink(AtomicUsize::new(0));
    let owners = TrustedOwners::RootOrEffectiveUser;
    let r = verify_net_plugin_in_for_test(Path::new(&dir), owners, &sink, &OpRecorder::new());
    println!("RESULT {:?}", r.map(drop));
    // 本番の入口は固定の system の探索先だけを見る。user を混ぜると、利用者の所有で別の種別になる。
    let r = verify_net_plugin(&sink, &OpRecorder::new());
    println!("RESULT {:?}", r.map(drop));
}

/// PLUG-11・SUP-14（前提: このホストの system の探索先に plugin-net が無い）: `PATH` 探索を opt-in した環境でも、ハッシュが載った `PATH`・利用者の置き場の bin は使わない。
#[test]
fn plug11_4725_path_and_user_candidates_are_never_used() {
    let _guard = spawn_lock();
    let f = Fixture::new("env");
    let user = f.root.join("xdg/fandhe-container/plugins");
    let digest = f.plugin(&f.bin(), b"body");
    assert_eq!(f.plugin(&user, b"body"), digest);
    for dir in [f.plugins(), user, f.bin()] {
        f.write_list(&dir, &format!("{digest}\n"));
    }
    let mut cmd = std::process::Command::new(std::env::current_exe().expect("current_exe"));
    cmd.args(["env_child", "--exact", "--nocapture"])
        .env_clear()
        .env(CHILD_ENV, f.plugins())
        .env("PATH", f.bin())
        .env("XDG_DATA_HOME", f.root.join("xdg"))
        .env(
            fandhe_container_core::plugin_discovery::PATH_SEARCH_ENV,
            "1",
        );
    let out = reap::output_within(&mut cmd, CHILD_WITHIN).expect("child");
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert!(out.status.success(), "{stdout}");
    let results: Vec<_> = stdout
        .lines()
        .filter_map(|l| l.split_once("RESULT ").map(|(_, r)| r))
        .collect();
    assert_eq!(results, ["Err(NotInstalled)", "Err(NotInstalled)"]);
}

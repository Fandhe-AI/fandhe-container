//! 許可済みハッシュ一覧の読み込みの結合試験（PLUG-11・CORE-1・#4670・REPAIR-12）。
//!
//! 公開 API の `default_allowlist_paths` と `load_allowlist` だけを使い、利用者スコープの一覧について
//! 分類と reason を具体値で照合する（無い・読めた・空・書き込み可・読めない・構文エラー・方式名の行・
//! 上限超過・呼び出しごとに読み直す）。`default_allowlist_paths` は `XDG_DATA_HOME` を読むため、親の試験が
//! この試験バイナリ自身を環境を差し替えた子として起動し（`set_var` を使わない）、子の出力行を照合する。
//! システムスコープは環境依存のため対象にしない。他 UID 所有は chown（root）が要るため実ファイルでは
//! 作らず、分類と reason の対応は `plugin_trust::allowlist` の単体試験で見る。
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use fandhe_container_core::observability::{OpName, OpRecorder};
use fandhe_container_core::plugin_discovery::{PluginDirKind, default_allowlist_paths};
use fandhe_container_core::plugin_trust::{
    LoadedAllowlist, MAX_ALLOWLIST_BYTES, load_allowlist, verify_plugin_dir,
};

/// 子の期限つき実行（REPAIR-5）。期限切れは子を kill・回収して `Err` にする共有補助。
#[path = "support/reap.rs"]
mod reap;

/// 子 1 回の期限。小さなファイルを数回読むだけで通常は 1 秒未満。
const CHILD_WITHIN: Duration = Duration::from_secs(30);
/// 子として起動されたことを示す環境変数。
const CHILD_MARKER: &str = "FANDHE_CONTAINER_TEST_ALLOWLIST_LOAD_CHILD";
/// 1 回目の読み込みの後に一覧へ書く内容（指定時のみ。呼び出しごとに読み直すことの確認）。
const REWRITE: &str = "FANDHE_CONTAINER_TEST_ALLOWLIST_REWRITE";
/// 指定時は最後に記録器の集計を `RESULT stats ...` の行で出す（REPAIR-4 の確認）。
const STATS: &str = "FANDHE_CONTAINER_TEST_ALLOWLIST_STATS";

const FILE: &str = "allowed-sha256sums";

fn result(
    at: &fandhe_container_core::plugin_discovery::PluginAllowlistPath,
    recorder: &OpRecorder,
) -> String {
    match load_allowlist(at, recorder) {
        Ok(LoadedAllowlist::Present(h)) => format!("present n={}", h.len()),
        Ok(m @ LoadedAllowlist::Missing) => format!("missing reason={}", m.reason().unwrap_or("")),
        Err(e) => format!(
            "error kind={:?} reason={} path={} display={}",
            e.kind(),
            e.reason(),
            e.path().display(),
            e
        ),
    }
}

/// 子の本体: 利用者スコープの一覧を読み、`RESULT` 行を出す。`REWRITE` があれば書き換えてもう一度読む。
#[test]
fn plug11_4670_allowlist_load_child() {
    if std::env::var_os(CHILD_MARKER).is_none() {
        return;
    }
    let recorder = OpRecorder::new();
    for a in default_allowlist_paths() {
        if a.kind() != PluginDirKind::User {
            continue;
        }
        println!("RESULT {}", result(&a, &recorder));
        if let Some(next) = std::env::var_os(REWRITE) {
            // 試験の準備としての書き込み。読み込み側は path() を開き直さない。
            fs::write(a.path(), next.as_encoded_bytes()).expect("rewrite");
            println!("RESULT {}", result(&a, &recorder));
        }
    }
    if std::env::var_os(STATS).is_some() {
        // 操作ごとに 成功/失敗/レイテンシの要約の有無（記録が無ければ none）。
        let stat = |n: &str| {
            recorder
                .snapshot_op(&OpName::new(n).expect("op name"))
                .map_or("none".to_owned(), |s| {
                    let lat = if s.latency().is_some() {
                        "lat"
                    } else {
                        "nolat"
                    };
                    format!("{}/{}/{lat}", s.success(), s.failure())
                })
        };
        println!(
            "RESULT stats load={} missing={} ops={}",
            stat("plugin_allowlist_load"),
            stat("plugin_allowlist_load_missing"),
            recorder.snapshot().len()
        );
    }
}

/// 一覧の置き場所（`<root>/xdg/fandhe-container/plugins`）を持つ一時ディレクトリ。終了時に削除する。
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
                "fixture base {} is not trusted: kind={:?} path={}",
                base.display(),
                e.kind(),
                e.path().display()
            );
        }
        let root = base.join(format!(
            "fandhe-allowlist-load-{}-{tag}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).expect("create fixture root");
        chmod(&root, 0o755);
        let f = Self { root };
        f.mkdir(&f.xdg());
        f
    }

    fn xdg(&self) -> PathBuf {
        self.root.join("xdg")
    }

    fn dir(&self) -> PathBuf {
        self.xdg().join("fandhe-container").join("plugins")
    }

    fn file(&self) -> PathBuf {
        self.dir().join(FILE)
    }

    /// umask に依らず 0o755 で作る。
    fn mkdir(&self, p: &Path) {
        fs::create_dir(p).expect("mkdir");
        chmod(p, 0o755);
    }

    /// 探索先まで作り、一覧を 0o644 で書く。
    fn write_list(&self, body: &[u8]) {
        let fc = self.xdg().join("fandhe-container");
        if !fc.exists() {
            self.mkdir(&fc);
            self.mkdir(&self.dir());
        }
        fs::write(self.file(), body).expect("write list");
        chmod(&self.file(), 0o644);
    }

    /// 環境を `XDG_DATA_HOME` だけにした子を起動し、`RESULT ` の行を返す。
    fn run(&self, rewrite: Option<&str>) -> Vec<String> {
        self.run_child(rewrite, false)
    }

    /// [`Self::run`] に、最後の記録器の集計行（`stats ...`）を足したもの。
    fn run_stats(&self) -> Vec<String> {
        self.run_child(None, true)
    }

    fn run_child(&self, rewrite: Option<&str>, stats: bool) -> Vec<String> {
        let exe = std::env::current_exe().expect("current_exe");
        let mut cmd = std::process::Command::new(exe);
        cmd.args([
            "--exact",
            "plug11_4670_allowlist_load_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env_clear()
        .env(CHILD_MARKER, "1")
        .env("XDG_DATA_HOME", self.xdg());
        if let Some(r) = rewrite {
            cmd.env(REWRITE, r);
        }
        if stats {
            cmd.env(STATS, "1");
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

    fn error(&self, kind: &str, reason: &str, path: &Path) -> String {
        format!(
            "error kind={kind} reason={reason} path={} \
             display=plugin hash allowlist is untrusted or malformed ({reason})",
            path.display()
        )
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

fn digest(c: char) -> String {
    c.to_string().repeat(64)
}

/// PLUG-11・#4670: 探索先もファイルも無いときだけ「無い」（全件拒否の空）。空のファイルは読めた 0 件。
#[test]
fn plug11_4670_missing_is_only_absence() {
    let f = Fixture::new("missing");
    assert_eq!(f.run(None), vec!["missing reason=allowlist_missing"]);
    f.mkdir(&f.xdg().join("fandhe-container"));
    f.mkdir(&f.dir());
    assert_eq!(f.run(None), vec!["missing reason=allowlist_missing"]);
    f.write_list(b"");
    assert_eq!(f.run(None), vec!["present n=0"]);
    f.write_list(format!("# c\n{}  a\n{}  b\n", digest('a'), digest('b')).as_bytes());
    assert_eq!(f.run(None), vec!["present n=2"]);
}

/// PLUG-11・#4670: 一覧・探索先の group/other 書き込み可は空にせず止まる。
#[test]
fn plug11_4670_writable_list_or_dir_is_rejected() {
    let f = Fixture::new("writable");
    f.write_list(format!("{}\n", digest('a')).as_bytes());
    chmod(&f.file(), 0o664);
    assert_eq!(
        f.run(None),
        vec![f.error(
            "Untrusted(GroupOrOtherWritable)",
            "allowlist_group_or_other_writable",
            &f.file()
        )]
    );
    chmod(&f.file(), 0o644);
    chmod(&f.dir(), 0o757);
    assert_eq!(
        f.run(None),
        vec![f.error(
            "Untrusted(GroupOrOtherWritable)",
            "allowlist_group_or_other_writable",
            &f.dir()
        )]
    );
    // 書き込める探索先で一覧を消しても「無い」にならない（ファイルの有無より先に探索先を拒否する）。
    fs::remove_file(f.file()).expect("remove list");
    assert_eq!(
        f.run(None),
        vec![f.error(
            "Untrusted(GroupOrOtherWritable)",
            "allowlist_group_or_other_writable",
            &f.dir()
        )]
    );
    chmod(&f.dir(), 0o755);
}

/// PLUG-11・#4670: 開けない一覧は Io（allowlist_unreadable）で止まる。root は読めるため読めた側を期待する。
#[test]
fn plug11_4670_unreadable_list_is_rejected() {
    let f = Fixture::new("unreadable");
    f.write_list(format!("{}\n", digest('a')).as_bytes());
    let is_root = fs::metadata(f.file()).expect("stat").uid() == 0;
    chmod(&f.file(), 0o200);
    let want = if is_root {
        "present n=1".to_owned()
    } else {
        f.error("Untrusted(Io)", "allowlist_unreadable", &f.file())
    };
    assert_eq!(f.run(None), vec![want]);
}

/// PLUG-11・#4670: 構文エラー・方式名の行（MVP は方式名を受けない。(9)）・上限 + 1 バイトは空にせず止まる。
#[test]
fn plug11_4670_malformed_and_too_large_are_rejected() {
    let f = Fixture::new("malformed");
    let file = f.file();
    for body in [
        format!("{}\nnot-a-digest\n", digest('a')).into_bytes(),
        b"method=signature\n".to_vec(),
        b"signature\n".to_vec(),
    ] {
        f.write_list(&body);
        assert_eq!(
            f.run(None),
            vec![f.error(
                "Malformed(InvalidDigest)",
                "allowlist_invalid_digest",
                &file
            )]
        );
    }
    f.write_list(&[0xff, b'\n']);
    assert_eq!(
        f.run(None),
        vec![f.error("Malformed(NotUtf8)", "allowlist_not_utf8", &file)]
    );
    f.write_list(&vec![b'#'; MAX_ALLOWLIST_BYTES]);
    assert_eq!(f.run(None), vec!["present n=0"]);
    f.write_list(&vec![b'#'; MAX_ALLOWLIST_BYTES + 1]);
    assert_eq!(
        f.run(None),
        vec![f.error("TooLarge", "allowlist_too_large", &file)]
    );
}

/// PLUG-11・CORE-1・#4670: 呼び出しごとに読み直す（キャッシュしない。(8)）。読めた後の不正な一覧も止まる。
#[test]
fn plug11_4670_reads_on_every_call() {
    let f = Fixture::new("nocache");
    f.write_list(format!("{}\n", digest('a')).as_bytes());
    let two = format!("{}\n{}\n", digest('a'), digest('b'));
    assert_eq!(f.run(Some(&two)), vec!["present n=1", "present n=2"]);
    f.write_list(format!("{}\n", digest('a')).as_bytes());
    assert_eq!(
        f.run(Some("bogus\n")),
        vec![
            "present n=1".to_owned(),
            f.error(
                "Malformed(InvalidDigest)",
                "allowlist_invalid_digest",
                &f.file()
            )
        ]
    );
}

/// PLUG-11・REPAIR-4・#4670: 呼び出しごとに結果と所要時間を記録する。`Missing` は成功に数え、別の操作名にも
/// 1 件残す。拒否は失敗に数える（成功 / 失敗 / レイテンシのサンプル数）。
#[test]
fn plug11_4670_load_is_recorded() {
    let f = Fixture::new("recorded");
    assert_eq!(
        f.run_stats(),
        vec![
            "missing reason=allowlist_missing",
            "stats load=1/0/lat missing=1/0/lat ops=2"
        ]
    );
    f.write_list(format!("{}\n", digest('a')).as_bytes());
    assert_eq!(
        f.run_stats(),
        vec!["present n=1", "stats load=1/0/lat missing=none ops=1"]
    );
    chmod(&f.file(), 0o664);
    assert_eq!(
        f.run_stats(),
        vec![
            f.error(
                "Untrusted(GroupOrOtherWritable)",
                "allowlist_group_or_other_writable",
                &f.file()
            ),
            "stats load=0/1/lat missing=none ops=1".to_owned()
        ]
    );
}

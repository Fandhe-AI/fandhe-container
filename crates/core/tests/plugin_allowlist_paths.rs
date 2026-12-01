//! 許可済みハッシュ一覧の既定の置き場所の結合試験（PLUG-11・#4669・REPAIR-12）。
//!
//! 公開 API の `default_allowlist_paths` と `PluginAllowlistPath` だけを使い、スコープ・ディレクトリ・
//! ファイル名・生成パスを具体値で照合する。`default_allowlist_paths` は `XDG_DATA_HOME` / `HOME` を
//! 読むため、親の試験がこの試験バイナリ自身を環境を差し替えた子として起動し（`set_var` を使わない）、
//! 子が出力した行を親が照合する。Linux・macOS は具体値、Windows・その他は空であること（#1415）を見る。

use fandhe_container_core::plugin_discovery::{PluginAllowlistPath, default_allowlist_paths};

/// 子の期限つき実行（REPAIR-5）。期限切れは子を kill・回収して `Err` にする共有補助。
#[cfg(unix)]
#[path = "support/reap.rs"]
mod reap;

/// 子 1 回の期限。公開 API を呼んで数行出すだけで通常は 1 秒未満。
#[cfg(unix)]
const CHILD_WITHIN: std::time::Duration = std::time::Duration::from_secs(30);

/// 子として起動されたことを示す環境変数。
#[cfg(unix)]
const CHILD_MARKER: &str = "FANDHE_CONTAINER_TEST_ALLOWLIST_CHILD";

/// 1 件を `kind dir file path` の 1 行にする（親が具体値で照合する形）。
fn line(a: &PluginAllowlistPath) -> String {
    format!(
        "{:?} {} {} {}",
        a.kind(),
        a.dir().display(),
        a.file_name().to_string_lossy(),
        a.path().display()
    )
}

/// 子の本体: 親が渡した環境で公開 API を呼び、1 件 1 行で出力する。子でなければ何もしない。
#[cfg(unix)]
#[test]
fn plug11_4669_allowlist_paths_child() {
    if std::env::var_os(CHILD_MARKER).is_none() {
        return;
    }
    for a in default_allowlist_paths() {
        println!("ALLOWLIST {}", line(&a));
    }
}

/// 環境を `env` だけにした子を起動し、`ALLOWLIST ` の行を返す。
#[cfg(unix)]
fn run_child(env: &[(&str, &str)]) -> Vec<String> {
    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = std::process::Command::new(exe);
    cmd.args([
        "--exact",
        "plug11_4669_allowlist_paths_child",
        "--nocapture",
        "--test-threads=1",
    ])
    .env_clear()
    .env(CHILD_MARKER, "1");
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = reap::output_within(&mut cmd, CHILD_WITHIN).unwrap_or_else(|e| panic!("child: {e}"));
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
        .filter_map(|l| l.split_once("ALLOWLIST ").map(|(_, r)| r.to_owned()))
        .collect()
}

#[cfg(target_os = "linux")]
#[test]
fn plug11_4669_linux_default_allowlist_paths_via_public_api() {
    let sys = "System /usr/libexec/fandhe-container/plugins allowed-sha256sums \
               /usr/libexec/fandhe-container/plugins/allowed-sha256sums";
    assert_eq!(
        run_child(&[("XDG_DATA_HOME", "/xdg"), ("HOME", "/home/u")]),
        vec![
            sys.to_owned(),
            "User /xdg/fandhe-container/plugins allowed-sha256sums \
             /xdg/fandhe-container/plugins/allowed-sha256sums"
                .to_owned(),
        ]
    );
    assert_eq!(
        run_child(&[("HOME", "/home/u")]),
        vec![
            sys.to_owned(),
            "User /home/u/.local/share/fandhe-container/plugins allowed-sha256sums \
             /home/u/.local/share/fandhe-container/plugins/allowed-sha256sums"
                .to_owned(),
        ]
    );
    // 相対パスの環境値は採らない
    assert_eq!(
        run_child(&[("XDG_DATA_HOME", "rel"), ("HOME", "rel")]),
        vec![sys.to_owned()]
    );
    assert_eq!(run_child(&[]), vec![sys.to_owned()]);
}

#[cfg(target_os = "macos")]
#[test]
fn plug11_4669_macos_default_allowlist_paths_via_public_api() {
    let sys = "System /usr/local/libexec/fandhe-container/plugins allowed-sha256sums \
               /usr/local/libexec/fandhe-container/plugins/allowed-sha256sums";
    assert_eq!(
        run_child(&[("XDG_DATA_HOME", "/xdg"), ("HOME", "/Users/u")]),
        vec![
            sys.to_owned(),
            "User /xdg/fandhe-container/plugins allowed-sha256sums \
             /xdg/fandhe-container/plugins/allowed-sha256sums"
                .to_owned(),
        ]
    );
    assert_eq!(
        run_child(&[("HOME", "/Users/u")]),
        vec![
            sys.to_owned(),
            "User /Users/u/Library/Application Support/fandhe-container/plugins allowed-sha256sums \
             /Users/u/Library/Application Support/fandhe-container/plugins/allowed-sha256sums"
                .to_owned(),
        ]
    );
    assert_eq!(
        run_child(&[("XDG_DATA_HOME", "rel"), ("HOME", "rel")]),
        vec![sys.to_owned()]
    );
    assert_eq!(run_child(&[]), vec![sys.to_owned()]);
}

/// Windows・その他は一覧の置き場所も空（#1415）。環境に依らないので子を起動しない。
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[test]
fn plug11_4669_default_allowlist_paths_are_empty_on_other_os() {
    let got: Vec<String> = default_allowlist_paths().iter().map(line).collect();
    assert_eq!(got, Vec::<String>::new());
}

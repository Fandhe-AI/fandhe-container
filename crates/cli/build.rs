// ビルド識別子を `FANDHE_CONTAINER_BUILD_ID` として埋め込む（WIN-1・CLI-1）。
//
// - 値: `GITHUB_SHA`（CI）、無ければ `git rev-parse HEAD`。16 進でなければ空（版の照合で断られる）
// - crates/plugin-windows の build.rs がこのファイルを `include!` し、ゲストとホストで同じ値を作る
// - git も外部依存も無い環境（展開した crate など）では空のまま成功する

use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    let s = String::from_utf8(out.stdout).ok()?;
    out.status.success().then(|| s.trim().to_owned())
}

fn main() {
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    // HEAD・現在のブランチの ref・packed-refs が動いたら作り直す（worktree でも git が実体の場所を返す）。
    let mut watch = vec!["HEAD".to_owned(), "packed-refs".to_owned()];
    if let Some(r) = git(&["symbolic-ref", "-q", "HEAD"]) {
        watch.push(r);
    }
    for p in watch {
        // 無いファイルを渡すと cargo は毎回作り直すため、あるものだけ見る。
        if let Some(path) =
            git(&["rev-parse", "--git-path", &p]).filter(|path| std::path::Path::new(path).exists())
        {
            println!("cargo:rerun-if-changed={path}");
        }
    }
    let id = std::env::var("GITHUB_SHA")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| git(&["rev-parse", "HEAD"]))
        .filter(|s| s.bytes().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or_default();
    println!("cargo:rustc-env=FANDHE_CONTAINER_BUILD_ID={id}");
}

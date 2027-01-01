//! 試験が残した DNS ヘルパーの後始末（NET-5・REPAIR-5・#5837）。supervisor の実機前提試験も `#[path]` で取り込む。
//! 取り込む試験は、期限つきで子を待つ `core/tests/support/reap.rs` もクレート直下の `mod reap` に取り込む。

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use crate::reap::run_within;

/// 状態ルートが `dir` の下にある、自分の netns で動いている DNS ヘルパーの pid（回収前の終わったプロセスは含まない）。
pub fn leftover_helpers(dir: &Path) -> Vec<String> {
    let netns = |pid: &str| std::fs::read_link(format!("/proc/{pid}/ns/net")).ok();
    let is_helper = |pid: &String| {
        let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let args: Vec<_> = cmdline
            .split(|b| *b == 0)
            .map(String::from_utf8_lossy)
            .collect();
        let root = args.iter().skip_while(|a| *a != "--state-root").nth(1);
        args.iter().any(|a| a == "--dns-helper-stage2")
            && root.is_some_and(|r| Path::new(r.as_ref()).starts_with(dir))
            && netns(pid).is_some_and(|ns| Some(ns) == netns("self"))
    };
    let entries = std::fs::read_dir("/proc").into_iter().flatten().flatten();
    entries
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.parse::<u32>().is_ok())
        .filter(is_helper)
        .collect()
}

/// [`leftover_helpers`] を SIGKILL する（best-effort）。
///
/// ヘルパーは起動元と別の scope に居て、起動元や cgroup を止めても残る。つないだまま終わる試験と、途中で失敗した試験のため。
pub fn kill_leftover_helpers(dir: &Path) {
    for pid in leftover_helpers(dir) {
        let mut kill = Command::new("kill");
        if let Err(e) = run_within(kill.args(["-KILL", &pid]), Duration::from_secs(10)) {
            eprintln!("dns helper {pid}: {e}");
        }
    }
}

//! 試験が残した DNS ヘルパーの後始末（NET-5・REPAIR-5・#5837）。supervisor の実機前提試験も `#[path]` で取り込む。

use std::path::Path;

/// 状態ルートが `dir` の下にある、自分の netns の DNS ヘルパーを SIGKILL する（best-effort）。
///
/// ヘルパーは起動元と別の scope に居て、起動元や cgroup を止めても残る。つないだまま終わる試験と、途中で失敗した試験のため。
pub fn kill_leftover_helpers(dir: &Path) {
    let netns = |pid: &str| std::fs::read_link(format!("/proc/{pid}/ns/net")).ok();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().filter(|n| n.parse::<u32>().is_ok()) else {
            continue;
        };
        let cmdline = std::fs::read(entry.path().join("cmdline")).unwrap_or_default();
        let args: Vec<_> = cmdline
            .split(|b| *b == 0)
            .map(String::from_utf8_lossy)
            .collect();
        let root = args.iter().skip_while(|a| *a != "--state-root").nth(1);
        if args.iter().any(|a| a == "--dns-helper-stage2")
            && root.is_some_and(|r| Path::new(r.as_ref()).starts_with(dir))
            && netns(pid).is_some_and(|ns| Some(ns) == netns("self"))
        {
            let _ = std::process::Command::new("kill")
                .args(["-KILL", pid])
                .status();
        }
    }
}

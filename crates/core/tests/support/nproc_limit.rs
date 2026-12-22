//! `RLIMIT_NPROC` の上限に達した状態を root なしで作る共有ヘルパー（Linux のみ。SEC-4・REPAIR-4・REPAIR-12・#4930）。
//!
//! 各テストバイナリが `#[path]` で取り込む。上限は util-linux の `prlimit` で外から掛ける。待ちの期限は
//! 呼び出し側（自分を下げる役では、その親）が `reap::output_within` で付ける（REPAIR-5）。製品コードからは使われない。

use std::process::Command;

/// `RLIMIT_NPROC` を免除されるか（root・`CAP_SYS_ADMIN`・`CAP_SYS_RESOURCE`）。免除なら `EAGAIN` を起こせない。
#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub fn nproc_exempt() -> bool {
    let status = std::fs::read_to_string("/proc/self/status").expect("read own status");
    let field = |key: &str| {
        let line = status.lines().find_map(|l| l.strip_prefix(key));
        line.and_then(|l| l.split_whitespace().next())
            .expect("status field")
    };
    let caps = u64::from_str_radix(field("CapEff:"), 16).expect("CapEff");
    field("Uid:") == "0" || caps & ((1 << 21) | (1 << 24)) != 0
}

/// `pid` の `RLIMIT_NPROC` の soft を 1 にするコマンド（hard は変えない）。
#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub fn lower_nproc(pid: u32) -> Command {
    let mut cmd = Command::new("prlimit");
    cmd.args(["--pid", &pid.to_string(), "--nproc=1:"]);
    cmd
}

/// 自プロセスの soft を 1 に下げる。`reap` は子の終了後に `kill` を fork するため使えず、直接待つ。
#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub fn lower_own_nproc() {
    let status = lower_nproc(std::process::id()).status();
    assert!(status.expect("run prlimit").success(), "prlimit failed");
    assert_no_new_thread();
}

/// 自プロセスがスレッドを作れないこと（免除される環境を除く）を確かめる。
#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub fn assert_no_new_thread() {
    let spawned = std::thread::Builder::new().spawn(|| {});
    assert!(
        spawned.is_err() || nproc_exempt(),
        "RLIMIT_NPROC is not in effect"
    );
}

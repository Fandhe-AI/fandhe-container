//! 写像の helper（`newuidmap` / `newgidmap`）の終了待ちの結合試験（CORE-6・CORE-10・REPAIR-5・#6006）。
//!
//! 公開の入口 `rootless::apply_id_maps_to` から、起動・待ち・終了状態の扱いを具体値で照合する。root・user namespace・
//! 実物の helper は不要で、既定のテスト集合で動く。実物の helper が写像を書いて成功するまでは、実機前提の
//! `rootless_file_owner`・`rootless`（`FANDHE_CONTAINER_TEST_ID_HELPER=1`）が照合する。
//!
//! # helper の代役
//! helper は root 所有の通常ファイルに限られる（symlink は拒否）ので、`/usr/bin/bash` を使う。coreutils の `sleep`・`true` は、
//! Rust 版を採る Ubuntu 26.04 では symlink のため使えない。helper の引数は `fd:0 0 <ホスト ID> 1` で、bash はこれを
//! 「カレントディレクトリのスクリプト `fd:0` を引数つきで実行」と読む。カレントディレクトリはプロセスで 1 つなので、
//! 試験は [`CWD`] で直列にする。

#![cfg(target_os = "linux")]

use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use fandhe_container_core::rootless::{
    HelperPaths, IdMapWriter, ProcHandle, TargetPid, apply_id_maps_to, single_id_mapping,
};

#[path = "support/scratch_root.rs"]
mod scratch_root;

/// カレントディレクトリを使う間持つロック。
static CWD: Mutex<()> = Mutex::new(());

/// 観測した結果。
struct Observed {
    /// 失敗の `code`・段・メッセージ。代役は写像を書かないので、必ず失敗で終わる。
    error: String,
    elapsed: Duration,
    /// 呼び出しスレッドが待つ間に眠った回数。
    slept: u64,
    /// スクリプトがカレントディレクトリの `calls` へ残した内容（無ければ空）。
    calls: String,
}

/// 自プロセスを対象に、`script` を実行する代役の helper で写像を設定する。
fn apply(script: &str, timeout: Duration) -> Observed {
    let _cwd = CWD.lock().unwrap_or_else(PoisonError::into_inner);
    let scratch = scratch_root::ScratchDir::new("fandhe-helper-wait", Duration::from_secs(10));
    std::fs::write(scratch.path().join("fd:0"), script).expect("write the stand-in script");
    std::env::set_current_dir(scratch.path()).expect("enter the script directory");
    let bash = Path::new("/usr/bin/bash");
    let writer = IdMapWriter::Helper(HelperPaths::new(bash, bash).expect("bash as the helper"));
    let own = ProcHandle::open(TargetPid::new(std::process::id()).expect("pid")).expect("proc");
    let uid = single_id_mapping(2001).expect("uid mapping");
    let gid = single_id_mapping(2002).expect("gid mapping");
    let (started, before) = (Instant::now(), sleeps());
    let result = apply_id_maps_to(&own, &uid, &gid, &writer, timeout);
    let (elapsed, slept) = (started.elapsed(), sleeps() - before);
    let calls = std::fs::read_to_string("calls").unwrap_or_default();
    std::env::set_current_dir("/").expect("leave the script directory");
    Observed {
        error: result
            .expect_err("the stand-in never writes the mapping")
            .to_string(),
        elapsed,
        slept,
        calls,
    }
}

/// 呼び出しスレッドがこれまでに眠った回数（カーネルの計数）。
fn sleeps() -> u64 {
    std::fs::read_to_string("/proc/thread-self/status")
        .expect("read status")
        .lines()
        .find_map(|l| l.strip_prefix("voluntary_ctxt_switches:"))
        .and_then(|v| v.trim().parse().ok())
        .expect("voluntary_ctxt_switches")
}

/// CORE-6・CORE-10: helper が 0 で終わると、期限を待たずに UID・GID の順で 1 回ずつ起動して読み戻しへ進む。
/// 代役は写像を書かないので読み戻しの不一致で止まり、両方の待ちが成功で終わったことが分かる。
#[test]
fn core6_6006_helper_exit_zero_proceeds_to_the_read_back() {
    let timeout = Duration::from_secs(60);
    let got = apply("echo \"$*\" >>calls\n", timeout);
    assert_eq!(
        got.error,
        "INTERNAL (verify): uid_map read back does not match the written mapping"
    );
    assert_eq!(got.calls, "0 2001 1\n0 2002 1\n");
    assert!(got.elapsed < timeout);
}

/// CORE-6・ERR-2: helper が 0 以外で終わると、終了状態と stderr を載せて拒否し、続きの GID は起動しない。
#[test]
fn core6_6006_helper_failure_reports_the_exit_status_and_stderr() {
    let timeout = Duration::from_secs(60);
    let got = apply(
        "echo \"$*\" >>calls\necho 'newuidmap: write to uid_map failed' >&2\nexit 3\n",
        timeout,
    );
    assert_eq!(
        got.error,
        "PERMISSION_DENIED (helper): id map helper failed (exit status: 3): \
         newuidmap: write to uid_map failed"
    );
    assert_eq!(got.calls, "0 2001 1\n");
    assert!(got.elapsed < timeout);
}

/// REPAIR-5・CORE-10: 終わらない helper は期限で止めて `TIMEOUT` を返し、待つ間は一定間隔で起きない。
#[test]
fn repair5_6006_helper_timeout_is_enforced_without_periodic_wakeups() {
    let timeout = Duration::from_secs(1);
    let got = apply("exec /usr/bin/sleep 600\n", timeout);
    assert_eq!(
        got.error,
        "TIMEOUT (helper): id map helper for uid_map timed out"
    );
    assert!(got.elapsed >= timeout);
    // 10 ms ごとの見直しなら 100 回ほど眠る。終了の知らせで待てば、起動・待ち・kill 後の回収の数回で済む。
    assert!(got.slept < 30, "slept {} times", got.slept);
}

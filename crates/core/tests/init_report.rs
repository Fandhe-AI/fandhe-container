//! init の回収の要約をホスト側へ渡す道の結合試験（SUP-8・REPAIR-4・TASK-165.2・#5516）。Linux のみ。
//!
//! 書き手（init の役）は同じ試験バイナリを役割の環境変数つきで再実行した別プロセスにし、プロセスの終了で init の端が
//! 閉じる所まで照合する。init の端は子の stdin（fd 0）として渡す（libtest が stdout へ書くため）。`/bin/sh` に頼らない。
#![cfg(target_os = "linux")]

#[path = "support/reap.rs"]
mod reap;

use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd as _, OwnedFd};
use std::process::{Command, Stdio};
use std::time::Duration;

use fandhe_container_core::exec::{
    init_report_channel_for_test, read_init_report_for_test, write_init_report_for_test,
};

const ROLE_ENV: &str = "FANDHE_INIT_REPORT_ROLE";
const TEST_NAME: &str = "sup8_5516_host_reads_init_report_after_writer_exits";
const READ_WITHIN: Duration = Duration::from_secs(10);

/// SUP-8・REPAIR-4: 書き手の終了後、ホストは要約を構造化ログの 1 行にする。送らずに終わった・形式違反・期限切れも
/// 記録の 1 行にする（届かない要約を成功扱いにしない）。
#[test]
fn sup8_5516_host_reads_init_report_after_writer_exits() {
    match std::env::var(ROLE_ENV).as_deref() {
        Ok("report") => assert!(write_init_report_for_test(
            stdin_end(),
            2,
            Duration::from_micros(1500)
        )),
        Ok("garbage") => File::from(stdin_end())
            .write_all(b"I ok 02 1500 - x0\n")
            .expect("send garbage"),
        Ok("silent") => {}
        _ => host_checks(),
    }
}

/// 子の役割で、stdin に渡された init の端を複製して返す。
fn stdin_end() -> OwnedFd {
    std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .expect("dup stdin")
}

/// 役割 `role` の書き手を起こし、終了を期限つきで待ってからホストの端を読む。
fn read_after_writer(role: &str) -> String {
    let (host, init) = init_report_channel_for_test().expect("channel");
    let mut child = Command::new(std::env::current_exe().expect("current_exe"))
        .args(["--exact", TEST_NAME, "--test-threads=1"])
        .env(ROLE_ENV, role)
        .stdin(Stdio::from(init))
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn writer");
    let status = reap::wait_within(&mut child, reap::reap_within());
    if status.is_err() {
        reap::reap_or_report(&mut child, reap::reap_within());
    }
    let status = status.expect("writer exits in time");
    assert_eq!(status.code(), Some(0), "writer {role} failed: {status}");
    read_init_report_for_test(&host, READ_WITHIN)
}

fn host_checks() {
    assert_eq!(
        read_after_writer("report"),
        r#"{"event":"init_reap","outcome":"ok","others":2,"elapsed_us":1500,"errno":null,"main_exit":0,"main_signal":null}"#
    );
    assert_eq!(
        read_after_writer("silent"),
        r#"{"event":"init_reap","outcome":"report_missing","others":null,"elapsed_us":null,"errno":null,"main_exit":null,"main_signal":null}"#
    );
    assert_eq!(
        read_after_writer("garbage"),
        r#"{"event":"init_reap","outcome":"report_malformed","others":null,"elapsed_us":null,"errno":null,"main_exit":null,"main_signal":null}"#
    );
    // init の端が開いたまま（init 以外が持ち続けた）なら期限で切り上げる。
    let (host, _init) = init_report_channel_for_test().expect("channel");
    assert_eq!(
        read_init_report_for_test(&host, Duration::from_millis(50)),
        r#"{"event":"init_reap","outcome":"report_timeout","others":null,"elapsed_us":null,"errno":null,"main_exit":null,"main_signal":null}"#
    );
}

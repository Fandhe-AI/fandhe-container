//! `exec` の端末の試験が使う、利用者の端末の代わりの pty（SUP-6・#5863）。
//! `binary_entry`・`start_stop_delete_real` が `#[path]` で共有する。Linux 専用。

use std::fs::File;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::process::Command;

use fandhe_container_core::exec::{PtyMaster, WindowSize, open_host_pty_for_test};

/// ホストの pty を開き、master と、slave のパス・読み書き両用の fd を返す。
pub fn open_pty() -> (PtyMaster, String, File) {
    let (master, _slave) = open_host_pty_for_test(WindowSize::new(0, 0)).expect("pty");
    let info = format!("/proc/self/fdinfo/{}", master.as_fd().as_raw_fd());
    let info = std::fs::read_to_string(info).expect("fdinfo");
    let index = info
        .lines()
        .find_map(|l| l.strip_prefix("tty-index:"))
        .expect("tty-index");
    let path = format!("/dev/pts/{}", index.trim());
    let slave = File::options()
        .read(true)
        .write(true)
        // `O_NOCTTY`（x86_64・aarch64 とも 0o400）。試験のプロセスの制御端末にしない。
        .custom_flags(0o400)
        .open(&path)
        .expect("slave");
    (master, path, slave)
}

/// `stty -F <path> <args>` の標準出力（`-g` なら端末の設定の全体）。
pub fn stty(path: &str, args: &[&str]) -> String {
    let out = Command::new("stty")
        .args(["-F", path])
        .args(args)
        .output()
        .expect("stty");
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).expect("utf8")
}

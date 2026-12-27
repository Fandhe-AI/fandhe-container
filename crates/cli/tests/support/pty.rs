//! `exec` の端末の試験が使う、利用者の端末の代わりの pty（SUP-6・#5863）。
//! `binary_entry`・`start_stop_delete_real` が `#[path]` で共有する。Linux 専用。取り込み元は `reap` も取り込む。

use std::fs::File;
use std::io::Read as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::process::Command;

use fandhe_container_core::exec::{PtyMaster, WindowSize, open_host_pty_for_test};

use super::reap;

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

/// `stty -F <path> <args>` の標準出力（`-g` なら端末の設定の全体）。期限までに終わらなければ、止めて回収し失敗させる（REPAIR-5）。
pub fn stty(path: &str, args: &[&str]) -> String {
    let (mut from, to) = std::io::pipe().expect("pipe");
    let mut cmd = Command::new("stty");
    cmd.args(["-F", path]).args(args).stdout(to);
    let status = reap::run_within(&mut cmd, reap::reap_within()).unwrap_or_else(|e| panic!("{e}"));
    assert!(status.success(), "stty {args:?}: {status}");
    // 書き端は `cmd` と終わった stty だけが持つので、`cmd` を捨てれば読み取りは待たずに終わる（出力は 1 行で pipe に収まる）。
    drop(cmd);
    let mut out = String::new();
    from.read_to_string(&mut out).expect("stty output");
    out
}

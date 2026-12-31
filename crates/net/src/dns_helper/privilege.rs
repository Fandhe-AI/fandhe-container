//! DNS ヘルパーの権限の捨て方（Linux のみ。NET-7・SEC-1・`docs/design/network-wiring.md` の D14）。
//!
//! 権限が要るのは 53 番を開くまでなので、ヘルパーは待ち受けを開いた直後に [`drop_all`] で全部捨てる。
//! bounding は見ない（縮めるには `CAP_SETPCAP` が要る。非 root で `no_new_privs` なら、そこから権限は増えない）。

use std::path::PathBuf;

use super::identity::read_limited;
use crate::error::{NetError, NetErrorCode};
use crate::sys::holder as sysh;

/// `/proc` の読み込み上限（`status` の `Groups` 行は長くなりうる）。
const PROC_MAX_BYTES: usize = 64 * 1024;

fn refuse(msg: &'static str) -> NetError {
    NetError::new(NetErrorCode::FailedPrecondition, msg)
}

fn read_proc(path: PathBuf) -> Result<String, NetError> {
    String::from_utf8(read_limited(path, PROC_MAX_BYTES)?)
        .map_err(|_| refuse("process information is not valid UTF-8"))
}

/// `/proc/<pid>/status` の本文から `name` の値を取り出す。
fn status_field<'a>(status: &'a str, name: &str) -> Result<&'a str, NetError> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
        .map(str::trim)
        .ok_or_else(|| refuse("process status is unreadable"))
}

/// inheritable・permitted・effective・ambient。
fn held(status: &str) -> Result<[u64; 4], NetError> {
    let mut sets = [0; 4];
    for (set, name) in sets
        .iter_mut()
        .zip(["CapInh", "CapPrm", "CapEff", "CapAmb"])
    {
        *set = u64::from_str_radix(status_field(status, name)?, 16)
            .map_err(|_| refuse("process status is unreadable"))?;
    }
    Ok(sets)
}

/// 権限を全部捨てて `no_new_privs` を立て、プロセスの全スレッドで確かめる。失敗したら、応答を始めずに終わること。
///
/// capset は呼び出しスレッドにしか効かない。ほかのスレッドを作る前に呼ぶ（権限の残るスレッドがあれば失敗になる）。
pub(super) fn drop_all() -> Result<(), NetError> {
    let failed = || refuse("dns helper could not drop its privileges");
    sysh::drop_all_capabilities().map_err(|_| failed())?;
    sysh::set_no_new_privs().map_err(|_| failed())?;
    let mut seen = false;
    for task in std::fs::read_dir("/proc/self/task").map_err(|_| failed())? {
        let path = task.map_err(|_| failed())?.path().join("status");
        if !is_unprivileged(&read_proc(path)?)? {
            return Err(failed());
        }
        seen = true;
    }
    if seen { Ok(()) } else { Err(failed()) }
}

fn is_unprivileged(status: &str) -> Result<bool, NetError> {
    Ok(held(status)? == [0; 4] && status_field(status, "NoNewPrivs")? == "1")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(caps: [&str; 4], nnp: &str) -> String {
        let [inh, prm, eff, amb] = caps;
        format!(
            "Name:\tx\nUid:\t1\t1\t1\t1\nCapInh:\t{inh}\nCapPrm:\t{prm}\nCapEff:\t{eff}\nCapBnd:\tffff\nCapAmb:\t{amb}\nNoNewPrivs:\t{nnp}\n"
        )
    }

    /// SEC-1・#5837: 4 つの集合のどれか 1 つでも残るか、`no_new_privs` が無ければ「捨てた」とみなさない。
    /// 読めない・欠けた項目は失敗にする。
    #[test]
    fn sec1_5837_unprivileged_requires_every_set_empty() {
        const NONE: [&str; 4] = ["0000000000000000"; 4];
        assert!(is_unprivileged(&status(NONE, "1")).expect("status"));
        assert!(!is_unprivileged(&status(NONE, "0")).expect("status"));
        for at in 0..4 {
            let mut caps = NONE;
            caps[at] = "0000000000000400";
            assert!(
                !is_unprivileged(&status(caps, "1")).expect("status"),
                "{at}"
            );
            caps[at] = "zz";
            assert!(is_unprivileged(&status(caps, "1")).is_err(), "{at}");
        }
        let cut = status(NONE, "1").replace("CapAmb", "Cap");
        assert!(is_unprivileged(&cut).is_err());
    }

    /// SEC-1・#5837: 捨てていないスレッドがプロセスに残っていれば失敗にする（試験のハーネスの main スレッドは捨てない）。
    #[test]
    fn sec1_5837_drop_all_checks_every_thread() {
        let main = read_proc(PathBuf::from("/proc/self/status")).expect("status");
        // 権限なし・no_new_privs の環境で回すときだけ、main も「捨てた」に数えられる。
        let clean = is_unprivileged(&main).expect("status");
        std::thread::spawn(move || {
            let dropped = drop_all();
            assert!(clean || dropped.is_err());
            let own = read_proc(PathBuf::from("/proc/thread-self/status")).expect("status");
            assert!(is_unprivileged(&own).expect("status"));
        })
        .join()
        .expect("thread");
    }
}

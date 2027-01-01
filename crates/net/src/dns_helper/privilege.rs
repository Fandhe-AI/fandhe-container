//! DNS ヘルパーへ渡す権限と、その捨て方（Linux のみ。NET-7・SEC-1・`docs/design/network-wiring.md` の D14）。
//!
//! 渡すのは、待ち受けが 1024 番未満のときの `CAP_NET_BIND_SERVICE` だけ。起動元は [`shrink_current_thread`] で
//! 専用のスレッドを縮めてから起動し、ヘルパーは待ち受けを開いた直後に [`drop_all`] で全部捨てる。
//! bounding は見ない（縮めるには `CAP_SETPCAP` が要る。非 root で `no_new_privs` なら、そこから権限は増えない）。

use std::path::PathBuf;

use super::DnsListenAddr;
use super::identity::read_limited;
use crate::error::{NetError, NetErrorCode};
use crate::sys::holder as sysh;

/// `CAP_NET_BIND_SERVICE`。出典: `include/uapi/linux/capability.h`（Linux 6.12 の uapi で値を確認。libc に無い）。
const CAP_NET_BIND_SERVICE: u32 = 10;
/// `/proc` の読み込み上限（`status` の `Groups` 行は長くなりうる）。
pub(super) const PROC_MAX_BYTES: usize = 64 * 1024;

fn refuse(msg: &'static str) -> NetError {
    NetError::new(NetErrorCode::FailedPrecondition, msg)
}

/// `listen` を開くのに要る権限の集合（ビット n が capability n）。
fn needed_for(listen: DnsListenAddr) -> u64 {
    match listen.socket_addr().port() {
        1..=1023 => 1 << CAP_NET_BIND_SERVICE,
        _ => 0,
    }
}

pub(super) fn read_proc(path: PathBuf) -> Result<String, NetError> {
    String::from_utf8(read_limited(path, PROC_MAX_BYTES)?)
        .map_err(|_| refuse("process information is not valid UTF-8"))
}

/// `/proc/<pid>/status` の本文から `name` の値を取り出す。
pub(super) fn status_field<'a>(status: &'a str, name: &str) -> Result<&'a str, NetError> {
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

fn current_thread_status() -> Result<String, NetError> {
    read_proc(PathBuf::from("/proc/thread-self/status"))
}

/// 呼び出しスレッドの権限を、`listen` に要るものだけに縮めて ambient に入れ、読み戻して確かめる（元へは戻せない）。
///
/// 要る権限を持っていなければ、無しに縮める。開けるかは `ip_unprivileged_port_start` にもよるので、ここでは断らず、
/// ヘルパーの bind の失敗で知らせる。
pub(super) fn shrink_current_thread(listen: DnsListenAddr) -> Result<(), NetError> {
    let failed = || refuse("cannot limit the capabilities passed to the dns helper");
    let [_, permitted, _, _] = held(&current_thread_status()?)?;
    let keep = needed_for(listen) & permitted;
    sysh::set_capabilities(keep).map_err(|_| failed())?;
    if keep != 0 {
        sysh::raise_ambient_capability(CAP_NET_BIND_SERVICE).map_err(|_| failed())?;
    }
    if held(&current_thread_status()?)? != [keep; 4] {
        return Err(failed());
    }
    Ok(())
}

/// 呼び出しスレッドが、`listen` に要る権限のほかに何も持たないことを確かめる。
pub(super) fn check_only_needed(listen: DnsListenAddr) -> Result<(), NetError> {
    has_only_needed(&current_thread_status()?, listen)
}

/// [`check_only_needed`] の判定（`/proc/<pid>/status` の本文から決まる純関数）。
fn has_only_needed(status: &str, listen: DnsListenAddr) -> Result<(), NetError> {
    let extra = !needed_for(listen);
    if held(status)?.iter().any(|set| set & extra != 0) {
        return Err(refuse(
            "dns helper was started with unexpected capabilities",
        ));
    }
    Ok(())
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
    use std::net::Ipv4Addr;

    fn status(caps: [&str; 4], nnp: &str) -> String {
        let [inh, prm, eff, amb] = caps;
        format!(
            "Name:\tx\nUid:\t1\t1\t1\t1\nCapInh:\t{inh}\nCapPrm:\t{prm}\nCapEff:\t{eff}\nCapBnd:\tffff\nCapAmb:\t{amb}\nNoNewPrivs:\t{nnp}\n"
        )
    }

    /// NET-7・SEC-1・#5837: 権限を渡すのは 1〜1023 番だけで、中身は `CAP_NET_BIND_SERVICE` ちょうど。
    #[test]
    fn sec1_5837_only_low_ports_need_net_bind_service() {
        for (port, want) in [(0, 0), (1, 0x400), (53, 0x400), (1023, 0x400), (1024, 0)] {
            let listen = DnsListenAddr::new(Ipv4Addr::LOCALHOST, port).expect("listen");
            assert_eq!(needed_for(listen), want, "{port}");
        }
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

    /// SEC-1・REPAIR-12・#5837: 4 つの集合のどれかに 1 ビットでも余れば断る。`CAP_NET_BIND_SERVICE` が通るのは
    /// 1024 番未満だけで、1024 番以上は空だけが通る。読めない本文も断る。
    #[test]
    fn sec1_5837_only_needed_refuses_any_extra_bit() {
        const NONE: [&str; 4] = ["0000000000000000"; 4];
        const BIND: &str = "0000000000000400";
        let check = |caps: [&str; 4], port: u16| {
            let listen = DnsListenAddr::new(Ipv4Addr::LOCALHOST, port).expect("listen");
            has_only_needed(&status(caps, "0"), listen).map_err(|e| e.code())
        };
        let refused = Err(NetErrorCode::FailedPrecondition);
        for port in [53, 1023, 1024, 5353] {
            assert_eq!(check(NONE, port), Ok(()), "{port}");
            let want = if port < 1024 { Ok(()) } else { refused };
            assert_eq!(check([BIND; 4], port), want, "{port}");
            for at in 0..4 {
                let only = |set: &str| {
                    check(
                        std::array::from_fn(|i| if i == at { set } else { NONE[i] }),
                        port,
                    )
                };
                assert_eq!(only(BIND), want, "{port} {at}");
                assert_eq!(only("zz"), refused, "{port} {at}");
                for bit in (0..64).filter(|bit| *bit != CAP_NET_BIND_SERVICE) {
                    let extra = format!("{:016x}", 1u64 << bit);
                    assert_eq!(only(&extra), refused, "{port} {at} {bit}");
                }
            }
        }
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
            let own = current_thread_status().expect("status");
            assert!(is_unprivileged(&own).expect("status"));
        })
        .join()
        .expect("thread");
    }
}

//! 起動元と別の systemd の scope での起動の結合試験（NET-7・SEC-1・REPAIR-5・#5837）。
//!
//! `refusals` は既定の集合で回る（systemd を要さない）。`real` は user manager（`/run/user/<uid>`）と `systemd-run` が要る
//! 実機前提テストで、`-- --scope-real` のときだけ回す。前提が無ければ `PRECONDITION FAILED` で失敗にする。

use super::*;
use fandhe_container_net::dns_helper::detach::{
    ARG_LAUNCHER_CGROUP, HELPERS_SLICE, spawn_detached_dns_helper_in_scope,
};
use fandhe_container_net::network_store::NetworkLockGuard;

/// `real` の起動元としての再実行の引数（`--scope-launcher-child <state_root> <systemd-run>`）。
pub const ARG_SCOPE_LAUNCHER_CHILD: &str = "--scope-launcher-child";
const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
/// 段 1 が居場所を理由に断るときの文言。
const MISPLACED: &str = "was not placed in its own systemd scope";

/// 居場所が違う段 1 は段 2 を起動せず（stdout が空のまま）終了コード 1、段 1 以外への引数は終了コード 2。
/// `systemd-run` の相対パスは、意図記録を書く前に断る。
pub(super) fn refusals(exe: &Path) {
    let tmp = Tmp::new("scope-refuse");
    let (store, name) = setup(&tmp);
    let nonce = "0123456789abcdef0123456789abcdef";
    let run = |mode: &[&str], cgroup: &str| {
        let mut cmd = Command::new(exe);
        cmd.args(mode).args(["--listen", "127.0.0.1:0"]);
        if !mode.is_empty() {
            cmd.args([ARG_NONCE, nonce, ARG_NETWORK, "dnsh", ARG_STATE_ROOT])
                .arg(&tmp.0);
        }
        let mut child = cmd
            .args([ARG_LAUNCHER_CGROUP, cgroup])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn");
        let within = crate::reap::reap_within();
        let status = crate::reap::wait_within(&mut child, within).unwrap_or_else(|e| {
            crate::reap::reap_or_report(&mut child, within);
            panic!("{mode:?}: {e}")
        });
        let (mut out, mut why) = (String::new(), String::new());
        let mut pipe = child.stdout.take().expect("stdout");
        pipe.read_to_string(&mut out).expect("read");
        let mut pipe = child.stderr.take().expect("stderr");
        pipe.read_to_string(&mut why).expect("read");
        assert_eq!(out, "", "nothing may be started: {why}");
        (status.code(), why)
    };
    let (code, why) = run(&[ARG_DETACH], "/l.scope");
    assert_eq!(code, Some(1), "{why}");
    // cgroup v1 と混在する環境では、居場所を読む前に断る。
    assert!(
        why.contains(MISPLACED) || why.contains("pure cgroup v2"),
        "{why}"
    );
    for (mode, cgroup, want) in [
        (&[ARG_DETACH][..], "relative", "invalid launcher cgroup"),
        (&[ARG_STAGE2], "/l.scope", "error code=INVALID_ARGUMENT"),
        (&[], "/l.scope", "error code=INVALID_ARGUMENT"),
    ] {
        let (code, why) = run(mode, cgroup);
        assert!(code == Some(2) && why.contains(want), "{mode:?}: {why}");
    }

    let g = store.lock_global_exclusive().expect("global");
    let n = g.lock_network(&name).expect("net");
    let e = spawn(&n, Path::new("systemd-run"), exe).expect_err("relative systemd-run");
    assert_eq!(e.code(), NetErrorCode::InvalidArgument);
    assert_eq!(n.read_dns_helper_intent().expect("intent"), None);
    println!("dns_helper_process: scope_refusals ok");
}

fn spawn(
    n: &NetworkLockGuard<'_>,
    systemd_run: &Path,
    exe: &Path,
) -> Result<
    fandhe_container_net::dns_helper::detach::DetachedDnsHelper,
    fandhe_container_net::error::NetError,
> {
    let listen = DnsListenAddr::new(Ipv4Addr::LOCALHOST, 0).expect("listen");
    let ready = Duration::from_secs(2);
    spawn_detached_dns_helper_in_scope(n, systemd_run, exe, listen, ready, &NoopNetOpRecorder)
}

fn cgroup_of(pid: &str) -> String {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).expect("cgroup");
    raw.trim_end()
        .strip_prefix("0::")
        .expect("pure cgroup v2")
        .to_owned()
}

/// 起動元の子: 自分の cgroup を記録し、ヘルパーを起動して、止めずに終わる。
pub fn launcher_child(args: &[std::ffi::OsString]) -> std::process::ExitCode {
    let (Some(root), Some(systemd_run)) = (args.get(2), args.get(3)) else {
        return std::process::ExitCode::from(2);
    };
    let root = Path::new(root);
    // `/proc` のパスと `/sys/fs/cgroup` が対応しない環境では「消えた」を確かめられないので、先に落とす。
    let own = cgroup_of("self");
    assert!(cgroup_dir(&own).is_dir(), "PRECONDITION FAILED: {own}");
    std::fs::write(root.join("launcher-cgroup"), own).expect("write");
    let store = NetworkStore::open(root).expect("open");
    let name = NetworkName::new("dnsh").expect("name");
    let g = store.lock_global_exclusive().expect("global");
    let n = g.lock_network(&name).expect("net");
    let exe = std::env::current_exe().expect("exe");
    match spawn(&n, Path::new(systemd_run), &exe) {
        // 記録の待ち受けは bind 前の値（port 0）なので、実際の port は別に渡す。
        Ok(h) => {
            std::fs::write(root.join("helper-listen"), h.listen.to_string()).expect("write");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("scope launcher: {:?} {}", e.code(), e.message());
            std::process::ExitCode::from(3)
        }
    }
}

/// 途中で落ちても、記録に残ったヘルパーを止める。
struct StopOnDrop<'a, 'b>(&'a NetworkLockGuard<'b>);
impl Drop for StopOnDrop<'_, '_> {
    fn drop(&mut self) {
        let _ = stop_recorded_dns_helper(self.0, &NoStopRequest, &NoopNetOpRecorder);
    }
}

fn cgroup_dir(path: &str) -> PathBuf {
    Path::new("/sys/fs/cgroup").join(path.trim_start_matches('/'))
}

fn cgroup_gone(path: &str) -> bool {
    let dir = cgroup_dir(path);
    let deadline = Instant::now() + crate::reap::reap_within();
    while dir.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    !dir.exists()
}

/// 起動元の scope が消えた後もヘルパーが [`HELPERS_SLICE`] の下の別の scope で応答し、記録で止めると scope も消える。
/// scope へ移さない偽の `systemd-run` では、段 1 が居場所を理由に断り、ヘルパーは残らない。
pub fn real(exe: &Path) {
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").expect("uid"));
    let launch = |root: &Path, systemd_run: &Path| {
        let mut cmd = Command::new(SYSTEMD_RUN);
        cmd.args(["--user", "--scope", "--quiet", "--"])
            .arg(exe)
            .arg(ARG_SCOPE_LAUNCHER_CHILD)
            .args([root, systemd_run])
            .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
            .stdin(Stdio::null());
        crate::reap::run_within(&mut cmd, crate::reap::reap_within()).map(|st| st.code())
    };

    let tmp = Tmp::new("scope-real");
    let (store, name) = setup(&tmp);
    let code = launch(&tmp.0, Path::new(SYSTEMD_RUN));
    let g = store.lock_global_exclusive().expect("global");
    let n = g.lock_network(&name).expect("net");
    let stop = StopOnDrop(&n);
    let launcher = std::fs::read_to_string(tmp.0.join("launcher-cgroup"))
        .unwrap_or_else(|e| panic!("PRECONDITION FAILED: no systemd user manager: {code:?} {e}"));
    assert_eq!(code, Ok(Some(0)), "launcher failed");
    assert!(cgroup_gone(&launcher), "launcher scope must be gone");
    let rec = n.read_dns_helper().expect("read").expect("record");
    let pid = rec.identity().pid;
    assert_eq!(&read_identity(pid).expect("alive"), rec.identity());
    let listen = std::fs::read_to_string(tmp.0.join("helper-listen")).expect("listen");
    assert!(answers(listen.parse().expect("addr")), "must answer");
    let own = cgroup_of(&pid.to_string());
    assert!(cgroup_dir(&own).is_dir(), "{own}");
    let (slice, scope) = own.rsplit_once('/').expect("scope");
    assert!(
        slice.ends_with(&format!("/{HELPERS_SLICE}")) && scope.ends_with(".scope"),
        "{own}"
    );
    let stopped = stop_recorded_dns_helper(&n, &NoStopRequest, &NoopNetOpRecorder);
    assert_eq!(stopped.expect("stop"), StopOutcome::Killed);
    assert!(gone(pid) && cgroup_gone(&own), "helper scope must be gone");
    drop(stop);
    drop(n);
    drop(g);

    // `--` の後ろをそのまま exec する偽物: 起動元の scope に残るので、段 1 が断る。
    let tmp = Tmp::new("scope-fake");
    let (store, name) = setup(&tmp);
    let fake = tmp.0.join("fake-systemd-run");
    std::fs::write(
        &fake,
        "#!/bin/sh\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\" 2>\"$0.err\"\n",
    )
    .expect("write");
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(&fake, mode).expect("chmod");
    let code = launch(&tmp.0, &fake);
    let g = store.lock_global_exclusive().expect("global");
    let n = g.lock_network(&name).expect("net");
    let _stop = StopOnDrop(&n);
    assert_eq!(code, Ok(Some(3)), "the launch must fail");
    let why = std::fs::read_to_string(tmp.0.join("fake-systemd-run.err")).expect("stderr");
    assert!(why.contains(MISPLACED), "{why}");
    assert_eq!(n.read_dns_helper().expect("read"), None);
    println!("dns_helper_process: scope_real ok outlives_launcher=true unmoved=refused");
}

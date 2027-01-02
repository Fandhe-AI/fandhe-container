//! 起動元と別の systemd の scope での起動の結合試験（NET-7・SEC-1・REPAIR-5・#5837）。
//!
//! `refusals` は既定の集合で回る（systemd を要さない）。`real` は user manager（`/run/user/<uid>`）・`systemd-run`・
//! 非特権の user namespace（`unshare`・`setpriv`・`ip`）が要る実機前提テストで、`-- --scope-real` のときだけ回す。前提が無ければ `PRECONDITION FAILED` で失敗にする。

use super::*;
use fandhe_container_net::dns_helper::detach::{
    ARG_LAUNCHER_CGROUP, HELPERS_SLICE, recover_dns_helper_in_scopes,
    spawn_detached_dns_helper_in_scope,
};
use fandhe_container_net::network_store::NetworkLockGuard;
use std::net::SocketAddrV4;

/// `real` の起動元としての再実行の引数（`--scope-launcher-child <state_root> <systemd-run>`）。
pub const ARG_SCOPE_LAUNCHER_CHILD: &str = "--scope-launcher-child";
/// `leftover` の回収役としての再実行の引数（`--scope-recover-child <state_root>`）。
pub const ARG_SCOPE_RECOVER_CHILD: &str = "--scope-recover-child";
/// [`privileged_port`] の中身としての再実行の引数（`--scope-caps-child <state_root>`）。
pub const ARG_SCOPE_CAPS_CHILD: &str = "--scope-caps-child";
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
    let e = spawn(&n, Path::new("systemd-run"), exe, ANY_PORT).expect_err("relative systemd-run");
    assert_eq!(e.code(), NetErrorCode::InvalidArgument);
    assert_eq!(n.read_dns_helper_intent().expect("intent"), None);
    println!("dns_helper_process: scope_refusals ok");
}

const ANY_PORT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
const DNS_PORT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 77), 53);

fn spawn(
    n: &NetworkLockGuard<'_>,
    systemd_run: &Path,
    exe: &Path,
    listen: SocketAddrV4,
) -> Result<
    fandhe_container_net::dns_helper::detach::DetachedDnsHelper,
    fandhe_container_net::error::NetError,
> {
    let listen = DnsListenAddr::new(*listen.ip(), listen.port()).expect("listen");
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

/// 起動元の子: 自分の cgroup を記録し、ヘルパーを起動して、止めずに終わる。第 4 引数があればそこで待ち受ける。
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
    let listen = args.get(4).map_or(ANY_PORT, |a| {
        a.to_str().and_then(|a| a.parse().ok()).expect("listen")
    });
    match spawn(&n, Path::new(systemd_run), &exe, listen) {
        // 記録の待ち受けは bind 前の値（port 0）なので、実際の port は別に渡す。
        Ok(h) => {
            std::fs::write(root.join("helper-listen"), h.listen.to_string()).expect("write");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            let why = format!("{:?} {}", e.code(), e.message());
            eprintln!("scope launcher: {why}");
            std::fs::write(root.join("launcher-error"), why).expect("write");
            std::process::ExitCode::from(3)
        }
    }
}

/// 次の特権操作の代わり。user manager の下の scope から、残ったヘルパーを探して止める。
pub fn recover_child(args: &[std::ffi::OsString]) -> std::process::ExitCode {
    let Some(root) = args.get(2) else {
        return std::process::ExitCode::from(2);
    };
    let store = NetworkStore::open(Path::new(root)).expect("open");
    let name = NetworkName::new("dnsh").expect("name");
    let g = store.lock_global_exclusive().expect("global");
    let n = g.lock_network(&name).expect("net");
    let got = recover_dns_helper_in_scopes(&n, Duration::from_secs(2), &NoopNetOpRecorder);
    assert_eq!(
        got.expect("recover"),
        IntentRecovery::Recovered { stopped: 1 }
    );
    std::process::ExitCode::SUCCESS
}

/// 実行できる sh の台本を置く。
pub fn script(path: &Path, body: &str) {
    std::fs::write(path, format!("#!/bin/sh\n{body}")).expect("write");
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(path, mode).expect("chmod");
}

/// `cmdline` を user manager の新しい scope で動かして待つ。シグナルで終われば `None`。
fn in_scope(cmdline: &[&std::ffi::OsStr]) -> Result<Option<i32>, String> {
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").expect("uid"));
    let mut cmd = Command::new(SYSTEMD_RUN);
    cmd.args(["--user", "--scope", "--quiet", "--"])
        .args(cmdline)
        .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
        .stdin(Stdio::null());
    crate::reap::run_within(&mut cmd, crate::reap::reap_within()).map(|st| st.code())
}

/// 起動の途中で起動元が SIGKILL され、ack を受けたヘルパーだけが残った場面。`other` は別のネットワークのヘルパー。
/// 記録に pid が無いので、見つける手がかりは [`HELPERS_SLICE`] の下の列挙だけになる。
fn leftover(exe: &Path, other: SocketAddrV4) {
    let tmp = Tmp::new("scope-left");
    let (store, name) = setup(&tmp);
    let (wrap, out) = (tmp.0.join("wrap"), tmp.0.join("wrap.out"));
    script(
        &wrap,
        &format!(
            "exec {SYSTEMD_RUN} \"$1\" \"$2\" \"$3\" \"$4\" \"$5\" -- \"$0.stage1\" \"$0\" \"$PPID\" \"$@\"\n"
        ),
    );
    // 段 1 の出力を起動元へ渡さず、ack だけを代わりに送ってから起動元を止める。
    script(
        &tmp.0.join("wrap.stage1"),
        "out=$1.out launcher=$2\nshift 8\necho \"$6\" >\"${out%.out}.nonce\"\nprintf 'ACK\\n' | \"$@\" >\"$out\"\nkill -KILL \"$launcher\"\n",
    );
    let stage2 = tmp.0.join("left.pid");
    let _guard = KillGuard {
        child: None,
        stage2: stage2.clone(),
        nonce_file: tmp.0.join("wrap.nonce"),
    };
    let code = in_scope(&[
        exe.as_ref(),
        ARG_SCOPE_LAUNCHER_CHILD.as_ref(),
        tmp.0.as_ref(),
        wrap.as_ref(),
    ]);
    let deadline = Instant::now() + crate::reap::reap_within();
    let (pid, listen) = loop {
        let text = std::fs::read_to_string(&out).unwrap_or_default();
        let field = |p: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(p))
                .map(str::to_owned)
        };
        if let Some(pid) = field("SPAWN ") {
            std::fs::write(&stage2, &pid).expect("write");
            if let Some(listen) = field("READY ") {
                break (
                    pid.parse::<u32>().expect("pid"),
                    listen.parse().expect("addr"),
                );
            }
        }
        assert!(Instant::now() < deadline, "{code:?}: no helper: {text:?}");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(code, Ok(None), "the launcher must be killed");
    let own = cgroup_of(&pid.to_string());
    assert!(answers(listen), "the leftover helper must answer");
    {
        let g = store.lock_global_exclusive().expect("global");
        let n = g.lock_network(&name).expect("net");
        let intent = n.read_dns_helper_intent().expect("read").expect("intent");
        assert_eq!(intent.identity(), None);
        assert_eq!(n.read_dns_helper().expect("read"), None);
    }
    let code = in_scope(&[
        exe.as_ref(),
        ARG_SCOPE_RECOVER_CHILD.as_ref(),
        tmp.0.as_ref(),
    ]);
    assert_eq!(code, Ok(Some(0)), "recovery failed");
    assert!(gone(pid) && cgroup_gone(&own), "leftover must be gone");
    let g = store.lock_global_exclusive().expect("global");
    let n = g.lock_network(&name).expect("net");
    assert_eq!(n.read_dns_helper_intent().expect("read"), None);
    assert!(answers(other), "other network's helper must survive");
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

/// スレッドごとの (inheritable・permitted・effective・ambient, `no_new_privs`)。
fn privileges(dir: &str) -> ([u64; 4], bool) {
    let status = std::fs::read_to_string(format!("{dir}/status")).expect("status");
    let field = |name: &str| {
        let line = status.lines().find_map(|l| l.strip_prefix(name));
        line.expect(name).trim().to_owned()
    };
    let caps = ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"]
        .map(|name| u64::from_str_radix(&field(name), 16).expect(name));
    (caps, field("NoNewPrivs:") == "1")
}

/// 応答を始めたヘルパーの全スレッド（受信と制御の 2 本以上）に権限が無く、`no_new_privs` が 1 であること（SEC-1・#5837）。
pub(super) fn assert_dropped(pid: u32) {
    let tasks: Vec<_> = std::fs::read_dir(format!("/proc/{pid}/task"))
        .expect("task")
        .map(|t| t.expect("task").path())
        .collect();
    assert!(tasks.len() >= 2, "{tasks:?}");
    for t in &tasks {
        let got = privileges(t.to_str().expect("task"));
        assert_eq!(got, ([0; 4], true), "{t:?}");
    }
}

/// 余分な権限を持つ起動元から 1024 番未満で起動する場面を、自分だけの user / network namespace の中で回す。
/// uid を変えないので（`--map-current-user`）user manager には同じ利用者に見え、sudo は要らない。
fn privileged_port(exe: &Path) {
    let tmp = Tmp::new("scope-caps");
    setup(&tmp);
    let unshare = "unshare --user --map-current-user --keep-caps --net --";
    let mut tools = Command::new("/bin/sh");
    tools.args([
        "-c",
        &format!("{unshare} /bin/sh -c 'ip link set lo up && setpriv true'"),
    ]);
    let ready = crate::reap::run_within(&mut tools, crate::reap::reap_within());
    assert!(
        ready.as_ref().is_ok_and(|s| s.success()),
        "PRECONDITION FAILED: unshare, setpriv, ip and unprivileged user namespaces are required: {ready:?}"
    );
    let code = in_scope(&[
        "/bin/sh".as_ref(),
        "-c".as_ref(),
        format!("exec {unshare} /bin/sh -c 'ip link set lo up && exec \"$@\"' sh \"$@\"").as_ref(),
        "sh".as_ref(),
        exe.as_ref(),
        ARG_SCOPE_CAPS_CHILD.as_ref(),
        tmp.0.as_ref(),
    ]);
    assert_eq!(code, Ok(Some(0)), "the privileged port scene failed");
}

/// [`privileged_port`] の中身（SEC-1・NET-7・REPAIR-5・#5837）。
pub fn caps_child(args: &[std::ffi::OsString]) -> std::process::ExitCode {
    const BIND: u64 = 1 << 10;
    let root = Path::new(args.get(2).expect("root"));
    let exe = std::env::current_exe().expect("exe");
    let before = privileges("/proc/thread-self");
    let rich = before.0.iter().all(|set| set & BIND != 0 && *set != BIND);
    assert!(rich, "PRECONDITION FAILED: {before:x?}");
    let store = NetworkStore::open(root).expect("open");
    let name = NetworkName::new("dnsh").expect("name");
    let g = store.lock_global_exclusive().expect("global");
    let n = g.lock_network(&name).expect("net");
    let stop = StopOnDrop(&n);
    let clean = || {
        assert_eq!(n.read_dns_helper().expect("read"), None);
        assert_eq!(n.read_dns_helper_intent().expect("read"), None);
    };

    // 段 1 に届く権限を記録してから、本物の段 1 になる。
    let stage1 = root.join("stage1");
    script(
        &stage1,
        &format!(
            "while read -r l; do echo \"$l\"; done </proc/self/status >'{}/status'\nexec '{}' \"$@\"\n",
            root.display(),
            exe.display()
        ),
    );
    for (listen, want) in [(DNS_PORT, BIND), (ANY_PORT, 0)] {
        let h = spawn(&n, Path::new(SYSTEMD_RUN), &stage1, listen).expect("spawn");
        let got = privileges(root.to_str().expect("root"));
        assert_eq!(got.0, [want; 4], "{listen}: only what the port needs");
        assert!(answers(h.listen), "{listen}: must answer");
        // 権限の無いプロセスが 53 番の TCP で待っている = 捨てる前に開いている。
        super::tcp_connect(h.listen);
        let pid = h.identity.pid;
        assert_dropped(pid);
        assert_eq!(privileges("/proc/thread-self"), before, "{listen}: caller");
        let stopped = stop_recorded_dns_helper(&n, &NoStopRequest, &NoopNetOpRecorder);
        assert_eq!(stopped.expect("stop"), StopOutcome::Killed);
        assert!(gone(pid));
        clean();
    }

    // ホストの別の DNS が 0.0.0.0:53 を取っている。
    let taken = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 53)).expect("bind");
    let e = spawn(&n, Path::new(SYSTEMD_RUN), &exe, DNS_PORT).expect_err("in use");
    assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
    assert!(e.message().contains("already in use"), "{}", e.message());
    clean();
    drop(taken);

    // 権限の無い起動元。
    let mut cmd = Command::new("setpriv");
    cmd.args(["--inh-caps=-all", "--ambient-caps=-all", "--"])
        .arg(&exe)
        .args([ARG_SCOPE_LAUNCHER_CHILD.as_ref(), root.as_os_str()])
        .args([SYSTEMD_RUN, &DNS_PORT.to_string()]);
    drop(stop);
    drop(n);
    drop(g);
    let code = crate::reap::run_within(&mut cmd, crate::reap::reap_within()).map(|s| s.code());
    assert_eq!(code, Ok(Some(3)));
    let why = std::fs::read_to_string(root.join("launcher-error")).expect("why");
    assert!(
        why.starts_with("FailedPrecondition") && why.contains("reinstall the privileged launcher"),
        "{why}"
    );
    let g = store.lock_global_exclusive().expect("global");
    let n = g.lock_network(&name).expect("net");
    let _stop = StopOnDrop(&n);
    assert_eq!(n.read_dns_helper().expect("read"), None);
    assert_eq!(n.read_dns_helper_intent().expect("read"), None);

    while_privileged(&n, &exe, root);
    std::process::ExitCode::SUCCESS
}

/// 53 番を開く前の、権限を持ったままの段 2 も、記録による停止と nonce による回収で止まる。余分な権限を持つ段 1 は断る。
fn while_privileged(n: &NetworkLockGuard<'_>, exe: &Path, root: &Path) {
    let nonce = HelperNonce::new("0123456789abcdef0123456789abcdef").expect("nonce");
    let listen = DnsListenAddr::new(*DNS_PORT.ip(), DNS_PORT.port()).expect("listen");
    let helper = |caps: &str, mode: &str| {
        let mut cmd = Command::new("setpriv");
        cmd.arg(format!("--inh-caps={caps}"))
            .arg(format!("--ambient-caps={caps}"))
            .args([SYSTEMD_RUN, "--user", "--scope", "--quiet"])
            .arg(format!("--slice={HELPERS_SLICE}"))
            .arg("--")
            .arg(exe)
            .args([mode, "--listen", &DNS_PORT.to_string()])
            .args([ARG_NONCE, nonce.as_str(), ARG_NETWORK, "dnsh"])
            .arg(ARG_STATE_ROOT)
            .arg(root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    };
    for by_record in [true, false] {
        let mut child = helper("-all,+net_bind_service", ARG_STAGE2)
            .spawn()
            .expect("spawn");
        // `systemd-run --scope` は自分を段 2 に置き換えるので、pid は子のもの。ack は送らない。
        let (pid, stdout) = (child.id(), child.stdout.take());
        let mut guard = KillGuard {
            child: Some(child),
            stage2: root.join("unused"),
            nonce_file: root.join("unused"),
        };
        let mut line = String::new();
        let mut out = BufReader::new(stdout.expect("stdout"));
        out.read_line(&mut line).expect("read");
        assert!(line.starts_with(&format!("IDENT {pid} ")), "{line}");
        // ack の期限で自分から終わらないように止めておく。
        let mut stop = Command::new("kill");
        stop.args(["-STOP", &pid.to_string()]);
        let st = crate::reap::run_within(&mut stop, crate::reap::reap_within());
        assert!(st.expect("kill").success());
        assert_eq!(privileges(&format!("/proc/{pid}")).0, [1 << 10; 4]);
        if by_record {
            let id = read_identity(pid).expect("identity");
            n.write_dns_helper(&DnsHelperRecord::new(id, nonce.clone(), listen).expect("rec"))
                .expect("write");
            let stopped = stop_recorded_dns_helper(n, &NoStopRequest, &NoopNetOpRecorder);
            assert_eq!(stopped.expect("stop"), StopOutcome::Killed);
        } else {
            let intent = DnsHelperIntent::new(n.network().clone(), nonce.clone(), listen);
            n.write_dns_helper_intent(&intent).expect("write");
            let got = recover_dns_helper_in_scopes(n, Duration::from_secs(2), &NoopNetOpRecorder);
            assert_eq!(
                got.expect("recover"),
                IntentRecovery::Recovered { stopped: 1 }
            );
        }
        assert!(gone(pid), "by_record={by_record}");
        // 停止の口が終了状態まで回収している。
        guard.child = None;
    }

    let mut child = helper("+all", ARG_DETACH)
        .args([ARG_LAUNCHER_CGROUP, "/launcher.scope"])
        .spawn()
        .expect("spawn");
    let status = crate::reap::wait_within(&mut child, crate::reap::reap_within()).expect("wait");
    let mut why = String::new();
    let mut pipe = child.stderr.take().expect("stderr");
    pipe.read_to_string(&mut why).expect("read");
    assert_eq!(status.code(), Some(1), "{why}");
    assert!(why.contains("unexpected capabilities"), "{why}");
}

/// 段 1 が終わらなければ、渡した期限で打ち切る（REPAIR-5・D15）。段ごとの 2 秒の期限は待たず、意図記録は回収のために残す。
fn stuck(exe: &Path) {
    let tmp = Tmp::new("scope-stuck");
    let (store, name) = setup(&tmp);
    let fake = tmp.0.join("stuck-systemd-run");
    script(&fake, "exec sleep 30\n");
    let g = store.lock_global_exclusive().expect("global");
    let n = g.lock_network(&name).expect("net");
    let (timeout, started) = (Duration::from_millis(300), Instant::now());
    let listen = DnsListenAddr::new("127.0.0.1".parse().expect("addr"), 0).expect("listen");
    let launched =
        spawn_detached_dns_helper_in_scope(&n, &fake, exe, listen, timeout, &NoopNetOpRecorder);
    let took = started.elapsed();
    assert_eq!(launched.expect_err("stuck").code(), NetErrorCode::Timeout);
    assert!(
        (timeout..Duration::from_millis(1500)).contains(&took),
        "{took:?}"
    );
    assert_eq!(n.read_dns_helper().expect("read"), None);
}

/// 起動元の scope が消えた後もヘルパーが [`HELPERS_SLICE`] の下の別の scope で応答し、記録で止めると scope も消える。
/// その間に、起動の途中で残った別のヘルパーを回収する（[`leftover`]）。
/// scope へ移さない偽の `systemd-run` では、段 1 が居場所を理由に断り、ヘルパーは残らない。
/// 最後に、権限の受け渡しと破棄を確かめる（[`privileged_port`]）。
pub fn real(exe: &Path) {
    let launch = |root: &Path, systemd_run: &Path| {
        in_scope(&[
            exe.as_ref(),
            ARG_SCOPE_LAUNCHER_CHILD.as_ref(),
            root.as_ref(),
            systemd_run.as_ref(),
        ])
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
    let listen = listen.parse().expect("addr");
    assert!(answers(listen), "must answer");
    let own = cgroup_of(&pid.to_string());
    assert!(cgroup_dir(&own).is_dir(), "{own}");
    let (slice, scope) = own.rsplit_once('/').expect("scope");
    assert!(
        slice.ends_with(&format!("/{HELPERS_SLICE}")) && scope.ends_with(".scope"),
        "{own}"
    );
    leftover(exe, listen);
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
    script(
        &fake,
        "while [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\" 2>\"$0.err\"\n",
    );
    let code = launch(&tmp.0, &fake);
    let g = store.lock_global_exclusive().expect("global");
    let n = g.lock_network(&name).expect("net");
    let _stop = StopOnDrop(&n);
    assert_eq!(code, Ok(Some(3)), "the launch must fail");
    let why = std::fs::read_to_string(tmp.0.join("fake-systemd-run.err")).expect("stderr");
    assert!(why.contains(MISPLACED), "{why}");
    assert_eq!(n.read_dns_helper().expect("read"), None);
    stuck(exe);
    privileged_port(exe);
    println!(
        "dns_helper_process: scope_real ok outlives_launcher=true leftover=recovered unmoved=refused \
         stuck=timeout capabilities=dropped"
    );
}

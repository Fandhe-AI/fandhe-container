//! 起動元と別の systemd の scope での起動の結合試験（NET-7・SEC-1・REPAIR-5・#5837）。
//!
//! `refusals` は既定の集合で回る（systemd を要さない）。`real` は user manager（`/run/user/<uid>`）と `systemd-run` が要る
//! 実機前提テストで、`-- --scope-real` のときだけ回す。前提が無ければ `PRECONDITION FAILED` で失敗にする。

use super::*;
use fandhe_container_net::dns_helper::detach::{
    ARG_LAUNCHER_CGROUP, HELPERS_SLICE, recover_dns_helper_in_scopes,
    spawn_detached_dns_helper_in_scope,
};
use fandhe_container_net::network_store::NetworkLockGuard;

/// `real` の起動元としての再実行の引数（`--scope-launcher-child <state_root> <systemd-run>`）。
pub const ARG_SCOPE_LAUNCHER_CHILD: &str = "--scope-launcher-child";
/// `leftover` の回収役としての再実行の引数（`--scope-recover-child <state_root>`）。
pub const ARG_SCOPE_RECOVER_CHILD: &str = "--scope-recover-child";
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
fn script(path: &Path, body: &str) {
    std::fs::write(path, format!("#!/bin/sh\n{body}")).expect("write");
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(path, mode).expect("chmod");
}

/// 自分を user manager の新しい scope で再実行して待つ。シグナルで終われば `None`。
fn in_scope(exe: &Path, args: &[&std::ffi::OsStr]) -> Result<Option<i32>, String> {
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").expect("uid"));
    let mut cmd = Command::new(SYSTEMD_RUN);
    cmd.args(["--user", "--scope", "--quiet", "--"])
        .arg(exe)
        .args(args)
        .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
        .stdin(Stdio::null());
    crate::reap::run_within(&mut cmd, crate::reap::reap_within()).map(|st| st.code())
}

/// 起動の途中で起動元が SIGKILL され、ack を受けたヘルパーだけが残った場面。`other` は別のネットワークのヘルパー。
/// 記録に pid が無いので、見つける手がかりは [`HELPERS_SLICE`] の下の列挙だけになる。
fn leftover(exe: &Path, other: std::net::SocketAddrV4) {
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
    let code = in_scope(
        exe,
        &[
            ARG_SCOPE_LAUNCHER_CHILD.as_ref(),
            tmp.0.as_ref(),
            wrap.as_ref(),
        ],
    );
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
    let code = in_scope(exe, &[ARG_SCOPE_RECOVER_CHILD.as_ref(), tmp.0.as_ref()]);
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

/// 起動元の scope が消えた後もヘルパーが [`HELPERS_SLICE`] の下の別の scope で応答し、記録で止めると scope も消える。
/// その間に、起動の途中で残った別のヘルパーを回収する（[`leftover`]）。
/// scope へ移さない偽の `systemd-run` では、段 1 が居場所を理由に断り、ヘルパーは残らない。
pub fn real(exe: &Path) {
    let launch = |root: &Path, systemd_run: &Path| {
        in_scope(
            exe,
            &[
                ARG_SCOPE_LAUNCHER_CHILD.as_ref(),
                root.as_ref(),
                systemd_run.as_ref(),
            ],
        )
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
    println!(
        "dns_helper_process: scope_real ok outlives_launcher=true leftover=recovered unmoved=refused"
    );
}

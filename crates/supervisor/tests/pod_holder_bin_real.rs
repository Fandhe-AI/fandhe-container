//! supervisor の bin の `pod-holder` モードを本物のバイナリで通す実機前提の結合試験（CRI-2・CORE-1・SEC-5・REPAIR-5・
//! REPAIR-12。#2874。設計は `docs/design/pod-namespace-holder.md` の H2）。
//!
//! 保持役は `unshare(CLONE_NEWUSER)` を使うため、非特権 user namespace を作れる環境（`kernel.apparmor_restrict_unprivileged_userns`
//! の緩和など）と util-linux の `nsenter`・`setpriv` が要る。CI の `platform-ci` の ubuntu で実行する（#2875）。`harness = false` で
//! `-- --ignored` 指定時のみ動かす（AGENTS.md）。前提が欠けていれば `PRECONDITION FAILED` で終了コード 1（成功を装わない）。
//!
//! # シナリオ（各成功行は固定の文字列。`scripts/check-success-lines.sh` が本ファイルのリテラルから導出して照合する）
//! - A: READY の内容（pid・4 つの namespace〔user・ipc・net・mnt〕の素性を親の `stat` と照合・継承 fd の整理〔stdio と空の root の 1 本。#4808〕・`uid_map`）
//! - B: 保持役の netns に `nsenter` で入った 2 つのプロセスが `127.0.0.1` の TCP で往復できる（`lo` は H1 の API が up にする）
//! - C: stdin の EOF で終了コード 0、SIGTERM でシグナル 15 の終了
//! - D: PDEATHSIG を使わない（中間プロセスを SIGKILL しても保持役が残り、stdin の EOF で消える）
//! - E: dumpable の判別（再 exec しない陰性対照は親が `/proc/<pid>/ns/net` を開けず、案 (a) の保持役は親が開ける。pod の
//!   user namespace の中の capability を持たないプロセスは保持役の `environ` を開けない）
//! - F: 拒否（余分な argv は終了コード 2、SIGTERM が無視された起動は ERROR フレームと終了コード 1）
//! - G: `--share-pid`（#4815）。READY の pid ns が保持役の `pid_for_children` で pod-init の pid ns と一致し、pod-init は
//!   PID 1・`CapEff` 0・root が空の root。pod-init を SIGKILL すると保持役は 5 秒以内に終了コード 1、stdin の EOF では
//!   pod-init を回収して終了コード 0
//! - H: `--hostname`（#4610。CRI-2・CORE-3・SEC-5）。READY の uts の素性が保持役の `/proc/<pid>/ns/uts` と一致し、試験プロセスの
//!   uts と異なり、その uts の hostname が argv の値になる。`--hostname` を省くと READY の uts は無い。不正な hostname
//!   （空・65 バイト・`pod/a`）は READY を出さず、固定文言の 1 行と終了コード 2 で拒否される
//!
//! 範囲外: provider の無い `POD` で pod 内の 2 コンテナが通信する試験は core の net join（H7・#2872）が要るため、
//! H7 の後に H5（#2876）か H8（#2878）で扱う。

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("pod_holder_bin_real: Linux only, not applicable on this OS");
}

#[cfg(all(
    target_os = "linux",
    not(all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
fn main() {
    println!("pod_holder_bin_real: x86_64/aarch64 only, not applicable on this architecture");
}

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[path = "../../core/tests/support/reap.rs"]
mod reap;

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
mod linux {
    use std::io::{BufRead as _, Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::MetadataExt as _;
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{Child, Command, ExitCode, Stdio};
    use std::time::{Duration, Instant};

    use fandhe_container_supervisor::pod_holder::{
        NsId, PodHolderReady, READY_TIMEOUT, read_ready,
    };

    use super::reap;

    const BIN: &str = env!("CARGO_BIN_EXE_fandhe-container-supervisor");
    const NSENTER: &str = "/usr/bin/nsenter";
    const SETPRIV: &str = "/usr/bin/setpriv";
    const KILL: &str = "/usr/bin/kill";
    /// 全シナリオの上限(超えたら `WATCHDOG EXPIRED` と終了コード 124。REPAIR-5)。
    const WATCHDOG: Duration = Duration::from_secs(240);
    const STEP: Duration = Duration::from_secs(20);

    pub fn main() -> ExitCode {
        let mut args = std::env::args().skip(1);
        match args.next().as_deref() {
            Some("--role") => role(args.collect()),
            Some("--spawner") => spawner(args.collect()),
            Some("--no-reexec-control") => return no_reexec_control(),
            Some("--probe-open") => return probe_open(args.next()),
            Some("--ignored") => return run_all(),
            _ => {
                println!(
                    "pod_holder_bin_real: ignored (real-machine test; run with `-- --ignored`, see AGENTS.md)"
                );
            }
        }
        ExitCode::SUCCESS
    }

    fn precondition_failed(what: &str) -> ExitCode {
        println!("pod_holder_bin_real: PRECONDITION FAILED: {what}");
        ExitCode::from(1)
    }

    fn euid() -> u32 {
        std::fs::metadata("/proc/self").map_or(u32::MAX, |m| m.uid())
    }

    fn fail(msg: &str) -> ! {
        println!("pod_holder_bin_real: FAILED: {msg}");
        std::process::exit(1)
    }

    fn start_watchdog() {
        std::thread::spawn(|| {
            std::thread::sleep(WATCHDOG);
            println!("pod_holder_bin_real: WATCHDOG EXPIRED after {WATCHDOG:?}");
            std::process::exit(124);
        });
    }

    // ---- 再入するロール ----

    /// `--role listen <dev> <ino>` / `--role connect <port> <dev> <ino>`: 保持役の netns の中の TCP 往復。
    fn role(args: Vec<String>) {
        let check_ns = |dev: &str, ino: &str| {
            let md = std::fs::metadata("/proc/self/ns/net").expect("stat own net ns");
            assert_eq!(
                (md.dev().to_string(), md.ino().to_string()),
                (dev.to_owned(), ino.to_owned())
            );
        };
        match args.first().map(String::as_str) {
            Some("listen") => {
                check_ns(&args[1], &args[2]);
                let l = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1");
                l.set_nonblocking(true).expect("nonblocking");
                println!("{}", l.local_addr().expect("addr").port());
                std::io::stdout().flush().expect("flush");
                let until = Instant::now() + STEP;
                let (mut s, _) = loop {
                    match l.accept() {
                        Ok(c) => break c,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(Instant::now() < until, "no connection within the deadline");
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) => panic!("accept failed: {e}"),
                    }
                };
                s.set_nonblocking(false).expect("blocking");
                s.set_read_timeout(Some(STEP)).expect("timeout");
                let mut buf = [0u8; 5];
                s.read_exact(&mut buf).expect("read ping");
                assert_eq!(&buf, b"ping!");
                s.write_all(b"pong!").expect("write pong");
            }
            Some("hostname") => {
                // nsenter で保持役の uts に入った後に、その uts の hostname を 1 行で出す（シナリオ H。#4610）。
                let name = std::fs::read_to_string("/proc/sys/kernel/hostname").expect("hostname");
                println!("{}", name.trim_end());
            }
            Some("connect") => {
                check_ns(&args[2], &args[3]);
                let port: u16 = args[1].parse().expect("port");
                let mut s = TcpStream::connect_timeout(
                    &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                    STEP,
                )
                .expect("connect 127.0.0.1");
                s.set_read_timeout(Some(STEP)).expect("timeout");
                s.write_all(b"ping!").expect("write ping");
                let mut buf = [0u8; 5];
                s.read_exact(&mut buf).expect("read pong");
                assert_eq!(&buf, b"pong!");
            }
            _ => fail("unknown role"),
        }
    }

    /// `--spawner <bin>`: 保持役を stdin / stdout を引き継いで起動し、自分は居座る(D の中間プロセス)。
    fn spawner(args: Vec<String>) {
        let bin = args.first().expect("bin path");
        let mut holder = Command::new(bin)
            .arg("pod-holder")
            .env_clear()
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn holder");
        // 居座る(保持役の終了まで待つ。SIGKILL されたら保持役だけが残る)。
        let _ = holder.wait();
    }

    /// `--no-reexec-control`: 再 exec をしない陰性対照。namespace を確立してから non-dumpable にして待つ。
    fn no_reexec_control() -> ExitCode {
        use fandhe_container_core::exec::{IsolationPrivilege, set_non_dumpable_for_test};
        use fandhe_container_core::oci_runtime::establish_pod_namespaces;
        use fandhe_container_supervisor::id_model::{
            RootlessIdResolution, SYSTEM_PASSWD, SYSTEM_SUBGID, SYSTEM_SUBUID,
            resolve_rootless_id_source,
        };
        let id = euid();
        let (privilege, source) = match resolve_rootless_id_source(
            id,
            id,
            std::path::Path::new(SYSTEM_PASSWD),
            std::path::Path::new(SYSTEM_SUBUID),
            std::path::Path::new(SYSTEM_SUBGID),
        ) {
            Ok(RootlessIdResolution::SingleId) => (IsolationPrivilege::RootlessSingleId, None),
            Ok(RootlessIdResolution::SubordinateIds(src)) => {
                (IsolationPrivilege::RootlessSubordinateIds, Some(src))
            }
            Err(_) => return ExitCode::from(5),
        };
        if let Err(e) = establish_pod_namespaces(privilege, source, None) {
            eprintln!("control establish failed: {:?} {}", e.code(), e.message());
            return ExitCode::from(4);
        }
        // 確立の後で non-dumpable にする(再 exec をしないので mm->user_ns は初期 user namespace のまま)。
        if set_non_dumpable_for_test().is_err() {
            return ExitCode::from(3);
        }
        println!("control-ready");
        let _ = std::io::stdout().flush();
        let mut b = [0u8; 1];
        let _ = std::io::stdin().read(&mut b);
        ExitCode::SUCCESS
    }

    /// `--probe-open <pid>`: `/proc/<pid>/environ` を開けるかを終了コードで返す(0 = 開けた、10 = 拒否)。
    fn probe_open(pid: Option<String>) -> ExitCode {
        let Some(pid) = pid.and_then(|p| p.parse::<u32>().ok()) else {
            return ExitCode::from(2);
        };
        // `environ` を使う(Linux 7.0.0-34 の実測では、capability を持たない pod 内プロセスは non-dumpable の
        // `environ`・`mem` を開けないが ns リンクは開けた。ns リンクの扱いはカーネルの版で異なり得るため
        // non-dumpable の判別には使わない)。
        match std::fs::File::open(format!("/proc/{pid}/environ")) {
            Ok(_) => ExitCode::SUCCESS,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => ExitCode::from(10),
            Err(_) => ExitCode::from(11),
        }
    }

    // ---- 親の補助 ----

    struct Holder {
        child: Child,
        ready: PodHolderReady,
    }

    fn deadline() -> Instant {
        Instant::now() + READY_TIMEOUT.min(STEP)
    }

    fn spawn_holder(shell_prefix: Option<&str>) -> Child {
        let mut cmd = match shell_prefix {
            Some(p) => {
                let mut c = Command::new("/bin/sh");
                c.arg("-c")
                    .arg(format!("{p} exec \"$0\" pod-holder"))
                    .arg(BIN);
                c
            }
            None => {
                let mut c = Command::new(BIN);
                c.arg("pod-holder");
                c
            }
        };
        cmd.env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| fail(&format!("spawn holder: {e}")))
    }

    fn start_holder(shell_prefix: Option<&str>) -> Holder {
        let mut child = spawn_holder(shell_prefix);
        let out = child.stdout.take().expect("stdout");
        match read_ready(out.as_fd(), deadline()) {
            Ok(ready) => {
                // stdout は以後使わない。親が閉じても保持役は書かない。
                drop(out);
                Holder { child, ready }
            }
            Err(e) => {
                let mut err = String::new();
                reap::reap_or_report(&mut child, reap::reap_within());
                if let Some(mut s) = child.stderr.take() {
                    let _ = s.read_to_string(&mut err);
                }
                fail(&format!(
                    "holder did not report READY: {:?} stderr={err}",
                    e.code()
                ))
            }
        }
    }

    impl Holder {
        fn pid(&self) -> u32 {
            self.ready.pid()
        }

        fn stop_by_eof(&mut self) -> std::process::ExitStatus {
            drop(self.child.stdin.take());
            self.wait()
        }

        fn wait(&mut self) -> std::process::ExitStatus {
            match reap::wait_within(&mut self.child, STEP) {
                Ok(st) => st,
                Err(e) => {
                    reap::reap_or_report(&mut self.child, reap::reap_within());
                    fail(&format!("holder did not exit: {e}"))
                }
            }
        }
    }

    impl Drop for Holder {
        fn drop(&mut self) {
            reap::reap_or_report(&mut self.child, reap::reap_within());
        }
    }

    fn ns_stat(pid: u32, which: &str) -> (u64, u64) {
        let md = std::fs::metadata(format!("/proc/{pid}/ns/{which}"))
            .unwrap_or_else(|e| fail(&format!("cannot stat /proc/<holder>/ns/{which}: {e}")));
        (md.dev(), md.ino())
    }

    /// 保持役の mount ns の `/dev/shm`（#4821）が READY の素性の tmpfs で、64 MiB・mode 1777・`nosuid,nodev,noexec` であること。
    fn assert_pod_shm(pid: u32, shm: NsId) {
        let md = std::fs::metadata(format!("/proc/{pid}/root/dev/shm"))
            .unwrap_or_else(|e| fail(&format!("cannot stat the holder /dev/shm: {e}")));
        assert_eq!(
            (md.dev(), md.ino()),
            (shm.dev, shm.ino),
            "READY shm identity"
        );
        assert_eq!(md.mode() & 0o7777, 0o1777, "holder /dev/shm mode");
        let info = std::fs::read_to_string(format!("/proc/{pid}/mountinfo")).expect("mountinfo");
        let line = info
            .lines()
            .rfind(|l| l.split_whitespace().nth(4) == Some("/dev/shm"))
            .unwrap_or_else(|| fail("the holder has no /dev/shm mount"));
        let (head, tail) = line.split_once(" - ").expect("mountinfo separator");
        let opts: Vec<&str> = head
            .split_whitespace()
            .nth(5)
            .unwrap_or("")
            .split(',')
            .collect();
        for want in ["rw", "nosuid", "nodev", "noexec"] {
            assert!(opts.contains(&want), "missing {want}: {line}");
        }
        let mut fs = tail.split_whitespace();
        assert_eq!(fs.next(), Some("tmpfs"), "{line}");
        let sb: Vec<&str> = fs.nth(1).unwrap_or("").split(',').collect();
        // mode は既定の 1777 のとき mountinfo に出ない（`mm/shmem.c` の `shmem_show_options`）ため、上の `st_mode` で照合する。
        assert!(
            sb.contains(&"size=65536k") && !sb.iter().any(|o| o.starts_with("mode=")),
            "{line}"
        );
    }

    fn nsenter_cmd(pid: u32) -> Command {
        let mut c = Command::new(NSENTER);
        c.arg("--preserve-credentials")
            .arg(format!("--user=/proc/{pid}/ns/user"))
            .arg(format!("--net=/proc/{pid}/ns/net"));
        c
    }

    fn exe() -> std::path::PathBuf {
        std::env::current_exe().expect("current_exe")
    }

    // ---- シナリオ ----

    fn scenario_a() {
        // 保持役の `/dev/shm` のマウントが試験プロセスの mount ns へ伝播しないこと（#4821）の比較の基準。
        let own_shm_lines = || {
            std::fs::read_to_string("/proc/self/mountinfo")
                .expect("own mountinfo")
                .lines()
                .filter(|l| l.split_whitespace().nth(4) == Some("/dev/shm"))
                .count()
        };
        let shm_lines_before = own_shm_lines();
        // 継承 fd(9)が閉じられることも同時に確かめる。
        let mut h = start_holder(Some("exec 9</dev/null;"));
        let pid = h.pid();
        assert_eq!(pid, h.child.id(), "READY pid is the spawned pid");
        for (which, got) in [
            ("user", h.ready.user()),
            ("ipc", h.ready.ipc()),
            ("net", h.ready.net()),
            ("mnt", h.ready.mnt()),
        ] {
            assert_eq!(ns_stat(pid, which), (got.dev, got.ino), "{which} identity");
        }
        // mount ns は保持役が pod の userns で作る（試験プロセスと共有しない。#4808）。
        let own_mnt = std::fs::metadata("/proc/self/ns/mnt").expect("own mnt");
        assert_ne!(
            (own_mnt.dev(), own_mnt.ino()),
            ns_stat(pid, "mnt"),
            "the holder must not share the mount namespace"
        );
        let mut fds: Vec<String> = std::fs::read_dir(format!("/proc/{pid}/fd"))
            .unwrap_or_else(|e| fail(&format!("cannot list fds: {e}")))
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        fds.sort();
        // stdio と、pod-init の空の root（切り離した tmpfs。中身は 0 件。#4808）の 1 本だけ。root の fd の番号は決めない
        // （作るときの fsopen の fd が先に番号を取るため。pod-init は fork で受け継ぐので番号に依存しない）。
        let extra: Vec<&String> = fds
            .iter()
            .filter(|f| !["0", "1", "2"].contains(&f.as_str()))
            .collect();
        assert_eq!(
            (fds.len(), extra.len()),
            (4, 1),
            "only stdio and the pod root stay open: {fds:?}"
        );
        let root_entries = std::fs::read_dir(format!("/proc/{pid}/fd/{}", extra[0]))
            .unwrap_or_else(|e| fail(&format!("cannot list the pod root: {e}")))
            .count();
        assert_eq!(root_entries, 0, "the pod root is empty");
        assert_pod_shm(pid, h.ready.shm());
        assert_eq!(
            own_shm_lines(),
            shm_lines_before,
            "the holder /dev/shm must not propagate to our mount namespace"
        );
        let own_shm = std::fs::metadata("/dev/shm").expect("own /dev/shm");
        assert_ne!(
            own_shm.dev(),
            h.ready.shm().dev,
            "our /dev/shm is not the pod tmpfs"
        );
        let map = std::fs::read_to_string(format!("/proc/{pid}/uid_map")).expect("uid_map");
        let first: Vec<&str> = map
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        assert_eq!(first, ["0".to_owned(), euid().to_string(), "1".to_owned()]);
        if std::env::var("FANDHE_CONTAINER_TEST_ID_HELPER").as_deref() == Ok("1") {
            assert!(map.lines().count() >= 2, "range mapping is required: {map}");
        }
        assert_eq!(h.stop_by_eof().code(), Some(0));
        println!(
            "pod_holder_bin_real: scenario A ok: READY carries the pid, the namespace identities and the pod /dev/shm tmpfs (root=false)"
        );
    }

    fn scenario_b() {
        let mut h = start_holder(None);
        let pid = h.pid();
        let net = h.ready.net();
        let mut listener = nsenter_cmd(pid)
            .arg(exe())
            .args(["--role", "listen"])
            .arg(net.dev.to_string())
            .arg(net.ino.to_string())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| fail(&format!("spawn listener: {e}")));
        let mut line = String::new();
        let mut out = std::io::BufReader::new(listener.stdout.take().expect("stdout"));
        if out.read_line(&mut line).is_err() {
            reap::reap_or_report(&mut listener, reap::reap_within());
            fail("listener did not report a port");
        }
        let port = line.trim().to_owned();
        assert!(port.parse::<u16>().is_ok(), "port line: {port:?}");
        let mut connector = nsenter_cmd(pid)
            .arg(exe())
            .args(["--role", "connect"])
            .arg(&port)
            .arg(net.dev.to_string())
            .arg(net.ino.to_string())
            .spawn()
            .unwrap_or_else(|e| fail(&format!("spawn connector: {e}")));
        for (name, child) in [("connector", &mut connector), ("listener", &mut listener)] {
            match reap::wait_within(child, STEP) {
                Ok(st) => assert_eq!(st.code(), Some(0), "{name} exit"),
                Err(e) => {
                    reap::reap_or_report(child, reap::reap_within());
                    fail(&format!("{name}: {e}"));
                }
            }
        }
        assert_eq!(h.stop_by_eof().code(), Some(0));
        println!(
            "pod_holder_bin_real: scenario B ok: two processes talk over 127.0.0.1 inside the holder netns (root=false)"
        );
    }

    fn scenario_c() {
        let mut h = start_holder(None);
        assert_eq!(h.stop_by_eof().code(), Some(0), "stdin EOF exits 0");
        let mut h = start_holder(None);
        let pid = h.pid().to_string();
        match reap::run_within(Command::new(KILL).args(["-TERM", &pid]), STEP) {
            Ok(st) => assert!(st.success(), "kill -TERM"),
            Err(e) => fail(&e),
        }
        assert_eq!(
            h.wait().signal(),
            Some(15),
            "SIGTERM ends the holder by signal 15"
        );
        println!(
            "pod_holder_bin_real: scenario C ok: stdin EOF exits 0 and SIGTERM ends it (root=false)"
        );
    }

    fn pid_gone(pid: u32) -> bool {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            Ok(s) => s
                .rsplit_once(')')
                .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
        }
    }

    fn scenario_d() {
        let (stdin_r, stdin_w) = std::io::pipe().expect("pipe");
        let (out_r, out_w) = std::io::pipe().expect("pipe");
        let mut mid = Command::new(exe())
            .args(["--spawner", BIN])
            .env_clear()
            .stdin(Stdio::from(stdin_r))
            .stdout(Stdio::from(out_w))
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| fail(&format!("spawn spawner: {e}")));
        let ready = match read_ready(out_r.as_fd(), deadline()) {
            Ok(r) => r,
            Err(e) => {
                reap::reap_or_report(&mut mid, reap::reap_within());
                fail(&format!(
                    "spawner holder did not report READY: {:?}",
                    e.code()
                ))
            }
        };
        reap::reap_or_report(&mut mid, reap::reap_within());
        std::thread::sleep(Duration::from_millis(500));
        assert!(
            !pid_gone(ready.pid()),
            "the holder outlives its spawner (no PDEATHSIG)"
        );
        drop(stdin_w);
        let until = Instant::now() + STEP;
        while !pid_gone(ready.pid()) {
            if Instant::now() >= until {
                fail("the holder did not exit after stdin EOF");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        println!(
            "pod_holder_bin_real: scenario D ok: the holder survives its spawner and exits on stdin EOF (root=false)"
        );
    }

    fn scenario_e() {
        // 陰性対照: 再 exec しない non-dumpable の保持役相当は、同 uid の親でも ns を開けない。
        let mut ctl = Command::new(exe())
            .arg("--no-reexec-control")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| fail(&format!("spawn control: {e}")));
        let mut line = String::new();
        let _ = std::io::BufReader::new(ctl.stdout.take().expect("stdout")).read_line(&mut line);
        if line.trim() != "control-ready" {
            reap::reap_or_report(&mut ctl, reap::reap_within());
            fail("the no-reexec control did not become ready");
        }
        let denied = std::fs::File::open(format!("/proc/{}/ns/net", ctl.id()));
        drop(ctl.stdin.take());
        reap::reap_or_report(&mut ctl, reap::reap_within());
        match denied {
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
            other => fail(&format!("negative control must be denied, got {other:?}")),
        }
        // 陽性: 案 (a) の保持役は親が開ける(A でも stat 済み)。pod の userns の中で capability を持たない
        // プロセスは `environ` を開けない(non-dumpable の効果。ns リンクは対象にしない)。
        let mut h = start_holder(None);
        let pid = h.pid();
        for target in ["ns/net", "ns/ipc", "ns/user", "environ"] {
            std::fs::File::open(format!("/proc/{pid}/{target}")).unwrap_or_else(|e| {
                fail(&format!(
                    "the parent must open /proc/<holder>/{target}: {e}"
                ))
            });
        }
        let mut probe = Command::new(NSENTER);
        probe
            .arg("--preserve-credentials")
            .arg(format!("--user=/proc/{pid}/ns/user"))
            .args([
                SETPRIV,
                "--bounding-set=-all",
                "--inh-caps=-all",
                "--ambient-caps=-all",
                "--",
            ])
            .arg(exe())
            .args(["--probe-open", &pid.to_string()])
            .stdin(Stdio::null());
        match reap::run_within(&mut probe, STEP) {
            Ok(st) => assert_eq!(
                st.code(),
                Some(10),
                "a capability-less process inside the pod userns is denied"
            ),
            Err(e) => fail(&e),
        }
        assert_eq!(h.stop_by_eof().code(), Some(0));
        println!(
            "pod_holder_bin_real: scenario E ok: the holder is non-dumpable yet its owner can open the namespaces (root=false)"
        );
    }

    fn scenario_f() {
        let mut extra = Command::new(BIN)
            .args(["pod-holder", "extra"])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| fail(&format!("spawn: {e}")));
        match reap::wait_within(&mut extra, STEP) {
            Ok(st) => assert_eq!(st.code(), Some(2), "extra argv exits 2"),
            Err(e) => {
                reap::reap_or_report(&mut extra, reap::reap_within());
                fail(&e);
            }
        }
        let mut child = spawn_holder(Some("trap '' TERM;"));
        let out = child.stdout.take().expect("stdout");
        let r = read_ready(out.as_fd(), deadline());
        match r {
            Err(e) => assert_eq!(
                e.code(),
                fandhe_container_core::traits::types::ErrorCode::FailedPrecondition
            ),
            Ok(_) => fail("a holder with SIGTERM ignored must be rejected"),
        }
        match reap::wait_within(&mut child, STEP) {
            Ok(st) => assert_eq!(st.code(), Some(1), "rejected start exits 1"),
            Err(e) => {
                reap::reap_or_report(&mut child, reap::reap_within());
                fail(&e);
            }
        }
        println!(
            "pod_holder_bin_real: scenario F ok: extra arguments and an ignored SIGTERM are rejected (root=false)"
        );
    }

    /// `pod-holder --share-pid` で起動して READY を読む（#4815）。
    fn start_holder_share_pid() -> Holder {
        start_holder_with(&["--share-pid"])
    }

    /// `pod-holder <extra..>` で起動して READY を読む（#4815・#4610）。
    fn start_holder_with(extra: &[&str]) -> Holder {
        let mut child = Command::new(BIN)
            .arg("pod-holder")
            .args(extra)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| fail(&format!("spawn holder: {e}")));
        let out = child.stdout.take().expect("stdout");
        match read_ready(out.as_fd(), deadline()) {
            Ok(ready) => Holder { child, ready },
            Err(e) => {
                // 診断: 終了の仕方（シグナルか終了コードか）と読み手の文言も出す（ERROR フレームはコードしか運ばない）。
                let mut err = String::new();
                let status = reap::wait_within(&mut child, reap::reap_within());
                if status.is_err() {
                    reap::reap_or_report(&mut child, reap::reap_within());
                }
                if let Some(mut s) = child.stderr.take() {
                    let _ = s.read_to_string(&mut err);
                }
                fail(&format!(
                    "holder {extra:?} did not report READY: {:?} ({}) status={status:?} stderr={err}",
                    e.code(),
                    e.message()
                ))
            }
        }
    }

    /// 保持役の唯一の子（pod-init）の pid を期限つきで待つ。
    fn pod_init_of(holder: u32) -> u32 {
        let path = format!("/proc/{holder}/task/{holder}/children");
        let until = Instant::now() + STEP;
        loop {
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            let kids: Vec<u32> = text
                .split_whitespace()
                .filter_map(|t| t.parse().ok())
                .collect();
            if let [only] = kids.as_slice() {
                return *only;
            }
            if Instant::now() >= until {
                fail(&format!(
                    "holder must have exactly one child (pod init): {kids:?}"
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// G（#4815）: `--share-pid` の保持役が pod の pid ns を作り、pod-init を PID 1 として持つ。READY の pid ns は
    /// 保持役の `pid_for_children` で、pod-init の pid ns と一致する。pod-init は `CapEff` 0・root が空の root。
    /// pod-init を SIGKILL すると保持役は期限内に終了コード 1 で終わり、停止の合図（stdin の EOF）では pod-init を止めて
    /// 0 で終わる。
    fn scenario_g() {
        let mut h = start_holder_share_pid();
        let pid = h.pid();
        let pid_ns = h
            .ready
            .pid_ns()
            .unwrap_or_else(|| fail("READY must carry the pod pid ns"));
        assert_eq!(
            ns_stat(pid, "pid_for_children"),
            (pid_ns.dev, pid_ns.ino),
            "READY pid ns"
        );
        let init = pod_init_of(pid);
        assert_eq!(
            ns_stat(init, "pid"),
            (pid_ns.dev, pid_ns.ino),
            "pod init pid ns"
        );
        let status = std::fs::read_to_string(format!("/proc/{init}/status")).expect("status");
        let field = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .map(str::trim)
                .unwrap_or_default()
                .to_owned()
        };
        assert_eq!(
            field("NSpid:").split_whitespace().last(),
            Some("1"),
            "pod init is PID 1"
        );
        assert_eq!(field("CapEff:"), "0000000000000000");
        let root = std::fs::read_dir(format!("/proc/{init}/root"))
            .unwrap_or_else(|e| fail(&format!("cannot list the pod init root: {e}")))
            .count();
        assert_eq!(root, 0, "pod init root is the empty pod root");
        let killed = Command::new(KILL)
            .args(["-9", &init.to_string()])
            .status()
            .expect("kill");
        assert!(killed.success(), "kill the pod init");
        let started = Instant::now();
        assert_eq!(
            h.wait().code(),
            Some(1),
            "holder exits 1 when the pod init dies"
        );
        assert!(
            started.elapsed() <= Duration::from_secs(5),
            "holder exits within 5s"
        );

        let mut h2 = start_holder_share_pid();
        let init2 = pod_init_of(h2.pid());
        assert_eq!(h2.stop_by_eof().code(), Some(0), "stop by EOF exits 0");
        assert!(
            !std::path::Path::new(&format!("/proc/{init2}")).exists(),
            "the pod init is reaped on stop"
        );
        println!(
            "pod_holder_bin_real: scenario G ok: --share-pid holds pod-init as PID 1 of the pod pid ns and exits when it dies (root=false)"
        );
    }

    /// H（#4610。CRI-2・CORE-3・SEC-5）: `--hostname` の保持役が pod の uts ns を作り、その素性を READY に載せる。
    /// hostname は argv の値で、`--hostname` を省くと READY の uts は無い。不正な hostname は固定文言と終了コード 2。
    fn scenario_h() {
        const NAME: &str = "fandhe-pod-4610";
        let mut h = start_holder_with(&["--hostname", NAME]);
        let pid = h.pid();
        let uts = h
            .ready
            .uts()
            .unwrap_or_else(|| fail("READY must carry the pod uts ns"));
        assert_eq!(
            ns_stat(pid, "uts"),
            (uts.dev, uts.ino),
            "READY uts identity"
        );
        let user = h.ready.user();
        assert_eq!(uts.dev, user.dev, "the uts ns is on nsfs");
        let own = std::fs::metadata("/proc/self/ns/uts").expect("own uts");
        assert_ne!(
            (own.dev(), own.ino()),
            (uts.dev, uts.ino),
            "the holder must not share our uts namespace"
        );
        let out = Command::new(NSENTER)
            .arg("--preserve-credentials")
            .arg(format!("--user=/proc/{pid}/ns/user"))
            .arg(format!("--uts=/proc/{pid}/ns/uts"))
            .arg(exe())
            .args(["--role", "hostname"])
            .env_clear()
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| fail(&format!("spawn hostname reader: {e}")));
        assert_eq!(out.status.code(), Some(0), "hostname reader exit");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("{NAME}\n"),
            "hostname of the pod uts"
        );
        assert_eq!(h.stop_by_eof().code(), Some(0));

        // `--hostname` を省いた保持役は uts を作らない（plugin-cri が渡すようになる U3・#4611 までの経過）。
        let mut plain = start_holder(None);
        assert_eq!(plain.ready.uts(), None, "no uts without --hostname");
        assert_eq!(plain.stop_by_eof().code(), Some(0));

        let len65 = format!("{}.{}", "a".repeat(32), "b".repeat(32));
        assert_eq!(len65.len(), 65);
        for bad in ["", len65.as_str(), "pod/a"] {
            let mut child = Command::new(BIN)
                .args(["pod-holder", "--hostname", bad])
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap_or_else(|e| fail(&format!("spawn: {e}")));
            let status = match reap::wait_within(&mut child, STEP) {
                Ok(st) => st,
                Err(e) => {
                    reap::reap_or_report(&mut child, reap::reap_within());
                    fail(&e);
                }
            };
            let (mut stdout, mut stderr) = (Vec::new(), String::new());
            child
                .stdout
                .take()
                .expect("stdout")
                .read_to_end(&mut stdout)
                .expect("read stdout");
            child
                .stderr
                .take()
                .expect("stderr")
                .read_to_string(&mut stderr)
                .expect("read stderr");
            assert_eq!(status.code(), Some(2), "invalid hostname {bad:?} exits 2");
            assert_eq!(stdout.len(), 0, "no frame for an invalid hostname {bad:?}");
            assert_eq!(
                stderr, "error code=INVALID_ARGUMENT message=invalid pod-holder hostname\n",
                "fixed text for {bad:?}"
            );
        }
        println!(
            "pod_holder_bin_real: scenario H ok: --hostname makes the pod uts ns, READY carries it and invalid names are rejected (root=false)"
        );
    }

    fn run_all() -> ExitCode {
        if euid() == 0 {
            println!("pod_holder_bin_real: FAILED: must run as non-root (root=true)");
            return ExitCode::from(1);
        }
        for tool in [NSENTER, SETPRIV, KILL] {
            if !std::path::Path::new(tool).exists() {
                return precondition_failed(&format!("{tool} is required"));
            }
        }
        start_watchdog();
        scenario_a();
        scenario_b();
        scenario_c();
        scenario_d();
        scenario_e();
        scenario_f();
        scenario_g();
        scenario_h();
        println!(
            "pod_holder_bin_real: the pod-holder mode works end to end in a rootless user namespace (root=false)"
        );
        ExitCode::SUCCESS
    }
}

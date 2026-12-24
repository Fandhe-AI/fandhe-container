//! CLI の実行ファイルから保持役の実プロセスを起動・接続し、create→start→state→stop→delete・bind の拒否・
//! `--isolation vm` の一巡と経路の混在の拒否を通す受け入れ試験（MAC-4・CLI-1・#2281・#5437）。
//!
//! 試験バイナリ自身が実行ファイル名で 3 役を兼ねる:
//! - `fandhe-container-vm-keeper`: 保持役。本番の bin と同じ `vm_keeper::run_main` を呼ぶ
//! - `fandhe-container-plugin-macos`: plugin。本番の `main.rs` の手順の順序だけを写し（op の記録・終了コードの分岐は
//!   写さない）、VM とゲスト内 CLI を偽のバックエンドに替える
//! - それ以外: 親。置き場を作り、CLI の実行ファイルを期限つきで呼んで stdout・stderr・終了コードを照合する
//!
//! CLI は試験バイナリと同じ `target/<profile>/` の `fandhe-container`（cli の `plugin` feature つき）を使う。無ければ
//! 先に作る手順を固定の文言で出して失敗する。cli の変更の後に作り直さないと古い実行ファイルで試す。
//! 実 VM は使わない（実 VM での通しは未計測。docs/design/macos-shared-vm.md）。macOS 以外は not applicable で成功する。

#[cfg(target_os = "macos")]
#[path = "../../core/tests/support/reap.rs"]
mod reap;

#[cfg(target_os = "macos")]
fn main() -> std::process::ExitCode {
    mac::main()
}

#[cfg(not(target_os = "macos"))]
fn main() {
    println!("keeper_acceptance: not applicable (requires macOS)");
}

#[cfg(target_os = "macos")]
mod mac {
    use std::collections::HashMap;
    use std::fs;
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, ExitCode, Output};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use fandhe_container_guest_init::frame::ExitStatus;
    use fandhe_container_platform_macos::config::VmConfigSpec;
    use fandhe_container_plugin::{
        Frame, JsonLinesPeerAuthObserver, RpcTimeout, UdsListener, UdsStream,
    };
    use fandhe_container_plugin_macos::adapter::{
        BackendError, GUEST_STATE_ROOT, MacosBackend, MacosRuntimeAdapter, RelayReport,
    };
    use fandhe_container_plugin_macos::frame_loop::{LoopExit, serve_typed_until};
    use fandhe_container_plugin_macos::startup::{self, RunOutcome, SHARE_ROOT_GUEST_MOUNT};
    use fandhe_container_plugin_macos::sys::install_sigterm_flag;
    use fandhe_container_supervisor::vm_keeper::client::KeeperClient;
    use fandhe_container_supervisor::vm_keeper::protocol::{Reason, Request, Response};

    const KEEPER_FILE: &str = "fandhe-container-vm-keeper";
    const PLUGIN_FILE: &str = "fandhe-container-plugin-macos";
    /// 保持役が自分の pid を追記するファイル（置き場の直下）。
    const PID_FILE: &str = "keeper.pid";
    /// 常駐の plugin が自分の pid を追記するファイル（置き場の直下。vm 用ディレクトリは delete で消えるため）。
    const PLUGIN_PID_FILE: &str = "plugin.pid";
    /// 在る間、保持役は status に 1 回答える直前に socket を消して終わる（[`gone_keeper`]。置き場の直下）。
    const GONE_FILE: &str = "keeper.gone";
    /// 偽のゲストが受けた argv を 1 行ずつ追記するファイル（コンソールログの置き場所の直下）。
    const RELAY_LOG: &str = "relays.log";
    /// CLI の 1 回の呼び出しの期限。CLI 自身の待ちの最長（vm の delete の保持役の終了待ち 80 秒）より長くし、
    /// 遅れたときも CLI の `TIMEOUT` の出力を残す。通常は保持役の起動の期限 10 秒・stop の猶予 10 秒＋SIGKILL 後
    /// 5 秒の内に終わる。
    const CLI_WITHIN: Duration = Duration::from_secs(100);
    /// 保持役の SIGKILL 後に消えるまで待つ期限。
    const GONE_WITHIN: Duration = Duration::from_secs(10);
    const CONFIG: &str = r#"{"ociVersion":"1.2.0","root":{"path":"rootfs","readonly":true},"process":{"user":{"uid":0,"gid":0},"args":["/bin/true"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"}]}}"#;
    const BIND_CONFIG: &str = r#"{"ociVersion":"1.2.0","root":{"path":"rootfs","readonly":true},"process":{"user":{"uid":0,"gid":0},"args":["/bin/true"],"cwd":"/"},"mounts":[{"destination":"/data","type":"bind","source":"/private/tmp","options":["rbind","ro"]}],"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"}]}}"#;

    /// delete の後の state の stderr（Linux の state と同じ op なしの `cli_error`）。
    const NOT_FOUND: &str = r#"{"level":"error","event":"cli_error","code":"NOT_FOUND","message":"container not found"}"#;

    /// bind を含む create の stderr（MSG_BIND_UNSUPPORTED は core が code だけにするため CLI まで届かない）。
    const BIND_REJECTED: &str = r#"{"level":"error","event":"oci_runtime_error","op":"create","code":"UNIMPLEMENTED","message":"plugin backend call failed with UNIMPLEMENTED; the bundle and the registration were kept for delete"}"#;

    /// 同じ ID がもう一方の経路に在るときの create の stderr。
    const OTHER_ISOLATION: &str = r#"{"level":"error","event":"oci_runtime_error","op":"create","code":"ALREADY_EXISTS","message":"the container already exists with another isolation mode"}"#;

    /// CLI の実行ファイルが無いときの stderr（固定の文言）。
    const CLI_MISSING: &str = "keeper_acceptance: FAILED: target/<profile>/fandhe-container is missing; run `cargo build -p fandhe-container-cli` first";

    /// 試験バイナリと同じ profile の CLI の実行ファイル。無ければ `None`。
    /// 試験バイナリは `target/<profile>/deps/` か `target/<profile>/build/<pkg>/<hash>/out/` に置かれる（cargo の版で違う）。
    fn cli_exe(me: &Path) -> Option<PathBuf> {
        let profile = me
            .ancestors()
            .find(|d| d.file_name().is_some_and(|n| n == "deps" || n == "build"))?
            .parent()?;
        let cli = profile.join("fandhe-container");
        cli.is_file().then_some(cli)
    }

    pub fn main() -> ExitCode {
        let exe = std::env::current_exe().expect("current_exe");
        match exe.file_name().and_then(|n| n.to_str()) {
            Some(KEEPER_FILE) => keeper_role(),
            Some(PLUGIN_FILE) => plugin_role(),
            _ => match cli_exe(&exe) {
                Some(cli) => {
                    parent(&cli);
                    ExitCode::SUCCESS
                }
                None => {
                    eprintln!("{CLI_MISSING}");
                    ExitCode::FAILURE
                }
            },
        }
    }

    /// 状態ルート `<置き場>/s` の配下のパス `p` から試験の置き場を返す。
    fn fixture_top(p: &Path) -> Option<&Path> {
        p.ancestors()
            .find(|a| a.file_name().is_some_and(|n| n == "s"))?
            .parent()
    }

    /// 保持役。`--base <base>` から試験の置き場を求めて pid を追記してから本番の入口を呼ぶ（後片付け用）。
    fn keeper_role() -> ExitCode {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        if let Some(i) = args.iter().position(|a| a == "--base")
            && let Some(top) = args.get(i + 1).and_then(|b| fixture_top(Path::new(b)))
        {
            append_line(&top.join(PID_FILE), &std::process::id().to_string());
            if !absent(&top.join(GONE_FILE)) {
                return gone_keeper(Path::new(&args[i + 1]));
            }
        }
        fandhe_container_supervisor::vm_keeper::run_main(args.into_iter())
    }

    /// 起動の確認の後に socket が消える保持役: 最初の要求（status）を受け、socket を消してから答えて終わる。
    /// 答えを受けた CLI の次の接続（中継）は必ず socket の不在で失敗する。
    fn gone_keeper(base: &Path) -> ExitCode {
        let client = KeeperClient::new(base).expect("keeper client");
        let listener = UdsListener::bind(client.socket_path()).expect("bind");
        let io = RpcTimeout::new(Duration::from_secs(5)).expect("timeout");
        let mut s = listener
            .accept(
                Duration::from_secs(10),
                &mut JsonLinesPeerAuthObserver::new(),
            )
            .expect("accept");
        let frame = s.read_frame(io).expect("read");
        assert_eq!(Request::decode(frame.payload()), Ok(Request::Status));
        drop(listener);
        assert!(absent(client.socket_path()), "the socket must be gone");
        let reply = Response {
            reason: Reason::Ok,
            refcount: 0,
            keeper_pid: std::process::id(),
        };
        s.write_frame(&Frame::new(reply.encode()).expect("frame"), io)
            .expect("write");
        ExitCode::SUCCESS
    }

    /// plugin。`main.rs` の手順の順序（引数・置き場所の検証 → SIGTERM → 接続 → 待ち受け → stop_all）だけを写す。
    /// コンソールログの置き場所があれば（保持役の常駐起動）、その直下に pid と空のカーネル・initrd を置く。
    fn plugin_role() -> ExitCode {
        let cfg = match startup::run(std::env::args_os().skip(1)) {
            Ok(RunOutcome::Ready(cfg)) => cfg,
            Ok(_) => return ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {}: {}", e.code().as_str(), e.message());
                return ExitCode::from(2);
            }
        };
        if let Some(dir) = cfg.console_log_dir() {
            startup::check_console_log_dir(dir).expect("console log dir");
        }
        let shares = cfg
            .share_root()
            .map(startup::share_spec)
            .transpose()
            .expect("share root");
        let stop = install_sigterm_flag().expect("sigterm flag");
        let mut stream = UdsStream::connect(
            cfg.socket_path(),
            Duration::from_secs(5),
            &mut JsonLinesPeerAuthObserver::new(),
        )
        .expect("connect");
        let log = cfg.console_log_dir().map(|d| d.join(RELAY_LOG));
        let mut adapter = MacosRuntimeAdapter::new(FakeGuest {
            states: Mutex::new(HashMap::new()),
            log,
        });
        if let Some(shares) = shares {
            adapter = adapter.with_shares(shares);
        }
        if let Some(dir) = cfg.console_log_dir() {
            let top = fixture_top(dir).expect("console log dir under the state root");
            append_line(&top.join(PLUGIN_PID_FILE), &std::process::id().to_string());
            let (kernel, initrd) = (dir.join("boot-kernel"), dir.join("boot-initrd"));
            fs::write(&kernel, b"").expect("kernel");
            fs::write(&initrd, b"").expect("initrd");
            adapter = adapter
                .with_console_log_dir(dir)
                .with_guest_boot(kernel, initrd);
        }
        let outcome = serve_typed_until(&mut stream, &mut adapter, stop);
        let summary = adapter.stop_all();
        match outcome {
            Ok(LoopExit::PeerClosed | LoopExit::ShutdownRequested) if summary.remaining == 0 => {
                ExitCode::SUCCESS
            }
            other => {
                eprintln!(
                    "plugin role ended: {other:?} remaining={}",
                    summary.remaining
                );
                ExitCode::from(4)
            }
        }
    }

    /// VM の起動・停止は常に成功し、ゲスト内 CLI の代わりに ID ごとの状態を持って答える偽のバックエンド。
    struct FakeGuest {
        states: Mutex<HashMap<String, &'static str>>,
        log: Option<PathBuf>,
    }

    impl FakeGuest {
        /// 記録ファイルへ 1 行追記する（置き場所の無い都度起動では何もしない）。
        fn note(&self, line: &str) {
            if let Some(log) = &self.log {
                append_line(log, line);
            }
        }

        /// 受けた操作で状態を進め、終了コードと stdout を返す。知らない操作・順序違いは終了コード 1。
        fn answer(&self, words: &[String]) -> (u8, Vec<u8>) {
            const OPS: [&str; 6] = ["create", "start", "stop", "kill", "delete", "state"];
            let op = words.iter().find(|w| OPS.contains(&w.as_str()));
            let id = words
                .iter()
                .position(|w| w == "--")
                .and_then(|i| words.get(i + 1));
            let (Some(op), Some(id)) = (op, id) else {
                return (1, Vec::new());
            };
            let mut states = self.states.lock().expect("lock");
            let cur = states.get(id).copied();
            match (op.as_str(), cur) {
                ("create", None) => {
                    states.insert(id.clone(), "created");
                }
                ("start", Some("created")) => {
                    states.insert(id.clone(), "running");
                }
                ("stop" | "kill", Some(_)) => {
                    states.insert(id.clone(), "stopped");
                }
                ("delete", Some("created" | "stopped")) => {
                    states.remove(id);
                }
                ("state", Some(s)) => {
                    let line =
                        format!(r#"{{"ociVersion":"1.2.0","id":"{id}","status":"{s}","pid":0}}"#);
                    return (0, line.into_bytes());
                }
                _ => return (1, Vec::new()),
            }
            (0, Vec::new())
        }
    }

    impl MacosBackend for FakeGuest {
        type Handle = u32;

        fn launch(&self, _spec: &VmConfigSpec, _within: Duration) -> Result<u32, BackendError> {
            self.note("launch");
            Ok(1)
        }

        fn stop(&self, _handle: &u32) -> Result<(), BackendError> {
            Ok(())
        }

        fn stop_timeout(&self) -> Duration {
            Duration::from_millis(100)
        }

        fn relay(
            &self,
            _handle: &u32,
            _deadline: Duration,
            argv: &[&[u8]],
        ) -> (RelayReport, Vec<u8>) {
            let words: Vec<String> = argv
                .iter()
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect();
            let (code, out) = self.answer(&words);
            self.note(&format!("{} => {code}", words.join(" ")));
            let report = RelayReport {
                outcome: Ok(ExitStatus::Code(code)),
                elapsed: Duration::ZERO,
            };
            (report, out)
        }
    }

    /// 親の置き場。Drop で保持役を止め、消えたことを期限つきで確かめてからディレクトリを消す。
    struct Fixture {
        /// `/private/tmp` 直下の短い置き場（socket のパス長の上限のため）。bin・状態ルート・bundle を置く。
        top: PathBuf,
        /// plugin の発見の起点（`XDG_DATA_HOME`）を置く信頼できる置き場。
        xdg_top: PathBuf,
    }

    fn mkdir(p: &Path, mode: u32) {
        fs::create_dir(p).expect("mkdir");
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).expect("chmod");
    }

    fn copy_exe(from: &Path, to: &Path) {
        fs::copy(from, to).expect("copy executable");
        fs::set_permissions(to, fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    /// ファイルの行。無ければ空、読めなければ `Err`（pid の読み落としを「消えた」と数えないため）。
    fn read_lines(p: &Path) -> Result<Vec<String>, String> {
        match fs::read_to_string(p) {
            Ok(s) => Ok(s.lines().map(str::to_string).collect()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(format!("read {}: {e}", p.display())),
        }
    }

    /// `p` が無いと確かめられたときだけ `true`（読めない・権限の失敗を「無い」と数えない）。
    fn absent(p: &Path) -> bool {
        match fs::symlink_metadata(p) {
            Ok(_) => false,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => panic!("stat {}: {e}", p.display()),
        }
    }

    /// `line` をファイルへ 1 行追記する。
    fn append_line(p: &Path, line: &str) {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(p)
            .expect("open for append");
        writeln!(f, "{line}").expect("append line");
    }

    impl Fixture {
        fn new(cli: &Path) -> Self {
            let pid = std::process::id();
            let top = PathBuf::from(format!("/private/tmp/fck-{pid}"));
            let temp = fs::canonicalize(std::env::temp_dir()).expect("canonicalize temp_dir");
            let xdg_top = temp.join(format!("fck-xdg-{pid}"));
            for d in [&top, &xdg_top] {
                let _ = fs::remove_dir_all(d);
            }
            let fx = Self { top, xdg_top };
            mkdir(&fx.top, 0o755);
            for (d, mode) in [("bin", 0o755), ("s", 0o700), ("r", 0o700), ("b", 0o755)] {
                mkdir(&fx.top.join(d), mode);
            }
            let plugins = fx.xdg_top.join("xdg/fandhe-container/plugins");
            for d in [
                fx.xdg_top.clone(),
                fx.xdg_top.join("xdg"),
                fx.xdg_top.join("xdg/fandhe-container"),
                plugins.clone(),
            ] {
                mkdir(&d, 0o755);
            }
            let me = std::env::current_exe().expect("current_exe");
            copy_exe(&me, &plugins.join(PLUGIN_FILE));
            let mut shasum = Command::new("/usr/bin/shasum");
            shasum.args(["-a", "256"]).arg(plugins.join(PLUGIN_FILE));
            let out =
                crate::reap::output_within(&mut shasum, Duration::from_secs(30)).expect("shasum");
            assert!(out.status.success(), "shasum failed: {out:?}");
            let hex = String::from_utf8(out.stdout)
                .ok()
                .and_then(|o| o.split_whitespace().next().map(str::to_string))
                .filter(|h| h.len() == 64)
                .expect("shasum output");
            let list = plugins.join("allowed-sha256sums");
            fs::write(&list, format!("{hex}\n")).expect("allowlist");
            fs::set_permissions(&list, fs::Permissions::from_mode(0o644)).expect("chmod");
            copy_exe(&me, &fx.top.join("bin").join(KEEPER_FILE));
            copy_exe(cli, &fx.top.join("bin/fandhe-container"));
            fx
        }

        /// `<置き場>/b/<name>` に bundle（config.json と空の rootfs）を作る。
        fn bundle(&self, name: &str, config: &str) -> PathBuf {
            let b = self.top.join("b").join(name);
            mkdir(&b, 0o755);
            mkdir(&b.join("rootfs"), 0o755);
            fs::write(b.join("config.json"), config).expect("config");
            b
        }

        fn keeper_dir(&self) -> PathBuf {
            self.top.join("s/@vm-keeper/fandhe-container")
        }

        /// CLI の実行ファイルを `--root` つきで期限つきに呼ぶ（環境は発見と runtime directory に要るものだけ）。
        fn cli(&self, args: &[&str]) -> Output {
            let mut cmd = Command::new(self.top.join("bin/fandhe-container"));
            cmd.env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("XDG_DATA_HOME", self.xdg_top.join("xdg"))
                .env("XDG_RUNTIME_DIR", self.top.join("r"))
                .arg("--root")
                .arg(self.top.join("s"))
                .args(args);
            crate::reap::output_within(&mut cmd, CLI_WITHIN)
                .unwrap_or_else(|e| panic!("{args:?}: {e}\n{}", self.diagnostics()))
        }

        /// 失敗時に添える保持役のログ（起動直後用と稼働中の回転ログ `vm-keeper-events*`）と偽のゲストの記録。
        fn diagnostics(&self) -> String {
            let read = |p: &Path| fs::read_to_string(p).unwrap_or_else(|e| format!("<{e}>"));
            let mut logs = vec![self.keeper_dir().join("vm-keeper.log")];
            if let Ok(entries) = fs::read_dir(self.keeper_dir()) {
                let mut events: Vec<PathBuf> = entries
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.starts_with("vm-keeper-events"))
                    })
                    .collect();
                events.sort();
                logs.extend(events);
            }
            logs.push(self.console_dir().join(RELAY_LOG));
            logs.iter()
                .map(|p| format!("--- {} ---\n{}", p.display(), read(p)))
                .collect::<Vec<_>>()
                .join("\n")
        }

        /// 成功（終了コード 0・stderr なし）を確かめ、stdout を返す。
        fn ok(&self, args: &[&str]) -> String {
            let out = self.cli(args);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                out.status.code() == Some(0) && stderr.is_empty(),
                "{args:?}: {:?} stderr={stderr}\n{}",
                out.status,
                self.diagnostics()
            );
            String::from_utf8(out.stdout).expect("utf-8 stdout")
        }

        /// 失敗を確かめる: 終了コード・stdout が空・stderr がちょうど `want` の 1 行。
        fn fails(&self, args: &[&str], exit: i32, want: &str) {
            let out = self.cli(args);
            assert_eq!(
                (
                    out.status.code(),
                    out.stdout.as_slice(),
                    String::from_utf8_lossy(&out.stderr).as_ref()
                ),
                (Some(exit), b"".as_slice(), format!("{want}\n").as_str()),
                "{args:?}\n{}",
                self.diagnostics()
            );
        }

        /// 保持役の pid（追記順）。
        fn keeper_pids(&self) -> Result<Vec<String>, String> {
            read_lines(&self.top.join(PID_FILE))
        }

        /// 保持役と常駐の plugin の pid。
        fn pids(&self) -> Result<Vec<String>, String> {
            let mut pids = self.keeper_pids()?;
            pids.extend(self.plugin_pids()?);
            Ok(pids)
        }

        /// 常駐の plugin の pid（追記順）。
        fn plugin_pids(&self) -> Result<Vec<String>, String> {
            read_lines(&self.top.join(PLUGIN_PID_FILE))
        }

        fn console_dir(&self) -> PathBuf {
            self.keeper_dir().join("vm-default-console")
        }
    }

    const PS: &str = "/bin/ps";

    /// `pid` が試験の写した実行ファイル（保持役・plugin）のプロセスなら `true`（pid の再利用で他を止めないため）。
    /// - `Ok(false)`: 終了コード 0 で別の実行ファイル、または終了コード 1 で出力が空（macOS の ps の「該当なし」）
    /// - `Err`: 期限切れ・それ以外の終了・stderr あり（照会の失敗。消えたとは数えない。REPAIR-12）
    fn is_ours(ps: &Path, pid: &str) -> Result<bool, String> {
        let mut cmd = Command::new(ps);
        cmd.args(["-p", pid, "-o", "comm="]);
        let out = crate::reap::output_within(&mut cmd, Duration::from_secs(5))
            .map_err(|e| format!("ps -p {pid}: {e}"))?;
        let comm = String::from_utf8_lossy(&out.stdout);
        let comm = comm.trim_end();
        match out.status.code() {
            Some(0) if out.stderr.is_empty() => {
                Ok(comm.ends_with(KEEPER_FILE) || comm.ends_with(PLUGIN_FILE))
            }
            Some(1) if comm.is_empty() && out.stderr.is_empty() => Ok(false),
            _ => Err(format!(
                "ps -p {pid}: {:?} stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim_end()
            )),
        }
    }

    /// REPAIR-12: 偽の ps で、照会の失敗（stderr あり・想定外の終了コード）を `Err`、該当なしだけを
    /// `Ok(false)` に分けることを確かめる。
    fn check_ps_classification(dir: &Path) {
        let cases: [(&str, &str, Result<bool, ()>); 4] = [
            ("ps-gone", "exit 1", Ok(false)),
            ("ps-fail", "echo 'ps: boom' >&2; exit 1", Err(())),
            ("ps-code", "exit 2", Err(())),
            ("ps-ours", &format!("echo /x/{KEEPER_FILE}"), Ok(true)),
        ];
        for (name, body, want) in cases {
            let ps = dir.join(name);
            fs::write(&ps, format!("#!/bin/sh\n{body}\n")).expect("fake ps");
            fs::set_permissions(&ps, fs::Permissions::from_mode(0o755)).expect("chmod");
            assert_eq!(is_ours(&ps, "1").map_err(|_| ()), want, "{name}");
        }
        println!("keeper_acceptance: ps failure is not counted as gone ok");
    }

    impl Fixture {
        /// 保持役と常駐の plugin を SIGKILL し、`GONE_WITHIN` の内に消えたと確かめられなかった pid を返す
        /// （`ps` の失敗は残りに数え、理由を stderr へ出す）。保持役は CLI が切り離して起動するため親の子ではなく、
        /// 試験が止めないと残る。
        fn stop_processes(&self) -> Vec<String> {
            let pids = match self.pids() {
                Ok(pids) => pids,
                Err(e) => return vec![format!("<pid files unreadable: {e}>")],
            };
            let ps = Path::new(PS);
            for pid in &pids {
                if is_ours(ps, pid) == Ok(true) {
                    let mut kill = Command::new("/bin/kill");
                    kill.args(["-KILL", pid]);
                    let _ = crate::reap::output_within(&mut kill, Duration::from_secs(5));
                }
            }
            Self::wait_gone(pids)
        }

        /// `pids` が `GONE_WITHIN` の内に消えるのを待ち、消えたと確かめられなかった pid を返す。
        fn wait_gone(pids: Vec<String>) -> Vec<String> {
            let ps = Path::new(PS);
            let deadline = Instant::now() + GONE_WITHIN;
            let mut left = pids;
            loop {
                let mut errors = Vec::new();
                left.retain(|p| {
                    is_ours(ps, p).unwrap_or_else(|e| {
                        errors.push(e);
                        true
                    })
                });
                if left.is_empty() || Instant::now() >= deadline {
                    if !errors.is_empty() {
                        eprintln!("keeper_acceptance: could not check processes: {errors:?}");
                    }
                    return left;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let left = self.stop_processes();
            if !left.is_empty() {
                eprintln!("keeper_acceptance: processes still alive after SIGKILL: {left:?}");
            }
            for d in [&self.top, &self.xdg_top] {
                if let Err(e) = fs::remove_dir_all(d) {
                    eprintln!("keeper_acceptance: failed to remove {}: {e}", d.display());
                }
            }
        }
    }

    /// MAC-4・CLI-1・#2281: CLI の実行ファイルが保持役を 1 回だけ起動して接続し、create→start→stop→delete の各段の後の
    /// state が OCI state の 1 行（bundle は共有ルートの配下）、delete の後は `NOT_FOUND`。偽のゲストへ届いた argv は
    /// 並び・ID・引数が期待と一致する（stop は停止の意図つきの kill と、止まったかの state 1 回）。
    /// bind を含む create は launch の前に `UNIMPLEMENTED`（終了コード 8）で断られ、ゲストへ何も届かない。
    fn parent(cli: &Path) {
        let fx = Fixture::new(cli);
        check_ps_classification(&fx.top);
        let b = fx.bundle("c1", CONFIG);
        let share = fx.keeper_dir().join("vm-default-share");
        let line = |status: &str| {
            format!(
                "{{\"ociVersion\":\"1.3.0\",\"id\":\"c1\",\"status\":\"{status}\",\"bundle\":\"{}\",\"annotations\":{{}}}}\n",
                share.join("c1").display()
            )
        };
        assert_eq!(
            fx.ok(&["create", "--bundle", b.to_str().expect("utf-8"), "c1"]),
            ""
        );
        assert_eq!(fx.ok(&["state", "c1"]), line("created"));
        assert_eq!(fx.ok(&["start", "c1"]), "");
        assert_eq!(fx.ok(&["state", "c1"]), line("running"));
        assert_eq!(fx.ok(&["stop", "c1"]), "");
        assert_eq!(fx.ok(&["state", "c1"]), line("stopped"));
        assert_eq!(fx.ok(&["delete", "c1"]), "");
        fx.fails(&["state", "c1"], 3, NOT_FOUND);
        assert!(
            absent(&share.join("c1")),
            "delete must remove the placed bundle"
        );
        println!("keeper_acceptance: lifecycle through the keeper process ok");

        // c1 と mounts だけが違う。plugin は launch の前に断り、core は plugin の文言を code だけにするため、
        // CLI の文言は保持役の中継の固定文言になる。登録と置いた bundle は delete で片付く。
        let bind = fx.bundle("b1", BIND_CONFIG);
        fx.fails(
            &["create", "--bundle", bind.to_str().expect("utf-8"), "b1"],
            8,
            BIND_REJECTED,
        );
        assert!(
            share.join("b1").is_dir(),
            "the placed bundle is kept for delete"
        );
        fx.fails(&["state", "b1"], 3, NOT_FOUND);
        assert_eq!(fx.ok(&["delete", "b1"]), "");
        assert!(
            absent(&share.join("b1")),
            "delete must remove the kept bundle"
        );
        fx.fails(&["state", "b1"], 3, NOT_FOUND);
        println!("keeper_acceptance: bind mount create rejected ok");

        assert_eq!(
            fx.keeper_pids().map(|p| p.len()),
            Ok(1),
            "the keeper must be spawned once"
        );
        let relays = fs::read_to_string(fx.console_dir().join(RELAY_LOG)).expect("relay log");
        let root = format!("--root {GUEST_STATE_ROOT}");
        let want: Vec<String> = [
            "launch".to_string(),
            format!("{root} create --bundle {SHARE_ROOT_GUEST_MOUNT} -- c1 => 0"),
            format!("{root} state -- c1 => 0"),
            format!("{root} --guest-cgroup start -- c1 => 0"),
            format!("{root} state -- c1 => 0"),
            format!("{root} --guest-signal-only stop --signal 15 -- c1 => 0"),
            format!("{root} state -- c1 => 0"),
            format!("{root} state -- c1 => 0"),
            format!("{root} delete -- c1 => 0"),
        ]
        .into();
        assert_eq!(
            relays.lines().collect::<Vec<_>>(),
            want,
            "{}",
            fx.diagnostics()
        );
        println!("keeper_acceptance: guest relays ok");

        // 保持役は CLI の呼び出しをまたいで常駐し、plugin もその子として生きている。停止は試験の後始末で、
        // 保持役の参照数 0 の猶予での自発的な終了はここでは確かめない（crates/supervisor/tests/vm_keeper.rs）。
        let pids = fx.pids().expect("pid files");
        assert_eq!(pids.len(), 2, "one keeper and one resident plugin");
        for pid in &pids {
            assert_eq!(
                is_ours(Path::new(PS), pid),
                Ok(true),
                "pid {pid} must still be resident"
            );
        }
        assert_eq!(
            fx.stop_processes(),
            Vec::<String>::new(),
            "processes must be gone after SIGKILL"
        );
        println!("keeper_acceptance: keeper and plugin resident and reclaimed ok");
        vm_isolation(&fx);
    }

    /// `--isolation vm` の create が作った vm 用ディレクトリの一覧（`<状態ルート>/@vm-keeper-vm` の直下）。
    fn vm_dirs(fx: &Fixture) -> Vec<PathBuf> {
        let root = fx.top.join("s/@vm-keeper-vm");
        if absent(&root) {
            return Vec::new();
        }
        let mut dirs: Vec<PathBuf> = fs::read_dir(&root)
            .expect("read @vm-keeper-vm")
            .map(|e| e.expect("entry").path())
            .collect();
        dirs.sort();
        dirs
    }

    /// MAC-4・CLI-1・#5437: `--isolation vm` の create は容量 1 の保持役を ID ごとの vm 用ディレクトリに起動し、
    /// start・state・stop・delete もそこへ中継する。delete は保持役の終了を待って vm 用ディレクトリを消す。
    /// 同じ ID をもう一方の経路で create すると `ALREADY_EXISTS`（終了コード 4）で断り、何も作らない。既定の保持役に
    /// 登録だけが残った ID（bundle は無い）も同じ。
    fn vm_isolation(fx: &Fixture) {
        let b = fx.bundle("v1", CONFIG);
        let b_arg = b.to_str().expect("utf-8");
        let spawned = fx.keeper_pids().expect("pid files").len();
        assert_eq!(
            fx.ok(&["create", "--isolation", "vm", "--bundle", b_arg, "v1"]),
            ""
        );
        let dirs = vm_dirs(fx);
        let [dir] = dirs.as_slice() else {
            panic!("one vm directory: {dirs:?}");
        };
        assert_eq!(
            fs::read_to_string(dir.join("container-id")).expect("container-id"),
            "v1"
        );
        let keepers = fx.keeper_pids().expect("pid files");
        assert_eq!(keepers.len(), spawned + 1, "the vm keeper is spawned once");
        let vm_keeper = keepers.last().cloned().expect("vm keeper pid");
        let vm_plugin = fx.plugin_pids().expect("pid files").last().cloned();

        fx.fails(&["create", "--bundle", b_arg, "v1"], 4, OTHER_ISOLATION);
        let share = dir.join("fandhe-container/vm-default-share");
        let line = |status: &str| {
            format!(
                "{{\"ociVersion\":\"1.3.0\",\"id\":\"v1\",\"status\":\"{status}\",\"bundle\":\"{}\",\"annotations\":{{}}}}\n",
                share.join("v1").display()
            )
        };
        assert_eq!(fx.ok(&["state", "v1"]), line("created"));
        assert_eq!(fx.ok(&["start", "v1"]), "");
        assert_eq!(fx.ok(&["state", "v1"]), line("running"));
        assert_eq!(fx.ok(&["stop", "v1"]), "");
        assert_eq!(fx.ok(&["state", "v1"]), line("stopped"));
        let relays = fs::read_to_string(
            dir.join("fandhe-container/vm-default-console")
                .join(RELAY_LOG),
        )
        .expect("vm relay log");
        let root = format!("--root {GUEST_STATE_ROOT}");
        let want: Vec<String> = [
            "launch".to_string(),
            format!("{root} create --bundle {SHARE_ROOT_GUEST_MOUNT} -- v1 => 0"),
            format!("{root} state -- v1 => 0"),
            format!("{root} --guest-cgroup start -- v1 => 0"),
            format!("{root} state -- v1 => 0"),
            format!("{root} --guest-signal-only stop --signal 15 -- v1 => 0"),
            format!("{root} state -- v1 => 0"),
            format!("{root} state -- v1 => 0"),
        ]
        .into();
        assert_eq!(
            relays.lines().collect::<Vec<_>>(),
            want,
            "{}",
            fx.diagnostics()
        );

        assert_eq!(fx.ok(&["delete", "v1"]), "");
        assert!(absent(dir), "delete must remove the vm directory");
        let mut gone = vec![vm_keeper];
        gone.extend(vm_plugin);
        assert_eq!(
            Fixture::wait_gone(gone),
            Vec::<String>::new(),
            "the capacity 1 keeper and its plugin end with the last delete"
        );
        println!("keeper_acceptance: vm isolation lifecycle ok");

        // 既定の delete が bundle を消した後に登録の解除で失敗した状態（登録だけが残る）を、保持役の SIGKILL と
        // bundle の削除で作る。止まった保持役の所属記録から読み、vm の create を断る。
        let r = fx.bundle("r1", CONFIG);
        let r_arg = r.to_str().expect("utf-8");
        assert_eq!(fx.ok(&["create", "--bundle", r_arg, "r1"]), "");
        assert_eq!(fx.stop_processes(), Vec::<String>::new());
        fs::remove_dir_all(fx.keeper_dir().join("vm-default-share/r1")).expect("remove bundle");
        let spawned = fx.keeper_pids().expect("pid files").len();
        fx.fails(
            &["create", "--isolation", "vm", "--bundle", r_arg, "r1"],
            4,
            OTHER_ISOLATION,
        );
        assert_eq!(
            vm_dirs(fx),
            Vec::<PathBuf>::new(),
            "no vm directory is made"
        );
        assert_eq!(
            fx.keeper_pids().expect("pid files").len(),
            spawned,
            "no keeper is spawned"
        );
        println!("keeper_acceptance: id left registered refused ok");

        let m = fx.bundle("m1", CONFIG);
        let m_arg = m.to_str().expect("utf-8");
        assert_eq!(fx.ok(&["create", "--bundle", m_arg, "m1"]), "");
        fx.fails(
            &["create", "--isolation", "vm", "--bundle", m_arg, "m1"],
            4,
            OTHER_ISOLATION,
        );
        assert_eq!(
            vm_dirs(fx),
            Vec::<PathBuf>::new(),
            "no vm directory is made"
        );
        assert_eq!(fx.ok(&["delete", "m1"]), "");
        println!("keeper_acceptance: mixed isolation refused ok");
        case_variants(fx);
        vm_dir_guards(fx);
        vm_limit(fx);
        socket_gone(fx);
    }

    /// IO-5・MAC-4・CLI-1・#5451: 大文字小文字だけ違う ID がどちらの経路に在っても、create は既定の経路どうしと同じ
    /// `ALREADY_EXISTS`（終了コード 4）で断り、vm 用ディレクトリも保持役も増やさない。在る方の delete の後は作れる。
    fn case_variants(fx: &Fixture) {
        let b = fx.bundle("k1", CONFIG);
        let b_arg = b.to_str().expect("utf-8");
        let modes = ["shared-vm", "vm"];
        for exists in modes {
            let create =
                |isolation, id| ["create", "--isolation", isolation, "--bundle", b_arg, id];
            assert_eq!(fx.ok(&create(exists, "k1")), "");
            let (dirs, keepers) = (vm_dirs(fx), fx.keeper_pids().expect("pid files").len());
            for isolation in modes {
                fx.fails(
                    &create(isolation, "K1"),
                    4,
                    r#"{"level":"error","event":"oci_runtime_error","op":"create","code":"ALREADY_EXISTS","message":"a container id differing only in case is already in use"}"#,
                );
            }
            assert_eq!(vm_dirs(fx), dirs, "no vm directory is made");
            assert_eq!(fx.keeper_pids().expect("pid files").len(), keepers);
            assert_eq!(fx.ok(&["delete", "k1"]), "");
            assert_eq!(fx.ok(&create(exists, "K1")), "");
            assert_eq!(fx.ok(&["delete", "K1"]), "");
        }
        println!("keeper_acceptance: case variants refused ok");
    }

    /// MAC-4・SEC-1・CLI-1・#5451: 置き場 `@vm-keeper-vm` を group / other が使えるなら、vm の create は
    /// `PERMISSION_DENIED`（終了コード 6）で何も作らず、0700 に直せば作れる。空の `container-id`（作成途中の
    /// クラッシュの残り）は start が断り（5）、delete が片付ける。
    fn vm_dir_guards(fx: &Fixture) {
        let b = fx.bundle("w1", CONFIG);
        let b_arg = b.to_str().expect("utf-8");
        let create = ["create", "--isolation", "vm", "--bundle", b_arg, "w1"];
        let root = fx.top.join("s/@vm-keeper-vm");
        let chmod = |mode| {
            fs::set_permissions(&root, fs::Permissions::from_mode(mode)).expect("chmod");
        };
        let spawned = fx.keeper_pids().expect("pid files").len();
        chmod(0o755);
        fx.fails(
            &create,
            6,
            r#"{"level":"error","event":"oci_runtime_error","op":"create","code":"PERMISSION_DENIED","message":"@vm-keeper-vm in the state root must not be accessible by group or others; run chmod 700 on it"}"#,
        );
        assert_eq!(vm_dirs(fx), Vec::<PathBuf>::new(), "nothing is made");
        assert_eq!(fx.keeper_pids().expect("pid files").len(), spawned);
        chmod(0o700);
        assert_eq!(fx.ok(&create), "");
        let dirs = vm_dirs(fx);
        let [dir] = dirs.as_slice() else {
            panic!("one vm directory: {dirs:?}");
        };
        assert_eq!(fx.ok(&["delete", "w1"]), "");
        assert!(absent(dir), "delete must remove the vm directory");

        mkdir(dir, 0o700);
        fs::write(dir.join("container-id"), b"").expect("empty container-id");
        fx.fails(
            &["start", "w1"],
            5,
            r#"{"level":"error","event":"oci_runtime_error","op":"start","code":"FAILED_PRECONDITION","message":"the vm directory does not belong to this container"}"#,
        );
        assert_eq!(fx.ok(&["delete", "w1"]), "");
        assert!(absent(dir), "delete must remove the unfinished directory");
        println!("keeper_acceptance: vm directory guards ok");
    }

    /// MAC-4・CLI-1・#5450: vm 用ディレクトリが 16 個なら vm の create は `RESOURCE_EXHAUSTED`（終了コード 10）で、
    /// ディレクトリも保持役も増やさない。1 つ減れば作れる。15 個は保持役の居ない残りで代える。
    fn vm_limit(fx: &Fixture) {
        let b = fx.bundle("n1", CONFIG);
        let b_arg = b.to_str().expect("utf-8");
        let create = |id| ["create", "--isolation", "vm", "--bundle", b_arg, id];
        let root = fx.top.join("s/@vm-keeper-vm");
        let left: Vec<PathBuf> = (0..15).map(|i| root.join(format!("left{i}"))).collect();
        for dir in &left {
            mkdir(dir, 0o700);
        }
        assert_eq!(fx.ok(&create("n1")), "");
        let (dirs, keepers) = (vm_dirs(fx), fx.keeper_pids().expect("pid files").len());
        assert_eq!(dirs.len(), 16);
        fx.fails(
            &create("n2"),
            10,
            r#"{"level":"error","event":"oci_runtime_error","op":"create","code":"RESOURCE_EXHAUSTED","message":"too many containers with --isolation vm; delete one and retry"}"#,
        );
        assert_eq!(vm_dirs(fx), dirs, "no vm directory is made");
        assert_eq!(fx.keeper_pids().expect("pid files").len(), keepers);
        assert_eq!(fx.ok(&["delete", "n1"]), "");
        assert_eq!(fx.ok(&create("n2")), "");
        assert_eq!(fx.ok(&["delete", "n2"]), "");
        for dir in &left {
            fs::remove_dir(dir).expect("remove the leftover");
        }
        println!("keeper_acceptance: vm limit ok");
    }

    /// MAC-4・CLI-1・#5415: 起動の確認の後に保持役の socket が 2 試行とも消えたら、start・kill・delete は
    /// `UNAVAILABLE`（終了コード 9）で、コンテナの `NOT_FOUND`（3）にしない。delete は bundle も登録も残し、
    /// 保持役が戻った後の delete が plugin の `NOT_FOUND` から両方を片付ける。何も無い ID の delete は 3 のまま。
    /// create は登録の前に 1 回消えるだけで同じ `UNAVAILABLE` になり、bundle も登録も残さない（#5636）。
    fn socket_gone(fx: &Fixture) {
        let b = fx.bundle("g1", CONFIG);
        let b_arg = b.to_str().expect("utf-8");
        assert_eq!(fx.ok(&["create", "--bundle", b_arg, "g1"]), "");
        assert_eq!(fx.stop_processes(), Vec::<String>::new());
        let client = KeeperClient::new(&fx.top.join("s/@vm-keeper")).expect("keeper client");
        // 所属記録の行は `<世代 ID> <コンテナ ID>`。
        let members = fx.keeper_dir().join("vm-keeper-default.members");
        let registered = |id: &str| {
            let lines = read_lines(&members).expect("members");
            lines.iter().any(|l| l.ends_with(&format!(" {id}")))
        };
        let placed = client.share_root().join("g1");

        let gone = fx.top.join(GONE_FILE);
        fs::write(&gone, b"").expect("gone file");
        // `spawns` は保持役を起動する回数（中継は 2 試行、create の登録はやり直さない）。
        let unavailable = |op: &str, args: &[&str], spawns: usize| {
            let spawned = fx.keeper_pids().expect("pid files").len();
            fx.fails(
                args,
                9,
                &format!(
                    r#"{{"level":"error","event":"oci_runtime_error","op":"{op}","code":"UNAVAILABLE","message":"the vm keeper is not running"}}"#
                ),
            );
            let now = fx.keeper_pids().expect("pid files").len();
            assert_eq!(now, spawned + spawns, "{op}: spawned keepers");
        };
        for op in ["start", "kill", "delete"] {
            unavailable(op, &[op, "g1"], 2);
            assert!(placed.is_dir() && registered("g1"), "{op} must keep both");
        }
        let b2 = fx.bundle("g2", CONFIG);
        let create = ["create", "--bundle", b2.to_str().expect("utf-8"), "g2"];
        unavailable("create", &create, 1);
        assert!(
            absent(&client.share_root().join("g2")) && !registered("g2"),
            "create must leave neither"
        );
        fs::remove_file(&gone).expect("remove gone file");

        // 残り物が無いので、保持役が戻れば同じ ID で作れる。
        assert_eq!(fx.ok(&create), "");
        assert_eq!(fx.ok(&["delete", "g2"]), "");
        assert_eq!(fx.ok(&["delete", "g1"]), "");
        assert!(absent(&placed) && !registered("g1"), "delete reclaims both");
        fx.fails(
            &["delete", "g1"],
            3,
            r#"{"level":"error","event":"oci_runtime_error","op":"delete","code":"NOT_FOUND","message":"plugin backend call failed with NOT_FOUND"}"#,
        );
        println!("keeper_acceptance: socket gone after ensure is unavailable ok");
    }
}

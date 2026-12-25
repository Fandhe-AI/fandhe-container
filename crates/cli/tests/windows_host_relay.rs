//! Windows 版の cli の本番の入口から隣の補助への中継の結合試験（WIN-1・CLI-1・PLUG-11・REPAIR-12・#4675）。
//!
//! cli の実バイナリを一時ディレクトリへ写し、隣に偽の補助（この試験バイナリ自身の複製）を置いて、
//! 引数・標準入出力・終了コードと、補助が無いときの `FAILED_PRECONDITION`・`setup` がホストで終わることを照合する。
//! 偽の補助は受けた引数を 1 行ずつファイルへ書き、stdin を stdout へ写し、stderr へ固定の行を出して 42 で終わる。
//! 引数に [`CTRL_WAIT`] があれば、Ctrl+Break を受けて離す合図を待ってから 42 で終わる（ERR-2・#5249）。

#[cfg(not(windows))]
fn main() {
    println!("windows_host_relay: skipped (windows only)");
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    windows::main()
}

#[cfg(windows)]
mod windows {
    use std::ffi::OsString;
    use std::io::{Read, Write};
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, ExitCode, Output, Stdio};
    use std::time::{Duration, Instant};

    const HELPER: &str = "fandhe-container-windows-host.exe";
    const ARGS_FILE: &str = "helper-args";
    const HELPER_STDERR: &str = "fake-helper: stderr\n";
    /// Windows の `setup` が stdout へ出す手順（CLI-1・CLI-2）。
    const SETUP_STDOUT: &str = concat!(
        "{\"step\":\"wsl2-enable\",\"requires_admin\":true,\"status\":\"manual\",\"instructions\":\"Requires administrator. In an elevated PowerShell, run wsl --install and reboot (or enable the Virtual Machine Platform and Windows Subsystem for Linux features, reboot, and run wsl --set-default-version 2). Then install a WSL2 distribution and confirm that wsl -l -v shows VERSION 2 and that wsl --version succeeds. fandhe-container does not run these. See docs/setup/windows.md\"}\n",
        "{\"step\":\"developer-mode\",\"requires_admin\":true,\"status\":\"manual\",\"instructions\":\"Requires administrator. Turn on Developer Mode in Settings > System > For developers (Windows 11) or Settings > Update & Security > For developers (Windows 10); it is needed to create symbolic links and widens the local attack surface. fandhe-container does not change it. See docs/setup/windows.md\"}\n",
        "{\"step\":\"wslconfig-virtiofs\",\"requires_admin\":false,\"status\":\"manual\",\"instructions\":\"No administrator needed. In %UserProfile%\\\\.wslconfig, add virtiofs=true under [wsl2] (put comments on their own lines), then run wsl --shutdown so the setting takes effect. fandhe-container does not edit .wslconfig. See docs/setup/windows.md\"}\n"
    );
    /// 使い方の誤りの stderr（ERR-1）。
    const USAGE_STDERR: &str = "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INVALID_ARGUMENT\",\"message\":\"usage: fandhe-container <create|start|stop|kill|delete|list|logs|exec|inspect|state|image|system|network|volume|up|down|setup|doctor>\"}\n";
    /// 子の終了を待つ上限（REPAIR-5）。
    const CHILD_TIMEOUT: Duration = Duration::from_secs(60);
    /// 偽の補助に制御イベントを待たせる引数と、受け渡しの印のファイル（#5249）。
    const CTRL_WAIT: &str = "--fake-ctrl-wait";
    const CTRL_READY: &str = "ctrl-ready";
    const CTRL_GOT: &str = "ctrl-got";
    const CTRL_RELEASE: &str = "ctrl-release";
    /// `CREATE_NEW_PROCESS_GROUP`（winbase.h）。Ctrl+Break を cli と補助のグループだけへ送るため。
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

    pub fn main() -> ExitCode {
        let exe = std::env::current_exe().expect("exe");
        if exe.file_name().is_some_and(|n| n == HELPER) {
            return fake_helper(&exe);
        }
        let dir = scratch();
        let cli = dir.join("fandhe-container.exe");
        std::fs::copy(env!("CARGO_BIN_EXE_fandhe-container"), &cli).expect("copy cli");

        // 補助が無い: 起動せず FAILED_PRECONDITION（5）と固定文言。stdout は空で、状態ルートを作らない（OCI-5・#2428）。
        let state = dir.join("state");
        let out = run(
            &cli,
            &["--root", state.to_str().expect("utf-8"), "list"],
            b"",
        );
        assert_eq!(out.status.code(), Some(5));
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"windows host helper was not found next to the CLI executable\"}\n"
        );
        assert!(out.stdout.is_empty());
        assert!(!state.exists(), "state root must not be created on Windows");
        println!("windows_host_relay: missing helper is FAILED_PRECONDITION ok");

        std::fs::copy(&exe, dir.join(HELPER)).expect("copy fake helper");

        // 引数はそのまま・stdin と stdout は継承・終了コードは補助のもの。使い方の誤りも補助へ渡す。
        let out = run(
            &cli,
            &["--root", "C:\\a b", "list", "*", "--bogus"],
            b"ping\n",
        );
        assert_eq!(out.status.code(), Some(42));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "ping\n");
        assert_eq!(String::from_utf8_lossy(&out.stderr), HELPER_STDERR);
        assert_eq!(
            std::fs::read_to_string(dir.join(ARGS_FILE)).expect("args"),
            "--root\nC:\\a b\nlist\n*\n--bogus\n"
        );
        println!("windows_host_relay: args, stdio and exit code are relayed ok");

        // 以前ホストで断っていた代表例（引数なしの create・image ls）も補助へ渡す。解析はゲスト内の cli が担う。
        for (args, want) in [
            (&["create"][..], "create\n"),
            (&["image", "ls"][..], "image\nls\n"),
            // `--isolation` もホストで断らず、ゲスト内の cli が判定する（#2283・#5439）。
            (
                &["create", "--isolation=vm", "--bundle", "C:\\b", "c1"][..],
                "create\n--isolation=vm\n--bundle\nC:\\b\nc1\n",
            ),
            (
                &["create", "--isolation", "shared-vm", "c1"][..],
                "create\n--isolation\nshared-vm\nc1\n",
            ),
            // `volume` の名前の検査もホストでは行わない（#5921）。
            (&["volume", "rm", "@lock"][..], "volume\nrm\n@lock\n"),
        ] {
            let out = run(&cli, args, b"");
            assert_eq!(out.status.code(), Some(42), "{args:?}");
            assert_eq!(
                std::fs::read_to_string(dir.join(ARGS_FILE)).expect("args"),
                want
            );
        }
        println!("windows_host_relay: former host-side rejections are relayed ok");

        // `setup` はホストで処理し補助を起動しない。手順を stdout へ出し、自動適用は未実装のため 8（CLI-2・#2452）。
        std::fs::remove_file(dir.join(ARGS_FILE)).expect("rm args");
        let out = run(&cli, &["setup"], b"");
        assert_eq!(out.status.code(), Some(8));
        assert_eq!(String::from_utf8_lossy(&out.stdout), SETUP_STDOUT);
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"UNIMPLEMENTED\",\"message\":\"not implemented on this platform\"}\n"
        );
        assert!(
            !dir.join(ARGS_FILE).exists(),
            "helper was started for setup"
        );
        println!("windows_host_relay: setup runs on the host ok");

        // サブコマンドが無い・不明な起動は補助があっても起動せず、ホストで INVALID_ARGUMENT（2）。
        for args in [&[][..], &["no-such-command"][..]] {
            let out = run(&cli, args, b"");
            assert_eq!(out.status.code(), Some(2), "{args:?}");
            assert_eq!(
                String::from_utf8_lossy(&out.stderr),
                USAGE_STDERR,
                "{args:?}"
            );
            assert!(out.stdout.is_empty(), "{args:?}");
            assert!(
                !dir.join(ARGS_FILE).exists(),
                "helper was started for {args:?}"
            );
        }
        println!("windows_host_relay: usage errors run on the host ok");

        ctrl_break_waits_for_helper(&dir, &cli);
        println!("windows_host_relay: ctrl+break waits for the helper exit code ok");

        let _ = std::fs::remove_dir_all(&dir);
        ExitCode::SUCCESS
    }

    /// WIN-1・ERR-2・#5249: cli は Ctrl+Break を受けても終わらず、補助の終了を待ってその終了コード（42）を返す。
    fn ctrl_break_waits_for_helper(dir: &Path, cli: &Path) {
        let mut child = Command::new(cli)
            .args(["list", CTRL_WAIT])
            .creation_flags(CREATE_NEW_PROCESS_GROUP)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn cli");
        // 補助が起動して受け口を足した後（cli は補助を起動する前に足している）に送る。
        wait_for("helper ready", || dir.join(CTRL_READY).exists());
        fandhe_container_cli::console_ctrl_test::send_ctrl_break(child.id())
            .expect("GenerateConsoleCtrlEvent");
        wait_for("helper got ctrl+break", || dir.join(CTRL_GOT).exists());
        assert!(
            child.try_wait().expect("poll").is_none(),
            "cli exited before the helper"
        );
        std::fs::write(dir.join(CTRL_RELEASE), b"").expect("release");
        wait_for("cli exit", || child.try_wait().expect("poll").is_some());
        let out = child.wait_with_output().expect("output");
        assert_eq!(
            out.status.code(),
            Some(42),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
    }

    /// `cond` が真になるまで [`CHILD_TIMEOUT`] を上限に待つ。
    fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
        let limit = Instant::now() + CHILD_TIMEOUT;
        while !cond() {
            assert!(
                Instant::now() < limit,
                "{what} did not happen within {CHILD_TIMEOUT:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// 偽の補助で Ctrl+Break を受けるまで待ち、離す合図の後に 42 で終わる（本物の補助の #4680 を模す）。
    fn fake_helper_ctrl_wait(dir: &Path) -> ExitCode {
        fandhe_container_cli::console_ctrl_test::install().expect("install handler");
        std::fs::write(dir.join(CTRL_READY), b"").expect("ready");
        wait_for("ctrl+break", || {
            fandhe_container_cli::console_ctrl_test::state().received
        });
        std::fs::write(dir.join(CTRL_GOT), b"").expect("got");
        wait_for("release", || dir.join(CTRL_RELEASE).exists());
        ExitCode::from(42)
    }

    /// 偽の補助。引数をファイルへ、stdin を stdout へ写し、固定の stderr の行を出して 42 で終わる。
    fn fake_helper(exe: &Path) -> ExitCode {
        let args: Vec<OsString> = std::env::args_os().skip(1).collect();
        if args.iter().any(|a| a == CTRL_WAIT) {
            return fake_helper_ctrl_wait(exe.parent().expect("dir"));
        }
        let mut lines = String::new();
        for a in &args {
            lines.push_str(&a.to_string_lossy());
            lines.push('\n');
        }
        let dir = exe.parent().expect("dir");
        std::fs::write(dir.join(ARGS_FILE), lines).expect("write args");
        let mut input = Vec::new();
        std::io::stdin().read_to_end(&mut input).expect("stdin");
        std::io::stdout().write_all(&input).expect("stdout");
        eprint!("{HELPER_STDERR}");
        ExitCode::from(42)
    }

    fn scratch() -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("fc-cli-4675-{}-{nanos}", std::process::id()));
        std::fs::create_dir(&dir).expect("mkdir");
        dir
    }

    /// `cli` を起動して `input` を stdin へ渡し、期限内に終わらせて出力を集める。
    fn run(cli: &Path, args: &[&str], input: &[u8]) -> Output {
        let mut child = Command::new(cli)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn cli");
        let mut stdin = child.stdin.take().expect("stdin");
        stdin.write_all(input).expect("write stdin");
        drop(stdin);
        let limit = Instant::now() + CHILD_TIMEOUT;
        while child.try_wait().expect("poll").is_none() {
            if Instant::now() >= limit {
                let _ = child.kill();
                panic!("cli did not exit within {CHILD_TIMEOUT:?}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        child.wait_with_output().expect("output")
    }
}

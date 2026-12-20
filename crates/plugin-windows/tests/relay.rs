//! 起動役の中継の結合試験（WIN-1・ERR-1・ERR-2・REPAIR-5・REPAIR-12。#4674）。
//!
//! 本ファイルの試験バイナリが 3 役を兼ねる（`harness = false`）。
//! - 偽 `wsl.exe`: 自身を `wsl(.exe)` の名前で複製したもの。受けた argv・stdin を写し、指定の終了コードで終わる。
//!   検出（`--version`・`-l -v`）には同じディレクトリの `scenario` ファイルの名前で、ゲスト内 CLI の
//!   `--version` には `guest-version` ファイルの名前（無ければ一致）で応える
//! - runner: `--relay-runner` で `exec_in_guest_with_program` と `finish` を、`--host-runner` で
//!   起動役の main と同じ `run` を偽 `wsl.exe` へ向けて通し、その終了コードで終わる。
//!   共有の準備・解除・回収は呼ばれた順に `share-log` へ書くだけ（本体の試験は platform-windows の wsl2_mount）
//!   割り込みの場面は Ctrl+C の受け口を登録し、中継の開始から 200ms 後に印を立て、立てたことを
//!   偽 `wsl.exe` のディレクトリの `raised` ファイルで知らせる（実際のイベントは #4688）
//! - driver: 上の 2 つを子プロセスで起動して具体値で照合する
//!
//! 本物の `wsl.exe` は使わない（実機の確認は #4688）。

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use fandhe_container_platform_windows::instrument::{
    WinOpKind, WinOpOutcome, WinOpRecorder, WinOpSample, WinWarning,
};
use fandhe_container_platform_windows::wsl2::test_support::{
    exec_in_guest_with_program, probe_with_program, query_guest_with_program,
};
use fandhe_container_platform_windows::wsl2::{
    DistroName, GuestOutput, LaunchRequest, MAX_RELAY_TIMEOUT, MSG_OWNER_LOCK_BUSY, MountError,
    MountName, OwnerId, RelayInterrupt, WINDOWS_HOST_RELAY_ENV, Wsl2Error, Wsl2ErrorCode,
    Wsl2Status, wsl_exe_path,
};
use fandhe_container_platform_windows::wslconfig::{self, WslConfig};
use fandhe_container_plugin_windows::{
    GUEST_CLI, GuestVersion, INTERRUPTED, PathArgError, StderrJsonRecorder, Wsl, check_path_args,
    finish, install_interrupt_relay, run,
};

#[path = "../../core/tests/support/reap.rs"]
mod reap;

const MARKER: &str = "fake-wsl-called";
/// 割り込みの場面で、中継の開始から印を立てるまでの時間。
const RAISE_AFTER: Duration = Duration::from_millis(200);
/// 割り込みの印を立てた後に runner が作るファイル（偽 `wsl.exe` の `exit-after-raise` が待つ）。
const RAISED: &str = "raised";
#[cfg(windows)]
const READY: &str = "hold-ready";
#[cfg(windows)]
const HELD: &str = "held.lock";

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let exe = std::env::current_exe().expect("current_exe");
    match args.get(1).and_then(|a| a.to_str()) {
        Some("--hold") => hold(&exe),
        _ if exe.file_stem().is_some_and(|s| s == "wsl") => fake_wsl(&exe, &args[1..]),
        Some("--relay-runner") => runner(&args[2..]),
        Some("--host-runner") => host_runner(&args[2..]),
        Some("--resolve") => {
            match wsl_exe_path() {
                Ok(p) => println!("path:{}", p.display()),
                Err(e) => println!("err:{}", e.code().as_str()),
            }
            ExitCode::SUCCESS
        }
        _ => {
            driver();
            println!("relay: all scenarios ok");
            ExitCode::SUCCESS
        }
    }
}

const VERSION: &str = "WSL version: 2.1.5.0\r\nKernel version: 5.15.146.1-2\r\n";
const LIST_HEAD: &str = "  NAME      STATE      VERSION\r\n";

/// 検出の場面ごとの `-l -v` の出力と終了コード。
fn scenario_list(name: &str) -> (String, u8) {
    let rows = match name {
        "none" => {
            return (
                "Windows Subsystem for Linux has no installed distributions.\r\n\
                 Error code: Wsl/WSL_E_DEFAULT_DISTRO_NOT_FOUND\r\n"
                    .into(),
                1,
            );
        }
        "v1-only" => "* Legacy    Running    1\r\n  Old    Stopped    1\r\n",
        "unusable" => "* Ubuntu    Installing    2\r\n  Debian    Converting    2\r\n",
        "default-v1" => "* Legacy    Running    1\r\n  Ubuntu    Running    2\r\n",
        "default-ok" | "slow" => {
            "  Legacy    Running    1\r\n  Debian    Running    2\r\n* Ubuntu    Stopped    2\r\n"
        }
        _ => return (String::new(), 110),
    };
    (format!("{LIST_HEAD}{rows}"), 0)
}

/// 偽 `wsl.exe`。検出（`--version`・`-l -v`）と `-d Ubuntu --exec <GUEST_CLI> <mode> ...` を受ける。
fn fake_wsl(exe: &Path, args: &[OsString]) -> ExitCode {
    let dir = exe.parent().expect("fake dir");
    let a: Vec<&str> = args.iter().map(|a| a.to_str().expect("utf-8")).collect();
    let scenario = fs::read_to_string(dir.join("scenario")).unwrap_or_default();
    match a.as_slice() {
        ["--version"] if scenario == "slow" => {
            let _holder = spawn_holder(exe, dir);
            std::thread::sleep(Duration::from_secs(60));
            return ExitCode::SUCCESS;
        }
        ["--version"] if scenario == "old-wsl" => {
            print!("Invalid command line option: --version\r\n");
            return ExitCode::from(1);
        }
        ["--version"] => {
            print!("{VERSION}");
            return ExitCode::SUCCESS;
        }
        ["-l", "-v"] => {
            let (out, code) = scenario_list(&scenario);
            print!("{out}");
            return ExitCode::from(code);
        }
        ["-d", "Ubuntu", "--exec", guest, "--version"] if *guest == GUEST_CLI => {
            return guest_version(exe, dir);
        }
        // 実効の状態ルート: `--root` があればその値、無ければ `/s`（省略と明示が同じ実効ルートを指す場面）。
        ["-d", "Ubuntu", "--exec", guest, q @ ..]
            if *guest == GUEST_CLI && q.ends_with(&["system", "state-root"]) =>
        {
            let root = match q {
                ["--root", r, ..] => r,
                _ => "/s",
            };
            println!("{root}");
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    fs::write(dir.join(MARKER), b"1").expect("marker");
    let [d, distro, exec, guest, rest @ ..] = a.as_slice() else {
        eprintln!("fake: short argv {a:?}");
        return ExitCode::from(100);
    };
    if (*d, *distro, *exec, *guest) != ("-d", "Ubuntu", "--exec", GUEST_CLI) {
        eprintln!("fake: unexpected prefix {a:?}");
        return ExitCode::from(101);
    }
    match rest {
        ["echo", items @ ..] => {
            for i in items {
                println!("arg:{i}");
            }
            let mut input = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).expect("stdin");
            print!("stdin:{input}");
            ExitCode::SUCCESS
        }
        ["exit", n] => ExitCode::from(n.parse::<u8>().expect("exit code")),
        // 中継が wsl.exe へ渡した印と `WSLENV` を写す（#5439）。
        ["env"] => {
            for k in [WINDOWS_HOST_RELAY_ENV, "WSLENV"] {
                println!("{k}={}", std::env::var(k).unwrap_or_default());
            }
            ExitCode::SUCCESS
        }
        // 共有の場面: 受けた引数を写し、`guest-exit` の終了コード（無ければ 0）で終わる（`--root` は写さない）。
        [sub @ ("create" | "delete"), items @ ..] | ["--root", _, sub @ "delete", items @ ..] => {
            println!("{sub}");
            for i in items {
                println!("arg:{i}");
            }
            let code = fs::read_to_string(dir.join("guest-exit")).unwrap_or_default();
            ExitCode::from(code.parse::<u8>().unwrap_or(0))
        }
        // コンテナの有無の問い合わせ。`state-exit`（無ければ 3）で終わる。ゲストと同じく、`--` の無い
        // `-` 始まりの ID はオプションとして 2 で断る。
        ["state", id] if id.starts_with('-') => ExitCode::from(2),
        ["state", "--", "c1" | "-c1"] => {
            let code = fs::read_to_string(dir.join("state-exit")).unwrap_or_default();
            ExitCode::from(code.parse::<u8>().unwrap_or(3))
        }
        // 印が立ってから終わる。印の前に終わって割り込みの後の場面を素通りしないため。
        ["exit-after-raise", n] => {
            let until = Instant::now() + Duration::from_secs(20);
            while !dir.join(RAISED).exists() {
                if Instant::now() >= until {
                    return ExitCode::from(106);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            ExitCode::from(n.parse::<u8>().expect("exit code"))
        }
        ["sleep"] => {
            // 孫は回収しない（Job の回収を観測するため、偽 wsl.exe ごと止められる前提）。
            let _holder = spawn_holder(exe, dir);
            std::thread::sleep(Duration::from_secs(60));
            ExitCode::SUCCESS
        }
        _ => ExitCode::from(102),
    }
}

/// ゲスト内 CLI の `--version` の応答。`guest-version` の名前で、一致・不一致・形の崩れ・古い CLI・遅延を返す。
fn guest_version(exe: &Path, dir: &Path) -> ExitCode {
    let mode = fs::read_to_string(dir.join("guest-version")).unwrap_or_default();
    match mode.as_str() {
        "" | "match" => println!("{}", GuestVersion::host()),
        "mismatch" => {
            println!(
                "{}",
                GuestVersion::host()
                    .to_string()
                    .replace("\"version\":\"", "\"version\":\"9.")
            );
        }
        "garbage" => println!("{GARBAGE}"),
        "big" => print!("{}", "x".repeat(8 * 1024)),
        // 版の口を持たない CLI は使い方の誤り（2）で、stdout は空。
        "old" => {
            eprintln!("usage: fandhe-container <command>");
            return ExitCode::from(2);
        }
        "slow" => {
            let _holder = spawn_holder(exe, dir);
            std::thread::sleep(Duration::from_secs(60));
        }
        _ => return ExitCode::from(105),
    }
    ExitCode::SUCCESS
}

/// 形の崩れの場面でゲストが出す文字列（起動役の stderr に載らないことを照合する）。
const GARBAGE: &str = "secret-guest-output-4683 /home/someone";

/// Windows だけ: 排他で開いたファイルを握り続ける孫を起動し、握ったことを待つ（Job による回収の観測点）。
#[cfg(windows)]
fn spawn_holder(exe: &Path, dir: &Path) -> Option<std::process::Child> {
    let child = Command::new(exe)
        .arg("--hold")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn holder");
    let until = Instant::now() + Duration::from_secs(20);
    while !dir.join(READY).exists() {
        assert!(Instant::now() < until, "holder did not get ready");
        std::thread::sleep(Duration::from_millis(10));
    }
    Some(child)
}

#[cfg(not(windows))]
fn spawn_holder(_exe: &Path, _dir: &Path) -> Option<std::process::Child> {
    None
}

#[cfg(windows)]
fn hold(exe: &Path) -> ExitCode {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = exe.parent().expect("dir");
    let _f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .share_mode(0)
        .open(dir.join(HELD))
        .expect("open exclusively");
    fs::write(dir.join(READY), b"1").expect("ready");
    std::thread::sleep(Duration::from_secs(60));
    ExitCode::SUCCESS
}

#[cfg(not(windows))]
fn hold(_exe: &Path) -> ExitCode {
    ExitCode::from(103)
}

/// `--relay-runner <fake> <timeout_ms|max> <grace_ms|-> -- <args...>`。`-` は割り込みなし。
fn runner(args: &[OsString]) -> ExitCode {
    let [fake, timeout, grace, sep, rest @ ..] = args else {
        return ExitCode::from(104);
    };
    assert_eq!(sep, "--");
    let timeout = match timeout.to_str() {
        Some("max") => MAX_RELAY_TIMEOUT,
        Some(ms) => Duration::from_millis(ms.parse().expect("ms")),
        None => panic!("timeout"),
    };
    let interrupt = match grace.to_str() {
        Some("-") => None,
        Some(ms) => {
            // 本番と同じ受け口を登録し、子の実行中に印を立てる（ハンドラの呼び出しの代わり）。
            install_interrupt_relay().expect("install interrupt relay");
            let raised = Path::new(fake).parent().expect("fake dir").join(RAISED);
            let _ = fs::remove_file(&raised);
            std::thread::spawn(move || {
                std::thread::sleep(RAISE_AFTER);
                INTERRUPTED.store(true, std::sync::atomic::Ordering::SeqCst);
                fs::write(&raised, b"1").expect("raised");
            });
            let grace = Duration::from_millis(ms.parse().expect("grace ms"));
            Some(RelayInterrupt::new(&INTERRUPTED, grace))
        }
        None => panic!("grace"),
    };
    let distro = DistroName::parse("Ubuntu").expect("distro");
    let r = exec_in_guest_with_program(
        Path::new(fake),
        &distro,
        GUEST_CLI,
        rest,
        timeout,
        interrupt,
        &StderrJsonRecorder,
    );
    ExitCode::from(finish(r))
}

/// 偽 `wsl.exe` と指定の `.wslconfig` へ向けた [`Wsl`]。それ以外は本番の [`SystemWsl`] と同じ関数を使う。
///
/// 検出と版の照合の期限は `run` の値ではなく `probe` を使う（期限切れの場面を短く保つため）。
///
/// [`SystemWsl`]: fandhe_container_plugin_windows::SystemWsl
struct FakeWsl<'a> {
    program: &'a Path,
    probe: Duration,
    cfg: &'a Path,
}

impl Wsl for FakeWsl<'_> {
    fn resolve(&self) -> Result<(), Wsl2Error> {
        if self.program.is_file() {
            Ok(())
        } else {
            Err(Wsl2Error::new(
                Wsl2ErrorCode::NotFound,
                "wsl.exe was not found",
            ))
        }
    }

    fn probe(&self, _timeout: Duration) -> Result<Wsl2Status, Wsl2Error> {
        probe_with_program(self.program, self.probe)
    }

    fn wslconfig(&self) -> Result<Option<WslConfig>, Wsl2Error> {
        wslconfig::load_with_recorder(self.cfg, &StderrJsonRecorder)
    }

    fn guest_query(
        &self,
        distro: &DistroName,
        guest: &str,
        args: &[&str],
        _timeout: Duration,
    ) -> Result<GuestOutput, Wsl2Error> {
        query_guest_with_program(self.program, distro, guest, args, self.probe)
    }

    fn relay(
        &self,
        distro: &DistroName,
        guest: &str,
        args: &[OsString],
        timeout: Duration,
        interrupt: Option<RelayInterrupt<'_>>,
    ) -> Result<Option<i32>, Wsl2Error> {
        exec_in_guest_with_program(
            self.program,
            distro,
            guest,
            args,
            timeout,
            interrupt,
            &StderrJsonRecorder,
        )
    }

    type Lock = ();

    /// `lock-busy` があれば別の起動役が持つ場面として期限切れを返す（ロックの本体の試験は
    /// platform-windows の wsl2_owner_lock）。取れたら `share-log` へ書く。
    fn lock_owner(&self, owner: &OwnerId, _: Duration) -> Result<(), Wsl2Error> {
        if self.program.with_file_name("lock-busy").exists() {
            return Err(Wsl2Error::new(Wsl2ErrorCode::Timeout, MSG_OWNER_LOCK_BUSY));
        }
        self.share_log(&format!("lock {}", owner.as_str()));
        Ok(())
    }

    type Prepared = String;

    /// 共有ごとに名前・共有元・共有先を `share-log` へ書く。`prepare-collide` があれば、共有名が別の
    /// コンテナで使われているときの platform-windows の拒否（`INVALID_ARGUMENT`）を返す（判定の本体の
    /// 試験は platform-windows の wsl2_mount）。
    fn prepare(&self, req: &LaunchRequest, _: Duration) -> Result<String, MountError> {
        let mounts: Vec<_> = req
            .mounts()
            .iter()
            .map(|m| format!("{} {} {}", m.name.as_str(), m.host.as_str(), m.guest_path()))
            .collect();
        let owner = req.owner().map_or("-", OwnerId::as_str);
        let line = format!(
            "prepare {} {owner} {}",
            req.distro().as_str(),
            mounts.join(",")
        );
        self.share_log(&line);
        // 文言に `wsl.exe` の出力が混じった失敗。起動役は文言を出さず固定の英文だけを出す。
        if self.program.with_file_name("prepare-fail").exists() {
            return Err(Wsl2Error::new(Wsl2ErrorCode::FailedPrecondition, LEAK).into());
        }
        if self.program.with_file_name("prepare-collide").exists() {
            return Err(Wsl2Error::new(
                Wsl2ErrorCode::InvalidArgument,
                "the shared mount name is used by another container",
            )
            .into());
        }
        Ok(line)
    }

    fn release(&self, prepared: &String, _: Duration) -> Result<(), MountError> {
        self.share_log(&format!("release <{prepared}>"));
        Ok(())
    }

    fn release_container(
        &self,
        distro: &DistroName,
        owner: &OwnerId,
        _: Duration,
    ) -> Result<(), MountError> {
        self.share_log(&format!(
            "release_container {} {}",
            distro.as_str(),
            owner.as_str()
        ));
        Ok(())
    }
}

impl FakeWsl<'_> {
    fn share_log(&self, line: &str) {
        let path = self.program.parent().expect("fake dir").join("share-log");
        let mut log = fs::read_to_string(&path).unwrap_or_default();
        log.push_str(line);
        log.push('\n');
        fs::write(path, log).expect("share-log");
    }
}

/// 出力に出してはいけない `wsl.exe` の出力の抜粋の代わり。
const LEAK: &str = "wsl-output-excerpt-must-not-leak";

/// `--host-runner <fake> <probe_ms> <.wslconfig のパス> -- <起動役の引数>...`。起動役の main と同じ `run` を通す。
fn host_runner(args: &[OsString]) -> ExitCode {
    let [fake, probe, cfg, sep, rest @ ..] = args else {
        return ExitCode::from(104);
    };
    assert_eq!(sep, "--");
    let ms = probe.to_str().expect("probe").parse().expect("ms");
    let wsl = FakeWsl {
        program: Path::new(fake),
        probe: Duration::from_millis(ms),
        cfg: Path::new(cfg),
    };
    ExitCode::from(run(rest, &wsl))
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    elapsed: Duration,
}

fn fake_in(root: &Path, name: &str) -> PathBuf {
    let dir = root.join(name);
    fs::create_dir_all(&dir).expect("mkdir");
    let dst = dir.join(format!("wsl{}", std::env::consts::EXE_SUFFIX));
    fs::copy(std::env::current_exe().expect("exe"), &dst).expect("copy fake");
    dst
}

/// 子を stdin・stdout・stderr をファイルにして起動し、期限つきで待つ。
fn run_child(cmd: &mut Command, root: &Path, tag: &str, stdin: &str) -> Run {
    let (i, o, e) = (
        root.join(format!("{tag}.in")),
        root.join(format!("{tag}.out")),
        root.join(format!("{tag}.err")),
    );
    fs::write(&i, stdin).expect("stdin file");
    let start = Instant::now();
    let mut child = cmd
        .stdin(fs::File::open(&i).expect("open stdin"))
        .stdout(fs::File::create(&o).expect("stdout"))
        .stderr(fs::File::create(&e).expect("stderr"))
        .spawn()
        .expect("spawn");
    let status = match reap::wait_within(&mut child, reap::reap_within()) {
        Ok(s) => s,
        Err(msg) => {
            reap::reap_or_report(&mut child, reap::reap_within());
            panic!("{tag}: {msg}");
        }
    };
    Run {
        code: status.code(),
        stdout: fs::read_to_string(&o).expect("read stdout"),
        stderr: fs::read_to_string(&e).expect("read stderr"),
        elapsed: start.elapsed(),
    }
}

fn runner_cmd(fake: &Path, timeout: &str, args: &[&str]) -> Command {
    runner_cmd_grace(fake, timeout, "-", args)
}

fn runner_cmd_grace(fake: &Path, timeout: &str, grace: &str, args: &[&str]) -> Command {
    let mut c = Command::new(std::env::current_exe().expect("exe"));
    c.arg("--relay-runner")
        .arg(fake)
        .arg(timeout)
        .arg(grace)
        .arg("--")
        .args(args);
    c
}

/// 中継 1 回の記録行（REPAIR-4）を取り除いた残りを返す。記録行は種別・結果・数値だけを持つ。
fn strip_op_line<'a>(stderr: &'a str, outcome: &str) -> &'a str {
    strip_kind_line(stderr, "wsl2.guest_relay", outcome)
}

/// 種別 `kind` の記録行 1 行を先頭から取り除いた残りを返す。
fn strip_kind_line<'a>(stderr: &'a str, kind: &str, outcome: &str) -> &'a str {
    let head = format!(
        "{{\"event\":\"win.op\",\"kind\":\"{kind}\",\"outcome\":\"{outcome}\",\"latency_us\":"
    );
    let rest = stderr
        .strip_prefix(&head)
        .unwrap_or_else(|| panic!("no op line: {stderr}"));
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    assert!(digits > 0, "{stderr}");
    rest[digits..]
        .strip_prefix("}\n")
        .unwrap_or_else(|| panic!("bad op line: {stderr}"))
}

/// 記録行 `(種別, 結果)` を先頭から順に取り除いた残りを返す。
fn strip_lines<'a>(stderr: &'a str, lines: &[(&str, &str)]) -> &'a str {
    lines.iter().fold(stderr, |rest, (kind, outcome)| {
        strip_kind_line(rest, kind, outcome)
    })
}

/// 記録を (種別, 結果) の列で残す記録先。
#[derive(Default)]
struct Collect(std::sync::Mutex<Vec<(WinOpKind, WinOpOutcome)>>);

impl WinOpRecorder for Collect {
    fn record_win_op(&self, s: &WinOpSample) {
        self.0.lock().expect("lock").push((s.kind(), s.outcome()));
    }

    fn record_win_warning(&self, _w: &WinWarning) {}
}

fn line(code: &str, message: &str) -> String {
    format!("{{\"source\":\"host-launcher\",\"code\":\"{code}\",\"message\":\"{message}\"}}\n")
}

fn driver() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("relay-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("root");
    let fake = fake_in(&root, "fake");
    let root_str = root.to_string_lossy().into_owned();

    // 引数の往復と stdin の継承（WIN-1）。シェルの特殊文字もそのまま届く。
    let items = [
        "a\\b",
        "'x'",
        "%PATH%",
        "^&|<>",
        "--name=web-1",
        "$HOME",
        "C:\\tmp",
    ];
    let mut args = vec!["echo"];
    args.extend(items);
    let r = run_child(
        &mut runner_cmd(&fake, "10000", &args),
        &root,
        "echo",
        "hello-stdin\n",
    );
    let want: String = items.iter().map(|i| format!("arg:{i}\n")).collect();
    assert_eq!(
        (
            r.code,
            r.stdout.as_str(),
            strip_op_line(&r.stderr, "success")
        ),
        (Some(0), format!("{want}stdin:hello-stdin\n").as_str(), "")
    );
    assert!(!r.stderr.contains("hello") && !r.stderr.contains("%PATH%"));
    println!("relay: argument round trip ok");

    // ゲストの cli への印（WIN-1・#5439）。既存の `WSLENV` は消さず後ろに足す。
    for (tag, before, want) in [
        ("env-none", None, String::new()),
        ("env-kept", Some("FOO/p:BAR"), "FOO/p:BAR:".to_owned()),
    ] {
        let mut cmd = runner_cmd(&fake, "10000", &["env"]);
        cmd.env_remove(WINDOWS_HOST_RELAY_ENV);
        match before {
            Some(v) => cmd.env("WSLENV", v),
            None => cmd.env_remove("WSLENV"),
        };
        let r = run_child(&mut cmd, &root, tag, "");
        assert_eq!(
            (r.code, r.stdout),
            (
                Some(0),
                format!("{WINDOWS_HOST_RELAY_ENV}=1\nWSLENV={want}{WINDOWS_HOST_RELAY_ENV}/u\n")
            ),
            "{tag}"
        );
    }
    println!("relay: guest marker in WSLENV ok");

    // ゲストの終了コードの写し（ERR-2）。表の最大の期限でも同じ。0 以外でも中継は成功として記録する。
    for (code, timeout) in [(0, "10000"), (3, "10000"), (255, "10000"), (3, "max")] {
        let n = code.to_string();
        let r = run_child(
            &mut runner_cmd(&fake, timeout, &["exit", &n]),
            &root,
            &format!("exit{code}"),
            "",
        );
        assert_eq!(
            (r.code, strip_op_line(&r.stderr, "success")),
            (Some(code), ""),
            "exit {code}"
        );
    }
    println!("relay: exit codes 0 3 255 ok");

    // 期限切れは TIMEOUT（7）。Windows では孫が握った排他ファイルが Job の回収で開けるようになる（REPAIR-5）。
    let r = run_child(
        &mut runner_cmd(&fake, "2000", &["sleep"]),
        &root,
        "sleep",
        "",
    );
    assert_eq!(r.code, Some(7));
    assert_eq!(
        strip_op_line(&r.stderr, "failure"),
        line(
            "TIMEOUT",
            "the WSL2 guest command did not finish before the deadline"
        )
    );
    assert!(
        r.elapsed < Duration::from_secs(30),
        "elapsed {:?}",
        r.elapsed
    );
    assert!(!r.stderr.contains(&root_str));
    #[cfg(windows)]
    assert_grandchild_reclaimed(fake.parent().expect("dir"));
    println!("relay: timeout and reclamation ok");

    // Ctrl+C の後も起動役は終わらず、猶予を過ぎたら Job で回収して TIMEOUT（7）（WIN-1・ERR-2）。
    let r = run_child(
        &mut runner_cmd_grace(&fake, "max", "1500", &["sleep"]),
        &root,
        "interrupt-sleep",
        "",
    );
    assert_eq!(r.code, Some(7));
    assert_eq!(
        strip_op_line(&r.stderr, "failure"),
        line(
            "TIMEOUT",
            "the WSL2 guest command did not finish before the deadline"
        )
    );
    assert!(
        r.elapsed >= RAISE_AFTER + Duration::from_millis(1500)
            && r.elapsed < Duration::from_secs(30),
        "elapsed {:?}",
        r.elapsed
    );
    #[cfg(windows)]
    assert_grandchild_reclaimed(fake.parent().expect("dir"));
    // 猶予は元の期限を延ばさない（期限 500ms・猶予 10 秒でも 500ms 側で止まる）。
    let r = run_child(
        &mut runner_cmd_grace(&fake, "500", "10000", &["sleep"]),
        &root,
        "interrupt-no-extend",
        "",
    );
    assert_eq!(r.code, Some(7));
    assert!(
        r.elapsed >= Duration::from_millis(500) && r.elapsed < Duration::from_secs(8),
        "elapsed {:?}",
        r.elapsed
    );
    // 猶予の内に終われば、ゲストの終了コードをそのまま返す。ゲストは印が立ってから終わる。
    let r = run_child(
        &mut runner_cmd_grace(&fake, "max", "10000", &["exit-after-raise", "3"]),
        &root,
        "interrupt-exit3",
        "",
    );
    assert_eq!((r.code, strip_op_line(&r.stderr, "success")), (Some(3), ""));
    assert!(
        r.elapsed >= RAISE_AFTER && r.elapsed < Duration::from_secs(8),
        "elapsed {:?}",
        r.elapsed
    );
    println!("relay: interrupt grace and reclamation ok");

    // NUL・空白・引用符・非 ASCII・空は wsl.exe を起動せずに INVALID_ARGUMENT（2）。
    let dir = fake.parent().expect("dir");
    let _ = fs::remove_file(dir.join(MARKER));
    let distro = DistroName::parse("Ubuntu").expect("distro");
    let echo = |bad: &OsString| vec![OsString::from("echo"), bad.clone()];
    let mut cases: Vec<(Vec<OsString>, Duration)> = bad_args()
        .iter()
        .map(|b| (echo(b), Duration::from_secs(10)))
        .collect();
    // 1 つずつは上限内でも、コマンドライン全体が 32767 字を超える。
    cases.push((
        vec![OsString::from("x".repeat(4096)); 8],
        Duration::from_secs(10),
    ));
    // 期限は 1ms〜24 時間。`Instant` に足せない値でも panic しない。
    let ok = vec![OsString::from("echo")];
    for t in [
        Duration::ZERO,
        MAX_RELAY_TIMEOUT + Duration::from_millis(1),
        Duration::MAX,
    ] {
        cases.push((ok.clone(), t));
    }
    for (args, timeout) in &cases {
        let rec = Collect::default();
        let e = exec_in_guest_with_program(&fake, &distro, GUEST_CLI, args, *timeout, None, &rec)
            .expect_err("rejected");
        assert_eq!(e.code(), Wsl2ErrorCode::InvalidArgument, "{timeout:?}");
        assert!(!e.message().contains(&root_str));
        assert_eq!(
            *rec.0.lock().expect("lock"),
            vec![(WinOpKind::Wsl2GuestRelay, WinOpOutcome::Failure)]
        );
    }
    assert!(!dir.join(MARKER).exists(), "fake wsl.exe was started");
    let r = run_child(
        Command::new(env!("CARGO_BIN_EXE_fandhe-container-windows-host")).args(["create", "a b"]),
        &root,
        "host-bad",
        "",
    );
    assert_eq!(r.code, Some(2));
    assert_eq!(
        r.stderr,
        line(
            "INVALID_ARGUMENT",
            "arguments must be non-empty printable ASCII without spaces or double quotes"
        )
    );
    // 非 UTF-8 の引数は、後ろの `--bundle` のパスの検査より先に文字の検査で断る（SEC-1・#5254）。
    // パスの検査だけを単体で呼んでも、後ろの `--bundle` まで見る。
    let non_utf8 = bad_args().pop().expect("non-UTF-8 is last");
    assert!(non_utf8.to_str().is_none());
    let mut args: Vec<OsString> = ["create", "--bundle", "/guest/b", "c1"]
        .map(OsString::from)
        .to_vec();
    args.insert(1, non_utf8);
    assert_eq!(
        check_path_args(&args),
        Err(PathArgError::HostPathUnmappable)
    );
    let r = run_child(
        Command::new(env!("CARGO_BIN_EXE_fandhe-container-windows-host")).args(&args),
        &root,
        "host-non-utf8",
        "",
    );
    assert_eq!(
        (r.code, r.stderr),
        (
            Some(2),
            line(
                "INVALID_ARGUMENT",
                "arguments must be non-empty printable ASCII without spaces or double quotes"
            )
        )
    );
    println!("relay: invalid arguments rejected ok");

    preflight_scenarios(&root);

    // PATH 上の偽 wsl.exe は使わない（WIN-1）。
    let path_fake = fake_in(&root, "on-path");
    let path_dir = path_fake.parent().expect("dir").to_path_buf();
    let r = run_child(
        Command::new(std::env::current_exe().expect("exe"))
            .arg("--resolve")
            .env("PATH", &path_dir),
        &root,
        "resolve",
        "",
    );
    assert_eq!(r.code, Some(0));
    assert!(!r.stdout.contains(&root_str), "{}", r.stdout);
    if cfg!(windows) {
        let ok = r.stdout == "err:NOT_FOUND\n"
            || r.stdout
                .to_ascii_lowercase()
                .ends_with("\\system32\\wsl.exe\n");
        assert!(ok, "{}", r.stdout);
    } else {
        assert_eq!(r.stdout, "err:UNIMPLEMENTED\n");
    }
    // 実行ファイルは本物の wsl.exe を使うため Windows では動かさない。main の本体 `run` は
    // `preflight_scenarios` が偽 wsl.exe で、wsl.exe の解決先は上の `--resolve` が照合する。
    if !cfg!(windows) {
        let r = run_child(
            Command::new(env!("CARGO_BIN_EXE_fandhe-container-windows-host"))
                .arg("list")
                .env("PATH", &path_dir),
            &root,
            "host-path",
            "",
        );
        let unimplemented = line(
            "UNIMPLEMENTED",
            "relay to the WSL2 guest is not available on this host",
        );
        assert_eq!(
            (r.code, r.stderr.as_str()),
            (Some(8), unimplemented.as_str())
        );
    }
    assert!(
        !path_dir.join(MARKER).exists(),
        "wsl.exe on PATH was started"
    );
    println!("relay: wsl.exe on PATH is not used ok");

    let _ = fs::remove_dir_all(&root);
}

/// 起動役の `run` の場面（WIN-1・ERR-2・REPAIR-4・REPAIR-5）。終了コード・stdout・stderr を具体値で照合する。
///
/// stderr は記録行（`wsl2.detect`・`wslconfig.load`・`wsl2.guest_relay`）の後に失敗の 1 行が続く。
fn preflight_scenarios(root: &Path) {
    let fake = fake_in(root, "detect");
    let dir = fake.parent().expect("dir");
    let root_str = root.to_string_lossy().into_owned();
    let no_cfg = root.join("missing.wslconfig");
    let host = |tag: &str, program: &Path, scenario: &str, probe: &str, cfg: &Path, a: &[&str]| {
        fs::write(dir.join("scenario"), scenario).expect("scenario");
        let mut c = Command::new(std::env::current_exe().expect("exe"));
        c.arg("--host-runner").arg(program).arg(probe).arg(cfg);
        c.arg("--").args(a);
        run_child(&mut c, root, &format!("pf-{tag}"), "")
    };
    let pf = |tag: &str, scenario: &str, cfg: &Path| {
        host(tag, &fake, scenario, "10000", cfg, &["exit", "3"])
    };
    let precondition = line(
        "FAILED_PRECONDITION",
        "the default WSL distribution is not a usable WSL2 distribution. \
         Install one with: wsl --install, then select it with: wsl --set-default <name>",
    );
    // 0 件・WSL1 だけ・使えない状態だけ・既定が WSL1（ほかに WSL2 がある）は選ばずに 5。
    for scenario in ["none", "v1-only", "unusable", "default-v1"] {
        let r = pf(scenario, scenario, &no_cfg);
        let rest = strip_lines(&r.stderr, &[("wsl2.detect", "success")]);
        assert_eq!(
            (r.code, r.stdout.as_str(), rest),
            (Some(5), "", precondition.as_str()),
            "{scenario}"
        );
    }
    // 検出そのものの失敗（古い wsl.exe が `--version` を知らない）は distro の不適合と別の文言の 5。
    let r = pf("old-wsl", "old-wsl", &no_cfg);
    let detect_failed = line(
        "FAILED_PRECONDITION",
        "WSL2 could not be detected. Install or enable WSL with: wsl --install, \
         then update it with: wsl --update",
    );
    let rest = strip_lines(&r.stderr, &[("wsl2.detect", "failure")]);
    assert_eq!((r.code, rest), (Some(5), detect_failed.as_str()));
    // wsl.exe が無ければ検出の前に 5。
    let absent = root.join("absent").join("wsl.exe");
    let r = host(
        "absent",
        &absent,
        "default-ok",
        "10000",
        &no_cfg,
        &["exit", "3"],
    );
    let not_found = line(
        "FAILED_PRECONDITION",
        "wsl.exe is not available. Install WSL with: wsl --install",
    );
    assert_eq!((r.code, r.stderr.as_str()), (Some(5), not_found.as_str()));
    // 引数の検証は wsl.exe の確認より前（INVALID_ARGUMENT・2）。
    let r = host(
        "bad-arg",
        &absent,
        "default-ok",
        "10000",
        &no_cfg,
        &["create", "a b"],
    );
    let invalid = line(
        "INVALID_ARGUMENT",
        "arguments must be non-empty printable ASCII without spaces or double quotes",
    );
    assert_eq!((r.code, r.stderr.as_str()), (Some(2), invalid.as_str()));
    println!("relay: preflight distro selection ok");

    // 読めない .wslconfig（上限超過・解析不能・ディレクトリ）は 5。中身・パスはエラーに載せない。
    let secret = "secret-token-4676";
    let big = root.join("big.wslconfig");
    fs::write(&big, format!("# {secret}\n{}", "x".repeat(70 * 1024))).expect("big");
    let broken = root.join("broken.wslconfig");
    fs::write(&broken, format!("[wsl2]\n{secret}\n")).expect("broken");
    let bad_cfg = line(
        "FAILED_PRECONDITION",
        ".wslconfig in the user profile could not be read. Fix or remove it",
    );
    for (tag, cfg) in [
        ("big", &big),
        ("broken", &broken),
        ("cfg-dir", &root.to_path_buf()),
    ] {
        let r = pf(tag, "default-ok", cfg);
        let rest = strip_lines(
            &r.stderr,
            &[("wsl2.detect", "success"), ("wslconfig.load", "failure")],
        );
        assert_eq!((r.code, rest), (Some(5), bad_cfg.as_str()), "{tag}");
    }
    println!("relay: preflight wslconfig ok");

    // 検出が合計期限を超えたら TIMEOUT（7）。Windows では孫が握った排他ファイルが Job の回収で開ける。
    let r = host("slow", &fake, "slow", "2000", &no_cfg, &["exit", "3"]);
    let timeout = line(
        "TIMEOUT",
        "WSL2 detection did not finish before the deadline",
    );
    let rest = strip_lines(&r.stderr, &[("wsl2.detect", "failure")]);
    assert_eq!((r.code, rest), (Some(7), timeout.as_str()));
    assert!(
        r.elapsed < Duration::from_secs(30),
        "elapsed {:?}",
        r.elapsed
    );
    #[cfg(windows)]
    assert_grandchild_reclaimed(dir);
    println!("relay: preflight timeout and reclamation ok");

    // 中継へは進まない。stderr にパス・ユーザー名・wsl.exe の出力が載っていない。
    assert!(!dir.join(MARKER).exists(), "relay was started");
    for tag in [
        "none",
        "v1-only",
        "unusable",
        "default-v1",
        "old-wsl",
        "absent",
        "big",
        "broken",
        "cfg-dir",
        "slow",
    ] {
        let err = fs::read_to_string(root.join(format!("pf-{tag}.err"))).expect("err");
        for leak in [
            root_str.as_str(),
            secret,
            "Legacy",
            "WSL_E_",
            "Kernel",
            "Invalid",
        ] {
            assert!(!err.contains(leak), "{tag}: {err}");
        }
        if let Some(user) = std::env::var_os(if cfg!(windows) { "USERNAME" } else { "USER" }) {
            let user = user.to_string_lossy();
            assert!(
                user.len() < 3 || !err.contains(user.as_ref()),
                "{tag}: {err}"
            );
        }
    }

    // 前処理の成功の後に既定（3 件目・Stopped の WSL2）へ中継し、ゲストの終了コードを写す。
    // 偽 wsl.exe は `-d Ubuntu` 以外を 101 で返すため、終了コード 3 が既定の選択の証跡になる。
    let good = root.join("good.wslconfig");
    fs::write(&good, "[wsl2]\r\nvirtiofs=false\r\n").expect("good");
    for (tag, cfg) in [("ok-no-cfg", &no_cfg), ("ok-cfg", &good)] {
        let r = pf(tag, "default-ok", cfg);
        let rest = strip_lines(
            &r.stderr,
            &[
                ("wsl2.detect", "success"),
                ("wslconfig.load", "success"),
                ("wsl2.version_check", "success"),
                ("wsl2.guest_relay", "success"),
            ],
        );
        assert_eq!(
            (r.code, r.stdout.as_str(), rest),
            (Some(3), "", ""),
            "{tag}"
        );
    }
    assert!(dir.join(MARKER).exists(), "relay was not started");
    println!("relay: preflight then relay ok");

    // 共有（WIN-1・REPAIR-5・#4679）: `create` は準備の後に置き換えた引数を中継し、ゲストが 0 以外で終わり
    // 同じ状態ルートの `state` もコンテナが無いと答えたときだけ解除する。
    // `delete` は別の起動役のプロセスから、ゲストが 0 で終わった後にその ID の共有を回収する。
    let share = |tag: &str, exit: &str, a: &[&str]| {
        fs::write(dir.join("guest-exit"), exit).expect("guest-exit");
        let _ = fs::remove_file(dir.join("share-log"));
        let r = host(tag, &fake, "default-ok", "10000", &no_cfg, a);
        let rest = strip_lines(
            &r.stderr,
            &[
                ("wsl2.detect", "success"),
                ("wslconfig.load", "success"),
                ("wsl2.version_check", "success"),
                ("wsl2.guest_relay", "success"),
            ],
        );
        assert_eq!(rest, "", "{tag}");
        let log = fs::read_to_string(dir.join("share-log")).unwrap_or_default();
        (r.code, r.stdout, log)
    };
    let create = ["create", "--bundle", "C:\\bundle", "c1"];
    // 所有者の鍵と共有名は実装と同じ式（実効の状態ルート `/s` と ID）で導き、具体値も 1 つずつ固定する。
    let key = OwnerId::scoped(Some("/s"), &OwnerId::parse("c1").expect("c1"));
    let key = key.as_str();
    assert_eq!(
        key,
        "7734b86a3e5863f7cb515bc0961d676098c2a66608f40e3355a5b90cdf0ce1c3"
    );
    let c1_share = MountName::for_container(&OwnerId::parse(key).expect("c1 owner key"));
    let c1_share = c1_share.as_str();
    assert_eq!(c1_share, "b-04359abd9ee3bc30718262c45135e54a");
    // 共有元は `--bundle` の値、共有先は置き換えた後の引数と同じ `/mnt/fandhe/<共有名>`。
    let prepared = format!("prepare Ubuntu {key} {c1_share} C:\\bundle /mnt/fandhe/{c1_share}");
    let prepared = prepared.as_str();
    let locked = format!("lock {key}");
    let locked = locked.as_str();
    let relayed = format!("create\narg:--bundle\narg:/mnt/fandhe/{c1_share}\narg:c1\n");
    let relayed = relayed.as_str();
    assert_eq!(
        share("share-ok", "0", &create),
        (
            Some(0),
            relayed.to_owned(),
            format!("{locked}\n{prepared}\n")
        )
    );
    assert_eq!(
        share("share-fail", "1", &create),
        (
            Some(1),
            relayed.to_owned(),
            format!("{locked}\n{prepared}\nrelease <{prepared}>\n")
        )
    );
    assert_eq!(
        share("share-delete", "0", &["delete", "--force", "c1"]),
        (
            Some(0),
            "delete\narg:--force\narg:c1\n".to_owned(),
            format!("{locked}\nrelease_container Ubuntu {key}\n")
        )
    );
    // NOT_FOUND の後は同じ状態ルートの `state` もコンテナが無いと答えたときだけ回収する。
    assert_eq!(
        share("share-delete-absent", "3", &["delete", "c1"]),
        (
            Some(3),
            "delete\narg:c1\n".to_owned(),
            format!("{locked}\nrelease_container Ubuntu {key}\n")
        )
    );
    // `--root` の省略で作った共有を、同じ実効の状態ルートを明示した `delete` で回収する（#5283）。
    assert_eq!(
        share(
            "share-delete-explicit-root",
            "0",
            &["--root", "/s", "delete", "c1"]
        ),
        (
            Some(0),
            "delete\narg:c1\n".to_owned(),
            format!("{locked}\nrelease_container Ubuntu {key}\n")
        )
    );
    // `-` 始まりの ID も `state -- <id>` で問い、create の失敗で解除・delete の NOT_FOUND で回収する。
    let dash = "2b0eed0e5ac3282b4fe86c4687b83dee11f6e40a81ae37a3e8f8c2f74ff68468";
    // 共有名は所有者の鍵から実装と同じ式で導く（ID `c1` の共有名とは違う）。
    let dash_share = MountName::for_container(&OwnerId::parse(dash).expect("dash owner key"));
    let dash_share = dash_share.as_str();
    assert_eq!(dash_share, "b-1cb696af1b498e10b1ee2e2e428d2587");
    let dash_prepared =
        format!("prepare Ubuntu {dash} {dash_share} C:\\bundle /mnt/fandhe/{dash_share}");
    assert_eq!(
        share(
            "share-fail-dash-id",
            "1",
            &["create", "--bundle", "C:\\bundle", "--", "-c1"]
        ),
        (
            Some(1),
            format!("create\narg:--bundle\narg:/mnt/fandhe/{dash_share}\narg:--\narg:-c1\n"),
            format!("lock {dash}\n{dash_prepared}\nrelease <{dash_prepared}>\n")
        )
    );
    assert_eq!(
        share("share-delete-absent-dash-id", "3", &["delete", "--", "-c1"]),
        (
            Some(3),
            "delete\narg:--\narg:-c1\n".to_owned(),
            format!("lock {dash}\nrelease_container Ubuntu {dash}\n")
        )
    );
    fs::write(dir.join("state-exit"), "0").expect("state-exit");
    assert_eq!(
        share("share-delete-present", "3", &["delete", "c1"]),
        (
            Some(3),
            "delete\narg:c1\n".to_owned(),
            format!("{locked}\n")
        )
    );
    // `create` の失敗でもコンテナが残っていれば（状態を書いた後の失敗）解除しない。
    assert_eq!(
        share("share-fail-present", "1", &create),
        (
            Some(1),
            relayed.to_owned(),
            format!("{locked}\n{prepared}\n")
        )
    );
    fs::remove_file(dir.join("state-exit")).expect("state-exit");
    fs::remove_file(dir.join("guest-exit")).expect("guest-exit");
    // 準備の失敗は固定の英文だけを出し、`MountError` の文言（wsl.exe の出力を含みうる）は出さない。
    fs::write(dir.join("prepare-fail"), "").expect("prepare-fail");
    let r = host(
        "share-prepare-fail",
        &fake,
        "default-ok",
        "10000",
        &no_cfg,
        &create,
    );
    fs::remove_file(dir.join("prepare-fail")).expect("prepare-fail");
    assert!(!r.stderr.contains(LEAK), "{}", r.stderr);
    let rest = strip_lines(
        &r.stderr,
        &[
            ("wsl2.detect", "success"),
            ("wslconfig.load", "success"),
            ("wsl2.version_check", "success"),
        ],
    );
    assert_eq!(
        (r.code, rest),
        (
            Some(5),
            line(
                "FAILED_PRECONDITION",
                "the WSL2 shared mount could not be prepared"
            )
            .as_str()
        )
    );
    // 共有名が別のコンテナで使われていれば（WIN-1・#5262）、準備の拒否の INVALID_ARGUMENT（2）を固定の英文で返し、
    // 中継も解除もしない（マウント先に残る既存のマウントは platform-windows の wsl2_mount で照合する）。
    fs::write(dir.join("prepare-collide"), "").expect("prepare-collide");
    let _ = fs::remove_file(dir.join("share-log"));
    let _ = fs::remove_file(dir.join(MARKER));
    let r = host(
        "share-prepare-collide",
        &fake,
        "default-ok",
        "10000",
        &no_cfg,
        &create,
    );
    fs::remove_file(dir.join("prepare-collide")).expect("prepare-collide");
    let rest = strip_lines(
        &r.stderr,
        &[
            ("wsl2.detect", "success"),
            ("wslconfig.load", "success"),
            ("wsl2.version_check", "success"),
        ],
    );
    assert_eq!(
        (r.code, r.stdout.as_str(), rest),
        (
            Some(2),
            "",
            line(
                "INVALID_ARGUMENT",
                "the WSL2 shared mount could not be prepared"
            )
            .as_str()
        )
    );
    assert_eq!(
        fs::read_to_string(dir.join("share-log")).expect("share-log"),
        format!("{locked}\n{prepared}\n")
    );
    assert!(!dir.join(MARKER).exists(), "relay was started");
    // 同じ所有者のロックを別の起動役が持つ間は、共有にも中継にも触れずに期限切れ（7）で断る（WIN-1・REPAIR-5）。
    fs::write(dir.join("lock-busy"), "").expect("lock-busy");
    for (tag, a) in [
        ("share-lock-busy-create", &create[..]),
        ("share-lock-busy-delete", &["delete", "c1"][..]),
    ] {
        let _ = fs::remove_file(dir.join("share-log"));
        let _ = fs::remove_file(dir.join(MARKER));
        let r = host(tag, &fake, "default-ok", "10000", &no_cfg, a);
        let rest = strip_lines(
            &r.stderr,
            &[
                ("wsl2.detect", "success"),
                ("wslconfig.load", "success"),
                ("wsl2.version_check", "success"),
            ],
        );
        assert_eq!(
            (r.code, rest),
            (Some(7), line("TIMEOUT", MSG_OWNER_LOCK_BUSY).as_str()),
            "{tag}"
        );
        assert!(
            !dir.join("share-log").exists(),
            "{tag}: shares were touched"
        );
        assert!(!dir.join(MARKER).exists(), "{tag}: relay was started");
    }
    fs::remove_file(dir.join("lock-busy")).expect("lock-busy");
    println!("relay: share prepare and release ok");

    // 版の照合（WIN-1・CLI-1・REPAIR-4・#4683）。前処理の後・中継の前に、不一致・形の崩れは 5、期限切れは 7 で断る。
    let mismatch = line(
        "FAILED_PRECONDITION",
        "the fandhe-container CLI in the WSL2 guest does not match this host launcher. \
         Install the same version of fandhe-container in the WSL2 guest",
    );
    let version_timeout = line(
        "TIMEOUT",
        "the WSL2 guest CLI version check did not finish before the deadline",
    );
    let before_relay = [
        ("wsl2.detect", "success"),
        ("wslconfig.load", "success"),
        ("wsl2.version_check", "failure"),
    ];
    for (mode, probe, exit, expected) in [
        ("mismatch", "10000", 5, &mismatch),
        ("garbage", "10000", 5, &mismatch),
        ("big", "10000", 5, &mismatch),
        ("old", "10000", 5, &mismatch),
        ("slow", "2000", 7, &version_timeout),
    ] {
        let _ = fs::remove_file(dir.join(MARKER));
        fs::write(dir.join("guest-version"), mode).expect("guest-version");
        let r = host(mode, &fake, "default-ok", probe, &no_cfg, &["exit", "3"]);
        let rest = strip_lines(&r.stderr, &before_relay);
        assert_eq!(
            (r.code, r.stdout.as_str(), rest),
            (Some(exit), "", expected.as_str()),
            "{mode}"
        );
        assert!(!dir.join(MARKER).exists(), "{mode}: relay was started");
        for leak in [root_str.as_str(), GARBAGE, "secret", "usage"] {
            assert!(!r.stderr.contains(leak), "{mode}: {}", r.stderr);
        }
        if mode == "slow" {
            assert!(
                r.elapsed < Duration::from_secs(30),
                "elapsed {:?}",
                r.elapsed
            );
            #[cfg(windows)]
            assert_grandchild_reclaimed(dir);
        }
    }
    // 一致すれば中継へ進む（上の場面の既定。明示の `match` でも同じ）。
    fs::write(dir.join("guest-version"), "match").expect("guest-version");
    let r = pf("version-match", "default-ok", &no_cfg);
    let mut ok = before_relay.to_vec();
    ok[2].1 = "success";
    ok.push(("wsl2.guest_relay", "success"));
    assert_eq!((r.code, strip_lines(&r.stderr, &ok)), (Some(3), ""));
    assert!(dir.join(MARKER).exists(), "relay was not started");
    println!("relay: guest version check ok");
}

fn bad_args() -> Vec<OsString> {
    let mut v: Vec<OsString> = ["a b", "a\"b", "\u{3042}", "", "a\tb"]
        .iter()
        .map(OsString::from)
        .collect();
    v.push(OsString::from("a\0b"));
    v.push(OsString::from("x".repeat(4097)));
    #[cfg(unix)]
    v.push(std::os::unix::ffi::OsStringExt::from_vec(vec![b'a', 0xff]));
    #[cfg(windows)]
    v.push(std::os::windows::ffi::OsStringExt::from_wide(&[
        0x61, 0xD800,
    ]));
    v
}

/// 期限内に排他ファイルを開ければ、握っていた孫は Job で終了済み。
#[cfg(windows)]
fn assert_grandchild_reclaimed(dir: &Path) {
    use std::os::windows::fs::OpenOptionsExt;
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        let open = fs::OpenOptions::new()
            .write(true)
            .share_mode(0)
            .open(dir.join(HELD));
        if open.is_ok() {
            return;
        }
        assert!(
            Instant::now() < until,
            "grandchild still holds the file: {open:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

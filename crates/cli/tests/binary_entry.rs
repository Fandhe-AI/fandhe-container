//! バイナリ `fandhe-container` の入口の結合試験（CLI-1・REPAIR-12。TASK-79.1・MS-6）。
//!
//! 実バイナリを起動し、終了コード・stderr の 1 行 JSON・stdout が空であることを具体値で照合する。

// x86_64 musl では CLI が起動時に `Unsupported` で終わる（`src/sys.rs` の代替の `imp`。配布物が無い）ため、対象から外す。
#![cfg(not(all(target_env = "musl", target_arch = "x86_64")))]

// 「1 行 1 JSON」の共有検査器（ERR-4・#3122。plugin 配下の試験部品。cli は serde_json を持たない）。
#[path = "../../plugin/tests/support/json_lines_contract.rs"]
mod json_lines_contract;

use std::io::Read;
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const USAGE_JSON: &str = "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INVALID_ARGUMENT\",\"message\":\"usage: fandhe-container <create|start|stop|kill|delete|list|logs|exec|inspect|state|image|system|network|volume|up|down|setup|doctor>\"}\n";

/// 子プロセスの終了を待つ上限（REPAIR-5）。超過時は kill して失敗させる。
const CHILD_TIMEOUT: Duration = Duration::from_secs(30);

/// kill 後の回収と、終了後の出力収集を待つ上限（REPAIR-5）。
const REAP_TIMEOUT: Duration = Duration::from_secs(10);

/// パイプを別スレッドで読み、結果をチャネルで返す（待つ側は `recv_timeout` で期限を設ける）。
fn spawn_reader<R: Read + Send + 'static>(mut pipe: R) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = pipe.read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    rx
}

/// 実バイナリを起動し、有限期限内に終了と出力収集を完了させる（REPAIR-5）。
///
/// stdout / stderr は別スレッドで読み、パイプ詰まりによるデッドロックを避ける。
/// 回収・出力収集のいずれも期限付きで、期限超過時は読み取りを打ち切って panic で失敗させる
/// （stdout を継承した子孫が残って EOF が来ない場合も無期限に待たない）。
fn run(args: &[&str]) -> Output {
    run_env(args, &[])
}

/// [`run`] と同じ手順で、環境変数 `envs` を追加して起動する。
fn run_env(args: &[&str], envs: &[(&str, &std::ffi::OsStr)]) -> Output {
    run_exe_env(
        std::path::Path::new(env!("CARGO_BIN_EXE_fandhe-container")),
        args,
        envs,
    )
}

/// [`run_env`] の実体。起動する実行ファイルを `exe` で指定する。
fn run_exe_env(exe: &std::path::Path, args: &[&str], envs: &[(&str, &std::ffi::OsStr)]) -> Output {
    let child = Command::new(exe)
        .args(args)
        // PATH 探索の opt-in を環境から持ち込まず、結果を決定的にする（PLUG-11）。
        .env_remove("FANDHE_CONTAINER_PLUGIN_PATH_SEARCH")
        .envs(envs.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn fandhe-container");
    collect(child)
}

/// 起動済みの CLI の終了と出力を期限つきで待つ（REPAIR-5）。呼び出し側が取り出した・pipe でない出力は空になる。
fn collect(mut child: std::process::Child) -> Output {
    let out_rx = child.stdout.take().map(spawn_reader);
    let err_rx = child.stderr.take().map(spawn_reader);

    let deadline = Instant::now() + CHILD_TIMEOUT;
    let status = loop {
        match child.try_wait().expect("failed to poll child") {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                // kill 後の回収も期限付きでポーリングする。
                let reap_deadline = Instant::now() + REAP_TIMEOUT;
                while Instant::now() < reap_deadline {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                panic!("fandhe-container did not exit within {CHILD_TIMEOUT:?}");
            }
            None => thread::sleep(Duration::from_millis(10)),
        }
    };
    let collect_deadline = Instant::now() + REAP_TIMEOUT;
    let remaining = || collect_deadline.saturating_duration_since(Instant::now());
    let stdout = out_rx.map_or_else(Vec::new, |rx| {
        rx.recv_timeout(remaining())
            .expect("stdout was not collected within the deadline")
    });
    let stderr = err_rx.map_or_else(Vec::new, |rx| {
        rx.recv_timeout(remaining())
            .expect("stderr was not collected within the deadline")
    });
    Output {
        status,
        stdout,
        stderr,
    }
}

fn assert_failure(out: &Output, code: i32, stderr: &str) {
    assert_eq!(out.status.code(), Some(code));
    assert_eq!(String::from_utf8_lossy(&out.stderr), stderr);
    assert!(out.stdout.is_empty(), "stdout must be empty");
}

/// REPAIR-5・#1673: stderr が読み手の読まない満杯の socket でも、終了時の出力は期限（2 秒）で打ち切られ、
/// 終了コード（使い方エラーの 2）は保たれる。出力スレッドは書き込みで止まるため、終了までに期限ぶんかかる。
/// `UnixStream` を使うため unix のみ（Windows には満杯にできる同等の stderr を std で作る手段が無い）。
#[cfg(unix)]
#[test]
fn repair5_exit_is_bounded_when_stderr_reader_stalls() {
    use std::os::unix::net::UnixStream;
    let (a, b) = UnixStream::pair().expect("socketpair");
    // 送信バッファを満たす間だけ非ブロッキングにし、子へ渡す前にブロッキングへ戻す（子の書き込みは止まる）。
    a.set_nonblocking(true).expect("set_nonblocking");
    let chunk = [b'x'; 4096];
    let mut filled = false;
    for _ in 0..1_000_000 {
        match std::io::Write::write(&mut &a, &chunk) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                filled = true;
                break;
            }
            Err(e) => panic!("fill failed: {e}"),
        }
    }
    assert!(filled, "socket buffer was not filled");
    a.set_nonblocking(false).expect("set_nonblocking");

    let start = Instant::now();
    let mut child = Command::new(env!("CARGO_BIN_EXE_fandhe-container"))
        .env_remove("FANDHE_CONTAINER_PLUGIN_PATH_SEARCH")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(std::os::fd::OwnedFd::from(a)))
        .spawn()
        .expect("failed to spawn fandhe-container");
    let deadline = start + CHILD_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            other => {
                let _ = child.kill();
                let reap_deadline = Instant::now() + REAP_TIMEOUT;
                while Instant::now() < reap_deadline {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                panic!("fandhe-container did not exit within {CHILD_TIMEOUT:?}: {other:?}");
            }
        }
    };
    let elapsed = start.elapsed();
    drop(b);
    assert_eq!(status.code(), Some(2));
    // 書き込みが止まったまま期限で打ち切られたこと（即座に終わったなら出力が止まっていない）。
    assert!(
        elapsed >= Duration::from_millis(1500),
        "exited before the report timeout: {elapsed:?}"
    );
    assert!(elapsed < Duration::from_secs(15), "exit took {elapsed:?}");
}

/// 試験専用の登録失敗の注入（feature `signal-test-support`。`signals.rs` の `TEST_INSTALL_FAILURE_ENV`）。
#[cfg(unix)]
const SIGNAL_INSTALL_FAILURE_ENV: &str = "FANDHE_CONTAINER_TEST_SIGNAL_INSTALL_FAILURE";

/// REPAIR-5・ERR-1・#1778: シグナル転送の登録に失敗したら、コマンドを実行せず終了コード 1（`INTERNAL`）と
/// 構造化エラーの 1 行を、期限付きの出力経路経由で stderr へ出す（行が失われない）。
#[cfg(unix)]
#[test]
fn repair5_signal_install_failure_reports_via_deferred_path() {
    let out = run_env(
        &[],
        &[(SIGNAL_INSTALL_FAILURE_ENV, std::ffi::OsStr::new("1"))],
    );
    assert_failure(
        &out,
        1,
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INTERNAL\",\"message\":\"failed to install the signal handler for plugin forwarding\"}\n",
    );
}

/// REPAIR-5・#1778: 登録失敗の出力も、stderr が読み手の読まない満杯の socket なら期限（2 秒）で打ち切られ、
/// 終了コード 1 を保って終了する（main スレッドで無期限に書かない）。
#[cfg(unix)]
#[test]
fn repair5_signal_install_failure_exit_is_bounded_when_stderr_reader_stalls() {
    use std::os::unix::net::UnixStream;
    let (a, b) = UnixStream::pair().expect("socketpair");
    a.set_nonblocking(true).expect("set_nonblocking");
    let chunk = [b'x'; 4096];
    let mut filled = false;
    for _ in 0..1_000_000 {
        match std::io::Write::write(&mut &a, &chunk) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                filled = true;
                break;
            }
            Err(e) => panic!("fill failed: {e}"),
        }
    }
    assert!(filled, "socket buffer was not filled");
    a.set_nonblocking(false).expect("set_nonblocking");

    let start = Instant::now();
    let mut child = Command::new(env!("CARGO_BIN_EXE_fandhe-container"))
        .env_remove("FANDHE_CONTAINER_PLUGIN_PATH_SEARCH")
        .env(SIGNAL_INSTALL_FAILURE_ENV, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(std::os::fd::OwnedFd::from(a)))
        .spawn()
        .expect("failed to spawn fandhe-container");
    let deadline = start + CHILD_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            other => {
                let _ = child.kill();
                let reap_deadline = Instant::now() + REAP_TIMEOUT;
                while Instant::now() < reap_deadline {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                panic!("fandhe-container did not exit within {CHILD_TIMEOUT:?}: {other:?}");
            }
        }
    };
    let elapsed = start.elapsed();
    drop(b);
    assert_eq!(status.code(), Some(1));
    assert!(
        elapsed >= Duration::from_millis(1500),
        "exited before the report timeout: {elapsed:?}"
    );
    assert!(elapsed < Duration::from_secs(15), "exit took {elapsed:?}");
}

/// CLI-1: 引数なしは使い方エラー（終了コード 2）。
#[test]
fn cli1_no_args_is_usage_error() {
    assert_failure(&run(&[]), 2, USAGE_JSON);
}

/// CLI-1: 未知コマンドは使い方エラー。引数値は出力へ埋め込まれない。
#[test]
fn cli1_unknown_command_is_usage_error() {
    for a in ["run", "Create", "", "--help", "a\"b\\c"] {
        assert_failure(&run(&[a]), 2, USAGE_JSON);
    }
}

/// ERR-4・#3122: 実バイナリの stderr の全行が「1 行 1 JSON」の契約を満たす。敵対的で長い引数
/// （改行・制御文字・引用符・巨大な長さ。Windows 以外は 32 KiB 超、Windows は起動上限内の約 30,000 文字）は行へ埋め込まれず、使い方エラーの固定の 1 行のままである。
#[test]
fn err4_3122_real_binary_stderr_is_one_json_line() {
    // Windows の CreateProcessW はコマンドライン全体で 32,767 UTF-16 単位が上限のため、起動できる長さに分ける。
    let long_len = if cfg!(windows) { 30_000 } else { 40_000 };
    let long = "x".repeat(long_len);
    // argv は NUL を持てないため除く。
    let hostile = json_lines_contract::HOSTILE_TEXT.replace('\0', "");
    let args = [hostile.as_str(), long.as_str(), "\n{\"event\":\"forged\"}"];
    for a in args {
        let out = run(&[a]);
        let facts = json_lines_contract::check_stream(
            &out.stderr,
            json_lines_contract::SHARED_MAX_LOG_LINE_BYTES,
        )
        .expect("stderr must be one JSON object per line");
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].event, "cli_error");
        assert_eq!(facts[0].level.as_deref(), Some("error"));
        assert_eq!(facts[0].str_of("code"), Some("INVALID_ARGUMENT"));
        assert_eq!(out.stderr, USAGE_JSON.as_bytes());
        assert!(out.stdout.is_empty());
    }
}

/// CLI-1: list / logs は引数の過不足・未知オプションで使い方エラー（2）。stdout は空。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(windows))]
#[test]
fn cli1_list_logs_usage_errors() {
    for a in [
        &["list", "extra"][..],
        &["list", "--all"],
        &["logs"],
        &["logs", "a", "b"],
        &["logs", "--x", "a"],
        &["logs", "-f", "a"],
        &["logs", "-n", "1", "a"],
        &["logs", "--tail"],
        &["logs", "--tail", "x", "a"],
        &["logs", "--tail", "1000001", "a"],
        &["logs", "--stream", "bogus", "a"],
        &["logs", "--follow", "--follow", "a"],
    ] {
        assert_failure(&run(a), 2, USAGE_JSON);
    }
}

/// CLI-1・WIN-1: `--root=<値>` は受けず、使い方エラー（2）。Windows でも補助へ中継せずその場で返す。
#[test]
fn cli1_5254_joined_root_is_usage_error() {
    assert_failure(&run(&["--root=/r", "list"]), 2, USAGE_JSON);
}

/// CLI-1・WIN-1: サブコマンドの後ろの `--root` は受けず、使い方エラー（2）。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(windows))]
#[test]
fn cli1_5254_root_after_subcommand_is_usage_error() {
    for a in [
        &["list", "--root", "/r"][..],
        &["state", "--root", "/r", "c1"],
        &["delete", "--root=/r", "c1"],
    ] {
        assert_failure(&run(a), 2, USAGE_JSON);
    }
}

/// CLI-1・SUP-11(#1903): state は ID をちょうど 1 つ受け、過不足・未知オプションは使い方エラー（2）。stdout は空。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(windows))]
#[test]
fn cli1_state_usage_errors() {
    for a in [
        &["state"][..],
        &["state", "a", "b"],
        &["state", "--bogus", "a"],
        &["state", "--json", "a"],
    ] {
        assert_failure(&run(a), 2, USAGE_JSON);
    }
}

/// CLI-1: create / start は引数不足・未知オプションで使い方エラー（2）。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(windows))]
#[test]
fn cli1_create_start_usage_errors() {
    for a in [
        &["create"][..],
        &["create", "c1"],
        &["create", "--bundle", "/b"],
        &["create", "--bundle", "/b", "--x", "c1"],
        // `--read-only` は値を取らず 1 回まで(CLI-1・SUP-12・#2828)。
        &[
            "create",
            "--read-only",
            "--read-only",
            "--bundle",
            "/b",
            "c1",
        ],
        &["create", "--read-only=true", "--bundle", "/b", "c1"],
        &["create", "--read-only", "true", "--bundle", "/b", "c1"],
        // `--init` も値を取らず 1 回まで(SUP-8・CLI-1)。
        &["create", "--init", "--init", "--bundle", "/b", "c1"],
        &["create", "--init=true", "--bundle", "/b", "c1"],
        &["create", "--init", "true", "--bundle", "/b", "c1"],
        &["start"],
        &["start", "a", "b"],
        &["--root"],
    ] {
        assert_failure(&run(a), 2, USAGE_JSON);
    }
}

/// CLI-1・ERR-1・MAC-4・MVM-1・WIN-1（#2283・#5439）: 受けない `--isolation` は状態ルートを作る前に
/// `UNIMPLEMENTED`（8）、値の誤りは使い方エラー（2）。macOS の `shared-vm`・`vm` と、Linux で Windows ホストからの
/// 中継の印がある `shared-vm` は省略時と同じ結果になる（Linux の `vm` は印があっても 8）。
// Windows のホスト側は中継するだけ（中継の照合は windows_host_relay.rs）。
#[cfg(unix)]
#[test]
fn cli1_err1_2283_create_isolation_through_the_real_entry() {
    const UNIMPLEMENTED: &str = "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"UNIMPLEMENTED\",\"message\":\"isolation mode is not implemented on this platform\"}\n";
    const RELAY: &str = "FANDHE_CONTAINER_INTERNAL_WINDOWS_HOST_RELAY";
    let tmp = TmpDir::new("isolation");
    let create = |tag: &str, iso: &[&str], relayed: bool| {
        let root = tmp.0.join(tag);
        let root_s = root.to_str().expect("utf8").to_owned();
        let mut argv = vec!["--root", &root_s, "create"];
        argv.extend_from_slice(iso);
        argv.extend(["--bundle", "/nonexistent-bundle", "c1"]);
        let marker = [(RELAY, std::ffi::OsStr::new("1"))];
        let out = run_env(&argv, if relayed { &marker } else { &[] });
        (out, root, root_s)
    };
    let vm: [(&[&str], bool); 4] = [
        (&["--isolation", "vm"], false),
        (&["--isolation=vm"], false),
        (&["--isolation", "vm"], true),
        (&["--isolation=vm"], true),
    ];
    let mut rejected: Vec<(&[&str], i32, &str, bool)> = vec![
        (&["--isolation", "VM"], 2, USAGE_JSON, false),
        (&["--isolation=shared_vm"], 2, USAGE_JSON, false),
        (
            &["--isolation", "vm", "--isolation", "vm"],
            2,
            USAGE_JSON,
            false,
        ),
    ];
    if !cfg!(target_os = "macos") {
        rejected.push((&["--isolation", "shared-vm"], 8, UNIMPLEMENTED, false));
        rejected.push((&["--isolation=shared-vm"], 8, UNIMPLEMENTED, false));
        rejected.extend(vm.map(|(iso, relayed)| (iso, 8, UNIMPLEMENTED, relayed)));
    }
    for (i, (iso, code, stderr, relayed)) in rejected.into_iter().enumerate() {
        let (out, root, _) = create(&format!("r{i}"), iso, relayed);
        assert_failure(&out, code, stderr);
        assert!(!root.exists(), "state root must not be created: {iso:?}");
    }
    // 省略時と同じ結果になる組（macOS は常に、Linux は中継の印があるとき）。
    let mut same: Vec<(&[&str], bool)> = Vec::new();
    if cfg!(target_os = "macos") {
        same.push((&["--isolation", "shared-vm"], false));
        same.extend(vm);
    }
    if cfg!(target_os = "linux") {
        same.push((&["--isolation", "shared-vm"], true));
        same.push((&["--isolation=shared-vm"], true));
    }
    let norm = |o: &Output, r: &str| String::from_utf8_lossy(&o.stderr).replace(r, "<root>");
    for (i, (iso, relayed)) in same.into_iter().enumerate() {
        let (dflt, _, d_root) = create(&format!("d{i}"), &[], relayed);
        let (shared, _, s_root) = create(&format!("s{i}"), iso, relayed);
        assert_eq!(shared.status.code(), dflt.status.code(), "{iso:?}");
        assert_eq!(norm(&shared, &s_root), norm(&dflt, &d_root), "{iso:?}");
        assert_ne!(String::from_utf8_lossy(&shared.stderr), UNIMPLEMENTED);
    }
}

/// CLI-1: stop / kill / delete は引数の過不足・未知オプション・`--force` 重複で使い方エラー（2）。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(windows))]
#[test]
fn cli1_stop_delete_usage_errors() {
    for a in [
        &["stop"][..],
        &["stop", "a", "b"],
        &["stop", "--force", "c1"],
        &["stop", "--timeout", "-1", "c1"],
        &["stop", "--timeout", "86281", "c1"],
        &["stop", "--time", "10", "c1"],
        &["kill"],
        &["kill", "a", "b", "c"],
        &["kill", "--x", "c1"],
        &["kill", "-9", "c1"],
        &["delete"],
        &["delete", "--x", "c1"],
        &["delete", "--force", "--force", "c1"],
        &["delete", "a", "b"],
    ] {
        assert_failure(&run(a), 2, USAGE_JSON);
    }
}

/// CLI-1・SUP-6・#2626: exec は引数の過不足・未知オプション・不正な `--timeout`・値なしの `--env` で使い方エラー（2）。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(windows))]
#[test]
fn cli1_exec_usage_errors() {
    for a in [
        &["exec"][..],
        &["exec", "c1"],
        &["exec", "--bogus", "c1", "/bin/true"],
        &["exec", "--timeout", "0", "c1", "/bin/true"],
        &["exec", "--timeout", "99999", "c1", "/bin/true"],
        &["exec", "--env", "KEY", "c1", "/bin/true"],
        &["exec", "--env-file"],
        &["exec", "-i", "--interactive", "c1", "/bin/true"],
        &["exec", "-t", "--tty", "c1", "/bin/true"],
        &["exec", "-it", "-t", "c1", "/bin/true"],
        &["exec", "--cwd"],
        &["exec", "--cwd", "/a", "--cwd", "/b", "c1", "/bin/true"],
        &["exec", "--user"],
        &["exec", "--user", "0", "--user", "0", "c1", "/bin/true"],
    ] {
        assert_failure(&run(a), 2, USAGE_JSON);
    }
}

/// CLI-1・SUP-6・#2626: Linux で存在しないコンテナの exec は NOT_FOUND（3）、稼働中でない Created は
/// FAILED_PRECONDITION（5）、相対パスは core 到達前に INVALID_ARGUMENT（2）。stdout は空で、stderr は構造化エラー 1 行。
#[cfg(target_os = "linux")]
#[test]
fn cli1_exec_rejections_on_linux() {
    let tmp = TmpDir::new("exec");
    let bundle = tmp.0.join("bundle");
    std::fs::create_dir(&bundle).expect("bundle");
    std::fs::create_dir(bundle.join("rootfs")).expect("rootfs");
    std::fs::write(
        bundle.join("config.json"),
        r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/echo","it"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#,
    )
    .expect("config");
    let root = tmp.0.join("state");
    let root_s = root.to_str().expect("utf8");
    let bundle_s = bundle.to_str().expect("utf8");

    let out = run(&["--root", root_s, "exec", "nope", "/bin/true"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    let line = String::from_utf8(out.stderr).expect("utf8");
    assert!(
        line.starts_with("{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"NOT_FOUND\""),
        "{line}"
    );

    assert_eq!(
        run(&["--root", root_s, "create", "--bundle", bundle_s, "c1"])
            .status
            .code(),
        Some(0)
    );
    let out = run(&["--root", root_s, "exec", "c1", "/bin/true"]);
    assert_eq!(out.status.code(), Some(5));
    let line = String::from_utf8(out.stderr).expect("utf8");
    assert!(
        line.starts_with(
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\""
        ),
        "{line}"
    );

    let out = run(&["--root", root_s, "exec", "c1", "relative/path"]);
    assert_eq!(out.status.code(), Some(2));
    let line = String::from_utf8(out.stderr).expect("utf8");
    assert!(
        line.starts_with(
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INVALID_ARGUMENT\""
        ),
        "{line}"
    );
}

// 本物の pull 経路で多層イメージを作る共有 fixture（in-crate 試験 `image_unpack/tests.rs` と共有。#2377）。
#[cfg(target_os = "linux")]
#[path = "support/image_fixture.rs"]
mod image_fixture;

/// OCI-7・OCI-1・CLI-1・#2377: 実バイナリの `create --unpack` が多層イメージを bundle の `rootfs/` へ展開し、
/// `delete` が rootfs と参照を消す。`--unpack` なしは従来どおり bundle の rootfs が展開済みの前提で、
/// `--unpack` と既存の rootfs の組は `ALREADY_EXISTS`。
/// REPAIR-4・#4781: create と delete（`--image-root` の有無の両方）の op ログに `oci.store.lock` が載る。
#[cfg(target_os = "linux")]
#[test]
fn oci7_oci1_2377_create_unpack_through_the_real_entry() {
    use fandhe_container_oci::image_management::ImageStore;

    let tmp = TmpDir::new("unpack");
    let images_dir = tmp.0.join("images");
    std::fs::create_dir_all(images_dir.join("blobs").join("sha256")).expect("images");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&images_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod");
    }
    let seeded = {
        let store = ImageStore::open(&images_dir).expect("open images");
        image_fixture::seed_image(
            &store,
            "bin-1",
            &image_fixture::three_layer_tars(),
            None,
            true,
        )
    };
    let manifest = seeded.manifest.as_str().to_owned();
    let root_s = tmp.0.join("state").to_str().expect("utf8").to_owned();
    let images_s = images_dir.to_str().expect("utf8").to_owned();
    let config = r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/echo","it"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#;
    let bundle_of = |name: &str, with_rootfs: bool| {
        let b = tmp.0.join(name);
        std::fs::create_dir(&b).expect("bundle");
        std::fs::write(b.join("config.json"), config).expect("config");
        if with_rootfs {
            std::fs::create_dir(b.join("rootfs")).expect("rootfs");
        }
        b
    };

    // 展開あり: rootfs が無い bundle に多層イメージが重なって展開される。
    let b1 = bundle_of("b1", false);
    let b1_s = b1.to_str().expect("utf8");
    let out = run(&[
        "--root",
        &root_s,
        "create",
        "--image-root",
        &images_s,
        "--image",
        &manifest,
        "--unpack",
        "--bundle",
        b1_s,
        "c1",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    assert_eq!(
        std::fs::read(b1.join("rootfs/etc/os")).expect("os"),
        b"upper"
    );
    assert_eq!(
        std::fs::read(b1.join("rootfs/app.txt")).expect("app"),
        b"app"
    );
    assert!(!b1.join("rootfs/old/gone.txt").exists());

    // delete は core 所有の rootfs と参照を消す（記録した --image-root を使う）。
    let out = {
        let log = tmp.0.join("delete-recorded.jsonl");
        let out = run_env(
            &["--root", &root_s, "delete", "c1"],
            &[("FANDHE_CONTAINER_OP_LOG", log.as_os_str())],
        );
        // 参照の解除が登録の読み取りと世代つきの解除で lock を 1 回ずつ取る（#4781）。
        assert_op_log_groups(
            &log,
            &[&[
                ("delete", 1, 0),
                ("image_ref_lookup", 1, 0),
                ("image_ref_release", 1, 0),
                ("image_rootfs_remove", 1, 0),
                ("oci.store.lock", 2, 0),
            ]],
        );
        out
    };
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!b1.join("rootfs").exists());
    {
        let store = ImageStore::open(&images_dir).expect("reopen");
        let refs = store
            .lock()
            .expect("lock")
            .manifest_references(&seeded.manifest)
            .count();
        assert_eq!(refs, 0);
    }

    // 既存の rootfs と --unpack の組は ALREADY_EXISTS（上書きしない）。
    let b2 = bundle_of("b2", true);
    let b2_s = b2.to_str().expect("utf8");
    let out = run(&[
        "--root",
        &root_s,
        "create",
        "--image-root",
        &images_s,
        "--image",
        &manifest,
        "--unpack",
        "--bundle",
        b2_s,
        "c2",
    ]);
    assert_eq!(
        op_and_code(&out),
        ("create".to_owned(), "ALREADY_EXISTS".to_owned())
    );

    // --unpack なしは従来どおり（展開済みの rootfs を前提に検証だけ行う）成功する。
    let log = tmp.0.join("create.jsonl");
    let out = run_env(
        &[
            "--root",
            &root_s,
            "create",
            "--image-root",
            &images_s,
            "--image",
            &manifest,
            "--bundle",
            b2_s,
            "c3",
        ],
        &[("FANDHE_CONTAINER_OP_LOG", log.as_os_str())],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // lock の 5 回は、config の参照（`StopSignal`）、残骸の回収（確定済みの読み取り・未確定の探索）、参照の登録・確定（#4781）。
    assert_op_log_groups(
        &log,
        &[&[
            ("create", 1, 0),
            ("image_ref_bind", 1, 0),
            ("image_ref_reclaim", 1, 0),
            ("image_ref_register", 1, 0),
            ("oci.store.lock", 5, 0),
        ]],
    );

    let log = tmp.0.join("delete-explicit.jsonl");
    let out = run_env(
        &["--root", &root_s, "delete", "--image-root", &images_s, "c3"],
        &[("FANDHE_CONTAINER_OP_LOG", log.as_os_str())],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_op_log_groups(
        &log,
        &[&[
            ("delete", 1, 0),
            ("image_ref_lookup", 1, 0),
            ("image_ref_release", 1, 0),
            ("oci.store.lock", 2, 0),
        ]],
    );
}

/// OCI-2・OCI-7・CLI-1・#5395: 実バイナリの `create --rootfs-overlay` は `--unpack` と排他で、成功なら bundle に
/// 空の rootfs・upper・work を作り overlay の記録を残す（2 個目は展開済みの木を使う）。範囲写像は user namespace の
/// 子の中で展開し（#5494）、入れないホストではホスト権限で展開・後始末せず拒否する。rootful は拒否する。拒否では状態も
/// bundle の残骸も残さない。どの結果になるかは実行環境で決まり、起きた結果ごとに照合する。
#[cfg(target_os = "linux")]
#[test]
fn oci2_oci7_5395_create_rootfs_overlay_through_the_real_entry() {
    use fandhe_container_oci::image_management::ImageStore;
    use fandhe_container_supervisor::extract_credentials::{
        ExtractCredentials, resolve_self_extract_inputs,
    };
    let maps = match resolve_self_extract_inputs().and_then(|i| i.into_credentials()) {
        Ok(ExtractCredentials::RootlessSubordinateIds { uid, gid }) => Some((uid, gid)),
        _ => None,
    };
    let range_mapped = maps.is_some();

    let tmp = TmpDir::new("overlay");
    let images_dir = tmp.0.join("images");
    std::fs::create_dir_all(images_dir.join("blobs").join("sha256")).expect("images");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&images_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod");
    }
    let seeded = {
        let store = ImageStore::open(&images_dir).expect("open images");
        image_fixture::seed_image(
            &store,
            "overlay-1",
            &image_fixture::three_layer_tars(),
            None,
            true,
        )
    };
    let manifest = seeded.manifest.as_str().to_owned();
    let root = tmp.0.join("state");
    let root_s = root.to_str().expect("utf8").to_owned();
    let images_s = images_dir.to_str().expect("utf8").to_owned();
    let config = r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/echo","it"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#;
    let bundle_of = |name: &str| {
        let b = tmp.0.join(name);
        std::fs::create_dir(&b).expect("bundle");
        std::fs::write(b.join("config.json"), config).expect("config");
        b
    };
    let create_of = |manifest: &str, bundle: &std::path::Path, id: &str, extra: &[&str]| {
        let mut args = vec![
            "--root",
            &root_s,
            "create",
            "--image-root",
            &images_s,
            "--image",
            manifest,
            "--rootfs-overlay",
        ];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--bundle", bundle.to_str().expect("utf8"), id]);
        run(&args)
    };
    let create = |bundle: &std::path::Path, id: &str, extra: &[&str]| {
        create_of(&manifest, bundle, id, extra)
    };
    let entries = |dir: &std::path::Path| {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("read")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };

    // `--unpack` との組は解析で拒否する（何も作らない）。
    let b0 = bundle_of("b0");
    let out = create(&b0, "c0", &["--unpack"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(entries(&b0), ["config.json"]);

    let b1 = bundle_of("b1");
    let out = create(&b1, "c1", &[]);
    if out.status.code() == Some(0) {
        assert!(out.stdout.is_empty());
        assert_eq!(entries(&b1), [".fandhe-overlay", "config.json", "rootfs"]);
        // `.fandhe-overlay-owner` は製品が置く所有の印（core の `bundle_overlay` の `OWNER_FILE`）。
        assert_eq!(
            entries(&b1.join(".fandhe-overlay")),
            [".fandhe-overlay-owner", "upper", "work"]
        );
        assert!(entries(&b1.join("rootfs")).is_empty());
        let hex = seeded.config.as_str().strip_prefix("sha256:").expect("hex");
        let lower = images_dir.join("rootfs/sha256").join(hex).join("rootfs");
        assert_eq!(std::fs::read(lower.join("etc/os")).expect("os"), b"upper");
        assert!(!lower.join("old/gone.txt").exists());
        let state = std::fs::read_to_string(root.join("c1/state.json")).expect("state");
        assert!(
            state.contains("\"ociVersion\":\"1.2.0+fandhe.rootfs-overlay\""),
            "{state}"
        );
        assert!(
            state.contains(&format!("\"lower\":\"{}\"", lower.display())),
            "{state}"
        );
        // 2 個目は同じ木を使う（作り直さない）。
        let before = std::fs::metadata(&lower)
            .expect("lower")
            .modified()
            .expect("mtime");
        let b2 = bundle_of("b2");
        let out = create(&b2, "c2", &[]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let after = std::fs::metadata(&lower)
            .expect("lower")
            .modified()
            .expect("mtime");
        assert_eq!(before, after);
        if let Some((uid_map, gid_map)) = &maps {
            // unpack/ は子の中で消え、セッションは閉じた（staging が残らない）。
            assert!(entries(&images_dir.join("staging")).is_empty());
            // 範囲写像の枝が子の中で展開した（#5494）。印の行は libtest の捕捉を通らず CI のログに残る。
            use std::io::Write as _;
            let _ = writeln!(
                std::io::stderr().lock(),
                "range-mapped overlay lower extracted in userns"
            );
            // コンテナの uid・gid 1 の entry は、下位層で写像の 1 の host id（subuid）の所有になる（#5717）。
            use std::os::unix::fs::MetadataExt as _;
            let owned = {
                let store = ImageStore::open(&images_dir).expect("open images");
                let tar = image_fixture::tar_of(&[image_fixture::Entry::File("sub.txt", b"s")]);
                image_fixture::seed_image(&store, "overlay-2", &[owned_by(tar, 1)], None, true)
            };
            let b3 = bundle_of("b3");
            let out = create_of(owned.manifest.as_str(), &b3, "c3", &[]);
            assert_eq!(
                out.status.code(),
                Some(0),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            // unpack/ は子の中で消えて閉じた（警告の行も出ない）。
            assert!(
                out.stderr.is_empty(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(entries(&images_dir.join("staging")).is_empty());
            let hex = owned.config.as_str().strip_prefix("sha256:").expect("hex");
            let file = images_dir
                .join("rootfs/sha256")
                .join(hex)
                .join("rootfs/sub.txt");
            let meta = std::fs::metadata(&file).expect("sub.txt");
            assert_eq!(Some(meta.uid()), uid_map.host_id_of(1));
            assert_eq!(Some(meta.gid()), gid_map.host_id_of(1));
            assert_ne!(meta.uid(), std::fs::metadata(&tmp.0).expect("tmp").uid());
            let _ = writeln!(
                std::io::stderr().lock(),
                "range-mapped overlay lower is subordinate-owned"
            );
        }
    } else {
        let (op, code) = op_and_code(&out);
        let message = match code.as_str() {
            "FAILED_PRECONDITION" if range_mapped => {
                "cannot extract image layers in a user namespace"
            }
            "PERMISSION_DENIED" => fandhe_container_core::oci_runtime::ROOTFUL_REFUSED_MESSAGE,
            other => panic!(
                "unexpected code {other}: {}",
                String::from_utf8_lossy(&out.stderr)
            ),
        };
        assert_eq!(op, "create");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            code_json("create", &code, message)
        );
        assert_eq!(entries(&b1), ["config.json"]);
        assert!(!root.join("c1").exists());
        if range_mapped {
            // 子の中で消せない作りかけの unpack/ は、ホスト権限で消さずに残す（#5494・#5698）。
            let staging = entries(&images_dir.join("staging"));
            assert_eq!(staging.len(), 1, "{staging:?}");
            let unpack = images_dir.join("staging").join(&staging[0]).join("unpack");
            assert_eq!(entries(&unpack.join("entry")), ["rootfs"]);
        }
    }

    // 2 層目の diff_id を壊したイメージは展開で失敗し、bundle・状態を残さない（#5717）。範囲写像の展開はホストで
    // 行わないので、範囲写像の層の検証の失敗は子の中の失敗で、作りかけの unpack/ は子の中で消えて staging も閉じる。
    let bad = {
        let store = ImageStore::open(&images_dir).expect("open images");
        let tars = image_fixture::three_layer_tars();
        image_fixture::seed_image(&store, "overlay-bad", &tars, Some(1), true)
    };
    let before = entries(&images_dir.join("staging"));
    let b4 = bundle_of("b4");
    let out = create_of(bad.manifest.as_str(), &b4, "c4", &[]);
    assert_eq!(op_and_code(&out).0, "create");
    assert_eq!(entries(&b4), ["config.json"]);
    assert!(!root.join("c4").exists());
    let left = entries(&images_dir.join("staging"))
        .len()
        .checked_sub(before.len())
        .expect("staging entries are never removed by a failed create");
    let verify = code_json("create", "INTERNAL", "image layer failed verification");
    let stderr = String::from_utf8_lossy(&out.stderr);
    match (op_and_code(&out).1.as_str(), range_mapped) {
        // 子の中の展開が層の検証で失敗した（子に入れないときは別の固定文言）。
        ("INTERNAL", true) if stderr == verify => {
            assert_eq!(
                left, 0,
                "the child removed unpack/ and the session was closed"
            );
            use std::io::Write as _;
            let _ = writeln!(
                std::io::stderr().lock(),
                "range-mapped overlay failed extraction removed in userns"
            );
        }
        ("INTERNAL", false) if stderr == verify => assert_eq!(left, 0),
        ("PERMISSION_DENIED", false) => assert_eq!(left, 0),
        // 子に入れない: 作りかけの unpack/ はホスト権限で消さずに残す。
        ("FAILED_PRECONDITION", true) => {
            let refused = "cannot extract image layers in a user namespace";
            assert_eq!(stderr, code_json("create", "FAILED_PRECONDITION", refused));
            assert_eq!(left, 1);
        }
        _ => panic!("unexpected failure: {stderr}"),
    }
}

/// 1 本目の entry の uid・gid を `id` にした ustar（ヘッダの検査和を付け直す）。
#[cfg(target_os = "linux")]
fn owned_by(mut tar: Vec<u8>, id: u32) -> Vec<u8> {
    let field = format!("{id:07o}\0");
    tar[108..116].copy_from_slice(field.as_bytes());
    tar[116..124].copy_from_slice(field.as_bytes());
    tar[148..156].copy_from_slice(b"        ");
    let sum: u32 = tar[..512].iter().map(|b| u32::from(*b)).sum();
    tar[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    tar
}

/// OCI-7・ERR-1・SEC-1・#4698: 実バイナリの `image rm` の使用中エラーが参照中のコンテナ ID を載せる。
/// ID は先頭 5 件（超えた分は件数）、1 件 64 バイトまでで、`code`・終了コード（5）は変えない。
/// 参照は別の状態ルートの scope で登録する（照合で外れず拒否が残る）。制御文字の無害化は単体試験で見る。
#[cfg(target_os = "linux")]
#[test]
fn oci7_err1_sec1_4698_image_rm_in_use_names_container_ids() {
    use fandhe_container_oci::image_management::{ContainerRefId, ImageStore};

    let tmp = TmpDir::new("inuse");
    let images_dir = tmp.0.join("images");
    std::fs::create_dir_all(images_dir.join("blobs").join("sha256")).expect("images");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&images_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod");
    }
    let scope = "fedcba9876543210fedcba9876543210";
    let long_id = "L".repeat(100);
    let (many, long) = {
        let store = ImageStore::open(&images_dir).expect("open images");
        let tars = image_fixture::three_layer_tars();
        let many = image_fixture::seed_image(&store, "inuse-many", &tars, None, true).manifest;
        let long = image_fixture::seed_image(&store, "inuse-long", &tars, None, true).manifest;
        let mut refs: Vec<(String, &_)> = (1..=7).map(|i| (format!("web-{i}"), &many)).collect();
        refs.push((long_id.clone(), &long));
        for (id, manifest) in refs {
            let key = ContainerRefId::new(&format!("{scope}.{id}")).expect("ref id");
            store
                .register_container_ref(&key, manifest)
                .expect("register");
        }
        (many.as_str().to_owned(), long.as_str().to_owned())
    };
    let root_s = tmp.0.join("state").to_str().expect("utf8").to_owned();
    let images_s = images_dir.to_str().expect("utf8").to_owned();
    let rm = |extra: &[&str], target: &str| {
        let mut args = vec!["--root", &root_s, "image", "rm"];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--image-root", &images_s, target]);
        run(&args)
    };
    let refused = |out: &Output, message: &str| {
        assert_eq!(
            out.status.code(),
            Some(5),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
        let want = format!(
            "{{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"{message}\"}}\n"
        );
        assert_eq!(String::from_utf8_lossy(&out.stderr), want);
    };
    let hint = "; use --force to untag images used only by stopped containers";
    let five = "image is in use by container(s): web-1, web-2, web-3, web-4, web-5 and 2 more";

    refused(&rm(&[], &many), &format!("{five}{hint}"));
    refused(&rm(&["--force"], &many), five);
    let cut = format!("image is in use by container(s): {}...", "L".repeat(64));
    refused(&rm(&[], &long), &format!("{cut}{hint}"));
}

/// exec の再実行経路の結合試験が使う、偽の systemd-run の本体（SUP-6・REPAIR-12）。先頭 6 引数（`USER_SCOPE_WRAPPER_ARGS`）を
/// 落として、同じディレクトリの `scenario`（sh）を source する。シナリオは再実行された子の代役で、残りの引数
/// （自分の実行ファイルと元の argv）を `"$@"` として受け取る。
#[cfg(target_os = "linux")]
const FAKE_EXEC_WRAPPER_BODY: &str = r#"d=$(dirname "$0")
[ "$1 $2 $3 $4 $5 $6" = "--user --scope --quiet -p Delegate=yes --" ] || exit 99
shift 6
start() { printf '\036fandhe-exec-start:%s\n' "$FANDHE_CONTAINER_EXEC_START_NONCE" >&2; }
marker() { : > "$FANDHE_CONTAINER_EXEC_RESULT_FILE"; }
noise() { echo 'Failed to connect to bus: No medium found' >&2; }
. "$d/scenario""#;

/// 親の猶予を短くする（試験専用 feature `start-test-support` の環境変数。期限超過の試験が 14 秒待たないため）。
#[cfg(target_os = "linux")]
const FAST_GRACE: (&str, &str) = ("FANDHE_CONTAINER_TEST_EXEC_PARENT_GRACE_MS", "300");

/// 再実行経路の試験の土台: Running のコンテナ `c1` を持つ状態ルート、偽の systemd-run（シナリオ差し替え式）。
#[cfg(target_os = "linux")]
struct ExecRerun {
    _tmp: TmpDir,
    dir: std::path::PathBuf,
    cli: std::path::PathBuf,
    root_s: String,
    scope: FakeScope,
}

#[cfg(target_os = "linux")]
impl ExecRerun {
    fn new(tag: &str) -> Self {
        use fandhe_container_core::state_store::{FileStateStore, StateRoot};
        use fandhe_container_core::traits::{
            ContainerId, ContainerStatus, GetStateRequest, StateStore as _, UpdateStateRequest,
        };
        let tmp = TmpDir::new(tag);
        let dir = isolated_cli_dir(tag);
        let cli = dir.join("fandhe-container");
        let (root, root_s) = prepare_c1(&tmp, &cli);
        // 再実行の前の検査（記録が Running）を通すため、CLI の create が作った記録を Running へ進める。
        let store =
            FileStateStore::open(StateRoot::from_override(root).expect("root")).expect("open");
        let id = ContainerId::new("c1").expect("id");
        let rec = store.get(&GetStateRequest::new(id.clone())).expect("get");
        store
            .update(&UpdateStateRequest::new(
                ContainerStatus::running(id, std::num::NonZeroU32::new(4242)),
                rec.revision(),
            ))
            .expect("running");
        let scope = FakeScope::new(&dir, &tmp);
        install_fake_exe(&dir, "fake-systemd-run", FAKE_EXEC_WRAPPER_BODY);
        Self {
            _tmp: tmp,
            dir,
            cli,
            root_s,
            scope,
        }
    }

    /// シナリオ（子の代役）を差し替えて `exec c1 /bin/true` を実行する。
    fn run(&self, scenario: &str, timeout_secs: &str) -> Output {
        self.run_with(scenario, &["--timeout", timeout_secs])
    }

    /// [`Self::run`] で、`<id>` の前のオプションを `options` にする。
    fn run_with(&self, scenario: &str, options: &[&str]) -> Output {
        std::fs::write(self.dir.join("scenario"), scenario).expect("scenario");
        let mut args = vec!["--root", &self.root_s, "exec"];
        args.extend_from_slice(options);
        args.extend_from_slice(&["c1", "/bin/true"]);
        self.scope.run(
            &self.cli,
            &args,
            &[(FAST_GRACE.0, std::ffi::OsStr::new(FAST_GRACE.1))],
        )
    }

    /// [`Self::run_with`] で、標準入出力を呼び出し側が選べるよう起動前の `Command` を返す（stderr は pipe）。
    fn command(&self, scenario: &str, options: &[&str]) -> Command {
        std::fs::write(self.dir.join("scenario"), scenario).expect("scenario");
        let mut cmd = Command::new(&self.cli);
        cmd.args(["--root", &self.root_s, "exec"])
            .args(options)
            .args(["c1", "/bin/true"])
            .env("FANDHE_CONTAINER_TEST_SYSTEMD_RUN", &self.scope.systemd_run)
            .env("XDG_RUNTIME_DIR", &self.scope.xdg)
            .env(FAST_GRACE.0, FAST_GRACE.1)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }
}

#[cfg(target_os = "linux")]
impl Drop for ExecRerun {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// SUP-6・CLI-1・REPAIR-12: 再実行した子がコマンドを走らせ終えたとき、親 CLI は子の終了コードをそのまま返す（0 と 3）。
/// wrapper（systemd-run）が開始行の前に出した診断は捨て、stdout / stderr は空のまま。
#[cfg(target_os = "linux")]
#[test]
fn sup6_cli1_rerun_passes_through_child_exit_code() {
    let t = ExecRerun::new("rr-exit");
    for code in [0, 3] {
        let out = t.run(&format!("noise; start; marker; exit {code}"), "30");
        assert_eq!(out.status.code(), Some(code));
        assert!(out.stdout.is_empty());
        assert_eq!(String::from_utf8_lossy(&out.stderr), "");
    }
}

/// SEC-1・CLI-1・#4639: `--env-file` の値は、親 CLI・`systemd-run`・委譲スコープ内の CLI の argv と、子へ渡す環境変数の
/// どれにも現れない（載るのはパスだけ）。同じ値を `--env` で渡すと 3 つの argv に現れる（観測点が値を拾えることの対照）。
#[cfg(target_os = "linux")]
#[test]
fn sec1_cli1_4639_env_file_value_never_reaches_any_argv() {
    // 偽の systemd-run の時点で写す。`$PPID` は親 CLI、`$$` は systemd-run、`"$@"` は委譲スコープ内で走る argv。
    const CAPTURE: &str = r#"cat "/proc/$PPID/cmdline" > "$d/seen-parent"
cat "/proc/$$/cmdline" > "$d/seen-wrapper"
printf '%s\0' "$@" > "$d/seen-inner"
cat "/proc/$$/environ" > "$d/seen-environ"
start; marker; exit 0"#;
    let t = ExecRerun::new("rr-envfile");
    let file = write_env_file(&t.dir, "secret.env", b"TOKEN=s3cr3t-4639\n", 0o600);
    let seen = |options: &[&str]| {
        let out = t.run_with(CAPTURE, options);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        ["parent", "wrapper", "inner", "environ"].map(|n| {
            let raw = std::fs::read(t.dir.join(format!("seen-{n}"))).expect(n);
            String::from_utf8_lossy(&raw).replace('\0', "\n")
        })
    };

    let [parent, wrapper, inner, environ] = seen(&["--env-file", &file]);
    for (name, argv) in [
        ("parent", &parent),
        ("wrapper", &wrapper),
        ("inner", &inner),
    ] {
        assert!(!argv.contains("s3cr3t-4639"), "{name}: {argv}");
        assert!(
            argv.contains(&format!("\n--env-file\n{file}\nc1\n")),
            "{name}: {argv}"
        );
    }
    assert!(environ.contains("FANDHE_CONTAINER_EXEC_"), "{environ}");
    assert!(!environ.contains("s3cr3t-4639"), "{environ}");

    let [parent, wrapper, inner, _] = seen(&["--env", "TOKEN=s3cr3t-4639"]);
    for argv in [parent, wrapper, inner] {
        assert!(argv.contains("\nTOKEN=s3cr3t-4639\n"), "{argv}");
    }
}

/// SEC-1・CLI-1・ERR-1・#4639: `exec` も `create` と同じ検査で不正な `--env-file` を INVALID_ARGUMENT（2）で拒否し、
/// systemd-run を起動しない。親の検査の後に緩められたファイルは、委譲スコープ内の CLI も拒否する。
#[cfg(target_os = "linux")]
#[test]
fn sec1_cli1_4639_bad_env_file_is_rejected_by_exec() {
    let t = ExecRerun::new("rr-envbad");
    let error = |message: &str| {
        format!(
            "{{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INVALID_ARGUMENT\",\"message\":\"{message}\"}}\n"
        )
    };
    let writable = "env file must not be writable by group or others";
    let good = write_env_file(&t.dir, "good.env", b"A=1\n", 0o600);
    let link = t.dir.join("link.env");
    std::os::unix::fs::symlink(&good, &link).expect("symlink");
    for (file, message) in [
        (
            link.to_str().expect("utf8").to_owned(),
            "env file must not be a symlink",
        ),
        (
            write_env_file(&t.dir, "group.env", b"A=1\n", 0o620),
            writable,
        ),
        (
            write_env_file(&t.dir, "line.env", b"A=1\ns3cr3t-4639\n", 0o600),
            "invalid env file line 2: env entry must be KEY=VALUE",
        ),
    ] {
        let out = t.run_with(": > \"$d/started\"", &["--env-file", &file]);
        assert_eq!(out.status.code(), Some(2), "{file}");
        assert_eq!(String::from_utf8_lossy(&out.stderr), error(message));
        assert!(!t.dir.join("started").exists(), "{file}");
    }

    let out = t.run_with(
        "chmod g+w \"$d/good.env\"; exec \"$@\"",
        &["--env-file", &good],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(String::from_utf8_lossy(&out.stderr), error(writable));
}

/// SUP-6・ERR-1・ERR-2・REPAIR-12: 子が出した構造化エラー（stderr の JSON 1 行）は開始行の後ろだけを一字一句転送し、
/// 終了コードは子のもの。wrapper の診断は混ざらない。
#[cfg(target_os = "linux")]
#[test]
fn sup6_err1_rerun_forwards_structured_error_after_start_line() {
    let t = ExecRerun::new("rr-json");
    let line =
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"NOT_FOUND\",\"message\":\"gone\"}";
    let out = t.run(
        &format!("noise; start; printf '%s\\n' '{line}' >&2; marker; exit 3"),
        "30",
    );
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(String::from_utf8_lossy(&out.stderr), format!("{line}\n"));
    assert!(out.stdout.is_empty());
}

/// SUP-6・ERR-2・REPAIR-12: wrapper 自身の失敗（開始行も目印も無いまま終了）は、終了コードがコマンドの失敗と重なる
/// 7 でも UNAVAILABLE（9）の固定文言になり、wrapper の診断は漏れない。
#[cfg(target_os = "linux")]
#[test]
fn sup6_err2_rerun_distinguishes_wrapper_failure_from_command_exit() {
    let t = ExecRerun::new("rr-wrap");
    let out = t.run("noise; exit 7", "30");
    assert_eq!(out.status.code(), Some(9));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"UNAVAILABLE\",\"message\":\"the user scope wrapper failed before running the command\"}\n"
    );
    assert!(out.stdout.is_empty());
    // 開始行はあるが目印が無い（子が最後まで走っていない）場合も wrapper の失敗として扱う。
    let out = t.run("start; exit 7", "30");
    assert_eq!(out.status.code(), Some(9));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("the user scope wrapper failed"),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// SUP-6・REPAIR-5・REPAIR-12: 期限（`--timeout 1` + 猶予 300ms）を超えて止まっている子は、親が SIGKILL して回収し、
/// TIMEOUT（7）の構造化エラーで終わる。子の pid が残っていないことを `/proc` で確かめる。
#[cfg(target_os = "linux")]
#[test]
fn sup6_repair5_rerun_kills_and_reaps_child_after_deadline() {
    let t = ExecRerun::new("rr-timeout");
    let pidfile = t.dir.join("child.pid");
    let started = Instant::now();
    let out = t.run(
        &format!("echo $$ > '{}'; exec sleep 300", pidfile.display()),
        "1",
    );
    assert_eq!(out.status.code(), Some(7));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"TIMEOUT\",\"message\":\"exec timed out waiting for the user scope command\"}\n"
    );
    assert!(started.elapsed() < Duration::from_secs(20), "bounded wait");
    let pid: u32 = std::fs::read_to_string(&pidfile)
        .expect("pidfile")
        .trim()
        .parse()
        .expect("pid");
    assert!(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "child {pid} must be killed and reaped"
    );
}

/// SUP-6・CLI-1・SEC-4・REPAIR-12: 偽の wrapper が本物の CLI を子として exec する（親 pid の環境変数だけ偽の値にする）と、
/// 子は親の追従の確認で fail-closed に失敗し（UNAVAILABLE・9）、その構造化エラーを親が転送する。
/// wrapper の失敗の固定文言ではなく子自身の文言であることで、子の経路を通ったことを照合する。
#[cfg(target_os = "linux")]
#[test]
fn sup6_cli1_rerun_real_child_fails_closed_when_parent_pid_mismatches() {
    let t = ExecRerun::new("rr-real");
    let out = t.run("FANDHE_CONTAINER_EXEC_PARENT_PID=1 exec \"$@\"", "30");
    assert_eq!(out.status.code(), Some(9));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"UNAVAILABLE\",\"message\":\"the exec parent is gone\"}\n"
    );
    assert!(out.stdout.is_empty());
}

/// SUP-6・CLI-1（#2712）: コマンドの標準出力と標準エラーは混ざらずに届く。標準入力は `--interactive` のときだけ
/// EOF まで届き、pipe の容量を超えても欠けない。
#[cfg(target_os = "linux")]
#[test]
fn sup6_cli1_2712_rerun_relays_the_standard_streams() {
    use std::io::Write as _;

    let t = ExecRerun::new("rr-stdio");
    let input: Vec<u8> = (0..1u32 << 18).flat_map(u32::to_le_bytes).collect();
    for (options, want) in [
        (&[][..], &[][..]),
        (&["-i"], &input),
        (&["--interactive"], &input),
    ] {
        let mut child = t
            .command("start; printf 'warn' >&2; cat; marker; exit 3", options)
            .spawn()
            .expect("spawn");
        let mut stdin = child.stdin.take().expect("stdin");
        let data = input.clone();
        // `--interactive` が無ければ誰も読まないので、書き込みの失敗は見ない。
        let writer = thread::spawn(move || drop(stdin.write_all(&data)));
        let out = collect(child);
        writer.join().expect("writer");
        assert_eq!(out.status.code(), Some(3), "{options:?}");
        assert_eq!(out.stdout.len(), want.len(), "{options:?}");
        assert!(out.stdout == want, "{options:?}: the bytes differ");
        assert_eq!(String::from_utf8_lossy(&out.stderr), "warn", "{options:?}");
    }
}

/// SUP-6・SEC-5・SEC-1（#5869）: スコープの内側へ渡す pipe は、どの uid でもパスで開き直せるよう、stdin が 0444、
/// stdout・stderr が 0222（逆向きには開かせない。#5876）。利用者から渡された fd は、ファイルでも pipe でも所有者と mode が変わらない。
#[cfg(target_os = "linux")]
#[test]
fn sup6_sec5_5869_only_the_relay_pipes_are_reopenable() {
    use std::io::Write as _;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let t = ExecRerun::new("rr-reopen");
    let path = t.dir.join("caller");
    std::fs::write(&path, "").expect("caller file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let file = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .expect("open");
    let (stdin, mut input) = std::io::pipe().expect("pipe");
    let (mut errors, stderr) = std::io::pipe().expect("pipe");
    input.write_all(b"in").expect("input");
    drop(input);
    let caller = [
        std::fs::File::from(OwnedFd::from(stdin)),
        file,
        std::fs::File::from(OwnedFd::from(stderr)),
    ];
    let facts = || {
        caller.each_ref().map(|f| {
            let m = f.metadata().expect("metadata");
            (m.ino(), m.uid(), m.gid(), m.mode())
        })
    };
    let before = facts();
    let [stdin, stdout, stderr] = caller.each_ref().map(|f| f.try_clone().expect("clone"));
    let script = "start; stat -L -c '%a %F' /proc/$$/fd/0 /proc/$$/fd/1 /proc/$$/fd/2; \
                  cat /proc/$$/fd/0; echo err > /proc/$$/fd/2; marker; exit 0";
    let mut command = t.command(script, &["-i"]);
    command.stdin(stdin).stdout(stdout).stderr(stderr);
    let out = collect(command.spawn().expect("spawn"));
    drop(command);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(facts(), before);
    drop(caller);
    let mut text = String::new();
    errors.read_to_string(&mut text).expect("errors");
    assert_eq!(text, "err\n");
    assert_eq!(
        std::fs::read_to_string(&path).expect("caller file"),
        "444 fifo\n222 fifo\n222 fifo\nin"
    );
}

/// SUP-6・CLI-1（#2712）: 標準出力の読み手が先に閉じたら（`exec ... | head -1`）、コマンドの書き込みも失敗して終わる。
/// 終了コードはコマンドのもので、エラー行は出ない。
#[cfg(target_os = "linux")]
#[test]
fn sup6_cli1_2712_rerun_stops_the_output_when_the_reader_closes() {
    let t = ExecRerun::new("rr-epipe");
    let mut child = t
        .command("start; yes; marker; exit 5", &["--timeout", "20"])
        .spawn()
        .expect("spawn");
    let mut stdout = child.stdout.take().expect("stdout");
    let mut first = [0u8; 2];
    stdout.read_exact(&mut first).expect("first line");
    assert_eq!(&first, b"y\n");
    drop(stdout);
    let out = collect(child);
    assert_eq!(out.status.code(), Some(5));
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

/// ERR-1・ERR-2・REPAIR-5（#2712）: 利用者側の読み書きが失敗したとき・期限までに読まれないときは、コマンドが成功しても
/// 構造化エラーで終わる（欠けた入出力を成功に見せない）。
#[cfg(target_os = "linux")]
#[test]
fn err1_repair5_2712_incomplete_relay_is_reported() {
    let t = ExecRerun::new("rr-short");
    let error = |code: &str, message: &str| {
        format!(
            "{{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"{code}\",\"message\":\"{message}\"}}\n"
        )
    };
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("/dev/full");
    let out = collect(
        t.command("start; echo lost; marker; exit 0", &[])
            .stdout(full)
            .spawn()
            .expect("spawn"),
    );
    assert_eq!(out.status.code(), Some(9));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        error("UNAVAILABLE", "failed to write the command output")
    );

    // ディレクトリの read は EISDIR になる。標準入力を読まずにすぐ終わるコマンドでも同じ（#5863）。
    for command in ["cat", ":"] {
        let out = collect(
            t.command(&format!("start; {command}; marker; exit 0"), &["-i"])
                .stdin(std::fs::File::open("/").expect("open /"))
                .spawn()
                .expect("spawn"),
        );
        assert_eq!(out.status.code(), Some(9), "{command}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            error("UNAVAILABLE", "failed to read the standard input"),
            "{command}"
        );
    }

    // 読み手の pipe（64 KiB）を超え、中継の pipe と合わせれば収まる量。子は終わるが、中継は期限まで詰まる。
    let mut child = t
        .command(
            "start; head -c 100000 /dev/zero; marker; exit 0",
            &["--timeout", "1"],
        )
        .spawn()
        .expect("spawn");
    let unread = child.stdout.take().expect("stdout");
    let out = collect(child);
    drop(unread);
    assert_eq!(out.status.code(), Some(7));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        error(
            "TIMEOUT",
            "exec timed out while relaying the command output"
        )
    );
}

/// ERR-1・ERR-2（#2712）: コマンドの標準エラーを書けなければ、コマンドが成功しても UNAVAILABLE（9）で終わる。
/// エラー行も同じ書き先なので読めず、終了コードだけが伝わる。標準出力は欠けない。
#[cfg(target_os = "linux")]
#[test]
fn err1_2712_unwritable_stderr_is_reported() {
    let t = ExecRerun::new("rr-errfull");
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("/dev/full");
    let out = collect(
        t.command("start; echo out; echo lost >&2; marker; exit 0", &[])
            .stderr(full)
            .spawn()
            .expect("spawn"),
    );
    assert_eq!(out.status.code(), Some(9));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "out\n");
}

/// [`exec_terminal_role`] に場面を渡す環境変数。
#[cfg(target_os = "linux")]
const TERMINAL_ROLE_ENV: &str = "FANDHE_CONTAINER_TEST_TERMINAL_ROLE";

/// 利用者の端末の代わりの pty。
#[cfg(target_os = "linux")]
#[path = "support/pty.rs"]
mod pty;

/// 端末の試験で、内側の CLI とコマンドの代わりをする役（環境変数が無ければ何もしない）。master を標準入力の socket へ送って
/// 手放し、slave を使う。`lines` は 20000 行で終わり、`endless` は書けなくなる（`EIO`）まで書き、`input` は 1 行読んで返す。
/// `winch` は slave を制御端末にしたシェルで、`SIGWINCH` を受けたら端末の大きさを書いて終わる。
#[cfg(target_os = "linux")]
#[test]
fn exec_terminal_role() {
    use std::io::{BufRead as _, Write as _};
    use std::os::fd::AsFd as _;

    let Ok(mode) = std::env::var(TERMINAL_ROLE_ENV) else {
        return;
    };
    let (master, _path, mut terminal) = pty::open_pty();
    let channel = std::io::stdin().as_fd().try_clone_to_owned().expect("dup");
    let deadline = Instant::now() + Duration::from_secs(10);
    fandhe_container_supervisor::stream_exec::channel::send_pty_master(
        &channel.into(),
        master.as_fd(),
        deadline,
    )
    .expect("send");
    drop(master);
    if mode == "lines" {
        terminal
            .write_all(&b"line\n".repeat(20_000))
            .expect("write");
        return;
    }
    if mode == "winch" {
        let script = "trap 'stty size; exit 0' WINCH; echo ready; while sleep 0.05; do :; done";
        let stdio = || terminal.try_clone().expect("dup");
        let mut shell = Command::new("setsid");
        shell.args(["--ctty", "--wait", "sh", "-c", script]);
        shell.stdin(stdio()).stdout(stdio()).stderr(stdio());
        let status = reap::run_within(&mut shell, reap::reap_within());
        assert!(status.is_ok_and(|s| s.success()));
        return;
    }
    if mode == "input" {
        terminal.write_all(b"ready\n").expect("write");
        let mut line = String::new();
        // 外側がシグナルで終わると端末が閉じ、読み取りは空かエラーで戻る。
        if std::io::BufReader::new(&terminal)
            .read_line(&mut line)
            .is_ok_and(|n| n > 0)
        {
            write!(terminal, "got {line}").expect("write");
        }
        return;
    }
    let error = loop {
        if let Err(e) = terminal.write_all(b"y\n") {
            break e;
        }
    };
    assert_eq!(error.raw_os_error(), Some(5), "{error}");
}

/// [`exec_terminal_role`] を `mode` で走らせるシナリオの断片。
#[cfg(target_os = "linux")]
fn terminal_role(mode: &str) -> String {
    let exe = std::env::current_exe().expect("current_exe");
    format!(
        "{TERMINAL_ROLE_ENV}={mode} '{}' --exact exec_terminal_role --test-threads=1",
        exe.display()
    )
}

/// `child` の標準出力の先頭 `n` バイトを期限つきで読み、残りを読めるよう標準出力を `child` へ戻す。読めなければ `child` を
/// 止めて回収し、失敗させる（REPAIR-5）。
#[cfg(target_os = "linux")]
fn read_first(child: &mut std::process::Child, n: usize) -> Vec<u8> {
    let mut stdout = child.stdout.take().expect("stdout");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = vec![0u8; n];
        let read = stdout.read_exact(&mut buf);
        let _ = tx.send(read.map(|()| (stdout, buf)));
    });
    match rx.recv_timeout(CHILD_TIMEOUT) {
        Ok(Ok((stdout, buf))) => {
            child.stdout = Some(stdout);
            buf
        }
        other => {
            reap::reap_or_report(child, reap::reap_within());
            panic!("the first {n} bytes of the output: {other:?}");
        }
    }
}

/// SUP-6・CLI-1（#5863）: `--tty` は、利用者の標準入出力が端末でなくても、内側から受けた端末の出力（改行は CRLF）を最後まで
/// 標準出力へ写し、終了コードを返す。内側の標準出力は混ぜず、標準エラー（内側のエラー行）は標準エラーへ届く。
#[cfg(target_os = "linux")]
#[test]
fn sup6_cli1_5863_rerun_relays_the_terminal_output() {
    let t = ExecRerun::new("rr-tty");
    let scenario = format!(
        "start; echo hidden; {} || exit 90; printf warn >&2; marker; exit 3",
        terminal_role("lines")
    );
    for flag in ["-t", "--tty"] {
        let out = t.run_with(&scenario, &[flag]);
        assert_eq!(String::from_utf8_lossy(&out.stderr), "warn", "{flag}");
        assert_eq!(out.status.code(), Some(3), "{flag}");
        assert_eq!(out.stdout.len(), 120_000, "{flag}");
        assert!(out.stdout == b"line\r\n".repeat(20_000), "{flag}");
    }
}

/// SUP-6・CLI-1・REPAIR-5（#5863）: `-i -t` は利用者の端末を raw モードにして入力を中継し、正常終了・エラー・SIGINT・
/// SIGTERM・SIGHUP のどれで終わっても、端末の設定を始める前とまったく同じに戻す。
#[cfg(target_os = "linux")]
#[test]
fn sup6_cli1_5863_interactive_terminal_is_raw_and_restored() {
    use std::io::Write as _;
    use std::os::unix::process::ExitStatusExt as _;
    let t = ExecRerun::new("rr-ttyraw");
    let (master, path, slave) = pty::open_pty();
    let mut user = std::fs::File::from(master.into_owned_fd());
    // 既定と違う設定から始める（決まった値へ「戻す」実装を見逃さない）。
    pty::stty(&path, &["-ixon", "erase", "^H"]);
    let before = pty::stty(&path, &["-g"]);
    let seen = t.dir.join("seen");
    let session = format!(
        "start; {} || exit 90; marker; exit 3",
        terminal_role("input")
    );
    // (内側のシナリオ, 送るシグナル, 終了コード)
    for (inner, signal, code) in [
        (session.as_str(), None, Some(3)),
        ("noise; exit 7", None, Some(9)),
        (&session, Some(("-INT", 2)), None),
        (&session, Some(("-TERM", 15)), None),
        (&session, Some(("-HUP", 1)), None),
    ] {
        let case = format!("{signal:?} {code:?}");
        let mut child = t
            .command(
                &format!("stty -F {path} -g > \"$d/seen\"; {inner}"),
                &["-it", "--timeout", "20"],
            )
            .stdin(slave.try_clone().expect("dup"))
            .spawn()
            .expect("spawn");
        if code != Some(9) {
            assert_eq!(read_first(&mut child, 7), b"ready\r\n", "{case}");
        }
        if let Some((name, _)) = signal {
            let mut kill = Command::new("kill");
            kill.args([name, &child.id().to_string()]);
            let kill = reap::run_within(&mut kill, reap::reap_within());
            assert!(kill.is_ok_and(|s| s.success()), "{case}");
        } else if code == Some(3) {
            // raw モードなので Enter は CR のまま渡り、コンテナ側の端末が改行にする。
            user.write_all(b"hello\r").expect("type");
        }
        let out = collect(child);
        if code == Some(3) {
            let output = String::from_utf8_lossy(&out.stdout);
            assert_eq!(output, "hello\r\ngot hello\r\n", "{case}");
        }
        assert_eq!(out.status.code(), code, "{case}");
        assert_eq!(out.status.signal(), signal.map(|(_, n)| n), "{case}");
        let raw = std::fs::read_to_string(&seen).expect("seen");
        assert!(!raw.is_empty() && raw != before, "{case}: not raw: {raw}");
        assert_eq!(pty::stty(&path, &["-g"]), before, "{case}");
    }
}

/// SUP-6・CLI-1（#5863）: `--tty` は利用者の端末の始めの大きさを内側へ渡し、途中で変えた大きさをコンテナの端末へ写して
/// コマンドへ `SIGWINCH` を届ける。どちらも端末でなければ大きさを渡さず、起動した環境に残る同名の変数も継承しない（#5983）。
#[cfg(target_os = "linux")]
#[test]
fn sup6_cli1_5863_window_size_is_passed_and_followed() {
    let t = ExecRerun::new("rr-ttysize");
    let seen = t.dir.join("seen");
    let scenario = |mode: &str| {
        format!(
            "printf %s \"${{FANDHE_CONTAINER_EXEC_WINDOW_SIZE-unset}}\" > \"$d/seen\"; start; {} || exit 90; marker; exit 3",
            terminal_role(mode)
        )
    };
    let (_user, path, slave) = pty::open_pty();
    for flag in ["-t", "-it"] {
        pty::stty(&path, &["rows", "31", "cols", "97"]);
        let mut child = t
            .command(&scenario("winch"), &[flag, "--timeout", "20"])
            .stdin(slave.try_clone().expect("dup"))
            .spawn()
            .expect("spawn");
        assert_eq!(read_first(&mut child, 7), b"ready\r\n", "{flag}");
        assert_eq!(std::fs::read_to_string(&seen).expect("seen"), "31 97");
        pty::stty(&path, &["rows", "45", "cols", "132"]);
        let out = collect(child);
        assert_eq!(String::from_utf8_lossy(&out.stdout), "45 132\r\n", "{flag}");
        assert_eq!(out.status.code(), Some(3), "{flag}");
    }
    for inherited in [None, Some("50 200")] {
        let mut command = t.command(&scenario("lines"), &["-t"]);
        command.envs(inherited.map(|size| ("FANDHE_CONTAINER_EXEC_WINDOW_SIZE", size)));
        let out = collect(command.spawn().expect("spawn"));
        assert_eq!(out.status.code(), Some(3), "{inherited:?}");
        let passed = std::fs::read_to_string(&seen).expect("seen");
        assert_eq!(passed, "unset", "{inherited:?}");
    }
}

/// CLI-1・ERR-1（#5863）: 標準入力が端末でない `-i -t` は、再実行の前に FAILED_PRECONDITION（5）で断る（docker/cli と同じ）。
#[cfg(target_os = "linux")]
#[test]
fn cli1_err1_5863_interactive_terminal_needs_a_terminal() {
    let t = ExecRerun::new("rr-ttyno");
    let out = t.run_with(": > \"$d/started\"", &["-i", "-t"]);
    assert_eq!(out.status.code(), Some(5));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"the standard input must be a terminal when --interactive and --tty are used together\"}\n"
    );
    assert!(!t.dir.join("started").exists());
}

/// ERR-1・ERR-2（#5863）: 利用者の端末を読めなければ、出力を最後まで写しコマンドが成功しても、UNAVAILABLE（9）で終わる
/// （入力の終わりと取り違えない）。標準入力を読まずにすぐ終わるコマンドでも同じ。
#[cfg(target_os = "linux")]
#[test]
fn err1_5863_unreadable_terminal_input_is_reported() {
    use std::os::unix::fs::OpenOptionsExt as _;
    let t = ExecRerun::new("rr-ttyin");
    let (_master, path, _slave) = pty::open_pty();
    // 書き込み専用で開いた端末の read は EBADF になる。0o400 は `O_NOCTTY`。
    let unreadable = std::fs::File::options()
        .write(true)
        .custom_flags(0o400)
        .open(&path)
        .expect("slave");
    let scenario = format!(
        "start; {} || exit 90; marker; exit 0",
        terminal_role("lines")
    );
    let out = collect(
        t.command(&scenario, &["-it", "--timeout", "20"])
            .stdin(unreadable)
            .spawn()
            .expect("spawn"),
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"UNAVAILABLE\",\"message\":\"failed to read the standard input\"}\n"
    );
    assert_eq!(out.status.code(), Some(9));
    assert_eq!(out.stdout.len(), 120_000);
}

/// REPAIR-5・SUP-6（#5863）: 標準出力の読み手が先に閉じたら端末も閉じ、書き続けるコマンドは期限を待たずに終わる。
/// 入力を中継していても（`-it`。利用者は何も打たない）同じ。
#[cfg(target_os = "linux")]
#[test]
fn repair5_sup6_5863_rerun_hangs_up_when_the_reader_closes() {
    let t = ExecRerun::new("rr-ttyhup");
    let (_user, _path, slave) = pty::open_pty();
    let scenario = format!(
        "start; {} || exit 90; marker; exit 5",
        terminal_role("endless")
    );
    for flag in ["-t", "-it"] {
        let mut child = t
            .command(&scenario, &[flag, "--timeout", "20"])
            .stdin(slave.try_clone().expect("dup"))
            .spawn()
            .expect("spawn");
        assert_eq!(read_first(&mut child, 3), b"y\r\n", "{flag}");
        drop(child.stdout.take());
        let out = collect(child);
        assert_eq!(String::from_utf8_lossy(&out.stderr), "", "{flag}");
        assert_eq!(out.status.code(), Some(5), "{flag}");
    }
}

/// 端末が外側へ渡るまでの上限（本番は 60 秒）を短くする（試験専用 feature `start-test-support` の環境変数）。
/// 偽の内側が立ち上がって端末を渡し終えるには十分な長さにする。
#[cfg(target_os = "linux")]
const FAST_HANDOVER: (&str, Duration) = (
    "FANDHE_CONTAINER_TEST_EXEC_HANDOVER_MS",
    Duration::from_secs(3),
);

/// REPAIR-5・ERR-1（#5863）: 端末が渡らなければ、全体の期限（`-t` の既定は 1 時間）を待たずに子を SIGKILL して回収し、
/// TIMEOUT（7）で終わる。利用者の端末の設定も元に戻す。
#[cfg(target_os = "linux")]
#[test]
fn repair5_err1_5863_rerun_times_out_without_the_terminal() {
    let t = ExecRerun::new("rr-ttylate");
    let (_user, path, slave) = pty::open_pty();
    let before = pty::stty(&path, &["-g"]);
    let out = collect(
        t.command(
            "echo $$ > \"$d/child.pid\"; start; exec sleep 300",
            &["-it"],
        )
        .env(FAST_HANDOVER.0, FAST_HANDOVER.1.as_millis().to_string())
        .stdin(slave)
        .spawn()
        .expect("spawn"),
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"TIMEOUT\",\"message\":\"exec timed out waiting for the user scope command\"}\n"
    );
    assert_eq!(out.status.code(), Some(7));
    let pid = std::fs::read_to_string(t.dir.join("child.pid")).expect("pidfile");
    let pid: u32 = pid.trim().parse().expect("pid");
    assert!(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "child {pid} must be killed and reaped"
    );
    assert_eq!(pty::stty(&path, &["-g"]), before);
}

/// REPAIR-5・SUP-6（#5863）: 端末が渡った後は、渡るまでの上限を過ぎてもコマンドが続き、出力が届く。
#[cfg(target_os = "linux")]
#[test]
fn repair5_sup6_5863_rerun_outlives_the_handover_limit() {
    let t = ExecRerun::new("rr-ttylong");
    let scenario = format!(
        "start; {} || exit 90; marker; exit 5",
        terminal_role("endless")
    );
    let mut child = t
        .command(&scenario, &["-t"])
        .env(FAST_HANDOVER.0, FAST_HANDOVER.1.as_millis().to_string())
        .spawn()
        .expect("spawn");
    assert_eq!(read_first(&mut child, 3), b"y\r\n");
    // 出力が届いた時刻は外側が計り始めた後なので、ここから数えれば上限を必ず過ぎる。2 秒の上乗せは、打ち切った外側が
    // 残りの出力を流す時間（1 秒）より長くするため。打ち切られていれば出力が途切れ、`read_first` が失敗する。
    let past = Instant::now() + FAST_HANDOVER.1 + Duration::from_secs(2);
    while Instant::now() < past {
        assert_eq!(read_first(&mut child, 30_000), b"y\r\n".repeat(10_000));
    }
    drop(child.stdout.take());
    let out = collect(child);
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
    assert_eq!(out.status.code(), Some(5));
}

/// ERR-1・ERR-2・SEC-1（#5863）: 端末を渡す前に内側が終われば内側の終了コードをそのまま返し、壊れた frame は成功に見せない。
/// 内側は、標準入力が socket でなければ実行役へ渡さず拒否する。
#[cfg(target_os = "linux")]
#[test]
fn err1_sec1_5863_terminal_handover_failures() {
    let t = ExecRerun::new("rr-ttyerr");
    let error = |code: &str, message: &str| {
        format!(
            "{{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"{code}\",\"message\":\"{message}\"}}\n"
        )
    };
    let inner = "FANDHE_CONTAINER_TEST_EXEC_REJECT=1 exec \"$@\"";
    for (scenario, code, stderr) in [
        ("start; echo why >&2; marker; exit 4", 4, "why\n".to_owned()),
        (
            "start; head -c 4096 /dev/zero >&0; marker; exit 0",
            9,
            error("UNAVAILABLE", "failed to receive the exec terminal"),
        ),
        (
            &format!("{inner} < /dev/null"),
            5,
            error(
                "FAILED_PRECONDITION",
                "the terminal channel inside the user scope must be a socket",
            ),
        ),
        (inner, 6, REJECTED_JSON.to_owned()),
    ] {
        let out = t.run_with(scenario, &["-t"]);
        let got = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{scenario}: {got}");
        assert!(got.ends_with(&stderr), "{scenario}: {got}");
        assert!(out.stdout.is_empty(), "{scenario}");
    }
}

/// SEC-1・SUP-6（#2712）: 委譲スコープの内側は、標準入出力が pipe でなければ実行役へ渡さず拒否する（目印の環境変数を手で
/// 与えても、利用者の端末やファイルの fd はコンテナへ渡らない）。pipe なら実行役（拒否を返す偽物）まで届く。
#[cfg(target_os = "linux")]
#[test]
fn sec1_sup6_2712_inner_cli_refuses_streams_that_are_not_pipes() {
    let t = ExecRerun::new("rr-fifo");
    let refused = "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"the standard streams inside the user scope must be pipes\"}\n";
    let inner = "FANDHE_CONTAINER_TEST_EXEC_REJECT=1 exec \"$@\"";
    for (redirect, options, code) in [
        ("> \"$d/file\"", &[][..], 5),
        ("< /dev/null", &["-i"], 5),
        // `-i` が無ければ標準入力は渡さないので、種類を問わない。
        ("< /dev/null", &[], 6),
        ("", &["-i"], 6),
    ] {
        let out = t.run_with(&format!("{inner} {redirect}"), options);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(code),
            "{redirect} {options:?}: {stderr}"
        );
        if code == 5 {
            assert_eq!(stderr, refused, "{redirect} {options:?}");
        } else {
            assert!(
                stderr.ends_with(REJECTED_JSON),
                "{redirect} {options:?}: {stderr}"
            );
        }
    }
    // stderr が pipe でない場合は、エラー行もそのファイルへ出る。
    let out = t.run_with(&format!("{inner} 2> \"$d/file\""), &[]);
    assert_eq!(out.status.code(), Some(5));
    let file = std::fs::read_to_string(t.dir.join("file")).expect("file");
    assert!(file.ends_with(refused), "{file}");
}

/// OCI-1・SUP-6・CLI-1（#2712）: `--cwd` の規則に反する値は、委譲スコープでの再実行より前に INVALID_ARGUMENT（2）。
/// 絶対パスは再実行した内側の実行役（拒否を返す偽物）まで届く。
#[cfg(target_os = "linux")]
#[test]
fn oci1_sup6_2712_cwd_is_validated_before_the_rerun() {
    let t = ExecRerun::new("rr-cwd");
    let inner = "FANDHE_CONTAINER_TEST_EXEC_REJECT=1 exec \"$@\"";
    let invalid = "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INVALID_ARGUMENT\",\"message\":\"exec stage validate: the exec cwd must be a normalized absolute path without .. components\"}\n";
    for bad in ["", "srv", "/srv/../etc"] {
        let out = t.run_with(inner, &["--cwd", bad]);
        assert_eq!(out.status.code(), Some(2), "{bad:?}");
        assert!(out.stdout.is_empty(), "{bad:?}");
        assert_eq!(String::from_utf8_lossy(&out.stderr), invalid, "{bad:?}");
    }
    let out = t.run_with(inner, &["--cwd", "/srv"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(6), "{stderr}");
    assert!(stderr.ends_with(REJECTED_JSON), "{stderr}");
}

/// SUP-6・SEC-5・CLI-1（#2712）: `--user` の形に合わない値は、委譲スコープでの再実行より前に INVALID_ARGUMENT（2）。
/// 数値と名前（#5864）は再実行した内側の実行役（拒否を返す偽物）まで届く。
#[cfg(target_os = "linux")]
#[test]
fn sup6_sec5_2712_user_is_validated_before_the_rerun() {
    let t = ExecRerun::new("rr-user");
    let inner = "FANDHE_CONTAINER_TEST_EXEC_REJECT=1 exec \"$@\"";
    let invalid = "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INVALID_ARGUMENT\",\"message\":\"the exec user must be user[:group], each a name or a numeric ID\"}\n";
    for bad in ["", "app/x", "1000:", "4294967296"] {
        // 再実行に進めば 97 で終わるので、外側で止まったと分かる。
        let out = t.run_with("exit 97", &["--user", bad]);
        assert_eq!(out.status.code(), Some(2), "{bad:?}");
        assert!(out.stdout.is_empty(), "{bad:?}");
        assert_eq!(String::from_utf8_lossy(&out.stderr), invalid, "{bad:?}");
    }
    for user in ["1000:2000", "nobody", "0:root"] {
        let out = t.run_with(inner, &["--user", user]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(6), "{user}: {stderr}");
        assert!(stderr.ends_with(REJECTED_JSON), "{user}: {stderr}");
    }
}

/// 自プロセスの上限を下げ、以後は子もスレッドも作れなくするシナリオの 1 行（#4929）。
#[cfg(target_os = "linux")]
const LOWER_NPROC: &str = "prlimit --pid $$ --nproc=1: || exit 98";

/// 試験用の実行役（記録を 1 件 sink へ渡して拒否する）が返す最終のエラー行。
#[cfg(target_os = "linux")]
const REJECTED_JSON: &str = "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"PERMISSION_DENIED\",\"message\":\"rejected by the test runner\"}\n";

/// ERR-1・REPAIR-5（#4929）: スレッドを作れなくても、stderr が pipe なら最後のエラー行が出る。
#[cfg(target_os = "linux")]
#[test]
fn err1_4929_error_line_reaches_a_pipe_without_threads() {
    if nproc_limit::skip_if_exempt("err1_4929_error_line_reaches_a_pipe_without_threads") {
        return;
    }
    nproc_limit::require_prlimit();
    let script = format!("{LOWER_NPROC}; exec \"$0\"");
    let out = run_exe_env(
        std::path::Path::new("/bin/sh"),
        &["-c", &script, env!("CARGO_BIN_EXE_fandhe-container")],
        &[],
    );
    assert_failure(&out, 2, USAGE_JSON);
}

/// ERR-1・REPAIR-5（#5772）: スレッドを作れなくても `delete` は成功のまま終わり、できなかった後始末の警告を pipe へ
/// 1 行ずつ出す。
#[cfg(target_os = "linux")]
#[test]
fn err1_repair5_5772_delete_succeeds_without_threads() {
    if nproc_limit::skip_if_exempt("err1_repair5_5772_delete_succeeds_without_threads") {
        return;
    }
    nproc_limit::require_prlimit();
    let tmp = TmpDir::new("del-nothreads");
    let cli = std::path::Path::new(env!("CARGO_BIN_EXE_fandhe-container"));
    let (root, root_s) = prepare_c1(&tmp, cli);
    let script = format!("{LOWER_NPROC}; exec \"$0\" \"$@\"");
    let out = run_exe_env(
        std::path::Path::new("/bin/sh"),
        &[
            "-c",
            &script,
            env!("CARGO_BIN_EXE_fandhe-container"),
            "--root",
            &root_s,
            "delete",
            "c1",
        ],
        &[],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(!root.join("c1").exists());
    let warning = |(event, message): (&str, &str)| {
        format!(
            "{{\"level\":\"warn\",\"event\":\"{event}\",\"code\":\"TIMEOUT\",\"message\":\"{message}\"}}\n"
        )
    };
    let want = [
        (
            "supervisor_log_removal_failed",
            "supervisor log removal did not finish within the deadline; leftover logs may remain",
        ),
        (
            "container_log_removal_failed",
            "container log removal failed; leftover logs may remain",
        ),
        (
            "container_options_removal_failed",
            "container options file or CDI hook work directory removal failed; a leftover may remain",
        ),
        (
            "etc_files_removal_failed",
            "container etc files removal failed; leftover files may remain",
        ),
        (
            "pasta_run_dir_removal_failed",
            "pasta run directory removal failed; leftover files may remain",
        ),
        (
            "up_env_removal_failed",
            "service env files removal failed; leftover files may remain",
        ),
    ]
    .map(warning)
    .concat();
    assert_eq!(stderr, want);
}

/// SEC-4・REPAIR-4・ERR-1（#4929）: 子がプロセス数の上限に達して sink が失敗通知を出せなくても、`exec` の
/// stderr に種別の 1 行がちょうど 1 回出て、最後の行はエラー行のまま。終了コードも変わらない。
#[cfg(target_os = "linux")]
#[test]
fn sec4_4929_exec_reports_audit_failure_at_process_limit() {
    if nproc_limit::skip_if_exempt("sec4_4929_exec_reports_audit_failure_at_process_limit") {
        return;
    }
    nproc_limit::require_prlimit();
    let t = ExecRerun::new("rr-audit");
    let out = t.run(
        &format!("{LOWER_NPROC}; FANDHE_CONTAINER_TEST_EXEC_REJECT=1 exec \"$@\""),
        "30",
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(6), "{stderr}");
    let lines: Vec<&str> = stderr.split_inclusive('\n').collect();
    assert_eq!(lines.len(), 2, "{stderr}");
    assert!(
        lines[0].starts_with(
            "{\"event\":\"audit_write_failure\",\"code\":\"INTERNAL\",\"primary\":\"isolation_fork_again\","
        ) && lines[0].ends_with("}\n"),
        "{stderr}"
    );
    assert_eq!(lines[1], REJECTED_JSON);
}

/// SUP-6・ERR-1・#5865: 準備の段の失敗は、終了コードを保ったまま段を示すエラー行を利用者の stderr へ出す。
/// コマンド自身の 127 ではエラー行を出さない。状態を書かずに 0 で終わった子は 125。
#[cfg(target_os = "linux")]
#[test]
fn sup6_err1_5865_exec_reports_the_failed_stage() {
    let t = ExecRerun::new("rr-stage");
    let error = |code: &str, message: &str| {
        format!(
            "{{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"{code}\",\"message\":\"{message}\"}}\n"
        )
    };
    for (result, exit, stderr) in [
        (
            "open_entrypoint",
            127,
            error(
                "NOT_FOUND",
                "exec stage open_entrypoint: the exec child could not open the entrypoint",
            ),
        ),
        (
            "cgroup_join",
            127,
            error(
                "NOT_FOUND",
                "exec stage cgroup_join: the exec child could not join its child cgroup",
            ),
        ),
        (
            "silent",
            125,
            error("INTERNAL", "the exec command did not start"),
        ),
        ("command", 127, String::new()),
    ] {
        let out = t.run(
            &format!("FANDHE_CONTAINER_TEST_EXEC_REJECT={result} exec \"$@\""),
            "30",
        );
        assert_eq!(String::from_utf8_lossy(&out.stderr), stderr, "{result}");
        assert_eq!(out.status.code(), Some(exit), "{result}");
        assert!(out.stdout.is_empty(), "{result}");
    }
}

/// REPAIR-5（#4929）: 子の stderr が満杯の pipe でも、通知を諦めて本来の終了コードで終わる。
#[cfg(target_os = "linux")]
#[test]
fn repair5_4929_exec_finishes_when_the_pipe_is_full() {
    if nproc_limit::skip_if_exempt("repair5_4929_exec_finishes_when_the_pipe_is_full") {
        return;
    }
    nproc_limit::require_prlimit();
    let t = ExecRerun::new("rr-full");
    // 開始行は待つ書き込みなので、nonce を外して出させない。
    let out = t.run(
        &format!(
            "mkfifo \"$d/full\"; exec 3<>\"$d/full\"
dd if=/dev/zero of=\"$d/full\" bs=4096 count=1024 oflag=nonblock 2>/dev/null && exit 97
unset FANDHE_CONTAINER_EXEC_START_NONCE
{LOWER_NPROC}; FANDHE_CONTAINER_TEST_EXEC_REJECT=1 exec \"$@\" 2>&3"
        ),
        "30",
    );
    assert_eq!(out.status.code(), Some(6));
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

/// CLI-1・NET-6（#3066）: network は引数の過不足・未知のサブコマンド・未知オプションで使い方エラー（2）。
/// グローバルの `--pasta-path` は create 以外では使い方エラーのまま。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(windows))]
#[test]
fn cli1_net6_network_usage_errors() {
    for a in [
        &["network"][..],
        &["network", "bogus"],
        &["network", "create"],
        &["network", "create", "a", "b"],
        &["network", "create", "--x", "a"],
        &["network", "rm"],
        &["network", "ls", "x"],
    ] {
        assert_failure(&run(a), 2, USAGE_JSON);
    }
    // create 以外へのグローバル `--pasta-path` は別の固定文言で使い方エラー（既存の規則）。
    assert_eq!(
        run(&["--pasta-path", "/x", "network", "ls"]).status.code(),
        Some(2)
    );
}

/// `parent` 配下に一意名のディレクトリを排他的に作る（既存パスは削除も採用もしない）。
///
/// 共有 /tmp 上の推測可能な固定名を削除・再利用すると、競合で置かれた symlink を root が辿りうる。
/// PID・時刻・試行番号の一意名を `create_dir` で作り、衝突時だけ名前を変える（#2324・SEC-2）。
fn exclusive_dir(parent: &std::path::Path, prefix: &str) -> std::path::PathBuf {
    for attempt in 0..16u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let p = parent.join(format!("{prefix}-{}-{nanos}-{attempt}", std::process::id()));
        #[cfg(unix)]
        let created = {
            use std::os::unix::fs::DirBuilderExt as _;
            // 作成時から 0700 にし、chmod までの隙間で他ユーザーが書き込めないようにする。
            std::fs::DirBuilder::new().mode(0o700).create(&p)
        };
        #[cfg(not(unix))]
        let created = std::fs::create_dir(&p);
        match created {
            Ok(()) => return p,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => panic!("exclusively create {}: {e}", p.display()),
        }
    }
    panic!("could not exclusively create a dir for {prefix}");
}

// 一時領域の親を tmpfiles の flock 走査から守る共有部品（#3026・CORE-5・REPAIR-12）。
#[path = "../../core/tests/support/scratch_root.rs"]
mod scratch_root;

// プロセス数の上限を下げる共有補助（#4930・REPAIR-12）。
#[cfg(target_os = "linux")]
#[path = "../../core/tests/support/nproc_limit.rs"]
mod nproc_limit;

// kill 後の回収を期限つきにする共有補助（#3303・REPAIR-5）。
#[path = "../../core/tests/support/reap.rs"]
mod reap;

/// 一意な一時ディレクトリ（Drop で削除）。第 2 フィールドは tmpfiles の flock 走査から守る親で、
/// 最後のフィールドのため `Drop` の削除の後に消える（#3026）。
struct TmpDir(
    std::path::PathBuf,
    #[allow(dead_code)] scratch_root::ScratchDir, // 保持が目的（drop で親を消す）
);

impl TmpDir {
    fn new(tag: &str) -> Self {
        let scratch =
            scratch_root::ScratchDir::new("fc-cli-bin", std::time::Duration::from_secs(10));
        let tmp = scratch.path().to_path_buf();
        let p = exclusive_dir(&tmp, &format!("fc-cli-bin-{tag}"));
        // 状態ルートの祖先は group / other 書き込み不可でなければならない（umask に依存せず 0700 に固定）。
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        Self(p, scratch)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(target_os = "linux")]
fn code_json(op: &str, code: &str, message: &str) -> String {
    format!(
        "{{\"level\":\"error\",\"event\":\"oci_runtime_error\",\"op\":\"{op}\",\"code\":\"{code}\",\"message\":\"{message}\"}}\n"
    )
}

/// stderr の 1 行 JSON の `op` / `code` を取り出す（message は core の文言に依存するため照合しない）。
// 使う試験が Windows では中継に変わり対象外のため（#4675）。
#[cfg(not(windows))]
fn op_and_code(out: &Output) -> (String, String) {
    let s = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(s.ends_with('\n') && s.matches('\n').count() == 1, "{s:?}");
    let field = |key: &str| {
        let pat = format!("\"{key}\":\"");
        let start = s.find(&pat).expect("field") + pat.len();
        let end = s[start..].find('"').expect("end") + start;
        s[start..end].to_string()
    };
    (field("op"), field("code"))
}

/// 実バイナリを `CARGO_TARGET_TMPDIR` 配下の一意なディレクトリへ置き直す（hard link、失敗したらコピー）。
///
/// `start` は CLI 自身の実体パスの隣の固定名 `fandhe-container-supervisor` を起動するため、`target/debug/` に
/// 兄弟の supervisor bin があるかどうかに結果が左右されないようにする（#1718）。
#[cfg(target_os = "linux")]
fn isolated_cli_dir(tag: &str) -> std::path::PathBuf {
    let dir = exclusive_dir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
        &format!("fc-cli-iso-{tag}"),
    );
    let dst = dir.join("fandhe-container");
    let src = env!("CARGO_BIN_EXE_fandhe-container");
    if std::fs::hard_link(src, &dst).is_err() {
        std::fs::copy(src, &dst).expect("copy cli");
    }
    dir
}

/// 置き直した CLI を起動する（[`run_exe_env`] の薄い別名）。
#[cfg(target_os = "linux")]
fn run_isolated(exe: &std::path::Path, args: &[&str]) -> Output {
    run_exe_env(exe, args, &[])
}

/// 状態ルートに bundle と Created のコンテナ `c1` を作る。bundle の絶対パスを返す。
#[cfg(target_os = "linux")]
fn prepare_c1(tmp: &TmpDir, cli: &std::path::Path) -> (std::path::PathBuf, String) {
    let bundle = tmp.0.join("bundle");
    std::fs::create_dir(&bundle).expect("bundle");
    std::fs::create_dir(bundle.join("rootfs")).expect("rootfs");
    std::fs::write(
        bundle.join("config.json"),
        r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/echo","it"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#,
    )
    .expect("config");
    let root = tmp.0.join("state");
    let root_s = root.to_str().expect("utf8").to_string();
    let out = run_isolated(
        cli,
        &[
            "--root",
            &root_s,
            "create",
            "--bundle",
            bundle.to_str().expect("utf8"),
            "c1",
        ],
    );
    assert_failure_free(&out);
    (root, root_s)
}

/// 権限 `mode` の env ファイルを `dir` に作り、絶対パスを返す。
#[cfg(target_os = "linux")]
fn write_env_file(dir: &std::path::Path, name: &str, body: &[u8], mode: u32) -> String {
    use std::os::unix::fs::PermissionsExt as _;
    let p = dir.join(name);
    std::fs::write(&p, body).expect("env file");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).expect("chmod");
    p.to_str().expect("utf8").to_owned()
}

/// CLI-1・SEC-1（#5791）: 相対パスの `--env-file` は、親 CLI と委譲スコープ内の CLI が同じファイルとして読む。
///
/// 親が読んだ後に緩めた権限を内側の CLI が拒否することで、内側も同じファイルを開いたと分かる（偽の systemd-run は
/// `--working-directory` などの余分な引数を受けると 99 で終わる）。
#[cfg(target_os = "linux")]
#[test]
fn cli1_sec1_5791_relative_env_file_is_the_same_file_in_scope() {
    let t = ExecRerun::new("rr-envrel");
    write_env_file(&t.dir, "rel.env", b"A=1\n", 0o600);
    std::fs::write(
        t.dir.join("scenario"),
        "printf '%s\\n' \"$@\" > \"$d/seen-inner\"; chmod g+w \"$d/rel.env\"; exec \"$@\"",
    )
    .expect("scenario");
    let out = t.scope.run(
        std::path::Path::new("/bin/sh"),
        &[
            "-c",
            "cd \"$0\" && exec \"$@\"",
            t.dir.to_str().expect("utf8"),
            t.cli.to_str().expect("utf8"),
            "--root",
            &t.root_s,
            "exec",
            "--env-file",
            "rel.env",
            "c1",
            "/bin/true",
        ],
        &[(FAST_GRACE.0, std::ffi::OsStr::new(FAST_GRACE.1))],
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INVALID_ARGUMENT\",\"message\":\"env file must not be writable by group or others\"}\n"
    );
    assert_eq!(out.status.code(), Some(2));
    let inner = std::fs::read_to_string(t.dir.join("seen-inner")).expect("inner argv");
    assert!(inner.contains("\n--env-file\nrel.env\nc1\n"), "{inner}");
}

/// SEC-1・CLI-1・ERR-1・#4639: 他人が中身を差し込める・種別や形式が不正な `--env-file` は、`create` が状態を作る前に
/// INVALID_ARGUMENT（2）の固定文言で拒否する。他人が読めるだけの 0644 は通る。
#[cfg(target_os = "linux")]
#[test]
fn sec1_cli1_4639_bad_env_file_is_rejected_by_create() {
    let tmp = TmpDir::new("envbad");
    let dir = isolated_cli_dir("envbad");
    let cli = dir.join("fandhe-container");
    let (root, root_s) = prepare_c1(&tmp, &cli);
    let bundle = tmp.0.join("bundle");
    let create = |file: &str, id: &str| {
        run_isolated(
            &cli,
            &[
                "--root",
                &root_s,
                "create",
                "--bundle",
                bundle.to_str().expect("utf8"),
                "--env-file",
                file,
                id,
            ],
        )
    };
    let writable = "env file must not be writable by group or others";
    let good = write_env_file(&tmp.0, "good.env", b"A=1\n", 0o644);
    let link = tmp.0.join("link.env");
    std::os::unix::fs::symlink(&good, &link).expect("symlink");
    let fifo = tmp.0.join("fifo.env");
    let made = run_isolated("mkfifo".as_ref(), &[fifo.to_str().expect("utf8")]);
    assert!(made.status.success());
    for (file, message) in [
        (
            write_env_file(&tmp.0, "big.env", &vec![b'\n'; (1 << 20) + 1], 0o600),
            "env file is too large",
        ),
        (
            link.to_str().expect("utf8").to_owned(),
            "env file must not be a symlink",
        ),
        (
            fifo.to_str().expect("utf8").to_owned(),
            "env file must be a regular file",
        ),
        (
            write_env_file(&tmp.0, "group.env", b"A=1\n", 0o620),
            writable,
        ),
        (
            write_env_file(&tmp.0, "other.env", b"A=1\n", 0o602),
            writable,
        ),
        (
            write_env_file(&tmp.0, "line.env", b"A=1\ns3cr3t-4639\n", 0o600),
            "invalid env file line 2: env entry must be KEY=VALUE",
        ),
    ] {
        let out = create(&file, "c2");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{file}: {stderr}");
        assert_eq!(
            stderr,
            format!(
                "{{\"level\":\"error\",\"event\":\"oci_runtime_error\",\"op\":\"create\",\"code\":\"INVALID_ARGUMENT\",\"message\":\"{message}\"}}\n"
            )
        );
        assert!(!root.join("c2").exists(), "{file}");
    }
    assert_failure_free(&create(&good, "c2"));
    assert!(root.join("c2").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// 固定名のフェイクの supervisor（シェルスクリプト）を `dir` に置く。作成と chmod は子プロセスで行い、
/// テストのプロセスが書き込み用の fd を持たないようにする（ETXTBSY の回避）。
#[cfg(target_os = "linux")]
fn install_fake_supervisor(dir: &std::path::Path, body: &str) {
    install_fake_exe(dir, "fandhe-container-supervisor", body);
}

/// 固定名 `name` のフェイクの実行ファイル（シェルスクリプト）を `dir` に置く。
#[cfg(target_os = "linux")]
fn install_fake_exe(dir: &std::path::Path, name: &str, body: &str) {
    let path = dir.join(name);
    let status = Command::new("/bin/sh")
        .arg("-c")
        .arg("cat > \"$1\" && chmod 755 \"$1\"")
        .arg("install-fake")
        .arg(&path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin
                .take()
                .expect("stdin")
                .write_all(format!("#!/bin/sh\n{body}\n").as_bytes())?;
            // REPAIR-5: 無期限の wait を避け、期限付きで回収する（超過時は kill して None）。
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if let Some(st) = c.try_wait()? {
                    return Ok(Some(st));
                }
                if Instant::now() >= deadline {
                    let _ = c.kill();
                    // kill 後の回収にも有限の猶予（5 秒）を設ける。
                    let grace = Instant::now() + Duration::from_secs(5);
                    while Instant::now() < grace {
                        if c.try_wait()?.is_some() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    return Ok(None);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        })
        .expect("install fake supervisor")
        .expect("install fake supervisor timed out (REPAIR-5)");
    assert!(status.success());
}

/// 偽の systemd-run の本体。先頭 6 引数が `USER_SCOPE_WRAPPER_ARGS` と一致しなければ ERR を報告し、一致すれば
/// argv と環境を記録して、本物と同じく残りのコマンドを同じプロセスで exec する（#2081）。
#[cfg(target_os = "linux")]
const FAKE_SYSTEMD_RUN_BODY: &str = r#"d=$(dirname "$0")
[ "$1 $2 $3 $4 $5 $6" = "--user --scope --quiet -p Delegate=yes --" ] || { printf 'FCSUP1 ERR INTERNAL 1 badwrapper\n'; exit 0; }
printf '%s\n' "$@" > "$d/wrapper.argv"
env > "$d/wrapper.env"
shift 6
exec "$@""#;

/// 偽の systemd-run と偽の user マネージャのソケット（`<xdg>/systemd/private`）。GitHub ホステッド runner や
/// `make docker-ci` には user マネージャが無いため、既定集合の start の結合試験はこれで包み込みを通す（#2081）。
#[cfg(target_os = "linux")]
struct FakeScope {
    systemd_run: std::path::PathBuf,
    xdg: std::path::PathBuf,
    _listener: std::os::unix::net::UnixListener,
}

#[cfg(target_os = "linux")]
impl FakeScope {
    fn new(dir: &std::path::Path, tmp: &TmpDir) -> Self {
        install_fake_exe(dir, "fake-systemd-run", FAKE_SYSTEMD_RUN_BODY);
        let xdg = tmp.0.join("xdg");
        std::fs::create_dir(&xdg).expect("mkdir xdg");
        std::fs::create_dir(xdg.join("systemd")).expect("mkdir xdg/systemd");
        let listener = std::os::unix::net::UnixListener::bind(xdg.join("systemd").join("private"))
            .expect("bind fake user manager socket");
        Self {
            systemd_run: dir.join("fake-systemd-run"),
            xdg,
            _listener: listener,
        }
    }

    /// 差し替え口と `XDG_RUNTIME_DIR` を渡して CLI を起動する。
    fn run(
        &self,
        exe: &std::path::Path,
        args: &[&str],
        extra: &[(&str, &std::ffi::OsStr)],
    ) -> Output {
        let mut envs: Vec<(&str, &std::ffi::OsStr)> = vec![
            (
                "FANDHE_CONTAINER_TEST_SYSTEMD_RUN",
                self.systemd_run.as_os_str(),
            ),
            ("XDG_RUNTIME_DIR", self.xdg.as_os_str()),
        ];
        envs.extend_from_slice(extra);
        run_exe_env(exe, args, &envs)
    }
}

/// CLI-1・OCI-4・ERR-2: Linux で create → 状態ファイル作成（0）、重複は 4、未作成 start は 3。
/// 作成済み start は、CLI の隣に supervisor が無ければ FAILED_PRECONDITION（5。#1718）で、
/// 状態は Created のまま一覧に出る（Running を残さない。#1541）。
#[cfg(target_os = "linux")]
#[test]
fn cli1_create_start_flow_on_linux() {
    let tmp = TmpDir::new("flow");
    let dir = isolated_cli_dir("flow");
    let cli = dir.join("fandhe-container");
    let (root, root_s) = prepare_c1(&tmp, &cli);
    assert!(root.join("c1").join("state.json").exists());
    let bundle_s = tmp.0.join("bundle");
    let bundle_s = bundle_s.to_str().expect("utf8");

    let out = run_isolated(
        &cli,
        &["--root", &root_s, "create", "--bundle", bundle_s, "c1"],
    );
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(
        op_and_code(&out),
        ("create".into(), "ALREADY_EXISTS".into())
    );

    let out = run_isolated(&cli, &["--root", &root_s, "start", "nope"]);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(op_and_code(&out), ("start".into(), "NOT_FOUND".into()));

    let out = run_isolated(&cli, &["--root", &root_s, "start", "c1"]);
    assert_eq!(out.status.code(), Some(5));
    assert_eq!(
        op_and_code(&out),
        ("start".into(), "FAILED_PRECONDITION".into())
    );
    assert!(out.stdout.is_empty());

    let out = run_isolated(&cli, &["--root", &root_s, "list"]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ID\tSTATUS\tPID\nc1\tcreated\t-\n"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// CLI-1・SEC-1（#4794）: 実バイナリの `create --cap-add` は、既定外と `ALL` を PERMISSION_DENIED（6）、未知名を
/// INVALID_ARGUMENT（2）で拒否し、コンテナを作らない。`--cap-drop ALL --cap-add NET_BIND_SERVICE` は作れる。
#[cfg(target_os = "linux")]
#[test]
fn cli1_sec1_4794_create_cap_add_codes() {
    let tmp = TmpDir::new("capadd");
    let dir = isolated_cli_dir("capadd");
    let cli = dir.join("fandhe-container");
    let (root, root_s) = prepare_c1(&tmp, &cli);
    let bundle = tmp.0.join("bundle");
    let bundle_s = bundle.to_str().expect("utf8");
    let deny = "adding capabilities outside the OCI default set is not allowed";
    for (id, add, exit, code, message) in [
        ("c2", "SYS_ADMIN", 6, "PERMISSION_DENIED", deny),
        ("c3", "ALL", 6, "PERMISSION_DENIED", deny),
        (
            "c4",
            "CAP_BOGUS",
            2,
            "INVALID_ARGUMENT",
            "capability add or drop list is invalid",
        ),
    ] {
        let out = run_isolated(
            &cli,
            &[
                "--root",
                &root_s,
                "create",
                "--cap-add",
                add,
                "--bundle",
                bundle_s,
                id,
            ],
        );
        assert_eq!(out.status.code(), Some(exit), "{add}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            code_json("create", code, message),
            "{add}"
        );
        assert!(
            !root.join(id).exists(),
            "{add}: no container may be created"
        );
    }
    let out = run_isolated(
        &cli,
        &[
            "--root",
            &root_s,
            "create",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "NET_BIND_SERVICE",
            "--bundle",
            bundle_s,
            "c5",
        ],
    );
    assert_failure_free(&out);
    assert!(root.join("c5").join("state.json").exists());
    let _ = std::fs::remove_dir_all(dir);
}

/// SEC-4・OCI-4・CLI-1（#2480）: 実バイナリの create が `mounts[].destination`（遡り・rootfs 全体・相対 `..`）を
/// INVALID_ARGUMENT（2）で拒否し、状態ルートの `@audit.log` に mount 層の記録が 1 件ずつ残る。
/// 正常な create は `@audit.log` を作らない。
#[cfg(target_os = "linux")]
#[test]
fn sec4_2480_create_rejected_destination_is_audited() {
    let tmp = TmpDir::new("audit-dest");
    let dir = isolated_cli_dir("audit-dest");
    let cli = dir.join("fandhe-container");
    let root = tmp.0.join("state");
    let root_s = root.to_str().expect("utf8").to_string();
    let dests = ["/../..", "/", "run/../../.."];
    for (n, dest) in dests.iter().enumerate() {
        let bundle = tmp.0.join(format!("bundle{n}"));
        std::fs::create_dir(&bundle).expect("bundle");
        std::fs::create_dir(bundle.join("rootfs")).expect("rootfs");
        let config = format!(
            r#"{{"ociVersion":"1.2.0","root":{{"path":"rootfs"}},"process":{{"user":{{"uid":0,"gid":0}},"args":["/bin/echo","it"],"cwd":"/"}},"mounts":[{{"destination":"{dest}","type":"bind","source":"/tmp"}}]}}"#
        );
        std::fs::write(bundle.join("config.json"), config).expect("config");
        let id = format!("c{n}");
        let out = run_isolated(
            &cli,
            &[
                "--root",
                &root_s,
                "create",
                "--bundle",
                bundle.to_str().expect("utf8"),
                &id,
            ],
        );
        // 間欠失敗（#4642）の切り分け用に、落ちたときは終了状態と出力の全文を出す（照合する値は変えない）。
        let diag = format!(
            "dest={dest} status={:?} stdout={:?} stderr={:?}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.code(), Some(2), "{diag}");
        assert_eq!(
            op_and_code(&out),
            ("create".into(), "INVALID_ARGUMENT".into()),
            "{diag}"
        );
        assert!(out.stdout.is_empty(), "{diag}");
    }
    let log = std::fs::read_to_string(root.join("@audit.log")).unwrap_or_else(|e| {
        let entries: Vec<_> = std::fs::read_dir(&root)
            .map(|d| d.flatten().map(|x| x.file_name()).collect())
            .unwrap_or_default();
        panic!("audit log: {e} (state root entries={entries:?})")
    });
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), dests.len(), "{log}");
    for (n, line) in lines.iter().enumerate() {
        assert!(line.contains("\"layer\":\"mount\""), "{line}");
        assert!(line.contains("\"path\":null"), "{line}");
        assert!(
            line.contains(&format!("\"container_id\":\"c{n}\"")),
            "{line}"
        );
    }

    // 正常な create は記録を増やさない。
    let ok_tmp = TmpDir::new("audit-ok");
    let (ok_root, _) = prepare_c1(&ok_tmp, &cli);
    assert!(!ok_root.join("@audit.log").exists());
    let _ = std::fs::remove_dir_all(dir);
}

/// SUP-1・CLI-1・ERR-2: 同じディレクトリのフェイクの supervisor が OK を報告すれば start は 0 で何も出さず、
/// ERR（UNIMPLEMENTED）を報告すれば 8 と構造化エラーになる。どちらも CLI は状態を書かず、一覧は created のまま。
#[cfg(target_os = "linux")]
#[test]
fn sup1_start_delegates_to_sibling_supervisor_on_linux() {
    let tmp = TmpDir::new("sup");
    let dir = isolated_cli_dir("sup");
    let cli = dir.join("fandhe-container");
    let (_root, root_s) = prepare_c1(&tmp, &cli);
    let scope = FakeScope::new(&dir, &tmp);

    install_fake_supervisor(&dir, "printf 'FCSUP1 OK 4242\\n'; exec sleep 1");
    let out = scope.run(&cli, &["--root", &root_s, "start", "c1"], &[]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    assert!(
        out.stderr.is_empty(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    install_fake_supervisor(
        &dir,
        "printf 'FCSUP1 ERR UNIMPLEMENTED 8 production process launcher is not available yet\\n'",
    );
    let out = scope.run(&cli, &["--root", &root_s, "start", "c1"], &[]);
    assert_eq!(out.status.code(), Some(8));
    assert_eq!(op_and_code(&out), ("start".into(), "UNIMPLEMENTED".into()));
    assert!(out.stdout.is_empty());

    let out = run_isolated(&cli, &["--root", &root_s, "list"]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ID\tSTATUS\tPID\nc1\tcreated\t-\n"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// SEC-4・CORE-5・ERR-1・SUP-1・CLI-1（#2716）: launch の `R` の後の `execveat` の失敗は、supervisor が errno の分類
/// （NOT_FOUND / PERMISSION_DENIED / INVALID_ARGUMENT）つきの固定文言の `ERR` として報告し、CLI はその終了コード
/// （3 / 6 / 2）と構造化エラーの `op`・`code`・`message` で表示する。stdout は空で、状態は書かず created のまま。
#[cfg(target_os = "linux")]
#[test]
fn sec4_2716_start_exec_stage_failure_is_shown_with_code_and_fixed_message() {
    let tmp = TmpDir::new("sup2716");
    let dir = isolated_cli_dir("sup2716");
    let cli = dir.join("fandhe-container");
    let (_root, root_s) = prepare_c1(&tmp, &cli);
    let scope = FakeScope::new(&dir, &tmp);

    for (code, exit) in [
        ("NOT_FOUND", 3),
        ("PERMISSION_DENIED", 6),
        ("INVALID_ARGUMENT", 2),
    ] {
        install_fake_supervisor(
            &dir,
            &format!(
                "printf 'FCSUP1 ERR {code} {exit} container launch failed in the exec stage\\n'"
            ),
        );
        let out = scope.run(&cli, &["--root", &root_s, "start", "c1"], &[]);
        assert_eq!(out.status.code(), Some(exit), "{code}");
        assert_eq!(op_and_code(&out), ("start".into(), code.into()));
        assert!(out.stdout.is_empty(), "{code}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("\"message\":\"container launch failed in the exec stage\""),
            "{stderr}"
        );
    }

    let out = run_isolated(&cli, &["--root", &root_s, "list"]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ID\tSTATUS\tPID\nc1\tcreated\t-\n"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// ERR-4・ERR-1・CLI-1（#4767）: supervisor が切り詰めた `message` は、stderr の構造化エラーで本文 500 バイトと
/// `"truncated":true` になる。印の無い行（印を知らない supervisor が 512 バイトで切った行）は `truncated` を載せない。
/// どちらも終了コードは報告の `CODE` に対応する 9。
#[cfg(target_os = "linux")]
#[test]
fn err4_4767_start_error_line_shows_the_truncated_mark() {
    use fandhe_container_core::oci_runtime::{LifecycleOp, OciRuntimeError};
    use fandhe_container_core::traits::ErrorCode;
    use fandhe_container_supervisor::start_contract::StartReport;

    let tmp = TmpDir::new("err4767");
    let dir = isolated_cli_dir("err4767");
    let cli = dir.join("fandhe-container");
    let (_root, root_s) = prepare_c1(&tmp, &cli);
    let scope = FakeScope::new(&dir, &tmp);
    let long = OciRuntimeError::new(LifecycleOp::Start, ErrorCode::Unavailable, "y".repeat(513));

    for (line, tail) in [
        (
            StartReport::failed(&long).encode(),
            format!("\"{}\",\"truncated\":true", "y".repeat(500)),
        ),
        (
            format!("FCSUP1 ERR UNAVAILABLE 9 {}\n", "y".repeat(512)),
            format!("\"{}\"", "y".repeat(512)),
        ),
    ] {
        install_fake_supervisor(&dir, &format!("printf '%s\\n' '{}'", line.trim_end()));
        let out = scope.run(&cli, &["--root", &root_s, "start", "c1"], &[]);
        assert_eq!(out.status.code(), Some(9));
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!(
                "{{\"level\":\"error\",\"event\":\"oci_runtime_error\",\"op\":\"start\",\
                 \"code\":\"UNAVAILABLE\",\"message\":{tail}}}\n"
            )
        );
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// SEC-5・CLI-1・ERR-1・REPAIR-12（#4709・PR #4904）: 実バイナリの `start` は、uid の 4 位置（実・実効・保存・fs）のどれか 1 つが
/// 0 の `/proc/self/status`（試験専用 feature `start-status-test-support` の環境変数で与える。本物の root は使わない）で、
/// 対象と supervisor が在り権限検査に到達する条件のとき、終了コード 6・stdout 空・stderr の構造化エラー
/// （`op` = start・`code` = PERMISSION_DENIED・固定文言の完全一致）で恒久拒否する。対照として uid が全部非 0 なら拒否されない。
#[cfg(target_os = "linux")]
#[test]
fn sec5_4709_start_rootful_status_is_permission_denied_with_exit_6() {
    let tmp = TmpDir::new("sec5-4709");
    let dir = isolated_cli_dir("sec5-4709");
    let cli = dir.join("fandhe-container");
    let (_root, root_s) = prepare_c1(&tmp, &cli);
    // 権限検査より前に supervisor の実在を見るため、隣に偽の supervisor を置く。
    install_fake_supervisor(&dir, "printf 'FCSUP1 OK 4242\\n'");
    let scope = FakeScope::new(&dir, &tmp);
    let status_file = tmp.0.join("proc-status");
    let write_status = |uid: &str| {
        std::fs::write(
            &status_file,
            format!(
                "Name:\tx\nUid:\t{uid}\nGid:\t1000\t1000\t1000\t1000\nGroups:\t\nNoNewPrivs:\t0\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n"
            ),
        )
        .expect("write status");
    };
    let args = ["--root", root_s.as_str(), "start", "c1"];
    let env = [(
        "FANDHE_CONTAINER_TEST_PROC_STATUS_FILE",
        status_file.as_os_str(),
    )];

    for uid in [
        "0\t1000\t1000\t1000",
        "1000\t0\t1000\t1000",
        "1000\t1000\t0\t1000",
        "1000\t1000\t1000\t0",
    ] {
        write_status(uid);
        let out = scope.run(&cli, &args, &env);
        assert_eq!(out.status.code(), Some(6), "{uid}");
        assert!(out.stdout.is_empty(), "{uid}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            code_json(
                "start",
                "PERMISSION_DENIED",
                "the rootful privilege model is permanently refused by policy (SEC-5)"
            ),
            "{uid}"
        );
        let facts = json_lines_contract::check_stream(&out.stderr, 4096).expect("one json line");
        assert_eq!(facts.len(), 1, "{uid}");
        assert_eq!(facts[0].str_of("code"), Some("PERMISSION_DENIED"), "{uid}");
        // 拒否は偽 systemd-run の呼び出しより前に起きる（呼ばれると wrapper.argv が作られる）。
        assert!(!dir.join("wrapper.argv").exists(), "{uid}");
    }

    // 注入ファイルが上限超過・通常ファイルでない（ディレクトリ）なら、読めない扱いで FAILED_PRECONDITION（5）の固定文言になる。
    let dir_input = tmp.0.join("status-dir");
    std::fs::create_dir(&dir_input).expect("mkdir");
    for bad in [&dir_input, &status_file] {
        if bad == &status_file {
            std::fs::write(bad, vec![b'x'; 64 * 1024 + 1]).expect("write oversize");
        }
        let out = scope.run(
            &cli,
            &args,
            &[("FANDHE_CONTAINER_TEST_PROC_STATUS_FILE", bad.as_os_str())],
        );
        assert_eq!(out.status.code(), Some(5), "{bad:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            code_json(
                "start",
                "FAILED_PRECONDITION",
                "process status is unreadable"
            ),
            "{bad:?}"
        );
        assert!(!dir.join("wrapper.argv").exists(), "{bad:?}");
    }

    // 対照: 注入の uid を試験プロセス自身の実 uid（偽 user マネージャのソケットの実の所有者と一致。非 0）にすると、
    // 拒否の段を通り過ぎて偽 systemd-run 経由で偽 supervisor の起動まで届き、終了コード 0・stderr 空で成功する。
    let own = std::fs::read_to_string("/proc/self/status").expect("read own status");
    let own_uid = own
        .lines()
        .find_map(|l| l.strip_prefix("Uid:\t"))
        .expect("Uid line")
        .to_owned();
    assert!(
        !own_uid.split('\t').any(|u| u == "0"),
        "run as non-root: {own_uid}"
    );
    write_status(&own_uid);
    let out = scope.run(&cli, &args, &env);
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
    assert!(out.stdout.is_empty());
    assert!(
        out.stderr.is_empty(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    // 偽 systemd-run が呼ばれ、包んだ先が隣の偽 supervisor だった（起動まで届いた証跡）。
    let argv = std::fs::read_to_string(dir.join("wrapper.argv")).expect("wrapper.argv recorded");
    assert!(
        argv.lines()
            .any(|l| l.ends_with("fandhe-container-supervisor")),
        "{argv}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// `PATH` 上の symlink（例: `/usr/local/bin/fandhe-container` -> 配置先の CLI）を作る。
/// symlink の置き場所 `bin_dir` は呼び出し側が用意する。
#[cfg(target_os = "linux")]
fn link_cli_into(bin_dir: &std::path::Path, real_cli: &std::path::Path) -> std::path::PathBuf {
    let link = bin_dir.join("fandhe-container");
    std::os::unix::fs::symlink(real_cli, &link).expect("symlink");
    link
}

/// SUP-14・CLI-1・CORE-6: `PATH` 上の symlink から起動しても、CLI は実体のディレクトリの supervisor を起動する
/// （#2068）。Linux の `current_exe()` は `/proc/self/exe` の解決結果（実体のパス）で、argv[0] や symlink の置き場所には
/// 依らない。symlink 側のディレクトリに置いたおとりの supervisor（ERR を返す）は使われない。
/// 絶対パスでの起動と、`PATH` を symlink のディレクトリだけにした名前での起動の両方で確かめる。
#[cfg(target_os = "linux")]
#[test]
fn sup14_start_via_path_symlink_uses_supervisor_beside_real_exe() {
    let tmp = TmpDir::new("sup14a");
    let dir = isolated_cli_dir("sup14a");
    let cli = dir.join("fandhe-container");
    let (_root, root_s) = prepare_c1(&tmp, &cli);
    install_fake_supervisor(&dir, "printf 'FCSUP1 OK 4242\\n'; exec sleep 1");
    let scope = FakeScope::new(&dir, &tmp);

    let bin = tmp.0.join("bin");
    std::fs::create_dir(&bin).expect("mkdir bin");
    let link = link_cli_into(&bin, &cli);
    install_fake_supervisor(
        &bin,
        "printf 'FCSUP1 ERR UNIMPLEMENTED 8 decoy beside the symlink must not be used\\n'",
    );

    // (a) symlink の絶対パスで起動する。
    let out = scope.run(&link, &["--root", &root_s, "start", "c1"], &[]);
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
    assert!(out.stdout.is_empty());
    assert!(
        out.stderr.is_empty(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    // (b) `PATH` を symlink のディレクトリだけにして、名前 `fandhe-container` で起動する。
    let out = scope.run(
        std::path::Path::new("fandhe-container"),
        &["--root", &root_s, "start", "c1"],
        &[("PATH", bin.as_os_str())],
    );
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
    assert!(out.stdout.is_empty());
    assert!(
        out.stderr.is_empty(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    // CLI は start で状態を書かない（#1541）。
    let out = run_isolated(&cli, &["--root", &root_s, "list"]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ID\tSTATUS\tPID\nc1\tcreated\t-\n"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// 起動された偽の実行ファイル（ランチャーまたは supervisor）が自分の pgrp・stdio を `<dir>/<tag>.obs` へ記録して OK を報告する本体。
/// 記録は具体値（`pgrp_is_self`・`pgrp_eq_parent`・fd 0〜2 の行き先・tty かどうか）で照合する（SUP-14・#2442）。
#[cfg(target_os = "linux")]
fn observing_body(tag: &str) -> String {
    format!(
        r#"d=$(dirname "$0")
pg=$(sed 's/.*) //' /proc/$$/stat | cut -d' ' -f3)
ppg=$(sed 's/.*) //' /proc/$PPID/stat | cut -d' ' -f3)
s0=$(readlink /proc/$$/fd/0); s1=$(readlink /proc/$$/fd/1); s2=$(readlink /proc/$$/fd/2)
case "$s1" in pipe:*) s1=pipe;; esac
t0=0; t1=0; t2=0
[ -t 0 ] && t0=1; [ -t 1 ] && t1=1; [ -t 2 ] && t2=1
pis=0; [ "$pg" = "$$" ] && pis=1
peq=0; [ "$pg" = "$ppg" ] && peq=1
printf 'pgrp_is_self=%s pgrp_eq_parent=%s stdin=%s stdout=%s stderr=%s tty=%s%s%s\n' "$pis" "$peq" "$s0" "$s1" "$s2" "$t0" "$t1" "$t2" > "$d/{tag}.obs"
printf 'FCSUP1 OK 4242\n'; exec sleep 1"#
    )
}

/// SUP-14・CLI-1・CORE-6・SEC-1: 実体の隣に（信頼できる）ランチャーがあれば rootful のインストールとみなし、
/// systemd-run の後ろにランチャーを包んで起動する（#2442）。ランチャーは `process_group(0)` なし（CLI のグループに残り
/// リーダーでない）で、stdio は null / pipe / null（pty ではない）。隣のおとりの supervisor は使われない。
#[cfg(target_os = "linux")]
#[test]
fn sup14_start_selects_launcher_beside_real_exe() {
    let tmp = TmpDir::new("sup14l");
    let dir = isolated_cli_dir("sup14l");
    let cli = dir.join("fandhe-container");
    let (_root, root_s) = prepare_c1(&tmp, &cli);
    install_fake_supervisor(&dir, &observing_body("supervisor"));
    install_fake_exe(
        &dir,
        "fandhe-container-launcher",
        &observing_body("launcher"),
    );
    let scope = FakeScope::new(&dir, &tmp);

    let out = scope.run(&cli, &["--root", &root_s, "start", "c1"], &[]);
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
    assert!(out.stdout.is_empty());
    assert!(
        out.stderr.is_empty(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    let argv = std::fs::read_to_string(dir.join("wrapper.argv")).expect("wrapper.argv");
    let lines: Vec<&str> = argv.lines().collect();
    assert_eq!(
        lines.get(6).copied(),
        dir.join("fandhe-container-launcher").to_str(),
        "{argv}"
    );
    assert_eq!(lines.get(7).copied(), Some("start"));
    let obs = std::fs::read_to_string(dir.join("launcher.obs")).expect("launcher.obs");
    assert_eq!(
        obs,
        "pgrp_is_self=0 pgrp_eq_parent=1 stdin=/dev/null stdout=pipe stderr=/dev/null tty=000\n"
    );
    assert!(!dir.join("supervisor.obs").exists());
    let _ = std::fs::remove_dir_all(dir);
}

/// SUP-14・CLI-1: 隣にランチャーが無い（rootless のインストール）なら従来の直接経路のまま。supervisor は
/// `process_group(0)` でグループのリーダーになる（端末の SIGINT / SIGHUP が届かない性質の維持）。#2442
#[cfg(target_os = "linux")]
#[test]
fn sup14_start_without_launcher_keeps_direct_route() {
    let tmp = TmpDir::new("sup14d");
    let dir = isolated_cli_dir("sup14d");
    let cli = dir.join("fandhe-container");
    let (_root, root_s) = prepare_c1(&tmp, &cli);
    install_fake_supervisor(&dir, &observing_body("supervisor"));
    let scope = FakeScope::new(&dir, &tmp);

    let out = scope.run(&cli, &["--root", &root_s, "start", "c1"], &[]);
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
    let argv = std::fs::read_to_string(dir.join("wrapper.argv")).expect("wrapper.argv");
    assert_eq!(
        argv.lines().nth(6),
        dir.join("fandhe-container-supervisor").to_str(),
        "{argv}"
    );
    let obs = std::fs::read_to_string(dir.join("supervisor.obs")).expect("supervisor.obs");
    assert_eq!(
        obs,
        "pgrp_is_self=1 pgrp_eq_parent=0 stdin=/dev/null stdout=pipe stderr=/dev/null tty=000\n"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// SUP-14・SEC-1・ERR-2: 隣のランチャーが信頼条件を満たさない（group 書き込み可）なら、直接経路へ落とさず
/// FAILED_PRECONDITION（5）で spawn の前に止まる。systemd-run もおとりの supervisor も呼ばれず、状態は Created のまま。#2442
#[cfg(target_os = "linux")]
#[test]
fn sup14_start_rejects_untrusted_launcher_without_fallback() {
    let tmp = TmpDir::new("sup14u");
    let dir = isolated_cli_dir("sup14u");
    let cli = dir.join("fandhe-container");
    let (_root, root_s) = prepare_c1(&tmp, &cli);
    install_fake_supervisor(&dir, &observing_body("supervisor"));
    install_fake_exe(
        &dir,
        "fandhe-container-launcher",
        &observing_body("launcher"),
    );
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            dir.join("fandhe-container-launcher"),
            std::fs::Permissions::from_mode(0o775),
        )
        .expect("chmod");
    }
    let scope = FakeScope::new(&dir, &tmp);

    let out = scope.run(&cli, &["--root", &root_s, "start", "c1"], &[]);
    assert_eq!(out.status.code(), Some(5));
    assert_eq!(
        op_and_code(&out),
        ("start".into(), "FAILED_PRECONDITION".into())
    );
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("privileged launcher is not a trusted executable"),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!dir.join("wrapper.argv").exists());
    assert!(!dir.join("supervisor.obs").exists());
    assert!(!dir.join("launcher.obs").exists());
    let out = run_isolated(&cli, &["--root", &root_s, "list"]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ID\tSTATUS\tPID\nc1\tcreated\t-\n"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// CORE-3・REPAIR-5・ERR-2（#4942）: user マネージャのソケットが残っていても listener がいなければ、spawn の前に
/// 実 connect が拒否されて FAILED_PRECONDITION（5）の固定文言で止まる。systemd-run も supervisor も呼ばれず Created のまま。
#[cfg(target_os = "linux")]
#[test]
fn core3_4942_start_stops_on_stale_user_manager_socket() {
    let tmp = TmpDir::new("stale-um");
    let dir = isolated_cli_dir("stale-um");
    let cli = dir.join("fandhe-container");
    let (_root, root_s) = prepare_c1(&tmp, &cli);
    install_fake_supervisor(&dir, &observing_body("supervisor"));
    let scope = FakeScope::new(&dir, &tmp);
    // 生きている listener のソケットを外し、listener の無いソケットのファイルだけを同じパスに残す。
    let sock = scope.xdg.join("systemd").join("private");
    std::fs::remove_file(&sock).expect("rm socket");
    drop(std::os::unix::net::UnixListener::bind(&sock).expect("bind stale"));

    let out = scope.run(&cli, &["--root", &root_s, "start", "c1"], &[]);
    assert_eq!(out.status.code(), Some(5));
    assert_eq!(
        op_and_code(&out),
        ("start".into(), "FAILED_PRECONDITION".into())
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(
            "\"message\":\"systemd user manager socket exists but nothing is listening on it (stale socket)\""
        ),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    assert!(!dir.join("wrapper.argv").exists());
    assert!(!dir.join("supervisor.obs").exists());
    let out = run_isolated(&cli, &["--root", &root_s, "list"]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ID\tSTATUS\tPID\nc1\tcreated\t-\n"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// SUP-14・ERR-2: 実体のディレクトリに supervisor が無ければ、symlink の隣に supervisor があっても使わず
/// FAILED_PRECONDITION（5）で止まる（symlink の置き場所を見ていないことの判別。#2068）。
#[cfg(target_os = "linux")]
#[test]
fn sup14_start_via_symlink_ignores_supervisor_beside_link() {
    let tmp = TmpDir::new("sup14b");
    let dir = isolated_cli_dir("sup14b");
    let cli = dir.join("fandhe-container");
    let (_root, root_s) = prepare_c1(&tmp, &cli);

    let bin = tmp.0.join("bin");
    std::fs::create_dir(&bin).expect("mkdir bin");
    let link = link_cli_into(&bin, &cli);
    // 実体側には supervisor を置かない。symlink 側にだけ、使われれば成功してしまう supervisor を置く。
    install_fake_supervisor(&bin, "printf 'FCSUP1 OK 4242\\n'; exec sleep 1");

    let out = run_exe_env(&link, &["--root", &root_s, "start", "c1"], &[]);
    assert_eq!(out.status.code(), Some(5));
    assert_eq!(
        op_and_code(&out),
        ("start".into(), "FAILED_PRECONDITION".into())
    );
    assert!(out.stdout.is_empty());

    let out = run_isolated(&cli, &["--root", &root_s, "list"]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ID\tSTATUS\tPID\nc1\tcreated\t-\n"
    );
    let _ = std::fs::remove_dir_all(dir);
}
/// CLI-1・OCI-6・ERR-2: Linux で stop / delete が core を呼ぶ。未 create は 3、Created の stop は 5、
/// delete は 0 で状態ファイルを消し、2 回目は 3。不正 ID は core 到達前に 2（op は kill / delete）。
#[cfg(target_os = "linux")]
#[test]
fn cli1_stop_delete_flow_on_linux() {
    let tmp = TmpDir::new("stopdel");
    let bundle = tmp.0.join("bundle");
    std::fs::create_dir(&bundle).expect("bundle");
    std::fs::create_dir(bundle.join("rootfs")).expect("rootfs");
    std::fs::write(
        bundle.join("config.json"),
        r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/echo","it"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#,
    )
    .expect("config");
    let root = tmp.0.join("state");
    let root_s = root.to_str().expect("utf8");
    let bundle_s = bundle.to_str().expect("utf8");

    let out = run(&["--root", root_s, "stop", "nope"]);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(op_and_code(&out), ("stop".into(), "NOT_FOUND".into()));
    let out = run(&["--root", root_s, "delete", "nope"]);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(op_and_code(&out), ("delete".into(), "NOT_FOUND".into()));

    let out = run(&["--root", root_s, "kill", "nope"]);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(op_and_code(&out), ("kill".into(), "NOT_FOUND".into()));

    for (cmd, op) in [("stop", "stop"), ("kill", "kill"), ("delete", "delete")] {
        let out = run(&["--root", root_s, cmd, "a/b"]);
        assert_eq!(out.status.code(), Some(2));
        assert_eq!(op_and_code(&out), (op.into(), "INVALID_ARGUMENT".into()));
    }

    assert_failure_free(&run(&[
        "--root", root_s, "create", "--bundle", bundle_s, "c1",
    ]));
    let out = run(&["--root", root_s, "stop", "c1"]);
    assert_eq!(out.status.code(), Some(5));
    assert_eq!(
        op_and_code(&out),
        ("stop".into(), "FAILED_PRECONDITION".into())
    );
    assert!(root.join("c1").join("state.json").exists());

    // kill: Created（pid なし）は 5。不正なシグナルは状態を触る前に 2（固定文言）。
    for argv in [
        &["--root", root_s, "kill", "c1"][..],
        &["--root", root_s, "kill", "c1", "KILL"],
    ] {
        let out = run(argv);
        assert_eq!(out.status.code(), Some(5), "{argv:?}");
        assert_eq!(
            op_and_code(&out),
            ("kill".into(), "FAILED_PRECONDITION".into())
        );
    }
    let out = run(&["--root", root_s, "kill", "c1", "BOGUS"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "{\"level\":\"error\",\"event\":\"oci_runtime_error\",\"op\":\"kill\",\"code\":\"INVALID_ARGUMENT\",\"message\":\"signal is invalid\"}\n"
    );
    assert!(root.join("c1").join("state.json").exists());

    assert_failure_free(&run(&["--root", root_s, "delete", "c1"]));
    assert!(!root.join("c1").join("state.json").exists());
    let out = run(&["--root", root_s, "delete", "c1"]);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(op_and_code(&out), ("delete".into(), "NOT_FOUND".into()));

    // pid なしの Created は force でも削除できる。
    assert_failure_free(&run(&[
        "--root", root_s, "create", "--bundle", bundle_s, "c1",
    ]));
    assert_failure_free(&run(&["--root", root_s, "delete", "--force", "c1"]));
    assert!(!root.join("c1").join("state.json").exists());
}

/// GPU-2・ERR-1・#5598: 同じ ID の CDI の hook の作業ディレクトリを消せなくても create と delete は成功し、stderr の 1 行で
/// 残ったことが分かる。パス・ID・errno は出さない。
#[cfg(target_os = "linux")]
#[test]
fn gpu2_err1_5598_create_and_delete_report_a_leftover_hook_dir() {
    use std::os::unix::fs::PermissionsExt as _;
    let tmp = TmpDir::new("hook-left");
    let bundle = tmp.0.join("bundle");
    let root = tmp.0.join("state");
    let work = root.join("@cdi-hooks");
    let mkdir = |dir: &std::path::Path, mode| {
        std::fs::create_dir(dir).expect("mkdir");
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).expect("chmod");
    };
    mkdir(&bundle, 0o700);
    mkdir(&bundle.join("rootfs"), 0o755);
    std::fs::write(
        bundle.join("config.json"),
        r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/echo","it"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"}]}}"#,
    )
    .expect("config");
    let root_s = root.to_str().expect("utf8");
    let bundle_s = bundle.to_str().expect("utf8");
    assert_failure_free(&run(&[
        "--root", root_s, "create", "--bundle", bundle_s, "c0",
    ]));
    // group / other に開いた `@cdi-hooks/<id>` は信頼しないので、消さずに失敗する。
    mkdir(&work, 0o700);
    mkdir(&work.join("c1"), 0o755);
    for (args, line) in [
        (
            &["create", "--bundle", bundle_s, "c1"][..],
            "{\"component\":\"supervisor\",\"event\":\"cdi_hook_dir_removal_failed\",\"code\":\"INTERNAL\"}\n",
        ),
        (
            &["delete", "c1"],
            "{\"level\":\"warn\",\"event\":\"container_options_removal_failed\",\"code\":\"INTERNAL\",\"message\":\"CDI hook work directory removal failed; a leftover directory may remain\"}\n",
        ),
    ] {
        let out = run(&[&["--root", root_s], args].concat());
        assert_eq!(
            (out.status.code(), String::from_utf8_lossy(&out.stderr)),
            (Some(0), line.into()),
            "{args:?}"
        );
        assert_eq!(root.join("c1/state.json").exists(), args[0] == "create");
        assert!(work.join("c1").exists());
    }
}

/// REPAIR-4・ERR-2・#2067: delete は core の delete の成功後に supervisor ログを消し、成功時の stderr は空のまま。
/// `@supervisor-logs` があっても list はコンテナ ID として扱わない。delete が失敗（未 create）ならログに触れない。
#[cfg(target_os = "linux")]
#[test]
fn repair4_delete_removes_supervisor_log() {
    let tmp = TmpDir::new("suplog");
    let bundle = tmp.0.join("bundle");
    std::fs::create_dir(&bundle).expect("bundle");
    std::fs::create_dir(bundle.join("rootfs")).expect("rootfs");
    std::fs::write(
        bundle.join("config.json"),
        r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/echo","it"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#,
    )
    .expect("config");
    let root = tmp.0.join("state");
    let root_s = root.to_str().expect("utf8");
    let bundle_s = bundle.to_str().expect("utf8");
    let id = fandhe_container_core::traits::ContainerId::new("c1").expect("id");
    let logs = root.join("@supervisor-logs");

    assert_failure_free(&run(&[
        "--root", root_s, "create", "--bundle", bundle_s, "c1",
    ]));
    // supervisor が書いたログの代わりに、同じ入口でログ（現在ログと世代 1）を用意する。
    {
        use std::io::Write as _;
        let mut w = fandhe_container_supervisor::supervisor_log::open(&root, &id).expect("open");
        w.write_all(b"{}\n").expect("write");
        w.flush().expect("flush");
    }
    // 並行する他の試験の子プロセス起動（fork から exec まで）が、直前に閉じた書き手の flock の記述子を
    // 一瞬だけ継承して保持し得る。その間の open は FailedPrecondition になるため、期限つきで再試行する（REPAIR-5）。
    let reopen_deadline = std::time::Instant::now() + Duration::from_secs(10);
    let reopened = loop {
        match fandhe_container_supervisor::supervisor_log::open(&root, &id) {
            Ok(w) => break w,
            Err(e)
                if e.code() == fandhe_container_core::traits::ErrorCode::FailedPrecondition
                    && std::time::Instant::now() < reopen_deadline =>
            {
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("reopen: {e:?}"),
        }
    };
    drop(reopened);
    assert!(logs.join("c1.log").exists());
    assert!(logs.join("c1.log.1").exists());

    let out = run(&["--root", root_s, "list"]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ID\tSTATUS\tPID\nc1\tcreated\t-\n"
    );

    // 未 create の ID の delete は失敗し、c1 のログには触れない。
    assert_eq!(
        run(&["--root", root_s, "delete", "nope"]).status.code(),
        Some(3)
    );
    assert!(logs.join("c1.log").exists());

    let out = run(&["--root", root_s, "delete", "c1"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty(), "stderr: {:?}", out.stderr);
    assert!(out.stdout.is_empty());
    let left: Vec<_> = std::fs::read_dir(&logs).expect("dir").collect();
    assert!(left.is_empty(), "left: {left:?}");
}

/// bundle を作り、`--root` 配下に c1 / c2 を create する（#2446 の試験用）。root の絶対パスを返す。
#[cfg(target_os = "linux")]
fn create_two_containers(tmp: &TmpDir) -> std::path::PathBuf {
    let bundle = tmp.0.join("bundle");
    std::fs::create_dir(&bundle).expect("bundle");
    std::fs::create_dir(bundle.join("rootfs")).expect("rootfs");
    std::fs::write(
        bundle.join("config.json"),
        r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/echo","it"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#,
    )
    .expect("config");
    let root = tmp.0.join("state");
    let root_s = root.to_str().expect("utf8");
    let bundle_s = bundle.to_str().expect("utf8");
    for id in ["c1", "c2"] {
        assert_failure_free(&run(&[
            "--root", root_s, "create", "--bundle", bundle_s, id,
        ]));
    }
    root
}

/// コンテナログの書き手（sink）を開いて 1 行書き、flush する。再 open の競合は期限つきで再試行する（REPAIR-5）。
#[cfg(target_os = "linux")]
fn open_container_log_sink(
    root: &std::path::Path,
    name: &str,
) -> fandhe_container_supervisor::logs::RotatingFileSink {
    use fandhe_container_supervisor::logs::{
        LogSink as _, RotatingFileSink, StreamKind, container_log_dir,
        container_log_rotation_config,
    };
    use std::os::unix::fs::PermissionsExt as _;
    let dir = container_log_dir(root);
    std::fs::create_dir_all(&dir).expect("logdir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let id = fandhe_container_core::traits::ContainerId::new(name).expect("id");
    let deadline = Instant::now() + Duration::from_secs(10);
    let sink = loop {
        match RotatingFileSink::open(&dir, &id, container_log_rotation_config()) {
            Ok(s) => break s,
            Err(e)
                if e.code() == fandhe_container_core::traits::ErrorCode::FailedPrecondition
                    && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("open sink: {e:?}"),
        }
    };
    sink.append(StreamKind::Stdout, format!("hello {name}").as_bytes())
        .expect("append");
    sink.flush().expect("flush");
    sink
}

#[cfg(target_os = "linux")]
fn sorted_dir_names(dir: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .expect("dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// SUP-7・CLI-1・#2446: `delete` は対象 ID のコンテナログ（現在ログ・世代・ロック）だけを消し、他のコンテナのログは残す。
#[cfg(target_os = "linux")]
#[test]
fn sup7_delete_removes_container_logs_only_for_target() {
    let tmp = TmpDir::new("ctrlog");
    let root = create_two_containers(&tmp);
    let root_s = root.to_str().expect("utf8");
    let logs = fandhe_container_supervisor::logs::container_log_dir(&root);
    // c1 は世代 1 まで作る（2 回目の open で現在ログが世代へ退避される）。
    drop(open_container_log_sink(&root, "c1"));
    drop(open_container_log_sink(&root, "c1"));
    drop(open_container_log_sink(&root, "c2"));
    assert_eq!(
        sorted_dir_names(&logs),
        ["c1.log", "c1.log.1", "c1.log.lock", "c2.log", "c2.log.lock"]
    );

    // 未 create の ID の delete は失敗し、c1 のログには触れない。
    assert_eq!(
        run(&["--root", root_s, "delete", "nope"]).status.code(),
        Some(3)
    );
    assert_eq!(sorted_dir_names(&logs).len(), 5);

    let out = run(&["--root", root_s, "delete", "c1"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    assert!(out.stderr.is_empty(), "stderr: {:?}", out.stderr);
    assert_eq!(sorted_dir_names(&logs), ["c2.log", "c2.log.lock"]);

    let out = run(&["--root", root_s, "logs", "c2"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"stdout hello c2\n");
}

/// SUP-7・CLI-1・ERR-1・#2446: sink が生きていてコンテナログを消せないとき、delete は成功のまま
/// （状態は削除済み）で、構造化された警告 1 行を stderr に出し、ログは残す。
#[cfg(target_os = "linux")]
#[test]
fn sup7_delete_warns_when_container_log_is_locked() {
    let tmp = TmpDir::new("ctrlock");
    let root = create_two_containers(&tmp);
    let root_s = root.to_str().expect("utf8");
    let logs = fandhe_container_supervisor::logs::container_log_dir(&root);
    let sink = open_container_log_sink(&root, "c1");

    let out = run(&["--root", root_s, "delete", "c1"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "{\"level\":\"warn\",\"event\":\"container_log_removal_failed\",\"code\":\"FAILED_PRECONDITION\",\"reason\":\"sink_open_after_wait\",\"message\":\"container log removal failed; leftover logs may remain\"}\n"
    );
    assert_eq!(sorted_dir_names(&logs), ["c1.log", "c1.log.lock"]);
    let listed = run(&["--root", root_s, "list"]);
    assert_eq!(
        String::from_utf8_lossy(&listed.stdout),
        "ID\tSTATUS\tPID\nc2\tcreated\t-\n"
    );
    drop(sink);
}

/// REPAIR-4: 複数の CLI プロセスが同じ `FANDHE_CONTAINER_OP_LOG` へ並行に追記しても JSON 行が混ざらない。
///
/// 相対 bundle の create は core へ到達する前に失敗し（終了コード 2）、失敗 1 件の計測を追記する。
/// 16 スレッド × 4 回 = 64 プロセスを同時に走らせ、ログが「op_stats 行 + メタ行」の 64 組だけで
/// 構成されること（1 行に JSON が 2 つ並ばない・行が途切れない・未存在からの同時作成で落とさない）を照合する。
/// 計測のファイル出力は Linux の x86_64 / aarch64 のみ（他は出力しない。SEC-1）。
#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[test]
fn repair4_concurrent_processes_keep_op_log_lines_intact() {
    const WORKERS: usize = 16;
    const ROUNDS: usize = 4;
    const STATS_HEAD: &str = "{\"event\":\"op_stats\",\"op\":\"create\",\"success\":0,\"failure\":1,\"count\":1,\"min_us\":";
    const META: &str = "{\"event\":\"op_stats_meta\",\"ops\":1,\"dropped_records\":0}";

    let tmp = TmpDir::new("oplog");
    let log = tmp.0.join("ops.jsonl");
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(WORKERS));
    let handles: Vec<_> = (0..WORKERS)
        .map(|_| {
            let log = log.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            let (tx, rx) = mpsc::channel();
            thread::spawn(move || {
                barrier.wait();
                let outs = (0..ROUNDS)
                    .map(|_| {
                        run_env(
                            &["create", "--bundle", "rel/b", "c1"],
                            &[("FANDHE_CONTAINER_OP_LOG", log.as_os_str())],
                        )
                    })
                    .collect::<Vec<Output>>();
                let _ = tx.send(outs);
            });
            rx
        })
        .collect();
    // 各 worker の完了は有限期限で待つ（REPAIR-5）。1 回の起動は `run_env` が CHILD_TIMEOUT + REAP_TIMEOUT で
    // 打ち切るため、ROUNDS 回ぶんを上限とする。
    let worker_limit = (CHILD_TIMEOUT + 2 * REAP_TIMEOUT) * ROUNDS as u32;
    for rx in handles {
        let outs = rx
            .recv_timeout(worker_limit)
            .expect("workers must finish within the deadline");
        for out in outs {
            assert_eq!(out.status.code(), Some(2));
            assert_eq!(
                op_and_code(&out),
                ("create".into(), "INVALID_ARGUMENT".into())
            );
            assert!(out.stdout.is_empty(), "stdout must be empty");
        }
    }

    let text = std::fs::read_to_string(&log).expect("read op log");
    assert!(text.ends_with('\n'), "{text:?}");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), WORKERS * ROUNDS * 2, "{text}");
    for pair in lines.chunks(2) {
        let stats = pair.first().copied().unwrap_or_default();
        assert!(stats.starts_with(STATS_HEAD), "mixed line: {stats:?}");
        assert!(stats.ends_with('}'), "truncated line: {stats:?}");
        assert_eq!(stats.matches('{').count(), 1, "mixed line: {stats:?}");
        assert_eq!(stats.matches('}').count(), 1, "mixed line: {stats:?}");
        for key in ["\"mean_us\":", "\"p95_us\":", "\"max_us\":"] {
            assert_eq!(stats.matches(key).count(), 1, "mixed line: {stats:?}");
        }
        assert_eq!(pair.get(1).copied(), Some(META), "{pair:?}");
    }
}

/// 終了コード 0・stdout / stderr とも空。
#[cfg(target_os = "linux")]
fn assert_failure_free(out: &Output) {
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty(), "stdout must be empty");
    assert!(out.stderr.is_empty(), "stderr must be empty");
}

/// ERR-2: 相対 bundle は INVALID_ARGUMENT（2）。状態ルートは作られる前でも拒否の形式は同じ。
#[cfg(target_os = "linux")]
#[test]
fn err2_create_rejects_relative_bundle() {
    let tmp = TmpDir::new("relative");
    let root = tmp.0.join("state");
    let out = run(&[
        "--root",
        root.to_str().expect("utf8"),
        "create",
        "--bundle",
        "rel/b",
        "c1",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        code_json("create", "INVALID_ARGUMENT", "bundle path must be absolute")
    );
}

/// OCI-5・SEC-4・CLI-1: macOS の日常コマンドが fail-closed で終わった後、状態ルートが 0700 で作られていること
/// （plugin 拒否の監査記録先 `@audit.log` を作るため）。
// 使う試験が Windows では中継に変わり対象外のため（#4675）。
#[cfg(not(any(target_os = "linux", windows)))]
fn assert_state_root_after_fail_closed(root: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(root).expect("state root must be created on macOS");
    assert!(meta.is_dir());
    assert_eq!(meta.permissions().mode() & 0o777, 0o700);
}

/// SEC-1・MAC-4: macOS（plugin あり）の create は保持役へ中継する前に bundle を読み、無い bundle は Linux と同じ
/// `NOT_FOUND`（3）で止まる。保持役にも状態ルートにも触れない。plugin なしは plugin の解決で
/// `FAILED_PRECONDITION`（5）。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(any(target_os = "linux", windows)))]
#[test]
fn sec1_create_fails_closed_off_linux() {
    let tmp = TmpDir::new("offlinux");
    let root = tmp.0.join("state");
    let abs_bundle = tmp.0.join("bundle");
    let out = run(&[
        "--root",
        root.to_str().expect("utf8"),
        "create",
        "--bundle",
        abs_bundle.to_str().expect("utf8"),
        "c1",
    ]);
    assert!(out.stdout.is_empty());
    if cfg!(all(target_os = "macos", feature = "plugin")) {
        assert_eq!(out.status.code(), Some(3));
        assert_eq!(op_and_code(&out), ("create".into(), "NOT_FOUND".into()));
        assert!(!root.exists(), "state root must not be created");
    } else {
        assert_eq!(out.status.code(), Some(5));
        assert_eq!(
            op_and_code(&out),
            ("create".into(), "FAILED_PRECONDITION".into())
        );
        assert_state_root_after_fail_closed(&root);
    }
    // 引数不正は plugin 解決より先に 2 で弾く（3 OS 同一）。
    let out = run(&["create", "--bundle", "relative", "c1"]);
    assert_eq!(out.status.code(), Some(2));
}

/// SEC-1・PLUG-4: Linux 以外では stop / delete も plugin 候補なしの fail-closed で FAILED_PRECONDITION（5）。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(any(target_os = "linux", windows)))]
#[test]
fn sec1_stop_delete_fail_closed_off_linux() {
    let tmp = TmpDir::new("offlinux-sd");
    let root = tmp.0.join("state");
    for (cmd, op) in [("stop", "stop"), ("kill", "kill"), ("delete", "delete")] {
        let out = run(&["--root", root.to_str().expect("utf8"), cmd, "c1"]);
        assert_eq!(out.status.code(), Some(5));
        assert_eq!(op_and_code(&out), (op.into(), "FAILED_PRECONDITION".into()));
        assert!(out.stdout.is_empty());
    }
    assert_state_root_after_fail_closed(&root);
    // MAC-4: macOS（plugin あり）の delete は保持役の経路へ入り、未対応の `--image-root` を保持役に触れる前に
    // UNIMPLEMENTED（8）で断る（入口が keeper_relay へ向いていることの照合）。
    if cfg!(all(target_os = "macos", feature = "plugin")) {
        let root = tmp.0.join("keeper");
        let r = root.to_str().expect("utf8");
        let out = run(&["--root", r, "delete", "--image-root", r, "c1"]);
        assert_eq!(out.status.code(), Some(8));
        assert_eq!(op_and_code(&out), ("delete".into(), "UNIMPLEMENTED".into()));
        assert!(!root.exists(), "state root must not be created");
    }
}

/// CLI-1・#1902: 不正なシグナルは OS を問わず状態ルートを開く前に INVALID_ARGUMENT（2）で拒否される。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(windows))]
#[test]
fn cli1_kill_invalid_signal_is_rejected_on_every_os() {
    let tmp = TmpDir::new("killbadsig");
    let root = tmp.0.join("state");
    let out = run(&[
        "--root",
        root.to_str().expect("utf8"),
        "kill",
        "c1",
        "BOGUS",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        op_and_code(&out),
        ("kill".into(), "INVALID_ARGUMENT".into())
    );
    assert!(!root.exists(), "the state root must not be created");
}

/// CLI-1・ERR-2: Linux で list は stdout にタブ区切りの一覧を出し（0 件はヘッダのみ・ID 昇順）、
/// logs は不正 ID が 2、未作成が 3、ログの無い対象は空の成功（0）、世代をまたぐログは古い順にバイト単位で出る（#1543）。
#[cfg(target_os = "linux")]
#[test]
fn cli1_list_logs_flow_on_linux() {
    let tmp = TmpDir::new("listlogs");
    let bundle = tmp.0.join("bundle");
    std::fs::create_dir(&bundle).expect("bundle");
    std::fs::create_dir(bundle.join("rootfs")).expect("rootfs");
    std::fs::write(
        bundle.join("config.json"),
        r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/echo","it"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#,
    )
    .expect("config");
    let root = tmp.0.join("state");
    let root_s = root.to_str().expect("utf8");
    let bundle_s = bundle.to_str().expect("utf8");

    let out = run(&["--root", root_s, "list"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "ID\tSTATUS\tPID\n");
    assert!(out.stderr.is_empty());

    for id in ["b2", "a1"] {
        assert_failure_free(&run(&[
            "--root", root_s, "create", "--bundle", bundle_s, id,
        ]));
    }
    let out = run(&["--root", root_s, "list"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ID\tSTATUS\tPID\na1\tcreated\t-\nb2\tcreated\t-\n"
    );
    assert!(out.stderr.is_empty());

    assert_failure(
        &run(&["--root", root_s, "logs", "missing"]),
        3,
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"NOT_FOUND\",\"message\":\"container not found\"}\n",
    );
    let out = run(&["--root", root_s, "logs", "a1"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    assert!(out.stderr.is_empty());
    // 世代をまたぐログ（supervisor が書く `@container-logs` と同じ配置）は古い順に連結される。
    let dir = fandhe_container_supervisor::logs::container_log_dir(&root);
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(&dir).expect("logdir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    std::fs::write(dir.join("a1.log.1"), b"stdout one\n").expect("g1");
    std::fs::write(dir.join("a1.log"), b"stderr two\nstdout three\n").expect("cur");
    let out = run(&["--root", root_s, "logs", "a1"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"stdout one\nstderr two\nstdout three\n");
    assert!(out.stderr.is_empty());
    assert_failure(
        &run(&["--root", root_s, "logs", "a/b"]),
        2,
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INVALID_ARGUMENT\",\"message\":\"invalid argument\"}\n",
    );
}

/// コンテナログの書き手に 1 レコード足して flush する（logs のオプション試験用）。
#[cfg(target_os = "linux")]
fn append_record(
    sink: &fandhe_container_supervisor::logs::RotatingFileSink,
    stream: fandhe_container_supervisor::logs::StreamKind,
    line: &[u8],
) {
    use fandhe_container_supervisor::logs::LogSink as _;
    sink.append(stream, line).expect("append");
    sink.flush().expect("flush");
}

/// CLI-1・SUP-7・#2447: `--tail` / `--stream` / `--escape` の出力を具体値で照合する（終了コード 0・stderr は空）。
/// 追従は存在しないコンテナで NOT_FOUND（3）になり、待たずに終わる。
#[cfg(target_os = "linux")]
#[test]
fn cli1_logs_tail_stream_escape_outputs() {
    use fandhe_container_supervisor::logs::StreamKind;
    let tmp = TmpDir::new("logsopts");
    let root = create_two_containers(&tmp);
    let root_s = root.to_str().expect("utf8");
    let sink = open_container_log_sink(&root, "c1");
    append_record(&sink, StreamKind::Stderr, b"b\x1b[1m");
    append_record(&sink, StreamKind::Stdout, b"c");

    let cases: [(&[&str], &[u8]); 6] = [
        (
            &["logs", "c1"],
            b"stdout hello c1\nstderr b\x1b[1m\nstdout c\n",
        ),
        (
            &["logs", "--tail", "2", "c1"],
            b"stderr b\x1b[1m\nstdout c\n",
        ),
        (&["logs", "--tail", "0", "c1"], b""),
        (&["logs", "--stream", "stderr", "c1"], b"stderr b\x1b[1m\n"),
        (
            &["logs", "--escape", "--stream", "stderr", "c1"],
            b"stderr b^[[1m\n",
        ),
        (
            &["logs", "--tail", "1", "--stream", "stdout", "c1"],
            b"stdout c\n",
        ),
    ];
    for (args, expect) in cases {
        let mut full = vec!["--root", root_s];
        full.extend_from_slice(args);
        let out = run(&full);
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        assert_eq!(out.stdout, expect, "{args:?}");
        assert!(out.stderr.is_empty(), "{args:?}");
    }
    drop(sink);

    let out = run(&["--root", root_s, "logs", "--follow", "nonexist"]);
    assert_failure(
        &out,
        3,
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"NOT_FOUND\",\"message\":\"container not found\"}\n",
    );
}

/// `logs --follow` の子プロセス。Drop で kill して回収する（試験の失敗で孤児を残さない。REPAIR-5）。
#[cfg(target_os = "linux")]
struct FollowChild {
    child: std::process::Child,
    rx: mpsc::Receiver<Vec<u8>>,
    got: Vec<u8>,
}

#[cfg(target_os = "linux")]
impl FollowChild {
    /// `logs --follow c1` を起動する。`deadline_ms` は試験専用の期限の上書き。
    fn spawn(root: &std::path::Path, deadline_ms: u64) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_fandhe-container"))
            .args([
                "--root",
                root.to_str().expect("utf8"),
                "logs",
                "--follow",
                "c1",
            ])
            .env_remove("FANDHE_CONTAINER_PLUGIN_PATH_SEARCH")
            .env(
                "FANDHE_CONTAINER_TEST_LOGS_FOLLOW_DEADLINE_MS",
                deadline_ms.to_string(),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn logs --follow");
        let mut pipe = child.stdout.take().expect("stdout piped");
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut buf = vec![0u8; 64 * 1024];
            while let Ok(n) = pipe.read(&mut buf) {
                if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            rx,
            got: Vec::new(),
        }
    }

    /// 出力が `len` バイトに届くまで待つ（期限つき。超えたら panic。REPAIR-5）。
    fn wait_len(&mut self, len: usize, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while self.got.len() < len {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(
                !left.is_zero(),
                "timed out: got {} of {len} bytes",
                self.got.len()
            );
            if let Ok(chunk) = self.rx.recv_timeout(left) {
                self.got.extend_from_slice(&chunk);
            }
        }
    }

    /// 追加の出力が来ないことを `quiet` の間確かめる（重複の検出）。
    fn assert_quiet(&mut self, quiet: Duration) {
        let until = Instant::now() + quiet;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            if let Ok(chunk) = self.rx.recv_timeout(left) {
                self.got.extend_from_slice(&chunk);
                panic!("unexpected extra output: {} bytes", chunk.len());
            }
        }
    }

    /// 終了を期限つきで待つ。
    fn wait_exit(&mut self, timeout: Duration) -> std::process::ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(s) = self.child.try_wait().expect("try_wait") {
                return s;
            }
            assert!(Instant::now() < deadline, "logs --follow did not exit");
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn stderr_text(&mut self) -> String {
        let mut s = String::new();
        if let Some(mut e) = self.child.stderr.take() {
            let _ = e.read_to_string(&mut s);
        }
        s
    }
}

#[cfg(target_os = "linux")]
impl Drop for FollowChild {
    fn drop(&mut self) {
        reap::reap_on_drop(&mut self.child);
    }
}

/// REPAIR-5・CLI-1・#5371: `--follow` は期限で終わり（0）、期限までに出した分は stdout に届き、stderr に期限の
/// 警告 1 行が出る（停止での終わりと見分けるため。停止側は `sup7_logs_follow_ends_when_container_stopped`）。
#[cfg(target_os = "linux")]
#[test]
fn repair5_logs_follow_ends_at_deadline() {
    let tmp = TmpDir::new("followdl");
    let root = create_two_containers(&tmp);
    let sink = open_container_log_sink(&root, "c1");
    let mut f = FollowChild::spawn(&root, 600);
    let status = f.wait_exit(Duration::from_secs(20));
    assert_eq!(status.code(), Some(0));
    while let Ok(chunk) = f.rx.recv_timeout(Duration::from_secs(5)) {
        f.got.extend_from_slice(&chunk);
    }
    assert_eq!(f.got, b"stdout hello c1\n");
    assert_eq!(
        f.stderr_text(),
        "{\"level\":\"warn\",\"event\":\"logs_follow_deadline_reached\",\"code\":\"TIMEOUT\",\"message\":\"log follow reached its deadline; the container may still be running\"}\n"
    );
    drop(sink);
}

/// SUP-7・#2447: `--follow` は追記を出し、ローテーション（世代の退避）をまたいでも欠落・重複なく連結した出力になる。
#[cfg(target_os = "linux")]
#[test]
fn sup7_logs_follow_spans_rotation() {
    use fandhe_container_supervisor::logs::StreamKind;
    let tmp = TmpDir::new("followrot");
    let root = create_two_containers(&tmp);
    let sink = open_container_log_sink(&root, "c1");
    let mut f = FollowChild::spawn(&root, 120_000);
    let mut expect: Vec<u8> = b"stdout hello c1\n".to_vec();
    f.wait_len(expect.len(), Duration::from_secs(30));
    assert_eq!(f.got, expect);

    append_record(&sink, StreamKind::Stdout, b"first");
    expect.extend_from_slice(b"stdout first\n");
    f.wait_len(expect.len(), Duration::from_secs(30));
    assert_eq!(f.got, expect);

    // 1 MiB の上限を超えるまで 60000 バイトの行を足す（現在ログが世代へ退避される）。
    for i in 0..20u32 {
        let mut line = format!("{i:03}-").into_bytes();
        line.resize(60_000, b'x');
        append_record(&sink, StreamKind::Stdout, &line);
        expect.extend_from_slice(b"stdout ");
        expect.extend_from_slice(&line);
        expect.push(b'\n');
        // 追従側が世代 2 本ぶん以上遅れて世代を取りこぼさないよう、数行ごとに到達を待つ。
        if i % 4 == 3 {
            f.wait_len(expect.len(), Duration::from_secs(30));
        }
    }
    assert!(
        fandhe_container_supervisor::logs::container_log_dir(&root)
            .join("c1.log.1")
            .exists(),
        "rotation must have happened"
    );
    append_record(&sink, StreamKind::Stdout, b"last");
    expect.extend_from_slice(b"stdout last\n");
    f.wait_len(expect.len(), Duration::from_secs(30));
    f.assert_quiet(Duration::from_millis(800));
    assert!(f.got == expect, "output differs from the written records");
    drop(sink);
}

/// CLI-1・SUP-7・#2605: `--follow` は、書き手（sink）が生きている間は状態が `Running` でなくても終わらず、
/// sink の終了（最終 flush とロックの解放）後に、未 flush だった行も含めて出し切って 0 で終わる（期限より前）。
/// 期限の警告行は出ない（stderr は空。#5371）。
#[cfg(target_os = "linux")]
#[test]
fn sup7_logs_follow_ends_when_container_stopped() {
    use fandhe_container_supervisor::logs::{LogSink as _, StreamKind};
    let tmp = TmpDir::new("followstop");
    let root = create_two_containers(&tmp);
    let sink = open_container_log_sink(&root, "c1");
    let started = Instant::now();
    let mut f = FollowChild::spawn(&root, 20_000);
    let mut expect: Vec<u8> = b"stdout hello c1\n".to_vec();
    f.wait_len(expect.len(), Duration::from_secs(30));
    // 記録は Created（Running ではない）だが、書き手が生きているので終わらない。
    f.assert_quiet(Duration::from_millis(1000));
    assert!(f.child.try_wait().expect("try_wait").is_none());
    // flush しない追記。sink の drop（最終 flush）の後に出し切られる。
    sink.append(StreamKind::Stdout, b"tail").expect("append");
    expect.extend_from_slice(b"stdout tail\n");
    drop(sink);
    let status = f.wait_exit(Duration::from_secs(10));
    assert_eq!(status.code(), Some(0));
    while let Ok(chunk) = f.rx.recv_timeout(Duration::from_secs(5)) {
        f.got.extend_from_slice(&chunk);
    }
    assert_eq!(f.got, expect);
    assert_eq!(f.stderr_text(), "");
    assert!(started.elapsed() < Duration::from_secs(19));
}

/// REPAIR-5・#2447: `--follow` は SIGINT で終わる（シグナル終了・stderr は空で、それまでの行は stdout に届いている）。
#[cfg(target_os = "linux")]
#[test]
fn repair5_logs_follow_terminates_on_sigint() {
    use std::os::unix::process::ExitStatusExt as _;
    let tmp = TmpDir::new("followint");
    let root = create_two_containers(&tmp);
    let sink = open_container_log_sink(&root, "c1");
    let mut f = FollowChild::spawn(&root, 120_000);
    f.wait_len(b"stdout hello c1\n".len(), Duration::from_secs(30));
    let kill = Command::new("kill")
        .args(["-INT", &f.child.id().to_string()])
        .status()
        .expect("kill");
    assert!(kill.success());
    let status = f.wait_exit(Duration::from_secs(10));
    assert_eq!(status.signal(), Some(2));
    while let Ok(chunk) = f.rx.recv_timeout(Duration::from_secs(5)) {
        f.got.extend_from_slice(&chunk);
    }
    assert_eq!(f.got, b"stdout hello c1\n");
    assert_eq!(f.stderr_text(), "");
    drop(sink);
}
/// SEC-1・PLUG-4・C1: Linux 以外では list / logs も plugin 候補なしの fail-closed で FAILED_PRECONDITION（5）。
/// 文言は「未導入」の識別子（信頼性検証の拒否とは別。TASK-79.4 追補）。
/// logs の ID 不正は plugin 解決より先に 2 で弾く。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(any(target_os = "linux", windows)))]
#[test]
fn sec1_list_logs_fail_closed_off_linux() {
    let tmp = TmpDir::new("offlinux-ll");
    let root = tmp.0.join("state");
    let root_s = root.to_str().expect("utf8");
    for args in [
        &["--root", root_s, "list"][..],
        &["--root", root_s, "logs", "c1"],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(5));
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"platform backend plugin is not installed\"}\n"
        );
        assert!(out.stdout.is_empty());
    }
    assert_state_root_after_fail_closed(&root);
    let out = run(&["--root", root_s, "logs", "bad/id"]);
    assert_eq!(out.status.code(), Some(2));
}

/// `PATH` 探索の結合試験用に、ホスト OS が必要とする plugin 名のスタブ実行ファイルを置いた一時ディレクトリを作る。
/// 内容は検証を通らないダミーで、実行されることはない。
// 使う試験が Windows では中継に変わり対象外のため（#4675）。
#[cfg(not(any(target_os = "linux", windows)))]
fn path_candidate_dir(tag: &str) -> TmpDir {
    let tmp = TmpDir::new(tag);
    let suffix = if cfg!(windows) { ".exe" } else { "" };
    for name in ["macos", "windows"] {
        std::fs::write(
            tmp.0
                .join(format!("fandhe-container-plugin-{name}{suffix}")),
            b"stub",
        )
        .expect("write stub");
    }
    tmp
}

/// stderr の JSON 行のうち `PLUGIN_PATH_CANDIDATE` 警告行の数を数える。
// 使う試験が Windows では中継に変わり対象外のため（#4675）。
#[cfg(not(any(target_os = "linux", windows)))]
fn path_warning_lines(out: &Output) -> usize {
    String::from_utf8_lossy(&out.stderr)
        .lines()
        .filter(|l| {
            l.starts_with("{\"level\":\"warn\",\"event\":\"plugin_path_candidate\",")
                && l.contains("\"code\":\"PLUGIN_PATH_CANDIDATE\"")
        })
        .count()
}

/// PLUG-11・CLI-1・REPAIR-12: 既定（opt-in なし）では `PATH` 上の候補を探索せず、警告も出ない。
/// 候補なしの FAILED_PRECONDITION（5）で、stderr は 1 行 JSON のみ。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(any(target_os = "linux", windows)))]
#[test]
fn plug11_path_search_is_off_by_default_off_linux() {
    let tmp = path_candidate_dir("pathdef");
    let state = tmp.0.join("state");
    let out = run_env(
        &["--root", state.to_str().expect("utf8"), "list"],
        &[("PATH", tmp.0.as_os_str())],
    );
    assert_eq!(out.status.code(), Some(5));
    assert_eq!(path_warning_lines(&out), 0);
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"platform backend plugin is not installed\"}\n"
    );
    assert!(out.stdout.is_empty());
}

/// 非 Linux で PATH 由来の候補が登録前に除かれたときの最終行（#4671）。候補なしと同じ「未導入」
/// （FAILED_PRECONDITION = 5）で、パス・plugin 名を含まない（C1）。
// 使う試験が Windows では中継に変わり対象外のため（#4675）。
#[cfg(not(any(target_os = "linux", windows)))]
const PATH_EXCLUDED_LINE: &str = "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"platform backend plugin is not installed\"}";

/// PLUG-11・CLI-1・REPAIR-12: `--plugin-path-search` で opt-in すると候補ごとに警告が stderr へ出る
/// （macOS / Windows の 2 候補で 2 行）。PATH 由来の候補は登録前に除かれ（#2231 の決定 (7)・#4671）、
/// 名前が一致しても「未導入」（5）になる。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(any(target_os = "linux", windows)))]
#[test]
fn plug11_path_search_flag_warns_and_excludes_off_linux() {
    let tmp = path_candidate_dir("pathflag");
    let state = tmp.0.join("state");
    let out = run_env(
        &[
            "--plugin-path-search",
            "--root",
            state.to_str().expect("utf8"),
            "list",
        ],
        &[("PATH", tmp.0.as_os_str())],
    );
    assert_eq!(out.status.code(), Some(5));
    assert_eq!(path_warning_lines(&out), 2);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    // 警告 2 行と最終のエラー行だけ（信頼性検証に進まないので検証の拒否の行は出ない）。
    assert_eq!(stderr.lines().count(), 3);
    assert_eq!(
        stderr.lines().last().expect("last line"),
        PATH_EXCLUDED_LINE
    );
    assert!(out.stdout.is_empty());
}

/// PLUG-11・CLI-1・REPAIR-12: 環境変数 `FANDHE_CONTAINER_PLUGIN_PATH_SEARCH=1` でもフラグと同じ結果になる。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(any(target_os = "linux", windows)))]
#[test]
fn plug11_path_search_env_warns_and_excludes_off_linux() {
    let tmp = path_candidate_dir("pathenv");
    let state = tmp.0.join("state");
    let out = run_env(
        &["--root", state.to_str().expect("utf8"), "list"],
        &[
            ("PATH", tmp.0.as_os_str()),
            (
                "FANDHE_CONTAINER_PLUGIN_PATH_SEARCH",
                std::ffi::OsStr::new("1"),
            ),
        ],
    );
    assert_eq!(out.status.code(), Some(5));
    assert_eq!(path_warning_lines(&out), 2);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    // 警告 2 行と最終のエラー行だけ（信頼性検証に進まないので検証の拒否の行は出ない）。
    assert_eq!(stderr.lines().count(), 3);
    assert_eq!(
        stderr.lines().last().expect("last line"),
        PATH_EXCLUDED_LINE
    );
    assert!(out.stdout.is_empty());
}

/// SEC-4・ERR-1・PLUG-11（#4943・#2430 の D2・D4）: macOS の本番経路で記録先を作れない（`--root` なし）とき、信頼性検証の
/// 拒否は覆らず（6）、stderr は作成失敗の行・縮退の行・最終のエラー行の順の 3 行だけになる。
/// 探索先は正規化した `temp_dir()` の下の `XDG_DATA_HOME` で、group 書き込み可の候補を置いて拒否させる。
#[cfg(target_os = "macos")]
#[test]
fn sec4_4943_macos_audit_gap_notice_precedes_final_error() {
    use std::os::unix::fs::PermissionsExt;
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let base = std::fs::canonicalize(std::env::temp_dir()).expect("canonicalize temp_dir");
    let root = Remove(base.join(format!("fc-cli-audit-gap-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&root.0);
    let plugins = root.0.join("xdg/fandhe-container/plugins");
    std::fs::create_dir_all(&plugins).expect("mkdir");
    for d in [
        &root.0,
        &root.0.join("xdg"),
        &root.0.join("xdg/fandhe-container"),
        &plugins,
    ] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    let plugin = plugins.join("fandhe-container-plugin-macos");
    std::fs::write(&plugin, b"#!/bin/sh\n").expect("write plugin");
    std::fs::set_permissions(&plugin, std::fs::Permissions::from_mode(0o775)).expect("chmod");

    let out = run_env(
        &["list"],
        &[("XDG_DATA_HOME", root.0.join("xdg").as_os_str())],
    );
    assert_eq!(out.status.code(), Some(6));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        concat!(
            "{\"event\":\"audit_sink_unavailable\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"audit record sink could not be created\"}\n",
            "{\"component\":\"core.audit\",\"operation\":\"audit_record\",\"outcome\":\"degraded\",\"reason\":\"no_audit_sink_on_host\"}\n",
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"PERMISSION_DENIED\",\"message\":\"platform backend plugin failed trust verification\"}\n"
        )
    );
    assert!(out.stdout.is_empty());
}

/// CLI-2: setup は引数を受け付けない（使い方エラー 2）。
#[test]
fn cli2_setup_usage_errors() {
    for a in [&["setup", "extra"][..], &["setup", "--x"][..]] {
        assert_failure(&run(a), 2, USAGE_JSON);
    }
}

/// CLI-2・SUP-14・CORE-6: Linux の setup は rootful のインストール手順を 1 行表示して 0 で終わる（実行はしない）。
#[cfg(target_os = "linux")]
#[test]
fn cli2_sup14_setup_on_linux_lists_launcher_install_step() {
    let out = run(&["setup"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out.stdout).expect("utf8"),
        "{\"step\":\"privileged-launcher-install\",\"requires_admin\":true,\"status\":\"manual\",\"condition\":\"rootful\",\"instructions\":\"rootful only; rootless (default) needs no install. As root, run scripts/install-privileged-launcher.sh --launcher <file> --launcher-sha256 <hex> --supervisor <file> --supervisor-sha256 <hex> --cli <file> --cli-sha256 <hex> [--dest-dir <absolute path>] (default dest-dir /usr/local/libexec/fandhe-container). fandhe-container does not run it. See docs/setup/linux.md\"}\n"
    );
    assert_eq!(String::from_utf8(out.stderr).expect("utf8"), "");
}

/// CLI-1・CLI-2・REPAIR-3（#2452）: macOS の setup は 3 ステップ（3 つ目は条件 microvm つき。MVM-5・#3935）を手順の文言つきで stdout へ出し、自動適用未実装のため 8 で失敗する。
#[cfg(target_os = "macos")]
#[test]
fn cli1_cli2_setup_on_macos_prints_steps_with_instructions() {
    let out = run(&["setup"]);
    assert_eq!(out.status.code(), Some(8));
    assert_eq!(
        String::from_utf8(out.stdout).expect("utf8"),
        concat!(
            "{\"step\":\"virtualization-entitlement\",\"requires_admin\":false,\"status\":\"manual\",\"instructions\":\"The macOS backend plugin fandhe-container-plugin-macos must be code-signed with the com.apple.security.virtualization entitlement (ad-hoc signing is accepted), e.g. codesign --sign - --force --entitlements <plist granting com.apple.security.virtualization> <path to fandhe-container-plugin-macos>. fandhe-container does not sign binaries. See docs/setup/macos.md\"}\n",
            "{\"step\":\"macos-min-version\",\"requires_admin\":false,\"status\":\"manual\",\"instructions\":\"Requires macOS 13 or later (provisional minimum for Virtualization.framework). Check with sw_vers -productVersion. fandhe-container does not check or upgrade macOS. See docs/setup/macos.md\"}\n",
            "{\"step\":\"hypervisor-entitlement\",\"requires_admin\":false,\"status\":\"manual\",\"condition\":\"microvm\",\"instructions\":\"Only for the microVM backend (Hypervisor.framework; Apple Silicon with macOS 15 or later). The microVM backend plugin fandhe-container-plugin-microvm must be code-signed with the com.apple.security.hypervisor entitlement, e.g. codesign --sign - --force --entitlements <plist granting com.apple.security.hypervisor> <path to fandhe-container-plugin-microvm>. Re-sign after every rebuild. fandhe-container does not sign binaries. See docs/setup/macos.md\"}\n"
        )
    );
    assert_eq!(
        String::from_utf8(out.stderr).expect("utf8"),
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"UNIMPLEMENTED\",\"message\":\"not implemented on this platform\"}\n"
    );
}

/// WIN-1・CLI-1（#4683）: `--version` は版の 1 行を stdout へ出して 0。どの OS でも中継しない。
#[test]
fn win1_cli1_4683_version_prints_one_json_line() {
    let out = run(&["--version"]);
    assert_eq!(out.status.code(), Some(0));
    // build.rs が GITHUB_SHA か git の HEAD を埋める。リポジトリ内のビルドでは不明にならない。
    let build = option_env!("FANDHE_CONTAINER_BUILD_ID").unwrap_or("");
    assert!(
        build.len() >= 7 && build.bytes().all(|c| c.is_ascii_hexdigit()),
        "{build:?}"
    );
    assert_eq!(
        String::from_utf8(out.stdout).expect("utf8"),
        format!(
            "{{\"name\":\"fandhe-container\",\"version\":\"{}\",\"build\":\"{build}\"}}\n",
            env!("CARGO_PKG_VERSION")
        )
    );
    assert_eq!(String::from_utf8(out.stderr).expect("utf8"), "");
}

/// WIN-1・CLI-1・ERR-1（#4683）: `--version` の stdout が書けなければ、`INTERNAL`（1）の構造化エラーを stderr へ出す。
#[test]
fn win1_err1_4683_version_write_failure_is_reported() {
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    let out = Command::new(env!("CARGO_BIN_EXE_fandhe-container"))
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(writer)
        .stderr(Stdio::piped())
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(out.stderr).expect("utf8"),
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INTERNAL\",\"message\":\"operation failed\"}\n"
    );
}

/// CLI-1・CLI-2・REPAIR-3（#2452）: Windows の setup は 3 ステップを手順の文言つきで stdout へ出し、自動適用未実装のため 8 で失敗する。
#[cfg(target_os = "windows")]
#[test]
fn cli1_cli2_setup_on_windows_prints_steps_with_instructions() {
    let out = run(&["setup"]);
    assert_eq!(out.status.code(), Some(8));
    assert_eq!(
        String::from_utf8(out.stdout).expect("utf8"),
        concat!(
            "{\"step\":\"wsl2-enable\",\"requires_admin\":true,\"status\":\"manual\",\"instructions\":\"Requires administrator. In an elevated PowerShell, run wsl --install and reboot (or enable the Virtual Machine Platform and Windows Subsystem for Linux features, reboot, and run wsl --set-default-version 2). Then install a WSL2 distribution and confirm that wsl -l -v shows VERSION 2 and that wsl --version succeeds. fandhe-container does not run these. See docs/setup/windows.md\"}\n",
            "{\"step\":\"developer-mode\",\"requires_admin\":true,\"status\":\"manual\",\"instructions\":\"Requires administrator. Turn on Developer Mode in Settings > System > For developers (Windows 11) or Settings > Update & Security > For developers (Windows 10); it is needed to create symbolic links and widens the local attack surface. fandhe-container does not change it. See docs/setup/windows.md\"}\n",
            "{\"step\":\"wslconfig-virtiofs\",\"requires_admin\":false,\"status\":\"manual\",\"instructions\":\"No administrator needed. In %UserProfile%\\\\.wslconfig, add virtiofs=true under [wsl2] (put comments on their own lines), then run wsl --shutdown so the setting takes effect. fandhe-container does not edit .wslconfig. See docs/setup/windows.md\"}\n"
        )
    );
    assert_eq!(
        String::from_utf8(out.stderr).expect("utf8"),
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"UNIMPLEMENTED\",\"message\":\"not implemented on this platform\"}\n"
    );
}

/// CORE-3・CLI-1・SUP-1（#2081）: start は supervisor を `systemd-run --user --scope --quiet -p Delegate=yes --` で包んで
/// 起動する。包み込みの argv（supervisor の絶対パスと契約の argv が続く）と、systemd-run が受けた環境
/// （許可リストの `PATH` と `XDG_RUNTIME_DIR` だけ。`DBUS_SESSION_BUS_ADDRESS` 等は持ち込まない）を具体値で照合する。
#[cfg(target_os = "linux")]
#[test]
fn core3_cli1_start_wraps_supervisor_in_delegated_user_scope() {
    let tmp = TmpDir::new("wrap");
    let dir = isolated_cli_dir("wrap");
    let cli = dir.join("fandhe-container");
    let (_root, root_s) = prepare_c1(&tmp, &cli);
    install_fake_supervisor(&dir, "printf 'FCSUP1 OK 4242\\n'; exec sleep 1");
    let scope = FakeScope::new(&dir, &tmp);

    let out = scope.run(
        &cli,
        &["--root", &root_s, "start", "c1"],
        &[(
            "DBUS_SESSION_BUS_ADDRESS",
            std::ffi::OsStr::new("unix:path=/nonexistent"),
        )],
    );
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);

    let argv = std::fs::read_to_string(dir.join("wrapper.argv")).expect("argv record");
    let supervisor = dir.join("fandhe-container-supervisor");
    let expected = format!(
        "--user\n--scope\n--quiet\n-p\nDelegate=yes\n--\n{}\nstart\n--root\n{root_s}\nc1\n",
        std::fs::canonicalize(&supervisor).expect("canon").display()
    );
    assert_eq!(argv, expected);

    let env = std::fs::read_to_string(dir.join("wrapper.env")).expect("env record");
    let mut kept: Vec<&str> = env
        .lines()
        .filter(|l| {
            l.starts_with("PATH=") || l.starts_with("XDG_RUNTIME_DIR=") || l.starts_with("DBUS_")
        })
        .collect();
    kept.sort_unstable();
    let xdg_line = format!("XDG_RUNTIME_DIR={}", tmp.0.join("xdg").display());
    assert_eq!(
        kept,
        ["PATH=/usr/sbin:/usr/bin:/sbin:/bin", xdg_line.as_str()]
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// CLI-1・ERR-2・SEC-5（#2081）: user マネージャに届かない環境（`XDG_RUNTIME_DIR` 無し・ソケット無し）では、
/// spawn の前に FAILED_PRECONDITION（5）で止まり（案 B へは落とさない）、状態は Created のまま。
#[cfg(target_os = "linux")]
#[test]
fn cli1_start_fails_closed_without_user_manager() {
    let tmp = TmpDir::new("noxdg");
    let dir = isolated_cli_dir("noxdg");
    let cli = dir.join("fandhe-container");
    let (_root, root_s) = prepare_c1(&tmp, &cli);
    install_fake_supervisor(&dir, "printf 'FCSUP1 OK 4242\\n'; exec sleep 1");
    let scope = FakeScope::new(&dir, &tmp);

    // (a) XDG_RUNTIME_DIR を外す。
    let out = Command::new(&cli)
        .args(["--root", &root_s, "start", "c1"])
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("FANDHE_CONTAINER_PLUGIN_PATH_SEARCH")
        .env("FANDHE_CONTAINER_TEST_SYSTEMD_RUN", &scope.systemd_run)
        .stdin(Stdio::null())
        .output()
        .expect("run cli");
    assert_eq!(out.status.code(), Some(5));
    assert_eq!(
        op_and_code(&out),
        ("start".into(), "FAILED_PRECONDITION".into())
    );
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("XDG_RUNTIME_DIR is not set to an absolute path"),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    // (b) ソケットの無い XDG_RUNTIME_DIR。
    let empty = tmp.0.join("empty-xdg");
    std::fs::create_dir(&empty).expect("mkdir");
    let out = run_exe_env(
        &cli,
        &["--root", &root_s, "start", "c1"],
        &[
            (
                "FANDHE_CONTAINER_TEST_SYSTEMD_RUN",
                scope.systemd_run.as_os_str(),
            ),
            ("XDG_RUNTIME_DIR", empty.as_os_str()),
        ],
    );
    assert_eq!(out.status.code(), Some(5));
    assert_eq!(
        op_and_code(&out),
        ("start".into(), "FAILED_PRECONDITION".into())
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("systemd user manager is not reachable"),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(
        !dir.join("wrapper.argv").exists(),
        "must fail before spawning"
    );
    let out = run_isolated(&cli, &["--root", &root_s, "list"]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ID\tSTATUS\tPID\nc1\tcreated\t-\n"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// 実バイナリの `doctor` の stdout から、`code` が `code` の行（JSON Lines の 1 行）を探す。
#[cfg(target_os = "linux")]
fn doctor_line_with_code(stdout: &str, code: &str) -> Option<String> {
    let needle = format!("\"code\":\"{code}\"");
    stdout
        .lines()
        .find(|l| l.contains(&needle))
        .map(str::to_owned)
}

/// CORE-3・CORE-4・CLI-1（#2133）: `XDG_RUNTIME_DIR` が空だと user マネージャ未到達の診断が出て終了コード 3、
/// stderr は空。root の環境では検査を省いた通知が出て、その行が出ることを期待する（skip しない）。
#[cfg(target_os = "linux")]
#[test]
fn doctor_reports_unset_xdg_runtime_dir() {
    use std::os::unix::fs::MetadataExt;
    let out = run_env(
        &["doctor"],
        &[("XDG_RUNTIME_DIR", std::ffi::OsStr::new(""))],
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert!(out.stderr.is_empty(), "{:?}", out.stderr);
    let euid = std::fs::metadata("/proc/self").expect("meta").uid();
    if euid == 0 {
        let line = doctor_line_with_code(&stdout, "USER_SCOPE_CHECK_SKIPPED_AS_ROOT")
            .expect("root skip notice");
        assert!(line.contains("\"check\":\"privilege\",\"state\":\"rootful\""));
        assert!([0, 3, 4].contains(&out.status.code().expect("code")));
    } else {
        let line = doctor_line_with_code(&stdout, "XDG_RUNTIME_DIR_UNSET").expect("unset line");
        assert!(line.starts_with("{\"severity\":\"warning\","), "{line}");
        assert!(line.ends_with("\"check\":\"user_manager\",\"state\":\"runtime_dir_unset\"}"));
        assert_eq!(out.status.code(), Some(3));
    }
}

/// CORE-4（#2133）: 絶対パスでも `systemd/private` が無ければ到達不能の診断を出す。パスは出力に載せない。
#[cfg(target_os = "linux")]
#[test]
fn doctor_reports_unreachable_user_manager_without_leaking_the_path() {
    use std::os::unix::fs::MetadataExt;
    if std::fs::metadata("/proc/self").expect("meta").uid() == 0 {
        return; // root では検査を省く（上のテストが通知を照合する）。
    }
    let marker = "/nonexistent-doctor-marker-2133";
    let out = run_env(
        &["doctor"],
        &[("XDG_RUNTIME_DIR", std::ffi::OsStr::new(marker))],
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert!(out.stderr.is_empty());
    assert!(doctor_line_with_code(&stdout, "USER_MANAGER_UNREACHABLE").is_some());
    assert!(!stdout.contains("doctor-marker"), "{stdout}");
    assert_eq!(out.status.code(), Some(3));
}

/// 一時ディレクトリに `systemd/private` の UNIX ソケットを `listen` 状態で作り、`XDG_RUNTIME_DIR` にできる
/// ディレクトリ（`TmpDir` 直下の `xdg`）とリスナーを返す。ディレクトリは 0700 で所有者は自分。
#[cfg(target_os = "linux")]
fn user_manager_socket_dir(tmp: &TmpDir) -> (std::path::PathBuf, std::os::unix::net::UnixListener) {
    use std::os::unix::fs::DirBuilderExt;
    let xdg = tmp.0.join("xdg");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&xdg)
        .expect("mkdir xdg");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(xdg.join("systemd"))
        .expect("mkdir systemd");
    let l =
        std::os::unix::net::UnixListener::bind(xdg.join("systemd").join("private")).expect("bind");
    (xdg, l)
}

/// stdout の JSON Lines に重大度 `warning` の行があるか（あれば終了コードは 3）。
#[cfg(target_os = "linux")]
fn doctor_has_warning(stdout: &str) -> bool {
    stdout
        .lines()
        .any(|l| l.starts_with("{\"severity\":\"warning\","))
}

/// root では検査を省くため、結合試験は何もしない（`doctor_reports_unset_xdg_runtime_dir` が通知を照合する）。
#[cfg(target_os = "linux")]
fn is_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").expect("meta").uid() == 0
}

/// CORE-3・CORE-4・REPAIR-5（#2158）: 生きているソケットには実 connect が成功し、user マネージャ系の診断は出ない。
/// listener を落としてファイルだけ残すと `USER_MANAGER_SOCKET_REFUSED`（warning・`socket_refused`）で終了コード 3。
#[cfg(target_os = "linux")]
#[test]
fn core3_repair5_doctor_connects_live_and_dead_socket() {
    if is_root() {
        return;
    }
    let tmp = TmpDir::new("doctor-live-dead");
    let (xdg, listener) = user_manager_socket_dir(&tmp);

    // 生存ソケット。
    let out = run_env(&["doctor"], &[("XDG_RUNTIME_DIR", xdg.as_os_str())]);
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert!(out.stderr.is_empty(), "{:?}", out.stderr);
    assert!(!stdout.contains("\"check\":\"user_manager\""), "{stdout}");
    let code = out.status.code().expect("code");
    if doctor_has_warning(&stdout) {
        assert_eq!(code, 3, "{stdout}");
    } else {
        assert!([0, 4].contains(&code), "{stdout}");
    }

    // 死んだソケット（listener を落としてもファイルは残る）。
    drop(listener);
    let out = run_env(&["doctor"], &[("XDG_RUNTIME_DIR", xdg.as_os_str())]);
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert!(out.stderr.is_empty(), "{:?}", out.stderr);
    let line = doctor_line_with_code(&stdout, "USER_MANAGER_SOCKET_REFUSED").expect("refused line");
    assert!(line.starts_with("{\"severity\":\"warning\","), "{line}");
    assert!(line.ends_with("\"check\":\"user_manager\",\"state\":\"socket_refused\"}"));
    assert_eq!(out.status.code(), Some(3));
    assert!(!stdout.contains(&xdg.display().to_string()), "{stdout}");
}

/// REPAIR-5・CORE-3（#2158）: listen backlog が満杯で accept されないソケットでも、`doctor` は期限（1 秒）の後に
/// 終了し、`USER_MANAGER_CONNECT_TIMED_OUT`（notice・`connect_timed_out`）を出す。他に warning が無ければ
/// 終了コードは 4（判定不能）、あれば 3。ハングしないことを経過時間（10 秒未満）で照合する。
#[cfg(target_os = "linux")]
#[test]
fn repair5_core3_doctor_times_out_on_full_backlog() {
    use fandhe_container_supervisor::user_scope::{
        UserManagerConnectError, probe_user_manager_socket,
    };
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    if is_root() {
        return;
    }
    let tmp = TmpDir::new("doctor-backlog");
    let (xdg, listener) = user_manager_socket_dir(&tmp);
    let sock = xdg.join("systemd").join("private");

    // accept しないまま接続を積み、backlog が満杯になるまで続ける。満杯の判定は「接続スレッドの数」ではなく、
    // doctor と同じ非ブロッキング connect（`probe_user_manager_socket`）が期限内に `TimedOut`（= `EAGAIN` が続く）に
    // なったことで行う。スレッドの未スケジュール・connect の失敗に左右されず、観測した時点のカーネルの状態だけに依る。
    let (tx, rx) = mpsc::channel::<UnixStream>();
    let mut held = Vec::new();
    let mut spawned = 0usize;
    let mut full = false;
    while spawned < 20_000 && !full {
        for _ in 0..64 {
            let tx = tx.clone();
            let sock = sock.clone();
            std::thread::Builder::new()
                .stack_size(64 * 1024)
                .spawn(move || {
                    if let Ok(s) = UnixStream::connect(&sock) {
                        let _ = tx.send(s);
                    }
                })
                .expect("spawn");
            spawned += 1;
        }
        while let Ok(s) = rx.try_recv() {
            held.push(s);
        }
        full =
            probe_user_manager_socket(xdg.as_os_str(), Instant::now() + Duration::from_millis(100))
                == Err(UserManagerConnectError::TimedOut);
    }
    assert!(full, "backlog did not fill within the connection cap");

    let start = Instant::now();
    let out = run_env(&["doctor"], &[("XDG_RUNTIME_DIR", xdg.as_os_str())]);
    let elapsed = start.elapsed();
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    drop(listener);
    drop(held);

    assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
    assert!(out.stderr.is_empty(), "{:?}", out.stderr);
    let line =
        doctor_line_with_code(&stdout, "USER_MANAGER_CONNECT_TIMED_OUT").expect("timed out line");
    assert!(line.starts_with("{\"severity\":\"notice\","), "{line}");
    assert!(line.ends_with("\"check\":\"user_manager\",\"state\":\"connect_timed_out\"}"));
    let expected = if doctor_has_warning(&stdout) { 3 } else { 4 };
    assert_eq!(out.status.code(), Some(expected), "{stdout}");
}

/// CLI-1（#2133）: `doctor` に余計な引数を渡すと使い方エラー（2）。stdout は空。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(windows))]
#[test]
fn doctor_rejects_extra_arguments() {
    let out = run(&["doctor", "extra"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_eq!(String::from_utf8(out.stderr).expect("utf8"), USAGE_JSON);
}

/// `image` 系の stderr 1 行 JSON（op なし）を組み立てる。
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn image_err(code: &str, message: &str) -> String {
    format!(
        "{{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"{code}\",\"message\":\"{message}\"}}\n"
    )
}

/// CLI-1・OCI-7・SEC-1（#2547）: Linux の `image ls` は、`--image-root` が group / other に書き込めれば
/// PERMISSION_DENIED（終了コード 6・固定文言）、0700 と 0755 は受理する。判定はビットで行うため root で
/// 走らせても 0757 は拒否される。0755 の受理は祖先（一時ディレクトリ）が 0700 の `TmpDir` 配下であることに依る。
#[cfg(target_os = "linux")]
#[test]
fn cli1_oci7_image_ls_root_mode_on_linux() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TmpDir::new("ls-mode");
    let root = tmp.0.join("images");
    std::fs::create_dir_all(root.join("blobs").join("sha256")).expect("mkdir image root");
    let ls = |root: &std::path::Path| {
        run(&["image", "ls", "--image-root", root.to_str().expect("utf8")])
    };
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o757)).expect("chmod");
    let out = ls(&root);
    assert_eq!(out.status.code(), Some(6));
    assert!(out.stdout.is_empty(), "stdout must be empty");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        image_err("PERMISSION_DENIED", "permission denied")
    );
    for mode in [0o700, 0o755] {
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(mode)).expect("chmod");
        let out = ls(&root);
        assert_eq!(out.status.code(), Some(0), "mode {mode:o}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "REPOSITORY\tTAG\tDIGEST\tSIZE\tMISSING\n"
        );
        assert!(out.stderr.is_empty(), "stderr must be empty");
    }
}

/// CLI-1・OCI-7（#2316）: `image tag` の実入口で、引数不足は INVALID_ARGUMENT（終了コード 2）。
/// 引数の解析は OS 分岐より先なので 3 OS 共通。stdout は空。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(windows))]
#[test]
fn cli1_image_tag_too_few_args_is_invalid_argument() {
    let tmp = TmpDir::new("tag-args");
    let root = tmp.0.join("images");
    let out = run(&[
        "image",
        "tag",
        "--image-root",
        root.to_str().expect("utf8"),
        "busybox",
    ]);
    assert_failure(&out, 2, USAGE_JSON);
}

/// CLI-1・OCI-7（#2316）: Linux で空のストアに対する `image tag` は付け元が無く NOT_FOUND（終了コード 3）。
#[cfg(target_os = "linux")]
#[test]
fn cli1_image_tag_missing_source_is_not_found_on_linux() {
    let tmp = TmpDir::new("tag-nf");
    let root = tmp.0.join("images");
    std::fs::create_dir(&root).expect("mkdir image root");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    let out = run(&[
        "image",
        "tag",
        "--image-root",
        root.to_str().expect("utf8"),
        "busybox:latest",
        "busybox:v2",
    ]);
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty(), "stdout must be empty");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        image_err("NOT_FOUND", "image not found")
    );
}

/// CLI-1・OCI-7（#2316）: Linux で付け先が digest 指定なら INVALID_ARGUMENT（終了コード 2）。
#[cfg(target_os = "linux")]
#[test]
fn cli1_image_tag_digest_target_is_invalid_argument_on_linux() {
    let tmp = TmpDir::new("tag-digest");
    let root = tmp.0.join("images");
    std::fs::create_dir(&root).expect("mkdir image root");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    let target = format!("busybox@sha256:{}", "a".repeat(64));
    let out = run(&[
        "image",
        "tag",
        "--image-root",
        root.to_str().expect("utf8"),
        "busybox:latest",
        &target,
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty(), "stdout must be empty");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        image_err("INVALID_ARGUMENT", "target must be a tag reference")
    );
}

/// CLI-1・OCI-7（#2600）: Linux の `image rm` / `image tag` は、digest に見えて正しい digest でない入力
/// （大文字 hex の sha256・sha512）をタグと誤読せず 2 / INVALID_ARGUMENT（固定文言）で拒否する。
#[cfg(target_os = "linux")]
#[test]
fn cli1_oci7_image_rm_and_tag_reject_malformed_digest_on_linux() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TmpDir::new("malformed-digest");
    let root = tmp.0.join("images");
    std::fs::create_dir(&root).expect("mkdir image root");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let root = root.to_str().expect("utf8").to_string();
    let upper = format!("sha256:{}", "A".repeat(64));
    let sha512 = format!("sha512:{}", "a".repeat(128));
    let expected = image_err(
        "INVALID_ARGUMENT",
        "manifest digest must be sha256:<64 lowercase hex>",
    );
    let cases: [Vec<&str>; 4] = [
        vec!["image", "rm", "--image-root", &root, &upper],
        vec!["image", "rm", "--image-root", &root, &sha512],
        vec![
            "image",
            "tag",
            "--image-root",
            &root,
            "busybox:latest",
            &upper,
        ],
        vec!["image", "tag", "--image-root", &root, &sha512, "busybox:v2"],
    ];
    for args in &cases {
        let out = run(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert_eq!(String::from_utf8_lossy(&out.stderr), expected, "{args:?}");
    }
    let out = run(&["image", "rm", "--image-root", &root, "busybox:latest"]);
    assert_eq!(out.status.code(), Some(3));
}

/// CLI-1・OCI-7・SEC-1（#2316）: Linux 以外の `image tag` は plugin 候補なしの fail-closed で
/// FAILED_PRECONDITION（終了コード 5）。ストアのルートは作らない。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(any(target_os = "linux", windows)))]
#[test]
fn cli1_image_tag_fails_closed_off_linux() {
    let tmp = TmpDir::new("tag-offlinux");
    let root = tmp.0.join("images");
    let out = run(&[
        "image",
        "tag",
        "--image-root",
        root.to_str().expect("utf8"),
        "busybox:latest",
        "busybox:v2",
    ]);
    assert_eq!(out.status.code(), Some(5));
    assert!(out.stdout.is_empty(), "stdout must be empty");
    assert!(
        String::from_utf8_lossy(&out.stderr).starts_with(
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\""
        ),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!root.exists());
}
/// OCI-7・CLI-1・#2315: create / delete の `--image-root` / `--image` の使い方の誤りは、
/// 3 OS 同一に core 到達前の使用法エラー（終了コード 2）になる。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(windows))]
#[test]
fn oci7_image_option_usage_errors() {
    let tmp = TmpDir::new("oci7-usage");
    let root_s = tmp.0.to_str().expect("utf8").to_string();
    let digest = format!("sha256:{}", "a".repeat(64));
    for args in [
        // --image-root だけ・--image だけ。
        vec!["create", "--bundle", "/b", "--image-root", &root_s, "c1"],
        vec!["create", "--bundle", "/b", "--image", &digest, "c1"],
        // 相対パスの --image-root。
        vec![
            "create",
            "--bundle",
            "/b",
            "--image-root",
            "rel",
            "--image",
            &digest,
            "c1",
        ],
        // 重複指定。
        vec![
            "create",
            "--bundle",
            "/b",
            "--image-root",
            &root_s,
            "--image-root",
            &root_s,
            "--image",
            &digest,
            "c1",
        ],
        vec!["delete", "--image-root", "rel", "c1"],
        vec![
            "delete",
            "--image-root",
            &root_s,
            "--image-root",
            &root_s,
            "c1",
        ],
        vec!["delete", "--image-root"],
        // --unpack はイメージの指定が揃ったときだけ受ける・重複不可。
        vec!["create", "--bundle", "/b", "--unpack", "c1"],
        vec![
            "create",
            "--bundle",
            "/b",
            "--unpack",
            "--unpack",
            "--image-root",
            &root_s,
            "--image",
            &digest,
            "c1",
        ],
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert_eq!(String::from_utf8_lossy(&out.stderr), USAGE_JSON, "{args:?}");
    }
}

/// CORE-6・SEC-5・REPAIR-12（#2387）: 実バイナリの `doctor` が rootless ID 写像の前提の診断を本番入口から出し、
/// JSON Lines の形と終了コードの合成が具体値で一致する。入力元は固定位置のため、実行環境ごとに該当する枝を照合する
/// （root は通知 1 行、非 root は診断なし〔pass〕か Notice〔pass〕か Warning〔終了コード 3〕のいずれか）。
#[cfg(target_os = "linux")]
#[test]
fn doctor_reports_id_mapping_diagnostics_through_the_real_entry() {
    // 診断コードと severity・check・state の対応（`id_mapping_check::evaluate` の全件）。
    const KNOWN: &[(&str, &str, &str, &str)] = &[
        (
            "notice",
            "ID_MAPPING_CHECK_SKIPPED_AS_ROOT",
            "privilege",
            "rootful",
        ),
        (
            "notice",
            "ID_MAPPING_INCONCLUSIVE",
            "privilege",
            "unreadable",
        ),
        ("warning", "PASSWD_UNUSABLE", "passwd", "unusable"),
        (
            "warning",
            "SUBID_OWNER_NAME_INVALID",
            "passwd",
            "invalid_name",
        ),
        (
            "notice",
            "SUBID_OWNER_NAME_UNRESOLVED",
            "passwd",
            "unresolved",
        ),
        (
            "notice",
            "SUBID_OWNER_LOOKUP_UNAVAILABLE",
            "passwd",
            "lookup_unavailable",
        ),
        (
            "warning",
            "SUBID_OWNER_LOOKUP_FAILED",
            "passwd",
            "lookup_failed",
        ),
        ("warning", "SUBUID_UNUSABLE", "subuid", "unusable"),
        ("warning", "SUBGID_UNUSABLE", "subgid", "unusable"),
        (
            "warning",
            "SUBORDINATE_IDS_INCOMPLETE",
            "id_model",
            "subuid_only",
        ),
        (
            "warning",
            "SUBORDINATE_IDS_INCOMPLETE",
            "id_model",
            "subgid_only",
        ),
        (
            "warning",
            "SUBORDINATE_IDS_UID_MISMATCH",
            "id_model",
            "uid_mismatch",
        ),
        (
            "notice",
            "SUBORDINATE_IDS_NOT_CONFIGURED",
            "id_model",
            "single_id",
        ),
        (
            "warning",
            "SUBORDINATE_ID_RANGE_INVALID",
            "id_model",
            "range_invalid",
        ),
        (
            "warning",
            "SUBID_OWNER_UNDETERMINED",
            "passwd",
            "owner_undetermined",
        ),
        (
            "warning",
            "SUBID_NAME_SERVICE_UNSUPPORTED",
            "nsswitch",
            "subid_name_service",
        ),
        ("warning", "NSSWITCH_UNUSABLE", "nsswitch", "unusable"),
        (
            "warning",
            "ID_MAP_HELPER_NOT_FOUND",
            "id_map_helpers",
            "newuidmap_not_found",
        ),
        (
            "warning",
            "ID_MAP_HELPER_NOT_FOUND",
            "id_map_helpers",
            "newgidmap_not_found",
        ),
        (
            "warning",
            "ID_MAP_HELPER_UNTRUSTED",
            "id_map_helpers",
            "newuidmap_untrusted",
        ),
        (
            "warning",
            "ID_MAP_HELPER_UNTRUSTED",
            "id_map_helpers",
            "newgidmap_untrusted",
        ),
        (
            "warning",
            "ID_MAP_HELPER_KERNEL_UNSUPPORTED",
            "id_map_kernel",
            "kernel_below_6_9",
        ),
        (
            "warning",
            "ID_MAP_HELPER_KERNEL_UNSUPPORTED",
            "id_map_kernel",
            "group_signal_unavailable",
        ),
        (
            "warning",
            "ID_MAP_HELPER_PIDFD_UNAVAILABLE",
            "id_map_kernel",
            "pidfd_unavailable",
        ),
    ];
    let out = run(&["doctor"]);
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert!(out.stderr.is_empty(), "{:?}", out.stderr);
    let code = out.status.code().expect("exit code");
    assert!([0, 3, 4].contains(&code), "{code}");
    let is_idmap = |l: &str| {
        KNOWN
            .iter()
            .any(|(_, c, _, _)| l.contains(&format!("\"code\":\"{c}\"")))
    };
    let idmap_lines: Vec<&str> = stdout.lines().filter(|l| is_idmap(l)).collect();
    let mut idmap_warning = false;
    for l in &idmap_lines {
        let hit = KNOWN.iter().any(|(sev, c, chk, st)| {
            l.starts_with(&format!("{{\"severity\":\"{sev}\",\"code\":\"{c}\","))
                && l.ends_with(&format!("\"check\":\"{chk}\",\"state\":\"{st}\"}}"))
        });
        assert!(hit, "unexpected id mapping line: {l}");
        assert!(
            l.contains("\"message\":\"") && l.contains("\"remediation\":["),
            "{l}"
        );
        idmap_warning |= l.starts_with("{\"severity\":\"warning\",");
    }
    if is_root() {
        assert_eq!(idmap_lines.len(), 1, "{stdout}");
        assert!(idmap_lines[0].contains("\"code\":\"ID_MAPPING_CHECK_SKIPPED_AS_ROOT\""));
    }
    // 終了コードへの合成: ID 写像の Warning があれば全体は 3。
    if idmap_warning {
        assert_eq!(code, 3, "{stdout}");
    }
    // 全体に Warning が無ければ 3 にならない。
    if !doctor_has_warning(&stdout) {
        assert_ne!(code, 3, "{stdout}");
    }
    // 出力順は NET-10・CORE-3・ID 写像・ランチャー・Landlock（`doctor::run` の doc）。どの診断にも属さない行は落とす。
    let section = |l: &str| {
        let has = |key: &str, values: &[&str]| {
            values
                .iter()
                .any(|v| l.contains(&format!("\"{key}\":\"{v}\"")))
        };
        if has(
            "code",
            &["BRIDGE_FORWARD_DROP_RISK", "DIAGNOSIS_INCONCLUSIVE"],
        ) {
            0
        } else if has("check", &["systemd_run", "user_manager", "cgroup"])
            || has(
                "code",
                &[
                    "USER_SCOPE_CHECK_SKIPPED_AS_ROOT",
                    "USER_SCOPE_INCONCLUSIVE",
                ],
            )
        {
            1
        } else if is_idmap(l) {
            2
        } else if has("check", &["launcher"]) {
            3
        } else if has("check", &["landlock"]) {
            4
        } else {
            panic!("unknown doctor line: {l}")
        }
    };
    let sections: Vec<i32> = stdout.lines().map(section).collect();
    assert!(sections.is_sorted(), "{sections:?}\n{stdout}");
    // ランチャーと Landlock の行は必ず出るので、ID 写像の行との前後が実際に照合される。
    assert!(sections.ends_with(&[3, 4]), "{sections:?}\n{stdout}");
}

/// OCI-7・ERR-1・ERR-2・#2315: Linux で、不正な在庫・ストアルート・digest での create は core に入る前に
/// 構造化エラーと非ゼロ終了コードで終わり、状態ルートにコンテナを作らない。delete は失敗しても状態を保持する。
#[cfg(target_os = "linux")]
#[test]
fn oci7_image_failures_keep_state_on_linux() {
    let tmp = TmpDir::new("oci7-flow");
    let bundle = tmp.0.join("bundle");
    std::fs::create_dir(&bundle).expect("bundle");
    std::fs::create_dir(bundle.join("rootfs")).expect("rootfs");
    std::fs::write(
        bundle.join("config.json"),
        r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/echo","it"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#,
    )
    .expect("config");
    let root = tmp.0.join("state");
    let root_s = root.to_str().expect("utf8");
    let bundle_s = bundle.to_str().expect("utf8");
    let missing = tmp.0.join("no-such-image-root");
    let missing_s = missing.to_str().expect("utf8");
    let digest = format!("sha256:{}", "a".repeat(64));

    // 不正な digest: INVALID_ARGUMENT（2）。
    let out = run(&[
        "--root",
        root_s,
        "create",
        "--bundle",
        bundle_s,
        "--image-root",
        missing_s,
        "--image",
        "sha256:xyz",
        "c1",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        op_and_code(&out),
        ("create".into(), "INVALID_ARGUMENT".into())
    );
    assert!(out.stdout.is_empty());

    // 存在しないストアルート: NOT_FOUND（3）・固定文言でパスを含まない。
    let out = run(&[
        "--root",
        root_s,
        "create",
        "--bundle",
        bundle_s,
        "--image-root",
        missing_s,
        "--image",
        &digest,
        "c1",
    ]);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(op_and_code(&out), ("create".into(), "NOT_FOUND".into()));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(missing_s));
    assert!(
        !root.join("c1").exists(),
        "no container state must be created"
    );

    // 在庫に無い digest（空のストア）: 構造化エラーで失敗し、状態は作られない。
    let store = tmp.0.join("images");
    std::fs::create_dir(&store).expect("images");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    let store_s = store.to_str().expect("utf8");
    let out = run(&[
        "--root",
        root_s,
        "create",
        "--bundle",
        bundle_s,
        "--image-root",
        store_s,
        "--image",
        &digest,
        "c1",
    ]);
    assert_ne!(out.status.code(), Some(0));
    let (op, code) = op_and_code(&out);
    assert_eq!(op, "create");
    assert_eq!(code, "NOT_FOUND");
    assert!(!root.join("c1").join("state.json").exists());

    // delete: 存在しないストアルートでは状態を消さずに NOT_FOUND（3）。
    assert_failure_free(&run(&[
        "--root", root_s, "create", "--bundle", bundle_s, "c1",
    ]));
    let out = run(&["--root", root_s, "delete", "--image-root", missing_s, "c1"]);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(op_and_code(&out), ("delete".into(), "NOT_FOUND".into()));
    assert!(root.join("c1").join("state.json").exists());

    // --force との組み合わせでも、開けないストアでは状態を保持する。
    let out = run(&[
        "--root",
        root_s,
        "delete",
        "--force",
        "--image-root",
        missing_s,
        "c1",
    ]);
    assert_eq!(out.status.code(), Some(3));
    assert!(root.join("c1").join("state.json").exists());

    // 開ける（空の）ストアでの delete は成功し、状態が消える（登録の無い参照の解除は成功扱い）。
    assert_failure_free(&run(&[
        "--root",
        root_s,
        "delete",
        "--image-root",
        store_s,
        "c1",
    ]));
    assert!(!root.join("c1").join("state.json").exists());
}

/// OCI-7・CLI-1・#2496: Linux で、永続化済みの在庫のタグ参照（name:tag）を CLI バイナリへ渡した create は、
/// タグの指す digest で参照を登録して成功する。存在しないタグは NOT_FOUND（3）で、状態を作らない。
/// REPAIR-4・#5776: どちらの op ログにも、タグ解決の分を含む `oci.store.lock` が載る。
#[cfg(target_os = "linux")]
#[test]
fn oci7_create_with_tag_ref_resolves_persisted_tag_on_linux() {
    use fandhe_container_oci::image_management::{ImageStore, ImageTagSource, TagKey};
    use fandhe_container_oci::reference::{Digest, ImageReference, Reference};

    let tmp = TmpDir::new("oci7-tag-ref");
    let bundle = tmp.0.join("bundle");
    std::fs::create_dir(&bundle).expect("bundle");
    std::fs::create_dir(bundle.join("rootfs")).expect("rootfs");
    std::fs::write(
        bundle.join("config.json"),
        r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/echo","it"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#,
    )
    .expect("config");
    let root = tmp.0.join("state");
    let root_s = root.to_str().expect("utf8");
    let bundle_s = bundle.to_str().expect("utf8");

    // 在庫: manifest 1 件とタグ 1 件を永続化する。
    let store_dir = tmp.0.join("images");
    std::fs::create_dir(&store_dir).expect("images");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod");
    }
    let store_s = store_dir.to_str().expect("utf8");
    let tag = "registry.example/lib/app:v1";
    let manifest = {
        let store = ImageStore::open(&store_dir).expect("store");
        let manifest = image_fixture::seed_image(&store, "tag-create", &[], None, true).manifest;
        let r = ImageReference::parse(tag).expect("ref");
        let Reference::Tag(t) = r.reference() else {
            panic!("tag expected")
        };
        store
            .tag_image(
                &ImageTagSource::Manifest(manifest.clone()),
                TagKey::new(r.registry().clone(), r.repository().clone(), t.clone()),
            )
            .expect("tag");
        manifest.as_str().to_owned()
    };

    // 存在しないタグ: NOT_FOUND（3）・状態は作られない。
    let log = tmp.0.join("missing-tag.jsonl");
    let out = run_env(
        &[
            "--root",
            root_s,
            "create",
            "--bundle",
            bundle_s,
            "--image-root",
            store_s,
            "--image",
            "registry.example/lib/app:v2",
            "c1",
        ],
        &[("FANDHE_CONTAINER_OP_LOG", log.as_os_str())],
    );
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(op_and_code(&out), ("create".into(), "NOT_FOUND".into()));
    // ロックは取れて、タグが無い。
    assert_op_log_groups(&log, &[&[("create", 0, 1), ("oci.store.lock", 1, 0)]]);
    assert!(!root.join("c1").join("state.json").exists());

    // 永続化済みのタグ: 成功し、参照先 manifest にコンテナの参照が 1 件登録される。
    let log = tmp.0.join("tag.jsonl");
    assert_failure_free(&run_env(
        &[
            "--root",
            root_s,
            "create",
            "--bundle",
            bundle_s,
            "--image-root",
            store_s,
            "--image",
            tag,
            "c1",
        ],
        &[("FANDHE_CONTAINER_OP_LOG", log.as_os_str())],
    ));
    // lock の 6 回は、タグの解決 1 回と、digest 指定と同じ 5 回（config の参照・残骸の回収 2 回・参照の登録と確定）。
    assert_op_log_groups(
        &log,
        &[&[
            ("create", 1, 0),
            ("image_ref_bind", 1, 0),
            ("image_ref_reclaim", 1, 0),
            ("image_ref_register", 1, 0),
            ("oci.store.lock", 6, 0),
        ]],
    );
    assert!(root.join("c1").join("state.json").exists());
    let store = ImageStore::open(&store_dir).expect("reopen");
    let refs = store
        .lock()
        .expect("lock")
        .manifest_references(&Digest::parse(&manifest).expect("d"));
    assert_eq!(refs.containers.len(), 1);
    assert!(refs.containers[0].as_str().ends_with(".c1"));
}
/// 隣に置いた偽ランチャーで `doctor` を実行し、`check":"launcher"` の行・終了コード・配置先ディレクトリ
/// （正規化済み。マウント属性から期待値を選ぶ試験が使う）を返す。
/// 一意のディレクトリ名（タグ）が出力に載らないことも照合する（REPAIR-4）。root では検査を省くため `None`。
#[cfg(target_os = "linux")]
fn doctor_launcher_line(
    tag: &str,
    launcher_mode: Option<&str>,
) -> Option<(Option<String>, i32, std::path::PathBuf)> {
    use std::os::unix::fs::PermissionsExt;
    if is_root() {
        return None;
    }
    let dir = isolated_cli_dir(tag);
    if let Some(mode) = launcher_mode {
        install_fake_exe(&dir, "fandhe-container-launcher", "exit 0");
        let mode = u32::from_str_radix(mode, 8).expect("octal");
        std::fs::set_permissions(
            dir.join("fandhe-container-launcher"),
            std::fs::Permissions::from_mode(mode),
        )
        .expect("chmod");
    }
    let out = run_isolated(&dir.join("fandhe-container"), &["doctor"]);
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert!(out.stderr.is_empty(), "{:?}", out.stderr);
    let unique = dir.file_name().and_then(|n| n.to_str()).expect("name");
    assert!(!stdout.contains(unique), "{stdout}");
    let line = stdout
        .lines()
        .find(|l| l.contains("\"check\":\"launcher\""))
        .map(str::to_owned);
    let real = dir.canonicalize().expect("canonicalize");
    Some((line, out.status.code().expect("code"), real))
}

/// SUP-14・CORE-6・CLI-1（#2599）: 隣にランチャーが無い rootless のインストールは通知の 1 行。
#[cfg(target_os = "linux")]
#[test]
fn sup14_doctor_reports_absent_launcher() {
    let Some((line, _, _)) = doctor_launcher_line("doctor-launcher-absent", None) else {
        return;
    };
    assert_eq!(
        line.expect("launcher line"),
        "{\"severity\":\"notice\",\"code\":\"PRIVILEGED_LAUNCHER_ABSENT\",\"message\":\"no privileged launcher is installed beside the cli executable; start uses the rootless direct path\",\"remediation\":[\"For a rootful install, run scripts/install-privileged-launcher.sh as root so fandhe-container-launcher is placed beside the cli\"],\"check\":\"launcher\",\"state\":\"absent\"}"
    );
}

/// SUP-14・CORE-6・CLI-1（#2599）: group 書き込み可のランチャーは信頼せず warning・終了コード 3。
#[cfg(target_os = "linux")]
#[test]
fn sup14_doctor_reports_untrusted_launcher() {
    let Some((line, code, _)) = doctor_launcher_line("doctor-launcher-untrusted", Some("775"))
    else {
        return;
    };
    let line = line.expect("launcher line");
    assert!(
        line.starts_with(
            "{\"severity\":\"warning\",\"code\":\"PRIVILEGED_LAUNCHER_UNTRUSTED\",\"message\":\"the privileged launcher beside the cli executable is not trusted;"
        ),
        "{line}"
    );
    assert!(
        line.ends_with("\"check\":\"launcher\",\"state\":\"file_mode\"}"),
        "{line}"
    );
    assert_eq!(code, 3);
}

/// SUP-14・CORE-6・CLI-1（#2599・#2661）: 信頼できるが file capability も setuid root も無いランチャーは warning・終了コード 3
/// （非 root では file capability を付けられないため、昇格手段なしの経路を実ファイルで照合する）。
/// 配置先が `nosuid` のマウント上なら、昇格手段の判定より先に効かない理由として `nosuid_mount` になる（#2661）。
/// 期待する message と state は、配置先のマウント属性を試験側で独立に求めて選ぶ（`test_side_is_nosuid`）。
#[cfg(target_os = "linux")]
#[test]
fn sup14_doctor_reports_launcher_without_elevation() {
    let Some((line, code, real)) = doctor_launcher_line("doctor-launcher-noelev", Some("755"))
    else {
        return;
    };
    let line = line.expect("launcher line");
    let (message, state) = if test_side_is_nosuid(&real) {
        (
            "the privileged launcher is on a filesystem mounted nosuid; setuid and file capabilities have no effect there and start cannot elevate",
            "nosuid_mount",
        )
    } else {
        (
            "the privileged launcher has neither file capabilities nor the setuid root bit; start cannot elevate",
            "no_file_capabilities",
        )
    };
    assert!(
        line.starts_with(&format!(
            "{{\"severity\":\"warning\",\"code\":\"LAUNCHER_ELEVATION_UNAVAILABLE\",\"message\":\"{message}\","
        )),
        "expected {state}: {line}"
    );
    assert!(
        line.ends_with(&format!("\"check\":\"launcher\",\"state\":\"{state}\"}}")),
        "expected {state}: {line}"
    );
    assert_eq!(code, 3);
}

/// `/proc/self/mountinfo` を試験側で独立に解析し、`path` を含む最長一致のマウント（同長は後の行）が
/// `nosuid` かを返す。製品側（実体の fd の mount ID で mountinfo の行を引く `mount_option_by_id`）と別の方法で
/// 期待値を決める。ここはパスの最長一致で選ぶため、試験の一時ディレクトリの祖先に後から重ねたマウント
/// （古い子マウントを隠すもの）が無い前提で両者は一致する（ID で引くこと自体は net の単体試験
/// `sup14_mount_option_by_id` が照合する）。
#[cfg(target_os = "linux")]
fn test_side_is_nosuid(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let info = std::fs::read("/proc/self/mountinfo").expect("mountinfo");
    let target = path.as_os_str().as_bytes();
    let mut best: Option<(usize, bool)> = None;
    for line in info.split(|b| *b == b'\n') {
        let f: Vec<&[u8]> = line
            .split(|b| *b == b' ')
            .filter(|x| !x.is_empty())
            .collect();
        let (Some(mp), Some(opts)) = (f.get(4), f.get(5)) else {
            continue;
        };
        // 8 進エスケープは空白（\040）だけ戻せば試験の一時パスには足りる。
        let mp: Vec<u8> = String::from_utf8_lossy(mp)
            .replace("\\040", " ")
            .into_bytes();
        let covers = target == mp.as_slice()
            || mp == b"/"
            || (target.starts_with(&mp) && target.get(mp.len()) == Some(&b'/'));
        if covers && best.is_none_or(|(l, _)| mp.len() >= l) {
            best = Some((mp.len(), opts.split(|b| *b == b',').any(|t| t == b"nosuid")));
        }
    }
    best.expect("covering mount").1
}

/// SUP-14・CORE-6（#2661）: 実バイナリの `doctor` が、兄弟のランチャー（file capability も setuid も持たない
/// 信頼できる実行ファイル）の載るマウントの `nosuid` 属性を診断に反映する。`collect` の実体パス解決・実体の fd の
/// mount ID の取得・mountinfo 読み取り・評価・JSON 出力・終了コードをつなぐ経路を観測する。期待値は試験側で独立に求める。nosuid ならば `nosuid_mount`、
/// そうでなければ `no_file_capabilities`（どちらも warning・終了コード 3）。mountinfo を読めない場合の
/// `mount_unreadable` は、実バイナリから /proc を差し替えられないため `launcher_check` の単体試験で照合する。
/// nosuid マウントの人工的な構築（root・mount 権限が要る）はこの試験では行わない。
#[cfg(target_os = "linux")]
#[test]
fn sup14_doctor_reports_launcher_mount_state() {
    if is_root() {
        return; // root では検査を省く（`doctor_reports_unset_xdg_runtime_dir` が通知を照合する）。
    }
    let dir = isolated_cli_dir("doctor-mount");
    install_fake_exe(&dir, "fandhe-container-launcher", "#!/bin/sh\nexit 0\n");
    let real = dir.canonicalize().expect("canonicalize");
    let expect_nosuid = test_side_is_nosuid(&real);
    let out = run_isolated(&dir.join("fandhe-container"), &["doctor"]);
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert!(out.stderr.is_empty(), "{:?}", out.stderr);
    let line = stdout
        .lines()
        .find(|l| l.contains("\"check\":\"launcher\""))
        .unwrap_or_else(|| panic!("no launcher line: {stdout}"));
    assert!(
        line.starts_with("{\"severity\":\"warning\",\"code\":\"LAUNCHER_ELEVATION_UNAVAILABLE\""),
        "{line}"
    );
    let state = if expect_nosuid {
        "nosuid_mount"
    } else {
        "no_file_capabilities"
    };
    assert!(
        line.ends_with(&format!("\"check\":\"launcher\",\"state\":\"{state}\"}}")),
        "expected {state}: {line}"
    );
    assert_eq!(out.status.code(), Some(3), "{stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `c1` の状態記録へ、create が残すイメージストア root の記録（予約 annotations）を足す。
/// イメージつきの create は取得済みイメージを要するため、記録だけを状態に直接書いて delete 側を実バイナリで確かめる。
#[cfg(target_os = "linux")]
fn record_image_root(state_root: &std::path::Path, image_root: &std::path::Path) {
    let path = state_root.join("c1").join("state.json");
    let text = std::fs::read_to_string(&path).expect("read state");
    let entry = format!(
        "\"io.fandhe.container.image-root\":\"{}\"",
        image_root.to_str().expect("utf8")
    );
    // Linux の create は既定の `network none` の文書に伴う作成世代の注釈を残す(#1873)ため、
    // `annotations` が既にあれば先頭へ足し、無ければ新設する(キーの重複は状態ファイルの破損になる)。
    let patched = if let Some(at) = text.find("\"annotations\":{") {
        let open = at + "\"annotations\":{".len();
        let sep = if text[open..].starts_with('}') {
            ""
        } else {
            ","
        };
        format!("{}{entry}{sep}{}", &text[..open], &text[open..])
    } else {
        let body = text.strip_prefix('{').expect("json object");
        format!("{{\"annotations\":{{{entry}}},{body}")
    };
    std::fs::write(&path, patched).expect("write state");
}

/// 0700 の空のイメージストア root を作り、正規パスを返す。
#[cfg(target_os = "linux")]
fn empty_image_root(tmp: &TmpDir, name: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let root = tmp.0.join(name);
    std::fs::create_dir(&root).expect("mkdir image root");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    std::fs::canonicalize(&root).expect("canonical")
}

/// OCI-7・OCI-5・CLI-1（#2499）: 状態記録のストア root が開ければ、`--image-root` を省いた delete は成功して状態を消す。
#[cfg(target_os = "linux")]
#[test]
fn oci7_2499_delete_uses_recorded_image_root_on_linux() {
    let tmp = TmpDir::new("del-rec");
    let dir = isolated_cli_dir("del-rec");
    let cli = dir.join("fandhe-container");
    let (root, root_s) = prepare_c1(&tmp, &cli);
    let images = empty_image_root(&tmp, "images");
    record_image_root(&root, &images);

    let out = run_isolated(&cli, &["--root", &root_s, "delete", "c1"]);
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
    assert!(out.stderr.is_empty(), "stderr must be empty");
    assert!(!root.join("c1").join("state.json").exists());
    let _ = std::fs::remove_dir_all(dir);
}

/// OCI-7・CLI-1（#2499）: 記録の root と同じ `--image-root` を渡した delete も成功する。
#[cfg(target_os = "linux")]
#[test]
fn oci7_2499_delete_with_matching_image_root_succeeds_on_linux() {
    let tmp = TmpDir::new("del-same");
    let dir = isolated_cli_dir("del-same");
    let cli = dir.join("fandhe-container");
    let (root, root_s) = prepare_c1(&tmp, &cli);
    let images = empty_image_root(&tmp, "images");
    record_image_root(&root, &images);

    let out = run_isolated(
        &cli,
        &[
            "--root",
            &root_s,
            "delete",
            "--image-root",
            images.to_str().expect("utf8"),
            "c1",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
    assert!(!root.join("c1").join("state.json").exists());
    let _ = std::fs::remove_dir_all(dir);
}

/// OCI-7・CLI-1（#2499）: 記録と異なる `--image-root` は FAILED_PRECONDITION（5）で拒否し、状態を消さない。
/// 記録の root を開けない delete も状態を消さずに失敗する。
#[cfg(target_os = "linux")]
#[test]
fn oci7_2499_delete_rejects_mismatched_or_unopenable_image_root_on_linux() {
    let tmp = TmpDir::new("del-mis");
    let dir = isolated_cli_dir("del-mis");
    let cli = dir.join("fandhe-container");
    let (root, root_s) = prepare_c1(&tmp, &cli);
    let images = empty_image_root(&tmp, "images");
    let other = empty_image_root(&tmp, "other");
    record_image_root(&root, &images);

    let out = run_isolated(
        &cli,
        &[
            "--root",
            &root_s,
            "delete",
            "--image-root",
            other.to_str().expect("utf8"),
            "c1",
        ],
    );
    assert_eq!(out.status.code(), Some(5), "{:?}", out.stderr);
    assert_eq!(
        op_and_code(&out),
        ("delete".into(), "FAILED_PRECONDITION".into())
    );
    assert!(out.stdout.is_empty());
    assert!(root.join("c1").join("state.json").exists());

    // 記録の root が消えている場合も、状態を残して失敗する。
    std::fs::remove_dir(&images).expect("rm image root");
    let out = run_isolated(&cli, &["--root", &root_s, "delete", "c1"]);
    assert_ne!(out.status.code(), Some(0), "{:?}", out.stderr);
    assert!(out.stdout.is_empty());
    assert!(root.join("c1").join("state.json").exists());
    let _ = std::fs::remove_dir_all(dir);
}
/// SEC-4・CLI-1・ERR-1（#2761）: `start --audit-policy` の不正な値は INVALID_ARGUMENT（2）で拒否され、入力値は文言に入らず、
/// 状態ルートは作られない。値の欠落は使い方エラー。正しい値で存在しない ID を渡せば従来どおり NOT_FOUND（3）。
#[cfg(target_os = "linux")]
#[test]
fn sec4_cli1_start_rejects_invalid_audit_policy() {
    let tmp = TmpDir::new("auditpol");
    let dir = isolated_cli_dir("auditpol");
    let cli = dir.join("fandhe-container");
    let root = tmp.0.join("state");
    let root_s = root.to_str().expect("utf8");

    let out = run_isolated(
        &cli,
        &["--root", root_s, "start", "--audit-policy", "Strict", "c1"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        code_json(
            "start",
            "INVALID_ARGUMENT",
            "the audit policy must be best-effort or strict"
        )
    );
    assert!(!root.exists(), "state root must not be created");

    assert_failure(
        &run_isolated(&cli, &["--root", root_s, "start", "--audit-policy"]),
        2,
        USAGE_JSON,
    );

    let (_root, root_s) = prepare_c1(&tmp, &cli);
    let out = run_isolated(
        &cli,
        &[
            "--root",
            &root_s,
            "start",
            "--audit-policy",
            "best-effort",
            "nope",
        ],
    );
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(op_and_code(&out), ("start".into(), "NOT_FOUND".into()));
    let _ = std::fs::remove_dir_all(dir);
}

/// SEC-4・SUP-1・CLI-1（#2761）: `start --audit-policy strict` は supervisor の argv に `--root <root>` の直後、ID の前として
/// 渡る。未指定のときは載らない（supervisor の既定が効く）。
#[cfg(target_os = "linux")]
#[test]
fn sec4_start_passes_audit_policy_to_supervisor_argv() {
    let tmp = TmpDir::new("auditargv");
    let dir = isolated_cli_dir("auditargv");
    let cli = dir.join("fandhe-container");
    let (_root, root_s) = prepare_c1(&tmp, &cli);
    install_fake_supervisor(&dir, &observing_body("supervisor"));
    let scope = FakeScope::new(&dir, &tmp);
    let sup = dir.join("fandhe-container-supervisor");
    let sup = sup.to_str().expect("utf8");

    let out = scope.run(
        &cli,
        &["--root", &root_s, "start", "--audit-policy", "strict", "c1"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
    let argv = std::fs::read_to_string(dir.join("wrapper.argv")).expect("wrapper.argv");
    let lines: Vec<&str> = argv.lines().collect();
    assert_eq!(
        lines[6..],
        [
            sup,
            "start",
            "--root",
            &root_s,
            "--audit-policy",
            "strict",
            "c1"
        ],
        "{argv}"
    );

    let out = scope.run(&cli, &["--root", &root_s, "start", "c1"], &[]);
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
    let argv = std::fs::read_to_string(dir.join("wrapper.argv")).expect("wrapper.argv");
    let lines: Vec<&str> = argv.lines().collect();
    assert_eq!(
        lines[6..],
        [sup, "start", "--root", &root_s, "c1"],
        "{argv}"
    );
    let _ = std::fs::remove_dir_all(dir);
}
/// CORE-5・SEC-4・CLI-1（#2761）: 実バイナリの `doctor` は Landlock ABI の行をちょうど 1 行出し、`start` に要る下限（6）と
/// 監査の下限（7）を数値で示す。`state` は固定語彙のどれか（実カーネルの結果は環境で変わるため語彙で照合する）。
#[cfg(target_os = "linux")]
#[test]
fn core5_doctor_reports_landlock_line() {
    let out = run_env(&["doctor"], &[]);
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert!(out.stderr.is_empty(), "{:?}", out.stderr);
    let lines: Vec<&str> = stdout
        .lines()
        .filter(|l| l.contains("\"check\":\"landlock\""))
        .collect();
    assert_eq!(lines.len(), 1, "{stdout}");
    let line = lines[0];
    assert!(
        line.ends_with(",\"required\":6,\"audit_required\":7}"),
        "{line}"
    );
    let states = [
        "supported",
        "audit_abi_too_old",
        "abi_too_old",
        "kernel_lacks_landlock",
        "disabled_at_boot",
        "unsupported_architecture",
        "invalid_kernel_response",
        "probe_failed",
    ];
    assert!(
        states
            .iter()
            .any(|s| line.contains(&format!("\"state\":\"{s}\",\"abi\":"))),
        "{line}"
    );
}
/// `--pasta-path` / `--pasta-path-search` の拒否の分類を実バイナリで照合する（NET-9・CLI-1・PLUG-11・#3199）。
///
/// 結果の stderr の 1 行 JSON から `code` と `message` を取り出し、状態ルートが作られていないことも確かめる。
mod pasta_flags {
    use super::*;

    const NOT_CREATE: &str =
        "--pasta-path and --pasta-path-search apply only to the create command";
    // 使う試験が Windows では中継に変わり対象外のため（#4675）。
    #[cfg(not(windows))]
    const NOT_APPLICABLE: &str = "--pasta-path and --pasta-path-search apply only to a user-defined network on a rootless install";

    fn assert_rejected(out: &Output, code: &str, message: &str) {
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(
            err.contains(&format!("\"code\":\"{code}\"")),
            "unexpected stderr: {err}"
        );
        assert!(
            err.contains(&format!("\"message\":\"{message}\"")),
            "unexpected stderr: {err}"
        );
        assert!(out.stdout.is_empty(), "stdout must be empty");
    }

    /// create 以外のサブコマンドに pasta のフラグがあれば、専用の文言で `INVALID_ARGUMENT`（終了コード 2）。
    // Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
    #[cfg(not(windows))]
    #[test]
    fn net9_cli1_pasta_flags_rejected_outside_create() {
        for args in [
            &["--pasta-path", "/usr/bin/pasta", "list"][..],
            &["--pasta-path-search", "doctor"],
            &[
                "--root",
                "/x",
                "--pasta-path",
                "/usr/bin/pasta",
                "start",
                "c1",
            ],
        ] {
            let out = run(args);
            assert_eq!(out.status.code(), Some(2), "{args:?}");
            assert_rejected(&out, "INVALID_ARGUMENT", NOT_CREATE);
        }
    }

    /// setup はどの OS でもホストで処理するため、pasta のフラグの拒否も同じ文言になる。
    #[test]
    fn net9_cli1_pasta_flags_rejected_on_setup() {
        let out = run(&["--pasta-path-search", "setup"]);
        assert_eq!(out.status.code(), Some(2));
        assert_rejected(&out, "INVALID_ARGUMENT", NOT_CREATE);
    }

    /// 重複・併用・値の欠落は使い方エラー。
    #[test]
    fn net9_cli1_pasta_flags_usage_errors() {
        for args in [
            &["--pasta-path", "/a", "--pasta-path-search", "list"][..],
            &["--pasta-path-search", "--pasta-path-search", "list"],
            &["--pasta-path", "/a", "--pasta-path", "/b", "list"],
            &["--pasta-path"],
        ] {
            let out = run(args);
            assert_failure(&out, 2, USAGE_JSON);
        }
    }

    /// ユーザー定義名でない create に pasta のフラグがあれば `INVALID_ARGUMENT`。状態ルートは作らない。
    // Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
    #[cfg(not(windows))]
    #[test]
    fn net9_cli1_pasta_flag_with_non_user_defined_network_is_rejected() {
        let tmp = TmpDir::new("pasta-none");
        let root = tmp.0.join("never-created");
        let root_s = root.to_str().expect("utf8");
        for network in [&["--network", "none"][..], &["--network", "host"], &[]] {
            let mut args = vec![
                "--root",
                root_s,
                "--pasta-path",
                "/usr/bin/pasta",
                "create",
                "--bundle",
                "/nonexistent-bundle",
            ];
            args.extend_from_slice(network);
            args.push("c1");
            let out = run(&args);
            assert_eq!(out.status.code(), Some(2), "{network:?}");
            assert_rejected(&out, "INVALID_ARGUMENT", NOT_APPLICABLE);
            assert!(!root.exists(), "state root must not be created");
        }
    }

    /// rootless（隣にランチャーが無い）のユーザー定義名で定義が無い場合: フラグなしは `FAILED_PRECONDITION`
    /// （判定が先）、フラグがあれば pasta の解決より前に `NOT_FOUND`（存在しないネットワークのために子を起動しない）。
    /// いずれも状態ルートを作らない（D2・#3329）。
    #[cfg(target_os = "linux")]
    #[test]
    fn net9_cli1_pasta_rootless_named_network_without_definition() {
        let tmp = TmpDir::new("pasta-named");
        let cli = isolated_cli_dir("pasta-named").join("fandhe-container");
        let root = tmp.0.join("never-created");
        let root_s = root.to_str().expect("utf8");
        let create = |extra: &[&str]| {
            let mut args = vec!["--root", root_s];
            args.extend_from_slice(extra);
            args.extend_from_slice(&[
                "create",
                "--bundle",
                "/nonexistent-bundle",
                "--network",
                "web",
                "c1",
            ]);
            run_isolated(&cli, &args)
        };
        let out = create(&[]);
        assert_rejected(&out, "FAILED_PRECONDITION", "pasta path is not configured");
        for path in ["relative/pasta", "/nonexistent-dir/pasta"] {
            let out = create(&["--pasta-path", path]);
            assert_rejected(&out, "NOT_FOUND", "network not found");
            assert!(!root.exists(), "state root must not be created");
        }
        assert!(!root.exists(), "state root must not be created");
    }

    /// 定義がある場合: 不正・不在のパスは net の分類のまま。いずれも `@container-options` と状態記録を作らない（#3329）。
    #[cfg(target_os = "linux")]
    #[test]
    fn net9_cli1_pasta_rootless_named_network_with_definition() {
        let tmp = TmpDir::new("pasta-defined");
        let cli = isolated_cli_dir("pasta-defined").join("fandhe-container");
        let root = tmp.0.join("state");
        let root_s = root.to_str().expect("utf8");
        let out = run_isolated(&cli, &["--root", root_s, "network", "create", "web"]);
        assert_eq!(out.status.code(), Some(0), "{:?}", out);
        let create = |extra: &[&str]| {
            let mut args = vec!["--root", root_s];
            args.extend_from_slice(extra);
            args.extend_from_slice(&[
                "create",
                "--bundle",
                "/nonexistent-bundle",
                "--network",
                "web",
                "c1",
            ]);
            run_isolated(&cli, &args)
        };
        let out = create(&["--pasta-path", "relative/pasta"]);
        assert_rejected(
            &out,
            "INVALID_ARGUMENT",
            "pasta path must be an absolute UTF-8 path without control characters or dot components",
        );
        let out = create(&["--pasta-path", "/nonexistent-dir/pasta"]);
        assert_rejected(&out, "NOT_FOUND", "pasta binary was not found");
        // 別名のネットワーク（定義が無い）は pasta の解決より前に NOT_FOUND。
        let out = run_isolated(
            &cli,
            &[
                "--root",
                root_s,
                "--pasta-path",
                "/nonexistent-dir/pasta",
                "create",
                "--bundle",
                "/nonexistent-bundle",
                "--network",
                "other",
                "c1",
            ],
        );
        assert_rejected(&out, "NOT_FOUND", "network not found");
        assert!(
            !root.join("@container-options").exists(),
            "options dir must not be created"
        );
    }

    /// 隣に信頼できないランチャーがあれば、直接経路へ落とさず `FAILED_PRECONDITION`。
    #[cfg(target_os = "linux")]
    #[test]
    fn net9_sup14_pasta_untrusted_launcher_fails_closed() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TmpDir::new("pasta-untrusted");
        let dir = isolated_cli_dir("pasta-untrusted");
        let launcher = dir.join("fandhe-container-launcher");
        std::fs::write(&launcher, b"#!/bin/sh\nexit 0\n").expect("launcher");
        std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o775)).expect("chmod");
        let root = tmp.0.join("never-created");
        let root_s = root.to_str().expect("utf8");
        let out = run_isolated(
            &dir.join("fandhe-container"),
            &[
                "--root",
                root_s,
                "--pasta-path",
                "/usr/bin/pasta",
                "create",
                "--bundle",
                "/nonexistent-bundle",
                "--network",
                "web",
                "c1",
            ],
        );
        assert_rejected(
            &out,
            "FAILED_PRECONDITION",
            "privileged launcher is not a trusted executable (must be a regular file owned by root or the current user, not writable by group or others)",
        );
        assert!(!root.exists(), "state root must not be created");
    }

    /// Linux 以外ではユーザー定義名 + フラグは net の固定文言で `UNIMPLEMENTED`。
    // Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
    #[cfg(not(any(target_os = "linux", windows)))]
    #[test]
    fn net9_cli1_pasta_flag_is_unimplemented_off_linux() {
        let out = run(&[
            "--pasta-path",
            "/usr/bin/pasta",
            "create",
            "--bundle",
            "/nonexistent-bundle",
            "--network",
            "web",
            "c1",
        ]);
        assert_rejected(&out, "UNIMPLEMENTED", "pasta is only supported on Linux");
    }
}

/// NET-6・CLI-1・ERR-1（#3066）: 実バイナリで network create → ls → 重複 create → rm → ls を通す。
/// 権限モデルは CLI の隣に特権ランチャーが無い rootless で、定義は pasta（uid 0 の実行は rootful 扱いで bridge）。
#[cfg(target_os = "linux")]
#[test]
fn net6_network_create_ls_rm_flow_on_linux() {
    let tmp = TmpDir::new("net6");
    let dir = isolated_cli_dir("net6");
    let cli = dir.join("fandhe-container");
    let root = tmp.0.join("state");
    let root_s = root.to_str().expect("utf8");

    let out = run_isolated(&cli, &["--root", root_s, "network", "ls"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "NAME\tMODE\tSUBNET\n");

    let (n1, n2) = if is_root() {
        ("bridge\t10.89.1.0/24", "bridge\t10.89.0.0/24")
    } else {
        ("pasta\t-", "pasta\t-")
    };
    for n in ["n2", "n1"] {
        let out = run_isolated(&cli, &["--root", root_s, "network", "create", n]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
    }
    let out = run_isolated(&cli, &["--root", root_s, "network", "create", "n1"]);
    assert_failure(
        &out,
        4,
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"ALREADY_EXISTS\",\"message\":\"network already exists\"}\n",
    );
    let out = run_isolated(&cli, &["--root", root_s, "network", "ls"]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("NAME\tMODE\tSUBNET\nn1\t{n1}\nn2\t{n2}\n")
    );
    let out = run_isolated(&cli, &["--root", root_s, "network", "rm", "n1"]);
    assert_eq!(out.status.code(), Some(0));
    let out = run_isolated(&cli, &["--root", root_s, "network", "rm", "n1"]);
    assert_failure(
        &out,
        3,
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"NOT_FOUND\",\"message\":\"network not found\"}\n",
    );
    let out = run_isolated(&cli, &["--root", root_s, "network", "ls"]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("NAME\tMODE\tSUBNET\nn2\t{n2}\n")
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// 状態ルート `root` にあるネットワークを `network ls` で読み、ヘッダを除いた行を返す。
#[cfg(target_os = "linux")]
fn network_rows(cli: &std::path::Path, root: &str) -> Vec<String> {
    let out = run_isolated(cli, &["--root", root, "network", "ls"]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8(out.stdout).expect("utf8");
    text.lines().skip(1).map(str::to_owned).collect()
}

/// NET-6・CLI-1・ERR-1（#5826）: 隣に特権ランチャーがある rootful の実バイナリで、`network create` が pool の先頭の
/// /24 を取り、`rm` の後に再利用し、満杯なら定義を書かずに `RESOURCE_EXHAUSTED` になる。
#[cfg(target_os = "linux")]
#[test]
fn net6_5826_rootful_network_create_reserves_and_reuses_subnets() {
    use fandhe_container_net::netlink_route::IpPrefix;
    use fandhe_container_net::network_store::{NetworkDefinition, NetworkStore};
    let tmp = TmpDir::new("net6-5826");
    let dir = isolated_cli_dir("net6-5826");
    let cli = dir.join("fandhe-container");
    install_fake_exe(&dir, "fandhe-container-launcher", "exit 1");
    let root = tmp.0.join("state");
    let root_s = root.to_str().expect("utf8");
    let net = |args: &[&str]| run_isolated(&cli, &[&["--root", root_s, "network"], args].concat());

    for n in ["n1", "n2", "n3"] {
        assert_failure_free(&net(&["create", n]));
    }
    assert_failure(
        &net(&["create", "n1"]),
        4,
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"ALREADY_EXISTS\",\"message\":\"network already exists\"}\n",
    );
    assert_failure_free(&net(&["rm", "n2"]));
    assert_failure_free(&net(&["create", "n4"]));
    let rows = [
        "n1\tbridge\t10.89.0.0/24",
        "n3\tbridge\t10.89.2.0/24",
        "n4\tbridge\t10.89.1.0/24",
    ];
    assert_eq!(network_rows(&cli, root_s), rows);

    // pool 全体を覆う定義を 1 件置いて満杯にする（256 件を作る満杯は net の結合試験が見る）。
    let all = IpPrefix::new(std::net::Ipv4Addr::new(10, 89, 0, 0).into(), 16).expect("prefix");
    NetworkStore::open(&root)
        .and_then(|s| s.create(&NetworkDefinition::bridge("wide", all)?))
        .expect("wide");
    assert_failure(
        &net(&["create", "n5"]),
        10,
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"RESOURCE_EXHAUSTED\",\"message\":\"network limit reached\"}\n",
    );
    assert!(!root.join("@networks/n5").exists());
    let _ = std::fs::remove_dir_all(dir);
}

/// NET-6・CLI-1（#5826）: rootful の実バイナリを同時に走らせても、subnet は重ならず先頭から隙間なく取られる。
#[cfg(target_os = "linux")]
#[test]
fn net6_5826_rootful_concurrent_network_create_never_shares_a_subnet() {
    let tmp = TmpDir::new("net6-5826c");
    let dir = isolated_cli_dir("net6-5826c");
    let cli = dir.join("fandhe-container");
    install_fake_exe(&dir, "fandhe-container-launcher", "exit 1");
    let root = tmp.0.join("state");
    let root_s = root.to_str().expect("utf8");
    // 状態ルートの初期化の競合は対象外なので、先に作っておく。
    assert_eq!(network_rows(&cli, root_s), Vec::<String>::new());

    thread::scope(|s| {
        for i in 0..6 {
            let cli = &cli;
            s.spawn(move || {
                let name = format!("n{i}");
                assert_failure_free(&run_isolated(
                    cli,
                    &["--root", root_s, "network", "create", &name],
                ));
            });
        }
    });
    let mut subnets: Vec<String> = network_rows(&cli, root_s)
        .iter()
        .filter_map(|r| r.split('\t').nth(2).map(str::to_owned))
        .collect();
    subnets.sort();
    let want: Vec<String> = (0..6).map(|i| format!("10.89.{i}.0/24")).collect();
    assert_eq!(subnets, want);
    let _ = std::fs::remove_dir_all(dir);
}

/// NET-6・PLUG-1・SUP-14（#5826）: ランチャー経由の rootful で、`network create` が定義を書くストアと、`start` が
/// ランチャーへ渡す `--root` を supervisor と同じ手順で開いた先のストアが同じになる。supervisor は、開いた
/// `host_state_root()` を plugin-net へ `--state-root` で渡す（`net_plugin_rpc`）。
#[cfg(target_os = "linux")]
#[test]
fn net6_plug1_5826_rootful_definition_is_in_the_state_root_passed_to_the_launcher() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::StateStore as _;
    use fandhe_container_net::network::NetworkName;
    use fandhe_container_net::network_store::NetworkStore;
    if is_root() {
        // uid 0 の `start` は恒久拒否（#4709）で、ランチャーを起動しない。既定の状態ルートもホストの /run になる。
        return;
    }
    let tmp = TmpDir::new("net6-5826r");
    let dir = isolated_cli_dir("net6-5826r");
    let cli = dir.join("fandhe-container");
    let _ = prepare_c1(&tmp, &cli);
    let bundle = tmp.0.join("bundle");
    let seen = dir.join("launcher.root");
    install_fake_supervisor(&dir, "exit 1");
    install_fake_exe(
        &dir,
        "fandhe-container-launcher",
        &format!(
            "printf '%s %s' \"$2\" \"$3\" > '{}'\nprintf 'FCSUP1 OK 4242\\n'; exec sleep 1",
            seen.display()
        ),
    );
    let scope = FakeScope::new(&dir, &tmp);
    let link = tmp.0.join("link");
    std::os::unix::fs::symlink(&tmp.0, &link).expect("symlink");
    let linked = link.join("state2");
    // 空は既定（`$XDG_RUNTIME_DIR/fandhe-container`）。
    for prefix in [vec!["--root", linked.to_str().expect("utf8")], Vec::new()] {
        let run = |args: &[&str]| {
            let out = scope.run(&cli, &[&prefix[..], args].concat(), &[]);
            assert_eq!(
                String::from_utf8_lossy(&out.stderr),
                "",
                "{prefix:?} {args:?}"
            );
            assert_failure_free(&out);
        };
        run(&["network", "create", "n1"]);
        run(&["create", "--bundle", bundle.to_str().expect("utf8"), "c1"]);
        run(&["start", "c1"]);
        let argv = std::fs::read_to_string(&seen).expect("launcher.root");
        let root = argv.strip_prefix("--root ").expect("--root");
        let state = FileStateStore::open(StateRoot::from_override(root.into()).expect("root"))
            .expect("open as the supervisor does");
        let def = NetworkStore::open_existing(state.host_state_root().expect("host root"))
            .expect("open store")
            .expect("store exists")
            .get(&NetworkName::new("n1").expect("name"))
            .expect("definition");
        assert_eq!(
            def.encode(),
            b"FCNET1\nname 2\nn1\nmode 6\nbridge\nsubnet 12\n10.89.0.0/24\n",
            "{prefix:?}"
        );
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// NET-6・NET-9・CLI-1・ERR-1（#3529・D10）: 実バイナリで、pasta 構成のコンテナ（状態記録と起動オプション文書）が参照する
/// ネットワークの `network rm` が `FAILED_PRECONDITION`（終了コード 5・構造化エラー）で拒否され、定義が残ること。
/// 参照するコンテナの記録と文書を消せば `rm` は成功する。pasta の実起動は要らないため、記録は core・supervisor の
/// 公開 API で直接作る（`create` の実起動は別の試験が担う）。
#[cfg(target_os = "linux")]
#[test]
fn net6_net9_cli1_3529_network_rm_refused_while_referenced_then_succeeds() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        Annotations, ContainerId, ContainerStatus, CreateStateRequest, DeleteStateRequest,
        GetStateRequest, StateStore,
    };
    use fandhe_container_supervisor::container_options::document::ContainerOptionsDocument;
    use fandhe_container_supervisor::container_options::store::{
        self as options_store, GENERATION_ANNOTATION,
    };

    let tmp = TmpDir::new("net6-3529");
    let dir = isolated_cli_dir("net6-3529");
    let cli = dir.join("fandhe-container");
    let root = tmp.0.join("state");
    let root_s = root.to_str().expect("utf8");

    let out = run_isolated(&cli, &["--root", root_s, "network", "create", "n1"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 参照するコンテナ c1（世代 g1・文書の network は n1）の記録を作る。
    let store = FileStateStore::open(StateRoot::from_override(root.clone()).expect("root"))
        .expect("open store");
    let bundle = tmp.0.join("bundle");
    std::fs::create_dir_all(&bundle).expect("bundle");
    let id = ContainerId::new("c1").expect("id");
    let req = CreateStateRequest::new(ContainerStatus::created(id.clone(), None), bundle)
        .expect("req")
        .with_annotations(
            Annotations::new([(GENERATION_ANNOTATION.to_owned(), "g1".to_owned())]).expect("ann"),
        );
    let rev = store.create(&req).expect("create record").revision();
    let state_root = store.host_state_root().expect("root").to_path_buf();
    let doc = ContainerOptionsDocument::default()
        .with_network(Some("n1".to_owned()), vec![], vec![])
        .expect("net")
        .with_pasta(Some(
            "20260120 2049 131074 1234567 1760000000 123456789 -5 0 0 755\n/usr/bin/pasta"
                .to_owned(),
        ))
        .expect("pasta")
        .with_generation("g1".to_owned())
        .expect("gen");
    options_store::write_new(&state_root, &id, &doc).expect("write doc");

    // 参照中は拒否される。入力値とコンテナ ID は出力に出ず、定義は残る。
    let out = run_isolated(&cli, &["--root", root_s, "network", "rm", "n1"]);
    assert_failure(
        &out,
        5,
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"network is in use by a container; delete the containers that use it first\"}\n",
    );
    let out = run_isolated(&cli, &["--root", root_s, "network", "ls"]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        if is_root() {
            "NAME\tMODE\tSUBNET\nn1\tbridge\t10.89.0.0/24\n"
        } else {
            "NAME\tMODE\tSUBNET\nn1\tpasta\t-\n"
        }
    );

    // 参照するコンテナを消せば rm は成功する。
    let rev = store
        .get(&GetStateRequest::new(id.clone()))
        .map(|r| r.revision())
        .unwrap_or(rev);
    store
        .delete(&DeleteStateRequest::new(id.clone(), rev))
        .expect("delete record");
    options_store::remove(&state_root, &id).expect("remove doc");
    let out = run_isolated(&cli, &["--root", root_s, "network", "rm", "n1"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_isolated(&cli, &["--root", root_s, "network", "ls"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "NAME\tMODE\tSUBNET\n");
    let _ = std::fs::remove_dir_all(dir);
}
/// op ログを読み、行を `(op, success, failure)` の `op_stats` 行とメタ行（`ops=N`）の列として照合する。
///
/// `expected` の各要素は 1 組（`op_stats` 行の列 + 対応するメタ行）。組内は操作名の昇順で、行の形式
/// （接頭辞・末尾 `}`・`{` が 1 つだけ）は壊れた行を見逃さないよう完全一致で見る（#3558）。
#[cfg(target_os = "linux")]
fn assert_op_log_groups(log: &std::path::Path, expected: &[&[(&str, u32, u32)]]) {
    let text = std::fs::read_to_string(log).expect("read op log");
    assert!(text.ends_with('\n'), "{text:?}");
    let mut lines = text.lines();
    for group in expected {
        for (op, ok, ng) in *group {
            let line = lines.next().unwrap_or_default();
            let head = format!(
                "{{\"event\":\"op_stats\",\"op\":\"{op}\",\"success\":{ok},\"failure\":{ng},\"count\":{},\"min_us\":",
                ok + ng
            );
            assert!(line.starts_with(&head), "{line:?} vs {head:?}\n{text}");
            assert!(line.ends_with('}'), "{line:?}");
            assert_eq!(line.matches('{').count(), 1, "{line:?}");
        }
        let meta = format!(
            "{{\"event\":\"op_stats_meta\",\"ops\":{},\"dropped_records\":0}}",
            group.len()
        );
        assert_eq!(lines.next(), Some(meta.as_str()), "{text}");
    }
    assert_eq!(lines.next(), None, "unexpected extra lines:\n{text}");
}

/// REPAIR-4・NET-6・CLI-1（#3558）: 実バイナリで `FANDHE_CONTAINER_OP_LOG` を設定した `create --network <名前>` が、
/// 本体の記録器の組（`create`）と定義照合の記録器の組（`network.store.open` / `network.store.get`）をこの順で
/// 別々の組（メタ行つき）として追記し、定義照合が走らない失敗では 2 組目を出さないこと。
/// 記録器を統合しない判断は `docs/design/network-wiring.md`。成功経路（core の create まで到達）は
/// `repair4_net6_cli1_3577_create_named_network_success_records_two_groups` が照合する。
/// root の実行は rootful 扱いで名前つきネットワークが `UNIMPLEMENTED` のため、4 場面は照合せず明示の拒否を照合する。
#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[test]
fn repair4_net6_cli1_3558_create_named_network_records_store_ops_in_second_group() {
    use std::os::unix::fs::MetadataExt as _;
    let tmp = TmpDir::new("net6-3558");
    let dir = isolated_cli_dir("net6-3558");
    let cli = dir.join("fandhe-container");
    if std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0) {
        // root は rootful 扱いで名前つきネットワークの create が UNIMPLEMENTED になる。何も照合せず成功させず、
        // 明示的な拒否（net6 の試験と同じ固定値）を照合して終える。4 場面は非 root の実行で照合する。
        let state = tmp.0.join("state");
        let out = run_isolated(
            &cli,
            &[
                "--root",
                state.to_str().expect("utf8"),
                "network",
                "create",
                "web",
            ],
        );
        assert_failure(
            &out,
            8,
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"UNIMPLEMENTED\",\"message\":\"user-defined networks on rootful installations are not supported yet\"}\n",
        );
        let _ = std::fs::remove_dir_all(dir);
        return;
    }
    let state = tmp.0.join("state");
    let state_s = state.to_str().expect("utf8");
    let missing_pasta = "/nonexistent-dir/pasta";
    let create = |log: &std::path::Path, root: &str, net: &str, pasta: bool| {
        let mut args = vec!["--root", root];
        if pasta {
            args.extend(["--pasta-path", missing_pasta]);
        }
        args.extend([
            "create",
            "--bundle",
            "/nonexistent-bundle",
            "--network",
            net,
            "c1",
        ]);
        run_exe_env(&cli, &args, &[("FANDHE_CONTAINER_OP_LOG", log.as_os_str())])
    };

    // (a) 状態ルート未作成: 定義が無く NOT_FOUND。open は Ok(None) でも成功として数える。
    let never = tmp.0.join("never-created");
    let log = tmp.0.join("a.jsonl");
    let out = create(&log, never.to_str().expect("utf8"), "web", true);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("network not found"));
    assert!(!never.exists(), "state root must not be created");
    assert_op_log_groups(
        &log,
        &[&[("create", 0, 1)], &[("network.store.open", 1, 0)]],
    );

    // 定義 web を作る（op ログなし）。
    let out = run_isolated(&cli, &["--root", state_s, "network", "create", "web"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");

    // (b) 別の名前: open 成功・get 失敗。
    let log = tmp.0.join("b.jsonl");
    let out = create(&log, state_s, "other", true);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("network not found"));
    assert_op_log_groups(
        &log,
        &[
            &[("create", 0, 1)],
            &[("network.store.get", 0, 1), ("network.store.open", 1, 0)],
        ],
    );

    // (c) 定義はあるが pasta が無い: 照合は成功し、その後の pasta の検証で失敗する。
    let log = tmp.0.join("c.jsonl");
    let out = create(&log, state_s, "web", true);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("pasta binary was not found"));
    assert_op_log_groups(
        &log,
        &[
            &[("create", 0, 1)],
            &[("network.store.get", 1, 0), ("network.store.open", 1, 0)],
        ],
    );

    // (d) pasta の指定なし: decide の段で失敗し、定義照合は走らないので 2 組目は出ない。
    let log = tmp.0.join("d.jsonl");
    let out = create(&log, state_s, "web", false);
    assert_eq!(out.status.code(), Some(5), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("pasta path is not configured"));
    assert_op_log_groups(&log, &[&[("create", 0, 1)]]);
    let _ = std::fs::remove_dir_all(dir);
}
/// `$XDG_RUNTIME_DIR` 配下に排他作成した 0700 のディレクトリへ置く偽の pasta（`--version` にだけ答える）。
///
/// 製品の `verify_pasta_binary`（anchor なし）は `/` から全祖先までの所有者・権限を検査するため、`/tmp` や
/// umask 002 で作られる `CARGO_TARGET_TMPDIR` では通らない。非 root の試験が自前で用意できる信頼できる経路は
/// `$XDG_RUNTIME_DIR`（`/run/user/<uid>`）だけで、検証器は差し替えずに本物を通す（#3577・NET-9）。Drop で削除する。
#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
struct FakePasta {
    dir: std::path::PathBuf,
}

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
impl FakePasta {
    /// 信頼できる `$XDG_RUNTIME_DIR` が無ければ、skip せず名前つきの前提エラーで失敗する（fail-closed）。
    fn install() -> Self {
        use std::os::unix::fs::MetadataExt as _;
        let xdg = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from);
        let base = xdg
            .filter(|p| p.is_absolute())
            .and_then(|p| p.canonicalize().ok().filter(|c| *c == p).map(|_| p))
            .unwrap_or_else(|| {
                panic!(
                    "PRECONDITION FAILED: XDG_RUNTIME_DIR must be an absolute directory without symlinked ancestors for the fake pasta (NET-9, #3577)"
                )
            });
        // 製品の検証が後で MSG_UNTRUSTED を返したときの原因切り分けのため、試験側でも全祖先を確かめる。
        let euid = std::fs::metadata("/proc/self").expect("proc self").uid();
        let mut cur = std::path::PathBuf::new();
        for comp in base.components() {
            cur.push(comp);
            let m = std::fs::symlink_metadata(&cur).expect("stat ancestor");
            assert!(
                m.is_dir() && (m.uid() == 0 || m.uid() == euid) && m.mode() & 0o022 == 0,
                "PRECONDITION FAILED: XDG_RUNTIME_DIR ancestor {} must be a root/euid-owned directory not writable by group/other (NET-9, #3577)",
                cur.display()
            );
        }
        let dir = exclusive_dir(&base, "fc-cli-pasta-3577");
        let this = Self { dir };
        install_fake_exe(
            &this.dir,
            "pasta",
            "printf 'pasta 0.0~git20260120.386b5f5-1\\nCopyright Red Hat\\n'",
        );
        let m = std::fs::symlink_metadata(this.path()).expect("stat fake pasta");
        assert!(m.is_file() && m.mode() & 0o7777 == 0o755, "{:o}", m.mode());
        this
    }

    fn path(&self) -> std::path::PathBuf {
        self.dir.join("pasta")
    }
}

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
impl Drop for FakePasta {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// REPAIR-4・NET-6・CLI-1（#3577）: 実バイナリの `create --network <名前>` の成功経路と、保持区間（core の create）の
/// 中での失敗で、op ログの 2 組目が `network.store.open` 2 回・`network.store.get` 2 回（早い段の
/// `require_named_definition` と保持区間の `with_named_definition_held` の各 1 回）になること。
/// pasta は create では起動されず信頼検証（`--version` のみ）を通ればよいため、本物の検証器を通す偽の pasta
/// （[`FakePasta`]）で足りる。1 組目は本体の記録器の組。root は rootful 扱いで名前つきネットワークが
/// `UNIMPLEMENTED` のため、照合せず明示の拒否を照合する。
#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[test]
fn repair4_net6_cli1_3577_create_named_network_success_records_two_groups() {
    use std::os::unix::fs::MetadataExt as _;
    let tmp = TmpDir::new("net6-3577");
    let dir = isolated_cli_dir("net6-3577");
    let cli = dir.join("fandhe-container");
    let state = tmp.0.join("state");
    let state_s = state.to_str().expect("utf8");
    if std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0) {
        let out = run_isolated(&cli, &["--root", state_s, "network", "create", "web"]);
        assert_failure(
            &out,
            8,
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"UNIMPLEMENTED\",\"message\":\"user-defined networks on rootful installations are not supported yet\"}\n",
        );
        let _ = std::fs::remove_dir_all(dir);
        return;
    }
    let pasta = FakePasta::install();
    let pasta_path = pasta.path();
    let pasta_s = pasta_path.to_str().expect("utf8");

    let out = run_isolated(&cli, &["--root", state_s, "network", "create", "web"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");

    let config = r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/echo","it"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#;
    let ok_bundle = tmp.0.join("bundle-ok");
    std::fs::create_dir(&ok_bundle).expect("bundle");
    std::fs::create_dir(ok_bundle.join("rootfs")).expect("rootfs");
    std::fs::write(ok_bundle.join("config.json"), config).expect("config");
    // rootfs の無い bundle: core の create が失敗する（保持区間の中での失敗）。
    let ng_bundle = tmp.0.join("bundle-norootfs");
    std::fs::create_dir(&ng_bundle).expect("bundle");
    std::fs::write(ng_bundle.join("config.json"), config).expect("config");

    let create = |log: &std::path::Path, bundle: &std::path::Path, id: &str| {
        run_exe_env(
            &cli,
            &[
                "--root",
                state_s,
                "--pasta-path",
                pasta_s,
                "create",
                "--bundle",
                bundle.to_str().expect("utf8"),
                "--network",
                "web",
                id,
            ],
            &[("FANDHE_CONTAINER_OP_LOG", log.as_os_str())],
        )
    };
    let store_group: &[(&str, u32, u32)] =
        &[("network.store.get", 2, 0), ("network.store.open", 2, 0)];

    // (e) 成功: 終了コード 0・出力なし。1 組目は本体の create、2 組目は照合 2 回ぶん。
    let log = tmp.0.join("e.jsonl");
    let out = create(&log, &ok_bundle, "c1");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
    assert_op_log_groups(&log, &[&[("create", 1, 0)], store_group]);
    // 保持区間が状態記録まで届いた証拠: 参照中の定義は削除できない。
    let out = run_isolated(&cli, &["--root", state_s, "network", "rm", "web"]);
    assert_failure(
        &out,
        5,
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"network is in use by a container; delete the containers that use it first\"}\n",
    );

    // (f) 保持区間の中での失敗: core の create が失敗しても 2 回目の照合は走り、2 組目に入る。
    let log = tmp.0.join("f.jsonl");
    let out = create(&log, &ng_bundle, "c2");
    assert_failure(
        &out,
        3,
        "{\"level\":\"error\",\"event\":\"oci_runtime_error\",\"op\":\"create\",\"code\":\"NOT_FOUND\",\"message\":\"rootfs directory not found\"}\n",
    );
    assert_op_log_groups(&log, &[&[("create", 0, 1)], store_group]);
    let _ = std::fs::remove_dir_all(dir);
}
/// `image` 系の試験用に、0700 の image root（`blobs/sha256` つき）を作る。
#[cfg(target_os = "linux")]
fn make_image_root(root: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(root.join("blobs").join("sha256")).expect("mkdir image root");
    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).expect("chmod");
}

/// CLI-1・OCI-7（#2384）: `image prune` の位置引数・`--force`・相対パスは INVALID_ARGUMENT（終了コード 2）。
/// 引数の解析は OS 分岐より先なので 3 OS 共通。stdout は空。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(windows))]
#[test]
fn cli1_image_prune_rejects_bad_args() {
    for args in [
        vec!["image", "prune", "extra"],
        vec!["image", "prune", "--force"],
        vec!["image", "prune", "--image-root", "rel"],
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("\"code\":\"INVALID_ARGUMENT\""),
            "{args:?}"
        );
    }
}

/// CLI-1・OCI-7（#2384）: 空のイメージストアの `image prune` は `reclaimed-bytes\t0` だけで終了コード 0。
#[cfg(target_os = "linux")]
#[test]
fn cli1_oci7_image_prune_empty_store_on_linux() {
    let tmp = TmpDir::new("prune-empty");
    let root = tmp.0.join("images");
    make_image_root(&root);
    let out = run(&[
        "image",
        "prune",
        "--image-root",
        root.to_str().expect("utf8"),
    ]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "reclaimed-bytes\t0\n");
    assert!(out.stderr.is_empty(), "stderr must be empty");
}

/// CLI-1・OCI-7（#2384）: タグもコンテナ参照も無い公開済みイメージは `image prune` で manifest と blob が消える。
#[cfg(target_os = "linux")]
#[test]
fn cli1_oci7_image_prune_removes_seeded_untagged_image_on_linux() {
    use fandhe_container_oci::image_management::ImageStore;
    let tmp = TmpDir::new("prune-seeded");
    let root = tmp.0.join("images");
    make_image_root(&root);
    let seeded = {
        let store = ImageStore::open(&root).expect("open images");
        image_fixture::seed_image(
            &store,
            "prune-1",
            &image_fixture::three_layer_tars(),
            None,
            true,
        )
    };
    let blobs = root.join("blobs").join("sha256");
    let blob_path = |d: &fandhe_container_oci::reference::Digest| {
        blobs.join(d.as_str().strip_prefix("sha256:").expect("sha256"))
    };
    assert!(blob_path(&seeded.config).exists());
    let out = run(&[
        "image",
        "prune",
        "--image-root",
        root.to_str().expect("utf8"),
    ]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        stdout.starts_with(&format!("deleted\t{}\n", seeded.manifest.as_str())),
        "{stdout}"
    );
    let mut expected_blobs: Vec<String> = std::iter::once(&seeded.config)
        .chain(seeded.layers.iter())
        .map(|d| d.as_str().to_owned())
        .collect();
    expected_blobs.sort();
    expected_blobs.dedup();
    let got: Vec<String> = stdout
        .lines()
        .filter_map(|l| l.strip_prefix("deleted-blob\t").map(str::to_owned))
        .collect();
    assert_eq!(got, expected_blobs, "{stdout}");
    assert!(
        stdout
            .lines()
            .last()
            .is_some_and(|l| l.starts_with("reclaimed-bytes\t")),
        "{stdout}"
    );
    assert!(!blob_path(&seeded.config).exists());
    for l in &seeded.layers {
        assert!(!blob_path(l).exists());
    }
    assert!(out.stderr.is_empty(), "stderr must be empty");
}

/// 回収の試験の在庫: `keep:v1` のタグつきのイメージとタグの無いイメージを載せ、両方の展開済みの木を置く。
/// 戻り値は（タグつきのイメージの config の hex、タグの無いイメージの manifest、その config の hex）。
#[cfg(target_os = "linux")]
fn seed_reclaim_fixture(root: &std::path::Path) -> (String, String, String) {
    use fandhe_container_oci::image_management::ImageStore;
    make_image_root(root);
    let (kept, orphan) = {
        let store = ImageStore::open(root).expect("open images");
        let kept = image_fixture::seed_image(
            &store,
            "reclaim-keep",
            &image_fixture::three_layer_tars(),
            None,
            true,
        );
        let orphan = image_fixture::seed_image(
            &store,
            "reclaim-orphan",
            &[image_fixture::tar_of(&[image_fixture::Entry::File(
                "o", b"o",
            )])],
            None,
            true,
        );
        (kept, orphan)
    };
    let root_s = root.to_str().expect("utf8");
    let out = run(&[
        "image",
        "tag",
        "--image-root",
        root_s,
        kept.manifest.as_str(),
        "keep:v1",
    ]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let hex = |d: &fandhe_container_oci::reference::Digest| {
        d.as_str()
            .strip_prefix("sha256:")
            .expect("sha256")
            .to_owned()
    };
    for h in [hex(&kept.config), hex(&orphan.config)] {
        let tree = published_rootfs(root, &h);
        std::fs::create_dir_all(tree.join("etc")).expect("tree");
        std::fs::write(tree.join("etc/os"), b"tree").expect("file");
    }
    (
        hex(&kept.config),
        orphan.manifest.as_str().to_owned(),
        hex(&orphan.config),
    )
}

#[cfg(target_os = "linux")]
fn published_rootfs(root: &std::path::Path, hex: &str) -> std::path::PathBuf {
    root.join("rootfs/sha256").join(hex).join("rootfs")
}

/// 回収の後の木と stderr を、展開設定の解決結果ごとに確かめる（タグのある木はどれでも残る）。
#[cfg(target_os = "linux")]
fn assert_reclaimed(root: &std::path::Path, kept_hex: &str, orphan_hex: &str, stderr: &[u8]) {
    use fandhe_container_supervisor::extract_credentials::{
        ExtractCredentials, resolve_self_extract_inputs,
    };
    assert_eq!(
        std::fs::read(published_rootfs(root, kept_hex).join("etc/os")).expect("kept"),
        b"tree"
    );
    let orphan = published_rootfs(root, orphan_hex);
    let parked = root
        .join("rootfs/reclaim")
        .join(orphan_hex)
        .join("rootfs/etc/os");
    let text = String::from_utf8_lossy(stderr).into_owned();
    match resolve_self_extract_inputs().and_then(|i| i.into_credentials()) {
        Err(_) => {
            assert!(orphan.exists(), "no reclaim without settings");
            assert_eq!(text, "");
        }
        Ok(ExtractCredentials::RootlessSubordinateIds { .. }) => {
            assert!(!orphan.exists());
            // 子の中で消えたか、入れずに残ったかのどちらかだけを認める（どちらになるかはホストによる）。
            if parked.exists() {
                // ホスト権限で代わりに消さず、warn をちょうど 1 行出す（#5698）。
                assert_eq!(std::fs::read(&parked).expect("parked"), b"tree");
                assert!(
                    text.starts_with(concat!(
                        "{\"level\":\"warn\",\"event\":\"image_rootfs_reclaim_incomplete\",",
                        "\"busy\":false,\"removed\":0,\"failed\":1,",
                        "\"first_failure\":\"FAILED_PRECONDITION\",\"message\":"
                    )),
                    "{text}"
                );
                let facts = json_lines_contract::check_stream(
                    stderr,
                    json_lines_contract::SHARED_MAX_LOG_LINE_BYTES,
                )
                .expect("one JSON object per line");
                assert_eq!(facts.len(), 1, "{text}");
            } else {
                // user namespace の子の中で消えた（#5697）。印の行は libtest の捕捉を通らず CI のログに残る。
                assert_eq!(text, "");
                use std::io::Write as _;
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "range-mapped reclaim removed in userns"
                );
            }
        }
        Ok(_) => {
            assert!(!orphan.exists());
            assert!(!parked.exists());
            assert_eq!(text, "");
        }
    }
}

/// CLI-1・OCI-7・SEC-5（#5425）: `image prune` の後に参照の無い展開済み rootfs を回収し、タグのある木は残す。
/// 範囲写像の利用者（subuid の行がある）は user namespace の子の中で消し、入れないホストでは
/// `rootfs/reclaim/` へ残して warn を 1 行出す。展開設定を解決できない（root など）なら回収しない。どれでも終了コードは 0。
#[cfg(target_os = "linux")]
#[test]
fn cli1_oci7_5425_image_prune_reclaims_unreferenced_rootfs_on_linux() {
    let tmp = TmpDir::new("prune-reclaim");
    let root = tmp.0.join("images");
    let (kept, manifest, orphan) = seed_reclaim_fixture(&root);
    let out = run(&[
        "image",
        "prune",
        "--image-root",
        root.to_str().expect("utf8"),
    ]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        stdout.starts_with(&format!("deleted\t{manifest}\n")),
        "{stdout}"
    );
    assert_reclaimed(&root, &kept, &orphan, &out.stderr);
}

/// CLI-1・OCI-7・SEC-5（#5699）: `image rm` の成功の後も、`image prune` と同じく参照の無い展開済み rootfs を回収し、
/// タグのある木は残す（範囲写像の利用者・展開設定を解決できないときの扱いも同じ）。終了コードは 0。
#[cfg(target_os = "linux")]
#[test]
fn cli1_oci7_5699_image_rm_reclaims_unreferenced_rootfs_on_linux() {
    let tmp = TmpDir::new("rm-reclaim");
    let root = tmp.0.join("images");
    let (kept, manifest, orphan) = seed_reclaim_fixture(&root);
    let root_s = root.to_str().expect("utf8");
    let out = run(&["image", "rm", "--image-root", root_s, &manifest]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        stdout.starts_with(&format!("deleted\t{manifest}\n")),
        "{stdout}"
    );
    assert_reclaimed(&root, &kept, &orphan, &out.stderr);
}

/// CLI-1・OCI-7・OCI-5（#2384）: Linux で `--image-root` を省いた `image ls` は `<--root>/.cri/images` を読む。
#[cfg(target_os = "linux")]
#[test]
fn cli1_oci7_image_ls_defaults_to_state_root_cri_images_on_linux() {
    let tmp = TmpDir::new("ls-default");
    let state = tmp.0.join("state");
    make_image_root(&state.join(".cri").join("images"));
    {
        // 祖先は group / other 書き込み不可でなければならない（umask に依存せず 0700 に固定。#2547）。
        use std::os::unix::fs::PermissionsExt as _;
        for d in [state.clone(), state.join(".cri")] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        }
    }
    let out = run(&["--root", state.to_str().expect("utf8"), "image", "ls"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "REPOSITORY\tTAG\tDIGEST\tSIZE\tMISSING\n"
    );
    assert!(out.stderr.is_empty(), "stderr must be empty");
}

/// CLI-1・OCI-7（#2384）: 既定の位置が無ければ NOT_FOUND（終了コード 3）で、何も作らない。
#[cfg(target_os = "linux")]
#[test]
fn cli1_oci7_image_ls_default_root_missing_is_not_found_on_linux() {
    let tmp = TmpDir::new("ls-default-missing");
    let state = tmp.0.join("state");
    let out = run(&["--root", state.to_str().expect("utf8"), "image", "ls"]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(out.stdout.is_empty(), "stdout must be empty");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        image_err("NOT_FOUND", "image store root not found")
    );
    assert!(!state.exists(), "default resolution must not create dirs");
}

/// CLI-1・MAC-4（#2384・#2431 案 A）: macOS ホストは `--root` があっても既定の image root を持たず、固定文言で拒否する。
#[cfg(target_os = "macos")]
#[test]
fn mac4_image_ls_without_image_root_is_failed_precondition() {
    let tmp = TmpDir::new("ls-mac-default");
    let out = run(&["--root", tmp.0.to_str().expect("utf8"), "image", "ls"]);
    assert_failure(
        &out,
        5,
        &image_err(
            "FAILED_PRECONDITION",
            "default image root is not defined on a macOS host by design; pass --image-root or use the Linux guest path",
        ),
    );
}

/// macOS・Windows の op ログの出力先の検査を実バイナリで照合する（REPAIR-4・SEC-1・CLI-1・#4996）。
///
/// macOS の create / start は plugin backend の経路で core へ到達する前に失敗し、Windows は補助への中継（#4675）が
/// 失敗し、その計測を op ログへ追記する。正しい出力先には「op_stats 行 + メタ行」が出て、symlink / reparse point・ハードリンク・
/// 他人に差し替えを許す親のときは何も書かない（fail-closed）。他人の所有の拒否は管理者権限なしにファイルを
/// 作れないため、照合する UID / SID を差し替えた単体試験（`create_start::op_log_macos`・`op_log_windows`）が担う。
#[cfg(any(target_os = "macos", windows))]
mod op_log_macos_windows {
    use super::TmpDir;
    #[cfg(not(windows))]
    use super::run_env;
    #[cfg(windows)]
    use std::ffi::OsStr;
    use std::path::Path;

    /// create（または start）を `log` へ計測を出す設定で実行し、終了コードが失敗であることを確かめる。
    fn run_with_log(tmp: &Path, log: &Path, op: &str) {
        let root = tmp.join("root");
        let bundle = tmp.join("b");
        std::fs::create_dir_all(&bundle).expect("mkdir bundle");
        let root_s = root.to_str().expect("utf-8 root");
        let bundle_s = bundle.to_str().expect("utf-8 bundle");
        let args: Vec<&str> = match op {
            "create" => vec!["--root", root_s, "create", "--bundle", bundle_s, "c1"],
            _ => vec!["--root", root_s, "start", "c1"],
        };
        let envs = [("FANDHE_CONTAINER_OP_LOG", log.as_os_str())];
        // Windows は補助へ中継する。target の隣の本物の補助を起動しないよう、隣に補助の無い複製から起動する。
        #[cfg(windows)]
        let out = {
            let cli = tmp.join("fandhe-container.exe");
            if !cli.exists() {
                std::fs::copy(env!("CARGO_BIN_EXE_fandhe-container"), &cli).expect("copy cli");
            }
            super::run_exe_env(&cli, &args, &envs)
        };
        #[cfg(not(windows))]
        let out = run_env(&args, &envs);
        assert_ne!(out.status.code(), Some(0), "{out:?}");
    }

    /// `op` の計測の行の名前。Windows は中継の 1 件（`windows_host_relay`）に置き換わる。
    fn op_name(op: &str) -> &str {
        if cfg!(windows) {
            "windows_host_relay"
        } else {
            op
        }
    }

    fn group(op: &str) -> String {
        format!(
            "{{\"event\":\"op_stats\",\"op\":\"{op}\",\"success\":0,\"failure\":1,\"count\":1,\"min_us\":"
        )
    }

    const META: &str = "{\"event\":\"op_stats_meta\",\"ops\":1,\"dropped_records\":0}";
    /// 入口の計測 2 件の組のメタ行（macOS のみ出る）。
    const META_TWO: &str = "{\"event\":\"op_stats_meta\",\"ops\":2,\"dropped_records\":0}";

    /// REPAIR-4・CLI-1: 正しい出力先には create と start の失敗の計測がこの順で 1 組ずつ追記される。
    #[test]
    fn repair4_plugin_backend_path_writes_op_log() {
        let tmp = TmpDir::new("oplog-mw");
        let log = tmp.0.join("ops.jsonl");
        run_with_log(&tmp.0, &log, "create");
        run_with_log(&tmp.0, &log, "start");
        let text = std::fs::read_to_string(&log).expect("op log must be written");
        let lines: Vec<&str> = text.lines().collect();
        // macOS（plugin あり）の start は core の入口（#4705）が入口の失敗と内訳（未導入）の 2 件を先に 1 組で出す。
        // macOS の create は config.json の無い bundle を保持役に触れる前に断るため 1 件だけ。plugin なし・Windows は
        // 1 件だけ（Windows は中継）。
        let mut want: Vec<(String, Option<&str>)> = Vec::new();
        for op in ["create", "start"] {
            if cfg!(all(target_os = "macos", feature = "plugin")) && op == "start" {
                want.push((group("plugin_backend_open"), None));
                want.push((group("plugin_backend_open_not_installed"), None));
                want.push((String::new(), Some(META_TWO)));
            }
            want.push((group(op_name(op)), None));
            want.push((String::new(), Some(META)));
        }
        assert_eq!(lines.len(), want.len(), "{text}");
        for (line, (prefix, exact)) in lines.iter().zip(&want) {
            match exact {
                Some(e) => assert_eq!(line, e, "{text}"),
                None => {
                    assert!(line.starts_with(prefix.as_str()), "{line:?}");
                    assert!(line.ends_with('}'), "{line:?}");
                }
            }
        }
    }

    /// SEC-1: ハードリンク（リンク数 2）の出力先には書かず、リンク先の中身を変えない。
    #[test]
    fn sec1_hardlinked_op_log_is_not_written() {
        let tmp = TmpDir::new("oplog-mw-hl");
        let victim = tmp.0.join("victim");
        std::fs::write(&victim, b"keep").expect("write");
        let log = tmp.0.join("ops.jsonl");
        std::fs::hard_link(&victim, &log).expect("hard link");
        run_with_log(&tmp.0, &log, "create");
        assert_eq!(std::fs::read(&victim).expect("read"), b"keep");
    }

    /// SEC-1: 出力先・親が symlink（macOS）/ junction（Windows）なら辿らず、リンク先にファイルを作らない。
    #[test]
    fn sec1_linked_op_log_is_not_followed() {
        let tmp = TmpDir::new("oplog-mw-link");
        let real = tmp.0.join("real");
        std::fs::create_dir(&real).expect("mkdir");
        let link = tmp.0.join("link");
        #[cfg(target_os = "macos")]
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        #[cfg(windows)]
        run_tool(
            "cmd",
            &[
                OsStr::new("/c"),
                OsStr::new("mklink"),
                OsStr::new("/J"),
                link.as_os_str(),
                real.as_os_str(),
            ],
        );
        run_with_log(&tmp.0, &link.join("ops.jsonl"), "create");
        assert!(!real.join("ops.jsonl").exists());
        #[cfg(target_os = "macos")]
        {
            let target = real.join("target.jsonl");
            std::fs::write(&target, b"keep").expect("write");
            let file_link = tmp.0.join("file-link.jsonl");
            std::os::unix::fs::symlink(&target, &file_link).expect("symlink");
            run_with_log(&tmp.0, &file_link, "create");
            assert_eq!(std::fs::read(&target).expect("read"), b"keep");
        }
    }

    /// SEC-1: 他人に差し替えを許す親（macOS は sticky なしの 0777、Windows は Everyone の変更権限）には作らない。
    /// macOS は sticky ありの 1777、Windows は追加だけの権限（AD）なら作る（共有の一時ディレクトリに相当）。
    #[test]
    fn sec1_parent_replaceable_by_others_is_refused() {
        let tmp = TmpDir::new("oplog-mw-perm");
        let dir = tmp.0.join("d");
        std::fs::create_dir(&dir).expect("mkdir");
        let log = dir.join("ops.jsonl");
        #[cfg(target_os = "macos")]
        set_mode(&dir, 0o777);
        #[cfg(windows)]
        run_tool(
            "icacls",
            &[
                dir.as_os_str(),
                OsStr::new("/grant"),
                OsStr::new("*S-1-1-0:(M)"),
            ],
        );
        run_with_log(&tmp.0, &log, "create");
        assert!(!log.exists());
        #[cfg(target_os = "macos")]
        set_mode(&dir, 0o1777);
        #[cfg(windows)]
        {
            run_tool(
                "icacls",
                &[
                    dir.as_os_str(),
                    OsStr::new("/remove:g"),
                    OsStr::new("*S-1-1-0"),
                ],
            );
            run_tool(
                "icacls",
                &[
                    dir.as_os_str(),
                    OsStr::new("/grant"),
                    OsStr::new("*S-1-1-0:(AD)"),
                ],
            );
        }
        run_with_log(&tmp.0, &log, "create");
        let text = std::fs::read_to_string(&log).expect("op log must be written");
        // macOS は入口の計測（#4705）が先に並ぶため、行の先頭で照合する。
        assert!(
            text.lines()
                .any(|l| l.starts_with(&group(op_name("create")))),
            "{text}"
        );
        #[cfg(target_os = "macos")]
        set_mode(&dir, 0o700);
    }

    #[cfg(target_os = "macos")]
    fn set_mode(p: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    /// 外部コマンド（mklink・icacls）を期限つきで実行し、成功を確かめる（REPAIR-5。期限切れは子を止めて
    /// 回収し失敗にする。`Command::status()` は無期限に待つため使わない）。
    #[cfg(windows)]
    fn run_tool(cmd: &str, args: &[&OsStr]) {
        let st = super::reap::run_within(
            std::process::Command::new(cmd)
                .args(args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null()),
            super::reap::reap_within(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(st.success(), "{cmd} failed: {st}");
    }
}

/// `system state-root` の成功を照合し、stdout の 1 行を返す（#5283・CLI-1）。
#[cfg(unix)]
fn state_root_line(args: &[&str], envs: &[(&str, &std::ffi::OsStr)]) -> String {
    let out = run_env(args, envs);
    assert_eq!(out.status.code(), Some(0), "{args:?}: {out:?}");
    assert!(out.stderr.is_empty(), "{args:?}: stderr must be empty");
    let s = String::from_utf8(out.stdout).expect("utf-8");
    assert_eq!(s.matches('\n').count(), 1, "{args:?}: one line");
    s
}

/// CLI-1・OCI-5・#5283: 明示した `--root` は字面の正規化（末尾・重複の `/`・`.`）を経た 1 行で返る。
/// symlink は辿らないため、別綴りの揃えは対象外（`run_state_root` の doc）。
#[cfg(unix)]
#[test]
fn cli1_5283_state_root_explicit_is_normalized() {
    for root in ["/a/b", "/a/b/", "/a//b", "/a/./b", "//a/b"] {
        assert_eq!(
            state_root_line(&["--root", root, "system", "state-root"], &[]),
            "/a/b\n",
            "{root}"
        );
    }
    // 1 行で表せないパスは 5 で、パスは載せない。相対パスは core のまま 2。
    assert_failure(
        &run(&["--root", "/a\nb", "system", "state-root"]),
        5,
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"state root is not representable as one UTF-8 line\"}\n",
    );
    assert_failure(
        &run(&["--root", "rel", "system", "state-root"]),
        2,
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INVALID_ARGUMENT\",\"message\":\"state root must be an absolute path\"}\n",
    );
    assert_eq!(run(&["system", "state-root", "x"]).status.code(), Some(2));
}

/// CLI-1・OCI-5・#5283: `--root` の省略と、その答えを明示したときで同じ 1 行になる（起動役の所有者キーが揃う前提）。
#[cfg(target_os = "linux")]
#[test]
fn cli1_5283_state_root_omitted_equals_explicit() {
    for xdg in [
        "/run/user/4242",
        "/run/user/4242/",
        "/run//user/4242",
        "/run/user/./4242",
    ] {
        let env = [("XDG_RUNTIME_DIR", std::ffi::OsStr::new(xdg))];
        let omitted = state_root_line(&["system", "state-root"], &env);
        // 非 root は XDG 配下、root は固定の既定。
        assert!(
            omitted == "/run/user/4242/fandhe-container\n" || omitted == "/run/fandhe-container\n",
            "{xdg}: {omitted:?}"
        );
        let explicit = state_root_line(
            &[
                "--root",
                omitted.trim_end_matches('\n'),
                "system",
                "state-root",
            ],
            &env,
        );
        assert_eq!(explicit, omitted, "{xdg}");
    }
    // `..` を含む XDG は省略でも答えない（明示で拒否される綴りを既定で通さない）。root は XDG を見ない。
    let env = [("XDG_RUNTIME_DIR", std::ffi::OsStr::new("/run/user/../4242"))];
    let out = run_env(&["system", "state-root"], &env);
    if out.status.code() != Some(0) {
        assert_failure(
            &out,
            5,
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"XDG_RUNTIME_DIR must not contain parent directory components\"}\n",
        );
    } else {
        assert_eq!(out.stdout, b"/run/fandhe-container\n");
    }
}

/// CLI-1・OCI-5・#5283: macOS ホストは既定の状態ルートを持たず、省略は 5 で答えない。
#[cfg(target_os = "macos")]
#[test]
fn cli1_5283_state_root_omitted_refused_on_macos_host() {
    assert_failure(
        &run(&["system", "state-root"]),
        5,
        "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"default state root is not defined on a macOS host by design; pass --root or use the Linux guest path\"}\n",
    );
}

/// MAC-4（#5437）: vm 用ディレクトリ（`<状態ルート>/@vm-keeper-vm/<ID の sha256 の先頭 16 桁>`）が在っても、
/// plugin の無い macOS の create（`--isolation vm` を含む）・start・kill・stop・state・delete は plugin の解決で
/// 止まり（5）、vm 用ディレクトリを作らず、在るものに触れない。vm 経路の一巡・経路の混在の拒否・後始末は
/// `keeper_relay` の単体試験が偽の保持役で照合する。
#[cfg(target_os = "macos")]
#[test]
fn mac4_5437_vm_dir_is_kept_when_plugin_is_missing() {
    let tmp = TmpDir::new("vm-dir-noplugin");
    let root = tmp.0.join("state");
    // "c1" の sha256 の先頭 16 桁。
    let dir = root.join("@vm-keeper-vm").join("d0f631ca1ddba8db");
    std::fs::create_dir_all(&dir).expect("mkdir vm dir");
    std::fs::write(dir.join("container-id"), b"c1").expect("write id");
    let root_s = root.to_str().expect("utf8");
    let bundle = tmp.0.join("bundle");
    std::fs::create_dir_all(bundle.join("rootfs")).expect("bundle");
    std::fs::write(
        bundle.join("config.json"),
        r#"{"ociVersion":"1.2.0","root":{"path":"rootfs","readonly":true},"process":{"user":{"uid":0,"gid":0},"args":["/bin/true"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"}]}}"#,
    )
    .expect("config");
    let b = bundle.to_str().expect("utf8");
    for args in [
        &["--root", root_s, "create", "--bundle", b, "c1"][..],
        &[
            "--root",
            root_s,
            "create",
            "--isolation",
            "vm",
            "--bundle",
            b,
            "c1",
        ],
        &[
            "--root",
            root_s,
            "create",
            "--isolation",
            "vm",
            "--bundle",
            b,
            "c2",
        ],
        &["--root", root_s, "start", "c1"],
        &["--root", root_s, "kill", "c1", "KILL"],
        &["--root", root_s, "stop", "c1"],
        &["--root", root_s, "state", "c1"],
        &["--root", root_s, "delete", "c1"],
        &["--root", root_s, "delete", "--force", "c1"],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(5), "{args:?} {out:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .contains("\"message\":\"platform backend plugin is not installed\""),
            "{args:?} {out:?}"
        );
        assert_eq!(
            std::fs::read(dir.join("container-id")).expect("id kept"),
            b"c1"
        );
        let dirs = std::fs::read_dir(root.join("@vm-keeper-vm")).expect("vm dirs");
        assert_eq!(dirs.count(), 1, "no vm directory is made: {args:?}");
    }
}

/// REPAIR-5・CLI-1・ERR-1（#4785）: ストアの open が戻らなくても、どのコマンドも期限で `TIMEOUT`（7）になる。
///
/// 応答しない FS は権限なしに作れないため、open を試験用の環境変数で戻らない処理に替える。状態ルートに何も
/// 作られないことで、期限切れの後に監査や core の書き込みへ進まないことも確かめる（SEC-4）。
///
/// 名前つきネットワークの利用は、rootful（uid 0、または CLI の隣に特権ランチャーがある）ではストアを開く前に
/// 拒否される。ランチャーの有無は CLI を隔離して揃え、uid 0 では拒否の行を照合する。飛ばすと、開く順が変わって
/// 止まる経路になっても気づけないため。
#[cfg(target_os = "linux")]
#[test]
fn repair5_cli1_4785_stalled_store_open_times_out_in_every_command() {
    let tmp = TmpDir::new("stall-open");
    let dir = isolated_cli_dir("stall-open");
    let cli = dir.join("fandhe-container");
    let images = empty_image_root(&tmp, "images");
    let (root, images) = (tmp.0.join("state"), images.to_str().expect("utf8"));
    let digest = format!("sha256:{}", "a".repeat(64));
    let image_create = [
        "create",
        "--image-root",
        images,
        "--image",
        &digest,
        "--bundle",
        "/b",
        "c1",
    ];
    let pasta_create = [
        "--pasta-path",
        "/usr/bin/pasta",
        "create",
        "--network",
        "n1",
        "--bundle",
        "/b",
        "c1",
    ];
    let cases: &[(&str, &[&str])] = &[
        ("state", &["create", "--bundle", "/b", "c1"]),
        ("state", &["start", "c1"]),
        ("state", &["stop", "c1"]),
        ("state", &["kill", "c1"]),
        ("state", &["delete", "c1"]),
        ("state", &["list"]),
        ("state", &["logs", "c1"]),
        ("state", &["exec", "c1", "/bin/true"]),
        ("state", &["inspect", "c1"]),
        ("state", &["state", "c1"]),
        ("state", &["network", "create", "n1"]),
        ("state", &["network", "rm", "n1"]),
        ("state", &["network", "ls"]),
        ("image", &image_create),
        ("image", &["delete", "--image-root", images, "c1"]),
        ("image", &["image", "ls", "--image-root", images]),
        ("image", &["image", "rm", "--image-root", images, "a:1"]),
        (
            "image",
            &["image", "tag", "--image-root", images, "a:1", "b:1"],
        ),
        ("image", &["image", "prune", "--image-root", images]),
        ("image", &["system", "df", "--image-root", images]),
        ("network", &pasta_create),
        // ここから先は状態ストアが開くので、状態ルートができる。
        ("network", &["network", "create", "n1"]),
        ("network", &["network", "rm", "n1"]),
        ("network", &["network", "ls"]),
    ];
    for (store, args) in cases {
        let (exit, line) = match *args {
            ["--pasta-path", ..] if is_root() => {
                (2, "\"INVALID_ARGUMENT\",\"message\":\"--pasta-path and ")
            }
            _ => (7, "\"TIMEOUT\",\"message\":\""),
        };
        let opens_state = *store == "network" && args[0] == "network";
        let full = [&["--root", root.to_str().expect("utf8")][..], args].concat();
        let out = run_exe_env(
            &cli,
            &full,
            &[("FANDHE_CONTAINER_TEST_STALL_STORE_OPEN", store.as_ref())],
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(exit), "{store} {args:?}: {stderr}");
        let last = stderr.lines().last().unwrap_or_default();
        assert!(
            last.starts_with("{\"level\":\"error\",")
                && last.contains(&format!(",\"code\":{line}")),
            "{store} {args:?}: {stderr}"
        );
        assert!(out.stdout.is_empty(), "{store} {args:?}");
        assert_eq!(root.exists(), opens_state, "{store} {args:?}");
        assert!(!root.join("@audit.log").exists(), "{store} {args:?}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// CLI-1・CRI-7・ERR-1（#5921）: `volume` は `rm <名前>` だけを受ける。使い方の誤りは使い方エラー、管理用の項目やパスを
/// 指す名前は、置き場を開く前に `INVALID_ARGUMENT`。
// Windows はこのコマンドを補助へ中継し、解析はゲスト内の cli が担う（中継の照合は windows_host_relay.rs。#4675）。
#[cfg(not(windows))]
#[test]
fn cli1_cri7_5921_volume_rm_rejects_bad_usage_and_names() {
    for argv in [
        &["volume"][..],
        &["volume", "ls"],
        &["volume", "rm"],
        &["volume", "rm", "a", "b"],
        &["volume", "rm", "--force", "a"],
    ] {
        assert_failure(&run(argv), 2, USAGE_JSON);
    }
    for name in ["@trash-1", "@lock", "..", "a/b"] {
        assert_failure(
            &run(&["--root", "relative", "volume", "rm", "--", name]),
            2,
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INVALID_ARGUMENT\",\"message\":\"invalid volume name\"}\n",
        );
    }
}

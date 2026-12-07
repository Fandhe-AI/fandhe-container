//! Windows ホストの中継（WIN-1・CLI-1・PLUG-11・#4675。設計は docs/design/windows-execution-layout.md 3 節・8 節）。
//!
//! Windows 版の cli は `setup` 以外の既知のサブコマンドを、自分の実行ファイルと同じディレクトリの補助
//! [`HELPER_FILE_NAME`] へ引数ごと渡し、標準入出力は継承し、補助の終了コードをそのまま返す。
//! - 補助のパスは `std::env::current_exe()` の親と固定名だけで決める。`PATH` は探さない（#1539）。
//!   前例は supervisor の `launcher::SUPERVISOR_FILE_NAME`（#1718）
//! - cli 自身は `wsl.exe` を起動せず、読む環境変数は既存の計測の出力先 `FANDHE_CONTAINER_OP_LOG` だけ（#1319）。
//!   platform-windows・plugin-windows には依存しない（`make check-cli-backend-deps`）
//! - 中継 1 回の成否（補助の終了コード 0 か）と所要時間を操作名 [`RELAY_OP`] で計測する。補助が無い・起動できない・
//!   期限切れも失敗として数える（REPAIR-4）
//! - 補助が無い・起動できないときは `FAILED_PRECONDITION`（5）の固定文言で、パスは載せない（ERR-1）
//! - `setup` はホストの前提（WSL2 の導入など）の手順を示すため、中継せず cli がその場で出す（CLI-2）
//! - サブコマンドが無い・不明な起動は中継せず `INVALID_ARGUMENT`（2）にする（補助の有無で終了コードを変えない）
//! - Ctrl+C・Ctrl+Break は補助（#4680）が扱う。cli は受けても終わらず、補助の終了を待ってその終了コードを返す
//!   （ERR-2・#5249）。登録に失敗したら補助を起動せず `INTERNAL`
//! - 終了待ちは [`RELAY_DEADLINE`] まで。過ぎたら補助を止めて `TIMEOUT`（7）
//!
//! 中継の判定と起動は OS に依らない std だけで書き、Windows 以外でも試験する（本番で呼ぶのは Windows だけ）。

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::traits::ErrorCode;

use super::CliExit;
use crate::error::CliError;

/// 中継の計測の操作名（REPAIR-4）。
pub(super) const RELAY_OP: &str = "windows_host_relay";

/// 補助の実行ファイルの固定名（cli と同じディレクトリに置く。plugin-windows の bin）。
pub(super) const HELPER_FILE_NAME: &str = "fandhe-container-windows-host.exe";

pub(super) const MSG_HELPER_NOT_FOUND: &str =
    "windows host helper was not found next to the CLI executable";
pub(super) const MSG_HELPER_NOT_STARTED: &str = "windows host helper could not be started";
pub(super) const MSG_HELPER_ABNORMAL: &str =
    "windows host helper ended without an exit code in 0..=255";
pub(super) const MSG_HELPER_TIMEOUT: &str =
    "windows host helper did not finish before the deadline";
pub(super) const MSG_CTRL_HANDLER: &str = "console control handler could not be installed";

/// 補助の終了を待つ上限（REPAIR-5）。
///
/// 補助の中継の期限の最大（platform-windows の `MAX_RELAY_TIMEOUT`、24 時間）と、補助が期限切れで
/// ゲストを Job Object で回収する時間の余裕 5 分。cli は platform-windows に依存しないため値を写す。
pub(super) const RELAY_DEADLINE: Duration = Duration::from_secs(24 * 60 * 60 + 5 * 60);

/// 終了の確かめの間隔と、止めた補助の回収を待つ上限。
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const REAP_DEADLINE: Duration = Duration::from_secs(5);

/// cli がその場で処理するか。`setup` と、サブコマンドが無い・不明なもの（使い方の誤り。`INVALID_ARGUMENT`〔2〕を
/// 補助の有無に依らず返す）。グローバルオプションの解析の失敗も使い方の誤りとしてホストで返す。
pub(super) fn runs_on_host(args: &[OsString]) -> bool {
    super::parse_global(args.to_vec()).map_or(true, |(_, rest)| {
        match rest
            .first()
            .and_then(|a| a.to_str())
            .map(super::Command::parse)
        {
            None | Some(None) => true,
            Some(Some(c)) => matches!(c, super::Command::Setup),
        }
    })
}

/// 本番の入口: 自分の実行ファイルの隣の補助へ中継する。
#[cfg(windows)]
pub(super) fn relay(args: &[OsString]) -> CliExit {
    // 補助より先に cli が Ctrl+C で終わらないよう、起動前に受け口を足す（ERR-2・#5249）。
    relay_recorded(
        crate::sys::add_console_ctrl_handler,
        std::env::current_exe().ok().as_deref(),
        args,
        RELAY_DEADLINE,
        std::env::var_os(super::create_start::OP_LOG_ENV).as_deref(),
    )
}

/// `install`（受け口の登録）と [`relay_from`] を計測つきで行い、`op_log` へ `export_ops` で追記する。
///
/// 登録に失敗したら補助を起動せず `INTERNAL` を返し、失敗として数える（REPAIR-4）。
pub(super) fn relay_recorded(
    install: impl FnOnce() -> std::io::Result<()>,
    exe: Option<&Path>,
    args: &[OsString],
    deadline: Duration,
    op_log: Option<&OsStr>,
) -> CliExit {
    let started = Instant::now();
    let recorder = OpRecorder::new();
    let exit = match install() {
        Ok(()) => relay_from(exe, args, deadline),
        Err(_) => CliExit::Error(CliError::new(ErrorCode::Internal, MSG_CTRL_HANDLER)),
    };
    super::list_logs::record_op(&recorder, RELAY_OP, exit.exit_code() == 0, started);
    super::create_start::export_ops(&recorder, op_log);
    exit
}

/// 補助のパス（`exe` の親 + 固定名）。親が絶対パスでなければ `None`。
pub(super) fn helper_path(exe: &Path) -> Option<PathBuf> {
    match exe.parent() {
        Some(dir) if dir.is_absolute() => Some(dir.join(HELPER_FILE_NAME)),
        _ => None,
    }
}

/// `exe` を cli の実行ファイルとみなして中継する（試験の入口）。絶対パスで起動するので `PATH` は使われない。
///
/// `deadline` を過ぎたら補助を kill し、回収を [`REAP_DEADLINE`] まで待って `TIMEOUT` を返す。
pub(super) fn relay_from(exe: Option<&Path>, args: &[OsString], deadline: Duration) -> CliExit {
    let Some(helper) = exe.and_then(helper_path) else {
        return failed(MSG_HELPER_NOT_FOUND);
    };
    let mut child = match std::process::Command::new(&helper).args(args).spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return failed(MSG_HELPER_NOT_FOUND);
        }
        Err(_) => return failed(MSG_HELPER_NOT_STARTED),
    };
    let limit = Instant::now() + deadline;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < limit => std::thread::sleep(POLL_INTERVAL),
            Ok(None) => {
                kill_and_reap_bounded(&mut child);
                return CliExit::Error(CliError::new(ErrorCode::Timeout, MSG_HELPER_TIMEOUT));
            }
            Err(_) => {
                kill_and_reap_bounded(&mut child);
                return CliExit::Error(CliError::new(ErrorCode::Unavailable, MSG_HELPER_ABNORMAL));
            }
        }
    };
    match status.code().and_then(|c| u8::try_from(c).ok()) {
        Some(code) => CliExit::Executed(code),
        None => CliExit::Error(CliError::new(ErrorCode::Unavailable, MSG_HELPER_ABNORMAL)),
    }
}

/// 補助を kill し、回収を [`REAP_DEADLINE`] まで待つ（回収できなくても戻る）。
fn kill_and_reap_bounded(child: &mut std::process::Child) {
    let _ = child.kill();
    let limit = Instant::now() + REAP_DEADLINE;
    while matches!(child.try_wait(), Ok(None)) && Instant::now() < limit {
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn failed(message: &str) -> CliExit {
    CliExit::Error(CliError::new(ErrorCode::FailedPrecondition, message))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    fn stderr_line(exit: &CliExit) -> String {
        let mut buf = Vec::new();
        exit.write_stderr(&mut buf).expect("write");
        String::from_utf8(buf).expect("utf-8")
    }

    fn tmp(tag: &str) -> crate::test_root::TestRoot {
        crate::test_root::test_root("fc-cli-win-host", tag)
    }

    /// WIN-1・#4675: 補助のパスは cli の実行ファイルの親 + 固定名。親の無い・相対のパスは `None`。
    #[test]
    fn win1_4675_helper_path_is_sibling_with_fixed_name() {
        let tmp = tmp("path");
        let exe = tmp.join("fandhe-container.exe");
        assert_eq!(
            helper_path(&exe),
            Some(tmp.join("fandhe-container-windows-host.exe"))
        );
        assert_eq!(helper_path(Path::new("fandhe-container.exe")), None);
        assert_eq!(helper_path(Path::new("rel/fandhe-container.exe")), None);
    }

    /// WIN-1・ERR-1・#4675: 補助が無ければ `FAILED_PRECONDITION`（5）と固定文言。パスは載せない。
    #[test]
    fn win1_4675_missing_helper_is_failed_precondition() {
        let tmp = tmp("missing");
        for exit in [
            relay_from(
                Some(&tmp.join("fandhe-container.exe")),
                &os(&["list"]),
                RELAY_DEADLINE,
            ),
            relay_from(None, &os(&["list"]), RELAY_DEADLINE),
        ] {
            assert_eq!(exit.exit_code(), 5);
            assert_eq!(exit.code(), Some("FAILED_PRECONDITION"));
            assert_eq!(
                stderr_line(&exit),
                "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"windows host helper was not found next to the CLI executable\"}\n"
            );
        }
    }

    /// CLI-2・#4675: `setup` と使い方の誤りはホストで出す。グローバルオプションの後でも同じで、ほかは中継する。
    #[test]
    fn cli2_4675_setup_and_usage_errors_run_on_host() {
        assert!(runs_on_host(&os(&["setup"])));
        assert!(runs_on_host(&os(&["--root", "/var/x", "setup"])));
        // 使い方の誤り（サブコマンドなし・不明）もホストで `INVALID_ARGUMENT` にする。
        for args in [
            os(&[]),
            os(&["--root", "/var/x"]),
            os(&["no-such-command"]),
            os(&["--no-such-option", "setup"]),
            os(&["--root"]),
            os(&["--pasta-path", "/a", "--pasta-path", "/b", "list"]),
        ] {
            assert!(runs_on_host(&args), "{args:?}");
        }
        for args in [os(&["list"]), os(&["doctor"]), os(&["create", "setup"])] {
            assert!(!runs_on_host(&args), "{args:?}");
        }
    }

    /// WIN-1・#4675（unix で補助を `/bin/sh` への symlink で模す）: 引数をそのまま渡し、終了コードをそのまま返す。
    #[cfg(unix)]
    #[test]
    fn win1_4675_relays_args_and_exit_code() {
        let tmp = tmp("relay");
        // symlink は書き込み用の fd を開かないため、並列試験の fork と重なっても ETXTBSY にならない。
        std::os::unix::fs::symlink("/bin/sh", tmp.join(HELPER_FILE_NAME)).expect("symlink");
        let out = tmp.join("args");
        let script = format!(
            "printf '%s\\n' \"$@\" > '{}'; exit 42",
            out.to_str().expect("utf-8")
        );
        let args = os(&["-c", &script, "sh", "list", "--root", "/a b", "*"]);
        let exit = relay_from(
            Some(&tmp.join("fandhe-container.exe")),
            &args,
            RELAY_DEADLINE,
        );
        assert_eq!(exit.exit_code(), 42);
        assert_eq!(exit.code(), None);
        assert_eq!(stderr_line(&exit), "");
        assert_eq!(
            std::fs::read_to_string(&out).expect("args"),
            "list\n--root\n/a b\n*\n"
        );
    }

    /// 子として起動されたときに印のファイルの場所を受け取る環境変数（試験専用）。
    #[cfg(unix)]
    const CHILD_ENV: &str = "FANDHE_CONTAINER_TEST_4675_MARKER";

    /// PLUG-11・#4675: `PATH` に同名の補助を置いても、cli の隣に無ければ起動せず `FAILED_PRECONDITION`。
    /// 環境を書き換えないよう、`PATH` を偽物のディレクトリにした子の試験バイナリで本体を回す。
    #[cfg(unix)]
    #[test]
    fn plug11_4675_does_not_search_path_for_helper() {
        if let Some(marker) = std::env::var_os(CHILD_ENV) {
            let empty = tmp("empty");
            let exit = relay_from(
                Some(&empty.join("fandhe-container.exe")),
                &os(&[
                    "-c",
                    &format!("touch '{}'", marker.to_str().expect("utf-8")),
                ]),
                RELAY_DEADLINE,
            );
            assert_eq!(exit.code(), Some("FAILED_PRECONDITION"));
            return;
        }
        let tmp = tmp("path");
        let decoy = tmp.join("decoy");
        std::fs::create_dir_all(&decoy).expect("mkdir");
        std::os::unix::fs::symlink("/bin/sh", decoy.join(HELPER_FILE_NAME)).expect("symlink");
        let marker = tmp.join("decoy-ran");
        let out = std::process::Command::new(std::env::current_exe().expect("exe"))
            .args([
                "--exact",
                "commands::windows_host::tests::plug11_4675_does_not_search_path_for_helper",
                "--test-threads=1",
            ])
            .env("PATH", &decoy)
            .env(CHILD_ENV, &marker)
            .output()
            .expect("child");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{stdout}");
        assert!(stdout.contains("test result: ok. 1 passed;"), "{stdout}");
        assert!(!marker.exists());
        // 対照: 同じ偽物を cli の隣として指せば起動される（印の検査が効くこと）。
        let exit = relay_from(
            Some(&decoy.join("fandhe-container.exe")),
            &os(&[
                "-c",
                &format!("touch '{}'", marker.to_str().expect("utf-8")),
            ]),
            RELAY_DEADLINE,
        );
        assert_eq!(exit.exit_code(), 0);
        assert!(marker.exists());
    }

    /// REPAIR-5・#4675: 補助が期限までに終わらなければ止めて `TIMEOUT`（7）と固定文言。補助は残らない。
    #[cfg(unix)]
    #[test]
    fn repair5_4675_helper_past_deadline_is_killed_with_timeout() {
        let tmp = tmp("deadline");
        std::os::unix::fs::symlink("/bin/sh", tmp.join(HELPER_FILE_NAME)).expect("symlink");
        let pid_file = tmp.join("pid");
        let script = format!(
            "echo $$ > '{}'; exec sleep 600",
            pid_file.to_str().expect("utf-8")
        );
        let started = Instant::now();
        let exit = relay_from(
            Some(&tmp.join("fandhe-container.exe")),
            &os(&["-c", &script]),
            Duration::from_secs(1),
        );
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(exit.exit_code(), 7);
        assert_eq!(
            stderr_line(&exit),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"TIMEOUT\",\"message\":\"windows host helper did not finish before the deadline\"}\n"
        );
        // 回収済みの pid には `kill -0` が失敗する（ゾンビも残らない）。
        let pid = std::fs::read_to_string(&pid_file).expect("pid");
        let alive = std::process::Command::new("kill")
            .args(["-0", pid.trim()])
            .stderr(std::process::Stdio::null())
            .status()
            .expect("kill -0")
            .success();
        assert!(!alive, "helper {pid} is still alive");
    }

    /// REPAIR-5・#4675: 外側の期限は補助の中継の最大（24 時間）より長い。
    #[test]
    fn repair5_4675_relay_deadline_exceeds_helper_maximum() {
        assert_eq!(RELAY_DEADLINE, Duration::from_secs(86_700));
    }

    /// REPAIR-4・#4675: 中継の成否と所要時間を `windows_host_relay` で 1 組ずつ追記する。補助が無い失敗も数える。
    #[cfg(unix)]
    #[test]
    fn repair4_4675_relay_records_op_stats() {
        let tmp = tmp("oplog");
        let log = tmp.join("ops.jsonl");
        let exe = tmp.join("fandhe-container.exe");
        let exit = relay_recorded(
            || Ok(()),
            Some(&exe),
            &os(&["list"]),
            RELAY_DEADLINE,
            Some(log.as_os_str()),
        );
        assert_eq!(exit.exit_code(), 5);
        std::os::unix::fs::symlink("/bin/sh", tmp.join(HELPER_FILE_NAME)).expect("symlink");
        for (script, want) in [("exit 0", 0), ("exit 42", 42)] {
            let exit = relay_recorded(
                || Ok(()),
                Some(&exe),
                &os(&["-c", script]),
                RELAY_DEADLINE,
                Some(log.as_os_str()),
            );
            assert_eq!(exit.exit_code(), want);
        }
        let text = std::fs::read_to_string(&log).expect("op log");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 6, "{text}");
        let meta = "{\"event\":\"op_stats_meta\",\"ops\":1,\"dropped_records\":0}";
        for (i, (success, failure)) in [(0, 1), (1, 0), (0, 1)].into_iter().enumerate() {
            let prefix = format!(
                "{{\"event\":\"op_stats\",\"op\":\"windows_host_relay\",\"success\":{success},\"failure\":{failure},\"count\":1,\"min_us\":"
            );
            assert!(lines[2 * i].starts_with(&prefix), "{text}");
            assert_eq!(lines[2 * i + 1], meta, "{text}");
        }
    }

    /// REPAIR-4・ERR-2・#5249: 受け口の登録に失敗しても、補助を起動せず `INTERNAL` で失敗 1 件を追記する。
    #[test]
    fn repair4_5249_ctrl_handler_failure_records_op_stats() {
        let tmp = tmp("ctrl-fail");
        let log = tmp.join("ops.jsonl");
        let exit = relay_recorded(
            || Err(std::io::Error::other("injected")),
            Some(&tmp.join("fandhe-container.exe")),
            &os(&["list"]),
            RELAY_DEADLINE,
            Some(log.as_os_str()),
        );
        assert_eq!(exit.exit_code(), 1);
        assert_eq!(
            stderr_line(&exit),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INTERNAL\",\"message\":\"console control handler could not be installed\"}\n"
        );
        let text = std::fs::read_to_string(&log).expect("op log");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(
            lines[0].starts_with(
                "{\"event\":\"op_stats\",\"op\":\"windows_host_relay\",\"success\":0,\"failure\":1,\"count\":1,\"min_us\":"
            ),
            "{text}"
        );
        assert_eq!(
            lines[1], "{\"event\":\"op_stats_meta\",\"ops\":1,\"dropped_records\":0}",
            "{text}"
        );
    }

    /// WIN-1・ERR-1・#4675: 起動できない補助（実行権限なし）は `FAILED_PRECONDITION`（5）と固定文言。
    #[cfg(unix)]
    #[test]
    fn win1_4675_unstartable_helper_is_failed_precondition() {
        let tmp = tmp("noexec");
        std::fs::write(tmp.join(HELPER_FILE_NAME), b"#!/bin/sh\nexit 0\n").expect("write");
        let exit = relay_from(
            Some(&tmp.join("fandhe-container.exe")),
            &os(&["list"]),
            RELAY_DEADLINE,
        );
        assert_eq!(exit.exit_code(), 5);
        assert_eq!(
            stderr_line(&exit),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"windows host helper could not be started\"}\n"
        );
    }

    /// WIN-1・#4675: 終了コードの無い終了（シグナル）は `UNAVAILABLE` と固定文言。
    #[cfg(unix)]
    #[test]
    fn win1_4675_helper_without_exit_code_is_unavailable() {
        let tmp = tmp("signal");
        std::os::unix::fs::symlink("/bin/sh", tmp.join(HELPER_FILE_NAME)).expect("symlink");
        let exit = relay_from(
            Some(&tmp.join("fandhe-container.exe")),
            &os(&["-c", "kill -9 $$"]),
            RELAY_DEADLINE,
        );
        assert_eq!(exit.code(), Some("UNAVAILABLE"));
        assert_eq!(
            stderr_line(&exit),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"UNAVAILABLE\",\"message\":\"windows host helper ended without an exit code in 0..=255\"}\n"
        );
    }
}

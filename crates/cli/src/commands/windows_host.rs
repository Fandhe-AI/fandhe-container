//! Windows ホストの中継（WIN-1・CLI-1・PLUG-11・#4675。設計は docs/design/windows-execution-layout.md 3 節・8 節）。
//!
//! Windows 版の cli は `setup` 以外のサブコマンドを、自分の実行ファイルと同じディレクトリの補助
//! [`HELPER_FILE_NAME`] へ引数ごと渡し、標準入出力は継承し、補助の終了コードをそのまま返す。
//! - 補助のパスは `std::env::current_exe()` の親と固定名だけで決める。`PATH` は探さない（#1539）。
//!   前例は supervisor の `launcher::SUPERVISOR_FILE_NAME`（#1718）
//! - cli 自身は `wsl.exe` を起動せず、Windows ホスト用の環境変数も読まない（#1319）。platform-windows・
//!   plugin-windows には依存しない（`make check-cli-backend-deps`）
//! - 補助が無い・起動できないときは `FAILED_PRECONDITION`（5）の固定文言で、パスは載せない（ERR-1）
//! - `setup` はホストの前提（WSL2 の導入など）の手順を示すため、中継せず cli がその場で出す（CLI-2）
//! - Ctrl+C の扱いは補助側（#4680）で、cli 側は既定のまま
//!
//! 中継の判定と起動は OS に依らない std だけで書き、Windows 以外でも試験する（本番で呼ぶのは Windows だけ）。

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use fandhe_container_core::traits::ErrorCode;

use super::CliExit;
use crate::error::CliError;

/// 補助の実行ファイルの固定名（cli と同じディレクトリに置く。plugin-windows の bin）。
pub(super) const HELPER_FILE_NAME: &str = "fandhe-container-windows-host.exe";

pub(super) const MSG_HELPER_NOT_FOUND: &str =
    "windows host helper was not found next to the CLI executable";
pub(super) const MSG_HELPER_NOT_STARTED: &str = "windows host helper could not be started";
pub(super) const MSG_HELPER_ABNORMAL: &str =
    "windows host helper ended without an exit code in 0..=255";

/// cli がその場で処理するか（`setup` だけ）。グローバルオプションの解析に失敗したものは中継し、補助とゲストに任せる。
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn runs_on_host(args: &[OsString]) -> bool {
    super::parse_global(args.to_vec()).is_ok_and(|(_, rest)| {
        rest.first()
            .and_then(|a| a.to_str())
            .and_then(super::Command::parse)
            .is_some_and(|c| matches!(c, super::Command::Setup))
    })
}

/// 本番の入口: 自分の実行ファイルの隣の補助へ中継する。
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn relay(args: &[OsString]) -> CliExit {
    relay_from(std::env::current_exe().ok().as_deref(), args)
}

/// 補助のパス（`exe` の親 + 固定名）。親が絶対パスでなければ `None`。
pub(super) fn helper_path(exe: &Path) -> Option<PathBuf> {
    match exe.parent() {
        Some(dir) if dir.is_absolute() => Some(dir.join(HELPER_FILE_NAME)),
        _ => None,
    }
}

/// `exe` を cli の実行ファイルとみなして中継する（試験の入口）。絶対パスで起動するので `PATH` は使われない。
pub(super) fn relay_from(exe: Option<&Path>, args: &[OsString]) -> CliExit {
    let Some(helper) = exe.and_then(helper_path) else {
        return failed(MSG_HELPER_NOT_FOUND);
    };
    match std::process::Command::new(&helper).args(args).status() {
        Ok(status) => match status.code().and_then(|c| u8::try_from(c).ok()) {
            Some(code) => CliExit::Executed(code),
            None => CliExit::Error(CliError::new(ErrorCode::Unavailable, MSG_HELPER_ABNORMAL)),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => failed(MSG_HELPER_NOT_FOUND),
        Err(_) => failed(MSG_HELPER_NOT_STARTED),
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
            relay_from(Some(&tmp.join("fandhe-container.exe")), &os(&["list"])),
            relay_from(None, &os(&["list"])),
        ] {
            assert_eq!(exit.exit_code(), 5);
            assert_eq!(exit.code(), Some("FAILED_PRECONDITION"));
            assert_eq!(
                stderr_line(&exit),
                "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"windows host helper was not found next to the CLI executable\"}\n"
            );
        }
    }

    /// CLI-2・#4675: `setup` だけはホストで出す。グローバルオプションの後の `setup` も同じで、ほかは中継する。
    #[test]
    fn cli2_4675_only_setup_runs_on_host() {
        assert!(runs_on_host(&os(&["setup"])));
        assert!(runs_on_host(&os(&["--root", "/var/x", "setup"])));
        for args in [
            os(&[]),
            os(&["list"]),
            os(&["doctor"]),
            os(&["create", "setup"]),
            os(&["--no-such-option", "setup"]),
        ] {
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
        let exit = relay_from(Some(&tmp.join("fandhe-container.exe")), &args);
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
        );
        assert_eq!(exit.exit_code(), 0);
        assert!(marker.exists());
    }
}

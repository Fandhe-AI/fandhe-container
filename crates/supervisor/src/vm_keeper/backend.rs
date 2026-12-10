//! 保持役が常駐させる plugin-macos（[`PluginVm`]。MAC-4・PLUG-1・PLUG-7・SEC-4）。
//!
//! 配置・期限・喪失の扱いの正は `docs/design/macos-shared-vm.md` の「#2281 ② の記録」。共有ルート・コンソールログ・
//! 監査の状態ルートは保持役の配置ディレクトリ直下の固定名で、外から受け取らない。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fandhe_container_core::audit_log::FileAuditSink;
use fandhe_container_core::observability::{OpRecorder, encode_op_stats_line};
use fandhe_container_core::plugin_backend::{
    BackendKind, BackendLaunchArgs, BackendOpenOptions, BackendRuntime, open_backend_resident,
    open_peer_audit_relay,
};
use fandhe_container_core::plugin_discovery::DiscoveryOptions;
use fandhe_container_core::traits::{ErrorCode, TraitError};
use fandhe_container_plugin::{PluginStderr, PluginTermination, RuntimeRequest, RuntimeResponse};

use super::{VmLifecycle, VmStopOutcome};

/// 共有ルート（virtiofs で VM へ見せる）・コンソールログ・監査の状態ルートの名前（VM 名は固定の `default`）。
pub(crate) const SHARE_DIR_NAME: &str = "vm-default-share";
pub(crate) const CONSOLE_DIR_NAME: &str = "vm-default-console";
pub(crate) const STATE_DIR_NAME: &str = "vm-default-state";

/// plugin-macos を常駐の子として持つ本番の [`VmLifecycle`]。
#[derive(Debug)]
pub struct PluginVm {
    dir: PathBuf,
    runtime: Option<BackendRuntime>,
    /// 入口の操作統計（信頼性検証・起動・往復）。起動の失敗時と停止時にログへ出す（REPAIR-4）。
    recorder: Arc<OpRecorder>,
}

impl PluginVm {
    /// 配置ディレクトリ `dir`（検証済みの `RuntimeDir`）を使う。起動は [`VmLifecycle::start`] で行う。
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            runtime: None,
            recorder: Arc::new(OpRecorder::new()),
        }
    }

    /// 操作統計を 1 操作 1 行の `op_stats` で保持役のログへ出す（待たない出力経路）。
    fn emit_ops(&self) {
        for stats in self.recorder.snapshot() {
            if let Ok(line) = encode_op_stats_line(&stats) {
                let _ = crate::stderr_sink::stderr().emit(line);
            }
        }
    }
}

/// 発見の警告の行数だけを数える書き込み先（内容は保持しない。警告はパスを含みうるため出さない）。
#[derive(Debug, Default)]
struct LineCount(u64);

impl std::io::Write for LineCount {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let lines = buf.iter().filter(|b| **b == b'\n').count();
        self.0 = self
            .0
            .saturating_add(u64::try_from(lines).unwrap_or(u64::MAX));
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// 子の終了状況と stderr の量を 1 行で出す（stderr は untrusted のため本文は出さない。REPAIR-4）。
///
/// - level: 終了コード 0 の終了だけ `info`、それ以外（kill・非 0・停止の失敗）は `warn`
/// - 停止の失敗では `code` に構造化エラーのコードを出す。終了状況を取れなければ `termination` は `shutdown_failed`、
///   stderr を取れなければ量を `null` で出す
fn log_backend_exit(
    termination: Option<PluginTermination>,
    code: Option<ErrorCode>,
    stderr: Option<&PluginStderr>,
) {
    let line = backend_exit_line(termination, code, stderr);
    let _ = crate::stderr_sink::stderr().emit(line.into_bytes());
}

/// [`log_backend_exit`] の 1 行（改行つき）。
fn backend_exit_line(
    termination: Option<PluginTermination>,
    code: Option<ErrorCode>,
    stderr: Option<&PluginStderr>,
) -> String {
    let (kind, exit_code) = match termination {
        Some(PluginTermination::Exited { code: Some(c) }) => ("exited", c.to_string()),
        Some(PluginTermination::Exited { code: None }) => ("exited", "null".to_owned()),
        Some(PluginTermination::Killed) => ("killed", "null".to_owned()),
        Some(PluginTermination::Unreaped) => ("unreaped", "null".to_owned()),
        Some(PluginTermination::GroupKillFailed) => ("group_kill_failed", "null".to_owned()),
        Some(_) => ("other", "null".to_owned()),
        None => ("shutdown_failed", "null".to_owned()),
    };
    let level = match (termination, code) {
        (Some(PluginTermination::Exited { code: Some(0) }), None) => "info",
        _ => "warn",
    };
    let code = code.map_or_else(|| "null".to_owned(), |c| format!("\"{}\"", c.as_str()));
    let (bytes, truncated) = stderr.map_or_else(
        || ("null".to_owned(), "null".to_owned()),
        |s| (s.total_bytes().to_string(), s.is_truncated().to_string()),
    );
    format!(
        "{{\"level\":\"{level}\",\"event\":\"vm_keeper_backend_exit\",\"termination\":\"{kind}\",\"exit_code\":{exit_code},\"code\":{code},\"stderr_bytes\":{bytes},\"stderr_truncated\":{truncated}}}\n"
    )
}

/// 終了の結果を停止の結果へ写す（0 で終われば `Stopped`、回収済み・起動前は `NoVm`）。
///
/// - エラー: それ以外（期限での kill を含む）は `Internal`。保持役は後片付けの後に非 0 で終わる
fn stop_outcome(termination: Option<PluginTermination>) -> Result<VmStopOutcome, TraitError> {
    match termination {
        Some(PluginTermination::Exited { code: Some(0) }) => Ok(VmStopOutcome::Stopped),
        None => Ok(VmStopOutcome::NoVm),
        Some(_) => Err(TraitError::new(
            ErrorCode::Internal,
            "backend vm did not stop cleanly",
        )),
    }
}

/// `dir` 直下に 0700 のディレクトリを作る（既存は可。symlink・ディレクトリ以外は `FailedPrecondition`）。
fn ensure_private_dir(dir: &Path, name: &str) -> Result<PathBuf, TraitError> {
    use std::os::unix::fs::DirBuilderExt as _;
    let path = dir.join(name);
    match std::fs::DirBuilder::new().mode(0o700).create(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => {
            return Err(TraitError::new(
                ErrorCode::Internal,
                "vm keeper could not create a backend directory",
            ));
        }
    }
    match std::fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_dir() => Ok(path),
        _ => Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "vm keeper backend directory is not a plain directory",
        )),
    }
}

impl VmLifecycle for PluginVm {
    /// 単一スレッドのうちに呼ぶ（監査の中継と信頼性検証の記録は fork する）。失敗は入口の固定文言とコードで返す。
    fn start(&mut self) -> Result<(), TraitError> {
        let share = ensure_private_dir(&self.dir, SHARE_DIR_NAME)?;
        let console = ensure_private_dir(&self.dir, CONSOLE_DIR_NAME)?;
        let state = self.dir.join(STATE_DIR_NAME);
        let launch_args = BackendLaunchArgs::macos(&share, &console)?;
        // 信頼性検証の拒否の記録先を作れなければ起動しない（拒否を記録できないまま plugin を動かさない。SEC-4）。
        let sink = FileAuditSink::open_in_state_root(Some(state.clone()))?;
        let peer_audit = open_peer_audit_relay(Some(state));
        let mut warnings = LineCount::default();
        let opened = open_backend_resident(
            BackendKind::Macos,
            BackendOpenOptions {
                discovery: DiscoveryOptions::default(),
                warnings: &mut warnings,
                sink: &sink,
                peer_audit,
                recorder: Arc::clone(&self.recorder),
                launch_args,
            },
        );
        if warnings.0 > 0 {
            let line = format!(
                "{{\"level\":\"warn\",\"event\":\"vm_keeper\",\"message\":\"plugin discovery reported warnings\",\"warnings\":{}}}\n",
                warnings.0
            );
            let _ = crate::stderr_sink::stderr().emit(line.into_bytes());
        }
        match opened {
            Ok(runtime) => {
                self.runtime = Some(runtime);
                Ok(())
            }
            Err(e) => {
                self.emit_ops();
                Err(TraitError::new(e.code(), e.to_string()))
            }
        }
    }

    /// 死活確認を 1 往復させる（期限は常駐の `RpcTimeout` 10 秒）。起動前は `Unavailable`。
    fn check(&mut self) -> Result<(), TraitError> {
        match &self.runtime {
            Some(runtime) => runtime.ping(),
            None => Err(TraitError::new(
                ErrorCode::Unavailable,
                super::protocol::MSG_BACKEND_NOT_RUNNING,
            )),
        }
    }

    /// 要求を常駐の plugin へ 1 往復させる（期限は常駐の `RpcTimeout` 10 秒）。起動前・停止後は `Unavailable`。
    fn relay(&mut self, request: RuntimeRequest) -> Result<RuntimeResponse, TraitError> {
        match &self.runtime {
            Some(runtime) => runtime.relay(request),
            None => Err(TraitError::new(
                ErrorCode::Unavailable,
                super::protocol::MSG_BACKEND_NOT_RUNNING,
            )),
        }
    }

    /// EOF を送って子の終了を待つ。結果の写し方は `stop_outcome`。終了状況と操作統計をログへ出す。
    ///
    /// - エラー: 終了待ち・回収の失敗（非 0 の終了を含む）は core の写像のまま、kill での終了は `Internal`
    ///
    /// `deadline` は使わない: 待ちは core の `PLUGIN_EXIT_TIMEOUT`（5 秒）と kill 後の回収で有界で、
    /// 保持役の停止期限（30 秒）より短い。
    fn stop(&mut self, _deadline: Duration) -> Result<VmStopOutcome, TraitError> {
        let Some(runtime) = self.runtime.take() else {
            return Ok(VmStopOutcome::NoVm);
        };
        let shutdown = runtime.shutdown();
        self.emit_ops();
        match shutdown {
            Ok(Some(s)) => {
                log_backend_exit(Some(s.termination()), None, Some(s.stderr()));
                stop_outcome(Some(s.termination()))
            }
            Ok(None) => stop_outcome(None),
            Err(e) => {
                log_backend_exit(e.termination(), Some(e.error().code()), e.stderr());
                Err(e.into_error())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 停止の失敗は `warn` で、終了コードを失わない。0 の終了だけ `info`（MAC-4・REPAIR-4）。
    #[test]
    fn mac4_backend_exit_line_keeps_termination_and_warns_on_failure() {
        let failed = backend_exit_line(
            Some(PluginTermination::Exited { code: Some(3) }),
            Some(ErrorCode::Unavailable),
            None,
        );
        assert_eq!(
            failed,
            "{\"level\":\"warn\",\"event\":\"vm_keeper_backend_exit\",\"termination\":\"exited\",\"exit_code\":3,\"code\":\"UNAVAILABLE\",\"stderr_bytes\":null,\"stderr_truncated\":null}\n"
        );
        let killed = backend_exit_line(Some(PluginTermination::Killed), None, None);
        assert!(killed.starts_with("{\"level\":\"warn\","), "{killed}");
        let lost = backend_exit_line(None, Some(ErrorCode::Unavailable), None);
        assert!(lost.starts_with("{\"level\":\"warn\","), "{lost}");
        assert!(
            lost.contains("\"termination\":\"shutdown_failed\""),
            "{lost}"
        );
        let clean = backend_exit_line(
            Some(PluginTermination::Exited { code: Some(0) }),
            None,
            None,
        );
        assert!(clean.starts_with("{\"level\":\"info\","), "{clean}");
    }

    /// 既存のディレクトリは受け、symlink とファイルは拒む（MAC-4）。
    #[test]
    fn mac4_ensure_private_dir_accepts_only_plain_directories() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = crate::test_root::test_root("fandhe-vm-keeper-backend", "dirs");
        let d = root.to_path_buf();
        let made = ensure_private_dir(&d, "a").expect("create");
        let mode = std::fs::metadata(&made).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        assert_eq!(ensure_private_dir(&d, "a").expect("again"), made);
        std::fs::write(d.join("f"), b"x").expect("file");
        std::os::unix::fs::symlink(&made, d.join("l")).expect("symlink");
        for name in ["f", "l"] {
            let e = ensure_private_dir(&d, name).expect_err("not a plain directory");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        }
    }

    /// 停止の結果の写し方を全分岐で固定する（MAC-4）。
    #[test]
    fn mac4_stop_outcome_maps_each_termination() {
        let exited = |code| Some(PluginTermination::Exited { code });
        assert_eq!(
            stop_outcome(exited(Some(0))).expect("0"),
            VmStopOutcome::Stopped
        );
        assert_eq!(stop_outcome(None).expect("none"), VmStopOutcome::NoVm);
        for t in [
            exited(Some(1)),
            exited(None),
            Some(PluginTermination::Killed),
        ] {
            assert_eq!(
                stop_outcome(t).expect_err("not clean").code(),
                ErrorCode::Internal
            );
        }
    }

    /// 発見の警告は行数だけを数える（MAC-4・REPAIR-4）。
    #[test]
    fn mac4_line_count_counts_newlines_only() {
        use std::io::Write as _;
        let mut c = LineCount::default();
        c.write_all(b"a\nb\n").expect("write");
        c.write_all(b"partial").expect("write");
        assert_eq!(c.0, 2);
    }

    #[test]
    fn mac4_plugin_vm_without_start_has_no_vm() {
        let mut vm = PluginVm::new(Path::new("/nonexistent-fandhe-vm-keeper"));
        assert_eq!(
            vm.check().expect_err("not started").code(),
            ErrorCode::Unavailable
        );
        assert_eq!(
            vm.relay(RuntimeRequest::Ping)
                .expect_err("not started")
                .code(),
            ErrorCode::Unavailable
        );
        assert_eq!(
            vm.stop(Duration::from_secs(1)).expect("stop"),
            VmStopOutcome::NoVm
        );
    }
}

//! Windows ホストの起動役 `fandhe-container-windows-host` の補助（plugin 境界の外。PLUG-1・WIN-1・#2230 の D2）。
//!
//! 今あるのは platform-windows の計測・警告を stderr へ 1 行 JSON で出す記録先だけ（REPAIR-4・WIN-2）。
//! - 未実装（REPAIR-3）: ゲスト内の CLI への中継と終了コードの写し（#4674）、共有の準備・解除（#4679）

use std::io::Write;

use fandhe_container_platform_windows::instrument::{
    WinOpOutcome, WinOpRecorder, WinOpSample, WinWarning,
};

/// 操作サンプルの JSON 1 行を組み立てる（列挙名・固定文言・数値のみ）。
pub fn op_line(sample: &WinOpSample) -> String {
    let outcome = match sample.outcome() {
        WinOpOutcome::Success => "success",
        WinOpOutcome::Failure => "failure",
        _ => "unknown",
    };
    format!(
        "{{\"event\":\"win.op\",\"kind\":\"{}\",\"outcome\":\"{outcome}\",\"latency_us\":{}}}",
        sample.kind().as_str(),
        sample.latency().as_micros()
    )
}

/// 警告の JSON 1 行を組み立てる（`level: warn`。固定文言のみ）。
pub fn warning_line(w: &WinWarning) -> String {
    format!(
        "{{\"level\":\"warn\",\"event\":\"win.warning\",\"code\":\"{}\",\"message\":\"{}\"}}",
        w.code().as_str(),
        w.message()
    )
}

/// stderr へ 1 行書く。書き込みの失敗は無視し、panic しない。
///
/// 記録先がマウント準備・解除の途中で panic すると、準備済みマウントの所有情報を失うため（WIN-2）。
pub fn stderr_line(line: &str) {
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}

/// platform-windows の計測・警告を stderr へ 1 行 JSON で出す記録先。有界時間・非 panic の契約を満たす。
#[derive(Debug, Default, Clone, Copy)]
pub struct StderrJsonRecorder;

impl WinOpRecorder for StderrJsonRecorder {
    fn record_win_op(&self, sample: &WinOpSample) {
        stderr_line(&op_line(sample));
    }

    fn record_win_warning(&self, warning: &WinWarning) {
        stderr_line(&warning_line(warning));
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use fandhe_container_platform_windows::instrument::{WinOpKind, WinWarningCode};

    use super::*;

    #[test]
    fn task116_3_repair4_recorder_lines_are_stable() {
        let sample = WinOpSample::new(
            WinOpKind::Wsl2MountShared,
            WinOpOutcome::Success,
            Duration::from_micros(1500),
        );
        assert_eq!(
            op_line(&sample),
            "{\"event\":\"win.op\",\"kind\":\"wsl2.mount_shared\",\"outcome\":\"success\",\"latency_us\":1500}"
        );
        let w = WinWarning::new(WinWarningCode::VirtiofsNotEnabled);
        let line = warning_line(&w);
        assert!(line.starts_with(
            "{\"level\":\"warn\",\"event\":\"win.warning\",\"code\":\"VIRTIOFS_NOT_ENABLED\",\"message\":\""
        ));
        assert!(line.ends_with("\"}"));
    }
}

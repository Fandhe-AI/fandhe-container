//! 制御チャネルの監査と計測（Linux。SEC-4・REPAIR-4・SUP-1・SEC-1・#2058）。
//!
//! サーバ（[`super::server`]）が認証境界の拒否と各要求の結果を渡す先。
//!
//! - **監査**（SEC-4）: 別 uid・資格情報を確かめられない接続の拒否を、core の `AuditSink`
//!   （本番は `FileAuditSink`。ファイル追記が主経路でカーネル監査が代替）へ `ControlPeer` レコードとして 1 件記録する。
//!   記録の成否は拒否の判定を覆さない（fail-closed）。記録できなかったときだけ構造化ログへ出す。
//! - **計測**（REPAIR-4）: 要求ごとの成功・失敗とレイテンシを `OpRecorder` へ集計し、1 要求 1 行の構造化ログ
//!   （固定語彙と数値のみ。入力値・uid・パスは載せない）で出す。ログは待たない出力経路へ渡すだけで、
//!   キュー満杯なら捨てる（REPAIR-5）。

use std::sync::Arc;
use std::time::Duration;

use fandhe_container_core::audit_log::{
    AuditRecord, AuditSink, AuditTimestamp, ControlPeerRejection, current_pid,
};
use fandhe_container_core::observability::{OpName, OpOutcome, OpRecorder};
use fandhe_container_core::traits::{ContainerId, ErrorDetail};

use super::{log_control_event, log_control_event_with_primary};

/// 要求の計測に使う操作名（`OpRecorder`）。
const OP_NAME: &str = "control_signal";
/// 終了購読（ExitWatchRequest）の計測に使う操作名。signal 配送の集計と分ける（#3683・REPAIR-4）。
const EXIT_WATCH_OP_NAME: &str = "control_exit_watch";

/// Attach 要求（ExecHandover 同様 fd を返す 1 往復）の計測に使う操作名（#4075・REPAIR-4）。
const ATTACH_OP_NAME: &str = "control_attach";

/// CRI ログの開き直し（ReopenLogRequest。kind 10）の計測に使う操作名（#4652・REPAIR-4）。
const REOPEN_LOG_OP_NAME: &str = "control_reopen_log";

/// exec 用 pidfd の受け渡し（ExecHandoverRequest。kind 6）の計測に使う操作名。signal 配送の集計と分ける
/// （#4573・#4116 項目 3・SUP-6・REPAIR-4）。
const EXEC_OP_NAME: &str = "control_exec";

/// 監査の記録先と計測の集計器を束ねた観測の口。サーバが共有で持つ。
pub struct ControlObserver {
    audit: Option<Arc<dyn AuditSink>>,
    container: Option<ContainerId>,
    recorder: OpRecorder,
}

impl ControlObserver {
    /// `audit` は本番で `FileAuditSink`。開けなかったときは `None`（記録先が無いことを構造化ログに残す）。
    pub fn new(audit: Option<Arc<dyn AuditSink>>, container: Option<ContainerId>) -> Self {
        Self {
            audit,
            container,
            recorder: OpRecorder::new(),
        }
    }

    /// 集計器（試験と将来のメトリクス出力用）。
    pub fn recorder(&self) -> &OpRecorder {
        &self.recorder
    }

    /// 認証境界の拒否を監査の記録先へ 1 件記録する。記録できなければ構造化ログに出す
    /// （記録先のエラーが副原因を持てば `"primary"` に載せる。REPAIR-4・#4930）。
    pub fn record_peer_rejection(&self, rejection: ControlPeerRejection) {
        log_control_event("control_peer_rejected", Some(rejection.as_str()));
        if let Err(detail) = self.deliver_peer_rejection(rejection) {
            log_control_event_with_primary(
                "control_audit_unavailable",
                Some(rejection.as_str()),
                detail,
            );
        }
    }

    /// 記録先へ 1 件渡す。失敗は副原因だけを返す（記録先・時刻・pid を得られないときと、副原因の無いエラーは `None`）。
    fn deliver_peer_rejection(
        &self,
        rejection: ControlPeerRejection,
    ) -> Result<(), Option<ErrorDetail>> {
        let sink = self.audit.as_ref().ok_or(None)?;
        let ts = AuditTimestamp::now().map_err(|_| None)?;
        let pid = current_pid().map_err(|_| None)?;
        let mut record = AuditRecord::new(ts, pid, rejection.audit_event());
        if let Some(id) = &self.container {
            record = record.with_container_id(id.clone());
        }
        sink.record(&record).map_err(|e| e.detail())
    }

    /// exec 子 cgroup の回収（ガードが切断・不正データ・期限のいずれかで実行したもの）の結果を集計し、構造化ログを 1 行出す
    /// （SUP-6・REPAIR-4）。`trigger` と結果は固定語彙のみ。`Failed` 以外は成功として数える（`Absent` は通常終了）。
    /// `elapsed` は回収役の呼び出しに実際に掛かった時間で、集計器とログの `latency_us` に載せる。
    pub fn record_exec_reclaim(
        &self,
        trigger: &'static str,
        outcome: super::exec_guard::ReclaimOutcome,
        elapsed: Duration,
    ) {
        if let Ok(name) = OpName::new("exec_cgroup_reclaim") {
            let o = if outcome == super::exec_guard::ReclaimOutcome::Failed {
                OpOutcome::Failure
            } else {
                OpOutcome::Success
            };
            let _ = self.recorder.record(&name, o, elapsed);
        }
        let line = format!(
            "{{\"component\":\"supervisor\",\"event\":\"exec_cgroup_reclaim\",\"trigger\":\"{trigger}\",\"outcome\":\"{}\",\"latency_us\":{}}}\n",
            outcome.name(),
            elapsed.as_micros()
        );
        let _ = crate::stderr_sink::stderr().emit(line.into_bytes());
    }

    /// 1 要求の結果とレイテンシを集計し、構造化ログを 1 行出す。
    pub fn record_request(&self, success: bool, elapsed: Duration) {
        self.record_op(OP_NAME, success, elapsed);
    }

    /// 終了購読（ExitWatchRequest）1 件の結果とレイテンシを集計する（#3683・REPAIR-4）。レイテンシは
    /// 購読の受理までで、購読の保持時間は含まない。
    pub fn record_exit_watch(&self, success: bool, elapsed: Duration) {
        self.record_op(EXIT_WATCH_OP_NAME, success, elapsed);
    }

    /// Attach 要求（kind 9）1 件の結果とレイテンシを集計する（#4075・REPAIR-4）。
    pub fn record_attach(&self, success: bool, elapsed: Duration) {
        self.record_op(ATTACH_OP_NAME, success, elapsed);
    }

    /// CRI ログの開き直し（kind 10）1 件の結果とレイテンシを集計する（#4652・REPAIR-4）。
    pub fn record_reopen_log(&self, success: bool, elapsed: Duration) {
        self.record_op(REOPEN_LOG_OP_NAME, success, elapsed);
    }

    /// exec 用 pidfd の受け渡し（kind 6）1 件の結果とレイテンシを集計する（SUP-6・REPAIR-4・#4116 項目 3・#4573）。
    /// レイテンシは pidfd を送るまでで、ガードが接続を預かる時間は含まない。ヘッダで kind 6 と分かった後の失敗は
    /// すべてここの失敗に数える。kind 7（ExecCgroupNotify）はガードのスレッドが読む 2 つ目の要求で、この口を通らず
    /// 数えない。その後の回収の結果は `exec_cgroup_reclaim` に数える。
    pub fn record_exec(&self, success: bool, elapsed: Duration) {
        self.record_op(EXEC_OP_NAME, success, elapsed);
    }

    fn record_op(&self, op: &'static str, success: bool, elapsed: Duration) {
        let Ok(name) = OpName::new(op) else {
            return;
        };
        let outcome = if success {
            OpOutcome::Success
        } else {
            OpOutcome::Failure
        };
        let _ = self.recorder.record(&name, outcome, elapsed);
        let (ok, ng) = self
            .recorder
            .snapshot_op(&name)
            .map_or((0, 0), |s| (s.success(), s.failure()));
        let line = format!(
            "{{\"component\":\"supervisor\",\"event\":\"control_request\",\"op\":\"{op}\",\"outcome\":\"{}\",\"latency_us\":{},\"success_total\":{ok},\"failure_total\":{ng}}}\n",
            if success { "ok" } else { "error" },
            elapsed.as_micros()
        );
        let _ = crate::stderr_sink::stderr().emit(line.into_bytes());
    }
}

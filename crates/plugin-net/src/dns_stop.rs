//! 切り離しの後の DNS ヘルパーの名前の読み直しと、使うコンテナが居なくなったヘルパーの停止・回収（NET-5・REPAIR-5・`docs/design/network-wiring.md` D11・D14・D15）。Linux 限定。
//!
//! 呼び出し元は `recorded` の切り離し・接続の失敗・削除。どれもネットワークの排他ロックを持ったまま呼ぶ。
//! 前の状態との差ではなく今の記録で決めるので、前の要求が止め損ねたヘルパーも次の要求が片付ける。
//!
//! 起動側は要求を [`ONE_SHOT_TIMEOUT_MAX`] で打ち切るため、止め終える時刻を要求の受付から決める。
//! 収まらない停止は始めずに `Timeout` を返し、記録を残す。

use std::time::{Duration, Instant};

use fandhe_container_core::traits::{ErrorCode, TraitError};
use fandhe_container_net::dns_helper::control::{
    ControlStopRequest, DNS_RELOAD_ACK_TIMEOUT, reload_dns_helper,
};
use fandhe_container_net::dns_helper::detach::{
    DNS_HELPER_KILL_REAP_TIMEOUT, DNS_HELPER_STOP_GRACE, NoStopRequest, RecordedHelperState,
    recorded_dns_helper_state, recover_dns_helper_in_scopes, stop_recorded_dns_helper,
};
use fandhe_container_net::error::{NetError, NetErrorCode};
use fandhe_container_net::instrument::NetOpRecorder;
use fandhe_container_net::network_store::NetworkLockGuard;
use fandhe_container_plugin::ONE_SHOT_TIMEOUT_MAX;

use crate::netsetup::{NETSETUP_OPERATION_BUDGET, NETSETUP_REQUEST_TIMEOUT};

/// 起動側の期限のうち、受付の前（プロセスの起動と接続）と応答に残す分。
const REPLY_MARGIN: Duration = Duration::from_secs(1);
/// 切り離しと接続の失敗で、停止を終える時刻（受付から）。
pub(crate) const STOP_WITHIN: Duration = ONE_SHOT_TIMEOUT_MAX.saturating_sub(REPLY_MARGIN);
/// 削除で、停止を終える時刻（受付から）。停止の後に削除の時間を残す。
pub(crate) const STOP_BEFORE_DELETE_WITHIN: Duration =
    STOP_WITHIN.saturating_sub(NETSETUP_REQUEST_TIMEOUT);
/// 起動の途中で残ったヘルパーの回収の上限。
pub(crate) const RECOVER_TIMEOUT: Duration = Duration::from_millis(1900);
/// 回収が期限を使い切っても、続く停止を始められるように空ける分。
const AFTER_RECOVER: Duration = Duration::from_millis(100);
/// 回収から SIGKILL での停止までの最悪の時間。
const CLEAN_UP: Duration = RECOVER_TIMEOUT
    .saturating_add(AFTER_RECOVER)
    .saturating_add(DNS_HELPER_KILL_REAP_TIMEOUT);
/// 停止要求を送り、猶予を待ち、SIGKILL で終わるまでの最悪の時間。
const GRACEFUL_STOP: Duration = DNS_RELOAD_ACK_TIMEOUT
    .saturating_add(DNS_HELPER_STOP_GRACE)
    .saturating_add(DNS_HELPER_KILL_REAP_TIMEOUT);

// 切り離しの処理（全体で 5 秒）を使い切った後も、回収と SIGKILL での停止は期限に収まる（D15）。
const _: () = {
    let detached = NETSETUP_OPERATION_BUDGET.saturating_add(CLEAN_UP);
    assert!(detached.as_nanos() <= STOP_WITHIN.as_nanos());
    assert!(CLEAN_UP.as_nanos() <= STOP_BEFORE_DELETE_WITHIN.as_nanos());
};

/// 残り時間に収まる止め方。
#[derive(Debug, PartialEq, Eq)]
enum StopPlan {
    /// 停止要求と猶予の後に SIGKILL（D11 の手順）。
    Ask,
    /// 要求と猶予を省いて SIGKILL。ヘルパーは記録から読んだ名前しか持たないので、失うものは無い。
    Kill,
}

/// 止め終えられる止め方を選ぶ。どれも収まらなければ `None`。
fn stop_plan(remaining: Duration) -> Option<StopPlan> {
    if remaining >= GRACEFUL_STOP {
        Some(StopPlan::Ask)
    } else if remaining >= DNS_HELPER_KILL_REAP_TIMEOUT {
        Some(StopPlan::Kill)
    } else {
        None
    }
}

/// 確定記録のメンバーが 1 つも無いネットワークの DNS ヘルパーを、`stop_by` までに回収・停止する。
///
/// - 前提: 排他ロック
/// - 戻り値: ヘルパーも記録も無い（消した記録の置き場の同期まで通った）か、使うメンバーが居る。後者では記録が壊れていても触れない
/// - エラー: 止まったと確かめられない。記録は残るので、次の要求がやり直せる
pub(crate) fn stop_unused_helper(
    guard: &NetworkLockGuard<'_>,
    stop_by: Instant,
    recorder: &dyn NetOpRecorder,
) -> Result<(), NetError> {
    let intent = guard.read_dns_helper_intent();
    let record = guard.read_dns_helper();
    let used = guard.members().map(|members| !members.is_empty());
    if matches!((&intent, &record), (Ok(None), Ok(None))) {
        // 前の要求が記録を消した後の同期に失敗していると、見えない記録がクラッシュの後に戻りうる（REPAIR-4・#6068）。
        return match used {
            Ok(true) => Ok(()),
            // メンバーの記録を読めなくても、止めるヘルパーは無いので失敗にしない。
            _ => guard.sync_removed_realized(),
        };
    }
    if used? {
        return Ok(());
    }
    let remaining = || stop_by.saturating_duration_since(Instant::now());
    // 意図記録は確定記録と別の起動のものでありうるため、片方の失敗でもう片方を諦めない。
    let recovered = match intent {
        Ok(None) => Ok(()),
        _ => {
            let spare = remaining().saturating_sub(AFTER_RECOVER + DNS_HELPER_KILL_REAP_TIMEOUT);
            match spare.is_zero() {
                true => Err(no_time_left()),
                false => recover_dns_helper_in_scopes(guard, spare.min(RECOVER_TIMEOUT), recorder)
                    .map(drop),
            }
        }
    };
    let stopped = match record {
        Ok(None) => Ok(()),
        _ => match stop_plan(remaining()) {
            Some(StopPlan::Ask) => {
                stop_recorded_dns_helper(guard, &ControlStopRequest::new(guard), recorder)
            }
            Some(StopPlan::Kill) => stop_recorded_dns_helper(guard, &NoStopRequest, recorder),
            None => Err(no_time_left()),
        }
        .map(drop),
    };
    recovered.and(stopped)
}

/// 切り離しの後の始末。メンバーが残らなければ止め（[`stop_unused_helper`]）、残れば消えた名前を読み直させる。
///
/// - 動いていないヘルパーは古い名前を答えないので、読み直せなくても失敗にしない。次の接続が作り直す
/// - エラー: 止まったか、動いているヘルパーが読み直したかを確かめられない。頼み直せば、切り離しが `NotFound` でもやり直す
pub(crate) fn settle_helper(
    guard: &NetworkLockGuard<'_>,
    stop_by: Instant,
    recorder: &dyn NetOpRecorder,
) -> Result<(), NetError> {
    stop_unused_helper(guard, stop_by, recorder)?;
    // 止めた後は記録が無いので、何も送らない。答えを待ちきれない読み直しは始めない。
    let left = stop_by.saturating_duration_since(Instant::now());
    let reloaded = if left < DNS_RELOAD_ACK_TIMEOUT {
        Err(NetError::new(
            NetErrorCode::Timeout,
            "no time left to reload the dns helper",
        ))
    } else {
        reload_dns_helper(guard, recorder)
    };
    match reloaded {
        Ok(_) => Ok(()),
        Err(e) => match recorded_dns_helper_state(guard) {
            Ok(RecordedHelperState::NoRecord | RecordedHelperState::NotRunning) => Ok(()),
            _ => Err(e),
        },
    }
}

fn no_time_left() -> NetError {
    NetError::new(
        NetErrorCode::Timeout,
        "no time left to stop the dns helper; its records are kept",
    )
}

/// 切り離しの結果に [`settle_helper`] の結果を合わせる。
///
/// 「済んだ」と読める結果（成功と `NotFound`）は、始末に失敗していれば `Internal` にする。もう一度頼めば始末をやり直す。
pub(crate) fn detached<T>(
    outcome: Result<T, TraitError>,
    stopped: Result<(), NetError>,
) -> Result<T, TraitError> {
    match (outcome, stopped) {
        (outcome, Ok(())) => outcome,
        (Err(e), Err(stop)) if e.code() != ErrorCode::NotFound => Err(with_helper_left(e, &stop)),
        (_, Err(stop)) => Err(not_stopped(&stop)),
    }
}

/// ヘルパーの停止・読み直しだけが理由の失敗。頼み直せばやり直す。
///
/// コードは常に `Internal`。停止の失敗の `FailedPrecondition` をそのまま返すと、起動側は削除を「ほかのメンバーが居る」
/// と読んで成功にする（元のコードは文言に残す）。
pub(crate) fn not_stopped(stop: &NetError) -> TraitError {
    TraitError::new(
        ErrorCode::Internal,
        format!(
            "failed to stop or reload the dns helper: {} ({}); retry the request",
            stop.message(),
            stop.code().as_str()
        ),
    )
}

/// 失敗に、ヘルパーの停止・読み直しも失敗したことを添える。コードは変えない。
pub(crate) fn with_helper_left(error: TraitError, stop: &NetError) -> TraitError {
    TraitError::new(
        error.code(),
        format!(
            "{}; the dns helper was not stopped or reloaded: {} ({})",
            error.message(),
            stop.message(),
            stop.code().as_str()
        ),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use fandhe_container_net::dns_helper::DnsListenAddr;
    use fandhe_container_net::dns_helper::identity::read_identity;
    use fandhe_container_net::dns_helper::record::{DnsHelperRecord, HelperNonce};
    use fandhe_container_net::instrument::{NetOpKind, NetOpSample};
    use fandhe_container_net::netlink_route::IpPrefix;
    use fandhe_container_net::network::{EndpointId, NetworkName};
    use fandhe_container_net::network_store::{
        MemberId, MemberRecord, NetworkDefinition, NetworkStore,
    };

    use super::*;
    use crate::test_root::test_root;

    /// 始めた操作の種別。
    #[derive(Default)]
    struct Ops(Mutex<Vec<NetOpKind>>);

    impl NetOpRecorder for Ops {
        fn record_net_op(&self, sample: &NetOpSample) {
            self.0.lock().expect("ops").push(sample.kind());
        }
    }

    /// REPAIR-5・D15: メンバーが残る切り離しは、答えを待ちきれない読み直しを送らない。そのときの結果は、ヘルパーが動いて
    /// いれば `Timeout`、動いていなければ成功。時間が足りれば送る（ここでは接続先の socket が無いので失敗する）。
    #[test]
    fn repair5_5837_reload_is_not_sent_without_time_for_the_answer() {
        let root = test_root("fc-pnet", "dns-settle");
        let store = NetworkStore::open(&root).expect("store");
        let prefix = |last, len| IpPrefix::new([10, 89, 1, last].into(), len).expect("prefix");
        store
            .create(&NetworkDefinition::bridge("web", prefix(0, 24)).expect("definition"))
            .expect("create");
        let global = store.lock_global_exclusive().expect("global");
        let guard = global
            .lock_network(&NetworkName::new("web").expect("name"))
            .expect("lock");
        let member = MemberRecord::new(
            MemberId::new("c1").expect("id"),
            EndpointId::new("c1").expect("endpoint"),
            prefix(2, 24),
            "fandhe-net:web:1:0:0/ep/c1/g/00000000000000000000000000000001",
            &root,
            (4, 1),
            &[],
        );
        guard
            .commit_member(&member.expect("member"))
            .expect("commit");

        let settle = |alive: bool, left: Duration| {
            let mut identity = read_identity(std::process::id()).expect("identity");
            identity.start_time_ticks += u64::from(!alive);
            let nonce = HelperNonce::new("00000000000000000000000000000001").expect("nonce");
            let listen = DnsListenAddr::new([10, 89, 1, 1].into(), 53).expect("listen");
            let record = DnsHelperRecord::new(identity, nonce, listen).expect("record");
            guard.write_dns_helper(&record).expect("write record");
            let ops = Ops::default();
            let result = settle_helper(&guard, Instant::now() + left, &ops).map_err(|e| e.code());
            guard.remove_dns_helper().expect("remove record");
            (result, ops.0.into_inner().expect("ops"))
        };
        let short = DNS_RELOAD_ACK_TIMEOUT - Duration::from_millis(1);
        assert_eq!(
            settle(true, short),
            (Err(NetErrorCode::Timeout), Vec::new())
        );
        assert_eq!(settle(false, short), (Ok(()), Vec::new()));

        let sent = vec![NetOpKind::DnsHelperReload];
        let (result, ops) = settle(true, STOP_WITHIN);
        assert!(
            matches!(result, Err(code) if code != NetErrorCode::Timeout),
            "{result:?}"
        );
        assert_eq!(ops, sent);
        assert_eq!(settle(false, STOP_WITHIN), (Ok(()), sent));
    }

    /// REPAIR-5・D15: 停止は残り時間に収まる手順だけを選ぶ。SIGKILL の確認（2 秒）も収まらなければ始めない。
    #[test]
    fn repair5_5837_stop_plan_fits_the_remaining_time() {
        let cases = [
            (9000, Some(StopPlan::Ask)),
            (6000, Some(StopPlan::Ask)),
            (5999, Some(StopPlan::Kill)),
            (2000, Some(StopPlan::Kill)),
            (1999, None),
            (0, None),
        ];
        for (ms, plan) in cases {
            assert_eq!(stop_plan(Duration::from_millis(ms)), plan, "{ms}");
        }
        assert_eq!(
            [STOP_WITHIN, STOP_BEFORE_DELETE_WITHIN].map(|d| d.as_secs()),
            [9, 4]
        );
    }

    /// NET-5・ERR-1: 停止の失敗は「済んだ」と読める結果だけを `Internal` に変え、ほかの失敗はコードを保って添える。
    #[test]
    fn net5_5837_detach_is_not_done_until_the_helper_is_stopped() {
        let failed = |code| Err::<(), _>(TraitError::new(code, "x"));
        let flat = |r: Result<(), TraitError>| r.map_err(|e| (e.code(), e.message().to_owned()));
        for outcome in [Ok(()), failed(ErrorCode::NotFound)] {
            let expected = flat(outcome.clone());
            assert_eq!(flat(detached(outcome.clone(), Ok(()))), expected);
            assert_eq!(
                flat(detached(outcome, Err(no_time_left()))),
                Err((
                    ErrorCode::Internal,
                    "failed to stop or reload the dns helper: no time left to stop the dns helper; its \
                     records are kept (TIMEOUT); retry the request"
                        .to_owned()
                ))
            );
        }
        assert_eq!(
            flat(detached(
                failed(ErrorCode::FailedPrecondition),
                Err(no_time_left())
            )),
            Err((
                ErrorCode::FailedPrecondition,
                "x; the dns helper was not stopped or reloaded: no time left to stop the dns helper; its \
                 records are kept (TIMEOUT)"
                    .to_owned()
            ))
        );
    }
}

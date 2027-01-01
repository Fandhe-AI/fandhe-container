//! 接続の前に DNS ヘルパーを動いている状態にする（NET-5・NET-7・REPAIR-5・SEC-1・`docs/design/network-wiring.md` D11・D14・D15）。Linux 限定。
//!
//! 呼び出し元は `recorded` の接続。bridge にアドレスが付いた後（作成済みの記録を読んだ後）に、ネットワークの排他ロックを
//! 持ったまま呼ぶ。最初の接続かどうかでなく今の記録とプロセスで決めるので、落ちたヘルパーも次の接続が作り直す。
//!
//! 起動に失敗したら接続も失敗にする。起動の口が止めきれなかった残りは、呼び出し元が `dns_stop` で片付ける。

use std::path::Path;
use std::time::{Duration, Instant};

use fandhe_container_core::systemd_run::{
    SystemdRunRejection, resolve_systemd_run, systemd_run_candidates,
};
use fandhe_container_core::traits::TraitError;
use fandhe_container_net::dns_helper::DnsListenAddr;
use fandhe_container_net::dns_helper::detach::{
    DNS_HELPER_KILL_REAP_TIMEOUT, NoStopRequest, RecordedHelperState, recorded_dns_helper_state,
    recover_dns_helper_in_scopes, spawn_detached_dns_helper_in_scope, stop_recorded_dns_helper,
};
use fandhe_container_net::error::{NetError, NetErrorCode};
use fandhe_container_net::instrument::NetOpRecorder;
use fandhe_container_net::network_store::NetworkLockGuard;

use crate::dns_stop::{RECOVER_TIMEOUT, STOP_WITHIN};
use crate::netsetup::{NETSETUP_OPERATION_BUDGET, net_error_to_trait};

/// 起動を終える時刻（受付から）。残りの回収とロック待ちも含む。
pub(crate) const START_WITHIN: Duration = Duration::from_secs(3);
/// 起動を始めるのに要る残り時間。足りなければ、必ず時間切れになる起動をせずに断る。
const MIN_START: Duration = Duration::from_secs(1);
/// 起動の失敗の後始末の最悪（段 1 の停止と、ヘルパーの停止）。
const START_CLEAN_UP: Duration = DNS_HELPER_KILL_REAP_TIMEOUT.saturating_mul(2);

// 起動の失敗は、後始末を足しても応答に間に合い、続く停止（SIGKILL）も始められる。成功の後には公開の時間が残る（D15）。
const _: () = {
    let failed = START_WITHIN
        .saturating_add(START_CLEAN_UP)
        .saturating_add(DNS_HELPER_KILL_REAP_TIMEOUT);
    assert!(failed.as_nanos() <= STOP_WITHIN.as_nanos());
    assert!(START_WITHIN.as_nanos() < NETSETUP_OPERATION_BUDGET.as_nanos());
};

/// ヘルパーを起動する口。引数は順に、排他ロック・待ち受け・起動の全体の期限・計測先。
///
/// 製品は `start_in_scope` だけを使う。uid 0 の user namespace で流す試験だけが差し替える。
pub type HelperStart =
    fn(&NetworkLockGuard<'_>, DnsListenAddr, Duration, &dyn NetOpRecorder) -> Result<(), NetError>;

/// 記録のヘルパーが動いていれば何もしない。動いていなければ、残りを片付けてから `start_by` までに起動する。
///
/// - 前提: 排他ロックと、gateway のアドレスが付いた bridge
/// - エラー: 起動できない。残った意図記録は、次の接続か停止が片付ける
pub(crate) fn ensure_helper(
    guard: &NetworkLockGuard<'_>,
    listen: DnsListenAddr,
    start_by: Instant,
    start: HelperStart,
    recorder: &dyn NetOpRecorder,
) -> Result<(), NetError> {
    let remaining = || {
        let left = start_by.saturating_duration_since(Instant::now());
        (left >= MIN_START).then_some(left).ok_or_else(|| {
            NetError::new(
                NetErrorCode::Timeout,
                "no time left to start the dns helper",
            )
        })
    };
    // 意図記録は確定記録と別の起動のものでありうるので、動いているかを見る前に片付ける。
    if guard.read_dns_helper_intent()?.is_some() {
        recover_dns_helper_in_scopes(guard, remaining()?.min(RECOVER_TIMEOUT), recorder)?;
    }
    match recorded_dns_helper_state(guard)? {
        RecordedHelperState::Running => return Ok(()),
        RecordedHelperState::NoRecord => {}
        _ => {
            stop_recorded_dns_helper(guard, &NoStopRequest, recorder)?;
        }
    }
    start(guard, listen, remaining()?, recorder)
}

/// この実行ファイルを、起動元と別の systemd の scope で DNS ヘルパーとして起動する。
///
/// 本プロセスは利用者より強い権限を持つので、`systemd-run` は root 所有のものだけを使う（SEC-1）。
pub(crate) fn start_in_scope(
    guard: &NetworkLockGuard<'_>,
    listen: DnsListenAddr,
    timeout: Duration,
    recorder: &dyn NetOpRecorder,
) -> Result<(), NetError> {
    let candidates = systemd_run_candidates();
    let candidates: Vec<&Path> = candidates.iter().map(AsRef::as_ref).collect();
    let systemd_run = resolve_systemd_run(&candidates, 0, Path::new("/")).map_err(|r| {
        NetError::new(
            NetErrorCode::FailedPrecondition,
            match r {
                SystemdRunRejection::NotFound => "systemd-run is not installed",
                _ => "systemd-run and its parent directories must be writable only by root",
            },
        )
    })?;
    let program = std::env::current_exe().map_err(|_| {
        NetError::new(
            NetErrorCode::Internal,
            "cannot resolve the plugin executable",
        )
    })?;
    spawn_detached_dns_helper_in_scope(guard, &systemd_run, &program, listen, timeout, recorder)
        .map(drop)
}

/// ヘルパーを起動できなかったための接続の失敗。
///
/// コードは保つ。`NotFound` だけは、起動側が「ネットワークが無い」と読むので `FailedPrecondition` にする。
pub(crate) fn not_started(e: &NetError) -> TraitError {
    let e = NetError::new(
        match e.code() {
            NetErrorCode::NotFound => NetErrorCode::FailedPrecondition,
            code => code,
        },
        format!("failed to start the dns helper: {}", e.message()),
    );
    net_error_to_trait(&e)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use fandhe_container_core::traits::ErrorCode;
    use fandhe_container_net::dns_helper::identity::read_identity;
    use fandhe_container_net::dns_helper::record::{DnsHelperIntent, DnsHelperRecord, HelperNonce};
    use fandhe_container_net::instrument::NoopNetOpRecorder;
    use fandhe_container_net::netlink_route::IpPrefix;
    use fandhe_container_net::network::NetworkName;
    use fandhe_container_net::network_store::{NetworkDefinition, NetworkStore};

    use super::*;
    use crate::test_root::test_root;

    thread_local! {
        /// 起動の口に渡された期限。
        static STARTED: RefCell<Vec<Duration>> = const { RefCell::new(Vec::new()) };
    }

    /// 前の記録が片付いていることを確かめて、期限だけを残す起動の口。
    fn start(
        guard: &NetworkLockGuard<'_>,
        _: DnsListenAddr,
        timeout: Duration,
        _: &dyn NetOpRecorder,
    ) -> Result<(), NetError> {
        assert_eq!(guard.read_dns_helper().expect("read"), None);
        STARTED.with_borrow_mut(|all| all.push(timeout));
        Ok(())
    }

    /// NET-5・REPAIR-5・D15: 起動するかは今の記録とプロセスで決める。動いていれば起動せず、居なければ古い記録を片付けて
    /// 残り時間を渡す。時間が足りなければ起動しない。
    #[test]
    fn net5_5837_helper_is_started_only_when_it_is_not_running() {
        let root = test_root("fc-pnet", "dns-start");
        let store = NetworkStore::open(&root).expect("store");
        let subnet = IpPrefix::new([10, 89, 1, 0].into(), 24).expect("subnet");
        store
            .create(&NetworkDefinition::bridge("web", subnet).expect("definition"))
            .expect("create");
        let global = store.lock_global_exclusive().expect("global");
        let guard = global
            .lock_network(&NetworkName::new("web").expect("name"))
            .expect("lock");
        let listen = DnsListenAddr::new([10, 89, 1, 1].into(), 53).expect("listen");
        let ensure = |left: Duration| {
            let by = Instant::now() + left;
            let result = ensure_helper(&guard, listen, by, start, &NoopNetOpRecorder);
            (result.map_err(|e| e.code()), STARTED.take())
        };
        let nonce = || HelperNonce::new("00000000000000000000000000000001").expect("nonce");
        let record = |pid, alive: bool| {
            let mut identity = read_identity(pid).expect("identity");
            identity.start_time_ticks += u64::from(!alive);
            let record = DnsHelperRecord::new(identity, nonce(), listen).expect("record");
            guard.write_dns_helper(&record).expect("write record");
        };
        let fits =
            |started: &[Duration]| matches!(started, [t] if (MIN_START..=START_WITHIN).contains(t));

        let (result, started) = ensure(START_WITHIN);
        assert!(result.is_ok() && fits(&started), "{result:?} {started:?}");

        let me = std::process::id();
        record(me, false);
        let (result, started) = ensure(START_WITHIN);
        assert!(result.is_ok() && fits(&started), "{result:?} {started:?}");

        record(me, true);
        assert_eq!(ensure(Duration::ZERO), (Ok(()), Vec::new()));

        // 確定記録を書いた後に途切れた起動の意図記録は、動いているヘルパーを止めずに片付ける。
        let web = NetworkName::new("web").expect("name");
        let intent = DnsHelperIntent::new(web, nonce(), listen);
        guard.write_dns_helper_intent(&intent).expect("write");
        assert_eq!(ensure(START_WITHIN), (Ok(()), Vec::new()));
        assert_eq!(guard.read_dns_helper_intent().expect("read"), None);
        guard.remove_dns_helper().expect("remove");

        let short = MIN_START - Duration::from_millis(1);
        assert_eq!(ensure(short), (Err(NetErrorCode::Timeout), Vec::new()));
    }

    /// ERR-1: 起動の失敗を「ネットワークが無い」と読ませない。ほかのコードは保つ。
    #[test]
    fn err1_5837_start_failure_is_never_not_found() {
        let code = |code| not_started(&NetError::new(code, "x")).code();
        assert_eq!(code(NetErrorCode::NotFound), ErrorCode::FailedPrecondition);
        assert_eq!(code(NetErrorCode::Timeout), ErrorCode::Timeout);
    }
}

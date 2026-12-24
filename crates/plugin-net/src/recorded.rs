//! 記録つきの経路（D11）でネットワークを作成・削除する `NetworkPlugin` の実装（NET-1・PLUG-1・#4723）。Linux 限定。
//!
//! 呼び出し元は bin（`rpc::NetworkRpcHandler` 経由）。状態をメモリに持たず、要求ごとに `<state_root>/@networks` を開いて
//! `fandhe_container_net::network::recorded` を呼ぶ。プロセスが終わっても記録と資源は残り、別の plugin プロセスが削除できる。
//!
//! - 前提（定義）: `NetworkDefinition` は呼び出し側が先に書く。無ければ `NOT_FOUND` を返し、本実装は定義も置き場も作らない。
//!   本番で bridge の定義を書く経路（rootful の `network create`）は未実装（REPAIR-3・#5826）
//! - 前提（権限）: `CAP_NET_ADMIN` は起動側が渡す。無ければカーネルの `PERMISSION_DENIED` をそのまま返す
//! - 期限（REPAIR-5・D15）: ロック待ちは全体・ネットワークで各 5 秒、カーネル要求は 1 件 5 秒。合計は RPC の上限（10 秒）を
//!   超えうる。途中で止められても意図記録が残り、次の作成・削除の先頭の照合が所有トークンで完了か巻き戻しを行う。
//!   起動側は期限切れを「結果不明」として扱う
//! - 回収できない場合: 所有を証明できない資源（bridge に別名を付ける前に止められたものを含む）、別の boot・network namespace の
//!   意図記録、作成の失敗で残った請求書。どれも触れずに `FAILED_PRECONDITION` で止まる（手動回収。
//!   `docs/setup/network-reclaim-recovery.md`）
//! - 未実装（REPAIR-3）: create_netns・attach・publish_port・detach は `UNIMPLEMENTED`。RPC の attach・detach は #4724 で足し、
//!   attach は `NetworkPlugin` を通さず記録つきの経路を直接呼ぶ（`NetworkRequest::Attach` の doc）

use std::path::PathBuf;
use std::sync::Arc;

use fandhe_container_core::observability::{OpName, OpOutcome, OpRecorder};
use fandhe_container_core::traits::{
    AttachRequest, AttachResponse, CreateNetnsRequest, CreateNetworkRequest, DeleteNetworkRequest,
    DeleteNetworkResponse, DetachRequest, DetachResponse, ErrorCode, NetnsStatus, NetworkName,
    NetworkPlugin, NetworkStatus, PortMapping, PublishPortRequest, TraitError,
};
use fandhe_container_net::error::{NetError, NetErrorCode};
use fandhe_container_net::instrument::{NetOpOutcome, NetOpRecorder, NetOpSample};
use fandhe_container_net::netlink_route::{IpPrefix, NetlinkRouteSocket};
use fandhe_container_net::network::recorded::{
    RecordedError, create_network_recorded, delete_network_recorded,
};
use fandhe_container_net::network::{NetworkCreateSpec, PortRegistry};
use fandhe_container_net::network_store::{
    HostGeneration, InstallMode, NetworkDefinition, NetworkLockGuard, NetworkStore,
};
use fandhe_container_net::nftables_batch::NetlinkNetfilterSocket;

use crate::netsetup::{
    NETSETUP_REQUEST_TIMEOUT, gateway_for, net_error_to_trait, to_net_name, with_leftover,
};

/// 状態ルートの記録を正として、ネットワークを作成・削除する実装。
pub struct RecordedNetwork {
    state_root: PathBuf,
    recorder: Arc<dyn NetOpRecorder>,
}

impl RecordedNetwork {
    /// 状態ルート（検証済みの絶対パス）と、記録・netlink・nftables の操作の計測先を渡して作る。ここでは何も開かない。
    ///
    /// `recorder` には RPC の計測と別の記録器を渡す（操作名の種類の合計が `MAX_TRACKED_OPS` を超えうるため。REPAIR-4）。
    pub fn new(state_root: PathBuf, recorder: Arc<OpRecorder>) -> Self {
        Self {
            state_root,
            recorder: Arc::new(NetOpBridge(recorder)),
        }
    }

    /// ストアを開き、全体 → ネットワークの順に排他ロックを取って `run` を呼ぶ。定義が無ければ `NotFound`。
    fn with_locked<T>(
        &self,
        name: &NetworkName,
        run: impl FnOnce(&NetworkDefinition, &NetworkLockGuard<'_>) -> Result<T, TraitError>,
    ) -> Result<T, TraitError> {
        let name = to_net_name(name)?;
        let store =
            NetworkStore::open_existing_with_recorder(&self.state_root, Arc::clone(&self.recorder))
                .map_err(store_error)?
                .ok_or_else(not_found)?;
        let global = store.lock_global_exclusive().map_err(store_error)?;
        let definition = global.get(&name).map_err(|e| match e.code() {
            NetErrorCode::NotFound => not_found(),
            _ => store_error(e),
        })?;
        let guard = global.lock_network(&name).map_err(store_error)?;
        run(&definition, &guard)
    }

    fn open_sockets(&self) -> Result<(NetlinkRouteSocket, NetlinkNetfilterSocket), TraitError> {
        let route = NetlinkRouteSocket::open_with_recorder(Arc::clone(&self.recorder))
            .map_err(store_error)?;
        let nft = NetlinkNetfilterSocket::open_with_recorder(Arc::clone(&self.recorder))
            .map_err(store_error)?;
        Ok((route, nft))
    }
}

impl NetworkPlugin for RecordedNetwork {
    /// 定義の subnet と要求の subnet が違えば、カーネル操作の前に `FailedPrecondition`。
    ///
    /// `AlreadyExists` は次のどれか。資源があることは表さない。
    /// - 記録が作成済み（ホストの再起動の後は記録だけが残る。先に削除が要る）
    /// - 記録に無い同名の bridge・テーブルと衝突した（何も作っていない）
    fn create_network(&self, req: &CreateNetworkRequest) -> Result<NetworkStatus, TraitError> {
        let gateway = gateway_for(req.subnet())?;
        let subnet = IpPrefix::new(req.subnet().network_address(), req.subnet().prefix_len())
            .map_err(store_error)?;
        self.with_locked(req.name(), |definition, guard| {
            if *definition.install() != (InstallMode::Bridge { subnet }) {
                return Err(TraitError::new(
                    ErrorCode::FailedPrecondition,
                    "requested subnet does not match the network definition",
                ));
            }
            let spec =
                NetworkCreateSpec::new(definition.name().clone(), gateway).map_err(store_error)?;
            let (route, nft) = self.open_sockets()?;
            create_network_recorded(
                &route,
                &nft,
                guard,
                definition,
                &spec,
                NETSETUP_REQUEST_TIMEOUT,
            )
            .map_err(|e| {
                recorded_error(e, |e| {
                    with_leftover(net_error_to_trait(&e.error), e.rollback.leftover.len())
                })
            })?;
            Ok(NetworkStatus::new(req.name().clone(), req.subnet()))
        })
    }

    /// 定義・置き場・資源の記録が無ければ `NotFound`（状態ルートの指定違いもこれになる）。
    ///
    /// メンバー・回収待ちの記録が残るときと、同じ boot の別の network namespace で作った記録は `FailedPrecondition`。
    fn delete_network(
        &self,
        req: &DeleteNetworkRequest,
    ) -> Result<DeleteNetworkResponse, TraitError> {
        self.with_locked(req.name(), |_, guard| {
            let (route, nft) = self.open_sockets()?;
            check_same_netns(guard, &nft.host_generation().map_err(store_error)?)?;
            // 削除できるのはメンバーの記録が無いネットワークだけなので、解放するポートの予約も無い。
            let mut ports = PortRegistry::new();
            let result =
                delete_network_recorded(&route, &nft, guard, &mut ports, NETSETUP_REQUEST_TIMEOUT);
            match result {
                Ok(_) => Ok(DeleteNetworkResponse::new()),
                Err(RecordedError::Store(e))
                    if e.code() == NetErrorCode::FailedPrecondition && has_no_records(guard)? =>
                {
                    Err(not_found())
                }
                Err(e) => Err(recorded_error(e, |e| {
                    with_leftover(net_error_to_trait(&e.error), e.report.leftover.len())
                })),
            }
        })
    }

    fn create_netns(&self, _: &CreateNetnsRequest) -> Result<NetnsStatus, TraitError> {
        unimplemented()
    }

    fn attach(&self, _: &AttachRequest) -> Result<AttachResponse, TraitError> {
        unimplemented()
    }

    fn publish_port(&self, _: &PublishPortRequest) -> Result<PortMapping, TraitError> {
        unimplemented()
    }

    fn detach(&self, _: &DetachRequest) -> Result<DetachResponse, TraitError> {
        unimplemented()
    }
}

/// 同じ boot の別の network namespace で作った記録なら断る。ここに資源が無いことを「削除済み」と読み、生きた資源を
/// 残して記録だけを消すのを防ぐ（NET-1）。boot が違えば資源はもう無いので通す。
fn check_same_netns(guard: &NetworkLockGuard<'_>, now: &HostGeneration) -> Result<(), TraitError> {
    match guard.realized().map_err(store_error)? {
        Some(r) if r.generation().boot_id() == now.boot_id() && r.generation() != now => {
            Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "record is from another network namespace of the same boot",
            ))
        }
        _ => Ok(()),
    }
}

/// 資源の記録（確定・意図・メンバー・請求書）が 1 つも無いか。照合の後に呼ぶ。読めなければエラー（不在とみなさない）。
fn has_no_records(guard: &NetworkLockGuard<'_>) -> Result<bool, TraitError> {
    let reclaim = guard.reclaim_records().map_err(store_error)?;
    Ok(guard.realized().map_err(store_error)?.is_none()
        && guard.realized_intent().map_err(store_error)?.is_none()
        && guard.members().map_err(store_error)?.is_empty()
        && guard.member_intents().map_err(store_error)?.is_empty()
        && reclaim.create.is_none()
        && reclaim.attach.is_empty())
}

fn not_found() -> TraitError {
    TraitError::new(ErrorCode::NotFound, "network does not exist")
}

fn unimplemented<T>() -> Result<T, TraitError> {
    Err(TraitError::new(
        ErrorCode::Unimplemented,
        "operation is not implemented",
    ))
}

fn store_error(e: NetError) -> TraitError {
    net_error_to_trait(&e)
}

/// 記録つきの操作の失敗を写す。カーネルの状態が記録と食い違いうるものは、分類によらず `Internal` にする。
fn recorded_error<E, T>(
    error: RecordedError<E, T>,
    op_error: impl FnOnce(E) -> TraitError,
) -> TraitError {
    match error {
        RecordedError::Store(e) => net_error_to_trait(&e),
        RecordedError::Op(e) => op_error(e),
        RecordedError::ReclaimUnsaved { persist, op } => TraitError::new(
            ErrorCode::Internal,
            format!(
                "{}; failed to save the reclaim record ({})",
                op_error(op).message(),
                persist.code().as_str()
            ),
        ),
        RecordedError::Uncommitted { error, .. } => TraitError::new(
            ErrorCode::Internal,
            format!(
                "network was changed but its record was not committed: {} ({})",
                error.message(),
                error.code().as_str()
            ),
        ),
        _ => TraitError::new(ErrorCode::Internal, "unexpected recorded operation failure"),
    }
}

/// net の計測を core の [`OpRecorder`] へ流す橋渡し（REPAIR-4）。記録の失敗は操作の結果を変えない。
struct NetOpBridge(Arc<OpRecorder>);

impl NetOpRecorder for NetOpBridge {
    fn record_net_op(&self, sample: &NetOpSample) {
        let Ok(name) = OpName::new(sample.kind().as_str()) else {
            return;
        };
        let outcome = match sample.outcome() {
            NetOpOutcome::Success => OpOutcome::Success,
            _ => OpOutcome::Failure,
        };
        let _ = self.0.record(&name, outcome, sample.latency());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ERR-1: 操作の失敗は元の分類を保ち、カーネルの状態が記録と食い違いうる失敗は分類によらず `Internal` にする。
    #[test]
    fn err1_4723_unsaved_records_become_internal() {
        let busy = || NetError::new(NetErrorCode::Timeout, "lock timed out");
        let map = |e: RecordedError<NetError, ()>| {
            let e = recorded_error(e, |e| net_error_to_trait(&e));
            (e.code(), e.message().to_owned())
        };
        let op = || NetError::new(NetErrorCode::PermissionDenied, "not permitted");
        assert_eq!(
            [
                map(RecordedError::Store(busy())),
                map(RecordedError::Op(op())),
                map(RecordedError::ReclaimUnsaved {
                    persist: busy(),
                    op: op(),
                }),
                map(RecordedError::Uncommitted {
                    error: busy(),
                    value: Box::new(()),
                }),
            ],
            [
                (ErrorCode::Timeout, "lock timed out"),
                (ErrorCode::PermissionDenied, "not permitted"),
                (
                    ErrorCode::Internal,
                    "not permitted; failed to save the reclaim record (TIMEOUT)"
                ),
                (
                    ErrorCode::Internal,
                    "network was changed but its record was not committed: lock timed out (TIMEOUT)"
                ),
            ]
            .map(|(code, message)| (code, message.to_owned()))
        );
    }
}

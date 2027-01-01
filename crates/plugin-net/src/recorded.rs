//! 記録つきの経路（D11）でネットワークの作成・削除とコンテナの接続・切り離しを行う実装（NET-1・PLUG-1・#4723・#4724）。Linux 限定。
//!
//! 呼び出し元は bin（`rpc::NetworkRpcHandler` 経由）。状態をメモリに持たず、要求ごとに `<state_root>/@networks` を開いて
//! `fandhe_container_net::network::recorded` を呼ぶ。プロセスが終わっても記録と資源は残り、別の plugin プロセスが切り離し・削除できる。
//!
//! - 前提（定義）: `NetworkDefinition` は呼び出し側が先に書く。無ければ `NOT_FOUND` を返し、本実装は定義も置き場も作らない。
//!   本番では rootful の `network create` が書く（#5826）
//! - netns の置き場: `<state_root>/@netns`（[`netns_dir`]）。接続のときに無ければ `0700` で作り、shared なマウントの上なら
//!   置き場だけを自分自身へ bind して private にする（`make_dir_private`。#5832）。できなければ net が `FAILED_PRECONDITION` で断る
//! - 前提（権限）: `CAP_NET_ADMIN`（接続・切り離しは netns の作成と pin のため `CAP_SYS_ADMIN` も）は起動側が渡す。無ければ `PERMISSION_DENIED` を返す
//! - 公開（NET-3・REPAIR-4）: 接続の要求に公開の列があるときだけ、全ネットワークの記録から予約表を組み直してから接続する。
//!   組み直しが不完全なら何も作る前に断り、原因の件数を stderr の 1 行に出す（`rebuilt_ports`）
//! - 期限（REPAIR-5・D15）: ロック待ちは全体・ネットワークで各 5 秒、カーネル要求は 1 件 5 秒。公開の照会と投入は、要求の受付から
//!   5 秒までに終える。合計は RPC の上限（10 秒）を超えうる。途中で止められても意図記録が残り、次の作成・削除の先頭の照合が所有トークンで完了か巻き戻しを行う（接続は確定記録が
//!   あるときだけ照合し、無ければ照合せずに断る）。起動側は期限切れを「結果不明」として扱う
//! - 回収できない場合: 所有を証明できない資源（bridge に別名を付ける前に止められたものを含む）、別の boot・network namespace の
//!   意図記録・請求書、作成の失敗で残った請求書。どれも触れずに `FAILED_PRECONDITION` で止まる（手動回収。
//!   `docs/setup/network-reclaim-recovery.md`）
//! - 接続のやり直し: 記録が残る間は `ALREADY_EXISTS`。切り離してからやり直す。意図記録だけが残るとき（接続の途中で落ちた）の
//!   切り離しは、自分のものと証明できた DNAT・veth・netns だけを消す。できなければ何も消さずに `FAILED_PRECONDITION`（手動回収）
//! - 1 つのコンテナがつなげるネットワークは 1 つ。netns の pin をコンテナの ID で置くため、2 つ目への接続は `ALREADY_EXISTS`
//! - 切り離し: 記録だけで行うため、接続したのと別のプロセスでもできる。ホストの再起動の前に接続が済んでいたコンテナは、
//!   資源がもう無いと確かめられたときだけ記録を片付ける（#5834）
//! - 接続の失敗で残った請求書: 切り離しが、残りの全部を自分のものと証明できたときだけ片付ける。残る間は、接続とネットワークの
//!   削除を断る（応答の表は `docs/design/network-wiring.md` の D11「請求書の回収」）
//! - DNS ヘルパー（NET-5・D14）: 接続が、動いていなければ起動する（`dns_start`）。切り離し・接続の失敗・削除が、使うメンバーの
//!   居ないヘルパーを止め、メンバーが残る切り離しは名前を読み直させる（`dns_stop`）
//! - 未実装（REPAIR-3）: `NetworkPlugin` の create_netns・attach・publish_port・detach は `UNIMPLEMENTED`。RPC の接続・切り離しは
//!   契約の違う `RpcNetwork` で受ける。固定アドレスの指定も `UNIMPLEMENTED`

use std::fs::File;
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fandhe_container_core::observability::{OpName, OpOutcome, OpRecorder};
use fandhe_container_core::traits::{
    AttachRequest, AttachResponse, AttachedNetns, CreateNetnsRequest, CreateNetworkRequest,
    DeleteNetworkRequest, DeleteNetworkResponse, DetachRequest, DetachResponse, ErrorCode, IpCidr,
    NetnsStatus, NetworkName, NetworkPlugin, NetworkStatus, PortMapping, PublishPortRequest,
    TraitError,
};
use fandhe_container_net::dns_helper::DnsListenAddr;
use fandhe_container_net::error::{NetError, NetErrorCode};
use fandhe_container_net::instrument::{NetOpOutcome, NetOpRecorder, NetOpSample};
use fandhe_container_net::netlink_route::{IpPrefix, NetlinkRouteSocket};
use fandhe_container_net::netns::{ContainerNetns, make_dir_private};
use fandhe_container_net::network::recorded::{
    PortRegistryRebuild, RecordedError, attach_container_recorded, check_detach_after_reboot,
    create_network_recorded, delete_network_recorded, detach_member_recorded,
    detach_member_recorded_after_reboot, rebuild_port_registry_recorded, reclaim_attach_recorded,
    require_no_attach_claim,
};
use fandhe_container_net::network::{
    ContainerAttachSpec, DeleteStep, NetworkCreateSpec, NetworkDeleteError, PortPublish,
    PortRegistry,
};
pub use fandhe_container_net::network_store::netns_dir;
use fandhe_container_net::network_store::{
    GlobalLockGuard, HostGeneration, InstallMode, MemberId, NetworkDefinition, NetworkLockGuard,
    NetworkStore,
};
use fandhe_container_net::nftables_batch::NetlinkNetfilterSocket;

#[doc(hidden)]
pub use crate::dns_start::HelperStart;
use crate::dns_start::{START_WITHIN, ensure_helper, not_started, start_in_scope};
use crate::dns_stop::{
    STOP_BEFORE_DELETE_WITHIN, STOP_WITHIN, detached, not_stopped, settle_helper,
    stop_unused_helper, with_helper_left,
};
use crate::netsetup::{
    MSG_STATIC_ADDRESS_UNAVAILABLE, NETSETUP_OPERATION_BUDGET, NETSETUP_REQUEST_TIMEOUT,
    derive_netns_name, gateway_for, net_error_to_trait, to_endpoint, to_net_name, with_leftover,
};
use crate::rpc::RpcNetwork;

const MSG_PORT_REBUILD_INCOMPLETE: &str =
    "published ports cannot be verified against the network records";

/// 状態ルートの記録を正として、ネットワークの作成・削除とコンテナの接続・切り離しを行う実装。
pub struct RecordedNetwork {
    state_root: PathBuf,
    recorder: Arc<dyn NetOpRecorder>,
    start_helper: HelperStart,
}

impl RecordedNetwork {
    /// 状態ルート（検証済みの絶対パス）と、記録・netlink・nftables の操作の計測先を渡して作る。ここでは何も開かない。
    ///
    /// `recorder` には RPC の計測と別の記録器を渡す（操作名の種類の合計が `MAX_TRACKED_OPS` を超えうるため。REPAIR-4）。
    pub fn new(state_root: PathBuf, recorder: Arc<OpRecorder>) -> Self {
        Self {
            state_root,
            recorder: Arc::new(NetOpBridge(recorder)),
            start_helper: start_in_scope,
        }
    }

    /// 試験専用（製品からは呼ばない）: DNS ヘルパーの起動の口を差し替える。
    ///
    /// 製品の口は uid 0 を断り、root 所有の `systemd-run` を要るため、`unshare -r` の中で流す試験では使えない（#5837）。
    #[doc(hidden)]
    pub fn with_helper_start_for_test(mut self, start: HelperStart) -> Self {
        self.start_helper = start;
        self
    }

    /// ストアを開き、全体 → ネットワークの順に排他ロックを取って `run` を呼ぶ。定義が無ければ `NotFound`。
    fn with_locked<T>(
        &self,
        name: &NetworkName,
        run: impl FnOnce(&NetworkDefinition, &NetworkLockGuard<'_>) -> Result<T, TraitError>,
    ) -> Result<T, TraitError> {
        self.with_prepared(
            name,
            |_| Ok(()),
            |(), definition, guard| run(definition, guard),
        )
    }

    /// [`Self::with_locked`] の、対象のネットワークをロックする前に `prepare` を挟む版。
    ///
    /// 全ネットワークを順にロックして読む組み直しは、対象をロックした後には呼べないため（同じプロセスで待ち合う）。
    fn with_prepared<P, T>(
        &self,
        name: &NetworkName,
        prepare: impl FnOnce(&GlobalLockGuard<'_>) -> Result<P, TraitError>,
        run: impl FnOnce(P, &NetworkDefinition, &NetworkLockGuard<'_>) -> Result<T, TraitError>,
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
        let prepared = prepare(&global)?;
        let guard = global.lock_network(&name).map_err(store_error)?;
        run(prepared, &definition, &guard)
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
    /// 残っていた DNS ヘルパーは先に止める。止められなければ `Internal` で、資源も記録も消さない（NET-5）。
    fn delete_network(
        &self,
        req: &DeleteNetworkRequest,
    ) -> Result<DeleteNetworkResponse, TraitError> {
        let stop_by = Instant::now() + STOP_BEFORE_DELETE_WITHIN;
        self.with_locked(req.name(), |_, guard| {
            let (route, nft) = self.open_sockets()?;
            check_same_netns(guard, &nft.host_generation().map_err(store_error)?)?;
            stop_unused_helper(guard, stop_by, &*self.recorder).map_err(|e| not_stopped(&e))?;
            // 削除できるのはメンバーの記録が無いネットワークだけなので、解放するポートの予約も無い。
            let mut ports = PortRegistry::awaiting_rebuild();
            let result =
                delete_network_recorded(&route, &nft, guard, &mut ports, NETSETUP_REQUEST_TIMEOUT);
            match result {
                Ok(_) => Ok(DeleteNetworkResponse::new()),
                Err(e) => Err(absent_or_recorded_error(guard, e, |e| {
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

impl RecordedNetwork {
    /// 応答に載せられない ID・パスと固定アドレスは、ストアを開く前に断る（接続の後に応答を組めないと、切り離しが要る）。
    ///
    /// 接続の後の失敗（DNS の再読込・netns の番号の取得）は `Internal` で、記録と資源は残る。戻し方は切り離し。
    ///
    /// 公開は受付（`received`）から 5 秒までに終える。始める分が残っていなければ、何も作らずに `Timeout` で断る（REPAIR-5）。
    /// DNS ヘルパーは、動いていなければ受付から 3 秒までに起動する。起動できなければ、何も作らずに接続を失敗にする（D15）。
    /// ネットワークをロックした後に失敗してメンバーが 1 つも残らなければ、DNS ヘルパーも止める（NET-5）。
    fn attach_by(
        &self,
        req: &AttachRequest,
        publishes: &[PortPublish],
        received: Instant,
    ) -> Result<AttachResponse, TraitError> {
        let publish_deadline = received + NETSETUP_OPERATION_BUDGET;
        let endpoint = to_endpoint(req.container())?;
        let netns_name = derive_netns_name(req.container())?;
        let member = MemberId::new(req.container().as_str()).map_err(store_error)?;
        let dir = netns_dir(&self.state_root);
        let path = dir.join(endpoint.as_str());
        let netns = |(dev, ino)| AttachedNetns::new(netns_name.clone(), path.clone(), dev, ino);
        netns((0, 0))?;
        if req.address().is_some() {
            return Err(TraitError::new(
                ErrorCode::Unimplemented,
                MSG_STATIC_ADDRESS_UNAVAILABLE,
            ));
        }
        let prepare = |global: &GlobalLockGuard<'_>| {
            rebuilt_ports(global, publishes, publish_deadline, &mut io::stderr())
        };
        let attach = |mut ports: PortRegistry,
                      guard: &NetworkLockGuard<'_>|
         -> Result<AttachResponse, TraitError> {
            let Some(realized) = guard.realized().map_err(store_error)? else {
                return Err(match has_no_records(guard)? {
                    true => not_found(),
                    false => {
                        TraitError::new(ErrorCode::FailedPrecondition, "network is not realized")
                    }
                });
            };
            // net の接続も同じ判定をするが、断るときに netns の置き場を作らないよう先に確かめる。
            require_no_attach_claim(guard, &endpoint).map_err(store_error)?;
            let (route, nft) = self.open_sockets()?;
            check_same_netns(guard, &nft.host_generation().map_err(store_error)?)?;
            let network = realized.to_created(Default::default());
            let spec = ContainerAttachSpec::new(endpoint, &network, dir.clone())
                .and_then(|spec| spec.with_port_publishes(publishes.to_vec()))
                .map(|spec| spec.with_publish_deadline(publish_deadline))
                .map_err(store_error)?;
            // ロック待ちと組み直しで時間を使い切っていれば、何も作らずに断る。
            spec.ensure_publish_time().map_err(store_error)?;
            let listen = DnsListenAddr::for_network(&network).map_err(store_error)?;
            let (start_by, start) = (received + START_WITHIN, self.start_helper);
            // bridge が無ければ起動しない。続く接続が断り、再起動の前の作りかけ・消しかけの記録も片付ける（#6093）。
            match route.link_index(&network.bridge, NETSETUP_REQUEST_TIMEOUT) {
                Ok(_) => ensure_helper(guard, listen, start_by, start, &*self.recorder),
                Err(e) if e.code() == NetErrorCode::NotFound => Ok(()),
                Err(e) => Err(e),
            }
            .map_err(|e| not_started(&e))?;
            ensure_dir(&dir)?;
            // 失敗はここで返さない。置き場が shared のままなら net が pin の前に断るので、応答の種類と順序が変わらない。
            let private = make_dir_private(&dir);
            let attached = attach_container_recorded(
                &route,
                &nft,
                guard,
                &member,
                &spec,
                &[],
                &mut ports,
                NETSETUP_REQUEST_TIMEOUT,
            )
            .map_err(|e| {
                let e = absent_or_recorded_error(guard, e, |e| {
                    with_leftover(net_error_to_trait(&e.error), e.rollback.leftover.len())
                });
                with_unprepared(missing_resource(guard, e), private)
            })?;
            let identity = netns_identity(&attached.netns)
                .map_err(|_| attached_but("the netns identity is unavailable"))?;
            let address = IpCidr::new(attached.address.addr(), attached.address.prefix_len())
                .map_err(|_| attached_but("the assigned address is invalid"))?;
            Ok(AttachResponse::new(
                req.network().clone(),
                req.container().clone(),
                address,
                Some(realized.gateway().addr()),
            )
            .with_netns(netns(identity)?))
        };
        self.with_prepared(req.network(), prepare, |ports, _, guard| {
            attach(ports, guard).map_err(|e| {
                match stop_unused_helper(guard, received + STOP_WITHIN, &*self.recorder) {
                    Ok(()) => e,
                    Err(stop) => with_helper_left(e, &stop),
                }
            })
        })
    }
}

impl RpcNetwork for RecordedNetwork {
    fn attach_member(
        &self,
        req: &AttachRequest,
        publishes: &[PortPublish],
    ) -> Result<AttachResponse, TraitError> {
        // 期限は受付から数える。ロック待ちと組み直しの時間も含む。
        self.attach_by(req, publishes, Instant::now())
    }

    /// 接続の失敗の請求書が残っていれば先に回収し、続けて確定記録か意図記録を片付ける。期限は両方で 1 つ（REPAIR-5）。
    ///
    /// ホストの再起動の前の記録は、回収より前に分けて再起動後の道へ回す。回せない記録は通常の道が世代の照合で断る（SEC-1）。
    /// どの道のどの結果の後でも、DNS ヘルパーを、メンバーが残らなければ止め、残れば名前を読み直させる（NET-5）。
    fn detach_member(&self, req: &DetachRequest) -> Result<DetachResponse, TraitError> {
        let stop_by = Instant::now() + STOP_WITHIN;
        let endpoint = to_endpoint(req.container())?;
        let member = MemberId::new(req.container().as_str()).map_err(store_error)?;
        let dir = netns_dir(&self.state_root);
        let detach = |guard: &NetworkLockGuard<'_>| -> Result<DetachResponse, TraitError> {
            let started = Instant::now();
            let remaining = || NETSETUP_OPERATION_BUDGET.saturating_sub(started.elapsed());
            let claims = guard.reclaim_records().map_err(store_error)?.attach;
            let claim = claims.iter().find(|c| c.endpoint() == &endpoint);
            let claimed = claim.is_some();
            let held = claim.is_some_and(|c| c.includes_quarantine());
            let sockets = self.open_sockets();
            let (route, nft) = match claimed {
                true => sockets.map_err(|e| claim_kept(e.message(), e.code().as_str()))?,
                false => sockets?,
            };
            if check_detach_after_reboot(&nft, guard, &member, &endpoint, &dir).is_ok() {
                let ports = &mut PortRegistry::awaiting_rebuild();
                let outcome = detach_member_recorded_after_reboot(
                    &route,
                    &nft,
                    guard,
                    &member,
                    &dir,
                    ports,
                    remaining(),
                )
                .map(|_| DetachResponse::new())
                .map_err(|e| {
                    recorded_error(e, |e| missing_resource(guard, net_error_to_trait(&e.error)))
                });
                return done_after_sync(outcome, || guard.sync_removed_records());
            }
            if claimed {
                reclaim_claim(|| {
                    reclaim_attach_recorded(&route, &nft, guard, &endpoint, &dir, remaining())
                })?;
            }
            let outcome = match detach_member_recorded(
                &route,
                &nft,
                guard,
                &member,
                &dir,
                // 予約表は要求ごとに捨てるので、解放する予約は無い。公開の記録はメンバーの記録とともに消える。
                &mut PortRegistry::awaiting_rebuild(),
                remaining(),
            ) {
                Ok(_) => Ok(DetachResponse::new()),
                // 請求書だけが残っていた。その回収で切り離しは済んでいる。
                Err(RecordedError::Store(e)) if claimed && e.code() == NetErrorCode::NotFound => {
                    Ok(DetachResponse::new())
                }
                Err(e) => {
                    let e = absent_or_recorded_error(guard, e, |e| {
                        with_leftover(net_error_to_trait(&e.error), e.report.leftover.len())
                    });
                    Err(match claimed {
                        true => failed_after_claim(e, held),
                        false => e,
                    })
                }
            };
            done_after_sync(outcome, || guard.sync_removed_records())
        };
        self.with_locked(req.network(), |_, guard| {
            let outcome = detach(guard);
            detached(outcome, settle_helper(guard, stop_by, &*self.recorder))
        })
    }
}

/// 接続に渡す予約表。公開があれば記録から組み直し、無ければ組み直し待ちのまま返す（受け口の予約は通らない）。
///
/// 組み直しが不完全なら `FailedPrecondition`（NET-3）。足りない予約のまま公開すると、記録済みの受け口と衝突しうるため。
/// `publish_deadline` までに公開を始める時間が残らなければ、途中で打ち切って `Timeout`（REPAIR-5）。
/// 見つけた問題は `log` へ 1 行で出す（[`rebuild_line`]）。
fn rebuilt_ports(
    global: &GlobalLockGuard<'_>,
    publishes: &[PortPublish],
    publish_deadline: Instant,
    log: &mut impl io::Write,
) -> Result<PortRegistry, TraitError> {
    let mut ports = PortRegistry::awaiting_rebuild();
    if publishes.is_empty() {
        return Ok(ports);
    }
    let started = Instant::now();
    let report = rebuild_port_registry_recorded(global, &mut ports, publish_deadline)
        .map_err(store_error)?;
    if let Some(line) = rebuild_line(&report, started.elapsed()) {
        // 出力の失敗で接続の結果を変えない。
        let _ = writeln!(log, "{line}");
    }
    match report.is_complete() {
        true => Ok(ports),
        false => Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            MSG_PORT_REBUILD_INCOMPLETE,
        )),
    }
}

/// 組み直しで見つけた問題の記録行（REPAIR-4）。問題が無ければ `None`。
///
/// 載せるのは件数と分類だけで、壊れたネットワークの名前は載せない。受け口を特定できない保持だけなら公開を続けるので
/// `warn`（残った DNAT はカーネルの照会が見つける）。
fn rebuild_line(report: &PortRegistryRebuild, elapsed: Duration) -> Option<String> {
    let result = match (report.is_complete(), report.unknown_port_holders) {
        (true, 0) => return None,
        (true, _) => "level=warn op=net.attach.port_rebuild outcome=success",
        (false, _) => {
            "level=error op=net.attach.port_rebuild outcome=error code=FAILED_PRECONDITION"
        }
    };
    let mut codes: Vec<_> = report.broken.iter().map(|(_, c)| c.as_str()).collect();
    codes.sort_unstable();
    codes.dedup();
    Some(format!(
        "{result} elapsed_us={} unknown_port_holders={} conflicts={} broken={} broken_codes={}",
        elapsed.as_micros(),
        report.unknown_port_holders,
        report.conflicts,
        report.broken.len(),
        codes.join(",")
    ))
}

/// 「済んだ」と読める切り離しの結果（成功と `NotFound`）を、消した記録の置き場の同期が通ったときだけ返す。
///
/// 前の切り離しが記録を消した後の同期に失敗していると、記録はもう見えないが、クラッシュの後に戻りうる。同期できなければ
/// `Internal`（もう一度頼む）にする。ほかの失敗は「済んだ」と読めないので、そのまま返す。
fn done_after_sync<T>(
    outcome: Result<T, TraitError>,
    sync: impl FnOnce() -> Result<(), NetError>,
) -> Result<T, TraitError> {
    if outcome
        .as_ref()
        .map_or_else(|e| e.code() == ErrorCode::NotFound, |_| true)
    {
        sync().map_err(|e| partly_reclaimed(e.message(), e.code().as_str()))?;
    }
    outcome
}

/// 残っていた請求書を `reclaim` で回収する。呼び出し元は、請求書があることをロックの下で確かめてから呼ぶ。
///
/// - 戻り値: 資源と請求書が残っていない。請求書の削除の同期だけに失敗したときは 1 回だけやり直す。やり直しの `NotFound` は、
///   net が置き場を同期し直してから返すので回収済みとする（同期がまた失敗すれば `Internal`）
/// - エラー: 証明を終える前なら `FailedPrecondition`（期限切れを含む。何も消していない）、消す段に入った後の失敗は `Internal`
///   （再実行で収束する）
fn reclaim_claim<N, T>(
    mut reclaim: impl FnMut() -> Result<T, RecordedError<Box<NetworkDeleteError<N>>, T>>,
) -> Result<(), TraitError> {
    let error = match reclaim() {
        Ok(_) => return Ok(()),
        Err(RecordedError::Store(e)) => return Err(claim_kept(e.message(), e.code().as_str())),
        Err(RecordedError::Op(e)) if e.step == DeleteStep::Validate => {
            return Err(claim_kept(e.error.message(), e.error.code().as_str()));
        }
        Err(RecordedError::Uncommitted { .. }) => match reclaim() {
            Ok(_) => return Ok(()),
            Err(RecordedError::Store(e)) if e.code() == NetErrorCode::NotFound => return Ok(()),
            Err(e) => e,
        },
        Err(e) => e,
    };
    let e = recorded_error(error, |e| net_error_to_trait(&e.error));
    Err(partly_reclaimed(e.message(), e.code().as_str()))
}

/// 請求書を回収した後に、残った記録の切り離しが失敗したときの応答。
///
/// 隔離つき（`held`）の回収は意図記録の資源も消しているので、証明の失敗も `Internal` にする。隔離つきでなければ、意図記録を
/// 別に証明して断った `FailedPrecondition` をそのまま返す（NET-1・REPAIR-4・#5838）。
fn failed_after_claim(e: TraitError, held: bool) -> TraitError {
    match held || e.code() != ErrorCode::FailedPrecondition {
        true => partly_reclaimed(e.message(), e.code().as_str()),
        false => e,
    }
}

/// 請求書の接続の残りを、何も消さずに断るときの失敗。
fn claim_kept(reason: &str, code: &str) -> TraitError {
    TraitError::new(
        ErrorCode::FailedPrecondition,
        format!("endpoint has a pending reclaim record: {reason} ({code})"),
    )
}

/// 所有を証明して、消す段に入った後の失敗。残りの記録があるので、同じ切り離しの再実行で続きから片付く。
fn partly_reclaimed(reason: &str, code: &str) -> TraitError {
    TraitError::new(
        ErrorCode::Internal,
        format!("failed to finish reclaiming the endpoint: {reason} ({code}); retry the detach"),
    )
}

/// netns の置き場を `0700` で作る。既にあるときの種別・所有者・権限は net が pin の前に検査する（SEC-1）。
fn ensure_dir(dir: &Path) -> Result<(), TraitError> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(TraitError::new(
            match e.kind() {
                io::ErrorKind::PermissionDenied => ErrorCode::PermissionDenied,
                _ => ErrorCode::Internal,
            },
            format!(
                "failed to create the netns directory (errno {})",
                e.raw_os_error().unwrap_or(0)
            ),
        )),
        _ => Ok(()),
    }
}

/// 接続の失敗に、netns の置き場を private にできなかった理由を足す（コードは変えない）。
fn with_unprepared(error: TraitError, private: Result<(), NetError>) -> TraitError {
    match private {
        Ok(()) => error,
        Err(e) => TraitError::new(
            error.code(),
            format!(
                "{}; the netns directory was not made private: {}",
                error.message(),
                e.message()
            ),
        ),
    }
}

/// 作成済みの記録があるのに資源（接続では bridge・テーブル、再起動後の切り離しでは netns の置き場）が無い失敗を
/// `FailedPrecondition` にする。`NotFound` のままだと、呼び出し側がネットワークを未作成・切り離し済みと読む。
fn missing_resource(guard: &NetworkLockGuard<'_>, error: TraitError) -> TraitError {
    if error.code() != ErrorCode::NotFound {
        return error;
    }
    match guard.realized() {
        Ok(None) => error,
        _ => TraitError::new(ErrorCode::FailedPrecondition, error.message().to_owned()),
    }
}

/// netns（nsfs）の (dev, ino)。pin のパスからではなく、作ったときから持つ fd から取る（差し替えの影響を受けない。SEC-1）。
fn netns_identity(netns: &ContainerNetns) -> io::Result<(u64, u64)> {
    let meta = File::from(netns.fd().try_clone_to_owned()?).metadata()?;
    Ok((meta.dev(), meta.ino()))
}

/// 接続は済んだが成功を返せないときの失敗。
fn attached_but(reason: &str) -> TraitError {
    TraitError::new(
        ErrorCode::Internal,
        format!("container was attached but {reason}; detach it before retrying"),
    )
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

/// 資源の記録（確定・意図・メンバー・請求書）が 1 つも無いか。照合の後に呼ぶ。読めないときと、消した記録の
/// 置き場を同期できない（クラッシュの後に戻りうる）ときはエラー（不在とみなさない）。
fn has_no_records(guard: &NetworkLockGuard<'_>) -> Result<bool, TraitError> {
    let reclaim = guard.reclaim_records().map_err(store_error)?;
    let empty = guard.realized().map_err(store_error)?.is_none()
        && guard.realized_intent().map_err(store_error)?.is_none()
        && guard.members().map_err(store_error)?.is_empty()
        && guard.member_intents().map_err(store_error)?.is_empty()
        && reclaim.create.is_none()
        && reclaim.attach.is_empty();
    if empty {
        guard.sync_removed_realized().map_err(store_error)?;
    }
    Ok(empty)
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

/// 資源の記録が 1 つも無いための失敗なら `NotFound`、ほかは [`recorded_error`]。
fn absent_or_recorded_error<E, T>(
    guard: &NetworkLockGuard<'_>,
    error: RecordedError<E, T>,
    op_error: impl FnOnce(E) -> TraitError,
) -> TraitError {
    if matches!(&error, RecordedError::Store(e) if e.code() == NetErrorCode::FailedPrecondition) {
        match has_no_records(guard) {
            Ok(true) => return not_found(),
            Ok(false) => {}
            Err(e) => return e,
        }
    }
    recorded_error(error, op_error)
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
        RecordedError::DnsNotLoaded { error, .. } => attached_but(&format!(
            "the dns helper did not reload: {} ({})",
            error.message(),
            error.code().as_str()
        )),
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
    use fandhe_container_core::traits::ContainerId;
    use fandhe_container_net::network::{EndpointId, NetworkResourceNames, PortProtocol};
    use fandhe_container_net::network_store::{MemberIntent, MemberRecord, RealizedRecord};

    use super::*;
    use crate::test_root::test_root;

    const OLD_BOOT: &str = "00000000-0000-0000-0000-000000000000";

    /// 記録の保存形式（種類ごとに長さと値の行）。
    fn record(magic: &str, fields: &[(&str, &str)]) -> String {
        let line = |(kind, value): &(&str, &str)| format!("{kind} {}\n{value}\n", value.len());
        format!("{magic}\n") + &fields.iter().map(line).collect::<String>()
    }

    /// `192.0.2.10:8080` を公開しているコンテナ `id` の確定記録。
    fn published_member(network: &str, id: &str) -> MemberRecord {
        let token =
            format!("fandhe-net:{network}:1:0:0/ep/{id}/g/00000000000000000000000000000001");
        let text = record(
            "FCMEM1",
            &[
                ("id", id),
                ("endpoint", id),
                ("address", "10.89.1.2/24"),
                ("token", &token),
                ("netns-dir", "/state/@netns"),
                ("netns-dir-id", "4:1"),
                ("table-handle", "9"),
                ("publish", "tcp 192.0.2.10:8080 80 2 3"),
            ],
        );
        MemberRecord::decode(text.as_bytes()).expect("member record")
    }

    /// ホストの世代 `boot_id`・`netns` で作った `web` の作成済みの記録。
    fn realized(boot_id: &str, netns: &str) -> RealizedRecord {
        let name = fandhe_container_net::network::NetworkName::new("web").expect("name");
        let names = NetworkResourceNames::derive(&name).expect("names");
        let text = record(
            "FCREA1",
            &[
                ("name", "web"),
                ("bridge", names.bridge().as_str()),
                ("ifindex", "7"),
                ("token", "fandhe-net:web:1:0:0"),
                ("table", names.table().as_str()),
                ("table-handle", "9"),
                ("boot-id", boot_id),
                ("netns", netns),
                ("gateway", "10.89.1.1/24"),
                ("subnet", "10.89.1.0/24"),
            ],
        );
        RealizedRecord::decode(text.as_bytes()).expect("realized record")
    }

    /// NET-3・REPAIR-4・#5838: 公開の無い接続の予約表は組み直し待ちのまま（受け口の予約を断る。net の `net3_3477_*`）。公開が
    /// あれば、前の boot のものを含む記録の受け口を登録してから渡す。組み直しが不完全なら予約表を渡さず、原因の件数と
    /// 分類を 1 行に出す。
    #[test]
    fn net3_5838_registry_is_handed_out_only_after_a_complete_rebuild() {
        let root = test_root("fc-pnet", "ports");
        let store = NetworkStore::open(&root).expect("store");
        for (name, subnet) in [("web", [10, 89, 1, 0]), ("db", [10, 89, 2, 0])] {
            let subnet = IpPrefix::new(std::net::IpAddr::from(subnet), 24).expect("subnet");
            store
                .create(&NetworkDefinition::bridge(name, subnet).expect("definition"))
                .expect("create");
        }
        let global = store.lock_global_exclusive().expect("global lock");
        let network = |name| fandhe_container_net::network::NetworkName::new(name).expect("name");
        let endpoint = |id| EndpointId::new(id).expect("endpoint");
        let port = |host_port| {
            let addr = std::net::Ipv4Addr::new(192, 0, 2, 10);
            PortPublish::new(PortProtocol::Tcp, addr, host_port, 80).expect("publish")
        };
        {
            let web = global.lock_network(&network("web")).expect("lock");
            web.commit_realized(&realized(OLD_BOOT, "4:4026531840"))
                .expect("realized");
            web.commit_member(&published_member("web", "c1"))
                .expect("member");
        }

        let mut log = Vec::new();
        let enough = Instant::now() + Duration::from_secs(600);
        let ports = rebuilt_ports(&global, &[], enough, &mut log).expect("nothing to publish");
        assert_eq!((ports.is_awaiting_rebuild(), ports.len()), (true, 0));
        let ports = rebuilt_ports(&global, &[port(8081)], enough, &mut log).expect("complete");
        assert_eq!((ports.is_awaiting_rebuild(), ports.len()), (false, 1));
        assert_eq!(String::from_utf8_lossy(&log), "");

        // 受け口を特定できない保持だけなら、知らせて続ける。
        {
            let db = global.lock_network(&network("db")).expect("lock");
            let address = IpPrefix::new(std::net::IpAddr::from([10, 89, 2, 2]), 24);
            let token = "fandhe-net:db:1:0:0/ep/c3/g/00000000000000000000000000000001";
            let intent = MemberIntent::new(
                MemberId::new("c3").expect("id"),
                endpoint("c3"),
                address.expect("address"),
                token,
            );
            db.write_member_intent(&intent.expect("intent"))
                .expect("write intent");
        }
        let line = |log: &mut Vec<u8>| {
            let line = String::from_utf8(std::mem::take(log)).expect("utf8");
            let (head, tail) = line.split_once(" elapsed_us=").expect("elapsed_us");
            let (elapsed, tail) = tail.split_once(' ').expect("counts");
            elapsed.parse::<u64>().expect("elapsed_us");
            (head.to_owned(), tail.to_owned())
        };
        rebuilt_ports(&global, &[port(8081)], enough, &mut log).expect("complete");
        assert_eq!(
            line(&mut log),
            (
                "level=warn op=net.attach.port_rebuild outcome=success".to_owned(),
                "unknown_port_holders=1 conflicts=0 broken=0 broken_codes=\n".to_owned()
            )
        );

        // 作成済みの記録が無いのにメンバーがあり（`broken`）、受け口も `web` の c1 と重なる（`conflicts`）。
        global
            .lock_network(&network("db"))
            .expect("lock")
            .commit_member(&published_member("db", "c2"))
            .expect("member");
        let e = rebuilt_ports(&global, &[port(8081)], enough, &mut log).expect_err("incomplete");
        assert_eq!(
            (e.code(), e.message()),
            (ErrorCode::FailedPrecondition, MSG_PORT_REBUILD_INCOMPLETE)
        );
        assert_eq!(
            line(&mut log),
            (
                "level=error op=net.attach.port_rebuild outcome=error code=FAILED_PRECONDITION"
                    .to_owned(),
                "unknown_port_holders=1 conflicts=1 broken=1 broken_codes=FAILED_PRECONDITION\n"
                    .to_owned()
            )
        );
    }

    /// NET-1・NET-3・REPAIR-5・#5838: 予約表を組み直しきれないときと、公開の時間が残っていないときは、netns の置き場も作らずに
    /// 断る。公開の無い接続は、期限が過ぎていても先へ進む（権限か資源が無いので、その先のカーネル操作で失敗する）。
    #[test]
    fn net3_5838_published_attach_is_refused_before_the_netns_dir_is_made() {
        let root = test_root("fc-pnet", "late");
        let store = NetworkStore::open(&root).expect("store");
        for (name, subnet) in [("web", [10, 89, 1, 0]), ("db", [10, 89, 2, 0])] {
            let subnet = IpPrefix::new(std::net::IpAddr::from(subnet), 24).expect("subnet");
            store
                .create(&NetworkDefinition::bridge(name, subnet).expect("definition"))
                .expect("create");
        }
        let now = HostGeneration::current().expect("generation");
        let netns = format!("{}:{}", now.netns().dev(), now.netns().ino());
        {
            let global = store.lock_global_exclusive().expect("global lock");
            let web = fandhe_container_net::network::NetworkName::new("web").expect("name");
            let web = global.lock_network(&web).expect("lock");
            web.commit_realized(&realized(now.boot_id(), &netns))
                .expect("realized");
        }
        let plugin = RecordedNetwork::new(root.to_path_buf(), Arc::new(OpRecorder::new()));
        let request = AttachRequest::new(
            NetworkName::new("web").expect("name"),
            ContainerId::new("c2").expect("id"),
        );
        let addr = std::net::Ipv4Addr::new(192, 0, 2, 10);
        let port = [PortPublish::new(PortProtocol::Tcp, addr, 8081, 80).expect("publish")];
        // `left` は公開の期限までの残り。
        let refused = |publishes: &[PortPublish], left: Duration| {
            let received = Instant::now() + left - NETSETUP_OPERATION_BUDGET;
            let e = plugin
                .attach_by(&request, publishes, received)
                .expect_err("no bridge");
            (e.code(), e.message().to_owned())
        };

        let enough = Duration::from_secs(600);
        let broken = root.join("@networks/db/realized");
        std::fs::write(&broken, "broken").expect("break the record");
        assert_eq!(
            refused(&port, enough),
            (
                ErrorCode::FailedPrecondition,
                MSG_PORT_REBUILD_INCOMPLETE.to_owned()
            )
        );
        // 期限を過ぎていれば、壊れた記録を読む前に打ち切る（#6138）。
        let late = (
            ErrorCode::Timeout,
            "not enough time left to publish ports".to_owned(),
        );
        assert_eq!(refused(&port, Duration::ZERO), late);
        std::fs::remove_file(&broken).expect("repair the record");
        assert_eq!(refused(&port, Duration::ZERO), late);
        assert!(!netns_dir(&root).exists());

        let (code, message) = refused(&[], Duration::ZERO);
        assert!(
            matches!(
                code,
                ErrorCode::PermissionDenied | ErrorCode::FailedPrecondition
            ),
            "{message}"
        );
        assert!(netns_dir(&root).exists());
    }

    /// NET-1・ERR-1・#5832: 置き場を private にできなかった理由は文言に足すだけで、接続の失敗のコードは変えない。
    #[test]
    fn net1_5832_unprepared_reason_keeps_the_attach_code() {
        let map = |private| {
            let e = TraitError::new(ErrorCode::FailedPrecondition, "on a shared mount");
            let e = with_unprepared(e, private);
            (e.code(), e.message().to_owned())
        };
        let denied = NetError::new(NetErrorCode::PermissionDenied, "bind failed: errno 1");
        assert_eq!(
            [map(Ok(())), map(Err(denied))],
            [
                "on a shared mount",
                "on a shared mount; the netns directory was not made private: bind failed: errno 1",
            ]
            .map(|m| (ErrorCode::FailedPrecondition, m.to_owned()))
        );
    }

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
                map(RecordedError::DnsNotLoaded {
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
                (
                    ErrorCode::Internal,
                    "container was attached but the dns helper did not reload: lock timed out \
                     (TIMEOUT); detach it before retrying"
                ),
            ]
            .map(|(code, message)| (code, message.to_owned()))
        );
    }

    /// NET-1・REPAIR-4・#5834: 資源を消した後に請求書を消せたか分からないときは 1 回だけやり直す。もう無く、置き場の同期も
    /// 通った（`NotFound`）なら回収済み、同期の失敗を含むほかの失敗は消した後なので `Internal`。1 回目の失敗なら何も消して
    /// いないので、分類によらず `FailedPrecondition`。
    #[test]
    fn net1_5834_uncommitted_reclaim_is_retried_once() {
        type Reclaim = Result<(), RecordedError<Box<NetworkDeleteError>, ()>>;
        let store = |code| -> Reclaim { Err(RecordedError::Store(NetError::new(code, "why"))) };
        let uncommitted = || -> Reclaim {
            Err(RecordedError::Uncommitted {
                error: NetError::new(NetErrorCode::Internal, "sync failed"),
                value: Box::new(()),
            })
        };
        let kept = |code| {
            let message = format!("endpoint has a pending reclaim record: why ({code})");
            Err((ErrorCode::FailedPrecondition, message))
        };
        let partly = |reason: &str| {
            let message =
                format!("failed to finish reclaiming the endpoint: {reason}; retry the detach");
            Err((ErrorCode::Internal, message))
        };
        for (results, expected) in [
            (vec![Ok(())], Ok(())),
            (vec![uncommitted(), Ok(())], Ok(())),
            (vec![uncommitted(), store(NetErrorCode::NotFound)], Ok(())),
            // 請求書はもう無いが、置き場の同期がまた失敗した。
            (
                vec![uncommitted(), store(NetErrorCode::Internal)],
                partly("why (INTERNAL)"),
            ),
            (
                vec![uncommitted(), store(NetErrorCode::Timeout)],
                partly("why (TIMEOUT)"),
            ),
            (
                vec![uncommitted(), uncommitted()],
                partly(
                    "network was changed but its record was not committed: sync failed (INTERNAL) \
                     (INTERNAL)",
                ),
            ),
            (vec![store(NetErrorCode::Timeout)], kept("TIMEOUT")),
            (vec![store(NetErrorCode::NotFound)], kept("NOT_FOUND")),
        ] {
            let mut results = results.into_iter();
            let outcome = reclaim_claim(|| results.next().expect("one retry at most"))
                .map_err(|e| (e.code(), e.message().to_owned()));
            assert_eq!(outcome, expected);
            assert!(results.next().is_none(), "every result must be consumed");
        }
    }

    /// NET-1・REPAIR-4・#5838: 隔離つきの請求書で DNAT などを消した後は、意図記録を証明し直せなくても「何も消していない」と
    /// 読める `FailedPrecondition` を返さない。隔離つきでなければ、別に証明した意図記録の拒否をそのまま返す。
    #[test]
    fn net1_5838_failure_after_a_held_claim_is_internal() {
        use ErrorCode::{FailedPrecondition, Internal, Timeout};
        for (held, code, expected) in [
            (true, FailedPrecondition, Internal),
            (true, Timeout, Internal),
            (false, FailedPrecondition, FailedPrecondition),
            (false, Timeout, Internal),
        ] {
            let e = failed_after_claim(TraitError::new(code, "why"), held);
            let message = match expected {
                Internal => format!(
                    "failed to finish reclaiming the endpoint: why ({}); retry the detach",
                    code.as_str()
                ),
                _ => "why".to_owned(),
            };
            assert_eq!((e.code(), e.message()), (expected, message.as_str()));
        }
    }

    /// NET-1・REPAIR-4・#5834: 頼み直した切り離しは、消した記録の置き場を同期できるまで、成功とも `NotFound` とも答えない。
    /// 「済んだ」と読めない失敗は、同期せずにそのまま返す。
    #[test]
    fn net1_5834_detach_is_not_done_until_the_reclaim_is_synced() {
        let error = |code| Err(TraitError::new(code, "why"));
        let unsynced = "failed to finish reclaiming the endpoint: sync failed (INTERNAL); \
                        retry the detach";
        for (outcome, on_failure) in [
            (Ok(()), Some(unsynced)),
            (error(ErrorCode::NotFound), Some(unsynced)),
            (error(ErrorCode::FailedPrecondition), None),
            (error(ErrorCode::Internal), None),
        ] {
            let plain =
                |r: Result<(), TraitError>| r.map_err(|e| (e.code(), e.message().to_owned()));
            let same = plain(outcome.clone());
            assert_eq!(plain(done_after_sync(outcome.clone(), || Ok(()))), same);
            let failed = done_after_sync(outcome, || {
                Err(NetError::new(NetErrorCode::Internal, "sync failed"))
            });
            let expected = match on_failure {
                Some(message) => Err((ErrorCode::Internal, message.to_owned())),
                None => same,
            };
            assert_eq!(plain(failed), expected);
        }
    }
}

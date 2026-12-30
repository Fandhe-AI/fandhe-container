//! 接続の途中で落ちて残った host veth と netns の pin の回収（NET-1・SEC-1・REPAIR-4）。
//!
//! 役割: `network::recorded` が、確定記録の無い接続の残りを片付けるときに呼ぶ。入力は次のどちらか。
//! - 意図記録（[`reclaim_pending_attach`]）と、接続の失敗で残った請求書（[`reclaim_claimed_attach`]）
//! - 消すのは host veth と pin だけ。どちらも、その接続の所有トークン（接続ごとに違う）と一致するものに限る
//! - 先に全部を証明し、1 つでも証明できなければ何も変えずに `FailedPrecondition` で断る（手動回収は
//!   `docs/setup/network-reclaim-recovery.md`）
//! - 途中で失敗しても記録は残る。各段は「既に無い」を回収済みとして扱うので、再実行で収束する
//!
//! 前提（呼び出し元が確かめる）: 排他ロック、`realized` の世代が現在と同じ、確定記録が無い（意図記録なら請求書も）。
//! 稼働中の接続の pin と veth も所有の証明には通るため、確定記録があるメンバーに使ってはならない。

use std::path::{Path, PathBuf};

use super::*;
use crate::netns::{self, ContainerNetns};
use crate::network::delete::{DeleteOps as _, fail, state_of};
use crate::network::{
    DeleteResource, DeleteStep, FailedAttachClaim, NetworkDeleteError, NetworkDeleteReport,
    ResourceState, host_owner_token, host_token_is_for,
};
use crate::network_store::MemberIntent;

/// 回収が使うカーネル操作の境界（照会は [`ReconcileOps`] と共用）。
pub(super) trait PendingAttachOps: ReconcileOps {
    /// 開いて固定した pin の置き場。証明から削除まで持ち続け、パスを開き直さない（SEC-1）。
    type PinDir;
    /// 置き場を開き、実体が記録した識別子のものであることを確かめる。何も変えない。
    fn open_pin_dir(&self, dir: &NetnsDirRecord) -> Result<Self::PinDir, NetError>;
    /// 置き場 `dir` の pin が `token` の接続のものか、または無いことを確かめる。何も変えない。
    fn prove_pin(
        &self,
        dir: &Self::PinDir,
        endpoint: &EndpointId,
        token: &str,
    ) -> Result<(), NetError>;
    /// `prove_pin` と同じ証明をしてから pin を外す。既に無ければ `Ok`。
    fn unpin(&self, dir: &Self::PinDir, endpoint: &EndpointId, token: &str)
    -> Result<(), NetError>;
    /// ifindex 指定で link を消す（veth は peer も消える）。
    fn delete_link(&self, link: IfIndex) -> Result<(), NetError>;
    /// 全体の期限を過ぎたか（REPAIR-5）。
    fn deadline_exceeded(&self) -> bool;
}

impl PendingAttachOps for LinuxReconcileOps<'_> {
    type PinDir = netns::PinDir;

    fn open_pin_dir(&self, dir: &NetnsDirRecord) -> Result<netns::PinDir, NetError> {
        netns::open_recorded_pin_dir(dir.path(), dir.dir_id())
    }

    fn prove_pin(
        &self,
        dir: &netns::PinDir,
        endpoint: &EndpointId,
        token: &str,
    ) -> Result<(), NetError> {
        netns::prove_owned_in(dir, endpoint, token)
    }

    fn unpin(
        &self,
        dir: &netns::PinDir,
        endpoint: &EndpointId,
        token: &str,
    ) -> Result<(), NetError> {
        netns::unpin_owned_in(dir, endpoint, token)
    }

    fn delete_link(&self, link: IfIndex) -> Result<(), NetError> {
        self.inner.delete_link(link)
    }

    fn deadline_exceeded(&self) -> bool {
        self.inner.deadline_exceeded()
    }
}

/// 証明できなかったときの拒否。`what` は固定文言で、アドレス・トークン・名前を載せない。
fn unproven(what: &str, cause: Option<&NetError>) -> NetError {
    let cause = cause.map_or_else(String::new, |e| format!(" ({})", e.code().as_str()));
    NetError::new(
        NetErrorCode::FailedPrecondition,
        format!("unfinished attach left resources: {what}{cause}; manual reclaim required"),
    )
}

/// 所有の証明を終えた回収の対象。`None` は、記録が残りとして挙げていない資源。
struct Proven<'a, D> {
    endpoint: &'a EndpointId,
    /// 接続の所有トークン。
    token: &'a str,
    /// host veth の接続時の名前（報告用）と、残っていればその ifindex。
    veth: Option<(IfName, Option<IfIndex>)>,
    /// 固定した pin の置き場と、そのパス（報告用）。
    dir: Option<(D, PathBuf)>,
}

/// 意図記録の接続の残りを証明する。
fn prove_intent<'a, O: PendingAttachOps>(
    ops: &O,
    realized: &RealizedRecord,
    intent: &'a MemberIntent,
) -> Result<Proven<'a, O::PinDir>, NetError> {
    let network = NetworkResourceNames::derive(realized.name())?;
    if !host_token_is_for(realized.token(), intent.endpoint(), intent.token()) {
        return Err(unproven("record is from another network", None));
    }
    let dir = intent
        .netns_dir_record()
        .ok_or_else(|| unproven("record has no netns directory identity", None))?;

    // アドレスを空きへ戻すので、そこへ転送する DNAT が無いことを転送先から直接確かめる（NET-3）。
    let targets = ops
        .dnat_targets(network.table())
        .map_err(|e| unproven("port rules cannot be read", Some(&e)))?;
    if !matches!(intent.address().addr(), std::net::IpAddr::V4(a) if !targets.contains(&a)) {
        return Err(unproven("port rules remain", None));
    }
    let pin_dir = ops
        .open_pin_dir(&dir)
        .map_err(|e| unproven("netns pin ownership not proven", Some(&e)))?;
    prove_resources(
        ops,
        realized,
        intent.endpoint(),
        intent.token(),
        true,
        Some((pin_dir, dir.path().to_owned())),
    )
}

/// 請求書の接続の残りを証明する。`token` は請求書から組んだ接続の所有トークン、`netns_dir` は固定設定の置き場。
/// 条件と理由は `docs/design/network-wiring.md` の D11「請求書の回収」。
fn prove_claim<'a, O: PendingAttachOps>(
    ops: &O,
    realized: &RealizedRecord,
    claim: &'a FailedAttachClaim,
    token: &'a str,
    netns_dir: &Path,
) -> Result<Proven<'a, O::PinDir>, NetError> {
    if claim.token() != realized.token() {
        return Err(unproven("record is from another network", None));
    }
    // アドレス・ポート予約・DNAT が残りうる。消してよいかを請求書だけでは決められない（NET-3）。
    if claim.includes_quarantine() {
        return Err(unproven("address or port rules are held", None));
    }
    let dir = if claim.includes_netns() {
        // 別の置き場を見て「pin は無い」と誤らないよう、pin を作った置き場と同じ実体に限る。
        let id = claim
            .pin_dir()
            .ok_or_else(|| unproven("record has no netns directory identity", None))?;
        let dir = ops
            .open_pin_dir(&NetnsDirRecord::new(netns_dir.to_owned(), id))
            .map_err(|e| unproven("netns directory not proven", Some(&e)))?;
        Some((dir, netns_dir.to_owned()))
    } else {
        None
    };
    prove_resources(
        ops,
        realized,
        claim.endpoint(),
        token,
        claim.includes_veth(),
        dir,
    )
}

/// pin（`dir` があるとき）と host veth（`veth` のとき）が、`token` の接続のものか、または無いことを確かめる。何も変えない。
fn prove_resources<'a, O: PendingAttachOps>(
    ops: &O,
    realized: &RealizedRecord,
    endpoint: &'a EndpointId,
    token: &'a str,
    veth: bool,
    dir: Option<(O::PinDir, PathBuf)>,
) -> Result<Proven<'a, O::PinDir>, NetError> {
    let names = VethNames::derive(endpoint)?;
    if let Some((dir, _)) = &dir {
        ops.prove_pin(dir, endpoint, token)
            .map_err(|e| unproven("netns pin ownership not proven", Some(&e)))?;
    }
    let veth = if veth {
        Some((
            names.host().clone(),
            prove_veth(ops, realized, names.host(), token)?,
        ))
    } else {
        None
    };
    Ok(Proven {
        endpoint,
        token,
        veth,
        dir,
    })
}

/// `token` の接続の host veth が残っていれば ifindex、無ければ `None`。`host` から名前を変えられていても見つける。
fn prove_veth<O: PendingAttachOps>(
    ops: &O,
    realized: &RealizedRecord,
    host: &IfName,
    token: &str,
) -> Result<Option<IfIndex>, NetError> {
    let links = find_host_veth(ops, host, token)
        .map_err(|e| unproven("host veth cannot be read", Some(&e)))?;
    let link = match links.as_slice() {
        [] => return Ok(None),
        [link] => link,
        _ => {
            return Err(unproven(
                "host veth ownership token is on several links",
                None,
            ));
        }
    };
    if link.alias.as_deref() != Some(token) {
        return Err(unproven("host veth ownership not proven", None));
    }
    // bridge へつなぐ前に落ちていれば master は無い。あれば、決まった名前の自分の bridge に限る。
    let network = NetworkResourceNames::derive(realized.name())?;
    if let Some(master) = link.master
        && !owned_bridge_index(ops, network.bridge(), realized.token())
            .is_ok_and(|bridge| bridge == master)
    {
        return Err(unproven("host veth is attached elsewhere", None));
    }
    Ok(Some(link.index))
}

/// 証明を終えた資源を host veth → pin の順に消す。既に無いものは消したものとして報告する。
///
/// - エラー: 失敗した手順と取り残し。`expired` が真なら pin を外す前に `Timeout` で止める
fn remove_proven<O: PendingAttachOps, N>(
    ops: &O,
    proven: Proven<'_, O::PinDir>,
    expired: impl Fn() -> bool,
) -> Result<NetworkDeleteReport, NetworkDeleteError<N>> {
    let mut report = NetworkDeleteReport::default();
    let pin = proven.dir.map(|(dir, path)| {
        let path = path.join(proven.endpoint.as_str());
        (dir, DeleteResource::Netns(path))
    });
    if let Some((host, index)) = proven.veth {
        let link = DeleteResource::Veth(host);
        match index.map_or(Ok(()), |index| ops.delete_link(index)) {
            Err(e) if e.code() != NetErrorCode::NotFound => {
                report.leftover.push((link, state_of(e.code())));
                if let Some((_, pin)) = pin {
                    report.leftover.push((pin, ResourceState::Unknown));
                }
                return Err(fail(e, DeleteStep::DeleteVeth, report, Vec::new()));
            }
            _ => report.removed.push(link),
        }
    }
    let Some((dir, pin)) = pin else {
        return Ok(report);
    };
    let unpinned = if expired() {
        Err(timed_out())
    } else {
        ops.unpin(&dir, proven.endpoint, proven.token)
    };
    match unpinned {
        Ok(()) => {
            report.removed.push(pin);
            Ok(report)
        }
        Err(e) => {
            report.leftover.push((pin, state_of(e.code())));
            Err(fail(e, DeleteStep::UnpinNetns, report, Vec::new()))
        }
    }
}

fn timed_out() -> NetError {
    NetError::new(NetErrorCode::Timeout, "reclaim deadline exceeded")
}

/// 意図記録 `intent` の host veth と pin を、所有を証明してから消す（OS 非依存の手順）。前提はモジュール doc。
///
/// - 戻り値: 消したもの、または既に無かったものの報告。記録とアドレスの解放は呼び出し元が行う
/// - エラー: 証明できなければ何も変えず `DeleteStep::Validate`。証明の後の失敗は、その手順と取り残し
pub(super) fn reclaim_pending_attach_with<O: PendingAttachOps, N>(
    ops: &O,
    realized: &RealizedRecord,
    intent: &MemberIntent,
) -> Result<NetworkDeleteReport, NetworkDeleteError<N>> {
    match prove_intent(ops, realized, intent) {
        Ok(proven) => remove_proven(ops, proven, || false),
        Err(e) => Err(rejected(e)),
    }
}

/// 何も変えずに断るときの失敗。
fn rejected<N>(e: NetError) -> NetworkDeleteError<N> {
    let report = NetworkDeleteReport::default();
    fail(e, DeleteStep::Validate, report, Vec::new())
}

/// 接続の失敗で残った請求書 `claim` の host veth と pin を、全部の所有を証明してから消す（OS 非依存の手順）。
///
/// - 前提: モジュール doc。`netns_dir` は接続時と同じ固定設定
/// - 戻り値: 消したもの、または既に無かったものの報告。請求書は呼び出し元が消す
/// - エラー: 証明できない、または証明の間に期限を過ぎたら、何も変えず `DeleteStep::Validate`。後の失敗は手順と取り残し
pub(super) fn reclaim_claimed_attach_with<O: PendingAttachOps, N>(
    ops: &O,
    realized: &RealizedRecord,
    claim: &FailedAttachClaim,
    netns_dir: &Path,
) -> Result<NetworkDeleteReport, NetworkDeleteError<N>> {
    let token = host_owner_token(claim.token(), claim.endpoint(), claim.generation());
    let proven = prove_claim(ops, realized, claim, &token, netns_dir);
    if ops.deadline_exceeded() {
        return Err(rejected(timed_out()));
    }
    match proven {
        Ok(proven) => remove_proven(ops, proven, || ops.deadline_exceeded()),
        Err(e) => Err(rejected(e)),
    }
}

/// [`reclaim_pending_attach_with`] の Linux 実装。`timeout` は全体で 1 つの期限（REPAIR-5）。
///
/// `CAP_NET_ADMIN`（と unpin の `CAP_SYS_ADMIN`）は呼び出し側の責務。
pub(crate) fn reclaim_pending_attach(
    route: &NetlinkRouteSocket,
    nft: &NetlinkNetfilterSocket,
    realized: &RealizedRecord,
    intent: &MemberIntent,
    timeout: Duration,
) -> Result<NetworkDeleteReport, NetworkDeleteError<ContainerNetns>> {
    reclaim_pending_attach_with(&bounded_ops(route, nft, timeout), realized, intent)
}

/// [`reclaim_claimed_attach_with`] の Linux 実装。`netns_dir` は接続時と同じ固定設定、`timeout` は全体で 1 つの期限（REPAIR-5）。
///
/// 権限は [`reclaim_pending_attach`] と同じ。
pub(crate) fn reclaim_claimed_attach(
    route: &NetlinkRouteSocket,
    nft: &NetlinkNetfilterSocket,
    realized: &RealizedRecord,
    claim: &FailedAttachClaim,
    netns_dir: &Path,
    timeout: Duration,
) -> Result<NetworkDeleteReport, NetworkDeleteError<ContainerNetns>> {
    let ops = bounded_ops(route, nft, timeout);
    reclaim_claimed_attach_with(&ops, realized, claim, netns_dir)
}

/// 今から `timeout` を全体の期限とするカーネル操作。
fn bounded_ops<'a>(
    route: &'a NetlinkRouteSocket,
    nft: &'a NetlinkNetfilterSocket,
    timeout: Duration,
) -> LinuxReconcileOps<'a> {
    LinuxReconcileOps {
        inner: LinuxDeleteOps {
            route,
            nft,
            timeout,
            deadline: Some(crate::sys::Deadline::after(timeout)),
            rebooted: false,
        },
    }
}

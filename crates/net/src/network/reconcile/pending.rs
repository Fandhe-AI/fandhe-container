//! 接続の途中で落ち、意図記録だけが残ったメンバーの回収（NET-1・SEC-1・REPAIR-4）。
//!
//! 役割: 記録だけからの detach が、確定記録は無く意図記録があるときに使う手順。detach からの呼び出しは後続（#5833・REPAIR-3）。
//! - 消すのは host veth と netns の pin だけ。どちらも、意図記録の所有トークン（接続ごとに違う）と一致するものに限る
//! - 先に全部を証明し、1 つでも証明できなければ何も変えずに `FailedPrecondition` で断る（手動回収は
//!   `docs/setup/network-reclaim-recovery.md`）
//! - 途中で失敗しても意図記録は残る。各段は「既に無い」を回収済みとして扱うので、再実行で収束する
//!
//! 前提（呼び出し元が確かめる）: 排他ロック、`realized` の世代が現在と同じ、確定記録も請求書も無い。
//! 稼働中の接続の pin と veth も所有の証明には通るため、確定記録があるメンバーに使ってはならない。

use super::*;
use crate::netns::{self, ContainerNetns};
use crate::network::delete::{DeleteOps as _, fail, state_of};
use crate::network::{
    DeleteResource, DeleteStep, NetworkDeleteError, NetworkDeleteReport, ResourceState,
    host_token_is_for,
};
use crate::network_store::MemberIntent;

/// 回収が使うカーネル操作の境界（照会は [`ReconcileOps`] と共用）。
pub(super) trait PendingAttachOps: ReconcileOps {
    /// 置き場 `dir` の pin が `token` の接続のものか、または無いことを確かめる。何も変えない。
    fn prove_pin(
        &self,
        dir: &NetnsDirRecord,
        endpoint: &EndpointId,
        token: &str,
    ) -> Result<(), NetError>;
    /// `prove_pin` と同じ証明をしてから pin を外す。既に無ければ `Ok`。
    fn unpin(
        &self,
        dir: &NetnsDirRecord,
        endpoint: &EndpointId,
        token: &str,
    ) -> Result<(), NetError>;
    /// ifindex 指定で link を消す（veth は peer も消える）。
    fn delete_link(&self, link: IfIndex) -> Result<(), NetError>;
}

impl PendingAttachOps for LinuxReconcileOps<'_> {
    fn prove_pin(
        &self,
        dir: &NetnsDirRecord,
        endpoint: &EndpointId,
        token: &str,
    ) -> Result<(), NetError> {
        netns::prove_owned_in(dir.path(), dir.dir_id(), endpoint, token)
    }

    fn unpin(
        &self,
        dir: &NetnsDirRecord,
        endpoint: &EndpointId,
        token: &str,
    ) -> Result<(), NetError> {
        netns::unpin_owned_in(dir.path(), dir.dir_id(), endpoint, token)
    }

    fn delete_link(&self, link: IfIndex) -> Result<(), NetError> {
        self.inner.delete_link(link)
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

/// 所有の証明を終えた回収の対象。
struct Proven {
    names: VethNames,
    /// 残っている host veth。無ければ `None`。
    veth: Option<IfIndex>,
    dir: NetnsDirRecord,
}

fn prove<O: PendingAttachOps>(
    ops: &O,
    realized: &RealizedRecord,
    intent: &MemberIntent,
) -> Result<Proven, NetError> {
    let network = NetworkResourceNames::derive(realized.name())?;
    let names = VethNames::derive(intent.endpoint())?;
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

    ops.prove_pin(&dir, intent.endpoint(), intent.token())
        .map_err(|e| unproven("netns pin ownership not proven", Some(&e)))?;

    let veth = match ops.link_attachment(names.host()) {
        Err(e) if e.code() == NetErrorCode::NotFound => None,
        Err(e) => return Err(unproven("host veth cannot be read", Some(&e))),
        Ok(link) => {
            if link.alias.as_deref() != Some(intent.token()) {
                return Err(unproven("host veth ownership not proven", None));
            }
            // bridge へつなぐ前に落ちていれば master は無い。あれば自分の bridge に限る。
            if let Some(master) = link.master
                && !matches!(prove_bridge(ops, network.bridge(), realized.token()),
                    Proof::Owned(bridge) if bridge == master)
            {
                return Err(unproven("host veth is attached elsewhere", None));
            }
            Some(link.index)
        }
    };
    Ok(Proven { names, veth, dir })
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
    let mut report = NetworkDeleteReport::default();
    let Proven { names, veth, dir } = match prove(ops, realized, intent) {
        Ok(proven) => proven,
        Err(e) => return Err(fail(e, DeleteStep::Validate, report, Vec::new())),
    };
    let link = DeleteResource::Veth(names.host().clone());
    let pin = DeleteResource::Netns(dir.path().join(intent.endpoint().as_str()));
    match veth.map_or(Ok(()), |index| ops.delete_link(index)) {
        Err(e) if e.code() != NetErrorCode::NotFound => {
            report.leftover.push((link, state_of(e.code())));
            report.leftover.push((pin, ResourceState::Unknown));
            return Err(fail(e, DeleteStep::DeleteVeth, report, Vec::new()));
        }
        _ => report.removed.push(link),
    }
    match ops.unpin(&dir, intent.endpoint(), intent.token()) {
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

/// [`reclaim_pending_attach_with`] の Linux 実装。`timeout` は全体で 1 つの期限（REPAIR-5）。
///
/// `CAP_NET_ADMIN`（と unpin の `CAP_SYS_ADMIN`）は呼び出し側の責務。
#[cfg_attr(not(test), expect(dead_code))]
pub(crate) fn reclaim_pending_attach(
    route: &NetlinkRouteSocket,
    nft: &NetlinkNetfilterSocket,
    realized: &RealizedRecord,
    intent: &MemberIntent,
    timeout: Duration,
) -> Result<NetworkDeleteReport, NetworkDeleteError<ContainerNetns>> {
    let ops = LinuxReconcileOps {
        inner: LinuxDeleteOps {
            route,
            nft,
            timeout,
            deadline: Some(crate::sys::Deadline::after(timeout)),
        },
    };
    reclaim_pending_attach_with(&ops, realized, intent)
}

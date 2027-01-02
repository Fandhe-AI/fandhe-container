//! 接続の途中で落ちて残った DNAT・host veth・送信元の守りの表・netns の pin の回収（NET-1・SEC-1・REPAIR-4）。
//!
//! 役割: `network::recorded` が、確定記録の無い接続の残りを片付けるときに呼ぶ。入力は次のどちらか。
//! - 意図記録（[`reclaim_pending_attach`]）と、接続の失敗で残った請求書（[`reclaim_claimed_attach`]）
//! - 消すのは DNAT・host veth・守りの表・pin。DNAT のほかは、その接続の所有トークン（接続ごとに違う）と一致するものに限る。DNAT は、
//!   作成時と同じ専用テーブルにあり、その接続だけが使うアドレスへ転送するものに限る（#5838）
//! - 先に全部を証明し、1 つでも証明できなければ何も変えずに `FailedPrecondition` で断る（手動回収は
//!   `docs/setup/network-reclaim-recovery.md`）
//! - 途中で失敗しても記録は残る。各段は「既に無い」を回収済みとして扱うので、再実行で収束する
//!
//! 前提（呼び出し元が確かめる）: 排他ロック、`realized` の世代が現在と同じ、確定記録が無い（意図記録なら請求書も）。
//! 稼働中の接続の pin と veth も所有の証明には通るため、確定記録があるメンバーに使ってはならない。

use std::path::{Path, PathBuf};

use super::*;
use crate::netns::{self, ContainerNetns};
use crate::network::delete::{
    DeleteOps as _, fail, judge_source_guard, require_table_owned, state_of,
};
use crate::network::source_guard::SourceGuardRemoval;
use crate::network::{
    DeleteResource, DeleteStep, FailedAttachClaim, MAX_PORT_PUBLISHES, NetworkDeleteError,
    NetworkDeleteReport, ResourceState, host_owner_token, host_token_is_for,
};
use crate::network_store::MemberIntent;
use crate::nftables_rules::{NftRuleHandle, RuleDelete};

/// 確定記録の無い接続の意図記録。
#[derive(Clone, Copy)]
pub(crate) struct UnfinishedAttach<'a> {
    pub(crate) intent: &'a MemberIntent,
    /// ほかの確定記録・意図記録が同じアドレスを使っていないか。偽なら、そのアドレス宛ての DNAT は自分のものと言えない（NET-3）。
    pub(crate) sole_address: bool,
}

/// 専用テーブルの DNAT ルール 1 本。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DnatRule {
    /// 転送先アドレス。
    pub(super) target: Ipv4Addr,
    pub(super) chain: NftName,
    /// 応答から読めなければ `None`。
    pub(super) handle: Option<NftRuleHandle>,
}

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
    /// 専用テーブルの DNAT ルールの全部。1 本でも転送先を証明できなければ `Err`。
    fn dnat_rules(&self, table: &NftName) -> Result<Vec<DnatRule>, NetError>;
    /// ルールをハンドル指定で 1 バッチ（all-or-nothing）で消す。
    fn delete_rules(
        &self,
        table: &NftName,
        rules: &[(NftName, NftRuleHandle)],
    ) -> Result<(), NetError>;
    /// ifindex 指定で link を消す（veth は peer も消える）。
    fn delete_link(&self, link: IfIndex) -> Result<(), NetError>;
    /// `endpoint` の守りの表を、`token` と一致するときだけ消す。既に無ければ `Ok`。
    fn remove_source_guard(
        &self,
        endpoint: &EndpointId,
        token: &str,
    ) -> Result<SourceGuardRemoval, NetError>;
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

    fn dnat_rules(&self, table: &NftName) -> Result<Vec<DnatRule>, NetError> {
        let rules = self.inner.nft.dump_rules(
            &RuleDump::new(NftFamily::Ipv4, table.clone()),
            self.inner.request_timeout(),
        )?;
        if rules.len() > MAX_DUMP_RULES {
            return Err(NetError::new(
                NetErrorCode::ResourceExhausted,
                "too many rules in the network table",
            ));
        }
        let mut out = Vec::new();
        for rule in &rules {
            if let Some(target) = recognize_dnat_target(rule.exprs())? {
                out.push(DnatRule {
                    target,
                    chain: rule.chain().clone(),
                    handle: rule.handle(),
                });
            }
        }
        Ok(out)
    }

    fn delete_rules(
        &self,
        table: &NftName,
        rules: &[(NftName, NftRuleHandle)],
    ) -> Result<(), NetError> {
        let sent = self
            .inner
            .nft
            .send_batch(self.inner.request_timeout(), |batch| {
                for (chain, handle) in rules {
                    let (table, chain) = (table.clone(), chain.clone());
                    let rule = RuleDelete::new(NftFamily::Ipv4, table, chain, *handle);
                    batch.push_with(|seq| rule.build(seq))?;
                }
                Ok(())
            });
        sent.map(|_| ()).map_err(Into::into)
    }

    fn delete_link(&self, link: IfIndex) -> Result<(), NetError> {
        self.inner.delete_link(link)
    }

    fn remove_source_guard(
        &self,
        endpoint: &EndpointId,
        token: &str,
    ) -> Result<SourceGuardRemoval, NetError> {
        self.inner.remove_source_guard(endpoint, token)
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
    /// この接続のアドレスへ転送する DNAT。残っていなければ `None`。
    rules: Option<ProvenRules>,
    /// host veth の接続時の名前（報告用）と、残っていればその ifindex。
    veth: Option<(IfName, Option<IfIndex>)>,
    /// この接続の守りの表があるか。veth を挙げた記録でだけ見る。
    guard: bool,
    /// 固定した pin の置き場と、そのパス（報告用）。
    dir: Option<(D, PathBuf)>,
}

/// 消してよいと証明した、アドレス `target` 宛ての DNAT（1 本以上）。
struct ProvenRules {
    table: NftName,
    target: Ipv4Addr,
    rules: Vec<(NftName, NftRuleHandle)>,
}

/// 意図記録のアドレス宛ての DNAT が無い（`None`）か、全部この接続のものだと確かめる。何も変えない（NET-3・SEC-1）。
///
/// `held` は、請求書がアドレスの隔離を挙げているか。真なら DNAT が無くても、テーブルとアドレスの照合を省かない。
fn prove_rules<O: PendingAttachOps>(
    ops: &O,
    realized: &RealizedRecord,
    attach: UnfinishedAttach<'_>,
    held: bool,
) -> Result<Option<ProvenRules>, NetError> {
    let network = NetworkResourceNames::derive(realized.name())?;
    let table = network.table().clone();
    // 照会したルールのハンドルは、作成時と同じテーブルでだけ意味を持つ。先にテーブルを見る。
    let live = require_table_owned(ops.table_info(&table), realized.token());
    let rules = ops
        .dnat_rules(&table)
        .map_err(|e| unproven("port rules cannot be read", Some(&e)))?;
    let std::net::IpAddr::V4(target) = attach.intent.address().addr() else {
        return Err(unproven("port rules remain", None));
    };
    let rules: Vec<DnatRule> = rules.into_iter().filter(|r| r.target == target).collect();
    if rules.is_empty() && !held {
        return Ok(None);
    }
    let live = live.map_err(|e| unproven("nft table ownership not proven", Some(&e)))?;
    if live != realized.table_handle() {
        return Err(unproven("nft table was recreated", None));
    }
    if !attach.sole_address {
        return Err(unproven("address is used by another member", None));
    }
    if rules.is_empty() {
        return Ok(None);
    }
    // 1 回の接続が作るのは、公開 1 件につき `prerouting` と `output` の 1 本ずつ。
    let known = rules.len() <= 2 * MAX_PORT_PUBLISHES;
    let rules = rules
        .into_iter()
        .map(|r| {
            let made = matches!(r.chain.as_str(), "prerouting" | "output");
            let handle = r.handle.filter(|_| made)?;
            Some((r.chain, handle))
        })
        .collect::<Option<Vec<_>>>()
        .filter(|_| known)
        .ok_or_else(|| unproven("port rules are not from an attach", None))?;
    Ok(Some(ProvenRules {
        table,
        target,
        rules,
    }))
}

/// 意図記録の接続の残りを証明する。`held` は [`prove_rules`] と同じ。
fn prove_intent<'a, O: PendingAttachOps>(
    ops: &O,
    realized: &RealizedRecord,
    attach: UnfinishedAttach<'a>,
    held: bool,
) -> Result<Proven<'a, O::PinDir>, NetError> {
    let intent = attach.intent;
    if !host_token_is_for(realized.token(), intent.endpoint(), intent.token()) {
        return Err(unproven("record is from another network", None));
    }
    let dir = intent
        .netns_dir_record()
        .ok_or_else(|| unproven("record has no netns directory identity", None))?;

    let rules = prove_rules(ops, realized, attach, held)?;
    let pin_dir = ops
        .open_pin_dir(&dir)
        .map_err(|e| unproven("netns pin ownership not proven", Some(&e)))?;
    let proven = prove_resources(
        ops,
        realized,
        intent.endpoint(),
        intent.token(),
        true,
        Some((pin_dir, dir.path().to_owned())),
    )?;
    Ok(Proven { rules, ..proven })
}

/// 請求書の接続の残りを証明する。`token` は請求書から組んだ接続の所有トークン、`netns_dir` は固定設定の置き場。
/// 条件と理由は `docs/design/network-wiring.md` の D11「請求書の回収」。
fn prove_claim<'a, O: PendingAttachOps>(
    ops: &O,
    realized: &RealizedRecord,
    claim: &'a FailedAttachClaim,
    attach: Option<UnfinishedAttach<'a>>,
    token: &'a str,
    netns_dir: &Path,
) -> Result<Proven<'a, O::PinDir>, NetError> {
    if claim.token() != realized.token() {
        return Err(unproven("record is from another network", None));
    }
    if claim.includes_quarantine() {
        // 請求書はアドレスを持たない。意図記録が無ければ、もう別のコンテナへ払い出されたかもしれない（NET-3）。
        let attach = attach.ok_or_else(|| unproven("address or port rules are held", None))?;
        if attach.intent.token() != token {
            return Err(unproven("records are from different attaches", None));
        }
        if claim.includes_netns() && claim.pin_dir().is_none() {
            return Err(unproven("record has no netns directory identity", None));
        }
        // pin を作った置き場・意図記録の置き場・固定設定の置き場が、どれも同じでなければ断る。
        let recorded = attach.intent.netns_dir_record();
        if !recorded.is_some_and(|dir| {
            dir.path() == netns_dir && claim.pin_dir().is_none_or(|id| id == dir.dir_id())
        }) {
            return Err(unproven("netns directory not proven", None));
        }
        return prove_intent(ops, realized, attach, true);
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

/// pin（`dir` があるとき）と、host veth・守りの表（`veth` のとき）が、`token` の接続のものか、または無いことを確かめる。何も変えない。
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
    let (veth, guard) = if veth {
        let link = prove_veth(ops, realized, names.host(), token)?;
        let guard = judge_source_guard(ops.source_guard_info(endpoint), token)
            .map_err(|e| unproven("source guard ownership not proven", Some(&e)))?;
        (Some((names.host().clone(), link)), guard)
    } else {
        (None, false)
    };
    Ok(Proven {
        endpoint,
        token,
        rules: None,
        veth,
        guard,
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

/// 証明を終えた DNAT を消し、もう一度照会して、そのアドレス宛てが 1 本も残らないことを確かめる（NET-3）。
fn remove_rules<O: PendingAttachOps>(ops: &O, proven: &ProvenRules) -> Result<(), NetError> {
    ops.delete_rules(&proven.table, &proven.rules)?;
    let left = ops.dnat_rules(&proven.table)?;
    if left.iter().any(|rule| rule.target == proven.target) {
        return Err(NetError::new(
            NetErrorCode::FailedPrecondition,
            "port rules remain after the deletion",
        ));
    }
    Ok(())
}

/// 証明を終えた資源を DNAT → host veth → 守りの表 → pin の順に消す。既に無い veth と pin は消したものとして報告する。
///
/// 所有を次も証明できる順にする。DNAT の証明に要る記録は、呼び出し元が最後に消す。
/// - エラー: 失敗した手順と取り残し。`expired` が真なら表を消す前か pin を外す前に `Timeout` で止める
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
    let guard = proven
        .guard
        .then(|| DeleteResource::SourceGuard(proven.endpoint.clone()));
    if let Some(rules) = proven.rules {
        let resource = DeleteResource::DnatRules(proven.endpoint.clone());
        if let Err(e) = remove_rules(ops, &rules) {
            report.leftover.push((resource, state_of(e.code())));
            let veth = proven.veth.map(|(host, _)| DeleteResource::Veth(host));
            let later = veth.into_iter().chain(guard).chain(pin.map(|(_, pin)| pin));
            let later = later.map(|resource| (resource, ResourceState::Unknown));
            report.leftover.extend(later);
            return Err(fail(e, DeleteStep::UnpublishPorts, report, Vec::new()));
        }
        report.removed.push(resource);
    }
    if let Some((host, index)) = proven.veth {
        let link = DeleteResource::Veth(host);
        match index.map_or(Ok(()), |index| ops.delete_link(index)) {
            Err(e) if e.code() != NetErrorCode::NotFound => {
                report.leftover.push((link, state_of(e.code())));
                let later = guard.into_iter().chain(pin.map(|(_, pin)| pin));
                let later = later.map(|resource| (resource, ResourceState::Unknown));
                report.leftover.extend(later);
                return Err(fail(e, DeleteStep::DeleteVeth, report, Vec::new()));
            }
            _ => report.removed.push(link),
        }
    }
    if let Some(guard) = guard {
        let removed = if expired() {
            Err(timed_out())
        } else {
            ops.remove_source_guard(proven.endpoint, proven.token)
        };
        if let Err(e) = removed {
            report.leftover.push((guard, state_of(e.code())));
            let later = pin.map(|(_, pin)| (pin, ResourceState::Unknown));
            report.leftover.extend(later);
            return Err(fail(e, DeleteStep::DeleteSourceGuard, report, Vec::new()));
        }
        report.removed.push(guard);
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

/// 意図記録の接続の DNAT・host veth・守りの表・pin を、所有を証明してから消す（OS 非依存の手順）。前提はモジュール doc。
///
/// - 戻り値: 消したもの、または既に無かったものの報告。記録とアドレスの解放は呼び出し元が行う
/// - エラー: 証明できない、または DNAT を消し始める前に期限を過ぎたら、何も変えず `DeleteStep::Validate`。証明の後の失敗は、その手順と取り残し
pub(super) fn reclaim_pending_attach_with<O: PendingAttachOps, N>(
    ops: &O,
    realized: &RealizedRecord,
    attach: UnfinishedAttach<'_>,
) -> Result<NetworkDeleteReport, NetworkDeleteError<N>> {
    match prove_intent(ops, realized, attach, false) {
        Ok(proven) if proven.rules.is_some() && ops.deadline_exceeded() => {
            Err(rejected(unproven("port rules remain", Some(&timed_out()))))
        }
        Ok(proven) => remove_proven(ops, proven, || false),
        Err(e) => Err(rejected(e)),
    }
}

/// 何も変えずに断るときの失敗。
fn rejected<N>(e: NetError) -> NetworkDeleteError<N> {
    let report = NetworkDeleteReport::default();
    fail(e, DeleteStep::Validate, report, Vec::new())
}

/// 接続の失敗で残った請求書 `claim` の DNAT・host veth・守りの表・pin を、全部の所有を証明してから消す（OS 非依存の手順）。
///
/// - 前提: モジュール doc。`attach` は同じ endpoint の意図記録で、隔離つきの請求書にだけ使う。`netns_dir` は接続時と同じ固定設定
/// - 戻り値: 消したもの、または既に無かったものの報告。請求書は呼び出し元が消す
/// - エラー: 証明できない、または証明の間に期限を過ぎたら、何も変えず `DeleteStep::Validate`。後の失敗は手順と取り残し
pub(super) fn reclaim_claimed_attach_with<O: PendingAttachOps, N>(
    ops: &O,
    realized: &RealizedRecord,
    claim: &FailedAttachClaim,
    attach: Option<UnfinishedAttach<'_>>,
    netns_dir: &Path,
) -> Result<NetworkDeleteReport, NetworkDeleteError<N>> {
    let token = host_owner_token(claim.token(), claim.endpoint(), claim.generation());
    let proven = prove_claim(ops, realized, claim, attach, &token, netns_dir);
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
    attach: UnfinishedAttach<'_>,
    timeout: Duration,
) -> Result<NetworkDeleteReport, NetworkDeleteError<ContainerNetns>> {
    reclaim_pending_attach_with(&bounded_ops(route, nft, timeout), realized, attach)
}

/// [`reclaim_claimed_attach_with`] の Linux 実装。`netns_dir` は接続時と同じ固定設定、`timeout` は全体で 1 つの期限（REPAIR-5）。
///
/// 権限は [`reclaim_pending_attach`] と同じ。
pub(crate) fn reclaim_claimed_attach(
    route: &NetlinkRouteSocket,
    nft: &NetlinkNetfilterSocket,
    realized: &RealizedRecord,
    claim: &FailedAttachClaim,
    attach: Option<UnfinishedAttach<'_>>,
    netns_dir: &Path,
    timeout: Duration,
) -> Result<NetworkDeleteReport, NetworkDeleteError<ContainerNetns>> {
    let ops = bounded_ops(route, nft, timeout);
    reclaim_claimed_attach_with(&ops, realized, claim, attach, netns_dir)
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

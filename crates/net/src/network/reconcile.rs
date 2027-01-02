//! 残った `realized.intent` のカーネル照合と、実体の無い `members-intent/*` の掃除（NET-1・NET-7・REPAIR-3・REPAIR-4）。
//!
//! 役割: `network::recorded` の記録つき操作は、カーネル操作の前に意図記録（`realized.intent`・`members-intent/<id>`）を
//! 書く（D11 の write-ahead）。操作の途中でプロセスが落ちると意図記録だけが残り、`recorded` の本体は fail-closed で
//! 次の操作を拒否し、`rebuild_ipam` は残ったアドレスを使用中として数え続ける。本モジュールは次の特権操作の先頭で、
//! 所有トークンでカーネル側を照合して、残った記録を昇格・巻き戻し・破棄する。呼び出し元は `recorded` の Linux ラッパー
//! 4 本（先頭で呼ぶ）と、supervisor / plugin-cri が任意の時点で呼べる公開入口 [`reconcile_network_recorded`]。
//!
//! # `realized.intent` の照合（op と `realized` の有無）
//! 照合の材料はネットワーク名から決まる bridge 名・nft テーブル名と、意図記録の所有トークンだけ。bridge は
//! `IFLA_IFALIAS`、テーブルは `NFTA_TABLE_USERDATA` がトークンと完全一致するときだけ「所有」とし、無ければ「不在」、
//! それ以外（空・他者の値・照会の失敗・期限切れ）は「証明できない」として何も変えない（fail-closed）。
//! 決まった名前で自分の bridge が見つからなければ、名前を変えられたものを別名で探す（`delete::judge_bridge`。#6069）。
//!
//! | op | `realized` | bridge / テーブル | 処理 |
//! | -- | ---------- | ------------------ | ---- |
//! | create | あり | トークン一致 | `commit_realized` の後に意図記録だけ残った窓。意図記録を消す（不一致は `DataLoss`） |
//! | create | なし | 両方所有 | 昇格（同じトークンの `pending-reclaim/create` があるか、bridge の名前が変えられているか、送信元詐称を落とす chain が作った形でなければ、昇格せず下の巻き戻し。chain を照会できなければ据え置き）。意図記録の gateway・subnet と照会で得た ifindex・ハンドルから `realized` を作る |
//! | create | なし | 両方不在 | カーネル操作の前に落ちた。意図記録を消す |
//! | create | なし | 所有と不在の混在 | 所有する資源だけを `reclaim_failed_create_with` で巻き戻して意図記録を消す |
//! | delete | あり / なし | 両方不在 | 削除は完了済み。`realized`（あれば）と意図記録を消す |
//! | delete | あり / なし | 所有あり・証明不能なし | 所有する資源を巻き戻して削除を完了する |
//! | create / delete | 1 行目を除き、boot ID（`realized` の、無ければ意図記録の）が違う | 両方不在 | 記録だけを消す（create は破棄、delete は完了）。前の boot の資源は残りえない（#6093） |
//! | create / delete | 同上 | 両方不在と確かめられない、記録が食い違う・読めない | 据え置き。昇格も巻き戻しもしない |
//! | create / delete | boot ID は同じで network namespace が違う | 照会しない | 据え置き（別の namespace から開いた可能性。意図記録と請求書を消さない） |
//! | いずれも | | 1 つでも証明不能 | 据え置き（次の操作は `FailedPrecondition`） |
//!
//! 巻き戻しに失敗したときは意図記録を消さず、次の照合が再試行する。請求書（`pending-reclaim/create`）へ移さない理由は、
//! `@networks` 経路で請求書を消費する結線が未実装（#3075 系）で、移すと別の記録で同じく止まるだけになるため。
//! 同じトークンの `pending-reclaim/create` が残っていれば、巻き戻しの成功後に消す。もう見えなければ置き場を同期し直し、どちらも
//! 失敗すれば create の意図記録を残す（#6068）。
//!
//! boot ID の違いを再起動とみなせるのは、置き場を別のホスト・仮想マシン・systemd-nspawn のコンテナなどと共有しない間だけ
//! （共有は対象外。`docs/design/network-wiring.md` の「再起動の後の未完了の操作」）。
//!
//! # `members-intent/*` の掃除
//! `realized` が確定していて `realized.intent` が無いときだけ行う。次の順で全部を満たす意図記録だけを消す
//! （アドレスは続く `rebuild_ipam` で空きへ戻る）。
//! 1. 同じ ID の確定記録があり同一性が一致する: 冗長な意図記録（`commit_member` の後に落ちた窓）。確定記録は残す
//! 2. `pending-reclaim/attach/<endpoint>` の請求書が無い（quarantine・取り残しの追跡中は残す）
//! 3. host 側 veth が、名前を変えられたものも含めて不在と確かめられる（生きた veth・照会の失敗は残す）
//!    送信元の守りの表も同じ（veth の後に消すので、表だけが残りうる。SEC-1）
//! 4. netns の pin が不在と確かめられる（置き場は意図記録に記録した接続時のもの。記録が無ければ掃除しない）
//! 5. DNAT の帳尻が合う: 専用テーブルの DNAT の受け口が、全メンバー記録の確定した公開（墓標・解除中は含めない。1 件 2 ルール）で
//!    説明できる。加えて、どの DNAT も候補のアドレスへ転送していない（転送先を直接確かめる。受け口と本数だけでは
//!    別メンバーの DNAT と区別できないため）。説明できない DNAT が残っていれば、`ReclaimUnsaved` の quarantine のようにそのアドレスへ
//!    転送しうるため、候補をすべて残す
//!
//! # 残余（REPAIR-3）
//! - 記録の無い孤児 veth（意図記録も無いもの）の回収は未実装
//! - 公開の帳尻は受け口の一致で保守的に判定する（ルールのハンドルとは照合しない）。記録の無い公開が
//!   あると掃除を見送る側に倒れる
//! - 共有ロックのガードでは何も変えない（各本体が `FailedPrecondition` で断る）

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

mod pending;
pub(crate) use pending::{UnfinishedAttach, reclaim_claimed_attach, reclaim_pending_attach};

use super::delete::{
    BridgeProof, LinkAttachment, LinuxDeleteOps, TableProof, host_veth_candidates, judge_bridge,
    judge_table_info,
};
use super::{
    CreatedNetwork, EndpointId, FailedCreateClaim, NetnsDirRecord, NetworkResourceNames,
    PortProtocol, PublishedListener, VethNames,
};
use crate::error::{NetError, NetErrorCode};
use crate::etc_hosts::NameResolution;
use crate::netlink_route::{IfIndex, IfName, IpPrefix, NetlinkRouteSocket};
use crate::network::foreign_source::read_settled;
use crate::network::listener_dump::{
    MAX_DUMP_RULES, NftKernel, recognize_dnat_listener, recognize_dnat_target,
};
use crate::network_store::{
    HostGeneration, InstallMode, MemberId, NetworkLockGuard, RealizedIntent, RealizedOp,
    RealizedRecord,
};
use crate::nftables_batch::{
    NetlinkNetfilterSocket, NftFamily, NftName, NftTableHandle, TableInfo,
};
use crate::nftables_rules::{DumpedRule, RuleDump};

fn data_loss(msg: &'static str) -> NetError {
    NetError::new(NetErrorCode::DataLoss, msg)
}

/// 照合が使うカーネル操作の境界。Linux 実装と単体試験の fake を差し替えるための crate 内部トレイトで、
/// 公開の拡張点（PLUG-1）ではない。
pub(crate) trait ReconcileOps {
    /// 名前で引いた link の ifindex・master・別名。無ければ `NotFound`。
    fn link_attachment(&self, name: &IfName) -> Result<LinkAttachment, NetError>;
    /// 別名が `token` と完全に一致する link の全部（名前は問わない）。link の全件を確かめきれなければ `Err`。
    fn links_by_alias(&self, token: &str) -> Result<Vec<LinkAttachment>, NetError>;
    /// 専用テーブルのハンドルとユーザーデータ。無ければ `NotFound`。
    fn table_info(&self, table: &NftName) -> Result<TableInfo, NetError>;
    /// `endpoint` の送信元の守りの表を引く。無ければ `NotFound`。
    fn source_guard_info(&self, endpoint: &EndpointId) -> Result<TableInfo, NetError>;
    /// 請求書の対象を、所有を証明してから巻き戻す（`reclaim_failed_create_with`）。取り残しがあれば `Err`。
    fn rollback(&self, claim: &FailedCreateClaim) -> Result<(), NetError>;
    /// 接続時に記録した置き場 `dir`（パスと識別子）の直下に `endpoint` 名の pin が無いと確かめられるか
    /// （`Ok(true)` だけが不存在）。現在の置き場が記録の識別子と違えば `Err`（置き場の移動・差し替えでは
    /// 元の置き場の pin の有無を証明できない。NET-1・SEC-1）。
    fn pin_absent(&self, dir: &NetnsDirRecord, endpoint: &EndpointId) -> Result<bool, NetError>;
    /// 専用テーブルの DNAT ルールが示す受け口（重複を含む。1 公開 2 ルール）。
    fn dnat_listeners(&self, table: &NftName) -> Result<Vec<PublishedListener>, NetError>;
    /// 専用テーブルの DNAT ルールの転送先アドレス（重複を含む）。受け口と本数だけでは別メンバーの DNAT と
    /// 区別できないため、掃除は候補のアドレス宛ての DNAT が無いことをここで直接確かめる（NET-3・SEC-1）。
    fn dnat_targets(&self, table: &NftName) -> Result<Vec<Ipv4Addr>, NetError>;
    /// 専用テーブルの、ほかの口からの送信元詐称を落とす chain が作った形のままか（NET-5・SEC-1）。
    fn source_filter_installed(
        &self,
        table: &NftName,
        bridge: IfIndex,
        gateway: &IpPrefix,
    ) -> Result<bool, NetError>;
}

/// `realized.intent` の照合の結果。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RealizedReconcile {
    /// 照合する記録が無かった。
    None,
    /// 実体が揃っていたため `realized` へ昇格した。
    Promoted,
    /// 未完成の作成を巻き戻して意図記録を消した。
    RolledBack,
    /// カーネル側に何も無かったため意図記録だけを消した。
    Discarded,
    /// 削除の完了、または確定済みの操作の意図記録の削除をした。
    Completed,
    /// 証明できないため何も変えなかった（次の操作は `FailedPrecondition`）。
    Unresolved(Unresolved),
}

/// 据え置きの理由（REPAIR-4 の観測点。アドレス・トークン・名前を載せない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unresolved {
    /// bridge またはテーブルの所有を証明できない（空・他者の値・照会の失敗）。
    Unproven,
    /// 巻き戻しで取り残しがあった（次の照合が再試行する）。
    RollbackIncomplete,
    /// 記録した `realized` または意図記録の世代が現在と違い、片付けてよいと言い切れない。何も変えない。
    /// - network namespace だけが違う: 別の namespace から開いた可能性があり、カーネル側の不在を信用できない
    /// - boot ID が違う: bridge とテーブルの両方の不在を確かめられない、または記録が食い違う・読めない
    GenerationMismatch,
}

/// 意図記録を残した理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IntentKeep {
    /// attach の請求書が残っている（quarantine または取り残しの追跡中）。
    AttachClaim,
    /// host 側 veth が残っている。
    VethPresent,
    /// host 側 veth の有無を判定できない。
    VethUnproven,
    /// 送信元の守りの表が残っている、または有無を判定できない。
    SourceGuard,
    /// netns の pin が残っている。
    PinPresent,
    /// pin の有無を判定できない（置き場が与えられない場合を含む）。
    PinUnknown,
    /// DNAT の受け口が公開の記録で説明できない、または確かめられない。
    DnatUnaccounted,
}

/// 照合と掃除の報告。呼び出し側がログに出せる値（REPAIR-4）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReconcileReport {
    /// `realized.intent` の照合結果。
    pub realized: RealizedReconcile,
    /// 消した `members-intent`。
    pub removed_intents: Vec<MemberId>,
    /// 残した `members-intent` とその理由。
    pub kept_intents: Vec<(MemberId, IntentKeep)>,
}

impl ReconcileReport {
    fn new(realized: RealizedReconcile) -> Self {
        Self {
            realized,
            removed_intents: Vec::new(),
            kept_intents: Vec::new(),
        }
    }
}

/// カーネル側の資源の所有の三値判定。
enum Proof<T> {
    Absent,
    Owned(T),
    Unproven,
}

/// 決まった名前の bridge の ifindex。別名が `token` でなければ `FailedPrecondition`。
fn owned_bridge_index<O: ReconcileOps>(
    ops: &O,
    bridge: &IfName,
    token: &str,
) -> Result<IfIndex, NetError> {
    let link = ops.link_attachment(bridge)?;
    if link.alias.as_deref() == Some(token) {
        Ok(link.index)
    } else {
        Err(NetError::new(
            NetErrorCode::FailedPrecondition,
            "bridge ownership token mismatch",
        ))
    }
}

/// 名前を変えられていても見つける。`Owned` の 2 つ目は名前が変えられているか。
/// `recorded` は `realized` に記録した ifindex で、別名で見つけた link にだけ一致を求める。
fn prove_bridge<O: ReconcileOps>(
    ops: &O,
    bridge: &IfName,
    token: &str,
    recorded: Option<IfIndex>,
) -> Proof<(IfIndex, bool)> {
    match judge_bridge(owned_bridge_index(ops, bridge, token), || {
        ops.links_by_alias(token)
    }) {
        BridgeProof::Gone => Proof::Absent,
        BridgeProof::Owned { index, renamed }
            if !renamed || recorded.is_none_or(|recorded| recorded == index) =>
        {
            Proof::Owned((index, renamed))
        }
        _ => Proof::Unproven,
    }
}

/// 接続 `token` の host veth の候補（`host_veth_candidates`）。空は「残っていない」、所有の証明は呼び出し元が行う。
fn find_host_veth<O: ReconcileOps>(
    ops: &O,
    host: &IfName,
    token: &str,
) -> Result<Vec<LinkAttachment>, NetError> {
    host_veth_candidates(ops.link_attachment(host), || ops.links_by_alias(token))
}

fn prove_table<O: ReconcileOps>(ops: &O, table: &NftName, token: &str) -> Proof<NftTableHandle> {
    match judge_table_info(ops.table_info(table), token) {
        TableProof::Absent => Proof::Absent,
        TableProof::Owned(h) => NftTableHandle::new(h).map_or(Proof::Unproven, Proof::Owned),
        TableProof::Unproven(_) => Proof::Unproven,
    }
}

/// 同じトークンの `pending-reclaim/create` が残っていれば消す（トークンが違うものには触れない）。消したら `true`。
fn drop_matching_create_claim(
    guard: &NetworkLockGuard<'_>,
    claim: &FailedCreateClaim,
) -> Result<bool, NetError> {
    if let Some(saved) = guard.reclaim_records()?.create
        && saved.token() == claim.token()
    {
        return guard.remove_reclaim_create_if(&saved);
    }
    Ok(false)
}

/// 同じトークンの `pending-reclaim/create` があるか。あれば作成は失敗として確定しており、昇格させず巻き戻す。
fn has_matching_create_claim(guard: &NetworkLockGuard<'_>, token: &str) -> Result<bool, NetError> {
    Ok(guard
        .reclaim_records()?
        .create
        .is_some_and(|saved| saved.token() == token))
}

/// 所有を証明できた資源だけを巻き戻す。成功なら `true`、取り残しがあれば `false`。
fn roll_back_owned<O: ReconcileOps>(
    guard: &NetworkLockGuard<'_>,
    ops: &O,
    intent: &RealizedIntent,
    bridge_owned: bool,
    table_owned: bool,
) -> Result<bool, NetError> {
    // 両方不在なら巻き戻す物が無い。請求書の同トークンの回収待ちだけを片付ける。
    let claim = FailedCreateClaim::for_reconcile(
        intent.name().clone(),
        intent.token(),
        bridge_owned || !table_owned,
        table_owned,
    )?;
    if (bridge_owned || table_owned) && ops.rollback(&claim).is_err() {
        return Ok(false);
    }
    // 前の照合が請求書を消した後の同期に失敗していると、請求書はもう見えない。失敗すれば意図記録が残り、次の照合がやり直す。
    if !drop_matching_create_claim(guard, &claim)? && intent.op() == RealizedOp::Create {
        guard.sync_reclaim_create()?;
    }
    Ok(true)
}

fn reconcile_intent<O: ReconcileOps>(
    host: &HostGeneration,
    guard: &NetworkLockGuard<'_>,
    ops: &O,
    intent: &RealizedIntent,
    realized: Option<&RealizedRecord>,
) -> Result<RealizedReconcile, NetError> {
    if intent.name() != guard.network() {
        return Err(data_loss("realized intent belongs to another network"));
    }
    let names = NetworkResourceNames::derive(intent.name())?;
    let token = intent.token();
    let generation = realized.map_or(intent.generation(), RealizedRecord::generation);
    let rebooted = generation.boot_id() != host.boot_id();
    let undecided = || RealizedReconcile::Unresolved(Unresolved::GenerationMismatch);
    // 前の boot の未完了の操作は、記録が食い違えば片付けてよいと言い切れない。壊れた記録の失敗にせず、ほかと同じく据え置く。
    let inconsistent = |message| {
        if rebooted {
            Ok(undecided())
        } else {
            Err(data_loss(message))
        }
    };
    match (intent.op(), realized) {
        (RealizedOp::Create, Some(r)) => {
            if r.token() != token {
                return Err(data_loss("realized intent token differs from realized"));
            }
            guard.remove_realized_intent()?;
            return Ok(RealizedReconcile::Completed);
        }
        (RealizedOp::Delete, Some(r)) => {
            // 不在の判定を信用する前に、操作対象の namespace が記録時と同じであることを確かめる。
            if generation != host && !rebooted {
                return Ok(undecided());
            }
            if r.token() != token
                || r.subnet() != intent.subnet()
                || r.gateway() != intent.gateway()
            {
                return inconsistent("realized intent differs from realized");
            }
        }
        (RealizedOp::Create | RealizedOp::Delete, None) if generation != host && !rebooted => {
            // `realized` が無い操作は、不在の判定を信用する前に、操作を始めた namespace と同じであることを確かめる。
            // 別の namespace から開くと bridge・テーブルが両方不在に見え、元の資源が残ったまま意図記録と同じトークンの
            // 請求書を消して追跡不能にしてしまう（#3346）。
            return Ok(undecided());
        }
        (RealizedOp::Create, None) => {
            let definition = guard.definition()?;
            let InstallMode::Bridge { subnet } = *definition.install() else {
                return inconsistent("realized intent needs a bridge definition");
            };
            if subnet != intent.subnet() {
                return inconsistent("realized intent subnet differs from definition");
            }
        }
        (RealizedOp::Delete, None) => {}
    }

    let recorded = realized.map(RealizedRecord::bridge_index);
    let bridge = prove_bridge(ops, names.bridge(), token, recorded);
    let table = prove_table(ops, names.table(), token);
    // 前の boot の資源は残りえない。両方の不在を確かめ、請求書も読めるときだけ片付け、昇格も巻き戻しもしない。
    if rebooted
        && (!matches!((&bridge, &table), (Proof::Absent, Proof::Absent))
            || guard.reclaim_records().is_err())
    {
        return Ok(undecided());
    }
    let (bridge_owned, table_owned) = match (&bridge, &table) {
        (Proof::Unproven, _) | (_, Proof::Unproven) => {
            return Ok(RealizedReconcile::Unresolved(Unresolved::Unproven));
        }
        // 名前を変えられた bridge は昇格しない。以後の接続は決まった名前で bridge を引くため、使えない。
        (Proof::Owned((index, false)), Proof::Owned(handle))
            if intent.op() == RealizedOp::Create
                && realized.is_none()
                && !has_matching_create_claim(guard, token)? =>
        {
            match ops.source_filter_installed(names.table(), *index, &intent.gateway()) {
                // 作成が読み戻しで断るはずのネットワーク。昇格せず、下で巻き戻す。
                Ok(false) => (true, true),
                Err(_) => return Ok(RealizedReconcile::Unresolved(Unresolved::Unproven)),
                Ok(true) => {
                    // 昇格: 両方の所有が証明できた。bridge の別名とテーブルの userdata は、アドレス設定と up の後・
                    // nft バッチの最後に作られる資源にしか付かないため、作成の手順は完了している。
                    let created = CreatedNetwork {
                        name: intent.name().clone(),
                        bridge: names.bridge().clone(),
                        bridge_index: *index,
                        bridge_token: token.to_owned(),
                        table: names.table().clone(),
                        gateway: intent.gateway(),
                        name_resolution: NameResolution::default(),
                    };
                    let rec = RealizedRecord::from_created(
                        &created,
                        intent.subnet(),
                        *handle,
                        host.clone(),
                    )?;
                    guard.commit_realized(&rec)?;
                    return Ok(RealizedReconcile::Promoted);
                }
            }
        }
        (b, t) => (matches!(b, Proof::Owned(_)), matches!(t, Proof::Owned(_))),
    };

    if !roll_back_owned(guard, ops, intent, bridge_owned, table_owned)? {
        return Ok(RealizedReconcile::Unresolved(
            Unresolved::RollbackIncomplete,
        ));
    }
    let nothing_in_kernel = !bridge_owned && !table_owned;
    match intent.op() {
        RealizedOp::Create => {
            guard.remove_realized_intent()?;
            Ok(if nothing_in_kernel {
                RealizedReconcile::Discarded
            } else {
                RealizedReconcile::RolledBack
            })
        }
        RealizedOp::Delete => {
            // `remove_realized` は `realized` を消してから意図記録を消す。`realized` が無ければ意図記録だけ。
            if realized.is_some() {
                guard.remove_realized()?;
            } else {
                guard.remove_realized_intent()?;
            }
            Ok(RealizedReconcile::Completed)
        }
    }
}

/// 公開の記録から期待する DNAT の受け口の数（1 公開 2 ルール）。
fn expected_listeners(
    guard: &NetworkLockGuard<'_>,
) -> Result<HashMap<(PortProtocol, Ipv4Addr, u16), usize>, NetError> {
    let mut out: HashMap<(PortProtocol, Ipv4Addr, u16), usize> = HashMap::new();
    for m in guard.members()? {
        for p in m.publishes() {
            // 墓標（ルール 2 本の消失を確かめ済み）と解除中（意図の印のみ）は説明に数えない。dump は受け口と
            // 本数しか見えず転送先を区別できないため、数えると、DELRULE 後・記録更新前に止まった解除の印が
            // 残る受け口へ、再起動後に別メンバーが DNAT を入れて落ちたとき、その DNAT を説明済みと誤認して
            // 掃除（アドレスの解放）をしてしまう（再割り当て先への古い DNAT。SEC-1・NET-3）。数えない結果、
            // 解除中のルールが実際に残る間も候補は据え置きになる（fail-closed。解除の回復が済めば次回に掃除する）。
            if p.unpublished() || p.unpublishing() {
                continue;
            }
            let port = p.publish();
            let n = out
                .entry((port.protocol(), port.host_addr(), port.host_port()))
                .or_insert(0);
            *n = n.saturating_add(2);
        }
    }
    Ok(out)
}

/// 実測の DNAT の受け口がすべて公開の記録で説明できるか。
fn dnat_accounted<O: ReconcileOps>(guard: &NetworkLockGuard<'_>, ops: &O, table: &NftName) -> bool {
    let Ok(expected) = expected_listeners(guard) else {
        return false;
    };
    let Ok(observed) = ops.dnat_listeners(table) else {
        return false;
    };
    let mut seen: HashMap<(PortProtocol, Ipv4Addr, u16), usize> = HashMap::new();
    for l in &observed {
        let key = (l.protocol(), l.host_addr(), l.host_port());
        let n = seen.entry(key).or_insert(0);
        *n = n.saturating_add(1);
        if *n > expected.get(&key).copied().unwrap_or(0) {
            return false;
        }
    }
    true
}

/// 実体の無い `members-intent/*` を掃除する。`realized` は確定していて意図記録が無いこと。
fn sweep_member_intents<O: ReconcileOps>(
    guard: &NetworkLockGuard<'_>,
    ops: &O,
    realized: &RealizedRecord,
    report: &mut ReconcileReport,
) -> Result<(), NetError> {
    let intents = guard.member_intents()?;
    if intents.is_empty() {
        return Ok(());
    }
    let members = guard.members()?;
    let claims = guard.reclaim_records()?;
    let mut candidates = Vec::new();
    for it in intents {
        // 1. 確定記録があれば冗長な意図記録。同一性が違えば記録の矛盾。
        if let Some(m) = members.iter().find(|m| m.id() == it.id()) {
            if m.endpoint() != it.endpoint()
                || m.address() != it.address()
                || m.token() != it.token()
            {
                return Err(data_loss("member intent conflicts with the member record"));
            }
            if guard.remove_member_intent(it.id())? {
                report.removed_intents.push(it.id().clone());
            }
            continue;
        }
        // 2. attach の請求書。
        if claims.attach.iter().any(|c| c.endpoint() == it.endpoint()) {
            report
                .kept_intents
                .push((it.id().clone(), IntentKeep::AttachClaim));
            continue;
        }
        // 3. host 側 veth。
        let veth = VethNames::derive(it.endpoint())?;
        match find_host_veth(ops, veth.host(), it.token()) {
            Ok(links) if links.is_empty() => {}
            Ok(_) => {
                report
                    .kept_intents
                    .push((it.id().clone(), IntentKeep::VethPresent));
                continue;
            }
            Err(_) => {
                report
                    .kept_intents
                    .push((it.id().clone(), IntentKeep::VethUnproven));
                continue;
            }
        }
        // 表だけが残ったものは、同じコンテナの切り離しが回収する。記録を消すと、表を自分のものと言えなくなる。
        let guard_absent = ops
            .source_guard_info(it.endpoint())
            .is_err_and(|e| e.code() == NetErrorCode::NotFound);
        if !guard_absent {
            report
                .kept_intents
                .push((it.id().clone(), IntentKeep::SourceGuard));
            continue;
        }
        // 4. netns の pin。置き場は意図記録が持つ（接続ごとに違いうるため、呼び出しごとの単一の置き場では
        //    確かめない）。記録の無い旧形式は判定不能として残す。
        let Some(dir) = it.netns_dir_record() else {
            report
                .kept_intents
                .push((it.id().clone(), IntentKeep::PinUnknown));
            continue;
        };
        match ops.pin_absent(&dir, it.endpoint()) {
            Ok(true) => candidates.push(it),
            Ok(false) => report
                .kept_intents
                .push((it.id().clone(), IntentKeep::PinPresent)),
            Err(_) => report
                .kept_intents
                .push((it.id().clone(), IntentKeep::PinUnknown)),
        }
    }
    if candidates.is_empty() {
        return Ok(());
    }
    // 5. DNAT の帳尻（候補があるときだけ照会する）。受け口の説明に加え、候補のアドレス宛ての DNAT が
    //    残っていないことを転送先から直接確かめる（受け口と本数だけでは、再起動後に別メンバーが同じ受け口を
    //    公開して残した未確定の DNAT を説明済みと誤認し、残った DNAT の転送先アドレスを再割り当てしてしまう。
    //    NET-3・SEC-1）。転送先を読めない場合も据え置く。
    let names = NetworkResourceNames::derive(realized.name())?;
    let targets = ops.dnat_targets(names.table());
    if !dnat_accounted(guard, ops, names.table()) || targets.is_err() {
        for it in candidates {
            report
                .kept_intents
                .push((it.id().clone(), IntentKeep::DnatUnaccounted));
        }
        return Ok(());
    }
    let targets = targets.unwrap_or_default();
    let mut clear = Vec::new();
    for it in candidates {
        let targeted = match it.address().addr() {
            std::net::IpAddr::V4(a) => targets.contains(&a),
            std::net::IpAddr::V6(_) => true,
        };
        if targeted {
            report
                .kept_intents
                .push((it.id().clone(), IntentKeep::DnatUnaccounted));
        } else {
            clear.push(it);
        }
    }
    // 6. 消す。
    for it in clear {
        if guard.remove_member_intent(it.id())? {
            report.removed_intents.push(it.id().clone());
        }
    }
    Ok(())
}

/// 照合と掃除の本体（OS 非依存の手順。カーネル操作は `ops`）。共有ロックのガードでは何も変えず空の報告を返す。
///
/// `Err` は記録の破損・矛盾（`DataLoss`）と記録の読み書きの失敗。証明できずに据え置いたものは `Ok` の報告で返し、
/// 次の操作が従来どおり `FailedPrecondition` で断る。
pub(crate) fn reconcile_recorded_with<O: ReconcileOps>(
    host: &HostGeneration,
    guard: &NetworkLockGuard<'_>,
    ops: &O,
) -> Result<ReconcileReport, NetError> {
    if !guard.is_exclusive() {
        return Ok(ReconcileReport::new(RealizedReconcile::None));
    }
    let mut report = ReconcileReport::new(RealizedReconcile::None);
    if let Some(intent) = guard.realized_intent()? {
        let realized = guard.realized()?;
        report.realized = reconcile_intent(host, guard, ops, &intent, realized.as_ref())?;
        if matches!(report.realized, RealizedReconcile::Unresolved(_)) {
            return Ok(report);
        }
    }
    // 掃除は `realized` が確定し、未完了の操作が無いときだけ。
    if guard.realized_intent()?.is_some() {
        return Ok(report);
    }
    if let Some(realized) = guard.realized()? {
        // 別の boot・namespace から開いたストアでは veth・DNAT の不在を信用できないため掃除しない。
        if realized.generation() != host {
            return Ok(report);
        }
        sweep_member_intents(guard, ops, &realized, &mut report)?;
    }
    Ok(report)
}

/// 照合が、前回途中で落ちた削除を完了させたか（`realized` が無くなった `Completed`）。
///
/// 完了していれば、記録つき削除の呼び出し側は本体（`realized` を要する）に進まず成功として返す。
/// 確定済みの作成の意図記録だけを消した `Completed` では `realized` が残るため `false`。
pub(crate) fn delete_completed_by_reconcile(
    report: &ReconcileReport,
    guard: &NetworkLockGuard<'_>,
) -> Result<bool, NetError> {
    Ok(report.realized == RealizedReconcile::Completed && guard.realized()?.is_none())
}

/// Linux のカーネル実装。各要求に `timeout` を期限として渡す（REPAIR-5）。
struct LinuxReconcileOps<'a> {
    inner: LinuxDeleteOps<'a>,
}

impl LinuxReconcileOps<'_> {
    /// 専用テーブルのルールの全部。読む間に nftables が変わったら（無関係な更新でも）、1 件の要求の期限の中で
    /// 読み直す（NET-11・REPAIR-5）。
    fn table_rules(&self, table: &NftName) -> Result<Vec<DumpedRule>, NetError> {
        let nft = self.inner.nft;
        let deadline = &crate::sys::Deadline::after(self.inner.request_timeout());
        let dump = RuleDump::new(NftFamily::Ipv4, table.clone());
        let rules = read_settled(&NftKernel { nft, deadline }, || {
            nft.dump_rules(&dump, deadline.remaining())
        })?;
        if rules.len() > MAX_DUMP_RULES {
            return Err(NetError::new(
                NetErrorCode::ResourceExhausted,
                "too many rules in the network table",
            ));
        }
        Ok(rules)
    }
}

#[cfg(target_os = "linux")]
impl ReconcileOps for LinuxReconcileOps<'_> {
    fn link_attachment(&self, name: &IfName) -> Result<LinkAttachment, NetError> {
        use super::delete::DeleteOps;
        self.inner.link_attachment(name)
    }

    fn links_by_alias(&self, token: &str) -> Result<Vec<LinkAttachment>, NetError> {
        use super::delete::DeleteOps;
        self.inner.links_by_alias(token)
    }

    fn table_info(&self, table: &NftName) -> Result<TableInfo, NetError> {
        use super::delete::DeleteOps;
        self.inner.table_info(table)
    }

    fn source_guard_info(&self, endpoint: &EndpointId) -> Result<TableInfo, NetError> {
        use super::delete::DeleteOps;
        self.inner.source_guard_info(endpoint)
    }

    fn rollback(&self, claim: &FailedCreateClaim) -> Result<(), NetError> {
        super::delete::reclaim_failed_create_with(&self.inner, claim)
            .map(|_| ())
            .map_err(|e| e.error)
    }

    fn pin_absent(&self, dir: &NetnsDirRecord, endpoint: &EndpointId) -> Result<bool, NetError> {
        use super::delete::DeleteOps;
        // 置き場の識別子を照合してから pin を見る（`pin_exists` は差し替えを `PinCheckError::Dir` で拒否する）。
        self.inner
            .pin_exists(dir, endpoint)
            .map(|exists| !exists)
            .map_err(|e| match e {
                super::delete::PinCheckError::Dir(e) | super::delete::PinCheckError::Pin(e) => e,
            })
    }

    fn dnat_listeners(&self, table: &NftName) -> Result<Vec<PublishedListener>, NetError> {
        let mut out = Vec::new();
        for rule in &self.table_rules(table)? {
            if let Some(l) = recognize_dnat_listener(rule.exprs())? {
                out.push(l);
            }
        }
        Ok(out)
    }

    fn dnat_targets(&self, table: &NftName) -> Result<Vec<Ipv4Addr>, NetError> {
        let rules = pending::PendingAttachOps::dnat_rules(self, table)?;
        Ok(rules.into_iter().map(|rule| rule.target).collect())
    }

    fn source_filter_installed(
        &self,
        table: &NftName,
        bridge: IfIndex,
        gateway: &IpPrefix,
    ) -> Result<bool, NetError> {
        let timeout = self.inner.request_timeout();
        super::foreign_source::is_installed(self.inner.nft, table, bridge, gateway, timeout)
    }
}

/// `recorded` のラッパーが操作の先頭で呼ぶ照合（Linux 実装を束ねる）。共有ロックでは何もしない。
pub(crate) fn reconcile_with_sockets(
    route: &NetlinkRouteSocket,
    nft: &NetlinkNetfilterSocket,
    guard: &NetworkLockGuard<'_>,
    timeout: Duration,
) -> Result<ReconcileReport, NetError> {
    let host = nft.host_generation()?;
    reconcile_recorded_with(
        &host,
        guard,
        &LinuxReconcileOps {
            inner: LinuxDeleteOps {
                route,
                nft,
                timeout,
                deadline: None,
                rebooted: false,
            },
        },
    )
}

/// 残った `realized.intent` をカーネルと照合して昇格・巻き戻しし、実体の無い `members-intent/*` を掃除する
/// （NET-1・NET-7・#3346）。判定表と残余はモジュール doc。
///
/// 排他ロックのガードが必要（共有ロックは `FailedPrecondition`）。pin の置き場は各 `members-intent` が記録して
/// おり、置き場の無い旧形式の意図記録は pin の不存在を確かめられないため掃除しない。`CAP_NET_ADMIN` は呼び出し側の
/// 責務（netns の pin の検査は読み取りのみ）。`timeout` は各カーネル要求の期限（REPAIR-5）。
pub fn reconcile_network_recorded(
    route: &NetlinkRouteSocket,
    nft: &NetlinkNetfilterSocket,
    guard: &NetworkLockGuard<'_>,
    timeout: Duration,
) -> Result<ReconcileReport, NetError> {
    guard.require_exclusive()?;
    reconcile_with_sockets(route, nft, guard, timeout)
}

#[cfg(test)]
mod tests;

//! 公開の前にカーネルの `fandhe_net_*` テーブルの DNAT を dump して受け口の衝突を検出する
//! （NET-3・NET-1。設計は `docs/design/network-wiring.md` の D11「ポート予約」の行）。
//!
//! # 役割と呼び出し元
//!
//! [`PortRegistry`](super::publish::PortRegistry) はプロセス内か、状態ルートごとの共有ファイルでしか
//! 受け口を管理できない。別の状態ルート（CLI と plugin-cri の `.cri`、別の `--root`）が公開済みの受け口とは
//! 衝突を検出できず、nft は同じ受け口の DNAT を重複して投入しても拒否しないため、後から入れた公開が
//! 黙って機能しなくなる。本モジュールは**カーネルを正**として、公開の前に全 `fandhe_net_*` テーブルの
//! DNAT ルールを dump し、これから公開する受け口と照合する多層防御である。
//!
//! 呼び出し元は `network::publish_ports_with`（attach 後の公開 `publish_container_ports`）と
//! `network::attach_with_source`（attach 時の公開。`AttachOps::published_listeners` 経由）で、いずれも
//! `PortRegistry::reserve` の前に呼ぶ。衝突しても何も投入せず、予約にも触れない。予約の後の投入
//! （`network::send_dnat_batch`）は `publish_when_settled` の中でもう一度照合する。
//! ネットワークの作成（`LinuxNetworkOps`）も、gateway を付ける前と nft テーブルを入れるときに、公開先のアドレスが
//! サブネットに無いことを照合する（`ensure_no_listener_in_subnet`。#6174）。
//! ホストのアプリが待ち受けているソケットとの照合は `host_listeners` が予約の前に 1 回だけ行い、ここでは見ない。
//!
//! # 照合から投入まで（`settled_listeners`・`publish_when_settled`。NET-3・SEC-1・#3191）
//!
//! 別の状態ルートが照合と投入の間に割り込むと二重に公開できるため、nf_tables の版番号で防ぐ。
//!
//! 1. 版番号を読む
//! 2. その版を作った更新の終わりを待つ（版が先に進み、ルールが後から dump に出るため）。進んでいたら 1 へ
//! 3. dump して照合する。dump に失敗して版が進んでいたら 1 へ。進んでいなければ、その失敗を返す
//! 4. 版番号を付けて投入する。版が進んでいればカーネルが断る（何も入らない）ので 1 へ
//!
//! やり直すのは上の場合だけ。投入の結果が分からないときはやり直さず、残りとして扱う側へ返す。読み取りのやり直しと 4 は、
//! 残りが `MIN_PUBLISH_TIME` を切れば始めずに `Timeout` を返す。4 より前の失敗は「入っていない」と確定している。
//!
//! 弱い所: 版番号はホストの net namespace に 1 つなので、無関係な更新でもやり直す。照合に時間が掛かる規模
//! （256 ネットワーク・約 3 万ルールで 1 回約 20 ms）で毎秒 100 回ほど更新され続けると、公開と作成は期限まで成功せず
//! 断られる（二重にはならない）。やり直す間、呼び出し側が持つ保存先のロックも放さない。公開の後から nft や
//! legacy の iptables で入る規則は防げない。期限は応答の待ちに効き、送った要求がカーネルの中でほかの更新の
//! 終わりを待つ時間は打ち切れない。
//!
//! # 手順（`scan_with`。OS 非依存でカーネル操作は呼び出し側が渡す）
//!
//! 1. `NFT_MSG_GETTABLE` の dump（ipv4）でテーブル名を集め、接頭辞 `fandhe_net_` のものだけを残す
//! 2. 残した各テーブルについて `NFT_MSG_GETRULE` の dump（`NFTA_RULE_TABLE` で絞り込み）を取る。family 全体を
//!    1 回で取らないのは、docker・kube-proxy 等の無関係なルールまで件数上限に数えて公開が fail-closed に
//!    なるのを避けるため
//! 3. ルールごとに DNAT の受け口 `(proto, daddr, dport)` を認識し、集合にして返す
//!
//! # 信頼境界・上限（REPAIR-5）
//!
//! カーネル応答は外部入力。復号は件数と深さの上限つき（`NftRuleExprs::decode`）で、応答の総量は
//! `MAX_REPLY_BYTES` / `MAX_REPLY_MESSAGES` に収まる。加えて次を超えたら `ResourceExhausted`
//! （fail-closed）で打ち切る。値は暫定の方針値（REPAIR-3）で、D10 の「状態ルートあたり 256 ネットワーク」
//! に複数ルート分の余裕を見た。実測で足りなければ見直す。
//!
//! - [`MAX_DUMP_TABLES`] は GETTABLE dump で受け取る ipv4 テーブルの総数
//! - [`MAX_FANDHE_TABLES`] は接頭辞が一致したテーブル数
//! - [`MAX_DUMP_RULES`] は全 `fandhe_net_*` テーブルのルール総数（1 公開あたり 2 ルール、1 ネットワークあたり masquerade 1 ルール）
//!
//! 期限は呼び出し側の `Deadline` で dump 全体を覆い、超えたら `Timeout`。dump 中の変更
//! （`NLM_F_DUMP_INTR`）は `FailedPrecondition`。やり直すかは上の節のとおり、版番号で決める。
//! エラーメッセージにアドレス・ポート・テーブル名は載せない。
//!
//! # DNAT の認識
//!
//! `NatFlags::from_bits` は `MAP_IPS` / `PROTO_SPECIFIED` を拒否するが、カーネルの `nft_nat_init` は
//! アドレス・ポートのレジスタがあるとこの 2 ビットを `flags` に立て、`nft_nat_dump` が
//! `NFTA_NAT_FLAGS` として返す。`NftNat::from_expr`（投入側の検証）は通さず、expr 名と `NFTA_NAT_TYPE` を
//! 直接読む（投入側の検証は緩めない）。
//! `fandhe_net_*` テーブル内の DNAT ルールで、自分が投入する形（`PortPublish::dnat_rule_exprs`）の
//! 3 組（`ip daddr`・`ip protocol`・`th dport` の payload → cmp eq）を過不足なく取り出せないものは、そのテーブルの
//! 受け口を確定できないため `FailedPrecondition` で fail-closed にする。DNAT を含まないルール
//! （masquerade 等）は無視する。チェインは問わない（`prerouting` と `output` に同じ受け口が入る）。
//!
//! # 未実装範囲（REPAIR-3）
//!
//! - 照合の対象は ipv4 family の `fandhe_net_*` テーブルのみ（本 crate が作るテーブルはすべて ipv4）
//! - 再起動後のハンドルは dump から復元しない（メンバー記録に永続化した値を使う）。記録の無いルールは本物の衝突として扱う

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::time::Duration;

use super::publish::{PortProtocol, PortPublish};
use super::{MIN_PUBLISH_TIME, NftApplyFailure, TABLE_PREFIX};
use crate::error::{NetError, NetErrorCode};
use crate::netlink_route::IpPrefix;
use crate::network_store::definition::overlaps;
use crate::nftables_batch::{NftBatchOutcome, NftName};
use crate::nftables_rules::{
    DumpedRule, NFT_NAT_DNAT, NFT_NAT_SNAT, NFT_REG_1, NFT_REG32_00, NFTA_NAT_REG_ADDR_MAX,
    NFTA_NAT_REG_ADDR_MIN, NFTA_NAT_TYPE, NftBitwise, NftCmp, NftCmpOp, NftExpr, NftFib,
    NftImmediate, NftPayload, NftRegister, NftRuleExprs, PayloadBase,
};

/// GETTABLE dump で受け取る ipv4 テーブルの総数の上限。
pub const MAX_DUMP_TABLES: usize = 4096;
/// 接頭辞 `fandhe_net_` が一致したテーブル数の上限。
pub const MAX_FANDHE_TABLES: usize = 1024;
/// 全 `fandhe_net_*` テーブルのルール総数の上限。
pub const MAX_DUMP_RULES: usize = 65_536;

const NAT_EXPR: &str = "nat";
const PAYLOAD_EXPR: &str = "payload";
const CMP_EXPR: &str = "cmp";

/// カーネルの DNAT ルールから読み取った公開済みの受け口 1 件。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublishedListener {
    protocol: PortProtocol,
    host_addr: Ipv4Addr,
    host_port: u16,
}

impl PublishedListener {
    /// プロトコル。
    pub fn protocol(&self) -> PortProtocol {
        self.protocol
    }

    /// host 側のアドレス。
    pub fn host_addr(&self) -> Ipv4Addr {
        self.host_addr
    }

    /// host 側のポート。
    pub fn host_port(&self) -> u16 {
        self.host_port
    }
}

/// カーネル上の全 `fandhe_net_*` テーブルが公開済みの受け口の集合（重複なし）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublishedListeners {
    listeners: Vec<PublishedListener>,
}

impl PublishedListeners {
    /// 受け口の一覧（順序は保証しない）。
    pub fn listeners(&self) -> &[PublishedListener] {
        &self.listeners
    }

    /// 受け口の件数。
    pub fn len(&self) -> usize {
        self.listeners.len()
    }

    /// 受け口が 0 件か。
    pub fn is_empty(&self) -> bool {
        self.listeners.is_empty()
    }

    /// 指定した受け口が公開済みのカーネルを模した集合を作る（他モジュールの単体試験用）。
    #[cfg(test)]
    pub(crate) fn from_ports_for_test(ports: &[PortPublish]) -> Self {
        Self {
            listeners: ports
                .iter()
                .map(|p| PublishedListener {
                    protocol: p.protocol(),
                    host_addr: p.host_addr(),
                    host_port: p.host_port(),
                })
                .collect(),
        }
    }

    /// `port` と同じ受け口（プロトコル・アドレス・ポート）が公開済みか。
    pub fn contains(&self, port: &PortPublish) -> bool {
        self.listeners.iter().any(|l| {
            l.protocol == port.protocol()
                && l.host_addr == port.host_addr()
                && l.host_port == port.host_port()
        })
    }
}

/// これから公開する `ports` の受け口が、カーネル上で公開済みの `published` と衝突しないことを確かめる。
/// 1 件でも一致すれば `AlreadyExists`（メッセージは固定で、値は載せない）。
pub(crate) fn ensure_no_listener_conflict(
    published: &PublishedListeners,
    ports: &[PortPublish],
) -> Result<(), NetError> {
    if ports.iter().any(|p| published.contains(p)) {
        return Err(NetError::new(
            NetErrorCode::AlreadyExists,
            "port listener is already published by a fandhe_net table in the kernel",
        ));
    }
    Ok(())
}

/// これから作るネットワークのサブネット（`gateway` の範囲）に、公開先のアドレスが無いことを確かめる
/// （NET-1・NET-3・SEC-1・#6174）。
///
/// あれば `FailedPrecondition`。別の利用者の公開も見えるため、どの公開かはメッセージに載せない。
// 呼び出し元は Linux の実装と単体試験だけ。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn ensure_no_listener_in_subnet(
    published: &PublishedListeners,
    gateway: &IpPrefix,
) -> Result<(), NetError> {
    for listener in &published.listeners {
        if overlaps(&IpPrefix::new(listener.host_addr.into(), 32)?, gateway) {
            return Err(NetError::new(
                NetErrorCode::FailedPrecondition,
                "network subnet contains an address published by a container",
            ));
        }
    }
    Ok(())
}

fn unrecognized() -> NetError {
    NetError::new(
        NetErrorCode::FailedPrecondition,
        "unrecognized DNAT rule in a fandhe_net table",
    )
}

/// `nat` expr の変換種別を `NFTA_NAT_TYPE` から直接読む。DNAT なら真、SNAT なら偽、読めない・未知なら
/// `FailedPrecondition`。`NFTA_NAT_FLAGS` はカーネルが `MAP_IPS | PROTO_SPECIFIED` を立てて返すため読まない。
fn is_dnat(expr: &NftExpr) -> Result<bool, NetError> {
    let ty = expr
        .data()
        .iter()
        .find(|a| a.attr_type() == NFTA_NAT_TYPE)
        .and_then(|a| a.as_u32_be())
        .ok_or_else(unrecognized)?;
    match ty {
        NFT_NAT_DNAT => Ok(true),
        NFT_NAT_SNAT => Ok(false),
        _ => Err(unrecognized()),
    }
}

/// 同じ項目を 2 回読んだら認識失敗にして 1 件目を保持する。
fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<(), NetError> {
    if slot.is_some() {
        return Err(unrecognized());
    }
    *slot = Some(value);
    Ok(())
}

/// 1 ルールの expr 列から DNAT の受け口を認識する。
///
/// DNAT を含まなければ `Ok(None)`。含むのに受け口の 3 組を過不足なく取り出せなければ
/// `FailedPrecondition`（モジュール doc「DNAT の認識」）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn recognize_dnat_listener(
    exprs: &NftRuleExprs,
) -> Result<Option<PublishedListener>, NetError> {
    let mut has_dnat = false;
    for e in exprs.exprs() {
        if e.name().as_str() == NAT_EXPR && is_dnat(e)? {
            has_dnat = true;
        }
    }
    if !has_dnat {
        return Ok(None);
    }
    let mut loaded: Option<NftPayload> = None;
    let mut daddr: Option<Ipv4Addr> = None;
    let mut proto: Option<u8> = None;
    let mut dport: Option<u16> = None;
    for e in exprs.exprs() {
        match e.name().as_str() {
            PAYLOAD_EXPR => loaded = Some(NftPayload::from_expr(e).map_err(|_| unrecognized())?),
            CMP_EXPR => {
                let cmp = NftCmp::from_expr(e).map_err(|_| unrecognized())?;
                let Some(p) = loaded.filter(|p| p.dreg().wire_value() == cmp.sreg().wire_value())
                else {
                    continue;
                };
                let field = (p.base(), p.offset(), p.byte_len());
                let is_listener_field = matches!(
                    field,
                    (PayloadBase::Network, 16, 4)
                        | (PayloadBase::Network, 9, 1)
                        | (PayloadBase::Transport, 2, 2)
                );
                if !is_listener_field {
                    continue;
                }
                if cmp.op() != NftCmpOp::Eq {
                    return Err(unrecognized());
                }
                let data = cmp.data().as_bytes();
                match field {
                    (PayloadBase::Network, 16, 4) => {
                        let o = <[u8; 4]>::try_from(data).map_err(|_| unrecognized())?;
                        set_once(&mut daddr, Ipv4Addr::from(o))?;
                    }
                    (PayloadBase::Network, 9, 1) => match data {
                        [n] => set_once(&mut proto, *n)?,
                        _ => return Err(unrecognized()),
                    },
                    _ => {
                        let o = <[u8; 2]>::try_from(data).map_err(|_| unrecognized())?;
                        set_once(&mut dport, u16::from_be_bytes(o))?;
                    }
                }
            }
            // 読み込んだ値を書き換えうる式（bitwise・meta・map 等）の後の cmp は、元の項目の照合とみなさない。
            _ => loaded = None,
        }
    }
    let (Some(host_addr), Some(proto), Some(host_port)) = (daddr, proto, dport) else {
        return Err(unrecognized());
    };
    let protocol = match proto {
        6 => PortProtocol::Tcp,
        17 => PortProtocol::Udp,
        _ => return Err(unrecognized()),
    };
    if host_port == 0 {
        return Err(unrecognized());
    }
    Ok(Some(PublishedListener {
        protocol,
        host_addr,
        host_port,
    }))
}

/// レジスタ領域内のバイト範囲（16 バイト幅の `NFT_REG_1..` と 32bit の `NFT_REG32_00..` は同じ領域を共有する）。
fn reg_span(reg: NftRegister, len: usize) -> std::ops::Range<usize> {
    let w = reg.wire_value();
    let start = if w < NFT_REG32_00 {
        w.saturating_sub(NFT_REG_1).saturating_mul(16)
    } else {
        (w - NFT_REG32_00).saturating_mul(4)
    } as usize;
    start..start.saturating_add(len)
}

fn spans_overlap(a: &std::ops::Range<usize>, b: &std::ops::Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

/// nat より前の式列を遡り、レジスタ `reg` の 4 バイトへ最後に書いた式が `immediate` であることを証明して
/// その値を返す。間に同じ領域を書き換える式（payload・bitwise・fib）や、書き込みの有無を判定できない式が
/// あれば `FailedPrecondition`（fail-closed。NET-1・NET-3・SEC-1・#3346）。
fn proven_immediate(before_nat: &[NftExpr], reg: NftRegister) -> Result<Ipv4Addr, NetError> {
    let target = reg_span(reg, 4);
    let mut value: Option<Ipv4Addr> = None;
    for e in before_nat {
        match e.name().as_str() {
            "immediate" => {
                let imm = NftImmediate::from_expr(e).map_err(|_| unrecognized())?;
                let span = reg_span(imm.dreg(), imm.data().as_bytes().len());
                if !spans_overlap(&span, &target) {
                    continue;
                }
                value = match <[u8; 4]>::try_from(imm.data().as_bytes()) {
                    Ok(o) if span == target => Some(Ipv4Addr::from(o)),
                    _ => None,
                };
            }
            PAYLOAD_EXPR => {
                let p = NftPayload::from_expr(e).map_err(|_| unrecognized())?;
                if spans_overlap(&reg_span(p.dreg(), p.byte_len() as usize), &target) {
                    value = None;
                }
            }
            "bitwise" => {
                let b = NftBitwise::from_expr(e).map_err(|_| unrecognized())?;
                if spans_overlap(&reg_span(b.dreg(), b.byte_len()), &target) {
                    value = None;
                }
            }
            "fib" => {
                let f = NftFib::from_expr(e).map_err(|_| unrecognized())?;
                if spans_overlap(&reg_span(f.dreg(), f.byte_len()), &target) {
                    value = None;
                }
            }
            // レジスタを書かない式。
            CMP_EXPR | "counter" => {}
            _ => return Err(unrecognized()),
        }
    }
    value.ok_or_else(unrecognized)
}

/// DNAT ルールの転送先アドレスを返す。DNAT でないルールは `None`。
///
/// nat 式が参照するアドレスレジスタ（`NFTA_NAT_REG_ADDR_MIN`・あれば `MAX`）を読み、そのレジスタへ最後に
/// 書き込んだ式が `immediate` であると式の並びから証明できた場合に限りその値を転送先とする。証明できない
/// 並び（途中の上書き・別レジスタの参照・nat が複数・未知の式）は `FailedPrecondition` で fail-closed にする。
/// 掃除（アドレスの解放）が「そのアドレス宛ての DNAT が残っていない」ことを直接確かめるために使う
/// （受け口と本数だけでは別メンバーの DNAT と区別できない。NET-1・NET-3・SEC-1）。
// reconcile（Linux 限定）のみが使う。他 OS の非 test ビルドでは未使用。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn recognize_dnat_target(exprs: &NftRuleExprs) -> Result<Option<Ipv4Addr>, NetError> {
    let all = exprs.exprs();
    let mut nat_idx: Option<usize> = None;
    for (i, e) in all.iter().enumerate() {
        if e.name().as_str() == NAT_EXPR && is_dnat(e)? {
            if nat_idx.is_some() {
                return Err(unrecognized());
            }
            nat_idx = Some(i);
        }
    }
    let Some(i) = nat_idx else {
        return Ok(None);
    };
    let (Some(nat), Some(before)) = (all.get(i), all.get(..i)) else {
        return Err(unrecognized());
    };
    let reg_attr = |ty: u16| -> Result<Option<NftRegister>, NetError> {
        match nat.data().iter().find(|a| a.attr_type() == ty) {
            None => Ok(None),
            Some(a) => {
                let w = a.as_u32_be().ok_or_else(unrecognized)?;
                NftRegister::from_wire(w)
                    .map(Some)
                    .map_err(|_| unrecognized())
            }
        }
    };
    let min = reg_attr(NFTA_NAT_REG_ADDR_MIN)?.ok_or_else(unrecognized)?;
    let target = proven_immediate(before, min)?;
    if let Some(max) = reg_attr(NFTA_NAT_REG_ADDR_MAX)?
        && proven_immediate(before, max)? != target
    {
        return Err(unrecognized());
    }
    Ok(Some(target))
}

fn exhausted(msg: &'static str) -> NetError {
    NetError::new(NetErrorCode::ResourceExhausted, msg)
}

fn timed_out() -> NetError {
    NetError::new(
        NetErrorCode::Timeout,
        "listener dump deadline passed before the scan finished",
    )
}

/// 全 `fandhe_net_*` テーブルの DNAT を dump して受け口の集合を作る本体（OS 非依存）。
///
/// `list_tables` は ipv4 のテーブル名の一覧、`dump_rules` は 1 テーブルの全ルールを返す。`expired` は
/// 全体の期限が過ぎたかで、各 dump の前後で確認し、過ぎていれば `Timeout`（REPAIR-5）。
/// 上限（[`MAX_DUMP_TABLES`]・[`MAX_FANDHE_TABLES`]・[`MAX_DUMP_RULES`]）を超えたら
/// `ResourceExhausted` で打ち切る。接頭辞が一致しないテーブルには dump を送らない。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn scan_with(
    list_tables: impl FnOnce() -> Result<Vec<NftName>, NetError>,
    mut dump_rules: impl FnMut(&NftName) -> Result<Vec<DumpedRule>, NetError>,
    expired: impl Fn() -> bool,
) -> Result<PublishedListeners, NetError> {
    let tables = list_tables()?;
    if expired() {
        return Err(timed_out());
    }
    if tables.len() > MAX_DUMP_TABLES {
        return Err(exhausted("too many nftables tables in the ipv4 family"));
    }
    let ours: Vec<&NftName> = tables
        .iter()
        .filter(|t| t.as_str().starts_with(TABLE_PREFIX))
        .collect();
    if ours.len() > MAX_FANDHE_TABLES {
        return Err(exhausted("too many fandhe_net tables"));
    }
    let mut seen: HashSet<PublishedListener> = HashSet::new();
    let mut found = Vec::new();
    let mut total_rules = 0usize;
    for table in ours {
        if expired() {
            return Err(timed_out());
        }
        let rules = dump_rules(table)?;
        total_rules = total_rules.saturating_add(rules.len());
        if total_rules > MAX_DUMP_RULES {
            return Err(exhausted("too many rules in fandhe_net tables"));
        }
        for rule in &rules {
            if let Some(l) = recognize_dnat_listener(rule.exprs())?
                && seen.insert(l)
            {
                found.push(l);
            }
        }
    }
    if expired() {
        return Err(timed_out());
    }
    Ok(PublishedListeners { listeners: found })
}

/// 全 `fandhe_net_*` テーブルの DNAT を dump して受け口の集合を返す（Linux。読み取り専用）。
///
/// `CAP_NET_ADMIN` が必要で、本 crate は権限を上げない。`deadline` は dump 全体（テーブル一覧と全テーブルの
/// ルール）を覆う。
#[cfg(target_os = "linux")]
fn scan_published_listeners(
    nft: &crate::nftables_batch::NetlinkNetfilterSocket,
    deadline: &crate::sys::Deadline,
) -> Result<PublishedListeners, NetError> {
    use crate::nftables_batch::NftFamily;
    use crate::nftables_rules::RuleDump;
    scan_with(
        || {
            nft.dump_table_names(
                NftFamily::Ipv4,
                TABLE_PREFIX,
                MAX_DUMP_TABLES,
                deadline.remaining(),
            )
        },
        |table| {
            nft.dump_rules(
                &RuleDump::new(NftFamily::Ipv4, table.clone()),
                deadline.remaining(),
            )
        },
        || deadline.remaining().is_zero(),
    )
}

/// 版番号を付けた要求の失敗（`NftGenerationError` の OS 非依存の形）。
#[derive(Debug, Clone, PartialEq, Eq)]
// 値を作るのは Linux の実装と単体試験だけ。Linux 以外の非 test ビルドでは作られない。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) enum AtGenerationError {
    /// 版が進んでいて、何も適用されていないと確定している。やり直せる。
    Changed,
    /// それ以外。やり直さない。
    Failed(NftApplyFailure),
}

#[cfg(target_os = "linux")]
impl From<crate::nftables_batch::NftGenerationError> for AtGenerationError {
    fn from(e: crate::nftables_batch::NftGenerationError) -> Self {
        use crate::nftables_batch::NftGenerationError;
        match e {
            NftGenerationError::Changed => Self::Changed,
            NftGenerationError::Batch(e) => Self::Failed(NftApplyFailure {
                outcome: e.outcome(),
                error: e.into(),
            }),
        }
    }
}

/// 版番号つきの照合に使うカーネル操作。どれも全体の期限の残りで待つ（手順はモジュール doc）。
pub(crate) trait SettledKernel {
    /// ルールセットの版番号。
    type Generation: Copy + PartialEq;
    /// 全体の期限までの残り。
    fn remaining(&self) -> Duration;
    /// 今の版番号を読む。
    fn generation(&self) -> Result<Self::Generation, NetError>;
    /// `at` を作った更新の終わりを待つ。版が進んでいれば `Changed`。何も変えない。
    fn sync(&self, at: Self::Generation) -> Result<(), AtGenerationError>;
    /// 公開済みの受け口を dump する。
    fn listeners(&self) -> Result<PublishedListeners, NetError>;
}

/// 残りが [`MIN_PUBLISH_TIME`] を切っていれば `Timeout`。
fn ensure_time_left<K: SettledKernel>(kernel: &K) -> Result<(), NetError> {
    if kernel.remaining() < MIN_PUBLISH_TIME {
        return Err(NetError::new(
            NetErrorCode::Timeout,
            "nftables kept changing while checking published ports",
        ));
    }
    Ok(())
}

/// 公開済みの受け口を、それを読んだ版番号とともに返す（手順 1〜3）。
fn settle<K: SettledKernel>(kernel: &K) -> Result<(K::Generation, PublishedListeners), NetError> {
    let mut retry = false;
    loop {
        if retry {
            ensure_time_left(kernel)?;
        }
        retry = true;
        let at = kernel.generation()?;
        match kernel.sync(at) {
            Ok(()) => {}
            Err(AtGenerationError::Changed) => continue,
            Err(AtGenerationError::Failed(e)) => return Err(e.error),
        }
        match kernel.listeners() {
            Ok(published) => return Ok((at, published)),
            Err(_) if kernel.generation().is_ok_and(|now| now != at) => {}
            Err(e) => return Err(e),
        }
    }
}

/// 受け口を `check` で照合し、照合した版のままのときだけ `submit` で投入する（手順 1〜4）。
///
/// `check` は版番号を読んだ後に、やり直すたびに呼ぶ。nft の外の状態（ホストのアドレス）もここで見る。
// Linux 以外では単体試験からしか使わない（`settle` と `SettledKernel` も、ここからだけ使うので同じ）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn publish_when_settled<K: SettledKernel, T>(
    kernel: &K,
    check: impl Fn(&PublishedListeners) -> Result<(), NetError>,
    submit: impl Fn(K::Generation) -> Result<T, AtGenerationError>,
) -> Result<T, NftApplyFailure> {
    let not_sent = |error| NftApplyFailure {
        error,
        outcome: NftBatchOutcome::NotSent,
    };
    loop {
        let (at, published) = settle(kernel).map_err(not_sent)?;
        check(&published).map_err(not_sent)?;
        // 途中で切れた投入は結果不明の残りになる。作成の残りは次の start でも片付かない（REPAIR-4）。
        ensure_time_left(kernel).map_err(not_sent)?;
        match submit(at) {
            Ok(done) => return Ok(done),
            Err(AtGenerationError::Changed) => {}
            Err(AtGenerationError::Failed(e)) => return Err(e),
        }
    }
}

/// [`SettledKernel`] の Linux の実装。
#[cfg(target_os = "linux")]
pub(crate) struct NftKernel<'a> {
    pub(crate) nft: &'a crate::nftables_batch::NetlinkNetfilterSocket,
    pub(crate) deadline: &'a crate::sys::Deadline,
}

#[cfg(target_os = "linux")]
impl SettledKernel for NftKernel<'_> {
    type Generation = crate::nftables_batch::NftGeneration;

    fn remaining(&self) -> Duration {
        self.deadline.remaining()
    }

    fn generation(&self) -> Result<Self::Generation, NetError> {
        self.nft.generation(self.remaining())
    }

    fn sync(&self, at: Self::Generation) -> Result<(), AtGenerationError> {
        Ok(self.nft.sync_generation(at, self.remaining())?)
    }

    fn listeners(&self) -> Result<PublishedListeners, NetError> {
        scan_published_listeners(self.nft, self.deadline)
    }
}

/// 予約の前の照合に使う受け口の集合（Linux。読み取り専用）。dump 中の変更は期限の中でやり直す。
#[cfg(target_os = "linux")]
pub(crate) fn settled_listeners(
    nft: &crate::nftables_batch::NetlinkNetfilterSocket,
    deadline: &crate::sys::Deadline,
) -> Result<PublishedListeners, NetError> {
    settle(&NftKernel { nft, deadline }).map(|(_, published)| published)
}

/// 全 `fandhe_net_*` テーブルの DNAT を dump して、公開済みの受け口の集合を返す（Linux。読み取り専用。
/// NET-3・#3063）。`timeout` はやり直しを含む全体の期限。上限・失敗の扱いはモジュール doc のとおり。
#[cfg(target_os = "linux")]
pub fn published_dnat_listeners(
    nft: &crate::nftables_batch::NetlinkNetfilterSocket,
    timeout: Duration,
) -> Result<PublishedListeners, NetError> {
    settled_listeners(nft, &crate::sys::Deadline::after(timeout))
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;
    use crate::netlink::{AttrIter, NlMsgBuilder};
    use crate::nftables_batch::{NFGENMSG_LEN, NfGenMsg, NftFamily};
    use crate::nftables_rules::{
        NFTA_NAT_FAMILY, NFTA_NAT_FLAGS, NFTA_NAT_REG_PROTO_MIN, NFTA_RULE_CHAIN,
        NFTA_RULE_EXPRESSIONS, NFTA_RULE_TABLE, NftDataValue, NftExprAttr, NftExprName, NftMasq,
        NftNat,
    };

    fn name(s: &str) -> NftName {
        NftName::new(s).expect("name")
    }

    fn port(proto: PortProtocol, addr: [u8; 4], host: u16) -> PortPublish {
        PortPublish::new(proto, Ipv4Addr::from(addr), host, 80).expect("port")
    }

    /// 自分が投入する形の expr 列。
    fn ours(p: &PortPublish) -> NftRuleExprs {
        p.dnat_rule_exprs(Ipv4Addr::new(10, 0, 0, 2))
            .expect("exprs")
    }

    /// カーネルが dump で返す形（`nft_nat_init` が立てる `MAP_IPS | PROTO_SPECIFIED` を含む）の DNAT。
    fn kernel_shaped(p: &PortPublish) -> NftRuleExprs {
        let src = ours(p);
        let mut out = NftRuleExprs::new();
        for e in src.exprs() {
            if e.name().as_str() == NAT_EXPR {
                let r1 = NftRegister::REG_1.wire_value();
                let r2 = NftRegister::REG_2.wire_value();
                let nat = NftExpr::new(
                    NftExprName::new(NAT_EXPR).expect("n"),
                    vec![
                        NftExprAttr::u32_be(NFTA_NAT_TYPE, NFT_NAT_DNAT).expect("a"),
                        NftExprAttr::u32_be(NFTA_NAT_FAMILY, 2).expect("a"),
                        NftExprAttr::u32_be(NFTA_NAT_REG_ADDR_MIN, r1).expect("a"),
                        NftExprAttr::u32_be(NFTA_NAT_REG_PROTO_MIN, r2).expect("a"),
                        NftExprAttr::u32_be(NFTA_NAT_FLAGS, 0x3).expect("a"),
                    ],
                )
                .expect("nat");
                out.push(nat).expect("push");
            } else {
                out.push(e.clone()).expect("push");
            }
        }
        out
    }

    /// NEWRULE 応答相当のペイロード。
    fn rule_payload(table: &str, exprs: &NftRuleExprs) -> Vec<u8> {
        let mut b = NlMsgBuilder::new(0x0a06, 0, 1, 0);
        NfGenMsg::new(2, 0).put_into(&mut b).expect("nfgen");
        name(table).put_into(&mut b, NFTA_RULE_TABLE).expect("t");
        name("prerouting")
            .put_into(&mut b, NFTA_RULE_CHAIN)
            .expect("c");
        exprs.put_into(&mut b).expect("exprs");
        let bytes = b.finish().expect("finish");
        let msg = crate::netlink::NlMsgIter::new(&bytes)
            .next()
            .expect("one")
            .expect("msg");
        msg.payload().to_vec()
    }

    fn dumped(table: &str, exprs: &NftRuleExprs) -> DumpedRule {
        DumpedRule::decode(&rule_payload(table, exprs), NftFamily::Ipv4, &name(table))
            .expect("decode")
    }

    /// 台本どおりに答えるカーネル。`log` は呼ばれた順で、1 文字が 1 回の操作。
    #[derive(Default)]
    struct Script {
        /// 版番号を読むたびに先頭から返す。尽きたら最後の値を返し続ける。
        generations: RefCell<Vec<u32>>,
        /// この版の `sync` を断る。
        stale_sync: Option<u32>,
        /// dump の失敗の回数。
        failed_scans: Cell<u32>,
        published: PublishedListeners,
        /// 残り時間を読むたびに 1 秒減る。
        seconds: Cell<u64>,
        log: RefCell<String>,
    }

    impl SettledKernel for Script {
        type Generation = u32;
        fn remaining(&self) -> Duration {
            let left = self.seconds.get();
            self.seconds.set(left.saturating_sub(1));
            Duration::from_secs(left)
        }
        fn generation(&self) -> Result<u32, NetError> {
            self.log.borrow_mut().push('g');
            let mut all = self.generations.borrow_mut();
            Ok(if all.len() > 1 { all.remove(0) } else { all[0] })
        }
        fn sync(&self, at: u32) -> Result<(), AtGenerationError> {
            self.log.borrow_mut().push('s');
            match self.stale_sync {
                Some(stale) if stale == at => Err(AtGenerationError::Changed),
                _ => Ok(()),
            }
        }
        fn listeners(&self) -> Result<PublishedListeners, NetError> {
            self.log.borrow_mut().push('d');
            match self.failed_scans.get() {
                0 => Ok(self.published.clone()),
                left => {
                    self.failed_scans.set(left - 1);
                    Err(unrecognized())
                }
            }
        }
    }

    /// 版 `current` のときだけ受け付けるカーネルへ公開する。戻り値は結果と、操作の並び（`p` は投入）。
    fn publish(
        kernel: &Script,
        current: u32,
        failure: Option<NftBatchOutcome>,
    ) -> (Result<u32, NftApplyFailure>, String) {
        let ports = [port(PortProtocol::Tcp, [192, 0, 2, 10], 8080)];
        let got = publish_when_settled(
            kernel,
            |p| ensure_no_listener_conflict(p, &ports),
            |at| {
                kernel.log.borrow_mut().push('p');
                match failure {
                    _ if at != current => Err(AtGenerationError::Changed),
                    Some(outcome) => Err(AtGenerationError::Failed(NftApplyFailure {
                        error: timed_out(),
                        outcome,
                    })),
                    None => Ok(at),
                }
            },
        );
        (got, kernel.log.borrow().clone())
    }

    fn script(generations: &[u32]) -> Script {
        Script {
            generations: RefCell::new(generations.to_vec()),
            seconds: Cell::new(5),
            ..Default::default()
        }
    }

    /// NET-3・SEC-1・#3191: 版が進んだと確定したとき（投入・同期・dump の失敗）だけ、読み取りからやり直す。
    #[test]
    fn net3_3191_retries_only_when_the_generation_moved() {
        assert_eq!(publish(&script(&[7]), 7, None), (Ok(7), "gsdp".into()));
        // 照合の後に割り込まれた投入。
        let (got, log) = publish(&script(&[6, 7]), 7, None);
        assert_eq!((got, log.as_str()), (Ok(7), "gsdpgsdp"));
        // 同期の前に割り込まれた。
        let mut kernel = script(&[6, 7]);
        kernel.stale_sync = Some(6);
        let (got, log) = publish(&kernel, 7, None);
        assert_eq!((got, log.as_str()), (Ok(7), "gsgsdp"));
        // dump の失敗。版が進んでいればやり直し、進んでいなければその失敗を返す。
        let kernel = script(&[6, 7]);
        kernel.failed_scans.set(1);
        let (got, log) = publish(&kernel, 7, None);
        assert_eq!((got, log.as_str()), (Ok(7), "gsdggsdp"));
        let kernel = script(&[7]);
        kernel.failed_scans.set(1);
        let (got, log) = publish(&kernel, 7, None);
        let got = got.expect_err("scan failure");
        assert_eq!(
            (got.error, got.outcome, log.as_str()),
            (unrecognized(), NftBatchOutcome::NotSent, "gsdg")
        );
    }

    /// NET-3・REPAIR-5・SEC-1・#3191: 投入の失敗は結果を変えずに返してやり直さず、照合の失敗は投入しない。
    #[test]
    fn net3_3191_other_failures_are_returned_as_they_are() {
        for outcome in [
            NftBatchOutcome::Unknown,
            NftBatchOutcome::Aborted,
            NftBatchOutcome::NotSent,
        ] {
            let (got, log) = publish(&script(&[7]), 7, Some(outcome));
            assert_eq!(got.expect_err("failed").outcome, outcome);
            assert_eq!(log, "gsdp");
        }
        let mut kernel = script(&[7]);
        let taken = port(PortProtocol::Tcp, [192, 0, 2, 10], 8080);
        kernel.published = PublishedListeners::from_ports_for_test(&[taken]);
        let (got, log) = publish(&kernel, 7, None);
        let got = got.expect_err("conflict");
        assert_eq!(got.error.code(), NetErrorCode::AlreadyExists);
        assert_eq!(
            (got.outcome, log.as_str()),
            (NftBatchOutcome::NotSent, "gsd")
        );
    }

    /// NET-3・REPAIR-5・#3191・#6174: 変わり続けるか照合に時間が掛かり、残りが 1 秒を切れば、投入せずに
    /// `Timeout`（入っていないと確定）。
    #[test]
    fn net3_3191_endless_changes_end_in_timeout() {
        // 投入の前ごとに 5・4・3・2・1 秒で通り、0 秒で止まる。1 回目の投入も同じ。
        for (seconds, want) in [(5, "gsdp".repeat(5) + "gsd"), (0, "gsd".to_owned())] {
            let kernel = script(&[6]);
            kernel.seconds.set(seconds);
            let (got, log) = publish(&kernel, 7, None);
            let got = got.expect_err("timeout");
            assert_eq!(
                (got.error.code(), got.error.message(), got.outcome),
                (
                    NetErrorCode::Timeout,
                    "nftables kept changing while checking published ports",
                    NftBatchOutcome::NotSent
                )
            );
            assert_eq!(log, want);
        }
    }

    /// NET-1・NET-3・SEC-1・#6174: 公開先のアドレスが gateway の範囲に入るときだけ断る（端・1 つ外・/32・/0）。
    #[test]
    fn net1_6174_published_address_in_the_subnet_is_refused() {
        let check = |gateway: [u8; 4], len, published: [u8; 4]| {
            let published =
                PublishedListeners::from_ports_for_test(&[port(PortProtocol::Udp, published, 53)]);
            let gateway = IpPrefix::new(gateway.into(), len).expect("prefix");
            ensure_no_listener_in_subnet(&published, &gateway)
        };
        let refused = Err(NetError::new(
            NetErrorCode::FailedPrecondition,
            "network subnet contains an address published by a container",
        ));
        for (len, published, want) in [
            (24, [10, 1, 2, 0], &refused),
            (24, [10, 1, 2, 1], &refused),
            (24, [10, 1, 2, 255], &refused),
            (24, [10, 1, 1, 255], &Ok(())),
            (24, [10, 1, 3, 0], &Ok(())),
            (32, [10, 1, 2, 1], &refused),
            (32, [10, 1, 2, 2], &Ok(())),
            (0, [192, 0, 2, 10], &refused),
        ] {
            assert_eq!(
                &check([10, 1, 2, 1], len, published),
                want,
                "{len} {published:?}"
            );
        }
    }

    /// 実カーネル（Linux 7.2 aarch64）の NEWRULE 応答。tcp 192.0.2.10:8091 → 10.232.0.2:80。
    /// 入れ子の属性に `NLA_F_NESTED` が無い。
    const KERNEL_DNAT: &[u8] = b"\
        \x02\0\0\x09\x16\0\x01\0fandhe_net_dnatrc\0\0\0\x0b\0\x02\0output\0\0\x0c\0\x03\0\0\0\0\0\0\0\0\x06\xc4\x01\x04\0\
        4\0\x01\0\x0c\0\x01\0payload\0\x24\0\x02\0\x08\0\x01\0\0\0\0\x01\x08\0\x02\0\0\0\0\x01\x08\0\x03\0\0\0\0\x10\x08\0\x04\0\0\0\0\x04\
        \x2c\0\x01\0\x08\0\x01\0cmp\0\x20\0\x02\0\x08\0\x01\0\0\0\0\x01\x08\0\x02\0\0\0\0\0\x0c\0\x03\0\x08\0\x01\0\xc0\0\x02\x0a\
        4\0\x01\0\x0c\0\x01\0payload\0\x24\0\x02\0\x08\0\x01\0\0\0\0\x01\x08\0\x02\0\0\0\0\x01\x08\0\x03\0\0\0\0\x09\x08\0\x04\0\0\0\0\x01\
        \x2c\0\x01\0\x08\0\x01\0cmp\0\x20\0\x02\0\x08\0\x01\0\0\0\0\x01\x08\0\x02\0\0\0\0\0\x0c\0\x03\0\x05\0\x01\0\x06\0\0\0\
        4\0\x01\0\x0c\0\x01\0payload\0\x24\0\x02\0\x08\0\x01\0\0\0\0\x01\x08\0\x02\0\0\0\0\x02\x08\0\x03\0\0\0\0\x02\x08\0\x04\0\0\0\0\x02\
        \x2c\0\x01\0\x08\0\x01\0cmp\0\x20\0\x02\0\x08\0\x01\0\0\0\0\x01\x08\0\x02\0\0\0\0\0\x0c\0\x03\0\x06\0\x01\0\x1f\x9b\0\0\
        \x2c\0\x01\0\x0e\0\x01\0immediate\0\0\0\x18\0\x02\0\x08\0\x01\0\0\0\0\x01\x0c\0\x02\0\x08\0\x01\0\x0a\xe8\0\x02\
        \x2c\0\x01\0\x0e\0\x01\0immediate\0\0\0\x18\0\x02\0\x08\0\x01\0\0\0\0\x02\x0c\0\x02\0\x06\0\x01\0\0P\0\0\
        H\0\x01\0\x08\0\x01\0nat\0\x3c\0\x02\0\x08\0\x01\0\0\0\0\x01\x08\0\x02\0\0\0\0\x02\x08\0\x03\0\0\0\0\x01\x08\0\x04\0\0\0\0\x01\x08\0\x05\0\0\0\0\x02\x08\0\x06\0\0\0\0\x02\x08\0\x07\0\0\0\0\x03";

    /// NET-3・NET-1・SEC-1・#6050: 印の無い実カーネルの応答も、印のある応答も、同じ受け口と転送先に読め、
    /// 同じ受け口の公開は `AlreadyExists` になる。
    #[test]
    fn net3_kernel_dnat_without_nested_flags_conflicts() {
        let table = name("fandhe_net_dnatrc");
        let unflagged = DumpedRule::decode(KERNEL_DNAT, NftFamily::Ipv4, &table).expect("decode");
        // 投入側のエンコーダは、すべての入れ子に印を付ける。
        let flagged_payload = rule_payload(table.as_str(), unflagged.exprs());
        let marked = |payload: &[u8]| {
            let attrs = payload.get(NFGENMSG_LEN..).expect("attrs");
            AttrIter::new(attrs)
                .map(|a| a.expect("attr"))
                .find(|a| a.attr_type() == NFTA_RULE_EXPRESSIONS)
                .map(|a| a.is_nested())
        };
        assert_eq!(
            (marked(KERNEL_DNAT), marked(&flagged_payload)),
            (Some(false), Some(true))
        );
        let flagged = DumpedRule::decode(&flagged_payload, NftFamily::Ipv4, &table).expect("flag");
        assert_eq!(flagged.exprs(), unflagged.exprs());
        for rule in [unflagged, flagged] {
            assert_eq!(
                recognize_dnat_target(rule.exprs()).expect("target"),
                Some(Ipv4Addr::new(10, 232, 0, 2))
            );
            let found = scan_with(
                || Ok(vec![table.clone()]),
                |_| Ok(vec![rule.clone()]),
                || false,
            )
            .expect("scan");
            let same = port(PortProtocol::Tcp, [192, 0, 2, 10], 8091);
            let e = ensure_no_listener_conflict(&found, &[same]).expect_err("conflict");
            assert_eq!(e.code(), NetErrorCode::AlreadyExists);
            let other = port(PortProtocol::Tcp, [192, 0, 2, 10], 8092);
            ensure_no_listener_conflict(&found, &[other]).expect("no conflict");
        }
    }

    /// NET-3・SEC-1・#6050: 読み込みと cmp の間でレジスタが書き換わりうる DNAT は、別の受け口と読まずに断る。
    #[test]
    fn net3_overwritten_register_is_not_a_listener() {
        let src = ours(&port(PortProtocol::Tcp, [192, 0, 2, 0], 8080));
        let mask = NftBitwise::and_mask(
            NftRegister::REG_1,
            NftDataValue::new(&[255, 255, 255, 128]).expect("mask"),
        )
        .expect("bitwise");
        let lookup = NftExpr::new(NftExprName::new("lookup").expect("n"), vec![]).expect("lookup");
        // 式の並びは payload・cmp の 3 組（daddr・protocol・dport）。各 payload の直後に挟む。
        for extra in [mask.to_expr().expect("e"), lookup] {
            for at in [0, 2, 4] {
                let mut r = NftRuleExprs::new();
                for (i, e) in src.exprs().iter().enumerate() {
                    r.push(e.clone()).expect("push");
                    if i == at {
                        assert_eq!(e.name().as_str(), PAYLOAD_EXPR);
                        r.push(extra.clone()).expect("push");
                    }
                }
                let e = recognize_dnat_listener(&r).expect_err("reject");
                assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
            }
        }
    }

    /// NET-3: 自分の形の DNAT から受け口を取り出せる（tcp・192.0.2.10:8080）。
    #[test]
    fn net3_recognizes_own_tcp_rule() {
        let p = port(PortProtocol::Tcp, [192, 0, 2, 10], 8080);
        let l = recognize_dnat_listener(&ours(&p))
            .expect("ok")
            .expect("some");
        assert_eq!(l.protocol(), PortProtocol::Tcp);
        assert_eq!(l.host_addr(), Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(l.host_port(), 8080);
    }

    /// NET-3: udp も認識する。
    #[test]
    fn net3_recognizes_udp_rule() {
        let p = port(PortProtocol::Udp, [198, 51, 100, 7], 5353);
        let l = recognize_dnat_listener(&ours(&p))
            .expect("ok")
            .expect("some");
        assert_eq!(
            (l.protocol(), l.host_addr(), l.host_port()),
            (PortProtocol::Udp, Ipv4Addr::new(198, 51, 100, 7), 5353)
        );
    }

    /// NET-3: カーネルは `NFTA_NAT_FLAGS = MAP_IPS | PROTO_SPECIFIED`（0x3）を返す。
    /// 投入側の `NftNat::from_expr` はこのビットを拒否するが、dump の認識は通す（投入側は緩めない）。
    #[test]
    fn net3_recognizes_kernel_nat_flags() {
        let p = port(PortProtocol::Tcp, [192, 0, 2, 10], 8080);
        let kernel = kernel_shaped(&p);
        let nat = kernel
            .exprs()
            .iter()
            .find(|e| e.name().as_str() == NAT_EXPR)
            .expect("nat");
        assert!(NftNat::from_expr(nat).is_err(), "投入側の検証は緩めない");
        let l = recognize_dnat_listener(&kernel).expect("ok").expect("some");
        assert_eq!(
            (l.protocol(), l.host_addr(), l.host_port()),
            (PortProtocol::Tcp, Ipv4Addr::new(192, 0, 2, 10), 8080)
        );
    }

    /// NET-3: masquerade のみのルールは無視する。
    #[test]
    fn net3_ignores_masquerade_rule() {
        let mut e = NftRuleExprs::new();
        e.push(NftMasq::new().to_expr().expect("m")).expect("push");
        assert_eq!(recognize_dnat_listener(&e).expect("ok"), None);
    }

    /// NET-3・NET-11・#3073: `create_network` が投入する本番の masquerade ルールは DNAT 照合で無視される。
    #[test]
    fn net3_ignores_production_masquerade_rule() {
        use crate::netlink_route::{IfName, IpPrefix};
        let gateway = IpPrefix::new(Ipv4Addr::new(10, 88, 0, 1).into(), 24).expect("gw");
        let bridge = IfName::new("fcbr1234").expect("br");
        let exprs =
            crate::network::masquerade::masquerade_rule_exprs(&gateway, &bridge).expect("exprs");
        assert_eq!(recognize_dnat_listener(&exprs).expect("ok"), None);
    }

    /// NET-3・NET-5・#6189: 送信元詐称を落とす規則（判定を含む）は、DNAT の照合で無視される。
    #[test]
    fn net3_6189_ignores_source_filter_rule() {
        use crate::netlink_route::{IfIndex, IpPrefix};
        let gateway = IpPrefix::new(Ipv4Addr::new(10, 88, 0, 1).into(), 24).expect("gw");
        let bridge = IfIndex::new(7).expect("index");
        let exprs = crate::network::foreign_source::rule_exprs(bridge, &gateway).expect("exprs");
        assert_eq!(recognize_dnat_listener(&exprs).expect("listener"), None);
        assert_eq!(recognize_dnat_target(&exprs).expect("target"), None);
    }

    /// DNAT の expr 列を組み直す。`edit` が (index, expr) ごとに差し替え・挿入を決める。
    fn rebuilt(p: &PortPublish, f: impl Fn(&NftExpr) -> Vec<NftExpr>) -> NftRuleExprs {
        let mut out = NftRuleExprs::new();
        for e in kernel_shaped(p).exprs() {
            for x in f(e) {
                out.push(x).expect("push");
            }
        }
        out
    }

    /// NET-1・NET-3・SEC-1・#3346: immediate の直後に nat する正常な並びは転送先を返す。
    #[test]
    fn net3_dnat_target_from_immediate_then_nat() {
        let p = port(PortProtocol::Tcp, [192, 0, 2, 10], 8080);
        assert_eq!(
            recognize_dnat_target(&kernel_shaped(&p)).expect("ok"),
            Some(Ipv4Addr::new(10, 0, 0, 2))
        );
        let masq = {
            let mut e = NftRuleExprs::new();
            e.push(NftMasq::new().to_expr().expect("m")).expect("push");
            e
        };
        assert_eq!(recognize_dnat_target(&masq).expect("ok"), None);
    }

    /// NET-1・NET-3・SEC-1・#3346: immediate 10.0.0.9 の後に bitwise（mask=0・xor=10.0.0.2）で同じレジスタを
    /// 上書きする並びは、見かけの immediate を転送先にせず拒否する。
    #[test]
    fn net3_dnat_target_rejects_bitwise_overwrite() {
        let p = port(PortProtocol::Tcp, [192, 0, 2, 10], 8080);
        let r1 = NftRegister::REG_1;
        let exprs = rebuilt(&p, |e| {
            let is_addr_imm = e.name().as_str() == "immediate"
                && NftImmediate::from_expr(e).is_ok_and(|i| i.data().as_bytes().len() == 4);
            if is_addr_imm {
                let imm = NftImmediate::ipv4_addr(r1, Ipv4Addr::new(10, 0, 0, 9)).expect("i");
                let bw = NftBitwise::mask_xor(
                    r1,
                    r1,
                    NftDataValue::new(&[0, 0, 0, 0]).expect("m"),
                    NftDataValue::new(&[10, 0, 0, 2]).expect("x"),
                )
                .expect("bw");
                vec![imm.to_expr().expect("e"), bw.to_expr().expect("e")]
            } else {
                vec![e.clone()]
            }
        });
        let err = recognize_dnat_target(&exprs).expect_err("reject");
        assert_eq!(err.code(), NetErrorCode::FailedPrecondition);
    }

    /// NET-1・NET-3・SEC-1・#6173: `fib daddr type local` の条件を持つ今の形も、持たない前の版の形も、
    /// 受け口と転送先を同じに読む。
    #[test]
    fn net3_6173_rules_with_and_without_fib_are_recognized() {
        let p = port(PortProtocol::Tcp, [192, 0, 2, 10], 8080);
        let is_local =
            |e: &NftExpr| NftCmp::from_expr(e).is_ok_and(|c| c.data().as_bytes() == NftFib::LOCAL);
        let old = rebuilt(&p, |e| {
            let condition = e.name().as_str() == "fib" || is_local(e);
            if condition { vec![] } else { vec![e.clone()] }
        });
        let now = kernel_shaped(&p);
        assert_eq!((now.exprs().len(), old.exprs().len()), (11, 9));
        for rule in [now, old] {
            let l = recognize_dnat_listener(&rule).expect("ok").expect("some");
            assert_eq!((l.host_addr(), l.host_port()), (p.host_addr(), 8080));
            assert_eq!(
                recognize_dnat_target(&rule).expect("ok"),
                Some(Ipv4Addr::new(10, 0, 0, 2))
            );
        }
    }

    /// NET-1・NET-3・SEC-1・#6173: immediate の後の fib は、転送先のレジスタに重ならないときだけ転送先を変えない。
    /// 知らない形の fib は、置き場所によらず拒否する。
    #[test]
    fn net3_6173_dnat_target_rejects_fib_overwrite_and_unknown_fib() {
        let p = port(PortProtocol::Tcp, [192, 0, 2, 10], 8080);
        let fib = |attrs: &[(u16, u32)]| {
            let attrs = attrs
                .iter()
                .map(|(t, v)| NftExprAttr::u32_be(*t, *v).expect("a"))
                .collect();
            NftExpr::new(NftExprName::new("fib").expect("n"), attrs).expect("fib")
        };
        let target = |fib: NftExpr| {
            recognize_dnat_target(&rebuilt(&p, |e| match e.name().as_str() {
                NAT_EXPR => vec![fib.clone(), e.clone()],
                _ => vec![e.clone()],
            }))
            .map_err(|e| e.code())
        };
        let refused = Err(NetErrorCode::FailedPrecondition);
        // 1 と 8 は転送先のレジスタ（`NFT_REG_1` と、同じ領域の `NFT_REG32_00`）、3 は別のレジスタ。
        assert_eq!(target(fib(&[(1, 1), (2, 3), (3, 2)])), refused);
        assert_eq!(target(fib(&[(1, 8), (2, 3), (3, 2)])), refused);
        let moved = Some(Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(target(fib(&[(1, 3), (2, 3), (3, 2)])), Ok(moved));
        assert_eq!(target(fib(&[(1, 3), (2, 3)])), refused);
        assert_eq!(target(fib(&[(1, 3), (2, 1), (3, 2)])), refused);
        assert_eq!(target(fib(&[(1, 3), (2, 3), (3, 2), (4, 0)])), refused);
    }

    /// NET-1・NET-3・SEC-1・#3346: nat が immediate の書いていない別レジスタを参照する並びは拒否する。
    #[test]
    fn net3_dnat_target_rejects_nat_on_other_register() {
        let p = port(PortProtocol::Tcp, [192, 0, 2, 10], 8080);
        let r3 = NftRegister::REG_3.wire_value();
        let exprs = rebuilt(&p, |e| {
            if e.name().as_str() == NAT_EXPR {
                vec![
                    NftExpr::new(
                        NftExprName::new(NAT_EXPR).expect("n"),
                        vec![
                            NftExprAttr::u32_be(NFTA_NAT_TYPE, NFT_NAT_DNAT).expect("a"),
                            NftExprAttr::u32_be(NFTA_NAT_FAMILY, 2).expect("a"),
                            NftExprAttr::u32_be(NFTA_NAT_REG_ADDR_MIN, r3).expect("a"),
                        ],
                    )
                    .expect("nat"),
                ]
            } else {
                vec![e.clone()]
            }
        });
        let err = recognize_dnat_target(&exprs).expect_err("reject");
        assert_eq!(err.code(), NetErrorCode::FailedPrecondition);
    }

    /// NET-3: SNAT は DNAT ではないので無視する。
    #[test]
    fn net3_ignores_snat() {
        let mut e = NftRuleExprs::new();
        e.push(
            NftExpr::new(
                NftExprName::new(NAT_EXPR).expect("n"),
                vec![NftExprAttr::u32_be(NFTA_NAT_TYPE, NFT_NAT_SNAT).expect("a")],
            )
            .expect("e"),
        )
        .expect("push");
        assert_eq!(recognize_dnat_listener(&e).expect("ok"), None);
    }

    /// NET-3: DNAT だが dport の組が欠けたルールは fail-closed。
    #[test]
    fn net3_dnat_without_dport_is_failed_precondition() {
        let p = port(PortProtocol::Tcp, [192, 0, 2, 10], 8080);
        let src = ours(&p);
        // dport の payload（index 4）と cmp（index 5）を落とす。
        let mut e = NftRuleExprs::new();
        for (i, x) in src.exprs().iter().enumerate() {
            if i != 4 && i != 5 {
                e.push(x.clone()).expect("push");
            }
        }
        let err = recognize_dnat_listener(&e).expect_err("reject");
        assert_eq!(err.code(), NetErrorCode::FailedPrecondition);
    }

    /// NET-3: 同じ組が 2 回現れるルールは fail-closed。
    #[test]
    fn net3_duplicated_pair_is_failed_precondition() {
        let p = port(PortProtocol::Tcp, [192, 0, 2, 10], 8080);
        let src = ours(&p);
        let mut e = NftRuleExprs::new();
        for x in &src.exprs()[..2] {
            e.push(x.clone()).expect("push");
        }
        for x in src.exprs() {
            e.push(x.clone()).expect("push");
        }
        let err = recognize_dnat_listener(&e).expect_err("reject");
        assert_eq!(err.code(), NetErrorCode::FailedPrecondition);
    }

    /// NET-3: プロトコルが tcp / udp 以外の DNAT は fail-closed。
    #[test]
    fn net3_unknown_protocol_is_failed_precondition() {
        let r1 = NftRegister::REG_1;
        let mut e = NftRuleExprs::new();
        e.push(NftPayload::ipv4_daddr(r1).expect("p").to_expr().expect("e"))
            .expect("push");
        e.push(
            NftCmp::eq(r1, NftDataValue::new(&[192, 0, 2, 10]).expect("d"))
                .expect("c")
                .to_expr()
                .expect("e"),
        )
        .expect("push");
        e.push(
            NftPayload::ipv4_protocol(r1)
                .expect("p")
                .to_expr()
                .expect("e"),
        )
        .expect("push");
        e.push(
            NftCmp::eq(r1, NftDataValue::new(&[1]).expect("d"))
                .expect("c")
                .to_expr()
                .expect("e"),
        )
        .expect("push");
        e.push(
            NftPayload::transport_dport(r1)
                .expect("p")
                .to_expr()
                .expect("e"),
        )
        .expect("push");
        e.push(
            NftCmp::eq(r1, NftDataValue::new(&[0x1f, 0x90]).expect("d"))
                .expect("c")
                .to_expr()
                .expect("e"),
        )
        .expect("push");
        e.push(
            NftImmediate::ipv4_addr(r1, Ipv4Addr::new(10, 0, 0, 2))
                .expect("i")
                .to_expr()
                .expect("e"),
        )
        .expect("push");
        e.push(
            NftNat::dnat_ipv4(r1, None)
                .expect("n")
                .to_expr()
                .expect("e"),
        )
        .expect("push");
        let err = recognize_dnat_listener(&e).expect_err("reject");
        assert_eq!(err.code(), NetErrorCode::FailedPrecondition);
    }

    /// NET-3: 壊れた expr 列を含む応答は `DataLoss`（復号の段階で拒否）。
    #[test]
    fn net3_malformed_rule_payload_is_data_loss() {
        let p = port(PortProtocol::Tcp, [192, 0, 2, 10], 8080);
        let good = rule_payload("fandhe_net_a", &ours(&p));
        for cut in [0, 3, NFGENMSG_LEN, NFGENMSG_LEN + 3, good.len() - 5] {
            let bad = &good[..cut];
            let e = DumpedRule::decode(bad, NftFamily::Ipv4, &name("fandhe_net_a"))
                .expect_err("reject");
            assert_eq!(e.code(), NetErrorCode::DataLoss, "cut {cut}");
        }
        // family 違い・テーブル名の不一致。
        let mut other_family = good.clone();
        other_family[0] = 10;
        assert_eq!(
            DumpedRule::decode(&other_family, NftFamily::Ipv4, &name("fandhe_net_a"))
                .expect_err("family")
                .code(),
            NetErrorCode::DataLoss
        );
        assert_eq!(
            DumpedRule::decode(&good, NftFamily::Ipv4, &name("fandhe_net_b"))
                .expect_err("table")
                .code(),
            NetErrorCode::DataLoss
        );
    }

    /// NET-3: 同じ受け口なら `AlreadyExists`。ポート・アドレス・プロトコルのどれかが違えば通る。
    #[test]
    fn net3_conflict_requires_same_proto_addr_port() {
        let existing = port(PortProtocol::Tcp, [192, 0, 2, 10], 8080);
        let published = PublishedListeners {
            listeners: vec![
                recognize_dnat_listener(&ours(&existing))
                    .expect("ok")
                    .expect("some"),
            ],
        };
        let e = ensure_no_listener_conflict(&published, &[existing]).expect_err("conflict");
        assert_eq!(e.code(), NetErrorCode::AlreadyExists);
        for ok in [
            port(PortProtocol::Tcp, [192, 0, 2, 10], 8081),
            port(PortProtocol::Tcp, [192, 0, 2, 11], 8080),
            port(PortProtocol::Udp, [192, 0, 2, 10], 8080),
        ] {
            ensure_no_listener_conflict(&published, &[ok]).expect("no conflict");
        }
        // 複数件の 2 件目が衝突しても拒否する。
        let both = [port(PortProtocol::Tcp, [192, 0, 2, 10], 9000), existing];
        assert_eq!(
            ensure_no_listener_conflict(&published, &both)
                .expect_err("conflict")
                .code(),
            NetErrorCode::AlreadyExists
        );
        // メッセージに値を載せない。
        assert!(!e.to_string().contains("8080"));
        assert!(!e.to_string().contains("192.0.2"));
    }

    fn tables(names: &[&str]) -> Vec<NftName> {
        names.iter().map(|n| name(n)).collect()
    }

    /// NET-3: `fandhe_net_` 以外のテーブルには dump を送らず、自ネットワーク以外の受け口も集める。
    #[test]
    fn net3_scan_dumps_only_fandhe_tables() {
        let a = port(PortProtocol::Tcp, [192, 0, 2, 10], 8080);
        let b = port(PortProtocol::Udp, [192, 0, 2, 10], 5353);
        let asked = RefCell::new(Vec::new());
        let got = scan_with(
            || Ok(tables(&["filter", "fandhe_net_a", "nat", "fandhe_net_b"])),
            |t| {
                asked.borrow_mut().push(t.as_str().to_owned());
                Ok(match t.as_str() {
                    "fandhe_net_a" => vec![dumped("fandhe_net_a", &kernel_shaped(&a))],
                    // masquerade と、同じ受け口の重複（prerouting / output）。
                    _ => vec![
                        dumped("fandhe_net_b", &kernel_shaped(&b)),
                        dumped("fandhe_net_b", &kernel_shaped(&b)),
                        dumped("fandhe_net_b", &{
                            let mut m = NftRuleExprs::new();
                            m.push(NftMasq::new().to_expr().expect("m")).expect("push");
                            m
                        }),
                    ],
                })
            },
            || false,
        )
        .expect("scan");
        assert_eq!(asked.into_inner(), ["fandhe_net_a", "fandhe_net_b"]);
        assert_eq!(got.len(), 2);
        assert!(got.contains(&a));
        assert!(got.contains(&b));
    }

    /// NET-3・REPAIR-5: テーブル数の上限ちょうどは通り、超えると `ResourceExhausted`。
    #[test]
    fn net3_scan_table_limits() {
        let mk = |n: usize, prefix: &str| -> Vec<NftName> {
            (0..n).map(|i| name(&format!("{prefix}{i}"))).collect()
        };
        let ok = scan_with(
            || Ok(mk(MAX_FANDHE_TABLES, "fandhe_net_t")),
            |_| Ok(Vec::new()),
            || false,
        )
        .expect("at limit");
        assert!(ok.is_empty());
        let e = scan_with(
            || Ok(mk(MAX_FANDHE_TABLES + 1, "fandhe_net_t")),
            |_| Ok(Vec::new()),
            || false,
        )
        .expect_err("over");
        assert_eq!(e.code(), NetErrorCode::ResourceExhausted);
        // 総数の上限（接頭辞が違うものも数える）。
        let called = Cell::new(0);
        let e = scan_with(
            || Ok(mk(MAX_DUMP_TABLES + 1, "other")),
            |_| {
                called.set(called.get() + 1);
                Ok(Vec::new())
            },
            || false,
        )
        .expect_err("over total");
        assert_eq!(e.code(), NetErrorCode::ResourceExhausted);
        assert_eq!(called.get(), 0);
        scan_with(
            || Ok(mk(MAX_DUMP_TABLES, "other")),
            |_| Ok(Vec::new()),
            || false,
        )
        .expect("total at limit");
    }

    /// NET-3・REPAIR-5: ルール総数の上限ちょうどは通り、超えると `ResourceExhausted`。
    #[test]
    fn net3_scan_rule_limit() {
        let masq = {
            let mut m = NftRuleExprs::new();
            m.push(NftMasq::new().to_expr().expect("m")).expect("push");
            m
        };
        let rules = |n: usize| -> Vec<DumpedRule> {
            (0..n).map(|_| dumped("fandhe_net_a", &masq)).collect()
        };
        scan_with(
            || Ok(tables(&["fandhe_net_a"])),
            |_| Ok(rules(MAX_DUMP_RULES)),
            || false,
        )
        .expect("at limit");
        let e = scan_with(
            || Ok(tables(&["fandhe_net_a"])),
            |_| Ok(rules(MAX_DUMP_RULES + 1)),
            || false,
        )
        .expect_err("over");
        assert_eq!(e.code(), NetErrorCode::ResourceExhausted);
        // 複数テーブルの合計で超える場合。
        let e = scan_with(
            || Ok(tables(&["fandhe_net_a", "fandhe_net_b"])),
            |_| Ok(rules(MAX_DUMP_RULES / 2 + 1)),
            || false,
        )
        .expect_err("sum over");
        assert_eq!(e.code(), NetErrorCode::ResourceExhausted);
    }

    /// NET-3・REPAIR-5: 途中で期限が切れたら `Timeout`。
    #[test]
    fn net3_scan_deadline_expiry_is_timeout() {
        let polls = Cell::new(0);
        let e = scan_with(
            || Ok(tables(&["fandhe_net_a", "fandhe_net_b"])),
            |_| Ok(Vec::new()),
            || {
                polls.set(polls.get() + 1);
                // テーブル一覧の後・1 テーブル目の前は未経過、2 テーブル目の前で経過。
                polls.get() >= 3
            },
        )
        .expect_err("expired");
        assert_eq!(e.code(), NetErrorCode::Timeout);
        let e = scan_with(
            || Ok(tables(&["fandhe_net_a"])),
            |_| Ok(Vec::new()),
            || true,
        )
        .expect_err("expired at once");
        assert_eq!(e.code(), NetErrorCode::Timeout);
    }

    /// NET-3: dump の失敗（`NLM_F_DUMP_INTR` 相当の `FailedPrecondition`）はそのまま返す。
    #[test]
    fn net3_scan_propagates_dump_errors() {
        let e = scan_with(
            || Ok(tables(&["fandhe_net_a"])),
            |_| {
                Err(NetError::new(
                    NetErrorCode::FailedPrecondition,
                    "netlink dump was interrupted",
                ))
            },
            || false,
        )
        .expect_err("interrupted");
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        let e = scan_with(
            || Err(NetError::new(NetErrorCode::PermissionDenied, "denied")),
            |_| Ok(Vec::new()),
            || false,
        )
        .expect_err("denied");
        assert_eq!(e.code(), NetErrorCode::PermissionDenied);
    }
}

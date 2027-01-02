//! コンテナの口ごとの送信元の固定（NET-5・SEC-1。設計は `docs/design/network-wiring.md` D18「固定するもの」）。
//!
//! ホスト側の veth の入口（netdev family の ingress）に既定で落とす chain を置き、記録した MAC と IPv4 の
//! IPv4・ARP だけを通す。表は endpoint ごとに 1 つで、veth の別名と同じ所有トークンをユーザーデータに持つ。
//!
//! - 型は `meta protocol` ではなく枠の 12 バイト目で見る。カーネルは ingress の前に VLAN タグを外し、
//!   `skb->protocol` を中の型に替えるので、`meta protocol` ではタグ付きの枠を通してしまう
//! - `SourceGuard::is_installed` は、口があることも、chain が口に付いていることも確かめない。カーネルは、口が
//!   消えた後も古い名前を返すことがある（v6.16 以降）。
//!   接続の側が、口を作ってから入れ、口が今もあることを別に確かめる
//! - chain の種別は読み戻さない。netdev family には `filter` しか無い
//!
//! # 未実装範囲（REPAIR-3）
//! 入れる所はまだ無い（接続は #6188 でつなぐ）。消す側は切り離し・ネットワークの削除・接続の巻き戻しと、請求書と
//! 意図記録からの回収につないである。再起動の後の切り離しと、実体の無い意図記録の掃除は、まだ表を見ない
//! （#6187 でつなぐ）。

use std::net::Ipv4Addr;
#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(target_os = "linux")]
use super::delete::{TableProof, judge_table_info};
#[cfg(target_os = "linux")]
use super::foreign_source::read_settled;
#[cfg(target_os = "linux")]
use super::listener_dump::NftKernel;
use super::{EndpointId, VETH_HOST_PREFIX, VethNames};
use crate::error::NetError;
#[cfg(target_os = "linux")]
use crate::error::NetErrorCode;
#[cfg(target_os = "linux")]
use crate::instrument::{NetOpKind, record_net_op};
use crate::netlink_route::IfName;
#[cfg(any(target_os = "linux", test))]
use crate::nftables_batch::NF_NETDEV_INGRESS;
use crate::nftables_batch::{ChainCreate, ChainPolicy, NftBatch, NftFamily, NftName, TableCreate};
#[cfg(target_os = "linux")]
use crate::nftables_batch::{
    ChainGet, NetlinkNetfilterSocket, NftBatchOutcome, TableDelete, TableGet, TableInfo,
};
#[cfg(target_os = "linux")]
use crate::nftables_rules::RuleDump;
use crate::nftables_rules::{
    NftCmp, NftDataValue, NftPayload, NftRegister, NftRuleExprs, NftVerdict, PayloadBase,
    RuleCreate,
};

const FAMILY: NftFamily = NftFamily::Netdev;
/// 表の名前の接頭辞。続く 11 桁はホスト側の veth と同じ（互換性に関わる契約。[`VethNames`]）。
const TABLE_PREFIX: &str = "fandhe_ep_";
const CHAIN: &str = "ingress";
const PRIORITY: i32 = -500;

/// 守りの照合の結果（`SourceGuard::is_installed`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceGuardState {
    /// カーネルの表・chain・規則が、作る形と一致する。口があるとは限らない（モジュールの説明）。
    Installed,
    /// 表か chain が無い・トークンが違う・1 か所でも違う。
    NotInstalled,
}

/// 守りの削除の結果（`remove_source_guard`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceGuardRemoval {
    /// この呼び出しで表を消した。
    Removed,
    /// 表は無かったか、確かめた後に消えた（回収済み）。
    AlreadyAbsent,
}

/// `endpoint` の守りの表の名前。
fn table_name(device: &IfName) -> Result<NftName, NetError> {
    let digits = device.as_str().trim_start_matches(VETH_HOST_PREFIX);
    NftName::new(&format!("{TABLE_PREFIX}{digits}"))
}

/// `base` の `offset` から `want` の長さを読み、`want` と等しいかを比べる 2 つの式を積む。
fn push_match(
    exprs: &mut NftRuleExprs,
    base: PayloadBase,
    offset: u32,
    want: &[u8],
) -> Result<(), NetError> {
    let r1 = NftRegister::REG_1;
    exprs.push(NftPayload::load(base, offset, want.len() as u32, r1)?.to_expr()?)?;
    exprs.push(NftCmp::eq(r1, NftDataValue::new(want)?)?.to_expr()?)
}

/// 1 つの口の守り。期待する形の全部を持つ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceGuard {
    table: NftName,
    device: IfName,
    token: String,
    /// IPv4・ARP の要求・ARP の応答の順。
    rules: [NftRuleExprs; 3],
}

impl SourceGuard {
    /// `endpoint` のホスト側の veth から、送信元が `mac`・`addr` の IPv4 と ARP だけを通す守り。
    ///
    /// `token` は veth の別名と同じ、世代つきの所有トークン。表のユーザーデータに載らない長さ（空・
    /// `NFT_USERDATA_MAXLEN` 超）は `InvalidArgument`。`mac` はコンテナ側の口を netns へ移した後に読んだ値。
    pub fn new(
        endpoint: &EndpointId,
        token: &str,
        mac: [u8; 6],
        addr: Ipv4Addr,
    ) -> Result<Self, NetError> {
        let device = VethNames::derive(endpoint)?.host().clone();
        let table = table_name(&device)?;
        // `push` まで待たずに断る。長さの決まりは `with_userdata` だけが持つので、ここでは試しに載せる。
        TableCreate::new(FAMILY, table.clone()).with_userdata(token.as_bytes())?;
        // 枠の 6 バイト目からの送信元 MAC と型は、続いているのでまとめて比べる。
        let frame = |ethertype: u16| -> Result<NftRuleExprs, NetError> {
            let mut exprs = NftRuleExprs::new();
            let want = [&mac[..], &ethertype.to_be_bytes()].concat();
            push_match(&mut exprs, PayloadBase::LinkLayer, 6, &want)?;
            Ok(exprs)
        };
        let finish = |mut exprs: NftRuleExprs, addr_offset: u32| {
            push_match(
                &mut exprs,
                PayloadBase::Network,
                addr_offset,
                &addr.octets(),
            )?;
            exprs.push(NftVerdict::Accept.to_expr()?)?;
            Ok::<_, NetError>(exprs)
        };
        // ハードウェア種別 1・プロトコル 0x0800・長さ 6 と 4・op・送信側 MAC。cmp の値は 16 バイトまでなので、
        // 続く送信側 IP は分けて比べる。
        let arp = |op: u8| {
            let mut exprs = frame(0x0806)?;
            let want = [&[0, 1, 8, 0, 6, 4, 0, op], &mac[..]].concat();
            push_match(&mut exprs, PayloadBase::Network, 0, &want)?;
            finish(exprs, 14)
        };
        Ok(Self {
            table,
            device,
            token: token.to_owned(),
            rules: [finish(frame(0x0800)?, 12)?, arp(1)?, arp(2)?],
        })
    }

    /// 表・chain・規則 3 本の作成を `batch` へ積む。同名の表があればバッチ全体が `AlreadyExists` で断られる。
    pub fn push(&self, batch: &mut NftBatch) -> Result<(), NetError> {
        let chain = NftName::new(CHAIN)?;
        let (table, device) = (self.table.clone(), self.device.clone());
        let create =
            TableCreate::new(FAMILY, table.clone()).with_userdata(self.token.as_bytes())?;
        batch.push_with(|seq| create.exclusive().build(seq))?;
        let create = ChainCreate::netdev_ingress(
            table.clone(),
            chain.clone(),
            device,
            PRIORITY,
            ChainPolicy::Drop,
        )?;
        batch.push_with(|seq| create.exclusive().build(seq))?;
        for exprs in &self.rules {
            let rule = RuleCreate::new(FAMILY, table.clone(), chain.clone(), exprs.clone());
            batch.push_with(|seq| rule.build(seq))?;
        }
        Ok(())
    }

    /// 守りを 1 つのバッチで入れ、読み戻して一致を確かめる。`timeout` は全体の期限（REPAIR-5）。
    ///
    /// - エラー: 同名の表が既にあれば `AlreadyExists`（何も変えない）、読み戻しが合わなければ `FailedPrecondition`。
    ///   `AlreadyExists` のほかは、表が残っていることがある
    /// - 失敗しても自分では消さない。口より先に表を消すと守りの無い口ができるので、呼び出し元が口を消してから
    ///   [`remove_source_guard`] を呼ぶ
    /// - 計測: 読み戻しまでの全体を `NetOpKind::SourceGuardInstall` の 1 件で `nft` の記録先へ渡す（REPAIR-4）
    #[cfg(target_os = "linux")]
    pub fn install(&self, nft: &NetlinkNetfilterSocket, timeout: Duration) -> Result<(), NetError> {
        record_net_op(nft.recorder(), NetOpKind::SourceGuardInstall, || {
            let deadline = crate::sys::Deadline::after(timeout);
            nft.send_batch(deadline.remaining(), |batch| self.push(batch))
                .map_err(|e| match NetError::from(e) {
                    e if e.code() == NetErrorCode::AlreadyExists => NetError::new(
                        e.code(),
                        format!("nft table netdev {} already exists", self.table.as_str()),
                    ),
                    e => e,
                })?;
            match self.is_installed(nft, deadline.remaining())? {
                SourceGuardState::Installed => Ok(()),
                SourceGuardState::NotInstalled => Err(NetError::new(
                    NetErrorCode::FailedPrecondition,
                    "source guard read back from the kernel does not match",
                )),
            }
        })
    }

    /// カーネルの表・`ingress` の chain・表の中の全部の規則が、作る形と一致するか。規則の無い余分な chain は見ない。
    /// 読む間に nftables が変わったら（無関係な更新でも）読み直す。`timeout` は読み直しを含む全体の期限（REPAIR-5）。
    ///
    /// - エラー: 照会の失敗・時間切れ（ほかの更新が続いて読み終わらないときを含む）。あるとも無いとも言えない
    #[cfg(target_os = "linux")]
    pub fn is_installed(
        &self,
        nft: &NetlinkNetfilterSocket,
        timeout: Duration,
    ) -> Result<SourceGuardState, NetError> {
        let deadline = &crate::sys::Deadline::after(timeout);
        let read = read_settled(&NftKernel { nft, deadline }, || {
            let table = nft.table_info(
                &TableGet::new(FAMILY, self.table.clone()),
                deadline.remaining(),
            )?;
            let chain = ChainGet::new(FAMILY, self.table.clone(), NftName::new(CHAIN)?);
            let chain = nft.chain_info(&chain, deadline.remaining())?;
            let rules = RuleDump::new(FAMILY, self.table.clone());
            let rules = nft.dump_rules(&rules, deadline.remaining())?;
            Ok(Shape {
                token: table.userdata().map(<[u8]>::to_vec),
                flags: table.flags(),
                hook: chain.hook(),
                priority: chain.priority(),
                policy: chain.policy(),
                devices: chain.devices().to_vec(),
                rules: rules
                    .iter()
                    .map(|r| (r.chain().as_str().to_owned(), r.exprs().clone()))
                    .collect(),
            })
        });
        match read {
            Ok(shape) if shape == self.shape() => Ok(SourceGuardState::Installed),
            Ok(_) => Ok(SourceGuardState::NotInstalled),
            Err(e) if e.code() == NetErrorCode::NotFound => Ok(SourceGuardState::NotInstalled),
            Err(e) => Err(e),
        }
    }

    /// 読み戻しがこれと等しいときだけ、守りが入っている。
    #[cfg(any(target_os = "linux", test))]
    fn shape(&self) -> Shape {
        Shape {
            token: Some(self.token.clone().into_bytes()),
            flags: Some(0),
            hook: Some(NF_NETDEV_INGRESS),
            priority: Some(PRIORITY),
            policy: Some(ChainPolicy::Drop),
            devices: vec![self.device.clone()],
            rules: self
                .rules
                .iter()
                .map(|r| (CHAIN.into(), r.clone()))
                .collect(),
        }
    }
}

/// 照合する項目の全部。規則は表の中の全部の chain のもの（余分な chain の規則も不一致にする）。
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shape {
    token: Option<Vec<u8>>,
    /// 休止（dormant）の表では、chain も規則も一致したまま働かない。
    flags: Option<u32>,
    hook: Option<u32>,
    priority: Option<i32>,
    policy: Option<ChainPolicy>,
    devices: Vec<IfName>,
    rules: Vec<(String, NftRuleExprs)>,
}

/// `endpoint` の守りの表を、ユーザーデータが `token` と一致するときだけ消す。`timeout` は全体の期限（REPAIR-5）。
///
/// - 中の chain が無い表も自分のものとして消す
/// - エラー: 表はあるがトークンが違う・付いていなければ `FailedPrecondition` で、何も変えない。照会・削除の失敗は
///   そのまま返すので、呼び直せる
/// - 計測: 所有の確認からの全体を `NetOpKind::SourceGuardRemove` の 1 件で `nft` の記録先へ渡す（REPAIR-4）
/// - 確かめた個体だけを handle で消すので、確かめた後に同名の別の表へ替わっても巻き込まない
#[cfg(target_os = "linux")]
pub fn remove_source_guard(
    nft: &NetlinkNetfilterSocket,
    endpoint: &EndpointId,
    token: &str,
    timeout: Duration,
) -> Result<SourceGuardRemoval, NetError> {
    record_net_op(nft.recorder(), NetOpKind::SourceGuardRemove, || {
        let deadline = crate::sys::Deadline::after(timeout);
        let table = table_name(VethNames::derive(endpoint)?.host())?;
        let info = source_guard_info(nft, endpoint, deadline.remaining());
        let handle = match judge_table_info(info, token) {
            TableProof::Owned(handle) => handle,
            TableProof::Absent => return Ok(SourceGuardRemoval::AlreadyAbsent),
            TableProof::Unproven(e) => return Err(e),
        };
        let sent = nft.send_batch(deadline.remaining(), |batch| {
            batch.push_with(|seq| TableDelete::by_handle(FAMILY, table, handle).build(seq))?;
            Ok(())
        });
        match sent.map_err(|e| (e.outcome(), NetError::from(e))) {
            Ok(_) => Ok(SourceGuardRemoval::Removed),
            Err((NftBatchOutcome::Aborted, e)) if e.code() == NetErrorCode::NotFound => {
                Ok(SourceGuardRemoval::AlreadyAbsent)
            }
            Err((_, e)) => Err(e),
        }
    })
}

/// `endpoint` の守りの表の照会（読み取り専用）。無ければ `NotFound`。中の chain は見ない。
#[cfg(target_os = "linux")]
pub(super) fn source_guard_info(
    nft: &NetlinkNetfilterSocket,
    endpoint: &EndpointId,
    timeout: Duration,
) -> Result<TableInfo, NetError> {
    let table = table_name(VethNames::derive(endpoint)?.host())?;
    nft.table_info(&TableGet::new(FAMILY, table), timeout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::NetErrorCode;
    use crate::nftables_batch::NFT_USERDATA_MAXLEN;

    const MAC: [u8; 6] = [2, 0xfc, 0, 0, 0, 7];
    const ADDR: Ipv4Addr = Ipv4Addr::new(10, 89, 0, 2);

    fn guard(mac: [u8; 6], addr: Ipv4Addr) -> SourceGuard {
        SourceGuard::new(&EndpointId::new("c1").unwrap(), "token", mac, addr).unwrap()
    }

    /// NET-5・SEC-1: 表の名前は veth と同じ 11 桁で、規則 3 本の読み出しの位置と値が設計どおり。
    #[test]
    fn sec1_6186_guard_concrete_values() {
        let guard = guard(MAC, ADDR);
        let veth = guard.device.as_str();
        assert_eq!(
            guard.table.as_str().strip_prefix("fandhe_ep_"),
            veth.strip_prefix("fcvh")
        );
        let ll = PayloadBase::LinkLayer;
        let nh = PayloadBase::Network;
        let arp = |op| -> Vec<(PayloadBase, u32, Vec<u8>)> {
            vec![
                (ll, 6, vec![2, 0xfc, 0, 0, 0, 7, 8, 6]),
                (nh, 0, vec![0, 1, 8, 0, 6, 4, 0, op, 2, 0xfc, 0, 0, 0, 7]),
                (nh, 14, vec![10, 89, 0, 2]),
            ]
        };
        let ipv4 = vec![
            (ll, 6, vec![2, 0xfc, 0, 0, 0, 7, 8, 0]),
            (nh, 12, vec![10, 89, 0, 2]),
        ];
        for (rule, want) in guard.rules.iter().zip([ipv4, arp(1), arp(2)]) {
            let (verdict, pairs) = rule.exprs().split_last().unwrap();
            assert_eq!(NftVerdict::from_expr(verdict).unwrap(), NftVerdict::Accept);
            let got: Vec<_> = pairs
                .chunks(2)
                .map(|pair| {
                    let load = NftPayload::from_expr(&pair[0]).unwrap();
                    let cmp = NftCmp::from_expr(&pair[1]).unwrap();
                    assert_eq!(cmp, NftCmp::eq(load.dreg(), cmp.data().clone()).unwrap());
                    assert_eq!(load.byte_len() as usize, cmp.data().as_bytes().len());
                    (load.base(), load.offset(), cmp.data().as_bytes().to_vec())
                })
                .collect();
            assert_eq!(got, want);
        }
    }

    /// NET-5・SEC-1: 表に載らない長さのトークンは、積むときではなく作るときに断る。
    #[test]
    fn sec1_6187_guard_rejects_a_token_that_does_not_fit_the_table() {
        let new = |len: usize| {
            let endpoint = EndpointId::new("c1").unwrap();
            SourceGuard::new(&endpoint, &"a".repeat(len), MAC, ADDR)
        };
        for len in [0, NFT_USERDATA_MAXLEN + 1] {
            let e = new(len).unwrap_err();
            assert_eq!(e.code(), NetErrorCode::InvalidArgument, "{len}");
        }
        for len in [1, NFT_USERDATA_MAXLEN] {
            let guard = new(len).unwrap();
            guard.push(&mut NftBatch::new(1).unwrap()).unwrap();
        }
    }

    /// NET-5・SEC-1: 期待する形から 1 か所ずつ変えると、全部「不一致」になる。
    #[test]
    fn sec1_6186_any_single_difference_is_a_mismatch() {
        let want = guard(MAC, ADDR).shape();
        let mut others: Vec<Shape> = Vec::new();
        let mut change = |edit: &dyn Fn(&mut Shape)| {
            let mut shape = want.clone();
            edit(&mut shape);
            others.push(shape);
        };
        change(&|s| s.token = None);
        change(&|s| s.token = Some(b"other".to_vec()));
        for flags in [None, Some(1)] {
            change(&|s| s.flags = flags);
        }
        for hook in [None, Some(1)] {
            change(&|s| s.hook = hook);
        }
        for priority in [None, Some(-499)] {
            change(&|s| s.priority = priority);
        }
        for policy in [None, Some(ChainPolicy::Accept), Some(ChainPolicy::Other(2))] {
            change(&|s| s.policy = policy);
        }
        change(&|s| s.devices.clear());
        change(&|s| s.devices[0] = IfName::new("other").unwrap());
        change(&|s| s.devices.push(IfName::new("other").unwrap()));
        for at in 0..3 {
            change(&|s| drop(s.rules.remove(at)));
            change(&|s| s.rules.push(s.rules[at].clone()));
            change(&|s| s.rules.swap(at, (at + 1) % 3));
            change(&|s| s.rules[at].0 = "other".into());
            // MAC と IPv4 を 1 バイトずつ変えた規則。
            for byte in 0..10 {
                let (mut mac, mut addr) = (MAC, ADDR.octets());
                match byte {
                    0..6 => mac[byte] ^= 1,
                    _ => addr[byte - 6] ^= 1,
                }
                let other = guard(mac, addr.into()).rules[at].clone();
                change(&|s| s.rules[at].1 = other.clone());
            }
            // 式を 1 つずつ、抜く・drop に替える。
            for drop_at in 0..want.rules[at].1.len() {
                for with in [None, Some(NftVerdict::Drop)] {
                    let mut exprs = NftRuleExprs::new();
                    for (i, expr) in want.rules[at].1.exprs().iter().enumerate() {
                        match with {
                            _ if i != drop_at => exprs.push(expr.clone()).unwrap(),
                            Some(v) => exprs.push(v.to_expr().unwrap()).unwrap(),
                            None => {}
                        }
                    }
                    change(&|s| s.rules[at].1 = exprs.clone());
                }
            }
        }
        for other in others {
            assert_ne!(other, want);
        }
    }
}

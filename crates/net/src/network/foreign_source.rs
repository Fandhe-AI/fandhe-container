//! ほかの口からの送信元詐称を落とす chain（NET-5・SEC-1。設計は `docs/design/network-wiring.md` D18）。
//!
//! ネットワークの `ip` の表に入れる規則は
//! `iif != <bridge> iif != lo ip saddr <subnet> drop`。コンテナのアドレスを名乗れるのを bridge とホスト自身に限る。
//!
//! - 口は名前ではなく ifindex で比べる。名前で比べると、bridge の改名で正しい通信が落ちる
//! - まだ部品だけで、呼ぶ所は無い。ネットワークの作成で [`push`] し、直後に `is_installed` で読み戻す（#6189）
//! - chain の種別は読み戻さない。`prerouting` の priority -300 をカーネルが許すのは `filter` だけ
//!   （`nat` は -200 以下を拒否し、`route` は `output` 専用）

#[cfg(target_os = "linux")]
use std::time::Duration;

use super::masquerade::ipv4_prefix_mask;
use crate::error::{NetError, NetErrorCode};
use crate::netlink_route::{IfIndex, IpPrefix};
#[cfg(any(target_os = "linux", test))]
use crate::nftables_batch::ChainPolicy;
use crate::nftables_batch::{
    BaseChain, ChainCreate, ChainType, NfInetHook, NftBatch, NftFamily, NftName,
};
#[cfg(target_os = "linux")]
use crate::nftables_batch::{ChainGet, NetlinkNetfilterSocket};
#[cfg(target_os = "linux")]
use crate::nftables_rules::RuleDump;
use crate::nftables_rules::{
    NftBitwise, NftCmp, NftCmpOp, NftDataValue, NftMeta, NftMetaKey, NftPayload, NftRegister,
    NftRuleExprs, NftVerdict, RuleCreate,
};

/// chain の名前。
const CHAIN: &str = "foreign_source";
/// chain の優先度。接続追跡（-200）と公開の DNAT（-100）より前に落とす。
const PRIORITY: i32 = -300;
/// `lo` の ifindex。どの network namespace でも 1 に決まっている。
/// 出典: `include/net/flow.h` の `LOOPBACK_IFINDEX`（Linux 6.12。uapi ではなく libc に無い）。
const LO_IFINDEX: u32 = 1;

/// `iif != <bridge> iif != lo ip saddr <subnet> drop` の expr 列を作る。IPv4 以外は `InvalidArgument`。
pub(crate) fn rule_exprs(bridge: IfIndex, gateway: &IpPrefix) -> Result<NftRuleExprs, NetError> {
    let std::net::IpAddr::V4(addr) = gateway.addr() else {
        return Err(NetError::new(
            NetErrorCode::InvalidArgument,
            "source filter supports ipv4 only",
        ));
    };
    let mask = ipv4_prefix_mask(gateway.prefix_len())?;
    let network = u32::from(addr) & u32::from_be_bytes(mask);
    let r1 = NftRegister::REG_1;
    let mut exprs = NftRuleExprs::new();
    exprs.push(NftMeta::load(NftMetaKey::Iif, r1)?.to_expr()?)?;
    for index in [bridge.get(), LO_IFINDEX] {
        // meta は ifindex をホストのバイト順でレジスタに置く。
        let index = NftDataValue::new(&index.to_ne_bytes())?;
        exprs.push(NftCmp::new(r1, NftCmpOp::Neq, index)?.to_expr()?)?;
    }
    exprs.push(NftPayload::ipv4_saddr(r1)?.to_expr()?)?;
    exprs.push(NftBitwise::and_mask(r1, NftDataValue::new(&mask)?)?.to_expr()?)?;
    exprs.push(NftCmp::eq(r1, NftDataValue::new(&network.to_be_bytes())?)?.to_expr()?)?;
    exprs.push(NftVerdict::Drop.to_expr()?)?;
    Ok(exprs)
}

/// chain と規則を、表を作るバッチへ積む。
pub(super) fn push(
    batch: &mut NftBatch,
    table: &NftName,
    bridge: IfIndex,
    gateway: &IpPrefix,
) -> Result<(), NetError> {
    let chain = NftName::new(CHAIN)?;
    let base = BaseChain {
        chain_type: ChainType::Filter,
        hook: NfInetHook::PreRouting,
        priority: PRIORITY,
    };
    let create = ChainCreate::base(NftFamily::Ipv4, table.clone(), chain.clone(), base)?;
    batch.push_with(|seq| create.exclusive().build(seq))?;
    let exprs = rule_exprs(bridge, gateway)?;
    let rule = RuleCreate::new(NftFamily::Ipv4, table.clone(), chain, exprs);
    batch.push_with(|seq| rule.build(seq))?;
    Ok(())
}

/// カーネルから読み戻した chain の属性（hook・priority・policy）。
#[cfg(any(target_os = "linux", test))]
type ChainShape = (Option<u32>, Option<i32>, Option<ChainPolicy>);

/// 読み戻した chain と、その chain の規則の全部が、作る形とちょうど一致するか。
#[cfg(any(target_os = "linux", test))]
fn matches(shape: ChainShape, rules: &[&NftRuleExprs], expected: &NftRuleExprs) -> bool {
    let want = (
        Some(NfInetHook::PreRouting.value()),
        Some(PRIORITY),
        Some(ChainPolicy::Accept),
    );
    shape == want && rules == [expected]
}

/// chain と規則を続けて照会する。期限 `timeout` は 2 回の照会の全体で 1 つ（REPAIR-5）。chain が無ければ `None`。
#[cfg(target_os = "linux")]
fn read_within<C, R>(
    timeout: Duration,
    chain: impl FnOnce(Duration) -> Result<C, NetError>,
    rules: impl FnOnce(Duration) -> Result<R, NetError>,
) -> Result<Option<(C, R)>, NetError> {
    let deadline = crate::sys::Deadline::after(timeout);
    let chain = match chain(deadline.remaining()) {
        Ok(chain) => chain,
        Err(e) if e.code() == NetErrorCode::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    Ok(Some((chain, rules(deadline.remaining())?)))
}

/// 表に、作る形とちょうど一致する chain と規則があるか。`timeout` は全体の期限。
///
/// - 戻り値: chain が無い・1 か所でも違えば `Ok(false)`
/// - エラー: 照会の失敗・時間切れ。あるとも無いとも言えない
#[cfg(target_os = "linux")]
pub(super) fn is_installed(
    nft: &NetlinkNetfilterSocket,
    table: &NftName,
    bridge: IfIndex,
    gateway: &IpPrefix,
    timeout: Duration,
) -> Result<bool, NetError> {
    let expected = rule_exprs(bridge, gateway)?;
    let chain = NftName::new(CHAIN)?;
    let get = ChainGet::new(NftFamily::Ipv4, table.clone(), chain.clone());
    let dump = RuleDump::new(NftFamily::Ipv4, table.clone());
    let read = read_within(
        timeout,
        |left| nft.chain_info(&get, left),
        |left| nft.dump_rules(&dump, left),
    )?;
    let Some((info, dumped)) = read else {
        return Ok(false);
    };
    let rules: Vec<_> = dumped
        .iter()
        .filter(|rule| *rule.chain() == chain)
        .map(|rule| rule.exprs())
        .collect();
    let shape = (info.hook(), info.priority(), info.policy());
    Ok(matches(shape, &rules, &expected))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    fn gw(a: [u8; 4], len: u8) -> IpPrefix {
        IpPrefix::new(IpAddr::V4(Ipv4Addr::from(a)), len).unwrap()
    }

    fn rule(bridge: u32, a: [u8; 4], len: u8) -> NftRuleExprs {
        rule_exprs(IfIndex::new(bridge).unwrap(), &gw(a, len)).unwrap()
    }

    /// NET-5・SEC-1: 7 つの式の並びと値。ifindex はホストのバイト順、アドレスはネットワークのバイト順。
    #[test]
    fn sec1_6189_rule_exprs_concrete_values() {
        let exprs = rule(300, [172, 20, 200, 1], 17);
        let e = exprs.exprs();
        assert_eq!(e.len(), 7);
        let r1 = NftRegister::REG_1;
        let iif = NftMeta::load(NftMetaKey::Iif, r1).unwrap();
        assert_eq!(NftMeta::from_expr(&e[0]).unwrap(), iif);
        for (at, op, data) in [
            (1, NftCmpOp::Neq, 300u32.to_ne_bytes()),
            (2, NftCmpOp::Neq, 1u32.to_ne_bytes()),
            (5, NftCmpOp::Eq, [172, 20, 128, 0]),
        ] {
            let cmp = NftCmp::from_expr(&e[at]).unwrap();
            assert_eq!((cmp.op(), cmp.data().as_bytes()), (op, &data[..]), "{at}");
        }
        let saddr = NftPayload::ipv4_saddr(r1).unwrap();
        assert_eq!(NftPayload::from_expr(&e[3]).unwrap(), saddr);
        let mask = NftBitwise::from_expr(&e[4]).unwrap();
        assert_eq!(mask.mask().as_bytes(), [255, 255, 128, 0]);
        assert_eq!(NftVerdict::from_expr(&e[6]).unwrap(), NftVerdict::Drop);
    }

    /// NET-5: IPv6 の gateway は拒否する。
    #[test]
    fn sec1_6189_rule_rejects_ipv6() {
        let v6 = IpPrefix::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 64).unwrap();
        let e = rule_exprs(IfIndex::new(7).unwrap(), &v6).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
    }

    /// NET-5・SEC-1: 読み戻しは、chain の属性・規則の本数・式のどれが 1 か所違っても一致しない。
    #[test]
    fn sec1_6189_read_back_rejects_any_difference() {
        let want = rule(7, [10, 89, 0, 1], 24);
        let good = (Some(0), Some(-300), Some(ChainPolicy::Accept));
        assert!(matches(good, &[&want], &want));
        for shape in [
            (None, good.1, good.2),
            (Some(1), good.1, good.2),
            (good.0, None, good.2),
            (good.0, Some(300), good.2),
            (good.0, good.1, None),
            (good.0, good.1, Some(ChainPolicy::Drop)),
        ] {
            assert!(!matches(shape, &[&want], &want), "{shape:?}");
        }
        assert!(!matches(good, &[], &want));
        assert!(!matches(good, &[&want, &want], &want));
        for other in [
            rule(8, [10, 89, 0, 1], 24),
            rule(7, [10, 89, 1, 1], 24),
            rule(7, [10, 89, 0, 1], 25),
        ] {
            assert!(!matches(good, &[&other], &want));
        }
        // 式を 1 つずつ、抜く・判定を accept に替える。
        let rebuilt = |at: usize, with: Option<NftVerdict>| {
            let mut out = NftRuleExprs::new();
            for (i, e) in want.exprs().iter().enumerate() {
                match with {
                    _ if i != at => out.push(e.clone()).unwrap(),
                    Some(v) => out.push(v.to_expr().unwrap()).unwrap(),
                    None => {}
                }
            }
            out
        };
        for at in 0..want.len() {
            assert!(!matches(good, &[&rebuilt(at, None)], &want), "{at}");
            let accept = rebuilt(at, Some(NftVerdict::Accept));
            assert!(!matches(good, &[&accept], &want), "{at}");
        }
    }

    /// SEC-1・REPAIR-5・#6189: 2 回の照会は 1 つの期限を分け合う。1 回目で使い切れば 2 回目の残りは 0
    /// （照会の側は、残り 0 なら要求を送らずに `Timeout` を返す）。chain が無ければ規則は照会しない。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_6189_read_back_shares_one_deadline() {
        use std::time::Instant;
        let timed_out = || NetError::new(NetErrorCode::Timeout, "spent");
        let limit = Duration::from_millis(5);
        let spent = read_within(
            limit,
            |left| {
                assert!(left <= limit);
                let start = Instant::now();
                while start.elapsed() < limit {
                    std::hint::spin_loop();
                }
                Ok(())
            },
            |left| {
                assert_eq!(left, Duration::ZERO);
                Err::<(), _>(timed_out())
            },
        );
        assert_eq!(spent.unwrap_err().code(), NetErrorCode::Timeout);

        let missing = || NetError::new(NetErrorCode::NotFound, "missing");
        let none = read_within(
            limit,
            |_| Err::<(), _>(missing()),
            |_| -> Result<(), _> { panic!("rules must not be read") },
        );
        assert_eq!(none.unwrap(), None);
    }
}

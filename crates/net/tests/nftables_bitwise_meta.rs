//! nftables の `bitwise`・`meta` expr と、枠の先頭からの読み出し・accept・drop の公開 API 結合試験
//! （NET-1・NET-5・NET-11・SEC-1・#3060・#6184）。
//!
//! crate 外部から公開 API だけで masquerade の形（payload → bitwise → cmp → meta → masq）の
//! NEWRULE と、送信元を固定する形（D18。link layer の payload → cmp → accept・drop）の NEWRULE を組み立て、符号化した具体的なワイヤー値を照合し、復号の往復と不正入力の拒否を確かめる。
//! ソケットを使わない OS 非依存の試験のため 3 OS の既定結合試験集合で実行する（ci.md）。

use fandhe_container_net::error::NetErrorCode;
use fandhe_container_net::netlink::{AttrIter, NLA_F_NESTED, NlMsgIter};
use fandhe_container_net::nftables_batch::{NFGENMSG_LEN, NftFamily, NftName};
use fandhe_container_net::nftables_rules::{
    NFT_BITWISE_MASK_XOR, NFTA_BITWISE_DREG, NFTA_BITWISE_LEN, NFTA_BITWISE_MASK, NFTA_BITWISE_OP,
    NFTA_BITWISE_SREG, NFTA_BITWISE_XOR, NFTA_META_DREG, NFTA_META_KEY, NftBitwise, NftCmp,
    NftDataValue, NftExpr, NftExprAttr, NftExprName, NftExprValue, NftMasq, NftMeta, NftMetaKey,
    NftPayload, NftRegister, NftRuleExprs, NftVerdict, PayloadBase, RuleCreate,
};

fn be32(attr: &NftExprAttr) -> u32 {
    attr.as_u32_be().expect("be32 attr")
}

/// NET-11: bitwise の mask-xor の各属性値（sreg/dreg/len/op/mask/xor）が具体値で一致する。
#[test]
fn net11_bitwise_wire_values() {
    let reg = NftRegister::REG_1;
    let b = NftBitwise::and_mask(
        reg,
        NftDataValue::new(&[0xff, 0xff, 0xff, 0x00]).expect("mask"),
    )
    .expect("bitwise");
    let e = b.to_expr().expect("expr");
    assert_eq!(e.name().as_str(), "bitwise");
    let d = e.data();
    assert_eq!(d.len(), 6);
    let get = |t: u16| d.iter().find(|a| a.attr_type() == t).expect("attr");
    assert_eq!(be32(get(NFTA_BITWISE_SREG)), 1);
    assert_eq!(be32(get(NFTA_BITWISE_DREG)), 1);
    assert_eq!(be32(get(NFTA_BITWISE_LEN)), 4);
    assert_eq!(be32(get(NFTA_BITWISE_OP)), NFT_BITWISE_MASK_XOR);
    assert!(matches!(
        get(NFTA_BITWISE_MASK).value(),
        NftExprValue::Nested(_)
    ));
    assert!(matches!(
        get(NFTA_BITWISE_XOR).value(),
        NftExprValue::Nested(_)
    ));
    assert_eq!(NftBitwise::from_expr(&e).expect("back"), b);
}

/// NET-11: meta の load の key/dreg が具体値（oifname = 7, REG_1 = 1）で一致する。
#[test]
fn net11_meta_wire_values() {
    let m = NftMeta::load(NftMetaKey::OifName, NftRegister::REG_1).expect("meta");
    let e = m.to_expr().expect("expr");
    assert_eq!(e.name().as_str(), "meta");
    let d = e.data();
    let get = |t: u16| d.iter().find(|a| a.attr_type() == t).expect("attr");
    assert_eq!(d.len(), 2);
    assert_eq!(be32(get(NFTA_META_KEY)), 7);
    assert_eq!(be32(get(NFTA_META_DREG)), 1);
    assert_eq!(NftMeta::from_expr(&e).expect("back"), m);
}

/// NET-1・NET-11: masquerade の形の NEWRULE が符号化でき、メッセージから expr 列が往復する。
#[test]
fn net1_masquerade_rule_message_roundtrips() {
    let reg = NftRegister::REG_1;
    let payload = NftPayload::ipv4_saddr(reg).expect("payload");
    let bitwise = NftBitwise::and_mask(
        reg,
        NftDataValue::new(&[0xff, 0xff, 0xff, 0x00]).expect("mask"),
    )
    .expect("bitwise");
    let net = NftCmp::eq(reg, NftDataValue::new(&[10, 88, 0, 0]).expect("net")).expect("cmp");
    let meta = NftMeta::load(NftMetaKey::OifName, reg).expect("meta");
    let mut exprs = NftRuleExprs::new();
    for e in [
        payload.to_expr().expect("e"),
        bitwise.to_expr().expect("e"),
        net.to_expr().expect("e"),
        meta.to_expr().expect("e"),
        NftMasq::new().to_expr().expect("e"),
    ] {
        exprs.push(e).expect("push");
    }
    let rule = RuleCreate::new(
        NftFamily::Ipv4,
        NftName::new("fandhe_nat").expect("table"),
        NftName::new("postrouting").expect("chain"),
        exprs,
    );
    let bytes = rule.build(7).expect("build").finish().expect("finish");
    let msg = NlMsgIter::new(&bytes).next().expect("one").expect("msg");
    assert_eq!(msg.header().seq(), 7);
    // 属性は table・chain・expressions の順。末尾の expressions を復号する。
    let attr = msg
        .attrs(NFGENMSG_LEN)
        .expect("attrs")
        .map(|a| a.expect("attr"))
        .last()
        .expect("expressions attr");
    let back = NftRuleExprs::decode(attr).expect("decode");
    assert_eq!(back.len(), 5);
    assert_eq!(NftBitwise::from_expr(&back.exprs()[1]).expect("b"), bitwise);
    assert_eq!(NftMeta::from_expr(&back.exprs()[3]).expect("m"), meta);
}

/// NET-11・REPAIR-2: レジスタ容量超過・長さ不一致は構築時に InvalidArgument で拒否される。
#[test]
fn net11_invalid_inputs_are_rejected() {
    // reg32 の末尾は容量 4 バイトのため、5 バイトの mask は載らない。
    let last = NftRegister::reg32(15).expect("reg32");
    let five = NftDataValue::new(&[0xff; 5]).expect("five");
    let e = NftBitwise::and_mask(last, five.clone()).expect_err("capacity");
    assert_eq!(e.code(), NetErrorCode::InvalidArgument);
    // mask と xor の長さ不一致。
    let four = NftDataValue::new(&[0; 4]).expect("four");
    let e = NftBitwise::mask_xor(NftRegister::REG_1, NftRegister::REG_1, five, four)
        .expect_err("len mismatch");
    assert_eq!(e.code(), NetErrorCode::InvalidArgument);
    // oifname は 16 バイト load で、4 バイト容量のレジスタには載らない。
    let e = NftMeta::load(NftMetaKey::OifName, last).expect_err("meta capacity");
    assert_eq!(e.code(), NetErrorCode::InvalidArgument);
}

/// 属性 1 つのワイヤーバイト列（4 バイト境界まで 0 で埋める）。
fn attr(ty: u16, payload: &[u8]) -> Vec<u8> {
    let len = u16::try_from(4 + payload.len()).expect("len");
    let mut v = [len.to_ne_bytes(), ty.to_ne_bytes()].concat();
    v.extend_from_slice(payload);
    v.resize(v.len().next_multiple_of(4), 0);
    v
}

/// `exprs` を netdev の NEWRULE に載せ、`NFTA_RULE_EXPRESSIONS` の中身のバイト列と、復号した式の列を返す。
fn through_newrule(exprs: NftRuleExprs) -> (Vec<u8>, NftRuleExprs) {
    let rule = RuleCreate::new(
        NftFamily::Netdev,
        NftName::new("fandhe_ep_0123456789a").expect("table"),
        NftName::new("ingress").expect("chain"),
        exprs,
    );
    let bytes = rule.build(1).expect("build").finish().expect("finish");
    let msg = NlMsgIter::new(&bytes).next().expect("one").expect("msg");
    let attrs = msg.attrs(NFGENMSG_LEN).expect("attrs");
    let last = attrs.map(|a| a.expect("attr")).last().expect("expressions");
    let back = NftRuleExprs::decode(last).expect("decode");
    (last.payload().to_vec(), back)
}

/// NET-5・SEC-1: D18 の IPv4 の規則の形（送信元 MAC と型 0x0800 → 送信元 IP → accept）と、その drop 版が、
/// 具体値のバイト列になり、往復で元の式に戻る。kernel が返す印なしの入れ子の形からも同じ式に戻る。
#[test]
fn net5_source_guard_ipv4_rule_bytes_roundtrip() {
    for (verdict, code) in [(NftVerdict::Accept, 1u8), (NftVerdict::Drop, 0)] {
        let reg = NftRegister::REG_1;
        let mac_and_type = NftDataValue::new(&[0x02, 0x42, 0x0a, 0x59, 0, 2, 8, 0]).expect("v");
        let saddr = NftDataValue::new(&[10, 89, 0, 2]).expect("v");
        let mut exprs = NftRuleExprs::new();
        for e in [
            NftPayload::load(PayloadBase::LinkLayer, 6, 8, reg).and_then(|p| p.to_expr()),
            NftCmp::eq(reg, mac_and_type).and_then(|c| c.to_expr()),
            NftPayload::ipv4_saddr(reg).and_then(|p| p.to_expr()),
            NftCmp::eq(reg, saddr).and_then(|c| c.to_expr()),
            verdict.to_expr(),
        ] {
            exprs.push(e.expect("expr")).expect("push");
        }

        // `nested` は入れ子の種別に立てる印。送る側は付け、kernel の応答には付かない。
        let want = |nested: u16| {
            let elem = |name: &[u8], data: &[Vec<u8>]| {
                let data = attr(2 | nested, &data.concat());
                attr(1 | nested, &[attr(1, name), data].concat())
            };
            let load = |base: u8, offset: u8, len: u8| {
                let data = [(1, 1), (2, base), (3, offset), (4, len)];
                elem(b"payload\0", &data.map(|(ty, v)| attr(ty, &[0, 0, 0, v])))
            };
            let eq = |value: &[u8]| {
                let data = attr(3 | nested, &attr(1, value));
                let (sreg, op) = (attr(1, &[0, 0, 0, 1]), attr(2, &[0, 0, 0, 0]));
                elem(b"cmp\0", &[sreg, op, data])
            };
            let verdict = attr(2 | nested, &attr(1, &[0, 0, 0, code]));
            [
                load(0, 6, 8),
                eq(&[0x02, 0x42, 0x0a, 0x59, 0x00, 0x02, 0x08, 0x00]),
                load(1, 12, 4),
                eq(&[10, 89, 0, 2]),
                elem(
                    b"immediate\0",
                    &[attr(1, &[0, 0, 0, 0]), attr(2 | nested, &verdict)],
                ),
            ]
            .concat()
        };
        let (bytes, back) = through_newrule(exprs.clone());
        assert_eq!(bytes, want(NLA_F_NESTED));
        assert_eq!(back, exprs);
        assert_eq!(
            NftPayload::from_expr(&back.exprs()[0]).expect("ll").base(),
            PayloadBase::LinkLayer
        );
        assert_eq!(NftVerdict::from_expr(&back.exprs()[4]).expect("v"), verdict);

        let kernel = attr(4, &want(0));
        let kernel = AttrIter::new(&kernel).next().expect("one").expect("attr");
        assert_eq!(NftRuleExprs::decode(kernel).expect("kernel form"), exprs);
    }
}

/// NET-5・SEC-1: accept・drop 以外の判定（chain `d` への jump。code -3）は、復号はできても判定として断る。
#[test]
fn sec1_other_verdicts_are_rejected() {
    let code = NftExprAttr::bytes(1, (-3i32).to_be_bytes().to_vec()).expect("code");
    let chain = NftExprAttr::bytes(2, b"d\0".to_vec()).expect("chain");
    let verdict = NftExprAttr::nested(2, vec![code, chain]).expect("verdict");
    let jump = NftExpr::new(
        NftExprName::new("immediate").expect("name"),
        vec![
            NftExprAttr::u32_be(1, 0).expect("dreg"),
            NftExprAttr::nested(2, vec![verdict]).expect("data"),
        ],
    )
    .expect("jump");
    let mut exprs = NftRuleExprs::new();
    exprs.push(jump).expect("push");
    let (_, back) = through_newrule(exprs);
    let e = NftVerdict::from_expr(&back.exprs()[0]).expect_err("jump");
    assert_eq!(e.code(), NetErrorCode::DataLoss);
}

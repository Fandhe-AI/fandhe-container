//! nf_tables ルールの expr 列（`NFTA_RULE_EXPRESSIONS`）のネスト属性コーデック
//! （TASK-138.1・NET-11・REPAIR-2・MS-8）。
//!
//! `nft` コマンドや汎用 crate に頼らず、`NFT_MSG_NEWRULE` の `NFTA_RULE_EXPRESSIONS` 以下を `NlMsgBuilder` で組み立て、
//! `AttrIter` で復号する OS 非依存のコーデック。ソケット・`unsafe` は持たない。任意の expr 名・データを運べる汎用層で、
//! 型付き expr はこの層の上に `NftExpr` へ変換する形で載せる。
//! - 型付き expr: `payload`（load 形式。[`NftPayload`]・TASK-138.2）・`masq`（[`NftMasq`]・TASK-138.2）・`cmp`（[`NftCmp`]）・
//!   `immediate`（[`NftImmediate`]。accept・drop の判定は [`NftVerdict`]）・`nat`（[`NftNat`]。TASK-138.3）。
//! - メッセージ: NEWRULE 本体は [`RuleCreate`]（TASK-138.2）、ハンドル指定の削除は [`RuleDelete`]（TASK-138.3）。
//!
//! # 呼び出し元
//! [`RuleCreate`] が、メッセージ組み立て中に [`NftRuleExprs::put_into`] を呼ぶ。cmp / immediate / nat / [`RuleDelete`] も同じ層に載る。
//! 実機結合: masq は `tests/nftables_masq_privileged.rs`（TASK-138.2）、DNAT と削除は `tests/nftables_dnat_privileged.rs`
//! （TASK-138.3）、3 経路（bridge・DNAT・masquerade）の統合は `tests/nftables_paths_privileged.rs`（TASK-138.4）。
//!
//! # ワイヤーレイアウト
//! 定数の出典は UAPI `linux/netfilter/nf_tables.h`。文字列属性は NUL 終端付き（libnftnl の `mnl_attr_put_strz` と同じ）。
//! rtattr ヘッダはネイティブ順で、nf_tables の u32 属性値は `__be32` で載せる（`NLA_F_NET_BYTEORDER` は付けない）。
//!
//! ```text
//! NFTA_RULE_EXPRESSIONS (nested) {
//!   NFTA_LIST_ELEM (nested) {
//!     NFTA_EXPR_NAME = "payload\0"
//!     NFTA_EXPR_DATA (nested) { expr 固有属性 ... }   // 空でも常に送出（libnftnl と同じ）
//!   }
//!   NFTA_LIST_ELEM ...   // 最大 NFT_RULE_MAXEXPRS 個
//! }
//! ```
//!
//! # 信頼境界
//! - expr 名は [`NftExprName`] で長さと文字集合（`[a-z0-9_]`）を検証する。kernel は expr 名からモジュールを自動ロードするため、
//!   任意文字列を通さない。エラーに入力値は載せない
//! - 属性ツリーは構築時とデコード時の両方でネスト段数（[`MAX_EXPR_NEST_DEPTH`]）と expr 件数（[`NFT_RULE_MAXEXPRS`]）を
//!   上限検証し、再帰と確保を有界にする
//! - 子属性列はエンコード後の合計サイズ（[`MAX_EXPR_ATTRS_ENCODED_LEN`]）を構築時に検証し、超過は `InvalidArgument`
//!   （[`NftExprAttr::nested`]・[`NftExpr::new`]）
//! - デコードは kernel 応答も untrusted として扱い、重複・欠落・未知属性・想定外フラグを `DataLoss` で拒否する（fail-closed）
//! - kernel は入れ子の属性に `NLA_F_NESTED` を付けずに返す（`nla_nest_start_noflag`。v5.15・v6.8・v6.17 で確認）。
//!   expr 列・expr・`nft_data`（`carries_nft_data`）とその中の判定は印が無くても入れ子として読み、子の列でなければ `DataLoss` にする
//! - 1 ルールの `NFTA_RULE_EXPRESSIONS` 全体は rtattr の u16 長（65535 バイト）に収まる必要があり、超過は `InvalidArgument`
//!   （ビルダーは巻き戻され半端な属性を残さない）
//!
//! # 未実装範囲（REPAIR-3。実装済みを装わない）
//! - 型付き expr は payload（load 形式）・masq・cmp・immediate・nat・bitwise（mask-xor 形式のみ。[`NftBitwise`]）・meta（load 形式のみ。
//!   [`NftMeta`]）・fib（`daddr type` のみ。[`NftFib`]）。shift 等の bitwise・meta の set 形式は未実装
//! - GETRULE dump によるハンドルの再照会・プロセス再起動後のハンドル復元。ハンドルは NEWRULE の `NLM_F_ECHO` 応答
//!   （`RuleCreate::build_echo`。NET-3）からだけ取れる。詳細は各サブモジュールの doc
//! - `NLA_F_NET_BYTEORDER` 付き属性のデコード（本エンコーダが出さないため現状は拒否。必要になった時点で受理を検討する）

mod bitwise;
mod cmp;
mod data;
mod fib;
mod immediate;
mod masq;
mod meta;
mod nat;
mod payload;
mod rule;

pub use bitwise::*;
pub use cmp::*;
pub use data::*;
pub use fib::*;
pub use immediate::*;
pub use masq::*;
pub use meta::*;
pub use nat::*;
pub use payload::*;
pub use rule::*;

use crate::error::{NetError, NetErrorCode};
use crate::netlink::{Attr, MAX_ATTR_PAYLOAD_LEN, NLA_TYPE_MASK, NlMsgBuilder};

/// ルールの expr 列（ネスト。`NFTA_RULE_EXPRESSIONS`）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFTA_RULE_EXPRESSIONS: u16 = 4;
/// リスト要素（ネスト。`NFTA_LIST_ELEM`）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFTA_LIST_ELEM: u16 = 1;
/// expr 名（`NFTA_EXPR_NAME`）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFTA_EXPR_NAME: u16 = 1;
/// expr 固有データ（ネスト。`NFTA_EXPR_DATA`）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFTA_EXPR_DATA: u16 = 2;
/// 1 ルールあたりの expr 上限（`NFT_RULE_MAXEXPRS`）。
/// uapi ではなくカーネル内部の上限（`NFT_RULE_MAXEXPRS`）で、`libc` にも uapi ヘッダにも無いため照合の対象外。
pub const NFT_RULE_MAXEXPRS: usize = 128;
/// expr 名の最大長（NUL を除く。kernel の `NFTA_EXPR_NAME` policy の `NFT_NAME_MAXLEN - 1`）。
pub const NFT_EXPR_NAME_MAXLEN: usize = 255;
/// `NFTA_EXPR_DATA` 内に許すネスト段数。kernel の最深例（immediate の verdict）は 2 段。
pub const MAX_EXPR_NEST_DEPTH: usize = 4;
/// 子属性列（`NFTA_EXPR_DATA` および各ネスト属性）のエンコード後合計サイズの上限。
/// rtattr の u16 長に収まる最大ペイロード（[`MAX_ATTR_PAYLOAD_LEN`]）と同じで、
/// 小さな属性を大量に含む入力による無制限確保を構築時に弾く。
pub const MAX_EXPR_ATTRS_ENCODED_LEN: usize = MAX_ATTR_PAYLOAD_LEN;

fn invalid(msg: impl Into<String>) -> NetError {
    NetError::new(NetErrorCode::InvalidArgument, msg)
}

fn data_loss(msg: impl Into<String>) -> NetError {
    NetError::new(NetErrorCode::DataLoss, msg)
}

/// 型付き expr の `from_expr` 共通の前処理。名前が `expected` と一致し、データ属性がすべて
/// 非ネストの 4 バイト値（`__be32`）で、種別が重複していないことを検証して `(種別, 値)` を返す。
/// 違反は `DataLoss`（kernel 応答など外部由来の expr も untrusted として扱う。fail-closed）。
fn collect_u32_attrs(expr: &NftExpr, expected: &str) -> Result<Vec<(u16, u32)>, NetError> {
    if expr.name().as_str() != expected {
        return Err(data_loss("unexpected expr name"));
    }
    let mut out: Vec<(u16, u32)> = Vec::new();
    for a in expr.data() {
        let v = a
            .as_u32_be()
            .ok_or_else(|| data_loss("expr attribute is not a be32 value"))?;
        if out.iter().any(|(t, _)| *t == a.attr_type()) {
            return Err(data_loss("duplicate attribute in expr"));
        }
        out.push((a.attr_type(), v));
    }
    Ok(out)
}

/// 検証済みの expr 名（`payload`・`masq` 等）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftExprName(String);

impl NftExprName {
    /// 長さ 1..=`NFT_EXPR_NAME_MAXLEN`・文字集合 `[a-z0-9_]` で検証して作る。
    pub fn new(name: &str) -> Result<Self, NetError> {
        if name.is_empty() || name.len() > NFT_EXPR_NAME_MAXLEN {
            return Err(invalid("nft expr name length must be 1..=255 bytes"));
        }
        if !name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        {
            return Err(invalid("nft expr name contains invalid characters"));
        }
        Ok(Self(name.to_owned()))
    }

    /// 名前の文字列表現。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// expr データ内の属性値。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NftExprValue {
    /// 生ペイロード（非ネスト属性）。
    Bytes(Vec<u8>),
    /// 子属性列（ネスト属性）。
    Nested(Vec<NftExprAttr>),
}

/// expr データ内の 1 属性。種別・長さ・ネスト段数は構築時に検証済み（REPAIR-2）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftExprAttr {
    attr_type: u16,
    value: NftExprValue,
}

fn check_type(attr_type: u16) -> Result<(), NetError> {
    if attr_type > NLA_TYPE_MASK {
        return Err(invalid("attribute type out of range"));
    }
    Ok(())
}

fn attrs_encoded_len(attrs: &[NftExprAttr]) -> usize {
    attrs
        .iter()
        .fold(0usize, |acc, a| acc.saturating_add(a.encoded_len()))
}

/// 子属性列のエンコード後合計サイズが上限以内かを検証する。
fn check_attrs_len(attrs: &[NftExprAttr]) -> Result<(), NetError> {
    if attrs_encoded_len(attrs) > MAX_EXPR_ATTRS_ENCODED_LEN {
        return Err(invalid("attributes too large"));
    }
    Ok(())
}

impl NftExprAttr {
    /// 生ペイロード属性。長さは `MAX_ATTR_PAYLOAD_LEN` 以下であること。
    pub fn bytes(attr_type: u16, payload: Vec<u8>) -> Result<Self, NetError> {
        check_type(attr_type)?;
        if payload.len() > MAX_ATTR_PAYLOAD_LEN {
            return Err(invalid("attribute payload too large"));
        }
        Ok(Self {
            attr_type,
            value: NftExprValue::Bytes(payload),
        })
    }

    /// `__be32` の u32 属性（nf_tables の数値属性の標準形）。
    pub fn u32_be(attr_type: u16, value: u32) -> Result<Self, NetError> {
        Self::bytes(attr_type, value.to_be_bytes().to_vec())
    }

    /// ネスト属性。ネスト段数が `MAX_EXPR_NEST_DEPTH` を超える場合は `InvalidArgument`。
    pub fn nested(attr_type: u16, children: Vec<NftExprAttr>) -> Result<Self, NetError> {
        check_type(attr_type)?;
        let deepest = children.iter().map(Self::depth).max().unwrap_or(0);
        if deepest >= MAX_EXPR_NEST_DEPTH {
            return Err(invalid("attribute nesting too deep"));
        }
        check_attrs_len(&children)?;
        Ok(Self {
            attr_type,
            value: NftExprValue::Nested(children),
        })
    }

    /// ヘッダ（4 バイト）とアラインメントを含むエンコード後サイズ。
    /// 子は構築時に検証済みのため飽和演算で十分。
    fn encoded_len(&self) -> usize {
        let payload = match &self.value {
            NftExprValue::Bytes(p) => p.len().saturating_add(3) & !3,
            NftExprValue::Nested(c) => attrs_encoded_len(c),
        };
        payload.saturating_add(4)
    }

    /// 属性種別（フラグを除く）。
    pub fn attr_type(&self) -> u16 {
        self.attr_type
    }

    /// 属性値。
    pub fn value(&self) -> &NftExprValue {
        &self.value
    }

    /// 4 バイトの生ペイロードを `__be32` として読む。それ以外は `None`。
    pub fn as_u32_be(&self) -> Option<u32> {
        match &self.value {
            NftExprValue::Bytes(b) => <[u8; 4]>::try_from(b.as_slice())
                .ok()
                .map(u32::from_be_bytes),
            NftExprValue::Nested(_) => None,
        }
    }

    /// この属性自身を含むネスト段数（非ネストは 0、ネストは 1 + 子の最大）。
    fn depth(&self) -> usize {
        match &self.value {
            NftExprValue::Bytes(_) => 0,
            NftExprValue::Nested(c) => 1 + c.iter().map(Self::depth).max().unwrap_or(0),
        }
    }

    fn put_into(&self, b: &mut NlMsgBuilder) -> Result<(), NetError> {
        match &self.value {
            NftExprValue::Bytes(p) => b.put_attr(self.attr_type, p),
            NftExprValue::Nested(children) => b.put_nested(self.attr_type, |b| {
                children.iter().try_for_each(|c| c.put_into(b))
            }),
        }
    }

    /// `depth_left` は残りに許すネスト段数。`kind` は、印が無くても入れ子として読む種別か。
    fn decode(attr: Attr<'_>, depth_left: usize, kind: AttrKind) -> Result<Self, NetError> {
        if attr.is_net_byteorder() {
            return Err(data_loss("unexpected NLA_F_NET_BYTEORDER in expr data"));
        }
        let attr_type = attr.attr_type();
        if kind != AttrKind::AsFlagged || attr.is_nested() {
            let left = depth_left
                .checked_sub(1)
                .ok_or_else(|| data_loss("expr data nesting too deep"))?;
            let mut children = Vec::new();
            for child in attr.nested() {
                let child = child?;
                // 判定の中の chain 名（`NFTA_VERDICT_CHAIN`）も種別 2 なので、`nft_data` の直下だけを見る。
                let child_kind = if kind == AttrKind::Data && child.attr_type() == NFTA_DATA_VERDICT
                {
                    AttrKind::Verdict
                } else {
                    AttrKind::AsFlagged
                };
                children.push(Self::decode(child, left, child_kind)?);
            }
            Ok(Self {
                attr_type,
                value: NftExprValue::Nested(children),
            })
        } else {
            Ok(Self {
                attr_type,
                value: NftExprValue::Bytes(attr.payload().to_vec()),
            })
        }
    }
}

/// 属性の読み方。kernel は入れ子に印を付けずに返すため、入れ子と分かっている種別を区別する。
#[derive(Clone, Copy, PartialEq, Eq)]
enum AttrKind {
    /// 印（`NLA_F_NESTED`）どおりに読む。
    AsFlagged,
    /// `struct nft_data`（入れ子）。
    Data,
    /// `nft_data` の中の判定（入れ子）。
    Verdict,
}

/// `struct nft_data` を運ぶ入れ子の属性か（kernel の `nft_data_dump` が書く属性のうち、型付き expr が読むもの）。
/// ほかの属性は印どおりに読む。型付き expr が読むのはスカラーだけで、入れ子なら拒否する。
fn carries_nft_data(expr: &NftExprName, attr_type: u16) -> bool {
    matches!(
        (expr.as_str(), attr_type),
        ("cmp", NFTA_CMP_DATA)
            | ("immediate", NFTA_IMMEDIATE_DATA)
            | ("bitwise", NFTA_BITWISE_MASK | NFTA_BITWISE_XOR)
    )
}

/// 1 つの expr（名前と固有データ）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftExpr {
    name: NftExprName,
    data: Vec<NftExprAttr>,
}

impl NftExpr {
    /// 名前と固有データ属性列から作る。データのエンコード後合計サイズが
    /// `MAX_EXPR_ATTRS_ENCODED_LEN` を超える場合は `InvalidArgument`。
    pub fn new(name: NftExprName, data: Vec<NftExprAttr>) -> Result<Self, NetError> {
        check_attrs_len(&data)?;
        Ok(Self { name, data })
    }

    /// expr 名。
    pub fn name(&self) -> &NftExprName {
        &self.name
    }

    /// 固有データ属性列。
    pub fn data(&self) -> &[NftExprAttr] {
        &self.data
    }

    /// `NFTA_LIST_ELEM` として追記する。`NFTA_EXPR_DATA` は空でも送出する。
    pub fn put_into(&self, b: &mut NlMsgBuilder) -> Result<(), NetError> {
        b.put_nested(NFTA_LIST_ELEM, |b| {
            let mut name = Vec::with_capacity(self.name.0.len() + 1);
            name.extend_from_slice(self.name.0.as_bytes());
            name.push(0);
            b.put_attr(NFTA_EXPR_NAME, &name)?;
            b.put_nested(NFTA_EXPR_DATA, |b| {
                self.data.iter().try_for_each(|a| a.put_into(b))
            })
        })
    }

    /// `NFTA_LIST_ELEM` 1 件を復号する（`NLA_F_NESTED` の有無は問わない）。違反は `DataLoss`。
    pub fn decode(attr: Attr<'_>) -> Result<Self, NetError> {
        if attr.attr_type() != NFTA_LIST_ELEM || attr.is_net_byteorder() {
            return Err(data_loss("expected NFTA_LIST_ELEM"));
        }
        let mut name: Option<NftExprName> = None;
        let mut data: Option<Attr<'_>> = None;
        for child in attr.nested() {
            let child = child?;
            if child.is_net_byteorder() {
                return Err(data_loss("unexpected NLA_F_NET_BYTEORDER in list elem"));
            }
            match child.attr_type() {
                NFTA_EXPR_NAME => {
                    if name.is_some() || child.is_nested() {
                        return Err(data_loss("duplicate or nested NFTA_EXPR_NAME"));
                    }
                    let raw = child.payload();
                    // ワイヤー契約は NUL 終端必須。欠落は fail-closed で拒否する。
                    let s = raw
                        .strip_suffix(&[0])
                        .ok_or_else(|| data_loss("expr name is not NUL-terminated"))?;
                    let s = std::str::from_utf8(s)
                        .map_err(|_| data_loss("expr name is not valid text"))?;
                    name = Some(NftExprName::new(s).map_err(|_| data_loss("invalid expr name"))?);
                }
                NFTA_EXPR_DATA => {
                    if data.replace(child).is_some() {
                        return Err(data_loss("duplicate NFTA_EXPR_DATA"));
                    }
                }
                _ => return Err(data_loss("unknown attribute in NFTA_LIST_ELEM")),
            }
        }
        let name = name.ok_or_else(|| data_loss("missing NFTA_EXPR_NAME"))?;
        // 入れ子の種別は expr 名で決まるため、名前が揃ってから読む。
        let mut attrs = Vec::new();
        for a in data.iter().flat_map(Attr::nested) {
            let a = a?;
            let kind = if carries_nft_data(&name, a.attr_type()) {
                AttrKind::Data
            } else {
                AttrKind::AsFlagged
            };
            attrs.push(NftExprAttr::decode(a, MAX_EXPR_NEST_DEPTH, kind)?);
        }
        Ok(Self { name, data: attrs })
    }
}

/// 1 ルール分の expr 列（`NFTA_RULE_EXPRESSIONS`）。件数は `NFT_RULE_MAXEXPRS` 以下。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NftRuleExprs {
    exprs: Vec<NftExpr>,
}

impl NftRuleExprs {
    /// 空の expr 列を作る（kernel は expr なしルールも受け付ける）。
    pub fn new() -> Self {
        Self::default()
    }

    /// expr を末尾に追加する。上限超過は `InvalidArgument` で状態は変わらない。
    pub fn push(&mut self, expr: NftExpr) -> Result<(), NetError> {
        if self.exprs.len() >= NFT_RULE_MAXEXPRS {
            return Err(invalid("too many exprs in rule"));
        }
        self.exprs.push(expr);
        Ok(())
    }

    /// expr 列。
    pub fn exprs(&self) -> &[NftExpr] {
        &self.exprs
    }

    /// expr 件数。
    pub fn len(&self) -> usize {
        self.exprs.len()
    }

    /// expr が 0 件か。
    pub fn is_empty(&self) -> bool {
        self.exprs.is_empty()
    }

    /// `NFTA_RULE_EXPRESSIONS` として追記する。
    pub fn put_into(&self, b: &mut NlMsgBuilder) -> Result<(), NetError> {
        b.put_nested(NFTA_RULE_EXPRESSIONS, |b| {
            self.exprs.iter().try_for_each(|e| e.put_into(b))
        })
    }

    /// `NFTA_RULE_EXPRESSIONS` 属性を復号する（`NLA_F_NESTED` の有無は問わない）。違反は `DataLoss`。
    pub fn decode(attr: Attr<'_>) -> Result<Self, NetError> {
        if attr.attr_type() != NFTA_RULE_EXPRESSIONS || attr.is_net_byteorder() {
            return Err(data_loss("expected NFTA_RULE_EXPRESSIONS"));
        }
        let mut exprs = Vec::new();
        for child in attr.nested() {
            if exprs.len() >= NFT_RULE_MAXEXPRS {
                return Err(data_loss("too many exprs in rule"));
            }
            exprs.push(NftExpr::decode(child?)?);
        }
        Ok(Self { exprs })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{AttrIter, NLA_F_NESTED, NLA_F_NET_BYTEORDER, NlMsgIter};
    use crate::nftables_batch::{NFGENMSG_LEN, NfGenMsg};

    fn name(s: &str) -> NftExprName {
        NftExprName::new(s).expect("valid name")
    }

    fn expr(n: &str, data: Vec<NftExprAttr>) -> NftExpr {
        NftExpr::new(name(n), data).expect("valid expr")
    }

    fn new_builder() -> NlMsgBuilder {
        let mut b = NlMsgBuilder::new(0x0a06, 0, 1, 0);
        NfGenMsg::new(2, 0).put_into(&mut b).expect("nfgenmsg");
        b
    }

    fn encode(r: &NftRuleExprs) -> Vec<u8> {
        let mut b = new_builder();
        r.put_into(&mut b).expect("put");
        b.finish().expect("finish")
    }

    /// 組み立てたメッセージの先頭属性を復号する。
    fn decode_msg(bytes: &[u8]) -> Result<NftRuleExprs, NetError> {
        let msg = NlMsgIter::new(bytes).next().expect("one")?;
        let attr = msg.attrs(NFGENMSG_LEN)?.next().expect("attr")?;
        NftRuleExprs::decode(attr)
    }

    fn rule(exprs: Vec<NftExpr>) -> NftRuleExprs {
        let mut r = NftRuleExprs::new();
        for e in exprs {
            r.push(e).expect("push");
        }
        r
    }

    fn u16ne(v: u16) -> [u8; 2] {
        v.to_ne_bytes()
    }

    /// NET-11・REPAIR-2: 単一 expr のワイヤーバイト列が期待どおり。
    #[test]
    fn wire_layout_of_single_masq_expr() {
        let r = rule(vec![expr(
            "masq",
            vec![NftExprAttr::u32_be(1, 0x10).expect("attr")],
        )]);
        let bytes = encode(&r);
        let body = bytes.get(16 + NFGENMSG_LEN..).expect("body");
        let mut data_inner = Vec::new();
        data_inner.extend_from_slice(&u16ne(8));
        data_inner.extend_from_slice(&u16ne(1));
        data_inner.extend_from_slice(&[0, 0, 0, 0x10]);
        // NAME: len 4+5=9 を 12 バイトへパディング
        let mut elem = Vec::new();
        elem.extend_from_slice(&u16ne(9));
        elem.extend_from_slice(&u16ne(NFTA_EXPR_NAME));
        elem.extend_from_slice(b"masq\0");
        elem.extend_from_slice(&[0, 0, 0]);
        elem.extend_from_slice(&u16ne(4 + 8));
        elem.extend_from_slice(&u16ne(NFTA_EXPR_DATA | NLA_F_NESTED));
        elem.extend_from_slice(&data_inner);
        let mut outer_payload = Vec::new();
        outer_payload.extend_from_slice(&u16ne(4 + elem.len() as u16));
        outer_payload.extend_from_slice(&u16ne(NFTA_LIST_ELEM | NLA_F_NESTED));
        outer_payload.extend_from_slice(&elem);
        let mut want = Vec::new();
        want.extend_from_slice(&u16ne(4 + outer_payload.len() as u16));
        want.extend_from_slice(&u16ne(NFTA_RULE_EXPRESSIONS | NLA_F_NESTED));
        want.extend_from_slice(&outer_payload);
        assert_eq!(body, want.as_slice());
    }

    fn deep(levels: usize) -> NftExprAttr {
        let mut a = NftExprAttr::bytes(9, vec![1, 2]).expect("leaf");
        for _ in 0..levels {
            a = NftExprAttr::nested(3, vec![a]).expect("nest");
        }
        a
    }

    /// NET-11: 任意の名前・データの往復。
    #[test]
    fn roundtrip_arbitrary_exprs() {
        let long = "a".repeat(NFT_EXPR_NAME_MAXLEN);
        let cases = vec![
            expr("payload", vec![]),
            expr("x", vec![NftExprAttr::bytes(1, vec![]).expect("a")]),
            expr(
                "a_1",
                vec![
                    NftExprAttr::bytes(2, vec![1, 2, 3]).expect("a"),
                    NftExprAttr::u32_be(3, 0xdead_beef).expect("b"),
                    deep(MAX_EXPR_NEST_DEPTH),
                ],
            ),
            expr(&long, vec![deep(MAX_EXPR_NEST_DEPTH)]),
            expr("n", vec![NftExprAttr::nested(5, vec![]).expect("empty")]),
        ];
        for c in cases {
            let r = rule(vec![c]);
            assert_eq!(decode_msg(&encode(&r)).expect("decode"), r);
        }
    }

    /// 複数 expr の連結: 件数・順序保持。
    #[test]
    fn multiple_exprs_keep_order() {
        let r = rule(vec![
            expr("payload", vec![NftExprAttr::u32_be(1, 1).expect("a")]),
            expr("cmp", vec![NftExprAttr::u32_be(2, 2).expect("a")]),
            expr("masq", vec![]),
        ]);
        let bytes = encode(&r);
        let msg = NlMsgIter::new(&bytes).next().expect("one").expect("msg");
        let outer = msg
            .attrs(NFGENMSG_LEN)
            .expect("it")
            .next()
            .expect("a")
            .expect("a");
        assert_eq!(outer.nested().count(), 3);
        let back = decode_msg(&bytes).expect("decode");
        let names: Vec<&str> = back.exprs().iter().map(|e| e.name().as_str()).collect();
        assert_eq!(names, vec!["payload", "cmp", "masq"]);
        assert_eq!(back, r);
    }

    /// DATA は空でも送出され、欠落入力は空データとして復号される。
    #[test]
    fn empty_data_is_emitted_and_missing_data_is_accepted() {
        let bytes = encode(&rule(vec![expr("masq", vec![])]));
        let msg = NlMsgIter::new(&bytes).next().expect("one").expect("msg");
        let outer = msg
            .attrs(NFGENMSG_LEN)
            .expect("it")
            .next()
            .expect("a")
            .expect("a");
        let elem = outer.nested().next().expect("elem").expect("elem");
        let kids: Vec<_> = elem.nested().map(|a| a.expect("a")).collect();
        assert_eq!(kids.len(), 2);
        assert_eq!(kids[1].attr_type(), NFTA_EXPR_DATA);
        assert!(kids[1].is_nested());
        assert!(kids[1].payload().is_empty());

        let mut b = new_builder();
        b.put_nested(NFTA_RULE_EXPRESSIONS, |b| {
            b.put_nested(NFTA_LIST_ELEM, |b| b.put_attr(NFTA_EXPR_NAME, b"masq\0"))
        })
        .expect("put");
        let r = decode_msg(&b.finish().expect("finish")).expect("decode");
        assert_eq!(r, rule(vec![expr("masq", vec![])]));
    }

    #[test]
    fn expr_name_validation() {
        let too_long = "a".repeat(NFT_EXPR_NAME_MAXLEN + 1);
        for bad in [
            "",
            too_long.as_str(),
            "Masq",
            "a-b",
            "a.b",
            "a\0b",
            "ねっと",
        ] {
            let e = NftExprName::new(bad).expect_err("reject");
            assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        }
    }

    #[test]
    fn attr_construction_validation() {
        let e = NftExprAttr::bytes(NLA_TYPE_MASK + 1, vec![]).expect_err("type");
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        let e = NftExprAttr::bytes(1, vec![0; MAX_ATTR_PAYLOAD_LEN + 1]).expect_err("len");
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        let e = NftExprAttr::nested(1, vec![deep(MAX_EXPR_NEST_DEPTH)]).expect_err("depth");
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        assert_eq!(NftExprAttr::u32_be(1, 7).expect("ok").as_u32_be(), Some(7));
    }

    #[test]
    fn expr_count_limit_on_push_and_decode() {
        let mut r = NftRuleExprs::new();
        for _ in 0..NFT_RULE_MAXEXPRS {
            r.push(expr("x", vec![])).expect("push");
        }
        let e = r.push(expr("x", vec![])).expect_err("over");
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        assert_eq!(r.len(), NFT_RULE_MAXEXPRS);
        assert_eq!(decode_msg(&encode(&r)).expect("decode"), r);

        let mut b = new_builder();
        b.put_nested(NFTA_RULE_EXPRESSIONS, |b| {
            for _ in 0..=NFT_RULE_MAXEXPRS {
                expr("x", vec![]).put_into(b)?;
            }
            Ok(())
        })
        .expect("put");
        let e = decode_msg(&b.finish().expect("finish")).expect_err("over");
        assert_eq!(e.code(), NetErrorCode::DataLoss);
    }

    #[test]
    fn attrs_total_size_limit_on_construction() {
        // 4 バイト属性 1 件 = 8 バイト。上限ちょうどは受理、超過は拒否。
        let max_n = MAX_EXPR_ATTRS_ENCODED_LEN / 8;
        let mk = |n: usize| -> Vec<NftExprAttr> {
            (0..n)
                .map(|_| NftExprAttr::u32_be(1, 0).expect("attr"))
                .collect()
        };
        assert!(NftExpr::new(name("x"), mk(max_n)).is_ok());
        let e = NftExpr::new(name("x"), mk(max_n + 1)).expect_err("too large");
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        let e = NftExprAttr::nested(1, mk(max_n + 1)).expect_err("too large");
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
    }

    #[test]
    fn u16_overflow_rolls_back_builder() {
        let big = || expr("x", vec![NftExprAttr::bytes(1, vec![0; 30000]).expect("a")]);
        let r = rule(vec![big(), big(), big()]);
        let mut b = new_builder();
        let before = new_builder().finish().expect("finish").len();
        let e = r.put_into(&mut b).expect_err("overflow");
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        assert_eq!(b.finish().expect("finish").len(), before);
    }

    fn decode_built(
        f: impl FnOnce(&mut NlMsgBuilder) -> Result<(), NetError>,
    ) -> Result<NftRuleExprs, NetError> {
        let mut b = new_builder();
        f(&mut b).expect("build");
        decode_msg(&b.finish().expect("finish"))
    }

    fn elem_of(
        f: impl FnOnce(&mut NlMsgBuilder) -> Result<(), NetError>,
    ) -> Result<NftRuleExprs, NetError> {
        decode_built(|b| b.put_nested(NFTA_RULE_EXPRESSIONS, |b| b.put_nested(NFTA_LIST_ELEM, f)))
    }

    fn assert_data_loss(r: Result<NftRuleExprs, NetError>) {
        assert_eq!(r.expect_err("reject").code(), NetErrorCode::DataLoss);
    }

    fn nest(b: &mut NlMsgBuilder, n: usize) -> Result<(), NetError> {
        if n == 0 {
            return Ok(());
        }
        b.put_nested(1, |b| nest(b, n - 1))
    }

    #[test]
    fn malformed_input_is_rejected() {
        // NAME 欠落
        assert_data_loss(elem_of(|b| b.put_nested(NFTA_EXPR_DATA, |_| Ok(()))));
        // NAME 重複
        assert_data_loss(elem_of(|b| {
            b.put_attr(NFTA_EXPR_NAME, b"a\0")?;
            b.put_attr(NFTA_EXPR_NAME, b"b\0")
        }));
        // DATA 重複
        assert_data_loss(elem_of(|b| {
            b.put_attr(NFTA_EXPR_NAME, b"a\0")?;
            b.put_nested(NFTA_EXPR_DATA, |_| Ok(()))?;
            b.put_nested(NFTA_EXPR_DATA, |_| Ok(()))
        }));
        // 未知属性
        assert_data_loss(elem_of(|b| {
            b.put_attr(NFTA_EXPR_NAME, b"a\0")?;
            b.put_attr(9, &[])
        }));
        // 不正な名前
        assert_data_loss(elem_of(|b| b.put_attr(NFTA_EXPR_NAME, b"A-b\0")));
        assert_data_loss(elem_of(|b| b.put_attr(NFTA_EXPR_NAME, b"a\0\0")));
        // NUL 終端なし
        assert_data_loss(elem_of(|b| b.put_attr(NFTA_EXPR_NAME, b"a")));
        assert_data_loss(elem_of(|b| b.put_attr(NFTA_EXPR_NAME, &[0xff, 0])));
        // LIST_ELEM が空（NAME 欠落）
        assert_data_loss(decode_built(|b| {
            b.put_nested(NFTA_RULE_EXPRESSIONS, |b| b.put_attr(NFTA_LIST_ELEM, &[]))
        }));
        // 子が LIST_ELEM 以外
        assert_data_loss(decode_built(|b| {
            b.put_nested(NFTA_RULE_EXPRESSIONS, |b| b.put_nested(7, |_| Ok(())))
        }));
        // 外側属性の種別違い
        assert_data_loss(decode_built(|b| {
            b.put_nested(NFTA_RULE_EXPRESSIONS + 1, |_| Ok(()))
        }));
        // NLA_F_NET_BYTEORDER 付き
        assert_data_loss(elem_of(|b| {
            b.put_attr(NFTA_EXPR_NAME, b"a\0")?;
            b.put_nested(NFTA_EXPR_DATA, |b| {
                b.put_attr_with_flags(1, NLA_F_NET_BYTEORDER, &[0; 4])
            })
        }));
        // 深さ超過
        assert_data_loss(elem_of(|b| {
            b.put_attr(NFTA_EXPR_NAME, b"a\0")?;
            b.put_nested(NFTA_EXPR_DATA, |b| nest(b, MAX_EXPR_NEST_DEPTH + 1))
        }));
        let ok = elem_of(|b| {
            b.put_attr(NFTA_EXPR_NAME, b"a\0")?;
            b.put_nested(NFTA_EXPR_DATA, |b| nest(b, MAX_EXPR_NEST_DEPTH))
        });
        assert_eq!(ok.expect("max depth ok").len(), 1);
    }

    /// 印の有無を選んで組む 1 属性（ビルダーは入れ子に必ず印を付けるため、手で組む）。
    fn raw_attr(ty: u16, payload: &[u8]) -> Vec<u8> {
        let mut v = u16ne(4 + payload.len() as u16).to_vec();
        v.extend_from_slice(&u16ne(ty));
        v.extend_from_slice(payload);
        v.resize(v.len().next_multiple_of(4), 0);
        v
    }

    /// NET-3・SEC-1・#6050: 入れ子であるべき属性が子の列として読めなければ、印の有無によらず `DataLoss`。
    #[test]
    fn sec1_broken_nested_attrs_are_rejected() {
        let decode = |bytes: &[u8]| {
            NftRuleExprs::decode(AttrIter::new(bytes).next().expect("one").expect("attr"))
        };
        for flag in [0, NLA_F_NESTED] {
            let rule_of = |p: &[u8]| raw_attr(NFTA_RULE_EXPRESSIONS | flag, p);
            let elem = |p: &[u8]| rule_of(&raw_attr(NFTA_LIST_ELEM | flag, p));
            let data = |p: &[u8]| raw_attr(NFTA_EXPR_DATA | flag, p);
            // 端数・ヘッダ未満の長さ・残りを超える長さ・生の値（IPv4 アドレス）
            let broken: [&[u8]; 4] = [&[1, 2], &[3, 0, 1, 0], &[9, 0, 1, 0], &[10, 232, 0, 2]];
            for bad in broken {
                assert_data_loss(decode(&rule_of(bad)));
                assert_data_loss(decode(&elem(bad)));
                let name = raw_attr(NFTA_EXPR_NAME, b"masq\0");
                assert_data_loss(decode(&elem(&[name, data(bad)].concat())));
                for (name, ty) in [
                    (&b"cmp\0"[..], NFTA_CMP_DATA),
                    (b"immediate\0", NFTA_IMMEDIATE_DATA),
                    (b"bitwise\0", NFTA_BITWISE_MASK),
                    (b"bitwise\0", NFTA_BITWISE_XOR),
                ] {
                    let name = raw_attr(NFTA_EXPR_NAME, name);
                    let data = data(&raw_attr(ty | flag, bad));
                    assert_data_loss(decode(&elem(&[&name[..], &data].concat())));
                    // NAME が DATA の後でも入れ子として読む。
                    assert_data_loss(decode(&elem(&[&data[..], &name].concat())));
                }
            }
        }
    }

    /// 切り詰めた入力でも panic せず Ok / Err を返す。
    #[test]
    fn truncated_prefixes_never_panic() {
        let r = rule(vec![
            expr("payload", vec![deep(2)]),
            expr("masq", vec![NftExprAttr::u32_be(1, 1).expect("a")]),
        ]);
        let bytes = encode(&r);
        let body = bytes.get(16 + NFGENMSG_LEN..).expect("body");
        for n in 0..=body.len() {
            let prefix = body.get(..n).expect("prefix");
            if let Some(Ok(attr)) = AttrIter::new(prefix).next() {
                let _ = NftRuleExprs::decode(attr);
            }
        }
    }

    /// NET-1・NET-11: masquerade の形（saddr のマスク照合 + 出口 interface 名の否定 + masq）が往復する。
    #[test]
    fn masquerade_shaped_rule_roundtrips() {
        let reg = NftRegister::REG_1;
        let payload = NftPayload::ipv4_saddr(reg).expect("payload");
        let bitwise = NftBitwise::and_mask(
            reg,
            NftDataValue::new(&[0xff, 0xff, 0xff, 0x00]).expect("m"),
        )
        .expect("bitwise");
        let net = NftCmp::eq(reg, NftDataValue::new(&[10, 88, 0, 0]).expect("n")).expect("cmp");
        let meta = NftMeta::load(NftMetaKey::OifName, reg).expect("meta");
        let mut ifname = [0u8; 16];
        ifname[..7].copy_from_slice(b"br-test");
        let not_bridge = NftCmp::new(
            reg,
            NftCmpOp::Neq,
            NftDataValue::new(&ifname).expect("ifname"),
        )
        .expect("cmp");
        let masq = NftMasq::new();
        let r = rule(vec![
            payload.to_expr().expect("e"),
            bitwise.to_expr().expect("e"),
            net.to_expr().expect("e"),
            meta.to_expr().expect("e"),
            not_bridge.to_expr().expect("e"),
            masq.to_expr().expect("e"),
        ]);
        let back = decode_msg(&encode(&r)).expect("decode");
        let exprs = back.exprs();
        assert_eq!(exprs.len(), 6);
        assert_eq!(NftPayload::from_expr(&exprs[0]).expect("p"), payload);
        assert_eq!(NftBitwise::from_expr(&exprs[1]).expect("b"), bitwise);
        assert_eq!(NftCmp::from_expr(&exprs[2]).expect("c"), net);
        assert_eq!(NftMeta::from_expr(&exprs[3]).expect("m"), meta);
        assert_eq!(NftCmp::from_expr(&exprs[4]).expect("c"), not_bridge);
        assert_eq!(NftMasq::from_expr(&exprs[5]).expect("q"), masq);
    }

    /// NET-1・NET-11・#6050: 実カーネル（Linux 7.2 aarch64）が返す masquerade の `NFTA_RULE_EXPRESSIONS`。
    /// 入れ子に `NLA_F_NESTED` が無く、masq の `NFTA_EXPR_DATA` は空。印つきに組み直したものと同じ値に読める。
    #[test]
    fn net1_kernel_masquerade_without_nested_flags_is_decoded() {
        let bytes = b"\
        \x20\x01\x04\0\
        4\0\x01\0\x0c\0\x01\0payload\0\x24\0\x02\0\x08\0\x01\0\0\0\0\x01\x08\0\x02\0\0\0\0\x01\x08\0\x03\0\0\0\0\x0c\x08\0\x04\0\0\0\0\x04\
        L\0\x01\0\x0c\0\x01\0bitwise\0\x3c\0\x02\0\x08\0\x01\0\0\0\0\x01\x08\0\x02\0\0\0\0\x01\x08\0\x03\0\0\0\0\x04\x08\0\x06\0\0\0\0\0\x0c\0\x04\0\x08\0\x01\0\xff\xff\xff\0\x0c\0\x05\0\x08\0\x01\0\0\0\0\0\
        \x2c\0\x01\0\x08\0\x01\0cmp\0\x20\0\x02\0\x08\0\x01\0\0\0\0\x01\x08\0\x02\0\0\0\0\0\x0c\0\x03\0\x08\0\x01\0\x0a\xe8\0\0\
        \x24\0\x01\0\x09\0\x01\0meta\0\0\0\0\x14\0\x02\0\x08\0\x02\0\0\0\0\x07\x08\0\x01\0\0\0\0\x01\
        8\0\x01\0\x08\0\x01\0cmp\0\x2c\0\x02\0\x08\0\x01\0\0\0\0\x01\x08\0\x02\0\0\0\0\x01\x18\0\x03\0\x14\0\x01\0fcbr8349602a799\0\
        \x14\0\x01\0\x09\0\x01\0masq\0\0\0\0\x04\0\x02\0";
        let attr = AttrIter::new(bytes).next().expect("one").expect("attr");
        assert!(!attr.is_nested());
        let r = NftRuleExprs::decode(attr).expect("decode");
        let names: Vec<_> = r.exprs().iter().map(|e| e.name().as_str()).collect();
        assert_eq!(names, ["payload", "bitwise", "cmp", "meta", "cmp", "masq"]);
        let reg = NftRegister::REG_1;
        let value = |b: &[u8]| NftDataValue::new(b).expect("value");
        assert_eq!(
            NftBitwise::from_expr(&r.exprs()[1]).expect("bitwise"),
            NftBitwise::and_mask(reg, value(&[255, 255, 255, 0])).expect("mask")
        );
        assert_eq!(
            NftCmp::from_expr(&r.exprs()[2]).expect("cmp"),
            NftCmp::eq(reg, value(&[10, 232, 0, 0])).expect("net")
        );
        assert_eq!(
            NftCmp::from_expr(&r.exprs()[4]).expect("cmp"),
            NftCmp::new(reg, NftCmpOp::Neq, value(b"fcbr8349602a799\0")).expect("ifname")
        );
        assert!(r.exprs()[5].data().is_empty());
        assert_eq!(decode_msg(&encode(&r)).expect("flagged"), r);
    }

    /// NET-5・SEC-1: `@ll,48,64 <MAC と型> accept`・`drop`・`jump d` を実カーネル（Linux 7.2 aarch64）が返す
    /// `NFTA_RULE_EXPRESSIONS`。判定も印なしの入れ子で返る。accept・drop は組み立てた式と等しく、jump は拒否する。
    /// 式の並びは `nft --debug=netlink`（1.1.3）の表示と同じ。
    #[test]
    fn net5_kernel_link_layer_rule_with_verdict_is_decoded() {
        const MATCH: &[u8] = b"\
        4\0\x01\0\x0c\0\x01\0payload\0\x24\0\x02\0\x08\0\x01\0\0\0\0\x01\x08\0\x02\0\0\0\0\0\x08\0\x03\0\0\0\0\x06\x08\0\x04\0\0\0\0\x08\
        0\0\x01\0\x08\0\x01\0cmp\0\x24\0\x02\0\x08\0\x01\0\0\0\0\x01\x08\0\x02\0\0\0\0\0\x10\0\x03\0\x0c\0\x01\0\x02\x42\x0a\x59\0\x02\x08\0";
        const JUMP: &[u8] = b"\x3c\0\x04\0\
        8\0\x01\0\x0e\0\x01\0immediate\0\0\0\x24\0\x02\0\x08\0\x01\0\0\0\0\0\x18\0\x02\0\x14\0\x02\0\x08\0\x01\0\xff\xff\xff\xfd\x06\0\x02\0d\0\0\0";
        let decode = |bytes: &[u8]| {
            NftRuleExprs::decode(AttrIter::new(bytes).next().expect("one").expect("attr"))
                .expect("decode")
        };
        let reg = NftRegister::REG_1;
        for (code, verdict) in [(0u8, NftVerdict::Drop), (1, NftVerdict::Accept)] {
            let tail = b"0\0\x01\0\x0e\0\x01\0immediate\0\0\0\x1c\0\x02\0\x08\0\x01\0\0\0\0\0\x10\0\x02\0\x0c\0\x02\0\x08\0\x01\0\0\0\0";
            let kernel = decode(&[b"\x98\0\x04\0", MATCH, tail, &[code]].concat());
            let value = NftDataValue::new(&[0x02, 0x42, 0x0a, 0x59, 0, 2, 8, 0]).expect("value");
            let built = rule(vec![
                NftPayload::load(PayloadBase::LinkLayer, 6, 8, reg)
                    .and_then(|p| p.to_expr())
                    .expect("payload"),
                NftCmp::eq(reg, value)
                    .and_then(|c| c.to_expr())
                    .expect("cmp"),
                verdict.to_expr().expect("verdict"),
            ]);
            assert_eq!(kernel, built);
            assert_eq!(decode_msg(&encode(&built)).expect("flagged"), built);
            assert_eq!(
                NftVerdict::from_expr(&kernel.exprs()[2]).expect("v"),
                verdict
            );
        }
        let jump = decode(JUMP);
        let e = NftVerdict::from_expr(&jump.exprs()[0]).expect_err("jump");
        assert_eq!(e.code(), NetErrorCode::DataLoss);
    }
}

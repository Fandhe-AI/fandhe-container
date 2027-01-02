//! nf_tables の `NEWTABLE` / `NEWCHAIN` / `DELTABLE` メッセージの組み立て
//! （TASK-137.2・NET-11・REPAIR-2・MS-8・#305）。
//!
//! 専用テーブルとチェインの作成・削除を、`nft` コマンドや汎用 crate に頼らず `NlMsgBuilder` で
//! 組み立てる OS 非依存のコーデック。ソケット・`unsafe` は持たない。
//!
//! # 呼び出し元
//!
//! 呼び出し側は `NftBatch::push_with(|seq| msg.build(seq))` で各メッセージを BEGIN / END の間へ積む。
//! `build` は `NLM_F_REQUEST | NLM_F_ACK` を付与するため、バッチ側の検証（REQUEST・ACK 必須）を通る。
//! 送信と ACK 判定は `socket` / `ack`（TASK-137.3）、実機結合は `tests/nftables_batch_privileged.rs`（TASK-137.4）が担当する。
//!
//! # ワイヤーレイアウト
//!
//! 文字列属性は NUL 終端付き（libnftnl の `mnl_attr_put_strz` と同じ）。
//! nlmsghdr と rtattr ヘッダはネイティブ順だが、nf_tables の u32 属性（HOOKNUM・PRIORITY）は
//! `__be32` で載せる（`NLA_F_NET_BYTEORDER` は付けない。libnftnl と同じ）。
//!
//! ```text
//! nfgenmsg: family = テーブルの NFPROTO_*, version = 0, res_id = 0
//! NEWTABLE: nfgenmsg | NFTA_TABLE_NAME = "name\0"
//! DELTABLE: nfgenmsg | NFTA_TABLE_NAME = "name\0"
//! NEWCHAIN (regular): nfgenmsg | NFTA_CHAIN_TABLE = "t\0" | NFTA_CHAIN_NAME = "c\0"
//! NEWCHAIN (base):    nfgenmsg | NFTA_CHAIN_TABLE | NFTA_CHAIN_NAME
//!                     | NFTA_CHAIN_HOOK (nested) { NFTA_HOOK_HOOKNUM = be32, NFTA_HOOK_PRIORITY = be32 }
//!                     | NFTA_CHAIN_TYPE = "nat\0"
//! NEWCHAIN (netdev ingress): base と同じ並びで、HOOK の末尾に NFTA_HOOK_DEV = "dev\0"、
//!                     HOOK と TYPE の間に NFTA_CHAIN_POLICY = be32 を足す
//! ```
//!
//! # 信頼境界
//!
//! テーブル名・チェイン名は [`NftName`] で長さと文字集合を検証してから載せる（REPAIR-2）。
//! `NFPROTO_UNSPEC`・`NLM_F_REPLACE`（kernel が `EOPNOTSUPP`）・口（device）の無い ingress の chain・
//! 扱わない family の base chain は型で表現できないか `InvalidArgument` で拒否する（fail-closed）。エラーメッセージに入力値は載せない。
//!
//! # 未実装範囲（REPAIR-3。実装済みを装わない）
//!
//! - `NFTA_TABLE_FLAGS`（dormant / owner）、inet / ip / ip6 の `NFTA_CHAIN_POLICY`（書き込み）、`NFTA_CHAIN_FLAGS` / `HANDLE`、チェインの handle 指定の削除
//! - `DELCHAIN`・GETTABLE / GETCHAIN / GETRULE 以外の GET 系・`NFT_MSG_DESTROYTABLE`
//!   （テーブルの dump 要求は [`TableDump`]・[`decode_table_name`]、ルールは `nftables_rules`（TASK-138）で実装済み。NET-3）
//! - ARP / Bridge の base chain、netdev の egress hook と 2 つ以上の口の指定、inet の ingress hook
//! - netdev の ingress の chain（[`ChainCreate::netdev_ingress`]）を作る側の配線（NET-5・SEC-1。network-wiring.md D18）
//!
//! chain の読み取りは `NFT_MSG_GETCHAIN` の応答の policy・hook・優先度・口だけを復号する
//! （[`ChainGet`]・[`ChainInfo`]・[`DumpedChain`]。TASK-148.1・NET-10・NET-5）。

use super::{
    NFNL_SUBSYS_NFTABLES, NFPROTO_ARP, NFPROTO_BRIDGE, NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6,
    NFPROTO_NETDEV, NfGenMsg, nfnl_msg_type,
};
use crate::error::{NetError, NetErrorCode};
use crate::netlink::{NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST, NlMsgBuilder};
use crate::netlink_route::IfName;

/// テーブル作成（`linux/netfilter/nf_tables.h` の `NFT_MSG_NEWTABLE`）。
pub const NFT_MSG_NEWTABLE: u8 = 0;
/// テーブル照会（`NFT_MSG_GETTABLE`）。
pub const NFT_MSG_GETTABLE: u8 = 1;
/// テーブル削除（`NFT_MSG_DELTABLE`）。
pub const NFT_MSG_DELTABLE: u8 = 2;
/// チェイン作成（`NFT_MSG_NEWCHAIN`）。
pub const NFT_MSG_NEWCHAIN: u8 = 3;
/// チェイン照会（`NFT_MSG_GETCHAIN`）。
pub const NFT_MSG_GETCHAIN: u8 = 4;
/// テーブル名属性（`NFTA_TABLE_NAME`）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFTA_TABLE_NAME: u16 = 1;
/// テーブルのフラグ（`NFTA_TABLE_FLAGS`。`__be32`）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。linux-libc-dev 6.1.180-1 の uapi で値を確認。libc 0.2.189 に無い）
pub const NFTA_TABLE_FLAGS: u16 = 2;
/// テーブルのハンドル属性（`NFTA_TABLE_HANDLE`。`__be64`。カーネルが採番し再利用されない）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFTA_TABLE_HANDLE: u16 = 4;
/// テーブルのユーザーデータ属性（`NFTA_TABLE_USERDATA`。最大 `NFT_USERDATA_MAXLEN` バイト）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFTA_TABLE_USERDATA: u16 = 6;
/// ユーザーデータの最大長（`NFT_USERDATA_MAXLEN`）。
pub const NFT_USERDATA_MAXLEN: usize = 256;
/// チェインの所属テーブル名属性（`NFTA_CHAIN_TABLE`）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFTA_CHAIN_TABLE: u16 = 1;
/// チェイン名属性（`NFTA_CHAIN_NAME`）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFTA_CHAIN_NAME: u16 = 3;
/// base chain の policy 属性（`NFTA_CHAIN_POLICY`。`__be32` の `NF_DROP` / `NF_ACCEPT`）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFTA_CHAIN_POLICY: u16 = 5;
/// policy 値 drop（`linux/netfilter.h` の `NF_DROP`）。
pub const NF_DROP: u32 = 0;
/// policy 値 accept（`NF_ACCEPT`）。
pub const NF_ACCEPT: u32 = 1;
/// base chain の hook 指定（ネスト。`NFTA_CHAIN_HOOK`）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFTA_CHAIN_HOOK: u16 = 4;
/// チェイン種別属性（`NFTA_CHAIN_TYPE`）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFTA_CHAIN_TYPE: u16 = 7;
/// hook 番号（`NFTA_HOOK_HOOKNUM`。`__be32`）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFTA_HOOK_HOOKNUM: u16 = 1;
/// hook 優先度（`NFTA_HOOK_PRIORITY`。`__be32` 上の符号付き値）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFTA_HOOK_PRIORITY: u16 = 2;
/// 作成のときに口を 1 つ指す属性（`NFTA_HOOK_DEV`。NUL 終端の名前）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFTA_HOOK_DEV: u16 = 3;
/// 口の一覧（ネスト。`NFTA_HOOK_DEVS`）。応答では口が 0 個でも付く。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFTA_HOOK_DEVS: u16 = 4;
/// `NFTA_HOOK_DEVS` の中の口の名前（`NFTA_DEVICE_NAME`）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFTA_DEVICE_NAME: u16 = 1;
/// netdev family の ingress hook（`linux/netfilter.h` の `NF_NETDEV_INGRESS`）。
pub const NF_NETDEV_INGRESS: u32 = 0;
/// 名前の最大長（NUL を含む。`NFT_NAME_MAXLEN`）。
pub const NFT_NAME_MAXLEN: usize = 256;
/// filter の標準優先度（`NF_IP_PRI_FILTER`。`linux/netfilter_ipv4.h`）。
pub const NF_IP_PRI_FILTER: i32 = 0;
/// DNAT の標準優先度（`NF_IP_PRI_NAT_DST`）。
pub const NF_IP_PRI_NAT_DST: i32 = -100;
/// SNAT の標準優先度（`NF_IP_PRI_NAT_SRC`）。
pub const NF_IP_PRI_NAT_SRC: i32 = 100;

fn invalid(msg: impl Into<String>) -> NetError {
    NetError::new(NetErrorCode::InvalidArgument, msg)
}

/// テーブルの family。`NFPROTO_UNSPEC` は表現できない（fail-closed）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NftFamily {
    /// `NFPROTO_INET`（IPv4 / IPv6 共通）。
    Inet,
    /// `NFPROTO_IPV4`。
    Ipv4,
    /// `NFPROTO_IPV6`。
    Ipv6,
    /// `NFPROTO_ARP`。
    Arp,
    /// `NFPROTO_BRIDGE`。
    Bridge,
    /// `NFPROTO_NETDEV`。
    Netdev,
}

impl NftFamily {
    /// 対応する `NFPROTO_*` 値。
    pub const fn nfproto(self) -> u8 {
        match self {
            Self::Inet => NFPROTO_INET,
            Self::Ipv4 => NFPROTO_IPV4,
            Self::Ipv6 => NFPROTO_IPV6,
            Self::Arp => NFPROTO_ARP,
            Self::Bridge => NFPROTO_BRIDGE,
            Self::Netdev => NFPROTO_NETDEV,
        }
    }

    /// 本モジュールが base chain を組み立てられる family か（inet / ip / ip6 のみ）。
    const fn supports_base_chain(self) -> bool {
        matches!(self, Self::Inet | Self::Ipv4 | Self::Ipv6)
    }
}

/// カーネルが採番した nft テーブルのハンドル。0 は無効値で表現できない（REPAIR-2）。
///
/// ルールハンドルはテーブルごとに採番されるため、記録したルールハンドルが「記録時のテーブル」のものかを
/// 解除の前に照合する鍵として使う（テーブルが作り直されるとハンドルが変わる。NET-3・SEC-1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NftTableHandle(std::num::NonZeroU64);

impl NftTableHandle {
    /// 0 は `InvalidArgument`。
    pub fn new(handle: u64) -> Result<Self, NetError> {
        std::num::NonZeroU64::new(handle)
            .map(Self)
            .ok_or_else(|| invalid("nft table handle must be non-zero"))
    }

    /// ハンドル値。
    pub fn get(self) -> u64 {
        self.0.get()
    }
}

/// テーブル名・チェイン名。1〜255 バイト、先頭 `[A-Za-z_]`、以降 `[A-Za-z0-9_.-]`（REPAIR-2）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftName(String);

impl NftName {
    /// 検証して作る。違反は `InvalidArgument`（入力値はメッセージに載せない）。
    pub fn new(name: &str) -> Result<Self, NetError> {
        if name.is_empty() || name.len() >= NFT_NAME_MAXLEN {
            return Err(invalid("nft name length must be 1..=255 bytes"));
        }
        let mut chars = name.bytes();
        let first_ok = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_');
        let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'));
        if !first_ok || !rest_ok {
            return Err(invalid("nft name contains invalid characters"));
        }
        Ok(Self(name.to_owned()))
    }

    /// 名前の文字列表現。
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// NUL 終端付きでワイヤーに載せる。
    pub(crate) fn put_into(&self, b: &mut NlMsgBuilder, attr_type: u16) -> Result<(), NetError> {
        put_strz(b, attr_type, &self.0)
    }
}

/// 文字列属性を NUL 終端付きで載せる。
fn put_strz(b: &mut NlMsgBuilder, attr_type: u16, s: &str) -> Result<(), NetError> {
    let mut bytes = Vec::with_capacity(s.len() + 1);
    bytes.extend_from_slice(s.as_bytes());
    bytes.push(0);
    b.put_attr(attr_type, &bytes)
}

/// base chain の hook（inet / ip / ip6 共通。ingress は含めない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NfInetHook {
    /// `NF_INET_PRE_ROUTING`。
    PreRouting,
    /// `NF_INET_LOCAL_IN`。
    LocalIn,
    /// `NF_INET_FORWARD`。
    Forward,
    /// `NF_INET_LOCAL_OUT`。
    LocalOut,
    /// `NF_INET_POST_ROUTING`。
    PostRouting,
}

impl NfInetHook {
    /// `NF_INET_*` の値（`linux/netfilter.h`）。
    pub const fn value(self) -> u32 {
        match self {
            Self::PreRouting => 0,
            Self::LocalIn => 1,
            Self::Forward => 2,
            Self::LocalOut => 3,
            Self::PostRouting => 4,
        }
    }
}

/// base chain のチェイン種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainType {
    /// `"filter"`。
    Filter,
    /// `"nat"`。
    Nat,
    /// `"route"`。
    Route,
}

impl ChainType {
    /// kernel が受け付ける種別名。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Filter => "filter",
            Self::Nat => "nat",
            Self::Route => "route",
        }
    }
}

/// base chain の指定（hook・priority・種別）。組み合わせの妥当性は kernel が判定する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaseChain {
    /// チェイン種別。
    pub chain_type: ChainType,
    /// 接続先 hook。
    pub hook: NfInetHook,
    /// 優先度（小さいほど先に評価）。
    pub priority: i32,
}

/// 共通の組み立て手順。`op_flags` は操作フラグのみで、REQUEST / ACK はここで付ける。
pub(crate) fn start(
    msg: u8,
    op_flags: u16,
    family: NftFamily,
    seq: u32,
) -> Result<NlMsgBuilder, NetError> {
    let mut b = NlMsgBuilder::new(
        nfnl_msg_type(NFNL_SUBSYS_NFTABLES, msg),
        op_flags | NLM_F_REQUEST | NLM_F_ACK,
        seq,
        0,
    );
    NfGenMsg::new(family.nfproto(), 0).put_into(&mut b)?;
    Ok(b)
}

fn create_flags(exclusive: bool) -> u16 {
    if exclusive {
        NLM_F_CREATE | NLM_F_EXCL
    } else {
        NLM_F_CREATE
    }
}

/// `NFT_MSG_NEWTABLE`。既定は `nft add table` 相当（既存なら成功）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableCreate {
    family: NftFamily,
    name: NftName,
    exclusive: bool,
    userdata: Option<Vec<u8>>,
}

impl TableCreate {
    /// `NLM_F_CREATE` のみで作る。
    pub fn new(family: NftFamily, name: NftName) -> Self {
        Self {
            family,
            name,
            exclusive: false,
            userdata: None,
        }
    }

    /// 所有トークンを `NFTA_TABLE_USERDATA` として載せる（TASK-139.4）。削除時に `TableGet` の応答と
    /// 照合し、同名の別者のテーブルを巻き込まないために使う。空・`NFT_USERDATA_MAXLEN` 超は `InvalidArgument`。
    pub fn with_userdata(mut self, data: &[u8]) -> Result<Self, NetError> {
        if data.is_empty() || data.len() > NFT_USERDATA_MAXLEN {
            return Err(invalid("table userdata length is out of range"));
        }
        self.userdata = Some(data.to_vec());
        Ok(self)
    }

    fn put_attrs(&self, b: &mut NlMsgBuilder) -> Result<(), NetError> {
        self.name.put_into(b, NFTA_TABLE_NAME)?;
        if let Some(data) = &self.userdata {
            b.put_attr(NFTA_TABLE_USERDATA, data)?;
        }
        Ok(())
    }

    /// `NLM_F_EXCL` を加える（`nft create table` 相当。既存なら `EEXIST`）。
    pub fn exclusive(mut self) -> Self {
        self.exclusive = true;
        self
    }

    /// `nlmsg_type`。
    pub fn msg_type(&self) -> u16 {
        nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWTABLE)
    }

    /// 操作フラグ（REQUEST / ACK は含めない）。
    pub fn flags(&self) -> u16 {
        create_flags(self.exclusive)
    }

    /// nfgenmsg と属性を `b` へ追記する。
    pub fn encode(&self, b: &mut NlMsgBuilder) -> Result<(), NetError> {
        NfGenMsg::new(self.family.nfproto(), 0).put_into(b)?;
        self.put_attrs(b)
    }

    /// REQUEST / ACK 付きで組み立てる。`NftBatch::push_with` へそのまま渡せる。
    pub fn build(&self, seq: u32) -> Result<NlMsgBuilder, NetError> {
        let mut b = start(NFT_MSG_NEWTABLE, self.flags(), self.family, seq)?;
        self.put_attrs(&mut b)?;
        Ok(b)
    }
}

/// `NFT_MSG_DELTABLE`。専用テーブル名を指定して削除する。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableDelete {
    family: NftFamily,
    name: NftName,
    handle: Option<u64>,
}

impl TableDelete {
    /// 名前で削除対象を指定して作る。
    pub fn new(family: NftFamily, name: NftName) -> Self {
        Self {
            family,
            name,
            handle: None,
        }
    }

    /// ハンドルで削除対象を指定して作る（TASK-139.4）。ハンドルはカーネルが採番して再利用しないため、
    /// `TableGet` で所有を確認した個体だけを（確認後に同名の別テーブルへ差し替えられても）削除できる。
    /// ハンドル指定のとき名前属性は載せない（カーネルはハンドルを優先する）。
    pub fn by_handle(family: NftFamily, name: NftName, handle: u64) -> Self {
        Self {
            family,
            name,
            handle: Some(handle),
        }
    }

    fn put_attrs(&self, b: &mut NlMsgBuilder) -> Result<(), NetError> {
        match self.handle {
            Some(h) => b.put_attr(NFTA_TABLE_HANDLE, &h.to_be_bytes()),
            None => self.name.put_into(b, NFTA_TABLE_NAME),
        }
    }

    /// `nlmsg_type`。
    pub fn msg_type(&self) -> u16 {
        nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_DELTABLE)
    }

    /// 操作フラグ（なし）。
    pub fn flags(&self) -> u16 {
        0
    }

    /// nfgenmsg と属性を `b` へ追記する。
    pub fn encode(&self, b: &mut NlMsgBuilder) -> Result<(), NetError> {
        NfGenMsg::new(self.family.nfproto(), 0).put_into(b)?;
        self.put_attrs(b)
    }

    /// REQUEST / ACK 付きで組み立てる。
    pub fn build(&self, seq: u32) -> Result<NlMsgBuilder, NetError> {
        let mut b = start(NFT_MSG_DELTABLE, self.flags(), self.family, seq)?;
        self.put_attrs(&mut b)?;
        Ok(b)
    }
}

/// `NFT_MSG_GETTABLE`。テーブルの存在を読み取り専用で照会する（TASK-139.4・NET-11）。
///
/// バッチ（BEGIN / END）を使わない単発の要求で、ルールセットを変更しない。存在すれば `NFT_MSG_NEWTABLE`
/// の応答と errno 0 の ACK、無ければ `-ENOENT`（`NotFound`）が返る。bridge の消失後に、専用テーブルが
/// 削除済みかを（所有の証明なしに破壊的操作をせず）確認するために使う。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableGet {
    family: NftFamily,
    name: NftName,
}

impl TableGet {
    /// 照会対象を指定して作る。
    pub fn new(family: NftFamily, name: NftName) -> Self {
        Self { family, name }
    }

    /// `nlmsg_type`。
    pub fn msg_type(&self) -> u16 {
        nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETTABLE)
    }

    /// 操作フラグ（なし。REQUEST / ACK は送信側が付ける）。
    pub fn flags(&self) -> u16 {
        0
    }

    /// nfgenmsg と属性を `b` へ追記する。
    pub fn encode(&self, b: &mut NlMsgBuilder) -> Result<(), NetError> {
        NfGenMsg::new(self.family.nfproto(), 0).put_into(b)?;
        self.name.put_into(b, NFTA_TABLE_NAME)
    }
}

/// `NFT_MSG_GETTABLE` の dump 要求。family のテーブルを全件列挙する（NET-3）。
///
/// 公開の前に、他の状態ルートが作った `fandhe_net_*` テーブルを見つけるために使う
/// （`network::listener_dump`）。読み取り専用でルールセットを変更しない。`NLM_F_DUMP` は送信側
/// （`NetlinkNetfilterSocket::dump_table_names`）が足す。応答は `NFT_MSG_NEWTABLE` がテーブル数だけ
/// 並び、`NLMSG_DONE` で終わる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableDump {
    family: NftFamily,
}

impl TableDump {
    /// 列挙する family を指定して作る。
    pub fn new(family: NftFamily) -> Self {
        Self { family }
    }

    /// `nlmsg_type`。
    pub fn msg_type(&self) -> u16 {
        nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETTABLE)
    }

    /// 操作フラグ（なし。REQUEST / ACK / DUMP は送信側が付ける）。
    pub fn flags(&self) -> u16 {
        0
    }

    /// nfgenmsg を `b` へ追記する（属性なし）。
    pub fn encode(&self, b: &mut NlMsgBuilder) -> Result<(), NetError> {
        NfGenMsg::new(self.family.nfproto(), 0).put_into(b)
    }
}

/// `NFT_MSG_GETTABLE` dump の応答 1 件（`NFT_MSG_NEWTABLE`）から `NFTA_TABLE_NAME` を取り出す
/// （NET-3）。
///
/// カーネル応答は外部入力。短い・属性が壊れている・名前が無い／重複・NUL 終端でない・
/// 接頭辞 `prefix` に一致する名前が [`NftName`] の検証を通らないものは `DataLoss`。接頭辞に一致しない
/// 他者のテーブルは名前を検証せず `Ok(None)`（読み飛ばし）。family が要求した値と異なるものも `DataLoss`。
/// エラーメッセージに名前の値は載せない。
pub fn decode_table_name(
    payload: &[u8],
    family: NftFamily,
    prefix: &str,
) -> Result<Option<NftName>, NetError> {
    decode_name_attr(payload, family, NFTA_TABLE_NAME, prefix)
}

/// dump の応答 1 件から、名前の属性 `name_attr` を取り出す。検証は [`decode_table_name`] と同じ。
pub(super) fn decode_name_attr(
    payload: &[u8],
    family: NftFamily,
    name_attr: u16,
    prefix: &str,
) -> Result<Option<NftName>, NetError> {
    let loss = |m: &'static str| NetError::new(NetErrorCode::DataLoss, m);
    let head = NfGenMsg::decode(payload)?;
    if head.family() != family.nfproto() {
        return Err(loss("dump reply has an unexpected family"));
    }
    let attrs = payload
        .get(NFGENMSG_LEN..)
        .ok_or_else(|| loss("dump reply is shorter than nfgenmsg"))?;
    let mut found: Option<Option<NftName>> = None;
    for attr in crate::netlink::AttrIter::new(attrs) {
        let attr = attr?;
        if attr.attr_type() != name_attr {
            continue;
        }
        if found.is_some() {
            return Err(loss("duplicate name attribute"));
        }
        if attr.is_nested() || attr.is_net_byteorder() {
            return Err(loss("name attribute has unexpected flags"));
        }
        let bytes = match attr.payload().split_last() {
            Some((0, name)) if !name.contains(&0) => name,
            _ => return Err(loss("name is not a single NUL-terminated string")),
        };
        if !bytes.starts_with(prefix.as_bytes()) {
            // 他者のテーブル（docker・kube-proxy 等）は名前を検証せず読み飛ばす。nft の識別子は
            // `/` や先頭 `.` を許し NftName より広いため、検証すると無関係なテーブル 1 件で全公開が失敗する。
            found = Some(None);
            continue;
        }
        let text = std::str::from_utf8(bytes).map_err(|_| loss("name is not valid text"))?;
        found = Some(Some(
            NftName::new(text).map_err(|_| loss("name is not a valid nft name"))?,
        ));
    }
    found.ok_or_else(|| loss("name attribute is missing"))
}

/// `NFT_MSG_GETTABLE` 応答（`NFT_MSG_NEWTABLE`）から読み取ったテーブルの識別情報（TASK-139.4）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableInfo {
    handle: Option<u64>,
    userdata: Option<Vec<u8>>,
    flags: Option<u32>,
}

impl TableInfo {
    /// カーネルが採番したハンドル（応答に無ければ `None`）。
    pub fn handle(&self) -> Option<u64> {
        self.handle
    }

    /// 作成時に載せたユーザーデータ（無ければ `None`）。
    pub fn userdata(&self) -> Option<&[u8]> {
        self.userdata.as_deref()
    }

    /// テーブルのフラグ（応答に無ければ `None`）。0 でなければ、休止（dormant。chain が働かない）などの
    /// 印が付いている（NET-5・SEC-1）。
    pub fn flags(&self) -> Option<u32> {
        self.flags
    }

    /// 応答ペイロード（nfgenmsg + 属性）を復号する。カーネル由来の外部入力として属性走査で検証し、
    /// 短い・不正な属性列は `DataLoss`。
    pub fn decode(payload: &[u8]) -> Result<Self, NetError> {
        let attrs = payload.get(NFGENMSG_LEN..).ok_or_else(|| {
            NetError::new(
                NetErrorCode::DataLoss,
                "table reply is shorter than nfgenmsg",
            )
        })?;
        let mut info = Self {
            handle: None,
            userdata: None,
            flags: None,
        };
        for attr in crate::netlink::AttrIter::new(attrs) {
            let attr = attr?;
            match attr.attr_type() {
                NFTA_TABLE_HANDLE => {
                    let raw = <[u8; 8]>::try_from(attr.payload()).map_err(|_| {
                        NetError::new(
                            NetErrorCode::DataLoss,
                            "NFTA_TABLE_HANDLE has an invalid length",
                        )
                    })?;
                    info.handle = Some(u64::from_be_bytes(raw));
                }
                NFTA_TABLE_USERDATA => info.userdata = Some(attr.payload().to_vec()),
                NFTA_TABLE_FLAGS => {
                    let flags = be32(attr.payload())
                        .map_err(|_| data_loss("NFTA_TABLE_FLAGS has an invalid length"))?;
                    info.flags = Some(flags);
                }
                _ => {}
            }
        }
        Ok(info)
    }
}

/// `NFT_MSG_GETCHAIN`。チェインの policy を読み取り専用で照会する（TASK-148.1・NET-10・NET-11）。
///
/// [`TableGet`] と同じ単発要求で、ルールセットを変更しない。ホストの `ip filter FORWARD` が
/// `policy drop` かを調べる cli の `doctor` から呼ばれる。無ければ `-ENOENT`（`NotFound`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainGet {
    family: NftFamily,
    table: NftName,
    chain: NftName,
}

impl ChainGet {
    /// 照会対象を指定して作る。
    pub fn new(family: NftFamily, table: NftName, chain: NftName) -> Self {
        Self {
            family,
            table,
            chain,
        }
    }

    /// `nlmsg_type`。
    pub fn msg_type(&self) -> u16 {
        nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETCHAIN)
    }

    /// 操作フラグ（なし。REQUEST / ACK は送信側が付ける）。
    pub fn flags(&self) -> u16 {
        0
    }

    /// nfgenmsg と属性を `b` へ追記する。
    pub fn encode(&self, b: &mut NlMsgBuilder) -> Result<(), NetError> {
        NfGenMsg::new(self.family.nfproto(), 0).put_into(b)?;
        self.table.put_into(b, NFTA_CHAIN_TABLE)?;
        self.chain.put_into(b, NFTA_CHAIN_NAME)
    }
}

/// base chain の policy（`NFTA_CHAIN_POLICY`）。未知の値を accept / drop に丸めない（fail-closed）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainPolicy {
    /// `NF_ACCEPT`。
    Accept,
    /// `NF_DROP`。
    Drop,
    /// 上記以外のカーネル値。
    Other(u32),
}

impl ChainPolicy {
    /// カーネルの policy 値から変換する。
    pub fn from_raw(v: u32) -> Self {
        match v {
            NF_ACCEPT => Self::Accept,
            NF_DROP => Self::Drop,
            other => Self::Other(other),
        }
    }
}

/// `NFT_MSG_GETCHAIN` 応答（`NFT_MSG_NEWCHAIN`）から読み取ったチェインの情報（TASK-148.1）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainInfo {
    policy: Option<ChainPolicy>,
    hook: Option<u32>,
    priority: Option<i32>,
    devices: Vec<IfName>,
}

fn data_loss(msg: &'static str) -> NetError {
    NetError::new(NetErrorCode::DataLoss, msg)
}

/// `__be32` の属性値。長さが違えば `DataLoss`。
fn be32(payload: &[u8]) -> Result<u32, NetError> {
    <[u8; 4]>::try_from(payload)
        .map(u32::from_be_bytes)
        .map_err(|_| data_loss("a chain attribute has an invalid u32 length"))
}

impl ChainInfo {
    /// base chain の policy。base chain でない（属性が無い）場合は `None`。
    pub fn policy(&self) -> Option<ChainPolicy> {
        self.policy
    }

    /// base chain の hook 番号（`NFTA_HOOK_HOOKNUM`）。hook 属性が無い場合は `None`。
    ///
    /// 値の意味は照会した family で決まる（inet・ip・ip6 は `NF_INET_*`、netdev は ingress が 0）。
    ///
    /// 同名のチェインでも別 hook の base chain でありうるため、policy を転送経路のものとして
    /// 扱う側（cli の `doctor`。NET-10）はこの値が `NfInetHook::Forward` と一致することを確認する。
    pub fn hook(&self) -> Option<u32> {
        self.hook
    }

    /// base chain の優先度（`NFTA_HOOK_PRIORITY`）。hook 属性が無い場合は `None`。
    pub fn priority(&self) -> Option<i32> {
        self.priority
    }

    /// chain に書かれた口の名前（`NFTA_HOOK_DEVS`）。口を持たない chain では空。
    ///
    /// 名前があっても、その口に付いているとは限らない（v6.16 以降は口が消えても名前が残る）。
    /// 付いていることの証明に使わない（NET-5・SEC-1。network-wiring.md D18）。
    pub fn devices(&self) -> &[IfName] {
        &self.devices
    }

    /// 応答ペイロード（nfgenmsg + 属性）を復号する。カーネル由来の外部入力として属性走査で検証し、
    /// 短い・不正な属性列は `DataLoss`。名前以外の形の口（前方一致など）も、読み落とさず `DataLoss`。
    pub fn decode(payload: &[u8]) -> Result<Self, NetError> {
        let attrs = payload
            .get(NFGENMSG_LEN..)
            .ok_or_else(|| data_loss("chain reply is shorter than nfgenmsg"))?;
        let mut info = Self {
            policy: None,
            hook: None,
            priority: None,
            devices: Vec::new(),
        };
        for attr in crate::netlink::AttrIter::new(attrs) {
            let attr = attr?;
            match attr.attr_type() {
                NFTA_CHAIN_HOOK => {
                    for child in attr.nested() {
                        let child = child?;
                        let raw = child.payload();
                        match child.attr_type() {
                            NFTA_HOOK_HOOKNUM => info.hook = Some(be32(raw)?),
                            NFTA_HOOK_PRIORITY => info.priority = Some(be32(raw)? as i32),
                            NFTA_HOOK_DEVS => {
                                for device in child.nested() {
                                    info.devices.push(decode_device(&device?)?);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                NFTA_CHAIN_POLICY => {
                    info.policy = Some(ChainPolicy::from_raw(be32(attr.payload())?));
                }
                _ => {}
            }
        }
        Ok(info)
    }
}

/// chain の dump の 1 件（NET-5・NET-11・SEC-1）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpedChain {
    table: NftName,
    name: NftName,
    info: ChainInfo,
}

impl DumpedChain {
    /// chain が属する表の名前。
    pub fn table(&self) -> &NftName {
        &self.table
    }

    /// chain の名前。
    pub fn name(&self) -> &NftName {
        &self.name
    }

    /// policy・hook・優先度・口。
    pub fn info(&self) -> &ChainInfo {
        &self.info
    }

    /// 応答ペイロードを復号する。表の名前が `prefix` で始まらない他者の chain は、中身を検証せず `None`。
    /// 検証は [`decode_table_name`]・[`ChainInfo::decode`] と同じで、違反は `DataLoss`。
    pub fn decode(
        payload: &[u8],
        family: NftFamily,
        prefix: &str,
    ) -> Result<Option<Self>, NetError> {
        let Some(table) = decode_name_attr(payload, family, NFTA_CHAIN_TABLE, prefix)? else {
            return Ok(None);
        };
        let name = decode_name_attr(payload, family, NFTA_CHAIN_NAME, "")?
            .ok_or_else(|| data_loss("chain name attribute is missing"))?;
        let info = ChainInfo::decode(payload)?;
        Ok(Some(Self { table, name, info }))
    }
}

/// `NFTA_HOOK_DEVS` の 1 件を口の名前として復号する。
fn decode_device(attr: &crate::netlink::Attr<'_>) -> Result<IfName, NetError> {
    if attr.attr_type() != NFTA_DEVICE_NAME {
        return Err(data_loss("NFTA_HOOK_DEVS has an unsupported device entry"));
    }
    attr.payload()
        .strip_suffix(&[0])
        .and_then(|raw| std::str::from_utf8(raw).ok())
        .and_then(|name| IfName::new(name).ok())
        .ok_or_else(|| data_loss("NFTA_DEVICE_NAME is not a valid interface name"))
}

/// nfgenmsg の長さ（family・version・res_id）。
const NFGENMSG_LEN: usize = 4;

/// `NFT_MSG_NEWCHAIN`。base chain（hook あり）と通常の chain（hook なし）を表す。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainCreate {
    family: NftFamily,
    table: NftName,
    name: NftName,
    base: Option<HookSpec>,
    exclusive: bool,
}

/// ワイヤーへ載せる hook の指定。組み合わせは [`ChainCreate`] のコンストラクタが決める。
#[derive(Debug, Clone, PartialEq, Eq)]
struct HookSpec {
    chain_type: ChainType,
    hook: u32,
    priority: i32,
    /// netdev のときだけ持つ。
    device: Option<IfName>,
    policy: Option<u32>,
}

impl ChainCreate {
    /// 通常の chain（hook なし。jump / goto 先）。
    pub fn regular(family: NftFamily, table: NftName, name: NftName) -> Self {
        Self {
            family,
            table,
            name,
            base: None,
            exclusive: false,
        }
    }

    /// base chain。family が inet / ip / ip6 以外なら `InvalidArgument`。
    pub fn base(
        family: NftFamily,
        table: NftName,
        name: NftName,
        base: BaseChain,
    ) -> Result<Self, NetError> {
        if !family.supports_base_chain() {
            return Err(invalid(
                "base chain supports only inet, ip and ip6 families",
            ));
        }
        Ok(Self {
            family,
            table,
            name,
            base: Some(HookSpec {
                chain_type: base.chain_type,
                hook: base.hook.value(),
                priority: base.priority,
                device: None,
                policy: None,
            }),
            exclusive: false,
        })
    }

    /// netdev family の、口 `device` に付ける ingress の chain（種別は filter。NET-5・NET-11・SEC-1）。
    ///
    /// - エラー: `policy` が `Other` なら `InvalidArgument`
    /// - 注意: 口が無くても作成は成功しうる。口に付いたことは呼び出し元が別に確かめる（network-wiring.md D18）
    pub fn netdev_ingress(
        table: NftName,
        name: NftName,
        device: IfName,
        priority: i32,
        policy: ChainPolicy,
    ) -> Result<Self, NetError> {
        let policy = match policy {
            ChainPolicy::Accept => NF_ACCEPT,
            ChainPolicy::Drop => NF_DROP,
            ChainPolicy::Other(_) => return Err(invalid("chain policy is unknown")),
        };
        Ok(Self {
            base: Some(HookSpec {
                chain_type: ChainType::Filter,
                hook: NF_NETDEV_INGRESS,
                priority,
                device: Some(device),
                policy: Some(policy),
            }),
            ..Self::regular(NftFamily::Netdev, table, name)
        })
    }

    /// `NLM_F_EXCL` を加える。
    pub fn exclusive(mut self) -> Self {
        self.exclusive = true;
        self
    }

    /// `nlmsg_type`。
    pub fn msg_type(&self) -> u16 {
        nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWCHAIN)
    }

    /// 操作フラグ（REQUEST / ACK は含めない）。
    pub fn flags(&self) -> u16 {
        create_flags(self.exclusive)
    }

    /// nfgenmsg と属性を `b` へ追記する。属性順は libnftnl に倣う（TABLE → NAME → HOOK → POLICY → TYPE）。
    pub fn encode(&self, b: &mut NlMsgBuilder) -> Result<(), NetError> {
        NfGenMsg::new(self.family.nfproto(), 0).put_into(b)?;
        self.put_attrs(b)
    }

    fn put_attrs(&self, b: &mut NlMsgBuilder) -> Result<(), NetError> {
        self.table.put_into(b, NFTA_CHAIN_TABLE)?;
        self.name.put_into(b, NFTA_CHAIN_NAME)?;
        if let Some(base) = &self.base {
            b.put_nested(NFTA_CHAIN_HOOK, |n| {
                n.put_attr(NFTA_HOOK_HOOKNUM, &base.hook.to_be_bytes())?;
                // 符号付き優先度は u32 のビット表現を BE で載せる。
                n.put_attr(NFTA_HOOK_PRIORITY, &(base.priority as u32).to_be_bytes())?;
                match &base.device {
                    Some(device) => put_strz(n, NFTA_HOOK_DEV, device.as_str()),
                    None => Ok(()),
                }
            })?;
            if let Some(policy) = base.policy {
                b.put_attr(NFTA_CHAIN_POLICY, &policy.to_be_bytes())?;
            }
            put_strz(b, NFTA_CHAIN_TYPE, base.chain_type.as_str())?;
        }
        Ok(())
    }

    /// REQUEST / ACK 付きで組み立てる。
    pub fn build(&self, seq: u32) -> Result<NlMsgBuilder, NetError> {
        let mut b = start(NFT_MSG_NEWCHAIN, self.flags(), self.family, seq)?;
        self.put_attrs(&mut b)?;
        Ok(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{NLM_F_REPLACE, NlMsgIter};
    use crate::nftables_batch::{NFGENMSG_LEN, NftBatch};

    fn name(s: &str) -> NftName {
        NftName::new(s).expect("valid name")
    }

    /// 復号結果: (type, flags, nfgenmsg 4B, 属性列 (type, nested, net_byteorder, payload))。
    type Decoded = (u16, u16, Vec<u8>, Vec<(u16, bool, bool, Vec<u8>)>);

    fn decode(b: NlMsgBuilder) -> Decoded {
        let bytes = b.finish().expect("finish");
        let msg = NlMsgIter::new(&bytes).next().expect("one").expect("decode");
        let h = msg.header();
        let nfg = msg
            .payload()
            .get(..NFGENMSG_LEN)
            .expect("nfgenmsg")
            .to_vec();
        let attrs = msg
            .attrs(NFGENMSG_LEN)
            .expect("attrs")
            .map(|a| {
                let a = a.expect("attr");
                (
                    a.attr_type(),
                    a.is_nested(),
                    a.is_net_byteorder(),
                    a.payload().to_vec(),
                )
            })
            .collect();
        (h.msg_type(), h.flags(), nfg, attrs)
    }

    const RA: u16 = NLM_F_REQUEST | NLM_F_ACK;

    /// NET-11: NEWTABLE は NFTA_TABLE_NAME を 1 件だけ持つ。
    #[test]
    fn net11_newtable_has_table_name() {
        let m = TableCreate::new(NftFamily::Inet, name("fandhe"));
        let (ty, fl, nfg, attrs) = decode(m.build(7).expect("build"));
        assert_eq!(ty, 0x0A00);
        assert_eq!(fl, RA | NLM_F_CREATE);
        assert_eq!(nfg, [NFPROTO_INET, 0, 0, 0]);
        assert_eq!(attrs, vec![(1, false, false, b"fandhe\0".to_vec())]);
        let (_, fl, _, _) = decode(m.exclusive().build(7).expect("build"));
        assert_eq!(fl, RA | NLM_F_CREATE | NLM_F_EXCL);
    }

    /// NET-11: 通常の chain は hook・type を持たない。
    #[test]
    fn net11_newchain_regular_has_no_hook() {
        let m = ChainCreate::regular(NftFamily::Inet, name("t"), name("c"));
        let (ty, _, _, attrs) = decode(m.build(1).expect("build"));
        assert_eq!(ty, 0x0A03);
        assert_eq!(
            attrs,
            vec![
                (1, false, false, b"t\0".to_vec()),
                (3, false, false, b"c\0".to_vec())
            ]
        );
    }

    /// NET-11・REPAIR-2: base chain は hook（BE の hooknum / priority）と type を持つ。
    #[test]
    fn net11_newchain_base_has_hook_priority_type() {
        let cases = [
            (NfInetHook::PostRouting, 100, [0, 0, 0, 4], [0, 0, 0, 0x64]),
            (
                NfInetHook::PreRouting,
                -100,
                [0, 0, 0, 0],
                [0xFF, 0xFF, 0xFF, 0x9C],
            ),
        ];
        for (hook, prio, hn, pr) in cases {
            let base = BaseChain {
                chain_type: ChainType::Nat,
                hook,
                priority: prio,
            };
            let m = ChainCreate::base(NftFamily::Inet, name("t"), name("c"), base).expect("base");
            let bytes = m.build(1).expect("build").finish().expect("finish");
            let msg = NlMsgIter::new(&bytes).next().expect("one").expect("ok");
            let attrs: Vec<_> = msg
                .attrs(NFGENMSG_LEN)
                .expect("attrs")
                .map(|a| a.expect("attr"))
                .collect();
            assert_eq!(attrs.len(), 4);
            let hook_attr = attrs.get(2).expect("hook");
            assert_eq!(hook_attr.attr_type(), 4);
            assert!(hook_attr.is_nested());
            let kids: Vec<_> = hook_attr
                .nested()
                .map(|a| {
                    let a = a.expect("child");
                    (a.attr_type(), a.is_net_byteorder(), a.payload().to_vec())
                })
                .collect();
            assert_eq!(kids, vec![(1, false, hn.to_vec()), (2, false, pr.to_vec())]);
            let ty = attrs.get(3).expect("type");
            assert_eq!((ty.attr_type(), ty.payload()), (7, &b"nat\0"[..]));
        }
    }

    /// NET-11: 既存の family の chain の作成は、バイト列が変わらない（`seq` = 7。リトルエンディアンの並び）。
    #[test]
    #[cfg(target_endian = "little")]
    fn net11_6185_existing_families_keep_their_bytes() {
        let hex = |m: ChainCreate| -> String {
            let bytes = m.build(7).expect("build").finish().expect("finish");
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        };
        let base = |family, chain_type, hook, priority| {
            let base = BaseChain {
                chain_type,
                hook,
                priority,
            };
            hex(ChainCreate::base(family, name("t"), name("c"), base).expect("base"))
        };
        assert_eq!(
            hex(ChainCreate::regular(NftFamily::Inet, name("t"), name("c"))),
            "22000000030a050407000000000000000100000006000100740000000600030063000000"
        );
        assert_eq!(
            base(
                NftFamily::Ipv4,
                ChainType::Nat,
                NfInetHook::PreRouting,
                -100
            ),
            "40000000030a05040700000000000000020000000600010074000000060003006300000014000480080001000000000008000200ffffff9c080007006e617400"
        );
        assert_eq!(
            base(NftFamily::Ipv6, ChainType::Filter, NfInetHook::Forward, 0),
            "43000000030a050407000000000000000a0000000600010074000000060003006300000014000480080001000000000208000200000000000b00070066696c7465720000"
        );
    }

    /// 属性の種類と値。
    type Pair<'a> = (u16, &'a [u8]);

    /// 属性列を `(種類, 値)` の並びにする。
    fn pairs(attrs: &[u8]) -> Vec<(u16, Vec<u8>)> {
        crate::netlink::AttrIter::new(attrs)
            .map(|a| a.expect("attr"))
            .map(|a| (a.attr_type(), a.payload().to_vec()))
            .collect()
    }

    /// NET-5・NET-11・SEC-1: ingress の chain の hook と policy の値。未知の policy は値によらず断る。
    #[test]
    fn net11_6185_netdev_ingress_accepts_only_known_policies() {
        let refused = Err(NetErrorCode::InvalidArgument);
        for (policy, want) in [
            (ChainPolicy::Drop, Ok(vec![0, 0, 0, 0])),
            (ChainPolicy::Accept, Ok(vec![0, 0, 0, 1])),
            (ChainPolicy::Other(1), refused.clone()),
            (ChainPolicy::Other(u32::MAX), refused),
        ] {
            let device = IfName::new("a").expect("device");
            let got = ChainCreate::netdev_ingress(name("t"), name("c"), device, i32::MIN, policy)
                .map_err(|e| e.code())
                .map(|m| {
                    let (_, _, _, attrs) = decode(m.build(7).expect("build"));
                    let hook = [
                        (1, vec![0; 4]),
                        (2, vec![0x80, 0, 0, 0]),
                        (3, b"a\0".to_vec()),
                    ];
                    assert_eq!(pairs(&attrs[2].3), hook);
                    attrs[3].3.clone()
                });
            assert_eq!(got, want, "{policy:?}");
        }
    }

    /// NET-5・NET-11・SEC-1: hook の属性が無ければ `None` と空。長さの違う優先度と不正な口は `DataLoss`。
    #[test]
    fn net11_6185_chain_info_hook_boundaries() {
        let none = ChainInfo::decode(&table_reply(5, |_| {})).expect("no hook");
        assert_eq!((none.hook(), none.priority()), (None, None));
        assert_eq!(none.devices(), []);

        let read = |priority: &[u8], devices: &[Pair<'_>]| {
            let reply = table_reply(5, |b| {
                b.put_nested(NFTA_CHAIN_HOOK, |h| {
                    h.put_attr(NFTA_HOOK_PRIORITY, priority)?;
                    h.put_nested(NFTA_HOOK_DEVS, |d| {
                        devices.iter().try_for_each(|(ty, v)| d.put_attr(*ty, v))
                    })
                })
                .expect("hook");
            });
            ChainInfo::decode(&reply)
                .map(|i| (i.priority(), i.devices().to_vec()))
                .map_err(|e| e.code())
        };
        let min = [0x80, 0, 0, 0];
        // 口の名前は 15 文字まで。
        let longest = IfName::new("abcdefghijklmno").expect("device");
        assert_eq!(
            read(&min, &[(1, b"abcdefghijklmno\0")]),
            Ok((Some(i32::MIN), vec![longest]))
        );
        let bad: [(&[u8], &[Pair<'_>]); 6] = [
            (&[0; 3], &[]),
            (&[0; 5], &[]),
            (&min, &[(1, b"abcdefghijklmnop\0")]),
            (&min, &[(1, b"")]),
            (&min, &[(1, b"a\0b\0")]),
            (&min, &[(1, b"a\0"), (2, b"b\0")]), // 正しい口の後の、名前以外の形。
        ];
        for (priority, devices) in bad {
            let got = read(priority, devices);
            assert_eq!(got, Err(NetErrorCode::DataLoss), "{priority:?} {devices:?}");
        }
    }

    /// NET-11: inet / ip / ip6 以外の family では base chain を拒否する。
    #[test]
    fn net11_base_chain_rejects_non_inet_family() {
        let base = BaseChain {
            chain_type: ChainType::Filter,
            hook: NfInetHook::LocalIn,
            priority: NF_IP_PRI_FILTER,
        };
        for f in [NftFamily::Arp, NftFamily::Bridge, NftFamily::Netdev] {
            let e = ChainCreate::base(f, name("t"), name("c"), base).expect_err("reject");
            assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        }
        for f in [NftFamily::Inet, NftFamily::Ipv4, NftFamily::Ipv6] {
            assert!(ChainCreate::base(f, name("t"), name("c"), base).is_ok());
        }
    }

    /// NET-11: DELTABLE は専用テーブル名のみを指定し、CREATE / EXCL / REPLACE を持たない。
    #[test]
    fn net11_deltable_targets_named_table() {
        let m = TableDelete::new(NftFamily::Inet, name("fandhe"));
        let (ty, fl, _, attrs) = decode(m.build(3).expect("build"));
        assert_eq!(ty, 0x0A02);
        assert_eq!(fl, RA);
        assert_eq!(fl & (NLM_F_CREATE | NLM_F_EXCL | NLM_F_REPLACE), 0);
        assert_eq!(attrs, vec![(1, false, false, b"fandhe\0".to_vec())]);
    }

    /// NET-11・TASK-139.4: GETTABLE は名前だけを持つ読み取り専用の照会（type 0x0A01・CREATE 等なし）。
    #[test]
    fn net11_gettable_queries_named_table() {
        let g = TableGet::new(NftFamily::Ipv4, name("fandhe"));
        let mut b = NlMsgBuilder::new(g.msg_type(), g.flags() | NLM_F_REQUEST | NLM_F_ACK, 3, 0);
        g.encode(&mut b).expect("encode");
        let (ty, fl, _, attrs) = decode(b);
        assert_eq!(ty, 0x0A01);
        assert_eq!(fl, RA);
        assert_eq!(attrs, vec![(1, false, false, b"fandhe\0".to_vec())]);
    }

    /// NET-3: GETTABLE の dump 要求は nfgenmsg（family ipv4 = 2）だけで属性を持たない
    /// （type 0x0A01。DUMP フラグは送信側が足す）。
    #[test]
    fn net3_tabledump_is_bare_nfgenmsg() {
        let d = TableDump::new(NftFamily::Ipv4);
        let mut b = NlMsgBuilder::new(d.msg_type(), d.flags() | NLM_F_REQUEST | NLM_F_ACK, 3, 0);
        d.encode(&mut b).expect("encode");
        let bytes = b.finish().expect("finish");
        let msg = crate::netlink::NlMsgIter::new(&bytes)
            .next()
            .expect("one")
            .expect("msg");
        assert_eq!(msg.header().msg_type(), 0x0A01);
        assert_eq!(msg.payload(), &[2, 0, 0, 0]);
    }

    fn table_reply(family: u8, extra: impl FnOnce(&mut NlMsgBuilder)) -> Vec<u8> {
        let mut b = NlMsgBuilder::new(0x0A00, 0, 3, 0);
        NfGenMsg::new(family, 0).put_into(&mut b).expect("nfgen");
        extra(&mut b);
        let bytes = b.finish().expect("finish");
        crate::netlink::NlMsgIter::new(&bytes)
            .next()
            .expect("one")
            .expect("msg")
            .payload()
            .to_vec()
    }

    /// NET-3: dump 応答からテーブル名を取り出し、異常はすべて DataLoss（名前の値は載せない）。
    #[test]
    fn net3_decode_table_name_validates_reply() {
        let ok = table_reply(2, |b| {
            b.put_attr(NFTA_TABLE_NAME, b"fandhe_net_web\0").expect("n");
            b.put_attr(NFTA_TABLE_HANDLE, &7u64.to_be_bytes())
                .expect("h");
        });
        assert_eq!(
            decode_table_name(&ok, NftFamily::Ipv4, "fandhe_net_")
                .expect("name")
                .expect("ours")
                .as_str(),
            "fandhe_net_web"
        );
        // 他者のテーブルは不正な nft 名（`/`・先頭 `.`・非 UTF-8）でも読み飛ばす。
        for foreign in [&b"a/b\0"[..], b".x\0", b"\xff\xfe\0", b"1abc\0"] {
            let r = table_reply(2, |b| {
                b.put_attr(NFTA_TABLE_NAME, foreign).expect("n");
            });
            assert_eq!(
                decode_table_name(&r, NftFamily::Ipv4, "fandhe_net_").expect("skip"),
                None
            );
        }
        // 接頭辞が一致して名前が不正なものは fail-closed のまま。
        let bad = table_reply(2, |b| {
            b.put_attr(NFTA_TABLE_NAME, b"fandhe_net_a/b\0").expect("n");
        });
        assert_eq!(
            decode_table_name(&bad, NftFamily::Ipv4, "fandhe_net_")
                .expect_err("bad")
                .code(),
            NetErrorCode::DataLoss
        );
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "family",
                table_reply(10, |b| {
                    b.put_attr(NFTA_TABLE_NAME, b"t\0").expect("n");
                }),
            ),
            ("missing", table_reply(2, |_| {})),
            (
                "no nul",
                table_reply(2, |b| {
                    b.put_attr(NFTA_TABLE_NAME, b"abc").expect("n");
                }),
            ),
            (
                "inner nul",
                table_reply(2, |b| {
                    b.put_attr(NFTA_TABLE_NAME, b"a\0b\0").expect("n");
                }),
            ),
            (
                "invalid name",
                table_reply(2, |b| {
                    b.put_attr(NFTA_TABLE_NAME, b"fandhe_net_1/\0").expect("n");
                }),
            ),
            (
                "duplicate",
                table_reply(2, |b| {
                    b.put_attr(NFTA_TABLE_NAME, b"a\0").expect("n");
                    b.put_attr(NFTA_TABLE_NAME, b"b\0").expect("n");
                }),
            ),
            ("short", vec![2, 0]),
        ];
        for (label, payload) in cases {
            let e = decode_table_name(&payload, NftFamily::Ipv4, "fandhe_net_").expect_err(label);
            assert_eq!(e.code(), NetErrorCode::DataLoss, "{label}");
        }
    }

    /// NET-11・TASK-139.4: 所有トークンは NFTA_TABLE_USERDATA(6) に載り、範囲外は拒否される。
    #[test]
    fn net11_newtable_carries_userdata() {
        let m = TableCreate::new(NftFamily::Ipv4, name("fandhe"))
            .exclusive()
            .with_userdata(b"tok")
            .expect("userdata");
        let (_, _, _, attrs) = decode(m.build(3).expect("build"));
        assert_eq!(
            attrs,
            vec![
                (1, false, false, b"fandhe\0".to_vec()),
                (6, false, false, b"tok".to_vec())
            ]
        );
        for bad in [Vec::new(), vec![b'a'; 257]] {
            let e = TableCreate::new(NftFamily::Ipv4, name("t"))
                .with_userdata(&bad)
                .expect_err("reject");
            assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        }
    }

    /// NET-11・TASK-139.4: ハンドル指定の DELTABLE は NFTA_TABLE_HANDLE(4) の __be64 だけを載せる。
    #[test]
    fn net11_deltable_by_handle_has_only_handle() {
        let m = TableDelete::by_handle(NftFamily::Ipv4, name("fandhe"), 0x0102);
        let (ty, _, _, attrs) = decode(m.build(3).expect("build"));
        assert_eq!(ty, 0x0A02);
        assert_eq!(attrs, vec![(4, false, false, vec![0, 0, 0, 0, 0, 0, 1, 2])]);
    }

    /// NET-11・TASK-139.4: GETTABLE 応答からハンドルとユーザーデータを復号し、壊れた属性は DataLoss。
    #[test]
    fn net11_table_info_decodes_reply() {
        let mut p = vec![2u8, 0, 0, 0];
        let mut put = |ty: u16, data: &[u8]| {
            p.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
            p.extend_from_slice(&ty.to_ne_bytes());
            p.extend_from_slice(data);
            while p.len() % 4 != 0 {
                p.push(0);
            }
        };
        put(1, b"fandhe\0");
        put(2, &1u32.to_be_bytes());
        put(4, &7u64.to_be_bytes());
        put(6, b"tok");
        let info = TableInfo::decode(&p).expect("decode");
        assert_eq!(info.handle(), Some(7));
        assert_eq!(info.flags(), Some(1));
        assert_eq!(info.userdata(), Some(&b"tok"[..]));

        let bare = TableInfo::decode(&[2, 0, 0, 0]).expect("bare");
        assert_eq!((bare.handle(), bare.userdata()), (None, None));
        assert_eq!(bare.flags(), None);

        let mut bad = vec![2u8, 0, 0, 0, 8, 0, 4, 0, 1, 2, 3, 4];
        assert_eq!(
            TableInfo::decode(&bad).expect_err("len").code(),
            NetErrorCode::DataLoss
        );
        bad.truncate(2);
        assert_eq!(
            TableInfo::decode(&bad).expect_err("short").code(),
            NetErrorCode::DataLoss
        );
        // NFTA_TABLE_FLAGS(2) が 4 バイトでない。表の属性だと分かる文言で断る。
        for bad in [
            vec![2u8, 0, 0, 0, 6, 0, 2, 0, 0, 1, 0, 0],
            vec![2u8, 0, 0, 0, 12, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ] {
            let e = TableInfo::decode(&bad).expect_err("flags");
            assert_eq!(e.code(), NetErrorCode::DataLoss);
            assert_eq!(e.message(), "NFTA_TABLE_FLAGS has an invalid length");
        }
    }

    /// NET-10・TASK-148.1: GETCHAIN はテーブル名とチェイン名だけを持つ読み取り専用の照会（type 0x0A04）。
    #[test]
    fn net10_getchain_queries_named_chain() {
        let g = ChainGet::new(NftFamily::Ipv4, name("filter"), name("FORWARD"));
        let mut b = NlMsgBuilder::new(g.msg_type(), g.flags() | NLM_F_REQUEST | NLM_F_ACK, 3, 0);
        g.encode(&mut b).expect("encode");
        let (ty, fl, _, attrs) = decode(b);
        assert_eq!(ty, 0x0A04);
        assert_eq!(fl, RA);
        assert_eq!(
            attrs,
            vec![
                (1, false, false, b"filter\0".to_vec()),
                (3, false, false, b"FORWARD\0".to_vec())
            ]
        );
    }

    /// NET-10・TASK-148.1: GETCHAIN 応答から policy を復号し、未知値は Other、壊れた属性は DataLoss。
    #[test]
    fn net10_chain_info_decodes_policy() {
        let reply = |policy: Option<&[u8]>| {
            let mut p = vec![2u8, 0, 0, 0];
            let mut put = |ty: u16, data: &[u8]| {
                p.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
                p.extend_from_slice(&ty.to_ne_bytes());
                p.extend_from_slice(data);
                while p.len() % 4 != 0 {
                    p.push(0);
                }
            };
            put(3, b"FORWARD\0");
            if let Some(d) = policy {
                put(5, d);
            }
            p
        };
        let pol = |v: u32| ChainInfo::decode(&reply(Some(&v.to_be_bytes()))).expect("decode");
        assert_eq!(pol(0).policy(), Some(ChainPolicy::Drop));
        assert_eq!(pol(1).policy(), Some(ChainPolicy::Accept));
        assert_eq!(pol(7).policy(), Some(ChainPolicy::Other(7)));
        assert_eq!(
            ChainInfo::decode(&reply(None)).expect("none").policy(),
            None
        );
        assert_eq!(
            ChainInfo::decode(&reply(Some(&[0, 0, 0])))
                .expect_err("len")
                .code(),
            NetErrorCode::DataLoss
        );
        assert_eq!(
            ChainInfo::decode(&[2, 0]).expect_err("short").code(),
            NetErrorCode::DataLoss
        );
    }

    /// NET-10・TASK-148.1: GETCHAIN 応答の NFTA_CHAIN_HOOK（ネスト）から hook 番号を復号する。
    #[test]
    fn net10_chain_info_decodes_hook() {
        let reply = |hook: Option<&[u8]>| {
            let mut p = vec![2u8, 0, 0, 0];
            // NFTA_CHAIN_HOOK (nested) { NFTA_HOOK_HOOKNUM = data }
            if let Some(d) = hook {
                let inner_len = (4 + d.len()) as u16;
                p.extend_from_slice(&(4 + inner_len).to_ne_bytes());
                p.extend_from_slice(&(NFTA_CHAIN_HOOK | 0x8000).to_ne_bytes());
                p.extend_from_slice(&inner_len.to_ne_bytes());
                p.extend_from_slice(&NFTA_HOOK_HOOKNUM.to_ne_bytes());
                p.extend_from_slice(d);
            }
            p
        };
        assert_eq!(
            ChainInfo::decode(&reply(Some(&2u32.to_be_bytes())))
                .expect("forward")
                .hook(),
            Some(NfInetHook::Forward.value())
        );
        assert_eq!(
            ChainInfo::decode(&reply(Some(&0u32.to_be_bytes())))
                .expect("prerouting")
                .hook(),
            Some(NfInetHook::PreRouting.value())
        );
        assert_eq!(ChainInfo::decode(&reply(None)).expect("none").hook(), None);
        assert_eq!(
            ChainInfo::decode(&reply(Some(&[0, 0, 2])))
                .expect_err("len")
                .code(),
            NetErrorCode::DataLoss
        );
    }

    /// `attrs` を並べた netdev の dump の応答。
    fn netdev_reply(attrs: &[Pair<'_>]) -> Vec<u8> {
        table_reply(5, |b| {
            let put = attrs.iter().try_for_each(|(ty, v)| b.put_attr(*ty, v));
            put.expect("attrs");
        })
    }

    /// NET-5・NET-11・SEC-1: chain の列挙の境目。他者の表は壊れていても読み飛ばし、自分の表の欠け・重複は断る。
    #[test]
    fn net11_6185_dumped_chain_boundaries() {
        const OURS: Pair<'_> = (NFTA_CHAIN_TABLE, b"ep_a\0");
        const CHAIN: Pair<'_> = (NFTA_CHAIN_NAME, b"c\0");
        const SHORT_POLICY: Pair<'_> = (NFTA_CHAIN_POLICY, &[0; 3]);
        let read = |attrs: &[Pair<'_>]| {
            DumpedChain::decode(&netdev_reply(attrs), NftFamily::Netdev, "ep_")
                .map(|c| c.map(|c| (c.table, c.name, c.info.policy)))
                .map_err(|e| e.code())
        };
        let found = (name("ep_a"), name("c"), None);
        assert_eq!(read(&[OURS, CHAIN]), Ok(Some(found)));
        let foreign = (NFTA_CHAIN_TABLE, &b"ep\0"[..]);
        assert_eq!(read(&[foreign, SHORT_POLICY]), Ok(None));
        let bad: [&[Pair<'_>]; 4] = [
            &[CHAIN],
            &[OURS],
            &[OURS, CHAIN, CHAIN],
            &[OURS, CHAIN, SHORT_POLICY],
        ];
        for attrs in bad {
            assert_eq!(read(attrs), Err(NetErrorCode::DataLoss), "{attrs:?}");
        }
    }

    /// NET-5・NET-11・SEC-1: 規則の列挙は、規則の表の名前だけを見て自分のものを選ぶ。
    #[test]
    fn net11_6185_rule_dump_table_name_boundaries() {
        use crate::nftables_rules::{NFTA_RULE_CHAIN, NFTA_RULE_TABLE};
        let read = |attrs: &[Pair<'_>]| {
            decode_name_attr(
                &netdev_reply(attrs),
                NftFamily::Netdev,
                NFTA_RULE_TABLE,
                "ep_",
            )
            .map_err(|e| e.code())
        };
        let loss = Err(NetErrorCode::DataLoss);
        let chain = (NFTA_RULE_CHAIN, &b"ep_c\0"[..]);
        let cases: [(&[Pair<'_>], _); 5] = [
            (
                &[chain, (NFTA_RULE_TABLE, b"ep_a\0")],
                Ok(Some(name("ep_a"))),
            ),
            (&[(NFTA_RULE_TABLE, b"a/b\0"), chain], Ok(None)),
            (&[chain], loss.clone()),
            (&[(NFTA_RULE_TABLE, b"ep_a/b\0")], loss.clone()),
            (&[(NFTA_RULE_TABLE, b"ep_a")], loss),
        ];
        for (attrs, want) in cases {
            assert_eq!(read(attrs), want, "{attrs:?}");
        }
    }

    /// REPAIR-2: 名前の長さ・文字集合の検証。
    #[test]
    fn repair2_nft_name_validation() {
        let long = "a".repeat(256);
        for bad in ["", long.as_str(), "a\0b", "a b", "a/b", "é", "1abc", "-a"] {
            let e = NftName::new(bad).expect_err("reject");
            assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        }
        let ok255 = "a".repeat(255);
        assert_eq!(NftName::new(&ok255).expect("255").as_str(), ok255);
        assert_eq!(
            NftName::new("fandhe_container-1.x").expect("ok").as_str(),
            "fandhe_container-1.x"
        );
    }

    /// NET-11: 4 種をバッチへ積んで seq と type が期待どおり。
    #[test]
    fn net11_messages_fit_nft_batch() {
        let base = BaseChain {
            chain_type: ChainType::Nat,
            hook: NfInetHook::PostRouting,
            priority: NF_IP_PRI_NAT_SRC,
        };
        let t = TableCreate::new(NftFamily::Inet, name("t"));
        let c1 = ChainCreate::base(NftFamily::Inet, name("t"), name("c"), base).expect("base");
        let c2 = ChainCreate::regular(NftFamily::Inet, name("t"), name("d"));
        let d = TableDelete::new(NftFamily::Inet, name("t"));
        let mut batch = NftBatch::new(10).expect("new");
        batch.push_with(|s| t.build(s)).expect("t");
        batch.push_with(|s| c1.build(s)).expect("c1");
        batch.push_with(|s| c2.build(s)).expect("c2");
        batch.push_with(|s| d.build(s)).expect("d");
        let out = batch.finish().expect("finish");
        let got: Vec<(u16, u32)> = NlMsgIter::new(out.bytes())
            .map(|m| {
                let h = m.expect("decode").header();
                (h.msg_type(), h.seq())
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (0x10, 10),
                (0x0A00, 11),
                (0x0A03, 12),
                (0x0A03, 13),
                (0x0A02, 14),
                (0x11, 15)
            ]
        );
    }

    /// NET-11: family が NFPROTO_* に写り nfgenmsg 先頭バイトへ反映される。
    #[test]
    fn net11_family_maps_to_nfproto() {
        let cases = [
            (NftFamily::Inet, 1u8),
            (NftFamily::Ipv4, 2),
            (NftFamily::Arp, 3),
            (NftFamily::Netdev, 5),
            (NftFamily::Bridge, 7),
            (NftFamily::Ipv6, 10),
        ];
        for (f, v) in cases {
            assert_eq!(f.nfproto(), v);
            let (_, _, nfg, _) = decode(TableDelete::new(f, name("t")).build(1).expect("build"));
            assert_eq!(nfg, [v, 0, 0, 0]);
        }
    }

    /// `encode` 単体でも build と同じバイト列になる。
    #[test]
    fn encode_matches_build() {
        let m = TableCreate::new(NftFamily::Ipv4, name("x"));
        let mut b = NlMsgBuilder::new(m.msg_type(), m.flags() | RA, 5, 0);
        m.encode(&mut b).expect("encode");
        assert_eq!(
            b.finish().expect("f"),
            m.build(5).expect("build").finish().expect("f")
        );
    }
}

/// nf_tables の table / chain 系定数の `libc` 照合（NET-1・MVM-4・REPAIR-12。方式は
/// `docs/design/ffi-libc-check.md`）。
///
/// 宣言と同じく Linux の試験ビルド限定。`libc` に無い `NFTA_TABLE_*`・`NFTA_CHAIN_*`・`NFTA_HOOK_*` は
/// 定義の横に出典を書いた。`NFT_NAME_MAXLEN` は `NFT_TABLE_MAXNAMELEN` / `NFT_CHAIN_MAXNAMELEN` と名前が
/// 違う対応で照合する。`NftFamily::nfproto`・`NfInetHook::value` は `const fn` の評価で照合する。
/// 対象外: 非公開の `NFGENMSG_LEN` は親の同名定義との一致のみ確かめる（`struct nfgenmsg` は `libc` に無い）。
#[cfg(all(test, target_os = "linux"))]
mod libc_abi {
    use super::{NfInetHook, NftFamily};
    use core::ffi::c_int;

    const _: () = {
        libc_const_eq!(NFT_MSG_NEWTABLE, u8, c_int);
        libc_const_eq!(NFT_MSG_GETTABLE, u8, c_int);
        libc_const_eq!(NFT_MSG_DELTABLE, u8, c_int);
        libc_const_eq!(NFT_MSG_NEWCHAIN, u8, c_int);
        libc_const_eq!(NFT_MSG_GETCHAIN, u8, c_int);
        libc_const_eq!(NFT_USERDATA_MAXLEN, usize, c_int);
        libc_const_eq!(NF_DROP, u32, c_int);
        libc_const_eq!(NF_ACCEPT, u32, c_int);
        libc_const_eq!(NF_NETDEV_INGRESS, u32, c_int);
        libc_const_eq!(NF_IP_PRI_FILTER, i32, c_int);
        libc_const_eq!(NF_IP_PRI_NAT_DST, i32, c_int);
        libc_const_eq!(NF_IP_PRI_NAT_SRC, i32, c_int);
        // 名前が違う対応（table 名・chain 名の上限はどちらも 256）。
        libc_const_eq!(
            super::NFT_NAME_MAXLEN,
            usize,
            libc::NFT_TABLE_MAXNAMELEN,
            c_int
        );
        libc_const_eq!(
            super::NFT_NAME_MAXLEN,
            usize,
            libc::NFT_CHAIN_MAXNAMELEN,
            c_int
        );
        // 非公開の重複定義が親の定義と一致していること。
        assert!(super::NFGENMSG_LEN == crate::nftables_batch::NFGENMSG_LEN);
        // const fn 経由の family / hook。
        libc_const_eq!(NftFamily::Inet.nfproto(), u8, libc::NFPROTO_INET, c_int);
        libc_const_eq!(NftFamily::Ipv4.nfproto(), u8, libc::NFPROTO_IPV4, c_int);
        libc_const_eq!(NftFamily::Ipv6.nfproto(), u8, libc::NFPROTO_IPV6, c_int);
        libc_const_eq!(NftFamily::Arp.nfproto(), u8, libc::NFPROTO_ARP, c_int);
        libc_const_eq!(NftFamily::Bridge.nfproto(), u8, libc::NFPROTO_BRIDGE, c_int);
        libc_const_eq!(NftFamily::Netdev.nfproto(), u8, libc::NFPROTO_NETDEV, c_int);
        libc_const_eq!(
            NfInetHook::PreRouting.value(),
            u32,
            libc::NF_INET_PRE_ROUTING,
            c_int
        );
        libc_const_eq!(
            NfInetHook::LocalIn.value(),
            u32,
            libc::NF_INET_LOCAL_IN,
            c_int
        );
        libc_const_eq!(
            NfInetHook::Forward.value(),
            u32,
            libc::NF_INET_FORWARD,
            c_int
        );
        libc_const_eq!(
            NfInetHook::LocalOut.value(),
            u32,
            libc::NF_INET_LOCAL_OUT,
            c_int
        );
        libc_const_eq!(
            NfInetHook::PostRouting.value(),
            u32,
            libc::NF_INET_POST_ROUTING,
            c_int
        );
    };
}

//! nfnetlink の固定ヘッダ `nfgenmsg` とバッチフレーミング（`NFNL_MSG_BATCH_BEGIN` / `END`）の
//! バイト列コーデック（TASK-137.1・NET-11・REPAIR-2・MS-8）。
//!
//! `nft` コマンドや汎用 crate に頼らず nf_tables のバッチメッセージを自前で組み立てる（NET-11）ための最下層。
//! `netlink` の `NlMsgBuilder` / `NlMsgIter` を再利用する純コーデックで、ソケット I/O・`unsafe`・OS 依存は持たない
//! （3 OS でテストされる）。
//!
//! # 呼び出し元
//! - NEWTABLE / NEWCHAIN / DELTABLE の本体メッセージ組み立て（`table_chain`。TASK-137.2）が `NfGenMsg::put_into` と
//!   `nfnl_msg_type` を使い、`NftBatch::push_with` へ積む
//! - `NETLINK_NETFILTER` ソケットでの送信と ACK 判定（`NetlinkNetfilterSocket::send_batch`。`ack`・`socket`。Linux のみ。
//!   TASK-137.3）が `NftBatchBytes` を送り、本体メッセージごとの ACK / エラーを判定する
//!
//! # ワイヤーレイアウト
//! ```text
//! nfgenmsg (4B): nfgen_family:u8 | version:u8 | res_id:u16 (ビッグエンディアン)
//! ```
//! `netlink` の他フィールドはネイティブバイトオーダーだが、`res_id` だけは **ビッグエンディアン**（`__be16`）。
//! BATCH_BEGIN / END の `res_id` は `NFNL_SUBSYS_NFTABLES` を指し、ここを誤るとカーネルが別サブシステムとして解釈する。
//! メッセージ type は `(subsystem << 8) | msg` で合成する（BATCH_BEGIN / END のみ生の 0x10 / 0x11）。
//!
//! # 信頼境界
//! デコードは境界を `get()` で検証し panic しない。バッチへ積むメッセージは、ヘッダの妥当性・seq 一致・
//! nf_tables サブシステムであることを検証し、違反は fail-closed で拒否する。
//!
//! # 未実装範囲（REPAIR-3）
//! ルール本体（NEWRULE）は `nftables_rules` が担当する（TASK-138.1・TASK-138.2）。NEWRULE の `NLM_F_ECHO` 応答からの
//! ルールハンドル取得と、echo の family・テーブル名・チェイン名の照合は `ack` が担う（NET-3・SEC-1。GETRULE dump は
//! 未実装。#2905）。`SO_SNDBUF` / `SO_RCVBUF` の調整・extended ACK も未実装（`socket` の doc）。
//! 実機前提テストは `tests/nftables_batch_privileged.rs`（TASK-137.4。AGENTS.md「実機前提テスト」）。
//! 定数値は Linux UAPI（`nfnetlink.h`・`netfilter.h`）に基づく。

#[cfg(target_os = "linux")]
mod ack;
#[cfg(target_os = "linux")]
mod socket;
mod table_chain;

#[cfg(target_os = "linux")]
pub use ack::{
    NftBatchAck, NftBatchError, NftBatchPosition, NftGenerationError, NftMessageFailure,
};
#[cfg(target_os = "linux")]
pub use socket::NetlinkNetfilterSocket;
/// NEWRULE 等、他モジュールの nf_tables メッセージが REQUEST / ACK 付きヘッダーを組み立てる共通入口。
pub(crate) use table_chain::start as start_nft_request;
pub use table_chain::*;

use std::num::NonZeroU32;

use crate::error::{NetError, NetErrorCode};
use crate::netlink::{
    AttrIter, MAX_MESSAGE_LEN, NLM_F_ACK, NLM_F_ECHO, NLM_F_REQUEST, NLMSG_HEADER_LEN,
    NlMsgBuilder, NlMsgHeader, NlMsgIter,
};
use crate::nftables_rules::{NFT_MSG_NEWRULE, rule_table_chain_attrs};

/// バッチがカーネルに適用されたかどうか（OS 非依存。`network` の判定でも使うため ack から切り出した。呼び出し側が再照会の要否を判断する材料）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NftBatchOutcome {
    /// カーネルが失敗を返した。nf_tables のバッチは all-or-nothing で、何も適用されていない。
    Aborted,
    /// 時間切れ・受信欠落・応答の破損などで、適用されたかどうか不明。状態を再照会すること。
    Unknown,
    /// 送信前に拒否または期限切れになり、カーネルへは何も送っていない。
    NotSent,
}

/// nf_tables のサブシステム ID（`NFNL_SUBSYS_NFTABLES`）。
pub const NFNL_SUBSYS_NFTABLES: u8 = 10;
/// バッチ開始（`NFNL_MSG_BATCH_BEGIN` = `NLMSG_MIN_TYPE`）。
pub const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
/// バッチ終了（`NFNL_MSG_BATCH_END`）。
pub const NFNL_MSG_BATCH_END: u16 = 0x11;
/// BATCH_BEGIN に付ける版番号の属性（`NFNL_BATCH_GENID`。`__be32`）。
pub const NFNL_BATCH_GENID: u16 = 1;
/// `NFT_MSG_NEWGEN` の版番号の属性（`NFTA_GEN_ID`。`__be32`）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 6.12 の uapi で値を確認。libc 0.2.189 に無い）
pub const NFTA_GEN_ID: u16 = 1;
/// nfnetlink バージョン 0（`NFNETLINK_V0`）。
pub const NFNETLINK_V0: u8 = 0;
/// `nfgenmsg` の固定長（バイト）。
/// （出典: `include/uapi/linux/netfilter/nfnetlink.h`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い）
pub const NFGENMSG_LEN: usize = 4;
/// BATCH_BEGIN / END 1 件の長さ（nlmsghdr 16 + nfgenmsg 4。パディングなし）。
pub(crate) const BATCH_MARKER_LEN: usize = 20;

/// プロトコルファミリ `NFPROTO_UNSPEC`。
pub const NFPROTO_UNSPEC: u8 = 0;
/// `NFPROTO_INET`。
pub const NFPROTO_INET: u8 = 1;
/// `NFPROTO_IPV4`。
pub const NFPROTO_IPV4: u8 = 2;
/// `NFPROTO_ARP`。
pub const NFPROTO_ARP: u8 = 3;
/// `NFPROTO_NETDEV`。
pub const NFPROTO_NETDEV: u8 = 5;
/// `NFPROTO_BRIDGE`。
pub const NFPROTO_BRIDGE: u8 = 7;
/// `NFPROTO_IPV6`。
pub const NFPROTO_IPV6: u8 = 10;

/// バッチ全体の上限長。暫定値で `MAX_MESSAGE_LEN`（1 MiB）を流用する（REPAIR-3）。
/// kernel 由来の値ではなく、実際に送れる長さはソケットの `SO_SNDBUF`（既定で約 212 KB。超過で
/// `EMSGSIZE` → `ResourceExhausted` / `NotSent`）に依存する。`SO_SNDBUF` の調整は未実装（#306・REPAIR-3）。
pub const MAX_BATCH_LEN: usize = MAX_MESSAGE_LEN as usize;

fn invalid(msg: impl Into<String>) -> NetError {
    NetError::new(NetErrorCode::InvalidArgument, msg)
}

fn data_loss(msg: impl Into<String>) -> NetError {
    NetError::new(NetErrorCode::DataLoss, msg)
}

/// 本モジュールが定義する `NFPROTO_*` のいずれかか。
fn is_known_nfproto(family: u8) -> bool {
    matches!(
        family,
        NFPROTO_UNSPEC
            | NFPROTO_INET
            | NFPROTO_IPV4
            | NFPROTO_ARP
            | NFPROTO_NETDEV
            | NFPROTO_BRIDGE
            | NFPROTO_IPV6
    )
}

/// サブシステム ID とサブシステム内メッセージ番号から nfnetlink の `nlmsg_type` を合成する。
pub const fn nfnl_msg_type(subsys: u8, msg: u8) -> u16 {
    ((subsys as u16) << 8) | msg as u16
}

/// `nlmsg_type` の上位 8 ビット（サブシステム ID）を取り出す。
pub const fn nfnl_subsys_id(msg_type: u16) -> u8 {
    (msg_type >> 8) as u8
}

/// nfgenmsg。フィールドは非公開で、version は `NFNETLINK_V0` 固定（REPAIR-2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NfGenMsg {
    family: u8,
    version: u8,
    res_id: u16,
}

impl NfGenMsg {
    /// version を `NFNETLINK_V0` に固定して作る。
    pub const fn new(family: u8, res_id: u16) -> Self {
        Self {
            family,
            version: NFNETLINK_V0,
            res_id,
        }
    }

    /// ワイヤー表現へ変換する。`res_id` のみビッグエンディアン。
    pub fn to_bytes(&self) -> [u8; NFGENMSG_LEN] {
        let r = self.res_id.to_be_bytes();
        [self.family, self.version, r[0], r[1]]
    }

    /// 既存の `NlMsgBuilder` へ固定ヘッダとして追記する。
    pub fn put_into(&self, b: &mut NlMsgBuilder) -> Result<(), NetError> {
        b.put_fixed(&self.to_bytes())
    }

    /// メッセージペイロード先頭から復号する。4 バイトを超える分（属性）は無視する。
    /// version は受信値を保持するだけで拒否しない。照合は呼び出し側が行う（送信側は `NftBatch::push_with`、
    /// NEWRULE の echo は ack の `feed_rule_echo`、同期点の NEWGEN は ack の `feed_barrier`）。
    pub fn decode(payload: &[u8]) -> Result<Self, NetError> {
        let head = payload.get(..NFGENMSG_LEN).ok_or_else(|| {
            data_loss(format!(
                "payload too short for nfgenmsg: {} bytes",
                payload.len()
            ))
        })?;
        match head {
            [family, version, hi, lo] => Ok(Self {
                family: *family,
                version: *version,
                res_id: u16::from_be_bytes([*hi, *lo]),
            }),
            _ => Err(data_loss("malformed nfgenmsg")),
        }
    }

    /// プロトコルファミリ。
    pub fn family(&self) -> u8 {
        self.family
    }

    /// nfnetlink バージョン。
    pub fn version(&self) -> u8 {
        self.version
    }

    /// リソース ID（バッチ制御メッセージではサブシステム ID）。
    pub fn res_id(&self) -> u16 {
        self.res_id
    }
}

/// ルールセットの版番号（`NFTA_GEN_ID`。network namespace ごとで、commit のたびに進む。NET-3・NET-11）。
///
/// カーネルは 0 を「検査しない」と解釈するため、0 は表現できない。下位 16 ビットだけの `res_id` からは作らない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NftGeneration(NonZeroU32);

impl NftGeneration {
    /// 版番号の値。
    pub fn get(self) -> u32 {
        self.0.get()
    }

    /// `NFT_MSG_NEWGEN` のペイロード（外部入力）から読み取る。
    ///
    /// 短い・version / family の不一致・`NFTA_GEN_ID` の欠落 / 重複 / 長さ不正・0 は `DataLoss`（fail-closed）。
    pub fn decode(payload: &[u8]) -> Result<Self, NetError> {
        let head = NfGenMsg::decode(payload)?;
        if head.version() != NFNETLINK_V0 || head.family() != NFPROTO_UNSPEC {
            return Err(data_loss("generation reply has an unexpected header"));
        }
        let mut found = None;
        for attr in AttrIter::new(payload.get(NFGENMSG_LEN..).unwrap_or(&[])) {
            let attr = attr?;
            if attr.attr_type() != NFTA_GEN_ID {
                continue;
            }
            if found.is_some() || attr.is_nested() || attr.is_net_byteorder() {
                return Err(data_loss("generation id is duplicated or has flags"));
            }
            let raw = <[u8; 4]>::try_from(attr.payload())
                .map_err(|_| data_loss("generation id has an invalid length"))?;
            found = Some(u32::from_be_bytes(raw));
        }
        found
            .and_then(NonZeroU32::new)
            .map(Self)
            .ok_or_else(|| data_loss("generation id is missing or zero"))
    }
}

fn encode_batch_marker(msg_type: u16, seq: u32) -> Result<Vec<u8>, NetError> {
    let mut b = NlMsgBuilder::new(msg_type, NLM_F_REQUEST, seq, 0);
    NfGenMsg::new(NFPROTO_UNSPEC, u16::from(NFNL_SUBSYS_NFTABLES)).put_into(&mut b)?;
    b.finish()
}

/// `NFNL_MSG_BATCH_BEGIN`（20 バイト）を組み立てる。
pub fn encode_batch_begin(seq: u32) -> Result<Vec<u8>, NetError> {
    encode_batch_marker(NFNL_MSG_BATCH_BEGIN, seq)
}

/// `NFNL_MSG_BATCH_END`（20 バイト）を組み立てる。
pub fn encode_batch_end(seq: u32) -> Result<Vec<u8>, NetError> {
    encode_batch_marker(NFNL_MSG_BATCH_END, seq)
}

/// BEGIN と END の間に nf_tables メッセージを積むバッチ容器。
#[derive(Debug)]
pub struct NftBatch {
    buf: Vec<u8>,
    begin_seq: u32,
    next_seq: u32,
    body_seqs: Vec<u32>,
    /// 本体ごとの echo 要求（`NLM_F_ECHO`。`body_seqs` と同じ添字）と、積んだ要求から取った照合用の期待値。
    body_echo: Vec<Option<RuleEchoExpect>>,
}

/// echo 付き NEWRULE の要求から取った、echo 応答の照合用の期待値（NET-3・SEC-1）。
///
/// 呼び出し側が別に渡す値ではなく、`NftBatch::push_with` が実際に積むバイト列から取り出す
/// （送ったものと比べる値がずれない）。フィールドは非公開で、作れるのは `push_with` だけ。
/// 保持量は積んだバイト列の部分コピーなのでバッチ長の上限で有界。名前は NUL 込みの生バイト列。
// 読み手は Linux 限定の ack だけ（他 OS では未使用になるため dead_code を許す）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuleEchoExpect {
    family: u8,
    table: Vec<u8>,
    chain: Vec<u8>,
}

#[cfg(any(target_os = "linux", test))]
impl RuleEchoExpect {
    pub(crate) fn family(&self) -> u8 {
        self.family
    }
    pub(crate) fn table(&self) -> &[u8] {
        &self.table
    }
    pub(crate) fn chain(&self) -> &[u8] {
        &self.chain
    }
}

/// 閉じたバッチ。#306 が送信と seq 照合に使う。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftBatchBytes {
    bytes: Vec<u8>,
    begin_seq: u32,
    end_seq: u32,
    body_seqs: Vec<u32>,
    body_echo: Vec<Option<RuleEchoExpect>>,
}

impl NftBatchBytes {
    /// 送信するバイト列全体。
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// BEGIN の seq。
    pub fn begin_seq(&self) -> u32 {
        self.begin_seq
    }

    /// END の seq。
    pub fn end_seq(&self) -> u32 {
        self.end_seq
    }

    /// 本体メッセージの seq（積んだ順）。
    pub fn body_seqs(&self) -> &[u32] {
        &self.body_seqs
    }

    /// `index` 番目の本体が echo 応答（`NLM_F_ECHO`。NEWRULE のルールハンドル取得）を要求しているか。
    /// 範囲外は `false`（NET-3）。
    pub fn body_echo(&self, index: usize) -> bool {
        self.body_echo.get(index).is_some_and(Option::is_some)
    }

    /// `index` 番目の本体の echo 照合用の期待値（echo 未要求・範囲外は `None`）。
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn body_echo_expect(&self, index: usize) -> Option<&RuleEchoExpect> {
        self.body_echo.get(index).and_then(Option::as_ref)
    }
}

impl NftBatch {
    /// `first_seq` の BEGIN を積んだバッチを作る。
    pub fn new(first_seq: u32) -> Result<Self, NetError> {
        Ok(Self {
            buf: encode_batch_begin(first_seq)?,
            begin_seq: first_seq,
            next_seq: first_seq.wrapping_add(1),
            body_seqs: Vec::new(),
            body_echo: Vec::new(),
        })
    }

    /// BEGIN に `generation` を付けたバッチを作る（NET-3・NET-11）。
    ///
    /// 今の版と違えば、カーネルはバッチ全体を `ERESTART` で断り、何も適用しない。
    pub fn at_generation(first_seq: u32, generation: NftGeneration) -> Result<Self, NetError> {
        let mut b = NlMsgBuilder::new(NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, first_seq, 0);
        NfGenMsg::new(NFPROTO_UNSPEC, u16::from(NFNL_SUBSYS_NFTABLES)).put_into(&mut b)?;
        b.put_attr(NFNL_BATCH_GENID, &generation.get().to_be_bytes())?;
        Ok(Self {
            buf: b.finish()?,
            ..Self::new(first_seq)?
        })
    }

    /// 次の seq を `f` に渡して本体メッセージを組み立てさせ、検証のうえ追記する。
    /// echo 付き NEWRULE は、積むバイト列から family・テーブル名・チェイン名を取って echo 照合の期待値として
    /// 記録する（`RuleEchoExpect`。取れない形は `InvalidArgument`。NET-3・SEC-1）。
    /// 失敗時はバッファも seq も変えない。戻り値は割り当てた seq。
    pub fn push_with(
        &mut self,
        f: impl FnOnce(u32) -> Result<NlMsgBuilder, NetError>,
    ) -> Result<u32, NetError> {
        let seq = self.next_seq;
        let msg = f(seq)?.finish()?;
        let header = NlMsgHeader::decode(&msg)?;
        if header.seq() != seq {
            return Err(invalid(format!(
                "message seq {} does not match assigned seq {seq}",
                header.seq()
            )));
        }
        if nfnl_subsys_id(header.msg_type()) != NFNL_SUBSYS_NFTABLES {
            return Err(invalid(format!(
                "message type {:#x} is not an nf_tables message",
                header.msg_type()
            )));
        }
        // カーネルに拒否されるフレームを積まないため、要求フラグと nfgenmsg を検証する（REPAIR-2）。
        if header.flags() & NLM_F_REQUEST == 0 {
            return Err(invalid("message lacks NLM_F_REQUEST flag"));
        }
        // body_seqs は「成功時にも ACK が返る seq」の一覧として #306 が ACK 待ちに使う。
        // NLM_F_ACK のない本体を登録すると成功時に ACK が来ず期限切れになるため、必須にする。
        if header.flags() & NLM_F_ACK == 0 {
            return Err(invalid("message lacks NLM_F_ACK flag"));
        }
        // echo の応答は ACK 判定側が NEWRULE の形でしか解釈しない。それ以外へ付けた ECHO は応答を
        // 受理できず結果不明になるため、積む時点で拒否する（NET-3・REPAIR-2）。
        let echo = header.flags() & NLM_F_ECHO != 0;
        if echo && header.msg_type() != nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWRULE) {
            return Err(invalid("NLM_F_ECHO is only supported for NEWRULE"));
        }
        let payload = msg.get(NLMSG_HEADER_LEN..).unwrap_or(&[]);
        let nfg = NfGenMsg::decode(payload)
            .map_err(|_| invalid("message payload is shorter than nfgenmsg"))?;
        if nfg.version() != NFNETLINK_V0 {
            return Err(invalid(format!(
                "unsupported nfnetlink version {}",
                nfg.version()
            )));
        }
        if !is_known_nfproto(nfg.family()) {
            return Err(invalid(format!("unknown nfproto family {}", nfg.family())));
        }
        // echo 付き NEWRULE は、応答の照合に使う family・テーブル名・チェイン名を、積むバイト列から
        // 取る。取れない形（名前の欠落・重複等）は echo を照合できないため積む前に拒否する（SEC-1）。
        let echo_expect = if echo {
            let attrs = NlMsgIter::new(&msg)
                .next()
                .and_then(Result::ok)
                .ok_or_else(|| invalid("message cannot be re-parsed"))?
                .attrs(NFGENMSG_LEN)?;
            let (table, chain) = rule_table_chain_attrs(attrs)
                .map_err(|m| invalid(format!("NLM_F_ECHO NEWRULE: {m}")))?;
            Some(RuleEchoExpect {
                family: nfg.family(),
                table,
                chain,
            })
        } else {
            None
        };
        // 末尾に積む END の分を常に残して上限判定する。
        let total = self
            .buf
            .len()
            .checked_add(msg.len())
            .and_then(|n| n.checked_add(BATCH_MARKER_LEN));
        match total {
            Some(n) if n <= MAX_BATCH_LEN => {}
            _ => return Err(invalid("batch exceeds maximum length")),
        }
        self.buf.extend_from_slice(&msg);
        self.body_seqs.push(seq);
        self.body_echo.push(echo_expect);
        self.next_seq = seq.wrapping_add(1);
        Ok(seq)
    }

    /// END を積んで閉じる。空バッチ（BEGIN + END のみ）も許す。
    pub fn finish(mut self) -> Result<NftBatchBytes, NetError> {
        let end_seq = self.next_seq;
        let end = encode_batch_end(end_seq)?;
        if self.buf.len().saturating_add(end.len()) > MAX_BATCH_LEN {
            return Err(invalid("batch exceeds maximum length"));
        }
        self.buf.extend_from_slice(&end);
        Ok(NftBatchBytes {
            bytes: self.buf,
            begin_seq: self.begin_seq,
            end_seq,
            body_seqs: self.body_seqs,
            body_echo: self.body_echo,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{NLA_F_NESTED, NLA_F_NET_BYTEORDER};

    const NEWTABLE: u16 = nfnl_msg_type(NFNL_SUBSYS_NFTABLES, 0);

    fn body(seq: u32) -> Result<NlMsgBuilder, NetError> {
        let mut b = NlMsgBuilder::new(NEWTABLE, NLM_F_REQUEST | NLM_F_ACK, seq, 0);
        NfGenMsg::new(NFPROTO_INET, 0).put_into(&mut b)?;
        Ok(b)
    }

    /// NET-11・REPAIR-2: encode → decode が一致し version は 0。
    #[test]
    fn nfgenmsg_roundtrip() {
        for (f, r) in [
            (NFPROTO_INET, 10u16),
            (NFPROTO_IPV6, 0xABCD),
            (0, 0),
            (0xFF, 0xFFFF),
        ] {
            let m = NfGenMsg::new(f, r);
            let d = NfGenMsg::decode(&m.to_bytes()).unwrap();
            assert_eq!(d, m);
            assert_eq!((d.family(), d.version(), d.res_id()), (f, 0, r));
        }
    }

    /// NET-11: res_id はビッグエンディアン（ホスト順に依存しない）。
    #[test]
    fn nfgenmsg_res_id_is_big_endian() {
        assert_eq!(NfGenMsg::new(1, 0xABCD).to_bytes(), [1, 0, 0xAB, 0xCD]);
    }

    /// REPAIR-2: 短い入力は DataLoss、長い入力は先頭 4 バイトのみ解釈。
    #[test]
    fn nfgenmsg_decode_short_is_data_loss() {
        for n in 0..NFGENMSG_LEN {
            let e = NfGenMsg::decode(&[1u8; 4][..n]).unwrap_err();
            assert_eq!(e.code(), NetErrorCode::DataLoss);
        }
        let d = NfGenMsg::decode(&[2, 0, 0, 10, 9, 9, 9]).unwrap();
        assert_eq!((d.family(), d.res_id()), (2, 10));
    }

    fn check_marker(bytes: &[u8], ty: u16, seq: u32) {
        assert_eq!(bytes.len(), 20);
        let msg = NlMsgIter::new(bytes).next().unwrap().unwrap();
        let h = msg.header();
        assert_eq!(h.msg_type(), ty);
        assert_eq!(h.flags(), NLM_F_REQUEST);
        assert_eq!(h.seq(), seq);
        assert_eq!(h.pid(), 0);
        assert_eq!(bytes[16..20], [0x00, 0x00, 0x00, 0x0A]);
        let g = NfGenMsg::decode(msg.payload()).unwrap();
        assert_eq!(g.res_id(), u16::from(NFNL_SUBSYS_NFTABLES));
        assert_eq!(msg.attrs(NFGENMSG_LEN).unwrap().count(), 0);
    }

    /// NET-11: BEGIN の res_id が NFNL_SUBSYS_NFTABLES を指す。
    #[test]
    fn batch_begin_specifies_nftables_subsys() {
        check_marker(&encode_batch_begin(7).unwrap(), 0x10, 7);
    }

    /// NET-11: END の res_id が NFNL_SUBSYS_NFTABLES を指す。
    #[test]
    fn batch_end_specifies_nftables_subsys() {
        check_marker(&encode_batch_end(8).unwrap(), 0x11, 8);
    }

    /// NET-3・NET-11・REPAIR-2: 版番号は 32 ビットの `NFTA_GEN_ID` から読む。0・欠落・重複・長さ不正・
    /// version / family の不一致・短い応答・フラグ付き（#6161）は `DataLoss`。
    #[test]
    fn net3_generation_decode() {
        // `head` は nfgenmsg（res_id は下位 16 ビットの 2）、`attrs` は（型, 値）。
        let decode = |head: [u8; 4], attrs: &[(u16, &[u8])]| {
            let mut b = NlMsgBuilder::new(0, 0, 1, 0);
            b.put_fixed(&head).unwrap();
            for (ty, raw) in attrs {
                b.put_attr(*ty, raw).unwrap();
            }
            NftGeneration::decode(&b.finish().unwrap()[NLMSG_HEADER_LEN..]).map(NftGeneration::get)
        };
        let head = [0, 0, 0, 2];
        let ok: (u16, &[u8]) = (NFTA_GEN_ID, &[0, 1, 0, 2]);
        assert_eq!(decode(head, &[(2, &[0, 0, 0, 9]), ok]), Ok(65_538));
        for bad in [
            decode(head, &[(NFTA_GEN_ID, &[0; 4])]),
            decode(head, &[(2, &[0, 0, 0, 1])]),
            decode(head, &[ok, ok]),
            decode(head, &[(NFTA_GEN_ID, &[0, 1])]),
            decode([1, 0, 0, 2], &[ok]),
            decode([0, 1, 0, 2], &[ok]),
            NftGeneration::decode(&[0, 0]).map(NftGeneration::get),
        ] {
            assert_eq!(bad.unwrap_err().code(), NetErrorCode::DataLoss);
        }
        // `put_attr` はフラグ付きの型を断るため、属性を生のバイト列で組む。
        let flagged = |flag: u16| {
            let mut raw = head.to_vec();
            raw.extend_from_slice(&8u16.to_ne_bytes());
            raw.extend_from_slice(&(NFTA_GEN_ID | flag).to_ne_bytes());
            raw.extend_from_slice(ok.1);
            NftGeneration::decode(&raw).map(NftGeneration::get)
        };
        assert_eq!(flagged(0), Ok(65_538));
        for flag in [NLA_F_NESTED, NLA_F_NET_BYTEORDER] {
            assert_eq!(flagged(flag).unwrap_err().code(), NetErrorCode::DataLoss);
        }
    }

    /// NET-3・NET-11: 版番号は BEGIN の属性 1 にビッグエンディアンで載り、END は変わらない。
    #[test]
    fn net3_batch_begin_carries_generation() {
        let generation = NftGeneration(NonZeroU32::new(0x0001_0002).unwrap());
        let out = NftBatch::at_generation(7, generation)
            .unwrap()
            .finish()
            .unwrap();
        let (begin, end) = out.bytes().split_at(28);
        assert_eq!(begin[..4], 28u32.to_ne_bytes());
        assert_eq!(begin[16..20], [0, 0, 0, 10]);
        assert_eq!(begin[20..22], 8u16.to_ne_bytes());
        assert_eq!(begin[22..24], 1u16.to_ne_bytes());
        assert_eq!(begin[24..], [0, 1, 0, 2]);
        check_marker(end, 0x11, 8);
    }

    /// NET-11: type の合成と分解。
    #[test]
    fn nfnl_msg_type_compose_split() {
        assert_eq!(nfnl_msg_type(10, 0), 0x0A00);
        assert_eq!(nfnl_subsys_id(0x0A03), 10);
        assert_eq!(nfnl_subsys_id(NFNL_MSG_BATCH_BEGIN), 0);
    }

    /// NET-11: BEGIN → 本体 → END の順序と seq。
    #[test]
    fn batch_framing_order_and_seq() {
        let mut b = NftBatch::new(100).unwrap();
        assert_eq!(b.push_with(body).unwrap(), 101);
        assert_eq!(b.push_with(body).unwrap(), 102);
        let out = b.finish().unwrap();
        let got: Vec<(u16, u32)> = NlMsgIter::new(out.bytes())
            .map(|m| {
                let h = m.unwrap().header();
                (h.msg_type(), h.seq())
            })
            .collect();
        assert_eq!(
            got,
            vec![(0x10, 100), (NEWTABLE, 101), (NEWTABLE, 102), (0x11, 103)]
        );
        assert_eq!(
            (out.begin_seq(), out.end_seq(), out.body_seqs()),
            (100, 103, &[101, 102][..])
        );
    }

    /// NET-3・REPAIR-2: echo 付きの NEWRULE は受理して添字ごとに記録し、NEWRULE 以外への ECHO は
    /// `InvalidArgument` でバッファも seq も変えない。
    #[test]
    fn echo_is_recorded_for_newrule_and_rejected_elsewhere() {
        use crate::nftables_rules::NFT_MSG_NEWRULE;
        let newrule = nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWRULE);
        let with_echo = |ty: u16| {
            move |seq: u32| {
                let mut b = NlMsgBuilder::new(ty, NLM_F_REQUEST | NLM_F_ACK | NLM_F_ECHO, seq, 0);
                NfGenMsg::new(NFPROTO_IPV4, 0).put_into(&mut b)?;
                if ty == newrule {
                    b.put_attr(1, b"t\0")?;
                    b.put_attr(2, b"c\0")?;
                }
                Ok(b)
            }
        };
        let mut b = NftBatch::new(10).unwrap();
        assert_eq!(b.push_with(body).unwrap(), 11);
        assert_eq!(b.push_with(with_echo(newrule)).unwrap(), 12);
        let before = (b.buf.len(), b.next_seq);
        let e = b.push_with(with_echo(NEWTABLE)).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        assert_eq!((b.buf.len(), b.next_seq), before);
        let out = b.finish().unwrap();
        assert_eq!(out.body_seqs(), &[11, 12]);
        assert_eq!(
            (out.body_echo(0), out.body_echo(1), out.body_echo(2)),
            (false, true, false)
        );
    }

    /// NET-3・SEC-1: echo 付き NEWRULE の期待値は積んだバイト列から取り、取れない形は
    /// `InvalidArgument` で拒否してバッファも seq も変えない。
    #[test]
    fn net3_echo_expect_is_taken_from_pushed_bytes_and_bad_shapes_rejected() {
        use crate::nftables_rules::NFT_MSG_NEWRULE;
        let newrule = nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWRULE);
        let make = |attrs: Vec<(u16, &'static [u8])>| {
            move |seq: u32| {
                let mut b =
                    NlMsgBuilder::new(newrule, NLM_F_REQUEST | NLM_F_ACK | NLM_F_ECHO, seq, 0);
                NfGenMsg::new(NFPROTO_INET, 0).put_into(&mut b)?;
                for (t, p) in attrs {
                    b.put_attr(t, p)?;
                }
                Ok(b)
            }
        };
        let mut b = NftBatch::new(0).unwrap();
        for bad in [
            vec![(2u16, &b"c\0"[..])],
            vec![(1, &b"t\0"[..])],
            vec![(1, &b"t\0"[..]), (1, &b"t\0"[..]), (2, &b"c\0"[..])],
            vec![(1, &b"t"[..]), (2, &b"c\0"[..])],
        ] {
            let before = (b.buf.len(), b.next_seq);
            let e = b.push_with(make(bad)).unwrap_err();
            assert_eq!(e.code(), NetErrorCode::InvalidArgument);
            assert_eq!((b.buf.len(), b.next_seq), before);
        }
        assert_eq!(
            b.push_with(make(vec![(1, &b"t\0"[..]), (2, &b"c\0"[..])]))
                .unwrap(),
            1
        );
        let out = b.finish().unwrap();
        let e = out.body_echo_expect(0).unwrap();
        assert_eq!(
            (e.family(), e.table(), e.chain()),
            (NFPROTO_INET, &b"t\0"[..], &b"c\0"[..])
        );
    }

    /// NET-11: 空バッチは BEGIN + END のみ。
    #[test]
    fn batch_empty_is_begin_end_only() {
        let out = NftBatch::new(1).unwrap().finish().unwrap();
        assert_eq!(out.bytes().len(), 40);
        assert_eq!(NlMsgIter::new(out.bytes()).count(), 2);
    }

    /// REPAIR-2: seq は u32 を巡回し panic しない。
    #[test]
    fn batch_seq_wraps() {
        let mut b = NftBatch::new(u32::MAX - 1).unwrap();
        assert_eq!(b.push_with(body).unwrap(), u32::MAX);
        assert_eq!(b.push_with(body).unwrap(), 0);
        assert_eq!(b.finish().unwrap().end_seq(), 1);
    }

    /// REPAIR-2: seq 不一致は拒否し状態を変えない。
    #[test]
    fn batch_rejects_seq_mismatch() {
        let mut b = NftBatch::new(10).unwrap();
        let e = b.push_with(|s| body(s + 5)).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        assert_eq!(b.push_with(body).unwrap(), 11);
        assert_eq!(b.finish().unwrap().bytes().len(), 20 + 20 + 20);
    }

    /// REPAIR-2: nf_tables 以外のサブシステムは拒否しバッファを変えない。
    #[test]
    fn batch_rejects_foreign_subsys() {
        let mut b = NftBatch::new(1).unwrap();
        for ty in [NFNL_MSG_BATCH_BEGIN, 16u16, nfnl_msg_type(11, 0)] {
            let e = b
                .push_with(|s| {
                    let mut m = NlMsgBuilder::new(ty, NLM_F_REQUEST | NLM_F_ACK, s, 0);
                    NfGenMsg::new(0, 0).put_into(&mut m)?;
                    Ok(m)
                })
                .unwrap_err();
            assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        }
        assert_eq!(b.finish().unwrap().bytes().len(), 40);
    }

    /// REPAIR-2: NLM_F_REQUEST / NLM_F_ACK 欠落・nfgenmsg 欠落・version/family 不正は拒否し状態を変えない。
    #[test]
    fn batch_rejects_malformed_body() {
        let mut b = NftBatch::new(1).unwrap();
        // ACK フラグなし（REQUEST のみ）
        let e = b
            .push_with(|s| {
                let mut m = NlMsgBuilder::new(NEWTABLE, NLM_F_REQUEST, s, 0);
                NfGenMsg::new(NFPROTO_INET, 0).put_into(&mut m)?;
                Ok(m)
            })
            .unwrap_err();
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        // 要求フラグなし（ACK のみ）
        let e = b
            .push_with(|s| {
                let mut m = NlMsgBuilder::new(NEWTABLE, NLM_F_ACK, s, 0);
                NfGenMsg::new(NFPROTO_INET, 0).put_into(&mut m)?;
                Ok(m)
            })
            .unwrap_err();
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        // nfgenmsg なし（ペイロード空）
        let e = b
            .push_with(|s| Ok(NlMsgBuilder::new(NEWTABLE, NLM_F_REQUEST | NLM_F_ACK, s, 0)))
            .unwrap_err();
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        // version 不正・family 不正
        for raw in [[NFPROTO_INET, 1, 0, 0], [99, NFNETLINK_V0, 0, 0]] {
            let e = b
                .push_with(|s| {
                    let mut m = NlMsgBuilder::new(NEWTABLE, NLM_F_REQUEST | NLM_F_ACK, s, 0);
                    m.put_fixed(&raw)?;
                    Ok(m)
                })
                .unwrap_err();
            assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        }
        assert_eq!(b.push_with(body).unwrap(), 2);
        assert_eq!(b.finish().unwrap().bytes().len(), 60);
    }

    /// REPAIR-2: closure のエラー伝播と総長上限。
    #[test]
    fn batch_rejects_closure_error_and_oversize() {
        let mut b = NftBatch::new(1).unwrap();
        let e = b.push_with(|_| Err(invalid("boom"))).unwrap_err();
        assert_eq!(e.message(), "boom");
        let big = |s: u32| {
            let mut m = NlMsgBuilder::new(NEWTABLE, NLM_F_REQUEST | NLM_F_ACK, s, 0);
            NfGenMsg::new(0, 0).put_into(&mut m)?;
            m.put_fixed(&vec![0u8; MAX_BATCH_LEN / 2])?;
            Ok(m)
        };
        b.push_with(big).unwrap();
        let e = b.push_with(big).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        let out = b.finish().unwrap();
        assert_eq!(NlMsgIter::new(out.bytes()).count(), 3);
    }
}

/// nfnetlink のサブシステム・バッチ・`NFPROTO_*` 定数の `libc` 照合（NET-1・MVM-4・REPAIR-12。#3102。方式は
/// `docs/design/ffi-libc-check.md`）。
///
/// 宣言と同じく Linux の試験ビルド限定。`libc` に無い `NFGENMSG_LEN`（`struct nfgenmsg`）と `NFTA_GEN_ID` は定義の横に出典を書いた。
/// `BATCH_MARKER_LEN` は派生値（nlmsghdr + nfgenmsg）として構造体サイズで照合する。
#[cfg(all(test, target_os = "linux"))]
mod libc_abi {
    use core::ffi::c_int;
    use core::mem::size_of;

    const _: () = {
        libc_const_eq!(NFNL_SUBSYS_NFTABLES, u8, c_int);
        libc_const_eq!(NFNL_MSG_BATCH_BEGIN, u16, c_int);
        libc_const_eq!(NFNL_MSG_BATCH_END, u16, c_int);
        libc_const_eq!(NFNL_BATCH_GENID, u16, c_int);
        libc_const_eq!(NFNETLINK_V0, u8, c_int);
        libc_const_eq!(NFPROTO_UNSPEC, u8, c_int);
        libc_const_eq!(NFPROTO_INET, u8, c_int);
        libc_const_eq!(NFPROTO_IPV4, u8, c_int);
        libc_const_eq!(NFPROTO_ARP, u8, c_int);
        libc_const_eq!(NFPROTO_NETDEV, u8, c_int);
        libc_const_eq!(NFPROTO_BRIDGE, u8, c_int);
        libc_const_eq!(NFPROTO_IPV6, u8, c_int);
        assert!(super::BATCH_MARKER_LEN == size_of::<libc::nlmsghdr>() + super::NFGENMSG_LEN);
    };
}

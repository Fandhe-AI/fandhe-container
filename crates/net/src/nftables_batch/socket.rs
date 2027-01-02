//! `NETLINK_NETFILTER` ソケットでの nf_tables バッチ送信と ACK / エラー判定（TASK-137.3・NET-11・
//! REPAIR-5・MS-8・#306。Linux のみ）。
//!
//! `NftBatch` が組み立てた閉じたバッチを 1 データグラムで送り、本体メッセージごとの
//! ACK / `NLMSG_ERROR` を [`NftBatchAckCollector`] で判定する。往復全体を 1 つの期限で覆い、無応答で
//! ハングしない（REPAIR-5）。
//!
//! # 構成と責務境界
//!
//! - dump（`dump_table_names`・`dump_chains`・`dump_family_rules`・`dump_rules`。NET-3・NET-5）は読み取り専用で、
//!   `NetlinkRouteSocket::dump_with_seq` に `NLMSG_DONE` 終端を明示して往復する
//! - ソケットの open / bind / send / recv は `NetlinkRouteSocket`（TASK-136.2。protocol だけ
//!   `NETLINK_NETFILTER` に差し替えて再利用）が担い、本型は seq の採番・往復の直列化・期限の管理だけを持つ。
//!   rtnetlink 固有の往復（dump / DONE の終端規則）は公開しない
//! - 判定ロジックは `ack` の状態機械。ここは「`recv(残り時間)` → `feed`」を繰り返す薄いループ
//! - seq はソケットが所有する（呼び出し側は指定できない）。時間切れしたバッチの遅延応答は
//!   `[begin_seq..=end_seq]` の外になり、衝突しない。マルチキャストは購読しない
//!
//! # 未実装範囲（REPAIR-3）
//!
//! - `SO_SNDBUF` の調整。送信できる長さはソケットの既定 `SO_SNDBUF`（sysctl 依存で約 212 KB）で決まり、
//!   超えると `EMSGSIZE` を `ResourceExhausted`（`NotSent`）で返す。受信バッファは open で広げるが、ACK が
//!   あふれた場合（`ENOBUFS`）は待ち続けず `ResourceExhausted`（`Unknown`）で返す（fail-closed）
//! - extended ACK
//! - route ソケットとの共通コア（`NetlinkSocketCore` 等）の切り出し

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use super::ack::{
    NFT_MSG_GETGEN, NFT_MSG_NEWGEN, NftBatchAck, NftBatchAckCollector, NftBatchError,
    NftGenerationError, Progress,
};
use super::table_chain::decode_name_attr;
use super::{
    BATCH_MARKER_LEN, ChainGet, ChainInfo, DumpedChain, MAX_BATCH_LEN, NFNL_SUBSYS_NFTABLES,
    NFPROTO_UNSPEC, NFT_MSG_GETCHAIN, NFT_MSG_NEWCHAIN, NFT_MSG_NEWTABLE, NfGenMsg, NftBatch,
    NftBatchBytes, NftFamily, NftGeneration, NftName, TableDump, TableGet, TableInfo,
    decode_table_name, nfnl_msg_type,
};
use crate::error::{NetError, NetErrorCode};
use crate::instrument::{NetOpKind, NetOpRecorder, NoopNetOpRecorder, record_net_op};
use crate::netlink::{NLM_F_ACK, NLM_F_REQUEST, NlMsgBuilder};
use crate::netlink_route::{NetlinkRouteSocket, RequestGate};
use crate::network_store::NetnsIdentity;
use crate::nftables_rules::{
    DumpedRule, NFT_MSG_GETRULE, NFT_MSG_NEWRULE, NFTA_RULE_TABLE, RuleDump,
};
use crate::sys::Deadline;

/// bind 済みの `NETLINK_NETFILTER` ソケット（NET-11）。
///
/// `Send + Sync` で、バッチの往復は内部で 1 件ずつに直列化する。fd は `SOCK_CLOEXEC` で、Drop で閉じる。
/// 内部実装は `NetlinkRouteSocket` の再利用（型名と実体のずれは本モジュール doc の未実装範囲を参照）。
#[derive(Debug)]
pub struct NetlinkNetfilterSocket {
    inner: NetlinkRouteSocket,
    gate: RequestGate,
    /// 次のバッチの BEGIN の seq（0 は使わない）。`gate` 保持中だけ読み書きする。
    next_seq: AtomicU32,
    /// ソケットを開いたスレッドの network namespace（開いた時点の値。`/proc/self` はメインスレッドの値なので
    /// 使わない。読めなければ `None` で、世代の取得は fail-closed に拒否する）。
    netns: Option<NetnsIdentity>,
}

/// `end_seq` の次に使う seq（0 は飛ばす）。
fn seq_after(end_seq: u32) -> u32 {
    match end_seq.wrapping_add(1) {
        0 => 1,
        n => n,
    }
}

/// 1 バッチが消費し得る seq 数の上限（BEGIN + 本体 + END + 同期点）。
///
/// 本体メッセージは最小でも `BATCH_MARKER_LEN`（nlmsghdr + nfgenmsg = 20 バイト）あり、バッチ全体は
/// `MAX_BATCH_LEN` で打ち切られるため、これを超える seq は使わない。
const MAX_SEQ_PER_BATCH: u32 = (MAX_BATCH_LEN / BATCH_MARKER_LEN) as u32 + 3;

/// 組み立て前に、残りの seq 空間が最大バッチを収容できなければ 1 から採番し直す（NET-11）。
///
/// `NftBatch` は seq を `wrapping_add` で進めるため、バッチ内で `u32::MAX` を越えると本体または END の
/// `nlmsg_seq` が 0 になる。0 は非要求メッセージにも使われ応答の対応付けが曖昧になるので、
/// 周回しうる位置では先に 1 へ戻して、バッチ内に 0 を含めない。
fn reserve_first_seq(next_seq: u32) -> u32 {
    if next_seq == 0 || next_seq > u32::MAX - MAX_SEQ_PER_BATCH {
        1
    } else {
        next_seq
    }
}

fn timeout_not_sent(msg: String) -> NftBatchError {
    NftBatchError::not_sent(NetError::new(NetErrorCode::Timeout, msg))
}

/// 閉じたバッチを `send` で送り、`recv` で ACK / エラーを期限内に集める（判定の本体）。
///
/// `send` / `recv` は本番では `NetlinkNetfilterSocket` のもの、単体試験では決定的な偽物。
/// `empty` は本体の無いバッチ（[`NetlinkNetfilterSocket::sync_generation`]）。成功時は応答が来ないので、待たずに
/// 同期点を送り、そこまでに失敗が無いことを成功とする（NET-11）。
/// 期限後に届いた応答は成功・エラーを問わず `Timeout`（`Unknown`）に揃える（REPAIR-5）。
fn exchange(
    batch: &NftBatchBytes,
    empty: bool,
    deadline: &Deadline,
    total: Duration,
    send: impl FnOnce(&NftBatchBytes) -> Result<(), NetError>,
    send_barrier: impl FnOnce(&[u8]) -> Result<(), NetError>,
    mut recv: impl FnMut(Duration) -> Result<Vec<u8>, NetError>,
) -> Result<NftBatchAck, NftBatchError> {
    // 本体が無いと成功 ACK が 1 件も返らず、成功を確認できない（fail-closed）。
    if batch.body_seqs().is_empty() != empty {
        return Err(NftBatchError::not_sent(NetError::new(
            NetErrorCode::InvalidArgument,
            "nf_tables batch has no body message",
        )));
    }
    if deadline.remaining().is_zero() {
        return Err(timeout_not_sent(format!(
            "nf_tables batch not sent: deadline of {} ms passed",
            total.as_millis()
        )));
    }
    let mut collector = NftBatchAckCollector::new(batch);
    if let Err(e) = send(batch) {
        // 部分送信（DataLoss）は一部がカーネルへ渡った可能性があるので適用状態は不明。
        return Err(if e.code() == NetErrorCode::DataLoss {
            NftBatchError::unknown_outcome(e)
        } else {
            NftBatchError::not_sent(e)
        });
    }
    let mut decided = empty;
    while !decided {
        let data = match recv(deadline.remaining()) {
            Ok(d) => d,
            Err(e) if e.code() == NetErrorCode::Timeout => {
                return Err(collector.timeout_error(total));
            }
            // ENOBUFS（ACK の取りこぼし）など。待ち続けない。
            Err(e) => return Err(collector.unknown(e)),
        };
        let result = collector.feed(&data);
        // 判定中に期限を過ぎた場合は、成功も失敗も Timeout に統一する。
        if deadline.remaining().is_zero() {
            return match result {
                Err(e) if e.code() == NetErrorCode::Timeout => Err(e),
                _ => Err(collector.timeout_error(total)),
            };
        }
        // 判定済みでも成功・失敗はまだ確定しない。同期点まで読み切って全応答を集めてから確定する。
        decided = result? == Progress::Decided;
    }
    // 同期点の seq は END の次（呼び出し側が範囲を予約済み）。
    let barrier_seq = seq_after(batch.end_seq());
    collector.set_barrier(barrier_seq);
    let barrier = encode_barrier(barrier_seq).map_err(|e| collector.unknown(e))?;
    // 本体判定後の期限切れでは同期点を送らず、全体期限（REPAIR-5）を超えて送信しない。
    if deadline.remaining().is_zero() {
        return Err(collector.timeout_error(total));
    }
    // 送れなければ END の判定を確認できない（適用済みかも不明）。
    send_barrier(&barrier).map_err(|e| collector.unknown(e))?;
    drain_until_barrier(&mut collector, deadline, total, recv)?;
    collector.conclude()
}

/// 判定済み（本体の判定が揃った、または BEGIN / END の失敗）の後、同期点への応答が届くまで読み、
/// END の判定と後続の失敗を確実に集める。
///
/// END は `NLM_F_ACK` を持たず成功時は無応答で、失敗（非 0 errno）は本体の ACK と別のデータグラムで
/// 届き得る。時間による推定では取りこぼし得るため、判定後に別要求の同期点（[`encode_barrier`] の
/// `NFT_MSG_GETGEN` + `NLM_F_ACK`）を送り、その応答（`NLMSG_ERROR`。errno 0 の ACK でも拒否でもよい）を
/// 完了条件にする。最終判定は呼び出し側が `conclude` で行う。応答は FIFO なので、同期点への応答より前の
/// END の失敗は必ず先に `feed` される（NET-11）。同期点の応答は NEWGEN と ACK の 2 データグラムになる。
///
/// 全体期限（REPAIR-5）を `deadline` で共有し、期限切れ・確認不能は `Unknown` にする。上限
/// （[`MAX_TRAILING_DATAGRAMS`]）まで読んでも同期点への応答が来なければ `ResourceExhausted`（`Unknown`）。
fn drain_until_barrier(
    collector: &mut NftBatchAckCollector,
    deadline: &Deadline,
    total: Duration,
    mut recv: impl FnMut(Duration) -> Result<Vec<u8>, NetError>,
) -> Result<(), NftBatchError> {
    for _ in 0..MAX_TRAILING_DATAGRAMS {
        if collector.barrier_reached() {
            return Ok(());
        }
        let remaining = deadline.remaining();
        if remaining.is_zero() {
            return Err(collector.timeout_error(total));
        }
        match recv(remaining) {
            Ok(data) => {
                let result = collector.feed(&data);
                // 受信・解析中に期限を過ぎた場合は、同期点の ACK 済みでも成功にしない（REPAIR-5）。
                if deadline.remaining().is_zero() {
                    return Err(collector.timeout_error(total));
                }
                result?;
            }
            Err(e) if e.code() == NetErrorCode::Timeout => {
                return Err(collector.timeout_error(total));
            }
            Err(e) => return Err(collector.unknown(e)),
        }
    }
    if collector.barrier_reached() {
        return Ok(());
    }
    Err(collector.unknown(NetError::new(
        NetErrorCode::ResourceExhausted,
        format!(
            "no sync ack within {MAX_TRAILING_DATAGRAMS} trailing netlink datagrams after nf_tables batch verdicts"
        ),
    )))
}

/// 同期点（`NFT_MSG_GETGEN` + `NLM_F_REQUEST | NLM_F_ACK`、nfgenmsg は `NFPROTO_UNSPEC`・res_id 0。
/// 計 20 バイト）のバイト列を組み立てる（NET-11）。
///
/// nfnetlink が通常の要求として受理し、必ず ACK を返す要求を選ぶ。選定理由（`net/netfilter/nfnetlink.c`・
/// `nf_tables_api.c`）:
///
/// - `nfnetlink_rcv` は `CAP_NET_ADMIN` を検査し（なければ `-EPERM` の ACK。バッチの BEGIN と同じ扱い）、
///   `NFNL_MSG_BATCH_BEGIN` 以外を `nfnetlink_rcv_msg` へ渡す。nf_tables が未ロードでも非バッチ経路は
///   `request_module` で読み込む
/// - `nf_tables_getgen` は同じ seq の `NFT_MSG_NEWGEN` を unicast して 0 を返し、続いて `netlink_rcv_skb` が
///   `NLM_F_ACK` に応じて errno 0 の `NLMSG_ERROR` を積む。NEWGEN を積めなければ ACK は非 0 errno になる
/// - nfnetlink への送信はカーネル内で同期的に処理され、送信が戻った時点で直前のバッチの応答は受信
///   キューに積まれている。よって同期点への応答は、バッチのすべての応答より後に届く
/// - `NLMSG_NOOP` は `NLMSG_MIN_TYPE` 未満の制御メッセージで nfnetlink の要求ではないため使わない。
///   BEGIN / END への `NLM_F_ACK` はカーネル版数によっては ACK されないため完了条件にできない
/// - GETGEN は読み取りのみの照会で、ルールセットを変更しない
/// - 応答の NEWGEN の nfgenmsg は family 0・version 0 であることを ack 側が照合する
fn encode_barrier(seq: u32) -> Result<Vec<u8>, NetError> {
    let mut b = NlMsgBuilder::new(
        nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETGEN),
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        0,
    );
    NfGenMsg::new(NFPROTO_UNSPEC, 0).put_into(&mut b)?;
    b.finish()
}

/// 判定後に読むデータグラム数の上限。
const MAX_TRAILING_DATAGRAMS: usize = 64;

impl NetlinkNetfilterSocket {
    /// ソケットを開いて bind する（計測結果は記録しない）。
    pub fn open() -> Result<Self, NetError> {
        Self::open_with_recorder(Arc::new(NoopNetOpRecorder))
    }

    /// ソケットを開いて bind し、以後の open / send / recv / バッチ往復の結果と所要時間を
    /// `recorder` へ渡す（REPAIR-4）。
    pub fn open_with_recorder(recorder: Arc<dyn NetOpRecorder>) -> Result<Self, NetError> {
        // ソケットは作成したスレッドの netns に束縛される。作成の直前に同じスレッドの値を採る。
        let netns = NetnsIdentity::of_current_thread().ok();
        Ok(Self {
            inner: NetlinkRouteSocket::open_netfilter_with_recorder(recorder)?,
            gate: RequestGate::default(),
            next_seq: AtomicU32::new(1),
            netns,
        })
    }

    /// 計装の記録先（複数の往復からなる操作の全体を、1 件として記録するために共有する。REPAIR-4）。
    pub(crate) fn recorder(&self) -> &dyn NetOpRecorder {
        self.inner.recorder().as_ref()
    }

    /// このソケットが束縛された network namespace と現在の boot ID から、nft ハンドルの世代を作る。
    ///
    /// ソケットを開いたスレッドの namespace を使う（プロセス既定の `/proc/self` ではない）。記録の書き込みと
    /// 照合はこの値で行う。namespace を採れていないソケットは `FailedPrecondition`（fail-closed。NET-3・SEC-1）。
    pub fn host_generation(&self) -> Result<crate::network_store::HostGeneration, NetError> {
        let netns = self.netns.ok_or_else(|| {
            NetError::new(
                NetErrorCode::FailedPrecondition,
                "netfilter socket network namespace is unknown",
            )
        })?;
        crate::network_store::HostGeneration::for_netns(netns)
    }

    /// ルールセットの今の版番号を `NFT_MSG_GETGEN` で読む（読み取り専用。NET-3・NET-11）。
    ///
    /// 版番号が進んだ直後は、その更新のルールがまだ dump に出ないことがある。この後に dump と照合をするなら、
    /// 先に [`Self::sync_generation`] を通す。seq の確保・期限は [`Self::table_info`] と同じ（REPAIR-5）。
    pub fn generation(&self, timeout: Duration) -> Result<NftGeneration, NetError> {
        let deadline = Deadline::after(timeout);
        let _turn = self.gate.acquire(&deadline, timeout)?;
        let seq = reserve_first_seq(self.next_seq.load(Ordering::Relaxed));
        self.next_seq.store(seq_after(seq), Ordering::Relaxed);
        let reply = self.inner.request_with_seq(
            Some(seq),
            nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETGEN),
            0,
            deadline.remaining(),
            |b| NfGenMsg::new(NFPROTO_UNSPEC, 0).put_into(b),
        )?;
        let want = nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWGEN);
        let msg = reply
            .messages()
            .iter()
            .find(|m| m.msg_type() == want)
            .ok_or_else(|| {
                NetError::new(NetErrorCode::DataLoss, "no NEWGEN in generation reply")
            })?;
        NftGeneration::decode(msg.payload())
    }

    /// 専用テーブルの識別情報（ハンドル・ユーザーデータ）を `NFT_MSG_GETTABLE` で照会する
    /// （読み取り専用。TASK-139.4）。
    ///
    /// 無ければカーネルの `ENOENT` を `NotFound` のまま返す。それ以外の失敗（権限不足・期限切れ・欠落・
    /// 応答の不整合）は存在不明として `Err` のまま返す（fail-closed）。`timeout` は順番待ちと往復を通した
    /// 全体の期限（REPAIR-5）。seq はバッチと同じ空間（`next_seq`）から確保し、使った範囲を再利用しない
    /// （route 用の 1 起点の採番器だと、時間切れしたバッチの遅延 ACK と衝突し、古い `ENOENT` を
    /// 取り違える。NET-11・REPAIR-5）。
    pub fn table_info(&self, req: &TableGet, timeout: Duration) -> Result<TableInfo, NetError> {
        let deadline = Deadline::after(timeout);
        let _turn = self.gate.acquire(&deadline, timeout)?;
        let seq = reserve_first_seq(self.next_seq.load(Ordering::Relaxed));
        // 送る・送らないによらず確保した seq は再利用しない。
        self.next_seq.store(seq_after(seq), Ordering::Relaxed);
        let reply = self.inner.request_with_seq(
            Some(seq),
            req.msg_type(),
            req.flags(),
            deadline.remaining(),
            |b| req.encode(b),
        )?;
        let want = nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWTABLE);
        let msg = reply
            .messages()
            .iter()
            .find(|m| m.msg_type() == want)
            .ok_or_else(|| NetError::new(NetErrorCode::DataLoss, "no NEWTABLE in table reply"))?;
        TableInfo::decode(msg.payload())
    }

    /// チェインの policy を `NFT_MSG_GETCHAIN` で照会する（読み取り専用。TASK-148.1・NET-10）。
    ///
    /// seq の確保・期限・順番待ちは [`Self::table_info`] と同じ（REPAIR-5）。無ければ `NotFound`、
    /// 権限不足（`CAP_NET_ADMIN` が必要）は `PermissionDenied` のまま返す。
    pub fn chain_info(&self, req: &ChainGet, timeout: Duration) -> Result<ChainInfo, NetError> {
        let deadline = Deadline::after(timeout);
        let _turn = self.gate.acquire(&deadline, timeout)?;
        let seq = reserve_first_seq(self.next_seq.load(Ordering::Relaxed));
        self.next_seq.store(seq_after(seq), Ordering::Relaxed);
        let reply = self.inner.request_with_seq(
            Some(seq),
            req.msg_type(),
            req.flags(),
            deadline.remaining(),
            |b| req.encode(b),
        )?;
        let want = nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWCHAIN);
        let msg = reply
            .messages()
            .iter()
            .find(|m| m.msg_type() == want)
            .ok_or_else(|| NetError::new(NetErrorCode::DataLoss, "no NEWCHAIN in chain reply"))?;
        ChainInfo::decode(msg.payload())
    }

    /// `family` のテーブル名を `NFT_MSG_GETTABLE` の dump で全件列挙する（読み取り専用。NET-3）。
    ///
    /// 公開の前に他の状態ルートの `fandhe_net_*` テーブルを見つけるための入口。応答はカーネル由来の外部入力で、
    /// 接頭辞 `prefix` に一致するテーブルだけを返し（他者のテーブルは名前を検証せず読み飛ばす）、
    /// 一致したものが復号できなければ `DataLoss`（fail-closed）。総数の上限 `max_total`（接頭辞で絞る前の件数）を
    /// 超えたら `ResourceExhausted`。一致したテーブル数の上限は呼び出し側が掛ける（応答の総量は
    /// `MAX_REPLY_BYTES` / `MAX_REPLY_MESSAGES` で上限がある）。`timeout` は順番待ちと往復を通した全体の期限
    /// （REPAIR-5）。dump 中の変更（`NLM_F_DUMP_INTR`）は `FailedPrecondition`。seq の確保は
    /// [`Self::table_info`] と同じ。
    pub fn dump_table_names(
        &self,
        family: NftFamily,
        prefix: &str,
        max_total: usize,
        timeout: Duration,
    ) -> Result<Vec<NftName>, NetError> {
        let req = TableDump::new(family);
        self.dump_family(
            (req.msg_type(), NFT_MSG_NEWTABLE),
            |b| req.encode(b),
            max_total,
            timeout,
            |payload| decode_table_name(payload, family, prefix),
        )
    }

    /// `family` の chain を、表の名前が `prefix` で始まるものだけ列挙する（読み取り専用。NET-5・SEC-1）。
    ///
    /// chain の無い表は現れない（表の列挙は [`Self::dump_table_names`]）。上限・期限・エラーは同じ。
    pub fn dump_chains(
        &self,
        family: NftFamily,
        prefix: &str,
        max_total: usize,
        timeout: Duration,
    ) -> Result<Vec<DumpedChain>, NetError> {
        self.dump_family(
            (
                nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETCHAIN),
                NFT_MSG_NEWCHAIN,
            ),
            |b| NfGenMsg::new(family.nfproto(), 0).put_into(b),
            max_total,
            timeout,
            |payload| DumpedChain::decode(payload, family, prefix),
        )
    }

    /// `family` のルールを、表の名前が `prefix` で始まるものだけ、表の名前と組で列挙する
    /// （読み取り専用。NET-5・SEC-1）。上限・期限・エラーは [`Self::dump_table_names`] と同じ。
    pub fn dump_family_rules(
        &self,
        family: NftFamily,
        prefix: &str,
        max_total: usize,
        timeout: Duration,
    ) -> Result<Vec<(NftName, DumpedRule)>, NetError> {
        self.dump_family(
            (
                nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETRULE),
                NFT_MSG_NEWRULE,
            ),
            |b| NfGenMsg::new(family.nfproto(), 0).put_into(b),
            max_total,
            timeout,
            |payload| {
                let table = decode_name_attr(payload, family, NFTA_RULE_TABLE, prefix)?;
                table
                    .map(|table| {
                        DumpedRule::decode(payload, family, &table).map(|rule| (table, rule))
                    })
                    .transpose()
            },
        )
    }

    /// family 単位の dump の往復。`types` は要求の `nlmsg_type` と、応答の nf_tables のメッセージ種別。
    /// `decode` が `None` を返した応答（他者の表のもの）は読み飛ばす。
    fn dump_family<T>(
        &self,
        types: (u16, u8),
        encode: impl FnOnce(&mut NlMsgBuilder) -> Result<(), NetError>,
        max_total: usize,
        timeout: Duration,
        decode: impl Fn(&[u8]) -> Result<Option<T>, NetError>,
    ) -> Result<Vec<T>, NetError> {
        let deadline = Deadline::after(timeout);
        let _turn = self.gate.acquire(&deadline, timeout)?;
        let seq = reserve_first_seq(self.next_seq.load(Ordering::Relaxed));
        self.next_seq.store(seq_after(seq), Ordering::Relaxed);
        let reply =
            self.inner
                .dump_with_seq(Some(seq), types.0, 0, deadline.remaining(), encode)?;
        // 接頭辞で絞る前の総数に上限を掛ける（他者の表のものも数える。絞り込み後の件数では
        // 総数の上限が効かないため）。
        if reply.messages().len() > max_total {
            return Err(NetError::new(
                NetErrorCode::ResourceExhausted,
                "too many nftables entries in the dump reply",
            ));
        }
        let want = nfnl_msg_type(NFNL_SUBSYS_NFTABLES, types.1);
        let mut found = Vec::new();
        for m in reply.messages() {
            if m.msg_type() != want {
                return Err(NetError::new(
                    NetErrorCode::DataLoss,
                    "unexpected message type in nftables dump reply",
                ));
            }
            found.extend(decode(m.payload())?);
        }
        Ok(found)
    }

    /// 1 テーブルの全ルールを `NFT_MSG_GETRULE` の dump で列挙する（読み取り専用。NET-3）。
    ///
    /// 要求にテーブル名を付けてカーネル側で絞り込む。応答の各ルールの family・テーブル名が要求と
    /// 一致することを確かめ、1 件でも復号できなければ `DataLoss`。期限・seq・`NLM_F_DUMP_INTR` の扱いは
    /// [`Self::dump_table_names`] と同じ。再起動後のハンドルは記録から復元する（[`DumpedRule`]）。
    pub fn dump_rules(
        &self,
        req: &RuleDump,
        timeout: Duration,
    ) -> Result<Vec<DumpedRule>, NetError> {
        let deadline = Deadline::after(timeout);
        let _turn = self.gate.acquire(&deadline, timeout)?;
        let seq = reserve_first_seq(self.next_seq.load(Ordering::Relaxed));
        self.next_seq.store(seq_after(seq), Ordering::Relaxed);
        let reply = self.inner.dump_with_seq(
            Some(seq),
            req.msg_type(),
            req.flags(),
            deadline.remaining(),
            |b| req.encode(b),
        )?;
        let want = nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWRULE);
        reply
            .messages()
            .iter()
            .map(|m| {
                if m.msg_type() != want {
                    return Err(NetError::new(
                        NetErrorCode::DataLoss,
                        "unexpected message type in rule dump reply",
                    ));
                }
                DumpedRule::decode(m.payload(), req.family(), req.table())
            })
            .collect()
    }

    /// バッチを組み立てて送り、本体メッセージごとの ACK / エラーが揃うまで待つ（NET-11・TASK-137.3）。
    ///
    /// `fill` が `NftBatch::push_with` で本体メッセージを積む。`timeout` は順番待ち・送信・応答待ちを
    /// 通した全体の期限で、超えれば `Timeout`（REPAIR-5）。`NetOpKind::NftBatch` として記録する。
    ///
    /// `fill` は呼び出し元のスレッドで同期的に実行され、中断できない。待機・I/O・ロック取得などで止まらない
    /// 短い CPU 処理に限ること。戻った時点で期限が過ぎていれば何も送らず `Timeout`（`NotSent`）を返す。
    /// seq は組み立て前に確保し、残りの seq 空間が最大バッチに足りなければ 1 から採番し直す
    /// （バッチ内に seq 0 を含めない）。
    ///
    /// 戻り値の判定:
    /// - 成功: 本体のすべてが errno 0 で ACK され、同期点（`NFT_MSG_GETGEN`）も NEWGEN → errno 0 で応答した
    /// - カーネルの失敗: [`NftBatchError::failures`] に失敗したメッセージの位置・seq・errno を全件並べ、
    ///   outcome は `Aborted`。nf_tables のバッチは all-or-nothing で何も適用されておらず、他メッセージの
    ///   errno 0 の ACK は「適用済み」を意味しない。同期点への応答まで読んでから確定する
    /// - 失敗なしで同期点が拒否された（非 0 errno）: errno を分類した code で outcome は `Unknown`
    /// - `Timeout` / `DataLoss` / `ResourceExhausted`（受信欠落）: outcome は `Unknown`。適用されたか不明
    ///   なので、呼び出し側が状態を再照会すること
    /// - 空バッチ・組み立て失敗・送信前の期限切れ・送信拒否（`EMSGSIZE` を含む）: outcome は `NotSent`
    pub fn send_batch(
        &self,
        timeout: Duration,
        fill: impl FnOnce(&mut NftBatch) -> Result<(), NetError>,
    ) -> Result<NftBatchAck, NftBatchError> {
        self.transact(None, timeout, false, fill)
    }

    /// ルールセットが `generation` のままのときだけ適用する [`Self::send_batch`]（NET-3・NET-11・SEC-1）。
    ///
    /// 版の照合と適用はカーネルが 1 つのロックの中で行う。版が変わっていれば
    /// [`NftGenerationError::Changed`] で、何も適用していない。空のバッチは `send_batch` と同じく断る。
    pub fn send_batch_at(
        &self,
        generation: NftGeneration,
        timeout: Duration,
        fill: impl FnOnce(&mut NftBatch) -> Result<(), NetError>,
    ) -> Result<NftBatchAck, NftGenerationError> {
        Ok(self.transact(Some(generation), timeout, false, fill)?)
    }

    /// `generation` を作った更新の終わりを待ち、今もその版であることを確かめる（NET-3・NET-11）。
    ///
    /// 本体の無いバッチに版番号を付けて送る。カーネルは更新のロックを取ってから版を照合するので、成功した後の
    /// dump には `generation` までのルールがすべて出る。ルールも版番号も変えない。
    pub fn sync_generation(
        &self,
        generation: NftGeneration,
        timeout: Duration,
    ) -> Result<(), NftGenerationError> {
        self.transact(Some(generation), timeout, true, |_| Ok(()))?;
        Ok(())
    }

    /// バッチの組み立て・seq の確保・往復の共通部分。`empty` なら本体の無いバッチとして往復する。
    fn transact(
        &self,
        generation: Option<NftGeneration>,
        timeout: Duration,
        empty: bool,
        fill: impl FnOnce(&mut NftBatch) -> Result<(), NetError>,
    ) -> Result<NftBatchAck, NftBatchError> {
        record_net_op(self.recorder(), NetOpKind::NftBatch, || {
            let deadline = Deadline::after(timeout);
            let _turn = self
                .gate
                .acquire(&deadline, timeout)
                .map_err(NftBatchError::not_sent)?;
            let first_seq = reserve_first_seq(self.next_seq.load(Ordering::Relaxed));
            let mut batch = match generation {
                Some(g) => NftBatch::at_generation(first_seq, g),
                None => NftBatch::new(first_seq),
            }
            .map_err(NftBatchError::not_sent)?;
            fill(&mut batch).map_err(NftBatchError::not_sent)?;
            let bytes = batch.finish().map_err(NftBatchError::not_sent)?;
            // 防御: 予約により起こらないはずだが、0 の seq を含むバッチは送らない。
            if bytes.begin_seq() == 0 || bytes.end_seq() == 0 || bytes.body_seqs().contains(&0) {
                return Err(NftBatchError::not_sent(NetError::new(
                    NetErrorCode::Internal,
                    "nf_tables batch contains a zero seq",
                )));
            }
            // 送る・送らないによらず今回の範囲は再利用しない（遅延応答との衝突を避ける）。
            self.next_seq
                .store(seq_after(seq_after(bytes.end_seq())), Ordering::Relaxed);
            exchange(
                &bytes,
                empty,
                &deadline,
                timeout,
                |b| self.inner.send_batch_bytes(b),
                |m| self.inner.send(m),
                |t| self.inner.recv(t),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NET-3・SEC-1: ソケットの世代は、ソケットを開いたスレッドの network namespace を指す
    /// （`/proc/self` ではない）。別スレッドが unshare した後に開いたソケットを別スレッドへ渡しても、
    /// 開いた時点の namespace のままで、メインスレッドで開いたソケットとは異なる。
    /// `CAP_SYS_ADMIN` が要るため既定では実行しない。実行: `unshare --map-root-user --net -- \
    /// cargo test -p fandhe-container-net --lib -- --ignored net3_3068_socket_generation_follows_opening_thread`
    #[test]
    #[ignore = "needs CAP_SYS_ADMIN (unshare --map-root-user --net)"]
    fn net3_3068_socket_generation_follows_opening_thread() {
        let main_ns = crate::network_store::NetnsIdentity::of_current_thread().unwrap();
        let main_sock = NetlinkNetfilterSocket::open().unwrap();
        assert_eq!(main_sock.host_generation().unwrap().netns(), main_ns);
        let other = std::thread::spawn(|| {
            crate::sys::unshare_net().unwrap();
            let ns = crate::network_store::NetnsIdentity::of_current_thread().unwrap();
            (ns, NetlinkNetfilterSocket::open().unwrap())
        })
        .join()
        .unwrap();
        let (other_ns, other_sock) = other;
        assert_ne!(other_ns, main_ns);
        // スレッドを越えて渡しても、開いた時点の namespace のまま。
        let moved = std::thread::spawn(move || other_sock.host_generation().unwrap())
            .join()
            .unwrap();
        assert_eq!(moved.netns(), other_ns);
        assert_ne!(moved, main_sock.host_generation().unwrap());
        // ホストの待ち受けの照合は、呼んだスレッドの namespace を読む（メインスレッドのものではない）。
        // ソケットが別の namespace のものなら断る（#3191）。
        let scan = |nft: &NetlinkNetfilterSocket| {
            use crate::network::publish::{PortProtocol, PortPublish};
            let host = std::net::Ipv4Addr::new(192, 0, 2, 10);
            let port = PortPublish::new(PortProtocol::Udp, host, 8080, 80).unwrap();
            let deadline = Deadline::after(Duration::from_secs(1));
            crate::network::host_listeners::scan_in_use(nft, &[port], &deadline)
        };
        std::thread::scope(|s| {
            s.spawn(|| {
                crate::sys::unshare_net().unwrap();
                let _app = std::net::UdpSocket::bind("0.0.0.0:8080").unwrap();
                assert_eq!(scan(&NetlinkNetfilterSocket::open().unwrap()), Ok(true));
                let foreign = scan(&main_sock).unwrap_err();
                assert_eq!(foreign.code(), NetErrorCode::FailedPrecondition);
            });
        });
        assert_eq!(scan(&main_sock), Ok(false));
        // `/proc/self`（メインスレッド）の値には戻らない。
        assert_eq!(main_sock.host_generation().unwrap().netns(), main_ns);
    }

    use crate::instrument::NetOpOutcome;
    use crate::instrument::testing::Collect;
    use crate::netlink::{NLM_F_ACK, NLM_F_REQUEST, NLMSG_ERROR, NlMsgBuilder};
    use crate::nftables_batch::{
        NFNL_SUBSYS_NFTABLES, NFPROTO_INET, NfGenMsg, NftBatchOutcome, nfnl_msg_type,
    };

    const NEWTABLE: u16 = nfnl_msg_type(NFNL_SUBSYS_NFTABLES, 0);

    fn push_body(b: &mut NftBatch) -> Result<(), NetError> {
        b.push_with(|seq| {
            let mut m = NlMsgBuilder::new(NEWTABLE, NLM_F_REQUEST | NLM_F_ACK, seq, 0);
            NfGenMsg::new(NFPROTO_INET, 0).put_into(&mut m)?;
            Ok(m)
        })
        .map(|_| ())
    }

    fn batch(n: usize) -> NftBatchBytes {
        let mut b = NftBatch::new(10).expect("new");
        for _ in 0..n {
            push_body(&mut b).expect("push");
        }
        b.finish().expect("finish")
    }

    fn err_dgram(seq: u32, errno: i32) -> Vec<u8> {
        let mut b = NlMsgBuilder::new(NLMSG_ERROR, 0, seq, 0);
        let mut p = Vec::new();
        p.extend_from_slice(&(-errno).to_ne_bytes());
        p.extend_from_slice(&[0u8; 8]);
        p.extend_from_slice(&seq.to_ne_bytes());
        p.extend_from_slice(&[0u8; 4]);
        b.put_fixed(&p).expect("payload");
        b.finish().expect("finish")
    }

    /// 同期点への応答 `NFT_MSG_NEWGEN`（カーネルの `nf_tables_fill_gen_info` と同じ形。属性は省略）。
    fn gen_dgram(seq: u32) -> Vec<u8> {
        let mut b = NlMsgBuilder::new(
            nfnl_msg_type(
                NFNL_SUBSYS_NFTABLES,
                crate::nftables_batch::ack::NFT_MSG_NEWGEN,
            ),
            0,
            seq,
            0,
        );
        NfGenMsg::new(NFPROTO_UNSPEC, 0x0102)
            .put_into(&mut b)
            .expect("nfgenmsg");
        b.finish().expect("finish")
    }

    /// 同期点の期待バイト列（具体値）: nlmsghdr(len 20・type 0x0A10・flags REQUEST|ACK = 0x0005・seq・pid 0)
    /// + nfgenmsg(family 0・version 0・res_id 0)。数値フィールドはネイティブバイトオーダー。
    fn barrier_bytes(seq: u32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&20u32.to_ne_bytes());
        v.extend_from_slice(&0x0A10u16.to_ne_bytes());
        v.extend_from_slice(&0x0005u16.to_ne_bytes());
        v.extend_from_slice(&seq.to_ne_bytes());
        v.extend_from_slice(&0u32.to_ne_bytes());
        v.extend_from_slice(&[0, 0, 0, 0]);
        v
    }

    /// 偽 recv: 順に返し、尽きたら Timeout。
    fn script(
        mut items: Vec<Result<Vec<u8>, NetError>>,
    ) -> impl FnMut(Duration) -> Result<Vec<u8>, NetError> {
        items.reverse();
        move |_| {
            items
                .pop()
                .unwrap_or_else(|| Err(NetError::new(NetErrorCode::Timeout, "none")))
        }
    }

    fn run(
        b: &NftBatchBytes,
        total: Duration,
        send: impl FnOnce(&NftBatchBytes) -> Result<(), NetError>,
        recv: impl FnMut(Duration) -> Result<Vec<u8>, NetError>,
    ) -> Result<NftBatchAck, NftBatchError> {
        let deadline = Deadline::after(total);
        exchange(b, false, &deadline, total, send, |_| Ok(()), recv)
    }

    /// NET-11: 全 ACK で成功する。
    #[test]
    fn net11_exchange_succeeds_with_all_acks() {
        let b = batch(2);
        let ack = run(
            &b,
            Duration::from_secs(5),
            |_| Ok(()),
            script(vec![
                Ok([err_dgram(11, 0), err_dgram(12, 0)].concat()),
                Ok(gen_dgram(14)),
                Ok(err_dgram(14, 0)),
            ]),
        )
        .expect("ok");
        assert_eq!(ack.body_seqs(), &[11, 12][..]);
    }

    /// NET-3: echo 付き NEWRULE 2 件を、echo → ACK → NEWGEN → ACK（同期点）の通しで受け、
    /// ハンドルが添字ごとに具体値で返る。echo が欠ければ成功にならない。
    #[test]
    fn net3_exchange_returns_echoed_rule_handles() {
        use crate::netlink::NLM_F_ECHO;
        use crate::nftables_rules::NFT_MSG_NEWRULE;
        let newrule = nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWRULE);
        let mut nb = NftBatch::new(10).expect("new");
        for _ in 0..2 {
            nb.push_with(|seq| {
                let mut m =
                    NlMsgBuilder::new(newrule, NLM_F_REQUEST | NLM_F_ACK | NLM_F_ECHO, seq, 0);
                NfGenMsg::new(crate::nftables_batch::NFPROTO_IPV4, 0).put_into(&mut m)?;
                m.put_attr(1, b"t\0")?;
                m.put_attr(2, b"c\0")?;
                Ok(m)
            })
            .expect("push");
        }
        let b = nb.finish().expect("finish");
        let echo = |seq: u32, handle: u64| {
            let mut m = NlMsgBuilder::new(newrule, 0, seq, 0);
            NfGenMsg::new(crate::nftables_batch::NFPROTO_IPV4, 0)
                .put_into(&mut m)
                .expect("nfg");
            m.put_attr(1, b"t\0").expect("table");
            m.put_attr(2, b"c\0").expect("chain");
            m.put_attr(3, &handle.to_be_bytes()).expect("handle");
            m.finish().expect("finish")
        };
        let ack = run(
            &b,
            Duration::from_secs(5),
            |_| Ok(()),
            script(vec![
                Ok([echo(11, 2), err_dgram(11, 0), echo(12, 3), err_dgram(12, 0)].concat()),
                Ok(gen_dgram(14)),
                Ok(err_dgram(14, 0)),
            ]),
        )
        .expect("ok");
        let got: Vec<Option<u64>> = (0..2)
            .map(|i| ack.rule_handle(i).map(|h| h.get()))
            .collect();
        assert_eq!(got, vec![Some(2), Some(3)]);

        let e = run(
            &b,
            Duration::from_secs(5),
            |_| Ok(()),
            script(vec![
                Ok([echo(11, 2), err_dgram(11, 0), err_dgram(12, 0)].concat()),
                Ok(gen_dgram(14)),
                Ok(err_dgram(14, 0)),
            ]),
        )
        .expect_err("missing echo");
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
    }

    /// NET-11: 本体の ACK が揃った後に別データグラムで届く END の非 0 errno を見逃さない。
    #[test]
    fn net11_end_error_in_later_datagram_is_not_success() {
        let b = batch(2);
        // 本体 seq 11,12 / END seq 13。
        let e = run(
            &b,
            Duration::from_secs(5),
            |_| Ok(()),
            script(vec![
                Ok([err_dgram(11, 0), err_dgram(12, 0)].concat()),
                Ok(err_dgram(13, 12)),
                Ok(gen_dgram(14)),
                Ok(err_dgram(14, 0)),
            ]),
        )
        .expect_err("end failure");
        assert_eq!(e.outcome(), NftBatchOutcome::Aborted);
        assert_eq!(e.code(), NetErrorCode::ResourceExhausted);
        assert_eq!(e.failures().len(), 1);
    }

    /// REPAIR-5: 無応答なら Timeout / Unknown（ハングしない）。
    #[test]
    fn repair5_silent_socket_times_out() {
        let b = batch(1);
        let e = run(&b, Duration::from_millis(50), |_| Ok(()), script(vec![])).expect_err("t");
        assert_eq!(e.code(), NetErrorCode::Timeout);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
    }

    /// NET-11: 末尾の読み切りが上限に達したら成功にせず ResourceExhausted / Unknown。
    #[test]
    fn net11_trailing_cap_is_unknown_not_success() {
        let b = batch(1);
        let mut first = true;
        let e = run(
            &b,
            Duration::from_secs(5),
            |_| Ok(()),
            move |_| {
                if std::mem::take(&mut first) {
                    Ok(err_dgram(11, 0))
                } else {
                    Ok(Vec::new())
                }
            },
        )
        .expect_err("cap");
        assert_eq!(e.code(), NetErrorCode::ResourceExhausted);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
    }

    /// NET-11: 本体の失敗が判定済みでも、同期点まで読み切り、別データグラムの END の失敗も失敗一覧に含む。
    #[test]
    fn net11_failures_across_datagrams_are_all_collected() {
        let b = batch(2);
        // 本体 seq 11,12 / END seq 13 / 同期点 seq 14。
        let e = run(
            &b,
            Duration::from_secs(5),
            |_| Ok(()),
            script(vec![
                Ok(err_dgram(11, 17)),
                Ok(err_dgram(12, 0)),
                Ok(err_dgram(13, 12)),
                Ok(gen_dgram(14)),
                Ok(err_dgram(14, 0)),
            ]),
        )
        .expect_err("failures");
        assert_eq!(e.outcome(), NftBatchOutcome::Aborted);
        assert_eq!(e.failures().len(), 2);
    }

    /// REPAIR-5: 同期点の ACK を解析中に期限を過ぎたら成功にせず Timeout / Unknown。
    #[test]
    fn repair5_deadline_expiry_while_receiving_sync_ack_is_timeout() {
        let b = batch(1);
        let mut n = 0;
        let e = run(
            &b,
            Duration::from_millis(40),
            |_| Ok(()),
            move |_| {
                n += 1;
                match n {
                    1 => Ok(err_dgram(11, 0)),
                    2 => Ok(gen_dgram(13)),
                    _ => {
                        std::thread::sleep(Duration::from_millis(60));
                        Ok(err_dgram(13, 0))
                    }
                }
            },
        )
        .expect_err("expired");
        assert_eq!(e.code(), NetErrorCode::Timeout);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
    }

    /// REPAIR-5: 末尾の読み切り中に期限が切れたら Timeout / Unknown。
    #[test]
    fn repair5_deadline_expiry_during_trailing_is_timeout() {
        let b = batch(1);
        let mut first = true;
        let e = run(
            &b,
            Duration::from_millis(40),
            |_| Ok(()),
            move |_| {
                if std::mem::take(&mut first) {
                    Ok(err_dgram(11, 0))
                } else {
                    std::thread::sleep(Duration::from_millis(60));
                    Err(NetError::new(NetErrorCode::Timeout, "none"))
                }
            },
        )
        .expect_err("expired");
        assert_eq!(e.code(), NetErrorCode::Timeout);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
    }

    /// NET-11: 同期点の ACK より前に届いた END の失敗は成功にしない（時間窓に依存しない）。
    #[test]
    fn net11_end_error_before_barrier_ack_is_aborted() {
        let b = batch(1);
        // 本体 seq 11 / END seq 12 / 同期点 seq 13。
        let e = run(
            &b,
            Duration::from_secs(5),
            |_| Ok(()),
            script(vec![
                Ok(err_dgram(11, 0)),
                Ok(err_dgram(12, 12)),
                Ok(gen_dgram(13)),
                Ok(err_dgram(13, 0)),
            ]),
        )
        .expect_err("end failure");
        assert_eq!(e.outcome(), NftBatchOutcome::Aborted);
    }

    /// NET-11: 同期点を END の次の seq（13）で送り、ACK が来るまで成功にしない。
    #[test]
    fn net11_success_requires_barrier_ack() {
        let b = batch(1);
        let mut sent = Vec::new();
        let e = exchange(
            &b,
            false,
            &Deadline::after(Duration::from_millis(50)),
            Duration::from_millis(50),
            |_| Ok(()),
            |m| {
                sent = m.to_vec();
                Ok(())
            },
            script(vec![Ok(err_dgram(11, 0))]),
        )
        .expect_err("no barrier ack");
        assert_eq!(e.code(), NetErrorCode::Timeout);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
        assert_eq!(sent, barrier_bytes(13));
    }

    /// NET-11: 同期点は nf_tables の GETGEN 要求（type 0x0A10・REQUEST|ACK）で 20 バイト。NOOP（type 1）ではない。
    #[test]
    fn net11_barrier_is_getgen_request_bytes() {
        let bytes = encode_barrier(0x0102_0304).expect("barrier");
        assert_eq!(bytes.len(), 20);
        assert_eq!(bytes, barrier_bytes(0x0102_0304));
        let msg = crate::netlink::NlMsgIter::new(&bytes)
            .next()
            .expect("one message")
            .expect("valid");
        assert_eq!(msg.header().msg_type(), 0x0A10);
        assert_eq!(nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETGEN), 0x0A10);
        assert_eq!(msg.header().seq(), 0x0102_0304);
        assert_eq!(
            NfGenMsg::decode(msg.payload()).expect("nfgenmsg"),
            NfGenMsg::new(NFPROTO_UNSPEC, 0)
        );
    }

    /// NET-11: NEWGEN と ACK が 1 データグラムにまとまって届いても成功にする。
    #[test]
    fn net11_barrier_reply_in_one_datagram_succeeds() {
        let b = batch(1);
        let ack = run(
            &b,
            Duration::from_secs(5),
            |_| Ok(()),
            script(vec![
                Ok(err_dgram(11, 0)),
                Ok([gen_dgram(13), err_dgram(13, 0)].concat()),
            ]),
        )
        .expect("ok");
        assert_eq!(ack.body_seqs(), &[11][..]);
        assert_eq!(ack.end_seq(), 12);
    }

    /// NET-11: NEWGEN を受けずに届いた同期点の errno 0 の ACK は成功にせず DataLoss / Unknown。
    #[test]
    fn net11_barrier_ack_without_newgen_is_data_loss() {
        let b = batch(1);
        let e = run(
            &b,
            Duration::from_secs(5),
            |_| Ok(()),
            script(vec![Ok(err_dgram(11, 0)), Ok(err_dgram(13, 0))]),
        )
        .expect_err("no newgen");
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
    }

    /// NET-11: 同期点が EPERM で拒否されたら成功にせず PermissionDenied / Unknown。
    #[test]
    fn net11_barrier_rejected_is_unknown() {
        let b = batch(1);
        let e = run(
            &b,
            Duration::from_secs(5),
            |_| Ok(()),
            script(vec![Ok(err_dgram(11, 0)), Ok(err_dgram(13, 1))]),
        )
        .expect_err("eperm");
        assert_eq!(e.code(), NetErrorCode::PermissionDenied);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
    }

    /// NET-11: END の失敗が同期点の NEWGEN より前に届けば Aborted（END の位置で記録する）。
    #[test]
    fn net11_end_error_before_newgen_is_aborted() {
        let b = batch(1);
        let e = run(
            &b,
            Duration::from_secs(5),
            |_| Ok(()),
            script(vec![
                Ok(err_dgram(11, 0)),
                Ok(err_dgram(12, 12)),
                Ok(gen_dgram(13)),
                Ok(err_dgram(13, 0)),
            ]),
        )
        .expect_err("end failure");
        assert_eq!(e.outcome(), NftBatchOutcome::Aborted);
        assert_eq!(
            e.failures()
                .iter()
                .map(|f| (f.position(), f.seq(), f.errno()))
                .collect::<Vec<_>>(),
            vec![(crate::nftables_batch::NftBatchPosition::End, 12, 12)]
        );
    }

    /// NET-11: END の失敗が先に届いても打ち切らず、後続データグラムの本体の失敗まで全件集める。
    #[test]
    fn net11_end_failure_then_body_failure_are_all_collected() {
        let b = batch(2);
        // 本体 seq 11,12 / END seq 13 / 同期点 seq 14。
        let e = run(
            &b,
            Duration::from_secs(5),
            |_| Ok(()),
            script(vec![
                Ok([err_dgram(11, 0), err_dgram(13, 12)].concat()),
                Ok(err_dgram(12, 17)),
                Ok(gen_dgram(14)),
                Ok(err_dgram(14, 0)),
            ]),
        )
        .expect_err("failures");
        assert_eq!(e.outcome(), NftBatchOutcome::Aborted);
        assert_eq!(
            e.failures()
                .iter()
                .map(|f| (f.position(), f.seq(), f.errno()))
                .collect::<Vec<_>>(),
            vec![
                (
                    crate::nftables_batch::NftBatchPosition::Body { index: 1 },
                    12,
                    17
                ),
                (crate::nftables_batch::NftBatchPosition::End, 13, 12)
            ]
        );
    }

    /// NET-11: 権限不足では BEGIN と同期点がともに EPERM。同期点の拒否を読み切りの印として Aborted にする。
    #[test]
    fn net11_begin_eperm_with_rejected_barrier_is_aborted() {
        let b = batch(1);
        let mut sent = Vec::new();
        let e = exchange(
            &b,
            false,
            &Deadline::after(Duration::from_secs(5)),
            Duration::from_secs(5),
            |_| Ok(()),
            |m| {
                sent = m.to_vec();
                Ok(())
            },
            script(vec![Ok(err_dgram(10, 1)), Ok(err_dgram(13, 1))]),
        )
        .expect_err("eperm");
        assert_eq!(sent, barrier_bytes(13));
        assert_eq!(e.outcome(), NftBatchOutcome::Aborted);
        assert_eq!(e.code(), NetErrorCode::PermissionDenied);
        assert_eq!(
            e.failures()
                .iter()
                .map(|f| (f.position(), f.seq(), f.errno()))
                .collect::<Vec<_>>(),
            vec![(crate::nftables_batch::NftBatchPosition::Begin, 10, 1)]
        );
    }

    /// NET-11: 同期点を送れなければ Unknown。
    #[test]
    fn net11_barrier_send_failure_is_unknown() {
        let b = batch(1);
        let e = exchange(
            &b,
            false,
            &Deadline::after(Duration::from_secs(5)),
            Duration::from_secs(5),
            |_| Ok(()),
            |_| Err(NetError::new(NetErrorCode::Internal, "boom")),
            script(vec![Ok(err_dgram(11, 0))]),
        )
        .expect_err("barrier send");
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
    }

    /// NET-11: 実カーネルは同期点（GETGEN + NLM_F_ACK）に必ず応答する。CAP_NET_ADMIN があれば NEWGEN と
    /// errno 0 の ACK の 2 データグラム、なければ nfnetlink の入口で EPERM の 1 データグラム（権限不足の
    /// バッチは BEGIN でも EPERM になるため矛盾しない）。完了まで上限つきで読む。
    #[test]
    fn net11_kernel_answers_barrier() {
        let s = NetlinkNetfilterSocket::open().expect("open");
        s.inner
            .send(&encode_barrier(7).expect("barrier"))
            .expect("send");
        let mut c = NftBatchAckCollector::new(&batch(1));
        c.set_barrier(7);
        let deadline = Deadline::after(Duration::from_secs(5));
        for _ in 0..MAX_TRAILING_DATAGRAMS {
            if c.barrier_reached() {
                break;
            }
            let data = s.inner.recv(deadline.remaining()).expect("recv");
            c.feed(&data).expect("valid sync reply");
        }
        // 0: CAP_NET_ADMIN あり（NEWGEN の後の成功 ACK）。1: EPERM。
        let errno = c.barrier_reply().expect("sync request answered");
        assert!(errno == 0 || errno == 1, "unexpected sync errno {errno}");
    }

    /// REPAIR-5: 期限後に届いた ACK は成功にせず Timeout に揃える。
    #[test]
    fn repair5_late_ack_after_deadline_is_timeout() {
        let b = batch(1);
        let total = Duration::from_millis(30);
        let mut items = vec![Ok(err_dgram(11, 0))];
        let e = run(
            &b,
            total,
            |_| Ok(()),
            move |_| {
                std::thread::sleep(Duration::from_millis(60));
                items
                    .pop()
                    .unwrap_or_else(|| Err(NetError::new(NetErrorCode::Timeout, "n")))
            },
        )
        .expect_err("late");
        assert_eq!(e.code(), NetErrorCode::Timeout);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
    }

    /// REPAIR-5: 送信前に期限が切れていれば送らない（NotSent）。
    #[test]
    fn repair5_expired_before_send_is_not_sent() {
        let b = batch(1);
        let mut sent = false;
        let e = run(
            &b,
            Duration::ZERO,
            |_| {
                sent = true;
                Ok(())
            },
            script(vec![]),
        )
        .expect_err("expired");
        assert!(!sent);
        assert_eq!(e.code(), NetErrorCode::Timeout);
        assert_eq!(e.outcome(), NftBatchOutcome::NotSent);
    }

    /// NET-3・NET-11: `seq` への `errno` だけが返った 1 バッチ（BEGIN = 10。`n` 件の本体・END・同期点が続く）の判定。
    fn judge(n: usize, failure: Option<(u32, i32)>, sync: bool) -> Result<(), NftGenerationError> {
        let end = batch(n).end_seq();
        let mut replies = Vec::from_iter(failure.map(|(seq, errno)| Ok(err_dgram(seq, errno))));
        if sync {
            replies.extend([Ok(gen_dgram(end + 1)), Ok(err_dgram(end + 1, 0))]);
        }
        let total = Duration::from_secs(5);
        let deadline = Deadline::after(total);
        let recv = script(replies);
        exchange(
            &batch(n),
            n == 0,
            &deadline,
            total,
            |_| Ok(()),
            |_| Ok(()),
            recv,
        )?;
        Ok(())
    }

    /// NET-3・NET-11: 85 は BEGIN・本体・END のどれに付いても `Changed`。ほかの errno と、同期点まで読めず
    /// 結果が不明なもの（85 を受けていても）は `Batch`。空のまとまりは同期点まで失敗が無ければ成功。
    #[test]
    fn net3_generation_change_is_separated_from_other_failures() {
        assert_eq!(judge(0, None, true), Ok(()));
        for (n, seq) in [(0, 10), (0, 11), (3, 10), (3, 11), (3, 13), (3, 14)] {
            let got = judge(n, Some((seq, 85)), true);
            assert_eq!(got, Err(NftGenerationError::Changed), "{n} {seq}");
        }
        for (n, failure, sync, want) in [
            (0, Some((10, 1)), true, NftBatchOutcome::Aborted),
            (0, None, false, NftBatchOutcome::Unknown),
            (1, Some((10, 85)), false, NftBatchOutcome::Unknown),
        ] {
            match judge(n, failure, sync) {
                Err(NftGenerationError::Batch(e)) => assert_eq!(e.outcome(), want),
                other => panic!("unexpected result {other:?}"),
            }
        }
    }

    /// NET-11: 空バッチは送らずに InvalidArgument / NotSent。
    #[test]
    fn empty_batch_is_rejected_before_send() {
        let b = batch(0);
        let mut sent = false;
        let e = run(
            &b,
            Duration::from_secs(5),
            |_| {
                sent = true;
                Ok(())
            },
            script(vec![]),
        )
        .expect_err("empty");
        assert!(!sent);
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        assert_eq!(e.outcome(), NftBatchOutcome::NotSent);
    }

    /// NET-11: 受信の ENOBUFS は待ち続けず ResourceExhausted / Unknown（後続の recv を呼ばない）。
    #[test]
    fn enobufs_on_recv_is_resource_exhausted_unknown() {
        let b = batch(1);
        let mut calls = 0;
        let e = run(
            &b,
            Duration::from_secs(5),
            |_| Ok(()),
            |_| {
                calls += 1;
                Err(NetError::new(
                    NetErrorCode::ResourceExhausted,
                    "recvfrom failed: errno 105",
                ))
            },
        )
        .expect_err("enobufs");
        assert_eq!(calls, 1);
        assert_eq!(e.code(), NetErrorCode::ResourceExhausted);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
    }

    /// NET-11: 送信の EMSGSIZE は ResourceExhausted / NotSent。部分送信は Unknown。
    #[test]
    fn send_errors_map_to_outcome() {
        let b = batch(1);
        let e = run(
            &b,
            Duration::from_secs(5),
            |_| {
                Err(NetError::new(
                    NetErrorCode::ResourceExhausted,
                    "sendto failed: errno 90",
                ))
            },
            script(vec![]),
        )
        .expect_err("emsgsize");
        assert_eq!(e.code(), NetErrorCode::ResourceExhausted);
        assert_eq!(e.outcome(), NftBatchOutcome::NotSent);
        let e = run(
            &b,
            Duration::from_secs(5),
            |_| {
                Err(NetError::new(
                    NetErrorCode::DataLoss,
                    "partial netlink send: 1 of 2 bytes",
                ))
            },
            script(vec![]),
        )
        .expect_err("partial");
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
    }

    /// NET-11: 失敗を返した応答は Aborted で位置を特定する。
    #[test]
    fn net11_exchange_reports_failed_message() {
        let b = batch(2);
        let e = run(
            &b,
            Duration::from_secs(5),
            |_| Ok(()),
            script(vec![
                Ok([err_dgram(11, 0), err_dgram(12, 17)].concat()),
                Ok(gen_dgram(14)),
                Ok(err_dgram(14, 0)),
            ]),
        )
        .expect_err("fail");
        assert_eq!(e.outcome(), NftBatchOutcome::Aborted);
        assert_eq!(e.code(), NetErrorCode::AlreadyExists);
        assert_eq!(e.failures().len(), 1);
    }

    /// NET-11: 次の seq は END の次で、0 を飛ばす。
    #[test]
    fn seq_allocation_advances_past_end_and_skips_zero() {
        assert_eq!(seq_after(5), 6);
        assert_eq!(seq_after(u32::MAX), 1);
    }

    /// REPAIR-5: 門の順番待ちも期限で打ち切る（NotSent / Timeout）。
    #[test]
    fn repair5_gate_wait_is_bounded() {
        let s = NetlinkNetfilterSocket::open().expect("open");
        let _held = s
            .gate
            .acquire(
                &Deadline::after(Duration::from_secs(5)),
                Duration::from_secs(5),
            )
            .expect("gate");
        let e = s
            .send_batch(Duration::from_millis(50), push_body)
            .expect_err("gate wait");
        assert_eq!(e.code(), NetErrorCode::Timeout);
        assert_eq!(e.outcome(), NftBatchOutcome::NotSent);
    }

    /// REPAIR-4: 送信前に失敗するバッチも NftBatch として 1 件記録される。fill の失敗は NotSent。
    #[test]
    fn repair4_send_batch_is_recorded_and_seq_advances() {
        let collect = Arc::new(Collect::default());
        let s = NetlinkNetfilterSocket::open_with_recorder(collect.clone()).expect("open");
        let e = s
            .send_batch(Duration::from_secs(5), |_| {
                Err(NetError::new(NetErrorCode::InvalidArgument, "bad"))
            })
            .expect_err("fill");
        assert_eq!(e.outcome(), NftBatchOutcome::NotSent);
        let e = s
            .send_batch(Duration::from_secs(5), |_| Ok(()))
            .expect_err("empty");
        assert_eq!(e.code(), NetErrorCode::InvalidArgument);
        assert_eq!(s.next_seq.load(Ordering::Relaxed), 4);
        let nft: Vec<_> = collect
            .kinds()
            .into_iter()
            .filter(|k| k.0 == NetOpKind::NftBatch)
            .collect();
        assert_eq!(
            nft,
            vec![
                (NetOpKind::NftBatch, NetOpOutcome::Failure),
                (NetOpKind::NftBatch, NetOpOutcome::Failure)
            ]
        );
    }

    /// NET-11: 複数スレッドから共有できる。
    /// NET-11: seq 空間が最大バッチに足りない位置では 1 へ戻し、バッチ内に 0 を含めない。
    #[test]
    fn net11_reserve_first_seq_avoids_zero_inside_batch() {
        assert_eq!(reserve_first_seq(1), 1);
        assert_eq!(reserve_first_seq(0), 1);
        assert_eq!(reserve_first_seq(u32::MAX), 1);
        assert_eq!(reserve_first_seq(u32::MAX - 1), 1);
        assert_eq!(reserve_first_seq(u32::MAX - MAX_SEQ_PER_BATCH + 1), 1);
        let ok = u32::MAX - MAX_SEQ_PER_BATCH;
        assert_eq!(reserve_first_seq(ok), ok);
        // 最大バッチ（最小サイズの本体で埋めた場合）でも周回しない。
        assert!(u64::from(ok) + u64::from(MAX_SEQ_PER_BATCH) <= u64::from(u32::MAX));
    }

    /// REPAIR-5: fill が期限を超えて戻った場合は何も送らず Timeout / NotSent。
    #[test]
    fn repair5_expired_after_fill_is_not_sent() {
        let sock = NetlinkNetfilterSocket::open().expect("open");
        let e = sock
            .send_batch(Duration::from_millis(20), |b| {
                std::thread::sleep(Duration::from_millis(60));
                push_body(b)
            })
            .expect_err("expired");
        assert_eq!(e.code(), NetErrorCode::Timeout);
        assert_eq!(e.outcome(), NftBatchOutcome::NotSent);
    }

    #[test]
    fn socket_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<NetlinkNetfilterSocket>();
    }
}

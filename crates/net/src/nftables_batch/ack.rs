//! nf_tables バッチの ACK / エラー判定と構造化エラー（TASK-137.3・NET-11・REPAIR-2・REPAIR-5・MS-8・#306）。
//!
//! `NetlinkNetfilterSocket::send_batch`（同 crate の `socket`。Linux のみ）が受信した
//! データグラムを [`NftBatchAckCollector`] へ渡し、バッチ内の本体メッセージごとの ACK / `NLMSG_ERROR` を
//! 集める。ソケット I/O を持たない純粋な状態機械なので、判定ロジックは scripted なデータグラムで
//! 単体テストする。errno の分類に Linux 値（`netlink_route::classify_errno`）を使うため、
//! 本モジュールも Linux でのみビルドされる。
//!
//! # カーネルの挙動（`net/netfilter/nfnetlink.c`）と判定規則
//!
//! - バッチは all-or-nothing。本体にエラーがあっても処理は止まらず、全エラーを積んだうえでバッチ全体を
//!   abort し、ACK / エラー列を送信順に配送する。よって他の本体の errno 0 の ACK は「適用済み」を意味せず、
//!   1 件でも失敗があれば [`NftBatchOutcome::Aborted`]（何も適用されていない）になる
//! - commit の失敗は最初の本体の seq に返り、同じ seq の errno 0 と重なるため `Unknown` になる（安全側）
//! - 権限不足（`CAP_NET_ADMIN` なし）の `-EPERM` や `-ENOMEM` はバッチ先頭（BEGIN）の seq に対して返る。
//!   BEGIN / END の非 0 errno は [`NftBatchPosition::Begin`] / [`NftBatchPosition::End`] として記録し、バッチ全体の失敗なので本体の判定が揃っていなくても「判定済み」（[`Progress::Decided`]）にする。
//!   ただし即座には確定せず、同期点まで読んで後続や別データグラムの失敗も `failures()` に集める（NET-11）
//! - BEGIN / END への errno 0 の ACK は許容して無視する（カーネル版数で返る場合がある）
//! - 判定済みの条件は「本体の全 seq に判定が揃う」または「BEGIN / END が失敗した」。END は `NLM_F_ACK` を
//!   持たず成功時は無応答のため待てないが、失敗が別データグラムで届き得る。そこで判定後に同期点
//!   （`NFT_MSG_GETGEN` + `NLM_F_ACK` の別要求）を送り、その応答が届くまで読む（`socket::drain_until_barrier`）。
//!   応答は FIFO のため、同期点への応答より前の応答はすべて `feed` 済みになり、
//!   [`NftBatchAckCollector::conclude`] で最終判定する。時間の経過で「終わり」と推定しない
//! - 同期点への応答は `NFT_MSG_NEWGEN`（同じ seq）→ errno 0 の `NLMSG_ERROR` の順に届く。NEWGEN を受けずに届いた
//!   errno 0 の ACK、同期点の seq を持つそれ以外の type、同じ seq の 2 通目の NEWGEN、ACK / エラー後の NEWGEN は
//!   `DataLoss`（カーネル応答の境界検査）
//! - 同期点の NEWGEN は外部入力として nfgenmsg を照合する（NET-3・SEC-1）。ペイロードは 4 バイト以上、version は
//!   `NFNETLINK_V0`、family は `NFPROTO_UNSPEC`（`nf_tables_fill_gen_info` が固定する値）でなければ `DataLoss`。
//!   `res_id`（世代番号）・flags・属性は見ない（REPAIR-3。版番号の読み取りは `NftGeneration::decode`）。拒否は `Unknown`（上位は quarantine 側）
//! - 同期点が非 0 errno で拒否された場合（権限不足のバッチでは同期点も `EPERM`）も、バッチより後に処理された
//!   要求への応答なので読み切りの印になる。失敗を集めていれば `Aborted`、なければ適用状態を確認できないので
//!   `Unknown` にする
//!
//! # NEWRULE の echo 応答（ルールハンドルの取得。NET-3・CRI-2・SEC-1）
//!
//! `NLM_F_ECHO` 付きで積んだ NEWRULE（`NftBatchBytes::body_echo` が真の本体）には、ACK とは別に追加したルール
//! そのものが NEWRULE メッセージとして送り元へ返り（`nlmsg_seq` は要求の seq）、ペイロードの
//! `NFTA_RULE_HANDLE`（`__be64`）にカーネルが採番したハンドルが入る。
//!
//! - 到着順: 成功したバッチでは echo → 各 ACK → 同期点の応答の順になる（`nfnetlink_rcv_batch` が ACK を最後に
//!   配送し、echo は commit の通知で先に受信キューへ入る）。本実装は両方の順を受理する。判定の決め手は「同期点
//!   までに要求した echo が揃うこと」で、順序を厳格にしても安全性は増えず、別版カーネルの差で `Unknown` になる
//!   危険だけが増えるため
//! - 送信条件: 要求の `NLM_F_ECHO` が `ctx->report` に写り、`nf_tables_rule_notify` が必ず通知を作る。echo の
//!   nfgenmsg は `family = ctx->family`・`res_id` = 世代番号（0 ではない）・version は `NFNETLINK_V0` 固定で、
//!   `NFTA_RULE_TABLE` / `NFTA_RULE_CHAIN`（NUL 込みの文字列）・`NFTA_RULE_HANDLE` が続く
//! - echo が届かない場合: (1) 通知用 skb の確保失敗は要求元のソケットを飛ばして通知されるため黙って echo が
//!   欠ける、(2) 受信キューのあふれは要求元に `ENOBUFS`（`socket` が `ResourceExhausted`・`Unknown` にする）、
//!   (3) バッチの失敗（本体のエラー・commit の失敗）は abort で echo が出ない（`-EAGAIN` の replay では最後の
//!   1 回分だけ届く）。(1) が黙って起きるため、「同期点までに要求した echo が揃わなければ `Unknown`」が必須の守り
//! - commit の NEWGEN: commit 後の世代の通知（`nf_tables_gen_notify`）は、`nfnetlink_rcv_skb_batch` が BEGIN を
//!   読み進めた後の skb の先頭、つまり最初の本体の seq と `NLM_F_ECHO` を見る。最初の本体が echo を要求していれば、
//!   その seq で NEWGEN が 1 通、echo の後・ACK の前に届く。受けるのはこの 1 通だけで、それ以外の本体・BEGIN / END・
//!   echo を要求していない場合・2 通目・version / family の不一致は `DataLoss`。通知用 skb の確保失敗で欠けうるため、
//!   届かなくても成功の判定は変えない
//!
//! ## 検証の規則
//!
//! echo は外部入力として次を fail-closed（`DataLoss`・`Unknown`）にする: echo を要求していない本体への NEWRULE・
//! 同じ本体への重複・nfgenmsg より短いペイロード・BEGIN / END の seq への NEWRULE・**nfgenmsg の family、
//! `NFTA_RULE_TABLE`、`NFTA_RULE_CHAIN` が要求（`NftBatch::push_with` が積んだバイト列から取った期待値。
//! `RuleEchoExpect`）とバイト単位で一致しないもの**（欠落・重複・ネスト・NUL の不正を含む。seq が合っていても
//! 別のルールのハンドルを採ると、後の DELRULE が別のルールを消しうるため。SEC-1）・ハンドル属性の
//! 欠落 / 重複 / 8 バイト以外 / 0（`NftRuleHandle::from_rule_attrs`）・nfgenmsg の version が `NFNETLINK_V0` 以外
//! （解釈の前提が崩れた応答）。比べるのは version・family の各 1 バイトと 2 つの名前だけで、`res_id`・flags・
//! 他の属性は見ない。エラーメッセージに名前や受信バイト列は載せない。echo を要求した本体のハンドルが同期点まで
//! に揃わない場合と、失敗を集めたのに echo や commit の NEWGEN を受けていた（矛盾する応答）場合も `Unknown`（コミット済みかもしれ
//! ないがハンドルが不明。上位は quarantine に倒す）。
//!
//! # カーネル版との照合（REPAIR-3）
//!
//! NEWGEN（`nf_tables_fill_gen_info`）と echo（`nf_tables_fill_rule_info`）の形、echo の送信条件・到着順を、
//! upstream v5.15・v6.12、stable v5.15.223・v6.12.114、Ubuntu jammy（5.15.0-203）・noble（6.8.0-149）の
//! `net/netfilter/nf_tables_api.c` / `nfnetlink.c` で確かめた。どの版も NEWGEN は family 0・version 0・
//! res_id = 世代番号で、`nf_tables_getgen` が NEWGEN を 1 通 unicast してから戻る。版による差は 2 つで、どちらも
//! 判定に影響しない。(a) BEGIN / END への errno 0 の ACK は v6.12 系にだけあり、本実装は BEGIN / END に
//! `NLM_F_ACK` を付けず判定に使わない。(b) `res_id` を作る関数が版で違う（`res_id` は照合しない）。
//! 未確認: Debian・RHEL 系などほかの distro、Ubuntu 24.04 の HWE、6.1.y・6.6.y の stable。実カーネルでの観測は
//! #1626（人間担当）。
//!
//! # 未実装範囲（REPAIR-3）
//!
//! nf_tables バッチでは extended ACK（`NETLINK_EXT_ACK`）の解釈は未実装。

use std::fmt;
use std::time::Duration;

use super::NftBatchOutcome;
use crate::error::{NetError, NetErrorCode};
use crate::netlink::{NLMSG_ERROR, NLMSG_NOOP, NlMsgIter};
use crate::netlink_route::{classify_errno, decode_nlmsgerr};
use crate::nftables_batch::{
    NFGENMSG_LEN, NFNETLINK_V0, NFNL_SUBSYS_NFTABLES, NFPROTO_UNSPEC, NfGenMsg, NftBatchBytes,
    RuleEchoExpect, nfnl_msg_type,
};
use crate::nftables_rules::{NFT_MSG_NEWRULE, NftRuleHandle, rule_table_chain_attrs};

/// nf_tables の世代番号の照会（`linux/netfilter/nf_tables.h` の `NFT_MSG_GETGEN`）。同期点に使う。
pub(crate) const NFT_MSG_GETGEN: u8 = 16;
/// `NFT_MSG_GETGEN` への応答（`NFT_MSG_NEWGEN`）。
pub(crate) const NFT_MSG_NEWGEN: u8 = 15;
/// 同期点への応答 `NFT_MSG_NEWGEN` の `nlmsg_type`（0x0A0F）。
const NEWGEN_TYPE: u16 = nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWGEN);
/// `NLM_F_ECHO` に対する応答 `NFT_MSG_NEWRULE` の `nlmsg_type`（0x0A06）。
const NEWRULE_TYPE: u16 = nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWRULE);

/// BEGIN に付けた版番号が今の版と違うときのカーネルの応答（`asm-generic/errno.h` の `ERESTART`）。
const ERESTART: i32 = 85;

/// 失敗したメッセージのバッチ内位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum NftBatchPosition {
    /// `NFNL_MSG_BATCH_BEGIN`（権限不足などバッチ全体の失敗）。
    Begin,
    /// 本体メッセージ。`index` は `NftBatchBytes::body_seqs` の何番目か（0 始まり）。
    Body {
        /// 積んだ順の添字。
        index: usize,
    },
    /// `NFNL_MSG_BATCH_END`。
    End,
}

impl fmt::Display for NftBatchPosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Begin => f.write_str("begin"),
            Self::Body { index } => write!(f, "body[{index}]"),
            Self::End => f.write_str("end"),
        }
    }
}

/// カーネルが失敗を返した 1 メッセージ（どのメッセージが何で失敗したか。NET-11）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NftMessageFailure {
    position: NftBatchPosition,
    seq: u32,
    errno: i32,
    code: NetErrorCode,
}

impl NftMessageFailure {
    /// バッチ内の位置。
    pub fn position(&self) -> NftBatchPosition {
        self.position
    }

    /// 失敗したメッセージの `nlmsg_seq`。
    pub fn seq(&self) -> u32 {
        self.seq
    }

    /// カーネルが返した正の errno。
    pub fn errno(&self) -> i32 {
        self.errno
    }

    /// errno を分類した機械可読なコード（ERR-1）。
    pub fn code(&self) -> NetErrorCode {
        self.code
    }
}

/// バッチ送信の構造化エラー（`code` / `message` に加え、失敗メッセージの一覧と適用状態を持つ）。
///
/// `message` は英語で、件数・添字・seq・errno の数値だけを載せる（テーブル名や受信バイト列は載せない）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NftBatchError {
    error: NetError,
    outcome: NftBatchOutcome,
    failures: Vec<NftMessageFailure>,
}

impl NftBatchError {
    /// 送信前の失敗（空バッチ・期限切れ・組み立て失敗・送信拒否）。
    pub(crate) fn not_sent(error: NetError) -> Self {
        Self {
            error,
            outcome: NftBatchOutcome::NotSent,
            failures: Vec::new(),
        }
    }

    /// 送信後に適用されたか不明な失敗（部分送信など。失敗一覧は空）。
    pub(crate) fn unknown_outcome(error: NetError) -> Self {
        Self {
            error,
            outcome: NftBatchOutcome::Unknown,
            failures: Vec::new(),
        }
    }

    /// 機械可読な分類。`Aborted` ではカーネルが返した先頭の失敗の分類。
    pub fn code(&self) -> NetErrorCode {
        self.error.code()
    }

    /// 英語のメッセージ。
    pub fn message(&self) -> &str {
        self.error.message()
    }

    /// バッチが適用されたか。
    pub fn outcome(&self) -> NftBatchOutcome {
        self.outcome
    }

    /// 失敗したメッセージの一覧（Begin・本体の添字順・End の順）。
    pub fn failures(&self) -> &[NftMessageFailure] {
        &self.failures
    }
}

impl fmt::Display for NftBatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for NftBatchError {}

impl From<NftBatchError> for NetError {
    fn from(e: NftBatchError) -> Self {
        e.error
    }
}

/// 版番号つきの投入の失敗（NET-3・NET-11・SEC-1）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NftGenerationError {
    /// 版番号を読んだ後にルールセットが変わっていた。カーネルが断り、何も適用していないと確定している。
    /// 版番号の読み取りからやり直せる。
    Changed,
    /// それ以外の失敗。適用されたかどうかは [`NftBatchError::outcome`] に従う。
    Batch(NftBatchError),
}

impl From<NftBatchError> for NftGenerationError {
    /// `ERESTART` は BEGIN 以外の seq で返ることもある（モジュール読み込み後の再処理）ため、位置は問わない。
    fn from(e: NftBatchError) -> Self {
        let changed =
            e.outcome == NftBatchOutcome::Aborted && e.failures.iter().any(|f| f.errno == ERESTART);
        if changed {
            Self::Changed
        } else {
            Self::Batch(e)
        }
    }
}

/// 全メッセージが成功した結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftBatchAck {
    begin_seq: u32,
    end_seq: u32,
    body_seqs: Vec<u32>,
    /// 本体ごとの echo で得たルールハンドル（`body_seqs` と同じ添字。echo 未要求は `None`）。
    rule_handles: Vec<Option<NftRuleHandle>>,
}

impl NftBatchAck {
    /// BEGIN の seq。
    pub fn begin_seq(&self) -> u32 {
        self.begin_seq
    }

    /// END の seq。
    pub fn end_seq(&self) -> u32 {
        self.end_seq
    }

    /// ACK を確認した本体メッセージの seq（積んだ順）。
    pub fn body_seqs(&self) -> &[u32] {
        &self.body_seqs
    }

    /// `index` 番目の本体の echo 応答から得たルールハンドル。echo を要求していない本体・範囲外は `None`
    /// （echo を要求した本体のハンドルが欠けた結果は成功にならない）。
    pub fn rule_handle(&self, index: usize) -> Option<NftRuleHandle> {
        self.rule_handles.get(index).copied().flatten()
    }
}

/// [`NftBatchAckCollector::feed`] の経過。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Progress {
    /// 判定が揃っていない。次のデータグラムを待つ。
    Pending,
    /// 本体の全 seq の判定が揃った、または BEGIN / END が失敗した。成功・失敗はまだ確定せず、
    /// 同期点への応答まで読んでから [`NftBatchAckCollector::conclude`] で確定する。
    Decided,
}

/// 1 バッチ分の応答を集めて判定する状態機械。
///
/// 前提: ソケットが seq をバッチごとに一意に採番する（`[begin_seq..=end_seq]` の外の seq は以前に
/// 時間切れしたバッチの遅延応答として破棄できる）。マルチキャスト購読はなく、カーネル発の
/// 非要求メッセージは来ない。
#[derive(Debug)]
pub(crate) struct NftBatchAckCollector {
    begin_seq: u32,
    end_seq: u32,
    body_seqs: Vec<u32>,
    /// 本体ごとの判定済みフラグ（`body_seqs` と同じ添字）。
    seen: Vec<bool>,
    pending: usize,
    /// 本体ごとの echo 要求（`NftBatchBytes::body_echo`）と、受理した echo のルールハンドル。
    echo_expected: Vec<Option<RuleEchoExpect>>,
    rule_handles: Vec<Option<NftRuleHandle>>,
    /// commit の NEWGEN（最初の本体の seq に届く）を受けたか。
    commit_gen_seen: bool,
    failures: Vec<NftMessageFailure>,
    /// BEGIN / END の非 0 errno か `ERESTART` を受けたか（残りの本体の判定を待たずに判定済みにする）。
    marker_failed: bool,
    /// 判定後に送る同期点（`NFT_MSG_GETGEN` + `NLM_F_ACK`）の seq と、その応答 NEWGEN を受けたか。
    barrier_seq: Option<u32>,
    barrier_gen_seen: bool,
    /// 同期点への `NLMSG_ERROR` の errno（`Some(0)` は成功の ACK）。`Some` になれば読み切りの印。
    barrier_reply: Option<i32>,
}

fn data_loss(msg: impl Into<String>) -> NetError {
    NetError::new(NetErrorCode::DataLoss, msg)
}

impl NftBatchAckCollector {
    /// 閉じたバッチの seq 構成から作る。保持する件数は `NftBatch` の長さ上限で有界。
    pub(crate) fn new(batch: &NftBatchBytes) -> Self {
        let body_seqs = batch.body_seqs().to_vec();
        Self {
            begin_seq: batch.begin_seq(),
            end_seq: batch.end_seq(),
            seen: vec![false; body_seqs.len()],
            pending: body_seqs.len(),
            echo_expected: (0..body_seqs.len())
                .map(|i| batch.body_echo_expect(i).cloned())
                .collect(),
            rule_handles: vec![None; body_seqs.len()],
            body_seqs,
            commit_gen_seen: false,
            failures: Vec::new(),
            marker_failed: false,
            barrier_seq: None,
            barrier_gen_seen: false,
            barrier_reply: None,
        }
    }

    /// 同期点の seq を登録する。カーネルは送信ごとに全応答を積み終えてから戻り、応答は FIFO で届くため、
    /// 後続の同期点への応答が届けば、それより前（END の失敗を含む）の応答はすべて `feed` 済みになる。
    pub(crate) fn set_barrier(&mut self, seq: u32) {
        self.barrier_seq = Some(seq);
        self.barrier_gen_seen = false;
        self.barrier_reply = None;
    }

    /// 同期点への応答（`NLMSG_ERROR`。成功・失敗を問わない）を受け、読み切りが完了したか。
    pub(crate) fn barrier_reached(&self) -> bool {
        self.barrier_reply.is_some()
    }

    /// 同期点への応答の errno（未着は `None`、成功の ACK は `Some(0)`）。判定は `conclude` が行うため試験用。
    #[cfg(test)]
    pub(crate) fn barrier_reply(&self) -> Option<i32> {
        self.barrier_reply
    }

    /// `seq` が指すバッチ内の位置。範囲外（遅延応答）は `None`。
    fn locate(&self, seq: u32) -> Option<NftBatchPosition> {
        if seq == self.begin_seq {
            return Some(NftBatchPosition::Begin);
        }
        if seq == self.end_seq {
            return Some(NftBatchPosition::End);
        }
        let index = usize::try_from(seq.wrapping_sub(self.begin_seq))
            .ok()?
            .checked_sub(1)?;
        (self.body_seqs.get(index) == Some(&seq)).then_some(NftBatchPosition::Body { index })
    }

    fn record(&mut self, position: NftBatchPosition, seq: u32, errno: i32) {
        self.failures.push(NftMessageFailure {
            position,
            seq,
            errno,
            code: classify_errno(errno),
        });
    }

    /// 受信した 1 データグラム（外部入力）を判定する。
    pub(crate) fn feed(&mut self, datagram: &[u8]) -> Result<Progress, NftBatchError> {
        for item in NlMsgIter::new(datagram) {
            let msg = item.map_err(|e| self.unknown(data_loss(e.message().to_string())))?;
            let h = msg.header();
            if self.barrier_seq == Some(h.seq()) {
                self.feed_barrier(h.msg_type(), h.seq(), msg.payload())?;
                continue;
            }
            let Some(position) = self.locate(h.seq()) else {
                // 以前に時間切れしたバッチの遅延応答。
                continue;
            };
            if h.msg_type() == NLMSG_NOOP {
                continue;
            }
            if h.msg_type() == NEWRULE_TYPE {
                self.feed_rule_echo(position, h.seq(), &msg)?;
                continue;
            }
            if h.msg_type() == NEWGEN_TYPE {
                self.feed_commit_gen(position, h.seq(), msg.payload())?;
                continue;
            }
            if h.msg_type() != NLMSG_ERROR {
                return Err(self.unknown(data_loss(format!(
                    "unexpected netlink message type {} for batch seq {}",
                    h.msg_type(),
                    h.seq()
                ))));
            }
            let ack = decode_nlmsgerr(msg.payload()).map_err(|e| self.unknown(e))?;
            if ack.request_seq().is_some_and(|s| s != h.seq()) {
                return Err(self.unknown(data_loss(format!(
                    "nlmsgerr for batch seq {} embeds a different request seq",
                    h.seq()
                ))));
            }
            let errno = ack.errno();
            match position {
                NftBatchPosition::Begin | NftBatchPosition::End => {
                    if errno != 0 {
                        if self.failures.iter().any(|f| f.position == position) {
                            return Err(self.unknown(data_loss(format!(
                                "duplicate verdict for batch seq {}",
                                h.seq()
                            ))));
                        }
                        // バッチ全体の失敗。本体の判定を待たずに判定済みにするが、後続の失敗も集めるため
                        // ここでは確定しない（同期点まで読む）。
                        self.record(position, h.seq(), errno);
                        self.marker_failed = true;
                    }
                }
                NftBatchPosition::Body { index } => {
                    let Some(seen) = self.seen.get_mut(index) else {
                        continue;
                    };
                    if *seen {
                        return Err(self.unknown(data_loss(format!(
                            "duplicate verdict for batch seq {}",
                            h.seq()
                        ))));
                    }
                    *seen = true;
                    self.pending = self.pending.saturating_sub(1);
                    if errno != 0 {
                        self.record(position, h.seq(), errno);
                    }
                    // 版の不一致はバッチ全体の失敗で、ほかの本体への応答は来ない。
                    self.marker_failed |= errno == ERESTART;
                }
            }
        }
        if self.pending > 0 && !self.marker_failed {
            return Ok(Progress::Pending);
        }
        Ok(Progress::Decided)
    }

    /// 同期点への応答まで読んだ後の最終判定（NET-11）。
    ///
    /// - 同期点への応答が未着: 読み切れていないので `Internal`（`Unknown`。呼び出し側の誤用の防御）
    /// - 失敗を 1 件以上集めた: 全件を並べて `Aborted`（同期点への応答の errno によらない）
    /// - 同期点が非 0 errno: 適用状態を確認できないので `Unknown`
    /// - 本体の判定が欠けている: `Internal`（`Unknown`。判定済みの条件から起こらない防御）
    /// - それ以外: 全本体が errno 0 で成功
    pub(crate) fn conclude(&self) -> Result<NftBatchAck, NftBatchError> {
        let Some(errno) = self.barrier_reply else {
            return Err(self.unknown(NetError::new(
                NetErrorCode::Internal,
                "nf_tables batch verdict concluded before the sync reply",
            )));
        };
        if !self.failures.is_empty() {
            // 失敗を集めたバッチはカーネルが abort しており echo も commit の NEWGEN も出ないはず。
            // 受けていたら矛盾する応答で、適用状態を断定できない。
            if self.commit_gen_seen {
                return Err(self.unknown(data_loss(
                    "commit generation reply received for a batch the kernel rejected",
                )));
            }
            if self.rule_handles.iter().any(Option::is_some) {
                return Err(self.unknown(data_loss(
                    "rule echo received for a batch the kernel rejected",
                )));
            }
            return Err(self.aborted());
        }
        if errno != 0 {
            return Err(self.unknown(NetError::new(
                classify_errno(errno),
                format!("sync request failed with errno {errno}"),
            )));
        }
        if self.pending > 0 {
            return Err(self.unknown(NetError::new(
                NetErrorCode::Internal,
                format!(
                    "nf_tables batch concluded with {} of {} body verdicts missing",
                    self.pending,
                    self.body_seqs.len()
                ),
            )));
        }
        let missing = self
            .echo_expected
            .iter()
            .zip(&self.rule_handles)
            .filter(|(want, got)| want.is_some() && got.is_none())
            .count();
        if missing > 0 {
            return Err(self.unknown(data_loss(format!(
                "{missing} requested rule echo(es) missing at the sync reply"
            ))));
        }
        Ok(NftBatchAck {
            begin_seq: self.begin_seq,
            end_seq: self.end_seq,
            body_seqs: self.body_seqs.clone(),
            rule_handles: self.rule_handles.clone(),
        })
    }

    /// echo を要求した NEWRULE への応答（echo）1 件からルールハンドルを取り出して記録する。
    /// 検証の規則はモジュール doc「NEWRULE の echo 応答」。
    fn feed_rule_echo(
        &mut self,
        position: NftBatchPosition,
        seq: u32,
        msg: &crate::netlink::NlMsg<'_>,
    ) -> Result<(), NftBatchError> {
        let NftBatchPosition::Body { index } = position else {
            return Err(self.unknown(data_loss(format!("rule echo for non-body batch seq {seq}"))));
        };
        let Some(expect) = self.echo_expected.get(index).and_then(Option::as_ref) else {
            return Err(self.unknown(data_loss(format!(
                "unrequested rule echo for batch seq {seq}"
            ))));
        };
        if self.rule_handles.get(index).copied().flatten().is_some() {
            return Err(self.unknown(data_loss(format!(
                "duplicate rule echo for batch seq {seq}"
            ))));
        }
        let nfg = NfGenMsg::decode(msg.payload()).map_err(|e| self.unknown(e))?;
        // 要求と同じルールの応答かを family・テーブル名・チェイン名・version（NFNETLINK_V0）で照合する（SEC-1）。
        // seq が合っていても別のルールのハンドルを採ると、後の DELRULE が別のルールを消しうる。
        // メッセージに名前の値や受信バイト列を載せない。res_id（世代番号）は比べない。
        let family_ok = nfg.family() == expect.family();
        let attrs = msg.attrs(NFGENMSG_LEN).map_err(|e| self.unknown(e))?;
        let identity = rule_table_chain_attrs(attrs);
        let rejected = match &identity {
            _ if nfg.version() != NFNETLINK_V0 => Some("nfnetlink version"),
            _ if !family_ok => Some("family"),
            Err(_) => Some("table or chain attribute"),
            Ok((t, _)) if t.as_slice() != expect.table() => Some("table"),
            Ok((_, c)) if c.as_slice() != expect.chain() => Some("chain"),
            Ok(_) => None,
        };
        if let Some(what) = rejected {
            return Err(self.unknown(data_loss(format!(
                "rule echo for batch seq {seq} does not match the requested {what}"
            ))));
        }
        let attrs = msg.attrs(NFGENMSG_LEN).map_err(|e| self.unknown(e))?;
        let handle = NftRuleHandle::from_rule_attrs(attrs).map_err(|e| self.unknown(e))?;
        if let Some(slot) = self.rule_handles.get_mut(index) {
            *slot = Some(handle);
        }
        Ok(())
    }

    /// commit の NEWGEN 1 通を受ける。受ける条件はモジュール doc「commit の NEWGEN」。
    fn feed_commit_gen(
        &mut self,
        position: NftBatchPosition,
        seq: u32,
        payload: &[u8],
    ) -> Result<(), NftBatchError> {
        let expected = position == NftBatchPosition::Body { index: 0 }
            && matches!(self.echo_expected.first(), Some(Some(_)));
        if !expected || self.commit_gen_seen {
            return Err(self.unknown(data_loss(format!(
                "unexpected or duplicate commit generation reply for batch seq {seq}"
            ))));
        }
        self.check_gen_header("commit", seq, payload)?;
        self.commit_gen_seen = true;
        Ok(())
    }

    /// NEWGEN の nfgenmsg を echo と同じ粒度で照合する（version 0・family 0。res_id・属性は見ない）。
    fn check_gen_header(&self, what: &str, seq: u32, payload: &[u8]) -> Result<(), NftBatchError> {
        let nfg = NfGenMsg::decode(payload).map_err(|e| self.unknown(e))?;
        let field = if nfg.version() != NFNETLINK_V0 {
            "nfnetlink version"
        } else if nfg.family() != NFPROTO_UNSPEC {
            "family"
        } else {
            return Ok(());
        };
        Err(self.unknown(data_loss(format!(
            "{what} generation reply for seq {seq} has unexpected {field}"
        ))))
    }

    /// 同期点の seq を持つ 1 メッセージを判定する（応答は NEWGEN → errno 0 の ACK の順）。
    ///
    /// NEWGEN は nfgenmsg の version が `NFNETLINK_V0`・family が `NFPROTO_UNSPEC` であることを照合し、
    /// 重複や ACK / エラー後の到着とあわせて `DataLoss` / `Unknown` で拒否する（NET-3・SEC-1）。
    ///
    /// errno 0 の ACK は、先に NEWGEN を受けていた場合だけ同期点の完了とする（応答を積めないと `nf_tables_getgen`
    /// がエラーを返し ACK が非 0 errno になるため、NEWGEN なしの errno 0 は想定外）。非 0 errno は読み切りの印として
    /// 記録し、判定は [`Self::conclude`] に委ねる。
    fn feed_barrier(
        &mut self,
        msg_type: u16,
        seq: u32,
        payload: &[u8],
    ) -> Result<(), NftBatchError> {
        match msg_type {
            NEWGEN_TYPE => {
                // 2 通目の NEWGEN と、同期点の ACK / エラーの後の NEWGEN は順序が崩れた応答。
                if self.barrier_gen_seen || self.barrier_reply.is_some() {
                    return Err(self.unknown(data_loss(format!(
                        "duplicate or late generation reply for sync seq {seq}"
                    ))));
                }
                self.check_gen_header("sync", seq, payload)?;
                self.barrier_gen_seen = true;
                Ok(())
            }
            NLMSG_NOOP => Ok(()),
            NLMSG_ERROR => {
                let ack = decode_nlmsgerr(payload).map_err(|e| self.unknown(e))?;
                if ack.request_seq().is_some_and(|s| s != seq) {
                    return Err(self.unknown(data_loss(format!(
                        "sync ack for seq {seq} embeds a different request seq"
                    ))));
                }
                if ack.errno() == 0 && !self.barrier_gen_seen {
                    return Err(self.unknown(data_loss(format!(
                        "sync ack for seq {seq} arrived without a generation reply"
                    ))));
                }
                self.barrier_reply = Some(ack.errno());
                Ok(())
            }
            other => Err(self.unknown(data_loss(format!(
                "unexpected netlink message type {other} for sync seq {seq}"
            )))),
        }
    }

    fn sorted_failures(&self) -> Vec<NftMessageFailure> {
        let mut v = self.failures.clone();
        v.sort_by_key(|f| f.position);
        v
    }

    /// カーネルが失敗を返した場合のエラー（outcome は `Aborted`）。
    pub(crate) fn aborted(&self) -> NftBatchError {
        let failures = self.sorted_failures();
        let (code, message) = match failures.first() {
            Some(first) => (
                first.code,
                format!(
                    "nf_tables batch rejected: {} message failure(s), first at {} (seq {}, errno {})",
                    failures.len(),
                    first.position,
                    first.seq,
                    first.errno
                ),
            ),
            None => (
                NetErrorCode::Internal,
                "nf_tables batch rejected".to_string(),
            ),
        };
        NftBatchError {
            error: NetError::new(code, message),
            outcome: NftBatchOutcome::Aborted,
            failures,
        }
    }

    /// 適用されたか不明なエラー（outcome は `Unknown`）。これまでに集めた失敗を添える。
    pub(crate) fn unknown(&self, error: NetError) -> NftBatchError {
        NftBatchError {
            error,
            outcome: NftBatchOutcome::Unknown,
            failures: self.sorted_failures(),
        }
    }

    /// 期限内に判定が揃わなかった場合のエラー（`Timeout`・`Unknown`。REPAIR-5）。
    pub(crate) fn timeout_error(&self, total: Duration) -> NftBatchError {
        let received = self.body_seqs.len().saturating_sub(self.pending);
        self.unknown(NetError::new(
            NetErrorCode::Timeout,
            format!(
                "no complete reply for nf_tables batch (seq {}..={}) within {} ms; {} of {} body verdicts received",
                self.begin_seq,
                self.end_seq,
                total.as_millis(),
                received,
                self.body_seqs.len()
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{NLM_F_ACK, NLM_F_ECHO, NLM_F_REQUEST, NlMsgBuilder};
    use crate::nftables_batch::{
        NFNL_SUBSYS_NFTABLES, NFPROTO_INET, NFPROTO_IPV4, NfGenMsg, NftBatch, nfnl_msg_type,
    };

    const NEWTABLE: u16 = nfnl_msg_type(NFNL_SUBSYS_NFTABLES, 0);

    fn push_body(b: &mut NftBatch) {
        b.push_with(|seq| {
            let mut m = NlMsgBuilder::new(NEWTABLE, NLM_F_REQUEST | NLM_F_ACK, seq, 0);
            NfGenMsg::new(NFPROTO_INET, 0).put_into(&mut m)?;
            Ok(m)
        })
        .expect("push");
    }

    /// 本体 `n` 件・begin_seq 100 のバッチ（begin=100, 本体=101.., end=101+n）。
    fn batch(n: usize) -> NftBatchBytes {
        let mut b = NftBatch::new(100).expect("new");
        for _ in 0..n {
            push_body(&mut b);
        }
        b.finish().expect("finish")
    }

    /// `NLMSG_ERROR` のデータグラム（errno は正値で渡す。`inner_seq` は埋め込む元ヘッダの seq）。
    fn err_dgram(seq: u32, errno: i32, inner_seq: u32) -> Vec<u8> {
        let mut b = NlMsgBuilder::new(NLMSG_ERROR, 0, seq, 0);
        let mut p = Vec::new();
        p.extend_from_slice(&(-errno).to_ne_bytes());
        p.extend_from_slice(&[0u8; 8]);
        p.extend_from_slice(&inner_seq.to_ne_bytes());
        p.extend_from_slice(&[0u8; 4]);
        b.put_fixed(&p).expect("payload");
        b.finish().expect("finish")
    }

    fn ok(seq: u32) -> Vec<u8> {
        err_dgram(seq, 0, seq)
    }

    /// 同期点 `seq` を登録し、NEWGEN → errno `errno` の応答を与えて読み切りを完了させる。
    fn reach_barrier(c: &mut NftBatchAckCollector, seq: u32, errno: i32) {
        c.set_barrier(seq);
        c.feed(&cat(&[newgen(seq), err_dgram(seq, errno, seq)]))
            .expect("barrier reply");
        assert_eq!(c.barrier_reply(), Some(errno));
    }

    fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }

    fn fail(index: usize, seq: u32, errno: i32) -> NftMessageFailure {
        NftMessageFailure {
            position: NftBatchPosition::Body { index },
            seq,
            errno,
            code: classify_errno(errno),
        }
    }

    /// NET-11: 本体 3 件すべて errno 0 なら成功で seq と件数を返す。
    #[test]
    fn net11_all_acks_succeed() {
        let mut c = NftBatchAckCollector::new(&batch(3));
        let p = c.feed(&cat(&[ok(101), ok(102), ok(103)])).expect("feed");
        assert_eq!(p, Progress::Decided);
        reach_barrier(&mut c, 105, 0);
        assert_eq!(
            c.conclude(),
            Ok(NftBatchAck {
                begin_seq: 100,
                end_seq: 104,
                body_seqs: vec![101, 102, 103],
                rule_handles: vec![None, None, None],
            })
        );
    }

    /// NET-11: 応答が複数データグラムに分かれても、揃うまで Pending。
    #[test]
    fn net11_verdicts_across_datagrams() {
        let mut c = NftBatchAckCollector::new(&batch(2));
        assert_eq!(c.feed(&ok(101)).expect("feed"), Progress::Pending);
        assert_eq!(c.feed(&ok(102)).expect("feed"), Progress::Decided);
    }

    /// NET-11: 3 件中 index 1 が EEXIST。失敗メッセージを特定し outcome は Aborted。
    #[test]
    fn net11_partial_failure_identifies_message() {
        let mut c = NftBatchAckCollector::new(&batch(3));
        let p = c
            .feed(&cat(&[ok(101), err_dgram(102, 17, 102), ok(103)]))
            .expect("decided");
        assert_eq!(p, Progress::Decided);
        reach_barrier(&mut c, 105, 0);
        let e = c.conclude().expect_err("aborted");
        assert_eq!(e.failures(), &[fail(1, 102, 17)][..]);
        assert_eq!(e.outcome(), NftBatchOutcome::Aborted);
        assert_eq!(e.code(), NetErrorCode::AlreadyExists);
        assert_eq!(
            e.message(),
            "nf_tables batch rejected: 1 message failure(s), first at body[1] (seq 102, errno 17)"
        );
    }

    /// NET-11: 複数の失敗は添字順にすべて並び、先頭の分類が code になる。
    #[test]
    fn net11_multiple_failures_are_all_listed() {
        let mut c = NftBatchAckCollector::new(&batch(3));
        let p = c
            .feed(&cat(&[
                err_dgram(103, 22, 103),
                err_dgram(101, 2, 101),
                ok(102),
            ]))
            .expect("decided");
        assert_eq!(p, Progress::Decided);
        let e = c.aborted();
        assert_eq!(e.failures(), &[fail(0, 101, 2), fail(2, 103, 22)][..]);
        assert_eq!(e.code(), NetErrorCode::NotFound);
        assert_eq!(e.outcome(), NftBatchOutcome::Aborted);
    }

    /// NET-11: 失敗を含んで判定が揃っても即確定せず、後続データグラムの失敗も `aborted` に含まれる。
    #[test]
    fn net11_failure_in_later_datagram_is_collected_after_failed() {
        let mut c = NftBatchAckCollector::new(&batch(2));
        assert_eq!(
            c.feed(&err_dgram(101, 17, 101)).expect("pending"),
            Progress::Pending
        );
        assert_eq!(c.feed(&ok(102)).expect("decided"), Progress::Decided);
        // 判定済みの後に届く END の失敗も記録し、同期点まで読んでから確定する（先の失敗も保持する）。
        assert_eq!(
            c.feed(&err_dgram(103, 12, 103)).expect("end failure"),
            Progress::Decided
        );
        reach_barrier(&mut c, 104, 0);
        let e = c.conclude().expect_err("aborted");
        assert_eq!(
            e.failures()
                .iter()
                .map(|f| (f.position(), f.seq(), f.errno()))
                .collect::<Vec<_>>(),
            vec![
                (NftBatchPosition::Body { index: 0 }, 101, 17),
                (NftBatchPosition::End, 103, 12)
            ]
        );
        assert_eq!(e.outcome(), NftBatchOutcome::Aborted);
    }

    /// NET-11: BEGIN への EPERM はバッチ全体の失敗で、本体の判定を待たずに判定済みになる。権限不足では
    /// 同期点も EPERM で拒否されるが、読み切りの印として扱い Aborted で確定する。
    #[test]
    fn net11_begin_eperm_is_batch_level() {
        let mut c = NftBatchAckCollector::new(&batch(2));
        assert_eq!(
            c.feed(&err_dgram(100, 1, 100)).expect("eperm"),
            Progress::Decided
        );
        c.set_barrier(104);
        c.feed(&err_dgram(104, 1, 104)).expect("sync eperm");
        assert!(c.barrier_reached());
        let e = c.conclude().expect_err("aborted");
        assert_eq!(
            e.failures(),
            &[NftMessageFailure {
                position: NftBatchPosition::Begin,
                seq: 100,
                errno: 1,
                code: NetErrorCode::PermissionDenied,
            }][..]
        );
        assert_eq!(e.code(), NetErrorCode::PermissionDenied);
        assert_eq!(e.outcome(), NftBatchOutcome::Aborted);
    }

    /// NET-11: END への非 0 errno も位置 End として記録し、本体の判定を待たずに判定済みになる。
    #[test]
    fn net11_end_error_is_batch_level() {
        let mut c = NftBatchAckCollector::new(&batch(1));
        assert_eq!(
            c.feed(&err_dgram(102, 12, 102)).expect("end failure"),
            Progress::Decided
        );
        let e = c.aborted();
        assert_eq!(
            e.failures()
                .iter()
                .map(|f| (f.position(), f.errno(), f.code()))
                .collect::<Vec<_>>(),
            vec![(NftBatchPosition::End, 12, NetErrorCode::ResourceExhausted)]
        );
    }

    /// NET-11: BEGIN / END への errno 0 の ACK は無視する（DataLoss にしない）。
    #[test]
    fn marker_ack_is_tolerated() {
        let mut c = NftBatchAckCollector::new(&batch(1));
        let p = c.feed(&cat(&[ok(100), ok(101), ok(102)])).expect("feed");
        assert_eq!(p, Progress::Decided);
        reach_barrier(&mut c, 103, 0);
        assert!(c.conclude().is_ok());
    }

    /// NET-11: 範囲外の seq（以前のバッチの遅延応答）は破棄して続行する。
    #[test]
    fn net11_stale_seq_is_discarded() {
        let mut c = NftBatchAckCollector::new(&batch(1));
        assert_eq!(
            c.feed(&cat(&[err_dgram(50, 17, 50), ok(99), ok(105)]))
                .expect("feed"),
            Progress::Pending
        );
        assert_eq!(c.feed(&ok(101)).expect("feed"), Progress::Decided);
    }

    /// NET-11: 同じ本体 seq への 2 回目の判定は DataLoss / Unknown。
    #[test]
    fn duplicate_verdict_is_data_loss() {
        let mut c = NftBatchAckCollector::new(&batch(2));
        let e = c.feed(&cat(&[ok(101), ok(101)])).expect_err("dup");
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
    }

    /// NET-11: 埋め込まれた元要求の seq がヘッダと食い違えば DataLoss。
    #[test]
    fn embedded_seq_mismatch_is_data_loss() {
        let mut c = NftBatchAckCollector::new(&batch(1));
        let e = c.feed(&err_dgram(101, 0, 999)).expect_err("mismatch");
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
    }

    /// NET-11: 範囲内の seq を持つ NLMSG_ERROR 以外（NOOP を除く）は DataLoss。
    #[test]
    fn unexpected_message_type_is_data_loss() {
        let mut c = NftBatchAckCollector::new(&batch(1));
        let noop = NlMsgBuilder::new(NLMSG_NOOP, 0, 101, 0)
            .finish()
            .expect("finish");
        assert_eq!(c.feed(&noop).expect("noop"), Progress::Pending);
        let mut b = NlMsgBuilder::new(NEWTABLE, 0, 101, 0);
        b.put_fixed(&[0u8; 4]).expect("payload");
        let e = c.feed(&b.finish().expect("finish")).expect_err("type");
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
    }

    /// NET-11: 壊れたフレームは DataLoss / Unknown（panic しない）。
    #[test]
    fn malformed_frame_is_data_loss() {
        let mut c = NftBatchAckCollector::new(&batch(1));
        let e = c.feed(&[1, 2, 3, 4, 5]).expect_err("malformed");
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
    }

    /// REPAIR-5: 時間切れエラーは Timeout / Unknown で、集めた件数と失敗を添える。
    #[test]
    fn repair5_timeout_error_reports_progress() {
        let mut c = NftBatchAckCollector::new(&batch(3));
        c.feed(&cat(&[err_dgram(101, 17, 101), ok(102)]))
            .expect("pending");
        let e = c.timeout_error(Duration::from_millis(1500));
        assert_eq!(e.code(), NetErrorCode::Timeout);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
        assert_eq!(e.failures(), &[fail(0, 101, 17)][..]);
        assert_eq!(
            e.message(),
            "no complete reply for nf_tables batch (seq 100..=104) within 1500 ms; 2 of 3 body verdicts received"
        );
    }

    /// NET-11: NftBatchError は NetError へ変換でき、Display に入力名を含まない。
    #[test]
    fn batch_error_converts_to_net_error() {
        let e = NftBatchError::not_sent(NetError::new(NetErrorCode::InvalidArgument, "empty"));
        assert_eq!(e.outcome(), NftBatchOutcome::NotSent);
        assert!(e.failures().is_empty());
        assert_eq!(e.to_string(), "INVALID_ARGUMENT: empty");
        let n: NetError = e.into();
        assert_eq!(n.code(), NetErrorCode::InvalidArgument);
    }

    /// NET-11: seq が u32 を一周するバッチでも位置を特定できる。
    #[test]
    fn locate_handles_seq_wraparound() {
        let mut b = NftBatch::new(u32::MAX - 1).expect("new");
        for _ in 0..3 {
            push_body(&mut b);
        }
        let bytes = b.finish().expect("finish");
        assert_eq!(bytes.body_seqs(), &[u32::MAX, 0, 1][..]);
        let c = NftBatchAckCollector::new(&bytes);
        assert_eq!(c.locate(u32::MAX - 1), Some(NftBatchPosition::Begin));
        assert_eq!(c.locate(0), Some(NftBatchPosition::Body { index: 1 }));
        assert_eq!(c.locate(2), Some(NftBatchPosition::End));
        assert_eq!(c.locate(3), None);
    }

    /// 同期点への応答 `NFT_MSG_NEWGEN`（type 0x0A0F。属性は省略）。
    fn newgen(seq: u32) -> Vec<u8> {
        newgen_with(seq, &[0, 0, 0x01, 0x02])
    }

    /// nfgenmsg の生バイトを指定できる NEWGEN（family, version, res_id の順）。
    fn newgen_with(seq: u32, nfgenmsg: &[u8]) -> Vec<u8> {
        let mut b = NlMsgBuilder::new(0x0A0F, 0, seq, 0);
        b.put_fixed(nfgenmsg).expect("nfgenmsg");
        b.finish().expect("finish")
    }

    /// NET-3・SEC-1: 同期点の NEWGEN の nfgenmsg が想定外なら DataLoss / Unknown で拒否する。
    #[test]
    fn net3_sec1_newgen_nfgenmsg_mismatch_is_data_loss() {
        let cases: [(&[u8], &str); 3] = [
            (
                &[0, 1, 0, 0],
                "sync generation reply for seq 103 has unexpected nfnetlink version",
            ),
            (
                &[1, 0, 0, 0],
                "sync generation reply for seq 103 has unexpected family",
            ),
            (&[0, 0, 0], "payload too short for nfgenmsg: 3 bytes"),
        ];
        for (nfg, msg) in cases {
            let mut c = NftBatchAckCollector::new(&batch(1));
            assert_eq!(c.feed(&ok(101)).expect("feed"), Progress::Decided);
            c.set_barrier(103);
            let e = c.feed(&newgen_with(103, nfg)).expect_err("nfgenmsg");
            assert_eq!(e.code(), NetErrorCode::DataLoss);
            assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
            assert_eq!(e.message(), msg);
            assert!(!c.barrier_reached());
        }
    }

    /// NET-3・SEC-1: 同じ seq の 2 通目の NEWGEN と、ACK の後の NEWGEN は拒否する。
    #[test]
    fn net3_sec1_duplicate_or_late_newgen_is_data_loss() {
        let want = "duplicate or late generation reply for sync seq 103";
        let mut c = NftBatchAckCollector::new(&batch(1));
        c.set_barrier(103);
        c.feed(&newgen(103)).expect("first");
        let e = c.feed(&newgen(103)).expect_err("dup");
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
        assert_eq!(e.message(), want);

        let mut c = NftBatchAckCollector::new(&batch(1));
        c.set_barrier(103);
        c.feed(&newgen(103)).expect("first");
        c.feed(&ok(103)).expect("ack");
        let e = c.feed(&newgen(103)).expect_err("late");
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert_eq!(e.message(), want);
    }

    /// NET-11: 同期点の応答は NEWGEN（0x0A0F）→ errno 0 の ACK の順で完了する。NEWGEN だけでは未完了。
    #[test]
    fn net11_barrier_completes_after_newgen_then_ack() {
        assert_eq!(NEWGEN_TYPE, 0x0A0F);
        let mut c = NftBatchAckCollector::new(&batch(1));
        assert_eq!(c.feed(&ok(101)).expect("feed"), Progress::Decided);
        c.set_barrier(103);
        assert_eq!(c.feed(&newgen(103)).expect("newgen"), Progress::Decided);
        assert!(!c.barrier_reached());
        assert_eq!(c.feed(&ok(103)).expect("ack"), Progress::Decided);
        assert_eq!(c.barrier_reply(), Some(0));
        assert_eq!(c.conclude().expect("ok").body_seqs(), &[101][..]);
    }

    /// NET-11: NEWGEN を受けずに届いた同期点の errno 0 の ACK は DataLoss / Unknown（完了にしない）。
    #[test]
    fn net11_barrier_ack_without_newgen_is_data_loss() {
        let mut c = NftBatchAckCollector::new(&batch(1));
        c.set_barrier(103);
        let e = c.feed(&ok(103)).expect_err("no newgen");
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
        assert_eq!(
            e.message(),
            "sync ack for seq 103 arrived without a generation reply"
        );
        assert!(!c.barrier_reached());
    }

    /// NET-11: 同期点の seq を持つ NEWGEN・NOOP・NLMSG_ERROR 以外の type は DataLoss / Unknown。
    #[test]
    fn net11_unexpected_type_for_barrier_seq_is_data_loss() {
        let mut c = NftBatchAckCollector::new(&batch(1));
        c.set_barrier(103);
        let noop = NlMsgBuilder::new(NLMSG_NOOP, 0, 103, 0)
            .finish()
            .expect("finish");
        assert_eq!(c.feed(&noop).expect("noop"), Progress::Pending);
        let mut b = NlMsgBuilder::new(NEWTABLE, 0, 103, 0);
        b.put_fixed(&[0u8; 4]).expect("payload");
        let e = c.feed(&b.finish().expect("finish")).expect_err("type");
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert_eq!(
            e.message(),
            "unexpected netlink message type 2560 for sync seq 103"
        );
        assert!(!c.barrier_reached());
    }

    /// NET-11: 失敗のないバッチで同期点が EPERM で拒否されたら成功にせず PermissionDenied / Unknown。
    #[test]
    fn net11_barrier_errno_is_unknown() {
        let mut c = NftBatchAckCollector::new(&batch(1));
        c.feed(&ok(101)).expect("body");
        reach_barrier(&mut c, 103, 1);
        let e = c.conclude().expect_err("eperm");
        assert_eq!(e.code(), NetErrorCode::PermissionDenied);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
        assert_eq!(e.message(), "sync request failed with errno 1");
    }

    /// NET-11: END の失敗の後に同じデータグラムで届く本体の失敗も集める（END で打ち切らない）。
    #[test]
    fn net11_end_failure_does_not_stop_collecting_same_datagram() {
        let mut c = NftBatchAckCollector::new(&batch(2));
        assert_eq!(
            c.feed(&cat(&[
                err_dgram(103, 12, 103),
                err_dgram(102, 17, 102),
                ok(101)
            ]))
            .expect("decided"),
            Progress::Decided
        );
        reach_barrier(&mut c, 104, 0);
        let e = c.conclude().expect_err("aborted");
        assert_eq!(e.outcome(), NftBatchOutcome::Aborted);
        assert_eq!(
            e.failures()
                .iter()
                .map(|f| (f.position(), f.seq(), f.errno()))
                .collect::<Vec<_>>(),
            vec![
                (NftBatchPosition::Body { index: 1 }, 102, 17),
                (NftBatchPosition::End, 103, 12)
            ]
        );
        assert_eq!(
            e.message(),
            "nf_tables batch rejected: 2 message failure(s), first at body[1] (seq 102, errno 17)"
        );
    }

    /// NET-11: 同じ BEGIN / END への 2 回目の失敗は DataLoss / Unknown（集めた失敗は添える）。
    #[test]
    fn net11_duplicate_marker_failure_is_data_loss() {
        let mut c = NftBatchAckCollector::new(&batch(1));
        let e = c
            .feed(&cat(&[err_dgram(100, 1, 100), err_dgram(100, 1, 100)]))
            .expect_err("dup");
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
        assert_eq!(e.message(), "duplicate verdict for batch seq 100");
        assert_eq!(e.failures().len(), 1);
    }

    /// NET-11: 同期点への応答が未着のまま conclude しても成功にせず Internal / Unknown。
    #[test]
    fn net11_conclude_before_sync_reply_is_unknown() {
        let mut c = NftBatchAckCollector::new(&batch(1));
        c.feed(&ok(101)).expect("body");
        let e = c.conclude().expect_err("not reached");
        assert_eq!(e.code(), NetErrorCode::Internal);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
        c.set_barrier(103);
        c.feed(&newgen(103)).expect("newgen");
        let e = c.conclude().expect_err("newgen only");
        assert_eq!(e.code(), NetErrorCode::Internal);
    }

    /// NET-11: 失敗を集めた後の同期点の拒否は読み切りの印として扱い、Aborted で確定する。
    #[test]
    fn net11_barrier_errno_after_failure_is_aborted() {
        let mut c = NftBatchAckCollector::new(&batch(1));
        c.feed(&err_dgram(101, 17, 101)).expect("body failure");
        reach_barrier(&mut c, 103, 12);
        let e = c.conclude().expect_err("aborted");
        assert_eq!(e.outcome(), NftBatchOutcome::Aborted);
        assert_eq!(e.code(), NetErrorCode::AlreadyExists);
        assert_eq!(e.failures(), &[fail(0, 101, 17)][..]);
    }

    /// NET-11: 同期点 ACK が別の要求 seq を埋め込んでいれば成功にせず DataLoss（Unknown）にする。
    #[test]
    fn net11_barrier_ack_with_mismatched_inner_seq_is_data_loss() {
        let mut c = NftBatchAckCollector::new(&batch(1));
        c.set_barrier(103);
        let e = c.feed(&err_dgram(103, 0, 999)).expect_err("mismatch");
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
        assert!(!c.barrier_reached());
    }

    // ---- NEWRULE の echo 応答（NET-3・CRI-2・REPAIR-2） ----

    /// 本体 2 件（index 0 = 101: echo 要求あり、index 1 = 102: echo 要求なし）のバッチ。begin = 100。
    fn echo_batch(echo: [bool; 2]) -> NftBatchBytes {
        let mut b = NftBatch::new(100).expect("new");
        for want in echo {
            b.push_with(|seq| {
                let (ty, flags) = if want {
                    (NEWRULE_TYPE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_ECHO)
                } else {
                    (NEWTABLE, NLM_F_REQUEST | NLM_F_ACK)
                };
                let mut m = NlMsgBuilder::new(ty, flags, seq, 0);
                NfGenMsg::new(NFPROTO_IPV4, 0).put_into(&mut m)?;
                if want {
                    // 要求のテーブル名・チェイン名（echo の照合の期待値になる。SEC-1）。
                    m.put_attr(1, b"t\0")?;
                    m.put_attr(2, b"c\0")?;
                }
                Ok(m)
            })
            .expect("push");
        }
        b.finish().expect("finish")
    }

    /// echo 応答（NEWRULE。nfgenmsg + TABLE + CHAIN + HANDLE）。`handle` は属性の生バイト列。
    fn rule_echo_raw(seq: u32, handle: Option<&[u8]>) -> Vec<u8> {
        rule_echo_with(seq, NFPROTO_IPV4, Some(b"t\0"), Some(b"c\0"), handle)
    }

    /// echo 応答の family・テーブル名・チェイン名を指定して組み立てる（`None` は属性を出さない）。
    /// res_id は実カーネルと同様に非 0（世代番号）にする。
    fn rule_echo_with(
        seq: u32,
        family: u8,
        table: Option<&[u8]>,
        chain: Option<&[u8]>,
        handle: Option<&[u8]>,
    ) -> Vec<u8> {
        rule_echo_versioned(seq, 0, family, table, chain, handle)
    }

    /// `rule_echo_with` に nfgenmsg の version を指定できる版（res_id は 0x0102）。
    fn rule_echo_versioned(
        seq: u32,
        version: u8,
        family: u8,
        table: Option<&[u8]>,
        chain: Option<&[u8]>,
        handle: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut b = NlMsgBuilder::new(NEWRULE_TYPE, 0, seq, 0);
        b.put_fixed(&[family, version, 0x01, 0x02]).expect("nfg");
        if let Some(t) = table {
            b.put_attr(1, t).expect("table");
        }
        if let Some(c) = chain {
            b.put_attr(2, c).expect("chain");
        }
        if let Some(h) = handle {
            b.put_attr(3, h).expect("handle");
        }
        b.finish().expect("finish")
    }

    fn rule_echo(seq: u32, handle: u64) -> Vec<u8> {
        rule_echo_raw(seq, Some(&handle.to_be_bytes()))
    }

    fn handle(n: u64) -> Option<NftRuleHandle> {
        Some(NftRuleHandle::new(n).expect("handle"))
    }

    /// NET-3: echo → ACK の順でも、ACK → echo の順でも、同じハンドルが得られる。
    #[test]
    fn net3_echo_handle_is_collected_in_either_order() {
        for dgrams in [
            cat(&[rule_echo(101, 2), ok(101), ok(102)]),
            cat(&[ok(101), ok(102), rule_echo(101, 2)]),
        ] {
            let mut c = NftBatchAckCollector::new(&echo_batch([true, false]));
            c.feed(&dgrams).expect("feed");
            reach_barrier(&mut c, 104, 0);
            let ack = c.conclude().expect("ack");
            assert_eq!(ack.rule_handle(0), handle(2));
            assert_eq!(ack.rule_handle(1), None);
            assert_eq!(ack.rule_handle(2), None);
        }
    }

    /// NET-3・#6050: 最初の本体が echo を要求すると、commit の NEWGEN が最初の本体の seq で echo と ACK の間に届く。
    #[test]
    fn net3_commit_newgen_on_first_echo_body_is_accepted() {
        let mut c = NftBatchAckCollector::new(&echo_batch([true, true]));
        let dgrams = [
            rule_echo(101, 2),
            rule_echo(102, 3),
            newgen(101),
            ok(101),
            ok(102),
        ];
        assert_eq!(c.feed(&cat(&dgrams)).expect("feed"), Progress::Decided);
        reach_barrier(&mut c, 104, 0);
        let ack = c.conclude().expect("ack");
        assert_eq!(
            (ack.rule_handle(0), ack.rule_handle(1)),
            (handle(2), handle(3))
        );
    }

    /// NET-3・SEC-1・#6050: commit の NEWGEN は 1 通だけ、echo を要求した最初の本体の seq でだけ受ける。
    #[test]
    fn net3_sec1_other_commit_newgen_is_data_loss() {
        let unexpected =
            |seq| format!("unexpected or duplicate commit generation reply for batch seq {seq}");
        let cases = [
            (
                [true, true],
                cat(&[newgen(101), newgen(101)]),
                unexpected(101),
            ),
            ([true, true], newgen(102), unexpected(102)),
            ([false, true], newgen(101), unexpected(101)),
            ([true, true], newgen(100), unexpected(100)),
            ([true, true], newgen(103), unexpected(103)),
            (
                [true, true],
                newgen_with(101, &[0, 1, 0, 0]),
                "commit generation reply for seq 101 has unexpected nfnetlink version".into(),
            ),
            (
                [true, true],
                newgen_with(101, &[2, 0, 0, 0]),
                "commit generation reply for seq 101 has unexpected family".into(),
            ),
        ];
        for (echo, dgrams, want) in cases {
            let mut c = NftBatchAckCollector::new(&echo_batch(echo));
            let e = c.feed(&dgrams).expect_err(&want);
            assert_eq!(e.code(), NetErrorCode::DataLoss);
            assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
            assert_eq!(e.message(), want);
        }
    }

    /// NET-3・SEC-1・#6050: commit の NEWGEN は echo の代わりにならず、失敗したバッチで届けば Aborted と断定しない。
    #[test]
    fn net3_sec1_commit_newgen_does_not_decide_the_batch() {
        for (errno, want) in [
            (0, "1 requested rule echo(es) missing at the sync reply"),
            (
                17,
                "commit generation reply received for a batch the kernel rejected",
            ),
        ] {
            let mut c = NftBatchAckCollector::new(&echo_batch([true, false]));
            c.feed(&cat(&[newgen(101), err_dgram(101, errno, 101), ok(102)]))
                .expect("feed");
            reach_barrier(&mut c, 104, 0);
            let e = c.conclude().expect_err(want);
            assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
            assert_eq!(e.message(), want);
        }
    }

    /// NET-3: 複数の echo を 1 データグラムにまとめても、別データグラムに分けても受け付ける。
    #[test]
    fn net3_multiple_echoes_collected() {
        let mut c = NftBatchAckCollector::new(&echo_batch([true, true]));
        c.feed(&cat(&[rule_echo(101, 2), rule_echo(102, 3)]))
            .expect("echoes");
        c.feed(&cat(&[ok(101), ok(102)])).expect("acks");
        reach_barrier(&mut c, 104, 0);
        let ack = c.conclude().expect("ack");
        assert_eq!(
            (ack.rule_handle(0), ack.rule_handle(1)),
            (handle(2), handle(3))
        );
    }

    /// NET-3: echo の欠落は成功にせず Unknown（DataLoss）にする。
    #[test]
    fn net3_missing_echo_is_unknown() {
        let mut c = NftBatchAckCollector::new(&echo_batch([true, true]));
        c.feed(&cat(&[rule_echo(101, 2), ok(101), ok(102)]))
            .expect("feed");
        reach_barrier(&mut c, 104, 0);
        let e = c.conclude().expect_err("missing");
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
        assert_eq!(e.code(), NetErrorCode::DataLoss);
    }

    /// NET-3: echo の重複・要求していない本体への echo・BEGIN / END の seq への echo は DataLoss。
    #[test]
    fn net3_duplicate_or_unrequested_echo_is_data_loss() {
        for (dgrams, desc) in [
            (cat(&[rule_echo(101, 2), rule_echo(101, 3)]), "duplicate"),
            (rule_echo(102, 2), "unrequested"),
            (rule_echo(100, 2), "begin"),
            (rule_echo(103, 2), "end"),
        ] {
            let mut c = NftBatchAckCollector::new(&echo_batch([true, false]));
            let e = c.feed(&dgrams).expect_err(desc);
            assert_eq!(e.code(), NetErrorCode::DataLoss, "{desc}");
            assert_eq!(e.outcome(), NftBatchOutcome::Unknown, "{desc}");
        }
    }

    /// NET-3・REPAIR-2: 不正なハンドル属性（欠落・0・7 バイト・9 バイト・重複）と短いペイロードは DataLoss。
    #[test]
    fn net3_malformed_echo_is_data_loss() {
        let mut dup = NlMsgBuilder::new(NEWRULE_TYPE, 0, 101, 0);
        NfGenMsg::new(NFPROTO_IPV4, 0)
            .put_into(&mut dup)
            .expect("nfg");
        dup.put_attr(3, &2u64.to_be_bytes()).expect("h1");
        dup.put_attr(3, &3u64.to_be_bytes()).expect("h2");
        let mut short = NlMsgBuilder::new(NEWRULE_TYPE, 0, 101, 0);
        short.put_fixed(&[2, 0]).expect("short");
        for dgram in [
            rule_echo_raw(101, None),
            rule_echo(101, 0),
            rule_echo_raw(101, Some(&[0, 0, 0, 0, 0, 0, 2])),
            rule_echo_raw(101, Some(&[0, 0, 0, 0, 0, 0, 0, 0, 2])),
            dup.finish().expect("dup"),
            short.finish().expect("short"),
        ] {
            let mut c = NftBatchAckCollector::new(&echo_batch([true, false]));
            let e = c.feed(&dgram).expect_err("malformed");
            assert_eq!(e.code(), NetErrorCode::DataLoss);
            assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
        }
    }

    /// NET-3: echo を受けたのに失敗が集まった（矛盾する応答）場合は Aborted と断定せず Unknown にする。
    /// echo を受けていない失敗は通常どおり Aborted。
    #[test]
    fn net3_echo_with_failure_is_unknown_but_plain_failure_is_aborted() {
        let mut c = NftBatchAckCollector::new(&echo_batch([true, false]));
        c.feed(&cat(&[rule_echo(101, 2), ok(101), err_dgram(102, 17, 102)]))
            .expect("feed");
        reach_barrier(&mut c, 104, 0);
        let e = c.conclude().expect_err("contradiction");
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
        assert_eq!(e.code(), NetErrorCode::DataLoss);

        let mut c = NftBatchAckCollector::new(&echo_batch([true, false]));
        c.feed(&cat(&[err_dgram(101, 17, 101), ok(102)]))
            .expect("feed");
        reach_barrier(&mut c, 104, 0);
        let e = c.conclude().expect_err("aborted");
        assert_eq!(e.outcome(), NftBatchOutcome::Aborted);
    }

    /// NET-3・SEC-1: echo の nfgenmsg の version が NFNETLINK_V0 以外なら、
    /// seq が合っていても DataLoss・Unknown とし、ハンドルを記録しない。
    #[test]
    fn net3_sec1_echo_version_mismatch_is_data_loss() {
        let h = 2u64.to_be_bytes();
        for version in [1u8, 0xFF] {
            let dgram = rule_echo_versioned(
                101,
                version,
                NFPROTO_IPV4,
                Some(b"t\0"),
                Some(b"c\0"),
                Some(&h),
            );
            let mut c = NftBatchAckCollector::new(&echo_batch([true, false]));
            let e = c.feed(&dgram).expect_err("version");
            assert_eq!(e.code(), NetErrorCode::DataLoss, "version {version}");
            assert_eq!(e.outcome(), NftBatchOutcome::Unknown, "version {version}");
            assert!(e.message().contains("nfnetlink version"), "{}", e.message());
            assert_eq!(c.rule_handles[0], None, "version {version}");
        }
    }

    /// NET-3・SEC-1: echo の family・テーブル名・チェイン名が要求（IPv4・`t`・`c`）と違えば、
    /// seq が合っていても DataLoss・Unknown とし、ハンドルを記録しない。
    #[test]
    fn net3_sec1_echo_identity_mismatch_is_data_loss() {
        let h = 2u64.to_be_bytes();
        let ok_t: Option<&[u8]> = Some(b"t\0");
        let ok_c: Option<&[u8]> = Some(b"c\0");
        let mut nested = NlMsgBuilder::new(NEWRULE_TYPE, 0, 101, 0);
        NfGenMsg::new(NFPROTO_IPV4, 0)
            .put_into(&mut nested)
            .expect("nfg");
        nested
            .put_nested(1, |b| b.put_attr(1, b"t\0"))
            .expect("nested table");
        nested.put_attr(2, b"c\0").expect("chain");
        nested.put_attr(3, &h).expect("handle");
        let mut dup_t = NlMsgBuilder::new(NEWRULE_TYPE, 0, 101, 0);
        NfGenMsg::new(NFPROTO_IPV4, 0)
            .put_into(&mut dup_t)
            .expect("nfg");
        for _ in 0..2 {
            dup_t.put_attr(1, b"t\0").expect("table");
        }
        dup_t.put_attr(2, b"c\0").expect("chain");
        dup_t.put_attr(3, &h).expect("handle");
        let mut dup_c = NlMsgBuilder::new(NEWRULE_TYPE, 0, 101, 0);
        NfGenMsg::new(NFPROTO_IPV4, 0)
            .put_into(&mut dup_c)
            .expect("nfg");
        dup_c.put_attr(1, b"t\0").expect("table");
        for _ in 0..2 {
            dup_c.put_attr(2, b"c\0").expect("chain");
        }
        dup_c.put_attr(3, &h).expect("handle");
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "table x",
                rule_echo_with(101, NFPROTO_IPV4, Some(b"x\0"), ok_c, Some(&h)),
            ),
            (
                "chain d",
                rule_echo_with(101, NFPROTO_IPV4, ok_t, Some(b"d\0"), Some(&h)),
            ),
            (
                "family inet",
                rule_echo_with(101, NFPROTO_INET, ok_t, ok_c, Some(&h)),
            ),
            (
                "table without NUL",
                rule_echo_with(101, NFPROTO_IPV4, Some(b"t"), ok_c, Some(&h)),
            ),
            (
                "table with inner NUL",
                rule_echo_with(101, NFPROTO_IPV4, Some(b"t\0x\0"), ok_c, Some(&h)),
            ),
            (
                "table missing",
                rule_echo_with(101, NFPROTO_IPV4, None, ok_c, Some(&h)),
            ),
            (
                "chain missing",
                rule_echo_with(101, NFPROTO_IPV4, ok_t, None, Some(&h)),
            ),
            ("table nested", nested.finish().expect("nested")),
            ("table duplicated", dup_t.finish().expect("dup_t")),
            ("chain duplicated", dup_c.finish().expect("dup_c")),
        ];
        for (desc, dgram) in cases {
            let mut c = NftBatchAckCollector::new(&echo_batch([true, false]));
            let e = c.feed(&dgram).expect_err(desc);
            assert_eq!(e.code(), NetErrorCode::DataLoss, "{desc}");
            assert_eq!(e.outcome(), NftBatchOutcome::Unknown, "{desc}");
            assert_eq!(c.rule_handles[0], None, "{desc}");
        }
    }

    /// NET-3・SEC-1: seq が合っていても、別のルール（別チェイン）の echo を取り違えて採らない。
    #[test]
    fn net3_sec1_swapped_chain_echo_is_rejected() {
        let mut b = NftBatch::new(100).expect("new");
        for chain in [&b"c\0"[..], &b"d\0"[..]] {
            b.push_with(|seq| {
                let mut m =
                    NlMsgBuilder::new(NEWRULE_TYPE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_ECHO, seq, 0);
                NfGenMsg::new(NFPROTO_IPV4, 0).put_into(&mut m)?;
                m.put_attr(1, b"t\0")?;
                m.put_attr(2, chain)?;
                Ok(m)
            })
            .expect("push");
        }
        let batch = b.finish().expect("finish");
        let h = 2u64.to_be_bytes();
        let mut c = NftBatchAckCollector::new(&batch);
        let e = c
            .feed(&rule_echo_with(
                101,
                NFPROTO_IPV4,
                Some(b"t\0"),
                Some(b"d\0"),
                Some(&h),
            ))
            .expect_err("swapped");
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert_eq!(e.outcome(), NftBatchOutcome::Unknown);
        let mut c = NftBatchAckCollector::new(&batch);
        c.feed(&rule_echo_with(
            102,
            NFPROTO_IPV4,
            Some(b"t\0"),
            Some(b"d\0"),
            Some(&h),
        ))
        .expect("matching echo");
        assert_eq!(c.rule_handles[1], handle(2));
    }

    /// NET-3: 実カーネルの echo の形（res_id は世代番号で非 0・flags は CREATE|APPEND・
    /// POSITION とネストした EXPRESSIONS つき）は受理する。
    #[test]
    fn net3_echo_with_nonzero_res_id_and_extra_attrs_is_accepted() {
        let mut b = NlMsgBuilder::new(
            NEWRULE_TYPE,
            crate::netlink::NLM_F_CREATE | crate::netlink::NLM_F_APPEND,
            101,
            0,
        );
        NfGenMsg::new(NFPROTO_IPV4, 0x0102)
            .put_into(&mut b)
            .expect("nfg");
        b.put_attr(1, b"t\0").expect("table");
        b.put_attr(2, b"c\0").expect("chain");
        b.put_attr(3, &2u64.to_be_bytes()).expect("handle");
        b.put_attr(7, &1u64.to_be_bytes()).expect("position");
        b.put_nested(4, |n| n.put_attr(1, b"x")).expect("exprs");
        let mut c = NftBatchAckCollector::new(&echo_batch([true, false]));
        c.feed(&b.finish().expect("finish")).expect("accepted");
        assert_eq!(c.rule_handles[0], handle(2));
    }
}

/// ACK 判定が使う nf_tables のメッセージ種別の `libc` 照合（NET-1・MVM-4・REPAIR-12。方式は
/// `docs/design/ffi-libc-check.md`）。宣言と同じく Linux の試験ビルド限定。
#[cfg(all(test, target_os = "linux"))]
mod libc_abi {
    use core::ffi::c_int;

    const _: () = {
        libc_const_eq!(NFT_MSG_NEWGEN, u8, c_int);
        libc_const_eq!(NFT_MSG_GETGEN, u8, c_int);
        libc_const_eq!(ERESTART, i32, c_int);
    };
}

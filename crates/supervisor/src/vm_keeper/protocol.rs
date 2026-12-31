//! VM 保持役と起動役（CLI・plugin-macos アダプタ）の間の要求・応答の符号化（MAC-4・REPAIR-2）。
//!
//! 転送は `fandhe-container-plugin` の `Frame`（長さ接頭辞＋チェックサム）の payload に載せる。payload は固定長ヘッダ
//! （magic `FCVK`・version・kind・本体長）と本体で、`control::protocol` と同じく big-endian・型つきの
//! レコードとして組み立てる（生の `Vec<u8>` を手で組まない）。復号は `get`・`from_be_bytes` だけで行い、添字アクセスを
//! しない。ID は core の `ContainerId::new` で検証してから保持する（パス要素にはしないが、同じ語彙に揃える）。
//! 中継（[`Request::Relay`]）の本体は plugin 境界の `ControlMessage` の JSON をそのまま使い、長さを確かめてから
//! `decode_message` で fail-closed に復号する（未知の欄・code・末尾の余りを拒否する）。
//!
//! 接続の規則: 1 接続 1 要求。起動役は応答を受け取るまで接続を閉じず、半閉じ（書き側の `shutdown`）もしない。保持役は
//! 中継の実行の直前に EOF を見たら起動役が去ったとみなし、実行しない（`server::peer_waiting`）。
//!
//! 呼び出し元は `vm_keeper::server`（復号して登録簿・常駐 plugin へ渡す）と `vm_keeper::client`（符号化して送る）。

use std::fmt;

use fandhe_container_core::traits::{ContainerId, ErrorCode, TraitError};

use super::code_from_plugin;
use fandhe_container_plugin::{
    ControlMessage, Frame, MessageId, PluginError, PluginErrorCode, RuntimeRequest,
    RuntimeResponse, decode_message, encode_message,
};

/// payload の先頭 4 バイト。
pub const MAGIC: [u8; 4] = *b"FCVK";
/// 本実装が話す版。
pub const VERSION: u8 = 1;
/// ヘッダ長（magic 4 + version 1 + kind 1 + 本体長 2）。
const REQUEST_HEADER_LEN: usize = 8;
/// ID の最大バイト数（`ContainerId` の上限と同値。長さを確かめてから切り出す）。
pub const ID_MAX_LEN: usize = 255;
/// 中継の本体（`ControlMessage` の JSON）の最大バイト数。本体長の欄（u16）に収まる値で、create の要求の最大（注釈・
/// パスの上限の和。約 50 KiB）を含む。
pub const RELAY_BODY_MAX_LEN: usize = u16::MAX as usize;
/// 要求・中継応答の payload の最大長。これを超える payload は複製・復号せず拒否する。
pub const REQUEST_MAX_LEN: usize = REQUEST_HEADER_LEN + RELAY_BODY_MAX_LEN;
/// 応答 payload の長さ（固定）。
pub const RESPONSE_LEN: usize = 13;

const KIND_REGISTER: u8 = 1;
const KIND_UNREGISTER: u8 = 2;
const KIND_STATUS: u8 = 3;
const KIND_STATE: u8 = 4;
const KIND_RELAY: u8 = 5;
const KIND_RESPONSE: u8 = 0x80;
const KIND_RELAY_RESPONSE: u8 = 0x81;

fn invalid(message: &'static str) -> TraitError {
    TraitError::new(ErrorCode::InvalidArgument, message)
}

/// 要求の固定長ヘッダ（magic・version・kind・本体長）。符号化はこの型だけが行い、壊れたヘッダ値
/// （magic・version の不一致）を表現できない（REPAIR-2）。
#[derive(Debug, Clone, Copy)]
struct RequestHeader {
    kind: u8,
    body_len: u16,
}

impl RequestHeader {
    fn to_bytes(self) -> [u8; REQUEST_HEADER_LEN] {
        let len = self.body_len.to_be_bytes();
        let m = MAGIC;
        [m[0], m[1], m[2], m[3], VERSION, self.kind, len[0], len[1]]
    }

    /// ヘッダと本体を 1 つの payload にする。本体が長さの欄に収まらなければ `InvalidArgument`。
    fn with_body(kind: u8, body: &[u8]) -> Result<Vec<u8>, TraitError> {
        let body_len = u16::try_from(body.len())
            .map_err(|_| invalid("vm keeper message body is too large"))?;
        let mut out = Vec::with_capacity(REQUEST_HEADER_LEN + body.len());
        out.extend_from_slice(&Self { kind, body_len }.to_bytes());
        out.extend_from_slice(body);
        Ok(out)
    }

    /// payload のヘッダを検証し、kind と本体を返す。長さ（上限 `max_len`）・magic・version・本体長の不一致は
    /// `make_error` の値（固定文言）。
    fn split(
        bytes: &[u8],
        max_len: usize,
        make_error: fn(&'static str) -> TraitError,
    ) -> Result<(u8, &[u8]), TraitError> {
        if bytes.len() < REQUEST_HEADER_LEN || bytes.len() > max_len {
            return Err(make_error("vm keeper message has an invalid length"));
        }
        if bytes.get(..4) != Some(&MAGIC[..]) || bytes.get(4) != Some(&VERSION) {
            return Err(make_error("vm keeper message has a bad header"));
        }
        let kind = bytes.get(5).copied();
        let len = bytes
            .get(6..8)
            .and_then(|b| b.try_into().ok())
            .map(|b| usize::from(u16::from_be_bytes(b)));
        let body = bytes.get(REQUEST_HEADER_LEN..);
        match (kind, len, body) {
            (Some(kind), Some(len), Some(body)) if body.len() == len => Ok((kind, body)),
            _ => Err(make_error("vm keeper message has an inconsistent length")),
        }
    }
}

/// 応答の固定長 payload。`to_bytes` が唯一の符号化口（REPAIR-2）。
#[derive(Debug, Clone, Copy)]
struct ResponseWire {
    reason: u8,
    refcount: u16,
    keeper_pid: u32,
}

impl ResponseWire {
    fn to_bytes(self) -> [u8; RESPONSE_LEN] {
        let m = MAGIC;
        let c = self.refcount.to_be_bytes();
        let p = self.keeper_pid.to_be_bytes();
        [
            m[0],
            m[1],
            m[2],
            m[3],
            VERSION,
            KIND_RESPONSE,
            self.reason,
            c[0],
            c[1],
            p[0],
            p[1],
            p[2],
            p[3],
        ]
    }
}

/// 起動役から保持役への要求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// コンテナ 1 件を登録する（参照数 +1）。
    Register(ContainerId),
    /// コンテナ 1 件の登録を外す（参照数 -1）。
    Unregister(ContainerId),
    /// 参照数と保持役の pid を照会する。
    Status,
    /// コンテナ 1 件の所属（いまの VM か、失われた VM か）を照会する。
    State(ContainerId),
    /// 常駐 plugin へ 1 要求を中継する（登録簿は見ない）。
    Relay(Relay),
}

/// 中継する要求。`id` は応答の照合に使う。`Debug` は種別だけを出す（本体を写さない）。
#[derive(Clone, PartialEq, Eq)]
pub struct Relay {
    /// 応答の照合用 ID。
    pub id: MessageId,
    /// 常駐 plugin へ渡す要求。
    pub request: RuntimeRequest,
}

impl fmt::Debug for Relay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Relay")
            .field("kind", &relay_kind(&self.request))
            .finish_non_exhaustive()
    }
}

/// 中継する要求の種別名（ログ・計数用の固定語彙）。
pub fn relay_kind(request: &RuntimeRequest) -> &'static str {
    match request {
        RuntimeRequest::Create(_) => "create",
        RuntimeRequest::Start(_) => "start",
        RuntimeRequest::Kill(_) => "kill",
        RuntimeRequest::Stop(_) => "stop",
        RuntimeRequest::Delete(_) => "delete",
        RuntimeRequest::State(_) => "state",
        RuntimeRequest::Ping => "ping",
    }
}

impl Request {
    /// payload へ符号化する。中継の本体が [`RELAY_BODY_MAX_LEN`] を超えたら `InvalidArgument`（送らない）。
    pub fn encode(&self) -> Result<Vec<u8>, TraitError> {
        let (kind, body) = match self {
            Self::Register(id) => (KIND_REGISTER, id.as_str().as_bytes().to_vec()),
            Self::Unregister(id) => (KIND_UNREGISTER, id.as_str().as_bytes().to_vec()),
            Self::Status => (KIND_STATUS, Vec::new()),
            Self::State(id) => (KIND_STATE, id.as_str().as_bytes().to_vec()),
            Self::Relay(r) => {
                let msg = ControlMessage::Request {
                    id: r.id,
                    body: r.request.clone(),
                };
                let frame = encode_message(&msg)
                    .map_err(|_| invalid("vm keeper relay request cannot be encoded"))?;
                (KIND_RELAY, frame.into_payload())
            }
        };
        RequestHeader::with_body(kind, &body)
    }

    /// payload を復号する。magic・version・kind・長さ・ID・中継の本体の検証に失敗したら `InvalidArgument`（固定文言）。
    pub fn decode(bytes: &[u8]) -> Result<Self, TraitError> {
        let (kind, body) = RequestHeader::split(bytes, REQUEST_MAX_LEN, invalid)?;
        match kind {
            KIND_STATUS if body.is_empty() => Ok(Self::Status),
            KIND_REGISTER | KIND_UNREGISTER | KIND_STATE => {
                if body.len() > ID_MAX_LEN {
                    return Err(invalid("vm keeper request has an inconsistent id length"));
                }
                let text = std::str::from_utf8(body)
                    .map_err(|_| invalid("vm keeper request has a non-utf8 id"))?;
                let id = ContainerId::new(text)?;
                Ok(match kind {
                    KIND_REGISTER => Self::Register(id),
                    KIND_UNREGISTER => Self::Unregister(id),
                    _ => Self::State(id),
                })
            }
            KIND_RELAY => {
                let malformed = || invalid("vm keeper relay request is malformed");
                // 長さは `split` で上限内と確かめ済み（複製は上限内に限られる）。
                let frame = Frame::new(body.to_vec()).map_err(|_| malformed())?;
                match decode_message::<RuntimeRequest>(&frame) {
                    Ok(ControlMessage::Request { id, body }) => {
                        Ok(Self::Relay(Relay { id, request: body }))
                    }
                    _ => Err(malformed()),
                }
            }
            _ => Err(invalid("vm keeper request has an unknown kind")),
        }
    }
}

/// 中継の応答を符号化する。`Ok` は plugin の応答、`Err` は保持役か plugin の失敗で、code の名前と文言を写す。
///
/// 文言の切り詰めの印は運ばない（欄を足すと古い起動役が応答ごと断る。ERR-4）。可変長の文言を載せる前に
/// `docs/design/shim-v2-truncated-mark.md` を見直す。
pub fn encode_relay_reply(
    id: MessageId,
    result: &Result<RuntimeResponse, TraitError>,
) -> Result<Vec<u8>, TraitError> {
    let msg = match result {
        Ok(body) => ControlMessage::Response {
            id,
            body: body.clone(),
        },
        Err(e) => {
            let code = PluginErrorCode::from_code_str(e.code().as_str())
                .unwrap_or(PluginErrorCode::Internal);
            ControlMessage::Error {
                id,
                error: PluginError::new(code, e.message()),
            }
        }
    };
    let frame = encode_message(&msg).map_err(|_| relay_reply_malformed())?;
    RequestHeader::with_body(KIND_RELAY_RESPONSE, frame.payload())
        .map_err(|_| relay_reply_malformed())
}

/// 中継の応答を復号する。
///
/// - 戻り値: 外側の `Err` は応答が壊れている・ID が `expected` と違う（`Internal`。実行の有無は分からない）。
///   内側は保持役・plugin が返した結果で、失敗の code はそのまま（名前の無い code は `Internal`）
pub fn decode_relay_reply(
    bytes: &[u8],
    expected: MessageId,
) -> Result<Result<RuntimeResponse, TraitError>, TraitError> {
    let internal = |m| TraitError::new(ErrorCode::Internal, m);
    let (kind, body) = RequestHeader::split(bytes, REQUEST_MAX_LEN, internal)?;
    if kind != KIND_RELAY_RESPONSE {
        return Err(relay_reply_malformed());
    }
    let frame = Frame::new(body.to_vec()).map_err(|_| relay_reply_malformed())?;
    match decode_message::<RuntimeResponse>(&frame) {
        Ok(ControlMessage::Response { id, body }) if id == expected => Ok(Ok(body)),
        Ok(ControlMessage::Error { id, error }) if id == expected => Ok(Err(TraitError::new(
            code_from_plugin(error.code()),
            error.message(),
        ))),
        _ => Err(relay_reply_malformed()),
    }
}

fn relay_reply_malformed() -> TraitError {
    TraitError::new(ErrorCode::Internal, "vm keeper relay reply is malformed")
}

/// 保持役が中継を常駐の plugin へ渡さずに返す失敗の文言（[`NOT_RELAYED`]）。
pub const MSG_KEEPER_STOPPING: &str = "the vm keeper is stopping";
/// 中継の待ち行列が満杯（[`NOT_RELAYED`]）。
pub const MSG_RELAY_QUEUE_FULL: &str = "vm keeper relay queue is full";
/// VM の状態のロックが poison していた（[`NOT_RELAYED`]）。
pub const MSG_VM_STATE_POISONED: &str = "vm keeper relay found the vm state poisoned";
/// create の ID がこの保持役の世代に登録されていない（[`NOT_RELAYED`]）。
pub const MSG_CREATE_NOT_REGISTERED: &str = "the container is not registered with this vm keeper";
/// 常駐の plugin が起動前か停止後（[`NOT_RELAYED`]）。
pub const MSG_BACKEND_NOT_RUNNING: &str = "backend vm is not running";

/// 保持役が plugin へ渡す前に返す失敗の文言の一覧。起動役は、Error の応答の文言がこの一覧と一致すれば
/// 「plugin は実行していない」と読んでよい。
/// - 前提: plugin の失敗の文言は core が `plugin backend call failed with <CODE>` へ置き換えるので、一覧と重ならない
pub const NOT_RELAYED: [&str; 5] = [
    MSG_KEEPER_STOPPING,
    MSG_RELAY_QUEUE_FULL,
    MSG_VM_STATE_POISONED,
    MSG_CREATE_NOT_REGISTERED,
    MSG_BACKEND_NOT_RUNNING,
];

/// 保持役が中継を plugin へ渡さずに断る理由。保持役が自分で作る中継の失敗はここから作る（文言は [`NOT_RELAYED`]）。
///
/// 契約: 保持役自身は中継に `NOT_FOUND` を答えない。CLI の delete は `NOT_FOUND` を「plugin がコンテナを持たない」と
/// 読んで bundle と登録を消す（MAC-4）。
/// - 中継で登録簿を見るのは create だけで、未登録は `FAILED_PRECONDITION`。delete は登録が無くても plugin へ渡る
/// - 登録簿の [`Reason::NotRegistered`] は [`Response`] だけに載り、中継の応答には載らない
/// - 応答を符号化できないときは `INTERNAL`（[`encode_relay_reply`]）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotRelayed {
    KeeperStopping,
    QueueFull,
    VmStatePoisoned,
    CreateNotRegistered,
    BackendNotRunning,
}

impl NotRelayed {
    pub(crate) fn error(self) -> TraitError {
        let (code, message) = match self {
            Self::KeeperStopping => (ErrorCode::Unavailable, MSG_KEEPER_STOPPING),
            Self::QueueFull => (ErrorCode::ResourceExhausted, MSG_RELAY_QUEUE_FULL),
            Self::VmStatePoisoned => (ErrorCode::Internal, MSG_VM_STATE_POISONED),
            Self::CreateNotRegistered => (ErrorCode::FailedPrecondition, MSG_CREATE_NOT_REGISTERED),
            Self::BackendNotRunning => (ErrorCode::Unavailable, MSG_BACKEND_NOT_RUNNING),
        };
        TraitError::new(code, message)
    }
}

/// 応答の結果分類（機械可読。`Ok` 以外は要求を適用していない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    /// 適用した。
    Ok,
    /// 同じ ID が既に登録済み。
    AlreadyRegistered,
    /// 登録の無い ID の解除。
    NotRegistered,
    /// 登録簿の上限に達している。
    CapacityExceeded,
    /// 終了を決定済みで新規の登録を受けない。
    ShuttingDown,
    /// 所属記録にあるが、その VM はもう無い。
    VmLost,
}

impl Reason {
    fn code(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::AlreadyRegistered => 1,
            Self::NotRegistered => 2,
            Self::CapacityExceeded => 3,
            Self::ShuttingDown => 4,
            Self::VmLost => 5,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::Ok,
            1 => Self::AlreadyRegistered,
            2 => Self::NotRegistered,
            3 => Self::CapacityExceeded,
            4 => Self::ShuttingDown,
            5 => Self::VmLost,
            _ => return None,
        })
    }
}

/// 保持役から起動役への応答。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Response {
    /// 結果分類。
    pub reason: Reason,
    /// 要求の適用後の参照数。
    pub refcount: u16,
    /// 応答した保持役の pid（二重起動の拒否の検証で「勝った側」を見分ける）。
    pub keeper_pid: u32,
}

impl Response {
    /// payload へ符号化する（固定長 [`RESPONSE_LEN`]）。
    pub fn encode(&self) -> Vec<u8> {
        ResponseWire {
            reason: self.reason.code(),
            refcount: self.refcount,
            keeper_pid: self.keeper_pid,
        }
        .to_bytes()
        .to_vec()
    }

    /// payload を復号する。固定長・magic・version・kind・理由コードのいずれかが不正なら `InvalidArgument`。
    pub fn decode(bytes: &[u8]) -> Result<Self, TraitError> {
        if bytes.len() != RESPONSE_LEN {
            return Err(invalid("vm keeper response has an invalid length"));
        }
        if bytes.get(..4) != Some(&MAGIC[..])
            || bytes.get(4) != Some(&VERSION)
            || bytes.get(5) != Some(&KIND_RESPONSE)
        {
            return Err(invalid("vm keeper response has a bad header"));
        }
        let reason = bytes
            .get(6)
            .copied()
            .and_then(Reason::from_code)
            .ok_or_else(|| invalid("vm keeper response has an unknown reason"))?;
        let refcount = bytes
            .get(7..9)
            .and_then(|b| b.try_into().ok())
            .map(u16::from_be_bytes)
            .ok_or_else(|| invalid("vm keeper response is truncated"))?;
        let keeper_pid = bytes
            .get(9..13)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_be_bytes)
            .ok_or_else(|| invalid("vm keeper response is truncated"))?;
        Ok(Self {
            reason,
            refcount,
            keeper_pid,
        })
    }

    /// 結果分類を CLI・plugin へ返すエラーに写す（`Ok` だけが `Ok(())`）。
    ///
    /// 文言は固定の英語で、ID などの値を載せない（MAC-4・ERR-1）。
    pub fn into_result(self) -> Result<(), TraitError> {
        let (code, message) = match self.reason {
            Reason::Ok => return Ok(()),
            Reason::AlreadyRegistered => (
                ErrorCode::AlreadyExists,
                "vm keeper container already registered",
            ),
            Reason::NotRegistered => (ErrorCode::NotFound, "vm keeper container not registered"),
            Reason::CapacityExceeded => (
                ErrorCode::ResourceExhausted,
                "vm keeper container limit reached",
            ),
            Reason::ShuttingDown => (ErrorCode::Unavailable, "vm keeper is shutting down"),
            Reason::VmLost => (ErrorCode::Unavailable, "backend vm lost"),
        };
        Err(TraitError::new(code, message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_container_core::plugin_backend::trait_error_from_plugin;

    fn id(s: &str) -> ContainerId {
        ContainerId::new(s).expect("valid id")
    }

    #[test]
    fn mac4_register_encodes_to_exact_bytes() {
        let bytes = Request::Register(id("ab")).encode().expect("encode");
        assert_eq!(bytes, b"FCVK\x01\x01\x00\x02ab".to_vec());
    }

    #[test]
    fn mac4_status_encodes_to_exact_bytes() {
        assert_eq!(
            Request::Status.encode().expect("encode"),
            b"FCVK\x01\x03\x00\x00".to_vec()
        );
    }

    #[test]
    fn mac4_request_round_trips() {
        for req in [
            Request::Register(id("c-1.x_y")),
            Request::Unregister(id("c-1")),
            Request::Status,
            Request::State(id("c-2")),
        ] {
            assert_eq!(
                Request::decode(&req.encode().expect("encode")).expect("decode"),
                req
            );
        }
    }

    #[test]
    fn mac4_response_encodes_to_exact_bytes_and_round_trips() {
        let r = Response {
            reason: Reason::CapacityExceeded,
            refcount: 64,
            keeper_pid: 0x0102_0304,
        };
        assert_eq!(
            r.encode(),
            b"FCVK\x01\x80\x03\x00\x40\x01\x02\x03\x04".to_vec()
        );
        assert_eq!(Response::decode(&r.encode()).expect("decode"), r);
    }

    #[test]
    fn mac4_2279_state_and_vm_lost_encode_to_exact_bytes() {
        assert_eq!(
            Request::State(id("ab")).encode().expect("encode"),
            b"FCVK\x01\x04\x00\x02ab".to_vec()
        );
        let lost = Response {
            reason: Reason::VmLost,
            refcount: 0,
            keeper_pid: 1,
        };
        assert_eq!(
            lost.encode(),
            b"FCVK\x01\x80\x05\x00\x00\x00\x00\x00\x01".to_vec()
        );
        assert_eq!(Response::decode(&lost.encode()).expect("decode"), lost);
    }

    #[test]
    fn mac4_2279_reasons_map_to_fixed_errors() {
        let of = |reason| {
            Response {
                reason,
                refcount: 0,
                keeper_pid: 1,
            }
            .into_result()
        };
        assert!(of(Reason::Ok).is_ok());
        for (reason, code, message) in [
            (
                Reason::AlreadyRegistered,
                ErrorCode::AlreadyExists,
                "vm keeper container already registered",
            ),
            (
                Reason::NotRegistered,
                ErrorCode::NotFound,
                "vm keeper container not registered",
            ),
            (
                Reason::CapacityExceeded,
                ErrorCode::ResourceExhausted,
                "vm keeper container limit reached",
            ),
            (
                Reason::ShuttingDown,
                ErrorCode::Unavailable,
                "vm keeper is shutting down",
            ),
            (Reason::VmLost, ErrorCode::Unavailable, "backend vm lost"),
        ] {
            let e = of(reason).expect_err("error");
            assert_eq!((e.code(), e.message()), (code, message), "{reason:?}");
        }
    }

    #[test]
    fn mac4_request_rejects_malformed_inputs() {
        let ok = Request::Register(id("ab")).encode().expect("encode");
        let mut bad_magic = ok.clone();
        bad_magic[0] = b'X';
        let mut bad_version = ok.clone();
        bad_version[4] = 2;
        let mut bad_kind = ok.clone();
        bad_kind[5] = 9;
        let mut long_len = ok.clone();
        long_len[7] = 3;
        let mut nul_id = ok.clone();
        nul_id[8] = 0;
        let mut status_with_id = b"FCVK\x01\x03\x00\x01".to_vec();
        status_with_id.extend_from_slice(b"a");
        let empty_id = b"FCVK\x01\x01\x00\x00".to_vec();
        let too_long = {
            let mut v = b"FCVK\x01\x01\x01\x00".to_vec();
            v.extend(std::iter::repeat_n(b'a', 256));
            v
        };
        let exactly_max = {
            let mut v = b"FCVK\x01\x01\x00\xff".to_vec();
            v.extend(std::iter::repeat_n(b'a', 255));
            v
        };
        for (name, bytes) in [
            ("empty", Vec::new()),
            ("short", b"FCVK".to_vec()),
            ("magic", bad_magic),
            ("version", bad_version),
            ("kind", bad_kind),
            ("length", long_len),
            ("nul", nul_id),
            ("status-id", status_with_id),
            ("empty-id", empty_id),
            ("too-long", too_long),
        ] {
            let e = Request::decode(&bytes).expect_err(name);
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{name}");
        }
        assert!(Request::decode(&exactly_max).is_ok());
    }

    #[test]
    fn mac4_response_rejects_malformed_inputs() {
        let ok = Response {
            reason: Reason::Ok,
            refcount: 1,
            keeper_pid: 7,
        }
        .encode();
        let mut bad_reason = ok.clone();
        bad_reason[6] = 200;
        let mut bad_kind = ok.clone();
        bad_kind[5] = 1;
        for bytes in [Vec::new(), ok[..12].to_vec(), bad_reason, bad_kind] {
            assert!(Response::decode(&bytes).is_err());
        }
    }

    fn relay_state(v: &str) -> Request {
        Request::Relay(Relay {
            id: MessageId::new(3),
            request: RuntimeRequest::State(fandhe_container_plugin::IdBody {
                id: fandhe_container_plugin::RuntimeId::new(v).expect("valid id"),
            }),
        })
    }

    fn relay_payload(msg: &ControlMessage<RuntimeRequest>) -> Vec<u8> {
        let frame = encode_message(msg).expect("encode");
        RequestHeader::with_body(KIND_RELAY, frame.payload()).expect("fits")
    }

    #[test]
    fn mac4_2281_relay_encodes_header_and_round_trips() {
        let req = relay_state("c-secret");
        let bytes = req.encode().expect("encode");
        let body_len = u16::try_from(bytes.len() - 8).expect("fits");
        assert_eq!(
            bytes.get(..8),
            Some(
                &[
                    b'F',
                    b'C',
                    b'V',
                    b'K',
                    1,
                    5,
                    (body_len >> 8) as u8,
                    body_len as u8
                ][..]
            )
        );
        assert_eq!(Request::decode(&bytes).expect("decode"), req);
        // Debug は種別だけを出し、要求の中身（ID）を写さない。
        let shown = format!("{req:?}");
        assert!(
            shown.contains("state") && !shown.contains("c-secret"),
            "{shown}"
        );
    }

    #[test]
    fn mac4_2281_relay_request_rejects_malformed_bodies() {
        let oversize = {
            let mut v = b"FCVK\x01\x05\xff\xff".to_vec();
            v.extend(std::iter::repeat_n(b' ', RELAY_BODY_MAX_LEN + 1));
            v
        };
        let not_request = {
            let frame = encode_message(&ControlMessage::<RuntimeResponse>::Response {
                id: MessageId::new(3),
                body: RuntimeResponse::Pong,
            })
            .expect("encode");
            RequestHeader::with_body(KIND_RELAY, frame.payload()).expect("fits")
        };
        let base = RequestHeader::with_body(KIND_RELAY, br#"{"request":{"id":3,"body":"ping"}}"#)
            .expect("fits");
        assert!(
            Request::decode(&base).is_ok(),
            "the hand-written base form must decode"
        );
        let unknown_field = RequestHeader::with_body(
            KIND_RELAY,
            br#"{"request":{"id":3,"body":"ping","extra":1}}"#,
        )
        .expect("fits");
        let garbage = RequestHeader::with_body(KIND_RELAY, b"{").expect("fits");
        for (name, bytes) in [
            ("oversize", oversize),
            ("not-request", not_request),
            ("unknown-field", unknown_field),
            ("garbage", garbage),
        ] {
            let e = Request::decode(&bytes).expect_err(name);
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{name}");
        }
    }

    #[test]
    fn mac4_2281_relay_reply_passes_responses_and_error_codes() {
        let id = MessageId::new(3);
        let ok = encode_relay_reply(id, &Ok(RuntimeResponse::Pong)).expect("encode");
        assert_eq!(ok.get(..6), Some(&b"FCVK\x01\x81"[..]));
        assert_eq!(
            decode_relay_reply(&ok, id).expect("decode").expect("pong"),
            RuntimeResponse::Pong
        );
        for code in [
            ErrorCode::InvalidArgument,
            ErrorCode::NotFound,
            ErrorCode::AlreadyExists,
            ErrorCode::FailedPrecondition,
            ErrorCode::Unimplemented,
            ErrorCode::Internal,
            ErrorCode::PermissionDenied,
            ErrorCode::Timeout,
            ErrorCode::Unavailable,
            ErrorCode::ResourceExhausted,
        ] {
            let bytes = encode_relay_reply(id, &Err(TraitError::new(code, "plugin said no")))
                .expect("encode");
            let e = decode_relay_reply(&bytes, id)
                .expect("well-formed")
                .expect_err("an error must stay an error");
            assert_eq!((e.code(), e.message()), (code, "plugin said no"));
        }
    }

    /// 保持役が自分で作る中継の失敗の code に `NOT_FOUND` が無い（CLI の delete の片付けの前提。MAC-4）。
    /// 理由を足すと `next` の match が通らなくなり、code の照合を足すことになる。
    #[test]
    fn mac4_5414_keeper_never_answers_not_found_to_a_relay() {
        use NotRelayed::*;
        let next = |r| match r {
            KeeperStopping => Some(QueueFull),
            QueueFull => Some(VmStatePoisoned),
            VmStatePoisoned => Some(CreateNotRegistered),
            CreateNotRegistered => Some(BackendNotRunning),
            BackendNotRunning => None,
        };
        let errors: Vec<_> = std::iter::successors(Some(KeeperStopping), |r| next(*r))
            .map(NotRelayed::error)
            .collect();
        let codes: Vec<_> = errors.iter().map(TraitError::code).collect();
        assert_eq!(
            codes,
            [
                ErrorCode::Unavailable,
                ErrorCode::ResourceExhausted,
                ErrorCode::Internal,
                ErrorCode::FailedPrecondition,
                ErrorCode::Unavailable,
            ]
        );
        let messages: Vec<_> = errors.iter().map(TraitError::message).collect();
        assert_eq!(messages, NOT_RELAYED);
        assert_eq!(relay_reply_malformed().code(), ErrorCode::Internal);
    }

    /// 中継の失敗の文言は短い固定文言だけで、plugin の長い `message` は載らない（切り詰めの印を運ばない前提。
    /// ERR-4・MAC-4）。落ちたら `docs/design/shim-v2-truncated-mark.md` の判断を見直す。
    #[test]
    fn err4_5784_relay_failures_carry_only_short_fixed_messages() {
        let id = MessageId::new(3);
        let relayed = |e: TraitError| {
            let bytes = encode_relay_reply(id, &Err(e)).expect("encode");
            let e = decode_relay_reply(&bytes, id).expect("well-formed");
            e.expect_err("an error must stay an error")
                .message()
                .to_owned()
        };
        for code in PluginErrorCode::ALL {
            let from_plugin = PluginError::new(code, "a".repeat(4097));
            assert_eq!(
                relayed(trait_error_from_plugin(&from_plugin)),
                format!("plugin backend call failed with {}", code.as_str())
            );
        }
        for message in NOT_RELAYED {
            assert!(message.len() <= 64, "{message}");
            assert_eq!(
                relayed(TraitError::new(ErrorCode::Internal, message)),
                message
            );
        }
    }

    #[test]
    fn mac4_2281_relay_reply_malformed_is_internal_not_unexecuted() {
        let id = MessageId::new(3);
        let ok = encode_relay_reply(id, &Ok(RuntimeResponse::Pong)).expect("encode");
        let data_loss = {
            let frame = encode_message(&ControlMessage::<RuntimeResponse>::Error {
                id,
                error: PluginError::new(PluginErrorCode::DataLoss, "lost"),
            })
            .expect("encode");
            RequestHeader::with_body(KIND_RELAY_RESPONSE, frame.payload()).expect("fits")
        };
        let mut wrong_kind = ok.clone();
        wrong_kind[5] = KIND_RESPONSE;
        let mut truncated = ok.clone();
        truncated.pop();
        let as_request = relay_payload(&ControlMessage::Request {
            id,
            body: RuntimeRequest::Ping,
        });
        for (name, bytes, expected) in [
            ("other-id", ok.clone(), MessageId::new(4)),
            ("wrong-kind", wrong_kind, id),
            ("truncated", truncated, id),
            ("request", as_request, id),
            ("empty", Vec::new(), id),
        ] {
            let e = decode_relay_reply(&bytes, expected).expect_err(name);
            assert_eq!(e.code(), ErrorCode::Internal, "{name}");
        }
        // core に無い code は plugin の失敗のまま `Internal` に写す（壊れた応答とは分ける）。
        let e = decode_relay_reply(&data_loss, id)
            .expect("well-formed")
            .expect_err("data-loss");
        assert_eq!((e.code(), e.message()), (ErrorCode::Internal, "lost"));
    }
}

//! ネットワーク plugin へ転送する操作の要求・応答 DTO（PLUG-1・NET-1・REPAIR-2）。
//!
//! [`ControlMessage`](crate::message::ControlMessage) の本体 `T` に載せ、欄は core の `NetworkPlugin` の要求・応答型に
//! 対応する。形の規則（externally tagged・snake_case・未知フィールドと配列形の拒否・`Option` も省略不可）は
//! [`crate::runtime_rpc`] と同じ。
//! ```text
//! {"attach":{"network":"app","container":"web-1","address":null,"publish":[
//!   {"protocol":"tcp","host_addr":"192.0.2.10","host_port":8080,"container_port":80}]}}
//! {"attached":{"network":"app","container":"web-1","address":"10.89.1.2/24","gateway":"10.89.1.1",
//!   "netns":{"name":"web-1","path":"/run/fandhe/netns/web-1","dev":4,"ino":4026532008}}}
//! ```
//! - 信頼境界（SEC-1）: 形式・長さ・列の件数は復号時に検証する。サブネット内か・公開できるアドレスか等の
//!   意味の検証は受け側が行う（core の契約 10）。
//! - `attach` は netns の作成から接続までを 1 操作で行い、core の `NetworkPlugin::attach`（netns が無ければ `NOT_FOUND`）
//!   とは意味が違う（[`NetworkRequest::Attach`]。docs/design/network-wiring.md D12）。`create_netns` の操作は置かない。
//! - 範囲外（REPAIR-3）: 接続の後に公開を足す・外す操作（`publish_port`・`unpublish_port`）。

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU16;

use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::error::PluginError;
use crate::runtime_rpc::{RuntimeBundle, RuntimeId, invalid, map_only};

/// ネットワーク名の最大バイト数（core の `NetworkName` と同じ）。
pub const NETWORK_RPC_NAME_MAX_BYTES: usize = 64;
/// CIDR 表記の最大バイト数（IP の最長表記 45 と `/128`）。
pub const NETWORK_RPC_CIDR_MAX_BYTES: usize = 49;
/// 1 つの attach で公開できるポートの最大件数（net の `MAX_PORT_PUBLISHES` と同じ）。
pub const NETWORK_RPC_PUBLISH_MAX: usize = 64;

/// ネットワーク名。英数字で始まり、以降は `[A-Za-z0-9-]` の [`NETWORK_RPC_NAME_MAX_BYTES`] 以下に限る。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NetworkRpcName(String);

impl NetworkRpcName {
    /// 検証して作る。違反は `InvalidArgument`。
    pub fn new(name: impl Into<String>) -> Result<Self, PluginError> {
        let name = name.into();
        if name.len() > NETWORK_RPC_NAME_MAX_BYTES {
            return Err(invalid("network name is too long"));
        }
        if !name.starts_with(|c: char| c.is_ascii_alphanumeric()) {
            return Err(invalid("network name must start with an alphanumeric"));
        }
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(invalid("network name has an invalid character"));
        }
        Ok(Self(name))
    }

    /// 文字列として返す。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for NetworkRpcName {
    type Error = PluginError;
    fn try_from(s: String) -> Result<Self, PluginError> {
        Self::new(s)
    }
}

impl From<NetworkRpcName> for String {
    fn from(v: NetworkRpcName) -> String {
        v.0
    }
}

/// アドレスと prefix 長の組（core の `IpCidr`）。ワイヤー上は `10.89.1.2/24` の形の文字列。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NetworkRpcCidr {
    addr: IpAddr,
    prefix_len: u8,
}

impl NetworkRpcCidr {
    /// 検証して作る。prefix 長が上限（IPv4 は 32・IPv6 は 128）を超えれば `InvalidArgument`。
    pub fn new(addr: IpAddr, prefix_len: u8) -> Result<Self, PluginError> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix_len > max {
            return Err(invalid("cidr prefix length is out of range"));
        }
        Ok(Self { addr, prefix_len })
    }

    /// アドレスを返す。
    pub fn addr(self) -> IpAddr {
        self.addr
    }

    /// prefix 長を返す。
    pub fn prefix_len(self) -> u8 {
        self.prefix_len
    }
}

impl TryFrom<String> for NetworkRpcCidr {
    type Error = PluginError;
    fn try_from(s: String) -> Result<Self, PluginError> {
        if s.len() > NETWORK_RPC_CIDR_MAX_BYTES {
            return Err(invalid("cidr is too long"));
        }
        let malformed = || invalid("cidr must be an address and a prefix length");
        let (addr, prefix) = s.split_once('/').ok_or_else(malformed)?;
        let addr = addr.parse().map_err(|_| malformed())?;
        let prefix_len: u8 = prefix.parse().map_err(|_| malformed())?;
        // `parse` は `+24`・`024` も受けるため、10 進の正規形だけに絞る。
        if prefix_len.to_string() != prefix {
            return Err(malformed());
        }
        Self::new(addr, prefix_len)
    }
}

impl From<NetworkRpcCidr> for String {
    fn from(v: NetworkRpcCidr) -> String {
        format!("{}/{}", v.addr, v.prefix_len)
    }
}

/// netns の pin の絶対パス。形式と長さの規則は [`RuntimeBundle`] と同じ（`/` 始まり・NUL なし・4096 バイト以下）。
///
/// 復号できても信頼しない（SEC-1）。`.`・`..` と置き場の配下かは、受け側が core の `AttachedNetns::new` と
/// `NetnsJoinTarget::new` で確かめる（本 crate は core に依存できない）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NetworkRpcNetnsPath(RuntimeBundle);

impl NetworkRpcNetnsPath {
    /// 検証して作る。違反は `InvalidArgument`。
    pub fn new(path: impl Into<String>) -> Result<Self, PluginError> {
        RuntimeBundle::new(path).map(Self).map_err(|_| {
            invalid("netns path must be absolute without NUL and within the length limit")
        })
    }

    /// 文字列として返す。
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<String> for NetworkRpcNetnsPath {
    type Error = PluginError;
    fn try_from(s: String) -> Result<Self, PluginError> {
        Self::new(s)
    }
}

impl From<NetworkRpcNetnsPath> for String {
    fn from(v: NetworkRpcNetnsPath) -> String {
        v.0.into()
    }
}

/// ネットワークとサブネット（create_network の要求と応答）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkBody {
    /// ネットワーク名。
    pub name: NetworkRpcName,
    /// bridge 側のアドレスと prefix 長。
    pub subnet: NetworkRpcCidr,
}

/// ネットワーク名だけを持つ本体（delete_network の要求と応答）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkNameBody {
    /// ネットワーク名。
    pub name: NetworkRpcName,
}

/// ネットワークとコンテナの組（detach の要求と応答）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkMemberBody {
    /// ネットワーク名。
    pub network: NetworkRpcName,
    /// コンテナ ID。
    pub container: RuntimeId,
}

/// 公開するポートのプロトコル（net の `PortProtocol`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkRpcPortProtocol {
    /// TCP。
    Tcp,
    /// UDP。
    Udp,
}

/// 公開するポート 1 件（net の `PortPublish`。NET-3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPublishBody {
    /// プロトコル。
    pub protocol: NetworkRpcPortProtocol,
    /// 受けるホストのアドレス。ホストのものかは受け側が確かめる（SEC-1）。
    pub host_addr: Ipv4Addr,
    /// 受けるホストのポート。
    pub host_port: NonZeroU16,
    /// 転送先のコンテナのポート。
    pub container_port: NonZeroU16,
}

/// attach が公開するポートの列。空なら公開しない。[`NETWORK_RPC_PUBLISH_MAX`] 件以下に限る。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct NetworkRpcPublishes(Vec<NetworkPublishBody>);

impl NetworkRpcPublishes {
    /// 検証して作る。件数の超過は `InvalidArgument`。
    pub fn new(entries: Vec<NetworkPublishBody>) -> Result<Self, PluginError> {
        if entries.len() > NETWORK_RPC_PUBLISH_MAX {
            return Err(too_many_publishes());
        }
        Ok(Self(entries))
    }

    /// 要求の順の列として返す。
    pub fn as_slice(&self) -> &[NetworkPublishBody] {
        &self.0
    }
}

fn too_many_publishes() -> PluginError {
    invalid("too many published ports")
}

impl<'de> Deserialize<'de> for NetworkRpcPublishes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Entry(#[serde(deserialize_with = "map_only")] NetworkPublishBody);

        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = NetworkRpcPublishes;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array of published ports")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(Entry(entry)) = seq.next_element()? {
                    if out.len() >= NETWORK_RPC_PUBLISH_MAX {
                        return Err(de::Error::custom(too_many_publishes()));
                    }
                    out.push(entry);
                }
                Ok(NetworkRpcPublishes(out))
            }
        }
        d.deserialize_seq(V)
    }
}

/// attach の要求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkAttachBody {
    /// 接続先のネットワーク名。
    pub network: NetworkRpcName,
    /// コンテナ ID。
    pub container: RuntimeId,
    /// 固定アドレス。`null` なら plugin が割り当てる。
    #[serde(deserialize_with = "Option::deserialize")]
    pub address: Option<NetworkRpcCidr>,
    /// 接続と一緒に公開するポート。空でも欄は必須（公開を知らない送り手の要求を、公開なしとして通さない）。
    pub publish: NetworkRpcPublishes,
}

/// attach が作った netns の同一性（core の `AttachedNetns`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkNetnsBody {
    /// netns 名（文字と長さの規則はネットワーク名と同じ）。
    pub name: NetworkRpcName,
    /// pin のパス。
    pub path: NetworkRpcNetnsPath,
    /// netns（nsfs）の device 番号。pin を置いたファイルの番号ではない。
    pub dev: u64,
    /// netns（nsfs）の inode 番号。
    pub ino: u64,
}

/// attach の応答。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkAttachedBody {
    /// 接続先のネットワーク名。
    pub network: NetworkRpcName,
    /// コンテナ ID。
    pub container: RuntimeId,
    /// 割り当てたアドレス。
    pub address: NetworkRpcCidr,
    /// default route のゲートウェイ（判明していれば）。
    #[serde(deserialize_with = "Option::deserialize")]
    pub gateway: Option<IpAddr>,
    /// 作った netns。受け側は、要求したコンテナのものかも含めて照合してから参加する（SEC-1）。
    #[serde(deserialize_with = "map_only")]
    pub netns: NetworkNetnsBody,
}

/// ネットワーク plugin への要求（PLUG-1）。
///
/// 操作を足すときに plugin 側の `match` が全操作を扱うよう、`#[non_exhaustive]` は付けない。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkRequest {
    /// ネットワークの作成。
    CreateNetwork(#[serde(deserialize_with = "map_only")] NetworkBody),
    /// netns の作成と、コンテナの接続（1 操作）。
    ///
    /// - 前提: ネットワークは作成済み。netns は plugin が作る。netns 名にできないコンテナ ID（`.`・`_` を含む等）は、
    ///   何も作る前に `INVALID_ARGUMENT`
    /// - 受け口の実装（plugin-net の `recorded`）: net の記録つき経路（netns の作成から確定の記録まで）を直接呼ぶ。
    ///   core の `create_netns` と `attach` を続けて呼ぶと、間で落ちたときに記録の無い pin が残る
    /// - 公開（NET-3）: 1 件でも投入できなければ接続ごと失敗する
    /// - 再送: 冪等ではない。記録が残っていれば `ALREADY_EXISTS`。戻し方は docs/design/network-wiring.md D12
    Attach(#[serde(deserialize_with = "map_only")] NetworkAttachBody),
    /// コンテナの切り離し。
    Detach(#[serde(deserialize_with = "map_only")] NetworkMemberBody),
    /// ネットワークの削除。
    DeleteNetwork(#[serde(deserialize_with = "map_only")] NetworkNameBody),
    /// 死活確認。
    Ping,
}

/// ネットワーク plugin からの正常応答（失敗は `ControlMessage::Error`）。
///
/// core の応答が空の detach・delete_network も、受け手が取り違えを照合できるよう対象の名前を返す。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkResponse {
    /// create_network の結果。
    NetworkCreated(#[serde(deserialize_with = "map_only")] NetworkBody),
    /// attach の結果。
    Attached(#[serde(deserialize_with = "map_only")] NetworkAttachedBody),
    /// detach の完了。
    Detached(#[serde(deserialize_with = "map_only")] NetworkMemberBody),
    /// delete_network の完了。
    NetworkDeleted(#[serde(deserialize_with = "map_only")] NetworkNameBody),
    /// ping への応答。
    Pong,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::PluginErrorCode;

    fn cidr(s: &str) -> Result<NetworkRpcCidr, PluginErrorCode> {
        NetworkRpcCidr::try_from(s.to_string()).map_err(|e| e.code())
    }

    /// REPAIR-2・NET-1: 名前は 64 バイトちょうどまでで、core の `NetworkName` と同じ文字だけを受ける。
    #[test]
    fn net1_4721_name_limits_and_charset() {
        assert_eq!(NETWORK_RPC_NAME_MAX_BYTES, 64);
        for ok in ["a", "0-app", "App-1-", &"a".repeat(64)] {
            assert_eq!(NetworkRpcName::new(ok).unwrap().as_str(), ok);
        }
        for bad in ["", "-a", "a.b", "a_b", "a/b", "a\0", "あ", &"a".repeat(65)] {
            let err = NetworkRpcName::new(bad).unwrap_err();
            assert_eq!(err.code(), PluginErrorCode::InvalidArgument, "{bad:?}");
        }
    }

    /// REPAIR-2・NET-1: CIDR は正規形の prefix 長と、アドレスの種類ごとの上限・49 バイトの上限を守るものだけを受ける。
    #[test]
    fn net1_4721_cidr_limits_and_form() {
        let v4 = cidr("10.89.1.2/24").unwrap();
        assert_eq!(v4.addr(), "10.89.1.2".parse::<IpAddr>().unwrap());
        assert_eq!(v4.prefix_len(), 24);

        let longest = "0000:0000:0000:0000:0000:ffff:255.255.255.255/128";
        assert_eq!(longest.len(), NETWORK_RPC_CIDR_MAX_BYTES);
        assert_eq!(
            String::from(cidr(longest).unwrap()),
            "::ffff:255.255.255.255/128"
        );
        let too_long = NetworkRpcCidr::try_from(format!("{longest}0")).unwrap_err();
        assert_eq!(too_long.message(), "cidr is too long");

        for ok in ["0.0.0.0/0", "10.0.0.1/32", "fd00::1/128"] {
            assert_eq!(String::from(cidr(ok).unwrap()), ok);
        }
        for bad in [
            "",
            "10.0.0.1",
            "10.0.0.1/",
            "/24",
            "10.0.0.1/33",
            "fd00::1/129",
            "10.0.0.1/256",
            "10.0.0.1/+24",
            "10.0.0.1/024",
            "10.0.0.1/-1",
            "10.0.0.1/24/1",
            "10.0.0.1 /24",
            "fe80::1%eth0/64",
            "example/24",
        ] {
            assert_eq!(cidr(bad), Err(PluginErrorCode::InvalidArgument), "{bad:?}");
        }
    }

    /// SEC-1: 検証エラーの文言に入力値を含めない。
    #[test]
    fn sec1_4721_validation_error_omits_input() {
        let name = NetworkRpcName::new("secret_value").unwrap_err();
        assert_eq!(name.message(), "network name has an invalid character");
        let cidr = NetworkRpcCidr::try_from("secret/24".to_string()).unwrap_err();
        assert_eq!(
            cidr.message(),
            "cidr must be an address and a prefix length"
        );
    }
}

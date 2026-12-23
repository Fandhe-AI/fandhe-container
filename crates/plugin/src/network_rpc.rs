//! ネットワーク plugin へ転送する操作の要求・応答 DTO（PLUG-1・NET-1・REPAIR-2）。
//!
//! [`ControlMessage`](crate::message::ControlMessage) の本体 `T` に載せ、欄は core の `NetworkPlugin` の要求・応答型に
//! 対応する。形の規則（externally tagged・snake_case・未知フィールドと配列形の拒否・`Option` も省略不可）は
//! [`crate::runtime_rpc`] と同じ。
//! ```text
//! {"attach":{"network":"app","container":"web-1","address":null}}
//! {"attached":{"network":"app","container":"web-1","address":"10.89.1.2/24","gateway":"10.89.1.1"}}
//! ```
//! - 信頼境界（SEC-1）: 形式と長さは復号時に newtype が検証する。列の欄を持たないため件数の上限は無い。
//!   サブネット内か・予約アドレスか等の意味の検証は受け側が行う（core の契約 10）。
//! - 範囲外（REPAIR-3）: `publish_port`・`unpublish_port` と、`attach` の前提になる `create_netns`。後者は netns の
//!   同一性（pin のパスと dev・ino）の返し方が core の型で未定のため運ばない（docs/design/network-wiring.md D12・#5822）。

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::error::PluginError;
use crate::runtime_rpc::{RuntimeId, invalid, map_only};

/// ネットワーク名の最大バイト数（core の `NetworkName` と同じ）。
pub const NETWORK_RPC_NAME_MAX_BYTES: usize = 64;
/// CIDR 表記の最大バイト数（IP の最長表記 45 と `/128`）。
pub const NETWORK_RPC_CIDR_MAX_BYTES: usize = 49;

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
}

/// ネットワーク plugin への要求（PLUG-1）。
///
/// 操作を足すときに plugin 側の `match` が全操作を扱うよう、`#[non_exhaustive]` は付けない。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkRequest {
    /// ネットワークの作成。
    CreateNetwork(#[serde(deserialize_with = "map_only")] NetworkBody),
    /// コンテナの接続。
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

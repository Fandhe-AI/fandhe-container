//! ネットワーク plugin の RPC の受け口（PLUG-1・NET-1・#4723）。
//!
//! `frame_loop::serve_typed_until` が復号した [`NetworkRequest`] を core の要求型へ写し、[`NetworkPlugin`] の実装
//! （本番は `NetsetupNetwork<LinuxNetsetup>`）を呼んで応答へ写す。受け口が対応する操作は create_network・
//! delete_network・ping の 3 つ。
//!
//! - 未実装（REPAIR-3）: attach・detach は plugin を呼ばずに `UNIMPLEMENTED` を返す（#4724）
//! - 後始末（NET-1）: [`serve_network`] は受信ループがどう終わっても、この接続で作って残っているネットワークを解放する。
//!   解放できなければ `ReclaimStore` に請求書を残し、次の起動の後の delete で回収できる
//! - 残る前提: 解放の前にシグナルなどでプロセスごと止まると bridge・nft テーブルが残り、請求書も無い（永続化は #3074）。
//!   このとき別のプロセスの delete は `NOT_FOUND` を返すため、`NOT_FOUND` は資源が無いことの証明ではない
//! - 期限（REPAIR-5）: 処理全体の期限は置かず、途中で打ち切らない（打ち切ると巻き戻しが走らず bridge 等が残る）。
//!   netlink は 1 要求ごとに期限を持つが、1 操作は複数の要求を送るため、最悪では合計が呼び出し側の RPC の上限を超え、
//!   呼び出し側が先に期限切れになりうる

use std::sync::atomic::AtomicBool;

use fandhe_container_core::traits::{
    CreateNetworkRequest, DeleteNetworkRequest, IpCidr, NetworkName, NetworkPlugin, TraitError,
};
use fandhe_container_plugin::frame_loop::{LoopExit, TypedRequestHandler, serve_typed_until};
use fandhe_container_plugin::{
    NetworkBody, NetworkNameBody, NetworkRequest, NetworkResponse, NetworkRpcCidr, NetworkRpcName,
    PluginError, PluginErrorCode, UdsStream,
};

use crate::netsetup::{NetsetupBackend, NetsetupNetwork, ReleaseReport};

/// [`serve_network`] の結果。
#[derive(Debug, PartialEq, Eq)]
pub struct Served {
    /// 受信ループの終わり方。
    pub exit: Result<LoopExit, PluginError>,
    /// 終了時の解放の結果。
    pub released: Result<ReleaseReport, TraitError>,
}

/// 相手が切断するか受信ループが失敗するまで要求を処理し、この接続で作ったネットワークを解放して返る（NET-1）。
///
/// 解放が終わるまで `stream` は閉じないため、相手から見た切断は解放の完了を意味する。
pub fn serve_network<B: NetsetupBackend>(
    stream: &mut UdsStream,
    network: NetsetupNetwork<B>,
) -> Served {
    let mut handler = NetworkRpcHandler::new(network);
    let exit = serve_typed_until(stream, &mut handler, &AtomicBool::new(false));
    Served {
        exit,
        released: handler.plugin.release_created(),
    }
}

/// 要求を [`NetworkPlugin`] の実装へ渡すハンドラ。失敗は同じ ID の `Error` 応答になり、接続は続く。
pub struct NetworkRpcHandler<P> {
    plugin: P,
}

impl<P: NetworkPlugin> NetworkRpcHandler<P> {
    /// 呼び出し先の実装を渡して作る。
    pub fn new(plugin: P) -> Self {
        Self { plugin }
    }
}

impl<P: NetworkPlugin> TypedRequestHandler for NetworkRpcHandler<P> {
    type Request = NetworkRequest;
    type Response = NetworkResponse;

    fn handle(&mut self, request: NetworkRequest) -> Result<NetworkResponse, PluginError> {
        match request {
            NetworkRequest::CreateNetwork(NetworkBody { name, subnet }) => {
                let req = CreateNetworkRequest::new(core_name(&name)?, core_cidr(subnet)?);
                let status = self.plugin.create_network(&req).map_err(rpc_error)?;
                Ok(NetworkResponse::NetworkCreated(NetworkBody {
                    name: NetworkRpcName::new(status.name().as_str())
                        .map_err(|_| invalid_status())?,
                    subnet: NetworkRpcCidr::new(
                        status.subnet().addr(),
                        status.subnet().prefix_len(),
                    )
                    .map_err(|_| invalid_status())?,
                }))
            }
            NetworkRequest::DeleteNetwork(NetworkNameBody { name }) => {
                let req = DeleteNetworkRequest::new(core_name(&name)?);
                self.plugin.delete_network(&req).map_err(rpc_error)?;
                Ok(NetworkResponse::NetworkDeleted(NetworkNameBody { name }))
            }
            NetworkRequest::Attach(_) | NetworkRequest::Detach(_) => Err(PluginError::new(
                PluginErrorCode::Unimplemented,
                "operation is not implemented",
            )),
            NetworkRequest::Ping => Ok(NetworkResponse::Pong),
        }
    }
}

fn core_name(name: &NetworkRpcName) -> Result<NetworkName, PluginError> {
    NetworkName::new(name.as_str()).map_err(|_| invalid_request())
}

fn core_cidr(cidr: NetworkRpcCidr) -> Result<IpCidr, PluginError> {
    IpCidr::new(cidr.addr(), cidr.prefix_len()).map_err(|_| invalid_request())
}

/// DTO と core の検証が食い違ったときの失敗（同じ境界であることは試験で固定する）。入力値は載せない（SEC-1）。
fn invalid_request() -> PluginError {
    PluginError::new(PluginErrorCode::InvalidArgument, "invalid network request")
}

fn invalid_status() -> PluginError {
    PluginError::new(PluginErrorCode::Internal, "invalid network status")
}

/// [`TraitError`] を同名の [`PluginErrorCode`] へ写す（ERR-1）。同名が無いコードは `Internal`。
///
/// 文言は残す（netsetup の文言は errno と取り残しの件数までで、入力値を載せない）。core 側は文言を使わず
/// 固定文言へ置き換える（`trait_error_from_plugin`）。
pub fn rpc_error(error: TraitError) -> PluginError {
    PluginError::new(
        PluginErrorCode::from_code_str(error.code().as_str()).unwrap_or(PluginErrorCode::Internal),
        error.message(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    use fandhe_container_core::traits::{ContainerId, ErrorCode};
    use fandhe_container_plugin::RuntimeId;

    /// NET-1・REPAIR-2: 名前とコンテナ ID の境界は DTO と core で一致し、DTO を通った名前は core へ写せる。
    #[test]
    fn net1_4723_name_and_id_limits_match_core() {
        for (len, ok) in [(0, false), (1, true), (64, true), (65, false)] {
            let s = "a".repeat(len);
            let dto = NetworkRpcName::new(s.as_str());
            assert_eq!(dto.is_ok(), ok, "{len}");
            assert_eq!(NetworkName::new(s.as_str()).is_ok(), ok, "{len}");
            if let Ok(name) = dto {
                assert_eq!(core_name(&name).expect("core").as_str(), s);
            }
        }
        for s in ["-a", "a.b", "a_b", "a/b", "a\0", "あ", "0-A-"] {
            assert_eq!(
                NetworkRpcName::new(s).is_ok(),
                NetworkName::new(s).is_ok(),
                "{s:?}"
            );
        }
        for (len, ok) in [(0, false), (1, true), (255, true), (256, false)] {
            let s = "a".repeat(len);
            assert_eq!(RuntimeId::new(s.as_str()).is_ok(), ok, "{len}");
            assert_eq!(ContainerId::new(s.as_str()).is_ok(), ok, "{len}");
        }
    }

    /// NET-1・REPAIR-2: prefix 長の上限は DTO と core で一致し、値が変わらずに写る。
    #[test]
    fn net1_4723_prefix_limits_match_core() {
        for (addr, prefix, ok) in [
            ("10.89.1.1", 0, true),
            ("10.89.1.1", 32, true),
            ("10.89.1.1", 33, false),
            ("fd00::1", 128, true),
            ("fd00::1", 129, false),
        ] {
            let addr: IpAddr = addr.parse().expect("addr");
            let dto = NetworkRpcCidr::new(addr, prefix);
            assert_eq!(dto.is_ok(), ok, "{addr}/{prefix}");
            assert_eq!(IpCidr::new(addr, prefix).is_ok(), ok, "{addr}/{prefix}");
            if let Ok(dto) = dto {
                let core = core_cidr(dto).expect("core");
                assert_eq!((core.addr(), core.prefix_len()), (addr, prefix));
            }
        }
    }

    /// ERR-1: core の全コードが同名の plugin のコードへ写り、文言は残る。core に無いのは `DATA_LOSS` だけ。
    #[test]
    fn err1_4723_core_codes_map_to_same_name() {
        for code in ErrorCode::ALL {
            let e = rpc_error(TraitError::new(code, "boom"));
            assert_eq!((e.code().as_str(), e.message()), (code.as_str(), "boom"));
        }
        let mut unmatched = PluginErrorCode::ALL.to_vec();
        unmatched.retain(|c| ErrorCode::from_name(c.as_str()).is_none());
        assert_eq!(unmatched, [PluginErrorCode::DataLoss]);
    }
}

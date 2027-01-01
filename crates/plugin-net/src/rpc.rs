//! ネットワーク plugin の RPC の受け口（PLUG-1・NET-1・#4723・#4724）。
//!
//! `frame_loop::serve_typed_until` が復号した [`NetworkRequest`] を core の要求型へ写し、[`RpcNetwork`] の実装
//! を呼んで応答へ写す。自分で応えるのは ping だけ。
//!
//! - 実装を渡す側の前提: create と attach の成功を返す前に所有情報を永続化する（本番の bin は `recorded` を渡す）。
//!   本ハンドラは後始末をしないため、メモリだけに状態を持つ実装を渡すと、プロセスの終了で bridge・nft テーブル・veth・netns の所有情報を失う
//! - 計測（REPAIR-4）: 復号できた全要求（ping と断った要求を含む）を、渡された [`OpRecorder`] に `net.rpc.<操作名>` で数える。
//!   失敗は `net.rpc.<操作名>.<エラーのコード>` にも同じ所要時間で数える。名前は固定の語彙だけで、入力値を載せない
//! - 期限（REPAIR-5）: 処理全体の期限は置かず、途中で打ち切らない（打ち切ると実装の巻き戻しが走らない）
//! - 公開つきの attach（NET-3・#3191。D11「接続の中の公開」）: 別の状態ルートが同じ受け口を同時に公開すると片方だけが成功し、
//!   もう片方は `ALREADY_EXISTS`。nftables の更新が絶えず期限までに終わらなければ `TIMEOUT`。ホストのアプリが待ち受けている
//!   ポートも `ALREADY_EXISTS`（文は `port is already in use on the host`）。どれも何も残さない
//! - 未実装（REPAIR-3）: 空でない `publish` を送る supervisor の経路は、既定で無効の feature `net-plugin` の中にある（#5839）

use std::sync::Arc;
use std::time::{Duration, Instant};

use fandhe_container_core::observability::{OpName, OpOutcome, OpRecorder};
use fandhe_container_core::traits::{
    AttachRequest, AttachResponse, ContainerId, CreateNetworkRequest, DeleteNetworkRequest,
    DetachRequest, DetachResponse, IpCidr, NetworkName, NetworkPlugin, TraitError,
};
use fandhe_container_net::network::{PortProtocol, PortPublish};
use fandhe_container_plugin::frame_loop::TypedRequestHandler;
use fandhe_container_plugin::{
    NetworkAttachBody, NetworkAttachedBody, NetworkBody, NetworkMemberBody, NetworkNameBody,
    NetworkNetnsBody, NetworkPublishBody, NetworkRequest, NetworkResponse, NetworkRpcCidr,
    NetworkRpcName, NetworkRpcNetnsPath, NetworkRpcPortProtocol, PluginError, PluginErrorCode,
    RuntimeId,
};

/// 受け口が呼ぶ操作。create・delete は [`NetworkPlugin`] のまま、コンテナの接続だけを別に持つ。
///
/// RPC の attach は netns の作成と接続を 1 操作で行い、netns が未作成なら `NOT_FOUND` とする
/// [`NetworkPlugin::attach`] とは契約が違う。2 つを続けて呼ぶと、間で落ちたときに記録の無い pin が残る。
pub trait RpcNetwork: NetworkPlugin {
    /// netns を作って接続する。成功の応答には [`AttachResponse::netns`] を必ず載せる。
    ///
    /// 冪等ではない。接続の記録が残るコンテナには `AlreadyExists` を返し、やり直しは切り離してから行う。1 つのコンテナが
    /// つなげるネットワークは 1 つで、別のネットワークにつながっているときも `AlreadyExists`（先にそちらから切り離す）。
    ///
    /// `publishes` は接続の中で投入する公開。1 つでも通らなければ接続ごと失敗させる。記録済みの公開と受け口が重なれば
    /// `AlreadyExists`、記録と照合しきれなければ何も作らずに `FailedPrecondition`（NET-3）。
    fn attach_member(
        &self,
        req: &AttachRequest,
        publishes: &[PortPublish],
    ) -> Result<AttachResponse, TraitError>;

    /// 切り離して netns を消す。接続していなければ（2 回目を含む）`NotFound`。途中で落ちた接続と、失敗した接続の残り
    /// （請求書）も消すが、自分のものと証明できない記録の分は消さずに `FailedPrecondition`（手動回収）。請求書と意図記録は
    /// 別々に証明するので、請求書の分だけ片付いていることがある。証明した後の削除に失敗したら `Internal`（やり直せる）。
    fn detach_member(&self, req: &DetachRequest) -> Result<DetachResponse, TraitError>;
}

/// 要求を [`RpcNetwork`] の実装へ渡すハンドラ。失敗は同じ ID の `Error` 応答になり、接続は続く。
pub struct NetworkRpcHandler<P> {
    plugin: P,
    recorder: Arc<OpRecorder>,
}

impl<P: RpcNetwork> NetworkRpcHandler<P> {
    /// 呼び出し先の実装と、要求ごとの結果・所要時間の記録先を渡して作る。
    pub fn new(plugin: P, recorder: Arc<OpRecorder>) -> Self {
        Self { plugin, recorder }
    }

    fn dispatch(&self, request: NetworkRequest) -> Result<NetworkResponse, PluginError> {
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
            NetworkRequest::Attach(NetworkAttachBody {
                network,
                container,
                address,
                publish,
            }) => {
                let mut req = AttachRequest::new(core_name(&network)?, core_id(&container)?);
                if let Some(address) = address {
                    req = req.with_address(core_cidr(address)?);
                }
                let publishes = publish
                    .as_slice()
                    .iter()
                    .map(net_publish)
                    .collect::<Result<Vec<_>, _>>()?;
                let status = self
                    .plugin
                    .attach_member(&req, &publishes)
                    .map_err(rpc_error)?;
                attached_body(network, container, &status)
                    .map(NetworkResponse::Attached)
                    .ok_or_else(invalid_status)
            }
            NetworkRequest::Detach(NetworkMemberBody { network, container }) => {
                let req = DetachRequest::new(core_name(&network)?, core_id(&container)?);
                self.plugin.detach_member(&req).map_err(rpc_error)?;
                Ok(NetworkResponse::Detached(NetworkMemberBody {
                    network,
                    container,
                }))
            }
            NetworkRequest::Ping => Ok(NetworkResponse::Pong),
        }
    }
}

/// 計測の操作名（[`NetworkRequest`] の wire 名と同じ）。
fn op_name(request: &NetworkRequest) -> &'static str {
    match request {
        NetworkRequest::CreateNetwork(_) => "create_network",
        NetworkRequest::DeleteNetwork(_) => "delete_network",
        NetworkRequest::Attach(_) => "attach",
        NetworkRequest::Detach(_) => "detach",
        NetworkRequest::Ping => "ping",
    }
}

/// 1 件を記録する。名前は固定の語彙で検証を通り、種類数（操作 5 と、操作 5 × コード 11）も記録器の上限 64 に収まる。
fn record(recorder: &OpRecorder, name: String, outcome: OpOutcome, elapsed: Duration) {
    if let Ok(name) = OpName::new(name) {
        // 記録できなかった分は記録器が `dropped_records` に数える。
        let _ = recorder.record(&name, outcome, elapsed);
    }
}

impl<P: RpcNetwork> TypedRequestHandler for NetworkRpcHandler<P> {
    type Request = NetworkRequest;
    type Response = NetworkResponse;

    fn handle(&mut self, request: NetworkRequest) -> Result<NetworkResponse, PluginError> {
        let op = op_name(&request);
        let started = Instant::now();
        let result = self.dispatch(request);
        let elapsed = started.elapsed();
        let outcome = OpOutcome::from_result(&result);
        record(&self.recorder, format!("net.rpc.{op}"), outcome, elapsed);
        if let Err(e) = &result {
            let name = format!("net.rpc.{op}.{}", e.code().as_str());
            record(&self.recorder, name, outcome, elapsed);
        }
        result
    }
}

fn core_name(name: &NetworkRpcName) -> Result<NetworkName, PluginError> {
    NetworkName::new(name.as_str()).map_err(|_| invalid_request())
}

fn core_id(id: &RuntimeId) -> Result<ContainerId, PluginError> {
    ContainerId::new(id.as_str()).map_err(|_| invalid_request())
}

/// attach の結果を応答へ写す。実装が netns を載せていないか、DTO の範囲を外れる値なら `None`。
fn attached_body(
    network: NetworkRpcName,
    container: RuntimeId,
    status: &AttachResponse,
) -> Option<NetworkAttachedBody> {
    let netns = status.netns()?;
    let (dev, ino) = netns.identity();
    Some(NetworkAttachedBody {
        network,
        container,
        address: NetworkRpcCidr::new(status.address().addr(), status.address().prefix_len())
            .ok()?,
        gateway: status.gateway(),
        netns: NetworkNetnsBody {
            name: NetworkRpcName::new(netns.name().as_str()).ok()?,
            path: NetworkRpcNetnsPath::new(netns.path().to_str()?).ok()?,
            dev,
            ino,
        },
    })
}

fn core_cidr(cidr: NetworkRpcCidr) -> Result<IpCidr, PluginError> {
    IpCidr::new(cidr.addr(), cidr.prefix_len()).map_err(|_| invalid_request())
}

/// 公開 1 件を net の型へ写す。公開できないアドレス（`0.0.0.0`・loopback・multicast 等）は `INVALID_ARGUMENT`。
fn net_publish(publish: &NetworkPublishBody) -> Result<PortPublish, PluginError> {
    let protocol = match publish.protocol {
        NetworkRpcPortProtocol::Tcp => PortProtocol::Tcp,
        NetworkRpcPortProtocol::Udp => PortProtocol::Udp,
    };
    PortPublish::new(
        protocol,
        publish.host_addr,
        publish.host_port.get(),
        publish.container_port.get(),
    )
    .map_err(|_| {
        PluginError::new(
            PluginErrorCode::InvalidArgument,
            "publish address is not allowed",
        )
    })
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
fn rpc_error(error: TraitError) -> PluginError {
    PluginError::new(
        PluginErrorCode::from_code_str(error.code().as_str()).unwrap_or(PluginErrorCode::Internal),
        error.message(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    use fandhe_container_core::traits::ErrorCode;
    use fandhe_container_plugin::NETWORK_RPC_PUBLISH_MAX;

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

    /// NET-3・REPAIR-2・#5838: 公開の件数の上限は DTO と net で一致し、値が変わらずに写る。
    #[test]
    fn net3_5838_publish_limit_matches_net_and_values_are_kept() {
        assert_eq!(
            NETWORK_RPC_PUBLISH_MAX,
            fandhe_container_net::network::MAX_PORT_PUBLISHES
        );
        for (dto, net) in [
            (NetworkRpcPortProtocol::Tcp, PortProtocol::Tcp),
            (NetworkRpcPortProtocol::Udp, PortProtocol::Udp),
        ] {
            let host_addr = "192.0.2.10".parse().expect("addr");
            let publish = net_publish(&NetworkPublishBody {
                protocol: dto,
                host_addr,
                host_port: 65535.try_into().expect("port"),
                container_port: 1.try_into().expect("port"),
            });
            assert_eq!(
                publish.expect("publish"),
                PortPublish::new(net, host_addr, 65535, 1).expect("net")
            );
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

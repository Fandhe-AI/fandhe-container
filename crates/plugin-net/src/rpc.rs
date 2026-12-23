//! ネットワーク plugin の RPC の受け口（PLUG-1・NET-1・#4723）。
//!
//! `frame_loop::serve_typed_until` が復号した [`NetworkRequest`] を core の要求型へ写し、[`NetworkPlugin`] の実装
//! を呼んで応答へ写す。実装へ渡す操作は create_network・delete_network、自分で応えるのは ping。
//!
//! - 未実装（REPAIR-3）: attach・detach は実装を呼ばずに `UNIMPLEMENTED` を返す（#4724）。本番の bin が渡す実装は、
//!   create_network・delete_network にも `UNIMPLEMENTED` を返す（`main.rs`。D11 の記録つき経路へのつなぎ込みは #4723・#3074）
//! - 実装を渡す側の前提: create の成功を返す前に所有情報を永続化する。本ハンドラは後始末をしないため、メモリだけに
//!   状態を持つ実装（`NetsetupNetwork` の単体）を渡すと、プロセスの終了で bridge・nft テーブルの所有情報を失う
//! - 計測（REPAIR-4）: 復号できた全要求（ping と断った要求を含む）を、渡された [`OpRecorder`] に `net.rpc.<操作名>` で数える。
//!   失敗は `net.rpc.<操作名>.<エラーのコード>` にも同じ所要時間で数える。名前は固定の語彙だけで、入力値を載せない
//! - 期限（REPAIR-5）: 処理全体の期限は置かず、途中で打ち切らない（打ち切ると実装の巻き戻しが走らない）

use std::sync::Arc;
use std::time::{Duration, Instant};

use fandhe_container_core::observability::{OpName, OpOutcome, OpRecorder};
use fandhe_container_core::traits::{
    CreateNetworkRequest, DeleteNetworkRequest, IpCidr, NetworkName, NetworkPlugin, TraitError,
};
use fandhe_container_plugin::frame_loop::TypedRequestHandler;
use fandhe_container_plugin::{
    NetworkBody, NetworkNameBody, NetworkRequest, NetworkResponse, NetworkRpcCidr, NetworkRpcName,
    PluginError, PluginErrorCode,
};

/// 要求を [`NetworkPlugin`] の実装へ渡すハンドラ。失敗は同じ ID の `Error` 応答になり、接続は続く。
pub struct NetworkRpcHandler<P> {
    plugin: P,
    recorder: Arc<OpRecorder>,
}

impl<P: NetworkPlugin> NetworkRpcHandler<P> {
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
            NetworkRequest::Attach(_) | NetworkRequest::Detach(_) => Err(PluginError::new(
                PluginErrorCode::Unimplemented,
                "operation is not implemented",
            )),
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

impl<P: NetworkPlugin> TypedRequestHandler for NetworkRpcHandler<P> {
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

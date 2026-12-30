//! 1 回の start が plugin-net へ作った接続を覚え、start が失敗したときに外す（NET-1・REPAIR-5・D12・D15）。
//!
//! 呼び出し元は `start_entry` の本番の deps。順序と、外してよい場合の判断は入口（`StartDeps::detach_network` の前提）が持つ。

use std::time::{Duration, Instant};

use fandhe_container_core::oci_runtime::NetnsJoinTarget;
use fandhe_container_core::traits::{ContainerId, ErrorCode, NetworkName, TraitError};

use crate::net_plugin_rpc::{NetPluginClient, NetPluginRpcError};

/// 巻き戻しの切り離しに渡す長さ（往復の最大 10 秒と子の回収 2 秒）。接続に渡した期限の使い残しは使わない。
const DETACH_BUDGET: Duration = Duration::from_secs(12);

/// start が作り、まだ外していない接続。
#[derive(Debug, Default)]
pub struct StartAttachment {
    attached: Option<(NetPluginClient, NetworkName, ContainerId)>,
}

impl StartAttachment {
    /// `id` を `network` へ接続し、参加する netns を返す。成功と、残り得る失敗のときだけ接続を覚える。
    ///
    /// - 前提: `id` の起動権の予約を握っている
    /// - `note_left`: 前の接続の残りのために断られ得る code のときに、その code で 1 回呼ぶ（人の手での回収が要り得る）。
    ///   `AlreadyExists` は、別のネットワークに残った接続と DNS 名の衝突の両方で返る
    pub fn attach(
        &mut self,
        client: NetPluginClient,
        network: NetworkName,
        id: &ContainerId,
        until: Instant,
        note_left: impl FnOnce(ErrorCode),
    ) -> Result<NetnsJoinTarget, TraitError> {
        let result = client.attach(&network, id, None, until);
        if let Err(NetPluginRpcError::Rejected(
            code @ (ErrorCode::FailedPrecondition | ErrorCode::AlreadyExists),
        )) = &result
        {
            note_left(*code);
        }
        if matches!(result, Ok(_) | Err(NetPluginRpcError::MayRemainAttached(_))) {
            self.attached = Some((client, network, id.clone()));
        }
        Ok(result?.netns)
    }

    /// 覚えている接続を外す（無ければ何もしない）。成否によらず覚えは消える。
    ///
    /// エラー: 接続が残り得る。次の start の接続が片付けるか、手動回収になる。
    pub fn detach(&mut self) -> Result<(), TraitError> {
        let Some((client, network, id)) = self.attached.take() else {
            return Ok(());
        };
        match client.detach(&network, &id, Instant::now() + DETACH_BUDGET) {
            Ok(()) | Err(NetPluginRpcError::Rejected(ErrorCode::NotFound)) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

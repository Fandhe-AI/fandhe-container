//! 1 回の start が plugin-net へ作った接続を覚え、start の失敗と最後の終了で外す（NET-1・REPAIR-5・D12・D13・D15）。
//!
//! 接続の前に、前の supervisor が外せずに残した接続（孤児）を片付ける。順序と、外してよい場合の判断は入口
//! （`StartDeps::detach_network` の前提）が持つ。同じ ID の接続の取り合いは `net_attach_mark` のロックが防ぐ。

use std::path::Path;
use std::time::{Duration, Instant};

use fandhe_container_core::oci_runtime::NetnsJoinTarget;
use fandhe_container_core::traits::{
    ContainerId, ErrorCode, GetStateRequest, NetworkName, StateStore, TraitError,
};

use crate::net_attach_mark::AttachMark;
use crate::net_plugin_rpc::{NetPluginClient, NetPluginRpcError};

/// 接続の期限を使わない切り離しに渡す長さ（往復の最大 10 秒と子の回収 2 秒）。
const DETACH_BUDGET: Duration = Duration::from_secs(12);
/// 接続の期限のうち、この start の接続のために残す長さ（接続を始めるのに要る 8 秒と余裕）。
const ATTACH_RESERVE: Duration = Duration::from_secs(9);
/// ほかのコンテナの孤児の回収にかける上限。応答しない孤児があっても、この start の接続の時間を残す。
const ORPHAN_BUDGET: Duration = Duration::from_secs(4);

/// 孤児を探すとき、1 回の start が見る印の置き場の名前の数の上限（SEC-1・REPAIR-5）。
///
/// - 動いているコンテナの印・別のネットワークの印・ID として読めない名前も数える
/// - 1 ネットワークのコンテナの上限（net の `MAX_MEMBERS_PER_NETWORK`。256）の 16 ネットワーク分。監視プロセスを
///   1 つずつ持つコンテナが 1 台で同時に動く数より十分大きいので、壊れた置き場でだけ効く
const MAX_SCANNED_NAMES: usize = 4096;

/// 残り得る接続の持ち主（知らせの文を分けるため）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftBehind {
    /// この start のコンテナの、前の接続。
    ThisContainer,
    /// 同じネットワークの、もう動いていないほかのコンテナの接続。
    Orphan,
}

/// 外していない接続。印のロックを、外し終えるまで握り続ける。
struct Attached {
    client: NetPluginClient,
    network: NetworkName,
    id: ContainerId,
    mark: AttachMark,
}

/// start が作り、まだ外していない接続。外さずに drop すると、印を残してロックだけを外す（次の start が回収する）。
#[derive(Default)]
pub struct StartAttachment {
    attached: Option<Attached>,
}

impl StartAttachment {
    /// `id` を `network` へ接続し、参加する netns を返す。成功と、残り得る失敗のときだけ接続を覚える。
    ///
    /// - 前提: `id` の起動権の予約を握っている。`store` は `client` と同じ状態ルートのもの
    /// - `note_left`: 接続が残り得ると分かったら、持ち主と code で呼ぶ（人の手での回収が要り得る）。`Orphan` は code ごとに 1 回。
    ///   `ThisContainer` の `AlreadyExists` は、別のネットワークに残った接続と DNS 名の衝突の両方で返る
    /// - エラー: 前の supervisor が切り離しを終えていなければ `FailedPrecondition`、印を読めなければ `Internal`。
    ///   どちらも何も頼まない
    pub fn attach(
        &mut self,
        client: NetPluginClient,
        store: &dyn StateStore,
        network: NetworkName,
        id: &ContainerId,
        until: Instant,
        mut note_left: impl FnMut(LeftBehind, ErrorCode),
    ) -> Result<NetnsJoinTarget, TraitError> {
        use NetPluginRpcError as E;
        let dir = client.mark_dir()?;
        let before = until.checked_sub(ATTACH_RESERVE).ok_or(E::NotEnoughTime)?;
        let mark = AttachMark::lock(&dir, id, true, before)
            .map_err(mark_error)?
            .ok_or_else(|| {
                TraitError::new(
                    ErrorCode::FailedPrecondition,
                    "the previous supervisor of this container has not finished detaching its network; start it again later",
                )
            })?;
        let previous = mark.read().map_err(mark_error)?.map(|(name, _)| name);
        let fresh = previous.as_ref() != Some(&network);
        if let Some(other) = previous.filter(|_| fresh) {
            detach_from(&client, &other, id, before)
                .inspect_err(|e| note_left(LeftBehind::ThisContainer, e.code()))?;
            mark.clear().map_err(mark_error)?;
        }
        mark.write(&network).map_err(mark_error)?;
        let orphans_until = before.min(Instant::now() + ORPHAN_BUDGET);
        // 知らせは code ごとに 1 回。start のログの枠（64 行）を孤児の数だけ使うと、ほかの行が捨てられる（REPAIR-4）。
        let mut told = Vec::new();
        reclaim_orphans(&client, store, &dir, &network, id, orphans_until, |code| {
            if !told.contains(&code) {
                told.push(code);
                note_left(LeftBehind::Orphan, code);
            }
        });
        let result = client.attach(&network, id, None, until);
        if let Err(E::Rejected(code @ (ErrorCode::FailedPrecondition | ErrorCode::AlreadyExists))) =
            &result
        {
            note_left(LeftBehind::ThisContainer, *code);
        }
        match &result {
            Ok(_) | Err(E::MayRemainAttached(_)) => {
                self.attached = Some(Attached {
                    client,
                    network,
                    id: id.clone(),
                    mark,
                });
            }
            Err(e) if fresh && *e != E::Rejected(ErrorCode::FailedPrecondition) => mark.remove(),
            // 前の接続の残りが無いとは言えない。この start はまだ何も起動していない。
            Err(_) => mark.mark_exited(&network),
        }
        Ok(result?.netns)
    }

    /// 覚えている接続を外す（無ければ何もしない）。成否によらず覚えは消える。
    ///
    /// 前提: コンテナのプロセスが無いと確かめた（SEC-1）。先に印へ書くので、外せなくても次の start が孤児と分かる。
    /// エラー: 接続が残り得る。印が残り、同じネットワークの次の start が片付けるか、手動回収になる。
    pub fn detach(&mut self) -> Result<(), TraitError> {
        let Some(held) = self.attached.take() else {
            return Ok(());
        };
        held.mark.mark_exited(&held.network);
        let until = Instant::now() + DETACH_BUDGET;
        detach_from(&held.client, &held.network, &held.id, until)?;
        held.mark.remove();
        Ok(())
    }
}

/// 切り離す。接続の記録が無い（`NotFound`）のも成功とする。
fn detach_from(
    client: &NetPluginClient,
    network: &NetworkName,
    id: &ContainerId,
    until: Instant,
) -> Result<(), TraitError> {
    match client.detach(network, id, until) {
        Ok(()) | Err(NetPluginRpcError::Rejected(ErrorCode::NotFound)) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// `network` の孤児（`own` の印は除く）を順に外す。外せなかった分は `note` へ code を渡し、印を残して次へ進む。
///
/// 印は溜めずに 1 つずつ読んで処理し、`until`（`Timeout`）か [`MAX_SCANNED_NAMES`]（`ResourceExhausted`）で打ち切る。読みながら
/// 消すので飛ばされる印があり得るが、残った印は次の start が見る。
///
/// 孤児は、印のロックを取れて（持ち主の supervisor が居ない）、プロセスの回収を確かめた印があるか、コンテナの記録が無いもの。
/// 記録の状態は見ない。`Stopped` でも、起動し直しの途中で supervisor が落ちてプロセスだけが生きていることがある（SEC-1）。
/// ロックを握ったまま外すので、その間に同じ ID の別の start が接続することはない。
fn reclaim_orphans(
    client: &NetPluginClient,
    store: &dyn StateStore,
    dir: &Path,
    network: &NetworkName,
    own: &ContainerId,
    until: Instant,
    mut note: impl FnMut(ErrorCode),
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return note(ErrorCode::Internal);
    };
    for (seen, entry) in entries.enumerate() {
        let Ok(name) = entry.map(|e| e.file_name()) else {
            return note(ErrorCode::Internal);
        };
        if name == own.as_str() {
            continue;
        }
        if seen >= MAX_SCANNED_NAMES {
            return note(ErrorCode::ResourceExhausted);
        }
        if Instant::now() >= until {
            return note(ErrorCode::Timeout);
        }
        let Some(id) = name.to_str().and_then(|n| ContainerId::new(n).ok()) else {
            continue;
        };
        let mark = match AttachMark::lock(dir, &id, false, Instant::now()) {
            Ok(Some(mark)) => mark,
            Ok(None) => continue,
            Err(_) => {
                note(ErrorCode::Internal);
                continue;
            }
        };
        let result = match mark.read() {
            Ok(None) => Ok(()),
            Ok(Some((n, _))) if n != *network => continue,
            Ok(Some((_, true))) => detach_from(client, network, &id, until).map_err(|e| e.code()),
            Ok(Some((_, false))) => match is_deleted(store, &id, until) {
                Ok(true) => detach_from(client, network, &id, until).map_err(|e| e.code()),
                Ok(false) => continue,
                Err(e) => Err(e.code()),
            },
            Err(_) => Err(ErrorCode::Internal),
        };
        match result {
            Ok(()) => mark.remove(),
            Err(code) => note(code),
        }
    }
}

/// コンテナの記録が無いか。`delete` は、コンテナの cgroup にプロセスが居れば断って記録を残す。
fn is_deleted(
    store: &dyn StateStore,
    id: &ContainerId,
    until: Instant,
) -> Result<bool, TraitError> {
    match store.get_until(&GetStateRequest::new(id.clone()), until) {
        Ok(_) => Ok(false),
        Err(e) if e.code() == ErrorCode::NotFound => Ok(true),
        Err(e) => Err(e),
    }
}

fn mark_error(_: std::io::Error) -> TraitError {
    TraitError::new(
        ErrorCode::Internal,
        "the network attachment mark cannot be read or written",
    )
}

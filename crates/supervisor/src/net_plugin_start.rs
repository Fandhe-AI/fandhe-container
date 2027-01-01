//! 1 回の start が plugin-net へ作った接続を覚え、start の失敗と最後の終了で外す（NET-1・REPAIR-5・D12・D13・D15）。
//!
//! ネットワークは接続の前に作り（あればそのまま使い）、切り離しの後に削除を頼む。使っているメンバーが居るかは数えず、
//! plugin が自分の排他ロックの中で判断して断る。
//!
//! 接続の前に、前の supervisor が外せずに残した接続（孤児）を片付ける。順序と、外してよい場合の判断は入口
//! （`StartDeps::detach_network` の前提）が持つ。同じ ID の接続の取り合いは `net_attach_mark` のロックが防ぐ。

use std::path::Path;
use std::time::{Duration, Instant};

use fandhe_container_core::oci_runtime::NetnsJoinTarget;
use fandhe_container_core::traits::{
    ContainerId, ErrorCode, GetStateRequest, IpCidr, NetworkName, StateStore, TraitError,
};
use fandhe_container_net::network::PortPublish;

use crate::net_attach_mark::AttachMark;
use crate::net_plugin_rpc::{NetPluginClient, NetPluginRpcError};

/// 接続の期限を使わない切り離しと、続くネットワークの削除が分け合う長さ（往復の最大 10 秒と子の回収 2 秒）。
/// 削除にも同じ時刻を渡すので、削除を足しても後始末の最悪の長さは延びない（D15）。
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
    /// このコンテナが前に使っていた、別のネットワークの資源（使う者は居ない）。
    Network,
}

/// 接続先。`subnet` は定義ストアのもの（plugin が定義と照合する）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeNetwork {
    /// 名前。
    pub name: NetworkName,
    /// サブネット。
    pub subnet: IpCidr,
    /// 接続と一緒に公開するポート（NET-3）。無ければ空。
    pub publish: Vec<PortPublish>,
}

/// 後始末の相手。`attached` が無ければ、作成だけを頼んだネットワーク。
struct Held {
    client: NetPluginClient,
    network: NetworkName,
    /// 外していない接続。印のロックを、外し終えるまで握り続ける。
    attached: Option<(ContainerId, AttachMark)>,
}

/// start が作り、まだ外していない接続とネットワーク。外さずに drop すると、印を残してロックだけを外す（次の start が回収する）。
#[derive(Default)]
pub struct StartAttachment {
    held: Option<Held>,
}

impl StartAttachment {
    /// `network` を作り（あればそのまま使い）、`id` を接続してポートを公開し、参加する netns を返す。
    ///
    /// 別の supervisor の削除が先に通って接続が断られたら、作成と接続を 1 回だけやり直す。
    ///
    /// - 前提: `id` の起動権の予約を握っている。`store` は `client` と同じ状態ルートのもの
    /// - `note_left`: 接続が残り得ると分かったら、持ち主と code で呼ぶ（人の手での回収が要り得る）。`Orphan` は code ごとに 1 回
    /// - エラー: 前の supervisor が切り離しを終えていなければ `FailedPrecondition`、印を読めなければ `Internal`。
    ///   どちらも何も頼まない
    pub fn attach(
        &mut self,
        client: NetPluginClient,
        store: &dyn StateStore,
        network: BridgeNetwork,
        id: &ContainerId,
        until: Instant,
        mut note_left: impl FnMut(LeftBehind, ErrorCode),
    ) -> Result<NetnsJoinTarget, TraitError> {
        use NetPluginRpcError as E;
        let BridgeNetwork {
            name: network,
            subnet,
            publish,
        } = network;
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
            let _ = delete_unused(&client, &other, before)
                .inspect_err(|code| note_left(LeftBehind::Network, *code));
        }
        mark.write(&network).map_err(mark_error)?;
        // `AlreadyExists` は、資源があることまでは示さない。使えるかは接続の結果で決まる。
        let create = || match client.create_network(&network, subnet, before) {
            Err(E::Rejected(ErrorCode::AlreadyExists)) => Ok(()),
            other => other,
        };
        if let Err(e) = create() {
            if fresh {
                mark.remove();
            } else {
                mark.mark_exited(&network);
            }
            if e.may_have_run() {
                self.held = Some(Held {
                    client,
                    network,
                    attached: None,
                });
            }
            return Err(e.into());
        }
        let orphans_until = before.min(Instant::now() + ORPHAN_BUDGET);
        // 知らせは code ごとに 1 回。start のログの枠（64 行）を孤児の数だけ使うと、ほかの行が捨てられる（REPAIR-4）。
        let mut told = Vec::new();
        reclaim_orphans(&client, store, &dir, &network, id, orphans_until, |code| {
            if !told.contains(&code) {
                told.push(code);
                note_left(LeftBehind::Orphan, code);
            }
        });
        let mut result = client.attach(&network, id, None, &publish, until);
        if let Err(E::Rejected(ErrorCode::NotFound | ErrorCode::FailedPrecondition)) = result
            && create().is_ok()
        {
            // やり直しを始められなければ、元の失敗を返す。
            match client.attach(&network, id, None, &publish, until) {
                Err(E::NotEnoughTime) => {}
                again => result = again,
            }
        }
        if let Err(E::Rejected(code @ (ErrorCode::FailedPrecondition | ErrorCode::AlreadyExists))) =
            &result
        {
            note_left(LeftBehind::ThisContainer, *code);
        }
        let attached = match &result {
            Ok(_) | Err(E::MayRemainAttached(_)) => Some((id.clone(), mark)),
            Err(e) if fresh && *e != E::Rejected(ErrorCode::FailedPrecondition) => {
                mark.remove();
                None
            }
            // 前の接続の残りが無いとは言えない。この start はまだ何も起動していない。
            Err(_) => {
                mark.mark_exited(&network);
                None
            }
        };
        self.held = Some(Held {
            client,
            network,
            attached,
        });
        Ok(result?.netns)
    }

    /// 覚えている接続を外し、続けてネットワークの削除を頼む（覚えが無ければ何もしない）。成否によらず覚えは消える。
    ///
    /// - 前提: コンテナのプロセスが無いと確かめた（SEC-1）。先に印へ書くので、外せなくても次の start が孤児と分かる
    /// - `deleted`: 削除を頼んだときだけ、始めた時刻と結果で呼ぶ。`Err` なら、使う者の居ないネットワークが残り得る。
    ///   次の start がそのまま使い、その最後の終了がまた削除を頼む
    /// - エラー: 接続が残り得る。印が残り、同じネットワークの次の start が片付けるか、手動回収になる。削除は頼まない
    pub fn detach(
        &mut self,
        deleted: impl FnOnce(Instant, Result<(), ErrorCode>),
    ) -> Result<(), TraitError> {
        let Some(held) = self.held.take() else {
            return Ok(());
        };
        let until = Instant::now() + DETACH_BUDGET;
        if let Some((id, mark)) = held.attached {
            mark.mark_exited(&held.network);
            detach_from(&held.client, &held.network, &id, until)?;
            mark.remove();
        }
        let started = Instant::now();
        deleted(started, delete_unused(&held.client, &held.network, until));
        Ok(())
    }
}

/// ネットワークの削除を頼む。ほかのメンバーが居て断られた（`FailedPrecondition`）のと、もう無い（`NotFound`）のは成功とする。
fn delete_unused(
    client: &NetPluginClient,
    network: &NetworkName,
    until: Instant,
) -> Result<(), ErrorCode> {
    use NetPluginRpcError as E;
    match client.delete_network(network, until) {
        Ok(()) | Err(E::Rejected(ErrorCode::FailedPrecondition | ErrorCode::NotFound)) => Ok(()),
        Err(e) => Err(e.code()),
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

#[cfg(test)]
pub(crate) mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;

    use fandhe_container_core::audit_log::{AuditRecord, AuditSink};
    use fandhe_container_core::observability::OpRecorder;
    use fandhe_container_core::plugin_backend::PeerAuditTarget;
    use fandhe_container_core::plugin_trust::{
        HashVerifiedPluginFile, TrustedOwners, verify_plugin_dir,
    };
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};

    use super::*;

    const PLUGIN: &str = "fandhe-container-plugin-net";

    struct NoSink;

    impl AuditSink for NoSink {
        fn record(&self, _: &AuditRecord) -> Result<(), TraitError> {
            Ok(())
        }
    }

    /// 試験の終わりに消すディレクトリ。
    pub(crate) struct Dir(pub(crate) PathBuf);

    impl Dir {
        pub(crate) fn new(parent: PathBuf, tag: &str, mode: u32) -> Self {
            let dir = parent.join(format!("fc-6120-{}-{tag}", std::process::id()));
            fs::create_dir(&dir).expect("mkdir");
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).expect("chmod");
            Self(dir)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// 検証は通るが、起動すれば失敗する中身の plugin。
    pub(crate) fn verified_plugin(bin: &Path) -> HashVerifiedPluginFile {
        let put = |name: &str, text: &str, mode| {
            let path = bin.join(name);
            fs::write(&path, text).expect("write");
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod");
        };
        put(PLUGIN, "not a program", 0o755);
        let digest = verify_plugin_dir(bin)
            .and_then(|d| d.verify_file(PLUGIN.as_ref()))
            .and_then(|f| f.sha256())
            .expect("sha256");
        put(
            "allowed-sha256sums",
            &format!("{digest}  {PLUGIN}\n"),
            0o644,
        );
        let owners = TrustedOwners::RootOrEffectiveUser;
        let verify = crate::net_plugin_launch::verify_net_plugin_in_for_test;
        verify(bin, owners, &NoSink, &OpRecorder::new()).expect("verify")
    }

    /// [`verified_plugin`] への client。
    fn client(bin: &Path, store: &FileStateStore) -> NetPluginClient {
        let recorder = OpRecorder::new().into();
        NetPluginClient::new(
            verified_plugin(bin),
            store,
            PeerAuditTarget::Unavailable,
            recorder,
        )
        .expect("client")
    }

    /// NET-1・REPAIR-5: 期限を過ぎていても、印が自分のものだけなら知らせない。ほかの印があれば `Timeout` を 1 回だけ
    /// 知らせる。どちらも印は残す。
    #[test]
    fn net1_repair5_6120_own_mark_is_not_told_after_the_deadline() {
        // plugin の祖先は他者が書けない場所、状態ルートは `sun_path` に収まる短い場所に置く。
        let (home, short) = if cfg!(target_os = "linux") {
            let home = PathBuf::from(std::env::var_os("HOME").expect("HOME must be set"));
            (home.clone(), home)
        } else {
            let temp = fs::canonicalize(std::env::temp_dir()).expect("temp_dir");
            (temp, PathBuf::from("/private/tmp"))
        };
        let (bin, run) = (Dir::new(home, "b", 0o755), Dir::new(short, "r", 0o700));
        let root = StateRoot::resolve(Some(run.0.join("s"))).expect("root");
        let store = FileStateStore::open(root).expect("store");
        let client = client(&bin.0, &store);
        let marks = Dir::new(run.0.clone(), "m", 0o700);
        let network = NetworkName::new("front").expect("name");
        let own = ContainerId::new("app").expect("id");

        for (id, want) in [("app", vec![]), ("old", vec![ErrorCode::Timeout])] {
            fs::write(marks.0.join(id), "front exited").expect("mark");
            let (past, mut notes) = (Instant::now(), vec![]);
            reclaim_orphans(&client, &store, &marks.0, &network, &own, past, |code| {
                notes.push(code);
            });
            assert_eq!(notes, want, "{id}");
            let mark = fs::read_to_string(marks.0.join(id)).expect("mark");
            assert_eq!(mark, "front exited", "{id}");
        }
    }
}

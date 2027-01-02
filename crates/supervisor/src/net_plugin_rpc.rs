//! plugin-net を都度起動して RPC を送る supervisor 側の client（NET-1・PLUG-1・PLUG-12・SEC-1・REPAIR-5）。
//!
//! 1 要求につき 1 プロセスを起動し、応答（untrusted）を要求と照合する。plugin-net は状態を記録だけに持つので、
//! 切り離しは接続したのと別のプロセスからできる。
//!
//! - 状態ルート: `FileStateStore::open` が所有者・権限・symlink を検査した正規パスだけを `--state-root` で渡す
//! - socket: `<状態ルート>/@plugin-net/fandhe-container/oneshot-<pid>-<連番>.sock`。環境変数は使わない。`@` で始まる名前は
//!   コンテナ ID に使えず、状態の一覧に混ざらない（`RuntimeDir::from_env` の置き場は既定の状態ルートと重なり混ざる）
//! - 長さ: `sun_path` に収まらない状態ルートは [`NetPluginClient::new`] が断る。Linux は 52 バイトまで（既定の
//!   `/run/fandhe-container` は 21 バイトで、socket のパスは約 70 バイト）
//! - 期限: 1 往復は `OneShotTimeout`（既定 10 秒）。別に plugin の終了・回収と監査の記録の待ちがかかる。呼び出し側の
//!   期限も受け、残りが足りない往復を始めない（docs/design/network-wiring.md D15。接続の失敗の扱いは D12）
//! - 監査（SEC-4）: 壊れた応答と、要求した対象と違う応答は、peer 認証の拒否と同じ中継へ 1 件ずつ記録する
//! - 権限（SEC-1）: plugin に渡す capability は [`NET_PLUGIN_CAPABILITIES`] と、持っていれば `CAP_NET_BIND_SERVICE` だけ。往復
//!   ごとの専用のスレッドで縮め、縮められなければ起動しない。supervisor のほかのスレッドは変えない（docs/design/network-wiring.md D13「plugin に渡す権限」）
//! - 呼び出し元は `net_plugin_start`（start の作成と接続、巻き戻し・最後の終了・孤児の回収の切り離しと削除）

use std::ffi::OsString;
use std::net::IpAddr;
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fandhe_container_core::capabilities::{Capability, CapabilitySet};
use fandhe_container_core::observability::{OpName, OpRecorder};
use fandhe_container_core::oci_runtime::NetnsJoinTarget;
use fandhe_container_core::plugin_backend::{
    AuditPeerAuthObserver, PeerAuditTarget, RpcCallError, RuntimeRpcSession, SessionExchange,
    trait_error_from_plugin,
};
use fandhe_container_core::plugin_trust::HashVerifiedPluginFile;
use fandhe_container_core::state_store::FileStateStore;
use fandhe_container_core::traits::{
    ContainerId, ErrorCode, IpCidr, NetworkName, StateStore as _, TraitError,
};
use fandhe_container_net::network::{PortProtocol, PortPublish};
use fandhe_container_net::network_store::netns_dir;
use fandhe_container_plugin::{
    NetworkAttachBody, NetworkBody, NetworkMemberBody, NetworkNameBody, NetworkPublishBody,
    NetworkRequest, NetworkResponse, NetworkRpcCidr, NetworkRpcName, NetworkRpcPortProtocol,
    NetworkRpcPublishes, OneShotTimeout, PLUGIN_REAP_TIMEOUT, PluginErrorCode, PluginLaunchSpec,
    PluginMode, PluginSession, RuntimeDir, RuntimeId, SweepFailure,
};

/// 状態ルート直下の socket の置き場。
const SOCKET_BASE: &str = "@plugin-net";
/// 接続ごとの印（`net_attach_mark`）の置き場の名前。[`SOCKET_BASE`] の下に置く。
const MARK_DIR: &str = "attached";
/// パスの長さを先に確かめるための socket 名（Linux の pid の最大と 4 桁の連番）。連番がさらに伸びて超えたときは、
/// plugin の起動側が bind の前に断る。
const LONGEST_SOCKET_NAME: &str = "oneshot-4194304-9999.sock";
/// これより短い期限になる往復は始めない。起動しても途中で止めるだけになり、残りが増えうるため。
const MIN_EXCHANGE: Duration = Duration::from_secs(1);
/// 往復を期限で切った後の、子の回収の分。
const ROUND_SETTLE: Duration = PLUGIN_REAP_TIMEOUT;
/// [`NetPluginClient::attach`] の期限のうち、失敗の後の切り離しに取り分ける長さ（往復 3 秒と回収 2 秒）。
const DETACH_RESERVE: Duration = Duration::from_secs(5);

/// plugin-net にいつも渡す 2 件の capability（SEC-1・#3074）。
/// 処理ごとの内訳は docs/design/network-wiring.md D13「plugin に渡す権限」。
///
/// - `CAP_NET_ADMIN`: bridge・veth・アドレス・経路（netlink）と nftables
/// - `CAP_SYS_ADMIN`: netns の作成（`unshare`）と、pin の bind mount・umount
///
/// supervisor が持っていれば `CAP_NET_BIND_SERVICE` も足す（DNS ヘルパーが 53 番で待つため。NET-7・#5837）。持たない
/// （前の版の特権ランチャーから起動した）ときは足さずに起動し、DNS を使わない操作は動き続ける。
pub const NET_PLUGIN_CAPABILITIES: [Capability; 2] = [Capability::NetAdmin, Capability::SysAdmin];

/// [`NetPluginClient`] の失敗（閉じた列挙。ERR-1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetPluginRpcError {
    /// socket の置き場を作れない・信頼できない。
    SocketDirUnavailable,
    /// 状態ルートが長く、socket のパスが `sun_path` に収まらない。
    SocketPathTooLong,
    /// 状態ルートが UTF-8 でない（plugin-net の引数は UTF-8 に限る）。
    StateRootNotUtf8,
    /// 検証済みの plugin を起動対象にできないか、渡す権限を縮められない。plugin は起動していない。
    LaunchFailed,
    /// 要求を RPC の型に載せられない。plugin は起動していない。
    InvalidRequest,
    /// plugin が要求を断った。code だけを運ぶ。
    Rejected(ErrorCode),
    /// plugin がネットワークの作成を `FailedPrecondition` で断った。サブネットが公開中のアドレスを含むときのほか、
    /// 前の残りを片付けられないときなどにも返るので、文言は原因を言い切らない（NET-1）。
    CreateRefused,
    /// 呼び出し側の期限までの残りが足りない。plugin は起動していない。
    NotEnoughTime,
    /// 往復の期限が切れた。plugin が要求を実行したかは分からない。
    TimedOut,
    /// 応答が壊れているか、要求したものと違う。
    ProtocolViolation,
    /// 起動・接続・peer 認証・子の回収の失敗か、応答の前の切断。plugin が要求を実行したかは分からない。
    Unavailable,
    /// 接続に失敗し、その後の切り離しにも失敗した。接続が残っているかもしれない。code は接続の失敗のもの。
    MayRemainAttached(ErrorCode),
}

impl NetPluginRpcError {
    /// 固定の英語の文言（パス・plugin の文言を含めない）。
    pub fn message(self) -> &'static str {
        match self {
            Self::SocketDirUnavailable => "network plugin socket directory is not usable",
            Self::SocketPathTooLong => {
                "state root path is too long for the network plugin socket; use a shorter --root"
            }
            Self::StateRootNotUtf8 => "state root path is not valid UTF-8",
            Self::LaunchFailed => "network plugin could not be launched",
            Self::InvalidRequest => "request cannot be encoded for the network plugin",
            Self::Rejected(_) => "network plugin rejected the request",
            Self::CreateRefused => {
                "network plugin refused to create the network; its subnet may contain an address that a running container publishes: stop that container and start again, or see docs/setup/network-reclaim-recovery.md"
            }
            Self::NotEnoughTime => "not enough time left to call the network plugin",
            Self::TimedOut => "network plugin call timed out",
            Self::ProtocolViolation => "network plugin response violated the protocol",
            Self::Unavailable => "network plugin call failed",
            Self::MayRemainAttached(_) => {
                "network attach failed and the container may still be attached; detach it before retrying"
            }
        }
    }

    /// plugin が要求を実行したかもしれない失敗か（起動の前に止まった失敗だけが `false`）。
    pub(crate) fn may_have_run(self) -> bool {
        match self {
            Self::Rejected(_)
            | Self::CreateRefused
            | Self::TimedOut
            | Self::ProtocolViolation
            | Self::Unavailable
            | Self::MayRemainAttached(_) => true,
            Self::SocketDirUnavailable
            | Self::SocketPathTooLong
            | Self::StateRootNotUtf8
            | Self::LaunchFailed
            | Self::InvalidRequest
            | Self::NotEnoughTime => false,
        }
    }

    /// 対応する core のエラーコード。
    pub fn code(self) -> ErrorCode {
        match self {
            Self::SocketDirUnavailable | Self::LaunchFailed | Self::CreateRefused => {
                ErrorCode::FailedPrecondition
            }
            Self::SocketPathTooLong | Self::StateRootNotUtf8 | Self::InvalidRequest => {
                ErrorCode::InvalidArgument
            }
            Self::Rejected(code) | Self::MayRemainAttached(code) => code,
            Self::NotEnoughTime | Self::TimedOut => ErrorCode::Timeout,
            Self::ProtocolViolation => ErrorCode::Internal,
            Self::Unavailable => ErrorCode::Unavailable,
        }
    }
}

impl std::fmt::Display for NetPluginRpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for NetPluginRpcError {}

impl From<NetPluginRpcError> for TraitError {
    fn from(e: NetPluginRpcError) -> Self {
        TraitError::new(e.code(), e.message())
    }
}

impl From<RpcCallError> for NetPluginRpcError {
    fn from(e: RpcCallError) -> Self {
        match e {
            RpcCallError::Plugin(e) => Self::Rejected(trait_error_from_plugin(&e).code()),
            RpcCallError::Exchange(e) => match e.code() {
                PluginErrorCode::Timeout => Self::TimedOut,
                PluginErrorCode::DataLoss => Self::ProtocolViolation,
                _ => Self::Unavailable,
            },
        }
    }
}

/// 要求と照合した接続の結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetPluginAttachment {
    /// `LaunchOptions::with_netns_join` へ渡す参加先。nsfs・(dev, ino)・所有者は core が開いた fd で確かめる。
    pub netns: NetnsJoinTarget,
    /// 割り当てられたアドレス。固定アドレスを指定しなかったときは plugin の申告のまま（subnet との整合は見ない）。
    pub address: IpCidr,
    /// default route のゲートウェイ。plugin の申告のまま（照合しない）。
    pub gateway: Option<IpAddr>,
}

/// plugin-net の RPC の client（モジュール doc 参照）。
#[derive(Debug)]
pub struct NetPluginClient {
    spec: PluginLaunchSpec,
    socket_dir: PathBuf,
    netns_root: PathBuf,
    timeout: OneShotTimeout,
    /// plugin に渡す capability。`None`（縮めない）は、権限の無い環境で偽の plugin を動かす試験だけ。
    capabilities: Option<CapabilitySet>,
    audit: PeerAuditTarget,
    recorder: Arc<OpRecorder>,
}

impl NetPluginClient {
    /// 検証済みの plugin-net（`net_plugin_launch::verify_net_plugin`）と状態ルートから作る。plugin は起動しない。
    ///
    /// - `audit`: peer 認証と応答の拒否の記録先（SEC-4）。中継は単一スレッドのうちに作る
    /// - `recorder`: 操作ごとの成否と所要時間（REPAIR-4）
    /// - 残骸の掃除に失敗すると、stderr へ書くスレッドが残り得る。launch の前は `new_with_notice` を使う
    pub fn new(
        plugin: HashVerifiedPluginFile,
        store: &FileStateStore,
        audit: PeerAuditTarget,
        recorder: Arc<OpRecorder>,
    ) -> Result<Self, NetPluginRpcError> {
        Self::build(
            plugin,
            store,
            audit,
            recorder,
            Vec::new(),
            OneShotTimeout::default(),
            None,
        )
    }

    /// [`Self::new`] と同じ。socket の置き場の残骸を掃除できなかったことは、stderr へ書かずに `notice` へ渡す（REPAIR-4）。
    ///
    /// launch の前の単一スレッドの区間で使う。詰まった stderr へ書くと、書くスレッドが残り得る（REPAIR-5）。
    #[cfg(target_os = "linux")]
    pub(crate) fn new_with_notice(
        plugin: HashVerifiedPluginFile,
        store: &FileStateStore,
        audit: PeerAuditTarget,
        recorder: Arc<OpRecorder>,
        notice: &mut dyn FnMut(SweepFailure),
    ) -> Result<Self, NetPluginRpcError> {
        let timeout = OneShotTimeout::default();
        Self::build(
            plugin,
            store,
            audit,
            recorder,
            Vec::new(),
            timeout,
            Some(notice),
        )
    }

    /// 試験専用: 先頭の引数と期限を差し替える（試験バイナリ自身を偽の plugin として起動するため）。権限は縮めない
    /// （[`Self::restrict_for_test`] で本番と同じ縮小に戻せる）。
    #[cfg(feature = "exec-test-support")]
    #[doc(hidden)]
    pub fn new_for_test(
        plugin: HashVerifiedPluginFile,
        store: &FileStateStore,
        recorder: Arc<OpRecorder>,
        leading_args: Vec<OsString>,
        timeout: OneShotTimeout,
    ) -> Result<Self, NetPluginRpcError> {
        let audit = PeerAuditTarget::Unavailable;
        let client = Self::build(plugin, store, audit, recorder, leading_args, timeout, None)?;
        Ok(client.restrict_for_test(false))
    }

    /// 試験専用: 本番と同じく [`NET_PLUGIN_CAPABILITIES`] へ縮めてから起動するか。`false` は、縮める権限の無い環境用。
    #[cfg(feature = "exec-test-support")]
    #[doc(hidden)]
    pub fn restrict_for_test(self, restrict: bool) -> Self {
        Self {
            capabilities: restrict.then(net_plugin_capabilities),
            ..self
        }
    }

    fn build(
        plugin: HashVerifiedPluginFile,
        store: &FileStateStore,
        audit: PeerAuditTarget,
        recorder: Arc<OpRecorder>,
        mut args: Vec<OsString>,
        timeout: OneShotTimeout,
        notice: Option<&mut dyn FnMut(SweepFailure)>,
    ) -> Result<Self, NetPluginRpcError> {
        use NetPluginRpcError as E;
        let root = store.host_state_root().ok_or(E::SocketDirUnavailable)?;
        let root_arg = root.to_str().ok_or(E::StateRootNotUtf8)?;
        args.push(format!("--state-root={root_arg}").into());
        let dir = socket_dir(root, notice)?;
        let target = plugin.into_launch_target().map_err(|_| E::LaunchFailed)?;
        let spec = PluginLaunchSpec::new(target, args, dir.path().to_path_buf())
            .map_err(|_| E::LaunchFailed)?;
        Ok(Self {
            spec,
            socket_dir: dir.path().to_path_buf(),
            netns_root: netns_dir(root),
            timeout,
            capabilities: Some(net_plugin_capabilities()),
            audit,
            recorder,
        })
    }

    /// ネットワークのカーネル資源を作る。定義は呼び出し側が先に書いておく。
    ///
    /// - `Rejected(AlreadyExists)`: 作成済みの記録がある（資源があるかは確かめていない）か、記録に無い同名の資源がある
    /// - `CreateRefused`: 断った。この作成の bridge・テーブルは残らないが、前の残りを片付けられずに断ったときはそれが残る
    ///   （`Rejected(FailedPrecondition)` の代わり）
    /// - `TimedOut`・`Unavailable`・`ProtocolViolation`: 結果は分からない。次の作成・削除の先頭の照合が片づけるか、
    ///   手動回収になる（D11）
    /// - `deadline`: 残りが足りなければ、plugin を起動せずに `NotEnoughTime` を返す
    pub fn create_network(
        &self,
        name: &NetworkName,
        subnet: IpCidr,
        deadline: Instant,
    ) -> Result<(), NetPluginRpcError> {
        let request = create_request(name, subnet)?;
        self.call_echoed("net_plugin_create_network", None, request, deadline)
            .map_err(|e| match e {
                NetPluginRpcError::Rejected(ErrorCode::FailedPrecondition) => {
                    NetPluginRpcError::CreateRefused
                }
                other => other,
            })
    }

    /// netns の作成と接続・ポートの公開を行い、応答が要求したコンテナのものかを照合して返す。失敗の後の扱いは D12 の表。
    ///
    /// - 前提: 呼び出し側がコンテナ ID の起動権を持ち、コンテナは動いていない。失敗の後に同じ ID を切り離すため、
    ///   前提が無いと動いているコンテナの接続を外す。この呼び出しが戻るまで起動権を放さない
    /// - `deadline`: 切り離しの分を先に引き、足りない往復は始めない。戻るのは期限より後になりうる（D15）
    /// - この接続の分が残りうる失敗: [`NetPluginRpcError::MayRemainAttached`]
    /// - `Rejected(FailedPrecondition)`: この接続の分は無い。前の接続の残りはあることも、片付いて次は通ることもある
    pub fn attach(
        &self,
        network: &NetworkName,
        container: &ContainerId,
        address: Option<IpCidr>,
        publish: &[PortPublish],
        deadline: Instant,
    ) -> Result<NetPluginAttachment, NetPluginRpcError> {
        let request = attach_body(network, container, address, publish)?;
        let until = deadline
            .checked_sub(DETACH_RESERVE)
            .ok_or(NetPluginRpcError::NotEnoughTime)?;
        attach_rounds(
            || self.attach_once(container, &request, until),
            || self.detach(network, container, deadline),
        )
    }

    /// 切り離して netns を消す。接続していなければ `Rejected(NotFound)`。[`Self::attach`] と別のプロセスからでも呼べる。
    ///
    /// `deadline` までの残りが足りなければ、plugin を起動せずに `NotEnoughTime` を返す（接続は残ったまま）。接続の成功の
    /// 後に start が失敗したときは、接続に渡した期限を使い回さず、新しい期限を渡す（D15）。
    pub fn detach(
        &self,
        network: &NetworkName,
        container: &ContainerId,
        deadline: Instant,
    ) -> Result<(), NetPluginRpcError> {
        let request = detach_request(network, container)?;
        self.call_echoed("net_plugin_detach", Some(container), request, deadline)
    }

    /// ネットワークのカーネル資源を消す。定義は残る。結果は plugin の code のまま返し、やり直さない。
    ///
    /// - `Rejected(NotFound)`: 消すものの記録が無い（状態ルートの指定違いもこれになる）
    /// - `Rejected(FailedPrecondition)`: メンバーか回収待ちの記録が残るときなど。前の操作が途中で止まった分を片付けられず、一部が
    ///   消えていることもある
    /// - `Rejected`（ほかの code）: 途中まで消えたことがある
    /// - `TimedOut`・`Unavailable`・`ProtocolViolation`: 消えたかは分からない。もう一度頼み、成功か `NotFound` なら消えている。
    ///   途中で止まった分は、その先頭の照合が片づけるか、手動回収になる（D11）
    /// - `NotEnoughTime`: `deadline` までの残りが足りず、plugin を起動していない
    pub fn delete_network(
        &self,
        name: &NetworkName,
        deadline: Instant,
    ) -> Result<(), NetPluginRpcError> {
        let request = delete_request(name)?;
        self.call_echoed("net_plugin_delete_network", None, request, deadline)
    }

    /// 接続ごとの印の置き場（`net_attach_mark`）を 0700 で用意し、symlink・所有者・権限を検査して返す（SEC-1）。
    /// 親は [`socket_dir`] が検査済みで、所有者だけが書ける。
    pub(crate) fn mark_dir(&self) -> Result<PathBuf, NetPluginRpcError> {
        use std::os::unix::fs::MetadataExt as _;
        let unusable = |_| NetPluginRpcError::SocketDirUnavailable;
        let dir = self.socket_dir.with_file_name(MARK_DIR);
        ensure_private_dir(&dir)?;
        let meta = std::fs::symlink_metadata(&dir).map_err(unusable)?;
        let owner = std::fs::symlink_metadata(&self.socket_dir)
            .map_err(unusable)?
            .uid();
        if !meta.is_dir() || meta.uid() != owner || meta.mode() & 0o077 != 0 {
            return Err(NetPluginRpcError::SocketDirUnavailable);
        }
        Ok(dir)
    }

    fn attach_once(
        &self,
        container: &ContainerId,
        request: &NetworkAttachBody,
        until: Instant,
    ) -> Result<NetPluginAttachment, NetPluginRpcError> {
        self.call(
            "net_plugin_attach",
            Some(container),
            NetworkRequest::Attach(request.clone()),
            until,
            |r| check_attached(request, r, &self.netns_root),
        )
    }

    /// 要求の対象をそのまま返す操作（attach 以外）を 1 往復する。
    fn call_echoed(
        &self,
        op: &'static str,
        subject: Option<&ContainerId>,
        request: NetworkRequest,
        until: Instant,
    ) -> Result<(), NetPluginRpcError> {
        self.call(op, subject, request.clone(), until, |r| {
            echoes(&request, &r).then_some(())
        })
    }

    /// plugin を起動して 1 往復する。戻るときには子を回収している（回収の失敗は `Unavailable`）。
    ///
    /// - `subject`: 要求の対象。応答を拒否したときの監査の記録に載せる。記録の成否は結果を変えない
    /// - `until`: 往復と回収を終える時刻。往復の期限をここまでに切り詰め、短すぎれば起動せずに `NotEnoughTime`
    fn call<T>(
        &self,
        op: &'static str,
        subject: Option<&ContainerId>,
        request: NetworkRequest,
        until: Instant,
        accept: impl FnOnce(NetworkResponse) -> Option<T> + Send,
    ) -> Result<T, NetPluginRpcError>
    where
        T: Send,
    {
        let left = until.saturating_duration_since(Instant::now());
        let timeout =
            exchange_timeout(left, self.timeout).ok_or(NetPluginRpcError::NotEnoughTime)?;
        let exchange = || {
            let recorder = || Arc::clone(&self.recorder);
            let mut audit = AuditPeerAuthObserver::new(self.audit.clone(), recorder());
            let mode = PluginMode::OneShot { timeout };
            // 都度起動では、ここでは spawn しない。
            let session = PluginSession::start(&self.spec, mode, &mut audit)
                .map_err(|_| NetPluginRpcError::Unavailable)?;
            let exchange = SessionExchange::new(session, audit, recorder());
            RuntimeRpcSession::new(exchange, recorder())
                .call_with(request, accept)
                .map_err(NetPluginRpcError::from)
        };
        let run = || with_capabilities(self.capabilities, exchange);
        let result = match OpName::new(op) {
            Ok(name) => self.recorder.record_op(&name, run),
            Err(_) => run(),
        };
        if matches!(result, Err(NetPluginRpcError::ProtocolViolation)) {
            let mut audit =
                AuditPeerAuthObserver::new(self.audit.clone(), Arc::clone(&self.recorder));
            audit.buffer_response_violation(&self.socket_dir, subject);
            let _ = audit.flush();
        }
        result
    }
}

/// `/proc/self/status` の本文から、plugin へ渡す [`NET_PLUGIN_CAPABILITIES`] をすべて持つかを返す（純関数。SEC-1）。
///
/// - 戻り値: permitted と effective の両方に全部あるときだけ `true`。ほかの capability の有無は見ない
/// - エラー: 本文を読み解けなければ `FailedPrecondition`（持つとも持たないとも扱わない）
#[cfg(target_os = "linux")]
pub(crate) fn holds_net_plugin_capabilities(status: &str) -> Result<bool, TraitError> {
    let held = crate::privilege::parse_proc_status(status)?;
    let needed = net_plugin_capabilities();
    Ok([held.permitted, held.effective]
        .into_iter()
        .all(|mask| needed.is_subset_of(mask.known())))
}

fn net_plugin_capabilities() -> CapabilitySet {
    NET_PLUGIN_CAPABILITIES
        .iter()
        .fold(CapabilitySet::empty(), |s, c| s.with(*c))
}

/// 往復 `exchange` を、capability を `keep` だけに縮めた専用のスレッドで行う。縮められなければ行わずに `LaunchFailed`。
///
/// 持っていれば `CAP_NET_BIND_SERVICE` も残す（[`NET_PLUGIN_CAPABILITIES`]）。
/// capability はスレッドごとで、plugin は起動したスレッドの分を継ぐ。スレッドは往復（plugin の回収まで）の間だけ生き、
/// 戻る前に join する（plugin は親のスレッドの終了で止まり、後の launch は単一スレッドを要るため）。
/// capability の無い Linux 以外では、縮めるものが無いのでそのまま行う。
fn with_capabilities<T: Send>(
    keep: Option<CapabilitySet>,
    exchange: impl FnOnce() -> Result<T, NetPluginRpcError> + Send,
) -> Result<T, NetPluginRpcError> {
    #[cfg(target_os = "linux")]
    if let Some(keep) = keep {
        return std::thread::scope(|scope| {
            std::thread::Builder::new()
                .name("net-plugin-call".to_owned())
                .spawn_scoped(scope, || {
                    crate::privilege::restrict_current_thread(
                        keep,
                        crate::privilege::NET_PLUGIN_ONLY_CAPABILITY,
                    )
                    .map_err(|_| NetPluginRpcError::LaunchFailed)?;
                    exchange()
                })
                .map_err(|_| NetPluginRpcError::LaunchFailed)?
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        });
    }
    #[cfg(not(target_os = "linux"))]
    let _ = keep;
    exchange()
}

/// 残り `left` で始める往復の期限（最大 `max`）。回収の分を引いて [`MIN_EXCHANGE`] に足りなければ `None`。
fn exchange_timeout(left: Duration, max: OneShotTimeout) -> Option<OneShotTimeout> {
    let left = left
        .checked_sub(ROUND_SETTLE)
        .filter(|l| *l >= MIN_EXCHANGE)?;
    OneShotTimeout::new(left.min(max.as_duration())).ok()
}

/// 接続の往復 `attach` を、失敗の後の切り離し `detach` と 1 回までのやり直しを挟んで行う（D12 の表）。
///
/// - `attach`・`detach` の `NotEnoughTime`: その往復を始めていない。やり直しを始められなければ、元の失敗を返す
/// - 切り離しの `NOT_FOUND`: そのネットワークに確定・意図・請求書のどの記録も無い。残りを回収できなければほかの失敗になる
fn attach_rounds<T>(
    mut attach: impl FnMut() -> Result<T, NetPluginRpcError>,
    mut detach: impl FnMut() -> Result<(), NetPluginRpcError>,
) -> Result<T, NetPluginRpcError> {
    use {AfterAttachFailure as A, NetPluginRpcError as E};
    let mut first = None;
    loop {
        let error = match attach() {
            Ok(attachment) => return Ok(attachment),
            Err(E::NotEnoughTime) => return Err(first.unwrap_or(E::NotEnoughTime)),
            Err(error) => error,
        };
        let next = after_attach_failure(error, first.is_some());
        if next == A::Return {
            return Err(error);
        }
        match (detach(), next) {
            (Ok(()), A::DetachAndRetry | A::ClearAndRetry)
            | (Err(E::Rejected(ErrorCode::NotFound)), A::DetachAndRetry) => first = Some(error),
            (Ok(()) | Err(E::Rejected(ErrorCode::NotFound)), _)
            | (Err(E::Rejected(ErrorCode::FailedPrecondition)), A::ClearAndRetry) => {
                return Err(error);
            }
            (Err(_), _) => return Err(E::MayRemainAttached(error.code())),
        }
    }
}

/// 接続の失敗の後にすること。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfterAttachFailure {
    Return,
    Detach,
    DetachAndRetry,
    /// 前の接続の残り（請求書）を切り離しで片付け、片付いたときだけやり直す。`FAILED_PRECONDITION` で断られたら接続の失敗をそのまま返す。
    ClearAndRetry,
}

/// 接続の失敗を、残りうるものから分類する（docs/design/network-wiring.md D12 の表）。`retried` はやり直した後か。
fn after_attach_failure(error: NetPluginRpcError, retried: bool) -> AfterAttachFailure {
    use {AfterAttachFailure as A, ErrorCode as C, NetPluginRpcError as E};
    match error {
        // 切り離しで外せない衝突（別のネットワークへの接続・DNS 名）。もう一度切り離しても変わらない。
        E::Rejected(C::AlreadyExists) if retried => A::Return,
        E::Rejected(C::AlreadyExists | C::Internal) if !retried => A::DetachAndRetry,
        E::Rejected(C::FailedPrecondition) if !retried => A::ClearAndRetry,
        // plugin を起動していない（`LaunchFailed`）か、この接続の分を何も残さない失敗のコード（作る前の拒否か、
        // 巻き戻しの済んだもの）。
        E::LaunchFailed
        | E::Rejected(
            C::InvalidArgument
            | C::NotFound
            | C::FailedPrecondition
            | C::PermissionDenied
            | C::Unimplemented,
        ) => A::Return,
        _ => A::Detach,
    }
}

fn create_request(name: &NetworkName, subnet: IpCidr) -> Result<NetworkRequest, NetPluginRpcError> {
    Ok(NetworkRequest::CreateNetwork(NetworkBody {
        name: rpc_name(name)?,
        subnet: rpc_cidr(subnet)?,
    }))
}

fn attach_body(
    network: &NetworkName,
    container: &ContainerId,
    address: Option<IpCidr>,
    publish: &[PortPublish],
) -> Result<NetworkAttachBody, NetPluginRpcError> {
    Ok(NetworkAttachBody {
        network: rpc_name(network)?,
        container: rpc_id(container)?,
        address: address.map(rpc_cidr).transpose()?,
        publish: rpc_publishes(publish)?,
    })
}

fn detach_request(
    network: &NetworkName,
    container: &ContainerId,
) -> Result<NetworkRequest, NetPluginRpcError> {
    Ok(NetworkRequest::Detach(NetworkMemberBody {
        network: rpc_name(network)?,
        container: rpc_id(container)?,
    }))
}

fn delete_request(name: &NetworkName) -> Result<NetworkRequest, NetPluginRpcError> {
    Ok(NetworkRequest::DeleteNetwork(NetworkNameBody {
        name: rpc_name(name)?,
    }))
}

/// 応答が要求と同じ操作のもので、要求の対象をそのまま返しているか（SEC-1）。attach は [`check_attached`] で見る。
fn echoes(request: &NetworkRequest, response: &NetworkResponse) -> bool {
    use {NetworkRequest as Q, NetworkResponse as R};
    match (request, response) {
        (Q::CreateNetwork(want), R::NetworkCreated(got)) => got == want,
        (Q::Detach(want), R::Detached(got)) => got == want,
        (Q::DeleteNetwork(want), R::NetworkDeleted(got)) => got == want,
        _ => false,
    }
}

/// 応答が接続の結果で、要求したコンテナのものかを照合する（SEC-1）。違えば `None`。
///
/// network・container・netns 名・pin のパス（置き場の直下でコンテナ ID と同じ名前）と、指定したアドレスを見る。
fn check_attached(
    request: &NetworkAttachBody,
    response: NetworkResponse,
    netns_root: &Path,
) -> Option<NetPluginAttachment> {
    let NetworkResponse::Attached(got) = response else {
        return None;
    };
    let id = request.container.as_str();
    let path = PathBuf::from(got.netns.path.as_str());
    let ours = got.network == request.network
        && got.container == request.container
        && got.netns.name.as_str() == id
        && path == netns_root.join(id)
        && request.address.is_none_or(|a| a == got.address);
    if !ours {
        return None;
    }
    let (dev, ino) = (got.netns.dev, got.netns.ino);
    Some(NetPluginAttachment {
        netns: NetnsJoinTarget::new(netns_root.to_path_buf(), path, dev, ino).ok()?,
        address: IpCidr::new(got.address.addr(), got.address.prefix_len()).ok()?,
        gateway: got.gateway,
    })
}

/// socket の置き場を 0700 で用意し、所有者・権限・symlink とパスの長さを検査する（PLUG-12）。
///
/// 残骸の掃除の失敗は `notice` へ渡す（無ければ [`RuntimeDir::ensure_under`] が stderr へ書く。REPAIR-4）。
fn socket_dir(
    state_root: &Path,
    notice: Option<&mut dyn FnMut(SweepFailure)>,
) -> Result<RuntimeDir, NetPluginRpcError> {
    let base = state_root.join(SOCKET_BASE);
    ensure_private_dir(&base)?;
    let dir = match notice {
        Some(notice) => RuntimeDir::ensure_under_with_notice(&base, notice),
        None => RuntimeDir::ensure_under(&base),
    }
    .map_err(|_| NetPluginRpcError::SocketDirUnavailable)?;
    dir.socket_path(LONGEST_SOCKET_NAME)
        .map_err(|_| NetPluginRpcError::SocketPathTooLong)?;
    Ok(dir)
}

/// `dir` を 0700 で作る。すでにあるもの（種別・権限）は検査しない。
fn ensure_private_dir(dir: &Path) -> Result<(), NetPluginRpcError> {
    use std::os::unix::fs::DirBuilderExt as _;
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
            Err(NetPluginRpcError::SocketDirUnavailable)
        }
        _ => Ok(()),
    }
}

fn rpc_name(name: &NetworkName) -> Result<NetworkRpcName, NetPluginRpcError> {
    NetworkRpcName::new(name.as_str()).map_err(|_| NetPluginRpcError::InvalidRequest)
}

fn rpc_id(id: &ContainerId) -> Result<RuntimeId, NetPluginRpcError> {
    RuntimeId::new(id.as_str()).map_err(|_| NetPluginRpcError::InvalidRequest)
}

fn rpc_cidr(cidr: IpCidr) -> Result<NetworkRpcCidr, NetPluginRpcError> {
    NetworkRpcCidr::new(cidr.addr(), cidr.prefix_len())
        .map_err(|_| NetPluginRpcError::InvalidRequest)
}

/// 公開の列を要求の型へ写す。件数の超過と、要求に無いプロトコルは `InvalidRequest`（plugin を起動しない）。
fn rpc_publishes(publish: &[PortPublish]) -> Result<NetworkRpcPublishes, NetPluginRpcError> {
    let invalid = || NetPluginRpcError::InvalidRequest;
    let port = |p| NonZeroU16::new(p).ok_or_else(invalid);
    let body = |p: &PortPublish| {
        Ok(NetworkPublishBody {
            protocol: match p.protocol() {
                PortProtocol::Tcp => NetworkRpcPortProtocol::Tcp,
                PortProtocol::Udp => NetworkRpcPortProtocol::Udp,
                _ => return Err(invalid()),
            },
            host_addr: p.host_addr(),
            host_port: port(p.host_port())?,
            container_port: port(p.container_port())?,
        })
    };
    let bodies = publish.iter().map(body).collect::<Result<_, _>>()?;
    NetworkRpcPublishes::new(bodies).map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_container_plugin::{
        NetworkAttachedBody, NetworkNetnsBody, NetworkRpcNetnsPath, PluginError,
    };

    const ROOT: &str = "/run/fandhe/@netns";

    fn cidr(last: u8) -> NetworkRpcCidr {
        NetworkRpcCidr::new([10, 88, 0, last].into(), 24).expect("cidr")
    }

    fn request(address: Option<NetworkRpcCidr>) -> NetworkAttachBody {
        NetworkAttachBody {
            network: NetworkRpcName::new("front").expect("name"),
            container: RuntimeId::new("app").expect("id"),
            address,
            publish: NetworkRpcPublishes::default(),
        }
    }

    /// `app` への正しい応答。
    fn attached() -> NetworkAttachedBody {
        NetworkAttachedBody {
            network: NetworkRpcName::new("front").expect("name"),
            container: RuntimeId::new("app").expect("id"),
            address: cidr(9),
            gateway: Some([10, 88, 0, 1].into()),
            netns: NetworkNetnsBody {
                name: NetworkRpcName::new("app").expect("name"),
                path: pin("/run/fandhe/@netns/app"),
                dev: 4,
                ino: 4_026_532_001,
            },
        }
    }

    fn pin(path: &str) -> NetworkRpcNetnsPath {
        NetworkRpcNetnsPath::new(path).expect("path")
    }

    /// NET-1・SEC-1: 要求どおりの応答は、状態ルートから決めた置き場の参加先とアドレスになる。
    #[test]
    fn net1_3074_matching_response_becomes_the_join_target() {
        for address in [None, Some(cidr(9))] {
            let got = check_attached(
                &request(address),
                NetworkResponse::Attached(attached()),
                Path::new(ROOT),
            );
            let got = got.expect("accepted");
            assert_eq!(got.netns.root(), Path::new(ROOT));
            assert_eq!(got.netns.path(), Path::new("/run/fandhe/@netns/app"));
            assert_eq!(got.netns.identity(), (4, 4_026_532_001));
            assert_eq!(
                got.address,
                IpCidr::new([10, 88, 0, 9].into(), 24).expect("cidr")
            );
            assert_eq!(got.gateway, Some([10, 88, 0, 1].into()));
        }
    }

    /// SEC-1: 別のネットワーク・コンテナ・netns 名・置き場の外・指定と違うアドレスは、1 つだけの違いでも受けない。
    #[test]
    fn sec1_3074_response_for_another_target_is_not_accepted() {
        type Change = fn(&mut NetworkAttachedBody);
        let cases: [(&str, Change); 9] = [
            ("network", |b| {
                b.network = NetworkRpcName::new("other").expect("name");
            }),
            ("container", |b| {
                b.container = RuntimeId::new("other").expect("id");
            }),
            ("netns name", |b| {
                b.netns.name = NetworkRpcName::new("other").expect("name");
            }),
            ("another pin", |b| {
                b.netns.path = pin("/run/fandhe/@netns/other");
            }),
            ("another root", |b| {
                b.netns.path = pin("/run/other/@netns/app");
            }),
            ("parent", |b| {
                b.netns.path = pin("/run/fandhe/@netns/../@netns/app");
            }),
            ("below the pin", |b| {
                b.netns.path = pin("/run/fandhe/@netns/app/app");
            }),
            ("address", |b| b.address = cidr(8)),
            ("prefix", |b| {
                b.address = NetworkRpcCidr::new([10, 88, 0, 9].into(), 25).expect("cidr");
            }),
        ];
        for (what, change) in cases {
            let mut body = attached();
            change(&mut body);
            let got = check_attached(
                &request(Some(cidr(9))),
                NetworkResponse::Attached(body),
                Path::new(ROOT),
            );
            assert_eq!(got, None, "{what}");
        }
    }

    fn name_body(name: &str) -> NetworkNameBody {
        NetworkNameBody {
            name: NetworkRpcName::new(name).expect("name"),
        }
    }

    fn member(network: &str, container: &str) -> NetworkMemberBody {
        NetworkMemberBody {
            network: NetworkRpcName::new(network).expect("name"),
            container: RuntimeId::new(container).expect("id"),
        }
    }

    fn network(name: &str, subnet: NetworkRpcCidr) -> NetworkBody {
        NetworkBody {
            name: NetworkRpcName::new(name).expect("name"),
            subnet,
        }
    }

    /// 全種類の正常応答。中身はどれも `front`・`app` への正しいもの。
    fn responses() -> [NetworkResponse; 5] {
        [
            NetworkResponse::NetworkCreated(network("front", cidr(1))),
            NetworkResponse::Attached(attached()),
            NetworkResponse::Detached(member("front", "app")),
            NetworkResponse::NetworkDeleted(name_body("front")),
            NetworkResponse::Pong,
        ]
    }

    /// NET-1・NET-3: 4 操作の要求は、渡した名前・コンテナ ID・アドレス・公開するポートをそのまま載せる。
    #[test]
    fn net1_3074_requests_carry_the_given_target() {
        let front = NetworkName::new("front").expect("name");
        let app = ContainerId::new("app").expect("id");
        let ip = |last| IpCidr::new([10, 88, 0, last].into(), 24).expect("cidr");
        assert_eq!(
            create_request(&front, ip(1)),
            Ok(NetworkRequest::CreateNetwork(network("front", cidr(1))))
        );
        assert_eq!(attach_body(&front, &app, None, &[]), Ok(request(None)));
        assert_eq!(
            attach_body(&front, &app, Some(ip(9)), &[]),
            Ok(request(Some(cidr(9))))
        );
        let publish = PortPublish::new(PortProtocol::Udp, [192, 0, 2, 10].into(), 53, 5353);
        let body = NetworkPublishBody {
            protocol: NetworkRpcPortProtocol::Udp,
            host_addr: [192, 0, 2, 10].into(),
            host_port: NonZeroU16::new(53).expect("port"),
            container_port: NonZeroU16::new(5353).expect("port"),
        };
        let want = NetworkAttachBody {
            publish: NetworkRpcPublishes::new(vec![body]).expect("publishes"),
            ..request(None)
        };
        assert_eq!(
            attach_body(&front, &app, None, &[publish.expect("publish")]),
            Ok(want)
        );
        assert_eq!(
            detach_request(&front, &app),
            Ok(NetworkRequest::Detach(member("front", "app")))
        );
        assert_eq!(
            delete_request(&front),
            Ok(NetworkRequest::DeleteNetwork(name_body("front")))
        );
    }

    /// NET-1・SEC-1: 削除の応答は、同じ名前の `NetworkDeleted` だけを受ける。別の名前と、ほかの種類の応答は受けない。
    #[test]
    fn net1_3074_delete_accepts_only_its_own_response() {
        let request = NetworkRequest::DeleteNetwork(name_body("front"));
        let accepted = responses().map(|r| echoes(&request, &r));
        assert_eq!(accepted, [false, false, false, true, false]);
        let other = NetworkResponse::NetworkDeleted(name_body("other"));
        assert!(!echoes(&request, &other));
    }

    /// NET-1・SEC-1: 作成の応答は、名前と subnet が同じ `NetworkCreated` だけを受ける。
    #[test]
    fn net1_3074_create_accepts_only_its_own_response() {
        let request = NetworkRequest::CreateNetwork(network("front", cidr(1)));
        let accepted = responses().map(|r| echoes(&request, &r));
        assert_eq!(accepted, [true, false, false, false, false]);
        for other in [network("other", cidr(1)), network("front", cidr(2))] {
            let other = NetworkResponse::NetworkCreated(other);
            assert!(!echoes(&request, &other), "{other:?}");
        }
    }

    /// NET-1・SEC-1: 切り離しの応答は、ネットワークとコンテナが同じ `Detached` だけを受ける。
    #[test]
    fn net1_3074_detach_accepts_only_its_own_response() {
        let request = NetworkRequest::Detach(member("front", "app"));
        let accepted = responses().map(|r| echoes(&request, &r));
        assert_eq!(accepted, [false, false, true, false, false]);
        for other in [member("other", "app"), member("front", "other")] {
            let other = NetworkResponse::Detached(other);
            assert!(!echoes(&request, &other), "{other:?}");
        }
    }

    /// NET-1・SEC-1: 接続の応答は `Attached` だけを受ける（中身の食い違いは `sec1_3074_response_for_another_target_*`）。
    #[test]
    fn net1_3074_attach_accepts_only_its_own_response() {
        let accepted = responses()
            .map(|r| check_attached(&request(Some(cidr(9))), r, Path::new(ROOT)).is_some());
        assert_eq!(accepted, [false, true, false, false, false]);
    }

    /// NET-1・REPAIR-5: 接続の失敗の分類。やり直すのは `ALREADY_EXISTS`・`INTERNAL`・`FAILED_PRECONDITION` の 1 回だけで、
    /// 結果が分からない失敗は切り離すだけ、何も残さない拒否はそのまま返す。
    #[test]
    fn repair5_3074_attach_failures_are_classified() {
        use {AfterAttachFailure as A, ErrorCode as C, NetPluginRpcError as E};
        for (error, first, second) in [
            (E::Rejected(C::AlreadyExists), A::DetachAndRetry, A::Return),
            (E::Rejected(C::Internal), A::DetachAndRetry, A::Detach),
            (E::Rejected(C::InvalidArgument), A::Return, A::Return),
            (E::Rejected(C::NotFound), A::Return, A::Return),
            (
                E::Rejected(C::FailedPrecondition),
                A::ClearAndRetry,
                A::Return,
            ),
            (E::Rejected(C::PermissionDenied), A::Return, A::Return),
            (E::Rejected(C::Unimplemented), A::Return, A::Return),
            (E::Rejected(C::Timeout), A::Detach, A::Detach),
            (E::Rejected(C::Unavailable), A::Detach, A::Detach),
            (E::Rejected(C::ResourceExhausted), A::Detach, A::Detach),
            (E::TimedOut, A::Detach, A::Detach),
            (E::ProtocolViolation, A::Detach, A::Detach),
            (E::Unavailable, A::Detach, A::Detach),
            (E::LaunchFailed, A::Return, A::Return),
        ] {
            assert_eq!(after_attach_failure(error, false), first, "{error:?}");
            assert_eq!(after_attach_failure(error, true), second, "{error:?}");
        }
    }

    /// REPAIR-5: 往復の期限は、残りから回収の 2 秒を引いた長さで、上限を超えない。1 秒に足りなければ始めない。
    #[test]
    fn repair5_3074_exchange_timeout_fits_the_time_left() {
        let ms = Duration::from_millis;
        let max = OneShotTimeout::default();
        for (left, want) in [
            (0, None),
            (2_999, None),
            (3_000, Some(1_000)),
            (5_000, Some(3_000)),
            (11_999, Some(9_999)),
            (60_000, Some(10_000)),
        ] {
            let got = exchange_timeout(ms(left), max).map(|t| t.as_duration());
            assert_eq!(got, want.map(ms), "{left}");
        }
        let short = OneShotTimeout::new(ms(300)).expect("timeout");
        assert_eq!(exchange_timeout(ms(3_000), short), Some(short));
        assert_eq!(exchange_timeout(ms(2_999), short), None);
    }

    /// NET-1・REPAIR-5: 残りが足りないときは、接続もやり直しも切り離しも始めない。やり直せなければ元の失敗を、切り離せなければ
    /// 接続が残りうることを返す。
    #[test]
    fn repair5_3074_rounds_are_not_started_without_time() {
        use {ErrorCode as C, NetPluginRpcError as E};
        let short = Err(E::NotEnoughTime);
        let rejected = |code| Err(E::Rejected(code));
        type Rounds = Vec<Result<(), E>>;
        let cases: [(Rounds, Rounds, Result<(), E>); 7] = [
            (vec![short], vec![], short),
            (
                vec![rejected(C::AlreadyExists), short],
                vec![Ok(())],
                rejected(C::AlreadyExists),
            ),
            (
                vec![rejected(C::FailedPrecondition), short],
                vec![Ok(())],
                rejected(C::FailedPrecondition),
            ),
            (
                vec![rejected(C::AlreadyExists)],
                vec![short],
                Err(E::MayRemainAttached(C::AlreadyExists)),
            ),
            (
                vec![rejected(C::FailedPrecondition)],
                vec![short],
                Err(E::MayRemainAttached(C::FailedPrecondition)),
            ),
            (
                vec![Err(E::TimedOut)],
                vec![short],
                Err(E::MayRemainAttached(C::Timeout)),
            ),
            (
                vec![rejected(C::Internal), rejected(C::Internal)],
                vec![Ok(()), short],
                Err(E::MayRemainAttached(C::Internal)),
            ),
        ];
        for (attach, detach, want) in cases {
            let what = format!("{attach:?} {detach:?}");
            let (mut attach, mut detach) = (attach.into_iter(), detach.into_iter());
            let got = attach_rounds(
                || attach.next().expect("unexpected attach"),
                || detach.next().expect("unexpected detach"),
            );
            assert_eq!(got, want, "{what}");
            assert_eq!((attach.len(), detach.len()), (0, 0), "{what}");
        }
    }

    /// ERR-1・SEC-1: plugin の拒否と往復の失敗は、code が同じでも別の種別になる。plugin の文言は出さない。
    #[test]
    fn err1_3074_call_failures_map_to_closed_kinds() {
        use {NetPluginRpcError as E, PluginErrorCode as P, RpcCallError as R};
        let plugin = |code| R::Plugin(PluginError::new(code, "/etc/shadow"));
        let exchange = |code| R::Exchange(PluginError::new(code, "/etc/shadow"));
        for (from, want, code, message) in [
            (
                plugin(P::Timeout),
                E::Rejected(ErrorCode::Timeout),
                ErrorCode::Timeout,
                "network plugin rejected the request",
            ),
            (
                plugin(P::DataLoss),
                E::Rejected(ErrorCode::Internal),
                ErrorCode::Internal,
                "network plugin rejected the request",
            ),
            (
                exchange(P::Timeout),
                E::TimedOut,
                ErrorCode::Timeout,
                "network plugin call timed out",
            ),
            (
                exchange(P::DataLoss),
                E::ProtocolViolation,
                ErrorCode::Internal,
                "network plugin response violated the protocol",
            ),
            (
                exchange(P::Unavailable),
                E::Unavailable,
                ErrorCode::Unavailable,
                "network plugin call failed",
            ),
        ] {
            let got = E::from(from);
            assert_eq!(got, want);
            let got = TraitError::from(got);
            assert_eq!((got.code(), got.message()), (code, message));
        }
    }
}

//! 本番 launcher へ渡す起動オプション(SUP-12・CORE-5・SEC-1・TASK-169 追補)。
//!
//! supervisor の `ContainerOptions`(`--ipc`・`--shm-size`・`--tmpfs`・secrets / configs・`--ulimit`・`--env`・`--cap-*`・`--read-only` 等)で
//! 検証済みの指定を、依存の向き(supervisor → core)を守ったまま [`super::ProductionLauncherBuilder::launch_options`] へ渡す OS 非依存の型。
//! launcher が launch のたびに(restart の再 launch を含む)同じ指定を fork 前に確定して pivot 前段へ渡す。
//! core は supervisor の検証を信用せず [`LaunchOptions::new`] で再検証する(fail-closed)。各フィールドの契約は `with_*` の doc。
//!
//! - `tmpfs`・`inject`: pivot 前段の `mount_tmpfs`(`--ipc=host` 以外では `/dev/shm` を必ず含む)・`inject_files`(secrets / configs。空なら注入しない)
//! - `ipc`: `Host` のときだけ IPC namespace を作らず、Landlock の暗黙マウントを `WithoutShm` にする
//! - `etc_files`: pivot 前段の `mount_etc_files`(管理ルートの `/etc/hosts`・`/etc/resolv.conf` を bind。空なら載せない。NET-12)
//! - `stdin`: `Pipe` のときだけ launcher の spawn が pipe を作り、読み取り側を init の fd 0、書き込み側を `LaunchedProcess::take_stdin` で返す(SUP-7・CRI-6・SEC-1)
//! - `rlimits`・`env`・`capability_drop`・`capability_add`・`root_readonly`: launch の段と分離の記録へ同じ値を渡す。
//!   capability と read-only は許可集合を広げる経路にならない(CLI-1・SEC-1)
//! - `init`: PID 1 を exec せず子を fork する自前の最小 init にする(`--init`。SUP-8)
//! - `network`・`netns_join`・`pod_shm`・`pid_target`: start が config と突き合わせ、fork 前に fd へ固定して検証する(NET-1・NET-6・CRI-2・CORE-3・SEC-1・SEC-5・D7・D12)
//!
//! 未実装・残余(REPAIR-3): CLI から supervisor への受け渡しは状態ルート配下の 0600 の文書(`container_options::document`)で行い、
//! stack の `up` からの結線は TASK-155 の後続。rootless の経路では ID 写像の holder が中間プロセスのメモリを継承し dumpable になる。
//! 注入内容は `InjectedContent::from_file` の封印 memfd なら holder に継承されず、`from_bytes` の内容は launcher が rootless
//! (`RootlessSubordinateIds`・`RootlessSingleId`)との併用を起動前に拒否する。CLI → supervisor の結線では secret を fd で渡す必要がある(未設計)。

use crate::capabilities::CapabilitySet;
use crate::dev_mounts::ImplicitDevMounts;
use crate::etc_files::{EtcFileSelection, check_etc_overlaps};
use crate::injected_files::{InjectedFileSet, overlaps};
use crate::oci_runtime::bind_mounts::BindMountSet;
use crate::oci_runtime::config::{CONFIG_MAX_ENV, CONFIG_MAX_STRING_BYTES, OciMount};
use crate::oci_runtime::namespace_join::{NetnsJoinTarget, PinnedPidTarget, PodShmSource};
use crate::oci_runtime::network_mode::LaunchNetworkMode;
use crate::oci_runtime::sysfs_mount::OciMountKind;
use crate::rlimits::Rlimits;
use crate::tmpfs::{DEV_SHM_PATH, TmpfsMountSet};
use crate::traits::types::{ErrorCode, TraitError};

/// コンテナの IPC namespace の扱い(SUP-12・SEC-1)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LaunchIpcMode {
    /// コンテナ専用の IPC namespace と専用の `/dev/shm`(既定)。
    Private,
    /// ホストの IPC namespace を共有する(`--ipc=host`)。IPC namespace を作らず、`/dev/shm` を載せない。
    Host,
}

/// init の標準入力(fd 0)の扱い(SUP-7・CRI-6・SEC-1)。
///
/// 完全版 Attach の stdin を流し込む口を core に用意するための opt-in。`config.json` からは選べず、
/// supervisor の起動オプション(`LaunchOptions`)だけが開ける。`process.terminal`(tty)との併用は launcher の
/// `launch` が fork の前に `InvalidArgument` で拒否する(fd 0 が pty slave に置換され pipe が接続先を失うため。
/// tty の入力は pty の master へ書く)。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum LaunchStdinMode {
    /// fd 0 を `/dev/null` にする(既定)。
    #[default]
    Null,
    /// core が pipe を作り、読み取り側を fd 0、書き込み側を `LaunchedProcess::take_stdin` で 1 回だけ返す。
    /// 書き込み側は close-on-exec かつ fd 3 以上で、コンテナへは渡らない。
    Pipe,
}

/// 検証済みの起動オプション(モジュール doc)。
#[derive(Clone, PartialEq, Eq)]
pub struct LaunchOptions {
    tmpfs: TmpfsMountSet,
    inject: InjectedFileSet,
    ipc: LaunchIpcMode,
    /// `--ulimit` で指定された種別だけ(未指定の種別は launcher が継承値で補う)。
    rlimits: Rlimits,
    /// `--env` の上書き(`KEY=VALUE`。`with_env` で検証済み)。
    env: Vec<String>,
    /// CDI の `containerEdits.env`(`with_cdi_env` で検証済み。`--env` より先に重ねる。GPU-2)。
    cdi_env: Vec<String>,
    /// `--cap-drop` の集合(config.json 由来の許可集合から除く。空なら何もしない)。
    capability_drop: CapabilitySet,
    /// `--cap-add` の集合(drop の後に戻す。core の `resolve_add_drop` で既定の部分集合と検証済み)。
    capability_add: CapabilitySet,
    /// `--read-only`(true なら config の値によらず root を読み取り専用にする。false なら config に従う)。
    root_readonly: bool,
    /// `--init`(true なら PID 1 を自前の最小 init にする。既定 false。SUP-8)。
    init: bool,
    /// network namespace の扱い(既定 `FromConfig`。NET-6・SEC-1)。
    network: LaunchNetworkMode,
    /// `network` が `JoinPinned` のときの参加先(それ以外では必ず `None`。モードと対で設定し、食い違いを内部に残さない。
    /// NET-1・SEC-1)。
    netns_join: Option<NetnsJoinTarget>,
    /// 参加先を起動権の予約の後で渡す(真なら必ず `JoinPinned` で `netns_join` は `None`。NET-1・#3074)。
    netns_join_deferred: bool,
    /// 管理ルート(`@container-etc/<id>`)の生成物のうち rootfs へ bind する種別(空なら載せない。NET-12)。
    etc_files: EtcFileSelection,
    /// init の stdin の扱い(既定 `Null`。SUP-7・CRI-6)。
    stdin: LaunchStdinMode,
    /// pod で共有する `/dev/shm` の元(あれば既定の `/dev/shm` の tmpfs の代わりに複製して載せる。既定 `None`。CRI-2)。
    /// `with_pod_shm` が既定の `/dev/shm` との整合を検証済み。fd は持たない(開いて固定するのは start)。
    pod_shm: Option<PodShmSource>,
    /// pid namespace の TARGET(対象コンテナの pid ns の fd と launch pidfd。supervisor が fork の前に解決して固定する。既定 `None`。
    /// CRI-2・CORE-3・SEC-1・SEC-5)。`start` が config の path なしの pid の参加先として使う。
    pid_target: Option<PinnedPidTarget>,
    /// CDI の mounts(`with_cdi_mounts` で検証済み。既定は空。start が `mounts[]` の後ろへ足す。GPU-2・SEC-1)。
    cdi_mounts: Vec<OciMount>,
    /// rootless で bind する CDI のデバイスノード(`with_cdi_device_nodes` で検証済み。既定は空。GPU-2・CORE-6・SEC-5)。
    #[cfg(target_os = "linux")]
    cdi_device_nodes: Vec<crate::sys::cdi_device_node::CdiDeviceNodeRequest>,
}

/// `env` の値(秘密を含みうる)を出さず、件数だけを出す(SEC-1。`InjectedContent` の `Debug` も長さだけを出す)。
impl std::fmt::Debug for LaunchOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("LaunchOptions");
        d.field("tmpfs", &self.tmpfs)
            .field("inject", &self.inject)
            .field("ipc", &self.ipc)
            .field("rlimits", &self.rlimits)
            .field("env_count", &self.env.len())
            .field("cdi_env_count", &self.cdi_env.len())
            .field("capability_drop", &self.capability_drop)
            .field("capability_add", &self.capability_add)
            .field("root_readonly", &self.root_readonly)
            .field("init", &self.init)
            .field("network", &self.network)
            .field("netns_join", &self.netns_join)
            .field("netns_join_deferred", &self.netns_join_deferred)
            .field("etc_files", &self.etc_files)
            .field("stdin", &self.stdin)
            .field("pod_shm", &self.pod_shm)
            .field("pid_target", &self.pid_target)
            .field("cdi_mount_count", &self.cdi_mounts.len());
        #[cfg(target_os = "linux")]
        d.field("cdi_device_node_count", &self.cdi_device_nodes.len());
        d.finish()
    }
}

/// `KEY=VALUE`(キー非空)・NUL なし・長さの上限以内か。
fn env_entry_valid(entry: &str) -> bool {
    entry.len() <= CONFIG_MAX_STRING_BYTES
        && !entry.contains('\0')
        && entry.split_once('=').is_some_and(|(k, _)| !k.is_empty())
}

fn invalid(message: &'static str) -> TraitError {
    TraitError::new(ErrorCode::InvalidArgument, message)
}

impl LaunchOptions {
    /// 検証して作る。`Host` と `/dev/shm`、`Private` と `/dev/shm` の欠落、注入ディレクトリと tmpfs の重なりは
    /// `InvalidArgument` で拒否する(builder の呼び出し順で迂回させない)。`Host` は launcher の起動オプションだけで許し、
    /// `config.json` からは外せない(`start` は IPC namespace を必須とする検査を維持する。SEC-1)。
    pub fn new(
        tmpfs: TmpfsMountSet,
        inject: InjectedFileSet,
        ipc: LaunchIpcMode,
    ) -> Result<Self, TraitError> {
        let has_shm = tmpfs
            .mounts()
            .iter()
            .any(|m| m.destination.as_str() == DEV_SHM_PATH);
        match ipc {
            LaunchIpcMode::Host if has_shm => {
                return Err(invalid(
                    "a /dev/shm mount cannot be combined with --ipc=host",
                ));
            }
            LaunchIpcMode::Private if !has_shm => {
                return Err(invalid("a private IPC namespace requires a /dev/shm mount"));
            }
            _ => {}
        }
        inject.check_against_tmpfs(&tmpfs)?;
        // 注入は親ディレクトリに専用 tmpfs を載せる。Host IPC で `/dev/shm` を含む位置へ載せると、
        // ホストの共有を private な tmpfs で隠し、Landlock の WithoutShm も検査しない(SEC-1・CORE-5)。
        if ipc == LaunchIpcMode::Host
            && inject
                .files()
                .iter()
                .any(|f| overlaps(f.parent(), DEV_SHM_PATH))
        {
            return Err(invalid(
                "an injected file under /dev/shm cannot be combined with --ipc=host",
            ));
        }
        Ok(Self {
            tmpfs,
            inject,
            ipc,
            rlimits: Rlimits::default(),
            env: Vec::new(),
            cdi_env: Vec::new(),
            capability_drop: CapabilitySet::empty(),
            capability_add: CapabilitySet::empty(),
            root_readonly: false,
            init: false,
            network: LaunchNetworkMode::FromConfig,
            netns_join: None,
            netns_join_deferred: false,
            etc_files: EtcFileSelection::default(),
            stdin: LaunchStdinMode::Null,
            pod_shm: None,
            pid_target: None,
            cdi_mounts: Vec::new(),
            #[cfg(target_os = "linux")]
            cdi_device_nodes: Vec::new(),
        })
    }

    /// CDI の mounts を持たせる(GPU-2・SEC-1)。start が `mounts[]` の後ろへ足し、`config.json` の bind と同じ検査で受ける。
    ///
    /// - 前提: launcher のラッパーは `ProcessLauncher::cdi_mounts` を内側へ転送する。本番 launcher は spec の `mounts[]` の
    ///   末尾がこの mounts と一致しなければ launch を拒否する(黙って落とさない)
    /// - エラー: bind 以外の要素は `Unimplemented`(`BindMountSet` が読み飛ばす sysfs を start の sysfs の受理へ素通しさせない)。
    ///   bind として受けられない指定(オプション・元・宛先・重複・入れ子)は `BindMountSet::from_mounts` の分類
    pub fn with_cdi_mounts(mut self, mounts: Vec<OciMount>) -> Result<Self, TraitError> {
        if mounts
            .iter()
            .any(|m| OciMountKind::of(m) != OciMountKind::Bind)
        {
            return Err(TraitError::new(
                ErrorCode::Unimplemented,
                "CDI mounts other than bind are not supported",
            ));
        }
        BindMountSet::from_mounts(&mounts).map_err(|e| TraitError::new(e.code(), e.message()))?;
        self.cdi_mounts = mounts;
        Ok(self)
    }

    /// CDI の mounts(無ければ空)。
    pub fn cdi_mounts(&self) -> &[OciMount] {
        &self.cdi_mounts
    }

    /// rootless でホストのノードの bind で供給する CDI のデバイスノードを持たせる(GPU-2・CORE-6・SEC-5)。
    ///
    /// - 前提: `nodes` は gpu の `device_node_supply` が `source` で `BindFromHost` を返した値。major / minor は期待値で、
    ///   init が pivot 前にホストの `/dev` のノードと照合する(`create_default_devices_with_cdi` と同じ規則)
    /// - 申告: launcher の spawn は常に `Rootless` を申告し、ほかの申告は食い違いとして拒否する
    /// - 写像: CDI のノードは申告の種別だけを使い、`Rootless` が持つ gid の写像の中身は参照しない。呼び出し側の写像は launcher の
    ///   写像（範囲写像など）と違ってよい。中身を使う変更をするなら、呼び出し側（supervisor の `apply_cdi`）の写像を先に揃える（#5562）
    /// - エラー: 申告の食い違い・要求の誤り(件数・種別・`permissions`・パス・既定の名前・重複・入れ子)・宛先か中間
    ///   ディレクトリと tmpfs・注入ディレクトリの重なりは、固定文言(パスを含まない。A09)の `InvalidArgument`
    #[cfg(target_os = "linux")]
    pub fn with_cdi_device_nodes(
        mut self,
        nodes: &[crate::exec::CdiDeviceNodeSpec<'_>],
        source: crate::exec::DevptsGidSource<'_>,
    ) -> Result<Self, TraitError> {
        let invalid_nodes = || invalid("invalid CDI device nodes");
        if !nodes.is_empty() && !matches!(source, crate::exec::DevptsGidSource::Rootless(_)) {
            return Err(invalid_nodes());
        }
        let requests = crate::exec::validate_cdi_specs(nodes)
            .map_err(|e| TraitError::new(e.code, "invalid CDI device nodes"))?;
        // `/dev/<先頭の要素>` と重なる tmpfs・注入ディレクトリは、ノードか作った中間ディレクトリを覆う(段は devices の後)。
        let dirs = self
            .tmpfs
            .mounts()
            .iter()
            .map(|m| m.destination.as_str())
            .chain(self.inject.files().iter().map(|f| f.parent()));
        for r in &requests {
            let first = r.dev_relative_path().split('/').next().unwrap_or_default();
            let top = format!("/dev/{first}");
            if dirs.clone().any(|d| overlaps(d, &top)) {
                return Err(invalid_nodes());
            }
        }
        self.cdi_device_nodes = requests;
        Ok(self)
    }

    /// pod で共有する `/dev/shm` の元を持たせる(CRI-2・CORE-3・SEC-1・SEC-5)。
    ///
    /// 保持役の mount namespace のパスと tmpfs の素性で、start が fork 前に fd へ固定して検証し(`PinnedPodShm`)、init が pivot 前に
    /// 複製して載せる。本番の指定元は cri が `StartRequest::with_pod_shm` へ載せ、plugin-cri が supervisor の `--pod-shm` へ写す(#4823)。
    ///
    /// 既定の `/dev/shm` の tmpfs の代わりになるため、`Private` の IPC で `/dev/shm` が既定の定義のままであることを要し
    /// (`--ipc=host`・`--shm-size`・`--tmpfs /dev/shm`・`/dev/shm` 配下の tmpfs は `InvalidArgument`。注入ディレクトリの重なりは `new` が拒否済み。黙って共有の定義を
    /// 差し替えない)、launcher は launch のたびに同じ検査をやり直す。パスの検証と fd への固定は start が行う。
    pub fn with_pod_shm(mut self, source: PodShmSource) -> Result<Self, TraitError> {
        if self.ipc != LaunchIpcMode::Private {
            return Err(invalid(
                "a pod shared /dev/shm cannot be combined with --ipc=host",
            ));
        }
        self.tmpfs.without_default_dev_shm()?;
        self.pod_shm = Some(source);
        Ok(self)
    }

    /// pid namespace の TARGET(解決・固定済み)を持たせる(CRI-2・CORE-3・SEC-1・SEC-5)。供給元の cri は #4820。
    ///
    /// 解決(`PinnedPidTarget::resolve`)は supervisor の `build_launcher` が fork の前に行う。`start` が config の path なしの
    /// pid の参加先として使い(pod の user・ipc の join が前提。無ければ `Unimplemented`)、launcher は launch のたびに
    /// spec の固定と素性の一致・対象の生存を確かめる(対象の再起動には追従せず拒否する)。
    #[must_use]
    pub fn with_pid_target(mut self, target: PinnedPidTarget) -> Self {
        self.pid_target = Some(target);
        self
    }

    /// init の stdin の扱いを持たせる(SUP-7・CRI-6・SEC-1)。`Pipe` は launch のたび(restart の再 launch を
    /// 含む)に新しい pipe を作る。
    #[must_use]
    pub fn with_stdin(mut self, stdin: LaunchStdinMode) -> Self {
        self.stdin = stdin;
        self
    }

    /// `--ulimit` の指定を持たせる(種別の重複は [`Rlimits`] が構築時に拒否済み)。launcher が 16 種へ補完して `Rlimits` 段へ渡し、
    /// `state.json` にも記録する。
    #[must_use]
    pub fn with_rlimits(mut self, rlimits: Rlimits) -> Self {
        self.rlimits = rlimits;
        self
    }

    /// `--cap-drop` の集合を持たせる(CLI-1・SEC-1)。型が [`CapabilitySet`] なので不正な名前は表せず、
    /// 許可集合は狭まる方向にしか変わらない(add の経路は無い)。launch の段と分離の記録へ同じ値を渡す。
    #[must_use]
    pub fn with_capability_drop(mut self, drop: CapabilitySet) -> Self {
        self.capability_drop = drop;
        self
    }

    /// `--cap-add` の集合を持たせる(CLI-1・SEC-1)。launcher は drop の後に config.json 由来の許可集合の
    /// 中でだけ戻し、その集合を超える要素があれば launch が `PERMISSION_DENIED` で拒否する(許可集合を広げる経路にはならない)。
    #[must_use]
    pub fn with_capability_add(mut self, add: CapabilitySet) -> Self {
        self.capability_add = add;
        self
    }

    /// `--read-only` を持たせる(CLI-1・SUP-12)。mount の RDONLY・Landlock の root 規則・分離の記録へ同じ実効値を渡す。
    /// true は config の `root.readonly` と OR で効き、
    /// `readonly:true` の config を書き込み可能に戻す経路は無い(false は「config に従う」)。
    #[must_use]
    pub fn with_root_readonly(mut self, root_readonly: bool) -> Self {
        self.root_readonly = root_readonly;
        self
    }

    /// `--init` を持たせる(SUP-8)。true なら PID 1 は全段の後に exec せず子を fork し、子がエントリポイントを exec する。
    /// PID 1 は孤児を回収し、主の子の終了コード(シグナル死は 128+n)で終わる。手順は `exec/init_reaper.rs`。
    /// 回収の要約は init_report の道でホストへ渡り、PID 1 を回収した後に診断ログへ 1 回出る(主の子の SIGSYS は監査記録も残す)。
    /// 既存の pid ns への参加(pod の共有・`pid_target`)との併用は launch が `InvalidArgument` で断る(PID 1 にならないため)。
    /// CLI の `create --init` は supervisor の起動オプション文書を経てここへ true を渡す。シグナルの転送は持たない(#512)。
    #[must_use]
    pub fn with_init(mut self, init: bool) -> Self {
        self.init = init;
        self
    }

    /// network namespace の扱いを持たせる(NET-6・SEC-1)。config との突き合わせは start が予約前に行い(D7。`network_mode.rs`)、
    /// launcher が spec と照合する。`Host` は起動オプションだけで選べる(config.json からは選べない)。`Loopback` と `Attachable` は
    /// 新しい netns と `lo` の up を伴い、`Attachable` は rootless の pasta 構成向けで `ProductionLauncherBuilder::netns_attach_hook` と対。
    #[must_use]
    pub fn with_network(mut self, network: LaunchNetworkMode) -> Self {
        // `JoinPinned` は参加先と対でしか成り立たない。他のモードへ戻したら参加先を消す(食い違いを残さない)。
        // `JoinPinned` を直接指定した場合の参加先の欠落は、launcher の `build` と start が `InvalidArgument` で拒否する。
        if network != LaunchNetworkMode::JoinPinned {
            self.netns_join = None;
            self.netns_join_deferred = false;
        }
        self.network = network;
        self
    }

    /// init user namespace 所有の pin 済み netns への参加を指定する(モードは `JoinPinned` になる。rootful のユーザー定義
    /// ネットワーク。D12・NET-1・SEC-1・CORE-3)。パスと (dev, ino) は [`NetnsJoinTarget`] が字句を検査済みで、core は start で
    /// 再検証して 1 回だけ開き、fd に固定して user namespace の作成前に参加する。pod の join(`linux.namespaces[].path`)とは別の入口。
    #[must_use]
    pub fn with_netns_join(mut self, target: NetnsJoinTarget) -> Self {
        self.network = LaunchNetworkMode::JoinPinned;
        self.netns_join = Some(target);
        self.netns_join_deferred = false;
        self
    }

    /// `JoinPinned` の参加先を、起動権の予約の後に渡すことにする(NET-1・CORE-2・PLUG-1・#3074)。
    ///
    /// attach が予約の後でしか行えない構成のための印。参加先は `claim_start_awaiting_netns` が返す
    /// [`ClaimedNetnsStart`](crate::oci_runtime::ClaimedNetnsStart) へ渡す。`start`・`claim_start` はこの指定を拒否する。
    #[must_use]
    pub fn with_deferred_netns_join(mut self) -> Self {
        self.network = LaunchNetworkMode::JoinPinned;
        self.netns_join = None;
        self.netns_join_deferred = true;
        self
    }

    /// 管理ルートに生成済みの `/etc/hosts`・`/etc/resolv.conf` を rootfs へ bind する種別を持たせる(NET-12)。
    ///
    /// 生成は [`crate::etc_files::create_etc_files`] が行い(supervisor の start)、launcher は launch のたびに
    /// 生成物を fd で検証してから載せる。指定した種別の宛先(`/etc/hosts`・`/etc/resolv.conf`)と、tmpfs・注入ディレクトリの
    /// 同一・祖先・子孫の重なりは `InvalidArgument` で拒否する(bind mount との重なりは launcher が fork 前に検査する)。
    pub fn with_etc_files(mut self, etc_files: EtcFileSelection) -> Result<Self, TraitError> {
        check_etc_overlaps(
            etc_files,
            &self.tmpfs,
            (!self.inject.is_empty()).then_some(&self.inject),
            None,
        )?;
        self.etc_files = etc_files;
        Ok(self)
    }

    /// `--env` の上書きを持たせる。`process.env` へ `KEY` 単位で重ねて entrypoint へ渡す。core は supervisor の検証を信用せず、
    /// 件数・長さ・形式(`KEY=VALUE`・キー非空・NUL なし)を再検証する(fail-closed。値は文言に含めない。SEC-1)。
    pub fn with_env(mut self, env: Vec<String>) -> Result<Self, TraitError> {
        if env.len() > CONFIG_MAX_ENV {
            return Err(invalid("too many environment overrides"));
        }
        if !env.iter().all(|e| env_entry_valid(e)) {
            return Err(invalid("an environment override is malformed"));
        }
        self.env = env;
        Ok(self)
    }

    /// CDI の `containerEdits.env` を持たせる(GPU-2)。[`Self::merged_env`] が `process.env` の後・`--env` の前に重ねる。
    ///
    /// - 前提: gpu の集計で同じキーの値の食い違いは拒否済み。core は件数・形式を [`Self::with_env`] と同じ規則で再検証する
    /// - エラー: 件数超過・形式違反は固定文言(キー・値を含まない。A09)の `InvalidArgument`
    /// - exec・healthcheck: supervisor が起動オプションの文書に記録した同じ env を `--env` の前に重ねる(SUP-12・#2713)
    pub fn with_cdi_env(mut self, env: Vec<String>) -> Result<Self, TraitError> {
        if env.len() > CONFIG_MAX_ENV || !env.iter().all(|e| env_entry_valid(e)) {
            return Err(invalid("invalid CDI env"));
        }
        self.cdi_env = env;
        Ok(self)
    }

    /// 指定が無いときの値(既定の `/dev/shm` 64 MiB 1 件・注入なし・`Private`)。
    pub fn try_default() -> Result<Self, TraitError> {
        let mut tmpfs = TmpfsMountSet::new();
        tmpfs.ensure_default_dev_shm().map_err(|e| {
            TraitError::new(e.code(), "failed to prepare the default /dev/shm mount")
        })?;
        Self::new(tmpfs, InjectedFileSet::new(), LaunchIpcMode::Private)
    }

    /// pivot 前段で載せる tmpfs の集合。
    pub fn tmpfs(&self) -> &TmpfsMountSet {
        &self.tmpfs
    }

    /// 注入するファイルの集合。
    pub fn inject(&self) -> &InjectedFileSet {
        &self.inject
    }

    /// IPC namespace の扱い。
    pub fn ipc(&self) -> LaunchIpcMode {
        self.ipc
    }

    /// `--ulimit` で指定された rlimit(指定した種別だけ)。
    pub fn rlimits(&self) -> &Rlimits {
        &self.rlimits
    }

    /// `--read-only` が指定されたか(config の値との OR は launcher が取る)。
    pub fn root_readonly(&self) -> bool {
        self.root_readonly
    }

    /// `--init` が指定されたか。
    pub fn init(&self) -> bool {
        self.init
    }

    /// init の stdin の扱い。
    pub fn stdin(&self) -> LaunchStdinMode {
        self.stdin
    }

    /// pod で共有する `/dev/shm` の元(無ければ `None`)。
    pub fn pod_shm(&self) -> Option<&PodShmSource> {
        self.pod_shm.as_ref()
    }

    /// pid namespace の TARGET(無ければ `None`)。
    pub fn pid_target(&self) -> Option<&PinnedPidTarget> {
        self.pid_target.as_ref()
    }

    /// 検証済みの CDI のデバイスノードの要求(無ければ空)。
    #[cfg(target_os = "linux")]
    pub(crate) fn cdi_device_nodes(&self) -> &[crate::sys::cdi_device_node::CdiDeviceNodeRequest] {
        &self.cdi_device_nodes
    }

    /// network namespace の扱い。
    pub fn network(&self) -> LaunchNetworkMode {
        self.network
    }

    /// `JoinPinned` の参加先(それ以外では `None`)。
    pub fn netns_join(&self) -> Option<&NetnsJoinTarget> {
        self.netns_join.as_ref()
    }

    /// `JoinPinned` の参加先を予約の後で渡すか([`Self::with_deferred_netns_join`])。
    pub fn netns_join_deferred(&self) -> bool {
        self.netns_join_deferred
    }

    /// rootfs へ bind する管理ルートの生成物の種別(既定は空)。
    pub fn etc_files(&self) -> EtcFileSelection {
        self.etc_files
    }

    /// `--cap-drop` で除く capability の集合。
    pub fn capability_drop(&self) -> CapabilitySet {
        self.capability_drop
    }

    /// `--cap-add` で戻す capability の集合。
    pub fn capability_add(&self) -> CapabilitySet {
        self.capability_add
    }

    /// `process.env`(`base`)へ CDI の env、続けて `--env` を重ねた env(同じキーは `--env` が勝つ)。既存のキーはその位置で
    /// 値を置き換え、新しいキーは末尾へ足す(後勝ち・初出位置の保持。`base` 側に同じキーが複数あれば最初の位置を置き換え、
    /// 残りは落とす)。
    pub fn merged_env(&self, base: &[String]) -> Vec<String> {
        // キー部分(`=` より前。`=` が無ければ全体)。スライスの添字は使わない。
        fn key_of(s: &str) -> &str {
            s.split_once('=').map_or(s, |(k, _)| k)
        }
        let mut out: Vec<String> = base.to_vec();
        for over in self.cdi_env.iter().chain(&self.env) {
            let k = key_of(over);
            match out.iter().position(|e| key_of(e) == k) {
                Some(i) => {
                    if let Some(slot) = out.get_mut(i) {
                        *slot = over.clone();
                    }
                    // 同じキーの後続の重複は落とす(先頭の位置に 1 つだけ残す)。
                    let mut seen = false;
                    out.retain(|e| {
                        if key_of(e) == k {
                            let keep = !seen;
                            seen = true;
                            keep
                        } else {
                            true
                        }
                    });
                }
                None => out.push(over.clone()),
            }
        }
        out
    }

    /// Landlock の暗黙マウント(起動オプションの tmpfs の集合から導く。入力を 1 つに保ち、実マウントとルールの食い違いを作らない。CORE-5)。
    ///
    /// `mounts[]` の bind `/dev/shm`(#4888)を伴う起動は、本番の launcher が暗黙の `/dev/shm` を除いた実効の集合から
    /// 導き直す(本メソッドは bind を知らない)。
    pub fn implicit_dev_mounts(&self) -> ImplicitDevMounts {
        ImplicitDevMounts::for_tmpfs_set(&self.tmpfs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::injected_files::{InjectedContent, InjectedFileMode, InjectedFileSpec};
    use crate::tmpfs::{TmpfsMountSpec, TmpfsSize};

    /// GPU-2・SEC-1: `with_cdi_mounts` は bind として受けられる指定だけを持ち、`config.json` の bind と同じ分類で拒否する。
    #[test]
    fn gpu2_with_cdi_mounts_validates_as_bind() {
        let m = |dest: &str, opts: &[&str]| {
            OciMount::bind(
                dest,
                std::path::Path::new("/usr/lib/x"),
                opts.iter().map(|o| (*o).to_owned()).collect(),
            )
            .expect("mount")
        };
        let base = LaunchOptions::try_default().expect("default");
        assert!(base.cdi_mounts().is_empty());
        let ok = vec![m(
            "/usr/lib/x",
            &["bind", "ro", "nosuid", "nodev", "noexec"],
        )];
        let opts = base.clone().with_cdi_mounts(ok.clone()).expect("accepted");
        assert_eq!(opts.cdi_mounts(), ok.as_slice());
        assert!(format!("{opts:?}").contains("cdi_mount_count: 1"));
        let cases = [
            (
                vec![m("/a", &["bind", "suid"])],
                "mounts[0]: mount option lifts a mandatory restriction",
            ),
            (
                vec![m("/dev/x", &["bind"])],
                "mounts[0]: bind mount destination is reserved (/proc, /sys or /dev)",
            ),
            (
                vec![m("/a", &["bind"]), m("/a/b", &["bind"])],
                "mounts[1]: nested bind mount destinations",
            ),
        ];
        for (mounts, message) in cases {
            let err = base.clone().with_cdi_mounts(mounts).expect_err(message);
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{message}");
            assert_eq!(err.message(), message);
        }
        assert_eq!(
            OciMount::bind("/a/../..", std::path::Path::new("/x"), Vec::new())
                .expect_err("destination")
                .code(),
            ErrorCode::InvalidArgument
        );
    }

    /// GPU-2・SEC-1: bind 以外(`BindMountSet` が読み飛ばす sysfs を含む)の CDI の mounts は `Unimplemented` で拒否する。
    #[test]
    fn gpu2_with_cdi_mounts_rejects_non_bind_kinds() {
        let config = crate::oci_runtime::config::parse_config_bytes(
            serde_json::json!({
                "ociVersion": "1.2.0",
                "root": {"path": "rootfs"},
                "mounts": [
                    {"destination": "/sys", "type": "sysfs", "source": "sysfs", "options": ["ro"]},
                    {"destination": "/t", "type": "tmpfs", "source": "tmpfs", "options": []},
                ],
            })
            .to_string()
            .as_bytes(),
        )
        .expect("config");
        let base = LaunchOptions::try_default().expect("default");
        for m in config.mounts() {
            let err = base
                .clone()
                .with_cdi_mounts(vec![m.clone()])
                .expect_err("non-bind is rejected");
            assert_eq!(err.code(), ErrorCode::Unimplemented);
            assert_eq!(
                err.message(),
                "CDI mounts other than bind are not supported"
            );
        }
    }

    /// NET-6: network の既定は `FromConfig`、`with_network` で往復し、`Debug` に出る。
    #[test]
    fn net6_network_mode_defaults_to_from_config_and_round_trips() {
        let opts = LaunchOptions::try_default().expect("default");
        assert_eq!(opts.network(), LaunchNetworkMode::FromConfig);
        let opts = opts.with_network(LaunchNetworkMode::Host);
        assert_eq!(opts.network(), LaunchNetworkMode::Host);
        assert!(format!("{opts:?}").contains("network: Host"));
    }

    /// NET-1・SEC-1: `with_netns_join` は `JoinPinned` と参加先を同時に設定し、他のモードへ戻すと参加先も消える。
    #[test]
    fn net1_sec1_3069_netns_join_is_paired_with_the_mode() {
        let opts = LaunchOptions::try_default().expect("default");
        assert_eq!(opts.netns_join(), None);
        let target = NetnsJoinTarget::new("/run/n".into(), "/run/n/web".into(), 5, 4_026_532_008)
            .expect("target");
        let opts = opts.with_netns_join(target.clone());
        assert_eq!(opts.network(), LaunchNetworkMode::JoinPinned);
        assert_eq!(opts.netns_join(), Some(&target));
        assert!(format!("{opts:?}").contains("network: JoinPinned"));
        let opts = opts.with_network(LaunchNetworkMode::Host);
        assert_eq!(opts.network(), LaunchNetworkMode::Host);
        assert_eq!(opts.netns_join(), None);
    }

    /// NET-1・CORE-2（#3074）: 参加先を後で渡す印は `JoinPinned`・参加先なしと対で、参加先の指定か他のモードで消える。
    #[test]
    fn net1_core2_3074_deferred_join_is_exclusive_with_a_target() {
        let target = NetnsJoinTarget::new("/run/n".into(), "/run/n/web".into(), 5, 4_026_532_008)
            .expect("target");
        let state = |o: &LaunchOptions| {
            (
                o.network(),
                o.netns_join().is_some(),
                o.netns_join_deferred(),
            )
        };
        let plain = LaunchOptions::try_default().expect("default");
        assert_eq!(state(&plain), (LaunchNetworkMode::FromConfig, false, false));
        let deferred = plain
            .with_netns_join(target.clone())
            .with_deferred_netns_join();
        assert_eq!(
            state(&deferred),
            (LaunchNetworkMode::JoinPinned, false, true)
        );
        assert!(format!("{deferred:?}").contains("netns_join_deferred: true"));
        let joined = deferred.clone().with_netns_join(target);
        assert_eq!(state(&joined), (LaunchNetworkMode::JoinPinned, true, false));
        let host = deferred.with_network(LaunchNetworkMode::Host);
        assert_eq!(state(&host), (LaunchNetworkMode::Host, false, false));
    }

    #[cfg(target_os = "linux")]
    fn cdi_spec(path: &str) -> crate::exec::CdiDeviceNodeSpec<'_> {
        crate::exec::CdiDeviceNodeSpec {
            path,
            host_path: path,
            kind: crate::exec::CdiNodeKind::Char,
            major: 195,
            minor: 0,
            file_mode: None,
            uid: None,
            gid: None,
            permissions: Some("rw"),
        }
    }

    /// rootless の申告（launcher の spawn と同じ単一 ID の写像）で CDI のノードを載せる。
    #[cfg(target_os = "linux")]
    fn with_cdi(
        opts: LaunchOptions,
        nodes: &[crate::exec::CdiDeviceNodeSpec<'_>],
    ) -> Result<LaunchOptions, TraitError> {
        let map = crate::rootless::single_id_mapping(1000).expect("map");
        opts.with_cdi_device_nodes(nodes, crate::exec::DevptsGidSource::Rootless(&map))
    }

    /// GPU-2・CORE-6: CDI のノードの既定は空。`with_cdi_device_nodes` は要求の順のまま検証済みの形で持ち、空の指定は既定と同じ。
    #[cfg(target_os = "linux")]
    #[test]
    fn gpu2_cdi_device_nodes_default_to_empty_and_keep_order() {
        let opts = LaunchOptions::try_default().expect("default");
        assert!(opts.cdi_device_nodes().is_empty());
        assert_eq!(with_cdi(opts.clone(), &[]).expect("empty"), opts);
        let opts =
            with_cdi(opts, &[cdi_spec("/dev/fc-b"), cdi_spec("/dev/dri/fc-a")]).expect("nodes");
        let paths: Vec<&str> = opts.cdi_device_nodes().iter().map(|n| n.path()).collect();
        assert_eq!(paths, ["/dev/fc-b", "/dev/dri/fc-a"]);
        assert!(format!("{opts:?}").contains("cdi_device_node_count: 2"));
    }

    /// GPU-2・CORE-6・SEC-5・#5562: `Rootless` の写像の中身（単一 ID か、devpts の gid 5 を含む範囲か）は、受理の結果にも拒否の結果にも
    /// 影響しない。
    #[cfg(target_os = "linux")]
    #[test]
    fn gpu2_5562_cdi_device_nodes_ignore_the_gid_map_contents() {
        use crate::exec::IdMapping;
        use crate::rootless::{IdMapSet, single_id_mapping};
        let range = |container_id, host_id, count| IdMapping {
            container_id,
            host_id,
            count,
        };
        let maps = [
            single_id_mapping(1000).expect("single"),
            single_id_mapping(2000).expect("another id"),
            IdMapSet::new(vec![range(0, 1000, 1), range(1, 100_000, 65_536)]).expect("range"),
        ];
        let set = |node: &str| {
            maps.each_ref().map(|map| {
                LaunchOptions::try_default()
                    .expect("default")
                    .with_cdi_device_nodes(
                        &[cdi_spec(node)],
                        crate::exec::DevptsGidSource::Rootless(map),
                    )
            })
        };
        let [single, other, range] = set("/dev/fc-a");
        assert_eq!(single.as_ref().expect("nodes").cdi_device_nodes().len(), 1);
        assert_eq!(single, other);
        assert_eq!(single, range);
        let [single, other, range] = set("/dev/null");
        assert!(single.is_err());
        assert_eq!(single, other);
        assert_eq!(single, range);
    }

    /// GPU-2・SEC-5: 要求の誤り（種別・`permissions`・既定の名前・bind の許可リストの宛先・重複・入れ子・件数）は `InvalidArgument` で、既定のまま残らない。
    #[cfg(target_os = "linux")]
    #[test]
    fn gpu2_sec5_cdi_device_nodes_reject_invalid_requests() {
        let block = crate::exec::CdiDeviceNodeSpec {
            kind: crate::exec::CdiNodeKind::Block,
            ..cdi_spec("/dev/fc-blk")
        };
        let read_only = crate::exec::CdiDeviceNodeSpec {
            permissions: Some("r"),
            ..cdi_spec("/dev/fc-ro")
        };
        let many: Vec<String> = (0..129).map(|i| format!("/dev/fc-{i}")).collect();
        let many: Vec<_> = many.iter().map(|p| cdi_spec(p)).collect();
        let cases: [(&str, Vec<crate::exec::CdiDeviceNodeSpec<'_>>); 7] = [
            ("block", vec![block]),
            ("read-only", vec![read_only]),
            ("reserved", vec![cdi_spec("/dev/null")]),
            // `mounts[]` の bind の許可リストの宛先（bind の段が覆う）。
            ("bind allowlist", vec![cdi_spec("/dev/termination-log")]),
            (
                "duplicate",
                vec![cdi_spec("/dev/fc-a"), cdi_spec("/dev/fc-a")],
            ),
            (
                "nested",
                vec![cdi_spec("/dev/fc-a"), cdi_spec("/dev/fc-a/b")],
            ),
            ("too many", many),
        ];
        for (name, nodes) in cases {
            let err =
                with_cdi(LaunchOptions::try_default().expect("default"), &nodes).expect_err(name);
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{name}");
            // A09: パスを含まない固定文言(CRI へ返しうる)。
            assert_eq!(err.message(), "invalid CDI device nodes", "{name}");
        }
    }

    /// GPU-2・SEC-5: launcher の spawn と食い違う `Rootful` の申告は `InvalidArgument`。ノードが無ければ申告を問わない。
    #[cfg(target_os = "linux")]
    #[test]
    fn gpu2_sec5_cdi_device_nodes_reject_rootful_declaration() {
        let rootful = crate::exec::DevptsGidSource::Rootful;
        let opts = LaunchOptions::try_default().expect("default");
        assert_eq!(
            opts.clone()
                .with_cdi_device_nodes(&[], rootful)
                .expect("empty"),
            opts
        );
        let err = opts
            .with_cdi_device_nodes(&[cdi_spec("/dev/fc-a")], rootful)
            .expect_err("rootful");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(err.message(), "invalid CDI device nodes");
    }

    /// GPU-2・CORE-5: ノードか中間ディレクトリを覆う tmpfs・注入ディレクトリ（同一・祖先・子孫）は `InvalidArgument`。
    /// 先頭の要素が違う宛先とは重ならない。
    #[cfg(target_os = "linux")]
    #[test]
    fn gpu2_core5_cdi_device_nodes_reject_overlap_with_tmpfs_and_inject() {
        let node = [cdi_spec("/dev/dri/card0")];
        for dest in ["/dev/dri", "/dev/dri/card0", "/dev/dri/by-path"] {
            let opts = LaunchOptions::new(
                set_of(&[DEV_SHM_PATH, dest]),
                InjectedFileSet::new(),
                LaunchIpcMode::Private,
            )
            .expect("opts");
            let err = with_cdi(opts, &node).expect_err(dest);
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{dest}");
            assert_eq!(err.message(), "invalid CDI device nodes", "{dest}");
        }
        let inject = LaunchOptions::new(
            set_of(&[DEV_SHM_PATH]),
            secret("/dev/dri/x/key", b"k"),
            LaunchIpcMode::Private,
        )
        .expect("inject");
        let err = with_cdi(inject, &node).expect_err("inject");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(err.message(), "invalid CDI device nodes");
        let apart = LaunchOptions::new(
            set_of(&[DEV_SHM_PATH, "/dev/drm"]),
            secret("/run/s/key", b"k"),
            LaunchIpcMode::Private,
        )
        .expect("apart");
        assert_eq!(
            with_cdi(apart, &node)
                .expect("apart")
                .cdi_device_nodes()
                .len(),
            1
        );
    }

    fn pod_shm_source() -> PodShmSource {
        PodShmSource::new("/proc/1234/ns/mnt".into(), 48, 2).expect("source")
    }

    /// CRI-2・CORE-3: pod の共有 `/dev/shm` の既定は `None`、`with_pod_shm` で往復し、`Debug` に出る。
    /// 暗黙の `/dev/shm` の規則（Landlock）は元の tmpfs 集合から導くため `All` のまま。
    #[test]
    fn cri2_4822_pod_shm_defaults_to_none_and_round_trips() {
        let opts = LaunchOptions::try_default().expect("default");
        assert_eq!(opts.pod_shm(), None);
        let opts = opts.with_pod_shm(pod_shm_source()).expect("pod shm");
        assert_eq!(opts.pod_shm(), Some(&pod_shm_source()));
        assert_eq!(
            opts.implicit_dev_mounts(),
            crate::dev_mounts::ImplicitDevMounts::All
        );
        assert!(format!("{opts:?}").contains("pod_shm: Some("));
    }

    /// CRI-2・CORE-3: pid namespace の TARGET の既定は `None`(`Debug` にも `pid_target: None` と出る)。
    /// 設定の往復は `PinnedPidTarget` を作れる実機前提の試験(supervisor_bin_real のシナリオ I)が担う。
    #[test]
    fn cri2_4819_pid_target_defaults_to_none() {
        let opts = LaunchOptions::try_default().expect("default");
        assert!(opts.pid_target().is_none());
        assert!(format!("{opts:?}").contains("pid_target: None"));
    }

    /// CRI-2・SEC-1: pod の共有 `/dev/shm` は既定の定義のまま、`Private` の IPC でだけ受ける。`--ipc=host`・
    /// `--shm-size`・`--tmpfs /dev/shm` 相当・配下の tmpfs は、固定文言の `InvalidArgument`。
    #[test]
    fn cri2_4822_pod_shm_rejects_conflicting_options() {
        let host = LaunchOptions::new(
            TmpfsMountSet::new(),
            InjectedFileSet::new(),
            LaunchIpcMode::Host,
        )
        .expect("host");
        let sized = {
            let mut t = TmpfsMountSet::new();
            t.push(
                TmpfsMountSpec::dev_shm(TmpfsSize::from_bytes(1 << 20).expect("size"))
                    .expect("shm"),
            )
            .expect("push");
            LaunchOptions::new(t, InjectedFileSet::new(), LaunchIpcMode::Private).expect("sized")
        };
        let nested = {
            let mut t = TmpfsMountSet::new();
            t.ensure_default_dev_shm().expect("default");
            t.push(TmpfsMountSpec::new("/dev/shm/sub", None).expect("sub"))
                .expect("push");
            LaunchOptions::new(t, InjectedFileSet::new(), LaunchIpcMode::Private).expect("nested")
        };
        let cases = [
            (
                host,
                "a pod shared /dev/shm cannot be combined with --ipc=host",
            ),
            (
                sized,
                "a pod shared /dev/shm cannot be combined with --shm-size or --tmpfs /dev/shm",
            ),
            (
                nested,
                "a tmpfs under /dev/shm cannot be combined with a pod shared /dev/shm",
            ),
        ];
        for (opts, message) in cases {
            let e = opts.with_pod_shm(pod_shm_source()).expect_err(message);
            assert_eq!(e.code(), ErrorCode::InvalidArgument);
            assert_eq!(e.message(), message);
        }
    }

    /// SUP-7・CRI-6: stdin の既定は `Null`、`with_stdin` で往復し、`Debug` に出る。
    #[test]
    fn sup7_cri6_4069_stdin_defaults_to_null_and_round_trips() {
        let opts = LaunchOptions::try_default().expect("default");
        assert_eq!(opts.stdin(), LaunchStdinMode::Null);
        let opts = opts.with_stdin(LaunchStdinMode::Pipe);
        assert_eq!(opts.stdin(), LaunchStdinMode::Pipe);
        assert!(format!("{opts:?}").contains("stdin: Pipe"));
    }

    fn set_of(dests: &[&str]) -> TmpfsMountSet {
        let mut set = TmpfsMountSet::new();
        for d in dests {
            set.push(TmpfsMountSpec::new(d, None).expect("spec"))
                .expect("push");
        }
        set
    }

    fn secret(dest: &str, bytes: &[u8]) -> InjectedFileSet {
        let mut set = InjectedFileSet::new();
        set.push(
            InjectedFileSpec::new(
                dest,
                InjectedContent::from_bytes(bytes.to_vec()).expect("content"),
                InjectedFileMode::new(0o444).expect("mode"),
            )
            .expect("spec"),
        )
        .expect("push");
        set
    }

    /// SUP-12・CORE-5: 既定値は `/dev/shm` 64 MiB 1 件・注入なし・Private・All。
    #[test]
    fn sup12_core5_launch_options_default_matches_current() {
        let o = LaunchOptions::try_default().expect("default");
        let mounts = o.tmpfs().mounts();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].destination.as_str(), "/dev/shm");
        assert_eq!(mounts[0].data_string(), "mode=1777,size=67108864");
        assert!(o.inject().is_empty());
        assert_eq!(o.ipc(), LaunchIpcMode::Private);
        assert_eq!(o.implicit_dev_mounts(), ImplicitDevMounts::All);
    }

    /// SUP-12: env の上書きは既存キーの位置を保ち、新しいキーは末尾へ足す。
    #[test]
    fn sup12_launch_options_env_merge() {
        let o = LaunchOptions::try_default()
            .expect("default")
            .with_env(vec!["A=2".into(), "B=3".into()])
            .expect("env");
        let base = vec!["PATH=/bin".to_owned(), "A=1".to_owned()];
        assert_eq!(o.merged_env(&base), vec!["PATH=/bin", "A=2", "B=3"]);
        assert_eq!(
            LaunchOptions::try_default().expect("d").merged_env(&base),
            base
        );
    }

    /// SUP-12: 不正な env の上書きは固定文言で拒否する(値を含めない)。
    #[test]
    fn sup12_launch_options_with_env_rejects_malformed() {
        for bad in ["NOEQ", "=v", "A=\0"] {
            let err = LaunchOptions::try_default()
                .expect("d")
                .with_env(vec![bad.to_owned()])
                .expect_err("rejected");
            assert_eq!(err.code(), ErrorCode::InvalidArgument);
            assert_eq!(err.message(), "an environment override is malformed");
        }
        let many = vec!["A=1".to_owned(); CONFIG_MAX_ENV + 1];
        let err = LaunchOptions::try_default()
            .expect("d")
            .with_env(many)
            .expect_err("rejected");
        assert_eq!(err.message(), "too many environment overrides");
    }

    /// GPU-2・SUP-12: CDI の env は `process.env` を上書きし、同じキーの `--env` がさらに上書きする(設定の順に依らない)。
    #[test]
    fn gpu2_cdi_env_is_overridden_by_user_env() {
        let base = vec!["PATH=/bin".to_owned(), "A=1".to_owned()];
        let cdi = vec!["A=cdi".to_owned(), "B=cdi".to_owned(), "C=cdi".to_owned()];
        let user = vec!["B=user".to_owned()];
        let d = || LaunchOptions::try_default().expect("d");
        let cdi_first = d()
            .with_cdi_env(cdi.clone())
            .unwrap()
            .with_env(user.clone())
            .unwrap();
        let user_first = d().with_env(user).unwrap().with_cdi_env(cdi).unwrap();
        let want = vec!["PATH=/bin", "A=cdi", "B=user", "C=cdi"];
        assert_eq!(cdi_first.merged_env(&base), want);
        assert_eq!(user_first.merged_env(&base), want);
        assert!(format!("{cdi_first:?}").contains("cdi_env_count: 3"));
    }

    /// GPU-2・A09: 不正な CDI の env は固定文言で拒否する(キー・値を含めない)。
    #[test]
    fn gpu2_with_cdi_env_rejects_malformed() {
        let many = vec!["A=1".to_owned(); CONFIG_MAX_ENV + 1];
        for bad in [
            vec!["NOEQ".to_owned()],
            vec!["=v".to_owned()],
            vec!["K=\0".to_owned()],
            many,
            vec![format!("K={}", "v".repeat(CONFIG_MAX_STRING_BYTES))],
        ] {
            let err = LaunchOptions::try_default()
                .expect("d")
                .with_cdi_env(bad)
                .expect_err("rejected");
            assert_eq!(err.code(), ErrorCode::InvalidArgument);
            assert_eq!(err.message(), "invalid CDI env");
        }
    }

    /// SUP-12: Host と /dev/shm の組み合わせは拒否する。
    #[test]
    fn sup12_launch_options_rejects_host_ipc_with_dev_shm() {
        let mut set = TmpfsMountSet::new();
        set.push(
            TmpfsMountSpec::dev_shm(TmpfsSize::from_bytes(1 << 20).expect("size")).expect("shm"),
        )
        .expect("push");
        let err = LaunchOptions::new(set, InjectedFileSet::new(), LaunchIpcMode::Host)
            .expect_err("rejected");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "a /dev/shm mount cannot be combined with --ipc=host"
        );
    }

    /// SUP-12: Private で /dev/shm が無い組み合わせは拒否する(Landlock の All と実マウントの食い違い防止)。
    #[test]
    fn sup12_launch_options_rejects_private_without_dev_shm() {
        let err = LaunchOptions::new(
            set_of(&["/run"]),
            InjectedFileSet::new(),
            LaunchIpcMode::Private,
        )
        .expect_err("rejected");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "a private IPC namespace requires a /dev/shm mount"
        );
    }

    /// SUP-12: 注入ディレクトリと tmpfs の重なりは拒否する。
    #[test]
    fn sup12_launch_options_rejects_inject_overlapping_tmpfs() {
        let err = LaunchOptions::new(
            set_of(&["/run"]),
            secret("/run/secrets/db", b"x"),
            LaunchIpcMode::Host,
        )
        .expect_err("rejected");
        assert_eq!(
            err.message(),
            "injected file directory overlaps a tmpfs mount"
        );
    }

    /// SEC-1・CORE-5: Host IPC と /dev/shm 配下(親が /dev/shm)の注入は拒否する(ホストの共有を隠すため)。
    #[test]
    fn sec1_launch_options_rejects_host_ipc_with_inject_under_dev_shm() {
        let err = LaunchOptions::new(
            set_of(&["/run"]),
            secret("/dev/shm/token", b"x"),
            LaunchIpcMode::Host,
        )
        .expect_err("rejected");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "an injected file under /dev/shm cannot be combined with --ipc=host"
        );
        // Private では /dev/shm の tmpfs と重なるため別の文言で拒否される。
        let err = LaunchOptions::new(
            set_of(&["/dev/shm"]),
            secret("/dev/shm/a/token", b"x"),
            LaunchIpcMode::Private,
        )
        .expect_err("rejected");
        assert_eq!(
            err.message(),
            "injected file directory overlaps a tmpfs mount"
        );
    }

    /// CORE-5: Host は WithoutShm、/dev/shm と /run が別なら注入は通る。
    #[test]
    fn core5_host_ipc_uses_without_shm() {
        let o = LaunchOptions::new(
            set_of(&["/run"]),
            secret("/etc/token", b"x"),
            LaunchIpcMode::Host,
        )
        .expect("options");
        assert_eq!(o.implicit_dev_mounts(), ImplicitDevMounts::WithoutShm);
        assert_eq!(o.inject().files().len(), 1);
    }

    /// SEC-1: Debug に env の値が出ない(件数だけ)。
    #[test]
    fn sec1_debug_does_not_leak_env_values() {
        let o = LaunchOptions::new(
            set_of(&["/run"]),
            secret("/etc/token", b"x"),
            LaunchIpcMode::Host,
        )
        .expect("options")
        .with_env(vec!["API_KEY=ENVSECRETVALUE".to_string()])
        .expect("env");
        let text = format!("{o:?}");
        assert!(!text.contains("ENVSECRETVALUE"), "{text}");
        assert!(!text.contains("API_KEY"), "{text}");
        assert!(text.contains("env_count: 1"), "{text}");
    }

    /// SEC-1: Debug に secret の内容が出ない。
    #[test]
    fn sec1_debug_does_not_leak_secret_content() {
        let o = LaunchOptions::new(
            set_of(&["/run"]),
            secret("/etc/token", b"TOPSECRETVALUE"),
            LaunchIpcMode::Host,
        )
        .expect("options");
        let text = format!("{o:?}");
        assert!(!text.contains("TOPSECRETVALUE"), "{text}");
        assert!(text.contains("<redacted 14 bytes>"), "{text}");
    }

    /// NET-12・A6: 既定では etc_files は空(launch の挙動を変えない)。
    #[test]
    fn net12_launch_options_default_has_no_etc_files() {
        assert!(
            LaunchOptions::try_default()
                .expect("default")
                .etc_files()
                .is_empty()
        );
    }

    /// NET-12: etc_files は指定どおり保持され、`/etc` の tmpfs・`/etc/hosts` の注入ディレクトリとの重なりは拒否する。
    #[test]
    fn net12_launch_options_etc_files_keeps_selection_and_rejects_overlap() {
        use crate::etc_files::{EtcFileKind, EtcFileSelection};
        let sel = EtcFileSelection::default().with(EtcFileKind::Hosts);
        let ok = LaunchOptions::try_default()
            .expect("default")
            .with_etc_files(sel)
            .expect("ok");
        assert_eq!(ok.etc_files().kinds(), vec![EtcFileKind::Hosts]);

        let mut tmpfs = set_of(&["/etc"]);
        tmpfs.ensure_default_dev_shm().expect("shm");
        let opts = LaunchOptions::new(tmpfs, InjectedFileSet::new(), LaunchIpcMode::Private)
            .expect("opts");
        let err = opts.with_etc_files(sel).expect_err("overlap");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }
}

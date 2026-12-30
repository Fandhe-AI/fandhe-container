//! コンテナ起動オプションの指定モデル（SUP-12・TASK-169・MS-9）。
//!
//! # 役割と呼び出し文脈
//!
//! `docker run` 相当のオプション群を検証済みの型として保持する入口。[`ContainerOptions::launch_options`] が core の `LaunchOptions` へ写す。
//!
//! - ulimit（TASK-169.1）は core の [`Rlimits`] へ変換して保持し、exec ステージの `prlimit(2)` が適用する。
//! - env（TASK-169.4）は [`env`](mod@env)。`--shm-size` / `--tmpfs`（TASK-169.2）は [`mounts`] で、[`ContainerOptions::tmpfs_set`] が tmpfs 仕様型へ変換する。
//! - label（TASK-169.5.1）は [`labels`] で state.json の `annotations` へ入る。secrets / configs（TASK-169.4.2）は [`secrets`]。
//!   [`ContainerOptions::injected_files`] が core の注入仕様型へ変換し、`exec::inject_files` が専用 tmpfs へ書いて read-only 化する。
//! - `--ipc`（TASK-169.3）は [`ipc`] の [`IpcMode`]。`--ipc=host` と `--shm-size` の併用は拒否する（TASK-169.5.2）。
//! - `--cap-drop` / `--cap-add`（CLI-1・SEC-1）は core の `parse_drop_list` / `resolve_add_drop` で検証済みの集合。`--read-only`（CLI-1・SUP-12）は狭める方向のみ。
//!   `--init`（SUP-8）は core の `LaunchOptions::with_init` へ写し、PID 1 を自前の最小 init にする。
//! - `--network` / `--add-host` / `--dns`（NET-6・NET-12）は [`network`]。net で再検証し、add-host / dns は start の手順 4b で生成して bind する。
//! - healthcheck の定義（SUP-4・TASK-161）は文書の kind `health-*`。supervisor の入口が `HealthWiring` を組む。CLI の書き手は後続。
//!
//! 結線: `launch_options` → `ProductionStartDeps::with_container_options` → core の `ProductionLauncherBuilder::launch_options`。
//! CLI の `create` は [`document`] の形で状態ルート配下の 0600 のファイル（[`store`]）へ書き、supervisor の `start` が読む。
//! `state.json` の launch 時 rlimit（TASK-169 追補）は未指定の種別を `exec::launch_rlimits_from_self` で埋めた全 16 種で、
//! launcher は同じ集合を `StagePipeline::with_rlimits`（fork 後・capability 削減の前。Linux 限定）と `CreateStateRequest::with_rlimits` へ渡す。
//!
//! 未結線（REPAIR-3）: secrets / configs は CLI のフラグも文書の kind も無い。ホストのパスを特権の supervisor が読むと confused deputy に
//! なりうるため、fd の所有者照合か非特権のままの受け渡しという別の設計が要る（後続）。stack（TOML）の `up`（TASK-155）は env・env ファイル・
//! label・cap-drop・cap-add（`Service::create_option_args`）と ulimit・shm-size・tmpfs を create の引数列へ写す。`--ipc`・`--read-only` は stack のスキーマに無い。
//!
//! 外部入力: `--ulimit` 文字列は長さ上限・形式・数値・種別名を検証してから型へ写す。
//! エラーメッセージは固定の英語文言で、入力値は含めない。
//! OS 非依存で、3 OS でビルド・テストする。

pub mod document;
pub mod env;
pub mod etc_files;
pub mod ipc;
pub mod labels;
pub mod mounts;
pub mod network;
pub mod network_definition;
pub mod pasta;
pub mod secrets;
pub mod store;

pub use ipc::IpcMode;
pub use labels::{Label, Labels};
pub use mounts::{DEFAULT_SHM_SIZE_BYTES, MountOptions, ShmSize, TmpfsOption};
pub use network::{NetworkOptions, NetworkSelection};
pub use secrets::{InjectedFileOption, InjectedFileOptions, InjectedKind, InjectedSource};

use self::env::EnvSet;
use crate::healthcheck::HealthcheckDefinition;
use fandhe_container_core::capabilities::CapabilitySet;
use fandhe_container_core::dev_mounts::ImplicitDevMounts;
use fandhe_container_core::injected_files::InjectedFileSet;
use fandhe_container_core::oci_runtime::{LaunchIpcMode, LaunchOptions};
use fandhe_container_core::rlimits::{RLIMIT_INFINITY, Rlimit, RlimitKind, Rlimits};
use fandhe_container_core::tmpfs::TmpfsMountSet;
use fandhe_container_core::traits::types::{ErrorCode, TraitError};
use fandhe_container_net::pasta::binary::PastaBinary;

/// `--ulimit` 1 件の最大バイト数（最長の名前 `sigpending` と u64 の 2 値に十分な余裕を持たせた上限）。
const ULIMIT_MAX_LEN: usize = 64;

/// `--ulimit <name>=<soft>[:<hard>]` の解釈結果（検証済み）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ulimit {
    rlimit: Rlimit,
}

impl Ulimit {
    /// Docker 形式の指定を解釈する。
    ///
    /// - name は Docker の小文字名（`nofile`・`nproc`・`core`・`as` 等の 16 種）
    /// - hard を省略すると soft と同値、`-1` は無制限
    /// - 形式不正・未知名・数値不正・`soft > hard` は `InvalidArgument`
    pub fn parse(input: &str) -> Result<Self, TraitError> {
        if input.len() > ULIMIT_MAX_LEN {
            return Err(invalid("ulimit value is too long"));
        }
        let (name, limits) = input
            .split_once('=')
            .ok_or_else(|| invalid("ulimit must be <name>=<soft>[:<hard>]"))?;
        let kind = kind_from_docker_name(name)?;
        let (soft, hard) = match limits.split_once(':') {
            Some((s, h)) => (parse_value(s)?, parse_value(h)?),
            None => {
                let v = parse_value(limits)?;
                (v, v)
            }
        };
        Ok(Self {
            rlimit: Rlimit::new(kind, soft, hard)?,
        })
    }

    /// 解釈済みの rlimit。
    pub fn rlimit(&self) -> Rlimit {
        self.rlimit
    }
}

/// コンテナ起動オプション（現状は ulimit・`--ipc`・env・label・`--shm-size` / `--tmpfs`・secrets / configs。後続 issue が拡張する）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ContainerOptions {
    rlimits: Rlimits,
    ipc: IpcMode,
    env: EnvSet,
    labels: Labels,
    mounts: MountOptions,
    injected: InjectedFileOptions,
    /// `--cap-drop` で除く capability(狭める方向のみ。CLI-1・SEC-1)。
    cap_drop: CapabilitySet,
    /// `--cap-add` で戻す capability(既定の部分集合。drop の後に config.json の集合の中でだけ戻す)。
    cap_add: CapabilitySet,
    /// `--read-only`(true なら `root.readonly` を実効的に true にする。狭める方向のみ。CLI-1・SUP-12)。
    read_only: bool,
    /// `--init`(true なら PID 1 を自前の最小 init にする。SUP-8)。
    init: bool,
    /// `--network`・`--add-host`・`--dns`(net で再検証済み。NET-6・NET-12)。
    network: NetworkOptions,
    /// 起動時の再検証を通した pasta のバイナリ(`pasta` の記録があるときだけ。exec に使えるのはこれだけ。NET-9)。
    pasta: Option<PastaBinary>,
    /// healthcheck の定義(検証済み。無ければ周期実行を起動しない。SUP-4・TASK-161)。
    healthcheck: Option<HealthcheckDefinition>,
    /// CDI の完全修飾名(形だけ検証済み。start が gpu で解決する。GPU-2・#2774)。
    cdi_devices: Vec<String>,
    /// create の時点で解決した CDI の env。
    cdi_env: CdiEnv,
}

/// create の時点で解決した CDI の env(`KEY=VALUE`。`Debug` は件数だけを出す)。
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CdiEnv(Vec<String>);

impl CdiEnv {
    /// 検証済みの `KEY=VALUE` の列から作る(検証は文書の `with_cdi`)。
    pub fn new(entries: Vec<String>) -> Self {
        Self(entries)
    }

    /// `KEY=VALUE` の列(記録した順)。
    pub fn entries(&self) -> &[String] {
        &self.0
    }
}

impl std::fmt::Debug for CdiEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CdiEnv")
            .field("count", &self.0.len())
            .finish()
    }
}

impl ContainerOptions {
    /// 何も指定しない既定のオプション。
    pub fn new() -> Self {
        Self::default()
    }

    /// ulimit の一覧を設定する。同じ種別の重複は `InvalidArgument`。
    pub fn with_ulimits(mut self, ulimits: Vec<Ulimit>) -> Result<Self, TraitError> {
        self.rlimits = Rlimits::new(ulimits.into_iter().map(|u| u.rlimit()).collect())?;
        Ok(self)
    }

    /// `--cap-drop` の集合を設定する(CLI-1・SEC-1)。名前の検証・正規化は core の
    /// `parse_drop_list` が済ませた集合を受ける。
    #[must_use]
    pub fn with_cap_drop(mut self, drop: CapabilitySet) -> Self {
        self.cap_drop = drop;
        self
    }

    /// `--cap-add` の集合を設定する(CLI-1・SEC-1)。drop との組の検証は core の `resolve_add_drop` が
    /// 済ませた集合を受ける(文書の復号が行う)。
    #[must_use]
    pub fn with_cap_add(mut self, add: CapabilitySet) -> Self {
        self.cap_add = add;
        self
    }

    /// `--read-only` を設定する(CLI-1・SUP-12)。false は「指定なし」(config の値に従う)で、
    /// `readonly:true` の config を書き込み可能に戻す経路は無い。
    #[must_use]
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// `--init` を設定する(SUP-8)。false は「指定なし」(PID 1 はエントリポイントのまま)。
    #[must_use]
    pub fn with_init(mut self, init: bool) -> Self {
        self.init = init;
        self
    }

    /// `--init` が指定されたか。
    pub fn init(&self) -> bool {
        self.init
    }

    /// `--network`・`--add-host`・`--dns` の検証済みの組を設定する(NET-6・NET-12)。
    #[must_use]
    pub fn with_network(mut self, network: NetworkOptions) -> Self {
        self.network = network;
        self
    }

    /// `--network`・`--add-host`・`--dns` の検証済みの組。
    pub fn network(&self) -> &NetworkOptions {
        &self.network
    }

    /// 起動時の再検証(`reverify_recorded_pasta`)を通した pasta のバイナリを持たせる(NET-9)。
    #[must_use]
    pub fn with_pasta_binary(mut self, binary: PastaBinary) -> Self {
        self.pasta = Some(binary);
        self
    }

    /// 再検証済みの pasta のバイナリ(記録が無ければ `None`)。
    pub fn pasta_binary(&self) -> Option<&PastaBinary> {
        self.pasta.as_ref()
    }

    /// healthcheck の定義を持たせる(SUP-4・TASK-161)。supervisor の入口が周期実行の配線に使う。
    #[must_use]
    pub fn with_healthcheck(mut self, definition: HealthcheckDefinition) -> Self {
        self.healthcheck = Some(definition);
        self
    }

    /// CDI の完全修飾名と、create の時点で解決した CDI の env を持たせる(GPU-2・#2774)。
    #[must_use]
    pub fn with_cdi(mut self, devices: Vec<String>, env: CdiEnv) -> Self {
        self.cdi_devices = devices;
        self.cdi_env = env;
        self
    }

    /// CDI の完全修飾名(無ければ空)。
    pub fn cdi_devices(&self) -> &[String] {
        &self.cdi_devices
    }

    /// create の時点で解決した CDI の env。
    pub fn cdi_env(&self) -> &CdiEnv {
        &self.cdi_env
    }

    /// healthcheck の定義(無ければ `None`。周期実行は起動せず `health` も書かない)。
    pub fn healthcheck(&self) -> Option<&HealthcheckDefinition> {
        self.healthcheck.as_ref()
    }

    /// `--read-only` が指定されたか。
    pub fn read_only(&self) -> bool {
        self.read_only
    }

    /// `--cap-drop` の集合。
    pub fn cap_drop(&self) -> CapabilitySet {
        self.cap_drop
    }

    /// `--cap-add` の集合。
    pub fn cap_add(&self) -> CapabilitySet {
        self.cap_add
    }

    /// `--ipc` の指定を設定する（SUP-12・TASK-169.3。未指定は `Private`）。
    pub fn with_ipc_mode(mut self, mode: IpcMode) -> Self {
        self.ipc = mode;
        self
    }

    /// `--ipc` の指定。Linux では `IpcMode::apply_to` で分離する namespace 集合へ反映する。
    pub fn ipc_mode(&self) -> IpcMode {
        self.ipc
    }

    /// 統合済みの env を設定する（`EnvSet::resolve` の結果。SUP-12・TASK-169.4）。
    pub fn with_env(mut self, env: EnvSet) -> Self {
        self.env = env;
        self
    }

    /// `exec::Entrypoint::new` の `env` へ渡す元（`EnvSet::to_env_strings`）。
    pub fn env(&self) -> &EnvSet {
        &self.env
    }

    /// 統合済みの label を設定する（`Labels::resolve` の結果。SUP-12・TASK-169.5.1）。
    pub fn with_labels(mut self, labels: Labels) -> Self {
        self.labels = labels;
        self
    }

    /// label。`labels().annotations()` を `CreateStateRequest::with_annotations` へ渡すと state.json に反映される。
    pub fn labels(&self) -> &Labels {
        &self.labels
    }

    /// `--shm-size` / `--tmpfs` を設定する（SUP-12・TASK-169.2／TASK-169.5.2）。
    pub fn with_mounts(mut self, mounts: MountOptions) -> Self {
        self.mounts = mounts;
        self
    }

    /// 保持している `--shm-size` / `--tmpfs` の指定そのもの。
    pub fn mounts(&self) -> &MountOptions {
        &self.mounts
    }

    /// core の `exec::mount_tmpfs` へ渡す tmpfs 集合へ変換する。
    ///
    /// `--ipc=host` と `--shm-size`、および `--ipc=host` と `--tmpfs /dev/shm` の同時指定は拒否する
    /// （SUP-12・TASK-169.5.2）。host IPC ではホストの `/dev/shm` を共有するはずで、コンテナ専用の
    /// `/dev/shm` サイズ指定を黙って無視したり専用 tmpfs で覆ったりすると、指定した IPC モードと実際の共有状態が食い違うため（fail-closed）。
    /// 検証は消費時点で行い、builder の呼び出し順で迂回できないようにする。
    /// `--ipc=host` 以外では `/dev/shm` の指定が無くても既定 64 MiB の `/dev/shm` を含む。
    pub fn tmpfs_set(&self) -> Result<TmpfsMountSet, TraitError> {
        self.mounts.to_tmpfs_set(self.ipc)
    }

    /// Landlock のルールに含める暗黙の `/dev` 系マウントを、実際に載せる tmpfs 集合（[`Self::tmpfs_set`]）から
    /// 選ぶ（CORE-5・SUP-12）。`--ipc=host` では `/dev/shm` を載せないため
    /// `ImplicitDevMounts::WithoutShm` になり、適用時に無い `/dev/shm` のルールで起動を拒否しない。
    /// `tmpfs_set` と同じ検証を通し、同じ指定の矛盾はここでも拒否する。本番 launcher は
    /// [`Self::launch_options`] 経由で受け取った tmpfs 集合から core 側で同じ規則（`ImplicitDevMounts::for_tmpfs_set`）
    /// で導くため、この関数は launcher からは呼ばれない（検証と試験用の観測口）。
    pub fn implicit_dev_mounts(&self) -> Result<ImplicitDevMounts, TraitError> {
        Ok(ImplicitDevMounts::for_tmpfs_set(&self.tmpfs_set()?))
    }

    /// secrets / configs を設定する（SUP-12・TASK-169.4.2）。
    pub fn with_injected_files(mut self, injected: InjectedFileOptions) -> Self {
        self.injected = injected;
        self
    }

    /// 保持している secrets / configs の指定そのもの。
    pub fn injected(&self) -> &InjectedFileOptions {
        &self.injected
    }

    /// core の `exec::inject_files` へ渡す注入ファイル集合へ変換する（SUP-12・TASK-169.4.2）。
    ///
    /// ホスト上のファイルはこの呼び出しで読む。注入ディレクトリが `--tmpfs` / `--shm-size` の tmpfs と
    /// 同一・祖先・子孫になる指定は拒否する（どちらかが他方を覆い隠すため。fail-closed）。検証は消費時点で
    /// 行い、builder の呼び出し順で迂回できないようにする。
    pub fn injected_files(&self) -> Result<InjectedFileSet, TraitError> {
        let set = self.injected.to_file_set()?;
        set.check_against_tmpfs(&self.tmpfs_set()?)?;
        Ok(set)
    }

    /// 本番 launcher（core の `ProductionLauncherBuilder::launch_options`）へ渡す起動オプションへ変換する
    /// （SUP-12・CORE-5・SEC-1）。
    ///
    /// tmpfs 集合（`--ipc=host` 以外は `/dev/shm` を含む）・注入ファイル集合・IPC の扱いを 1 回の検証で作る。
    /// ホスト上の secrets / configs のファイルはこの呼び出しで読むため、呼び出し元（start の `build_launcher`）は
    /// fork 前の単一スレッドで呼ぶ。`Shareable` は join 側が未実装のため `Private` と同じ扱い（`ipc` モジュール）。
    /// 矛盾した指定（`--ipc=host` と `--shm-size` 等）は `InvalidArgument` で拒否する。
    ///
    /// `network` は core の `LaunchNetworkMode` へ写して渡す(指定なしは `FromConfig`。NET-6)。
    /// `add-host`・`dns` が生む `/etc/hosts`・`/etc/resolv.conf` は `with_etc_files` で bind 対象にする
    /// (生成は start の手順 4b。NET-12・D9)。
    pub fn launch_options(&self) -> Result<LaunchOptions, TraitError> {
        let network_mode = self.network.launch_network_mode()?;
        let ipc = if self.ipc.shares_host_namespace() {
            LaunchIpcMode::Host
        } else {
            LaunchIpcMode::Private
        };
        // ulimit は種別ごとの指定値(launcher が 16 種へ補完)、env は `process.env` への上書き。core は再検証する。
        let options = LaunchOptions::new(self.tmpfs_set()?, self.injected_files()?, ipc)?
            .with_rlimits(self.rlimits.clone())
            .with_env(self.env.to_env_strings())?
            .with_capability_drop(self.cap_drop)
            .with_capability_add(self.cap_add)
            .with_root_readonly(self.read_only)
            .with_init(self.init)
            .with_network(network_mode)
            .with_etc_files(self.network.etc_file_selection())?;
        // bridge の参加先は起動のたびに変わるので、予約の後に固定する（NET-1・D12）。
        Ok(if self.network.is_bridge() {
            options.with_deferred_netns_join()
        } else {
            options
        })
    }

    /// core の `StagePipeline::with_rlimits` へ渡す集合。
    pub fn rlimits(&self) -> &Rlimits {
        &self.rlimits
    }
}

fn kind_from_docker_name(name: &str) -> Result<RlimitKind, TraitError> {
    let kind = match name {
        "core" => RlimitKind::Core,
        "cpu" => RlimitKind::Cpu,
        "data" => RlimitKind::Data,
        "fsize" => RlimitKind::Fsize,
        "locks" => RlimitKind::Locks,
        "memlock" => RlimitKind::Memlock,
        "msgqueue" => RlimitKind::Msgqueue,
        "nice" => RlimitKind::Nice,
        "nofile" => RlimitKind::Nofile,
        "nproc" => RlimitKind::Nproc,
        "rss" => RlimitKind::Rss,
        "rtprio" => RlimitKind::Rtprio,
        "rttime" => RlimitKind::Rttime,
        "sigpending" => RlimitKind::Sigpending,
        "stack" => RlimitKind::Stack,
        "as" => RlimitKind::As,
        _ => return Err(invalid("unknown ulimit name")),
    };
    Ok(kind)
}

/// 10 進の非負整数、または `-1`（無制限）。
fn parse_value(s: &str) -> Result<u64, TraitError> {
    if s == "-1" {
        return Ok(RLIMIT_INFINITY);
    }
    // `u64::from_str` は先頭の `+` を許すため、数字だけで構成されることを先に確認する。
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("ulimit value must be a non-negative integer or -1"));
    }
    s.parse::<u64>()
        .map_err(|_| invalid("ulimit value is out of range"))
}

fn invalid(msg: &'static str) -> TraitError {
    TraitError::new(ErrorCode::InvalidArgument, msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(s: &str) -> (RlimitKind, u64, u64) {
        let r = Ulimit::parse(s).unwrap().rlimit();
        (r.kind(), r.soft(), r.hard())
    }

    /// SUP-12・TASK-169.1: soft:hard 指定・hard 省略・無制限を具体値で照合する。
    #[test]
    fn sup12_parse_valid_forms() {
        assert_eq!(parsed("nofile=1024:2048"), (RlimitKind::Nofile, 1024, 2048));
        assert_eq!(parsed("nproc=512"), (RlimitKind::Nproc, 512, 512));
        assert_eq!(parsed("core=-1"), (RlimitKind::Core, u64::MAX, u64::MAX));
        assert_eq!(parsed("as=0:-1"), (RlimitKind::As, 0, u64::MAX));
        assert_eq!(parsed("nofile=5:5"), (RlimitKind::Nofile, 5, 5));
    }

    /// SUP-12・TASK-169.1: Docker の 16 種の名前がすべて解釈できる。
    #[test]
    fn sup12_parse_all_docker_names() {
        let names = [
            ("core", RlimitKind::Core),
            ("cpu", RlimitKind::Cpu),
            ("data", RlimitKind::Data),
            ("fsize", RlimitKind::Fsize),
            ("locks", RlimitKind::Locks),
            ("memlock", RlimitKind::Memlock),
            ("msgqueue", RlimitKind::Msgqueue),
            ("nice", RlimitKind::Nice),
            ("nofile", RlimitKind::Nofile),
            ("nproc", RlimitKind::Nproc),
            ("rss", RlimitKind::Rss),
            ("rtprio", RlimitKind::Rtprio),
            ("rttime", RlimitKind::Rttime),
            ("sigpending", RlimitKind::Sigpending),
            ("stack", RlimitKind::Stack),
            ("as", RlimitKind::As),
        ];
        for (n, k) in names {
            assert_eq!(parsed(&format!("{n}=1")), (k, 1, 1), "{n}");
        }
    }

    /// SUP-12・TASK-169.1: 不正な指定は InvalidArgument で拒否する。
    #[test]
    fn sup12_parse_rejects_invalid() {
        let long = format!("nofile={}", "1".repeat(100));
        for bad in [
            "nofile=2048:1024",
            "bogus=1",
            "nofile=",
            "nofile=1:2:3",
            "=1",
            "nofile=abc",
            "nofile",
            "nofile=+1",
            "nofile=-2",
            "nofile=1:",
            "nofile=:1",
            "nofile=99999999999999999999",
            "NOFILE=1",
            "",
            long.as_str(),
        ] {
            let e = Ulimit::parse(bad).unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{bad:?}");
        }
    }

    /// SUP-12・TASK-169.1: ContainerOptions は指定順に rlimits を持ち、重複種別を拒否する。
    #[test]
    fn sup12_options_collects_ulimits_and_rejects_duplicates() {
        let opts = ContainerOptions::new()
            .with_ulimits(vec![
                Ulimit::parse("nofile=1024:2048").unwrap(),
                Ulimit::parse("core=0").unwrap(),
            ])
            .unwrap();
        let got: Vec<_> = opts
            .rlimits()
            .iter()
            .map(|r| (r.kind(), r.soft(), r.hard()))
            .collect();
        assert_eq!(
            got,
            [(RlimitKind::Nofile, 1024, 2048), (RlimitKind::Core, 0, 0)]
        );
        assert!(ContainerOptions::new().rlimits().is_empty());
        assert!(ContainerOptions::new().labels().is_empty());
        assert_eq!(ContainerOptions::new().ipc_mode(), IpcMode::Private);
        assert_eq!(
            ContainerOptions::new()
                .with_ipc_mode(IpcMode::Host)
                .ipc_mode(),
            IpcMode::Host
        );
        let e = ContainerOptions::new()
            .with_ulimits(vec![
                Ulimit::parse("nofile=1").unwrap(),
                Ulimit::parse("nofile=2").unwrap(),
            ])
            .unwrap_err();
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
    }

    /// SUP-12・TASK-169.5.1: with_labels で指定した label が labels() から具体値で読める。
    #[test]
    fn sup12_options_holds_labels() {
        let labels = Labels::resolve(vec![
            Label::parse("app=web").unwrap(),
            Label::parse("tier").unwrap(),
        ])
        .unwrap();
        let opts = ContainerOptions::new().with_labels(labels);
        assert_eq!(
            opts.labels().iter().collect::<Vec<_>>(),
            [("app", "web"), ("tier", "")]
        );
    }

    /// SUP-12・TASK-169.4.2: secrets / configs は core の注入仕様へ変換され、tmpfs との重なりは順序によらず拒否する。
    #[test]
    fn sup12_task169_4_2_injected_files_conflict_with_tmpfs() {
        let secret = InjectedFileOption::new(
            InjectedKind::Secret,
            "db",
            InjectedSource::Inline(
                fandhe_container_core::injected_files::InjectedContent::from_bytes(b"x".to_vec())
                    .unwrap(),
            ),
        )
        .unwrap();
        let injected = InjectedFileOptions::default()
            .with_secrets(vec![secret])
            .unwrap();
        let ok = ContainerOptions::new()
            .with_injected_files(injected.clone())
            .with_mounts(MountOptions::default().with_shm_size(ShmSize::parse("64m").unwrap()));
        assert_eq!(ok.injected_files().unwrap().files().len(), 1);
        assert!(ContainerOptions::new().injected_files().unwrap().is_empty());
        let tmpfs_run = MountOptions::default()
            .with_tmpfs(TmpfsOption::parse("/run").unwrap())
            .unwrap();
        let clash = ContainerOptions::new()
            .with_mounts(tmpfs_run)
            .with_injected_files(injected);
        assert_eq!(
            clash.injected_files().unwrap_err().message(),
            "injected file directory overlaps a tmpfs mount"
        );
    }

    /// CORE-5・SUP-12: Landlock の暗黙の `/dev` 系は、`--ipc=host`（`/dev/shm` を載せない）
    /// では `WithoutShm`、それ以外（既定 64 MiB の `/dev/shm` が載る）では `All`。`tmpfs_set` と同じ矛盾は拒否する。
    #[test]
    fn core5_sup12_implicit_dev_mounts_follow_ipc_mode() {
        assert_eq!(
            ContainerOptions::new()
                .with_ipc_mode(IpcMode::Host)
                .implicit_dev_mounts()
                .unwrap(),
            ImplicitDevMounts::WithoutShm
        );
        for m in [IpcMode::Private, IpcMode::Shareable] {
            assert_eq!(
                ContainerOptions::new()
                    .with_ipc_mode(m)
                    .implicit_dev_mounts()
                    .unwrap(),
                ImplicitDevMounts::All
            );
        }
        let e = ContainerOptions::new()
            .with_ipc_mode(IpcMode::Host)
            .with_mounts(MountOptions::default().with_shm_size(ShmSize::parse("64m").unwrap()))
            .implicit_dev_mounts()
            .unwrap_err();
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert_eq!(e.message(), "--shm-size cannot be combined with --ipc=host");
    }

    /// SUP-12・TASK-169.5.2: Host と --shm-size の併用は順序によらず拒否し、他の組み合わせは許可する。
    #[test]
    fn sup12_task169_5_2_ipc_host_shm_size_rejected() {
        let shm = || MountOptions::default().with_shm_size(ShmSize::parse("64m").unwrap());
        let a = ContainerOptions::new()
            .with_ipc_mode(IpcMode::Host)
            .with_mounts(shm());
        let b = ContainerOptions::new()
            .with_mounts(shm())
            .with_ipc_mode(IpcMode::Host);
        for o in [a, b] {
            let e = o.tmpfs_set().unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument);
        }
        for m in [IpcMode::Private, IpcMode::Shareable] {
            let set = ContainerOptions::new()
                .with_ipc_mode(m)
                .with_mounts(shm())
                .tmpfs_set()
                .unwrap();
            assert_eq!(set.mounts().len(), 1);
        }
        // 指定が無くても Private（既定）は既定の `/dev/shm` ちょうど 1 件。
        let default_set = ContainerOptions::new().tmpfs_set().unwrap();
        assert_eq!(default_set.mounts().len(), 1);
        assert_eq!(default_set.mounts()[0].destination.as_str(), "/dev/shm");
        assert_eq!(
            default_set.mounts()[0].data_string(),
            "mode=1777,size=67108864"
        );
        assert!(ContainerOptions::new().mounts().tmpfs().is_empty());
    }

    /// SUP-12・CORE-5: 既定の指定は core の既定の起動オプションと等しい。
    #[test]
    fn sup12_launch_options_default_equals_core_default() {
        let got = ContainerOptions::new().launch_options().expect("options");
        let want = LaunchOptions::try_default().expect("default");
        assert_eq!(got, want);
    }

    /// NET-12: add-host / dns は `etc_files()` の選択として `LaunchOptions` へ届く。
    #[test]
    fn net12_launch_options_carries_etc_files() {
        use fandhe_container_core::etc_files::EtcFileKind;
        let with = |hosts: &[&str], dns: &[&str]| {
            let h: Vec<String> = hosts.iter().map(|s| (*s).to_owned()).collect();
            let d: Vec<String> = dns.iter().map(|s| (*s).to_owned()).collect();
            ContainerOptions::new()
                .with_network(NetworkOptions::parse(Some("host"), &h, &d, &[]).expect("parse"))
        };
        let o = with(&["web:192.0.2.1"], &[])
            .launch_options()
            .expect("hosts");
        assert_eq!(o.etc_files().kinds(), vec![EtcFileKind::Hosts]);
        let o = with(&[], &["8.8.8.8"]).launch_options().expect("dns");
        assert_eq!(o.etc_files().kinds(), vec![EtcFileKind::ResolvConf]);
        assert!(
            with(&[], &[])
                .launch_options()
                .expect("none")
                .etc_files()
                .is_empty()
        );
    }

    /// NET-1・CORE-2: bridge の構成だけが、参加先を予約の後で渡す指定（`JoinPinned`）になる。
    #[cfg(target_os = "linux")]
    #[test]
    fn net1_3074_launch_options_defers_the_netns_only_for_bridge() {
        use fandhe_container_core::oci_runtime::LaunchNetworkMode;
        let named = NetworkOptions::parse(Some("web"), &[], &[], &[]).expect("parse");
        let mode = |network| {
            let options = ContainerOptions::new().with_network(network);
            let options = options.launch_options().expect("options");
            (options.network(), options.netns_join_deferred())
        };
        assert_eq!(mode(named.clone()), (LaunchNetworkMode::Attachable, false));
        let bridge = named.with_bridge().expect("bridge");
        assert_eq!(mode(bridge), (LaunchNetworkMode::JoinPinned, true));
    }

    /// SUP-12・SEC-1: `--ipc=host` は IPC を共有し、`/dev/shm` を載せない。`shareable` は `Private` に写る。
    #[test]
    fn sup12_launch_options_maps_ipc_modes() {
        let host = ContainerOptions::new().with_ipc_mode(IpcMode::Host);
        let o = host.launch_options().expect("host");
        assert_eq!(o.ipc(), LaunchIpcMode::Host);
        assert!(o.tmpfs().mounts().is_empty());
        assert_eq!(o.implicit_dev_mounts(), ImplicitDevMounts::WithoutShm);
        let shareable = ContainerOptions::new().with_ipc_mode(IpcMode::Shareable);
        let o = shareable.launch_options().expect("shareable");
        assert_eq!(o.ipc(), LaunchIpcMode::Private);
        assert_eq!(o.implicit_dev_mounts(), ImplicitDevMounts::All);
    }

    /// SUP-12・CLI-1: ulimit と env は `LaunchOptions` へ具体値で届く(ulimit は指定した種別だけ)。
    #[test]
    fn sup12_launch_options_carries_ulimit_and_env() {
        let vars = vec![
            env::EnvVar::parse("A=1").expect("var"),
            env::EnvVar::parse("B=2").expect("var"),
        ];
        let o = ContainerOptions::new()
            .with_ulimits(vec![Ulimit::parse("nofile=1024:2048").expect("ulimit")])
            .expect("ulimits")
            .with_env(EnvSet::resolve(&[], &[], &vars).expect("env"))
            .launch_options()
            .expect("options");
        let limits: Vec<_> = o
            .rlimits()
            .iter()
            .map(|r| (r.kind(), r.soft(), r.hard()))
            .collect();
        assert_eq!(limits, vec![(RlimitKind::Nofile, 1024, 2048)]);
        assert_eq!(o.merged_env(&["A=0".to_owned()]), vec!["A=1", "B=2"]);
    }

    /// SUP-12: `--shm-size 128m` は `/dev/shm` の size=134217728 になる。
    #[test]
    fn sup12_launch_options_applies_shm_size() {
        let mounts = MountOptions::default().with_shm_size(ShmSize::parse("128m").expect("size"));
        let o = ContainerOptions::new()
            .with_mounts(mounts)
            .launch_options()
            .expect("options");
        let shm = o.tmpfs().mounts().first().expect("shm");
        assert_eq!(shm.destination.as_str(), "/dev/shm");
        assert_eq!(shm.data_string(), "mode=1777,size=134217728");
    }

    /// SUP-12: `--ipc=host` と `--shm-size` の併用は固定文言で拒否する。
    #[test]
    fn sup12_launch_options_rejects_host_ipc_with_shm_size() {
        let mounts = MountOptions::default().with_shm_size(ShmSize::parse("64m").expect("size"));
        let err = ContainerOptions::new()
            .with_ipc_mode(IpcMode::Host)
            .with_mounts(mounts)
            .launch_options()
            .expect_err("rejected");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }
}

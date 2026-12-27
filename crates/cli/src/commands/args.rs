//! `create` / `start` / `stop` / `kill` / `delete` / `list` / `logs` / `exec` / `inspect` / `state` / `image` / `system` の argv 解析（TASK-79.2.1・TASK-79.2.2・TASK-79.3・CLI-1・MS-6）。
//!
//! `commands::run` が先頭のグローバルオプション（`--root`・`--plugin-path-search`・`--pasta-path`・`--pasta-path-search`。順不同）とサブコマンド名の後ろを渡して呼ぶ純粋関数群。
//! ファイルシステムにも環境にも触れず、値の意味検証（絶対パス・ID の文字種）は core の型
//! （`ContainerId`・`CreateRequest`・`StateRoot`）に委ねる（検査の二重実装を避ける。SEC-1）。
//! 構文は runc 互換: `fandhe-container [--root <dir>] create [--image-root <dir> --image <sha256:digest|name[:tag]> [--unpack|--rootfs-overlay]] --bundle <dir> <id>` / `... start [--audit-policy <best-effort|strict>] <id>` / `... stop [--signal <名前|番号>] [--timeout <秒>] <id>` / `... kill <id> [<signal>]` / `... inspect <id>` / `... state <id>` / `... delete [--force] [--image-root <dir>] <id>` / `... list` / `... logs [--follow] [--tail <N>] [--stream <stdout|stderr>] [--escape] <id>`。
//! `exec`（SUP-6・#2626）は `... exec [-i|--interactive] [-t|--tty] [--env KEY=VALUE]... [--env-file <path>]... [--cwd <絶対パス>] [--user <ユーザー>[:<グループ>]] [--timeout <秒>] <id> <path> [<arg>...]`（オプションは `<id>` の前だけ）。
//! イメージ管理（#2221）は `image ls [--image-root <dir>]` / `image rm [--force] [--image-root <dir>] <ref>` / `image tag [--image-root <dir>] <source> <target>` / `image prune [--image-root <dir>]`（#2384）/ `system df [--image-root <dir>]` / `system state-root`（`--image-root` は任意の絶対パス。省略時の既定は `image_root` module）。
//! ユーザー定義ネットワーク（#3066・NET-6）は `network create <name>` / `network rm <name>` / `network ls`（オプションなし）。
//! プロジェクト起動（#4638・STACK-8）は `up --file <toml> --image-root <abs> [--project-name <n>] [--profile <p>]... [--unpack] [<service>...]`。
//! 解析失敗の理由は呼び出し元で固定文言に落とし、引数値を出力へ埋め込まない（インジェクション回避）。

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use fandhe_container_stack::schema::{Isolation, STOP_MAX_TIMEOUT_SECS};
use fandhe_container_supervisor::container_options::env::EnvVar;

/// グローバルオプション（サブコマンドより前）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct GlobalArgs {
    /// `--root`（状態ルートの上書き）。未指定は core の既定解決。
    pub(super) root: Option<PathBuf>,
    /// `--plugin-path-search`（macOS / Windows の plugin 発見で `PATH` 探索を opt-in する。PLUG-11）。
    ///
    /// 3 OS で同一構文を受理する（CLI-1）が、Linux は plugin を介さず core を直接呼ぶため効果はない。
    pub(super) plugin_path_search: bool,
    /// `--pasta-path <絶対パス>` / `--pasta-path-search`（rootless のユーザー定義ネットワークで使う pasta の指定。
    /// NET-9・PLUG-11・CLI-1・#3199。両方の指定は使い方エラー）。効くのは `create` だけ（`create_pasta` が判定する）。
    pub(super) pasta: Option<PastaSource>,
    /// `--guest-cgroup`（macOS のゲスト VM 内の CLI 専用。MAC-4・CORE-3）。効くのは `start` だけ。
    ///
    /// systemd を使わず supervisor を `containers/fc-<id>` へ直接起動する。ゲスト外（自分の cgroup が `/fandhe/cli`
    /// でない）では `FAILED_PRECONDITION` で拒否する。delete はフラグに依らず記録のスコープで回収の順を選ぶ。
    pub(super) guest_cgroup: bool,
    /// `--guest-signal-only`（macOS のゲスト VM 内の CLI 専用。MAC-4・SUP-9）。効くのは `stop` だけ。
    ///
    /// 停止の意図つきでシグナルを 1 回送り、停止を待たずに返す指定。猶予と SIGKILL はホスト側の stop が受け持つ
    /// （`--timeout` は無視する）。
    /// - 前提: ゲストの CLI はホストと同じ版を initrd に入れて配る（古いゲストでは使い方エラーで stop が失敗する）
    pub(super) guest_signal_only: bool,
}

/// pasta の場所の指定（2 つのグローバルフラグは排他）。値の形の検証は net の `verify_pasta_binary` に任せる（二重実装を避ける）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PastaSource {
    /// `--pasta-path <path>`（絶対パス。相対パスなどは net が `INVALID_ARGUMENT` にする）。
    Path(PathBuf),
    /// `--pasta-path-search`（CLI 自身の `PATH` を探索する opt-in。採ったパスは警告 1 行で出す）。
    PathSearch,
}

/// `create` の引数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CreateArgs {
    pub(super) bundle: PathBuf,
    pub(super) id: String,
    /// `--image-root` と `--image` の組（どちらも指定したときだけ `Some`。OCI-7・#2315）。
    pub(super) image: Option<CreateImageArgs>,
    /// `--ulimit`・`--env`・`--env-file`・`--label`・`--ipc`・`--shm-size`・`--tmpfs`・`--cap-drop`・`--cap-add`・`--read-only`(未検証の文字列。意味検証は `create_options`)と、`--network`・`--add-host`・`--dns`(`options.network`。意味検証は `create_network`。NET-12・#1871)。
    /// SUP-12・CLI-1・#2713)。
    pub(super) options: CreateOptionArgs,
    /// `--isolation <shared-vm|vm>`（`=` 形も可。1 回まで。省くと各 OS の既定。OS ごとの可否は
    /// `isolation::unwired`。CLI-1・#2283）。
    pub(super) isolation: Option<Isolation>,
}

/// `create` の起動オプションの指定(argv の生の値。件数の上限だけをここで見て、形式の検証は `create_options` が既存の
/// パーサで行う。SUP-12・SEC-1・#2713)。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct CreateOptionArgs {
    /// `--ulimit <name>=<soft>[:<hard>]`(最大 [`MAX_CREATE_ULIMITS`] 件)。
    pub(super) ulimits: Vec<String>,
    /// `--env` / `-e` `<KEY=VALUE>`(最大 `ENV_MAX_ENTRIES` 件)。
    pub(super) env: Vec<String>,
    /// `--env-file <path>`(最大 [`MAX_CREATE_ENV_FILES`] 件。CLI が非特権のまま読む)。
    pub(super) env_files: Vec<PathBuf>,
    /// `--label <key>[=<value>]`(最大 `ANNOTATIONS_MAX_ENTRIES` − 1 件。世代の注釈の分を空ける)。
    pub(super) labels: Vec<String>,
    /// `--ipc <private|shareable|host>`(1 回まで)。
    pub(super) ipc: Option<String>,
    /// `--shm-size <size>`(1 回まで)。
    pub(super) shm_size: Option<String>,
    /// `--tmpfs <dest>[:<opts>]`(最大 `TMPFS_MAX_MOUNTS` 件)。
    pub(super) tmpfs: Vec<String>,
    /// `--cap-drop <CAP>`(最大 core の `MAX_DROP_NAMES` 件。`ALL` を含む。CLI-1・SEC-1・#2775)。
    pub(super) cap_drop: Vec<String>,
    /// `--cap-add <CAP>`(最大 core の `MAX_DROP_NAMES` 件。OCI 既定 14 個の範囲で drop の後に戻す。CLI-1・SEC-1・#4794)。
    pub(super) cap_add: Vec<String>,
    /// `--read-only`(値を取らないフラグ。1 回まで。`root.readonly` と OR で効く。CLI-1・SUP-12・#2828)。
    pub(super) read_only: bool,
    /// `--init`(値を取らないフラグ。1 回まで。PID 1 を自前の最小 init にする。SUP-8・CLI-1)。
    pub(super) init: bool,
    /// `--stop-signal <名前|番号>`(1 回まで。未検証。`stop --signal` を省いたときの既定になる。SUP-9・CLI-1)。
    pub(super) stop_signal: Option<String>,
    /// `--stop-timeout <秒>`(1 回まで。0〜[`STOP_MAX_TIMEOUT_SECS`]。`stop --timeout` を省いたときの既定になる。SUP-9・CLI-1)。
    pub(super) stop_timeout: Option<Duration>,
    /// `--network`・`--add-host`・`--dns`(未検証の文字列。意味検証は `create_network`。NET-12・CLI-1・#1871)。
    pub(super) network: CreateNetworkArgs,
}

/// `create` のネットワーク関連フラグ(argv の生の値。件数と 1 値の長さの上限だけをここで見る。#1871・NET-12)。
///
/// 意味検証は `create_network::validate_network_options` が net の検証関数で行う。Linux の `none` / `host` /
/// `--add-host` / `--dns` は #1873(PR #3322)で結線済みで、ユーザー定義名・`container:`・`-p` と非 Linux の指定は
/// 検証を通っても `UNIMPLEMENTED` で拒否する(判定は `create_network::reject_unwired_network`。
/// rootless のユーザー定義名と `-p` は #3329 で結線済み〔rootful は D13 の実装(#3074 など)がまだ無く `UNIMPLEMENTED`〕。NET-6・REPAIR-3)。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct CreateNetworkArgs {
    /// `--network <none|host|名前>`(1 回まで。64 バイト以下)。
    pub(super) network: Option<String>,
    /// `--add-host <hostname>:<ip>`(最大 `MAX_ADD_HOST_ENTRIES` 件。1 件 `MAX_ADD_HOST_LEN` バイト以下)。
    pub(super) add_hosts: Vec<String>,
    /// `--dns <ip>`(最大 `MAX_DNS_SERVERS` 件。1 件 `MAX_IP_TEXT_LEN` バイト以下)。
    pub(super) dns: Vec<String>,
    /// `-p` / `--publish <[ipv4:]host:container[/tcp|udp]>`(最大 `MAX_PORT_PUBLISHES` 件。1 件 `MAX_PORT_FORWARD_SPEC_LEN` バイト以下。
    /// rootless の pasta のみ。NET-9・NET-3・#3200)。
    pub(super) publish: Vec<String>,
}

/// `create --ulimit` の最大件数(rlimit の種別数と同じ 16)。
pub(super) const MAX_CREATE_ULIMITS: usize = 16;
/// `create` / `exec` の `--env-file` の最大件数。
pub(super) const MAX_CREATE_ENV_FILES: usize = 64;

/// `create` のイメージ指定。意味検証（digest・タグ参照の形式、ストア root の存在）は呼び出し元が core / oci の型に委ねる。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CreateImageArgs {
    /// イメージストアの root（絶対パス）。
    pub(super) image_root: PathBuf,
    /// 使うイメージの指定（未検証の文字列。manifest digest かタグ参照。判別は `image_refs::classify_create_image`）。
    pub(super) reference: String,
    /// `--unpack`: イメージのレイヤーを bundle の rootfs へ展開する（opt-in。省略時は bundle の rootfs が展開済みの前提。
    /// 既存の rootfs があると `ALREADY_EXISTS`。OCI-7・OCI-1・#2377）。
    pub(super) unpack: bool,
    /// `--rootfs-overlay`: 共有下位層の木を作り、bundle の rootfs を overlay として記録する（opt-in・`--unpack` と排他。
    /// start が overlay をマウントし、delete が upper・work・空の rootfs を消す。OCI-2・OCI-7・#5395）。
    pub(super) rootfs_overlay: bool,
}

/// `start` の引数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StartArgs {
    pub(super) id: String,
    /// `--audit-policy` の生の値(未検証。語彙の検証は `create_start` が core の `AuditCoveragePolicy` に委ねる。SEC-4・#2761)。
    pub(super) audit_policy: Option<String>,
}

/// `stop` の引数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StopArgs {
    pub(super) id: String,
    /// `--signal <名前|番号>` の生の値(未検証。Docker 表記の解釈は `stop_delete` が core の `Signal::parse_notation` に
    /// 委ねる。未指定は create の記録（`--stop-signal` かイメージの `StopSignal`）、無ければ SIGTERM。CLI-1・ERR-1・#2775)。
    pub(super) signal: Option<String>,
    /// `--timeout <秒>`（SIGKILL へ移るまでの猶予。0〜[`STOP_MAX_TIMEOUT_SECS`]。未指定は create の
    /// `--stop-timeout` の記録、無ければ `stop_delete` の既定。SUP-9）。
    pub(super) timeout: Option<Duration>,
}

/// 停止の猶予の秒数（10 進の整数。0〜[`STOP_MAX_TIMEOUT_SECS`]）を読む。範囲外・数でない値は `None`（SUP-9・REPAIR-5）。
///
/// 引数（`stop`・`create`）と状態記録の値を、同じ判定で受けるために共有する。
pub(super) fn parse_stop_timeout(text: &str) -> Option<Duration> {
    let secs = text.parse::<u64>().ok()?;
    (secs <= STOP_MAX_TIMEOUT_SECS).then(|| Duration::from_secs(secs))
}

/// `kill` の引数（CLI-1・#1902）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct KillArgs {
    pub(super) id: String,
    /// 位置引数 `<signal>` の生の値（未検証。解釈は `kill_signal::parse_kill_signal`。未指定は SIGTERM）。
    pub(super) signal: Option<String>,
}

/// `state` の引数(CLI-1・SUP-11・#1903)。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StateArgs {
    pub(super) id: String,
}

/// `inspect` の引数(CLI-1・SUP-11・#2775)。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct InspectArgs {
    pub(super) id: String,
}

/// `delete` の引数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DeleteArgs {
    pub(super) id: String,
    /// `--force`（core の `DeleteRequest::with_force` へ素通しする。生存中コンテナへは core が拒否する）。
    pub(super) force: bool,
    /// `--image-root`（イメージ参照を解除するストアの root。絶対パス。省略時は create 時に状態記録へ残した root を使い、
    /// 指定が記録と食い違えば拒否する。記録の無いコンテナでは解除しない。OCI-7・#2315・#2499）。
    pub(super) image_root: Option<PathBuf>,
}

/// `exec` の既定の全体期限（秒。準備から終了待ちまで。`--tty` のときは [`EXEC_MAX_TIMEOUT_SECS`]。REPAIR-5・SUP-6・#2626）。
pub(super) const EXEC_DEFAULT_TIMEOUT_SECS: u64 = 60;

/// `exec --timeout` に指定できる秒数の上限（超える値は使い方エラー。無制限に長い期限を受けない。REPAIR-5・#2626）。
///
/// `--tty` で `--timeout` を省略したときの既定でもある（#5863）。人が操作するシェルを 60 秒で切らないため。Docker と違って
/// 時間切れなしにはならず、1 時間で切れる（supervisor が exec の cgroup を見張る期限 `MAX_EXEC_HOLD_SECS` が同じ長さ）。
pub(super) const EXEC_MAX_TIMEOUT_SECS: u64 = 3600;

/// `exec` の引数（SUP-6・CLI-1・#2626）。
///
/// 非 Linux の `exec` は plugin 解決の拒否に到達するだけでフィールドを読まないため、dead_code を許す
/// （3 OS で同じ構文を受理する。CLI-1）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) struct ExecArgs {
    pub(super) id: String,
    /// `--env KEY=VALUE`（その exec に対して明示した環境変数。指定順で後勝ち。ホスト環境は継承しない）。
    ///
    /// 注意（SEC-1・#3805）: 値は CLI の argv と委譲スコープ再実行の `systemd-run` の argv に載り、同じホストの他プロセスから
    /// `/proc/<pid>/cmdline` で読める。秘密は `--env-file` で渡す。
    pub(super) env: Vec<EnvVar>,
    /// `--env-file <path>`（最大 [`MAX_CREATE_ENV_FILES`] 件。argv に載るのはパスだけ。`env` が常に勝つ。SEC-1・#4639）。
    pub(super) env_files: Vec<PathBuf>,
    /// `--timeout <秒>`（準備から終了待ちまでの全体の期限。`1..=EXEC_MAX_TIMEOUT_SECS`）。省略時は 60 秒、`--tty` なら上限の
    /// 3600 秒で、どちらも過ぎればコマンドを止める。
    pub(super) timeout: Duration,
    /// `-i` / `--interactive`（呼び出し側の標準入力をコマンドへ中継する。無ければコマンドの標準入力は空）。
    pub(super) interactive: bool,
    /// `-t` / `--tty`（コンテナの端末でコマンドを動かし、その出力を中継する。`-it`・`-ti` は `interactive` との併用。#5863）。
    pub(super) tty: bool,
    /// `--cwd <絶対パス>`（コンテナ内の作業ディレクトリ。省略時は `config.json` の `process.cwd`。検証は supervisor の
    /// `ExecRequest::with_cwd`）。
    pub(super) cwd: Option<PathBuf>,
    /// `--user <ユーザー>[:<グループ>]`（それぞれ数値か名前。省略時は `config.json` の `process.user`。検証は `exec` の `build_request`）。
    pub(super) user: Option<String>,
    /// コンテナ内の実行ファイルの絶対パス、または `PATH` で探す名前（検証は supervisor の `ExecRequest::new`）。
    pub(super) path: String,
    /// `argv[0]` を除く引数（argv は `[path, args...]`）。
    pub(super) args: Vec<String>,
}

/// `list` の引数（現状オプションなし。将来のオプション追加に備えて構造体にしておく。TASK-79.3）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ListArgs;

/// `setup` の引数（オプションなし。TASK-80.1・CLI-2）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SetupArgs;

/// `doctor` の引数（オプションなし。#2133）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DoctorArgs;

/// `logs --tail` に指定できる件数の上限（supervisor の `MAX_TAIL_RECORDS` と同じ値。範囲外は使い方エラー。
/// 値は決定（2026-12-10、窓口の判断。#2605）で確定。理由は `MAX_TAIL_RECORDS` の doc。args は OS 非依存の純粋関数群のため、
/// 定数は別に持ち、等しいことを試験で照合する）。
pub(super) const MAX_LOGS_TAIL: u32 = 1_000_000;

/// `logs --stream` の値。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LogStreamArg {
    Stdout,
    Stderr,
}

/// `logs` の引数（CLI-1・SUP-7）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LogsArgs {
    pub(super) id: String,
    /// `--follow`（追記を期限まで追う）。
    pub(super) follow: bool,
    /// `--tail <N>`（絞り込み後の末尾 N レコード。`0..=MAX_LOGS_TAIL`）。
    pub(super) tail: Option<u32>,
    /// `--stream <stdout|stderr>`。
    pub(super) stream: Option<LogStreamArg>,
    /// `--escape`（本体の制御文字を `cat -v` と同じ表で表示用に変換）。
    pub(super) escape: bool,
}

/// `image` サブコマンドの引数（#2221・CLI-1・OCI-7）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ImageArgs {
    /// `image ls [--image-root <dir>]`。
    Ls(ImageLsArgs),
    /// `image rm [--force] [--image-root <dir>] <ref>`。
    Rm(ImageRmArgs),
    /// `image tag [--image-root <dir>] <source> <target>`（#2316）。
    Tag(ImageTagArgs),
    /// `image prune [--image-root <dir>]`（#2384）。
    Prune(ImagePruneArgs),
}

/// `image prune` の引数（位置引数・`--force` は受けない。タグもコンテナ参照も無い manifest だけが対象）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ImagePruneArgs {
    /// イメージストアの root（絶対パス）。`None` は省略。
    pub(super) image_root: Option<PathBuf>,
}

/// `network` サブコマンドの引数（NET-6・CLI-1・#3066。オプションは持たず位置引数だけ）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NetworkArgs {
    /// `network create <name>`（名前の意味検証は net の `NetworkName::new` に委ねる）。
    Create(String),
    /// `network rm <name>`。
    Rm(String),
    /// `network ls`。
    Ls,
}

/// `volume` サブコマンドの引数（CRI-7・CLI-1・#5921。オプションは持たず位置引数だけ）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum VolumeArgs {
    /// `volume rm <name>`（名前の意味検証は core の `VolumeName::new` に委ねる）。
    Rm(String),
}

/// `image tag` の引数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ImageTagArgs {
    /// イメージストアの root（絶対パス）。`None` は省略（既定の位置は `image_root` module が決める。#2384）。
    pub(super) image_root: Option<PathBuf>,
    /// 付け元（既存タグまたは manifest digest。未検証の文字列。意味検証は `image` モジュールが oci に委ねる）。
    pub(super) source: String,
    /// 付けるタグ（未検証の文字列。タグ参照だけを受ける検証は `image` モジュールが行う）。
    pub(super) target: String,
}

/// `image ls` の引数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ImageLsArgs {
    /// イメージストアの root（絶対パス）。`None` は省略（既定の位置は `image_root` module が決める。#2384）。
    pub(super) image_root: Option<PathBuf>,
}

/// `image rm` の引数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ImageRmArgs {
    /// イメージストアの root（絶対パス）。`None` は省略（既定の位置は `image_root` module が決める。#2384）。
    pub(super) image_root: Option<PathBuf>,
    /// `--force`（停止中のコンテナだけが参照するイメージを untag だけで通す。OCI-7）。
    pub(super) force: bool,
    /// 対象のイメージ参照（未検証の文字列。意味検証は oci の `ImageReference::parse` に委ねる）。
    pub(super) reference: String,
}

/// `system` サブコマンドの引数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SystemArgs {
    /// `system df [--image-root <dir>]`。
    Df(SystemDfArgs),
    /// `system state-root`（実効の状態ルートを 1 行で答える。オプションなし。#5283・CLI-1）。
    StateRoot,
}

/// `system df` の引数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SystemDfArgs {
    /// イメージストアの root（絶対パス）。`None` は省略（既定の位置は `image_root` module が決める。#2384）。
    pub(super) image_root: Option<PathBuf>,
}

/// 解析失敗（使い方エラー）。理由は呼び出し元で固定文言に写す。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct UsageError;

/// 先頭のグローバルオプションを読み、残り（サブコマンド名以降）を返す。
///
/// グローバルオプションは `--root <dir>`・`--plugin-path-search`・`--pasta-path <path>`・`--pasta-path-search`・`--guest-cgroup`・
/// `--guest-signal-only`（順不同・各 1 回まで。`--pasta-path` と `--pasta-path-search` の併用も不可）。重複・値欠落は使い方エラー。
pub(super) fn parse_global(args: Vec<OsString>) -> Result<(GlobalArgs, Vec<OsString>), UsageError> {
    let mut global = GlobalArgs::default();
    let mut it = args.into_iter().peekable();
    loop {
        if it.peek().is_some_and(|a| a == "--root") {
            it.next();
            let value = it.next().ok_or(UsageError)?;
            if global.root.is_some() {
                return Err(UsageError);
            }
            global.root = Some(PathBuf::from(value));
        } else if it.peek().is_some_and(|a| a == "--plugin-path-search") {
            it.next();
            if global.plugin_path_search {
                return Err(UsageError);
            }
            global.plugin_path_search = true;
        } else if it.peek().is_some_and(|a| a == "--pasta-path") {
            it.next();
            let value = it.next().ok_or(UsageError)?;
            if global.pasta.is_some() {
                return Err(UsageError);
            }
            global.pasta = Some(PastaSource::Path(PathBuf::from(value)));
        } else if it.peek().is_some_and(|a| a == "--pasta-path-search") {
            it.next();
            if global.pasta.is_some() {
                return Err(UsageError);
            }
            global.pasta = Some(PastaSource::PathSearch);
        } else if it.peek().is_some_and(|a| a == "--guest-cgroup") {
            it.next();
            if global.guest_cgroup {
                return Err(UsageError);
            }
            global.guest_cgroup = true;
        } else if it.peek().is_some_and(|a| a == "--guest-signal-only") {
            it.next();
            if global.guest_signal_only {
                return Err(UsageError);
            }
            global.guest_signal_only = true;
        } else {
            break;
        }
    }
    Ok((global, it.collect()))
}

/// `create [--image-root <abs> --image <sha256:digest|name[:tag]>] --bundle <dir> <id>` を解析する
/// （`--bundle` は必須・順不同・`--` 以降は位置引数。`--image-root` と `--image` は両方そろったときだけ受け、各 1 回まで）。
pub(super) fn parse_create(args: Vec<OsString>) -> Result<CreateArgs, UsageError> {
    let mut bundle: Option<PathBuf> = None;
    let mut image_root: Option<PathBuf> = None;
    let mut reference: Option<String> = None;
    let mut unpack = false;
    let mut rootfs_overlay = false;
    let mut isolation = None;
    let mut options = CreateOptionArgs::default();
    let mut positional: Vec<OsString> = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--" {
            positional.extend(it.by_ref());
            break;
        } else if a == "--unpack" {
            // 値を取らない。重複は使い方エラー（`--image-root` と `--image` が揃わない指定は下で拒否する）。
            if unpack {
                return Err(UsageError);
            }
            unpack = true;
        } else if a == "--rootfs-overlay" {
            if rootfs_overlay {
                return Err(UsageError);
            }
            rootfs_overlay = true;
        } else if let Some(kind) = repeatable_option(&a) {
            let value = it.next().ok_or(UsageError)?;
            push_option(&mut options, kind, value)?;
        } else if a == "--ipc" || a == "--shm-size" {
            let value = it.next().ok_or(UsageError)?;
            let slot = if a == "--ipc" {
                &mut options.ipc
            } else {
                &mut options.shm_size
            };
            if slot.is_some() {
                return Err(UsageError);
            }
            *slot = Some(value.into_string().map_err(|_| UsageError)?);
        } else if a == "--network" {
            let value = it.next().ok_or(UsageError)?;
            if options.network.network.is_some() {
                return Err(UsageError);
            }
            let value = value.into_string().map_err(|_| UsageError)?;
            if value.len() > fandhe_container_net::network::NAME_MAX_LEN {
                return Err(UsageError);
            }
            options.network.network = Some(value);
        } else if a == "--isolation" || a.to_str().is_some_and(|s| s.starts_with("--isolation=")) {
            // spec の表記 `--isolation=<値>` と、他のオプションと同じ空白区切りの両方を受ける。
            let value = match a.to_str().and_then(|s| s.strip_prefix("--isolation=")) {
                Some(v) => v.to_owned(),
                None => it
                    .next()
                    .ok_or(UsageError)?
                    .into_string()
                    .map_err(|_| UsageError)?,
            };
            if isolation.is_some() {
                return Err(UsageError);
            }
            isolation = Some(Isolation::parse(&value).ok_or(UsageError)?);
        } else if a == "--read-only" {
            // 値を取らない(`--read-only=false` は未知のオプション、`--read-only true` は余剰の位置引数で使い方エラー)。
            if options.read_only {
                return Err(UsageError);
            }
            options.read_only = true;
        } else if a == "--init" {
            // `--read-only` と同じく値を取らない(`--init=true` は未知のオプション、`--init true` は余剰の位置引数)。
            if options.init {
                return Err(UsageError);
            }
            options.init = true;
        } else if a == "--stop-signal" {
            let value = it.next().ok_or(UsageError)?;
            let value = value.into_string().map_err(|_| UsageError)?;
            if options.stop_signal.replace(value).is_some() {
                return Err(UsageError);
            }
        } else if a == "--stop-timeout" {
            let value = it.next().ok_or(UsageError)?;
            let grace = value.to_str().and_then(parse_stop_timeout);
            if options
                .stop_timeout
                .replace(grace.ok_or(UsageError)?)
                .is_some()
            {
                return Err(UsageError);
            }
        } else if a == "--bundle" {
            let value = it.next().ok_or(UsageError)?;
            if bundle.is_some() {
                return Err(UsageError);
            }
            bundle = Some(PathBuf::from(value));
        } else if a == "--image-root" {
            let value = it.next().ok_or(UsageError)?;
            if image_root.is_some() {
                return Err(UsageError);
            }
            image_root = Some(PathBuf::from(value));
        } else if a == "--image" {
            let value = it.next().ok_or(UsageError)?;
            if reference.is_some() {
                return Err(UsageError);
            }
            reference = Some(value.into_string().map_err(|_| UsageError)?);
        } else if is_option_like(&a) {
            return Err(UsageError);
        } else {
            positional.push(a);
        }
    }
    let id = single_id(positional)?;
    let image = match (image_root, reference) {
        _ if unpack && rootfs_overlay => return Err(UsageError),
        (None, None) if unpack || rootfs_overlay => return Err(UsageError),
        (None, None) => None,
        (Some(image_root), Some(reference)) => {
            // 相対パスは作業ディレクトリ依存で 3 OS の挙動がぶれるため拒否する（`parse_image_options` と同じ）。
            if !image_root.is_absolute() {
                return Err(UsageError);
            }
            Some(CreateImageArgs {
                image_root,
                reference,
                unpack,
                rootfs_overlay,
            })
        }
        _ => return Err(UsageError),
    };
    Ok(CreateArgs {
        bundle: bundle.ok_or(UsageError)?,
        id,
        image,
        options,
        isolation,
    })
}

/// 繰り返せる `create` のオプションの種類。
#[derive(Clone, Copy)]
enum RepeatableOption {
    Ulimit,
    Env,
    EnvFile,
    Label,
    Tmpfs,
    CapDrop,
    CapAdd,
    AddHost,
    Dns,
    Publish,
}

fn repeatable_option(a: &OsString) -> Option<RepeatableOption> {
    if a == "--ulimit" {
        Some(RepeatableOption::Ulimit)
    } else if a == "--env" || a == "-e" {
        Some(RepeatableOption::Env)
    } else if a == "--env-file" {
        Some(RepeatableOption::EnvFile)
    } else if a == "--label" {
        Some(RepeatableOption::Label)
    } else if a == "--tmpfs" {
        Some(RepeatableOption::Tmpfs)
    } else if a == "--cap-drop" {
        Some(RepeatableOption::CapDrop)
    } else if a == "--cap-add" {
        Some(RepeatableOption::CapAdd)
    } else if a == "--add-host" {
        Some(RepeatableOption::AddHost)
    } else if a == "--dns" {
        Some(RepeatableOption::Dns)
    } else if a == "--publish" || a == "-p" {
        Some(RepeatableOption::Publish)
    } else {
        None
    }
}

/// 値を種類ごとの列へ足す。件数が上限を超えたら使い方エラー(確保の前に止める。値の形式はここでは見ない)。
fn push_option(
    options: &mut CreateOptionArgs,
    kind: RepeatableOption,
    value: OsString,
) -> Result<(), UsageError> {
    use fandhe_container_core::capabilities::MAX_DROP_NAMES;
    use fandhe_container_core::tmpfs::TMPFS_MAX_MOUNTS;
    use fandhe_container_core::traits::ANNOTATIONS_MAX_ENTRIES;
    use fandhe_container_supervisor::container_options::env::ENV_MAX_ENTRIES;
    fn text(value: OsString) -> Result<String, UsageError> {
        value.into_string().map_err(|_| UsageError)
    }
    match kind {
        RepeatableOption::Ulimit => {
            if options.ulimits.len() >= MAX_CREATE_ULIMITS {
                return Err(UsageError);
            }
            options.ulimits.push(text(value)?);
        }
        RepeatableOption::Env => {
            if options.env.len() >= ENV_MAX_ENTRIES {
                return Err(UsageError);
            }
            options.env.push(text(value)?);
        }
        RepeatableOption::EnvFile => {
            if options.env_files.len() >= MAX_CREATE_ENV_FILES {
                return Err(UsageError);
            }
            options.env_files.push(PathBuf::from(value));
        }
        RepeatableOption::Label => {
            // 作成世代の注釈(CLI が足す 1 件)の分を確保する(#2713)。
            if options.labels.len() >= ANNOTATIONS_MAX_ENTRIES - 1 {
                return Err(UsageError);
            }
            options.labels.push(text(value)?);
        }
        RepeatableOption::Tmpfs => {
            if options.tmpfs.len() >= TMPFS_MAX_MOUNTS {
                return Err(UsageError);
            }
            options.tmpfs.push(text(value)?);
        }
        RepeatableOption::CapDrop => {
            if options.cap_drop.len() >= MAX_DROP_NAMES {
                return Err(UsageError);
            }
            options.cap_drop.push(text(value)?);
        }
        RepeatableOption::CapAdd => {
            if options.cap_add.len() >= MAX_DROP_NAMES {
                return Err(UsageError);
            }
            options.cap_add.push(text(value)?);
        }
        RepeatableOption::AddHost => {
            use fandhe_container_net::add_host_dns::{MAX_ADD_HOST_ENTRIES, MAX_ADD_HOST_LEN};
            let v = text(value)?;
            if options.network.add_hosts.len() >= MAX_ADD_HOST_ENTRIES || v.len() > MAX_ADD_HOST_LEN
            {
                return Err(UsageError);
            }
            options.network.add_hosts.push(v);
        }
        RepeatableOption::Dns => {
            use fandhe_container_net::add_host_dns::MAX_IP_TEXT_LEN;
            use fandhe_container_net::add_host_dns::resolv_conf::MAX_DNS_SERVERS;
            let v = text(value)?;
            if options.network.dns.len() >= MAX_DNS_SERVERS || v.len() > MAX_IP_TEXT_LEN {
                return Err(UsageError);
            }
            options.network.dns.push(v);
        }
        RepeatableOption::Publish => {
            use fandhe_container_net::network::MAX_PORT_PUBLISHES;
            use fandhe_container_net::pasta::MAX_PORT_FORWARD_SPEC_LEN;
            let v = text(value)?;
            if options.network.publish.len() >= MAX_PORT_PUBLISHES
                || v.len() > MAX_PORT_FORWARD_SPEC_LEN
            {
                return Err(UsageError);
            }
            options.network.publish.push(v);
        }
    }
    Ok(())
}

/// `start [--audit-policy <値>] <id>` を解析する(オプションは 1 回だけ・順不同・`--` 以降は位置引数。SEC-4・#2761)。
/// 値の意味の検証はここでは行わない(core の型に委ねる)。
pub(super) fn parse_start(args: Vec<OsString>) -> Result<StartArgs, UsageError> {
    let mut audit_policy: Option<String> = None;
    let mut positional: Vec<OsString> = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--" {
            positional.extend(it.by_ref());
            break;
        } else if a == "--audit-policy" {
            let value = it.next().ok_or(UsageError)?;
            if audit_policy.is_some() {
                return Err(UsageError);
            }
            audit_policy = Some(value.into_string().map_err(|_| UsageError)?);
        } else if is_option_like(&a) {
            return Err(UsageError);
        } else {
            positional.push(a);
        }
    }
    Ok(StartArgs {
        id: single_id(positional)?,
        audit_policy,
    })
}

/// `stop [--signal <名前|番号>] [--timeout <秒>] <id>` を解析する(オプションは各 1 回まで・`--` 以降は位置引数)。
/// Docker の `-s`・`-t`・`--time` は受けない(`logs -f` と同じく長い形だけ。D06)。シグナルの意味は見ない(core の型に委ねる)。
/// `--timeout` は 0〜86280 の整数だけを受け、無期限の `-1` は拒否する(REPAIR-5)。
pub(super) fn parse_stop(args: Vec<OsString>) -> Result<StopArgs, UsageError> {
    let mut signal: Option<String> = None;
    let mut timeout: Option<Duration> = None;
    let mut positional: Vec<OsString> = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--" {
            positional.extend(it.by_ref());
            break;
        } else if a == "--timeout" {
            let value = it.next().ok_or(UsageError)?;
            let grace = value.to_str().and_then(parse_stop_timeout);
            if timeout.replace(grace.ok_or(UsageError)?).is_some() {
                return Err(UsageError);
            }
        } else if a == "--signal" {
            let value = it.next().ok_or(UsageError)?;
            if signal.is_some() {
                return Err(UsageError);
            }
            signal = Some(value.into_string().map_err(|_| UsageError)?);
        } else if is_option_like(&a) {
            return Err(UsageError);
        } else {
            positional.push(a);
        }
    }
    Ok(StopArgs {
        id: single_id(positional)?,
        signal,
        timeout,
    })
}

/// `kill <id> [<signal>]` を解析する（`--` 以降は位置引数。位置引数は 1〜2 個。オプションは受けない）。
/// 値の意味はここでは見ない（シグナルは `kill_signal::parse_kill_signal`、ID は core の型に委ねる）。
pub(super) fn parse_kill(args: Vec<OsString>) -> Result<KillArgs, UsageError> {
    let mut positional: Vec<OsString> = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--" {
            positional.extend(it.by_ref());
            break;
        } else if is_option_like(&a) {
            return Err(UsageError);
        } else {
            positional.push(a);
        }
    }
    if positional.is_empty() || positional.len() > 2 {
        return Err(UsageError);
    }
    let mut it = positional.into_iter();
    let id = it
        .next()
        .and_then(|v| v.into_string().ok())
        .ok_or(UsageError)?;
    let signal = match it.next() {
        Some(v) => Some(v.into_string().map_err(|_| UsageError)?),
        None => None,
    };
    Ok(KillArgs { id, signal })
}

/// `inspect <id>` を解析する(オプションは受け付けない)。
pub(super) fn parse_inspect(args: Vec<OsString>) -> Result<InspectArgs, UsageError> {
    Ok(InspectArgs {
        id: single_positional(args)?,
    })
}

/// `state <id>` を解析する(オプションは受け付けない)。
pub(super) fn parse_state(args: Vec<OsString>) -> Result<StateArgs, UsageError> {
    Ok(StateArgs {
        id: single_positional(args)?,
    })
}

/// `exec [-i|--interactive] [-t|--tty] [--env KEY=VALUE]... [--env-file <path>]... [--cwd <絶対パス>] [--user <ユーザー>[:<グループ>]] [--timeout <秒>] [--] <id> <path> [<arg>...]` を解析する（SUP-6・CLI-1・#2626）。
///
/// オプションは `<id>` より前だけで受ける（`<id>` の後ろはすべてコマンドの引数で、`-l` のようなオプション風の語も
/// そのまま渡す。docker exec と同じ）。`--env` は何回でも、`--timeout`・`--cwd`・`--user` は 1 回まで。`--env` の値は `EnvVar::parse` で検証する
/// （値なしの `KEY` によるホスト環境の継承・NUL・空のキーは使い方エラー）。`--env-file` は [`MAX_CREATE_ENV_FILES`] 件まで
/// パスを集めるだけで、ここでは読まない。`--timeout` は `1..=EXEC_MAX_TIMEOUT_SECS` の
/// 10 進整数。`<path>` は必須（空でないこと以外の検証は supervisor の `ExecRequest::new`）。
pub(super) fn parse_exec(args: Vec<OsString>) -> Result<ExecArgs, UsageError> {
    let mut env: Vec<EnvVar> = Vec::new();
    let mut env_files: Vec<PathBuf> = Vec::new();
    let mut timeout: Option<Duration> = None;
    let mut interactive = false;
    let mut tty = false;
    let mut cwd: Option<PathBuf> = None;
    let mut user: Option<String> = None;
    let mut it = args.into_iter();
    let id = loop {
        let a = it.next().ok_or(UsageError)?;
        if a == "--" {
            break it.next().ok_or(UsageError)?;
        } else if a == "--user" {
            let value = it.next().ok_or(UsageError)?;
            let value = value.into_string().map_err(|_| UsageError)?;
            if user.replace(value).is_some() {
                return Err(UsageError);
            }
        } else if a == "--cwd" {
            let value = it.next().ok_or(UsageError)?;
            if cwd.replace(PathBuf::from(value)).is_some() {
                return Err(UsageError);
            }
        } else if a == "--env" {
            let value = it
                .next()
                .ok_or(UsageError)?
                .into_string()
                .map_err(|_| UsageError)?;
            env.push(EnvVar::parse(&value).map_err(|_| UsageError)?);
        } else if a == "--env-file" {
            let value = it.next().ok_or(UsageError)?;
            if env_files.len() >= MAX_CREATE_ENV_FILES {
                return Err(UsageError);
            }
            env_files.push(PathBuf::from(value));
        } else if a == "--timeout" {
            let value = it
                .next()
                .ok_or(UsageError)?
                .into_string()
                .map_err(|_| UsageError)?;
            if timeout.is_some() {
                return Err(UsageError);
            }
            let secs: u64 = value.parse().map_err(|_| UsageError)?;
            if !(1..=EXEC_MAX_TIMEOUT_SECS).contains(&secs) {
                return Err(UsageError);
            }
            timeout = Some(Duration::from_secs(secs));
        } else if a == "-i" || a == "--interactive" {
            if interactive {
                return Err(UsageError);
            }
            interactive = true;
        } else if a == "-t" || a == "--tty" {
            if tty {
                return Err(UsageError);
            }
            tty = true;
        } else if a == "-it" || a == "-ti" {
            if interactive || tty {
                return Err(UsageError);
            }
            (interactive, tty) = (true, true);
        } else if is_option_like(&a) {
            return Err(UsageError);
        } else {
            break a;
        }
    };
    let id = id.into_string().map_err(|_| UsageError)?;
    let path = it
        .next()
        .ok_or(UsageError)?
        .into_string()
        .map_err(|_| UsageError)?;
    if path.is_empty() {
        return Err(UsageError);
    }
    let rest = it
        .map(|a| a.into_string().map_err(|_| UsageError))
        .collect::<Result<Vec<String>, UsageError>>()?;
    Ok(ExecArgs {
        id,
        env,
        env_files,
        timeout: timeout.unwrap_or(Duration::from_secs(if tty {
            EXEC_MAX_TIMEOUT_SECS
        } else {
            EXEC_DEFAULT_TIMEOUT_SECS
        })),
        interactive,
        tty,
        cwd,
        user,
        path,
        args: rest,
    })
}

/// `delete [--force] [--image-root <abs>] <id>` を解析する（各オプションは 1 回だけ・順不同・`--` 以降は位置引数）。
pub(super) fn parse_delete(args: Vec<OsString>) -> Result<DeleteArgs, UsageError> {
    let mut force = false;
    let mut image_root: Option<PathBuf> = None;
    let mut positional: Vec<OsString> = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--" {
            positional.extend(it.by_ref());
            break;
        } else if a == "--force" {
            if force {
                return Err(UsageError);
            }
            force = true;
        } else if a == "--image-root" {
            let value = it.next().ok_or(UsageError)?;
            if image_root.is_some() {
                return Err(UsageError);
            }
            image_root = Some(PathBuf::from(value));
        } else if is_option_like(&a) {
            return Err(UsageError);
        } else {
            positional.push(a);
        }
    }
    if image_root.as_ref().is_some_and(|p| !p.is_absolute()) {
        return Err(UsageError);
    }
    Ok(DeleteArgs {
        id: single_id(positional)?,
        force,
        image_root,
    })
}

/// `list` を解析する（位置引数・オプションとも受け付けない。`--` 単独のみ許容）。
pub(super) fn parse_list(args: Vec<OsString>) -> Result<ListArgs, UsageError> {
    let mut it = args.into_iter();
    match it.next() {
        None => Ok(ListArgs),
        Some(a) if a == "--" && it.next().is_none() => Ok(ListArgs),
        Some(_) => Err(UsageError),
    }
}

/// `setup` を解析する（位置引数・オプションとも受け付けない。`--` 単独のみ許容）。
pub(super) fn parse_setup(args: Vec<OsString>) -> Result<SetupArgs, UsageError> {
    let mut it = args.into_iter();
    match it.next() {
        None => Ok(SetupArgs),
        Some(a) if a == "--" && it.next().is_none() => Ok(SetupArgs),
        Some(_) => Err(UsageError),
    }
}

/// `doctor` を解析する（位置引数・オプションとも受け付けない。`--` 単独のみ許容）。
pub(super) fn parse_doctor(args: Vec<OsString>) -> Result<DoctorArgs, UsageError> {
    let mut it = args.into_iter();
    match it.next() {
        None => Ok(DoctorArgs),
        Some(a) if a == "--" && it.next().is_none() => Ok(DoctorArgs),
        Some(_) => Err(UsageError),
    }
}

/// `logs [--follow] [--tail <N>] [--stream <stdout|stderr>] [--escape] [--] <id>` を解析する。
/// オプションは順不同で各 1 回まで（重複は使い方エラー）。長い形だけを受け、`-f` / `-n` は使い方エラー。
/// `--tail` の値は 10 進数字だけ（符号・空白・`all` は拒否）で `0..=MAX_LOGS_TAIL`。
pub(super) fn parse_logs(args: Vec<OsString>) -> Result<LogsArgs, UsageError> {
    let mut follow = false;
    let mut tail: Option<u32> = None;
    let mut stream: Option<LogStreamArg> = None;
    let mut escape = false;
    let mut positional: Vec<OsString> = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--" {
            positional.extend(it.by_ref());
            break;
        } else if a == "--follow" {
            if follow {
                return Err(UsageError);
            }
            follow = true;
        } else if a == "--escape" {
            if escape {
                return Err(UsageError);
            }
            escape = true;
        } else if a == "--tail" {
            let value = it.next().ok_or(UsageError)?;
            if tail.is_some() {
                return Err(UsageError);
            }
            tail = Some(parse_tail_count(&value)?);
        } else if a == "--stream" {
            let value = it.next().ok_or(UsageError)?;
            if stream.is_some() {
                return Err(UsageError);
            }
            stream = Some(if value == "stdout" {
                LogStreamArg::Stdout
            } else if value == "stderr" {
                LogStreamArg::Stderr
            } else {
                return Err(UsageError);
            });
        } else if is_option_like(&a) {
            return Err(UsageError);
        } else {
            positional.push(a);
        }
    }
    Ok(LogsArgs {
        id: single_id(positional)?,
        follow,
        tail,
        stream,
        escape,
    })
}

/// `--tail` の値（10 進数字だけ・`0..=MAX_LOGS_TAIL`）。
fn parse_tail_count(value: &OsString) -> Result<u32, UsageError> {
    let s = value.to_str().ok_or(UsageError)?;
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UsageError);
    }
    let n: u32 = s.parse().map_err(|_| UsageError)?;
    if n > MAX_LOGS_TAIL {
        return Err(UsageError);
    }
    Ok(n)
}

/// `image <ls|rm|tag|prune> ...` を解析する（サブコマンド無し・未知は使い方エラー）。
pub(super) fn parse_image(args: Vec<OsString>) -> Result<ImageArgs, UsageError> {
    let mut it = args.into_iter();
    let sub = it.next().ok_or(UsageError)?;
    let rest: Vec<OsString> = it.collect();
    if sub == "ls" {
        let (image_root, _, positional) = parse_image_options(rest, false)?;
        if !positional.is_empty() {
            return Err(UsageError);
        }
        Ok(ImageArgs::Ls(ImageLsArgs { image_root }))
    } else if sub == "rm" {
        let (image_root, force, positional) = parse_image_options(rest, true)?;
        Ok(ImageArgs::Rm(ImageRmArgs {
            image_root,
            force,
            reference: single_id(positional)?,
        }))
    } else if sub == "tag" {
        let (image_root, _, positional) = parse_image_options(rest, false)?;
        let (source, target) = two_positionals(positional)?;
        Ok(ImageArgs::Tag(ImageTagArgs {
            image_root,
            source,
            target,
        }))
    } else if sub == "prune" {
        let (image_root, _, positional) = parse_image_options(rest, false)?;
        if !positional.is_empty() {
            return Err(UsageError);
        }
        Ok(ImageArgs::Prune(ImagePruneArgs { image_root }))
    } else {
        Err(UsageError)
    }
}

/// `network <create|rm|ls> ...` を解析する（サブコマンド無し・未知・位置引数の過不足は使い方エラー。NET-6・CLI-1）。
pub(super) fn parse_network(args: Vec<OsString>) -> Result<NetworkArgs, UsageError> {
    let mut it = args.into_iter();
    let sub = it.next().ok_or(UsageError)?;
    let rest: Vec<OsString> = it.collect();
    if sub == "create" {
        Ok(NetworkArgs::Create(single_positional(rest)?))
    } else if sub == "rm" {
        Ok(NetworkArgs::Rm(single_positional(rest)?))
    } else if sub == "ls" {
        // 位置引数なし。`--` 以降も含め、何かあれば使い方エラー。
        if rest.is_empty() {
            Ok(NetworkArgs::Ls)
        } else {
            Err(UsageError)
        }
    } else {
        Err(UsageError)
    }
}

/// `volume rm <name>` を解析する（サブコマンド無し・未知・位置引数の過不足・オプションは使い方エラー。CRI-7・CLI-1）。
pub(super) fn parse_volume(args: Vec<OsString>) -> Result<VolumeArgs, UsageError> {
    let mut it = args.into_iter();
    if it.next().ok_or(UsageError)? != "rm" {
        return Err(UsageError);
    }
    Ok(VolumeArgs::Rm(single_positional(it.collect())?))
}

/// `system df [--image-root <dir>]` / `system state-root` を解析する。
pub(super) fn parse_system(args: Vec<OsString>) -> Result<SystemArgs, UsageError> {
    let mut it = args.into_iter();
    let sub = it.next().ok_or(UsageError)?;
    if sub == "state-root" {
        return match it.next() {
            None => Ok(SystemArgs::StateRoot),
            Some(_) => Err(UsageError),
        };
    }
    if sub != "df" {
        return Err(UsageError);
    }
    let (image_root, _, positional) = parse_image_options(it.collect(), false)?;
    if !positional.is_empty() {
        return Err(UsageError);
    }
    Ok(SystemArgs::Df(SystemDfArgs { image_root }))
}

/// `up` の引数（#4638・STACK-8・STACK-10）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct UpArgs {
    /// `--file`: プロジェクト定義の TOML（必須・1 回。相対パスは実行側が絶対化する）。
    pub(super) file: PathBuf,
    /// `--image-root`: イメージストアの root（必須・1 回・絶対パス）。`up` は pull しない（pull 済みが前提）。
    pub(super) image_root: PathBuf,
    /// `--project-name`: プロジェクト名（任意・1 回。優先順は stack の `resolve_project_name`）。
    pub(super) project_name: Option<String>,
    /// `--profile`（複数可。上限は stack の `MAX_ACTIVE_PROFILES`。意味検証は stack）。
    pub(super) profiles: Vec<OsString>,
    /// `--unpack`: rootfs をサービスごとに複製する（任意・1 回。無ければ同じイメージで共有する。OCI-2・#5999）。
    pub(super) unpack: bool,
    /// 明示対象のサービス名（位置引数。上限は stack の `MAX_TARGET_SERVICES`。空なら有効な全サービス）。
    pub(super) services: Vec<String>,
}

/// `up --file <path> --image-root <abs> [--project-name <n>] [--profile <p>]... [--unpack] [--] [<service>...]` を解析する。
///
/// 値の意味検証（TOML の中身・名前の文字種・profile 名）は実行側が stack の型に委ねる。ここでは形・重複・件数だけを見る。
pub(super) fn parse_up(args: Vec<OsString>) -> Result<UpArgs, UsageError> {
    use fandhe_container_stack::profile_filter::{MAX_ACTIVE_PROFILES, MAX_TARGET_SERVICES};
    let mut file: Option<PathBuf> = None;
    let mut image_root: Option<PathBuf> = None;
    let mut project_name: Option<String> = None;
    let mut profiles: Vec<OsString> = Vec::new();
    let mut unpack = false;
    let mut services: Vec<String> = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--" {
            for rest in it.by_ref() {
                // 上限は確保の前に見る（残りの名前を無制限に抱えない。REPAIR-5）。
                if services.len() >= MAX_TARGET_SERVICES {
                    return Err(UsageError);
                }
                services.push(rest.into_string().map_err(|_| UsageError)?);
            }
            break;
        } else if a == "--file" {
            let value = it.next().ok_or(UsageError)?;
            if file.is_some() || value.is_empty() {
                return Err(UsageError);
            }
            file = Some(PathBuf::from(value));
        } else if a == "--image-root" {
            let value = PathBuf::from(it.next().ok_or(UsageError)?);
            if image_root.is_some() || !value.is_absolute() {
                return Err(UsageError);
            }
            image_root = Some(value);
        } else if a == "--project-name" {
            let value = it
                .next()
                .ok_or(UsageError)?
                .into_string()
                .map_err(|_| UsageError)?;
            if project_name.is_some() {
                return Err(UsageError);
            }
            project_name = Some(value);
        } else if a == "--profile" {
            let value = it.next().ok_or(UsageError)?;
            if profiles.len() >= MAX_ACTIVE_PROFILES {
                return Err(UsageError);
            }
            profiles.push(value);
        } else if a == "--unpack" && !unpack {
            unpack = true;
        } else if is_option_like(&a) {
            return Err(UsageError);
        } else {
            services.push(a.into_string().map_err(|_| UsageError)?);
        }
        if services.len() > MAX_TARGET_SERVICES {
            return Err(UsageError);
        }
    }
    Ok(UpArgs {
        file: file.ok_or(UsageError)?,
        image_root: image_root.ok_or(UsageError)?,
        project_name,
        profiles,
        unpack,
        services,
    })
}

/// `down` の引数（#5901・STACK-8）。止めたコンテナの削除（戻せない）を外す指定は無い（#5908）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DownArgs {
    /// `--file`: プロジェクト定義の TOML（必須・1 回。`up` と同じ）。
    pub(super) file: PathBuf,
    /// `--project-name`: プロジェクト名（任意・1 回。`up` と同じ優先順）。
    pub(super) project_name: Option<String>,
    /// `--volumes`: サービスが使う named volume も中身ごと消す（任意・1 回。戻せない。#5921）。
    pub(super) volumes: bool,
}

/// `down --file <path> [--project-name <n>] [--volumes]` を解析する。
///
/// 対象は定義の全サービスなので、サービス名・`--profile` は受けない（黙って無視しない）。
pub(super) fn parse_down(args: Vec<OsString>) -> Result<DownArgs, UsageError> {
    let mut file: Option<PathBuf> = None;
    let mut project_name: Option<String> = None;
    let mut volumes = false;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--volumes" && !volumes {
            volumes = true;
            continue;
        }
        let value = it.next().ok_or(UsageError)?;
        if a == "--file" && file.is_none() && !value.is_empty() {
            file = Some(PathBuf::from(value));
        } else if a == "--project-name" && project_name.is_none() {
            project_name = Some(value.into_string().map_err(|_| UsageError)?);
        } else {
            return Err(UsageError);
        }
    }
    Ok(DownArgs {
        file: file.ok_or(UsageError)?,
        project_name,
        volumes,
    })
}

/// image 系サブコマンド共通のオプション解析。`--image-root <dir>`（任意・1 回・絶対パスのみ）と、
/// `allow_force` のときの `--force`（1 回）を読み、残りの位置引数を返す。`--` 以降は位置引数。
/// 値の意味検証（存在・ディレクトリか）は oci の `ImageStore::open` に委ね、ここでは作らない・辿らない。
fn parse_image_options(
    args: Vec<OsString>,
    allow_force: bool,
) -> Result<(Option<PathBuf>, bool, Vec<OsString>), UsageError> {
    let mut image_root: Option<PathBuf> = None;
    let mut force = false;
    let mut positional: Vec<OsString> = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--" {
            positional.extend(it.by_ref());
            break;
        } else if a == "--image-root" {
            let value = it.next().ok_or(UsageError)?;
            if image_root.is_some() {
                return Err(UsageError);
            }
            image_root = Some(PathBuf::from(value));
        } else if allow_force && a == "--force" {
            if force {
                return Err(UsageError);
            }
            force = true;
        } else if is_option_like(&a) {
            return Err(UsageError);
        } else {
            positional.push(a);
        }
    }
    // 相対パスは作業ディレクトリ依存で 3 OS の挙動がぶれるため、使い方エラーとして拒否する。
    // 省略（`None`）は許し、既定の位置は `image_root` module が決める（#2384）。
    if image_root.as_ref().is_some_and(|p| !p.is_absolute()) {
        return Err(UsageError);
    }
    Ok((image_root, force, positional))
}

/// オプションを持たないコマンドの位置引数 1 個を取り出す（`--` 以降は位置引数、`-` 始まりは拒否）。
fn single_positional(args: Vec<OsString>) -> Result<String, UsageError> {
    let mut positional: Vec<OsString> = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--" {
            positional.extend(it.by_ref());
            break;
        } else if is_option_like(&a) {
            return Err(UsageError);
        } else {
            positional.push(a);
        }
    }
    single_id(positional)
}

/// `-` で始まる UTF-8 引数はオプションとして扱う（未知オプションを ID と取り違えない）。
/// 非 UTF-8 は位置引数として残り、`single_id` で拒否される。
fn is_option_like(a: &OsString) -> bool {
    a.to_str().is_some_and(|s| s.starts_with('-'))
}

/// 位置引数がちょうど 1 個の UTF-8 文字列であることを確かめる。
fn single_id(mut positional: Vec<OsString>) -> Result<String, UsageError> {
    if positional.len() != 1 {
        return Err(UsageError);
    }
    positional
        .pop()
        .and_then(|v| v.into_string().ok())
        .ok_or(UsageError)
}

/// 位置引数がちょうど 2 個の UTF-8 文字列であることを確かめる（`image tag <source> <target>`）。
fn two_positionals(positional: Vec<OsString>) -> Result<(String, String), UsageError> {
    let [a, b]: [OsString; 2] = positional.try_into().map_err(|_| UsageError)?;
    Ok((
        a.into_string().map_err(|_| UsageError)?,
        b.into_string().map_err(|_| UsageError)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(a: &[&str]) -> Vec<OsString> {
        a.iter().map(OsString::from).collect()
    }

    /// STACK-8・REPAIR-5: `--` 以降の名前も `MAX_TARGET_SERVICES` を超えたら確保を続けず使い方エラー（#4638）。
    #[test]
    fn stack8_parse_up_caps_services_after_double_dash() {
        use fandhe_container_stack::profile_filter::MAX_TARGET_SERVICES;
        // Windows では `/i` が絶対パスにならないため、一時ディレクトリで絶対パスを作る。
        let root = std::env::temp_dir().join("i");
        let r = root.to_str().expect("utf-8 temp dir");
        let base = ["--file", "/p.toml", "--image-root", r, "--"];
        let build = |n: usize| {
            let mut a = v(&base);
            a.extend((0..n).map(|i| OsString::from(format!("s{i}"))));
            a
        };
        let ok = parse_up(build(MAX_TARGET_SERVICES)).expect("at cap");
        assert_eq!(ok.services.len(), MAX_TARGET_SERVICES);
        assert!(parse_up(build(MAX_TARGET_SERVICES + 1)).is_err());
    }

    /// CLI-1・STACK-8・#5999: `up` の rootfs は既定で共有し、複製は値を取らない `--unpack` を 1 回書いたときだけ。
    #[test]
    fn stack8_5999_parse_up_unpack_is_opt_in() {
        let root = std::env::temp_dir();
        let base = [
            "--file",
            "/p.toml",
            "--image-root",
            root.to_str().expect("utf-8"),
        ];
        let parse = |extra: &[&str]| {
            parse_up(v(&[&base[..], extra].concat())).map(|a| (a.unpack, a.services))
        };
        assert_eq!(parse(&["web"]), Ok((false, vec!["web".to_owned()])));
        assert_eq!(
            parse(&["--unpack", "web"]),
            Ok((true, vec!["web".to_owned()]))
        );
        // `--` の後ろはサービス名。
        assert_eq!(
            parse(&["--", "--unpack"]),
            Ok((false, vec!["--unpack".to_owned()]))
        );
        assert_eq!(parse(&["--unpack", "--unpack"]), Err(UsageError));
        assert_eq!(parse(&["--unpack=true"]), Err(UsageError));
    }

    /// CLI-1: グローバル `--root` は先頭のみ読み、残りを返す。
    #[test]
    fn cli1_parse_global_root() {
        let (g, rest) = parse_global(v(&["--root", "/r", "start", "a"])).expect("ok");
        assert_eq!(g.root, Some(PathBuf::from("/r")));
        assert_eq!(rest, v(&["start", "a"]));
        let (g, rest) = parse_global(v(&["start"])).expect("ok");
        assert_eq!(g.root, None);
        assert_eq!(rest, v(&["start"]));
    }

    /// STACK-8・CLI-1（#5901・#5921）: `down` は `--file`（必須）・`--project-name`・値を取らない `--volumes` だけを受ける。
    #[test]
    fn stack8_cli1_5901_parse_down() {
        assert_eq!(
            parse_down(v(&["--project-name", "shop", "--file", "s.toml"])),
            Ok(DownArgs {
                file: PathBuf::from("s.toml"),
                project_name: Some("shop".to_owned()),
                volumes: false,
            })
        );
        for args in [
            &["--file", "/p.toml", "--volumes"][..],
            &["--volumes", "--file", "/p.toml"],
        ] {
            assert_eq!(
                parse_down(v(args)),
                Ok(DownArgs {
                    file: PathBuf::from("/p.toml"),
                    project_name: None,
                    volumes: true,
                }),
                "{args:?}"
            );
        }
        for bad in [
            &[][..],
            &["--file"],
            &["--file", ""],
            &["--file", "/a", "--file", "/b"],
            &["--project-name", "p"],
            &["--file", "/a", "--project-name", "p", "--project-name", "q"],
            &["--file", "/a", "web"],
            &["--file", "/a", "--profile", "x"],
            &["--file", "/a", "--image-root", "/i"],
            &["--file", "/a", "--", "web"],
            &["--volumes"],
            &["--file", "/a", "--volumes", "--volumes"],
            &["--file", "/a", "--volumes", "db"],
            &["--file", "/a", "--volumes=true"],
        ] {
            assert_eq!(parse_down(v(bad)), Err(UsageError), "{bad:?}");
        }
    }

    /// CLI-1: `--root` の値欠落・重複は使い方エラー。
    #[test]
    fn cli1_parse_global_rejects_missing_and_duplicate() {
        assert_eq!(parse_global(v(&["--root"])), Err(UsageError));
        assert_eq!(
            parse_global(v(&["--root", "/a", "--root", "/b", "start"])),
            Err(UsageError)
        );
    }

    /// CLI-1・WIN-1: `--root` を受けるのはサブコマンドより前の `--root <値>` だけ。`--root=<値>` はサブコマンド名として残り、
    /// サブコマンドの後ろではどのサブコマンドも使い方エラー。plugin-windows の `check_path_args` がこの形を前提にする。
    #[test]
    fn cli1_5254_root_is_accepted_only_before_subcommand() {
        let joined = v(&["--root=/r", "list"]);
        assert_eq!(
            parse_global(joined.clone()),
            Ok((GlobalArgs::default(), joined))
        );
        assert_eq!(super::super::Command::parse("--root=/r"), None);

        type Parses = fn(Vec<OsString>) -> bool;
        // Windows では `/i` が絶対パスにならないため、一時ディレクトリで絶対パスを作る。
        let abs = std::env::temp_dir();
        let abs = abs.to_str().expect("utf-8 temp dir");
        let up = ["--file", "/p.toml", "--image-root", abs];
        let table: [(&str, &[&str], Parses); 18] = [
            ("create", &["--bundle", "/b", "c1"], |a| {
                parse_create(a).is_ok()
            }),
            ("start", &["c1"], |a| parse_start(a).is_ok()),
            ("stop", &["c1"], |a| parse_stop(a).is_ok()),
            ("kill", &["c1"], |a| parse_kill(a).is_ok()),
            ("delete", &["c1"], |a| parse_delete(a).is_ok()),
            ("list", &[], |a| parse_list(a).is_ok()),
            ("logs", &["c1"], |a| parse_logs(a).is_ok()),
            ("exec", &["c1", "/bin/x"], |a| parse_exec(a).is_ok()),
            ("inspect", &["c1"], |a| parse_inspect(a).is_ok()),
            ("state", &["c1"], |a| parse_state(a).is_ok()),
            ("image", &["ls"], |a| parse_image(a).is_ok()),
            ("system", &["state-root"], |a| parse_system(a).is_ok()),
            ("network", &["rm", "n"], |a| parse_network(a).is_ok()),
            ("volume", &["rm", "v"], |a| parse_volume(a).is_ok()),
            ("up", &up, |a| parse_up(a).is_ok()),
            ("down", &["--file", "/p.toml"], |a| parse_down(a).is_ok()),
            ("setup", &[], |a| parse_setup(a).is_ok()),
            ("doctor", &[], |a| parse_doctor(a).is_ok()),
        ];
        // サブコマンドが増えたら表にも足す。
        let mut names: Vec<&str> = table.iter().map(|t| t.0).collect();
        let mut all: Vec<&str> = super::super::Command::ALL
            .iter()
            .map(|c| c.as_str())
            .collect();
        names.sort_unstable();
        all.sort_unstable();
        assert_eq!(names, all);
        for (name, base, parses) in table {
            assert!(parses(v(base)), "{name}");
            for root in [&["--root", "/r"][..], &["--root=/r"]] {
                assert!(!parses(v(&[root, base].concat())), "{name} {root:?} first");
                // `exec` の `<path>` より後ろはコンテナ内のコマンドの引数で、cli のオプションではない。
                if name != "exec" {
                    assert!(!parses(v(&[base, root].concat())), "{name} {root:?} last");
                }
            }
        }
    }

    /// NET-9・PLUG-11・CLI-1(#3199): pasta の 2 フラグは他のグローバルオプションと順不同で受理し、重複・併用・値欠落は使い方エラー。
    #[test]
    fn cli1_plug11_parse_global_pasta_flags() {
        let (g, rest) = parse_global(v(&[
            "--pasta-path",
            "/usr/bin/pasta",
            "--root",
            "/r",
            "--plugin-path-search",
            "list",
        ]))
        .expect("ok");
        assert_eq!(g.pasta, Some(PastaSource::Path("/usr/bin/pasta".into())));
        assert_eq!(g.root, Some(PathBuf::from("/r")));
        assert!(g.plugin_path_search);
        assert_eq!(rest, v(&["list"]));
        let (g, rest) =
            parse_global(v(&["--root", "/r", "--pasta-path-search", "create"])).expect("ok");
        assert_eq!(g.pasta, Some(PastaSource::PathSearch));
        assert_eq!(rest, v(&["create"]));
        assert_eq!(parse_global(v(&["list"])).expect("ok").0.pasta, None);
        for bad in [
            &["--pasta-path"][..],
            &["--pasta-path", "/a", "--pasta-path", "/b", "list"],
            &["--pasta-path-search", "--pasta-path-search", "list"],
            &["--pasta-path", "/a", "--pasta-path-search", "list"],
            &["--pasta-path-search", "--pasta-path", "/a", "list"],
        ] {
            assert_eq!(parse_global(v(bad)), Err(UsageError), "{bad:?}");
        }
    }

    /// MAC-4・CORE-3: `--guest-cgroup` は明示したときだけ真（既定は偽）で、重複は使い方エラー。
    #[test]
    fn mac4_4659_parse_global_guest_cgroup() {
        assert!(
            !parse_global(v(&["start", "c1"]))
                .expect("ok")
                .0
                .guest_cgroup
        );
        let (g, rest) =
            parse_global(v(&["--guest-cgroup", "--root", "/r", "start", "c1"])).expect("ok");
        assert!(g.guest_cgroup);
        assert_eq!(g.root, Some(PathBuf::from("/r")));
        assert_eq!(rest, v(&["start", "c1"]));
        assert_eq!(
            parse_global(v(&["--guest-cgroup", "--guest-cgroup", "start"])),
            Err(UsageError)
        );
        // サブコマンドの後ろでは受けない（グローバルオプションの位置の規則）。
        let (g, rest) = parse_global(v(&["start", "--guest-cgroup", "c1"])).expect("ok");
        assert!(!g.guest_cgroup);
        assert_eq!(rest, v(&["start", "--guest-cgroup", "c1"]));
    }

    /// MAC-4・SUP-9: `--guest-signal-only` は明示したときだけ真（既定は偽）で、重複は使い方エラー。
    #[test]
    fn mac4_1545_parse_global_guest_signal_only() {
        let (g, _) = parse_global(v(&["stop", "c1"])).expect("ok");
        assert!(!g.guest_signal_only);
        let (g, rest) =
            parse_global(v(&["--root", "/r", "--guest-signal-only", "stop", "c1"])).expect("ok");
        assert!(g.guest_signal_only);
        assert_eq!(rest, v(&["stop", "c1"]));
        assert_eq!(
            parse_global(v(&["--guest-signal-only", "--guest-signal-only", "stop"])),
            Err(UsageError)
        );
        // `stop` の後ろでは受けない（利用者向けのオプションではない）。
        assert_eq!(
            parse_stop(v(&["--guest-signal-only", "c1"])),
            Err(UsageError)
        );
    }

    /// PLUG-11・CLI-1: `--plugin-path-search` は `--root` と順不同で受理し、重複は使い方エラー。
    #[test]
    fn plug11_parse_global_plugin_path_search() {
        let (g, rest) =
            parse_global(v(&["--plugin-path-search", "--root", "/r", "list"])).expect("ok");
        assert!(g.plugin_path_search);
        assert_eq!(g.root, Some(PathBuf::from("/r")));
        assert_eq!(rest, v(&["list"]));
        let (g, _) =
            parse_global(v(&["--root", "/r", "--plugin-path-search", "list"])).expect("ok");
        assert!(g.plugin_path_search);
        let (g, _) = parse_global(v(&["list"])).expect("ok");
        assert!(!g.plugin_path_search);
        assert_eq!(
            parse_global(v(&["--plugin-path-search", "--plugin-path-search", "list"])),
            Err(UsageError)
        );
    }

    /// OCI-7・OCI-1・CLI-1・#2377: `--unpack` は `--image-root` と `--image` が揃ったときだけ受け、値は取らず、重複は使い方エラー。
    #[test]
    fn oci7_oci1_2377_parse_create_unpack_option() {
        let root = std::env::temp_dir();
        let r = root.to_str().unwrap();
        let d = format!("sha256:{}", "a".repeat(64));
        let ok = parse_create(v(&[
            "--unpack",
            "--image-root",
            r,
            "--image",
            &d,
            "--bundle",
            "/b",
            "c1",
        ]))
        .expect("unpack with image");
        assert_eq!(
            ok.image,
            Some(CreateImageArgs {
                image_root: root.clone(),
                reference: d.clone(),
                unpack: true,
                rootfs_overlay: false,
            })
        );
        // 位置は順不同（末尾でもよい）。
        let tail = parse_create(v(&[
            "--image-root",
            r,
            "--image",
            &d,
            "--bundle",
            "/b",
            "--unpack",
            "c1",
        ]))
        .expect("unpack at the tail");
        assert_eq!(tail.image.map(|i| i.unpack), Some(true));
        for bad in [
            // イメージの指定なし・片方だけ。
            v(&["--unpack", "--bundle", "/b", "c1"]),
            v(&["--unpack", "--bundle", "/b", "--image", &d, "c1"]),
            v(&["--unpack", "--bundle", "/b", "--image-root", r, "c1"]),
            // 重複。
            v(&[
                "--unpack",
                "--unpack",
                "--bundle",
                "/b",
                "--image-root",
                r,
                "--image",
                &d,
                "c1",
            ]),
            // 値を取らない（`--unpack=true` は未知のオプション）。
            v(&[
                "--unpack=true",
                "--bundle",
                "/b",
                "--image-root",
                r,
                "--image",
                &d,
                "c1",
            ]),
        ] {
            assert_eq!(parse_create(bad.clone()), Err(UsageError), "{bad:?}");
        }
    }

    /// OCI-2・OCI-7・CLI-1・#5395: `--rootfs-overlay` はイメージ指定があるときだけ受け、`--unpack` と排他で、重複は使い方エラー。
    #[test]
    fn oci2_oci7_5395_parse_create_rootfs_overlay_option() {
        let root = std::env::temp_dir();
        let r = root.to_str().unwrap();
        let d = format!("sha256:{}", "a".repeat(64));
        let ok = parse_create(v(&[
            "--image-root",
            r,
            "--image",
            &d,
            "--rootfs-overlay",
            "--bundle",
            "/b",
            "c1",
        ]))
        .expect("overlay with image");
        assert_eq!(
            ok.image,
            Some(CreateImageArgs {
                image_root: root.clone(),
                reference: d.clone(),
                unpack: false,
                rootfs_overlay: true,
            })
        );
        let img = ["--image-root", r, "--image", &d, "--bundle", "/b"];
        let with = |extra: &[&str]| {
            let mut a: Vec<&str> = img.to_vec();
            a.extend_from_slice(extra);
            v(&a)
        };
        for bad in [
            v(&["--rootfs-overlay", "--bundle", "/b", "c1"]),
            v(&["--rootfs-overlay", "--bundle", "/b", "--image", &d, "c1"]),
            v(&["--rootfs-overlay", "--unpack", "--bundle", "/b", "c1"]),
            with(&["--rootfs-overlay", "--unpack", "c1"]),
            with(&["--unpack", "--rootfs-overlay", "c1"]),
            with(&["--rootfs-overlay", "--rootfs-overlay", "c1"]),
            with(&["--rootfs-overlay=true", "c1"]),
        ] {
            assert_eq!(parse_create(bad.clone()), Err(UsageError), "{bad:?}");
        }
    }

    /// OCI-7・CLI-1: create の `--image-root` と `--image` は両方そろったときだけ受け、順不同・各 1 回。
    #[test]
    fn oci7_parse_create_image_options() {
        let root = std::env::temp_dir();
        let r = root.to_str().unwrap();
        let d = format!("sha256:{}", "a".repeat(64));
        let expect = Ok(CreateArgs {
            isolation: None,
            options: CreateOptionArgs::default(),
            bundle: PathBuf::from("/b"),
            id: "c1".into(),
            image: Some(CreateImageArgs {
                image_root: root.clone(),
                reference: d.clone(),
                unpack: false,
                rootfs_overlay: false,
            }),
        });
        assert_eq!(
            parse_create(v(&[
                "--image-root",
                r,
                "--image",
                &d,
                "--bundle",
                "/b",
                "c1"
            ])),
            expect
        );
        assert_eq!(
            parse_create(v(&[
                "--bundle",
                "/b",
                "--image",
                &d,
                "--image-root",
                r,
                "--",
                "c1"
            ])),
            expect
        );
        for bad in [
            v(&["--bundle", "/b", "--image", &d, "c1"]),
            v(&["--bundle", "/b", "--image-root", r, "c1"]),
            v(&["--bundle", "/b", "--image-root", "rel", "--image", &d, "c1"]),
            v(&[
                "--bundle",
                "/b",
                "--image-root",
                r,
                "--image-root",
                r,
                "--image",
                &d,
                "c1",
            ]),
            v(&[
                "--bundle",
                "/b",
                "--image-root",
                r,
                "--image",
                &d,
                "--image",
                &d,
                "c1",
            ]),
            v(&["--bundle", "/b", "--image-root", r, "--image"]),
            v(&["--bundle", "/b", "--", "--image", "c1"]),
        ] {
            assert_eq!(parse_create(bad.clone()), Err(UsageError), "{bad:?}");
        }
    }

    /// OCI-7・CLI-1: delete の `--image-root` は任意・絶対パスのみ・1 回まで。
    #[test]
    fn oci7_parse_delete_image_root() {
        let root = std::env::temp_dir();
        let r = root.to_str().unwrap();
        assert_eq!(
            parse_delete(v(&["--image-root", r, "--force", "c1"])),
            Ok(DeleteArgs {
                id: "c1".into(),
                force: true,
                image_root: Some(root.clone()),
            })
        );
        for bad in [
            v(&["--image-root", "rel", "c1"]),
            v(&["--image-root", r, "--image-root", r, "c1"]),
            v(&["--image-root"]),
        ] {
            assert_eq!(parse_delete(bad.clone()), Err(UsageError), "{bad:?}");
        }
    }

    /// SUP-12・CLI-1(#2713): create の起動オプションは生の文字列のまま集め、繰り返しは指定順に保つ。
    #[test]
    fn sup12_parse_create_collects_options() {
        let got = parse_create(v(&[
            "--ulimit",
            "nofile=1024:2048",
            "--ulimit",
            "nproc=64",
            "-e",
            "A=1",
            "--env",
            "B=2",
            "--env-file",
            "/e.env",
            "--label",
            "tier=web",
            "--ipc",
            "private",
            "--shm-size",
            "128m",
            "--tmpfs",
            "/run:rw",
            "--bundle",
            "/b",
            "c1",
        ]))
        .expect("parsed");
        assert_eq!(
            got.options,
            CreateOptionArgs {
                ulimits: vec!["nofile=1024:2048".into(), "nproc=64".into()],
                env: vec!["A=1".into(), "B=2".into()],
                env_files: vec![PathBuf::from("/e.env")],
                labels: vec!["tier=web".into()],
                ipc: Some("private".into()),
                shm_size: Some("128m".into()),
                tmpfs: vec!["/run:rw".into()],
                cap_drop: Vec::new(),
                cap_add: Vec::new(),
                read_only: false,
                init: false,
                stop_signal: None,
                stop_timeout: None,
                network: CreateNetworkArgs::default(),
            }
        );
    }

    /// CLI-1・SUP-12(#2828): `create --read-only` は値を取らないフラグで、指定の有無が `read_only` になる。
    /// 重複・`--read-only=true`・`--read-only true`(余剰の位置引数)は使い方エラー。
    #[test]
    fn cli1_parse_create_read_only() {
        let a = parse_create(v(&["--read-only", "--bundle", "/b", "c1"])).expect("parsed");
        assert!(a.options.read_only);
        assert_eq!(a.id, "c1");
        let a = parse_create(v(&["--bundle", "/b", "c1", "--read-only"])).expect("parsed");
        assert!(a.options.read_only);
        let a = parse_create(v(&["--bundle", "/b", "c1"])).expect("parsed");
        assert!(!a.options.read_only);
        for bad in [
            v(&["--read-only", "--read-only", "--bundle", "/b", "c1"]),
            v(&["--read-only=true", "--bundle", "/b", "c1"]),
            v(&["--read-only=false", "--bundle", "/b", "c1"]),
            v(&["--read-only", "true", "--bundle", "/b", "c1"]),
        ] {
            assert!(parse_create(bad).is_err());
        }
    }

    /// SUP-8・CLI-1: `create --init` は値を取らないフラグで、指定の有無が `init` になる。
    /// 重複・`--init=true`・`--init true`(余剰の位置引数)は使い方エラー。
    #[test]
    fn sup8_parse_create_init() {
        let a = parse_create(v(&["--init", "--bundle", "/b", "c1"])).expect("parsed");
        assert!(a.options.init);
        assert_eq!(a.id, "c1");
        let a = parse_create(v(&["--bundle", "/b", "c1", "--init"])).expect("parsed");
        assert!(a.options.init);
        let a = parse_create(v(&["--bundle", "/b", "c1"])).expect("parsed");
        assert!(!a.options.init);
        for bad in [
            v(&["--init", "--init", "--bundle", "/b", "c1"]),
            v(&["--init=true", "--bundle", "/b", "c1"]),
            v(&["--init=false", "--bundle", "/b", "c1"]),
            v(&["--init", "true", "--bundle", "/b", "c1"]),
        ] {
            assert!(parse_create(bad).is_err());
        }
    }

    /// CLI-1・#2283: `--isolation <値>` / `--isolation=<値>` は `shared-vm` / `vm` だけを 1 回まで受ける。省くと `None`（各 OS の既定）。
    #[test]
    fn cli1_2283_parse_create_isolation() {
        let get = |extra: &[&str]| {
            let mut a = extra.to_vec();
            a.extend(["--bundle", "/b", "c1"]);
            parse_create(v(&a)).map(|c| c.isolation)
        };
        assert_eq!(get(&[]), Ok(None));
        assert_eq!(
            get(&["--isolation", "shared-vm"]),
            Ok(Some(Isolation::SharedVm))
        );
        assert_eq!(get(&["--isolation", "vm"]), Ok(Some(Isolation::Vm)));
        assert_eq!(get(&["--isolation=vm"]), Ok(Some(Isolation::Vm)));
        assert_eq!(
            get(&["--isolation=shared-vm"]),
            Ok(Some(Isolation::SharedVm))
        );
        for bad in [
            &["--isolation"][..],
            &["--isolation", "VM"],
            &["--isolation", "shared_vm"],
            &["--isolation", ""],
            &["--isolation="],
            &["--isolation=", "vm"],
            &["--isolation=VM"],
            &["--isolation", "vm", "--isolation", "vm"],
            &["--isolation=vm", "--isolation", "shared-vm"],
        ] {
            assert_eq!(get(bad), Err(UsageError), "{bad:?}");
        }
    }

    /// NET-12・CLI-1(#1871): ネットワーク関連フラグは生の文字列のまま指定順に集める。
    #[test]
    fn cli1_net12_parse_create_network_options() {
        let got = parse_create(v(&[
            "--network",
            "host",
            "--add-host",
            "a:1.2.3.4",
            "--add-host",
            "b:::1",
            "--dns",
            "127.0.0.1",
            "--bundle",
            "/b",
            "c1",
        ]))
        .expect("parsed");
        assert_eq!(
            got.options.network,
            CreateNetworkArgs {
                network: Some("host".into()),
                add_hosts: vec!["a:1.2.3.4".into(), "b:::1".into()],
                dns: vec!["127.0.0.1".into()],
                publish: vec![],
            }
        );
    }

    /// NET-12・SEC-1(#1871): 重複・値の欠落・件数と 1 値の長さの上限超過は使い方エラー(確保の前に止める)。
    #[test]
    fn cli1_net12_parse_create_network_limits() {
        let with = |extra: Vec<OsString>| {
            let mut a = extra;
            a.extend(v(&["--bundle", "/b", "c1"]));
            parse_create(a)
        };
        let rep = |flag: &str, value: &str, n: usize| -> Vec<OsString> {
            (0..n).flat_map(|_| v(&[flag, value])).collect()
        };
        assert!(with(rep("--add-host", "h:1.2.3.4", 256)).is_ok());
        assert_eq!(with(rep("--add-host", "h:1.2.3.4", 257)), Err(UsageError));
        assert!(with(rep("--dns", "127.0.0.1", 32)).is_ok());
        assert_eq!(with(rep("--dns", "127.0.0.1", 33)), Err(UsageError));
        assert!(with(rep("--add-host", &"a".repeat(299), 1)).is_ok());
        assert_eq!(
            with(rep("--add-host", &"a".repeat(300), 1)),
            Err(UsageError)
        );
        assert!(with(rep("--dns", &"1".repeat(45), 1)).is_ok());
        assert_eq!(with(rep("--dns", &"1".repeat(46), 1)), Err(UsageError));
        assert!(with(rep("--publish", "8080:80", 64)).is_ok());
        assert_eq!(with(rep("--publish", "8080:80", 65)), Err(UsageError));
        assert!(with(rep("-p", &"1".repeat(64), 1)).is_ok());
        assert_eq!(with(rep("-p", &"1".repeat(65), 1)), Err(UsageError));
        assert!(with(rep("--network", &"a".repeat(64), 1)).is_ok());
        assert_eq!(with(rep("--network", &"a".repeat(65), 1)), Err(UsageError));
        assert_eq!(with(rep("--network", "none", 2)), Err(UsageError));
        assert_eq!(
            parse_create(v(&["--bundle", "/b", "c1", "--dns"])),
            Err(UsageError)
        );
        assert_eq!(
            parse_create(v(&["--bundle", "/b", "c1", "--network"])),
            Err(UsageError)
        );
    }

    /// SUP-12・SEC-1(#2713): `--ipc` / `--shm-size` の重複、値の欠落、繰り返しの件数超過は使い方エラー。
    #[test]
    fn sup12_parse_create_rejects_bad_options() {
        for bad in [
            v(&["--ipc", "host", "--ipc", "private", "--bundle", "/b", "c1"]),
            v(&[
                "--shm-size",
                "1m",
                "--shm-size",
                "2m",
                "--bundle",
                "/b",
                "c1",
            ]),
            v(&["--bundle", "/b", "c1", "--ulimit"]),
            v(&["--bundle", "/b", "c1", "--env"]),
        ] {
            assert_eq!(parse_create(bad), Err(UsageError));
        }
        let mut many = vec![];
        for _ in 0..=MAX_CREATE_ULIMITS {
            many.extend(v(&["--ulimit", "nofile=1"]));
        }
        many.extend(v(&["--bundle", "/b", "c1"]));
        assert_eq!(parse_create(many), Err(UsageError));
        let mut files = vec![];
        for _ in 0..=MAX_CREATE_ENV_FILES {
            files.extend(v(&["--env-file", "/e"]));
        }
        files.extend(v(&["--bundle", "/b", "c1"]));
        assert_eq!(parse_create(files), Err(UsageError));
    }

    /// CLI-1: create の正常系（順不同・`--` 以降は位置引数）。
    #[test]
    fn cli1_parse_create_ok() {
        let expect = CreateArgs {
            isolation: None,
            options: CreateOptionArgs::default(),
            bundle: PathBuf::from("/b"),
            id: "c1".into(),
            image: None,
        };
        assert_eq!(
            parse_create(v(&["--bundle", "/b", "c1"])),
            Ok(expect.clone())
        );
        assert_eq!(
            parse_create(v(&["c1", "--bundle", "/b"])),
            Ok(expect.clone())
        );
        assert_eq!(parse_create(v(&["--bundle", "/b", "--", "c1"])), Ok(expect));
        assert_eq!(
            parse_create(v(&["--bundle", "/b", "--", "-x"])).map(|a| a.id),
            Ok("-x".to_string())
        );
    }

    /// CLI-1: create の異常系（bundle 欠落・値欠落・重複・未知オプション・位置引数の過不足）。
    #[test]
    fn cli1_parse_create_rejects_invalid() {
        for a in [
            v(&["c1"]),
            v(&["--bundle"]),
            v(&["--bundle", "/b"]),
            v(&["--bundle", "/a", "--bundle", "/b", "c1"]),
            v(&["--bundle", "/b", "--unknown", "c1"]),
            v(&["--bundle", "/b", "c1", "c2"]),
            v(&[]),
        ] {
            assert_eq!(parse_create(a), Err(UsageError));
        }
    }

    /// CLI-1: start の正常系と異常系。
    #[test]
    fn cli1_parse_start() {
        assert_eq!(
            parse_start(v(&["c1"])),
            Ok(StartArgs {
                id: "c1".into(),
                audit_policy: None
            })
        );
        assert_eq!(
            parse_start(v(&["--", "-c"])),
            Ok(StartArgs {
                id: "-c".into(),
                audit_policy: None
            })
        );
        for a in [v(&[]), v(&["a", "b"]), v(&["--all", "a"]), v(&["-a"])] {
            assert_eq!(parse_start(a), Err(UsageError));
        }
    }

    /// SEC-4・#2761: `--audit-policy` は値つきで 1 回だけ・順不同。生の値をそのまま保持する。
    #[test]
    fn sec4_cli1_parse_start_audit_policy() {
        let ok = |id: &str, p: &str| {
            Ok(StartArgs {
                id: id.into(),
                audit_policy: Some(p.into()),
            })
        };
        assert_eq!(
            parse_start(v(&["--audit-policy", "strict", "c1"])),
            ok("c1", "strict")
        );
        assert_eq!(
            parse_start(v(&["c1", "--audit-policy", "best-effort"])),
            ok("c1", "best-effort")
        );
        assert_eq!(
            parse_start(v(&["--audit-policy", "x", "--", "-c"])),
            ok("-c", "x")
        );
        for a in [
            v(&["--audit-policy"]),
            v(&["--audit-policy", "strict"]),
            v(&["--audit-policy", "strict", "--audit-policy", "strict", "c1"]),
            v(&["--audit-policy", "strict", "a", "b"]),
        ] {
            assert_eq!(parse_start(a), Err(UsageError));
        }
    }

    /// CLI-1: 非 UTF-8 の ID は使い方エラー。
    #[cfg(unix)]
    #[test]
    fn cli1_parse_start_rejects_non_utf8_id() {
        use std::os::unix::ffi::OsStringExt;
        assert_eq!(
            parse_start(vec![OsString::from_vec(vec![0x66, 0xff])]),
            Err(UsageError)
        );
    }

    /// CLI-1: stop は位置引数 1 個のみ。
    #[test]
    fn cli1_parse_stop() {
        assert_eq!(
            parse_stop(v(&["c1"])),
            Ok(StopArgs {
                id: "c1".into(),
                signal: None,
                timeout: None,
            })
        );
        assert_eq!(
            parse_stop(v(&["--", "-c"])),
            Ok(StopArgs {
                id: "-c".into(),
                signal: None,
                timeout: None,
            })
        );
        for a in [v(&[]), v(&["a", "b"]), v(&["--force", "a"]), v(&["-a"])] {
            assert_eq!(parse_stop(a), Err(UsageError));
        }
    }

    /// CLI-1・SUP-9: `create --stop-signal`・`--stop-timeout` は各 1 回だけ受ける。秒数の範囲は `stop --timeout` と同じ。
    #[test]
    fn cli1_sup9_parse_create_stop_defaults() {
        let parse = |a: &[&str]| {
            let args = [&["--bundle", "/b"], a, &["c1"]].concat();
            parse_create(v(&args)).map(|a| (a.options.stop_signal, a.options.stop_timeout))
        };
        assert_eq!(parse(&[]), Ok((None, None)));
        for (text, want) in [("0", 0), ("86280", 86_280)] {
            assert_eq!(
                parse(&["--stop-signal", "SIGINT", "--stop-timeout", text]),
                Ok((Some("SIGINT".into()), Some(Duration::from_secs(want))))
            );
        }
        for a in [
            &["--stop-timeout", "86281"][..],
            &["--stop-timeout", "-1"],
            &["--stop-timeout", "10s"],
            &["--stop-timeout", ""],
            &["--stop-timeout", "1", "--stop-timeout", "1"],
            &["--stop-signal", "2", "--stop-signal", "2"],
        ] {
            assert_eq!(parse(a), Err(UsageError), "{a:?}");
        }
        for name in ["--stop-signal", "--stop-timeout"] {
            let missing = v(&["--bundle", "/b", "c1", name]);
            assert_eq!(parse_create(missing), Err(UsageError), "{name}");
        }
    }

    /// CLI-1・SUP-9: `stop --timeout` は 0〜86280 の整数を 1 回だけ受ける。範囲外・`-1`・`--time`・`-t` は使い方エラー。
    #[test]
    fn cli1_sup9_parse_stop_timeout() {
        let timeout = |a: &[&str]| parse_stop(v(a)).map(|a| a.timeout);
        for (text, want) in [("0", 0), ("30", 30), ("86280", 86_280)] {
            let want = Ok(Some(Duration::from_secs(want)));
            assert_eq!(timeout(&["--timeout", text, "c1"]), want);
            assert_eq!(timeout(&["c1", "--timeout", text]), want);
        }
        for a in [
            &["--timeout", "c1"][..],
            &["c1", "--timeout"],
            &["--timeout", "-1", "c1"],
            &["--timeout", "86281", "c1"],
            &["--timeout", "1.5", "c1"],
            &["--timeout", "10s", "c1"],
            &["--timeout", "", "c1"],
            &["--timeout", "1", "--timeout", "1", "c1"],
            &["--time", "1", "c1"],
            &["-t", "1", "c1"],
        ] {
            assert_eq!(timeout(a), Err(UsageError), "{a:?}");
        }
    }

    /// CLI-1・#1902: `kill <id> [<signal>]` の構文（値の意味は見ない）。
    #[test]
    fn cli1_parse_kill() {
        let ok = |id: &str, signal: Option<&str>| {
            Ok(KillArgs {
                id: id.to_owned(),
                signal: signal.map(str::to_owned),
            })
        };
        assert_eq!(parse_kill(v(&["c1"])), ok("c1", None));
        assert_eq!(parse_kill(v(&["c1", "KILL"])), ok("c1", Some("KILL")));
        assert_eq!(parse_kill(v(&["--", "-c"])), ok("-c", None));
        assert_eq!(parse_kill(v(&["--", "c1", "-9"])), ok("c1", Some("-9")));
        assert_eq!(parse_kill(v(&["c1", "BOGUS"])), ok("c1", Some("BOGUS")));
        for a in [
            v(&[]),
            v(&["a", "b", "c"]),
            v(&["--signal", "9", "c1"]),
            v(&["-9", "c1"]),
            v(&["c1", "-9"]),
            v(&["--x", "c1"]),
        ] {
            assert_eq!(parse_kill(a), Err(UsageError));
        }
    }

    #[cfg(unix)]
    #[test]
    fn cli1_parse_kill_rejects_non_utf8() {
        use std::os::unix::ffi::OsStringExt;
        let bad = || OsString::from_vec(vec![0x66, 0xff]);
        assert_eq!(parse_kill(vec![bad()]), Err(UsageError));
        assert_eq!(
            parse_kill(vec![OsString::from("c1"), bad()]),
            Err(UsageError)
        );
    }

    /// CLI-1・#2775: `stop --signal` は前後どちらでも受け、値の欠落・重複・`-s` は使い方エラー。値の意味は見ない。
    #[test]
    fn cli1_parse_stop_signal() {
        let want = Ok(StopArgs {
            id: "c1".into(),
            signal: Some("SIGKILL".into()),
            timeout: None,
        });
        assert_eq!(parse_stop(v(&["--signal", "SIGKILL", "c1"])), want);
        assert_eq!(parse_stop(v(&["c1", "--signal", "SIGKILL"])), want);
        assert_eq!(
            parse_stop(v(&["--signal", "BOGUS", "c1"])).map(|a| a.signal),
            Ok(Some("BOGUS".into()))
        );
        for a in [
            v(&["--signal"]),
            v(&["c1", "--signal"]),
            v(&["--signal", "9", "--signal", "15", "c1"]),
            v(&["-s", "9", "c1"]),
            v(&["--signal", "9"]),
        ] {
            assert_eq!(parse_stop(a), Err(UsageError));
        }
    }

    /// CLI-1・SUP-11・#1903: `state` は ID をちょうど 1 つ受け、オプション・余分な引数は使い方エラー。
    #[test]
    fn cli1_parse_state() {
        assert_eq!(parse_state(v(&["c1"])), Ok(StateArgs { id: "c1".into() }));
        for a in [
            v(&[]),
            v(&["a", "b"]),
            v(&["--x", "c1"]),
            v(&["--json", "c1"]),
        ] {
            assert_eq!(parse_state(a), Err(UsageError));
        }
    }

    /// CLI-1・#2775: `inspect` は ID をちょうど 1 つ受け、オプション・余分な引数は使い方エラー。
    #[test]
    fn cli1_parse_inspect() {
        assert_eq!(
            parse_inspect(v(&["c1"])),
            Ok(InspectArgs { id: "c1".into() })
        );
        for a in [v(&[]), v(&["a", "b"]), v(&["--format", "a"]), v(&["-a"])] {
            assert_eq!(parse_inspect(a), Err(UsageError));
        }
    }

    /// CLI-1・#2775: `create --cap-drop` は繰り返し指定でき、値の欠落と件数超過は使い方エラー。値の意味は見ない。
    #[test]
    fn cli1_parse_create_cap_drop() {
        let a = parse_create(v(&[
            "--bundle",
            "/b",
            "--cap-drop",
            "ALL",
            "--cap-drop",
            "chown",
            "c1",
        ]))
        .expect("parse");
        assert_eq!(a.options.cap_drop, vec!["ALL".to_string(), "chown".into()]);
        assert_eq!(
            parse_create(v(&["--bundle", "/b", "c1", "--cap-drop"])),
            Err(UsageError)
        );
        let mut many = vec!["--bundle", "/b"];
        for _ in 0..=fandhe_container_core::capabilities::MAX_DROP_NAMES {
            many.extend(["--cap-drop", "chown"]);
        }
        many.push("c1");
        assert_eq!(parse_create(v(&many)), Err(UsageError));
    }

    /// CLI-1・SEC-1・#4794: `create --cap-add` は繰り返し指定でき、値の欠落と件数超過は使い方エラー。値の意味は見ない。
    #[test]
    fn cli1_sec1_4794_parse_create_cap_add() {
        let a = parse_create(v(&[
            "--bundle",
            "/b",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "NET_BIND_SERVICE",
            "--cap-add",
            "kill",
            "c1",
        ]))
        .expect("parse");
        assert_eq!(
            a.options.cap_add,
            vec!["NET_BIND_SERVICE".to_string(), "kill".into()]
        );
        assert_eq!(a.options.cap_drop, vec!["ALL".to_string()]);
        assert_eq!(
            parse_create(v(&["--bundle", "/b", "c1", "--cap-add"])),
            Err(UsageError)
        );
        let mut many = vec!["--bundle", "/b"];
        for _ in 0..=fandhe_container_core::capabilities::MAX_DROP_NAMES {
            many.extend(["--cap-add", "kill"]);
        }
        many.push("c1");
        assert_eq!(parse_create(v(&many)), Err(UsageError));
    }

    /// CLI-1: delete の正常系（`--force` は前後どちらでも・`--` 以降は位置引数）。
    #[test]
    fn cli1_parse_delete_ok() {
        let plain = DeleteArgs {
            id: "c1".into(),
            force: false,
            image_root: None,
        };
        let forced = DeleteArgs {
            id: "c1".into(),
            force: true,
            image_root: None,
        };
        assert_eq!(parse_delete(v(&["c1"])), Ok(plain));
        assert_eq!(parse_delete(v(&["--force", "c1"])), Ok(forced.clone()));
        assert_eq!(parse_delete(v(&["c1", "--force"])), Ok(forced));
        assert_eq!(
            parse_delete(v(&["--force", "--", "-x"])),
            Ok(DeleteArgs {
                id: "-x".into(),
                force: true,
                image_root: None
            })
        );
    }

    /// CLI-1: delete の異常系（空・2 個・未知オプション・`--force` 重複・短縮形）。
    #[test]
    fn cli1_parse_delete_rejects_invalid() {
        for a in [
            v(&[]),
            v(&["a", "b"]),
            v(&["--x", "a"]),
            v(&["-f", "a"]),
            v(&["--force", "--force", "a"]),
            v(&["--force"]),
        ] {
            assert_eq!(parse_delete(a), Err(UsageError));
        }
    }

    /// CLI-1: 非 UTF-8 の ID は stop / delete でも使い方エラー。
    #[cfg(unix)]
    #[test]
    fn cli1_parse_stop_delete_reject_non_utf8_id() {
        use std::os::unix::ffi::OsStringExt;
        let bad = || vec![OsString::from_vec(vec![0x66, 0xff])];
        assert_eq!(parse_stop(bad()), Err(UsageError));
        assert_eq!(parse_delete(bad()), Err(UsageError));
    }

    /// CLI-1: list は引数なし（または `--` のみ）だけ受理する。
    #[test]
    fn cli1_parse_list() {
        assert_eq!(parse_list(v(&[])), Ok(ListArgs));
        assert_eq!(parse_list(v(&["--"])), Ok(ListArgs));
        for a in [v(&["x"]), v(&["--all"]), v(&["--", "x"]), v(&["-a"])] {
            assert_eq!(parse_list(a), Err(UsageError));
        }
    }

    /// CLI-1: doctor は引数なし（または `--` のみ）だけ受理する。
    #[test]
    fn cli1_parse_doctor() {
        assert_eq!(parse_doctor(v(&[])), Ok(DoctorArgs));
        assert_eq!(parse_doctor(v(&["--"])), Ok(DoctorArgs));
        for a in [v(&["x"]), v(&["--x"]), v(&["--", "x"])] {
            assert_eq!(parse_doctor(a), Err(UsageError));
        }
    }

    /// CLI-2: setup は引数なし（または `--` のみ）だけ受理する。
    #[test]
    fn cli2_parse_setup() {
        assert_eq!(parse_setup(v(&[])), Ok(SetupArgs));
        assert_eq!(parse_setup(v(&["--"])), Ok(SetupArgs));
        for a in [v(&["x"]), v(&["--all"]), v(&["--", "x"])] {
            assert_eq!(parse_setup(a), Err(UsageError));
        }
    }

    fn logs_plain(id: &str) -> LogsArgs {
        LogsArgs {
            id: id.into(),
            follow: false,
            tail: None,
            stream: None,
            escape: false,
        }
    }

    /// CLI-1: logs は位置引数 1 個のみ（オプションなし）。
    #[test]
    fn cli1_parse_logs() {
        assert_eq!(parse_logs(v(&["c1"])), Ok(logs_plain("c1")));
        assert_eq!(parse_logs(v(&["--", "-c"])), Ok(logs_plain("-c")));
        for a in [v(&[]), v(&["a", "b"]), v(&["--x", "a"]), v(&["-f", "a"])] {
            assert_eq!(parse_logs(a.clone()), Err(UsageError), "{a:?}");
        }
    }

    /// CLI-1・SUP-7: logs のオプション（順不同・各 1 回まで・長い形だけ）。
    #[test]
    fn cli1_parse_logs_options() {
        assert_eq!(
            parse_logs(v(&[
                "--follow", "--tail", "5", "--stream", "stderr", "--escape", "c1"
            ])),
            Ok(LogsArgs {
                id: "c1".into(),
                follow: true,
                tail: Some(5),
                stream: Some(LogStreamArg::Stderr),
                escape: true,
            })
        );
        assert_eq!(
            parse_logs(v(&["c1", "--escape", "--tail", "0"])),
            Ok(LogsArgs {
                tail: Some(0),
                escape: true,
                ..logs_plain("c1")
            })
        );
        assert_eq!(
            parse_logs(v(&["--stream", "stdout", "--", "--follow"])),
            Ok(LogsArgs {
                stream: Some(LogStreamArg::Stdout),
                ..logs_plain("--follow")
            })
        );
        assert_eq!(
            parse_logs(v(&["--tail", "1000000", "c1"])).map(|a| a.tail),
            Ok(Some(1_000_000))
        );
        for bad in [
            v(&["--tail"]),
            v(&["--tail", "c1"]),
            v(&["--tail", "x", "c1"]),
            v(&["--tail", "-1", "c1"]),
            v(&["--tail", "+5", "c1"]),
            v(&["--tail", " 5", "c1"]),
            v(&["--tail", "all", "c1"]),
            v(&["--tail", "", "c1"]),
            v(&["--tail", "1000001", "c1"]),
            v(&["--tail", "99999999999", "c1"]),
            v(&["--tail=5", "c1"]),
            v(&["--tail", "1", "--tail", "2", "c1"]),
            v(&["--stream", "bogus", "c1"]),
            v(&["--stream"]),
            v(&["--stream", "stdout", "--stream", "stderr", "c1"]),
            v(&["--follow", "--follow", "c1"]),
            v(&["--escape", "--escape", "c1"]),
            v(&["-f", "c1"]),
            v(&["-n", "1", "c1"]),
            v(&["--follow"]),
        ] {
            assert_eq!(parse_logs(bad.clone()), Err(UsageError), "{bad:?}");
        }
    }

    /// CLI-1: `--tail` の上限は supervisor の定数と同じ。
    #[test]
    fn cli1_logs_tail_limit_matches_supervisor() {
        assert_eq!(
            MAX_LOGS_TAIL,
            fandhe_container_supervisor::logs::MAX_TAIL_RECORDS
        );
    }

    /// CLI-1: 非 UTF-8 の ID は logs でも使い方エラー。
    #[cfg(unix)]
    #[test]
    fn cli1_parse_logs_rejects_non_utf8_id() {
        use std::os::unix::ffi::OsStringExt;
        assert_eq!(
            parse_logs(vec![OsString::from_vec(vec![0x66, 0xff])]),
            Err(UsageError)
        );
    }

    /// CLI-1・OCI-7: image ls / system df の正常系と異常系。
    #[test]
    fn cli1_oci7_parse_image_ls_and_system_df() {
        let root = std::env::temp_dir();
        let r = root.to_str().expect("utf8").to_owned();
        assert_eq!(
            parse_image(v(&["ls", "--image-root", &r])),
            Ok(ImageArgs::Ls(ImageLsArgs {
                image_root: Some(root.clone())
            }))
        );
        assert_eq!(
            parse_system(v(&["df", "--image-root", &r])),
            Ok(SystemArgs::Df(SystemDfArgs {
                image_root: Some(root.clone())
            }))
        );
        for bad in [
            v(&[]),
            v(&["bogus"]),
            v(&["ls", "--image-root"]),
            v(&["ls", "--image-root", "rel/dir"]),
            v(&["ls", "--image-root", &r, "extra"]),
            v(&["ls", "--image-root", &r, "--image-root", &r]),
            v(&["ls", "--force", "--image-root", &r]),
            v(&["ls", "--bogus", "--image-root", &r]),
        ] {
            assert_eq!(parse_image(bad.clone()), Err(UsageError), "{bad:?}");
        }
        for bad in [
            v(&[]),
            v(&["bogus"]),
            v(&["df", "--image-root", &r, "extra"]),
            v(&["state-root", "extra"]),
            v(&["state-root", "--image-root", &r]),
            v(&["State-Root"]),
        ] {
            assert_eq!(parse_system(bad.clone()), Err(UsageError), "{bad:?}");
        }
    }

    /// CLI-1・OCI-7・#2384: `--image-root` を省いた構文は `None` で受かる（既定の位置は `image_root` module）。
    #[test]
    fn cli1_oci7_parse_image_root_omitted() {
        assert_eq!(
            parse_image(v(&["ls"])),
            Ok(ImageArgs::Ls(ImageLsArgs { image_root: None }))
        );
        assert_eq!(
            parse_system(v(&["df"])),
            Ok(SystemArgs::Df(SystemDfArgs { image_root: None }))
        );
        assert_eq!(parse_system(v(&["state-root"])), Ok(SystemArgs::StateRoot));
        assert_eq!(
            parse_image(v(&["rm", "x"])),
            Ok(ImageArgs::Rm(ImageRmArgs {
                image_root: None,
                force: false,
                reference: "x".into()
            }))
        );
        assert_eq!(
            parse_image(v(&["tag", "a", "b"])),
            Ok(ImageArgs::Tag(ImageTagArgs {
                image_root: None,
                source: "a".into(),
                target: "b".into()
            }))
        );
    }

    /// CLI-1・OCI-7・#2384: image prune の構文（省略可・位置引数と --force は拒否）。
    #[test]
    fn cli1_oci7_parse_image_prune() {
        let root = std::env::temp_dir();
        let r = root.to_str().expect("utf8").to_owned();
        assert_eq!(
            parse_image(v(&["prune"])),
            Ok(ImageArgs::Prune(ImagePruneArgs { image_root: None }))
        );
        assert_eq!(
            parse_image(v(&["prune", "--image-root", &r])),
            Ok(ImageArgs::Prune(ImagePruneArgs {
                image_root: Some(root.clone())
            }))
        );
        for bad in [
            v(&["prune", "extra"]),
            v(&["prune", "--force"]),
            v(&["prune", "--image-root"]),
            v(&["prune", "--image-root", "rel/dir"]),
            v(&["prune", "--image-root", &r, "--image-root", &r]),
            v(&["prune", "--", "x"]),
        ] {
            assert_eq!(parse_image(bad.clone()), Err(UsageError), "{bad:?}");
        }
    }

    /// CLI-1・OCI-7: image rm の構文（--force は 1 回・順不同・`--` 以降は位置引数・参照は 1 個）。
    #[test]
    fn cli1_oci7_parse_image_rm() {
        let root = std::env::temp_dir();
        let r = root.to_str().expect("utf8").to_owned();
        let expect = |force: bool| {
            Ok(ImageArgs::Rm(ImageRmArgs {
                image_root: Some(root.clone()),
                force,
                reference: "busybox:latest".into(),
            }))
        };
        assert_eq!(
            parse_image(v(&["rm", "--image-root", &r, "busybox:latest"])),
            expect(false)
        );
        assert_eq!(
            parse_image(v(&["rm", "--force", "busybox:latest", "--image-root", &r])),
            expect(true)
        );
        assert_eq!(
            parse_image(v(&["rm", "--image-root", &r, "--", "busybox:latest"])),
            expect(false)
        );
        for bad in [
            v(&["rm", "--image-root", &r]),
            v(&["rm", "--image-root", &r, "a", "b"]),
            v(&["rm", "--force", "--force", "--image-root", &r, "x"]),
            v(&["rm", "--bogus", "--image-root", &r, "x"]),
        ] {
            assert_eq!(parse_image(bad.clone()), Err(UsageError), "{bad:?}");
        }
    }

    /// CLI-1・OCI-7: image tag の構文（順不同・`--` 以降は位置引数・位置引数はちょうど 2 個・--force は不可）。
    #[test]
    fn cli1_oci7_parse_image_tag() {
        let root = std::env::temp_dir();
        let r = root.to_str().expect("utf8").to_owned();
        let expect = Ok(ImageArgs::Tag(ImageTagArgs {
            image_root: Some(root.clone()),
            source: "busybox".into(),
            target: "busybox:v2".into(),
        }));
        assert_eq!(
            parse_image(v(&["tag", "--image-root", &r, "busybox", "busybox:v2"])),
            expect
        );
        assert_eq!(
            parse_image(v(&["tag", "busybox", "busybox:v2", "--image-root", &r])),
            expect
        );
        assert_eq!(
            parse_image(v(&[
                "tag",
                "--image-root",
                &r,
                "--",
                "busybox",
                "busybox:v2"
            ])),
            expect
        );
        for bad in [
            v(&["tag", "--image-root", &r, "a"]),
            v(&["tag", "--image-root", &r, "a", "b", "c"]),
            v(&["tag", "--force", "--image-root", &r, "a", "b"]),
            v(&["tag", "--image-root", "rel/dir", "a", "b"]),
            v(&["tag", "--image-root", &r, "--image-root", &r, "a", "b"]),
            v(&["tag", "--bogus", "--image-root", &r, "a", "b"]),
        ] {
            assert_eq!(parse_image(bad.clone()), Err(UsageError), "{bad:?}");
        }
    }

    /// SUP-6・CLI-1・#2626: `exec` はオプション（`--env`・`--timeout`）を `<id>` の前に受け、`<id>` の後ろは
    /// オプション風の語を含めてすべてコマンドの引数として保つ。
    #[test]
    fn sup6_parse_exec_options_and_command() {
        let a = parse_exec(v(&["c1", "/bin/echo", "hi", "-n", "--env"])).expect("ok");
        assert_eq!(a.id, "c1");
        assert_eq!(a.path, "/bin/echo");
        assert_eq!(a.args, vec!["hi", "-n", "--env"]);
        assert!(a.env.is_empty());
        assert_eq!(a.timeout, Duration::from_secs(EXEC_DEFAULT_TIMEOUT_SECS));

        let a = parse_exec(v(&[
            "--env",
            "A=1",
            "--timeout",
            "30",
            "--env",
            "B=",
            "c1",
            "/bin/true",
        ]))
        .expect("ok");
        let env: Vec<(&str, &str)> = a.env.iter().map(|e| (e.key(), e.value())).collect();
        assert_eq!(env, vec![("A", "1"), ("B", "")]);
        assert_eq!(a.timeout, Duration::from_secs(30));
        assert!(a.args.is_empty());

        // `--env-file` は指定順に集める（#4639）。`<id>` の後ろはコマンドの引数。
        let a = parse_exec(v(&[
            "--env-file",
            "a.env",
            "--env-file",
            "/b.env",
            "c1",
            "/bin/true",
            "--env-file",
        ]))
        .expect("ok");
        assert_eq!(
            a.env_files,
            [PathBuf::from("a.env"), PathBuf::from("/b.env")]
        );
        assert_eq!(a.args, vec!["--env-file"]);

        // `-i` / `--interactive`（#2712）。省略時は中継しない。`<id>` の後ろの `-i` はコマンドの引数。
        for flag in ["-i", "--interactive"] {
            let a = parse_exec(v(&[flag, "c1", "/bin/cat"])).expect("ok");
            assert!(a.interactive, "{flag}");
        }
        let a = parse_exec(v(&["c1", "/bin/cat", "-i"])).expect("ok");
        assert!(!a.interactive);
        assert_eq!(a.args, vec!["-i"]);

        // `-t` / `--tty`（#5863）。省略時は端末を割り当てない。`<id>` の後ろの `-t` はコマンドの引数。
        for flag in ["-t", "--tty"] {
            let a = parse_exec(v(&[flag, "c1", "/bin/ls"])).expect("ok");
            assert!(a.tty && !a.interactive, "{flag}");
        }
        let a = parse_exec(v(&["c1", "/bin/ls", "-t"])).expect("ok");
        assert!(!a.tty);
        assert_eq!(a.args, vec!["-t"]);

        // `-i` と `-t` の併用（#5863）。連結した `-it`・`-ti` も受ける。
        for flags in [&["-i", "-t"][..], &["--tty", "-i"], &["-it"], &["-ti"]] {
            let a = parse_exec(v(&[flags, &["c1", "/bin/sh"]].concat())).expect("ok");
            assert!(a.tty && a.interactive, "{flags:?}");
        }

        // 期限の既定（#5863）は端末のときだけ上限の 3600 秒。`--timeout` を明示すればその値。
        for (options, secs) in [
            (&["-i"][..], 60),
            (&["-t"], 3600),
            (&["-it"], 3600),
            (&["-t", "--timeout", "5"], 5),
            (&["--timeout", "60", "-it"], 60),
        ] {
            let a = parse_exec(v(&[options, &["c1", "/bin/sh"]].concat())).expect("ok");
            assert_eq!(a.timeout, Duration::from_secs(secs), "{options:?}");
        }

        // `--cwd`（#2712）。省略時は `None`（`/` で埋めると `process.cwd` を上書きしてしまう）。
        let a = parse_exec(v(&["--cwd", "/srv", "c1", "/bin/true"])).expect("ok");
        assert_eq!(a.cwd, Some(PathBuf::from("/srv")));
        let a = parse_exec(v(&["c1", "/bin/true", "--cwd", "/srv"])).expect("ok");
        assert_eq!(a.cwd, None);
        assert_eq!(a.args, vec!["--cwd", "/srv"]);

        // `--user`（#2712）。省略時は `None`（`0:0` で埋めると `process.user` を上書きしてしまう）。
        let a = parse_exec(v(&["--user", "1000:2000", "c1", "/bin/true"])).expect("ok");
        assert_eq!(a.user.as_deref(), Some("1000:2000"));
        let a = parse_exec(v(&["c1", "/bin/true", "--user", "0"])).expect("ok");
        assert_eq!(a.user, None);
        assert_eq!(a.args, vec!["--user", "0"]);

        // `--` の後ろは `<id>` から始まる位置引数（`-` で始まる ID も `--` なら受ける。ID の文字種は core が検証する）。
        let a = parse_exec(v(&["--", "-x", "/bin/true"])).expect("ok");
        assert_eq!((a.id.as_str(), a.path.as_str()), ("-x", "/bin/true"));
    }

    /// SUP-6・CLI-1・#2626: `exec` の使い方エラー（id・path 欠落、未知オプション、値なしの `--env`、
    /// `--timeout` の 0・上限超・重複・非数値）。
    #[test]
    fn sup6_parse_exec_rejections() {
        for bad in [
            v(&[]),
            v(&["c1"]),
            v(&["c1", ""]),
            v(&["--bogus", "c1", "/bin/true"]),
            v(&["--env"]),
            v(&["--env", "KEY", "c1", "/bin/true"]),
            v(&["--env", "=v", "c1", "/bin/true"]),
            v(&["--env-file"]),
            v(&["--timeout"]),
            v(&["--timeout", "0", "c1", "/bin/true"]),
            v(&["--timeout", "3601", "c1", "/bin/true"]),
            v(&["--timeout", "-1", "c1", "/bin/true"]),
            v(&["--timeout", "x", "c1", "/bin/true"]),
            v(&["--timeout", "5", "--timeout", "6", "c1", "/bin/true"]),
            v(&["-i", "--interactive", "c1", "/bin/true"]),
            v(&["-t", "--tty", "c1", "/bin/true"]),
            v(&["-it", "-t", "c1", "/bin/true"]),
            v(&["-i", "-ti", "c1", "/bin/true"]),
            v(&["-itt", "c1", "/bin/true"]),
            v(&["--cwd"]),
            v(&["--cwd", "/a", "--cwd", "/a", "c1", "/bin/true"]),
            v(&["--user"]),
            v(&["--user", "0", "--user", "0", "c1", "/bin/true"]),
            v(&["--"]),
        ] {
            assert_eq!(parse_exec(bad.clone()), Err(UsageError), "{bad:?}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let bad = OsString::from_vec(vec![b'0', 0xff]);
            let args = vec!["--user".into(), bad, "c1".into(), "/bin/true".into()];
            assert_eq!(parse_exec(args), Err(UsageError));
        }
        // `--env-file` は上限の件数まで受け、1 件超えると使い方エラー（#4639）。
        let files = |n: usize| {
            let mut a = v(&["--env-file", "e"].repeat(n));
            a.extend(v(&["c1", "/bin/true"]));
            parse_exec(a).map(|a| a.env_files.len())
        };
        assert_eq!(files(MAX_CREATE_ENV_FILES), Ok(MAX_CREATE_ENV_FILES));
        assert_eq!(files(MAX_CREATE_ENV_FILES + 1), Err(UsageError));
        // 上限ちょうどは受ける。
        let a = parse_exec(v(&["--timeout", "3600", "c1", "/bin/true"])).expect("ok");
        assert_eq!(a.timeout, Duration::from_secs(EXEC_MAX_TIMEOUT_SECS));
    }

    /// CRI-7・CLI-1（#5921）: `volume rm` は名前 1 個だけを受け、ほかのサブコマンド・オプション・過不足は使い方エラー。
    #[test]
    fn cli1_cri7_5921_parse_volume() {
        let v = |a: &[&str]| parse_volume(a.iter().map(OsString::from).collect());
        assert_eq!(v(&["rm", "shop.db"]), Ok(VolumeArgs::Rm("shop.db".into())));
        assert_eq!(v(&["rm", "--", "-x"]), Ok(VolumeArgs::Rm("-x".into())));
        for bad in [
            &[][..],
            &["rm"],
            &["rm", "a", "b"],
            &["rm", "--force", "a"],
            &["rm", "-f", "a"],
            &["ls"],
            &["create", "a"],
            &["prune"],
        ] {
            assert_eq!(v(bad), Err(UsageError), "{bad:?}");
        }
    }

    /// NET-6・CLI-1（#3066）: `network` の正常系（`--` 以降は位置引数）。
    #[test]
    fn cli1_net6_parse_network_accepts_valid() {
        assert_eq!(
            parse_network(vec!["create".into(), "n1".into()]),
            Ok(NetworkArgs::Create("n1".into()))
        );
        assert_eq!(
            parse_network(vec!["create".into(), "--".into(), "-x".into()]),
            Ok(NetworkArgs::Create("-x".into()))
        );
        assert_eq!(
            parse_network(vec!["rm".into(), "n1".into()]),
            Ok(NetworkArgs::Rm("n1".into()))
        );
        assert_eq!(parse_network(vec!["ls".into()]), Ok(NetworkArgs::Ls));
    }

    /// NET-6・CLI-1（#3066）: サブコマンド無し・未知・位置引数の過不足・未知オプション・非 UTF-8 は使い方エラー。
    #[test]
    fn cli1_net6_parse_network_rejects_invalid() {
        let bad: Vec<Vec<OsString>> = vec![
            vec![],
            vec!["bogus".into()],
            vec!["create".into()],
            vec!["create".into(), "a".into(), "b".into()],
            vec!["create".into(), "--foo".into(), "a".into()],
            vec!["rm".into()],
            vec!["rm".into(), "a".into(), "b".into()],
            vec!["ls".into(), "x".into()],
            vec!["ls".into(), "--".into()],
            vec!["ls".into(), "--foo".into()],
        ];
        for a in bad {
            assert_eq!(parse_network(a.clone()), Err(UsageError), "{a:?}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            assert_eq!(
                parse_network(vec!["create".into(), OsString::from_vec(vec![0xff])]),
                Err(UsageError)
            );
        }
    }

    /// CLI-1: 非 UTF-8 の位置引数は image tag で使い方エラー。
    #[cfg(unix)]
    #[test]
    fn cli1_parse_image_tag_rejects_non_utf8() {
        use std::os::unix::ffi::OsStringExt;
        let root = std::env::temp_dir();
        let bad = vec![
            OsString::from("tag"),
            OsString::from("--image-root"),
            root.into_os_string(),
            OsString::from("a"),
            OsString::from_vec(vec![0x62, 0xff]),
        ];
        assert_eq!(parse_image(bad), Err(UsageError));
    }
}

//! `doctor`: Docker 併存時のネットワーク到達性リスクなど、前提を診断する読み取り専用のサブコマンド
//! （TASK-148.1・NET-10・MS-8・根拠 PoC-15 の発見事項 1）。
//!
//! 自前ネットワーク（NET-1）の併存下で `br_netfilter` がロードされ、かつ Docker が `FORWARD` チェインを
//! `policy drop` にしていると、bridge 経由の転送が落ちて外部到達性が損なわれうる。この 2 事実を取得し、
//! [`evaluate`] が組み合わせ判定・警告文・`DOCKER-USER` 案内・終了コード・JSON Lines 出力（TASK-148.2）を担う。
//! `commands::run_to` が [`run`] を呼び、診断は stdout へ JSON Lines で書き、終了コードは [`DoctorExitStatus`] になる。
//!
//! 追加の診断（検査の詳細は各モジュールの doc。終了ステータスは各結果の合成）:
//! - CORE-3・CORE-4: `systemd-run` の有無・信頼、user マネージャへの到達、CLI 自身の cgroup の委譲（`user_scope_check`）。
//!   Warning（3）が 1 件でもあれば 3、なければ判定不能（4）があれば 4、それ以外は 0。
//! - CORE-6・SEC-5: rootless の `start` が選ぶ ID 写像の前提（`/etc/subuid`・`/etc/subgid` の自分の行と
//!   `newuidmap` / `newgidmap`。`id_mapping_check`）。
//! - SUP-14・CORE-6: rootful の特権ランチャーの信頼条件・昇格手段・`nosuid` マウントの確認（`launcher_check`。#2661）。
//!   hash / 署名の照合は扱わない。
//! - CORE-5・SEC-4: Landlock ABI の下限 6（`--audit-policy strict` は監査の下限 7）に対する実行中の値（`landlock_check`）。
//!
//! 確認方法は `BrNetfilterProbe`（`br_netfilter`）と `probe_forward_policy`（`FORWARD` policy）の doc。
//!
//! 判定不能（fail-closed）: 取得できなければ独立した値で返し、「accept」と取り違えない。`NotFound` は mountinfo 上で
//! procfs（fstype `proc`）かつディレクトリと確認できた場合に限り未ロードとし、確認できなければ `Unknown`
//! （`confirm_procfs`）。
//! 観測は doctor 自身の mount namespace 内で、`start` の環境と食い違いうる。
//!
//! 未実装（REPAIR-3）: IPv6、Docker の nftables ネイティブバックエンドのテーブル、iptables-legacy の policy 実取得、
//! `DOCKER-USER` の照会（legacy は [`ForwardPolicyState::NotFoundInNftables`] で示すに留める）。

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use fandhe_container_net::error::{NetError, NetErrorCode};
use fandhe_container_net::nftables_batch::{ChainInfo, ChainPolicy, NfInetHook};

use crate::json::json_escape;

pub mod id_mapping_check;
pub mod landlock_check;
pub mod launcher_check;
pub mod user_scope_check;

/// sysctl・`/proc` の読み取り上限（バイト）。想定値は 1 文字なので小さく抑える。
const MAX_PROC_READ: u64 = 4096;

/// `/proc/self/mountinfo` の読み取り上限（バイト）。1 行は概ね数百バイトなので、コンテナを多数抱える
/// ホストのマウント数（数万）でも収まる値にする。超過時は読み切れないため判定不能とする（fail-closed）。
const MAX_MOUNTINFO_READ: u64 = 4 * 1024 * 1024;

/// `/proc` 配下で br_netfilter の有無を示すパス（root からの相対）。
const BR_NF_CALL_IPTABLES: &str = "proc/sys/net/bridge/bridge-nf-call-iptables";

/// procfs 自体が参照できることの確認に使うパス（root からの相対）。
///
/// procfs が未マウントだと `BR_NF_CALL_IPTABLES` も `NotFound` になり、未ロードと区別できないため、
/// procfs 上で常に存在する `/proc/sys/net` を先に確認する。
const PROC_SYS_NET: &str = "proc/sys/net";

/// 自プロセスから見たマウント一覧（root からの相対）。パスの存在だけでは procfs 上か分からないため、
/// `/proc/sys/net` を含むマウントの fstype をここから確認する（NET-10）。
const PROC_SELF_MOUNTINFO: &str = "proc/self/mountinfo";

/// `/proc/net`（root からの相対。procfs 上では `self/net` への symlink）。`IP_TABLES_NAMES` 不在を
/// 「filter なし」と断定する前に procfs 上であることを確認する対象（NET-10）。
const PROC_NET: &str = "proc/net";

/// iptables-legacy が使うテーブル名の一覧（root からの相対）。
const IP_TABLES_NAMES: &str = "proc/net/ip_tables_names";

/// 取得に失敗した理由（ERR 系に揃えた機械可読な `code` と英語の `message`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorProbeError {
    /// 機械可読なコード（例: `PERMISSION_DENIED`）。
    pub code: String,
    /// 人間向けの説明（英語。入力値・ホスト固有の情報は載せない）。
    pub message: String,
}

impl DoctorProbeError {
    fn from_net(e: &NetError) -> Self {
        Self {
            code: e.code().as_str().to_string(),
            message: e.message().to_string(),
        }
    }

    fn from_io(e: &std::io::Error) -> Self {
        let code = match e.kind() {
            ErrorKind::PermissionDenied => NetErrorCode::PermissionDenied,
            ErrorKind::NotFound => NetErrorCode::NotFound,
            _ => NetErrorCode::Internal,
        };
        Self {
            code: code.as_str().to_string(),
            message: "failed to read a procfs entry".to_string(),
        }
    }
}

/// `br_netfilter` のロード状態。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrNetfilterState {
    /// ロード済み。`call_iptables` は `bridge-nf-call-iptables` の値（`0` / `1` 以外は `None`）。
    Loaded {
        /// bridge を通るパケットを iptables に渡すか。
        call_iptables: Option<bool>,
    },
    /// 未ロード（sysctl が存在しない）。
    NotLoaded,
    /// 存在の判定ができなかった（権限エラー等）。
    Unknown {
        /// 失敗理由。
        reason: DoctorProbeError,
    },
    /// Linux 以外では対象外。
    Unsupported,
}

/// `br_netfilter` のロード状態を読む probe。root は既定 `/` 固定で、利用者入力のパスは受け取らない。
///
/// `/proc/sys/net/bridge/bridge-nf-call-iptables` の存在で判定する（`/sys/module/br_netfilter` は組み込み版で当てにならない）。
/// ファイルの値は `1` のときだけリスク条件を成立とする。
#[derive(Debug, Clone)]
pub struct BrNetfilterProbe {
    root: PathBuf,
}

impl Default for BrNetfilterProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl BrNetfilterProbe {
    /// ホストの `/` を対象にする。
    pub fn new() -> Self {
        Self {
            root: PathBuf::from("/"),
        }
    }

    /// テスト用に root を差し替える（利用者入力からは呼ばない）。
    #[cfg(all(test, target_os = "linux"))]
    fn with_root(root: PathBuf) -> Self {
        Self { root }
    }

    /// ロード状態を判定する。
    pub fn probe(&self) -> BrNetfilterState {
        if !cfg!(target_os = "linux") {
            return BrNetfilterState::Unsupported;
        }
        match read_limited(&self.root.join(BR_NF_CALL_IPTABLES), MAX_PROC_READ) {
            Ok(text) => BrNetfilterState::Loaded {
                call_iptables: match text.trim() {
                    "1" => Some(true),
                    "0" => Some(false),
                    _ => None,
                },
            },
            // NotFound は procfs が参照可能と確認できた場合に限り未ロードとする
            // （未マウントの procfs を未ロードと誤判定しない fail-closed。NET-10）。
            Err(e) if e.kind() == ErrorKind::NotFound => {
                match confirm_procfs(&self.root, PROC_SYS_NET) {
                    Ok(()) => BrNetfilterState::NotLoaded,
                    Err(reason) => BrNetfilterState::Unknown { reason },
                }
            }
            Err(e) => BrNetfilterState::Unknown {
                reason: DoctorProbeError::from_io(&e),
            },
        }
    }
}

/// `root` からの相対パス `dir`（`proc/` 配下のディレクトリ）が procfs 上にあることを確認する。
/// procfs 配下のファイルの `NotFound` を「存在しない」と断定してよいかの前提（NET-10）。
///
/// mountinfo の行は fd の mount ID で引く（SEC-1・CLI-1・REPAIR-4。他の check では `launcher_check` の
/// `launcher_mount_state` だけが mountinfo を読む）。
/// パスの存在だけでは procfs 上と保証できないため、`dir` を開いた fd の mount ID（fdinfo の `mnt_id`）で
/// `/proc/self/mountinfo` の行を引き、その fstype が `proc` で、同じ fd の `dir` がディレクトリと確かめる。
/// パスの最長一致では重ねマウントや `mount --move` で隠れた古い子マウントの行を選びうるため、実体の ID で引く。
/// core の `read_fd_mnt_id`（`/proc/thread-self`）は使わない。doctor は setns せず単一の mount namespace で動くため、
/// net の `file_mount_id`（`/proc/self/fdinfo`）が同じ `mnt_id` を返す。結合試験 `binary_entry.rs` のパス最長一致は
/// 製品側と別に期待値を求める試験側のオラクルで、据え置く。
/// mountinfo を読めない・上限超過・該当マウントが無い／壊れている／重複・fstype が `proc` でない・
/// `dir` が無い場合は確認できないとして理由を返す（呼び出し側は判定不能として扱う。fail-closed）。
fn confirm_procfs(root: &Path, dir: &str) -> Result<(), DoctorProbeError> {
    let not_confirmed = || DoctorProbeError {
        code: NetErrorCode::Internal.as_str().to_string(),
        message: "procfs mount could not be confirmed".to_string(),
    };
    let mountinfo = read_limited_bytes(&root.join(PROC_SELF_MOUNTINFO), MAX_MOUNTINFO_READ)
        .map_err(|e| DoctorProbeError::from_io(&e))?;
    // symlink は辿る（実環境の `/proc/net` は `self/net` への symlink）。判定はこの fd だけで完結させる。
    let file = File::open(root.join(dir)).map_err(|e| DoctorProbeError::from_io(&e))?;
    match file.metadata() {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Err(not_confirmed()),
        Err(e) => return Err(DoctorProbeError::from_io(&e)),
    }
    if mount_fstype_of(&mountinfo, &file).as_deref() != Some("proc") {
        return Err(not_confirmed());
    }
    Ok(())
}

/// 開いたファイルが属するマウントの fstype（net の mountinfo 解析を再利用する）。判定できなければ `None`。
#[cfg(target_os = "linux")]
fn mount_fstype_of(mountinfo: &[u8], file: &File) -> Option<String> {
    let id = fandhe_container_net::netns::file_mount_id(file).ok()?;
    fandhe_container_net::netns::mount_fstype_by_id(mountinfo, id).ok()
}

/// Linux 以外では mountinfo が無いため常に確認できない（`probe` は先に `Unsupported` を返すので到達しない）。
#[cfg(not(target_os = "linux"))]
fn mount_fstype_of(_mountinfo: &[u8], _file: &File) -> Option<String> {
    None
}

/// `limit` バイト以内のファイルを文字列として読む（無制限読み取りを避ける）。
///
/// 上限を超えるファイルは途中で切れた内容を返さず `InvalidData` で失敗させる（切れた内容から
/// 「行が無い」と誤断定しない fail-closed。呼び出し側は判定不能として扱う）。
fn read_limited(path: &Path, limit: u64) -> std::io::Result<String> {
    Ok(String::from_utf8_lossy(&read_limited_bytes(path, limit)?).into_owned())
}

/// [`read_limited`] のバイト列版。不正な UTF-8 を置換せずそのまま返す（生バイトで比較する呼び出し側用）。
fn read_limited_bytes(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    // 上限 + 1 バイトまで読み、超過分が読めたら EOF に達していない（読み切れていない）と判定する。
    File::open(path)?
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "file exceeds read limit",
        ));
    }
    Ok(buf)
}

/// ホストの `ip filter FORWARD` チェイン policy の取得結果。
///
/// 値はホスト上のチェインの状態で、Docker が設定したものかどうかは照会だけでは判別できない
/// （Docker 起因かの判定は別の根拠で行う。NET-10 の診断材料）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardPolicyState {
    /// base chain の policy を取得できた。
    Policy(ChainPolicy),
    /// nftables 側の policy は accept だが、legacy iptables の filter テーブルが併存しうる（存在する、または
    /// 読み取れず不明）ため、legacy 側の FORWARD policy が DROP の可能性を否定できない状態。legacy の
    /// filter テーブルが無いと確認できた場合は [`ForwardPolicyState::Policy`] になる（NET-10・fail-closed）。
    AcceptLegacyUnruledOut {
        /// legacy iptables の filter テーブルが存在するか。`None` は判定不能（`NotFoundInNftables` と同義）。
        legacy_iptables_filter: Option<bool>,
    },
    /// チェインはあるが policy 属性を持たない（base chain でない）。
    NotBaseChain,
    /// nftables に `ip filter FORWARD` が無い。iptables-legacy 環境では正常で、`legacy_iptables_filter` は
    /// `/proc/net/ip_tables_names` に `filter` があるか（policy 自体は未取得。モジュール doc の未実装範囲）。
    NotFoundInNftables {
        /// legacy iptables の filter テーブルが存在するか。`None` は権限不足等で読み取れず判定不能
        /// （不存在の `Some(false)` と区別する。fail-closed）。ファイル自体が無い場合は、`/proc/net` が
        /// procfs 上と確認できれば `Some(false)`・確認できなければ `None`。
        legacy_iptables_filter: Option<bool>,
    },
    /// 権限不足。nfnetlink の照会には `CAP_NET_ADMIN` が必要。
    PermissionDenied,
    /// タイムアウト・応答の不整合など、判定できなかった。
    Unknown {
        /// 失敗理由。
        reason: DoctorProbeError,
    },
    /// Linux 以外では対象外。
    Unsupported,
}

/// `FORWARD` チェイン policy の取得元。テストで差し替えられるよう境界にしている。
pub trait ForwardPolicySource {
    /// `ip filter FORWARD` のチェイン情報を読み取り専用で取得する。
    fn forward_policy(&self) -> Result<ChainInfo, NetError>;
}

/// netlink（`NFT_MSG_GETCHAIN`）で取得する Linux の実装。
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub struct NftForwardPolicySource;

/// netlink 往復の期限（REPAIR-5）。
#[cfg(target_os = "linux")]
const NFT_QUERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

#[cfg(target_os = "linux")]
impl ForwardPolicySource for NftForwardPolicySource {
    fn forward_policy(&self) -> Result<ChainInfo, NetError> {
        use fandhe_container_net::nftables_batch::{
            ChainGet, NetlinkNetfilterSocket, NftFamily, NftName,
        };
        let socket = NetlinkNetfilterSocket::open()?;
        let req = ChainGet::new(
            NftFamily::Ipv4,
            NftName::new("filter")?,
            NftName::new("FORWARD")?,
        );
        socket.chain_info(&req, NFT_QUERY_TIMEOUT)
    }
}

/// `FORWARD` policy を取得して [`ForwardPolicyState`] にまとめる。`root` は legacy 補助判定の読み取り元。
///
/// 確認方法: nf_tables への `NFT_MSG_GETCHAIN` 読み取り照会（`ip filter FORWARD`）。外部コマンドは起動しない（NET-11）。
/// `CAP_NET_ADMIN` を要するため非特権では [`ForwardPolicyState::PermissionDenied`]。Docker 設定の値かは判別できない。
pub fn probe_forward_policy(source: &dyn ForwardPolicySource, root: &Path) -> ForwardPolicyState {
    if !cfg!(target_os = "linux") {
        return ForwardPolicyState::Unsupported;
    }
    match source.forward_policy() {
        Ok(info) => match info.policy() {
            // 同名でも別 hook の base chain の policy を転送経路のものとして返さない
            // （hook が forward と確認できなければ判定不能。fail-closed。NET-10）。
            Some(_) if info.hook() != Some(NfInetHook::Forward.value()) => {
                ForwardPolicyState::Unknown {
                    reason: DoctorProbeError {
                        code: NetErrorCode::DataLoss.as_str().to_string(),
                        message: "FORWARD chain is not hooked to the forward hook".to_string(),
                    },
                }
            }
            // nftables 側が accept でも、併存する legacy iptables の FORWARD policy が DROP の
            // ホストを無リスクと誤判定しない。legacy の filter テーブルが無いと確認できた場合のみ
            // accept を確定させる（fail-closed。NET-10）。
            Some(ChainPolicy::Accept) => match has_legacy_filter(root) {
                Some(false) => ForwardPolicyState::Policy(ChainPolicy::Accept),
                legacy_iptables_filter => ForwardPolicyState::AcceptLegacyUnruledOut {
                    legacy_iptables_filter,
                },
            },
            Some(p) => ForwardPolicyState::Policy(p),
            None => ForwardPolicyState::NotBaseChain,
        },
        Err(e) => match e.code() {
            NetErrorCode::NotFound => ForwardPolicyState::NotFoundInNftables {
                legacy_iptables_filter: has_legacy_filter(root),
            },
            NetErrorCode::PermissionDenied => ForwardPolicyState::PermissionDenied,
            // Linux 上の照会未実装は OS 対象外ではなく判定不能（成功終了に見せない。fail-closed）。
            // 対象外 OS は関数冒頭で `Unsupported` を返している。
            _ => ForwardPolicyState::Unknown {
                reason: DoctorProbeError::from_net(&e),
            },
        },
    }
}

/// `/proc/net/ip_tables_names` に `filter` 行があるか。ファイル不在（ip_tables 未ロード）は `/proc/net` が
/// procfs 上と確認できた場合に限り `Some(false)`。procfs と確認できない場合・権限不足などその他の
/// 読み取り失敗は不存在と断定できないため `None`（判定不能。fail-closed）。
fn has_legacy_filter(root: &Path) -> Option<bool> {
    match read_limited(&root.join(IP_TABLES_NAMES), MAX_PROC_READ) {
        Ok(t) => Some(t.lines().any(|l| l.trim() == "filter")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            confirm_procfs(root, PROC_NET).is_ok().then_some(false)
        }
        Err(_) => None,
    }
}

/// 2 つの probe の結果。組み合わせ判定・表示は [`evaluate`]（TASK-148.2）が担う。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorFindings {
    /// `br_netfilter` のロード状態。
    pub br_netfilter: BrNetfilterState,
    /// ホストの `ip filter FORWARD` チェイン policy（Docker 設定かは別途判定。NET-10）。
    pub forward_policy: ForwardPolicyState,
}

/// 2 つの probe を実行して結果をそのまま保持する。
pub fn collect(probe: &BrNetfilterProbe, source: &dyn ForwardPolicySource) -> DoctorFindings {
    DoctorFindings {
        br_netfilter: probe.probe(),
        forward_policy: probe_forward_policy(source, &probe.root),
    }
}

/// 1 つの条件の判定結果（3 値＋対象外）。「満たさない」と「判定できない」を取り違えない（fail-closed。NET-10）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConditionState {
    /// 条件を満たす。
    Met,
    /// 条件を満たさないと確定した。
    NotMet,
    /// 判定できなかった（権限不足・照会失敗等）。
    Unknown,
    /// 対象外の OS。
    NotApplicable,
}

/// 2 条件を組み合わせた診断の結論（NET-10・TASK-148.2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorOutcome {
    /// どちらかが満たされないと確定し、リスクなし。
    NoRisk,
    /// 2 条件がともに成立し、リスク警告を出す。
    RiskDetected,
    /// 少なくとも一方が判定不能で、リスクの有無を確定できない。
    Inconclusive,
    /// Linux 以外では対象外。
    NotApplicable,
}

/// `doctor` の終了ステータス。
///
/// spec に警告用の値の定義がないため本タスクで定めた（`net` の DNS ヘルパーの 1=実行時失敗・2=引数エラーに揃える）。
/// `Fatal` / `Usage` は TASK-79 の配線側が使う予約値で、本モジュールの評価（[`DoctorReport::exit_status`]）は返さない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorExitStatus {
    /// 0: 問題なし、または対象外。
    Ok,
    /// 1: 致命的エラー（ERR-1。予約）。
    Fatal,
    /// 2: 引数エラー（予約）。
    Usage,
    /// 3: リスク警告（致命的エラーとは別の値）。
    Warning,
    /// 4: 判定不能。
    Inconclusive,
}

impl DoctorExitStatus {
    /// プロセス終了コードの値。
    pub fn code(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::Fatal => 1,
            Self::Usage => 2,
            Self::Warning => 3,
            Self::Inconclusive => 4,
        }
    }
}

/// 診断の重大度。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorSeverity {
    /// リスク警告。
    Warning,
    /// 情報通知（判定不能など）。
    Notice,
}

impl DoctorSeverity {
    fn as_str(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::Notice => "notice",
        }
    }
}

/// 機械可読な 1 件の診断（`code` は ERR 系に揃えた英大文字スネーク、`message` は英語）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorDiagnostic {
    /// 重大度。
    pub severity: DoctorSeverity,
    /// 機械可読なコード（`BRIDGE_FORWARD_DROP_RISK` / `DIAGNOSIS_INCONCLUSIVE`）。
    pub code: &'static str,
    /// 人間向けの説明（英語。ホスト固有の情報を載せない）。
    pub message: String,
    /// 対処の案内（`DOCKER-USER` チェインでの許可方法など）。doctor 自身は設定を変更しない。
    pub remediation: Vec<String>,
}

/// 評価結果。表示（[`DoctorReport::write_json_lines`]）と終了コード（[`DoctorReport::exit_status`]）の元になる。
///
/// CLI への配線（サブコマンド・stdout / stderr の選択・`process::exit`）は TASK-79 の範囲。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    /// 結論。
    pub outcome: DoctorOutcome,
    /// 診断（`NoRisk` / `NotApplicable` では空）。
    pub diagnostics: Vec<DoctorDiagnostic>,
    /// 判定の元になった事実。
    pub findings: DoctorFindings,
}

fn br_netfilter_condition(s: &BrNetfilterState) -> ConditionState {
    match s {
        // bridge-nf-call-iptables=1 のときだけ bridge 通過パケットが iptables に渡り、リスクが成立する。
        // 0 は現時点では渡されないため不成立（将来 sysctl が変わりうることは現在の診断結果と分ける）。
        // 0 / 1 以外で読めない値は判定不能にする。
        BrNetfilterState::Loaded {
            call_iptables: Some(true),
        } => ConditionState::Met,
        BrNetfilterState::Loaded {
            call_iptables: Some(false),
        } => ConditionState::NotMet,
        BrNetfilterState::Loaded {
            call_iptables: None,
        } => ConditionState::Unknown,
        BrNetfilterState::NotLoaded => ConditionState::NotMet,
        BrNetfilterState::Unknown { .. } => ConditionState::Unknown,
        BrNetfilterState::Unsupported => ConditionState::NotApplicable,
    }
}

fn forward_drop_condition(s: &ForwardPolicyState) -> ConditionState {
    match s {
        ForwardPolicyState::Policy(ChainPolicy::Drop) => ConditionState::Met,
        ForwardPolicyState::Policy(ChainPolicy::Accept) => ConditionState::NotMet,
        // legacy iptables の併存を否定できない accept は無リスクと断定しない。
        ForwardPolicyState::AcceptLegacyUnruledOut { .. } => ConditionState::Unknown,
        // 未知のカーネル値は fail-closed で判定不能にする。
        ForwardPolicyState::Policy(ChainPolicy::Other(_)) => ConditionState::Unknown,
        // nftables 側の FORWARD は policy を持たないだけで、legacy iptables の filter テーブルが
        // 併存して policy が DROP の場合がありうる。legacy 側を確認できないため判定不能にする
        // （fail-closed。NET-10）。
        ForwardPolicyState::NotBaseChain => ConditionState::Unknown,
        ForwardPolicyState::NotFoundInNftables {
            legacy_iptables_filter: Some(false),
        } => ConditionState::NotMet,
        // legacy の policy は未取得のため判定できない。
        ForwardPolicyState::NotFoundInNftables {
            legacy_iptables_filter: Some(true) | None,
        } => ConditionState::Unknown,
        ForwardPolicyState::PermissionDenied => ConditionState::Unknown,
        ForwardPolicyState::Unknown { .. } => ConditionState::Unknown,
        ForwardPolicyState::Unsupported => ConditionState::NotApplicable,
    }
}

/// 2 条件を組み合わせて診断結果を作る純粋関数（NET-10・TASK-148.2）。
///
/// 評価順: 対象外 → どちらか NotMet でリスクなし → 両方 Met で警告 → それ以外は判定不能。
/// 非 root では GETCHAIN が `PermissionDenied` になるため、判定不能を「問題なし」にせず別通知で知らせる。
pub fn evaluate(findings: &DoctorFindings) -> DoctorReport {
    let a = br_netfilter_condition(&findings.br_netfilter);
    let b = forward_drop_condition(&findings.forward_policy);
    use ConditionState::{Met, NotApplicable, NotMet};
    let outcome = if a == NotApplicable || b == NotApplicable {
        DoctorOutcome::NotApplicable
    } else if a == NotMet || b == NotMet {
        DoctorOutcome::NoRisk
    } else if a == Met && b == Met {
        DoctorOutcome::RiskDetected
    } else {
        DoctorOutcome::Inconclusive
    };
    let diagnostics = match outcome {
        DoctorOutcome::RiskDetected => vec![DoctorDiagnostic {
            severity: DoctorSeverity::Warning,
            code: "BRIDGE_FORWARD_DROP_RISK",
            message: "br_netfilter is loaded and the host \"ip filter FORWARD\" chain policy is drop \
                      (as Docker sets when it manages iptables); bridged traffic of fandhe-container \
                      networks may be dropped and external reachability may be lost"
                .to_string(),
            remediation: vec![
                "First check which iptables backend is in use (\"iptables --version\" shows nf_tables or \
                 legacy) and whether the DOCKER-USER chain exists (\"iptables -S DOCKER-USER\"); \
                 DOCKER-USER exists only while Docker is running with iptables management enabled"
                    .to_string(),
                "If it exists, consider adding narrowly scoped rules to the DOCKER-USER chain for the \
                 fandhe-container bridge (<bridge>), restricted by source, destination and protocol, \
                 instead of accepting all forwarded traffic of the bridge, which would bypass \
                 existing traffic restrictions"
                    .to_string(),
                "fandhe-container doctor does not modify firewall rules; apply the rules above yourself"
                    .to_string(),
            ],
        }],
        DoctorOutcome::Inconclusive => vec![inconclusive_diagnostic(findings, a, b)],
        DoctorOutcome::NoRisk | DoctorOutcome::NotApplicable => Vec::new(),
    };
    DoctorReport {
        outcome,
        diagnostics,
        findings: findings.clone(),
    }
}

fn inconclusive_diagnostic(
    findings: &DoctorFindings,
    a: ConditionState,
    b: ConditionState,
) -> DoctorDiagnostic {
    let mut reasons: Vec<String> = Vec::new();
    let mut remediation: Vec<String> = Vec::new();
    if a == ConditionState::Unknown {
        // 原因別に診断コードと案内を分ける。値が読めている場合や権限以外の失敗では
        // 権限での再実行を案内しない（誤誘導の防止）。
        let (code, advice) = match &findings.br_netfilter {
            BrNetfilterState::Unknown { reason } if reason.code == "PERMISSION_DENIED" => (
                "PERMISSION_DENIED",
                "Re-run as a user that can read /proc/sys/net (e.g. root)",
            ),
            BrNetfilterState::Unknown { reason } => (
                reason.code.as_str(),
                "Check the probe error code above; the br_netfilter state could not be read",
            ),
            BrNetfilterState::Loaded { .. } => (
                "UNRECOGNIZED_BRIDGE_NF_VALUE",
                "bridge-nf-call-iptables has a value other than 0 or 1; check it with \"sysctl net.bridge.bridge-nf-call-iptables\" (running as root does not help)",
            ),
            _ => (
                "BR_NETFILTER_UNAVAILABLE",
                "Check the br_netfilter state manually with \"lsmod | grep br_netfilter\"",
            ),
        };
        reasons.push(format!(
            "br_netfilter state could not be determined ({code})"
        ));
        remediation.push(advice.to_string());
    }
    if b == ConditionState::Unknown {
        // 原因別に診断コードと案内を分ける。権限不足以外は root で再実行しても解消しないため、
        // CAP_NET_ADMIN の案内を出さない（誤誘導の防止）。
        let (code, advice) = match &findings.forward_policy {
            ForwardPolicyState::PermissionDenied => (
                "PERMISSION_DENIED",
                "Re-run with CAP_NET_ADMIN (e.g. as root) to read the FORWARD chain policy",
            ),
            ForwardPolicyState::Unknown { reason } => (
                reason.code.as_str(),
                "Check the probe error code above; the FORWARD chain policy could not be read",
            ),
            ForwardPolicyState::AcceptLegacyUnruledOut { .. } => (
                "LEGACY_IPTABLES_POLICY_UNREAD",
                "The nftables FORWARD policy is accept, but a legacy iptables FORWARD policy cannot be ruled out; check it with \"iptables-legacy -S FORWARD\"; if /proc/net was unreadable, re-run as a user that can read it (e.g. root)",
            ),
            ForwardPolicyState::NotBaseChain => (
                "FORWARD_CHAIN_NOT_BASE",
                "The nftables FORWARD chain has no policy, so a legacy iptables FORWARD policy cannot be ruled out; check it with \"iptables-legacy -S FORWARD\" (running as root does not help)",
            ),
            ForwardPolicyState::Policy(_) => (
                "UNRECOGNIZED_POLICY",
                "The kernel reported an unrecognized FORWARD policy value; check it with \"nft list chain ip filter FORWARD\"",
            ),
            ForwardPolicyState::NotFoundInNftables {
                legacy_iptables_filter: Some(true),
            } => (
                "LEGACY_IPTABLES_POLICY_UNREAD",
                "Legacy iptables filter table exists but its FORWARD policy is not read by this version; check it with \"iptables-legacy -S FORWARD\" (running as root does not help)",
            ),
            ForwardPolicyState::NotFoundInNftables {
                legacy_iptables_filter: None,
            } => (
                "LEGACY_IPTABLES_STATE_UNKNOWN",
                "Whether a legacy iptables filter table exists could not be determined; re-run as a user that can read /proc/net (e.g. root), or check it with \"iptables-legacy -S FORWARD\"",
            ),
            _ => (
                "FORWARD_POLICY_UNAVAILABLE",
                "Check the FORWARD chain policy manually with \"iptables -S FORWARD\"",
            ),
        };
        reasons.push(format!("forward policy could not be determined ({code})"));
        remediation.push(advice.to_string());
    }
    DoctorDiagnostic {
        severity: DoctorSeverity::Notice,
        code: "DIAGNOSIS_INCONCLUSIVE",
        message: reasons.join("; "),
        remediation,
    }
}

impl DoctorReport {
    /// 結論に対応する終了ステータス。
    pub fn exit_status(&self) -> DoctorExitStatus {
        match self.outcome {
            DoctorOutcome::NoRisk | DoctorOutcome::NotApplicable => DoctorExitStatus::Ok,
            DoctorOutcome::RiskDetected => DoctorExitStatus::Warning,
            DoctorOutcome::Inconclusive => DoctorExitStatus::Inconclusive,
        }
    }

    /// 診断を 1 件 1 行の JSON Lines で書き出す（ERR-4 の構造化形式に寄せる）。出力先は TASK-79 が決める。
    pub fn write_json_lines(&self, w: &mut impl std::io::Write) -> std::io::Result<()> {
        let br = br_netfilter_token(&self.findings.br_netfilter);
        let fw = forward_policy_token(&self.findings.forward_policy);
        for d in &self.diagnostics {
            let rem: Vec<String> = d
                .remediation
                .iter()
                .map(|r| format!("\"{}\"", json_escape(r)))
                .collect();
            writeln!(
                w,
                "{{\"severity\":\"{}\",\"code\":\"{}\",\"message\":\"{}\",\"remediation\":[{}],\"br_netfilter\":\"{}\",\"forward_policy\":\"{}\"}}",
                d.severity.as_str(),
                json_escape(d.code),
                json_escape(&d.message),
                rem.join(","),
                json_escape(&br),
                json_escape(&fw),
            )?;
        }
        Ok(())
    }
}

fn br_netfilter_token(s: &BrNetfilterState) -> String {
    match s {
        BrNetfilterState::Loaded {
            call_iptables: Some(true),
        } => "loaded(call_iptables=1)".to_string(),
        BrNetfilterState::Loaded {
            call_iptables: Some(false),
        } => "loaded(call_iptables=0)".to_string(),
        BrNetfilterState::Loaded {
            call_iptables: None,
        } => "loaded".to_string(),
        BrNetfilterState::NotLoaded => "not_loaded".to_string(),
        BrNetfilterState::Unknown { reason } => format!("unknown({})", reason.code),
        BrNetfilterState::Unsupported => "unsupported".to_string(),
    }
}

fn forward_policy_token(s: &ForwardPolicyState) -> String {
    match s {
        ForwardPolicyState::Policy(ChainPolicy::Drop) => "policy(drop)".to_string(),
        ForwardPolicyState::Policy(ChainPolicy::Accept) => "policy(accept)".to_string(),
        ForwardPolicyState::Policy(ChainPolicy::Other(n)) => format!("policy(other={n})"),
        ForwardPolicyState::AcceptLegacyUnruledOut { .. } => {
            "policy(accept,legacy_unruled_out)".to_string()
        }
        ForwardPolicyState::NotBaseChain => "not_base_chain".to_string(),
        ForwardPolicyState::NotFoundInNftables { .. } => "not_found_in_nftables".to_string(),
        ForwardPolicyState::PermissionDenied => "permission_denied".to_string(),
        ForwardPolicyState::Unknown { reason } => format!("unknown({})", reason.code),
        ForwardPolicyState::Unsupported => "unsupported".to_string(),
    }
}

/// 2 つの終了ステータスを合成する（Warning が最優先、次に判定不能、それ以外は Ok。`Fatal` / `Usage` は評価からは来ない）。
pub fn combine_exit_status(a: DoctorExitStatus, b: DoctorExitStatus) -> DoctorExitStatus {
    use DoctorExitStatus::{Fatal, Inconclusive, Ok, Usage, Warning};
    for s in [Fatal, Usage, Warning, Inconclusive] {
        if a == s || b == s {
            return s;
        }
    }
    Ok
}

/// 本番入口: NET-10・CORE-3・ID 写像（CORE-6）・特権ランチャー経路（SUP-14）・Landlock の診断を実行し、
/// JSON Lines を `stdout` へ書いて終了ステータスを返す。
///
/// 読み取り専用で、設定を変更しない。出力順は NET-10・CORE-3・ID 写像・ランチャー・Landlock の行。
/// `stdout` への書き込みに失敗したら `Fatal`。`commands::run_to` の `doctor` から呼ばれる。
pub fn run(mut stdout: &mut dyn std::io::Write) -> DoctorExitStatus {
    #[cfg(target_os = "linux")]
    let findings = collect(&BrNetfilterProbe::default(), &NftForwardPolicySource);
    #[cfg(not(target_os = "linux"))]
    let findings = DoctorFindings {
        br_netfilter: BrNetfilterState::Unsupported,
        forward_policy: ForwardPolicyState::Unsupported,
    };
    let net = evaluate(&findings);
    let scope = user_scope_check::evaluate(&user_scope_check::collect());
    let idmap = id_mapping_check::evaluate(&id_mapping_check::collect());
    let launcher = launcher_check::evaluate(&launcher_check::collect());
    let landlock = landlock_check::evaluate(&landlock_check::collect());
    if net.write_json_lines(&mut stdout).is_err()
        || scope.write_json_lines(&mut stdout).is_err()
        || idmap.write_json_lines(&mut stdout).is_err()
        || launcher.write_json_lines(&mut stdout).is_err()
        || landlock.write_json_lines(&mut stdout).is_err()
    {
        return DoctorExitStatus::Fatal;
    }
    combine_exit_status(
        combine_exit_status(
            combine_exit_status(
                combine_exit_status(net.exit_status(), scope.exit_status()),
                idmap.exit_status(),
            ),
            launcher.exit_status(),
        ),
        landlock.exit_status(),
    )
}

/// 評価層（`evaluate`）のテスト。実機に依存しない純粋関数のため全 OS で実行される
/// （Linux 限定の実機プローブテストは後続の `tests` モジュール）。
#[cfg(test)]
mod eval_tests {
    /// CORE-3・NET-10: 終了ステータスの合成は Warning(3) > Inconclusive(4) > Ok(0)。
    #[test]
    fn combine_exit_status_prefers_warning_then_inconclusive() {
        use super::{DoctorExitStatus as S, combine_exit_status as c};
        assert_eq!(c(S::Ok, S::Ok), S::Ok);
        assert_eq!(c(S::Ok, S::Inconclusive), S::Inconclusive);
        assert_eq!(c(S::Inconclusive, S::Ok), S::Inconclusive);
        assert_eq!(c(S::Inconclusive, S::Warning), S::Warning);
        assert_eq!(c(S::Warning, S::Inconclusive), S::Warning);
        assert_eq!(c(S::Warning, S::Ok), S::Warning);
        assert_eq!(c(S::Fatal, S::Warning), S::Fatal);
    }

    use super::*;

    fn loaded() -> BrNetfilterState {
        BrNetfilterState::Loaded {
            call_iptables: Some(true),
        }
    }
    fn err() -> DoctorProbeError {
        DoctorProbeError {
            code: "INTERNAL".to_string(),
            message: "x".to_string(),
        }
    }
    fn f(b: BrNetfilterState, p: ForwardPolicyState) -> DoctorFindings {
        DoctorFindings {
            br_netfilter: b,
            forward_policy: p,
        }
    }

    #[test]
    fn net10_condition_table_br_netfilter() {
        use ConditionState::*;
        for (c, want) in [(Some(true), Met), (Some(false), NotMet), (None, Unknown)] {
            assert_eq!(
                br_netfilter_condition(&BrNetfilterState::Loaded { call_iptables: c }),
                want
            );
        }
        assert_eq!(br_netfilter_condition(&BrNetfilterState::NotLoaded), NotMet);
        assert_eq!(
            br_netfilter_condition(&BrNetfilterState::Unknown { reason: err() }),
            Unknown
        );
        assert_eq!(
            br_netfilter_condition(&BrNetfilterState::Unsupported),
            NotApplicable
        );
    }

    #[test]
    fn net10_condition_table_forward_policy() {
        use ConditionState::*;
        let nf = |l| ForwardPolicyState::NotFoundInNftables {
            legacy_iptables_filter: l,
        };
        let acc = |l| ForwardPolicyState::AcceptLegacyUnruledOut {
            legacy_iptables_filter: l,
        };
        let cases = [
            (acc(Some(true)), Unknown),
            (acc(None), Unknown),
            (ForwardPolicyState::Policy(ChainPolicy::Drop), Met),
            (ForwardPolicyState::Policy(ChainPolicy::Accept), NotMet),
            (ForwardPolicyState::Policy(ChainPolicy::Other(7)), Unknown),
            (ForwardPolicyState::NotBaseChain, Unknown),
            (nf(Some(false)), NotMet),
            (nf(Some(true)), Unknown),
            (nf(None), Unknown),
            (ForwardPolicyState::PermissionDenied, Unknown),
            (ForwardPolicyState::Unknown { reason: err() }, Unknown),
            (ForwardPolicyState::Unsupported, NotApplicable),
        ];
        for (s, want) in cases {
            assert_eq!(forward_drop_condition(&s), want, "{s:?}");
        }
    }

    #[test]
    fn net10_warning_only_when_both_met() {
        let brs = [
            loaded(),
            BrNetfilterState::NotLoaded,
            BrNetfilterState::Unknown { reason: err() },
            BrNetfilterState::Unsupported,
        ];
        let fws = [
            ForwardPolicyState::Policy(ChainPolicy::Drop),
            ForwardPolicyState::Policy(ChainPolicy::Accept),
            ForwardPolicyState::Policy(ChainPolicy::Other(7)),
            ForwardPolicyState::NotBaseChain,
            ForwardPolicyState::NotFoundInNftables {
                legacy_iptables_filter: None,
            },
            ForwardPolicyState::PermissionDenied,
            ForwardPolicyState::Unsupported,
        ];
        for b in &brs {
            for p in &fws {
                let r = evaluate(&f(b.clone(), p.clone()));
                let warns = r
                    .diagnostics
                    .iter()
                    .filter(|d| d.code == "BRIDGE_FORWARD_DROP_RISK")
                    .count();
                let both = *b == loaded() && *p == ForwardPolicyState::Policy(ChainPolicy::Drop);
                assert_eq!(warns, usize::from(both), "{b:?} x {p:?}");
                assert_eq!(r.outcome == DoctorOutcome::RiskDetected, both);
            }
        }
    }

    #[test]
    fn net10_outcome_mapping() {
        let o = |b, p| evaluate(&f(b, p)).outcome;
        // nftables が accept でも legacy 併存を否定できなければ無リスクにしない。
        assert_eq!(
            o(
                loaded(),
                ForwardPolicyState::AcceptLegacyUnruledOut {
                    legacy_iptables_filter: Some(true)
                }
            ),
            DoctorOutcome::Inconclusive
        );
        assert_eq!(
            o(
                BrNetfilterState::NotLoaded,
                ForwardPolicyState::PermissionDenied
            ),
            DoctorOutcome::NoRisk
        );
        assert_eq!(
            o(loaded(), ForwardPolicyState::PermissionDenied),
            DoctorOutcome::Inconclusive
        );
        assert_eq!(
            o(
                BrNetfilterState::Unknown { reason: err() },
                ForwardPolicyState::Policy(ChainPolicy::Accept)
            ),
            DoctorOutcome::NoRisk
        );
        assert_eq!(
            o(
                BrNetfilterState::Unsupported,
                ForwardPolicyState::Policy(ChainPolicy::Drop)
            ),
            DoctorOutcome::NotApplicable
        );
    }

    fn risk() -> DoctorReport {
        evaluate(&f(loaded(), ForwardPolicyState::Policy(ChainPolicy::Drop)))
    }

    #[test]
    fn net10_call_iptables_zero_is_no_risk() {
        let r = evaluate(&f(
            BrNetfilterState::Loaded {
                call_iptables: Some(false),
            },
            ForwardPolicyState::Policy(ChainPolicy::Drop),
        ));
        assert_eq!(r.outcome, DoctorOutcome::NoRisk);
        assert!(r.diagnostics.is_empty());
    }

    #[test]
    fn net10_remediation_checks_first_and_has_no_blanket_accept() {
        let r = risk();
        let rem = &r.diagnostics[0].remediation;
        assert!(
            rem[0].contains("iptables --version") && rem[0].contains("iptables -S DOCKER-USER")
        );
        assert!(rem.iter().all(|x| !x.contains("-j ACCEPT")));
    }

    #[test]
    fn net10_warning_mentions_docker_user() {
        let r = risk();
        let d = &r.diagnostics[0];
        assert_eq!(d.severity, DoctorSeverity::Warning);
        assert!(d.message.contains("drop") && d.message.contains("br_netfilter"));
        assert!(
            d.remediation
                .iter()
                .any(|x| x.contains("DOCKER-USER") && x.contains("<bridge>"))
        );
    }

    #[test]
    fn net10_exit_codes_distinguish_warning_from_fatal() {
        assert_eq!(DoctorExitStatus::Ok.code(), 0);
        assert_eq!(DoctorExitStatus::Fatal.code(), 1);
        assert_eq!(DoctorExitStatus::Usage.code(), 2);
        assert_eq!(DoctorExitStatus::Warning.code(), 3);
        assert_eq!(DoctorExitStatus::Inconclusive.code(), 4);
        assert_ne!(
            DoctorExitStatus::Warning.code(),
            DoctorExitStatus::Fatal.code()
        );
        assert_ne!(
            DoctorExitStatus::Inconclusive.code(),
            DoctorExitStatus::Fatal.code()
        );
        assert_eq!(risk().exit_status(), DoctorExitStatus::Warning);
        let ok = evaluate(&f(
            BrNetfilterState::NotLoaded,
            ForwardPolicyState::PermissionDenied,
        ));
        assert_eq!(ok.exit_status(), DoctorExitStatus::Ok);
        let inc = evaluate(&f(loaded(), ForwardPolicyState::PermissionDenied));
        assert_eq!(inc.exit_status(), DoctorExitStatus::Inconclusive);
    }

    #[test]
    fn net10_inconclusive_notice_is_not_warning() {
        let r = evaluate(&f(loaded(), ForwardPolicyState::PermissionDenied));
        let d = &r.diagnostics[0];
        assert_eq!(d.severity, DoctorSeverity::Notice);
        assert_eq!(d.code, "DIAGNOSIS_INCONCLUSIVE");
        assert_eq!(
            d.message,
            "forward policy could not be determined (PERMISSION_DENIED)"
        );
        assert!(d.remediation[0].contains("CAP_NET_ADMIN"));
    }

    #[test]
    fn net10_json_lines_rendering() {
        let r = evaluate(&f(loaded(), ForwardPolicyState::PermissionDenied));
        let mut buf = Vec::new();
        r.write_json_lines(&mut buf).unwrap();
        assert_eq!(
            String::from_utf8(buf).unwrap(),
            "{\"severity\":\"notice\",\"code\":\"DIAGNOSIS_INCONCLUSIVE\",\"message\":\"forward policy could not be determined (PERMISSION_DENIED)\",\"remediation\":[\"Re-run with CAP_NET_ADMIN (e.g. as root) to read the FORWARD chain policy\"],\"br_netfilter\":\"loaded(call_iptables=1)\",\"forward_policy\":\"permission_denied\"}\n"
        );
        let mut buf = Vec::new();
        risk().write_json_lines(&mut buf).unwrap();
        let s = String::from_utf8(buf).unwrap();
        assert_eq!(s.lines().count(), 1);
        assert!(s.ends_with("\"forward_policy\":\"policy(drop)\"}\n"));
        let mut buf = Vec::new();
        evaluate(&f(
            BrNetfilterState::NotLoaded,
            ForwardPolicyState::PermissionDenied,
        ))
        .write_json_lines(&mut buf)
        .unwrap();
        assert!(buf.is_empty());
    }

    #[test]
    fn net10_inconclusive_legacy_codes_are_distinct() {
        for (legacy, code) in [
            (Some(true), "LEGACY_IPTABLES_POLICY_UNREAD"),
            (None, "LEGACY_IPTABLES_STATE_UNKNOWN"),
        ] {
            let r = evaluate(&f(
                loaded(),
                ForwardPolicyState::NotFoundInNftables {
                    legacy_iptables_filter: legacy,
                },
            ));
            let d = &r.diagnostics[0];
            assert_eq!(d.code, "DIAGNOSIS_INCONCLUSIVE");
            assert!(d.message.contains(code), "{}", d.message);
            assert!(!d.remediation[0].contains("CAP_NET_ADMIN"));
        }
    }

    #[test]
    fn net10_not_base_chain_is_inconclusive_not_no_risk() {
        let r = evaluate(&f(loaded(), ForwardPolicyState::NotBaseChain));
        assert_eq!(r.outcome, DoctorOutcome::Inconclusive);
        assert_eq!(r.exit_status(), DoctorExitStatus::Inconclusive);
        let d = &r.diagnostics[0];
        assert!(
            d.message.contains("FORWARD_CHAIN_NOT_BASE"),
            "{}",
            d.message
        );
        assert!(!d.remediation[0].contains("CAP_NET_ADMIN"));
    }

    #[test]
    fn net10_inconclusive_br_netfilter_codes_by_cause() {
        let fw = ForwardPolicyState::Policy(ChainPolicy::Drop);
        let perm = DoctorProbeError {
            code: "PERMISSION_DENIED".to_string(),
            message: "x".to_string(),
        };
        let cases = [
            (
                BrNetfilterState::Unknown { reason: perm },
                "PERMISSION_DENIED",
                true,
            ),
            (
                BrNetfilterState::Unknown { reason: err() },
                "INTERNAL",
                false,
            ),
            (
                BrNetfilterState::Loaded {
                    call_iptables: None,
                },
                "UNRECOGNIZED_BRIDGE_NF_VALUE",
                false,
            ),
        ];
        for (b, code, root_hint) in cases {
            let r = evaluate(&f(b, fw.clone()));
            let d = &r.diagnostics[0];
            assert!(d.message.contains(code), "{}", d.message);
            assert_eq!(d.remediation[0].contains("Re-run as a user"), root_hint);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static SEQ: AtomicU32 = AtomicU32::new(0);

    /// プロセス ID と連番で一意な一時 root（Drop で削除）。
    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new() -> Self {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("fandhe-doctor-{}-{n}", std::process::id()));
            // 前回の残骸があれば消してから作る（REPAIR-12）。
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).expect("mkdir");
            Self(p)
        }

        fn write(&self, rel: &str, body: &str) {
            let f = self.0.join(rel);
            std::fs::create_dir_all(f.parent().expect("parent")).expect("mkdir");
            std::fs::write(f, body).expect("write");
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct Mock(Result<Vec<u8>, NetErrorCode>);

    impl ForwardPolicySource for Mock {
        fn forward_policy(&self) -> Result<ChainInfo, NetError> {
            match &self.0 {
                Ok(p) => ChainInfo::decode(p),
                Err(c) => Err(NetError::new(*c, "mock")),
            }
        }
    }

    fn reply(policy: Option<u32>) -> Vec<u8> {
        reply_with_hook(policy, Some(2))
    }

    /// `hook` は `NFTA_HOOK_HOOKNUM`（`None` は hook 属性なし）。
    fn reply_with_hook(policy: Option<u32>, hook: Option<u32>) -> Vec<u8> {
        let mut p = vec![2u8, 0, 0, 0];
        if let Some(h) = hook {
            p.extend_from_slice(&12u16.to_ne_bytes());
            p.extend_from_slice(&(4u16 | 0x8000).to_ne_bytes());
            p.extend_from_slice(&8u16.to_ne_bytes());
            p.extend_from_slice(&1u16.to_ne_bytes());
            p.extend_from_slice(&h.to_be_bytes());
        }
        if let Some(v) = policy {
            p.extend_from_slice(&8u16.to_ne_bytes());
            p.extend_from_slice(&5u16.to_ne_bytes());
            p.extend_from_slice(&v.to_be_bytes());
        }
        p
    }

    /// `root` 配下の `/proc/sys/net`・`/proc/net` を開いて得た実際の mount ID で、fstype `fstype` の行を持つ
    /// mountinfo を作る（`/` は ext4 の別 ID の行）。偽 root は同じ一時領域にあるため 1 行で足りる。
    fn mountinfo_for(root: &Path, fstype: &str) -> String {
        let f = File::open(root.join(PROC_SYS_NET)).expect("open");
        let id = fandhe_container_net::netns::file_mount_id(&f).expect("mount id");
        format!(
            "{} 1 8:1 / / rw - ext4 /dev/sda1 rw\n{id} 1 0:22 / /proc rw,nosuid - {fstype} {fstype} rw\n",
            id + 100_000
        )
    }

    /// procfs が参照できる環境を模した root（`/proc/sys/net`・`/proc/net` が存在し、mountinfo 上で
    /// それらを含む実際のマウントが procfs）。
    fn procfs_root() -> TempRoot {
        let t = TempRoot::new();
        std::fs::create_dir_all(t.0.join(PROC_SYS_NET)).expect("mkdir");
        std::fs::create_dir_all(t.0.join(PROC_NET)).expect("mkdir");
        t.write(PROC_SELF_MOUNTINFO, &mountinfo_for(&t.0, "proc"));
        t
    }

    fn br(value: Option<&str>) -> BrNetfilterState {
        let t = procfs_root();
        if let Some(v) = value {
            t.write(BR_NF_CALL_IPTABLES, v);
        }
        BrNetfilterProbe::with_root(t.0.clone()).probe()
    }

    /// NET-10: ファイルありは Loaded、値に応じて call_iptables が決まる。
    #[test]
    fn net10_br_netfilter_loaded() {
        let loaded = |c| BrNetfilterState::Loaded { call_iptables: c };
        assert_eq!(br(Some("1\n")), loaded(Some(true)));
        assert_eq!(br(Some("0\n")), loaded(Some(false)));
        assert_eq!(br(Some("x")), loaded(None));
    }

    /// NET-10: ファイル無しは NotLoaded。
    #[test]
    fn net10_br_netfilter_not_loaded() {
        assert_eq!(br(None), BrNetfilterState::NotLoaded);
    }

    /// NET-10: procfs を参照できない（`/proc/sys/net` が無い）場合は NotLoaded でなく Unknown。
    #[test]
    fn net10_br_netfilter_procfs_unavailable_is_unknown() {
        let t = TempRoot::new();
        let st = BrNetfilterProbe::with_root(t.0.clone()).probe();
        assert!(matches!(st, BrNetfilterState::Unknown { .. }), "{st:?}");
    }

    /// NET-10: `/proc/sys/net` が通常ディレクトリで procfs と確認できない場合は NotLoaded でなく Unknown。
    #[test]
    fn net10_br_netfilter_plain_directory_is_unknown() {
        let t = TempRoot::new();
        std::fs::create_dir_all(t.0.join(PROC_SYS_NET)).expect("mkdir");
        let st = BrNetfilterProbe::with_root(t.0.clone()).probe();
        // mountinfo が無い（procfs 上でない）ので NotFound の読み取り失敗として判定不能。
        assert_eq!(
            st,
            BrNetfilterState::Unknown {
                reason: DoctorProbeError {
                    code: "NOT_FOUND".to_string(),
                    message: "failed to read a procfs entry".to_string(),
                }
            }
        );
    }

    /// NET-10: fd の mount ID で引いた行が procfs でなければ、ディレクトリと mountinfo が
    /// 揃っていても NotLoaded と断定せず Unknown。パス上の別の行（隠れたマウント）には惑わされない。
    #[test]
    fn net10_br_netfilter_non_procfs_mount_is_unknown() {
        let not_confirmed = BrNetfilterState::Unknown {
            reason: DoctorProbeError {
                code: "INTERNAL".to_string(),
                message: "procfs mount could not be confirmed".to_string(),
            },
        };
        let probe = |mountinfo: &dyn Fn(&Path) -> String| {
            let t = TempRoot::new();
            std::fs::create_dir_all(t.0.join(PROC_SYS_NET)).expect("mkdir");
            t.write(PROC_SELF_MOUNTINFO, &mountinfo(&t.0));
            BrNetfilterProbe::with_root(t.0.clone()).probe()
        };
        // 実際の ID の行が ext4。
        assert_eq!(probe(&|r| mountinfo_for(r, "ext4")), not_confirmed);
        // 実際の ID の行は tmpfs で、パス `/proc/sys/net` には別 ID の procfs の行がある（隠れたマウント）。
        assert_eq!(
            probe(&|r| format!(
                "{}99 1 0:99 / /proc/sys/net rw - proc proc rw\n",
                mountinfo_for(r, "tmpfs")
            )),
            not_confirmed
        );
        // 該当マウントが無い（空の mountinfo）。
        assert_eq!(probe(&|_| String::new()), not_confirmed);
        // 上限を超えて読み切れない mountinfo。
        assert_eq!(
            probe(&|r| {
                let mut big = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
                    .repeat(MAX_MOUNTINFO_READ as usize / 30 + 1);
                big.push_str(&mountinfo_for(r, "proc"));
                big
            }),
            BrNetfilterState::Unknown {
                reason: DoctorProbeError {
                    code: "INTERNAL".to_string(),
                    message: "failed to read a procfs entry".to_string(),
                }
            }
        );
    }

    /// NET-10: パス `/proc/sys/net` に tmpfs の行があっても、実際の ID の行が procfs なら取り違えない。
    #[test]
    fn net10_br_netfilter_hidden_path_line_is_ignored() {
        let t = procfs_root();
        let mut info = std::fs::read_to_string(t.0.join(PROC_SELF_MOUNTINFO)).expect("read");
        info.push_str("99 1 0:99 / /proc/sys/net rw - tmpfs tmpfs rw\n");
        t.write(PROC_SELF_MOUNTINFO, &info);
        assert_eq!(
            BrNetfilterProbe::with_root(t.0.clone()).probe(),
            BrNetfilterState::NotLoaded
        );
    }

    /// NET-10: mountinfo 上は procfs でも `/proc/sys/net` が無ければ（net sysctl 不在）Unknown。
    #[test]
    fn net10_br_netfilter_missing_proc_sys_net_is_unknown() {
        let t = TempRoot::new();
        t.write(PROC_SELF_MOUNTINFO, "");
        let st = BrNetfilterProbe::with_root(t.0.clone()).probe();
        assert_eq!(
            st,
            BrNetfilterState::Unknown {
                reason: DoctorProbeError {
                    code: "NOT_FOUND".to_string(),
                    message: "failed to read a procfs entry".to_string(),
                }
            }
        );
    }

    /// NET-10: policy の取得結果が各状態に対応する。
    #[test]
    fn net10_forward_policy_states() {
        let t = TempRoot::new();
        let st = |m: Mock| probe_forward_policy(&m, &t.0);
        assert_eq!(
            st(Mock(Ok(reply(Some(0))))),
            ForwardPolicyState::Policy(ChainPolicy::Drop)
        );
        // accept は legacy の filter テーブル不在を確認できた場合のみ確定する。
        assert_eq!(
            st(Mock(Ok(reply(Some(1))))),
            ForwardPolicyState::AcceptLegacyUnruledOut {
                legacy_iptables_filter: None
            }
        );
        assert_eq!(
            probe_forward_policy(&Mock(Ok(reply(Some(1)))), &procfs_root().0),
            ForwardPolicyState::Policy(ChainPolicy::Accept)
        );
        // Linux 上の Unimplemented は対象外ではなく判定不能。
        assert!(matches!(
            st(Mock(Err(NetErrorCode::Unimplemented))),
            ForwardPolicyState::Unknown { .. }
        ));
        assert_eq!(st(Mock(Ok(reply(None)))), ForwardPolicyState::NotBaseChain);
        // 別 hook（prerouting）・hook 属性なしの base chain は転送経路の policy として返さない。
        for hook in [Some(0), None] {
            assert!(
                matches!(
                    st(Mock(Ok(reply_with_hook(Some(0), hook)))),
                    ForwardPolicyState::Unknown { .. }
                ),
                "hook={hook:?}"
            );
        }
        assert_eq!(
            st(Mock(Err(NetErrorCode::PermissionDenied))),
            ForwardPolicyState::PermissionDenied
        );
        // nftables に無く、procfs と確認できない root の ip_tables_names 不在は判定不能（None）。
        assert_eq!(
            st(Mock(Err(NetErrorCode::NotFound))),
            ForwardPolicyState::NotFoundInNftables {
                legacy_iptables_filter: None
            }
        );
        // procfs 上と確認できれば ip_tables_names 不在は「filter なし」（Some(false)）。
        let procfs = procfs_root();
        assert_eq!(
            probe_forward_policy(&Mock(Err(NetErrorCode::NotFound)), &procfs.0),
            ForwardPolicyState::NotFoundInNftables {
                legacy_iptables_filter: Some(false)
            }
        );
        assert_eq!(
            st(Mock(Err(NetErrorCode::Timeout))),
            ForwardPolicyState::Unknown {
                reason: DoctorProbeError {
                    code: "TIMEOUT".to_string(),
                    message: "mock".to_string()
                }
            }
        );
    }

    /// NET-10: 読み取り上限を超える ip_tables_names は「filter なし」と断定せず None（判定不能）。
    #[test]
    fn net10_legacy_filter_oversized_is_unknown() {
        let root = TempRoot::new();
        // filter 行は上限より後ろにある。
        let mut text = "nat\n".repeat(MAX_PROC_READ as usize / 4 + 1);
        text.push_str("filter\n");
        root.write(IP_TABLES_NAMES, &text);
        assert_eq!(has_legacy_filter(&root.0), None);
        let r = read_limited(&root.0.join(IP_TABLES_NAMES), MAX_PROC_READ).unwrap_err();
        assert_eq!(r.kind(), ErrorKind::InvalidData);
        // ちょうど上限の内容は読み切れるので判定できる（filter 行なし）。
        let exact = TempRoot::new();
        exact.write(IP_TABLES_NAMES, &"n".repeat(MAX_PROC_READ as usize));
        assert_eq!(has_legacy_filter(&exact.0), Some(false));
    }

    /// SEC-1・CLI-1: `/proc/net` と同じパスの別 ID の行（重なり）があっても fd の mount ID で行を選ぶ。
    #[test]
    fn sec1_2909_legacy_filter_overmounted_proc_net_uses_fd_mount_id() {
        let nf = Mock(Err(NetErrorCode::NotFound));
        let not_found = |l| ForwardPolicyState::NotFoundInNftables {
            legacy_iptables_filter: l,
        };
        // A: 実 ID は procfs。同じパスの別 ID の tmpfs 行は無視され Some(false)。
        let a = procfs_root();
        let mut info = std::fs::read_to_string(a.0.join(PROC_SELF_MOUNTINFO)).expect("read");
        info.push_str("99 1 0:99 / /proc/net rw - tmpfs tmpfs rw\n");
        a.write(PROC_SELF_MOUNTINFO, &info);
        assert_eq!(has_legacy_filter(&a.0), Some(false));
        assert_eq!(probe_forward_policy(&nf, &a.0), not_found(Some(false)));
        // B: 実 ID は tmpfs。同じパスの別 ID の procfs 行に騙されず None。
        let b = procfs_root();
        let mut info = mountinfo_for(&b.0, "tmpfs");
        info.push_str("99 1 0:99 / /proc/net rw - proc proc rw\n");
        b.write(PROC_SELF_MOUNTINFO, &info);
        assert_eq!(has_legacy_filter(&b.0), None);
        assert_eq!(probe_forward_policy(&nf, &b.0), not_found(None));
        // C: 実 ID の行が 2 行（procfs と tmpfs）重複すると fail-closed で None。
        let c = procfs_root();
        let mut info = std::fs::read_to_string(c.0.join(PROC_SELF_MOUNTINFO)).expect("read");
        let dup = mountinfo_for(&c.0, "tmpfs");
        info.push_str(dup.lines().nth(1).expect("line"));
        info.push('\n');
        c.write(PROC_SELF_MOUNTINFO, &info);
        assert_eq!(has_legacy_filter(&c.0), None);
    }

    /// NET-10: legacy iptables の filter テーブルの有無が補助情報に反映される。
    #[test]
    fn net10_legacy_filter_detection() {
        let with = TempRoot::new();
        with.write(IP_TABLES_NAMES, "nat\nfilter\n");
        let without = TempRoot::new();
        without.write(IP_TABLES_NAMES, "nat\n");
        let nf = Mock(Err(NetErrorCode::NotFound));
        assert_eq!(
            probe_forward_policy(&nf, &with.0),
            ForwardPolicyState::NotFoundInNftables {
                legacy_iptables_filter: Some(true)
            }
        );
        assert_eq!(
            probe_forward_policy(&nf, &without.0),
            ForwardPolicyState::NotFoundInNftables {
                legacy_iptables_filter: Some(false)
            }
        );
        // ファイル不在でも、`/proc/net` を含むマウントが procfs でなければ不存在と断定せず None。
        let plain = TempRoot::new();
        std::fs::create_dir_all(plain.0.join(PROC_NET)).expect("mkdir");
        plain.write(PROC_SELF_MOUNTINFO, "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n");
        assert_eq!(
            probe_forward_policy(&nf, &plain.0),
            ForwardPolicyState::NotFoundInNftables {
                legacy_iptables_filter: None
            }
        );
        // 読み取り失敗（ここでは filter がディレクトリ）は不存在と区別して None。
        let unreadable = TempRoot::new();
        unreadable.write(&format!("{IP_TABLES_NAMES}/x"), "");
        assert_eq!(
            probe_forward_policy(&nf, &unreadable.0),
            ForwardPolicyState::NotFoundInNftables {
                legacy_iptables_filter: None
            }
        );
    }

    /// NET-10: collect は 2 つの probe の結果をそのまま保持する。
    #[test]
    fn net10_collect_keeps_both_results() {
        let t = TempRoot::new();
        t.write(BR_NF_CALL_IPTABLES, "1\n");
        let probe = BrNetfilterProbe::with_root(t.0.clone());
        let f = collect(&probe, &Mock(Ok(reply(Some(0)))));
        assert_eq!(
            f,
            DoctorFindings {
                br_netfilter: BrNetfilterState::Loaded {
                    call_iptables: Some(true)
                },
                forward_policy: ForwardPolicyState::Policy(ChainPolicy::Drop),
            }
        );
    }
}

/// Linux 以外では probe が Unsupported を返す（CLI-1: OS 固有処理の局所化）。
#[cfg(all(test, not(target_os = "linux")))]
mod tests_off_linux {
    use super::*;

    /// NET-10: Linux 以外は Unsupported。
    #[test]
    fn net10_br_netfilter_unsupported_off_linux() {
        assert_eq!(
            BrNetfilterProbe::new().probe(),
            BrNetfilterState::Unsupported
        );
    }

    /// NET-10・TASK-148.2: 実 probe の Unsupported は対象外・終了コード 0。
    #[test]
    fn net10_evaluate_unsupported_off_linux() {
        let findings = DoctorFindings {
            br_netfilter: BrNetfilterState::Unsupported,
            forward_policy: ForwardPolicyState::Unsupported,
        };
        let r = evaluate(&findings);
        assert_eq!(r.outcome, DoctorOutcome::NotApplicable);
        assert_eq!(r.exit_status().code(), 0);
    }
}

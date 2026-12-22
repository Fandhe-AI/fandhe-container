//! CLI と supervisor の起動の契約（argv の解析・結果の 1 行報告・期限）
//! （TASK-157・SUP-1・MS-9。関連: CORE-1・D-19・REPAIR-2・REPAIR-3・REPAIR-5・CLI-1）。
//!
//! 呼び出し元は 2 者ある。supervisor の bin 入口（[`crate::start_entry`]）は [`StartArgs::parse`] で argv を検証し、
//! 結果を [`StartReport::encode`] で結果チャネル（stdout の pipe）へ 1 行書く。CLI 側は
//! 同じ pipe から読んだバイト列を [`StartReport::decode`] で復号する。文字列を手で組み立てない・手で割らないために
//! 符号化と復号を同じ型に置く（REPAIR-2）。OS 非依存の純ロジックで、`unsafe` を含まない。
//!
//! # 起動のしかた（呼び出し側の責務）
//! - 実行ファイルは固定のインストール先から解決する（`PATH` 探索をしない）。
//! - argv: `fandhe-container-supervisor start --root <状態ルートの絶対パス> [--restart <policy>] [--audit-policy <best-effort|strict>]
//!   [--cri-log-path <絶対パス>] [--stdin <open|once>] [--pod-shm <dev>:<ino>:<パス>] [--pid-target <コンテナ ID>] <container-id>`。
//!   各オプションは 1 回まで・順不同で、`<container-id>` は末尾の位置引数 1 個。`--restart` は任意で既定は `no`。
//!   `--cri-log-path`・`--stdin`・`--pod-shm`・`--pid-target` は plugin-cri 専用で CLI は渡さない（意味と検査は `StartArgs` の各フィールド）。
//!   **`--stdin` は tty（`process.terminal: true`）のコンテナには渡さない**: core が `Pipe` と tty の併用を launch の fork 前に
//!   `InvalidArgument` で拒否し、tty の入力は pty の master が担う。
//! - 契約の fd は 0〜2 のみ（閉じ方は [`FIRST_INHERITED_FD`] の doc）。
//! - 環境変数は契約に含めない（supervisor は契約の値を環境から読まない）。CLI が渡す環境は `PATH`（固定値）と
//!   `XDG_RUNTIME_DIR`（systemd-run が user マネージャへ接続するため。supervisor は読まない）だけである。
//! - 起動オプション（`--ulimit`・`--env` 等。SUP-12）は argv にも環境にも載せない。CLI の `create` が書いた
//!   `<root>/@container-options/<id>`（0600）を、supervisor が手順 2c で読む（形式は
//!   [`crate::container_options::document`]、置き場所と検査は [`crate::container_options::store`]）。argv は変えない。
//! - 委譲スコープ（CORE-3・CORE-4）: CLI は supervisor を [`USER_SCOPE_WRAPPER_ARGS`] で包んで起動する（理由は同定数の doc）。
//! - stdin は `/dev/null`、stdout は結果を通知する pipe の書き込み端（書式は `StartReport`）、stderr は呼び出し側が選ぶ。
//!   supervisor の構造化ログの保存先と、fd 2 へ直接書かれるものの扱いは [`crate::supervisor_log`]（同モジュールの「未実装・残余」）。
//! - supervisor は CLI より長く生きる（CORE-1・D-19）。端末の SIGINT / SIGHUP を受けないよう、CLI は
//!   `CommandExt::process_group(0)` で別のプロセスグループにして spawn する。ただし特権ランチャー（#1719）経由では付けない:
//!   ランチャーの入口の `setsid` はプロセスグループのリーダーだと `EPERM` になり拒否される。stdio に pty も渡さない。
//!
//! # 結果の報告と期限（REPAIR-5）
//! 書式（1 行・固定）は `StartReport` の doc。supervisor が結果を書くまでの内部上限は [`result_deadline`]、CLI の受信期限は
//! [`cli_receive_deadline`]（受信できなかったときの `TIMEOUT` / `INTERNAL` の区別はその doc）。
//!
//! # 報告の後の後始末
//! supervisor は報告を期限内に 1 回書いてから、失敗の後始末（予約を Created へ戻す・cgroup の削除・terminate・
//! `Stopped` の記録）を行う。起動の準備（手順 3〜7）が期限に間に合わなかったときは `TIMEOUT`（期限超過の
//! message。ERR-3）を報告し、準備が後から終わっても launch せず作った cgroup を消す（期限超過の後に新しいプロセスは作られない）。
//! CLI 側の `TIMEOUT`（受信の期限切れ・結果不明）とは message で区別できる。期限超過の後に後始末を確かめられなければ、
//! 報告は `TIMEOUT` のまま終了コードは `INTERNAL`。
//! **ERR（期限超過の `TIMEOUT` を含む）の報告の後、後始末が終わるまで同じ ID は予約中**で、その間の同じ ID の start は
//! 記録済みの cgroup スコープ・起動権の予約（revision 照合）・bundle の所有ロックの照合で `FAILED_PRECONDITION`
//! として拒否される。後始末を確かめられなければ supervisor は `INTERNAL` の終了コードで終わる。

use std::ffi::OsString;
use std::num::{NonZeroU8, NonZeroU32};
use std::path::PathBuf;
use std::time::Duration;

use fandhe_container_core::audit_log::RECORD_WAIT_LIMIT;
use fandhe_container_core::oci_runtime::{
    LAUNCHER_REPLY_GRACE, OciRuntimeError, PodShmSource, StartTimeouts, exit_code_for,
};
use fandhe_container_core::traits::{ContainerId, ContainerLogPath, ErrorCode, TraitError};

use crate::restart::RestartPolicy;
use fandhe_container_core::audit_log::AuditCoveragePolicy;

/// supervisor の入口とランチャーが閉じ始める fd 番号（0〜2 は契約の stdin / stdout / stderr。SEC-1）。
///
/// supervisor は入口（`start_entry`）で fd 3 以降を閉じる（特権ランチャーと同じ処理）。呼び出し側が追加の fd を渡しても
/// 使われない。exec から入口までの短い窓は残る（CLI は CLOEXEC の無い fd を自分では閉じない）。
pub const FIRST_INHERITED_FD: u32 = 3;
/// supervisor を委譲された新しい cgroup scope で起動するための `systemd-run` の引数（CORE-3・CORE-4）。
///
/// CLI の `start` と実機試験（`supervisor_bin_real`）の唯一の出所。後ろに supervisor の絶対パスと契約の argv が続く。
/// `--unit` は付けない（名前を決め打ちすると残った scope と衝突して start が落ちうるため）。
///
/// `DelegatedCgroup::prepare` は親 cgroup に自分以外のプロセスがいると拒否するため、CLI は supervisor をこの引数で包んで起動する
/// （`systemd-run <引数> <supervisor の絶対パス> start ...`）。systemd-run は scope の登録後に同じプロセスでコマンドを exec するため、
/// spawn した pid・プロセスグループ・stdio はそのまま supervisor のものになる。
pub const USER_SCOPE_WRAPPER_ARGS: [&str; 6] =
    ["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"];
/// 報告の先頭トークン（契約の版。互換性のない変更では数字を上げる）。
///
/// `ErrorCode` への語彙の追加（`RESOURCE_EXHAUSTED`）では上げない。未知の文字列は `ErrorCode::from_name` が
/// `None` にし、`ErrorCode` の doc の方針（行全体を拒否する fail-closed）で失敗する。CLI と supervisor は同じ版を一組で配置する前提のため。
pub const REPORT_MAGIC: &str = "FCSUP1";
/// 報告 1 行（終端の `\n` を含む）の最大バイト数。
pub const MAX_REPORT_LEN: usize = 640;
/// 報告に載せる `message` 欄の最大バイト数（切り詰めの印を含む）。
pub const MAX_REPORT_MESSAGE_LEN: usize = 512;
/// `message` を切り詰めたことを示す印。`message` 欄の先頭に置く（ERR-4）。
const TRUNCATED_MARK: &str = "[truncated] ";
/// argv の最大要素数（プログラム名を除く）。`start` + 7 オプション（各 2 要素）+ `<container-id>` で 16。
pub const MAX_ARGS: usize = 16;
/// argv の 1 要素の最大バイト数。
pub const MAX_ARG_LEN: usize = 4096;
/// cgroup の準備（mkdir・退避・制限の設定）に見込む時間。
pub const CGROUP_PREPARE_ALLOWANCE: Duration = Duration::from_secs(6);
/// CLI が [`result_deadline`] に足す受信の猶予。
pub const CLI_RECEIVE_GRACE: Duration = Duration::from_secs(2);

/// 報告の `message` 欄（本文と切り詰めの有無。ERR-4・REPAIR-2）。
///
/// - 本文: 空でない印字可能 ASCII（0x20..=0x7E）。印と合わせて最大 [`MAX_REPORT_MESSAGE_LEN`] バイト
/// - 切り詰めていない本文は印の文字列で始まらない（受け側が印と取り違えるため）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportMessage {
    body: String,
    truncated: bool,
}

impl ReportMessage {
    /// 非 ASCII・制御文字を `?` に置き換え、欄に収まらなければ切って印を立てる。
    ///
    /// - 空は `unspecified` にする（復号側が空の本文を拒否するため）
    /// - 切り詰めていない本文が印の文字列で始まれば、先頭の `[` を `?` にする（印と取り違えさせない）
    pub fn new(raw: &str) -> Self {
        Self::build(raw, false)
    }

    /// [`Self::new`] に加え、`raw` が渡される前に切られていた（`already_cut`）ことも印に含める。
    fn build(raw: &str, already_cut: bool) -> Self {
        // 置き換えは 1 文字 1 バイトなので、文字数がそのまま欄のバイト数になる。
        let truncated = already_cut || raw.chars().nth(MAX_REPORT_MESSAGE_LEN).is_some();
        let limit = if truncated {
            MAX_REPORT_MESSAGE_LEN - TRUNCATED_MARK.len()
        } else {
            MAX_REPORT_MESSAGE_LEN
        };
        let mut body: String = raw
            .chars()
            .take(limit)
            .map(|c| if matches!(c, ' '..='~') { c } else { '?' })
            .collect();
        if body.is_empty() {
            body.push_str("unspecified");
        }
        if !truncated && body.starts_with(TRUNCATED_MARK) {
            body.replace_range(..1, "?");
        }
        Self { body, truncated }
    }

    /// 受け取った `message` 欄を読む。長さ・文字の種類・空の本文を検査し、合わなければ `None`。
    fn parse(field: &str) -> Option<Self> {
        if field.len() > MAX_REPORT_MESSAGE_LEN || !field.bytes().all(|b| matches!(b, 0x20..=0x7E))
        {
            return None;
        }
        let (body, truncated) = match field.strip_prefix(TRUNCATED_MARK) {
            Some(body) => (body, true),
            None => (field, false),
        };
        (!body.is_empty()).then(|| Self {
            body: body.to_owned(),
            truncated,
        })
    }

    /// 本文を返す（印は含まない）。
    pub fn as_str(&self) -> &str {
        &self.body
    }

    /// 本文が切り詰められているか。
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }
}

/// 報告の行に載せる `message` 欄の表記（切り詰めたときだけ印が付く）。
impl std::fmt::Display for ReportMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.truncated { TRUNCATED_MARK } else { "" })?;
        f.write_str(&self.body)
    }
}

/// supervisor の起動結果の報告（結果チャネルに 1 行で書く。`#[non_exhaustive]`）。
///
/// 書式は ASCII、`\n` で終わる 1 行、最大 `MAX_REPORT_LEN` バイト。supervisor は報告を 1 行書いたら以後 stdout に何も書かない。
/// - 成功: `FCSUP1 OK <pid>\n`（pid は 10 進・先頭 0 なし・1 以上）
/// - 失敗: `FCSUP1 ERR <CODE> <exit_code> <message>\n`（`CODE` は `ErrorCode::as_str`、`message` は印字可能 ASCII で最大
///   `MAX_REPORT_MESSAGE_LEN` バイト）
/// - 失敗（`message` を切り詰めた）: `FCSUP1 ERR <CODE> <exit_code> [truncated] <message>\n`（上限は印を含めて数えるので、
///   本文は最大 500 バイト。ERR-4）
///
/// 切り詰めの印の扱い（版の違う supervisor と受け側が混ざっても、失敗を取りこぼさないため）:
/// - 印の無い行は「切り詰めなし」と読む。印を知らない supervisor が切った `message` も、印の無いまま届く
/// - 印の後が空の行は拒否する。書く側は空の本文を作らないので、壊れた行である
/// - 切り詰めていない本文が印で始まるときは、書く側が先頭の `[` を `?` にする。そのまま書くと、完全な本文を
///   切り詰められたものと読ませてしまう
/// - 版は上げず、印は独立したトークンにしない。印を知らない受け側は知らない形の行を拒否するので、`CODE` と終了コードが失われる
/// - 残余: 印を知らない受け側では、`CODE` と終了コードは正しいまま、印が `message` の一部の文字として見える
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StartReport {
    /// 起動して Running を記録した。`pid` はコンテナの PID 1。
    Started {
        /// 記録した pid。
        pid: NonZeroU32,
    },
    /// 起動に失敗した（状態は Created のまま、または固定文言で示した不確かな状態）。
    Failed {
        /// 機械可読なエラー分類。
        code: ErrorCode,
        /// CLI が使う終了コード（`OciRuntimeError::exit_code` と同じ写像）。
        exit_code: NonZeroU8,
        /// 固定文言（入力値・OS のエラー文字列を含めない）。
        message: ReportMessage,
    },
}

fn invalid(message: &'static str) -> TraitError {
    TraitError::new(ErrorCode::InvalidArgument, message)
}

/// 10 進数字だけ・先頭 0 なしの文字列を `u32` へ `checked` で変換する（`+`・空・空白を拒否）。
fn parse_decimal_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u32>().ok()
}

impl StartReport {
    /// 失敗の報告を `OciRuntimeError`（`LifecycleOp::Start`）から作る。`code` / `exit_code` は ERR-2 の写像に揃う。
    pub fn failed(err: &OciRuntimeError) -> Self {
        Self::Failed {
            code: err.code(),
            exit_code: err.exit_code(),
            message: ReportMessage::build(err.message(), err.message_truncated()),
        }
    }

    /// 1 行の書式（末尾 `\n` 付き）へ符号化する。
    pub fn encode(&self) -> String {
        match self {
            Self::Started { pid } => format!("{REPORT_MAGIC} OK {pid}\n"),
            Self::Failed {
                code,
                exit_code,
                message,
            } => format!(
                "{REPORT_MAGIC} ERR {} {exit_code} {message}\n",
                code.as_str()
            ),
        }
    }

    /// 結果チャネルから読んだバイト列を復号する。壊れた入力は `InvalidArgument`（panic しない）。
    ///
    /// 検査順: 長さの上限 → `\n` の終端がちょうど 1 個 → ASCII → 接頭辞 → トークン数 → 数値（数字のみ・`checked`）→
    /// `CODE` の完全一致（未知の値は拒否）→ `exit_code` が `exit_code_for(CODE)` と一致（分類と終了コードの矛盾を拒否）。
    pub fn decode(bytes: &[u8]) -> Result<Self, TraitError> {
        if bytes.len() > MAX_REPORT_LEN {
            return Err(invalid("report is too long"));
        }
        if bytes.iter().filter(|&&b| b == b'\n').count() != 1 || bytes.last() != Some(&b'\n') {
            return Err(invalid(
                "report must be exactly one newline-terminated line",
            ));
        }
        if !bytes.is_ascii() {
            return Err(invalid("report must be ASCII"));
        }
        let line = std::str::from_utf8(bytes).map_err(|_| invalid("report must be ASCII"))?;
        let body = line.strip_suffix('\n').unwrap_or(line);
        let mut head = body.splitn(3, ' ');
        if head.next() != Some(REPORT_MAGIC) {
            return Err(invalid("report has an unknown prefix"));
        }
        match (head.next(), head.next()) {
            (Some("OK"), Some(pid)) => {
                let pid = parse_decimal_u32(pid)
                    .and_then(NonZeroU32::new)
                    .ok_or_else(|| invalid("report pid is invalid"))?;
                Ok(Self::Started { pid })
            }
            (Some("ERR"), Some(rest)) => {
                let mut it = rest.splitn(3, ' ');
                let (Some(code), Some(exit), Some(message)) = (it.next(), it.next(), it.next())
                else {
                    return Err(invalid("report has the wrong number of fields"));
                };
                let code = ErrorCode::from_name(code)
                    .ok_or_else(|| invalid("report error code is unknown"))?;
                let exit_code = parse_decimal_u32(exit)
                    .and_then(|v| u8::try_from(v).ok())
                    .and_then(NonZeroU8::new)
                    .ok_or_else(|| invalid("report exit code is invalid"))?;
                if exit_code != exit_code_for(code) {
                    return Err(invalid("report exit code does not match the error code"));
                }
                let message = ReportMessage::parse(message)
                    .ok_or_else(|| invalid("report message is invalid"))?;
                Ok(Self::Failed {
                    code,
                    exit_code,
                    message,
                })
            }
            _ => Err(invalid("report has the wrong number of fields")),
        }
    }
}

/// `--stdin` の値（init の stdin を開く条件。SUP-7・CRI-6）。
///
/// 値は cri が記録の `stdin` / `stdin_once` から決め（tty のコンテナは `Closed` で載せない）、plugin-cri が
/// `StartOptions::with_stdin` で argv に載せる。supervisor は `Open` と `Once` の
/// どちらでも init の fd 0 を pipe にし、書き込み端を世代ごとに保持する。両者の差（`Once` は 1 回目の attach の切断で
/// 閉じる）は attach の入口（kind 9 のサーバ）が `stdin_once` の所有の移転で扱う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdinOption {
    /// stdin を開き、attach が繰り返し接続できる。
    Open,
    /// stdin を開き、1 回目の attach の切断で閉じる（CRI の `stdin_once`）。
    Once,
}

impl StdinOption {
    /// argv の文字列（`open` / `once`）。
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Once => "once",
        }
    }
}

impl std::str::FromStr for StdinOption {
    type Err = TraitError;

    /// `open` / `once` の完全一致だけを受ける（大文字・空文字・別名は `InvalidArgument`。文言に入力値を埋め込まない）。
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "open" => Ok(Self::Open),
            "once" => Ok(Self::Once),
            _ => Err(invalid("--stdin must be \"open\" or \"once\"")),
        }
    }
}

/// 検証済みの supervisor `start` 引数。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StartArgs {
    /// 状態ルートの絶対パス（検査は `StateRoot::resolve` が行う）。`--root` は必須で、CLI が解決した値を渡す
    /// （supervisor は状態ルートを環境変数から決めない）。
    pub root: PathBuf,
    /// restart ポリシー（既定 `no`）。
    pub restart: RestartPolicy,
    /// 監査の網羅を満たせない環境への方針（既定 `best-effort`。SEC-4）。`strict` は縮退を起動前に拒否する。
    /// CLI の `start --audit-policy` が指定時だけ渡し、plugin-cri は渡さない。
    pub audit_policy: AuditCoveragePolicy,
    /// CRI ログの書き先（`--cri-log-path`。CRI の `log_directory/log_path` を結合・検証済みの絶対パス。
    /// POSIX 形式で、`ContainerLogPath` が再検証する。CRI-2・SUP-4）。指定があれば `@container-logs` への書き出しに加えて、
    /// コンテナ出力を CRI ログ形式でこのパスへ追記する。未指定なら CRI ログは書かない。plugin-cri の StartContainer が渡す。
    pub cri_log_path: Option<ContainerLogPath>,
    /// init の stdin の扱い（`--stdin`。SUP-7・SUP-3・CRI-6）。未指定は `/dev/null`。指定があれば core の pipe
    /// （`LaunchStdinMode::Pipe`）で開き、supervisor が世代ごとに書き込み端を保持する（完全版 Attach の stdin。plugin-cri 専用）。
    /// tty のコンテナには指定しない（core が拒否する。モジュール doc）。
    pub stdin: Option<StdinOption>,
    /// pod で共有する `/dev/shm` の元（`--pod-shm`。字句検査済み。CRI-2・CORE-3・SEC-1・SEC-5）。未指定は
    /// コンテナごとの `/dev/shm`。元は保持役の mount namespace のパス `/proc/<pid>/ns/mnt` と、その保持役の `/dev/shm`
    /// （tmpfs のルート）の `st_dev`・`st_ino`（例 `48:2:/proc/1234/ns/mnt`）。入口が `LaunchOptions::with_pod_shm` へ渡す。
    /// **特権ランチャー経由（ambient capability あり）では `Unimplemented` で拒否する**。plugin-cri 専用で、
    /// 本番の指定元は S3〔#4823〕の cri が `StartRequest` へ載せ plugin-cri が写す。
    pub pod_shm: Option<PodShmSource>,
    /// pid namespace の TARGET（`--pid-target`。対象コンテナの ID。CRI-2・CORE-3・SEC-1・SEC-5）。未指定なら TARGET に参加しない。
    /// 別コンテナの pid ns の init の直下の子として参加する。入口が対象の launch pidfd を状態ストアと制御チャネルから解決して
    /// pid ns を固定する（記録 pid からの `pidfd_open` へは縮退しない）。**特権ランチャー経由では `Unimplemented` で拒否する**。
    /// plugin-cri 専用。
    pub pid_target: Option<ContainerId>,
    /// ゲスト向けモード（`--guest-cgroup`。値なし。MAC-4・CORE-3）。真なら入口が launch の前に自分を
    /// `/sys/fs/cgroup/fandhe/containers/fc-<id>` へ移す。macOS のゲスト内 CLI だけが付け、既定は偽。
    pub guest_cgroup: bool,
    /// 起動するコンテナの ID。
    pub id: ContainerId,
}

/// `--pod-shm` の値 `<dev>:<ino>:<パス>` を解析する（`dev`・`ino` は正準な 10 進・非 0。パスは字句検査。
/// 不正は `InvalidArgument`。文言に入力値を埋め込まない。CRI-2・SEC-1）。
pub fn parse_pod_shm_arg(value: &str) -> Result<PodShmSource, TraitError> {
    let bad = || invalid("--pod-shm must be <dev>:<ino>:/proc/<pid>/ns/mnt");
    let mut parts = value.splitn(3, ':');
    let (Some(dev), Some(ino), Some(path)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(bad());
    };
    // 正準な 10 進（先頭 0・`+`・空を許さない）だけを受ける。
    let number = |s: &str| -> Result<u64, TraitError> {
        let n: u64 = s.parse().map_err(|_| bad())?;
        if n.to_string() == s {
            Ok(n)
        } else {
            Err(bad())
        }
    };
    PodShmSource::new(PathBuf::from(path), number(dev)?, number(ino)?)
}

/// [`parse_pod_shm_arg`] の逆（`--pod-shm` の値。CLI 側〔plugin-cri〕が argv へ載せる形。往復する）。
pub fn pod_shm_arg(source: &PodShmSource) -> String {
    let (dev, ino) = source.identity();
    format!("{dev}:{ino}:{}", source.path().display())
}

impl StartArgs {
    /// プログラム名を除いた argv を検証して解析する。要素数 [`MAX_ARGS`] 以下・各要素 [`MAX_ARG_LEN`] バイト以下。
    /// 非 UTF-8・未知のオプション・重複・値の欠落・位置引数の過不足・相対の `--root` は `InvalidArgument`
    /// （文言に入力値を埋め込まない）。
    pub fn parse<I: IntoIterator<Item = OsString>>(args: I) -> Result<Self, TraitError> {
        let mut tokens: Vec<String> = Vec::new();
        for arg in args.into_iter().take(MAX_ARGS + 1) {
            let s = arg
                .into_string()
                .map_err(|_| invalid("argument is not valid UTF-8"))?;
            if s.len() > MAX_ARG_LEN {
                return Err(invalid("argument is too long"));
            }
            tokens.push(s);
        }
        if tokens.len() > MAX_ARGS {
            return Err(invalid("too many arguments"));
        }
        let mut it = tokens.into_iter();
        if it.next().as_deref() != Some("start") {
            return Err(invalid("the first argument must be \"start\""));
        }
        let mut root: Option<String> = None;
        let mut restart: Option<String> = None;
        let mut audit_policy: Option<String> = None;
        let mut cri_log_path: Option<String> = None;
        let mut stdin: Option<String> = None;
        let mut pod_shm: Option<String> = None;
        let mut pid_target: Option<String> = None;
        let mut id: Option<String> = None;
        let mut guest_cgroup = false;
        while let Some(tok) = it.next() {
            match tok.as_str() {
                "--guest-cgroup" => {
                    if std::mem::replace(&mut guest_cgroup, true) {
                        return Err(invalid("option given more than once"));
                    }
                }
                "--root" | "--restart" | "--audit-policy" | "--cri-log-path" | "--stdin"
                | "--pod-shm" | "--pid-target" => {
                    let value = it
                        .next()
                        .ok_or_else(|| invalid("option value is missing"))?;
                    let slot = match tok.as_str() {
                        "--root" => &mut root,
                        "--restart" => &mut restart,
                        "--cri-log-path" => &mut cri_log_path,
                        "--stdin" => &mut stdin,
                        "--pod-shm" => &mut pod_shm,
                        "--pid-target" => &mut pid_target,
                        _ => &mut audit_policy,
                    };
                    if slot.replace(value).is_some() {
                        return Err(invalid("option given more than once"));
                    }
                }
                t if t.starts_with('-') => return Err(invalid("unknown option")),
                _ => {
                    if id.replace(tok).is_some() {
                        return Err(invalid("exactly one container id is required"));
                    }
                }
            }
        }
        let root = PathBuf::from(root.ok_or_else(|| invalid("--root is required"))?);
        if !root.is_absolute() {
            return Err(invalid("--root must be an absolute path"));
        }
        let restart = match restart {
            Some(p) => p.parse::<RestartPolicy>()?,
            None => RestartPolicy::No,
        };
        let audit_policy = match audit_policy {
            Some(p) => p.parse::<AuditCoveragePolicy>()?,
            None => AuditCoveragePolicy::default(),
        };
        // 外部入力（argv）なので cri 側で検証済みでもここで再検証する（SEC-1）。
        let cri_log_path = cri_log_path.map(ContainerLogPath::new).transpose()?;
        let stdin = stdin.map(|v| v.parse::<StdinOption>()).transpose()?;
        let pod_shm = pod_shm.as_deref().map(parse_pod_shm_arg).transpose()?;
        let pid_target = pid_target
            .map(|v| {
                ContainerId::new(v).map_err(|_| invalid("--pid-target must be a container id"))
            })
            .transpose()?;
        let id =
            ContainerId::new(id.ok_or_else(|| invalid("exactly one container id is required"))?)?;
        Ok(Self {
            root,
            restart,
            audit_policy,
            cri_log_path,
            stdin,
            pod_shm,
            pid_target,
            guest_cgroup,
            id,
        })
    }
}

/// 監査の記録経路の確認（起動前の `probe`。supervisor の入口が `launch` の前に 1 回行う）に見込む時間。
///
/// `probe` は helper の応答を [`RECORD_WAIT_LIMIT`] まで待ち得るため、同じ値を見込む（SEC-4・REPAIR-5）。
/// [`result_deadline`] に含め、期限の起点を `probe` の前に置いても launch の見込みを食わないようにする。
pub const AUDIT_PROBE_ALLOWANCE: Duration = RECORD_WAIT_LIMIT;

/// launch の直前に行う監査の網羅の記録（縮退の同期配送）に見込む時間（[`RECORD_WAIT_LIMIT`] と同じ）。
///
/// launcher（`SelfBounded`）は入口の単一期限（引数 `timeout`）から配送を含む待ちを導き、配送は残り時間で打ち切られる
/// ため、この分は launch の上限を広げない（遅い配送は `TIMEOUT` で拒否される）。入口が見込む手順 8 の時間への
/// 余裕としてのみ残す（SEC-4・REPAIR-5）。
pub const AUDIT_DELIVERY_ALLOWANCE: Duration = RECORD_WAIT_LIMIT;

/// 起動手順 8（`oci_runtime::start`。launch・失敗時の terminate・確認）に見込む時間:
/// `launch + terminate + confirm + 3 × LAUNCHER_REPLY_GRACE + AUDIT_DELIVERY_ALLOWANCE`（あふれたら `Duration::MAX` に張り付く）。
///
/// 手順 8 は入口スレッドが直接行う（本番 launcher は単一スレッドの呼び出しを要求するため。CORE-1）。
/// launcher 自身が上限を守る（`SelfBounded`）ので、入口は launch の前にこの時間が期限内に残っているかを確かめ、
/// 足りなければ launch せず `TIMEOUT`（期限超過）を報告する（期限内に終わらない launch を始めない。REPAIR-5）。
/// 既定値で 39.45s（28s + 11.45s）。
pub fn launch_step_budget(timeouts: &StartTimeouts) -> Duration {
    timeouts
        .launch()
        .saturating_add(AUDIT_DELIVERY_ALLOWANCE)
        .saturating_add(timeouts.terminate())
        .saturating_add(timeouts.confirm())
        .saturating_add(LAUNCHER_REPLY_GRACE.saturating_mul(3))
}

/// supervisor が結果を書くまでの内部上限: [`launch_step_budget`] + [`CGROUP_PREPARE_ALLOWANCE`] + [`AUDIT_PROBE_ALLOWANCE`]
/// （既定値で 56.9s。あふれたら `Duration::MAX` に張り付く）。起点は記録経路の確認（`probe`）の前に置く。
///
/// supervisor（`start_entry::run_start`）は手順 3〜7（状態の確認・cgroup の連鎖・監査 sink・launcher の構築）を
/// 作業スレッドで行い、開始時刻にこの値を足した期限から報告の書き込み分（`start_entry::REPORT_RESERVE`）を引いた
/// 時点まで結果を待つ。作業スレッドが終わったら入口スレッドが手順 8 を直接行う（上の [`launch_step_budget`]）。
/// 準備に使える実質の時間は [`CGROUP_PREPARE_ALLOWANCE`] から報告の書き込み分（1s）と launch 前の作業スレッド消滅の待ち（最大 1s）を引いた 4s で、
/// 手順 3〜7 が長引いて手順 8 の見込みが残らなければ launch せず `TIMEOUT`（期限超過）を報告するため、報告は
/// この上限内に届く。失敗後の後始末は報告の後に行う（REPAIR-5）。
pub fn result_deadline(timeouts: &StartTimeouts) -> Duration {
    launch_step_budget(timeouts)
        .saturating_add(CGROUP_PREPARE_ALLOWANCE)
        .saturating_add(AUDIT_PROBE_ALLOWANCE)
}

/// CLI の受信期限: [`result_deadline`] + [`CLI_RECEIVE_GRACE`]。
///
/// CLI が期限内に 1 行を受け取れなければ `TIMEOUT`（結果不明。supervisor は遅れて成功しても監視を続けるので、
/// 利用者は `state` で確かめる）。行が無いまま EOF なら `INTERNAL`（supervisor が報告の前に落ちた）。
pub fn cli_receive_deadline(timeouts: &StartTimeouts) -> Duration {
    result_deadline(timeouts).saturating_add(CLI_RECEIVE_GRACE)
}

#[cfg(test)]
mod tests {
    /// CORE-3・SUP-1: 委譲 scope の包み込みの引数は固定（CLI と実機試験が同じ値を使う）。
    #[test]
    fn sup1_core3_user_scope_wrapper_args_are_fixed() {
        assert_eq!(
            super::USER_SCOPE_WRAPPER_ARGS,
            ["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"]
        );
    }

    use super::*;

    /// NET-9・SUP-14: `netns-holder` で始まる argv は start の argv として拒否する（特権ランチャーは
    /// `StartArgs::parse` を通った列だけを転送するため、holder の入口にならない）。
    #[test]
    fn net9_sup14_netns_holder_argv_is_not_a_start_argv() {
        for argv in [
            &["netns-holder"][..],
            &["netns-holder", "start", "--root", "/r", "c1"][..],
        ] {
            let e = StartArgs::parse(argv.iter().map(OsString::from)).expect_err("rejected");
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{argv:?}");
        }
    }

    /// CRI-6・SUP-14: `netns-dial` で始まる argv は start の argv として拒否する（特権ランチャーは
    /// `StartArgs::parse` を通った列だけを転送するため、helper の入口にならない）。
    #[test]
    fn cri6_sup14_netns_dial_argv_is_not_a_start_argv() {
        for argv in [
            &["netns-dial"][..],
            &["netns-dial", "start", "--root", "/r", "c1"][..],
        ] {
            let e = StartArgs::parse(argv.iter().map(OsString::from)).expect_err("rejected");
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{argv:?}");
        }
    }

    /// 絶対パスの fixture（Windows の `Path::is_absolute` はドライブ接頭辞を要する。CLI-1）。
    #[cfg(windows)]
    const ROOT: &str = r"C:\r";
    #[cfg(windows)]
    const ROOT2: &str = r"C:\s";
    #[cfg(not(windows))]
    const ROOT: &str = "/r";
    #[cfg(not(windows))]
    const ROOT2: &str = "/s";

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    /// REPAIR-2: 成功報告の符号化は固定バイト列で、往復で同じ値に戻る。
    #[test]
    fn repair2_report_started_encodes_exact_bytes() {
        let r = StartReport::Started {
            pid: NonZeroU32::new(4242).unwrap(),
        };
        assert_eq!(r.encode().as_bytes(), b"FCSUP1 OK 4242\n");
        assert_eq!(StartReport::decode(b"FCSUP1 OK 4242\n").unwrap(), r);
    }

    /// REPAIR-2・ERR-2: 失敗報告の符号化は固定バイト列で、往復で同じ値に戻る。
    #[test]
    fn repair2_report_failed_roundtrip() {
        let err = OciRuntimeError::new(
            fandhe_container_core::oci_runtime::LifecycleOp::Start,
            ErrorCode::Unimplemented,
            "production process launcher is not available yet",
        );
        let r = StartReport::failed(&err);
        let exit = exit_code_for(ErrorCode::Unimplemented);
        assert_eq!(
            r.encode(),
            format!(
                "FCSUP1 ERR UNIMPLEMENTED {exit} production process launcher is not available yet\n"
            )
        );
        assert_eq!(StartReport::decode(r.encode().as_bytes()).unwrap(), r);
    }

    /// SEC-4・CORE-5・ERR-1・SUP-1: launch の `Exec` 段の失敗（`R` の後の `execveat` の errno 分類）の報告行は、
    /// 分類ごとの具体的な `CODE`・終了コードと固定文言になる。
    #[test]
    fn sec4_2716_exec_stage_failure_report_lines() {
        for (code, line) in [
            (
                ErrorCode::NotFound,
                "FCSUP1 ERR NOT_FOUND 3 container launch failed in the exec stage\n",
            ),
            (
                ErrorCode::PermissionDenied,
                "FCSUP1 ERR PERMISSION_DENIED 6 container launch failed in the exec stage\n",
            ),
            (
                ErrorCode::InvalidArgument,
                "FCSUP1 ERR INVALID_ARGUMENT 2 container launch failed in the exec stage\n",
            ),
        ] {
            let err = OciRuntimeError::new(
                fandhe_container_core::oci_runtime::LifecycleOp::Start,
                code,
                "container launch failed in the exec stage",
            );
            let r = StartReport::failed(&err);
            assert_eq!(r.encode(), line);
            assert_eq!(StartReport::decode(line.as_bytes()).unwrap(), r);
        }
    }

    /// REPAIR-2・ERR-2: `exit_code` が `exit_code_for(CODE)` と食い違う報告は拒否し、一致すれば受理する。
    #[test]
    fn repair2_report_decode_rejects_exit_code_mismatch() {
        for code in ErrorCode::ALL {
            let expected = exit_code_for(code).get();
            let ok = format!("FCSUP1 ERR {} {expected} m\n", code.as_str());
            let decoded = StartReport::decode(ok.as_bytes()).expect("matching exit code");
            assert_eq!(
                decoded,
                StartReport::Failed {
                    code,
                    exit_code: exit_code_for(code),
                    message: ReportMessage::new("m"),
                }
            );
            let wrong = if expected == 255 { 254 } else { expected + 1 };
            let bad = format!("FCSUP1 ERR {} {wrong} m\n", code.as_str());
            let e = StartReport::decode(bad.as_bytes()).expect_err("mismatched exit code");
            assert_eq!(e.code(), ErrorCode::InvalidArgument);
            assert_eq!(
                e.message(),
                "report exit code does not match the error code"
            );
        }
    }

    /// REPAIR-2: 壊れた報告はすべて InvalidArgument で拒否される。
    #[test]
    fn repair2_report_decode_rejects_malformed() {
        let long_msg = "x".repeat(MAX_REPORT_MESSAGE_LEN + 1);
        let too_long = format!("FCSUP1 ERR INTERNAL 1 {}\n", "x".repeat(MAX_REPORT_LEN));
        let over_msg = format!("FCSUP1 ERR INTERNAL 1 {long_msg}\n");
        let cases: Vec<&[u8]> = vec![
            too_long.as_bytes(),
            over_msg.as_bytes(),
            b"FCSUP1 OK 4242",
            b"FCSUP1 OK 4242\n\n",
            b"FCSUP1 OK 4\n2\n",
            b"FCSUP2 OK 4242\n",
            b"FCSUP1 OK 0\n",
            b"FCSUP1 OK 04242\n",
            b"FCSUP1 OK 4294967296\n",
            b"FCSUP1 OK +5\n",
            b"FCSUP1 OK\n",
            b"FCSUP1 OK 1 2\n",
            b"FCSUP1 ERR BOGUS 1 m\n",
            b"FCSUP1 ERR INTERNAL 0 m\n",
            b"FCSUP1 ERR INTERNAL 256 m\n",
            b"FCSUP1 ERR INTERNAL 1\n",
            b"FCSUP1 ERR INTERNAL 1 \n",
            b"FCSUP1 ERR INTERNAL 1 [truncated] \n",
            b"FCSUP1 ERR INTERNAL 1 m\tx\n",
            "FCSUP1 ERR INTERNAL 1 caf\u{e9}\n".as_bytes(),
            b"",
            b"\n",
        ];
        for c in cases {
            let e = StartReport::decode(c).expect_err("must be rejected");
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "input: {c:?}");
        }
    }

    /// ERR-4・ERR-1・REPAIR-2（#4767）: 欄に収まる message は印の無い行、超えたら印と先頭 500 バイトの行になり、
    /// どちらも往復する。core で切られていた message は短くても印が付く。
    #[test]
    fn err4_4767_truncated_mark_only_when_cut() {
        use fandhe_container_core::oci_runtime::LifecycleOp;
        let failed = |message: &str| {
            OciRuntimeError::new(LifecycleOp::Start, ErrorCode::Unavailable, message)
        };
        for (err, field) in [
            (failed(&"y".repeat(512)), "y".repeat(512)),
            (
                failed(&"y".repeat(513)),
                format!("[truncated] {}", "y".repeat(500)),
            ),
            (
                failed("short").with_message_truncated(),
                "[truncated] short".to_owned(),
            ),
        ] {
            let report = StartReport::failed(&err);
            let line = report.encode();
            assert_eq!(line, format!("FCSUP1 ERR UNAVAILABLE 9 {field}\n"));
            assert_eq!(StartReport::decode(line.as_bytes()).unwrap(), report);
        }
    }

    /// ERR-4・REPAIR-2（#4767）: 印の無い行（印を知らない supervisor の行）は切り詰めなし、印のある行は本文だけを取り出す。
    /// 印の後の空白が無ければ印と読まない。
    #[test]
    fn err4_4767_decode_reads_the_mark() {
        for (field, body, truncated) in [
            ("launch failed", "launch failed", false),
            ("[truncated] launch failed", "launch failed", true),
            ("[truncated]", "[truncated]", false),
        ] {
            let line = format!("FCSUP1 ERR UNAVAILABLE 9 {field}\n");
            let StartReport::Failed { message, .. } = StartReport::decode(line.as_bytes()).unwrap()
            else {
                panic!("expected a failure report");
            };
            assert_eq!(
                (message.as_str(), message.is_truncated()),
                (body, truncated)
            );
        }
    }

    /// ERR-4・REPAIR-2（#4767）: 切り詰めていない本文が印の文字列で始まっても、印のある行にならない。
    #[test]
    fn err4_4767_body_that_looks_like_the_mark_is_not_the_mark() {
        let m = ReportMessage::new("[truncated] not cut");
        assert_eq!(m.to_string(), "?truncated] not cut");
        assert!(!m.is_truncated());
    }

    /// REPAIR-2: message は ASCII 化され、超えた分は印と合わせて 512 バイトになるように切られる。
    #[test]
    fn repair2_report_message_sanitizes_and_truncates() {
        assert_eq!(ReportMessage::new("a\nb\u{1b}c\u{e9}").as_str(), "a?b?c?");
        let m = ReportMessage::new(&"y".repeat(600));
        assert_eq!(m.as_str().len(), 500);
        assert_eq!(m.to_string().len(), MAX_REPORT_MESSAGE_LEN);
        assert_eq!(ReportMessage::new("").as_str(), "unspecified");
    }

    /// ERR-1: 既知の全 ErrorCode で as_str と from_name が往復する。
    #[test]
    fn err2_error_code_strings_roundtrip() {
        for c in ErrorCode::ALL {
            assert_eq!(ErrorCode::from_name(c.as_str()), Some(c));
        }
        assert_eq!(ErrorCode::from_name("internal"), None);
        assert_eq!(ErrorCode::from_name(""), None);
    }

    /// SUP-1: 正しい argv の解析。
    #[test]
    fn sup1_args_parse_accepts_valid() {
        let a = StartArgs::parse(os(&["start", "--root", ROOT, "c1"])).unwrap();
        assert_eq!(a.root, PathBuf::from(ROOT));
        assert_eq!(a.restart, RestartPolicy::No);
        assert_eq!(a.id.as_str(), "c1");
        let b =
            StartArgs::parse(os(&["start", "--restart", "always", "--root", ROOT, "c-2"])).unwrap();
        assert_eq!(b.restart, RestartPolicy::Always);
        assert_eq!(b.id.as_str(), "c-2");
        let c = StartArgs::parse(os(&[
            "start",
            "c1",
            "--root",
            ROOT,
            "--restart",
            "on-failure:3",
        ]))
        .unwrap();
        assert_eq!(c.restart, "on-failure:3".parse::<RestartPolicy>().unwrap());
    }

    /// SEC-4: `--audit-policy` の既定は best-effort、`strict` を受理し、順不同で渡せる。
    #[test]
    fn sec4_2027_args_audit_policy() {
        let a = StartArgs::parse(os(&["start", "--root", ROOT, "c1"])).unwrap();
        assert_eq!(a.audit_policy, AuditCoveragePolicy::BestEffort);
        let b = StartArgs::parse(os(&[
            "start",
            "--audit-policy",
            "strict",
            "--root",
            ROOT,
            "c1",
        ]))
        .unwrap();
        assert_eq!(b.audit_policy, AuditCoveragePolicy::Strict);
        let c = StartArgs::parse(os(&[
            "start",
            "c1",
            "--audit-policy",
            "best-effort",
            "--root",
            ROOT,
        ]))
        .unwrap();
        assert_eq!(c.audit_policy, AuditCoveragePolicy::BestEffort);
        for bad in [
            vec!["start", "--root", ROOT, "--audit-policy", "Strict", "c1"],
            vec!["start", "--root", ROOT, "--audit-policy", "c1"],
            vec!["start", "--root", ROOT, "c1", "--audit-policy"],
            vec![
                "start",
                "--root",
                ROOT,
                "--audit-policy",
                "strict",
                "--audit-policy",
                "strict",
                "c1",
            ],
        ] {
            let e = StartArgs::parse(os(&bad)).expect_err("must be rejected");
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "input: {bad:?}");
        }
    }

    /// CRI-2・SUP-4: `--cri-log-path` の受理（全オプション同時の 10 要素を含む）と拒否。
    #[test]
    fn cri2_cri_log_path_parse() {
        let none = StartArgs::parse(os(&["start", "--root", ROOT, "c1"])).unwrap();
        assert_eq!(none.cri_log_path, None);
        let all = StartArgs::parse(os(&[
            "start",
            "--root",
            ROOT,
            "--restart",
            "always",
            "--audit-policy",
            "strict",
            "--cri-log-path",
            "/l/c/0.log",
            "c1",
        ]))
        .unwrap();
        assert_eq!(all.cri_log_path.as_ref().unwrap().as_str(), "/l/c/0.log");
        for bad in [
            vec!["start", "--root", ROOT, "--cri-log-path", "c1"],
            vec!["start", "--root", ROOT, "c1", "--cri-log-path"],
            vec!["start", "--root", ROOT, "--cri-log-path", "rel/x.log", "c1"],
            vec!["start", "--root", ROOT, "--cri-log-path", "/a/../x", "c1"],
            vec![
                "start",
                "--root",
                ROOT,
                "--cri-log-path",
                "/a/x.log",
                "--cri-log-path",
                "/a/y.log",
                "c1",
            ],
        ] {
            let e = StartArgs::parse(os(&bad)).expect_err("must be rejected");
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "input: {bad:?}");
        }
    }

    /// SUP-7・SUP-3・CRI-6: `--stdin` は `open` / `once` を受け、未指定は `None`。全オプション同時の 12 要素も受理する。
    #[test]
    fn sup7_cri6_4074_parse_stdin_open_and_once() {
        let none = StartArgs::parse(os(&["start", "--root", ROOT, "c1"])).unwrap();
        assert_eq!(none.stdin, None);
        let open =
            StartArgs::parse(os(&["start", "--root", ROOT, "--stdin", "open", "c1"])).unwrap();
        assert_eq!(open.stdin, Some(StdinOption::Open));
        let once =
            StartArgs::parse(os(&["start", "c1", "--stdin", "once", "--root", ROOT])).unwrap();
        assert_eq!(once.stdin, Some(StdinOption::Once));
        let all = StartArgs::parse(os(&[
            "start",
            "--root",
            ROOT,
            "--restart",
            "always",
            "--audit-policy",
            "strict",
            "--cri-log-path",
            "/l/c/0.log",
            "--stdin",
            "once",
            "c1",
        ]))
        .unwrap();
        assert_eq!(all.stdin, Some(StdinOption::Once));
    }

    /// MAC-4・CORE-3: `--guest-cgroup` が無ければ偽（通常のホストで誤って有効にならない）。付ければ真で、
    /// 重複・値つきの形は拒否する。
    #[test]
    fn mac4_4659_parse_guest_cgroup() {
        let off = StartArgs::parse(os(&["start", "--root", ROOT, "c1"])).unwrap();
        assert!(!off.guest_cgroup);
        let on = StartArgs::parse(os(&["start", "--guest-cgroup", "--root", ROOT, "c1"])).unwrap();
        assert!(on.guest_cgroup);
        assert_eq!(on.id.as_str(), "c1");
        let dup = StartArgs::parse(os(&[
            "start",
            "--guest-cgroup",
            "--guest-cgroup",
            "--root",
            ROOT,
            "c1",
        ]))
        .unwrap_err();
        assert_eq!(dup.message(), "option given more than once");
        // 値は取らない。後ろの語は位置引数（ID）として数えられ、2 個目の ID で拒否される。
        let valued = StartArgs::parse(os(&[
            "start",
            "--guest-cgroup",
            "yes",
            "--root",
            ROOT,
            "c1",
        ]))
        .unwrap_err();
        assert_eq!(valued.message(), "exactly one container id is required");
        let eq =
            StartArgs::parse(os(&["start", "--guest-cgroup=1", "--root", ROOT, "c1"])).unwrap_err();
        assert_eq!(eq.message(), "unknown option");
    }

    /// CRI-2・CORE-3・SEC-1・SEC-5: `--pid-target <コンテナ ID>` の受理（具体値）・不正値・重複・値の欠落、
    /// 全オプション同時の 16 要素（上限ちょうど）の受理（17 要素の拒否は `sup1_args_parse_rejects_invalid`）。
    #[test]
    fn cri2_4819_parse_pid_target() {
        let none = StartArgs::parse(os(&["start", "--root", ROOT, "c1"])).unwrap();
        assert_eq!(none.pid_target, None);
        let one =
            StartArgs::parse(os(&["start", "--pid-target", "t1", "--root", ROOT, "c1"])).unwrap();
        assert_eq!(one.pid_target.as_ref().map(ContainerId::as_str), Some("t1"));
        let all = StartArgs::parse(os(&[
            "start",
            "--root",
            ROOT,
            "--restart",
            "always",
            "--audit-policy",
            "strict",
            "--cri-log-path",
            "/l/c/0.log",
            "--stdin",
            "once",
            "--pod-shm",
            "48:2:/proc/1234/ns/mnt",
            "--pid-target",
            "t1",
            "c1",
        ]))
        .unwrap();
        assert_eq!(all.pid_target.as_ref().map(ContainerId::as_str), Some("t1"));
        assert_eq!(MAX_ARGS, 16);
        for bad in [
            vec!["start", "--root", ROOT, "--pid-target", "c1"],
            vec!["start", "--root", ROOT, "c1", "--pid-target"],
            vec!["start", "--root", ROOT, "--pid-target", "bad/id", "c1"],
            vec!["start", "--root", ROOT, "--pid-target", "", "c1"],
            vec![
                "start",
                "--root",
                ROOT,
                "--pid-target",
                "t1",
                "--pid-target",
                "t2",
                "c1",
            ],
        ] {
            let e = StartArgs::parse(os(&bad)).expect_err("must be rejected");
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "input: {bad:?}");
        }
        let e = StartArgs::parse(os(&[
            "start",
            "--root",
            ROOT,
            "--pid-target",
            "bad/id",
            "c1",
        ]))
        .expect_err("bad id");
        assert_eq!(e.message(), "--pid-target must be a container id");
    }

    /// CRI-2・CORE-3・SEC-1: `--pod-shm <dev>:<ino>:<パス>` の受理（具体値）と、全オプション同時の 14 要素の受理。
    #[test]
    fn cri2_4822_parse_pod_shm() {
        let none = StartArgs::parse(os(&["start", "--root", ROOT, "c1"])).unwrap();
        assert_eq!(none.pod_shm, None);
        let one = StartArgs::parse(os(&[
            "start",
            "c1",
            "--pod-shm",
            "48:2:/proc/1234/ns/mnt",
            "--root",
            ROOT,
        ]))
        .unwrap();
        let source = one.pod_shm.expect("pod shm");
        assert_eq!(source.path(), std::path::Path::new("/proc/1234/ns/mnt"));
        assert_eq!(source.identity(), (48, 2));
        assert_eq!(source.pid(), 1234);
        // 全オプション同時: `start` + 6 オプション（12 要素）+ id で 14 要素（上限 16 の内側）。
        let all = StartArgs::parse(os(&[
            "start",
            "--root",
            ROOT,
            "--restart",
            "always",
            "--audit-policy",
            "strict",
            "--cri-log-path",
            "/l/c/0.log",
            "--stdin",
            "once",
            "--pod-shm",
            "48:2:/proc/1234/ns/mnt",
            "c1",
        ]))
        .unwrap();
        assert_eq!(all.pod_shm.as_ref().map(PodShmSource::pid), Some(1234));
        assert_eq!(all.stdin, Some(StdinOption::Once));
    }

    /// CRI-2・SEC-1: `--pod-shm` の不正（形・数字の正準形・0・パスの字句・重複・値の欠落）は `InvalidArgument` で、
    /// 文言に入力値を含めない。往復（`pod_shm_arg` → `parse_pod_shm_arg`）は一致する。
    #[test]
    fn cri2_4822_pod_shm_rejects_malformed() {
        for bad in [
            "",
            "48",
            "48:2",
            "48:2:",
            ":2:/proc/1/ns/mnt",
            "48::/proc/1/ns/mnt",
            "048:2:/proc/1/ns/mnt",
            "48:02:/proc/1/ns/mnt",
            "+48:2:/proc/1/ns/mnt",
            "-1:2:/proc/1/ns/mnt",
            "0:2:/proc/1/ns/mnt",
            "48:0:/proc/1/ns/mnt",
            "18446744073709551616:2:/proc/1/ns/mnt",
            "48:2:/proc/self/ns/mnt",
            "48:2:/proc/1/ns/user",
            "48:2:proc/1/ns/mnt",
            "48:2:/proc/0/ns/mnt",
            "48:2:/proc/1/ns/mnt:x",
        ] {
            let e = parse_pod_shm_arg(bad).expect_err(bad);
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "input: {bad}");
            assert!(
                bad.is_empty() || !e.message().contains(bad),
                "{}",
                e.message()
            );
        }
        for bad in [
            vec!["start", "--root", ROOT, "--pod-shm", "c1"],
            vec!["start", "--root", ROOT, "c1", "--pod-shm"],
            vec![
                "start",
                "--root",
                ROOT,
                "--pod-shm",
                "48:2:/proc/1/ns/mnt",
                "--pod-shm",
                "48:2:/proc/1/ns/mnt",
                "c1",
            ],
        ] {
            let e = StartArgs::parse(os(&bad)).expect_err("must be rejected");
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "input: {bad:?}");
        }
        let source = parse_pod_shm_arg("18446744073709551615:7:/proc/4294967295/ns/mnt").unwrap();
        assert_eq!(source.identity(), (u64::MAX, 7));
        assert_eq!(
            pod_shm_arg(&source),
            "18446744073709551615:7:/proc/4294967295/ns/mnt"
        );
        assert_eq!(parse_pod_shm_arg(&pod_shm_arg(&source)).unwrap(), source);
    }

    /// SUP-7・CRI-6: `StdinOption` の文字列表現は往復し、未知の値は `InvalidArgument`。
    #[test]
    fn sup7_cri6_4074_stdin_option_roundtrip() {
        for (text, value) in [("open", StdinOption::Open), ("once", StdinOption::Once)] {
            assert_eq!(value.as_str(), text);
            assert_eq!(text.parse::<StdinOption>().unwrap(), value);
        }
        let e = "ONCE".parse::<StdinOption>().expect_err("case-sensitive");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert!(!e.message().contains("ONCE"));
    }

    /// SUP-1: 不正な argv はすべて InvalidArgument。
    #[test]
    fn sup1_args_parse_rejects_invalid() {
        let long = "a".repeat(MAX_ARG_LEN + 1);
        let too_many: Vec<&str> = vec!["start"; MAX_ARGS + 1];
        let cases: Vec<Vec<&str>> = vec![
            vec![],
            vec!["run", "--root", ROOT, "c1"],
            vec!["start", "--root", "r", "c1"],
            vec!["start", "--root", ROOT],
            vec!["start", "--root", ROOT, "a", "b"],
            vec!["start", "--root", ROOT, "--root", ROOT2, "c1"],
            vec![
                "start",
                "--root",
                ROOT,
                "--restart",
                "no",
                "--restart",
                "no",
                "c1",
            ],
            vec!["start", "--root", ROOT, "--bogus", "c1"],
            vec!["start", "--root"],
            vec!["start", "--root", ROOT, "--restart", "sometimes", "c1"],
            vec!["start", "c1"],
            vec!["start", "--root", ROOT, "bad/id"],
            too_many,
            vec![
                "start", "--root", ROOT, "--stdin", "open", "--stdin", "once", "c1",
            ],
            vec!["start", "--root", ROOT, "--stdin", "c1"],
            vec!["start", "--root", ROOT, "c1", "--stdin"],
            vec!["start", "--root", ROOT, "--stdin", "Open", "c1"],
            vec!["start", "--root", ROOT, "--stdin", "close", "c1"],
            vec!["start", "--root", ROOT, "--stdin", "", "c1"],
            vec!["start", "--root", ROOT, long.as_str()],
        ];
        for c in cases {
            let e = StartArgs::parse(os(&c)).expect_err("must be rejected");
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "input: {c:?}");
        }
    }

    /// REPAIR-5・SEC-4: 手順 8 の見込みは既定で 28s + 監査配送 11.45s。内部上限はそれに cgroup の準備（6s）と
    /// 記録経路の確認（11.45s）を足した値。
    #[test]
    fn repair5_launch_step_budget_default_includes_audit_delivery() {
        let t = StartTimeouts::default();
        assert_eq!(RECORD_WAIT_LIMIT, Duration::from_millis(11_450));
        assert_eq!(launch_step_budget(&t), Duration::from_millis(39_450));
        assert_eq!(
            result_deadline(&t),
            launch_step_budget(&t) + CGROUP_PREPARE_ALLOWANCE + AUDIT_PROBE_ALLOWANCE
        );
    }

    /// REPAIR-5: 既定の内部上限は 56.9s で、CLI の受信期限はそれより厳密に長い。
    #[test]
    fn repair5_result_deadline_default_is_56_9s() {
        let t = StartTimeouts::default();
        assert_eq!(result_deadline(&t), Duration::from_millis(56_900));
        assert_eq!(cli_receive_deadline(&t), Duration::from_millis(58_900));
        assert!(cli_receive_deadline(&t) > result_deadline(&t));
    }
}

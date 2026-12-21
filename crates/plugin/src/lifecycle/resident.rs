//! plugin プロセスの常駐モード（PLUG-7・TASK-110.2）。
//!
//! plugin を 1 回だけ起動し、確立した接続を保持したまま複数の要求を順次処理する。呼び出し元は core の
//! `plugin_backend`（依存方向は `core -> plugin`）。検証済みの起動対象（fd）を持つ起動仕様
//! [`PluginLaunchSpec`]（都度起動と共用。モード選択は `mode`・TASK-110.3）を受け取る。
//!
//! - 接続: spawn 1 回 -> accept 1 回 -> listener を即 drop（socket を unlink）-> 保持した [`UdsStream`] 上で順次往復する。
//!   接続後は socket が残らず同一 UID の別プロセスが割り込める入口を作らない（PLUG-12）。応答者は spawn
//!   した子の pid に限定し、応答は untrusted。[`ResidentPlugin::call`] は `&mut self` で同時に 1 往復しか走らない。
//! - 異常終了（REPAIR-5）: 往復前の終了確認と、往復失敗後の短い猶予（[`RESIDENT_EXIT_DETECT_TIMEOUT`]）つき確認で、
//!   子の終了を `Unavailable` に読み替える（メッセージは終了コードの数値のみ。終了コード 0
//!   の自発終了も同様）。
//! - 失敗した接続は再利用しない。往復失敗で接続を閉じ、子を kill・回収してセッションを終了状態にし、
//!   以後の `call` は I/O せず `FailedPrecondition`。回収を確認できなければ `Internal`（pid つき。
//!   その子は以後回収しない）。回収できたがグループを停止できなければ元のエラーの code を保ち
//!   `process group could not be killed`（pid なし）を付記し、状態は [`ResidentState::GroupKillFailed`]。
//! - 子の環境は `env_clear()` 後に [`PLUGIN_SOCKET_ENV`] と `with_env` の組のみ。stderr は 1
//!   本のスレッドが上限つきで収集し（untrusted）、[`ResidentPlugin::shutdown`]（失敗時も [`ResidentShutdownError`]）
//!   の結果でのみ返す。
//! - 親の強制終了: Linux は `PR_SET_PDEATHSIG`（SIGKILL）を設定する。発火条件は子を fork
//!   したスレッドの終了のため、**[`ResidentPlugin::start`] を呼んだスレッドが終了すると plugin は SIGKILL される**。
//!   セッションより長く生きるスレッドから起動すること（PLUG-7・REPAIR-5・CORE-1）。
//! - 未実装（REPAIR-3）: 別プロセス起動をまたぐ外部管理の常駐 plugin への再接続（attach。TASK-109 と proxy
//!   側の責務）。信頼性検証（TASK-122・PLUG-11）は core 側で、本 API は検証済みの [`super::PluginLaunchTarget`]
//!   を受け取るだけ。

use super::{
    ChildGuard, PLUGIN_EXIT_TIMEOUT, PLUGIN_STDERR_DRAIN_TIMEOUT, PluginLaunchSpec, PluginStderr,
    PluginTermination, Reap, StderrCapture, classify_reaped, group_kill_failed_error,
    launch_spawn_error, plugin_command, rpc_timeout, spawn_registered, stderr_channel,
    stderr_prepare_error, unreaped_error, with_group_kill_failure,
};
use crate::error::{PluginError, PluginErrorCode};
use crate::frame::Frame;
use crate::signal_forward::{PLUGIN_REGISTRY, Registry};
use crate::transport::{RpcTimeout, UDS_RPC_TIMEOUT_MAX, UdsListener, UdsStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// [`ResidentStartTimeout`] の既定値（10 秒）。
pub const RESIDENT_START_TIMEOUT_DEFAULT: Duration = Duration::from_secs(10);

/// [`ResidentStartTimeout`] の上限（10 秒。残り時間を常に `RpcTimeout` へ変換できる値にする）。
pub const RESIDENT_START_TIMEOUT_MAX: Duration = Duration::from_secs(10);

const _: () = assert!(RESIDENT_START_TIMEOUT_MAX.as_nanos() <= UDS_RPC_TIMEOUT_MAX.as_nanos());

/// 往復の失敗後に、子の終了を確認するために待つ猶予（I/O エラーと終了の観測順の競合を吸収する）。
pub const RESIDENT_EXIT_DETECT_TIMEOUT: Duration = Duration::from_millis(200);

/// 終了確認のポーリング間隔。
const EXIT_POLL: Duration = Duration::from_millis(5);

/// spawn から接続確立までの合計期限（REPAIR-5）。0 と [`RESIDENT_START_TIMEOUT_MAX`] 超は構築できない。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResidentStartTimeout(Duration);

impl ResidentStartTimeout {
    /// 0 または [`RESIDENT_START_TIMEOUT_MAX`] 超は `InvalidArgument`。
    pub fn new(timeout: Duration) -> Result<Self, PluginError> {
        if timeout.is_zero() || timeout > RESIDENT_START_TIMEOUT_MAX {
            return Err(PluginError::new(
                PluginErrorCode::InvalidArgument,
                "resident start timeout must be non-zero and within the maximum",
            ));
        }
        Ok(Self(timeout))
    }

    /// 保持している期間を返す。
    pub fn as_duration(&self) -> Duration {
        self.0
    }
}

impl Default for ResidentStartTimeout {
    /// [`RESIDENT_START_TIMEOUT_DEFAULT`]（10 秒）。
    fn default() -> Self {
        Self(RESIDENT_START_TIMEOUT_DEFAULT)
    }
}

impl TryFrom<Duration> for ResidentStartTimeout {
    type Error = PluginError;

    fn try_from(timeout: Duration) -> Result<Self, Self::Error> {
        Self::new(timeout)
    }
}

/// 常駐セッションの状態。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResidentState {
    /// 子が稼働中で、接続を保持している。
    Running,
    /// 子が自発的に終了し、回収済み。`code` はシグナル終了などで取得できない場合 `None`。
    /// 他所で回収され終了状態が不明な場合（`code: None`）を含む。
    Exited { code: Option<i32> },
    /// 往復の失敗等でこちらが強制終了し、回収まで確認した。
    Killed,
    /// 強制終了を試みたが回収を確認できなかった（孤児の可能性。pid はエラーで報告済み）。
    Unreaped,
    /// 直接の子は回収済み（pid は解放済みで報告しない）だが、子のプロセスグループ宛ての kill が失敗し、
    /// 孫プロセスの停止を保証できない（#1311・PLUG-7・REPAIR-5）。未回収の子（[`Self::Unreaped`]）とは
    /// 別の状態で、[`ResidentPlugin::shutdown`] も後始末の失敗（`Internal`）を返す。
    GroupKillFailed,
}

/// [`ResidentPlugin::shutdown`] の結果。
#[derive(Debug)]
#[non_exhaustive]
pub struct ResidentShutdown {
    termination: PluginTermination,
    stderr: PluginStderr,
}

impl ResidentShutdown {
    /// 子プロセスの終了状況。
    pub fn termination(&self) -> PluginTermination {
        self.termination
    }

    /// セッション全期間に plugin が stderr へ書いた内容（untrusted・上限つき）。
    pub fn stderr(&self) -> &PluginStderr {
        &self.stderr
    }
}

/// [`ResidentPlugin::shutdown`] の失敗結果。エラーと、失敗経路でも回収した stderr を併せ持つ。
///
/// plugin がクラッシュした場合の診断情報を失わないため、[`ResidentShutdown`] と同じ stderr を載せる。
#[derive(Debug)]
#[non_exhaustive]
pub struct ResidentShutdownError {
    error: PluginError,
    termination: PluginTermination,
    stderr: PluginStderr,
}

impl ResidentShutdownError {
    /// 失敗の構造化エラー。
    pub fn error(&self) -> &PluginError {
        &self.error
    }

    /// セッション全期間に plugin が stderr へ書いた内容（untrusted・上限つき）。
    pub fn stderr(&self) -> &PluginStderr {
        &self.stderr
    }

    /// 失敗と判定した子の終了状況（非 0 の終了・未回収など。診断用）。
    pub fn termination(&self) -> PluginTermination {
        self.termination
    }

    /// 構造化エラーだけを取り出す（stderr は捨てる）。
    pub fn into_error(self) -> PluginError {
        self.error
    }
}

/// 1 回の [`ResidentPlugin::call_observed`] の観測記録（成功 / 失敗とレイテンシ。REPAIR-4）。
///
/// 呼び出し側（core の plugin proxy 等）が集計する。stderr は毎回複製しないため載せない
/// （[`ResidentShutdown::stderr`]、失敗時は [`ResidentShutdownError::stderr`] で受け取る）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResidentCallRecord {
    /// 操作名（固定値 `plugin.resident_call`）。
    pub operation: &'static str,
    /// 成功したか。
    pub success: bool,
    /// 失敗時の機械可読な `code`（ERR-1）。成功時は `None`。
    pub error_code: Option<&'static str>,
    /// 開始から戻るまでの所要時間。
    pub elapsed: Duration,
}

impl ResidentCallRecord {
    /// JSON Lines の 1 行（改行なし）へ符号化する。
    ///
    /// `operation` と `error_code` の扱いは `record_fields_json`（エスケープと長さの上限）。
    pub fn to_json_line(&self) -> String {
        let (op, code, truncated) = record_fields_json(self.operation, self.error_code);
        format!(
            "{{\"op\":\"{}\",\"success\":{},\"error_code\":{},\"elapsed_us\":{}{}}}",
            op,
            self.success,
            code,
            self.elapsed.as_micros(),
            truncated
        )
    }
}

/// 観測記録の `op`・`error_code` 1 つあたりの上限（バイト。エスケープ前）。core の `OP_NAME_MAX_LEN` と同じ値で、
/// 製品の経路の固定名（`plugin.resident_call`・`FAILED_PRECONDITION` 等）は収まる。
pub(super) const RECORD_FIELD_MAX_BYTES: usize = 64;

/// 観測記録（`OneShotRecord`・`PluginCallRecord`・`ResidentCallRecord`）の `op`・`error_code` を JSON の断片へ符号化する
/// （REPAIR-4・SEC-4・ERR-4）。
/// - 前提: 両方とも公開フィールドで、呼び出し側が任意の値を入れうる（untrusted として扱う）
/// - 戻り値: (`op` のエスケープ済み文字列, `error_code` の JSON 値〔引用符つき or `null`〕, 末尾に足す断片)。
///   どちらかを [`RECORD_FIELD_MAX_BYTES`] で UTF-8 の文字の境目まで切り詰めたときだけ、断片は `,"truncated":true`
///   （`PeerAuthRejection::to_json_line` と同じキー）で、それ以外は空
/// - 型で拒まないのは、観測記録を黙って捨てないためと、公開フィールドの型を変えずに済むため
pub(super) fn record_fields_json(
    operation: &str,
    error_code: Option<&str>,
) -> (String, String, &'static str) {
    let (op, op_cut) = bounded_escape(operation);
    let (code, code_cut) = match error_code {
        Some(c) => {
            let (e, cut) = bounded_escape(c);
            (format!("\"{e}\""), cut)
        }
        None => ("null".to_string(), false),
    };
    let tail = if op_cut || code_cut {
        ",\"truncated\":true"
    } else {
        ""
    };
    (op, code, tail)
}

/// `s` を [`RECORD_FIELD_MAX_BYTES`] 以下へ文字の境目で切り詰めてからエスケープする。真偽は切り詰めたか。
fn bounded_escape(s: &str) -> (String, bool) {
    let mut end = s.len().min(RECORD_FIELD_MAX_BYTES);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    // `end` は文字境界のため `get` は常に `Some` だが、panic を避けて空文字へ倒す。
    let shown = s.get(..end).unwrap_or_default();
    (json_escape(shown), end < s.len())
}

/// JSON 文字列リテラルの内側へ埋め込める形にエスケープする（RFC 8259 §7）。
///
/// `"`・`\`・U+0000〜U+001F をエスケープし、それ以外（非 ASCII を含む）はそのまま出す。
fn json_escape(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// 常駐 plugin プロセスとの接続を保持するセッション（PLUG-7）。
///
/// [`Self::start`] で起動し、[`Self::call`] で要求を順次処理し、[`Self::shutdown`] で終了させる。
/// 破棄（panic 等を含む）時も、子の kill・回収と stderr 読み取りスレッドの停止を行う。
pub struct ResidentPlugin {
    // 破棄時は接続（子への EOF）、子の回収、stderr 収集の順に後始末する。
    stream: Option<UdsStream>,
    guard: ChildGuard,
    capture: Option<StderrCapture>,
    state: ResidentState,
}

impl std::fmt::Debug for ResidentPlugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResidentPlugin")
            .field("pid", &self.guard.pid())
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

fn start_timeout_error() -> PluginError {
    PluginError::new(PluginErrorCode::Timeout, "resident plugin start timed out")
}

fn call_timeout_error() -> PluginError {
    PluginError::new(PluginErrorCode::Timeout, "resident plugin call timed out")
}

fn remaining_or(deadline: Instant, err: fn() -> PluginError) -> Result<Duration, PluginError> {
    match deadline.checked_duration_since(Instant::now()) {
        Some(d) if !d.is_zero() => Ok(d),
        _ => Err(err()),
    }
}

/// 子の生存確認（`try_wait`）自体が失敗したことを表す `Unavailable`（OS のエラー文字列は含めない）。
fn status_check_error() -> PluginError {
    PluginError::new(
        PluginErrorCode::Unavailable,
        "failed to check resident plugin process status",
    )
}

/// 子の終了を表す `Unavailable`。値は自プロセスが回収で得た終了コードの数値のみ。
fn exited_error(code: Option<i32>) -> PluginError {
    let message = match code {
        Some(c) => format!("resident plugin process exited unexpectedly with exit code {c}"),
        None => "resident plugin process exited unexpectedly without an exit code".to_string(),
    };
    PluginError::new(PluginErrorCode::Unavailable, message)
}

impl ResidentPlugin {
    /// plugin を 1 回起動し、接続を確立して保持する（PLUG-7・REPAIR-5）。
    ///
    /// 一意名で listener を bind -> 子を spawn -> 接続を 1 回受け付け -> listener を drop。接続前に子が
    /// 終了した場合は期限を待たず `Unavailable`。失敗経路ではいずれも子を kill・回収してから返し、
    /// 回収を確認できない場合は `Internal`（pid つき）を返す。非 unix では bind が `Unimplemented` を
    /// 返し、子は spawn されない。
    ///
    /// スレッド寿命の契約（Linux。#1514・PLUG-7）: plugin は本関数を呼んだスレッドの終了で SIGKILL される
    /// （`PR_SET_PDEATHSIG` の発火条件）。セッションより長く生きるスレッドから呼ぶこと。
    ///
    /// `audit` は受付で拒否した接続（UID・pid の不一致・取得失敗）の監査イベントの受け手で、拒否 1 件に
    /// つき 1 回、同期で呼ばれる（PLUG-12・SEC-4・TASK-124.5）。必須で、既定の出力先は無い（出力・永続化は
    /// 呼び出し側の責務。`crate::audit` のモジュール doc）。
    /// 別 UID・別 pid の接続は切断して子の接続を待ち続けるが、その拒否が合算で
    /// [`crate::transport::UDS_ACCEPT_PEER_REJECTION_LIMIT`] 件を超えると `PermissionDenied` で失敗する
    /// （UID・pid の取得失敗は即エラー。#1861）。peer 認証による拒否かどうかは、返るエラーのコードでなく
    /// `audit` に渡る `PeerAuthRejectReason` で判別する。
    /// 接続の確立後（`call` 系）は peer 認証を行わないため、受け手は起動時にのみ使う。
    pub fn start(
        plugin: &PluginLaunchSpec,
        timeout: ResidentStartTimeout,
        audit: &mut dyn crate::audit::PeerAuthObserver,
    ) -> Result<Self, PluginError> {
        Self::start_in(plugin, timeout, audit, &PLUGIN_REGISTRY)
    }

    /// [`Self::start`] の本体。シグナル転送の登録表を引数に取る（テストが局所の表を渡すため）。
    pub(crate) fn start_in(
        plugin: &PluginLaunchSpec,
        timeout: ResidentStartTimeout,
        audit: &mut dyn crate::audit::PeerAuthObserver,
        registry: &'static Registry,
    ) -> Result<Self, PluginError> {
        static SEQ: AtomicU64 = AtomicU64::new(0);

        let deadline = Instant::now()
            .checked_add(timeout.as_duration())
            .ok_or_else(start_timeout_error)?;
        let name = format!(
            "resident-{}-{}.sock",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let listener = UdsListener::bind_before(&plugin.socket_dir.join(name), deadline)?;

        let (child_stderr, reader) = stderr_channel(deadline).map_err(|e| {
            stderr_prepare_error(
                &e,
                "failed to prepare capturing plugin stderr",
                start_timeout_error,
            )
        })?;
        // `Command` はこのブロックの終わりで drop され、親側に書き込み端は残らない。
        let mut guard = {
            // spawn 前の失敗なので子は存在しない。
            let mut cmd = plugin_command(plugin, listener.path(), child_stderr)?;
            spawn_registered(&mut cmd, registry, deadline).map_err(launch_spawn_error)?
        };

        // 接続待ちより前に読み取りを始める（子が接続前に大量に書いても詰まらせない）。
        let capture = match StderrCapture::attach(reader, deadline) {
            Ok(c) => c,
            Err(e) => {
                drop(listener);
                return Err(reap_after_failure(
                    &mut guard,
                    stderr_prepare_error(
                        &e,
                        "failed to start capturing plugin stderr",
                        start_timeout_error,
                    ),
                ));
            }
        };

        let connected = (|| -> Result<UdsStream, PluginError> {
            let child_pid = guard.pid().ok_or_else(|| {
                PluginError::new(
                    PluginErrorCode::Internal,
                    "plugin process handle is missing",
                )
            })?;
            let left = remaining_or(deadline, start_timeout_error)?;
            // 応答者は spawn した子の pid に限定し、接続前の早期終了は期限を待たず検知する。
            let mut check_child = || match guard.try_wait() {
                Ok(None) => None,
                Ok(Some(_)) | Err(_) => Some(PluginError::new(
                    PluginErrorCode::Unavailable,
                    "plugin exited before connecting",
                )),
            };
            listener.accept_peer_pid(left, child_pid, &mut check_child, audit)
        })();
        // 接続後は入口を残さない（socket を unlink する）。
        drop(listener);
        match connected {
            Ok(stream) => Ok(Self {
                stream: Some(stream),
                guard,
                capture: Some(capture),
                state: ResidentState::Running,
            }),
            Err(e) => Err(reap_after_failure(&mut guard, e)),
        }
    }

    /// 子の pid（回収後は `None`）。
    pub fn pid(&self) -> Option<u32> {
        self.guard.pid()
    }

    /// セッションの現在状態（最後に観測した時点のもの）。
    pub fn state(&self) -> ResidentState {
        self.state
    }

    /// 要求を 1 往復する（送信と受信を合わせて `timeout` の合計期限）。
    ///
    /// 応答（untrusted）は解釈せず [`Frame`] のまま返す。セッションが `Running` でなければ I/O せず
    /// `FailedPrecondition`。子の終了を検知した場合は `Unavailable`（モジュール冒頭の契約）。失敗した
    /// 呼び出しの後は接続を再利用せず、セッションは終了状態になる。
    pub fn call(&mut self, request: &Frame, timeout: RpcTimeout) -> Result<Frame, PluginError> {
        if self.state != ResidentState::Running {
            return Err(not_running_error());
        }
        // 往復の前に、呼び出し間で自発終了していないかを確認する。
        match self.guard.try_wait() {
            Ok(None) => {}
            Ok(Some(status)) => {
                self.guard.release_reaped();
                self.stream = None;
                let code = status.code();
                // 自発終了の観測後のグループ送信が失敗した（#1604）。元の `Unavailable` を保ち、孫が残り得ることを付記する。
                if self.guard.group_kill_failed_after_exit {
                    self.state = ResidentState::GroupKillFailed;
                    return Err(with_group_kill_failure(exited_error(code), "plugin exit"));
                }
                self.state = ResidentState::Exited { code };
                return Err(exited_error(code));
            }
            // 生存を確認できないまま通信しない。確認エラーもセッション失敗として接続を閉じ、
            // 子を kill・回収した結果を含む構造化エラーを返す。
            Err(_) => return Err(self.fail_session(status_check_error())),
        }
        let Some(deadline) = Instant::now().checked_add(timeout.as_duration()) else {
            return Err(call_timeout_error());
        };
        let Some(stream) = self.stream.as_mut() else {
            return Err(not_running_error());
        };
        let exchange = (|| -> Result<Frame, PluginError> {
            stream.write_frame(
                request,
                rpc_timeout(remaining_or(deadline, call_timeout_error)?)?,
            )?;
            stream.read_frame(rpc_timeout(remaining_or(deadline, call_timeout_error)?)?)
        })();
        match exchange {
            Ok(response) => Ok(response),
            Err(e) => Err(self.fail_session(e)),
        }
    }

    /// [`Self::call`] と同じ処理を行い、終了時に 1 件の [`ResidentCallRecord`] を `observer` へ渡す
    /// （REPAIR-4）。成功・失敗のどの経路でも 1 回だけ、呼び出しスレッド上で同期的に呼ばれる。
    pub fn call_observed(
        &mut self,
        request: &Frame,
        timeout: RpcTimeout,
        observer: &mut dyn FnMut(&ResidentCallRecord),
    ) -> Result<Frame, PluginError> {
        let start = Instant::now();
        let result = self.call(request, timeout);
        observer(&ResidentCallRecord {
            operation: "plugin.resident_call",
            success: result.is_ok(),
            error_code: result.as_ref().err().map(|e| e.code().as_str()),
            elapsed: start.elapsed(),
        });
        result
    }

    /// 往復の失敗後処理。接続を閉じ、子の終了を短い猶予つきで確認し、終了していれば `Unavailable` へ
    /// 読み替える。終了していなければ元のエラーを保ち、子を kill・回収する。
    fn fail_session(&mut self, original: PluginError) -> PluginError {
        self.stream = None;
        let start = Instant::now();
        loop {
            match self.guard.try_wait() {
                Ok(Some(status)) => {
                    self.guard.release_reaped();
                    let code = status.code();
                    // 自発終了の観測後のグループ送信が失敗した（#1604）。孫が残り得ることを付記する。
                    if self.guard.group_kill_failed_after_exit {
                        self.state = ResidentState::GroupKillFailed;
                        let error = if code == Some(0) {
                            original
                        } else {
                            exited_error(code)
                        };
                        return with_group_kill_failure(error, "a failed call");
                    }
                    self.state = ResidentState::Exited { code };
                    // 終了コード 0 の後始末（EOF を受けた正常終了）は通信失敗の原因ではないため、
                    // 元のエラーを保つ。異常終了（非ゼロ・取得不能）のときだけ読み替える。
                    return if code == Some(0) {
                        original
                    } else {
                        exited_error(code)
                    };
                }
                Ok(None) => {}
                Err(_) => break,
            }
            if start.elapsed() >= RESIDENT_EXIT_DETECT_TIMEOUT {
                break;
            }
            std::thread::sleep(EXIT_POLL);
        }
        match self.guard.kill_and_reap() {
            Reap::Reaped(status) => match classify_reaped(status) {
                PluginTermination::Exited { code } => {
                    self.state = ResidentState::Exited { code };
                    if code == Some(0) {
                        original
                    } else {
                        exited_error(code)
                    }
                }
                _ => {
                    self.state = ResidentState::Killed;
                    original
                }
            },
            Reap::AlreadyReaped => {
                self.state = ResidentState::Killed;
                original
            }
            // 直接の子は回収済み（pid は解放済みで報告しない）だが、孫の停止を保証できない。
            // 元のエラーの code を保ち、孫が残り得ることを付記する。状態は未回収の子（`Unreaped`）と区別して
            // `GroupKillFailed` にし、shutdown でも同じ種類の失敗を報告する（#1311・PLUG-7・REPAIR-5）。
            Reap::GroupKillFailed => {
                self.state = ResidentState::GroupKillFailed;
                with_group_kill_failure(original, "a failed call")
            }
            // 他所で回収された（ECHILD 等。#1513）。終了状態が失われたため終了コード不明の終了として扱う。
            Reap::Lost => {
                self.state = ResidentState::Exited { code: None };
                exited_error(None)
            }
            Reap::Unreaped => {
                self.state = ResidentState::Unreaped;
                unreaped_error(&mut self.guard, "a failed call")
            }
        }
    }

    /// 稼働中の子を待たずに kill・回収し、以後の往復を断る（[`PluginSession::abort`] の本体）。
    ///
    /// 稼働中でなければ何もしない。終了状況と stderr は [`Self::shutdown`] が返す（stderr の読み切りもそこで待つ）。
    ///
    /// [`PluginSession::abort`]: super::PluginSession::abort
    pub(crate) fn abort(&mut self) {
        if self.state != ResidentState::Running {
            return;
        }
        self.stream = None;
        self.state = match self.guard.kill_and_reap() {
            Reap::Reaped(status) => match classify_reaped(status) {
                PluginTermination::Exited { code } => ResidentState::Exited { code },
                _ => ResidentState::Killed,
            },
            Reap::AlreadyReaped => ResidentState::Killed,
            Reap::GroupKillFailed => ResidentState::GroupKillFailed,
            Reap::Lost => ResidentState::Exited { code: None },
            Reap::Unreaped => ResidentState::Unreaped,
        };
    }

    /// セッションを終了させる。接続を閉じて EOF を見せ、[`PLUGIN_EXIT_TIMEOUT`] まで自発終了を待ち、
    /// 超過で強制終了・回収する。既に終了済みのセッションでは、その終了状況をそのまま使う。
    ///
    /// 自発終了が非ゼロ・取得不能なら `Unavailable`、回収を確認できなければ `Internal`（pid つき）、子は
    /// 回収できたがプロセスグループを停止できなければ `Internal`（pid なし。未回収とは別のメッセージ）を
    /// [`ResidentShutdownError`] で返す。いずれの経路でも、エラーを返す前に stderr の収集結果を
    /// 期限つき（[`PLUGIN_STDERR_DRAIN_TIMEOUT`]）で受け取って読み取りスレッドの停止を確認し、
    /// 診断情報（クラッシュ時の plugin の stderr 等）を [`ResidentShutdownError::stderr`] で渡す。
    pub fn shutdown(mut self) -> Result<ResidentShutdown, ResidentShutdownError> {
        self.stream = None;
        let termination = match self.state {
            ResidentState::Running => self.guard.wait_or_kill(PLUGIN_EXIT_TIMEOUT),
            ResidentState::Exited { code } => PluginTermination::Exited { code },
            ResidentState::Killed => PluginTermination::Killed,
            ResidentState::Unreaped => PluginTermination::Unreaped,
            ResidentState::GroupKillFailed => PluginTermination::GroupKillFailed,
        };
        // 失敗の判定を先に済ませ（報告済みの印は `unreaped_error` が付ける）、stderr は必ず回収する。
        let failure = if termination == PluginTermination::Unreaped {
            self.state = ResidentState::Unreaped;
            Some(unreaped_error(&mut self.guard, "shutdown"))
        } else if termination == PluginTermination::GroupKillFailed {
            // 直接の子は回収済みのため未回収としては報告しない（pid も報告済みの印も付けない）。
            self.state = ResidentState::GroupKillFailed;
            Some(group_kill_failed_error("shutdown"))
        } else if let PluginTermination::Exited { code } = termination
            && code != Some(0)
        {
            // 最終応答後の異常終了（非ゼロ・取得不能）を成功として返さない（PLUG-7）。
            self.state = ResidentState::Exited { code };
            Some(exited_error(code))
        } else {
            None
        };
        let stderr = match self.capture.take() {
            Some(capture) => capture.finish(PLUGIN_STDERR_DRAIN_TIMEOUT),
            None => PluginStderr::empty(),
        };
        match failure {
            Some(error) => Err(ResidentShutdownError {
                error,
                termination,
                stderr,
            }),
            None => Ok(ResidentShutdown {
                termination,
                stderr,
            }),
        }
    }
}

fn not_running_error() -> PluginError {
    PluginError::new(
        PluginErrorCode::FailedPrecondition,
        "resident plugin session is not running",
    )
}

/// 起動失敗経路で子を kill・回収する。回収を確認できなければ元のエラーに代えて `Internal`。
/// プロセスグループの停止失敗は元のエラーの code を保って付記する（`super::reap_after_failure` と同じ。
/// macOS のゾンビだけのグループの `EPERM` もその doc を参照）。
fn reap_after_failure(guard: &mut ChildGuard, error: PluginError) -> PluginError {
    match guard.kill_and_reap() {
        // 他所で回収された（`Lost`。#1513）子は自プロセスの子として残っていないため、元のエラーを返す。
        Reap::Reaped(_) | Reap::AlreadyReaped | Reap::Lost => error,
        Reap::GroupKillFailed => with_group_kill_failure(error, "a failed start"),
        Reap::Unreaped => unreaped_error(guard, "a failed start"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PLUG-7: 起動期限は 0 と上限超過を拒否する。
    #[test]
    fn plug7_resident_start_timeout_rejects_zero_and_over_max() {
        for d in [
            Duration::ZERO,
            RESIDENT_START_TIMEOUT_MAX + Duration::from_millis(1),
        ] {
            let e = ResidentStartTimeout::new(d).unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::InvalidArgument);
        }
        assert_eq!(
            ResidentStartTimeout::default().as_duration(),
            Duration::from_secs(10)
        );
        assert!(ResidentStartTimeout::try_from(RESIDENT_START_TIMEOUT_MAX).is_ok());
    }

    /// REPAIR-4: 観測記録の JSON Lines は固定形式（具体文字列で照合）。
    #[test]
    fn repair4_resident_record_json_line_is_stable() {
        let rec = ResidentCallRecord {
            operation: "plugin.resident_call",
            success: false,
            error_code: Some("UNAVAILABLE"),
            elapsed: Duration::from_micros(2500),
        };
        assert_eq!(
            rec.to_json_line(),
            "{\"op\":\"plugin.resident_call\",\"success\":false,\
             \"error_code\":\"UNAVAILABLE\",\"elapsed_us\":2500}"
        );
        let ok = ResidentCallRecord {
            error_code: None,
            success: true,
            ..rec
        };
        assert_eq!(
            ok.to_json_line(),
            "{\"op\":\"plugin.resident_call\",\"success\":true,\
             \"error_code\":null,\"elapsed_us\":2500}"
        );
    }

    /// REPAIR-4: 引用符・バックスラッシュ・改行・制御文字を含む値でも単一行の妥当な JSON になる。
    #[test]
    fn repair4_resident_record_json_line_escapes_fields() {
        let rec = ResidentCallRecord {
            operation: "a\"b\\c\nd\te\u{1}",
            success: false,
            error_code: Some("X\"\r\ny"),
            elapsed: Duration::from_micros(1),
        };
        let line = rec.to_json_line();
        assert!(!line.contains('\n') && !line.contains('\r'));
        assert_eq!(
            line,
            "{\"op\":\"a\\\"b\\\\c\\nd\\te\\u0001\",\"success\":false,\
             \"error_code\":\"X\\\"\\r\\ny\",\"elapsed_us\":1}"
        );
    }

    /// 3 つの観測記録の `to_json_line` を同じ `op`・`error_code` で作る（#5695 の試験用）。
    fn all_record_lines(op: &'static str, code: &'static str) -> [String; 3] {
        let elapsed = Duration::from_micros(7);
        [
            crate::lifecycle::OneShotRecord {
                operation: op,
                success: false,
                error_code: Some(code),
                elapsed,
                stderr: PluginStderr::empty(),
            }
            .to_json_line(),
            crate::lifecycle::PluginCallRecord {
                mode: crate::lifecycle::PluginModeKind::OneShot,
                operation: op,
                success: false,
                error_code: Some(code),
                elapsed,
                stderr: None,
            }
            .to_json_line(),
            ResidentCallRecord {
                operation: op,
                success: false,
                error_code: Some(code),
                elapsed,
            }
            .to_json_line(),
        ]
    }

    /// REPAIR-4・ERR-4: 3 つの観測記録とも、エスケープが要る `op`・`error_code` で 1 行の正しい JSON になり、
    /// 値は元のまま読み戻せる（上限以下では `truncated` を付けない）。
    #[test]
    fn err4_all_record_lines_escape_op_and_error_code() {
        let op = "a\"b\\c\nd\te\u{1}";
        let code = "X\"}\n{\"op\":\"forged\"";
        for line in all_record_lines(op, code) {
            assert!(!line.contains('\n') && !line.contains('\r'), "{line}");
            let v: serde_json::Value = serde_json::from_str(&line).expect(&line);
            assert_eq!(v["op"], op, "{line}");
            assert_eq!(v["error_code"], code, "{line}");
            assert!(v.get("truncated").is_none(), "{line}");
        }
    }

    /// SEC-4・ERR-4: 上限を超える `op`・`error_code` は文字の境目で [`RECORD_FIELD_MAX_BYTES`] 以下へ切り詰め、
    /// `"truncated":true` を付けた 1 行の正しい JSON にする（多バイト文字が境目をまたぐ値で照合）。
    #[test]
    fn err4_all_record_lines_bound_oversized_op_and_error_code() {
        // 63 バイトの ASCII の後に 3 バイトの文字が続くため、64 バイトでは切れず 63 バイトで止まる。
        let op: &'static str =
            Box::leak(format!("{}あ{}", "o".repeat(63), "o".repeat(4096)).into_boxed_str());
        let code: &'static str = Box::leak(format!("\"{}", "c".repeat(4096)).into_boxed_str());
        for line in all_record_lines(op, code) {
            assert!(line.len() < 1024, "{line}");
            assert!(!line.contains('\n'), "{line}");
            let v: serde_json::Value = serde_json::from_str(&line).expect(&line);
            assert_eq!(v["op"], "o".repeat(63), "{line}");
            assert_eq!(v["error_code"], format!("\"{}", "c".repeat(63)), "{line}");
            assert_eq!(v["truncated"], true, "{line}");
        }
        // 上限ちょうどは切り詰めない。
        let exact: &'static str = Box::leak("e".repeat(RECORD_FIELD_MAX_BYTES).into_boxed_str());
        for line in all_record_lines(exact, "UNAVAILABLE") {
            let v: serde_json::Value = serde_json::from_str(&line).expect(&line);
            assert_eq!(v["op"], exact, "{line}");
            assert!(v.get("truncated").is_none(), "{line}");
        }
    }

    /// PLUG-7: 異常終了のエラーは数値のみを含む構造化エラー。
    #[test]
    fn plug7_resident_exited_error_reports_code_only() {
        let e = exited_error(Some(3));
        assert_eq!(e.code(), PluginErrorCode::Unavailable);
        assert_eq!(
            e.message(),
            "resident plugin process exited unexpectedly with exit code 3"
        );
        assert_eq!(
            exited_error(None).message(),
            "resident plugin process exited unexpectedly without an exit code"
        );
    }

    /// #1311・PLUG-7・REPAIR-5: グループ停止に失敗したセッションの shutdown は、回収済みの子を
    /// 「回収できなかった」と報告せず、グループ停止の失敗として報告する（pid を含めない）。
    #[test]
    fn plug7_resident_shutdown_reports_group_kill_failure_not_unreaped() {
        // 子は回収済みで手放した状態（`fail_session` が `Reap::GroupKillFailed` を受けた後と同じ）。
        let session = ResidentPlugin {
            stream: None,
            guard: ChildGuard {
                child: None,
                reported_unreaped: false,
                leader_reaped: true,
                lost: false,
                slot: None,
                group_kill_failed_after_exit: false,
            },
            capture: None,
            state: ResidentState::GroupKillFailed,
        };
        assert_eq!(session.pid(), None);
        let failure = session.shutdown().unwrap_err();
        assert_eq!(failure.error().code(), PluginErrorCode::Internal);
        assert_eq!(
            failure.error().message(),
            "plugin process group could not be killed after shutdown; \
             the direct child was reaped but descendant processes may remain"
        );
        assert_eq!(failure.termination(), PluginTermination::GroupKillFailed);
        assert_eq!(failure.stderr(), &PluginStderr::empty());
    }

    /// PLUG-7・REPAIR-5: 未回収（`Unreaped`）状態のセッションの shutdown は、未回収として報告する
    /// （グループ停止の失敗と取り違えない）。
    #[test]
    fn plug7_resident_shutdown_keeps_unreaped_report_distinct() {
        let session = ResidentPlugin {
            stream: None,
            guard: ChildGuard {
                child: None,
                reported_unreaped: false,
                leader_reaped: true,
                lost: false,
                slot: None,
                group_kill_failed_after_exit: false,
            },
            capture: None,
            state: ResidentState::Unreaped,
        };
        let failure = session.shutdown().unwrap_err();
        assert_eq!(failure.error().code(), PluginErrorCode::Internal);
        assert_eq!(
            failure.error().message(),
            "plugin process could not be reaped after shutdown"
        );
        assert_eq!(failure.termination(), PluginTermination::Unreaped);
    }

    /// PLUG-7: socket ディレクトリが無ければ bind で失敗し、子は spawn されない（プログラム不在の
    /// `NotFound` ではなく bind 側のエラーになる）。
    #[test]
    fn plug7_resident_start_reports_bind_failure_without_spawn() {
        let dir = std::env::temp_dir().join("fcos-nonexistent-resident-dir");
        let plugin = PluginLaunchSpec::new(
            super::super::launch_target::current_exe_target(),
            vec![],
            dir,
        )
        .unwrap();
        let e = ResidentPlugin::start(
            &plugin,
            ResidentStartTimeout::default(),
            &mut crate::audit::NoopPeerAuthObserver,
        )
        .unwrap_err();
        assert_ne!(e.message(), "plugin program not found");
    }
}

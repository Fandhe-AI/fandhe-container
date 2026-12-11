//! macOS の VM 保持役（共用 VM を CLI の終了後も生かす常駐プロセス）の骨格（MAC-4・CORE-1・PLUG-12・REPAIR-3・TASK-191・#2278）。
//!
//! 設計の正は `docs/design/macos-shared-vm.md` の「項目 1」と「期限の表」。本モジュールが持つのは
//! 保持役プロセスの骨格だけである。
//! 部品: [`lock`]（`flock` の二重起動拒否・期限つき取得。制約 C4）・[`protocol`]（要求と応答）・
//! [`registry`]（参照数の上限 64 と猶予 30 秒の状態機械）・`server`（peer UID 照合つき UDS の受付ループ [`run`]）・
//! [`client`]（起動役側の `ensure_running`）。
//!
//! # 呼び出し元と未配線の範囲（REPAIR-3）
//! - bin `fandhe-container-vm-keeper`（macOS のみ。[`run_main`]）が入口。CLI・plugin-macos アダプタからの起動の配線は
//!   #2281（と W8 #4705）で行う。
//! - VM は [`VmLifecycle`] の背後にある。本番の実装 [`PluginVm`] は保持役の起動時に plugin-macos を常駐の子として
//!   起動し（core の `open_backend_resident`）、受付の周回ごとに死活を確かめ、猶予後に止める。plugin が落ちたら
//!   保持役は `UNAVAILABLE` で終わり、次の保持役ではそのコンテナが VM 喪失になる。配置と期限は設計文書の「#2281 ②」。
//! - 操作の中継（[`protocol::Request::Relay`]）は受けた要求を常駐の plugin-macos へ 1 往復させて応答を返す。登録簿は
//!   見ない。応答の種類・ID・状態は core の中継が検査し、外れたら plugin との接続を閉じて `INTERNAL` にする。
//!   CLI の切り替え（`DetachedLifecycleUnsupported` の解除）は #2281 ③-3（docs/design/macos-shared-vm.md）。
//! - 上限（64）は失われた VM のコンテナも数え、超過は `RESOURCE_EXHAUSTED`。所属記録と VM 喪失時の `UNAVAILABLE` は
//!   `members`・`protocol`。オプション方式（1 コンテナ = 1 VM）は容量 1 の保持役で、解除で空になると猶予なしに終わる
//!   （[`KeeperConfig::with_capacity`]・#5437）。
//!
//! # 契約
//! - 排他の正はロックの保持者だけ。ロックは保持役自身が取る（承認済みの文言「CLI が取り保持役が継承」からの差分。std の
//!   `Command` は fd を継承させず、継承には `pre_exec` の unsafe が要るため。起動役の流れは `client`）。
//! - 終了の順序は中継のスレッドの join → VM の停止 → socket の削除（listener の drop）→ ロックの解放。VM の停止の失敗は、この順を通した後に
//!   構造化エラーと非 0 の終了コードで返す。
//! - VM の起動（fork する）はスレッドを作る前。回転ログの差し込み（[`install_keeper_log`]）はスレッドを作らず、
//!   sink の専用スレッドは起動後の最初のログで、中継のスレッドは bind の後に作られる。[`run`] は順が崩れていれば
//!   起動しない。
//! - すべての待ちに期限がある。受付は単一スレッドで直列に処理し、同一 UID の遅いクライアントは 1 要求の期限
//!   （[`REQUEST_IO_TIMEOUT`]）まで、応答しない plugin は死活確認の期限（10 秒）まで他を待たせうる（残余）。中継は
//!   専用スレッドが 1 件ずつ実行し、受付を待たせない（待ち行列は [`RELAY_QUEUE_CAP`]。中継の実行中は死活確認を飛ばす）。

mod backend;
pub mod client;
pub mod lock;
pub mod members;
pub mod protocol;
pub mod registry;
mod server;

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use fandhe_container_core::oci_runtime::{LifecycleOp, OciRuntimeError};
use fandhe_container_core::traits::{ErrorCode, TraitError};
use fandhe_container_plugin::{PluginError, PluginErrorCode, RuntimeRequest, RuntimeResponse};

pub use backend::PluginVm;
pub use server::run;

/// 参照数 0 の猶予（#1906 で承認済みの 30 秒）。
pub const KEEPER_IDLE_GRACE: Duration = Duration::from_secs(30);

/// 猶予後の VM の協調停止の期限（#1906 で承認済みの 30 秒）。
pub const VM_STOP_DEADLINE: Duration = Duration::from_secs(30);

/// 1 要求あたりの読み書きの期限（`RpcTimeout` の上限 10 秒以内。REPAIR-5）。
pub const REQUEST_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// 中継の待ち行列の長さ（実行中の 1 件を除く）。満杯なら実行せず `RESOURCE_EXHAUSTED` を返す（REPAIR-5）。
///
/// 1 件は中継の期限（10 秒）まで掛かりうる。起動役の待ちも 10 秒のため、深く積んでも待ちの切れた要求が増えるだけになる。
pub const RELAY_QUEUE_CAP: usize = 4;

/// 保持役の設定。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeeperConfig {
    idle_grace: Duration,
    capacity: usize,
}

impl KeeperConfig {
    /// 猶予を検証して作る。1ms 未満（猶予なし）と [`KEEPER_IDLE_GRACE`] 超（承認値を超える常駐）は `InvalidArgument`。
    pub fn new(idle_grace: Duration) -> Result<Self, TraitError> {
        if idle_grace < Duration::from_millis(1) || idle_grace > KEEPER_IDLE_GRACE {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "vm keeper idle grace must be within 1ms and the approved maximum",
            ));
        }
        Ok(Self {
            idle_grace,
            capacity: registry::MAX_CONTAINERS,
        })
    }

    /// VM に入れるコンテナ数の上限を変える（既定は [`registry::MAX_CONTAINERS`]）。
    ///
    /// - 1: オプション方式（1 コンテナ = 1 VM。MAC-4・#5437）。解除で登録簿が空になると猶予なしに VM を止めて終わる
    /// - エラー: 0 と [`registry::MAX_CONTAINERS`] 超は `InvalidArgument`
    pub fn with_capacity(self, capacity: usize) -> Result<Self, TraitError> {
        if !(1..=registry::MAX_CONTAINERS).contains(&capacity) {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "vm keeper capacity must be within 1 and the approved maximum",
            ));
        }
        Ok(Self { capacity, ..self })
    }

    /// 猶予。
    pub fn idle_grace(&self) -> Duration {
        self.idle_grace
    }

    /// コンテナ数の上限。
    pub fn capacity(&self) -> usize {
        self.capacity
    }
}

impl Default for KeeperConfig {
    /// 承認済みの猶予 [`KEEPER_IDLE_GRACE`] と上限 [`registry::MAX_CONTAINERS`]。
    fn default() -> Self {
        Self {
            idle_grace: KEEPER_IDLE_GRACE,
            capacity: registry::MAX_CONTAINERS,
        }
    }
}

/// [`VmLifecycle::stop`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VmStopOutcome {
    /// VM を停止した。
    Stopped,
    /// 停止する VM が無かった（起動前・喪失で子を回収済み）。
    NoVm,
}

/// 保持役が VM を起動・確認・停止する操作の背後（REPAIR-3）。
///
/// 本番の実装は [`PluginVm`]。試験は呼ばれた回数を記録する偽の実装を使う。`Send` は中継を専用スレッドで
/// 実行するため（呼び出しは保持役の中で直列にされる）。
pub trait VmLifecycle: Send {
    /// VM を起動する。保持役は受付の開始前・スレッドを作る前に 1 回だけ呼ぶ（fork してよい）。
    fn start(&mut self) -> Result<(), TraitError>;

    /// VM が生きていることを確かめる。失敗は VM の喪失として扱われ、保持役は終了する。
    fn check(&mut self) -> Result<(), TraitError>;

    /// VM を `deadline` 以内に協調停止する。エラーは保持役の終了の手順の後に [`run`] のエラーになる（先に起きた致命的な失敗・bind の失敗が優先）。
    fn stop(&mut self, deadline: Duration) -> Result<VmStopOutcome, TraitError>;

    /// 要求 1 件を VM の中の実行役へ渡し、応答を返す（中継。期限は実装が持つ）。
    ///
    /// - エラー: 送った後の失敗は実行の有無が分からない（呼び出し元へそのまま返し、成功に変えない）
    fn relay(&mut self, request: RuntimeRequest) -> Result<RuntimeResponse, TraitError>;
}

/// 保持役が終了した理由と結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeeperExit {
    /// 猶予後の VM の停止の結果。
    pub vm_stop: VmStopOutcome,
}

/// plugin 境界のエラーを監視プロセス側の構造化エラーへ写す（文言は plugin の固定文言。パス・UID を含まない）。
pub(crate) fn from_plugin(e: PluginError) -> TraitError {
    TraitError::new(
        code_from_plugin(e.code()),
        format!("vm keeper transport: {}", e.message()),
    )
}

/// plugin 境界のエラーコードを core のコードへ写す（core に無いコードは `Internal`）。
pub(crate) fn code_from_plugin(code: PluginErrorCode) -> ErrorCode {
    match code {
        PluginErrorCode::InvalidArgument => ErrorCode::InvalidArgument,
        PluginErrorCode::NotFound => ErrorCode::NotFound,
        PluginErrorCode::AlreadyExists => ErrorCode::AlreadyExists,
        PluginErrorCode::FailedPrecondition => ErrorCode::FailedPrecondition,
        PluginErrorCode::Unimplemented => ErrorCode::Unimplemented,
        PluginErrorCode::PermissionDenied => ErrorCode::PermissionDenied,
        PluginErrorCode::Timeout => ErrorCode::Timeout,
        PluginErrorCode::Unavailable => ErrorCode::Unavailable,
        PluginErrorCode::ResourceExhausted => ErrorCode::ResourceExhausted,
        _ => ErrorCode::Internal,
    }
}

/// bin の入口の本体。引数は `--base <絶対パス> [--capacity <1..=64>]`（環境変数・既定パスは使わない。ロックと socket は配下の
/// `fandhe-container` に置く）。成功は終了コード 0、失敗は構造化エラーを回転ログ（差し込む前の失敗は stderr）へ出して非 0
/// （ロックを取れなかった場合は `FAILED_PRECONDITION`。猶予後の VM の停止の失敗も、op `start` の失敗として出す）。
pub fn run_main(args: impl Iterator<Item = OsString>) -> ExitCode {
    // 継承 fd の整理が最初（Linux。macOS の sys は unsafe を持たないため閉じず、stdio の開放だけ確かめる）。
    #[cfg(target_os = "linux")]
    let _ = crate::sys::close_fds_from(3);
    let result = ensure_stdio_open()
        .and_then(|()| parse_args(args))
        .and_then(|(base, config)| {
            let dir =
                fandhe_container_plugin::RuntimeDir::ensure_under(&base).map_err(from_plugin)?;
            // 稼働中の stderr（操作別カウント・レイテンシ）は回転する上限つきログへ向ける（REPAIR-4）。
            // 起動前のログは出さない（起動前の失敗は `run` のエラーとして下で書く）。
            install_keeper_log(dir.path())?;
            let mut vm = PluginVm::new(dir.path());
            run(&config, &base, &mut vm)
        });
    emit_pending_child_cleanup();
    match result {
        Ok(_) => {
            // 終了理由・VM 停止失敗の診断が非同期キューに残ったまま落ちないよう、期限つきで排出を待つ（REPAIR-4・REPAIR-5）。
            let _ = crate::stderr_sink::flush_stderr(Duration::from_secs(1));
            ExitCode::SUCCESS
        }
        Err(e) => {
            let err = OciRuntimeError::from_trait_error(LifecycleOp::Start, e);
            let mut line = Vec::new();
            if err.write_json_line(&mut line).is_ok() {
                // stderr の読み手が止まっていても期限で終わる（REPAIR-5）。
                let _ = crate::stderr_sink::stderr().emit_and_wait(line, Duration::from_secs(1));
            }
            ExitCode::from(err.exit_code().get())
        }
    }
}

/// plugin の子の後始末の失敗（drop 時の kill・回収の失敗）を取り出し、1 件 1 行でログへ出す（待たない。
/// 下の排出の待ちで書かれる。`docs/design/plugin-backend-wiring.md` 4.7）。
fn emit_pending_child_cleanup() {
    let pending = fandhe_container_plugin::take_pending_child_cleanup_failures();
    if pending.is_empty() {
        return;
    }
    let mut lines = Vec::new();
    if pending.write_json_lines(&mut lines).is_ok() {
        let _ = crate::stderr_sink::stderr().emit(lines);
    }
}

/// 保持役の回転ログの名前（`client::KEEPER_LOG_NAME` の起動直後用ファイルとは別名）。
const ROTATING_LOG_ID: &str = "vm-keeper-events";

/// 稼働中の構造化ログを、配置ディレクトリ `dir` 直下の回転ログ（1 MiB × 3 世代）へ向ける。
///
/// - 前提: [`run`] より前・共有の stderr の出口を使う前に 1 回だけ呼ぶ。スレッドは作らない
/// - エラー: 既に差し込み済み・使用済みなら `FAILED_PRECONDITION`。ロック競合で負ける保持役もここで
///   `FAILED_PRECONDITION` になりうる（勝った側が開いている間。意味は同じ）
pub fn install_keeper_log(dir: &std::path::Path) -> Result<(), TraitError> {
    use std::sync::Arc;
    let id = fandhe_container_core::traits::ContainerId::new(ROTATING_LOG_ID)?;
    let config = crate::logs::RotationConfig::new(
        crate::supervisor_log::SUPERVISOR_LOG_FILE_BYTES,
        crate::supervisor_log::SUPERVISOR_LOG_GENERATIONS,
    )?;
    let sink = crate::logs::RotatingFileSink::open(dir, &id, config)?;
    let writer = crate::supervisor_log::SupervisorLogWriter::new(Arc::new(sink));
    crate::stderr_sink::install_stderr_writer(Box::new(writer))
}

/// fd 0〜2 が開いていることを確かめる（閉じていると以後の open が fd 0〜2 を取り、ログ・socket と取り違える）。
fn ensure_stdio_open() -> Result<(), TraitError> {
    for fd in 0..3 {
        if std::fs::metadata(format!("/dev/fd/{fd}")).is_err() {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "the vm keeper requires stdin, stdout and stderr to be open",
            ));
        }
    }
    Ok(())
}

/// `--base <パス>` に続く任意の `--capacity <数>` を読む。順と回数は固定（ほかは `InvalidArgument`）。
fn parse_args(
    mut args: impl Iterator<Item = OsString>,
) -> Result<(PathBuf, KeeperConfig), TraitError> {
    let bad = || {
        TraitError::new(
            ErrorCode::InvalidArgument,
            "usage: fandhe-container-vm-keeper --base <absolute path> [--capacity <n>]",
        )
    };
    let base = match (args.next(), args.next()) {
        (Some(flag), Some(path)) if flag == "--base" => PathBuf::from(path),
        _ => return Err(bad()),
    };
    let config = KeeperConfig::default();
    match (args.next(), args.next(), args.next()) {
        (None, _, _) => Ok((base, config)),
        (Some(flag), Some(n), None) if flag == "--capacity" => {
            let n = n
                .to_str()
                .and_then(|n| n.parse::<usize>().ok())
                .ok_or_else(bad)?;
            Ok((base, config.with_capacity(n)?))
        }
        _ => Err(bad()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac4_config_bounds_idle_grace() {
        assert!(KeeperConfig::new(Duration::ZERO).is_err());
        assert!(KeeperConfig::new(Duration::from_millis(1)).is_ok());
        assert!(KeeperConfig::new(KEEPER_IDLE_GRACE).is_ok());
        assert!(KeeperConfig::new(KEEPER_IDLE_GRACE + Duration::from_millis(1)).is_err());
        assert_eq!(
            KeeperConfig::default().idle_grace(),
            Duration::from_secs(30)
        );
    }

    /// MAC-4・#5437: 既定の上限は 64 のまま。容量は 1〜64 だけを受け、猶予は保つ。
    #[test]
    fn mac4_5437_config_capacity_bounds_and_default() {
        assert_eq!(KeeperConfig::default().capacity(), 64);
        let grace = Duration::from_millis(5);
        let c = KeeperConfig::new(grace).expect("config");
        assert_eq!(c.capacity(), 64);
        let one = c.with_capacity(1).expect("capacity 1");
        assert_eq!((one.capacity(), one.idle_grace()), (1, grace));
        assert_eq!(c.with_capacity(64).expect("64").capacity(), 64);
        for n in [0, 65] {
            let e = c.with_capacity(n).expect_err("out of range");
            assert_eq!(e.code(), ErrorCode::InvalidArgument);
        }
    }

    #[test]
    fn mac4_parse_args_accepts_only_exact_usage() {
        let parse = |a: &[&str]| parse_args(a.iter().map(OsString::from));
        let (base, config) = parse(&["--base", "/x"]).expect("ok");
        assert_eq!(
            (base, config),
            (PathBuf::from("/x"), KeeperConfig::default())
        );
        let (base, config) = parse(&["--base", "/x", "--capacity", "1"]).expect("ok");
        assert_eq!((base, config.capacity()), (PathBuf::from("/x"), 1));
        assert_eq!(config.idle_grace(), KEEPER_IDLE_GRACE);
        for args in [
            vec![],
            vec!["--base"],
            vec!["/x"],
            vec!["--base", "/x", "extra"],
            vec!["--other", "/x"],
            vec!["--capacity", "1", "--base", "/x"],
            vec!["--base", "/x", "--capacity"],
            vec!["--base", "/x", "--capacity", "0"],
            vec!["--base", "/x", "--capacity", "65"],
            vec!["--base", "/x", "--capacity", "x"],
            vec!["--base", "/x", "--capacity", "1", "--capacity", "1"],
        ] {
            let e = parse(&args).expect_err("usage");
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{args:?}");
        }
    }
}

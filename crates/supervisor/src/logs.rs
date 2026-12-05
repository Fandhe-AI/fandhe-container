//! 監視対象プロセスの stdout / stderr を行単位で捕捉する土台（TASK-157.7・#241・SUP-1。関連: CORE-1・D-19・REPAIR-3・REPAIR-5）。
//!
//! [`crate::run::monitor_with_capture`] が、呼び出し側から注入された出力ストリーム（[`OutputStreams`]）を
//! ストリームごとのリーダースレッドで読み、LF 区切りの 1 行ずつを [`LogSink`] へ渡す。
//! 子の出力は非信頼データとして不透明なバイト列のまま扱い、解釈・パス / コマンドへの連結・
//! supervisor 自身のログやエラーメッセージへの混入をしない。
//!
//! # 契約
//! - 行は LF を除いたバイト列で渡す（UTF-8 を仮定しない。CR は除去しない）。EOF 時の LF なし末尾行も 1 行として渡す。
//!   読み取りがエラーで終わった場合、LF にも EOF にも達していない未完了の末尾は sink へ渡さず破棄する
//!   （途中で欠けた内容を正常な行として残さない）。破棄は [`StreamSummary::discarded_lines`] に数える。
//! - 行の内容は `read` の戻りサイズ・チャンク境界の位置に依らず同一（行の分断・結合・欠落なし）。
//!   行単位捕捉は TASK-164.1（#505・SUP-7）で境界跨ぎを機械照合済み。
//! - [`MAX_LINE_BYTES`] を超える行は [`LogSink::append_part`] へ断片（[`LinePart`]）として順に渡す（捨てない。#4580・SUP-7・CRI-2）。
//!   既定実装は従来どおり先頭 [`MAX_LINE_BYTES`] だけを [`LogSink::append`] へ渡し、超過ぶんは捨てて
//!   [`StreamSummary::truncated_lines`] へ数える。メモリは作業バッファ + 先頭断片（最大 [`MAX_LINE_BYTES`]）で有界
//!   （無制限確保の防止。先頭断片は行の終端か破棄で解放する）。
//! - [`LogSink::append`] が失敗したら、そのストリームでは以後 sink を呼ばない（故障した sink へ出力行数ぶんの
//!   失敗処理を繰り返さない）。読み取りは EOF まで続けて破棄する（読みを止めるとパイプが詰まり、コンテナ側の write が
//!   ブロックするため）。失敗コードを [`StreamSummary::error_code`] に、sink へ届かなかった行数（失敗した行を含む）を
//!   [`StreamSummary::discarded_lines`] に残す。
//! - 結果版（[`LogSink::append_part_outcome`]・[`LogSink::flush_outcome`]）の [`SinkOutcome::Unaccepted`] は、
//!   その呼び出しを受理しなかったが捕捉は止めないことを表す。コードを `error_code` に載せ、未受理の断片を含む行を
//!   終端で 1 回だけ `discarded_lines` に数え、以後も sink を呼ぶ（判断は docs/design/log-sink-unaccepted.md）。
//! - [`LogCapture::drain`] は期限付き（REPAIR-5）。期限切れ（孫プロセスがパイプを保持し続ける場合等）では
//!   ブロック中の `Read` を外から中断する汎用手段がないため、リーダースレッドは切り離される。
//!   `drain` は `Err` を返す全経路（期限切れ・溢れる timeout・リーダーの異常終了）で、返る前に捕捉を取り消す。
//!   取消しの要求後に新しい追記は始まらない。EOF は `timeout` いっぱいまで待ち、期限内に届いた EOF は成功として扱う。
//!   期限切れでは実行中の追記の完了を待たずに返る（`drain` は sink が止まっていても `timeout` 以内に返る）。
//!   したがって `drain` が `Err` を返した後に sink へ届き得るのは（期限切れ後の flush を含む。flush は期限内に終わらなければ別スレッドで完了する）、返る時点で実行中だった追記
//!   （ストリームあたり高々 1 件）だけである。完了を待ってから止めたい場合は [`LogCapture::cancel`] を使う
//!   （[`CANCEL_SETTLE_TIMEOUT`] まで待つ）。
//!   リーダーは現在の `read` が戻った時点でスレッドとストリームを解放して終了する。
//! - `read` が戻らない間に残るスレッド数は [`ReaderBudget`]（上限 [`MAX_LIVE_READERS`] 以下）で制限し、超える開始は
//!   `Unavailable` で拒否する（孫プロセスがパイプを保持する場合の無制限なスレッド・ストリーム蓄積の防止。REPAIR-5）。
//!   予算は省略できない: [`OutputStreams`] は [`ReaderBudget`] を渡さないと作れず、既定の予算を暗黙に作る経路は無い。
//!   呼び出し側（supervisor プロセス）は予算を 1 つだけ作り、再起動・再捕捉をまたいで同じものを渡す
//!   （捕捉ごとに作り直すと残存リーダーが数えられない）。
//! - 期限切れで切り離される flush スレッドも同じ [`ReaderBudget`] が計数し（上限 [`MAX_LIVE_FLUSHERS`]）、超える flush は
//!   スレッドを起動せず `Unavailable` で拒否する（戻らない [`LogSink::flush`] でのスレッド・sink 参照の蓄積防止。REPAIR-5）。
//! - ストリームの所有権は捕捉側へ移る。監視の引き継ぎ時に再注入はできない（引き継ぎは #239・TASK-164 で扱う）。
//!   代わりに取っ手（[`LogCapture`]）が捕捉の継続を表す。[`crate::run::monitor_with_capture`] は終端待ちを
//!   しなかった全経路で取っ手を返すので、呼び出し側は [`LogCapture::cancel`] で止めるか、保持して後で
//!   [`LogCapture::drain`] する（取っ手を破棄すると止める手段が無くなる）。
//! - 購読者への出力の tap（#4072・SUP-7・REPAIR-5）: リーダーは sink へ append と flush をした後に、同じ生のチャンクを
//!   [`tap`] の購読者へ複製する（sink 優先・背圧なし・溢れたら切断。契約は [`tap`] のモジュール doc）。
//!   `start` / `start_from` は tap なしで動く。
//! - OS 固有型（fd / HANDLE）は公開せず `Read` のみを受ける（CLI-1）。グローバル状態は持たない（CORE-1・D-19）。
//!
//! # 実装済み（TASK-164.2・#506、TASK-164.3・#507）
//! ファイルへの永続化とローテーション（1MiB × 3 世代等。権限・symlink 検証・ERR-1 形式のエラー込み）は
//! [`rotating::RotatingFileSink`] が担う（SUP-7）。
//!
//! 書き込みバッファとフラッシュ制御（TASK-164.3）: [`LogSink::append`] の `Ok` は「sink が行を受理した」ことを表し、
//! ディスクへの到達は保証しない。リーダーは (a) read のたびに（次の read がブロックしても受理済みの行が滞留しない）
//! と (b) EOF・読み取りエラーでの終了前に [`LogSink::flush`] を呼ぶ（取消し後はリーダーからは呼ばない）。
//! 取消しでは [`LogCapture::cancel`] が実行中の追記の完了後に flush する。まとめ書きは sink 内のバッファが担う。
//! ローテーション境界でのバッファの書き切りと fsync は sink 側の責務
//! （[`rotating::RotatingFileSink`] のモジュール doc 参照）。flush が失敗すると、直前に受理済みの行が記録されて
//! いない可能性があり、その行は [`StreamSummary::lines`] に数えたままで [`StreamSummary::discarded_lines`] には
//! 計上されない（遡って数え直せないため。`error_code` が設定されることで失敗を知らせる）。
//!
//! # 読み出し（#1543・CLI-1・SUP-7）
//! `logs` コマンドの読み出しは [`reader::read_container_log`] が担う。ディレクトリ契約は [`container_log_dir`]
//! （`<state_root>/@container-logs`）、世代の並びは [`rotating`] の名前空間に従う。`--tail` / `--stream` / `--escape` /
//! `--follow` に当たる指定は [`reader::read_container_log_with`] が受ける（CLI-1・SUP-7）。
//!
//! # 後始末（#2446・#2593・SUP-7・CLI-1・CRI-2）
//! CLI の `delete` と plugin-cri の `RemoveContainer`（`CoreLifecycleRuntime::delete`）が core の delete の成功後に
//! [`remove_container_logs_guarded_bounded_waiting`]（sink 閉鎖の窓を期限つきで待つ。#2634・#2698）で現在ログ・全世代・
//! ロックファイルを消す（stderr へは何も書かない。失敗は delete を失敗にせず、CLI が構造化された警告 1 行にする）。
//! 待ちを超えて残った分は、同じ ID の CLI `create` が core を呼ぶ前に [`remove_container_logs_guarded_bounded`] で回収する（#2698）。
//!
//! # 未実装（将来仕様。REPAIR-3）
//! 本モジュールは捕捉経路とファイル sink までで、次は未実装である。
//! - flush ごとの fsync・同期ポリシーの設定化・タイマーによる定期 flush（read ごとの flush で代替している。`logs --follow` の遅延の上限は `reader` のモジュール doc に記載し、短縮はしない）: SUP-7。
//! - stdout / stderr 混在での大規模な欠落 0・重複 0 の検証（stdout 単独の 100 万行検証は `tests/log_rotation.rs` に実装済み）: SUP-7・TASK-164.4（#508）。
//! - 本番 launcher からの呼び出し配線: 子の stdout / stderr をパイプへ接続する機構（core の `exec::ChildStdio`）と、
//!   読み取り側を受け取って起動・再起動をまたいで捕捉する配線（[`crate::log_pipeline::CaptureHub`]）は実装済みで
//!   （TASK-164 追補・#1471）、core の本番 `ProcessLauncher` が `LaunchedProcess::take_output` で返す読み取り側を、
//!   supervisor の bin の入口（`start_entry::run_supervised`）が捕捉ハブへ渡す（#1819）。実プロセスでの確認は
//!   実機前提の `tests/supervisor_bin_real.rs`。再起動をまたぐ捕捉の実機での照合は `supervisor_bin_real` のシナリオ C（#2043）。
//!
//! 既定の [`MemoryLogSink`] はメモリ保持のみ（上限付き）で、supervisor 終了時に失われる。永続化には [`rotating::RotatingFileSink`] を注入する。

pub mod cri;
pub mod queued;
pub mod reader;
pub mod rotating;
pub mod tap;

#[cfg(all(test, unix))]
mod sweep_tests;

#[cfg(test)]
mod part_tests;

pub use queued::{QUEUE_LIMIT_BYTES, QueuedLogSink, WriterReport};
pub use reader::{
    ContainerActivity, FOLLOW_OUTRAN_MESSAGE, FOLLOW_POLL_INTERVAL, FollowEnd, FollowHooks,
    FollowOptions, LogReadFailure, LogReadOptions, LogReadReport, MAX_FOLLOW_DURATION,
    MAX_TAIL_RECORDS, RecordDemux, TailCount, read_container_log, read_container_log_with,
    read_container_log_with_cancel, read_container_log_with_hooks,
};
pub use rotating::{RemovedLogs, RotatingFileSink, RotationConfig, log_file_paths};
pub use tap::{MAX_TAP_SUBSCRIBERS, TapStats, TapStreams, TapSubscription};

/// コンテナログのディレクトリ名（状態ルート直下）。`@` 始まりはストアのメタデータ用の名前空間で、コンテナ ID
/// （`[A-Za-z0-9._-]`）と衝突しない。`logs` という ID の `create` がログ置き場を踏まないための名前（#1543・SUP-7）。
pub const CONTAINER_LOG_DIR_NAME: &str = "@container-logs";

/// 状態ルート `root` 配下のコンテナログのディレクトリ。書き手（supervisor の bin）と読み手（CLI の `logs`）が
/// 共有する唯一の定義で、二重管理しない（REPAIR-1）。旧配置 `<root>/logs` からの移行はしない（未リリース）。
pub fn container_log_dir(root: &std::path::Path) -> std::path::PathBuf {
    root.join(CONTAINER_LOG_DIR_NAME)
}

/// `id` のコンテナログ（現在ログ・全世代・ロックファイル）を消す（stderr へは何も書かない。CLI の `delete` と plugin-cri の `RemoveContainer` 用。#2446・#2593・SUP-7・ERR-2）。
///
/// `@container-logs` が無ければ 0 件で成功する（create しただけで start していないコンテナ。冪等）。同じ ID の sink が
/// 生存中なら `FailedPrecondition` で何も消さない。名前空間に受理できない別名・不正な世代があれば `InvalidArgument` で
/// 何も消さない。他の ID のログには触れない。
pub fn remove_container_logs(
    root: &std::path::Path,
    id: &fandhe_container_core::traits::ContainerId,
) -> Result<RemovedLogs, fandhe_container_core::traits::TraitError> {
    remove_container_logs_guarded(root, id, &|| true)
}

/// [`remove_container_logs`] に、ロック取得後・削除前の確認 `guard` を足したもの（#2446・SUP-7）。
///
/// `guard` が `false` なら何も消さずに 0 件で成功する（`RemovedLogs::guard_declined()` が真。#3143）。CLI の `delete` は「同じ ID が再作成されていない」ことを
/// 返す。確認はロック保持中で、以後に同じ ID の sink は開けない（同じロックが要る）ため、削除待ちの間に再作成・
/// 起動・終了した別インスタンスのログを消さない。
pub fn remove_container_logs_guarded(
    root: &std::path::Path,
    id: &fandhe_container_core::traits::ContainerId,
    guard: &dyn Fn() -> bool,
) -> Result<RemovedLogs, fandhe_container_core::traits::TraitError> {
    use fandhe_container_core::traits::{ErrorCode, TraitError};
    let dir = container_log_dir(root);
    match std::fs::symlink_metadata(&dir) {
        Ok(_) => RotatingFileSink::remove_all_quiet_guarded(&dir, id, guard),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(RemovedLogs::default()),
        Err(_) => Err(TraitError::new(
            ErrorCode::Internal,
            "container log directory inspection failed",
        )),
    }
}

/// コンテナログ削除を待つ既定の上限（`supervisor_log::SUPERVISOR_LOG_REMOVE_TIMEOUT` と同じ根拠。REPAIR-5）。
pub const CONTAINER_LOG_REMOVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// [`remove_container_logs`] を作業スレッドで `timeout` までだけ待って実行する（REPAIR-5）。
///
/// 期限切れ・スレッド起動失敗のときは `Timeout`、同時実行枠の満杯（何も実行していない）のときは `ResourceExhausted` のエラーを返す（`Timeout` では作業スレッドは残り得る）。
/// 同時実行枠は supervisor ログの削除と共有する。core の `delete` より前には呼ばない。
pub fn remove_container_logs_bounded(
    root: &std::path::Path,
    id: &fandhe_container_core::traits::ContainerId,
    timeout: std::time::Duration,
) -> Result<RemovedLogs, fandhe_container_core::traits::TraitError> {
    remove_container_logs_guarded_bounded(root, id, timeout, || true)
}

/// [`remove_container_logs_bounded`] に確認 `guard`（[`remove_container_logs_guarded`]）を足したもの（#2446・SUP-7）。
///
/// 期限切れ後も作業スレッドが残り得るが、`guard` はロック取得後に作業スレッドで評価されるため、CLI 復帰後に
/// 削除が走っても再作成された別インスタンスのログは消えない。
pub fn remove_container_logs_guarded_bounded(
    root: &std::path::Path,
    id: &fandhe_container_core::traits::ContainerId,
    timeout: std::time::Duration,
    guard: impl Fn() -> bool + Send + 'static,
) -> Result<RemovedLogs, fandhe_container_core::traits::TraitError> {
    use crate::supervisor_log::BoundedFailure;
    use fandhe_container_core::traits::{ErrorCode, TraitError};
    let root = root.to_path_buf();
    let id = id.clone();
    crate::supervisor_log::run_bounded_classified(
        move || remove_container_logs_guarded(&root, &id, &guard),
        timeout,
    )
    .unwrap_or_else(|f| {
        Err(match f {
            // 枠が満杯（何も実行していない）。この削除自身の期限切れと区別する（#2760）。
            BoundedFailure::Busy => TraitError::new(
                ErrorCode::ResourceExhausted,
                "container log removal workers are busy",
            ),
            BoundedFailure::Unfinished => TraitError::new(
                ErrorCode::Timeout,
                "container log removal did not finish within the deadline",
            ),
        })
    })
}

/// コンテナログ削除で、同じ ID の sink が閉じるのを待つ既定の上限（SUP-7・CRI-2・REPAIR-5・#2634）。
///
/// supervisor は `Stopped` を記録した後に seccomp hub と ログ hub の drain（各々 `terminate` で上限づけ。既定
/// `StartTimeouts::DEFAULT_TERMINATE` = 5 秒）を行ってから sink を閉じる。このため `stop` 直後の削除では最悪で
/// 約 10 秒ロックが取れない。その窓を覆う値で、`CONTAINER_LOG_REMOVE_TIMEOUT`（1 回の試行の上限）とは別に数える。
pub const CONTAINER_LOG_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// [`remove_container_logs_guarded_bounded_waiting`] が試し直す間隔。
pub const CONTAINER_LOG_LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// [`remove_container_logs_guarded_bounded`] を、`FailedPrecondition`（同じ ID の sink が生存中）のあいだ
/// `lock_wait` まで試し直す版（CLI の `delete` と plugin-cri の `RemoveContainer` 用。SUP-7・CLI-1・CRI-2・REPAIR-5・#2634）。
///
/// running への force 削除や `stop` 直後の削除では、状態が `Stopped` になっても supervisor が sink を閉じきるまで
/// ロックが取れない。ここでは呼び出し元スレッドが sleep するだけで、I/O と同時実行枠（supervisor ログの削除と共有）は
/// 1 回の試行の間（上限 `attempt_timeout`）しか使わない。試し直すのは `FailedPrecondition` だけで、`Timeout`・
/// `InvalidArgument`・`Internal` は即座に返す（待ちを延ばさない）。`guard` は試行ごとにロック保持中に評価され、
/// `false`（再作成済み）なら 0 件で成功して試し直さない。最悪の所要は `lock_wait` + `attempt_timeout`。
/// `lock_wait` が 0 なら 1 回だけ試す。
pub fn remove_container_logs_guarded_bounded_waiting(
    root: &std::path::Path,
    id: &fandhe_container_core::traits::ContainerId,
    lock_wait: std::time::Duration,
    attempt_timeout: std::time::Duration,
    guard: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
) -> Result<RemovedLogs, fandhe_container_core::traits::TraitError> {
    use fandhe_container_core::traits::ErrorCode;
    use std::time::Instant;
    let started = Instant::now();
    loop {
        let g = std::sync::Arc::clone(&guard);
        let result = remove_container_logs_guarded_bounded(root, id, attempt_timeout, move || g());
        match &result {
            Err(e) if e.code() == ErrorCode::FailedPrecondition => {
                let elapsed = started.elapsed();
                let Some(remaining) = lock_wait.checked_sub(elapsed).filter(|r| !r.is_zero())
                else {
                    return result;
                };
                std::thread::sleep(CONTAINER_LOG_LOCK_POLL.min(remaining));
            }
            _ => return result,
        }
    }
}

/// コンテナログの sink を開くとき、ロック競合（`FailedPrecondition`）を試し直す上限（SUP-7・CRI-2・REPAIR-5・#2760）。
///
/// plugin-cri の起動時掃除（[`sweep_stale_container_logs`]）は ID ごとに短時間ロックを保持して消す。kubelet が同じ残存 ID で
/// create → start を進めると、掃除の保持中に start の open が当たり得る。この窓だけを覆う短い値で、
/// 本当に別の sink が生存中の場合は上限後に `FailedPrecondition` のまま返す。
pub const CONTAINER_LOG_OPEN_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// [`rotating::RotatingFileSink::open`] を、`FailedPrecondition` のあいだ `lock_wait` まで試し直す版（#2760）。
///
/// 呼び出し元スレッドが [`CONTAINER_LOG_LOCK_POLL`] 刻みで sleep するだけで、他のコードは走らない。
/// `FailedPrecondition` 以外は即座に返す。`lock_wait` が 0 なら 1 回だけ試す。
pub fn open_container_log_sink_waiting(
    dir: &std::path::Path,
    id: &fandhe_container_core::traits::ContainerId,
    config: RotationConfig,
    lock_wait: std::time::Duration,
) -> Result<rotating::RotatingFileSink, fandhe_container_core::traits::TraitError> {
    let started = Instant::now();
    loop {
        match rotating::RotatingFileSink::open(dir, id, config) {
            Err(e) if e.code() == ErrorCode::FailedPrecondition => {
                let Some(remaining) = lock_wait
                    .checked_sub(started.elapsed())
                    .filter(|r| !r.is_zero())
                else {
                    return Err(e);
                };
                std::thread::sleep(CONTAINER_LOG_LOCK_POLL.min(remaining));
            }
            other => return other,
        }
    }
}

/// 待ちを使い切っても同じ ID の sink が閉じなかったことを示す警告行の `reason`（閉じた語彙。#2760・SUP-7・CRI-2・REPAIR-4）。
///
/// [`remove_container_logs_guarded_bounded_waiting`] が `FailedPrecondition` を返すのは `lock_wait` を使い切ったときだけ
/// （途中の `FailedPrecondition` は試し直す）なので、delete の後始末の `FailedPrecondition` はこの意味で一意に読める。
/// CLI の警告行と plugin-cri の `container_delete_cleanup` 行が共有する唯一の定義（二重管理しない。REPAIR-1）。
pub const REASON_SINK_OPEN_AFTER_WAIT: &str = "sink_open_after_wait";

/// コンテナログ削除の失敗コードに対応する警告行の `reason`。待ち切れなかった（`FailedPrecondition`）ときだけ `Some`。
pub fn container_log_removal_reason(code: ErrorCode) -> Option<&'static str> {
    (code == ErrorCode::FailedPrecondition).then_some(REASON_SINK_OPEN_AFTER_WAIT)
}

/// [`reclaim_stale_container_logs`] の結果（CLI の `create` と plugin-cri の `CreateContainer` が共有する。#2760・REPAIR-1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleLogReclaim {
    /// 1 件以上のログファイルを消した（件数）。
    Removed(u32),
    /// 消すものが無かった、または guard が見送った（状態が既にある ID）。
    Nothing,
    /// 回収に失敗した（生きている sink のロック等）。create は続ける（best effort）。
    Failed(ErrorCode),
    /// 期限切れ。作業スレッドが残り得るので、呼び出し元は core を呼ばずに失敗させる（SEC-4）。
    TimedOut,
}

/// 同じ ID の前のインスタンスが残したコンテナログを、core の create の前に 1 回だけ回収する（#2698・#2760・SUP-7・CRI-2・CLI-1）。
///
/// 待たずに [`CONTAINER_LOG_REMOVE_TIMEOUT`] まで 1 回だけ試す（create を遅らせない）。ロックが取れない（古い sink が
/// 生きている）ときは何も消さず `Failed(FailedPrecondition)`。`guard` はロック保持中に評価され、`false`（状態が既にある）
/// なら何も消さない。観測（記録器への計上）と `TimedOut` の写像は呼び出し元の責務。
pub fn reclaim_stale_container_logs(
    root: &std::path::Path,
    id: &fandhe_container_core::traits::ContainerId,
    guard: impl Fn() -> bool + Send + 'static,
) -> StaleLogReclaim {
    match remove_container_logs_guarded_bounded(root, id, CONTAINER_LOG_REMOVE_TIMEOUT, guard) {
        Ok(removed) if removed.log_files() > 0 => StaleLogReclaim::Removed(removed.log_files()),
        Ok(_) => StaleLogReclaim::Nothing,
        Err(e) if e.code() == ErrorCode::Timeout => StaleLogReclaim::TimedOut,
        Err(e) => StaleLogReclaim::Failed(e.code()),
    }
}

/// 起動時の走査が処理する ID 数の上限（無制限の走査を避ける。REPAIR-5）。
pub const MAX_SWEEP_IDS: usize = 4096;

/// [`sweep_stale_container_logs`] と `supervisor_log::sweep_stale_supervisor_logs` の結果。パス・ID は含めない（件数のみ。ERR-1）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// 走査したディレクトリエントリ数。
    pub scanned: usize,
    /// 消せた ID の数。
    pub reclaimed_ids: usize,
    /// 消せたログファイルの数。
    pub removed_files: u32,
    /// 生きている sink があり見送った ID の数。
    pub skipped_live: usize,
    /// 状態ストアに記録のある ID で見送った数。
    pub skipped_present: usize,
    /// ID に戻せず（帰属を確定できず）見送った名前の数。
    pub skipped_undecodable: usize,
    /// それ以外の失敗の数（名前空間の不正・I/O 失敗等）。
    pub failed: usize,
    /// 期限切れまたは上限に達して打ち切った。
    pub timed_out: bool,
    /// 同時実行枠が満杯で打ち切った（期限切れの `timed_out` とは区別する。#2894・ERR-1）。
    pub workers_busy: bool,
}

/// 状態ルートの `@container-logs` を走査し、状態の記録が無い ID の残りログを回収する（起動時に 1 回。#2760・SUP-7・CRI-2・REPAIR-4）。
///
/// CRI は ID を使い回さないため、delete の待ちを超えて残ったログを「同じ ID の create」では回収できない。plugin-cri の
/// 起動時にこれを 1 回呼んで残りを消す（設計: `docs/design/container-log-removal-wait.md`）。名前から ID を復元できたものだけを対象とし、
/// 削除は ID ごとに [`remove_container_logs_guarded_bounded`]（ロックと名前空間の検査つき）に任せる。待たず 1 回だけ試すので、
/// 生きている sink（ロックが取れない）は見送る。`may_remove(id)` はロック保持中に評価され、`false`（状態に記録がある）なら消さない
/// （評価できない場合も `false` に倒す）。全体の期限は `budget`、ID 数の上限は [`MAX_SWEEP_IDS`]。
pub fn sweep_stale_container_logs(
    root: &std::path::Path,
    may_remove: Arc<dyn Fn(&fandhe_container_core::traits::ContainerId) -> bool + Send + Sync>,
    budget: Duration,
) -> SweepReport {
    sweep_stale_logs_in(
        root,
        SweepTarget::ContainerLogs,
        may_remove,
        budget,
        MAX_SWEEP_IDS,
    )
}

/// 走査の対象。差し替えるのはディレクトリと ID ごとの削除関数（とその試行上限）だけで、走査の手順は共有する（REPAIR-1）。
///
/// 削除関数は `impl Fn` を受けるため関数ポインタにできず、2 値の閉じた enum の `match` で切り替える。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SweepTarget {
    /// `@container-logs`（[`remove_container_logs_guarded_bounded`]）。
    ContainerLogs,
    /// `@supervisor-logs`（`supervisor_log::remove_guarded_bounded`。#4339）。
    SupervisorLogs,
}

impl SweepTarget {
    fn dir(self, root: &std::path::Path) -> std::path::PathBuf {
        match self {
            Self::ContainerLogs => container_log_dir(root),
            Self::SupervisorLogs => crate::supervisor_log::log_dir(root),
        }
    }

    fn remove_timeout(self) -> Duration {
        match self {
            Self::ContainerLogs => CONTAINER_LOG_REMOVE_TIMEOUT,
            Self::SupervisorLogs => crate::supervisor_log::SUPERVISOR_LOG_REMOVE_TIMEOUT,
        }
    }

    fn remove_bounded(
        self,
        root: &std::path::Path,
        id: &fandhe_container_core::traits::ContainerId,
        timeout: Duration,
        guard: impl Fn() -> bool + Send + 'static,
    ) -> Result<RemovedLogs, TraitError> {
        match self {
            Self::ContainerLogs => remove_container_logs_guarded_bounded(root, id, timeout, guard),
            Self::SupervisorLogs => {
                crate::supervisor_log::remove_guarded_bounded(root, id, timeout, guard)
            }
        }
    }
}

/// 2 つの走査関数の共通本体。対象のディレクトリだけを走査し、`max_ids` を超える分は打ち切る（`timed_out`）。
/// 公開の入口は常に [`MAX_SWEEP_IDS`] を渡す。
pub(crate) fn sweep_stale_logs_in(
    root: &std::path::Path,
    target: SweepTarget,
    may_remove: Arc<dyn Fn(&fandhe_container_core::traits::ContainerId) -> bool + Send + Sync>,
    budget: Duration,
    max_ids: usize,
) -> SweepReport {
    use std::sync::atomic::AtomicBool;
    let started = Instant::now();
    let mut report = SweepReport::default();
    let dir = target.dir(root);
    // 初期検査と列挙も無期限に止まり得る（応答しない FUSE 等）ため、残り予算で期限つきの作業スレッドに包む（REPAIR-5）。
    enum Initial {
        Missing,
        Failed,
        Scan(rotating::StaleLogScan),
    }
    let Some(first) = budget
        .checked_sub(started.elapsed())
        .filter(|r| !r.is_zero())
    else {
        report.timed_out = true;
        return report;
    };
    let initial = crate::supervisor_log::run_bounded_classified(
        move || match std::fs::symlink_metadata(&dir) {
            Ok(_) => match rotating::list_stale_log_ids(&dir, max_ids) {
                Ok(s) => Initial::Scan(s),
                Err(_) => Initial::Failed,
            },
            Err(e) if e.kind() == ErrorKind::NotFound => Initial::Missing,
            Err(_) => Initial::Failed,
        },
        first,
    );
    let scan = match initial {
        Ok(Initial::Scan(s)) => s,
        Ok(Initial::Missing) => return report,
        Ok(Initial::Failed) => {
            report.failed = 1;
            return report;
        }
        // 枠の満杯（何も実行していない。期限切れとは区別する。#2894）。
        Err(crate::supervisor_log::BoundedFailure::Busy) => {
            report.workers_busy = true;
            return report;
        }
        // 期限切れ・起動失敗。作業スレッドは残り得るので打ち切る。
        Err(crate::supervisor_log::BoundedFailure::Unfinished) => {
            report.timed_out = true;
            return report;
        }
    };
    report.scanned = scan.scanned;
    report.skipped_undecodable = scan.undecodable;
    report.timed_out = scan.truncated;
    for id in &scan.ids {
        let Some(remaining) = budget
            .checked_sub(started.elapsed())
            .filter(|r| !r.is_zero())
        else {
            report.timed_out = true;
            break;
        };
        let blocked = Arc::new(AtomicBool::new(false));
        let guard_blocked = Arc::clone(&blocked);
        let guard_fn = Arc::clone(&may_remove);
        let guard_id = id.clone();
        let result = target.remove_bounded(
            root,
            id,
            target.remove_timeout().min(remaining),
            move || {
                let ok = guard_fn(&guard_id);
                if !ok {
                    guard_blocked.store(true, Ordering::SeqCst);
                }
                ok
            },
        );
        match result {
            Ok(removed) if removed.log_files() > 0 => {
                report.reclaimed_ids = report.reclaimed_ids.saturating_add(1);
                report.removed_files = report.removed_files.saturating_add(removed.log_files());
            }
            Ok(_) => {
                if blocked.load(Ordering::SeqCst) {
                    report.skipped_present = report.skipped_present.saturating_add(1);
                }
            }
            Err(e) if e.code() == ErrorCode::FailedPrecondition => {
                report.skipped_live = report.skipped_live.saturating_add(1);
            }
            Err(e) if e.code() == ErrorCode::ResourceExhausted => {
                // 枠が満杯。期限切れとは区別し、これ以上の試行を重ねず打ち切る（#2894）。
                report.workers_busy = true;
                break;
            }
            Err(e) if e.code() == ErrorCode::Timeout => {
                // 作業スレッドが残り得る。これ以上の試行を重ねず打ち切る。
                report.timed_out = true;
                break;
            }
            Err(_) => report.failed = report.failed.saturating_add(1),
        }
    }
    report
}

/// コンテナログのローテーション設定（既定 1MiB × 3 世代）。書き手と読み手が同じ値を使う。
pub fn container_log_rotation_config() -> RotationConfig {
    RotationConfig::default()
}

use std::collections::VecDeque;
use std::io::{ErrorKind, Read};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use fandhe_container_core::traits::{ErrorCode, TraitError};

/// 1 行の上限バイト数（超過ぶんは切り捨てる）。
pub const MAX_LINE_BYTES: usize = 64 * 1024;

/// 1 回の読み取りに使う固定バッファのバイト数。
pub const READ_CHUNK_BYTES: usize = 8 * 1024;

/// 生存中のリーダースレッド数の上限の最大値（drain 期限切れ後に `read` でブロックし続けるスレッドの蓄積防止）。
/// [`ReaderBudget`] の上限はこの値を超えられない。
pub const MAX_LIVE_READERS: usize = 64;

/// 期限切れで切り離された flush スレッド（[`LogSink::flush`] が戻らない間残る）の同時生存数の上限（REPAIR-5）。
/// [`ReaderBudget`] が捕捉をまたいで共有して計数し、超える flush の開始は `Unavailable` で拒否する。
pub const MAX_LIVE_FLUSHERS: usize = 4;

/// 生存中のリーダースレッド数の予算（REPAIR-5）。
///
/// [`OutputStreams`] を作るのに必須で、同じ予算から作ったストリームは捕捉をまたいで同じカウンタを共有する
/// （複製も同じカウンタを指す）。drain の期限切れで残ったリーダーは、終了するまで枠を占有し続ける。
/// supervisor プロセスにつき 1 つだけ作り、監視対象の再起動・再捕捉のたびに同じものを渡すこと。
/// 捕捉ごとに作り直すと残存リーダーを数えられず、上限が効かない。
/// モジュール内にグローバル状態を持たないため（CORE-1・D-19）、所有は呼び出し側にある。
#[derive(Debug, Clone)]
pub struct ReaderBudget {
    live: Arc<AtomicUsize>,
    /// 生存中の flush スレッド数（上限 [`MAX_LIVE_FLUSHERS`]。捕捉をまたいで共有）。
    flushers: Arc<AtomicUsize>,
    limit: usize,
}

impl ReaderBudget {
    /// 上限 `limit` 本の予算を作る。0 または [`MAX_LIVE_READERS`] 超なら `InvalidArgument`
    /// （上限の無い予算を作れないようにする）。
    pub fn new(limit: usize) -> Result<Self, TraitError> {
        if limit == 0 || limit > MAX_LIVE_READERS {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "live reader limit is out of range",
            ));
        }
        Ok(Self {
            live: Arc::new(AtomicUsize::new(0)),
            flushers: Arc::new(AtomicUsize::new(0)),
            limit,
        })
    }

    /// 上限 [`MAX_LIVE_READERS`] 本の予算を作る。
    pub fn with_max_limit() -> Self {
        Self {
            live: Arc::new(AtomicUsize::new(0)),
            flushers: Arc::new(AtomicUsize::new(0)),
            limit: MAX_LIVE_READERS,
        }
    }

    /// 上限（本数）。
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// 現在生存中のリーダー数。
    pub fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    /// 現在生存中の flush スレッド数。
    pub fn live_flushers(&self) -> usize {
        self.flushers.load(Ordering::SeqCst)
    }

    /// flush スレッド 1 本ぶんの枠を確保する。上限 [`MAX_LIVE_FLUSHERS`] なら `None`。
    fn reserve_flusher(&self) -> Option<ReaderSlot> {
        let mut cur = self.flushers.load(Ordering::SeqCst);
        loop {
            let next = cur.checked_add(1).filter(|v| *v <= MAX_LIVE_FLUSHERS)?;
            match self
                .flushers
                .compare_exchange(cur, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return Some(ReaderSlot(Arc::clone(&self.flushers))),
                Err(actual) => cur = actual,
            }
        }
    }

    /// `n` 本ぶんの枠を確保する。上限を超えるなら何も確保せず `None`。
    fn reserve(&self, n: usize) -> Option<Vec<ReaderSlot>> {
        let mut cur = self.live.load(Ordering::SeqCst);
        loop {
            let next = cur.checked_add(n).filter(|v| *v <= self.limit)?;
            match self
                .live
                .compare_exchange(cur, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        Some((0..n).map(|_| ReaderSlot(Arc::clone(&self.live))).collect())
    }
}

/// リーダースレッド 1 本ぶんの枠。drop でカウンタを戻す。
struct ReaderSlot(Arc<AtomicUsize>);

impl Drop for ReaderSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// 期限を持たない取消し（[`LogCapture::cancel`]・不正な `timeout` での [`LogCapture::drain`]）が、
/// 実行中の sink 追記の完了を待つ猶予の上限。
///
/// 期限切れの [`LogCapture::drain`] はこの猶予を使わない（`timeout` を超えて待たないため、完了を待たずに返る）。
pub const CANCEL_SETTLE_TIMEOUT: Duration = Duration::from_millis(100);

/// [`MemoryLogSink`] の既定の保持上限（総バイト数）。
pub const DEFAULT_MEMORY_SINK_BYTES: usize = 1024 * 1024;

/// [`MemoryLogSink`] の保持上限に指定できる最大値（総バイト数）。非信頼な出力で supervisor のメモリを
/// 使い尽くせないよう、これを超える容量は拒否する（常駐メモリを抑える設計目標とも整合。CORE-8）。
pub const MAX_MEMORY_SINK_BYTES: usize = 64 * 1024 * 1024;

/// [`LogCapture::drain`] の `timeout` に指定できる最大値（REPAIR-5）。
pub const MAX_DRAIN_TIMEOUT: Duration = Duration::from_secs(60);

/// 出力の種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamKind {
    /// 標準出力。
    Stdout,
    /// 標準エラー出力。
    Stderr,
}

impl StreamKind {
    /// ログ・スレッド名に使う安定名。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }
}

/// 注入される出力ストリーム（実パイプは core の本番 launcher が作り、`LaunchedProcess::take_output` で渡される）。
///
/// 生存リーダー数の予算（[`ReaderBudget`]）と必ず組で作る。予算なしで作る経路（`Default` 等）は意図的に提供しない
/// （既定の予算を暗黙に作ると、捕捉を繰り返すたびに上限が振り出しに戻るため。REPAIR-5）。
pub struct OutputStreams {
    stdout: Option<Box<dyn Read + Send>>,
    stderr: Option<Box<dyn Read + Send>>,
    budget: ReaderBudget,
}

impl OutputStreams {
    /// stdout / stderr を、生存リーダー数を数える `budget` と組にして渡す。
    /// `budget` は複製して保持する（カウンタは共有される）。
    pub fn new(
        budget: &ReaderBudget,
        stdout: Option<Box<dyn Read + Send>>,
        stderr: Option<Box<dyn Read + Send>>,
    ) -> Self {
        Self {
            stdout,
            stderr,
            budget: budget.clone(),
        }
    }

    /// 捕捉対象のストリームを 1 つも持たないか。
    pub fn is_empty(&self) -> bool {
        self.stdout.is_none() && self.stderr.is_none()
    }

    /// `(stdout を持つか, stderr を持つか)`。ハブが tap に捕捉の構成を伝えるために使う（#4072）。
    pub(crate) fn presence(&self) -> (bool, bool) {
        (self.stdout.is_some(), self.stderr.is_some())
    }

    /// どちらも捕捉しない（リーダーを起動しないため枠は使わない）。
    pub fn none(budget: &ReaderBudget) -> Self {
        Self::new(budget, None, None)
    }
}

/// 断片の終わり方（SUP-7・CRI-2。#4580）。
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartEnd {
    /// この断片の後に同じ行が続く（読み取りエラーで終わった行は終端が来ない）。
    Continued,
    /// LF で終わった（行の最後の断片）。
    Lf,
    /// LF なしの EOF で終わった（行の最後の断片）。
    Eof,
    /// 行の途中で捨てた（行の最後の断片。内容なし。#4946）。
    /// 送り手はこの後その行の残りを渡さない。既定の `append_part` は何も書かず、CRI ログは空の `F` で閉じる。
    Dropped,
}

/// 1 行の断片の位置情報（SUP-7・CRI-2。#4580）。捕捉リーダーが [`LogSink::append_part`] へ渡す。
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinePart<'a> {
    /// その行で何番目の断片か（0 始まり）。
    pub index: u64,
    /// この断片の後に行が続くか、LF で終わったか、EOF で終わったか。
    pub end: PartEnd,
    /// その行の先頭断片（`index == 0` の断片）のバイト列。`index == 0` では空。
    pub head: &'a [u8],
    /// 捕捉リーダーがこの断片を読み終えた時刻。CRI ログの行頭の時刻に使う（CRI-2。#4946）。
    pub at: SystemTime,
}

/// sink の結果版メソッドの結果（SUP-7・CRI-2・REPAIR-4）。`Err`（以後呼ばない）と別に「受理しなかった」を返す。
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkOutcome {
    /// 受理した。
    Accepted,
    /// この呼び出しの内容を受理しなかったが、以後も呼んでよい（復旧し得る sink 用）。コードは失敗の種別。
    Unaccepted(ErrorCode),
}

/// 捕捉した行の記録先の拡張点。ファイル・ローテーション実装は [`rotating::RotatingFileSink`]（SUP-7・TASK-164.2）。
pub trait LogSink: Send + Sync {
    /// 1 行（LF 抜き・[`MAX_LINE_BYTES`] 以下）を追記する。失敗は構造化エラーで返す（panic しない）。
    /// `Err` を返すと、そのストリームでは以後呼ばれない（残りの行は読み捨てられる）。
    ///
    /// 有限時間で戻ること。戻らない `append` はリーダースレッドとその枠（[`ReaderBudget`]）を占有し続け、
    /// パイプが詰まってコンテナ側の write を止める。[`LogCapture::drain`] は `append` の完了を期限を超えて待たない。
    ///
    /// 捕捉リーダーは [`Self::append_part`] 経由で呼ぶ（既定実装が本メソッドへ渡す）。
    fn append(&self, stream: StreamKind, line: &[u8]) -> Result<(), TraitError>;

    /// 行の断片を追記する（SUP-7・CRI-2。#4580）。`bytes` は LF を含まず長さは [`MAX_LINE_BYTES`] 以下。
    /// 1 行の断片は `index` が 0 から 1 ずつ増えて届き、終端（`Lf`・`Eof`・`Dropped`）の前は必ず
    /// [`PartEnd::Continued`]。読み取りエラーで終わった行は `Continued` しか届かず終端は来ない。
    ///
    /// 既定実装は行の終端まで追記を遅延し、現行の切り詰めと同じバイト列を [`Self::append`] へ渡す
    /// （`Continued`・`Dropped` では何もしない。終端で `index == 0` なら `bytes`、そうでなければ `part.head`）。
    /// `Err` の扱いと有限時間で戻ることは [`Self::append`] と同じ。
    fn append_part(
        &self,
        stream: StreamKind,
        bytes: &[u8],
        part: LinePart<'_>,
    ) -> Result<(), TraitError> {
        match part.end {
            PartEnd::Continued | PartEnd::Dropped => Ok(()),
            _ if part.index == 0 => self.append(stream, bytes),
            _ => self.append(stream, part.head),
        }
    }

    /// `append` が `Ok` を返した行を記録先へ書き出す（TASK-164.3・SUP-7）。既定は何もしない（バッファを持たない sink 用）。
    ///
    /// リーダーが read のたびと終了前に [`Self::flush_outcome`] 経由で呼ぶ（[`LogCapture::cancel`] も取消し後に 1 回呼ぶ）。有限時間で戻ること。`Err` を返すと `append` と同様、
    /// そのストリームでは以後 sink を呼ばない。
    fn flush(&self) -> Result<(), TraitError> {
        Ok(())
    }

    /// [`Self::append_part`] の結果版。捕捉リーダーはこちらを呼ぶ。既定は `Ok` を [`SinkOutcome::Accepted`] に写す。
    ///
    /// 受理できないが復旧し得る sink は上書きして [`SinkOutcome::Unaccepted`] を返す（以後も呼ばれる）。
    /// 上書きする sink は従来版と挙動を揃え、内側の sink を包む sink は内側の結果版を呼ぶ（未受理を `Accepted` にしない）。
    /// `Err` の扱いと有限時間で戻ることは [`Self::append`] と同じ。
    fn append_part_outcome(
        &self,
        stream: StreamKind,
        bytes: &[u8],
        part: LinePart<'_>,
    ) -> Result<SinkOutcome, TraitError> {
        self.append_part(stream, bytes, part)
            .map(|()| SinkOutcome::Accepted)
    }

    /// [`Self::flush`] の結果版。捕捉リーダーはこちらを呼ぶ。既定は `Ok` を [`SinkOutcome::Accepted`] に写す。
    ///
    /// [`SinkOutcome::Unaccepted`] はコードを `error_code` に載せるだけで、受理済みの行は数え直さない。
    fn flush_outcome(&self) -> Result<SinkOutcome, TraitError> {
        self.flush().map(|()| SinkOutcome::Accepted)
    }

    /// CRI ログのファイルを同じパスで開き直す（`ReopenContainerLog`。CRI-2・SUP-7・REPAIR-5・#4652）。
    ///
    /// 既定は `Unimplemented`（CRI ログのファイルを持たない sink。制御チャネルは「CRI ログのパスが無い」として拒否する）。
    /// CRI ログの sink は、待ちうる処理（開く・作る・ロック・メタデータ・旧 writer の flush）をすべて確定の前に済ませ、
    /// 確定は `gate` の下で期限を再確認して書き込み先をメモリ上で差し替えるだけにする。失敗したら状態を変えず（旧 writer と
    /// 未書き込みの行を残し）自分で作ったファイルも消して `Err` を返す。`deadline`（絶対期限）まで待ってよいのは書き込みとの
    /// 直列化（ロック）だけで、超えたら `Timeout` で返す。
    /// - 後始末（作ったファイルの削除・退避の戻し）自体も失敗しうる。`Err` は作ったファイルの不存在を保証しない
    /// - そのとき残る状態は `left_unverified`・`left_in_place`・`stash_not_removed`・`stash_not_restored`・
    ///   `restored_unverified` で、`operation` が `cri_reopen_discard` の構造化ログの `result` で観測する
    fn reopen(
        &self,
        _deadline: std::time::Instant,
        _gate: ReopenGate<'_>,
    ) -> Result<RetiredWriter, TraitError> {
        Err(TraitError::new(
            fandhe_container_core::traits::ErrorCode::Unimplemented,
            "the log sink has no cri log file",
        ))
    }

    /// この sink が自分で失敗状態を持ち、最初の失敗の通知と開き直しでの解除も自分で行うか（CRI ログの
    /// [`cri::CriFileSink`] だけが真。既定は偽）。[`cri::TeeLogSink`] は、偽の副 sink は最初の失敗を記録・通知して以後呼ばず、
    /// 真の副 sink には状態管理を任せて呼び続ける（副の `Err` は開き直しで解除されうるため、両方が受理しなければ
    /// [`SinkOutcome::Unaccepted`] で返す）。
    fn owns_failure_state(&self) -> bool {
        false
    }

    /// この sink が自分で失敗状態に固定されているときの最初のエラーコード（CRI ログの [`cri::CriFileSink`] が返す。
    /// 開き直しで解除される。既定は `None`）。列つきの sink は捕捉スレッドから呼ぶため、書き込みを待たずに返す。
    fn failure_code(&self) -> Option<fandhe_container_core::traits::ErrorCode> {
        None
    }

    /// この sink が持つ列つきの出力先（[`QueuedLogSink`]）を順に `visit` へ渡す（SUP-3・SUP-7・#4946）。
    /// 捕捉ハブが書き手の締め切り・再開・報告に使う。包む sink は内側へ通す。既定は何も渡さない。
    fn writers(&self, _visit: &mut dyn FnMut(&QueuedLogSink)) {}
}

/// [`LogSink::reopen`] の確定の関門（呼び出し元が持つ「まだ続けてよいか」の判定を、書き込み先の差し替えと同じ臨界区間にする）。
///
/// `gate(commit)` は、呼び出し元の状態（コンテナがまだ稼働中の世代か）を自分のロックの下で確かめ、続けてよければそのロックを
/// 持ったまま `commit` を 1 回呼んで `true` を返す。続けてはならなければ `commit` を呼ばず `false`。`commit` はメモリ上の
/// 差し替えだけで I/O をしないこと。何も確定せず判定だけ知りたいとき（待ちうる処理の前の事前確認）は `gate(&mut || {})`。
/// ロック順は「sink の内部ロック → 呼び出し元のロック」の一方向（呼び出し元は gate の中から sink を呼ばない）。
pub type ReopenGate<'a> = &'a dyn Fn(&mut dyn FnMut()) -> bool;

/// [`LogSink::reopen`] で退役した旧 writer（CRI-2・REPAIR-5・#4652）。drop で旧 fd を閉じて旧ロックを外す。
/// 呼び出し元（制御チャネルの `control-reopen-log` スレッド）は応答を書いた **後** に drop し、旧 fd の `close(2)` を
/// 応答の経路から外す（確定点の後に I/O を残さない）。退役したものが無いとき（同じ inode・既定の実装）は空。
#[derive(Default)]
pub struct RetiredWriter(Option<Box<dyn Send>>);

impl RetiredWriter {
    /// 旧 writer を包む（drop まで閉じない）。
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn new(old: Box<dyn Send>) -> Self {
        Self(Some(old))
    }
}

impl std::fmt::Debug for RetiredWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("RetiredWriter")
            .field(&self.0.is_some())
            .finish()
    }
}

/// 行を記録せず捨てる [`LogSink`]（SUP-7・SUP-1・REPAIR-5）。
///
/// 記録先が無い（`StartDeps::open_log_sink` が `None`）場合でも、launcher が返した出力パイプを有界に読み捨てて
/// コンテナの `write` が詰まらないようにするため、捕捉ハブ（`CaptureHub`）の sink として使う。
/// 読み取り側を保持するだけで読まないと、パイプ容量を超えた出力でコンテナが停止し、監視が終了を待ち続ける。
#[derive(Debug, Default, Clone, Copy)]
pub struct DiscardLogSink;

impl LogSink for DiscardLogSink {
    fn append(&self, _stream: StreamKind, _line: &[u8]) -> Result<(), TraitError> {
        Ok(())
    }
}

/// [`MemoryLogSink`] が保持する 1 行。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedLine {
    /// 出力の種別。
    pub stream: StreamKind,
    /// LF を除いた行のバイト列。
    pub bytes: Vec<u8>,
}

/// 1 行あたりの管理コスト（`CapturedLine`・`VecDeque` 要素の概算）。長さ 0 の行でも保持量へ計上し、
/// 空行の連続出力による無制限なメモリ増加を防ぐ（非信頼出力への上限。REPAIR-5 の資源上限方針）。
const LINE_OVERHEAD_BYTES: usize = 64;

fn line_cost(len: usize) -> usize {
    len.saturating_add(LINE_OVERHEAD_BYTES)
}

#[derive(Default)]
struct MemoryInner {
    lines: VecDeque<CapturedLine>,
    total_bytes: usize,
    dropped_lines: u64,
}

/// 上限付きメモリ保持のスタブ sink。永続化・ローテーションは行わずプロセス終了で失われる
/// （永続化には [`rotating::RotatingFileSink`] を使う。SUP-7・TASK-164）。上限超過時は古い行から捨て、件数を数える。
pub struct MemoryLogSink {
    capacity: usize,
    inner: Mutex<MemoryInner>,
}

impl MemoryLogSink {
    /// `capacity_bytes` が最大 1 行ぶん（[`MAX_LINE_BYTES`] + 行ごとの固定費）未満なら `InvalidArgument`（1 行が保持できなくなるため）。
    /// [`MAX_MEMORY_SINK_BYTES`] 超も `InvalidArgument`（保持量に上限の無い sink を作れないようにする）。
    pub fn new(capacity_bytes: usize) -> Result<Self, TraitError> {
        if capacity_bytes < line_cost(MAX_LINE_BYTES) {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "memory sink capacity is smaller than the maximum line size",
            ));
        }
        if capacity_bytes > MAX_MEMORY_SINK_BYTES {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "memory sink capacity is larger than the maximum",
            ));
        }
        Ok(Self {
            capacity: capacity_bytes,
            inner: Mutex::new(MemoryInner::default()),
        })
    }

    /// 現在保持している行の複製（古い順）。
    pub fn snapshot(&self) -> Result<Vec<CapturedLine>, TraitError> {
        Ok(self.lock()?.lines.iter().cloned().collect())
    }

    /// 上限超過で捨てた行数。
    pub fn dropped_lines(&self) -> Result<u64, TraitError> {
        Ok(self.lock()?.dropped_lines)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, MemoryInner>, TraitError> {
        self.inner
            .lock()
            .map_err(|_| TraitError::new(ErrorCode::Internal, "memory log sink lock poisoned"))
    }
}

impl Default for MemoryLogSink {
    fn default() -> Self {
        Self {
            capacity: DEFAULT_MEMORY_SINK_BYTES,
            inner: Mutex::new(MemoryInner::default()),
        }
    }
}

impl LogSink for MemoryLogSink {
    fn append(&self, stream: StreamKind, line: &[u8]) -> Result<(), TraitError> {
        // 直接呼び出しでも行サイズ上限を超えて確保しないよう、確保前に MAX_LINE_BYTES へ切り詰める。
        let line = line.get(..MAX_LINE_BYTES).unwrap_or(line);
        let mut g = self.lock()?;
        // 空行でも 1 行ごとに固定費（LINE_OVERHEAD_BYTES）を計上し、行数が無制限に増えないようにする。
        g.total_bytes = g.total_bytes.saturating_add(line_cost(line.len()));
        g.lines.push_back(CapturedLine {
            stream,
            bytes: line.to_vec(),
        });
        while g.total_bytes > self.capacity {
            let Some(old) = g.lines.pop_front() else {
                break;
            };
            g.total_bytes = g.total_bytes.saturating_sub(line_cost(old.bytes.len()));
            g.dropped_lines = g.dropped_lines.saturating_add(1);
        }
        Ok(())
    }
}

/// 1 ストリームの捕捉結果。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StreamSummary {
    lines: u64,
    bytes: u64,
    truncated_lines: u64,
    discarded_lines: u64,
    error_code: Option<ErrorCode>,
}

impl StreamSummary {
    /// 取り出した行数。
    pub fn lines(&self) -> u64 {
        self.lines
    }
    /// ストリームから読んだ総バイト数（LF を含み、切り捨て前）。
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
    /// `@container-logs`（既定の [`LogSink::append_part`]）で切り詰めた行数。[`MAX_LINE_BYTES`] を超えて断片が 2 つ以上になった行の数。
    pub fn truncated_lines(&self) -> u64 {
        self.truncated_lines
    }
    /// sink へ届かなかった行数。sink の追記失敗によるもの（失敗した行と、以後に読み捨てた行）、
    /// [`SinkOutcome::Unaccepted`] の断片を含む行（1 行 1 回）と、読み取りエラーで未完了のまま破棄した末尾行を数える。
    /// [`Self::lines`] の内数。
    pub fn discarded_lines(&self) -> u64 {
        self.discarded_lines
    }
    /// 読み取り・sink の追記と flush の失敗、または [`SinkOutcome::Unaccepted`] のうち最初のもののコード。
    pub fn error_code(&self) -> Option<ErrorCode> {
        self.error_code
    }
}

/// 捕捉全体の結果（注入されなかったストリームは `None`）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CaptureSummary {
    stdout: Option<StreamSummary>,
    stderr: Option<StreamSummary>,
}

impl CaptureSummary {
    /// stdout の結果。
    pub fn stdout(&self) -> Option<&StreamSummary> {
        self.stdout.as_ref()
    }
    /// stderr の結果。
    pub fn stderr(&self) -> Option<&StreamSummary> {
        self.stderr.as_ref()
    }
}

#[derive(Default)]
struct GateState {
    /// 取消しが要求済みか（以後、新しい追記を始めない）。
    requested: bool,
    /// 実行中の追記の数（ストリームあたり高々 1）。
    in_flight: usize,
}

/// 捕捉の取消し状態。リーダーは追記の前後で実行中の件数を増減し、取消しは要求を立ててから
/// 実行中の追記が 0 件になるのを期限付きで待つ。
///
/// 保証: 取消しの要求後に新しい追記は始まらない（要求の確認と件数の加算を同じロック内で行う）。
/// 待機が期限内に終われば、返った後に sink へ届く追記は無い。期限切れなら実行中の追記
/// （ストリームあたり高々 1 件）だけが後から完了し得る。ロックは追記の間は保持しないため、
/// sink が止まっても取消しは期限で返る（REPAIR-5）。
#[derive(Default)]
struct CancelGate {
    state: Mutex<GateState>,
    idle: Condvar,
}

/// 実行中の追記 1 件ぶん。drop（追記が panic した場合を含む）で件数を戻し、待機中の取消しを起こす。
struct InFlight<'a>(&'a CancelGate);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        let mut g = self.0.lock();
        g.in_flight = g.in_flight.saturating_sub(1);
        if g.in_flight == 0 {
            self.0.idle.notify_all();
        }
    }
}

impl CancelGate {
    /// 状態は整数と真偽値だけで、途中状態で壊れないため毒化は無視してよい。
    fn lock(&self) -> MutexGuard<'_, GateState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 取消しを要求し、実行中の追記が無くなるのを `until` まで待つ。
    /// 戻り値は、実行中の追記が無い状態で返ったか（`false` は期限切れで、実行中の追記が残っている）。
    fn cancel(&self, until: Instant) -> bool {
        let mut g = self.lock();
        g.requested = true;
        while g.in_flight > 0 {
            let remaining = until.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            g = self
                .idle
                .wait_timeout(g, remaining)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        true
    }

    /// 取消しが要求済みか。
    fn is_cancelled(&self) -> bool {
        self.lock().requested
    }

    /// 取消しの要求前なら `f` を実行して `Some`、要求済みなら実行せず `None`。
    /// `f` の間はロックを保持せず、実行中の件数として数える。
    fn run_unless_cancelled<T>(&self, f: impl FnOnce() -> T) -> Option<T> {
        let in_flight = {
            let mut g = self.lock();
            if g.requested {
                return None;
            }
            g.in_flight = g.in_flight.saturating_add(1);
            InFlight(self)
        };
        let out = f();
        drop(in_flight);
        Some(out)
    }
}

/// 起動済みのリーダースレッド群への取っ手。捕捉を止める・終端を待つ唯一の手段である。
///
/// [`LogCapture::drain`]・[`LogCapture::cancel`] を呼ばずに破棄した場合、捕捉は取り消されない（リーダーは EOF まで
/// sink へ追記を続け、以後は止める手段が無くなる）。そのため [`crate::run::monitor_with_capture`] は、
/// 終端待ちをしなかった全経路（停止要求・監視の失敗）で本取っ手を呼び出し側へ返す。
pub struct LogCapture {
    rx: mpsc::Receiver<(StreamKind, StreamSummary)>,
    expected: usize,
    cancel: Arc<CancelGate>,
    /// [`LogCapture::cancel`] が、取消し後に受理済みの行を書き出すために保持する（TASK-164.3・SUP-7）。
    sink: Arc<dyn LogSink>,
    /// flush スレッドの同時生存数を制限するための予算（[`OutputStreams`] の予算と同じカウンタを共有する）。
    budget: ReaderBudget,
}

impl std::fmt::Debug for LogCapture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogCapture")
            .field("streams", &self.expected)
            .field("cancelled", &self.cancel.is_cancelled())
            .finish()
    }
}

impl LogCapture {
    /// ストリームごとにリーダースレッドを起動する。
    ///
    /// 全スレッドの起動に成功してから一斉に読み取りを開始させる（起動ゲート）。途中のスレッド起動失敗は `Internal` で、
    /// 既に起動したスレッドはゲートの解放前に終了し、一行も読まず sink へも書かない（部分起動のまま走り続けない）。
    /// この失敗経路ではストリームは破棄される。破棄させたくない場合は [`LogCapture::start_from`] を使う。
    pub fn start(mut streams: OutputStreams, sink: Arc<dyn LogSink>) -> Result<Self, TraitError> {
        Self::start_from(&mut streams, sink)
    }

    /// [`LogCapture::start`] の可変参照版。スレッド起動に失敗した場合、ストリームは `streams` へ戻され
    /// 一行も読まれていないため、呼び出し側が捕捉を再試行できる（成功時は中身が取り出されて空になる）。
    /// [`crate::run::monitor_with_capture`] が開始失敗後の再試行を可能にするために使う。
    pub fn start_from(
        streams: &mut OutputStreams,
        sink: Arc<dyn LogSink>,
    ) -> Result<Self, TraitError> {
        Self::start_bounded(streams, sink, None)
    }

    /// [`LogCapture::start_from`] に出力の tap（[`tap`] モジュール）を付けて始める。tap は捕捉 1 つにつき 1 つで、
    /// ハブ（[`crate::log_pipeline::CaptureHub`]）が購読と閉鎖を担う（#4072・SUP-7）。
    pub(crate) fn start_with_tap(
        streams: &mut OutputStreams,
        sink: Arc<dyn LogSink>,
        tap: Arc<tap::OutputTap>,
    ) -> Result<Self, TraitError> {
        Self::start_bounded(streams, sink, Some(tap))
    }

    /// 本体。`streams` が持つ [`ReaderBudget`] で生存リーダー数を制限する。
    fn start_bounded(
        streams: &mut OutputStreams,
        sink: Arc<dyn LogSink>,
        tap: Option<Arc<tap::OutputTap>>,
    ) -> Result<Self, TraitError> {
        type Slot = Arc<Mutex<Option<Box<dyn Read + Send>>>>;
        // ストリームを取り出す前に枠を確保する。上限超過ならストリームは呼び出し側に残る。
        let wanted = usize::from(streams.stdout.is_some()) + usize::from(streams.stderr.is_some());
        let Some(mut reader_slots) = streams.budget.reserve(wanted) else {
            return Err(TraitError::new(
                ErrorCode::Unavailable,
                "too many log reader threads are still alive",
            ));
        };
        let cancel = Arc::new(CancelGate::default());
        let (tx, rx) = mpsc::channel();
        let mut gates: Vec<mpsc::Sender<()>> = Vec::new();
        let mut slots: Vec<(StreamKind, Slot)> = Vec::new();
        for (kind, stream) in [
            (StreamKind::Stdout, streams.stdout.take()),
            (StreamKind::Stderr, streams.stderr.take()),
        ] {
            if let Some(stream) = stream {
                slots.push((kind, Arc::new(Mutex::new(Some(stream)))));
            }
        }
        let mut failed = false;
        for (kind, slot) in &slots {
            let kind = *kind;
            let slot = Arc::clone(slot);
            let tx = tx.clone();
            let sink = Arc::clone(&sink);
            let cancel = Arc::clone(&cancel);
            let tap = tap.clone();
            let reader_slot = reader_slots.pop();
            let (gate_tx, gate_rx) = mpsc::channel::<()>();
            // 失敗時は gates が drop され、起動済みスレッドの recv が Err になって終了する（stream は slot に残る）。
            let spawned = std::thread::Builder::new()
                .name(format!("supervisor-log-{}", kind.as_str()))
                .spawn(move || {
                    // 中止・早期 return・panic の巻き戻しでもスコープ終了時に枠を返す。正常系は下で送信前に明示的に手放す。
                    let reader_slot = reader_slot;
                    // ゲートが解放されずに閉じた（部分起動の中止）なら、stream に触れず終わる。
                    if gate_rx.recv().is_err() {
                        return;
                    }
                    let stream = slot.lock().ok().and_then(|mut g| g.take());
                    let Some(stream) = stream else { return };
                    drop(slot);
                    let summary = pump(stream, kind, sink.as_ref(), &cancel, tap.as_deref());
                    // 結果を送ってから資源を持ち続けると、drain が Ok で戻った時点で枠が戻っておらず
                    // quiesce 後の budget.live() が 0 にならない窓ができる（#3453 と同じ型。#3507・SUP-7・REPAIR-5）。
                    // そのため送信の前に枠と sink / cancel の参照を手放す。
                    drop(sink);
                    drop(cancel);
                    drop(tap);
                    drop(reader_slot);
                    // 受信側が drain を諦めて破棄済みなら送信失敗は無視してよい。
                    let _ = tx.send((kind, summary));
                });
            if spawned.is_err() {
                failed = true;
                break;
            }
            gates.push(gate_tx);
        }
        if failed {
            drop(gates);
            for (kind, slot) in slots {
                let stream = slot.lock().ok().and_then(|mut g| g.take());
                match kind {
                    StreamKind::Stdout => streams.stdout = stream,
                    StreamKind::Stderr => streams.stderr = stream,
                }
            }
            return Err(TraitError::new(
                ErrorCode::Internal,
                "failed to spawn log reader thread",
            ));
        }
        let expected = gates.len();
        for gate in gates {
            // スレッドは gate_rx を保持して待機中のため送信は失敗しない。失敗しても当該スレッドが既に終了しているだけ。
            let _ = gate.send(());
        }
        Ok(Self {
            rx,
            expected,
            cancel,
            sink,
            budget: streams.budget.clone(),
        })
    }

    /// 全ストリームが EOF になるまで `timeout` を上限に待つ。期限切れは `Timeout`、
    /// [`MAX_DRAIN_TIMEOUT`] を超える `timeout`（`Duration::MAX` 等）は `InvalidArgument`。
    ///
    /// `Err` を返す全経路で、返る前に捕捉を取り消す（`self` を消費するため、呼び出し側は後から止められない）。
    /// 取消しの要求後に新しい追記は始まらず、リーダーは次に `read` が戻った時点で終了する。
    ///
    /// `Ok` で戻った時点で、EOF まで読み切ったリーダーは読み取り枠と sink への参照を手放し終えている
    /// （スレッド自体の終了は保証しない。SUP-7・REPAIR-5・#3507）。
    ///
    /// EOF は `timeout` いっぱいまで待つ（期限内に届いた EOF は成功）。sink の追記が止まっていても `timeout` 以内に
    /// 返る（REPAIR-5）ため、期限切れでは実行中の追記の完了を待たない。その時点で実行中だった追記
    /// （ストリームあたり高々 1 件）だけは、`Err` が返った後に完了し得る（module doc 参照）。
    pub fn drain(self, timeout: Duration) -> Result<CaptureSummary, TraitError> {
        let started = Instant::now();
        // 公開 API のため直接呼ばれうる。上限超は拒否し、Duration::MAX 等で加算が溢れても panic しない。
        let deadline = if timeout > MAX_DRAIN_TIMEOUT {
            None
        } else {
            started.checked_add(timeout)
        };
        let Some(deadline) = deadline else {
            // 不正な timeout でも取り消してから返す。待つのは固定の猶予まで。
            let until = started
                .checked_add(CANCEL_SETTLE_TIMEOUT)
                .unwrap_or(started);
            if self.cancel.cancel(until) {
                // 取消しが収束したら、受理済みの行を書き出す（SUP-7。リーダーは取消し後に flush しない）。
                // flush の失敗は InvalidArgument を優先するため捨てる。待つのは固定の猶予まで（REPAIR-5）。
                let now = Instant::now();
                let until = now.checked_add(CANCEL_SETTLE_TIMEOUT).unwrap_or(now);
                let _ = flush_bounded(&self.sink, &self.budget, until);
            }
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "drain timeout is too large",
            ));
        };
        let result = self.wait_all(deadline);
        if result.is_err() {
            // 期限（deadline）を超えては待たない。期限切れの場合は取消しを要求するだけで返る。
            let settled = self.cancel.cancel(deadline);
            if settled {
                // 受理済みの行を書き出す（リーダーは取消し後に flush しないため、ここで行わないと sink 内バッファに残る。SUP-7）。
                // flush の失敗は元のエラーを優先するため捨てる。追加の猶予は設けず、drain の期限（deadline）
                // までに限る（REPAIR-5）。期限が尽きていれば待たずに戻り、flush は別スレッドで完了し得る。
                let _ = flush_bounded(&self.sink, &self.budget, deadline);
            }
        }
        result
    }

    /// EOF を待たずに捕捉を取り消す（プロセスが生存したまま監視をやめる場合等。REPAIR-5）。
    ///
    /// 取消しの要求後に新しい追記は始まらず、リーダーは次に `read` が戻った時点で終了する。実行中の追記の完了は
    /// [`CANCEL_SETTLE_TIMEOUT`] まで待つ。待ち切れなかった場合は `Timeout`（取消し自体は成立しており、
    /// 実行中だった追記〔ストリームあたり高々 1 件〕だけが後から完了し得る）。ストリームは取り戻せない。
    ///
    /// 契約（SUP-7）: 実行中の追記が終わった（`Ok` を返す）場合、返る前に [`LogSink::flush_outcome`] を呼び、受理済みの行を
    /// 書き出す（リーダーは取消し後に flush しないため、ここで行わないと sink 内バッファの行が見えないまま失われる）。
    /// この時点でリーダーによる sink 呼び出しは無いので競合しない。flush の失敗はその `Err` を返す。
    /// flush は別スレッドで実行し、さらに [`CANCEL_SETTLE_TIMEOUT`] まで待つ（超過は `Timeout`。最大でも合計 2 倍の猶予で戻る。
    /// 超過した flush は別スレッドで完了し得る）。
    pub fn cancel(self) -> Result<(), TraitError> {
        let now = Instant::now();
        let until = now.checked_add(CANCEL_SETTLE_TIMEOUT).unwrap_or(now);
        if self.cancel.cancel(until) {
            // flush にも固定の猶予で期限を設ける（止まった sink で呼び出しスレッドが戻らなくならないように。REPAIR-5）。
            let now = Instant::now();
            let until = now.checked_add(CANCEL_SETTLE_TIMEOUT).unwrap_or(now);
            flush_bounded(&self.sink, &self.budget, until)
        } else {
            Err(TraitError::new(
                ErrorCode::Timeout,
                "timed out waiting for in-flight log append to finish",
            ))
        }
    }

    /// [`LogCapture::drain`] の EOF 待ち本体（取消しは呼び出し元が行う）。
    fn wait_all(&self, deadline: Instant) -> Result<CaptureSummary, TraitError> {
        let mut out = CaptureSummary::default();
        for _ in 0..self.expected {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match self.rx.recv_timeout(remaining) {
                Ok((StreamKind::Stdout, s)) => out.stdout = Some(s),
                Ok((_, s)) => out.stderr = Some(s),
                Err(RecvTimeoutError::Timeout) => {
                    return Err(TraitError::new(
                        ErrorCode::Timeout,
                        "timed out waiting for log streams to reach EOF",
                    ));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(TraitError::new(
                        ErrorCode::Internal,
                        "log reader thread terminated unexpectedly",
                    ));
                }
            }
        }
        Ok(out)
    }
}

/// 行バッファ（上限付き）と集計を持ち、読んだチャンクを行へ分割して sink へ渡す。
struct LineSplitter<'a> {
    kind: StreamKind,
    sink: &'a dyn LogSink,
    cancel: &'a CancelGate,
    /// 取消しを検知した（以後は sink へ渡さない）。
    cancelled: bool,
    /// sink の追記が失敗した（以後は sink を呼ばず、読み捨てる）。
    sink_failed: bool,
    /// 現在の行の断片のどれかが未受理（[`SinkOutcome::Unaccepted`]）だった（終端で 1 回だけ数える）。
    line_unaccepted: bool,
    buf: Vec<u8>,
    /// 現在の行の断片の通し番号（次に渡す断片の `index`）。
    index: u64,
    /// 現在の行の先頭断片（`index > 0` の間だけ保持。行の終端・破棄・取消しで解放する）。
    head: Vec<u8>,
    /// `buf` の中身を最後に受け取った read の時刻（次に渡す断片の `at`）。
    read_at: SystemTime,
    summary: StreamSummary,
}

impl LineSplitter<'_> {
    fn feed(&mut self, chunk: &[u8]) {
        // 前の read で満杯になった `buf` は、この read の中身を取り込む前にその read の時刻で渡す。
        let at = SystemTime::now();
        let mut segs = chunk.split(|b| *b == b'\n').peekable();
        while let Some(seg) = segs.next() {
            let mut rest = seg;
            while !rest.is_empty() {
                if self.cancelled {
                    return;
                }
                // 満杯の状態で LF 以外の次のバイトが来て初めて Continued を渡す（ちょうど上限の行は 1 断片）。
                if self.buf.len() >= MAX_LINE_BYTES {
                    self.emit_part(PartEnd::Continued);
                    if self.cancelled {
                        return;
                    }
                }
                self.read_at = at;
                let room = MAX_LINE_BYTES.saturating_sub(self.buf.len());
                let (now, later) = rest
                    .split_at_checked(room.min(rest.len()))
                    .unwrap_or((rest, &[]));
                self.buf.extend_from_slice(now);
                rest = later;
            }
            if self.cancelled {
                return;
            }
            if segs.peek().is_some() {
                self.read_at = at;
                self.emit_part(PartEnd::Lf);
            }
        }
    }

    /// 未完了の行バッファを sink へ渡さずに破棄する（読み取りエラー時）。行としては数え、届かなかった行数に計上する。
    fn discard_partial(&mut self) {
        if self.buf.is_empty() && self.index == 0 {
            return;
        }
        self.summary.lines = self.summary.lines.saturating_add(1);
        self.summary.discarded_lines = self.summary.discarded_lines.saturating_add(1);
        if self.index > 0 {
            self.summary.truncated_lines = self.summary.truncated_lines.saturating_add(1);
        }
        self.buf.clear();
        self.head = Vec::new();
        self.index = 0;
        self.line_unaccepted = false;
    }

    /// sink のバッファを書き出す。取消し・失敗の扱いは [`Self::emit`] と同じ（取消し後・失敗後は呼ばない）。
    /// 失敗は `error_code` に載せる（受理済みの行は遡って数え直さない。モジュール doc 参照）。
    fn flush_sink(&mut self) {
        if self.cancelled || self.sink_failed {
            return;
        }
        match self
            .cancel
            .run_unless_cancelled(|| self.sink.flush_outcome())
        {
            None => self.cancelled = true,
            Some(Err(e)) => {
                self.summary.error_code.get_or_insert(e.code());
                self.sink_failed = true;
            }
            Some(Ok(SinkOutcome::Unaccepted(code))) => {
                self.summary.error_code.get_or_insert(code);
            }
            Some(Ok(SinkOutcome::Accepted)) => {}
        }
    }

    /// 作業バッファを 1 断片として [`LogSink::append_part_outcome`] へ渡す。取消し・失敗の扱いは従来の 1 行追記と同じ。
    /// 終端（`Lf`・`Eof`）で行を集計し、状態を初期化する（`Continued` は先頭断片を保持して次へ進む）。
    fn emit_part(&mut self, end: PartEnd) {
        if !self.sink_failed {
            let part = LinePart {
                index: self.index,
                end,
                head: if self.index == 0 { &[] } else { &self.head },
                at: self.read_at,
            };
            // 取消しの確認と「実行中」の計上を不可分にする（要求後に新しい追記を始めない）。
            let Some(appended) = self
                .cancel
                .run_unless_cancelled(|| self.sink.append_part_outcome(self.kind, &self.buf, part))
            else {
                self.cancelled = true;
                self.buf.clear();
                self.head = Vec::new();
                return;
            };
            match appended {
                Ok(SinkOutcome::Accepted) => {}
                // 捕捉は止めず、行の終端で 1 回だけ数える。
                Ok(SinkOutcome::Unaccepted(code)) => {
                    self.summary.error_code.get_or_insert(code);
                    self.line_unaccepted = true;
                }
                Err(e) => {
                    // 読み取りは続ける（パイプを詰まらせない）が、以後このストリームでは sink を呼ばない。
                    self.summary.error_code.get_or_insert(e.code());
                    self.sink_failed = true;
                }
            }
        }
        if end == PartEnd::Continued {
            if self.index == 0 {
                let mut head = Vec::new();
                head.reserve_exact(self.buf.len());
                head.extend_from_slice(&self.buf);
                self.head = head;
            }
            self.buf.clear();
            self.index = self.index.saturating_add(1);
            return;
        }
        if self.sink_failed || self.line_unaccepted {
            self.summary.discarded_lines = self.summary.discarded_lines.saturating_add(1);
        }
        self.summary.lines = self.summary.lines.saturating_add(1);
        if self.index > 0 {
            self.summary.truncated_lines = self.summary.truncated_lines.saturating_add(1);
        }
        self.buf.clear();
        self.head = Vec::new();
        self.index = 0;
        self.line_unaccepted = false;
    }
}

/// `sink.flush_outcome()` を別スレッドで実行し、`until` まで結果を待つ。超過は `Timeout`、スレッド起動失敗は `Internal`。
/// 超過した flush はスレッド側で完了し得る（呼び出しスレッドは止まらない。REPAIR-5）。
/// 戻らない flush が溜まらないよう、`budget` の flush 枠（[`MAX_LIVE_FLUSHERS`]）を確保できなければ
/// スレッドを起動せず `Unavailable` を返す。枠はスレッド終了時に戻る。
fn flush_bounded(
    sink: &Arc<dyn LogSink>,
    budget: &ReaderBudget,
    until: Instant,
) -> Result<(), TraitError> {
    let Some(flush_slot) = budget.reserve_flusher() else {
        return Err(TraitError::new(
            ErrorCode::Unavailable,
            "too many log flush threads are still alive",
        ));
    };
    let (tx, rx) = mpsc::channel();
    let sink = Arc::clone(sink);
    let spawned = std::thread::Builder::new()
        .name("supervisor-log-flush".to_string())
        .spawn(move || {
            let _flush_slot = flush_slot;
            // 受信側が待ち切れず破棄済みなら送信失敗は無視してよい。
            // 取消し後の flush は捕捉を続けないため、未受理は失敗として返す。
            let r = sink.flush_outcome().and_then(|o| match o {
                SinkOutcome::Accepted => Ok(()),
                SinkOutcome::Unaccepted(code) => {
                    Err(TraitError::new(code, "log sink did not accept flush"))
                }
            });
            let _ = tx.send(r);
        });
    if spawned.is_err() {
        return Err(TraitError::new(
            ErrorCode::Internal,
            "failed to spawn log flush thread",
        ));
    }
    match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
        Ok(r) => r,
        Err(RecvTimeoutError::Timeout) => Err(TraitError::new(
            ErrorCode::Timeout,
            "timed out waiting for log sink flush",
        )),
        Err(RecvTimeoutError::Disconnected) => Err(TraitError::new(
            ErrorCode::Internal,
            "log flush thread terminated unexpectedly",
        )),
    }
}

/// `pump` の全出口でそのストリームの tap を閉じるガード（#4072・SUP-7）。
struct TapStreamGuard<'a> {
    tap: Option<&'a tap::OutputTap>,
    kind: StreamKind,
}

impl Drop for TapStreamGuard<'_> {
    fn drop(&mut self) {
        if let Some(tap) = self.tap {
            tap.end_stream(self.kind);
        }
    }
}

/// 1 ストリームを EOF まで読み、行単位で sink へ渡す。
fn pump(
    mut stream: Box<dyn Read + Send>,
    kind: StreamKind,
    sink: &dyn LogSink,
    cancel: &CancelGate,
    tap: Option<&tap::OutputTap>,
) -> StreamSummary {
    // どの出口（EOF・読み取りエラー・取り消し・panic）でも購読者の端を落として EOF を伝える（#4072）。
    let _tap_end = TapStreamGuard { tap, kind };
    let mut sp = LineSplitter {
        kind,
        sink,
        cancel,
        cancelled: false,
        sink_failed: false,
        line_unaccepted: false,
        buf: Vec::new(),
        index: 0,
        head: Vec::new(),
        read_at: SystemTime::now(),
        summary: StreamSummary::default(),
    };
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    loop {
        // 直前のチャンクの処理中に取り消された場合に、次の read（ブロックし得る）へ進まない。
        // sink の失敗後は追記時の確認を通らないため、ここで必ず確認する。
        if sp.cancelled || cancel.is_cancelled() {
            return sp.summary;
        }
        let r = stream.read(&mut chunk);
        // drain が取り消した後は、読めたデータも sink へ渡さず終了する（スレッド・ストリームの回収）。
        if cancel.is_cancelled() {
            return sp.summary;
        }
        match r {
            Ok(0) => break,
            Ok(n) => {
                sp.summary.bytes = sp.summary.bytes.saturating_add(n as u64);
                if let Some(data) = chunk.get(..n) {
                    sp.feed(data);
                }
                // 読むたびに書き出す。満杯の read の直後に書き手が止まっても、次の read（ブロックし得る）の前に
                // 受理済みの行が必ず書き出される（時間上限の無い滞留を作らない）。まとめ書きは sink 内のバッファが担う。
                sp.flush_sink();
                // sink を優先し、append と flush が戻った後に生のチャンクを購読者へ複製する。取り消し後は流さない。
                // sink が失敗して読み捨てに入っていても流し続ける（背圧なしのため読み捨ての前提を壊さない。#4072）。
                if let Some(tap) = tap
                    && !sp.cancelled
                    && !cancel.is_cancelled()
                    && let Some(data) = chunk.get(..n)
                {
                    tap.publish(kind, data);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                sp.summary.error_code.get_or_insert(ErrorCode::Internal);
                // LF にも EOF にも達していない末尾は、欠けた内容を正常な行として残さないよう破棄する。
                sp.discard_partial();
                break;
            }
        }
    }
    if (!sp.buf.is_empty() || sp.index > 0) && !sp.cancelled {
        sp.emit_part(PartEnd::Eof);
    }
    // EOF・読み取りエラーの単一出口。summary を返す（＝ drain 側が完了を観測する）前に書き出す。
    sp.flush_sink();
    sp.summary
}

/// テスト用: `read` に入るたびに通知する Read ラッパー（#1416・SUP-1・TASK-157.7・REPAIR-5。`logs.rs` と
/// `run.rs` のテストから呼ばれる）。
///
/// `pump` は read の前に取消しを確認し、取消し済みなら読まずに終了して読み端を閉じる。リーダースレッドが
/// 最初の read に入る前にテストが取消すと、その後の書き込みは `BrokenPipe` になり「取消し後に届いたデータを
/// 追記しない」検証が空振りする。この通知を待ってから取消せば、リーダーは read でブロックしたまま読み端を
/// 保持するので、遅れた書き込みは必ず成功し、取消し後の経路を毎回通る。
#[cfg(test)]
pub(crate) struct NotifyingRead {
    inner: Box<dyn Read + Send>,
    entered: std::sync::mpsc::Sender<()>,
}

#[cfg(test)]
impl Read for NotifyingRead {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // 受信側が既に落ちていても読み込み自体は続ける。
        let _ = self.entered.send(());
        self.inner.read(buf)
    }
}

/// `reader` を包み、read 進入の通知を受ける受信側と合わせて返す（[`NotifyingRead`]）。
#[cfg(test)]
pub(crate) fn notify_on_read(
    reader: impl Read + Send + 'static,
) -> (Box<dyn Read + Send>, std::sync::mpsc::Receiver<()>) {
    let (tx, rx) = std::sync::mpsc::channel();
    (
        Box::new(NotifyingRead {
            inner: Box::new(reader),
            entered: tx,
        }),
        rx,
    )
}

/// テスト用: read 進入の通知を最大 10 秒待つ（REPAIR-5。超過はハングさせず失敗にする）。
#[cfg(test)]
pub(crate) fn wait_read_entered(rx: &std::sync::mpsc::Receiver<()>) {
    rx.recv_timeout(Duration::from_secs(10))
        .expect("reader never entered read");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};

    fn boxed(data: &[u8]) -> Option<Box<dyn Read + Send>> {
        Some(Box::new(Cursor::new(data.to_vec())))
    }

    fn run(
        stdout: Option<Box<dyn Read + Send>>,
        stderr: Option<Box<dyn Read + Send>>,
    ) -> (Arc<MemoryLogSink>, CaptureSummary) {
        let sink = Arc::new(MemoryLogSink::default());
        let budget = ReaderBudget::with_max_limit();
        let cap =
            LogCapture::start(OutputStreams::new(&budget, stdout, stderr), sink.clone()).unwrap();
        let sum = cap.drain(Duration::from_secs(10)).unwrap();
        // EOF まで読み切ったリーダーは結果の送信前に枠を返す（待たずに照合する。#3507）。
        assert_eq!(budget.live(), 0);
        (sink, sum)
    }

    /// SUP-7・SUP-1・REPAIR-5・#3507（#3453 と同じ型）: リーダーは結果の送信前に読み取り枠と sink の
    /// 参照を手放す。`drain` が `Ok` で戻った直後に、待たずに同期的に照合する（300 回繰り返す）。
    #[test]
    fn sup7_3507_reader_releases_slot_and_sink_before_reporting() {
        for i in 0..300 {
            let budget = ReaderBudget::new(2).unwrap();
            let sink = Arc::new(MemoryLogSink::default());
            let cap = LogCapture::start(
                OutputStreams::new(&budget, boxed(b"a\n"), boxed(b"b\n")),
                sink.clone(),
            )
            .unwrap();
            let sum = cap.drain(Duration::from_secs(10)).unwrap();
            assert_eq!(budget.live(), 0, "round {i}");
            assert_eq!(Arc::strong_count(&sink), 1, "round {i}");
            assert_eq!(sum.stdout().unwrap().lines(), 1_u64, "round {i}");
            assert_eq!(sum.stderr().unwrap().lines(), 1_u64, "round {i}");
        }
    }

    /// `budget.live()` が `want` になるのを最大 10 秒待ち、最後に観測した値を返す。
    fn wait_live(budget: &ReaderBudget, want: usize) -> usize {
        let start = Instant::now();
        while budget.live() != want && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(5));
        }
        budget.live()
    }

    /// 開いたままのパイプを 1 本捕捉し、`drain` を期限切れ（50ms）にして残存リーダーを 1 本作る。
    /// 戻り値の writer を保持している間、リーダーは `read` でブロックし続ける。
    fn leave_stuck_reader(budget: &ReaderBudget, sink: Arc<MemoryLogSink>) -> std::io::PipeWriter {
        let (reader, writer) = std::io::pipe().unwrap();
        let cap = LogCapture::start(
            OutputStreams::new(budget, Some(Box::new(reader)), None),
            sink,
        )
        .unwrap();
        let err = cap.drain(Duration::from_millis(50)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Timeout);
        writer
    }

    fn line(stream: StreamKind, s: &[u8]) -> CapturedLine {
        CapturedLine {
            stream,
            bytes: s.to_vec(),
        }
    }

    /// SUP-1・SUP-7・REPAIR-5: 捨て sink でも出力を EOF まで読み切り、パイプを詰まらせない（行は記録しない）。
    #[test]
    fn sup7_discard_sink_reads_all_output_and_drops_lines() {
        let big = vec![b'x'; 200_000];
        let mut data = big.clone();
        data.push(b'\n');
        let budget = ReaderBudget::with_max_limit();
        let cap = LogCapture::start(
            OutputStreams::new(&budget, boxed(&data), None),
            Arc::new(DiscardLogSink),
        )
        .unwrap();
        let sum = cap.drain(Duration::from_secs(10)).unwrap();
        assert!(sum.stdout().unwrap().error_code().is_none());
        assert_eq!(wait_live(&budget, 0), 0);
    }

    /// REPAIR-5・TASK-157.7: 溢れる timeout は panic せず InvalidArgument を返す。
    #[test]
    fn sup1_task157_7_drain_rejects_overflowing_timeout() {
        let cap = LogCapture::start(
            OutputStreams::none(&ReaderBudget::with_max_limit()),
            Arc::new(MemoryLogSink::default()),
        )
        .unwrap();
        let err = cap.drain(Duration::MAX).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(err.message(), "drain timeout is too large");
    }

    /// REPAIR-5・TASK-157.7: 溢れる timeout で返る前にも捕捉を取り消す。以後に届いた出力は sink へ追記されず、
    /// リーダーは終了して枠を返す。
    #[test]
    fn sup1_task157_7_drain_overflowing_timeout_cancels_capture() {
        let budget = ReaderBudget::new(1).unwrap();
        let (reader, mut writer) = std::io::pipe().unwrap();
        let (reader, entered_rx) = notify_on_read(reader);
        let sink = Arc::new(MemoryLogSink::default());
        let cap = LogCapture::start(
            OutputStreams::new(&budget, Some(reader), None),
            sink.clone(),
        )
        .unwrap();
        assert_eq!(budget.live(), 1);
        // read 進入前の取消しは読み端を閉じて BrokenPipe を招くので、進入を待ってから取消す（#1416）。
        wait_read_entered(&entered_rx);
        let err = cap.drain(Duration::MAX).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        writer.write_all(b"late1\nlate2\n").unwrap();
        assert_eq!(wait_live(&budget, 0), 0);
        assert_eq!(sink.snapshot().unwrap(), Vec::<CapturedLine>::new());
        drop(writer);
    }

    /// REPAIR-5・TASK-157.7: 期限切れより前に届いた行は残り、期限切れ（Timeout）より後に届いた行は 1 行も追記されない。
    #[test]
    fn sup1_task157_7_no_append_after_drain_timeout() {
        let budget = ReaderBudget::new(1).unwrap();
        let (reader, mut writer) = std::io::pipe().unwrap();
        let (reader, entered_rx) = notify_on_read(reader);
        let sink = Arc::new(MemoryLogSink::default());
        let cap = LogCapture::start(
            OutputStreams::new(&budget, Some(reader), None),
            sink.clone(),
        )
        .unwrap();
        writer.write_all(b"before\n").unwrap();
        let start = Instant::now();
        while sink.snapshot().unwrap().is_empty() && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(5));
        }
        // 1 回目の read は "before" を返した read。2 回目の進入でリーダーが次の read でブロックし、読み端を
        // 保持し続けることが確定する（#1416）。
        wait_read_entered(&entered_rx);
        wait_read_entered(&entered_rx);
        // EOF は timeout（200ms）いっぱいまで待つ（手前で打ち切らない）。
        let drain_started = Instant::now();
        let err = cap.drain(Duration::from_millis(200)).unwrap_err();
        let waited = drain_started.elapsed();
        assert!(waited >= Duration::from_millis(200), "{waited:?}");
        assert_eq!(err.code(), ErrorCode::Timeout);
        assert_eq!(
            err.message(),
            "timed out waiting for log streams to reach EOF"
        );
        // 取消し後の書き込み。リーダーは read でブロック中で読み端が開いているので必ず成功する。
        writer.write_all(b"after1\nafter2\n").unwrap();
        assert_eq!(wait_live(&budget, 0), 0);
        assert_eq!(
            sink.snapshot().unwrap(),
            vec![line(StreamKind::Stdout, b"before")],
        );
        drop(writer);
    }

    /// REPAIR-5・TASK-157.7: 期限内に届いた EOF は成功として扱う（drain を始めてから 100ms 後に末尾行を書いて閉じても、
    /// 期限 10 秒の drain は集計〔2 行・10 バイト〕を返し、末尾行も sink に届く）。
    #[test]
    fn sup1_task157_7_drain_succeeds_when_eof_arrives_before_deadline() {
        let budget = ReaderBudget::new(1).unwrap();
        let (reader, mut writer) = std::io::pipe().unwrap();
        let sink = Arc::new(MemoryLogSink::default());
        let cap = LogCapture::start(
            OutputStreams::new(&budget, Some(Box::new(reader)), None),
            sink.clone(),
        )
        .unwrap();
        writer.write_all(b"head\n").unwrap();
        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            writer.write_all(b"tail\n").unwrap();
        });
        let sum = cap.drain(Duration::from_secs(10)).unwrap();
        closer.join().unwrap();
        assert_eq!(sum.stdout().unwrap().lines(), 2);
        assert_eq!(sum.stdout().unwrap().bytes(), 10);
        assert_eq!(
            sink.snapshot().unwrap(),
            vec![
                line(StreamKind::Stdout, b"head"),
                line(StreamKind::Stdout, b"tail")
            ]
        );
    }

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    /// REPAIR-5・TASK-157.7: 取消しの要求後は追記を実行しない。
    #[test]
    fn sup1_task157_7_cancel_gate_rejects_append_after_cancel() {
        let gate = CancelGate::default();
        assert_eq!(gate.run_unless_cancelled(|| 7), Some(7));
        assert!(!gate.is_cancelled());
        assert!(gate.cancel(far()));
        assert!(gate.is_cancelled());
        assert_eq!(gate.run_unless_cancelled(|| 7), None);
    }

    /// REPAIR-5・TASK-157.7: 期限に余裕があれば、取消しは実行中の追記（200ms）の完了を待ってから true で返る。
    /// 返った時点で追記は完了済み（done = 1）で、以後の追記は実行されない。
    #[test]
    fn sup1_task157_7_cancel_gate_waits_for_in_flight_append() {
        let gate = Arc::new(CancelGate::default());
        let done = Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let t = {
            let (gate, done) = (Arc::clone(&gate), Arc::clone(&done));
            std::thread::spawn(move || {
                gate.run_unless_cancelled(|| {
                    entered_tx.send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(200));
                    done.fetch_add(1, Ordering::SeqCst);
                })
            })
        };
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(gate.cancel(far()));
        assert_eq!(done.load(Ordering::SeqCst), 1);
        assert_eq!(t.join().unwrap(), Some(()));
        assert_eq!(gate.run_unless_cancelled(|| 7), None);
    }

    /// REPAIR-5・TASK-157.7: 追記が止まっていても取消しは期限（50ms）で false を返し、無期限に待たない。
    /// 追記が panic しても実行中の件数は戻る（次の取消しは待たずに true）。
    #[test]
    fn sup1_task157_7_cancel_gate_does_not_wait_past_deadline() {
        let gate = Arc::new(CancelGate::default());
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let t = {
            let gate = Arc::clone(&gate);
            std::thread::spawn(move || {
                gate.run_unless_cancelled(|| {
                    entered_tx.send(()).unwrap();
                    let _ = release_rx.recv();
                    panic!("fake sink panic");
                })
            })
        };
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let start = Instant::now();
        assert!(!gate.cancel(Instant::now() + Duration::from_millis(50)));
        let waited = start.elapsed();
        assert!(waited >= Duration::from_millis(50), "{waited:?}");
        assert!(waited < Duration::from_secs(5), "{waited:?}");
        assert_eq!(gate.run_unless_cancelled(|| 7), None);
        release_tx.send(()).unwrap();
        assert!(t.join().is_err());
        assert!(gate.cancel(far()));
    }

    /// REPAIR-5・TASK-157.7: cancel は EOF を待たずに捕捉を止める。以後に届いた行は追記されず、リーダーは終了して枠を返す。
    #[test]
    fn sup1_task157_7_cancel_stops_capture_without_eof() {
        let budget = ReaderBudget::new(1).unwrap();
        let (reader, mut writer) = std::io::pipe().unwrap();
        let (reader, entered_rx) = notify_on_read(reader);
        let sink = Arc::new(MemoryLogSink::default());
        let cap = LogCapture::start(
            OutputStreams::new(&budget, Some(reader), None),
            sink.clone(),
        )
        .unwrap();
        assert_eq!(
            format!("{cap:?}"),
            "LogCapture { streams: 1, cancelled: false }"
        );
        // read 進入前の取消しは読み端を閉じて BrokenPipe を招くので、進入を待ってから取消す（#1416）。
        wait_read_entered(&entered_rx);
        assert_eq!(cap.cancel(), Ok(()));
        writer.write_all(b"late\n").unwrap();
        assert_eq!(wait_live(&budget, 0), 0);
        assert_eq!(sink.snapshot().unwrap(), Vec::<CapturedLine>::new());
        drop(writer);
    }

    /// 解放されるまで追記が戻らない sink。追記に入ったことを `entered` で知らせ、完了した行だけを `done` に残す。
    struct BlockingSink {
        entered: Mutex<mpsc::Sender<()>>,
        release: Mutex<mpsc::Receiver<()>>,
        done: Mutex<Vec<Vec<u8>>>,
        /// 解放後に失敗（`Unavailable`）を返すか。
        fail: bool,
    }
    impl LogSink for BlockingSink {
        fn append(&self, _: StreamKind, line: &[u8]) -> Result<(), TraitError> {
            let _ = self.entered.lock().unwrap().send(());
            let _ = self.release.lock().unwrap().recv();
            if self.fail {
                return Err(TraitError::new(ErrorCode::Unavailable, "fake sink failure"));
            }
            self.done.lock().unwrap().push(line.to_vec());
            Ok(())
        }
    }

    /// REPAIR-5・TASK-157.7: sink の失敗後（以後の行は追記時の取消し確認を通らない）でも、チャンクの処理中に
    /// 取り消されていれば次の read へ進まず終了する。パイプを開いたまま・追加の出力なしでも枠が 0 に戻る。
    #[test]
    fn sup1_task157_7_cancelled_reader_exits_after_sink_failure_without_another_read() {
        let budget = ReaderBudget::new(1).unwrap();
        let (reader, mut writer) = std::io::pipe().unwrap();
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let sink = Arc::new(BlockingSink {
            entered: Mutex::new(entered_tx),
            release: Mutex::new(release_rx),
            done: Mutex::new(Vec::new()),
            fail: true,
        });
        let cap = LogCapture::start(
            OutputStreams::new(&budget, Some(Box::new(reader)), None),
            sink.clone(),
        )
        .unwrap();
        writer.write_all(b"a\nb\nc\n").unwrap();
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        // 1 行目の追記中に期限切れ → 取消し。その後 1 行目が失敗で戻り、残りは sink を呼ばずに読み捨てられる。
        let err = cap.drain(Duration::from_millis(50)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Timeout);
        release_tx.send(()).unwrap();
        assert_eq!(wait_live(&budget, 0), 0);
        assert_eq!(*sink.done.lock().unwrap(), Vec::<Vec<u8>>::new());
        drop(writer);
    }

    /// REPAIR-5・TASK-157.7: sink の追記が止まっていても drain は timeout（200ms）で Timeout を返す。
    /// 返った後に sink へ届くのは実行中だった 1 行（"a"）だけで、同じチャンクで読めていた次の行（"b"）は追記されない。
    #[test]
    fn sup1_task157_7_drain_times_out_even_if_sink_append_blocks() {
        let budget = ReaderBudget::new(1).unwrap();
        let (reader, mut writer) = std::io::pipe().unwrap();
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let sink = Arc::new(BlockingSink {
            entered: Mutex::new(entered_tx),
            release: Mutex::new(release_rx),
            done: Mutex::new(Vec::new()),
            fail: false,
        });
        let cap = LogCapture::start(
            OutputStreams::new(&budget, Some(Box::new(reader)), None),
            sink.clone(),
        )
        .unwrap();
        writer.write_all(b"a\nb\n").unwrap();
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();

        let start = Instant::now();
        let err = cap.drain(Duration::from_millis(200)).unwrap_err();
        let waited = start.elapsed();
        assert_eq!(err.code(), ErrorCode::Timeout);
        assert_eq!(
            err.message(),
            "timed out waiting for log streams to reach EOF"
        );
        assert!(waited >= Duration::from_millis(200), "{waited:?}");
        assert!(waited < Duration::from_secs(5), "{waited:?}");
        assert_eq!(*sink.done.lock().unwrap(), Vec::<Vec<u8>>::new());
        // 止まった追記はリーダーと枠を占有し続ける（上限で数えられる）。
        assert_eq!(budget.live(), 1);

        // 追記が再開しても、完了するのは実行中だった 1 行だけ。パイプを閉じなくてもリーダーは終了する。
        release_tx.send(()).unwrap();
        assert_eq!(wait_live(&budget, 0), 0);
        assert_eq!(*sink.done.lock().unwrap(), vec![b"a".to_vec()]);
        drop(writer);
    }

    /// REPAIR-5・TASK-157.7: sink の追記が止まっていると cancel は猶予（100ms）で Timeout を返す（無期限に待たない）。
    /// 取消し自体は成立しており、後から届くのは実行中だった 1 行（"a"）だけ。
    #[test]
    fn sup1_task157_7_cancel_reports_timeout_if_sink_append_blocks() {
        let budget = ReaderBudget::new(1).unwrap();
        let (reader, mut writer) = std::io::pipe().unwrap();
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let sink = Arc::new(BlockingSink {
            entered: Mutex::new(entered_tx),
            release: Mutex::new(release_rx),
            done: Mutex::new(Vec::new()),
            fail: false,
        });
        let cap = LogCapture::start(
            OutputStreams::new(&budget, Some(Box::new(reader)), None),
            sink.clone(),
        )
        .unwrap();
        writer.write_all(b"a\nb\n").unwrap();
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let start = Instant::now();
        let err = cap.cancel().unwrap_err();
        let waited = start.elapsed();
        assert_eq!(err.code(), ErrorCode::Timeout);
        assert_eq!(
            err.message(),
            "timed out waiting for in-flight log append to finish"
        );
        assert!(waited >= Duration::from_millis(100), "{waited:?}");
        assert!(waited < Duration::from_secs(5), "{waited:?}");
        release_tx.send(()).unwrap();
        assert_eq!(wait_live(&budget, 0), 0);
        assert_eq!(*sink.done.lock().unwrap(), vec![b"a".to_vec()]);
        drop(writer);
    }

    /// 取消しの要求を観測するまで追記が戻らない sink。追記に入ったことを `entered` で知らせ、完了した行だけを
    /// `done` に残す。固定 sleep を使わないので、取消し要求と追記完了の前後関係がスケジューリングに左右されない
    /// （#1304）。`CancelGate::cancel` は待機中に mutex を手放すため、ここからの `is_cancelled()` はデッドロックしない。
    struct CancelAwareSink {
        entered: Mutex<mpsc::Sender<()>>,
        gate: Mutex<Option<Arc<CancelGate>>>,
        done: Mutex<Vec<Vec<u8>>>,
    }
    impl LogSink for CancelAwareSink {
        fn append(&self, _: StreamKind, line: &[u8]) -> Result<(), TraitError> {
            let _ = self.entered.lock().unwrap().send(());
            let gate = self.gate.lock().unwrap().clone();
            if let Some(gate) = gate {
                // 上限 10 秒（REPAIR-5）。超えたらハングさせず失敗にする。
                let start = Instant::now();
                while !gate.is_cancelled() {
                    assert!(
                        start.elapsed() < Duration::from_secs(10),
                        "cancel was never requested"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            self.done.lock().unwrap().push(line.to_vec());
            Ok(())
        }
    }

    /// REPAIR-5・TASK-157.7: 溢れる timeout で取り消した時点で追記が実行中なら、猶予（100ms）内の完了を待ってから
    /// 返る。追記は取消しの要求を観測してから完了するので、"a" の完了は必ず取消し要求より後になる。返った時点で
    /// 実行中だった 1 行（"a"）は完了済みで、次の行（"b"）は追記されず、以後も変わらない（#1304）。
    #[test]
    fn sup1_task157_7_drain_error_waits_for_in_flight_append_and_stops_the_rest() {
        assert_eq!(CANCEL_SETTLE_TIMEOUT, Duration::from_millis(100));
        let budget = ReaderBudget::new(1).unwrap();
        let (reader, mut writer) = std::io::pipe().unwrap();
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let sink = Arc::new(CancelAwareSink {
            entered: Mutex::new(entered_tx),
            gate: Mutex::new(None),
            done: Mutex::new(Vec::new()),
        });
        let cap = LogCapture::start(
            OutputStreams::new(&budget, Some(Box::new(reader)), None),
            sink.clone(),
        )
        .unwrap();
        // append は下の書き込み後にしか呼ばれないので、gate の設定は書き込みより先に済ませる。
        *sink.gate.lock().unwrap() = Some(Arc::clone(&cap.cancel));
        writer.write_all(b"a\nb\n").unwrap();
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let drain_started = Instant::now();
        let err = cap.drain(Duration::MAX).unwrap_err();
        let elapsed = drain_started.elapsed();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            *sink.done.lock().unwrap(),
            vec![b"a".to_vec()],
            "drain elapsed: {elapsed:?}, live: {}, cancelled: {}",
            budget.live(),
            sink.gate
                .lock()
                .unwrap()
                .as_ref()
                .map(|g| g.is_cancelled())
                .unwrap_or(false)
        );
        // 同じチャンクの残りを処理せずに終了するため、パイプを閉じなくても枠が戻る。
        assert_eq!(wait_live(&budget, 0), 0);
        assert_eq!(*sink.done.lock().unwrap(), vec![b"a".to_vec()]);
        drop(writer);
    }

    /// REPAIR-5・TASK-157.7: 予算の上限は 1 以上 MAX_LIVE_READERS（64）以下に限る（上限なしの予算を作れない）。
    #[test]
    fn sup1_task157_7_reader_budget_limit_is_validated() {
        assert_eq!(MAX_LIVE_READERS, 64);
        for bad in [0, MAX_LIVE_READERS + 1, usize::MAX] {
            let err = ReaderBudget::new(bad).unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument);
            assert_eq!(err.message(), "live reader limit is out of range");
        }
        assert_eq!(ReaderBudget::new(1).unwrap().limit(), 1);
        assert_eq!(ReaderBudget::new(MAX_LIVE_READERS).unwrap().limit(), 64);
        assert_eq!(ReaderBudget::with_max_limit().limit(), 64);
        assert_eq!(ReaderBudget::with_max_limit().live(), 0);
    }

    /// REPAIR-5・TASK-157.7: drain の期限切れで残ったリーダーは、同じ予算から作った別の OutputStreams の開始でも数えられる。
    /// 上限 2・残存 2 本で 3 本目の開始は Unavailable（message 固定）で拒否され、ストリームは未読のまま残る。
    /// 残存リーダーが終了して枠が戻れば、同じストリームで開始できる。
    #[test]
    fn sup1_task157_7_stuck_readers_count_against_later_captures() {
        let budget = ReaderBudget::new(2).unwrap();
        let sink = Arc::new(MemoryLogSink::default());
        let w1 = leave_stuck_reader(&budget, sink.clone());
        let w2 = leave_stuck_reader(&budget, sink.clone());
        assert_eq!(budget.live(), 2);

        let mut streams = OutputStreams::new(&budget, boxed(b"x\n"), None);
        let err = LogCapture::start_from(&mut streams, sink.clone())
            .err()
            .unwrap();
        assert_eq!(err.code(), ErrorCode::Unavailable);
        assert_eq!(err.message(), "too many log reader threads are still alive");
        assert!(!streams.is_empty());
        assert_eq!(budget.live(), 2);
        assert_eq!(sink.snapshot().unwrap(), Vec::<CapturedLine>::new());

        // 1 本ぶんの枠が戻れば開始でき、拒否されたストリームは 1 バイトも失われていない。
        drop(w1);
        assert_eq!(wait_live(&budget, 1), 1);
        let cap = LogCapture::start_from(&mut streams, sink.clone()).unwrap();
        let sum = cap.drain(Duration::from_secs(10)).unwrap();
        assert_eq!(sum.stdout().unwrap().lines(), 1);
        assert_eq!(sum.stdout().unwrap().bytes(), 2);
        assert_eq!(
            sink.snapshot().unwrap(),
            vec![line(StreamKind::Stdout, b"x")]
        );
        drop(w2);
        assert_eq!(wait_live(&budget, 0), 0);
    }

    /// REPAIR-5・TASK-157.7: 予算の複製は同じカウンタを共有し、別に作った予算は共有しない。
    #[test]
    fn sup1_task157_7_cloned_budget_shares_counter() {
        let budget = ReaderBudget::new(1).unwrap();
        let cloned = budget.clone();
        let sink = Arc::new(MemoryLogSink::default());
        let w = leave_stuck_reader(&budget, sink.clone());
        assert_eq!(cloned.live(), 1);
        let mut streams = OutputStreams::new(&cloned, boxed(b"x\n"), None);
        assert_eq!(
            LogCapture::start_from(&mut streams, sink)
                .err()
                .map(|e| e.code()),
            Some(ErrorCode::Unavailable)
        );
        drop(w);
        assert_eq!(wait_live(&budget, 0), 0);
        assert_eq!(cloned.live(), 0);
    }

    /// TASK-157.7: 直接 append された巨大行も MAX_LINE_BYTES へ切り詰める。
    #[test]
    fn sup1_task157_7_memory_sink_truncates_oversized_direct_append() {
        let sink = MemoryLogSink::default();
        let big = vec![b'a'; MAX_LINE_BYTES + 100];
        sink.append(StreamKind::Stdout, &big).unwrap();
        assert_eq!(sink.snapshot().unwrap()[0].bytes.len(), MAX_LINE_BYTES);
    }

    /// SUP-1・TASK-157.7: stdout / stderr の両方を種別付きで捕捉する。
    #[test]
    fn sup1_task157_7_captures_stdout_and_stderr() {
        let (sink, sum) = run(boxed(b"out1\nout2\n"), boxed(b"err1\n"));
        let mut got = sink.snapshot().unwrap();
        got.sort_by_key(|l| l.stream.as_str());
        assert_eq!(
            got,
            vec![
                line(StreamKind::Stderr, b"err1"),
                line(StreamKind::Stdout, b"out1"),
                line(StreamKind::Stdout, b"out2"),
            ]
        );
        assert_eq!(sum.stdout().unwrap().lines(), 2);
        assert_eq!(sum.stdout().unwrap().bytes(), 10);
        assert_eq!(sum.stderr().unwrap().lines(), 1);
        assert_eq!(sum.stderr().unwrap().error_code(), None);
    }

    /// TASK-157.7: LF のない末尾行も 1 行として渡る。
    #[test]
    fn sup1_task157_7_partial_line_at_eof() {
        let (sink, _) = run(boxed(b"a\nb"), None);
        assert_eq!(
            sink.snapshot().unwrap(),
            vec![
                line(StreamKind::Stdout, b"a"),
                line(StreamKind::Stdout, b"b")
            ]
        );
    }

    /// TASK-157.7: CR は除去しない。
    #[test]
    fn sup1_task157_7_crlf_is_preserved() {
        let (sink, _) = run(boxed(b"x\r\n"), None);
        assert_eq!(
            sink.snapshot().unwrap(),
            vec![line(StreamKind::Stdout, b"x\r")]
        );
    }

    /// TASK-157.7: 非 UTF-8 バイトも不透明に保持する。
    #[test]
    fn sup1_task157_7_non_utf8_bytes_are_preserved() {
        let (sink, _) = run(None, boxed(&[0xff, 0xfe, b'\n']));
        assert_eq!(
            sink.snapshot().unwrap(),
            vec![line(StreamKind::Stderr, &[0xff, 0xfe])]
        );
    }

    /// TASK-157.7: 空行は空の行として渡る。
    #[test]
    fn sup1_task157_7_empty_lines_are_kept() {
        let (sink, sum) = run(boxed(b"\n\nz\n"), None);
        assert_eq!(sink.snapshot().unwrap().len(), 3);
        assert_eq!(sum.stdout().unwrap().lines(), 3);
    }

    /// TASK-157.7: 上限超過の行は切り捨てて件数を数える（チャンク境界をまたぐ長さ）。
    #[test]
    fn sup1_task157_7_oversized_line_is_truncated() {
        let mut data = vec![b'a'; MAX_LINE_BYTES + 20_000];
        data.push(b'\n');
        data.extend_from_slice(b"ok\n");
        let (sink, sum) = run(boxed(&data), None);
        let got = sink.snapshot().unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].bytes.len(), MAX_LINE_BYTES);
        assert_eq!(got[1].bytes, b"ok".to_vec());
        assert_eq!(sum.stdout().unwrap().truncated_lines(), 1);
    }

    struct FailSink;
    impl LogSink for FailSink {
        fn append(&self, _: StreamKind, _: &[u8]) -> Result<(), TraitError> {
            Err(TraitError::new(ErrorCode::Internal, "fake sink failure"))
        }
    }

    /// `data` を返し切った後、EOF ではなく読み取りエラーを返すストリーム。
    struct FailingRead {
        data: Cursor<Vec<u8>>,
    }
    impl Read for FailingRead {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self.data.read(buf)? {
                0 => Err(std::io::Error::other("fake read failure")),
                n => Ok(n),
            }
        }
    }

    /// TASK-157.7: 読み取りがエラーで終わった場合、未完了の末尾（"par"）は sink へ渡さず破棄する。
    /// 完了済みの 2 行だけが残り、集計は 3 行（うち届かなかった行 1）・10 バイト・Internal。
    #[test]
    fn sup1_task157_7_read_error_discards_incomplete_line() {
        let sink = Arc::new(MemoryLogSink::default());
        let stream = FailingRead {
            data: Cursor::new(b"ok1\nok2\npar".to_vec()),
        };
        let cap = LogCapture::start(
            OutputStreams::new(
                &ReaderBudget::with_max_limit(),
                Some(Box::new(stream)),
                None,
            ),
            sink.clone(),
        )
        .unwrap();
        let sum = cap.drain(Duration::from_secs(10)).unwrap();
        let s = sum.stdout().unwrap();
        assert_eq!(s.error_code(), Some(ErrorCode::Internal));
        assert_eq!(s.lines(), 3);
        assert_eq!(s.discarded_lines(), 1);
        assert_eq!(s.bytes(), 11);
        assert_eq!(
            sink.snapshot().unwrap(),
            vec![
                line(StreamKind::Stdout, b"ok1"),
                line(StreamKind::Stdout, b"ok2")
            ]
        );
    }

    /// TASK-157.7: 読み取りエラーの時点で未完了の末尾が無ければ、破棄する行は無い（2 行・届かなかった行 0）。
    #[test]
    fn sup1_task157_7_read_error_without_partial_line_discards_nothing() {
        let sink = Arc::new(MemoryLogSink::default());
        let stream = FailingRead {
            data: Cursor::new(b"ok1\nok2\n".to_vec()),
        };
        let cap = LogCapture::start(
            OutputStreams::new(
                &ReaderBudget::with_max_limit(),
                Some(Box::new(stream)),
                None,
            ),
            sink.clone(),
        )
        .unwrap();
        let sum = cap.drain(Duration::from_secs(10)).unwrap();
        let s = sum.stdout().unwrap();
        assert_eq!(s.error_code(), Some(ErrorCode::Internal));
        assert_eq!(s.lines(), 2);
        assert_eq!(s.discarded_lines(), 0);
        assert_eq!(sink.snapshot().unwrap().len(), 2);
    }

    /// 最初の `fail_after` 行までは成功し、以後は失敗する sink。呼ばれた回数を数える。
    struct FailAfterSink {
        fail_after: usize,
        calls: AtomicUsize,
    }
    impl LogSink for FailAfterSink {
        fn append(&self, _: StreamKind, _: &[u8]) -> Result<(), TraitError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) < self.fail_after {
                Ok(())
            } else {
                Err(TraitError::new(ErrorCode::Unavailable, "fake sink failure"))
            }
        }
    }

    /// TASK-157.7: sink の追記が失敗したら、そのストリームでは以後 sink を呼ばず、EOF まで読み捨てる。
    /// 5 行のうち 2 行目で失敗する場合、append は 2 回だけ呼ばれ、届かなかった行は 4 行（失敗した行を含む）。
    #[test]
    fn sup1_task157_7_sink_is_not_called_again_after_failure() {
        let sink = Arc::new(FailAfterSink {
            fail_after: 1,
            calls: AtomicUsize::new(0),
        });
        let cap = LogCapture::start(
            OutputStreams::new(
                &ReaderBudget::with_max_limit(),
                boxed(b"a\nb\nc\nd\ne"),
                None,
            ),
            sink.clone(),
        )
        .unwrap();
        let sum = cap.drain(Duration::from_secs(10)).unwrap();
        let s = sum.stdout().unwrap();
        assert_eq!(sink.calls.load(Ordering::SeqCst), 2);
        assert_eq!(s.error_code(), Some(ErrorCode::Unavailable));
        assert_eq!(s.lines(), 5);
        assert_eq!(s.discarded_lines(), 4);
        assert_eq!(s.bytes(), 9);
    }

    /// TASK-157.7: sink の失敗はストリームごとに扱う（stdout で失敗しても stderr の 2 行は届く）。
    #[test]
    fn sup1_task157_7_sink_failure_is_per_stream() {
        struct StdoutFails(MemoryLogSink);
        impl LogSink for StdoutFails {
            fn append(&self, stream: StreamKind, line: &[u8]) -> Result<(), TraitError> {
                if stream == StreamKind::Stdout {
                    return Err(TraitError::new(ErrorCode::Internal, "fake sink failure"));
                }
                self.0.append(stream, line)
            }
        }
        let sink = Arc::new(StdoutFails(MemoryLogSink::default()));
        let cap = LogCapture::start(
            OutputStreams::new(
                &ReaderBudget::with_max_limit(),
                boxed(b"o1\no2\n"),
                boxed(b"e1\ne2\n"),
            ),
            sink.clone(),
        )
        .unwrap();
        let sum = cap.drain(Duration::from_secs(10)).unwrap();
        assert_eq!(sum.stdout().unwrap().discarded_lines(), 2);
        assert_eq!(sum.stderr().unwrap().discarded_lines(), 0);
        assert_eq!(sum.stderr().unwrap().error_code(), None);
        assert_eq!(
            sink.0.snapshot().unwrap(),
            vec![
                line(StreamKind::Stderr, b"e1"),
                line(StreamKind::Stderr, b"e2")
            ]
        );
    }

    /// REPAIR-5・TASK-157.7: drain の timeout は MAX_DRAIN_TIMEOUT（60 秒）以下に限る。超過は待たずに
    /// InvalidArgument で返り、捕捉は取り消される（リーダーは終了して枠を返す）。
    #[test]
    fn sup1_task157_7_drain_rejects_timeout_above_max() {
        assert_eq!(MAX_DRAIN_TIMEOUT, Duration::from_secs(60));
        let budget = ReaderBudget::new(1).unwrap();
        let (reader, mut writer) = std::io::pipe().unwrap();
        let (reader, entered_rx) = notify_on_read(reader);
        let sink = Arc::new(MemoryLogSink::default());
        let cap = LogCapture::start(
            OutputStreams::new(&budget, Some(reader), None),
            sink.clone(),
        )
        .unwrap();
        // read 進入前の取消しは読み端を閉じて BrokenPipe を招くので、進入を待ってから取消す（#1416）。
        wait_read_entered(&entered_rx);
        let start = Instant::now();
        let err = cap
            .drain(MAX_DRAIN_TIMEOUT + Duration::from_nanos(1))
            .unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(err.message(), "drain timeout is too large");
        writer.write_all(b"late\n").unwrap();
        assert_eq!(wait_live(&budget, 0), 0);
        assert_eq!(sink.snapshot().unwrap(), Vec::<CapturedLine>::new());
        drop(writer);
    }

    /// TASK-157.7: メモリ sink の容量は MAX_MEMORY_SINK_BYTES（64MiB）以下に限る（境界は受理、超過は拒否）。
    #[test]
    fn sup1_task157_7_memory_sink_capacity_has_maximum() {
        assert_eq!(MAX_MEMORY_SINK_BYTES, 67_108_864);
        assert!(MemoryLogSink::new(MAX_MEMORY_SINK_BYTES).is_ok());
        for bad in [MAX_MEMORY_SINK_BYTES + 1, usize::MAX] {
            let err = MemoryLogSink::new(bad).err().unwrap();
            assert_eq!(err.code(), ErrorCode::InvalidArgument);
            assert_eq!(
                err.message(),
                "memory sink capacity is larger than the maximum"
            );
        }
        let err = MemoryLogSink::new(line_cost(MAX_LINE_BYTES) - 1)
            .err()
            .unwrap();
        assert_eq!(
            err.message(),
            "memory sink capacity is smaller than the maximum line size"
        );
    }

    /// TASK-157.7: sink が失敗しても EOF まで読み切り、最初のエラーコードを返す。
    #[test]
    fn sup1_task157_7_sink_error_is_reported_and_reading_continues() {
        let cap = LogCapture::start(
            OutputStreams::new(&ReaderBudget::with_max_limit(), boxed(b"a\nb\nc\n"), None),
            Arc::new(FailSink),
        )
        .unwrap();
        let sum = cap.drain(Duration::from_secs(10)).unwrap();
        let s = sum.stdout().unwrap();
        assert_eq!(s.error_code(), Some(ErrorCode::Internal));
        assert_eq!(s.bytes(), 6);
        assert_eq!(s.lines(), 3);
        assert_eq!(s.discarded_lines(), 3);
    }

    /// REPAIR-5・TASK-157.7: 閉じないストリームでは drain が Timeout になる。
    #[test]
    fn sup1_task157_7_drain_times_out_when_stream_stays_open() {
        let (reader, mut writer) = std::io::pipe().unwrap();
        let sink = Arc::new(MemoryLogSink::default());
        let cap = LogCapture::start(
            OutputStreams::new(
                &ReaderBudget::with_max_limit(),
                Some(Box::new(reader)),
                None,
            ),
            sink,
        )
        .unwrap();
        writer.write_all(b"hello\n").unwrap();
        let err = cap.drain(Duration::from_millis(50)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Timeout);
        drop(writer);
    }

    /// REPAIR-5・TASK-157.7: drain 期限切れ後、ブロック中の read が戻ればリーダーは sink へ書かず終了し枠を返す。
    #[test]
    fn sup1_task157_7_cancelled_reader_exits_without_appending() {
        let budget = ReaderBudget::new(4).unwrap();
        let (reader, mut writer) = std::io::pipe().unwrap();
        let (reader, entered_rx) = notify_on_read(reader);
        let sink = Arc::new(MemoryLogSink::default());
        let mut streams = OutputStreams::new(&budget, Some(reader), None);
        let cap = LogCapture::start_from(&mut streams, sink.clone()).unwrap();
        assert_eq!(budget.live(), 1);
        // read 進入前の期限切れは読み端を閉じて BrokenPipe を招くので、進入を待ってから drain する（#1416）。
        wait_read_entered(&entered_rx);
        let err = cap.drain(Duration::from_millis(50)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Timeout);
        writer.write_all(b"late\n").unwrap();
        assert_eq!(wait_live(&budget, 0), 0);
        assert!(sink.snapshot().unwrap().is_empty());
        drop(writer);
    }

    /// REPAIR-5・TASK-157.7: 生存リーダー数が上限なら開始を Unavailable で拒否し、ストリームは呼び出し側に残る。
    #[test]
    fn sup1_task157_7_start_rejects_beyond_live_reader_limit() {
        let sink = Arc::new(MemoryLogSink::default());
        let budget = ReaderBudget::new(1).unwrap();
        let mut streams = OutputStreams::new(&budget, boxed(b"a\n"), boxed(b"b\n"));
        let e = LogCapture::start_from(&mut streams, sink.clone())
            .err()
            .unwrap();
        assert_eq!(e.code(), ErrorCode::Unavailable);
        assert_eq!(e.message(), "too many log reader threads are still alive");
        assert!(!streams.is_empty());
        // 拒否は枠を 1 本も消費しない（部分確保しない）。
        assert_eq!(budget.live(), 0);
        streams.budget = ReaderBudget::new(2).unwrap();
        let cap = LogCapture::start_from(&mut streams, sink).unwrap();
        assert!(cap.drain(Duration::from_secs(10)).is_ok());
    }

    /// TASK-157.7: メモリ sink は上限で古い行から捨てる。
    #[test]
    fn sup1_task157_7_memory_sink_is_bounded() {
        let sink = MemoryLogSink::new(line_cost(MAX_LINE_BYTES)).unwrap();
        for _ in 0..3 {
            sink.append(StreamKind::Stdout, &[b'x'; 30_000]).unwrap();
        }
        assert_eq!(sink.snapshot().unwrap().len(), 2);
        assert_eq!(sink.dropped_lines().unwrap(), 1);
        assert_eq!(
            MemoryLogSink::new(line_cost(MAX_LINE_BYTES) - 1)
                .err()
                .map(|e| e.code()),
            Some(ErrorCode::InvalidArgument)
        );
    }

    /// TASK-157.7: 空行の連続でも保持行数が上限に収まる（容量 65600 バイト・1 行 64 バイト計上で 1025 行）。
    #[test]
    fn sup1_task157_7_memory_sink_bounds_empty_lines() {
        let sink = MemoryLogSink::new(line_cost(MAX_LINE_BYTES)).unwrap();
        for _ in 0..5000 {
            sink.append(StreamKind::Stdout, b"").unwrap();
        }
        assert_eq!(sink.snapshot().unwrap().len(), 1025);
        assert_eq!(sink.dropped_lines().unwrap(), 5000 - 1025);
    }

    /// TASK-157.7: ストリーム未注入なら空の結果。
    #[test]
    fn sup1_task157_7_no_streams_yields_empty_summary() {
        let (sink, sum) = run(None, None);
        assert_eq!(sum, CaptureSummary::default());
        assert!(sink.snapshot().unwrap().is_empty());
    }

    /// 1 回の `read` で最大 `step` バイトだけ返すリーダー。実パイプの短い read（バッファ境界を跨ぐ到着）を決定的に再現する
    /// （TASK-164.1・#505・SUP-7）。`LineSplitter` が read 戻りサイズに依存しないことの照合専用。
    struct StepRead {
        data: Cursor<Vec<u8>>,
        step: usize,
    }
    impl Read for StepRead {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.step);
            let head = buf.get_mut(..n).unwrap_or(&mut []);
            self.data.read(head)
        }
    }

    /// あらかじめ切ったチャンク列を 1 回の `read` につき 1 個ずつ返すリーダー（任意の境界位置を明示する用）。
    /// 各チャンクは `READ_CHUNK_BYTES` 以下であること。
    struct ChunkRead {
        chunks: VecDeque<Vec<u8>>,
    }
    impl Read for ChunkRead {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some(c) = self.chunks.pop_front() else {
                return Ok(0);
            };
            assert!(c.len() <= buf.len());
            let dst = buf.get_mut(..c.len()).unwrap_or(&mut []);
            dst.copy_from_slice(&c);
            Ok(c.len())
        }
    }

    fn chunked(chunks: &[&[u8]]) -> Option<Box<dyn Read + Send>> {
        Some(Box::new(ChunkRead {
            chunks: chunks.iter().map(|c| c.to_vec()).collect(),
        }))
    }

    fn stepped(data: &[u8], step: usize) -> Option<Box<dyn Read + Send>> {
        Some(Box::new(StepRead {
            data: Cursor::new(data.to_vec()),
            step,
        }))
    }

    fn out_lines(sink: &MemoryLogSink) -> Vec<Vec<u8>> {
        sink.snapshot()
            .unwrap()
            .into_iter()
            .map(|l| l.bytes)
            .collect()
    }

    /// TASK-164.1・SUP-7: チャンク境界が行内（単語途中）・LF 直前 / 直後・行をまたぐ位置にあっても行が壊れない。
    #[test]
    fn sup7_task164_1_chunk_boundaries_do_not_split_or_merge_lines() {
        type Case<'a> = (Vec<&'a [u8]>, Vec<&'a [u8]>);
        let cases: Vec<Case> = vec![
            (vec![b"hel", b"lo\nwor", b"ld\n"], vec![b"hello", b"world"]),
            (vec![b"abc\n", b"def\n"], vec![b"abc", b"def"]),
            (vec![b"abc", b"\ndef\n"], vec![b"abc", b"def"]),
            (vec![b"ab", b"c\nde", b"f"], vec![b"abc", b"def"]),
            (vec![b"a\n", b"\n", b"b\n"], vec![b"a", b"", b"b"]),
            (vec![b"x\r", b"\ny\n"], vec![b"x\r", b"y"]),
        ];
        for (chunks, want) in cases {
            let (sink, sum) = run(chunked(&chunks), None);
            let want: Vec<Vec<u8>> = want.iter().map(|w| w.to_vec()).collect();
            assert_eq!(out_lines(&sink), want, "chunks={chunks:?}");
            let s = sum.stdout().unwrap();
            assert_eq!(s.lines(), want.len() as u64);
            assert_eq!(s.truncated_lines(), 0);
            assert_eq!(s.discarded_lines(), 0);
            assert_eq!(s.error_code(), None);
        }
    }

    /// TASK-164.1・SUP-7: マルチバイト UTF-8・非 UTF-8 の途中で分断されてもバイト列は同一。
    #[test]
    fn sup7_task164_1_multibyte_and_invalid_utf8_split_is_byte_exact() {
        let (sink, _) = run(
            chunked(&[&[0xe3], &[0x81], &[0x82, b'\n', 0xff], &[0xfe, b'\n']]),
            None,
        );
        assert_eq!(
            out_lines(&sink),
            vec![vec![0xe3, 0x81, 0x82], vec![0xff, 0xfe]]
        );
    }

    /// TASK-164.1・SUP-7: read の戻りサイズ（1・2・3・7・READ_CHUNK_BYTES-1・READ_CHUNK_BYTES）に依らず、
    /// 一括入力と完全に同一の行列・集計になる。
    #[test]
    fn sup7_task164_1_result_is_independent_of_read_size() {
        let mut data: Vec<u8> = Vec::new();
        for i in 0..14u8 {
            match i % 4 {
                0 => data.extend_from_slice(format!("line-{i}\n").as_bytes()),
                1 => data.extend_from_slice(b"\n"),
                2 => data.extend_from_slice(format!("crlf-{i}\r\n").as_bytes()),
                _ => data.extend_from_slice(&[0xff, 0xfe, b'a' + i, b'\n']),
            }
        }
        data.extend_from_slice(b"tail-no-lf");
        let (base_sink, base) = run(boxed(&data), None);
        let want = out_lines(&base_sink);
        assert_eq!(want.len(), 15);
        assert_eq!(want.last().unwrap(), b"tail-no-lf");
        for step in [1, 2, 3, 7, READ_CHUNK_BYTES - 1, READ_CHUNK_BYTES] {
            let (sink, sum) = run(stepped(&data, step), None);
            assert_eq!(out_lines(&sink), want, "step={step}");
            assert_eq!(sum, base, "step={step}");
            let s = sum.stdout().unwrap();
            assert_eq!(s.lines(), 15);
            assert_eq!(s.truncated_lines(), 0);
            assert_eq!(s.discarded_lines(), 0);
            assert_eq!(s.error_code(), None);
        }
    }

    /// TASK-164.1・SUP-7: READ_CHUNK_BYTES（8KiB）境界を通常長の行が跨いでも内容・長さが一致する。
    #[test]
    fn sup7_task164_1_line_spanning_read_chunk_boundary_is_intact() {
        let mut data = vec![b'p'; READ_CHUNK_BYTES - 3];
        data.push(b'\n');
        data.extend_from_slice(b"0123456789\n");
        let (sink, sum) = run(boxed(&data), None);
        assert_eq!(
            out_lines(&sink),
            vec![vec![b'p'; READ_CHUNK_BYTES - 3], b"0123456789".to_vec()]
        );
        assert_eq!(sum.stdout().unwrap().truncated_lines(), 0);
    }

    /// TASK-164.1・SUP-7: 上限（MAX_LINE_BYTES）ちょうどの行は細切れでも切り捨てない。+1 は 1 件切り捨てて次行は無傷。
    #[test]
    fn sup7_task164_1_max_line_boundary_values() {
        let mut exact = vec![b'm'; MAX_LINE_BYTES];
        exact.extend_from_slice(b"\nnext\n");
        let (sink, sum) = run(stepped(&exact, 1000), None);
        assert_eq!(
            out_lines(&sink),
            vec![vec![b'm'; MAX_LINE_BYTES], b"next".to_vec()]
        );
        assert_eq!(sum.stdout().unwrap().truncated_lines(), 0);

        let mut over = vec![b'm'; MAX_LINE_BYTES + 1];
        over.extend_from_slice(b"\nnext\n");
        let (sink, sum) = run(stepped(&over, 1000), None);
        assert_eq!(
            out_lines(&sink),
            vec![vec![b'm'; MAX_LINE_BYTES], b"next".to_vec()]
        );
        assert_eq!(sum.stdout().unwrap().truncated_lines(), 1);
    }

    /// TASK-164.1・SUP-7: stdout と stderr を異なる分割幅で流しても、行バッファはストリーム別で混ざらない。
    #[test]
    fn sup7_task164_1_streams_do_not_mix_partial_lines() {
        let (sink, sum) = run(stepped(b"out-1\nout-2\n", 2), stepped(b"err-1\nerr-2\n", 5));
        let all = sink.snapshot().unwrap();
        let of = |k: StreamKind| -> Vec<Vec<u8>> {
            all.iter()
                .filter(|l| l.stream == k)
                .map(|l| l.bytes.clone())
                .collect()
        };
        assert_eq!(
            of(StreamKind::Stdout),
            vec![b"out-1".to_vec(), b"out-2".to_vec()]
        );
        assert_eq!(
            of(StreamKind::Stderr),
            vec![b"err-1".to_vec(), b"err-2".to_vec()]
        );
        assert_eq!(sum.stdout().unwrap().lines(), 2);
        assert_eq!(sum.stderr().unwrap().lines(), 2);
    }

    /// `append` / `flush` の呼び出し列を記録する sink（TASK-164.3・SUP-7）。`flush_err` が真なら flush が失敗する。
    #[derive(Default)]
    struct CallLog {
        calls: Mutex<Vec<String>>,
        flush_err: bool,
    }
    impl CallLog {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }
    impl LogSink for CallLog {
        fn append(&self, _stream: StreamKind, line: &[u8]) -> Result<(), TraitError> {
            let l = String::from_utf8_lossy(line).into_owned();
            self.calls.lock().unwrap().push(format!("append {l}"));
            Ok(())
        }
        fn flush(&self) -> Result<(), TraitError> {
            self.calls.lock().unwrap().push("flush".to_string());
            if self.flush_err {
                return Err(TraitError::new(ErrorCode::Internal, "flush failed"));
            }
            Ok(())
        }
    }

    fn pump_chunks(chunks: &[&[u8]], sink: &CallLog) -> StreamSummary {
        let gate = CancelGate::default();
        pump(
            chunked(chunks).unwrap(),
            StreamKind::Stdout,
            sink,
            &gate,
            None,
        )
    }

    /// 短い read の後と EOF で flush される。
    #[test]
    fn sup7_task164_3_flush_after_short_read_and_at_eof() {
        let sink = CallLog::default();
        let sum = pump_chunks(&[b"a\nb\n", b"c\n"], &sink);
        assert_eq!(
            sink.calls(),
            [
                "append a", "append b", "flush", "append c", "flush", "flush"
            ]
        );
        assert_eq!(sum.lines(), 3);
        assert_eq!(sum.error_code(), None);
    }

    /// 満杯の read でも、次の read（ブロックし得る）の前に flush する。末尾の未完了行は EOF で渡し、その後に flush する。
    #[test]
    fn sup7_task164_3_full_reads_are_flushed_before_next_read() {
        let sink = CallLog::default();
        let mut c1 = vec![b'x'; READ_CHUNK_BYTES - 1];
        c1.push(b'\n');
        let c2 = vec![b'y'; READ_CHUNK_BYTES];
        let _ = pump_chunks(&[&c1, &c2], &sink);
        let expected = vec![
            format!("append {}", "x".repeat(READ_CHUNK_BYTES - 1)),
            "flush".to_string(),
            "flush".to_string(),
            format!("append {}", "y".repeat(READ_CHUNK_BYTES)),
            "flush".to_string(),
        ];
        assert_eq!(sink.calls(), expected);
    }

    /// 取消しは、受理済みの行を flush してから戻る（SUP-7）。リーダーは取消し後に flush しない。
    #[test]
    fn sup7_task164_3_cancel_flushes_accepted_lines() {
        let sink = Arc::new(CallLog::default());
        let (r, mut w) = std::io::pipe().unwrap();
        let budget = ReaderBudget::new(1).unwrap();
        let cap = LogCapture::start(
            OutputStreams::new(&budget, Some(Box::new(r)), None),
            sink.clone(),
        )
        .unwrap();
        w.write_all(b"a\n").unwrap();
        let t0 = Instant::now();
        while sink.calls().len() < 2 && t0.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let before = sink.calls().len();
        assert_eq!(cap.cancel(), Ok(()));
        let calls = sink.calls();
        assert_eq!(calls.first().map(String::as_str), Some("append a"));
        assert_eq!(calls.len(), before + 1);
        assert_eq!(calls.last().map(String::as_str), Some("flush"));
        drop(w);
    }

    /// flush が戻らない sink でも cancel は猶予内に `Timeout` で戻る（REPAIR-5・SUP-7）。
    #[test]
    fn sup7_task164_3_cancel_returns_timeout_when_flush_hangs() {
        struct HangFlush(Mutex<mpsc::Receiver<()>>);
        impl LogSink for HangFlush {
            fn append(&self, _s: StreamKind, _l: &[u8]) -> Result<(), TraitError> {
                Ok(())
            }
            fn flush(&self) -> Result<(), TraitError> {
                // 送信側が drop されるまで戻らない。
                let _ = self.0.lock().unwrap().recv();
                Ok(())
            }
        }
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (r, w) = std::io::pipe().unwrap();
        let budget = ReaderBudget::new(1).unwrap();
        let cap = LogCapture::start(
            OutputStreams::new(&budget, Some(Box::new(r)), None),
            Arc::new(HangFlush(Mutex::new(release_rx))),
        )
        .unwrap();
        let t0 = Instant::now();
        let err = cap.cancel().unwrap_err();
        assert_eq!(err.code(), ErrorCode::Timeout);
        assert!(t0.elapsed() < Duration::from_secs(5));
        drop(release_tx);
        drop(w);
    }

    /// drain の timeout が上限超（InvalidArgument）の経路でも、取消し後に受理済みの行を flush する（SUP-7）。
    #[test]
    fn sup7_task164_3_drain_invalid_timeout_flushes_accepted_lines() {
        let sink = Arc::new(CallLog::default());
        let (r, mut w) = std::io::pipe().unwrap();
        let budget = ReaderBudget::new(1).unwrap();
        let cap = LogCapture::start(
            OutputStreams::new(&budget, Some(Box::new(r)), None),
            sink.clone(),
        )
        .unwrap();
        w.write_all(b"a\n").unwrap();
        let t0 = Instant::now();
        while sink.calls().len() < 2 && t0.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let before = sink.calls().len();
        let err = cap
            .drain(MAX_DRAIN_TIMEOUT + Duration::from_nanos(1))
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        let calls = sink.calls();
        assert_eq!(calls.first().map(String::as_str), Some("append a"));
        assert_eq!(calls.len(), before + 1);
        assert_eq!(calls.last().map(String::as_str), Some("flush"));
        drop(w);
    }

    /// 戻らない flush を繰り返しても、切り離される flush スレッドは [`MAX_LIVE_FLUSHERS`] 本まで。
    /// 超える開始は `Unavailable` で拒否し、解放後は枠が戻る（REPAIR-5・SUP-7）。
    #[test]
    fn sup7_task164_3_stuck_flush_threads_are_bounded() {
        struct HangFlush(Mutex<mpsc::Receiver<()>>);
        impl LogSink for HangFlush {
            fn append(&self, _s: StreamKind, _l: &[u8]) -> Result<(), TraitError> {
                Ok(())
            }
            fn flush(&self) -> Result<(), TraitError> {
                let _ = self.0.lock().unwrap().recv();
                Ok(())
            }
        }
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let sink: Arc<dyn LogSink> = Arc::new(HangFlush(Mutex::new(release_rx)));
        let budget = ReaderBudget::new(1).unwrap();
        for _ in 0..MAX_LIVE_FLUSHERS {
            let until = Instant::now() + Duration::from_millis(10);
            let err = flush_bounded(&sink, &budget, until).unwrap_err();
            assert_eq!(err.code(), ErrorCode::Timeout);
        }
        assert_eq!(budget.live_flushers(), MAX_LIVE_FLUSHERS);
        let err =
            flush_bounded(&sink, &budget, Instant::now() + Duration::from_millis(10)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unavailable);
        assert_eq!(budget.live_flushers(), MAX_LIVE_FLUSHERS);
        drop(release_tx);
        let t0 = Instant::now();
        while budget.live_flushers() > 0 && t0.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(budget.live_flushers(), 0);
    }

    /// drain が期限切れで失敗しても、受理済みの行を flush してから戻る（SUP-7）。元のエラーは `Timeout` のまま。
    #[test]
    fn sup7_task164_3_drain_timeout_flushes_accepted_lines() {
        let sink = Arc::new(CallLog::default());
        let (r, mut w) = std::io::pipe().unwrap();
        let budget = ReaderBudget::new(1).unwrap();
        let cap = LogCapture::start(
            OutputStreams::new(&budget, Some(Box::new(r)), None),
            sink.clone(),
        )
        .unwrap();
        w.write_all(b"a\n").unwrap();
        let t0 = Instant::now();
        while sink.calls().len() < 2 && t0.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let before = sink.calls().len();
        let err = cap.drain(Duration::from_millis(50)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Timeout);
        // 期限切れ後の flush は追加の猶予を持たず別スレッドで完了するため、記録されるまで待つ。
        let t1 = Instant::now();
        while sink.calls().len() < before + 1 && t1.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let calls = sink.calls();
        assert_eq!(calls.len(), before + 1);
        assert_eq!(calls.last().map(String::as_str), Some("flush"));
        drop(w);
    }

    /// 取消し済みなら sink を一切呼ばない（flush も呼ばない）。
    #[test]
    fn sup7_task164_3_no_flush_after_cancel() {
        let sink = CallLog::default();
        let gate = CancelGate::default();
        assert!(gate.cancel(far()));
        let sum = pump(
            chunked(&[b"a\n"]).unwrap(),
            StreamKind::Stdout,
            &sink,
            &gate,
            None,
        );
        assert!(sink.calls().is_empty());
        assert_eq!(sum.lines(), 0);
    }

    /// flush の失敗は error_code に載り、以後 sink は呼ばれない。受け入れ済みの行は lines に残り discarded には載らない。
    #[test]
    fn sup7_task164_3_flush_error_is_reported_and_stops_sink_calls() {
        let sink = CallLog {
            flush_err: true,
            ..CallLog::default()
        };
        let sum = pump_chunks(&[b"a\n", b"b\n"], &sink);
        assert_eq!(sink.calls(), ["append a", "flush"]);
        assert_eq!(sum.error_code(), Some(ErrorCode::Internal));
        assert_eq!(sum.lines(), 2);
        assert_eq!(sum.discarded_lines(), 1);
    }

    /// 最初の `unaccept_appends` 回の断片と `unaccept_flushes` 回の flush を未受理で返し、以後は受理する sink。
    /// 受理した断片を `<index>:<長さ>` で記録する。`append` は捕捉から呼ばれない前提なので失敗にする。
    #[derive(Default)]
    struct RecoveringSink {
        unaccept_appends: usize,
        unaccept_flushes: usize,
        appends: AtomicUsize,
        flushes: AtomicUsize,
        accepted: Mutex<Vec<String>>,
    }
    impl LogSink for RecoveringSink {
        fn append(&self, _: StreamKind, _: &[u8]) -> Result<(), TraitError> {
            Err(TraitError::new(
                ErrorCode::Internal,
                "append must not be called",
            ))
        }
        fn append_part_outcome(
            &self,
            _: StreamKind,
            bytes: &[u8],
            part: LinePart<'_>,
        ) -> Result<SinkOutcome, TraitError> {
            if self.appends.fetch_add(1, Ordering::SeqCst) < self.unaccept_appends {
                return Ok(SinkOutcome::Unaccepted(ErrorCode::Unavailable));
            }
            let rec = format!("{}:{}", part.index, bytes.len());
            self.accepted.lock().unwrap().push(rec);
            Ok(SinkOutcome::Accepted)
        }
        fn flush_outcome(&self) -> Result<SinkOutcome, TraitError> {
            if self.flushes.fetch_add(1, Ordering::SeqCst) < self.unaccept_flushes {
                return Ok(SinkOutcome::Unaccepted(ErrorCode::ResourceExhausted));
            }
            Ok(SinkOutcome::Accepted)
        }
    }

    fn pump_recovering(chunks: &[&[u8]], sink: &RecoveringSink) -> StreamSummary {
        let gate = CancelGate::default();
        let stream = chunked(chunks).unwrap();
        pump(stream, StreamKind::Stdout, sink, &gate, None)
    }

    /// SUP-7・REPAIR-4: 未受理の行は discarded_lines に数え、捕捉は止めない（復帰後の行が届く）。
    #[test]
    fn sup7_4957_unaccepted_lines_are_counted_and_capture_continues() {
        let sink = RecoveringSink {
            unaccept_appends: 2,
            ..RecoveringSink::default()
        };
        let sum = pump_recovering(&[b"a\nb\n", b"cc\nddd\n"], &sink);
        assert_eq!(sink.appends.load(Ordering::SeqCst), 4);
        assert_eq!(*sink.accepted.lock().unwrap(), ["0:2", "0:3"]);
        assert_eq!(sum.lines(), 4);
        assert_eq!(sum.discarded_lines(), 2);
        assert_eq!(sum.error_code(), Some(ErrorCode::Unavailable));
    }

    /// SUP-7・CRI-2: 行の途中の断片が 2 つ未受理でも、その行は終端で 1 回だけ数える。
    #[test]
    fn sup7_4957_unaccepted_fragments_count_the_line_once() {
        let sink = RecoveringSink {
            unaccept_appends: 2,
            ..RecoveringSink::default()
        };
        let mut long = vec![b'x'; MAX_LINE_BYTES * 2 + 1];
        long.extend_from_slice(b"\nz\n");
        let gate = CancelGate::default();
        let stream = stepped(&long, READ_CHUNK_BYTES).unwrap();
        let sum = pump(stream, StreamKind::Stdout, &sink, &gate, None);
        assert_eq!(sink.appends.load(Ordering::SeqCst), 4);
        assert_eq!(*sink.accepted.lock().unwrap(), ["2:1", "0:1"]);
        assert_eq!(sum.lines(), 2);
        assert_eq!(sum.truncated_lines(), 1);
        assert_eq!(sum.discarded_lines(), 1);
        assert_eq!(sum.error_code(), Some(ErrorCode::Unavailable));
    }

    /// SUP-7・REPAIR-4: flush の未受理はコードだけを残し、受理済みの行は数え直さず、以後も sink を呼ぶ。
    #[test]
    fn sup7_4957_unaccepted_flush_keeps_capture_running() {
        let sink = RecoveringSink {
            unaccept_flushes: 1,
            ..RecoveringSink::default()
        };
        let sum = pump_recovering(&[b"a\n", b"bb\n"], &sink);
        assert_eq!(*sink.accepted.lock().unwrap(), ["0:1", "0:2"]);
        assert_eq!(sink.flushes.load(Ordering::SeqCst), 3);
        assert_eq!(sum.lines(), 2);
        assert_eq!(sum.discarded_lines(), 0);
        assert_eq!(sum.error_code(), Some(ErrorCode::ResourceExhausted));
    }

    /// SUP-7・CRI-2: 同じ行で未受理の後に Err が来ても、その行は 1 回だけ数え、以後は sink を呼ばない。
    #[test]
    fn sup7_4957_unaccepted_then_err_counts_the_line_once() {
        struct UnacceptThenErr(AtomicUsize);
        impl LogSink for UnacceptThenErr {
            fn append(&self, _: StreamKind, _: &[u8]) -> Result<(), TraitError> {
                Err(TraitError::new(
                    ErrorCode::Internal,
                    "append must not be called",
                ))
            }
            fn append_part_outcome(
                &self,
                _: StreamKind,
                _: &[u8],
                _: LinePart<'_>,
            ) -> Result<SinkOutcome, TraitError> {
                if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Ok(SinkOutcome::Unaccepted(ErrorCode::Unavailable));
                }
                Err(TraitError::new(ErrorCode::Internal, "fake sink failure"))
            }
        }
        let sink = UnacceptThenErr(AtomicUsize::new(0));
        let mut data = vec![b'x'; MAX_LINE_BYTES + 1];
        data.extend_from_slice(
            b"
z
",
        );
        let gate = CancelGate::default();
        let stream = stepped(&data, READ_CHUNK_BYTES).unwrap();
        let sum = pump(stream, StreamKind::Stdout, &sink, &gate, None);
        assert_eq!(sink.0.load(Ordering::SeqCst), 2);
        assert_eq!(sum.lines(), 2);
        assert_eq!(sum.discarded_lines(), 2);
        assert_eq!(sum.error_code(), Some(ErrorCode::Unavailable));
    }

    /// SUP-7・REPAIR-4: 取消し後の flush（捕捉を続けない）では、未受理を同じコードの Err として返す。
    #[test]
    fn sup7_4957_bounded_flush_maps_unaccepted_to_err() {
        let sink: Arc<dyn LogSink> = Arc::new(RecoveringSink {
            unaccept_flushes: 1,
            ..RecoveringSink::default()
        });
        let budget = ReaderBudget::with_max_limit();
        let until = Instant::now() + Duration::from_secs(10);
        let err = flush_bounded(&sink, &budget, until).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ResourceExhausted);
        assert!(flush_bounded(&sink, &budget, until).is_ok());
    }

    /// SUP-7: 既定の結果版は従来の append_part / flush の Ok を Accepted に、Err をそのまま写す。
    #[test]
    fn sup7_4957_default_outcome_maps_ok_and_err() {
        let ok = CallLog::default();
        let p = LinePart {
            index: 0,
            end: PartEnd::Lf,
            head: &[],
            at: SystemTime::UNIX_EPOCH,
        };
        assert_eq!(
            ok.append_part_outcome(StreamKind::Stdout, b"a", p).unwrap(),
            SinkOutcome::Accepted
        );
        assert_eq!(ok.flush_outcome().unwrap(), SinkOutcome::Accepted);
        let bad = CallLog {
            flush_err: true,
            ..CallLog::default()
        };
        assert_eq!(bad.flush_outcome().unwrap_err().code(), ErrorCode::Internal);
    }
}

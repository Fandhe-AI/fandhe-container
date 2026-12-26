//! `list` / `logs` コマンド本体（Linux は plugin を介さず core の状態ストアを直接読む。TASK-79.3・CLI-1・MS-6）。
//!
//! `commands::run_to` が argv を解析した後に [`run_list`] / [`run_logs`] を呼ぶ。状態は core の `StateStore::list` / `get`（OCI-5）
//! から読み、ID の文字種検証も core の型（`ContainerId`）を唯一の判定とする。状態ルートの解決・ストアの組み立て
//! は `create_start::production_runtime` を共用する。
//!
//! - 出力形式は `run_list` の doc、`logs` の構文・`--follow`・終了コードと固定文言は `run_logs` の doc、
//!   状態ルートの開き方と失敗時の文言は `store_open_failure`・`list_failure` の doc。delete でのコンテナログ
//!   （`@container-logs/<id>.log*`）の削除は core の delete の成功後に `stop_delete` が行う。
//! - `logs --follow` の期限（`FollowEnd::Deadline`）での終わりは、頼まれた範囲のログを出し切った正常な終わりなので op の
//!   記録では成功として数える。停止との区別は stderr の警告 1 行で付ける（#5681）。op の outcome は成否の 2 値のまま
//!   増やさない（メトリクスの契約を広げないため）。
//!
//! 未実装・簡易実装（REPAIR-3）:
//! - logs: 利用者向けの期限フラグ（`--until` 等）は v0.1 では足さない（決定（2026-12-10、窓口の判断）。理由は supervisor の
//!   `logs::reader` の module doc）。追従の遅延の短縮（inotify / kqueue）は行わない。
//! - list に JSON 出力・bundle 列は無い（1 件ずつの機械可読な形は `inspect` / `state`。bundle を出さない理由は `run_list` の doc）。
//! - macOS / Windows は plugin 発見機構経由（TASK-79.4・PLUG-4・TASK-125。設計は docs/design/plugin-backend-wiring.md。
//!   W1 の DTO〔#4662〕に logs の操作は無い）。非 Linux の `list` / `logs` / `inspect` は状態ストアを開かず、`plugin_backend` の固定文言表
//!   （`BackendFailure`）の失敗で終わる（fail-closed。macOS で検証と死活確認が通っても 5）。macOS の `state` だけは
//!   `keeper_relay` が VM 保持役へ中継する。

use std::io::Write;
use std::num::NonZeroU32;
use std::time::Instant;

use fandhe_container_core::observability::{OpName, OpOutcome, OpRecorder};
use fandhe_container_core::traits::{
    ContainerId, ContainerState, ErrorCode, GetStateRequest, ListStateRequest, MAX_PAGE_SIZE,
    StateRecord, StateStore, TraitError,
};

use fandhe_container_core::logging::{LogEvent, LogValue};
use fandhe_container_supervisor::logs::{
    ContainerActivity, FollowEnd, FollowOptions, LogReadFailure, LogReadOptions,
    MAX_FOLLOW_DURATION, StreamKind, TailCount, container_log_dir, container_log_rotation_config,
    read_container_log_with,
};

use super::CliExit;
use super::args::{GlobalArgs, InspectArgs, ListArgs, LogStreamArg, LogsArgs, StateArgs};
use super::create_start::{OP_LOG_ENV, export_ops, open_store, production_runtime};
use super::stop_delete::{
    WARNING_WRITE_TIMEOUT, emit_warning_bounded, warn_event, warn_line, write_warning_to_stderr,
};

/// list の固定ヘッダ行（LF 終端）。
const LIST_HEADER: &str = "ID\tSTATUS\tPID\n";

/// 走査するページ数の上限（REPAIR-5）。不正なストア実装が `next_cursor` を返し続けても無期限に回らない。
pub(super) const MAX_LIST_PAGES: u32 = 100_000;

/// 1 レコードを 1 行（LF 終端）で `out` へ追記する。PID が無ければ `-`。
fn format_record_line(record: &StateRecord, out: &mut String) {
    out.push_str(record.id().as_str());
    out.push('\t');
    out.push_str(record.status().state().as_str());
    out.push('\t');
    match record.status().pid() {
        Some(pid) => out.push_str(&pid.get().to_string()),
        None => out.push('-'),
    }
    out.push('\n');
}

/// list の失敗の出どころ。stdout の書き込み失敗を破損の診断対象にしない（誤って破損と伝えない）ための区別。
enum ListFailure {
    /// 状態ストア側の失敗（破損レコードによる fail-closed を含む）。
    Store(TraitError),
    /// stdout への書き込み失敗。
    Stdout,
}

impl From<TraitError> for ListFailure {
    fn from(e: TraitError) -> Self {
        ListFailure::Store(e)
    }
}

/// 状態ストアの全レコードをヘッダ付きで `out` へ書く。ページごとに 1 回の `write_all` で書き、全件を溜めない。
fn list_containers(
    store: &dyn StateStore,
    out: &mut dyn Write,
    page_size: NonZeroU32,
) -> Result<(), ListFailure> {
    out.write_all(LIST_HEADER.as_bytes())
        .map_err(|_| ListFailure::Stdout)?;
    let mut req = ListStateRequest::new(page_size)?;
    for _ in 0..MAX_LIST_PAGES {
        let page = store.list(&req)?;
        let mut buf = String::new();
        for record in page.records() {
            format_record_line(record, &mut buf);
        }
        if !buf.is_empty() {
            out.write_all(buf.as_bytes())
                .map_err(|_| ListFailure::Stdout)?;
        }
        match page.next_cursor() {
            Some(cursor) => req = req.with_cursor(cursor.clone()),
            None => return Ok(()),
        }
    }
    Err(ListFailure::Store(TraitError::new(
        ErrorCode::Internal,
        "state listing did not terminate",
    )))
}

/// list の失敗を終了値へ写す。破損レコードがあると `StateStore::list` は全体を fail-closed で失敗させる。
/// ストア側の失敗では、同じ `--root` を開き直して core の `find_corrupted` で破損の存在を確かめ、
/// あれば回復手段（`purge_corrupted` の管理操作）を示す固定文言にする（code・終了コードは list のまま。
/// ID・パスは出さない）。開き直せない・破損が見つからない場合は通常の写像（診断は 1 回だけでループしない。
/// REPAIR-5）。
fn list_failure(global: &GlobalArgs, f: &ListFailure) -> CliExit {
    match f {
        ListFailure::Stdout => CliExit::failed(ErrorCode::Internal),
        ListFailure::Store(e) => {
            let corrupted = open_store(global)
                .and_then(|s| s.find_corrupted())
                .is_ok_and(|found| !found.is_empty());
            if corrupted {
                CliExit::state_store_corrupted(e.code())
            } else {
                store_open_failure(e)
            }
        }
    }
}

/// 対象の状態レコードが存在することを確かめる（無ければ `NotFound`）。
fn container_exists(store: &dyn StateStore, id: &ContainerId) -> Result<(), TraitError> {
    store.get(&GetStateRequest::new(id.clone())).map(|_| ())
}

/// 計測へ成功・失敗を 1 回だけ記録する（core の list / get は記録しないため CLI 側で記録する。REPAIR-4）。
pub(super) fn record_op(recorder: &OpRecorder, op_name: &str, ok: bool, started: Instant) {
    if let Ok(name) = OpName::new(op_name) {
        let outcome = if ok {
            OpOutcome::Success
        } else {
            OpOutcome::Failure
        };
        let _ = recorder.record(&name, outcome, started.elapsed());
    }
}

/// 状態ストアを開く段階の失敗を終了値へ写す。状態ルートが無ければ core の `FileStateStore::open` が親の下に 0700 で
/// 作る（stop / delete も同じ）。読み取り専用の open は足さない（list / get も `@lock` を作り、新規ルートで `@revision` の
/// 初期化を省くと以後の create が恒久的に fail-closed になるため）。コンテナ ID を参照していない段階の `NotFound` は
/// 状態ルートの親の不在であり（ルート自体は open が作る）、コンテナ不在（`container not found`）と誤報しない。
///
/// 非 Linux では plugin 解決の失敗（`plugin_backend::BackendFailure`）を先に拾い、未導入・信頼性検証の拒否などを区別
/// できる固定文言で出す（C1・TASK-79.4）。照合は `plugin_backend` の固定文言表との完全一致のみ（コードは表のもの。
/// 発見の失敗だけは走査の 3 コードも受ける）で、出すのはその `&'static str` 定数と元のコードだけ。
/// core の `TraitError::message`（`--root` 不正・発見の I/O エラー等を含む）は出力へ流さず、表に無い失敗は汎用文言に
/// 落とす。
pub(super) fn store_open_failure(e: &TraitError) -> CliExit {
    #[cfg(not(target_os = "linux"))]
    if let Some(kind) = super::plugin_backend::BackendFailure::classify(e) {
        // 元のコードで出す（発見の失敗は走査のコードを保つ。他の種別は表のコードと同じ）。
        return CliExit::Error(crate::error::CliError::new(e.code(), kind.message()));
    }
    match e.code() {
        ErrorCode::NotFound => CliExit::state_root_parent_not_found(),
        c => CliExit::failed(c),
    }
}

/// 本番入口の `list`。成功時は stdout に一覧を出す。
///
/// - 形式: タブ区切り（LF 固定）。1 行目は固定ヘッダ `ID\tSTATUS\tPID`、以降 1 レコード 1 行で
///   `<id>\t<status>\t<pid または ->`。並びは ID 昇順、0 件はヘッダのみで終了コード 0。
/// - 値: core 検証済みの ID・固定語の状態（`creating/created/running/stopped`）・10 進の PID だけでエスケープ不要。
///   `bundle` や annotations は任意の UTF-8（端末制御文字を含み得る）のため出さない（インジェクション回避。SEC-1。
///   読める形は `inspect` / `state`）。
pub(super) fn run_list(global: &GlobalArgs, _args: &ListArgs, stdout: &mut dyn Write) -> CliExit {
    let started = Instant::now();
    let rt = match production_runtime(global, OpRecorder::new(), "list", started, || Ok(())) {
        Ok((rt, ())) => rt,
        // core 到達前の失敗は production_runtime が記録・出力済み。
        Err(e) => return store_open_failure(&e),
    };
    let page_size = NonZeroU32::new(MAX_PAGE_SIZE).unwrap_or(NonZeroU32::MIN);
    let result = list_containers(rt.store.as_ref(), stdout, page_size);
    record_op(&rt.recorder, "list", result.is_ok(), started);
    export_ops(&rt.recorder, std::env::var_os(OP_LOG_ENV).as_deref());
    match result {
        Ok(()) => CliExit::Success,
        // list はコンテナを参照しないため、NotFound はコンテナ不在ではない。
        Err(f) => list_failure(global, &f),
    }
}

/// `logs` のコンテナログ読み出しの失敗を終了値へ写す。ログ側の `NotFound` は「コンテナ不在」ではないため
/// `Internal` へ寄せる（`container not found` と誤報しない。出力に core のメッセージ・パスは流さない。ERR-1）。
fn log_read_failure(f: &LogReadFailure) -> CliExit {
    match f {
        LogReadFailure::Output => CliExit::failed(ErrorCode::Internal),
        LogReadFailure::Source(e) => CliExit::container_log_failed(e),
    }
}

/// 試験専用: `--follow` の期限を上書きする環境変数（feature `logs-test-support` のときだけ読む。10 進ミリ秒）。
#[cfg(feature = "logs-test-support")]
const TEST_FOLLOW_DEADLINE_ENV: &str = "FANDHE_CONTAINER_TEST_LOGS_FOLLOW_DEADLINE_MS";

/// `--follow` が期限で終わったことを示す stderr の event 名（ERR-4）。
const EVT_FOLLOW_DEADLINE: LogEvent = warn_event("logs_follow_deadline_reached");

/// `--follow` が期限で終わったときの stderr の 1 行（level `warn`・code `TIMEOUT`。CLI-1・REPAIR-5）。
///
/// 終了コードは停止での終わりと同じ 0 のまま、この行の有無で期限と停止を見分けさせる（停止・ログ削除では出さない）。
fn follow_deadline_notice() -> String {
    warn_line(
        EVT_FOLLOW_DEADLINE,
        &[
            ("code", LogValue::Str(ErrorCode::Timeout.as_str())),
            (
                "message",
                LogValue::Str(
                    "log follow reached its deadline; the container may still be running",
                ),
            ),
        ],
    )
}

/// `--follow` の期限。既定は上限（24 時間）。試験用 feature のときだけ環境変数で短くできる（不正な値は無視する）。
fn follow_deadline() -> std::time::Duration {
    #[cfg(feature = "logs-test-support")]
    if let Some(ms) = std::env::var(TEST_FOLLOW_DEADLINE_ENV)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        return std::time::Duration::from_millis(ms).min(MAX_FOLLOW_DURATION);
    }
    MAX_FOLLOW_DURATION
}

/// 引数から supervisor の読み出しオプションを組む。範囲外は構築の段階で `InvalidArgument`（args が先に弾くため防御）。
fn read_options(args: &LogsArgs) -> Result<LogReadOptions, TraitError> {
    let mut opts = LogReadOptions::default().with_escape(args.escape);
    if let Some(n) = args.tail {
        opts = opts.with_tail(TailCount::new(n)?);
    }
    if let Some(s) = args.stream {
        opts = opts.with_stream(match s {
            LogStreamArg::Stdout => StreamKind::Stdout,
            LogStreamArg::Stderr => StreamKind::Stderr,
        });
    }
    if args.follow {
        opts = opts.with_follow(FollowOptions::new(follow_deadline())?);
    }
    Ok(opts)
}

/// `--follow` の継続判定用に、状態ストアの記録から稼働状態を読む（書き手の sink がいないときだけ supervisor が呼ぶ）。
///
/// 記録が `Running` なら `Running`、それ以外（`Created`・`Stopped`・記録の不在）は `NotRunning`、読み取りの失敗は
/// `Unknown`（追従を続ける。早く終えると取りこぼし、失敗にすると長い追従が一時的な競合で中断するため。
/// REPAIR-5）。
fn container_activity(store: &dyn StateStore, id: &ContainerId) -> ContainerActivity {
    match store.get(&GetStateRequest::new(id.clone())) {
        Ok(rec) if rec.status().state() == ContainerState::Running => ContainerActivity::Running,
        Ok(_) => ContainerActivity::NotRunning,
        Err(e) if e.code() == ErrorCode::NotFound => ContainerActivity::NotRunning,
        Err(_) => ContainerActivity::Unknown,
    }
}

/// 本番入口の `logs`。対象の存在を確かめ、supervisor の読み出し入口でコンテナログを古い世代から現在ログの順に、
/// ファイルのバイト列のまま（`stdout ` / `stderr ` のタグと LF を残す）stdout へ出す（CLI-1・SUP-7）。
///
/// 読み出しは supervisor の `logs::read_container_log`。本 module は `<state_root>/@container-logs`（書き手と同じ `container_log_dir`・
/// `container_log_rotation_config`）を決めて呼び、stdout へ渡すだけにする（fail-closed）。コンテナの出力は CLI の stderr へ
/// 出さない（stderr は失敗と期限の警告の 1 行 JSON の契約。ERR-1・ERR-2）。
/// 構文は `logs [--follow] [--tail <N>] [--stream <stdout|stderr>] [--escape] [--] <id>`（順不同・各 1 回まで。長い形だけ。3 OS 共通）。
/// `--tail` は `0..=1,000,000`（範囲外は使い方エラー）。各オプションの意味・`--follow` の終わり方と遅延・世代数 1 の
/// 拒否は supervisor の `logs::reader` の module doc。
/// `--follow` の期限は組み込みの 24 時間（値はオーナー確認待ち）。SIGINT・SIGTERM・SIGHUP は `signals` が転送後に
/// 既定動作で終了し、起動時に `SIG_IGN` を継承したシグナルは上書きしない。試験専用 feature `logs-test-support` の
/// ときだけ `FANDHE_CONTAINER_TEST_LOGS_FOLLOW_DEADLINE_MS`（10 進ミリ秒。上限で丸め、不正なら無視）で期限を短くできる。
///
/// 終了コード（コード名・固定文言）:
/// - 0: ログが無い（ディレクトリが無い・ファイルが 0 件・0 バイト。stdout は空）・ログがある（レコード列）・
///   追従の終わり（停止・ログの削除・期限）。期限のときだけ stderr に警告 1 行（[`follow_deadline_notice`]）を出す。
/// - 2 `INVALID_ARGUMENT`: ID の文字種違反。
/// - 3 `NOT_FOUND`: 状態ルートの親が無い（`parent of the state root not found`）・状態レコードが無い（`container not found`）。
/// - 1 `INTERNAL`: ログを読めない（名前空間に受理できない名前・symlink・権限・I/O エラー・レコードの破損。
///   `container log could not be read`）・stdout への書き込み失敗。
/// - 9 `UNAVAILABLE`: 世代の入れ替わりが収まらない（`container log is rotating; retry`）・追従が追いつけない
///   （`container log rotated faster than it could be followed`）。
/// - 5 `FAILED_PRECONDITION`: 読む量の上限超過（`container log exceeds the read limit`）。
/// - 状態ルートを開けない（非 Linux は plugin 解決の失敗）: core のコードどおり（非 Linux は候補なしで 5、他は 8 / 6）。
pub(super) fn run_logs(global: &GlobalArgs, args: &LogsArgs, stdout: &mut dyn Write) -> CliExit {
    let started = Instant::now();
    let prepared = production_runtime(global, OpRecorder::new(), "logs", started, || {
        ContainerId::new(args.id.as_str())
    });
    let (rt, id) = match prepared {
        Ok(v) => v,
        Err(e) => return store_open_failure(&e),
    };
    let exit = match container_exists(rt.store.as_ref(), &id) {
        Err(e) => CliExit::failed(e.code()),
        Ok(()) => match rt.store.host_state_root() {
            // `FileStateStore` では起きない防御。ログの置き場が決められなければ読めない（fail-closed）。
            None => CliExit::unimplemented(),
            Some(root) => match read_options(args) {
                Err(e) => CliExit::failed(e.code()),
                Ok(opts) => {
                    let dir = container_log_dir(root);
                    let store = rt.store.as_ref();
                    let mut activity = || container_activity(store, &id);
                    match read_container_log_with(
                        &dir,
                        &id,
                        container_log_rotation_config(),
                        &opts,
                        stdout,
                        &mut activity,
                    ) {
                        Ok(report) => {
                            if report.follow_end() == Some(FollowEnd::Deadline) {
                                emit_warning_bounded(
                                    follow_deadline_notice(),
                                    write_warning_to_stderr,
                                    WARNING_WRITE_TIMEOUT,
                                );
                            }
                            CliExit::Success
                        }
                        Err(f) => log_read_failure(&f),
                    }
                }
            },
        },
    };
    record_op(
        &rt.recorder,
        "logs",
        matches!(exit, CliExit::Success),
        started,
    );
    export_ops(&rt.recorder, std::env::var_os(OP_LOG_ENV).as_deref());
    exit
}

/// `inspect` の本体（CLI-1・SUP-11）。supervisor の `inspect::inspect` が整形した 1 行の JSON（末尾 LF）を stdout へ
/// そのまま書く（2 つ目の整形を持たない。REPAIR-1）。状態は書き換えない。
///
/// 失敗は構造化エラー(不在は `NOT_FOUND`、書き込み失敗は `INTERNAL`)。出力は部分的に作らない(整形は書き込み前に完了する)。
pub(super) fn run_inspect(
    global: &GlobalArgs,
    args: &InspectArgs,
    stdout: &mut dyn Write,
) -> CliExit {
    let started = Instant::now();
    let prepared = production_runtime(global, OpRecorder::new(), "inspect", started, || {
        ContainerId::new(args.id.as_str())
    });
    let (rt, id) = match prepared {
        Ok(v) => v,
        Err(e) => return store_open_failure(&e),
    };
    let exit = match fandhe_container_supervisor::inspect::inspect(rt.store.as_ref(), &id) {
        Err(e) => CliExit::failed(e.code()),
        Ok(report) => match report.write_json(stdout).and_then(|()| stdout.flush()) {
            Ok(()) => CliExit::Success,
            Err(_) => CliExit::failed(ErrorCode::Internal),
        },
    };
    record_op(
        &rt.recorder,
        "inspect",
        matches!(exit, CliExit::Success),
        started,
    );
    export_ops(&rt.recorder, std::env::var_os(OP_LOG_ENV).as_deref());
    exit
}

/// `state` の本体（CLI-1・SUP-11）。`inspect` と同じ読み口で、supervisor の `InspectReport::write_oci_state_json` が整形した OCI state
/// の 1 行 JSON（末尾 LF）を stdout へ書く（整形は supervisor に 1 つだけ。cli に JSON を組まない。REPAIR-1・REPAIR-2）。
/// 状態は書き換えない。
///
/// 失敗は `inspect` と同じ(不在は `NOT_FOUND`、書き込み失敗は `INTERNAL`)。出力は部分的に作らない。
// macOS（`plugin` feature あり）では `keeper_relay` が代わりに受け持ち、呼ばれない。
#[cfg_attr(all(target_os = "macos", feature = "plugin"), allow(dead_code))]
pub(super) fn run_state(global: &GlobalArgs, args: &StateArgs, stdout: &mut dyn Write) -> CliExit {
    let started = Instant::now();
    let prepared = production_runtime(global, OpRecorder::new(), "state", started, || {
        ContainerId::new(args.id.as_str())
    });
    let (rt, id) = match prepared {
        Ok(v) => v,
        Err(e) => return store_open_failure(&e),
    };
    let exit = match fandhe_container_supervisor::inspect::inspect(rt.store.as_ref(), &id) {
        Err(e) => CliExit::failed(e.code()),
        Ok(report) => match report
            .write_oci_state_json(stdout)
            .and_then(|()| stdout.flush())
        {
            Ok(()) => CliExit::Success,
            Err(_) => CliExit::failed(ErrorCode::Internal),
        },
    };
    record_op(
        &rt.recorder,
        "state",
        matches!(exit, CliExit::Success),
        started,
    );
    export_ops(&rt.recorder, std::env::var_os(OP_LOG_ENV).as_deref());
    exit
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_container_core::traits::{ContainerStatus, StateRevision};

    fn record(status: ContainerStatus) -> StateRecord {
        StateRecord::new(status, std::env::temp_dir(), StateRevision::from_raw(1)).expect("rec")
    }

    fn cid(s: &str) -> ContainerId {
        ContainerId::new(s).expect("id")
    }

    /// CLI-1・REPAIR-5: 期限の警告は level・event・code・message だけの 1 行 JSON（ID・パスを含めない。ERR-4）。
    #[test]
    fn repair5_follow_deadline_notice_shape() {
        assert_eq!(
            follow_deadline_notice(),
            "{\"level\":\"warn\",\"event\":\"logs_follow_deadline_reached\",\"code\":\"TIMEOUT\",\"message\":\"log follow reached its deadline; the container may still be running\"}\n"
        );
    }

    /// CLI-1: 1 行の形式（pid なし `-`・pid あり 10 進）。
    #[test]
    fn cli1_format_record_line() {
        let mut s = String::new();
        let pid = NonZeroU32::new(4242);
        format_record_line(&record(ContainerStatus::created(cid("a1"), None)), &mut s);
        format_record_line(&record(ContainerStatus::running(cid("b2"), pid)), &mut s);
        format_record_line(
            &record(ContainerStatus::stopped(cid("c3"), Some(0))),
            &mut s,
        );
        assert_eq!(s, "a1\tcreated\t-\nb2\trunning\t4242\nc3\tstopped\t-\n");
    }

    fn stderr_line(e: &CliExit) -> String {
        let mut buf = Vec::new();
        e.write_stderr(&mut buf).expect("write");
        String::from_utf8(buf).expect("utf8")
    }

    /// CLI-1: ストアを開く段階の NotFound は状態ルートの親の不在で、コンテナ不在と区別される。
    #[test]
    fn cli1_store_open_not_found_is_state_root_parent() {
        let nf = TraitError::new(ErrorCode::NotFound, "x");
        let e = store_open_failure(&nf);
        assert_eq!(e.exit_code(), 3);
        assert_eq!(
            stderr_line(&e),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"NOT_FOUND\",\"message\":\"parent of the state root not found\"}\n"
        );
        let inv = TraitError::new(ErrorCode::InvalidArgument, "x");
        let e = store_open_failure(&inv);
        assert_eq!(e.exit_code(), 2);
        assert_eq!(
            stderr_line(&e),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INVALID_ARGUMENT\",\"message\":\"invalid argument\"}\n"
        );
    }

    /// C1: 非 Linux の plugin 解決失敗は「未導入」「検証の拒否」「ホストが検証しない」で別の固定文言になる。
    /// 表に無い失敗（任意文言）は汎用文言のまま。
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn c1_plugin_failures_have_distinct_identifiers_off_linux() {
        use super::super::plugin_backend::BackendFailure;
        let e = store_open_failure(&BackendFailure::NotInstalled.into_error());
        assert_eq!(e.exit_code(), 5);
        assert_eq!(
            stderr_line(&e),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"platform backend plugin is not installed\"}\n"
        );
        let e = store_open_failure(&BackendFailure::TrustNotPerformedOnHost.into_error());
        assert_eq!(e.exit_code(), 8);
        assert_eq!(
            stderr_line(&e),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"UNIMPLEMENTED\",\"message\":\"plugin trust verification is not performed on this host\"}\n"
        );
        let e = store_open_failure(&BackendFailure::Untrusted.into_error());
        assert_eq!(e.exit_code(), 6);
        assert_eq!(
            stderr_line(&e),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"PERMISSION_DENIED\",\"message\":\"platform backend plugin failed trust verification\"}\n"
        );
        // 一覧用の 2 値（#2231 の決定 (10)）。
        let e = store_open_failure(&BackendFailure::AllowlistMissing.into_error());
        assert_eq!(e.exit_code(), 5);
        assert_eq!(
            stderr_line(&e),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"plugin hash allowlist is missing\"}\n"
        );
        let e = store_open_failure(&BackendFailure::AllowlistUntrustedOrMalformed.into_error());
        assert_eq!(e.exit_code(), 6);
        assert_eq!(
            stderr_line(&e),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"PERMISSION_DENIED\",\"message\":\"plugin hash allowlist is untrusted or malformed\"}\n"
        );
        let e = store_open_failure(&TraitError::new(ErrorCode::FailedPrecondition, "detail"));
        assert_eq!(
            stderr_line(&e),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"failed precondition\"}\n"
        );
    }

    /// PLUG-11: 発見の失敗は走査のコード（権限 6・上限 5・その他 1）を保ったまま届くため、
    /// 3 つのコードのどれでも `list`・`logs`（`inspect`・`state` も同じ `store_open_failure`）が発見の失敗の固定文言を出し、
    /// コードと終了コードは元のまま。文言が一致しても他のコードは汎用文言のまま。
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn plug11_4705_discovery_failure_keeps_code_and_fixed_message() {
        use super::super::plugin_backend::BackendFailure;
        let msg = BackendFailure::DiscoveryFailed.message();
        for (code, name, exit) in [
            (ErrorCode::PermissionDenied, "PERMISSION_DENIED", 6),
            (ErrorCode::FailedPrecondition, "FAILED_PRECONDITION", 5),
            (ErrorCode::Internal, "INTERNAL", 1),
        ] {
            let e = store_open_failure(&TraitError::new(code, msg));
            assert_eq!(e.exit_code(), exit, "{code:?}");
            assert_eq!(
                stderr_line(&e),
                format!(
                    "{{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"{name}\",\"message\":\"platform backend plugin discovery failed\"}}\n"
                )
            );
        }
        let e = store_open_failure(&TraitError::new(ErrorCode::Unavailable, msg));
        assert_eq!(
            stderr_line(&e),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"UNAVAILABLE\",\"message\":\"unavailable\"}\n"
        );
    }

    #[cfg(target_os = "linux")]
    mod linux {
        use super::*;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use fandhe_container_core::oci_runtime::create;
        use fandhe_container_core::state_store::{FileStateStore, StateRoot};
        use fandhe_container_core::traits::CreateRequest;

        /// テスト用の一意な一時ディレクトリ（Drop で削除）。
        struct TmpDir(
            PathBuf,
            #[allow(dead_code)] crate::scratch_root::ScratchDir, // 保持が目的（drop で親を消す）
        );

        impl TmpDir {
            fn new(tag: &str) -> Self {
                static SEQ: AtomicUsize = AtomicUsize::new(0);
                let n = SEQ.fetch_add(1, Ordering::SeqCst);
                let scratch = crate::scratch_root::ScratchDir::new(
                    "fc-cli-ll",
                    std::time::Duration::from_secs(10),
                );
                let p = scratch.path().join(format!("{tag}-{n}"));
                std::fs::create_dir(&p).expect("mkdir");
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700))
                        .expect("chmod");
                }
                Self(p, scratch)
            }
        }

        impl Drop for TmpDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        /// 書き込みに失敗する Write。
        struct FailingWriter;

        impl Write for FailingWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("closed"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        fn store(base: &TmpDir) -> FileStateStore {
            let root = StateRoot::from_override(base.0.join("state")).expect("root");
            FileStateStore::open(root).expect("open")
        }

        fn make_bundle(base: &TmpDir) -> PathBuf {
            let b = base.0.join("bundle");
            std::fs::create_dir_all(b.join("rootfs")).expect("rootfs");
            std::fs::write(
                b.join("config.json"),
                r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/echo","it"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#,
            )
            .expect("config");
            b
        }

        fn create_all(base: &TmpDir, st: &FileStateStore, names: &[&str]) {
            let rec = OpRecorder::new();
            for n in names {
                let req = CreateRequest::new(ContainerId::new(*n).expect("id"), make_bundle(base))
                    .expect("req");
                create(st, &rec, &req).expect("create");
            }
        }

        fn listed(st: &FileStateStore, page: u32) -> String {
            let mut out = Vec::new();
            list_containers(st, &mut out, NonZeroU32::new(page).expect("nz"))
                .unwrap_or_else(|_| panic!("list"));
            String::from_utf8(out).expect("utf8")
        }

        /// CLI-1: 0 件はヘッダのみ。
        #[test]
        fn cli1_list_empty_is_header_only() {
            let base = TmpDir::new("empty");
            let st = store(&base);
            assert_eq!(listed(&st, 2), "ID\tSTATUS\tPID\n");
        }

        /// CLI-1: 複数件は ID 昇順で、ページ境界（3 件 / ページサイズ 2、1 件ずつ）をまたいでも全件出る。
        #[test]
        fn cli1_list_spans_pages() {
            let base = TmpDir::new("pages");
            let st = store(&base);
            create_all(&base, &st, &["c3", "a1", "b2"]);
            let expect = "ID\tSTATUS\tPID\na1\tcreated\t-\nb2\tcreated\t-\nc3\tcreated\t-\n";
            assert_eq!(listed(&st, 2), expect);
            assert_eq!(listed(&st, 1), expect);
            assert_eq!(listed(&st, 1000), expect);
        }

        /// CLI-1: logs の存在確認。無ければ NotFound、あれば Ok。
        #[test]
        fn cli1_container_exists() {
            let base = TmpDir::new("exists");
            let st = store(&base);
            create_all(&base, &st, &["a1"]);
            let a1 = ContainerId::new("a1").expect("id");
            let nope = ContainerId::new("nope").expect("id");
            assert!(container_exists(&st, &a1).is_ok());
            let e = container_exists(&st, &nope).expect_err("nf");
            assert_eq!(e.code(), ErrorCode::NotFound);
        }

        /// 書き込み失敗は panic せず Internal になる。
        #[test]
        fn err2_list_write_failure_is_internal() {
            let base = TmpDir::new("wfail");
            let st = store(&base);
            let f = list_containers(&st, &mut FailingWriter, NonZeroU32::MIN).expect_err("io");
            assert!(matches!(f, ListFailure::Stdout));
            let e = list_failure(&GlobalArgs::default(), &f);
            assert_eq!(e.exit_code(), 1);
            assert_eq!(
                stderr_line(&e),
                "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INTERNAL\",\"message\":\"operation failed\"}\n"
            );
        }
    }
}

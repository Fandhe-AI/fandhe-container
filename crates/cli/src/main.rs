//! バイナリ `fandhe-container` の入口（薄いラッパー。ロジックは lib 側の `fandhe_container_cli::commands`。TASK-79.1・TASK-79.2.1・CLI-1・MS-6）。
//!
//! 終了コードは core の ERR-2 表に従う: 0 は成功（出力なし。`list` と `image ls` / `system df` / `image rm` / `image tag` のみ stdout へ表を出す）、2 は使い方エラー・不正引数、
//! 3 は対象なし、6 は権限による拒否、8 は未実装など。
//! `setup`（CLI-2）は OS 固有設定の要求ステップを stdout へ出す（Linux は rootful のときだけ要る特権ランチャーのインストール手順を 1 行表示して 0。表示のみで実行しない。#1454・#1722）。`start` は同じディレクトリの supervisor を起動して結果を受け取る（#1718）。supervisor は core の本番 launcher で起動する（実体の隣に `fandhe-container-launcher` があれば rootful のインストールとしてランチャー経由〔#2442〕。uid 0 の起動は権限検査に到達すれば `PERMISSION_DENIED`（6）の恒久拒否。#2241 の決定・#4709）。
//! Windows では `setup` と使い方の誤り以外を同じディレクトリの補助 `fandhe-container-windows-host.exe` へ中継し、補助の終了コードを返す（#4675）。
//! `--version` だけの起動は、どの OS でも版の 1 行 JSON を stdout へ出して 0 で終わる（WIN-1・CLI-1・#4683）。
//! unix では起動時に SIGINT・SIGTERM・SIGHUP のハンドラを登録し、起動中の plugin へ転送してから終了する（#1513・PLUG-7）。
//! 失敗時のエラー行は stderr の最終行の英語 1 行 JSON（ERR-1 の `code` / `message`。core 由来は `op` も）。
//! `--plugin-path-search` で opt-in したときは、その前に PATH 候補ごとの警告行（共通ログ型。`level`・`event` つき。
//! #3119）が先行する。エラー行のキー構成は警告行とは別に移行中（#3118・#3120）で、ここでは固定しない。
//! 終了時に、plugin の後始末の失敗のうち `Drop` で即時に書けなかった記録（`fandhe_container_plugin::take_pending_child_cleanup_failures`）を
//! コマンド結果の行の後に stderr へ 1 行ずつ出す。記録であって失敗の判定ではないため終了コードは変えない（#1673・REPAIR-4・PLUG-7）。
//! 監査の通知（`commands::take_deferred_audit_notices`。#4929・#4943）はコマンド結果の行の直前に出す（ERR-1）。

use std::process::ExitCode;
use std::time::Duration;

use fandhe_container_cli::FALLBACK_MAX;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use fandhe_container_cli::stderr_pipe;

/// 縮退出力で、エラー行だけで [`FALLBACK_MAX`] を超えるときに `message` の代わりに入れる固定文。
const FALLBACK_LONG_MESSAGE: &str = "error message omitted: too long for the fallback output";

/// 終了時に延期した診断を stderr へ出す待ちの上限（REPAIR-5）。
const DEFERRED_REPORT_TIMEOUT: Duration = Duration::from_secs(2);

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    // 版の問い合わせは Windows でも中継せず、この実行ファイルの版を答える。書けなければほかのコマンドと
    // 同じ経路で構造化エラーを出す（WIN-1・CLI-1・ERR-1）。
    let exit = match fandhe_container_cli::commands::version_query(&args) {
        Some(info) => {
            fandhe_container_cli::commands::write_version(info, &mut std::io::stdout().lock())
        }
        None => {
            // 親が受けたシグナルを起動中の plugin へ転送する。登録に失敗したらコマンドを実行せず（fail-closed）、
            // その失敗もコマンド結果と同じ期限付きの出力経路へ流す（main で無期限に書かない。REPAIR-5・#1778）。
            #[cfg(unix)]
            let exit = match fandhe_container_cli::signals::install_signal_forwarding() {
                Ok(()) => fandhe_container_cli::commands::run(args),
                Err(e) => fandhe_container_cli::commands::CliExit::Error(e),
            };
            #[cfg(windows)]
            let exit = fandhe_container_cli::commands::run_windows_host(args);
            #[cfg(not(any(unix, windows)))]
            let exit = fandhe_container_cli::commands::run(args);
            exit
        }
    };
    let code = exit.exit_code();
    // plugin feature が無効なら plugin を起動できず、延期した後始末の記録も無い（PLUG-3・#3204）。
    #[cfg(feature = "plugin")]
    let mut pending = fandhe_container_plugin::take_pending_child_cleanup_failures();
    // `Drop` の即時書き込みが途中で切れた断片が stderr に残っていれば、結果の JSON が連結しないよう
    // 結果の前に改行で分離する（#1673）。
    #[cfg(feature = "plugin")]
    let partial = pending.take_partial_write_mark();
    #[cfg(not(feature = "plugin"))]
    let partial = false;
    let notices = fandhe_container_cli::commands::take_deferred_audit_notices();
    // 断片分離の改行・コマンド結果・延期した後始末の記録は、順序を保ったまま 1 つの別スレッドで書く。
    // stderr が満杯の pipe / socket だと write が永久にブロックし得るため、main ではブロックし得る書き込みを
    // 一切せず有限の期限で待つ（REPAIR-5。スレッドを起動できないときの縮退出力もブロックしない 1 回の書き込みに限る）。期限内に終わらなければスレッドを置き去りにして終了する
    // （main の return でプロセスごと破棄される）。終了コードは書き込みの成否に依存させない。
    report_deferred(
        Report {
            partial,
            notices,
            exit,
            #[cfg(feature = "plugin")]
            pending,
        },
        DEFERRED_REPORT_TIMEOUT,
        spawn_thread,
        write_stderr,
        write_stderr_fallback,
    );
    ExitCode::from(code)
}

/// スレッドを起動する関数（テストで失敗を注入するため差し替え可能にする）。
type Spawner = fn(Box<dyn FnOnce() + Send>) -> std::io::Result<()>;

fn spawn_thread(job: Box<dyn FnOnce() + Send>) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("deferred-report".to_string())
        .spawn(job)
        .map(|_| ())
}

/// 延期した記録を `write` で出す。別スレッドで書き有限の期限で待つ。スレッド起動に失敗したら
/// 延期した記録は諦め、`fallback` を呼び出し元のスレッドで実行する。`fallback` はブロックし得る書き込みを
/// してはならない（本番の [`write_stderr_fallback`] は、ブロックしないと保証できる場合にだけ 1 回書く。
/// #1673・REPAIR-4・REPAIR-5）。
fn report_deferred<T: Send + 'static>(
    pending: T,
    timeout: Duration,
    spawn: Spawner,
    write: fn(&T),
    fallback: fn(&T),
) {
    let (tx, rx) = std::sync::mpsc::channel();
    // 起動失敗時に呼び出し元へ値を戻せるよう、スレッドとは共有スロット経由で受け渡す。
    let slot = std::sync::Arc::new(std::sync::Mutex::new(Some(pending)));
    let job_slot = std::sync::Arc::clone(&slot);
    let job: Box<dyn FnOnce() + Send> = Box::new(move || {
        let taken = job_slot.lock().ok().and_then(|mut g| g.take());
        if let Some(p) = taken {
            write(&p);
        }
        let _ = tx.send(());
    });
    if spawn(job).is_ok() {
        let _ = rx.recv_timeout(timeout);
    } else if let Some(p) = slot.lock().ok().and_then(|mut g| g.take()) {
        fallback(&p);
    }
}

/// 終了時に stderr へ出す内容一式（改行・監査の縮退の通知・結果・延期した記録の順）。
struct Report {
    partial: bool,
    notices: Vec<u8>,
    exit: fandhe_container_cli::commands::CliExit,
    #[cfg(feature = "plugin")]
    pending: fandhe_container_plugin::PendingChildCleanup,
}

fn write_stderr(r: &Report) {
    write_report(r, &mut std::io::stderr());
}

/// [`Report`] を順に `out` へ書く（出力の失敗は無視する）。
fn write_report(r: &Report, out: &mut dyn std::io::Write) {
    if r.partial {
        let _ = out.write_all(b"\n");
    }
    let _ = out.write_all(&r.notices);
    let _ = r.exit.write_stderr(out);
    #[cfg(feature = "plugin")]
    let _ = r.pending.write_json_lines(out);
}

/// スレッドを起動できなかったときの縮退出力（main スレッドで呼ばれる）。延期した記録は出さず、断片分離の改行と
/// コマンド結果（`code` / `message`）だけを、ブロックしないと保証できる場合にだけ 1 回で書く（#1673・REPAIR-5）。
///
/// 期限付きスレッドが無いため、通常の `write_all` は満杯の pipe / socket で無期限に止まり得る。そこで
/// 1 回だけ書く。OS ごとの保証:
/// - Linux（x86_64 / aarch64）で stderr が pipe: `O_NONBLOCK` で開き直して 1 回書く（`stderr_pipe::write`）。空きが
///   足りなければ何も書かずに戻る
/// - 同じく stderr が AF_UNIX socket（`fandhe_container_plugin::write_stderr_nonblocking`）: `send(MSG_DONTWAIT | MSG_NOSIGNAL)` 1 回。満杯なら
///   `WouldBlock` で即座に戻る。一部だけ書けても再試行しない（この後に stderr へ書くものは無いため、切れた行が
///   後続の行と連結することはない）
/// - それ以外（端末・通常ファイル、macOS、Windows）: 待たない手段が無いため書かない。この縮退経路では
///   ERR 系の構造化エラーは失われ、終了コードだけが残る（無期限に止まらないこと〔REPAIR-5〕を優先する）
fn write_stderr_fallback(r: &Report) {
    let bytes = fallback_bytes(r.partial, &r.notices, &r.exit);
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if !bytes.is_empty() && stderr_pipe::write(&bytes) == stderr_pipe::PipeWrite::Written {
        return;
    }
    // plugin feature が無効なら socket へ待たずに書く手段（plugin crate の `write_stderr_nonblocking`）が無いため書かない。
    // 無期限に止まらないこと（REPAIR-5）を優先し、構造化エラーは失われて終了コードだけが残る（PLUG-3・#3204）。
    #[cfg(feature = "plugin")]
    if !bytes.is_empty() {
        let _ = fandhe_container_plugin::write_stderr_nonblocking(&bytes);
    }
    #[cfg(not(feature = "plugin"))]
    let _ = bytes;
}

/// 縮退出力の内容（断片分離の改行・監査の縮退の通知・コマンド結果の順）を 1 つのバッファへ組み立てる
/// （1 回の書き込みで出すため）。全体は [`FALLBACK_MAX`] 以下で、収まらない通知は後ろから行ごと落とし、コマンド結果を残す（ERR-1）。
///
/// コマンド結果だけで上限を超えるときは、同じ `code`（ERR-2 の行は `op` も）と [`FALLBACK_LONG_MESSAGE`] で行を作り直す。
/// `message` の末尾を切らずに固定文にするのは、JSON のエスケープで行の長さが `message` の長さから決まらないため。
fn fallback_bytes(
    partial: bool,
    notices: &[u8],
    exit: &fandhe_container_cli::commands::CliExit,
) -> Vec<u8> {
    let mut buf = Vec::new();
    if partial {
        buf.push(b'\n');
    }
    let mut result = Vec::new();
    let _ = exit.write_stderr(&mut result);
    if buf.len() + result.len() > FALLBACK_MAX {
        result.clear();
        let _ = with_fallback_message(exit).write_stderr(&mut result);
    }
    for line in notices.split_inclusive(|b| *b == b'\n') {
        if buf.len() + line.len() + result.len() > FALLBACK_MAX {
            break;
        }
        buf.extend_from_slice(line);
    }
    buf.extend_from_slice(&result);
    buf
}

/// 失敗の `message` だけを [`FALLBACK_LONG_MESSAGE`] に替えた結果を作る（失敗以外は行を持たないため `Success`）。
fn with_fallback_message(
    exit: &fandhe_container_cli::commands::CliExit,
) -> fandhe_container_cli::commands::CliExit {
    use fandhe_container_cli::commands::CliExit;
    use fandhe_container_cli::error::CliError;
    use fandhe_container_core::oci_runtime::OciRuntimeError;
    match exit {
        CliExit::Error(e) => CliExit::Error(CliError::new(e.code(), FALLBACK_LONG_MESSAGE)),
        CliExit::NotStarted { exit_code, error } => CliExit::NotStarted {
            exit_code: *exit_code,
            error: CliError::new(error.code(), FALLBACK_LONG_MESSAGE),
        },
        CliExit::Runtime(e) => CliExit::Runtime(OciRuntimeError::new(
            e.op(),
            e.code(),
            FALLBACK_LONG_MESSAGE,
        )),
        CliExit::Success | CliExit::Diagnosed(_) | CliExit::Executed(_) => CliExit::Success,
    }
}

#[cfg(test)]
#[path = "../../plugin/tests/support/json_lines_contract.rs"]
mod json_lines_contract;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static WRITTEN: AtomicUsize = AtomicUsize::new(0);

    fn fail_spawn(_job: Box<dyn FnOnce() + Send>) -> std::io::Result<()> {
        Err(std::io::Error::other("injected spawn failure"))
    }

    // `report_deferred` の `write: fn(&T)` に `T = Vec<u8>` で渡すため、引数型は `&Vec<u8>` でなければならず
    // `&[u8]` へ変えると関数ポインタの型が合わない。clippy::ptr_arg の提案には従えない。
    #[allow(clippy::ptr_arg)]
    fn count(s: &Vec<u8>) {
        WRITTEN.fetch_add(s.len(), Ordering::SeqCst);
    }

    static FALLBACK: AtomicUsize = AtomicUsize::new(0);

    #[allow(clippy::ptr_arg)]
    fn count_fallback(s: &Vec<u8>) {
        FALLBACK.fetch_add(s.len(), Ordering::SeqCst);
    }

    /// スレッド起動失敗では延期した記録は書かず、コマンド結果の縮退出力を呼び出し元で実行して即座に戻る
    /// （構造化エラーを捨てない。#1673・REPAIR-5）。
    #[test]
    fn spawn_failure_runs_fallback_and_skips_deferred_write() {
        WRITTEN.store(0, Ordering::SeqCst);
        FALLBACK.store(0, Ordering::SeqCst);
        report_deferred(
            b"record".to_vec(),
            Duration::from_secs(1),
            fail_spawn,
            count,
            count_fallback,
        );
        assert_eq!(WRITTEN.load(Ordering::SeqCst), 0);
        assert_eq!(FALLBACK.load(Ordering::SeqCst), 6);
    }

    static RELEASE_BLOCKED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    static BLOCKED_ENTERED: AtomicUsize = AtomicUsize::new(0);
    static BLOCKED_FALLBACK: AtomicUsize = AtomicUsize::new(0);

    /// 読み手が読まない stderr への書き込みの模擬: 解放されるまで戻らない（試験の終わりに解放する）。
    #[allow(clippy::ptr_arg)] // `count` と同じ理由（`fn(&Vec<u8>)` の関数ポインタ型に合わせる）
    fn block_until_released(_s: &Vec<u8>) {
        BLOCKED_ENTERED.fetch_add(1, Ordering::SeqCst);
        while !RELEASE_BLOCKED.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[allow(clippy::ptr_arg)] // `count` と同じ理由
    fn count_blocked_fallback(s: &Vec<u8>) {
        BLOCKED_FALLBACK.fetch_add(s.len(), Ordering::SeqCst);
    }

    /// 起動に成功した出力スレッドが書き込みで止まっても、`recv_timeout` の期限で呼び出し元へ戻り、縮退出力も
    /// 呼ばない（スレッドは置き去りにする。#1673・REPAIR-5）。
    #[test]
    fn blocked_writer_returns_after_timeout_without_fallback() {
        let timeout = Duration::from_millis(300);
        let start = std::time::Instant::now();
        report_deferred(
            b"record".to_vec(),
            timeout,
            spawn_thread,
            block_until_released,
            count_blocked_fallback,
        );
        let elapsed = start.elapsed();
        let entered = BLOCKED_ENTERED.load(Ordering::SeqCst);
        RELEASE_BLOCKED.store(true, Ordering::SeqCst);
        assert_eq!(entered, 1);
        assert!(
            elapsed >= timeout,
            "returned before the timeout: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "did not return in time: {elapsed:?}"
        );
        assert_eq!(BLOCKED_FALLBACK.load(Ordering::SeqCst), 0);
    }

    /// 縮退出力は断片分離の改行・コマンド結果の順で 1 つのバッファにまとまる（1 回の非ブロッキング書き込みで出す。
    /// 成功かつ断片なしなら空で、何も書かない。#1673・REPAIR-5・ERR-1）。
    #[test]
    fn fallback_bytes_orders_separator_before_result_in_one_buffer() {
        use fandhe_container_cli::commands::CliExit;
        assert_eq!(fallback_bytes(false, b"", &CliExit::Success), b"");
        assert_eq!(fallback_bytes(true, b"", &CliExit::Success), b"\n");
        let usage = fandhe_container_cli::commands::run(Vec::<std::ffi::OsString>::new());
        let mut line = Vec::new();
        usage.write_stderr(&mut line).unwrap();
        assert_eq!(fallback_bytes(false, b"", &usage), line);
        let mut expected = b"\n".to_vec();
        expected.extend_from_slice(&line);
        assert_eq!(fallback_bytes(true, b"", &usage), expected);
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INVALID_ARGUMENT\",\"message\":\"usage: fandhe-container <create|start|stop|kill|delete|list|logs|exec|inspect|state|image|system|network|volume|up|down|setup|doctor>\"}\n"
        );
    }

    /// 監査の縮退の通知（#4943）。
    const NOTICE: &[u8] = b"{\"component\":\"core.audit\",\"operation\":\"audit_record\",\"outcome\":\"degraded\",\"reason\":\"no_audit_sink_on_host\"}\n";

    /// ERR-1・SEC-4（#4943）: 縮退出力でも監査の縮退の通知は断片分離の改行の後・コマンド結果の前に入る。
    #[test]
    fn err1_4943_fallback_bytes_put_notices_before_result() {
        let usage = fandhe_container_cli::commands::run(Vec::<std::ffi::OsString>::new());
        let mut line = Vec::new();
        usage.write_stderr(&mut line).unwrap();
        let mut expected = b"\n".to_vec();
        expected.extend_from_slice(NOTICE);
        expected.extend_from_slice(&line);
        assert_eq!(fallback_bytes(true, NOTICE, &usage), expected);
    }

    /// ERR-1・REPAIR-5（#4929）: 1 回の書き込みに収まらない通知は行ごと落とし、残りとコマンド結果は壊れない。
    #[test]
    fn err1_4929_fallback_bytes_drop_whole_notice_lines_over_the_limit() {
        let usage = fandhe_container_cli::commands::run(Vec::<std::ffi::OsString>::new());
        let mut line = Vec::new();
        usage.write_stderr(&mut line).unwrap();
        let kept = (FALLBACK_MAX - 1 - line.len()) / NOTICE.len();
        let mut expected = b"\n".to_vec();
        expected.extend_from_slice(&NOTICE.repeat(kept));
        expected.extend_from_slice(&line);
        assert_eq!(fallback_bytes(true, &NOTICE.repeat(64), &usage), expected);
    }

    /// ERR-1・ERR-2・REPAIR-5（#4929）: `message` が長くて 1 回の書き込みに収まらないエラー行は、`code`（と `op`）を
    /// 保ったまま短い行になる。上限ちょうどの行は変えない。
    #[test]
    fn err1_4929_fallback_bytes_shorten_an_error_line_over_the_limit() {
        use fandhe_container_cli::commands::CliExit;
        use fandhe_container_cli::error::CliError;
        use fandhe_container_core::oci_runtime::{LifecycleOp, OciRuntimeError};
        use fandhe_container_core::traits::ErrorCode;

        let error = |message: String| CliExit::Error(CliError::new(ErrorCode::NotFound, message));
        let long = "\"".repeat(FALLBACK_MAX);
        let runtime = OciRuntimeError::new(LifecycleOp::Start, ErrorCode::NotFound, &long);
        let not_started = CliExit::NotStarted {
            exit_code: std::num::NonZeroU8::new(127).expect("non-zero"),
            error: CliError::new(ErrorCode::NotFound, &long),
        };
        for (exit, op) in [
            (error(long), None),
            (CliExit::Runtime(runtime), Some("start")),
            (not_started, None),
        ] {
            let out = fallback_bytes(true, &NOTICE.repeat(64), &exit);
            assert!(out.len() <= FALLBACK_MAX, "{} bytes", out.len());
            // 通知の行は `level` を持たない別の形のため、JSON の検査は最後の行だけに掛ける。
            let result = out
                .strip_prefix(b"\n")
                .expect("separator")
                .split_inclusive(|b| *b == b'\n')
                .find(|line| *line != NOTICE)
                .expect("error line");
            assert!(out.ends_with(result) && out.len() > 1 + result.len());
            let lines = json_lines_contract::check_stream(result, FALLBACK_MAX).expect("json");
            let last = &lines[0];
            assert_eq!(last.str_of("code"), Some("NOT_FOUND"));
            assert_eq!(last.str_of("op"), op);
            assert_eq!(last.str_of("message"), Some(FALLBACK_LONG_MESSAGE));
        }

        let overhead = fallback_bytes(false, b"", &error(String::new())).len();
        let exact = "a".repeat(FALLBACK_MAX - overhead);
        let out = fallback_bytes(false, b"", &error(exact.clone()));
        assert_eq!(out.len(), FALLBACK_MAX);
        let lines = json_lines_contract::check_stream(&out, FALLBACK_MAX).expect("json");
        assert_eq!(lines[0].str_of("message"), Some(exact.as_str()));
        // 断片分離の改行の 1 バイトも上限に数える。
        let out = fallback_bytes(true, b"", &error(exact));
        assert!(out.len() < FALLBACK_MAX, "{} bytes", out.len());
    }

    /// ERR-1・SEC-4（#4943）: 通常の出力は 改行・監査の縮退の通知・コマンド結果・延期した記録 の順で、
    /// コマンド結果の行が最後になる。
    #[test]
    fn err1_4943_write_report_puts_notices_before_result() {
        let exit = fandhe_container_cli::commands::run(Vec::<std::ffi::OsString>::new());
        let mut line = Vec::new();
        exit.write_stderr(&mut line).unwrap();
        #[cfg(feature = "plugin")]
        let pending = fandhe_container_plugin::take_pending_child_cleanup_failures();
        #[cfg(feature = "plugin")]
        let mut tail = Vec::new();
        #[cfg(feature = "plugin")]
        pending.write_json_lines(&mut tail).unwrap();
        #[cfg(not(feature = "plugin"))]
        let tail: Vec<u8> = Vec::new();
        let report = Report {
            partial: true,
            notices: NOTICE.to_vec(),
            exit,
            #[cfg(feature = "plugin")]
            pending,
        };
        let mut out = Vec::new();
        write_report(&report, &mut out);
        let mut expected = b"\n".to_vec();
        expected.extend_from_slice(NOTICE);
        expected.extend_from_slice(&line);
        expected.extend_from_slice(&tail);
        assert_eq!(out, expected);
    }
}

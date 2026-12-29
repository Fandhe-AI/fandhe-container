//! `FileAuditSink` の主経路・失敗通知の子プロセス隔離の結合試験（REPAIR-5・SEC-4・TASK-163）。Linux・macOS。
//!
//! 主経路のファイル I/O（`write_all`・`sync_data`）と失敗通知（stderr への出力）は期限を付けられないため、
//! `FileAuditSink` は fork した使い捨ての子プロセスで実行し、親は期限まで待って SIGKILL する。本試験は
//! 公開の差し込み入口 `FileAuditSink::isolated_for_test`（`exec-test-support` feature）で、無期限に止まる主経路・
//! 通知先を作り、次を具体値で照合する（詳細は各テストの doc）。
//!
//! - 正常: 子が書いた結果が親から見え、`record` が `Ok`。親のスレッド数は 1 のまま
//! - 主経路が止まる: 期限内に `record` が戻り、代替経路へ `isolation_timeout` が渡る。スレッドは残らない
//! - 主経路の失敗種別（`relative_path`）が子の終了コード越しに代替経路へ届く。
//!   子は呼び出し側の fd（3 以上）を受け継がない
//! - 両経路が失敗し通知先も止まる: `record` は `INTERNAL` を期限内に返し、スレッドは残らず、続く `record` も fork できる
//! - 通知の子が未回収の上限・panic・書き込み前の時間切れ・行の途中の失敗になっても、通知 1 行は
//!   スレッドで出し直す
//! - 出し直しのスレッドが期限で切り離されると、後から出力先の排他を取れても書かない（ERR-1・#5225）
//! - 複数スレッドのプロセス: fork できないため主経路は試行せず `isolation_unavailable` で代替経路へ進む
//! - 主経路の fork が `EAGAIN`（自プロセスの `RLIMIT_NPROC` の soft を記録の間だけ 1 に下げる。Linux のみ。上限を免除される
//!   init の user namespace の root・`CAP_SYS_ADMIN`・`CAP_SYS_RESOURCE` は適用外）: 失敗種別 `isolation_fork_again`
//!   （`UNAVAILABLE`）になり、副原因 `ErrorDetail::IsolationForkAgain` が付く。監査リレーの helper が soft 1 で動く場合も同じ
//! - `SIGCHLD` が `SIG_IGN`（`waitpid` が `ECHILD`）: 成功を失敗と取り違えず代替経路へ二重に記録しない
//!   （最後に実行し `SIG_DFL` に戻す）
//!
//! fork は呼び出しプロセスが単一スレッドであることを要求するため、`harness = false` の単一スレッド `main` で動かす。

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn main() {
    println!("audit_sink_isolation: Linux and macOS only, not applicable on this OS");
}

/// feature なしのビルドでは差し込み入口が無い。検証せずに成功しない（fail-closed）。
#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    not(feature = "exec-test-support")
))]
fn main() {
    eprintln!("audit_sink_isolation: not verified; the exec-test-support feature is not enabled");
    std::process::exit(2);
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    feature = "exec-test-support"
))]
fn main() {
    imp::run();
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    feature = "exec-test-support"
))]
#[path = "support/scratch_root.rs"]
mod scratch_root;

#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    feature = "exec-test-support"
))]
#[path = "support/reap.rs"]
mod reap;

#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    feature = "exec-test-support"
))]
mod imp {
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use fandhe_container_core::audit_log::{
        AuditEvent, AuditFallback, AuditFileWriter, AuditPid, AuditRecord, AuditSink,
        AuditSyscallArch, AuditSyscallNr, AuditTimestamp, AuditWriteError, AuditWriteErrorKind,
        FileAuditSink,
    };
    // 制御チャネルの中継（`control_relay`）は Linux と macOS（#4689）。
    use fandhe_container_core::audit_log::{
        AuditPath, AuditSignal, ControlAuditRelay, ControlPeerRejection,
    };
    use fandhe_container_core::traits::ErrorCode;
    #[cfg(target_os = "linux")]
    use fandhe_container_core::{audit_log::UndeliveredNotices, traits::ErrorDetail};

    type Seen = Arc<Mutex<Vec<AuditWriteErrorKind>>>;
    type Primary = Arc<dyn Fn(&Path, &AuditRecord) -> Result<(), AuditWriteError> + Send + Sync>;

    fn record() -> AuditRecord {
        AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 5)),
            AuditPid::new(4242).unwrap(),
            AuditEvent::Seccomp {
                syscall: AuditSyscallNr::new(272).unwrap(),
                arch: AuditSyscallArch::from_raw(0xC000_003E),
            },
        )
    }

    /// 呼ばれた時の主経路の失敗種別を記録し、`ok` ならば成功する代替経路。
    struct Rec {
        seen: Seen,
        ok: bool,
    }

    impl AuditFallback for Rec {
        fn record_fallback(
            &mut self,
            _r: &AuditRecord,
            primary: &AuditWriteError,
        ) -> Result<(), AuditWriteError> {
            self.seen.lock().unwrap().push(primary.kind());
            if self.ok {
                Ok(())
            } else {
                Err(AuditWriteError::fallback_unavailable())
            }
        }
    }

    /// 無期限に止まる（ストレージ停止・満杯パイプ相当）。
    fn hang() -> ! {
        loop {
            std::thread::sleep(Duration::from_secs(3600));
        }
    }

    struct Stuck;

    impl Write for Stuck {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            hang()
        }
        fn flush(&mut self) -> std::io::Result<()> {
            hang()
        }
    }

    /// 自プロセスのスレッド数（macOS は `proc_pidinfo` を使う試験用フック）。
    #[cfg(target_os = "macos")]
    fn threads() -> u64 {
        FileAuditSink::current_thread_count_for_test().unwrap()
    }

    #[cfg(target_os = "linux")]
    fn threads() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("Threads:"))
            .and_then(|v| v.trim().parse().ok())
            .unwrap()
    }

    /// 通知の出力先。
    #[derive(Clone)]
    enum Notify {
        /// 捨てる。
        Discard,
        /// 無期限に止まる。
        Stuck,
        /// ファイルへ追記する（届いた行を照合する）。
        File(PathBuf),
        /// 子プロセスの中では panic し、親（試験プロセス）ではファイルへ追記する。
        PanicInChild(PathBuf),
        /// 子プロセスの中では出力先を作る段階（開始の印の前）で止まり、親ではファイルへ追記する。
        StuckBeforeStartInChild(PathBuf),
        /// 子プロセスの中では先頭の `n` バイトだけ書いて失敗し、親ではファイルへ追記する。
        FragmentInChild(PathBuf, usize),
        /// 子プロセスの中では panic し、親では門が開くまで出力先の排他を取る段で止まってからファイルへ追記する。
        GatedInParent(PathBuf, Arc<Mutex<std::sync::mpsc::Receiver<()>>>),
    }

    /// 先頭の `left` バイトだけファイルへ書き、それ以降の書き込みを失敗させる（行の途中での書き込み失敗）。
    struct Fragment {
        file: std::fs::File,
        left: usize,
    }

    impl Write for Fragment {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.left == 0 {
                return Err(std::io::Error::other("fragment budget exhausted"));
            }
            let n = buf.len().min(self.left);
            let written = self.file.write(&buf[..n])?;
            self.left -= written;
            Ok(written)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.file.flush()
        }
    }

    fn append_to(path: &Path) -> Box<dyn Write> {
        Box::new(
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .unwrap(),
        )
    }

    /// 成功を期待するケース用の主経路の期限。負荷で子の起動が数百 ms 遅れても期限超過にならない長さ（#1729）。
    const GENEROUS_LIMIT: Duration = Duration::from_secs(5);
    /// 停止の検出を検証するケース用の短い主経路の期限。
    const SHORT_LIMIT: Duration = Duration::from_millis(400);

    /// 成功を期待するケース向け。主経路の期限は `GENEROUS_LIMIT`（停止検出が目的でない試験を負荷から守る。#1729）。
    fn sink(primary: Primary, ok: bool, notify: Notify, marker: PathBuf) -> (FileAuditSink, Seen) {
        sink_with_limit(primary, ok, notify, marker, GENEROUS_LIMIT)
    }

    /// 主経路の期限を指定する。停止の検出（期限超過 → `IsolationTimeout`）を検証するケースだけ `SHORT_LIMIT` を渡す。
    fn sink_with_limit(
        primary: Primary,
        ok: bool,
        notify: Notify,
        marker: PathBuf,
        limit: Duration,
    ) -> (FileAuditSink, Seen) {
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        let parent = std::process::id();
        let sink = FileAuditSink::isolated_for_test(
            marker.clone(),
            primary,
            limit,
            Arc::new(move || {
                Box::new(Rec {
                    seen: s.clone(),
                    ok,
                })
            }),
            Arc::new(move || -> Box<dyn Write> {
                match &notify {
                    Notify::Discard => Box::new(std::io::sink()),
                    Notify::Stuck => Box::new(Stuck),
                    Notify::File(path) => append_to(path),
                    Notify::PanicInChild(path) => {
                        if std::process::id() != parent {
                            // 子だけ異常終了させる（panic フックを通さず標準エラーを汚さない）。
                            std::panic::resume_unwind(Box::new("notify child aborts"));
                        }
                        append_to(path)
                    }
                    Notify::StuckBeforeStartInChild(path) => {
                        if std::process::id() != parent {
                            hang();
                        }
                        append_to(path)
                    }
                    Notify::FragmentInChild(path, n) => {
                        if std::process::id() != parent {
                            return Box::new(Fragment {
                                file: std::fs::OpenOptions::new()
                                    .create(true)
                                    .append(true)
                                    .open(path)
                                    .unwrap(),
                                left: *n,
                            });
                        }
                        append_to(path)
                    }
                    Notify::GatedInParent(path, gate) => {
                        if std::process::id() != parent {
                            std::panic::resume_unwind(Box::new("notify child aborts"));
                        }
                        let _ = gate.lock().unwrap().recv();
                        append_to(path)
                    }
                }
            }),
            Duration::from_millis(200),
        );
        (sink, seen)
    }

    /// 成功を期待する `record`。失敗時は主経路の失敗種別と経過時間を出し、偶発失敗の原因を CI ログから判別できるようにする（#1729）。
    fn record_expect_ok(sink: &FileAuditSink, seen: &Seen) {
        let start = Instant::now();
        if let Err(e) = sink.record(&record()) {
            panic!(
                "record failed: {e:?}, primary kinds seen={:?}, took={:?}",
                seen.lock().unwrap(),
                start.elapsed()
            );
        }
    }

    /// 両経路失敗（主経路は `isolation_unavailable`）の通知 1 行（`AuditWriteFailure::write_json_line`）。
    const UNAVAILABLE_NOTICE: &str = "{\"event\":\"audit_write_failure\",\"code\":\"INTERNAL\",\"primary\":\"isolation_unavailable\",\"primary_code\":\"UNAVAILABLE\",\"fallback\":\"fallback_unavailable\",\"fallback_code\":\"UNIMPLEMENTED\"}\n";
    /// 両経路失敗（主経路は `relative_path`）の通知 1 行。
    const RELATIVE_NOTICE: &str = "{\"event\":\"audit_write_failure\",\"code\":\"INTERNAL\",\"primary\":\"relative_path\",\"primary_code\":\"INVALID_ARGUMENT\",\"fallback\":\"fallback_unavailable\",\"fallback_code\":\"UNIMPLEMENTED\"}\n";

    fn relative_primary() -> Primary {
        Arc::new(|_, _| AuditFileWriter::open(Path::new("relative/audit.log")).map(|_| ()))
    }

    /// スレッド（出し直しのスレッド・試験の helper）を join した後、スレッド数が 1 に戻るまで待つ（REPAIR-5・REPAIR-12・
    /// #3653）。join の完了からカーネルがスレッドを解放するまでの短い間は 2 と読め、特に macOS の `proc_pidinfo` は
    /// 反映が遅れて間欠的に 2 を返す。一度だけ数える照合は間欠失敗するため、`record()` の直後の「スレッドが残らない」
    /// 確認もこの関数で行う。待ちの上限は 5 秒で、超えたら「残ったスレッド数」を具体値で示して失敗する
    /// （期待値は常に 1 のまま。緩めない）。
    fn wait_single_threaded() {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let n = threads();
            if n == 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "a notifier thread was left behind: threads={n}, expected 1"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// 未回収の子が 0 件になるまで待つ（解放した子は EOF で終了する）。
    fn wait_unreaped_cleared() {
        let deadline = Instant::now() + Duration::from_secs(5);
        while FileAuditSink::unreaped_children_for_test() != 0 {
            assert!(
                Instant::now() < deadline,
                "unreaped children were not reaped"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// 試験の標識ファイルを置くディレクトリ（`run` が排他作成した `ScratchDir`。#3434・REPAIR-12）。
    /// 予測できる pid だけの名前を先に消す旧方式の置き換え。スレッドを作らないので単一スレッドの前提を崩さない。
    static MARKER_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

    fn tmp_marker(tag: &str) -> PathBuf {
        MARKER_DIR
            .get()
            .expect("MARKER_DIR is set by run()")
            .join(tag)
    }

    pub(super) fn run() {
        assert_eq!(threads(), 1, "the test binary must start single-threaded");
        let scratch =
            super::scratch_root::ScratchDir::new("fandhe-audit-isolation", Duration::from_secs(10));
        MARKER_DIR
            .set(scratch.path().to_path_buf())
            .expect("MARKER_DIR is set once");
        #[cfg(target_os = "linux")]
        if std::env::args().nth(1).as_deref() == Some(SIGINT_IGNORED) {
            assert_eq!(sig_ign(std::process::id()) & STOP_MASK, 1 << (2 - 1));
            control_relay_stop_signal_disposition_of_the_helper();
            return;
        }
        healthy_primary_is_persisted_by_the_child();
        stuck_primary_falls_back_within_the_limit();
        record_until_returns_within_the_deadline();
        primary_error_kind_reaches_the_fallback();
        child_does_not_inherit_caller_fds();
        stuck_notifier_leaves_no_thread_and_next_record_works();
        too_many_unreaped_still_emits_the_notice();
        panicking_notify_child_is_retried_on_a_thread();
        notify_child_timed_out_before_writing_is_retried();
        notify_child_failing_mid_line_is_retried_after_a_newline();
        abandoned_notify_thread_does_not_write_after_the_final_line();
        multi_threaded_process_skips_the_primary();
        #[cfg(target_os = "linux")]
        {
            fork_again_is_reported_as_isolation_fork_again();
            control_relay_reports_fork_again_of_the_helper();
            control_relay_persists_exec_target_from_a_multi_threaded_process();
            control_relay_stop_signal_disposition_of_the_helper();
            control_relay_stop_signal_disposition_under_ignored_sigint();
        }
        // 中継は macOS でも同じ場面を回す（親が何本のスレッドを持っていても中継の子が書ける。#4689）。
        control_relay_persists_from_a_multi_threaded_process();
        control_relay_keeps_exit_signal_records_from_many_threads();
        control_relay_exit_signal_times_out_then_is_unavailable();
        control_relay_stop_signals_reach_only_the_plain_helper();
        // macOS の主経路は fork 後に子が SIGKILL で止まっても、子が残らないこと（受け入れ条件 2。#2429）。
        #[cfg(target_os = "macos")]
        stuck_primary_leaves_no_child_process();
        // `SIGCHLD` の disposition を変えるため最後に実行する。
        assert!(FileAuditSink::set_child_signal_ignored_for_test(true));
        #[cfg(target_os = "linux")]
        sigchld_ignored_keeps_results_and_records_once();
        #[cfg(target_os = "macos")]
        sigchld_ignored_skips_the_primary_on_macos();
        #[cfg(target_os = "macos")]
        control_relay_is_refused_while_sigchld_is_ignored_on_macos();
        assert!(FileAuditSink::set_child_signal_ignored_for_test(false));
        drop(scratch);
        println!("audit_sink_isolation: ok");
    }

    /// REPAIR-5・TASK-163: 子の書き込み結果が親から見え、親にスレッドが残らない。
    fn healthy_primary_is_persisted_by_the_child() {
        let marker = tmp_marker("ok");
        let primary: Primary = Arc::new(|path, _| {
            std::fs::write(path, b"persisted-by-child").map_err(|_| unreachable_err())
        });
        let (sink, seen) = sink(primary, false, Notify::Discard, marker.clone());
        record_expect_ok(&sink, &seen);
        assert_eq!(std::fs::read(&marker).unwrap(), b"persisted-by-child");
        assert_eq!(*seen.lock().unwrap(), vec![]);
        wait_single_threaded();
        let _ = std::fs::remove_file(&marker);
    }

    /// REPAIR-5・SEC-4・TASK-163・CORE-10: 主経路が無期限に止まっても期限内に代替経路へ進み、スレッドを残さない。
    /// Linux では、待つ間に一定間隔で起きない。
    fn stuck_primary_falls_back_within_the_limit() {
        let primary: Primary = Arc::new(|_, _| hang());
        let (sink, seen) = sink_with_limit(
            primary,
            true,
            Notify::Discard,
            tmp_marker("stuck"),
            SHORT_LIMIT,
        );
        let start = Instant::now();
        #[cfg(target_os = "linux")]
        let before = sleeps();
        sink.record(&record()).unwrap();
        // 5 ms ごとの見直しなら 100 回ほど眠る。終了の知らせで待てば、起動・待ち・kill 後の回収の数回で済む（#6010）。
        #[cfg(target_os = "linux")]
        assert!(sleeps() - before < 30, "slept {} times", sleeps() - before);
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(400), "{took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
        assert_eq!(
            *seen.lock().unwrap(),
            vec![AuditWriteErrorKind::IsolationTimeout]
        );
        wait_single_threaded();
    }

    /// 呼び出しスレッドがこれまでに眠った回数（カーネルの計数）。
    #[cfg(target_os = "linux")]
    fn sleeps() -> u64 {
        std::fs::read_to_string("/proc/thread-self/status")
            .expect("read status")
            .lines()
            .find_map(|l| l.strip_prefix("voluntary_ctxt_switches:"))
            .and_then(|v| v.trim().parse().ok())
            .expect("voluntary_ctxt_switches")
    }

    /// `record_until` が絶対期限を過ぎてから戻るまでに許す超過分（REPAIR-5・SEC-4）。
    ///
    /// この試験の経路（主経路が止まり、期限が尽きる）では、期限後に残る待ちは回収待ちが `hard`（期限）へ
    /// 絞られて 0 回になり、代替経路・失敗通知・出し直しスレッドの join にも到達しない（`seen` が空であることで
    /// 確定的に照合する）。実装が持つ有界の待ちは、macOS の `POLL_INTERVAL`（5 ms）の端数だけである。
    /// 残りは実装が上限を課せないスケジューリングの遅れ（最後の `sleep` の起床遅れ・期限をまたぐ fork / kill /
    /// waitpid / poll / read の中断できない syscall・戻り後の `Instant::now()` までの遅れ）。
    /// 検出したい退行は「主経路の待ちが期限へ絞られず `GENEROUS_LIMIT`（5 秒）まで待つ」ことで、
    /// 許容差がそれより十分小さいことを下の `const` で固定する。
    ///
    /// Linux は 400 ms のまま緩めない。macOS はホステッドランナーの CPU 競合と timer coalescing で
    /// 5 ms の sleep が数百 ms 遅れうる（300 ms の期限に対し 721 ms を観測）ため、観測の約 3.5 倍の 1500 ms とする。
    /// 超過 ms は実行ごとに `record_until overshoot_ms=` の行へ出す。
    #[cfg(target_os = "linux")]
    const UNTIL_SLACK: Duration = Duration::from_millis(400);
    #[cfg(target_os = "macos")]
    const UNTIL_SLACK: Duration = Duration::from_millis(1500);

    /// 許容差が、期限へ絞られなくなる退行（主経路の上限 `GENEROUS_LIMIT` まで待つ）より十分小さいこと。
    const _: () = assert!(
        (300 + UNTIL_SLACK.as_millis()) * 2 < GENEROUS_LIMIT.as_millis(),
        "UNTIL_SLACK must stay well below GENEROUS_LIMIT so a missing deadline clamp is detected"
    );

    /// REPAIR-5・SEC-4: 主経路が止まり通知先も詰まっていても、`record_until` は絶対期限 + 許容差以内に
    /// `Timeout` で戻り(主経路の上限は 5 秒だが期限へ絞られる)、親にスレッドを残さない。
    /// 期限が尽きた後は代替経路を呼ばない（許容差の前提。`UNTIL_SLACK` の doc）。
    fn record_until_returns_within_the_deadline() {
        let primary: Primary = Arc::new(|_, _| hang());
        let (sink, seen) = sink(primary, false, Notify::Stuck, tmp_marker("until"));
        let budget = Duration::from_millis(300);
        let start = Instant::now();
        let e = sink.record_until(&record(), start + budget).unwrap_err();
        let took = start.elapsed();
        assert_eq!(e.code(), ErrorCode::Timeout);
        assert!(took >= budget, "{took:?}");
        println!(
            "audit_sink_isolation: record_until overshoot_ms={} slack_ms={}",
            took.saturating_sub(budget).as_millis(),
            UNTIL_SLACK.as_millis()
        );
        assert!(
            took < budget + UNTIL_SLACK,
            "record_until overshoot too large: took={took:?} overshoot={:?} slack={UNTIL_SLACK:?}",
            took.saturating_sub(budget)
        );
        assert_eq!(*seen.lock().unwrap(), vec![]);
        wait_unreaped_cleared();
        wait_single_threaded();
    }

    /// SEC-4・TASK-163: 子の失敗種別が終了コード越しに代替経路へ届く。
    fn primary_error_kind_reaches_the_fallback() {
        let primary: Primary = Arc::new(|_, _| {
            // 相対パスの open は `relative_path`（公開の入口だけで作れる失敗種別）。
            AuditFileWriter::open(Path::new("relative/audit.log")).map(|_| ())
        });
        let (sink, seen) = sink(primary, true, Notify::Discard, tmp_marker("kind"));
        record_expect_ok(&sink, &seen);
        assert_eq!(
            *seen.lock().unwrap(),
            vec![AuditWriteErrorKind::RelativePath]
        );
        wait_single_threaded();
    }

    /// 番号 `fd` が開いているか。Linux は `/proc/self/fd/N`、macOS は `/dev/fd/N`（fdescfs。閉じていれば参照に
    /// 失敗する）の有無で調べ、列挙用の fd を開かない。
    fn fd_is_open(fd: i32) -> bool {
        let base = if cfg!(target_os = "macos") {
            "/dev/fd"
        } else {
            "/proc/self/fd"
        };
        Path::new(&format!("{base}/{fd}")).exists()
    }

    /// SEC-4・REPAIR-5・CORE-2・#1594: 子は `child` の前に fd 3 以上を閉じる（結果 pipe の書き込み側 1 本だけ残る）。
    /// 呼び出し側が開いている fd（`BundleLock` 等の `flock` の代わり）は子から見えない。
    fn child_does_not_inherit_caller_fds() {
        use std::os::fd::AsRawFd;
        let held_path = tmp_marker("held");
        let held = std::fs::File::create(&held_path).unwrap();
        let held_fd = held.as_raw_fd();
        assert!(held_fd >= 3);
        let marker = tmp_marker("fds");
        let primary: Primary = Arc::new(|path, _| {
            // 開いている fd（3 以上）の一覧。`/proc/self/fd/N` の有無で調べ、列挙用の fd を開かない。
            let mut before: Vec<i32> = Vec::new();
            for fd in 3..1024 {
                if fd_is_open(fd) {
                    before.push(fd);
                }
            }
            let text = before
                .iter()
                .map(|fd| fd.to_string())
                .collect::<Vec<_>>()
                .join(",");
            std::fs::write(path, text).map_err(|_| unreachable_err())
        });
        let (sink, seen) = sink(primary, false, Notify::Discard, marker.clone());
        sink.record(&record()).unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![]);
        let listed = std::fs::read_to_string(&marker).unwrap();
        let fds: Vec<i32> = listed.split(',').map(|v| v.parse().unwrap()).collect();
        // 残るのは結果 pipe の書き込み側 1 本だけで、呼び出し側の fd は含まれない。
        assert_eq!(fds.len(), 1, "{listed}");
        assert!(!fds.contains(&held_fd), "{listed}");
        drop(held);
        let _ = std::fs::remove_file(&held_path);
        let _ = std::fs::remove_file(&marker);
    }

    /// REPAIR-5・SUP-6・TASK-163: 両経路が失敗し通知先も止まっても `record` は期限内に `INTERNAL` を返し、
    /// スレッドを残さない。続く `record` も fork できる（以後の exec の worker 生成を妨げない）。
    fn stuck_notifier_leaves_no_thread_and_next_record_works() {
        let primary: Primary =
            Arc::new(|_, _| AuditFileWriter::open(Path::new("relative/audit.log")).map(|_| ()));
        let (sink, seen) = sink(primary, false, Notify::Stuck, tmp_marker("notify"));
        for round in 1..=3 {
            let start = Instant::now();
            let e = sink.record(&record()).unwrap_err();
            assert_eq!(e.code(), ErrorCode::Internal);
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "{:?}",
                start.elapsed()
            );
            assert_eq!(threads(), 1, "round {round}");
            assert_eq!(seen.lock().unwrap().len(), round);
        }
    }

    /// 実 uid（`/proc/self/status` の `Uid:` 行の先頭）。
    #[cfg(target_os = "linux")]
    fn real_uid() -> u32 {
        std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|v| v.split_whitespace().next()?.parse().ok())
            .unwrap()
    }

    /// 実効 capability（`/proc/self/status` の `CapEff:`）。
    #[cfg(target_os = "linux")]
    fn cap_eff() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("CapEff:"))
            .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
            .unwrap()
    }

    /// SEC-4・REPAIR-12: 実 fork が `EAGAIN` で失敗したとき、`FileAuditSink` は主経路の失敗種別を
    /// `isolation_fork_again` として代替経路へ渡す（汎用の `isolation_unavailable` へ畳まない）。
    /// 子プロセスは起動せず、自プロセスの `RLIMIT_NPROC` の soft だけを 1 に下げる。上限は fork するプロセス自身の値で
    /// 同じ uid のプロセス数と比べるため、本プロセスが居る限り次の fork とスレッドの作成は `EAGAIN` になる。
    /// 記録の直後に元の soft へ戻す（hard は変えないため非特権で戻せる）。上限の間は通知の子もスレッドも作れず
    /// 通知 1 行は出ず、置き場に残る。主経路が成功したら上限が効いていない。
    /// root・`CAP_SYS_ADMIN`・`CAP_SYS_RESOURCE` による免除なら適用外を明示し、それ以外は失敗にする。
    #[cfg(target_os = "linux")]
    fn fork_again_is_reported_as_isolation_fork_again() {
        // 主経路は単一スレッドのときだけ fork する（複数スレッドだと `isolation_unavailable` になり照合で落ちる）。
        wait_single_threaded();
        let primary: Primary =
            Arc::new(|path, _| std::fs::write(path, b"primary-ran").map_err(|_| unreachable_err()));
        let marker = tmp_marker("fork-again");
        let (sink, seen) = sink(primary, false, Notify::Discard, marker.clone());
        let kept = UndeliveredNotices::default();
        let sink = sink.with_undelivered_notices(&kept);
        let old = match FileAuditSink::set_process_soft_limit_for_test(1) {
            Ok(old) => old,
            Err(e) => panic!("lowering RLIMIT_NPROC must succeed: {e}"),
        };
        let e = sink.record(&record());
        let seen_once = seen.lock().unwrap().clone();
        let notice = kept.take();
        // 構造化した戻り値でも主経路の種別を読める（文言を解析しない。REPAIR-2）。
        let detailed = sink.record_detailed(&record());
        // supervisor が使う期限つきの経路でも、集約コードと種別つきの文言が同じであること（REPAIR-12）。
        let until = sink.record_until(&record(), Instant::now() + Duration::from_secs(5));
        // 起動の前の確かめと、中継の helper 自身の fork も同じ上限に当たる（#5732）。
        let probe = sink.probe_primary();
        let spawned = ControlAuditRelay::spawn(sink).map(drop);
        if let Err(e) = FileAuditSink::set_process_soft_limit_for_test(old) {
            panic!("restoring RLIMIT_NPROC must succeed: {e}");
        }
        let e = match e {
            Ok(()) => {
                // CAP_SYS_ADMIN（21）・CAP_SYS_RESOURCE（24）と init の user namespace の root は上限を免除される。
                const EXEMPT: u64 = (1 << 21) | (1 << 24);
                assert!(
                    cap_eff() & EXEMPT != 0 || real_uid() == 0,
                    "RLIMIT_NPROC was not enforced although uid is not 0 and CAP_SYS_ADMIN and CAP_SYS_RESOURCE are absent"
                );
                println!(
                    "audit_sink_isolation: fork_again not applicable (root or CAP_SYS_ADMIN / CAP_SYS_RESOURCE exempts RLIMIT_NPROC)"
                );
                return;
            }
            Err(e) => e,
        };
        assert!(!marker.exists(), "the primary must not run");
        // 子もスレッドも作れず出せなかった通知は、1 行だけ置き場に残る（#4929）。
        assert_eq!(
            String::from_utf8(notice).unwrap(),
            "{\"event\":\"audit_write_failure\",\"code\":\"INTERNAL\",\"primary\":\"isolation_fork_again\",\"primary_code\":\"UNAVAILABLE\",\"fallback\":\"fallback_unavailable\",\"fallback_code\":\"UNIMPLEMENTED\"}\n"
        );
        let detailed = detailed.unwrap_err();
        let until = until.unwrap_err();
        let shown = |r: Result<(), fandhe_container_core::traits::TraitError>| {
            r.map_err(|e| format!("{:?}:{}:{:?}", e.code(), e.message(), e.detail()))
        };
        assert_eq!(
            [shown(probe), shown(spawned)],
            [
                Err("Unavailable:the audit log cannot be opened for appending (primary: isolation_fork_again):Some(IsolationForkAgain)".to_owned()),
                Err("Unavailable:failed to start the audit relay:Some(IsolationForkAgain)".to_owned()),
            ]
        );
        assert_eq!(
            (e.detail(), until.detail()),
            (
                Some(ErrorDetail::IsolationForkAgain),
                Some(ErrorDetail::IsolationForkAgain)
            )
        );
        assert_eq!(
            format!(
                "primary={:?} code={:?} message={} detail={:?} until={:?}:{}",
                seen_once,
                e.code(),
                e.message(),
                detailed.primary().kind(),
                until.code(),
                until.message()
            ),
            "primary=[IsolationForkAgain] code=Internal message=audit record could not be persisted by primary or fallback path (primary: isolation_fork_again) detail=IsolationForkAgain until=Internal:audit record could not be persisted by primary or fallback path (primary: isolation_fork_again)"
        );
        println!("audit_sink_isolation: fork_again reaches the fallback as isolation_fork_again");
    }

    /// SEC-4・REPAIR-2・REPAIR-12・#4702: 監査リレーの helper の中で主経路の fork が `EAGAIN` になり代替経路も失敗すると、
    /// helper は別の失敗応答を返し、親は `Internal` に副原因 `IsolationForkAgain` を付けて受け取る（本物の helper と
    /// ソケット越し）。helper は起動時に自分の `RLIMIT_NPROC` の soft だけを 1 にしてから動く（本プロセスの上限は変えない。
    /// リレーの通信に試験用の要求を持たない）。上限の無い helper では同じ記録が成功する。副原因なしの失敗応答は単体試験（`control_relay` の
    /// `sec4_4702_fork_again_survives_relay_ack`）で見る。免除（root・`CAP_SYS_ADMIN`・`CAP_SYS_RESOURCE`）なら適用外を明示する。
    #[cfg(target_os = "linux")]
    fn control_relay_reports_fork_again_of_the_helper() {
        wait_single_threaded();
        let marker = tmp_marker("relay-fork-again");
        let primary: Primary =
            Arc::new(|path, _| std::fs::write(path, b"primary-ran").map_err(|_| unreachable_err()));
        let (limited_sink, _seen) = sink(primary, false, Notify::Discard, marker.clone());
        let relay =
            ControlAuditRelay::spawn_with_helper_nproc_soft_for_test(limited_sink, 1).unwrap();
        let limited = relay.record(&record());
        // 起動の前の確かめも、記録と同じ応答で種別を返す（#5732）。
        let probed = relay.probe();
        drop(relay);
        let e = match limited {
            Ok(()) => {
                const EXEMPT: u64 = (1 << 21) | (1 << 24);
                assert!(
                    cap_eff() & EXEMPT != 0 || real_uid() == 0,
                    "RLIMIT_NPROC of the relay helper was not enforced although uid is not 0 and CAP_SYS_ADMIN and CAP_SYS_RESOURCE are absent"
                );
                println!(
                    "audit_sink_isolation: relay fork_again not applicable (root or CAP_SYS_ADMIN / CAP_SYS_RESOURCE exempts RLIMIT_NPROC)"
                );
                return;
            }
            Err(e) => e,
        };
        assert!(!marker.exists(), "the primary must not run in the helper");
        // 対照: 上限の無い helper では同じ主経路が成功する（失敗は上限による）。
        let primary: Primary =
            Arc::new(|path, _| std::fs::write(path, b"primary-ran").map_err(|_| unreachable_err()));
        let (free_sink, _seen) = sink(primary, false, Notify::Discard, marker.clone());
        let after = ControlAuditRelay::spawn(free_sink)
            .unwrap()
            .record(&record());
        assert_eq!(
            (
                format!("{:?}:{}:{:?}", e.code(), e.message(), e.detail()),
                probed,
                after,
                std::fs::read(&marker).ok()
            ),
            (
                "Internal:the audit record was not persisted (primary: isolation_fork_again):Some(IsolationForkAgain)"
                    .to_string(),
                Err(e.clone()),
                Ok(()),
                Some(b"primary-ran".to_vec())
            )
        );
        println!(
            "audit_sink_isolation: relay reports fork_again of the helper as isolation_fork_again"
        );
    }

    /// REPAIR-5・TASK-163: 複数スレッドのプロセスでは fork できず、主経路を試行せず代替経路へ進む。
    fn multi_threaded_process_skips_the_primary() {
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let helper = std::thread::spawn(move || {
            let _ = release_rx.recv();
        });
        let marker = tmp_marker("mt");
        let primary: Primary = Arc::new(|path, _| {
            std::fs::write(path, b"must-not-run").map_err(|_| unreachable_err())
        });
        let (sink, seen) = sink(primary, true, Notify::Discard, marker.clone());
        sink.record(&record()).unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            vec![AuditWriteErrorKind::IsolationUnavailable]
        );
        assert!(!marker.exists());
        drop(release_tx);
        helper.join().unwrap();
        // join の直後は解放前の helper が `Threads:` に残り得る。1 に戻るのを待ってから次の試験へ進む（待たないと、
        // 続く試験の fork が `MultiThreaded` で拒否され、主経路の成功を照合する試験が両経路失敗で落ちる。#1616）。
        wait_single_threaded();
    }

    /// SEC-4・REPAIR-5・SUP-1・SEC-1・#2058: 単一スレッドの間に fork した中継の helper が、複数スレッドになった後の
    /// 呼び出し（制御チャネルのサーバスレッド相当）の記録を主経路へ永続化する。複数スレッドでは主経路が試行されない
    /// （直接の `FileAuditSink` は `isolation_unavailable`）ことと対にして、中継の効果を具体値で確かめる。
    /// スレッドを作った後の `spawn` は `FailedPrecondition` で拒否される。
    fn control_relay_persists_from_a_multi_threaded_process() {
        let marker = tmp_marker("relay");
        let primary: Primary = Arc::new(|path, _| {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|_| unreachable_err())?;
            f.write_all(b"relayed\n").map_err(|_| unreachable_err())
        });
        let (sink, _seen) = sink(primary, false, Notify::Discard, marker.clone());
        let relay = Arc::new(ControlAuditRelay::spawn(sink).unwrap());
        assert_eq!(threads(), 1, "the relay must not leave a thread behind");
        let rec = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 5)),
            AuditPid::new(4242).unwrap(),
            ControlPeerRejection::PeerUidMismatch.audit_event(),
        );
        // 以後はスレッドが 2 になる。
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let worker = {
            let relay = Arc::clone(&relay);
            let rec = rec.clone();
            std::thread::spawn(move || {
                let first = relay.record(&rec);
                let second = relay.record(&rec);
                let _ = release_rx.recv();
                (first, second)
            })
        };
        // 2 件の記録が済むまで待つ（worker は解放待ちで生きている = 複数スレッドのまま）。
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = std::fs::read_to_string(&marker).unwrap_or_default();
            if text == "relayed\nrelayed\n" {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "relay did not persist both records: {text:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(threads() >= 2);
        let late = ControlAuditRelay::spawn(sink_for_late(&marker));
        assert_eq!(late.unwrap_err().code(), ErrorCode::FailedPrecondition);
        // 制御チャネル・seccomp・終了シグナル・理由なしの mount 以外の層は運ばない。
        let mount = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 5)),
            AuditPid::new(4242).unwrap(),
            AuditEvent::Landlock {
                path: AuditPath::new("/x"),
                syscall: None,
            },
        );
        assert_eq!(
            relay.record(&mount).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
        drop(release_tx);
        let (first, second) = worker.join().unwrap();
        first.unwrap();
        second.unwrap();
        drop(relay);
        wait_single_threaded();
        let _ = std::fs::remove_file(&marker);
    }

    /// SEC-4・SUP-6・CRI-2・#4819: 複数スレッドのプロセス（start の作業スレッド）から出した `exec_target` の記録（pid の
    /// TARGET の拒否）は、中継 helper の主経路へ層・理由・コンテナ ID つきで届く。表に無い理由の拒否は control_relay の単体試験が固定する。
    #[cfg(target_os = "linux")]
    fn control_relay_persists_exec_target_from_a_multi_threaded_process() {
        use fandhe_container_core::exec::ViolationReason;
        use fandhe_container_core::traits::ContainerId;
        let marker = tmp_marker("relay-exec-target");
        let primary: Primary = Arc::new(|path, rec| {
            let line = format!(
                "layer={} reason={} id={}\n",
                rec.layer().as_str(),
                rec.reason().map_or("", |r| r.as_str()),
                rec.container_id().map_or("", |c| c.as_str()),
            );
            std::fs::write(path, line).map_err(|_| unreachable_err())
        });
        let (sink, _seen) = sink(primary, false, Notify::Discard, marker.clone());
        let relay = Arc::new(ControlAuditRelay::spawn(sink).unwrap());
        let r = Arc::clone(&relay);
        std::thread::spawn(move || {
            let rec = AuditRecord::new(
                AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 5)),
                AuditPid::new(4242).unwrap(),
                ViolationReason::ExecTargetPidfdMismatch
                    .exec_target_audit_event()
                    .unwrap(),
            )
            .with_container_id(ContainerId::new("tgt-4819").unwrap());
            r.record(&rec).unwrap();
        })
        .join()
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(&marker).unwrap(),
            "layer=exec_target reason=exec_target_pidfd_mismatch id=tgt-4819\n"
        );
        drop(relay);
        wait_single_threaded();
        let _ = std::fs::remove_file(&marker);
    }

    fn exit_signal_record(target: i32) -> AuditRecord {
        AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 5)),
            AuditPid::new(4242).unwrap(),
            AuditEvent::ExitSignal {
                signal: AuditSignal::new(31).unwrap(),
                target_pid: AuditPid::new(target).unwrap(),
            },
        )
    }

    /// SEC-4・ESC-06・REPAIR-5・#2236: 複数スレッドから並行に `exit_signal` を記録しても、主経路にちょうど全件が欠落・
    /// 重複なく残り、スレッドごとの送信順が保たれる（スレッド間の全体順は非決定的なので照合しない）。
    fn control_relay_keeps_exit_signal_records_from_many_threads() {
        const THREADS: i32 = 4;
        const PER_THREAD: i32 = 8;
        let marker = tmp_marker("relay-exit-signal");
        let primary: Primary = Arc::new(|path, rec| {
            let pid = rec.target_pid().map_or(0, AuditPid::get);
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|_| unreachable_err())?;
            f.write_all(format!("target_pid={pid}\n").as_bytes())
                .map_err(|_| unreachable_err())
        });
        let (sink, _seen) = sink(primary, false, Notify::Discard, marker.clone());
        let relay = Arc::new(ControlAuditRelay::spawn(sink).unwrap());
        let workers: Vec<_> = (0..THREADS)
            .map(|t| {
                let relay = Arc::clone(&relay);
                std::thread::spawn(move || {
                    for i in 0..PER_THREAD {
                        relay
                            .record(&exit_signal_record((t + 1) * 1000 + i + 1))
                            .unwrap();
                    }
                })
            })
            .collect();
        for w in workers {
            w.join().unwrap();
        }
        let text = std::fs::read_to_string(&marker).unwrap();
        let pids: Vec<i32> = text
            .lines()
            .map(|l| l.strip_prefix("target_pid=").unwrap().parse().unwrap())
            .collect();
        assert_eq!(pids.len(), (THREADS * PER_THREAD) as usize, "{text:?}");
        for t in 0..THREADS {
            let mine: Vec<i32> = pids.iter().copied().filter(|p| p / 1000 == t + 1).collect();
            let expected: Vec<i32> = (0..PER_THREAD).map(|i| (t + 1) * 1000 + i + 1).collect();
            assert_eq!(mine, expected, "thread {t}");
        }
        drop(relay);
        wait_single_threaded();
        let _ = std::fs::remove_file(&marker);
    }

    /// REPAIR-5・SEC-4・#2236: 主経路が止まった helper への `exit_signal` は、期限 + 許容差以内に `Timeout` で戻り、
    /// 以後の記録は `Unavailable`（ずれた応答を取り違えない）。スレッドも子も残らない。
    fn control_relay_exit_signal_times_out_then_is_unavailable() {
        // helper を SIGKILL すると主経路を実行している孫は孤児になる。止まったままだと `cargo test` の標準出力の
        // パイプを握り続けるため、親（helper）が消えたら自分で終了する。
        let primary: Primary = Arc::new(|_, _| {
            let parent = std::os::unix::process::parent_id();
            loop {
                std::thread::sleep(Duration::from_millis(50));
                if std::os::unix::process::parent_id() != parent {
                    std::process::exit(0);
                }
            }
        });
        let (sink, _seen) = sink(primary, false, Notify::Discard, tmp_marker("relay-hang"));
        let relay = ControlAuditRelay::spawn(sink).unwrap();
        let budget = Duration::from_millis(300);
        let start = Instant::now();
        let e = relay
            .record_until(&exit_signal_record(77), start + budget)
            .unwrap_err();
        let took = start.elapsed();
        assert_eq!(e.code(), ErrorCode::Timeout);
        assert!(took >= budget, "{took:?}");
        assert!(took < budget + Duration::from_millis(500), "{took:?}");
        assert_eq!(
            relay.record(&exit_signal_record(78)).unwrap_err().code(),
            ErrorCode::Unavailable
        );
        drop(relay);
        wait_single_threaded();
    }

    /// SEC-4・REPAIR-5: SIGTERM・SIGINT を送ると、`spawn_ignoring_stop_signals` の helper は生き残って
    /// 次の記録を主経路へ書き、`spawn` の helper は終わって次の記録が失敗する（`/proc` の無い macOS でも見られる
    /// 形）。`kill` が戻った時点でシグナルは生成済みで、無視でなければ helper が次の枠を読んで応える前に届く。終わった
    /// helper は確認で回収済みの印が立ち、以後その pid へ kill しない。
    fn control_relay_stop_signals_reach_only_the_plain_helper() {
        let healthy = |marker: &Path| {
            let primary: Primary = Arc::new(|path, _| {
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(|_| unreachable_err())?;
                f.write_all(b"r\n").map_err(|_| unreachable_err())
            });
            sink(primary, false, Notify::Discard, marker.to_path_buf()).0
        };
        let send = |pid: u32, sig: &str| {
            let mut cmd = std::process::Command::new("kill");
            cmd.args([sig, &pid.to_string()]);
            let st = crate::reap::run_within(&mut cmd, crate::reap::reap_within()).unwrap();
            assert!(st.success(), "kill {sig} {pid}: {st}");
        };
        let rec = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 5)),
            AuditPid::new(4242).unwrap(),
            ControlPeerRejection::PeerUidMismatch.audit_event(),
        );
        let ign_marker = tmp_marker("sig-ign");
        let ignoring =
            ControlAuditRelay::spawn_ignoring_stop_signals(healthy(&ign_marker)).unwrap();
        // 1 回目の往復で helper が無視の設定を済ませたことを確かめてから送る。
        ignoring.record(&rec).unwrap();
        send(ignoring.pid(), "-TERM");
        send(ignoring.pid(), "-INT");
        ignoring.record(&rec).unwrap();
        assert_eq!(std::fs::read_to_string(&ign_marker).unwrap(), "r\nr\n");
        drop(ignoring);
        wait_single_threaded();
        let plain_marker = tmp_marker("sig-plain");
        let plain = ControlAuditRelay::spawn(healthy(&plain_marker)).unwrap();
        plain.record(&rec).unwrap();
        send(plain.pid(), "-TERM");
        // 応答が無いまま helper が終わるので、往復の期限切れ（`Timeout`）になる。
        assert_eq!(plain.record(&rec).unwrap_err().code(), ErrorCode::Timeout);
        assert_eq!(std::fs::read_to_string(&plain_marker).unwrap(), "r\n");
        drop(plain);
        wait_single_threaded();
        let _ = std::fs::remove_file(&ign_marker);
        let _ = std::fs::remove_file(&plain_marker);
    }

    /// CORE-1・SEC-4・#4689: macOS は pidfd が無いので、SIGCHLD が無視（自動回収）の間は中継を作らない
    /// （helper が終わると同時に回収され、pid が再利用されうるため。`FileAuditSink` の主経路と同じ扱い）。
    #[cfg(target_os = "macos")]
    fn control_relay_is_refused_while_sigchld_is_ignored_on_macos() {
        let marker = tmp_marker("relay-sigchld");
        let e = ControlAuditRelay::spawn(sink_for_late(&marker)).unwrap_err();
        assert_eq!(e.code(), ErrorCode::Unavailable);
        assert_eq!(
            threads(),
            1,
            "the refused relay must not leave a thread behind"
        );
        assert!(!marker.exists());
    }

    /// SIGTERM・SIGINT の `SigIgn` のビット（シグナル番号 n はビット n-1）。
    #[cfg(target_os = "linux")]
    const STOP_MASK: u64 = (1 << (2 - 1)) | (1 << (15 - 1));

    #[cfg(target_os = "linux")]
    fn sig_ign(pid: u32) -> u64 {
        let text = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let line = text.lines().find(|l| l.starts_with("SigIgn:")).unwrap();
        u64::from_str_radix(line.split_whitespace().nth(1).unwrap(), 16).unwrap()
    }

    /// SEC-4・REPAIR-5・#3300: `spawn_ignoring_stop_signals` の helper は SIGTERM・SIGINT を無視し、従来の `spawn`
    /// の helper は呼び出し元の処分のまま（挙動不変の固定）。どちらも drop で SIGKILL され回収される。
    /// 起動元が SIGINT を無視していると（非対話シェルの `&` など）本プロセスも継ぐため、0 とは比べない。
    #[cfg(target_os = "linux")]
    fn control_relay_stop_signal_disposition_of_the_helper() {
        // fork の直後は子がまだ closure を実行していない可能性があるため、probe の往復（結果は問わない）の後に読む。
        let healthy = |tag: &str| {
            let primary: Primary =
                Arc::new(|path, _| std::fs::write(path, b"x").map_err(|_| unreachable_err()));
            sink(primary, false, Notify::Discard, tmp_marker(tag)).0
        };
        let ignoring = ControlAuditRelay::spawn_ignoring_stop_signals(healthy("stop-ign")).unwrap();
        let _ = ignoring.probe();
        assert_eq!(sig_ign(ignoring.pid()) & STOP_MASK, STOP_MASK);
        drop(ignoring);
        wait_single_threaded();
        let plain = ControlAuditRelay::spawn(healthy("stop-plain")).unwrap();
        let _ = plain.probe();
        assert_eq!(
            sig_ign(plain.pid()) & STOP_MASK,
            sig_ign(std::process::id()) & STOP_MASK
        );
        drop(plain);
        wait_single_threaded();
    }

    /// `run` が、SIGINT を無視した状態で処分の照合だけを行う再入の引数。
    #[cfg(target_os = "linux")]
    const SIGINT_IGNORED: &str = "--sigint-ignored";

    /// SEC-4・REPAIR-12: 処分の照合は、起動元が SIGINT を無視していても成り立つ。
    #[cfg(target_os = "linux")]
    fn control_relay_stop_signal_disposition_under_ignored_sigint() {
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", "trap '' INT; exec \"$0\" \"$1\""])
            .arg(std::env::current_exe().unwrap())
            .arg(SIGINT_IGNORED);
        let st = crate::reap::run_within(&mut cmd, crate::reap::reap_within()).unwrap();
        assert!(st.success(), "{SIGINT_IGNORED}: {st}");
    }

    fn sink_for_late(marker: &Path) -> FileAuditSink {
        let primary: Primary = Arc::new(|_, _| Err(unreachable_err()));
        sink(primary, false, Notify::Discard, marker.to_path_buf()).0
    }

    /// SEC-4・REPAIR-4・REPAIR-5・#1594: 未回収の子が上限（D 状態の子が溜まった状態の再現）でも、両経路失敗の
    /// 通知 1 行がちょうど 1 回出る（子を fork できないためスレッドで出し直し、完了後にスレッドは残らない）。
    /// 子を解放すると回収され、続く `record` は再び子で主経路を書く。
    fn too_many_unreaped_still_emits_the_notice() {
        let notice = tmp_marker("unreaped-notice");
        let release = FileAuditSink::hold_unreaped_children_for_test().unwrap();
        assert_eq!(FileAuditSink::unreaped_children_for_test(), 4);
        let primary: Primary = Arc::new(|path, _| {
            std::fs::write(path, b"must-not-run").map_err(|_| unreachable_err())
        });
        let marker = tmp_marker("unreaped");
        let (held, seen) = sink(primary, false, Notify::File(notice.clone()), marker.clone());
        let e = held.record(&record()).unwrap_err();
        assert_eq!(e.code(), ErrorCode::Internal);
        assert_eq!(
            *seen.lock().unwrap(),
            vec![AuditWriteErrorKind::IsolationUnavailable]
        );
        assert!(!marker.exists());
        assert_eq!(
            std::fs::read_to_string(&notice).unwrap(),
            UNAVAILABLE_NOTICE
        );
        wait_single_threaded();
        drop(release);
        wait_unreaped_cleared();
        // fork が再開し、主経路が子で書く（代替経路へは回らない）。
        let ok_primary: Primary = Arc::new(|path, _| {
            std::fs::write(path, b"persisted-after-release").map_err(|_| unreachable_err())
        });
        let (resumed, seen) = sink(ok_primary, false, Notify::Discard, marker.clone());
        resumed.record(&record()).unwrap();
        assert_eq!(std::fs::read(&marker).unwrap(), b"persisted-after-release");
        assert_eq!(*seen.lock().unwrap(), vec![]);
        let _ = std::fs::remove_file(&marker);
        let _ = std::fs::remove_file(&notice);
    }

    /// SEC-4・REPAIR-4・#1594: 通知の子が異常終了（panic）しても、通知 1 行はスレッドでの出し直しで 1 行だけ出る。
    fn panicking_notify_child_is_retried_on_a_thread() {
        let notice = tmp_marker("panic-notice");
        let (sink, seen) = sink(
            relative_primary(),
            false,
            Notify::PanicInChild(notice.clone()),
            tmp_marker("panic"),
        );
        let e = sink.record(&record()).unwrap_err();
        assert_eq!(e.code(), ErrorCode::Internal);
        assert_eq!(
            *seen.lock().unwrap(),
            vec![AuditWriteErrorKind::RelativePath]
        );
        assert_eq!(std::fs::read_to_string(&notice).unwrap(), RELATIVE_NOTICE);
        wait_single_threaded();
        let _ = std::fs::remove_file(&notice);
    }

    /// SEC-4・REPAIR-4・#1616: 通知の子が書き込みに達する前（開始の印の前）に時間切れになると、子は何も書いて
    /// いないので通知 1 行をスレッドで出し直す（1 行だけ）。期限内に戻り、スレッドは残らない。
    fn notify_child_timed_out_before_writing_is_retried() {
        let notice = tmp_marker("before-start-notice");
        let (sink, seen) = sink(
            relative_primary(),
            false,
            Notify::StuckBeforeStartInChild(notice.clone()),
            tmp_marker("before-start"),
        );
        let start = Instant::now();
        let e = sink.record(&record()).unwrap_err();
        let took = start.elapsed();
        assert_eq!(e.code(), ErrorCode::Internal);
        // 通知の子の期限（200 ms）までは待ち、上限（kill 後の回収待ちを含め 5 秒）を超えない。
        assert!(took >= Duration::from_millis(200), "{took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
        assert_eq!(
            *seen.lock().unwrap(),
            vec![AuditWriteErrorKind::RelativePath]
        );
        assert_eq!(std::fs::read_to_string(&notice).unwrap(), RELATIVE_NOTICE);
        wait_single_threaded();
        assert_eq!(FileAuditSink::unreaped_children_for_test(), 0);
        let _ = std::fs::remove_file(&notice);
    }

    /// REPAIR-4・SEC-4・#1616: 通知の子が行の途中（先頭 10 バイト）で書き込みに失敗すると、出し直しは改行を 1 つ
    /// 付けてから 1 行を出す。断片と完全な行が 1 行に連結されない。
    fn notify_child_failing_mid_line_is_retried_after_a_newline() {
        let notice = tmp_marker("fragment-notice");
        let (sink, _seen) = sink(
            relative_primary(),
            false,
            Notify::FragmentInChild(notice.clone(), 10),
            tmp_marker("fragment"),
        );
        let e = sink.record(&record()).unwrap_err();
        assert_eq!(e.code(), ErrorCode::Internal);
        let expect = format!("{}\n{RELATIVE_NOTICE}", &RELATIVE_NOTICE[..10]);
        assert_eq!(std::fs::read_to_string(&notice).unwrap(), expect);
        assert_eq!(
            std::fs::read_to_string(&notice).unwrap().lines().last(),
            Some(RELATIVE_NOTICE.trim_end())
        );
        wait_single_threaded();
        let _ = std::fs::remove_file(&notice);
    }

    /// ERR-1・REPAIR-5・SEC-4・#5225: 出し直しのスレッドが出力先の排他を取れないまま期限（200 ms）で切り離される
    /// と、`record` が戻った後に最終行が書かれ、その後でスレッドが排他を取れても通知は書かない。最終行が出力の
    /// 最終行のまま残る（CLI の stderr の最終行がエラー行である約束）。
    fn abandoned_notify_thread_does_not_write_after_the_final_line() {
        const FINAL_LINE: &str = "{\"level\":\"error\",\"event\":\"cli_error\"}\n";
        let out = tmp_marker("abandoned-notice");
        let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
        let (sink, _seen) = sink(
            relative_primary(),
            false,
            Notify::GatedInParent(out.clone(), Arc::new(Mutex::new(gate_rx))),
            tmp_marker("abandoned"),
        );
        let e = sink.record(&record()).unwrap_err();
        assert_eq!(e.code(), ErrorCode::Internal);
        std::fs::write(&out, FINAL_LINE).unwrap();
        gate_tx.send(()).unwrap();
        // スレッドが終わる（書くか書かないかを決め終える）まで待つ。
        wait_single_threaded();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), FINAL_LINE);
        let _ = std::fs::remove_file(&out);
    }

    /// REPAIR-5・SEC-4・CORE-1・#1594: `SIGCHLD` が `SIG_IGN`（子が自動回収され `waitpid` が `ECHILD`）でも、
    /// 子の結果を結果 pipe で受けるため取り違えない。主経路の成功は代替経路へ回らず（二重記録なし）、失敗種別・
    /// 時間切れ・通知 1 行も届く。時間切れの子は回収済みとして追跡に残らない。
    #[cfg(target_os = "linux")]
    fn sigchld_ignored_keeps_results_and_records_once() {
        // 前の試験の影響（子の未回収・スレッド）が残っていないことを明示してから始める（#1729）。
        wait_single_threaded();
        wait_unreaped_cleared();
        // 成功: 子が書き、代替経路は呼ばれない。
        let marker = tmp_marker("ign-ok");
        let primary: Primary = Arc::new(|path, _| {
            std::fs::write(path, b"persisted-with-sigchld-ignored").map_err(|_| unreachable_err())
        });
        let (sink_ok, seen) = sink(primary, false, Notify::Discard, marker.clone());
        for _ in 0..3 {
            record_expect_ok(&sink_ok, &seen);
        }
        assert_eq!(
            std::fs::read(&marker).unwrap(),
            b"persisted-with-sigchld-ignored"
        );
        assert_eq!(*seen.lock().unwrap(), vec![]);
        wait_single_threaded();
        let _ = std::fs::remove_file(&marker);

        // 失敗種別が代替経路へ届く。
        let (sink_kind, seen) = sink(
            relative_primary(),
            true,
            Notify::Discard,
            tmp_marker("ign-k"),
        );
        record_expect_ok(&sink_kind, &seen);
        assert_eq!(
            *seen.lock().unwrap(),
            vec![AuditWriteErrorKind::RelativePath]
        );

        // 時間切れ: 期限内に戻り、子は追跡に残らない。
        let (sink_stuck, seen) = sink_with_limit(
            Arc::new(|_, _| hang()),
            true,
            Notify::Discard,
            tmp_marker("ign-s"),
            SHORT_LIMIT,
        );
        let start = Instant::now();
        sink_stuck.record(&record()).unwrap();
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(400), "{took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
        assert_eq!(
            *seen.lock().unwrap(),
            vec![AuditWriteErrorKind::IsolationTimeout]
        );
        assert_eq!(FileAuditSink::unreaped_children_for_test(), 0);

        // 両経路失敗の通知は子で 1 行だけ出る（スレッドで出し直さない）。
        let notice = tmp_marker("ign-notice");
        let (sink_fail, _) = sink(
            relative_primary(),
            false,
            Notify::File(notice.clone()),
            tmp_marker("ign-f"),
        );
        let e = sink_fail.record(&record()).unwrap_err();
        assert_eq!(e.code(), ErrorCode::Internal);
        assert_eq!(std::fs::read_to_string(&notice).unwrap(), RELATIVE_NOTICE);
        wait_single_threaded();
        let _ = std::fs::remove_file(&notice);
    }

    /// 自プロセスに子プロセスが残っているか（`pgrep -P <自 pid>` の標準出力に pid が出るか）。期限つきで待つ。
    /// `SIGCHLD` が `SIG_IGN` のとき `pgrep` 自身も自動回収されて `wait` / `try_wait` が `ECHILD` になるため、
    /// 終了コードには頼らず、標準出力の EOF（`pgrep` の終了）までを読み取って判定する。`pgrep` 自身は対象から除かれる。
    #[cfg(target_os = "macos")]
    fn has_child_process() -> bool {
        use std::io::Read;
        use std::process::{Command, Stdio};
        let mut child = Command::new("pgrep")
            .arg("-P")
            .arg(std::process::id().to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn pgrep");
        let mut stdout = child.stdout.take().expect("pgrep stdout");
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut out = String::new();
            let _ = stdout.read_to_string(&mut out);
            let _ = tx.send(out);
        });
        match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(out) => {
                let _ = reader.join();
                // ECHILD（自動回収済み）は無視する。判定は出力だけで行う。
                let _ = child.wait();
                !out.trim().is_empty()
            }
            Err(_) => {
                let _ = child.kill();
                panic!("pgrep timed out");
            }
        }
    }

    /// REPAIR-5・SEC-4・CORE-1・#2429: macOS で主経路が無期限に止まっても、期限内に代替経路へ進み、時間切れの子は
    /// SIGKILL で止められて回収され、追跡にも子プロセスにも残らない（pidfd が無い macOS の `waitpid` + `kill`）。
    #[cfg(target_os = "macos")]
    fn stuck_primary_leaves_no_child_process() {
        let primary: Primary = Arc::new(|_, _| hang());
        let (sink, seen) = sink_with_limit(
            primary,
            true,
            Notify::Discard,
            tmp_marker("mac-stuck"),
            SHORT_LIMIT,
        );
        let start = Instant::now();
        sink.record(&record()).unwrap();
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(400), "{took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
        assert_eq!(
            *seen.lock().unwrap(),
            vec![AuditWriteErrorKind::IsolationTimeout]
        );
        assert_eq!(FileAuditSink::unreaped_children_for_test(), 0);
        assert!(!has_child_process(), "a timed-out child was left behind");
        wait_single_threaded();
    }

    /// SEC-4・CORE-1・#2429: macOS では `SIGCHLD` が `SIG_IGN`（子が自動回収されて pid が再利用され得る）のプロセスで
    /// 主経路を試さず（`kill` の誤送を避ける）、`isolation_unavailable` で代替経路へ 1 回だけ進む。通知 1 行も
    /// スレッドでの出し直しで 1 行だけ出る。
    #[cfg(target_os = "macos")]
    fn sigchld_ignored_skips_the_primary_on_macos() {
        wait_single_threaded();
        wait_unreaped_cleared();
        let marker = tmp_marker("mac-ign");
        let primary: Primary = Arc::new(|path, _| {
            std::fs::write(path, b"must-not-run").map_err(|_| unreachable_err())
        });
        let (sink_ok, seen) = sink(primary, true, Notify::Discard, marker.clone());
        sink_ok.record(&record()).unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            vec![AuditWriteErrorKind::IsolationUnavailable]
        );
        assert!(!marker.exists());
        assert!(!has_child_process());
        wait_single_threaded();

        let notice = tmp_marker("mac-ign-notice");
        let (sink_fail, _) = sink(
            relative_primary(),
            false,
            Notify::File(notice.clone()),
            tmp_marker("mac-ign-f"),
        );
        let e = sink_fail.record(&record()).unwrap_err();
        assert_eq!(e.code(), ErrorCode::Internal);
        assert_eq!(
            std::fs::read_to_string(&notice).unwrap(),
            UNAVAILABLE_NOTICE
        );
        wait_single_threaded();
        let _ = std::fs::remove_file(&notice);
    }

    fn unreachable_err() -> AuditWriteError {
        AuditWriteError::fallback_unavailable()
    }
}

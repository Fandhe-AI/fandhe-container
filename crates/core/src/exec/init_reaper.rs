//! 自前の最小 init（方式 B）のゾンビ回収ループとシグナル転送（SUP-8・TASK-165.2・TASK-165.3）。
//! 設計: `docs/design/init-mechanism.md`。
//!
//! - 入口: `--init` の PID 1 が fork の後に [`run_as_init`] を呼ぶ（fork までは `process.rs` の `fork_init_then`）
//! - `SIGCHLD` と転送するシグナル（`sys::block_init_signals` の集合）は fork の後にブロックする（fork の前にブロック
//!   すると、マスクが exec を越えて子のエントリポイントへ引き継がれる）。ブロック前に終わった子は、待つ前の
//!   `waitpid(-1, WNOHANG)` と [`RESCAN`] ごとの走査で取りこぼさない
//! - 前提: fork からブロックまでに PID 1 へ届いたシグナルは、ハンドラの無い namespace の init として捨てられる。
//!   止める道（stop-signal → 猶予 → SIGKILL）は猶予の後の SIGKILL で終わる
//! - 受けたシグナルは主の子へ転送する。主の子を回収した後に届いたものは捨てる（PID 1 はすぐ終わる）
//! - `waitpid(-1, WNOHANG)` を尽きるまで回し、主の子以外（再親付けされた孤児）も回収する
//! - 主の子を回収したらすぐ返す。残る子孫は PID 1 の終了でカーネルが止めて回収する（pid_namespaces(7)）
//! - 回収の要約は `init_report` の道でホストへ 1 回だけ送る（成功・失敗とも。終了コードは変えない）

use std::marker::PhantomData;
use std::num::NonZeroU32;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::{Duration, Instant};

use super::process::{ChildExit, EXIT_SETUP_FAILED};
use crate::sys::{self, SysError};

/// `SIGCHLD` を取りこぼしても回収を回す間隔。
// 上限: 単一スレッドの PID 1 では `SIGCHLD` で即座に起きるので、この間隔は多スレッドの呼び出し元
// （試験など。シグナルが別スレッドへ届いて捨てられる）の保険。
const RESCAN: Duration = Duration::from_millis(50);

/// 回収ループの 1 回の期限。主の子の生存期間に上限は無いので、`Timeout` なら呼び直して待ち続ける。
const WAIT_SLICE: Duration = Duration::from_secs(60);

/// 呼び出しスレッドで `SIGCHLD` と転送するシグナルをブロック済みであることの証跡。モジュール外から作れない。
/// シグナルマスクはスレッドごとなので、`!Send`・`!Sync` にして別スレッドへ渡せなくする。
pub(crate) struct InitSignalsBlocked {
    _same_thread: PhantomData<*const ()>,
}

impl InitSignalsBlocked {
    /// シグナルをブロックする。失敗したら `Err`（呼び出し側は回収を始めない。fail-closed）。
    pub(crate) fn block() -> Result<Self, SysError> {
        sys::block_init_signals()?;
        Ok(Self {
            _same_thread: PhantomData,
        })
    }
}

/// 主の子を回収できたときの結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reaped {
    /// 主の子の生の wait status（終了コードへの写像は [`exit_code_of`]）。
    pub(crate) main_status: i32,
    /// 主の子より前に回収した、主の子以外の子の数。
    pub(crate) others: u32,
    pub(crate) elapsed: Duration,
}

/// 回収ループが主の子を回収できずに終わった理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReapFailureKind {
    /// 期限内に主の子が終わらなかった（REPAIR-5）。主の子は生きたままで、呼び直せば続きを待てる。
    Timeout,
    /// 子が 1 つも居ない（`ECHILD`）のに主の子を回収していない。主の子が自分の子でないか、既に回収済み。
    NoChild,
    /// それ以外の失敗（errno・対応外）。広く「子が居ない」扱いにしない。
    Sys(SysError),
}

/// 回収ループの失敗。それまでに回収した数と所要時間を持つ（REPAIR-4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReapFailure {
    pub(crate) kind: ReapFailureKind,
    pub(crate) others: u32,
    pub(crate) elapsed: Duration,
}

/// 主の子 `main` が終わるまで、終わった子を回収し、受けたシグナルを主の子へ転送し続ける。
///
/// - 戻り値: 主の子を回収したら [`Reaped`]
/// - エラー: 期限切れは `Timeout`、`ECHILD` は `NoChild`、転送の失敗を含むほかは `Sys`。`EINTR` は再試行する
/// - 期限: 回収・再試行の 1 回ごとにも見る（孤児が絶えず終わっても期限を越えない）
/// - 転送先の `main` は未回収の自分の子なので、pid は再利用されていない（終わっていてもゾンビへの送信は無害）
pub(crate) fn reap_until_main_exits(
    main: NonZeroU32,
    within: Duration,
    _blocked: &InitSignalsBlocked,
) -> Result<Reaped, ReapFailure> {
    let start = Instant::now();
    let mut others = 0u32;
    let fail = |kind, others| ReapFailure {
        kind,
        others,
        elapsed: start.elapsed(),
    };
    let Some(deadline) = start.checked_add(within) else {
        return Err(fail(ReapFailureKind::Sys(SysError::Os(sys::EINVAL)), 0));
    };
    loop {
        loop {
            match sys::wait_any_nohang() {
                Ok(Some((pid, status))) if pid == main => {
                    return Ok(Reaped {
                        main_status: status,
                        others,
                        elapsed: start.elapsed(),
                    });
                }
                Ok(Some(_)) => others = others.saturating_add(1),
                Ok(None) => break,
                Err(SysError::Os(e)) if e == sys::EINTR => {}
                Err(SysError::Os(e)) if e == sys::ECHILD => {
                    return Err(fail(ReapFailureKind::NoChild, others));
                }
                Err(e) => return Err(fail(ReapFailureKind::Sys(e), others)),
            }
            if Instant::now() >= deadline {
                return Err(fail(ReapFailureKind::Timeout, others));
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(fail(ReapFailureKind::Timeout, others));
        }
        match sys::wait_init_signal(left.min(RESCAN)) {
            Ok(Some(sys::InitSignal::Forward(n))) => {
                if let Err(e) = sys::kill_pid(main.get(), sys::Signal::Number(n)) {
                    return Err(fail(ReapFailureKind::Sys(e), others));
                }
            }
            Ok(Some(sys::InitSignal::Child) | None) => {}
            Err(SysError::Os(e)) if e == sys::EINTR => {}
            Err(e) => return Err(fail(ReapFailureKind::Sys(e), others)),
        }
    }
}

/// 回収ループの結果の構造化ログ 1 行（REPAIR-4）。試験の入口の戻り値に使う（本番の記録はホストの `log_host_report`）。
#[cfg(any(test, feature = "exec-test-support"))]
pub(crate) fn log_line(result: &Result<Reaped, ReapFailure>) -> String {
    super::init_report::ReapSummary::of(result).json()
}

/// `--init` の PID 1 の fork 後の本体。主の子 `main` が終わるまで回収し、その終了コードを返す（SUP-8）。
///
/// - 手順: シグナルをブロック（fork からの窓を狭めるため最初に）→ `report` 以外の fd 3 以上を `close_range` で閉じる
///   （状態 pipe・listener の端・ホストの dirfd を残さない。CVE-2024-21626 型）→ [`reap_until_main_exits`] を
///   `Timeout` のたびに呼び直す
/// - 戻り値: [`exit_code_of`]。手順の失敗は主の子を `SIGKILL` して [`EXIT_SETUP_FAILED`]（fail-closed。子を見張りの
///   無いまま残さない）
/// - `report`: 成功・失敗のどちらでも終わりに要約を 1 回送る（`init_report::write_report`）。送れなくても終了コードは変えない
/// - stderr へは書かない。読み手の止まった pipe / pty で init が止まり、終われなくなるため（失敗は要約でホストへ届く）
/// - fd 0〜2 は閉じない。`close_range` の成功は範囲の全 fd が閉じたことをカーネルが保証する
pub(crate) fn run_as_init(main: u32, report: Option<OwnedFd>) -> i32 {
    let (code, result) = reap_as_init(main, report.as_ref().map(AsFd::as_fd));
    if let Some(chan) = report {
        let _ = super::init_report::write_report(chan, &result);
    }
    code
}

/// [`run_as_init`] の回収の部分。戻り値は終了コードと、要約に載せる全体の結果（回収数・所要時間は通算）。
fn reap_as_init(main: u32, keep: Option<BorrowedFd<'_>>) -> (i32, Result<Reaped, ReapFailure>) {
    let start = Instant::now();
    let failed = |kind, others| ReapFailure {
        kind,
        others,
        elapsed: start.elapsed(),
    };
    let Some(main) = NonZeroU32::new(main) else {
        return fail_init(
            None,
            failed(ReapFailureKind::Sys(SysError::Os(sys::EINVAL)), 0),
        );
    };
    let blocked = match InitSignalsBlocked::block() {
        Ok(b) => b,
        Err(e) => return fail_init(Some(main), failed(ReapFailureKind::Sys(e), 0)),
    };
    let closed = match keep {
        Some(keep) => sys::close_fds_from_except(3, keep),
        None => sys::close_fds_from(3),
    };
    if let Err(e) = closed {
        return fail_init(Some(main), failed(ReapFailureKind::Sys(e), 0));
    }
    let mut others = 0u32;
    loop {
        match reap_until_main_exits(main, WAIT_SLICE, &blocked) {
            Ok(r) => {
                let total = Reaped {
                    others: others.saturating_add(r.others),
                    elapsed: start.elapsed(),
                    ..r
                };
                return (exit_code_of(r.main_status), Ok(total));
            }
            Err(f) if f.kind == ReapFailureKind::Timeout => {
                others = others.saturating_add(f.others)
            }
            // `NoChild` は主の子が自分の子でない。その pid へは送らない（別のプロセスかもしれない）。
            Err(f) if f.kind == ReapFailureKind::NoChild => {
                return fail_init(None, failed(f.kind, others.saturating_add(f.others)));
            }
            Err(f) => {
                return fail_init(Some(main), failed(f.kind, others.saturating_add(f.others)));
            }
        }
    }
}

/// 回収していない主の子 `kill` があれば `SIGKILL` する。戻り値は [`EXIT_SETUP_FAILED`] と、要約に載せる失敗。
fn fail_init(kill: Option<NonZeroU32>, failure: ReapFailure) -> (i32, Result<Reaped, ReapFailure>) {
    if let Some(pid) = kill {
        let _ = sys::kill_pid(pid.get(), sys::Signal::Kill);
    }
    (EXIT_SETUP_FAILED, Err(failure))
}

/// 主の子の生の wait status を init の終了コードにする（純関数）。正常終了はその値、シグナル死は `128 + n`、
/// どちらでもない（停止・再開。`WUNTRACED` を渡さないので通常は来ない）は [`EXIT_SETUP_FAILED`]。
pub(crate) fn exit_code_of(status: i32) -> i32 {
    match super::process::decode_wait_status(status) {
        Some(ChildExit::Exited(code)) => code,
        Some(ChildExit::Signaled(n)) => n.saturating_add(128),
        None => EXIT_SETUP_FAILED,
    }
}

/// 結合試験 `tests/init_reaper.rs` 専用の入口（SUP-8。通常の利用者は呼ばない）。
/// 呼び出しプロセスを subreaper にして [`run_as_init`] を呼ぶ（`report` 以外の fd 3 以上を閉じる。隔離した試験プロセスでだけ呼ぶ）。
#[cfg(feature = "exec-test-support")]
pub fn run_as_init_for_test(main: u32, report: Option<OwnedFd>) -> i32 {
    if sys::set_child_subreaper(true).is_err() {
        return EXIT_SETUP_FAILED;
    }
    run_as_init(main, report)
}

/// 結合試験 `tests/init_reaper.rs` 専用の入口（SUP-8。通常の利用者は呼ばない）。
/// 呼び出しスレッドを subreaper にしてシグナルをブロックし、[`reap_until_main_exits`] を呼ぶ。
/// - 戻り値: 主の子の生の wait status と、ほかに回収した子の数
/// - エラー: 失敗の [`log_line`]
#[cfg(feature = "exec-test-support")]
pub fn reap_as_init_for_test(main: u32, within: Duration) -> Result<(i32, u32), String> {
    let fail = |e| {
        log_line(&Err(ReapFailure {
            kind: ReapFailureKind::Sys(e),
            others: 0,
            elapsed: Duration::ZERO,
        }))
    };
    sys::set_child_subreaper(true).map_err(fail)?;
    let blocked = InitSignalsBlocked::block().map_err(fail)?;
    let main = NonZeroU32::new(main).ok_or_else(|| fail(SysError::Os(sys::EINVAL)))?;
    match reap_until_main_exits(main, within, &blocked) {
        Ok(r) => Ok((r.main_status, r.others)),
        failed => Err(log_line(&failed)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SUP-8（#511）: init の終了コードは主の子の正常終了の値、シグナル死は 128+n、停止は 125。
    #[test]
    fn sup8_511_exit_code_maps_exit_and_signal() {
        assert_eq!(exit_code_of(0), 0);
        assert_eq!(exit_code_of(3 << 8), 3);
        assert_eq!(exit_code_of(255 << 8), 255);
        assert_eq!(exit_code_of(9), 137);
        // SIGTERM で core dump の印つき。
        assert_eq!(exit_code_of(15 | 0x80), 143);
        // SIGSTOP で停止（`WUNTRACED` を渡さないので通常は来ない）。
        assert_eq!(exit_code_of(0x137f), 125);
    }

    /// REPAIR-4（#511）: 全経路の結果・回収数・所要時間を 1 行の JSON で出す。
    #[test]
    fn repair4_511_log_line_covers_every_outcome() {
        let ok = Ok(Reaped {
            main_status: 0,
            others: 2,
            elapsed: Duration::from_micros(1500),
        });
        let fail = |kind| {
            Err(ReapFailure {
                kind,
                others: 1,
                elapsed: Duration::from_micros(7),
            })
        };
        assert_eq!(
            log_line(&ok),
            r#"{"event":"init_reap","outcome":"ok","others":2,"elapsed_us":1500,"errno":null,"main_exit":0,"main_signal":null}"#
        );
        let sigsys = Ok(Reaped {
            main_status: 31,
            others: 0,
            elapsed: Duration::from_micros(1),
        });
        assert_eq!(
            log_line(&sigsys),
            r#"{"event":"init_reap","outcome":"ok","others":0,"elapsed_us":1,"errno":null,"main_exit":null,"main_signal":31}"#
        );
        assert_eq!(
            log_line(&fail(ReapFailureKind::Timeout)),
            r#"{"event":"init_reap","outcome":"timeout","others":1,"elapsed_us":7,"errno":null,"main_exit":null,"main_signal":null}"#
        );
        assert_eq!(
            log_line(&fail(ReapFailureKind::NoChild)),
            r#"{"event":"init_reap","outcome":"no_child","others":1,"elapsed_us":7,"errno":null,"main_exit":null,"main_signal":null}"#
        );
        assert_eq!(
            log_line(&fail(ReapFailureKind::Sys(SysError::Os(sys::EINVAL)))),
            r#"{"event":"init_reap","outcome":"error","others":1,"elapsed_us":7,"errno":22,"main_exit":null,"main_signal":null}"#
        );
        assert_eq!(
            log_line(&fail(ReapFailureKind::Sys(SysError::Unsupported))),
            r#"{"event":"init_reap","outcome":"unsupported","others":1,"elapsed_us":7,"errno":null,"main_exit":null,"main_signal":null}"#
        );
    }
}

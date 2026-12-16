//! 自前の最小 init（方式 B）のゾンビ回収ループ（SUP-8・TASK-165.2）。設計: `docs/design/init-mechanism.md`。
//!
//! - 前提: 呼ぶのは単一スレッドのコンテナの PID 1。子を fork する前に [`ChildSignalBlocked::block`] で `SIGCHLD` を
//!   ブロックしておく（`SIG_DFL` の `SIGCHLD` は無視されて保留されず、待てないため）
//! - `waitpid(-1, WNOHANG)` を尽きるまで回し、主の子以外（再親付けされた孤児）も回収する
//! - 主の子を回収したらすぐ返す。残る子孫は PID 1 の終了でカーネルが止めて回収する（pid_namespaces(7)）
//! - スタブ: `--init` の受け付け・PID 1 の fork・封じ込めへの配線はまだ無い（REPAIR-3。次の本で launch から呼ぶ）

use std::marker::PhantomData;
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use crate::sys::{self, SysError};

/// `SIGCHLD` を取りこぼしても回収を回す間隔。
// 上限: 単一スレッドの PID 1 では `SIGCHLD` で即座に起きるので、この間隔は多スレッドの呼び出し元
// （試験など。シグナルが別スレッドへ届いて捨てられる）の保険。#512 の転送でシグナルの集合を広げても変えない。
const RESCAN: Duration = Duration::from_millis(50);

/// 呼び出しスレッドで `SIGCHLD` をブロック済みであることの証跡。モジュール外から作れない。
/// シグナルマスクはスレッドごとなので、`!Send`・`!Sync` にして別スレッドへ渡せなくする。
#[cfg_attr(
    not(any(test, feature = "exec-test-support")),
    allow(dead_code, reason = "launch への配線は #511 の次の本")
)]
pub(crate) struct ChildSignalBlocked {
    _same_thread: PhantomData<*const ()>,
}

impl ChildSignalBlocked {
    /// `SIGCHLD` をブロックする。失敗したら `Err`（呼び出し側は fork へ進まない。fail-closed）。
    #[cfg_attr(
        not(any(test, feature = "exec-test-support")),
        allow(dead_code, reason = "launch への配線は #511 の次の本")
    )]
    pub(crate) fn block() -> Result<Self, SysError> {
        sys::block_child_signal()?;
        Ok(Self {
            _same_thread: PhantomData,
        })
    }
}

/// 主の子を回収できたときの結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reaped {
    /// 主の子の生の wait status（終了コードへの写像は呼び出し側。#512）。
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

/// 主の子 `main` が終わるまで、終わった子を回収し続ける。
///
/// - 戻り値: 主の子を回収したら [`Reaped`]
/// - エラー: 期限切れは `Timeout`、`ECHILD` は `NoChild`、ほかは `Sys`。`EINTR` は再試行する
/// - 期限: 回収・再試行の 1 回ごとにも見る（孤児が絶えず終わっても期限を越えない）
#[cfg_attr(
    not(any(test, feature = "exec-test-support")),
    allow(dead_code, reason = "launch への配線は #511 の次の本")
)]
pub(crate) fn reap_until_main_exits(
    main: NonZeroU32,
    within: Duration,
    _blocked: &ChildSignalBlocked,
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
        match sys::wait_child_signal(left.min(RESCAN)) {
            Ok(_) => {}
            Err(SysError::Os(e)) if e == sys::EINTR => {}
            Err(e) => return Err(fail(ReapFailureKind::Sys(e), others)),
        }
    }
}

/// 回収ループの結果の構造化ログ 1 行（REPAIR-4）。書き出し先は呼び出し側が選ぶ（コンテナの stdout / stderr へは書かない）。
#[cfg_attr(
    not(any(test, feature = "exec-test-support")),
    allow(dead_code, reason = "launch への配線は #511 の次の本")
)]
pub(crate) fn log_line(result: &Result<Reaped, ReapFailure>) -> String {
    let (outcome, others, elapsed, errno) = match result {
        Ok(r) => ("ok", r.others, r.elapsed, None),
        Err(f) => {
            let (outcome, errno) = match f.kind {
                ReapFailureKind::Timeout => ("timeout", None),
                ReapFailureKind::NoChild => ("no_child", None),
                ReapFailureKind::Sys(SysError::Os(e)) => ("error", Some(e)),
                ReapFailureKind::Sys(SysError::Unsupported) => ("unsupported", None),
                ReapFailureKind::Sys(SysError::MultiThreaded) => ("error", None),
            };
            (outcome, f.others, f.elapsed, errno)
        }
    };
    let errno = errno.map_or_else(|| "null".to_owned(), |e| e.to_string());
    format!(
        "{{\"event\":\"init_reap\",\"outcome\":\"{outcome}\",\"others\":{others},\"elapsed_us\":{},\"errno\":{errno}}}",
        elapsed.as_micros()
    )
}

/// 結合試験 `tests/init_reaper.rs` 専用の入口（SUP-8。通常の利用者は呼ばない）。
/// 呼び出しスレッドを subreaper にして `SIGCHLD` をブロックし、[`reap_until_main_exits`] を呼ぶ。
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
    let blocked = ChildSignalBlocked::block().map_err(fail)?;
    let main = NonZeroU32::new(main).ok_or_else(|| fail(SysError::Os(sys::EINVAL)))?;
    match reap_until_main_exits(main, within, &blocked) {
        Ok(r) => Ok((r.main_status, r.others)),
        failed => Err(log_line(&failed)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            r#"{"event":"init_reap","outcome":"ok","others":2,"elapsed_us":1500,"errno":null}"#
        );
        assert_eq!(
            log_line(&fail(ReapFailureKind::Timeout)),
            r#"{"event":"init_reap","outcome":"timeout","others":1,"elapsed_us":7,"errno":null}"#
        );
        assert_eq!(
            log_line(&fail(ReapFailureKind::NoChild)),
            r#"{"event":"init_reap","outcome":"no_child","others":1,"elapsed_us":7,"errno":null}"#
        );
        assert_eq!(
            log_line(&fail(ReapFailureKind::Sys(SysError::Os(sys::EINVAL)))),
            r#"{"event":"init_reap","outcome":"error","others":1,"elapsed_us":7,"errno":22}"#
        );
        assert_eq!(
            log_line(&fail(ReapFailureKind::Sys(SysError::Unsupported))),
            r#"{"event":"init_reap","outcome":"unsupported","others":1,"elapsed_us":7,"errno":null}"#
        );
    }
}

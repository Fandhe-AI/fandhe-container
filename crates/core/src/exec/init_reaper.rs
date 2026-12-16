//! 自前の最小 init（方式 B）のゾンビ回収ループ（SUP-8・TASK-165.2）。設計: `docs/design/init-mechanism.md`。
//!
//! - 前提: 呼ぶのは単一スレッドのコンテナの PID 1。子を fork する前に [`ChildSignalBlocked::block`] で `SIGCHLD` を
//!   ブロックしておく（`SIG_DFL` の `SIGCHLD` は無視されて保留されず、待てないため）
//! - `waitpid(-1, WNOHANG)` を尽きるまで回し、主の子以外（再親付けされた孤児）も回収する
//! - 主の子を回収したらすぐ返す。残る子孫は PID 1 の終了でカーネルが止めて回収する（pid_namespaces(7)）
//! - スタブ: `--init` の受け付け・PID 1 の fork・封じ込めへの配線はまだ無い（REPAIR-3。次の本で launch から呼ぶ）
#![cfg_attr(
    not(test),
    allow(dead_code, reason = "launch への配線は #511 の次の本")
)]

use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use crate::sys::{self, SysError};

/// `SIGCHLD` を取りこぼしても回収を回す間隔。
// 上限: 単一スレッドの PID 1 では `SIGCHLD` で即座に起きるので、この間隔は多スレッドの呼び出し元
// （試験など。シグナルが別スレッドへ届いて捨てられる）の保険。#512 の転送でシグナルの集合を広げても変えない。
const RESCAN: Duration = Duration::from_millis(50);

/// 呼び出しスレッドで `SIGCHLD` をブロック済みであることの証跡。モジュール外から作れない。
pub(crate) struct ChildSignalBlocked(());

impl ChildSignalBlocked {
    /// `SIGCHLD` をブロックする。失敗したら `Err`（呼び出し側は fork へ進まない。fail-closed）。
    pub(crate) fn block() -> Result<Self, SysError> {
        sys::block_child_signal()?;
        Ok(Self(()))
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
/// - 前提: `blocked` と同じスレッドで呼ぶ（シグナルマスクはスレッドごと）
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;
    use std::path::Path;
    use std::process::{Command, Stdio};

    const CHILD_ENV: &str = "FANDHE_INIT_REAPER_CHILD";

    /// SUP-8（TASK-165.2・#511）: 孤児のゾンビと主の子を回収し、子が 1 つも残らない。期限切れは `Timeout`、
    /// 子が居なければ `NoChild`。`waitpid(-1)` は他の試験の子も回収するので、1 試験だけの別プロセスで照合する。
    #[test]
    fn sup8_511_reaps_orphan_zombies_until_main_exits() {
        if std::env::var_os(CHILD_ENV).is_some() {
            checks_in_isolated_process();
            return;
        }
        let mut cmd = Command::new(std::env::current_exe().expect("current_exe"));
        cmd.args([
            "--exact",
            "exec::init_reaper::tests::sup8_511_reaps_orphan_zombies_until_main_exits",
            "--no-capture",
            "--test-threads=1",
        ])
        .env(CHILD_ENV, "1");
        let out = crate::test_support::run_bounded(cmd, Duration::from_secs(60))
            .expect("isolated child exits within 60s");
        assert!(
            out.status.success(),
            "stdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[expect(
        clippy::zombie_processes,
        reason = "子の回収は試験対象の waitpid(-1) のループが行う"
    )]
    fn checks_in_isolated_process() {
        sys::set_child_subreaper(true).expect("PR_SET_CHILD_SUBREAPER");
        let blocked = ChildSignalBlocked::block().expect("block SIGCHLD");
        let me = NonZeroU32::new(std::process::id()).expect("pid");
        let none = reap_until_main_exits(me, Duration::from_secs(5), &blocked).unwrap_err();
        assert_eq!((none.kind, none.others), (ReapFailureKind::NoChild, 0));

        // 主の子は、試験が書き端を持つ stdin の EOF まで終わらない。
        let mut main = Command::new("sh")
            .args(["-c", "read _; exit 3"])
            .stdin(Stdio::piped())
            .spawn()
            .expect("spawn main");
        let main_pid = NonZeroU32::new(main.id()).expect("main pid");
        let main_in = main.stdin.take().expect("main stdin");
        let timeout =
            reap_until_main_exits(main_pid, Duration::from_millis(100), &blocked).unwrap_err();
        assert_eq!(
            (timeout.kind, timeout.others),
            (ReapFailureKind::Timeout, 0)
        );

        // 中間の sh が背景の子を残して終わり、子は subreaper の自分へ再親付けされてゾンビになる。
        let mut mid = Command::new("sh")
            .args(["-c", "(exit 5) & echo $!"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn intermediate");
        let mid_pid = mid.id();
        let mut printed = String::new();
        mid.stdout
            .take()
            .expect("stdout")
            .read_to_string(&mut printed)
            .expect("read orphan pid");
        let orphan: u32 = printed.trim().parse().expect("orphan pid");

        // 中間と孤児が回収されて /proc から消えたら（ゾンビの間は残る）、主の子を終わらせる。
        let watcher = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            let alive = |p: u32| Path::new(&format!("/proc/{p}")).exists();
            while (alive(mid_pid) || alive(orphan)) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            drop(main_in);
        });
        let reaped = reap_until_main_exits(main_pid, Duration::from_secs(20), &blocked)
            .expect("main reaped");
        watcher.join().expect("watcher");
        assert_eq!((reaped.main_status, reaped.others), (3 << 8, 2));
        assert_eq!(sys::wait_any_nohang(), Err(SysError::Os(sys::ECHILD)));
        assert!(!Path::new(&format!("/proc/{orphan}")).exists());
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

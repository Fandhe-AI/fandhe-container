//! init（PID 1）の回収の要約をホスト側へ渡す 1 行の形式と、その読み書き（SUP-8・REPAIR-4・TASK-165.2）。
//!
//! - init はコンテナの stdout / stderr に書かないので、要約は専用の通り道（[`report_channel`]）へ 1 行だけ送る
//! - 行: `I <outcome> <others> <elapsed_us> <errno|-> <main|->` と LF。`main` は主の子の終わり方（`x<code>` は exit、
//!   `s<n>` はシグナル）。ホストは init の回収の後に、init の端が閉じる（EOF）まで
//!   期限つきで読み、全体がこの 1 行ちょうどのときだけ受ける
//! - 信頼境界: init はコンテナの制限下で動くので、読んだ行は untrusted。上限を超える行・知らない形・正準でない
//!   数字は拒否し、届かなかった場合も含めて 1 行の構造化ログに残す（fail-closed）
//! - 配線: C が fork の前に通り道を作り、init の端を I 経由で PID 1 へ渡す（`launch_intermediate.rs`）。PID 1 は
//!   `close_range` で端だけを残し（`init_reaper::run_as_init`）、ホストは回収の後に [`log_host_report`] で記録する

use std::io::Read as _;
use std::os::fd::{AsFd as _, OwnedFd};
use std::time::{Duration, Instant};

use super::init_reaper::{ReapFailure, ReapFailureKind, Reaped};
use super::{ChildExit, ExecError, IsolationStage};
use crate::sys::{self, SysError};

/// [`read_report`] の期限の上限。
const READ_WITHIN_MAX: Duration = Duration::from_secs(600);

/// [`log_host_report`] の読み取りの期限。
const HOST_READ_WITHIN: Duration = Duration::from_secs(1);

/// 1 行の上限（LF を含む）。各欄の最大（`I unsupported <u32::MAX> <u64::MAX> <i32::MAX> s127`）と LF でも 62 バイト。
const LINE_MAX: usize = 64;

/// 回収ループの結果の種類（構造化ログの `outcome`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReapOutcome {
    Ok,
    Timeout,
    NoChild,
    Error,
    Unsupported,
}

impl ReapOutcome {
    const ALL: [Self; 5] = [
        Self::Ok,
        Self::Timeout,
        Self::NoChild,
        Self::Error,
        Self::Unsupported,
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Timeout => "timeout",
            Self::NoChild => "no_child",
            Self::Error => "error",
            Self::Unsupported => "unsupported",
        }
    }
}

/// 回収ループの結果の要約（init からホストへ渡す内容）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReapSummary {
    pub(crate) outcome: ReapOutcome,
    /// 主の子以外に回収した子の数。
    pub(crate) others: u32,
    pub(crate) elapsed_us: u64,
    /// 正の errno。`outcome` が `Error` のときだけ `Some` になり得る。
    pub(crate) errno: Option<i32>,
    /// 主の子の終わり方。`outcome` が `Ok` のときだけ `Some` になり得る（init の終了コードではシグナル死と
    /// `exit(128 + n)` を区別できないため、ホストの SIGSYS の補助監査はこれを見る。SEC-4）。
    pub(crate) main: Option<ChildExit>,
}

impl ReapSummary {
    /// 回収ループの結果から作る。
    pub(crate) fn of(result: &Result<Reaped, ReapFailure>) -> Self {
        let (outcome, others, elapsed, errno) = match result {
            Ok(r) => (ReapOutcome::Ok, r.others, r.elapsed, None),
            Err(f) => {
                let (outcome, errno) = match f.kind {
                    ReapFailureKind::Timeout => (ReapOutcome::Timeout, None),
                    ReapFailureKind::NoChild => (ReapOutcome::NoChild, None),
                    ReapFailureKind::Sys(SysError::Os(e)) => (ReapOutcome::Error, Some(e)),
                    ReapFailureKind::Sys(SysError::Unsupported) => (ReapOutcome::Unsupported, None),
                    ReapFailureKind::Sys(SysError::MultiThreaded) => (ReapOutcome::Error, None),
                };
                (outcome, f.others, f.elapsed, errno)
            }
        };
        Self {
            outcome,
            others,
            elapsed_us: u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX),
            errno,
            main: result
                .as_ref()
                .ok()
                .and_then(|r| super::process::decode_wait_status(r.main_status)),
        }
    }

    /// 構造化ログの 1 行（JSON。LF なし）。
    pub(crate) fn json(&self) -> String {
        let num = |v: Option<i32>| v.map_or_else(|| "null".to_owned(), |v| v.to_string());
        let (code, signal) = match self.main {
            Some(ChildExit::Exited(c)) => (Some(c), None),
            Some(ChildExit::Signaled(n)) => (None, Some(n)),
            None => (None, None),
        };
        format!(
            "{{\"event\":\"init_reap\",\"outcome\":\"{}\",\"others\":{},\"elapsed_us\":{},\"errno\":{},\"main_exit\":{},\"main_signal\":{}}}",
            self.outcome.as_str(),
            self.others,
            self.elapsed_us,
            num(self.errno),
            num(code),
            num(signal)
        )
    }

    /// pipe へ書く 1 行（LF を含む）。
    fn encode(&self) -> String {
        let errno = self.errno.map_or_else(|| "-".to_owned(), |e| e.to_string());
        let main = match self.main {
            Some(ChildExit::Exited(c)) => format!("x{c}"),
            Some(ChildExit::Signaled(n)) => format!("s{n}"),
            None => "-".to_owned(),
        };
        format!(
            "I {} {} {} {errno} {main}\n",
            self.outcome.as_str(),
            self.others,
            self.elapsed_us
        )
    }

    /// LF を含む 1 行を復号する。正準形（[`Self::encode`] に戻して同じバイト列）でなければ `None`。
    fn decode(line: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(line).ok()?;
        let mut f = text.strip_suffix('\n')?.split(' ');
        let (
            Some("I"),
            Some(outcome),
            Some(others),
            Some(elapsed_us),
            Some(errno),
            Some(main),
            None,
        ) = (
            f.next(),
            f.next(),
            f.next(),
            f.next(),
            f.next(),
            f.next(),
            f.next(),
        )
        else {
            return None;
        };
        let outcome = ReapOutcome::ALL
            .into_iter()
            .find(|o| o.as_str() == outcome)?;
        let errno = match errno {
            "-" => None,
            e => Some(e.parse::<i32>().ok().filter(|e| *e > 0)?),
        };
        if errno.is_some() && outcome != ReapOutcome::Error {
            return None;
        }
        // 範囲は wait status から作れる値（exit は 0〜255、シグナルは 1〜127）。
        let main = match main.split_at_checked(1) {
            Some(("-", "")) => None,
            Some(("x", c)) => Some(ChildExit::Exited(
                c.parse().ok().filter(|c| (0..=255).contains(c))?,
            )),
            Some(("s", n)) => Some(ChildExit::Signaled(
                n.parse().ok().filter(|n| (1..=127).contains(n))?,
            )),
            _ => return None,
        };
        if main.is_some() && outcome != ReapOutcome::Ok {
            return None;
        }
        let summary = Self {
            outcome,
            others: others.parse().ok()?,
            elapsed_us: elapsed_us.parse().ok()?,
            errno,
            main,
        };
        (summary.encode().as_bytes() == line).then_some(summary)
    }
}

/// 要約の通り道を作る。戻り値は `(ホストの端, init の端)`（`AF_UNIX` の `SOCK_STREAM`。close-on-exec・fd 3 以上）。
///
/// - pipe でなく socket にするのは、init の送信で `SIGPIPE` を出さないため（PID 1 は `SIGPIPE` を既定に戻していることがある）
/// - stream にするのは、`read` の 0 を EOF だけにするため（`SOCK_SEQPACKET` は長さ 0 のパケットと EOF を区別できない）
/// - 前提: ホストは fork の後に init の端を閉じる（持ち続けると、init が送らずに死んでも EOF を観測できない）
pub(crate) fn report_channel() -> Result<(std::fs::File, OwnedFd), ExecError> {
    let (host, init) = std::os::unix::net::UnixStream::pair().map_err(|e| {
        ExecError::from_io(
            &e,
            IsolationStage::Spawn,
            "create the init report socketpair",
        )
    })?;
    let host = super::process::keep_above_stdio(OwnedFd::from(host))?;
    Ok((
        std::fs::File::from(host),
        super::process::keep_above_stdio(OwnedFd::from(init))?,
    ))
}

/// init 側: 回収の結果の要約を `chan`（[`report_channel`] の init の端）へ 1 行送って閉じる。
///
/// - 待たず（`MSG_DONTWAIT`）、ホストが閉じていても `SIGPIPE` を出さない（`MSG_NOSIGNAL`）
/// - エラー: 送信の失敗。init の終了コードは変えないこと（ホストは届かなかった要約を `report_missing` で記録する）
pub(crate) fn write_report(
    chan: OwnedFd,
    result: &Result<Reaped, ReapFailure>,
) -> Result<(), SysError> {
    let line = ReapSummary::of(result).encode();
    match sys::send_nonblocking_unix(chan.as_fd(), line.as_bytes())? {
        n if n == line.len() => Ok(()),
        // 空の送信バッファへの 1 行（64 バイト未満）は分割されないので通常は来ない。
        _ => Err(SysError::Os(sys::EAGAIN)),
    }
}

/// ホスト側で init の要約を読んだ結果。`Reported` 以外も記録の対象（fail-closed）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostReport {
    Reported(ReapSummary),
    /// 何も届かずに init の端が閉じた（init が送る前に死んだ・送れなかった）。
    Missing,
    /// 期限内に行が完成しなかった（REPAIR-5）。
    Timeout,
    /// 形式違反・上限超過・途中で切れた行・EOF までに届いた行の後ろの余り。
    Malformed,
    /// poll / read の失敗。
    Io,
}

impl HostReport {
    /// 構造化ログの 1 行（JSON）。届かなかったときは `outcome` を `report_*` にし、数は `null` にする。
    pub(crate) fn log_line(&self) -> String {
        let outcome = match self {
            Self::Reported(s) => return s.json(),
            Self::Missing => "report_missing",
            Self::Timeout => "report_timeout",
            Self::Malformed => "report_malformed",
            Self::Io => "report_error",
        };
        format!(
            "{{\"event\":\"init_reap\",\"outcome\":\"{outcome}\",\"others\":null,\"elapsed_us\":null,\"errno\":null,\"main_exit\":null,\"main_signal\":null}}"
        )
    }

    /// 届いた要約の主の子の終わり方。届かなかったときは `None`。
    pub(crate) fn main_exit(&self) -> Option<ChildExit> {
        match self {
            Self::Reported(s) => s.main,
            _ => None,
        }
    }
}

/// ホスト側: [`report_channel`] のホストの端 `chan` から init の要約を `within` の期限で読む。
///
/// - 前提: init を回収した後に呼ぶ（init の端が閉じるまで待つので、生きている間は `Timeout` になる）
/// - 受けるのは EOF までの全体が 1 行ちょうどのときだけ。期限（上限 [`READ_WITHIN_MAX`]）は全体で 1 つ
/// - 戻り値: 失敗も [`HostReport`] の値で返す。記録は呼び出し側が [`HostReport::log_line`] で残す
pub(crate) fn read_report(chan: &std::fs::File, within: Duration) -> HostReport {
    let deadline = Instant::now() + within.min(READ_WITHIN_MAX);
    // 1 バイト余分に持ち、上限ちょうどの行と上限超過を区別する。
    let mut buf = [0u8; LINE_MAX + 1];
    let mut filled = 0usize;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let millis = i32::try_from(left.as_micros().div_ceil(1000)).unwrap_or(i32::MAX);
        match sys::poll_readable(chan.as_fd(), millis) {
            Ok(true) => {}
            Ok(false) if Instant::now() >= deadline => return HostReport::Timeout,
            Ok(false) => continue,
            Err(SysError::Os(e)) if e == sys::EINTR => continue,
            Err(_) => return HostReport::Io,
        }
        let Some(rest) = buf.get_mut(filled..) else {
            return HostReport::Malformed;
        };
        match (&mut &*chan).read(rest) {
            Ok(0) if filled == 0 => return HostReport::Missing,
            Ok(0) => {
                return buf
                    .get(..filled)
                    .and_then(ReapSummary::decode)
                    .map_or(HostReport::Malformed, HostReport::Reported);
            }
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return HostReport::Io,
        }
        if filled > LINE_MAX {
            return HostReport::Malformed;
        }
    }
}

/// ホストが PID 1 の回収の後に要約の期限内に読み、結果を診断ログ（`emit_diagnostic_line`）へ 1 行出す。
/// init の失敗もこの 1 行で残る（init 自身は stderr へ書かない）。
/// - 戻り値: 届いた要約の主の子の終わり方（SIGSYS の補助監査に使う。SEC-4）
/// - 期限: 回収後は init の端が全部閉じているので、届いた行の読み残しと異常系の上限に過ぎない
pub(crate) fn log_host_report(chan: &std::fs::File) -> Option<ChildExit> {
    let report = read_report(chan, HOST_READ_WITHIN);
    let _ = super::emit_diagnostic_line(&report.log_line());
    report.main_exit()
}

/// 結合試験 `tests/init_report.rs` 専用の入口（SUP-8。通常の利用者は呼ばない）。[`report_channel`] を作る。
#[cfg(feature = "exec-test-support")]
pub fn init_report_channel_for_test() -> Result<(std::fs::File, OwnedFd), String> {
    report_channel().map_err(|e| e.to_string())
}

/// 結合試験 `tests/init_report.rs` 専用の入口（SUP-8。通常の利用者は呼ばない）。
/// 主の子を回収できた結果（`others`・`elapsed`）の要約を [`write_report`] で送る。
#[cfg(feature = "exec-test-support")]
pub fn write_init_report_for_test(chan: OwnedFd, others: u32, elapsed: Duration) -> bool {
    let reaped = Reaped {
        main_status: 0,
        others,
        elapsed,
    };
    write_report(chan, &Ok(reaped)).is_ok()
}

/// 結合試験 `tests/init_report.rs` 専用の入口（SUP-8。通常の利用者は呼ばない）。[`read_report`] の構造化ログの 1 行。
#[cfg(feature = "exec-test-support")]
pub fn read_init_report_for_test(chan: &std::fs::File, within: Duration) -> String {
    read_report(chan, within).log_line()
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    fn failed(kind: ReapFailureKind) -> Result<Reaped, ReapFailure> {
        Err(ReapFailure {
            kind,
            others: 1,
            elapsed: Duration::from_micros(7),
        })
    }

    /// SUP-8・REPAIR-4（#5516）: 全経路の結果が 1 行に書け、同じ値に戻る。
    #[test]
    fn sup8_5516_every_outcome_round_trips() {
        let cases = [
            (
                Ok(Reaped {
                    main_status: 0,
                    others: 2,
                    elapsed: Duration::from_micros(1500),
                }),
                "I ok 2 1500 - x0\n",
            ),
            // SIGSYS（31）で終わった主の子は、init の終了コード 159 と違い `s31` で届く（SEC-4）。
            (
                Ok(Reaped {
                    main_status: 31,
                    others: 0,
                    elapsed: Duration::from_micros(1),
                }),
                "I ok 0 1 - s31\n",
            ),
            (
                Ok(Reaped {
                    main_status: 159 << 8,
                    others: 0,
                    elapsed: Duration::from_micros(1),
                }),
                "I ok 0 1 - x159\n",
            ),
            (failed(ReapFailureKind::Timeout), "I timeout 1 7 - -\n"),
            (failed(ReapFailureKind::NoChild), "I no_child 1 7 - -\n"),
            (
                failed(ReapFailureKind::Sys(SysError::Os(sys::EINVAL))),
                "I error 1 7 22 -\n",
            ),
            (
                failed(ReapFailureKind::Sys(SysError::MultiThreaded)),
                "I error 1 7 - -\n",
            ),
            (
                failed(ReapFailureKind::Sys(SysError::Unsupported)),
                "I unsupported 1 7 - -\n",
            ),
        ];
        for (result, line) in cases {
            let summary = ReapSummary::of(&result);
            assert_eq!(summary.encode(), line);
            assert_eq!(ReapSummary::decode(line.as_bytes()), Some(summary));
        }
        let longest = ReapSummary {
            outcome: ReapOutcome::Unsupported,
            others: u32::MAX,
            elapsed_us: u64::MAX,
            errno: Some(i32::MAX),
            main: Some(ChildExit::Signaled(127)),
        }
        .encode();
        assert!(longest.len() <= LINE_MAX, "{longest}");
    }

    /// SUP-8（#5516）: init から来た行は untrusted。知らない形・正準でない数字・余分な語は拒否する。
    #[test]
    fn sup8_5516_decode_rejects_unknown_or_non_canonical() {
        for bad in [
            "",
            "I ok 2 1500 - x0",
            "I ok 2 1500 - x0\r\n",
            "I ok 2 1500 -\n",
            "I ok 2 1500 - x0 x\n",
            "X ok 2 1500 - x0\n",
            "I OK 2 1500 - x0\n",
            "I done 2 1500 - x0\n",
            "I ok 02 1500 - x0\n",
            "I ok +2 1500 - x0\n",
            "I ok -1 1500 - x0\n",
            "I ok 4294967296 1500 - x0\n",
            "I ok 2 18446744073709551616 - x0\n",
            "I ok 2  1500 - x0\n",
            "I ok 2 1500 22 x0\n",
            "I error 1 7 0 -\n",
            "I error 1 7 -22 -\n",
            "I error 1 7 +22 -\n",
            "I error 1 7 022 -\n",
            "I ok 2 1500 - x0\n\n",
            "I ok 2 1500 - x\n",
            "I ok 2 1500 - x256\n",
            "I ok 2 1500 - x-1\n",
            "I ok 2 1500 - x+3\n",
            "I ok 2 1500 - x03\n",
            "I ok 2 1500 - s0\n",
            "I ok 2 1500 - s128\n",
            "I ok 2 1500 - k9\n",
            "I ok 2 1500 - -x\n",
            "I timeout 1 7 - x0\n",
            "I error 1 7 22 s31\n",
        ] {
            assert_eq!(ReapSummary::decode(bad.as_bytes()), None, "{bad:?}");
        }
        assert_eq!(ReapSummary::decode(b"I ok 2 \xff - x0\n"), None);
    }

    /// REPAIR-5（#5516）: 期限内に EOF が来なければ `Timeout`、切れた行・上限超過・2 行目は `Malformed`。
    /// 届いた・届かなかった場合の記録の 1 行は結合試験 `tests/init_report.rs` が照合する。
    #[test]
    fn repair5_5516_host_read_is_bounded() {
        let chan = || {
            let (host, init) = report_channel().expect("channel");
            (host, std::fs::File::from(init))
        };
        let (host, mut init) = chan();
        init.write_all(b"I ok 2").expect("send");
        assert_eq!(read_report(&host, Duration::ZERO), HostReport::Timeout);
        let malformed: [&[u8]; 3] = [
            b"I ok 2",
            b"I ok 2 1500 - x0\nI ok 2 1500 - x0\n",
            &[b'1'; LINE_MAX + 1],
        ];
        for bytes in malformed {
            let (host, mut init) = chan();
            init.write_all(bytes).expect("send");
            drop(init);
            let got = read_report(&host, Duration::from_secs(5));
            assert_eq!(got, HostReport::Malformed, "{bytes:?}");
        }
    }

    /// SUP-8（#5516）: 要約は init の端が閉じるまでの全体で 1 行ちょうど。正しい行の後に別の送信で届いた余りは
    /// `Malformed`、閉じないまま期限が来たら正しい行が届いていても `Timeout`（後続を確かめずに受けない）。
    #[test]
    fn sup8_5516_host_rejects_data_after_the_line() {
        let (host, init) = report_channel().expect("channel");
        let mut init = std::fs::File::from(init);
        init.write_all(b"I ok 2 1500 - x0\n").expect("send");
        init.write_all(b"x").expect("send");
        drop(init);
        assert_eq!(
            read_report(&host, Duration::from_secs(5)),
            HostReport::Malformed
        );

        // 上限を超える余りが続く行（読み手のバッファで切れる長さ）も、行の前半だけで受けない。
        let (host, init) = report_channel().expect("channel");
        let mut init = std::fs::File::from(init);
        init.write_all(b"I ok 2 1500 - x0\n").expect("send");
        init.write_all(&[b'x'; LINE_MAX]).expect("send");
        drop(init);
        assert_eq!(
            read_report(&host, Duration::from_secs(5)),
            HostReport::Malformed
        );

        // 1 行が送信の境目で分かれても、EOF までの全体が 1 行ちょうどなら受ける。
        let (host, init) = report_channel().expect("channel");
        let mut init = std::fs::File::from(init);
        init.write_all(b"I ok 2").expect("send");
        init.write_all(b" 1500 - x0\n").expect("send");
        drop(init);
        assert_eq!(
            read_report(&host, Duration::from_secs(5)).log_line(),
            r#"{"event":"init_reap","outcome":"ok","others":2,"elapsed_us":1500,"errno":null,"main_exit":0,"main_signal":null}"#
        );

        let (host, init) = report_channel().expect("channel");
        let mut init = std::fs::File::from(init);
        init.write_all(b"I ok 2 1500 - x0\n").expect("send");
        let got = read_report(&host, Duration::from_millis(50));
        assert_eq!(got, HostReport::Timeout);
    }

    /// SUP-8（#5516）: ホストの端が閉じていれば、init の送信は待たずに `EPIPE` を返す。
    #[test]
    fn sup8_5516_write_after_host_closed_is_epipe() {
        let (host, init) = report_channel().expect("channel");
        drop(host);
        let got = write_report(init, &failed(ReapFailureKind::NoChild));
        assert_eq!(got, Err(SysError::Os(sys::EPIPE)));
    }
}

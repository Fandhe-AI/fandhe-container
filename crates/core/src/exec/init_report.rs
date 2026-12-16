//! init（PID 1）の回収の要約をホスト側へ渡す 1 行の形式と、その読み書き（SUP-8・REPAIR-4・TASK-165.2）。
//!
//! - init はコンテナの stdout / stderr に書かないので、要約は専用の通り道（[`report_channel`]）へ 1 行だけ送る
//! - 行: `I <outcome> <others> <elapsed_us> <errno|->` と LF。ホストは init の回収の後に期限つきで読む
//! - 信頼境界: init はコンテナの制限下で動くので、読んだ行は untrusted。上限を超える行・知らない形・正準でない
//!   数字は拒否し、届かなかった場合も含めて 1 行の構造化ログに残す（fail-closed）
//! - スタブ（REPAIR-3）: init・launch への配線（端の受け渡しと `close_range` の例外）はまだ無い（#5512 が使う）

use std::os::fd::{AsFd as _, OwnedFd};
use std::time::Duration;

use super::init_reaper::{ReapFailure, ReapFailureKind, Reaped};
use super::launch_status::{PrePivotStatusError, read_line_bounded};
use super::{ExecError, IsolationStage};
use crate::sys::{self, SysError};

/// 1 行の上限（LF を含む）。最長の `I unsupported <u32::MAX> <u64::MAX> <i32::MAX>` と LF でも 58 バイト。
#[cfg_attr(
    not(any(test, feature = "exec-test-support")),
    allow(dead_code, reason = "init と launch への配線は #5512")
)]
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

#[cfg_attr(
    not(any(test, feature = "exec-test-support")),
    allow(dead_code, reason = "init と launch への配線は #5512")
)]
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
}

#[cfg_attr(
    not(any(test, feature = "exec-test-support")),
    allow(dead_code, reason = "init と launch への配線は #5512")
)]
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
        }
    }

    /// 構造化ログの 1 行（JSON。LF なし）。
    pub(crate) fn json(&self) -> String {
        let errno = self
            .errno
            .map_or_else(|| "null".to_owned(), |e| e.to_string());
        format!(
            "{{\"event\":\"init_reap\",\"outcome\":\"{}\",\"others\":{},\"elapsed_us\":{},\"errno\":{errno}}}",
            self.outcome.as_str(),
            self.others,
            self.elapsed_us
        )
    }

    /// pipe へ書く 1 行（LF を含む）。
    fn encode(&self) -> String {
        let errno = self.errno.map_or_else(|| "-".to_owned(), |e| e.to_string());
        format!(
            "I {} {} {} {errno}\n",
            self.outcome.as_str(),
            self.others,
            self.elapsed_us
        )
    }

    /// LF を含む 1 行を復号する。正準形（[`Self::encode`] に戻して同じバイト列）でなければ `None`。
    fn decode(line: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(line).ok()?;
        let mut f = text.strip_suffix('\n')?.split(' ');
        let (Some("I"), Some(outcome), Some(others), Some(elapsed_us), Some(errno), None) =
            (f.next(), f.next(), f.next(), f.next(), f.next(), f.next())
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
        let summary = Self {
            outcome,
            others: others.parse().ok()?,
            elapsed_us: elapsed_us.parse().ok()?,
            errno,
        };
        (summary.encode().as_bytes() == line).then_some(summary)
    }
}

/// 要約の通り道を作る。戻り値は `(ホストの端, init の端)`（`AF_UNIX` の `SOCK_SEQPACKET`。close-on-exec・fd 3 以上）。
///
/// - pipe でなく socket にするのは、init の送信で `SIGPIPE` を出さないため（PID 1 は `SIGPIPE` を既定に戻していることがある）
/// - 前提: ホストは fork の後に init の端を閉じる（持ち続けると、init が送らずに死んでも EOF を観測できない）
#[cfg_attr(
    not(any(test, feature = "exec-test-support")),
    allow(dead_code, reason = "init と launch への配線は #5512")
)]
pub(crate) fn report_channel() -> Result<(std::fs::File, OwnedFd), ExecError> {
    let (host, init) = sys::seccomp_notify::unix_seqpacket_pair().map_err(|e| {
        ExecError::from_sys(
            e,
            IsolationStage::Spawn,
            "create the init report socketpair",
        )
    })?;
    let host = super::process::keep_above_stdio(host)?;
    Ok((
        std::fs::File::from(host),
        super::process::keep_above_stdio(init)?,
    ))
}

/// init 側: 回収の結果の要約を `chan`（[`report_channel`] の init の端）へ 1 行送って閉じる。
///
/// - 待たず（`MSG_DONTWAIT`）、ホストが閉じていても `SIGPIPE` を出さない（`MSG_NOSIGNAL`）
/// - エラー: 送信の失敗。init の終了コードは変えないこと（ホストは届かなかった要約を `report_missing` で記録する）
#[cfg_attr(
    not(any(test, feature = "exec-test-support")),
    allow(dead_code, reason = "init と launch への配線は #5512")
)]
pub(crate) fn write_report(
    chan: OwnedFd,
    result: &Result<Reaped, ReapFailure>,
) -> Result<(), SysError> {
    let line = ReapSummary::of(result).encode();
    match sys::send_nonblocking_unix(chan.as_fd(), line.as_bytes())? {
        n if n == line.len() => Ok(()),
        // `SOCK_SEQPACKET` は 1 回の送信を分割しないので通常は来ない。
        _ => Err(SysError::Os(sys::EAGAIN)),
    }
}

/// ホスト側で init の要約を読んだ結果。`Reported` 以外も記録の対象（fail-closed）。
#[cfg_attr(
    not(any(test, feature = "exec-test-support")),
    allow(dead_code, reason = "init と launch への配線は #5512")
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostReport {
    Reported(ReapSummary),
    /// 何も届かずに init の端が閉じた（init が送る前に死んだ・送れなかった）。
    Missing,
    /// 期限内に行が完成しなかった（REPAIR-5）。
    Timeout,
    /// 形式違反・上限超過・途中で切れた行・行の後ろの余分なバイト。
    Malformed,
    /// poll / read の失敗。
    Io,
}

#[cfg_attr(
    not(any(test, feature = "exec-test-support")),
    allow(dead_code, reason = "init と launch への配線は #5512")
)]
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
            "{{\"event\":\"init_reap\",\"outcome\":\"{outcome}\",\"others\":null,\"elapsed_us\":null,\"errno\":null}}"
        )
    }
}

/// ホスト側: [`report_channel`] のホストの端 `chan` から init の要約を `within` の期限で読む。
///
/// - 前提: init を回収した後に呼ぶ（生きている間は行がまだ無く、`Timeout` になり得る）
/// - 戻り値: 失敗も [`HostReport`] の値で返す。記録は呼び出し側が [`HostReport::log_line`] で残す
#[cfg_attr(
    not(any(test, feature = "exec-test-support")),
    allow(dead_code, reason = "init と launch への配線は #5512")
)]
pub(crate) fn read_report(chan: &std::fs::File, within: Duration) -> HostReport {
    match read_line_bounded::<LINE_MAX>(chan, within) {
        Ok((buf, end)) => buf
            .get(..end)
            .and_then(ReapSummary::decode)
            .map_or(HostReport::Malformed, HostReport::Reported),
        Err(PrePivotStatusError::ClosedBeforeReport) => HostReport::Missing,
        Err(PrePivotStatusError::Timeout) => HostReport::Timeout,
        Err(
            PrePivotStatusError::Truncated
            | PrePivotStatusError::TooLong
            | PrePivotStatusError::Malformed,
        ) => HostReport::Malformed,
        Err(PrePivotStatusError::Io) => HostReport::Io,
    }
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
                "I ok 2 1500 -\n",
            ),
            (failed(ReapFailureKind::Timeout), "I timeout 1 7 -\n"),
            (failed(ReapFailureKind::NoChild), "I no_child 1 7 -\n"),
            (
                failed(ReapFailureKind::Sys(SysError::Os(sys::EINVAL))),
                "I error 1 7 22\n",
            ),
            (
                failed(ReapFailureKind::Sys(SysError::MultiThreaded)),
                "I error 1 7 -\n",
            ),
            (
                failed(ReapFailureKind::Sys(SysError::Unsupported)),
                "I unsupported 1 7 -\n",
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
        }
        .encode();
        assert!(longest.len() <= LINE_MAX, "{longest}");
    }

    /// SUP-8（#5516）: init から来た行は untrusted。知らない形・正準でない数字・余分な語は拒否する。
    #[test]
    fn sup8_5516_decode_rejects_unknown_or_non_canonical() {
        for bad in [
            "",
            "I ok 2 1500 -",
            "I ok 2 1500 -\r\n",
            "I ok 2 1500\n",
            "I ok 2 1500 - x\n",
            "X ok 2 1500 -\n",
            "I OK 2 1500 -\n",
            "I done 2 1500 -\n",
            "I ok 02 1500 -\n",
            "I ok +2 1500 -\n",
            "I ok -1 1500 -\n",
            "I ok 4294967296 1500 -\n",
            "I ok 2 18446744073709551616 -\n",
            "I ok 2  1500 -\n",
            "I ok 2 1500 22\n",
            "I error 1 7 0\n",
            "I error 1 7 -22\n",
            "I error 1 7 +22\n",
            "I error 1 7 022\n",
            "I ok 2 1500 -\n\n",
        ] {
            assert_eq!(ReapSummary::decode(bad.as_bytes()), None, "{bad:?}");
        }
        assert_eq!(ReapSummary::decode(b"I ok 2 \xff -\n"), None);
    }

    /// REPAIR-5（#5516）: 期限内に行が完成しなければ `Timeout`、切れた行・上限超過・2 行目は `Malformed`。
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
            b"I ok 2 1500 -\nI ok 2 1500 -\n",
            &[b'1'; LINE_MAX],
        ];
        for bytes in malformed {
            let (host, mut init) = chan();
            init.write_all(bytes).expect("send");
            drop(init);
            let got = read_report(&host, Duration::from_secs(5));
            assert_eq!(got, HostReport::Malformed, "{bytes:?}");
        }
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

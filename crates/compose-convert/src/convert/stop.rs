//! `stop_grace_period` の期間を TOML の `stop_timeout`（秒の整数）へ変換する（SUP-9・STACK-3・#5899）。
//!
//! 呼び出し元は [`super::convert_service`]。秒の整数で表せない値は丸めず、drop として数える（fail-closed）。

use super::{P_STOP_GRACE_PERIOD, ValueDrops};
use crate::compose_convert::ComposeValue;

/// 猶予の上限（秒）。CLI の `create --stop-timeout` の上限と同じ値（一致は試験で照合する）。
const MAX_SECS: u64 = 24 * 60 * 60 - 120;

/// compose-spec の期間の単位とマイクロ秒での大きさ。大きい順に並べる。
const UNITS: [(&str, u64); 5] = [
    ("h", 3_600_000_000),
    ("m", 60_000_000),
    ("s", 1_000_000),
    ("ms", 1_000),
    ("us", 1),
];

/// `stop_grace_period`（例: `1m30s` は 90）。
///
/// 数値・小数・単位なし・秒ちょうどでない値・[`MAX_SECS`] を超える値は `None` にして drop を記録する。
pub(super) fn convert_stop_grace_period(v: &ComposeValue, drops: &mut ValueDrops) -> Option<u64> {
    let secs = v.as_str().and_then(parse_whole_secs);
    if secs.is_none() {
        drops.note(P_STOP_GRACE_PERIOD);
    }
    secs
}

/// `<整数><単位>` の並びを秒へ直す。単位は大きい順に 1 回ずつだけ受ける。
fn parse_whole_secs(text: &str) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    let mut units = UNITS.iter();
    let mut rest = text;
    let mut total_us = 0u64;
    while !rest.is_empty() {
        let (number, tail) = split_while(rest, |b| b.is_ascii_digit());
        let (unit, next) = split_while(tail, |b| b.is_ascii_alphabetic());
        let (_, unit_us) = units.find(|(name, _)| *name == unit)?;
        let part_us = number.parse::<u64>().ok()?.checked_mul(*unit_us)?;
        total_us = total_us.checked_add(part_us)?;
        rest = next;
    }
    let secs = total_us / 1_000_000;
    (total_us.is_multiple_of(1_000_000) && secs <= MAX_SECS).then_some(secs)
}

/// 先頭から `pred` を満たす ASCII の並びと残りに分ける。
fn split_while(s: &str, pred: fn(u8) -> bool) -> (&str, &str) {
    s.split_at(s.bytes().take_while(|b| pred(*b)).count())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SUP-9・STACK-3・#5899: 秒ちょうどの期間だけを受け、上限 86280 秒ちょうどは通す。
    #[test]
    fn sup9_5899_whole_second_durations() {
        for (text, want) in [
            ("0s", 0),
            ("10s", 10),
            ("1m30s", 90),
            ("1h5m30s", 3930),
            ("1500ms500000us", 2),
            ("23h58m", 86_280),
            ("86280s", 86_280),
        ] {
            assert_eq!(parse_whole_secs(text), Some(want), "{text}");
        }
    }

    /// SUP-9・STACK-3・#5899: 表せない値は丸めずに拒否する。
    #[test]
    fn sup9_5899_unrepresentable_durations() {
        for text in [
            "",
            "10",
            "0",
            "s",
            "1.5s",
            "1500ms",
            "1us",
            "86281s",
            "24h",
            "-1s",
            "+1s",
            " 1s",
            "1s ",
            "1m 30s",
            "30s1m",
            "1s1s",
            "1S",
            "1d",
            "1µs",
            "１s",
            "1m30",
            "18446744073709551616s",
            "18446744073709551615h",
            "18446744073709551615us1us",
        ] {
            assert_eq!(parse_whole_secs(text), None, "{text:?}");
        }
    }

    /// SUP-9・REPAIR-12・#5899: 上限が CLI の `STOP_MAX_TIMEOUT_SECS` と同じ。
    #[test]
    fn sup9_5899_limit_matches_cli() {
        assert_eq!(MAX_SECS, 86_280);
        assert!(
            include_str!("../../../cli/src/commands/args.rs")
                .contains("const STOP_MAX_TIMEOUT_SECS: u64 = 24 * 60 * 60 - 120;")
        );
    }
}

//! `stop_grace_period` の期間を TOML の `stop_timeout`（秒の整数）へ変換する（SUP-9・STACK-3・#5899）。
//!
//! 呼び出し元は [`super::convert_service`]。秒の整数で表せない値は丸めず、drop として数える（fail-closed）。

use fandhe_container_stack::schema::STOP_MAX_TIMEOUT_SECS;

use super::{P_STOP_GRACE_PERIOD, ValueDrops};
use crate::compose_convert::ComposeValue;

/// 受ける期間の単位とマイクロ秒での大きさ。
const UNITS: [(&str, u64); 5] = [
    ("h", 3_600_000_000),
    ("m", 60_000_000),
    ("s", 1_000_000),
    ("ms", 1_000),
    ("us", 1),
];

/// `stop_grace_period`（例: `1m30s` は 90）。
///
/// 数値・小数・単位なし・秒ちょうどでない値・[`STOP_MAX_TIMEOUT_SECS`] を超える値は `None` にして drop を記録する。
pub(super) fn convert_stop_grace_period(v: &ComposeValue, drops: &mut ValueDrops) -> Option<u64> {
    let secs = v.as_str().and_then(parse_whole_secs);
    if secs.is_none() {
        drops.note(P_STOP_GRACE_PERIOD);
    }
    secs
}

/// `<整数><単位>` の並びを秒へ直す。単位の順と繰り返しは問わない（Go の duration の書式と同じ）。
fn parse_whole_secs(text: &str) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    let mut rest = text;
    let mut total_us = 0u64;
    while !rest.is_empty() {
        let (number, tail) = split_while(rest, |b| b.is_ascii_digit());
        let (unit, next) = split_while(tail, |b| b.is_ascii_alphabetic());
        let (_, unit_us) = UNITS.iter().find(|(name, _)| *name == unit)?;
        let part_us = number.parse::<u64>().ok()?.checked_mul(*unit_us)?;
        total_us = total_us.checked_add(part_us)?;
        rest = next;
    }
    let secs = total_us / 1_000_000;
    (total_us.is_multiple_of(1_000_000) && secs <= STOP_MAX_TIMEOUT_SECS).then_some(secs)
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
            ("30s1m", 90),
            ("1s1s", 2),
            ("500ms1m500ms", 61),
            ("120s23h56m", 86_280),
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
            "1us1s",
            "86280s1s",
            "1S",
            "1d",
            "1µs",
            "１s",
            "1m30",
            "18446744073709551616s",
            "18446744073709551615h",
            "18446744073709551615us1us",
            // 各項は桁あふれせず、合計だけがあふれる（折り返すと 0 秒として通ってしまう組）。
            "9223372036854775808us9223372036854775808us",
        ] {
            assert_eq!(parse_whole_secs(text), None, "{text:?}");
        }
    }
}

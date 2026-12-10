//! ExecSync の純部品（出力の上限つきの収集・timeout の正規化・期限の定数。CRI-2・CRI-6・SEC-1・REPAIR-5）。
//!
//! 本体（`exec_sync` RPC）は未実装で、現状は `UNIMPLEMENTED` を返す（REPAIR-3）。
//! 方式と値の根拠は `docs/design/cri-streaming-server.md` の「ExecSync（#4137）」。
//! argv の検査は Exec と共有の [`super::validate_exec_command`] を使う。

use std::time::Duration;

use crate::error::CriError;

/// stdout・stderr それぞれの収集の上限（2 MiB − 4 KiB）。
///
/// 2 本の合計に protobuf の枠を足しても、応答の符号化の上限（4 MiB）に収まる値。
pub const MAX_EXEC_SYNC_OUTPUT_BYTES: usize = 2 * 1024 * 1024 - 4 * 1024;

/// コマンドの期限の上限。要求の 0 と 541 秒以上はこの値に置き換える。
///
/// 起動前の状態読み取り（1 秒）+ [`EXEC_SYNC_LAUNCH_TIMEOUT`] + 本値 + [`EXEC_SYNC_DRAIN_TIMEOUT`] が
/// plugin-cri の gRPC の要求の期限（600 秒）より短くなるように選ぶ。
pub const MAX_EXEC_SYNC_TIMEOUT: Duration = Duration::from_secs(540);

/// helper の起動（`Started` まで）の期限。Exec の `launch_timeout` の既定と同じ。
pub const EXEC_SYNC_LAUNCH_TIMEOUT: Duration = Duration::from_secs(30);

/// コマンドの終了後に残りの出力を読む期限。Exec の `drain_timeout` の既定と同じ。
pub const EXEC_SYNC_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// `ExecSyncRequest.timeout`（秒）をコマンドの期限に直す。
///
/// - 戻り値: 1〜540 はその秒数、0 と 541 以上は [`MAX_EXEC_SYNC_TIMEOUT`]（CRI の 0 = 無期限は採らない）
/// - エラー: 負は `INVALID_ARGUMENT`（固定文）
pub fn normalize_exec_sync_timeout(timeout_secs: i64) -> Result<Duration, CriError> {
    let secs = u64::try_from(timeout_secs)
        .map_err(|_| CriError::invalid_argument("timeout must not be negative"))?;
    if secs == 0 {
        return Ok(MAX_EXEC_SYNC_TIMEOUT);
    }
    Ok(Duration::from_secs(secs).min(MAX_EXEC_SYNC_TIMEOUT))
}

/// 1 本の出力（stdout か stderr）を [`MAX_EXEC_SYNC_OUTPUT_BYTES`] まで集める。
///
/// 上限を超えた分は捨て、エラーにしない。呼び出し側は EOF まで読み続ける
/// （読むのをやめるとコマンドが書き込みで止まるため）。2 本で上限を共有しない。
#[derive(Debug, Default)]
pub struct BoundedOutput {
    buf: Vec<u8>,
    truncated: bool,
}

impl BoundedOutput {
    /// 空の収集を作る。確保は書き込まれた分だけ行う。
    pub fn new() -> Self {
        Self::default()
    }

    /// 読んだ塊を足す。上限を超える部分は捨てて切り詰めの印を立てる。
    pub fn push(&mut self, chunk: &[u8]) {
        let room = MAX_EXEC_SYNC_OUTPUT_BYTES.saturating_sub(self.buf.len());
        let (kept, dropped) = chunk.split_at(chunk.len().min(room));
        self.buf.extend_from_slice(kept);
        if !dropped.is_empty() {
            self.truncated = true;
        }
    }

    /// 上限を超えて捨てた分があったか。
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// 集めた内容と切り詰めの有無を返す。
    pub fn into_parts(self) -> (Vec<u8>, bool) {
        (self.buf, self.truncated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::CriErrorCode;
    use crate::streaming::exec::ExecStreamConfig;

    const MAX: usize = MAX_EXEC_SYNC_OUTPUT_BYTES;

    /// CRI-6・SEC-1・#5360: 上限の値は 2 MiB − 4 KiB。
    #[test]
    fn cri6_5360_output_limit_value() {
        assert_eq!(MAX_EXEC_SYNC_OUTPUT_BYTES, 2_093_056);
    }

    /// CRI-6・SEC-1・#5360: 空の出力は空で、切り詰めなし。
    #[test]
    fn cri6_5360_empty_output() {
        let mut out = BoundedOutput::new();
        out.push(&[]);
        assert!(!out.truncated());
        assert_eq!(out.into_parts(), (Vec::new(), false));
    }

    /// CRI-6・SEC-1・#5360: 上限ちょうどは全部残り、切り詰めなし（塊の境目に依らない）。
    #[test]
    fn cri6_5360_exactly_at_limit_is_kept() {
        let mut out = BoundedOutput::new();
        out.push(&vec![b'a'; MAX - 1]);
        out.push(b"b");
        let (buf, truncated) = out.into_parts();
        assert!(!truncated);
        assert_eq!(buf.len(), MAX);
        assert_eq!(buf.last(), Some(&b'b'));
    }

    /// CRI-6・SEC-1・#5360: 1 バイト超は先頭の上限分を残して切り詰め、その後の塊も捨て続ける。
    #[test]
    fn cri6_5360_one_byte_over_is_truncated() {
        let mut out = BoundedOutput::new();
        out.push(&vec![b'a'; MAX - 2]);
        out.push(b"bcd");
        assert!(out.truncated());
        out.push(b"later");
        let (buf, truncated) = out.into_parts();
        assert!(truncated);
        assert_eq!(buf.len(), MAX);
        assert_eq!(&buf[MAX - 3..], b"abc");
    }

    /// CRI-6・SEC-1・#5360: 2 本は上限を共有せず、片方だけの超過はもう片方に影響しない。
    #[test]
    fn cri6_5360_streams_are_bounded_independently() {
        let mut stdout = BoundedOutput::new();
        let mut stderr = BoundedOutput::new();
        stdout.push(&vec![b'o'; MAX + 1]);
        stderr.push(b"err");
        let (o, o_trunc) = stdout.into_parts();
        let (e, e_trunc) = stderr.into_parts();
        assert_eq!((o.len(), o_trunc), (MAX, true));
        assert_eq!((e, e_trunc), (b"err".to_vec(), false));
    }

    /// CRI-6・REPAIR-5・#5360: timeout の正規化の境界。
    #[test]
    fn cri6_5360_timeout_normalization() {
        let e = normalize_exec_sync_timeout(-1).expect_err("negative");
        assert_eq!(e.code(), CriErrorCode::InvalidArgument);
        assert_eq!(e.message(), "timeout must not be negative");
        assert!(normalize_exec_sync_timeout(i64::MIN).is_err());
        let cases = [
            (0, 540),
            (1, 1),
            (540, 540),
            (541, 540),
            (i64::from(u32::MAX), 540),
            (i64::MAX, 540),
        ];
        for (input, want) in cases {
            assert_eq!(
                normalize_exec_sync_timeout(input).expect("ok"),
                Duration::from_secs(want),
                "input={input}"
            );
        }
    }

    /// CRI-6・REPAIR-5・#5360: 期限の定数の値と、Exec の既定との一致。
    #[test]
    fn cri6_5360_deadline_constants() {
        assert_eq!(MAX_EXEC_SYNC_TIMEOUT, Duration::from_secs(540));
        assert_eq!(EXEC_SYNC_LAUNCH_TIMEOUT, Duration::from_secs(30));
        assert_eq!(EXEC_SYNC_DRAIN_TIMEOUT, Duration::from_secs(5));
        let exec = ExecStreamConfig::default();
        assert_eq!(EXEC_SYNC_LAUNCH_TIMEOUT, exec.launch_timeout);
        assert_eq!(EXEC_SYNC_DRAIN_TIMEOUT, exec.limits.drain_timeout);
    }
}

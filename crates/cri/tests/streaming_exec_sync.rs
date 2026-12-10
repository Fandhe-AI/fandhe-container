//! ExecSync の純部品の結合試験（CRI-6・SEC-1・REPAIR-5・#5360）。
//!
//! crate の公開 API（`streaming::exec_sync`）だけを使い、stdout・stderr の独立した上限、
//! 切り詰めの通知、`ExecSyncRequest.timeout` の正規化の境界を具体値で照合する。
//! RPC 本体（#5361）の結線後の通し確認は含めない。

use std::time::Duration;

use fandhe_container_cri::error::CriErrorCode;
use fandhe_container_cri::streaming::exec_sync::{
    BoundedOutput, MAX_EXEC_SYNC_OUTPUT_BYTES, MAX_EXEC_SYNC_TIMEOUT, normalize_exec_sync_timeout,
};

const MAX: usize = MAX_EXEC_SYNC_OUTPUT_BYTES;

/// 読み取りの塊（64 KiB）に分けて足す。実際の読み取りと同じく塊の境目で上限をまたぐ。
fn push_in_chunks(out: &mut BoundedOutput, total: usize, byte: u8) {
    let chunk = vec![byte; 64 * 1024];
    let mut left = total;
    while left > 0 {
        let n = left.min(chunk.len());
        out.push(&chunk[..n]);
        left -= n;
    }
}

/// CRI-6・SEC-1・#5360: stdout だけが上限を超えたとき、stdout は先頭 2 MiB − 4 KiB で切られて
/// 通知が立ち、stderr は全部残り通知が立たない。
#[test]
fn cri6_5360_stdout_over_limit_does_not_affect_stderr() {
    let mut stdout = BoundedOutput::new();
    let mut stderr = BoundedOutput::new();
    push_in_chunks(&mut stdout, MAX + 10, b'o');
    stderr.push(b"warning: x\n");

    assert!(stdout.truncated());
    assert!(!stderr.truncated());
    let (o, o_trunc) = stdout.into_parts();
    let (e, e_trunc) = stderr.into_parts();
    assert_eq!((o.len(), o_trunc), (2_093_056, true));
    assert!(o.iter().all(|&b| b == b'o'));
    assert_eq!((e, e_trunc), (b"warning: x\n".to_vec(), false));
}

/// CRI-6・SEC-1・#5360: 2 本とも上限を超えたとき、それぞれが自分の上限まで残る（合計で共有しない）。
#[test]
fn cri6_5360_both_streams_truncated_independently() {
    let mut stdout = BoundedOutput::new();
    let mut stderr = BoundedOutput::new();
    push_in_chunks(&mut stdout, MAX + 1, b'o');
    push_in_chunks(&mut stderr, 3 * MAX, b'e');

    let (o, o_trunc) = stdout.into_parts();
    let (e, e_trunc) = stderr.into_parts();
    assert_eq!((o.len(), o_trunc), (2_093_056, true));
    assert_eq!((e.len(), e_trunc), (2_093_056, true));
    assert!(e.iter().all(|&b| b == b'e'));
}

/// CRI-6・SEC-1・#5360: 上限ちょうどは切り詰めの通知なし、1 バイト超で通知あり。
#[test]
fn cri6_5360_truncation_notice_boundary() {
    let mut at = BoundedOutput::new();
    push_in_chunks(&mut at, MAX, b'a');
    let (buf, truncated) = at.into_parts();
    assert_eq!((buf.len(), truncated), (2_093_056, false));

    let mut over = BoundedOutput::new();
    push_in_chunks(&mut over, MAX, b'a');
    over.push(b"z");
    let (buf, truncated) = over.into_parts();
    assert_eq!((buf.len(), truncated), (2_093_056, true));
    assert_eq!(buf.last(), Some(&b'a'));
}

/// CRI-6・REPAIR-5・#5360: timeout の境界（0・540・541 は 540 秒、1 は 1 秒、負は INVALID_ARGUMENT）。
#[test]
fn cri6_5360_timeout_boundaries() {
    assert_eq!(MAX_EXEC_SYNC_TIMEOUT, Duration::from_secs(540));
    for (input, want) in [(0, 540), (1, 1), (539, 539), (540, 540), (541, 540)] {
        assert_eq!(
            normalize_exec_sync_timeout(input).expect("non-negative is accepted"),
            Duration::from_secs(want),
            "input={input}"
        );
    }
    for input in [-1, i64::MIN] {
        let e = normalize_exec_sync_timeout(input).expect_err("negative is rejected");
        assert_eq!(e.code(), CriErrorCode::InvalidArgument, "input={input}");
        assert_eq!(e.message(), "timeout must not be negative", "input={input}");
    }
}

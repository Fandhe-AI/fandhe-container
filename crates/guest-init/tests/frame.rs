//! 中継フレームの公開 API（`write_frame`・`read_frame`）を通した結合試験（MAC-4・REPAIR-2・#2273）。
//! バイト列は具体値で固定し、CRC-32C の値も手で書く（実装の関数で期待値を作らない）。

use std::io;

use fandhe_container_guest_init::frame::{
    ExitStatus, Frame, MAX_ARGS, MAX_PAYLOAD, ReadError, RejectReason, read_frame, write_frame,
};

fn enc(f: &Frame) -> Vec<u8> {
    let mut v = Vec::new();
    write_frame(&mut v, f).expect("write_frame");
    v
}

fn reject_of(b: &[u8]) -> RejectReason {
    match read_frame(&mut &b[..]) {
        Err(ReadError::Invalid(r)) => r,
        other => panic!("{other:?}"),
    }
}

fn max_payload() -> usize {
    usize::try_from(MAX_PAYLOAD).unwrap()
}

/// MAC-4・REPAIR-2: 符号化のバイト列が具体値（CRC-32C を含む）に一致し、復号で元に戻る。
#[test]
fn mac4_2273_encode_decode_fixed_bytes() {
    let cases: [(Frame, &[u8]); 4] = [
        (
            Frame::Exit(ExitStatus::Code(42)),
            &[1, 18, 2, 0, 0, 0, 0, 42, 190, 106, 154, 25],
        ),
        (
            Frame::Stdin(b"hi".to_vec()),
            &[1, 2, 2, 0, 0, 0, b'h', b'i', 238, 152, 98, 202],
        ),
        (
            Frame::Args {
                deadline_ms: 10_000,
                argv: vec![b"run".to_vec()],
            },
            &[
                1, 1, 11, 0, 0, 0, 16, 39, 0, 0, 3, 0, 0, 0, b'r', b'u', b'n', 18, 206, 159, 91,
            ],
        ),
        (Frame::StdinEof, &[1, 3, 0, 0, 0, 0, 103, 167, 41, 240]),
    ];
    for (f, bytes) in cases {
        assert_eq!(enc(&f), bytes, "{f:?}");
        assert_eq!(read_frame(&mut &bytes[..]).unwrap(), f);
    }
    // 続けて書いた 2 枚を順に読み、3 枚目は正常な終わり。
    let mut stream = enc(&Frame::Stdout(b"o".to_vec()));
    stream.extend(enc(&Frame::Exit(ExitStatus::Signal(9))));
    let mut r = &stream[..];
    assert_eq!(read_frame(&mut r).unwrap(), Frame::Stdout(b"o".to_vec()));
    assert_eq!(
        read_frame(&mut r).unwrap(),
        Frame::Exit(ExitStatus::Signal(9))
    );
    assert!(matches!(read_frame(&mut r), Err(ReadError::Closed)));
}

/// REPAIR-2: 長さ超え・チェックサム不一致・途中切れを、決まった理由で断る。
#[test]
fn repair2_2273_rejects_invalid_input() {
    let good: &[u8] = &[1, 2, 2, 0, 0, 0, b'h', b'i', 238, 152, 98, 202];
    // 長さ超え: ヘッダの len が MAX_PAYLOAD + 1（= 65537）。ペイロードが無くても長さで断る。
    assert_eq!(reject_of(&[1, 2, 1, 0, 1, 0]), RejectReason::TooLong);
    // チェックサム不一致: ペイロードの 1 バイト目（'h'）とトレーラの 1 バイト目を変える。
    let mut bad = good.to_vec();
    bad[6] = b'H';
    assert_eq!(reject_of(&bad), RejectReason::Checksum);
    let mut bad = good.to_vec();
    bad[8] = 0;
    assert_eq!(reject_of(&bad), RejectReason::Checksum);
    // 途中切れ: ヘッダ・ペイロード・トレーラの途中。
    for cut in [1, 5, 7, 11] {
        assert_eq!(
            reject_of(&good[..cut]),
            RejectReason::Truncated,
            "cut={cut}"
        );
    }
}

/// REPAIR-2: 送る側は上限外を、符号化後の長さで先に断り、何も書かない。境界ちょうどは書ける。
#[test]
fn repair2_2273_writer_rejects_before_encoding() {
    let max = max_payload();
    // 引数 1 個の符号化後の長さ = 期限 4 + 4 + 要素長。ちょうど MAX_PAYLOAD は書け、1 バイト超えは断る。
    let args = |argv: Vec<Vec<u8>>| Frame::Args {
        deadline_ms: 1,
        argv,
    };
    let at_limit = args(vec![vec![b'a'; max - 8]]);
    assert_eq!(enc(&at_limit).len(), 6 + max + 4);
    let over = [
        args(vec![vec![b'a'; max - 7]]),
        // 2 個目の要素（長さ 0）で合計が 4 バイト超える。
        args(vec![vec![b'a'; max - 8], Vec::new()]),
        args(vec![Vec::new(); MAX_ARGS + 1]),
        Frame::Stdout(vec![1; max + 1]),
        Frame::Stdin(Vec::new()),
    ];
    for f in over {
        let mut out = Vec::new();
        let e = write_frame(&mut out, &f).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        assert!(out.is_empty());
    }
}

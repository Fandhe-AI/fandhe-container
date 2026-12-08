//! ホスト ↔ ゲスト内 CLI の中継フレーム（vsock 上。MAC-4・REPAIR-2・TASK-191・#2273）。
//!
//! 形式（すべて LE）: `version: u8 | kind: u8 | len: u32 | payload (len B) | crc32c: u32`。
//! チェックサムは先頭 6 バイトとペイロードに対する CRC-32C。長さは [`MAX_PAYLOAD`] を超えると確保の前に断る。
//! 1 回の中継: ホストが [`Frame::Args`] → [`Frame::Stdin`]* → [`Frame::StdinEof`] を送り、ゲストが
//! [`Frame::Stdout`]・[`Frame::Stderr`] を流して最後に [`Frame::Exit`] か [`Frame::Reject`] を 1 つ返す。
//! ホスト側（plugin-macos。#2281）も本モジュールを使う（std のみで静的なゲストバイナリと共有できる）。

use std::io::{self, Read, Write};

/// 形式の版。
pub const VERSION: u8 = 1;
/// ペイロードの上限（64 KiB）。stdio はこれ以下の断片に分けて送る。
pub const MAX_PAYLOAD: u32 = 64 * 1024;
/// 引数の件数の上限（`argv[0]` を含めない。CLI の引数だけ）。
pub const MAX_ARGS: usize = 256;
/// 中継 1 回の期限の上限（24 時間。ミリ秒）。0 とこれを超える値は形の誤りとして断る。
pub const MAX_DEADLINE_MS: u32 = 24 * 60 * 60 * 1000;
const HEADER_LEN: usize = 6;

/// 1 枚のフレーム。値の上限は [`write_frame`] と [`read_frame`] が検査する。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// ホスト → ゲスト: 中継 1 回の期限と CLI の引数。
    ///
    /// - `deadline_ms`: 接続を受けてから最後のフレームまでの期限（1〜[`MAX_DEADLINE_MS`]）。ホストがサブコマンドに合わせて決める
    /// - `argv`: CLI の引数（`argv[0]` は含めない。各要素は NUL を含まない）
    /// - 形式: `deadline_ms: u32` の後に、要素ごとに `len: u32 | バイト列`
    Args {
        deadline_ms: u32,
        argv: Vec<Vec<u8>>,
    },
    /// ホスト → ゲスト: 標準入力の断片（1 バイト以上）。
    Stdin(Vec<u8>),
    /// ホスト → ゲスト: 標準入力の終わり。
    StdinEof,
    /// ゲスト → ホスト: 標準出力の断片（1 バイト以上）。
    Stdout(Vec<u8>),
    /// ゲスト → ホスト: 標準エラー出力の断片（1 バイト以上）。
    Stderr(Vec<u8>),
    /// ゲスト → ホスト: CLI の終了。
    Exit(ExitStatus),
    /// ゲスト → ホスト: 中継を断った理由（固定の語彙）。
    Reject(RejectReason),
}

/// CLI の終了状態。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitStatus {
    /// `exit` による終了（終了コード）。
    Code(u8),
    /// シグナルによる終了（シグナル番号）。
    Signal(u8),
}

/// 中継を断った理由。ホストへは番号、hvc0 の記録へは [`RejectReason::as_str`] の固定文言で出す。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    /// フレームが途中で切れた。
    Truncated,
    /// 長さが上限を超えた。
    TooLong,
    /// チェックサムが一致しない。
    Checksum,
    /// 版・種別・ペイロードの形が契約に合わない。
    Malformed,
    /// 種別は正しいが、順序が契約に合わない（例: 最初が `Args` でない）。
    Unexpected,
    /// 期限までに届かなかった・CLI が期限までに終わらなかった。
    Timeout,
    /// CLI を起動できなかった。
    Spawn,
}

impl RejectReason {
    const ALL: [Self; 7] = [
        Self::Truncated,
        Self::TooLong,
        Self::Checksum,
        Self::Malformed,
        Self::Unexpected,
        Self::Timeout,
        Self::Spawn,
    ];

    /// 記録に使う固定文言。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Truncated => "frame-truncated",
            Self::TooLong => "frame-too-long",
            Self::Checksum => "frame-checksum",
            Self::Malformed => "frame-malformed",
            Self::Unexpected => "frame-unexpected",
            Self::Timeout => "timeout",
            Self::Spawn => "spawn",
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Truncated => 1,
            Self::TooLong => 2,
            Self::Checksum => 3,
            Self::Malformed => 4,
            Self::Unexpected => 5,
            Self::Timeout => 6,
            Self::Spawn => 7,
        }
    }

    fn from_code(c: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.code() == c)
    }
}

/// [`read_frame`] の失敗。
#[derive(Debug)]
pub enum ReadError {
    /// 1 バイトも読む前に相手が閉じた（正常な終わり）。
    Closed,
    /// フレームが不正（中継せずに断る）。
    Invalid(RejectReason),
    /// 読み取りの失敗（期限切れの `WouldBlock`・`TimedOut` を含む）。
    Io(io::Error),
}

mod kind {
    pub const ARGS: u8 = 1;
    pub const STDIN: u8 = 2;
    pub const STDIN_EOF: u8 = 3;
    pub const STDOUT: u8 = 16;
    pub const STDERR: u8 = 17;
    pub const EXIT: u8 = 18;
    pub const REJECT: u8 = 19;
}

/// 1 枚を書く。上限（[`MAX_PAYLOAD`]・[`MAX_ARGS`]）・空の断片・NUL を含む引数は書かずに `InvalidInput`。
///
/// 上限の検査は、符号化後の長さを checked 演算で先に求めて行い、確保・コピーはその後に 1 回だけ行う。
pub fn write_frame<W: Write>(w: &mut W, frame: &Frame) -> io::Result<()> {
    let (k, len) = layout(frame).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let len32 = u32::try_from(len).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut buf = Vec::with_capacity(HEADER_LEN + len + 4);
    buf.push(VERSION);
    buf.push(k);
    buf.extend_from_slice(&len32.to_le_bytes());
    match frame {
        Frame::Args { deadline_ms, argv } => {
            buf.extend_from_slice(&deadline_ms.to_le_bytes());
            for a in argv {
                // layout で合計が MAX_PAYLOAD 以下と確かめたので u32 に収まる。
                let n = u32::try_from(a.len())
                    .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
                buf.extend_from_slice(&n.to_le_bytes());
                buf.extend_from_slice(a);
            }
        }
        Frame::Stdin(b) | Frame::Stdout(b) | Frame::Stderr(b) => buf.extend_from_slice(b),
        Frame::StdinEof => {}
        Frame::Exit(ExitStatus::Code(c)) => buf.extend_from_slice(&[0, *c]),
        Frame::Exit(ExitStatus::Signal(s)) => buf.extend_from_slice(&[1, *s]),
        Frame::Reject(r) => buf.push(r.code()),
    }
    let crc = crc32c(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    w.write_all(&buf)
}

/// 種別と符号化後のペイロード長。契約外（上限超え・空の断片・NUL を含む引数・範囲外の期限）は `None`。何も確保しない。
fn layout(frame: &Frame) -> Option<(u8, usize)> {
    let max = usize::try_from(MAX_PAYLOAD).ok()?;
    let chunk = |b: &[u8]| (!b.is_empty() && b.len() <= max).then_some(b.len());
    let (k, len) = match frame {
        Frame::Args { deadline_ms, argv } => {
            if argv.len() > MAX_ARGS || !deadline_in_range(*deadline_ms) {
                return None;
            }
            let mut total = 4usize;
            for a in argv {
                // 各断片の長さを足す前に確かめ、超えたらその場で断る（NUL の走査もしない）。
                total = total.checked_add(4)?.checked_add(a.len())?;
                if total > max || a.contains(&0) {
                    return None;
                }
            }
            (kind::ARGS, total)
        }
        Frame::Stdin(b) => (kind::STDIN, chunk(b)?),
        Frame::Stdout(b) => (kind::STDOUT, chunk(b)?),
        Frame::Stderr(b) => (kind::STDERR, chunk(b)?),
        Frame::StdinEof => (kind::STDIN_EOF, 0),
        Frame::Exit(_) => (kind::EXIT, 2),
        Frame::Reject(_) => (kind::REJECT, 1),
    };
    Some((k, len))
}

/// 1 枚を読む。長さは確保の前に検査し、チェックサムが合うまでペイロードを解釈しない。
pub fn read_frame<R: Read>(r: &mut R) -> Result<Frame, ReadError> {
    let mut header = [0u8; HEADER_LEN];
    let (b0, rest) = header
        .split_first_mut()
        .ok_or(ReadError::Invalid(RejectReason::Malformed))?;
    let first = loop {
        match r.read(std::slice::from_mut(b0)) {
            Ok(n) => break n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(ReadError::Io(e)),
        }
    };
    if first == 0 {
        return Err(ReadError::Closed);
    }
    fill(r, rest)?;
    let [version, k, l0, l1, l2, l3] = header;
    let len = u32::from_le_bytes([l0, l1, l2, l3]);
    if len > MAX_PAYLOAD {
        return Err(ReadError::Invalid(RejectReason::TooLong));
    }
    // len <= 64 KiB なので usize へ必ず収まる。
    let mut body = vec![0u8; usize::try_from(len).unwrap_or(0).saturating_add(4)];
    fill(r, &mut body)?;
    let (payload, trailer) = body.split_at(body.len().saturating_sub(4));
    let expected = <[u8; 4]>::try_from(trailer).ok().map(u32::from_le_bytes);
    let mut crc = Crc32c::new();
    crc.update(&header);
    crc.update(payload);
    if expected != Some(crc.finalize()) {
        return Err(ReadError::Invalid(RejectReason::Checksum));
    }
    if version != VERSION {
        return Err(ReadError::Invalid(RejectReason::Malformed));
    }
    decode(k, payload).ok_or(ReadError::Invalid(RejectReason::Malformed))
}

/// `buf` を満たす。途中の EOF は [`RejectReason::Truncated`]。
fn fill<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<(), ReadError> {
    r.read_exact(buf).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => ReadError::Invalid(RejectReason::Truncated),
        _ => ReadError::Io(e),
    })
}

fn decode(k: u8, p: &[u8]) -> Option<Frame> {
    let chunk = || (!p.is_empty()).then(|| p.to_vec());
    match k {
        kind::ARGS => decode_args(p),
        kind::STDIN => chunk().map(Frame::Stdin),
        kind::STDOUT => chunk().map(Frame::Stdout),
        kind::STDERR => chunk().map(Frame::Stderr),
        kind::STDIN_EOF => p.is_empty().then_some(Frame::StdinEof),
        kind::EXIT => match p {
            [0, c] => Some(Frame::Exit(ExitStatus::Code(*c))),
            [1, s] => Some(Frame::Exit(ExitStatus::Signal(*s))),
            _ => None,
        },
        kind::REJECT => match p {
            [c] => RejectReason::from_code(*c).map(Frame::Reject),
            _ => None,
        },
        _ => None,
    }
}

fn deadline_in_range(ms: u32) -> bool {
    (1..=MAX_DEADLINE_MS).contains(&ms)
}

fn decode_args(p: &[u8]) -> Option<Frame> {
    let (d, mut p) = p.split_first_chunk::<4>()?;
    let deadline_ms = u32::from_le_bytes(*d);
    if !deadline_in_range(deadline_ms) {
        return None;
    }
    let mut args = Vec::new();
    while !p.is_empty() {
        if args.len() >= MAX_ARGS {
            return None;
        }
        let (n, rest) = p.split_first_chunk::<4>()?;
        let n = usize::try_from(u32::from_le_bytes(*n)).ok()?;
        let (a, rest) = rest.split_at_checked(n)?;
        if a.contains(&0) {
            return None;
        }
        args.push(a.to_vec());
        p = rest;
    }
    Some(Frame::Args {
        deadline_ms,
        argv: args,
    })
}

/// CRC-32C（Castagnoli。反射多項式 `0x82F63B78`）。値は crates/io の実装と同じ（本 crate は他 crate に依存しない）。
/// 受信バイトで表を引かないよう、表を使わずビット単位で計算する。
// ponytail: 1 バイトあたりの演算が表引きの 8 倍。中継の律速になったら表を get() で引く形へ。
struct Crc32c(u32);

impl Crc32c {
    fn new() -> Self {
        Self(0xFFFF_FFFF)
    }
    fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u32::from(b);
            for _ in 0..8 {
                self.0 = if self.0 & 1 != 0 {
                    (self.0 >> 1) ^ 0x82F6_3B78
                } else {
                    self.0 >> 1
                };
            }
        }
    }
    fn finalize(self) -> u32 {
        self.0 ^ 0xFFFF_FFFF
    }
}

fn crc32c(bytes: &[u8]) -> u32 {
    let mut c = Crc32c::new();
    c.update(bytes);
    c.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(f: &Frame) -> Vec<u8> {
        let mut v = Vec::new();
        write_frame(&mut v, f).unwrap();
        v
    }

    fn dec(b: &[u8]) -> Result<Frame, ReadError> {
        read_frame(&mut &b[..])
    }

    fn reject_of(b: &[u8]) -> RejectReason {
        match dec(b) {
            Err(ReadError::Invalid(r)) => r,
            other => panic!("{other:?}"),
        }
    }

    /// REPAIR-2: crates/io と同じ CRC-32C の標準値。
    #[test]
    fn repair2_2273_crc32c_check_values() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0);
        assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
    }

    /// MAC-4: 全種別が往復し、バイト列が具体値で固定される。
    #[test]
    fn mac4_2273_round_trip_and_layout() {
        let args = Frame::Args {
            deadline_ms: 300_000,
            argv: vec![b"run".to_vec(), b"a b;$(x)".to_vec(), Vec::new()],
        };
        let frames = [
            args.clone(),
            Frame::Args {
                deadline_ms: MAX_DEADLINE_MS,
                argv: Vec::new(),
            },
            Frame::Stdin(b"in".to_vec()),
            Frame::StdinEof,
            Frame::Stdout(vec![0xff, 0]),
            Frame::Stderr(b"e".to_vec()),
            Frame::Exit(ExitStatus::Code(42)),
            Frame::Exit(ExitStatus::Signal(9)),
        ]
        .into_iter()
        .chain(RejectReason::ALL.map(Frame::Reject));
        for f in frames {
            assert_eq!(dec(&enc(&f)).unwrap(), f);
        }
        let b = enc(&Frame::Exit(ExitStatus::Code(42)));
        let crc = crc32c(&[1, 18, 2, 0, 0, 0, 0, 42]).to_le_bytes();
        assert_eq!(b, [&[1, 18, 2, 0, 0, 0, 0, 42][..], &crc].concat());
        let b = enc(&args);
        assert_eq!(&b[..6], &[1, 1, 27, 0, 0, 0]);
        assert_eq!(&b[6..10], &300_000u32.to_le_bytes());
        assert_eq!(&b[10..17], &[3, 0, 0, 0, b'r', b'u', b'n']);
    }

    /// REPAIR-2: 長さ超え・チェックサム不一致・途中切れ・版や種別の不正を、中身を解釈せずに断る。
    #[test]
    fn repair2_2273_invalid_frames_are_rejected() {
        let good = enc(&Frame::Stdin(b"hello".to_vec()));
        // 長さ超え（ペイロードを読む前に断る。ヘッダだけで判定）。
        let mut long = good[..6].to_vec();
        long[2..6].copy_from_slice(&(MAX_PAYLOAD + 1).to_le_bytes());
        assert_eq!(reject_of(&long), RejectReason::TooLong);
        // 1 ビットの破損はどこでも断る（長さの破損は途中切れ・長さ超えにもなる）。
        for i in 1..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x01;
            let r = reject_of(&bad);
            assert!(
                matches!(
                    r,
                    RejectReason::Checksum | RejectReason::Truncated | RejectReason::TooLong
                ),
                "byte {i}: {r:?}"
            );
        }
        let mut bad = good.clone();
        bad[7] ^= 0x01;
        assert_eq!(reject_of(&bad), RejectReason::Checksum);
        // 途中切れ（ヘッダの途中・ペイロードの途中・トレーラの途中）。
        for cut in [3, 8, good.len() - 1] {
            assert_eq!(reject_of(&good[..cut]), RejectReason::Truncated, "{cut}");
        }
        // 1 バイトも無ければ正常な終わり。
        assert!(matches!(dec(&[]), Err(ReadError::Closed)));
    }

    /// REPAIR-2: チェックサムが合っても、版・種別・ペイロードの形が契約外なら断る。
    #[test]
    fn repair2_2273_well_formed_checksum_but_bad_contents() {
        let raw = |v: u8, k: u8, p: &[u8]| {
            let mut b = vec![v, k];
            b.extend_from_slice(&u32::try_from(p.len()).unwrap().to_le_bytes());
            b.extend_from_slice(p);
            let c = crc32c(&b);
            b.extend_from_slice(&c.to_le_bytes());
            b
        };
        // 期限 1 の後に空の引数が MAX_ARGS + 1 個。
        let mut too_many_args = 1u32.to_le_bytes().to_vec();
        too_many_args.extend([0, 0, 0, 0].repeat(MAX_ARGS + 1));
        for b in [
            raw(2, kind::STDIN, b"x"),
            raw(1, 99, b""),
            raw(1, kind::STDIN, b""),
            raw(1, kind::STDIN_EOF, b"x"),
            raw(1, kind::EXIT, &[2, 0]),
            raw(1, kind::REJECT, &[0]),
            raw(1, kind::ARGS, &[1, 0, 0, 0, 5, 0, 0, 0, b'a']),
            raw(1, kind::ARGS, &[1, 0, 0, 0, 1, 0, 0, 0, 0]),
            raw(1, kind::ARGS, &[1, 0, 0, 0, 1, 0, 0]),
            raw(1, kind::ARGS, &too_many_args),
            // 期限が無い・0・24 時間を 1 ミリ秒超える。
            raw(1, kind::ARGS, &[1, 0, 0]),
            raw(1, kind::ARGS, &[0, 0, 0, 0]),
            raw(1, kind::ARGS, &(MAX_DEADLINE_MS + 1).to_le_bytes()),
        ] {
            assert_eq!(reject_of(&b), RejectReason::Malformed, "{b:?}");
        }
        let mut p = 1u32.to_le_bytes().to_vec();
        p.extend([0, 0, 0, 0].repeat(MAX_ARGS));
        assert_eq!(
            dec(&raw(1, kind::ARGS, &p)).unwrap(),
            Frame::Args {
                deadline_ms: 1,
                argv: vec![Vec::new(); MAX_ARGS]
            }
        );
    }

    /// REPAIR-2: 送る側も上限外・空の断片・NUL を含む引数を書かない。
    #[test]
    fn repair2_2273_writer_refuses_out_of_contract_values() {
        let too_big = vec![1u8; usize::try_from(MAX_PAYLOAD).unwrap() + 1];
        for f in [
            Frame::Stdout(too_big),
            Frame::Stdin(Vec::new()),
            Frame::Stderr(Vec::new()),
            Frame::Args {
                deadline_ms: 1,
                argv: vec![b"a\0b".to_vec()],
            },
            Frame::Args {
                deadline_ms: 1,
                argv: vec![Vec::new(); MAX_ARGS + 1],
            },
            Frame::Args {
                deadline_ms: 0,
                argv: Vec::new(),
            },
            Frame::Args {
                deadline_ms: MAX_DEADLINE_MS + 1,
                argv: Vec::new(),
            },
        ] {
            let mut out = Vec::new();
            let e = write_frame(&mut out, &f).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
            assert!(out.is_empty());
        }
        let max = vec![7u8; usize::try_from(MAX_PAYLOAD).unwrap()];
        assert_eq!(
            dec(&enc(&Frame::Stdout(max.clone()))).unwrap(),
            Frame::Stdout(max)
        );
    }
}

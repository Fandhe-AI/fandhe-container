//! stderr が pipe のとき、待たずに 1 回だけ書く（スレッドを作れないときの縮退出力。REPAIR-5・ERR-1・#4929）。

use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::{AsFd, AsRawFd as _};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};

use crate::FALLBACK_MAX;

/// 出典: Linux `include/uapi/asm-generic/fcntl.h`（x86_64・aarch64 で同じ値）。
const O_NONBLOCK: i32 = 0o4000;

/// [`write`] の結果。
#[must_use]
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeWrite {
    /// `bytes` を全部書いた。
    Written,
    /// 書けなかった（pipe 以外・満杯・開き直しの失敗・[`FALLBACK_MAX`] 超え）。
    NotWritten,
}

/// stderr が pipe なら `bytes` を 1 回で書く。
///
/// [`FALLBACK_MAX`]（`PIPE_BUF`）を超える `bytes` は途中で切れ得るため、書かずに [`PipeWrite::NotWritten`] を返す。
pub fn write(bytes: &[u8]) -> PipeWrite {
    write_to(io::stderr(), bytes)
}

fn write_to(fd: impl AsFd, bytes: &[u8]) -> PipeWrite {
    if bytes.len() > FALLBACK_MAX {
        return PipeWrite::NotWritten;
    }
    match reopen(fd).and_then(|mut pipe| pipe.write(bytes).ok()) {
        Some(n) if n == bytes.len() => PipeWrite::Written,
        _ => PipeWrite::NotWritten,
    }
}

/// pipe の書き込み端を `O_NONBLOCK` の別の記述として開き直す。
///
/// 元の記述は他プロセスと共有しているため、フラグを変えない。pipe 以外は開かない（端末・socket を開くと別の
/// 副作用や失敗になる）。開いた後も、同じ pipe であることを (dev, ino) で確かめる。
fn reopen(fd: impl AsFd) -> Option<File> {
    let original = File::from(fd.as_fd().try_clone_to_owned().ok()?);
    let before = original.metadata().ok()?;
    if !before.file_type().is_fifo() {
        return None;
    }
    let reopened = File::options()
        .write(true)
        .custom_flags(O_NONBLOCK)
        .open(format!("/proc/self/fd/{}", original.as_raw_fd()))
        .ok()?;
    let after = reopened.metadata().ok()?;
    (after.file_type().is_fifo() && (after.dev(), after.ino()) == (before.dev(), before.ino()))
        .then_some(reopened)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;

    const _: () = assert!(O_NONBLOCK == libc::O_NONBLOCK);

    /// REPAIR-5: 空きのある pipe には全部書き、満杯なら 1 バイトも書かずに戻る。
    #[test]
    fn repair5_4929_writes_whole_line_or_nothing() {
        let (mut reader, writer) = io::pipe().expect("pipe");
        assert_eq!(write_to(&writer, b"line\n"), PipeWrite::Written);
        let mut got = [0u8; 5];
        reader.read_exact(&mut got).expect("read");
        assert_eq!(&got, b"line\n");

        let block = [b'x'; 4096];
        let mut filled = 0;
        while write_to(&writer, &block) == PipeWrite::Written {
            filled += block.len();
        }
        assert_eq!(write_to(&writer, b"line\n"), PipeWrite::NotWritten);
        drop(writer);
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).expect("drain");
        assert_eq!(rest, vec![b'x'; filled]);
    }

    /// ERR-1・REPAIR-5: 途中で切れ得る長さは、空の pipe にも 1 バイトも書かない。
    #[test]
    fn err1_4929_refuses_more_than_one_atomic_write() {
        let (mut reader, writer) = io::pipe().expect("pipe");
        assert_eq!(
            write_to(&writer, &[b'x'; FALLBACK_MAX + 1]),
            PipeWrite::NotWritten
        );
        assert_eq!(write_to(&writer, &[b'y'; FALLBACK_MAX]), PipeWrite::Written);
        drop(writer);
        let mut got = Vec::new();
        reader.read_to_end(&mut got).expect("drain");
        assert_eq!(got, vec![b'y'; FALLBACK_MAX]);
    }

    /// REPAIR-5: pipe 以外（通常ファイル・socket）には書かない。
    #[test]
    fn repair5_4929_leaves_non_pipes_alone() {
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        assert_eq!(write_to(&socket, b"line\n"), PipeWrite::NotWritten);
        assert_eq!(
            write_to(File::open("/dev/null").expect("open"), b"line\n"),
            PipeWrite::NotWritten
        );
        let own = File::open(std::env::current_exe().expect("exe")).expect("open self");
        assert_eq!(write_to(own, b"line\n"), PipeWrite::NotWritten);
    }
}

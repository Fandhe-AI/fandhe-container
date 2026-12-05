//! CRI ログの行の終端の結合試験（CRI-2・SUP-7・REPAIR-12・#4946）。
//!
//! 公開 API だけで `LogCapture` → 試験用の sink → `CriFileSink` を通し、捨てた行が空の `F` で閉じること・
//! 行頭の時刻が捕捉時刻であること・`P` のまま残った行が同じ sink の次の捕捉の行頭で閉じることを具体値で見る。

#![cfg(unix)]

use std::io::Cursor;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fandhe_container_core::traits::{ContainerLogPath, TraitError};
use fandhe_container_supervisor::logs::cri::{CRI_TIMESTAMP_LEN, CriFileSink, format_timestamp};
use fandhe_container_supervisor::logs::{
    LinePart, LogCapture, LogSink, MAX_LINE_BYTES, OutputStreams, PartEnd, ReaderBudget, StreamKind,
};

const K: usize = MAX_LINE_BYTES;

struct TempRoot(PathBuf);

impl TempRoot {
    /// 0750 で排他的に作る（CRI ログの親ディレクトリ検査を通すため group 書き込みなし）。
    fn new(tag: &str) -> Self {
        use std::os::unix::fs::DirBuilderExt as _;
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p =
            std::env::temp_dir().join(format!("fc-crilineend-{tag}-{}-{n}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o750)
            .create(&p)
            .expect("mkdir");
        Self(std::fs::canonicalize(&p).expect("canon"))
    }

    fn log(&self) -> ContainerLogPath {
        let p = self.0.join("0.log");
        ContainerLogPath::new(p.to_str().expect("utf-8 path")).expect("log path")
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 試験用の sink: 先頭断片を超えた行は、2 つ目の断片を内容なしの `Dropped` に変えて渡し、行の残りを終端まで捨てる。
struct DropOverlong {
    inner: Arc<CriFileSink>,
    dropping: Mutex<bool>,
    /// `Dropped` として渡した断片の `at`。
    dropped_at: Mutex<Vec<SystemTime>>,
}

impl LogSink for DropOverlong {
    fn append(&self, stream: StreamKind, line: &[u8]) -> Result<(), TraitError> {
        self.inner.append(stream, line)
    }

    fn append_part(
        &self,
        stream: StreamKind,
        bytes: &[u8],
        part: LinePart<'_>,
    ) -> Result<(), TraitError> {
        let mut dropping = self.dropping.lock().unwrap();
        let line_ends = !matches!(part.end, PartEnd::Continued);
        if *dropping {
            *dropping = !line_ends;
            return Ok(());
        }
        if part.index == 0 {
            return self.inner.append_part(stream, bytes, part);
        }
        let mut dropped = part;
        dropped.end = PartEnd::Dropped;
        self.dropped_at.lock().unwrap().push(part.at);
        *dropping = !line_ends;
        self.inner.append_part(stream, &[], dropped)
    }

    fn flush(&self) -> Result<(), TraitError> {
        self.inner.flush()
    }
}

/// `input` を stdout として捕捉し、終わるまで待つ。
fn capture(input: Vec<u8>, sink: Arc<dyn LogSink>) {
    let cap = LogCapture::start(
        OutputStreams::new(
            &ReaderBudget::with_max_limit(),
            Some(Box::new(Cursor::new(input))),
            None,
        ),
        sink,
    )
    .expect("start");
    cap.drain(Duration::from_secs(10)).expect("drain");
}

/// kubelet の規則（`P` は内容だけ、`F` は内容 + LF）で stdout を連結する。戻り値は (時刻の列, タグ列, 連結)。
fn restore(file: &[u8]) -> (Vec<Vec<u8>>, String, Vec<u8>) {
    let (mut times, mut tags, mut out) = (Vec::new(), String::new(), Vec::new());
    for rec in file.split(|b| *b == b'\n').filter(|r| !r.is_empty()) {
        let (ts, rest) = rec.split_at(CRI_TIMESTAMP_LEN);
        let rest = rest.strip_prefix(b" stdout ").expect("stdout record");
        let (tag, content) = rest.split_at(2);
        times.push(ts.to_vec());
        match tag {
            b"P " => tags.push('P'),
            b"F " => tags.push('F'),
            _ => panic!("unknown tag"),
        }
        out.extend_from_slice(content);
        if tag == b"F " {
            out.push(b'\n');
        }
    }
    (times, tags, out)
}

fn body(n: usize) -> Vec<u8> {
    (0..n).map(|i| b'a' + (i % 23) as u8).collect()
}

fn ts(at: SystemTime) -> Vec<u8> {
    format_timestamp(at.duration_since(UNIX_EPOCH).expect("after epoch")).to_vec()
}

/// CRI-2・SUP-7: 行の途中で捨てた行は空の `F` で閉じ、次の行は別の行として戻る。時刻は捕捉の時刻。
#[test]
fn cri2_sup7_4946_dropped_line_is_closed_with_empty_f() {
    let root = TempRoot::new("dropped");
    let path = root.log();
    let cri = Arc::new(CriFileSink::open(&path).expect("open"));
    let sink = Arc::new(DropOverlong {
        inner: cri.clone(),
        dropping: Mutex::new(false),
        dropped_at: Mutex::new(Vec::new()),
    });
    let mut input = body(2 * K + 10);
    input.extend_from_slice(b"\nok\n");
    let before = ts(SystemTime::now());
    capture(input, sink.clone());
    let after = ts(SystemTime::now());
    cri.flush().expect("flush");

    let (times, tags, out) = restore(&std::fs::read(path.as_str()).expect("read"));
    assert_eq!(tags, "PPPPFF");
    let mut want = body(K);
    want.extend_from_slice(b"\nok\n");
    assert_eq!(out, want);
    let dropped_at = sink.dropped_at.lock().unwrap().clone();
    assert_eq!(dropped_at.len(), 1);
    assert_eq!(times[4], ts(dropped_at[0]));
    assert!(times.iter().all(|t| before <= *t && *t <= after));
}

/// CRI-2・SUP-7: EOF で `P` のまま残った行は、同じ sink の次の捕捉（restart の後）の行頭で空の `F` で閉じる。
#[test]
fn cri2_sup7_4946_open_line_is_closed_by_next_capture() {
    let root = TempRoot::new("restart");
    let path = root.log();
    let cri = Arc::new(CriFileSink::open(&path).expect("open"));
    capture(b"tail".to_vec(), cri.clone());
    capture(b"next\n".to_vec(), cri.clone());
    cri.flush().expect("flush");

    let (_, tags, out) = restore(&std::fs::read(path.as_str()).expect("read"));
    assert_eq!(tags, "PFF");
    assert_eq!(out, b"tail\nnext\n".to_vec());
}

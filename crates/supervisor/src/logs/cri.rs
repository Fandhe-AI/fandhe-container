//! CRI ログ形式の書き出し（kubelet・crictl が読む `log_directory/log_path`。CRI-2・SUP-4・TASK-114）。
//!
//! 役割: 捕捉したコンテナの stdout / stderr の行を、CRI のログ形式 `<RFC3339Nano> <stdout|stderr> <F|P> <内容>\n` で
//! 1 ファイルへ追記する [`LogSink`]（[`CriFileSink`]）と、`@container-logs` への書き出し（[`super::RotatingFileSink`]）と
//! 同時に書く [`TeeLogSink`]。呼び出し元は supervisor bin の `start_entry` の `open_log_sink`（`--cri-log-path` 指定時）。
//! `fandhe logs` と delete のログ削除は `@container-logs` だけを対象にし、kubelet が所有する CRI ログは削除しない
//! （kubelet が pod のログディレクトリごと消す）。
//!
//! # 形式
//! - タイムスタンプは UTC の RFC3339 でナノ秒を固定 9 桁（kubelet の `parseCRILog` が読める形。[`format_timestamp`]）。
//! - 1 行は [`CRI_LOG_CHUNK_BYTES`] ごとに分け、最後の断片を `F`（full）、それより前を `P`（partial）
//!   にする（`encode_records`）。
//! - 捕捉側の断片（[`LogSink::append_part`]）は containerd v2.1.0 の `redirectLogs` に合わせて書く（`encode_part_records`）。
//!   [`super::MAX_LINE_BYTES`] を超える行も欠落せず、kubelet 規則（`P` は内容だけ・`F` は内容 + LF）で連結すると元の
//!   バイト列に戻る。LF の無い EOF の末尾は `P`、読み取りエラーで終わった未完了の末尾は書かない。
//!   総量の上限に達すると `F` の無い `P` で終わりうる。
//!
//! # 安全性
//! - 最終要素は `O_NOFOLLOW`・`O_NONBLOCK`（FIFO で止まらない）・`O_NOCTTY` で開いて通常ファイルを確かめ、
//!   親ディレクトリの祖先を検査する（`open_log_file`・`open_verified_dir`。`log_directory` は作らず、直下の `containerName/`
//!   だけ 1 階層 0o750 で作る。umask で更に落ちるのは意図した挙動。`open_log_file` の「mode と umask」）。
//!   Linux は祖先を fd で辿るので、検査と open の間の差し替えを受けない。Linux 以外の unix は差し替え（TOCTOU）が残る既知の制限で、`rotating` と同じ（core に fd 相対 open が公開されていない。#1470）。
//! - 特権ランチャー経由（ambient capability あり）では開かない（[`deny_elevated_capabilities`]）。`CAP_DAC_OVERRIDE` を持ったまま
//!   利用者の指定したパスを開くと DAC を越えて任意のファイルへ追記できてしまうため。
//! - エラー文言は固定の英語で、パス・errno・行の内容を含めない（ERR-1）。
//! - 自前のローテーションはしない（kubelet が rename して `ReopenContainerLog` を呼ぶ。開き直しは [`LogSink::reopen`]・
//!   制御チャネルの kind 10。#4652）。代わりに CRI ログ 1 本の総量に上限を設ける（[`CRI_LOG_MAX_BYTES`]。
//!   既存サイズも数える）。超えると書き出しを止め（`ResourceExhausted`）、[`TeeLogSink`] が構造化ログで通知する。
//!   `@container-logs` は続く。
//! - 書き手は 1 ファイルにつき 1 つ（上限を書き手ごとに数えるため）。排他ロック（`flock(2)`）を sink
//!   の生存中保持し、別の supervisor が同じパスを開くと `FailedPrecondition` で start を拒否する（kubelet は
//!   `<containerName>/<restartCount>.log` を使い回さないため正規の経路では起きない）。ロックは協調的で、
//!   ロックを取らない別プロセスの追記は防げない（kubelet 以外が書かない前提）。

#[cfg(unix)]
use std::io::Write as _;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fandhe_container_core::traits::{ErrorCode, TraitError};

use super::{
    LinePart, LogSink, MAX_LINE_BYTES, PartEnd, QueuedLogSink, ReopenGate, RetiredWriter,
    SinkOutcome, StreamKind,
};

/// 1 レコードに載せる内容の最大バイト数（containerd の `max_container_log_line_size` の既定値）。
pub const CRI_LOG_CHUNK_BYTES: usize = 16 * 1024;

// 捕捉側の断片（`MAX_LINE_BYTES`）の境界と CRI のチャンクの境界を揃えるため（CRI-2）。
const _: () =
    assert!(CRI_LOG_CHUNK_BYTES > 0 && MAX_LINE_BYTES.is_multiple_of(CRI_LOG_CHUNK_BYTES));

/// タイムスタンプ（`2016-10-06T00:17:09.669794202Z`）のバイト数。
pub const CRI_TIMESTAMP_LEN: usize = 30;

/// 書き込みバッファ（固定。`RotatingFileSink` と同じ 8 KiB）。
#[cfg(unix)]
const WRITE_BUFFER_BYTES: usize = 8 * 1024;

/// CRI ログファイル 1 本の総量の上限（50 MiB。kubelet の `containerLogMaxSize` 10 MiB × `containerLogMaxFiles` 5 に合わせる）。
/// 超えた時点で CRI ログへの書き出しを止める（`ResourceExhausted`。`@container-logs` 側の `RotatingFileSink` は影響を受けない）。
/// `ReopenContainerLog`（[`LogSink::reopen`]）で新しいファイルを開き直すと、大きさを数え直して再開する（#4652）。
/// 再起動をまたぐ追記も既存のサイズから数える。
pub const CRI_LOG_MAX_BYTES: u64 = 50 * 1024 * 1024;

/// 9999-12-31T23:59:59 のエポック秒（4 桁の年に収めるための上限）。
const MAX_EPOCH_SECS: u64 = 253_402_300_799;

fn invalid(msg: &'static str) -> TraitError {
    TraitError::new(ErrorCode::InvalidArgument, msg)
}

fn internal(msg: &'static str) -> TraitError {
    TraitError::new(ErrorCode::Internal, msg)
}

/// エポックからの経過時間を RFC3339 の UTC（ナノ秒 9 桁固定）に整形する（純関数）。
///
/// 外部クレートを使わず日付を計算する。9999 年を超える時刻は 9999-12-31T23:59:59.999999999 に丸める。
pub fn format_timestamp(since_epoch: Duration) -> [u8; CRI_TIMESTAMP_LEN] {
    let secs = since_epoch.as_secs().min(MAX_EPOCH_SECS);
    let nanos = if since_epoch.as_secs() > MAX_EPOCH_SECS {
        999_999_999
    } else {
        since_epoch.subsec_nanos()
    };
    // 範囲は MAX_EPOCH_SECS 以下で i64 に収まる。
    let secs = i64::try_from(secs).unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant の civil_from_days（グレゴリオ暦。1970-01-01 起点の日数から年月日）。
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let (hour, minute, second) = (rem / 3_600, rem % 3_600 / 60, rem % 60);

    let mut out = [b'0'; CRI_TIMESTAMP_LEN];
    put_digits(&mut out, 0, 4, year);
    out[4] = b'-';
    put_digits(&mut out, 5, 2, month);
    out[7] = b'-';
    put_digits(&mut out, 8, 2, day);
    out[10] = b'T';
    put_digits(&mut out, 11, 2, hour);
    out[13] = b':';
    put_digits(&mut out, 14, 2, minute);
    out[16] = b':';
    put_digits(&mut out, 17, 2, second);
    out[19] = b'.';
    put_digits(&mut out, 20, 9, i64::from(nanos));
    out[29] = b'Z';
    out
}

/// `value` を `width` 桁のゼロ詰め 10 進で `buf[start..]` へ書く（`value` は非負で桁に収まる前提。収まらなければ下位桁）。
fn put_digits(buf: &mut [u8], start: usize, width: usize, mut value: i64) {
    for i in (0..width).rev() {
        if let Some(slot) = buf.get_mut(start + i) {
            // value.rem_euclid(10) は 0..=9 で u8 に収まる。
            *slot = b'0' + u8::try_from(value.rem_euclid(10)).unwrap_or(0);
        }
        value = value.div_euclid(10);
    }
}

/// `at` の [`format_timestamp`]。エポックより前なら 1970-01-01 に丸める（ログを止めない）。
fn timestamp_of(at: SystemTime) -> [u8; CRI_TIMESTAMP_LEN] {
    format_timestamp(at.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO))
}

/// [`CriFileSink`] の `open_lines` の添字。
fn stream_slot(stream: StreamKind) -> usize {
    match stream {
        StreamKind::Stdout => 0,
        StreamKind::Stderr => 1,
    }
}

/// 1 レコード（`<ts> <stream> <tag> <chunk>\n`）を `out` へ追記する。
fn push_record(
    stream: StreamKind,
    tag: u8,
    chunk: &[u8],
    timestamp: &[u8; CRI_TIMESTAMP_LEN],
    out: &mut Vec<u8>,
) {
    out.extend_from_slice(timestamp);
    out.push(b' ');
    out.extend_from_slice(stream.as_str().as_bytes());
    out.push(b' ');
    out.push(tag);
    out.push(b' ');
    out.extend_from_slice(chunk);
    out.push(b'\n');
}

/// 1 行（LF 抜き）を CRI のレコード列へ符号化して `out` へ追記する（純関数）。
///
/// [`CRI_LOG_CHUNK_BYTES`] ごとに分け、最後の断片だけ `F`、それより前は `P`。空行は内容なしの `F` 1 件。
/// 呼び出し側が LF を含む行を弾いておくこと（[`CriFileSink`] の `append` が拒否する）。
pub fn encode_records(
    stream: StreamKind,
    line: &[u8],
    timestamp: &[u8; CRI_TIMESTAMP_LEN],
    out: &mut Vec<u8>,
) {
    encode_part_records(stream, line, PartEnd::Lf, timestamp, out);
}

/// 捕捉側の 1 断片（[`LogSink::append_part`] の `bytes`。LF 抜き）を CRI のレコード列へ符号化して `out` へ追記する
/// （純関数。containerd v2.1.0 の `redirectLogs` と同じ規則。CRI-2・SUP-7）。
///
/// [`CRI_LOG_CHUNK_BYTES`] ごとに分け、`end` が `Lf`・`Dropped` のときだけ最後のチャンクを `F`、それ以外
/// （[`PartEnd::Continued`]・[`PartEnd::Eof`]・将来の変種）は全チャンクを `P` にする。空の `bytes` は `Lf`・`Dropped`
/// なら内容なしの `F` 1 件（空行・捨てた行の終端）、それ以外は何も書かない（空の `P` は雑音になるため）。
/// 呼び出し側が LF を含む入力を弾いておくこと（[`CriFileSink`] の `append_part` が拒否する）。
pub fn encode_part_records(
    stream: StreamKind,
    bytes: &[u8],
    end: PartEnd,
    timestamp: &[u8; CRI_TIMESTAMP_LEN],
    out: &mut Vec<u8>,
) {
    // `PartEnd` は non_exhaustive: 未知の変種は行の終端と見なさず `P`（続きがあるものとして扱う）にする。
    let last_tag = match end {
        PartEnd::Lf | PartEnd::Dropped => b'F',
        _ => b'P',
    };
    if bytes.is_empty() {
        if last_tag == b'F' {
            push_record(stream, b'F', bytes, timestamp, out);
        }
        return;
    }
    let mut chunks = bytes.chunks(CRI_LOG_CHUNK_BYTES).peekable();
    while let Some(chunk) = chunks.next() {
        let tag = if chunks.peek().is_some() {
            b'P'
        } else {
            last_tag
        };
        push_record(stream, tag, chunk, timestamp, out);
    }
}

/// `/proc/self/status` の内容から、effective / permitted の capability が空であることを確かめる（純関数）。
///
/// 特権ランチャー経由の supervisor は `CAP_DAC_OVERRIDE` 等を ambient で持つため、利用者の指定したパスをその権限で開くと
/// DAC を越えて任意のファイルへ追記できる（権限昇格）。`CapEff` と `CapPrm` のどちらかが 0 でなければ、読めない・壊れている
/// 場合も含めて `Unimplemented` で拒否する（fail-closed。permitted を見るのは effective へ上げてから開く経路も塞ぐため）。
/// ランチャー経由での CRI ログは後続 issue で扱う。
pub fn deny_elevated_capabilities(status: &str) -> Result<(), TraitError> {
    let denied = || {
        TraitError::new(
            ErrorCode::Unimplemented,
            "cri log path is not supported with elevated capabilities",
        )
    };
    let field = |name: &str| -> Option<u64> {
        let value = status
            .lines()
            .find_map(|l| l.strip_prefix(name))?
            .strip_prefix(':')?
            .trim();
        if value.is_empty() || value.len() > 16 {
            return None;
        }
        u64::from_str_radix(value, 16).ok()
    };
    match (field("CapEff"), field("CapPrm")) {
        (Some(0), Some(0)) => Ok(()),
        _ => Err(denied()),
    }
}

/// CRI 形式でファイルへ追記する [`LogSink`]（unix のみ開ける）。
///
/// supervisor プロセスにつき 1 つで、再起動をまたいで使い回す（開き直さない）。書き込みは固定 8 KiB の `BufWriter` 越しで、
/// `flush` で書き出す。書き込みに失敗したら失敗状態に固定し、以後の `append` は `Err` を返す（再書き込みで重複を作らない）。
pub struct CriFileSink {
    inner: Mutex<Inner>,
    /// ストリームごとに、最後に書いたレコードが `P` か（閉じていない行がある。添字は [`stream_slot`]）。
    /// 書き込みの間も保持する。ロックの順は `open_lines` → `inner`。
    open_lines: Mutex<[bool; 2]>,
    /// `inner` の失敗コードの写し（`inner` の下で更新する）。書き手が FS の中で `inner` を持ったままでも
    /// [`LogSink::failure_code`] が待たずに読めるようにする。
    failure: Mutex<Option<ErrorCode>>,
    /// 開いたパス（`reopen` が同じパスを開き直す。`ReopenContainerLog`。CRI-2・#4652）。
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    path: std::path::PathBuf,
    /// 総量の上限（`reopen` が新しいファイルの残りを数え直す）。
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    max_bytes: u64,
    /// 失敗状態へ入った回数（入るたびに構造化ログ 1 行を出す。試験で 1 回だけ出ることを照合する）。
    #[cfg_attr(not(all(test, unix)), allow(dead_code))]
    notices: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    faults: Faults,
}

/// 試験用の故障注入の呼び出し（引数はパス）。
#[cfg(test)]
type Hook = Mutex<Option<Box<dyn Fn(&std::path::Path) + Send>>>;

/// 試験用の故障注入（`cfg(test)` のみ）。
#[cfg(test)]
#[derive(Default)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct Faults {
    /// 真なら次の書き込みを失敗させる。
    write: std::sync::atomic::AtomicBool,
    /// 真なら同じ inode の開き直しの flush を失敗させる。
    flush: std::sync::atomic::AtomicBool,
    /// 真なら次の [`LogSink::flush`] を、書き出さずに失敗させる。
    sink_flush: std::sync::atomic::AtomicBool,
    /// 開けなかった後・新しいファイルを `O_TMPFILE` で作る直前に呼ぶ（引数は対象のパス）。
    before_create: Hook,
    /// 確定の前の照合（親と名前）の直前に呼ぶ（待ちうる処理の後。内部ロックは持たない）。
    before_commit: Hook,
    /// `O_TMPFILE` の経路で、名前を付ける直前（ロック・旧 writer の flush の後。内部ロックは持たない）に呼ぶ。
    before_publish: Hook,
    /// 真なら `O_TMPFILE` の作成を `EOPNOTSUPP` で失敗させる（`O_TMPFILE` に対応しない FS の試験用）。
    no_tmpfile: std::sync::atomic::AtomicBool,
    /// 真なら公開の `RENAME_NOREPLACE` を `EINVAL` で失敗させる（`RENAME_NOREPLACE` に対応しない FS の試験用）。
    no_rename_noreplace: std::sync::atomic::AtomicBool,
    /// 確定の前の照合（[`CriFileSink::verify_and_lock`]）の各回で、照合の直後・内部ロックの取得の前に呼ぶ。
    after_verify: Hook,
    /// `O_TMPFILE` の経路で、退避名への `linkat` の直後（`RENAME_NOREPLACE` で元の名前へ移す前）に呼ぶ。
    after_stage: Hook,
}

enum Inner {
    #[cfg(unix)]
    Active {
        writer: std::io::BufWriter<std::fs::File>,
        /// 上限までに書ける残りバイト数（ファイルの既存サイズを引いた値から始める）。
        remaining: u64,
        /// writer のファイルの (dev, ino)（開いたときに読んだ値。`reopen` が内部ロックの下で I/O をせずに同じ inode かを比べる）。
        #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
        id: FileId,
    },
    /// 失敗状態に固定された（最初のエラーコードは `failure` に持つ。`reopen` が解除する）。
    // 非 unix では `open` が常に失敗し、この状態を作る経路が無い。
    #[cfg_attr(not(unix), allow(dead_code))]
    Failed,
}

/// ファイルの同一性（`st_dev`, `st_ino`）。
#[cfg(unix)]
type FileId = (u64, u64);

/// 親ディレクトリを検査して実体パスを返す。親が無いときは、検査を通った祖先（kubelet が作る `log_directory`）の直下に限り
/// 1 階層だけ 0o750 で作る（CRI 標準の `<containerName>/<N>.log`。kubelet v1.38.0 は `containerName/` も先に作るが、CRI は
/// 呼び出し側に求めていないため。containerd も無ければ作る。umask は [`open_log_file`]）。
/// 作る前に祖先を `check_dir` で検査し、作った後も `check_dir` で再検査する。`mkdir` は最終要素の symlink を辿らない（既存なら `AlreadyExists` で、その場合も再検査で symlink を拒否する）。2 階層以上欠けていれば作らない。
/// Linux は使わない（[`open_log_file`] が祖先を fd で検査してからその fd の直下に作る）。
#[cfg(all(unix, not(target_os = "linux")))]
fn ensure_parent_dir(
    parent: &std::path::Path,
    unopenable: impl Fn() -> TraitError,
) -> Result<std::path::PathBuf, TraitError> {
    use std::os::unix::fs::DirBuilderExt as _;

    match super::rotating::check_dir(parent) {
        Ok(dir) => return Ok(dir),
        Err(e) => {
            if std::fs::symlink_metadata(parent).is_ok() {
                return Err(e);
            }
        }
    }
    // 親が存在しない: その親（祖先）が検査を通ることを確かめてから 1 階層だけ作る。
    let Some(grand) = parent.parent() else {
        return Err(unopenable());
    };
    super::rotating::check_dir(grand)?;
    match std::fs::DirBuilder::new().mode(0o750).create(parent) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(unopenable()),
    }
    super::rotating::check_dir(parent)
}

/// 排他ロック（`flock(2)`。open file description 単位）を試みる。`WouldBlock` なら短い猶予の中で数回やり直し、
/// それでも取れなければ `WouldBlock` を返す（`fandhe-container-platform-macos` の `console_log` と同じ方式。MAC-1）。
///
/// 猶予の理由: fd を `close` しても、他スレッドの `fork` が複製した fd が子の `exec` で閉じられるまで description が
/// 生き続け、直前に同じプロセスが解放したロックが一瞬「使用中」に見える（supervisor はコンテナのプロセスを起動する）。
/// 実際に書き手が生きていれば猶予を超えて保持し続けるため、二重の書き手を拒否する fail-closed の挙動は変わらない
/// （拒否が最大 [`LOCK_GRACE`] 遅れるだけ。REPAIR-5）。`until` があれば、猶予をそこで打ち切る（開き直しの要求の期限）。
#[cfg(unix)]
fn try_lock_with_grace(
    file: &std::fs::File,
    until: Option<Instant>,
) -> Result<(), std::fs::TryLockError> {
    let grace = std::time::Instant::now() + LOCK_GRACE;
    let deadline = until.map_or(grace, |u| u.min(grace));
    loop {
        match file.try_lock() {
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(LOCK_RETRY_INTERVAL);
            }
            other => return other,
        }
    }
}

/// [`try_lock_with_grace`] が `WouldBlock` を再試行する合計時間（fork と exec の間の窓を覆う長さ）。
#[cfg(unix)]
const LOCK_GRACE: Duration = Duration::from_millis(250);

/// [`try_lock_with_grace`] の再試行間隔。
#[cfg(unix)]
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(5);

/// 開けないときの固定のエラー（パス・errno を含めない。ERR-1）。
#[cfg(unix)]
fn unopenable() -> TraitError {
    TraitError::new(
        ErrorCode::FailedPrecondition,
        "cri log file cannot be opened",
    )
}

/// CRI ログを開く共通のオプション（追記・0o640・`O_NOFOLLOW`・`O_NONBLOCK`・`O_NOCTTY`）。Linux は `sys::open_log_at` を使う。
#[cfg(all(unix, not(target_os = "linux")))]
fn log_open_options(create: bool) -> std::fs::OpenOptions {
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut opts = std::fs::OpenOptions::new();
    opts.append(true).create(create).mode(0o640).custom_flags(
        super::rotating::O_NOFOLLOW
            | crate::container_options::env::O_NONBLOCK
            | crate::container_options::env::O_NOCTTY,
    );
    opts
}

/// CRI ログのファイルを、親の検査・`O_NOFOLLOW` つきで追記で開く（無ければ作る。ロックは取らない）。
/// 親ディレクトリは検査済みの祖先の直下に作る（`open` 専用。`reopen` はこの関数を使わない。CRI-2・#4652）。
/// 開けなければ `FailedPrecondition`。
///
/// Linux では、親を作った後に開き直しと同じ検査（`open_verified_dir`。元のパスを `O_NOFOLLOW` で辿り、祖先の所有者と
/// 書き込み権を見る）を通し、その fd の直下でファイルを開く（名前を再解決しない）。開き直しで必ず拒否されるパス（祖先に
/// symlink がある・祖先を他者が書き換えられる）を最初の open でも拒否し、起動はできるのに回転だけが常に失敗する構成を
/// 作らない（#4652 の破壊的変更。docs/design/cri-config-acceptance.md）。親が無いときは、祖先を同じ検査で fd として開いてから、
/// その fd の直下に `mkdirat` で 1 階層だけ 0o750 で作る（検査を通らない祖先の下には何も作らない）。
///
/// # mode と umask（#5615）
/// 新しく作る親は 0o750、ログは 0o640（開き直しで作るログも同じ）で、どの OS でも supervisor の umask で更に落ちる。これは
/// 意図した挙動で、作った後に `fchmod` で固定しない。ログはホスト側の置き場にあり、運用者が umask で絞った権限を製品が
/// 広げない方を選ぶ（コンテナの中から見える mode を umask に依らず固定する #5611・#5613 とは違う）。
///
/// - umask 0077 なら 0700 / 0600 になり、所有者と root のほかは読めない。同じグループに読ませるなら、supervisor が
///   引き継ぐ umask を 0022 か 0027 にする
/// - 既にある親・ログは、mode を変えずに使う
/// - CRI（cri-api v1.38.0 の `api.proto`）は mode を定めていない。containerd v2.4.3 は 0755 / 0640 で作り、umask に従う。
///   CRI-O v1.37.5 は自身の umask を起動時に 0022 へ固定する（本実装はそろえない。上の理由）
#[cfg(unix)]
fn open_log_file(path: &std::path::Path) -> Result<std::fs::File, TraitError> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(invalid("cri log path has no file name"));
    };
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsFd as _;
        let dir = match open_verified_dir(parent) {
            Ok(dir) => dir,
            Err(e) if std::fs::symlink_metadata(parent).is_ok() => return Err(e),
            Err(_) => {
                let (Some(grand), Some(last)) = (parent.parent(), parent.file_name()) else {
                    return Err(unopenable());
                };
                let gdir = open_verified_dir(grand)?;
                match crate::sys::mkdir_at(gdir.as_fd(), last, 0o750) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(_) => return Err(unopenable()),
                }
                open_verified_dir(parent)?
            }
        };
        // 作る瞬間に他者が先に作る競合は、既存として 1 回だけやり直す（開き直しと同じ）。
        for _ in 0..2 {
            match crate::sys::open_log_at(dir.as_fd(), name, false) {
                Ok(file) => return Ok(file),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(unopenable()),
            }
            match crate::sys::open_log_at(dir.as_fd(), name, true) {
                Ok(file) => return Ok(file),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(unopenable()),
            }
        }
        Err(unopenable())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let dir = ensure_parent_dir(parent, unopenable)?;
        log_open_options(true)
            .open(dir.join(name))
            .map_err(|_| unopenable())
    }
}

/// `reopen` 用に、親ディレクトリを検査して fd で開く（以後の open・作成・削除はこの fd の直下だけで行い、パスを再解決しない。
/// CRI-2・SEC-1・#4652）。パスの検査（[`super::rotating::check_dir`]。絶対・`..` なし）を通した元のパスを要素から組み直し、
/// `/` から 1 要素ずつ `openat(O_DIRECTORY | O_NOFOLLOW)` で辿り、開いた各祖先の fd を `fstat` で確かめる（[`ancestor_ok`]。
/// 所有者が root か自分で、other が書き込めるなら sticky、group 書き込み可は root 所有か sticky）。最後の fd はディレクトリで、所有者が root か自分で、group / other が
/// 書き込めないこと。`check_dir` の実体パス（`canonicalize` の結果）は辿らない: 検査と `canonicalize` の間に祖先を symlink へ
/// 差し替えられると、実体パスには差し替えた要素が現れず、fd の走査で検出できないため。元のパスの要素を `O_NOFOLLOW` で
/// 辿るので、symlink の要素（root 所有のものも）は `ELOOP`・`ENOTDIR` で拒否する（最初の open も同じ検査を通す。
/// [`open_log_file`]）。走査の fd は `O_PATH` で開くため、祖先に読み取り権限は要らない（検索権限だけの `0711` の祖先も辿れる）。祖先を名前で引き直さないため、検査と open の間に祖先を差し替えられても、差し替えた祖先は検査を通らない。
#[cfg(target_os = "linux")]
fn open_verified_dir(parent: &std::path::Path) -> Result<std::fs::File, TraitError> {
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::MetadataExt as _;

    // パスの検査の失敗は `check_dir` のエラーのまま返す（最初の open が拒否する配置のエラーコードを変えない。
    // 開き直しの経路は呼び出し側で `FailedPrecondition` に揃える）。
    super::rotating::check_dir(parent)?;
    let euid = crate::control::listener::effective_uid().map_err(|_| unopenable())?;
    let mut dir = crate::sys::open_root_dir_path().map_err(|_| unopenable())?;
    for comp in parent.components() {
        let std::path::Component::Normal(name) = comp else {
            continue;
        };
        let anc = dir.metadata().map_err(|_| unopenable())?;
        if !ancestor_ok(anc.uid(), anc.mode(), euid) {
            return Err(unopenable());
        }
        dir = crate::sys::open_dir_at(dir.as_fd(), name).map_err(|_| unopenable())?;
    }
    // 最後のディレクトリにも所有者を要求する（sticky の祖先の直下には他人もディレクトリを作れ、その所有者は中の名前を
    // 置き換えられる）。
    let opened = dir.metadata().map_err(|_| unopenable())?;
    let owner_ok = opened.uid() == 0 || opened.uid() == euid;
    if !opened.is_dir() || !owner_ok || opened.mode() & 0o022 != 0 {
        return Err(unopenable());
    }
    Ok(dir)
}

/// 親を辿るときの祖先の許可（純関数）。所有者は root か `euid`。other が書き込めるなら sticky が要る。group が書き込める
/// のは root 所有のときだけ許す（Ubuntu の `/var/log` は `root:syslog 0775` で、管理用のグループに委ねた配置。kubelet の
/// `/var/log/pods` の祖先になる）。自分所有の group 書き込み可は sticky でなければ拒否する。
#[cfg(target_os = "linux")]
fn ancestor_ok(uid: u32, mode: u32, euid: u32) -> bool {
    const STICKY: u32 = 0o1000;
    let sticky = mode & STICKY != 0;
    (uid == 0 || uid == euid)
        && (mode & 0o002 == 0 || sticky)
        && (mode & 0o020 == 0 || uid == 0 || sticky)
}

/// 確定の直前に、`dir` の直下の `name` が今も `file` と同じ inode を指すことを確かめる（違えば `FailedPrecondition`。
/// 関門の外で行い、関門の中で I/O をしない）。既知の制約: 照合から確定までと確定の後に名前を移されると、書き込み先と
/// 元のパスは分かれうる。Linux にはディレクトリのエントリを固定する手段が無く（名前単位の lease・lock は無く、`flock` も
/// `fcntl` も inode に掛かる）閉じられない。照合で窓をマイクロ秒に狭める（CRI-2・#4652）。
#[cfg(target_os = "linux")]
fn name_still_points_to(
    dir: &std::fs::File,
    name: &std::ffi::OsStr,
    file: &std::fs::File,
) -> Result<(), TraitError> {
    use std::os::fd::AsFd as _;
    match crate::sys::open_path_at(dir.as_fd(), name) {
        Ok(at) if same_inode(&at, file) => Ok(()),
        _ => Err(unopenable()),
    }
}

/// 確定できなかった開き直しで自分が作った `file` を、`dir` の直下の `name` から外す（CRI-2・SEC-1・REPAIR-4・#4652）。
///
/// 名前のまま照合して `unlinkat` すると、照合と削除の間に kubelet が回転済みのログを元の名前へ rename で戻したとき、そのログを
/// 消してしまう（Linux の `unlinkat(2)` に「同じ inode のときだけ」の条件が無い）。そこで、まず名前が今も `file` を指すかを
/// 見て、指していない（kubelet が戻したログ・名前が無い）なら何もしない（他者のログを一瞬でも元の名前から外さない）。
/// 指しているときだけ `RENAME_NOREPLACE` で一意の退避名（[`discard_stash_name`]。kubelet の回転済みファイルの glob
/// `<name>.*` に当たらない `.` 始まり）へ移し、退避名の inode が `file` と同じときだけ消す。前の照合から退避までの間に
/// 差し替えられて違う・確かめられないときは `RENAME_NOREPLACE` で元の名前へ戻す（その窓に限り、元の名前は一瞬無い）。
/// inode を確かめられない（`open` か `fstat` の失敗）ときは、消さずに残すか元の名前へ戻し、構造化 1 行
/// （`left_unverified`・`restored_unverified`）を出す（今回作ったファイルが元の名前に残りうることを通知する。REPAIR-4）。
/// 退避できない（I/O エラーなど。`RENAME_NOREPLACE` を持たない FS は公開の前に拒否される）・戻せないときは、消さずに残して構造化 1 行を出す（データを失う方へ
/// 倒さない。戻せなかったログは退避名のまま残る）。
#[cfg(target_os = "linux")]
fn discard_created(dir: &std::fs::File, name: &std::ffi::OsStr, file: &std::fs::File) {
    use std::os::fd::AsFd as _;
    match crate::sys::open_path_at(dir.as_fd(), name) {
        Ok(at) => match inode_match(&at, file) {
            Some(true) => {}
            Some(false) => return,
            // 開けたが inode を確かめられない: 今回作ったファイルかもしれないが、他者のログかもしれないので消さない。
            None => {
                report_reopen_discard("left_unverified");
                return;
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            report_reopen_discard("left_in_place");
            return;
        }
    }
    let stash = discard_stash_name();
    match crate::sys::rename_noreplace_at(dir.as_fd(), name, &stash) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            report_reopen_discard("left_in_place");
            return;
        }
    }
    let matched = crate::sys::open_path_at(dir.as_fd(), &stash)
        .ok()
        .and_then(|at| inode_match(&at, file));
    if matched == Some(true) {
        if crate::sys::unlink_at(dir.as_fd(), &stash).is_err() {
            report_reopen_discard("stash_not_removed");
        }
        return;
    }
    if crate::sys::rename_noreplace_at(dir.as_fd(), &stash, name).is_err() {
        report_reopen_discard("stash_not_restored");
    } else if matched.is_none() {
        // 確かめられないまま戻した: 今回作ったファイルが元の名前に残っているかもしれない（REPAIR-4）。
        report_reopen_discard("restored_unverified");
    }
}

/// [`discard_created`] の退避名（`.fandhe-reopen-discard-<pid>-<時刻>-<連番>`。pid と連番は 10 進、時刻はプロセスで最初に作った
/// ときの UNIX エポックからの ns の 16 進。`.` で始め、kubelet の回転済みファイルの glob に
/// 当たらない）。時刻は、前の supervisor が残した退避名と、再起動後に同じ pid になったときに衝突させないため（REPAIR-4）。
#[cfg(target_os = "linux")]
fn discard_stash_name() -> std::ffi::OsString {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static STAMP: std::sync::OnceLock<u128> = std::sync::OnceLock::new();
    let stamp = STAMP.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    });
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!(
        ".fandhe-reopen-discard-{}-{stamp:x}-{n}",
        std::process::id()
    )
    .into()
}

/// [`discard_created`] で消せなかった・戻せなかったときの構造化 1 行（固定の語彙。パス・errno を含めない。REPAIR-4）。
#[cfg(target_os = "linux")]
fn report_reopen_discard(result: &'static str) {
    let line = format!(
        "{{\"component\":\"supervisor.logs\",\"operation\":\"cri_reopen_discard\",\"result\":\"{result}\"}}\n"
    );
    let _ = crate::stderr_sink::stderr().emit(line.into_bytes());
}

/// `O_TMPFILE` に対応しない（FS が `EOPNOTSUPP`、3.11 より前のカーネルが `EISDIR` を返す）とき真。そのときは何も作らずに
/// `FailedPrecondition` で拒否する（[`tmpfile_unsupported_error`]。#4924）。
#[cfg(target_os = "linux")]
fn tmpfile_unsupported(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(crate::sys::EOPNOTSUPP) | Some(EISDIR)
    )
}

/// include/uapi/asm-generic/errno-base.h の `EISDIR`（x86_64・aarch64 で共通）。
#[cfg(target_os = "linux")]
const EISDIR: i32 = 21;

/// include/uapi/asm-generic/errno-base.h の `EINVAL`（x86_64・aarch64 で共通）。`renameat2(2)` は FS が
/// `RENAME_NOREPLACE` に対応しないときこれを返す。
#[cfg(target_os = "linux")]
const EINVAL: i32 = 22;

/// `O_TMPFILE` または `RENAME_NOREPLACE` に対応しない FS での開き直しの拒否（CRI-2・SUP-7・#4924）。作ってから外す経路
/// （`O_EXCL`）や `RENAME_NOREPLACE` なしの公開は、失敗時に作ったファイルを元の名前に残し、cri-api の「エラーを返したら
/// 新しいログファイルを作ってはならない」に反するため持たない。その FS では回転が常に失敗し、総量の上限で記録が止まる。
#[cfg(target_os = "linux")]
fn tmpfile_unsupported_error() -> TraitError {
    TraitError::new(ErrorCode::FailedPrecondition, TMPFILE_UNSUPPORTED_MESSAGE)
}

/// `O_TMPFILE`・`RENAME_NOREPLACE` 非対応での拒否の固定文言（#4924）。制御サーバーはこの文言で理由コード `LogReopenUnsupported` を選び、
/// クライアントの固定表も同じ文言を返す（一時的な拒否 `LogReopenRefused` と区別する。REPAIR-4）。
pub(crate) const TMPFILE_UNSUPPORTED_MESSAGE: &str =
    "cri log reopen requires O_TMPFILE and RENAME_NOREPLACE support on the log filesystem";

/// 今の writer が `id` の inode へ書いているか（`Failed` なら偽）。記録済みの値の比較だけで I/O をしない（内部ロックの下で
/// 呼ぶため）。
#[cfg(target_os = "linux")]
fn writes_to(inner: &Inner, id: FileId) -> bool {
    matches!(inner, Inner::Active { id: w, .. } if *w == id)
}

/// 開いたファイルの (dev, ino) を読む（内部ロックの外で呼ぶ）。
#[cfg(target_os = "linux")]
fn file_id(file: &std::fs::File) -> Result<FileId, TraitError> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = file.metadata().map_err(|_| unopenable())?;
    Ok((meta.dev(), meta.ino()))
}

/// 期限内にロックを取る（`Mutex` に待ち時間の指定が無いため `try_lock` を短い間隔で繰り返す）。取れなければ `None`。
/// 取れても期限を過ぎていれば外して `None`（呼び出し前の処理で期限が切れたまま、ロックの下の I/O を始めない。REPAIR-5）。
#[cfg(target_os = "linux")]
fn lock_until<T>(m: &Mutex<T>, deadline: Instant) -> Option<std::sync::MutexGuard<'_, T>> {
    loop {
        let g = match m.try_lock() {
            Ok(g) => Some(g),
            Err(std::sync::TryLockError::Poisoned(p)) => Some(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        };
        if let Some(g) = g {
            return (Instant::now() < deadline).then_some(g);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[cfg(unix)]
fn timeout_error() -> TraitError {
    TraitError::new(ErrorCode::Timeout, "cri log reopen deadline exceeded")
}

#[cfg(target_os = "linux")]
fn not_permitted_error() -> TraitError {
    TraitError::new(
        ErrorCode::FailedPrecondition,
        "cri log reopen is no longer permitted",
    )
}

/// 確定点で期限までに残しておく余裕（応答をクライアントへ届ける分）。
#[cfg(target_os = "linux")]
const COMMIT_MARGIN: std::time::Duration = std::time::Duration::from_millis(200);

/// 照合の後、内部ロックの取得・旧 writer の flush・確定点の関門の待ちに許す経過。確定点の関門の中で確かめ、超えていれば
/// 確定せずに照合からやり直す（[`CriFileSink::commit_switch`]・[`until_settled`]）。
/// 通常の flush（[`WRITE_BUFFER_BYTES`] 以下の書き出し）はこれより十分短く、超えるのは FS の停止やロックの長い待ちのとき。
#[cfg(target_os = "linux")]
const VERIFY_FRESH: std::time::Duration = std::time::Duration::from_millis(20);

/// [`VERIFY_FRESH`] を超えたときに照合をやり直す回数の上限。超えたら確定せずに拒否する（fail-closed）。
#[cfg(target_os = "linux")]
const VERIFY_ATTEMPTS: u32 = 3;

/// 待ちうる処理に入る前の事前確認（期限と、呼び出し元がまだ稼働中の世代か）。何も確定しない。確定は
/// [`CriFileSink::commit_switch`] の関門の中で改めて確認する。
#[cfg(target_os = "linux")]
fn check_budget(deadline: Instant, gate: ReopenGate<'_>) -> Result<(), TraitError> {
    if Instant::now() >= deadline {
        return Err(timeout_error());
    }
    if !gate(&mut || {}) {
        return Err(not_permitted_error());
    }
    // `gate` は呼び出し元のロックを待ちうるため、戻った後にも期限を確かめる（期限切れのまま I/O を始めない）。
    if Instant::now() >= deadline {
        return Err(timeout_error());
    }
    Ok(())
}

/// 照合から確定までを最大 [`VERIFY_ATTEMPTS`] 回試す（D7）。`attempt` は確定したら `Some`、照合が古くて確定しなかったら
/// `None` を返す（内部ロックは `attempt` の中で外れる）。すべて古ければ確定せず `FailedPrecondition` で拒否し、構造化 1 行を出す。
#[cfg(target_os = "linux")]
fn until_settled<T>(
    mut attempt: impl FnMut() -> Result<Option<T>, TraitError>,
) -> Result<T, TraitError> {
    for _ in 0..VERIFY_ATTEMPTS {
        if let Some(v) = attempt()? {
            return Ok(v);
        }
    }
    report_reopen_verify_unsettled();
    Err(unopenable())
}

/// 開いたファイルの排他ロックを取り、通常ファイルであることを確かめて大きさを返す。書き手は 1 ファイルにつき 1 つ
/// （総量の上限を書き手ごとに数えるため。別の supervisor が同じパスを開いていれば上限が書き手の数だけ増える）。
/// サイズは排他ロックを取ってから読む（先に読むと、解放直後の相手の書き込みを数え損ねる）。同じ `fstat` の (dev, ino) も返す。
/// `deadline`（開き直しの要求の期限）があれば、ロックの前と再試行の間に確かめ、尽きたら `Timeout` を返す（REPAIR-5）。
#[cfg(unix)]
fn lock_and_size(
    file: &std::fs::File,
    deadline: Option<Instant>,
) -> Result<(u64, FileId), TraitError> {
    use std::os::unix::fs::MetadataExt as _;
    let expired = || deadline.is_some_and(|d| Instant::now() >= d);
    if expired() {
        return Err(timeout_error());
    }
    match try_lock_with_grace(file, deadline) {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) if expired() => return Err(timeout_error()),
        Err(std::fs::TryLockError::WouldBlock) => {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "cri log file is already in use by another writer",
            ));
        }
        Err(std::fs::TryLockError::Error(_)) => return Err(unopenable()),
    }
    let Ok(meta) = file.metadata() else {
        return Err(unopenable());
    };
    if !meta.is_file() {
        return Err(unopenable());
    }
    Ok((meta.len(), (meta.dev(), meta.ino())))
}

/// 2 つの fd が同じ inode か。`fstat` が失敗したら `None`（一致とも不一致とも扱わない。[`discard_created`] が区別する）。
#[cfg(target_os = "linux")]
fn inode_match(a: &std::fs::File, b: &std::fs::File) -> Option<bool> {
    use std::os::unix::fs::MetadataExt as _;
    let (a, b) = (a.metadata().ok()?, b.metadata().ok()?);
    Some(a.dev() == b.dev() && a.ino() == b.ino())
}

/// 2 つのファイルが同じ inode か（`reopen` が rename されていないパスの再 open と、作ったファイルの同一性を見分ける）。
/// 確かめられなければ偽（照合を通さない側）。
#[cfg(target_os = "linux")]
fn same_inode(a: &std::fs::File, b: &std::fs::File) -> bool {
    inode_match(a, b) == Some(true)
}

/// `reopen` で旧 writer の flush が失敗したことの構造化 1 行を出す（黙って消さない。REPAIR-4。パスは含めない）。
#[cfg(target_os = "linux")]
fn report_reopen_flush_failure() {
    let line = "{\"component\":\"supervisor.logs\",\"operation\":\"cri_reopen\",\"result\":\"old_flush_failed\"}\n";
    let _ = crate::stderr_sink::stderr().emit(line.as_bytes().to_vec());
}

/// 照合から確定までの間が [`VERIFY_ATTEMPTS`] 回とも [`VERIFY_FRESH`] を超え、確定を拒否したときの構造化 1 行（REPAIR-4）。
#[cfg(target_os = "linux")]
fn report_reopen_verify_unsettled() {
    let line = "{\"component\":\"supervisor.logs\",\"operation\":\"cri_reopen\",\"result\":\"verify_unsettled\"}\n";
    let _ = crate::stderr_sink::stderr().emit(line.as_bytes().to_vec());
}

impl CriFileSink {
    /// `path`（cri が結合・検証した絶対パス）を追記で開く。親ディレクトリが安全でない・最終要素が symlink / 通常ファイル
    /// 以外のときは開かない。親ディレクトリが無ければ検査済みの祖先の直下に 1 階層だけ作る（`ensure_parent_dir`）。開けない場合と、別の書き手が排他ロックを
    /// 保持している場合は `FailedPrecondition`（launch の前の確定失敗）。
    #[cfg(unix)]
    pub fn open(
        path: &fandhe_container_core::traits::ContainerLogPath,
    ) -> Result<Self, TraitError> {
        Self::open_with_limit(path, CRI_LOG_MAX_BYTES)
    }

    /// [`Self::open`] の上限指定版（総量が `max_bytes` を超える書き込みは `ResourceExhausted` で止める）。
    #[cfg(unix)]
    fn open_with_limit(
        path: &fandhe_container_core::traits::ContainerLogPath,
        max_bytes: u64,
    ) -> Result<Self, TraitError> {
        let path = std::path::PathBuf::from(path.as_str());
        let file = open_log_file(&path)?;
        let (len, id) = lock_and_size(&file, None)?;
        Ok(Self {
            inner: Mutex::new(Inner::Active {
                writer: std::io::BufWriter::with_capacity(WRITE_BUFFER_BYTES, file),
                remaining: max_bytes.saturating_sub(len),
                id,
            }),
            open_lines: Mutex::new([false; 2]),
            failure: Mutex::new(None),
            path,
            max_bytes,
            notices: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            faults: Faults::default(),
        })
    }

    /// 失敗状態へ固定し、最初の失敗を構造化ログ 1 行で通知する（REPAIR-4。`reopen` が解除するまで再通知しない。
    /// 状態は `Mutex<Inner>` の下にあるため、書き込みの失敗の記録と `reopen` の差し替えは同じ境界で直列化される）。
    #[cfg(unix)]
    fn enter_failed(&self, inner: &mut Inner, code: ErrorCode) {
        *inner = Inner::Failed;
        *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = Some(code);
        self.notices
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        report_destination_failure(1, code);
    }

    /// 符号化済みのレコード列を上限検査つきで書く（`append`・`append_part` の共通の書き込み口。CRI-2・SUP-4）。
    /// 上限（既存サイズ込み）を超える場合は 1 バイトも書かず、溜めた分だけ書き出して失敗状態に固定し `ResourceExhausted`。
    /// 書き込み失敗は `Internal` で失敗状態に固定する（再書き込みで重複を作らない）。
    fn write_records(&self, records: &[u8]) -> Result<(), TraitError> {
        // 非 unix では Active 腕が無く records を使わないため、未使用警告を避ける。
        #[cfg(not(unix))]
        let _ = records;
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match &mut *guard {
            #[cfg(unix)]
            Inner::Active {
                writer, remaining, ..
            } => {
                let need = u64::try_from(records.len()).unwrap_or(u64::MAX);
                if need > *remaining {
                    // 上限に達した: 溜めた分だけ書き出して止める（回転が無いため以後は書かない。REPAIR-3）。
                    let _ = writer.flush();
                    self.enter_failed(&mut guard, ErrorCode::ResourceExhausted);
                    return Err(TraitError::new(
                        ErrorCode::ResourceExhausted,
                        "cri log size limit reached",
                    ));
                }
                #[cfg(test)]
                let injected = self
                    .faults
                    .write
                    .swap(false, std::sync::atomic::Ordering::SeqCst);
                #[cfg(not(test))]
                let injected = false;
                if injected || writer.write_all(records).is_err() {
                    self.enter_failed(&mut guard, ErrorCode::Internal);
                    return Err(internal("cri log write failed"));
                }
                *remaining -= need;
                Ok(())
            }
            Inner::Failed => Err(internal("cri log sink is in failed state")),
        }
    }

    /// 名前の無いファイル（`O_TMPFILE`）への開き直し。待ちうる処理（ロック・旧 writer の flush）を名前の無いまま済ませ、
    /// 確定の直前に `name` として公開（退避名への `linkat` と `RENAME_NOREPLACE`）してから、親と名前の照合（[`Self::verify_target`]）と確定
    /// （[`Self::commit_switch`]）へ進む。公開と照合は捕捉と共有する内部ロックの外で行い、内部ロックを取り直してから
    /// 間の追記を flush して確定する。公開の前の
    /// 失敗（期限・ロック・flush）では何も作らない。公開の後に残る失敗は、確定点の関門（期限・世代）と名前の照合だけで、
    /// そのときは [`discard_created`] で元の名前から外す（cri-api の「エラーを返したら新しいログを作らない」。#4652）。
    /// 名前が既にあれば（準備の間に他者が作った）`Ok(None)` を返し、呼び出し側が既存のファイルとして開き直す。
    #[cfg(target_os = "linux")]
    fn publish_tmpfile(
        &self,
        dir: &std::fs::File,
        name: &std::ffi::OsStr,
        file: std::fs::File,
        deadline: Instant,
        gate: ReopenGate<'_>,
    ) -> Result<Option<RetiredWriter>, TraitError> {
        use std::os::fd::AsFd as _;
        let (len, id) = lock_and_size(&file, Some(deadline))?;
        // 旧 writer の flush が失敗するなら、公開の前に止める（何も作らない）。
        self.flush_old_bounded(deadline, gate)?;
        // 確定点と同じ余裕を公開の前にも求める（確定点で必ず拒否される期限なら、公開して外す手順に入らない）。
        if Instant::now() + COMMIT_MARGIN >= deadline {
            return Err(timeout_error());
        }
        #[cfg(test)]
        self.run_hook(&self.faults.before_publish);
        // 公開は捕捉と共有する内部ロックの外で行う（FS が止まっても捕捉の書き込みを止めない。REPAIR-5）。まず一意の退避名
        // （kubelet の glob に当たらない）へ `linkat` し、`RENAME_NOREPLACE` で元の名前へ移す。`RENAME_NOREPLACE` が使えない
        // FS では元の名前に何も現れないまま拒否するので、公開した後の失敗の後始末（[`discard_created`] の退避）は、同じ
        // ディレクトリで使えると確かめた操作だけで行える（D6）。
        let stage = discard_stash_name();
        // `linkat` は `/proc/self/fd` を辿るため、`/proc` の無い mount namespace では常に失敗し拒否になる。`O_EXCL` へは戻さない
        // （失敗時に作ったファイルが元の名前に残る。[`tmpfile_unsupported_error`]）。supervisor はホストの `/proc` を見る前提。
        if crate::sys::link_fd_at(file.as_fd(), dir.as_fd(), &stage).is_err() {
            return Err(unopenable());
        }
        #[cfg(test)]
        self.run_hook(&self.faults.after_stage);
        // `linkat` の待ちの間に期限・世代が尽きていれば、元の名前へ移さずに退避名だけを外す（REPAIR-5）。
        let ready = deadline
            .checked_sub(COMMIT_MARGIN)
            .map_or_else(|| Err(timeout_error()), |d| check_budget(d, gate));
        if let Err(e) = ready {
            if crate::sys::unlink_at(dir.as_fd(), &stage).is_err() {
                report_reopen_discard("stash_not_removed");
            }
            return Err(e);
        }
        #[cfg(test)]
        let published = if self
            .faults
            .no_rename_noreplace
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            Err(std::io::Error::from_raw_os_error(EINVAL))
        } else {
            crate::sys::rename_noreplace_at(dir.as_fd(), &stage, name)
        };
        #[cfg(not(test))]
        let published = crate::sys::rename_noreplace_at(dir.as_fd(), &stage, name);
        if let Err(e) = published {
            if crate::sys::unlink_at(dir.as_fd(), &stage).is_err() {
                report_reopen_discard("stash_not_removed");
            }
            return match e.raw_os_error() {
                _ if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(None),
                Some(EINVAL) => Err(tmpfile_unsupported_error()),
                _ => Err(unopenable()),
            };
        }
        let mut slot = Some((file, len, id));
        #[cfg(test)]
        self.run_hook(&self.faults.before_commit);
        let result = until_settled(|| {
            let Some((file, ..)) = slot.as_ref() else {
                return Err(unopenable());
            };
            let (mut guard, verified) =
                self.verify_and_lock(dir, name, file, true, deadline, gate)?;
            self.commit_switch(&mut guard, &mut slot, verified, deadline, gate)
        });
        // 確定していれば `slot` は空。残っていれば公開したまま確定しなかったので外す（内部ロックの外）。
        if result.is_err()
            && let Some((file, ..)) = slot.as_ref()
        {
            discard_created(dir, name, file);
        }
        result.map(Some)
    }

    /// 既にあるファイルへの開き直し: 同じ inode なら writer と残りを残して flush だけ（E）、別 inode ならロックを取って
    /// 旧 writer を flush してから差し替える。待ちうる処理はすべて確定の前に済ませる。別 inode のときのリンク数の確認と
    /// ファイルのロック（最大 [`LOCK_GRACE`] の待ち）は sink の内部ロックの外で行い、捕捉の書き込みを止めない（新規作成の
    /// 経路と同じ）。書き手が今の writer と同じ inode かどうかは短く内部ロックを取って確かめる（開き直しはコンテナごとに
    /// 直列化され、その間に writer が別のファイルへ替わるのは `Failed` への遷移だけなので、取り直した後にもう一度確かめる）。
    /// 確定の前の照合（親と名前。[`Self::verify_target`]）は内部ロックの外で行う。
    #[cfg(target_os = "linux")]
    fn switch_existing(
        &self,
        dir: &std::fs::File,
        name: &std::ffi::OsStr,
        file: std::fs::File,
        deadline: Instant,
        gate: ReopenGate<'_>,
    ) -> Result<RetiredWriter, TraitError> {
        let id = file_id(&file)?;
        let Some(guard) = lock_until(&self.inner, deadline) else {
            return Err(timeout_error());
        };
        if !writes_to(&guard, id) {
            drop(guard);
            return self.switch_to_other(dir, name, file, deadline, gate);
        }
        drop(guard);
        check_budget(deadline, gate)?;
        #[cfg(test)]
        self.run_hook(&self.faults.before_commit);
        // `Some(None)` は `Failed` への遷移を見つけたことを表し、内部ロックを外してから別 inode の手順へ移る。
        let committed = until_settled(|| {
            let (mut guard, verified) =
                self.verify_and_lock(dir, name, &file, false, deadline, gate)?;
            // 内部ロックを外していた間に writer が替わっていれば（`Failed` への遷移）、同じ inode の扱いをしない。
            // `Failed` では旧 writer は drop 済み（flock も外れている）なので、別 inode と同じ手順で開き直す（開き直しは
            // 失敗状態の解除が目的のため、ここで断らない）。
            if !writes_to(&guard, id) {
                if matches!(&*guard, Inner::Failed) {
                    return Ok(Some(None));
                }
                return Err(unopenable());
            }
            // flush（失敗は成功にせず、残りも変えない。E）は `verify_and_lock` で済んでいる。同じ inode: writer も残りも
            // そのまま（`slot` は空）。writer は排他 flock を持つ唯一の書き手で、ファイルの大きさは開いたときの大きさと
            // 書いた分の和に等しいため、数え直さない（内部ロックの下で `fstat` をしない。REPAIR-5）。
            Ok(self
                .commit_switch(&mut guard, &mut None, verified, deadline, gate)?
                .map(Some))
        })?;
        if committed.is_none() {
            return self.switch_to_other(dir, name, file, deadline, gate);
        }
        // 照合に使った fd は応答の後に閉じる（呼び出し元が `RetiredWriter` を drop する。close を確定の後の待ちにしない）。
        Ok(RetiredWriter::new(Box::new(file)))
    }

    /// [`Self::switch_existing`] の別 inode の場合。待ちうる処理（リンク数・ファイルのロック）を内部ロックの外で済ませてから
    /// 内部ロックを取り、旧 writer を flush して差し替える。
    #[cfg(target_os = "linux")]
    fn switch_to_other(
        &self,
        dir: &std::fs::File,
        name: &std::ffi::OsStr,
        file: std::fs::File,
        deadline: Instant,
        gate: ReopenGate<'_>,
    ) -> Result<RetiredWriter, TraitError> {
        check_budget(deadline, gate)?;
        // 別 inode の既存ファイルはリンクが 1 本のものだけ受ける（ログディレクトリの外の inode へのハードリンクへ
        // 書き込み先を移さない。ロックの前に見て、リンク先の正規の書き手の flock を一時的にも塞がない。SEC-1）。
        if !matches!(file.metadata(), Ok(m) if std::os::unix::fs::MetadataExt::nlink(&m) == 1) {
            return Err(unopenable());
        }
        let (len, id) = lock_and_size(&file, Some(deadline))?;
        #[cfg(test)]
        self.run_hook(&self.faults.before_commit);
        // `slot` は `guard` より先に宣言し、確定しなかったときの候補の fd を内部ロックを外した後に閉じる。
        let mut slot = Some((file, len, id));
        until_settled(|| {
            let Some((file, ..)) = slot.as_ref() else {
                return Err(unopenable());
            };
            let (mut guard, verified) =
                self.verify_and_lock(dir, name, file, true, deadline, gate)?;
            // 内部ロックを外していた間に writer が `file` へ替わることは無い（開き直しは直列化されている）が、取り直した
            // 後にも確かめ、同じなら切り替えない。
            if writes_to(&guard, id) {
                return Err(unopenable());
            }
            self.commit_switch(&mut guard, &mut slot, verified, deadline, gate)
        })
    }

    /// 確定の前の照合（[`Self::verify_target`]）・内部ロックの取得・旧 writer の flush を 1 回行い、内部ロックと照合の時刻を
    /// 返す（呼び出し側はそのまま [`Self::commit_switch`] へ進み、照合が古ければ [`until_settled`] で照合からやり直す。
    /// CRI-2・REPAIR-5・#4652）。照合は内部ロックの外で行う（FS が止まっても捕捉を止めない）。ロックを取った後、flush の
    /// 前に期限と世代を確かめる。flush の失敗は `Err`（切り替えない）。
    #[cfg(target_os = "linux")]
    fn verify_and_lock(
        &self,
        dir: &std::fs::File,
        name: &std::ffi::OsStr,
        file: &std::fs::File,
        single_link: bool,
        deadline: Instant,
        gate: ReopenGate<'_>,
    ) -> Result<(std::sync::MutexGuard<'_, Inner>, Instant), TraitError> {
        // 前の手順（公開・ファイルのロック・やり直しの前の確定点）の待ちで期限・世代が尽きていれば、照合の I/O を始めない
        // （REPAIR-5）。
        check_budget(deadline, gate)?;
        // 鮮度は照合を始める前から測る（照合の中の open・fstat が止まった分も [`VERIFY_FRESH`] に含める。D7）。
        let verified = Instant::now();
        self.verify_target(dir, name, file, single_link)?;
        #[cfg(test)]
        self.run_hook(&self.faults.after_verify);
        let Some(mut guard) = lock_until(&self.inner, deadline) else {
            return Err(timeout_error());
        };
        // ロックの待ちの間に期限・世代が尽きていれば、flush（内部ロックの下の I/O）を始めない。
        check_budget(deadline, gate)?;
        // 内部ロックを外していた間の追記を書き出す（失敗なら切り替えない）。
        self.flush_old(&mut guard)?;
        Ok((guard, verified))
    }

    /// 確定の前の照合（内部ロックの外で行う。FS が止まっても捕捉の書き込みを止めない。REPAIR-5・#4652）。
    ///
    /// - 親ディレクトリ: 元のパスの親を `/` から辿り直し（[`open_verified_dir`]）、保持している親の fd と dev・ino が同じこと。
    ///   開き直しの途中で管理側が親を移して元の位置に別のディレクトリを置いたら、書き込み先と kubelet が読むパスが分かれる
    ///   ため確定しない
    /// - 名前: 親の fd の直下の `name` が今も `file` と同じ inode を指すこと（[`name_still_points_to`]）
    ///
    /// 既知の制約: 照合から確定（内部ロックの取得の待ちと flush を含む。[`Self::commit_switch`] が関門の中で [`VERIFY_FRESH`]
    /// 以下であることを確かめる）までの間に名前や親を移されると分かれうる。Linux にはディレクトリのエントリを固定する手段が無く閉じられない。
    #[cfg(target_os = "linux")]
    fn verify_target(
        &self,
        dir: &std::fs::File,
        name: &std::ffi::OsStr,
        file: &std::fs::File,
        single_link: bool,
    ) -> Result<(), TraitError> {
        let Some(parent) = self.path.parent() else {
            return Err(unopenable());
        };
        let current = open_verified_dir(parent).map_err(|_| unopenable())?;
        if !same_inode(&current, dir) {
            return Err(unopenable());
        }
        name_still_points_to(dir, name, file)?;
        // 別 inode へ切り替える経路では、確定前の照合でもリンクが 1 本であることを確かめる（ロックの前の検査の後に
        // リンクを足されても、ログディレクトリの外の inode へ書き込み先を移さない。SEC-1）。
        if single_link
            && !matches!(file.metadata(), Ok(m) if std::os::unix::fs::MetadataExt::nlink(&m) == 1)
        {
            return Err(unopenable());
        }
        Ok(())
    }

    /// 内部ロックを期限つきで取り、旧 writer を flush してすぐ外す（公開や照合の前に、flush の失敗で止めるため）。
    /// ロックを取った後、flush の前に期限と世代を確かめる（尽きていれば内部ロックの下の I/O を始めない。REPAIR-5）。
    #[cfg(target_os = "linux")]
    fn flush_old_bounded(&self, deadline: Instant, gate: ReopenGate<'_>) -> Result<(), TraitError> {
        let Some(mut guard) = lock_until(&self.inner, deadline) else {
            return Err(timeout_error());
        };
        check_budget(deadline, gate)?;
        self.flush_old(&mut guard)
    }

    /// 旧 writer の未書き込み分を書き出す（確定の前。失敗なら構造化 1 行を出して `Err` を返し、旧 writer と未書き込みの行は
    /// そのまま残る。呼び出し側は差し替えない）。`Failed` の状態には書き出すものが無い。
    #[cfg(target_os = "linux")]
    fn flush_old(&self, inner: &mut Inner) -> Result<(), TraitError> {
        let Inner::Active { writer, .. } = inner else {
            return Ok(());
        };
        #[cfg(test)]
        let injected = self
            .faults
            .flush
            .swap(false, std::sync::atomic::Ordering::SeqCst);
        #[cfg(not(test))]
        let injected = false;
        if injected || writer.flush().is_err() {
            report_reopen_flush_failure();
            return Err(internal("cri log flush failed"));
        }
        Ok(())
    }

    /// 確定点。`gate`（呼び出し元のロックの下の世代確認）の中で、期限を再確認して `slot` の新しい writer（ファイル・開いたときの
    /// 大きさ・(dev, ino)）へメモリ上で差し替える（`slot` が空なら何も変えずに確定だけを判定する）。I/O をしない（旧 writer は
    /// flush 済みで、取り外した旧 writer の close は関門の外）。期限切れ・世代の終了なら何も変えず `Err`（`slot` のファイルは
    /// 呼び出し側が外す）。照合（`verified`）からの経過が [`VERIFY_FRESH`] を超えていれば何も変えず `Ok(None)` を返し、
    /// 呼び出し側は内部ロックを外して照合からやり直す（D7）。ロック順は sink の内部ロック（`guard`）→ 呼び出し元のロック
    /// （`gate` の中）で、逆向きに取る経路は無い。
    #[cfg(target_os = "linux")]
    fn commit_switch(
        &self,
        guard: &mut Inner,
        slot: &mut Option<(std::fs::File, u64, FileId)>,
        verified: Instant,
        deadline: Instant,
        gate: ReopenGate<'_>,
    ) -> Result<Option<RetiredWriter>, TraitError> {
        let mut old = None;
        let mut expired = false;
        let mut stale = false;
        let permitted = gate(&mut || {
            // 期限の直前の確定は、応答がクライアントの期限に間に合わず kubelet が rename を戻しうるため、余裕を残して
            // 拒否する（確定したのにクライアントは期限切れを受け取る食い違いを避ける。REPAIR-5）。
            if Instant::now() + COMMIT_MARGIN >= deadline {
                expired = true;
                return;
            }
            // 照合からの経過（ロックの待ち・flush・関門の待ち）が長ければ確定しない（呼び出し側が照合からやり直す。D7）。
            if verified.elapsed() > VERIFY_FRESH {
                stale = true;
                return;
            }
            if let Some((file, len, id)) = slot.take() {
                // 写しを先に消す。差し替えまでに受理された行も、書き込みは `guard` を待って新しいファイルへ行く。
                *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = None;
                let new_state = Inner::Active {
                    writer: std::io::BufWriter::with_capacity(WRITE_BUFFER_BYTES, file),
                    remaining: self.max_bytes.saturating_sub(len),
                    id,
                };
                old = Some(std::mem::replace(guard, new_state));
            }
        });
        // 旧 writer は呼び出し元が応答の後に drop し、そこで旧 fd の flock が外れる（flush 済みで書き込みは起きない）。
        match (permitted, expired, stale) {
            (false, ..) => Err(not_permitted_error()),
            (true, true, _) => Err(timeout_error()),
            (true, false, true) => Ok(None),
            (true, false, false) => {
                Ok(Some(old.map_or_else(RetiredWriter::default, |o| {
                    RetiredWriter::new(Box::new(o))
                })))
            }
        }
    }

    /// 試験用の故障注入のフック（対象のパスを渡して呼ぶ）。
    #[cfg(all(test, target_os = "linux"))]
    fn run_hook(&self, hook: &Hook) {
        if let Some(f) = hook.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            f(&self.path);
        }
    }

    /// 非 unix では開けない（`Unimplemented`。形式の純関数だけを 3 OS で提供する）。
    #[cfg(not(unix))]
    pub fn open(
        _path: &fandhe_container_core::traits::ContainerLogPath,
    ) -> Result<Self, TraitError> {
        Err(TraitError::new(
            ErrorCode::Unimplemented,
            "cri log file is not supported on this platform",
        ))
    }
}

impl LogSink for CriFileSink {
    /// 1 行（LF 抜き）を `Lf` で終わる 1 断片として書く（`append_part` と同じ）。
    ///
    /// `MAX_LINE_BYTES` を超える分は切り詰めて `F` で書く。LF を含む行は `InvalidArgument` で拒否する（`RotatingFileSink`
    /// と同じ）。
    fn append(&self, stream: StreamKind, line: &[u8]) -> Result<(), TraitError> {
        // 直接呼び出しでも確保量を抑えるため、確保前に MAX_LINE_BYTES へ切り詰める。
        let line = line.get(..MAX_LINE_BYTES).unwrap_or(line);
        // LF を含むとレコードの境界が崩れるため拒否する（`RotatingFileSink` と同じ）。
        if line.contains(&b'\n') {
            return Err(invalid("log line must not contain a line feed"));
        }
        let whole = LinePart {
            index: 0,
            end: PartEnd::Lf,
            head: &[],
            at: SystemTime::now(),
        };
        self.append_part(stream, line, whole)
    }

    /// 捕捉リーダーが渡す断片を `P` / `F` で書く（CRI-2・SUP-7）。LF を含む入力と [`MAX_LINE_BYTES`] を超える入力は
    /// 確保の前に `InvalidArgument` で拒否する（契約違反を黙って欠落させない。文言は固定で入力を含めない。ERR-1）。
    /// 書き込みは 1 断片分（先に書く閉じの `F` を含む）の全部か無しか。
    /// 行頭（`index == 0`）で同じストリームの前の行が `P` のままなら、空の `F` で先に閉じる（`reopen` をまたいでも保つ）。
    /// `Dropped` は開いた行を閉じるだけで、閉じる行が無ければ何も書かない（空行を足さない）。
    fn append_part(
        &self,
        stream: StreamKind,
        bytes: &[u8],
        part: LinePart<'_>,
    ) -> Result<(), TraitError> {
        if bytes.len() > MAX_LINE_BYTES {
            return Err(invalid("log line part exceeds the maximum length"));
        }
        if bytes.contains(&b'\n') {
            return Err(invalid("log line must not contain a line feed"));
        }
        let mut open = self
            .open_lines
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let slot = stream_slot(stream);
        let was_open = open.get(slot).copied().unwrap_or(false);
        let at = timestamp_of(part.at);
        let mut records = Vec::with_capacity(bytes.len() + 2 * (CRI_TIMESTAMP_LEN + 8));
        // 行頭で前の行が `P` のまま（読み取りエラー・取消し・EOF の後の再起動）なら、空の `F` で先に閉じる。
        let close_stale = part.index == 0 && was_open;
        if close_stale {
            encode_part_records(stream, &[], PartEnd::Dropped, &at, &mut records);
        }
        // `close_stale` で閉じた後の `Dropped` は、二つ目の空の `F` を書かない。
        let closed_only =
            part.end == PartEnd::Dropped && bytes.is_empty() && !(was_open && !close_stale);
        // 1 断片に 1 時刻（containerd と同じ）。時刻は捕捉時刻。
        if !closed_only {
            encode_part_records(stream, bytes, part.end, &at, &mut records);
        }
        if records.is_empty() {
            return Ok(());
        }
        self.write_records(&records)?;
        // `Continued`・`Eof` は内容があれば `P` を書いたので開いたまま。空なら前の状態（閉じた分を除く）のまま。
        let now_open = match part.end {
            PartEnd::Lf | PartEnd::Dropped => false,
            _ => !bytes.is_empty() || (was_open && !close_stale),
        };
        if let Some(o) = open.get_mut(slot) {
            *o = now_open;
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), TraitError> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match &mut *guard {
            #[cfg(unix)]
            Inner::Active { writer, .. } => {
                #[cfg(test)]
                let injected = self
                    .faults
                    .sink_flush
                    .swap(false, std::sync::atomic::Ordering::SeqCst);
                #[cfg(not(test))]
                let injected = false;
                // 失敗状態へ移すと `BufWriter` の drop が残りを 1 回だけ書き直す（書けたかは分からない）。
                // 失われうる行を数えない理由は docs/design/container-log-queue-drop.md の D6。
                if injected || writer.flush().is_err() {
                    self.enter_failed(&mut guard, ErrorCode::Internal);
                    return Err(internal("cri log write failed"));
                }
                Ok(())
            }
            Inner::Failed => Err(internal("cri log sink is in failed state")),
        }
    }

    /// 同じパスを開き直す（kubelet のログ回転後の `ReopenContainerLog`。CRI-2・SUP-7・REPAIR-4・REPAIR-5・#4652）。
    ///
    /// - 手順: 親ディレクトリを検査して fd で開き（`open_verified_dir`）、以後はその fd の直下だけを扱う
    ///   （パスの再解決をしない）。親は作らない。先に新しいファイルを用意し（`openat` の `O_NOFOLLOW`・
    ///   排他ロック・通常ファイル）、まず作らずに開き（既にあれば検証して使う）、無ければ `O_TMPFILE` で
    ///   名前の無いファイルを作り、ロックと旧 writer の flush を名前の無いまま済ませ、確定の直前に
    ///   退避名への `linkat` と `RENAME_NOREPLACE` で公開する（`publish_tmpfile`）。検証・ロックした fd が
    ///   そのまま新しい writer になり、名前の引き直しはしない。待ちうる処理（開く・作る・ロック・メタデータ・
    ///   旧 writer の flush）はすべて確定の前に済ませ、確定は `gate` の下で期限と世代を再確認して
    ///   メモリ上で差し替えるだけにする（`commit_switch`）。
    /// - 失敗: 公開の前の失敗では何も作らず、状態（`Active` / `Failed`）を変えずに `Err`。
    ///   公開した後に確定できなければ、自分で作ったファイルを元の名前から外す（`discard_created`）。
    ///   他者が先に同じ名前を作っていれば既存として開き直す。`O_TMPFILE` に対応しない FS（NFS など）は
    ///   何も作らずに `FailedPrecondition` で拒否する（#4924）。`RENAME_NOREPLACE` に対応しない FS でも
    ///   元の名前に何も出さずに同じ文言で拒否する（公開の後の後始末を、使えると確かめた操作だけで行うため）。
    ///   旧 writer の flush が失敗したら切り替えず `Err`（旧 writer と未書き込みの行を残し、再試行できる）。
    /// - 状態: 総量の上限は新しいファイルの大きさから数え直す。上限到達で止まった `Failed` からもここで再開し、
    ///   失敗の記録は差し替えと同じ `Mutex` の下で解除される。
    /// - rename 済み（別 inode）なら旧 fd を最後に閉じて旧ロックを外す。同じ inode なら同一プロセスの別 open file
    ///   description のロックは衝突するため、旧 writer を残して flush する（残りは変えない）。
    /// - 並行: 書き込みと同じ `Mutex` で直列化され、行の途中（部分行 `P` の続き）でも呼べる。`Mutex` の待ちは
    ///   `deadline` まで、ファイルのロックの待ちは最大 250ms（`LOCK_GRACE`）。ファイルの `open` 自体は期限で中断できない
    ///   （呼び出し元は専用スレッドで実行すること）。
    /// - Linux のみ（`openat`・`linkat`・`renameat2`・`unlinkat` を使う。他の OS は `Unimplemented`）。
    fn reopen(&self, deadline: Instant, gate: ReopenGate<'_>) -> Result<RetiredWriter, TraitError> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsFd as _;

            check_budget(deadline, gate)?;
            let (Some(parent), Some(name)) = (self.path.parent(), self.path.file_name()) else {
                return Err(invalid("cri log path has no file name"));
            };
            let dir = open_verified_dir(parent).map_err(|_| unopenable())?;
            // 作る瞬間に他者が先に作る競合は、既存として 1 回だけやり直す。
            for _ in 0..2 {
                // 親の検査（複数の FS 操作）・前の回の公開の競合の待ちで期限・世代が尽きていれば、`openat` を始めない（REPAIR-5）。
                check_budget(deadline, gate)?;
                match crate::sys::open_log_at(dir.as_fd(), name, false) {
                    Ok(file) => return self.switch_existing(&dir, name, file, deadline, gate),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err(unopenable()),
                }
                check_budget(deadline, gate)?;
                #[cfg(test)]
                self.run_hook(&self.faults.before_create);
                // 名前の無いファイルで準備し、確定の直前まで公開しない（`publish_tmpfile`）。`O_TMPFILE` に対応しない FS では
                // 作らずに拒否する（#4924）。
                #[cfg(test)]
                let created = if self
                    .faults
                    .no_tmpfile
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
                    Err(std::io::Error::from_raw_os_error(crate::sys::EOPNOTSUPP))
                } else {
                    crate::sys::open_log_tmpfile_at(dir.as_fd())
                };
                #[cfg(not(test))]
                let created = crate::sys::open_log_tmpfile_at(dir.as_fd());
                match created {
                    Ok(file) => match self.publish_tmpfile(&dir, name, file, deadline, gate)? {
                        Some(retired) => return Ok(retired),
                        // 準備の間に他者が同じ名前を作った（kubelet が回転済みのログを戻した等）: 既存として開き直す。
                        None => continue,
                    },
                    Err(e) if tmpfile_unsupported(&e) => return Err(tmpfile_unsupported_error()),
                    Err(_) => return Err(unopenable()),
                }
            }
            Err(unopenable())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (deadline, gate);
            Err(TraitError::new(
                ErrorCode::Unimplemented,
                "cri log reopen is not supported on this platform",
            ))
        }
    }

    fn owns_failure_state(&self) -> bool {
        true
    }

    fn failure_code(&self) -> Option<ErrorCode> {
        *self.failure.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// 2 つの [`LogSink`] の両方へ書く（`@container-logs` と CRI ログの二重書き。CRI-2・SUP-4）。
///
/// 片方が失敗してもう片方への `append` / `flush` は続ける（呼び出し元の `LineSplitter` は最初の `Err` でストリームの
/// 以降を読み捨てるため、片方の失敗で既存の `@container-logs` の記録を止めない。SUP-4）。主（`@container-logs`）は最初の
/// 失敗の後に呼ばず、その失敗を構造化ログ 1 行で stderr へ通知する（REPAIR-4）。
///
/// 副（CRI ログ）の扱いは [`LogSink::owns_failure_state`] で分ける（#4652）。
/// - 偽（通常の sink）: 最初の失敗を Tee が記録・通知し（1 行）、以後呼ばない。両方が失敗したら `Err`。
/// - 真（[`CriFileSink`]）: 失敗状態の保持・通知・`reopen` での解除は副自身が行い、Tee は副を呼び続ける。両方が受理しなかった
///   行は [`SinkOutcome::Unaccepted`]（副のコード）で返す。捕捉は止まらず `discarded_lines`・`error_code` に載り、開き直しの後に
///   CRI ログへの追記が再開する（判断は docs/design/cri-reopen-container-log-decisions.md の D3）。
pub struct TeeLogSink {
    primary: Arc<dyn LogSink>,
    secondary: Arc<dyn LogSink>,
    /// 主の最初のエラーコード。`Some` の間は主を呼ばない。
    primary_failed: Mutex<Option<ErrorCode>>,
    /// 副（自分で失敗状態を持たない sink）の最初のエラーコード。`Some` の間は副を呼ばない。
    secondary_failed: Mutex<Option<ErrorCode>>,
}

impl TeeLogSink {
    /// 主（`@container-logs`）と副（CRI ログ）から作る。
    pub fn new(primary: Arc<dyn LogSink>, secondary: Arc<dyn LogSink>) -> Self {
        Self {
            primary,
            secondary,
            primary_failed: Mutex::new(None),
            secondary_failed: Mutex::new(None),
        }
    }

    /// 出力先ごと（主・副の順）の最初の失敗のエラーコード（試験用）。失敗していなければ `None`
    /// （副が [`LogSink::owns_failure_state`] なら副自身の [`LogSink::failure_code`]、そうでなければ Tee の記録）。
    #[cfg(test)]
    pub(crate) fn failed_codes(&self) -> [Option<ErrorCode>; 2] {
        [
            *self
                .primary_failed
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            if self.secondary.owns_failure_state() {
                self.secondary.failure_code()
            } else {
                *self
                    .secondary_failed
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
            },
        ]
    }

    /// 両方へ `op` を適用する（主と、状態を持たない副は失敗後に呼ばない）。
    /// - 戻り値: どちらかが受理すれば `Accepted`。どちらも受理せず、副が状態を持つ（[`LogSink::owns_failure_state`]）か
    ///   どちらかが `Unaccepted` なら `Unaccepted`（捕捉を続ける。副が状態を持てば副のコード）
    /// - エラー: 副が状態を持たず、両方が（以前から、または今回）`Err` のときだけ
    fn each(
        &self,
        op: impl Fn(&dyn LogSink) -> Result<SinkOutcome, TraitError>,
    ) -> Result<SinkOutcome, TraitError> {
        let mut accepted = false;
        let mut unaccepted = None;
        let mut last_err = None;
        let already = *self
            .primary_failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(code) = already {
            last_err = Some(TraitError::new(code, "log destination is in failed state"));
        } else {
            match op(self.primary.as_ref()) {
                Ok(SinkOutcome::Accepted) => accepted = true,
                Ok(SinkOutcome::Unaccepted(code)) => unaccepted = Some(code),
                Err(e) => {
                    record_failure(&self.primary_failed, 0, e.code());
                    last_err = Some(e);
                }
            }
        }
        if self.secondary.owns_failure_state() {
            // 副が自分で状態を持つ: 常に呼ぶ。副の `Err` は開き直しで解除されうるため未受理として返す。
            let code = match op(self.secondary.as_ref()) {
                Ok(SinkOutcome::Accepted) => return Ok(SinkOutcome::Accepted),
                Ok(SinkOutcome::Unaccepted(code)) => code,
                // 失敗状態の副は `Internal` を返すため、記録した最初の失敗のコードを優先する。
                Err(e) => self.secondary.failure_code().unwrap_or(e.code()),
            };
            return Ok(if accepted {
                SinkOutcome::Accepted
            } else {
                SinkOutcome::Unaccepted(code)
            });
        }
        let already = *self
            .secondary_failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(code) = already {
            last_err = Some(TraitError::new(code, "log destination is in failed state"));
        } else {
            match op(self.secondary.as_ref()) {
                Ok(SinkOutcome::Accepted) => accepted = true,
                Ok(SinkOutcome::Unaccepted(code)) => unaccepted = Some(code),
                Err(e) => {
                    record_failure(&self.secondary_failed, 1, e.code());
                    last_err = Some(e);
                }
            }
        }
        if accepted {
            return Ok(SinkOutcome::Accepted);
        }
        if let Some(code) = unaccepted {
            return Ok(SinkOutcome::Unaccepted(code));
        }
        Err(last_err.unwrap_or_else(|| {
            TraitError::new(ErrorCode::Internal, "no log destination accepted the write")
        }))
    }
}

/// 出力先 `index` の最初の失敗を `slot` に記録し、最初の 1 回だけ通知する（REPAIR-4）。
fn record_failure(slot: &Mutex<Option<ErrorCode>>, index: usize, code: ErrorCode) {
    let first = {
        let mut g = slot.lock().unwrap_or_else(PoisonError::into_inner);
        let first = g.is_none();
        g.get_or_insert(code);
        first
    };
    if first {
        report_destination_failure(index, code);
    }
}

/// 結果版の結果を従来版へ写す（`Unaccepted` は同じコードの `Err`。受理していない行を `Ok` にしない）。
fn outcome_to_legacy(r: Result<SinkOutcome, TraitError>) -> Result<(), TraitError> {
    match r? {
        SinkOutcome::Accepted => Ok(()),
        SinkOutcome::Unaccepted(code) => Err(TraitError::new(
            code,
            "no log destination accepted the write",
        )),
    }
}

/// 出力先の失敗通知の構造化 1 行（JSON。末尾改行つき）を作る（パス・errno・行の内容は含めない。ERR-1）。
fn destination_failure_line(index: usize, code: ErrorCode) -> String {
    let destination = if index == 0 {
        "container_logs"
    } else {
        "cri_log"
    };
    format!(
        "{{\"component\":\"supervisor.logs\",\"operation\":\"tee_append\",\"result\":\"destination_failed\",\"destination\":\"{}\",\"code\":\"{}\"}}\n",
        destination,
        code.as_str()
    )
}

/// 出力先の最初の失敗を共有の非同期出力（`stderr_sink`）へ出す（REPAIR-4）。
/// 本番では stderr が `Stdio::null()` で、書き先が `@supervisor-logs` へ差し替わるため、
/// `std::io::stderr()` へ直接書かず sink 経由にする（保存経路を迂回せず、満杯でも捕捉スレッドを止めない）。
fn report_destination_failure(index: usize, code: ErrorCode) {
    let _ = crate::stderr_sink::stderr().emit(destination_failure_line(index, code).into_bytes());
}

impl LogSink for TeeLogSink {
    fn append(&self, stream: StreamKind, line: &[u8]) -> Result<(), TraitError> {
        outcome_to_legacy(self.each(|s| s.append(stream, line).map(|()| SinkOutcome::Accepted)))
    }

    fn append_part(
        &self,
        stream: StreamKind,
        bytes: &[u8],
        part: LinePart<'_>,
    ) -> Result<(), TraitError> {
        outcome_to_legacy(self.append_part_outcome(stream, bytes, part))
    }

    fn flush(&self) -> Result<(), TraitError> {
        outcome_to_legacy(self.flush_outcome())
    }

    /// 断片を両方の出力先へ渡す。上書きしないと既定実装が先頭断片を `append` へ渡し、CRI ログも切り詰めになる。
    /// 主（`RotatingFileSink`）は既定の `append_part` のまま行の終端まで遅延するため、`@container-logs` は切り詰めのまま。
    fn append_part_outcome(
        &self,
        stream: StreamKind,
        bytes: &[u8],
        part: LinePart<'_>,
    ) -> Result<SinkOutcome, TraitError> {
        self.each(|s| s.append_part_outcome(stream, bytes, part))
    }

    fn flush_outcome(&self) -> Result<SinkOutcome, TraitError> {
        self.each(|s| s.flush_outcome())
    }

    /// CRI ログ（副）だけを開き直す（`@container-logs` は対象外。CRI-2・#4652）。副が `Unimplemented`（CRI ログが無い）や
    /// 失敗のときはそのまま返す。失敗状態の解除は副の sink が差し替えと同じ `Mutex` の下で行う。
    fn reopen(&self, deadline: Instant, gate: ReopenGate<'_>) -> Result<RetiredWriter, TraitError> {
        self.secondary.reopen(deadline, gate)
    }

    fn writers(&self, visit: &mut dyn FnMut(&QueuedLogSink)) {
        self.primary.writers(visit);
        self.secondary.writers(visit);
    }
}

#[cfg(all(test, unix))]
mod part_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// REPAIR-4: 失敗通知は末尾改行つきの 1 行 JSON で、出力先名とコードだけを含む。
    #[test]
    fn repair4_destination_failure_line_is_single_json_line() {
        let line = destination_failure_line(1, ErrorCode::FailedPrecondition);
        assert!(
            line.ends_with("\"code\":\"FAILED_PRECONDITION\"}\n"),
            "{line}"
        );
        assert!(line.contains("\"destination\":\"cri_log\""), "{line}");
        assert_eq!(line.matches('\n').count(), 1);
    }

    fn ts(secs: u64, nanos: u32) -> String {
        String::from_utf8(format_timestamp(Duration::new(secs, nanos)).to_vec()).expect("ascii")
    }

    /// CRI-2・SUP-4: タイムスタンプは UTC の RFC3339 でナノ秒 9 桁固定（閏日・2038 年超・上限を含む）。
    #[test]
    fn cri2_timestamp_formats_fixed_width() {
        assert_eq!(ts(0, 0), "1970-01-01T00:00:00.000000000Z");
        assert_eq!(
            ts(1_475_713_029, 669_794_202),
            "2016-10-06T00:17:09.669794202Z"
        );
        assert_eq!(
            ts(1_709_251_199, 999_999_999),
            "2024-02-29T23:59:59.999999999Z"
        );
        assert_eq!(ts(4_107_542_400, 0), "2100-03-01T00:00:00.000000000Z");
        assert_eq!(ts(u64::MAX, 5), "9999-12-31T23:59:59.999999999Z");
        assert_eq!(ts(MAX_EPOCH_SECS, 7), "9999-12-31T23:59:59.000000007Z");
    }

    fn enc(stream: StreamKind, line: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_records(stream, line, &format_timestamp(Duration::ZERO), &mut out);
        out
    }

    /// CRI-2・SUP-4: 1 レコードの形式。空行は内容なしの F、16 KiB ちょうどは F 1 件、超えたら P と F。
    #[test]
    fn cri2_records_format_and_chunking() {
        let t = "1970-01-01T00:00:00.000000000Z";
        assert_eq!(
            enc(StreamKind::Stdout, b"hello"),
            format!("{t} stdout F hello\n").into_bytes()
        );
        assert_eq!(
            enc(StreamKind::Stderr, b""),
            format!("{t} stderr F \n").into_bytes()
        );
        let exact = vec![b'a'; CRI_LOG_CHUNK_BYTES];
        let out = enc(StreamKind::Stdout, &exact);
        assert_eq!(out.iter().filter(|&&b| b == b'\n').count(), 1);
        assert!(out.starts_with(format!("{t} stdout F a").as_bytes()));
        let over = vec![b'b'; CRI_LOG_CHUNK_BYTES + 1];
        let out = enc(StreamKind::Stdout, &over);
        let text = String::from_utf8(out).expect("utf8");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            format!("{t} stdout P {}", "b".repeat(CRI_LOG_CHUNK_BYTES))
        );
        assert_eq!(lines[1], format!("{t} stdout F b"));
    }

    /// SEC-1・SUP-14: effective / permitted のどちらかが 0 でなければ、読めない・壊れている場合も含めて拒否する。
    #[test]
    fn cri2_capability_gate() {
        assert!(
            deny_elevated_capabilities(
                "Name:\tx\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n"
            )
            .is_ok()
        );
        for bad in [
            "CapPrm:\t0000000000000000\nCapEff:\t0000000000000002\n",
            "CapPrm:\t0000000000000002\nCapEff:\t0000000000000000\n",
            "CapPrm:\t0000000000000000\n",
            "CapEff:\t0000000000000000\n",
            "CapPrm:\t0000000000000000\nCapEff:\tzzzz\n",
            "CapPrm:\t0000000000000000\nCapEff:\t\n",
            "",
        ] {
            let e = deny_elevated_capabilities(bad).expect_err(bad);
            assert_eq!(e.code(), ErrorCode::Unimplemented, "{bad:?}");
        }
    }

    /// 常に許可する関門（確定の関数をそのまま呼ぶ）。
    fn allow(f: &mut dyn FnMut()) -> bool {
        f();
        true
    }

    /// 5 秒の期限・常に許可で開き直す（試験の既定。期限・許可の個別の試験は直接 `reopen` を呼ぶ）。
    fn reopen_now(sink: &dyn LogSink) -> Result<(), TraitError> {
        sink.reopen(Instant::now() + Duration::from_secs(5), &allow)
            .map(drop)
    }

    /// 試験の同期点の待ち上限（到達しなければ、どの点か示して失敗する。REPAIR-5）。
    const SYNC_WAIT: Duration = Duration::from_secs(5);

    struct Recorder(Mutex<Vec<String>>, bool);

    impl LogSink for Recorder {
        fn append(&self, stream: StreamKind, line: &[u8]) -> Result<(), TraitError> {
            self.0.lock().expect("lock").push(format!(
                "{} {}",
                stream.as_str(),
                String::from_utf8_lossy(line)
            ));
            if self.1 {
                Err(internal("fail"))
            } else {
                Ok(())
            }
        }
    }

    /// CRI-2・SUP-4: tee は両方へ書き、片方が失敗しても他方への書き込みを続け（Ok）、両方失敗で Err を返す。
    #[test]
    fn cri2_tee_continues_with_healthy_sink_after_one_fails() {
        let a = Arc::new(Recorder(Mutex::new(Vec::new()), false));
        let b = Arc::new(Recorder(Mutex::new(Vec::new()), false));
        let tee = TeeLogSink::new(a.clone(), b.clone());
        tee.append(StreamKind::Stdout, b"x").expect("ok");
        assert_eq!(a.0.lock().expect("lock").clone(), ["stdout x"]);
        assert_eq!(b.0.lock().expect("lock").clone(), ["stdout x"]);
        assert_eq!(tee.failed_codes(), [None, None]);

        // 副（CRI ログ）が失敗しても主は継続し、失敗した副は以後呼ばれない。
        let bad = Arc::new(Recorder(Mutex::new(Vec::new()), true));
        let good = Arc::new(Recorder(Mutex::new(Vec::new()), false));
        let tee = TeeLogSink::new(good.clone(), bad.clone());
        tee.append(StreamKind::Stderr, b"y").expect("primary ok");
        tee.append(StreamKind::Stderr, b"z").expect("primary ok");
        tee.flush().expect("flush ok");
        assert_eq!(
            good.0.lock().expect("lock").clone(),
            ["stderr y", "stderr z"]
        );
        // 自分で失敗状態を持たない通常の副は、最初の失敗を Tee が記録し、以後呼ばない。
        assert_eq!(bad.0.lock().expect("lock").clone(), ["stderr y"]);
        assert_eq!(tee.failed_codes(), [None, Some(ErrorCode::Internal)]);

        // 逆方向（主が失敗しても副は継続）。
        let bad = Arc::new(Recorder(Mutex::new(Vec::new()), true));
        let good = Arc::new(Recorder(Mutex::new(Vec::new()), false));
        let tee = TeeLogSink::new(bad.clone(), good.clone());
        tee.append(StreamKind::Stdout, b"p").expect("secondary ok");
        tee.append(StreamKind::Stdout, b"q").expect("secondary ok");
        assert_eq!(good.0.lock().expect("lock").len(), 2);
        assert_eq!(bad.0.lock().expect("lock").len(), 1);
        assert_eq!(tee.failed_codes(), [Some(ErrorCode::Internal), None]);

        // 両方失敗したときだけ Err。
        let b1 = Arc::new(Recorder(Mutex::new(Vec::new()), true));
        let b2 = Arc::new(Recorder(Mutex::new(Vec::new()), true));
        let tee = TeeLogSink::new(b1, b2);
        assert!(tee.append(StreamKind::Stdout, b"r").is_err());
        assert!(tee.append(StreamKind::Stdout, b"s").is_err());
    }

    /// CRI-2・SUP-7・#4652: 開き直し前に始まった副の `append` の失敗が、開き直しの後に記録されても副は止まらない（交錯の再現）。
    #[test]
    fn cri2_tee_reopen_ignores_failure_from_append_started_before_reopen() {
        use std::sync::mpsc::{Receiver, Sender, channel};

        struct Gate {
            entered: Mutex<Sender<()>>,
            release: Mutex<Receiver<()>>,
            fail_next: Mutex<bool>,
            got: Mutex<Vec<Vec<u8>>>,
        }
        impl LogSink for Gate {
            fn append(&self, _s: StreamKind, line: &[u8]) -> Result<(), TraitError> {
                let fail = std::mem::replace(&mut *self.fail_next.lock().expect("lock"), false);
                if fail {
                    self.entered.lock().expect("lock").send(()).expect("send");
                    self.release
                        .lock()
                        .expect("lock")
                        .recv_timeout(SYNC_WAIT)
                        .expect("sync point not reached: release signal for the stalled append");
                    return Err(internal("old state"));
                }
                self.got.lock().expect("lock").push(line.to_vec());
                Ok(())
            }
            fn reopen(&self, _: Instant, _: ReopenGate<'_>) -> Result<RetiredWriter, TraitError> {
                Ok(RetiredWriter::default())
            }
            // CRI ログの sink と同じく自分で失敗状態を持つ副（Tee は失敗を固定しない）。
            fn owns_failure_state(&self) -> bool {
                true
            }
        }

        let (entered_tx, entered_rx) = channel();
        let (release_tx, release_rx) = channel();
        let gate = Arc::new(Gate {
            entered: Mutex::new(entered_tx),
            release: Mutex::new(release_rx),
            fail_next: Mutex::new(true),
            got: Mutex::new(Vec::new()),
        });
        let primary = Arc::new(Recorder(Mutex::new(Vec::new()), false));
        let tee = Arc::new(TeeLogSink::new(primary, gate.clone()));
        let t = tee.clone();
        let h = std::thread::spawn(move || t.append(StreamKind::Stdout, b"old"));
        entered_rx
            .recv_timeout(SYNC_WAIT)
            .expect("sync point not reached: append did not reach the secondary sink");
        // 古い状態への append が副の中で止まっている間に開き直しが成功する。
        reopen_now(tee.as_ref()).expect("reopen");
        release_tx.send(()).expect("release");
        h.join().expect("join").expect("primary keeps ok");
        assert_eq!(tee.failed_codes(), [None, None]);
        tee.append(StreamKind::Stdout, b"new").expect("append");
        assert_eq!(gate.got.lock().expect("lock").clone(), [b"new".to_vec()]);
    }

    /// CRI-2・SUP-4・#4652: 自分で失敗状態を持たない通常の副は、最初の失敗を Tee が記録して以後呼ばず、通知は 1 回だけ
    /// （副の最初の失敗後に主が書き続けても、副の呼び出し回数・記録は増えない）。両方失敗したら `Err`。
    #[test]
    fn cri2_4652_ordinary_secondary_failure_is_recorded_once_and_not_called_again() {
        let primary = Arc::new(Recorder(Mutex::new(Vec::new()), false));
        let bad = Arc::new(Recorder(Mutex::new(Vec::new()), true));
        assert!(!bad.owns_failure_state());
        let tee = TeeLogSink::new(primary.clone(), bad.clone());
        for line in [b"1", b"2", b"3"] {
            tee.append(StreamKind::Stdout, line).expect("primary ok");
        }
        tee.flush().expect("flush");
        assert_eq!(bad.0.lock().expect("lock").clone(), ["stdout 1"]);
        assert_eq!(primary.0.lock().expect("lock").len(), 3);
        assert_eq!(tee.failed_codes(), [None, Some(ErrorCode::Internal)]);
    }

    /// CRI-2・SUP-7・#4652: 副が自分で状態を持つ（`CriFileSink`）とき、主と副の両方が受理しなかった行は未受理
    /// （`discarded_lines`・`error_code`）に載り、捕捉は止まらず、開き直しの後に新しいファイルへ再開する。
    #[cfg(target_os = "linux")]
    #[test]
    fn cri2_4652_capture_resumes_after_both_outputs_failed_and_reopen() {
        use crate::logs::{LogCapture, OutputStreams, ReaderBudget};
        use fandhe_container_core::traits::ContainerLogPath;
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;

        let root = crate::test_root::test_root_at(std::env::temp_dir().join(format!(
            "fc-crilog-resume-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        )));
        let dir = std::fs::canonicalize(&root).expect("canon");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).expect("chmod");
        let path = ContainerLogPath::new(format!("{}/0.log", dir.display())).expect("path");
        let rotated = dir.join("0.log.1");
        // 1 行（42 バイト）で上限に達する CRI ログ。主は最初から失敗する。
        let cri = Arc::new(CriFileSink::open_with_limit(&path, 42).expect("open"));
        let primary = Arc::new(Recorder(Mutex::new(Vec::new()), true));
        let tee = Arc::new(TeeLogSink::new(primary, cri.clone()));
        let (out_r, mut out_w) = std::io::pipe().expect("pipe");
        let cap = LogCapture::start(
            OutputStreams::new(&ReaderBudget::with_max_limit(), Some(Box::new(out_r)), None),
            tee.clone(),
        )
        .expect("start");
        let wait_for = |what: &str, cond: &dyn Fn() -> bool| {
            let until = Instant::now() + SYNC_WAIT;
            while !cond() {
                assert!(Instant::now() < until, "sync point not reached: {what}");
                std::thread::sleep(Duration::from_millis(2));
            }
        };
        out_w.write_all(b"x\ny\n").expect("write");
        // 主は 1 行目で失敗、CRI は 2 行目で上限に達する（両方失敗）。それでも捕捉は止まらない。
        wait_for("both outputs failed", &|| {
            tee.failed_codes()
                == [
                    Some(ErrorCode::Internal),
                    Some(ErrorCode::ResourceExhausted),
                ]
        });
        std::fs::rename(path.as_str(), &rotated).expect("rename");
        reopen_now(tee.as_ref()).expect("reopen");
        assert_eq!(tee.failed_codes()[1], None);
        out_w.write_all(b"z\n").expect("write after reopen");
        wait_for("line after reopen reached the new file", &|| {
            cri.flush().is_ok()
                && std::fs::read_to_string(path.as_str())
                    .map(|t| t.ends_with(" stdout F z\n"))
                    .unwrap_or(false)
        });
        drop(out_w);
        let sum = cap.drain(Duration::from_secs(5)).expect("drain");
        let stdout = sum.stdout().expect("stdout summary");
        assert_eq!(stdout.lines(), 3);
        assert_eq!(stdout.discarded_lines(), 1, "only y reached no destination");
        assert_eq!(stdout.error_code(), Some(ErrorCode::ResourceExhausted));
        let old = std::fs::read_to_string(&rotated).expect("old");
        assert_eq!(old.lines().count(), 1);
        assert!(old.ends_with(" stdout F x\n"), "{old}");
    }

    /// CRI-2・REPAIR-4・#4652: 主が失敗し、自分で失敗状態を持つ副も受理しない間の N 行は `Unaccepted`（副のコード）として
    /// 捕捉に数えられ（`discarded_lines == N`）、捕捉は止まらず、副の開き直しの後の行は副へ届く（3 OS で動く模擬の副）。
    #[test]
    fn cri2_4652_tee_returns_unaccepted_when_no_destination_accepts() {
        use crate::logs::{LogCapture, OutputStreams, ReaderBudget};
        use std::io::Write as _;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        /// `broken` の間は `Unavailable` で受理せず、`reopen` で解除される副。
        struct Owned {
            broken: AtomicBool,
            calls: AtomicU64,
            got: Mutex<Vec<String>>,
        }
        impl LogSink for Owned {
            fn append(&self, _s: StreamKind, line: &[u8]) -> Result<(), TraitError> {
                // 受理・拒否が決まってから数える（試験は数で同期し、その直後に開き直すため）。
                let result = if self.broken.load(Ordering::SeqCst) {
                    Err(TraitError::new(ErrorCode::Unavailable, "broken"))
                } else {
                    self.got
                        .lock()
                        .expect("lock")
                        .push(String::from_utf8_lossy(line).into_owned());
                    Ok(())
                };
                self.calls.fetch_add(1, Ordering::SeqCst);
                result
            }
            fn reopen(
                &self,
                _deadline: Instant,
                gate: ReopenGate<'_>,
            ) -> Result<RetiredWriter, TraitError> {
                gate(&mut || self.broken.store(false, Ordering::SeqCst));
                Ok(RetiredWriter::default())
            }
            fn owns_failure_state(&self) -> bool {
                true
            }
        }

        // 直接の呼び出し: どちらかが受理すれば Accepted、どちらも受理しなければ副のコードの Unaccepted。
        let primary = Arc::new(Recorder(Mutex::new(Vec::new()), true));
        let owned = Arc::new(Owned {
            broken: AtomicBool::new(false),
            calls: AtomicU64::new(0),
            got: Mutex::new(Vec::new()),
        });
        let tee = Arc::new(TeeLogSink::new(primary, owned.clone()));
        let whole = LinePart {
            index: 0,
            end: PartEnd::Lf,
            head: &[],
            at: SystemTime::UNIX_EPOCH,
        };
        assert_eq!(
            tee.append_part_outcome(StreamKind::Stdout, b"a", whole)
                .expect("ok"),
            SinkOutcome::Accepted
        );
        owned.broken.store(true, Ordering::SeqCst);
        assert_eq!(
            tee.append_part_outcome(StreamKind::Stdout, b"b", whole)
                .expect("ok"),
            SinkOutcome::Unaccepted(ErrorCode::Unavailable)
        );
        let e = tee
            .append(StreamKind::Stdout, b"c")
            .expect_err("legacy entry");
        assert_eq!(e.code(), ErrorCode::Unavailable);

        // 捕捉を通す: N 行は数えられ、開き直しの後の行は副へ届く。
        const N: u64 = 4;
        let (out_r, mut out_w) = std::io::pipe().expect("pipe");
        let cap = LogCapture::start(
            OutputStreams::new(&ReaderBudget::with_max_limit(), Some(Box::new(out_r)), None),
            tee.clone(),
        )
        .expect("start");
        for i in 0..N {
            out_w
                .write_all(format!("lost-{i}\n").as_bytes())
                .expect("write");
        }
        // 捕捉が N 行を副へ渡し終えてから開き直す（直接の呼び出しの 3 回を含む）。
        let until = Instant::now() + SYNC_WAIT;
        while owned.calls.load(Ordering::SeqCst) < 3 + N {
            assert!(Instant::now() < until, "sync point not reached: {N} lines");
            std::thread::sleep(Duration::from_millis(2));
        }
        reopen_now(tee.as_ref()).expect("reopen");
        out_w.write_all(b"after\n").expect("write");
        drop(out_w);
        let sum = cap.drain(Duration::from_secs(5)).expect("drain");
        let stdout = sum.stdout().expect("stdout summary");
        assert_eq!(stdout.lines(), N + 1);
        assert_eq!(stdout.discarded_lines(), N);
        assert_eq!(stdout.error_code(), Some(ErrorCode::Unavailable));
        assert_eq!(owned.got.lock().expect("lock").clone(), ["a", "after"]);
    }

    #[cfg(unix)]
    mod file {
        use super::*;
        use fandhe_container_core::traits::ContainerLogPath;
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        use std::path::{Path, PathBuf};
        use std::sync::atomic::{AtomicUsize, Ordering};
        #[cfg(target_os = "linux")]
        use std::time::Instant;

        /// 第 2 要素は残骸を消して作った実体（Drop で後始末する。REPAIR-12）。
        struct Tmp(PathBuf, #[allow(dead_code)] crate::test_root::TestRoot);

        impl Tmp {
            fn new(tag: &str) -> Self {
                static SEQ: AtomicUsize = AtomicUsize::new(0);
                let n = SEQ.fetch_add(1, Ordering::SeqCst);
                let p = std::env::temp_dir()
                    .join(format!("fc-crilog-{tag}-{}-{n}", std::process::id()));
                // 残骸・PID 再利用との衝突を避けるため排他作成し、既存の名前は消さず別名で作る（REPAIR-12）。
                let root = crate::test_root::test_root_at(p);
                let p = root.to_path_buf();
                // check_dir の試験条件として 0750 にする（test_root_at は 0700）。
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o750))
                    .expect("chmod");
                // 一時ディレクトリ自体が symlink 経由（macOS の /var 等）でも root 所有なら許される。
                Self(std::fs::canonicalize(&p).expect("canon"), root)
            }

            fn log(&self, rel: &str) -> ContainerLogPath {
                ContainerLogPath::new(format!("{}/{rel}", self.0.display())).expect("log path")
            }
        }

        fn read(p: &Path) -> String {
            std::fs::read_to_string(p).expect("read")
        }

        /// CRI-2・SUP-4: 総量の上限（既存サイズ込み）を超える書き込みは `ResourceExhausted` で止まり、上限内の分は残る。
        #[test]
        fn cri2_file_sink_stops_at_size_limit() {
            let t = Tmp::new("limit");
            let path = t.log("0.log");
            // 1 行は 30 + " stdout F x\n"(12) = 42 バイト。2 行ぶん（84）だけ許す。
            let sink = CriFileSink::open_with_limit(&path, 84).expect("open");
            sink.append(StreamKind::Stdout, b"x").expect("1");
            sink.append(StreamKind::Stdout, b"y").expect("2");
            let e = sink.append(StreamKind::Stdout, b"z").expect_err("limit");
            assert_eq!(e.code(), ErrorCode::ResourceExhausted);
            assert!(sink.flush().is_err());
            drop(sink);
            let text = read(Path::new(path.as_str()));
            assert_eq!(text.lines().count(), 2);
            // 開き直しても既存サイズから数えるため、上限に達していれば書けない。
            let sink = CriFileSink::open_with_limit(&path, 84).expect("reopen");
            let e = sink.append(StreamKind::Stdout, b"w").expect_err("full");
            assert_eq!(e.code(), ErrorCode::ResourceExhausted);
        }

        /// CRI-2・SUP-7・#4652: 上限到達で止まった CRI ログは、rename の後の `reopen` で新しいファイルへ再開する。
        /// 旧ファイルの内容は変わらず、残りは新しいファイルの大きさから数え直す（既存 42 バイトなら 84 - 42 = 42 で 1 行）。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_reopen_after_limit_resumes_on_new_file() {
            let t = Tmp::new("reopen-limit");
            let path = t.log("0.log");
            let rotated = t.0.join("0.log.1");
            let sink = CriFileSink::open_with_limit(&path, 84).expect("open");
            sink.append(StreamKind::Stdout, b"x").expect("1");
            sink.append(StreamKind::Stdout, b"y").expect("2");
            let e = sink.append(StreamKind::Stdout, b"z").expect_err("limit");
            assert_eq!(e.code(), ErrorCode::ResourceExhausted);
            let before = read(Path::new(path.as_str()));
            std::fs::rename(path.as_str(), &rotated).expect("rename");
            // 新ファイルに 42 バイトの既存内容がある場合（別の経路で先に作られた）も、残りはサイズから数える。
            std::fs::write(path.as_str(), vec![b'.'; 42]).expect("seed");
            reopen_now(&sink).expect("reopen");
            sink.append(StreamKind::Stdout, b"n")
                .expect("one line fits");
            let e = sink
                .append(StreamKind::Stdout, b"m")
                .expect_err("remaining is 42");
            assert_eq!(e.code(), ErrorCode::ResourceExhausted);
            drop(sink);
            assert_eq!(read(&rotated), before);
            let new = read(Path::new(path.as_str()));
            assert_eq!(new.len(), 84);
            assert!(new.ends_with(" stdout F n\n"), "{new}");
        }

        /// CRI-2・SUP-7・#4652: rename 済み（別 inode）で `Active` の `reopen` は旧ファイルのバッファを flush してから
        /// 新ファイルへ切り替える。切り替え後に旧ファイルへは書かず、旧ロックは外れる。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_reopen_after_rename_flushes_old_and_switches() {
            let t = Tmp::new("reopen-rename");
            let path = t.log("0.log");
            let rotated = t.0.join("0.log.1");
            let sink = CriFileSink::open(&path).expect("open");
            sink.append(StreamKind::Stdout, b"old").expect("append");
            std::fs::rename(path.as_str(), &rotated).expect("rename");
            reopen_now(&sink).expect("reopen");
            sink.append(StreamKind::Stderr, b"new").expect("append");
            sink.flush().expect("flush");
            let old_text = read(&rotated);
            let old: Vec<&str> = old_text.lines().collect();
            assert_eq!(old.len(), 1);
            assert!(old[0].ends_with(" stdout F old"), "{}", old[0]);
            let new = read(Path::new(path.as_str()));
            assert_eq!(new.lines().count(), 1);
            assert!(new.ends_with(" stderr F new\n"), "{new}");
            // 旧ファイルの flock は外れている（別の書き手が開ける）。
            drop(
                CriFileSink::open(
                    &ContainerLogPath::new(rotated.display().to_string()).expect("p"),
                )
                .expect("old lock released"),
            );
        }

        /// CRI-2・#4652: rename されていない（同じ inode）`reopen` も成功し、同じ writer のまま追記が続く
        /// （同一プロセスの別 open file description の flock と衝突しない）。残りは変えない（書いた分だけ減ったまま）。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_reopen_same_inode_keeps_appending() {
            let t = Tmp::new("reopen-same");
            let path = t.log("0.log");
            let sink = CriFileSink::open_with_limit(&path, 84).expect("open");
            sink.append(StreamKind::Stdout, b"a").expect("append");
            // 照合に使った fd は応答の後に閉じるため、`RetiredWriter` に入って返る。
            let retired = sink.reopen(in_secs(5), &allow).expect("reopen same inode");
            assert_eq!(format!("{retired:?}"), "RetiredWriter(true)");
            drop(retired);
            sink.append(StreamKind::Stdout, b"b").expect("append");
            let e = sink.append(StreamKind::Stdout, b"c").expect_err("limit 84");
            assert_eq!(e.code(), ErrorCode::ResourceExhausted);
            drop(sink);
            let text = read(Path::new(path.as_str()));
            assert_eq!(text.lines().count(), 2);
            assert!(text.lines().next().expect("l").ends_with(" stdout F a"));
        }

        /// CRI-2・#4652: `Failed` からの再開は、同じ inode でも（失敗時に旧 writer が閉じられ旧ロックが外れているため）成功する。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_reopen_from_failed_same_inode_resumes() {
            let t = Tmp::new("reopen-failed");
            let path = t.log("0.log");
            let sink = CriFileSink::open_with_limit(&path, 42).expect("open");
            sink.append(StreamKind::Stdout, b"x").expect("1");
            assert!(sink.append(StreamKind::Stdout, b"y").is_err());
            assert!(sink.flush().is_err(), "failed state");
            reopen_now(&sink).expect("reopen");
            // 既存 42 バイトで上限 42: 残り 0 のため書けないが、失敗状態ではなく上限の判定に戻る。
            let e = sink.append(StreamKind::Stdout, b"z").expect_err("full");
            assert_eq!(e.code(), ErrorCode::ResourceExhausted);
            assert_eq!(read(Path::new(path.as_str())).lines().count(), 1);
        }

        /// CRI-2・#4652: 同じ inode の開き直しで内部ロックを外している間に writer が `Failed` へ移っても、開き直しは断らず
        /// 失敗状態を解除する（旧 writer は drop 済みのため別 inode と同じ手順で開く）。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_reopen_same_inode_recovers_when_sink_fails_mid_window() {
            let t = Tmp::new("reopen-mid-fail");
            let path = t.log("0.log");
            let sink = Arc::new(CriFileSink::open_with_limit(&path, 84).expect("open"));
            sink.append(StreamKind::Stdout, b"x").expect("1");
            let weak = Arc::downgrade(&sink);
            let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let f2 = Arc::clone(&fired);
            *sink.faults.before_commit.lock().expect("lock") = Some(Box::new(move |_| {
                if f2.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                let s = weak.upgrade().expect("sink alive");
                s.append(StreamKind::Stdout, b"y").expect("2");
                assert!(s.append(StreamKind::Stdout, b"z").is_err(), "limit 84");
                assert!(s.flush().is_err(), "failed state in the window");
            }));
            reopen_now(&*sink).expect("reopen recovers the failed sink");
            assert!(fired.load(std::sync::atomic::Ordering::SeqCst), "hook ran");
            // 失敗状態は解除され、上限の判定（既存 84 バイトで残り 0）に戻る。
            sink.flush().expect("active again");
            let e = sink.append(StreamKind::Stdout, b"w").expect_err("full");
            assert_eq!(e.code(), ErrorCode::ResourceExhausted);
            assert_eq!(read(Path::new(path.as_str())).lines().count(), 2);
        }

        /// SEC-1・CRI-2・#4652: 開き直せない（親が消えた・最終要素が symlink・別の書き手がロック）ときは状態を変えず `Err`。
        /// 親ディレクトリも新しいファイルも作らない。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_failed_reopen_changes_nothing_and_creates_nothing() {
            let t = Tmp::new("reopen-fail");
            let path = t.log("sub/0.log");
            let sink = CriFileSink::open(&path).expect("open");
            sink.append(StreamKind::Stdout, b"one").expect("append");
            let sub = t.0.join("sub");
            let moved = t.0.join("moved");
            std::fs::rename(&sub, &moved).expect("rename dir");
            let e = reopen_now(&sink).expect_err("parent gone");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert!(!sub.exists(), "the parent must not be recreated");
            // 旧 writer は生きている。
            sink.append(StreamKind::Stdout, b"two")
                .expect("still active");
            sink.flush().expect("flush");
            assert_eq!(read(&moved.join("0.log")).lines().count(), 2);

            // 最終要素が symlink に差し替えられた。
            std::fs::create_dir(&sub).expect("mkdir");
            std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o750)).expect("chmod");
            let target = t.0.join("target.txt");
            std::fs::write(&target, b"keep").expect("write");
            symlink(&target, sub.join("0.log")).expect("symlink");
            let e = reopen_now(&sink).expect_err("symlink");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(read(&target), "keep");
            sink.append(StreamKind::Stdout, b"three")
                .expect("still active");

            // 別の書き手がロックしているファイル。
            std::fs::remove_file(sub.join("0.log")).expect("rm");
            let other = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(sub.join("0.log"))
                .expect("create");
            other.lock().expect("lock");
            let e = reopen_now(&sink).expect_err("locked by another");
            assert_eq!(
                e.message(),
                "cri log file is already in use by another writer"
            );
            sink.append(StreamKind::Stdout, b"four")
                .expect("still active");
            drop(other);
        }

        /// CRI-2・SUP-7・#4652: `TeeLogSink::reopen` は CRI 側の失敗の記録を解除し、上限で止まった CRI ログだけが再開する。
        /// CRI ログを持たない sink を副にすると `Unimplemented`（記録は変えない）。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_tee_reopen_clears_cri_failure_flag() {
            let t = Tmp::new("tee-reopen");
            let path = t.log("0.log");
            let rotated = t.0.join("0.log.1");
            let primary = Arc::new(Recorder(Mutex::new(Vec::new()), false));
            let tee = TeeLogSink::new(
                primary.clone(),
                Arc::new(CriFileSink::open_with_limit(&path, 42).expect("open")),
            );
            tee.append(StreamKind::Stdout, b"x").expect("1");
            tee.append(StreamKind::Stdout, b"y")
                .expect("primary keeps going");
            assert_eq!(
                tee.failed_codes(),
                [None, Some(ErrorCode::ResourceExhausted)]
            );
            std::fs::rename(path.as_str(), &rotated).expect("rename");
            reopen_now(&tee).expect("reopen");
            assert_eq!(tee.failed_codes(), [None, None]);
            tee.append(StreamKind::Stdout, b"z").expect("resumed");
            tee.flush().expect("flush");
            assert!(read(Path::new(path.as_str())).ends_with(" stdout F z\n"));
            assert_eq!(primary.0.lock().expect("lock").len(), 3);

            let none = TeeLogSink::new(
                Arc::new(Recorder(Mutex::new(Vec::new()), false)),
                Arc::new(Recorder(Mutex::new(Vec::new()), false)),
            );
            let e = reopen_now(&none).expect_err("no cri file");
            assert_eq!(e.code(), ErrorCode::Unimplemented);
        }

        /// ディレクトリの中の名前（整列済み）。一時ファイルの残りと元のパスの有無を照合する。
        #[cfg(target_os = "linux")]
        fn names(dir: &Path) -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(dir)
                .expect("read_dir")
                .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        }

        #[cfg(target_os = "linux")]
        fn in_secs(n: u64) -> Instant {
            Instant::now() + Duration::from_secs(n)
        }

        /// REPAIR-5・#4652: 別の書き手がロックしている既存ファイルへの開き直しは、ロックの猶予（250 ms）の途中でも要求の
        /// 期限で打ち切り、`Timeout` を返す（期限切れを「別の書き手」の拒否に変えない）。旧 writer はそのまま使える。
        #[cfg(target_os = "linux")]
        #[test]
        fn repair5_4652_lock_retry_stops_at_reopen_deadline() {
            let (_t, path, rotated, sink) = rotated_sink("reopen-lock-deadline");
            let other = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(path.as_str())
                .expect("create");
            other.lock().expect("lock");
            let started = Instant::now();
            let e = sink
                .reopen(started + Duration::from_millis(60), &allow)
                .expect_err("timeout");
            let elapsed = started.elapsed();
            assert_eq!(e.code(), ErrorCode::Timeout);
            assert_eq!(e.message(), "cri log reopen deadline exceeded");
            assert!(elapsed < Duration::from_millis(200), "elapsed {elapsed:?}");
            sink.append(StreamKind::Stdout, b"old").expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(read(&rotated).lines().count(), 1);
            drop(other);
        }

        /// 試験の準備: パスを rename して旧ファイルを `0.log.1` に移した、CRI ログの sink。
        #[cfg(target_os = "linux")]
        fn rotated_sink(tag: &str) -> (Tmp, ContainerLogPath, PathBuf, CriFileSink) {
            let t = Tmp::new(tag);
            let path = t.log("0.log");
            let rotated = t.0.join("0.log.1");
            let sink = CriFileSink::open(&path).expect("open");
            std::fs::rename(path.as_str(), &rotated).expect("rename");
            (t, path, rotated, sink)
        }

        /// CRI-2・SEC-1・#4652: 作って検証・ロックした fd が、公開された名前のファイルそのもの（同じ dev / ino）で、
        /// 新しい writer の書き込みがそのパスに現れる（一時名・hard link を経由しないため名前は 1 つだけ）。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_published_file_is_the_verified_inode() {
            use std::os::unix::fs::MetadataExt as _;
            let (t, path, rotated, sink) = rotated_sink("reopen-ino");
            reopen_now(&sink).expect("reopen");
            assert_eq!(names(&t.0), ["0.log", "0.log.1"]);
            let at_path = std::fs::symlink_metadata(path.as_str()).expect("stat");
            let (dev, ino) = match &*sink.inner.lock().expect("lock") {
                Inner::Active { writer, .. } => {
                    let m = writer.get_ref().metadata().expect("fstat");
                    (m.dev(), m.ino())
                }
                Inner::Failed => panic!("must be active"),
            };
            assert_eq!((dev, ino), (at_path.dev(), at_path.ino()));
            assert_eq!(at_path.nlink(), 1, "no temporary name or hard link");
            assert_eq!(at_path.mode() & 0o7777 & !0o640, 0, "mode within 0640");
            sink.append(StreamKind::Stdout, b"new").expect("append");
            sink.flush().expect("flush");
            assert!(read(Path::new(path.as_str())).ends_with(" stdout F new\n"));
            assert_eq!(read(&rotated), "");
        }

        /// CRI-2・SEC-1・#4652: 親の検査は `check_dir` の実体パスではなく元のパスを `O_NOFOLLOW` で辿る。root 所有の
        /// symlink の祖先（`/proc/self`）を含むパスは拒否し、同じディレクトリを実体パス（`/proc/<pid>`）で渡せば通る。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_verified_dir_does_not_follow_root_owned_symlink_ancestor() {
            assert!(open_verified_dir(Path::new("/proc/self/fd")).is_err());
            let real = std::path::PathBuf::from(format!("/proc/{}/fd", std::process::id()));
            assert!(open_verified_dir(&real).is_ok());
        }

        /// CRI-2・SEC-1・#4652: 開き直しの途中（確定の前の照合の前）に親ディレクトリが移され、元の位置に別のディレクトリが
        /// 置かれたら、書き込み先と元のパスが分かれるため確定しない（`FailedPrecondition`）。作ったファイルは移された先から
        /// 外し、元の位置の新しいディレクトリには何も作らない。旧 writer は生きている。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_reopen_rejects_parent_replaced_before_commit() {
            let t = Tmp::new("reopen-parent");
            let path = t.log("sub/0.log");
            let sink = CriFileSink::open(&path).expect("open");
            let sub = t.0.join("sub");
            let moved = t.0.join("moved");
            std::fs::rename(path.as_str(), sub.join("0.log.1")).expect("rotate");
            let (s2, m2) = (sub.clone(), moved.clone());
            *sink.faults.before_commit.lock().expect("lock") = Some(Box::new(move |_| {
                std::fs::rename(&s2, &m2).expect("move the parent");
                std::fs::create_dir(&s2).expect("mkdir");
                std::fs::set_permissions(&s2, std::fs::Permissions::from_mode(0o750))
                    .expect("chmod");
            }));
            let e = sink
                .reopen(in_secs(5), &allow)
                .expect_err("parent replaced");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert!(names(&sub).is_empty());
            assert_eq!(names(&moved), ["0.log.1"]);
            sink.append(StreamKind::Stdout, b"old").expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(read(&moved.join("0.log.1")).lines().count(), 1);
        }

        /// CRI-2・SUP-7・#4652: 新しいファイルは名前の無いまま（`O_TMPFILE`）ロックと旧 writer の flush を済ませ、
        /// 名前を付ける直前まで元の名前に現れない。公開の前に失敗すれば（旧 writer の flush の失敗）何も作らない。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_tmpfile_is_not_visible_until_publish() {
            let (t, path, rotated, sink) = rotated_sink("reopen-tmpfile");
            let target = PathBuf::from(path.as_str());
            let seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let s2 = seen.clone();
            *sink.faults.before_publish.lock().expect("lock") = Some(Box::new(move |p| {
                assert_eq!(p, target);
                assert!(
                    !p.exists(),
                    "the new log must not be visible before publish"
                );
                s2.store(true, Ordering::SeqCst);
            }));
            sink.append(StreamKind::Stdout, b"a").expect("buffered");
            sink.faults.flush.store(true, Ordering::SeqCst);
            let e = sink.reopen(in_secs(5), &allow).expect_err("flush failed");
            assert_eq!(e.message(), "cri log flush failed");
            assert!(!seen.load(Ordering::SeqCst), "failed before publish");
            assert_eq!(names(&t.0), ["0.log.1"]);
            reopen_now(&sink).expect("reopen");
            assert!(seen.load(Ordering::SeqCst));
            assert_eq!(names(&t.0), ["0.log", "0.log.1"]);
            sink.append(StreamKind::Stdout, b"b").expect("new writer");
            sink.flush().expect("flush");
            assert!(read(&rotated).ends_with(" stdout F a\n"));
            assert!(read(Path::new(path.as_str())).ends_with(" stdout F b\n"));
        }

        /// CRI-2・SUP-7・#4924: `O_TMPFILE` に対応しない FS では、新しいログを作らずに `FailedPrecondition` で拒否する
        /// （元の名前にも退避名にもファイルが無い）。旧 writer は生きている。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4924_reopen_without_tmpfile_creates_nothing() {
            let (t, _path, rotated, sink) = rotated_sink("reopen-notmpfile");
            sink.faults.no_tmpfile.store(true, Ordering::SeqCst);
            let e = sink.reopen(in_secs(5), &allow).expect_err("no O_TMPFILE");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(
                e.message(),
                "cri log reopen requires O_TMPFILE and RENAME_NOREPLACE support on the log filesystem"
            );
            assert_eq!(names(&t.0), ["0.log.1"]);
            sink.append(StreamKind::Stdout, b"still")
                .expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(read(&rotated).lines().count(), 1);
        }

        /// CRI-2・SUP-7・#4924: 公開の `RENAME_NOREPLACE` が使えない FS では、元の名前にも退避名にも何も残さず、
        /// `O_TMPFILE` 非対応と同じ文言で拒否する（公開した後に外せない道を作らない）。旧 writer は生きている。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4924_reopen_without_rename_noreplace_publishes_nothing() {
            let (t, path, rotated, sink) = rotated_sink("reopen-norename");
            sink.faults
                .no_rename_noreplace
                .store(true, Ordering::SeqCst);
            let e = sink
                .reopen(in_secs(5), &allow)
                .expect_err("no RENAME_NOREPLACE");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(
                e.message(),
                "cri log reopen requires O_TMPFILE and RENAME_NOREPLACE support on the log filesystem"
            );
            assert_eq!(names(&t.0), ["0.log.1"]);
            assert!(!Path::new(path.as_str()).exists());
            sink.append(StreamKind::Stdout, b"still")
                .expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(read(&rotated).lines().count(), 1);
        }

        /// CRI-2・SUP-7・#4652: 作る直前に他者が公開先を作っていたら（`EEXIST`）、それを上書きせず既存のファイルとして
        /// 開き直す（既存の内容 42 バイトは上限の数え直しに入る）。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_reopen_uses_concurrently_created_target() {
            let t = Tmp::new("reopen-race");
            let path = t.log("0.log");
            let rotated = t.0.join("0.log.1");
            let sink = CriFileSink::open_with_limit(&path, 84).expect("open");
            std::fs::rename(path.as_str(), &rotated).expect("rename");
            let target = PathBuf::from(path.as_str());
            *sink.faults.before_create.lock().expect("lock") = Some(Box::new(move |p| {
                assert_eq!(p, target);
                std::fs::write(p, vec![b'.'; 42]).expect("seed");
            }));
            reopen_now(&sink).expect("reopen");
            assert_eq!(names(&t.0), ["0.log", "0.log.1"]);
            sink.append(StreamKind::Stdout, b"n").expect("one fits");
            let e = sink
                .append(StreamKind::Stdout, b"m")
                .expect_err("remaining is 42");
            assert_eq!(e.code(), ErrorCode::ResourceExhausted);
            drop(sink);
            let text = read(Path::new(path.as_str()));
            assert_eq!(text.len(), 84);
            assert!(text.starts_with(&".".repeat(42)), "{text}");
        }

        /// SEC-1・CRI-2・#4652: 公開先が別の inode へのハードリンク（リンク 2 本）なら、それへ書き込み先を移さず
        /// `FailedPrecondition` で拒否する。旧 writer は残り、リンク先の内容は変わらない。
        #[cfg(target_os = "linux")]
        #[test]
        fn sec1_4652_reopen_rejects_hard_linked_existing_file() {
            let (t, path, rotated, sink) = rotated_sink("reopen-hardlink");
            let outside = t.0.join("outside");
            std::fs::write(&outside, b"keep").expect("seed");
            std::fs::hard_link(&outside, path.as_str()).expect("link");
            let e = sink.reopen(in_secs(5), &allow).expect_err("hard link");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(e.message(), "cri log file cannot be opened");
            sink.append(StreamKind::Stdout, b"still")
                .expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(read(&rotated).lines().count(), 1);
            assert_eq!(read(&outside), "keep");
        }

        /// CRI-2・REPAIR-5・#4652: 別 inode への切り替えの成功は、旧 writer を `RetiredWriter` として返し、呼び出し元が
        /// drop するまで旧 fd（と flock）を閉じない（close(2) を応答の経路から外す）。drop の後は旧ファイルを開ける。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_retired_writer_keeps_old_fd_until_dropped() {
            let (_t, _path, rotated, sink) = rotated_sink("reopen-retired");
            let retired = sink.reopen(in_secs(5), &allow).expect("reopen");
            let old_path = ContainerLogPath::new(rotated.display().to_string()).expect("p");
            let Err(e) = CriFileSink::open(&old_path) else {
                panic!("old lock must still be held");
            };
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            drop(retired);
            drop(CriFileSink::open(&old_path).expect("old lock released"));
        }

        /// CRI-2・#4652: 確定の直前に元の名前が別の inode へ移されていたら（rename を注入）、切り替えずに
        /// `FailedPrecondition` で返す。旧 writer は残り、移された先のファイルは消さない。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_reopen_rejects_name_moved_before_commit() {
            let (t, path, rotated, sink) = rotated_sink("reopen-moved");
            let moved = t.0.join("moved");
            let m = moved.clone();
            *sink.faults.before_commit.lock().expect("lock") = Some(Box::new(move |p| {
                std::fs::rename(p, &m).expect("move");
            }));
            let e = sink.reopen(in_secs(5), &allow).expect_err("moved");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(e.message(), "cri log file cannot be opened");
            assert_eq!(names(&t.0), ["0.log.1", "moved"]);
            assert!(!Path::new(path.as_str()).exists());
            sink.append(StreamKind::Stdout, b"still")
                .expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(read(&rotated).lines().count(), 1);
        }

        /// 試験用: `after_verify` の呼ばれた回数を数え、`slow(n)` が真の回だけ [`VERIFY_FRESH`] より長く止まり、最初の回だけ
        /// 対象を `move_to` へ移すフックを付ける。
        #[cfg(target_os = "linux")]
        fn slow_after_verify(
            sink: &CriFileSink,
            slow: fn(u32) -> bool,
            move_to: Option<PathBuf>,
        ) -> std::sync::Arc<std::sync::atomic::AtomicU32> {
            let calls = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
            let c = calls.clone();
            *sink.faults.after_verify.lock().expect("lock") = Some(Box::new(move |p| {
                let n = c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n == 0
                    && let Some(to) = move_to.as_ref()
                {
                    std::fs::rename(p, to).expect("move");
                }
                if slow(n) {
                    std::thread::sleep(VERIFY_FRESH + Duration::from_millis(30));
                }
            }));
            calls
        }

        /// CRI-2・REPAIR-5・#4652: 照合の後のロックの待ち・flush が [`VERIFY_FRESH`] を超えた間に名前を移されたら、
        /// 照合し直して確定しない（照合の前の名前のまま確定しない）。旧 writer は生きている。
        #[cfg(target_os = "linux")]
        #[test]
        fn repair5_4652_slow_flush_after_verify_reverifies_moved_name() {
            let (t, path, rotated, sink) = rotated_sink("reverify-moved");
            let m = t.0.join("moved");
            let calls = slow_after_verify(&sink, |n| n == 0, Some(m));
            let e = sink.reopen(in_secs(5), &allow).expect_err("moved");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(e.message(), "cri log file cannot be opened");
            assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert_eq!(names(&t.0), ["0.log.1", "moved"]);
            assert!(!Path::new(path.as_str()).exists());
            sink.append(StreamKind::Stdout, b"still")
                .expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(read(&rotated).lines().count(), 1);
        }

        /// CRI-2・REPAIR-5・#4652: 1 回だけ遅れたなら、照合し直した 2 回目で確定し、新しい writer が元のパスへ書く。
        #[cfg(target_os = "linux")]
        #[test]
        fn repair5_4652_slow_once_after_verify_commits_on_retry() {
            let (_t, path, rotated, sink) = rotated_sink("reverify-once");
            let calls = slow_after_verify(&sink, |n| n == 0, None);
            sink.reopen(in_secs(5), &allow).expect("reopen");
            assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
            sink.append(StreamKind::Stdout, b"new").expect("append");
            sink.flush().expect("flush");
            assert_eq!(read(Path::new(path.as_str())).lines().count(), 1);
            assert_eq!(read(&rotated).lines().count(), 0);
        }

        /// REPAIR-5・#4652: 期限を過ぎてからロックが取れても返さない（ロックの下の I/O を期限切れのまま始めない）。
        #[cfg(target_os = "linux")]
        #[test]
        fn repair5_4652_lock_until_refuses_after_deadline_even_if_free() {
            let m = Mutex::new(7u8);
            assert!(lock_until(&m, Instant::now()).is_none());
            let got =
                lock_until(&m, Instant::now() + std::time::Duration::from_secs(5)).map(|g| *g);
            assert_eq!(got, Some(7));
        }

        /// CRI-2・REPAIR-5・#4652: [`VERIFY_ATTEMPTS`] 回とも遅れたら確定せず拒否し（fail-closed）、公開したファイルを外す。
        /// 旧 writer は生きている。
        #[cfg(target_os = "linux")]
        #[test]
        fn repair5_4652_unsettled_verify_is_refused() {
            let (t, path, rotated, sink) = rotated_sink("reverify-unsettled");
            let calls = slow_after_verify(&sink, |_| true, None);
            let e = sink.reopen(in_secs(5), &allow).expect_err("unsettled");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(e.message(), "cri log file cannot be opened");
            assert_eq!(
                calls.load(std::sync::atomic::Ordering::SeqCst),
                VERIFY_ATTEMPTS
            );
            assert_eq!(names(&t.0), ["0.log.1"]);
            assert!(!Path::new(path.as_str()).exists());
            sink.append(StreamKind::Stdout, b"still")
                .expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(read(&rotated).lines().count(), 1);
        }

        /// CRI-2・REPAIR-5・#4652: 確定の関門の待ちで照合が [`VERIFY_FRESH`] を超えたら確定せず、照合からやり直す。
        /// 関門が毎回遅れれば [`VERIFY_ATTEMPTS`] 回で拒否し、公開したファイルを外して何も残さない。
        #[cfg(target_os = "linux")]
        #[test]
        fn repair5_4652_slow_commit_gate_is_refused() {
            let (t, path, rotated, sink) = rotated_sink("slow-gate");
            let slow = |f: &mut dyn FnMut()| {
                std::thread::sleep(VERIFY_FRESH + Duration::from_millis(30));
                f();
                true
            };
            let e = sink.reopen(in_secs(5), &slow).expect_err("stale at commit");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(e.message(), "cri log file cannot be opened");
            assert_eq!(names(&t.0), ["0.log.1"]);
            assert!(!Path::new(path.as_str()).exists());
            sink.append(StreamKind::Stdout, b"still")
                .expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(read(&rotated).lines().count(), 1);
        }

        /// SEC-1・CRI-2・#4652: 祖先の許可の表（root:syslog 0775 の `/var/log` は通し、他人所有・other 書き込み可で
        /// sticky なし・自分所有の group 書き込み可で sticky なしは拒否する）。
        #[cfg(target_os = "linux")]
        #[test]
        fn sec1_4652_ancestor_permission_table() {
            let me = 1000;
            assert!(ancestor_ok(0, 0o40755, me));
            assert!(ancestor_ok(0, 0o40775, me), "/var/log root:syslog 0775");
            assert!(ancestor_ok(0, 0o41777, me), "/tmp");
            assert!(ancestor_ok(me, 0o40750, me));
            assert!(!ancestor_ok(0, 0o40777, me));
            assert!(!ancestor_ok(me, 0o40770, me));
            assert!(ancestor_ok(me, 0o41770, me));
            assert!(!ancestor_ok(2000, 0o40755, me));
        }

        /// CRI-2・#4652: 祖先の走査は `O_PATH` で開くので、読み取り権限の無い検索だけの祖先（ここでは所有者に `r` が無い
        /// `0311`）でも、最初の open と開き直しの両方が通る（`O_RDONLY` で開くと `EACCES` で回転だけが失敗していた）。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_search_only_ancestor_allows_open_and_reopen() {
            use std::os::unix::fs::PermissionsExt as _;
            let t = Tmp::new("search-only");
            let gate = t.0.join("gate");
            let logs = gate.join("logs");
            std::fs::create_dir_all(&logs).expect("mkdir");
            std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o750))
                .expect("chmod logs");
            std::fs::set_permissions(&gate, std::fs::Permissions::from_mode(0o311))
                .expect("chmod gate");
            let path = t.log("gate/logs/0.log");
            let sink = CriFileSink::open(&path).expect("open through a search-only ancestor");
            std::fs::rename(path.as_str(), logs.join("0.log.1")).expect("rename");
            reopen_now(&sink).expect("reopen through a search-only ancestor");
            sink.append(StreamKind::Stdout, b"new").expect("append");
            sink.flush().expect("flush");
            assert!(read(Path::new(path.as_str())).ends_with(" stdout F new\n"));
            // 後始末のため戻す（Tmp の削除は読み取り権限が要る）。
            std::fs::set_permissions(&gate, std::fs::Permissions::from_mode(0o750))
                .expect("chmod back");
        }

        /// SEC-1・CRI-2・#4652: 最初の open も開き直しと同じ祖先の検査を通す。祖先が other に書き込めて
        /// sticky でなければ `FailedPrecondition` で拒否し、ファイルを作らない。sticky なら受ける（開き直しと同じ扱い）。
        /// other 書き込み可を使うのは、root で回しても（祖先が root 所有になっても）拒否が成り立つようにするため。
        #[cfg(target_os = "linux")]
        #[test]
        fn sec1_4652_open_rejects_writable_non_sticky_ancestor() {
            use std::os::unix::fs::PermissionsExt as _;
            let t = Tmp::new("open-ancestor");
            let gw = t.0.join("gw");
            let logs = gw.join("logs");
            std::fs::create_dir_all(&logs).expect("mkdir");
            std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o750))
                .expect("chmod logs");
            std::fs::set_permissions(&gw, std::fs::Permissions::from_mode(0o777))
                .expect("chmod gw");
            let path = t.log("gw/logs/0.log");
            let Err(e) = CriFileSink::open(&path) else {
                panic!("an other-writable non-sticky ancestor must be rejected");
            };
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(e.message(), "cri log file cannot be opened");
            assert!(names(&logs).is_empty());
            std::fs::set_permissions(&gw, std::fs::Permissions::from_mode(0o1777))
                .expect("chmod sticky");
            CriFileSink::open(&path).expect("sticky ancestor is accepted");
            assert_eq!(names(&logs), ["0.log"]);
        }

        /// SEC-1・CRI-2・#4652: 親が無いとき、検査を通らない祖先（group / other が書き込める）の下には親を作らない
        /// （祖先を最後のディレクトリと同じ検査で fd として開いてから、その fd の直下に作る）。書き込みを外せば作って開く。
        #[cfg(target_os = "linux")]
        #[test]
        fn sec1_4652_open_does_not_create_parent_under_unsafe_ancestor() {
            use std::os::unix::fs::PermissionsExt as _;
            let t = Tmp::new("open-mkdir-ancestor");
            let gw = t.0.join("gw");
            std::fs::create_dir(&gw).expect("mkdir");
            std::fs::set_permissions(&gw, std::fs::Permissions::from_mode(0o777))
                .expect("chmod gw");
            let path = t.log("gw/logs/0.log");
            let Err(e) = CriFileSink::open(&path) else {
                panic!("an other-writable non-sticky ancestor must be rejected");
            };
            // 直上の祖先が group / other 書き込み可なのは `check_dir` が拒否する配置で、そのコードのまま。
            assert_eq!(e.code(), ErrorCode::PermissionDenied);
            assert!(names(&gw).is_empty(), "the parent must not be created");
            std::fs::set_permissions(&gw, std::fs::Permissions::from_mode(0o755))
                .expect("chmod 755");
            CriFileSink::open(&path).expect("owner-only ancestor is accepted");
            assert_eq!(names(&gw.join("logs")), ["0.log"]);
        }

        /// SEC-1・CRI-2・#4652: 祖先が group / other に書き込めて sticky でなければ（祖先を差し替えられる）、開き直しは
        /// 親を開かずに `FailedPrecondition` で拒否する（祖先は fd 相対で 1 要素ずつ辿って確かめる）。
        #[cfg(target_os = "linux")]
        #[test]
        fn sec1_4652_reopen_rejects_group_writable_non_sticky_ancestor() {
            use std::os::unix::fs::PermissionsExt as _;
            let t = Tmp::new("reopen-ancestor");
            let gw = t.0.join("gw");
            let logs = gw.join("logs");
            std::fs::create_dir_all(&logs).expect("mkdir");
            // 1 回目の open は通る配置にする（祖先の検査は group の書き込みを拒否する。umask に依らせない）。
            for dir in [&gw, &logs] {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750))
                    .expect("chmod");
            }
            let path = t.log("gw/logs/0.log");
            let sink = CriFileSink::open(&path).expect("open");
            std::fs::rename(path.as_str(), logs.join("0.log.1")).expect("rename");
            std::fs::set_permissions(&gw, std::fs::Permissions::from_mode(0o777))
                .expect("chmod gw");
            let e = sink.reopen(in_secs(5), &allow).expect_err("ancestor");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(names(&logs), ["0.log.1"]);
            // sticky なら受ける（/tmp と同じ扱い）。
            std::fs::set_permissions(&gw, std::fs::Permissions::from_mode(0o1777))
                .expect("chmod sticky");
            reopen_now(&sink).expect("sticky ancestor is accepted");
            assert_eq!(names(&logs), ["0.log", "0.log.1"]);
            std::fs::set_permissions(&gw, std::fs::Permissions::from_mode(0o750))
                .expect("chmod back");
        }

        /// CRI-2・SUP-7・#4652: 確定点（関門）で稼働中でなくなっていたら（終了の割り込みを注入）、
        /// 新しいファイルを残さず、旧 writer を変えない。確定の関数は呼ばれない。kubelet
        /// が失敗の後に回転済みのログを元の名前へ rename で戻すと、回転済みのログは 1 行も欠けず元の名前に残り、
        /// 旧 writer の追記もそこへ続く。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_reopen_refused_at_commit_keeps_rotated_log_and_does_not_switch() {
            let (t, path, rotated, sink) = rotated_sink("reopen-exit");
            let running = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let r = running.clone();
            *sink.faults.before_commit.lock().expect("lock") = Some(Box::new(move |_| {
                r.store(false, Ordering::SeqCst);
            }));
            let gate = |f: &mut dyn FnMut()| {
                if running.load(Ordering::SeqCst) {
                    f();
                    true
                } else {
                    false
                }
            };
            let e = sink
                .reopen(in_secs(5), &gate)
                .expect_err("exited in between");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(e.message(), "cri log reopen is no longer permitted");
            assert_eq!(names(&t.0), ["0.log.1"]);
            sink.append(StreamKind::Stdout, b"old").expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(read(&rotated).lines().count(), 1);
            // kubelet の後始末: 回転済みのログを元の名前へ戻す。
            std::fs::rename(&rotated, path.as_str()).expect("rename back");
            sink.append(StreamKind::Stdout, b"after")
                .expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(names(&t.0), ["0.log"]);
            assert_eq!(read(Path::new(path.as_str())).lines().count(), 2);
        }

        /// CRI-2・SEC-1・#4652: 確定しなかったときの後始末は、自分が作った inode のときだけ消す。
        /// 名前が他者のファイルに差し替わっていたら、それには触れない（差し替えは確定の直前の名前の照合が
        /// 先に拒否する）。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_cleanup_does_not_remove_someone_elses_file() {
            let (t, path, rotated, sink) = rotated_sink("reopen-foreign");
            let target = PathBuf::from(path.as_str());
            *sink.faults.before_commit.lock().expect("lock") = Some(Box::new(move |p| {
                assert_eq!(p, target);
                // 作った名前を退避し（inode 番号の再利用を避けるため消さない）、別の inode の他者のファイルへ差し替える。
                std::fs::rename(p, p.with_extension("ours")).expect("move ours");
                std::fs::write(p, b"theirs").expect("theirs");
            }));
            // 関門は常に通す（拒否するのは確定の直前の名前の照合だけ）。
            let gate = |f: &mut dyn FnMut()| {
                f();
                true
            };
            let e = sink.reopen(in_secs(5), &gate).expect_err("refused");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(e.message(), "cri log file cannot be opened");
            assert_eq!(names(&t.0), ["0.log", "0.log.1", "0.ours"]);
            assert_eq!(read(Path::new(path.as_str())), "theirs");
            sink.append(StreamKind::Stdout, b"old").expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(read(&rotated).lines().count(), 1);
        }

        /// REPAIR-4・CRI-2・#4928: 前の supervisor が同じ pid で残した退避名（pid と連番だけの名前）があっても、開き直しは
        /// 退避名の衝突で失敗せず、残った退避名にも触れない。
        #[cfg(target_os = "linux")]
        #[test]
        fn repair4_4928_stale_stash_names_from_previous_supervisor_do_not_collide() {
            let (t, path, _rotated, sink) = rotated_sink("reopen-stale-stash");
            let pid = std::process::id();
            // 同じ試験バイナリの他の試験が進めた連番の分も含めて、先まで埋める。
            let stale: Vec<PathBuf> = (0..1024)
                .map(|n| t.0.join(format!(".fandhe-reopen-discard-{pid}-{n}")))
                .collect();
            for p in &stale {
                std::fs::write(p, b"stale").expect("seed");
            }
            reopen_now(&sink).expect("reopen");
            sink.append(StreamKind::Stdout, b"new").expect("append");
            sink.flush().expect("flush");
            let log = read(Path::new(path.as_str()));
            assert!(log.ends_with(" stdout F new\n"), "{log}");
            for p in &stale {
                assert_eq!(std::fs::read(p).expect("stale kept"), b"stale");
            }
            // 残った退避名 1024 件・新しいログ・回転済みのログだけ（新しい退避名は残らない）。
            assert_eq!(std::fs::read_dir(&t.0).expect("dir").count(), 1026);
        }

        /// CRI-2・SUP-7・REPAIR-4・#4652: 確定できなかった後始末の前に、kubelet が回転済みのログを元の名前へ rename で戻して
        /// いた（作った空のファイルを置き換えた）場面。後始末は退避名へ移して inode を照合し、自分のものでないので元の名前へ
        /// 戻す（戻されたログを消さない）。退避名は残らず、回転済みのログは 1 行も欠けない。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_discard_keeps_log_restored_by_kubelet_before_cleanup() {
            let (t, path, rotated, sink) = rotated_sink("reopen-restored");
            sink.append(StreamKind::Stdout, b"kept").expect("append");
            sink.flush().expect("flush");
            let running = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let r = running.clone();
            let back = rotated.clone();
            *sink.faults.before_commit.lock().expect("lock") = Some(Box::new(move |target| {
                std::fs::rename(&back, target).expect("kubelet restores the rotated log");
                r.store(false, Ordering::SeqCst);
            }));
            let gate = |f: &mut dyn FnMut()| {
                let ok = running.load(Ordering::SeqCst);
                if ok {
                    f();
                }
                ok
            };
            let e = sink.reopen(in_secs(5), &gate).expect_err("refused");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(names(&t.0), ["0.log"]);
            sink.append(StreamKind::Stdout, b"after")
                .expect("old writer");
            sink.flush().expect("flush");
            let restored = read(Path::new(path.as_str()));
            assert_eq!(restored.lines().count(), 2, "{restored}");
            assert!(restored.ends_with(" stdout F after\n"), "{restored}");
        }

        /// REPAIR-5・CRI-2・#4652: 待ちうる処理の後の確定点で期限が切れていたら、
        /// 何も差し替えず作ったファイルも残さない。
        #[cfg(target_os = "linux")]
        #[test]
        fn repair5_4652_deadline_expiring_before_commit_leaves_nothing() {
            let (t, _path, rotated, sink) = rotated_sink("reopen-late");
            // 公開の前の余裕（COMMIT_MARGIN 200ms）は通り、公開の後の確定点で切れる期限（400ms）。
            *sink.faults.before_commit.lock().expect("lock") = Some(Box::new(|_| {
                std::thread::sleep(Duration::from_millis(300));
            }));
            let e = sink
                .reopen(Instant::now() + Duration::from_millis(400), &allow)
                .expect_err("deadline passes while waiting");
            assert_eq!(e.code(), ErrorCode::Timeout);
            assert_eq!(names(&t.0), ["0.log.1"]);
            sink.append(StreamKind::Stdout, b"old").expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(read(&rotated).lines().count(), 1);
        }

        /// REPAIR-5・CRI-2・#4652: 確定点の余裕（COMMIT_MARGIN）を満たせない期限なら、公開（`linkat`）の前に拒否する
        /// （公開して外す手順に入らない）。確定の前の照合へは進まず、何も作らない。
        #[cfg(target_os = "linux")]
        #[test]
        fn repair5_4652_deadline_within_commit_margin_is_refused_before_publish() {
            let (t, _path, rotated, sink) = rotated_sink("reopen-margin");
            let reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let r = Arc::clone(&reached);
            *sink.faults.before_commit.lock().expect("lock") = Some(Box::new(move |_| {
                r.store(true, Ordering::SeqCst);
            }));
            let e = sink
                .reopen(Instant::now() + Duration::from_millis(150), &allow)
                .expect_err("within the commit margin");
            assert_eq!(e.code(), ErrorCode::Timeout);
            assert!(!reached.load(Ordering::SeqCst), "nothing is published");
            assert_eq!(names(&t.0), ["0.log.1"]);
            sink.append(StreamKind::Stdout, b"old").expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(read(&rotated).lines().count(), 1);
        }

        /// REPAIR-5・#4652: 退避名への `linkat` の待ちの間に期限が尽きたら、元の名前へ移さず退避名も外す（何も公開しない）。
        #[cfg(target_os = "linux")]
        #[test]
        fn repair5_4652_deadline_expiring_after_stage_publishes_nothing() {
            let (t, _path, rotated, sink) = rotated_sink("reopen-after-stage");
            *sink.faults.after_stage.lock().expect("lock") = Some(Box::new(|_| {
                std::thread::sleep(Duration::from_millis(400));
            }));
            let e = sink
                .reopen(Instant::now() + Duration::from_millis(500), &allow)
                .expect_err("expired while staging");
            assert_eq!(e.code(), ErrorCode::Timeout);
            assert_eq!(names(&t.0), ["0.log.1"]);
            sink.append(StreamKind::Stdout, b"old").expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(read(&rotated).lines().count(), 1);
        }

        /// SEC-1・#4652: 別 inode の既存ファイルへは、ロックの前の検査の後にハードリンクを足されても確定前の照合で拒否する
        /// （書き込み先を移さず、足されたリンク先も変えない）。
        #[cfg(target_os = "linux")]
        #[test]
        fn sec1_4652_reopen_rejects_link_added_before_commit() {
            let (t, path, rotated, sink) = rotated_sink("reopen-late-link");
            std::fs::write(path.as_str(), b"").expect("seed");
            let target = PathBuf::from(path.as_str());
            let extra = t.0.join("extra");
            let x = extra.clone();
            *sink.faults.before_commit.lock().expect("lock") = Some(Box::new(move |_| {
                std::fs::hard_link(&target, &x).expect("link");
            }));
            let e = sink.reopen(in_secs(5), &allow).expect_err("link added");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(e.message(), "cri log file cannot be opened");
            sink.append(StreamKind::Stdout, b"still")
                .expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(read(&rotated).lines().count(), 1);
            assert_eq!(read(&extra), "");
        }

        /// 既存ファイルへの切り替えでも、確定点で期限が切れていたら差し替えない（旧 writer のまま書ける）。
        #[cfg(target_os = "linux")]
        #[test]
        fn repair5_4652_deadline_expiring_before_commit_keeps_old_writer_for_existing() {
            let (t, path, rotated, sink) = rotated_sink("reopen-late-existing");
            std::fs::write(path.as_str(), b"").expect("seed");
            *sink.faults.before_commit.lock().expect("lock") = Some(Box::new(|_| {
                std::thread::sleep(Duration::from_millis(300));
            }));
            let e = sink
                .reopen(Instant::now() + Duration::from_millis(150), &allow)
                .expect_err("deadline passes while waiting");
            assert_eq!(e.code(), ErrorCode::Timeout);
            assert_eq!(names(&t.0), ["0.log", "0.log.1"]);
            sink.append(StreamKind::Stdout, b"old").expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(read(&rotated).lines().count(), 1);
            assert_eq!(read(Path::new(path.as_str())), "");
        }

        /// REPAIR-5・CRI-2・#4652: 期限を過ぎた要求は何も作らず何も差し替えない。書き込みがロックを持つ間は期限で
        /// 戻り（有限時間）、そのロックが空いた後も新しいファイルは残らない。
        #[cfg(target_os = "linux")]
        #[test]
        fn repair5_4652_reopen_after_deadline_creates_nothing_and_switches_nothing() {
            let (t, path, rotated, sink) = rotated_sink("reopen-deadline");
            let past = Instant::now() - Duration::from_millis(1);
            let e = sink.reopen(past, &allow).expect_err("expired");
            assert_eq!(e.code(), ErrorCode::Timeout);
            assert_eq!(names(&t.0), ["0.log.1"]);

            // 捕捉スレッドが `Mutex` を持って止まっている間: 期限で戻り、ファイルも残さない。
            let guard = sink.inner.lock().expect("lock");
            let started = Instant::now();
            let e = sink
                .reopen(Instant::now() + Duration::from_millis(100), &allow)
                .expect_err("lock wait is bounded");
            assert_eq!(e.code(), ErrorCode::Timeout);
            assert!(started.elapsed() < Duration::from_secs(3));
            drop(guard);
            assert_eq!(names(&t.0), ["0.log.1"]);
            // 既存のファイルがある場合も同じ（差し替えない）。
            std::fs::write(path.as_str(), b"").expect("seed");
            let guard = sink.inner.lock().expect("lock");
            let e = sink
                .reopen(Instant::now() + Duration::from_millis(100), &allow)
                .expect_err("lock wait is bounded");
            assert_eq!(e.code(), ErrorCode::Timeout);
            drop(guard);
            sink.append(StreamKind::Stdout, b"old").expect("old writer");
            sink.flush().expect("flush");
            assert_eq!(read(&rotated).lines().count(), 1);
            assert_eq!(read(Path::new(path.as_str())), "");
        }

        /// CRI-2・#4652: 同じ inode の開き直しで旧 writer の flush が失敗したら成功にせず、上限の残りも変えない
        /// （BufWriter に残る未書き込み分を使用量から落として上限を超えさせない）。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_reopen_same_inode_flush_failure_keeps_budget() {
            let t = Tmp::new("reopen-flushfail");
            let path = t.log("0.log");
            let sink = CriFileSink::open_with_limit(&path, 84).expect("open");
            sink.append(StreamKind::Stdout, b"a").expect("append");
            let remaining = |s: &CriFileSink| match &*s.inner.lock().expect("lock") {
                Inner::Active { remaining, .. } => *remaining,
                Inner::Failed => u64::MAX,
            };
            assert_eq!(remaining(&sink), 42);
            sink.faults.flush.store(true, Ordering::SeqCst);
            let e = sink.reopen(in_secs(5), &allow).expect_err("flush failed");
            assert_eq!(e.code(), ErrorCode::Internal);
            assert_eq!(e.message(), "cri log flush failed");
            assert_eq!(remaining(&sink), 42);
            // 未書き込みの分は writer に残っており、回復後の開き直しは成功し、上限を超えない。
            reopen_now(&sink).expect("recovered");
            sink.append(StreamKind::Stdout, b"b").expect("append");
            let e = sink.append(StreamKind::Stdout, b"c").expect_err("limit 84");
            assert_eq!(e.code(), ErrorCode::ResourceExhausted);
            drop(sink);
            assert_eq!(read(Path::new(path.as_str())).lines().count(), 2);
        }

        /// CRI-2・SUP-7・#4652: 別 inode への切り替えで旧 writer の flush が失敗したら、切り替えず `Err`。作ったファイルは
        /// 残さず、旧 writer と未書き込みの行を保持して、次の開き直しで 1 行も欠けず移る。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_old_writer_flush_failure_does_not_switch_and_keeps_bytes() {
            let (t, path, rotated, sink) = rotated_sink("reopen-oldflush");
            sink.append(StreamKind::Stdout, b"a").expect("buffered");
            sink.faults.flush.store(true, Ordering::SeqCst);
            let e = sink.reopen(in_secs(5), &allow).expect_err("flush failed");
            assert_eq!(e.message(), "cri log flush failed");
            assert_eq!(names(&t.0), ["0.log.1"], "the created file is removed");
            // 旧 writer は生きており、未書き込みの "a" を保持したまま追記が続く。
            sink.append(StreamKind::Stdout, b"b").expect("old writer");
            reopen_now(&sink).expect("retry succeeds");
            sink.append(StreamKind::Stdout, b"c").expect("new writer");
            sink.flush().expect("flush");
            let old = read(&rotated);
            let old: Vec<&str> = old.lines().collect();
            assert_eq!(old.len(), 2, "{old:?}");
            assert!(old[0].ends_with(" stdout F a") && old[1].ends_with(" stdout F b"));
            let new = read(Path::new(path.as_str()));
            assert_eq!(new.lines().count(), 1);
            assert!(new.ends_with(" stdout F c\n"), "{new}");
        }

        /// CRI-2・SUP-7・#4652: 開き直しの直後の新しい writer への書き込みの失敗は、失敗状態として記録され
        /// 構造化ログ 1 行で通知される（取りこぼさない）。再通知はなく、開き直しで解除される。
        #[cfg(target_os = "linux")]
        #[test]
        fn cri2_4652_failure_on_new_writer_is_recorded_and_notified_once() {
            let t = Tmp::new("reopen-newfail");
            let path = t.log("0.log");
            let rotated = t.0.join("0.log.1");
            let primary = Arc::new(Recorder(Mutex::new(Vec::new()), false));
            let cri = Arc::new(CriFileSink::open(&path).expect("open"));
            let tee = TeeLogSink::new(primary, cri.clone());
            std::fs::rename(path.as_str(), &rotated).expect("rename");
            reopen_now(&tee).expect("reopen");
            cri.faults.write.store(true, Ordering::SeqCst);
            tee.append(StreamKind::Stdout, b"x")
                .expect("primary keeps going");
            assert_eq!(tee.failed_codes(), [None, Some(ErrorCode::Internal)]);
            tee.append(StreamKind::Stdout, b"y").expect("primary ok");
            assert_eq!(cri.notices.load(Ordering::SeqCst), 1);
            // 開き直しで解除され、再開する。次の失敗はもう 1 回だけ通知される。
            reopen_now(&tee).expect("reopen again");
            assert_eq!(tee.failed_codes(), [None, None]);
            tee.append(StreamKind::Stdout, b"z").expect("resumed");
            tee.flush().expect("flush");
            assert!(read(Path::new(path.as_str())).ends_with(" stdout F z\n"));
            cri.faults.write.store(true, Ordering::SeqCst);
            tee.append(StreamKind::Stdout, b"w").expect("primary ok");
            assert_eq!(cri.notices.load(Ordering::SeqCst), 2);
        }

        /// CRI-2・SUP-4: 同じファイルの 2 つ目の書き手は `FailedPrecondition` で拒否し（上限を書き手の数だけ増やさない）、
        /// 1 つ目を閉じた後は開ける。
        #[test]
        fn cri2_file_sink_rejects_second_writer() {
            let t = Tmp::new("lock");
            let path = t.log("0.log");
            let first = CriFileSink::open(&path).expect("open");
            let e = CriFileSink::open(&path).err().expect("second writer");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(
                e.message(),
                "cri log file is already in use by another writer"
            );
            // 別のパスは影響を受けない。
            CriFileSink::open(&t.log("1.log")).expect("other path");
            drop(first);
            let again = CriFileSink::open(&path).expect("reopen after close");
            again.append(StreamKind::Stdout, b"ok").expect("append");
            again.flush().expect("flush");
            assert!(read(Path::new(path.as_str())).ends_with(" stdout F ok\n"));
        }

        /// CRI-2・SUP-4: 書いた行が CRI 形式でファイルに残り、開き直しても上書きせず追記する。
        #[test]
        fn cri2_file_sink_appends_and_reopens_without_truncation() {
            let t = Tmp::new("append");
            let path = t.log("0.log");
            let sink = CriFileSink::open(&path).expect("open");
            sink.append(StreamKind::Stdout, b"one").expect("append");
            sink.flush().expect("flush");
            drop(sink);
            let sink = CriFileSink::open(&path).expect("reopen");
            sink.append(StreamKind::Stderr, b"two").expect("append");
            sink.flush().expect("flush");
            let text = read(Path::new(path.as_str()));
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines.len(), 2);
            assert!(lines[0].ends_with(" stdout F one"), "{}", lines[0]);
            assert!(lines[1].ends_with(" stderr F two"), "{}", lines[1]);
            assert_eq!(lines[0].len(), CRI_TIMESTAMP_LEN + " stdout F one".len());
            let mode = std::fs::metadata(path.as_str())
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o640 & !current_umask_bits());
        }

        /// 作成時の mode は umask で落ちるため、期待値側にも同じ umask を当てる（試験の環境差を吸収する）。
        fn current_umask_bits() -> u32 {
            let probe = std::env::temp_dir().join(format!("fc-umask-{}", std::process::id()));
            let _ = std::fs::remove_file(&probe);
            let f = std::fs::File::create(&probe).expect("create");
            let mode = f.metadata().expect("meta").permissions().mode() & 0o777;
            let _ = std::fs::remove_file(&probe);
            // File::create は 0o666 & !umask。
            0o666 & !mode
        }

        /// SEC-1: 最終要素の symlink・FIFO・ディレクトリを拒否し、symlink の先へ書かない。
        #[test]
        fn cri2_file_sink_rejects_symlink_fifo_and_dir() {
            let t = Tmp::new("final");
            let target = t.0.join("target.txt");
            std::fs::write(&target, b"keep").expect("write");
            symlink(&target, t.0.join("link.log")).expect("symlink");
            let e = CriFileSink::open(&t.log("link.log"))
                .err()
                .expect("symlink");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(read(&target), "keep");

            let fifo = t.0.join("fifo.log");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo");
            assert!(status.success());
            let e = CriFileSink::open(&t.log("fifo.log")).err().expect("fifo");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);

            std::fs::create_dir(t.0.join("dir.log")).expect("dir");
            let e = CriFileSink::open(&t.log("dir.log")).err().expect("dir");
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        }

        /// SEC-1: 親ディレクトリが group 書き込み可・2 階層以上欠け・祖先に root 以外の symlink があれば拒否し、mkdir しない。
        #[test]
        fn cri2_file_sink_rejects_unsafe_parent() {
            let t = Tmp::new("parent");
            let open_dir = t.0.join("open");
            std::fs::create_dir(&open_dir).expect("dir");
            std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o770))
                .expect("chmod");
            // `check_dir` が拒否する配置は、そのエラーコード（`PermissionDenied`）のまま（#4652）。
            let Err(e) = CriFileSink::open(&t.log("open/0.log")) else {
                panic!("group writable");
            };
            assert_eq!(e.code(), ErrorCode::PermissionDenied);
            assert_eq!(e.message(), "log directory is writable by group or others");

            // 2 階層以上欠けていれば作らない。
            assert!(CriFileSink::open(&t.log("missing/deeper/0.log")).is_err());
            assert!(!t.0.join("missing").exists());

            let real = t.0.join("real");
            std::fs::create_dir(&real).expect("dir");
            std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o750)).expect("chmod");
            symlink(&real, t.0.join("via")).expect("symlink");
            assert!(CriFileSink::open(&t.log("via/0.log")).is_err());
            assert!(!real.join("0.log").exists());
        }

        /// CRI-2・SUP-4: CRI 標準の `<containerName>/0.log` で親（containerName）が未作成でも、検査済みの祖先の直下に
        /// 1 階層だけ 0o750 で作って開ける。親が symlink なら作らず拒否する。
        #[test]
        fn cri2_file_sink_creates_missing_container_dir() {
            let t = Tmp::new("mkparent");
            let sink = CriFileSink::open(&t.log("web/0.log")).expect("open");
            sink.append(StreamKind::Stdout, b"hi").expect("append");
            sink.flush().expect("flush");
            assert!(read(&t.0.join("web/0.log")).ends_with(" stdout F hi\n"));
            let mode = std::fs::metadata(t.0.join("web"))
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o750 & !current_umask_bits());

            let real = t.0.join("real");
            std::fs::create_dir(&real).expect("dir");
            std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o750)).expect("chmod");
            symlink(&real, t.0.join("sym")).expect("symlink");
            assert!(CriFileSink::open(&t.log("sym/0.log")).is_err());
            assert!(!real.join("0.log").exists());
        }

        /// CRI-2・SEC-1・#5615: umask 0077 では、新しく作る親は 0700、ログ（Linux は開き直しで作るものも）は 0600 になる
        /// （umask に従う）。既にあった親とログの mode は変えない。
        ///
        /// umask はプロセス全体に効くため、試験のプロセスでは変えず、`sh` で 0077 にした子プロセスで自身を再実行する。
        /// 照合は親で行う（子で試験が 1 件も選ばれなければ、ファイルが無くて失敗する）。
        #[test]
        fn cri2_5615_created_modes_follow_umask_0077() {
            const CHILD_ENV: &str = "FC_CRI_LOG_UMASK_CHILD";
            if let Some(base) = std::env::var_os(CHILD_ENV) {
                let base = PathBuf::from(base);
                let log = |rel: &str| {
                    ContainerLogPath::new(format!("{}/{rel}", base.display())).expect("log path")
                };
                let sink = CriFileSink::open(&log("web/0.log")).expect("create parent and log");
                CriFileSink::open(&log("kept/0.log")).expect("existing parent and log");
                #[cfg(target_os = "linux")]
                {
                    std::fs::rename(base.join("web/0.log"), base.join("web/0.log.1"))
                        .expect("rotate");
                    reopen_now(&sink).expect("reopen");
                }
                drop(sink);
                return;
            }

            let t = Tmp::new("umask");
            let set_mode = |rel: &str, mode: u32| {
                std::fs::set_permissions(t.0.join(rel), std::fs::Permissions::from_mode(mode))
                    .expect("chmod");
            };
            // 新しく作るときの mode（0750 / 0640）とも、umask 0077 の結果とも違う mode にする。
            std::fs::create_dir(t.0.join("kept")).expect("dir");
            set_mode("kept", 0o755);
            std::fs::write(t.0.join("kept/0.log"), b"").expect("log");
            set_mode("kept/0.log", 0o644);

            let mut child = std::process::Command::new("sh")
                .args(["-c", "umask 077; exec \"$0\" \"$@\""])
                .arg(std::env::current_exe().expect("current_exe"))
                .args([
                    "--exact",
                    "logs::cri::tests::file::cri2_5615_created_modes_follow_umask_0077",
                    "--test-threads=1",
                    "--no-capture",
                ])
                .env(CHILD_ENV, &t.0)
                // 子の libtest の表示を親の表示に混ぜない（panic の文言は stderr に残る）。
                .stdout(std::process::Stdio::null())
                .spawn()
                .expect("spawn");
            // 子が止まっても無期限に待たない（REPAIR-5）。
            let deadline = std::time::Instant::now() + Duration::from_secs(60);
            let status = loop {
                if let Some(status) = child.try_wait().expect("try_wait") {
                    break status;
                }
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("umask child did not finish within 60s");
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            assert!(status.success(), "{status}");

            let mut want = vec![
                ("web", 0o700),
                ("web/0.log", 0o600),
                ("kept", 0o755),
                ("kept/0.log", 0o644),
            ];
            if cfg!(target_os = "linux") {
                // `web/0.log` は開き直しで作ったもの、`web/0.log.1` は最初の open で作ったもの。
                want.push(("web/0.log.1", 0o600));
            }
            for (rel, mode) in want {
                let meta = std::fs::metadata(t.0.join(rel)).expect(rel);
                assert_eq!(meta.permissions().mode() & 0o7777, mode, "{rel}");
            }
        }

        /// 書き込み失敗後は失敗状態に固定され、以後の append は Err になる（重複を作らない）。
        #[test]
        fn cri2_file_sink_fails_closed_after_write_error() {
            let t = Tmp::new("fail");
            let sink = CriFileSink::open(&t.log("0.log")).expect("open");
            *sink.inner.lock().expect("lock") = Inner::Failed;
            assert!(sink.append(StreamKind::Stdout, b"x").is_err());
            assert!(sink.flush().is_err());
            let lf = sink.append(StreamKind::Stdout, b"a\nb");
            assert_eq!(lf.expect_err("lf").code(), ErrorCode::InvalidArgument);
        }
    }
}

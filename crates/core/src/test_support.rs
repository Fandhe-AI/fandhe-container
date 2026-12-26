//! テスト専用: 一時ディレクトリの排他作成ヘルパー（#1298・CORE-1・MS-2、TASK-27.4.1 の切り出し）。
//!
//! `core` の単体テスト（`exec::devices`・`exec::rootfs`・`sys` の各 `mod tests`）から使う。
//! 共有 `/tmp` では他ユーザーが同名のディレクトリや symlink を先置きできるため、
//! 予測できる固定名を「削除してから作り直す」方式では、意図しない場所を消したり辿ったりしうる
//! （`.claude/rules/security.md` の symlink・パストラバーサル方針）。
//! 本モジュールは非再帰の `mkdir`（既存名・symlink には `EEXIST`）で排他的に作り、
//! 衝突したら別名で再試行する。名前の乱数は推測を難しくする補助で、防御の本質は排他作成である。
//! `#[cfg(test)]` のみで OS 非依存にし、3 OS で未使用警告を出さないよう自己テストから使う。

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hasher as _};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// 名前衝突時の再試行上限（無限ループ防止）。
const MAX_ATTEMPTS: usize = 16;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// 排他的に作った一時ディレクトリ。drop 時に、自分が作ったこのパスだけを再帰削除する。
#[derive(Debug)]
pub(crate) struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    /// `temp_dir()`（正規化済み）直下に `fandhe-<label>-<pid>-<seq>-<rand>` を作る。
    /// `label` はテスト内の固定文字列で、パス区切りを含めない。
    pub(crate) fn new(label: &str) -> io::Result<Self> {
        debug_assert!(
            !label.contains(['/', '\\']),
            "label must be a single path component"
        );
        let parent = std::fs::canonicalize(std::env::temp_dir())?;
        let pid = std::process::id();
        let label = label.to_owned();
        let candidates = std::iter::repeat_with(move || {
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            format!("fandhe-{label}-{pid}-{seq}-{:016x}", random_u64(seq))
        });
        create_unique_in(&parent, candidates, MAX_ATTEMPTS)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// uid 0 なら、適用外の 1 行 `<試験名>: SKIPPED <理由>` を標準エラーへ出して `true` を返す（REPAIR-12・#5951）。
///
/// 権限で拒否されることを確かめる試験は、権限が効かない uid 0 では何も確かめられない。libtest は成功した試験の
/// `println!` / `eprintln!` を隠すため、隠されない `stderr()` へ直接書く（`tests/support/nproc_limit.rs` と同じ）。
/// 前提の欠如を失敗にする `tests/support/precondition.rs` は、skip へ分ける経路を作らない契約なので使わない。
#[cfg(target_os = "linux")]
pub(crate) fn skip_if_uid0(test: &str, reason: &str) -> bool {
    use std::io::Write as _;
    let skip = crate::sys::effective_uid() == 0;
    if skip {
        std::io::stderr()
            .write_all(format!("{test}: SKIPPED {reason}\n").as_bytes())
            .expect("report the skipped test");
    }
    skip
}

/// 実行中のカーネルの版が `major.minor` 以上か（`/proc/sys/kernel/osrelease`。Linux のみ。TASK-163 追補・#1531）。
///
/// `AT_EXECVE_CHECK`（6.14+）のようにカーネル版で結果が分かれる試験が、両方の分岐で具体値を照合するための
/// 独立した基準に使う（判定対象の syscall の結果からは導かない）。読めない・解釈できない版は panic する
/// （試験の前提が崩れたことを黙って片方の分岐に倒さない）。
#[cfg(target_os = "linux")]
pub(crate) fn kernel_at_least(major: u32, minor: u32) -> bool {
    let text =
        std::fs::read_to_string("/proc/sys/kernel/osrelease").expect("read the kernel release");
    let (got_major, got_minor) = parse_release(&text).expect("parse the kernel release");
    (got_major, got_minor) >= (major, minor)
}

/// 子プロセスの待ち時間の上限（REPAIR-5・REPAIR-10 (c) の推奨 5〜10 秒の上限。超過したら kill して回収する）。
#[cfg(target_os = "linux")]
const CHILD_WRITE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// 送信スレッドの結果を待つ猶予の上限（REPAIR-5）。
#[cfg(target_os = "linux")]
const WRITER_JOIN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// `path` へ `content` を「子プロセス（`/bin/sh` の `cat`）」に書かせる（#1686・REPAIR-7・REPAIR-12）。
///
/// `exec::sealed_copy`・`sys` の `AT_EXECVE_CHECK` 系試験がフィクスチャ作成に使う。試験プロセス自身が
/// 書き込み用 fd を開くと、同じ libtest バイナリの他スレッドの `fork` がその複製を一瞬継承し、その間の
/// `execveat(AT_EXECVE_CHECK)` が `ETXTBSY` で不安定に失敗する。ここでは書き込み用 fd を子だけが持つため、
/// 試験プロセスの fd 表には対象 inode の書き込み用 fd が一度も現れず、他スレッドの fork も継承できない。
///
/// 契約: 返った時点で書き込んだ子は回収済みで、書き込み用 fd はどのプロセスにも残らない。mode は呼び出し側が
/// `set_permissions`（パス指定で fd を開かない）で付ける。子の失敗・期限超過・`/bin/sh` 不在は skip せずエラーにする。
/// パスは argv（`$1`）、内容は stdin の pipe で渡し、シェル文字列へ連結しない。
#[cfg(target_os = "linux")]
pub(crate) fn write_file_in_child(path: &Path, content: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let mut child = Command::new("/bin/sh")
        .args(["-c", r#"exec cat > "$1""#, "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("child stdin was not piped"))?;
    // 送信は別スレッドで行い、送信と終了待ちを同じ期限で保護する（REPAIR-5）。子が stdin を読まず pipe が
    // 満杯になっても、親は wait_bounded の期限で子を kill して回収し、pipe の閉鎖で送信スレッドも解放される。
    // `exec cat` によりシェルが cat 自身に置き換わるため、kill の対象が書き込み用 fd の保持者そのものになる。
    // 送信スレッドの終了待ちも有限にするため join はせず、チャネルの `recv_timeout` で結果を受ける。
    // 期限内に結果が来ない（kill 後も cat が割り込み不能の I/O 待ちで残る等）場合は、スレッドを切り離して
    // `TimedOut` を返す（試験専用。切り離したスレッドは pipe の閉鎖で自然に終了する）。
    let data = content.to_vec();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut stdin = stdin;
        let result = stdin.write_all(&data);
        drop(stdin); // EOF
        let _ = tx.send(result);
    });
    let wait_result = wait_bounded(&mut child, CHILD_WRITE_DEADLINE);
    let write_result = rx.recv_timeout(WRITER_JOIN_GRACE).unwrap_or_else(|_| {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "writer thread did not finish in time",
        ))
    });
    let status = wait_result?;
    write_result?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "writer child exited with {status} for {}",
            path.display()
        )));
    }
    Ok(())
}

/// 期限付きの `try_wait`。超過したら kill し、有限の猶予で回収して `TimedOut` を返す（REPAIR-5）。
#[cfg(target_os = "linux")]
fn wait_bounded(
    child: &mut std::process::Child,
    deadline: std::time::Duration,
) -> io::Result<std::process::ExitStatus> {
    let start = std::time::Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if start.elapsed() >= deadline {
            child.kill()?;
            let reap_start = std::time::Instant::now();
            while child.try_wait()?.is_none() {
                if reap_start.elapsed() >= std::time::Duration::from_secs(5) {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "killed child was not reaped in time",
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "child did not exit before the deadline",
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// 期限つきの子プロセス実行（試験専用。REPAIR-5）。stdout / stderr を別スレッドで読み、期限内に
/// 終了しなければ kill して有限の猶予で回収し、`TimedOut` を返す。
///
/// 実機前提の結合試験（`unshare`・`mount` を起動するもの）が子の停止で無期限に待たないための共通口。
/// 出力の回収も `recv_timeout` で有限にし、子孫が pipe を保持し続けても親は待ち続けない（スレッドは切り離す）。
#[cfg(target_os = "linux")]
pub(crate) fn run_bounded(
    mut cmd: std::process::Command,
    deadline: std::time::Duration,
) -> io::Result<std::process::Output> {
    use std::io::Read as _;
    use std::process::Stdio;

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut readers = Vec::new();
    for pipe in [
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn io::Read + Send>),
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn io::Read + Send>),
    ] {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = pipe {
                let _ = p.read_to_end(&mut buf);
            }
            let _ = tx.send(buf);
        });
        readers.push(rx);
    }
    let status = wait_bounded(&mut child, deadline)?;
    let mut bufs = readers
        .into_iter()
        .map(|rx| rx.recv_timeout(WRITER_JOIN_GRACE).unwrap_or_default());
    Ok(std::process::Output {
        status,
        stdout: bufs.next().unwrap_or_default(),
        stderr: bufs.next().unwrap_or_default(),
    })
}

/// 自プロセスが開いている fd のうち、指定 inode を指すものの数（アクセスモード別）。
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FdCounts {
    /// `O_WRONLY` または `O_RDWR` で開いている fd 数。
    pub(crate) writable: usize,
    /// `O_RDONLY` で開いている fd 数。
    pub(crate) read_only: usize,
}

/// `/proc/self/fd` を走査し、`(dev, ino)` を指す fd を書き込み用／読み取り専用に分けて数える（#1686）。
///
/// `write_file_in_child` の後に書き込み用 fd が残っていないことを具体値で照合するための独立した検査器。
/// 走査中に他スレッドが閉じた fd（`NotFound`）だけを読み飛ばし、それ以外の失敗・解釈不能はエラーにする。
#[cfg(target_os = "linux")]
pub(crate) fn open_fds_on(dev: u64, ino: u64) -> io::Result<FdCounts> {
    use std::os::unix::fs::MetadataExt as _;

    let mut counts = FdCounts {
        writable: 0,
        read_only: 0,
    };
    for entry in std::fs::read_dir("/proc/self/fd")? {
        let name = entry?.file_name();
        let fd_path = Path::new("/proc/self/fd").join(&name);
        let meta = match std::fs::metadata(&fd_path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if meta.dev() != dev || meta.ino() != ino {
            continue;
        }
        let info = match std::fs::read_to_string(Path::new("/proc/self/fdinfo").join(&name)) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let flags = info
            .lines()
            .find_map(|l| l.strip_prefix("flags:"))
            .and_then(|v| u32::from_str_radix(v.trim(), 8).ok())
            .ok_or_else(|| io::Error::other("cannot parse flags in fdinfo"))?;
        if flags & 0o3 == 0 {
            counts.read_only += 1;
        } else {
            counts.writable += 1;
        }
    }
    Ok(counts)
}

/// `6.14.0-1-generic` 形式の先頭 2 要素を数値で返す（純関数）。
fn parse_release(text: &str) -> Option<(u32, u32)> {
    let mut parts = text.trim().split(['.', '-']);
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

/// 時刻と OS 乱数で初期化される `RandomState` から 64bit 値を作る（暗号強度は不要）。
fn random_u64(seq: u64) -> u64 {
    let mut h = RandomState::new().build_hasher();
    h.write_u64(seq);
    if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        h.write_u128(d.as_nanos());
    }
    h.finish()
}

/// `candidates` の名前を順に `parent` 直下へ非再帰で作る。`AlreadyExists` なら次の候補へ進み、
/// `max_attempts` 回で諦める。既存のディレクトリ・symlink（宛先なしを含む）は消さず辿らない。
/// 自己テストが衝突を決定的に起こせるよう、候補列を注入できる形にしてある。
fn create_unique_in(
    parent: &Path,
    candidates: impl Iterator<Item = String>,
    max_attempts: usize,
) -> io::Result<TestTempDir> {
    let mut last = None;
    for name in candidates.take(max_attempts) {
        let path = parent.join(name);
        let mut b = std::fs::DirBuilder::new();
        b.recursive(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            b.mode(0o700);
        }
        match b.create(&path) {
            Ok(()) => return Ok(TestTempDir { path }),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("failed to create temp dir {}: {e}", path.display()),
                ));
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "no free temp dir name after {max_attempts} attempts (last: {:?})",
            last.map(|e| e.to_string())
        ),
    ))
}

/// 試験用の保護済み一時ディレクトリ（`ScratchDir`）とその子 `child`（0700）を作る。
///
/// pid だけの予測できる名前を `remove_dir_all` してから作る旧方式（panic で残骸が残り、共有 `/tmp` で
/// 他ユーザーの先置きを辿りうる）の置き換え口（#3434・REPAIR-12）。製品コードへ渡すのは返した子にする
/// （親は Linux で共有 flock を保持するため、親に排他 flock を取る `BundleLock` 等が失敗する）。
/// 戻り値の guard は試験の終わりまで束縛し、drop で自分のパスだけが消える。
pub(crate) fn scratch_child(
    prefix: &str,
    child: &str,
) -> (crate::scratch_root::ScratchDir, std::path::PathBuf) {
    let scratch = crate::scratch_root::ScratchDir::new(prefix, std::time::Duration::from_secs(10));
    let dir = scratch.path().join(child);
    std::fs::create_dir(&dir).expect("create scratch child");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod scratch child");
    }
    (scratch, dir)
}

/// 旧方式（pid だけの名前を先に消して作る）の残骸を再現する補助（#3434・REPAIR-12）。
///
/// `temp_dir()/<old_name>` を排他作成でき、`<fifo_name>` の FIFO と通常ファイル `file` を置く。既に存在すれば
/// 本物の残骸として使い、消さない（作れた場合だけ drop で消す。#3373 の `Cleanup(path, created)` と同じ規則）。
/// 移行後の補助・試験が残骸と衝突せず、残骸に触れないことの照合（`assert_untouched`）に使う。
#[cfg(unix)]
pub(crate) struct LegacyResidue {
    dir: std::path::PathBuf,
    fifo: std::path::PathBuf,
    created: bool,
    /// 既存の残骸を使う場合の処理前の状態（dev・ino・FIFO か）。無ければ `None`。
    before: Option<(u64, u64, bool)>,
}

/// 期限つきで `mkfifo` を実行する（REPAIR-5）。超過したら kill して期限つきで回収し panic する。
#[cfg(unix)]
fn mkfifo_limited(path: &std::path::Path) {
    use std::time::{Duration, Instant};
    let mut child = std::process::Command::new("mkfifo")
        .arg(path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn mkfifo");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().expect("try_wait mkfifo") {
            assert!(status.success(), "mkfifo failed: {status:?}");
            return;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let reap = Instant::now() + Duration::from_secs(5);
            while child.try_wait().ok().flatten().is_none() && Instant::now() < reap {
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("mkfifo did not finish within 10s");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// パスの dev・ino・FIFO かを返す（無ければ `None`）。
#[cfg(unix)]
fn snapshot(path: &std::path::Path) -> Option<(u64, u64, bool)> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    let meta = std::fs::symlink_metadata(path).ok()?;
    Some((meta.dev(), meta.ino(), meta.file_type().is_fifo()))
}

#[cfg(unix)]
impl LegacyResidue {
    pub(crate) fn new(old_name: &str, fifo_name: &str) -> Self {
        let dir = std::env::temp_dir().join(old_name);
        let fifo = dir.join(fifo_name);
        let created = std::fs::create_dir(&dir).is_ok();
        if created {
            mkfifo_limited(&fifo);
            std::fs::write(dir.join("file"), b"x").expect("write residue");
        }
        let before = if created { None } else { snapshot(&fifo) };
        Self {
            dir,
            fifo,
            created,
            before,
        }
    }

    /// 残骸の置き場そのもの。
    pub(crate) fn dir(&self) -> &std::path::Path {
        &self.dir
    }

    /// 自分で作った FIFO は FIFO のまま残っている。既存の残骸は処理前と同じ（dev・ino・種別、無ければ無いまま）。
    pub(crate) fn assert_untouched(&self) {
        let now = snapshot(&self.fifo);
        if self.created {
            assert!(matches!(now, Some((_, _, true))), "{now:?}");
        } else {
            assert_eq!(now, self.before);
        }
    }
}

#[cfg(unix)]
impl Drop for LegacyResidue {
    fn drop(&mut self) {
        if self.created {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REPAIR-7・REPAIR-12・SEC-1・SUP-6・TASK-163 追補・#1686: 子で書いたフィクスチャは、作成後に自プロセスへ
    /// 書き込み用 fd を残さず（0 件）、内容が一致し、`AT_EXECVE_CHECK` の判定がカーネル版どおりになる。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair12_issue1686_child_written_fixture_leaves_no_writable_fd() {
        use std::io::Read as _;
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let tmp = TestTempDir::new("child-write").expect("temp dir");
        let path = tmp.path().join("script");
        let big = vec![0xA5u8; 64 * 1024 * 2 + 123];
        for content in [&b"#!/bin/sh\nexit 0\n"[..], &big[..]] {
            write_file_in_child(&path, content).expect("write in child");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
            let mut file = std::fs::File::open(&path).expect("open");
            let meta = file.metadata().expect("metadata");
            let mut got = Vec::new();
            file.read_to_end(&mut got).expect("read");
            assert_eq!(got, content);
            assert_eq!(
                open_fds_on(meta.dev(), meta.ino()).expect("count fds"),
                FdCounts {
                    writable: 0,
                    read_only: 1
                }
            );
            // 対照: 検査器が書き込み用 fd を実際に数えられること。
            let writer = std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .expect("open for write");
            assert_eq!(
                open_fds_on(meta.dev(), meta.ino()).expect("count fds"),
                FdCounts {
                    writable: 1,
                    read_only: 1
                }
            );
            drop(writer);
        }
    }

    fn names(v: &[&str]) -> impl Iterator<Item = String> {
        v.iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .into_iter()
    }

    /// SEC-1・#1531: カーネル版の解釈（先頭 2 要素）の具体値。解釈できない版は `None`。
    #[test]
    fn sec1_task163_parse_release_reads_major_and_minor() {
        assert_eq!(parse_release("6.14.0-1-generic\n"), Some((6, 14)));
        assert_eq!(parse_release("7.0.0-34-generic"), Some((7, 0)));
        assert_eq!(parse_release("6.8-rc1"), Some((6, 8)));
        assert_eq!(parse_release("garbage"), None);
        assert_eq!(parse_release(""), None);
    }

    /// 先置きの名前を指す候補を先頭に流し、事前ディレクトリを消さず別名で作ることを照合する。
    #[test]
    fn core1_issue1298_preexisting_dir_is_kept_and_fresh_dir_is_used() {
        let outer = TestTempDir::new("excl-outer").expect("outer");
        let pre = outer.path().join("pre");
        std::fs::create_dir(&pre).expect("pre");
        std::fs::write(pre.join("marker"), b"keep").expect("marker");
        let fresh = create_unique_in(outer.path(), names(&["pre", "fresh"]), 4).expect("fresh");
        assert_eq!(fresh.path(), outer.path().join("fresh"));
        assert_eq!(std::fs::read_dir(fresh.path()).expect("rd").count(), 0);
        drop(fresh);
        assert_eq!(std::fs::read(pre.join("marker")).expect("marker"), b"keep");
        assert!(!outer.path().join("fresh").exists());
    }

    /// 先置き symlink（実在先・dangling）を辿らず、そのまま残すこと。
    #[cfg(unix)]
    #[test]
    fn core1_issue1298_preexisting_symlinks_are_not_followed() {
        let outer = TestTempDir::new("excl-link").expect("outer");
        let victim = outer.path().join("victim");
        std::fs::create_dir(&victim).expect("victim");
        std::fs::write(victim.join("marker"), b"keep").expect("marker");
        let missing = outer.path().join("missing");
        std::os::unix::fs::symlink(&victim, outer.path().join("l1")).expect("l1");
        std::os::unix::fs::symlink(&missing, outer.path().join("l2")).expect("l2");
        let fresh =
            create_unique_in(outer.path(), names(&["l1", "l2", "fresh"]), 4).expect("fresh");
        assert_eq!(fresh.path(), outer.path().join("fresh"));
        for l in ["l1", "l2"] {
            let m = std::fs::symlink_metadata(outer.path().join(l)).expect("meta");
            assert!(m.file_type().is_symlink(), "{l}");
        }
        assert_eq!(
            std::fs::read(victim.join("marker")).expect("marker"),
            b"keep"
        );
        assert_eq!(std::fs::read_dir(&victim).expect("rd").count(), 1);
        assert!(!missing.exists());
    }

    #[cfg(unix)]
    #[test]
    fn core1_issue1298_mode_is_0700() {
        use std::os::unix::fs::PermissionsExt as _;
        let t = TestTempDir::new("excl-mode").expect("t");
        let mode = std::fs::metadata(t.path())
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn core1_issue1298_retry_is_bounded() {
        let outer = TestTempDir::new("excl-bound").expect("outer");
        std::fs::create_dir(outer.path().join("a")).expect("a");
        let err = create_unique_in(outer.path(), std::iter::repeat("a".to_string()), 3)
            .expect_err("must give up");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(outer.path().join("a").is_dir());
    }

    #[test]
    fn core1_issue1298_same_label_yields_distinct_paths() {
        let a = TestTempDir::new("excl-uniq").expect("a");
        let b = TestTempDir::new("excl-uniq").expect("b");
        assert_ne!(a.path(), b.path());
        assert!(a.path().is_dir() && b.path().is_dir());
    }
}

/// 私有の `fs_struct`（`unshare(CLONE_FS)` 済み）を持つ専用スレッドで `f` を実行して結果を返す（#1685・REPAIR-7）。
///
/// `execveat(AT_EXECVE_CHECK)` を実行可能ファイルへ掛けると、カーネルは判定中（`fs_struct->in_exec`）に同じ
/// `fs_struct` を共有するスレッドの `CLONE_FS` 付き clone を `EAGAIN` にする。libtest の多スレッドのプロセスでは、
/// 並走する他試験の `std::thread::spawn` が `failed to spawn thread` で落ちる。判定を私有 fs のスレッドに閉じ込めれば
/// 他スレッドへ波及せず、判定結果（Landlock・NNP・seccomp は新スレッドへ継承）も変わらない。
/// `unshare` に失敗したら試験を落とす（skip しない）。`f` の panic は呼び出し側へ伝える。
#[cfg(target_os = "linux")]
pub(crate) fn run_with_private_fs<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            crate::sys::unshare_fs_for_current_thread().expect("unshare(CLONE_FS) in test thread");
            f()
        });
        match handle.join() {
            Ok(value) => value,
            Err(payload) => std::panic::resume_unwind(payload),
        }
    })
}

#[cfg(all(test, target_os = "linux"))]
mod private_fs_tests {
    use super::run_with_private_fs;

    /// #1685（REPAIR-7・REPAIR-12）: 私有 fs のスレッドでの `chdir` は、試験プロセスの他スレッド（呼び出し元）の cwd を変えない。
    #[test]
    fn task1685_private_fs_thread_does_not_share_cwd() {
        let before = std::env::current_dir().expect("cwd");
        let inner = run_with_private_fs(|| {
            std::env::set_current_dir("/").expect("chdir");
            std::env::current_dir().expect("cwd in thread")
        });
        assert_eq!(inner, std::path::PathBuf::from("/"));
        assert_eq!(std::env::current_dir().expect("cwd after"), before);
    }

    /// REPAIR-12・#3373: 旧方式の pid だけの名前の残骸（FIFO を含む）が残っていても、`ScratchDir` は別名の空の
    /// ディレクトリを排他作成し、残骸には触れない。drop は自分のパスだけを消す。
    /// 残骸は排他作成できた場合だけ自分で消す（既に存在すれば本物の残骸として使い、消さない）。
    #[cfg(unix)]
    #[test]
    fn repair12_3373_scratch_dir_ignores_legacy_pid_residue() {
        use std::os::unix::fs::FileTypeExt as _;
        struct Cleanup(std::path::PathBuf, bool);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if self.1 {
                    let _ = std::fs::remove_dir_all(&self.0);
                }
            }
        }
        let legacy =
            std::env::temp_dir().join(format!("fandhe-repair12-3373-{}", std::process::id()));
        let created = std::fs::create_dir(&legacy).is_ok();
        let _cleanup = Cleanup(legacy.clone(), created);
        if created {
            let status = std::process::Command::new("mkfifo")
                .arg(legacy.join("config.json"))
                .status()
                .expect("run mkfifo");
            assert!(status.success(), "mkfifo failed: {status:?}");
            std::fs::write(legacy.join("file"), b"x").expect("write residue");
        }

        let scratch = crate::scratch_root::ScratchDir::new(
            "fandhe-repair12-3373",
            std::time::Duration::from_secs(10),
        );
        let path = scratch.path().to_path_buf();
        assert_ne!(path, legacy);
        assert_eq!(std::fs::read_dir(&path).expect("read_dir").count(), 0);
        let fifo = std::fs::symlink_metadata(legacy.join("config.json")).expect("residue fifo");
        assert!(fifo.file_type().is_fifo(), "{:?}", fifo.file_type());
        drop(scratch);
        assert_eq!(
            std::fs::symlink_metadata(&path).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        assert!(std::fs::symlink_metadata(legacy.join("config.json")).is_ok());
    }
}

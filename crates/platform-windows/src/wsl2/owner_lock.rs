//! 共有の所有者（[`OwnerId`]）ごとのホスト側の排他（WIN-1・REPAIR-5）。
//!
//! 起動役の「共有の準備 → create」と「delete → 共有の回収」を同じ所有者について直列にするために使う。
//! - 置き場: `%LOCALAPPDATA%\fandhe-container\locks\<所有者キーの SHA-256 の hex>`。中身は空で、所有情報は
//!   置かない（正はゲスト内の記録。`docs/design/windows-execution-layout.md` 6 節）
//! - ロックファイルは消さない。消すと、並行して開いた側が消えた実体をロックして二重に取れてしまう
//! - Windows では削除の共有を外して開き、持っている間に消されないようにする
//! - 解放は drop での明示 unlock（Windows は close 後の自動解放の時機を保証しないため）
//! - エラー文言は固定で、パス・OS のエラー文字列を含めない（REPAIR-4）
//! - 取得 1 回の成否と所要時間は [`lock_owner_with_recorder`] が `wsl2.owner_lock` として記録する（REPAIR-4）
//! - Windows 以外の公開入口は `UNIMPLEMENTED`。中の実装（`imp`）は試験のためだけに他 OS でも動く

use std::fs::File;
use std::time::Duration;

use super::{OwnerId, Wsl2Error};
use crate::instrument::{NoopWinOpRecorder, WinOpRecorder};

/// 呼び出し側の既定の待ち時間（別の起動役の create・delete の後始末が終わるのを待てる長さ）。
pub const OWNER_LOCK_TIMEOUT: Duration = Duration::from_secs(30);
/// 期限内に取れなかったときの固定文言。
pub const MSG_OWNER_LOCK_BUSY: &str = "container shares are in use by another launcher";

/// 所有者ごとのロックの保持の証明。drop で明示 unlock してから閉じる。[`lock_owner`] 以外から作れない。
pub struct OwnerLock {
    file: Option<File>,
}

impl std::fmt::Debug for OwnerLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnerLock").finish_non_exhaustive()
    }
}

impl Drop for OwnerLock {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            // 失敗しても close は続ける（OS が最後の close かプロセス終了で外す）。
            let _ = file.unlock();
        }
    }
}

/// `owner` のロックを `timeout` まで待って取る（0 でも 1 回は試す。上限は [`MAX_WSL_TIMEOUT`](super::MAX_WSL_TIMEOUT) で頭打ち）。
/// - 前提: `LOCALAPPDATA` が絶対パス。無い・相対なら `FAILED_PRECONDITION`（一時ディレクトリへは逃がさない）
/// - エラー: 期限切れは `TIMEOUT`（[`MSG_OWNER_LOCK_BUSY`]）、置き場の不備（リンク・junction を含む）は
///   `FAILED_PRECONDITION`、Windows 以外は `UNIMPLEMENTED`
pub fn lock_owner(owner: &OwnerId, timeout: Duration) -> Result<OwnerLock, Wsl2Error> {
    lock_owner_with_recorder(owner, timeout, &NoopWinOpRecorder)
}

/// [`lock_owner`] の計装版（取得 1 回の成否と所要時間を [`WinOpKind::Wsl2OwnerLock`](crate::instrument::WinOpKind::Wsl2OwnerLock) として 1 件記録する。
/// 成功・期限切れ・置き場の準備の失敗のどの経路でも記録する。所有者キーとパスは記録しない。REPAIR-4）。
pub fn lock_owner_with_recorder(
    owner: &OwnerId,
    timeout: Duration,
    recorder: &dyn WinOpRecorder,
) -> Result<OwnerLock, Wsl2Error> {
    #[cfg(windows)]
    return imp::lock_owner_recorded(std::env::var_os("LOCALAPPDATA"), owner, timeout, recorder);
    #[cfg(not(windows))]
    {
        use super::Wsl2ErrorCode;
        use crate::instrument::{WinOpKind, record_win_op};
        let _ = (owner, timeout);
        record_win_op(recorder, WinOpKind::Wsl2OwnerLock, || {
            Err(Wsl2Error::new(
                Wsl2ErrorCode::Unimplemented,
                "container share lock is only supported on Windows",
            ))
        })
    }
}

/// Windows の実装と、それを他 OS で確かめる試験だけが使う中身。
#[cfg(any(windows, test))]
mod imp {
    use std::ffi::OsString;
    use std::fs::{self, OpenOptions, TryLockError};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use super::super::{OwnerId, Wsl2Error, Wsl2ErrorCode};
    use super::{MSG_OWNER_LOCK_BUSY, OwnerLock};
    use crate::instrument::{WinOpKind, WinOpRecorder, record_win_op};

    pub(super) const MSG_PREPARE: &str = "failed to prepare the container share lock";
    const MSG_LOCK: &str = "failed to lock the container share lock";
    const RETRY: Duration = Duration::from_millis(10);

    pub(super) fn lock_owner_recorded(
        local_app_data: Option<OsString>,
        owner: &OwnerId,
        timeout: Duration,
        recorder: &dyn WinOpRecorder,
    ) -> Result<OwnerLock, Wsl2Error> {
        record_win_op(recorder, WinOpKind::Wsl2OwnerLock, || {
            let dir = lock_dir(local_app_data)?;
            // 中間の `fandhe-container` もリンク・junction なら、その先に何も作らずに拒否する。
            let app = dir.parent().ok_or_else(precondition)?;
            fs::create_dir_all(app.parent().ok_or_else(precondition)?)
                .map_err(|_| precondition())?;
            ensure_plain_dir(app)?;
            lock_owner_in(&dir, owner, timeout)
        })
    }

    /// `dir` を通常のディレクトリとして用意する。既にあればリンク・junction でないことを確かめ、無ければ作る。
    fn ensure_plain_dir(dir: &Path) -> Result<(), Wsl2Error> {
        let is_dir = |p: &Path| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_dir());
        match fs::symlink_metadata(dir) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // 並行して作られた（AlreadyExists）場合は下の確かめに任せる。
                let _ = fs::create_dir(dir);
            }
            Err(_) => return Err(precondition()),
        }
        if is_dir(dir) {
            Ok(())
        } else {
            Err(precondition())
        }
    }

    fn precondition() -> Wsl2Error {
        Wsl2Error::new(Wsl2ErrorCode::FailedPrecondition, MSG_PREPARE)
    }

    pub(super) fn lock_dir(local_app_data: Option<OsString>) -> Result<PathBuf, Wsl2Error> {
        let base = PathBuf::from(local_app_data.ok_or_else(precondition)?);
        if !base.is_absolute() {
            return Err(precondition());
        }
        Ok(base.join("fandhe-container").join("locks"))
    }

    /// ファイル名は所有者キーの SHA-256 の小文字 hex（64 文字）。大文字小文字を区別しない FS でも別の
    /// キーが同じ名前にならず、255 バイトのキーでも名前の長さの上限に収まる。
    pub(super) fn lock_file_name(owner: &OwnerId) -> String {
        use sha2::{Digest as _, Sha256};
        use std::fmt::Write as _;
        let mut s = String::with_capacity(64);
        for b in Sha256::digest(owner.as_str().as_bytes()) {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    pub(super) fn lock_owner_in(
        dir: &Path,
        owner: &OwnerId,
        timeout: Duration,
    ) -> Result<OwnerLock, Wsl2Error> {
        ensure_plain_dir(dir)?;
        let path = dir.join(lock_file_name(owner));
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        restrict_open(&mut opts);
        let file = opts.open(&path).map_err(|_| precondition())?;
        // symlink（reparse point）を開いた・開いた後に差し替えられた、を拒否する。
        let opened_is_file = file.metadata().is_ok_and(|m| m.file_type().is_file());
        let path_is_file = fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file());
        if !opened_is_file || !path_is_file {
            return Err(precondition());
        }

        // 上限で頭打ちにして、加算のあふれ（panic）を起こさない。
        let deadline = Instant::now() + timeout.min(super::super::MAX_WSL_TIMEOUT);
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(OwnerLock { file: Some(file) }),
                Err(TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(Wsl2Error::new(Wsl2ErrorCode::Timeout, MSG_OWNER_LOCK_BUSY));
                    }
                    std::thread::sleep(RETRY);
                }
                Err(TryLockError::Error(_)) => {
                    return Err(Wsl2Error::new(Wsl2ErrorCode::Internal, MSG_LOCK));
                }
            }
        }
    }

    /// Windows: 削除の共有を外し（保持中に消させない）、reparse point を辿らずに開く。
    #[cfg(windows)]
    fn restrict_open(opts: &mut OpenOptions) {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.share_mode(crate::sys::LOCK_FILE_SHARE)
            .custom_flags(crate::sys::LOCK_FILE_FLAGS);
    }

    /// 他 OS は試験のためだけに動く（起動役は Windows ホストでだけ使う）。
    #[cfg(not(windows))]
    fn restrict_open(_opts: &mut OpenOptions) {}
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::fs;

    use super::imp::*;
    use super::*;
    use crate::instrument::WinOpKind;
    use crate::wsl2::Wsl2ErrorCode;

    fn id(s: &str) -> OwnerId {
        OwnerId::parse(s).expect("owner id")
    }

    #[test]
    fn win1_owner_lock_excludes_same_key_until_drop() {
        let root = crate::test_root::test_root("fc-owner-lock", "same");
        let first = lock_owner_in(&root, &id("c1"), Duration::ZERO).expect("first");
        let err = lock_owner_in(&root, &id("c1"), Duration::ZERO).expect_err("second");
        assert_eq!(err.code(), Wsl2ErrorCode::Timeout);
        assert_eq!(err.message(), MSG_OWNER_LOCK_BUSY);
        drop(first);
        let again = lock_owner_in(&root, &id("c1"), Duration::ZERO).expect("after drop");
        drop(again);
        // ファイルは消さない。
        assert!(root.join(lock_file_name(&id("c1"))).is_file());
    }

    #[test]
    fn win1_owner_lock_keys_do_not_interfere() {
        let root = crate::test_root::test_root("fc-owner-lock", "keys");
        let _a = lock_owner_in(&root, &id("c1"), Duration::ZERO).expect("c1");
        let _b = lock_owner_in(&root, &id("C1"), Duration::ZERO).expect("C1");
        let _c = lock_owner_in(&root, &id("c2"), Duration::ZERO).expect("c2");
    }

    #[test]
    fn win1_owner_lock_file_name_is_sha256_hex() {
        assert_eq!(
            lock_file_name(&id("abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_ne!(lock_file_name(&id("a")), lock_file_name(&id("A")));
    }

    #[test]
    fn win1_owner_lock_dir_requires_absolute_local_app_data() {
        for v in [None, Some(OsString::from("relative"))] {
            let err = lock_dir(v).expect_err("rejected");
            assert_eq!(err.code(), Wsl2ErrorCode::FailedPrecondition);
            assert_eq!(err.message(), MSG_PREPARE);
        }
        let base = std::env::temp_dir();
        assert_eq!(
            lock_dir(Some(base.clone().into_os_string())).expect("dir"),
            base.join("fandhe-container").join("locks")
        );
    }

    #[test]
    fn win1_owner_lock_waits_until_holder_drops() {
        let root = crate::test_root::test_root("fc-owner-lock", "wait");
        let held = lock_owner_in(&root, &id("c1"), Duration::ZERO).expect("held");
        let dir = root.to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(None);
            let _ = tx.send(Some(
                lock_owner_in(&dir, &id("c1"), OWNER_LOCK_TIMEOUT).map(drop),
            ));
        });
        // 待ちはどれも期限つき（待ち手自身も `OWNER_LOCK_TIMEOUT` で終わる）。
        let limit = OWNER_LOCK_TIMEOUT * 2;
        assert!(rx.recv_timeout(limit).expect("started").is_none());
        drop(held);
        let got = rx.recv_timeout(limit).expect("waiter result");
        got.expect("result").expect("acquired after drop");
    }

    #[test]
    fn win1_owner_lock_accepts_huge_timeout_without_panic() {
        let root = crate::test_root::test_root("fc-owner-lock", "max");
        drop(lock_owner_in(&root, &id("c1"), Duration::MAX).expect("lock"));
    }

    /// REPAIR-4: 取得・期限切れ・置き場の準備の失敗のそれぞれで、`wsl2.owner_lock` が 1 件ずつ記録され、
    /// 期限切れの所要時間は渡した期限以上になる。
    #[test]
    fn repair4_owner_lock_records_every_outcome_and_latency() {
        use crate::instrument::WinOpOutcome::{Failure, Success};
        use crate::instrument::testing::Collect;
        let root = crate::test_root::test_root("fc-owner-lock", "rec");
        let base = Some(root.as_os_str().to_os_string());
        let c = Collect::default();
        let held = lock_owner_recorded(base.clone(), &id("c1"), Duration::ZERO, &c).expect("held");
        let wait = Duration::from_millis(50);
        let busy = lock_owner_recorded(base, &id("c1"), wait, &c).expect_err("busy");
        assert_eq!(busy.code(), Wsl2ErrorCode::Timeout);
        let missing = lock_owner_recorded(None, &id("c1"), Duration::ZERO, &c).expect_err("no dir");
        assert_eq!(missing.code(), Wsl2ErrorCode::FailedPrecondition);
        // 置き場の途中が通常ファイルで塞がれている（作れない）場合も準備の失敗として記録する。
        let blocked = root.join("blocked");
        fs::create_dir(&blocked).expect("mkdir");
        fs::write(blocked.join("fandhe-container"), b"").expect("file");
        let bad = lock_owner_recorded(
            Some(blocked.into_os_string()),
            &id("c1"),
            Duration::ZERO,
            &c,
        )
        .expect_err("not dir");
        assert_eq!(bad.code(), Wsl2ErrorCode::FailedPrecondition);
        assert_eq!(
            c.kinds(),
            vec![
                (WinOpKind::Wsl2OwnerLock, Success),
                (WinOpKind::Wsl2OwnerLock, Failure),
                (WinOpKind::Wsl2OwnerLock, Failure),
                (WinOpKind::Wsl2OwnerLock, Failure),
            ]
        );
        let latency = c.items().get(1).map(|s| s.latency()).expect("busy sample");
        assert!(latency >= wait, "{latency:?}");
        assert!(latency < Duration::from_secs(5), "{latency:?}");
        drop(held);
    }

    #[cfg(unix)]
    #[test]
    fn win1_owner_lock_rejects_symlink_at_lock_path() {
        let root = crate::test_root::test_root("fc-owner-lock", "link");
        fs::write(root.join("target"), b"").expect("target");
        std::os::unix::fs::symlink(root.join("target"), root.join(lock_file_name(&id("c1"))))
            .expect("symlink");
        let err = lock_owner_in(&root, &id("c1"), Duration::ZERO).expect_err("symlink");
        assert_eq!(err.code(), Wsl2ErrorCode::FailedPrecondition);
    }

    /// WIN-1: 中間の `fandhe-container` がリンクなら `FAILED_PRECONDITION` で、リンク先に何も作らない。
    #[cfg(unix)]
    #[test]
    fn win1_owner_lock_rejects_symlink_at_app_dir_without_creating_inside() {
        let root = crate::test_root::test_root("fc-owner-lock", "applink");
        let elsewhere = root.join("elsewhere");
        fs::create_dir(&elsewhere).expect("mkdir");
        std::os::unix::fs::symlink(&elsewhere, root.join("fandhe-container")).expect("symlink");
        let c = crate::instrument::testing::Collect::default();
        let base = Some(root.as_os_str().to_os_string());
        let err = lock_owner_recorded(base, &id("c1"), Duration::ZERO, &c).expect_err("link");
        assert_eq!(err.code(), Wsl2ErrorCode::FailedPrecondition);
        assert_eq!(err.message(), MSG_PREPARE);
        assert_eq!(fs::read_dir(&elsewhere).expect("read").count(), 0);
    }

    /// WIN-1: 中間の `fandhe-container` が無ければ通常のディレクトリとして作って取れる。
    #[test]
    fn win1_owner_lock_creates_missing_app_dir() {
        let root = crate::test_root::test_root("fc-owner-lock", "appnew");
        let c = crate::instrument::testing::Collect::default();
        let base = Some(root.join("base").into_os_string());
        drop(lock_owner_recorded(base, &id("c1"), Duration::ZERO, &c).expect("lock"));
        assert!(
            root.join("base")
                .join("fandhe-container")
                .join("locks")
                .is_dir()
        );
    }

    /// WIN-1: Windows 以外の公開入口は `UNIMPLEMENTED` で、失敗として 1 件記録し、何も作らない。
    #[cfg(not(windows))]
    #[test]
    fn win1_owner_lock_is_unimplemented_off_windows() {
        let c = crate::instrument::testing::Collect::default();
        let err = lock_owner_with_recorder(&id("c1"), Duration::ZERO, &c).expect_err("unimpl");
        assert_eq!(err.code(), Wsl2ErrorCode::Unimplemented);
        assert_eq!(
            c.kinds(),
            vec![(
                WinOpKind::Wsl2OwnerLock,
                crate::instrument::WinOpOutcome::Failure
            )]
        );
        assert_eq!(
            lock_owner(&id("c1"), Duration::ZERO)
                .expect_err("unimpl")
                .code(),
            Wsl2ErrorCode::Unimplemented
        );
    }

    #[test]
    fn win1_owner_lock_rejects_non_file_at_lock_path() {
        let root = crate::test_root::test_root("fc-owner-lock", "dir");
        fs::create_dir(root.join(lock_file_name(&id("c1")))).expect("mkdir");
        let err = lock_owner_in(&root, &id("c1"), Duration::ZERO).expect_err("dir");
        assert_eq!(err.code(), Wsl2ErrorCode::FailedPrecondition);
    }
}

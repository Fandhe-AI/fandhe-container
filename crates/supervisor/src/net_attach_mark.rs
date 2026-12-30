//! plugin-net への接続ごとの印（NET-1・CORE-1・SEC-1・REPAIR-5。設計は docs/design/network-wiring.md「終了での切り離し」）。
//!
//! コンテナ ID ごとに 1 ファイル。中身は接続先のネットワーク名と、プロセスの回収を確かめた後なら [`EXITED`]。何が残って
//! いるかの正は plugin の記録。
//!
//! - ファイルがある: その接続は残り得る
//! - ロック（flock）が取られている: 持ち主の supervisor が生きている。プロセスが死ねばカーネルが外す
//! - 前提: 置き場は所有者だけが書ける（0700・検査済み）。接続と切り離しは、その ID のロックを握っている間にだけ頼む

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fandhe_container_core::traits::{ContainerId, NetworkName};

use crate::flock_release::ExplicitUnlockFile;

/// ロックの取得を試し直す間隔。
const POLL: Duration = Duration::from_millis(10);
/// プロセスの回収を確かめたことを示す、ネットワーク名の後ろの語（名前に空白は使えない）。
const EXITED: &str = " exited";
/// 読む長さの上限。ネットワーク名の上限と [`EXITED`] の和より長い。
const MAX_LEN: usize = 256;

/// ロックを握っている印。drop ではロックだけを外し、ファイルは残す。
pub(crate) struct AttachMark {
    file: ExplicitUnlockFile,
    path: PathBuf,
}

impl AttachMark {
    /// `id` の印のロックを `until` まで待って取る。`create` なら、無ければ空のファイルを作る。
    ///
    /// 戻り値: 持ち主がまだ生きている・（`create` でないとき）印が無いなら `None`。
    pub(crate) fn lock(
        dir: &Path,
        id: &ContainerId,
        create: bool,
        until: Instant,
    ) -> io::Result<Option<Self>> {
        let path = dir.join(id.as_str());
        loop {
            let opened = OpenOptions::new()
                .read(true)
                .write(true)
                .create(create)
                .truncate(false)
                .mode(0o600)
                .custom_flags(crate::logs::rotating::LOG_READ_FLAGS)
                .open(&path);
            let file = match opened {
                Err(e) if e.kind() == io::ErrorKind::NotFound && !create => return Ok(None),
                other => other?,
            };
            match file.try_lock() {
                Ok(()) => {
                    let mark = Self {
                        file: ExplicitUnlockFile::new(file),
                        path: path.clone(),
                    };
                    let meta = mark.file()?.metadata()?;
                    if !meta.is_file() {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    // 前の持ち主が消した実体なら開き直す。消すのはロックを握った者だけなので、1 以上なら以後も消えない。
                    if meta.nlink() > 0 {
                        return Ok(Some(mark));
                    }
                }
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(e)) => return Err(e),
            }
            if Instant::now() >= until {
                return Ok(None);
            }
            std::thread::sleep(POLL);
        }
    }

    /// 置き場にある印のコンテナ ID（ID として読めない名前は除く）。
    pub(crate) fn list(dir: &Path) -> io::Result<Vec<ContainerId>> {
        let mut ids = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let name = entry?.file_name();
            ids.extend(name.to_str().and_then(|n| ContainerId::new(n).ok()));
        }
        Ok(ids)
    }

    /// 接続先のネットワーク名と、プロセスの回収を確かめた後か。空（接続を頼む前に止まった）なら `None`。
    pub(crate) fn read(&self) -> io::Result<Option<(NetworkName, bool)>> {
        let mut buf = [0; MAX_LEN];
        let len = self.file()?.read_at(&mut buf, 0)?;
        let text = buf.get(..len).and_then(|b| std::str::from_utf8(b).ok());
        let text = text.ok_or(io::ErrorKind::InvalidData)?;
        if text.is_empty() {
            return Ok(None);
        }
        let (name, exited) = match text.strip_suffix(EXITED) {
            Some(name) => (name, true),
            None => (text, false),
        };
        NetworkName::new(name)
            .map(|name| Some((name, exited)))
            .map_err(|_| io::ErrorKind::InvalidData.into())
    }

    /// 中身を空にする。書かれている接続が残っていないと確かめてから呼ぶ。
    pub(crate) fn clear(&self) -> io::Result<()> {
        self.file()?.set_len(0)
    }

    /// 接続先を書き、ディスクまで届かせる。接続を頼む前に呼ぶ。中身は空か、同じ `network` のもの。
    pub(crate) fn write(&self, network: &NetworkName) -> io::Result<()> {
        let file = self.file()?;
        let name = network.as_str().as_bytes();
        file.write_all_at(name, 0)?;
        // 同じネットワークの前の印から [`EXITED`] を除く。
        file.set_len(u64::try_from(name.len()).map_err(io::Error::other)?)?;
        file.sync_all()?;
        self.path
            .parent()
            .map_or(Ok(()), |dir| File::open(dir)?.sync_all())
    }

    /// プロセスの回収を確かめたと書く。以後、切り離せずに残っても、ほかの start が外してよい（SEC-1）。
    ///
    /// 書けなければ、孤児として扱われるのがコンテナの `delete` の後になるだけなので、失敗は返さない。
    pub(crate) fn mark_exited(&self, network: &NetworkName) {
        let _ = self
            .file()
            .and_then(|f| f.write_all_at(format!("{network}{EXITED}").as_bytes(), 0));
    }

    /// 接続が残っていないと確かめた印を消し、ロックを外す。消せなければ残る（次の回収が `NOT_FOUND` を見てもう一度消す）。
    pub(crate) fn remove(self) {
        let _ = std::fs::remove_file(&self.path);
    }

    fn file(&self) -> io::Result<&File> {
        self.file.as_file().ok_or(io::ErrorKind::NotFound.into())
    }
}

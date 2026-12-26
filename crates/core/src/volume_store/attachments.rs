//! attach の記録（CRI-7・SEC-1・#4950）。`<名前>/_attachments/` の下に 1 接続 1 ファイルで置く。
//!
//! - ファイル名は `<状態ルートとコンテナ ID のハッシュ>-<マウント先のハッシュ>`。コンテナ ID は状態ルートごとに分かれるので、
//!   状態ルートを鍵に含めないと、別の状態ルートにある同名のコンテナの記録を取り違える
//! - 判定（使用中・二重 attach・detach の対象）は置き場所とファイル名だけで行う。壊れた記録・版の分からない記録・
//!   未知のファイルも「使用中」に数える（消す側に倒さない）
//! - 中身の JSON を読むのは、記録を持つコンテナの候補を見つけるとき（[`collect_ids`]）だけ。ファイル名と合う ID だけを
//!   返し、パスや削除の対象は中身から決めず、必ず名前で決める

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{internal, sync};
use crate::state_store::{open_nowait, read_limited};
use crate::traits::{AccessMode, ContainerId, GuestPath, TraitError, VolumeAttachRequest};

/// 記録の中身の版。
const RECORD_VERSION: u32 = 1;

/// 読む記録の大きさの上限。超えるものは候補にしない（パス 2 つと短い項目だけなので、書いた記録は届かない）。
const MAX_RECORD_BYTES: u64 = 64 * 1024;

#[derive(Serialize)]
struct Record<'a> {
    version: u32,
    state_root: &'a str,
    container_id: &'a str,
    destination: &'a str,
    read_only: bool,
}

/// 候補を見つけるために読む項目だけの [`Record`]。
#[derive(Deserialize)]
struct Owner {
    version: u32,
    container_id: String,
}

fn hex_digest(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// 1 つのコンテナの記録に共通する、ファイル名の前半（末尾の `-` を含む）。
pub(super) fn container_prefix(state_root: &Path, id: &ContainerId) -> String {
    // 区切りの NUL はパスにもコンテナ ID にも現れない。
    let root = state_root.as_os_str().as_encoded_bytes();
    format!("{}-", hex_digest(&[root, b"\0", id.as_str().as_bytes()]))
}

/// 記録のファイル名。
pub(super) fn file_name(state_root: &Path, id: &ContainerId, destination: &GuestPath) -> String {
    container_prefix(state_root, id) + &hex_digest(&[destination.as_str().as_bytes()])
}

/// 記録を新しく置いて永続化する。書けなければ消す（消せずに残っても「使用中」になるだけ）。
pub(super) fn write(
    dir: &Path,
    state_root: &Path,
    req: &VolumeAttachRequest,
) -> Result<(), TraitError> {
    let bytes = serde_json::to_vec(&Record {
        version: RECORD_VERSION,
        state_root: &state_root.to_string_lossy(),
        container_id: req.container_id().as_str(),
        destination: req.destination().as_str(),
        read_only: req.access_mode() == AccessMode::ReadOnly,
    })
    .map_err(|_| internal("failed to encode the volume attachment record"))?;
    let path = dir.join(file_name(state_root, req.container_id(), req.destination()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true).mode(0o600);
    let mut file = open_nowait(&path, &mut opts)
        .map_err(|_| internal("failed to create the volume attachment record"))?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| internal("failed to write the volume attachment record"))
        .and_then(|()| sync(dir))
        .inspect_err(|_| {
            let _ = fs::remove_file(&path);
        })
}

/// `root` にある全ボリュームの記録の置き場。形の崩れた項目は飛ばす（そのボリュームの操作だけが失敗する）。
pub(super) fn dirs(root: &Path) -> Result<Vec<PathBuf>, TraitError> {
    let failed = |_| internal("failed to list the volumes");
    let mut found = Vec::new();
    for entry in fs::read_dir(root).map_err(failed)? {
        let entry = entry.map_err(failed)?;
        // 管理用の `@…` を除く。symlink は辿らない。
        if entry.file_name().as_encoded_bytes().starts_with(b"@")
            || !entry.file_type().map_err(failed)?.is_dir()
        {
            continue;
        }
        let dir = entry.path().join(super::ATTACHMENTS_DIR);
        if is_real_dir(&dir) {
            found.push(dir);
        }
    }
    Ok(found)
}

/// `dir` の記録を持つコンテナのうち、状態ルートが `state_root` のものの ID を `found` へ足す（読むだけ）。
///
/// 中身の ID から計算し直した前半がファイル名と合うものだけを足す。読めない・壊れた・版の違う・ほかの状態ルートの
/// 記録は飛ばす（「使用中」のまま残る）。
pub(super) fn collect_ids(
    dir: &Path,
    state_root: &Path,
    found: &mut HashSet<ContainerId>,
) -> Result<(), TraitError> {
    let failed = |_| internal("failed to list the volume attachment records");
    for entry in fs::read_dir(dir).map_err(failed)? {
        let name = entry.map_err(failed)?.file_name();
        let id = read_limited(&dir.join(&name), MAX_RECORD_BYTES)
            .ok()
            .flatten()
            .and_then(|bytes| serde_json::from_slice::<Owner>(&bytes).ok())
            .filter(|owner| owner.version == RECORD_VERSION)
            .and_then(|owner| ContainerId::new(owner.container_id).ok())
            .filter(|id| starts_with(&name, &container_prefix(state_root, id)));
        found.extend(id);
    }
    Ok(())
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

/// 全ボリュームから名前が `name` の記録を探す。
pub(super) fn find(root: &Path, name: &str) -> Result<Option<PathBuf>, TraitError> {
    for dir in dirs(root)? {
        let path = dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(_) => return Ok(Some(path)),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(internal("failed to inspect a volume attachment record")),
        }
    }
    Ok(None)
}

/// 記録が 1 つでもあるか。置き場が無い・読めない場合も「ある」と答える。
pub(super) fn in_use(dir: &Path) -> bool {
    !is_real_dir(dir) || fs::read_dir(dir).map_or(true, |mut entries| entries.next().is_some())
}

/// `dir` の記録のうち、名前が `prefix` で始まるものを消して永続化する。
pub(super) fn remove_prefixed(dir: &Path, prefix: &str) -> Result<(), TraitError> {
    let failed = |_| internal("failed to list the volume attachment records");
    let mut removed = false;
    for entry in fs::read_dir(dir).map_err(failed)? {
        let name = entry.map_err(failed)?.file_name();
        if starts_with(&name, prefix) {
            remove(&dir.join(&name))?;
            removed = true;
        }
    }
    if removed { sync(dir) } else { Ok(()) }
}

fn starts_with(name: &OsStr, prefix: &str) -> bool {
    name.as_encoded_bytes().starts_with(prefix.as_bytes())
}

/// 記録を 1 つ消す（永続化は呼び出し側）。
pub(super) fn remove(path: &Path) -> Result<(), TraitError> {
    fs::remove_file(path).map_err(|_| internal("failed to remove a volume attachment record"))
}

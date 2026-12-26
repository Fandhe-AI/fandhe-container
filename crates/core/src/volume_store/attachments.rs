//! attach の記録（CRI-7・SEC-1・#4950）。`<名前>/_attachments/` の下に 1 接続 1 ファイルで置く。
//!
//! - ファイル名は `<状態ルートとコンテナ ID のハッシュ>-<マウント先のハッシュ>`。コンテナ ID は状態ルートごとに分かれるので、
//!   状態ルートを鍵に含めないと、別の状態ルートにある同名のコンテナの記録を取り違える
//! - 判定（使用中・二重 attach・detach の対象）は置き場所とファイル名だけで行う。壊れた記録・版の分からない記録・
//!   未知のファイルも「使用中」に数える（消す側に倒さない）
//! - 中身の JSON を読むのは、外す対象を狭めるときだけ。掃除の候補（[`collect_ids`]）はファイル名と合う ID に限り、外してよいかは
//!   ホストの値（[`super::host_id`]）と状態ルートの識別子（[`super::store_id`]）で決める（[`Current`]）。パスや削除の対象は
//!   必ず名前で決める

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{MAX_ATTACHED_CONTAINERS, err, internal, sync};
use crate::oci_runtime::CONFIG_MAX_MOUNTS;
use crate::state_store::{open_nowait, read_limited};
use crate::traits::{
    AccessMode, ContainerId, ErrorCode, GuestPath, TraitError, VolumeAttachRequest,
};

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
    #[serde(skip_serializing_if = "Option::is_none")]
    store_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_id: Option<&'a str>,
}

/// 持ち主を確かめるために読む項目だけの [`Record`]。
#[derive(Deserialize)]
pub(super) struct Owner {
    version: u32,
    container_id: String,
    /// 識別子を記録する前の版の記録には無い。
    store_id: Option<String>,
    /// ホストの値を記録する前の版と、値の無いホストの記録には無い。
    host_id: Option<String>,
}

/// 今の状態ルートの識別子とホストの値（確かめられなければ `None`）。記録と比べて、外してよいかを決める（SEC-1）。
pub(super) struct Current<'a> {
    pub(super) store_id: Option<&'a str>,
    pub(super) host_id: Option<&'a str>,
}

impl Current<'_> {
    /// このホストで付けた記録と見なしてよいか（コンテナが無いと確かめた後に外してよいか）。`owner` は読めない記録なら `None`。
    ///
    /// - 両方に値があれば、その一致だけで決める。再起動で識別子が変わっても通り、状態ルートごと複製した別のホストは断る
    /// - 読めない記録（壊れた・大きすぎる・版が違う）は、誰のものか分からないので断る
    /// - 記録にも今のホストにも値が無ければ、見分ける手段が無いので通す（断ると、再起動のたびに外せなくなる）
    /// - 片方にだけ値があれば、今の状態ルートで付けたと確かめられるときだけ通す
    pub(super) fn allows(&self, owner: Option<&Owner>) -> bool {
        let Some(owner) = owner else { return false };
        match (owner.host_id.as_deref(), self.host_id) {
            (Some(recorded), Some(current)) => recorded == current,
            (None, None) => true,
            _ => self.same_store(owner),
        }
    }

    /// [`Self::allows`] に加えて、今の状態ルートで付けたと確かめられるか。
    pub(super) fn owns(&self, owner: Option<&Owner>) -> bool {
        owner.is_some_and(|o| self.same_store(o)) && self.allows(owner)
    }

    fn same_store(&self, owner: &Owner) -> bool {
        owner.store_id.is_some() && owner.store_id.as_deref() == self.store_id
    }
}

/// 記録の持ち主を読む。読めない・壊れた・大きすぎる・版の違う記録は `None`。
pub(super) fn read_owner(path: &Path) -> Option<Owner> {
    let bytes = read_limited(path, MAX_RECORD_BYTES).ok().flatten()?;
    let owner: Owner = serde_json::from_slice(&bytes).ok()?;
    (owner.version == RECORD_VERSION).then_some(owner)
}

pub(super) fn hex_digest(parts: &[&[u8]]) -> String {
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
    current: &Current<'_>,
    req: &VolumeAttachRequest,
) -> Result<(), TraitError> {
    let bytes = serde_json::to_vec(&Record {
        version: RECORD_VERSION,
        state_root: &state_root.to_string_lossy(),
        container_id: req.container_id().as_str(),
        destination: req.destination().as_str(),
        read_only: req.access_mode() == AccessMode::ReadOnly,
        store_id: current.store_id,
        host_id: current.host_id,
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

/// `root` にある全ボリュームの記録の置き場を、ためずに 1 つずつ返す。形の崩れた項目は飛ばす（そのボリュームの操作だけが
/// 失敗する）。
pub(super) fn dirs(
    root: &Path,
) -> Result<impl Iterator<Item = Result<PathBuf, TraitError>>, TraitError> {
    let failed = |_| internal("failed to list the volumes");
    let entries = fs::read_dir(root).map_err(failed)?;
    Ok(entries.filter_map(move |entry| {
        let found = entry.and_then(|entry| {
            // 管理用の `@…` を除く。symlink は辿らない。
            if entry.file_name().as_encoded_bytes().starts_with(b"@")
                || !entry.file_type()?.is_dir()
            {
                return Ok(None);
            }
            let dir = entry.path().join(super::ATTACHMENTS_DIR);
            Ok(is_real_dir(&dir).then_some(dir))
        });
        found.map_err(failed).transpose()
    }))
}

/// `dir` の記録を持つコンテナのうち、状態ルートが `state_root` のものの ID を `found` へ足す（読むだけ）。
///
/// 中身の ID から計算し直した前半がファイル名と合うものだけを足す。読めない・壊れた・版の違う・ほかの状態ルートの
/// 記録は飛ばす（「使用中」のまま残る）。`found` が [`MAX_ATTACHED_CONTAINERS`] 件を超えるなら `ResourceExhausted`。
pub(super) fn collect_ids(
    dir: &Path,
    state_root: &Path,
    found: &mut HashSet<ContainerId>,
) -> Result<(), TraitError> {
    let failed = |_| internal("failed to list the volume attachment records");
    for entry in fs::read_dir(dir).map_err(failed)? {
        let name = entry.map_err(failed)?.file_name();
        let id = read_owner(&dir.join(&name))
            .and_then(|owner| ContainerId::new(owner.container_id).ok())
            .filter(|id| starts_with(&name, &container_prefix(state_root, id)));
        let Some(id) = id else { continue };
        if found.len() >= MAX_ATTACHED_CONTAINERS && !found.contains(&id) {
            return Err(err(
                ErrorCode::ResourceExhausted,
                "too many containers have volume attachments",
            ));
        }
        found.insert(id);
    }
    Ok(())
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

/// 全ボリュームから名前が `name` の記録を探す。
pub(super) fn find(root: &Path, name: &str) -> Result<Option<PathBuf>, TraitError> {
    for dir in dirs(root)? {
        let path = dir?.join(name);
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

/// `dir` の記録のうち、名前が `prefix` で始まるものを `found` へ足す。持ち主が `accept` を満たさない記録があれば偽
/// （読めない記録は `None` で渡す）。`found` が [`CONFIG_MAX_MOUNTS`] 件（コンテナ 1 つのマウントの上限）を超えるなら
/// `ResourceExhausted`。
pub(super) fn collect_accepted(
    dir: &Path,
    prefix: &str,
    accept: impl Fn(Option<&Owner>) -> bool,
    found: &mut Vec<PathBuf>,
) -> Result<bool, TraitError> {
    let failed = |_| internal("failed to list the volume attachment records");
    for entry in fs::read_dir(dir).map_err(failed)? {
        let name = entry.map_err(failed)?.file_name();
        if !starts_with(&name, prefix) {
            continue;
        }
        let path = dir.join(name);
        if !accept(read_owner(&path).as_ref()) {
            return Ok(false);
        }
        if found.len() >= CONFIG_MAX_MOUNTS {
            return Err(err(
                ErrorCode::ResourceExhausted,
                "too many volume attachment records for a container",
            ));
        }
        found.push(path);
    }
    Ok(true)
}

/// `records`（置き場ごとに並んだもの）を消して永続化する。
pub(super) fn remove_all(records: &[PathBuf]) -> Result<(), TraitError> {
    for same_dir in records.chunk_by(|a, b| a.parent() == b.parent()) {
        same_dir.iter().try_for_each(|path| remove(path))?;
        let dir = same_dir.first().and_then(|path| path.parent());
        dir.map_or(Ok(()), sync)?;
    }
    Ok(())
}

fn starts_with(name: &OsStr, prefix: &str) -> bool {
    name.as_encoded_bytes().starts_with(prefix.as_bytes())
}

/// 記録を 1 つ消す（永続化は呼び出し側）。
pub(super) fn remove(path: &Path) -> Result<(), TraitError> {
    fs::remove_file(path).map_err(|_| internal("failed to remove a volume attachment record"))
}

//! このホストの値（SEC-1・CRI-7・#5966）。`/etc/machine-id` を固定の用途名と合わせたハッシュの、先頭 32 文字（小文字 16 進）。
//!
//! - 用途: attach の記録が、ホームを共有する別のホストで付けたものかを見分ける。状態ルートの識別子（[`super::store_id`]）と
//!   違い、再起動しても変わらない
//! - 生の値は記録にも出力にも書かない（machine-id(5) が、直接使わないよう求めている）
//! - 無い・空・`uninitialized`・全 0・形式の違うものは `None`（ホストを見分けられない）
//! - 制約: 同じ machine-id のホストどうしは見分けられない（machine-id を焼き込んだイメージから作った VM・コンテナ、ホストの
//!   `/etc/machine-id` を bind したコンテナ）

use std::fs;
use std::path::Path;

use super::attachments::hex_digest;
use super::store_id::{ID_LEN, is_id};
use crate::state_store::read_limited;

const MACHINE_ID_FILE: &str = "/etc/machine-id";

/// ハッシュの用途名。変えると、これまでの記録がすべて別のホストのものに見える。
const PURPOSE: &[u8] = b"fandhe-container volume attachment host\0";

/// 今のホストの値。
pub(super) fn read() -> Option<String> {
    from_file(Path::new(MACHINE_ID_FILE))
}

/// root が管理するパスなので、最終要素の symlink も辿る。
pub(super) fn from_file(path: &Path) -> Option<String> {
    let path = fs::canonicalize(path).ok()?;
    let bytes = read_limited(&path, ID_LEN as u64 + 1).ok().flatten()?;
    let id = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    if !is_id(id) || id.iter().all(|b| *b == b'0') {
        return None;
    }
    let mut digest = hex_digest(&[PURPOSE, id]);
    digest.truncate(ID_LEN);
    Some(digest)
}

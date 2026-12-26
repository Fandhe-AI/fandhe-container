//! 状態ルートの識別子（`<状態ルート>/@store-id`。SEC-1・CRI-7・#5932）。乱数 128 bit の小文字 16 進 32 文字。
//!
//! - 用途: attach の記録が今の状態ルートのものかを確かめる。状態ルートのパスは、ホームを共有する別のホストでも、作り直した
//!   後でも同じになるので、パスだけでは見分けられない
//! - 作るのは attach（`up`）だけ。掃除の側（`down`）は読むだけ
//! - 読めない・形式の違うものは `None`（帰属が分からない）。書き直さない

use std::fs::OpenOptions;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use crate::oci_runtime::new_owner_token;
use crate::state_store::{open_nowait, publish_new_file};
use crate::sys::effective_uid;

const STORE_ID_FILE: &str = "@store-id";
const STORE_ID_LEN: usize = 32;

/// 今の識別子。symlink・通常ファイル以外・他人の所有・0600 より緩い権限・形式違いは `None`。
pub(super) fn read(state_root: &Path) -> Option<String> {
    let path = state_root.join(STORE_ID_FILE);
    let file = open_nowait(&path, OpenOptions::new().read(true)).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.uid() != effective_uid() || meta.mode() & 0o177 != 0 {
        return None;
    }
    let mut id = String::new();
    file.take(STORE_ID_LEN as u64 + 1)
        .read_to_string(&mut id)
        .ok()?;
    let valid = id.len() == STORE_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    valid.then_some(id)
}

/// 識別子を読む。無ければ作る。同時に作っても、先に公開された 1 つに揃う。
pub(super) fn ensure(state_root: &Path) -> Option<String> {
    read(state_root).or_else(|| {
        let id = new_owner_token().ok()?;
        // 失敗しても読み直して決める（既にあるものは上書きしない）。
        let _ = publish_new_file(
            state_root,
            STORE_ID_FILE,
            id.as_bytes(),
            [
                "failed to create the store id file",
                "failed to write the store id file",
                "failed to publish the store id file",
            ],
        );
        read(state_root)
    })
}

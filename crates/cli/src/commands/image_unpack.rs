//! core の `ImageRootfsUnpacker` を oci の `ImageStore` で満たす本番アダプタ（OCI-7・OCI-1・SEC-1）。
//!
//! `create_start::create_container_with_image` が、`create --image-root <dir> --image <ref> --unpack` のときだけ `ContainerImage::with_unpacker` へ
//! 渡す。core の `create_with_image` が展開先（core が作って fd で保持する空のディレクトリ。Linux では `/proc/self/fd/N`）
//! を作り、参照を登録したうえで [`ImageRootfsUnpacker::unpack`] を呼ぶ。成功後に core が最終の名前へ公開し、
//! 失敗・中断では core が展開物と参照を巻き戻す。core は oci に依存しない（`docs/architecture.md`）ため、
//! 両方に依存できる上位の cli が manifest からレイヤーを引いて oci の展開へ渡す。
//!
//! 手順（レイヤーの引き方・fd 起点の検証・期限）は `unpack_within` の doc、所有者と特殊ビット（SEC-5）
//! は `StoreImageRootfsUnpacker` の doc。
//!
//! 未実装・簡易実装（実装済みを装わない。REPAIR-3）:
//! - rootless の user namespace の中での展開（`OwnershipPolicy::ChownInUserNamespace`）と `ImageRootfsPrivilege::SubordinateIds` は
//!   本展開器に配線していない。root 以外の所有者を持つ層も所有者は `Keep` で展開する。イメージ由来の所有者を
//!   subuid 範囲へ写す展開は `create --rootfs-overlay`（`image_overlay`）だけが行う
//! - 展開の省略（共有下位層の overlay）は `create --rootfs-overlay`（`image_overlay`）の側。本展開器は create ごとに展開する
//! - 置き場所は暫定。#2315 の判断（`docs/design/image-store-adapter-placement.md` の論点 2。オーナー承認待ち）が出たら、
//!   `image_refs::StoreImageRefs` と同じくこの module をそのまま移せる
//! - CRI の create は本展開器を使わない（plugin-cri が cri の `ImageRootfsSource` で展開する）

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::oci_runtime::{
    ImageManifestDigest, ImageRootfsUnpacked, ImageRootfsUnpacker,
};
use fandhe_container_core::traits::TraitError;
use fandhe_container_oci::error::{OciError, OciErrorCode};
use fandhe_container_oci::image_management::ImageStore;
use fandhe_container_oci::layer::DEFAULT_MAX_UNCOMPRESSED_LAYER_BYTES;
use fandhe_container_oci::layer::extract::{
    ExtractBudget, ExtractLimits, ExtractOptions, ExtractRoot, ImageLayer,
    extract_image_layers_bounded_in,
};
use fandhe_container_oci::reference::Digest;

use super::image::{Stage, trait_failure};
use super::oci_recorder::CliOciRecorder;

/// 圧縮 blob の合計サイズの上限（cri の `DEFAULT_MAX_IMAGE_BYTES` と同値の 16 GiB）。
pub(super) const MAX_IMAGE_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// 展開全体の期限（エントリ単位で確かめる。超過は `Timeout`。REPAIR-5）。
pub(super) const UNPACK_DEADLINE: Duration = Duration::from_secs(10 * 60);

/// `ImageStore` を借りて `ImageRootfsUnpacker` を満たすアダプタ。
///
/// 展開・検証の計装は `CliOciRecorder` で、create の `Runtime` と共有する `Arc<OpRecorder>` へ `oci.*` の名前で
/// 記録する（REPAIR-4・OCI-1）。
///
/// 所有者と特殊ビット（SEC-5）: 展開の選択肢は既定の `ExtractOptions::new()`（所有者は `Keep`、特殊ビットは `Strip`）で、
/// cri の本番の既定と同じ。木は実行ユーザー（実効 uid）所有になるため、create の後始末・回収の権限は既定の
/// `ImageRootfsPrivilege::HostEffectiveIds`（`ContainerImage`・`ReapOptions` の既定）と一致する。起動した後の delete は
/// 別で、`image_overlay::delete_options_for` が決める（コンテナが subuid 所有の物を足しうる。#6005）。
/// rootful でイメージ由来の所有者・setuid をホストへ持ち込まない。
pub(super) struct StoreImageRootfsUnpacker<'a> {
    store: &'a ImageStore,
    recorder: CliOciRecorder,
}

impl<'a> StoreImageRootfsUnpacker<'a> {
    pub(super) fn new(store: &'a ImageStore, recorder: &Arc<OpRecorder>) -> Self {
        Self {
            store,
            recorder: CliOciRecorder::new(Arc::clone(recorder)),
        }
    }

    fn unpack_inner(
        &self,
        manifest: &ImageManifestDigest,
        rootfs: &Path,
    ) -> Result<ImageRootfsUnpacked, OciError> {
        self.unpack_within(manifest, rootfs, UNPACK_DEADLINE)
    }

    /// `limit` を「展開全体の期限」として、blob の検証から展開までを通して課す（REPAIR-5）。
    ///
    /// 期限は開始時に一度だけ絶対時刻（`Instant`）で作り、各 blob の検証の前後で確かめ、検証後に作り直さず同じ値
    /// を `ExtractBudget` へ渡す。検証（SHA-256 の全読み）も期限に含まれる。
    ///
    /// 手順: ① [`ImageStore::image_layers`] で下位から順のレイヤー（blob・mediaType・diff_id）を引く（ストアの排他はこの
    /// 呼び出しの内側で取り、返す前に解放する。REPAIR-5）。② 各 blob を [`ImageStore::open_verified_layer_bounded`] で fd 起点に
    /// 開く。残りの許容サイズ（[`MAX_IMAGE_BYTES`] からここまでの合計を引いた値）を渡し、同じハンドルの fstat の
    /// サイズが超えていれば blob を読む前に `ResourceExhausted`。超えなければ同じハンドルで信頼条件・digest・サイズを
    /// 確かめる。③ 展開先を [`ExtractRoot::open_proc_fd_link`] で開く（core の契約どおり最後の要素の symlink を辿り、
    /// 以降は fd 起点・リンク非追従）。④ `extract_image_layers_bounded_in` で重ね、展開後 tar の sha256 を `diff_ids` と突合し、
    /// 期限（[`UNPACK_DEADLINE`]）をエントリ単位で確かめる。エラーは固定文言の `TraitError`（`image::Stage::Unpack`）に写し、
    /// パス・OS のエラー文字列・イメージ名を含めない。
    fn unpack_within(
        &self,
        manifest: &ImageManifestDigest,
        rootfs: &Path,
        limit: Duration,
    ) -> Result<ImageRootfsUnpacked, OciError> {
        let deadline = Instant::now().checked_add(limit);
        let check = || match deadline {
            Some(d) if Instant::now() >= d => Err(OciError::new(
                OciErrorCode::Timeout,
                "image unpack deadline exceeded",
            )),
            _ => Ok(()),
        };
        check()?;
        let digest = Digest::parse(manifest.as_str())?;
        let layers = self.store.image_layers(&digest)?;
        // 展開の前に全レイヤーを開いて検証する（合計サイズの上限は I/O より前に課す）。
        let mut total: u64 = 0;
        let mut verified = Vec::with_capacity(layers.layers().len());
        for layer in layers.layers() {
            check()?;
            // 残りの許容サイズを渡し、上限超過の blob は読む前に拒否する。
            let remaining = MAX_IMAGE_BYTES.saturating_sub(total);
            let blob = self
                .store
                .open_verified_layer_bounded(&self.recorder, layer, remaining)?;
            total = total.saturating_add(blob.size());
            verified.push(blob);
            check()?;
        }
        let root = ExtractRoot::open_proc_fd_link(rootfs)?;
        let image_layers: Vec<ImageLayer<'_>> = verified
            .iter()
            .zip(layers.layers())
            .map(|(blob, l)| ImageLayer::new(blob, l.media_type(), l.diff_id()))
            .collect();
        let mut budget = ExtractBudget::new();
        if let Some(deadline) = deadline {
            budget = budget.with_deadline(deadline);
        }
        let extracted = extract_image_layers_bounded_in(
            &self.recorder,
            &image_layers,
            &root,
            DEFAULT_MAX_UNCOMPRESSED_LAYER_BYTES,
            ExtractLimits::default(),
            &ExtractOptions::new(),
            &budget,
        )?;
        let mut unpacked = ImageRootfsUnpacked::default();
        unpacked.layers = extracted.len();
        Ok(unpacked)
    }
}

impl ImageRootfsUnpacker for StoreImageRootfsUnpacker<'_> {
    fn unpack(
        &self,
        manifest: &ImageManifestDigest,
        rootfs: &Path,
    ) -> Result<ImageRootfsUnpacked, TraitError> {
        self.unpack_inner(manifest, rootfs)
            .map_err(|e| trait_failure(&e, Stage::Unpack))
    }
}

#[cfg(test)]
mod tests;

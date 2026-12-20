//! `create --image ... --rootfs-overlay` の rootfs を、共有下位層の木と bundle の upper・work で用意する（OCI-2・OCI-7・#5395）。
//!
//! 手順は [`run_overlay_create`]。bundle の空の rootfs と upper・work は core が bundle のロックの中で作る。
//! 参照の登録（core の create）を pull セッションを閉じる前に行い、回収
//! （`reclaim_unused_rootfs`）が使用中の木を消さない順にする（`docs/design/shared-rootfs-overlay.md`）。
//! 展開設定は cri と同じ解決（supervisor の `extract_credentials` と oci の `extract_options_for`）から作り、
//! CLI と CRI が同じ木に命中する。
//!
//! 未実装（実装済みを装わない。REPAIR-3）:
//! - 範囲写像で未展開の木は `FAILED_PRECONDITION`（user namespace の中の展開は #5494）
//!
//! delete は upper・work・空の rootfs を消す（core の `remove_overlay_dirs`）。CLI の delete は既定の権限
//! （ホストの実効 ID）で消すため、範囲写像のコンテナが upper に subuid 所有の物を残すと消さずに残す。

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::oci_runtime::{ImageManifestDigest, LifecycleOp, OciRuntimeError};
use fandhe_container_core::traits::{ErrorCode, StateRecord, TraitError};
use fandhe_container_oci::error::{OciError, OciErrorCode};
use fandhe_container_oci::image_management::{
    ImageStore, ROOTFS_SUBDIR, RootfsRecordError, RootfsUnpackRequest, RootfsUnpackSteps,
};
use fandhe_container_oci::layer::extract::{
    ExtractBudget, ExtractLimits, ExtractOptions, ExtractRoot, ImageLayer, OwnershipPolicy,
    extract_image_layers_bounded_in,
};
use fandhe_container_oci::layer::extract_identity::{ExtractIdentity, extract_options_for};
use fandhe_container_oci::layer::{DEFAULT_MAX_UNCOMPRESSED_LAYER_BYTES, VerifiedLayerBlob};
use fandhe_container_oci::manifest::Descriptor;
use fandhe_container_oci::reference::Digest;

use super::create_start::record_pre_core_failure;
use super::image::{Stage, map_code, trait_failure};
use super::image_unpack::{MAX_IMAGE_BYTES, UNPACK_DEADLINE};
use super::oci_recorder::CliOciRecorder;

/// start と同じ権限モデルの解決から展開設定を作る（cri の `resolve_extract_identity` と同じ対応表）。
///
/// root（どれかの uid が 0）は supervisor と同じ `PERMISSION_DENIED`。写像の変換の失敗は元の区分と固定文言。
/// 非 Linux は `Unsupported`（`create --image` は非 Linux でバックエンドの解決が先に拒むため届かない）。
pub(super) fn resolve_extract_options() -> Result<ExtractOptions, TraitError> {
    #[cfg(target_os = "linux")]
    let identity = linux_identity(
        fandhe_container_supervisor::extract_credentials::resolve_self_extract_inputs()?,
    )?;
    #[cfg(not(target_os = "linux"))]
    let identity = ExtractIdentity::Unsupported;
    Ok(extract_options_for(&identity))
}

/// supervisor の解決結果を [`ExtractIdentity`] へ写す（cri の `identity_from` と同じ変換）。
#[cfg(target_os = "linux")]
fn linux_identity(
    inputs: fandhe_container_supervisor::extract_credentials::ExtractInputs,
) -> Result<ExtractIdentity, TraitError> {
    use crate::image_ownership::to_oci_map;
    use fandhe_container_supervisor::extract_credentials::{
        ExtractCredentials, ID_MAP_FAILED_MESSAGE,
    };
    let map_err = |e: TraitError| TraitError::new(e.code(), ID_MAP_FAILED_MESSAGE);
    match inputs.into_credentials()? {
        ExtractCredentials::RootlessSingleId { uid, gid } => {
            Ok(ExtractIdentity::RootlessSingleId { uid, gid })
        }
        ExtractCredentials::RootlessSubordinateIds { uid, gid } => {
            Ok(ExtractIdentity::RootlessSubordinateIds {
                uid: to_oci_map(&uid).map_err(map_err)?,
                gid: to_oci_map(&gid).map_err(map_err)?,
            })
        }
        _ => Err(TraitError::new(
            ErrorCode::Internal,
            "unexpected ownership policy for image extraction",
        )),
    }
}

/// 共有下位層の木を用意し、その絶対パスを渡して `create` を呼ぶ。
///
/// - 順序: pull セッション → `ensure_rootfs`（リースで木を守る）→ `create`（参照の登録）→ セッションを閉じる
/// - 前提: `create` は core の `with_bundle_rootfs_overlay` で呼ぶ（bundle のディレクトリの作成・巻き戻しは
///   core が bundle のロックの中で行う。呼び出し元が create ゲートの共有を持つ）
/// - エラー: `create` より前の失敗では bundle に何も作らない
pub(super) fn run_overlay_create(
    store: &ImageStore,
    manifest: &ImageManifestDigest,
    recorder: &Arc<OpRecorder>,
    options: &ExtractOptions,
    create: impl FnOnce(&Path) -> Result<StateRecord, OciRuntimeError>,
) -> Result<StateRecord, OciRuntimeError> {
    let started = Instant::now();
    let pre_core = |e: TraitError| {
        record_pre_core_failure(recorder, "create", started);
        OciRuntimeError::from_trait_error(LifecycleOp::Create, e)
    };
    let oci_recorder = CliOciRecorder::new(Arc::clone(recorder));
    let owner = store
        .root_owner()
        .map_err(|e| pre_core(trait_failure(&e, Stage::Unpack)))?;
    let session = store
        .begin_pull_generated()
        .map_err(|e| pre_core(trait_failure(&e, Stage::Unpack)))?;
    let created = ensure_lower(store, &session, manifest, options, owner, &oci_recorder)
        .map_err(|StepError(e)| pre_core(e))
        .and_then(|lower| create(&lower));
    // 参照の登録の後に閉じる。閉じられなくてもリースが残るだけで木は守られる側に倒れる（回収は次の pull の復旧）。
    let _ = session.abort();
    created
}

/// `ensure_rootfs` の段のエラー（`From<RootfsRecordError>` を cli の側で持つための包み）。
struct StepError(TraitError);

impl From<RootfsRecordError> for StepError {
    /// 文言は cri の `PullError::from_record` と同じ固定文言、区分は oci の `code` のまま。
    fn from(err: RootfsRecordError) -> Self {
        use RootfsRecordError as E;
        let message = match &err {
            E::RootNotMapped => "id mapping does not cover the container root user",
            E::IdMappingMismatch => {
                "image rootfs cache entry was unpacked with a different id mapping"
            }
            E::SettingsMismatch => "image rootfs cache entry was unpacked with different settings",
            E::NotPlainDirectory => "image cache path is not a plain directory",
            E::UnexpectedOwner => "image cache directory has an unexpected owner",
            E::WritableByOthers => "image cache directory is writable by other users",
            E::EntryNotTrusted => "image rootfs cache entry is not trusted",
            E::RecordMissing => "image rootfs cache entry has no unpack record",
            E::RecordNotTrusted => "image rootfs unpack record is not trusted",
            E::RecordUnreadable => "image rootfs unpack record could not be read",
            E::RecordTooLarge => "image rootfs unpack record exceeds the size limit",
            E::RecordWriteFailed => "failed to record the image rootfs unpack settings",
            E::LayerCountMismatch => "image layer count does not match the config",
            E::StagingDirFailed => "failed to create the image rootfs staging directory",
            E::CacheDirChanged => "image rootfs cache directory changed during the pull",
            E::PublishFailed => "failed to publish image rootfs",
            E::Store(e) | E::Extract(e) => return oci(e),
        };
        Self(TraitError::new(map_code(err.code()), message))
    }
}

fn oci(e: &OciError) -> StepError {
    StepError(trait_failure(e, Stage::Unpack))
}

/// 共有下位層の木（`<store root>/rootfs/sha256/<config-hex>/rootfs`）を用意し、その絶対パスを返す。
///
/// 層の開き方・期限・合計サイズの上限は `create --unpack` と同じ。範囲写像の展開は未配線のため `before_unpack` で拒む。
fn ensure_lower(
    store: &ImageStore,
    session: &fandhe_container_oci::image_management::PullSession<'_>,
    manifest: &ImageManifestDigest,
    options: &ExtractOptions,
    owner: u32,
    recorder: &CliOciRecorder,
) -> Result<PathBuf, StepError> {
    let deadline = Instant::now().checked_add(UNPACK_DEADLINE);
    let check = || match deadline {
        Some(d) if Instant::now() >= d => Err(oci(&OciError::new(
            OciErrorCode::Timeout,
            "image unpack deadline exceeded",
        ))),
        _ => Ok(()),
    };
    let digest = Digest::parse(manifest.as_str()).map_err(|e| oci(&e))?;
    let layers = store.image_layers(&digest).map_err(|e| oci(&e))?;
    let descriptors = store.layer_descriptors(&layers).map_err(|e| oci(&e))?;
    let total = Cell::new(0u64);
    let open_layer = |d: &Descriptor| -> Result<VerifiedLayerBlob, StepError> {
        let layer = layers
            .layers()
            .iter()
            .find(|l| l.digest() == &d.digest)
            .ok_or_else(|| {
                StepError(TraitError::new(
                    ErrorCode::Internal,
                    "image layer is missing from the manifest",
                ))
            })?;
        let remaining = MAX_IMAGE_BYTES.saturating_sub(total.get());
        let blob = store
            .open_verified_layer_bounded(recorder, layer, remaining)
            .map_err(|e| oci(&e))?;
        total.set(total.get().saturating_add(blob.size()));
        Ok(blob)
    };
    let before_unpack = || match &options.ownership {
        OwnershipPolicy::ChownInUserNamespace { .. } => Err(StepError(TraitError::new(
            ErrorCode::FailedPrecondition,
            "subordinate-owned layer extraction is not available",
        ))),
        _ => Ok(()),
    };
    let extract = |image_layers: &[ImageLayer<'_>], root: &ExtractRoot| {
        let mut budget = ExtractBudget::new();
        if let Some(d) = deadline {
            budget = budget.with_deadline(d);
        }
        extract_image_layers_bounded_in(
            recorder,
            image_layers,
            root,
            DEFAULT_MAX_UNCOMPRESSED_LAYER_BYTES,
            ExtractLimits::default(),
            options,
            &budget,
        )
        .map(|_| ())
        .map_err(|e| oci(&e))
    };
    session.ensure_rootfs(
        RootfsUnpackRequest {
            config: layers.config(),
            layers: &descriptors,
            rootfs: layers.rootfs(),
            options,
            owner,
        },
        &RootfsUnpackSteps {
            check: &check,
            open_layer: &open_layer,
            before_unpack: &before_unpack,
            extract: &extract,
        },
    )?;
    let hex = layers
        .config()
        .as_str()
        .strip_prefix("sha256:")
        .ok_or_else(|| {
            StepError(TraitError::new(
                ErrorCode::Internal,
                "image config digest is not sha256",
            ))
        })?;
    Ok(store
        .root()
        .join("rootfs")
        .join("sha256")
        .join(hex)
        .join(ROOTFS_SUBDIR))
}

#[cfg(all(test, target_os = "linux"))]
mod tests;

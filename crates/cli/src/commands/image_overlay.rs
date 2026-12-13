//! `create --image ... --rootfs-overlay` の rootfs を、共有下位層の木と bundle の upper・work で用意する（OCI-2・OCI-7・#5395）。
//!
//! 手順は [`run_overlay_create`]。参照の登録（core の create）を pull セッションを閉じる前に行い、回収
//! （`reclaim_unused_rootfs`）が使用中の木を消さない順にする（`docs/design/shared-rootfs-overlay.md`）。
//! 展開設定は cri と同じ解決（supervisor の `extract_credentials` と oci の `extract_options_for`）から作り、
//! CLI と CRI が同じ木に命中する。
//!
//! 未実装（実装済みを装わない。REPAIR-3）:
//! - start は overlay の記録を `UNIMPLEMENTED` で拒む（mount の配線は後続）
//! - 範囲写像で未展開の木は `FAILED_PRECONDITION`（user namespace の中の展開は #482）
//! - delete は upper・work・空の rootfs を消さない（同じ bundle での作り直しは `ALREADY_EXISTS`）

use std::cell::Cell;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::oci_runtime::{
    ImageManifestDigest, LifecycleOp, OciRuntimeError, load_config,
};
use fandhe_container_core::traits::{ErrorCode, RootfsOverlayRecord, StateRecord, TraitError};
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

/// bundle の中の upper・work の親（`root.path` と重ねない予約名）。
const OVERLAY_DIR: &str = ".fandhe-overlay";

/// start と同じ権限モデルの解決から展開設定を作る（cri の `resolve_extract_identity` と同じ対応表）。
///
/// root（どれかの uid が 0）は supervisor と同じ `PERMISSION_DENIED`。写像の変換の失敗は元の区分と固定文言。
/// 非 Linux は `Unsupported`（`create --image` は非 Linux でバックエンドの解決が先に拒むため届かない）。
pub(super) fn resolve_extract_options() -> Result<ExtractOptions, TraitError> {
    #[cfg(target_os = "linux")]
    let identity = linux_identity()?;
    #[cfg(not(target_os = "linux"))]
    let identity = ExtractIdentity::Unsupported;
    Ok(extract_options_for(&identity))
}

#[cfg(target_os = "linux")]
fn linux_identity() -> Result<ExtractIdentity, TraitError> {
    use crate::image_ownership::to_oci_map;
    use fandhe_container_supervisor::extract_credentials::{
        ExtractCredentials, ID_MAP_FAILED_MESSAGE, resolve_self_extract_inputs,
    };
    let map_err = |e: TraitError| TraitError::new(e.code(), ID_MAP_FAILED_MESSAGE);
    match resolve_self_extract_inputs()?.into_credentials()? {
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

/// 共有下位層の木を用意し、overlay の記録つきで `create` を呼ぶ。
///
/// - 順序: bundle の準備 → pull セッション → `ensure_rootfs`（リースで木を守る）→ `create`（参照の登録）→ セッションを閉じる
/// - 前提: `create` は渡した記録で core の `create_with_image` を呼ぶ（呼び出し元が create ゲートの共有を持つ）
/// - エラー: `create` より前の失敗は作った空のディレクトリを戻す。`create` の `INTERNAL`・`TIMEOUT` は状態が残りうるので残す
pub(super) fn run_overlay_create(
    store: &ImageStore,
    manifest: &ImageManifestDigest,
    bundle: &Path,
    recorder: &Arc<OpRecorder>,
    options: &ExtractOptions,
    create: impl FnOnce(&RootfsOverlayRecord) -> Result<StateRecord, OciRuntimeError>,
) -> Result<StateRecord, OciRuntimeError> {
    let started = Instant::now();
    let pre_core = |e: TraitError| {
        record_pre_core_failure(recorder, "create", started);
        OciRuntimeError::from_trait_error(LifecycleOp::Create, e)
    };
    let dirs = OverlayDirs::prepare(bundle).map_err(pre_core)?;
    let oci_recorder = CliOciRecorder::new(Arc::clone(recorder));
    let reached_core = Cell::new(false);
    let result = (|| {
        let owner = store
            .root_owner()
            .map_err(|e| pre_core(trait_failure(&e, Stage::Unpack)))?;
        let session = store
            .begin_pull_generated()
            .map_err(|e| pre_core(trait_failure(&e, Stage::Unpack)))?;
        let created = ensure_lower(store, &session, manifest, options, owner, &oci_recorder)
            .map_err(|StepError(e)| pre_core(e))
            .and_then(|lower| dirs.record(lower).map_err(pre_core))
            .and_then(|overlay| {
                reached_core.set(true);
                create(&overlay)
            });
        // 参照の登録の後に閉じる。閉じられなくてもリースが残るだけで木は守られる側に倒れる（回収は次の pull の復旧）。
        let _ = session.abort();
        created
    })();
    if let Err(e) = &result
        && (!reached_core.get() || !matches!(e.code(), ErrorCode::Internal | ErrorCode::Timeout))
    {
        dirs.rollback();
    }
    result
}

/// create が作った bundle の空ディレクトリ（`root.path`・upper・work とその親）。
struct OverlayDirs {
    rootfs: PathBuf,
    parent: PathBuf,
    upper: PathBuf,
    work: PathBuf,
}

impl OverlayDirs {
    /// config の `root.path` を確かめ、空の rootfs と `.fandhe-overlay/{upper,work}` を排他作成する。
    ///
    /// `root.path` は bundle 直下の名前 1 つに限る（upper・work と重ならないことを字面で保てるため）。
    fn prepare(bundle: &Path) -> Result<Self, TraitError> {
        let config = load_config(&bundle.join("config.json"))
            .map_err(|e| TraitError::new(e.code(), format!("config.json: {}", e.message())))?;
        let mut parts = config.root().path().components();
        let name = match (parts.next(), parts.next()) {
            (Some(Component::Normal(n)), None) if n != OVERLAY_DIR => n.to_owned(),
            _ => {
                return Err(TraitError::new(
                    ErrorCode::InvalidArgument,
                    "rootfs overlay requires root.path to be a single directory name in the bundle",
                ));
            }
        };
        let dirs = Self {
            rootfs: bundle.join(name),
            parent: bundle.join(OVERLAY_DIR),
            upper: bundle.join(OVERLAY_DIR).join("upper"),
            work: bundle.join(OVERLAY_DIR).join("work"),
        };
        let exists = |e: std::io::Error| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                TraitError::new(
                    ErrorCode::AlreadyExists,
                    "rootfs overlay directories already exist in the bundle",
                )
            } else {
                TraitError::new(
                    ErrorCode::Internal,
                    "failed to create rootfs overlay directories",
                )
            }
        };
        // 作れた分だけ戻せるよう、作った順の逆に消す（他人のディレクトリは create_dir が拒むので触れない）。
        let steps = [
            (&dirs.rootfs, 0o755),
            (&dirs.parent, 0o700),
            (&dirs.upper, 0o755),
            (&dirs.work, 0o700),
        ];
        for (i, (path, mode)) in steps.iter().enumerate() {
            if let Err(e) = make_dir(path, *mode) {
                for (done, _) in steps.iter().take(i).rev() {
                    let _ = std::fs::remove_dir(done);
                }
                return Err(exists(e));
            }
        }
        Ok(dirs)
    }

    /// 下位層の絶対パスと bundle 相対の upper・work から状態の記録を作る。
    fn record(&self, lower: PathBuf) -> Result<RootfsOverlayRecord, TraitError> {
        let rel = |leaf: &str| Path::new(OVERLAY_DIR).join(leaf);
        RootfsOverlayRecord::new(lower, rel("upper"), rel("work"))
    }

    /// 作ったディレクトリを空のときだけ消す（中身があれば `remove_dir` が失敗し、残す）。
    fn rollback(&self) {
        for p in [&self.work, &self.upper, &self.parent, &self.rootfs] {
            let _ = std::fs::remove_dir(p);
        }
    }
}

fn make_dir(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    builder.create(path)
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

#[cfg(all(test, unix))]
mod tests;

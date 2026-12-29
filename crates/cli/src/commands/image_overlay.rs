//! `create --image ... --rootfs-overlay` の rootfs を、共有下位層の木と bundle の upper・work で用意する（OCI-2・OCI-7・#5395）。
//!
//! 手順は [`run_overlay_create`]。bundle の空の rootfs と upper・work は core が bundle のロックの中で作る。
//! 参照の登録（core の create）を pull セッションを閉じる前に行い、回収
//! （`reclaim_unused_rootfs`）が使用中の木を消さない順にする（`docs/design/shared-rootfs-overlay.md`）。
//! 展開設定は cri と同じ解決（supervisor の `extract_credentials` と oci の `extract_options_for`）から作り、
//! CLI と CRI が同じ木に命中する。
//!
//! 範囲写像の未展開の下位層は user namespace の子の中で展開する（[`extract_in_userns`]。SEC-5・#5494）。
//!
//! delete は upper・work・空の rootfs を消す（core の `remove_overlay_dirs`）。範囲写像のコンテナは upper に subuid 所有の
//! 物を残しうるので、CLI の delete は user namespace の子の中で消す（複製の rootfs も同じ。[`delete_options_for`]。#5999）。
//! upper・work に実効 uid の所有の物しか無ければ、core は子を作らずに消す（#6045）。
//!
//! `image rm`・`image prune` の後の回収は [`reclaim_after_image_gc`]（範囲写像の木は user namespace の子の中で消す）。

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::oci_runtime::{
    DeleteOptions, ImageManifestDigest, LifecycleOp, OciRuntimeError,
};
#[cfg(target_os = "linux")]
use fandhe_container_core::oci_runtime::{ImageRootfsPrivilege, UsernsChildCode};
#[cfg(target_os = "linux")]
use fandhe_container_core::traits::ContainerState;
use fandhe_container_core::traits::{ErrorCode, StateRecord, TraitError};
use fandhe_container_oci::error::{OciError, OciErrorCode};
use fandhe_container_oci::image_management::{
    ImageStore, PullSession, ROOTFS_SUBDIR, RootfsReclaim, RootfsRecordError, RootfsUnpackRequest,
    RootfsUnpackSteps,
};
use fandhe_container_oci::instrument::OciOpRecorder;
#[cfg(target_os = "linux")]
use fandhe_container_oci::instrument::{OciOpKind, OciOpOutcome, OciOpSample};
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
use super::stop_delete::{
    WARNING_WRITE_TIMEOUT, emit_warning_bounded, warn_event, warn_line, write_warning_to_stderr,
};
use fandhe_container_core::logging::{LogEvent, LogValue};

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
    let source = match options.ownership {
        OwnershipPolicy::ChownInUserNamespace { .. } => subordinate_source(),
        _ => None,
    };
    run_overlay_create_with(store, manifest, recorder, options, source.as_ref(), create)
}

/// [`run_overlay_create`] の本体。`userns` は範囲写像の展開に入る写像の入力元（`None` なら範囲写像の展開は拒否）。
///
/// 範囲写像で展開を始めたら、`unpack/` を user namespace の子の中で消してから閉じる。消せなければ閉じずに
/// セッションを落とす（subuid 所有の木をホスト権限で消さない。リースと staging は次の pull の復旧に残る。#5698）。
fn run_overlay_create_with(
    store: &ImageStore,
    manifest: &ImageManifestDigest,
    recorder: &Arc<OpRecorder>,
    options: &ExtractOptions,
    userns: Option<&SubordinateSource>,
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
    let session = begin_overlay_pull(store, options)
        .map_err(|e| pre_core(trait_failure(&e, Stage::Unpack)))?;
    let unpack = UsernsUnpack {
        source: userns,
        started: Cell::new(false),
    };
    let lower = ensure_lower(
        store,
        &session,
        manifest,
        options,
        owner,
        &oci_recorder,
        &unpack,
    );
    let close = match userns {
        Some(source) if unpack.started.get() => remove_unpack_in_userns(&session, source),
        _ => true,
    };
    let created = lower
        .map_err(|StepError(e)| pre_core(e))
        .and_then(|lower| create(&lower));
    // 参照の登録の後に閉じる。閉じられなくてもリースが残るだけで木は守られる側に倒れる（回収は次の pull の復旧）。
    if close {
        let _ = session.abort();
    }
    if let Some(line) = unpack_left_warning(close, &created) {
        emit_warning_bounded(line, write_warning_to_stderr, WARNING_WRITE_TIMEOUT);
    }
    created
}

/// overlay の下位層の pull セッションを始める。範囲写像なら `unpack/` をホスト権限で消さない印を付ける（SEC-5・#5720）。
///
/// abort / publish の後始末は、user namespace の子で消せなかった `unpack/` を staging ごと残す（cri の pull と同じ）。
/// 呼び出し側の「子で消せたときだけ閉じる」判定が崩れても、subuid 所有の木をこのプロセスの権限で消さない。
fn begin_overlay_pull<'a>(
    store: &'a ImageStore,
    options: &ExtractOptions,
) -> Result<PullSession<'a>, OciError> {
    let mut session = store.begin_pull_generated()?;
    if matches!(
        options.ownership,
        OwnershipPolicy::ChownInUserNamespace { .. }
    ) {
        session.keep_unpack_on_cleanup();
    }
    Ok(session)
}

const EVT_OVERLAY_UNPACK_LEFT: LogEvent = warn_event("image_overlay_unpack_left");

/// 作成が成功したのに `unpack/` を子の中で消せず閉じなかったときの warn 行（パスは含めない。REPAIR-4・#5717）。
///
/// 失敗の経路は出さない（stderr はエラーの JSON 1 行のまま）。
fn unpack_left_warning<T, E>(closed: bool, created: &Result<T, E>) -> Option<String> {
    (!closed && created.is_ok()).then(|| {
        warn_line(
            EVT_OVERLAY_UNPACK_LEFT,
            &[(
                "message",
                LogValue::Str(
                    "the image unpack staging area could not be removed in a user namespace; \
                     it is left for the next pull's recovery",
                ),
            )],
        )
    })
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

/// 範囲写像の展開の入力元と、`unpack/` を作ったかの印（[`ensure_lower`] が立て、呼び出し側が後始末を決める）。
struct UsernsUnpack<'a> {
    /// 写像の入力元。`None` なら範囲写像の展開は拒否する。
    source: Option<&'a SubordinateSource>,
    /// 範囲写像で `unpack/` を作る前に立つ。
    started: Cell<bool>,
}

/// 共有下位層の木（`<store root>/rootfs/sha256/<config-hex>/rootfs`）を用意し、その絶対パスを返す。
///
/// 層の開き方・期限・合計サイズの上限は `create --unpack` と同じ。範囲写像は `unpack.source` の子の中で展開し、
/// 入力元が無ければ `unpack/` を作る前に拒む。範囲写像で `unpack/` を作る前に `unpack.started` を立てる。
fn ensure_lower(
    store: &ImageStore,
    session: &PullSession<'_>,
    manifest: &ImageManifestDigest,
    options: &ExtractOptions,
    owner: u32,
    recorder: &CliOciRecorder,
    unpack: &UsernsUnpack<'_>,
) -> Result<PathBuf, StepError> {
    let userns = unpack.source;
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
    let in_userns = matches!(
        options.ownership,
        OwnershipPolicy::ChownInUserNamespace { .. }
    );
    let before_unpack = || match (in_userns, userns) {
        (true, None) => Err(StepError(TraitError::new(
            ErrorCode::FailedPrecondition,
            "subordinate-owned layer extraction is not available",
        ))),
        (true, Some(_)) => {
            unpack.started.set(true);
            Ok(())
        }
        (false, _) => Ok(()),
    };
    let extract = |image_layers: &[ImageLayer<'_>], root: &ExtractRoot| {
        let mut budget = ExtractBudget::new();
        if let Some(d) = deadline {
            budget = budget.with_deadline(d);
        }
        if let (true, Some(source)) = (in_userns, userns) {
            let d = deadline.ok_or_else(|| {
                oci(&OciError::new(
                    OciErrorCode::Internal,
                    "image unpack deadline overflow",
                ))
            })?;
            return extract_in_userns(source, recorder, image_layers, root, options, &budget, d);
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

/// `image rm`・`image prune` の後の回収の期限（plugin-cri の `RemoveImage` の後と同じ）。
const RECLAIM_BUDGET: Duration = Duration::from_secs(30);

const EVT_ROOTFS_RECLAIM: LogEvent = warn_event("image_rootfs_reclaim_incomplete");

/// `image rm`・`image prune` の成功の後に、参照の無い展開済み rootfs を回収する（OCI-7・SEC-5・CLI-1）。
///
/// - 前提: oci の `@lock` を持っていない（ロックの順は `@reclaim-lock` ＞ `@lock`）。CLI は単一スレッドで呼ぶ
/// - 範囲写像: user namespace の子の中で消す（[`TreeRemoval::InUserns`]）。入れない・写像を解決できないなら
///   ホスト権限で消さず失敗にし、木は `rootfs/reclaim/` に残る（#5698）
/// - 展開設定を解決できなければ回収しない（plugin-cri と同じ）
/// - stdout・終了コードは変えない。busy・failed・エラーのときだけ stderr に warn を 1 行出す
pub(super) fn reclaim_after_image_gc(store: &ImageStore) {
    let Ok(options) = resolve_extract_options() else {
        return;
    };
    let removal = match options.ownership {
        OwnershipPolicy::ChownInUserNamespace { .. } => TreeRemoval::InUserns(subordinate_source()),
        _ => TreeRemoval::Host,
    };
    let line = reclaim_warning(&reclaim_rootfs(store, &removal, RECLAIM_BUDGET));
    if let Some(line) = line {
        emit_warning_bounded(line, write_warning_to_stderr, WARNING_WRITE_TIMEOUT);
    }
}

/// 回収の木の消し方。
enum TreeRemoval {
    /// このプロセスの権限で消す（範囲写像でない）。
    Host,
    /// 範囲写像: user namespace の子の中で消す。`None`（写像の入力元が無い）は消さずに `FailedPrecondition`。
    InUserns(Option<SubordinateSource>),
}

#[cfg(target_os = "linux")]
type SubordinateSource = fandhe_container_core::oci_runtime::SubordinateIdSource;
#[cfg(not(target_os = "linux"))]
type SubordinateSource = std::convert::Infallible;

/// 範囲写像の入力元（start と同じ解決）。範囲写像でない・解決できないなら `None`。
#[cfg(target_os = "linux")]
fn subordinate_source() -> Option<SubordinateSource> {
    use fandhe_container_core::exec::IsolationPrivilege;
    match fandhe_container_supervisor::start_entry::resolve_self_launch_privilege() {
        Ok((IsolationPrivilege::RootlessSubordinateIds, source)) => source,
        _ => None,
    }
}

#[cfg(not(target_os = "linux"))]
fn subordinate_source() -> Option<SubordinateSource> {
    None
}

/// `record` のコンテナを delete するときの設定（OCI-7・SEC-5・#5999）。
///
/// 範囲写像なら、共有の rootfs の書き込みの層と、起動した複製（`create --unpack`）の rootfs を user namespace の子の中で
/// 消す。前提: 呼び出しプロセスは単一スレッド（CLI の delete）。満たさない・子に入れないときは、core が木を残して `Kept` を
/// 返す（delete は警告を出して成功する）。書き込みの層のうち実効 uid の所有の物は、core が子を作る前に消す（#6045）。
pub(super) fn delete_options_for(record: &StateRecord) -> DeleteOptions {
    delete_options_with(record, subordinate_source)
}

/// [`delete_options_for`] の本体。`source`（範囲写像の入力元）は、subuid 所有の物が混ざりうる記録のときだけ解決する。
///
/// 複製は実行ユーザーの所有で展開するので、起動する前（`Created`）はホストの実効 ID で消せる。user namespace に
/// 入れないホストでも、起動していない複製を消せるようにここで分ける（#6005）。
fn delete_options_with(
    record: &StateRecord,
    source: impl FnOnce() -> Option<SubordinateSource>,
) -> DeleteOptions {
    let options = DeleteOptions::new();
    #[cfg(target_os = "linux")]
    if (record.rootfs_overlay().is_some()
        || (record.image_rootfs().is_some() && record.status().state() != ContainerState::Created))
        && let Some(source) = source()
    {
        return options.with_rootfs_privilege(ImageRootfsPrivilege::SubordinateIds(source));
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (record, source);
    options
}

/// 回収の本体。消し方は [`TreeRemoval`]。
fn reclaim_rootfs(
    store: &ImageStore,
    removal: &TreeRemoval,
    budget: Duration,
) -> Result<RootfsReclaim, OciError> {
    let deadline = Instant::now().checked_add(budget).ok_or_else(|| {
        OciError::new(OciErrorCode::InvalidArgument, "reclaim budget is too large")
    })?;
    store.reclaim_unused_rootfs(&mut |e| match removal {
        TreeRemoval::Host => e.remove_rootfs_until(deadline),
        TreeRemoval::InUserns(Some(source)) => remove_in_userns(e, source, deadline),
        TreeRemoval::InUserns(None) => Err(OciError::new(
            OciErrorCode::FailedPrecondition,
            "subordinate-owned tree removal is not available",
        )),
    })
}

/// user namespace の子の中で `e` の `rootfs/` を消す（oci の削除と同じ fd 起点・symlink 非追従・マウント非越境）。
///
/// 子から親へは [`userns_child`] の固定の値だけを運ぶ。どの失敗でも木は `reclaim/` に残る。
#[cfg(target_os = "linux")]
fn remove_in_userns(
    e: &fandhe_container_oci::image_management::ReclaimEntry<'_>,
    source: &SubordinateSource,
    deadline: Instant,
) -> Result<(), OciError> {
    userns_removal_result(
        fandhe_container_core::oci_runtime::run_in_subordinate_userns_until(
            source,
            deadline,
            || match e.remove_rootfs_until(deadline) {
                Ok(()) => userns_child::REMOVED,
                Err(err) if err.code() == OciErrorCode::Timeout => userns_child::TIMEOUT,
                Err(err) if err.code() == OciErrorCode::FailedPrecondition => userns_child::REFUSED,
                Err(_) => userns_child::FAILED,
            },
        ),
    )
}

/// 範囲写像の層を user namespace の子の中で `root` へ展開する（oci の展開の守りはそのまま。SEC-5・OCI-2・#5494）。
///
/// - 子は継承した blob と `root` の fd だけを使い、記録は捨てる（親と共有する stderr へ書かない）
/// - 記録: 親が子の前後を測り、`oci.layer.extract` を展開全体で 1 件 `recorder` へ記録する（子から層ごとの結果は運べない）
/// - oci の展開は入口で、子の写像が `options` の写像と同じで ns の中の root であることを確かめる
/// - エラー: 入れない・期限切れ・子の失敗はホスト権限で展開し直さない。`root` は途中まで書かれうる（呼び出し側が破棄する）
#[cfg(target_os = "linux")]
fn extract_in_userns(
    source: &SubordinateSource,
    recorder: &dyn OciOpRecorder,
    layers: &[ImageLayer<'_>],
    root: &ExtractRoot,
    options: &ExtractOptions,
    budget: &ExtractBudget<'_>,
    deadline: Instant,
) -> Result<(), StepError> {
    let started = Instant::now();
    let r = fandhe_container_core::oci_runtime::run_in_subordinate_userns_until(
        source,
        deadline,
        || match extract_image_layers_bounded_in(
            &fandhe_container_oci::instrument::NoopOciOpRecorder,
            layers,
            root,
            DEFAULT_MAX_UNCOMPRESSED_LAYER_BYTES,
            ExtractLimits::default(),
            options,
            budget,
        ) {
            Ok(_) => userns_child::EXTRACTED,
            Err(e) => userns_child::extract_failure(e.code()),
        },
    );
    recorder.record_oci_op(&userns_extract_sample(&r, started.elapsed()));
    userns_extract_result(r)
}

#[cfg(not(target_os = "linux"))]
fn extract_in_userns(
    source: &SubordinateSource,
    _: &dyn OciOpRecorder,
    _: &[ImageLayer<'_>],
    _: &ExtractRoot,
    _: &ExtractOptions,
    _: &ExtractBudget<'_>,
    _: Instant,
) -> Result<(), StepError> {
    match *source {}
}

/// 展開の子の結果の区分（純関数）。成功は子の 0 だけで `None`。core の失敗は `Timeout`・`Internal`・
/// それ以外は `FailedPrecondition`、子の失敗は [`userns_child::EXTRACT_FAILURES`] の区分。
#[cfg(target_os = "linux")]
fn userns_extract_code(r: &Result<UsernsChildCode, TraitError>) -> Option<OciErrorCode> {
    match r {
        Err(err) => Some(match err.code() {
            ErrorCode::Timeout => OciErrorCode::Timeout,
            ErrorCode::Internal => OciErrorCode::Internal,
            _ => OciErrorCode::FailedPrecondition,
        }),
        Ok(code) => usize::from(code.get()).checked_sub(1).map(|i| {
            userns_child::EXTRACT_FAILURES
                .get(i)
                .copied()
                .unwrap_or(OciErrorCode::Internal)
        }),
    }
}

/// 展開の子の結果をエラーへ写す（純関数）。core の失敗と子の失敗は、それぞれ区分つきの固定文言。
#[cfg(target_os = "linux")]
fn userns_extract_result(r: Result<UsernsChildCode, TraitError>) -> Result<(), StepError> {
    match userns_extract_code(&r) {
        None => Ok(()),
        Some(code) if r.is_err() => Err(StepError(TraitError::new(
            map_code(code),
            "cannot extract image layers in a user namespace",
        ))),
        Some(code) => Err(oci(&OciError::new(
            code,
            "image layer extraction failed in a user namespace",
        ))),
    }
}

/// 展開の子の結果を、ホストの展開と同じ種別（`oci.layer.extract`）・同じ区分の記録 1 件にする（純関数。REPAIR-4）。
#[cfg(target_os = "linux")]
fn userns_extract_sample(
    r: &Result<UsernsChildCode, TraitError>,
    latency: Duration,
) -> OciOpSample {
    let code = userns_extract_code(r);
    let outcome = match code {
        None => OciOpOutcome::Success,
        Some(_) => OciOpOutcome::Failure,
    };
    OciOpSample::new(OciOpKind::ExtractLayer, outcome, code, latency)
}

/// pull の `unpack/` を user namespace の子の中で消す（fd 起点の oci の削除）。消せたときだけ `true`。
#[cfg(target_os = "linux")]
fn remove_unpack_in_userns(session: &PullSession<'_>, source: &SubordinateSource) -> bool {
    let Some(deadline) = Instant::now().checked_add(RECLAIM_BUDGET) else {
        return false;
    };
    let r = fandhe_container_core::oci_runtime::run_in_subordinate_userns_until(
        source,
        deadline,
        || match session.remove_unpack_dir() {
            Ok(()) => userns_child::REMOVED,
            Err(_) => userns_child::FAILED,
        },
    );
    matches!(r, Ok(userns_child::REMOVED))
}

#[cfg(not(target_os = "linux"))]
fn remove_unpack_in_userns(_: &PullSession<'_>, source: &SubordinateSource) -> bool {
    match *source {}
}

/// user namespace の子の結果（core の予約の 13 以上は使わない）。
///
/// - 削除: 0 = 消した・1 = 期限切れ・2 = 拒否・3 = 失敗
/// - 展開: 0 = 展開した・1〜11 = 失敗の区分（[`EXTRACT_FAILURES`](userns_child::EXTRACT_FAILURES) の添字 + 1）。12 は使わない
#[cfg(target_os = "linux")]
mod userns_child {
    use fandhe_container_core::oci_runtime::UsernsChildCode;
    use fandhe_container_oci::error::OciErrorCode;

    /// 範囲外はコンパイル時に止まる（const の初期化にだけ使う）。
    const fn code(c: u8) -> UsernsChildCode {
        match UsernsChildCode::new(c) {
            Some(v) => v,
            None => panic!("user namespace child code out of range"),
        }
    }

    pub(super) const REMOVED: UsernsChildCode = code(0);
    pub(super) const TIMEOUT: UsernsChildCode = code(1);
    pub(super) const REFUSED: UsernsChildCode = code(2);
    pub(super) const FAILED: UsernsChildCode = code(3);

    pub(super) const EXTRACTED: UsernsChildCode = code(0);

    /// 展開の失敗の区分（子の値 = 添字 + 1）。
    pub(super) const EXTRACT_FAILURES: [OciErrorCode; 11] = [
        OciErrorCode::InvalidArgument,
        OciErrorCode::Unimplemented,
        OciErrorCode::Unavailable,
        OciErrorCode::Timeout,
        OciErrorCode::PermissionDenied,
        OciErrorCode::NotFound,
        OciErrorCode::DataLoss,
        OciErrorCode::ResourceExhausted,
        OciErrorCode::FailedPrecondition,
        OciErrorCode::AlreadyExists,
        OciErrorCode::Internal,
    ];

    /// 展開の失敗の区分を子の値にする。表に無い区分は `Internal`（11）。
    pub(super) fn extract_failure(c: OciErrorCode) -> UsernsChildCode {
        let i = EXTRACT_FAILURES.iter().position(|x| *x == c).unwrap_or(10);
        u8::try_from(i + 1)
            .ok()
            .and_then(UsernsChildCode::new)
            .unwrap_or(code(11))
    }
}

/// 子の実行結果を回収の結果へ写す（純関数）。成功は [`userns_child::REMOVED`] だけ。
#[cfg(target_os = "linux")]
fn userns_removal_result(
    r: Result<fandhe_container_core::oci_runtime::UsernsChildCode, TraitError>,
) -> Result<(), OciError> {
    let code = r.map_err(|err| {
        let code = match err.code() {
            ErrorCode::Timeout => OciErrorCode::Timeout,
            ErrorCode::Internal => OciErrorCode::Internal,
            _ => OciErrorCode::FailedPrecondition,
        };
        OciError::new(code, "cannot remove a subordinate-owned rootfs tree")
    })?;
    match code {
        userns_child::REMOVED => Ok(()),
        userns_child::TIMEOUT => Err(OciError::new(
            OciErrorCode::Timeout,
            "rootfs removal exceeded its deadline",
        )),
        userns_child::REFUSED => Err(OciError::new(
            OciErrorCode::FailedPrecondition,
            "subordinate-owned rootfs tree was refused",
        )),
        _ => Err(OciError::new(
            OciErrorCode::Internal,
            "failed to remove a subordinate-owned rootfs tree",
        )),
    }
}

#[cfg(not(target_os = "linux"))]
fn remove_in_userns(
    _: &fandhe_container_oci::image_management::ReclaimEntry<'_>,
    source: &SubordinateSource,
    _: Instant,
) -> Result<(), OciError> {
    match *source {}
}

/// 回収の結果の warn 行（件数と最初の失敗の code だけで、パス・hex は含めない）。何も残らなければ `None`。
fn reclaim_warning(r: &Result<RootfsReclaim, OciError>) -> Option<String> {
    const LEFT: &str = "unreferenced image rootfs trees were left for a later reclaim; \
        trees that could not be removed stay under rootfs/reclaim and are retried by the next \
        reclaim";
    match r {
        Err(e) => Some(warn_line(
            EVT_ROOTFS_RECLAIM,
            &[
                ("code", LogValue::Str(e.code().as_str())),
                ("message", LogValue::Str(LEFT)),
            ],
        )),
        Ok(r) if !r.busy && r.failed.is_empty() => None,
        Ok(r) => {
            let count = |n: usize| LogValue::U64(u64::try_from(n).unwrap_or(u64::MAX));
            let mut fields = vec![
                ("busy", LogValue::Bool(r.busy)),
                ("removed", count(r.removed.len())),
                ("failed", count(r.failed.len())),
            ];
            if let Some((_, code)) = r.failed.first() {
                fields.push(("first_failure", LogValue::Str(code.as_str())));
            }
            fields.push(("message", LogValue::Str(LEFT)));
            Some(warn_line(EVT_ROOTFS_RECLAIM, &fields))
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;

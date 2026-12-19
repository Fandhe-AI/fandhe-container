//! CRI の `cdi_devices` を起動オプション文書（FCOPT1）の `cdi-device`・`cdi-env`・世代へ書く（GPU-2・SUP-12・SEC-1・#2774）。
//!
//! cri が予約注釈 `CRI_CDI_DEVICES_ANNOTATION` で渡した名前を create の時点で解決し、env を記録する。start は同じ名前を
//! 解決し直して記録した env と照合する（`CdiStartPlan::resolve_for_start`）。書けなければ core の create に入らない
//! （要求したデバイスを黙って落とさない。fail-closed）。
//!
//! 注釈は cri の CreateContainer が検証済みの `cdi_devices` から付ける（利用者の annotations の同じキーは cri が拒否する）。
//! ここでも値を信頼せず、文書の上限と形で検証し直す。

use std::path::Path;
use std::time::{Duration, Instant};

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::traits::{CreateRequest, ErrorCode, TraitError};
use fandhe_container_cri::adapter::{CRI_CDI_DEVICES_ANNOTATION, CRI_IMAGE_ID_ANNOTATION};
use fandhe_container_supervisor::cdi_start::CdiStartPlan;
use fandhe_container_supervisor::container_options::document::ContainerOptionsDocument;
use fandhe_container_supervisor::container_options::store::{
    self as options_store, PreparedOptions,
};
use fandhe_container_supervisor::supervisor_log::{BoundedFailure, run_bounded_waiting};

/// 注釈の名前を解決し、文書を書いて ID 単位のロックを持つ。
///
/// - 戻り値: 世代を足した要求と、core の create が終わるまで保持する [`PreparedOptions`]。注釈が無ければ `None`
/// - 前提: `id_absent` はロック保持中に状態の記録が無いことを確かめる（plugin-cri 自身のストアで判定する）
/// - エラー: 状態ルートが無ければ `Unimplemented`。名前の検証・解決は supervisor の分類（`InvalidArgument`・`NotFound` 等）。
///   書き込みは `prepare_create` の分類で、作業スレッドが埋まれば `ResourceExhausted`、`deadline` 切れは `Timeout`
pub(crate) fn prepare(
    root: Option<&Path>,
    recorder: &OpRecorder,
    req: &CreateRequest,
    id_absent: impl FnOnce() -> bool + Send + 'static,
    deadline: Instant,
) -> Result<Option<(CreateRequest, PreparedOptions)>, TraitError> {
    let Some(joined) = req.annotations().get(CRI_CDI_DEVICES_ANNOTATION) else {
        return Ok(None);
    };
    let root = root.ok_or_else(|| {
        TraitError::new(
            ErrorCode::Unimplemented,
            "cdi devices require a host state root",
        )
    })?;
    let names: Vec<String> = joined.split(',').map(str::to_owned).collect();
    // 件数・長さ・形・重複を spec を読む前に検証する（上限は文書と同じ）。
    ContainerOptionsDocument::default().with_cdi(names.clone(), Vec::new())?;
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let env = CdiStartPlan::resolve_with_recorder(&refs, recorder)?.env();
    let doc = ContainerOptionsDocument::default().with_cdi(names, env)?;
    write(root, req, &doc, id_absent, deadline).map(Some)
}

/// 世代（`bind_generation` が足す乱数 16 バイトの hex）の長さ。
const GENERATION_VALUE_BYTES: usize = 32;

/// 本番の create が `cdi-devices` のほかに必ず足す注釈（image-id・世代・image-root）の合計バイト数（GPU-2・CRI-2・#5570）。
///
/// core の `Annotations` と同じくキーと値の長さの和。`images_root` は `attach_image_root` と同じ正規パスで数え、正規化
/// できなければ値の分を引かない（少なく見積もる。通る要求を入口で拒否せず、超過は create が従来どおり拒否する）。
pub(crate) fn annotation_reserve(images_root: &Path) -> usize {
    let root_len = std::fs::canonicalize(images_root).map_or(0, |p| p.as_os_str().len());
    CRI_IMAGE_ID_ANNOTATION.len()
        + "sha256:".len()
        + 64
        + options_store::GENERATION_ANNOTATION.len()
        + GENERATION_VALUE_BYTES
        + crate::image_refs::IMAGE_ROOT_ANNOTATION.len()
        + root_len
}

/// 世代を足して文書を書く（[`prepare`] の解決の後半）。
pub(crate) fn write(
    root: &Path,
    req: &CreateRequest,
    doc: &ContainerOptionsDocument,
    id_absent: impl FnOnce() -> bool + Send + 'static,
    deadline: Instant,
) -> Result<(CreateRequest, PreparedOptions), TraitError> {
    let (bound, doc) = options_store::bind_generation(req, doc)?;
    let (root, id) = (root.to_path_buf(), req.id().clone());
    let timeout = remaining(deadline);
    let prepared = run_io(
        move || {
            let lock_wait = options_store::OPTIONS_LOCK_WAIT.min(timeout);
            options_store::prepare_create(&root, &id, &doc, id_absent, lock_wait)
        },
        timeout,
    )?;
    prepared.report_hook_dir_left();
    Ok((bound, prepared))
}

/// core の create が失敗したとき、自分が書いた文書とロックファイルを期限つきで消す。
pub(crate) fn rollback(prepared: PreparedOptions, deadline: Instant) -> Result<(), TraitError> {
    run_io(move || prepared.rollback(), remaining(deadline))
}

/// 全体の期限までの残りと `OPTIONS_REMOVE_TIMEOUT` の小さい方（REPAIR-5）。
fn remaining(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .min(options_store::OPTIONS_REMOVE_TIMEOUT)
}

/// 期限つきの作業スレッドで文書の I/O を行う（REPAIR-5）。
///
/// 期限切れは `Timeout`、枠の満杯は `ResourceExhausted`。`run_bounded_waiting` は期限 0 も `Busy` で返すため、
/// 期限が尽きていれば呼ばずに `Timeout` を返す（ERR-2）。
fn run_io<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, TraitError> + Send + 'static,
    timeout: Duration,
) -> Result<T, TraitError> {
    if timeout.is_zero() {
        return Err(TraitError::new(
            ErrorCode::Timeout,
            "container options file I/O deadline has passed",
        ));
    }
    match run_bounded_waiting(job, timeout) {
        Ok(result) => result,
        Err(BoundedFailure::Busy) => Err(TraitError::new(
            ErrorCode::ResourceExhausted,
            "container options file workers are busy",
        )),
        Err(BoundedFailure::Unfinished) => Err(TraitError::new(
            ErrorCode::Timeout,
            "container options file I/O did not finish within the deadline",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_container_core::traits::ContainerId;
    use fandhe_container_cri::adapter::{CRI_CDI_DEVICE_NAME_MAX, CRI_CDI_DEVICES_MAX};
    use fandhe_container_supervisor::container_options::document::{
        CDI_DEVICE_MAX_RECORDS, CDI_DEVICE_RECORD_MAX,
    };
    use fandhe_container_supervisor::container_options::store::GENERATION_ANNOTATION;

    /// cri の入口の上限は文書の上限と同じ（GPU-2・SEC-1）。
    #[test]
    fn gpu2_cri_entry_limits_match_options_document() {
        assert_eq!(CRI_CDI_DEVICES_MAX, CDI_DEVICE_MAX_RECORDS);
        assert_eq!(CRI_CDI_DEVICE_NAME_MAX, CDI_DEVICE_RECORD_MAX);
    }

    fn tmp() -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "fc-cdi-opts-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        p
    }

    fn req(root: &Path) -> CreateRequest {
        CreateRequest::new(ContainerId::new("web").unwrap(), root.join("bundle")).unwrap()
    }

    /// 文書に `cdi-device`・`cdi-env`・要求の注釈と同じ世代が載り、巻き戻しで消える（GPU-2・SUP-12・SEC-1）。
    #[test]
    fn gpu2_sup12_write_records_cdi_and_generation_then_rollback_removes() {
        let root = tmp();
        let doc = ContainerOptionsDocument::default()
            .with_cdi(vec!["vendor.example/gpu=0".into()], vec!["GPU=0".into()])
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let (bound, prepared) = write(&root, &req(&root), &doc, || true, deadline).unwrap();
        let id = bound.id().clone();
        let written = options_store::read(&root, &id).unwrap().unwrap();
        assert_eq!(written.cdi_devices(), ["vendor.example/gpu=0"]);
        assert_eq!(written.cdi_env(), ["GPU=0"]);
        assert_eq!(
            written.generation(),
            bound.annotations().get(GENERATION_ANNOTATION)
        );
        rollback(prepared, deadline).unwrap();
        assert!(options_store::read(&root, &id).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 期限切れは枠の満杯と区別して `Timeout` を返し、文書もロックファイルも作らない（REPAIR-5・ERR-2）。
    #[test]
    fn repair5_write_after_deadline_is_timeout_and_writes_nothing() {
        let root = tmp();
        let doc = ContainerOptionsDocument::default()
            .with_cdi(vec!["vendor.example/gpu=0".into()], vec![])
            .unwrap();
        let e = write(&root, &req(&root), &doc, || true, Instant::now()).unwrap_err();
        assert_eq!(e.code(), ErrorCode::Timeout);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 注釈が無ければ何も書かず、状態ルートが無ければ `Unimplemented`（GPU-2）。
    #[test]
    fn gpu2_prepare_skips_without_annotation_and_needs_state_root() {
        let root = tmp();
        let deadline = Instant::now() + Duration::from_secs(10);
        let plain = req(&root);
        let recorder = OpRecorder::new();
        assert!(
            prepare(Some(&root), &recorder, &plain, || true, deadline)
                .unwrap()
                .is_none()
        );
        let annotated = plain.with_annotations(
            fandhe_container_core::traits::Annotations::new([(
                CRI_CDI_DEVICES_ANNOTATION.to_owned(),
                "vendor.example/gpu=0".to_owned(),
            )])
            .unwrap(),
        );
        let e = prepare(None, &recorder, &annotated, || true, deadline).unwrap_err();
        assert_eq!(e.code(), ErrorCode::Unimplemented);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// [`annotation_reserve`] が、実際に世代と image-root を足した要求の合計と一致する（上限ちょうどは両方を足せ、
    /// 1 バイト超えは足せない。GPU-2・CRI-2・#5570）。
    #[test]
    fn gpu2_cri2_5570_annotation_reserve_matches_what_create_adds() {
        use fandhe_container_core::traits::{ANNOTATIONS_MAX_TOTAL_BYTES, Annotations};
        let root = tmp();
        let images = fandhe_container_oci::image_management::ImageStore::open(&root).unwrap();
        let doc = ContainerOptionsDocument::default()
            .with_cdi(vec!["v/c=d".into()], Vec::new())
            .unwrap();
        let room = ANNOTATIONS_MAX_TOTAL_BYTES
            - CRI_CDI_DEVICES_ANNOTATION.len()
            - annotation_reserve(&root);
        let attach = |joined: usize| {
            let annotations = Annotations::new([
                (
                    CRI_IMAGE_ID_ANNOTATION.to_owned(),
                    format!("sha256:{}", "a".repeat(64)),
                ),
                (CRI_CDI_DEVICES_ANNOTATION.to_owned(), "d".repeat(joined)),
            ])?;
            let (bound, _) =
                options_store::bind_generation(&req(&root).with_annotations(annotations), &doc)?;
            crate::image_refs::attach_image_root(&bound, &images)
        };
        assert_eq!(attach(room).unwrap().annotations().len(), 4);
        let e = attach(room + 1).unwrap_err();
        assert_eq!(e.message(), "annotations are too large");
        let _ = std::fs::remove_dir_all(&root);
    }
}

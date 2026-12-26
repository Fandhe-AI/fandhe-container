//! `image ls` / `system df` / `image rm` / `image tag` / `image prune` コマンド本体（oci の管理 API への配線。CLI-1・OCI-7・TASK-183）。
//!
//! `commands::run_to` が argv を解析した後に [`run_image`] / [`run_system`] を呼ぶ。実処理は `fandhe-container-oci` の `image_management`
//! へ委ね、CLI は引数の解析・出力の整形・エラーの写像だけを担う。出力は stdout・タブ区切り・LF 固定で、
//! 値は oci が検証済みの newtype（`[A-Za-z0-9._:/@-]`）と 10 進整数だけのためエスケープ不要（argv の値は埋め込まない。
//! JSON は手組みしない。REPAIR-2）。各形式は整形関数の doc。構文は `image ls|prune` / `system df` / `image rm [--force] <ref>` /
//! `image tag <source> <target>`（いずれも任意で `--image-root <abs>`。`--force` は rm だけ）。
//!
//! - 参照解釈・`name@digest` の扱いと判断記録（#2659）は `parse_ref` の doc、`--image-root` の省略時の既定は `image_root_for` の
//!   doc、エラー写像は `map_code` の doc、`image rm` の排他手順は `run_image_rm_recorded` の doc。
//!
//! 未実装・前提（実装済みを装わない。REPAIR-3）:
//! - 在庫・コンテナ参照は永続化済み（`ImageStore::lock` が排他取得のたびに読み直す）。在庫を埋めるのは cri の
//!   `OciImagePuller::pull`（`PullImage`）で、CLI に `pull` は無い。pull していない root は在庫が空のため、
//!   `image ls` はヘッダのみ・`system df` の images 側は 0 件（キャッシュ側は実ファイルを全件「未登録」と数える）、
//!   `image rm` と `image tag` は `NOT_FOUND`（在庫が入れば `image tag` のタグはプロセスをまたいで残る）。
//! - `--image-root` の経路では `recover_stale_pulls` を呼ばない（CLI は pull を持たず短命で、同じ root を使う plugin-cri の
//!   起動時に回収される。OCI-7）。省略時の既定は plugin-cri のキャッシュと同じ位置で、
//!   永続の置き場は未決（`docs/design/image-root-default.md`）。
//! - macOS / Windows はイメージキャッシュの置き場が未決のため、ローカルの oci を呼ばず他コマンドと同じ plugin
//!   解決の失敗（`list_logs::store_open_failure`）で fail-closed に失敗する。`system df` は containers・staging・展開後サイズを
//!   出さない（oci の `DiskUsage` に項目はあるが、CLI は containers・展開後サイズを測って合成せず、staging も表に写さない）。
//! - oci の `OciOpRecorder` は `oci_recorder::CliOciRecorder` で CLI の `OpRecorder` へ橋渡しして各 `ImageStore` に付ける（`oci.*` の
//!   名前で記録。REPAIR-4・OCI-1）。

use std::io::Write;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Instant;

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::sanitize::sanitize_display_bounded;
use fandhe_container_core::traits::{
    ContainerState, ErrorCode, ListStateRequest, MAX_PAGE_SIZE, StateStore, TraitError,
};
use fandhe_container_oci::error::{OciError, OciErrorCode};
use fandhe_container_oci::image_management::{
    ContainerRefId, DiskUsage, ImageList, ImagePruneOutcome, ImageRmKind, ImageRmOptions,
    ImageRmOutcome, ImageRmPlan, ImageRmTarget, ImageStore, ImageTagChange, ImageTagOutcome,
    ImageTagSource, StoppedContainers, TagKey,
};
use fandhe_container_oci::instrument::OciOpRecorder;
use fandhe_container_oci::reference::{Digest, ImageReference, Reference};

use super::CliExit;
use super::args::{GlobalArgs, ImageArgs, SystemArgs};
use super::create_start::{OP_LOG_ENV, export_ops, open_store};
use super::image_refs::{is_bare_digest_form, legacy_scope, ref_key, state_scope};
use super::image_root::{ImageRootHost, resolve_default_image_root};
use super::list_logs::{MAX_LIST_PAGES, record_op, store_open_failure};
use super::oci_recorder::CliOciRecorder;
use super::ref_reconcile::{reconcile_for_image_gc, reconcile_for_image_rm};
use crate::error::CliError;

/// `image ls` の固定ヘッダ行（LF 終端）。
const IMAGE_LS_HEADER: &str = "REPOSITORY\tTAG\tDIGEST\tSIZE\tMISSING\n";
/// `system df` の固定ヘッダ行（LF 終端）。
const SYSTEM_DF_HEADER: &str = "KEY\tVALUE\n";

const MSG_ROOT_NOT_FOUND: &str = "image store root not found";
const MSG_ROOT_NOT_DIRECTORY: &str = "image store root is not a directory";
const MSG_LOCKED: &str = "image store is locked by another operation";
const MSG_IMAGE_NOT_FOUND: &str = "image not found";
const MSG_IN_USE: &str = "image is in use by container(s)";
const MSG_IN_USE_HINT: &str = "; use --force to untag images used only by stopped containers";
/// 使用中エラーに載せるコンテナ ID の件数の上限。超えた分は件数だけ示す（OCI-7・ERR-1）。
const IN_USE_IDS_SHOWN: usize = 5;
/// 使用中エラーの ID 1 件あたりの上限バイト数。CRI・containerd の ID（hex 64 桁）は切らずに載る。
const IN_USE_ID_MAX_BYTES: usize = 64;
const MSG_UNDELETED: &str = "image record removed but some blob files could not be deleted";
const MSG_BLOB_DIR: &str = "image store blob directory is invalid";
/// `image prune` の `FailedPrecondition`。blob ディレクトリの不正と未完了の削除（ジャーナル・テーブル操作）が同じ code で来る。
const MSG_PRUNE_NOT_READY: &str = "image store is not ready for prune (invalid blob directory or a pending deletion); retry later";
const MSG_PRUNE_UNDELETED: &str = "images were pruned but some blob files could not be deleted";
const MSG_SCAN_LIMIT: &str = "image store scan limit exceeded";
const MSG_TAG_LIMIT: &str = "image tag limit exceeded";
const MSG_REF_LIMIT: &str = "container reference limit exceeded";
const MSG_CONFIG_LIMIT: &str = "image config limit exceeded";
pub(super) const MSG_TAG_NOT_FOUND: &str = "image tag not found";
const MSG_UNPACK_PRECONDITION: &str = "image layers cannot be unpacked; the image layer information may be missing, pull the image again";
const MSG_UNPACK_DATA_LOSS: &str = "image layer failed verification";
const MSG_UNPACK_LIMIT: &str = "image layers exceed the size limit";
const MSG_UNPACK_TIMEOUT: &str = "image unpack timed out";
/// digest に見えるが `sha256:<小文字 hex 64 桁>` でない入力の固定文言（core の `ImageManifestDigest::new` と同一。試験で照合）。
const MSG_BAD_DIGEST: &str = "manifest digest must be sha256:<64 lowercase hex>";
const MSG_TAG_TARGET: &str = "target must be a tag reference";

/// 失敗が出た段階。同じ `OciErrorCode` でも段階で意味が違う（`NotFound` はストア root の不在か対象イメージの不在か）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stage {
    /// `ImageStore::open`（root の検証）。
    Open,
    /// `ImageStore::lock`（排他区間の取得）。
    Lock,
    /// ls / df の読み取り。
    Read,
    /// `image rm` の判定・実行。
    Remove,
    /// `image tag` の解決・登録（排他の取得失敗も含む）。
    Tag,
    /// `image prune` の実行。
    Prune,
    /// create / delete のコンテナ参照の登録・解除（`image_refs::StoreImageRefs`。OCI-7）。
    Refs,
    /// create と `up` の事前検査のイメージ config の読み取り（`ImageStore::image_process_config`。OCI-1・SUP-9・STACK-8）。
    Config,
    /// create の `--image` のタグ参照の解決（`image_refs::resolve_create_image`。OCI-7・CLI-1）。
    Resolve,
    /// create `--unpack` のレイヤー展開（`image_unpack::StoreImageRootfsUnpacker`。OCI-7・OCI-1）。
    Unpack,
}

/// oci の分類を core の `ErrorCode` へ写す（ERR-1・ERR-2）。`OciErrorCode` も `#[non_exhaustive]` で `_` 腕が要り、
/// `DataLoss`（core に対応が無い）と未知は `Internal` に畳む。全件の対応は試験が `OciErrorCode::ALL` から照合する。
///
/// 同名で写し（`ResourceExhausted` は `RESOURCE_EXHAUSTED`）、`message` は本 module の固定文言表のみで、
/// oci の `OciError::message`（コンテナ ID を含みうる）は出力へ流さない。
pub(super) fn map_code(code: OciErrorCode) -> ErrorCode {
    match code {
        OciErrorCode::InvalidArgument => ErrorCode::InvalidArgument,
        OciErrorCode::NotFound => ErrorCode::NotFound,
        OciErrorCode::AlreadyExists => ErrorCode::AlreadyExists,
        OciErrorCode::FailedPrecondition => ErrorCode::FailedPrecondition,
        OciErrorCode::PermissionDenied => ErrorCode::PermissionDenied,
        OciErrorCode::Timeout => ErrorCode::Timeout,
        OciErrorCode::Unimplemented => ErrorCode::Unimplemented,
        OciErrorCode::Unavailable => ErrorCode::Unavailable,
        OciErrorCode::ResourceExhausted => ErrorCode::ResourceExhausted,
        _ => ErrorCode::Internal,
    }
}

/// 段階つきの固定文言表。oci の `message` は使わない（argv・パス・コンテナ ID を出力へ埋め込まない）。
pub(super) fn failure_message(code: OciErrorCode, stage: Stage) -> &'static str {
    match (stage, code) {
        (Stage::Open, OciErrorCode::NotFound) => MSG_ROOT_NOT_FOUND,
        (Stage::Open, OciErrorCode::FailedPrecondition) => MSG_ROOT_NOT_DIRECTORY,
        (Stage::Lock, OciErrorCode::Timeout) => MSG_LOCKED,
        (Stage::Remove | Stage::Tag, OciErrorCode::NotFound) => MSG_IMAGE_NOT_FOUND,
        // `ImageStore::tag_image` の Timeout は排他の取得失敗だけ。
        (Stage::Tag, OciErrorCode::Timeout) => MSG_LOCKED,
        (Stage::Tag, OciErrorCode::ResourceExhausted) => MSG_TAG_LIMIT,
        // 参照の登録先は `register_container_ref` の NotFound（manifest が在庫に無い）が主。
        (Stage::Resolve, OciErrorCode::NotFound) => MSG_TAG_NOT_FOUND,
        (Stage::Resolve, OciErrorCode::Timeout) => MSG_LOCKED,
        (Stage::Refs | Stage::Config, OciErrorCode::NotFound) => MSG_IMAGE_NOT_FOUND,
        (Stage::Refs | Stage::Config, OciErrorCode::Timeout) => MSG_LOCKED,
        (Stage::Refs, OciErrorCode::ResourceExhausted) => MSG_REF_LIMIT,
        (Stage::Config, OciErrorCode::ResourceExhausted) => MSG_CONFIG_LIMIT,
        // 展開は在庫の mediaType 未記録・信頼条件違反・検査後の差し替え検出が FailedPrecondition に集まる。
        (Stage::Unpack, OciErrorCode::NotFound) => MSG_IMAGE_NOT_FOUND,
        (Stage::Unpack, OciErrorCode::FailedPrecondition) => MSG_UNPACK_PRECONDITION,
        (Stage::Unpack, OciErrorCode::DataLoss) => MSG_UNPACK_DATA_LOSS,
        (Stage::Unpack, OciErrorCode::ResourceExhausted) => MSG_UNPACK_LIMIT,
        (Stage::Unpack, OciErrorCode::Timeout) => MSG_UNPACK_TIMEOUT,
        (Stage::Prune, OciErrorCode::FailedPrecondition) => MSG_PRUNE_NOT_READY,
        (Stage::Prune, OciErrorCode::Timeout) => MSG_LOCKED,
        (Stage::Read | Stage::Remove, OciErrorCode::FailedPrecondition) => MSG_BLOB_DIR,
        (Stage::Read | Stage::Remove | Stage::Prune, OciErrorCode::ResourceExhausted) => {
            MSG_SCAN_LIMIT
        }
        (_, OciErrorCode::InvalidArgument) => "invalid argument",
        (_, OciErrorCode::AlreadyExists) => "already exists",
        (_, OciErrorCode::FailedPrecondition) => "failed precondition",
        (_, OciErrorCode::PermissionDenied) => "permission denied",
        (_, OciErrorCode::Timeout) => "operation timed out",
        (_, OciErrorCode::Unimplemented) => "not implemented on this platform",
        (_, OciErrorCode::Unavailable) => "unavailable",
        _ => "operation failed",
    }
}

/// oci の失敗を、固定文言つきの core の `TraitError` へ写す（create / delete の配線用。`OciError::message` は流さない）。
pub(super) fn trait_failure(e: &OciError, stage: Stage) -> TraitError {
    TraitError::new(map_code(e.code()), failure_message(e.code(), stage))
}

/// create / delete の `--image-root` を期限つきで開く（REPAIR-5）。core に入る前に呼び、失敗は固定文言の `TraitError`
/// （`Stage::Open`）にする。
pub(super) fn open_image_store_for_lifecycle(
    root: &std::path::Path,
) -> Result<ImageStore, TraitError> {
    let root = root.to_path_buf();
    super::store_open::open_bounded("image", move || open_image_store_unbounded(&root))?
}

/// [`open_image_store_for_lifecycle`] の期限なしの本体。全体を自分の期限で包む `up` の親だけが直接呼ぶ。
pub(super) fn open_image_store_unbounded(root: &std::path::Path) -> Result<ImageStore, TraitError> {
    ImageStore::open(root).map_err(|e| trait_failure(&e, Stage::Open))
}

fn oci_failure(e: &OciError, stage: Stage) -> CliExit {
    CliExit::Error(CliError::new(
        map_code(e.code()),
        failure_message(e.code(), stage),
    ))
}

fn stdout_failure() -> CliExit {
    CliExit::failed(ErrorCode::Internal)
}

/// 1 回の `write_all` にまとめて stdout へ書く（`list` と同じ）。
fn write_out(out: &mut dyn Write, text: &str) -> Result<(), CliExit> {
    out.write_all(text.as_bytes()).map_err(|_| stdout_failure())
}

/// `image ls` の表を作る。固定ヘッダ `REPOSITORY\tTAG\tDIGEST\tSIZE\tMISSING`、1 行 1 エントリ（タグ昇順 → タグなし digest
/// 昇順は oci の順序）。タグなしは `REPOSITORY` と `TAG` が `-`。`MISSING` は欠損 blob 数。0 件はヘッダのみ。
fn format_image_ls(list: &ImageList) -> String {
    let mut s = String::from(IMAGE_LS_HEADER);
    for e in &list.entries {
        match &e.tag {
            Some(t) => {
                s.push_str(&format!("{}/{}\t{}", t.host, t.repository, t.tag));
            }
            None => s.push_str("-\t-"),
        }
        s.push_str(&format!(
            "\t{}\t{}\t{}\n",
            e.digest,
            e.size_bytes,
            e.missing_blobs.len()
        ));
    }
    s
}

/// `system df` の表を作る。固定ヘッダ `KEY\tVALUE` に続く固定順 9 行（`images.*` 4 行・`cache.*` 5 行）。
fn format_system_df(du: &DiskUsage) -> String {
    let mut s = String::from(SYSTEM_DF_HEADER);
    let rows: [(&str, String); 9] = [
        ("images.count", du.images.count.to_string()),
        ("images.bytes", du.images.bytes.to_string()),
        (
            "images.reclaimable_bytes",
            du.images.reclaimable_bytes.to_string(),
        ),
        ("images.missing_blobs", du.images.missing_blobs.to_string()),
        ("cache.blob_count", du.cache.blob_count.to_string()),
        ("cache.bytes", du.cache.bytes.to_string()),
        (
            "cache.unregistered_count",
            du.cache.unregistered_count.to_string(),
        ),
        (
            "cache.unregistered_bytes",
            du.cache.unregistered_bytes.to_string(),
        ),
        (
            "cache.foreign_entries",
            du.cache.foreign_entries.to_string(),
        ),
    ];
    for (k, v) in rows {
        s.push_str(k);
        s.push('\t');
        s.push_str(&v);
        s.push('\n');
    }
    s
}

/// `image rm` の結果を 1 行 1 事実で整形する。`untagged\t<ref>`・`deleted\t<manifest>`・`deleted-blob\t<digest>`。
/// blob の削除に失敗したもの（`undeleted_blobs`）があれば `undeleted-blob\t<digest>` を出したうえで `INTERNAL`（1）
/// で失敗する（参照テーブルは更新済みのため `Ok` で成功と見せない。REPAIR-4）。
fn format_rm_outcome(o: &ImageRmOutcome) -> String {
    let mut s = String::new();
    for t in &o.untagged {
        s.push_str(&format!("untagged\t{t}\n"));
    }
    if o.kind == ImageRmKind::Deleted {
        s.push_str(&format!("deleted\t{}\n", o.manifest));
    }
    for d in &o.deleted_blobs {
        s.push_str(&format!("deleted-blob\t{d}\n"));
    }
    for d in &o.undeleted_blobs {
        s.push_str(&format!("undeleted-blob\t{d}\n"));
    }
    s
}

/// 解析済みのイメージ参照（タグ参照か manifest digest か）。`image rm` の対象と `image tag` の source/target が共有する。
enum ParsedRef {
    Tag(TagKey),
    Digest(Digest),
}

/// digest に見える入力は `Digest::parse` だけで決め（失敗は `MSG_BAD_DIGEST`。タグへ流さない）、それ以外は oci の
/// 参照解析に委ねる。
///
/// - 参照解釈: digest に見える入力（`sha256:` / `sha384:` / `sha512:` で始まり `/` も `@` も含まない）を
///   `image_refs::is_bare_digest_form` で先に判別し（`create --image` と共有。OCI-7）、それ以外を oci の
///   `ImageReference::parse`（docker.io の正規化・`library/` と `latest` の補完を含む）に委ねる。
///   `sha256:<小文字 hex 64 桁>` でない digest 風の入力はタグと誤読せず `INVALID_ARGUMENT`（`MSG_BAD_DIGEST`）で拒否する。repository 名が `sha256` のイメージは `docker.io/library/sha256:<tag>`
///   と書く。
/// - `name@digest` は `create --image` と違い受ける（digest 優先）。rm / tag は manifest digest 自体を対象にする管理操作で、name
///   は構文検証だけ通して捨て、digest 部は `Digest::parse` で厳格に検証するため、操作の範囲は素の digest と同じで
///   広がらない。
/// - 判断（#2659・OCI-7・CLI-1・TASK-183）: (a) 受け続ける。在庫が repository を持つのはタグ（`TagKey`）だけで、
///   digest 指定で pull した manifest に名前は残らないため、「name と在庫の repository の一致を要求する」(b) はタグの
///   無い manifest で常に不一致になり (c)（`create --image` と同じ拒否）と同じになる。正確な (b) には oci の永続化形式
///   の変更が要り、(c) は既存契約の破壊になる。切り替えはオーナーの判断待ち（契機: 在庫が manifest ごとの
///   repository を持ったとき、またはオーナーが選んだとき）。残余リスク: 食い違う name を黙って捨てるため別
///   repository のタグごと削除・タグ付けしうる（素の digest でも同じ範囲）。`cli1_oci7_image_rm_name_at_digest_*` などの
///   試験で固定している。
fn parse_ref(input: &str, stage: Stage) -> Result<ParsedRef, CliExit> {
    if is_bare_digest_form(input) {
        return Digest::parse(input).map(ParsedRef::Digest).map_err(|_| {
            CliExit::Error(CliError::new(ErrorCode::InvalidArgument, MSG_BAD_DIGEST))
        });
    }
    let r = ImageReference::parse(input).map_err(|e| oci_failure(&e, stage))?;
    Ok(match r.reference() {
        Reference::Tag(t) => ParsedRef::Tag(TagKey::new(
            r.registry().clone(),
            r.repository().clone(),
            t.clone(),
        )),
        Reference::Digest(d) => ParsedRef::Digest(d.clone()),
    })
}

/// `<ref>` を `image rm` の対象へ変換する。
fn parse_target(input: &str) -> Result<ImageRmTarget, CliExit> {
    Ok(match parse_ref(input, Stage::Remove)? {
        ParsedRef::Tag(k) => ImageRmTarget::Tag(k),
        ParsedRef::Digest(d) => ImageRmTarget::Manifest(d),
    })
}

/// `image tag` の付け元（既存タグまたは manifest digest）へ変換する。
fn parse_tag_source(input: &str) -> Result<ImageTagSource, CliExit> {
    Ok(match parse_ref(input, Stage::Tag)? {
        ParsedRef::Tag(k) => ImageTagSource::Tag(k),
        ParsedRef::Digest(d) => ImageTagSource::Manifest(d),
    })
}

/// `image tag` の付けるタグへ変換する。正しい digest 指定（`name@digest` を含む）は `MSG_TAG_TARGET`、
/// digest に見える不正な入力は `MSG_BAD_DIGEST`（いずれも `INVALID_ARGUMENT`）。
fn parse_tag_target(input: &str) -> Result<TagKey, CliExit> {
    match parse_ref(input, Stage::Tag)? {
        ParsedRef::Tag(k) => Ok(k),
        ParsedRef::Digest(_) => Err(CliExit::Error(CliError::new(
            ErrorCode::InvalidArgument,
            MSG_TAG_TARGET,
        ))),
    }
}

/// `image tag` の結果を 1 行で整形する。`tagged\t<tag>\t<manifest>`（新規）・
/// `retagged\t<tag>\t<付け替え前>\t<付け替え後>`（付け替え）・`unchanged\t<tag>\t<manifest>`（同じ付け先への再付与）で、
/// いずれも終了コード 0。未知の区分は `None`（成功を装わず呼び出し側が失敗させる）。
/// `source` は既存タグまたは manifest digest、`target` はタグ参照のみ（digest は `INVALID_ARGUMENT`）。タグ件数が oci の
/// `MAX_TAG_REFS` を超える新規タグは oci が `ResourceExhausted` で拒否し、`RESOURCE_EXHAUSTED`（10）と固定文言（`MSG_TAG_LIMIT`）
/// で返す。
fn format_tag_outcome(o: &ImageTagOutcome) -> Option<String> {
    Some(match &o.change {
        ImageTagChange::Added => format!("tagged\t{}\t{}\n", o.tag, o.manifest),
        ImageTagChange::Moved { from } => {
            format!("retagged\t{}\t{}\t{}\n", o.tag, from, o.manifest)
        }
        ImageTagChange::Unchanged => format!("unchanged\t{}\t{}\n", o.tag, o.manifest),
        _ => return None,
    })
}

/// `image tag` の実処理。解決・存在確認・登録は oci の排他区間（`ImageStore::tag_image`）で 1 回に行う。
fn run_image_tag_with(
    store: &ImageStore,
    source: &ImageTagSource,
    target: TagKey,
    out: &mut dyn Write,
) -> CliExit {
    let outcome = match store.tag_image(source, target) {
        Ok(o) => o,
        Err(e) => return oci_failure(&e, Stage::Tag),
    };
    let Some(text) = format_tag_outcome(&outcome) else {
        return CliExit::failed(ErrorCode::Internal);
    };
    match write_out(out, &text) {
        Ok(()) => CliExit::Success,
        Err(e) => e,
    }
}

/// `image ls` の実処理（ストアは呼び出し側が開く。計装なし。試験用）。
#[cfg(all(test, unix))]
fn run_image_ls_with(store: &ImageStore, out: &mut dyn Write) -> CliExit {
    run_image_ls_recorded(
        store,
        &fandhe_container_oci::instrument::NoopOciOpRecorder,
        out,
    )
}

/// 計装つきの `image ls`。`list_images_with` へ記録先を渡す（ストアの記録先はロック取得だけに効くため）。
fn run_image_ls_recorded(
    store: &ImageStore,
    recorder: &dyn OciOpRecorder,
    out: &mut dyn Write,
) -> CliExit {
    let list = match store.lock() {
        Ok(g) => g.list_images_with(recorder, store.root()),
        Err(e) => return oci_failure(&e, Stage::Lock),
    };
    match list {
        Ok(l) => match write_out(out, &format_image_ls(&l)) {
            Ok(()) => CliExit::Success,
            Err(e) => e,
        },
        Err(e) => oci_failure(&e, Stage::Read),
    }
}

/// `system df` の実処理（計装なし。試験用）。
#[cfg(all(test, unix))]
fn run_system_df_with(store: &ImageStore, out: &mut dyn Write) -> CliExit {
    run_system_df_recorded(
        store,
        &fandhe_container_oci::instrument::NoopOciOpRecorder,
        out,
    )
}

/// 計装つきの `system df`。
fn run_system_df_recorded(
    store: &ImageStore,
    recorder: &dyn OciOpRecorder,
    out: &mut dyn Write,
) -> CliExit {
    let usage = match store.lock() {
        Ok(g) => g.disk_usage_with(recorder, store.root()),
        Err(e) => return oci_failure(&e, Stage::Lock),
    };
    match usage {
        Ok(u) => match write_out(out, &format_system_df(&u)) {
            Ok(()) => CliExit::Success,
            Err(e) => e,
        },
        Err(e) => oci_failure(&e, Stage::Read),
    }
}

/// `image rm` の実処理（参照の照合なし）。`run_image_rm_reclaiming` の `reclaim` を何もしない形にしたもの（試験用）。
#[cfg(all(test, unix))]
fn run_image_rm_with(
    store: &ImageStore,
    target: &ImageRmTarget,
    force: bool,
    snapshot: &dyn Fn() -> Result<StoppedContainers, CliExit>,
    out: &mut dyn Write,
) -> CliExit {
    run_image_rm_reclaiming(store, target, force, snapshot, &|_| {}, out)
}

/// `image rm` の実処理（`run_image_rm_recorded` を計装なしで呼ぶ。試験用）。`snapshot` は `--force` で使用中のときだけ、
/// **ガードを手放した状態で**呼ばれる。排他手順は `run_image_rm_recorded` の doc。
#[cfg(all(test, unix))]
fn run_image_rm_reclaiming(
    store: &ImageStore,
    target: &ImageRmTarget,
    force: bool,
    snapshot: &dyn Fn() -> Result<StoppedContainers, CliExit>,
    reclaim: &dyn Fn(&[ContainerRefId]),
    out: &mut dyn Write,
) -> CliExit {
    run_image_rm_recorded(
        store,
        &fandhe_container_oci::instrument::NoopOciOpRecorder,
        target,
        force,
        snapshot,
        reclaim,
        out,
    )
}

/// 計装つきの `image rm`（`execute_image_rm_with` へ記録先を渡す）。
///
/// oci の契約（ガードを保持したまま `StateStore` の操作を取らない・状態のスナップショットはガード取得前に読む）
/// を守る排他手順:
/// 1. ガードを取り `--force` なしで判定する。参照が無い・`UntagOnly`/`Delete` ならそのまま実行して終わる。
///    使用中の拒否なら、**ガードを手放して** `reclaim`（拒否に載った参照の照合と回収。契機 B・create ゲートの
///    排他の下）を呼び、もう一度同じ判定をする。照合に失敗・保留しても拒否に進む（残す側に誤る）。
/// 2. 使用中で `--force` なしなら拒否する。`--force` ありなら**ガードを手放して**状態ストアを読み、
///    停止中のコンテナの集合を作る（読めなければそのエラーで終了。fail-closed）。
/// 3. 再びガードを取り、スナップショット付きで判定し直す。スナップショット後に起動したコンテナは
///    実行中扱いで拒否される。
fn run_image_rm_recorded(
    store: &ImageStore,
    recorder: &dyn OciOpRecorder,
    target: &ImageRmTarget,
    force: bool,
    snapshot: &dyn Fn() -> Result<StoppedContainers, CliExit>,
    reclaim: &dyn Fn(&[ContainerRefId]),
    out: &mut dyn Write,
) -> CliExit {
    let opts = if force {
        ImageRmOptions::force()
    } else {
        ImageRmOptions::default()
    };
    let none = StoppedContainers::new();
    // 1 回目: スナップショット無し（全コンテナ実行中扱い）で判定する。
    // `Err(containers)` は使用中の拒否（拒否に載った参照の全件）。
    let attempt = || -> Result<Result<_, Vec<ContainerRefId>>, CliExit> {
        let mut guard = match store.lock() {
            Ok(g) => g,
            Err(e) => return Err(oci_failure(&e, Stage::Lock)),
        };
        match guard.plan_image_rm_with(target, &opts, &none) {
            Err(e) => Err(oci_failure(&e, Stage::Remove)),
            Ok(ImageRmPlan::Refuse(u)) => Ok(Err(u.containers)),
            Ok(_) => Ok(Ok(guard.execute_image_rm_with(
                recorder,
                store.root(),
                target,
                &opts,
                &none,
            ))),
        }
    };
    let first = match attempt() {
        Err(e) => return e,
        Ok(Ok(r)) => Ok(r),
        Ok(Err(containers)) => {
            // ガードは手放し済み。照合は状態ストアとゲートを使うため、ガードの外で呼ぶ（ロック順序）。
            reclaim(&containers);
            match attempt() {
                Err(e) => return e,
                Ok(r) => r,
            }
        }
    };
    let result = match first {
        Ok(r) => r,
        Err(containers) if !force => return in_use(false, &containers),
        Err(_) => {
            // ガードは手放し済み。状態ストアはガードの外で読む（oci の排他の契約）。
            let stopped = match snapshot() {
                Ok(s) => s,
                Err(e) => return e,
            };
            let mut guard = match store.lock() {
                Ok(g) => g,
                Err(e) => return oci_failure(&e, Stage::Lock),
            };
            match guard.plan_image_rm_with(target, &opts, &stopped) {
                Err(e) => return oci_failure(&e, Stage::Remove),
                Ok(ImageRmPlan::Refuse(u)) => return in_use(true, &u.containers),
                Ok(_) => {
                    guard.execute_image_rm_with(recorder, store.root(), target, &opts, &stopped)
                }
            }
        }
    };
    let outcome = match result {
        Ok(o) => o,
        Err(e) => return oci_failure(&e, Stage::Remove),
    };
    if let Err(e) = write_out(out, &format_rm_outcome(&outcome)) {
        return e;
    }
    if outcome.undeleted_blobs.is_empty() {
        CliExit::Success
    } else {
        CliExit::Error(CliError::new(ErrorCode::Internal, MSG_UNDELETED))
    }
}

/// `image prune` の結果を 1 行 1 事実で整形する。`deleted\t<manifest>`・`deleted-blob\t<digest>`・`undeleted-blob\t<digest>` の後、
/// 末尾に必ず `reclaimed-bytes\t<n>` を 1 行出す（0 件なら `reclaimed-bytes\t0` のみ）。`undeleted-blob` があれば `INTERNAL`（1）
/// で失敗する。実行前にタグ無しでコンテナ参照のある manifest の参照を契機 B
/// （`ref_reconcile`）で照合する（ガードの外。照合に失敗しても残す側に誤る）。
fn format_prune_outcome(o: &ImagePruneOutcome) -> String {
    let mut s = String::new();
    for d in &o.removed_manifests {
        s.push_str(&format!("deleted\t{d}\n"));
    }
    for d in &o.deleted_blobs {
        s.push_str(&format!("deleted-blob\t{d}\n"));
    }
    for d in &o.undeleted_blobs {
        s.push_str(&format!("undeleted-blob\t{d}\n"));
    }
    s.push_str(&format!("reclaimed-bytes\t{}\n", o.reclaimed_bytes));
    s
}

/// `image prune` の実処理（計装なし・照合なし。試験用）。
#[cfg(all(test, unix))]
fn run_image_prune_with(store: &ImageStore, out: &mut dyn Write) -> CliExit {
    run_image_prune_reclaiming(
        store,
        &fandhe_container_oci::instrument::NoopOciOpRecorder,
        &|_| {},
        out,
    )
}

/// タグが 0 件でコンテナ参照がある manifest のコンテナ参照（prune が参照ありとして残す候補）を集める。
/// 契機 B の照合対象（`docs/design/container-ref-reconcile.md` 決定 2）。
fn prune_reconcile_candidates(store: &ImageStore) -> Result<Vec<ContainerRefId>, CliExit> {
    // 削除ジャーナル残存の FailedPrecondition を prune 用の再試行文言へ写すため Stage::Prune で扱う（Timeout は同じ MSG_LOCKED）。
    let guard = store.lock().map_err(|e| oci_failure(&e, Stage::Prune))?;
    let mut out: Vec<ContainerRefId> = Vec::new();
    for (digest, _) in guard.manifests() {
        let refs = guard.manifest_references(digest);
        if refs.tags.is_empty() {
            out.extend(refs.containers);
        }
    }
    Ok(out)
}

/// 計装つきの `image prune`。
///
/// 1. ガードを取って照合候補（タグ無しでコンテナ参照のある manifest の参照）を集め、**ガードを手放す**。
/// 2. 候補があれば `reclaim`（状態の無い参照の照合と回収。契機 B）を呼ぶ。ガードの外で呼ぶのは、
///    照合が状態ストアと create ゲートの排他を使うため（ロック順序）。
///    照合に失敗・保留しても残す側に誤るだけで prune は続く。
/// 3. もう一度ガードを取り、`execute_image_prune_with` を呼ぶ。計画は oci が排他区間の内側で数え直す。
fn run_image_prune_reclaiming(
    store: &ImageStore,
    recorder: &dyn OciOpRecorder,
    reclaim: &dyn Fn(&[ContainerRefId]),
    out: &mut dyn Write,
) -> CliExit {
    let candidates = match prune_reconcile_candidates(store) {
        Ok(c) => c,
        Err(e) => return e,
    };
    if !candidates.is_empty() {
        reclaim(&candidates);
    }
    let result = match store.lock() {
        Ok(mut g) => g.execute_image_prune_with(recorder, store.root()),
        Err(e) => return oci_failure(&e, Stage::Prune),
    };
    let outcome = match result {
        Ok(o) => o,
        Err(e) => return oci_failure(&e, Stage::Prune),
    };
    if let Err(e) = write_out(out, &format_prune_outcome(&outcome)) {
        return e;
    }
    if outcome.undeleted_blobs.is_empty() {
        CliExit::Success
    } else {
        CliExit::Error(CliError::new(ErrorCode::Internal, MSG_PRUNE_UNDELETED))
    }
}

/// 使用中の拒否。参照中のコンテナ ID を添え、`--force` を付けていなければ回復手段も添える（OCI-7・ERR-1）。
fn in_use(forced: bool, containers: &[ContainerRefId]) -> CliExit {
    let ids = containers.iter().map(|c| display_container_id(c.as_str()));
    let hint = if forced { "" } else { MSG_IN_USE_HINT };
    let msg = format!("{}{hint}", in_use_message(ids));
    CliExit::Error(CliError::new(ErrorCode::FailedPrecondition, msg))
}

/// `MSG_IN_USE` に ID の一覧を足す（例: `...: c1, c2 and 3 more`）。0 件なら `MSG_IN_USE` のまま。
///
/// 各 ID は表示を乱す文字を空白へ置換し `IN_USE_ID_MAX_BYTES` で切る（切ったら `...`）。件数は
/// `IN_USE_IDS_SHOWN` まで（SEC-1・ERR-1）。`ContainerRefId` は文字種を検証済みだが、表示の手前でも無害化する。
fn in_use_message<'a>(ids: impl Iterator<Item = &'a str>) -> String {
    let mut msg = String::from(MSG_IN_USE);
    let mut total = 0usize;
    for id in ids {
        total = total.saturating_add(1);
        if total > IN_USE_IDS_SHOWN {
            continue;
        }
        msg.push_str(if total == 1 { ": " } else { ", " });
        let s = sanitize_display_bounded(id, IN_USE_ID_MAX_BYTES);
        msg.push_str(s.as_str());
        if s.is_truncated() {
            msg.push_str("...");
        }
    }
    if let Some(more) = total.checked_sub(IN_USE_IDS_SHOWN).filter(|n| *n > 0) {
        msg.push_str(&format!(" and {more} more"));
    }
    msg
}

/// 参照キー `<scope の hex 32 桁>.<コンテナ ID>`（`image_refs::ref_key`）からコンテナ ID を取り出す。
/// その形でないキー（長い ID を hash にした形など）はそのまま返す。
fn display_container_id(key: &str) -> &str {
    match key.split_at_checked(32) {
        Some((scope, rest))
            if scope
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
        {
            rest.strip_prefix('.')
                .filter(|id| !id.is_empty())
                .unwrap_or(key)
        }
        _ => key,
    }
}

/// 状態ストアから停止中のコンテナの集合を作る。ページ数に上限を置き（REPAIR-5）、読めなければ fail-closed で失敗する。
fn stopped_snapshot(global: &GlobalArgs) -> Result<StoppedContainers, CliExit> {
    let store = open_store(global).map_err(|e| store_open_failure(&e))?;
    // 参照キーは create / delete と同じ状態ルートの scope を含める（含めないと `plan_image_rm_with` の完全一致で
    // 停止中と判定されず `image rm --force` が拒否される。OCI-7）。
    let scope = state_scope(&store).map_err(|e| CliExit::failed(e.code()))?;
    // `--root` の字面から決めた scope のキーで残った参照も停止中として扱う（OCI-7）。
    let legacy = legacy_scope(global.root.clone(), &scope);
    let scopes: Vec<&str> = std::iter::once(scope.as_str())
        .chain(legacy.as_deref())
        .collect();
    snapshot_from(&store, &scopes).map_err(|e| CliExit::failed(e.code()))
}

fn snapshot_from(store: &dyn StateStore, scopes: &[&str]) -> Result<StoppedContainers, TraitError> {
    let page_size = NonZeroU32::new(MAX_PAGE_SIZE).unwrap_or(NonZeroU32::MIN);
    let mut req = ListStateRequest::new(page_size)?;
    let mut stopped = StoppedContainers::new();
    for _ in 0..MAX_LIST_PAGES {
        let page = store.list(&req)?;
        for record in page.records() {
            if record.status().state() == ContainerState::Stopped {
                for scope in scopes {
                    if let Ok(id) = ContainerRefId::new(&ref_key(scope, record.id().as_str())) {
                        stopped.insert(id);
                    }
                }
            }
        }
        match page.next_cursor() {
            Some(cursor) => req = req.with_cursor(cursor.clone()),
            None => return Ok(stopped),
        }
    }
    Err(TraitError::new(
        ErrorCode::Internal,
        "state listing did not terminate",
    ))
}

/// 計測へ成功・失敗を 1 回記録して出力する（REPAIR-4）。
///
/// closure には記録器の共有ハンドルを渡す。イメージストアを開く入口（`open_image_store_recorded`）へ渡すと、
/// oci 内の操作が同じ記録器へ `oci.*` の名前で入る（`oci_recorder`。REPAIR-4・OCI-1）。
fn with_ops(op_name: &str, f: impl FnOnce(&Arc<OpRecorder>) -> CliExit) -> CliExit {
    let started = Instant::now();
    let recorder = Arc::new(OpRecorder::new());
    let exit = f(&recorder);
    record_op(
        &recorder,
        op_name,
        matches!(exit, CliExit::Success),
        started,
    );
    export_ops(&recorder, std::env::var_os(OP_LOG_ENV).as_deref());
    exit
}

/// 非 Linux は他コマンドと同じ plugin 解決の失敗で fail-closed に終える（moduleの doc「未実装」）。
/// Linux では `None`。定数の分岐にして、非 Linux でも以降の関数が未使用にならないようにする。
fn non_linux_failure(global: &GlobalArgs) -> Option<CliExit> {
    if cfg!(target_os = "linux") {
        return None;
    }
    // 非 Linux の `open_store` は plugin 解決の失敗（TraitError）を返すだけで、状態ルートには触れない。
    Some(match open_store(global) {
        Err(e) => store_open_failure(&e),
        // 到達しない（非 Linux の open_store は常に Err）。到達しても実行はせず fail-closed。
        Ok(_) => CliExit::failed(ErrorCode::FailedPrecondition),
    })
}

fn open_image_store(root: &std::path::Path) -> Result<ImageStore, CliExit> {
    let root = root.to_path_buf();
    super::store_open::open_bounded("image", move || ImageStore::open(&root))
        .map_err(|e| CliExit::failed(e.code()))?
        .map_err(|e| oci_failure(&e, Stage::Open))
}

/// `open_image_store` に oci の計装（`OciOpRecorder`）を `recorder` へ橋渡しして付ける。
fn open_image_store_recorded(
    root: &std::path::Path,
    recorder: &Arc<OpRecorder>,
) -> Result<ImageStore, CliExit> {
    open_image_store(root).map(|s| record_store_ops(s, recorder))
}

/// 開いたストアの操作（`oci.store.lock` など）を `recorder` へ記録させる（create / delete と共有。REPAIR-4・OCI-1）。
pub(super) fn record_store_ops(store: ImageStore, recorder: &Arc<OpRecorder>) -> ImageStore {
    store.with_recorder(Arc::new(CliOciRecorder::new(Arc::clone(recorder))))
}

/// `--image-root` を決める。省略時は既定の位置を解決する（解決はディレクトリを作らない。`image_root` module）。
/// 非 Linux の plugin 解決の失敗（`non_linux_failure`）より先に呼び、macOS の「既定なし」と Windows の `UNIMPLEMENTED` を
/// 観測できるようにする。
///
/// `--image-root`（絶対パス）の省略時は `image_root` module が決める（Linux は `<状態ルート>/.cri/images`、
/// macOS ホストは既定なしで `FAILED_PRECONDITION`、Windows ホストは `UNIMPLEMENTED`。`docs/design/image-root-default.md`）。
/// root は作らない（`ImageStore::open` が存在するディレクトリ・非 symlink・所有者・書き込み権限・祖先を検査する）。
fn image_root_for(
    global: &GlobalArgs,
    given: Option<&std::path::PathBuf>,
) -> Result<std::path::PathBuf, CliExit> {
    if let Some(p) = given {
        return Ok(p.clone());
    }
    resolve_default_image_root(ImageRootHost::current(), || {
        fandhe_container_core::state_store::StateRoot::resolve(global.root.clone())
    })
    .map_err(|e| CliExit::Error(CliError::from(e)))
}

/// 本番入口の `image`。
pub(super) fn run_image(global: &GlobalArgs, args: &ImageArgs, stdout: &mut dyn Write) -> CliExit {
    let given = match args {
        ImageArgs::Ls(a) => a.image_root.as_ref(),
        ImageArgs::Rm(a) => a.image_root.as_ref(),
        ImageArgs::Tag(a) => a.image_root.as_ref(),
        ImageArgs::Prune(a) => a.image_root.as_ref(),
    };
    let image_root = match image_root_for(global, given) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if let Some(e) = non_linux_failure(global) {
        return e;
    }
    match args {
        ImageArgs::Ls(_) => with_ops("image_ls", |rec| {
            match open_image_store_recorded(&image_root, rec) {
                Ok(store) => {
                    run_image_ls_recorded(&store, &CliOciRecorder::new(Arc::clone(rec)), stdout)
                }
                Err(e) => e,
            }
        }),
        ImageArgs::Rm(a) => with_ops("image_rm", |rec| {
            let target = match parse_target(&a.reference) {
                Ok(t) => t,
                Err(e) => return e,
            };
            match open_image_store_recorded(&image_root, rec) {
                Ok(store) => reclaim_on_success(
                    &store,
                    run_image_rm_recorded(
                        &store,
                        &CliOciRecorder::new(Arc::clone(rec)),
                        &target,
                        a.force,
                        &|| stopped_snapshot(global),
                        &|candidates| reconcile_for_image_rm(global, &store, candidates),
                        stdout,
                    ),
                ),
                Err(e) => e,
            }
        }),
        ImageArgs::Tag(a) => with_ops("image_tag", |rec| {
            let source = match parse_tag_source(&a.source) {
                Ok(s) => s,
                Err(e) => return e,
            };
            let target = match parse_tag_target(&a.target) {
                Ok(t) => t,
                Err(e) => return e,
            };
            match open_image_store_recorded(&image_root, rec) {
                Ok(store) => run_image_tag_with(&store, &source, target, stdout),
                Err(e) => e,
            }
        }),
        ImageArgs::Prune(_) => with_ops("image_prune", |rec| {
            match open_image_store_recorded(&image_root, rec) {
                Ok(store) => reclaim_on_success(
                    &store,
                    run_image_prune_reclaiming(
                        &store,
                        &CliOciRecorder::new(Arc::clone(rec)),
                        &|candidates| reconcile_for_image_gc(global, &store, candidates),
                        stdout,
                    ),
                ),
                Err(e) => e,
            }
        }),
    }
}

/// `image rm`・`image prune` が成功したら（ストアのガードを手放した後に）参照の無い展開済み rootfs を回収する。
/// 終了コードは `exit` のまま（回収の不足は warn だけ。plugin-cri の `RemoveImage` の後と同じ扱い）。
fn reclaim_on_success(store: &ImageStore, exit: CliExit) -> CliExit {
    if matches!(exit, CliExit::Success) {
        super::image_overlay::reclaim_after_image_gc(store);
    }
    exit
}

/// 本番入口の `system`。
pub(super) fn run_system(
    global: &GlobalArgs,
    args: &SystemArgs,
    stdout: &mut dyn Write,
) -> CliExit {
    let a = match args {
        SystemArgs::Df(a) => a,
        SystemArgs::StateRoot => return run_state_root(global, stdout),
    };
    let image_root = match image_root_for(global, a.image_root.as_ref()) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if let Some(e) = non_linux_failure(global) {
        return e;
    }
    with_ops("system_df", |rec| {
        match open_image_store_recorded(&image_root, rec) {
            Ok(store) => {
                run_system_df_recorded(&store, &CliOciRecorder::new(Arc::clone(rec)), stdout)
            }
            Err(e) => e,
        }
    })
}

/// 実効の状態ルートを表せないときの固定文言（パスは載せない。ERR-1）。
const MSG_STATE_ROOT_NOT_ONE_LINE: &str = "state root is not representable as one UTF-8 line";

/// `system state-root`: `--root` の省略・明示から決まる実効の状態ルートを stdout へ 1 行で書く（#5283・CLI-1・OCI-5）。
///
/// - 出力: `StateRoot::resolve` の結果のパスと改行だけ。ホストの起動役が所有者キーに使う
/// - 揃える範囲: 省略と、同じパスの明示（末尾・重複の `/` を含む）。symlink は辿らず、別綴りは別の答えになる
/// - エラー: 解決の失敗は core の code のまま（macOS・Windows ホストの省略は 5）。UTF-8 でない・制御文字を含むパスは 5
/// - 状態ルートを作らず、ファイルシステムにも触れない
fn run_state_root(global: &GlobalArgs, stdout: &mut dyn Write) -> CliExit {
    let root = match fandhe_container_core::state_store::StateRoot::resolve(global.root.clone()) {
        Ok(r) => r,
        Err(e) => return CliExit::Error(CliError::from(e)),
    };
    let Some(line) = root
        .path()
        .to_str()
        .filter(|s| !s.chars().any(char::is_control))
    else {
        return CliExit::Error(CliError::new(
            ErrorCode::FailedPrecondition,
            MSG_STATE_ROOT_NOT_ONE_LINE,
        ));
    };
    match writeln!(stdout, "{line}") {
        Ok(()) => CliExit::Success,
        Err(_) => CliExit::failed(ErrorCode::Internal),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REPAIR-1・ERR-1: `OciErrorCode::ALL` の全件を照合する。`Internal` へ畳まれるのは
    /// `Internal` と `DataLoss` だけで、それ以外は同名の core の code に写る。
    #[test]
    fn err1_map_code_covers_all_oci_codes() {
        let mut folded = Vec::new();
        for oc in OciErrorCode::ALL {
            let mapped = map_code(oc);
            if mapped == ErrorCode::Internal {
                folded.push(oc);
            } else {
                assert_eq!(mapped.as_str(), oc.as_str(), "{oc:?}");
            }
        }
        assert_eq!(folded, [OciErrorCode::DataLoss, OciErrorCode::Internal]);
    }
    #[cfg(unix)]
    use fandhe_container_oci::image_management::{ManifestComposition, ReferenceTable};
    use fandhe_container_oci::reference::{RegistryHost, Repository, Tag};
    #[cfg(unix)]
    use std::cell::Cell;
    #[cfg(unix)]
    use std::path::{Path, PathBuf};
    #[cfg(unix)]
    use std::sync::atomic::{AtomicU32, Ordering};

    /// 試験用の一時ディレクトリ（drop で削除）。
    /// 第 2 要素は排他作成した実体（Drop で後始末する。REPAIR-12）。
    #[cfg(unix)]
    struct Tmp(PathBuf, #[allow(dead_code)] crate::test_root::TestRoot);
    #[cfg(unix)]
    impl Tmp {
        fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "fc-cli-image-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            // 残骸・PID 再利用との衝突を避けるため排他作成し、既存の名前は消さず別名で作る（REPAIR-12）。
            let root = crate::test_root::test_root_at(p);
            let p = root.to_path_buf();
            std::fs::create_dir_all(p.join("blobs").join("sha256")).expect("mkdir");
            Tmp(p, root)
        }
        fn path(&self) -> &Path {
            &self.0
        }
        fn put_blob(&self, c: char, len: usize) {
            let hex: String = std::iter::repeat_n(c, 64).collect();
            std::fs::write(
                self.0.join("blobs").join("sha256").join(hex),
                vec![b'x'; len],
            )
            .expect("write");
        }
        fn has_blob(&self, c: char) -> bool {
            let hex: String = std::iter::repeat_n(c, 64).collect();
            self.0.join("blobs").join("sha256").join(hex).exists()
        }
    }
    fn dg(c: char) -> Digest {
        Digest::parse(&format!(
            "sha256:{}",
            std::iter::repeat_n(c, 64).collect::<String>()
        ))
        .expect("digest")
    }

    fn key(repo: &str, tag: &str) -> TagKey {
        TagKey::new(
            RegistryHost::parse("registry-1.docker.io").expect("host"),
            Repository::parse(repo).expect("repo"),
            Tag::parse(tag).expect("tag"),
        )
    }

    /// manifest(config=`c`, layers=`l`) を登録する。
    #[cfg(unix)]
    fn add_manifest(t: &mut ReferenceTable, m: char, c: char, l: &[char]) {
        let layers = l.iter().map(|x| dg(*x)).collect();
        t.register_manifest(
            dg(m),
            ManifestComposition::new(dg(c), layers).expect("comp"),
        )
        .expect("register");
    }

    #[cfg(unix)]
    fn out_of(f: impl FnOnce(&mut Vec<u8>) -> CliExit) -> (CliExit, String) {
        let mut buf = Vec::new();
        let e = f(&mut buf);
        (e, String::from_utf8(buf).expect("utf8"))
    }

    fn stderr_of(e: &CliExit) -> String {
        let mut b = Vec::new();
        e.write_stderr(&mut b).expect("write");
        String::from_utf8(b).expect("utf8")
    }

    #[cfg(unix)]
    fn no_snapshot() -> Result<StoppedContainers, CliExit> {
        panic!("snapshot must not be read");
    }

    /// CLI-1・OCI-7: 空ストアの image ls はヘッダのみで 0。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_ls_empty_is_header_only() {
        let tmp = Tmp::new();
        let store = ImageStore::open(tmp.path()).expect("open");
        let (e, out) = out_of(|o| run_image_ls_with(&store, o));
        assert_eq!(e.exit_code(), 0);
        assert_eq!(out, "REPOSITORY\tTAG\tDIGEST\tSIZE\tMISSING\n");
    }

    /// CLI-1・OCI-7: タグつき 2 行とタグなし 1 行・欠損 blob を具体値で照合する。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_ls_lists_tagged_and_dangling_rows() {
        let tmp = Tmp::new();
        tmp.put_blob('a', 10);
        tmp.put_blob('b', 20);
        tmp.put_blob('c', 5);
        let mut t = ReferenceTable::new();
        add_manifest(&mut t, '1', 'a', &['b']);
        add_manifest(&mut t, '2', 'a', &['c', 'd']); // d は欠損
        add_manifest(&mut t, '3', 'c', &[]);
        t.register_tag(key("library/busybox", "latest"), &dg('1'))
            .expect("tag");
        t.register_tag(key("library/busybox", "1.36"), &dg('2'))
            .expect("tag");
        let store = ImageStore::with_table(tmp.path(), t).expect("open");
        let (e, out) = out_of(|o| run_image_ls_with(&store, o));
        assert_eq!(e.exit_code(), 0);
        let h1 = "1".repeat(64);
        let h2 = "2".repeat(64);
        let h3 = "3".repeat(64);
        let expect = format!(
            "REPOSITORY\tTAG\tDIGEST\tSIZE\tMISSING\n\
             registry-1.docker.io/library/busybox\t1.36\tsha256:{h2}\t15\t1\n\
             registry-1.docker.io/library/busybox\tlatest\tsha256:{h1}\t30\t0\n\
             -\t-\tsha256:{h3}\t5\t0\n"
        );
        assert_eq!(out, expect);
    }

    /// CLI-1・OCI-7: system df の 9 行を具体値で照合する（共有レイヤーは二重計上しない・未登録 blob は別集計）。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_system_df_fixed_nine_rows() {
        let tmp = Tmp::new();
        tmp.put_blob('a', 10);
        tmp.put_blob('b', 20);
        tmp.put_blob('e', 7); // 未登録
        let mut t = ReferenceTable::new();
        add_manifest(&mut t, '1', 'a', &['b']);
        add_manifest(&mut t, '2', 'a', &['b']);
        t.register_tag(key("library/x", "t1"), &dg('1'))
            .expect("tag");
        let store = ImageStore::with_table(tmp.path(), t).expect("open");
        let (e, out) = out_of(|o| run_system_df_with(&store, o));
        assert_eq!(e.exit_code(), 0);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 10);
        assert_eq!(lines[0], "KEY\tVALUE");
        let keys: Vec<&str> = lines[1..]
            .iter()
            .map(|l| l.split('\t').next().expect("key"))
            .collect();
        assert_eq!(
            keys,
            [
                "images.count",
                "images.bytes",
                "images.reclaimable_bytes",
                "images.missing_blobs",
                "cache.blob_count",
                "cache.bytes",
                "cache.unregistered_count",
                "cache.unregistered_bytes",
                "cache.foreign_entries"
            ]
        );
        assert!(out.contains("images.count\t2\n"));
        assert!(out.contains("images.bytes\t30\n"));
        assert!(out.contains("cache.blob_count\t3\n"));
        assert!(out.contains("cache.bytes\t37\n"));
        assert!(out.contains("cache.unregistered_count\t1\n"));
        assert!(out.contains("cache.unregistered_bytes\t7\n"));
    }

    #[cfg(unix)]
    fn rm_store(tmp: &Tmp, containers: &[&str]) -> ImageStore {
        // manifest 1: config a + layer b（共有しない）、タグ latest 1 件。
        let mut t = ReferenceTable::new();
        add_manifest(&mut t, '1', 'a', &['b']);
        t.register_tag(key("library/busybox", "latest"), &dg('1'))
            .expect("tag");
        for c in containers {
            t.register_container(ContainerRefId::new(c).expect("cid"), &dg('1'))
                .expect("container");
        }
        ImageStore::with_table(tmp.path(), t).expect("open")
    }

    #[cfg(unix)]
    fn target(s: &str) -> ImageRmTarget {
        parse_target(s).expect("target")
    }

    /// OCI-7: タグが 2 件あるイメージのタグ指定は untag だけで blob を残す。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_rm_tag_with_two_tags_untags_only() {
        let tmp = Tmp::new();
        tmp.put_blob('a', 1);
        tmp.put_blob('b', 1);
        let mut t = ReferenceTable::new();
        add_manifest(&mut t, '1', 'a', &['b']);
        t.register_tag(key("library/busybox", "latest"), &dg('1'))
            .expect("tag");
        t.register_tag(key("library/busybox", "v1"), &dg('1'))
            .expect("tag");
        let store = ImageStore::with_table(tmp.path(), t).expect("open");
        let (e, out) =
            out_of(|o| run_image_rm_with(&store, &target("busybox:v1"), false, &no_snapshot, o));
        assert_eq!(e.exit_code(), 0);
        assert_eq!(out, "untagged\tregistry-1.docker.io/library/busybox:v1\n");
        assert!(tmp.has_blob('a') && tmp.has_blob('b'));
    }

    /// OCI-7: 最後のタグの削除は完全削除（manifest と blob の実ファイルが消える）。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_rm_last_tag_deletes_blobs() {
        let tmp = Tmp::new();
        tmp.put_blob('a', 1);
        tmp.put_blob('b', 1);
        let store = rm_store(&tmp, &[]);
        let (e, out) =
            out_of(|o| run_image_rm_with(&store, &target("busybox"), false, &no_snapshot, o));
        assert_eq!(e.exit_code(), 0);
        let h1 = "1".repeat(64);
        assert!(out.starts_with("untagged\tregistry-1.docker.io/library/busybox:latest\n"));
        assert!(out.contains(&format!("deleted\tsha256:{h1}\n")));
        assert!(out.contains(&format!("deleted-blob\tsha256:{}\n", "a".repeat(64))));
        assert!(out.contains(&format!("deleted-blob\tsha256:{}\n", "b".repeat(64))));
        assert!(!tmp.has_blob('a') && !tmp.has_blob('b'));
    }

    /// OCI-7: digest 指定の完全削除。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_rm_by_digest() {
        let tmp = Tmp::new();
        tmp.put_blob('a', 1);
        tmp.put_blob('b', 1);
        let store = rm_store(&tmp, &[]);
        let d = format!("sha256:{}", "1".repeat(64));
        let (e, out) = out_of(|o| run_image_rm_with(&store, &target(&d), false, &no_snapshot, o));
        assert_eq!(e.exit_code(), 0);
        assert!(out.contains("deleted\t"));
        assert!(!tmp.has_blob('a'));
    }

    /// OCI-7: `name@digest` は name が一致しても digest で解決し、素の digest と同じ出力で削除する。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_rm_name_at_digest_matching_name_deletes_by_digest() {
        let tmp = Tmp::new();
        tmp.put_blob('a', 1);
        tmp.put_blob('b', 1);
        let store = rm_store(&tmp, &[]);
        let d = format!("busybox@sha256:{}", "1".repeat(64));
        let (e, out) = out_of(|o| run_image_rm_with(&store, &target(&d), false, &no_snapshot, o));
        assert_eq!(e.exit_code(), 0);
        let h1 = "1".repeat(64);
        assert!(out.starts_with("untagged\tregistry-1.docker.io/library/busybox:latest\n"));
        assert!(out.contains(&format!("deleted\tsha256:{h1}\n")));
        assert!(out.contains(&format!("deleted-blob\tsha256:{}\n", "a".repeat(64))));
        assert!(out.contains(&format!("deleted-blob\tsha256:{}\n", "b".repeat(64))));
        assert!(!tmp.has_blob('a') && !tmp.has_blob('b'));
    }

    /// OCI-7: name が食い違っても digest 優先で削除する（(a) の残余リスクを固定。切り替え時は
    /// 意図した試験の変更になる）。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_rm_name_at_digest_mismatched_name_is_digest_first() {
        let tmp = Tmp::new();
        tmp.put_blob('a', 1);
        tmp.put_blob('b', 1);
        let store = rm_store(&tmp, &[]);
        let d = format!("nginx@sha256:{}", "1".repeat(64));
        let (e, out) = out_of(|o| run_image_rm_with(&store, &target(&d), false, &no_snapshot, o));
        assert_eq!(e.exit_code(), 0);
        assert!(out.starts_with("untagged\tregistry-1.docker.io/library/busybox:latest\n"));
        assert!(out.contains(&format!("deleted\tsha256:{}\n", "1".repeat(64))));
        assert!(!tmp.has_blob('a') && !tmp.has_blob('b'));
    }

    /// OCI-7: 在庫に無い digest の `name@digest` は INVALID_ARGUMENT ではなく 3 / NOT_FOUND。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_rm_name_at_unknown_digest_is_not_found() {
        let tmp = Tmp::new();
        let store = rm_store(&tmp, &[]);
        let d = format!("nginx@sha256:{}", "9".repeat(64));
        let (e, out) = out_of(|o| run_image_rm_with(&store, &target(&d), false, &no_snapshot, o));
        assert_eq!(e.exit_code(), 3);
        assert_eq!(e.code(), Some("NOT_FOUND"));
        assert!(stderr_of(&e).contains(MSG_IMAGE_NOT_FOUND));
        assert_eq!(out, "");
    }

    /// OCI-7・ERR-1: コンテナ参照ありで --force なしは 5。文言に参照中のコンテナ ID（scope を外したもの）と回復手段が載る。
    /// ファイルは不変。
    #[cfg(unix)]
    #[test]
    fn oci7_err1_image_rm_in_use_names_container_ids() {
        let tmp = Tmp::new();
        tmp.put_blob('a', 1);
        tmp.put_blob('b', 1);
        let scoped = super::ref_key("0123456789abcdef0123456789abcdef", "web-1");
        let store = rm_store(&tmp, &["other-id", scoped.as_str()]);
        let (e, out) =
            out_of(|o| run_image_rm_with(&store, &target("busybox"), false, &no_snapshot, o));
        assert_eq!(e.exit_code(), 5);
        assert_eq!(e.code(), Some("FAILED_PRECONDITION"));
        assert_eq!(out, "");
        assert_eq!(
            stderr_of(&e),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\
             \"message\":\"image is in use by container(s): web-1, other-id; use --force to untag \
             images used only by stopped containers\"}\n"
        );
        assert!(tmp.has_blob('a') && tmp.has_blob('b'));
    }

    /// SEC-1・ERR-1: 表示の手前で制御文字・bidi 制御文字を空白へ置換する（`ContainerRefId` を通らない入力でも）。
    #[test]
    fn sec1_err1_in_use_message_sanitizes_ids() {
        let ids = ["a\u{1b}[31mb", "c\u{202E}d\ne", "f\u{2066}g"];
        assert_eq!(
            in_use_message(ids.into_iter()),
            "image is in use by container(s): a [31mb, c d e, f g"
        );
    }

    /// OCI-7・ERR-1: 件数は 5 件まで載せ残りは件数で示し、1 件は 64 バイトで切って `...` を付ける。
    #[test]
    fn oci7_err1_in_use_message_bounds_count_and_length() {
        let long = "x".repeat(65);
        let exact = "y".repeat(64);
        let ids = [long.as_str(), exact.as_str(), "c3", "c4", "c5", "c6", "c7"];
        assert_eq!(
            in_use_message(ids.into_iter()),
            format!(
                "image is in use by container(s): {}..., {exact}, c3, c4, c5 and 2 more",
                "x".repeat(64)
            )
        );
        let five = ["c1", "c2", "c3", "c4", "c5"];
        assert_eq!(
            in_use_message(five.into_iter()),
            "image is in use by container(s): c1, c2, c3, c4, c5"
        );
        assert_eq!(in_use_message(std::iter::empty()), MSG_IN_USE);
    }

    /// OCI-7: 参照キーの scope（hex 32 桁と `.`）だけを外し、他の形はそのまま返す。
    #[test]
    fn oci7_display_container_id_strips_scope_only() {
        let scope = "0123456789abcdef0123456789abcdef";
        assert_eq!(display_container_id(&format!("{scope}.c1")), "c1");
        assert_eq!(
            display_container_id(&format!("{scope}.")),
            format!("{scope}.")
        );
        let hashed = format!("{scope}-{}", "e".repeat(64));
        assert_eq!(display_container_id(&hashed), hashed);
        let upper = format!("{}.c1", scope.to_uppercase());
        assert_eq!(display_container_id(&upper), upper);
        assert_eq!(display_container_id("c1"), "c1");
    }

    /// OCI-7: --force かつスナップショットで停止中なら untag だけで blob を残す。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_rm_force_stopped_untags_only() {
        let tmp = Tmp::new();
        tmp.put_blob('a', 1);
        tmp.put_blob('b', 1);
        let store = rm_store(&tmp, &["c1"]);
        let called = Cell::new(0u32);
        let snap = || {
            called.set(called.get() + 1);
            Ok(StoppedContainers::from_iter([
                ContainerRefId::new("c1").expect("id")
            ]))
        };
        let (e, out) = out_of(|o| run_image_rm_with(&store, &target("busybox"), true, &snap, o));
        assert_eq!(e.exit_code(), 0);
        assert_eq!(
            out,
            "untagged\tregistry-1.docker.io/library/busybox:latest\n"
        );
        assert_eq!(called.get(), 1);
        assert!(tmp.has_blob('a') && tmp.has_blob('b'));
    }

    /// OCI-7: 状態の無い参照だけが残った manifest の `image rm` は、拒否の前に照合・回収されて成功する。
    /// 他の状態ルートの参照は回収されず、拒否される。
    #[cfg(target_os = "linux")]
    #[cfg(unix)]
    #[test]
    fn oci7_image_rm_reclaims_stale_ref_then_deletes() {
        use super::super::ref_reconcile::reconcile_in_use;
        use fandhe_container_core::state_store::{FileStateStore, StateRoot};
        let scope = "0123456789abcdef0123456789abcdef";
        let other = "fedcba9876543210fedcba9876543210";
        let state_tmp = Tmp::new();
        let state = FileStateStore::open(
            StateRoot::from_override(state_tmp.path().join("state")).expect("root"),
        )
        .expect("state");
        let reclaim = |store: &ImageStore, c: &[ContainerRefId]| {
            reconcile_in_use(store, &state, scope, c);
        };

        let tmp = Tmp::new();
        tmp.put_blob('a', 1);
        tmp.put_blob('b', 1);
        let key = super::ref_key(scope, "c1");
        let store = rm_store(&tmp, &[key.as_str()]);
        let (e, out) = out_of(|o| {
            run_image_rm_reclaiming(
                &store,
                &target("busybox"),
                false,
                &no_snapshot,
                &|c| reclaim(&store, c),
                o,
            )
        });
        assert_eq!(e.exit_code(), 0);
        assert!(out.contains("deleted\tsha256:"), "{out}");
        assert!(!tmp.has_blob('a') && !tmp.has_blob('b'));

        let tmp2 = Tmp::new();
        tmp2.put_blob('a', 1);
        tmp2.put_blob('b', 1);
        let foreign = super::ref_key(other, "c1");
        let store2 = rm_store(&tmp2, &[foreign.as_str()]);
        let (e, out) = out_of(|o| {
            run_image_rm_reclaiming(
                &store2,
                &target("busybox"),
                false,
                &no_snapshot,
                &|c| reclaim(&store2, c),
                o,
            )
        });
        assert_eq!(e.exit_code(), 5);
        assert_eq!(e.code(), Some("FAILED_PRECONDITION"));
        assert_eq!(out, "");
        assert!(tmp2.has_blob('a') && tmp2.has_blob('b'));
    }

    /// OCI-7: アダプタが scope つきで登録した参照（長い ID を含む）は、同じ参照キーの停止中スナップショットで
    /// 停止後の `image rm --force` が通る。
    #[cfg(unix)]
    #[test]
    fn oci7_image_rm_force_stopped_with_scoped_ref_keys() {
        let scope = "0123456789abcdef0123456789abcdef";
        let long = "a".repeat(255);
        let keys = [super::ref_key(scope, "c1"), super::ref_key(scope, &long)];
        let tmp = Tmp::new();
        tmp.put_blob('a', 1);
        tmp.put_blob('b', 1);
        let names: Vec<&str> = keys.iter().map(String::as_str).collect();
        let store = rm_store(&tmp, &names);
        let snap = || {
            Ok(StoppedContainers::from_iter(
                keys.iter().map(|k| ContainerRefId::new(k).expect("id")),
            ))
        };
        let (e, _) = out_of(|o| run_image_rm_with(&store, &target("busybox"), true, &snap, o));
        assert_eq!(e.exit_code(), 0);
        // 接頭辞なしの ID で登録した停止中は一致せず拒否される（キー表現の不一致の再発検出）。
        let tmp2 = Tmp::new();
        let store2 = rm_store(&tmp2, &names);
        let bare = || {
            Ok(StoppedContainers::from_iter([
                ContainerRefId::new("c1").expect("id")
            ]))
        };
        let (e, _) = out_of(|o| run_image_rm_with(&store2, &target("busybox"), true, &bare, o));
        assert_ne!(e.exit_code(), 0);
    }

    /// OCI-7: --force でもスナップショットに無い（実行中扱い）コンテナは拒否する。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_rm_force_running_is_refused() {
        let tmp = Tmp::new();
        tmp.put_blob('a', 1);
        let store = rm_store(&tmp, &["c1"]);
        let snap = || Ok(StoppedContainers::new());
        let (e, _) = out_of(|o| run_image_rm_with(&store, &target("busybox"), true, &snap, o));
        assert_eq!(e.exit_code(), 5);
        assert!(stderr_of(&e).contains("\"message\":\"image is in use by container(s): c1\"}"));
    }

    /// OCI-7・REPAIR-5: --force でスナップショット取得が失敗したらそのエラーで終わり、何も変えない（fail-closed）。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_rm_force_snapshot_failure_is_fail_closed() {
        let tmp = Tmp::new();
        tmp.put_blob('a', 1);
        tmp.put_blob('b', 1);
        let store = rm_store(&tmp, &["c1"]);
        let snap = || Err(CliExit::failed(ErrorCode::Unavailable));
        let (e, out) = out_of(|o| run_image_rm_with(&store, &target("busybox"), true, &snap, o));
        assert_eq!(
            e.exit_code(),
            CliExit::failed(ErrorCode::Unavailable).exit_code()
        );
        assert_eq!(out, "");
        assert!(tmp.has_blob('a') && tmp.has_blob('b'));
        // タグが残っている（同じ対象をもう一度判定できる）。
        let (e2, _) =
            out_of(|o| run_image_rm_with(&store, &target("busybox"), false, &no_snapshot, o));
        assert_eq!(e2.exit_code(), 5);
    }

    /// OCI-7: 未知の参照は 3、不正な参照は parse_target の段階で失敗する。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_rm_unknown_and_invalid_reference() {
        let tmp = Tmp::new();
        let store = rm_store(&tmp, &[]);
        let (e, _) =
            out_of(|o| run_image_rm_with(&store, &target("nope:1"), false, &no_snapshot, o));
        assert_eq!(e.exit_code(), 3);
        assert_eq!(e.code(), Some("NOT_FOUND"));
        assert!(stderr_of(&e).contains(MSG_IMAGE_NOT_FOUND));
        let bad = parse_target("bad ref!").expect_err("invalid");
        assert_eq!(bad.exit_code(), 2);
        assert_eq!(bad.code(), Some("INVALID_ARGUMENT"));
        assert!(stderr_of(&bad).contains("invalid argument"));
    }

    /// CLI-1・OCI-7: root の不在は 3、通常ファイルは 5、blobs が symlink なら ls は 5。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_store_root_failures() {
        let tmp = Tmp::new();
        let missing = tmp.path().join("missing");
        let e = open_image_store(&missing).expect_err("missing");
        assert_eq!(e.exit_code(), 3);
        assert!(stderr_of(&e).contains(MSG_ROOT_NOT_FOUND));
        let file = tmp.path().join("file");
        std::fs::write(&file, b"x").expect("write");
        let e = open_image_store(&file).expect_err("file");
        assert_eq!(e.exit_code(), 5);
        assert!(stderr_of(&e).contains(MSG_ROOT_NOT_DIRECTORY));
        #[cfg(unix)]
        {
            let root2 = Tmp::new();
            std::fs::remove_dir_all(root2.path().join("blobs")).expect("rm");
            std::os::unix::fs::symlink(tmp.path(), root2.path().join("blobs")).expect("symlink");
            let store = ImageStore::open(root2.path()).expect("open");
            let (e, out) = out_of(|o| run_image_ls_with(&store, o));
            assert_eq!(e.exit_code(), 5);
            assert_eq!(out, "");
        }
    }

    /// REPAIR-4・OCI-1: 記録付きで開いたストアの `image ls` / `system df` が `oci.*` の操作を記録器へ入れる。
    #[cfg(unix)]
    #[test]
    fn repair4_recorded_store_feeds_oci_ops_into_recorder() {
        let tmp = Tmp::new();
        let rec = Arc::new(OpRecorder::new());
        let store = open_image_store_recorded(tmp.path(), &rec).expect("open");
        let bridge = CliOciRecorder::new(Arc::clone(&rec));
        let (e, _) = out_of(|o| run_image_ls_recorded(&store, &bridge, o));
        assert_eq!(e.exit_code(), 0);
        let (e, _) = out_of(|o| run_system_df_recorded(&store, &bridge, o));
        assert_eq!(e.exit_code(), 0);
        let get = |n: &str| {
            let name = fandhe_container_core::observability::OpName::new(n).expect("name");
            rec.snapshot_op(&name).map(|s| (s.success(), s.failure()))
        };
        assert_eq!(get("oci.image.list"), Some((1, 0)));
        assert_eq!(get("oci.image.df"), Some((1, 0)));
        assert_eq!(get("oci.store.lock"), Some((2, 0)));
    }

    /// REPAIR-4・OCI-7: 記録付きストアの `image rm` が実行段の成功を `oci.image.rm` に記録する。
    #[cfg(unix)]
    #[test]
    fn repair4_image_rm_records_oci_image_rm() {
        let tmp = Tmp::new();
        let rec = Arc::new(OpRecorder::new());
        let bridge = CliOciRecorder::new(Arc::clone(&rec));
        let store = tag_store(&tmp, &[("latest", '1'), ("v1", '1')])
            .with_recorder(Arc::new(CliOciRecorder::new(Arc::clone(&rec))));
        let get = || {
            let name =
                fandhe_container_core::observability::OpName::new("oci.image.rm").expect("name");
            rec.snapshot_op(&name).map(|s| (s.success(), s.failure()))
        };
        let run = |reference: &str| {
            out_of(|o| {
                run_image_rm_recorded(
                    &store,
                    &bridge,
                    &target(reference),
                    false,
                    &no_snapshot,
                    &|_| {},
                    o,
                )
            })
        };
        let (e, out) = run("busybox:v1");
        assert_eq!(e.exit_code(), 0, "{out}");
        assert_eq!(get(), Some((1, 0)));
        // 計画段階（plan）で NotFound になった参照は execute に届かないため、`oci.image.rm` は増えない。
        let (e, _) = run("busybox:nope");
        assert_ne!(e.exit_code(), 0);
        assert_eq!(get(), Some((1, 0)));
    }

    /// CLI-1・OCI-7・SEC-1（#2547）: root が group / other に書き込めれば PERMISSION_DENIED（6）、0700 と 0755 は受理。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_sec1_store_root_mode_checks() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = Tmp::new();
        let chmod = |m: u32| {
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(m)).expect("chmod")
        };
        chmod(0o757);
        let e = open_image_store(tmp.path()).expect_err("0757");
        assert_eq!(e.exit_code(), 6);
        let err = stderr_of(&e);
        assert!(err.contains("PERMISSION_DENIED"), "{err}");
        assert!(err.contains("permission denied"), "{err}");
        for mode in [0o700, 0o755] {
            chmod(mode);
            let store = open_image_store(tmp.path()).expect("accepted");
            let (e, out) = out_of(|o| run_image_ls_with(&store, o));
            assert_eq!(e.exit_code(), 0, "mode {mode:o}");
            assert_eq!(out, "REPOSITORY\tTAG\tDIGEST\tSIZE\tMISSING\n");
        }
    }

    /// OCI-7: 純 digest・名前@digest・タグ参照の変換。
    #[test]
    fn cli1_oci7_parse_target_forms() {
        let h = "a".repeat(64);
        assert_eq!(
            parse_target(&format!("sha256:{h}")).expect("digest"),
            ImageRmTarget::Manifest(dg('a'))
        );
        assert_eq!(
            parse_target(&format!("busybox@sha256:{h}")).expect("name@digest"),
            ImageRmTarget::Manifest(dg('a'))
        );
        assert_eq!(
            parse_target("busybox").expect("tag"),
            ImageRmTarget::Tag(key("library/busybox", "latest"))
        );
    }

    #[cfg(unix)]
    fn tag_store(tmp: &Tmp, tags: &[(&str, char)]) -> ImageStore {
        let mut t = ReferenceTable::new();
        add_manifest(&mut t, '1', 'a', &[]);
        add_manifest(&mut t, '2', 'b', &[]);
        for (name, m) in tags {
            t.register_tag(key("library/busybox", name), &dg(*m))
                .expect("tag");
        }
        ImageStore::with_table(tmp.path(), t).expect("open")
    }

    #[cfg(unix)]
    fn run_tag(store: &ImageStore, source: &str, target: &str) -> (CliExit, String) {
        let source = parse_tag_source(source).expect("source");
        let target = parse_tag_target(target).expect("target");
        out_of(|o| run_image_tag_with(store, &source, target, o))
    }

    /// CLI-1・OCI-7: タグ source で新規タグを付けると tagged 行を出して 0。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_tag_added_by_tag_source() {
        let tmp = Tmp::new();
        let store = tag_store(&tmp, &[("latest", '1')]);
        let (e, out) = run_tag(&store, "busybox:latest", "busybox:v2");
        assert_eq!(e.exit_code(), 0);
        assert_eq!(
            out,
            format!(
                "tagged\tregistry-1.docker.io/library/busybox:v2\tsha256:{}\n",
                "1".repeat(64)
            )
        );
        let g = store.lock().expect("lock");
        assert_eq!(g.tags().count(), 2);
    }

    /// CLI-1・OCI-7: digest source でも tagged 行になる。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_tag_by_digest_source() {
        let tmp = Tmp::new();
        let store = tag_store(&tmp, &[]);
        let (e, out) = run_tag(&store, &format!("sha256:{}", "1".repeat(64)), "busybox:v1");
        assert_eq!(e.exit_code(), 0);
        assert_eq!(
            out,
            format!(
                "tagged\tregistry-1.docker.io/library/busybox:v1\tsha256:{}\n",
                "1".repeat(64)
            )
        );
    }

    /// CLI-1・OCI-7: tag の source が `name@digest` なら name の一致・不一致によらず digest で解決する。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_tag_name_at_digest_source_match_and_mismatch() {
        let h = "1".repeat(64);
        let want = format!("tagged\tregistry-1.docker.io/library/busybox:v1\tsha256:{h}\n");
        for name in ["busybox", "nginx"] {
            let tmp = Tmp::new();
            let store = tag_store(&tmp, &[]);
            let (e, out) = run_tag(&store, &format!("{name}@sha256:{h}"), "busybox:v1");
            assert_eq!(e.exit_code(), 0, "{name}");
            assert_eq!(out, want, "{name}");
        }
    }

    /// CLI-1・OCI-7: 別 manifest を指すタグの付け替えは retagged 行（付け替え前 → 後）。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_tag_retag_reports_from_and_to() {
        let tmp = Tmp::new();
        let store = tag_store(&tmp, &[("latest", '1'), ("v2", '2')]);
        let (e, out) = run_tag(&store, "busybox:latest", "busybox:v2");
        assert_eq!(e.exit_code(), 0);
        assert_eq!(
            out,
            format!(
                "retagged\tregistry-1.docker.io/library/busybox:v2\tsha256:{}\tsha256:{}\n",
                "2".repeat(64),
                "1".repeat(64)
            )
        );
        let g = store.lock().expect("lock");
        assert_eq!(g.manifest_references(&dg('1')).tags.len(), 2);
    }

    /// CLI-1・OCI-7: 同じ付け先への再付与は unchanged 行で 0。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_tag_unchanged() {
        let tmp = Tmp::new();
        let store = tag_store(&tmp, &[("latest", '1'), ("v2", '1')]);
        let (e, out) = run_tag(&store, "busybox:latest", "busybox:v2");
        assert_eq!(e.exit_code(), 0);
        assert_eq!(
            out,
            format!(
                "unchanged\tregistry-1.docker.io/library/busybox:v2\tsha256:{}\n",
                "1".repeat(64)
            )
        );
    }

    /// CLI-1・OCI-7・ERR-1: 存在しない source は 3 / NOT_FOUND で、stdout は空・テーブル不変・argv を出力しない。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_tag_unknown_source_is_not_found() {
        let tmp = Tmp::new();
        let store = tag_store(&tmp, &[("latest", '1')]);
        let (e, out) = run_tag(&store, "nope", "busybox:v2");
        assert_eq!(e.exit_code(), 3);
        assert_eq!(e.code(), Some("NOT_FOUND"));
        assert_eq!(out, "");
        let err = stderr_of(&e);
        assert!(err.contains(MSG_IMAGE_NOT_FOUND), "{err}");
        assert!(!err.contains("nope"), "{err}");
        assert_eq!(store.lock().expect("lock").tags().count(), 1);
    }

    /// OCI-7・CLI-1: digest に見える不正な入力はタグと誤読せず、rm / tag の 3 入口とも 2 / INVALID_ARGUMENT。
    #[test]
    fn cli1_oci7_parse_ref_digest_like_inputs() {
        let bad_digest = [
            format!("sha256:{}", "A".repeat(64)),
            format!("sha256:{}F", "a".repeat(63)),
            format!("sha512:{}", "a".repeat(128)),
            format!("sha384:{}", "a".repeat(96)),
            format!("sha256:{}", "a".repeat(63)),
        ];
        for t in &bad_digest {
            for e in [
                parse_target(t).expect_err("rm"),
                parse_tag_source(t).expect_err("src"),
                parse_tag_target(t).expect_err("dst"),
            ] {
                assert_eq!(e.exit_code(), 2, "{t}");
                assert_eq!(e.code(), Some("INVALID_ARGUMENT"), "{t}");
                let err = stderr_of(&e);
                assert!(err.contains(MSG_BAD_DIGEST), "{err}");
                assert!(!err.contains(t.as_str()), "{err}");
            }
        }
        let a = "a".repeat(64);
        assert_eq!(
            parse_target(&format!("sha256:{a}")).expect("digest"),
            ImageRmTarget::Manifest(dg('a'))
        );
        assert_eq!(
            parse_tag_source(&format!("sha256:{a}")).expect("digest"),
            ImageTagSource::Manifest(dg('a'))
        );
        let e = parse_tag_target(&format!("sha256:{a}")).expect_err("digest target");
        assert!(stderr_of(&e).contains(MSG_TAG_TARGET));
        let e = parse_tag_target(&format!("busybox@sha256:{a}")).expect_err("name@digest");
        assert!(stderr_of(&e).contains(MSG_TAG_TARGET));
        // name@大文字 hex は固定の汎用文言。
        let e = parse_target(&format!("busybox@sha256:{}", "A".repeat(64))).expect_err("bad");
        assert_eq!(e.exit_code(), 2);
        assert!(stderr_of(&e).contains("invalid argument"));
        // タグ参照は変わらない（repository 名が sha256 のイメージは / を含めて書く）。
        assert_eq!(
            parse_target("busybox:v2").expect("tag"),
            ImageRmTarget::Tag(key("library/busybox", "v2"))
        );
        assert_eq!(
            parse_target("docker.io/library/sha256:v1").expect("tag"),
            ImageRmTarget::Tag(key("library/sha256", "v1"))
        );
        assert_eq!(
            parse_tag_target("busybox:v2").expect("tag"),
            key("library/busybox", "v2")
        );
    }

    /// OCI-7: 固定文言は core の `ImageManifestDigest::new` と同一。
    #[test]
    fn oci7_bad_digest_message_matches_core() {
        let e = fandhe_container_core::oci_runtime::ImageManifestDigest::new(&format!(
            "sha256:{}",
            "A".repeat(64)
        ))
        .expect_err("bad");
        assert_eq!(e.message(), MSG_BAD_DIGEST);
    }

    /// CLI-1・OCI-7: digest を target にすると 2 / INVALID_ARGUMENT（name@digest も同じ）。
    #[test]
    fn cli1_oci7_image_tag_digest_target_is_invalid_argument() {
        let h = "1".repeat(64);
        for t in [format!("sha256:{h}"), format!("busybox@sha256:{h}")] {
            let e = parse_tag_target(&t).expect_err("digest target");
            assert_eq!(e.exit_code(), 2, "{t}");
            assert_eq!(e.code(), Some("INVALID_ARGUMENT"), "{t}");
            assert!(stderr_of(&e).contains(MSG_TAG_TARGET));
        }
        let e = parse_tag_target("UPPER CASE").expect_err("invalid");
        assert_eq!(e.exit_code(), 2);
        assert_eq!(
            parse_tag_target("busybox:v2").expect("tag"),
            key("library/busybox", "v2")
        );
    }

    /// CLI-1・OCI-7: タグ件数が上限なら新規タグは 10 / RESOURCE_EXHAUSTED と固定文言、付け替えは成功する。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_tag_limit_is_resource_exhausted_with_fixed_message() {
        use fandhe_container_oci::image_management::MAX_TAG_REFS;
        let tmp = Tmp::new();
        let mut t = ReferenceTable::new();
        add_manifest(&mut t, '1', 'a', &[]);
        add_manifest(&mut t, '2', 'b', &[]);
        for i in 0..MAX_TAG_REFS {
            t.register_tag(key("library/busybox", &format!("t{i}")), &dg('1'))
                .expect("tag");
        }
        let store = ImageStore::with_table(tmp.path(), t).expect("open");
        let (e, out) = run_tag(&store, "busybox:t0", "busybox:brand-new");
        assert_eq!(e.exit_code(), 10);
        assert_eq!(e.code(), Some("RESOURCE_EXHAUSTED"));
        assert!(stderr_of(&e).contains(MSG_TAG_LIMIT));
        assert_eq!(out, "");
        let (e, out) = run_tag(&store, &format!("sha256:{}", "2".repeat(64)), "busybox:t1");
        assert_eq!(e.exit_code(), 0);
        assert!(out.starts_with("retagged\t"), "{out}");
    }

    /// OCI-7: undeleted_blobs が非空のときは INTERNAL で失敗する（整形は undeleted-blob 行を含む）。
    /// `ImageRmOutcome` は構築できないため、権限で削除を失敗させて実際に発生させる。
    #[cfg(unix)]
    #[test]
    fn cli1_oci7_image_rm_undeleted_blob_is_internal_failure() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = Tmp::new();
        tmp.put_blob('a', 1);
        tmp.put_blob('b', 1);
        let store = rm_store(&tmp, &[]);
        let dir = tmp.path().join("blobs").join("sha256");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).expect("chmod");
        // root（権限検査が効かない）では削除が成功してしまうため、効かない環境では検証を飛ばさず期待を切り替える。
        let writable_anyway = std::fs::write(dir.join("probe"), b"").is_ok();
        let (e, out) =
            out_of(|o| run_image_rm_with(&store, &target("busybox"), false, &no_snapshot, o));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        if writable_anyway {
            assert_eq!(e.exit_code(), 0);
        } else {
            assert_eq!(e.exit_code(), 1);
            assert_eq!(e.code(), Some("INTERNAL"));
            assert!(out.contains("undeleted-blob\tsha256:"));
            assert!(stderr_of(&e).contains(MSG_UNDELETED));
        }
    }

    /// prune 試験用: manifest 1(a,b)=タグ付き、2(c,d)=無参照、3(e,f)=コンテナ参照のみ。blob の大きさは 1・2・3・5・7・11。
    #[cfg(unix)]
    fn prune_store(tmp: &Tmp) -> ImageStore {
        for (c, n) in [('a', 1), ('b', 2), ('c', 3), ('d', 5), ('e', 7), ('f', 11)] {
            tmp.put_blob(c, n);
        }
        let mut t = ReferenceTable::new();
        add_manifest(&mut t, '1', 'a', &['b']);
        add_manifest(&mut t, '2', 'c', &['d']);
        add_manifest(&mut t, '3', 'e', &['f']);
        t.register_tag(key("library/busybox", "latest"), &dg('1'))
            .expect("tag");
        t.register_container(ContainerRefId::new("c1").expect("cid"), &dg('3'))
            .expect("container");
        ImageStore::with_table(tmp.path(), t).expect("open")
    }

    /// OCI-7・CLI-1: 無参照でタグなしの manifest と専有 blob だけが消え、タグ付き・コンテナ参照つきは残る。
    #[cfg(unix)]
    #[test]
    fn oci7_cli1_image_prune_removes_unreferenced_untagged_and_keeps_tagged_and_container_refs() {
        let tmp = Tmp::new();
        let store = prune_store(&tmp);
        let (e, out) = out_of(|o| run_image_prune_with(&store, o));
        assert_eq!(e.exit_code(), 0);
        assert_eq!(
            out,
            format!(
                "deleted\tsha256:{}\ndeleted-blob\tsha256:{}\ndeleted-blob\tsha256:{}\nreclaimed-bytes\t8\n",
                "2".repeat(64),
                "c".repeat(64),
                "d".repeat(64)
            )
        );
        assert!(!tmp.has_blob('c') && !tmp.has_blob('d'));
        for c in ['a', 'b', 'e', 'f'] {
            assert!(tmp.has_blob(c), "{c}");
        }
    }

    /// OCI-7・CLI-1: 空ストアは `reclaimed-bytes\t0` だけで 0。
    #[cfg(unix)]
    #[test]
    fn oci7_cli1_image_prune_empty_store_prints_zero() {
        let tmp = Tmp::new();
        let store = ImageStore::with_table(tmp.path(), ReferenceTable::new()).expect("open");
        let (e, out) = out_of(|o| run_image_prune_with(&store, o));
        assert_eq!(e.exit_code(), 0);
        assert_eq!(out, "reclaimed-bytes\t0\n");
    }

    /// OCI-7: 候補はタグなしでコンテナ参照のある manifest の参照だけ（タグ付きの manifest は含めない）。
    #[cfg(unix)]
    #[test]
    fn oci7_cli1_image_prune_candidates_exclude_tagged_manifests() {
        let tmp = Tmp::new();
        let mut t = ReferenceTable::new();
        add_manifest(&mut t, '1', 'a', &['b']);
        add_manifest(&mut t, '3', 'e', &['f']);
        t.register_tag(key("library/busybox", "latest"), &dg('1'))
            .expect("tag");
        t.register_container(ContainerRefId::new("tagged").expect("cid"), &dg('1'))
            .expect("container");
        t.register_container(ContainerRefId::new("untagged").expect("cid"), &dg('3'))
            .expect("container");
        let store = ImageStore::with_table(tmp.path(), t).expect("open");
        let Ok(got) = prune_reconcile_candidates(&store) else {
            panic!("candidates");
        };
        assert_eq!(
            got.iter()
                .map(|c| c.as_str().to_owned())
                .collect::<Vec<_>>(),
            vec!["untagged".to_owned()]
        );
    }

    /// OCI-7: 照合フックはガードの外で候補を受け、外した参照の manifest がその回の prune で消える。
    /// 候補が無いときはフックを呼ばない。
    #[cfg(unix)]
    #[test]
    fn oci7_cli1_image_prune_reconciles_stale_refs_before_pruning() {
        let tmp = Tmp::new();
        let store = prune_store(&tmp);
        let seen: Cell<usize> = Cell::new(0);
        let (e, out) = out_of(|o| {
            run_image_prune_reclaiming(
                &store,
                &fandhe_container_oci::instrument::NoopOciOpRecorder,
                &|c| {
                    seen.set(c.len());
                    // フックの中でガードを取れる（ガードの外で呼ばれている）。
                    assert!(store.lock().is_ok());
                    for id in c {
                        let _ = store.release_container_ref(id);
                    }
                },
                o,
            )
        });
        assert_eq!(e.exit_code(), 0);
        assert_eq!(seen.get(), 1);
        assert!(
            out.contains(&format!("deleted\tsha256:{}\n", "3".repeat(64))),
            "{out}"
        );
        assert!(out.ends_with("reclaimed-bytes\t26\n"), "{out}");
        assert!(!tmp.has_blob('e') && !tmp.has_blob('f'));

        let tmp2 = Tmp::new();
        let store2 = ImageStore::with_table(tmp2.path(), ReferenceTable::new()).expect("open");
        let (e, _) = out_of(|o| {
            run_image_prune_reclaiming(
                &store2,
                &fandhe_container_oci::instrument::NoopOciOpRecorder,
                &|_| panic!("no candidates"),
                o,
            )
        });
        assert_eq!(e.exit_code(), 0);
    }

    /// REPAIR-4: 削除できなかった blob は `undeleted-blob` を出したうえで INTERNAL で失敗する。
    #[cfg(unix)]
    #[test]
    fn oci7_cli1_image_prune_undeleted_blob_is_internal() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = Tmp::new();
        let store = prune_store(&tmp);
        let dir = tmp.path().join("blobs").join("sha256");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).expect("chmod");
        let writable_anyway = std::fs::write(dir.join("probe"), b"").is_ok();
        let (e, out) = out_of(|o| run_image_prune_with(&store, o));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        if writable_anyway {
            assert_eq!(e.exit_code(), 0);
        } else {
            assert_eq!(e.exit_code(), 1);
            assert_eq!(e.code(), Some("INTERNAL"));
            assert!(out.contains("undeleted-blob\tsha256:"));
            assert!(stderr_of(&e).contains(MSG_PRUNE_UNDELETED));
        }
    }

    /// OCI-7: blob ディレクトリが不正なら何も変えず FAILED_PRECONDITION と prune 用の固定文言。
    #[cfg(unix)]
    #[test]
    fn oci7_cli1_image_prune_bad_blob_dir_is_failed_precondition_with_fixed_message() {
        let tmp = Tmp::new();
        let store = prune_store(&tmp);
        let dir = tmp.path().join("blobs").join("sha256");
        let moved = tmp.path().join("blobs").join("sha256-moved");
        std::fs::rename(&dir, &moved).expect("rename");
        std::fs::write(&dir, b"not a dir").expect("file");
        let (e, out) = out_of(|o| run_image_prune_with(&store, o));
        assert_eq!(e.exit_code(), 5);
        assert_eq!(e.code(), Some("FAILED_PRECONDITION"));
        assert_eq!(out, "");
        assert!(stderr_of(&e).contains(MSG_PRUNE_NOT_READY));
    }

    /// ERR-1: prune 段階の固定文言（pending の削除と blob ディレクトリ不正は同じ code。排他は MSG_LOCKED）。
    #[test]
    fn err1_failure_message_prune_stage() {
        assert_eq!(
            failure_message(OciErrorCode::FailedPrecondition, Stage::Prune),
            MSG_PRUNE_NOT_READY
        );
        assert_eq!(
            failure_message(OciErrorCode::Timeout, Stage::Prune),
            MSG_LOCKED
        );
        assert_eq!(
            failure_message(OciErrorCode::ResourceExhausted, Stage::Prune),
            MSG_SCAN_LIMIT
        );
    }

    /// OCI-7: 既定の image root は `--root` 配下の `.cri/images`（Linux）。明示指定はそのまま。
    #[cfg(target_os = "linux")]
    #[test]
    fn oci7_cli1_image_root_for_uses_state_root_cri_images_on_linux() {
        let g = GlobalArgs {
            root: Some(PathBuf::from("/tmp/x-root")),
            ..GlobalArgs::default()
        };
        assert_eq!(
            image_root_for(&g, None).ok(),
            Some(PathBuf::from("/tmp/x-root/.cri/images"))
        );
        let given = PathBuf::from("/tmp/explicit");
        assert_eq!(image_root_for(&g, Some(&given)).ok(), Some(given));
    }

    /// 固定文言は引用符・バックスラッシュ・制御文字を含まない（JSON を壊さない）。
    #[test]
    fn err1_fixed_messages_are_json_safe() {
        for m in [
            MSG_ROOT_NOT_FOUND,
            MSG_ROOT_NOT_DIRECTORY,
            MSG_LOCKED,
            MSG_IMAGE_NOT_FOUND,
            MSG_IN_USE,
            MSG_IN_USE_HINT,
            MSG_UNDELETED,
            MSG_BLOB_DIR,
            MSG_SCAN_LIMIT,
            MSG_TAG_LIMIT,
            MSG_TAG_TARGET,
            MSG_PRUNE_NOT_READY,
            MSG_PRUNE_UNDELETED,
        ] {
            assert!(
                !m.contains(['"', '\\']) && !m.chars().any(char::is_control),
                "{m}"
            );
        }
        let codes = [
            OciErrorCode::InvalidArgument,
            OciErrorCode::NotFound,
            OciErrorCode::AlreadyExists,
            OciErrorCode::FailedPrecondition,
            OciErrorCode::PermissionDenied,
            OciErrorCode::Timeout,
            OciErrorCode::Unimplemented,
            OciErrorCode::Unavailable,
            OciErrorCode::DataLoss,
            OciErrorCode::ResourceExhausted,
            OciErrorCode::Internal,
        ];
        for c in codes {
            for s in [
                Stage::Open,
                Stage::Lock,
                Stage::Read,
                Stage::Remove,
                Stage::Tag,
                Stage::Prune,
                Stage::Refs,
                Stage::Config,
            ] {
                let m = failure_message(c, s);
                assert!(
                    !m.contains(['"', '\\']) && !m.chars().any(char::is_control),
                    "{m}"
                );
            }
        }
        assert_eq!(map_code(OciErrorCode::DataLoss), ErrorCode::Internal);
        assert_eq!(
            map_code(OciErrorCode::ResourceExhausted),
            ErrorCode::ResourceExhausted
        );
        assert_eq!(map_code(OciErrorCode::NotFound), ErrorCode::NotFound);
    }
}

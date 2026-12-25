//! core の `ContainerImageRefs` を oci の `ImageStore` で満たす本番アダプタ（OCI-7・TASK-183.8）。
//!
//! `create_start::run_create` が `create_with_image` へ、`stop_delete::run_delete` が `delete_releasing_image_ref` へ渡す。
//! core は oci に依存しない（`docs/architecture.md`）ため、両方に依存できる上位の cli がトレイトの 5 メソッドを
//! `ImageStore` の入口へ変換する。世代・確定・世代つき解除の原子性は `ImageStore` の排他の内側にあり、
//! ここでは ID・digest・世代・エラーの変換だけを行う。
//!
//! 各呼び出しは `ImageStore` の期限つきの排他（`IMAGE_STORE_LOCK_TIMEOUT`）を内側で取り、返る前に解放する。
//! `StateStore` の操作や start の所有ロックをまたいで保持しない（REPAIR-5）。
//!
//! CRI 側の対のアダプタは plugin-cri の `image_refs`（キー導出は共有 fixture `crates/core/testdata/image_ref_key_cases.txt` で
//! 照合する）。置き場所のオーナー判断は未取得（#2315）で、依存辺（`cli → oci`・`cli → core`）
//! だけで足りる cli に暫定で置いた。別 crate に決まったらこの module をそのまま移せる。
//!
//! - 後追いの回収（`ref_reconcile`）と create ゲートの規約は `StoreImageRefs` の doc、キーの畳み込みは `ref_key` の doc、
//!   タグの解決と付け替えは `resolve_create_image` の doc、`--image` の判別規則は `classify_create_image` の doc。
//!
//! 未実装（実装済みを装わない。REPAIR-3）:
//! - レイヤーの展開（本番の展開器）は `image_unpack` にあり、`create --unpack` のときだけ付ける。付けない `ContainerImage`
//!   では、bundle の rootfs は展開済みの前提
//! - 在庫は cri の `OciImagePuller::pull` が埋める（CLI に pull は無い）。pull していない root では在庫が空で、
//!   `register` は `NOT_FOUND`
//! - `name@digest` 形式は受けない（在庫は manifest と repository を対応づけず、name を検証できないため fail-closed）

use fandhe_container_core::oci_runtime::{
    ContainerImageRefs, ImageManifestDigest, ImageRefGeneration, ImageRefRegistration,
    ImageRefRelease,
};
use fandhe_container_core::traits::{
    Annotations, ContainerId, CreateRequest, Signal, StateStore, TraitError,
};
use fandhe_container_oci::config::ImageProcessConfig;
use fandhe_container_oci::error::OciError;
use fandhe_container_oci::image_management::{
    ContainerRefGeneration, ContainerRefId, ContainerRefRegistration, ContainerRefRelease,
    ImageStore,
};
use fandhe_container_oci::reference::Digest;

use super::image::{MSG_TAG_NOT_FOUND, Stage, trait_failure};
use fandhe_container_core::traits::ErrorCode;
use fandhe_container_oci::image_management::TagKey;
use fandhe_container_oci::reference::{ImageReference, Reference};

/// `create --image` の判別結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CreateImageRef {
    /// manifest digest の指定。
    Manifest(ImageManifestDigest),
    /// タグ参照（正規化済み）。
    Tag(TagKey),
}

const MSG_BAD_IMAGE: &str = "image must be a sha256 manifest digest or a tag reference";

/// digest に見える入力（`/` も `@` も含まず、最初の `:` より前が digest のアルゴリズム名）か。
/// `create --image` と `image rm` / `image tag` が共有する判別規則 1 の述語（ストアにも環境にも触れない）。
pub(super) fn is_bare_digest_form(input: &str) -> bool {
    !input.contains(['/', '@'])
        && input
            .split_once(':')
            .is_some_and(|(algo, _)| matches!(algo, "sha256" | "sha384" | "sha512"))
}

/// `--image` の値を digest かタグ参照かに判別する（ストアにも環境にも触れない純関数）。外部入力なので `unwrap`・
/// 添字は使わず、エラー文言は固定（入力を含めない）。
///
/// 1. `/` も `@` も含まず、最初の `:` より前が digest のアルゴリズム名（`sha256`・`sha384`・`sha512`）
///    の入力は digest の指定。`sha256:<小文字 hex 64 桁>` だけを受け、それ以外は `INVALID_ARGUMENT`（oci の
///    `ImageReference::parse` が `sha256:AAAA…` を repository `sha256` のタグと誤読するため、先にここで拒否する）。この規則 1
///    は `image rm` / `image tag`（`image::parse_ref`）と [`is_bare_digest_form`] で共有する。`name@digest` の扱いだけは意図して
///    異なり、rm / tag は digest 優先で受ける（理由と #2659 の再判断〔受け続ける〕は `image` module doc）。
/// 2. それ以外は oci の `ImageReference::parse`（Docker 互換の正規化。ホスト省略は `registry-1.docker.io`、単一成分は `library/`、
///    タグ省略は `latest`）でタグ参照にする。repository 名が `sha256` のイメージは `docker.io/library/sha256:tag` と書けばよい。
/// 3. 解析に失敗する入力と `name@digest`・`name:tag@digest` は `INVALID_ARGUMENT`（素の digest で指定する）。
pub(super) fn classify_create_image(input: &str) -> Result<CreateImageRef, TraitError> {
    let bad = || TraitError::new(ErrorCode::InvalidArgument, MSG_BAD_IMAGE);
    if is_bare_digest_form(input) {
        return ImageManifestDigest::new(input).map(CreateImageRef::Manifest);
    }
    let r = ImageReference::parse(input).map_err(|_| bad())?;
    match r.reference() {
        Reference::Tag(t) => Ok(CreateImageRef::Tag(TagKey::new(
            r.registry().clone(),
            r.repository().clone(),
            t.clone(),
        ))),
        _ => Err(bad()),
    }
}

/// 判別結果を manifest digest にする。タグは排他を 1 回だけ取って永続化済みの対応表から引き、
/// ガードを手放してから返す（create ゲートや状態ストアの操作をまたいで保持しない。走査はタグ件数の上限で
/// 抑えられる。REPAIR-5）。存在しなければ `NOT_FOUND`。
///
/// 解決と登録のあいだの付け替え: 解決はその時点のスナップショットで、create は解決した digest で参照を登録する。
/// コンテナが保持するのはタグでなく manifest なので、解決後にタグが別の manifest へ付け替えられても、
/// この create の登録先は変わらない（解決前の manifest は参照で保護される）。解決後・登録前にその manifest が
/// 在庫から消えた場合は `register` が `NOT_FOUND`（`image not found`）で失敗し、状態も参照も残らない。
/// 解決から登録までを 1 つの排他区間にはしない（`register` は digest を受ける契約で、排他は呼び出しごとに取る。REPAIR-5）。
pub(super) fn resolve_create_image(
    store: &ImageStore,
    r: CreateImageRef,
) -> Result<ImageManifestDigest, TraitError> {
    let key = match r {
        CreateImageRef::Manifest(d) => return Ok(d),
        CreateImageRef::Tag(k) => k,
    };
    let found: Option<String> = {
        let guard = store
            .lock()
            .map_err(|e| trait_failure(&e, Stage::Resolve))?;
        guard
            .tags()
            .find(|(k, _)| **k == key)
            .map(|(_, d)| d.as_str().to_string())
    };
    match found {
        Some(d) => ImageManifestDigest::new(&d),
        None => Err(TraitError::new(ErrorCode::NotFound, MSG_TAG_NOT_FOUND)),
    }
}

/// 状態ルートの識別子（参照キーの接頭辞）を作る。
///
/// イメージストアは状態ルートをまたいで共有できる（`--root` と `--image-root` は独立）。参照キーが `ContainerId`
/// だけだと、別の状態ルートの同名コンテナの delete が他方の参照を外してしまう（OCI-7 の使用中イメージ保護の
/// 欠落）。そこで正規化済みの状態ルートのパスの SHA-256 の先頭 32 桁（128 bit の小文字 hex）を作り、
/// キーを `<hex>.<id>` にする。入力は利用者が選ぶパスで、脅威は他人の scope への第 2 原像のため 128 bit で足りる
/// （core の `scope_of` と同じ切り詰め。REPAIR-12）。
///
/// 入力は「開いた状態ストアの `host_state_root()`」（`FileStateStore::open` が親の symlink を解決して固定した正規パス）で、
/// `--root` の表記（`//`・末尾 `/`・祖先の symlink）が create と delete で違っても同じ scope になる。
/// 字面だけを畳んで存在しないパスを許す経路は作らない。大文字小文字を区別しない FS の同一視は
/// 範囲外（ローカル経路は Linux のみ）。
///
/// 表記ゆれで scope が割れない根拠（照合は `oci7_state_scope_is_stable_across_root_spellings` と
/// `oci7_state_scope_rejects_parent_dir_and_final_symlink_spellings`）:
/// - `//`・末尾 `/`・`.` は `StateRoot::from_override` が要素を組み直して落とす
/// - `..` は `StateRoot::from_override` が `InvalidArgument` で拒否する（scope は作られない）
/// - 祖先の symlink は `FileStateStore::open` の `canonical_root` が解決する
/// - 最終要素の symlink は `FileStateStore::open` が `PermissionDenied` で拒否する
///
/// `legacy_scope` が字面をハッシュするのは過去のキーの読み戻し用の意図した互換処理で、ここには影響しない。
pub(super) fn state_scope(store: &dyn StateStore) -> Result<String, TraitError> {
    let root = store
        .host_state_root()
        .ok_or_else(|| TraitError::new(ErrorCode::FailedPrecondition, MSG_NO_STATE_ROOT))?;
    Ok(state_hash(root.as_os_str().as_encoded_bytes()))
}

/// `--root` の字面から決めた状態ルートのハッシュ（過去に作られた参照キーの scope）を、現行の scope と
/// 違うときだけ返す（OCI-7）。
///
/// 現行は開いたストアの `host_state_root()`（祖先の symlink を解決した正規パス）を使うため、`--root` に symlink を
/// 含む表記で作ったコンテナの参照は字面の scope のキーで残っている。そのキーは新規には作らず、
/// delete の解除・create 前の回収・`image rm` の照合・停止中の判定だけで読み戻す（既存の参照が回収不能になるのを
/// 避ける互換処理）。解決できない・現行の scope と同じなら `None`。
pub(super) fn legacy_scope(
    override_root: Option<std::path::PathBuf>,
    current: &str,
) -> Option<String> {
    let root = fandhe_container_core::state_store::StateRoot::resolve(override_root).ok()?;
    let legacy = state_hash(root.path().as_os_str().as_encoded_bytes());
    (legacy != current).then_some(legacy)
}

const MSG_NO_STATE_ROOT: &str = "the state store does not expose a host state root";

/// create 時のイメージストア root を状態記録の annotations に残す予約キー（OCI-7・CLI-1）。
///
/// 値は `ImageStore::root()`（検査済みの正規パス）。`--image-root` を省いた delete が、この記録のストアを開いて
/// 参照を解除する。利用者の `--label` では書けない（`create_options::labels_of` が拒否する）。分離・権限の
/// 判断には使わず、delete 側も値を信頼せず `ImageStore::open` の検査と開いた root との一致で確かめる。
pub(super) const IMAGE_ROOT_ANNOTATION: &str = "io.fandhe.container.image-root";

const MSG_IMAGE_ROOT_NOT_UTF8: &str = "image store root must be valid UTF-8";

/// `req` の annotations に [`IMAGE_ROOT_ANNOTATION`] を足した要求を返す（同じキーの既存値は置き換える）。
///
/// UTF-8 にできない root と、annotations の上限（`Annotations::new` の判定）を超える場合は
/// `INVALID_ARGUMENT` で失敗し、状態は作られない（fail-closed）。
pub(super) fn attach_image_root(
    req: &CreateRequest,
    store: &ImageStore,
) -> Result<CreateRequest, TraitError> {
    let root = store
        .root()
        .to_str()
        .ok_or_else(|| TraitError::new(ErrorCode::InvalidArgument, MSG_IMAGE_ROOT_NOT_UTF8))?;
    with_annotation(req, IMAGE_ROOT_ANNOTATION, root)
}

/// create 時に決めた停止シグナルを状態記録の annotations に残す予約キー（SUP-9・CLI-1・OCI-1）。
///
/// - 値: Linux のシグナル番号の 10 進。`create --stop-signal`、無ければイメージの `StopSignal`
/// - `--signal` を省いた stop だけが読む。記録が無ければ stop は SIGTERM を使う
/// - 利用者の `--label` では書けない（`create_options::reject_reserved_keys` が拒否する）
pub(super) const STOP_SIGNAL_ANNOTATION: &str = "io.fandhe.container.stop-signal";

/// `create --stop-timeout` の猶予を状態記録の annotations に残す予約キー（SUP-9・CLI-1）。
///
/// - 値: 秒の 10 進。`--timeout` を省いた stop だけが読む。記録が無ければ stop の既定の猶予を使う
/// - 利用者の `--label` では書けない（[`STOP_SIGNAL_ANNOTATION`] と同じ）
pub(super) const STOP_TIMEOUT_ANNOTATION: &str = "io.fandhe.container.stop-timeout";

/// イメージ config の `StopSignal`。空なら `None`、解釈できない値は `INVALID_ARGUMENT`（OCI-1・SUP-9）。
///
/// `create` と `up` の事前検査が同じ判定・同じ文言で拒否するために共有する。
pub(super) fn image_stop_signal(config: &ImageProcessConfig) -> Result<Option<Signal>, TraitError> {
    let text = config.stop_signal();
    if text.is_empty() {
        return Ok(None);
    }
    Signal::parse_notation(text)
        .map(Some)
        .map_err(|_| TraitError::new(ErrorCode::InvalidArgument, "image stop signal is invalid"))
}

/// イメージ config の `StopSignal` を [`STOP_SIGNAL_ANNOTATION`] に記録した要求を返す（OCI-1）。
///
/// - 空の値と、`create --stop-signal` の記録が既にあるときは足さない
/// - イメージの値は、使わないときも検証する（CRI の CreateContainer と同じ）
/// - エラー: 解釈できない値は CRI の CreateContainer と同じ `INVALID_ARGUMENT`。config を信頼条件つきで
///   読めないときも失敗する。どちらも状態を作る前に返す（SIGTERM へ落とさない）
pub(super) fn attach_image_stop_signal(
    req: &CreateRequest,
    store: &ImageStore,
    manifest: &ImageManifestDigest,
) -> Result<CreateRequest, TraitError> {
    let digest = Digest::parse(manifest.as_str())
        .map_err(|_| TraitError::new(ErrorCode::Internal, "image digest is invalid"))?;
    let config = store
        .image_process_config(&digest)
        .map_err(|e| trait_failure(&e, Stage::Config))?;
    let Some(signal) = image_stop_signal(&config)? else {
        return Ok(req.clone());
    };
    if req.annotations().get(STOP_SIGNAL_ANNOTATION).is_some() {
        return Ok(req.clone());
    }
    with_annotation(req, STOP_SIGNAL_ANNOTATION, &signal.as_u8().to_string())
}

/// `req` の annotations に 1 件足した要求を返す（同じキーの既存値は置き換える。上限の超過は `INVALID_ARGUMENT`）。
pub(super) fn with_annotation(
    req: &CreateRequest,
    key: &str,
    value: &str,
) -> Result<CreateRequest, TraitError> {
    let entries = req
        .annotations()
        .iter()
        .filter(|(k, _)| *k != key)
        .chain(std::iter::once((key, value)))
        .map(|(k, v)| (k.to_owned(), v.to_owned()));
    let annotations = Annotations::new(entries)?;
    Ok(req.clone().with_annotations(annotations))
}

/// パスのバイト列から scope の 32 桁 hex を作る（[`state_scope`]・[`legacy_scope`] で共有）。
fn state_hash(bytes: &[u8]) -> String {
    let full = sha256_hex(bytes);
    full.get(..32).map_or_else(|| full.clone(), str::to_owned)
}

/// SHA-256 の小文字 hex 64 桁。oci の `Digest::sha256_of`（`sha256:` + 64 桁の不変条件）を使う。
pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Digest::sha256_of(bytes);
    let s = digest.as_str();
    s.strip_prefix("sha256:").unwrap_or(s).to_owned()
}

/// `ImageStore` を借りて `ContainerImageRefs` を満たすアダプタ。参照キーは状態ルートごとに分ける。
///
/// 未確定のまま残った参照と、delete が解除できずに残した確定済み参照（記録を持たないコンテナを含む）
/// の後追いの回収は、`ref_reconcile` module が担う（契機 A: イメージつき create の core 呼び出し前に同じキー 1 件、
/// 契機 B: `image rm` が使用中で拒否したとき）。未確定参照の回収の前提「進行中の create が無いこと」は、
/// oci の create ゲート（`ImageStore::quiesce_container_creates`）で保証する。イメージつき create は `create_with_image` の
/// 呼び出し全体をゲートの共有（`ImageStore::enter_container_create`）で包み、plugin-cri の `CoreLifecycleRuntime::create` も
/// 同じ規約でゲートを取る。本アダプタをゲートなしで `create_with_image` に渡す新しい呼び出し元は、
/// 同じ規約を守ること。
pub(super) struct StoreImageRefs<'a> {
    store: &'a ImageStore,
    scope: &'a str,
}

impl<'a> StoreImageRefs<'a> {
    /// `scope` は [`state_scope`] の戻り値（`[0-9a-f]` のみ）。
    pub(super) fn new(store: &'a ImageStore, scope: &'a str) -> Self {
        Self { store, scope }
    }

    fn ref_id(&self, id: &ContainerId) -> Result<ContainerRefId, TraitError> {
        ContainerRefId::new(&ref_key(self.scope, id.as_str())).map_err(fail)
    }
}

/// 参照キーの上限（`ContainerRefId` と同じ 255 バイト）。
const REF_KEY_MAX: usize = 255;

/// 状態ルートの `scope` とコンテナ ID から参照キーを作る（create / delete / 停止中スナップショットで共有）。
///
/// 通常は `<scope>.<id>`。接頭辞を足すと 255 バイトを超える長い ID（223 バイト以上）は
/// `<scope>-<id の SHA-256 の 64 桁 hex>`（256 bit。ID は攻撃者が選べる入力のため衝突耐性 2^128 を取る。OCI-7）に畳む。
/// 区切りが `.` と `-` で違うため、通常形と畳んだ形は衝突しない。結果は常に `[A-Za-z0-9._-]` かつ 255 バイト以下で、
/// 変換は失敗しない。
/// `state_scope` と `ref_key` の畳み込みは SHA-256 で、過去の非暗号形式（FNV-1a 64）のキーは移行しない（本番のストアに
/// その形式の参照が書かれる経路は無かった。#2796）。開発・試験環境にそのキーが残った場合は別の状態ルートの
/// キーになり、delete は外さず契機 B は回収しない（守りすぎの側に倒れる）。回復は、そのストアの
/// `@container-refs.json` を消すかストアを作り直す。
pub(super) fn ref_key(scope: &str, id: &str) -> String {
    let plain = format!("{scope}.{id}");
    if plain.len() <= REF_KEY_MAX {
        return plain;
    }
    format!("{scope}-{}", sha256_hex(id.as_bytes()))
}

pub(super) fn fail(e: OciError) -> TraitError {
    trait_failure(&e, Stage::Refs)
}

fn release_result(r: ContainerRefRelease) -> ImageRefRelease {
    match r {
        ContainerRefRelease::Released(_) => ImageRefRelease::Released,
        _ => ImageRefRelease::NotRegistered,
    }
}

impl ContainerImageRefs for StoreImageRefs<'_> {
    fn register(
        &self,
        id: &ContainerId,
        manifest: &ImageManifestDigest,
    ) -> Result<ImageRefRegistration, TraitError> {
        let id = self.ref_id(id)?;
        let digest = Digest::parse(manifest.as_str()).map_err(fail)?;
        let r = self
            .store
            .register_container_ref(&id, &digest)
            .map_err(fail)?;
        Ok(match r {
            ContainerRefRegistration::Registered => ImageRefRegistration::Registered,
            _ => ImageRefRegistration::AlreadyRegistered,
        })
    }

    fn release(&self, id: &ContainerId) -> Result<ImageRefRelease, TraitError> {
        let r = self
            .store
            .release_container_ref(&self.ref_id(id)?)
            .map_err(fail)?;
        Ok(release_result(r))
    }

    fn bind(&self, id: &ContainerId) -> Result<ImageRefGeneration, TraitError> {
        let g = self
            .store
            .bind_container_ref(&self.ref_id(id)?)
            .map_err(fail)?;
        Ok(ImageRefGeneration::from_raw(g.as_raw()))
    }

    fn registration(&self, id: &ContainerId) -> Result<Option<ImageRefGeneration>, TraitError> {
        let g = self
            .store
            .container_ref_registration(&self.ref_id(id)?)
            .map_err(fail)?;
        Ok(g.map(|g| ImageRefGeneration::from_raw(g.as_raw())))
    }

    fn release_if(
        &self,
        id: &ContainerId,
        expected: ImageRefGeneration,
    ) -> Result<ImageRefRelease, TraitError> {
        let r = self
            .store
            .release_container_ref_if(
                &self.ref_id(id)?,
                ContainerRefGeneration::from_raw(expected.as_raw()),
            )
            .map_err(fail)?;
        Ok(release_result(r))
    }
}

// Windows ホストは設計上 `ImageStore` を開けない（#4333）ため、ストアを使う試験とその補助は個別に unix に限る。
#[cfg(test)]
pub(super) mod tests {
    /// `@rep:<1 文字>:<回数>` を繰り返しに展開する（共有 fixture の表記。plugin-cri の試験と同じ規則）。
    fn expand_rep(field: &str) -> String {
        match field.split_once("@rep:") {
            None => field.to_owned(),
            Some((head, rest)) => {
                let (c, tail) = rest.split_once(':').expect("rep char");
                let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
                let n: usize = digits.parse().expect("rep count");
                let after = &tail[digits.len()..];
                format!("{head}{}{}", c.repeat(n), expand_rep(after))
            }
        }
    }

    /// OCI-7・CRI-2: 参照キーの導出が共有 fixture（plugin-cri の同名の試験と同じ表）の期待値と一致する。
    /// plugin-cri 側のアダプタと式がずれると、CLI と CRI が互いのコンテナの参照を外せなくなる。
    #[test]
    fn oci7_cri2_2791_ref_key_matches_shared_fixture() {
        let table = include_str!("../../../core/testdata/image_ref_key_cases.txt");
        let (mut scopes, mut keys, mut anns) = (0, 0, 0);
        for line in table
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let f: Vec<String> = line.split('\t').map(expand_rep).collect();
            match f.first().map(String::as_str) {
                Some("scope") => {
                    assert_eq!(state_hash(f[1].as_bytes()), f[2], "{line}");
                    scopes += 1;
                }
                Some("key") => {
                    assert_eq!(ref_key(&f[1], &f[2]), f[3], "{line}");
                    keys += 1;
                }
                Some("annotation") => {
                    assert_eq!(IMAGE_ROOT_ANNOTATION, f[1], "{line}");
                    anns += 1;
                }
                other => panic!("unknown fixture row {other:?}"),
            }
        }
        assert_eq!((scopes, keys, anns), (3, 3, 1));
    }

    /// OCI-7・CLI-1: digest 風入力の述語（create と rm / tag が共有）。
    #[test]
    fn oci7_is_bare_digest_form() {
        for t in ["sha256:x", "sha512:x", "sha384:x", "sha256:", "sha256:AAAA"] {
            assert!(is_bare_digest_form(t), "{t}");
        }
        for t in [
            "sha1:x",
            "sha256",
            "a/sha256:x",
            "x@sha256:y",
            "docker.io/library/sha256:v1",
            "busybox:v2",
        ] {
            assert!(!is_bare_digest_form(t), "{t}");
        }
    }

    use super::*;
    use fandhe_container_core::traits::ErrorCode;
    #[cfg(unix)]
    use fandhe_container_oci::image_management::ManifestComposition;

    const MANIFEST: &str =
        "sha256:a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0";
    #[cfg(unix)]
    const OTHER: &str = "sha256:b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1";
    const SCOPE: &str = "00000000000000000000000000000001";
    #[cfg(unix)]
    const CONFIG: &str = "sha256:c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1";

    /// `root` のイメージストアに config blob を置き、その digest を返す（create が config を読む試験の共有 fixture）。
    #[cfg(unix)]
    pub(crate) fn put_config_blob(root: &std::path::Path, body: &str) -> Digest {
        use std::os::unix::fs::PermissionsExt;
        let digest = Digest::sha256_of(body.as_bytes());
        let dir = root.join("blobs").join("sha256");
        std::fs::create_dir_all(&dir).expect("blobs");
        let path = dir.join(digest.as_str().trim_start_matches("sha256:"));
        std::fs::write(&path, body).expect("write config");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        digest
    }

    /// 一意な一時ディレクトリ（終了時に削除）。
    #[cfg(unix)]
    pub(crate) struct Tmp(std::path::PathBuf);

    #[cfg(unix)]
    impl Tmp {
        pub(crate) fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("fandhe-cli-imgrefs-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("dir");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                    .expect("chmod");
            }
            Self(dir)
        }
        pub(crate) fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    #[cfg(unix)]
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// 在庫に manifest を登録済みのストアを作る。
    #[cfg(unix)]
    fn seeded(root: &std::path::Path, manifests: &[&str]) -> ImageStore {
        let store = ImageStore::open(root).expect("open");
        for m in manifests {
            store
                .lock()
                .expect("lock")
                .register_manifest(
                    Digest::parse(m).expect("digest"),
                    ManifestComposition::new(Digest::parse(CONFIG).expect("config"), vec![])
                        .expect("comp"),
                )
                .expect("register manifest");
        }
        store
    }

    #[cfg(unix)]
    fn cid(s: &str) -> ContainerId {
        ContainerId::new(s).expect("id")
    }

    fn mdigest(s: &str) -> ImageManifestDigest {
        ImageManifestDigest::new(s).expect("manifest")
    }

    /// OCI-7: register の結果（新規・同一 manifest の再登録・別 manifest・在庫外）。
    #[cfg(unix)]
    #[test]
    fn oci7_register_outcomes() {
        let tmp = Tmp::new("register");
        let store = seeded(tmp.path(), &[MANIFEST, OTHER]);
        let refs = StoreImageRefs::new(&store, SCOPE);
        assert_eq!(
            refs.register(&cid("c1"), &mdigest(MANIFEST)).expect("new"),
            ImageRefRegistration::Registered
        );
        assert_eq!(
            refs.register(&cid("c1"), &mdigest(MANIFEST))
                .expect("again"),
            ImageRefRegistration::AlreadyRegistered
        );
        let err = refs
            .register(&cid("c1"), &mdigest(OTHER))
            .expect_err("different manifest");
        assert_eq!(err.code(), ErrorCode::AlreadyExists);
        let missing = "sha256:d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2";
        let err = refs
            .register(&cid("c2"), &mdigest(missing))
            .expect_err("not in inventory");
        assert_eq!(err.code(), ErrorCode::NotFound);
        assert_eq!(err.message(), "image not found");
    }

    /// OCI-7: registration は bind 前が None、bind 後が Some(世代)。
    #[cfg(unix)]
    #[test]
    fn oci7_registration_is_none_until_bound() {
        let tmp = Tmp::new("bind");
        let store = seeded(tmp.path(), &[MANIFEST]);
        let refs = StoreImageRefs::new(&store, SCOPE);
        refs.register(&cid("c1"), &mdigest(MANIFEST))
            .expect("register");
        assert_eq!(refs.registration(&cid("c1")).expect("unbound"), None);
        let g = refs.bind(&cid("c1")).expect("bind");
        assert_eq!(refs.registration(&cid("c1")).expect("bound"), Some(g));
    }

    /// OCI-7: release_if は世代違いで外さず、一致で外す。外して登録し直すと世代は変わる。
    #[cfg(unix)]
    #[test]
    fn oci7_release_if_checks_generation_and_never_reissues() {
        let tmp = Tmp::new("gen");
        let store = seeded(tmp.path(), &[MANIFEST]);
        let refs = StoreImageRefs::new(&store, SCOPE);
        refs.register(&cid("c1"), &mdigest(MANIFEST))
            .expect("register");
        let g1 = refs.bind(&cid("c1")).expect("bind");
        let wrong = ImageRefGeneration::from_raw(g1.as_raw() + 1000);
        assert_eq!(
            refs.release_if(&cid("c1"), wrong).expect("wrong"),
            ImageRefRelease::NotRegistered
        );
        assert_eq!(refs.registration(&cid("c1")).expect("kept"), Some(g1));
        assert_eq!(
            refs.release_if(&cid("c1"), g1).expect("match"),
            ImageRefRelease::Released
        );
        assert_eq!(refs.registration(&cid("c1")).expect("gone"), None);

        refs.register(&cid("c1"), &mdigest(MANIFEST))
            .expect("re-register");
        let g2 = refs.bind(&cid("c1")).expect("bind again");
        assert_ne!(g1, g2);
        assert_eq!(
            refs.release(&cid("c1")).expect("release"),
            ImageRefRelease::Released
        );
        assert_eq!(
            refs.release(&cid("c1")).expect("twice"),
            ImageRefRelease::NotRegistered
        );
    }

    /// OCI-7: 状態ルートが違えば同じコンテナ ID でも参照は別物で、他方の delete は外さない。
    #[cfg(unix)]
    #[test]
    fn oci7_refs_are_scoped_per_state_root() {
        let tmp = Tmp::new("scope");
        let store = seeded(tmp.path(), &[MANIFEST]);
        let a = StoreImageRefs::new(&store, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let b = StoreImageRefs::new(&store, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        a.register(&cid("c1"), &mdigest(MANIFEST)).expect("a");
        let g = a.bind(&cid("c1")).expect("bind");
        assert_eq!(b.registration(&cid("c1")).expect("b none"), None);
        assert_eq!(
            b.release(&cid("c1")).expect("b release"),
            ImageRefRelease::NotRegistered
        );
        assert_eq!(a.registration(&cid("c1")).expect("kept"), Some(g));
    }

    /// OCI-7: 223 バイト以上・255 バイトの長い ID も register / bind / release が通り、別 ID と混ざらない。
    #[cfg(unix)]
    #[test]
    fn oci7_long_ids_round_trip() {
        let tmp = Tmp::new("long");
        let store = seeded(tmp.path(), &[MANIFEST]);
        let refs = StoreImageRefs::new(&store, SCOPE);
        for len in [222usize, 223, 254, 255] {
            let a = cid(&"a".repeat(len));
            let b = cid(&format!("{}b", "a".repeat(len - 1)));
            refs.register(&a, &mdigest(MANIFEST)).expect("register");
            let g = refs.bind(&a).expect("bind");
            assert_eq!(refs.registration(&a).expect("reg"), Some(g));
            assert_eq!(refs.registration(&b).expect("other"), None);
            assert_eq!(
                refs.release(&a).expect("release"),
                ImageRefRelease::Released
            );
        }
        assert!(ref_key(SCOPE, &"a".repeat(255)).len() <= 255);
        assert_ne!(
            ref_key(SCOPE, &"a".repeat(255)),
            ref_key(SCOPE, &"a".repeat(254))
        );
    }

    /// OCI-7: 状態ルートの識別子は決定的で、ルートが違えば変わり、キー全体が ID の上限に収まる。
    #[cfg(unix)]
    #[test]
    fn oci7_state_scope_is_deterministic_and_distinct() {
        use fandhe_container_core::state_store::{FileStateStore, StateRoot};
        let tmp = Tmp::new("scope-distinct");
        let open = |name: &str| {
            FileStateStore::open(StateRoot::from_override(tmp.path().join(name)).expect("root"))
                .expect("open")
        };
        let (a, b) = (open("a"), open("b"));
        assert_eq!(state_scope(&a).expect("a"), state_scope(&a).expect("a"));
        assert_ne!(state_scope(&a).expect("a"), state_scope(&b).expect("b"));
        assert_eq!(state_scope(&a).expect("a").len(), 32);
    }

    /// OCI-7: `//`・末尾 `/`・祖先の symlink のどの表記で開いても scope は同じになる。
    #[cfg(unix)]
    #[test]
    fn oci7_state_scope_is_stable_across_root_spellings() {
        use fandhe_container_core::state_store::{FileStateStore, StateRoot};
        let tmp = Tmp::new("scope-spellings");
        let real = tmp.path().join("real");
        std::fs::create_dir_all(&real).expect("real");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        std::os::unix::fs::symlink(&real, tmp.path().join("link")).expect("symlink");
        let scope = |root: std::path::PathBuf| {
            let store =
                FileStateStore::open(StateRoot::from_override(root).expect("root")).expect("open");
            state_scope(&store).expect("scope")
        };
        let via_link = scope(tmp.path().join("link").join("state"));
        let double_slash = scope(std::path::PathBuf::from(format!(
            "{}//state",
            real.display()
        )));
        let trailing = scope(std::path::PathBuf::from(format!(
            "{}/state/",
            real.display()
        )));
        let dot = scope(std::path::PathBuf::from(format!(
            "{}/./state",
            real.display()
        )));
        assert_eq!(via_link, double_slash);
        assert_eq!(via_link, trailing);
        assert_eq!(via_link, dot);
        assert_eq!(via_link.len(), 32);
    }

    /// OCI-7: `..` を含む表記と最終要素が symlink の表記は、scope ができる前に fail-closed になる。
    #[cfg(unix)]
    #[test]
    fn oci7_state_scope_rejects_parent_dir_and_final_symlink_spellings() {
        use fandhe_container_core::state_store::{FileStateStore, StateRoot};
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = Tmp::new("scope-reject");
        let state = tmp.path().join("real").join("state");
        std::fs::create_dir_all(&state).expect("state");
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let dotdot = tmp
            .path()
            .join("real")
            .join("..")
            .join("real")
            .join("state");
        let err = StateRoot::from_override(dotdot).expect_err("dotdot");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        let final_link = tmp.path().join("finallink");
        std::os::unix::fs::symlink(&state, &final_link).expect("symlink");
        let err = FileStateStore::open(StateRoot::from_override(final_link).expect("root"))
            .expect_err("final symlink");
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
    }

    /// OCI-7: 状態ルートを示せないストアの scope は固定文言の `FAILED_PRECONDITION`。
    #[test]
    fn oci7_state_scope_without_host_root_fails_closed() {
        struct NoRoot;
        impl StateStore for NoRoot {
            fn create(
                &self,
                _: &fandhe_container_core::traits::CreateStateRequest,
            ) -> Result<fandhe_container_core::traits::StateRecord, TraitError> {
                Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
            }
            fn get(
                &self,
                _: &fandhe_container_core::traits::GetStateRequest,
            ) -> Result<fandhe_container_core::traits::StateRecord, TraitError> {
                Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
            }
            fn update(
                &self,
                _: &fandhe_container_core::traits::UpdateStateRequest,
            ) -> Result<fandhe_container_core::traits::StateRecord, TraitError> {
                Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
            }
            fn list(
                &self,
                _: &fandhe_container_core::traits::ListStateRequest,
            ) -> Result<fandhe_container_core::traits::StateList, TraitError> {
                Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
            }
            fn delete(
                &self,
                _: &fandhe_container_core::traits::DeleteStateRequest,
            ) -> Result<fandhe_container_core::traits::DeleteStateResponse, TraitError>
            {
                Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
            }
        }
        let e = state_scope(&NoRoot).expect_err("no root");
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(e.message(), MSG_NO_STATE_ROOT);
    }

    /// OCI-7: create の要求にイメージストア root の記録が足され、既存の label は残り、同じキーは置き換わる。
    #[cfg(unix)]
    #[test]
    fn oci7_attach_image_root_adds_the_recorded_root() {
        let tmp = Tmp::new("attach-root");
        let store = ImageStore::open(tmp.path()).expect("open");
        let base = CreateRequest::new(
            ContainerId::new("c1").expect("id"),
            std::env::temp_dir().join("bundle"),
        )
        .expect("req")
        .with_annotations(
            Annotations::new([
                ("k".to_string(), "v".to_string()),
                (IMAGE_ROOT_ANNOTATION.to_string(), "/stale".to_string()),
            ])
            .expect("ann"),
        );
        let req = attach_image_root(&base, &store).expect("attach");
        assert_eq!(req.annotations().get("k"), Some("v"));
        assert_eq!(
            req.annotations().get(IMAGE_ROOT_ANNOTATION),
            store.root().to_str()
        );
    }

    /// SUP-9・OCI-1・CLI-1: `StopSignal` は番号で記録し、未指定なら何も足さず、不正値は固定文言で拒否する。
    /// 本文が digest と違う config は、既定へ落とさず失敗する。
    #[cfg(unix)]
    #[test]
    fn sup9_oci1_attach_image_stop_signal_records_the_number() {
        let tmp = Tmp::new("attach-signal");
        let store = ImageStore::open(tmp.path()).expect("open");
        let base = CreateRequest::new(
            ContainerId::new("c1").expect("id"),
            std::env::temp_dir().join("bundle"),
        )
        .expect("req")
        .with_annotations(Annotations::new([("k".to_string(), "v".to_string())]).expect("ann"));
        let attach_to = |base: &CreateRequest, name: &str, config: Digest| {
            let manifest = Digest::sha256_of(name.as_bytes());
            store
                .lock()
                .expect("lock")
                .register_manifest(
                    manifest.clone(),
                    fandhe_container_oci::image_management::ManifestComposition::new(
                        config,
                        vec![],
                    )
                    .expect("comp"),
                )
                .expect("register");
            let manifest = ImageManifestDigest::new(manifest.as_str()).expect("digest");
            attach_image_stop_signal(base, &store, &manifest)
        };
        let attach = |name: &str, config: Digest| attach_to(&base, name, config);
        // `create --stop-signal` の記録があれば保つ。
        let explicit = with_annotation(&base, STOP_SIGNAL_ANNOTATION, "10").expect("explicit");
        for (text, want) in [
            (Some("SIGINT"), Some("2")),
            (Some("quit"), Some("3")),
            (Some("37"), Some("37")),
            (Some(""), None),
            (None, None),
        ] {
            let body = text.map_or("{}".to_owned(), |t| {
                format!(r#"{{"config":{{"StopSignal":"{t}"}}}}"#)
            });
            let config = put_config_blob(tmp.path(), &body);
            let req = attach(&format!("m-{text:?}"), config).expect("attach");
            assert_eq!(req.annotations().get(STOP_SIGNAL_ANNOTATION), want);
            assert_eq!(req.annotations().get("k"), Some("v"));
            let config = put_config_blob(tmp.path(), &body);
            let req = attach_to(&explicit, &format!("e-{text:?}"), config).expect("attach");
            assert_eq!(req.annotations().get(STOP_SIGNAL_ANNOTATION), Some("10"));
        }
        for bad in ["SIGNOPE", "0", "65", "32"] {
            let body = format!(r#"{{"config":{{"StopSignal":"{bad}"}}}}"#);
            let config = put_config_blob(tmp.path(), &body);
            let e = attach(&format!("m-{bad}"), config).expect_err("must fail");
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{bad}");
            assert_eq!(e.message(), "image stop signal is invalid");
            let config = put_config_blob(tmp.path(), &body);
            let e = attach_to(&explicit, &format!("e-{bad}"), config).expect_err("must fail");
            assert_eq!(e.message(), "image stop signal is invalid");
        }
        let config = put_config_blob(tmp.path(), r#"{"tampered":0}"#);
        let hex = config.as_str().trim_start_matches("sha256:");
        std::fs::write(tmp.path().join("blobs/sha256").join(hex), "{}").expect("tamper");
        let e = attach("m-tampered", config).expect_err("must fail");
        assert_eq!(e.code(), ErrorCode::Internal);
    }

    /// OCI-1・ERR-1・SUP-9: config の上限超えは、コンテナ参照の上限ではなく config の上限の固定文言で拒否する。
    #[cfg(unix)]
    #[test]
    fn oci1_err1_attach_image_stop_signal_reports_the_config_limit() {
        let tmp = Tmp::new("attach-signal-limit");
        let store = ImageStore::open(tmp.path()).expect("open");
        let over = fandhe_container_oci::config::MAX_CONFIG_BYTES as usize + 1;
        let config = put_config_blob(tmp.path(), &" ".repeat(over));
        store
            .lock()
            .expect("lock")
            .register_manifest(
                Digest::parse(MANIFEST).expect("digest"),
                fandhe_container_oci::image_management::ManifestComposition::new(config, vec![])
                    .expect("comp"),
            )
            .expect("register");
        let req = CreateRequest::new(
            ContainerId::new("c1").expect("id"),
            std::env::temp_dir().join("bundle"),
        )
        .expect("req");
        let manifest = ImageManifestDigest::new(MANIFEST).expect("digest");
        let e = attach_image_stop_signal(&req, &store, &manifest).expect_err("must fail");
        assert_eq!(e.code(), ErrorCode::ResourceExhausted);
        assert_eq!(e.message(), "image config limit exceeded");
    }

    /// OCI-7: root の記録を足すと annotations の合計上限を超える場合は `INVALID_ARGUMENT` で、状態を作る前に失敗する。
    /// 上限ちょうどまでは通る。
    ///
    /// 上限を超える長さの root を実ディレクトリで作ると macOS の PATH_MAX（1024）に当たるため、既存の
    /// annotations で残りの予算を埋めて境界を作る（3 OS で同じ判定を照合する）。
    #[cfg(unix)]
    #[test]
    fn oci7_attach_image_root_rejects_oversized_root() {
        use fandhe_container_core::traits::ANNOTATIONS_MAX_TOTAL_BYTES;
        let tmp = Tmp::new("attach-long");
        let store = ImageStore::open(tmp.path()).expect("open");
        let root_len = store.root().to_str().expect("utf-8").len();
        // 記録 1 件ぶん（キー + root）を足すと合計がちょうど上限になる既存 annotations の値の長さ。
        let fill = ANNOTATIONS_MAX_TOTAL_BYTES - IMAGE_ROOT_ANNOTATION.len() - root_len - "k".len();
        let with_value_len = |len: usize| {
            CreateRequest::new(
                ContainerId::new("c1").expect("id"),
                std::env::temp_dir().join("bundle"),
            )
            .expect("req")
            .with_annotations(Annotations::new([("k".to_string(), "v".repeat(len))]).expect("ann"))
        };
        let req = attach_image_root(&with_value_len(fill), &store).expect("at limit");
        assert_eq!(
            req.annotations().get(IMAGE_ROOT_ANNOTATION),
            store.root().to_str()
        );
        let e = attach_image_root(&with_value_len(fill + 1), &store).expect_err("too large");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
    }

    /// OCI-7・REPAIR-12: 畳んだ参照キーは SHA-256 の具体値と一致する。
    #[test]
    fn oci7_ref_key_sha256_known_vector() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            ref_key(SCOPE, &"a".repeat(255)),
            format!("{SCOPE}-b0f3323e7a3cad8ae6778340cc2a17ae0cb31c818df3767cda7c3dd423725e90")
        );
    }

    /// OCI-7・REPAIR-12: scope は状態ルートのパスの SHA-256 の先頭 32 桁。
    #[cfg(unix)]
    #[test]
    fn oci7_state_scope_is_sha256_prefix() {
        let tmp = Tmp::new("scope-hash");
        let path = tmp.path().join("state");
        let bytes = path.as_os_str().as_encoded_bytes();
        assert_eq!(state_hash(bytes), sha256_hex(bytes)[..32]);
        assert_eq!(state_hash(b"/x/state"), "165fe1065cc95b4bb8e93c5a50ba3276");
    }

    /// OCI-7・REPAIR-12: キーは常に `[A-Za-z0-9._-]` かつ 255 バイト以下。
    #[test]
    fn oci7_ref_key_charset_and_length() {
        for len in [1usize, 222, 223, 254, 255] {
            let id = "a".repeat(len);
            let k = ref_key(SCOPE, &id);
            assert!(k.len() <= 255, "{len}");
            assert!(
                k.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
                "{len}"
            );
            if len <= 222 {
                assert_eq!(k, format!("{SCOPE}.{id}"));
            } else {
                assert!(k.starts_with(&format!("{SCOPE}-")), "{len}");
                let h = &k[SCOPE.len() + 1..];
                assert_eq!(h.len(), 64);
                assert!(h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
                assert_eq!(k.len(), 97);
            }
        }
    }

    /// OCI-7・REPAIR-12: 長い別 ID の release / release_if は他方の確定済み参照を外さない。
    #[cfg(unix)]
    #[test]
    fn oci7_long_id_delete_does_not_release_other() {
        let tmp = Tmp::new("longdel");
        let store = seeded(tmp.path(), &[MANIFEST]);
        let refs = StoreImageRefs::new(&store, SCOPE);
        let base = |n: usize| "a".repeat(n);
        let pairs = [
            (format!("{}x", base(222)), format!("{}y", base(222))),
            (format!("{}x", base(253)), format!("{}y", base(253))),
            (format!("{}x", base(254)), format!("{}y", base(254))),
            (format!("{}xy", base(221)), format!("{}yx", base(221))),
            (base(223), base(224)),
        ];
        for (x, y) in pairs {
            let (a, b) = (cid(&x), cid(&y));
            refs.register(&a, &mdigest(MANIFEST)).expect("reg a");
            let ga = refs.bind(&a).expect("bind a");
            refs.register(&b, &mdigest(MANIFEST)).expect("reg b");
            let gb = refs.bind(&b).expect("bind b");
            assert_eq!(
                refs.release(&b).expect("release b"),
                ImageRefRelease::Released
            );
            assert_eq!(refs.registration(&a).expect("a"), Some(ga));
            assert_eq!(refs.registration(&b).expect("b"), None);
            let _ = gb;
            assert_eq!(
                refs.release(&a).expect("release a"),
                ImageRefRelease::Released
            );
        }
    }

    /// REPAIR-4・OCI-7: エラーの message は固定文言だけで、ID・パスを含まない。
    #[cfg(unix)]
    #[test]
    fn oci7_error_messages_are_fixed_strings() {
        let tmp = Tmp::new("msg");
        let store = seeded(tmp.path(), &[]);
        let refs = StoreImageRefs::new(&store, SCOPE);
        let id = cid("secret-container-id");
        let err = refs
            .register(&id, &mdigest(MANIFEST))
            .expect_err("not found");
        assert_eq!(err.message(), "image not found");
        let root = tmp.path().to_string_lossy().into_owned();
        assert!(!err.message().contains("secret-container-id"));
        assert!(!err.message().contains(&root));
        let err = refs.bind(&id).expect_err("no registration");
        assert!(!err.message().contains("secret-container-id"));
        assert!(!err.message().contains(&root));
    }

    const TAG_MSG: &str = "image must be a sha256 manifest digest or a tag reference";

    fn tag_key(host: &str, repo: &str, tag: &str) -> TagKey {
        TagKey::new(
            fandhe_container_oci::reference::RegistryHost::parse(host).expect("host"),
            fandhe_container_oci::reference::Repository::parse(repo).expect("repo"),
            fandhe_container_oci::reference::Tag::parse(tag).expect("tag"),
        )
    }

    /// OCI-7・CLI-1: digest とタグ参照の判別規則。
    #[test]
    fn oci7_classify_create_image() {
        assert_eq!(
            classify_create_image(MANIFEST).expect("digest"),
            CreateImageRef::Manifest(mdigest(MANIFEST))
        );
        for (input, host, repo, tag) in [
            (
                "alpine:3.19",
                "registry-1.docker.io",
                "library/alpine",
                "3.19",
            ),
            ("alpine", "registry-1.docker.io", "library/alpine", "latest"),
            (
                "registry.example:5000/lib/app:v1",
                "registry.example:5000",
                "lib/app",
                "v1",
            ),
            (
                "docker.io/library/sha256:v1",
                "registry-1.docker.io",
                "library/sha256",
                "v1",
            ),
        ] {
            assert_eq!(
                classify_create_image(input).expect(input),
                CreateImageRef::Tag(tag_key(host, repo, tag)),
                "{input}"
            );
        }
        let upper = format!("sha256:{}", "A".repeat(64));
        let short = &MANIFEST[..MANIFEST.len() - 1];
        let sha512 = format!("sha512:{}", "a".repeat(128));
        let sha384 = format!("sha384:{}", "a".repeat(96));
        let at = format!("alpine@{MANIFEST}");
        let tag_at = format!("app:tag@{MANIFEST}");
        for bad in [
            upper.as_str(),
            short,
            sha512.as_str(),
            sha384.as_str(),
            "",
            at.as_str(),
            tag_at.as_str(),
            "has space:x",
            "UPPER/x:y",
        ] {
            let e = classify_create_image(bad).expect_err(bad);
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{bad}");
            assert!(
                e.message() == TAG_MSG
                    || e.message() == "manifest digest must be sha256:<64 lowercase hex>",
                "{bad}: {}",
                e.message()
            );
            if !bad.is_empty() {
                assert!(!e.message().contains(bad), "{bad}");
            }
        }
    }

    /// OCI-7・CLI-1: 永続化済みのタグを、別に開いたストアから digest へ解決できる。無いタグは NOT_FOUND。
    #[cfg(unix)]
    #[test]
    fn oci7_resolve_tag_from_persisted_inventory() {
        let tmp = Tmp::new("resolve");
        let a = seeded(tmp.path(), &[MANIFEST, OTHER]);
        use fandhe_container_oci::image_management::ImageTagSource;
        a.tag_image(
            &ImageTagSource::Manifest(Digest::parse(MANIFEST).expect("d")),
            tag_key("registry.example", "lib/app", "v1"),
        )
        .expect("tag");
        let b = ImageStore::open(tmp.path()).expect("open b");
        let got = resolve_create_image(
            &b,
            classify_create_image("registry.example/lib/app:v1").expect("c"),
        )
        .expect("resolve");
        assert_eq!(got.as_str(), MANIFEST);
        let e = resolve_create_image(
            &b,
            classify_create_image("registry.example/lib/app:v2").expect("c"),
        )
        .expect_err("nf");
        assert_eq!(e.code(), ErrorCode::NotFound);
        assert_eq!(e.message(), "image tag not found");
        // digest 指定は在庫を引かずそのまま返す。
        let d = resolve_create_image(&b, CreateImageRef::Manifest(mdigest(OTHER))).expect("d");
        assert_eq!(d.as_str(), OTHER);
    }
}

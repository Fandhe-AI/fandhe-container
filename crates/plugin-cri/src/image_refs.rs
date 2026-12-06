//! core の `ContainerImageRefs` を oci の `ImageStore` で満たす plugin-cri 側のアダプタ（OCI-7・CRI-2・PLUG-1。`unix` のみ）。
//!
//! # 役割と呼び出し元
//! [`crate::adapter::CoreLifecycleRuntime`] の `create` が `oci_runtime::create_with_image[_audited]` へ、`delete` が
//! `delete_releasing_image_ref_with_options` へ渡す。core は oci に依存しない（`docs/architecture.md`）ため、plugin-cri が
//! トレイトの 5 メソッドを `ImageStore` の入口へ変換する。世代・確定・世代つき解除の原子性は `ImageStore` の排他の内側にあり、
//! ここでは ID・digest・世代・エラーの変換だけを行う。
//!
//! # 置き場所（暫定。REPAIR-3）
//! CLI 側の対のアダプタ（`fandhe-container-cli` の `commands::image_refs`）と式が同じ 2 つ目の実装である。置き場所のオーナー判断は
//! #2315（`docs/design/image-store-adapter-placement.md`。承認待ち）で未取得で、既存の依存辺だけで足りる案 A を暫定で採った。
//! 別 crate に決まったら `StoreImageRefs` を移して重複をなくす。キーの食い違い（他コンテナの参照を外す・外せない）は、
//! 共有 fixture `crates/core/testdata/image_ref_key_cases.txt` を両 crate の単体試験が照合して抑える。
//!
//! # 参照キーの形式
//! 新形式（SHA-256）のキーだけを書き、旧形式（FNV）と旧 scope の読み戻しは持たない。scope は開いた状態ストアの `host_state_root()` の SHA-256 の先頭 32 桁で、CLI の `state_scope` と同じ規則。
//!
//! # config から manifest への解決
//! 参照テーブルのキーは platform manifest の digest だが、CRI が持つのは image ID（config digest）である。
//! [`resolve_manifest`] が在庫を 1 回だけ排他して引き、`config == image ID` の manifest を digest の昇順で先頭から選ぶ
//! （展開済み rootfs は image ID が鍵なのでどれでも同じ。`RemoveImage` 側は同じ config を持つ全 manifest の参照を見る）。無ければ `NotFound`（fail-closed）。
//!
//! # 残った参照の回収
//! [`reconcile_refs`] は `RemoveImage` が使用中で拒否したときに呼ばれ、状態が無いと確かめた参照だけを外す（CLI の契機 B と同じ。
//! 契機の理由は `docs/design/container-ref-reconcile.md`「CRI 経路の契機」）。

use std::collections::BTreeSet;
use std::path::Path;

use fandhe_container_core::oci_runtime::{
    ContainerImageRefs, ImageManifestDigest, ImageRefGeneration, ImageRefRegistration,
    ImageRefRelease,
};
use fandhe_container_core::traits::{
    Annotations, ContainerId, CreateRequest, ErrorCode, GetStateRequest, StateRecord, StateStore,
    TraitError,
};
use fandhe_container_oci::error::{OciError, OciErrorCode};
use fandhe_container_oci::image_management::{
    ContainerRefGeneration, ContainerRefId, ContainerRefReconciliation, ContainerRefRegistration,
    ContainerRefRelease, ContainerStatePresence, ImageStore,
};
use fandhe_container_oci::reference::Digest;

/// create 時のイメージストア root を状態記録の annotations に残す予約キー（CLI の `IMAGE_ROOT_ANNOTATION` と同値）。
///
/// 値は `ImageStore::root()`。delete は値を信頼せず、設定済みの root を開いて一致を確かめる。
pub(crate) const IMAGE_ROOT_ANNOTATION: &str = "io.fandhe.container.image-root";

/// 参照キーの上限（`ContainerRefId` と同じ 255 バイト）。
const REF_KEY_MAX: usize = 255;

/// 1 回の照合で状態を読む参照の上限（CLI の `MAX_RECONCILE_PROBES` と同じ。ゲート排他を長く握らない。REPAIR-5）。
const MAX_RECONCILE_PROBES: usize = 256;

const MSG_NO_STATE_ROOT: &str = "the state store does not expose a host state root";
const MSG_IMAGE_ROOT_NOT_UTF8: &str = "image store root must be valid UTF-8";
const MSG_IMAGE_NOT_FOUND: &str = "image not found";
const MSG_LOCKED: &str = "image store is locked by another operation";
const MSG_REF_LIMIT: &str = "container reference limit exceeded";

/// `CreateContainer` の image ID（config digest）の検証。形式違反は `InvalidArgument`（値は信頼しない入力）。
pub(crate) fn parse_image_id(value: &str) -> Result<Digest, TraitError> {
    Digest::parse(value).map_err(|_| {
        TraitError::new(
            ErrorCode::InvalidArgument,
            "image id must be sha256:<64 lowercase hex>",
        )
    })
}

/// 状態ルートの識別子（参照キーの接頭辞）。CLI の `state_scope` と同じ規則（モジュール doc）。
pub(crate) fn state_scope(store: &dyn StateStore) -> Result<String, TraitError> {
    let root = store
        .host_state_root()
        .ok_or_else(|| TraitError::new(ErrorCode::FailedPrecondition, MSG_NO_STATE_ROOT))?;
    Ok(state_hash(root.as_os_str().as_encoded_bytes()))
}

/// パスのバイト列から scope の 32 桁 hex を作る。
fn state_hash(bytes: &[u8]) -> String {
    let full = sha256_hex(bytes);
    full.get(..32).map_or_else(|| full.clone(), str::to_owned)
}

/// SHA-256 の小文字 hex 64 桁（oci の `Digest::sha256_of` の `sha256:` を除く）。
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Digest::sha256_of(bytes);
    let s = digest.as_str();
    s.strip_prefix("sha256:").unwrap_or(s).to_owned()
}

/// 状態ルートの `scope` とコンテナ ID から参照キーを作る。通常は `<scope>.<id>`、255 バイトを超えるなら
/// `<scope>-<id の SHA-256 の 64 桁>`（CLI の `ref_key` と同じ。結果は常に `[A-Za-z0-9._-]` かつ 255 バイト以下）。
pub(crate) fn ref_key(scope: &str, id: &str) -> String {
    let plain = format!("{scope}.{id}");
    if plain.len() <= REF_KEY_MAX {
        return plain;
    }
    format!("{scope}-{}", sha256_hex(id.as_bytes()))
}

/// oci の失敗を固定文言の `TraitError` へ写す。`OciError::message` は流さない（パス・digest・コンテナ ID を出さない）。
pub(crate) fn oci_failure(e: &OciError) -> TraitError {
    let (code, message) = match e.code() {
        OciErrorCode::NotFound => (ErrorCode::NotFound, MSG_IMAGE_NOT_FOUND),
        OciErrorCode::Timeout => (ErrorCode::Timeout, MSG_LOCKED),
        OciErrorCode::ResourceExhausted => (ErrorCode::ResourceExhausted, MSG_REF_LIMIT),
        OciErrorCode::InvalidArgument => (ErrorCode::InvalidArgument, "invalid argument"),
        OciErrorCode::AlreadyExists => (ErrorCode::AlreadyExists, "already exists"),
        OciErrorCode::FailedPrecondition => (ErrorCode::FailedPrecondition, "failed precondition"),
        OciErrorCode::PermissionDenied => (ErrorCode::PermissionDenied, "permission denied"),
        OciErrorCode::Unimplemented => {
            (ErrorCode::Unimplemented, "not implemented on this platform")
        }
        OciErrorCode::Unavailable => (ErrorCode::Unavailable, "unavailable"),
        _ => (ErrorCode::Internal, "operation failed"),
    };
    TraitError::new(code, message)
}

/// 在庫から `config == image_id` の manifest を 1 つ選ぶ（モジュール doc「config から manifest への解決」）。
///
/// 排他は 1 回だけ取り、ガードを手放してから返す（create ゲートや状態ストアの操作をまたいで保持しない。REPAIR-5）。
pub(crate) fn resolve_manifest(
    store: &ImageStore,
    image_id: &Digest,
) -> Result<ImageManifestDigest, TraitError> {
    let found: Option<String> = {
        let guard = store.lock().map_err(|e| oci_failure(&e))?;
        // `manifests()` は digest 昇順。先頭が決定的な選択になる。
        guard
            .manifests()
            .find(|(_, c)| c.config() == image_id)
            .map(|(d, _)| d.as_str().to_owned())
    };
    match found {
        Some(d) => ImageManifestDigest::new(&d),
        None => Err(TraitError::new(ErrorCode::NotFound, MSG_IMAGE_NOT_FOUND)),
    }
}

/// `req` の annotations に [`IMAGE_ROOT_ANNOTATION`] を足した要求を返す（同じキーの既存値は置き換える）。
///
/// UTF-8 にできない root と annotations の上限超過は `InvalidArgument` で失敗し、状態は作られない（fail-closed）。
pub(crate) fn attach_image_root(
    req: &CreateRequest,
    store: &ImageStore,
) -> Result<CreateRequest, TraitError> {
    let root = store
        .root()
        .to_str()
        .ok_or_else(|| TraitError::new(ErrorCode::InvalidArgument, MSG_IMAGE_ROOT_NOT_UTF8))?;
    let entries = req
        .annotations()
        .iter()
        .filter(|(k, _)| *k != IMAGE_ROOT_ANNOTATION)
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .chain(std::iter::once((
            IMAGE_ROOT_ANNOTATION.to_owned(),
            root.to_owned(),
        )));
    let annotations = Annotations::new(entries)?;
    Ok(req.clone().with_annotations(annotations))
}

/// 設定済みの在庫 root を開く（検査済み。期限は `timeout`）。失敗は固定文言。
pub(crate) fn open_image_store(
    root: &Path,
    timeout: std::time::Duration,
) -> Result<ImageStore, TraitError> {
    ImageStore::open(root)
        .map(|s| s.with_timeout(timeout))
        .map_err(|e| match e.code() {
            OciErrorCode::NotFound => {
                TraitError::new(ErrorCode::NotFound, "image store root not found")
            }
            OciErrorCode::FailedPrecondition => TraitError::new(
                ErrorCode::FailedPrecondition,
                "image store root is not a directory",
            ),
            _ => oci_failure(&e),
        })
}

/// `ImageStore` を借りて `ContainerImageRefs` を満たすアダプタ。参照キーは状態ルートごとに分ける。
pub(crate) struct StoreImageRefs<'a> {
    store: &'a ImageStore,
    scope: &'a str,
}

impl<'a> StoreImageRefs<'a> {
    /// `scope` は [`state_scope`] の戻り値（`[0-9a-f]` のみ）。
    pub(crate) fn new(store: &'a ImageStore, scope: &'a str) -> Self {
        Self { store, scope }
    }

    fn ref_id(&self, id: &ContainerId) -> Result<ContainerRefId, TraitError> {
        ContainerRefId::new(&ref_key(self.scope, id.as_str())).map_err(|e| oci_failure(&e))
    }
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
        let digest = Digest::parse(manifest.as_str()).map_err(|e| oci_failure(&e))?;
        let r = self
            .store
            .register_container_ref(&id, &digest)
            .map_err(|e| oci_failure(&e))?;
        Ok(match r {
            ContainerRefRegistration::Registered => ImageRefRegistration::Registered,
            _ => ImageRefRegistration::AlreadyRegistered,
        })
    }

    fn release(&self, id: &ContainerId) -> Result<ImageRefRelease, TraitError> {
        let r = self
            .store
            .release_container_ref(&self.ref_id(id)?)
            .map_err(|e| oci_failure(&e))?;
        Ok(release_result(r))
    }

    fn bind(&self, id: &ContainerId) -> Result<ImageRefGeneration, TraitError> {
        let g = self
            .store
            .bind_container_ref(&self.ref_id(id)?)
            .map_err(|e| oci_failure(&e))?;
        Ok(ImageRefGeneration::from_raw(g.as_raw()))
    }

    fn registration(&self, id: &ContainerId) -> Result<Option<ImageRefGeneration>, TraitError> {
        let g = self
            .store
            .container_ref_registration(&self.ref_id(id)?)
            .map_err(|e| oci_failure(&e))?;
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
            .map_err(|e| oci_failure(&e))?;
        Ok(release_result(r))
    }
}

/// `StateStore::get` の結果を probe の 3 値へ写す。`Absent` は `NotFound` だけから作る（OCI-7。CLI の `presence_of` と同じ）。
fn presence_of(result: &Result<StateRecord, TraitError>) -> ContainerStatePresence {
    match result {
        Ok(_) => ContainerStatePresence::Present,
        Err(e) if e.code() == ErrorCode::NotFound => ContainerStatePresence::Absent,
        Err(_) => ContainerStatePresence::Undetermined,
    }
}

/// 参照キーを `scope` のコンテナ ID に戻す。他 scope・畳んだ形・不正は `None`（状態を読まない）。
fn id_of_key(scope: &str, key: &ContainerRefId) -> Option<ContainerId> {
    let rest = key.as_str().strip_prefix(scope)?.strip_prefix('.')?;
    let id = ContainerId::new(rest).ok()?;
    (ref_key(scope, id.as_str()) == key.as_str()).then_some(id)
}

/// `candidates` を状態ストアで照合し、状態が無いと確かめた参照だけを外す（OCI-7・CRI-2・CORE-1）。
///
/// - 前提: `images` の `@lock` を持たずに呼ぶ（ロック順序は ゲート > `@lock` > StateStore）
/// - 外さない: 状態がある・読めない・他の状態ルートの・畳んだ形の・候補外の・上限超過の参照（fail-closed）
/// - 戻り値: scope を求められない・ゲート排他が期限内に取れない・照合が失敗したら `None`（何も外さない）
pub(crate) fn reconcile_refs(
    images: &ImageStore,
    state: &dyn StateStore,
    candidates: &[ContainerRefId],
) -> Option<ContainerRefReconciliation> {
    let scope = state_scope(state).ok()?;
    let quiescence = images.quiesce_container_creates().ok()??;
    let wanted: BTreeSet<&ContainerRefId> = candidates.iter().take(MAX_RECONCILE_PROBES).collect();
    images
        .reconcile_container_refs_quiesced(&quiescence, |key| {
            match id_of_key(&scope, key).filter(|_| wanted.contains(key)) {
                Some(id) => presence_of(&state.get(&GetStateRequest::new(id))),
                None => ContainerStatePresence::Undetermined,
            }
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `@rep:<1 文字>:<回数>` を繰り返しに展開する（共有 fixture の表記。CLI の試験と同じ規則）。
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

    /// OCI-7・CRI-2（#2791）: 参照キーの導出が共有 fixture（CLI の同名の試験と同じ表）の期待値と一致する。
    #[test]
    fn oci7_cri2_2791_ref_key_matches_shared_fixture() {
        let table = include_str!("../../core/testdata/image_ref_key_cases.txt");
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

    /// OCI-7: image ID は小文字 hex 64 桁の sha256 だけを受け、それ以外は固定文言の `InvalidArgument`。
    #[test]
    fn oci7_cri2_2791_image_id_is_validated() {
        let good = format!("sha256:{}", "ab".repeat(32));
        assert!(parse_image_id(&good).is_ok());
        for bad in ["", "sha256:zz", "sha512:abc", "../etc", "sha256:ABCD"] {
            let err = parse_image_id(bad).expect_err(bad);
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{bad}");
            assert_eq!(err.message(), "image id must be sha256:<64 lowercase hex>");
        }
    }

    /// REPAIR-4: oci の失敗は固定文言に写り、元のメッセージ（パス等）を含まない。
    #[test]
    fn oci7_cri2_2791_oci_failure_uses_fixed_messages() {
        let e = OciError::new(
            OciErrorCode::NotFound,
            "manifest sha256:deadbeef not registered",
        );
        let t = oci_failure(&e);
        assert_eq!(
            (t.code(), t.message()),
            (ErrorCode::NotFound, "image not found")
        );
        let e = OciError::new(OciErrorCode::Timeout, "/secret/path");
        let t = oci_failure(&e);
        assert_eq!(
            (t.code(), t.message()),
            (
                ErrorCode::Timeout,
                "image store is locked by another operation"
            )
        );
    }

    /// OCI-7: `Ok` は Present、`NotFound` だけが Absent、それ以外は Undetermined（CLI の `presence_of` と同じ写し）。
    #[test]
    fn oci7_cri2_4650_presence_maps_state_results() {
        let err = |c| Err(TraitError::new(c, "x"));
        assert_eq!(
            presence_of(&err(ErrorCode::NotFound)),
            ContainerStatePresence::Absent
        );
        for c in [
            ErrorCode::Timeout,
            ErrorCode::Internal,
            ErrorCode::PermissionDenied,
        ] {
            assert_eq!(presence_of(&err(c)), ContainerStatePresence::Undetermined);
        }
    }

    /// OCI-7: 他 scope・畳んだ形・区切りの無いキーは ID に戻さない（状態を読まずに残す）。
    #[test]
    fn oci7_cri2_4650_id_of_key_rejects_foreign_and_folded_keys() {
        let scope = "0123456789abcdef0123456789abcdef";
        let k = |s: &str| ContainerRefId::new(s).expect("key");
        assert_eq!(
            id_of_key(scope, &k(&format!("{scope}.c1"))).map(|i| i.as_str().to_owned()),
            Some("c1".to_owned())
        );
        let folded = ref_key(scope, &"a".repeat(240));
        assert!(folded.starts_with(&format!("{scope}-")));
        for bad in [
            "fedcba9876543210fedcba9876543210.c1".to_owned(),
            folded,
            scope.to_owned(),
        ] {
            assert!(id_of_key(scope, &k(&bad)).is_none(), "{bad}");
        }
    }

    /// OCI-7・CRI-2・REPAIR-5: 進行中の create（ゲートの共有）がある間は何も外さず、終わった後は状態の無い参照を外す。
    #[cfg(unix)]
    #[test]
    fn oci7_cri2_4650_reconcile_skips_while_create_in_progress() {
        use fandhe_container_core::state_store::{FileStateStore, StateRoot};
        use fandhe_container_oci::image_management::ManifestComposition;
        use std::os::unix::fs::DirBuilderExt as _;

        let dir = std::env::temp_dir().join(format!("fandhe-cri-refrec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("dir");
        let images_root = dir.join("images");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&images_root)
            .expect("images");
        let state =
            FileStateStore::open(StateRoot::resolve(Some(dir.join("state"))).expect("root"))
                .expect("state");
        let images = ImageStore::open(&images_root)
            .expect("open")
            .with_timeout(std::time::Duration::from_millis(100));
        let manifest = Digest::parse(&format!("sha256:{}", "a0".repeat(32))).expect("manifest");
        let config = Digest::parse(&format!("sha256:{}", "c1".repeat(32))).expect("config");
        images
            .lock()
            .expect("lock")
            .register_manifest(
                manifest.clone(),
                ManifestComposition::new(config, vec![]).expect("comp"),
            )
            .expect("register manifest");
        let scope = state_scope(&state).expect("scope");
        let k = ContainerRefId::new(&ref_key(&scope, "c1")).expect("key");
        images
            .register_container_ref(&k, &manifest)
            .expect("register");
        let unbound = |s: &ImageStore| -> Vec<ContainerRefId> {
            s.lock()
                .expect("lock")
                .unbound_containers()
                .map(|(k, _, _)| k.clone())
                .collect()
        };

        let holder = ImageStore::open(&images_root).expect("holder");
        let pass = holder.enter_container_create().expect("pass");
        assert!(reconcile_refs(&images, &state, std::slice::from_ref(&k)).is_none());
        assert_eq!(unbound(&images), vec![k.clone()]);
        drop(pass);

        let r = reconcile_refs(&images, &state, std::slice::from_ref(&k)).expect("reconcile");
        assert_eq!(r.removed(), &[(k, manifest)]);
        assert!(unbound(&images).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

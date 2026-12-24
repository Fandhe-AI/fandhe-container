//! ローカルイメージ管理の参照テーブル（OCI-7・TASK-183.1・MS-4・#472）。
//!
//! `image rm` / `image prune` の GC が「参照あり」を判定する正の情報源は、このテーブルだけである
//! （`StateStore`〔CRI-7・OCI-5〕は判定に使わない）。参照は次の 3 種類に限る。
//!
//! 1. コンテナ → manifest（`create` で登録し `delete` 後に解除する）
//! 2. タグ → manifest（`image tag` で登録・付け替え、`image rm` の untag で解除する）
//! 3. 進行中の `pull` の一時参照（リース）。blob ごとに `PullId` の集合で持ち、各 `pull` は自分の
//!    `PullId` だけを登録・解放する。集合が空でない限り当該 blob は参照ありとする。
//!
//! `register_manifest` で登録する在庫（manifest と blob 構成）は参照ではない。blob ごとの参照数を
//! 数えるための構成情報であり、無参照の manifest が含むだけの blob は参照なしと判定する。
//!
//! ストア単位の排他（TASK-183.2・OCI-7・#473）は [`ImageStore`] が担う。テーブルはそのガード越しにだけ
//! 変更できる（契約と前提は `store` モジュールの doc）。コンテナ参照（エントリと世代カウンタ）は root 直下の
//! ファイルへ永続化済み（#2341。`container_ref_persist`）で、manifest の在庫・タグ・リースも別ファイル
//! `@image-inventory.json` へ永続化済み（#2380。`inventory_persist`）。どちらも排他取得のたびに読み直す。
//!
//! 未実装（後続 issue の担当。実装済みを装わない。REPAIR-3）:
//! - 在庫・タグ・リースの永続化は #2380 で実装済み（ひとまとまりの操作の入口が排他の中で保存する。ガードから
//!   下位メソッドを直接呼んだ変更は保存されない）。在庫を埋める経路（pull → `ImageStore` の配線）は cri の
//!   `OciImagePuller::pull` に配線済み（#2539）で、本番の `PullImage` へは plugin-cri の ImageService（#2592）から届く。
//!   削除の永続化完了確認と再試行
//!   （削除ジャーナル `gc_journal`。fsync と取得時のロールフォワード）は実装済み（#851）だが、保証するのは
//!   ジャーナルと blob ファイルの unlink の範囲だけ。再起動時の照合 API は `reconcile` で実装済み（#854）。本番 probe と起動時の配線は未実装（#2315）
//! - `image rm` の既定の削除拒否判定は `remove` モジュールで実装済み。`--force` と実削除（untag・`remove_manifest`・非共有 blob の削除。TASK-183.6・#481）も
//!   `remove` で実装済み（削除の永続化と再試行は #851 で実装済み、CLI 配線は未実装）
//! - `image tag` の API は `tag`（#479・TASK-183.4）で実装済み（永続化は #2380。CLI 経路は #2316）
//! - `image prune` 本体は `prune` モジュールで実装済み（#476）。`rm`・`prune` の CLI 配線（#476・#480・#481）。`image ls`/`system df` の集計 API は
//!   `usage`（#478・TASK-183.3）で実装済み（staging の容量・コンテナ容量の受け口・展開後サイズの二段階 API は #2222。CLI 経路は未実装）
//! - pull のリース登録・ステージング書き込み（#474・TASK-183.9）と、公開・失敗時のロールバック
//!   （#475・TASK-183.10）は `pull` で実装済み（cri の `OciImagePuller::pull` から配線済み・#2539。本番の `PullImage` へは #2592 で到達済み）。クラッシュで残った pull の
//!   リース・ステージングの回収 GC は `pull_recovery`（`recover_stale_pulls`。#852・TASK-183.11.2）で
//!   実装済み（起動時の呼び出しの配線は未実装・#2315）
//! - 件数の上限: コンテナ参照は `MAX_CONTAINER_REFS`、manifest は `MAX_IMAGE_MANIFESTS`、タグは
//!   `MAX_TAG_REFS`（#2316）、pull リースの組は `MAX_PULL_LEASES`。いずれも書き込み側で検査し、読み込み側
//!   （永続化ファイル）でも同じ上限で拒否する（#2380）
//!
//! core の `ContainerId` との対応づけ（#853・TASK-183.8.1）: core は oci に依存せず、core 側の
//! `ContainerImageRefs`（`oci_runtime`）を、oci と core の両方に依存するアダプタが
//! [`ImageStore::register_container_ref`] / [`ImageStore::release_container_ref`] で満たす。
//! `ContainerId` → `ContainerRefId` は同じ規則なので `ContainerRefId::new(id.as_str())` で失敗しない。
//! 本番のアダプタと CLI / plugin の配線は未実装（REPAIR-3）。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

mod container_ref_persist;
pub use container_ref_persist::{
    CONTAINER_REFS_FILE_NAME, MAX_CONTAINER_REFS, MAX_CONTAINER_REFS_FILE_BYTES,
};

mod inventory_persist;
pub use inventory_persist::{
    IMAGE_INVENTORY_FILE_NAME, MAX_IMAGE_INVENTORY_FILE_BYTES, MAX_IMAGE_MANIFESTS, MAX_PULL_LEASES,
};

// Windows ホストは設計上 `ImageStore` を開けない（#4333・#2428 案 C。拒否は store.rs の試験が照合）ため unix に限る。
#[cfg(all(test, unix))]
mod inventory_ops_tests;

mod container_ref;
pub use container_ref::{ContainerRefRegistration, ContainerRefRelease};

mod create_gate;
pub use create_gate::{ContainerCreatePass, CreateQuiescence, IMAGE_STORE_CREATE_GATE_FILE_NAME};

mod reconcile;
pub use reconcile::{ContainerRefReconciliation, ContainerStatePresence};

mod gc_journal;
pub use gc_journal::{
    DeletionDurability, GC_JOURNAL_FILE_NAME, MAX_GC_JOURNAL_BYTES, MAX_GC_JOURNAL_ENTRIES,
    MAX_GC_RETRY_ATTEMPTS, PendingDeletionRecovery,
};

mod remove;
pub use remove::{
    ImageInUse, ImageRmAction, ImageRmCandidate, ImageRmDecision, ImageRmKind, ImageRmOptions,
    ImageRmOutcome, ImageRmPlan, ImageRmTarget, StoppedContainers,
};

use crate::error::{OciError, OciErrorCode};
use crate::reference::{Digest, RegistryHost, Repository, Tag};

mod prune;
pub use prune::{ImagePruneOutcome, ImagePrunePlan};

mod usage;

pub use usage::{
    CacheUsage, ContainersUsage, DiskUsage, ExpandedSizePlan, ExpandedUsage, ImageEntry, ImageList,
    ImageUsage, MAX_CACHE_SCAN_ENTRIES, MAX_EXPANDED_SCAN_BYTES, StagingUsage,
};

mod pull;
pub use pull::{
    BlobDirParent, BlobReuse, LeasedBlob, MAX_PUBLISH_TAGS, PULL_LOCK_FILE_NAME,
    PublishedRootfsDir, PublishedRootfsEntry, PublishedRootfsParent, PullAbortOutcome,
    PullPublishOutcome, PullPublishRequest, PullSession, StagedBlobWriter, StagingCleanup,
    UnpackDir,
};

mod pull_recovery;
pub use pull_recovery::{StalePullDir, StalePullRecovery, UnpackRemoval};

mod rootfs_record;
pub use rootfs_record::{
    MAX_RECORD_BYTES, RECORD_FILE, ROOTFS_SUBDIR, RecordMatch, RecordSettings, RootfsRecordError,
    UnpackRecord, check_unpack_record, expected_root_owner_for, inspect_published_entry,
    read_entry_record_body, verify_private_meta, write_unpack_record,
};

mod rootfs_reclaim;
pub use rootfs_reclaim::{IMAGE_STORE_RECLAIM_LOCK_FILE_NAME, ReclaimEntry, RootfsReclaim};

mod rootfs_unpack;
pub use rootfs_unpack::{ExtractStep, RootfsUnpackRequest, RootfsUnpackSteps};

mod tag;
pub use tag::{ImageTagChange, ImageTagOutcome, ImageTagSource, MAX_TAG_REFS};

mod layers;
pub use layers::{StoredImageLayer, StoredImageLayers};

mod root_handle;
#[cfg(test)]
mod root_swap_tests;
mod store;
#[cfg(test)]
mod xdev_tests;
pub use store::{
    IMAGE_STORE_LOCK_FILE_NAME, IMAGE_STORE_LOCK_TIMEOUT, ImageStore, ImageStoreGuard,
};

/// イメージストア root 配下の blob 置き場の相対パス要素（`<root>/blobs/sha256`）。
///
/// oci の fd 起点の検査（`root_handle`）・在庫走査（`usage`）・pull と、cri のキャッシュ配置が
/// 共有する配置の契約。直書きを散らさないための単一定義（OCI-7・REPAIR-1・#2223）。
pub const IMAGE_STORE_BLOB_DIR: [&str; 2] = ["blobs", "sha256"];

/// OCI-7・REPAIR-1（#2223）: 配置の契約値を具体値で固定する（cri のキャッシュ配置も同じ値に従う）。
#[cfg(test)]
#[test]
fn oci7_repair1_image_store_blob_dir_is_blobs_sha256() {
    assert_eq!(IMAGE_STORE_BLOB_DIR, ["blobs", "sha256"]);
}

/// `ContainerRefId` の最大バイト数（core の `ContainerId` と同じ）。
pub const CONTAINER_REF_ID_MAX_BYTES: usize = 255;
/// `PullId` の最大バイト数。
pub const PULL_ID_MAX_BYTES: usize = 128;
/// manifest 構成の layers 件数の上限（`manifest::MAX_LAYERS` と同じ）。
pub const MAX_COMPOSITION_LAYERS: usize = crate::manifest::MAX_LAYERS;

fn err(code: OciErrorCode, msg: impl Into<String>) -> OciError {
    OciError::new(code, msg)
}

/// レイヤー `mediaType` 1 件の検証（長さの上限 → 展開が受理する閉じた集合）。永続化の読み込みも同じ関数を使う。
pub(crate) fn check_layer_media_type(media_type: &str) -> Result<(), OciError> {
    if media_type.len() > MAX_LAYER_MEDIA_TYPE_BYTES {
        return Err(err(
            OciErrorCode::InvalidArgument,
            "layer media type is too long",
        ));
    }
    crate::layer::LayerMediaType::parse(media_type).map(|_| ())
}

/// 識別子の共通検証（空・`.`・`..`・文字種・長さ）。永続化時にパス要素になっても安全な形に限る。
fn validate_id(kind: &str, s: &str, max: usize) -> Result<(), OciError> {
    if s.is_empty() || s == "." || s == ".." {
        return Err(err(
            OciErrorCode::InvalidArgument,
            format!("invalid {kind}"),
        ));
    }
    if s.len() > max {
        return Err(err(
            OciErrorCode::InvalidArgument,
            format!("{kind} too long"),
        ));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(err(
            OciErrorCode::InvalidArgument,
            format!("{kind} contains invalid characters"),
        ));
    }
    Ok(())
}

/// コンテナ参照の識別子（検証済み）。core の `ContainerId` と同じ規則。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ContainerRefId(String);

impl ContainerRefId {
    /// 識別子を検証して作る（`[A-Za-z0-9._-]`・255 バイト以下・`.`/`..` 不可）。
    pub fn new(s: &str) -> Result<Self, OciError> {
        validate_id("container id", s, CONTAINER_REF_ID_MAX_BYTES)?;
        Ok(Self(s.to_string()))
    }

    /// 検証済みの文字列を返す。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ContainerRefId {
    type Err = OciError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl fmt::Display for ContainerRefId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// 進行中の `pull` の識別子（検証済みの不透明値）。新規の生成は `PullId::generate`
/// （`<pid>-<UNIX 時刻ナノ秒>-<連番>`。#474）。クラッシュ後の回収は PID ではなくステージングのロックファイルで判定する（#852）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PullId(String);

impl PullId {
    /// 識別子を検証して作る（`[A-Za-z0-9._-]`・128 バイト以下・`.`/`..` 不可）。
    pub fn new(s: &str) -> Result<Self, OciError> {
        validate_id("pull id", s, PULL_ID_MAX_BYTES)?;
        Ok(Self(s.to_string()))
    }

    /// 検証済みの文字列を返す。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for PullId {
    type Err = OciError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl fmt::Display for PullId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// タグの一意キー（レジストリ・repository・タグの組）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TagKey {
    /// レジストリのホスト。
    pub host: RegistryHost,
    /// repository 名。
    pub repository: Repository,
    /// タグ。
    pub tag: Tag,
}

impl TagKey {
    /// 3 要素から作る。
    pub fn new(host: RegistryHost, repository: Repository, tag: Tag) -> Self {
        Self {
            host,
            repository,
            tag,
        }
    }
}

impl fmt::Display for TagKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}:{}", self.host, self.repository, self.tag)
    }
}

/// レイヤーの `mediaType` 文字列の最大バイト数（外部入力を検索する前の長さの上限。受理表の最長より十分大きい）。
pub const MAX_LAYER_MEDIA_TYPE_BYTES: usize = 255;

/// manifest が使う blob の構成（config と layers）。
///
/// `layer_media_types` は layers と同じ並びの descriptor `mediaType`（任意）。`None` は「未記録」で、v1 の在庫ファイルと
/// 記録しない旧経路の登録がこれになる。本番のレイヤー展開（`ImageStore::image_layers`）は `Some` のときだけ受ける
/// （OCI-7・OCI-1・#2377）。GC の参照計算（`blobs`・`contains`）には使わない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestComposition {
    config: Digest,
    layers: Vec<Digest>,
    layer_media_types: Option<Vec<String>>,
}

/// 同じ manifest の再登録で、既存の構成と新しい構成をどう扱うか（`ManifestComposition::reconcile_with`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CompositionMerge {
    /// 既存のままでよい（変更なし）。
    Keep,
    /// 既存の未記録の mediaType を新しい構成で埋める。
    Upgrade(ManifestComposition),
}

impl ManifestComposition {
    /// 構成を作る（mediaType は未記録）。layers が `MAX_COMPOSITION_LAYERS` を超えると `ResourceExhausted`。
    pub fn new(config: Digest, layers: Vec<Digest>) -> Result<Self, OciError> {
        if layers.len() > MAX_COMPOSITION_LAYERS {
            return Err(err(
                OciErrorCode::ResourceExhausted,
                "too many layers in composition",
            ));
        }
        Ok(Self {
            config,
            layers,
            layer_media_types: None,
        })
    }

    /// layers と同じ並びの `mediaType` を記録する。件数が layers と違う・長すぎる・展開が受理する閉じた集合
    /// （`layer::LAYER_MEDIA_TYPES`）に無いものは拒否する（外部入力。在庫に入れる時点で fail-closed にする）。
    pub fn with_layer_media_types(mut self, media_types: Vec<String>) -> Result<Self, OciError> {
        if media_types.len() != self.layers.len() {
            return Err(err(
                OciErrorCode::InvalidArgument,
                "layer media type count does not match the layers",
            ));
        }
        for m in &media_types {
            check_layer_media_type(m)?;
        }
        self.layer_media_types = Some(media_types);
        Ok(self)
    }

    /// layers と同じ並びの `mediaType`。未記録なら `None`。
    pub fn layer_media_types(&self) -> Option<&[String]> {
        self.layer_media_types.as_deref()
    }

    /// 既存の構成 `self` と再登録の構成 `incoming` の突き合わせ。config・layers が違う、または両方が記録済みで
    /// mediaType が違うなら `AlreadyExists`。既存が未記録で新規が記録済みなら埋める（再 pull による v1 在庫の解消）。
    /// 新規が未記録なら既存を保つ（記録を落とさない）。
    pub(crate) fn reconcile_with(&self, incoming: &Self) -> Result<CompositionMerge, OciError> {
        let conflict = || {
            err(
                OciErrorCode::AlreadyExists,
                "manifest is already registered with a different composition",
            )
        };
        if self.config != incoming.config || self.layers != incoming.layers {
            return Err(conflict());
        }
        match (&self.layer_media_types, &incoming.layer_media_types) {
            (Some(a), Some(b)) if a != b => Err(conflict()),
            (None, Some(_)) => Ok(CompositionMerge::Upgrade(incoming.clone())),
            _ => Ok(CompositionMerge::Keep),
        }
    }

    /// config blob の digest。
    pub fn config(&self) -> &Digest {
        &self.config
    }

    /// layer blob の digest（manifest の並び）。
    pub fn layers(&self) -> &[Digest] {
        &self.layers
    }

    /// config と layers を重複除去して列挙する（digest の昇順）。
    pub fn blobs(&self) -> BTreeSet<&Digest> {
        let mut set: BTreeSet<&Digest> = self.layers.iter().collect();
        set.insert(&self.config);
        set
    }

    fn contains(&self, blob: &Digest) -> bool {
        &self.config == blob || self.layers.iter().any(|l| l == blob)
    }
}

/// manifest に対する参照の一覧。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManifestReferences {
    /// この manifest を参照するコンテナ（昇順）。
    pub containers: Vec<ContainerRefId>,
    /// この manifest を指すタグ（昇順）。
    pub tags: Vec<TagKey>,
}

impl ManifestReferences {
    /// 参照の総数。
    pub fn count(&self) -> usize {
        self.containers.len() + self.tags.len()
    }

    /// 1 件でも参照があるか。
    pub fn is_referenced(&self) -> bool {
        self.count() > 0
    }
}

/// blob に対する参照の一覧。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BlobReferences {
    /// 構成にこの blob を含む全 manifest（昇順。無参照のものも含む）。
    pub referencing_manifests: Vec<Digest>,
    /// そのうちコンテナまたはタグの参照を 1 件以上持つ manifest の数。
    pub referenced_via_manifests: usize,
    /// この blob を保護している pull リース（昇順）。
    pub leases: Vec<PullId>,
}

impl BlobReferences {
    /// 参照ありか（参照を持つ manifest 経由、またはリースが残っている）。
    pub fn is_referenced(&self) -> bool {
        self.referenced_via_manifests > 0 || !self.leases.is_empty()
    }
}

/// `acquire_lease` の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseAcquired {
    /// 新規に登録されたか（既に同じ pull ID が登録済みなら false）。
    pub newly_added: bool,
}

/// コンテナ参照の登録世代（不透明な単調増加の識別子。OCI-7・TASK-183.8 追補・#2315）。
///
/// 同じ ID の参照が外されて登録し直されると別の（より大きい）値になり、過去の値を再発行しない。
/// core の `ContainerImageRefs` を満たすアダプタが `ImageRefGeneration::from_raw` へ写す。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContainerRefGeneration(u64);

impl ContainerRefGeneration {
    /// アダプタが core の世代型へ写すための採番値。
    pub fn as_raw(&self) -> u64 {
        self.0
    }

    /// 採番値から作る（アダプタが core の世代を oci の世代へ戻す用）。
    pub fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
}

/// コンテナ参照 1 件分（manifest・登録世代・状態作成まで済んだ確定か）。
///
/// 未確定（`bound == false`）は、登録しただけで状態作成の前（または状態作成の曖昧な失敗）で止まった
/// create の参照。GC の参照数には確定・未確定とも数える（余分に残す方向にだけ誤る。OCI-7）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct ContainerRefEntry {
    manifest: Digest,
    generation: ContainerRefGeneration,
    bound: bool,
}

/// 参照テーブル本体。単体では排他を持たない。ストアとしては [`ImageStore::lock`] のガード越しに使う。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReferenceTable {
    manifests: BTreeMap<Digest, ManifestComposition>,
    container_refs: BTreeMap<ContainerRefId, ContainerRefEntry>,
    /// 次に発行するコンテナ参照の登録世代（1 始まり。再発行しない。溢れたら登録を拒否する）。
    next_container_generation: u64,
    tag_refs: BTreeMap<TagKey, Digest>,
    pull_leases: BTreeMap<Digest, BTreeSet<PullId>>,
    /// 排他区間の中で、未完了の削除ジャーナルをディスクで検査するための root（OCI-7）。
    /// `ImageStore::lock` が区間ごとに設定する。単体のテーブルでは `None`（検査しない）。
    journal_root: JournalRoot,
}

/// `ReferenceTable` に載せる検査用の root。等価比較には影響しない（テーブルの内容ではないため）。
///
/// 複製しても root は引き継がない（常に未設定）。排他区間のガードを drop した後に `(*guard).clone()` で
/// 取り出した単体テーブルが、排他取得も在庫の読み直しもなしに rm・prune・復旧の永続化操作へ届く経路を
/// 閉じるため（OCI-7・SEC-1・#2701）。
#[derive(Debug, Default)]
pub(crate) struct JournalRoot(Option<std::sync::Arc<root_handle::RootHandle>>);

impl JournalRoot {
    /// 同じ root のハンドルを共有する複製。読み取り専用の計画（`ExpandedSizePlan`）が検査済み root を持ち
    /// 回るための明示的な経路で、`ReferenceTable` の複製には使わない。
    pub(crate) fn share(&self) -> Self {
        Self(self.0.clone())
    }
}

impl Clone for JournalRoot {
    fn clone(&self) -> Self {
        Self(None)
    }
}

impl PartialEq for JournalRoot {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for JournalRoot {}

impl ReferenceTable {
    /// 空のテーブルを作る。
    pub fn new() -> Self {
        Self::default()
    }

    /// 登録済み manifest と blob 構成を digest 昇順で返す（`image ls` / `system df` の読み取り口）。
    pub fn manifests(&self) -> impl Iterator<Item = (&Digest, &ManifestComposition)> {
        self.manifests.iter()
    }

    /// 登録済み manifest の構成（無ければ `None`）。
    pub fn composition(&self, digest: &Digest) -> Option<&ManifestComposition> {
        self.manifests.get(digest)
    }

    /// 登録済みタグと指す manifest を `TagKey` 昇順で返す（`image ls` の読み取り口）。
    pub fn tags(&self) -> impl Iterator<Item = (&TagKey, &Digest)> {
        self.tag_refs.iter()
    }

    /// manifest の在庫と blob 構成を登録する。同一構成なら冪等、異なる構成は `AlreadyExists`。
    pub fn register_manifest(
        &mut self,
        digest: Digest,
        composition: ManifestComposition,
    ) -> Result<(), OciError> {
        self.ensure_no_pending_deletion()?;
        match self.manifests.get(&digest) {
            Some(existing) => match existing.reconcile_with(&composition).map_err(|_| {
                err(
                    OciErrorCode::AlreadyExists,
                    format!("manifest {digest} already registered with a different composition"),
                )
            })? {
                CompositionMerge::Keep => Ok(()),
                CompositionMerge::Upgrade(upgraded) => {
                    self.manifests.insert(digest, upgraded);
                    Ok(())
                }
            },
            None => {
                // 永続化できる件数を超える新規登録は拒否する（保存できない状態を作らない。#2380）。
                if self.manifests.len() >= MAX_IMAGE_MANIFESTS {
                    return Err(err(
                        OciErrorCode::ResourceExhausted,
                        "too many image manifests",
                    ));
                }
                self.manifests.insert(digest, composition);
                Ok(())
            }
        }
    }

    /// 在庫から manifest を外し、構成を返す。参照が残る場合は `FailedPrecondition`、無ければ `NotFound`。
    pub fn remove_manifest(&mut self, digest: &Digest) -> Result<ManifestComposition, OciError> {
        self.ensure_no_pending_deletion()?;
        self.remove_manifest_unchecked(digest)
    }

    /// 未完了のテーブル操作の検査なしの除去。rm / prune が自分のジャーナルを書いた後の実行専用。
    pub(super) fn remove_manifest_unchecked(
        &mut self,
        digest: &Digest,
    ) -> Result<ManifestComposition, OciError> {
        if !self.manifests.contains_key(digest) {
            return Err(err(
                OciErrorCode::NotFound,
                format!("manifest {digest} not found"),
            ));
        }
        let refs = self.manifest_references(digest);
        if refs.is_referenced() {
            return Err(err(
                OciErrorCode::FailedPrecondition,
                format!("manifest {digest} still has {} reference(s)", refs.count()),
            ));
        }
        self.manifests
            .remove(digest)
            .ok_or_else(|| err(OciErrorCode::Internal, "manifest vanished during removal"))
    }

    /// コンテナ → manifest の参照を登録する。manifest が在庫に無ければ `NotFound`。
    /// 同 id が別 manifest を指していれば `AlreadyExists`、同じなら冪等。
    pub fn register_container(
        &mut self,
        id: ContainerRefId,
        manifest: &Digest,
    ) -> Result<(), OciError> {
        self.ensure_no_pending_deletion()?;
        self.require_manifest(manifest)?;
        match self.container_refs.get(&id) {
            Some(cur) if &cur.manifest == manifest => Ok(()),
            Some(cur) => Err(err(
                OciErrorCode::AlreadyExists,
                format!("container {id} already references {}", cur.manifest),
            )),
            None => {
                // 世代は溢れても巻き戻して再発行しない（fail-closed。登録も増やさない）。
                let generation = self.next_container_generation.max(1);
                let next = generation.checked_add(1).ok_or_else(|| {
                    err(
                        OciErrorCode::Internal,
                        "container reference generation exhausted",
                    )
                })?;
                self.next_container_generation = next;
                self.container_refs.insert(
                    id,
                    ContainerRefEntry {
                        manifest: manifest.clone(),
                        generation: ContainerRefGeneration(generation),
                        bound: false,
                    },
                );
                Ok(())
            }
        }
    }

    /// コンテナの参照を解除し、参照していた manifest を返す。無ければ `NotFound`。
    pub fn unregister_container(&mut self, id: &ContainerRefId) -> Result<Digest, OciError> {
        self.ensure_no_pending_deletion()?;
        self.container_refs
            .remove(id)
            .map(|e| e.manifest)
            .ok_or_else(|| err(OciErrorCode::NotFound, format!("container {id} not found")))
    }

    /// 未確定（状態作成まで済んでいない）のコンテナ参照を ID 昇順で返す
    /// （`(id, 登録世代, manifest)`。#854 の起動時照合と試験の読み取り口）。
    pub fn unbound_containers(
        &self,
    ) -> impl Iterator<Item = (&ContainerRefId, ContainerRefGeneration, &Digest)> {
        self.container_refs
            .iter()
            .filter(|(_, e)| !e.bound)
            .map(|(id, e)| (id, e.generation, &e.manifest))
    }

    /// タグ → manifest を登録する（既存タグは付け替え）。直前の付け先を返す。manifest 不在は `NotFound`。
    ///
    /// 新規キーでタグ件数が [`MAX_TAG_REFS`] に達していれば `ResourceExhausted`（テーブルは変えない）。
    /// 既存キーの付け替え・再付与は上限に達していても通す。
    pub fn register_tag(
        &mut self,
        key: TagKey,
        manifest: &Digest,
    ) -> Result<Option<Digest>, OciError> {
        self.ensure_no_pending_deletion()?;
        self.require_manifest(manifest)?;
        self.ensure_tag_capacity([&key])?;
        Ok(self.tag_refs.insert(key, manifest.clone()))
    }

    /// タグを解除し、外した manifest を返す。無ければ `NotFound`。
    pub fn unregister_tag(&mut self, key: &TagKey) -> Result<Digest, OciError> {
        self.ensure_no_pending_deletion()?;
        self.unregister_tag_unchecked(key)
    }

    /// 未完了のテーブル操作の検査なしの解除。rm が自分のジャーナルを書いた後の実行専用。
    pub(super) fn unregister_tag_unchecked(&mut self, key: &TagKey) -> Result<Digest, OciError> {
        self.tag_refs
            .remove(key)
            .ok_or_else(|| err(OciErrorCode::NotFound, format!("tag {key} not found")))
    }

    /// blob に pull リースを登録する。同じ pull ID の重複は冪等。
    ///
    /// 削除ジャーナルがディスクに残っている間は `FailedPrecondition`（参照の追加を禁じる。OCI-7）。
    pub fn acquire_lease(&mut self, blob: Digest, pull: PullId) -> Result<LeaseAcquired, OciError> {
        self.ensure_no_pending_deletion()?;
        // 永続化できる組の総数を超える新規リースは拒否する（既存の組の再取得は通す。#2380）。
        let exists = self
            .pull_leases
            .get(&blob)
            .is_some_and(|set| set.contains(&pull));
        if !exists && self.lease_pair_count() >= MAX_PULL_LEASES {
            return Err(err(OciErrorCode::ResourceExhausted, "too many pull leases"));
        }
        let newly_added = self.pull_leases.entry(blob).or_default().insert(pull);
        Ok(LeaseAcquired { newly_added })
    }

    /// 指定の pull ID のリースだけを解放する。登録が無ければ `NotFound`（他の pull ID には触れない）。
    pub fn release_lease(&mut self, blob: &Digest, pull: &PullId) -> Result<(), OciError> {
        let Some(set) = self.pull_leases.get_mut(blob) else {
            return Err(err(OciErrorCode::NotFound, format!("no lease on {blob}")));
        };
        if !set.remove(pull) {
            return Err(err(
                OciErrorCode::NotFound,
                format!("pull {pull} holds no lease on {blob}"),
            ));
        }
        if set.is_empty() {
            self.pull_leases.remove(blob);
        }
        Ok(())
    }

    /// pull ID のリースを全 blob から解放し、解放した blob を返す（pull の失敗・中断時用）。
    pub fn release_all_leases(&mut self, pull: &PullId) -> Vec<Digest> {
        let mut released = Vec::new();
        self.pull_leases.retain(|blob, set| {
            if set.remove(pull) {
                released.push(blob.clone());
            }
            !set.is_empty()
        });
        released
    }

    /// manifest への参照を数える。
    pub fn manifest_references(&self, digest: &Digest) -> ManifestReferences {
        ManifestReferences {
            containers: self
                .container_refs
                .iter()
                .filter(|(_, e)| &e.manifest == digest)
                .map(|(id, _)| id.clone())
                .collect(),
            tags: self
                .tag_refs
                .iter()
                .filter(|(_, d)| *d == digest)
                .map(|(k, _)| k.clone())
                .collect(),
        }
    }

    /// blob への参照を数える。
    pub fn blob_references(&self, blob: &Digest) -> BlobReferences {
        let referencing_manifests: Vec<Digest> = self
            .manifests
            .iter()
            .filter(|(_, c)| c.contains(blob))
            .map(|(d, _)| d.clone())
            .collect();
        let referenced_via_manifests = referencing_manifests
            .iter()
            .filter(|d| self.manifest_references(d).is_referenced())
            .count();
        let leases = self
            .pull_leases
            .get(blob)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        BlobReferences {
            referencing_manifests,
            referenced_via_manifests,
            leases,
        }
    }

    fn require_manifest(&self, digest: &Digest) -> Result<(), OciError> {
        if self.manifests.contains_key(digest) {
            Ok(())
        } else {
            Err(err(
                OciErrorCode::NotFound,
                format!("manifest {digest} not registered"),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(n: u8) -> Digest {
        Digest::parse(&format!("sha256:{}", format!("{n:02x}").repeat(32))).unwrap()
    }
    fn cid(s: &str) -> ContainerRefId {
        ContainerRefId::new(s).unwrap()
    }
    fn pid(s: &str) -> PullId {
        PullId::new(s).unwrap()
    }
    fn tk(t: &str) -> TagKey {
        TagKey::new(
            RegistryHost::parse("registry.example").unwrap(),
            Repository::parse("lib/app").unwrap(),
            Tag::parse(t).unwrap(),
        )
    }
    fn code(e: OciError) -> OciErrorCode {
        e.code()
    }

    // manifest A=0xa0 (config 0xc1, layers L=0x10, La=0x11), B=0xb0 (config 0xc2, layers L, Lb=0x12)
    fn fixture() -> ReferenceTable {
        let mut t = ReferenceTable::new();
        t.register_manifest(
            d(0xa0),
            ManifestComposition::new(d(0xc1), vec![d(0x10), d(0x11)]).unwrap(),
        )
        .unwrap();
        t.register_manifest(
            d(0xb0),
            ManifestComposition::new(d(0xc2), vec![d(0x10), d(0x12)]).unwrap(),
        )
        .unwrap();
        t
    }

    /// OCI-7: manifest ごとのコンテナ・タグ参照が数えられる。
    #[test]
    fn oci7_counts_container_and_tag_refs_per_manifest() {
        let mut t = fixture();
        t.register_container(cid("c1"), &d(0xa0)).unwrap();
        t.register_container(cid("c2"), &d(0xa0)).unwrap();
        t.register_tag(tk("t1"), &d(0xa0)).unwrap();
        t.register_tag(tk("t2"), &d(0xb0)).unwrap();
        let a = t.manifest_references(&d(0xa0));
        assert_eq!(a.containers, vec![cid("c1"), cid("c2")]);
        assert_eq!(a.tags, vec![tk("t1")]);
        assert_eq!(a.count(), 3);
        let b = t.manifest_references(&d(0xb0));
        assert_eq!(b.containers, vec![]);
        assert_eq!(b.tags, vec![tk("t2")]);
    }

    /// OCI-7: 共有 blob の参照数が manifest 経由で数えられる。
    #[test]
    fn oci7_counts_shared_blob_refs() {
        let mut t = fixture();
        t.register_container(cid("c1"), &d(0xa0)).unwrap();
        t.register_tag(tk("t2"), &d(0xb0)).unwrap();
        let l = t.blob_references(&d(0x10));
        assert_eq!(l.referencing_manifests, vec![d(0xa0), d(0xb0)]);
        assert_eq!(l.referenced_via_manifests, 2);
        assert_eq!(t.blob_references(&d(0x11)).referenced_via_manifests, 1);
        assert_eq!(t.blob_references(&d(0x12)).referenced_via_manifests, 1);
    }

    /// OCI-7: コンテナ解除で参照数が減り、戻り値が manifest。
    #[test]
    fn oci7_unregister_container_decrements_count() {
        let mut t = fixture();
        t.register_container(cid("c1"), &d(0xa0)).unwrap();
        t.register_container(cid("c2"), &d(0xa0)).unwrap();
        assert_eq!(t.unregister_container(&cid("c1")).unwrap(), d(0xa0));
        assert_eq!(t.manifest_references(&d(0xa0)).containers, vec![cid("c2")]);
    }

    /// OCI-7: 全参照を外すと専有 blob は参照なし、共有 blob は他 manifest 経由で残る。
    #[test]
    fn oci7_shared_blob_kept_while_other_manifest_tagged() {
        let mut t = fixture();
        t.register_container(cid("c1"), &d(0xa0)).unwrap();
        t.register_tag(tk("t1"), &d(0xa0)).unwrap();
        t.register_tag(tk("t2"), &d(0xb0)).unwrap();
        t.unregister_container(&cid("c1")).unwrap();
        t.unregister_tag(&tk("t1")).unwrap();
        assert!(!t.manifest_references(&d(0xa0)).is_referenced());
        assert!(!t.blob_references(&d(0x11)).is_referenced());
        let l = t.blob_references(&d(0x10));
        assert_eq!(l.referenced_via_manifests, 1);
        assert!(l.is_referenced());
    }

    /// OCI-7: タグの付け替えで参照が移る。
    #[test]
    fn oci7_retag_moves_reference() {
        let mut t = fixture();
        assert_eq!(t.register_tag(tk("t1"), &d(0xa0)).unwrap(), None);
        t.register_tag(tk("t2"), &d(0xb0)).unwrap();
        assert_eq!(t.register_tag(tk("t1"), &d(0xb0)).unwrap(), Some(d(0xa0)));
        assert_eq!(t.manifest_references(&d(0xa0)).tags, vec![]);
        assert_eq!(
            t.manifest_references(&d(0xb0)).tags,
            vec![tk("t1"), tk("t2")]
        );
    }

    /// OCI-7: pull ID ごとのリースは独立に解放できる。
    #[test]
    fn oci7_pull_leases_are_released_independently() {
        let mut t = ReferenceTable::new();
        let x = d(0x01);
        assert!(t.acquire_lease(x.clone(), pid("p1")).unwrap().newly_added);
        assert!(t.acquire_lease(x.clone(), pid("p2")).unwrap().newly_added);
        assert!(!t.acquire_lease(x.clone(), pid("p2")).unwrap().newly_added);
        assert_eq!(t.blob_references(&x).leases, vec![pid("p1"), pid("p2")]);
        t.release_lease(&x, &pid("p1")).unwrap();
        let r = t.blob_references(&x);
        assert_eq!(r.leases, vec![pid("p2")]);
        assert!(r.is_referenced());
        assert_eq!(
            code(t.release_lease(&x, &pid("p1")).unwrap_err()),
            OciErrorCode::NotFound
        );
        assert_eq!(t.blob_references(&x).leases, vec![pid("p2")]);
        t.release_lease(&x, &pid("p2")).unwrap();
        let r = t.blob_references(&x);
        assert_eq!(r.leases, vec![]);
        assert!(!r.is_referenced());
    }

    /// OCI-7: release_all_leases は自分の pull ID だけに作用する。
    #[test]
    fn oci7_release_all_leases_only_affects_own_pull_id() {
        let mut t = ReferenceTable::new();
        let (x, y) = (d(0x01), d(0x02));
        t.acquire_lease(x.clone(), pid("p1")).unwrap();
        t.acquire_lease(y.clone(), pid("p1")).unwrap();
        t.acquire_lease(y.clone(), pid("p2")).unwrap();
        assert_eq!(t.release_all_leases(&pid("p1")), vec![x.clone(), y.clone()]);
        assert_eq!(t.blob_references(&x).leases, vec![]);
        assert_eq!(t.blob_references(&y).leases, vec![pid("p2")]);
    }

    /// OCI-7: 在庫に無い blob でもリースがあれば参照あり。
    #[test]
    fn oci7_lease_only_blob_is_referenced_without_manifest() {
        let mut t = ReferenceTable::new();
        t.acquire_lease(d(0x77), pid("p1")).unwrap();
        let r = t.blob_references(&d(0x77));
        assert_eq!(r.referencing_manifests, vec![]);
        assert!(r.is_referenced());
    }

    /// OCI-7: 未登録 manifest への参照登録は NotFound で、テーブルは変化しない。
    #[test]
    fn oci7_register_ref_to_unknown_manifest_is_not_found() {
        let mut t = fixture();
        let before = t.clone();
        assert_eq!(
            code(t.register_container(cid("c1"), &d(0xee)).unwrap_err()),
            OciErrorCode::NotFound
        );
        assert_eq!(
            code(t.register_tag(tk("t1"), &d(0xee)).unwrap_err()),
            OciErrorCode::NotFound
        );
        assert_eq!(t, before);
    }

    /// OCI-7: 未登録の参照の解除は NotFound。
    #[test]
    fn oci7_unregister_missing_ref_is_not_found() {
        let mut t = fixture();
        assert_eq!(
            code(t.unregister_container(&cid("nope")).unwrap_err()),
            OciErrorCode::NotFound
        );
        assert_eq!(
            code(t.unregister_tag(&tk("nope")).unwrap_err()),
            OciErrorCode::NotFound
        );
    }

    /// OCI-7: コンテナの再登録の意味論。
    #[test]
    fn oci7_container_reregistration_semantics() {
        let mut t = fixture();
        t.register_container(cid("c1"), &d(0xa0)).unwrap();
        t.register_container(cid("c1"), &d(0xa0)).unwrap();
        assert_eq!(t.manifest_references(&d(0xa0)).containers, vec![cid("c1")]);
        assert_eq!(
            code(t.register_container(cid("c1"), &d(0xb0)).unwrap_err()),
            OciErrorCode::AlreadyExists
        );
    }

    /// OCI-7: 参照が残る manifest は外せず、外した後は構成を返す。
    #[test]
    fn oci7_remove_manifest_requires_no_refs() {
        let mut t = fixture();
        t.register_container(cid("c1"), &d(0xa0)).unwrap();
        assert_eq!(
            code(t.remove_manifest(&d(0xa0)).unwrap_err()),
            OciErrorCode::FailedPrecondition
        );
        t.unregister_container(&cid("c1")).unwrap();
        let comp = t.remove_manifest(&d(0xa0)).unwrap();
        assert_eq!(comp.config(), &d(0xc1));
        assert_eq!(comp.layers(), &[d(0x10), d(0x11)]);
        assert_eq!(
            code(t.remove_manifest(&d(0xa0)).unwrap_err()),
            OciErrorCode::NotFound
        );
        let other = ManifestComposition::new(d(0xc9), vec![]).unwrap();
        assert_eq!(
            code(t.register_manifest(d(0xb0), other).unwrap_err()),
            OciErrorCode::AlreadyExists
        );
    }

    /// OCI-7: ID の newtype は不正入力を拒否し、layers 件数に上限がある。
    #[test]
    fn oci7_id_newtypes_reject_invalid_input() {
        for bad in ["", ".", "..", "a/b", "a\0b", "a b"] {
            assert_eq!(
                code(bad.parse::<ContainerRefId>().unwrap_err()),
                OciErrorCode::InvalidArgument
            );
            assert_eq!(
                code(bad.parse::<PullId>().unwrap_err()),
                OciErrorCode::InvalidArgument
            );
            assert_eq!(
                code(ContainerRefId::new(bad).unwrap_err()),
                OciErrorCode::InvalidArgument
            );
            assert_eq!(
                code(PullId::new(bad).unwrap_err()),
                OciErrorCode::InvalidArgument
            );
        }
        assert_eq!("c-1".parse::<ContainerRefId>().unwrap(), cid("c-1"));
        assert_eq!("p-1".parse::<PullId>().unwrap(), pid("p-1"));
        assert!(ContainerRefId::new(&"a".repeat(255)).is_ok());
        assert_eq!(
            code(ContainerRefId::new(&"a".repeat(256)).unwrap_err()),
            OciErrorCode::InvalidArgument
        );
        assert!(PullId::new(&"a".repeat(128)).is_ok());
        assert_eq!(
            code(PullId::new(&"a".repeat(129)).unwrap_err()),
            OciErrorCode::InvalidArgument
        );
        let too_many = vec![d(1); MAX_COMPOSITION_LAYERS + 1];
        assert_eq!(
            code(ManifestComposition::new(d(2), too_many).unwrap_err()),
            OciErrorCode::ResourceExhausted
        );
    }

    const TAR: &str = "application/vnd.oci.image.layer.v1.tar";
    const TAR_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

    /// OCI-7・OCI-1・#2377: mediaType は layers と同じ件数・閉じた集合・長さ上限を満たすものだけ記録できる。
    #[test]
    fn oci7_oci1_2377_composition_media_types_are_validated() {
        let base = || ManifestComposition::new(d(0xc1), vec![d(1), d(2)]).unwrap();
        assert_eq!(base().layer_media_types(), None);
        let ok = base()
            .with_layer_media_types(vec![TAR.to_owned(), TAR_GZIP.to_owned()])
            .unwrap();
        assert_eq!(
            ok.layer_media_types(),
            Some(&[TAR.to_owned(), TAR_GZIP.to_owned()][..])
        );
        assert_eq!(
            code(
                base()
                    .with_layer_media_types(vec![TAR.to_owned()])
                    .unwrap_err()
            ),
            OciErrorCode::InvalidArgument
        );
        assert_eq!(
            code(
                base()
                    .with_layer_media_types(vec![
                        TAR.to_owned(),
                        "application/vnd.oci.image.layer.v1.tar+zstd".to_owned()
                    ])
                    .unwrap_err()
            ),
            OciErrorCode::Unimplemented
        );
        assert_eq!(
            code(
                base()
                    .with_layer_media_types(vec![TAR.to_owned(), "a".repeat(256)])
                    .unwrap_err()
            ),
            OciErrorCode::InvalidArgument
        );
    }

    /// OCI-7・#2377: 再登録で未記録の mediaType を埋め、記録済みは落とさず、食い違いは AlreadyExists。
    #[test]
    fn oci7_2377_register_manifest_reconciles_media_types() {
        let plain = ManifestComposition::new(d(0xc1), vec![d(1)]).unwrap();
        let typed = plain
            .clone()
            .with_layer_media_types(vec![TAR.to_owned()])
            .unwrap();
        let other = plain
            .clone()
            .with_layer_media_types(vec![TAR_GZIP.to_owned()])
            .unwrap();
        let mut t = ReferenceTable::new();
        t.register_manifest(d(0xa), plain.clone()).unwrap();
        // 未記録 -> 記録済みへ埋める。
        t.register_manifest(d(0xa), typed.clone()).unwrap();
        assert_eq!(t.composition(&d(0xa)), Some(&typed));
        // 記録済みに対する未記録の再登録は既存を保つ。
        t.register_manifest(d(0xa), plain).unwrap();
        assert_eq!(t.composition(&d(0xa)), Some(&typed));
        // 両方記録済みで値が違うなら衝突。
        assert_eq!(
            code(t.register_manifest(d(0xa), other).unwrap_err()),
            OciErrorCode::AlreadyExists
        );
        // layers が違えば従来どおり衝突。
        let diff = ManifestComposition::new(d(0xc1), vec![d(9)]).unwrap();
        assert_eq!(
            code(t.register_manifest(d(0xa), diff).unwrap_err()),
            OciErrorCode::AlreadyExists
        );
    }
}

//! CRI の在庫（`ImageService` の `ListImages`・`ImageStatus`・create のタグ解決の元）を、oci の `ImageStore` の
//! root の下へ永続化する `ImageStore` 実装 [`PersistentImageStore`]（CRI-1・CRI-2・OCI-7・REPAIR-3）。
//!
//! 呼び出し元は [`crate::adapter`] の `production_image_store_in`。記録の符号化と復号は cri の `image_service` が持つ。
//!
//! # 方針
//! - 保存先は pull と同じ root 直下の `@cri-image-records.json`。oci の在庫から導出しないのは、`repo_digests` の top-level
//!   （multi-arch の index digest）とタグ無し pull の repo 名が残らないため（`docs/design/pull-inventory-wiring.md`）
//! - 書き込みと起動時の読み込みは oci の `ImageStore::lock()` の排他区間の中で行う。`list` / `get` はメモリ上の表示を返し、
//!   本番ではその前に oci の在庫ファイルを `stat` して、変わったときだけ読み直す（`refresh`）
//! - `upsert`・`remove` は排他区間で読み直し、cri の `InMemoryImageStore` で組み直して、一時ファイル → fsync → rename →
//!   ディレクトリの fsync で原子的に書く。メモリは書けたときに永続側の内容へ揃える（rename 前の失敗はメモリも元のまま。
//!   rename 後のディレクトリ fsync の失敗は永続側が新しい内容なので、メモリも揃えたうえで `Io` を返す。`commit_with` の doc）
//! - `remove` は対象の image ID を参照するコンテナがあれば `ImageStoreError::InUse` を返し記録を外さない
//!   （`register_container_ref` と同じ `@lock` の下で原子的。タグだけの参照は数えず、確定前の参照は数える）。
//!   該当が無ければファイルを書かない（冪等）
//! - 記録を外せたら、同じ排他区間で oci の在庫の対応するタグと参照の無くなった manifest も外す（`untag_oci_inventory`）
//! - 記録を外せたら、参照の無い展開済み rootfs の回収を別スレッドへ依頼して待たずに返す
//!   （[`PersistentImageStore::with_rootfs_reclaim`]。展開設定が未確定なら依頼しない。失敗はログだけで `remove` の結果は
//!   変えない。[`crate::rootfs_reclaim`]。#5395）
//! - 本番では、oci の在庫から manifest が消えた記録を起動時・書き込み・在庫の変化を見た読み取りで落とす（`drop_unpublished`・
//!   `PersistentImageStore::reconcile_with_inventory`。在庫が読めない・在庫ファイルが無いときは落とさない）
//! - `InUse` のときは [`PersistentImageStore::with_ref_reconcile`] で渡した状態ストアで参照を照合し、状態が無いと確かめた
//!   参照を外せたら 1 回だけ再試行する（排他区間の外。`crate::image_refs::reconcile_refs`）
//!
//! # fail-closed
//! - root の不信・排他の失敗・読み取りの I/O 失敗は [`PersistentImageStore::open`] が `Err` で返す（起動を止める）
//! - 記録ファイルだけが壊れている（不正・矛盾・通常ファイルでない・symlink・所有者違い・group / other の書き込み権・
//!   上限超過）ときは「使えない」状態で開き、`list`・`get`・`upsert` は `ImageStoreError::Corrupt` を返す。空の在庫扱いも
//!   上書きもしない（既存コンテナの stop / remove を通すため）。直すには記録を手で直して plugin を再起動する
//! - エラー文言にパス・OS の文字列・イメージ名を含めない
//!
//! # 残余（REPAIR-3）
//! - 読み書きはパス起点。`lock()` が root を再検査し、root と祖先は所有者専用という前提で守る（読み取りは fstat と lstat の dev / ino を照合）
//! - `upsert` は `CriImageService::pull` の blocking worker の中で呼ばれる。oci のロック待ち（既定 5 秒）と fsync は実行器の
//!   スレッドを止めない
//! - publish の後・upsert の完了前にプロセスが死ぬと oci の在庫にだけ載り、同じ参照の次の `PullImage` で揃う
//! - 読み取りで落とした記録はメモリ表示だけから消え、記録ファイルには次の書き込みか起動まで残る

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fandhe_container_core::traits::StateStore;
use fandhe_container_cri::error::CriError;
use fandhe_container_cri::image_service::{
    ImageRecord, ImageStore, ImageStoreError, InMemoryImageStore, MAX_IMAGE_RECORDS_FILE_BYTES,
    RemoveOutcome, decode_image_records, encode_image_records,
};
use fandhe_container_oci::error::{OciError, OciErrorCode};
use fandhe_container_oci::image_management::ImageStore as OciImageStore;
use fandhe_container_oci::image_management::{
    ContainerRefId, IMAGE_INVENTORY_FILE_NAME, ImageRmOptions, ImageRmPlan, ImageRmTarget,
    ReferenceTable, StoppedContainers, TagKey,
};
use fandhe_container_oci::instrument::{
    NoopOciOpRecorder, OciOpKind, OciOpOutcome, OciOpRecorder, OciOpSample,
};
use fandhe_container_oci::layer::extract::ExtractOptions;
use fandhe_container_oci::reference::{Digest, ImageReference, Reference};

use crate::rootfs_reclaim::ReclaimWorker;

/// 解決済みの展開設定の共有の枠（`None` は未解決。`crate::adapter` の解決器が埋め、試験の差し替えで空に戻る）。
type SharedOptions = Arc<Mutex<Option<ExtractOptions>>>;

fn resolved(options: &SharedOptions) -> Option<ExtractOptions> {
    options.lock().ok().and_then(|o| o.clone())
}

/// 記録ファイル名（oci の `blobs/`・`staging/` の走査と `STALE_TMP_PREFIXES` に当たらないよう `@` で始める）。
pub const CRI_IMAGE_RECORDS_FILE_NAME: &str = "@cri-image-records.json";
/// 書き込み途中の一時ファイルの接頭辞（残骸は `open` の排他区間で回収する）。
const TMP_PREFIX: &str = "@cri-image-records.json.tmp-";
/// 残骸の回収で走査する root 直下のエントリ数の上限。
const SWEEP_MAX_ENTRIES: usize = 100_000;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// メモリ上の表示。壊れた記録で開いたときは `Unusable`。
enum View {
    Ready(Arc<InMemoryImageStore>),
    Unusable,
}

/// oci の `ImageStore` の root の下へ CRI の在庫記録を永続化する `ImageStore`（モジュール doc 参照）。
pub struct PersistentImageStore {
    oci: Arc<OciImageStore>,
    /// oci の計装の記録先（在庫の外しの `OciOpKind::RemoveImage` も残す。REPAIR-4）。
    recorder: Arc<dyn OciOpRecorder>,
    view: Mutex<View>,
    /// `RemoveImage` の拒否時に参照を照合する状態ストア（`None` なら照合しない）。
    state: Option<Arc<dyn StateStore>>,
    /// `remove` の後の rootfs の回収に使う展開設定と、回収を走らせるスレッド（`None` なら回収しない）。
    rootfs_reclaim: Option<(SharedOptions, ReclaimWorker)>,
    /// 読み取りから在庫を見る口。排他を待たない（取れなければすぐ失敗する）。
    reader: OciImageStore,
    /// メモリ表示を最後に揃えたときの在庫ファイルの印（`None` は未確認）。
    seen: Mutex<Option<InventoryStamp>>,
    /// `upsert` で oci の在庫に manifest があることを確かめ、消えた記録を落とすか（[`PersistentImageStore::with_published_check`]）。
    published_check: bool,
}

impl std::fmt::Debug for PersistentImageStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistentImageStore")
            .finish_non_exhaustive()
    }
}

impl PersistentImageStore {
    /// `images_root`（oci の `ImageStore::open` の root と同じ位置）を開き、記録をメモリへ読み込む。
    pub fn open(images_root: &Path) -> Result<Self, CriError> {
        Self::open_inner(images_root, None)
    }

    /// [`Self::open`] に、oci の計装（排他取得・在庫の外し）の記録先を足した形。
    pub fn open_with_recorder(
        images_root: &Path,
        recorder: Arc<dyn OciOpRecorder>,
    ) -> Result<Self, CriError> {
        Self::open_inner(images_root, Some(recorder))
    }

    fn open_inner(
        images_root: &Path,
        recorder: Option<Arc<dyn OciOpRecorder>>,
    ) -> Result<Self, CriError> {
        let fail = || CriError::failed_precondition("failed to open the image store");
        let recorder = recorder.unwrap_or_else(|| Arc::new(NoopOciOpRecorder));
        let oci = OciImageStore::open(images_root)
            .map_err(|_| fail())?
            .with_recorder(Arc::clone(&recorder));
        // 計装は付けない（取れないのは想定内で、失敗として数えない）。
        let reader = OciImageStore::open(images_root)
            .map_err(|_| fail())?
            .with_timeout(std::time::Duration::ZERO);
        let view = {
            let _guard = oci.lock().map_err(|_| fail())?;
            sweep_leftover_tmp(oci.root()).map_err(|_| fail())?;
            match read_records(oci.root()) {
                Ok(records) => View::Ready(Arc::new(build_memory(records).map_err(|_| fail())?)),
                Err(ImageStoreError::Corrupt) => View::Unusable,
                Err(_) => return Err(fail()),
            }
        };
        Ok(Self {
            oci: Arc::new(oci),
            recorder,
            view: Mutex::new(view),
            state: None,
            rootfs_reclaim: None,
            reader,
            seen: Mutex::new(None),
            published_check: false,
        })
    }

    /// `remove` が使用中で拒否したとき、`state` で状態の無い参照を回収して再試行するようにする（OCI-7・CRI-2・CORE-1）。
    ///
    /// `state` はコンテナを作った `StateStore` と同じ状態ルートのもの（参照キーの scope が一致しないと何も外さない）。
    #[must_use]
    pub fn with_ref_reconcile(mut self, state: Arc<dyn StateStore>) -> Self {
        self.state = Some(state);
        self
    }

    /// `upsert` で、記録の image ID を config に持つ manifest が oci の在庫に無ければ書かずに `NotPublished` を返すようにする
    /// （OCI-7・CRI-2）。
    ///
    /// `PullImage` の publish と `upsert` の間に `RemoveImage` が在庫まで外すと、記録だけが戻って中身の無いイメージに見えるため。
    /// 検査は記録を書くのと同じ `@lock` の区間で行うので、在庫を外す処理とは必ずどちらかが後に見る。
    /// 有効なら、書き込みの区間で manifest の消えた既存の記録も落とす（`reconcile_with_inventory` と同じ規則）。
    /// 本番の組み立て（`crate::adapter::production_image_store_in`）だけで有効にする。試験の puller は oci の在庫へ publish しない。
    #[must_use]
    pub fn with_published_check(mut self) -> Self {
        self.published_check = true;
        self
    }

    /// oci の在庫から manifest が消えた記録を落とし、落とした件数を返す（起動時に 1 回呼ぶ。OCI-7・CRI-1・CRI-2）。
    ///
    /// - 前提: [`Self::with_published_check`] を有効にしていること（無効なら何も落とさない）
    /// - エラー: 排他・在庫・記録のどれかが読めない（記録もメモリ表示も変えない）、または落とした記録を書けない（`commit_with`）
    /// - 記録: 成否と所要時間を `ReconcileImageRecords` で 1 件（REPAIR-4）
    pub(crate) fn reconcile_with_inventory(&self) -> Result<usize, ImageStoreError> {
        self.reconcile_with(PRODUCTION_OPS)
    }

    fn reconcile_with(&self, ops: WriteOps) -> Result<usize, ImageStoreError> {
        let started = Instant::now();
        let r = self.commit_with(
            ops,
            |_, _, dropped| {
                Ok(if dropped > 0 {
                    Change::Write(dropped)
                } else {
                    Change::Keep(0)
                })
            },
            |_, _| {},
        );
        // 排他の失敗の内訳は oci が `AcquireImageStoreLock` で別に記録する。
        self.record_reconcile(started, r.is_ok());
        r
    }

    fn record_reconcile(&self, started: Instant, ok: bool) {
        let (outcome, code) = if ok {
            (OciOpOutcome::Success, None)
        } else {
            (OciOpOutcome::Failure, Some(OciErrorCode::Internal))
        };
        self.recorder.record_oci_op(&OciOpSample::new(
            OciOpKind::ReconcileImageRecords,
            outcome,
            code,
            started.elapsed(),
        ));
    }

    /// `remove` で記録を外せたとき、参照の無い展開済み rootfs を回収するようにする（OCI-7・SEC-5・#5395）。
    ///
    /// `options` は pull・create と同じ展開設定（範囲写像なら user namespace の helper で消す）。満たされる前は回収しない。
    #[must_use]
    pub fn with_rootfs_reclaim(self, options: SharedOptions) -> Self {
        self.with_rootfs_reclaim_pause(options, std::thread::sleep)
    }

    /// [`Self::with_rootfs_reclaim`] の、busy のときにやり直す前の間（引数は本番で眠る長さ）を `pause` に差し替えた形。
    ///
    /// 試験のための口（結合試験が `pause` の中で `@reclaim-lock` を手放し、固定の sleep なしにやり直しを確かめる。REPAIR-12）。
    #[doc(hidden)]
    #[must_use]
    pub fn with_rootfs_reclaim_pause(
        mut self,
        options: SharedOptions,
        pause: impl Fn(std::time::Duration) + Send + Sync + 'static,
    ) -> Self {
        use crate::rootfs_reclaim::{REMOVE_IMAGE_RECLAIM_BUDGET, Trigger, reclaim_retrying_busy};
        let (oci, opts) = (Arc::clone(&self.oci), Arc::clone(&options));
        let worker = ReclaimWorker::new(Trigger::RemoveImage, move || {
            if let Some(o) = resolved(&opts) {
                let _ = reclaim_retrying_busy(
                    &oci,
                    &o,
                    REMOVE_IMAGE_RECLAIM_BUDGET,
                    Trigger::RemoveImage,
                    &pause,
                );
            }
        });
        self.rootfs_reclaim = Some((options, worker));
        self
    }

    /// 記録を外せた後に回収を依頼する（待たない。結果はログだけ）。
    fn reclaim_after(
        &self,
        r: Result<RemoveOutcome, ImageStoreError>,
    ) -> Result<RemoveOutcome, ImageStoreError> {
        if matches!(r, Ok(RemoveOutcome::Removed { .. })) {
            self.request_reclaim();
        }
        r
    }

    /// 参照の無い展開済み rootfs の回収を依頼する。どの木を消すかは worker が在庫の参照から決める（記録からは決めない）。
    fn request_reclaim(&self) {
        if let Some((opts, worker)) = &self.rootfs_reclaim
            && resolved(opts).is_some()
        {
            worker.request();
        }
    }

    /// `remove` の後の回収が走っていれば終わるまで（最大 `timeout`）待ち、終えた回数を返す。
    ///
    /// 試験のための口（結合試験が回収の結果を見る前に待つ。REPAIR-12）。回収を渡していなければ 0。
    #[doc(hidden)]
    pub fn wait_rootfs_reclaim_idle(&self, timeout: std::time::Duration) -> u64 {
        self.rootfs_reclaim
            .as_ref()
            .map_or(0, |(_, w)| w.wait_idle(timeout))
    }

    /// oci の在庫ファイルが前回から変わっていれば読み直し、manifest の消えた記録をメモリ表示から落とす（OCI-7・CRI-1）。
    ///
    /// - RPC のスレッドで動くので、普段は `stat` 1 回だけ。排他は待たず、記録ファイルも書かない（fsync をしない）
    /// - 排他が取れない・読めない・在庫ファイルが無いときは今の表示のまま。印も変えないので、次の読み取りでやり直す
    /// - 記録: 読み直したときだけ成否を `ReconcileImageRecords` で 1 件（排他の取り合いは数えない。REPAIR-4）
    fn refresh(&self) {
        if !self.published_check {
            return;
        }
        let root = self.oci.root();
        let now = inventory_stamp(root);
        if now.is_none()
            || self.seen.lock().map_or(true, |seen| *seen == now)
            || self.ready().is_err()
        {
            return;
        }
        let started = Instant::now();
        let guard = match self.reader.lock() {
            Ok(guard) => guard,
            // ほかが使っているだけなら失敗に数えない。
            Err(e) if e.code() == OciErrorCode::Timeout => return,
            Err(_) => return self.record_reconcile(started, false),
        };
        // 今の表示は排他を取ってから読む（先に読むと、間に入った書き込みで件数がずれて回収の依頼が漏れる）。
        let mem =
            read_records(root).and_then(|r| build_memory(drop_unpublished(root, &guard, r).0));
        let (Ok(old), Ok(mem)) = (self.ready(), mem) else {
            return self.record_reconcile(started, false);
        };
        let dropped = old.len().saturating_sub(mem.len());
        let Ok(mut view) = self.view.lock() else {
            return;
        };
        *view = View::Ready(Arc::new(mem));
        drop(view);
        self.mark_seen();
        drop(guard);
        self.record_reconcile(started, true);
        self.after_drop(dropped);
    }

    /// 今の在庫ファイルの印を控える。メモリ表示を揃えた排他区間の中で呼ぶ（区間の外だと、後の変化を見落とす）。
    fn mark_seen(&self) {
        if let Ok(mut seen) = self.seen.lock() {
            *seen = inventory_stamp(self.oci.root());
        }
    }

    /// 記録を落とした後の始末（ログ 1 行と rootfs の回収の依頼）。0 件なら何もしない。
    fn after_drop(&self, dropped: usize) {
        if dropped > 0 {
            let _ = crate::telemetry::stderr_sink().submit(format!(
                "{{\"level\":\"info\",\"event\":\"image_records_reconcile\",\"dropped\":{dropped}}}"
            ));
            self.request_reclaim();
        }
    }

    fn ready(&self) -> Result<Arc<InMemoryImageStore>, ImageStoreError> {
        match &*self.view.lock().map_err(|_| ImageStoreError::Poisoned)? {
            View::Ready(mem) => Ok(Arc::clone(mem)),
            View::Unusable => Err(ImageStoreError::Corrupt),
        }
    }
}

impl ImageStore for PersistentImageStore {
    fn list(&self) -> Result<Vec<ImageRecord>, ImageStoreError> {
        self.refresh();
        self.ready()?.list()
    }

    fn get(&self, reference: &str) -> Result<Option<ImageRecord>, ImageStoreError> {
        self.refresh();
        self.ready()?.get(reference)
    }

    fn upsert(&self, record: ImageRecord) -> Result<(), ImageStoreError> {
        self.upsert_with(record, PRODUCTION_OPS)
    }

    fn remove(&self, reference: &str) -> Result<RemoveOutcome, ImageStoreError> {
        self.reclaim_after(self.remove_with(reference, None, PRODUCTION_OPS))
    }

    fn remove_resolving(
        &self,
        reference: &str,
        canonical: Option<&str>,
    ) -> Result<RemoveOutcome, ImageStoreError> {
        self.reclaim_after(self.remove_with(reference, canonical, PRODUCTION_OPS))
    }
}

/// 書き込みの失敗注入点（rename・公開後のディレクトリ fsync・在庫の外し）。本番は [`PRODUCTION_OPS`]。
#[derive(Clone, Copy)]
struct WriteOps {
    rename: fn(&Path, &Path) -> std::io::Result<()>,
    sync: fn(&Path) -> std::io::Result<()>,
    image_rm: ImageRmFn,
}

/// 在庫の 1 件の外し（`--force` なし・停止中の集合は空）。
type ImageRmFn =
    fn(&mut ReferenceTable, &dyn OciOpRecorder, &Path, &ImageRmTarget) -> Result<(), OciError>;

const PRODUCTION_OPS: WriteOps = WriteOps {
    rename: |from, to| std::fs::rename(from, to),
    sync: |root| File::open(root)?.sync_all(),
    image_rm: |table, recorder, root, target| {
        let (opts, none) = (ImageRmOptions::default(), StoppedContainers::new());
        table
            .execute_image_rm_with(recorder, root, target, &opts, &none)
            .map(|_| ())
    },
};

/// 排他区間で永続側を読み直した結果に `apply` を適用した後の扱い。
enum Change<T> {
    /// 書き換えが要る（戻り値つき）。
    Write(T),
    /// 書き換え不要（永続側は変わらない。メモリ表示だけ永続側へ揃える）。
    Keep(T),
}

impl PersistentImageStore {
    /// [`ImageStore::upsert`] の本体。書き込みの失敗注入点を差し替えられる（試験用）。
    fn upsert_with(&self, record: ImageRecord, ops: WriteOps) -> Result<(), ImageStoreError> {
        self.commit_with(
            ops,
            |mem, table, _| {
                if self.published_check && !is_published(table, record.id()) {
                    return Err(ImageStoreError::NotPublished);
                }
                mem.upsert(record)?;
                Ok(Change::Write(()))
            },
            |_, _: &()| {},
        )
    }

    /// [`ImageStore::remove`] の本体。記録ごと外す。該当が無ければファイルを書かず `Absent`。
    ///
    /// 使用中で拒否したら、排他区間を出てから拒否の元の参照を照合し、1 件でも外せたときだけ 1 回再試行する。
    fn remove_with(
        &self,
        reference: &str,
        canonical: Option<&str>,
        ops: WriteOps,
    ) -> Result<RemoveOutcome, ImageStoreError> {
        let mut refs = Vec::new();
        let first = self.try_remove(reference, canonical, ops, &mut refs);
        let Some(state) = &self.state else {
            return first;
        };
        if !matches!(first, Err(ImageStoreError::InUse)) {
            return first;
        }
        match crate::image_refs::reconcile_refs(&self.oci, state.as_ref(), &refs) {
            Some(r) if !r.removed().is_empty() => {
                self.try_remove(reference, canonical, ops, &mut Vec::new())
            }
            _ => first,
        }
    }

    /// 1 回分の削除。使用中なら `refs` へ使用中の参照を入れて `InUse` を返す。
    fn try_remove(
        &self,
        reference: &str,
        canonical: Option<&str>,
        ops: WriteOps,
        refs: &mut Vec<ContainerRefId>,
    ) -> Result<RemoveOutcome, ImageStoreError> {
        // 1 回目の Absent と 2 回目（正規化形）を同じ排他区間で行う（PullImage の割り込みで新規 pull を消さない）。
        // 使用中の判定も同じ区間で行う。`register_container_ref` が取るのと同じ `@lock` の下なので、判定と登録は原子的になる。
        let (outcome, _) = self.commit_with(
            ops,
            |mem, table, _| {
                let target = match mem.get(reference)? {
                    Some(r) => Some(r),
                    None => match canonical {
                        Some(c) if c != reference => mem.get(c)?,
                        _ => None,
                    },
                };
                if let Some(record) = &target {
                    *refs = image_refs_of(table, record.id());
                    if !refs.is_empty() {
                        return Err(ImageStoreError::InUse);
                    }
                }
                let mut outcome = mem.remove(reference)?;
                if let (RemoveOutcome::Absent, Some(c)) = (&outcome, canonical)
                    && c != reference
                {
                    outcome = mem.remove(c)?;
                }
                Ok(match outcome {
                    outcome @ RemoveOutcome::Removed { .. } => Change::Write((outcome, target)),
                    outcome => Change::Keep((outcome, None)),
                })
            },
            |table, (_, removed): &(RemoveOutcome, Option<ImageRecord>)| {
                if let Some(record) = removed
                    && let Some(line) = untag_oci_inventory(
                        table,
                        self.oci.root(),
                        record,
                        self.recorder.as_ref(),
                        ops.image_rm,
                    )
                {
                    let _ = crate::telemetry::stderr_sink().submit(line);
                }
            },
        )?;
        Ok(outcome)
    }

    /// 排他区間の中で永続側を読み直し、`apply` で組み直して、必要なら原子的に書く共通手順。
    ///
    /// 書けたとき（または書き換え不要のとき）だけメモリ表示を永続側の内容へ揃える。rename 前の失敗は永続側が元の
    /// ままなのでメモリも元のまま、rename 後の失敗は永続側が新しい内容なのでメモリを新しい内容へ揃えて失敗を返す。
    /// `published` は `Change::Write` で永続側が書き換わったとき（rename 後の失敗を含む）だけ、同じ排他区間で呼ぶ。
    /// `apply` には [`drop_unpublished`] を通した記録と、落とした件数を渡す。`Change::Keep` でも落とした記録があれば
    /// 書くが、その失敗は警告 1 行だけで結果を変えない（メモリ表示は落とした後の内容になり、永続側は次の書き込みか起動時に揃う）。
    fn commit_with<T>(
        &self,
        ops: WriteOps,
        apply: impl FnOnce(
            &InMemoryImageStore,
            &ReferenceTable,
            usize,
        ) -> Result<Change<T>, ImageStoreError>,
        published: impl FnOnce(&mut ReferenceTable, &T),
    ) -> Result<T, ImageStoreError> {
        // 壊れた状態で開いたストアは書かない（壊れたファイルを上書きしない）。
        self.ready()?;
        // 排他区間の中で永続側を読み直して適用し、書けたときだけメモリ表示を差し替える。
        let mut guard = self.oci.lock().map_err(|_| ImageStoreError::Io)?;
        let (records, dropped) = if self.published_check {
            drop_unpublished(self.oci.root(), &guard, read_records(self.oci.root())?)
        } else {
            (read_records(self.oci.root())?, 0)
        };
        let mem = build_memory(records)?;
        let (value, needs_write) = match apply(&mem, &guard, dropped)? {
            Change::Write(v) => (v, true),
            Change::Keep(v) => (v, false),
        };
        let mut result = Ok(());
        if needs_write || dropped > 0 {
            let bytes = encode_image_records(&mem.list()?)?;
            let written = write_atomically(self.oci.root(), &bytes, ops);
            if needs_write {
                match written {
                    Ok(()) => published(&mut guard, &value),
                    // rename 前の失敗は永続側が元のまま。メモリも元のまま失敗を返す。
                    Err(WriteFailure {
                        error,
                        published: false,
                    }) => return Err(error),
                    // rename 後（公開後）の失敗は永続側が新しい内容になっている。古い対応を使い続けないよう、
                    // メモリ表示を新しい内容へ揃えてから失敗を返す（再起動後の見え方と一致させる）。
                    Err(WriteFailure {
                        error,
                        published: true,
                    }) => {
                        published(&mut guard, &value);
                        result = Err(error);
                    }
                }
            } else if written.is_err() {
                let _ = crate::telemetry::stderr_sink().submit(
                    r#"{"level":"warn","event":"image_records_reconcile","error":"WRITE_FAILED"}"#
                        .to_owned(),
                );
            }
        }
        *self.view.lock().map_err(|_| ImageStoreError::Poisoned)? = View::Ready(Arc::new(mem));
        self.mark_seen();
        drop(guard);
        self.after_drop(dropped);
        result.map(|()| value)
    }
}

/// image ID（config digest）を持つ manifest を参照するコンテナ参照の一覧（空なら使用中でない。OCI-7・CRI-2）。
///
/// 数えるのはコンテナ参照だけで、タグは数えない（`RemoveImage` はタグを含む記録ごと外す操作のため）。確定前の参照
/// （進行中の create）も使用中として数える（保護側に倒す）。image ID が digest として読めなければ空。
fn image_refs_of(table: &ReferenceTable, image_id: &str) -> Vec<ContainerRefId> {
    let Ok(id) = Digest::parse(image_id) else {
        return Vec::new();
    };
    table
        .manifests()
        .filter(|(_, c)| c.config() == &id)
        .flat_map(|(d, _)| table.manifest_references(d).containers)
        .collect()
}

/// image ID（config digest）を config に持つ manifest が在庫にあるか。digest として読めなければ無い扱い。
fn is_published(table: &ReferenceTable, image_id: &str) -> bool {
    Digest::parse(image_id).is_ok_and(|id| table.manifests().any(|(_, c)| c.config() == &id))
}

/// 在庫ファイルの印（dev・ino・大きさ・mtime・ctime）。保存は一時ファイルの rename で ino が替わる。
/// ino は使い回されうるので時刻も比べる。
type InventoryStamp = (u64, u64, u64, (i64, i64), (i64, i64));

/// 在庫ファイルの今の印。無い・調べられないなら `None`。
fn inventory_stamp(root: &Path) -> Option<InventoryStamp> {
    let m = std::fs::symlink_metadata(root.join(IMAGE_INVENTORY_FILE_NAME)).ok()?;
    let (mtime, ctime) = ((m.mtime(), m.mtime_nsec()), (m.ctime(), m.ctime_nsec()));
    Some((m.dev(), m.ino(), m.len(), mtime, ctime))
}

/// oci の在庫から manifest が消えた記録を除き、残りと除いた件数を返す（OCI-7・CRI-1・CRI-2）。
///
/// - 前提: `table` は oci の `@lock` の下で読んだもの（読めなければ `lock()` が失敗し、ここへ来ない）
/// - 残す: 同じ config の manifest が 1 つでもある記録・image ID が digest として読めない記録
/// - 在庫ファイルが無ければ何も除かない（全部消した後も空の在庫ファイルは残るので、無いのは消えた証拠にならない）
/// - コンテナが使うイメージは除かれない: oci はコンテナ参照のある manifest を在庫から外さない（`image rm --force`・`prune`・
///   ジャーナルの復旧とも）。落とした後の回収も `RemoveImage` と同じ判定で、参照のある木を残す（SEC-5）
fn drop_unpublished(
    root: &Path,
    table: &ReferenceTable,
    mut records: Vec<ImageRecord>,
) -> (Vec<ImageRecord>, usize) {
    if std::fs::symlink_metadata(root.join(IMAGE_INVENTORY_FILE_NAME)).is_err() {
        return (records, 0);
    }
    let configs: BTreeSet<&Digest> = table.manifests().map(|(_, c)| c.config()).collect();
    let before = records.len();
    records.retain(|r| Digest::parse(r.id()).map_or(true, |id| configs.contains(&id)));
    let dropped = before.saturating_sub(records.len());
    (records, dropped)
}

/// 外した CRI の記録に対応する oci の在庫のタグと、参照の無くなった manifest を外す（OCI-7・CRI-2）。
///
/// - 外し方: CLI の `image rm` と同じ `plan_image_rm_with` → `image_rm`（本番は `execute_image_rm_with` で `recorder` へ記録）。
///   記録のタグはタグ指定（他のタグが残れば untag だけ）、記録の digest はタグもコンテナ参照も無い manifest だけを外す
/// - 外さない: config が記録の image ID と違う manifest（CLI で付け替えたタグなど）・コンテナ参照のある manifest
/// - 前提: oci の `@lock` の下で、記録を外した後に呼ぶ。失敗は記録の削除の結果を変えず、在庫が残る側に倒れる
/// - 戻り値: 外しに失敗したときの警告 1 行（最初のコードと件数）。CRI 側からはやり直さない（CLI の `image rm`・`image prune` で外せる）
fn untag_oci_inventory(
    table: &mut ReferenceTable,
    root: &Path,
    record: &ImageRecord,
    recorder: &dyn OciOpRecorder,
    image_rm: ImageRmFn,
) -> Option<String> {
    let id = Digest::parse(record.id()).ok()?;
    let parse = |s: &String| ImageReference::parse(s).ok();
    let tags = record
        .repo_tags()
        .iter()
        .filter_map(parse)
        .filter_map(|r| match r.reference() {
            Reference::Tag(t) => Some(ImageRmTarget::Tag(TagKey::new(
                r.registry().clone(),
                r.repository().clone(),
                t.clone(),
            ))),
            Reference::Digest(_) => None,
        });
    let digests = record
        .repo_digests()
        .iter()
        .filter_map(parse)
        .filter_map(|r| match r.reference() {
            Reference::Digest(d) => Some(ImageRmTarget::Manifest(d.clone())),
            Reference::Tag(_) => None,
        });
    let (opts, none) = (ImageRmOptions::default(), StoppedContainers::new());
    let (mut first_error, mut failed) = (None, 0usize);
    for target in tags.chain(digests) {
        // 無い・使用中・別のイメージを指すものは外さない。
        let Ok(ImageRmPlan::UntagOnly(a) | ImageRmPlan::Delete(a)) =
            table.plan_image_rm_with(&target, &opts, &none)
        else {
            continue;
        };
        let foreign_tags = matches!(target, ImageRmTarget::Manifest(_)) && !a.untag.is_empty();
        if foreign_tags || table.composition(&a.manifest).map(|c| c.config()) != Some(&id) {
            continue;
        }
        if let Err(e) = image_rm(table, recorder, root, &target) {
            first_error.get_or_insert(e.code());
            failed = failed.saturating_add(1);
        }
    }
    first_error.map(|code| {
        format!(
            "{{\"level\":\"warn\",\"event\":\"remove_image_inventory\",\"error\":\"{}\",\"failed\":{failed}}}",
            code.as_str()
        )
    })
}

fn build_memory(records: Vec<ImageRecord>) -> Result<InMemoryImageStore, ImageStoreError> {
    let mem = InMemoryImageStore::new();
    for record in records {
        mem.insert(record)?;
    }
    Ok(mem)
}

/// root 直下の記録ファイルを検査して読む。無ければ空。検査に反すれば `Corrupt`。
fn read_records(root: &Path) -> Result<Vec<ImageRecord>, ImageStoreError> {
    let path = root.join(CRI_IMAGE_RECORDS_FILE_NAME);
    let lmeta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(ImageStoreError::Io),
    };
    let owner = std::fs::symlink_metadata(root)
        .map_err(|_| ImageStoreError::Io)?
        .uid();
    let max = MAX_IMAGE_RECORDS_FILE_BYTES as u64;
    if !lmeta.file_type().is_file()
        || lmeta.uid() != owner
        || lmeta.permissions().mode() & 0o022 != 0
        || lmeta.len() > max
    {
        return Err(ImageStoreError::Corrupt);
    }
    let file = File::open(&path).map_err(|_| ImageStoreError::Io)?;
    let fmeta = file.metadata().map_err(|_| ImageStoreError::Io)?;
    if (fmeta.dev(), fmeta.ino()) != (lmeta.dev(), lmeta.ino()) {
        return Err(ImageStoreError::Corrupt);
    }
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ImageStoreError::Io)?;
    decode_image_records(&bytes)
}

/// 一時ファイル → fsync → rename → ディレクトリの fsync。失敗したら一時ファイルを消す（最善努力）。
///
/// 失敗時は rename の前後を `published` で区別する（rename 後は永続側が新しい内容になっている）。
fn write_atomically(root: &Path, bytes: &[u8], ops: WriteOps) -> Result<(), WriteFailure> {
    let tmp: PathBuf = root.join(format!(
        "{TMP_PREFIX}{}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let mut published = false;
    let result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        (ops.rename)(&tmp, &root.join(CRI_IMAGE_RECORDS_FILE_NAME))?;
        published = true;
        (ops.sync)(root)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(|_| WriteFailure {
        error: ImageStoreError::Io,
        published,
    })
}

/// [`write_atomically`] の失敗。`published` は rename が成功した後の失敗かどうか。
struct WriteFailure {
    error: ImageStoreError,
    published: bool,
}

/// 前回の書き込み途中の残骸（自前の接頭辞の通常ファイル）を消す。排他区間の中で呼ぶ。
fn sweep_leftover_tmp(root: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(root)?.take(SWEEP_MAX_ENTRIES) {
        let entry = entry?;
        let is_tmp = entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with(TMP_PREFIX));
        if is_tmp && entry.file_type().is_ok_and(|t| t.is_file()) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! 往復・空・壊れた記録の fail-closed・oci との共存・読み直し（CRI-1・CRI-2・OCI-7）。

    use std::os::unix::fs::symlink;

    use fandhe_container_cri::image_pull::{ImagePuller, PullError, PullRequest, PulledImage};
    use fandhe_container_cri::image_service::CriImageService;
    use fandhe_container_cri::runtime::v1::{self, image_service_server::ImageService as _};
    use tonic::{Code, Request};

    use super::*;
    use crate::test_root::{TestRoot, test_root};

    struct FixedPuller(PulledImage);

    impl ImagePuller for FixedPuller {
        fn pull(&self, _request: &PullRequest) -> Result<PulledImage, PullError> {
            Ok(self.0.clone())
        }
    }

    fn id_a() -> String {
        format!("sha256:{}", "a".repeat(64))
    }

    fn pulled_a() -> PulledImage {
        PulledImage {
            id: id_a(),
            repo_tags: vec!["docker.io/library/busybox:1.36".to_owned()],
            repo_digests: vec![
                "docker.io/library/busybox@sha256:1111".to_owned(),
                "docker.io/library/busybox@sha256:2222".to_owned(),
            ],
            size: 4096,
        }
    }

    fn rec(id: &str, tag: &str) -> ImageRecord {
        ImageRecord::new(id, vec![tag.to_owned()], vec![], 10).expect("record")
    }

    fn scratch(tag: &str) -> TestRoot {
        test_root("fcpc-imginv", tag)
    }

    fn pull_request() -> Request<v1::PullImageRequest> {
        Request::new(v1::PullImageRequest {
            image: Some(v1::ImageSpec {
                image: "docker.io/library/busybox:1.36".to_owned(),
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    fn write_records_file(root: &Path, bytes: &[u8]) -> PathBuf {
        let p = root.join(CRI_IMAGE_RECORDS_FILE_NAME);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .expect("create");
        f.write_all(bytes).expect("write");
        p
    }

    /// CRI-1・CRI-2・OCI-7: pull したイメージが、開き直した別の service の ListImages / ImageStatus に同じ値で出る。
    #[tokio::test]
    async fn cri1_cri2_pulled_image_survives_reopen() {
        let dir = scratch("reopen");
        let a = Arc::new(PersistentImageStore::open(&dir).expect("open a"));
        let svc_a =
            CriImageService::with_store(a.clone()).with_puller(Arc::new(FixedPuller(pulled_a())));
        let resp = svc_a.pull_image(pull_request()).await.expect("pull");
        assert_eq!(resp.into_inner().image_ref, id_a());
        let before = svc_a
            .list_images(Request::new(v1::ListImagesRequest::default()))
            .await
            .expect("list a")
            .into_inner()
            .images;
        drop(svc_a);
        drop(a);

        let b = Arc::new(PersistentImageStore::open(&dir).expect("open b"));
        let svc_b = CriImageService::with_store(b);
        let after = svc_b
            .list_images(Request::new(v1::ListImagesRequest::default()))
            .await
            .expect("list b")
            .into_inner()
            .images;
        assert_eq!(after.len(), 1);
        assert_eq!(after, before);
        assert_eq!(after[0].id, id_a());
        assert_eq!(after[0].repo_tags, vec!["docker.io/library/busybox:1.36"]);
        assert_eq!(
            after[0].repo_digests,
            vec![
                "docker.io/library/busybox@sha256:1111".to_owned(),
                "docker.io/library/busybox@sha256:2222".to_owned()
            ]
        );
        assert_eq!(after[0].size, 4096);
        let status = svc_b
            .image_status(Request::new(v1::ImageStatusRequest {
                image: Some(v1::ImageSpec {
                    image: "docker.io/library/busybox:1.36".to_owned(),
                    ..Default::default()
                }),
                ..Default::default()
            }))
            .await
            .expect("status")
            .into_inner();
        assert_eq!(status.image.expect("image").id, id_a());
    }

    fn multi_arch_pull(index: &str, tag: &str, repo: &str) -> PulledImage {
        // 補助（プラットフォーム）digest は全桁 0 で、辞書順では top-level（index）より前に来る。
        PulledImage {
            id: id_a(),
            repo_tags: vec![format!("{repo}:{tag}")],
            repo_digests: vec![
                format!("{repo}@sha256:{}", index.repeat(64)),
                format!("{repo}@sha256:{}", "0".repeat(64)),
            ],
            size: 4096,
        }
    }

    /// OCI-1・CRI-2・#4178: multi-arch の統合後も、top-level 区間が先、補助区間が後の並びが書いて読み直しても変わらない。
    /// 補助 digest が辞書順で top-level より前になる fixture で、全体を 1 本に並べ直す誤りを検出する。
    #[tokio::test]
    async fn cri2_oci1_multi_arch_digest_order_survives_reopen() {
        let dir = scratch("order");
        let a = Arc::new(PersistentImageStore::open(&dir).expect("open a"));
        for (index, repo) in [
            ("f", "docker.io/library/busybox"),
            ("e", "registry.example/mirror/busybox"),
        ] {
            let svc = CriImageService::with_store(a.clone())
                .with_puller(Arc::new(FixedPuller(multi_arch_pull(index, "1.36", repo))));
            svc.pull_image(pull_request()).await.expect("pull");
        }
        let list = |store: Arc<PersistentImageStore>| async move {
            CriImageService::with_store(store)
                .list_images(Request::new(v1::ListImagesRequest::default()))
                .await
                .expect("list")
                .into_inner()
                .images
        };
        let before = list(a.clone()).await;
        drop(a);
        let b = Arc::new(PersistentImageStore::open(&dir).expect("open b"));
        let after = list(b.clone()).await;
        assert_eq!(after, before);
        let h = |c: &str, repo: &str| format!("{repo}@sha256:{}", c.repeat(64));
        let (d, m) = (
            "docker.io/library/busybox",
            "registry.example/mirror/busybox",
        );
        let expected = vec![h("f", d), h("e", m), h("0", d), h("0", m)];
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].repo_digests, expected);
        assert_eq!(
            after[0].repo_tags,
            vec![
                "docker.io/library/busybox:1.36".to_owned(),
                "registry.example/mirror/busybox:1.36".to_owned()
            ]
        );
        let got = b
            .get("docker.io/library/busybox:1.36")
            .expect("get")
            .expect("present");
        assert_eq!(got.top_level_digests().to_vec(), vec![h("f", d), h("e", m)]);
        assert_eq!(got.auxiliary_digests().to_vec(), vec![h("0", d), h("0", m)]);
        assert_eq!(got.repo_digests()[0], h("f", d));
    }

    /// 窓への注入用: publish 済みの合図を出し、解放まで待ってから成功を返す puller。
    struct PublishThenWait {
        published: std::sync::Mutex<std::sync::mpsc::Sender<()>>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl ImagePuller for PublishThenWait {
        fn pull(&self, _request: &PullRequest) -> Result<PulledImage, PullError> {
            let _ = self.published.lock().expect("lock").send(());
            let _ = self
                .release
                .lock()
                .expect("lock")
                .recv_timeout(std::time::Duration::from_secs(10));
            Ok(multi_arch_pull("f", "1.36", "docker.io/library/busybox"))
        }
    }

    /// CRI-2・OCI-7・REPAIR-5・#4178: publish と upsert の間で RPC が取り消されても、取り消し後の ListImages が
    /// 永続在庫を別に開いた service の ListImages と一致し、空でない（稼働中に不一致が残らない）。
    #[tokio::test]
    async fn cri2_oci7_pull_cancelled_between_publish_and_upsert_matches_persistent_store() {
        let dir = scratch("window");
        let (published_tx, published_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let store = Arc::new(PersistentImageStore::open(&dir).expect("open"));
        let svc = Arc::new(CriImageService::with_store(store).with_puller(Arc::new(
            PublishThenWait {
                published: std::sync::Mutex::new(published_tx),
                release: std::sync::Mutex::new(release_rx),
            },
        )));
        let first = {
            let svc = svc.clone();
            tokio::spawn(async move { svc.pull_image(pull_request()).await })
        };
        tokio::task::spawn_blocking(move || {
            published_rx.recv_timeout(std::time::Duration::from_secs(10))
        })
        .await
        .expect("join")
        .expect("publish reached");
        first.abort();
        let _ = first.await;
        release_tx.send(()).expect("release");
        let list = |s: Arc<CriImageService>| async move {
            s.list_images(Request::new(v1::ListImagesRequest::default()))
                .await
                .expect("list")
                .into_inner()
                .images
        };
        // worker の登録の完了まで有界に待つ。
        let mut live = Vec::new();
        for _ in 0..200 {
            live = list(svc.clone()).await;
            if !live.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].id, id_a());
        let reopened = Arc::new(CriImageService::with_store(Arc::new(
            PersistentImageStore::open(&dir).expect("reopen"),
        )));
        assert_eq!(list(reopened).await, live);
    }

    /// CRI-2: 空の root は空の一覧。開いただけではファイルを作らず、最初の upsert 後は 0600 の通常ファイル。
    #[test]
    fn cri2_empty_root_lists_nothing() {
        let dir = scratch("empty");
        let store = PersistentImageStore::open(&dir).expect("open");
        assert_eq!(store.list().expect("list"), vec![]);
        let file = dir.join(CRI_IMAGE_RECORDS_FILE_NAME);
        assert!(!file.exists());
        store.upsert(rec("sha256:aaa", "t:1")).expect("upsert");
        let m = std::fs::symlink_metadata(&file).expect("meta");
        assert!(m.file_type().is_file());
        assert_eq!(m.permissions().mode() & 0o777, 0o600);
    }

    /// OCI-7・CRI-2: 壊れた記録は空にせず Internal。上書きもしない。
    #[tokio::test]
    async fn cri2_oci7_corrupt_records_fail_closed() {
        let dir = scratch("corrupt");
        let file = write_records_file(&dir, b"{ not json");
        let store = Arc::new(PersistentImageStore::open(&dir).expect("open"));
        let svc = CriImageService::with_store(store.clone())
            .with_puller(Arc::new(FixedPuller(pulled_a())));
        let list = svc
            .list_images(Request::new(v1::ListImagesRequest::default()))
            .await
            .expect_err("list");
        assert_eq!(list.code(), Code::Internal);
        assert_eq!(list.message(), "image store failure");
        let status = svc
            .image_status(Request::new(v1::ImageStatusRequest {
                image: Some(v1::ImageSpec {
                    image: "x".to_owned(),
                    ..Default::default()
                }),
                ..Default::default()
            }))
            .await
            .expect_err("status");
        assert_eq!(status.code(), Code::Internal);
        let pull = svc.pull_image(pull_request()).await.expect_err("pull");
        assert_eq!(pull.code(), Code::Internal);
        assert_eq!(std::fs::read(file).expect("read"), b"{ not json");
    }

    /// OCI-7・SEC-1: symlink・group 書き込み可・ディレクトリの記録ファイルも Corrupt。
    #[test]
    fn cri2_oci7_unsafe_record_files_fail_closed() {
        let dir = scratch("unsafe-link");
        let target = dir.join("elsewhere");
        std::fs::write(&target, br#"{"version":1,"images":[]}"#).expect("target");
        symlink(&target, dir.join(CRI_IMAGE_RECORDS_FILE_NAME)).expect("symlink");
        let s = PersistentImageStore::open(&dir).expect("open");
        assert_eq!(s.list(), Err(ImageStoreError::Corrupt));

        let dir = scratch("unsafe-mode");
        let f = write_records_file(&dir, br#"{"version":1,"images":[]}"#);
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o620)).expect("chmod");
        let s = PersistentImageStore::open(&dir).expect("open");
        assert_eq!(s.list(), Err(ImageStoreError::Corrupt));
        assert_eq!(
            s.upsert(rec("sha256:a", "t:1")),
            Err(ImageStoreError::Corrupt)
        );

        let dir = scratch("unsafe-dir");
        std::fs::create_dir(dir.join(CRI_IMAGE_RECORDS_FILE_NAME)).expect("mkdir");
        let s = PersistentImageStore::open(&dir).expect("open");
        assert_eq!(s.get("x"), Err(ImageStoreError::Corrupt));
    }

    /// `dir` の oci の在庫に、config が `config` の manifest（digest は `m` の 64 桁）をタグつきで載せる。
    fn publish(dir: &Path, m: char, config: &str) {
        use fandhe_container_oci::image_management::{ImageTagSource, ManifestComposition, TagKey};
        use fandhe_container_oci::reference::{RegistryHost, Repository, Tag};
        let oci = OciImageStore::open(dir).expect("oci open");
        let manifest = Digest::parse(&format!("sha256:{}", m.to_string().repeat(64))).expect("m");
        let comp = ManifestComposition::new(Digest::parse(config).expect("config"), vec![]);
        let key = TagKey::new(
            RegistryHost::parse("registry.example").expect("host"),
            Repository::parse("lib/app").expect("repo"),
            Tag::parse("published").expect("tag"),
        );
        let mut guard = oci.lock().expect("oci lock");
        guard
            .register_manifest(manifest.clone(), comp.expect("comp"))
            .expect("register manifest");
        guard
            .tag_image(&ImageTagSource::Manifest(manifest), key)
            .expect("publish");
    }

    /// `publish` のタグ（記録のタグにも使う）。
    const PUBLISHED: &str = "registry.example/lib/app:published";

    /// `dir` の oci の在庫のタグ（昇順）と manifest の数。
    fn inventory(dir: &Path) -> (Vec<String>, usize) {
        let oci = OciImageStore::open(dir).expect("oci open");
        let guard = oci.lock().expect("oci lock");
        let mut tags: Vec<String> = guard.tags().map(|(k, _)| k.to_string()).collect();
        tags.sort();
        (tags, guard.manifests().count())
    }

    /// `publish` した manifest（config は `id_a()`）と、そのタグの記録を入れたストア。
    fn published_store(tag: &str) -> (TestRoot, PersistentImageStore) {
        let dir = scratch(tag);
        publish(&dir, 'e', &id_a());
        let s = PersistentImageStore::open(&dir).expect("open");
        s.upsert(rec(&id_a(), PUBLISHED)).expect("upsert");
        (dir, s)
    }

    fn id_b() -> String {
        format!("sha256:{}", "b".repeat(64))
    }

    /// manifest のある記録 `id_a()` と、在庫に manifest の無い記録 `gone` を持つ、突き合わせの有効なストア。
    fn store_with_gone(tag: &str, gone: &str) -> (TestRoot, PersistentImageStore) {
        let (dir, s) = published_store(tag);
        s.upsert(rec(gone, "registry.example/lib/gone:1"))
            .expect("upsert gone");
        (dir, s.with_published_check())
    }

    fn ids(s: &PersistentImageStore) -> Vec<String> {
        let list = s.list().expect("list");
        list.iter().map(|r| r.id().to_owned()).collect()
    }

    /// OCI-7・CRI-1・CRI-2（#4264）: manifest の無い記録だけを落とし、開き直しても戻らない。2 回目は何も落とさない。
    #[test]
    fn oci7_cri2_4264_reconcile_drops_only_records_without_manifest() {
        let (dir, s) = store_with_gone("reconcile", &id_b());
        assert_eq!(ids(&s), vec![id_a(), id_b()]);
        assert_eq!(s.reconcile_with_inventory(), Ok(1));
        assert_eq!(ids(&s), vec![id_a()]);
        assert_eq!(s.reconcile_with_inventory(), Ok(0));
        let reopened = PersistentImageStore::open(&dir).expect("reopen");
        assert_eq!(ids(&reopened), vec![id_a()]);
    }

    /// OCI-7・CRI-2（#4264）: 在庫が壊れている・在庫ファイルが無い・image ID が digest でないときは記録を落とさない。
    #[test]
    fn oci7_cri2_4264_reconcile_keeps_records_when_unsure() {
        let (dir, s) = store_with_gone("reconcile-unsure", &id_b());
        let before = std::fs::read(dir.join(CRI_IMAGE_RECORDS_FILE_NAME)).expect("records");
        let inventory = dir.join(IMAGE_INVENTORY_FILE_NAME);
        std::fs::write(&inventory, b"{broken").expect("corrupt inventory");
        assert_eq!(s.reconcile_with_inventory(), Err(ImageStoreError::Io));
        assert_eq!(ids(&s), vec![id_a(), id_b()]);
        std::fs::remove_file(&inventory).expect("remove inventory");
        assert_eq!(s.reconcile_with_inventory(), Ok(0));
        assert_eq!(ids(&s), vec![id_a(), id_b()]);
        let after = std::fs::read(dir.join(CRI_IMAGE_RECORDS_FILE_NAME)).expect("records");
        assert_eq!(after, before);

        let (_dir, s) = store_with_gone("reconcile-odd-id", "not-a-digest");
        assert_eq!(s.reconcile_with_inventory(), Ok(0));
        assert_eq!(ids(&s), vec!["not-a-digest".to_owned(), id_a()]);
    }

    /// OCI-7・CRI-2（#4264）: 該当の無い `remove` の区間で落とした記録を書けなくても `Absent` のままで、表示からは消える。
    /// 永続側は元のまま残り、次の突き合わせで揃う。
    #[test]
    fn oci7_cri2_4264_drop_write_failure_does_not_change_the_result() {
        let (dir, s) = store_with_gone("reconcile-wfail", &id_b());
        let before = std::fs::read(dir.join(CRI_IMAGE_RECORDS_FILE_NAME)).expect("records");
        let ops = WriteOps {
            rename: |_, _| Err(std::io::Error::other("injected")),
            ..PRODUCTION_OPS
        };
        // 明示の突き合わせは、書けなければ失敗を返し、表示も元のまま。
        assert_eq!(s.reconcile_with(ops), Err(ImageStoreError::Io));
        assert_eq!(ids(&s), vec![id_a(), id_b()]);
        let r = s.remove_with("registry.example/lib/none:1", None, ops);
        assert_eq!(r, Ok(RemoveOutcome::Absent));
        assert_eq!(ids(&s), vec![id_a()]);
        let after = std::fs::read(dir.join(CRI_IMAGE_RECORDS_FILE_NAME)).expect("records");
        assert_eq!(after, before);
        assert_eq!(s.reconcile_with_inventory(), Ok(1));
        let reopened = PersistentImageStore::open(&dir).expect("reopen");
        assert_eq!(ids(&reopened), vec![id_a()]);
    }

    #[derive(Debug, Default)]
    struct Cap(Mutex<Vec<(OciOpKind, OciOpOutcome)>>);
    impl OciOpRecorder for Cap {
        fn record_oci_op(&self, sample: &OciOpSample) {
            let mut v = self.0.lock().expect("cap");
            v.push((sample.kind(), sample.outcome()));
        }
    }

    impl Cap {
        fn outcomes(&self, kind: OciOpKind) -> Vec<OciOpOutcome> {
            let v = self.0.lock().expect("cap");
            v.iter()
                .filter(|(k, _)| *k == kind)
                .map(|(_, o)| *o)
                .collect()
        }
    }

    /// REPAIR-4・OCI-7（#4264）: 突き合わせは、落とした・変更なし・書けないのどれでも成否を 1 件ずつ記録する。
    #[test]
    fn repair4_oci7_4264_reconcile_is_recorded() {
        let (dir, _) = store_with_gone("reconcile-rec", &id_b());
        let cap = Arc::new(Cap::default());
        let s = PersistentImageStore::open_with_recorder(&dir, cap.clone())
            .expect("open")
            .with_published_check();
        let ops = WriteOps {
            rename: |_, _| Err(std::io::Error::other("injected")),
            ..PRODUCTION_OPS
        };
        assert_eq!(s.reconcile_with(ops), Err(ImageStoreError::Io));
        assert_eq!(s.reconcile_with_inventory(), Ok(1));
        assert_eq!(s.reconcile_with_inventory(), Ok(0));
        let got = cap.outcomes(OciOpKind::ReconcileImageRecords);
        let (ok, ng) = (OciOpOutcome::Success, OciOpOutcome::Failure);
        assert_eq!(got, vec![ng, ok, ok]);
    }

    /// `publish` のタグを oci の `image rm` で外す（CLI と同じ手順。plugin-cri の記録には触らない）。
    fn rm_outside(dir: &Path) {
        let oci = OciImageStore::open(dir).expect("oci open");
        let manifest = Digest::parse(&format!("sha256:{}", "e".repeat(64))).expect("m");
        let (opts, none) = (ImageRmOptions::default(), StoppedContainers::new());
        oci.lock()
            .expect("oci lock")
            .execute_image_rm(dir, &ImageRmTarget::Manifest(manifest), &opts, &none)
            .expect("image rm");
    }

    /// OCI-7・CRI-1・CRI-2（#4264）: 稼働中に外で消えた manifest を次の読み取りで見つける。記録ファイルは書かず、
    /// 次の突き合わせで揃う。
    #[test]
    fn oci7_cri1_4264_read_sees_manifest_removed_outside() {
        let (dir, s) = published_store("refresh");
        let s = s.with_published_check();
        assert_eq!(ids(&s), vec![id_a()]);
        let before = std::fs::read(dir.join(CRI_IMAGE_RECORDS_FILE_NAME)).expect("records");
        rm_outside(&dir);
        assert_eq!(s.get(PUBLISHED), Ok(None));
        assert_eq!(ids(&s), Vec::<String>::new());
        let after = std::fs::read(dir.join(CRI_IMAGE_RECORDS_FILE_NAME)).expect("records");
        assert_eq!(after, before);
        assert_eq!(s.reconcile_with_inventory(), Ok(1));
        let reopened = PersistentImageStore::open(&dir).expect("reopen");
        assert_eq!(ids(&reopened), Vec::<String>::new());
    }

    /// OCI-7・REPAIR-5（#4264）: ほかが `@lock` を持つ間の読み取りは待たずに今の表示を返し、外れた後の読み取りで揃う。
    #[test]
    fn oci7_repair5_4264_read_does_not_wait_for_the_lock() {
        let (dir, _) = published_store("refresh-busy");
        let cap = Arc::new(Cap::default());
        let s = PersistentImageStore::open_with_recorder(&dir, cap.clone())
            .expect("open")
            .with_published_check();
        assert_eq!(ids(&s), vec![id_a()]);
        rm_outside(&dir);
        let other = OciImageStore::open(&dir).expect("oci open");
        let held = other.lock().expect("hold");
        assert_eq!(ids(&s), vec![id_a()]);
        drop(held);
        assert_eq!(ids(&s), Vec::<String>::new());
        // 最初の読み取りと外れた後の 2 件だけで、取り合いは数えない。
        let ok = OciOpOutcome::Success;
        assert_eq!(cap.outcomes(OciOpKind::ReconcileImageRecords), vec![ok, ok]);
    }

    /// OCI-7・REPAIR-4（#4264）: 記録を読み直せなければ今の表示を返し、失敗を 1 件記録する。直れば次の読み取りで揃う。
    #[test]
    fn oci7_repair4_4264_failed_reread_keeps_view_and_is_recorded() {
        let (dir, _) = published_store("refresh-corrupt");
        let cap = Arc::new(Cap::default());
        let s = PersistentImageStore::open_with_recorder(&dir, cap.clone())
            .expect("open")
            .with_published_check();
        let file = dir.join(CRI_IMAGE_RECORDS_FILE_NAME);
        let good = std::fs::read(&file).expect("records");
        rm_outside(&dir);
        std::fs::write(&file, b"broken").expect("break");
        assert_eq!(ids(&s), vec![id_a()]);
        std::fs::write(&file, good).expect("restore");
        assert_eq!(ids(&s), Vec::<String>::new());
        let (ok, ng) = (OciOpOutcome::Success, OciOpOutcome::Failure);
        assert_eq!(cap.outcomes(OciOpKind::ReconcileImageRecords), vec![ng, ok]);
    }

    /// OCI-7（#4264）: 在庫が変わらなければ記録を読み直さない（自分の書き込みの後も含む）。記録ファイルを消しても
    /// 表示が変わらないことで確かめる。
    #[test]
    fn oci7_4264_unchanged_inventory_is_not_reread() {
        let (dir, s) = published_store("refresh-same");
        let s = s.with_published_check();
        s.upsert(rec(&id_a(), PUBLISHED)).expect("upsert");
        std::fs::remove_file(dir.join(CRI_IMAGE_RECORDS_FILE_NAME)).expect("remove records");
        assert_eq!(ids(&s), vec![id_a()]);
        publish(&dir, 'f', &id_b());
        assert_eq!(ids(&s), Vec::<String>::new());
    }

    const FAILING_RM: ImageRmFn = |_, _, _, _| {
        Err(OciError::new(
            fandhe_container_oci::error::OciErrorCode::Internal,
            "injected",
        ))
    };

    /// OCI-7・CRI-2（#5708）: 記録の rename の後で失敗しても、記録は外れているので在庫のタグと manifest も外す。
    #[test]
    fn oci7_cri2_5708_post_publish_failure_still_untags_inventory() {
        let (dir, s) = published_store("rm-postpub-inv");
        let sync = |_: &Path| Err(std::io::Error::other("injected"));
        let r = s.remove_with(
            PUBLISHED,
            None,
            WriteOps {
                sync,
                ..PRODUCTION_OPS
            },
        );
        assert_eq!(r, Err(ImageStoreError::Io));
        assert_eq!(s.list().expect("list"), vec![]);
        assert_eq!(inventory(&dir), (vec![], 0));
    }

    /// OCI-7・CRI-2（#5708）: 記録の rename の前で失敗したら、記録も在庫も変えない。
    #[test]
    fn oci7_cri2_5708_pre_publish_failure_keeps_record_and_inventory() {
        let (dir, s) = published_store("rm-prepub-inv");
        let rename = |_: &Path, _: &Path| Err(std::io::Error::other("injected"));
        let r = s.remove_with(
            PUBLISHED,
            None,
            WriteOps {
                rename,
                ..PRODUCTION_OPS
            },
        );
        assert_eq!(r, Err(ImageStoreError::Io));
        assert_eq!(s.list().expect("list"), vec![rec(&id_a(), PUBLISHED)]);
        assert_eq!(inventory(&dir), (vec![PUBLISHED.to_owned()], 1));
    }

    /// OCI-7・CRI-2（#5708）: 在庫の外しが失敗しても記録の削除は成功のまま、在庫は残り、警告 1 行に最初のコードと件数を出す。
    #[test]
    fn oci7_cri2_5708_image_rm_failure_keeps_remove_ok_and_warns() {
        use fandhe_container_oci::image_management::{ImageTagSource, TagKey};
        let (dir, s) = published_store("rm-untag-fail");
        let failing = WriteOps {
            image_rm: FAILING_RM,
            ..PRODUCTION_OPS
        };
        let removed = RemoveOutcome::Removed { id: id_a() };
        assert_eq!(s.remove_with(PUBLISHED, None, failing), Ok(removed));
        assert_eq!(s.list().expect("list"), vec![]);
        assert_eq!(inventory(&dir), (vec![PUBLISHED.to_owned()], 1));
        // 2 つのタグがどちらも外せなければ `failed` は 2。
        let other = "registry.example/lib/app:other";
        let oci = OciImageStore::open(&dir).expect("oci open");
        let r = ImageReference::parse(other).expect("parse");
        let Reference::Tag(t) = r.reference() else {
            panic!("tag");
        };
        let key = TagKey::new(r.registry().clone(), r.repository().clone(), t.clone());
        let m = Digest::parse(&format!("sha256:{}", "e".repeat(64))).expect("m");
        oci.tag_image(&ImageTagSource::Manifest(m), key)
            .expect("tag");
        let record = ImageRecord::new(id_a(), vec![PUBLISHED.into(), other.into()], vec![], 1);
        let mut guard = oci.lock().expect("oci lock");
        let line = untag_oci_inventory(
            &mut guard,
            oci.root(),
            &record.expect("record"),
            &NoopOciOpRecorder,
            FAILING_RM,
        );
        assert_eq!(
            line.as_deref(),
            Some(
                r#"{"level":"warn","event":"remove_image_inventory","error":"INTERNAL","failed":2}"#
            )
        );
    }

    /// OCI-7・CRI-2（#5708）: 記録の digest が在庫に無い multi-arch の index を指すときは NotFound として飛ばし、
    /// タグと manifest は外して警告を出さない。
    #[test]
    fn oci7_cri2_5708_index_digest_is_skipped_and_others_removed() {
        let dir = scratch("rm-index");
        publish(&dir, 'e', &id_a());
        let index = format!("registry.example/lib/app@sha256:{}", "9".repeat(64));
        let record = ImageRecord::new(id_a(), vec![PUBLISHED.into()], vec![index], 1).expect("rec");
        let oci = OciImageStore::open(&dir).expect("oci open");
        let mut guard = oci.lock().expect("oci lock");
        let line = untag_oci_inventory(
            &mut guard,
            oci.root(),
            &record,
            &NoopOciOpRecorder,
            PRODUCTION_OPS.image_rm,
        );
        drop(guard);
        assert_eq!(line, None);
        assert_eq!(inventory(&dir), (vec![], 0));
    }

    /// REPAIR-4（#5709）: `RemoveImage` の在庫の外しは、渡した記録先に `OciOpKind::RemoveImage` の成功を 1 件残す。
    #[test]
    fn repair4_5709_inventory_removal_is_recorded() {
        let dir = scratch("rm-recorded");
        publish(&dir, 'e', &id_a());
        let cap = Arc::new(Cap::default());
        let s = PersistentImageStore::open_with_recorder(&dir, cap.clone()).expect("open");
        s.upsert(rec(&id_a(), PUBLISHED)).expect("upsert");
        s.remove(PUBLISHED).expect("remove");
        let rm = cap.outcomes(OciOpKind::RemoveImage);
        assert_eq!(rm, vec![OciOpOutcome::Success]);
        assert_eq!(inventory(&dir), (vec![], 0));
    }

    /// OCI-7・CRI-2（#5424）: 検査つきの `upsert` は、config の違う manifest しか無い・digest として読めない ID を
    /// `NotPublished` で拒み、ファイルを書かない。config の合う manifest があれば書ける。
    #[test]
    fn oci7_cri2_published_check_rejects_other_config_and_bad_id() {
        let dir = scratch("published-check");
        publish(&dir, 'e', &format!("sha256:{}", "b".repeat(64)));
        let store = PersistentImageStore::open(&dir)
            .expect("open")
            .with_published_check();
        let file = dir.join(CRI_IMAGE_RECORDS_FILE_NAME);
        let other = rec(&id_a(), "t:1");
        assert_eq!(store.upsert(other), Err(ImageStoreError::NotPublished));
        let bad = rec("sha256:aaa", "t:1");
        assert_eq!(store.upsert(bad), Err(ImageStoreError::NotPublished));
        assert!(!file.exists());
        publish(&dir, 'f', &id_a());
        store.upsert(rec(&id_a(), "t:1")).expect("upsert");
        assert_eq!(store.list().expect("list"), vec![rec(&id_a(), "t:1")]);
    }

    /// OCI-7・CRI-2（#5424）: 記録が既にあるとき、検査で拒んだ `upsert` は記録（メモリ・永続とも）を変えない。
    #[test]
    fn oci7_cri2_published_check_rejection_keeps_existing_record() {
        let dir = scratch("published-keep");
        let seed = PersistentImageStore::open(&dir).expect("seed");
        seed.upsert(rec(&id_a(), "t:1")).expect("upsert");
        drop(seed);
        let store = PersistentImageStore::open(&dir)
            .expect("open")
            .with_published_check();
        assert_eq!(
            store.upsert(rec(&id_a(), "t:2")),
            Err(ImageStoreError::NotPublished)
        );
        assert_eq!(store.list().expect("list"), vec![rec(&id_a(), "t:1")]);
        let reopened = PersistentImageStore::open(&dir).expect("reopen");
        assert_eq!(reopened.list().expect("list"), vec![rec(&id_a(), "t:1")]);
    }

    /// OCI-7: oci の ImageStore と同じ root で共存する。自前の残骸は open が消し、oci は触れない。
    #[test]
    fn oci7_coexists_with_oci_store() {
        let dir = scratch("coexist");
        let seed = PersistentImageStore::open(&dir).expect("seed");
        seed.upsert(rec("sha256:aaa", "t:1")).expect("upsert");
        drop(seed);
        let leftover = dir.join(format!("{TMP_PREFIX}1-1"));
        std::fs::write(&leftover, b"x").expect("leftover");

        let oci = OciImageStore::open(&dir).expect("oci open");
        {
            let _g = oci.lock().expect("oci lock");
        }
        oci.recover_stale_pulls().expect("recover");
        assert!(leftover.exists(), "oci must not touch the cri leftovers");

        let store = PersistentImageStore::open(&dir).expect("reopen");
        assert!(!leftover.exists());
        assert_eq!(store.list().expect("list").len(), 1);
    }

    /// CRI-2・OCI-7: rename 後のディレクトリ fsync が失敗しても、永続側は新しい内容になっているため、
    /// メモリ表示も新しい対応へ揃い（古いタグの対応を使い続けない）、`Io` を返す。再起動後の見え方とも一致する。
    #[test]
    fn cri2_oci7_post_publish_sync_failure_resyncs_view() {
        let dir = scratch("postpub");
        let s = PersistentImageStore::open(&dir).expect("open");
        s.upsert(rec("sha256:aaa", "t:1")).expect("first");
        let r = s.upsert_with(
            rec("sha256:bbb", "t:1"),
            WriteOps {
                sync: |_| Err(std::io::Error::other("injected")),
                ..PRODUCTION_OPS
            },
        );
        assert_eq!(r, Err(ImageStoreError::Io));
        assert_eq!(s.get("t:1").expect("get").expect("rec").id(), "sha256:bbb");
        drop(s);
        let again = PersistentImageStore::open(&dir).expect("reopen");
        assert_eq!(
            again.get("t:1").expect("get").expect("rec").id(),
            "sha256:bbb"
        );
    }

    /// CRI-2: upsert は排他区間でファイルを読み直す。別の store の書き込みを落とさない。
    #[test]
    fn cri2_upsert_rereads_disk() {
        let dir = scratch("reread");
        let a = PersistentImageStore::open(&dir).expect("a");
        let b = PersistentImageStore::open(&dir).expect("b");
        a.upsert(rec("sha256:aaa", "t:a")).expect("a upsert");
        b.upsert(rec("sha256:bbb", "t:b")).expect("b upsert");
        let c = PersistentImageStore::open(&dir).expect("c");
        let ids: Vec<String> = c
            .list()
            .expect("list")
            .iter()
            .map(|r| r.id().to_owned())
            .collect();
        assert_eq!(ids, vec!["sha256:aaa", "sha256:bbb"]);
    }

    fn two_image_service(dir: &Path) -> (Arc<PersistentImageStore>, CriImageService) {
        let store = Arc::new(PersistentImageStore::open(dir).expect("open"));
        store
            .upsert(
                ImageRecord::new(
                    "sha256:aaa",
                    vec!["reg/a:1".into(), "reg/a:latest".into()],
                    vec!["reg/a@sha256:11".into()],
                    4096,
                )
                .expect("a"),
            )
            .expect("upsert a");
        store
            .upsert(
                ImageRecord::new("sha256:bbb", vec!["reg/b:2".into()], vec![], 2048).expect("b"),
            )
            .expect("upsert b");
        let svc = CriImageService::with_store(store.clone());
        (store, svc)
    }

    async fn images(svc: &CriImageService) -> Vec<v1::Image> {
        svc.list_images(Request::new(v1::ListImagesRequest::default()))
            .await
            .expect("list")
            .into_inner()
            .images
    }

    async fn image_status(svc: &CriImageService, r: &str) -> Option<v1::Image> {
        svc.image_status(Request::new(v1::ImageStatusRequest {
            image: Some(v1::ImageSpec {
                image: r.to_owned(),
                ..Default::default()
            }),
            ..Default::default()
        }))
        .await
        .expect("status")
        .into_inner()
        .image
    }

    async fn remove_image(svc: &CriImageService, r: &str) -> Result<(), Code> {
        svc.remove_image(Request::new(v1::RemoveImageRequest {
            image: Some(v1::ImageSpec {
                image: r.to_owned(),
                ..Default::default()
            }),
        }))
        .await
        .map(|_| ())
        .map_err(|s| s.code())
    }

    /// CRI-1・CRI-2・OCI-7: 2 イメージが再起動後も同じ ID・タグ・サイズで ListImages / ImageStatus に出る。
    #[tokio::test]
    async fn cri1_cri2_two_images_survive_reopen_with_same_status() {
        let dir = scratch("two-reopen");
        let (store, svc) = two_image_service(&dir);
        let before = images(&svc).await;
        let status_before = (
            image_status(&svc, "reg/a:1").await,
            image_status(&svc, "reg/b:2").await,
        );
        drop((svc, store));

        let (_s2, svc2) = {
            let s = Arc::new(PersistentImageStore::open(&dir).expect("reopen"));
            (s.clone(), CriImageService::with_store(s))
        };
        let after = images(&svc2).await;
        assert_eq!(after.len(), 2);
        assert_eq!(after, before);
        let a = image_status(&svc2, "reg/a:1").await.expect("a");
        assert_eq!((a.id.as_str(), a.size), ("sha256:aaa", 4096));
        assert_eq!(a.repo_tags, vec!["reg/a:1", "reg/a:latest"]);
        let b = image_status(&svc2, "reg/b:2").await.expect("b");
        assert_eq!((b.id.as_str(), b.size), ("sha256:bbb", 2048));
        assert_eq!(
            (Some(a), Some(b)),
            (status_before.0.clone(), status_before.1.clone())
        );
    }

    /// CRI-1・CRI-2・OCI-7: RemoveImage は記録ごと（全タグ）外し、再起動後も戻らない。残りは変わらない。
    #[tokio::test]
    async fn cri1_cri2_remove_image_persists_across_reopen() {
        let dir = scratch("rm-reopen");
        let (store, svc) = two_image_service(&dir);
        let b_before = image_status(&svc, "reg/b:2").await.expect("b");
        assert_eq!(remove_image(&svc, "reg/a:1").await, Ok(()));
        for phase in 0..2 {
            let svc = if phase == 0 {
                CriImageService::with_store(store.clone())
            } else {
                CriImageService::with_store(Arc::new(
                    PersistentImageStore::open(&dir).expect("reopen"),
                ))
            };
            let list = images(&svc).await;
            assert_eq!(list.len(), 1, "phase {phase}");
            assert_eq!(list[0].id, "sha256:bbb");
            for gone in ["reg/a:1", "reg/a:latest", "sha256:aaa", "reg/a@sha256:11"] {
                assert!(image_status(&svc, gone).await.is_none(), "{gone}");
            }
            assert_eq!(image_status(&svc, "reg/b:2").await, Some(b_before.clone()));
        }
    }

    /// CRI-2: 存在しない参照の RemoveImage は成功し、ファイルを書き換えない。再起動後も同じ。
    #[tokio::test]
    async fn cri2_remove_image_absent_is_idempotent_across_reopen() {
        let dir = scratch("rm-absent");
        let empty = Arc::new(PersistentImageStore::open(&dir).expect("open"));
        let svc = CriImageService::with_store(empty);
        assert_eq!(remove_image(&svc, "reg/none:1").await, Ok(()));
        assert!(!dir.join(CRI_IMAGE_RECORDS_FILE_NAME).exists());
        drop(svc);

        let dir = scratch("rm-absent2");
        let (_store, svc) = two_image_service(&dir);
        let file = dir.join(CRI_IMAGE_RECORDS_FILE_NAME);
        let bytes = std::fs::read(&file).expect("read");
        assert_eq!(remove_image(&svc, "reg/none:1").await, Ok(()));
        assert_eq!(remove_image(&svc, "reg/none:1").await, Ok(()));
        assert_eq!(std::fs::read(&file).expect("read"), bytes);
        let reopened = CriImageService::with_store(Arc::new(
            PersistentImageStore::open(&dir).expect("reopen"),
        ));
        assert_eq!(remove_image(&reopened, "reg/none:1").await, Ok(()));
        assert_eq!(images(&reopened).await.len(), 2);
    }

    /// CRI-2・OCI-7: rename 前の失敗はメモリも永続側も元のまま（食い違わない）。一時ファイルも残らない。
    #[test]
    fn cri2_oci7_remove_pre_publish_failure_keeps_view_and_disk() {
        let dir = scratch("rm-prepub");
        let s = PersistentImageStore::open(&dir).expect("open");
        s.upsert(rec("sha256:aaa", "t:a")).expect("a");
        s.upsert(rec("sha256:bbb", "t:b")).expect("b");
        let r = s.remove_with(
            "t:a",
            None,
            WriteOps {
                rename: |_, _| Err(std::io::Error::other("injected")),
                ..PRODUCTION_OPS
            },
        );
        assert_eq!(r, Err(ImageStoreError::Io));
        assert_eq!(s.list().expect("list").len(), 2);
        let leftovers = std::fs::read_dir(&dir)
            .expect("dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(TMP_PREFIX))
            .count();
        assert_eq!(leftovers, 0);
        drop(s);
        let again = PersistentImageStore::open(&dir).expect("reopen");
        assert_eq!(again.list().expect("list").len(), 2);
    }

    /// CRI-2・OCI-7・#4177: 短縮名の削除は 1 回の排他区間で解決する。正規化形に当たれば消し、どちらにも当たらなければ他の記録を残す。
    #[test]
    fn cri2_oci7_remove_resolving_uses_canonical_in_one_commit() {
        let dir = scratch("rm-resolving");
        let s = PersistentImageStore::open(&dir).expect("open");
        s.upsert(rec("sha256:aaa", "docker.io/library/busybox:1.36"))
            .expect("a");
        assert_eq!(
            s.remove_resolving("nomatch", Some("docker.io/library/other:1")),
            Ok(RemoveOutcome::Absent)
        );
        assert_eq!(s.list().expect("list").len(), 1);
        assert_eq!(
            s.remove_resolving("busybox:1.36", Some("docker.io/library/busybox:1.36")),
            Ok(RemoveOutcome::Removed {
                id: "sha256:aaa".to_owned()
            })
        );
        assert!(s.list().expect("list").is_empty());
    }

    /// CRI-2・OCI-7: rename 後のディレクトリ fsync の失敗では、メモリ表示が新しい内容へ揃い、再起動後と一致する。
    #[test]
    fn cri2_oci7_remove_post_publish_failure_resyncs_view() {
        let dir = scratch("rm-postpub");
        let s = PersistentImageStore::open(&dir).expect("open");
        s.upsert(rec("sha256:aaa", "t:a")).expect("a");
        s.upsert(rec("sha256:bbb", "t:b")).expect("b");
        let r = s.remove_with(
            "t:a",
            None,
            WriteOps {
                sync: |_| Err(std::io::Error::other("injected")),
                ..PRODUCTION_OPS
            },
        );
        assert_eq!(r, Err(ImageStoreError::Io));
        let ids = |st: &PersistentImageStore| -> Vec<String> {
            st.list()
                .expect("list")
                .iter()
                .map(|r| r.id().to_owned())
                .collect()
        };
        assert_eq!(ids(&s), vec!["sha256:bbb"]);
        drop(s);
        assert_eq!(
            ids(&PersistentImageStore::open(&dir).expect("reopen")),
            vec!["sha256:bbb"]
        );
    }

    /// CRI-2: 別の store が先に消した記録の remove は成功（Absent）し、メモリ表示が永続側へ揃う。
    #[test]
    fn cri2_remove_rereads_disk_and_converges() {
        let dir = scratch("rm-reread");
        let a = PersistentImageStore::open(&dir).expect("a");
        a.upsert(rec("sha256:aaa", "t:a")).expect("upsert");
        let b = PersistentImageStore::open(&dir).expect("b");
        assert_eq!(
            b.remove("t:a"),
            Ok(RemoveOutcome::Removed {
                id: "sha256:aaa".into()
            })
        );
        assert_eq!(a.list().expect("stale view").len(), 1);
        assert_eq!(a.remove("t:a"), Ok(RemoveOutcome::Absent));
        assert_eq!(a.list().expect("converged"), vec![]);
    }

    /// OCI-7・CRI-2: 壊れた記録で開いたストアの remove は Corrupt（RPC は Internal）。ファイルは上書きしない。
    #[tokio::test]
    async fn cri2_oci7_remove_on_corrupt_store_fails_closed() {
        let dir = scratch("rm-corrupt");
        let file = write_records_file(&dir, b"{ not json");
        let store = Arc::new(PersistentImageStore::open(&dir).expect("open"));
        assert_eq!(store.remove("x"), Err(ImageStoreError::Corrupt));
        let svc = CriImageService::with_store(store);
        assert_eq!(remove_image(&svc, "x").await, Err(Code::Internal));
        assert_eq!(std::fs::read(file).expect("read"), b"{ not json");
    }
}

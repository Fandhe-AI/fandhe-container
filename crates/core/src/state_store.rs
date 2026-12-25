//! ファイルベースの `StateStore` 既定実装（TASK-31.1・OCI-5・CRI-7・PLUG-1）。
//!
//! # 役割と呼び出し元
//!
//! [`crate::traits::StateStore`] の core 側既定実装。常駐デーモンを持たない（CORE-1）ため、状態は
//! ファイルシステム上の `state.json` に置き、CLI・supervisor（TASK-157）など別プロセスが同じ
//! ディレクトリを直接読み書きする。`oci_runtime::create` / `start` は `&dyn StateStore` として
//! 本実装を受け取る想定。別実装（分散ストア等）は plugin として差し替えられる（PLUG-1）。
//!
//! # 配置（OCI-5。TASK-31.h1）
//!
//! ```text
//! <root>/                 0700。root 実行は /run/fandhe-container、rootless は
//!                         $XDG_RUNTIME_DIR/fandhe-container（未設定なら fail-closed）
//! ├── @lock               ストア全体の排他用ロックファイル
//! ├── @revision           次に払い出す revision（10 進 ASCII）
//! ├── @audit.log          監査ログ（`FileAuditSink` が追記。TASK-163 追補・#1594。open 後にのみ作られる）
//! ├── @container-logs/    コンテナログ（supervisor が書く・CLI の logs が読む。ストアは触れない。#1543・SUP-7）
//! ├── @supervisor-logs/   supervisor の構造化ログ（supervisor が書く。ストアは触れない。#2067・REPAIR-4）
//! ├── @sock/              バックエンド plugin の socket（既定のルートのときだけ同じ場所になる。`plugin_backend` が作る。
//! │                       ストアは触れない。[`PLUGIN_SOCKET_SUBDIR`]。PLUG-12）
//! ├── @plugin-net/        plugin-net の socket（supervisor の `net_plugin_rpc` が作る。ストアは触れない。PLUG-12）
//! ├── .cri/images/        イメージストア（plugin-cri の pull と CLI の `--image-root` の既定。ストアは触れない。
//! │                       [`CRI_IMAGE_STORE_SUBDIR`]。OCI-7・#4776）
//! └── <id>/state.json     ContainerId をそのままパス要素に使う
//! ```
//!
//! メタデータ名は `ContainerId` の許容文字に含まれない `@` で始め、コンテナ ID と衝突させない。
//! 「レコードが存在する」とは `<id>/state.json` が通常ファイルとして存在することを指し、
//! `state.json` のない `<id>/` はクラッシュの残骸として存在しないものと扱う。
//!
//! # 排他・不可分性・信頼境界
//!
//! - 5 メソッドはすべて「プロセス内 `Mutex` → `@lock` の `try_lock`（上限 [`STATE_LOCK_TIMEOUT`]、超えたら `Timeout`。REPAIR-5）」
//!   を取ってから読み書きする
//! - CLI と supervisor は別プロセスから同じ `state.json` を書く（常駐デーモンなし。CORE-1・TASK-157.9・SUP-1）。
//!   排他は上記の `@lock` が担い、同じ ID への同時 `update` は直列化され、後着は古い `expected_revision` のため
//!   `FAILED_PRECONDITION` になる（黙って上書きしない）。
//!   後着側は `get` で最新の revision を取り直して再試行する（再試行の方針は呼び出し側の責務）。
//!   同じプロセスが続けて取り直すときは、解放から `LOCK_HANDOFF_GAP`
//!   を空けて別プロセスへ譲る（待ち順の仕組みが無く飢えるため。期限は変わらない。複数の待ち手の間の FIFO
//!   は保証しない）。ロックはストア全体で 1 つで、保持は 1 操作の間だけ。保持プロセスが死ねば OS が解放する
//! - 既存のエントリ（`@lock`・`@revision`・`state.json`・fsync するディレクトリ）は `O_NOFOLLOW | O_NONBLOCK`
//!   で開き（`open_nowait`）、開いた実体の種別を fstat で確かめる。FIFO 等に置き換わっていても `open(2)`
//!   自体が相手を待って止まらない（REPAIR-5）
//! - revision は `@revision` のハイウォーターマークから払い出し、レコードより先に書く。
//!   クラッシュしても欠番になるだけで再利用しない。`@revision` は新規ストアの `open` が `@lock` より先に（hard_link
//!   で不可分に）初期化し、後から消えた場合は採番履歴を確認できないためレコードの有無によらず
//!   fail-closed（`Internal`）
//! - 破損レコード（JSON 破損・ociVersion 不正・ID 不一致・状態と PID の矛盾等に加え、`<id>` がディレクトリでない・
//!   `state.json` が通常ファイルでない等のファイル種別の異常）は revision を照合できないため通常の `delete`
//!   では消せない。管理操作 `find_corrupted` / `purge_corrupted` で特定・回復する。破損・異常なレコードが 1
//!   件でもあれば `list` はどのページでも失敗する（fail-closed）
//! - 書き込み（`write_file_replacing`。TASK-31.2・OCI-5）は同じディレクトリの一意名の一時ファイル（`<name>.tmp-<pid>-<seq>`。
//!   `O_EXCL` で作成）へ書いて fsync してから `rename` し、ディレクトリも fsync する。
//!   読み手は旧値か新値だけを見る（トレイト契約 4）。書き込み・fsync・rename の失敗時は一時ファイルを消す。
//!   強制終了（SIGKILL 等）で残った一時ファイルは、`@lock` 保持下の次の書き込み・採番（ルートの `@revision`
//!   はインスタンスごとの初回採番のみ。採番ごとの全走査を避ける）・`remove_record` で掃除する
//!   （`sweep_temp_residue`）。全書き込みは `@lock` 保持下で行うため、ロック中に見える一時ファイルは書き込み途中の
//!   ものではなく残骸である。ロックなしで動く `@revision` 初期化の一時ファイル（`@revision.init-` 接頭辞）は
//!   一致しないため掃除対象外。ライフサイクル操作（create / start / delete）経由の `state.json` の内容・存在・
//!   権限の照合は結合テスト `tests/state_store.rs`（TASK-31.3）が担う
//! - 状態ルートは信頼境界として扱う（`bundle` のすり替えは `start` の起動先のすり替えになるため。SEC-1・PLUG-12
//!   と同じ姿勢）。symlink・所有者不一致を拒否し、状態ルートと `<id>/` は既存のものも 0700 に限る（group / other
//!   の権限ビットがあれば `PermissionDenied`）。祖先は group / other 書き込み不可（sticky 付きは許可）を求める
//! - `@lock` は start の起動権の所有ロック（`oci_runtime` の `BundleLock`。bundle ディレクトリの `flock`。TASK-29.3・CORE-2）
//!   とは独立している。start は `BundleLock` を保持したまま `update` を呼び、`@lock` はその内側で取って解放する。
//!   本ストアは `BundleLock` を取らないため、ロック順序の逆転（デッドロック）は起きない
//! - エラーメッセージは固定の英語文言のみで、パス・errno を含めない
//!
//! # 対応プラットフォーム（Linux・macOS。Windows は fail-closed）
//!
//! - Linux: 所有者 = 実効 UID・権限ビット（0700）・祖先の書き込み権限・symlink 拒否で信頼境界を検査する
//! - macOS（#2247・OCI-5・SEC-4・CLI-1）: Linux と同じ検査に加え、状態ルート・`<id>/`・祖先に拡張 ACL
//!   が付いていたら中身を解釈せずに拒否する（ACL は mode bits を迂回して他者に書き込みを許せるため）。実効 UID・
//!   `O_NOFOLLOW | O_NONBLOCK`・ACL の検出は `sys/macos.rs` の薄いラッパー。
//!   制約: 既定で deny の ACL が付いた場所（ホームディレクトリ等）の下には状態ルートを置けない。
//!   既定の状態ルート（[`StateRoot::resolve`]）は Linux のみで、macOS
//!   ホストは既定を持たない恒久の拒否（上書き指定が必須で、無ければ `FailedPrecondition`。OCI-5・SEC-4・
//!   `docs/design/macos-state-root.md`）
//! - Windows ホスト: [`FileStateStore::open`] は何も作らずに `FailedPrecondition` で**設計上恒久的に**拒否する（OCI-5 (4)・WIN-1）。
//!   macOS / Windows の状態はゲスト VM 内の Linux パスに置く構成で（core・CLI・supervisor は WSL2 ゲスト内で動く。
//!   `docs/design/windows-execution-layout.md`）、ホストは状態を持たないため、所有者 SID・DACL の検査（Win32 FFI・`windows-sys`）
//!   は実装しない。Windows ホストで状態を持つ構成になったら再評価する（`docs/design/windows-state-store-acl.md`）。
//!   ホストは監査の記録先も持てない（`SinkFailed`）。既定の状態ルート（[`StateRoot::resolve`] の上書き指定なし）も
//!   macOS と同じく `FailedPrecondition` で拒否する
//! - Linux・macOS でも、`open(2)` フラグの値を `sys` が持たないアーキテクチャ（x86_64・aarch64 以外）では同様に
//!   `Unimplemented`
//!
//! macOS で `open` が通ると、監査の記録先（`FileAuditSink`）の主経路（fork による隔離・fd 相対 open。#2429）も動き、
//! 成功すれば記録が残る。代替経路は持たない（N-0・#2430）ため、主経路が失敗すると `SinkFailed` になる
//! （`docs/design/audit-non-linux.md`）。検査は `openat` 系の fd 基点ではなくパス基点で、TOCTOU の制約は Linux と同じ

use std::collections::{BTreeMap, BinaryHeap};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::audit_log::{AuditCoverage, AuditCoveragePolicy, CoverageLayer, KernelAuditLayerStatus};
use crate::capabilities::{Capability, CapabilitySet, ContainerCapabilities};
use crate::dev_mounts::ImplicitDevMount;
#[cfg(any(target_os = "linux", all(test, unix)))]
use crate::flock_release::LockRelease;
use crate::flock_release::release_lock_file;
#[cfg(all(test, unix))]
use crate::flock_release::release_lock_file_with;
use crate::launch_isolation::{
    AuditCoverageRecordOutcome, LaunchIsolationRecord, MAX_RECORDED_ID_EXTENTS, MAX_RECORDED_RULES,
    RecordedAuditCoverage, RecordedIdExtent, RecordedIdMapping, RecordedIdModel, RecordedLandlock,
    RecordedLandlockAudit, RecordedMountIdentity, RecordedRule, RecordedTarget, RootIdentity,
};
use crate::oci_runtime::MountDestination;
use crate::rlimits::{Rlimit, RlimitKind, Rlimits};
use crate::traits::{
    Annotations, CgroupPlacement, CgroupScope, ContainerId, ContainerInstance, ContainerState,
    ContainerStatus, CreateStateRequest, DeleteStateRequest, DeleteStateResponse, ErrorCode,
    ExitTime, ExplicitStop, GetStateRequest, HealthStatus, ImageRootfsOwnership, ImageRootfsRecord,
    ListStateRequest, RootfsOverlayOwner, RootfsOverlayRecord, StateList, StateListCursor,
    StateRecord, StateRevision, StateStore, SupervisionState, TerminationReason, TraitError,
    UpdateStateRequest,
};

/// 各コンテナの状態ファイル名（OCI-5）。
pub const STATE_FILE_NAME: &str = "state.json";

/// `state.json` として読み込む最大バイト数（無制限なメモリ確保の防止）。
pub const MAX_STATE_FILE_BYTES: u64 = 64 * 1024;

/// `bundle` の絶対パスとして受け付ける最大バイト数（Linux の `PATH_MAX`。TASK-31.1・OCI-5）。
///
/// シリアライズ前に検証し、`state.json` が [`MAX_STATE_FILE_BYTES`] を超えて書けても読めない
/// レコードになることを防ぐ（無制限確保の防止）。
pub const MAX_BUNDLE_PATH_BYTES: usize = 4096;

/// ファイルロックを待つ上限時間（REPAIR-5: 相手を無期限に待たない）。
pub const STATE_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// ロック再試行の間隔。
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(1);

/// 同じプロセスが `@lock` を解放してから取り直すまでに空ける最小の間隔（SUP-1・REPAIR-5）。
///
/// `@lock` には待ち順の仕組みが無く、別プロセス（CLI と supervisor。TASK-157.9）は
/// [`LOCK_RETRY_INTERVAL`] ごとにしか `try_lock` を打てない。連続して操作するプロセスが解放の
/// 数十 µs 後に取り直すと、その空き時間に当たらない待ち手が飢える。解放側が再試行間隔の 2 倍だけ
/// 譲れば、待ち手は少なくとも 1 回は `try_lock` を打てる。譲る時間は期限（`STATE_LOCK_TIMEOUT`）
/// までの残りで頭打ちにするため、待ちが無期限になることはない。複数の待ち手の間の FIFO は保証しない。
///
/// 間隔を長くすると get から update までの窓が延びて revision 競合（`FAILED_PRECONDITION`）が増える
/// （10ms では既存の同一 ID 競合試験が成立しなかった）ため、再試行間隔を 1ms に下げて間隔を 2ms に抑える。
/// 計測は `docs/design/measurements/state-lock-contention.md`。
const LOCK_HANDOFF_GAP: Duration = Duration::from_millis(2);

/// 状態ルートごとに、プロセス内の全インスタンスで共有する取得ゲート（SUP-1）。
///
/// 同じ状態ルートを開いた別インスタンス（CLI は複数回開く）の間でも、`@lock` の保持中は
/// 次の取得を待たせ、解放から `LOCK_HANDOFF_GAP` が経つまで取得させない。`held` はファイルロックの
/// 取得前から解放後（`StoreGuard` の drop）まで立て続け、解放時刻の確認と取得を原子的に直列化する。
#[derive(Debug, Default)]
struct RootGate {
    state: Mutex<GateState>,
}

#[derive(Debug, Default)]
struct GateState {
    held: bool,
    last_release: Option<Instant>,
}

impl RootGate {
    /// ゲートを取る。保持中、または解放から `LOCK_HANDOFF_GAP` 未満なら待つ。`deadline` で `Timeout`（REPAIR-5）。
    fn acquire(&self, deadline: Instant) -> Result<(), TraitError> {
        loop {
            let pause = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.held {
                    if Instant::now() >= deadline {
                        return Err(err(
                            ErrorCode::Timeout,
                            "timed out waiting for the state lock",
                        ));
                    }
                    LOCK_RETRY_INTERVAL
                } else {
                    let wait = handoff_wait(st.last_release, Instant::now(), deadline);
                    if wait.is_zero() {
                        st.held = true;
                        return Ok(());
                    }
                    wait
                }
            };
            std::thread::sleep(pause);
        }
    }

    /// ゲートを解放し、解放時刻を記録する。
    fn release(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.held = false;
        st.last_release = Some(Instant::now());
    }
}

/// 状態ルート（正規パス）から共有ゲートを引く。ルートごとに 1 つ作る。
///
/// 登録のたびに、利用中の参照がなく最後の解放から `LOCK_HANDOFF_GAP` が経ったエントリを回収する。
/// 状態ルートを削除して別のルートを繰り返し開くプロセスでメモリが増え続けないようにするため。
/// 解放直後のエントリは残すので、開き直した場合の引き渡し間隔は維持される。
fn root_gate(root: &Path) -> Arc<RootGate> {
    static GATES: Mutex<BTreeMap<PathBuf, Arc<RootGate>>> = Mutex::new(BTreeMap::new());
    let mut map = GATES.lock().unwrap_or_else(|e| e.into_inner());
    prune_idle_gates(&mut map, root, Instant::now());
    Arc::clone(map.entry(root.to_path_buf()).or_default())
}

/// 参照が `map` だけで、保持中でなく、解放から `LOCK_HANDOFF_GAP` 以上経ったゲートを取り除く。
///
/// 複製は `map` のロック下でしか行われないため、`strong_count == 1` の間は新たな参照が増えない。
/// `keep`（今から引くルート）は残す。
fn prune_idle_gates(map: &mut BTreeMap<PathBuf, Arc<RootGate>>, keep: &Path, now: Instant) {
    map.retain(|path, gate| {
        if path.as_path() == keep || Arc::strong_count(gate) > 1 {
            return true;
        }
        let st = gate.state.lock().unwrap_or_else(|e| e.into_inner());
        st.held
            || st
                .last_release
                .is_some_and(|released| now.saturating_duration_since(released) < LOCK_HANDOFF_GAP)
    });
}

/// 前回の解放から `LOCK_HANDOFF_GAP` が経つまでの残り時間を返す（結果は `deadline` までの残りで頭打ち）。
///
/// `FileStateStore::lock` が `@lock` の最初の `try_lock` の前に眠る長さを決める純関数。
/// 期限を過ぎていれば 0 を返し、期限切れの判定は `lock_file_until` に任せる（REPAIR-5）。
fn handoff_wait(last_release: Option<Instant>, now: Instant, deadline: Instant) -> Duration {
    let Some(released) = last_release else {
        return Duration::ZERO;
    };
    let elapsed = now.saturating_duration_since(released);
    let remaining_gap = LOCK_HANDOFF_GAP.saturating_sub(elapsed);
    remaining_gap.min(deadline.saturating_duration_since(now))
}

/// `state.json` に書く OCI Runtime Spec のバージョン。
const OCI_VERSION: &str = "1.2.0";

/// overlay の rootfs（契約 17）を持つ記録だけが書く `ociVersion`（古いバイナリが読めない印。#5395）。
///
/// 欄を足しただけでは、未知のキーを無視する古いバイナリが overlay なしで start してしまう。古いバイナリは
/// [`OCI_VERSION`] 以外を「unsupported ociVersion」の `Internal` で拒むため、start も書き戻しも起きない
/// （代償: 古いバイナリの list は全件で、delete もこの記録で失敗する。古いバイナリで purge しない）。
/// 欄を持たない記録は従来どおり [`OCI_VERSION`] で書く。
const OCI_VERSION_ROOTFS_OVERLAY: &str = "1.2.0+fandhe.rootfs-overlay";

/// `find_corrupted` が返す最大件数（無制限確保の防止）。
pub const MAX_CORRUPTED_REPORT: usize = 256;

/// ストア全体の排他に使うロックファイル名（状態ルート直下。TASK-157.9・OCI-5）。
///
/// 別プロセス（CLI・supervisor）が同じ状態ルートへ書く競合の試験が、保持側を再現するために
/// 参照する。名前のみの公開で、ロックの取得・解放・検査を迂回する API ではない。
pub const LOCK_FILE_NAME: &str = "@lock";

/// 状態ルートからイメージストア（oci の `ImageStore` の root）への相対パス（OCI-7・REPAIR-1）。
///
/// plugin-cri の pull・在庫（`<state_root>/.cri/images`）と、CLI の `--image-root` を省いたときの Linux の既定
/// （`docs/design/image-root-default.md`）が同じ位置を指すための単一の出所。本ストアはこのディレクトリを作らず触れない。
/// 先頭の `.` で `ContainerId` の状態ディレクトリと衝突しない。
pub const CRI_IMAGE_STORE_SUBDIR: &str = ".cri/images";
/// runtime directory からバックエンド plugin の socket の置き場への相対パス（PLUG-12）。
///
/// runtime directory は既定の状態ルートと同じ場所のため、`ContainerId` に使えない `@` で始めて一覧に混ぜない。
/// ストアより先に作られうるので、[`FileStateStore::open`] の新規ストアの判定ではこの名前だけを無視する。
pub(crate) const PLUGIN_SOCKET_SUBDIR: &str = "@sock";
const REVISION_FILE: &str = "@revision";
/// `@revision` の初期化途中の一時ファイル名の接頭辞（新規ストア判定で無視する）。
const REVISION_INIT_PREFIX: &str = "@revision.init-";
/// `@revision` として読み込む最大バイト数（u64 の 10 進表現は 20 桁）。
const MAX_REVISION_FILE_BYTES: u64 = 32;

fn err(code: ErrorCode, msg: &'static str) -> TraitError {
    TraitError::new(code, msg)
}

fn internal(msg: &'static str) -> TraitError {
    err(ErrorCode::Internal, msg)
}

/// 検証済みの状態ルート（絶対パス）。
///
/// 既定値の解決規則は OCI-5（TASK-31.h1）に従う。呼び出し元は CLI の `--root` 相当の指定を
/// `resolve` へ渡す。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateRoot(PathBuf);

impl StateRoot {
    /// 明示指定（`--root` 相当）から作る。絶対パスでなければ `InvalidArgument`。
    ///
    /// 要素から組み直して末尾の区切り文字・`.`・重複した区切り文字を取り除く（`link/` のような
    /// 末尾の区切り文字があると、Linux の `lstat` は最終要素の symlink を辿り、`verify_root` の
    /// symlink 検査をすり抜けるため。OCI-5）。`..` を含むパスは最終要素・祖先の検査対象が
    /// 字面と食い違うため `InvalidArgument` で拒否する。
    pub fn from_override(path: PathBuf) -> Result<Self, TraitError> {
        if !path.is_absolute() {
            return Err(err(
                ErrorCode::InvalidArgument,
                "state root must be an absolute path",
            ));
        }
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(err(
                ErrorCode::InvalidArgument,
                "state root must not contain parent directory components",
            ));
        }
        Ok(Self(path.components().collect()))
    }

    /// 上書き指定があればそれを、なければ既定（root: `/run/fandhe-container`、rootless:
    /// `$XDG_RUNTIME_DIR/fandhe-container`）を使う。
    ///
    /// 既定の解決は Linux のみ（ゲスト VM 内の Linux パスとして同じ規則を使う。OCI-5）。
    /// - macOS・Windows ホスト: 既定を持たない恒久の拒否（OCI-5・SEC-4・WIN-1）。上書き指定
    ///   （`--root`）が無ければ、環境変数も uid も見ずに `FailedPrecondition` と固定文言で拒否する
    ///   （`/tmp` 等への推測のフォールバックはしない。ERR-2）。
    pub fn resolve(override_root: Option<PathBuf>) -> Result<Self, TraitError> {
        if let Some(path) = override_root {
            return Self::from_override(path);
        }
        let host = DefaultRootHost::current();
        #[cfg(target_os = "linux")]
        let (is_root, xdg) = (
            crate::sys::effective_uid() == 0,
            std::env::var_os("XDG_RUNTIME_DIR"),
        );
        // Linux 以外は uid も環境変数も読まない（環境由来の値に依存しない）。
        #[cfg(not(target_os = "linux"))]
        let (is_root, xdg) = (false, None);
        resolve_default_for_host(host, is_root, xdg).map(Self)
    }

    /// 状態ルートのパスを返す。
    pub fn path(&self) -> &Path {
        &self.0
    }
}

/// 既定の状態ルートを OS 状態に依存せず決める純粋関数（3 OS でテストできるよう分離）。
///
/// `XDG_RUNTIME_DIR` が未設定・空・相対パスの rootless は `/tmp` 等へ落とさず
/// `FailedPrecondition` にする（fail-closed。ERR-2）。
/// 結果は [`StateRoot::from_override`] と同じ綴りに正規化し、`..` を含む値は拒否する
/// （省略と同じパスの明示が同じ答えになるように。CLI-1・#5283）。
fn resolve_default(
    is_root: bool,
    xdg_runtime_dir: Option<OsString>,
) -> Result<PathBuf, TraitError> {
    if is_root {
        return Ok(PathBuf::from("/run/fandhe-container"));
    }
    match xdg_runtime_dir.map(PathBuf::from) {
        Some(dir) if dir.is_absolute() => {
            if dir
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(err(
                    ErrorCode::FailedPrecondition,
                    "XDG_RUNTIME_DIR must not contain parent directory components",
                ));
            }
            Ok(dir
                .components()
                .collect::<PathBuf>()
                .join("fandhe-container"))
        }
        _ => Err(err(
            ErrorCode::FailedPrecondition,
            "XDG_RUNTIME_DIR must be set to an absolute path for rootless state",
        )),
    }
}

/// macOS ホストで既定の状態ルートを拒否するときの固定文言（`--root` が要ると分かる形。OCI-5）。
const MSG_MACOS_HOST_DEFAULT_ROOT_REFUSED: &str = "default state root is not defined on a macOS host by design; pass --root or use the Linux guest path";

/// Windows ホストで既定の状態ルートを拒否するときの固定文言（macOS と同じ形。OCI-5・WIN-1）。
const MSG_WINDOWS_HOST_DEFAULT_ROOT_REFUSED: &str = "default state root is not defined on a Windows host by design; pass --root or use the Linux guest path";

/// 既定の状態ルートを解決するときのホストの種類（`cfg` の値を引数にして 3 OS で試験できるようにする）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DefaultRootHost {
    /// Linux（ホストまたはゲスト内）。既定は [`resolve_default`]。
    LinuxGuest,
    /// macOS ホスト。既定を持たない恒久の拒否。
    MacosHost,
    /// Linux・macOS 以外（対応 3 OS では Windows だけ）。既定を持たない恒久の拒否
    /// （`docs/design/windows-state-store-acl.md`）。
    WindowsHost,
}

impl DefaultRootHost {
    /// ビルド対象の値。`cfg(target_os)` の分岐はここに局所化する（CLI-1）。
    const fn current() -> Self {
        if cfg!(target_os = "linux") {
            Self::LinuxGuest
        } else if cfg!(target_os = "macos") {
            Self::MacosHost
        } else {
            Self::WindowsHost
        }
    }
}

/// ホストの種類ごとに既定の状態ルートを決める純粋関数（[`StateRoot::resolve`] から呼ぶ。OCI-5・SEC-4）。
fn resolve_default_for_host(
    host: DefaultRootHost,
    is_root: bool,
    xdg_runtime_dir: Option<OsString>,
) -> Result<PathBuf, TraitError> {
    match host {
        DefaultRootHost::LinuxGuest => resolve_default(is_root, xdg_runtime_dir),
        DefaultRootHost::MacosHost => Err(err(
            ErrorCode::FailedPrecondition,
            MSG_MACOS_HOST_DEFAULT_ROOT_REFUSED,
        )),
        DefaultRootHost::WindowsHost => Err(err(
            ErrorCode::FailedPrecondition,
            MSG_WINDOWS_HOST_DEFAULT_ROOT_REFUSED,
        )),
    }
}

/// `<id>/state.json` の検査結果（内容の破損と、権限・I/O エラーを区別する）。
enum RecordHealth {
    /// レコードがない（残骸ディレクトリのみも含む）。
    Absent,
    /// 読めて内容も整合している。
    Healthy(Box<StateRecord>),
    /// 内容が使えない（JSON 破損・サイズ超過・ociVersion 不正・ID 不一致・状態と PID の矛盾）、
    /// またはファイル種別が異常（`<id>` がディレクトリでない・`state.json` が通常ファイルでない）。
    Corrupted(TraitError),
}

/// `list` の有界選択用に、レコードを ID の辞書順で比較するラッパー（同じルート内で ID は一意）。
struct ById(StateRecord);

impl PartialEq for ById {
    fn eq(&self, other: &Self) -> bool {
        self.0.id() == other.0.id()
    }
}

impl Eq for ById {}

impl PartialOrd for ById {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ById {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.id().as_str().cmp(other.0.id().as_str())
    }
}

/// `<id>/state.json` の場所の検査結果（`record_file`）。
enum RecordEntry {
    /// レコードがない（`<id>` がない、または残骸ディレクトリのみ）。
    Absent,
    /// `state.json` が通常ファイルとして存在する。
    File(PathBuf),
    /// ファイル種別の異常（`<id>` がディレクトリでない・`state.json` が通常ファイルでない）。
    /// 保持するエラーは get・list が返すもの。
    Malformed(TraitError),
}

/// ファイルベースの [`StateStore`] 実装。
#[derive(Debug)]
pub struct FileStateStore {
    root: PathBuf,
    /// プロセス内の排他と、その下で読み書きするインスタンス固有の状態。プロセス間は `@lock` の
    /// ファイルロックが担う。
    process_lock: Mutex<LockedState>,
    /// 同じ状態ルートを開いた全インスタンスで共有する取得ゲート。
    gate: Arc<RootGate>,
}

/// プロセス内ミューテックスで守る、インスタンス固有の状態。
#[derive(Debug, Default)]
struct LockedState {
    /// `@revision` として受け入れる最小値（巻き戻り検出の下限）。`None` は未確定で、次の採番で
    /// 全レコードを走査して確定する。以降は払い出しのたびに引き上げる（`allocate_revision`）。
    revision_floor: Option<u64>,
}

/// ロックの RAII ガード。drop でファイルロックとミューテックスが解放される。
///
/// `@lock` は drop で明示 unlock してから閉じる。`flock` は open file description（OFD）に付くため、
/// ロック保持中に fork した子が fd の複製を持つと、close だけでは子が exec・終了するまで解放されず、
/// 別の取得側が `STATE_LOCK_TIMEOUT` まで待って `Timeout` になる（OCI-5・REPAIR-5）。
struct StoreGuard<'a> {
    process: MutexGuard<'a, LockedState>,
    gate: Arc<RootGate>,
    /// drop で最初に明示 unlock して閉じる（`@lock` の解放）。`Option` なのは `Drop` で取り出すため。
    file: Option<File>,
}

/// unlock 失敗の固定ログ行（改行なし）。パス・errno・OS 由来の文字列は含めない。Linux 限定。
#[cfg(target_os = "linux")]
const UNLOCK_FAILED_LINE: &str = "{\"level\":\"warn\",\"event\":\"state_lock_unlock_failed\",\"lock\":\"@lock\",\"action\":\"closed\"}";

/// `UnlockFailed` のときだけ `out` へ固定行を待たずに出す（REPAIR-5）。`Unlocked` は何も出さず `None`。
///
/// gate を握ったまま呼ばれるため、止まる出力先へ書かない `exec::emit_diagnostic_line_to`
/// （AF_UNIX の socket にだけ `MSG_DONTWAIT` で 1 回送る）に限る。stderr が socket でなければ捨てられる。
///
/// # 非 Linux（macOS）では記録しない（OCI-5・REPAIR-3・REPAIR-4・REPAIR-5）
///
/// 方式は (B)「macOS では記録しないことを確定し、理由を残す」。延期の記録（件数）を core に置き終了時に
/// 期限つきで出す (A) は採らない。理由は次のとおり。
///
/// - macOS では unlock が失敗しても close でロックがすぐ外れる。`@lock` は std の `OpenOptions` で開き
///   `O_CLOEXEC` が付くため exec で引き継がれず、macOS の core で exec せずに fork する 2 経路
///   （`audit_log/file_sink.rs` の `run_isolated_until`・`audit_log/control_relay.rs` の `spawn_inner`）は
///   fork 直後に fd 3 以上を閉じる。fd の複製が残らず、Linux の行が説明する「遅れて外れる」事象が
///   起きない。根拠の挙動は `oci5_repair5_3471_release_continues_close_when_unlock_fails` が固定している
/// - Linux でも stderr が端末・pipe・通常ファイルならこの行は捨てられる（`exec/diagnostic.rs` の表）。
///   macOS にだけ延期記録を足すと Linux の端末より手厚くなり、扱いが揃わない
/// - Windows は `FileStateStore::open` が恒久的に拒否するため `StoreGuard` が作られない
/// - (A) は終了時の期限つき出力が CLI の `main.rs` の `plugin` feature の内側にしか無く、3 OS 共通の公開 API・
///   CLI の終了経路への配線・drop への試験用の継ぎ目が要り、core と cli にまたがって見合わない
///
/// 再評価の条件: macOS の core に `@lock` の fd の複製を閉じずに残す fork / spawn の経路が入ったとき、
/// macOS で unlock の失敗を実測したとき、core に終了時の延期出力の経路（PR #1757 と同等）が入ったとき。
#[cfg(target_os = "linux")]
fn report_lock_release_to(
    outcome: LockRelease,
    out: std::os::fd::BorrowedFd<'_>,
) -> Option<crate::exec::DiagnosticDelivery> {
    match outcome {
        LockRelease::Unlocked => None,
        LockRelease::UnlockFailed => Some(crate::exec::emit_diagnostic_line_to(
            out,
            UNLOCK_FAILED_LINE,
        )),
    }
}

impl Drop for StoreGuard<'_> {
    /// 解放の順序: `@lock` を明示 unlock して閉じる（失敗は固定ログを出して close を続ける。panic しない。
    /// macOS ではログを出さない）-> 共有ゲートを解放して時刻を記録する -> （フィールド drop で）
    /// プロセス内 `Mutex` を解放する。次の取得側が `LOCK_HANDOFF_GAP` を空けられるようにする。
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            let outcome = release_lock_file(file);
            #[cfg(target_os = "linux")]
            {
                use std::os::fd::AsFd as _;
                let _ = report_lock_release_to(outcome, std::io::stderr().as_fd());
            }
            // 非 Linux では記録しない判断（理由は `report_lock_release_to` の doc）。
            #[cfg(not(target_os = "linux"))]
            let _ = outcome;
        }
        self.gate.release();
    }
}

impl FileStateStore {
    /// 状態ルートを用意して検証する。
    ///
    /// ルートがなければ 0700 で作る。親ディレクトリは作らない（`/run` や
    /// `$XDG_RUNTIME_DIR` がなければ `NotFound`）。symlink・ディレクトリでないもの・
    /// 他ユーザー所有・group / other に権限ビットのある（0700 でない）ルートは `PermissionDenied`。
    /// Windows ホストでは何も作らずに `FailedPrecondition`（設計上の恒久拒否。状態はゲスト内の Linux
    /// パスに置く。macOS は拡張 ACL も拒否する。モジュール doc「対応プラットフォーム」）。
    pub fn open(root: StateRoot) -> Result<Self, TraitError> {
        // 副作用（ルートの作成）より前に拒否する。
        ensure_supported_platform()?;
        let path = root.0;
        let created = match private_dir_builder().create(&path) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(err(
                    ErrorCode::NotFound,
                    "parent of the state root does not exist",
                ));
            }
            Err(_) => return Err(internal("failed to create the state root")),
        };
        verify_root(&path)?;
        // 親パスの symlink を一度だけ解決して固定し、以降はその正規パスで操作する。
        // 祖先ディレクトリの書き込み権限も検査する（親すり替え対策。詳細は verify_ancestors）。
        let root = canonical_root(&path)?;
        verify_ancestors(&root)?;
        // 作ったルートの dirent を永続化する（クラッシュでルートごと消えないように）。
        if created && let Some(parent) = root.parent() {
            sync_dir(parent)?;
        }
        // 新規ストア（初期化途中の残骸 `@revision.init-*` と plugin の socket の置き場以外のエントリがない）だけ `@revision` を
        // 初期化する。`@lock` を作る前に `@revision` を確定させるため、初期化の途中失敗で
        // `@lock` だけが残って「空でない・高水位マークなし」の永久 fail-closed になることはない。
        // `@revision` が後から失われた場合は採番履歴を確認できないため、`allocate_revision` が
        // fail-closed にする（revision 再発行の防止。OCI-5）。
        let mut fresh = true;
        for entry in fs::read_dir(&root).map_err(|_| internal("failed to read the state root"))? {
            let entry = entry.map_err(|_| internal("failed to read the state root"))?;
            if !entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(REVISION_INIT_PREFIX) || n == PLUGIN_SOCKET_SUBDIR)
            {
                fresh = false;
                break;
            }
        }
        if fresh {
            init_revision_file(&root)?;
        }
        let gate = root_gate(&root);
        Ok(Self {
            root,
            process_lock: Mutex::new(LockedState::default()),
            gate,
        })
    }

    /// `open` が検査・正規化した状態ルート（`FileAuditSink::in_state_store` 専用）。
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    fn lock(&self) -> Result<StoreGuard<'_>, TraitError> {
        self.lock_until(Instant::now() + STATE_LOCK_TIMEOUT)
    }

    /// 絶対期限 `deadline` までロックを待つ（呼び出し元の期限を渡すための入口）。
    fn lock_until(&self, deadline: Instant) -> Result<StoreGuard<'_>, TraitError> {
        // プロセス内ミューテックスも有限時間で打ち切る（REPAIR-5）。毒化は状態がファイル側に
        // あるため無視して続行する。
        let process = loop {
            match self.process_lock.try_lock() {
                Ok(g) => break g,
                Err(std::sync::TryLockError::Poisoned(e)) => break e.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(err(
                            ErrorCode::Timeout,
                            "timed out waiting for the state lock",
                        ));
                    }
                    std::thread::sleep(LOCK_RETRY_INTERVAL);
                }
            }
        };
        // 同じ状態ルートの他インスタンスとも直列化し、直前の解放から間隔を空ける。
        self.gate.acquire(deadline)?;
        let mut guard = StoreGuard {
            process,
            gate: Arc::clone(&self.gate),
            file: None,
        };
        let path = self.root.join(LOCK_FILE_NAME);
        reject_symlink(&path)?;
        let mut opts = OpenOptions::new();
        opts.create(true).truncate(false).write(true);
        // state.json・@revision と同じ 0600 で作る（他ユーザーによるロック占有 DoS の防止）。
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        // FIFO 等に置き換わっていても open 自体で待たず（O_NONBLOCK）、開いた実体が通常ファイルで
        // なければ拒否する（REPAIR-5: 期限判定の前に無期限に止まらない）。
        let file = open_nowait(&path, &mut opts)
            .map_err(|_| internal("failed to open the state lock file"))?;
        if !file.metadata().is_ok_and(|m| m.is_file()) {
            return Err(internal("state lock file is not a regular file"));
        }
        lock_file_until(&file, deadline)?;
        guard.file = Some(file);
        Ok(guard)
    }

    fn record_dir(&self, id: &ContainerId) -> PathBuf {
        self.root.join(id.as_str())
    }

    /// `<id>/state.json` の場所をファイル種別で検査する（symlink は辿らない）。
    ///
    /// `<id>` がディレクトリでない（symlink・通常ファイル等）・`state.json` が通常ファイルでない
    /// （symlink・ディレクトリ等）は `Malformed`（get・list は失敗し、回復操作で消せる）。
    /// `<id>` の権限不備・所有者不一致と、検査自体の I/O エラーは `Err`（回復操作でも消さない。
    /// fail-closed）。
    fn record_file(&self, id: &ContainerId) -> Result<RecordEntry, TraitError> {
        let dir = self.record_dir(id);
        match fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() => verify_record_dir(&m, &dir)?,
            Ok(_) => {
                return Ok(RecordEntry::Malformed(err(
                    ErrorCode::PermissionDenied,
                    "state entry is not a directory",
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(RecordEntry::Absent),
            Err(_) => return Err(internal("failed to inspect the state directory")),
        }
        let file_path = dir.join(STATE_FILE_NAME);
        match fs::symlink_metadata(&file_path) {
            Ok(m) if m.is_file() => Ok(RecordEntry::File(file_path)),
            Ok(_) => Ok(RecordEntry::Malformed(internal(
                "state file is not a regular file",
            ))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(RecordEntry::Absent),
            Err(_) => Err(internal("failed to inspect the state file")),
        }
    }

    /// レコードを検査する。内容の不整合（JSON 破損・サイズ超過・ociVersion 不正・ID 不一致・
    /// 状態と PID の矛盾等）とファイル種別の異常（`record_file` の `Malformed`）は `Corrupted`、
    /// 権限・I/O 等の失敗は `Err`（破損とは区別する。権限・I/O エラーのレコードを回復操作で
    /// 消さないため）。
    fn inspect_record(&self, id: &ContainerId) -> Result<RecordHealth, TraitError> {
        let file_path = match self.record_file(id)? {
            RecordEntry::Absent => return Ok(RecordHealth::Absent),
            RecordEntry::Malformed(e) => return Ok(RecordHealth::Corrupted(e)),
            RecordEntry::File(path) => path,
        };
        let Some(bytes) = read_limited(&file_path, MAX_STATE_FILE_BYTES)? else {
            return Ok(RecordHealth::Corrupted(internal(
                "state file exceeds the size limit",
            )));
        };
        let Ok(dto) = serde_json::from_slice::<StateDto>(&bytes) else {
            return Ok(RecordHealth::Corrupted(internal("state file is corrupted")));
        };
        // 大文字小文字を区別しないファイルシステム（macOS の既定の APFS）では `Web` と `web` が同じ
        // ディレクトリに解決される。中身が「大文字小文字だけ違う別の ID」の健全な記録なら、破損では
        // なく ID の衝突なので `Err` で返す（`purge_corrupted` が他 ID の健全な記録を消さない。
        // IO-5・OCI-5。fail-closed）。埋め込み ID を基準にレコード全体（status・ociVersion 等）の
        // 整合性を検証し、通らないものは通常どおり破損として回復できるようにする。
        if dto.id != id.as_str() && dto.id.eq_ignore_ascii_case(id.as_str()) {
            let Ok(embedded) = ContainerId::new(dto.id.clone()) else {
                return Ok(RecordHealth::Corrupted(internal(
                    "state file is inconsistent",
                )));
            };
            return match dto.into_record(&embedded) {
                Ok(_) => Err(err(
                    ErrorCode::FailedPrecondition,
                    "state directory is shared with a container id that differs only in case",
                )),
                Err(e) => Ok(RecordHealth::Corrupted(e)),
            };
        }
        match dto.into_record(id) {
            Ok(record) => Ok(RecordHealth::Healthy(Box::new(record))),
            Err(e) => Ok(RecordHealth::Corrupted(e)),
        }
    }

    /// `<id>/state.json` を読む。存在しなければ `None`。内容が破損していれば `Internal`。
    fn read_record(&self, id: &ContainerId) -> Result<Option<StateRecord>, TraitError> {
        match self.inspect_record(id)? {
            RecordHealth::Absent => Ok(None),
            RecordHealth::Healthy(record) => Ok(Some(*record)),
            RecordHealth::Corrupted(e) => Err(e),
        }
    }

    /// `<id>/state.json` を削除し、空になれば `<id>/` も削除する（ロック保持下で呼ぶこと）。
    ///
    /// ファイル種別の異常（`record_file` の `Malformed`。`purge_corrupted` からのみ到達）も、
    /// データを持たないエントリに限って消す（回復で別用途のデータを壊さない。OCI-5）。
    ///
    /// - 消す: ストア自身の形式の `state.json`（通常ファイル）、symlink（リンク自体。リンク先は
    ///   辿らない）、FIFO 等の特殊ファイル、空ディレクトリの `state.json`
    /// - 消さずに `FailedPrecondition`: 通常ファイルの `<id>`（ストアが作らない形式で、中身の出所が
    ///   分からない）、中身のあるディレクトリの `state.json`。手動の管理操作に委ねる
    ///
    /// いずれも 0700・所有者検査済みの状態ルート配下のエントリに限り、再帰削除はしない。
    ///
    /// `sweep_control_socket` が真（`StateStore::delete` からのみ）のとき、`<id>/` に残った固定名
    /// `supervisor.sock` を検証してから消す（`sweep_stale_control_socket`。OCI-6・SUP-1）。
    /// `purge_corrupted` は生存確認の無い回復操作のため偽で、ソケットには触れない。
    fn remove_record(
        &self,
        id: &ContainerId,
        sweep_control_socket: bool,
    ) -> Result<(), TraitError> {
        let dir = self.record_dir(id);
        let dir_meta = fs::symlink_metadata(&dir)
            .map_err(|_| internal("failed to inspect the state directory"))?;
        if !dir_meta.is_dir() {
            if dir_meta.is_file() {
                return Err(err(
                    ErrorCode::FailedPrecondition,
                    "state entry is a regular file and must be removed manually",
                ));
            }
            fs::remove_file(&dir).map_err(|_| internal("failed to remove the state entry"))?;
            return sync_dir(&self.root);
        }
        let file = dir.join(STATE_FILE_NAME);
        let file_is_dir = fs::symlink_metadata(&file)
            .map_err(|_| internal("failed to inspect the state file"))?
            .is_dir();
        if file_is_dir {
            match fs::remove_dir(&file) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                    return Err(err(
                        ErrorCode::FailedPrecondition,
                        "state file is a non-empty directory and must be removed manually",
                    ));
                }
                Err(_) => return Err(internal("failed to remove the state file")),
            }
        } else {
            fs::remove_file(&file).map_err(|_| internal("failed to remove the state file"))?;
        }
        // 強制終了で残った state.json の一時ファイルがあると <id>/ を消せないため先に掃除する
        // （`@lock` 保持下で呼ばれる）。
        sweep_temp_residue(&dir, STATE_FILE_NAME)?;
        if sweep_control_socket {
            sweep_stale_control_socket(&dir);
        }
        // 削除（unlink）の永続化のため <id>/ を fsync する。ディレクトリ自体を消した場合は
        // その dirent の消失を永続化するため状態ルートも fsync する。
        sync_dir(&dir)?;
        match fs::remove_dir(&dir) {
            Ok(()) => sync_dir(&self.root)?,
            // 他の部品（PLUG-12 の UDS 等）がファイルを置いている場合は残す。レコードの
            // 有無は state.json で判定するため整合する。
            Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
            Err(_) => return Err(internal("failed to remove the state directory")),
        }
        Ok(())
    }

    /// 内容が破損しているレコードの ID を返す（管理操作。最大 [`MAX_CORRUPTED_REPORT`] 件）。
    ///
    /// 破損レコードが 1 件でもあると `list` は（どのページでも）fail-closed で失敗するため、
    /// 回復対象の特定に使う。回復は [`FileStateStore::purge_corrupted`]（OCI-5）。上限を超える
    /// 場合は走査順で打ち切るため、回復後に再度呼んで残りを得る。
    pub fn find_corrupted(&self) -> Result<Vec<ContainerId>, TraitError> {
        let _guard = self.lock()?;
        let entries =
            fs::read_dir(&self.root).map_err(|_| internal("failed to read the state root"))?;
        let mut found = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|_| internal("failed to read the state root"))?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(id) = ContainerId::new(&name) else {
                continue;
            };
            // 権限・I/O エラーのエントリは破損として列挙せず、エラーで返す（fail-closed）。
            if matches!(self.inspect_record(&id)?, RecordHealth::Corrupted(_)) {
                found.push(id);
                if found.len() >= MAX_CORRUPTED_REPORT {
                    break;
                }
            }
        }
        found.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        Ok(found)
    }

    /// 内容が破損した、またはファイル種別が異常なレコードを削除して回復する管理操作（OCI-5）。
    ///
    /// 破損レコードは revision を検証できないため、楽観的排他を持つ通常の
    /// `StateStore::delete` とは分離している。健全なレコードには使えず
    /// （`FailedPrecondition`）、存在しなければ `NotFound`。権限不備（`<id>` の 0700 以外・所有者
    /// 不一致）や I/O エラーで検査できないものは削除せず元のエラーを返す（fail-closed）。
    /// symlink はリンク自体だけを消し、通常ファイルの `<id>`・中身のあるディレクトリの `state.json`
    /// は消さずに `FailedPrecondition`（別用途のデータを壊さない。`remove_record`）。
    pub fn purge_corrupted(&self, id: &ContainerId) -> Result<DeleteStateResponse, TraitError> {
        let _guard = self.lock()?;
        match self.inspect_record(id)? {
            RecordHealth::Healthy(_) => {
                return Err(err(
                    ErrorCode::FailedPrecondition,
                    "state record is not corrupted",
                ));
            }
            RecordHealth::Absent => {
                return Err(err(ErrorCode::NotFound, "container state not found"));
            }
            RecordHealth::Corrupted(_) => {}
        }
        self.remove_record(id, false)?;
        Ok(DeleteStateResponse::new())
    }

    fn write_record(&self, record: &StateRecord) -> Result<(), TraitError> {
        let dto = StateDto::from_record(record)?;
        let bytes =
            serde_json::to_vec(&dto).map_err(|_| internal("failed to serialize the state"))?;
        if bytes.len() as u64 > MAX_STATE_FILE_BYTES {
            return Err(err(
                ErrorCode::InvalidArgument,
                "state file exceeds the size limit",
            ));
        }
        // 呼び出し元は `@lock` 保持下（sweep の安全性の前提）。
        let dir = self.record_dir(record.id());
        sweep_temp_residue(&dir, STATE_FILE_NAME)?;
        write_file_replacing(&dir, STATE_FILE_NAME, &bytes)
    }

    /// revision を 1 つ払い出し、上限値を先に永続化する（`guard` はこのストアのロック）。
    ///
    /// `existing` は更新対象の既存レコード。ハイウォーターマークがその revision 以下なら
    /// （巻き戻り等で `@revision` が古い）revision の再発行になるため fail-closed
    /// （`Internal`）にする。`@revision` はレコードより先に fsync 済みで置き換える
    /// （`write_file_replacing`）ため、クラッシュでは巻き戻らない。
    ///
    /// ストア全体の巻き戻り検出（全レコードの revision が `@revision` 未満であること）は、
    /// インスタンスごとの初回の採番でだけ全レコードを走査して下限（`revision_floor`）を確定し、
    /// 以降は下限との比較で行う（採番ごとの全件走査で連続作成が O(N²) になり、ロック保持時間が
    /// 伸びるのを避ける）。下限は自インスタンスが払い出した値で引き上げる。他インスタンスが
    /// 進めた範囲への巻き戻り（状態ルートの所有者による外部改変でしか起きない）は、次に開いた
    /// インスタンスの初回走査と、更新対象レコードとの比較（`existing`）で検出する。
    fn allocate_revision(
        &self,
        guard: &mut StoreGuard<'_>,
        existing: Option<&StateRecord>,
    ) -> Result<StateRevision, TraitError> {
        let path = self.root.join(REVISION_FILE);
        let current = match fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() => {
                let bytes = read_limited(&path, MAX_REVISION_FILE_BYTES)?
                    .ok_or_else(|| internal("revision file is corrupted"))?;
                let text = std::str::from_utf8(&bytes)
                    .map_err(|_| internal("revision file is corrupted"))?;
                let value: u64 = text
                    .trim()
                    .parse()
                    .map_err(|_| internal("revision file is corrupted"))?;
                StateRevision::from_raw(value)
            }
            Ok(_) => return Err(internal("revision file is not a regular file")),
            // 新規ストアの `@revision` は `open` が初期化する。ここで無ければ採番履歴が
            // 失われているため、レコードの有無によらず fail-closed（過去の revision の
            // 再発行を防ぐ）。
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(internal("revision high-water mark is missing"));
            }
            Err(_) => return Err(internal("failed to inspect the revision file")),
        };
        if let Some(rec) = existing
            && rec.revision().value() >= current.value()
        {
            return Err(internal("revision high-water mark is behind the record"));
        }
        // ストア全体で単調採番する契約のため、更新・新規作成を問わず `@revision` が下限
        // （全レコードの revision の最大値 + 1 と、自インスタンスが払い出した値）以上であることを
        // 確認する（`@revision` の巻き戻りで使用済み revision を別コンテナへ払い出さない。fail-closed）。
        let floor = match guard.process.revision_floor {
            Some(floor) => floor,
            None => {
                // `@revision` の一時ファイル残骸（強制終了で残ったもの）はインスタンスごとの
                // 初回採番（ルート全走査と同じ契機）でだけ `@lock` 保持下で掃除する。採番ごとに
                // ルートを走査するとコンテナ数 N で連続作成が O(N²) になりロック保持時間が伸びる
                // ため。他プロセスが後から残した残骸は次に開いたインスタンスの初回採番で回収する。
                sweep_temp_residue(&self.root, REVISION_FILE)?;
                let floor = match self.max_record_revision()? {
                    Some(max) => max
                        .checked_add(1)
                        .ok_or_else(|| internal("state revision overflowed"))?,
                    None => StateRevision::INITIAL.value(),
                };
                guard.process.revision_floor = Some(floor);
                floor
            }
        };
        if current.value() < floor {
            return Err(internal("revision high-water mark is behind the records"));
        }
        let next = current.next()?;
        write_file_replacing(
            &self.root,
            REVISION_FILE,
            next.value().to_string().as_bytes(),
        )?;
        guard.process.revision_floor = Some(next.value());
        Ok(current)
    }

    /// 全レコードの revision の最大値（レコードが無ければ `None`）。ロック保持下で呼ぶこと。
    fn max_record_revision(&self) -> Result<Option<u64>, TraitError> {
        let entries =
            fs::read_dir(&self.root).map_err(|_| internal("failed to read the state root"))?;
        let mut max: Option<u64> = None;
        for entry in entries {
            let entry = entry.map_err(|_| internal("failed to read the state root"))?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(id) = ContainerId::new(&name) else {
                continue;
            };
            // 読めないレコード（緩んだ権限・破損 state.json）は revision を採れないため走査から
            // 除外する。1 件の問題レコードが他コンテナの create / update を止めないようにし
            // （可用性）、単調性は `@revision` のハイウォーターマークで担保する。問題レコード
            // 自体は get / list / delete 側で検出・回復する。
            if let Ok(Some(rec)) = self.read_record(&id) {
                let v = rec.revision().value();
                max = Some(max.map_or(v, |m| m.max(v)));
            }
        }
        Ok(max)
    }
}

/// `root` 直下に名前が `name` と完全一致するエントリがあることを確認する。
///
/// 大文字小文字非区別 FS で別表記の残骸ディレクトリを `create` が再利用しないための検査。
/// 完全一致が無く、大文字小文字だけ違うエントリがあれば `FailedPrecondition` で拒否する
/// （名前は書き換えない。IO-5・OCI-5。fail-closed）。
fn ensure_exact_dir_name(root: &Path, name: &str) -> Result<(), TraitError> {
    let entries = fs::read_dir(root).map_err(|_| internal("failed to read the state root"))?;
    let mut case_variant = false;
    for entry in entries {
        let entry = entry.map_err(|_| internal("failed to read the state root"))?;
        let Some(found) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if found == name {
            return Ok(());
        }
        if found.eq_ignore_ascii_case(name) {
            case_variant = true;
        }
    }
    if case_variant {
        return Err(err(
            ErrorCode::FailedPrecondition,
            "leftover state directory differs only in case from the requested id",
        ));
    }
    // 列挙に現れない（競合で消えた等）場合は安全側に倒して拒否する。
    Err(err(
        ErrorCode::FailedPrecondition,
        "leftover state directory could not be confirmed",
    ))
}

impl StateStore for FileStateStore {
    fn host_state_root(&self) -> Option<&Path> {
        Some(&self.root)
    }

    fn create(&self, req: &CreateStateRequest) -> Result<StateRecord, TraitError> {
        check_bundle(req.bundle())?;
        let mut guard = self.lock()?;
        if self.read_record(req.id())?.is_some() {
            return Err(err(
                ErrorCode::AlreadyExists,
                "container state already exists",
            ));
        }
        let dir = self.record_dir(req.id());
        match private_dir_builder().create(&dir) {
            // 新しい `<id>/` の dirent を永続化する。`write_record` が fsync するのは `<id>/` の
            // 中身（state.json の rename）だけで、状態ルート側の dirent は含まないため、ここで
            // fsync しないと成功を返した後のクラッシュで `<id>/` ごとレコードが消え得る（OCI-5）。
            Ok(()) => sync_dir(&self.root)?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // 残骸ディレクトリの再利用。symlink などは read_record が拒否済みだが、
                // 種別を再確認してから書く（多重防御）。
                match fs::symlink_metadata(&dir) {
                    Ok(m) if m.is_dir() => verify_record_dir(&m, &dir)?,
                    _ => {
                        return Err(err(
                            ErrorCode::PermissionDenied,
                            "state entry is not a directory",
                        ));
                    }
                }
                // 大文字小文字を区別しない FS では、別表記の残骸（中断した create("Web") の空 `Web/`）に
                // 解決され得る。再利用すると `read_dir` の名前と記録の ID が食い違い、list 等が失敗する
                // ため、実ディレクトリ名が要求 ID と完全一致するときだけ再利用する（IO-5・OCI-5）。
                ensure_exact_dir_name(&self.root, req.id().as_str())?;
            }
            Err(_) => return Err(internal("failed to create the state directory")),
        }
        let revision = self.allocate_revision(&mut guard, None)?;
        let mut record =
            StateRecord::new(req.status().clone(), req.bundle().to_path_buf(), revision)?;
        // instance はこの create で割り当てた revision（トレイト契約 8。再利用されないため cgroup 名も
        // 削除・再作成をまたいで重ならない。TASK-30.3・OCI-6）。
        // インスタンス識別子も同じ revision（トレイト契約 16。CRI-5・SEC-1）。
        record = record.with_instance(ContainerInstance::from_raw(revision.value()));
        if let Some(scope) = req.cgroup_scope() {
            record = record.with_cgroup(CgroupPlacement::new(scope.clone(), revision));
        }
        // 監視状態は指定があればその値、なければ既定値（トレイト契約 9。SUP-1・TASK-157.2）。
        if let Some(sup) = req.supervision() {
            record = record.with_supervision(sup);
        }
        // label は指定があればその値、なければ空（トレイト契約 10。SUP-12・TASK-169.5.1）。
        if let Some(a) = req.annotations() {
            record = record.with_annotations(a.clone());
        }
        // launch 時の rlimit は指定があればその値、なければ記録しない（トレイト契約 11）。
        if let Some(r) = req.rlimits() {
            record = record.with_rlimits(r.clone());
        }
        // launch 時の分離の記録も同じ形（トレイト契約 12）。
        if let Some(l) = req.launch_isolation() {
            record = record.with_launch_isolation(l.clone());
        }
        // core が作った rootfs の記録も同じ形（トレイト契約 13。OCI-7）。
        if let Some(r) = req.image_rootfs() {
            record = record.with_image_rootfs(r.clone());
        }
        if let Some(r) = req.rootfs_overlay() {
            record = record.with_rootfs_overlay(r.clone());
        }
        self.write_record(&record)?;
        Ok(record)
    }

    fn update(&self, req: &UpdateStateRequest) -> Result<StateRecord, TraitError> {
        self.update_until(req, Instant::now() + STATE_LOCK_TIMEOUT)
    }

    /// ロックの待ちだけを `deadline`（既定の上限 [`STATE_LOCK_TIMEOUT`] のうち早い方）で打ち切る。取った後は `update` と同じ。
    fn update_until(
        &self,
        req: &UpdateStateRequest,
        deadline: Instant,
    ) -> Result<StateRecord, TraitError> {
        let mut guard = self.lock_until(deadline.min(Instant::now() + STATE_LOCK_TIMEOUT))?;
        let existing = self
            .read_record(req.id())?
            .ok_or_else(|| err(ErrorCode::NotFound, "container state not found"))?;
        if existing.revision() != req.expected_revision() {
            return Err(err(
                ErrorCode::FailedPrecondition,
                "state revision does not match",
            ));
        }
        // 配置が既にあるレコードへのスコープの追記は拒否する（トレイト契約 8。別スコープでの delete の
        // 照合が壊れるため）。revision を消費せず、ファイルも書かない。
        if existing.cgroup().is_some() && req.cgroup_scope().is_some() {
            return Err(err(
                ErrorCode::FailedPrecondition,
                "cgroup scope already recorded",
            ));
        }
        // 記録し直しは、不在を確かめた配置が既存の配置と一致するときだけ（トレイト契約 8）。
        let replacement = req.cgroup_scope_replacement();
        if let Some((_, absent)) = replacement
            && existing.cgroup() != Some(absent.placement())
        {
            return Err(err(
                ErrorCode::FailedPrecondition,
                "recorded cgroup placement differs from the confirmed absent one",
            ));
        }
        let revision = self.allocate_revision(&mut guard, Some(&existing))?;
        let mut record = StateRecord::new(
            req.status().clone(),
            existing.bundle().to_path_buf(),
            revision,
        )?;
        // インスタンス識別子は変えずに引き継ぐ（トレイト契約 16。要求の status の値は StateRecord::new が捨てる）。
        if let Some(i) = existing.instance() {
            record = record.with_instance(i);
        }
        // cgroup の配置は引き継ぐ（トレイト契約 8。落とすと delete が cgroup を削除しなくなる。
        // TASK-30.3・OCI-6）。配置が無く追記の指定があれば、追記直前の revision を instance として記録する
        // （start 時の追記。TASK-32。(Some, Some) は上で拒否済み）。記録し直しは、照合済みの旧い配置を
        // 新しいスコープと書き込み直前の revision の組へ置き換える。
        match (existing.cgroup(), req.cgroup_scope(), replacement) {
            (_, _, Some((scope, _))) => {
                record =
                    record.with_cgroup(CgroupPlacement::new(scope.clone(), existing.revision()));
            }
            (Some(cgroup), _, None) => record = record.with_cgroup(cgroup.clone()),
            (None, Some(scope), None) => {
                record =
                    record.with_cgroup(CgroupPlacement::new(scope.clone(), existing.revision()));
            }
            (None, None, None) => {}
        }
        // 監視状態は指定があれば置き換え、なければ引き継ぐ（トレイト契約 9。CLI 側の status 更新で
        // supervisor の項目を消さないため。SUP-1・TASK-157.2）。
        record = record.with_supervision(req.supervision().unwrap_or(existing.supervision()));
        // label は作成時の値を変えずに引き継ぐ（トレイト契約 10。supervisor の status 更新で消さない）。
        record = record.with_annotations(existing.annotations().clone());
        // rlimit の記録は指定があれば置き換え、なければ引き継ぐ（トレイト契約 11。supervisor の status 更新で
        // 消さない）。
        if let Some(r) = req.rlimits().or(existing.rlimits()) {
            record = record.with_rlimits(r.clone());
        }
        // launch 時の分離の記録は Replace なら置き換え（restart の再 launch で記録し直す）、Clear なら消し、
        // Inherit なら引き継ぐ（トレイト契約 12）。
        if let Some(l) = req
            .launch_isolation_update()
            .apply(existing.launch_isolation())
        {
            record = record.with_launch_isolation(l.clone());
        }
        // core が作った rootfs の記録は update で変えずに引き継ぐ（トレイト契約 13。supervisor の status 更新で
        // 消すと delete が rootfs を消さなくなる。OCI-7）。
        if let Some(r) = existing.image_rootfs() {
            record = record.with_image_rootfs(r.clone());
        }
        if let Some(r) = existing.rootfs_overlay() {
            record = record.with_rootfs_overlay(r.clone());
        }
        // 明示 stop の記録は `Stopped` のレコードでだけ有効（トレイト契約 14。SUP-9・SUP-3）。
        // `Stopped` では指定があれば置き換え、なければ引き継ぐ。それ以外の status へは持ち越さず（次のクラッシュで
        // `unless-stopped` の再起動を誤って抑止しないため）、指定付きは拒否する。拒否は書き込みの前に行う。
        let is_stopped = req.status().state() == ContainerState::Stopped;
        match (is_stopped, req.explicit_stop()) {
            (true, Some(e)) => record = record.with_explicit_stop(e),
            (true, None) => record = record.with_explicit_stop(existing.explicit_stop()),
            (false, None) => {}
            (false, Some(_)) => {
                return Err(err(
                    ErrorCode::InvalidArgument,
                    "explicit stop requires a stopped status",
                ));
            }
        }
        self.write_record(&record)?;
        Ok(record)
    }

    fn get(&self, req: &GetStateRequest) -> Result<StateRecord, TraitError> {
        self.get_until(req, Instant::now() + STATE_LOCK_TIMEOUT)
    }

    /// ロックの待ちだけを `deadline`（既定の上限 [`STATE_LOCK_TIMEOUT`] のうち早い方）で打ち切る。
    fn get_until(
        &self,
        req: &GetStateRequest,
        deadline: Instant,
    ) -> Result<StateRecord, TraitError> {
        let _guard = self.lock_until(deadline.min(Instant::now() + STATE_LOCK_TIMEOUT))?;
        self.read_record(req.id())?
            .ok_or_else(|| err(ErrorCode::NotFound, "container state not found"))
    }

    /// カーソルは「この ID より後」を表すキーセット方式。ページの間にカーソルの ID が
    /// 削除されても一覧が壊れないよう、その ID の存在は確認しない。
    ///
    /// fail-closed（OCI-5）: ページの内外・カーソルの前後を問わず、ストア内に異常なエントリ
    /// （symlink 化・権限不備・`state.json` が通常ファイルでない）や内容が破損したレコードが 1 件でも
    /// あれば、ページを返さず `get` と同じエラーを返す（回復は [`FileStateStore::find_corrupted`] /
    /// [`FileStateStore::purge_corrupted`]）。そのため全レコードを読んで検証するが、保持するのは
    /// page + 1 件に限る（ストア全体の件数に比例したメモリを確保しない）。
    fn list(&self, req: &ListStateRequest) -> Result<StateList, TraitError> {
        let _guard = self.lock()?;
        self.list_locked(req, None)
    }

    /// 期限つきの一覧。ロックの待ちを `deadline`（既定の上限 [`STATE_LOCK_TIMEOUT`] のうち早い方）で打ち切り、
    /// 記録を 1 件読むごとと読み終えた後にも期限を確かめる。過ぎていれば [`ErrorCode::Timeout`]（REPAIR-5）。
    fn list_until(
        &self,
        req: &ListStateRequest,
        deadline: Instant,
    ) -> Result<StateList, TraitError> {
        let _guard = self.lock_until(deadline.min(Instant::now() + STATE_LOCK_TIMEOUT))?;
        self.list_locked(req, Some(deadline))
    }

    /// 楽観的排他付きの削除。revision を照合できない破損レコードは削除せず元のエラーを返す
    /// （回復は管理操作 [`FileStateStore::purge_corrupted`]）。
    fn delete(&self, req: &DeleteStateRequest) -> Result<DeleteStateResponse, TraitError> {
        let _guard = self.lock()?;
        self.delete_locked(req, None, || {})
    }

    /// 期限つきの削除。ロックの待ちを `deadline`（既定の上限 [`STATE_LOCK_TIMEOUT`] のうち早い方）で
    /// 打ち切り、ロックを取った後・記録を消す前にも期限を確かめる。過ぎていれば記録は残して
    /// [`ErrorCode::Timeout`] を返す（REPAIR-5・CRI-5・OCI-6）。
    fn delete_until(
        &self,
        req: &DeleteStateRequest,
        deadline: Instant,
    ) -> Result<DeleteStateResponse, TraitError> {
        let _guard = self.lock_until(deadline.min(Instant::now() + STATE_LOCK_TIMEOUT))?;
        if Instant::now() >= deadline {
            return Err(err(
                ErrorCode::Timeout,
                "deadline passed before the state record was removed; the record was kept",
            ));
        }
        self.delete_locked(req, Some(deadline), || {})
    }
}

impl FileStateStore {
    /// ロックを保持した状態での一覧の本体（`list`・`list_until` が共有する）。`deadline` は 1 件ごとと読み終えた後に確かめる。
    fn list_locked(
        &self,
        req: &ListStateRequest,
        deadline: Option<Instant>,
    ) -> Result<StateList, TraitError> {
        let after = match req.cursor() {
            Some(c) => Some(ContainerId::new(c.as_str())?),
            None => None,
        };
        let page = req.page_size().get() as usize;
        let mut smallest: BinaryHeap<ById> = BinaryHeap::with_capacity(page.saturating_add(1));
        let entries =
            fs::read_dir(&self.root).map_err(|_| internal("failed to read the state root"))?;
        for entry in entries {
            let entry = entry.map_err(|_| internal("failed to read the state root"))?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(id) = ContainerId::new(name.as_str()) else {
                continue;
            };
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Err(list_timeout());
            }
            // 内容まで検証してから（カーソルより前のレコードも含む）ページ対象かを判定する。
            let Some(record) = self.read_record(&id)? else {
                continue;
            };
            if let Some(a) = &after
                && id.as_str() <= a.as_str()
            {
                continue;
            }
            smallest.push(ById(record));
            if smallest.len() > page.saturating_add(1) {
                smallest.pop();
            }
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(list_timeout());
        }
        let mut selected: Vec<ById> = smallest.into_vec();
        selected.sort();
        // 上の有界選択は「小さい方から page + 1 件」を残すため、超過分は最後の 1 件。
        let has_more = selected.len() > page;
        selected.truncate(page);
        let records: Vec<StateRecord> = selected.into_iter().map(|r| r.0).collect();
        let next_cursor = match (has_more, records.last()) {
            (true, Some(l)) => Some(StateListCursor::from_raw(l.id().as_str().to_owned())?),
            _ => None,
        };
        Ok(StateList::new(records, next_cursor))
    }
}

fn list_timeout() -> TraitError {
    err(
        ErrorCode::Timeout,
        "deadline passed while listing the container states",
    )
}

impl FileStateStore {
    /// ロックを保持した状態での削除の本体（`delete`・`delete_until` が共有する）。
    ///
    /// `deadline` が `Some` のときは、レコードの読み取りと revision の照合のあと、破壊的な
    /// `remove_record` の直前にも期限を確かめ、過ぎていれば記録を残して `Timeout` を返す
    /// （入口で 1 回だけ確かめない。REPAIR-5）。`before_commit` は照合の後・期限確認の前に呼ばれる
    /// 試験用の差し込み点（本番は空）。
    fn delete_locked(
        &self,
        req: &DeleteStateRequest,
        deadline: Option<Instant>,
        before_commit: impl FnOnce(),
    ) -> Result<DeleteStateResponse, TraitError> {
        let existing = self
            .read_record(req.id())?
            .ok_or_else(|| err(ErrorCode::NotFound, "container state not found"))?;
        if existing.revision() != req.expected_revision() {
            return Err(err(
                ErrorCode::FailedPrecondition,
                "state revision does not match",
            ));
        }
        before_commit();
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(err(
                ErrorCode::Timeout,
                "deadline passed before the state record was removed; the record was kept",
            ));
        }
        // delete は停止済み（Stopped か pid なしの Created）だけが到達する契約（oci_runtime の check_deletable）。
        self.remove_record(req.id(), true)?;
        Ok(DeleteStateResponse::new())
    }
}

/// 本実装を使えるプラットフォームか確かめる（Linux・macOS。モジュール doc「対応プラットフォーム」）。
///
/// `open` の先頭で呼ぶ。実行時の `?` で拒否するため、以降のコードは 3 OS でコンパイル・型検査される。
///
/// Linux・macOS でも、`open_nowait` のフラグ（`O_NOFOLLOW | O_NONBLOCK`）の値を持たない対応外
/// アーキテクチャ（x86_64・aarch64 以外）では拒否する（FIFO 等で open が止まるのを防げないため）。
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn ensure_supported_platform() -> Result<(), TraitError> {
    if crate::sys::nofollow_nonblock_open_flags().is_none() {
        return Err(err(
            ErrorCode::Unimplemented,
            "file state store is not supported on this architecture",
        ));
    }
    Ok(())
}

/// Linux・macOS 以外（対応 3 OS ではこの分岐に入るのは Windows だけ）では、状態ルートを作らずに設計上
/// 恒久的に拒否する（fail-closed。OCI-5 (4)・WIN-1）。
/// 状態はゲスト内の Linux パスに置き、Windows ホストの起動役は状態を持たない。「未実装」ではない
/// ため `Unimplemented` ではなく、前提（Linux ゲスト内で動く）の不成立を表す `FailedPrecondition` を返す。
/// `resolve(None)` も macOS・Windows ホストでは同じく `FailedPrecondition` の恒久拒否。
/// `open` の先頭（副作用の前）から呼ぶ。`docs/design/windows-state-store-acl.md`。
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn ensure_supported_platform() -> Result<(), TraitError> {
    Err(err(
        ErrorCode::FailedPrecondition,
        "file state store is not supported on a Windows host by design; the state root belongs in the Linux guest",
    ))
}

/// macOS の拡張 ACL（mode bits を迂回して他者に書き込みを許せる）が `path` に付いていたら拒否する。
/// 中身は解釈しない（付いているだけで拒否。fail-closed）。symlink は辿らない。
/// 制約: 既定で deny の ACL が付いた場所（ホームディレクトリ等）の下には状態ルートを置けない。
/// 前提: 検査するのはディレクトリ（祖先・ルート・`<id>/`）だけで、`state.json`・ロックファイル等の
/// ファイル単位の ACL は見ない。ファイルは ACL の無い 0700 のディレクトリの下に本ストアが作るため、
/// 継承される ACL は無く、後から ACL を付けられるのは所有者（自分）と root に限られる。
#[cfg(target_os = "macos")]
fn reject_extended_acl(path: &Path, message: &'static str) -> Result<(), TraitError> {
    match crate::sys::has_extended_acl(path) {
        Ok(false) => Ok(()),
        Ok(true) => Err(err(ErrorCode::PermissionDenied, message)),
        Err(_) => Err(internal("failed to inspect the ACL of a state entry")),
    }
}

/// macOS 以外では拡張 ACL の検査は不要（Linux は mode bits と所有者で判定する）。
#[cfg(not(target_os = "macos"))]
fn reject_extended_acl(path: &Path, message: &'static str) -> Result<(), TraitError> {
    let _ = (path, message);
    Ok(())
}

/// 0700（unix）でディレクトリを作る builder。`let mut` が OS ごとに不要になる警告を避けるため
/// 関数に切り出している。
fn private_dir_builder() -> fs::DirBuilder {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
}

/// 最終要素を除く親パスを正規化して結合し直す（最終要素は symlink でないこと検査済み）。
fn canonical_root(path: &Path) -> Result<PathBuf, TraitError> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(err(
            ErrorCode::InvalidArgument,
            "state root must have a parent directory",
        ));
    };
    let parent = fs::canonicalize(parent)
        .map_err(|_| internal("failed to resolve the state root parent"))?;
    Ok(parent.join(name))
}

/// 祖先ディレクトリが第三者にすり替えられないか検査する。
///
/// 各祖先は、group / other 書き込み不可（sticky ビット付きは許可。`/tmp` 等）であり、
/// root か現在のユーザーの所有でなければ（macOS は拡張 ACL があっても）`PermissionDenied`。Windows は `open` が先に
/// 拒否するため本検査に到達しない（`#[cfg(unix)]` の枝は macOS でも型検査のためにコンパイルされる）。
///
/// 制約（未実装。REPAIR-3）: 検査と使用の間の TOCTOU を閉じるには、ディレクトリ fd を基点に
/// `openat` 系で操作する必要がある。std には無く `sys` の unsafe ラッパーが要るため、
/// 別タスクで扱う。現状は「正規パスの固定＋祖先の権限検査」による緩和にとどまる。
fn verify_ancestors(root: &Path) -> Result<(), TraitError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for ancestor in root.ancestors().skip(1) {
            let meta = fs::metadata(ancestor)
                .map_err(|_| internal("failed to inspect an ancestor of the state root"))?;
            let mode = meta.mode();
            if mode & 0o022 != 0 && mode & 0o1000 == 0 {
                return Err(err(
                    ErrorCode::PermissionDenied,
                    "ancestor of the state root must not be writable by group or others",
                ));
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if meta.uid() != 0 && meta.uid() != crate::sys::effective_uid() {
                return Err(err(
                    ErrorCode::PermissionDenied,
                    "ancestor of the state root must be owned by root or the current user",
                ));
            }
            reject_extended_acl(
                ancestor,
                "ancestor of the state root must not have an extended ACL",
            )?;
        }
    }
    #[cfg(not(unix))]
    let _ = root;
    Ok(())
}

/// 状態ルートが信頼できるか検査する（symlink・種別・所有者・権限ビット）。
///
/// 既存のルートも新規作成時と同じ 0700 に限る（group / other の権限ビットが 1 つでもあれば拒否）。
/// 読み取り・実行ビットだけでも、他ユーザーがコンテナ ID を列挙できてしまうため（OCI-5 の配置）。
fn verify_root(path: &Path) -> Result<(), TraitError> {
    let meta =
        fs::symlink_metadata(path).map_err(|_| internal("failed to inspect the state root"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(err(
            ErrorCode::PermissionDenied,
            "state root must be a directory and not a symlink",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 {
            return Err(err(
                ErrorCode::PermissionDenied,
                "state root must not be accessible by group or others",
            ));
        }
        // 所有者検査は euid を取れる Linux・macOS のみ。他 OS は `open` が先に拒否する。
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if meta.uid() != crate::sys::effective_uid() {
            return Err(err(
                ErrorCode::PermissionDenied,
                "state root must be owned by the current user",
            ));
        }
    }
    reject_extended_acl(path, "state root must not have an extended ACL")?;
    Ok(())
}

/// レコードディレクトリ `<id>/` が第三者に改変されないか検査する。
///
/// group / other の権限ビットが 1 つでもあれば（0700 限定）、または所有者が現在のユーザーで
/// なければ `PermissionDenied`（残存ディレクトリの再利用・読み取り前に呼ぶ。`state.json` 改変・
/// bundle すり替えの防止。OCI-5）。macOS は拡張 ACL があっても拒否する。Windows は `open` が先に拒否するため
/// 本検査に到達しない。
fn verify_record_dir(meta: &fs::Metadata, path: &Path) -> Result<(), TraitError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 {
            return Err(err(
                ErrorCode::PermissionDenied,
                "state directory must not be accessible by group or others",
            ));
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if meta.uid() != crate::sys::effective_uid() {
            return Err(err(
                ErrorCode::PermissionDenied,
                "state directory must be owned by the current user",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = meta;
    reject_extended_acl(path, "state directory must not have an extended ACL")?;
    Ok(())
}

fn reject_symlink(path: &Path) -> Result<(), TraitError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(err(
            ErrorCode::PermissionDenied,
            "state entry must not be a symlink",
        )),
        _ => Ok(()),
    }
}

/// `bundle` を `state.json` に書ける値か検証し、UTF-8 の文字列として返す（バイト長の上限・UTF-8）。
///
/// 書き込み（`from_record`）・読み込み（`into_record`）・`create` のロック前検証で共通に使う。
/// `create` はロック・revision の払い出し・`<id>/` の作成より前に呼び、拒否する要求で revision を
/// 消費したり残骸ディレクトリを残したりしない。
fn check_bundle(bundle: &Path) -> Result<&str, TraitError> {
    if bundle.as_os_str().len() > MAX_BUNDLE_PATH_BYTES {
        return Err(err(
            ErrorCode::InvalidArgument,
            "bundle path exceeds the length limit",
        ));
    }
    bundle.to_str().ok_or_else(|| {
        err(
            ErrorCode::InvalidArgument,
            "bundle path must be valid UTF-8",
        )
    })
}

/// 通常ファイルを上限つきで読む。上限を超えたら `Ok(None)`（無制限確保の防止）。
/// 開く・読むの失敗（権限・I/O）と、開いた実体が通常ファイルでない（呼び出し側の種別検査の後に
/// FIFO 等へ置き換わった）場合は `Err`（内容の問題とは区別する）。open は `open_nowait` で待たない。
fn read_limited(path: &Path, max: u64) -> Result<Option<Vec<u8>>, TraitError> {
    let file = open_nowait(path, OpenOptions::new().read(true))
        .map_err(|_| internal("failed to open the state file"))?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(internal("state file is not a regular file"));
    }
    let mut buf = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| internal("failed to read the state file"))?;
    if buf.len() as u64 > max {
        return Ok(None);
    }
    Ok(Some(buf))
}

/// `@revision` を初期値で新規作成する（既にあれば何もしない）。
///
/// 一時ファイルへ内容を書いて fsync し、`hard_link` で `@revision` として公開する。
/// `hard_link` は既存の宛先を上書きしないため、複数プロセスの同時 `open` が競合しても
/// 先に作った側の内容が残り、途中まで書かれた `@revision` が現れることもない。
fn init_revision_file(root: &Path) -> Result<(), TraitError> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let tmp = root.join(format!(
        "{REVISION_INIT_PREFIX}{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let dest = root.join(REVISION_FILE);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|_| internal("failed to create the revision file"))?;
    let written = file
        .write_all(StateRevision::INITIAL.value().to_string().as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    let linked = match written {
        Ok(()) => match fs::hard_link(&tmp, &dest) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(_) => Err(internal("failed to publish the revision file")),
        },
        Err(_) => Err(internal("failed to write the revision file")),
    };
    let _ = fs::remove_file(&tmp);
    linked?;
    sync_dir(root)
}

/// 一時ファイル名の区切り。`<name>.tmp-<pid>-<seq>` 形式にする（旧形式の固定名 `<name>.tmp` は
/// 掃除対象としてのみ認識する）。
const TMP_INFIX: &str = ".tmp-";

/// 同じディレクトリの一意名の一時ファイルへ書いて `rename` する（トレイト契約 4 の不可分な書き込み。
/// TASK-31.2・OCI-5）。
///
/// 全書き込みの唯一の経路で、`@lock` 保持下で呼ぶこと。一時ファイル（`<name>.tmp-<pid>-<seq>`、
/// 0600、`O_EXCL` 作成のため事前に置かれた symlink は辿らず失敗）を `sync_all` してから `rename` し、
/// unix では親ディレクトリも fsync して置き換えを永続化する（クラッシュ後の revision 再発行防止）。
/// 書き込み・fsync・rename が失敗したら一時ファイルを消して元のエラーを返す。強制終了で残った
/// 一時ファイルの掃除は `sweep_temp_residue` の責務（呼び出し側が書き込み前に行う）。
fn write_file_replacing(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), TraitError> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        "{name}{TMP_INFIX}{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let dest = dir.join(name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&tmp).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            internal("temporary state file already exists")
        } else {
            internal("failed to create the temporary file")
        }
    })?;
    let result = write_and_rename(file, &tmp, &dest, bytes);
    if result.is_err() {
        // best-effort。失敗しても元のエラーを返し、残った場合は次回の掃除に委ねる。
        let _ = fs::remove_file(&tmp);
    }
    result?;
    sync_dir(dir)
}

/// `write_file_replacing` の本体（一時ファイルへの書き込み・fsync・rename）。失敗時の一時ファイル
/// 削除は呼び出し元が行う。
fn write_and_rename(
    mut file: File,
    tmp: &Path,
    dest: &Path,
    bytes: &[u8],
) -> Result<(), TraitError> {
    file.write_all(bytes)
        .map_err(|_| internal("failed to write the temporary file"))?;
    file.sync_all()
        .map_err(|_| internal("failed to sync the temporary file"))?;
    drop(file);
    reject_symlink(dest)?;
    fs::rename(tmp, dest).map_err(|_| internal("failed to replace the state file"))
}

/// `dir` 直下の `<name>.tmp`（旧形式）・`<name>.tmp-*` を消す（強制終了で残った書き込みの残骸掃除。
/// TASK-31.2・OCI-5）。
///
/// 安全性: 全書き込み（`write_file_replacing`）は `@lock` 保持下で行うため、ロック保持中に見える
/// 該当名は他プロセスの書き込み途中ではなく残骸である。呼び出しは `@lock` 保持下に限る。
/// ロックなしで動く `@revision.init-*`（`init_revision_file`）は接頭辞が一致しないので消さない。
/// 通常ファイルと symlink（リンク自体。辿らない）だけを消し、ディレクトリ等は触らない（再帰削除なし）。
/// 1 件でも消したら unlink を永続化する。メモリは `read_dir` のストリーミングで件数に比例しない。
fn sweep_temp_residue(dir: &Path, name: &str) -> Result<(), TraitError> {
    let legacy = format!("{name}.tmp");
    let prefix = format!("{name}{TMP_INFIX}");
    let entries = fs::read_dir(dir).map_err(|_| internal("failed to scan for temporary files"))?;
    let mut removed = false;
    for entry in entries {
        let entry = entry.map_err(|_| internal("failed to scan for temporary files"))?;
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        if file_name != legacy && !file_name.starts_with(&prefix) {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|_| internal("failed to inspect a temporary file"))?;
        if !(meta.is_file() || meta.file_type().is_symlink()) {
            continue;
        }
        match fs::remove_file(&path) {
            Ok(()) => removed = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(internal("failed to remove a temporary file")),
        }
    }
    if removed {
        sync_dir(dir)?;
    }
    Ok(())
}

/// supervisor の制御チャネルの固定名（`crates/supervisor` の `CONTROL_SOCKET_NAME` と同じ。core は supervisor に
/// 依存できないため値を重ねて持つ）。
#[cfg(target_os = "linux")]
const CONTROL_SOCKET_NAME: &std::ffi::CStr = c"supervisor.sock";

/// 残った制御ソケットを消してよいかを判定する（純関数。PLUG-12）。
///
/// 種別がソケット（symlink・通常ファイル・ディレクトリは対象外）で、所有者が実効 UID のときだけ真。
#[cfg(target_os = "linux")]
fn is_sweepable_control_socket(is_socket: bool, uid: u32, euid: u32) -> bool {
    is_socket && uid == euid
}

/// supervisor の異常終了で `<id>/` に残った `supervisor.sock` を、検証してから消す（OCI-6・SUP-1・
/// PLUG-12・SEC-1）。`remove_record` が `StateStore::delete` のときだけ呼ぶ。
///
/// 停止済みのコンテナだけが `delete` に到達する契約なので、残ったソケットは死んだ listener のもの。ただし
/// 他の部品が置いた同名のものを巻き込まないよう、`<id>/` を `O_NOFOLLOW` で開いた fd を起点に名前を
/// `O_PATH|O_NOFOLLOW` で開き（symlink ならリンク自体の fd）、その fd の `fstat`（std の `metadata()`）で
/// 種別（ソケット）と所有者（実効 UID）を確かめ、一致したときだけ `unlinkat`（フラグ 0。ディレクトリは
/// 消えない）する。固定名 1 つだけが対象。
///
/// 一致しない（通常ファイル・symlink・ディレクトリ・他 UID 所有）・不在・検査や削除の失敗は、何も消さず
/// 静かに戻る（以後の `remove_dir` が `DirectoryNotEmpty` で `<id>/` を残す挙動。fail-closed）。
/// 前提と影響範囲: `StateStore::delete` 自体は状態が停止済みかを検査せず、`oci_runtime::delete` の
/// `check_deletable`（停止済みのみ到達）の契約に依存する。supervisor が `Stopped` を書いた後、後始末で
/// 少しだけ生きている区間にソケットを消しても、失うのは制御チャネルだけで、コンテナは停止済みのため
/// 影響は可用性に限られ、権限上の問題は無い。
///
/// 検査と削除の間の差し替えは再照合しない: `<id>/` は 0700・所有者検査済みで同一 UID 以外が書けず、
/// `unlinkat` はディレクトリを消さず symlink を辿らないため、被害は同一 UID が置いた名前 1 件の削除に限られる。
#[cfg(target_os = "linux")]
fn sweep_stale_control_socket(dir: &Path) {
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    let Ok(d) = open_nowait(dir, OpenOptions::new().read(true)) else {
        return;
    };
    if !d.metadata().is_ok_and(|m| m.is_dir()) {
        return;
    }
    let Ok(fd) = crate::sys::open_path_nofollow_at(d.as_fd(), CONTROL_SOCKET_NAME) else {
        return;
    };
    let Ok(meta) = File::from(fd).metadata() else {
        return;
    };
    if !is_sweepable_control_socket(
        meta.file_type().is_socket(),
        meta.uid(),
        crate::sys::effective_uid(),
    ) {
        return;
    }
    if crate::sys::remove_file_at(d.as_fd(), CONTROL_SOCKET_NAME).is_ok() {
        // 失敗しても `remove_dir` が `<id>/` を残すだけなので、永続化の失敗は無視する。
        let _ = sync_dir(dir);
    }
}

/// Linux 以外では何もしない（macOS には制御チャネルの掃除の経路が無く、Windows は `open` が先に拒否する）。
#[cfg(not(target_os = "linux"))]
fn sweep_stale_control_socket(_dir: &Path) {}

/// ディレクトリを fsync して dirent の変更（作成・rename・unlink）を永続化する。
/// open は `open_nowait` で待たず、開いた実体がディレクトリでなければ拒否する。
/// Windows は `open` が先に拒否するため、非 unix の枝は型検査のためだけに残す。
fn sync_dir(dir: &Path) -> Result<(), TraitError> {
    #[cfg(unix)]
    {
        let d = open_nowait(dir, OpenOptions::new().read(true))
            .map_err(|_| internal("failed to sync the state directory"))?;
        if !d.metadata().is_ok_and(|m| m.is_dir()) {
            return Err(internal("state directory is not a directory"));
        }
        #[cfg(target_os = "macos")]
        let result = sync_with_fallback(
            || d.sync_all(),
            || crate::sys::fsync_file(&d),
            &crate::sys::FULLFSYNC_FALLBACK_ERRNOS,
        );
        // macOS 以外は代替を持たない（Linux の `sync_all` は fsync(2) そのもの）。
        #[cfg(not(target_os = "macos"))]
        let result = sync_with_fallback(|| d.sync_all(), || Ok(()), &[]);
        result.map_err(|_| internal("failed to sync the state directory"))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// `full` が `fallback_errnos` に含まれる errno で失敗したときだけ `plain` へ切り替える。
///
/// macOS の `File::sync_all` は `F_FULLFSYNC` で、ディレクトリ fd に対して `EINVAL` / `ENOTSUP` に
/// なることがある（その場合は `fsync(2)` で dirent を永続化する）。それ以外の失敗（`EIO` 等）は
/// そのまま返し、fail-closed にする（OCI-5・IO-3）。分類を注入可能にして 3 OS で試験できるようにしている。
#[cfg_attr(not(unix), allow(dead_code))]
fn sync_with_fallback(
    full: impl FnOnce() -> std::io::Result<()>,
    plain: impl FnOnce() -> std::io::Result<()>,
    fallback_errnos: &[i32],
) -> std::io::Result<()> {
    match full() {
        Ok(()) => Ok(()),
        Err(e)
            if e.raw_os_error()
                .is_some_and(|n| fallback_errnos.contains(&n)) =>
        {
            plain()
        }
        Err(e) => Err(e),
    }
}

/// 最終要素の symlink を辿らず（`O_NOFOLLOW`）、FIFO 等でも `open(2)` 自体が相手を待たない
/// （`O_NONBLOCK`）ように開く（REPAIR-5）。種別の確認は呼び出し側が開いたハンドルの
/// `metadata`（fstat）で行う。フラグの値はアーキテクチャ別（`sys`）で、対応外アーキテクチャでは
/// 開かずに `Unsupported`（`open` が先に拒否するため通常は到達しない。fail-closed）。
fn open_nowait(path: &Path, opts: &mut OpenOptions) -> std::io::Result<File> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = crate::sys::nofollow_nonblock_open_flags()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::Unsupported))?;
        opts.custom_flags(flags);
    }
    opts.open(path)
}

/// `state.json` の JSON 表現（OCI Runtime Spec の state 形式。`ociVersion`・`id`・`status`・
/// `pid`・`bundle`）に、ストア独自の `revision`・`exitCode`・`cgroupScope`・`cgroupInstance` を加えたもの。
///
/// `cgroupScope` / `cgroupInstance`（TASK-30.3・OCI-6）は cgroup の配置（[`CgroupPlacement`]）で、記録が
/// 無ければどちらも書かない。両方あるか両方ないかのどちらかで、片方だけ・`cgroupScope` が
/// [`CgroupScope`] の形式を満たさない・`cgroupInstance` が `revision` より大きい（instance は配置を記録した
/// 時点の revision で、現在の revision を超えない）場合は他の項目と同じく破損（`Internal`。回復は `purge_corrupted`）とする。
/// どちらも持たない既存の `state.json`（導入前の版が書いたもの）は `None`（cgroup を作っていない。delete は cgroup に
/// 触れない）として読む。導入前の版は本番経路で cgroup を作らないため、フィールドの無いレコードに対応する
/// cgroup は存在しない。本番経路では start 時に supervisor が `cgroups::start_chain` の `record_scope` で追記する。
///
/// `supervisorPid`・`health`・`restartCount`（TASK-157.2・SUP-1。supervisor が使う項目）は
/// [`SupervisionState`] に対応する。`supervisorPid` と `health` は `None` なら書かず、`restartCount` は
/// 常に書く。`supervisorPid` が 0・`health` が `starting` / `healthy` / `unhealthy` 以外の文字列の場合は
/// 破損（`Internal`）とする（型不一致・負値・`u32` 超過は JSON 復号の失敗として同じく破損扱い）。
/// `annotations`（SUP-12・TASK-169.5.1。label）は空なら書かない。不正（件数・長さ超過・不正キー）は
/// 破損（`Internal`）とし、キーの無い既存ファイルは空として読む。
/// `rlimits`（SUP-12・SUP-6・TASK-169 追補。launch 時の rlimit の記録）は `None` なら書かない。
/// `[{"type":"RLIMIT_NOFILE","soft":512,"hard":1500},...]`（OCI `process.rlimits` と同じ名前）で、読み込み側は
/// `RlimitKind::from_oci_name` → `Rlimit::new` → `Rlimits::new` で組み直し、未知の名前・`soft > hard`・種別の
/// 重複・17 件以上は破損（`Internal`）とする。キーの無い既存ファイルは `None`（記録なし）として読む。16 種そろって
/// いない集合は破損にしない（完全性の判定は exec 側。トレイト契約 11）。最悪でも 16 件 × 約 80 B（約 1.3 KiB）で、
/// [`MAX_STATE_FILE_BYTES`] の余裕に収まる。
/// `launchIsolation`（SUP-6・CORE-5・SEC-1・TASK-163 追補。launch 時の分離の記録）は `None` なら書かない。
/// `{"root":{"dev":N,"ino":N},"landlock":{"handled":N,"rules":[{"path":"/","allowed":N,"origin":"root"},
/// {"path":"/data","allowed":N,"origin":"mount","index":3},{"path":"/dev","allowed":N,"origin":"implicit"}]}}` で、
/// 読み込み側は件数を確保の前に [`MAX_RECORDED_RULES`] で検証し、`/` → ルート・`MountDestination::parse` →
/// マウント・暗黙の表（`ImplicitDevMount::ALL`）→ 暗黙マウントとして組み直し、`RecordedLandlock::new` で
/// ビット範囲・先頭・重複を検証する。種別と由来の不一致・未知の origin・`mount` の `index` 欠落は破損（`Internal`）。
/// キーの無い既存ファイルは `None`（記録なし）として読む。ルール数が上限に近い構成は [`MAX_STATE_FILE_BYTES`]
/// を超えうる。その場合は書き込みが `InvalidArgument` で拒否され launch も失敗する（黙って上限を上げない）。
/// `launchIsolation.id_mapping`（CORE-6・SEC-5・REPAIR-4。launch が使った ID 写像）は `None` なら書かない。
/// `{"model":"single"|"subordinate","uid":[{"container_id":0,"host_id":1000,"size":1},...],"gid":[...]}` で、読み込み側は
/// 件数を確保の前に [`MAX_RECORDED_ID_EXTENTS`] で検証し、`RecordedIdMapping::new` で組み直す（未知の model・ホスト ID 0・
/// 重複・モデルと形の不一致は破損〔`Internal`〕）。キーの無い既存ファイルは `None`（記録なし。「single」と推測しない）。
/// 最悪（uid・gid 各 340 行）は Landlock のルールと合わせて [`MAX_STATE_FILE_BYTES`] を超えうる。その場合も書き込みが
/// `InvalidArgument` で拒否され launch も失敗する（黙って上限を上げない。現実の構成は 1 ユーザー 1〜2 範囲）。
/// 3 つとも持たない既存の `state.json`（導入前の版が書いたもの）は PID なし・未設定・0 回として読む
/// （導入前は supervisor がこれらを書いていないため、破損にしない）。
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StateDto {
    oci_version: String,
    id: String,
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    bundle: String,
    revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    /// 特別な終了理由（`oomKilled`。CRI-2・CORE-4）。`stopped` のときだけ許し、キー欠落は `None`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    termination_reason: Option<String>,
    /// 終了検知時刻（UNIX epoch からのナノ秒。CRI-5・OCI-5・SUP-1）。`stopped` のときだけ許し、
    /// 0 以下・型違いは破損。キー欠落（導入前の版が書いたファイル・時刻を取れなかった記録）は `None`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exited_at_nanos: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cgroup_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cgroup_instance: Option<u64>,
    /// インスタンス識別子（契約 16。CRI-5・SEC-1）。create で割り当てた revision。キー欠落（導入前の版が
    /// 書いたファイル）は `None` で後から埋めず、`revision` を超える値は破損。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    instance: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    supervisor_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    health: Option<String>,
    #[serde(default)]
    restart_count: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    annotations: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rlimits: Option<Vec<RlimitDto>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    launch_isolation: Option<LaunchIsolationDto>,
    /// core が作った rootfs の記録（OCI-7・OCI-5）。キー欠落は `None`（利用者が用意した rootfs）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    image_rootfs: Option<ImageRootfsDto>,
    /// overlay の rootfs の記録（契約 17。#5395）。`ociVersion` が [`OCI_VERSION_ROOTFS_OVERLAY`] のときだけ必須で、
    /// それ以外の版で現れたら破損。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rootfs_overlay: Option<RootfsOverlayDto>,
    /// 明示 stop の記録（SUP-9・SUP-3。契約 14）。`stopped` のときだけ `true` を許し、キー欠落は `false`
    /// （導入前の版が書いた state.json は未記録として読む）。
    #[serde(default, skip_serializing_if = "is_false")]
    explicit_stop: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// `state.json` の core が作った rootfs の記録（`imageRootfs`）。`{"path":"rootfs","dev":N,"ino":N}`。
/// 読み込み側は [`ImageRootfsRecord::new`] で検証し、絶対パス・`..`・予約名・空は破損（`Internal`）とする。
#[derive(Debug, Serialize, Deserialize)]
struct ImageRootfsDto {
    path: String,
    dev: u64,
    ino: u64,
    /// 作成世代の所有トークン。キー欠落（旧記録）は `None` で、delete は消さない（fail-closed）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    /// 木の所有者の種別。`"subordinate"` のみ（キー欠落はホストの ID）。不明な値は破損（SEC-5）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ownership: Option<String>,
}

/// `state.json` の overlay の rootfs の記録（`rootfsOverlay`）。読み込み側は [`RootfsOverlayRecord::new`] で検証する。
#[derive(Debug, Serialize, Deserialize)]
struct RootfsOverlayDto {
    lower: String,
    upper: String,
    work: String,
    /// core が作った層の所有の証跡。キー欠落（利用者が用意した層・導入前の記録）は `None` で、delete は層を残す。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner: Option<RootfsOverlayOwnerDto>,
}

/// `rootfsOverlay.owner`。`{"token":"<16 進 32 文字>","upper":{"dev":N,"ino":N},"work":…,"rootfs":…}`。
#[derive(Debug, Serialize, Deserialize)]
struct RootfsOverlayOwnerDto {
    token: String,
    upper: DevInoDto,
    work: DevInoDto,
    /// overlay を載せる前の rootfs。キー欠落だけを旧記録（`None`）と読み、`null` や形の合わない値は破損として
    /// 拒否する（照合を飛ばさない。fail-closed。SEC-1）。
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_value"
    )]
    rootfs: Option<DevInoDto>,
}

#[derive(Debug, Serialize, Deserialize)]
struct DevInoDto {
    dev: u64,
    ino: u64,
}

/// `state.json` の launch 時の分離の記録（`launchIsolation`）。
#[derive(Debug, Serialize, Deserialize)]
struct LaunchIsolationDto {
    root: RootDto,
    landlock: LandlockDto,
    /// launch が評価した監査の網羅（SEC-4）。無ければ `NotRecorded`（旧記録を「網羅している」と読まない）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audit_coverage: Option<AuditCoverageDto>,
    /// launch が使った ID 写像（CORE-6）。無ければ記録なし。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id_mapping: Option<IdMappingDto>,
    /// launch が適用した capability の許可集合（`CAP_*` 名。SEC-1・CRI-2）。無ければ記録なし
    /// （導入前の launch は OCI 既定集合で起動したため、exec は OCI 既定集合として扱う）。
    /// キー欠落だけを旧記録として許し、`null` を含む配列以外は破損として拒否する（fail-closed）。
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "capabilities_array"
    )]
    capabilities: Option<Vec<String>>,
    /// launch が適用した `root.readonly` の実効値（CLI-1・SUP-12）。キー欠落だけを旧記録（`None`）と
    /// 読み、`null` や bool 以外は破損として拒否する（fail-closed）。
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "root_readonly_bool"
    )]
    root_readonly: Option<bool>,
    /// pod の pid ns へ参加して起動したときの pod の pid ns の素性（CRI-2・SEC-1）。キー欠落だけを
    /// 「参加なし」（旧記録を含む）と読み、`null` や数値の組以外は破損として拒否する（fail-closed）。
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "pod_pid_ns_object"
    )]
    pod_pid_ns: Option<RootDto>,
}

/// ID 写像の記録。`model` は `single` / `subordinate`。
#[derive(Debug, Serialize, Deserialize)]
struct IdMappingDto {
    model: String,
    uid: Vec<IdExtentDto>,
    gid: Vec<IdExtentDto>,
}

/// ID 写像の 1 行。
#[derive(Debug, Serialize, Deserialize)]
struct IdExtentDto {
    container_id: u32,
    host_id: u32,
    size: u32,
}

impl IdMappingDto {
    fn from_record(m: &RecordedIdMapping) -> Self {
        let conv = |v: &[RecordedIdExtent]| {
            v.iter()
                .map(|e| IdExtentDto {
                    container_id: e.container_id,
                    host_id: e.host_id,
                    size: e.size,
                })
                .collect()
        };
        Self {
            model: m.model().as_str().to_owned(),
            uid: conv(m.uid()),
            gid: conv(m.gid()),
        }
    }

    /// untrusted な入力を検証つきのコンストラクタだけで組み直す。件数は確保の前に検証する。
    fn into_record(self) -> Result<RecordedIdMapping, ()> {
        if self.uid.len() > MAX_RECORDED_ID_EXTENTS || self.gid.len() > MAX_RECORDED_ID_EXTENTS {
            return Err(());
        }
        let model = RecordedIdModel::parse(&self.model).ok_or(())?;
        let conv = |v: Vec<IdExtentDto>| {
            v.into_iter()
                .map(|e| RecordedIdExtent {
                    container_id: e.container_id,
                    host_id: e.host_id,
                    size: e.size,
                })
                .collect::<Vec<_>>()
        };
        RecordedIdMapping::new(model, conv(self.uid), conv(self.gid)).map_err(|_| ())
    }
}

/// 監査の網羅の記録。`policy` は `best-effort` / `strict`、各層は `{mode, reason?}`。
#[derive(Debug, Serialize, Deserialize)]
struct AuditCoverageDto {
    policy: String,
    seccomp_kill: CoverageLayerDto,
    landlock: CoverageLayerDto,
    /// 縮退の監査記録を書けなかった事実（SEC-4・REPAIR-4）。書くのは `"failed"` のときだけ。無ければ失敗なし。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    record: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CoverageLayerDto {
    mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

impl CoverageLayerDto {
    fn from_status(s: KernelAuditLayerStatus) -> Self {
        Self {
            mode: s.mode().to_owned(),
            reason: s.reason().map(|r| r.as_str().to_owned()),
        }
    }

    fn into_status(self, layer: CoverageLayer) -> Result<KernelAuditLayerStatus, ()> {
        KernelAuditLayerStatus::from_wire(layer, &self.mode, self.reason.as_deref()).ok_or(())
    }
}

impl AuditCoverageDto {
    fn from_record(r: RecordedAuditCoverage) -> Option<Self> {
        match r {
            RecordedAuditCoverage::Evaluated { policy, coverage } => Some(Self {
                policy: policy.as_str().to_owned(),
                seccomp_kill: CoverageLayerDto::from_status(coverage.seccomp_kill()),
                landlock: CoverageLayerDto::from_status(coverage.landlock()),
                record: None,
            }),
            _ => None,
        }
    }

    /// untrusted な入力を検証して戻す。未知の語彙・層と矛盾する理由は破損として拒否する。
    fn into_record(self) -> Result<RecordedAuditCoverage, ()> {
        let policy = self.policy.parse::<AuditCoveragePolicy>().map_err(|_| ())?;
        let seccomp_kill = self.seccomp_kill.into_status(CoverageLayer::SeccompKill)?;
        let landlock = self.landlock.into_status(CoverageLayer::Landlock)?;
        Ok(RecordedAuditCoverage::Evaluated {
            policy,
            coverage: AuditCoverage::new(seccomp_kill, landlock),
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct RootDto {
    dev: u64,
    ino: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct LandlockDto {
    handled: u64,
    rules: Vec<LandlockRuleDto>,
    /// カーネル監査の要求の記録（SEC-4）。無ければ `NotRecorded`（旧記録を「監査あり」と読まない）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audit: Option<LandlockAuditDto>,
}

/// カーネル監査の要求の記録。`mode` は `kernel_audit_requested` / `unavailable_abi_too_old`。
#[derive(Debug, Serialize, Deserialize)]
struct LandlockAuditDto {
    mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    detected_abi: Option<u32>,
}

impl LandlockAuditDto {
    fn from_record(audit: RecordedLandlockAudit) -> Option<Self> {
        match audit {
            RecordedLandlockAudit::KernelAuditRequested => Some(Self {
                mode: "kernel_audit_requested".to_owned(),
                detected_abi: None,
            }),
            RecordedLandlockAudit::Unavailable { detected_abi } => Some(Self {
                mode: "unavailable_abi_too_old".to_owned(),
                detected_abi: Some(detected_abi),
            }),
            _ => None,
        }
    }

    /// untrusted な入力を検証して戻す。未知の mode、`detected_abi` の欠落・0・要求 ABI 以上は破損として拒否する。
    fn into_record(self) -> Result<RecordedLandlockAudit, ()> {
        match (self.mode.as_str(), self.detected_abi) {
            ("kernel_audit_requested", None) => Ok(RecordedLandlockAudit::KernelAuditRequested),
            // 範囲の規則は書き込み側（`with_audit`）と同じ `validate` が唯一の定義。
            ("unavailable_abi_too_old", Some(abi)) => {
                RecordedLandlockAudit::Unavailable { detected_abi: abi }
                    .validate()
                    .map_err(|_| ())
            }
            _ => Err(()),
        }
    }
}

/// Landlock ルール 1 件。`origin` は `root` / `mount`（`index` 必須）/ `tmpfs`（利用者指定の tmpfs）/ `implicit`。
#[derive(Debug, Serialize, Deserialize)]
struct LandlockRuleDto {
    path: String,
    allowed: u64,
    origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    index: Option<u64>,
    /// launch 時のマウントの識別子（SEC-1・SEC-4）。Mount 由来のルール（`mount` / `tmpfs` / `implicit`）だけが
    /// 持つ。キーが無ければ旧記録（exec は拒否する）。`null`・型違い・`root` の規則への付与・一部だけの付与は破損。
    /// 1 規則あたり約 70〜90 バイト増えるため、識別子つきで `MAX_STATE_FILE_BYTES` に収まる現実的な規則数は
    /// およそ数百本まで（超える構成は書き込みが `InvalidArgument` で失敗し、launch も失敗する）。
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_value"
    )]
    mount: Option<MountIdentityDto>,
}

/// マウントの識別子（`mnt_id`・`dev`・`ino`・`read_only`）。
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MountIdentityDto {
    mnt_id: u64,
    dev: u64,
    ino: u64,
    read_only: bool,
}

/// キーが在れば値を必須にする（`null` は拒否。`default` がキー欠落を `None` にする）。
fn present_value<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

impl LaunchIsolationDto {
    fn from_record(record: &LaunchIsolationRecord) -> Self {
        let rules = record
            .landlock()
            .rules()
            .iter()
            .map(|r| {
                let (origin, index) = match r.target() {
                    RecordedTarget::Root => ("root", None),
                    RecordedTarget::Mount { index, .. } => ("mount", Some(*index as u64)),
                    RecordedTarget::Tmpfs { .. } => ("tmpfs", None),
                    RecordedTarget::Implicit(_) => ("implicit", None),
                };
                LandlockRuleDto {
                    path: r.target().as_str().to_owned(),
                    allowed: r.allowed(),
                    origin: origin.to_owned(),
                    index,
                    mount: r.mount().map(|m| MountIdentityDto {
                        mnt_id: m.mnt_id(),
                        dev: m.dev(),
                        ino: m.ino(),
                        read_only: m.read_only(),
                    }),
                }
            })
            .collect();
        Self {
            root: RootDto {
                dev: record.root().dev(),
                ino: record.root().ino(),
            },
            landlock: LandlockDto {
                handled: record.landlock().handled(),
                rules,
                audit: LandlockAuditDto::from_record(record.landlock().audit()),
            },
            audit_coverage: AuditCoverageDto::from_record(record.audit_coverage()).map(|mut c| {
                if record.audit_coverage_record() == AuditCoverageRecordOutcome::Failed {
                    c.record = Some("failed".to_owned());
                }
                c
            }),
            id_mapping: record.id_mapping().map(IdMappingDto::from_record),
            capabilities: record
                .capabilities()
                .map(|c| c.iter().map(|c| c.as_str().to_owned()).collect()),
            root_readonly: record.root_readonly(),
            pod_pid_ns: record.pod_pid_ns().map(|(dev, ino)| RootDto { dev, ino }),
        }
    }

    /// untrusted な入力を検証つきのコンストラクタだけで組み直す。件数は確保の前に検証する。
    fn into_record(self) -> Result<LaunchIsolationRecord, ()> {
        if self.landlock.rules.len() > MAX_RECORDED_RULES {
            return Err(());
        }
        let rules = self
            .landlock
            .rules
            .into_iter()
            .map(LandlockRuleDto::into_rule)
            .collect::<Result<Vec<_>, _>>()?;
        let audit = match self.landlock.audit {
            Some(a) => a.into_record()?,
            None => RecordedLandlockAudit::NotRecorded,
        };
        let landlock = RecordedLandlock::new(self.landlock.handled, rules)
            .map_err(|_| ())?
            .with_audit(audit)
            .map_err(|_| ())?;
        let record = LaunchIsolationRecord::from_parts(
            RootIdentity::new(self.root.dev, self.root.ino),
            landlock,
        );
        let record = match self.audit_coverage {
            Some(c) => {
                let failed = match c.record.as_deref() {
                    None => false,
                    Some("failed") => true,
                    Some(_) => return Err(()),
                };
                match c.into_record()? {
                    RecordedAuditCoverage::Evaluated { policy, coverage } => {
                        let r = record.with_audit_coverage(policy, coverage);
                        if failed {
                            // 縮退していない評価との矛盾は破損として拒否する。
                            r.with_audit_coverage_record_failed().map_err(|_| ())?
                        } else {
                            r
                        }
                    }
                    _ => record,
                }
            }
            None => record,
        };
        let record = match self.id_mapping {
            Some(m) => record.with_id_mapping(m.into_record()?),
            None => record,
        };
        let record = match self.capabilities {
            Some(names) => record.with_capabilities(capabilities_from_names(&names)?),
            None => record,
        };
        let record = match self.root_readonly {
            Some(ro) => record.with_root_readonly(ro),
            None => record,
        };
        Ok(match self.pod_pid_ns {
            Some(RootDto { dev, ino }) => record.with_pod_pid_ns(dev, ino),
            None => record,
        })
    }
}

/// `pod_pid_ns` のキーが在るとき `{dev, ino}` の数値の組だけを受ける（`null` は拒否。`default` がキー欠落を `None` に
/// する）。
fn pod_pid_ns_object<'de, D>(d: D) -> Result<Option<RootDto>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    RootDto::deserialize(d).map(Some)
}

/// `root_readonly` のキーが在るとき bool だけを受ける（`null` は拒否。`default` がキー欠落を `None` にする）。
fn root_readonly_bool<'de, D>(d: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bool::deserialize(d).map(Some)
}

/// `capabilities` のキーが在るとき配列だけを受ける（`null` は拒否。`default` がキー欠落を `None` にする）。
fn capabilities_array<'de, D>(d: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::<String>::deserialize(d).map(Some)
}

/// 記録された `CAP_*` 名を許可集合へ組み直す。件数は確保の前に既知の capability 数で検証し、未知名・
/// OCI 既定外を含む集合は破損として拒否する（`ContainerCapabilities::restrict`。SEC-1）。
fn capabilities_from_names(names: &[String]) -> Result<ContainerCapabilities, ()> {
    if names.len() > Capability::ALL.len() {
        return Err(());
    }
    let mut set = CapabilitySet::empty();
    for n in names {
        set = set.with(Capability::from_name(n).ok_or(())?);
    }
    ContainerCapabilities::restrict(set).map_err(|_| ())
}

impl LandlockRuleDto {
    fn into_rule(self) -> Result<RecordedRule, ()> {
        let target = match (self.origin.as_str(), self.index) {
            ("root", None) if self.path == "/" => RecordedTarget::Root,
            ("mount", Some(index)) => RecordedTarget::Mount {
                destination: MountDestination::parse(&self.path).map_err(|_| ())?,
                index: usize::try_from(index).map_err(|_| ())?,
            },
            ("tmpfs", None) => RecordedTarget::Tmpfs {
                destination: MountDestination::parse(&self.path).map_err(|_| ())?,
            },
            ("implicit", None) => RecordedTarget::Implicit(
                ImplicitDevMount::ALL
                    .into_iter()
                    .find(|m| m.destination() == self.path)
                    .ok_or(())?,
            ),
            _ => return Err(()),
        };
        let rule = RecordedRule::new(target, self.allowed);
        match self.mount {
            Some(m) => Ok(rule.with_mount(
                RecordedMountIdentity::new(m.mnt_id, m.dev, m.ino, m.read_only).map_err(|_| ())?,
            )),
            None => Ok(rule),
        }
    }
}

/// `state.json` の rlimit 1 件（OCI `process.rlimits` の `type`・`soft`・`hard` と同じ名前）。
#[derive(Debug, Serialize, Deserialize)]
struct RlimitDto {
    #[serde(rename = "type")]
    kind: String,
    soft: u64,
    hard: u64,
}

impl RlimitDto {
    fn from_rlimit(r: &Rlimit) -> Self {
        Self {
            kind: r.kind().as_oci_name().to_owned(),
            soft: r.soft(),
            hard: r.hard(),
        }
    }

    fn into_rlimit(self) -> Result<Rlimit, TraitError> {
        Rlimit::new(RlimitKind::from_oci_name(&self.kind)?, self.soft, self.hard)
    }
}

impl StateDto {
    fn from_record(record: &StateRecord) -> Result<Self, TraitError> {
        let bundle = check_bundle(record.bundle())?.to_owned();
        let status = record.status();
        let rootfs_overlay = match record.rootfs_overlay() {
            None => None,
            Some(r) => {
                let text = |p: &Path| {
                    p.to_str().map(str::to_owned).ok_or_else(|| {
                        err(
                            ErrorCode::InvalidArgument,
                            "rootfs overlay path is not UTF-8",
                        )
                    })
                };
                let id = |(dev, ino): (u64, u64)| DevInoDto { dev, ino };
                Some(RootfsOverlayDto {
                    lower: text(r.lower())?,
                    upper: text(r.upper())?,
                    work: text(r.work())?,
                    owner: r.owner().map(|o| RootfsOverlayOwnerDto {
                        token: o.token().to_owned(),
                        upper: id(o.upper_identity()),
                        work: id(o.work_identity()),
                        rootfs: o.rootfs_identity().map(id),
                    }),
                })
            }
        };
        Ok(Self {
            oci_version: if rootfs_overlay.is_some() {
                OCI_VERSION_ROOTFS_OVERLAY
            } else {
                OCI_VERSION
            }
            .to_owned(),
            id: status.id().as_str().to_owned(),
            status: status.state().as_str().to_owned(),
            pid: status.pid().map(NonZeroU32::get),
            bundle,
            revision: record.revision().value(),
            exit_code: status.exit_code(),
            termination_reason: status.termination_reason().map(|r| r.as_str().to_owned()),
            exited_at_nanos: status.exited_at().map(ExitTime::as_unix_nanos),
            cgroup_scope: record.cgroup().map(|c| c.scope().as_str().to_owned()),
            cgroup_instance: record.cgroup().map(|c| c.instance().value()),
            instance: record.instance().map(ContainerInstance::value),
            supervisor_pid: record.supervisor_pid().map(NonZeroU32::get),
            health: record.health().map(|h| h.as_str().to_owned()),
            restart_count: record.restart_count(),
            annotations: record
                .annotations()
                .iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            rlimits: record
                .rlimits()
                .map(|set| set.iter().map(RlimitDto::from_rlimit).collect()),
            launch_isolation: record
                .launch_isolation()
                .map(LaunchIsolationDto::from_record),
            image_rootfs: match record.image_rootfs() {
                None => None,
                Some(r) => Some(ImageRootfsDto {
                    path: r
                        .relative_path()
                        .to_str()
                        .ok_or_else(|| {
                            err(ErrorCode::InvalidArgument, "image rootfs path is not UTF-8")
                        })?
                        .to_owned(),
                    dev: r.identity().0,
                    ino: r.identity().1,
                    token: r.token().map(str::to_owned),
                    ownership: match r.ownership() {
                        ImageRootfsOwnership::SubordinateIds => {
                            Some(ImageRootfsOwnership::SUBORDINATE_TEXT.to_owned())
                        }
                        _ => None,
                    },
                }),
            },
            rootfs_overlay,
            explicit_stop: record.explicit_stop() == ExplicitStop::Recorded,
        })
    }

    /// 公開コンストラクタで組み直し、矛盾があれば `Internal`（壊れた値を表現させない）。
    ///
    /// 書き込み側（`from_record`）が拒否する値は読み込み側でも破損として拒否する（読めても
    /// `update` で書き戻せないレコードを健全扱いにしないため。回復は `purge_corrupted`）。
    fn into_record(self, dir_id: &ContainerId) -> Result<StateRecord, TraitError> {
        let corrupted = || internal("state file is inconsistent");
        // 印の版と overlay の欄は必ず対で現れる（片方だけは破損。古い版が欄を無視して起動しないための印）。
        match (self.oci_version.as_str(), self.rootfs_overlay.is_some()) {
            (OCI_VERSION, false) | (OCI_VERSION_ROOTFS_OVERLAY, true) => {}
            (OCI_VERSION, true) | (OCI_VERSION_ROOTFS_OVERLAY, false) => return Err(corrupted()),
            _ => return Err(internal("state file has an unsupported ociVersion")),
        }
        if check_bundle(Path::new(&self.bundle)).is_err() {
            return Err(corrupted());
        }
        let id = ContainerId::new(self.id).map_err(|_| corrupted())?;
        if id != *dir_id {
            return Err(corrupted());
        }
        let pid = match self.pid {
            Some(p) => Some(NonZeroU32::new(p).ok_or_else(corrupted)?),
            None => None,
        };
        let termination = match self.termination_reason.as_deref() {
            Some(r) => Some(TerminationReason::parse(r).ok_or_else(corrupted)?),
            None => None,
        };
        let exited_at = match self.exited_at_nanos {
            Some(n) => Some(ExitTime::from_unix_nanos(n).ok_or_else(corrupted)?),
            None => None,
        };
        let status = match (self.status.as_str(), pid, self.exit_code) {
            ("creating", None, None) => ContainerStatus::creating(id),
            ("created", p, None) => ContainerStatus::created(id, p),
            ("running", p, None) => ContainerStatus::running(id, p),
            ("stopped", None, code) => match termination {
                Some(reason) => {
                    ContainerStatus::stopped_with_reason_at(id, code, reason, exited_at)
                }
                None => ContainerStatus::stopped_at(id, code, exited_at),
            },
            _ => return Err(corrupted()),
        };
        // 終了検知時刻も stopped のときだけ持てる（それ以外での出現は破損。契約 15）。
        if exited_at.is_some() && status.exited_at().is_none() {
            return Err(corrupted());
        }
        // 終了理由は stopped のときだけ持てる（それ以外での出現は破損）。
        if termination.is_some() && status.termination_reason().is_none() {
            return Err(corrupted());
        }
        // 明示 stop の記録も stopped のときだけ持てる（それ以外での出現は破損。契約 14）。
        if self.explicit_stop && status.state() != ContainerState::Stopped {
            return Err(corrupted());
        }
        let cgroup = match (self.cgroup_scope.as_deref(), self.cgroup_instance) {
            (None, None) => None,
            (Some(scope), Some(instance)) if instance <= self.revision => {
                Some(CgroupPlacement::new(
                    CgroupScope::new(scope).map_err(|_| corrupted())?,
                    StateRevision::from_raw(instance),
                ))
            }
            _ => return Err(corrupted()),
        };
        // 識別子は create で割り当てた revision 以下のはず（超えるものは破損。契約 16）。
        let instance = match self.instance {
            Some(i) if i <= self.revision => Some(ContainerInstance::from_raw(i)),
            Some(_) => return Err(corrupted()),
            None => None,
        };
        let supervisor_pid = match self.supervisor_pid {
            Some(p) => Some(NonZeroU32::new(p).ok_or_else(corrupted)?),
            None => None,
        };
        let health = match self.health.as_deref() {
            Some(h) => Some(HealthStatus::parse(h).ok_or_else(corrupted)?),
            None => None,
        };
        // state.json は untrusted。書き込み側と同じ上限・キー形式で再検証し、違反は破損とする。
        let annotations = Annotations::new(self.annotations).map_err(|_| corrupted())?;
        // rlimit の記録も untrusted。件数は確保の前に上限を検証し、公開コンストラクタで組み直す。
        let rlimits = match self.rlimits {
            None => None,
            Some(items) => {
                if items.len() > Rlimits::MAX_LEN {
                    return Err(corrupted());
                }
                let items = items
                    .into_iter()
                    .map(RlimitDto::into_rlimit)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| corrupted())?;
                Some(Rlimits::new(items).map_err(|_| corrupted())?)
            }
        };
        // launch 時の分離の記録も untrusted。破損は `Internal`（exec が壊れた記録を信用しない）。
        let launch_isolation = match self.launch_isolation {
            None => None,
            Some(dto) => Some(dto.into_record().map_err(|()| corrupted())?),
        };
        // core が作った rootfs の記録も untrusted。破損は `Internal`（delete が壊れた記録で消さない）。
        let image_rootfs = match self.image_rootfs {
            None => None,
            Some(dto) => {
                let rec = ImageRootfsRecord::new(PathBuf::from(dto.path), dto.dev, dto.ino)
                    .map_err(|_| corrupted())?;
                let rec = match dto.token {
                    None => rec,
                    Some(t) => rec.with_token(t).map_err(|_| corrupted())?,
                };
                Some(match dto.ownership.as_deref() {
                    None => rec,
                    Some(ImageRootfsOwnership::SUBORDINATE_TEXT) => {
                        rec.with_subordinate_ownership()
                    }
                    Some(_) => return Err(corrupted()),
                })
            }
        };
        let record = StateRecord::new(
            status,
            PathBuf::from(self.bundle),
            StateRevision::from_raw(self.revision),
        )
        .map_err(|_| corrupted())?
        .with_supervision(SupervisionState::new(
            supervisor_pid,
            health,
            self.restart_count,
        ))
        .with_annotations(annotations);
        let record = match rlimits {
            Some(r) => record.with_rlimits(r),
            None => record,
        };
        let record = match launch_isolation {
            Some(l) => record.with_launch_isolation(l),
            None => record,
        };
        let record = match image_rootfs {
            Some(r) => record.with_image_rootfs(r),
            None => record,
        };
        let record = match self.rootfs_overlay {
            Some(dto) => {
                let ov =
                    RootfsOverlayRecord::new(dto.lower.into(), dto.upper.into(), dto.work.into())
                        .map_err(|_| corrupted())?;
                let ov = match dto.owner {
                    None => ov,
                    Some(o) => ov.with_owner(
                        RootfsOverlayOwner::new(
                            o.token,
                            (o.upper.dev, o.upper.ino),
                            (o.work.dev, o.work.ino),
                        )
                        .and_then(|owner| match o.rootfs {
                            None => Ok(owner),
                            Some(r) => owner.with_rootfs_identity((r.dev, r.ino)),
                        })
                        .map_err(|_| corrupted())?,
                    ),
                };
                record.with_rootfs_overlay(ov)
            }
            None => record,
        };
        let record = if self.explicit_stop {
            record.with_explicit_stop(ExplicitStop::Recorded)
        } else {
            record
        };
        let record = match instance {
            Some(i) => record.with_instance(i),
            None => record,
        };
        Ok(match cgroup {
            Some(c) => record.with_cgroup(c),
            None => record,
        })
    }
}

/// 期限つきでファイルの排他ロックを取る（REPAIR-5）。
///
/// `FileStateStore::lock` から呼ばれ、`@lock` を別プロセス（CLI・supervisor。TASK-157.9・SUP-1）が
/// 保持している間は [`LOCK_RETRY_INTERVAL`]（1ms）間隔で再試行し、`deadline` を過ぎたら `Timeout` で失敗する（無期限に待たない）。
/// std の `File::try_lock` のみを使うため追加依存なしで 3 OS で動く。ロックは `StoreGuard` の drop の明示 unlock で解放され、
/// 保持プロセスが死んでも OS が解放する。待ち順は保証しない（公平性は解放側の
/// `LOCK_HANDOFF_GAP` で補う。期限は変わらない）。
fn lock_file_until(file: &File, deadline: Instant) -> Result<(), TraitError> {
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(err(
                        ErrorCode::Timeout,
                        "timed out waiting for the state lock",
                    ));
                }
                std::thread::sleep(LOCK_RETRY_INTERVAL);
            }
            Err(std::fs::TryLockError::Error(_)) => {
                return Err(internal("failed to lock the state store"));
            }
        }
    }
}

/// 3 OS 共通の試験（状態ルートの解決規則と、Windows での fail-closed。OCI-5・CLI-1）。
#[cfg(test)]
mod platform_tests {
    use super::*;

    /// OCI-7・REPAIR-1: plugin-cri と CLI が共有するイメージストアの相対パスの値を固定する。
    #[test]
    fn oci7_4776_cri_image_store_subdir_value_is_fixed() {
        assert_eq!(CRI_IMAGE_STORE_SUBDIR, ".cri/images");
        assert_eq!(
            Path::new(CRI_IMAGE_STORE_SUBDIR).components().count(),
            2,
            "two plain components under the state root"
        );
    }

    /// OCI-5・IO-3: 許可リストの errno（EINVAL=22・ENOTSUP=45）で失敗したときだけ代替の fsync へ切り替える。
    #[test]
    fn oci5_sync_falls_back_only_on_listed_errnos() {
        use std::cell::Cell;
        use std::io::Error;
        let list = [22, 45];
        for errno in list {
            let called = Cell::new(0);
            let r = sync_with_fallback(
                || Err(Error::from_raw_os_error(errno)),
                || {
                    called.set(called.get() + 1);
                    Ok(())
                },
                &list,
            );
            assert!(r.is_ok(), "errno {errno}");
            assert_eq!(called.get(), 1, "errno {errno}");
        }
        // 代替も失敗したらその失敗を返す。
        let r = sync_with_fallback(
            || Err(Error::from_raw_os_error(22)),
            || Err(Error::from_raw_os_error(5)),
            &list,
        );
        assert_eq!(r.unwrap_err().raw_os_error(), Some(5));
    }

    /// OCI-5・IO-3: 許可リスト外の errno（EIO=5）・errno なしの失敗・空リストは切り替えずに失敗（fail-closed）。
    #[test]
    fn oci5_sync_does_not_fall_back_on_other_errors() {
        use std::cell::Cell;
        use std::io::{Error, ErrorKind};
        let called = Cell::new(0);
        let plain = || {
            called.set(called.get() + 1);
            Ok(())
        };
        let r = sync_with_fallback(|| Err(Error::from_raw_os_error(5)), plain, &[22, 45]);
        assert_eq!(r.unwrap_err().raw_os_error(), Some(5));
        let r = sync_with_fallback(|| Err(Error::from(ErrorKind::Other)), plain, &[22, 45]);
        assert_eq!(r.unwrap_err().kind(), ErrorKind::Other);
        let r = sync_with_fallback(|| Err(Error::from_raw_os_error(22)), plain, &[]);
        assert_eq!(r.unwrap_err().raw_os_error(), Some(22));
        assert_eq!(called.get(), 0);
        // 成功時は代替を呼ばない。
        assert!(sync_with_fallback(|| Ok(()), plain, &[22]).is_ok());
        assert_eq!(called.get(), 0);
    }

    /// SUP-1・REPAIR-5: 参照が無く解放から間隔が経ったゲートだけを回収する。
    #[test]
    fn sup1_repair5_2229_prune_idle_gates_keeps_recent_and_used() {
        let now = Instant::now();
        let mk = |release: Option<Instant>, held: bool| {
            let g = Arc::new(RootGate::default());
            {
                let mut st = g.state.lock().unwrap();
                st.held = held;
                st.last_release = release;
            }
            g
        };
        let mut map: BTreeMap<PathBuf, Arc<RootGate>> = BTreeMap::new();
        map.insert("idle".into(), mk(Some(now - LOCK_HANDOFF_GAP), false));
        map.insert("never".into(), mk(None, false));
        map.insert("recent".into(), mk(Some(now), false));
        map.insert("held".into(), mk(Some(now - LOCK_HANDOFF_GAP), true));
        let used = mk(Some(now - LOCK_HANDOFF_GAP), false);
        map.insert("used".into(), Arc::clone(&used));
        map.insert("keep".into(), mk(Some(now - LOCK_HANDOFF_GAP), false));
        prune_idle_gates(&mut map, Path::new("keep"), now);
        let left: Vec<_> = map
            .keys()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, ["held", "keep", "recent", "used"]);
    }

    /// SUP-1・REPAIR-5: 前回解放が無い・間隔が経過済みなら待たない。
    #[test]
    fn sup1_repair5_2229_handoff_wait_zero_when_no_gap_needed() {
        let now = Instant::now();
        let deadline = now + STATE_LOCK_TIMEOUT;
        assert_eq!(handoff_wait(None, now, deadline), Duration::ZERO);
        let old = now - LOCK_HANDOFF_GAP;
        assert_eq!(handoff_wait(Some(old), now, deadline), Duration::ZERO);
    }

    /// SUP-1: 間隔の半分しか経っていなければ残りの半分だけ待つ。
    #[test]
    fn sup1_repair5_2229_handoff_wait_returns_remaining_gap() {
        let now = Instant::now();
        let deadline = now + STATE_LOCK_TIMEOUT;
        let released = now - LOCK_HANDOFF_GAP / 2;
        assert_eq!(
            handoff_wait(Some(released), now, deadline),
            LOCK_HANDOFF_GAP / 2
        );
    }

    /// REPAIR-5: 待ちは期限までの残りで頭打ちになり、期限後は 0。
    #[test]
    fn sup1_repair5_2229_handoff_wait_is_capped_by_deadline() {
        let now = Instant::now();
        let near = now + Duration::from_millis(1);
        assert_eq!(handoff_wait(Some(now), now, near), Duration::from_millis(1));
        assert_eq!(handoff_wait(Some(now), now, now), Duration::ZERO);
    }

    /// SUP-1: 同じ状態ルートを共有するゲートは、保持中は取れず、解放後も間隔が経つまで取れない。
    #[test]
    fn sup1_2229_root_gate_enforces_gap_across_acquirers() {
        let gate = RootGate::default();
        let far = || Instant::now() + STATE_LOCK_TIMEOUT;
        gate.acquire(far()).unwrap();
        // 保持中は期限で Timeout になる。
        let short = Instant::now() + Duration::from_millis(5);
        assert_eq!(code(gate.acquire(short)), "TIMEOUT");
        gate.release();
        // 解放直後の取得は、少なくとも間隔の残りだけ待たされる。
        let start = Instant::now();
        gate.acquire(far()).unwrap();
        assert!(start.elapsed() >= LOCK_HANDOFF_GAP - Duration::from_micros(500));
        gate.release();
    }

    /// SUP-1: 同じ正規ルートは同じゲートを共有し、別ルートは別ゲートになる。
    #[test]
    fn sup1_2229_root_gate_is_shared_per_root() {
        let a1 = root_gate(Path::new("/gate-test/a"));
        let a2 = root_gate(Path::new("/gate-test/a"));
        let b = root_gate(Path::new("/gate-test/b"));
        assert!(Arc::ptr_eq(&a1, &a2));
        assert!(!Arc::ptr_eq(&a1, &b));
    }

    fn code<T: std::fmt::Debug>(r: Result<T, TraitError>) -> &'static str {
        r.unwrap_err().code().as_str()
    }

    /// 一時領域（`ScratchDir`。drop で消える）とその下のロックファイルのパスを返す。
    /// 呼び出し側は試験の最後まで guard を束縛する（pid だけの名前の残骸を避ける。REPAIR-12）。
    fn scratch_lock_file(tag: &str) -> (crate::scratch_root::ScratchDir, PathBuf) {
        let scratch = crate::scratch_root::ScratchDir::new(
            &format!("fandhe-state-lockfile-{tag}"),
            Duration::from_secs(10),
        );
        let path = scratch.path().join(LOCK_FILE_NAME);
        (scratch, path)
    }

    fn open_lock(path: &Path) -> File {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .unwrap()
    }

    /// 子プロセスを kill して期限つきで回収する RAII（REPAIR-5。assert 失敗でも `sleep` を残さない）。
    #[cfg(unix)]
    struct SleepChild(std::process::Child);

    #[cfg(unix)]
    impl SleepChild {
        /// `dup`（同じ OFD の複製）を stdin として持つ `sleep` 子を起動する。
        fn spawn_holding(dup: File) -> Self {
            let child = std::process::Command::new("sleep")
                .arg("30")
                .stdin(std::process::Stdio::from(dup))
                .spawn()
                .unwrap();
            Self(child)
        }
    }

    #[cfg(unix)]
    impl Drop for SleepChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let end = Instant::now() + Duration::from_secs(5);
            while Instant::now() < end {
                if !matches!(self.0.try_wait(), Ok(None)) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    /// OCI-5・REPAIR-5: fork 子が `@lock` の fd 複製を持って待機していても、`StoreGuard` の drop の
    /// 直後に別の取得が期限内に通る。陽性対照として、close だけでは子の持つ OFD のロックが残ることも固定する。
    #[cfg(unix)]
    #[test]
    fn oci5_repair5_3471_store_guard_drop_releases_lock_despite_inherited_fd() {
        let (_scratch, path) = scratch_lock_file("inherit3471");
        let file = open_lock(&path);
        file.try_lock().unwrap();
        let process_state = Mutex::new(LockedState::default());
        let gate = Arc::new(RootGate::default());
        gate.acquire(Instant::now() + Duration::from_secs(2))
            .unwrap();
        let guard = StoreGuard {
            process: process_state.lock().unwrap(),
            gate: Arc::clone(&gate),
            file: Some(file),
        };
        let dup = guard.file.as_ref().unwrap().try_clone().unwrap();
        let mut child = SleepChild::spawn_holding(dup);
        let probe = open_lock(&path);
        let held = probe.try_lock();
        drop(guard);
        let waiter = open_lock(&path);
        let started = Instant::now();
        let acquired = lock_file_until(&waiter, started + Duration::from_secs(2));
        let elapsed = started.elapsed();
        let child_alive = matches!(child.0.try_wait(), Ok(None));

        // 陽性対照: unlock せず close しただけでは、子が複製を持つ間ロックが残る。
        let (_scratch2, path2) = scratch_lock_file("inherit3471ctl");
        let plain = open_lock(&path2);
        plain.try_lock().unwrap();
        let _child2 = SleepChild::spawn_holding(plain.try_clone().unwrap());
        drop(plain);
        let control = open_lock(&path2).try_lock();

        assert!(matches!(held, Err(std::fs::TryLockError::WouldBlock)));
        assert!(acquired.is_ok(), "{acquired:?}");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        assert!(child_alive);
        assert!(matches!(control, Err(std::fs::TryLockError::WouldBlock)));
    }

    /// OCI-5・REPAIR-5: unlock が失敗しても close は続き、panic せず `UnlockFailed` を返す。
    #[cfg(unix)]
    #[test]
    fn oci5_repair5_3471_release_continues_close_when_unlock_fails() {
        let (_scratch, path) = scratch_lock_file("unlockfail3471");
        let file = open_lock(&path);
        file.try_lock().unwrap();
        let outcome = release_lock_file_with(file, |_| Err(std::io::Error::other("injected")));
        assert_eq!(outcome, LockRelease::UnlockFailed);
        let waiter = open_lock(&path);
        lock_file_until(&waiter, Instant::now() + Duration::from_secs(2)).unwrap();
        waiter.unlock().unwrap();

        let ok = open_lock(&path);
        ok.try_lock().unwrap();
        assert_eq!(release_lock_file(ok), LockRelease::Unlocked);
    }

    /// REPAIR-5・TASK-157.9: 別の記述子が保持するロックは期限で打ち切り、`Timeout` で失敗する（3 OS）。
    #[test]
    fn repair5_task157_9_lock_file_until_times_out_when_held() {
        let (_scratch, path) = scratch_lock_file("timeout");
        let holder = open_lock(&path);
        holder.try_lock().unwrap();
        let waiter = open_lock(&path);
        let started = Instant::now();
        let e = lock_file_until(&waiter, started + Duration::from_millis(200)).unwrap_err();
        assert_eq!(e.code().as_str(), "TIMEOUT");
        assert_eq!(e.message(), "timed out waiting for the state lock");
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(200), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        // 明示 unlock で解放する（close だけでは並列の fork 子が fd の複製を持つ間は解放されない）。
        holder.unlock().unwrap();
        drop(holder);
        drop(waiter);
    }

    /// TASK-157.9: 保持側が解放すれば（即時でも期限内の遅延でも）取得できる（3 OS）。
    #[test]
    fn repair5_task157_9_lock_file_until_acquires_after_release() {
        let (_scratch, path) = scratch_lock_file("acquire");
        let holder = open_lock(&path);
        holder.try_lock().unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            // 並列の他の試験の fork 子が fd の複製を持っても `LOCK_UN` で解放される（REPAIR-12）。
            holder.unlock().unwrap();
            drop(holder);
        });
        let waiter = open_lock(&path);
        lock_file_until(&waiter, Instant::now() + Duration::from_secs(5)).unwrap();
        releaser.join().unwrap();
        // こちらも明示 unlock で解放する（並列の fork 子が複製を持つ間は、close だけでは解放されない）。
        waiter.unlock().unwrap();
        drop(waiter);
        // 解放済みなら即座に取れる。
        let again = open_lock(&path);
        lock_file_until(&again, Instant::now() + Duration::from_secs(1)).unwrap();
        drop(again);
    }

    #[test]
    fn oci5_root_path_resolution() {
        assert_eq!(
            resolve_default(true, None).unwrap(),
            PathBuf::from("/run/fandhe-container")
        );
        // Windows では "/run/user/1000" が絶対パスでないため、OS ごとの絶対パスを使う。
        let xdg = std::env::temp_dir();
        assert_eq!(
            resolve_default(false, Some(xdg.clone().into_os_string())).unwrap(),
            xdg.join("fandhe-container")
        );
        for bad in [
            None,
            Some(OsString::new()),
            Some(OsString::from("run/user")),
        ] {
            assert_eq!(code(resolve_default(false, bad)), "FAILED_PRECONDITION");
        }
    }

    /// 既定の綴りの揺れが明示（`from_override`）と同じ答えに揃うこと（CLI-1・#5283）。
    #[cfg(unix)]
    #[test]
    fn cli1_5283_default_root_is_normalized_like_override() {
        for xdg in [
            "/run/user/7",
            "/run/user/7/",
            "/run//user/7",
            "/run/user/./7",
        ] {
            let got = resolve_default(false, Some(OsString::from(xdg))).unwrap();
            assert_eq!(got, PathBuf::from("/run/user/7/fandhe-container"), "{xdg}");
            assert_eq!(StateRoot::from_override(got.clone()).unwrap().path(), got);
        }
        let e = resolve_default(false, Some(OsString::from("/run/user/../7"))).unwrap_err();
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            e.message(),
            "XDG_RUNTIME_DIR must not contain parent directory components"
        );
    }

    #[test]
    fn oci5_sec4_4665_macos_host_default_root_is_refused_by_design() {
        let abs = std::env::temp_dir().into_os_string();
        for is_root in [true, false] {
            for xdg in [
                None,
                Some(OsString::new()),
                Some(OsString::from("run/user")),
                Some(abs.clone()),
            ] {
                let e =
                    resolve_default_for_host(DefaultRootHost::MacosHost, is_root, xdg).unwrap_err();
                assert_eq!(e.code(), ErrorCode::FailedPrecondition);
                assert_eq!(e.code().as_str(), "FAILED_PRECONDITION");
                assert_eq!(e.message(), MSG_MACOS_HOST_DEFAULT_ROOT_REFUSED);
                assert!(e.message().contains("--root"));
                assert!(!e.message_truncated());
            }
        }
    }

    #[test]
    fn oci5_4665_linux_guest_default_is_unchanged() {
        assert_eq!(
            resolve_default_for_host(DefaultRootHost::LinuxGuest, true, None).unwrap(),
            PathBuf::from("/run/fandhe-container")
        );
        let xdg = std::env::temp_dir();
        assert_eq!(
            resolve_default_for_host(
                DefaultRootHost::LinuxGuest,
                false,
                Some(xdg.clone().into_os_string())
            )
            .unwrap(),
            xdg.join("fandhe-container")
        );
        for bad in [
            None,
            Some(OsString::new()),
            Some(OsString::from("run/user")),
        ] {
            assert_eq!(
                code(resolve_default_for_host(
                    DefaultRootHost::LinuxGuest,
                    false,
                    bad
                )),
                "FAILED_PRECONDITION"
            );
        }
    }

    #[test]
    fn oci5_sec4_win1_4782_windows_host_default_root_is_refused_by_design() {
        let abs = std::env::temp_dir().into_os_string();
        for is_root in [true, false] {
            for xdg in [
                None,
                Some(OsString::new()),
                Some(OsString::from("run/user")),
                Some(abs.clone()),
            ] {
                let e = resolve_default_for_host(DefaultRootHost::WindowsHost, is_root, xdg)
                    .unwrap_err();
                assert_eq!(e.code(), ErrorCode::FailedPrecondition);
                assert_eq!(e.code().as_str(), "FAILED_PRECONDITION");
                assert_eq!(
                    e.message(),
                    "default state root is not defined on a Windows host by design; \
                     pass --root or use the Linux guest path"
                );
                assert!(!e.message_truncated());
            }
        }
    }

    #[test]
    fn oci5_4665_current_host_matches_target_os() {
        #[cfg(target_os = "linux")]
        assert_eq!(DefaultRootHost::current(), DefaultRootHost::LinuxGuest);
        #[cfg(target_os = "macos")]
        assert_eq!(DefaultRootHost::current(), DefaultRootHost::MacosHost);
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        assert_eq!(DefaultRootHost::current(), DefaultRootHost::WindowsHost);
    }

    #[test]
    fn oci5_override_must_be_absolute() {
        assert_eq!(
            code(StateRoot::from_override(PathBuf::from("relative/root"))),
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            code(StateRoot::resolve(Some(PathBuf::from("x")))),
            "INVALID_ARGUMENT"
        );
    }

    /// OCI-5: 上書き指定は末尾の区切り文字・`.` を取り除いて保持し、`..` を含むものは拒否する。
    #[test]
    fn oci5_override_is_normalized_and_rejects_parent_components() {
        let base = std::env::temp_dir().join("fandhe-root");
        let mut trailing = base.clone().into_os_string();
        trailing.push(std::path::MAIN_SEPARATOR_STR);
        let root = StateRoot::from_override(PathBuf::from(trailing)).unwrap();
        assert_eq!(root.path(), base.as_path());
        assert_eq!(root.path().as_os_str(), base.as_os_str());
        let dotted = StateRoot::from_override(base.join(".").join("x")).unwrap();
        assert_eq!(dotted.path().as_os_str(), base.join("x").as_os_str());
        let e = StateRoot::from_override(base.join("..").join("x")).unwrap_err();
        assert_eq!(e.code().as_str(), "INVALID_ARGUMENT");
        assert_eq!(
            e.message(),
            "state root must not contain parent directory components"
        );
    }

    /// OCI-5・SEC-4・WIN-1・CLI-1: Windows ホストでは状態ルートを作らずに `FailedPrecondition` で
    /// 設計上の恒久拒否をする。
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn oci5_4332_open_is_rejected_by_design_on_windows_host() {
        // 作られないことを照合するため、排他作成の `ScratchDir` の下の存在しない子を渡す（REPAIR-12）。
        let scratch = crate::scratch_root::ScratchDir::new(
            "fandhe-state-store-nolinux",
            std::time::Duration::from_secs(10),
        );
        let root = scratch.path().join("root");
        let e = FileStateStore::open(StateRoot::from_override(root.clone()).unwrap()).unwrap_err();
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(e.code().as_str(), "FAILED_PRECONDITION");
        assert_eq!(
            e.message(),
            "file state store is not supported on a Windows host by design; the state root belongs in the Linux guest"
        );
        assert!(!e.message_truncated());
        assert!(!root.exists());
        assert_eq!(std::fs::read_dir(scratch.path()).unwrap().count(), 0);
    }
}

/// 状態ルートの信頼検査の文言・コード・呼ぶ順の試験（OCI-5・SEC-4・REPAIR-12・#4950）。Linux と macOS で走る。
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod trust_check_tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    /// 正規化済みの作業ディレクトリ（macOS の `temp_dir` は symlink の下にある）と、後始末の guard。
    fn scratch(tag: &str) -> (PathBuf, crate::scratch_root::ScratchDir) {
        let guard = crate::scratch_root::ScratchDir::new(
            &format!("fandhe-ss-trust-{tag}"),
            Duration::from_secs(10),
        );
        (fs::canonicalize(guard.path()).expect("temp dir"), guard)
    }

    fn mkdir(path: &Path, mode: u32) {
        fs::create_dir(path).expect("mkdir");
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
    }

    fn open_at(path: &Path) -> Result<FileStateStore, TraitError> {
        FileStateStore::open(StateRoot::from_override(path.to_path_buf()).expect("root"))
    }

    #[track_caller]
    fn assert_err<T: std::fmt::Debug>(r: Result<T, TraitError>, code: &str, message: &str) {
        let e = r.unwrap_err();
        assert_eq!((e.code().as_str(), e.message()), (code, message));
    }

    const ROOT_KIND: &str = "state root must be a directory and not a symlink";
    const ROOT_MODE: &str = "state root must not be accessible by group or others";
    const ANCESTOR_MODE: &str =
        "ancestor of the state root must not be writable by group or others";

    /// ルート自身の検査（種別 → 権限ビット）の文言。
    #[test]
    fn sec4_4950_root_checks_report_fixed_messages() {
        let (d, _guard) = scratch("root");
        assert_err(
            open_at(&d.join("missing").join("root")),
            "NOT_FOUND",
            "parent of the state root does not exist",
        );
        let real = d.join("real");
        mkdir(&real, 0o700);
        symlink(&real, d.join("link")).expect("symlink");
        assert_err(open_at(&d.join("link")), "PERMISSION_DENIED", ROOT_KIND);
        fs::write(d.join("file"), b"").expect("file");
        assert_err(open_at(&d.join("file")), "PERMISSION_DENIED", ROOT_KIND);
        for mode in [0o750, 0o701, 0o720] {
            fs::set_permissions(&real, fs::Permissions::from_mode(mode)).expect("chmod");
            assert_err(open_at(&real), "PERMISSION_DENIED", ROOT_MODE);
        }
        assert_eq!(fs::read_dir(&real).expect("read_dir").count(), 0);
    }

    /// 祖先は group / other の書き込みを拒み、sticky は許す。ルート自身の検査が祖先より先。
    #[test]
    fn sec4_4950_ancestor_checks_run_after_root_checks() {
        let (d, _guard) = scratch("ancestor");
        for mode in [0o770, 0o707] {
            let parent = d.join(format!("p{mode:o}"));
            mkdir(&parent, mode);
            assert_err(
                open_at(&parent.join("root")),
                "PERMISSION_DENIED",
                ANCESTOR_MODE,
            );
            // 2 段上の祖先も見る。
            mkdir(&parent.join("mid"), 0o700);
            assert_err(
                open_at(&parent.join("mid").join("root")),
                "PERMISSION_DENIED",
                ANCESTOR_MODE,
            );
            mkdir(&parent.join("wide"), 0o755);
            assert_err(
                open_at(&parent.join("wide")),
                "PERMISSION_DENIED",
                ROOT_MODE,
            );
            symlink(parent.join("mid"), parent.join("link")).expect("symlink");
            assert_err(
                open_at(&parent.join("link")),
                "PERMISSION_DENIED",
                ROOT_KIND,
            );
        }
        let sticky = d.join("sticky");
        mkdir(&sticky, 0o1777);
        open_at(&sticky.join("root")).expect("sticky ancestor is accepted");
    }

    /// 親の symlink は一度だけ解決し、以降は正規パスで操作する。
    #[test]
    fn oci5_4950_symlinked_parent_is_resolved_once() {
        let (d, _guard) = scratch("parent");
        mkdir(&d.join("real"), 0o700);
        symlink(d.join("real"), d.join("link")).expect("symlink");
        let store = open_at(&d.join("link").join("root")).expect("open");
        assert_eq!(store.root(), d.join("real").join("root"));
        let mode = fs::metadata(store.root()).expect("stat").permissions();
        assert_eq!(mode.mode() & 0o7777, 0o700);
    }

    /// 祖先の検査は、親の symlink を解決した後の本当の親をたどる（リンクの置き場だけを見て通さない）。
    #[test]
    fn sec4_4950_ancestors_are_checked_on_the_resolved_path() {
        let (d, _guard) = scratch("resolved");
        mkdir(&d.join("open"), 0o770);
        mkdir(&d.join("open").join("mid"), 0o700);
        symlink(d.join("open").join("mid"), d.join("link")).expect("symlink");
        assert_err(
            open_at(&d.join("link").join("root")),
            "PERMISSION_DENIED",
            ANCESTOR_MODE,
        );
    }

    /// 記録のディレクトリとロックファイルの検査の文言（`get` と `create` の両方）。
    #[test]
    fn sec4_4950_entry_checks_report_fixed_messages() {
        let (d, _guard) = scratch("entry");
        let root = d.join("root");
        let store = open_at(&root).expect("open");
        let id = ContainerId::new("web").expect("id");
        let create = CreateStateRequest::new(
            ContainerStatus::created(id.clone(), None),
            PathBuf::from("/b"),
        )
        .expect("request");
        mkdir(&root.join("web"), 0o750);
        let message = "state directory must not be accessible by group or others";
        assert_err(
            store.get(&GetStateRequest::new(id.clone())),
            "PERMISSION_DENIED",
            message,
        );
        assert_err(store.create(&create), "PERMISSION_DENIED", message);

        let lock = root.join(LOCK_FILE_NAME);
        fs::remove_file(&lock).expect("remove lock");
        symlink(d.join("elsewhere"), &lock).expect("symlink");
        assert_err(
            store.get(&GetStateRequest::new(id)),
            "PERMISSION_DENIED",
            "state entry must not be a symlink",
        );
        assert!(!d.join("elsewhere").exists());
    }
}

/// macOS の信頼境界の検査の試験（OCI-5・SEC-4・CLI-1）。`temp_dir` は `/var` から `/private/var` への
/// symlink の下にあるため、正規化してから使う。実行時の確認は main の macOS 実行が担う。
#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    /// 試験ごとの専用ディレクトリ（drop で削除）。
    ///
    /// pid だけの名前を先に消さず、排他作成の `ScratchDir` の子を使う（REPAIR-12）。
    struct Dir(
        PathBuf,
        #[allow(dead_code)] // drop で後始末するための guard（#3434・REPAIR-12）。
        crate::scratch_root::ScratchDir,
    );

    #[test]
    fn oci5_sec4_4665_resolve_none_is_refused_on_macos_host() {
        let e = StateRoot::resolve(None).unwrap_err();
        assert_eq!(e.code().as_str(), "FAILED_PRECONDITION");
        assert_eq!(e.message(), MSG_MACOS_HOST_DEFAULT_ROOT_REFUSED);
    }

    #[test]
    fn oci5_4665_resolve_override_still_works_on_macos_host() {
        let base = fs::canonicalize(std::env::temp_dir()).expect("temp dir");
        let given = base.join("x-4665");
        let root = StateRoot::resolve(Some(given.clone())).unwrap();
        assert_eq!(root.path(), given.as_path());
        for bad in [PathBuf::from("rel"), base.join("..").join("x")] {
            assert_eq!(
                StateRoot::resolve(Some(bad)).unwrap_err().code().as_str(),
                "INVALID_ARGUMENT"
            );
        }
    }

    impl Dir {
        fn new(tag: &str) -> Self {
            let scratch = crate::scratch_root::ScratchDir::new(
                &format!("fandhe-ss-macos-{tag}"),
                std::time::Duration::from_secs(10),
            );
            let base = fs::canonicalize(scratch.path()).expect("temp dir");
            let dir = base.join("root");
            fs::create_dir(&dir).expect("create");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
            Self(dir, scratch)
        }
    }

    fn open_at(path: PathBuf) -> Result<FileStateStore, TraitError> {
        FileStateStore::open(StateRoot::from_override(path).expect("root"))
    }

    /// 新規のルートは 0700 で作られ、開ける。
    #[test]
    fn oci5_macos_open_creates_private_root() {
        let d = Dir::new("create");
        let root = d.0.join("root");
        open_at(root.clone()).expect("open");
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    /// 既存のルートが 0755 なら `PermissionDenied`。
    #[test]
    fn sec4_macos_rejects_group_readable_root() {
        let d = Dir::new("mode");
        let root = d.0.join("root");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let e = open_at(root).unwrap_err();
        assert_eq!(e.code(), ErrorCode::PermissionDenied);
        assert_eq!(
            e.message(),
            "state root must not be accessible by group or others"
        );
    }

    /// ルートが symlink なら `PermissionDenied`。
    #[test]
    fn sec4_macos_rejects_symlink_root() {
        let d = Dir::new("symlink");
        let real = d.0.join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        let link = d.0.join("link");
        symlink(&real, &link).unwrap();
        let e = open_at(link).unwrap_err();
        assert_eq!(e.code(), ErrorCode::PermissionDenied);
        assert_eq!(
            e.message(),
            "state root must be a directory and not a symlink"
        );
    }

    /// 拡張 ACL（他者への書き込み許可）が付いたルートは mode が 0700 でも `PermissionDenied`。
    /// ACL の付与は試験に限り外部コマンド `chmod +a` を使う。
    #[test]
    fn sec4_macos_rejects_extended_acl_root() {
        let d = Dir::new("acl");
        let root = d.0.join("root");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        // REPAIR-5: 子プロセスの待機には期限を設け、超過時は kill して回収し失敗させる。
        let mut child = std::process::Command::new("chmod")
            .arg("+a")
            .arg("everyone allow write")
            .arg(&root)
            .spawn()
            .expect("chmod +a");
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(st) = child.try_wait().expect("try_wait") {
                break st;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("chmod +a timed out");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(status.success());
        let e = open_at(root).unwrap_err();
        assert_eq!(e.code(), ErrorCode::PermissionDenied);
        assert_eq!(e.message(), "state root must not have an extended ACL");
    }

    fn cid(s: &str) -> ContainerId {
        ContainerId::new(s).expect("id")
    }

    fn create_req(id: &str) -> CreateStateRequest {
        CreateStateRequest::new(
            ContainerStatus::created(cid(id), None),
            std::env::temp_dir().join("fandhe-bundle"),
        )
        .expect("create request")
    }

    fn code<T: std::fmt::Debug>(r: Result<T, TraitError>) -> ErrorCode {
        r.unwrap_err().code()
    }

    /// IO-5・OCI-5・REPAIR-12: 大文字小文字を区別しない実 FS で、別表記の ID（`web`）による
    /// create・get・purge_corrupted が `Web` の健全な記録を変更・削除しない。
    /// 試験は既定の（大文字小文字非区別の）APFS を前提とし、区別する FS なら前提の assert で失敗する。
    #[test]
    fn io5_macos_case_colliding_id_leaves_healthy_record_untouched() {
        let d = Dir::new("collide");
        let root = d.0.join("root");
        let store = open_at(root.clone()).expect("open");
        let created = store.create(&create_req("Web")).expect("create Web");
        assert!(
            root.join("web").join("state.json").exists(),
            "test requires a case-insensitive filesystem"
        );
        let before = fs::read(root.join("Web").join("state.json")).expect("read");

        // create: 別 ID は既存記録を上書きせず拒否される。
        assert_eq!(
            code(store.create(&create_req("web"))),
            ErrorCode::FailedPrecondition
        );
        // get: 別 ID の記録を返さない。
        assert_eq!(
            code(store.get(&GetStateRequest::new(cid("web")))),
            ErrorCode::FailedPrecondition
        );
        // purge_corrupted: 健全な別 ID の記録を消さない。
        assert_eq!(
            code(store.purge_corrupted(&cid("web"))),
            ErrorCode::FailedPrecondition
        );

        assert_eq!(
            fs::read(root.join("Web").join("state.json")).expect("read"),
            before
        );
        let got = store
            .get(&GetStateRequest::new(cid("Web")))
            .expect("get Web");
        assert_eq!(got.revision(), created.revision());
    }

    /// IO-5・OCI-5・REPAIR-12: 別表記の空の残骸ディレクトリ（中断した create("Web") の `Web/`）を
    /// create("web") が再利用せず拒否し、残骸の名前も書き換えない。
    #[test]
    fn io5_macos_create_rejects_case_variant_empty_leftover() {
        let d = Dir::new("leftover");
        let root = d.0.join("root");
        let store = open_at(root.clone()).expect("open");
        fs::create_dir(root.join("Web")).expect("leftover");
        fs::set_permissions(root.join("Web"), fs::Permissions::from_mode(0o700)).expect("chmod");
        assert!(
            root.join("web").exists(),
            "test requires a case-insensitive filesystem"
        );

        assert_eq!(
            code(store.create(&create_req("web"))),
            ErrorCode::FailedPrecondition
        );
        let names: Vec<String> = fs::read_dir(&root)
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .filter(|n| n.eq_ignore_ascii_case("web"))
            .collect();
        assert_eq!(names, vec!["Web".to_string()]);
        assert!(!root.join("Web").join("state.json").exists());
    }
}

/// ストアを開く試験（Linux 限定。Windows ホストでは `open` が `FailedPrecondition` を返し、その挙動は
/// `platform_tests` が照合する。モジュール doc「対応プラットフォーム」）。
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::traits::{ANNOTATIONS_MAX_ENTRIES, ANNOTATIONS_MAX_TOTAL_BYTES, ContainerState};
    use std::num::NonZeroU32;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// OCI-5・REPAIR-5: unlock 失敗の固定行は 1 行の JSON で、`UnlockFailed` のときだけ socket へ出る。
    #[test]
    fn oci5_repair5_3471_unlock_failure_line_is_fixed_json() {
        use std::os::fd::AsFd as _;
        use std::os::unix::net::UnixStream;
        assert!(!UNLOCK_FAILED_LINE.contains('\n'));
        let v: serde_json::Value = serde_json::from_str(UNLOCK_FAILED_LINE).unwrap();
        assert_eq!(v["event"], "state_lock_unlock_failed");
        assert_eq!(v["level"], "warn");

        let (a, mut b) = UnixStream::pair().unwrap();
        b.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert!(report_lock_release_to(LockRelease::Unlocked, a.as_fd()).is_none());
        let sent = report_lock_release_to(LockRelease::UnlockFailed, a.as_fd());
        assert!(matches!(sent, Some(crate::exec::DiagnosticDelivery::Sent)));
        let mut buf = vec![0u8; UNLOCK_FAILED_LINE.len() + 1];
        Read::read_exact(&mut b, &mut buf).unwrap();
        assert_eq!(buf, format!("{UNLOCK_FAILED_LINE}\n").into_bytes());
    }

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    /// テスト用一時ディレクトリ（drop で削除）。`tempfile` は依存に追加しない。
    ///
    /// 状態ルートは `ScratchDir` の子にする（親は Linux で共有 flock を持つため親を渡さない）。pid と連番の
    /// 名前を先に消す旧方式の置き換え（REPAIR-12）。
    struct TmpDir(
        PathBuf,
        #[allow(dead_code)] // drop で後始末するための guard（#3434・REPAIR-12）。
        crate::scratch_root::ScratchDir,
    );

    impl TmpDir {
        fn new(tag: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let scratch = crate::scratch_root::ScratchDir::new(
                &format!("fandhe-state-store-{tag}-{n}"),
                std::time::Duration::from_secs(10),
            );
            let p = scratch.path().join("root");
            fs::create_dir(&p).unwrap();
            // umask に依存せず、状態ルートとして信頼できるモード（0700）に固定する。
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
            }
            Self(p, scratch)
        }
        fn path(&self) -> &Path {
            &self.0
        }
        fn open(&self) -> FileStateStore {
            FileStateStore::open(StateRoot::from_override(self.0.clone()).unwrap()).unwrap()
        }
    }

    /// REPAIR-12: 旧方式の pid と連番の名前の残骸（FIFO を含む）があっても `TmpDir` は別名の状態ルートを
    /// 作って `open` に成功し、残骸に触れない。drop は自分のパスだけを消す。
    #[test]
    fn repair12_3434_tmp_dir_ignores_legacy_pid_residue() {
        let residue = crate::test_support::LegacyResidue::new(
            &format!("fandhe-state-store-legacy3434-{}-0", std::process::id()),
            "@lock",
        );
        let t = TmpDir::new("legacy3434");
        assert_ne!(t.path(), residue.dir());
        assert_eq!(fs::read_dir(t.path()).unwrap().count(), 0);
        let store = t.open();
        create(&store, "web");
        assert!(t.path().join("web").is_dir());
        residue.assert_untouched();
        let path = t.path().to_path_buf();
        drop(store);
        drop(t);
        assert_eq!(
            fs::symlink_metadata(&path).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        residue.assert_untouched();
    }

    fn cid(s: &str) -> ContainerId {
        ContainerId::new(s).unwrap()
    }

    fn bundle() -> PathBuf {
        std::env::temp_dir().join("fandhe-bundle")
    }

    /// 残骸ディレクトリの再利用は実名が要求 ID と完全一致するときだけ（IO-5・OCI-5）。
    #[test]
    fn ensure_exact_dir_name_rejects_case_variant_leftover() {
        let (_scratch, tmp) = crate::test_support::scratch_child("fandhe-exact-name", "d");
        fs::create_dir(tmp.join("Web")).unwrap();
        assert_eq!(
            code(ensure_exact_dir_name(&tmp, "web")),
            "FAILED_PRECONDITION"
        );
        assert!(ensure_exact_dir_name(&tmp, "Web").is_ok());
    }

    fn create(store: &FileStateStore, id: &str) -> StateRecord {
        let req =
            CreateStateRequest::new(ContainerStatus::created(cid(id), None), bundle()).unwrap();
        store.create(&req).unwrap()
    }

    fn code<T: std::fmt::Debug>(r: Result<T, TraitError>) -> &'static str {
        r.unwrap_err().code().as_str()
    }

    fn list_req(n: u32) -> ListStateRequest {
        ListStateRequest::new(NonZeroU32::new(n).unwrap()).unwrap()
    }

    #[test]
    fn oci5_create_rejects_overlong_bundle_path() {
        let t = TmpDir::new("longbundle");
        let store = t.open();
        let long = std::env::temp_dir().join("a".repeat(MAX_BUNDLE_PATH_BYTES + 1));
        let req = CreateStateRequest::new(ContainerStatus::creating(cid("big")), long).unwrap();
        assert_eq!(code(store.create(&req)), "INVALID_ARGUMENT");
        // 拒否時は revision もレコードも消費しない。
        assert!(!t.path().join("big").exists());
        assert_eq!(fs::read_to_string(t.path().join("@revision")).unwrap(), "0");
    }

    /// OCI-5: 非 UTF-8 の bundle は revision の払い出し・`<id>/` の作成より前に拒否する。
    #[test]
    fn oci5_create_rejects_non_utf8_bundle_without_side_effects() {
        use std::os::unix::ffi::OsStrExt;
        let t = TmpDir::new("nonutf8");
        let store = t.open();
        let bad = PathBuf::from(std::ffi::OsStr::from_bytes(b"/bundle-\xff"));
        let req = CreateStateRequest::new(ContainerStatus::creating(cid("u")), bad).unwrap();
        let e = store.create(&req).unwrap_err();
        assert_eq!(e.code().as_str(), "INVALID_ARGUMENT");
        assert_eq!(e.message(), "bundle path must be valid UTF-8");
        assert!(!t.path().join("u").exists());
        assert_eq!(fs::read_to_string(t.path().join("@revision")).unwrap(), "0");
        // 続く正常な create は revision 0 を受け取る（欠番にならない）。
        assert_eq!(create(&store, "v").revision(), StateRevision::INITIAL);
    }

    #[test]
    fn oci5_update_fails_closed_when_revision_high_water_mark_is_behind() {
        let t = TmpDir::new("hwm");
        let store = t.open();
        let rec = create(&store, "web");
        // @revision が巻き戻った状態（fsync 欠落クラッシュ相当）を再現する。
        fs::write(t.path().join("@revision"), b"0").unwrap();
        let req =
            UpdateStateRequest::new(ContainerStatus::running(cid("web"), None), rec.revision());
        assert_eq!(code(store.update(&req)), "INTERNAL");
    }

    #[test]
    fn oci5_create_writes_state_json_at_expected_path() {
        let t = TmpDir::new("create");
        let store = t.open();
        let rec = create(&store, "web");
        assert_eq!(rec.revision(), StateRevision::INITIAL);
        let text = fs::read_to_string(t.path().join("web").join("state.json")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["ociVersion"], "1.2.0");
        assert_eq!(v["id"], "web");
        assert_eq!(v["status"], "created");
        assert_eq!(v["revision"], 0);
        assert_eq!(v["bundle"], bundle().to_str().unwrap());
        assert!(v.get("pid").is_none());
        // TASK-30.3・OCI-6: cgroup の配置の記録が無ければ `cgroupScope` / `cgroupInstance` は書かない。
        assert!(v.get("cgroupScope").is_none());
        assert!(v.get("cgroupInstance").is_none());
        assert_eq!(rec.cgroup(), None);
    }

    /// TASK-30.3・OCI-6: create でスコープを指定すると、`state.json` に `cgroupScope` と
    /// `cgroupInstance`（= create で割り当てた revision）が書かれ、get・別インスタンスで読み戻せ、
    /// update（start の Created → Running 相当）の後も変わらない。削除・再作成すると instance は変わる。
    #[test]
    fn oci6_task30_3_cgroup_placement_is_persisted_and_kept_on_update() {
        let t = TmpDir::new("cgscope");
        let store = t.open();
        create(&store, "other");
        let scope = CgroupScope::new("/user.slice/user-1000.slice/x.scope").unwrap();
        let req = || {
            CreateStateRequest::new(ContainerStatus::created(cid("web"), None), bundle())
                .unwrap()
                .with_cgroup_scope(scope.clone())
        };
        let rec = store.create(&req()).unwrap();
        assert_eq!(rec.revision(), StateRevision::from_raw(1));
        let expected = CgroupPlacement::new(scope.clone(), StateRevision::from_raw(1));
        assert_eq!(rec.cgroup(), Some(&expected));
        let read_json = || {
            let text = fs::read_to_string(t.path().join("web").join("state.json")).unwrap();
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            (v["cgroupScope"].clone(), v["cgroupInstance"].clone())
        };
        assert_eq!(
            read_json(),
            (
                serde_json::json!("/user.slice/user-1000.slice/x.scope"),
                serde_json::json!(1)
            )
        );
        let updated = update_to_running(&store, &rec);
        assert_eq!(updated.revision(), StateRevision::from_raw(2));
        assert_eq!(updated.cgroup(), Some(&expected));
        assert_eq!(
            read_json(),
            (
                serde_json::json!("/user.slice/user-1000.slice/x.scope"),
                serde_json::json!(1)
            )
        );
        // 別インスタンス（別プロセスの delete 相当）から読んでも同じ値になる。
        let reopened = t.open();
        let got = reopened.get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(got.cgroup(), Some(&expected));

        // 削除・再作成すると instance は新しい revision になり、旧 instance と重ならない。
        store
            .delete(&DeleteStateRequest::new(cid("web"), updated.revision()))
            .unwrap();
        let recreated = store.create(&req()).unwrap();
        assert_eq!(
            recreated.cgroup().map(|c| c.instance()),
            Some(StateRevision::from_raw(3))
        );
    }

    /// TASK-32・OCI-6・CORE-3（契約 8）: create の後に `UpdateStateRequest::with_cgroup_scope` で追記すると、
    /// `state.json` に `cgroupScope` と `cgroupInstance`（= 追記直前の revision = create の revision）が書かれ、
    /// get・別インスタンスで同じ値が読め、後続の update でも変わらない。2 回目・古い revision の追記は
    /// `FailedPrecondition` で `state.json` を変えず、revision も消費しない。
    #[test]
    fn oci6_core3_task32_start_append_cgroup_scope_round_trips() {
        let t = TmpDir::new("cgappend");
        let store = t.open();
        let rec = create(&store, "web");
        assert_eq!(rec.cgroup(), None);
        let scope = CgroupScope::new("/user.slice/x.scope").unwrap();
        let state_path = t.path().join("web").join("state.json");
        let created = ContainerStatus::created(cid("web"), None);

        let appended = store
            .update(
                &UpdateStateRequest::new(created.clone(), rec.revision())
                    .with_cgroup_scope(scope.clone()),
            )
            .unwrap();
        assert_eq!(appended.revision(), StateRevision::from_raw(1));
        assert_eq!(
            appended.cgroup(),
            Some(&CgroupPlacement::new(
                scope.clone(),
                StateRevision::from_raw(0)
            ))
        );
        let v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!(v["cgroupScope"], serde_json::json!("/user.slice/x.scope"));
        assert_eq!(v["cgroupInstance"], serde_json::json!(0));
        assert_eq!(v["status"], serde_json::json!("created"));

        let got = t.open().get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(
            got.cgroup().map(|c| c.scope().as_str()),
            Some("/user.slice/x.scope")
        );
        assert_eq!(got.cgroup().map(|c| c.instance().value()), Some(0));

        // 追記の後の Created -> Running でも配置は変わらない。
        let running = update_to_running(&store, &appended);
        assert_eq!(running.cgroup(), appended.cgroup());

        // 2 回目・古い revision の追記は拒否され、ファイルも revision も変わらない。
        let before = fs::read(&state_path).unwrap();
        let again = UpdateStateRequest::new(
            ContainerStatus::running(cid("web"), NonZeroU32::new(4242)),
            running.revision(),
        )
        .with_cgroup_scope(CgroupScope::new("/other").unwrap());
        assert_eq!(code(store.update(&again)), "FAILED_PRECONDITION");
        let stale = UpdateStateRequest::new(created, rec.revision()).with_cgroup_scope(scope);
        assert_eq!(code(store.update(&stale)), "FAILED_PRECONDITION");
        assert_eq!(fs::read(&state_path).unwrap(), before);
        let next = create(&store, "next");
        assert_eq!(next.revision(), StateRevision::from_raw(3));
    }

    /// CORE-2・OCI-6・PLUG-1（契約 8）: 不在を確かめた旧い配置は、`expected_revision` での CAS で新しいスコープと
    /// 書き込み直前の revision の組へ記録し直せる。証跡の配置が既存と違う・配置が無い・revision が古いときは
    /// `FailedPrecondition` で `state.json` も revision も変えない。
    #[test]
    fn core2_oci6_4814_replace_cgroup_placement_after_confirmed_absence() {
        use crate::traits::CgroupPlacementAbsence;
        let t = TmpDir::new("cgreplace");
        let store = t.open();
        let rec = create(&store, "web");
        let old_scope = CgroupScope::new("/user.slice/run-1.scope").unwrap();
        let new_scope = CgroupScope::new("/user.slice/run-2.scope").unwrap();
        let state_path = t.path().join("web").join("state.json");
        let created = || ContainerStatus::created(cid("web"), None);
        let appended = store
            .update(
                &UpdateStateRequest::new(created(), rec.revision())
                    .with_cgroup_scope(old_scope.clone()),
            )
            .unwrap();
        let old = appended.cgroup().unwrap().clone();
        assert_eq!(old.instance(), StateRevision::from_raw(0));

        // 証跡の配置が既存と違う（別の instance）・古い revision はどちらも拒否し、何も変えない。
        let before = fs::read(&state_path).unwrap();
        let wrong = CgroupPlacementAbsence::confirmed(CgroupPlacement::new(
            old_scope.clone(),
            StateRevision::from_raw(9),
        ));
        let mismatch = UpdateStateRequest::new(created(), appended.revision())
            .with_cgroup_scope_replacement(new_scope.clone(), wrong);
        let e = store.update(&mismatch).unwrap_err();
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            e.message(),
            "recorded cgroup placement differs from the confirmed absent one"
        );
        let absent = CgroupPlacementAbsence::confirmed(old.clone());
        let stale = UpdateStateRequest::new(created(), rec.revision())
            .with_cgroup_scope_replacement(new_scope.clone(), absent.clone());
        assert_eq!(code(store.update(&stale)), "FAILED_PRECONDITION");
        assert_eq!(fs::read(&state_path).unwrap(), before);

        let replaced = store
            .update(
                &UpdateStateRequest::new(created(), appended.revision())
                    .with_cgroup_scope_replacement(new_scope.clone(), absent.clone()),
            )
            .unwrap();
        assert_eq!(replaced.revision(), StateRevision::from_raw(2));
        assert_eq!(
            replaced.cgroup(),
            Some(&CgroupPlacement::new(
                new_scope.clone(),
                StateRevision::from_raw(1)
            ))
        );
        let v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!(
            v["cgroupScope"],
            serde_json::json!("/user.slice/run-2.scope")
        );
        assert_eq!(v["cgroupInstance"], serde_json::json!(1));
        // 同じ証跡の再利用は、既存の配置がもう一致しないので拒否される。
        let reuse = UpdateStateRequest::new(created(), replaced.revision())
            .with_cgroup_scope_replacement(old_scope, absent.clone());
        assert_eq!(code(store.update(&reuse)), "FAILED_PRECONDITION");

        // 配置の無いレコードは記録し直せない（追記を使う）。
        let plain = create(&store, "plain");
        let none = UpdateStateRequest::new(
            ContainerStatus::created(cid("plain"), None),
            plain.revision(),
        )
        .with_cgroup_scope_replacement(new_scope, absent);
        assert_eq!(code(store.update(&none)), "FAILED_PRECONDITION");
        assert_eq!(
            store
                .get(&GetStateRequest::new(cid("plain")))
                .unwrap()
                .cgroup(),
            None
        );
    }

    /// TASK-30.3・OCI-6: `cgroupScope` / `cgroupInstance` を持たない既存の `state.json`（導入前の版が
    /// 書いたもの）は破損扱いにせず、cgroup の配置なし（`None`）として読み、通常の delete で消せる。
    #[test]
    fn oci6_task30_3_legacy_state_without_cgroup_reads_as_none() {
        let t = TmpDir::new("cglegacy");
        let store = t.open();
        let rec = create(&store, "old");
        let legacy = format!(
            r#"{{"ociVersion":"1.2.0","id":"old","status":"stopped","bundle":"{}","revision":{}}}"#,
            bundle().to_str().unwrap(),
            rec.revision().value()
        );
        fs::write(t.path().join("old").join("state.json"), legacy).unwrap();
        let got = store.get(&GetStateRequest::new(cid("old"))).unwrap();
        assert_eq!(got.cgroup(), None);
        assert_eq!(got.status(), &ContainerStatus::stopped(cid("old"), None));
        assert!(store.find_corrupted().unwrap().is_empty());
        assert_eq!(store.list(&list_req(10)).unwrap().records().len(), 1);
        store
            .delete(&DeleteStateRequest::new(cid("old"), got.revision()))
            .unwrap();
        assert!(!t.path().join("old").exists());
    }

    /// TASK-30.3・OCI-6: 不正な cgroup の配置（スコープの形式違反・非文字列、片方だけ、instance が revision
    /// より大きい、負の instance）は破損として `Internal` になり、`find_corrupted` / `purge_corrupted` で回復できる。
    #[test]
    fn oci6_task30_3_invalid_cgroup_placement_is_corrupted_and_purgeable() {
        let t = TmpDir::new("cgbad");
        let store = t.open();
        let bad = [
            ("a", r#""cgroupScope":"relative","cgroupInstance":0"#),
            ("b", r#""cgroupScope":"/a/../b","cgroupInstance":0"#),
            ("c", r#""cgroupScope":"/a//b","cgroupInstance":0"#),
            ("d", r#""cgroupScope":5,"cgroupInstance":0"#),
            ("e", r#""cgroupScope":"/a""#),
            ("f", r#""cgroupInstance":0"#),
            ("g", r#""cgroupScope":"/a","cgroupInstance":99"#),
            ("h", r#""cgroupScope":"/a","cgroupInstance":-1"#),
        ];
        let ids: Vec<&str> = bad.iter().map(|(id, _)| *id).collect();
        for (id, fields) in bad {
            create(&store, id);
            let body = format!(
                r#"{{"ociVersion":"1.2.0","id":"{id}","status":"stopped","bundle":"/b","revision":10,{fields}}}"#
            );
            fs::write(t.path().join(id).join("state.json"), body).unwrap();
            let e = store.get(&GetStateRequest::new(cid(id))).unwrap_err();
            assert_eq!(e.code().as_str(), "INTERNAL", "{id}");
        }
        assert_eq!(code(store.list(&list_req(10))), "INTERNAL");
        let found = store.find_corrupted().unwrap();
        assert_eq!(found, ids.iter().map(|id| cid(id)).collect::<Vec<_>>());
        for id in ids {
            store.purge_corrupted(&cid(id)).unwrap();
        }
        assert!(store.list(&list_req(10)).unwrap().records().is_empty());
    }

    /// TASK-30.3・OCI-6: instance が revision と等しい（create 直後）配置は健全として読める（境界値）。
    #[test]
    fn oci6_task30_3_cgroup_instance_equal_to_revision_is_valid() {
        let t = TmpDir::new("cgeq");
        let store = t.open();
        create(&store, "a");
        let body = r#"{"ociVersion":"1.2.0","id":"a","status":"stopped","bundle":"/b","revision":10,"cgroupScope":"/","cgroupInstance":10}"#;
        fs::write(t.path().join("a").join("state.json"), body).unwrap();
        let got = store.get(&GetStateRequest::new(cid("a"))).unwrap();
        assert_eq!(
            got.cgroup()
                .map(|c| (c.scope().as_str(), c.instance().value())),
            Some(("/", 10))
        );
    }

    /// OCI-5・CRI-5・SEC-1（契約 16）: create はインスタンス識別子に割り当てた revision を記録する。
    #[test]
    fn oci5_4220_create_assigns_instance_equal_to_revision() {
        let t = TmpDir::new("inst-create");
        let store = t.open();
        let rec = create(&store, "a");
        assert_eq!(
            rec.instance().map(ContainerInstance::value),
            Some(rec.revision().value())
        );
        let v = read_json(&t, "a");
        assert_eq!(v["instance"].as_u64(), Some(rec.revision().value()));
        let got = store.get(&GetStateRequest::new(cid("a"))).unwrap();
        assert_eq!(got, rec);
        assert_eq!(got.status().instance(), None);
    }

    /// 契約 16: update は識別子を引き継ぎ、要求の status に付いた値は無視する（revision は進む）。
    #[test]
    fn oci5_4220_update_inherits_instance() {
        let t = TmpDir::new("inst-update");
        let store = t.open();
        let rec = create(&store, "a");
        let inst = rec.instance().unwrap();
        let forged = ContainerStatus::running(cid("a"), None)
            .with_instance(ContainerInstance::from_raw(inst.value() + 100));
        let updated = store
            .update(&UpdateStateRequest::new(forged, rec.revision()))
            .unwrap();
        assert_eq!(updated.instance(), Some(inst));
        assert!(updated.revision().value() > rec.revision().value());
        assert_eq!(updated.status().instance(), None);
        let got = store.get(&GetStateRequest::new(cid("a"))).unwrap();
        assert_eq!(got.instance(), Some(inst));
    }

    /// 契約 16: 削除して同じ ID で作り直すと識別子が変わる（新しい revision と一致）。
    #[test]
    fn oci5_4220_recreate_changes_instance() {
        let t = TmpDir::new("inst-recreate");
        let store = t.open();
        let first = create(&store, "a");
        store
            .delete(&DeleteStateRequest::new(cid("a"), first.revision()))
            .unwrap();
        let second = create(&store, "a");
        assert_ne!(first.instance(), second.instance());
        assert_eq!(
            second.instance().map(ContainerInstance::value),
            Some(second.revision().value())
        );
    }

    /// 契約 16: キーの無い旧い記録は `None` で読み、update の後も埋めない。
    #[test]
    fn oci5_4220_legacy_state_without_instance_reads_none() {
        let t = TmpDir::new("inst-legacy");
        let store = t.open();
        let rec = create(&store, "a");
        let body = format!(
            r#"{{"ociVersion":"1.2.0","id":"a","status":"created","bundle":"/b","revision":{}}}"#,
            rec.revision().value()
        );
        fs::write(t.path().join("a").join("state.json"), body).unwrap();
        let got = store.get(&GetStateRequest::new(cid("a"))).unwrap();
        assert_eq!(got.instance(), None);
        let updated = store
            .update(&UpdateStateRequest::new(
                ContainerStatus::running(cid("a"), None),
                got.revision(),
            ))
            .unwrap();
        assert_eq!(updated.instance(), None);
        assert!(read_json(&t, "a").get("instance").is_none());
    }

    /// 契約 16: `instance` が `revision` を超える記録は破損（`Internal`）。境界の等値は健全。
    #[test]
    fn oci5_4220_instance_above_revision_is_corrupt() {
        let t = TmpDir::new("inst-corrupt");
        let store = t.open();
        create(&store, "a");
        let path = t.path().join("a").join("state.json");
        let body = |i: u64| {
            format!(
                r#"{{"ociVersion":"1.2.0","id":"a","status":"created","bundle":"/b","revision":10,"instance":{i}}}"#
            )
        };
        fs::write(&path, body(11)).unwrap();
        assert_eq!(code(store.get(&GetStateRequest::new(cid("a")))), "INTERNAL");
        fs::write(&path, body(10)).unwrap();
        let got = store.get(&GetStateRequest::new(cid("a"))).unwrap();
        assert_eq!(got.instance().map(ContainerInstance::value), Some(10));
    }

    fn sup(pid: u32, health: Option<HealthStatus>, count: u32) -> SupervisionState {
        SupervisionState::new(NonZeroU32::new(pid), health, count)
    }

    fn read_json(t: &TmpDir, id: &str) -> serde_json::Value {
        let text = fs::read_to_string(t.path().join(id).join("state.json")).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    /// SUP-1・TASK-157.2: create で指定した監視状態が `state.json` に書かれ、update で置き換え・
    /// 未指定で引き継ぎ、別インスタンスの get・list でも同じ値が復元される。
    #[test]
    fn sup1_task157_2_supervision_is_persisted_and_round_trips() {
        let t = TmpDir::new("sup");
        let store = t.open();
        let first = sup(4242, Some(HealthStatus::Starting), 0);
        let req = CreateStateRequest::new(ContainerStatus::created(cid("web"), None), bundle())
            .unwrap()
            .with_supervision(first);
        let rec = store.create(&req).unwrap();
        assert_eq!(rec.supervision(), first);
        let v = read_json(&t, "web");
        assert_eq!(v["supervisorPid"], serde_json::json!(4242));
        assert_eq!(v["health"], serde_json::json!("starting"));
        assert_eq!(v["restartCount"], serde_json::json!(0));

        let second = sup(4243, Some(HealthStatus::Unhealthy), 7);
        let status = ContainerStatus::running(cid("web"), NonZeroU32::new(100));
        let updated = store
            .update(&UpdateStateRequest::new(status, rec.revision()).with_supervision(second))
            .unwrap();
        assert_eq!(updated.supervision(), second);
        let reopened = t.open();
        let got = reopened.get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(got.supervision(), second);
        assert_eq!(got.supervisor_pid(), NonZeroU32::new(4243));
        assert_eq!(got.health(), Some(HealthStatus::Unhealthy));
        assert_eq!(got.restart_count(), 7);

        // supervision 指定なしの update は既存の値を引き継ぐ。
        let status = ContainerStatus::stopped(cid("web"), Some(0));
        let kept = store
            .update(&UpdateStateRequest::new(status, got.revision()))
            .unwrap();
        assert_eq!(kept.supervision(), second);
        let listed = t.open().list(&list_req(10)).unwrap();
        assert_eq!(listed.records().len(), 1);
        assert_eq!(listed.records()[0].supervision(), second);
    }

    /// SUP-1・TASK-157.2: health の全値・PID の有無・restart_count の境界値が往復し、None のキーは書かない。
    #[test]
    fn sup1_task157_2_all_health_values_round_trip() {
        let t = TmpDir::new("suphealth");
        let store = t.open();
        let cases = [
            ("a", sup(0, None, 0)),
            ("b", sup(1, Some(HealthStatus::Starting), 1)),
            ("c", sup(2, Some(HealthStatus::Healthy), 2)),
            ("d", sup(u32::MAX, Some(HealthStatus::Unhealthy), u32::MAX)),
            ("e", sup(0, Some(HealthStatus::Healthy), 0)),
        ];
        for (id, state) in cases {
            let req = CreateStateRequest::new(ContainerStatus::created(cid(id), None), bundle())
                .unwrap()
                .with_supervision(state);
            store.create(&req).unwrap();
            let got = t.open().get(&GetStateRequest::new(cid(id))).unwrap();
            assert_eq!(got.supervision(), state, "{id}");
        }
        let v = read_json(&t, "a");
        assert!(v.get("supervisorPid").is_none());
        assert!(v.get("health").is_none());
        assert_eq!(v["restartCount"], serde_json::json!(0));
        assert_eq!(
            read_json(&t, "d")["restartCount"],
            serde_json::json!(u32::MAX)
        );
    }

    /// SUP-1・TASK-157.2: 3 項目を持たない既存の `state.json` は既定値で読め、破損にならず delete できる。
    #[test]
    fn sup1_task157_2_legacy_state_without_supervision_reads_as_default() {
        let t = TmpDir::new("suplegacy");
        let store = t.open();
        let rec = create(&store, "old");
        let legacy = format!(
            r#"{{"ociVersion":"1.2.0","id":"old","status":"stopped","bundle":"{}","revision":{}}}"#,
            bundle().to_str().unwrap(),
            rec.revision().value()
        );
        fs::write(t.path().join("old").join("state.json"), legacy).unwrap();
        let got = store.get(&GetStateRequest::new(cid("old"))).unwrap();
        assert_eq!(got.supervision(), sup(0, None, 0));
        assert_eq!(got.supervisor_pid(), None);
        assert_eq!(got.health(), None);
        assert_eq!(got.restart_count(), 0);
        assert!(store.find_corrupted().unwrap().is_empty());
        store
            .delete(&DeleteStateRequest::new(cid("old"), got.revision()))
            .unwrap();
        assert!(!t.path().join("old").exists());
    }

    /// SUP-1・TASK-157.2: 不正な監視状態（PID 0・負値・型違い・未知の health・範囲外の回数）は破損として
    /// `Internal` になり、`find_corrupted` / `purge_corrupted` で回復できる。
    #[test]
    fn sup1_task157_2_invalid_supervision_is_corrupted_and_purgeable() {
        let t = TmpDir::new("supbad");
        let store = t.open();
        let bad = [
            ("a", r#""supervisorPid":0"#),
            ("b", r#""supervisorPid":-1"#),
            ("c", r#""supervisorPid":"1""#),
            ("d", r#""health":"ok""#),
            ("e", r#""health":1"#),
            ("f", r#""restartCount":-1"#),
            ("g", r#""restartCount":4294967296"#),
            ("h", r#""restartCount":"1""#),
        ];
        let ids: Vec<&str> = bad.iter().map(|(id, _)| *id).collect();
        for (id, fields) in bad {
            create(&store, id);
            let body = format!(
                r#"{{"ociVersion":"1.2.0","id":"{id}","status":"stopped","bundle":"/b","revision":10,{fields}}}"#
            );
            fs::write(t.path().join(id).join("state.json"), body).unwrap();
            let e = store.get(&GetStateRequest::new(cid(id))).unwrap_err();
            assert_eq!(e.code().as_str(), "INTERNAL", "{id}");
        }
        assert_eq!(code(store.list(&list_req(10))), "INTERNAL");
        let found = store.find_corrupted().unwrap();
        assert_eq!(found, ids.iter().map(|id| cid(id)).collect::<Vec<_>>());
        for id in ids {
            store.purge_corrupted(&cid(id)).unwrap();
        }
        assert!(store.list(&list_req(10)).unwrap().records().is_empty());
    }

    fn rl(items: &[(RlimitKind, u64, u64)]) -> Rlimits {
        Rlimits::new(
            items
                .iter()
                .map(|&(k, s, h)| Rlimit::new(k, s, h).unwrap())
                .collect(),
        )
        .unwrap()
    }

    /// SUP-12・SUP-6・TASK-169 追補: rlimit の記録が `state.json` に OCI 名で書かれ、update で引き継がれ・
    /// 置き換えられ、再オープン後の get でも同じ値で読める（契約 11）。
    #[test]
    fn sup12_task169_rlimits_persist_survive_update_and_replace() {
        let t = TmpDir::new("rlim");
        let store = t.open();
        let set = rl(&[
            (RlimitKind::Nofile, 512, 1500),
            (RlimitKind::Core, 0, u64::MAX),
        ]);
        let req = CreateStateRequest::new(ContainerStatus::created(cid("web"), None), bundle())
            .unwrap()
            .with_rlimits(set.clone());
        let rec = store.create(&req).unwrap();
        assert_eq!(rec.rlimits(), Some(&set));
        assert_eq!(
            read_json(&t, "web")["rlimits"],
            serde_json::json!([
                {"type": "RLIMIT_NOFILE", "soft": 512, "hard": 1500},
                {"type": "RLIMIT_CORE", "soft": 0, "hard": u64::MAX},
            ])
        );
        let updated = store
            .update(&UpdateStateRequest::new(
                ContainerStatus::running(cid("web"), NonZeroU32::new(100)),
                rec.revision(),
            ))
            .unwrap();
        assert_eq!(updated.rlimits(), Some(&set));
        let got = t.open().get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(got.rlimits(), Some(&set));
        let next = rl(&[(RlimitKind::Nofile, 1, 2)]);
        let replaced = store
            .update(
                &UpdateStateRequest::new(
                    ContainerStatus::running(cid("web"), NonZeroU32::new(100)),
                    updated.revision(),
                )
                .with_rlimits(next.clone()),
            )
            .unwrap();
        assert_eq!(replaced.rlimits(), Some(&next));
    }

    /// 後方互換: rlimit を記録しないレコードは `rlimits` キーを書かず、キーの無い既存 `state.json` は
    /// `None` として読める。
    #[test]
    fn sup12_task169_absent_rlimits_are_omitted_and_legacy_reads_none() {
        let t = TmpDir::new("rlimnone");
        let store = t.open();
        let rec = create(&store, "plain");
        assert!(rec.rlimits().is_none());
        assert!(read_json(&t, "plain").get("rlimits").is_none());
        let body =
            r#"{"ociVersion":"1.2.0","id":"old","status":"stopped","bundle":"/b","revision":10}"#;
        create(&store, "old");
        fs::write(t.path().join("old").join("state.json"), body).unwrap();
        let got = store.get(&GetStateRequest::new(cid("old"))).unwrap();
        assert!(got.rlimits().is_none());
    }

    /// 不正な rlimits（未知の名前・soft > hard・重複・17 件・型違い）は破損（Internal）。
    #[test]
    fn sup12_task169_invalid_rlimits_are_corrupted() {
        let t = TmpDir::new("rlimbad");
        let store = t.open();
        let one = |n: &str, s: u64, h: u64| format!(r#"{{"type":"{n}","soft":{s},"hard":{h}}}"#);
        let many = (0..17)
            .map(|_| one("RLIMIT_CORE", 0, 0))
            .collect::<Vec<_>>()
            .join(",");
        let bad: [(&str, String); 5] = [
            ("a", format!("[{}]", one("RLIMIT_BOGUS", 1, 2))),
            ("b", format!("[{}]", one("RLIMIT_NOFILE", 3, 2))),
            (
                "c",
                format!(
                    "[{},{}]",
                    one("RLIMIT_NOFILE", 1, 2),
                    one("RLIMIT_NOFILE", 1, 2)
                ),
            ),
            ("d", format!("[{many}]")),
            (
                "e",
                r#"[{"type":"RLIMIT_NOFILE","soft":"1","hard":2}]"#.to_string(),
            ),
        ];
        for (id, list) in bad {
            create(&store, id);
            let body = format!(
                r#"{{"ociVersion":"1.2.0","id":"{id}","status":"stopped","bundle":"/b","revision":10,"rlimits":{list}}}"#
            );
            fs::write(t.path().join(id).join("state.json"), body).unwrap();
            let e = store.get(&GetStateRequest::new(cid(id))).unwrap_err();
            assert_eq!(e.code().as_str(), "INTERNAL", "{id}");
        }
    }

    /// 16 種そろった記録は上限内で書け、読める（不完全な集合も破損にしない）。
    #[test]
    fn sup12_task169_full_sixteen_rlimits_fit_in_state_file() {
        let t = TmpDir::new("rlim16");
        let store = t.open();
        let full = Rlimits::new(
            RlimitKind::ALL
                .into_iter()
                .map(|k| Rlimit::new(k, 0, u64::MAX).unwrap())
                .collect(),
        )
        .unwrap();
        let req = CreateStateRequest::new(ContainerStatus::created(cid("full"), None), bundle())
            .unwrap()
            .with_rlimits(full.clone());
        store.create(&req).unwrap();
        let got = store.get(&GetStateRequest::new(cid("full"))).unwrap();
        assert_eq!(got.rlimits(), Some(&full));
        assert!(got.rlimits().unwrap().is_complete());
    }

    fn iso(ino: u64) -> LaunchIsolationRecord {
        let rules = vec![
            RecordedRule::new(RecordedTarget::Root, 0x7),
            RecordedRule::new(
                RecordedTarget::Mount {
                    destination: MountDestination::parse("/data").unwrap(),
                    index: 3,
                },
                0x1FF,
            ),
            RecordedRule::new(RecordedTarget::Implicit(ImplicitDevMount::Dev), 0xFFFF),
        ];
        LaunchIsolationRecord::from_parts(
            RootIdentity::new(44, ino),
            RecordedLandlock::new(0xFFFF, rules).unwrap(),
        )
    }

    fn iso_with_audit(a: RecordedLandlockAudit) -> LaunchIsolationRecord {
        let base = iso(100);
        LaunchIsolationRecord::from_parts(
            base.root(),
            RecordedLandlock::new(0xFFFF, base.landlock().rules().to_vec())
                .unwrap()
                .with_audit(a)
                .unwrap(),
        )
    }

    /// SEC-4: カーネル監査の要求・縮退の記録が JSON の具体値で往復し、無い旧記録は `NotRecorded`、
    /// 不正な mode・ABI は破損として拒否される。
    #[test]
    fn sec4_state_landlock_audit_roundtrip() {
        for (audit, want) in [
            (
                RecordedLandlockAudit::KernelAuditRequested,
                serde_json::json!({"mode": "kernel_audit_requested"}),
            ),
            (
                RecordedLandlockAudit::Unavailable { detected_abi: 6 },
                serde_json::json!({"mode": "unavailable_abi_too_old", "detected_abi": 6}),
            ),
        ] {
            let dto = LaunchIsolationDto::from_record(&iso_with_audit(audit));
            let v = serde_json::to_value(&dto).unwrap();
            assert_eq!(v["landlock"]["audit"], want);
            let back: LaunchIsolationDto = serde_json::from_value(v).unwrap();
            assert_eq!(back.into_record().unwrap().landlock().audit(), audit);
        }
        let legacy = LaunchIsolationDto::from_record(&iso(100));
        let v = serde_json::to_value(&legacy).unwrap();
        assert!(v["landlock"].get("audit").is_none());
        let back: LaunchIsolationDto = serde_json::from_value(v).unwrap();
        assert_eq!(
            back.into_record().unwrap().landlock().audit(),
            RecordedLandlockAudit::NotRecorded
        );
        for bad in [
            serde_json::json!({"mode": "bogus"}),
            serde_json::json!({"mode": "unavailable_abi_too_old"}),
            serde_json::json!({"mode": "unavailable_abi_too_old", "detected_abi": 0}),
            serde_json::json!({"mode": "unavailable_abi_too_old", "detected_abi": 7}),
            serde_json::json!({"mode": "kernel_audit_requested", "detected_abi": 7}),
        ] {
            let mut v = serde_json::to_value(LaunchIsolationDto::from_record(&iso(100))).unwrap();
            v["landlock"]["audit"] = bad;
            let dto: LaunchIsolationDto = serde_json::from_value(v).unwrap();
            assert!(dto.into_record().is_err());
        }
    }

    /// SEC-4: 監査の網羅の記録が JSON の具体値で往復し、無い旧記録は `NotRecorded`、
    /// 矛盾する語彙は破損として拒否される。
    #[test]
    fn sec4_2027_state_audit_coverage_roundtrip() {
        use crate::audit_log::DegradeReason;
        let coverage = AuditCoverage::new(
            KernelAuditLayerStatus::Degraded(DegradeReason::SeccompKillNotLogged),
            KernelAuditLayerStatus::Unknown,
        );
        let rec = iso(100).with_audit_coverage(AuditCoveragePolicy::Strict, coverage);
        let v = serde_json::to_value(LaunchIsolationDto::from_record(&rec)).unwrap();
        assert_eq!(
            v["audit_coverage"],
            serde_json::json!({
                "policy": "strict",
                "seccomp_kill": {"mode": "degraded", "reason": "seccomp_kill_not_logged"},
                "landlock": {"mode": "unknown", "reason": "probe_failed"}
            })
        );
        let back: LaunchIsolationDto = serde_json::from_value(v).unwrap();
        assert_eq!(
            back.into_record().unwrap().audit_coverage(),
            RecordedAuditCoverage::Evaluated {
                policy: AuditCoveragePolicy::Strict,
                coverage
            }
        );
        let legacy = serde_json::to_value(LaunchIsolationDto::from_record(&iso(100))).unwrap();
        assert!(legacy.get("audit_coverage").is_none());
        let back: LaunchIsolationDto = serde_json::from_value(legacy).unwrap();
        assert_eq!(
            back.into_record().unwrap().audit_coverage(),
            RecordedAuditCoverage::NotRecorded
        );
        for bad in [
            serde_json::json!({"policy":"bogus","seccomp_kill":{"mode":"kernel_audit_requested"},"landlock":{"mode":"kernel_audit_requested"}}),
            serde_json::json!({"policy":"strict","seccomp_kill":{"mode":"degraded","reason":"landlock_audit_abi_too_old"},"landlock":{"mode":"kernel_audit_requested"}}),
            serde_json::json!({"policy":"strict","seccomp_kill":{"mode":"kernel_audit_requested"},"landlock":{"mode":"degraded"}}),
        ] {
            let mut v = serde_json::to_value(LaunchIsolationDto::from_record(&iso(100))).unwrap();
            v["audit_coverage"] = bad;
            let dto: LaunchIsolationDto = serde_json::from_value(v).unwrap();
            assert!(dto.into_record().is_err());
        }
    }

    /// SEC-4・REPAIR-4: 縮退の監査記録の失敗が `"record":"failed"` で往復し、失敗なしではキーが無く、
    /// 未知の語彙・縮退していない評価との矛盾は破損として拒否される。
    #[test]
    fn sec4_2468_state_audit_coverage_record_roundtrip() {
        use crate::audit_log::DegradeReason;
        let degraded = AuditCoverage::new(
            KernelAuditLayerStatus::Degraded(DegradeReason::SeccompKillNotLogged),
            KernelAuditLayerStatus::Requested,
        );
        let rec = iso(100)
            .with_audit_coverage(AuditCoveragePolicy::BestEffort, degraded)
            .with_audit_coverage_record_failed()
            .unwrap();
        let v = serde_json::to_value(LaunchIsolationDto::from_record(&rec)).unwrap();
        assert_eq!(v["audit_coverage"]["record"], serde_json::json!("failed"));
        let back: LaunchIsolationDto = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(
            back.into_record().unwrap().audit_coverage_record(),
            AuditCoverageRecordOutcome::Failed
        );
        // 失敗なしではキーを書かず、キーが無い記録は NotFailed。
        let ok = iso(100).with_audit_coverage(AuditCoveragePolicy::BestEffort, degraded);
        let v2 = serde_json::to_value(LaunchIsolationDto::from_record(&ok)).unwrap();
        assert!(v2["audit_coverage"].get("record").is_none());
        let back: LaunchIsolationDto = serde_json::from_value(v2).unwrap();
        assert_eq!(
            back.into_record().unwrap().audit_coverage_record(),
            AuditCoverageRecordOutcome::NotFailed
        );
        // 未知の語彙は破損。
        let mut bad = v.clone();
        bad["audit_coverage"]["record"] = serde_json::json!("bogus");
        let dto: LaunchIsolationDto = serde_json::from_value(bad).unwrap();
        assert!(dto.into_record().is_err());
        // 縮退していない評価に失敗は付けられない(破損)。
        let mut bad = v;
        bad["audit_coverage"]["seccomp_kill"] =
            serde_json::json!({"mode": "kernel_audit_requested"});
        let dto: LaunchIsolationDto = serde_json::from_value(bad).unwrap();
        assert!(dto.into_record().is_err());
    }

    /// SEC-1・CRI-2: capability の許可集合の記録が `CAP_*` 名の具体値で往復し、キーの無い旧記録は
    /// `None`、未知名・OCI 既定外・件数超過・型不正は破損として拒否される。
    #[test]
    fn sec1_cri2_state_capabilities_roundtrip_and_rejects_corruption() {
        let caps = ContainerCapabilities::restrict(
            CapabilitySet::empty()
                .with(Capability::Chown)
                .with(Capability::Kill),
        )
        .unwrap();
        let rec = iso(100).with_capabilities(caps);
        let v = serde_json::to_value(LaunchIsolationDto::from_record(&rec)).unwrap();
        assert_eq!(
            v["capabilities"],
            serde_json::json!(["CAP_CHOWN", "CAP_KILL"])
        );
        let back: LaunchIsolationDto = serde_json::from_value(v).unwrap();
        assert_eq!(back.into_record().unwrap().capabilities(), Some(caps));
        let legacy = serde_json::to_value(LaunchIsolationDto::from_record(&iso(100))).unwrap();
        assert!(legacy.get("capabilities").is_none());
        let back: LaunchIsolationDto = serde_json::from_value(legacy).unwrap();
        assert_eq!(back.into_record().unwrap().capabilities(), None);
        let too_many: Vec<_> = (0..=Capability::ALL.len()).map(|_| "CAP_KILL").collect();
        for bad in [
            serde_json::json!(["CAP_NOPE"]),
            serde_json::json!(["cap_kill"]),
            serde_json::json!(["CAP_SYS_ADMIN"]),
            serde_json::json!(too_many),
        ] {
            let mut v = serde_json::to_value(LaunchIsolationDto::from_record(&iso(100))).unwrap();
            v["capabilities"] = bad;
            let dto: LaunchIsolationDto = serde_json::from_value(v).unwrap();
            assert!(dto.into_record().is_err());
        }
        let mut v = serde_json::to_value(LaunchIsolationDto::from_record(&iso(100))).unwrap();
        v["capabilities"] = serde_json::json!("CAP_KILL");
        assert!(serde_json::from_value::<LaunchIsolationDto>(v).is_err());
        // 明示的な null は旧記録ではなく破損（SEC-1 fail-closed）。
        let mut v = serde_json::to_value(LaunchIsolationDto::from_record(&iso(100))).unwrap();
        v["capabilities"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<LaunchIsolationDto>(v).is_err());
    }

    /// CLI-1・SUP-12: `root.readonly` の実効値の記録が bool で往復し、キーの無い旧記録は `None`、
    /// `null`・文字列・数値は破損として拒否される。
    #[test]
    fn cli1_sup12_state_root_readonly_roundtrip_and_rejects_corruption() {
        for ro in [true, false] {
            let rec = iso(100).with_root_readonly(ro);
            let v = serde_json::to_value(LaunchIsolationDto::from_record(&rec)).unwrap();
            assert_eq!(v["root_readonly"], serde_json::json!(ro));
            let back: LaunchIsolationDto = serde_json::from_value(v).unwrap();
            assert_eq!(back.into_record().unwrap().root_readonly(), Some(ro));
        }
        let legacy = serde_json::to_value(LaunchIsolationDto::from_record(&iso(100))).unwrap();
        assert!(legacy.get("root_readonly").is_none());
        let back: LaunchIsolationDto = serde_json::from_value(legacy).unwrap();
        assert_eq!(back.into_record().unwrap().root_readonly(), None);
        for bad in [
            serde_json::Value::Null,
            serde_json::json!("true"),
            serde_json::json!(1),
        ] {
            let mut v = serde_json::to_value(LaunchIsolationDto::from_record(&iso(100))).unwrap();
            v["root_readonly"] = bad;
            assert!(serde_json::from_value::<LaunchIsolationDto>(v).is_err());
        }
    }

    /// CRI-2・SEC-1: pod の pid ns の素性が `{dev, ino}` で往復し、キーの無い旧記録は `None`、`null`・数値・欠けた
    /// 組は破損として拒否される。
    #[test]
    fn cri2_4813_state_pod_pid_ns_roundtrip_and_rejects_corruption() {
        let rec = iso(100).with_pod_pid_ns(4, 4_026_532_777);
        let v = serde_json::to_value(LaunchIsolationDto::from_record(&rec)).unwrap();
        assert_eq!(
            v["pod_pid_ns"],
            serde_json::json!({"dev": 4, "ino": 4_026_532_777u64})
        );
        let back: LaunchIsolationDto = serde_json::from_value(v).unwrap();
        assert_eq!(
            back.into_record().unwrap().pod_pid_ns(),
            Some((4, 4_026_532_777))
        );
        let legacy = serde_json::to_value(LaunchIsolationDto::from_record(&iso(100))).unwrap();
        assert!(legacy.get("pod_pid_ns").is_none());
        let back: LaunchIsolationDto = serde_json::from_value(legacy).unwrap();
        assert_eq!(back.into_record().unwrap().pod_pid_ns(), None);
        for bad in [
            serde_json::Value::Null,
            serde_json::json!(1),
            serde_json::json!({"dev": 4}),
        ] {
            let mut v = serde_json::to_value(LaunchIsolationDto::from_record(&iso(100))).unwrap();
            v["pod_pid_ns"] = bad;
            assert!(serde_json::from_value::<LaunchIsolationDto>(v).is_err());
        }
    }

    /// CORE-6・SEC-5: ID 写像の記録が JSON の具体値で往復し、無い旧記録は記録なし、
    /// 不正な値（未知の model・ホスト ID 0・重複・形の不一致・件数超過）は破損として拒否される。
    #[test]
    fn core6_2388_state_id_mapping_roundtrip_and_rejects_corruption() {
        let ext = |c, h, n| RecordedIdExtent {
            container_id: c,
            host_id: h,
            size: n,
        };
        let sub = vec![ext(0, 1000, 1), ext(1, 100_000, 65_536)];
        let m = RecordedIdMapping::new(RecordedIdModel::Subordinate, sub.clone(), sub).unwrap();
        let rec = iso(100).with_id_mapping(m.clone());
        let v = serde_json::to_value(LaunchIsolationDto::from_record(&rec)).unwrap();
        assert_eq!(
            v["id_mapping"],
            serde_json::json!({
                "model": "subordinate",
                "uid": [{"container_id":0,"host_id":1000,"size":1},{"container_id":1,"host_id":100000,"size":65536}],
                "gid": [{"container_id":0,"host_id":1000,"size":1},{"container_id":1,"host_id":100000,"size":65536}]
            })
        );
        let back: LaunchIsolationDto = serde_json::from_value(v).unwrap();
        assert_eq!(back.into_record().unwrap().id_mapping(), Some(&m));
        let legacy = serde_json::to_value(LaunchIsolationDto::from_record(&iso(100))).unwrap();
        assert!(legacy.get("id_mapping").is_none());
        let back: LaunchIsolationDto = serde_json::from_value(legacy).unwrap();
        assert_eq!(back.into_record().unwrap().id_mapping(), None);
        let one = serde_json::json!([{"container_id":0,"host_id":1000,"size":1}]);
        let many: Vec<_> = (0..=MAX_RECORDED_ID_EXTENTS as u32)
            .map(|i| serde_json::json!({"container_id":i,"host_id":1000+i,"size":1}))
            .collect();
        for bad in [
            serde_json::json!({"model":"range","uid":one,"gid":one}),
            serde_json::json!({"model":"single","uid":[{"container_id":0,"host_id":0,"size":1}],"gid":one}),
            serde_json::json!({"model":"single","uid":one,"gid":[{"container_id":0,"host_id":1000,"size":2}]}),
            serde_json::json!({"model":"subordinate","uid":one,"gid":one}),
            serde_json::json!({"model":"subordinate","uid":[{"container_id":0,"host_id":1000,"size":1},{"container_id":1,"host_id":1000,"size":5}],"gid":one}),
            serde_json::json!({"model":"subordinate","uid":many,"gid":one}),
            serde_json::json!({"model":"single","uid":[],"gid":one}),
        ] {
            let mut v = serde_json::to_value(LaunchIsolationDto::from_record(&iso(100))).unwrap();
            v["id_mapping"] = bad;
            let dto: LaunchIsolationDto = serde_json::from_value(v).unwrap();
            assert!(dto.into_record().is_err());
        }
    }

    /// SEC-1・SEC-4: Mount 由来のルールの識別子が JSON の具体値で往復し、`mount` の無い旧記録は
    /// `Absent` として読め、`null`・不正な値(`mnt_id` 0)は破損として拒否される。
    #[test]
    fn sec1_3201_state_mount_identity_roundtrip_and_legacy() {
        use crate::launch_isolation::RecordedMountIdentities;
        let legacy = iso(100);
        assert_eq!(
            legacy.landlock().mount_identities(),
            RecordedMountIdentities::Absent
        );
        let v = serde_json::to_value(LaunchIsolationDto::from_record(&legacy)).unwrap();
        assert!(v["landlock"]["rules"][1].get("mount").is_none());
        let back: LaunchIsolationDto = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(
            back.into_record().unwrap().landlock().mount_identities(),
            RecordedMountIdentities::Absent
        );

        let positions = legacy.landlock().mount_rule_positions();
        let entries = positions
            .iter()
            .map(|i| {
                (
                    *i,
                    RecordedMountIdentity::new(20 + *i as u64, 7, 8, *i == 1).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        let full = legacy.with_mount_identities(entries).unwrap();
        let v = serde_json::to_value(LaunchIsolationDto::from_record(&full)).unwrap();
        assert_eq!(
            v["landlock"]["rules"][1]["mount"],
            serde_json::json!({"mnt_id": 21, "dev": 7, "ino": 8, "read_only": true})
        );
        let back: LaunchIsolationDto = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(back.into_record().unwrap(), full);

        for bad in [
            serde_json::Value::Null,
            serde_json::json!({"mnt_id": 0, "dev": 7, "ino": 8, "read_only": false}),
            serde_json::json!({"mnt_id": 1, "dev": 7, "ino": 8}),
        ] {
            let mut v = v.clone();
            v["landlock"]["rules"][1]["mount"] = bad;
            let parsed = serde_json::from_value::<LaunchIsolationDto>(v);
            assert!(parsed.map_or(true, |d| d.into_record().is_err()));
        }
    }

    /// SUP-6・TASK-163 追補: launch 時の分離の記録が `state.json` に書かれ（形を具体値で照合）、update で
    /// 引き継がれ・置き換えられ、再オープン後の get でも同じ値で読める（契約 12）。
    #[test]
    fn sup6_task163_1468_launch_isolation_persists_survives_update_and_replaces() {
        let t = TmpDir::new("iso");
        let store = t.open();
        let req = CreateStateRequest::new(ContainerStatus::created(cid("web"), None), bundle())
            .unwrap()
            .with_launch_isolation(iso(100));
        let rec = store.create(&req).unwrap();
        assert_eq!(rec.launch_isolation(), Some(&iso(100)));
        assert_eq!(
            read_json(&t, "web")["launchIsolation"],
            serde_json::json!({
                "root": {"dev": 44, "ino": 100},
                "landlock": {"handled": 0xFFFF, "rules": [
                    {"path": "/", "allowed": 7, "origin": "root"},
                    {"path": "/data", "allowed": 0x1FF, "origin": "mount", "index": 3},
                    {"path": "/dev", "allowed": 0xFFFF, "origin": "implicit"},
                ]},
            })
        );
        let updated = store
            .update(&UpdateStateRequest::new(
                ContainerStatus::running(cid("web"), NonZeroU32::new(100)),
                rec.revision(),
            ))
            .unwrap();
        assert_eq!(updated.launch_isolation(), Some(&iso(100)));
        let got = t.open().get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(got.launch_isolation(), Some(&iso(100)));
        let replaced = store
            .update(
                &UpdateStateRequest::new(
                    ContainerStatus::running(cid("web"), NonZeroU32::new(100)),
                    updated.revision(),
                )
                .with_launch_isolation(iso(200)),
            )
            .unwrap();
        assert_eq!(replaced.launch_isolation(), Some(&iso(200)));
        // Clear は記録を消し、state.json にキーを残さず、続く Inherit でも None のまま（再オープン後も）。
        let cleared = store
            .update(
                &UpdateStateRequest::new(
                    ContainerStatus::running(cid("web"), NonZeroU32::new(101)),
                    replaced.revision(),
                )
                .clear_launch_isolation(),
            )
            .unwrap();
        assert_eq!(cleared.launch_isolation(), None);
        assert!(
            read_json(&t, "web")
                .get("launchIsolation")
                .is_none_or(|v| v.is_null())
        );
        let after = store
            .update(&UpdateStateRequest::new(
                ContainerStatus::running(cid("web"), NonZeroU32::new(101)),
                cleared.revision(),
            ))
            .unwrap();
        assert_eq!(after.launch_isolation(), None);
        let got = t.open().get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(got.launch_isolation(), None);
    }

    fn image_rootfs_rec(path: &str, dev: u64, ino: u64) -> ImageRootfsRecord {
        ImageRootfsRecord::new(PathBuf::from(path), dev, ino).unwrap()
    }

    /// OCI-7・OCI-5: core が作った rootfs の記録が `state.json` に書かれ（形を具体値で照合）、update で
    /// 引き継がれ、再オープン後の get でも同じ値で読める（契約 13）。
    #[test]
    fn oci7_oci5_image_rootfs_persists_and_survives_update() {
        let t = TmpDir::new("imgroot");
        let store = t.open();
        let req = CreateStateRequest::new(ContainerStatus::created(cid("web"), None), bundle())
            .unwrap()
            .with_image_rootfs(image_rootfs_rec("p/rootfs", 44, 100));
        let rec = store.create(&req).unwrap();
        assert_eq!(
            rec.image_rootfs(),
            Some(&image_rootfs_rec("p/rootfs", 44, 100))
        );
        assert_eq!(
            read_json(&t, "web")["imageRootfs"],
            serde_json::json!({"path": "p/rootfs", "dev": 44, "ino": 100})
        );
        let updated = store
            .update(&UpdateStateRequest::new(
                ContainerStatus::running(cid("web"), NonZeroU32::new(100)),
                rec.revision(),
            ))
            .unwrap();
        assert_eq!(
            updated.image_rootfs(),
            Some(&image_rootfs_rec("p/rootfs", 44, 100))
        );
        let got = t.open().get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(
            got.image_rootfs(),
            Some(&image_rootfs_rec("p/rootfs", 44, 100))
        );
    }

    /// OCI-5: 記録しないレコードは `imageRootfs` キーを書かず、キーの無い既存 `state.json` は `None` として読める。
    #[test]
    fn oci7_image_rootfs_token_persists_and_rejects_malformed() {
        let tok = "0123456789abcdef0123456789abcdef".to_owned();
        let r = image_rootfs_rec("p/rootfs", 1, 2)
            .with_token(tok.clone())
            .unwrap();
        assert_eq!(r.token(), Some(tok.as_str()));
        for bad in [
            "",
            "ABCDEF0123456789abcdef0123456789",
            "0123",
            "g123456789abcdef0123456789abcdef",
        ] {
            let e = image_rootfs_rec("p/rootfs", 1, 2)
                .with_token(bad.to_owned())
                .unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{bad}");
        }
    }

    #[test]
    fn oci5_absent_image_rootfs_is_omitted_and_legacy_reads_none() {
        let t = TmpDir::new("imgrootnone");
        let store = t.open();
        let rec = create(&store, "plain");
        assert!(rec.image_rootfs().is_none());
        assert!(read_json(&t, "plain").get("imageRootfs").is_none());
        let got = store.get(&GetStateRequest::new(cid("plain"))).unwrap();
        assert!(got.image_rootfs().is_none());
    }

    /// OCI-5・SEC-1: 不正な `imageRootfs`（絶対パス・`..`・予約名・空）は破損（Internal）として読む。
    #[test]
    fn oci5_invalid_image_rootfs_is_corrupted() {
        let t = TmpDir::new("imgrootbad");
        let store = t.open();
        let cases = [
            ("a", "/etc"),
            ("b", "../outside"),
            ("c", "p/../../x"),
            ("d", ".fandhe-unpack-1-0"),
            ("e", "p/.fandhe-unpack-1-0/x"),
            ("f", ""),
            ("g", "."),
        ];
        for (id, path) in cases {
            create(&store, id);
            let body = serde_json::json!({
                "ociVersion": "1.2.0", "id": id, "status": "stopped", "bundle": "/b", "revision": 10,
                "imageRootfs": {"path": path, "dev": 1, "ino": 2},
            });
            fs::write(t.path().join(id).join("state.json"), body.to_string()).unwrap();
            let e = store.get(&GetStateRequest::new(cid(id))).unwrap_err();
            assert_eq!(e.code().as_str(), "INTERNAL", "{id}");
        }
    }

    /// OCI-5・SEC-5: `imageRootfs.ownership` は `subordinate` だけを書き・読み、キー欠落はホストの ID、
    /// 不明な値は破損として拒否する。
    #[test]
    fn sec5_image_rootfs_ownership_round_trips_and_rejects_unknown() {
        let t = TmpDir::new("imgrootown");
        let store = t.open();
        let req = CreateStateRequest::new(
            ContainerStatus::created(cid("own"), None),
            PathBuf::from("/b"),
        )
        .unwrap()
        .with_image_rootfs(image_rootfs_rec("p/rootfs", 1, 2).with_subordinate_ownership());
        store.create(&req).unwrap();
        let got = store.get(&GetStateRequest::new(cid("own"))).unwrap();
        assert_eq!(
            got.image_rootfs().map(|r| r.ownership()),
            Some(ImageRootfsOwnership::SubordinateIds)
        );
        let text = fs::read_to_string(t.path().join("own").join("state.json")).unwrap();
        assert!(text.contains("\"ownership\":\"subordinate\""), "{text}");

        create(&store, "host");
        let body = serde_json::json!({
            "ociVersion": "1.2.0", "id": "host", "status": "stopped", "bundle": "/b", "revision": 10,
            "imageRootfs": {"path": "p/rootfs", "dev": 1, "ino": 2},
        });
        fs::write(t.path().join("host").join("state.json"), body.to_string()).unwrap();
        let got = store.get(&GetStateRequest::new(cid("host"))).unwrap();
        assert_eq!(
            got.image_rootfs().map(|r| r.ownership()),
            Some(ImageRootfsOwnership::HostIds)
        );

        create(&store, "bad");
        let body = serde_json::json!({
            "ociVersion": "1.2.0", "id": "bad", "status": "stopped", "bundle": "/b", "revision": 10,
            "imageRootfs": {"path": "p/rootfs", "dev": 1, "ino": 2, "ownership": "root"},
        });
        fs::write(t.path().join("bad").join("state.json"), body.to_string()).unwrap();
        let e = store.get(&GetStateRequest::new(cid("bad"))).unwrap_err();
        assert_eq!(e.code().as_str(), "INTERNAL");
    }

    fn stopped_status(rec: &StateRecord) -> ContainerStatus {
        ContainerStatus::stopped(rec.id().clone(), Some(1))
    }

    /// SUP-9・SUP-3・OCI-5: `explicitStop` を持たない既存の state.json は未記録として読め、未記録は書かない。
    #[test]
    fn sup9_explicit_stop_absent_key_reads_not_recorded_and_is_omitted() {
        let t = TmpDir::new("exstopnone");
        let store = t.open();
        let rec = create(&store, "web");
        assert_eq!(rec.explicit_stop(), ExplicitStop::NotRecorded);
        assert!(read_json(&t, "web").get("explicitStop").is_none());
        let stopped = store
            .update(&UpdateStateRequest::new(
                stopped_status(&rec),
                rec.revision(),
            ))
            .unwrap();
        assert_eq!(stopped.explicit_stop(), ExplicitStop::NotRecorded);
        assert!(read_json(&t, "web").get("explicitStop").is_none());
    }

    /// SUP-9・SUP-3: `Stopped` への指定付き update で記録され、再読み込みでも `Recorded`、
    /// 指定なしの `Stopped` への update（health 更新など）では引き継がれる（契約 14）。
    #[test]
    fn sup9_explicit_stop_persists_round_trip_and_carries_over_on_stopped() {
        let t = TmpDir::new("exstopset");
        let store = t.open();
        let rec = create(&store, "web");
        let stopped = store
            .update(
                &UpdateStateRequest::new(stopped_status(&rec), rec.revision())
                    .with_explicit_stop(ExplicitStop::Recorded),
            )
            .unwrap();
        assert_eq!(stopped.explicit_stop(), ExplicitStop::Recorded);
        assert_eq!(read_json(&t, "web")["explicitStop"], true);
        let got = store.get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(got.explicit_stop(), ExplicitStop::Recorded);
        let health = store
            .update(
                &UpdateStateRequest::new(stopped_status(&got), got.revision()).with_supervision(
                    SupervisionState::new(None, Some(HealthStatus::Unhealthy), 3),
                ),
            )
            .unwrap();
        assert_eq!(health.explicit_stop(), ExplicitStop::Recorded);
    }

    /// SUP-9・SUP-3: `Running` への update では記録を落とす（次のクラッシュで `unless-stopped` を抑止しない）。
    #[test]
    fn sup9_explicit_stop_is_dropped_when_leaving_stopped() {
        let t = TmpDir::new("exstopdrop");
        let store = t.open();
        let rec = create(&store, "web");
        let stopped = store
            .update(
                &UpdateStateRequest::new(stopped_status(&rec), rec.revision())
                    .with_explicit_stop(ExplicitStop::Recorded),
            )
            .unwrap();
        let running = update_to_running(&store, &stopped);
        assert_eq!(running.explicit_stop(), ExplicitStop::NotRecorded);
        assert!(read_json(&t, "web").get("explicitStop").is_none());
    }

    /// SUP-9・SUP-3: `Stopped` 以外の status への指定付き update は `InvalidArgument` で、書き込まない。
    #[test]
    fn sup9_explicit_stop_on_non_stopped_update_is_rejected() {
        let t = TmpDir::new("exstopbad");
        let store = t.open();
        let rec = create(&store, "web");
        let status = ContainerStatus::running(rec.id().clone(), NonZeroU32::new(4242));
        let e = store
            .update(
                &UpdateStateRequest::new(status, rec.revision())
                    .with_explicit_stop(ExplicitStop::Recorded),
            )
            .unwrap_err();
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        let got = store.get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(got.revision(), rec.revision());
    }

    /// SUP-9・SUP-3・OCI-5: `explicitStop: true` と `running` の組は破損（Internal）として読む。
    #[test]
    fn sup9_explicit_stop_with_running_status_is_corrupted() {
        let t = TmpDir::new("exstopcorrupt");
        let store = t.open();
        create(&store, "web");
        let body = serde_json::json!({
            "ociVersion": "1.2.0", "id": "web", "status": "running", "bundle": "/b", "revision": 10,
            "explicitStop": true,
        });
        fs::write(t.path().join("web").join("state.json"), body.to_string()).unwrap();
        let e = store.get(&GetStateRequest::new(cid("web"))).unwrap_err();
        assert_eq!(e.code().as_str(), "INTERNAL");
        let ok = serde_json::json!({
            "ociVersion": "1.2.0", "id": "web", "status": "stopped", "bundle": "/b", "revision": 10,
            "explicitStop": true,
        });
        fs::write(t.path().join("web").join("state.json"), ok.to_string()).unwrap();
        let got = store.get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(got.explicit_stop(), ExplicitStop::Recorded);
    }

    /// OCI-5・SEC-1: `ImageRootfsRecord::new` は bundle の外・展開中の木を指せる値を作らせない。
    #[test]
    fn oci5_image_rootfs_record_rejects_unsafe_paths() {
        for bad in [
            "",
            "/abs",
            "..",
            "a/../b",
            "./",
            ".fandhe-unpack-9-9",
            "a/.fandhe-unpack-x",
        ] {
            let e = ImageRootfsRecord::new(PathBuf::from(bad), 1, 2).unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{bad:?}");
        }
        let long = "a/".repeat(3000);
        assert_eq!(
            ImageRootfsRecord::new(PathBuf::from(long), 1, 2)
                .unwrap_err()
                .code(),
            ErrorCode::InvalidArgument
        );
        let ok = ImageRootfsRecord::new(PathBuf::from("a/./b"), 7, 9).unwrap();
        assert_eq!(ok.relative_path(), Path::new("a/b"));
        // `Path` の比較は要素単位のため、保持する表記そのものが正規化されていることも確かめる。
        assert_eq!(ok.relative_path().as_os_str(), std::ffi::OsStr::new("a/b"));
        assert_eq!(ok.identity(), (7, 9));
        assert_eq!(format!("{ok:?}"), "ImageRootfsRecord { .. }");
    }
    /// 後方互換: 記録しないレコードは `launchIsolation` キーを書かず、キーの無い既存 `state.json` は
    /// `None` として読める。
    #[test]
    fn sup6_task163_1468_absent_launch_isolation_is_omitted_and_legacy_reads_none() {
        let t = TmpDir::new("isonone");
        let store = t.open();
        let rec = create(&store, "plain");
        assert!(rec.launch_isolation().is_none());
        assert!(read_json(&t, "plain").get("launchIsolation").is_none());
        let got = store.get(&GetStateRequest::new(cid("plain"))).unwrap();
        assert!(got.launch_isolation().is_none());
    }

    /// 不正な launchIsolation は破損（Internal）。未知の origin・パスと origin の不一致・`..` を含む
    /// destination・index 欠落・ビット範囲外・handled 外の allowed・先頭が root でない・重複・件数超過。
    #[test]
    fn sup6_task163_1468_invalid_launch_isolation_is_corrupted() {
        let t = TmpDir::new("isobad");
        let store = t.open();
        let rule = |path: &str, allowed: u64, origin: &str, index: Option<u64>| {
            let mut v = serde_json::json!({"path": path, "allowed": allowed, "origin": origin});
            if let Some(i) = index {
                v["index"] = serde_json::json!(i);
            }
            v
        };
        let root = || rule("/", 7, "root", None);
        let many: Vec<_> = std::iter::once(root())
            .chain((0..MAX_RECORDED_RULES).map(|i| rule(&format!("/m{i}"), 0, "mount", Some(0))))
            .collect();
        let cases: Vec<(&str, u64, Vec<serde_json::Value>)> = vec![
            ("a", 0xFFFF, vec![root(), rule("/x", 1, "bogus", None)]),
            ("b", 0xFFFF, vec![root(), rule("/dev", 1, "mount", None)]),
            (
                "c",
                0xFFFF,
                vec![root(), rule("/a/../b", 1, "mount", Some(0))],
            ),
            (
                "d",
                0xFFFF,
                vec![root(), rule("/nodev-here", 1, "implicit", None)],
            ),
            ("e", 0x1_0000, vec![root()]),
            ("f", 0x3, vec![rule("/", 7, "root", None)]),
            ("g", 0xFFFF, vec![rule("/data", 1, "mount", Some(0))]),
            ("h", 0xFFFF, vec![root(), root()]),
            ("i", 0xFFFF, many),
            ("j", 0xFFFF, vec![rule("/x", 1, "root", None)]),
            (
                "k",
                0xFFFF,
                vec![root(), rule("/x", 1, "mount", Some(1 << 40))],
            ),
        ];
        for (id, handled, rules) in cases {
            create(&store, id);
            let body = serde_json::json!({
                "ociVersion": "1.2.0", "id": id, "status": "stopped", "bundle": "/b", "revision": 10,
                "launchIsolation": {
                    "root": {"dev": 1, "ino": 2},
                    "landlock": {"handled": handled, "rules": rules},
                },
            });
            fs::write(t.path().join(id).join("state.json"), body.to_string()).unwrap();
            let e = store.get(&GetStateRequest::new(cid(id))).unwrap_err();
            assert_eq!(e.code().as_str(), "INTERNAL", "{id}");
        }
    }

    /// 上限（`MAX_STATE_FILE_BYTES`）を超える記録の書き込みは構造化エラーで拒否する（黙って切り詰めない）。
    #[test]
    fn sup6_task163_1468_oversized_launch_isolation_write_is_rejected() {
        let t = TmpDir::new("isobig");
        let store = t.open();
        let long = format!("/{}", "a".repeat(200));
        let mut rules = vec![RecordedRule::new(RecordedTarget::Root, 0)];
        for i in 0..400usize {
            rules.push(RecordedRule::new(
                RecordedTarget::Mount {
                    destination: MountDestination::parse(&format!("{long}{i}")).unwrap(),
                    index: i,
                },
                0,
            ));
        }
        let big = LaunchIsolationRecord::from_parts(
            RootIdentity::new(1, 2),
            RecordedLandlock::new(0xFFFF, rules).unwrap(),
        );
        let req = CreateStateRequest::new(ContainerStatus::created(cid("big"), None), bundle())
            .unwrap()
            .with_launch_isolation(big);
        let e = store.create(&req).unwrap_err();
        assert_eq!(e.code().as_str(), "INVALID_ARGUMENT");
        assert_eq!(e.message(), "state file exceeds the size limit");
        assert!(store.get(&GetStateRequest::new(cid("big"))).is_err());
    }

    fn ann(pairs: &[(&str, &str)]) -> Annotations {
        Annotations::new(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string()))).unwrap()
    }

    /// SUP-12・TASK-169.5.1: create の annotations が `state.json` に書かれ、update（監視状態変更を含む）で
    /// 引き継がれ、再オープン後の get でも同じ値で読める（契約 10）。
    #[test]
    fn sup12_task169_5_1_annotations_persist_and_survive_update() {
        let t = TmpDir::new("ann");
        let store = t.open();
        let labels = ann(&[("app", "web"), ("env", ""), ("com.example.tier", "a=b")]);
        let req = CreateStateRequest::new(ContainerStatus::created(cid("web"), None), bundle())
            .unwrap()
            .with_annotations(labels.clone());
        let rec = store.create(&req).unwrap();
        assert_eq!(rec.annotations(), &labels);
        let v = read_json(&t, "web");
        assert_eq!(
            v["annotations"],
            serde_json::json!({"app": "web", "env": "", "com.example.tier": "a=b"})
        );

        let status = ContainerStatus::running(cid("web"), NonZeroU32::new(100));
        let updated = store
            .update(
                &UpdateStateRequest::new(status, rec.revision()).with_supervision(sup(
                    4242,
                    Some(HealthStatus::Healthy),
                    1,
                )),
            )
            .unwrap();
        assert_eq!(updated.annotations(), &labels);
        let got = t.open().get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(got.annotations().get("app"), Some("web"));
        assert_eq!(got.annotations().get("env"), Some(""));
        assert_eq!(got.annotations().get("com.example.tier"), Some("a=b"));
        assert_eq!(got.annotations().len(), 3);
    }

    /// SUP-12・TASK-169.5.1: annotations 無しのレコードは `annotations` キーを書かず、キーの無い既存
    /// `state.json` は空として読める（破損にしない）。
    #[test]
    fn sup12_task169_5_1_absent_annotations_are_omitted_and_legacy_reads_empty() {
        let t = TmpDir::new("annempty");
        let store = t.open();
        let rec = create(&store, "plain");
        assert!(rec.annotations().is_empty());
        assert!(read_json(&t, "plain").get("annotations").is_none());
        let legacy = format!(
            r#"{{"ociVersion":"1.2.0","id":"plain","status":"stopped","bundle":"{}","revision":{}}}"#,
            bundle().to_str().unwrap(),
            rec.revision().value()
        );
        fs::write(t.path().join("plain").join("state.json"), legacy).unwrap();
        let got = store.get(&GetStateRequest::new(cid("plain"))).unwrap();
        assert!(got.annotations().is_empty());
    }

    /// SUP-12・TASK-169.5.1: 不正な annotations（空キー・`=`・NUL・件数超過・型違い）を持つ
    /// `state.json` は破損（`Internal`）として扱う。
    #[test]
    fn sup12_task169_5_1_invalid_annotations_are_corrupted() {
        let t = TmpDir::new("annbad");
        let store = t.open();
        let many: String = (0..=ANNOTATIONS_MAX_ENTRIES)
            .map(|i| format!(r#""k{i}":"v""#))
            .collect::<Vec<_>>()
            .join(",");
        let bad = [
            ("a", r#""annotations":{"":"v"}"#.to_string()),
            ("b", r#""annotations":{"a=b":"v"}"#.to_string()),
            ("c", r#""annotations":{"a":"v\u0000"}"#.to_string()),
            ("d", format!(r#""annotations":{{{many}}}"#)),
            ("e", r#""annotations":{"a":1}"#.to_string()),
        ];
        for (id, fields) in bad {
            create(&store, id);
            let body = format!(
                r#"{{"ociVersion":"1.2.0","id":"{id}","status":"stopped","bundle":"/b","revision":10,{fields}}}"#
            );
            fs::write(t.path().join(id).join("state.json"), body).unwrap();
            let e = store.get(&GetStateRequest::new(cid(id))).unwrap_err();
            assert_eq!(e.code().as_str(), "INTERNAL", "{id}");
        }
    }

    /// SUP-12・TASK-169.5.1: 上限いっぱいの annotations でも state.json の 64 KiB 上限に収まり書ける。
    #[test]
    fn sup12_task169_5_1_max_annotations_fit_in_state_file() {
        let t = TmpDir::new("annmax");
        let store = t.open();
        let per = ANNOTATIONS_MAX_TOTAL_BYTES / ANNOTATIONS_MAX_ENTRIES;
        let entries: Vec<(String, String)> = (0..ANNOTATIONS_MAX_ENTRIES)
            .map(|i| {
                let key = format!("{i:03}");
                let value = "\"".repeat(per - key.len());
                (key, value)
            })
            .collect();
        let labels = Annotations::new(entries).unwrap();
        let req = CreateStateRequest::new(ContainerStatus::created(cid("big"), None), bundle())
            .unwrap()
            .with_annotations(labels.clone());
        store.create(&req).unwrap();
        let got = t.open().get(&GetStateRequest::new(cid("big"))).unwrap();
        assert_eq!(got.annotations(), &labels);
    }

    /// SUP-12・TASK-169.5.1: 最悪エスケープ（bundle・annotations 全体が制御文字で 1 バイト 6 倍）でも書ける。
    #[test]
    fn sup12_task169_5_1_worst_case_escape_bundle_and_annotations_fit() {
        let t = TmpDir::new("annworst");
        let store = t.open();
        let per = ANNOTATIONS_MAX_TOTAL_BYTES / ANNOTATIONS_MAX_ENTRIES;
        let entries: Vec<(String, String)> = (0..ANNOTATIONS_MAX_ENTRIES)
            .map(|i| {
                let key = format!("{i:03}");
                let value = "\u{1}".repeat(per - key.len());
                (key, value)
            })
            .collect();
        let labels = Annotations::new(entries).unwrap();
        let worst_bundle = PathBuf::from(format!("/{}", "\u{1}".repeat(MAX_BUNDLE_PATH_BYTES - 1)));
        assert_eq!(worst_bundle.as_os_str().len(), MAX_BUNDLE_PATH_BYTES);
        let req = CreateStateRequest::new(
            ContainerStatus::created(cid("worst"), None),
            worst_bundle.clone(),
        )
        .unwrap()
        .with_annotations(labels.clone());
        store.create(&req).unwrap();
        let got = t.open().get(&GetStateRequest::new(cid("worst"))).unwrap();
        assert_eq!(got.annotations(), &labels);
        assert_eq!(got.bundle(), worst_bundle.as_path());
    }

    #[test]
    fn cri7_file_state_store_is_dyn_compatible() {
        let t = TmpDir::new("dyn");
        let boxed: Box<dyn StateStore> = Box::new(t.open());
        let req = CreateStateRequest::new(ContainerStatus::creating(cid("a")), bundle()).unwrap();
        boxed.create(&req).unwrap();
        let got = boxed.get(&GetStateRequest::new(cid("a"))).unwrap();
        assert_eq!(got.status().state(), ContainerState::Creating);
        let shared: Arc<dyn StateStore> = Arc::new(t.open());
        assert_eq!(
            shared
                .get(&GetStateRequest::new(cid("a")))
                .unwrap()
                .id()
                .as_str(),
            "a"
        );
    }

    #[test]
    fn oci5_contract_errors() {
        let t = TmpDir::new("contract");
        let store = t.open();
        let rec = create(&store, "a");
        let dup =
            CreateStateRequest::new(ContainerStatus::created(cid("a"), None), bundle()).unwrap();
        assert_eq!(code(store.create(&dup)), "ALREADY_EXISTS");
        assert_eq!(
            code(store.get(&GetStateRequest::new(cid("zz")))),
            "NOT_FOUND"
        );
        assert_eq!(
            code(store.delete(&DeleteStateRequest::new(cid("zz"), StateRevision::INITIAL))),
            "NOT_FOUND"
        );
        let stale = StateRevision::from_raw(999);
        let up = UpdateStateRequest::new(ContainerStatus::running(cid("a"), None), stale);
        assert_eq!(code(store.update(&up)), "FAILED_PRECONDITION");
        assert_eq!(
            code(store.delete(&DeleteStateRequest::new(cid("a"), stale))),
            "FAILED_PRECONDITION"
        );
        // 失敗後もレコードが残る。
        assert_eq!(store.get(&GetStateRequest::new(cid("a"))).unwrap(), rec);
        let up = UpdateStateRequest::new(
            ContainerStatus::running(cid("a"), NonZeroU32::new(42)),
            rec.revision(),
        );
        let updated = store.update(&up).unwrap();
        assert_eq!(updated.revision().value(), 1);
        assert_eq!(updated.bundle(), bundle());
        assert_eq!(updated.status().pid(), NonZeroU32::new(42));
    }

    #[test]
    fn oci5_revision_never_reused_across_delete_and_reopen() {
        let t = TmpDir::new("rev");
        let store = t.open();
        let first = create(&store, "a");
        store
            .delete(&DeleteStateRequest::new(cid("a"), first.revision()))
            .unwrap();
        drop(store);
        let store = t.open();
        let second = create(&store, "a");
        assert_eq!(first.revision().value(), 0);
        assert_eq!(second.revision().value(), 1);
    }

    #[test]
    fn oci5_missing_revision_file_with_records_fails_closed() {
        let t = TmpDir::new("revmiss");
        let store = t.open();
        create(&store, "a");
        fs::remove_file(t.path().join("@revision")).unwrap();
        let req =
            CreateStateRequest::new(ContainerStatus::created(cid("b"), None), bundle()).unwrap();
        assert_eq!(code(store.create(&req)), "INTERNAL");
    }

    #[test]
    fn oci5_list_pagination() {
        let t = TmpDir::new("list");
        let store = t.open();
        for id in ["c", "a", "b"] {
            create(&store, id);
        }
        let residue = t.path().join("residue");
        fs::create_dir(&residue).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&residue, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::write(t.path().join("bad name"), b"x").unwrap();
        let p1 = store.list(&list_req(2)).unwrap();
        let ids: Vec<&str> = p1.records().iter().map(|r| r.id().as_str()).collect();
        assert_eq!(ids, ["a", "b"]);
        let cursor = p1.next_cursor().unwrap().clone();
        assert_eq!(cursor.as_str(), "b");
        let p2 = store.list(&list_req(2).with_cursor(cursor)).unwrap();
        let ids: Vec<&str> = p2.records().iter().map(|r| r.id().as_str()).collect();
        assert_eq!(ids, ["c"]);
        assert!(p2.next_cursor().is_none());
        let bad = StateListCursor::from_raw("a/b".to_owned()).unwrap();
        assert_eq!(
            code(store.list(&list_req(2).with_cursor(bad))),
            "INVALID_ARGUMENT"
        );
    }

    /// OCI-5: 破損レコードが対象ページの外（後ろ）にあっても list は fail-closed で失敗する。
    #[test]
    fn oci5_list_detects_corruption_outside_the_page() {
        let t = TmpDir::new("listoutside");
        let store = t.open();
        create(&store, "a");
        create(&store, "z");
        fs::write(t.path().join("z").join("state.json"), b"{not json").unwrap();
        let e = store.list(&list_req(1)).unwrap_err();
        assert_eq!(e.code().as_str(), "INTERNAL");
        assert_eq!(e.message(), "state file is corrupted");
        // 回復すれば同じ要求が成功し、健全なレコードだけが返る。
        store.purge_corrupted(&cid("z")).unwrap();
        let page = store.list(&list_req(1)).unwrap();
        let ids: Vec<&str> = page.records().iter().map(|r| r.id().as_str()).collect();
        assert_eq!(ids, ["a"]);
        assert!(page.next_cursor().is_none());
    }

    /// OCI-5: カーソルより前にある破損レコードも検出する（後続ページの取得でも fail-closed）。
    #[test]
    fn oci5_list_detects_corruption_before_the_cursor() {
        let t = TmpDir::new("listbefore");
        let store = t.open();
        for id in ["a", "b", "c"] {
            create(&store, id);
        }
        let first = store.list(&list_req(2)).unwrap();
        let cursor = first.next_cursor().unwrap().clone();
        assert_eq!(cursor.as_str(), "b");
        let bad =
            r#"{"ociVersion":"1.2.0","id":"z","status":"created","bundle":"/b","revision":1}"#;
        fs::write(t.path().join("b").join("state.json"), bad).unwrap();
        let e = store.list(&list_req(2).with_cursor(cursor)).unwrap_err();
        assert_eq!(e.code().as_str(), "INTERNAL");
        assert_eq!(e.message(), "state file is inconsistent");
    }

    #[test]
    fn oci5_delete_removes_state_file_and_dir() {
        let t = TmpDir::new("del");
        let store = t.open();
        let a = create(&store, "a");
        store
            .delete(&DeleteStateRequest::new(cid("a"), a.revision()))
            .unwrap();
        assert!(!t.path().join("a").exists());
        let b = create(&store, "b");
        fs::write(t.path().join("b").join("extra"), b"x").unwrap();
        store
            .delete(&DeleteStateRequest::new(cid("b"), b.revision()))
            .unwrap();
        assert!(t.path().join("b").join("extra").exists());
        assert!(!t.path().join("b").join("state.json").exists());
        assert_eq!(
            code(store.get(&GetStateRequest::new(cid("b")))),
            "NOT_FOUND"
        );
    }

    /// `dir` 直下で名前に `.tmp` を含むエントリ名（ソート済み）。
    fn tmp_entries(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.contains(".tmp"))
            .collect();
        v.sort();
        v
    }

    fn update_to_running(store: &FileStateStore, rec: &StateRecord) -> StateRecord {
        let status = ContainerStatus::running(rec.id().clone(), NonZeroU32::new(4242));
        store
            .update(&UpdateStateRequest::new(status, rec.revision()))
            .unwrap()
    }

    /// OCI-5・TASK-31.2: 空の state.json は panic せず Internal（読み取り側の `Result` 処理）。
    #[test]
    fn oci5_get_returns_internal_for_empty_state_file() {
        let t = TmpDir::new("empty");
        let store = t.open();
        create(&store, "a");
        fs::write(t.path().join("a").join("state.json"), b"").unwrap();
        let e = store.get(&GetStateRequest::new(cid("a"))).unwrap_err();
        assert_eq!(e.code().as_str(), "INTERNAL");
        assert_eq!(e.message(), "state file is corrupted");
    }

    /// OCI-5・TASK-31.2: 途中で切れた JSON は Internal。
    #[test]
    fn oci5_get_returns_internal_for_truncated_state_file() {
        let t = TmpDir::new("trunc");
        let store = t.open();
        create(&store, "a");
        let path = t.path().join("a").join("state.json");
        let bytes = fs::read(&path).unwrap();
        fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
        let e = store.get(&GetStateRequest::new(cid("a"))).unwrap_err();
        assert_eq!(e.code().as_str(), "INTERNAL");
        assert_eq!(e.message(), "state file is corrupted");
    }

    /// OCI-5・TASK-31.2: 非 UTF-8 バイト列は Internal。
    #[test]
    fn oci5_get_returns_internal_for_non_utf8_state_file() {
        let t = TmpDir::new("nonutf8");
        let store = t.open();
        create(&store, "a");
        fs::write(
            t.path().join("a").join("state.json"),
            [0xff, 0xfe, 0x00, 0x80],
        )
        .unwrap();
        let e = store.get(&GetStateRequest::new(cid("a"))).unwrap_err();
        assert_eq!(e.code().as_str(), "INTERNAL");
        assert_eq!(e.message(), "state file is corrupted");
    }

    /// OCI-5・TASK-31.2: write と rename の間で落ちた状態（途中までの一時ファイルが残る）を決定的に
    /// 再現する。読み手は旧レコードを見続け、次の更新で残骸が掃除される。
    #[test]
    fn oci5_temp_residue_does_not_affect_reads_and_is_swept_on_update() {
        let t = TmpDir::new("residue");
        let store = t.open();
        let a = create(&store, "a");
        let dir = t.path().join("a");
        fs::write(dir.join("state.json.tmp-1-0"), b"{\"ociVer").unwrap();
        fs::write(dir.join("state.json.tmp"), b"{").unwrap();
        let got = store.get(&GetStateRequest::new(cid("a"))).unwrap();
        assert_eq!(got.revision(), a.revision());
        assert_eq!(
            tmp_entries(&dir),
            vec!["state.json.tmp".to_owned(), "state.json.tmp-1-0".to_owned()]
        );
        update_to_running(&store, &a);
        assert!(tmp_entries(&dir).is_empty());
    }

    /// OCI-5・TASK-31.2: ルートの `@revision` 一時ファイル残骸はインスタンスごとの初回採番で
    /// 掃除する（採番ごとのルート全走査を避けるため）。初回採番後に残された残骸は次に開いた
    /// インスタンスが回収する。ロック外で動く `@revision.init-*` は消さない。
    #[test]
    fn oci5_root_revision_temp_residue_is_swept_on_first_allocation_per_instance() {
        let t = TmpDir::new("rootresidue");
        let store = t.open();
        fs::write(t.path().join("@revision.tmp-1-0"), b"9").unwrap();
        fs::write(t.path().join("@revision.init-1-0"), b"1").unwrap();
        create(&store, "a");
        assert!(!t.path().join("@revision.tmp-1-0").exists());
        assert!(t.path().join("@revision.init-1-0").exists());
        // 初回採番後に残された残骸は同一インスタンスでは走査せず、再 open 後の初回採番で回収される。
        fs::write(t.path().join("@revision.tmp-2-0"), b"9").unwrap();
        create(&store, "b");
        assert!(t.path().join("@revision.tmp-2-0").exists());
        let store2 = t.open();
        create(&store2, "c");
        assert!(!t.path().join("@revision.tmp-2-0").exists());
        assert!(t.path().join("@revision.init-1-0").exists());
    }

    /// OCI-5・TASK-31.2: 一時ファイルの残骸があっても delete で `<id>/` ごと消える。無関係な
    /// ファイルがあれば `<id>/` は残る。
    #[test]
    fn oci5_delete_removes_dir_even_with_temp_residue() {
        let t = TmpDir::new("delresidue");
        let store = t.open();
        let a = create(&store, "a");
        fs::write(t.path().join("a").join("state.json.tmp-1-0"), b"{").unwrap();
        store
            .delete(&DeleteStateRequest::new(cid("a"), a.revision()))
            .unwrap();
        assert!(!t.path().join("a").exists());
        let b = create(&store, "b");
        fs::write(t.path().join("b").join("state.json.tmp-1-0"), b"{").unwrap();
        fs::write(t.path().join("b").join("extra"), b"x").unwrap();
        store
            .delete(&DeleteStateRequest::new(cid("b"), b.revision()))
            .unwrap();
        assert!(t.path().join("b").join("extra").exists());
        assert!(tmp_entries(&t.path().join("b")).is_empty());
    }

    /// OCI-5・TASK-31.2: 掃除は symlink を辿らずリンクだけを消し、ディレクトリは消さない。
    #[test]
    fn oci5_sweep_does_not_follow_symlinks_or_remove_dirs() {
        let t = TmpDir::new("sweepsym");
        let store = t.open();
        let a = create(&store, "a");
        let outside = t.path().join("outside-file");
        fs::write(&outside, b"keep").unwrap();
        let dir = t.path().join("a");
        std::os::unix::fs::symlink(&outside, dir.join("state.json.tmp-1-0")).unwrap();
        fs::create_dir(dir.join("state.json.tmp-2-0")).unwrap();
        update_to_running(&store, &a);
        assert_eq!(fs::read(&outside).unwrap(), b"keep");
        assert_eq!(tmp_entries(&dir), vec!["state.json.tmp-2-0".to_owned()]);
        assert!(dir.join("state.json.tmp-2-0").is_dir());
    }

    /// 実ソケット（bind 後に listener を閉じても名前は残る）を `path` に作る。
    fn leave_socket(path: &Path) {
        drop(std::os::unix::net::UnixListener::bind(path).unwrap());
        assert!(
            fs::symlink_metadata(path)
                .unwrap()
                .file_type()
                .is_socket_like()
        );
    }

    trait SocketLike {
        fn is_socket_like(&self) -> bool;
    }
    impl SocketLike for fs::FileType {
        fn is_socket_like(&self) -> bool {
            use std::os::unix::fs::FileTypeExt;
            self.is_socket()
        }
    }

    /// OCI-6・SUP-1・PLUG-12: 異常終了で残った自 UID 所有の `supervisor.sock` があっても delete が
    /// 成功し、`<id>/` ごと消える。
    #[test]
    fn oci6_delete_removes_stale_supervisor_socket_and_dir() {
        let t = TmpDir::new("stalesock");
        let store = t.open();
        let a = create(&store, "a");
        let dir = t.path().join("a");
        leave_socket(&dir.join("supervisor.sock"));
        store
            .delete(&DeleteStateRequest::new(cid("a"), a.revision()))
            .unwrap();
        assert!(!dir.exists());
    }

    /// OCI-6・PLUG-12: 同名でもソケット以外（通常ファイル・symlink・ディレクトリ）は消さず、
    /// `<id>/` を残す（symlink の先も無傷）。
    #[test]
    fn oci6_delete_keeps_non_socket_supervisor_sock() {
        let t = TmpDir::new("nonsock");
        let store = t.open();
        let outside = t.path().join("outside");
        fs::write(&outside, b"keep").unwrap();
        for (id, kind) in [("f", 0), ("l", 1), ("d", 2)] {
            let rec = create(&store, id);
            let dir = t.path().join(id);
            let sock = dir.join("supervisor.sock");
            match kind {
                0 => fs::write(&sock, b"x").unwrap(),
                1 => std::os::unix::fs::symlink(&outside, &sock).unwrap(),
                _ => fs::create_dir(&sock).unwrap(),
            }
            store
                .delete(&DeleteStateRequest::new(cid(id), rec.revision()))
                .unwrap();
            assert!(dir.exists(), "{id}: dir must remain");
            assert!(
                fs::symlink_metadata(&sock).is_ok(),
                "{id}: entry must remain"
            );
            assert!(!dir.join("state.json").exists());
        }
        assert_eq!(fs::read(&outside).unwrap(), b"keep");
    }

    /// OCI-6・PLUG-12: `supervisor.sock` が FIFO でも消さず、O_PATH で開くため読み手不在でもブロックしない。
    #[test]
    fn oci6_delete_keeps_fifo_supervisor_sock_without_blocking() {
        let t = TmpDir::new("fifosock");
        let store = t.open();
        let rec = create(&store, "a");
        let dir = t.path().join("a");
        let fifo = dir.join("supervisor.sock");
        // std に mkfifo は無く、sys にも FIFO を作る手段が無いため、テストに限り外部コマンドで作る。
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        store
            .delete(&DeleteStateRequest::new(cid("a"), rec.revision()))
            .unwrap();
        assert!(dir.exists());
        assert!(fs::symlink_metadata(&fifo).is_ok());
    }

    /// OCI-6・SEC-1: `purge_corrupted`（生存確認の無い回復操作）は `supervisor.sock` に触れない。
    #[test]
    fn oci6_purge_corrupted_does_not_touch_supervisor_socket() {
        let t = TmpDir::new("purgesock");
        let store = t.open();
        create(&store, "a");
        let dir = t.path().join("a");
        fs::write(dir.join("state.json"), b"{broken").unwrap();
        leave_socket(&dir.join("supervisor.sock"));
        store.purge_corrupted(&cid("a")).unwrap();
        assert!(dir.join("supervisor.sock").exists());
    }

    /// PLUG-12・SEC-1: 消してよいのはソケットかつ実効 UID 所有のものだけ（他 UID 所有は偽）。
    #[test]
    fn plug12_sweepable_control_socket_requires_socket_and_own_uid() {
        assert!(is_sweepable_control_socket(true, 1000, 1000));
        assert!(!is_sweepable_control_socket(true, 0, 1000));
        assert!(!is_sweepable_control_socket(false, 1000, 1000));
    }

    /// OCI-5・TASK-31.2: 成功した書き込みは一時ファイルを残さない。
    #[test]
    fn oci5_write_does_not_leave_temp_file_on_success() {
        let t = TmpDir::new("noleak");
        let store = t.open();
        let mut rec = create(&store, "a");
        for _ in 0..3 {
            rec = update_to_running(&store, &rec);
        }
        assert!(tmp_entries(&t.path().join("a")).is_empty());
        assert!(tmp_entries(t.path()).is_empty());
    }

    #[test]
    fn oci5_create_ignores_residual_dir_without_state_json() {
        let t = TmpDir::new("resid");
        let store = t.open();
        let resid = t.path().join("a");
        fs::create_dir(&resid).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&resid, fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert_eq!(create(&store, "a").id().as_str(), "a");
    }

    /// OCI-5: 他ユーザーがアクセスできる残存ディレクトリは再利用・読み取りとも拒否する。
    #[test]
    fn oci5_create_rejects_group_accessible_residual_dir() {
        use std::os::unix::fs::PermissionsExt;
        let t = TmpDir::new("residperm");
        let store = t.open();
        let resid = t.path().join("a");
        fs::create_dir(&resid).unwrap();
        fs::set_permissions(&resid, fs::Permissions::from_mode(0o755)).unwrap();
        let req = CreateStateRequest::new(ContainerStatus::creating(cid("a")), bundle()).unwrap();
        assert_eq!(code(store.create(&req)), "PERMISSION_DENIED");
        assert!(!resid.join("state.json").exists());
        // 既存レコードのディレクトリが緩められた場合は get も拒否する。
        let rec = create(&store, "b");
        fs::set_permissions(t.path().join("b"), fs::Permissions::from_mode(0o770)).unwrap();
        assert_eq!(
            code(store.get(&GetStateRequest::new(cid("b")))),
            "PERMISSION_DENIED"
        );
        let _ = rec;
    }

    /// OCI-5: `@revision` が巻き戻った状態で新規作成しても使用済み revision を払い出さない。
    #[test]
    fn oci5_create_fails_closed_when_revision_high_water_mark_is_behind() {
        let t = TmpDir::new("hwmcreate");
        let store = t.open();
        create(&store, "a");
        create(&store, "b");
        fs::write(t.path().join("@revision"), b"0").unwrap();
        let req = CreateStateRequest::new(ContainerStatus::creating(cid("c")), bundle()).unwrap();
        assert_eq!(code(store.create(&req)), "INTERNAL");
        assert!(!t.path().join("c").join("state.json").exists());
    }

    /// OCI-5: 巻き戻り検出の全レコード走査はインスタンスごとの初回の採番だけで行い、以降は下限
    /// （払い出し済みの値）との比較で検出する。新しいインスタンスは初回に全件を走査する。
    #[test]
    fn oci5_revision_floor_is_scanned_once_per_instance() {
        let t = TmpDir::new("floor");
        let store = t.open();
        create(&store, "a");
        create(&store, "b");
        // レコード側の revision を @revision（2）より大きく書き換える（外部改変相当）。
        let b = r#"{"ociVersion":"1.2.0","id":"b","status":"created","bundle":"/b","revision":50}"#;
        fs::write(t.path().join("b").join("state.json"), b).unwrap();
        // 同じインスタンスは全件を読み直さないため、下限（2）との比較だけで払い出す。
        assert_eq!(create(&store, "c").revision().value(), 2);
        // 新しいインスタンスは初回の採番で全件を走査し、巻き戻りとして拒否する。
        let fresh = t.open();
        let req = CreateStateRequest::new(ContainerStatus::creating(cid("d")), bundle()).unwrap();
        let e = fresh.create(&req).unwrap_err();
        assert_eq!(e.code().as_str(), "INTERNAL");
        assert_eq!(
            e.message(),
            "revision high-water mark is behind the records"
        );
        assert!(!t.path().join("d").join("state.json").exists());
        // 同じインスタンスでも、払い出し済みの値より @revision が小さくなれば拒否する。
        fs::write(t.path().join("@revision"), b"1").unwrap();
        let req = CreateStateRequest::new(ContainerStatus::creating(cid("e")), bundle()).unwrap();
        let e = store.create(&req).unwrap_err();
        assert_eq!(
            e.message(),
            "revision high-water mark is behind the records"
        );
    }

    #[test]
    fn oci5_corrupted_state_json_returns_internal() {
        let t = TmpDir::new("corrupt");
        let store = t.open();
        create(&store, "a");
        let file = t.path().join("a").join("state.json");
        let get = || store.get(&GetStateRequest::new(cid("a")));
        fs::write(&file, b"{not json").unwrap();
        assert_eq!(code(get()), "INTERNAL");
        fs::write(&file, vec![b' '; (MAX_STATE_FILE_BYTES + 1) as usize]).unwrap();
        assert_eq!(code(get()), "INTERNAL");
        let stopped_with_pid = r#"{"ociVersion":"1.2.0","id":"a","status":"stopped","pid":5,"bundle":"/b","revision":0}"#;
        fs::write(&file, stopped_with_pid).unwrap();
        assert_eq!(code(get()), "INTERNAL");
        let other_id =
            r#"{"ociVersion":"1.2.0","id":"z","status":"created","bundle":"/b","revision":0}"#;
        fs::write(&file, other_id).unwrap();
        assert_eq!(code(get()), "INTERNAL");
    }

    /// OCI-5: 破損レコード 1 件が他コンテナの create / update を止めず、delete で回復できる。
    #[test]
    fn oci5_corrupted_record_does_not_block_others_and_is_deletable() {
        let t = TmpDir::new("corruptrecover");
        let store = t.open();
        create(&store, "a");
        let rec_b = create(&store, "b");
        fs::write(t.path().join("a").join("state.json"), b"{not json").unwrap();
        // 他コンテナの update・create は成功する。
        let updated = store
            .update(&UpdateStateRequest::new(
                ContainerStatus::creating(cid("b")),
                rec_b.revision(),
            ))
            .unwrap();
        assert!(updated.revision().value() > rec_b.revision().value());
        let req = CreateStateRequest::new(ContainerStatus::creating(cid("c")), bundle()).unwrap();
        store.create(&req).unwrap();
        // 通常の delete は revision を照合できないため拒否し、管理操作で回復する。
        assert_eq!(
            code(store.delete(&DeleteStateRequest::new(cid("a"), StateRevision::INITIAL))),
            "INTERNAL"
        );
        assert!(t.path().join("a").join("state.json").exists());
        assert_eq!(store.find_corrupted().unwrap(), vec![cid("a")]);
        // 健全なレコードには purge_corrupted を使えない。
        assert_eq!(
            code(store.purge_corrupted(&cid("b"))),
            "FAILED_PRECONDITION"
        );
        store.purge_corrupted(&cid("a")).unwrap();
        assert!(!t.path().join("a").exists());
        assert_eq!(code(store.purge_corrupted(&cid("a"))), "NOT_FOUND");
    }

    /// OCI-5: 構造上の不整合（ociVersion 不正・ID 不一致・状態と PID の矛盾）も回復対象。
    #[test]
    fn oci5_semantically_corrupted_records_are_purgeable() {
        let t = TmpDir::new("semcorrupt");
        let store = t.open();
        for id in ["a", "b", "c"] {
            create(&store, id);
        }
        let w = |id: &str, body: &str| {
            fs::write(t.path().join(id).join("state.json"), body).unwrap();
        };
        w(
            "a",
            r#"{"ociVersion":"0.9.0","id":"a","status":"created","bundle":"/b","revision":0}"#,
        );
        w(
            "b",
            r#"{"ociVersion":"1.2.0","id":"z","status":"created","bundle":"/b","revision":1}"#,
        );
        w(
            "c",
            r#"{"ociVersion":"1.2.0","id":"c","status":"stopped","pid":5,"bundle":"/b","revision":2}"#,
        );
        assert_eq!(code(store.list(&list_req(10))), "INTERNAL");
        let found = store.find_corrupted().unwrap();
        assert_eq!(found, vec![cid("a"), cid("b"), cid("c")]);
        for id in ["a", "b", "c"] {
            store.purge_corrupted(&cid(id)).unwrap();
        }
        assert!(store.list(&list_req(10)).unwrap().records().is_empty());
    }

    /// IO-5・OCI-5: 大文字小文字だけ違う ID が同じディレクトリに解決される環境（macOS の既定の APFS）を
    /// ディレクトリの改名で再現し、`web` の回復操作が `Web` の健全な記録を消さないことを確かめる。
    #[test]
    fn io5_case_colliding_id_does_not_purge_healthy_record() {
        let t = TmpDir::new("casecollide");
        let store = t.open();
        create(&store, "Web");
        fs::rename(t.path().join("Web"), t.path().join("web")).unwrap();
        assert_eq!(
            code(store.purge_corrupted(&cid("web"))),
            "FAILED_PRECONDITION"
        );
        assert!(t.path().join("web").join("state.json").exists());
    }

    /// OCI-5・IO-5: 大文字小文字だけ違う ID でも、status が不正な記録は ID 衝突ではなく破損として
    /// 列挙され、`purge_corrupted` で回復できる。
    #[test]
    fn oci5_case_differing_id_with_invalid_status_is_corrupted_and_purgeable() {
        let t = TmpDir::new("casecorrupt");
        let store = t.open();
        create(&store, "web");
        fs::write(
            t.path().join("web").join("state.json"),
            r#"{"ociVersion":"1.2.0","id":"Web","status":"bogus","bundle":"/b","revision":1}"#,
        )
        .unwrap();
        assert_eq!(store.find_corrupted().unwrap(), vec![cid("web")]);
        store.purge_corrupted(&cid("web")).unwrap();
        assert!(!t.path().join("web").exists());
    }

    /// OCI-5: 書き込み側の上限を超える bundle を持つ state.json は破損として扱い、回復できる。
    #[test]
    fn oci5_overlong_bundle_on_read_is_corrupted_and_purgeable() {
        let t = TmpDir::new("longread");
        let store = t.open();
        create(&store, "a");
        let long = format!("/{}", "a".repeat(MAX_BUNDLE_PATH_BYTES));
        assert_eq!(long.len(), MAX_BUNDLE_PATH_BYTES + 1);
        let body = format!(
            r#"{{"ociVersion":"1.2.0","id":"a","status":"created","bundle":"{long}","revision":0}}"#
        );
        fs::write(t.path().join("a").join("state.json"), body).unwrap();
        let e = store.get(&GetStateRequest::new(cid("a"))).unwrap_err();
        assert_eq!(e.code().as_str(), "INTERNAL");
        assert_eq!(e.message(), "state file is inconsistent");
        assert_eq!(store.find_corrupted().unwrap(), vec![cid("a")]);
        store.purge_corrupted(&cid("a")).unwrap();
        assert_eq!(
            code(store.get(&GetStateRequest::new(cid("a")))),
            "NOT_FOUND"
        );
        // 上限ちょうどの bundle は健全なレコードとして読める。
        create(&store, "b");
        let exact = format!("/{}", "b".repeat(MAX_BUNDLE_PATH_BYTES - 1));
        let body = format!(
            r#"{{"ociVersion":"1.2.0","id":"b","status":"created","bundle":"{exact}","revision":1}}"#
        );
        fs::write(t.path().join("b").join("state.json"), body).unwrap();
        let got = store.get(&GetStateRequest::new(cid("b"))).unwrap();
        assert_eq!(got.bundle().as_os_str().len(), MAX_BUNDLE_PATH_BYTES);
    }

    /// OCI-5: `@revision` が失われたら、全レコード削除後でも revision を再発行しない。
    #[test]
    fn oci5_missing_revision_file_without_records_fails_closed() {
        let t = TmpDir::new("revmiss2");
        let store = t.open();
        let first = create(&store, "a");
        store
            .delete(&DeleteStateRequest::new(cid("a"), first.revision()))
            .unwrap();
        fs::remove_file(t.path().join("@revision")).unwrap();
        drop(store);
        let store = t.open();
        let req =
            CreateStateRequest::new(ContainerStatus::created(cid("b"), None), bundle()).unwrap();
        assert_eq!(code(store.create(&req)), "INTERNAL");
    }

    /// OCI-5: 初期化途中の残骸（`@revision.init-*`）だけのルートは新規ストアとして初期化し直す。
    #[test]
    fn oci5_open_recovers_from_interrupted_revision_init() {
        let t = TmpDir::new("initresidue");
        fs::write(t.path().join("@revision.init-1-0"), b"0").unwrap();
        let store = t.open();
        assert_eq!(fs::read_to_string(t.path().join("@revision")).unwrap(), "0");
        assert_eq!(create(&store, "a").revision(), StateRevision::INITIAL);
    }

    /// OCI-5: 新規ストアの `open` 後は `@lock` より先に `@revision` が存在する。
    #[test]
    fn oci5_fresh_open_creates_revision_without_lock_file() {
        let t = TmpDir::new("freshnolock");
        let _store = t.open();
        assert!(t.path().join("@revision").is_file());
        assert!(!t.path().join("@lock").exists());
    }

    /// OCI-5・PLUG-12・#5843: plugin の socket の置き場だけがあるルートは新規ストアとして初期化し、一覧に混ぜない。
    #[test]
    fn oci5_open_ignores_only_the_plugin_socket_dir() {
        let t = TmpDir::new("plugsock");
        fs::create_dir(t.path().join("@sock")).unwrap();
        fs::write(t.path().join("@sock/oneshot-1-0.sock"), b"").unwrap();
        let store = t.open();
        assert_eq!(fs::read_to_string(t.path().join("@revision")).unwrap(), "0");
        assert_eq!(create(&store, "a").revision(), StateRevision::INITIAL);
        assert_eq!(store.list(&list_req(10)).unwrap().records().len(), 1);

        // 名前が完全に一致しないものは、これまでどおり「新規でない」とみなす（採番履歴の喪失を隠さない）。
        for other in [
            "@sock2",
            "@socks",
            "@plugin-net",
            "@lock",
            "oneshot-1-0.sock",
        ] {
            let t = TmpDir::new("plugsockother");
            fs::create_dir(t.path().join("@sock")).unwrap();
            fs::create_dir(t.path().join(other)).unwrap();
            let _store = t.open();
            assert!(!t.path().join("@revision").exists(), "{other}");
        }
    }

    /// OCI-5: 権限不備のレコードは破損として列挙・削除せず、list も get と同じくエラーを返す。
    #[test]
    fn oci5_permission_error_is_not_treated_as_corruption() {
        use std::os::unix::fs::PermissionsExt;
        let t = TmpDir::new("permerr");
        let store = t.open();
        create(&store, "a");
        create(&store, "b");
        let dir = t.path().join("a");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            code(store.get(&GetStateRequest::new(cid("a")))),
            "PERMISSION_DENIED"
        );
        assert_eq!(code(store.list(&list_req(10))), "PERMISSION_DENIED");
        assert_eq!(code(store.find_corrupted()), "PERMISSION_DENIED");
        assert_eq!(code(store.purge_corrupted(&cid("a"))), "PERMISSION_DENIED");
        assert!(dir.join("state.json").is_file());
        // state.json が読めない（I/O・権限）場合も削除しない。root 実行では権限が効かないため
        // モード 0 で実際に読めなくなったときだけ検査する。
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.join("state.json");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
        if File::open(&file).is_err() {
            assert_eq!(code(store.find_corrupted()), "INTERNAL");
            assert_eq!(code(store.purge_corrupted(&cid("a"))), "INTERNAL");
            assert!(file.is_file());
        }
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// OCI-5: symlink 化した状態エントリは list でもエラーにする（黙って除外しない）。
    #[test]
    fn oci5_list_reports_symlinked_entry() {
        let t = TmpDir::new("listsymlink");
        let store = t.open();
        create(&store, "a");
        let target = t.path().join("a");
        std::os::unix::fs::symlink(&target, t.path().join("evil")).unwrap();
        assert_eq!(code(store.list(&list_req(10))), "PERMISSION_DENIED");
    }

    /// OCI-5: ファイル種別が異常なエントリ（`<id>` が symlink・通常ファイル、`state.json` が
    /// symlink・ディレクトリ）は破損として特定できる。回復で消すのはデータを持たないもの
    /// （symlink はリンク自体・空ディレクトリ）だけで、リンク先・通常ファイルの `<id>`・中身のある
    /// ディレクトリは消さずに FailedPrecondition を返す（再帰削除しない）。
    #[test]
    fn oci5_malformed_entries_are_found_and_purged_without_following_symlinks() {
        let t = TmpDir::new("malformed");
        let store = t.open();
        for id in ["a", "c", "d"] {
            create(&store, id);
        }
        // ルート外のファイル（ルート直下に置くと、それ自体が異常なエントリになる）。
        let other = TmpDir::new("malformed-outside");
        let outside = other.path().join("target.json");
        fs::write(&outside, b"keep").unwrap();
        // <id> が symlink（健全なレコード a を指す）と通常ファイル。
        std::os::unix::fs::symlink(t.path().join("a"), t.path().join("b")).unwrap();
        fs::write(t.path().join("e"), b"x").unwrap();
        // state.json が symlink（ルート外のファイルを指す）とディレクトリ（中身あり）。
        let c_state = t.path().join("c").join("state.json");
        fs::remove_file(&c_state).unwrap();
        std::os::unix::fs::symlink(&outside, &c_state).unwrap();
        let d_state = t.path().join("d").join("state.json");
        fs::remove_file(&d_state).unwrap();
        fs::create_dir(&d_state).unwrap();
        fs::write(d_state.join("inner"), b"x").unwrap();

        let e = store.get(&GetStateRequest::new(cid("c"))).unwrap_err();
        assert_eq!(e.message(), "state file is not a regular file");
        assert_eq!(
            store.find_corrupted().unwrap(),
            vec![cid("b"), cid("c"), cid("d"), cid("e")]
        );
        // データを持たない symlink は消せる。
        store.purge_corrupted(&cid("b")).unwrap();
        store.purge_corrupted(&cid("c")).unwrap();
        assert!(fs::symlink_metadata(t.path().join("b")).is_err());
        assert!(!t.path().join("c").exists());
        // 中身のあるディレクトリと通常ファイルの <id> は消さない。
        let e = store.purge_corrupted(&cid("d")).unwrap_err();
        assert_eq!(e.code().as_str(), "FAILED_PRECONDITION");
        assert_eq!(
            e.message(),
            "state file is a non-empty directory and must be removed manually"
        );
        assert_eq!(fs::read(d_state.join("inner")).unwrap(), b"x");
        let e = store.purge_corrupted(&cid("e")).unwrap_err();
        assert_eq!(e.code().as_str(), "FAILED_PRECONDITION");
        assert_eq!(
            e.message(),
            "state entry is a regular file and must be removed manually"
        );
        assert_eq!(fs::read(t.path().join("e")).unwrap(), b"x");
        // 中身を手動で片付けて空ディレクトリになれば purge で消せる。
        fs::remove_file(d_state.join("inner")).unwrap();
        store.purge_corrupted(&cid("d")).unwrap();
        assert!(!t.path().join("d").exists());
        fs::remove_file(t.path().join("e")).unwrap();
        // リンク先（健全なレコード a・ルート外のファイル）は残る。
        assert_eq!(fs::read(&outside).unwrap(), b"keep");
        let ids: Vec<String> = store
            .list(&list_req(10))
            .unwrap()
            .records()
            .iter()
            .map(|r| r.id().as_str().to_owned())
            .collect();
        assert_eq!(ids, ["a"]);
    }

    fn mkfifo(path: &Path) {
        let status = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .expect("run mkfifo");
        assert!(status.success(), "mkfifo failed: {status:?}");
    }

    /// 別スレッドで実行し、上限内に戻らなければ失敗させる（FIFO で止まる退行をハングにしない）。
    fn within_deadline<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(Duration::from_secs(10))
            .expect("must not block on a FIFO")
    }

    /// REPAIR-5・OCI-5: `@lock`・`state.json`・`@revision` が FIFO に置き換わっていても open で
    /// 止まらず、固定メッセージのエラーを返す。`state.json` の FIFO は破損として回復できる。
    #[test]
    fn repair5_fifo_entries_do_not_block() {
        let t = TmpDir::new("fifo");
        let store = Arc::new(t.open());
        create(&store, "a");
        // state.json が FIFO: get は種別の異常として失敗し、purge で回復できる。
        let a_state = t.path().join("a").join("state.json");
        fs::remove_file(&a_state).unwrap();
        mkfifo(&a_state);
        let s = Arc::clone(&store);
        let e = within_deadline(move || s.get(&GetStateRequest::new(cid("a")))).unwrap_err();
        assert_eq!(e.message(), "state file is not a regular file");
        assert_eq!(store.find_corrupted().unwrap(), vec![cid("a")]);
        store.purge_corrupted(&cid("a")).unwrap();
        assert!(!t.path().join("a").exists());
        // @revision が FIFO: create は払い出さずに失敗する。
        let rev = t.path().join("@revision");
        let saved = fs::read(&rev).unwrap();
        fs::remove_file(&rev).unwrap();
        mkfifo(&rev);
        let s = Arc::clone(&store);
        let e = within_deadline(move || {
            let req =
                CreateStateRequest::new(ContainerStatus::creating(cid("b")), bundle()).unwrap();
            s.create(&req)
        })
        .unwrap_err();
        assert_eq!(e.message(), "revision file is not a regular file");
        fs::remove_file(&rev).unwrap();
        fs::write(&rev, saved).unwrap();
        // @lock が FIFO（読み手なし）: 期限判定の前に open で止まらず、Timeout ではなく即座に失敗する。
        let lock = t.path().join(LOCK_FILE_NAME);
        fs::remove_file(&lock).unwrap();
        mkfifo(&lock);
        let s = Arc::clone(&store);
        let started = Instant::now();
        let e = within_deadline(move || s.get(&GetStateRequest::new(cid("a")))).unwrap_err();
        assert_eq!(e.code().as_str(), "INTERNAL");
        assert_eq!(e.message(), "failed to open the state lock file");
        assert!(started.elapsed() < STATE_LOCK_TIMEOUT);
    }

    /// REPAIR-5: 種別検査の後に FIFO へ置き換わった場合（競合）も、読み込みと fsync の open が
    /// 止まらず、開いた実体の種別検査で拒否する。
    #[test]
    fn repair5_open_nowait_rejects_fifo_after_type_check() {
        let t = TmpDir::new("fifoopen");
        let fifo = t.path().join("fifo");
        mkfifo(&fifo);
        let f = fifo.clone();
        let e = within_deadline(move || read_limited(&f, MAX_STATE_FILE_BYTES)).unwrap_err();
        assert_eq!(e.message(), "state file is not a regular file");
        let e = within_deadline(move || sync_dir(&fifo)).unwrap_err();
        assert_eq!(e.message(), "state directory is not a directory");
    }

    #[test]
    fn oci5_unsupported_oci_version_returns_internal() {
        let t = TmpDir::new("ociver");
        let store = t.open();
        create(&store, "a");
        let file = t.path().join("a").join("state.json");
        let bad =
            r#"{"ociVersion":"0.9.0","id":"a","status":"created","bundle":"/b","revision":0}"#;
        fs::write(&file, bad).unwrap();
        let err = store.get(&GetStateRequest::new(cid("a"))).unwrap_err();
        assert_eq!(err.code().as_str(), "INTERNAL");
        assert_eq!(err.message(), "state file has an unsupported ociVersion");
    }

    fn overlay_rec() -> RootfsOverlayRecord {
        RootfsOverlayRecord::new(
            PathBuf::from("/store/rootfs/sha256/ab/rootfs"),
            PathBuf::from("overlay/upper"),
            PathBuf::from("overlay/work"),
        )
        .unwrap()
    }

    /// OCI-2・OCI-5・#5395: overlay の記録は印の `ociVersion` と `rootfsOverlay` で書かれ（具体値で照合）、update で
    /// 引き継がれ、再オープン後も同じ値で読める（契約 17）。印は従来の版（"1.2.0" 以外を拒む古い読み手）と異なる。
    #[test]
    fn oci2_oci5_5395_rootfs_overlay_persists_with_marker_version() {
        let t = TmpDir::new("overlay");
        let store = t.open();
        let req = CreateStateRequest::new(ContainerStatus::created(cid("web"), None), bundle())
            .unwrap()
            .with_rootfs_overlay(overlay_rec());
        let rec = store.create(&req).unwrap();
        assert_eq!(rec.rootfs_overlay(), Some(&overlay_rec()));
        let json = read_json(&t, "web");
        assert_eq!(json["ociVersion"], "1.2.0+fandhe.rootfs-overlay");
        assert_ne!(json["ociVersion"], OCI_VERSION);
        assert_eq!(
            json["rootfsOverlay"],
            serde_json::json!({
                "lower": "/store/rootfs/sha256/ab/rootfs",
                "upper": "overlay/upper",
                "work": "overlay/work"
            })
        );
        let updated = store
            .update(&UpdateStateRequest::new(
                ContainerStatus::stopped(cid("web"), Some(0)),
                rec.revision(),
            ))
            .unwrap();
        assert_eq!(updated.rootfs_overlay(), Some(&overlay_rec()));
        let got = t.open().get(&GetStateRequest::new(cid("web"))).unwrap();
        assert_eq!(got.rootfs_overlay(), Some(&overlay_rec()));
        assert_eq!(
            read_json(&t, "web")["ociVersion"],
            "1.2.0+fandhe.rootfs-overlay"
        );
    }

    /// OCI-5・#5462: 記録へ書くのは正規化後の lower なので、入力が上限ちょうどでも再オープン後に読める。
    #[test]
    fn oci5_5462_rootfs_overlay_lower_at_limit_survives_reopen() {
        let t = TmpDir::new("overlaymax");
        let plain = format!("/{}", "a".repeat(4095));
        let slashes = format!("{}s", "/".repeat(4095));
        for (id, input, saved) in [
            ("plain", &plain, plain.as_str()),
            ("slashes", &slashes, "/s"),
        ] {
            let ov = RootfsOverlayRecord::new(input.into(), "u".into(), "w".into()).unwrap();
            let req = CreateStateRequest::new(ContainerStatus::created(cid(id), None), bundle())
                .unwrap()
                .with_rootfs_overlay(ov);
            t.open().create(&req).unwrap();
            assert_eq!(read_json(&t, id)["rootfsOverlay"]["lower"], saved);
            let got = t.open().get(&GetStateRequest::new(cid(id))).unwrap();
            assert_eq!(got.rootfs_overlay().unwrap().lower(), Path::new(saved));
        }
    }

    /// OCI-2・SEC-1・#5395: 所有の証跡は `rootfsOverlay.owner` に具体値で書かれ、update と再オープンの後も同じ値で
    /// 読める。欄の無い記録は証跡なし（`None`）として読む。
    #[test]
    fn oci2_sec1_5395_rootfs_overlay_owner_persists() {
        let t = TmpDir::new("overlayowner");
        let store = t.open();
        let token = "0123456789abcdef0123456789abcdef";
        let ov = overlay_rec()
            .with_owner(RootfsOverlayOwner::new(token.to_owned(), (1, 2), (3, 4)).unwrap());
        let req = CreateStateRequest::new(ContainerStatus::created(cid("web"), None), bundle())
            .unwrap()
            .with_rootfs_overlay(ov.clone());
        let rec = store.create(&req).unwrap();
        assert_eq!(
            read_json(&t, "web")["rootfsOverlay"]["owner"],
            serde_json::json!({
                "token": token,
                "upper": {"dev": 1, "ino": 2},
                "work": {"dev": 3, "ino": 4}
            })
        );
        store
            .update(&UpdateStateRequest::new(
                ContainerStatus::stopped(cid("web"), Some(0)),
                rec.revision(),
            ))
            .unwrap();
        let got = t.open().get(&GetStateRequest::new(cid("web"))).unwrap();
        let owner = got
            .rootfs_overlay()
            .and_then(RootfsOverlayRecord::owner)
            .unwrap();
        assert_eq!(
            (owner.token(), owner.upper_identity(), owner.work_identity()),
            (token, (1, 2), (3, 4))
        );
        assert_eq!(overlay_rec().owner(), None);
    }

    /// OCI-2・SEC-1・#5609: rootfs の (dev, ino) は `owner.rootfs` に書かれ、update と再オープンの後も同じ値で読める。
    /// 欄の無い記録（上の試験の形）は `None`。欄があるのに値が不正・`null`・型違いなら破損（`Internal`）。
    #[test]
    fn oci2_sec1_5609_rootfs_overlay_owner_rootfs_identity() {
        let t = TmpDir::new("overlayrootfs");
        let store = t.open();
        let owner = RootfsOverlayOwner::new("0".repeat(32), (1, 2), (3, 4)).unwrap();
        let ov = overlay_rec().with_owner(owner.clone().with_rootfs_identity((5, 6)).unwrap());
        let req = CreateStateRequest::new(ContainerStatus::created(cid("web"), None), bundle())
            .unwrap()
            .with_rootfs_overlay(ov.clone());
        let rec = store.create(&req).unwrap();
        store
            .update(&UpdateStateRequest::new(
                ContainerStatus::stopped(cid("web"), Some(0)),
                rec.revision(),
            ))
            .unwrap();
        let get = || t.open().get(&GetStateRequest::new(cid("web")));
        assert_eq!(get().unwrap().rootfs_overlay(), Some(&ov));

        let good = read_json(&t, "web");
        assert_eq!(
            good["rootfsOverlay"]["owner"]["rootfs"],
            serde_json::json!({"dev": 5, "ino": 6})
        );
        let file = t.path().join("web").join("state.json");
        let mut old = good.clone();
        let keys = old["rootfsOverlay"]["owner"].as_object_mut().unwrap();
        keys.remove("rootfs").unwrap();
        fs::write(&file, old.to_string()).unwrap();
        let got = get().unwrap();
        assert_eq!(got.rootfs_overlay().unwrap().owner(), Some(&owner));
        for bad in [
            serde_json::json!(null),
            serde_json::json!([]),
            serde_json::json!({"dev": 5}),
            serde_json::json!({"dev": 5, "ino": -1}),
            serde_json::json!({"dev": 0, "ino": 6}),
            serde_json::json!({"dev": 5, "ino": 0}),
            serde_json::json!({"dev": 1, "ino": 2}),
        ] {
            let mut json = good.clone();
            json["rootfsOverlay"]["owner"]["rootfs"] = bad.clone();
            fs::write(&file, json.to_string()).unwrap();
            assert_eq!(code(get()), "INTERNAL", "{bad}");
        }
    }

    /// OCI-5・#5395: overlay なしの記録は従来の版で書き `rootfsOverlay` を持たない。欄の無い既存の記録は `None`。
    #[test]
    fn oci5_5395_absent_rootfs_overlay_keeps_legacy_version() {
        let t = TmpDir::new("overlaynone");
        let store = t.open();
        create(&store, "plain");
        let json = read_json(&t, "plain");
        assert_eq!(json["ociVersion"], "1.2.0");
        assert!(json.get("rootfsOverlay").is_none());
        let got = store.get(&GetStateRequest::new(cid("plain"))).unwrap();
        assert_eq!(got.rootfs_overlay(), None);
    }

    /// OCI-5・#5395: 印の版と `rootfsOverlay` の片方だけ・欄の中身の不正は破損（`Internal`）として読む。
    #[test]
    fn oci5_5395_rootfs_overlay_marker_mismatch_is_corrupted() {
        let t = TmpDir::new("overlaybad");
        let store = t.open();
        create(&store, "a");
        let file = t.path().join("a").join("state.json");
        let ov = r#""rootfsOverlay":{"lower":"/l","upper":"u","work":"w"}"#;
        let cases = [
            (format!(r#"{{"ociVersion":"1.2.0",{ov},"id":"a","status":"created","bundle":"/b","revision":0}}"#), "state file is inconsistent"),
            (r#"{"ociVersion":"1.2.0+fandhe.rootfs-overlay","id":"a","status":"created","bundle":"/b","revision":0}"#.to_owned(), "state file is inconsistent"),
            (r#"{"ociVersion":"1.2.0+fandhe.rootfs-overlay","rootfsOverlay":{"lower":"l","upper":"u","work":"w"},"id":"a","status":"created","bundle":"/b","revision":0}"#.to_owned(), "state file is inconsistent"),
            (r#"{"ociVersion":"1.2.0+fandhe.rootfs-overlay","rootfsOverlay":{"lower":"/l","upper":"u","work":"u/w"},"id":"a","status":"created","bundle":"/b","revision":0}"#.to_owned(), "state file is inconsistent"),
            (r#"{"ociVersion":"1.2.0+fandhe.rootfs-overlay","rootfsOverlay":{"lower":"/l","upper":"u","work":"w","owner":{"token":"ABC","upper":{"dev":1,"ino":2},"work":{"dev":3,"ino":4}}},"id":"a","status":"created","bundle":"/b","revision":0}"#.to_owned(), "state file is inconsistent"),
            (r#"{"ociVersion":"1.2.0+fandhe.rootfs-overlay","rootfsOverlay":{"lower":"/l","upper":"u","work":"w","owner":{"token":"0123456789abcdef0123456789abcdef","upper":{"dev":1,"ino":2},"work":{"dev":1,"ino":2}}},"id":"a","status":"created","bundle":"/b","revision":0}"#.to_owned(), "state file is inconsistent"),
            (format!(r#"{{"ociVersion":"1.3.0",{ov},"id":"a","status":"created","bundle":"/b","revision":0}}"#), "state file has an unsupported ociVersion"),
        ];
        for (body, want) in cases {
            fs::write(&file, &body).unwrap();
            let err = store.get(&GetStateRequest::new(cid("a"))).unwrap_err();
            assert_eq!(
                (err.code().as_str(), err.message()),
                ("INTERNAL", want),
                "{body}"
            );
        }
    }

    /// REPAIR-5: プロセス内ミューテックスの待機も有限時間で打ち切る。
    #[test]
    fn oci5_process_lock_wait_times_out() {
        let t = TmpDir::new("mutex-timeout");
        let store = t.open();
        let _held = store.process_lock.lock().unwrap();
        let started = Instant::now();
        let r = store.get(&GetStateRequest::new(cid("a")));
        assert_eq!(code(r), "TIMEOUT");
        assert!(started.elapsed() < STATE_LOCK_TIMEOUT + Duration::from_secs(5));
    }

    /// REPAIR-5・CRI-5・OCI-6: ロックの取得が遅い（他が保持している）ときの `delete_until` は、
    /// 呼び出し元の絶対期限（既定の 5 秒より短い 300 ms）で `Timeout` になり、記録は残る。
    #[test]
    fn repair5_4239_delete_until_lock_wait_honors_caller_deadline() {
        let t = TmpDir::new("until-lock");
        let store = t.open();
        let rec = create(&store, "a");
        let req = DeleteStateRequest::new(cid("a"), rec.revision());
        let held = store.process_lock.lock().unwrap();
        let started = Instant::now();
        let deadline = started + Duration::from_millis(300);
        let e = store.delete_until(&req, deadline).unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(e.code(), ErrorCode::Timeout);
        assert_eq!(e.message(), "timed out waiting for the state lock");
        assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
        drop(held);
        assert_eq!(
            store
                .get(&GetStateRequest::new(cid("a")))
                .unwrap()
                .revision(),
            rec.revision()
        );
    }

    /// REPAIR-5・CRI-5・OCI-6: ロックを取れても（空いている）、記録を消す前に期限が過ぎて
    /// いれば記録を消さず `Timeout`。期限内なら消える。
    #[test]
    fn repair5_4239_delete_until_rechecks_deadline_after_lock() {
        let t = TmpDir::new("until-after-lock");
        let store = t.open();
        let rec = create(&store, "a");
        let req = DeleteStateRequest::new(cid("a"), rec.revision());
        let e = store.delete_until(&req, Instant::now()).unwrap_err();
        assert_eq!(e.code(), ErrorCode::Timeout);
        assert_eq!(
            e.message(),
            "deadline passed before the state record was removed; the record was kept"
        );
        assert!(t.path().join("a").join("state.json").is_file());
        assert_eq!(
            store
                .get(&GetStateRequest::new(cid("a")))
                .unwrap()
                .revision(),
            rec.revision()
        );
        store
            .delete_until(&req, Instant::now() + Duration::from_secs(30))
            .unwrap();
        assert!(!t.path().join("a").exists());
    }

    /// REPAIR-5: `get_until`・`update_until` はロック待ちを呼び出し元の期限（既定の 5 秒より短い 300 ms）で打ち切り、
    /// 記録を変えずに `Timeout`。ロックが空いていれば期限が過ぎていても読み書きする。
    #[test]
    fn repair5_5510_get_and_update_until_bound_the_lock_wait() {
        let t = TmpDir::new("get-update-until");
        let store = t.open();
        let rec = create(&store, "a");
        let get = GetStateRequest::new(cid("a"));
        let update = UpdateStateRequest::new(rec.status().clone(), rec.revision());
        let held = store.process_lock.lock().unwrap();
        for i in 0..2 {
            let started = Instant::now();
            let deadline = started + Duration::from_millis(300);
            let e = if i == 0 {
                store.get_until(&get, deadline).unwrap_err()
            } else {
                store.update_until(&update, deadline).unwrap_err()
            };
            let elapsed = started.elapsed();
            assert_eq!(e.message(), "timed out waiting for the state lock");
            assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
            assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
        }
        drop(held);
        assert_eq!(
            store.get_until(&get, Instant::now()).unwrap().revision(),
            rec.revision()
        );
        let updated = store.update_until(&update, Instant::now()).unwrap();
        assert_ne!(updated.revision(), rec.revision());
    }

    /// REPAIR-5: `list_until` はロック待ちを呼び出し元の期限（既定の 5 秒より短い 300 ms）で打ち切り、
    /// ロックを取れても期限が過ぎていれば一覧を返さず `Timeout`。期限内なら一覧を返す。
    #[test]
    fn repair5_5510_list_until_honors_caller_deadline() {
        let t = TmpDir::new("list-until");
        let store = t.open();
        create(&store, "a");
        let req = ListStateRequest::new(NonZeroU32::new(10).unwrap()).unwrap();
        let held = store.process_lock.lock().unwrap();
        let started = Instant::now();
        let e = store
            .list_until(&req, started + Duration::from_millis(300))
            .unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(e.message(), "timed out waiting for the state lock");
        assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
        drop(held);

        let e = store.list_until(&req, Instant::now()).unwrap_err();
        assert_eq!(e.code(), ErrorCode::Timeout);
        assert_eq!(
            e.message(),
            "deadline passed while listing the container states"
        );
        let page = store
            .list_until(&req, Instant::now() + Duration::from_secs(30))
            .unwrap();
        assert_eq!(page.records().len(), 1);
    }

    /// REPAIR-5・CRI-5・OCI-6: 入口の確認とロック取得の後、レコードの読み取り・照合が遅くて期限が
    /// 過ぎた場合も、破壊的な削除の直前の確認で記録を消さず `Timeout`（遅い読み取りの偽物は `before_commit`）。
    #[test]
    fn repair5_4239_delete_locked_rechecks_deadline_before_removing() {
        let t = TmpDir::new("until-before-commit");
        let store = t.open();
        let rec = create(&store, "a");
        let req = DeleteStateRequest::new(cid("a"), rec.revision());
        let _guard = store.lock().unwrap();
        let deadline = Instant::now() + Duration::from_millis(100);
        let e = store
            .delete_locked(&req, Some(deadline), || {
                std::thread::sleep(Duration::from_millis(300));
            })
            .unwrap_err();
        assert_eq!(e.code(), ErrorCode::Timeout);
        assert_eq!(
            e.message(),
            "deadline passed before the state record was removed; the record was kept"
        );
        assert!(t.path().join("a").join("state.json").is_file());
        // 期限内に終わる遅さなら消える。
        let far = Instant::now() + Duration::from_secs(30);
        store.delete_locked(&req, Some(far), || {}).unwrap();
        assert!(!t.path().join("a").exists());
    }

    /// REPAIR-5・OCI-6: 期限なしの `delete` と同じ検査（revision 不一致・不在）を `delete_until` も返す。
    #[test]
    fn oci6_4239_delete_until_keeps_delete_contract() {
        let t = TmpDir::new("until-contract");
        let store = t.open();
        let rec = create(&store, "a");
        let far = Instant::now() + Duration::from_secs(30);
        let stale = DeleteStateRequest::new(
            cid("a"),
            StateRevision::from_raw(rec.revision().value() + 100),
        );
        assert_eq!(code(store.delete_until(&stale, far)), "FAILED_PRECONDITION");
        let missing = DeleteStateRequest::new(cid("zz"), rec.revision());
        assert_eq!(code(store.delete_until(&missing, far)), "NOT_FOUND");
    }

    /// REPAIR-5・TASK-157.9: `@lock` を別の記述子（別プロセスの保持相当）が持つ間、書き込みは期限で
    /// `Timeout` になり、失敗した書き込みは痕跡を残さない。
    #[test]
    fn oci5_task157_9_file_lock_wait_times_out() {
        let t = TmpDir::new("filelock-timeout");
        let store = t.open();
        let rec = create(&store, "a");
        let holder = OpenOptions::new()
            .read(true)
            .write(true)
            .open(t.path().join(LOCK_FILE_NAME))
            .unwrap();
        holder.lock().unwrap();
        let started = Instant::now();
        let e = store
            .update(&UpdateStateRequest::new(
                ContainerStatus::creating(cid("a")),
                rec.revision(),
            ))
            .unwrap_err();
        assert_eq!(e.code().as_str(), "TIMEOUT");
        assert_eq!(e.message(), "timed out waiting for the state lock");
        let elapsed = started.elapsed();
        assert!(elapsed >= STATE_LOCK_TIMEOUT, "{elapsed:?}");
        assert!(elapsed < STATE_LOCK_TIMEOUT + Duration::from_secs(5));
        // 明示 unlock で解放する。close だけだと fork 子の fd 複製で解放が遅れ、直後の get が飢える。
        holder.unlock().unwrap();
        drop(holder);
        let got = store.get(&GetStateRequest::new(cid("a"))).unwrap();
        assert_eq!(got, rec);
    }

    #[test]
    fn oci5_lock_file_is_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let t = TmpDir::new("lockmode");
        let store = t.open();
        create(&store, "a");
        let mode = fs::metadata(t.path().join(LOCK_FILE_NAME))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// 親ディレクトリが group / other 書き込み可（sticky なし）なら拒否する。
    #[test]
    fn oci5_writable_ancestor_is_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let t = TmpDir::new("ancestor");
        let parent = t.path().join("parent");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o770)).unwrap();
        let root = parent.join("root");
        let r = FileStateStore::open(StateRoot::from_override(root).unwrap());
        assert_eq!(code(r), "PERMISSION_DENIED");
    }

    #[test]
    fn oci5_status_roundtrip() {
        let t = TmpDir::new("roundtrip");
        let store = t.open();
        let cases = [
            ContainerStatus::creating(cid("s1")),
            ContainerStatus::created(cid("s2"), NonZeroU32::new(7)),
            ContainerStatus::running(cid("s3"), NonZeroU32::new(8)),
            ContainerStatus::stopped(cid("s4"), Some(-9)),
            ContainerStatus::stopped(cid("s5"), None),
            ContainerStatus::stopped_with_reason(
                cid("s6"),
                Some(137),
                TerminationReason::OomKilled,
            ),
        ];
        for status in cases {
            let req = CreateStateRequest::new(status.clone(), bundle()).unwrap();
            store.create(&req).unwrap();
            let got = store
                .get(&GetStateRequest::new(status.id().clone()))
                .unwrap();
            assert_eq!(got.status(), &status);
        }
    }

    /// CRI-2・CORE-4: 終了理由のキーが無い既存ファイルは `None`、`stopped` 以外での出現・未知の値は破損。
    #[test]
    fn cri2_termination_reason_key_is_backward_compatible_and_strict() {
        let t = TmpDir::new("termreason");
        let store = t.open();
        let write = |id: &str, status: &str, extra: &str| {
            create(&store, id);
            let body = format!(
                r#"{{"ociVersion":"1.2.0","id":"{id}","status":"{status}","bundle":"/b","revision":10{extra}}}"#
            );
            fs::write(t.path().join(id).join("state.json"), body).unwrap();
        };
        write("a", "stopped", r#","exitCode":137"#);
        let got = store.get(&GetStateRequest::new(cid("a"))).unwrap();
        assert_eq!(got.status().termination_reason(), None);
        write(
            "b",
            "stopped",
            r#","exitCode":0,"terminationReason":"oomKilled""#,
        );
        let got = store.get(&GetStateRequest::new(cid("b"))).unwrap();
        assert_eq!(
            got.status().termination_reason(),
            Some(TerminationReason::OomKilled)
        );
        write("c", "running", r#","terminationReason":"oomKilled""#);
        assert_eq!(
            store
                .get(&GetStateRequest::new(cid("c")))
                .unwrap_err()
                .code()
                .as_str(),
            "INTERNAL"
        );
        write("d", "stopped", r#","terminationReason":"unknown""#);
        assert_eq!(
            store
                .get(&GetStateRequest::new(cid("d")))
                .unwrap_err()
                .code()
                .as_str(),
            "INTERNAL"
        );
    }

    /// OCI-5・CRI-5: 終了検知時刻は往復で具体値が残り、キー無しは `None`、
    /// `stopped` 以外での出現・0 以下・型違いは破損。
    #[test]
    fn oci5_3682_exited_at_nanos_roundtrip_and_strict() {
        let t = TmpDir::new("exitedat");
        let store = t.open();
        let at = ExitTime::from_unix_nanos(1_700_000_000_000_000_005);
        let st = ContainerStatus::stopped_at(cid("rt"), Some(7), at);
        store
            .create(&CreateStateRequest::new(st.clone(), bundle()).unwrap())
            .unwrap();
        let got = store.get(&GetStateRequest::new(cid("rt"))).unwrap();
        assert_eq!(got.status(), &st);
        assert_eq!(got.status().exited_at(), at);
        let raw = fs::read_to_string(t.path().join("rt").join("state.json")).unwrap();
        assert!(
            raw.contains(r#""exitedAtNanos":1700000000000000005"#),
            "{raw}"
        );
        let write = |id: &str, status: &str, extra: &str| {
            create(&store, id);
            let body = format!(
                r#"{{"ociVersion":"1.2.0","id":"{id}","status":"{status}","bundle":"/b","revision":10{extra}}}"#
            );
            fs::write(t.path().join(id).join("state.json"), body).unwrap();
        };
        write("old", "stopped", r#","exitCode":137"#);
        let got = store.get(&GetStateRequest::new(cid("old"))).unwrap();
        assert_eq!(got.status().exited_at(), None);
        let internal = |id: &str| {
            store
                .get(&GetStateRequest::new(cid(id)))
                .unwrap_err()
                .code()
                .as_str()
        };
        write("run", "running", r#","exitedAtNanos":5"#);
        assert_eq!(internal("run"), "INTERNAL");
        write("zero", "stopped", r#","exitedAtNanos":0"#);
        assert_eq!(internal("zero"), "INTERNAL");
        write("neg", "stopped", r#","exitedAtNanos":-3"#);
        assert_eq!(internal("neg"), "INTERNAL");
        write("str", "stopped", r#","exitedAtNanos":"5""#);
        assert_eq!(internal("str"), "INTERNAL");
    }

    /// OCI-5: symlink・0700 以外の既存ルートを拒否し、新規ルートは 0700 で作る。
    #[test]
    fn oci5_open_rejects_unsafe_root_and_creates_0700() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let t = TmpDir::new("perm");
        let real = t.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = t.path().join("link");
        symlink(&real, &link).unwrap();
        assert_eq!(
            code(FileStateStore::open(
                StateRoot::from_override(link).unwrap()
            )),
            "PERMISSION_DENIED"
        );
        // 書き込みビットに加え、読み取り・実行ビットだけ（ID の列挙が可能）でも拒否する。
        for mode in [0o770, 0o755, 0o750, 0o701] {
            fs::set_permissions(&real, fs::Permissions::from_mode(mode)).unwrap();
            let e =
                FileStateStore::open(StateRoot::from_override(real.clone()).unwrap()).unwrap_err();
            assert_eq!(e.code().as_str(), "PERMISSION_DENIED", "mode {mode:o}");
            assert_eq!(
                e.message(),
                "state root must not be accessible by group or others"
            );
        }
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        FileStateStore::open(StateRoot::from_override(real).unwrap()).unwrap();
        // 末尾に区切り文字を付けても symlink を辿らずに拒否する（`lstat("link/")` はリンク先を返す）。
        let mut trailing = t.path().join("link").into_os_string();
        trailing.push("/");
        let e = FileStateStore::open(StateRoot::from_override(PathBuf::from(trailing)).unwrap())
            .unwrap_err();
        assert_eq!(e.code().as_str(), "PERMISSION_DENIED");
        assert_eq!(
            e.message(),
            "state root must be a directory and not a symlink"
        );
        let fresh = t.path().join("fresh");
        FileStateStore::open(StateRoot::from_override(fresh.clone()).unwrap()).unwrap();
        assert_eq!(
            fs::metadata(&fresh).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let orphan = t.path().join("no-parent").join("root");
        assert_eq!(
            code(FileStateStore::open(
                StateRoot::from_override(orphan).unwrap()
            )),
            "NOT_FOUND"
        );
    }

    #[test]
    fn oci5_concurrent_create_and_update() {
        let t = TmpDir::new("conc");
        let store = Arc::new(t.open());
        let results: Vec<_> = (0..2)
            .map(|_| {
                let s = Arc::clone(&store);
                std::thread::spawn(move || {
                    let req =
                        CreateStateRequest::new(ContainerStatus::created(cid("a"), None), bundle())
                            .unwrap();
                    s.create(&req).map_err(|e| e.code().as_str())
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert!(results.contains(&Err("ALREADY_EXISTS")));

        for id in ["u0", "u1", "u2", "u3"] {
            create(&store, id);
        }
        let revs: Vec<u64> = ["u0", "u1", "u2", "u3"]
            .into_iter()
            .map(|id| {
                let s = Arc::clone(&store);
                std::thread::spawn(move || {
                    let cur = s.get(&GetStateRequest::new(cid(id))).unwrap();
                    let up = UpdateStateRequest::new(
                        ContainerStatus::running(cid(id), None),
                        cur.revision(),
                    );
                    s.update(&up).unwrap().revision().value()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        let mut sorted = revs.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), 4);
    }
}

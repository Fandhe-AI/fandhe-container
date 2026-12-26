//! `mounts[]` の bind mount の指定を検証済みの型へ変換する（TASK-29 追補・CORE-2・OCI-4・CORE-5・SEC-1）。
//!
//! 受け入れの可否を純粋関数 [`BindMountSet::from_mounts`] と検証済みの型 [`BindMountSpec`] に固定し、適用側は本型だけを入力にする。
//! `cfg` を付けず 3 OS でビルドし、syscall・FS へ触れない（CLI-1）。パスは `Path` に依存せず `/` で自前分割する。
//!
//! - 種類: bind のみ（`type == "bind"`、または options に `bind` / `rbind`）。それ以外は `UNIMPLEMENTED`。読み飛ばす（位置は元のまま）のは
//!   bind でない `sysfs`（`SysfsMountSpec` が受ける）と、start が許可表で受けた暗黙項目（`from_mounts_accepting`）だけ
//! - 受けるオプション: `bind`・`rbind`・`ro`・`rw`・`nosuid`・`nodev`・`noexec`・`exec`・`private`・`rprivate`・`rslave`（CRI-2）。
//!   拒否は `suid`・`dev`（制限を外す側）、`shared`・`rshared`・`slave`・`unbindable`・`runbindable`（`docs/design/mount-propagation.md`）、
//!   上記以外すべて（fail-closed）。`rslave` はホストの peer group から受けるだけの slave で、ホストへは伝播しない（#2669）。
//!   `private`・`rprivate` との併記は `ConflictingPropagation`
//! - 常に付ける: `nosuid`・`nodev`（外せない。REPAIR-2）。伝播は private、`rslave` 指定時だけ [`BindPropagation::HostSlave`]。
//!   `noexec` は指定時のみ、再帰は `rbind` 指定時のみ
//! - マウント元: 字句検証（絶対・`..`/`.`/空要素/NUL/`\` なし・`/` 不可）。rootfs・bundle は [`BindMountSet::check_against_host_paths`]、
//!   状態ルートは [`BindMountSet::check_against_protected_trees`]
//! - 暗黙の供給済み項目は start が許可表で受けたものだけ `from_mounts_accepting` で読み飛ばす（#2347 の A-2）
//! - マウント先: `/proc`・`/sys`・`/dev` 配下を拒否。例外は `/dev/termination-log`（ファイル）と `/dev/shm`（ディレクトリ）の完全一致だけ
//!   （[`dev_bind_allowlist_kind`]。#4888）。先行 bind との同一・入れ子も拒否する。tmpfs・注入・保護パスとの重なりは各 `check_against_*`
//! - 決定（#2063。SEC-1・OCI-4。具体値の試験で固定する。REPAIR-3・REPAIR-12）: (a) `bind` と `rbind` の併記は拒否
//!   (b) マウント元の `.` 要素と `\` は拒否 (c) bind 同士の宛先の同一・入れ子は拒否
//!   (d) 状態ルートは同一・祖先・子孫、rootfs・bundle は同一・祖先だけ拒否（子孫は受ける）
//!   - (a) は `parse_options` の `ConflictingBindKind`、(b) は `validate_source` の `InvalidSource`、
//!     (c) は `from_mounts` の `DuplicateDestination` / `NestedDestination`
//!   - (d) の状態ルート側: [`BindMountSet::check_against_protected_trees`]・[`BindMountSet::check_resolved_sources_against_protected_trees`]
//!     （`canonicalize` 後の照合）・`start` の mountinfo と inode の鎖による実体照合・適用の段の `ProtectedFsRoot::new`。
//!     rootfs・bundle 側: [`BindMountSet::check_against_host_paths`]・`start` の `source_contains`・適用の段の `ProtectedFsRoot::contained`
//! - runtime-spec v1.2.1 `config.md`（Mounts 節と Linux mount options 表）との差: `source` は絶対のみ（仕様は bundle 相対も可）。
//!   `nosuid`・`nodev` は常に付与（仕様は指定時のみ）。`suid`・`dev`・`defaults`・再帰版 `rro` 等・`idmap` は拒否（仕様は受ける）。
//!   伝播系は `rslave` だけ受ける（ホスト側が shared / slave の元に限る）。宛先 `/proc`・`/sys`・`/dev` 配下と bind 同士の入れ子は拒否
//!   （仕様は制限なしで、Linux は列挙順に適用）。bind でない種類は `UNIMPLEMENTED`
//!
//! 字句検証のみで、検証から適用までの TOCTOU は防がない（REPAIR-3）。symlink を含む実体の照合・fd 起点 `O_NOFOLLOW` の走査・
//! 種別と存在の確認・宛先ディレクトリの作成・利用者権限での到達性・rootfs 自身とその祖先の実体照合（`dev`/`ino`）・
//! 疑似 FS 上の元の拒否（`f_type`）は、適用の段 `crate::exec::mount_binds`（Linux 限定のため intra-doc リンクは張らない）が担う。
//! `MountDestination::resolve_in` の文字列結合で直接 mount してはならない。
//! - 状態ルート: `start` が字句比較・`canonicalize` 比較・mountinfo によるファイルシステム内の実体照合（別の bind mount による別名）で検査し、
//!   固定した inode の鎖（`with_inode_chain`）で適用の段が毎回再検証する（詳細は `ProtectedFsRoot`）。bundle は適用の段の rootfs の鎖（inode）と
//!   mountinfo（`ProtectedFsRoot::contained`）で照合する
//! - 結線: `run_pre_pivot` への組み込みと `start`・本番 launcher への結線は済み。検証は `start`、tmpfs との重なりは launcher、
//!   監査は `ProcessLauncher::rejection_audit_sink` 経由。`ro` と Landlock の衝突は、launcher が `spec.bind_mounts()` を Landlock の
//!   ルール生成へ渡し、検証済みの `ro` の bind だけ書き込み可能な root の下でも受けることで解消済み
//! - 残余（REPAIR-3）: FUSE 系の別 superblock 経由の同一データ、入れ子の overlay の再帰的な照合（拒否で代える）、fstype が `overlay` の
//!   完全一致でない積層 FS（`fuse.fuse-overlayfs` 等。保護対象の下にあると層を解決できず逆方向の照合が効かない。#2536）。
//!   詳細は `crate::exec::mount_binds` のモジュール doc

use std::fmt;
use std::path::Path;

use super::config::{CONFIG_MAX_MOUNTS, CONFIG_MAX_PATH_BYTES, OciMount};
use super::implicit_mounts::AcceptedImplicitMounts;
use super::mount_destination::MountDestination;
use super::sysfs_mount::OciMountKind;
use crate::audit_log::{AuditSink, AuditedRejection, record_mount_rejection};
use crate::injected_files::{InjectedFileSet, overlaps};
use crate::path_masks::ProtectedPath;
use crate::tmpfs::TmpfsMountSet;
use crate::traits::{ContainerId, ErrorCode};

/// 暗黙・固定のマウントがある、bind を置けないコンテナ内の最上位（`/dev` 系は `crate::dev_mounts` の暗黙分と
/// `crate::path_masks` の固定集合をすべて覆う）。例外は [`dev_bind_allowlist_kind`] の 2 宛先だけ。
const RESERVED_DESTINATIONS: [&str; 3] = ["/proc", "/sys", "/dev"];

/// 予約先（`/dev` 配下）のうち bind を許可リストで受ける宛先が要求する、マウント元の種別（CRI-2・OCI-4・SEC-1・CORE-5）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DevBindSourceKind {
    /// 通常ファイル（`/dev/termination-log`）。
    RegularFile,
    /// ディレクトリ（`/dev/shm`）。
    Directory,
}

/// 予約先の配下でも bind を受ける宛先の許可リスト（kubelet が送る 2 つだけ。#4888）。
///
/// `normalized_destination` は正規化済み（[`MountDestination::as_str`] 形式）の宛先で、完全一致だけを通す
/// （`/dev/shm/x`・`/dev/termination-log/x`・`/dev/shmx`・`/dev/console`・`/dev/pts`・`/dev/null` 等は `None`）。
/// 戻り値は要求するマウント元の種別で、適用の段（`exec::mount_binds`）が元の種別と照合し、違えば何も作らず拒否する。
/// `/dev/shm` は暗黙の tmpfs を載せない代わりに受ける（containerd v2.4.2 と同じ。launcher が実効集合を決める）。
/// pod の共有 `/dev/shm` との併用は launcher が `OverlapsTmpfs` で拒否する。
/// CRI の `check_mount_set`（cri crate）も本関数を呼び、手書き bundle（CLI・stack）と同じ 2 宛先だけを通す。
/// 宛先を足すときは、CDI のノードが bind に覆われないよう `exec::devices` の予約名にも足す。
pub fn dev_bind_allowlist_kind(normalized_destination: &str) -> Option<DevBindSourceKind> {
    match normalized_destination {
        "/dev/termination-log" => Some(DevBindSourceKind::RegularFile),
        "/dev/shm" => Some(DevBindSourceKind::Directory),
        _ => None,
    }
}

/// 正規化済みの宛先が、bind を置けない予約先（`/proc`・`/sys`・`/dev` とその配下。許可リストの 2 宛先を除く）か。
///
/// `from_mounts` と cri の `check_mount_set` が同じ判定を使うための公開関数（OCI-4・SEC-1）。
pub fn is_reserved_bind_destination(normalized_destination: &str) -> bool {
    dev_bind_allowlist_kind(normalized_destination).is_none()
        && RESERVED_DESTINATIONS
            .iter()
            .any(|r| overlaps(normalized_destination, r) && normalized_destination.len() >= r.len())
}

/// 検証済みの bind mount 1 件（フィールドは非公開。REPAIR-2）。
///
/// `nosuid` / `nodev` は常に付与され外せない。伝播は [`Self::propagation`] に従い、既定は private、
/// `rslave` 指定時だけホストからの slave。`ro`/`rw`・`noexec`/`exec` は後の指定が勝ち、`landlock::rules::mount_rights` と同じ読み
/// （`landlock/rules.rs` の照合試験が突き合わせる。解釈を変えるときは両方を更新する）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindMountSpec {
    index: usize,
    destination: MountDestination,
    source: String,
    read_only: bool,
    noexec: bool,
    recursive: bool,
    propagation: BindPropagation,
}

/// bind mount の伝播（検証済み。値は 2 通りで、`shared` 系を表現できない。REPAIR-2・SEC-1）。
///
/// `exec::MountIsolation::establish_with` が `HostSlave` の元を `/` の再帰 private 化の前に複製し、
/// `mount_binds` がその複製を載せる。コンテナからホストへ伝播する向きは表現できない（OCI-4・CRI-2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BindPropagation {
    /// 伝播させず、受けない（既定。`private`・`rprivate`・指定なし）。
    Private,
    /// ホストの peer group から受けるだけの slave（`rslave`）。ホスト側の元が shared か slave であることが前提で、
    /// 満たさなければ適用の段が起動を拒否する。
    HostSlave,
}

impl BindMountSpec {
    /// `mounts[]` 内の位置（監査・エラーの対応づけ用）。
    pub fn index(&self) -> usize {
        self.index
    }

    /// 正規化済みのコンテナ内マウント先。
    pub fn destination(&self) -> &MountDestination {
        &self.destination
    }

    /// 字句検証済みのホスト絶対パス（`/a/b` 形式）。
    pub fn source(&self) -> &str {
        &self.source
    }

    /// [`Self::source`] を `Path` として返す。
    pub fn source_path(&self) -> &Path {
        Path::new(&self.source)
    }

    /// 読み取り専用で付けるか。
    pub fn read_only(&self) -> bool {
        self.read_only
    }

    /// `nosuid` を付ける（常に真。外せない）。
    pub fn nosuid(&self) -> bool {
        true
    }

    /// `nodev` を付ける（常に真。外せない）。
    pub fn nodev(&self) -> bool {
        true
    }

    /// `noexec` を付けるか（指定時のみ）。
    pub fn noexec(&self) -> bool {
        self.noexec
    }

    /// 再帰 bind（`rbind`）か。属性を再帰で付けるのは適用側。
    pub fn recursive(&self) -> bool {
        self.recursive
    }

    /// 伝播（既定は private。`rslave` 指定時だけ `HostSlave`）。
    pub fn propagation(&self) -> BindPropagation {
        self.propagation
    }
}

/// bind mount 変換・検証の失敗分類。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BindMountErrorKind {
    /// bind ではない種類（`UNIMPLEMENTED`）。
    NotBind,
    /// 件数が上限超過（位置なし）。
    TooMany {
        /// 指定された件数。
        count: usize,
        /// 上限。
        max: usize,
    },
    /// `source` が無い。
    MissingSource,
    /// `source` が字句規則に反する。
    InvalidSource,
    /// `source` が rootfs・bundle・状態ルートと同一または祖先。
    ForbiddenSource,
    /// `suid` / `dev`（制限を外す指定）。
    RestrictionLifting,
    /// 伝播系（`shared` / `rshared` / `slave` / `unbindable` 等。`rslave` は受ける）。
    Propagation,
    /// `rslave` と `private` / `rprivate` の併記（#2063 の (a) と同じ扱い）。
    ConflictingPropagation,
    /// 許可集合外のオプション。
    UnsupportedOption,
    /// `bind` と `rbind` の併記（#2063 の (a)）。
    ConflictingBindKind,
    /// `/proc`・`/sys`・`/dev` とその配下への bind。
    ReservedDestination,
    /// 先行の bind と同一の宛先。
    DuplicateDestination {
        /// 重複先の位置。
        other: usize,
    },
    /// 先行の bind と親子の宛先（#2063 の (c)）。
    NestedDestination {
        /// 親子関係の相手の位置。
        other: usize,
    },
    /// tmpfs のマウント先と重なる。
    OverlapsTmpfs,
    /// 注入ファイルの親ディレクトリ・宛先と重なる。
    OverlapsInjected,
    /// `readonlyPaths` / `maskedPaths` と重なる。
    OverlapsProtectedPath,
    /// 管理ルートから載せる `/etc/hosts`・`/etc/resolv.conf` と重なる(NET-12)。
    OverlapsEtcFile,
}

/// bind mount 変換・検証のエラー（ERR-1）。メッセージは位置と固定英文のみで、パス・オプション値を含めない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindMountError {
    index: Option<usize>,
    kind: BindMountErrorKind,
}

impl BindMountError {
    fn at(index: usize, kind: BindMountErrorKind) -> Self {
        Self {
            index: Some(index),
            kind,
        }
    }

    /// 構造化エラーコード。`NotBind` は `Unimplemented`、他は `InvalidArgument`。
    pub fn code(&self) -> ErrorCode {
        match self.kind {
            BindMountErrorKind::NotBind => ErrorCode::Unimplemented,
            _ => ErrorCode::InvalidArgument,
        }
    }

    /// 対象の `mounts[]` 内の位置（件数超過など集合全体の失敗は `None`）。
    pub fn index(&self) -> Option<usize> {
        self.index
    }

    /// 分類。
    pub fn kind(&self) -> &BindMountErrorKind {
        &self.kind
    }

    /// 位置と固定英文のみのメッセージ（入力値を含めない）。
    pub fn message(&self) -> String {
        let text = match &self.kind {
            BindMountErrorKind::NotBind => "mount type is not supported (only bind mounts)",
            BindMountErrorKind::TooMany { count, max } => {
                return format!("too many mounts: {count} exceeds limit {max}");
            }
            BindMountErrorKind::MissingSource => "bind mount has no source",
            BindMountErrorKind::InvalidSource => "bind mount source is not a valid absolute path",
            BindMountErrorKind::ForbiddenSource => "bind mount source is a forbidden host path",
            BindMountErrorKind::RestrictionLifting => "mount option lifts a mandatory restriction",
            BindMountErrorKind::Propagation => "mount propagation options are not supported",
            BindMountErrorKind::ConflictingPropagation => "conflicting mount propagation options",
            BindMountErrorKind::UnsupportedOption => "unsupported mount option",
            BindMountErrorKind::ConflictingBindKind => "both bind and rbind are specified",
            BindMountErrorKind::ReservedDestination => {
                "bind mount destination is reserved (/proc, /sys or /dev)"
            }
            BindMountErrorKind::DuplicateDestination { .. } => "duplicate bind mount destination",
            BindMountErrorKind::NestedDestination { .. } => "nested bind mount destinations",
            BindMountErrorKind::OverlapsTmpfs => "bind mount destination overlaps a tmpfs mount",
            BindMountErrorKind::OverlapsInjected => {
                "bind mount destination overlaps an injected file"
            }
            BindMountErrorKind::OverlapsProtectedPath => {
                "bind mount destination overlaps a readonly or masked path"
            }
            BindMountErrorKind::OverlapsEtcFile => {
                "bind mount destination overlaps /etc/hosts or /etc/resolv.conf"
            }
        };
        match self.index {
            Some(i) => format!("mounts[{i}]: {text}"),
            None => text.to_owned(),
        }
    }
}

impl fmt::Display for BindMountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for BindMountError {}

/// 検証済みの bind mount 集合（`mounts[]` の指定順）。生成口は [`Self::from_mounts`] のみ。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BindMountSet {
    mounts: Vec<BindMountSpec>,
    /// start の段が検査した保護対象（状態ストアのルート）のファイルシステム内の実体。適用の段が毎回照合する（SEC-1）。
    protected: Vec<ProtectedFsRoot>,
    /// start が許可表で受けた暗黙の供給済み項目の位置。Landlock の規則生成がこの位置の項目にルールを作らない。
    implicit: AcceptedImplicitMounts,
}

/// 保護対象のファイルシステム内の実体（mountinfo の `major:minor` と FS 内パス。bind mount の別名は同じ値になる）。
///
/// 適用の段が固定した元に対して状態ルートとの重なりを毎回再検証する（SEC-1）。
/// - 元のマウントは fd の `mnt_id` で特定し、`rbind` のときだけ配下のマウントを照合する。
/// - 保護対象と同じ FS 上のリンク数 2 以上の通常ファイルを元にする bind は拒否する。
/// - 状態ルートの `(dev, path)` と子マウントは毎回作り直して照合し、overlayfs の層は付け替えた木の super_options から照合する。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProtectedFsRoot {
    dev: String,
    path: String,
    /// 状態ルート配下に、状態ルートの外にも名前（ハードリンク）を持ち得る通常ファイルがあった。
    /// 真なら同じ FS 上のディレクトリ元は、配下に状態ファイルの別名を含み得るため拒否する（SEC-1）。
    has_hard_linked_files: bool,
    /// 設定されていれば、適用の段が起動のたびにこの状態ルート（ホストの正規化済みパス）配下を走査し直して
    /// `has_hard_linked_files` を更新する（start 後に追加されたハードリンクを restart でも検出する。SEC-1）。
    scan_root: Option<String>,
    /// 走査で降りないホストのパス（別のファイルシステムのマウントポイント）。そのマウントは別の `ProtectedFsRoot` が
    /// 自分のマウントポイントを `scan_root` にして走査する。これにより、他の FS 上のリンクでこの FS を拒否しない（SEC-1）。
    scan_prune: Vec<String>,
    /// 真なら状態ルートではなく rootfs・bundle の実体。ハードリンクの検査は行わず、元（と rbind で公開される子孫マウント）が
    /// この実体と同一・祖先のときだけ拒否する（配下の別の実体を元にすることは許す。SEC-1）。
    containment_only: bool,
    /// 状態ルート自身を先頭に `/` を末尾にした `(st_dev, st_ino)` の鎖（start の段が fd で固定した実体。SEC-1）。
    /// 空なら固定していない。適用の段が元との同一・祖先・子孫を、mountinfo の文字列に依らず inode で照合する。
    inode_chain: Vec<(u64, u64)>,
    /// `inode_chain` を固定したときのホスト側パス（正規化済み）。適用の段が毎回これを `/` から辿り直し、固定した実体と
    /// 一致するかを確かめる。start の後に状態ルートが移動・改名されたら一致せず fail-closed になる（SEC-1）。
    chain_path: Option<String>,
}

impl ProtectedFsRoot {
    pub(crate) fn new(dev: String, path: String, has_hard_linked_files: bool) -> Self {
        Self {
            dev,
            path,
            has_hard_linked_files,
            scan_root: None,
            scan_prune: Vec::new(),
            containment_only: false,
            inode_chain: Vec::new(),
            chain_path: None,
        }
    }

    /// start の段が固定した状態ルートの inode の鎖（先頭が自身、末尾が `/`）を持たせる（SEC-1）。
    /// `host_path` は鎖を固定したホスト側のパスで、適用の段の辿り直しに使う。
    pub(crate) fn with_inode_chain(mut self, host_path: String, chain: Vec<(u64, u64)>) -> Self {
        self.chain_path = Some(host_path);
        self.inode_chain = chain;
        self
    }

    /// 鎖を固定したホスト側のパス（適用の段が辿り直す。Linux 限定の `exec::mount_binds` だけが読む）。
    #[cfg(target_os = "linux")]
    pub(crate) fn chain_path(&self) -> Option<&str> {
        self.chain_path.as_deref()
    }

    /// 適用の段（Linux 限定の `exec::mount_binds`）だけが読む。空なら固定されていない。
    #[cfg(target_os = "linux")]
    pub(crate) fn inode_chain(&self) -> &[(u64, u64)] {
        &self.inode_chain
    }

    /// rootfs・bundle の実体を保護対象にする（同一・祖先の元だけを拒否する）。
    pub(crate) fn contained(dev: String, path: String) -> Self {
        Self {
            containment_only: true,
            ..Self::new(dev, path, false)
        }
    }

    /// 適用の段（Linux 限定の `exec::mount_binds`）だけが読む。
    #[cfg(target_os = "linux")]
    pub(crate) fn is_containment_only(&self) -> bool {
        self.containment_only
    }

    /// 適用のたびに `root` 配下のハードリンクを走査し直すようにする（`new` の固定値より優先）。
    /// `prune` のパス（走査根の配下の他 FS のマウントポイント）へは降りない。
    pub(crate) fn with_scan_root(mut self, root: String, prune: Vec<String>) -> Self {
        self.scan_root = Some(root);
        self.scan_prune = prune;
        self
    }

    /// 適用の段（Linux 限定の `exec::mount_binds`）だけが読む。
    #[cfg(target_os = "linux")]
    ///
    /// `scan_root` があれば呼び出しのたびに走査し直す。走査できない・項目数が多すぎる場合は「持つ」とみなす（fail-closed）。
    /// `own_rootfs`・`rescan_until` は [`state_tree_has_outside_links`] へそのまま渡す。
    pub(crate) fn has_hard_linked_files(
        &self,
        own_rootfs: Option<OwnRootfs<'_>>,
        rescan_until: std::time::Instant,
    ) -> bool {
        match &self.scan_root {
            Some(root) => state_tree_has_outside_links(
                std::path::Path::new(root),
                &self.scan_prune,
                own_rootfs,
                STATE_SCAN_MAX_ENTRIES,
                rescan_until,
                &mut |_, _| {},
            )
            .unwrap_or(true),
            None => self.has_hard_linked_files,
        }
    }

    /// 適用の段（Linux 限定の `exec::mount_binds`）だけが読む。
    #[cfg(target_os = "linux")]
    pub(crate) fn dev(&self) -> &str {
        &self.dev
    }

    /// 適用の段（Linux 限定の `exec::mount_binds`）だけが読む。
    #[cfg(target_os = "linux")]
    pub(crate) fn path(&self) -> &str {
        &self.path
    }
}

/// 状態ルート配下の走査で見る項目数の上限（全 bundle の合算。超過は `None`）。
///
/// 走査は `mount_binds` の 1 回につき保護対象ごとに最大 3 回で（[`STATE_RESCAN_WINDOW`]）、起動の期限
/// （`StartTimeouts::DEFAULT_LAUNCH`）の中に収める必要があるため、rootfs 側の上限（`check_no_external_hardlinks`）より
/// 小さくする。
#[cfg(target_os = "linux")]
const STATE_SCAN_MAX_ENTRIES: usize = 1_000_000;

/// 状態ルート配下の走査で降りる深さの上限（超過は `None`）。1 段ごとに fd を 2 つ使う。
#[cfg(target_os = "linux")]
const STATE_SCAN_MAX_DEPTH: usize = 256;

/// 疑わしいファイルが残ったときに走査をやり直す回数の上限（#5952）。
///
/// 回数を増やすほど、名前を移して 1 回でも見えなくする競合を試せる回数も増える。
#[cfg(target_os = "linux")]
const STATE_SCAN_MAX_RESCANS: usize = 2;

/// やり直しを始めてよい期間（`mount_binds` の 1 回の始まりから。保護対象の全部で 1 つ。#5952）。
///
/// 始めた走査は切らないので、最後のやり直しの分を足しても起動の期限（`StartTimeouts::DEFAULT_LAUNCH`）に余る長さにする。
#[cfg(target_os = "linux")]
pub(crate) const STATE_RESCAN_WINDOW: std::time::Duration = std::time::Duration::from_secs(2);

/// 起動中のコンテナ自身の rootfs（固定した fd から取ったホスト側パスと `(st_dev, st_ino)`）。
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
pub(crate) struct OwnRootfs<'a> {
    pub(crate) path: &'a std::path::Path,
    pub(crate) id: (u64, u64),
}

/// ファイル・ディレクトリの実体（`(st_dev, st_ino)`）。
#[cfg(target_os = "linux")]
type FileId = (u64, u64);

/// 走査で見つけた、リンク数 2 以上の通常ファイルの名前の数え上げ（SEC-1）。
#[cfg(target_os = "linux")]
#[derive(Default)]
struct LinkNames {
    /// 実体ごとの（`st_nlink`・見つけた名前の数）。
    files: std::collections::HashMap<FileId, (u64, u64)>,
    /// 数えた名前（親ディレクトリの実体・名前）のハッシュ。衝突は数え足りない側（拒否）に倒れる。
    names: std::collections::HashSet<u64>,
    hasher: std::hash::RandomState,
    /// 名前の数によらず、この回では決められない実体。
    unsettled: std::collections::HashSet<FileId>,
}

#[cfg(target_os = "linux")]
impl LinkNames {
    /// 名前を 1 つ数える。同じ名前は 2 回数えない。リンク数が前に見た値と違えば決められない（走査の最中に変わった）。
    fn add(&mut self, id: FileId, nlink: u64, dir: FileId, name: &std::ffi::OsStr) {
        use std::hash::BuildHasher as _;
        let slot = self.files.entry(id).or_insert((nlink, 0));
        if slot.0 != nlink {
            self.unsettled.insert(id);
        }
        slot.1 += u64::from(self.names.insert(self.hasher.hash_one((dir, name))));
    }

    /// 疑わしい実体（見つけた名前の数がリンク数と一致しないか、この回では決められない）。
    fn into_suspects(self) -> std::collections::HashSet<FileId> {
        let missing = self.files.into_iter().filter(|(_, (n, found))| n != found);
        let mut suspects = self.unsettled;
        suspects.extend(missing.map(|(id, _)| id));
        suspects
    }
}

/// 走査の途中の、ほかのプロセスの書き込みが割り込める所（試験が差し込む関数へ渡す）。
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ScanStep {
    /// 一覧で名前を得た後、stat の前。
    Listed,
    /// stat で名前が無かった後、確かめ直す前。
    Vanished,
    /// ディレクトリと分かった後、開く前。
    OpenDir,
}

/// 状態ルート配下の通常ファイルが、走査で見つからない名前（ハードリンクの別名）を持つかを調べる（SEC-1）。
///
/// - 判定: 実体ごとに見つけた名前の数が `st_nlink` と一致しなければ疑わしい。見つけた名前は保護対象の配下に
///   あり、元がそこと重ならないことは呼び出し側が別に照合する
/// - やり直し（#5952）: 動いているコンテナの普通の書き込みでも一時的に疑わしく見えるので、走査し直して、どの回でも
///   疑わしかった実体だけを残す。残れば `Some(true)`。外に別名がある状態ファイルは毎回疑わしいので必ず残る。
///   `rescan_until` を過ぎたらやり直さない（1 回目は切らない）
/// - `None`（呼び出し側は「持つ」とみなす）: 読めない・件数か深さの上限を超えた・回の間で走査根が替わった
/// - 残余: `docs/api/bind-mounts.md`「制約と未対応」
#[cfg(target_os = "linux")]
fn state_tree_has_outside_links(
    root: &std::path::Path,
    prune: &[String],
    own_rootfs: Option<OwnRootfs<'_>>,
    max_entries: usize,
    rescan_until: std::time::Instant,
    hook: &mut dyn FnMut(ScanStep, &std::ffi::OsStr),
) -> Option<bool> {
    let (root_id, mut suspects) = scan_link_suspects(root, prune, own_rootfs, max_entries, hook)?;
    for _ in 0..STATE_SCAN_MAX_RESCANS {
        if suspects.is_empty() || std::time::Instant::now() >= rescan_until {
            break;
        }
        let (id, again) = scan_link_suspects(root, prune, own_rootfs, max_entries, hook)?;
        if id != root_id {
            return None;
        }
        suspects.retain(|suspect| again.contains(suspect));
    }
    Some(!suspects.is_empty())
}

/// [`state_tree_has_outside_links`] の 1 回分。走査根の実体と、疑わしい実体の集合を返す。
///
/// - 降りない場所: `prune`（別 FS のマウント）と、パスと実体の両方が一致した `own_rootfs`（`proc` などは読めない。STACK-8）
/// - 走査の最中に消えた名前は数えずに続ける。消えたと見なすのは、固定した親の fd からの `openat` が `ENOENT` のときだけ
///   （`/proc` を覆われたときの `ENOENT` と取り違えない）
#[cfg(target_os = "linux")]
fn scan_link_suspects(
    root: &std::path::Path,
    prune: &[String],
    own_rootfs: Option<OwnRootfs<'_>>,
    max_entries: usize,
    hook: &mut dyn FnMut(ScanStep, &std::ffi::OsStr),
) -> Option<(FileId, std::collections::HashSet<FileId>)> {
    use crate::sys::{self, SysError};
    use std::ffi::{CString, OsStr};
    use std::fs::File;
    use std::io::ErrorKind::NotFound;
    use std::os::fd::{AsFd as _, AsRawFd as _};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{DirEntryExt as _, MetadataExt as _};
    use std::path::Path;
    // symlink は辿らない。動いているコンテナが自分の rootfs のディレクトリを symlink へ差し替えると、状態ルートの外の
    // 別名を中の名前として数えてしまう。`Some(None)` は、名前がもう無い。
    let open = |parent: Option<&File>, name: &OsStr| {
        let name = CString::new(name.as_bytes()).ok()?;
        let dir = match sys::open_dir_path_nofollow(parent.map(|p| p.as_fd()), &name) {
            Ok(dir) => File::from(dir),
            Err(SysError::Os(sys::ENOENT)) => return Some(None),
            Err(_) => return None,
        };
        let meta = dir.metadata().ok()?;
        let entries = std::fs::read_dir(format!("/proc/thread-self/fd/{}", dir.as_raw_fd()));
        Some(Some((dir, (meta.dev(), meta.ino()), entries.ok()?)))
    };
    // ホストのパスは、飛ばす場所の祖先である間だけ持つ（中身の深さに比例してメモリを使わない）。
    let leads_to_skipped = |path: &std::path::PathBuf| {
        prune.iter().any(|p| Path::new(p).starts_with(path))
            || own_rootfs.is_some_and(|r| r.path.starts_with(path))
    };
    let top = open(None, root.as_os_str())??;
    let root_id = top.1;
    let mut stack = vec![(top, Some(root.to_path_buf()))];
    let mut links = LinkNames::default();
    let mut seen = 0usize;
    loop {
        let depth = stack.len();
        let Some(((dir, dir_id, entries), path)) = stack.last_mut() else {
            return Some((root_id, links.into_suspects()));
        };
        let entry = match entries.next() {
            // 読んでいる途中で消されたディレクトリの `ENOENT` は、読み終わりと同じ（libc が先に読み終わりへ畳むこともある）。
            Some(Err(e)) if e.kind() == NotFound => None,
            entry => entry,
        };
        let Some(entry) = entry else {
            stack.pop();
            continue;
        };
        let entry = entry.ok()?;
        seen += 1;
        if seen > max_entries {
            return None;
        }
        let name = entry.file_name();
        hook(ScanStep::Listed, &name);
        // 項目は固定した fd からの 1 要素として見る（`fstatat(AT_SYMLINK_NOFOLLOW)` と同じ）。
        let meta = match std::fs::symlink_metadata(entry.path()) {
            Err(e) if e.kind() == NotFound => {
                hook(ScanStep::Vanished, &name);
                let name = CString::new(name.as_bytes()).ok()?;
                match sys::open_path_nofollow_at(dir.as_fd(), &name) {
                    // 同じ名前で作り直された。
                    Ok(file) => File::from(file).metadata().ok()?,
                    Err(SysError::Os(sys::ENOENT)) => {
                        // 移されただけかもしれないので、その実体は次の回でも見る。
                        links.unsettled.insert((dir_id.0, entry.ino()));
                        continue;
                    }
                    Err(_) => return None,
                }
            }
            meta => meta.ok()?,
        };
        let id = (meta.dev(), meta.ino());
        if meta.is_dir() {
            let path = path.as_ref().map(|p| p.join(&name));
            let path = path.filter(leads_to_skipped);
            if path.as_deref().is_some_and(|path| {
                prune.iter().any(|p| path == Path::new(p))
                    || own_rootfs.is_some_and(|r| path == r.path && id == r.id)
            }) {
                continue;
            }
            if depth >= STATE_SCAN_MAX_DEPTH {
                return None;
            }
            hook(ScanStep::OpenDir, &name);
            // 実体が同じディレクトリ（bind）にも降りる。片方だけ別のマウントで覆われていると、もう片方にしか
            // 見えない名前がある。
            if let Some(child) = open(Some(dir), &name)? {
                stack.push((child, path));
            }
        } else if meta.is_file() && meta.nlink() > 1 {
            if id == (dir_id.0, entry.ino()) {
                links.add(id, meta.nlink(), *dir_id, &name);
            } else {
                // 一覧の後に別の実体へ置き換わったか、ファイルへの bind（名前ではない。どの回でも食い違うので残る）。
                links.unsettled.insert(id);
            }
        }
    }
}

impl BindMountSet {
    /// start の段が検査した保護対象の実体を持たせる。適用の段が固定した元に対して毎回照合する（SEC-1）。
    pub(crate) fn with_protected_roots(mut self, roots: Vec<ProtectedFsRoot>) -> Self {
        self.protected = roots;
        self
    }

    /// 適用の段（Linux 限定の `exec::mount_binds`）が照合する保護対象の実体。
    #[cfg(target_os = "linux")]
    pub(crate) fn protected_roots(&self) -> &[ProtectedFsRoot] {
        &self.protected
    }

    /// `mounts[]` を検証して bind の集合へ変換する。1 件でも拒否されれば全体を拒否する（fail-closed）。
    ///
    /// 件数は確保前に検証する。処理順は種類 → オプション → マウント元 → マウント先 → 先行 bind との関係。
    /// bind 同士の宛先の同一・入れ子を拒否するのは、子の宛先がホストのディレクトリになり、無いディレクトリの作成が
    /// ホストへ書き込む経路になるため。
    /// 暗黙の供給済み項目は受けず `NotBind` で拒否する（受けるのは start の `Self::from_mounts_accepting`）。
    pub fn from_mounts(mounts: &[OciMount]) -> Result<Self, BindMountError> {
        Self::from_mounts_accepting(mounts, &AcceptedImplicitMounts::default())
    }

    /// [`Self::from_mounts`] に加え、start が許可表で受けた暗黙の供給済み項目（`accepted`）を読み飛ばす（位置は元の
    /// まま。何も載せない。OCI-4・SEC-1）。
    ///
    /// 許可表で受けるのは `/proc`・`/dev`・`/dev/pts`・`/dev/shm` の tmpfs。`/dev/mqueue`・`/sys/fs/cgroup`・表に無い tmpfs は
    /// `UNIMPLEMENTED` のまま（docs/design/oci-mounts-implicit-entries.md）。
    pub(crate) fn from_mounts_accepting(
        mounts: &[OciMount],
        accepted: &AcceptedImplicitMounts,
    ) -> Result<Self, BindMountError> {
        if mounts.len() > CONFIG_MAX_MOUNTS {
            return Err(BindMountError {
                index: None,
                kind: BindMountErrorKind::TooMany {
                    count: mounts.len(),
                    max: CONFIG_MAX_MOUNTS,
                },
            });
        }
        let mut out: Vec<BindMountSpec> = Vec::with_capacity(mounts.len());
        for (index, m) in mounts.iter().enumerate() {
            // `/sys` の sysfs は `SysfsMountSpec` が受ける。位置（index）は元の `mounts[]` のまま保つ。
            if OciMountKind::of(m) == OciMountKind::Sysfs || accepted.contains(index) {
                continue;
            }
            let opts = parse_options(index, m)?;
            let source = validate_source(index, m)?;
            let dest = m.mount_destination();
            if is_reserved_bind_destination(dest.as_str()) {
                return Err(BindMountError::at(
                    index,
                    BindMountErrorKind::ReservedDestination,
                ));
            }
            for prev in &out {
                if prev.destination.as_str() == dest.as_str() {
                    return Err(BindMountError::at(
                        index,
                        BindMountErrorKind::DuplicateDestination { other: prev.index },
                    ));
                }
                if overlaps(prev.destination.as_str(), dest.as_str()) {
                    return Err(BindMountError::at(
                        index,
                        BindMountErrorKind::NestedDestination { other: prev.index },
                    ));
                }
            }
            out.push(BindMountSpec {
                index,
                destination: dest.clone(),
                source,
                read_only: opts.read_only,
                noexec: opts.noexec,
                recursive: opts.recursive,
                propagation: opts.propagation,
            });
        }
        Ok(Self {
            mounts: out,
            protected: Vec::new(),
            implicit: accepted.clone(),
        })
    }

    /// start が許可表で受け、ここで読み飛ばした暗黙の供給済み項目の位置（Landlock の規則生成が参照する）。
    #[cfg(target_os = "linux")]
    pub(crate) fn accepted_implicit(&self) -> &AcceptedImplicitMounts {
        &self.implicit
    }

    /// 指定順の bind 一覧。
    pub fn mounts(&self) -> &[BindMountSpec] {
        &self.mounts
    }

    /// 空か。
    pub fn is_empty(&self) -> bool {
        self.mounts.is_empty()
    }

    /// `rslave`（ホストからの slave）の bind を 1 件でも含むか。launcher が中間プロセス側の `/` の伝播を選ぶ根拠にする。
    pub fn has_host_slave(&self) -> bool {
        self.mounts
            .iter()
            .any(|m| m.propagation == BindPropagation::HostSlave)
    }

    /// 件数。
    pub fn len(&self) -> usize {
        self.mounts.len()
    }

    /// 利用者指定の tmpfs のマウント先と同一・祖先・子孫なら拒否する。
    pub fn check_against_tmpfs(&self, tmpfs: &TmpfsMountSet) -> Result<(), BindMountError> {
        for b in &self.mounts {
            if tmpfs
                .mounts()
                .iter()
                .any(|t| overlaps(b.destination.as_str(), t.destination.as_str()))
            {
                return Err(BindMountError::at(
                    b.index,
                    BindMountErrorKind::OverlapsTmpfs,
                ));
            }
        }
        Ok(())
    }

    /// 注入ファイルの親ディレクトリ・宛先と同一・祖先・子孫なら拒否する。
    pub fn check_against_injected(&self, injected: &InjectedFileSet) -> Result<(), BindMountError> {
        for b in &self.mounts {
            let hit = injected.files().iter().any(|f| {
                overlaps(b.destination.as_str(), f.parent())
                    || overlaps(b.destination.as_str(), f.destination().as_str())
            });
            if hit {
                return Err(BindMountError::at(
                    b.index,
                    BindMountErrorKind::OverlapsInjected,
                ));
            }
        }
        Ok(())
    }

    /// 管理ルートから載せる `/etc/hosts`・`/etc/resolv.conf`(`sel` の種別だけ)と同一・祖先・子孫なら拒否する
    /// (NET-12・SEC-1。launcher が fork 前に呼ぶ)。
    pub fn check_against_etc_files(
        &self,
        sel: crate::etc_files::EtcFileSelection,
    ) -> Result<(), BindMountError> {
        for b in &self.mounts {
            if sel
                .kinds()
                .iter()
                .any(|k| overlaps(b.destination.as_str(), k.container_path()))
            {
                return Err(BindMountError::at(
                    b.index,
                    BindMountErrorKind::OverlapsEtcFile,
                ));
            }
        }
        Ok(())
    }

    /// `linux.readonlyPaths` / `linux.maskedPaths` と同一・祖先・子孫なら拒否する。
    ///
    /// `/proc`・`/sys` 配下の固定集合は [`Self::from_mounts`] の予約先拒否が覆う。
    pub fn check_against_protected_paths(
        &self,
        readonly: &[ProtectedPath],
        masked: &[ProtectedPath],
    ) -> Result<(), BindMountError> {
        for b in &self.mounts {
            if readonly
                .iter()
                .chain(masked.iter())
                .any(|p| overlaps(b.destination.as_str(), p.as_str()))
            {
                return Err(BindMountError::at(
                    b.index,
                    BindMountErrorKind::OverlapsProtectedPath,
                ));
            }
        }
        Ok(())
    }

    /// マウント元が `forbidden`（rootfs・bundle のホスト絶対パス。呼び出し側が渡す）と
    /// 同一または祖先なら拒否する。
    ///
    /// 字句比較のみ。子孫は受ける（#2063 の決定 (d)。rootfs・bundle の配下は公開してよい）。状態ルートはこの関数に
    /// 渡さず [`Self::check_against_protected_trees`] で検査する。実体照合（rootfs・bundle の祖先を別名経由で
    /// 公開させない）は `start` と適用の段が担う（詳細は `ProtectedFsRoot` と `crate::exec::mount_binds` の doc）。
    pub fn check_against_host_paths(&self, forbidden: &[&str]) -> Result<(), BindMountError> {
        for b in &self.mounts {
            if forbidden
                .iter()
                .any(|f| overlaps(f, &b.source) && f.len() >= b.source.len())
            {
                return Err(BindMountError::at(
                    b.index,
                    BindMountErrorKind::ForbiddenSource,
                ));
            }
        }
        Ok(())
    }

    /// 元が `protected` のいずれかと同一・祖先・子孫のとき `ForbiddenSource` で拒否する（状態ルート用）。
    ///
    /// [`Self::check_against_host_paths`] は子孫を許すが、状態ルートの配下を書込み可能で公開すると
    /// `state.json` 等を改変できるため、両方向で拒否する（SEC-1・OCI-4。#2063 の決定 (d)）。字句比較のみ。
    pub fn check_against_protected_trees(&self, protected: &[&str]) -> Result<(), BindMountError> {
        for b in &self.mounts {
            if protected.iter().any(|f| overlaps(f, &b.source)) {
                return Err(BindMountError::at(
                    b.index,
                    BindMountErrorKind::ForbiddenSource,
                ));
            }
        }
        Ok(())
    }

    /// 各指定（元と `recursive` の指定を含む）を `hits` に渡し、`true`（保護対象に到達する）なら
    /// `ForbiddenSource` で拒否する。
    ///
    /// 到達の判定（mountinfo によるファイルシステム内の実体照合など）は呼び出し側が担う（SEC-1）。
    pub fn check_sources_with<F>(&self, hits: F) -> Result<(), BindMountError>
    where
        F: Fn(&BindMountSpec) -> bool,
    {
        for b in &self.mounts {
            if hits(b) {
                return Err(BindMountError::at(
                    b.index,
                    BindMountErrorKind::ForbiddenSource,
                ));
            }
        }
        Ok(())
    }

    /// 各元を `resolve`（実体のパスへの正規化。解決できなければ `None` で対象外）で解決してから
    /// [`Self::check_against_protected_trees`] と同じ規則で拒否する（symlink 経由の到達を塞ぐ）。
    pub fn check_resolved_sources_against_protected_trees<F>(
        &self,
        protected: &[&str],
        resolve: F,
    ) -> Result<(), BindMountError>
    where
        F: Fn(&str) -> Option<String>,
    {
        for b in &self.mounts {
            if let Some(real) = resolve(&b.source)
                && protected.iter().any(|f| overlaps(f, &real))
            {
                return Err(BindMountError::at(
                    b.index,
                    BindMountErrorKind::ForbiddenSource,
                ));
            }
        }
        Ok(())
    }
}

/// options を畳み込んだ結果。
struct ParsedOptions {
    read_only: bool,
    noexec: bool,
    recursive: bool,
    propagation: BindPropagation,
}

fn parse_options(index: usize, m: &OciMount) -> Result<ParsedOptions, BindMountError> {
    let err = |kind| BindMountError::at(index, kind);
    let (mut has_bind, mut has_rbind) = (false, false);
    let (mut read_only, mut noexec) = (false, false);
    let (mut has_slave, mut has_private) = (false, false);
    // 種類判定を先に行う（処理順は種類 → オプション）。bind 以外は他オプションの内容に依らず NotBind。
    let opts_have = |name: &str| m.options().iter().any(|o| o.as_str() == name);
    if !(m.fs_type() == Some("bind") || opts_have("bind") || opts_have("rbind")) {
        return Err(err(BindMountErrorKind::NotBind));
    }
    for opt in m.options() {
        match opt.as_str() {
            "bind" => has_bind = true,
            "rbind" => has_rbind = true,
            "ro" => read_only = true,
            "rw" => read_only = false,
            "noexec" => noexec = true,
            "exec" => noexec = false,
            // 効果は常時付与済み（nosuid / nodev）または既定（private）。
            "nosuid" | "nodev" => {}
            "private" | "rprivate" => has_private = true,
            "rslave" => has_slave = true,
            "suid" | "dev" => return Err(err(BindMountErrorKind::RestrictionLifting)),
            "shared" | "rshared" | "slave" | "unbindable" | "runbindable" => {
                return Err(err(BindMountErrorKind::Propagation));
            }
            _ => return Err(err(BindMountErrorKind::UnsupportedOption)),
        }
    }
    if has_bind && has_rbind {
        return Err(err(BindMountErrorKind::ConflictingBindKind));
    }
    if has_slave && has_private {
        return Err(err(BindMountErrorKind::ConflictingPropagation));
    }
    Ok(ParsedOptions {
        read_only,
        noexec,
        recursive: has_rbind,
        propagation: if has_slave {
            BindPropagation::HostSlave
        } else {
            BindPropagation::Private
        },
    })
}

fn validate_source(index: usize, m: &OciMount) -> Result<String, BindMountError> {
    let invalid = || BindMountError::at(index, BindMountErrorKind::InvalidSource);
    let path = m
        .source()
        .ok_or_else(|| BindMountError::at(index, BindMountErrorKind::MissingSource))?;
    let s = path.to_str().ok_or_else(invalid)?;
    if s.len() > CONFIG_MAX_PATH_BYTES || s.contains('\0') || s.contains('\\') {
        return Err(invalid());
    }
    let rest = s.strip_prefix('/').ok_or_else(invalid)?;
    // `/` のみ（rest が空）はホスト全体を覆うため拒否する。空要素・`.`・`..` も正規形以外として拒否する。
    if rest.is_empty() || rest.split('/').any(|e| matches!(e, "" | "." | "..")) {
        return Err(invalid());
    }
    Ok(s.to_owned())
}

/// bind mount の変換拒否を `Mount` 監査レコードにする（SEC-4）。
///
/// `path` は位置が `mounts` で解決できるときだけコンテナ内の宛先を載せる。マウント元（ホスト側パス）は載せない。
/// エラーは常にそのまま返る。本番では `start` が `ProcessLauncher::rejection_audit_sink` の sink を渡す。
pub fn audit_bind_mount_error(
    err: BindMountError,
    mounts: &[OciMount],
    container: Option<&ContainerId>,
    sink: &dyn AuditSink,
) -> AuditedRejection<BindMountError> {
    let path = err
        .index()
        .and_then(|i| mounts.get(i))
        .map(|m| m.mount_destination().as_path());
    record_mount_rejection(err, path, container, sink)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_log::AuditDelivery;
    use crate::audit_log::mount::tests::VecSink;
    use crate::dev_mounts::ImplicitDevMount;
    use crate::injected_files::{InjectedContent, InjectedFileMode, InjectedFileSpec};
    use crate::oci_runtime::{OciConfig, parse_config_bytes};
    use crate::tmpfs::TmpfsMountSpec;
    use serde_json::{Value, json};

    fn cfg_with(mounts: Value, extra: Value) -> OciConfig {
        let mut v = json!({
            "ociVersion": "1.2.0",
            "root": {"path": "rootfs"},
            "mounts": mounts,
        });
        if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
            for (k, val) in e {
                o.insert(k.clone(), val.clone());
            }
        }
        parse_config_bytes(v.to_string().as_bytes()).expect("valid config")
    }

    fn cfg(mounts: Value) -> OciConfig {
        cfg_with(mounts, json!({}))
    }

    fn one(ty: Option<&str>, dest: &str, src: Option<&str>, opts: &[&str]) -> Value {
        let mut m = json!({"destination": dest, "options": opts});
        if let (Some(o), Some(t)) = (m.as_object_mut(), ty) {
            o.insert("type".into(), json!(t));
        }
        if let (Some(o), Some(s)) = (m.as_object_mut(), src) {
            o.insert("source".into(), json!(s));
        }
        m
    }

    fn bind(opts: &[&str]) -> Value {
        one(Some("bind"), "/mnt/d", Some("/data"), opts)
    }

    fn set(mounts: Value) -> Result<BindMountSet, BindMountError> {
        BindMountSet::from_mounts(cfg(mounts).mounts())
    }

    fn kind_of(mounts: Value) -> (BindMountErrorKind, Option<usize>, ErrorCode) {
        let e = set(mounts).expect_err("must be rejected");
        (e.kind().clone(), e.index(), e.code())
    }

    /// OCI-4・CORE-2: 受ける bind の各フィールドを具体値で照合する。
    #[test]
    fn core2_oci4_bind_accepts_forms() {
        let s = set(json!([
            one(Some("bind"), "/a", Some("/data/a"), &[]),
            one(Some("none"), "/b", Some("/data/b"), &["rbind", "rprivate"]),
            one(None, "/c", Some("/data/c"), &["bind", "ro"]),
            one(
                Some("none"),
                "/d",
                Some("/data/d"),
                &["rbind", "nosuid", "nodev", "noexec", "private"]
            ),
        ]))
        .expect("accepted");
        assert_eq!(s.len(), 4);
        assert!(!s.is_empty());
        let m = s.mounts();
        assert_eq!(m[0].index(), 0);
        assert_eq!(m[0].destination().as_str(), "/a");
        assert_eq!(m[0].source(), "/data/a");
        assert_eq!(m[0].source_path(), Path::new("/data/a"));
        assert_eq!(
            (m[0].read_only(), m[0].noexec(), m[0].recursive()),
            (false, false, false)
        );
        assert_eq!(
            (m[1].read_only(), m[1].noexec(), m[1].recursive()),
            (false, false, true)
        );
        assert_eq!(
            (m[2].read_only(), m[2].noexec(), m[2].recursive()),
            (true, false, false)
        );
        assert_eq!(
            (m[3].read_only(), m[3].noexec(), m[3].recursive()),
            (false, true, true)
        );
        assert_eq!(m[3].index(), 3);
        for x in m {
            assert!(x.nosuid());
            assert!(x.nodev());
        }
    }

    /// CORE-5: ro/rw・noexec/exec は後の指定が勝つ。
    #[test]
    fn core5_bind_option_last_wins() {
        for (opts, ro, nx) in [
            (vec!["bind", "ro", "rw"], false, false),
            (vec!["bind", "rw", "ro"], true, false),
            (vec!["bind", "noexec", "exec"], false, false),
            (vec!["bind", "exec", "noexec"], false, true),
            (vec!["bind", "ro", "ro"], true, false),
        ] {
            let s = set(json!([bind(&opts)])).expect("accepted");
            let m = &s.mounts()[0];
            assert_eq!((m.read_only(), m.noexec()), (ro, nx), "opts={opts:?}");
        }
    }

    /// OCI-4・SEC-2: `/sys` の sysfs は bind 側で読み飛ばされ、後続の bind の位置は元のまま残る。
    #[test]
    fn oci4_bind_skips_sysfs_and_keeps_indexes() {
        let s = set(json!([
            one(Some("sysfs"), "/sys", Some("sysfs"), &["ro", "nosuid"]),
            one(Some("bind"), "/a", Some("/data/a"), &[]),
            one(Some("sysfs"), "/anywhere", None, &["rw"]),
            one(Some("bind"), "/b", Some("/data/b"), &[]),
        ]))
        .expect("sysfs entries are not the bind set's concern");
        let seen: Vec<_> = s
            .mounts()
            .iter()
            .map(|m| (m.index(), m.destination().as_str().to_owned()))
            .collect();
        assert_eq!(seen, [(1, "/a".to_owned()), (3, "/b".to_owned())]);
    }

    /// OCI-4・SEC-1: 許可表で受けた暗黙の項目だけを読み飛ばし（位置は元のまま）、受けていない
    /// `from_mounts` と `/dev/mqueue` は `NotBind` のまま拒否する。
    #[test]
    fn oci4_sec1_4717_bind_set_skips_only_accepted_implicit_entries() {
        use super::super::implicit_mounts::check_implicit_mounts;
        let supply = super::super::ImplicitSupply::for_launch(
            &super::super::LaunchOptions::try_default().expect("default options"),
            true,
        );
        let proc = one(Some("proc"), "/proc", Some("proc"), &[]);
        let c = cfg(json!([proc, bind(&[])]));
        let accepted = check_implicit_mounts(c.mounts(), Some(supply)).expect("implicit");
        let s = BindMountSet::from_mounts_accepting(c.mounts(), &accepted).expect("accepted");
        let seen: Vec<_> = s.mounts().iter().map(|m| m.index()).collect();
        assert_eq!(seen, [1]);
        let e = BindMountSet::from_mounts(c.mounts()).expect_err("not accepted");
        assert_eq!(
            (e.kind().clone(), e.index()),
            (BindMountErrorKind::NotBind, Some(0))
        );

        let mq = cfg(json!([
            proc,
            one(Some("mqueue"), "/dev/mqueue", Some("mqueue"), &[])
        ]));
        let accepted = check_implicit_mounts(mq.mounts(), Some(supply)).expect("implicit");
        let e = BindMountSet::from_mounts_accepting(mq.mounts(), &accepted).expect_err("mqueue");
        assert_eq!(
            (e.kind().clone(), e.index()),
            (BindMountErrorKind::NotBind, Some(1))
        );
    }

    /// OCI-4: bind 以外の種類は UNIMPLEMENTED。位置を照合する。
    #[test]
    fn oci4_bind_rejects_non_bind_types() {
        for ty in ["proc", "tmpfs", "devpts", "mqueue", "cgroup"] {
            let (k, i, c) = kind_of(json!([
                bind(&[]),
                one(Some(ty), "/x", Some("/data/x"), &["nosuid"])
            ]));
            assert_eq!(
                (k, i, c),
                (
                    BindMountErrorKind::NotBind,
                    Some(1),
                    ErrorCode::Unimplemented
                )
            );
        }
        let (k, _, c) = kind_of(json!([one(None, "/x", None, &[])]));
        assert_eq!(
            (k, c),
            (BindMountErrorKind::NotBind, ErrorCode::Unimplemented)
        );
        // 許可集合外のオプションがあっても種類判定が先（UNIMPLEMENTED）。
        for opts in [
            &["size=64m"][..],
            &["mode=755", "strictatime"],
            &["newinstance"],
        ] {
            let (k, i, c) = kind_of(json!([one(Some("tmpfs"), "/x", Some("/data/x"), opts)]));
            assert_eq!(
                (k, i, c),
                (
                    BindMountErrorKind::NotBind,
                    Some(0),
                    ErrorCode::Unimplemented
                ),
                "opts={opts:?}"
            );
        }
    }

    /// SEC-1: 制限を外すオプションは拒否する。
    #[test]
    fn sec1_bind_rejects_lifting_options() {
        for o in ["suid", "dev"] {
            let (k, i, c) = kind_of(json!([bind(&["bind", o])]));
            assert_eq!(
                (k, i, c),
                (
                    BindMountErrorKind::RestrictionLifting,
                    Some(0),
                    ErrorCode::InvalidArgument
                )
            );
        }
    }

    /// SEC-1: 伝播系は拒否する。
    #[test]
    fn sec1_bind_rejects_propagation() {
        for o in ["shared", "rshared", "slave", "unbindable", "runbindable"] {
            let (k, _, _) = kind_of(json!([bind(&["bind", o])]));
            assert_eq!(k, BindMountErrorKind::Propagation, "opt={o}");
        }
    }

    /// OCI-4・CRI-2: `rslave` は受け、伝播は `HostSlave`。`bind` でも `rbind` でも同じ。
    #[test]
    fn oci4_bind_accepts_rslave() {
        let m = set(json!([
            one(Some("bind"), "/x", Some("/var/lib/x"), &["rbind", "rslave"]),
            one(Some("bind"), "/y", Some("/var/lib/y"), &["bind", "rslave"]),
            one(
                Some("bind"),
                "/z",
                Some("/var/lib/z"),
                &["rbind", "rprivate"]
            ),
        ]))
        .expect("accepted");
        let got: Vec<_> = m
            .mounts()
            .iter()
            .map(|b| (b.recursive(), b.propagation()))
            .collect();
        assert_eq!(
            got,
            vec![
                (true, BindPropagation::HostSlave),
                (false, BindPropagation::HostSlave),
                (true, BindPropagation::Private),
            ]
        );
        assert!(m.has_host_slave());
        let plain = set(json!([bind(&["bind"])])).expect("plain");
        assert!(!plain.has_host_slave());
    }

    /// SEC-1: `rslave` と `private` / `rprivate` の併記は拒否する。
    #[test]
    fn sec1_bind_rejects_rslave_with_private() {
        for o in ["private", "rprivate"] {
            for opts in [["bind", "rslave", o], ["bind", o, "rslave"]] {
                let (k, i, c) = kind_of(json!([bind(&opts)]));
                assert_eq!(
                    (k, i, c),
                    (
                        BindMountErrorKind::ConflictingPropagation,
                        Some(0),
                        ErrorCode::InvalidArgument
                    ),
                    "opts={opts:?}"
                );
            }
        }
    }

    /// SEC-1: 許可集合外は拒否する（fail-closed）。
    #[test]
    fn sec1_bind_rejects_unknown_options() {
        for o in [
            "defaults", "rro", "rnosuid", "rdev", "idmap", "remount", "", "RO",
        ] {
            let (k, _, _) = kind_of(json!([bind(&["bind", o])]));
            assert_eq!(k, BindMountErrorKind::UnsupportedOption, "opt={o:?}");
        }
    }

    /// CORE-2: bind と rbind の併記は拒否する（#2063 の決定 (a)。SEC-1・OCI-4）。
    #[test]
    fn core2_bind_rejects_bind_and_rbind() {
        let (k, i, _) = kind_of(json!([bind(&["bind", "rbind"])]));
        assert_eq!((k, i), (BindMountErrorKind::ConflictingBindKind, Some(0)));
    }

    /// CORE-2: マウント元の字句規則（#2063 の決定 (b)。`.` 要素と `\` は拒否）。
    #[test]
    fn core2_bind_source_lexical() {
        for ok in ["/data", "/a/b"] {
            assert!(
                set(json!([one(Some("bind"), "/x", Some(ok), &[])])).is_ok(),
                "{ok}"
            );
        }
        for bad in [
            "data", "./a", "/", "/.", "/a/.", "//", "/a//b", "/a/", "/a/./b", "/a/../b", "/a\\b",
        ] {
            let (k, i, _) = kind_of(json!([one(Some("bind"), "/x", Some(bad), &[])]));
            assert_eq!(
                (k, i),
                (BindMountErrorKind::InvalidSource, Some(0)),
                "src={bad}"
            );
        }
        let (k, _, _) = kind_of(json!([one(Some("bind"), "/x", None, &[])]));
        assert_eq!(k, BindMountErrorKind::MissingSource);
    }

    /// CORE-2・SEC-1: /proc・/sys・/dev とその配下は拒否する（許可リストの 2 宛先を除く。#4888）。
    #[test]
    fn core2_bind_rejects_reserved_destinations() {
        for d in [
            "/proc",
            "/proc/sys",
            "/sys",
            "/sys/fs",
            "/dev",
            "/dev/pts",
            "/dev/x",
            "/dev/shm/x",
            "/dev/shmx",
            "/dev/termination-log/x",
            "/dev/console",
            "/dev/null",
            "/dev/fd",
            "/dev/mqueue",
        ] {
            let (k, _, _) = kind_of(json!([one(Some("bind"), d, Some("/data"), &[])]));
            assert_eq!(k, BindMountErrorKind::ReservedDestination, "dest={d}");
            assert!(is_reserved_bind_destination(d), "{d}");
        }
        for d in ["/devx", "/procfs", "/system"] {
            assert!(
                set(json!([one(Some("bind"), d, Some("/data"), &[])])).is_ok(),
                "{d}"
            );
        }
        for m in [ImplicitDevMount::Dev, ImplicitDevMount::DevPts] {
            let (k, _, _) = kind_of(json!([one(
                Some("bind"),
                m.destination(),
                Some("/data"),
                &[]
            )]));
            assert_eq!(k, BindMountErrorKind::ReservedDestination);
        }
    }

    /// CRI-2・OCI-4・SEC-1・CORE-5（#4888）: 許可リストは 2 宛先の完全一致だけで、要求する元の種別を返す。
    /// 正規化（`/dev//shm/`）は core が行い、許可リストの関数は正規化済みの文字列だけを見る。
    #[test]
    fn cri2_4888_dev_bind_allowlist_is_exact() {
        assert_eq!(
            dev_bind_allowlist_kind("/dev/termination-log"),
            Some(DevBindSourceKind::RegularFile)
        );
        assert_eq!(
            dev_bind_allowlist_kind("/dev/shm"),
            Some(DevBindSourceKind::Directory)
        );
        for d in [
            "/dev/shm/",
            "/dev//shm",
            "/dev/shm/x",
            "/dev/shmx",
            "/dev/termination-log/x",
            "/dev/console",
            "/dev/pts",
            "/dev/null",
            "/dev/fd",
            "/dev/mqueue",
            "/dev",
            "/",
        ] {
            assert_eq!(dev_bind_allowlist_kind(d), None, "{d}");
        }
        assert!(!is_reserved_bind_destination("/dev/shm"));
        assert!(!is_reserved_bind_destination("/dev/termination-log"));
        let ok = set(json!([
            one(Some("bind"), "/dev//shm/", Some("/data"), &[]),
            one(Some("bind"), "/dev/termination-log", Some("/f"), &[]),
        ]))
        .expect("allowlisted destinations");
        let dests: Vec<&str> = ok
            .mounts()
            .iter()
            .map(|m| m.destination().as_str())
            .collect();
        assert_eq!(dests, ["/dev/shm", "/dev/termination-log"]);
    }

    /// CORE-2: 同一宛先・入れ子は拒否し、相手の位置を返す（#2063 の決定 (c)）。
    #[test]
    fn core2_bind_rejects_duplicate_and_nested() {
        let m = |d: &str| one(Some("bind"), d, Some("/data"), &[]);
        let (k, i, _) = kind_of(json!([m("/a"), m("/a")]));
        assert_eq!(
            (k, i),
            (
                BindMountErrorKind::DuplicateDestination { other: 0 },
                Some(1)
            )
        );
        let (k, i, _) = kind_of(json!([m("/a"), m("/a/b")]));
        assert_eq!(
            (k, i),
            (BindMountErrorKind::NestedDestination { other: 0 }, Some(1))
        );
        let (k, i, _) = kind_of(json!([m("/a/b"), m("/a")]));
        assert_eq!(
            (k, i),
            (BindMountErrorKind::NestedDestination { other: 0 }, Some(1))
        );
        assert!(set(json!([m("/a"), m("/ab")])).is_ok());
    }

    /// CORE-2: 件数超過は確保前に拒否する。
    #[test]
    fn core2_bind_rejects_too_many() {
        let c = cfg(json!([bind(&[])]));
        let one_mount = c.mounts()[0].clone();
        let many = vec![one_mount; CONFIG_MAX_MOUNTS + 1];
        let e = BindMountSet::from_mounts(&many).expect_err("too many");
        assert_eq!(
            *e.kind(),
            BindMountErrorKind::TooMany {
                count: CONFIG_MAX_MOUNTS + 1,
                max: CONFIG_MAX_MOUNTS
            }
        );
        assert_eq!(e.index(), None);
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
    }

    /// ERR-1: メッセージは位置と固定英文のみで入力値を含めない。
    #[test]
    fn err1_bind_error_message_has_no_values() {
        let c = cfg(json!([
            bind(&[]),
            one(
                Some("bind"),
                "/x",
                Some("/secret-host-dir"),
                &["bind", "x-token"]
            )
        ]));
        let e = BindMountSet::from_mounts(c.mounts()).expect_err("rejected");
        let (m, d) = (e.message(), e.to_string());
        assert_eq!(m, d);
        assert_eq!(m, "mounts[1]: unsupported mount option");
        assert!(!m.contains("x-token") && !m.contains("secret-host-dir"));
        // 伝播の併記も位置と固定文言だけ。
        let e =
            BindMountSet::from_mounts(cfg(json!([bind(&["bind", "rslave", "rprivate"])])).mounts())
                .expect_err("rejected");
        assert_eq!(
            e.message(),
            "mounts[0]: conflicting mount propagation options"
        );
    }

    /// CORE-2: tmpfs・注入・保護パス・ホストパスとの交差検査。
    #[test]
    fn core2_bind_cross_checks() {
        let b = |d: &str| set(json!([one(Some("bind"), d, Some("/var/lib/y"), &[])])).expect("set");
        // tmpfs
        for d in ["/scratch", "/scratch/x", "/scratch/x/y"] {
            let mut t = TmpfsMountSet::new();
            t.push(TmpfsMountSpec::new("/scratch/x", None).expect("tmpfs"))
                .expect("push");
            let e = b(d).check_against_tmpfs(&t).expect_err(d);
            assert_eq!(*e.kind(), BindMountErrorKind::OverlapsTmpfs);
        }
        let mut t = TmpfsMountSet::new();
        t.push(TmpfsMountSpec::new("/scratch", None).expect("tmpfs"))
            .expect("push");
        assert!(b("/other").check_against_tmpfs(&t).is_ok());
        // 注入
        let inj = |dest: &str| {
            let mut set = InjectedFileSet::new();
            set.push(
                InjectedFileSpec::new(
                    dest,
                    InjectedContent::from_bytes(b"x".to_vec()).expect("content"),
                    InjectedFileMode::DEFAULT,
                )
                .expect("spec"),
            )
            .expect("push");
            set
        };
        for d in ["/run/secrets", "/run", "/run/secrets/a"] {
            let e = b(d)
                .check_against_injected(&inj("/run/secrets/a"))
                .expect_err(d);
            assert_eq!(*e.kind(), BindMountErrorKind::OverlapsInjected);
        }
        assert!(
            b("/other")
                .check_against_injected(&inj("/run/secrets/a"))
                .is_ok()
        );
        // 保護パス
        let c = cfg_with(
            json!([]),
            json!({"linux": {"readonlyPaths": ["/data/x"], "maskedPaths": ["/m/y"]}}),
        );
        for d in ["/data", "/data/x", "/m"] {
            let e = b(d)
                .check_against_protected_paths(c.readonly_paths(), c.masked_paths())
                .expect_err(d);
            assert_eq!(*e.kind(), BindMountErrorKind::OverlapsProtectedPath);
        }
        assert!(
            b("/datax")
                .check_against_protected_paths(c.readonly_paths(), c.masked_paths())
                .is_ok()
        );
        // ホストパス
        let host = ["/var/lib/x/rootfs"];
        for src in ["/var/lib", "/var/lib/x/rootfs"] {
            let one_b = set(json!([one(Some("bind"), "/d", Some(src), &[])])).expect("set");
            let e = one_b.check_against_host_paths(&host).expect_err(src);
            assert_eq!(*e.kind(), BindMountErrorKind::ForbiddenSource);
        }
        let ok = set(json!([one(Some("bind"), "/d", Some("/var/lib/y"), &[])])).expect("set");
        assert!(ok.check_against_host_paths(&host).is_ok());
    }

    /// SEC-1・OCI-4: #2063 の決定 (d)。rootfs・bundle の子孫は受け、同一・祖先は拒否する。状態ルートは子孫も拒否する。
    #[test]
    fn sec1_oci4_host_paths_decision_d() {
        let src = |p: &str| set(json!([one(Some("bind"), "/d", Some(p), &[])])).expect("set");
        let host = ["/var/lib/x/rootfs", "/var/lib/x"];
        for ok in ["/var/lib/x/rootfs/sub", "/var/lib/x/data"] {
            assert!(src(ok).check_against_host_paths(&host).is_ok(), "{ok}");
        }
        for bad in ["/var/lib/x", "/var/lib"] {
            let e = src(bad).check_against_host_paths(&host).expect_err(bad);
            assert_eq!(
                (e.kind().clone(), e.index()),
                (BindMountErrorKind::ForbiddenSource, Some(0)),
                "{bad}"
            );
        }
        let state = ["/var/lib/fandhe"];
        for bad in ["/var/lib/fandhe/ctr-1", "/var/lib/fandhe", "/var/lib"] {
            let e = src(bad)
                .check_against_protected_trees(&state)
                .expect_err(bad);
            assert_eq!(*e.kind(), BindMountErrorKind::ForbiddenSource, "{bad}");
        }
        assert!(
            src("/var/lib/fandhe-other")
                .check_against_protected_trees(&state)
                .is_ok()
        );
    }

    /// SEC-4: 監査はコンテナ内の宛先のみを載せ、マウント元を載せない。
    #[test]
    fn sec4_bind_audit_records_destination_only() {
        let c = cfg(json!([
            bind(&[]),
            one(
                Some("bind"),
                "/mnt/two",
                Some("/secret-host-dir"),
                &["bind", "suid"]
            )
        ]));
        let e = BindMountSet::from_mounts(c.mounts()).expect_err("rejected");
        let sink = VecSink::new(false);
        let r = audit_bind_mount_error(e, c.mounts(), None, &sink);
        assert_eq!(r.delivery, AuditDelivery::Recorded);
        assert_eq!(r.error.code(), ErrorCode::InvalidArgument);
        let recs = sink.snapshot();
        assert_eq!(recs.len(), 1);
        let line = format!("{:?}", recs[0]);
        assert!(line.contains("/mnt/two"), "{line}");
        assert!(!line.contains("secret-host-dir"), "{line}");

        // 位置なし（件数超過）は path なしで記録し、sink 失敗でもエラーは返る。
        let many = vec![c.mounts()[0].clone(); CONFIG_MAX_MOUNTS + 1];
        let e = BindMountSet::from_mounts(&many).expect_err("too many");
        let bad = VecSink::new(true);
        let r = audit_bind_mount_error(e, &many, None, &bad);
        assert!(matches!(r.error.kind(), BindMountErrorKind::TooMany { .. }));
        assert_ne!(r.delivery, AuditDelivery::Recorded);
    }

    /// 差し込みも、やり直しも無い 1 回の走査。
    #[cfg(target_os = "linux")]
    fn scan_once(
        root: &std::path::Path,
        own_rootfs: Option<OwnRootfs<'_>>,
        max_entries: usize,
    ) -> Option<bool> {
        let now = std::time::Instant::now();
        state_tree_has_outside_links(root, &[], own_rootfs, max_entries, now, &mut |_, _| {})
    }

    /// SEC-1・STACK-8（#5946）: 名前が状態ルートの中に全部あるリンクは「なし」、1 つでも外にあれば「あり」。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_5946_scan_reports_only_links_with_a_name_outside_the_state_root() {
        let (_scratch, base) = crate::test_support::scratch_child("fandhe-oci-out", "d");
        let state = base.join("state");
        std::fs::create_dir_all(state.join("a/b")).expect("mkdir");
        std::fs::write(state.join("f"), b"x").expect("write");
        std::fs::hard_link(state.join("f"), state.join("a/f")).expect("link");
        std::fs::hard_link(state.join("f"), state.join("a/b/g")).expect("link");
        let scan = || scan_once(&state, None, 100);
        assert_eq!(scan(), Some(false));
        // 項目は f・a・a/f・a/b・a/b/g の 5 つ。上限を 1 つでも超えれば打ち切る。
        assert_eq!(scan_once(&state, None, 5), Some(false));
        assert_eq!(scan_once(&state, None, 4), None);
        std::fs::hard_link(state.join("f"), base.join("outside")).expect("link");
        assert_eq!(scan(), Some(true));
        std::fs::remove_file(base.join("outside")).expect("remove");
        assert_eq!(scan(), Some(false));
        // 中の名前を外へ移しても、リンク数は変わらず名前だけが足りなくなる。
        std::fs::rename(state.join("a/f"), base.join("moved")).expect("rename");
        assert_eq!(scan(), Some(true));
        // 深さの上限。走査根を 1 段目と数え、上限と同じ段数までは降りる。
        let mut deep = state.join("deep");
        for _ in 2..STATE_SCAN_MAX_DEPTH {
            deep.push("d");
        }
        std::fs::create_dir_all(&deep).expect("mkdir");
        assert_eq!(scan_once(&state, None, 999), Some(true));
        std::fs::create_dir(deep.join("d")).expect("mkdir");
        assert_eq!(scan_once(&state, None, 999), None);
    }

    /// SEC-1（#5946）: 同じ名前は 1 回だけ数え、走査の最中にリンク数が変わったファイルは疑わしいまま。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_5946_link_names_are_counted_once_and_reject_a_changed_count() {
        let (dir, name) = ((1, 2), std::ffi::OsStr::new("f"));
        let (file, other, changed) = ((1, 10), (1, 11), (1, 12));
        let mut links = LinkNames::default();
        links.add(file, 2, dir, name);
        links.add(file, 2, dir, name);
        links.add(other, 2, dir, std::ffi::OsStr::new("g"));
        links.add(other, 2, (1, 3), name);
        links.add(changed, 2, dir, std::ffi::OsStr::new("h"));
        links.add(changed, 3, (1, 4), name);
        assert_eq!(links.into_suspects(), [file, changed].into());
    }

    /// SEC-1（#5946）: 走査の最中にディレクトリを symlink へ差し替えられても、外の別名を中の名前として数えない。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_5946_directory_swapped_for_a_symlink_never_hides_an_outside_name() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (_scratch, base) = crate::test_support::scratch_child("fandhe-oci-swap", "d");
        let (state, rootfs) = (base.join("state"), base.join("state/other/rootfs"));
        std::fs::create_dir(base.join("out")).expect("mkdir");
        std::fs::create_dir_all(rootfs.join("dir")).expect("mkdir");
        std::fs::write(state.join("f"), b"x").expect("write");
        std::fs::hard_link(state.join("f"), base.join("out/alias")).expect("link");
        std::os::unix::fs::symlink(base.join("out"), rootfs.join("link")).expect("symlink");
        let stop = AtomicBool::new(false);
        let mut hidden = 0;
        std::thread::scope(|s| {
            s.spawn(|| {
                let mv = |a: &str, b: &str| std::fs::rename(rootfs.join(a), rootfs.join(b));
                while !stop.load(Ordering::Relaxed) {
                    for (a, b) in [("dir", "t"), ("link", "dir"), ("dir", "link"), ("t", "dir")] {
                        mv(a, b).expect("rename");
                    }
                }
            });
            for _ in 0..20_000 {
                hidden += u32::from(scan_once(&state, None, 100) == Some(false));
            }
            stop.store(true, Ordering::Relaxed);
        });
        assert_eq!(hidden, 0, "the outside name was missed");
    }

    /// 走査の最中の書き込みの場面 `case` を起こす。
    #[cfg(target_os = "linux")]
    fn change(case: &str, state: &std::path::Path, step: ScanStep, name: &str) {
        use ScanStep::{Listed, OpenDir, Vanished};
        use std::fs::{hard_link, remove_file, write};
        let (h, new) = (state.join("d/h"), state.join("d/new"));
        let outside = state.with_file_name("outside");
        let done = match (case, step, name) {
            ("file removed", Listed, "h") => remove_file(&h),
            ("directory removed while read", Listed, "h") => {
                std::fs::remove_dir_all(state.join("d"))
            }
            ("directory removed before open", OpenDir, "e") => std::fs::remove_dir(state.join("e")),
            ("directory replaced by a file", OpenDir, "e") => {
                std::fs::remove_dir(state.join("e")).and_then(|()| write(state.join("e"), b""))
            }
            ("name added after the listing", Listed, "h") if !new.exists() => hard_link(&h, &new),
            // `f`・`g`（同じ実体）のうち、先に見る方で印を置き、後に見る方の直前で増やす。
            ("link count changed", Listed, "f" | "g") if !new.exists() => write(&new, b""),
            ("link count changed", Listed, "f" | "g") if !state.join("d/f3").exists() => {
                hard_link(state.join("f"), state.join("d/f3"))
            }
            ("replaced by a linked file", Listed, "h") if !new.exists() => write(&new, b"y")
                .and_then(|()| remove_file(&h))
                .and_then(|()| hard_link(&new, &h)),
            ("created again", Listed, "h") => remove_file(&h),
            ("created again", Vanished, "h") => write(&h, b"y"),
            ("created again as an outside name", Listed, "h") => {
                write(&outside, b"y").and_then(|()| remove_file(&h))
            }
            ("created again as an outside name", Vanished, "h") => hard_link(&outside, &h),
            ("name added every time", Listed, "h") => {
                let n = std::fs::read_dir(state.join("d")).expect("read").count();
                hard_link(&h, state.join(format!("d/{n}")))
            }
            // 毎回別のファイルに外の別名が増え、前の回の別名は消える。
            ("another file every time", Listed, "e") => {
                let n = std::fs::read_dir(state.join("e")).expect("read").count();
                let _ = std::fs::remove_file(&outside);
                let file = state.join(format!("e/{n}"));
                write(&file, b"").and_then(|()| hard_link(&file, &outside))
            }
            ("root replaced", Listed, "h") => remove_file(&h)
                .and_then(|()| std::fs::rename(state, state.with_file_name("old")))
                .and_then(|()| std::fs::create_dir(state)),
            _ => Ok(()),
        };
        done.unwrap_or_else(|e| panic!("{case}: {step:?} {name}: {e}"));
    }

    /// 状態ルート（`f` と `sub/g` は同じ実体）を作り、`case` を起こしながら走査する。戻り値は判定と走査の回数。
    #[cfg(target_os = "linux")]
    fn scan_during(case: &str, alias: bool, window_secs: u64) -> (Option<bool>, u32) {
        let (_scratch, base) = crate::test_support::scratch_child("fandhe-oci-change", "d");
        let state = base.join("state");
        for dir in ["sub", "d", "e"] {
            std::fs::create_dir_all(state.join(dir)).expect("mkdir");
        }
        for file in ["f", "d/h", "state.json"] {
            std::fs::write(state.join(file), b"x").expect("write");
        }
        std::fs::hard_link(state.join("f"), state.join("sub/g")).expect("link");
        if alias {
            std::fs::hard_link(state.join("state.json"), base.join("alias")).expect("link");
        }
        let until = std::time::Instant::now() + std::time::Duration::from_secs(window_secs);
        let mut rounds = 0;
        let got = state_tree_has_outside_links(&state, &[], None, 100, until, &mut |step, name| {
            rounds += u32::from((step, name.as_encoded_bytes()) == (ScanStep::Listed, b"f"));
            change(case, &state, step, name.to_str().expect("utf8"));
        });
        (got, rounds)
    }

    /// SEC-1・STACK-8・CRI-7（#5952）: 走査の最中の普通の書き込みでは拒否せず、外に別名がある状態ファイルは、
    /// 同じ書き込みが重なっても必ず拒否する。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_5952_changes_during_the_scan_reject_only_with_an_outside_name() {
        for (case, linked, rounds) in [
            ("nothing", false, 1),
            ("file removed", false, 2),
            ("directory removed while read", false, 2),
            ("directory removed before open", false, 1),
            ("name added after the listing", false, 2),
            ("link count changed", false, 2),
            ("replaced by a linked file", false, 2),
            ("created again", false, 1),
            ("another file every time", false, 2),
            ("created again as an outside name", true, 3),
            ("name added every time", true, 3),
        ] {
            let got = scan_during(case, false, 60);
            assert_eq!(got, (Some(linked), rounds), "{case}");
            assert_eq!(scan_during(case, true, 60), (Some(true), 3), "{case}");
        }
    }

    /// SEC-1・REPAIR-5（#5952）: やり直しは回数と期限で止まる。1 回目で疑わしいものが無ければ、期限を過ぎていても通す。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_5952_rescans_stop_at_the_count_and_the_deadline() {
        assert!(STATE_RESCAN_WINDOW * 5 <= crate::oci_runtime::StartTimeouts::DEFAULT_LAUNCH);
        assert_eq!(scan_during("nothing", false, 0), (Some(false), 1));
        assert_eq!(scan_during("nothing", true, 0), (Some(true), 1));
        assert_eq!(scan_during("file removed", false, 0), (Some(true), 1));
        // 読めない・走査根が替わったときは、やり直さない（やり直せば `e` はもうファイルで `Some` になる。回数は `f` と
        // `e` の並び順で変わるので見ない）。
        let case = "directory replaced by a file";
        assert_eq!(scan_during(case, false, 60).0, None);
        assert_eq!(scan_during("root replaced", false, 60), (None, 1));
    }

    /// SEC-1（#5952）: ほかの rootfs で作成・リンク・改名・削除が続いても、状態ファイルの外の別名を 1 回も見落とさない。
    /// 別名が無いときの拒否は 0 にはならないので数えるだけにする（減らしたことは差し込みの試験が確かめる）。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_5952_busy_rootfs_never_hides_an_outside_name() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (_scratch, base) = crate::test_support::scratch_child("fandhe-oci-busy", "d");
        let (state, rootfs) = (base.join("state"), base.join("state/other/rootfs"));
        std::fs::create_dir_all(&rootfs).expect("mkdir");
        std::fs::write(state.join("f"), b"x").expect("write");
        // 判定ごとの回数（別名なし・別名あり・確かめられない）。
        let count = |rounds: u32| {
            let mut counts = [0u32; 3];
            for _ in 0..rounds {
                let until = std::time::Instant::now() + STATE_RESCAN_WINDOW;
                let got =
                    state_tree_has_outside_links(&state, &[], None, 100, until, &mut |_, _| {});
                counts[got.map_or(2, usize::from)] += 1;
            }
            counts
        };
        let stop = AtomicBool::new(false);
        let (unlinked, linked) = std::thread::scope(|s| {
            s.spawn(|| {
                let (d, t, u) = (rootfs.join("d"), rootfs.join("t"), rootfs.join("u"));
                while !stop.load(Ordering::Relaxed) {
                    let round = std::fs::create_dir(&d)
                        .and_then(|()| std::fs::write(&t, b"y"))
                        .and_then(|()| std::fs::hard_link(&t, &u))
                        .and_then(|()| std::fs::remove_file(&t))
                        .and_then(|()| std::fs::rename(&u, d.join("v")))
                        .and_then(|()| std::fs::remove_dir_all(&d));
                    round.expect("change the rootfs");
                }
            });
            let unlinked = count(5_000);
            std::fs::hard_link(state.join("f"), base.join("alias")).expect("link");
            let linked = count(20_000);
            stop.store(true, Ordering::Relaxed);
            (unlinked, linked)
        });
        println!("without an alias: {unlinked:?}, with an alias: {linked:?}");
        assert!(unlinked[0] > 0 && linked[1] > 0, "{unlinked:?} {linked:?}");
        assert_eq!(unlinked[2] + linked[2], 0, "{unlinked:?} {linked:?}");
        assert_eq!(linked[0], 0, "the outside name was missed: {linked:?}");
    }

    /// SEC-1（#5944）: 走査が降りないのは、パスと `(st_dev, st_ino)` の両方が一致した自分の rootfs だけ。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_5944_scan_skips_own_rootfs_only_when_path_and_inode_match() {
        use std::os::unix::fs::MetadataExt as _;
        let (scratch, base) = crate::test_support::scratch_child("fandhe-oci-own", "state");
        let id_of = |p: &std::path::Path| {
            let m = std::fs::metadata(p).expect("metadata");
            (m.dev(), m.ino())
        };
        let (own, other) = (base.join("own"), base.join("other"));
        std::fs::create_dir(&own).expect("own");
        std::fs::create_dir(&other).expect("other");
        std::fs::write(own.join("a"), b"x").expect("write");
        std::fs::hard_link(own.join("a"), scratch.path().join("outside")).expect("link");
        for (path, id, expected) in [
            (&own, id_of(&own), false),
            (&own, id_of(&other), true),
            (&other, id_of(&own), true),
        ] {
            assert_eq!(
                scan_once(&base, Some(OwnRootfs { path, id }), 100),
                Some(expected),
                "{}",
                path.display()
            );
        }
        assert_eq!(scan_once(&base, None, 100), Some(true));
        // 走査根そのものが自分の rootfs のときは外さない。
        assert_eq!(
            scan_once(
                &own,
                Some(OwnRootfs {
                    path: &own,
                    id: id_of(&own)
                }),
                100
            ),
            Some(true)
        );
    }
}
